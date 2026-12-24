//! Proof of Authority consensus engine.
//!
//! Validators take turns proposing blocks in round-robin order.
//! The proposer for height H is validators[H % N] where N is validator count.
//!
//! Protocol v1 (#267): the validator set is the static genesis list and the
//! proposer is `sumchain_primitives::proposer::round_robin_proposer`, the one
//! function production, validation, import, screening and reorg all use.
//! Stake-weighted selection and dynamic staking epochs are refused at genesis
//! validation and again by [`PoAEngine::new`]; the epoch machinery below stays
//! inert until canonical validator-set history exists (#266).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::RwLock;
use sumchain_crypto::{sign, KeyPair};
use sumchain_genesis::{ChainParams, Genesis};
use sumchain_primitives::{
    Block, BlockHeader, BlockHeight, Hash, SignedTransaction, Timestamp,
    ValidatorSet, ValidatorSetEntry, ValidatorStatus,
};
use sumchain_state::reorg_undo::ActivatedJournal;
use sumchain_state::{BlockExecutor, Mempool, StateManager};
use sumchain_storage::journal::ActivationSource;
use sumchain_storage::subsystem_journal::SubsystemGates;
use sumchain_storage::{
    BlockStore, Database, DelegationStore, StakingStore, TxStore, ValidatorSetStore,
};
use tokio::sync::broadcast;
use tokio::time::interval;
use tracing::{debug, info, warn};

use crate::branch_switch::{adoption_batch, validate_replacement, BranchLimits, SwitchError};
use crate::engine::{
    ConsensusEngine, ConsensusEvent, ConsensusQuery, FinalityMechanism, ForkChoice,
    LongestChainForkChoice,
};
use crate::membership::{DormantMembershipRules, G5Membership};
use crate::reorg::plan_reorg_within_undo_history;
use crate::{ConsensusError, Result};

/// Proof of Authority consensus engine
/// How a block relates to the current chain, decided BEFORE it is executed.
///
/// Classifying first is the point: deciding afterwards is what let a block that
/// loses fork choice write its state, journals and indexes and only then be
/// rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admission {
    /// Extends the current head and wins fork choice. Publishes.
    DirectExtension,
    /// Loses fork choice. Never reaches the canonical publisher.
    SideBranch,
    /// Wins fork choice but does not extend the current head. Needs
    /// ancestor-based whole-branch execution, not the one-block publisher.
    Reorg,
}

/// The run of LATER transactions a proposal cannot carry once one transaction
/// is dropped from it.
///
/// Proposer policy only: it decides which of this proposer's own selected
/// transactions to offer, never what a block means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Run {
    /// Every later transaction FROM this account. An account's transactions
    /// take consecutive account nonces, so the ones behind a dropped
    /// transaction are out of sequence without it.
    Account(sumchain_primitives::Address),
    /// Every later sponsored envelope NAMING this sender.
    ///
    /// A relayed `SendMessage` is a transaction from the relaying account.
    /// Below the messaging fee-and-nonce accounting gate executing it advances
    /// no account nonce — the relay signs every envelope at the account's
    /// committed nonce — so leaving one out changes nothing for the relaying
    /// account's other transactions, which validate against the same nonce
    /// with it or without it; from that gate on it advances the account's
    /// nonce like any other transaction, and leaving it out takes the
    /// account's later transactions too. Either way it belongs to the named
    /// sender's messaging-nonce sequence, which the inclusion policy carries
    /// in order: a later envelope of the same named sender carried without it
    /// would move the sender's committed messaging nonce past it, and from
    /// the envelope verification gate on is refused. From the accounting gate
    /// on, a later envelope relayed by another account is not taken: it is
    /// carried to that refusal, so that its account's queue keeps moving
    /// ([`Run::goes_with`]).
    Envelope(sumchain_primitives::Address),
}

impl Run {
    /// The runs `tx` takes with it when it is dropped from a block in which
    /// the messaging fee-and-nonce accounting gate is open (`accounting`) or
    /// not: a sponsored envelope its named sender's and, from that gate on,
    /// its relaying account's; every other transaction its account's.
    fn of_dropped(tx: &SignedTransaction, accounting: bool) -> Vec<Self> {
        match sumchain_state::mempool::sponsored_envelope_sender(tx) {
            Some(named) if accounting => vec![Run::Envelope(named), Run::Account(tx.sender())],
            Some(named) => vec![Run::Envelope(named)],
            None => vec![Run::Account(tx.sender())],
        }
    }

    /// Whether `tx`, not itself dropped, leaves a proposal with the runs in
    /// `broken`: when its account's run is broken; and, for a sponsored
    /// envelope whose named sender's run is broken, only below the accounting
    /// gate, where leaving it out holds nothing but that sender's sequence.
    ///
    /// From the gate on such an envelope advances its own sponsor's nonce:
    /// left out, it would hold that sponsor's later transactions behind
    /// another sponsor's dropped one. It is carried instead, to the outcome
    /// its envelope nonce meets in the block (from the envelope verification
    /// gate on, a charged refusal: its named sender's earlier envelope is not
    /// in the block), and its sponsor's queue keeps moving.
    ///
    /// A transaction that leaves with a run breaks no run of its own:
    /// propagation never passes from one account's run into another
    /// account's transactions.
    fn goes_with(tx: &SignedTransaction, broken: &HashSet<Run>, accounting: bool) -> bool {
        if broken.contains(&Run::Account(tx.sender())) {
            return true;
        }
        !accounting
            && sumchain_state::mempool::sponsored_envelope_sender(tx)
                .is_some_and(|named| broken.contains(&Run::Envelope(named)))
    }
}

/// Upper bound on how far the ancestor walk may travel.
///
/// An allocation bound, not a consensus rule: `crate::reorg::plan_reorg` walks both branches
/// into memory, and a malformed or hostile branch must not be able to make that
/// unbounded. What actually limits how deep a switch may go is finality, which
/// is checked separately and refuses a walk below the finalized height. This
/// only stops a walk that would never meet.
///
/// Public because it is also the UNDO RETENTION HORIZON. A block within this
/// many of the head can still be named on an abandoned branch, so its journal
/// must still exist: `sumchain_storage::pruner::UNDO_RETENTION_FLOOR` is a copy
/// of this number (the pruner sits below consensus and cannot import it), and
/// `the_pruning_floor_covers_every_reorg_this_engine_will_plan` pins the two
/// together from this side.
pub const MAX_REORG_WALK: u64 = 4_096;

pub struct PoAEngine {
    /// Database
    db: Arc<Database>,
    /// State manager
    state: Arc<StateManager>,
    /// Block executor
    executor: Arc<BlockExecutor>,
    /// Transaction mempool
    mempool: Arc<Mempool>,
    /// Chain parameters
    params: ChainParams,
    /// Genesis validator public keys (fallback when no staking)
    genesis_validators: Vec<[u8; 32]>,
    /// Current active validator set (dynamic, updated at epoch boundaries)
    active_validator_set: RwLock<Option<ValidatorSet>>,
    /// This node's validator key (if validator)
    validator_key: Option<KeyPair>,
    /// Current best block
    best_block: RwLock<Option<Block>>,
    /// The disk budget this node was provisioned for, read once at construction
    /// from its own database. Unbudgeted by default, which is a no-op.
    capacity: sumchain_storage::pruner::CapacityGuard,
    /// Fork choice rule
    fork_choice: LongestChainForkChoice,
    /// Event broadcaster
    event_tx: broadcast::Sender<ConsensusEvent>,
    /// Running flag
    running: RwLock<bool>,
    /// Last finalized block height
    last_finalized_height: RwLock<BlockHeight>,
    /// Last finalized block hash
    last_finalized_hash: RwLock<Hash>,
    /// How many full candidate EXECUTIONS this node has spent PROPOSING —
    /// every `create_block_once` attempt plus every screening pass, whether it
    /// ended in a block or in a refusal. Importing does not touch it.
    ///
    /// The cost this repair is about is measured in executions: `n`
    /// transactions that refuse used to cost `n + 1` of them, and the claim
    /// made by [`Self::screen_selection`] is that they now cost two. That claim
    /// is not observable from a block, a receipt or a log line, so it is
    /// counted here and asserted in
    /// `crates/consensus/tests/proposer_invalid_tx_liveness.rs`. Relaxed
    /// ordering: nothing branches on it.
    proposal_executions: std::sync::atomic::AtomicU64,
    /// Serializes every block execution this engine performs — production
    /// (including its screening pass) and import (including a chain switch's
    /// speculative branch). The executor's contract runtime, beacon slot and
    /// the in-memory head are shared, so two executions interleaving could read
    /// each other's per-candidate state; and a chain switch must not race a
    /// publish on the head it is replacing. It also bounds competing branch
    /// views to one (#269).
    exec_lock: parking_lot::Mutex<()>,
    /// `Some(reason)` once this engine has fail-stopped. Every production and
    /// import is then refused until restart, which reloads the committed
    /// database. See [`ConsensusError::LocalFailStop`].
    halted: RwLock<Option<String>>,
    /// Local bounds on one chain switch (#269). Consensus-neutral.
    branch_limits: RwLock<BranchLimits>,
    /// The dormant G5 validator-set wiring (#351). `None` from [`Self::new`],
    /// the constructor every production path uses; `Some` only from
    /// [`Self::new_with_dormant_membership`], which no production path calls.
    /// With `None` membership is the static genesis list, exactly as before.
    membership: Option<Arc<G5Membership>>,
}

/// Refuse a genesis protocol v1 cannot run: stake-weighted proposer selection,
/// dynamic staking epochs, or a validator set that is empty or lists a validator
/// twice.
///
/// Called by [`PoAEngine::new`], and by the node before it creates its data
/// directory, so a caller that built its `Genesis` with `Genesis::new` (which
/// does not validate) still cannot get an engine that proposes by stake,
/// changes membership at an epoch boundary, or rotates over a bad set. The
/// staking rule is `StakingParams::check_protocol_v1` and the set rule is
/// `proposer::check_validator_set` — the functions `Genesis::validate` uses —
/// so the two checkpoints cannot disagree. Nothing is coerced: an unsafe value
/// is an error, never replaced by a safe one.
pub fn check_protocol_v1(genesis: &Genesis) -> Result<()> {
    if let Some(staking) = &genesis.params.staking {
        staking
            .check_protocol_v1()
            .map_err(|e| ConsensusError::Genesis(e.to_string()))?;
    }
    let validators = genesis
        .validator_pubkeys()
        .map_err(|e| ConsensusError::Genesis(e.to_string()))?;
    sumchain_primitives::proposer::check_validator_set(&validators)
        .map_err(|e| ConsensusError::Genesis(format!("invalid genesis validator set: {e}")))
}

impl PoAEngine {
    /// Create a new PoA consensus engine
    pub fn new(
        db: Arc<Database>,
        state: Arc<StateManager>,
        mempool: Arc<Mempool>,
        genesis: &Genesis,
        validator_key: Option<KeyPair>,
    ) -> Result<Self> {
        Self::construct(db, state, mempool, genesis, validator_key, None)
    }

    /// An engine under the dormant G5 validator-set wiring (#351).
    ///
    /// Test-only in effect: no production path calls it, and
    /// `crates/storage/tests/validator_set_g5.rs` fails if one does. Protocol
    /// v1's refusals still apply first (`staking.epoch_length != 0` among
    /// them); `rules` carries its own epoch length. Then, before the engine
    /// exists, the anchor membership is taken from this database's
    /// ConsensusConfig record (field 0x0003) and the stored validator-set rows
    /// are checked. See [`crate::membership`].
    pub fn new_with_dormant_membership(
        db: Arc<Database>,
        state: Arc<StateManager>,
        mempool: Arc<Mempool>,
        genesis: &Genesis,
        validator_key: Option<KeyPair>,
        rules: DormantMembershipRules,
    ) -> Result<Self> {
        let genesis_validators = genesis
            .validator_pubkeys()
            .map_err(|e| ConsensusError::Genesis(e.to_string()))?;
        check_protocol_v1(genesis)?;
        // Planned maintenance (#248) reads each block's parent state for its
        // proposer rule; the dormant G5 arrival path (`membership.rs`) checks
        // proposers before any parent state exists and has no maintenance
        // rule. The two do not compose yet, so the combination is refused
        // rather than run with one of them silently inexact.
        if genesis.params.validator_maintenance_enabled_from_height.is_some() {
            return Err(ConsensusError::Genesis(
                "planned validator maintenance (#248) and the dormant G5 validator-set wiring \
                 (#351) do not compose yet; refusing the combination"
                    .to_string(),
            ));
        }
        let membership = crate::membership::build(&db, &genesis_validators, rules)?;
        Self::construct(db, state, mempool, genesis, validator_key, Some(membership))
    }

    fn construct(
        db: Arc<Database>,
        state: Arc<StateManager>,
        mempool: Arc<Mempool>,
        genesis: &Genesis,
        validator_key: Option<KeyPair>,
        membership: Option<Arc<G5Membership>>,
    ) -> Result<Self> {
        let genesis_validators = genesis
            .validator_pubkeys()
            .map_err(|e| ConsensusError::Genesis(e.to_string()))?;

        // Checked again here rather than trusted to genesis loading:
        // `Genesis::new` builds a genesis without validating it.
        check_protocol_v1(genesis)?;

        // C5 (dormant): the registry freeze startup comparison, beside the
        // node's other startup checks.
        sumchain_state::registry_ingress::check_registry_freeze_in_db(&db, &genesis.params)
            .map_err(ConsensusError::Genesis)?;
        // Planned maintenance (#248, dormant): maintenance rows with the gate
        // unset are refused, never adopted or ignored.
        sumchain_state::validator_maintenance::refuse_rows_while_dormant(&genesis.params, &db)
            .map_err(|e| ConsensusError::Genesis(e.to_string()))?;
        let executor = BlockExecutor::new(state.clone(), db.clone(), genesis.params.clone());
        let executor = Arc::new(match &membership {
            None => executor,
            Some(m) => executor.with_dormant_membership(m.clone()),
        });
        let (event_tx, _) = broadcast::channel(100);
        let capacity = sumchain_storage::pruner::CapacityGuard::from_db(&db).unwrap_or_else(|e| {
            warn!("unreadable disk budget row ({e}); treating this node as unbudgeted");
            sumchain_storage::pruner::CapacityGuard::unbounded()
        });

        Ok(Self {
            db,
            state,
            executor,
            mempool,
            params: genesis.params.clone(),
            genesis_validators,
            active_validator_set: RwLock::new(None),
            validator_key,
            best_block: RwLock::new(None),
            capacity,
            fork_choice: LongestChainForkChoice,
            event_tx,
            running: RwLock::new(false),
            last_finalized_height: RwLock::new(0),
            last_finalized_hash: RwLock::new(Hash::ZERO),
            proposal_executions: std::sync::atomic::AtomicU64::new(0),
            exec_lock: parking_lot::Mutex::new(()),
            halted: RwLock::new(None),
            branch_limits: RwLock::new(BranchLimits::PRODUCTION),
            membership,
        })
    }

    /// Stop this engine: record why, log it, and return the error every later
    /// production and import will also see. Restart reloads the committed
    /// database, which is the only state this node then trusts.
    fn fail_stop(&self, reason: impl Into<String>) -> ConsensusError {
        let reason = reason.into();
        tracing::error!(%reason, "consensus engine fail-stopped; restart to reload the committed chain");
        let mut halted = self.halted.write();
        if halted.is_none() {
            *halted = Some(reason.clone());
        }
        ConsensusError::LocalFailStop(halted.clone().unwrap_or(reason))
    }

    fn check_not_halted(&self) -> Result<()> {
        match self.halted.read().as_ref() {
            Some(reason) => Err(ConsensusError::LocalFailStop(reason.clone())),
            None => Ok(()),
        }
    }

    /// Why this engine fail-stopped, if it has.
    pub fn halted_reason(&self) -> Option<String> {
        self.halted.read().clone()
    }

    /// Replace the local chain-switch bounds. Test-only: compiled solely under
    /// the `failpoints` feature.
    #[cfg(feature = "failpoints")]
    pub fn set_branch_limits_for_tests(&self, limits: BranchLimits) {
        *self.branch_limits.write() = limits;
    }

    /// Rebuild everything this engine holds in memory from what the database
    /// commits to: the head, the accumulator, and the mempool revalidated
    /// against the committed state. Used after a committed chain switch whose
    /// memory reconciliation did not complete, so stale memory is never what
    /// the node continues from.
    fn reconstruct_memory_from_db(&self) -> Result<()> {
        let latest = BlockStore::new(&self.db).get_latest()?.ok_or_else(|| {
            ConsensusError::InvalidBlock("the committed database names no head".to_string())
        })?;
        self.state
            .set_state_root(crate::reorg::accumulator_of(&latest));
        *self.best_block.write() = Some(latest);
        self.mempool.revalidate(&self.state, self.state.chain_id());
        Ok(())
    }

    /// How many full candidate executions this node has spent PROPOSING.
    ///
    /// See [`Self::proposal_executions`] — the field, not this reader — for why
    /// the number exists. Nothing in the engine reads it; it is the only seam
    /// through which a test can say "that flood cost two executions, not
    /// seventy".
    pub fn proposal_executions(&self) -> u64 {
        self.proposal_executions
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Get the active validator set, computing it if necessary
    fn get_active_validator_set(&self) -> Vec<[u8; 32]> {
        // Check if we have an active set
        if let Some(set) = self.active_validator_set.read().as_ref() {
            return set.pubkeys();
        }

        // Fall back to genesis validators
        self.genesis_validators.clone()
    }

    /// The set that validates block `height` built on the canonical chain:
    /// the proposer's, the screening pass's and the query surface's.
    ///
    /// Without the dormant G5 configuration this is
    /// [`Self::get_active_validator_set`], unchanged. With it, the set is
    /// resolved from committed state for a parent at `height - 1`, or at the
    /// head if that is lower (#351).
    fn validator_set_at(&self, height: BlockHeight) -> Result<Vec<[u8; 32]>> {
        let Some(membership) = &self.membership else {
            return Ok(self.get_active_validator_set());
        };
        let parent = height.saturating_sub(1).min(self.current_height());
        crate::membership::set_on_canonical_ancestry(&self.db, membership, height, parent)
    }

    /// Compute the validator set for a new epoch based on staking state
    pub fn compute_validator_set_for_epoch(&self, epoch: u64, active_from: BlockHeight, proposer_seed: [u8; 32]) -> Result<ValidatorSet> {
        let staking_store = StakingStore::new(&self.db);
        let delegation_store = DelegationStore::new(&self.db);

        // Get all validators from staking
        let all_validators = staking_store.get_all_validators()?;

        // Filter and sort validators
        let min_stake = self.params.staking.as_ref()
            .map(|s| s.min_validator_stake)
            .unwrap_or(0);
        let max_validators = self.params.staking.as_ref()
            .map(|s| s.max_validators)
            .unwrap_or(100) as usize;

        let mut eligible_validators: Vec<ValidatorSetEntry> = all_validators
            .iter()
            .filter(|v| {
                // Must be active and not jailed
                v.status == ValidatorStatus::Active && !v.is_jailed()
            })
            .filter_map(|v| {
                // Get total voting power (self-stake + delegations)
                let delegated = delegation_store
                    .get_total_delegated_to_validator(&v.pubkey)
                    .unwrap_or(0);
                let voting_power = v.stake.saturating_add(delegated);

                // Must meet minimum stake requirement
                if voting_power >= min_stake {
                    Some(ValidatorSetEntry::new(v.pubkey, voting_power, v.commission_bps))
                } else {
                    None
                }
            })
            .collect();

        // Sort by voting power descending
        eligible_validators.sort_by(|a, b| b.voting_power.cmp(&a.voting_power));

        // Take top N validators
        eligible_validators.truncate(max_validators);

        // If no staking validators, use genesis validators
        if eligible_validators.is_empty() {
            eligible_validators = self.genesis_validators
                .iter()
                .map(|pubkey| ValidatorSetEntry::new(*pubkey, 1, 0))
                .collect();
        }

        Ok(ValidatorSet::new(epoch, active_from, eligible_validators, proposer_seed))
    }

    /// Update the validator set if at an epoch boundary
    ///
    /// Inert in protocol v1: the constructor refuses `staking.epoch_length != 0`,
    /// so the early return below is always taken. Kept for the canonical
    /// validator-set history work (#266), which has to replace its direct,
    /// unjournaled write before epochs can be enabled.
    ///
    /// Never under the dormant G5 configuration (#351), whatever
    /// `staking.epoch_length` says. With a configuration, membership comes only
    /// from `vset/` rows written in publication batches; this writer stores a
    /// legacy `validator_sets` row out of band and swaps the in-memory set, and
    /// `check_stored_rows` refuses any legacy row at the next start. So lifting
    /// protocol v1's `epoch_length != 0` refusal can never re-enable it beside
    /// the configuration.
    fn maybe_update_validator_set(&self, height: BlockHeight, block_hash: &Hash) {
        if self.membership.is_some() {
            return;
        }
        let epoch_length = self.params.staking.as_ref()
            .map(|s| s.epoch_length)
            .unwrap_or(0);

        // Skip if epoch transitions are disabled
        if epoch_length == 0 {
            return;
        }

        // Check if this is an epoch boundary
        let is_epoch_boundary = height > 0 && height % epoch_length == 0;
        if !is_epoch_boundary {
            return;
        }

        let new_epoch = height / epoch_length;

        // Use the block hash as the proposer seed for the new epoch
        let proposer_seed: [u8; 32] = *block_hash.as_bytes();

        // Compute new validator set
        match self.compute_validator_set_for_epoch(new_epoch, height, proposer_seed) {
            Ok(new_set) => {
                let validator_count = new_set.len();
                let total_power = new_set.total_voting_power;

                // Store the validator set
                let set_store = ValidatorSetStore::new(&self.db);
                if let Err(e) = set_store.put_validator_set(&new_set) {
                    warn!("Failed to store validator set for epoch {}: {}", new_epoch, e);
                    return;
                }

                // Update active set
                *self.active_validator_set.write() = Some(new_set);

                info!(
                    "Epoch {} started at height {}: {} validators, total voting power {}",
                    new_epoch, height, validator_count, total_power
                );
            }
            Err(e) => {
                warn!("Failed to compute validator set for epoch {}: {}", new_epoch, e);
            }
        }
    }

    /// The protocol v1 proposer for `height`: round robin over the active
    /// validator set, which is the static genesis list in v1.
    ///
    /// The same set `do_import_block` validates against and the same function
    /// `BlockExecutor::validate_header` checks with, so this node proposes
    /// exactly when its peers will accept it. Stake-weighted selection is not
    /// reachable: the constructor refuses it and nothing here reads it.
    ///
    /// The constructor refuses an empty or duplicated set, so the error arm is
    /// unreachable; if it were reached, no key matches the zero key, so the node
    /// proposes nothing rather than guessing.
    fn compute_proposer(&self, height: BlockHeight) -> [u8; 32] {
        let validators = match self.validator_set_at(height) {
            Ok(validators) => validators,
            Err(e) => {
                warn!("no validator set for height {height}: {e}");
                return [0u8; 32];
            }
        };
        // Planned maintenance (#248): the PROJECTED proposer, round robin over
        // the proposer-eligible validators read from the committed (head)
        // state. It is what this node proposes and validates against at
        // `head + 1`, and it is exact up to `head + projection_horizon` (100
        // under the ratified profile; the assumptions are on
        // `sumchain_state::validator_maintenance::projection_horizon`). It is
        // not the consensus-verified proposer of an existing block, which is
        // that block's header key, checked against its own parent state. Below
        // the gate it is round robin over the set, exactly as before.
        let check = match self.proposer_check_at_head(height, &validators) {
            Ok(check) => check,
            Err(e) => {
                warn!("no proposer for height {height}: {e}");
                return [0u8; 32];
            }
        };
        match check.expected(height) {
            Ok(Some(proposer)) => proposer,
            Ok(None) => [0u8; 32],
            Err(e) => {
                warn!("no proposer for height {height}: {e}");
                [0u8; 32]
            }
        }
    }

    /// The planned-maintenance proposer check (#248) for `height` over `set`,
    /// read from the committed state: the post-state of the canonical head.
    fn proposer_check_at_head(
        &self,
        height: BlockHeight,
        set: &[[u8; 32]],
    ) -> Result<sumchain_state::validator_maintenance::ProposerCheck> {
        let db = &self.db;
        let get = |k: &[u8]| -> sumchain_state::Result<Option<Vec<u8>>> {
            Ok(db.get(sumchain_storage::cf::STATE, k)?)
        };
        sumchain_state::validator_maintenance::ProposerCheck::at_parent_state(
            height,
            set,
            &self.params,
            &get,
        )
        .map_err(ConsensusError::State)
    }

    /// Check the stored validator-set history at startup.
    ///
    /// Protocol v1 membership is the static genesis list, so there is nothing
    /// to load: a stored epoch set is refused (below), and so is a store that
    /// cannot be read.
    fn load_active_validator_set(&self) -> Result<()> {
        let set_store = ValidatorSetStore::new(&self.db);

        // A stored epoch set is dynamic membership history. Protocol v1 runs the
        // static genesis set only, and neither adopting that history nor quietly
        // ignoring it is safe: adopting it validates with a set peers may not
        // hold, and ignoring it pretends membership never changed. Refused until
        // canonical validator-set history exists (#266).
        if let Some(current_set) = set_store.get_current_validator_set()? {
            return Err(ConsensusError::Genesis(format!(
                "this database holds a stored validator set for epoch {} ({} validators): dynamic \
                 staking epochs are unavailable until canonical validator-set history exists \
                 (#266), and this node will neither adopt that set nor ignore it",
                current_set.epoch,
                current_set.len()
            )));
        }

        Ok(())
    }

    /// Initialize from genesis
    pub fn init_genesis(&self, genesis: &Genesis) -> Result<Block> {
        info!("Initializing chain from genesis");

        // Initialize state from genesis allocations
        self.state
            .init_from_genesis(genesis)
            .map_err(|e| ConsensusError::State(e))?;

        // Create genesis block
        let genesis_block = genesis
            .create_genesis_block()
            .map_err(|e| ConsensusError::Genesis(e.to_string()))?;

        // Store genesis block
        let block_store = BlockStore::new(&self.db);
        block_store.put(&genesis_block)?;
        block_store.set_latest_hash(&genesis_block.hash())?;
        block_store.set_latest_height(0)?;

        // Set as best block
        *self.best_block.write() = Some(genesis_block.clone());

        info!(
            "Genesis block created: {} (height 0)",
            genesis_block.hash()
        );

        Ok(genesis_block)
    }

    /// Load existing chain state
    pub fn load_chain(&self) -> Result<Option<Block>> {
        let block_store = BlockStore::new(&self.db);

        match block_store.get_latest()? {
            Some(block) => {
                // Membership first, before any in-memory state is restored: a
                // database this binary cannot run under protocol v1 is refused
                // outright, and a row it cannot read is not taken to mean
                // "static".
                //
                // Under the dormant G5 configuration (#351) the stored rows are
                // checked and the set after this head is resolved from committed
                // state first; without one, nothing here is new.
                if let Some(membership) = &self.membership {
                    crate::membership::check_restart(&self.db, membership, block.height())?;
                }
                self.load_active_validator_set()?;

                info!(
                    "Loaded chain at height {} ({})",
                    block.height(),
                    block.hash()
                );
                *self.best_block.write() = Some(block.clone());

                // Restore state root cache from the latest block
                self.state.set_state_root(block.header.state_root);

                // Restore local-depth finality from its record. A record that
                // cannot be read, is half present, is above the head, or does
                // not name the canonical block at its height refuses start. It
                // is the height at or below which this node refuses to
                // reorganize, and reading it as zero would let a restart accept
                // a switch below blocks the node already treated as final.
                match block_store.checked_finality_record() {
                    Ok(Some((finalized_height, finalized_hash))) => {
                        *self.last_finalized_height.write() = finalized_height;
                        *self.last_finalized_hash.write() = finalized_hash;
                        info!(
                            "Restored finality state: height {} finalized",
                            finalized_height
                        );
                    }
                    // Neither key: nothing finalized has been recorded, as on a
                    // chain below its finality depth. Unchanged: finality is
                    // derived again from the head at the next block.
                    Ok(None) => {
                        if block.height() > self.params.finality_depth {
                            warn!(
                                "No local finality record although the head {} is above the \
                                 finality depth {}; nothing is treated as finalized until the \
                                 next block re-derives it",
                                block.height(),
                                self.params.finality_depth
                            );
                        }
                    }
                    Err(e) => {
                        return Err(ConsensusError::Storage(
                            sumchain_storage::StorageError::InvalidData(format!(
                                "refusing to start: {e}. The local finality record is not \
                                 reset to zero, and nothing was changed"
                            )),
                        ));
                    }
                }

                Ok(Some(block))
            }
            None => Ok(None),
        }
    }

    /// Get the current timestamp
    fn current_timestamp() -> Timestamp {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as Timestamp
    }

    /// Advance local-depth finality: a block becomes finalized once
    /// `finality_depth` blocks have been built on top of it.
    ///
    /// The record is persisted FIRST, as one batch holding the new height and
    /// its block's hash together ([`BlockStore::set_finalized`]); memory and the
    /// `BlockFinalized` events follow only once it is written. A write that
    /// fails fail-stops the engine ([`ConsensusError::LocalFailStop`]): the
    /// in-memory finalized height never runs ahead of what the database holds,
    /// and the node does not go on producing or importing as if it had recorded
    /// what it did not. The block that triggered the check is already
    /// committed; restart reloads it with the last record that was written.
    fn check_finality(&self) -> Result<()> {
        let current_height = self.current_height();
        let finality_depth = self.params.finality_depth;
        let last_finalized = *self.last_finalized_height.read();

        // Can't finalize blocks at or below current finalized height
        if current_height <= finality_depth {
            return Ok(());
        }

        // The highest block that can be finalized
        let can_finalize_up_to = current_height - finality_depth;

        // Only process if we have new blocks to finalize
        if can_finalize_up_to <= last_finalized {
            return Ok(());
        }

        // The blocks newly final are those from last_finalized+1 to
        // can_finalize_up_to that have a block on the canonical index; a height
        // without one is skipped, as before. The record names the highest of
        // them, found scanning down so that nothing is held in memory: with no
        // record yet, the range can be the whole chain.
        let block_store = BlockStore::new(&self.db);
        let newly_final = (last_finalized + 1)..=can_finalize_up_to;
        let mut highest = None;
        for h in newly_final.clone().rev() {
            if let Ok(Some(block)) = block_store.get_by_height(h) {
                highest = Some((h, block.hash()));
                break;
            }
        }
        let Some((height, hash)) = highest else {
            return Ok(());
        };

        // Persist finality state to storage, before anything reports it.
        if let Err(e) = self.persist_finality(&block_store, height, &hash) {
            return Err(self.fail_stop(format!(
                "could not persist local finality at height {height} ({e}); the finalized \
                 height stays at {last_finalized}, which is what the database holds"
            )));
        }
        *self.last_finalized_height.write() = height;
        *self.last_finalized_hash.write() = hash;

        // One event per newly final height, in order, streamed: each block is
        // read again here, the same way, rather than kept from the scan above.
        for h in *newly_final.start()..=height {
            if let Ok(Some(block)) = block_store.get_by_height(h) {
                let block_hash = block.hash();
                // Emit finalization event
                let _ = self
                    .event_tx
                    .send(ConsensusEvent::BlockFinalized(block_hash, h));
                debug!("Block {} finalized at height {}", block_hash, h);
            }
        }

        info!(
            "Finality checkpoint: height {} (current: {}, depth: {})",
            can_finalize_up_to, current_height, finality_depth
        );
        Ok(())
    }

    /// Write the finality record, height and hash in one batch.
    fn persist_finality(
        &self,
        block_store: &BlockStore<'_>,
        height: BlockHeight,
        hash: &Hash,
    ) -> sumchain_storage::Result<()> {
        #[cfg(feature = "failpoints")]
        if crate::branch_switch::failpoints::hit(
            crate::branch_switch::failpoints::Failpoint::FinalityWriteFails,
        ) {
            return Err(sumchain_storage::StorageError::InvalidData(
                "injected failure of the finality write".to_string(),
            ));
        }
        block_store.set_finalized(height, hash)
    }

    /// Get the last finalized block height
    pub fn finalized_height(&self) -> BlockHeight {
        *self.last_finalized_height.read()
    }

    /// Get the last finalized block hash
    pub fn finalized_hash(&self) -> Hash {
        *self.last_finalized_hash.read()
    }

    /// Check if a block at a given height is finalized
    pub fn is_finalized(&self, height: BlockHeight) -> bool {
        height <= *self.last_finalized_height.read()
    }

    /// How many UNATTRIBUTED shrinks a proposal may make before it gives up on
    /// fitting and proposes what it has left.
    ///
    /// Unattributed means nobody is at fault: the publication-headroom
    /// truncation, which sheds transactions in proportion to how far over the
    /// budget the block went. That shrink is proportional and therefore
    /// converges geometrically — two or three rounds in every shape observed —
    /// so eight is generous. It is NOT the budget for dropping a named
    /// transaction; see [`Self::MAX_REFUSED_TX_DROPS`], which is separate for
    /// exactly this reason.
    ///
    /// Local to the proposer. Nothing about this number decides whether a block
    /// is VALID — an importing node never reads it — so two proposers holding
    /// different values build different blocks and both are applicable, which
    /// is why it is not a consensus limit and is not folded into the protocol
    /// digest.
    const MAX_BLOCK_FIT_ATTEMPTS: usize = 8;

    /// How many NAMED transactions one proposal may drop before it stops
    /// trying.
    ///
    /// Separate from [`Self::MAX_BLOCK_FIT_ATTEMPTS`], and the separation is a
    /// bug fix rather than tidiness. Each of these drops is attributable
    /// progress — `execute_block` named a specific transaction and it is gone —
    /// whereas the headroom truncation is a guess that converges. Sharing one
    /// budget of eight between them meant NINE transactions that cannot execute
    /// exhausted it, and the proposal that survived still refused: no block,
    /// nothing evicted for the transient ones, the same nine selected first on
    /// the next tick. Nine `min_fee`s, and the halt was back by a side door.
    ///
    /// Sixty-four bounded the proposer's work — every drop costs a full
    /// re-execution, so this is a real CPU budget and not a loop guard — while
    /// making the side door cost sixty-five transactions rather than nine. It
    /// did not CLOSE it: a sustained flood of transactions that refuse
    /// execution cost this proposer up to sixty-four executions a slot, and a
    /// block-time spent executing is its own denial of service.
    ///
    /// EIGHT now, because this loop is no longer how a flood is answered.
    /// [`Self::screen_selection`] runs ONE pass that rolls each refusal back
    /// and carries on, so every offender in a proposal is named by a single
    /// execution and removed together. What reaches this loop afterwards is
    /// what the screening pass got WRONG — a verdict that did not survive
    /// re-execution because the refused transaction left a mark outside the
    /// candidate overlay, or a ceiling crossing that moved once the offenders
    /// were gone — and that is a residue, not a population an attacker can
    /// size. Eight is the same allowance the unattributed shrinks get, and for
    /// the same reason: enough for a correction that converges, not enough to
    /// be worth attacking.
    ///
    /// It is still SEPARATE from [`Self::MAX_BLOCK_FIT_ATTEMPTS`]. Sharing one
    /// budget is the bug this constant was split out to fix, and the screening
    /// pass does not make sharing safe again.
    const MAX_REFUSED_TX_DROPS: usize = 8;

    /// How many logical write-set bytes one proposal's REFUSED transactions may
    /// stage and then roll back before the screening pass stops.
    ///
    /// # Why a refusal has to be charged at all
    ///
    /// A rollback refunds the block ceiling — that is what a rollback is — so
    /// a transaction that stages fifteen megabytes and then fails costs the
    /// block nothing and this proposer a real fraction of its slot. Without a
    /// charge of its own, `MAX_BLOCK_WRITE_SET_BYTES` bounds only the work a
    /// proposal KEEPS, and the work it throws away is free and unlimited. The
    /// screening pass is what makes that reachable in one pass, so the screening
    /// pass is where the meter goes.
    ///
    /// # Why this number
    ///
    /// The same figure as the execution share a proposal may KEEP
    /// ([`Self::PROPOSAL_EXECUTION_SHARE_DIVISOR`]): a proposal may waste at
    /// most as much as it may commit. That makes the total write-set work of
    /// one proposal's screening pass at most twice a block's execution share —
    /// an ordinary block's worth of staging, plus an ordinary block's worth
    /// thrown away — rather than unbounded.
    ///
    /// # Why it is deterministic
    ///
    /// Logical write-set bytes are the overlay's own accounting: key lengths
    /// plus value lengths plus captured pre-images, summed by
    /// `ApplicationOverlay::stage`. Two machines executing the same transaction
    /// against the same state charge the same number. It reads no clock, no
    /// allocator, no thread and no I/O timing — which is the property a
    /// wall-clock deadline could not have offered, and the reason this is a
    /// byte budget rather than a time budget.
    ///
    /// # It is proposer policy even so
    ///
    /// Determinism is required here for a different reason than consensus:
    /// nothing outside this node reads this number. An importing node is handed
    /// a block and applies it or does not. What determinism buys is that a
    /// validator's own behaviour is reproducible — the same mempool and the
    /// same state produce the same proposal, on any machine, so a disagreement
    /// between two nodes running this code is a bug rather than a race.
    const MAX_PROPOSAL_REFUSAL_BYTES: u64 =
        sumchain_state::MAX_BLOCK_WRITE_SET_BYTES / Self::PROPOSAL_EXECUTION_SHARE_DIVISOR;

    /// The share of `MAX_BLOCK_WRITE_SET_BYTES` a proposal's EXECUTION may
    /// claim, leaving the rest for PUBLICATION.
    ///
    /// Half. The ceiling is shared between the two: `publish` stages the block
    /// record, a second copy of every transaction, the receipts, the two index
    /// families, the legacy diffs and the application journal through the same
    /// overlay, and the journal records a PRE-IMAGE per key the block wrote. So
    /// publication is not bounded by the block's size — it grows with the write
    /// set, exactly as execution does.
    ///
    /// An allowance sized by `max_block_bytes` would be wrong by two orders of
    /// magnitude for a block of read-modify-writes, which is why this is a
    /// FRACTION of the ceiling rather than a constant number of bytes.
    /// Measured on this path, an execution charge of about 268 MB reached about
    /// 400 MB at publish — a factor of 1.5 — so reserving half is conservative
    /// against what was observed and is not close to binding on honest traffic:
    /// `crates/state/tests/block_write_set_ceiling.rs` measures a block at the
    /// chain's declared limits charging single-digit megabytes.
    const PROPOSAL_EXECUTION_SHARE_DIVISOR: u64 = 2;

    /// Create a new block.
    ///
    /// # Why a proposer cannot just return the error
    ///
    /// `create_block_once` executes a candidate before signing it, so a
    /// proposer never signs a block its own execution refused. That much was
    /// never the gap. The gap is what happens INSTEAD of a block.
    ///
    /// `Mempool::select_for_block` is non-destructive and ordered by FEE, and
    /// `mempool.remove_batch` is reached only on the success path. So a
    /// transaction that makes the candidate unexecutable is still in the
    /// mempool on the next tick, sorted to the FRONT, and is selected first
    /// again — and again. Not a lost slot: a validator that never produces
    /// another block. It costs one `min_fee` and anyone can pay it.
    ///
    /// So every refusal that names a transaction is ACTED ON here rather than
    /// propagated, and the proposal is retried. Each arm shrinks the candidate
    /// strictly, so the loop terminates whatever the input.
    ///
    /// # Acting on it is not the same as destroying it
    ///
    /// The transactions that reach these arms are four populations, and a
    /// remedy that evicts all of them ends the halt by throwing away honest
    /// traffic:
    ///
    ///   * PERMANENTLY INVALID (`BlockTransactionAborted` with
    ///     [`sumchain_state::TxFailureClass::Permanent`]). Refused on the
    ///     transaction's own contents before any state was read —
    ///     `PolicyAccount { ModifyMembership }` is reachable only through
    ///     `ExecuteProposal`, so a directly submitted one fails at every height
    ///     against every state. Evicted, because evicting it is the only thing
    ///     that ends the halt.
    ///   * TEMPORARILY INELIGIBLE (`BlockTransactionAborted` with
    ///     [`sumchain_state::TxFailureClass::Transient`]). Refused against the
    ///     state it met. An NFT mint naming a collection the NEXT block creates
    ///     is the shape: nothing is wrong with the transaction except when it
    ///     arrived. Dropped from this proposal and LEFT IN THE MEMPOOL.
    ///   * TOO BIG FOR THIS BLOCK (`BlockWriteSetExceeded` at an index above
    ///     zero). It crossed `MAX_BLOCK_WRITE_SET_BYTES` because the
    ///     transactions before it had already spent the budget. At the head of
    ///     an emptier block it fits. The proposal is truncated AT it — the
    ///     prefix is known to execute, because it did — and nothing is evicted.
    ///     Index zero is the one case where no emptier block exists, and that
    ///     one is evicted.
    ///   * NO ROOM TO PUBLISH (`BlockWriteSetPublicationHeadroom`). The block
    ///     executed inside the ceiling but left nothing underneath it for the
    ///     block record, the transaction copies, the receipts, the indexes and
    ///     the pre-image journal. Nobody is at fault; the proposal is truncated
    ///     in proportion to how far over it was. The exception is a proposal
    ///     that has already shrunk to ONE transaction and still does not fit:
    ///     that transaction cannot be published in any block, so it is evicted
    ///     rather than left to empty every future block by sitting at the top
    ///     of the fee order.
    ///
    /// Dropping a transaction mid-proposal also drops every LATER transaction
    /// of the same RUN — see [`Self::drop_with_sender_tail`]. Nonces are
    /// contiguous, and splicing one out of the middle of a sender's run would
    /// hand the rest of that run `InvalidNonce` receipts inside this very
    /// block, and `remove_batch` would then delete them. That would destroy
    /// transactions nothing accused, in the name of a repair whose whole point
    /// is not doing that. A relayed sponsored envelope's run is the sender it
    /// NAMES, not the relaying account: see [`Run`].
    ///
    /// # This is proposer policy, not a consensus rule
    ///
    /// Nothing here changes which blocks are VALID or what any block's state
    /// root is: an importing node is handed a block and applies it or does not,
    /// by rules this function does not touch. What changes is which
    /// transactions THIS proposer puts in the block it builds, which is a
    /// choice every proposer already makes freely (fee order, `max_txs_per_block`,
    /// the fitting loop that preceded this one). So it carries no activation
    /// gate, for the same reason `MAX_BLOCK_FIT_ATTEMPTS` is not in the protocol
    /// digest.
    fn create_block(&self, transactions: Vec<SignedTransaction>) -> Result<Block> {
        self.check_not_halted()?;
        let _exec = self.exec_lock.lock();
        // ── this node's inclusion policy, on whatever was offered ───────────
        //
        // `run_block_producer` offers `select_for_block`'s output, which has
        // already passed it; `propose_block` offers a caller's list, which has
        // not. Applied here as well, so a block this node PRODUCES carries only
        // what its policy admits, whichever way the transactions arrived. Like
        // everything else in this function it is proposer policy: an importer
        // never sees it, and a block built without it is validated and
        // executed exactly as before. See `Mempool::with_inclusion_policy`.
        let transactions = self.mempool.apply_inclusion_policy(transactions);
        // ── block contract gas budget (#279), BEFORE anything executes ──────
        //
        // Unlike the fitting below, this one is a validity rule: an importer
        // refuses a block whose declared contract gas exceeds
        // `max_block_contract_gas` where the metering gate is open. A contract
        // transaction that does not fit is skipped (with its sender's later
        // transactions) and stays in the mempool. Below the gate, or with no
        // budget configured, the selection is returned unchanged.
        let next_height = self
            .best_block
            .read()
            .as_ref()
            .map_or(0, |b| b.height() + 1);
        // Whether a relayed message advances its sponsor's account nonce in
        // this block, for the runs a dropped transaction takes with it. Judged
        // once, at the height of the block being built, for both the
        // screening pass and the fitting loop below.
        let accounting = sumchain_state::MessagingExecutor::fee_nonce_accounting_gate_open(
            &self.params,
            next_height,
        );
        let transactions = sumchain_state::select_within_block_contract_gas(
            &self.params,
            next_height,
            transactions,
        );
        // The loaded-code cap (#279, D8), also a validity rule: the code the
        // block makes a node load, measured in the canonical head's state (the
        // parent of the block being built), must fit the metered schedule's cap.
        // A contract transaction that would push it over is skipped, with its
        // sender's later transactions. No cap below the metering gate.
        let transactions = sumchain_state::select_within_block_loaded_code(
            &self.params,
            next_height,
            transactions,
            |a| sumchain_state::committed_contract_code_len(&self.db, a),
        );
        // C5 registry ingress (dormant, R<A> and the per-block cap): below the
        // registry gate a governance operation 8 or 9 is skipped, and from it
        // a 9th and later are, each with its sender's later transactions; an
        // importer would refuse the block. Skipped ones stay in the mempool.
        let transactions = sumchain_state::registry_ingress::select_registry_ops_for_block(
            &self.params,
            next_height,
            transactions,
        );
        // ── one screening pass, BEFORE the fitting loop ─────────────────────
        //
        // The loop below learns about exactly ONE refusing transaction per
        // execution, because `execute_block` abandons the whole block at the
        // first one. `screen_selection` executes the candidate once for its
        // VERDICTS instead — rolling each refusal back and carrying on — so a
        // proposal carrying `n` of them costs one screening pass plus one real
        // execution rather than `n + 1` executions.
        //
        // Its verdicts are ADVICE. Nothing signed, nothing published, and
        // nothing about block validity: the loop below still executes whatever
        // survives, and still acts on whatever that execution refuses. So a
        // screening verdict that turns out wrong costs a re-execution, never a
        // bad block — which is the whole reason the loop stays behind it rather
        // than being replaced by it.
        let mut candidate_txs = self.screen_selection(transactions, accounting);
        // Two budgets, spent independently: one for shrinks nobody is at fault
        // for, one for drops of a NAMED transaction. See
        // `MAX_REFUSED_TX_DROPS` for what sharing them cost.
        let mut shrinks = 0usize;
        let mut drops = 0usize;
        while shrinks < Self::MAX_BLOCK_FIT_ATTEMPTS && drops < Self::MAX_REFUSED_TX_DROPS {
            let attempt = shrinks + drops;
            match self.create_block_once(candidate_txs.clone()) {
                // ── a transaction that could not be executed at all ──────────
                Err(ConsensusError::State(
                    sumchain_state::StateError::BlockTransactionAborted {
                        tx_index,
                        class,
                        detail,
                    },
                )) if tx_index < candidate_txs.len() => {
                    let offender = candidate_txs[tx_index].hash();
                    match class {
                        sumchain_state::TxFailureClass::Permanent => {
                            warn!(
                                attempt,
                                tx = %offender,
                                index = tx_index,
                                "a selected transaction can never execute, at any height \
                                 against any state; dropping it from the proposal and \
                                 evicting it from the mempool, so the next tick does not \
                                 select it again: {detail}"
                            );
                            // Evicted, not merely skipped. Skipped, it is at the
                            // front of the very next fee-ordered selection and
                            // the halt resumes on the next tick.
                            self.mempool.remove_batch(&[offender]);
                        }
                        sumchain_state::TxFailureClass::Transient => {
                            warn!(
                                attempt,
                                tx = %offender,
                                index = tx_index,
                                "a selected transaction could not execute against THIS \
                                 state; dropping it from the proposal and LEAVING IT in \
                                 the mempool, because a later block may carry it: {detail}"
                            );
                        }
                    }
                    candidate_txs =
                        Self::drop_with_sender_tail(&candidate_txs, tx_index, accounting);
                    drops += 1;
                }

                // ── a transaction took the block past the write-set ceiling ──
                Err(ConsensusError::State(sumchain_state::StateError::BlockWriteSetExceeded {
                    tx_index,
                    detail,
                })) if tx_index < candidate_txs.len() => {
                    let offender = candidate_txs[tx_index].hash();
                    drops += 1;
                    if tx_index == 0 {
                        // Nothing preceded it, so no emptier block exists: this
                        // transaction cannot be carried by any block at all.
                        warn!(
                            attempt,
                            tx = %offender,
                            "the FIRST transaction in this proposal already crosses the \
                             block write-set ceiling, so no block can carry it; dropping \
                             it and evicting it from the mempool: {detail}"
                        );
                        self.mempool.remove_batch(&[offender]);
                        candidate_txs = Self::drop_with_sender_tail(&candidate_txs, 0, accounting);
                    } else {
                        // It crossed because the prefix spent the budget, not
                        // because of anything it did. Truncated AT it, not
                        // spliced around it: the prefix is known to execute,
                        // because it did. Nothing is evicted — at the head of
                        // the next block this transaction fits, and evicting it
                        // would destroy a transaction whose only fault is the
                        // company it was selected with.
                        warn!(
                            attempt,
                            tx = %offender,
                            index = tx_index,
                            "a selected transaction takes THIS block past the write-set \
                             ceiling; truncating the proposal at it. It stays in the \
                             mempool: it fits at the head of an emptier block: {detail}"
                        );
                        candidate_txs.truncate(tx_index);
                    }
                }

                Err(ConsensusError::State(
                    sumchain_state::StateError::BlockWriteSetPublicationHeadroom {
                        charged,
                        budget,
                    },
                )) if !candidate_txs.is_empty() => {
                    // Proportional, not one-at-a-time. A block 145 transactions
                    // over its budget would need 145 full re-executions to walk
                    // down by one, which is a block time spent executing.
                    //
                    // `min(len - 1)` is what guarantees progress, and therefore
                    // termination, when the proportion rounds to no change at
                    // all.
                    let len = candidate_txs.len();
                    let proportional = (len as u64)
                        .saturating_mul(budget)
                        .checked_div(charged.max(1))
                        .unwrap_or(0) as usize;
                    let keep = proportional.min(len - 1);
                    if keep == 0 && len == 1 {
                        // The proposal has shrunk to one transaction and that
                        // transaction still will not fit underneath the
                        // publication budget. No block can publish it, so
                        // leaving it costs more than a slot: it sits at the top
                        // of the fee order and empties EVERY future block while
                        // the smaller transactions behind it never confirm.
                        let offender = candidate_txs[0].hash();
                        warn!(
                            attempt,
                            charged,
                            budget,
                            tx = %offender,
                            "one transaction alone leaves no room to publish beneath the \
                             write-set ceiling, so no block can carry it; evicting it \
                             from the mempool rather than letting it empty every block \
                             behind it"
                        );
                        self.mempool.remove_batch(&[offender]);
                    } else {
                        warn!(
                            attempt,
                            charged,
                            budget,
                            from = len,
                            to = keep,
                            "this block executes inside the write-set ceiling but leaves \
                             no room to publish beneath it; carrying fewer transactions. \
                             Nothing is evicted: no single transaction is at fault"
                        );
                    }
                    candidate_txs.truncate(keep);
                    shrinks += 1;
                }
                other => return other,
            }
        }

        // ── out of budget ───────────────────────────────────────────────────
        //
        // Propose what survived, and if that still refuses, keep halving until
        // something is accepted. An empty proposal always executes, so this
        // reaches a block.
        //
        // This is what makes running out of budget a SHORT BLOCK rather than NO
        // BLOCK, and the difference is the whole subject of this function: a
        // proposer that returns the refusal here stops producing, and on the
        // next tick it selects the same transactions and stops again. The
        // budget above is a bound on WORK; it must not become a bound on
        // liveness.
        loop {
            match self.create_block_once(candidate_txs.clone()) {
                Ok(block) => return Ok(block),
                // Nothing left to shed. An empty proposal that still refuses is
                // not about its transactions at all — a disk budget, a missing
                // parent, not being the proposer — and those belong to the
                // caller.
                Err(e) if candidate_txs.is_empty() => return Err(e),
                Err(e) => {
                    // HALVED, not walked down one at a time. This is the path
                    // taken after the whole fitting budget is already spent, so
                    // what matters is reaching a block in a bounded number of
                    // executions rather than in the fewest dropped
                    // transactions: halving reaches the empty proposal — which
                    // always executes — in about ten steps for a thousand
                    // transactions, where stepping by one would take a thousand
                    // and spend the slot it is trying to save.
                    let keep = candidate_txs.len() / 2;
                    warn!(
                        shrinks,
                        drops,
                        from = candidate_txs.len(),
                        to = keep,
                        "this proposal is still refused after spending its whole \
                         fitting budget; halving it rather than producing no block \
                         at all: {e}"
                    );
                    candidate_txs.truncate(keep);
                }
            }
        }
    }

    /// ONE execution that names every transaction in `transactions` which
    /// cannot execute, and the proposal that survives that verdict.
    ///
    /// # What it costs, and what it replaces
    ///
    /// `execute_block` abandons a block at the FIRST transaction it cannot
    /// execute, so the fitting loop learns one offender per execution and a
    /// proposal carrying `n` of them costs `n + 1`. That is what
    /// [`Self::MAX_REFUSED_TX_DROPS`] used to bound at sixty-four, and
    /// sixty-four executions is a block time an attacker buys for sixty-four
    /// `min_fee`s. `BlockExecutor::screen_proposal` opens a per-transaction
    /// scope for every transaction, rolls each refusal back and carries on, so
    /// ONE pass names all `n`. The flood now costs two executions: this one and
    /// the one that builds the block.
    ///
    /// The clean case pays for it. A proposal nothing is wrong with is screened
    /// and then executed, which is two executions where it used to be one.
    /// Proposal execution is the proposer's own budget — no importer waits on
    /// it — and the alternative is that the pathological case stays unbounded,
    /// so the tick with nothing wrong with it is where the cost is put.
    ///
    /// # It decides nothing about validity
    ///
    /// No block is produced here and nothing is signed: the candidate's
    /// buffered writes are dropped with it. The output is a shorter list of
    /// this proposer's OWN selected transactions, which is a choice every
    /// proposer already makes freely — fee order, `max_txs_per_block`, the
    /// fitting loop. An importing node never sees a screening verdict and no
    /// block's contents depend on one being reproduced, so there is nothing
    /// here to activate at a height.
    ///
    /// # Every way it can decline
    ///
    /// Not a validator, not this height's proposer, no parent on disk, or a
    /// screening pass that itself refused: each returns the selection
    /// UNCHANGED. Those are the fitting loop's to report, with the error the
    /// caller is entitled to, and a screening pass that guessed at them would
    /// be deciding a proposal's fate on a failure that was never about the
    /// proposal.
    ///
    /// `accounting` is whether the block being built is at or above
    /// `messaging_fee_nonce_accounting_enabled_from_height`, judged once by
    /// `create_block` for this pass and its fitting loop alike, so the runs a
    /// refused transaction takes with it are the same in both.
    fn screen_selection(
        &self,
        transactions: Vec<SignedTransaction>,
        accounting: bool,
    ) -> Vec<SignedTransaction> {
        if transactions.is_empty() {
            return transactions;
        }
        #[cfg(feature = "failpoints")]
        if crate::branch_switch::failpoints::hit(
            crate::branch_switch::failpoints::Failpoint::SkipProposalScreening,
        ) {
            return transactions;
        }
        let (draft, height) = match self.draft_block(transactions.clone()) {
            Ok(drafted) => drafted,
            Err(e) => {
                debug!("no screening pass for this proposal: {e}");
                return transactions;
            }
        };
        let active_validators = match self.validator_set_at(height) {
            Ok(validators) => validators,
            Err(e) => {
                debug!("no screening pass for this proposal: {e}");
                return transactions;
            }
        };
        self.proposal_executions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let screening = match self.executor.screen_proposal(
            &draft,
            self.state.state_root(),
            &active_validators,
            Self::MAX_PROPOSAL_REFUSAL_BYTES,
        ) {
            Ok(screening) => screening,
            Err(e) => {
                warn!(
                    height,
                    "the screening pass itself refused this proposal; offering the \
                     selection unchanged and letting the fitting loop act on whatever \
                     the real execution says: {e}"
                );
                return transactions;
            }
        };
        if screening.is_clean() {
            return transactions;
        }

        // Indices below are positions in `transactions`, and stay valid because
        // nothing is spliced until every verdict has been read.
        let len = transactions.len();
        let mut drop_indices: Vec<usize> = Vec::with_capacity(screening.refused().len());
        let mut evict: Vec<Hash> = Vec::new();
        for &(index, class) in screening.refused() {
            if index >= len {
                continue;
            }
            let offender = transactions[index].hash();
            drop_indices.push(index);
            match class {
                sumchain_state::TxFailureClass::Permanent => {
                    warn!(
                        height,
                        tx = %offender,
                        index,
                        "screening: this transaction can never execute, at any height \
                         against any state; dropping it from the proposal and evicting \
                         it from the mempool, so the next tick does not select it again"
                    );
                    // Evicted, not merely skipped. Skipped, it is at the front
                    // of the very next fee-ordered selection and the halt
                    // resumes on the next tick.
                    evict.push(offender);
                }
                sumchain_state::TxFailureClass::Transient => {
                    // QUARANTINED, not destroyed. It failed against the state
                    // it met; a later block may be the state it needs.
                    warn!(
                        height,
                        tx = %offender,
                        index,
                        "screening: this transaction could not execute against THIS \
                         state; dropping it from the proposal and LEAVING IT in the \
                         mempool, because a later block may carry it"
                    );
                }
            }
        }

        // The prefix that may still be offered. A cut is not an accusation
        // against the transaction at it, so nothing here evicts — except the
        // one case where no emptier block exists at all.
        let mut keep_prefix = len;
        if let Some(cut) = screening.charge_cut() {
            // The pass stopped because this proposal's REFUSALS had staged and
            // rolled back more than `MAX_PROPOSAL_REFUSAL_BYTES`. Everything
            // past the cut is unscreened, so it is not offered: an unscreened
            // tail is exactly the population this pass exists to avoid handing
            // to the fitting loop one execution at a time.
            warn!(
                height,
                cut,
                offered = len,
                refusal_bytes = screening.refusal_bytes(),
                "screening: this proposal's refusals spent the whole refusal-byte \
                 budget; offering only the prefix that was actually screened. Nothing \
                 is evicted for it: the tail was never judged"
            );
            keep_prefix = keep_prefix.min(cut);
        }
        if let Some(cut) = screening.ceiling_cut() {
            if cut == 0 {
                // Nothing preceded it, so no emptier block exists: this
                // transaction cannot be carried by any block at all. Same
                // verdict the fitting loop reaches for `BlockWriteSetExceeded`
                // at index zero, for the same reason.
                let offender = transactions[0].hash();
                warn!(
                    height,
                    tx = %offender,
                    "screening: the FIRST transaction in this proposal already crosses \
                     the block write-set ceiling, so no block can carry it; dropping it \
                     and evicting it from the mempool"
                );
                drop_indices.push(0);
                evict.push(offender);
            } else {
                // It crossed because the prefix spent the budget, not because
                // of anything it did. At the head of an emptier block it fits,
                // so it stays in the mempool.
                warn!(
                    height,
                    cut,
                    offered = len,
                    "screening: this proposal crosses the block write-set ceiling; \
                     truncating it at the crossing. Nothing is evicted: the transactions \
                     beyond the cut fit in an emptier block"
                );
                keep_prefix = keep_prefix.min(cut);
            }
        }

        if !evict.is_empty() {
            self.mempool.remove_batch(&evict);
        }
        let survivors =
            Self::drop_all_with_sender_tails(&transactions, &drop_indices, keep_prefix, accounting);
        info!(
            height,
            offered = len,
            refused = screening.refused().len(),
            evicted = evict.len(),
            surviving = survivors.len(),
            refusal_bytes = screening.refusal_bytes(),
            "screened this proposal in ONE execution"
        );
        survivors
    }

    /// The proposal with every transaction named by `drop_indices` removed,
    /// every LATER transaction of each of their RUNS removed with it, and
    /// nothing at or beyond `keep_prefix` offered at all.
    ///
    /// The same rule as [`Self::drop_with_sender_tail`] — read that one for why
    /// a run's tail has to go — applied to every offender at once. At once
    /// because a screening pass names them all together, and re-splicing the
    /// vector once per offender is quadratic in the size of the very flood this
    /// pass exists to answer cheaply.
    ///
    /// `keep_prefix` is applied in the SAME coordinates as `drop_indices`, which
    /// is why both are resolved here rather than by two passes over a vector
    /// that shifts underneath them.
    fn drop_all_with_sender_tails(
        txs: &[SignedTransaction],
        drop_indices: &[usize],
        keep_prefix: usize,
        accounting: bool,
    ) -> Vec<SignedTransaction> {
        let mut dropped = vec![false; txs.len()];
        for &index in drop_indices {
            if index < txs.len() {
                dropped[index] = true;
            }
        }
        // The runs a dropped transaction has broken. Everything after it in
        // such a run goes too (`Run::goes_with`): nonces are contiguous, so a
        // kept transaction behind a dropped one from the same sender takes an
        // `InvalidNonce` receipt in this very block and is then deleted from
        // the mempool by `remove_batch` — a transaction nothing accused,
        // destroyed by the repair meant to stop exactly that.
        let mut broken: HashSet<Run> = HashSet::new();
        let mut kept = Vec::new();
        for (index, tx) in txs.iter().enumerate() {
            if dropped[index] {
                broken.extend(Run::of_dropped(tx, accounting));
            } else if Run::goes_with(tx, &broken, accounting) {
                continue;
            } else if index < keep_prefix {
                kept.push(tx.clone());
            }
        }
        kept
    }

    /// The proposal without the transaction at `index`, and without every LATER
    /// transaction of that transaction's RUN ([`Run`]).
    ///
    /// The offender goes because it is what refused. The run's tail goes
    /// because nonces are contiguous: splice one transaction out of the middle
    /// of a sender's run and every transaction after it in that run fails
    /// `validate_tx` with `InvalidNonce` — which is a RECEIPT, so the block is
    /// built and signed carrying them, and `remove_batch` then deletes them
    /// from the mempool. Transactions nothing accused, destroyed by the repair
    /// meant to stop exactly that.
    ///
    /// Every OTHER run's transactions are kept, which is what makes this a
    /// splice rather than a truncation: the honest traffic behind a poisoned
    /// transaction is carried by THIS block rather than waiting for the next
    /// one. The dropped tail is untouched in the mempool and is selected again
    /// on the next tick. Which later transactions go with the run, and which
    /// sponsored envelope is carried instead, is [`Run::goes_with`].
    ///
    /// `accounting` is whether the messaging fee-and-nonce accounting gate is
    /// open at the block's height ([`Run::of_dropped`]).
    fn drop_with_sender_tail(
        txs: &[SignedTransaction],
        index: usize,
        accounting: bool,
    ) -> Vec<SignedTransaction> {
        let broken: HashSet<Run> = Run::of_dropped(&txs[index], accounting)
            .into_iter()
            .collect();
        let mut kept = txs[..index].to_vec();
        kept.extend(
            txs[index + 1..]
                .iter()
                .filter(|tx| !Run::goes_with(tx, &broken, accounting))
                .cloned(),
        );
        kept
    }

    /// One proposal attempt: build, execute, sign, accept, publish, announce.
    /// The unsigned, unexecuted candidate this node would propose for the next
    /// height, carrying `transactions` in the order given.
    ///
    /// Shared by [`Self::create_block_once`] and the screening pass, so that
    /// what is screened is the block that would be built — same parent, same
    /// height, same proposer. A second copy of this construction would be a
    /// screening pass about a block nobody was going to produce.
    ///
    /// The timestamp is the only thing that differs between a draft made for
    /// screening and the one made a moment later for production, and it differs
    /// by the time the screening took. Nothing in this repair reads it: no
    /// executor arm branches on the block timestamp, and even if one did, the
    /// screening decides only which of this proposer's OWN transactions to
    /// offer. The block that results is then executed and validated by every
    /// importer under rules this function does not touch.
    fn draft_block(&self, transactions: Vec<SignedTransaction>) -> Result<(Block, BlockHeight)> {
        let validator_key = self
            .validator_key
            .as_ref()
            .ok_or(ConsensusError::NotValidator)?;

        let best_block = self
            .best_block
            .read()
            .clone()
            .ok_or(ConsensusError::ParentNotFound)?;

        let height = best_block.height() + 1;

        // Check if we're the proposer
        if !self.is_proposer(height) {
            return Err(ConsensusError::NotProposer);
        }

        // Compute tx root
        let tx_hashes: Vec<Hash> = transactions.iter().map(|tx| tx.hash()).collect();
        let tx_root = Hash::merkle_root(&tx_hashes);

        // Create header (state_root will be set after execution)
        // Guarantee strict timestamp monotonicity: if local clock is behind
        // the parent (e.g. NTP skew), bump to parent_ts + 1 so validation
        // (timestamp > parent) cannot reject our own block.
        let timestamp = std::cmp::max(
            Self::current_timestamp(),
            best_block.header.timestamp.saturating_add(1),
        );
        let header = BlockHeader::new(
            best_block.hash(),
            height,
            timestamp,
            tx_root,
            Hash::ZERO, // Will be updated
            *validator_key.public_key().as_bytes(),
        );

        Ok((Block::new(header, transactions), height))
    }

    fn create_block_once(&self, transactions: Vec<SignedTransaction>) -> Result<Block> {
        let validator_key = self
            .validator_key
            .as_ref()
            .ok_or(ConsensusError::NotValidator)?;

        let (mut block, height) = self.draft_block(transactions)?;

        // ── the disk brake ──────────────────────────────────────────────────
        //
        // This tree ships with pruning DISABLED, so the undo families grow for
        // the life of the database. An operator who records a budget
        // (`sum-node set-disk-budget`) gets a defined behaviour as the database
        // approaches it, instead of discovering the end of the disk inside a
        // `WriteBatch`.
        //
        // Producing is braked; importing is not. Following the chain is not
        // optional and adding to it is, so this is the half that can be given
        // up without the node becoming dishonest. It DELAYS exhaustion rather
        // than preventing it — a node that keeps importing keeps growing — and
        // the operator's actual remedy is more disk or a pruner. Unbudgeted
        // (the default) it is a no-op.
        match self.capacity.assess_db(&self.db) {
            sumchain_storage::pruner::CapacityVerdict::Healthy => {}
            sumchain_storage::pruner::CapacityVerdict::Warn { used, budget } => {
                warn!(
                    used,
                    budget,
                    "database is at {}% of its recorded disk budget; add disk or enable \
                     pruning before it reaches {}%, at which point this node stops \
                     producing blocks",
                    used.saturating_mul(100) / budget.max(1),
                    sumchain_storage::pruner::CAPACITY_STOP_PERCENT,
                );
            }
            sumchain_storage::pruner::CapacityVerdict::StopProducing { used, budget } => {
                return Err(ConsensusError::InvalidBlock(format!(
                    "refusing to produce a block at height {height}: this database uses \
                     {used} byte(s) of a recorded {budget}-byte disk budget, at or above \
                     the {}% stop threshold. Pruning is disabled in this build, so the \
                     undo families grow for the life of the database. Producing is braked \
                     and importing is not, so this delays exhaustion rather than \
                     preventing it: add disk, or enable pruning, or resync. Clear the \
                     budget with `sum-node set-disk-budget --bytes 0` to disable this \
                     brake",
                    sumchain_storage::pruner::CAPACITY_STOP_PERCENT
                )));
            }
        }

        // Execute block to get state root. Authorize validator-quorum actions
        // against the same active set used to select this height's proposer.
        let active_validators = self.validator_set_at(height)?;
        self.proposal_executions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let execution = self
            .executor
            .execute_block(&block, self.state.state_root(), &active_validators)?;
        let state_root = execution.computed_root();
        // The diffs are no longer needed here: the journals they encode were
        // bound to the candidate at execution completion and are written by the
        // publisher, in the same batch as the state they invert.
        let (executed, _state_diff, _contract_diff) = execution.into_parts();

        // ── publication headroom, BEFORE signing ────────────────────────────
        //
        // Executing inside the ceiling is not enough to commit inside it. The
        // ceiling is SHARED with `publish`, which afterwards stages the block
        // record, a second copy of every transaction, the receipts, the sender
        // and recipient indexes, the legacy diffs and the application journal
        // through the same overlay — and the journal records a PRE-IMAGE per
        // key, so for a block of read-modify-writes publication costs a second
        // helping of the same rows.
        //
        // Discovered rather than assumed: a proposal that executed at 268 MB
        // was refused at publish having reached 400 MB. Without this check the
        // failure lands AFTER `sign`, which is the one place a proposer must
        // not fail — the block is signed, nothing is published, and the slot is
        // lost for a reason the proposer could have seen a moment earlier.
        let charged = executed.logical_bytes();
        let budget =
            sumchain_state::MAX_BLOCK_WRITE_SET_BYTES / Self::PROPOSAL_EXECUTION_SHARE_DIVISOR;
        if charged > budget {
            return Err(ConsensusError::State(
                sumchain_state::StateError::BlockWriteSetPublicationHeadroom { charged, budget },
            ));
        }

        // Update state root in header
        block.header.state_root = state_root;

        // Sign the block
        let signing_hash = block.header.signing_hash();
        let signature = sign(signing_hash.as_bytes(), validator_key.private_key());
        block.header.set_signature(*signature.as_bytes());

        // ── accept, then publish, then announce ─────────────────────────────
        //
        // Signing precedes the PUBLISHER, so a signing failure publishes nothing
        // — no block record, no journals, no head. It does NOT precede every
        // persistent write: `execute_block` above already wrote canonical state
        // through the 36 unmigrated sites, and those are not undone by failing
        // here. An earlier version of this comment claimed the stronger
        // property, which is false until the ratchet reaches zero.
        //
        // Publication precedes every in-memory update and every event, so a
        // publication failure announces nothing: a block the network hears about
        // is a block that is durably on disk.
        let accepted = executed.accept_produced(&block).map_err(|e| {
            ConsensusError::InvalidBlock(format!(
                "produced block {} at height {height} rejected: {e}",
                block.hash()
            ))
        })?;
        let accumulator = accepted.accumulator();
        // C5 registry freeze (dormant): bind at the first publish at or above A.
        let accepted = match sumchain_state::registry_ingress::freeze_row_for_publish(
            &self.db,
            &self.params,
            height,
        )? {
            Some(row) => accepted.with_publication_meta(
                sumchain_state::registry_ingress::REGISTRY_FREEZE_META_KEY,
                &row,
            ),
            None => accepted,
        };

        accepted.publish().map_err(|e| {
            ConsensusError::InvalidBlock(format!(
                "publishing produced block {} at height {height} failed: {e}",
                block.hash()
            ))
        })?;

        // ── only after a durable commit ─────────────────────────────────────
        self.state.set_state_root(accumulator);

        // Update best block
        *self.best_block.write() = Some(block.clone());

        // Remove included transactions from mempool
        let tx_hashes: Vec<Hash> = block.transactions.iter().map(|tx| tx.hash()).collect();
        self.mempool.remove_batch(&tx_hashes);
        // The pool's bound on what it holds above a gap: this head's block
        // was counted by the selection that built it, if this node made one.
        self.mempool.at_new_head(height);

        info!(
            "Created block {} at height {} with {} txs",
            block.hash(),
            height,
            block.tx_count()
        );

        // Check if any blocks can be finalized. A failed finality write
        // fail-stops the engine; the block above is committed either way.
        self.check_finality()?;

        // Check if we need to update the validator set (epoch boundary)
        self.maybe_update_validator_set(height, &block.hash());

        Ok(block)
    }

    /// Validate and import a block
    async fn do_import_block(&self, block: Block) -> Result<()> {
        self.check_not_halted()?;
        // Held for the whole import; this function never awaits, so the guard
        // is never held across a suspension point.
        let _exec = self.exec_lock.lock();
        let hash = block.hash();
        let height = block.height();

        // Check if block already exists
        let block_store = BlockStore::new(&self.db);
        if block_store.contains(&hash)? {
            debug!("Block {} already exists", hash);
            return Ok(());
        }

        // Get parent block
        let parent = if height == 0 {
            None
        } else {
            block_store
                .get_by_hash(&block.header.parent_hash)?
                .ok_or(ConsensusError::ParentNotFound)?
                .into()
        };

        // Validate block. Under the dormant G5 configuration (#351) the set is
        // resolved from the canonical ancestry of this block's parent.
        let active_validators = match &self.membership {
            None => self.get_active_validator_set(),
            Some(membership) => crate::membership::set_for_arriving_block(
                &self.db,
                membership,
                &block,
                parent.as_ref(),
                MAX_REORG_WALK,
            )?,
        };
        // Planned maintenance (#248): the proposer rule reads the post-state of
        // the block's parent. The committed state IS that state when the
        // parent is the canonical head; otherwise the parent state does not
        // exist here (a side branch is never executed at arrival, #269), so
        // the check is the exact one below the gate and membership-only from
        // it, and the branch switch checks the block exactly on its own
        // reconstructed parent before it is ever adopted.
        let parent_is_head = match (self.best_block.read().as_ref(), parent.as_ref()) {
            (Some(best), Some(p)) => best.hash() == p.hash(),
            _ => false,
        };
        let proposers = if parent_is_head {
            self.proposer_check_at_head(height, &active_validators)?
        } else {
            sumchain_state::validator_maintenance::ProposerCheck::without_parent_state(
                height,
                &active_validators,
                &self.params,
            )
        };
        self.executor
            .validate_block(&block, parent.as_ref(), &proposers)?;

        // ── classify BEFORE executing ───────────────────────────────────────
        //
        // Fork choice is a decision about the block, not about its execution, so
        // it can be made first — and must be. Deciding afterwards is what let a
        // losing side block write its state, journals and indexes before being
        // rejected.
        let current_best = self.best_block.read().clone();
        let admission = match &current_best {
            None => Admission::DirectExtension,
            Some(best) => {
                if !self.fork_choice.should_switch(best, &block) {
                    Admission::SideBranch
                } else if block.header.parent_hash == best.hash() {
                    Admission::DirectExtension
                } else {
                    Admission::Reorg
                }
            }
        };

        match admission {
            Admission::DirectExtension => {
                let execution = self.executor.execute_block(
                    &block,
                    self.state.state_root(),
                    &active_validators,
                )?;
                let (executed, _state_diff, _contract_diff) = execution.into_parts();

                // Acceptance owns the root comparison AND the historical
                // compatibility window; the cutoff lives inside
                // `accept_imported` so no call site can widen it.
                let accepted = executed.accept_imported(&block).map_err(|e| {
                    ConsensusError::InvalidBlock(format!(
                        "block {hash} at height {height} rejected: {e}"
                    ))
                })?;
                let accumulator = accepted.accumulator();
                // C5 registry freeze (dormant): bind at the first publish at or above A.
                let accepted = match sumchain_state::registry_ingress::freeze_row_for_publish(
                    &self.db,
                    &self.params,
                    height,
                )? {
                    Some(row) => accepted.with_publication_meta(
                        sumchain_state::registry_ingress::REGISTRY_FREEZE_META_KEY,
                        &row,
                    ),
                    None => accepted,
                };

                // One batch: state, block by hash and height, transactions,
                // receipts, both indexes, all journals, latest head.
                accepted.publish().map_err(|e| {
                    ConsensusError::InvalidBlock(format!(
                        "publishing block {hash} at height {height} failed: {e}"
                    ))
                })?;

                // ── only after a durable commit ─────────────────────────────
                self.state.set_state_root(accumulator);
                *self.best_block.write() = Some(block.clone());
                let tx_hashes: Vec<Hash> = block.transactions.iter().map(|tx| tx.hash()).collect();
                self.mempool.remove_batch(&tx_hashes);
                // The pool's bound on what it holds above a gap counts this
                // block, on a node that never proposes as on one that does.
                self.mempool.at_new_head(height);
                let _ = self.event_tx.send(ConsensusEvent::BlockImported(block));
            }

            Admission::SideBranch => {
                // A block that loses fork choice must not reach the canonical
                // publisher: no state, no journals, no height index, no head.
                //
                // Nor is it executed (#269). Its parent is not the canonical
                // head, so executing it here would read the head's state — the
                // wrong state — and its verdict would mean nothing. Its header,
                // proposer, signature, transaction root and size limits were
                // checked above by `validate_block`; its execution is decided
                // only if its branch ever wins fork choice, and then against its
                // own reconstructed parent (see `import_reorg`).
                self.archive_noncanonical(&block)?;
                debug!(
                    "Block {} at height {} lost fork choice; archived without executing \
                     or publishing",
                    hash, height
                );
            }

            Admission::Reorg => {
                self.import_reorg(block, &block_store, &active_validators)?;
            }
        }

        info!("Imported block {} at height {}", hash, height);

        // Check if any blocks can be finalized. A failed finality write
        // fail-stops the engine; the block above is committed either way.
        self.check_finality()?;

        // Check if we need to update the validator set (epoch boundary)
        self.maybe_update_validator_set(height, &hash);

        Ok(())
    }

    /// Retain a block that lost fork choice, without touching canonical state.
    ///
    /// Only branch-safe rows: `BLOCKS[block_hash]` is keyed by the block's own
    /// hash, and `TRANSACTIONS[tx_hash]` by the transaction's, so neither can
    /// overwrite a different branch's row — and a transaction present on both
    /// branches serializes identically, which is checked rather than assumed.
    ///
    /// Deliberately NOT archived: `BLOCK_HEIGHT`, which is keyed by height alone
    /// and would point the canonical height index at an abandoned block;
    /// receipts, keyed by transaction hash but whose contents are branch
    /// -specific, so a side branch's receipt would overwrite the canonical one
    /// for the same transaction; the address indexes, keyed by
    /// `(address, height, tx_index)` with no branch identity; and state,
    /// journals and latest-head metadata, none of which a non-canonical block
    /// may touch at all.
    fn archive_noncanonical(&self, block: &Block) -> Result<()> {
        let block_hash = block.hash();
        let block_store = BlockStore::new(&self.db);
        let tx_store = TxStore::new(&self.db);

        // ── pass 1: preflight, retaining nothing ────────────────────────────
        //
        // Every row is compared against freshly-computed bytes and the bytes are
        // dropped immediately. An earlier version kept the serialized payload of
        // every missing transaction in a `Vec` between the two passes — a second
        // copy of the block's payload, held outside any accounting, which is the
        // same unaccounted duplication removed from the publication path and
        // from the execution subject. Serializing twice is the cost; retaining a
        // block-sized buffer is not.
        //
        // These rows are content-addressed — the key IS the hash of the value —
        // so differing bytes under one key mean a collision or an encoding
        // change, not a legitimate update. Refusing is the only safe answer,
        // and it must happen before anything is written.
        if let Some(existing) = block_store.get_raw(&block_hash)? {
            if existing != block.to_bytes() {
                return Err(ConsensusError::InvalidBlock(format!(
                    "archiving side block {block_hash}: a different block is already \
                     stored under that hash; refusing to overwrite"
                )));
            }
        }
        for tx in &block.transactions {
            let tx_hash = tx.hash();
            if let Some(existing) = tx_store.get_raw(&tx_hash)? {
                if existing != tx.to_bytes() {
                    return Err(ConsensusError::InvalidBlock(format!(
                        "archiving side block {block_hash}: transaction {tx_hash} is \
                         already stored with different bytes; refusing to overwrite"
                    )));
                }
            }
        }

        // ── pass 2: stage everything into one batch ─────────────────────────
        //
        // Rows that already exist are written again rather than skipped. They
        // are content-addressed and pass 1 proved them byte-identical, so the
        // rewrite is a no-op in content — and not tracking which were missing is
        // precisely what lets pass 1 keep nothing.
        let mut batch = self.db.batch();
        batch.put(
            sumchain_storage::db::cf::BLOCKS,
            block_hash.as_bytes(),
            &block.to_bytes(),
        )?;
        for tx in &block.transactions {
            batch.put(
                sumchain_storage::db::cf::TRANSACTIONS,
                tx.hash().as_bytes(),
                &tx.to_bytes(),
            )?;
        }
        batch.commit()?;
        Ok(())
    }

    /// Switch to a branch that wins fork choice but does not extend the head.
    ///
    /// The replacement branch is executed and validated IN FULL against its own
    /// parent state before anything canonical changes, and adopted in ONE batch
    /// (#269). In order:
    ///
    /// 1. Retain the arriving block (content-addressed rows only) so the
    ///    ancestor walk can see it.
    /// 2. [`plan_reorg_within_undo_history`] resolves the fork by hash and
    ///    refuses a gap, a switch below finality, a walk past the engine's
    ///    bound, or a depth this node holds no undo history for. Then
    ///    [`crate::reorg::refuse_certified_crossing`] refuses a switch that
    ///    crosses the certified finalized block (#341), and fail-stops when the
    ///    certified pointer cannot be read. No production path certifies a
    ///    block, so on the databases this binary runs on it refuses nothing.
    /// 3. [`validate_replacement`]: local bounds; every block's header, proposer
    ///    and signature; the fork parent reconstructed exactly from validated
    ///    journals; every block executed on its parent and accepted.
    ///    Nothing is written. A branch that fails is refused with the database,
    ///    the head, the accumulator and the mempool exactly as they were.
    /// 4. [`adoption_batch`] and ONE commit: the unwind, the replacement state,
    ///    every replacement block's publication and the head. The database holds
    ///    the complete old chain or the complete new one, never a shorter chain.
    /// 5. Only after the commit: accumulator, head, mempool, events. If that
    ///    fails, memory is reloaded from the committed database and the engine
    ///    fail-stops rather than continuing from stale memory.
    ///
    /// A local condition — a resource budget, or this node's own undo records —
    /// is a fail-stop, never a rejection: the branch may be valid.
    fn import_reorg(
        &self,
        block: Block,
        block_store: &BlockStore<'_>,
        active_validators: &[[u8; 32]],
    ) -> Result<()> {
        let hash = block.hash();
        let height = block.height();

        // Through `archive_noncanonical`, never `BlockStore::put`: only the
        // content-addressed `BLOCKS` and `TRANSACTIONS` rows, never the height
        // index, so a refused switch leaves the canonical index untouched.
        self.archive_noncanonical(&block)?;

        let old_head = self.best_block.read().clone().ok_or_else(|| {
            ConsensusError::InvalidBlock(
                "classified as a reorg with no current best block; a switch needs something \
                 to switch away from"
                    .to_string(),
            )
        })?;
        let finalized = block_store.get_finalized_height()?.unwrap_or(0);
        // The journal boundary this database establishes, resolved through the
        // same entry point the unwinding paths use.
        let activation = ActivatedJournal::resolve(
            &self.db,
            ActivationSource::from_configured_height(
                self.params.application_journal_enabled_from_height,
            ),
            SubsystemGates {
                compute_pool: self.params.compute_pool_enabled_from_height,
                beacon: self.params.beacon_enabled_from_height,
            },
        )
        .map_err(|e| {
            ConsensusError::InvalidBlock(format!(
                "cannot resolve the application-journal activation boundary: {e}"
            ))
        })?
        .activation();
        let plan = plan_reorg_within_undo_history(
            block_store,
            &old_head,
            &block,
            finalized,
            MAX_REORG_WALK,
            &activation,
        )?;
        // Certified finality, before anything is executed: a switch that
        // crosses the certified block is a verdict on the branch; a pointer this
        // node cannot read is a statement about this node.
        match crate::reorg::refuse_certified_crossing(&self.db, &plan) {
            Ok(()) => {}
            Err(SwitchError::Rejected(r)) => return Err(ConsensusError::InvalidBlock(r)),
            Err(SwitchError::Local(r)) => return Err(self.fail_stop(r)),
        }
        let limits = *self.branch_limits.read();

        // ── validate the whole branch, writing nothing ──────────────────────
        let validated = match validate_replacement(
            &self.db,
            &self.executor,
            &plan,
            &activation,
            active_validators,
            self.membership.as_deref(),
            &limits,
        ) {
            Ok(v) => v,
            Err(SwitchError::Rejected(r)) => return Err(ConsensusError::InvalidBlock(r)),
            Err(SwitchError::Local(r)) => return Err(self.fail_stop(r)),
        };
        #[cfg(feature = "failpoints")]
        crate::branch_switch::failpoints::barrier(
            crate::branch_switch::failpoints::Failpoint::AfterValidation,
        );
        let (batch, report) = match adoption_batch(&self.db, &plan, &validated, &limits) {
            Ok(x) => x,
            Err(SwitchError::Rejected(r)) => return Err(ConsensusError::InvalidBlock(r)),
            Err(SwitchError::Local(r)) => return Err(self.fail_stop(r)),
        };

        // ── the one commit ──────────────────────────────────────────────────
        #[cfg(feature = "failpoints")]
        {
            use crate::branch_switch::failpoints::{hit, Failpoint};
            if hit(Failpoint::BeforeCommit) {
                return Err(ConsensusError::Storage(
                    sumchain_storage::StorageError::InvalidData(
                        "injected database failure before the adoption commit".to_string(),
                    ),
                ));
            }
            if hit(Failpoint::CommitFails) {
                drop(batch);
                return Err(ConsensusError::Storage(
                    sumchain_storage::StorageError::InvalidData(
                        "injected failure of the adoption commit".to_string(),
                    ),
                ));
            }
            if hit(Failpoint::CrashBeforeCommit) {
                drop(batch);
                return Err(self.fail_stop("injected crash immediately before the adoption commit"));
            }
            // Lets a test move the head from outside, as a foreign writer would.
            crate::branch_switch::failpoints::before_head_pin();
        }

        // ── the canonical base the branch was validated against, pinned ────
        //
        // The branch was reconstructed from, and its unwind computed against,
        // `old_head`. The execution lock means nothing in this engine moves the
        // head meanwhile; this check is what proves it at the commit, so a
        // future path that writes the head without the lock cannot make this
        // batch unwind a chain it was not computed for. A moved head is not a
        // verdict on the branch: the switch is refused for retry.
        let head_now = BlockStore::new(&self.db).get_latest_hash()?;
        let memory_head = self.best_block.read().as_ref().map(|b| b.hash());
        if head_now != Some(old_head.hash()) || memory_head != Some(old_head.hash()) {
            return Err(ConsensusError::StaleSwitch(format!(
                "the canonical head moved from {} while the replacement branch ending at {hash} \
                 was being validated (database head {:?}, memory head {:?}); the switch was not \
                 applied and must be re-evaluated against the current head",
                old_head.hash(),
                head_now,
                memory_head
            )));
        }

        #[cfg(feature = "failpoints")]
        crate::branch_switch::failpoints::barrier(
            crate::branch_switch::failpoints::Failpoint::CrashBeforeCommit,
        );
        // A failed commit applies nothing, and nothing in memory has moved yet.
        batch.commit()?;
        #[cfg(feature = "failpoints")]
        crate::branch_switch::failpoints::barrier(
            crate::branch_switch::failpoints::Failpoint::CrashAfterCommit,
        );

        // ── only after a durable commit ─────────────────────────────────────
        #[cfg(feature = "failpoints")]
        if crate::branch_switch::failpoints::hit(
            crate::branch_switch::failpoints::Failpoint::CrashAfterCommit,
        ) {
            return Err(self.fail_stop("injected crash immediately after the adoption commit"));
        }
        self.state.set_state_root(validated.tip_accumulator());
        *self.best_block.write() = Some(block.clone());

        if let Err(e) = self
            .reconcile_mempool_after_switch(&plan)
            .and_then(|()| self.emit_switch_events(&plan, &old_head, &block))
        {
            // The database committed the new chain. Whatever memory holds now is
            // not trusted: reload it from the database, then stop.
            let reloaded = self.reconstruct_memory_from_db();
            return Err(self.fail_stop(format!(
                "a committed chain switch to {hash} could not be reconciled in memory ({e}); \
                 memory {} from the committed database",
                if reloaded.is_ok() {
                    "was reloaded"
                } else {
                    "could NOT be reloaded"
                }
            )));
        }

        for (h, b, computed, header) in &report.legacy_adoptions {
            warn!(
                height = h,
                block = %b,
                computed_root = %computed,
                published_root = %header,
                cutoff = sumchain_storage::candidate::LEGACY_ROOT_COMPATIBILITY_HEIGHT,
                "adopted a replacement block whose computed root does not match its header, \
                 under the historical compatibility allowance; its state is NOT verified"
            );
        }
        warn!(
            depth = plan.depth(),
            adopted = plan.new_branch.len(),
            abandoned = plan.old_branch.len(),
            restored_bytes = validated.restored_bytes(),
            adoption_bytes = report.logical_bytes,
            ancestor = %plan.ancestor_hash,
            old_head = %old_head.hash(),
            new_head = %hash,
            "chain reorganization"
        );
        info!("Reorged to block {} at height {}", hash, height);
        Ok(())
    }

    /// Mempool reconciliation after a COMMITTED chain switch:
    ///
    /// * transactions from abandoned blocks are offered back, in chain order,
    ///   unless the new branch includes them;
    /// * every transaction the new branch includes is removed;
    /// * then everything is revalidated against the new state, which drops an
    ///   abandoned transaction the new branch made invalid (a spent nonce).
    ///
    /// Never called for a refused switch, which leaves the mempool untouched.
    fn reconcile_mempool_after_switch(&self, plan: &crate::reorg::ReorgPlan) -> Result<()> {
        #[cfg(feature = "failpoints")]
        if crate::branch_switch::failpoints::hit(
            crate::branch_switch::failpoints::Failpoint::MempoolReconcile,
        ) {
            return Err(ConsensusError::InvalidBlock(
                "injected mempool reconciliation failure".to_string(),
            ));
        }
        let adopted: std::collections::HashSet<Hash> = plan
            .new_branch
            .iter()
            .flat_map(|b| b.transactions.iter().map(|tx| tx.hash()))
            .collect();
        for abandoned in &plan.old_branch {
            for tx in &abandoned.transactions {
                if !adopted.contains(&tx.hash()) {
                    let _ = self.mempool.add(tx.clone());
                }
            }
        }
        #[cfg(feature = "failpoints")]
        crate::branch_switch::failpoints::barrier(
            crate::branch_switch::failpoints::Failpoint::MidReconcile,
        );
        let mut included: Vec<Hash> = adopted.into_iter().collect();
        included.sort();
        self.mempool.remove_batch(&included);
        self.mempool.revalidate(&self.state, self.state.chain_id());
        // The pool's bound on what it holds above a gap counts the switch
        // once, at its new head, over the reconciled pool.
        if let Some(tip) = plan.new_branch.last() {
            self.mempool.at_new_head(tip.height());
        }
        Ok(())
    }

    /// Canonical events for a committed switch. Best-effort delivery (a channel
    /// with no subscriber is not a failure), but emitted only after the commit
    /// and the memory update.
    fn emit_switch_events(
        &self,
        plan: &crate::reorg::ReorgPlan,
        old_head: &Block,
        tip: &Block,
    ) -> Result<()> {
        #[cfg(feature = "failpoints")]
        if crate::branch_switch::failpoints::hit(
            crate::branch_switch::failpoints::Failpoint::EventEmission,
        ) {
            return Err(ConsensusError::InvalidBlock(
                "injected event emission failure".to_string(),
            ));
        }
        let _ = self.event_tx.send(ConsensusEvent::Reorg {
            old_head: old_head.hash(),
            new_head: tip.hash(),
            depth: plan.depth(),
        });
        let _ = self
            .event_tx
            .send(ConsensusEvent::BlockImported(tip.clone()));
        Ok(())
    }

    /// Run the block production loop (for validators)
    pub async fn run_block_producer(&self) {
        if self.validator_key.is_none() {
            debug!("Not a validator, skipping block production");
            return;
        }

        // Wait for network mesh to form before starting block production
        // This gives peers time to connect and subscribe to topics
        debug!("Waiting for network mesh to form...");
        tokio::time::sleep(Duration::from_secs(5)).await;

        let block_time = Duration::from_millis(self.params.block_time_ms);
        let mut interval = interval(block_time);

        info!("Block producer started with {}ms block time", self.params.block_time_ms);

        while *self.running.read() {
            interval.tick().await;

            let height = self.current_height() + 1;
            let is_our_turn = self.is_proposer(height);

            debug!("Block tick: height={}, is_proposer={}", height, is_our_turn);

            if is_our_turn {
                info!("Our turn to propose block {}", height);

                // Select transactions from mempool
                let txs = self
                    .mempool
                    .select_for_block(self.params.max_txs_per_block as usize);

                match self.create_block(txs) {
                    Ok(block) => {
                        let hash = block.hash();
                        // Block is already stored and best_block updated in create_block
                        // Just emit the event and broadcast
                        let _ = self.event_tx.send(ConsensusEvent::BlockProduced(block));
                        info!("Produced block {} at height {}", hash, height);
                    }
                    Err(e) => {
                        warn!("Failed to create block: {}", e);
                    }
                }
            }
        }
    }
}

impl ConsensusQuery for PoAEngine {
    fn is_validator(&self) -> bool {
        self.validator_key.is_some()
    }

    fn current_height(&self) -> BlockHeight {
        self.best_block
            .read()
            .as_ref()
            .map(|b| b.height())
            .unwrap_or(0)
    }

    fn validators(&self) -> Vec<[u8; 32]> {
        if self.membership.is_none() {
            return self.get_active_validator_set();
        }
        let next = self.current_height().saturating_add(1);
        self.validator_set_at(next).unwrap_or_else(|e| {
            warn!("no validator set for height {next}: {e}");
            Vec::new()
        })
    }

    fn get_proposer(&self, height: BlockHeight) -> [u8; 32] {
        self.compute_proposer(height)
    }

    fn finalized_height(&self) -> BlockHeight {
        PoAEngine::finalized_height(self)
    }

    fn finalized_hash(&self) -> Hash {
        PoAEngine::finalized_hash(self)
    }

    fn is_finalized(&self, height: BlockHeight) -> bool {
        PoAEngine::is_finalized(self, height)
    }

    fn finality_depth(&self) -> u64 {
        self.params.finality_depth
    }

    /// `check_finality` is the local-depth rule: it finalizes every block at
    /// or below `own head - finality_depth`, with no votes and no certificate.
    fn finality_mechanism(&self) -> FinalityMechanism {
        FinalityMechanism::LocalDepth
    }
}

#[async_trait]
impl ConsensusEngine for PoAEngine {
    async fn start(&self) -> Result<()> {
        *self.running.write() = true;
        info!("PoA consensus engine started");
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        *self.running.write() = false;
        info!("PoA consensus engine stopped");
        Ok(())
    }

    fn best_block_hash(&self) -> Hash {
        self.best_block
            .read()
            .as_ref()
            .map(|b| b.hash())
            .unwrap_or(Hash::ZERO)
    }

    async fn import_block(&self, block: Block) -> Result<()> {
        self.do_import_block(block).await
    }

    async fn propose_block(&self, transactions: Vec<SignedTransaction>) -> Result<Block> {
        self.create_block(transactions)
    }

    fn is_proposer(&self, height: BlockHeight) -> bool {
        let Some(key) = &self.validator_key else {
            return false;
        };

        let expected_proposer = self.get_proposer(height);
        *key.public_key().as_bytes() == expected_proposer
    }

    fn subscribe(&self) -> broadcast::Receiver<ConsensusEvent> {
        self.event_tx.subscribe()
    }

    fn get_block_by_height(&self, height: BlockHeight) -> Option<Block> {
        let block_store = BlockStore::new(&self.db);
        block_store.get_by_height(height).ok().flatten()
    }

    fn load_chain(&self) -> Result<Option<Block>> {
        PoAEngine::load_chain(self)
    }

    fn init_genesis(&self, genesis: &Genesis) -> Result<()> {
        PoAEngine::init_genesis(self, genesis)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumchain_state::MempoolConfig;
    use std::collections::HashMap;
    use tempfile::TempDir;

    fn setup() -> (Arc<Database>, Arc<StateManager>, Arc<Mempool>, Genesis, [u8; 32], TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());

        let validator = KeyPair::generate();
        let validator_key_bytes = *validator.private_key().as_bytes();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1_000_000)]),
            ChainParams::default(),
        );

        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));

        (db, state, mempool, genesis, validator_key_bytes, dir)
    }

    #[tokio::test]
    async fn test_init_genesis() {
        let (db, state, mempool, genesis, validator_key, _dir) = setup();

        let engine = PoAEngine::new(
            db.clone(),
            state.clone(),
            mempool,
            &genesis,
            Some(KeyPair::from_bytes(validator_key)),
        )
        .unwrap();

        let genesis_block = engine.init_genesis(&genesis).unwrap();

        assert_eq!(genesis_block.height(), 0);
        assert!(genesis_block.header.parent_hash.is_zero());
        assert_eq!(engine.current_height(), 0);
    }

    /// F361-4 (#351): the legacy epoch writer never runs beside the dormant G5
    /// configuration. The staking epoch length is set on the engine directly,
    /// as if protocol v1's `epoch_length != 0` refusal had been lifted. Without
    /// a configuration the same call writes a legacy `validator_sets` row and
    /// swaps the in-memory set (the control); with one it writes nothing.
    #[tokio::test]
    async fn the_legacy_epoch_writer_never_runs_beside_the_g5_configuration() {
        fn lifted(mut engine: PoAEngine) -> PoAEngine {
            engine.params.staking = Some(sumchain_primitives::StakingParams {
                epoch_length: 10,
                ..Default::default()
            });
            engine
        }
        fn legacy_rows(db: &Database) -> usize {
            db.iter_checked_from(sumchain_storage::cf::VALIDATOR_SETS, None)
                .unwrap()
                .count()
        }

        // Control: no configuration, so the legacy writer acts at a boundary.
        let (db, state, mempool, genesis, key, _dir) = setup();
        let engine = lifted(
            PoAEngine::new(
                db.clone(),
                state,
                mempool,
                &genesis,
                Some(KeyPair::from_bytes(key)),
            )
            .unwrap(),
        );
        engine.maybe_update_validator_set(10, &Hash::ZERO);
        assert_eq!(legacy_rows(&db), 1, "the control: the legacy writer ran");
        assert!(engine.active_validator_set.read().is_some());

        // With a configuration: nothing at any boundary.
        let (db, state, mempool, genesis, key, _dir2) = setup();
        let mut engine = lifted(
            PoAEngine::new(
                db.clone(),
                state,
                mempool,
                &genesis,
                Some(KeyPair::from_bytes(key)),
            )
            .unwrap(),
        );
        engine.membership = Some(crate::membership::test_configuration(
            genesis.validator_pubkeys().unwrap(),
            10,
        ));
        for height in [10, 20, 30, 100] {
            engine.maybe_update_validator_set(height, &Hash::ZERO);
        }
        assert_eq!(
            legacy_rows(&db),
            0,
            "no legacy row beside the configuration"
        );
        assert!(engine.active_validator_set.read().is_none());
    }

    #[tokio::test]
    async fn test_is_proposer() {
        let (db, state, mempool, genesis, validator_key, _dir) = setup();

        let engine = PoAEngine::new(db, state, mempool, &genesis, Some(KeyPair::from_bytes(validator_key))).unwrap();

        // With single validator, always our turn
        assert!(engine.is_proposer(0));
        assert!(engine.is_proposer(1));
        assert!(engine.is_proposer(100));
    }

    #[tokio::test]
    async fn test_create_block() {
        let (db, state, mempool, genesis, validator_key, _dir) = setup();

        let engine = PoAEngine::new(
            db.clone(),
            state.clone(),
            mempool,
            &genesis,
            Some(KeyPair::from_bytes(validator_key)),
        )
        .unwrap();

        engine.init_genesis(&genesis).unwrap();

        let block = engine.create_block(vec![]).unwrap();

        assert_eq!(block.height(), 1);
        assert!(block.transactions.is_empty());
    }

    // ── which later transactions leave a proposal with a dropped one ─────────

    /// A sponsored `SendMessage` relayed by `relay`, naming `named`. Only the
    /// shape matters here: nothing is executed or verified.
    fn envelope(relay: &KeyPair, named: &KeyPair, nonce: u64) -> SignedTransaction {
        let m = sumchain_primitives::SponsoredMessage {
            message_data: vec![nonce as u8],
            recipient_hash: [7u8; 32],
            signature: [0u8; 64],
            sender_pubkey: *named.public_key().as_bytes(),
            nonce,
            expiry: u64::MAX,
            koppa_amount: None,
        };
        let tx = sumchain_primitives::TransactionV2 {
            chain_id: 1,
            from: relay.address(),
            fee: 1_000_000,
            // The relay signs every envelope at its committed account nonce.
            nonce: 0,
            payload: sumchain_primitives::TxPayload::Messaging(
                sumchain_primitives::MessagingTxData {
                    operation: sumchain_primitives::MessagingOperation::SendMessage,
                    data: bincode::serialize(&m).unwrap(),
                },
            ),
        };
        let sig = sign(tx.signing_hash().as_bytes(), relay.private_key());
        SignedTransaction::new_v2(tx, *sig.as_bytes(), *relay.public_key().as_bytes())
    }

    fn transfer(from: &KeyPair, nonce: u64) -> SignedTransaction {
        let to = KeyPair::from_bytes([9u8; 32]).address();
        let tx = sumchain_primitives::Transaction::new(1, from.address(), to, 1, 10, nonce);
        let sig = sign(tx.signing_hash().as_bytes(), from.private_key());
        SignedTransaction::new(tx, *sig.as_bytes(), *from.public_key().as_bytes())
    }

    fn ids(txs: &[SignedTransaction]) -> Vec<Hash> {
        txs.iter().map(|t| t.hash()).collect()
    }

    /// Both drop paths, the fitting loop's and the screening pass's, on one
    /// offender, below the accounting gate.
    fn both(txs: &[SignedTransaction], index: usize) -> Vec<Hash> {
        both_at(txs, index, false)
    }

    /// [`both`], with the accounting gate open or not.
    fn both_at(txs: &[SignedTransaction], index: usize, accounting: bool) -> Vec<Hash> {
        let one = ids(&PoAEngine::drop_with_sender_tail(txs, index, accounting));
        let all = ids(&PoAEngine::drop_all_with_sender_tails(
            txs,
            &[index],
            txs.len(),
            accounting,
        ));
        assert_eq!(one, all, "the two drop paths agree");
        one
    }

    /// A dropped envelope takes the later envelopes naming the SAME sender and
    /// nothing else: not the other senders' envelopes through the same relay,
    /// and not the relay's own transactions.
    #[test]
    fn a_dropped_envelope_takes_only_its_named_senders_later_envelopes() {
        let (relay, a, b) = (
            KeyPair::from_bytes([1u8; 32]),
            KeyPair::from_bytes([2u8; 32]),
            KeyPair::from_bytes([3u8; 32]),
        );
        let txs = vec![
            envelope(&relay, &a, 0),
            envelope(&relay, &b, 0),
            envelope(&relay, &a, 1),
            envelope(&relay, &b, 1),
            transfer(&relay, 0),
        ];
        assert_eq!(
            both(&txs, 0),
            ids(&[txs[1].clone(), txs[3].clone(), txs[4].clone()])
        );
        // What precedes the dropped envelope is never touched.
        assert_eq!(
            both(&txs, 1),
            ids(&[txs[0].clone(), txs[2].clone(), txs[4].clone()])
        );
    }

    /// A dropped transaction that is NOT an envelope keeps the account rule:
    /// every later transaction from its sender goes, envelopes it relays
    /// included.
    #[test]
    fn a_dropped_relay_transaction_still_takes_the_relays_later_transactions() {
        let (relay, a, other) = (
            KeyPair::from_bytes([1u8; 32]),
            KeyPair::from_bytes([2u8; 32]),
            KeyPair::from_bytes([4u8; 32]),
        );
        let txs = vec![
            transfer(&relay, 0),
            envelope(&relay, &a, 0),
            transfer(&other, 0),
            transfer(&relay, 1),
        ];
        assert_eq!(both(&txs, 0), ids(&[txs[2].clone()]));
    }

    /// An ordinary sender's run is unchanged: its later nonces go with it, the
    /// other sender's stay, and `keep_prefix` still cuts.
    #[test]
    fn an_ordinary_senders_run_is_unchanged() {
        let (x, y) = (
            KeyPair::from_bytes([5u8; 32]),
            KeyPair::from_bytes([6u8; 32]),
        );
        let txs = vec![
            transfer(&x, 0),
            transfer(&y, 0),
            transfer(&x, 1),
            transfer(&x, 2),
            transfer(&y, 1),
        ];
        assert_eq!(both(&txs, 0), ids(&[txs[1].clone(), txs[4].clone()]));
        assert_eq!(
            both(&txs, 2),
            ids(&[txs[0].clone(), txs[1].clone(), txs[4].clone()])
        );
        assert_eq!(
            ids(&PoAEngine::drop_all_with_sender_tails(&txs, &[2], 2, false)),
            ids(&[txs[0].clone(), txs[1].clone()])
        );
    }

    /// Several offenders at once, of both kinds: each takes its own run.
    #[test]
    fn several_offenders_each_take_their_own_run() {
        let (relay, a, b, c, x) = (
            KeyPair::from_bytes([1u8; 32]),
            KeyPair::from_bytes([2u8; 32]),
            KeyPair::from_bytes([3u8; 32]),
            KeyPair::from_bytes([8u8; 32]),
            KeyPair::from_bytes([5u8; 32]),
        );
        let txs = vec![
            envelope(&relay, &a, 0),
            transfer(&x, 0),
            envelope(&relay, &b, 0),
            envelope(&relay, &a, 1),
            transfer(&x, 1),
            envelope(&relay, &c, 0),
            envelope(&relay, &b, 1),
        ];
        assert_eq!(
            ids(&PoAEngine::drop_all_with_sender_tails(
                &txs,
                &[0, 1],
                txs.len(),
                false
            )),
            ids(&[txs[2].clone(), txs[5].clone(), txs[6].clone()])
        );
    }

    /// From the messaging fee-and-nonce accounting gate on, a relayed envelope
    /// advances its relaying account's nonce, so a dropped one also takes the
    /// relay's later transactions. It takes nothing of another account: the
    /// second relay's envelope for `b`, whose envelope 0 left with the relay,
    /// is carried (to its refusal, out of `b`'s sequence) rather than held
    /// with the second relay's queue behind it. Below the gate a dropped
    /// envelope takes only its named sender's later envelopes.
    #[test]
    fn from_the_accounting_gate_a_dropped_envelope_takes_its_relays_later_transactions() {
        let (relay, a, b, other) = (
            KeyPair::from_bytes([1u8; 32]),
            KeyPair::from_bytes([2u8; 32]),
            KeyPair::from_bytes([3u8; 32]),
            KeyPair::from_bytes([4u8; 32]),
        );
        let second_relay = KeyPair::from_bytes([7u8; 32]);
        let txs = vec![
            envelope(&relay, &a, 0),
            envelope(&relay, &b, 0),
            transfer(&other, 0),
            envelope(&second_relay, &b, 1),
            transfer(&relay, 1),
        ];
        assert_eq!(
            both_at(&txs, 0, false),
            ids(&[
                txs[1].clone(),
                txs[2].clone(),
                txs[3].clone(),
                txs[4].clone()
            ])
        );
        assert_eq!(
            both_at(&txs, 0, true),
            ids(&[txs[2].clone(), txs[3].clone()])
        );
    }

    /// A dropped envelope's named sender's later envelope, relayed by another
    /// account: below the accounting gate it leaves (main's rule; it holds
    /// nothing of that account there), and the other relay's transfer stays;
    /// from the gate it is carried (to its refusal, out of the sender's
    /// sequence), so that the other relay's transfer, which it would
    /// otherwise strand behind a missing nonce, executes.
    #[test]
    fn another_relays_envelope_for_a_dropped_envelopes_sender_is_carried_from_the_gate() {
        let (relay, a, second_relay) = (
            KeyPair::from_bytes([1u8; 32]),
            KeyPair::from_bytes([2u8; 32]),
            KeyPair::from_bytes([7u8; 32]),
        );
        let txs = vec![
            envelope(&relay, &a, 0),
            envelope(&second_relay, &a, 1),
            transfer(&second_relay, 1),
            envelope(&relay, &a, 2),
        ];
        assert_eq!(both_at(&txs, 0, false), ids(&[txs[2].clone()]));
        assert_eq!(
            both_at(&txs, 0, true),
            ids(&[txs[1].clone(), txs[2].clone()])
        );
    }

    /// A transaction that leaves with a run breaks no run of its own, so a
    /// dropped run never takes another account's transactions: the relay's
    /// envelope behind a dropped relay transaction leaves with the relay's
    /// run, and its named sender's later envelope, carried by another relay,
    /// stays, with that relay's later transfer. Below the accounting gate that
    /// is main's rule; from the gate the second relay's queue is not held
    /// behind the first relay's refusal.
    #[test]
    fn a_dropped_run_never_takes_another_accounts_transactions() {
        let (relay, a, second_relay) = (
            KeyPair::from_bytes([1u8; 32]),
            KeyPair::from_bytes([2u8; 32]),
            KeyPair::from_bytes([7u8; 32]),
        );
        let txs = vec![
            transfer(&relay, 0),
            envelope(&relay, &a, 0),
            envelope(&second_relay, &a, 1),
            transfer(&second_relay, 1),
        ];
        assert_eq!(
            both_at(&txs, 0, false),
            ids(&[txs[2].clone(), txs[3].clone()])
        );
        assert_eq!(
            both_at(&txs, 0, true),
            ids(&[txs[2].clone(), txs[3].clone()])
        );
    }

    /// `Run::of_dropped` as it stands on main (`144784704f`): one run.
    fn main_of_dropped(tx: &SignedTransaction) -> Run {
        match sumchain_state::mempool::sponsored_envelope_sender(tx) {
            Some(named) => Run::Envelope(named),
            None => Run::Account(tx.sender()),
        }
    }

    /// `Run::memberships` as it stands on main.
    fn main_memberships(tx: &SignedTransaction) -> Vec<Run> {
        std::iter::once(Run::Account(tx.sender()))
            .chain(sumchain_state::mempool::sponsored_envelope_sender(tx).map(Run::Envelope))
            .collect()
    }

    /// `drop_all_with_sender_tails` as it stands on main, verbatim but for
    /// the two helpers above.
    fn main_drop_all_with_sender_tails(
        txs: &[SignedTransaction],
        drop_indices: &[usize],
        keep_prefix: usize,
    ) -> Vec<SignedTransaction> {
        let mut dropped = vec![false; txs.len()];
        let mut earliest: std::collections::HashMap<Run, usize> = std::collections::HashMap::new();
        for &index in drop_indices {
            if index >= txs.len() {
                continue;
            }
            dropped[index] = true;
            earliest
                .entry(main_of_dropped(&txs[index]))
                .and_modify(|first| *first = (*first).min(index))
                .or_insert(index);
        }
        txs.iter()
            .enumerate()
            .filter(|(index, tx)| {
                *index < keep_prefix
                    && !dropped[*index]
                    && main_memberships(tx)
                        .iter()
                        .all(|run| earliest.get(run).is_none_or(|first| *index < *first))
            })
            .map(|(_, tx)| tx.clone())
            .collect()
    }

    /// `drop_with_sender_tail` as it stands on main, verbatim but for the
    /// helpers above.
    fn main_drop_with_sender_tail(
        txs: &[SignedTransaction],
        index: usize,
    ) -> Vec<SignedTransaction> {
        let run = main_of_dropped(&txs[index]);
        txs.iter()
            .enumerate()
            .filter(|(i, tx)| {
                *i < index || (*i > index && !main_memberships(tx).iter().any(|r| *r == run))
            })
            .map(|(_, tx)| tx.clone())
            .collect()
    }

    /// Every ordered choice of `k` of `0..n`.
    fn arrangements(n: usize, k: usize) -> Vec<Vec<usize>> {
        if k == 0 {
            return vec![Vec::new()];
        }
        let mut out = Vec::new();
        for shorter in arrangements(n, k - 1) {
            for i in 0..n {
                if !shorter.contains(&i) {
                    let mut longer = shorter.clone();
                    longer.push(i);
                    out.push(longer);
                }
            }
        }
        out
    }

    /// Every arrangement of five of seven transactions (two relays' envelopes
    /// for two senders, a transfer from each relay and from a third account),
    /// every set of one or two offenders, and three cuts.
    ///
    /// - Below the accounting gate both drop paths keep exactly what main's
    ///   keep.
    /// - From the gate a transaction leaves only when it is refused itself or
    ///   follows a refused transaction of its own account: nothing of another
    ///   account ever leaves with it.
    #[test]
    fn below_the_accounting_gate_the_drop_paths_are_mains_and_from_it_no_run_crosses_accounts() {
        let (r1, r2, a, b, x) = (
            KeyPair::from_bytes([1u8; 32]),
            KeyPair::from_bytes([7u8; 32]),
            KeyPair::from_bytes([2u8; 32]),
            KeyPair::from_bytes([3u8; 32]),
            KeyPair::from_bytes([5u8; 32]),
        );
        let pool = vec![
            envelope(&r1, &a, 0),
            envelope(&r1, &b, 0),
            envelope(&r2, &a, 1),
            envelope(&r2, &b, 1),
            transfer(&r1, 0),
            transfer(&r2, 0),
            transfer(&x, 0),
        ];
        let mut offender_sets: Vec<Vec<usize>> = (0..5).map(|i| vec![i]).collect();
        for i in 0..5 {
            for j in i + 1..5 {
                offender_sets.push(vec![i, j]);
            }
        }
        let mut checked = 0usize;
        for arrangement in arrangements(pool.len(), 5) {
            let txs: Vec<SignedTransaction> =
                arrangement.iter().map(|&i| pool[i].clone()).collect();
            for index in 0..txs.len() {
                assert_eq!(
                    ids(&PoAEngine::drop_with_sender_tail(&txs, index, false)),
                    ids(&main_drop_with_sender_tail(&txs, index)),
                    "{arrangement:?}, offender {index}"
                );
                let expected: Vec<Hash> = txs
                    .iter()
                    .enumerate()
                    .filter(|(i, tx)| {
                        *i < index || (*i > index && tx.sender() != txs[index].sender())
                    })
                    .map(|(_, tx)| tx.hash())
                    .collect();
                assert_eq!(
                    ids(&PoAEngine::drop_with_sender_tail(&txs, index, true)),
                    expected,
                    "{arrangement:?}, offender {index}, at the gate"
                );
                checked += 2;
            }
            for offenders in &offender_sets {
                for keep_prefix in [txs.len(), 3, 1] {
                    assert_eq!(
                        ids(&PoAEngine::drop_all_with_sender_tails(
                            &txs,
                            offenders,
                            keep_prefix,
                            false
                        )),
                        ids(&main_drop_all_with_sender_tails(
                            &txs,
                            offenders,
                            keep_prefix
                        )),
                        "{arrangement:?}, offenders {offenders:?}, keep {keep_prefix}"
                    );
                    let kept: Vec<Hash> = ids(&PoAEngine::drop_all_with_sender_tails(
                        &txs,
                        offenders,
                        keep_prefix,
                        true,
                    ));
                    let expected: Vec<Hash> = txs
                        .iter()
                        .enumerate()
                        .filter(|(i, tx)| {
                            *i < keep_prefix
                                && !offenders
                                    .iter()
                                    .any(|&o| o <= *i && txs[o].sender() == tx.sender())
                        })
                        .map(|(_, tx)| tx.hash())
                        .collect();
                    assert_eq!(
                        kept, expected,
                        "{arrangement:?}, offenders {offenders:?}, keep {keep_prefix}, at the gate"
                    );
                    checked += 2;
                }
            }
        }
        assert_eq!(checked, 2520 * (5 * 2 + 15 * 3 * 2));
    }
}
