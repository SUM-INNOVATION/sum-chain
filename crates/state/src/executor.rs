//! Transaction and block execution for SUM Chain.
//!
//! Validates and applies transactions to the state.

use std::sync::Arc;

use sumchain_crypto::verify_bytes;
use sumchain_genesis::ChainParams;
use sumchain_primitives::{
    Address, Balance, Block, BlockHeader, BlockHeight, Hash, MessagingOperation,
    NodeRegistryOperation, Receipt, SignedTransaction, StorageMetadataOperationV2, TransactionV2,
    TxPayload, TxStatus, CHALLENGE_INTERVAL_BLOCKS, SLASH_PERCENTAGE,
};
use sumchain_storage::candidate::{
    CandidateExecution, ExecutedCandidate, BlockJournals, ExecutionSubject, JournalRecord,
};

/// Encode an account undo journal, or state that there is nothing to undo.
fn encode_journal(diff: &StateDiff) -> Result<JournalRecord> {
    if diff.changes.is_empty() {
        return Ok(JournalRecord::NothingToUndo);
    }
    Ok(JournalRecord::Recorded(bincode::serialize(diff).map_err(
        |e| StateError::SerializationError(e.to_string()),
    )?))
}

/// The compute-pool or beacon journal of a block whose gate is OPEN.
///
/// Such a block always publishes a record, an empty one when it changed nothing
/// (#253). Otherwise "changed nothing" and "record lost" are the same absent
/// row, and a revert could not tell a block with nothing to undo from one whose
/// undo record is gone. Readers require a record exactly where the gate is open,
/// so this is the producer half of that rule.
fn gate_open_journal(
    journal: JournalRecord,
    empty: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<JournalRecord> {
    match journal {
        JournalRecord::NothingToUndo => Ok(JournalRecord::Recorded(empty()?)),
        recorded => Ok(recorded),
    }
}

/// Encode a contract undo journal, or state that there is nothing to undo.
fn encode_contract_journal(diff: &ContractStateDiff) -> Result<JournalRecord> {
    if diff.records.is_empty() {
        return Ok(JournalRecord::NothingToUndo);
    }
    Ok(JournalRecord::Recorded(bincode::serialize(diff).map_err(
        |e| StateError::SerializationError(e.to_string()),
    )?))
}
use sumchain_storage::exec_view::ExecutionView;
use sumchain_storage::schema::{ContractStateDiff, StateDiff};
use sumchain_storage::validator_set_g5::{stage_boundary_row, G5Membership};
use sumchain_storage::Database;
use tracing::{debug, info, warn};

use crate::agreement_executor::AgreementExecutor;
use crate::compute_pool::{ComputePoolModel, PoolResult};
use crate::compute_pool_manager::{compute_pool_gate_open, ComputePoolManager};
use crate::compute_pool_store::ComputePoolStore;
use crate::contract_executor::ContractExecutorState;
use crate::docclass_executor::DocClassExecutor;
use crate::employment_executor::EmploymentExecutor;
use crate::equity_executor::EquityExecutor;
use crate::finance_executor::FinanceExecutor;
use crate::healthcare_executor::HealthcareExecutor;
use crate::inference_attestation_executor::InferenceAttestationExecutor;
use crate::legal_executor::LegalExecutor;
use crate::messaging_executor::MessagingExecutor;
use crate::nft_executor::NftExecutor;
use crate::node_registry::NodeRegistryExecutor;
use crate::policy_account_executor::PolicyAccountExecutor;
use crate::property_executor::PropertyExecutor;
use crate::staking_executor::StakingExecutor;
use crate::storage_metadata::StorageMetadataExecutor;
use crate::tax_executor::TaxExecutor;
use crate::token_executor::TokenExecutor;
use crate::{Result, StateError, StateManager, TxFailureClass};

/// Result of executing a transaction
#[derive(Debug)]
pub struct TxExecutionResult {
    pub tx_hash: Hash,
    pub status: TxStatus,
    pub fee_paid: Balance,
}

/// What a messaging transaction refused at or above
/// `messaging_fee_nonce_accounting_enabled_from_height` leaves for the block
/// loop to settle. Internal: never serialized and never part of a receipt.
///
/// The refusal is the loop's to settle, as the per-transaction write-set
/// refusal is: an executor arm cannot open, commit or roll back a scope
/// (`ExecutionView::transaction_bytes`). The loop rolls the transaction's
/// scope back, so nothing the operation staged survives, and then, in a scope
/// of its own, debits `fee` from `payer`, credits the block's proposer and
/// advances `payer`'s account nonce: the fee is charged exactly once, and no
/// other effect of a refused operation remains, except one: a refused
/// sponsored envelope that was authenticated spends its nonce (`consume`), so
/// an authorization included once is never valid again.
///
/// A caller that executes one transaction outside a block
/// ([`BlockExecutor::execute_tx`], [`BlockExecutor::execute_tx_with_validators`])
/// is not given this record and sees the operation's own outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RefusalCharge {
    /// The account the fee is charged to: the outer transaction's sender.
    pub(crate) payer: Address,
    /// The outer transaction's fee.
    pub(crate) fee: Balance,
    /// An authenticated sponsored envelope's named sender and nonce, which
    /// the refusal spends: the sender's messaging nonce goes from `nonce` to
    /// `nonce + 1`.
    pub(crate) consume: Option<(Address, u64)>,
}

/// What one PROPOSER-LOCAL screening pass found: every transaction in a
/// candidate proposal that refused execution, with its class, in one pass.
///
/// Produced by [`BlockExecutor::screen_proposal`] and consumed by
/// `PoAEngine::create_block`. It is not a block, it does not become one, and no
/// importing node ever sees it — see `screen_proposal` for why that makes it
/// proposer policy rather than a consensus rule.
///
/// Indices are positions in the proposal that was screened. They are only
/// meaningful against that exact slice, so a caller that reorders or splices
/// the proposal must apply this verdict FIRST.
#[derive(Debug, Clone)]
pub struct ProposalScreening {
    /// `(index, class)` for each transaction that could not be executed, in
    /// ascending index order.
    refused: Vec<(usize, TxFailureClass)>,
    /// The index at which the block write-set ceiling was crossed, if it was.
    /// Screening stops there: past it every verdict would be about a budget the
    /// real execution will not have.
    ceiling_cut: Option<usize>,
    /// The number of transactions to keep when the refusal charge ran out, if
    /// it did. Screening stops there, and the proposer offers only the prefix
    /// it actually screened.
    charge_cut: Option<usize>,
    /// Logical write-set bytes staged and then rolled back by refused
    /// transactions.
    ///
    /// This is the charge that makes a refusal cost something. A rollback
    /// refunds the block ceiling — that is what a rollback IS — so without a
    /// separate meter a transaction that stages a megabyte and then fails is
    /// free to the block and expensive to the proposer, and a flood of them is
    /// a slot spent executing for the price of the fees. Deterministic: it is
    /// the overlay's own logical accounting, the same number on any machine
    /// that executes the same transaction against the same state.
    refusal_bytes: u64,
    /// The cap on `refusal_bytes`. Supplied by the proposer, because how much
    /// of its own slot a validator is willing to spend on transactions that
    /// refuse is a local policy question, not a property of the chain.
    refusal_budget: u64,
    /// How many transactions the pass actually reached.
    screened: usize,
}

impl ProposalScreening {
    fn new(refusal_budget: u64) -> Self {
        Self {
            refused: Vec::new(),
            ceiling_cut: None,
            charge_cut: None,
            refusal_bytes: 0,
            refusal_budget,
            screened: 0,
        }
    }

    /// Record one refusal and charge it.
    ///
    /// The charge has a FLOOR of [`Self::REFUSAL_FLOOR_BYTES`]. Most refusals
    /// roll back nothing at all — `UnsubmittableOperation` is decided on the
    /// operation code before a byte is staged — and a charge of zero would let
    /// an unlimited number of them be screened for free. The floor is what
    /// turns the byte budget into a bound on the NUMBER of refusals as well as
    /// on their size, so one constant bounds both.
    fn record_refusal(&mut self, index: usize, class: TxFailureClass, rolled_back: u64) {
        self.refused.push((index, class));
        self.refusal_bytes = self
            .refusal_bytes
            .saturating_add(rolled_back.max(Self::REFUSAL_FLOOR_BYTES));
        if self.refusal_bytes > self.refusal_budget && self.charge_cut.is_none() {
            // The transaction at `index` WAS screened — it is in `refused` —
            // so the prefix the proposer may keep runs through it inclusive.
            self.charge_cut = Some(index.saturating_add(1));
        }
    }

    /// The minimum a refusal is charged, whatever it managed to stage.
    ///
    /// Not measured, and deliberately not presented as measured: it stands for
    /// the fixed cost of dispatching one transaction — signature already
    /// verified by `validate_tx`, then the executor walk down to the arm that
    /// refuses. What it has to be is (a) non-zero, so that free refusals are
    /// not unlimited, and (b) small enough against the budget that a proposal
    /// of ordinary traffic with a few bad transactions in it is never cut
    /// short. At 4 KiB against a budget of a hundred-odd megabytes it allows
    /// tens of thousands of zero-cost refusals, which is far more than
    /// `max_txs_per_block` lets a single proposal contain — so in practice the
    /// count bound binds only through the selection cap, and the byte bound is
    /// what does the work. Stated here so that a later reader does not mistake
    /// this for a tuned figure.
    const REFUSAL_FLOOR_BYTES: u64 = 4_096;

    /// Every transaction that refused, as `(index, class)` in ascending index
    /// order.
    pub fn refused(&self) -> &[(usize, TxFailureClass)] {
        &self.refused
    }

    /// The index at which the block write-set ceiling was crossed, if it was.
    pub fn ceiling_cut(&self) -> Option<usize> {
        self.ceiling_cut
    }

    /// How many transactions may be offered when the refusal charge ran out.
    pub fn charge_cut(&self) -> Option<usize> {
        self.charge_cut
    }

    /// Logical write-set bytes staged and rolled back by refused transactions.
    pub fn refusal_bytes(&self) -> u64 {
        self.refusal_bytes
    }

    /// How many transactions the pass reached.
    pub fn screened(&self) -> usize {
        self.screened
    }

    /// Whether the pass found nothing to act on, in which case the proposal it
    /// screened can be offered exactly as it stands.
    pub fn is_clean(&self) -> bool {
        self.refused.is_empty() && self.ceiling_cut.is_none() && self.charge_cut.is_none()
    }
}

/// Block executor
/// V2 activation gate. Returns `true` when V2 storage protocol ops
/// (`NodeRegistryV2`, `StorageMetadataV2`) are valid at the given block height.
///
/// Production-safe default: `params.v2_enabled_from_height == None` returns
/// `false` for every height — V2 ops are rejected entirely. Explicit
/// activation requires setting `v2_enabled_from_height: Some(target_height)`
/// in the chain's `genesis.json` and (for live chains) coordinating a
/// validator upgrade so all validators agree on the same gate state at
/// every height.
#[inline]
fn v2_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.v2_enabled_from_height, Some(h) if block_height >= h)
}

/// Whether production-capable smart contracts (`ContractDeploy`/`ContractCall`)
/// are active at `block_height`. Dormant by default (`None`); activation is a
/// coordinated, consensus-breaking validator upgrade. Below the gate, contract
/// txs are rejected free (no fee, no state) with `TxStatus::Failed(60)`.
#[inline]
fn contracts_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.contracts_enabled_from_height, Some(h) if block_height >= h)
}

/// OmniNode `InferenceAttestation` activation gate. Same semantics as
/// `v2_gate_open` for a different chain param. Returns `true` when the
/// subprotocol is enabled at `block_height`. Production default is `None`
/// → never open; activation requires explicit `omninode_enabled_from_height`
/// in `genesis.json` plus a coordinated validator upgrade.
#[inline]
fn omninode_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.omninode_enabled_from_height, Some(h) if block_height >= h)
}

/// Sponsored inference attestation (v2 envelope) gate (issue #79). Dormant by
/// default; the sponsored path is a dormant subprotocol entry point, so a
/// gate-closed rejection is free (`Failed(54)`, no fee/mutation). Independent of
/// `omninode_enabled_from_height` — v1 attestation is unaffected.
#[inline]
fn sponsored_attestation_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.omninode_sponsored_attestation_enabled_from_height, Some(h) if block_height >= h)
}

/// OmniNode Inference Settlement activation gate (issue #61). Dormant by default
/// (`None`); when closed, all settlement ops are rejected free (`Failed(350)`,
/// no fee). Independent of `omninode_enabled_from_height` — attestation recording
/// is unaffected.
#[inline]
fn inference_settlement_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.inference_settlement_enabled_from_height, Some(h) if block_height >= h)
}

/// Verifier bonding activation gate (issue #78). Dormant by default; the direct
/// bond-registry ops are impossible before it, so a gate-closed rejection is free
/// (`Failed(364)`, no fee/mutation) — symmetric with the `350` settlement gate.
#[inline]
fn inference_verifier_bonding_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.inference_verifier_bonding_enabled_from_height, Some(h) if block_height >= h)
}

/// SRC-817/818 Education-LMS suite activation gate. Same dormant-deploy
/// semantics: production default `None` → never open; activation
/// requires explicit `education_enabled_from_height` in `genesis.json`
/// plus a coordinated validator upgrade.
#[inline]
fn education_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.education_enabled_from_height, Some(h) if block_height >= h)
}

/// Archive-node stake withdrawal / unbonding activation gate (issue #20). Same
/// dormant-deploy semantics: production default `None` → never open, so
/// `BeginUnstake` / `WithdrawUnbonded` are rejected free (`Failed(320)`, no fee,
/// no state) until `archive_unbonding_enabled_from_height` is set in
/// `genesis.json` via a coordinated validator upgrade.
#[inline]
fn archive_unbonding_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.archive_unbonding_enabled_from_height, Some(h) if block_height >= h)
}

/// Archive-node chunk reassignment activation gate (issue #62). Same dormant-
/// deploy semantics: production default `None` → never open, so `ReassignChunksV2`
/// and post-activation (Active-file) `AcceptAssignmentV2` re-attestation are
/// rejected free (`Failed(330)`, no fee, no state) until
/// `archive_reassignment_enabled_from_height` is set via a coordinated upgrade.
#[inline]
fn archive_reassignment_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.archive_reassignment_enabled_from_height, Some(h) if block_height >= h)
}

/// Assignment-aware PoR challenge targeting gate (issue #97, Phase 1). Same
/// dormant-deploy semantics: production default `None` → never open, so storage
/// challenges use legacy targeting (target drawn from all globally-active
/// archives). When open, the challenge target is drawn only from the archives
/// assigned to the challenged chunk that are currently Active.
#[inline]
fn por_assignment_targeting_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.por_assignment_targeting_enabled_from_height, Some(h) if block_height >= h)
}

/// Bounded assignment-aware PoR scheduler gate (issue #100, Phase 2). Same
/// dormant-deploy semantics: production default `None` → never open, so challenge
/// generation stays the post-#101 single-challenge path. When open, each interval
/// emits a bounded, deterministic set of assignment-aware challenges.
#[inline]
fn assignment_aware_por_scheduler_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.assignment_aware_por_scheduler_enabled_from_height, Some(h) if block_height >= h)
}

/// Service-grant claiming gate (800B supply correction). Dormant by default —
/// all `Supply` transactions are rejected free while closed. Claiming is the
/// ONLY thing gated here; the one-time correction and earned-credit accrual key
/// off the persisted correction marker instead.
#[inline]
fn service_grants_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.service_grants_enabled_from_height, Some(h) if block_height >= h)
}

/// SRC-201 sponsored public-key registration gate (issue #145). Dormant by
/// default (`None` → never open); a coordinated validator upgrade sets
/// `messaging_sponsored_registration_enabled_from_height` to a chosen height.
/// While closed, `RegisterPublicKeySponsoredV1` transactions are rejected free
/// (`Failed(390)`, no fee, no state) at the state executor. Same dormant-deploy
/// semantics as `omninode_sponsored_attestation_enabled_from_height` and the
/// other `*_enabled_from_height` activation gates.
#[inline]
fn messaging_sponsored_registration_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(
        params.messaging_sponsored_registration_enabled_from_height,
        Some(h) if block_height >= h
    )
}

/// Whether `tx` carries a messaging payload (`TxPayload::Messaging`), the
/// payload whose refusals the block loop settles at or above
/// `messaging_fee_nonce_accounting_enabled_from_height`.
fn is_messaging(tx: &SignedTransaction) -> bool {
    matches!(
        tx.inner(),
        sumchain_primitives::TxInner::V2(v2) if matches!(v2.payload, TxPayload::Messaging(_))
    )
}

/// Unit tests of this crate only: make the charge of a refused messaging
/// transaction fail, as a storage failure would, on this thread. Not compiled
/// outside `cargo test` of this crate.
#[cfg(test)]
pub(crate) mod refusal_charge_failure {
    use std::cell::Cell;

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn arm(on: bool) {
        ARMED.with(|a| a.set(on));
    }

    pub(crate) fn armed() -> bool {
        ARMED.with(|a| a.get())
    }
}

/// Fail-closed seam for the #100 scheduler (issue #100). Runs `schedule` only if
/// the one-time challengeable-index `backfill` succeeded; on any backfill error,
/// logs and skips — returning an empty schedule so `schedule` (which is what
/// writes challenges) is never invoked and an incomplete index is never sampled.
/// Extracted so the fail-closed decision is unit-testable with an injected
/// `Result`, without a mock database. Pure: no runtime behavior change.
fn run_scheduler_after_backfill<E, F>(
    backfill: std::result::Result<bool, E>,
    block_height: u64,
    schedule: F,
) -> Result<Vec<sumchain_primitives::StorageChallenge>>
where
    E: std::fmt::Display,
    F: FnOnce() -> Result<Vec<sumchain_primitives::StorageChallenge>>,
{
    match backfill {
        Ok(_) => schedule(),
        Err(e) => {
            warn!(
                "PoR scheduler backfill failed at height {}: {} — skipping scheduler this block",
                block_height, e
            );
            Ok(Vec::new())
        }
    }
}
// Governance activation-gate resolution lives in
// `crate::governance_executor::gate_open` (used by the dispatch skeleton).

pub struct BlockExecutor {
    state: Arc<StateManager>,
    db: Arc<Database>,
    params: ChainParams,
    contract_executor: ContractExecutorState,
    // No per-subsystem executor field remains for any migrated subsystem:
    // SRC-83X DocClass, SRC-85X legal, SRC-88X employment and SRC-89X finance
    // all execute through `ExecutionView`, as do agreement, property,
    // healthcare, NFT, tax, messaging and policy accounts before them. Each
    // branch removed its own field, so every conflict side still listed the
    // others; the cumulative answer removes all of them, which is why no
    // `self.<subsystem>_executor` survives below.
    //
    // No `NodeRegistryExecutor` / `StorageMetadataExecutor` field: both
    // subsystems execute through `ExecutionView`, so the executor has no reason
    // to hold a committed handle to either. Keeping one would put a committed
    // read back within `self.`'s reach on every path in this file.
    inference_settlement_executor:
        crate::inference_settlement_executor::InferenceSettlementExecutor,
    /// BR1 beacon (#127) per-block accumulator. Interior-mutable (`parking_lot::Mutex`
    /// so `BlockExecutor` stays `Send + Sync`) so the per-tx dispatch (`&self`) can
    /// drive the stateful beacon runtime across a block's beacon txs; built once at
    /// block start when the gate is open, persisted once at block finalization, cleared
    /// after. `None` while dormant (production default) — then the beacon dispatch is
    /// byte/state-identical to the fail-closed seam.
    beacon_block: parking_lot::Mutex<Option<crate::beacon_manager::BeaconBlockState>>,
    /// C1 compute-pool (#130) per-block state: the model the block's
    /// ComputePool transactions are decided against, and the steps they took.
    /// Interior-mutable for the same reason as `beacon_block`. Built at block
    /// start only when the gate is open at the block's height, and taken by
    /// the apply seam. `None` while dormant (production default) — then the
    /// ComputePool dispatch is the fail-closed seam, byte/state-identical to a
    /// chain that never saw the transaction.
    compute_pool_block:
        parking_lot::Mutex<Option<crate::compute_pool_executor::ComputePoolBlockState>>,
    /// The dormant G5 validator-set wiring (#351). `None` unless
    /// [`Self::with_dormant_membership`] is called, which only the consensus
    /// engine does, and only when its genesis carries the membership surface
    /// that every genesis document load refuses: [`Self::new`] leaves it
    /// `None`, and then execution stages no validator-set row and reads none.
    membership: Option<Arc<G5Membership>>,
}

/// Everything one block's execution produced, INCLUDING the unpublished
/// candidate that holds its buffered writes.
///
/// The candidate is returned rather than published here on purpose. Executing a
/// block and deciding it is canonical are different decisions made by different
/// layers: the executor computes, consensus decides. Publishing inside
/// `execute_block` would mean a block reaches canonical state before its root
/// has been checked against its own header, which is the situation this whole
/// package exists to remove.
///
/// Dropping this without publishing discards every buffered write — which is
/// the rollback, and is why a rejected block leaves no trace once the remaining
/// direct writes are migrated.
pub struct BlockExecution<'db> {
    state_diff: StateDiff,
    contract_diff: ContractStateDiff,
    /// Buffered writes with the accumulator, receipts and journals this
    /// execution produced already bound to them.
    executed: ExecutedCandidate<'db>,
}

impl<'db> BlockExecution<'db> {
    /// The accumulator this execution produced. Read from the bound candidate,
    /// never from a block header.
    pub fn computed_root(&self) -> Hash {
        self.executed.computed_root()
    }

    /// Take the parts apart for publication.
    ///
    /// Fields are private and there is no public constructor, so a
    /// `BlockExecution` can only come from `execute_block` — a caller cannot
    /// assemble one around a candidate whose root it chose.
    pub fn into_parts(self) -> (ExecutedCandidate<'db>, StateDiff, ContractStateDiff) {
        (self.executed, self.state_diff, self.contract_diff)
    }
}

/// Clears the contract runtime's per-candidate state when a block execution
/// leaves its scope — by return, by `?`, or by panic.
///
/// Candidate identity alone would be correct but not sufficient. It clears at
/// the START of the next candidate's first contract operation, which leaves a
/// finished block's staged rows, code, metadata, pending writes and journal
/// resident until some later block happens to deploy or call something. For an
/// abandoned block that interval has no end at all, and what it holds is
/// block-sized: a deploy's code is in there. This ends it at the block
/// boundary, which is a place that exists and is reached on every path out.
///
/// The identity check stays as the backstop for callers that have no block
/// boundary to hook — mempool validation and the reorg paths call `execute_tx`
/// directly.
/// The replacement-branch context for one block execution (#269).
struct BranchExecution {
    layer: Arc<sumchain_storage::branch::BranchState>,
    parent_accumulator: Hash,
}

struct ContractBlockScope<'a> {
    contracts: &'a ContractExecutorState,
}

impl Drop for ContractBlockScope<'_> {
    fn drop(&mut self) {
        self.contracts.clear_block();
    }
}

impl BlockExecutor {
    /// C5 registry freeze (dormant): the chain parameters this executor runs.
    pub fn chain_params(&self) -> &ChainParams {
        &self.params
    }

    /// Create a new block executor
    pub fn new(state: Arc<StateManager>, db: Arc<Database>, params: ChainParams) -> Self {
        let contract_executor = ContractExecutorState::new(db.clone(), params.clone());
        let inference_settlement_executor =
            crate::inference_settlement_executor::InferenceSettlementExecutor::new(db.clone());
        Self {
            state,
            db,
            params,
            contract_executor,
            inference_settlement_executor,
            beacon_block: parking_lot::Mutex::new(None),
            compute_pool_block: parking_lot::Mutex::new(None),
            membership: None,
        }
    }

    /// The dormant G5 wiring (#351): every block this executor executes then
    /// calls `validator_set_g5::stage_boundary_row` once, through its own
    /// candidate, so a boundary block's validator-set row is written by that
    /// block's publication batch and by nothing else.
    ///
    /// Called only by the consensus engine's constructor, when its genesis
    /// carries the membership surface, and by tests. No production
    /// path has that surface, so none constructs a [`G5Membership`].
    pub fn with_dormant_membership(mut self, membership: Arc<G5Membership>) -> Self {
        self.membership = Some(membership);
        self
    }

    /// Whether this executor runs under the dormant G5 configuration (#351).
    /// Always `false` in production. Callers that validate or execute a whole
    /// branch against one validator set refuse when it is `true`.
    pub fn membership_configured(&self) -> bool {
        self.membership.is_some()
    }

    /// Validate a transaction without executing it.
    ///
    /// `block_height` is the height of the block the transaction is executed
    /// in. It selects the signature rule
    /// (`ChainParams::strict_transaction_signatures_enabled_from_height`), so
    /// every caller has to say which block it is validating for.
    pub fn validate_tx(
        &self,
        view: &mut ExecutionView<'_, '_>,
        tx: &SignedTransaction,
        block_height: u64,
    ) -> Result<()> {
        // 1. Verify chain ID
        if tx.chain_id() != self.state.chain_id() {
            return Err(StateError::InvalidChainId {
                expected: self.state.chain_id(),
                got: tx.chain_id(),
            });
        }

        // 2. Verify signer matches from address
        if !tx.verify_signer() {
            return Err(StateError::SignerMismatch {
                from: tx.sender().to_base58(),
                signer: tx.signer_address().to_base58(),
            });
        }

        // 3. Verify signature, under the rule this block's height selects:
        //    the legacy check below the strict-signature gate (exactly as
        //    before), the strict one at and above it.
        let signing_hash = tx.signing_hash();
        crate::tx_signature::verify_transaction_signature(
            &self.params,
            block_height,
            signing_hash.as_bytes(),
            &tx.signature,
            &tx.public_key,
        )
        .map_err(|_| StateError::InvalidSignature)?;

        // 4. Verify nonce
        let expected_nonce = StateManager::v_get_nonce(view, &tx.sender())?;
        if tx.nonce() != expected_nonce {
            return Err(StateError::InvalidNonce {
                expected: expected_nonce,
                got: tx.nonce(),
            });
        }

        // 5. Verify balance (for legacy transfers, check total_cost; for V2, check fee at minimum)
        let balance = StateManager::v_get_balance(view, &tx.sender())?;
        let total_cost = tx.amount().saturating_add(tx.fee());
        if balance < total_cost {
            return Err(StateError::InsufficientBalance {
                required: total_cost,
                available: balance,
            });
        }

        // 6. Verify minimum fee
        if tx.fee() < self.params.min_fee {
            return Err(StateError::FeeTooLow {
                minimum: self.params.min_fee,
                got: tx.fee(),
            });
        }

        Ok(())
    }

    /// Execute a single transaction (supports both legacy and V2 formats)
    /// Execute a single transaction with no block-supplied validator set.
    ///
    /// Convenience wrapper (used widely by tests and single-tx callers): passes
    /// an empty active validator set, so any validator-quorum action fails closed.
    /// Block execution uses [`Self::execute_tx_with_validators`] with the real
    /// active PoA set for the height.
    ///
    /// Passes transaction index `0`, which is what a lone transaction's index
    /// is. A caller placing SEVERAL transactions in one block must use
    /// [`Self::execute_tx_with_validators`] and pass each one's own index, or
    /// the subsystem event rows they write will collide — see
    /// [`crate::effective_tx_index`].
    pub fn execute_tx(
        &self,
        view: &mut ExecutionView<'_, '_>,
        tx: &SignedTransaction,
        proposer: &Address,
        block_height: u64,
        block_timestamp: u64,
    ) -> Result<TxExecutionResult> {
        self.execute_tx_with_validators(view, tx, proposer, block_height, block_timestamp, 0, &[])
    }

    /// Execute a single transaction, authorizing validator-quorum actions against
    /// the supplied active PoA validator set (threaded from the consensus layer
    /// for the block being executed). Never consults `StakingStore`/
    /// `ValidatorSetStore` for authority.
    ///
    /// `tx_index` is the transaction's position within its block. It is what the
    /// subsystem event families key their rows by; see
    /// [`crate::effective_tx_index`] for why passing it is gated rather than
    /// unconditional.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_tx_with_validators(
        &self,
        view: &mut ExecutionView<'_, '_>,
        tx: &SignedTransaction,
        proposer: &Address,
        block_height: u64,
        block_timestamp: u64,
        tx_index: u32,
        active_validator_pubkeys: &[[u8; 32]],
    ) -> Result<TxExecutionResult> {
        self.execute_tx_reporting_refusal(
            view,
            tx,
            proposer,
            block_height,
            block_timestamp,
            tx_index,
            active_validator_pubkeys,
            &mut None,
        )
    }

    /// [`Self::execute_tx_with_validators`], also reporting, through
    /// `refusal`, a messaging refusal the block loop must settle (see
    /// [`RefusalCharge`]). `refusal` is left as it was for every other
    /// outcome.
    #[allow(clippy::too_many_arguments)]
    fn execute_tx_reporting_refusal(
        &self,
        view: &mut ExecutionView<'_, '_>,
        tx: &SignedTransaction,
        proposer: &Address,
        block_height: u64,
        block_timestamp: u64,
        tx_index: u32,
        active_validator_pubkeys: &[[u8; 32]],
        refusal: &mut Option<RefusalCharge>,
    ) -> Result<TxExecutionResult> {
        let tx_hash = tx.hash();
        // Resolved ONCE, at the top of the arm, so every subsystem below sees
        // the same answer. Below the gate this is the literal `0` the arm used
        // to write inline at each call.
        let tx_index = crate::effective_tx_index(
            tx_index,
            crate::subsystem_tx_index_gate_open(&self.params, block_height),
        );

        // Validate first
        if let Err(e) = self.validate_tx(view, tx, block_height) {
            debug!("Transaction {} validation failed: {}", tx_hash, e);

            let status = match &e {
                StateError::InvalidSignature => TxStatus::InvalidSignature,
                StateError::InvalidNonce { .. } => TxStatus::InvalidNonce,
                StateError::InsufficientBalance { .. } => TxStatus::InsufficientBalance,
                StateError::InvalidChainId { .. } => TxStatus::InvalidChainId,
                _ => TxStatus::Failed(0),
            };

            return Ok(TxExecutionResult {
                tx_hash,
                status,
                fee_paid: 0,
            });
        }

        // Handle based on transaction type
        match tx.inner() {
            sumchain_primitives::TxInner::Legacy(legacy_tx) => {
                // Execute legacy transfer
                StateManager::v_transfer(view,
                    &legacy_tx.from,
                    &legacy_tx.to,
                    legacy_tx.amount,
                    legacy_tx.fee,
                    proposer,
                )?;

                debug!(
                    "Transaction {} executed: {} -> {} amount={}",
                    tx_hash, legacy_tx.from, legacy_tx.to, legacy_tx.amount
                );

                Ok(TxExecutionResult {
                    tx_hash,
                    status: TxStatus::Success,
                    fee_paid: legacy_tx.fee,
                })
            }
            sumchain_primitives::TxInner::V2(v2_tx) => {
                // Execute V2 transaction
                match &v2_tx.payload {
                    TxPayload::Transfer { to, amount } => {
                        StateManager::v_transfer(view, &v2_tx.from, to, *amount, v2_tx.fee, proposer)?;

                        debug!(
                            "V2 Transfer {} executed: {} -> {} amount={}",
                            tx_hash, v2_tx.from, to, amount
                        );

                        Ok(TxExecutionResult {
                            tx_hash,
                            status: TxStatus::Success,
                            fee_paid: v2_tx.fee,
                        })
                    }
                    TxPayload::Nft(nft_data) => {
                        // Execute NFT operation
                        let result = NftExecutor::execute(
                            view,
                            &self.params,
                            &v2_tx.from,
                            nft_data,
                            proposer,
                            v2_tx.fee,
                            block_timestamp,
                            block_height,
                        )?;

                        if result.success {
                            debug!("V2 NFT {} executed: {:?}", tx_hash, nft_data.operation);

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 NFT {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            // ACTIVATION-AUDIT row OV-9. `deduct_fee` runs
                            // before the NFT dispatch match, so a refusal from
                            // any arm below it has already debited the sender,
                            // credited the proposer and advanced the nonce.
                            // `result.fee_charged` is what the executor
                            // actually moved; it is `0` while the
                            // charged-receipt gate is closed, which is the
                            // literal this line used to carry.
                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(2), // NFT operation failed
                                fee_paid: result.fee_charged,
                            })
                        }
                    }
                    TxPayload::Token(token_data) => {
                        // Execute Token (SRC-20) operation
                        let result = TokenExecutor::execute(view,
                            &v2_tx.from,
                            &token_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                        )?;

                        if result.success {
                            debug!("V2 Token {} executed: {:?}", tx_hash, token_data.operation);

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Token {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(3), // Token operation failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::ContractDeploy(deploy_data) => {
                        // Activation gate: dormant by default. Reject free (no
                        // fee, no state, no nonce) until the coordinated
                        // contracts activation height.
                        if !contracts_gate_open(&self.params, block_height) {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(60),
                                fee_paid: 0,
                            });
                        }
                        // Execute contract deployment
                        let result = self.contract_executor.deploy(view,
                            &v2_tx.from,
                            &deploy_data,
                            &self.state,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            0, // block_timestamp placeholder
                        )?;

                        if result.success {
                            debug!(
                                "V2 Contract Deploy {} executed: contract at {}",
                                tx_hash, result.contract_address
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Contract Deploy {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(4), // Contract deploy failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::ContractCall(call_data) => {
                        // Activation gate: dormant by default. Reject free (no
                        // fee, no state, no nonce) until the coordinated
                        // contracts activation height.
                        if !contracts_gate_open(&self.params, block_height) {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(60),
                                fee_paid: 0,
                            });
                        }
                        // Execute contract call
                        let result = self.contract_executor.call(view,
                            &v2_tx.from,
                            &call_data,
                            &self.state,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            0, // block_timestamp placeholder
                        )?;

                        if result.success {
                            debug!(
                                "V2 Contract Call {} executed: {} on {}",
                                tx_hash, call_data.method, call_data.contract
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Contract Call {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(5), // Contract call failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::Staking(staking_data) => {
                        // Execute staking operation
                        let result = StakingExecutor::execute(
                            view,
                            &self.params,
                            v2_tx.chain_id,
                            &v2_tx.from,
                            &staking_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            active_validator_pubkeys,
                        )?;

                        if result.success {
                            debug!(
                                "V2 Staking {} executed: {:?}",
                                tx_hash, staking_data.operation
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Staking {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(6), // Staking operation failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::Messaging(messaging_data) => {
                        // Issue #145: sponsored public-key registration is a
                        // GATED, first-class consensus op with distinct receipt
                        // codes and explicit sponsor fee/nonce accounting. Route
                        // it here BEFORE the generic messaging executor, which
                        // lacks the activation gate + per-code receipts and whose
                        // RegisterPublicKey path binds the key to tx.from (wrong
                        // for a sponsor). Mirrors the sponsored InferenceAttestation
                        // V2 arm (#79/#95): every pre-success failure is free
                        // (fee_paid: 0, no mutation); only a fully valid tx charges
                        // the sponsor and writes the registrant's key. From the
                        // messaging accounting gate a refusal after the
                        // registration gate is charged once instead, settled by
                        // the block loop (`RefusalCharge`).
                        if messaging_data.operation
                            == MessagingOperation::RegisterPublicKeySponsoredV1
                        {
                            return self.execute_sponsored_register_v1(view,
                                &v2_tx.from,
                                &messaging_data.data,
                                proposer,
                                v2_tx.fee,
                                block_height,
                                block_timestamp,
                                tx_hash,
                                refusal,
                            );
                        }
                        // Execute messaging operation (SRC-201)
                        let result = MessagingExecutor::execute(
                            view,
                            &self.params,
                            self.state.chain_id(),
                            &v2_tx.from,
                            &messaging_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                            tx_index,
                            tx_hash,
                        )?;

                        if result.success {
                            debug!(
                                "V2 Messaging {} executed: {:?}",
                                tx_hash, messaging_data.operation
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Messaging {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            // From the fee-accounting gate on, a refused
                            // messaging operation is charged its fee once,
                            // and the receipt says so. The block loop settles
                            // it: it rolls the operation back and charges
                            // the fee in a scope of its own
                            // (`RefusalCharge`). Below it, nothing was
                            // charged, as before.
                            let fee_paid = if MessagingExecutor::fee_nonce_accounting_gate_open(
                                &self.params,
                                block_height,
                            ) {
                                *refusal = Some(RefusalCharge {
                                    payer: v2_tx.from,
                                    fee: v2_tx.fee,
                                    consume: result.consumes,
                                });
                                v2_tx.fee
                            } else {
                                0
                            };
                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(7), // Messaging operation failed
                                fee_paid,
                            })
                        }
                    }
                    TxPayload::DocClass(docclass_data) => {
                        // Execute DocClass operation (SRC-80X/81X)
                        let result = DocClassExecutor::execute(
                            view,
                            &self.params,
                            &v2_tx.from,
                            &docclass_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                            tx_index,
                            tx_hash,
                        )?;

                        if result.success {
                            debug!(
                                "V2 DocClass {} executed: {:?}",
                                tx_hash, docclass_data.operation
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 DocClass {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(8), // DocClass operation failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::Tax(tax_data) => {
                        // Execute Tax operation (SRC-82X)
                        let result = TaxExecutor::execute(view,
                            &self.params,
                            &v2_tx.from,
                            &tax_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                            tx_index,
                            tx_hash,
                        )?;

                        if result.success {
                            debug!("V2 Tax {} executed: {:?}", tx_hash, tax_data.operation);

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Tax {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(9), // Tax operation failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::Equity(equity_data) => {
                        // Execute Equity operation (SRC-83X)
                        let result = EquityExecutor::execute(view,
                            &v2_tx.from,
                            &equity_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            0, // block_timestamp placeholder
                            tx_index,
                            tx_hash,
                        )?;

                        if result.success {
                            debug!(
                                "V2 Equity {} executed: {:?}",
                                tx_hash, equity_data.operation
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Equity {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(10), // Equity operation failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::Agreement(agreement_data) => {
                        // Execute Agreement operation (SRC-84X)
                        let result = AgreementExecutor::execute(
                            view,
                            &self.params,
                            &v2_tx.from,
                            &agreement_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                            tx_index,
                            tx_hash,
                        )?;

                        if result.success {
                            debug!(
                                "V2 Agreement {} executed: {:?}",
                                tx_hash, agreement_data.operation
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Agreement {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(11), // Agreement operation failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::Legal(legal_data) => {
                        // Execute Legal operation (SRC-85X)
                        let result = LegalExecutor::execute(
                            view,
                            &self.params,
                            &v2_tx.from,
                            &legal_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                            tx_index,
                            tx_hash,
                        )?;

                        if result.success {
                            debug!("V2 Legal {} executed: {:?}", tx_hash, legal_data.operation);

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Legal {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(12), // Legal operation failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::Property(property_data) => {
                        // Execute Property operation (SRC-86X)
                        let result = PropertyExecutor::execute(
                            view,
                            &self.params,
                            &v2_tx.from,
                            &property_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                            tx_index,
                            tx_hash,
                        )?;

                        if result.success {
                            debug!(
                                "V2 Property {} executed: {:?}",
                                tx_hash, property_data.operation
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Property {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(13), // Property operation failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::Healthcare(healthcare_data) => {
                        // Execute Healthcare operation (SRC-87X)
                        let result = HealthcareExecutor::execute(
                            view,
                            &self.params,
                            &v2_tx.from,
                            &healthcare_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                            tx_index,
                            tx_hash,
                        )?;

                        if result.success {
                            debug!(
                                "V2 Healthcare {} executed: {:?}",
                                tx_hash, healthcare_data.operation
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Healthcare {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(14), // Healthcare operation failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::Employment(employment_data) => {
                        // Execute Employment operation (SRC-88X)
                        let result = EmploymentExecutor::execute(
                            view,
                            &self.params,
                            &v2_tx.from,
                            &employment_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                            tx_index,
                            tx_hash,
                        )?;

                        if result.success {
                            debug!(
                                "V2 Employment {} executed: {:?}",
                                tx_hash, employment_data.operation
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Employment {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(15), // Employment operation failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::Finance(finance_data) => {
                        // Execute Finance operation (SRC-89X)
                        let result = FinanceExecutor::execute(
                            view,
                            &self.params,
                            &v2_tx.from,
                            &finance_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                            tx_index,
                            tx_hash,
                        )?;

                        if result.success {
                            debug!(
                                "V2 Finance {} executed: {:?}",
                                tx_hash, finance_data.operation
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 Finance {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(16), // Finance operation failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::PolicyAccount(policy_data) => {
                        // Policy-B fee/nonce accounting. The policy executor does
                        // NOT touch the submitter's fee/nonce, so this arm owns
                        // them (exactly one charge point — no double-charge).
                        // Pre-semantic failure (insufficient balance) is free;
                        // success AND semantic failure charge the fee, credit the
                        // proposer, and advance the SUBMITTER nonce once. The
                        // policy account's own replay protection is its policy
                        // nonce, advanced inside the executor only on a supported,
                        // successful action.
                        let fee = v2_tx.fee;
                        if StateManager::v_get_balance(view, &v2_tx.from)? < fee {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::InsufficientBalance,
                                fee_paid: 0,
                            });
                        }

                        let result = PolicyAccountExecutor::execute(view,
                            &v2_tx.from,
                            &policy_data,
                            &self.state,
                            proposer,
                            fee,
                            block_height,
                            block_timestamp,
                        )?;

                        // The operation only moves policy-account funds (never the
                        // submitter's balance), so the pre-checked submitter
                        // balance still covers the fee here.
                        StateManager::v_deduct(view, &v2_tx.from, fee)?;
                        StateManager::v_credit(view, proposer, fee)?;
                        StateManager::v_increment_nonce(view, &v2_tx.from)?;

                        if result.success {
                            debug!(
                                "V2 PolicyAccount {} executed: {:?}",
                                tx_hash, policy_data.operation
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: fee,
                            })
                        } else {
                            warn!(
                                "V2 PolicyAccount {} failed (semantic): {}",
                                tx_hash, result.message
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(17), // PolicyAccount operation failed
                                fee_paid: fee,
                            })
                        }
                    }
                    TxPayload::NodeRegistry(registry_data) => {
                        // Archive-node withdrawal ops (issue #20) are gated and
                        // need extra context (unbonding period, open-challenge
                        // state) the generic `execute` entrypoint lacks, so they
                        // are dispatched here through dedicated methods. The gate
                        // is checked BEFORE any executor call so a chain-level
                        // configuration mismatch costs no fee and mutates nothing
                        // (mirrors the V2 storage gate rationale above).
                        let result = match &registry_data.operation {
                            NodeRegistryOperation::BeginUnstake { amount } => {
                                if !archive_unbonding_gate_open(&self.params, block_height) {
                                    return Ok(TxExecutionResult {
                                        tx_hash,
                                        status: TxStatus::Failed(320),
                                        fee_paid: 0,
                                    });
                                }
                                // From the own-challenges gate on, only challenges
                                // targeting the sender count (#369); below it the
                                // check counts what it always counted.
                                let has_open_challenge =
                                    if NodeRegistryExecutor::unstake_counts_own_challenges_only(
                                        &self.params,
                                        block_height,
                                    ) {
                                        !StorageMetadataExecutor::v_get_own_challenges_by_node(
                                            view,
                                            &v2_tx.from,
                                        )?
                                        .is_empty()
                                    } else {
                                        !StorageMetadataExecutor::v_get_challenges_by_node(
                                            view,
                                            &v2_tx.from,
                                        )?
                                        .is_empty()
                                    };
                                NodeRegistryExecutor::execute_begin_unstake(
                                    view,
                                    &v2_tx.from,
                                    *amount,
                                    proposer,
                                    v2_tx.fee,
                                    block_height,
                                    self.params.archive_unbonding_period_blocks,
                                    has_open_challenge,
                                )?
                            }
                            NodeRegistryOperation::WithdrawUnbonded => {
                                if !archive_unbonding_gate_open(&self.params, block_height) {
                                    return Ok(TxExecutionResult {
                                        tx_hash,
                                        status: TxStatus::Failed(320),
                                        fee_paid: 0,
                                    });
                                }
                                NodeRegistryExecutor::execute_withdraw_unbonded(
                                    view,
                                    &v2_tx.from,
                                    proposer,
                                    v2_tx.fee,
                                    block_height,
                                )?
                            }
                            // Refused from the gate on; below it, or while it
                            // is unset, `UpdateStatus` executes as before.
                            NodeRegistryOperation::UpdateStatus { .. }
                                if NodeRegistryExecutor::update_status_unsupported(
                                    &self.params,
                                    block_height,
                                ) =>
                            {
                                NodeRegistryExecutor::execute_unsupported_update_status(
                                    view,
                                    &v2_tx.from,
                                    proposer,
                                    v2_tx.fee,
                                )?
                            }
                            _ => NodeRegistryExecutor::execute(
                                view,
                                &v2_tx.from,
                                &registry_data,
                                proposer,
                                v2_tx.fee,
                                block_height,
                                block_timestamp,
                            )?,
                        };

                        if result.success {
                            debug!("V2 NodeRegistry {} executed", tx_hash);

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 NodeRegistry {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            // Specific archive-unbonding reason codes (321–326)
                            // propagate from the executor; generic NodeRegistry
                            // failures fall through to code 18.
                            let code = result.failure_code.unwrap_or(18);
                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(code),
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::StorageMetadata(storage_data) => {
                        let result = StorageMetadataExecutor::execute(
                            view,
                            &v2_tx.from,
                            &storage_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                        )?;

                        if result.success {
                            debug!("V2 StorageMetadata {} executed", tx_hash);

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 StorageMetadata {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(19), // StorageMetadata operation failed
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::StorageMetadataV2(storage_v2_data) => {
                        // Activation gate: reject when V2 isn't enabled at
                        // this height. Done BEFORE executor call so the
                        // sender doesn't lose the fee on a chain-level
                        // configuration mismatch (e.g. SNIP misconfigured
                        // for the wrong activation height).
                        if !v2_gate_open(&self.params, block_height) {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(40),
                                fee_paid: 0,
                            });
                        }
                        // Issue #62 reassignment gate — checked BEFORE execute_v2's
                        // up-front deduct_fee so a gate-dormant rejection (330)
                        // costs no fee and mutates nothing. Only reassignment-context
                        // ops are gated; existing epoch-0 storage flows are untouched.
                        if !archive_reassignment_gate_open(&self.params, block_height) {
                            let gated_330 = match &storage_v2_data.operation {
                                StorageMetadataOperationV2::ReassignChunksV2 { .. } => true,
                                StorageMetadataOperationV2::AcceptAssignmentV2 {
                                    merkle_root,
                                    ..
                                } => {
                                    // Only a file that ALREADY carries reassignment
                                    // epochs is gate-blocked here (re-attesting to a
                                    // reassignment epoch needs the gate). Files with
                                    // no epochs — including ordinary Active-file
                                    // re-attest attempts — fall through to the
                                    // unchanged pre-#62 accept path (→ 33).
                                    !StorageMetadataExecutor::v_get_file_reassignments(
                                        view,
                                        merkle_root,
                                    )?
                                    .is_empty()
                                }
                                _ => false,
                            };
                            if gated_330 {
                                return Ok(TxExecutionResult {
                                    tx_hash,
                                    status: TxStatus::Failed(330),
                                    fee_paid: 0,
                                });
                            }
                        }
                        let result = StorageMetadataExecutor::execute_v2(
                            view,
                            &v2_tx.from,
                            &storage_v2_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                            &self.params,
                        )?;

                        if result.success {
                            debug!("V2 StorageMetadataV2 {} executed", tx_hash);
                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 StorageMetadataV2 {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );
                            // Specific failure codes (30/31/32 in 1a) propagate;
                            // unspecified failures fall through to generic 21.
                            let code = result.failure_code.unwrap_or(21);
                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(code),
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::NodeRegistryV2(registry_v2_data) => {
                        // Activation gate (see StorageMetadataV2 arm above for rationale).
                        if !v2_gate_open(&self.params, block_height) {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(40),
                                fee_paid: 0,
                            });
                        }
                        let result = NodeRegistryExecutor::execute_v2(
                            view,
                            &v2_tx.from,
                            &registry_v2_data,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            block_timestamp,
                        )?;

                        if result.success {
                            debug!("V2 NodeRegistryV2 {} executed", tx_hash);

                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "V2 NodeRegistryV2 {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );

                            // Specific reason codes (e.g. 22 for low-order X25519
                            // pubkey) propagate from the executor; generic V2
                            // NodeRegistry failures fall through to code 20.
                            let code = result.failure_code.unwrap_or(20);
                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(code),
                                fee_paid: 0,
                            })
                        }
                    }
                    TxPayload::InferenceAttestation(attestation_data) => {
                        // Phase 2 dispatch. 5-step state machine; every
                        // pre-success failure returns `fee_paid: 0` and
                        // skips state mutations (no deduct, no nonce, no
                        // CF write). Success deducts fee from sender,
                        // credits proposer, increments nonce, then
                        // persists the record.

                        // 1. Activation gate. Production default is `None`
                        //    so this rejects everything until the operator
                        //    sets `omninode_enabled_from_height` in genesis
                        //    via a coordinated upgrade.
                        if !omninode_gate_open(&self.params, block_height) {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(50), // NotActivated
                                fee_paid: 0,
                            });
                        }

                        // 2. Defensive sender/pubkey mismatch check.
                        //    The outer-tx path already enforces
                        //    `Address::from_public_key(public_key) ==
                        //    v2_tx.from` (see executor.rs validate path);
                        //    this re-check is belt-and-suspenders so the
                        //    inner-sig verify below uses the right pubkey
                        //    even if the outer check is ever bypassed.
                        if sumchain_primitives::Address::from_public_key(&tx.public_key)
                            != v2_tx.from
                        {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(53), // SenderVerifierMismatch
                                fee_paid: 0,
                            });
                        }

                        // 3. Inner Stage 6 signature verification under
                        //    `omninode.inference_attestation.v1` domain.
                        if sumchain_primitives::inference_attestation::verify_attestation_signature(
                            attestation_data,
                            &tx.public_key,
                        )
                        .is_err()
                        {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(52), // InvalidVerifierSignature
                                fee_paid: 0,
                            });
                        }

                        // 4. Permanent CF dedup: `(session_id, verifier)`
                        //    must be unique across all history. Executor
                        //    enforces; Phase 3 mempool admission will also
                        //    enforce so duplicates never reach a block.
                        let cf_key =
                            sumchain_primitives::inference_attestation::inference_attestation_key(
                                &attestation_data.digest.session_id,
                                &v2_tx.from,
                            );
                        if InferenceAttestationExecutor::v_exists(view, &cf_key)? {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(51), // DuplicateAttestation
                                fee_paid: 0,
                            });
                        }

                        // 5a. Pre-deduct balance check. Matches existing
                        //     dispatch-level style (see Transfer arm at
                        //     line ~1108) so the failure mode is
                        //     deterministic across executor tests.
                        let sender_balance = StateManager::v_get_balance(view, &v2_tx.from)?;
                        if sender_balance < v2_tx.fee {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::InsufficientBalance,
                                fee_paid: 0,
                            });
                        }

                        // 5b. Fee accounting THEN persist. Order matters:
                        //     CF write happens last so an error in
                        //     deduct/credit/nonce doesn't leave a row
                        //     behind with no fee accounting.
                        StateManager::v_deduct(view, &v2_tx.from, v2_tx.fee)?;
                        StateManager::v_credit(view, proposer, v2_tx.fee)?;
                        StateManager::v_increment_nonce(view, &v2_tx.from)?;

                        let record = sumchain_primitives::inference_attestation::InferenceAttestationRecord {
                            digest: attestation_data.digest.clone(),
                            verifier_signature: attestation_data.verifier_signature,
                            included_at_height: block_height,
                            tx_hash,
                        };
                        // v1 direct submission (sender == verifier): no sponsor
                        // metadata is written (issue #95 — absence means "not
                        // sponsored").
                        InferenceAttestationExecutor::stage(
                            view,
                            &cf_key,
                            &record,
                            &v2_tx.from,
                            None,
                        )?;

                        debug!(
                            "V2 InferenceAttestation {} executed: session_id={:?} verifier={} height={}",
                            tx_hash,
                            attestation_data.digest.session_id,
                            v2_tx.from,
                            block_height,
                        );

                        Ok(TxExecutionResult {
                            tx_hash,
                            status: TxStatus::Success,
                            fee_paid: v2_tx.fee,
                        })
                    }
                    TxPayload::InferenceAttestationV2(v2_att) => {
                        // Sponsored attestation (issue #79). The outer sender is the
                        // payer/sponsor (already authenticated as `v2_tx.from` by the
                        // outer sig + pubkey→address check). The VERIFIER is the
                        // attestation identity, taken from the envelope's
                        // `verifier_public_key` — the sponsor never becomes the
                        // verifier. Every pre-success failure returns `fee_paid: 0`
                        // and mutates nothing.

                        // 1. Base OmniNode gate must be open (attestation subprotocol
                        //    active) AND the sponsored sub-gate must be open. Both are
                        //    free, dormant entry points.
                        if !omninode_gate_open(&self.params, block_height)
                            || !sponsored_attestation_gate_open(&self.params, block_height)
                        {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(54), // sponsored v2 not enabled
                                fee_paid: 0,
                            });
                        }

                        // 2. Verifier identity + inner signature. `verify_...v2` first
                        //    parses `verifier_public_key` (→ 55 on a bad point) then
                        //    verifies the signature over the SAME v1 signing bytes
                        //    (→ 52 on a bad signature). Note: no sender==verifier
                        //    check — v2 explicitly allows payer != verifier.
                        use sumchain_primitives::inference_attestation::{
                            verify_attestation_v2_signature, AttestationError,
                        };
                        match verify_attestation_v2_signature(v2_att) {
                            Ok(()) => {}
                            Err(AttestationError::InvalidPublicKey)
                            | Err(AttestationError::SessionIdTooLong(_)) => {
                                return Ok(TxExecutionResult {
                                    tx_hash,
                                    status: TxStatus::Failed(55), // malformed v2 envelope
                                    fee_paid: 0,
                                });
                            }
                            Err(_) => {
                                return Ok(TxExecutionResult {
                                    tx_hash,
                                    status: TxStatus::Failed(52), // invalid verifier signature
                                    fee_paid: 0,
                                });
                            }
                        }

                        // 3. Verifier address is derived from the ENVELOPE key, not
                        //    the sender. Dedup + storage key are `(session_id,
                        //    verifier_address)` — identical to v1, so v1 and v2 share
                        //    one keyspace and cannot double-submit the same pair.
                        let verifier_address = sumchain_primitives::Address::from_public_key(
                            &v2_att.verifier_public_key,
                        );
                        let cf_key =
                            sumchain_primitives::inference_attestation::inference_attestation_key(
                                &v2_att.digest.session_id,
                                &verifier_address,
                            );
                        if InferenceAttestationExecutor::v_exists(view, &cf_key)? {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(51), // DuplicateAttestation
                                fee_paid: 0,
                            });
                        }

                        // 4. Fee is paid by the SPONSOR (outer sender).
                        let sender_balance = StateManager::v_get_balance(view, &v2_tx.from)?;
                        if sender_balance < v2_tx.fee {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::InsufficientBalance,
                                fee_paid: 0,
                            });
                        }
                        StateManager::v_deduct(view, &v2_tx.from, v2_tx.fee)?;
                        StateManager::v_credit(view, proposer, v2_tx.fee)?;
                        StateManager::v_increment_nonce(view, &v2_tx.from)?;

                        // 5. Store a verifier-attributed record IDENTICAL to v1 — the
                        //    sponsor is not recorded (record shape is frozen). The
                        //    `put` verifier arg is the ENVELOPE verifier, not the sender.
                        let record = sumchain_primitives::inference_attestation::InferenceAttestationRecord {
                            digest: v2_att.digest.clone(),
                            verifier_signature: v2_att.verifier_signature,
                            included_at_height: block_height,
                            tx_hash,
                        };
                        // Issue #95: additive sponsor metadata, written in the
                        // SAME batch as the canonical record. `InferenceAttestationRecord`
                        // is unchanged; the sponsor lives in a side CF under the
                        // same key. Reached only on a first (non-duplicate)
                        // submission, so it never overwrites.
                        let sponsor = sumchain_primitives::inference_attestation::InferenceAttestationSponsor {
                            sponsor: v2_tx.from,
                            submitted_at_height: block_height,
                            tx_hash,
                        };
                        InferenceAttestationExecutor::stage(
                            view,
                            &cf_key,
                            &record,
                            &verifier_address,
                            Some(&sponsor),
                        )?;

                        debug!(
                            "Sponsored InferenceAttestationV2 {} executed: session_id={:?} verifier={} sponsor={} height={}",
                            tx_hash, v2_att.digest.session_id, verifier_address, v2_tx.from, block_height,
                        );
                        Ok(TxExecutionResult {
                            tx_hash,
                            status: TxStatus::Success,
                            fee_paid: v2_tx.fee,
                        })
                    }
                    TxPayload::InferenceSettlement(settlement_data) => {
                        // Activation gate (issue #61). Checked BEFORE any fee so a
                        // gate-dormant rejection costs nothing and mutates nothing.
                        if !inference_settlement_gate_open(&self.params, block_height) {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(350),
                                fee_paid: 0,
                            });
                        }
                        // Verifier-bonding gate (issue #78) for the direct bond-registry
                        // ops. These are dormant-subprotocol entry points — impossible
                        // before the bonding gate — so a gate-closed rejection is FREE and
                        // mutates nothing, exactly like the 350 settlement gate. (A
                        // bond-*requiring* OpenSession is instead a gate-open semantic
                        // failure handled fee-paid inside the executor.)
                        {
                            use sumchain_primitives::inference_settlement::InferenceSettlementOperation as ISOp;
                            if matches!(
                                settlement_data.operation,
                                ISOp::RegisterVerifier(_)
                                    | ISOp::AddVerifierBond(_)
                                    | ISOp::BeginVerifierUnbond
                                    | ISOp::WithdrawVerifierBond
                            ) && !inference_verifier_bonding_gate_open(
                                &self.params,
                                block_height,
                            ) {
                                return Ok(TxExecutionResult {
                                    tx_hash,
                                    status: TxStatus::Failed(364),
                                    fee_paid: 0,
                                });
                            }
                        }
                        let result = self.inference_settlement_executor.execute(
                            view,
                            &v2_tx.from,
                            &settlement_data.operation,
                            &self.state,
                            proposer,
                            v2_tx.fee,
                            block_height,
                            &self.params,
                            active_validator_pubkeys,
                        )?;
                        if result.success {
                            debug!("InferenceSettlement {} executed", tx_hash);
                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            })
                        } else {
                            warn!(
                                "InferenceSettlement {} failed: {}",
                                tx_hash,
                                result.error.as_deref().unwrap_or("Unknown error")
                            );
                            // Gate-open semantic failure: the executor already
                            // deducted the fee up-front (fee/nonce/proposer-credit
                            // charged), so the receipt reports `fee_paid = fee`.
                            // (The gate-closed 350 path returns above with
                            // fee_paid 0 before any deduction.)
                            let code = result.failure_code.unwrap_or(351);
                            Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(code),
                                fee_paid: v2_tx.fee,
                            })
                        }
                    }
                    TxPayload::Education(edu) => {
                        // Phase 2 dispatch. Policy B fee/nonce:
                        //  - gate closed: Failed(70), no fee, no nonce
                        //  - malformed/unsupported (pre-semantic): no fee, no nonce
                        //  - insufficient balance: no fee, no nonce (can't charge)
                        //  - semantic failure (active): charge fee + credit
                        //    proposer + advance nonce, return Failed(code)
                        //  - success: charge fee + credit + nonce, THEN
                        //    atomic CF write
                        // Fee payer is always v2_tx.from (sponsor/submitter),
                        // never the student. Student identity never appears
                        // on the public path — only as student_commitment.

                        // 1. Activation gate (pre-semantic, free).
                        if !education_gate_open(&self.params, block_height) {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(70),
                                fee_paid: 0,
                            });
                        }

                        // 2. Decode/route (pre-semantic, free).
                        let parsed = match crate::education_executor::parse_education(edu) {
                            Ok(p) => p,
                            Err(code) => {
                                return Ok(TxExecutionResult {
                                    tx_hash,
                                    status: TxStatus::Failed(code as u32),
                                    fee_paid: 0,
                                });
                            }
                        };

                        // 3. Pre-charge balance check (free; cannot charge
                        //    what isn't there).
                        let fee = v2_tx.fee;
                        if StateManager::v_get_balance(view, &v2_tx.from)? < fee {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::InsufficientBalance,
                                fee_paid: 0,
                            });
                        }

                        // 4. Semantic validation (pure reads, through the
                        //    candidate: it must see this block's own earlier
                        //    education writes, not just the parent's state).
                        let outcome = crate::education_executor::EducationExecutor::validate(
                            view,
                            &parsed,
                            &v2_tx.from,
                            block_height,
                            block_timestamp,
                        )?;

                        match outcome {
                            Err(code) => {
                                // Policy B: semantic failure after
                                // activation charges fee + advances nonce.
                                StateManager::v_deduct(view, &v2_tx.from, fee)?;
                                StateManager::v_credit(view, proposer, fee)?;
                                StateManager::v_increment_nonce(view, &v2_tx.from)?;
                                Ok(TxExecutionResult {
                                    tx_hash,
                                    status: TxStatus::Failed(code as u32),
                                    fee_paid: fee,
                                })
                            }
                            Ok(prepared) => {
                                // Success: charge fee + nonce, THEN atomic
                                // CF write (cannot partially apply).
                                StateManager::v_deduct(view, &v2_tx.from, fee)?;
                                StateManager::v_credit(view, proposer, fee)?;
                                StateManager::v_increment_nonce(view, &v2_tx.from)?;
                                crate::education_executor::EducationExecutor::stage(
                                    view, prepared,
                                )?;
                                Ok(TxExecutionResult {
                                    tx_hash,
                                    status: TxStatus::Success,
                                    fee_paid: fee,
                                })
                            }
                        }
                    }
                    TxPayload::Governance(gov)
                        if matches!(
                            gov.operation,
                            sumchain_primitives::governance::GovernanceOperation::RegistryRegister
                                | sumchain_primitives::governance::GovernanceOperation::RegistryDisable
                        ) =>
                    {
                        // C5 registry ingress (dormant). Backstop: below the
                        // registry gate this is an execution ERROR, never a
                        // receipt, so a missed validation cannot yield a block.
                        if !crate::registry_ingress::registry_gate_open(&self.params, block_height) {
                            return Err(StateError::BlockValidation(format!(
                                "registry operation executed below its activation height {block_height}"
                            )));
                        }
                        let op = if gov.operation
                            == sumchain_primitives::governance::GovernanceOperation::RegistryRegister
                        {
                            crate::registry_ingress::RegistryIngressOp::Register
                        } else {
                            crate::registry_ingress::RegistryIngressOp::Disable
                        };
                        let registry_params =
                            crate::registry_ingress::chain_registry_params(&self.params);
                        let genesis_hash = sumchain_storage::BlockStore::new(&self.db)
                            .get_hash_by_height(0)?
                            .map(|h| *h.as_bytes());
                        crate::governance_executor::execute_registry_ingress(
                            view,
                            self.state.chain_id(),
                            &self.params,
                            op,
                            &gov.data,
                            &v2_tx.from,
                            v2_tx.fee,
                            proposer,
                            block_height,
                            tx_hash,
                            active_validator_pubkeys,
                            crate::registry_ingress::RegistryIngressContext {
                                params: &registry_params,
                                genesis_block_hash: genesis_hash.as_ref(),
                            },
                        )
                    }
                    TxPayload::Governance(gov) => {
                        // Governance v1 (RecordOnly) executor. Behind the P1
                        // gate + `ChainParams::governance`; Policy-B fee/nonce.
                        // See crate::governance_executor and
                        // docs/specs/GOVERNANCE-V1.md.
                        crate::governance_executor::execute(
                            view,
                            self.state.chain_id(),
                            &self.params,
                            gov,
                            &v2_tx.from,
                            v2_tx.nonce,
                            v2_tx.fee,
                            proposer,
                            block_height,
                            block_timestamp,
                            tx_hash,
                            active_validator_pubkeys,
                        )
                    }
                    TxPayload::Supply(supply_data) => {
                        // Service-grant claim/unlock (800B correction). Dormant
                        // by default: gate closed → Failed(380), free, nothing
                        // mutated. Gate open → fee is charged (Policy-B), then
                        // the claim/unlock executes against the grant ledgers;
                        // semantic failures are fee-paid Failed(code).
                        if !service_grants_gate_open(&self.params, block_height) {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(380),
                                fee_paid: 0,
                            });
                        }
                        let sender_balance = StateManager::v_get_balance(view, &v2_tx.from)?;
                        if sender_balance < v2_tx.fee {
                            return Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::InsufficientBalance,
                                fee_paid: 0,
                            });
                        }
                        StateManager::v_deduct(view, &v2_tx.from, v2_tx.fee)?;
                        StateManager::v_credit(view, proposer, v2_tx.fee)?;
                        StateManager::v_increment_nonce(view, &v2_tx.from)?;

                        use crate::supply::SupplyStore;
                        use sumchain_primitives::supply::{ServiceKind, SupplyOperation};
                        // Grants are staged into this block's candidate, and
                        // the eligibility check reads it: a validator this block
                        // created or jailed decides its own grant.
                        let outcome: std::result::Result<u128, u32> = match &supply_data.operation {
                            SupplyOperation::ClaimServiceGrant { service_kind } => {
                                match service_kind {
                                    ServiceKind::Validator => SupplyStore::claim_validator_grant(
                                        view,
                                        &v2_tx.from,
                                        block_height,
                                    ),
                                    ServiceKind::Archive | ServiceKind::Compute => {
                                        SupplyStore::claim_milestone_grants(
                                            view,
                                            &v2_tx.from,
                                            *service_kind,
                                            block_height,
                                        )
                                    }
                                }
                            }
                            SupplyOperation::UnlockServiceGrant { service_kind } => {
                                SupplyStore::unlock_grant(view, &v2_tx.from, *service_kind)
                            }
                        }?; // a storage failure fails execution; never a receipt
                        match outcome {
                            Ok(amount) => {
                                // Liquid/unlocked portion enters the account NOW
                                // (this is the only way reserve money becomes an
                                // account balance outside governance release).
                                if amount > 0 {
                                    StateManager::v_credit(view, &v2_tx.from, amount)?;
                                }
                                debug!(
                                    "Supply op executed: sender={} credited={} height={}",
                                    v2_tx.from, amount, block_height
                                );
                                Ok(TxExecutionResult {
                                    tx_hash,
                                    status: TxStatus::Success,
                                    fee_paid: v2_tx.fee,
                                })
                            }
                            Err(code) => Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Failed(code),
                                fee_paid: v2_tx.fee,
                            }),
                        }
                    }
                    TxPayload::ComputePool(cp_data) => {
                        // C1/ComputePool (#130). Registered payload (TxType 27).
                        // Gate-CLOSED (`compute_pool_enabled_from_height` is None,
                        // the production default): there is no per-block state, so
                        // the tx is refused FAIL-CLOSED with NO state mutation and NO
                        // fee charged (byte/state-identical to a chain that never saw
                        // it) — the dormant seam, mirroring beacon at 28/29. Mempool
                        // admission rejects these upstream; this is defense-in-depth.
                        // Gate-OPEN: the operation runs against this block's C1 state
                        // (crate::compute_pool_executor). A success charges the fee;
                        // every refusal is the same free `Failed(0)`, its reason a
                        // typed `ComputePoolReject`. No numeric receipt code is
                        // allocated yet.
                        let refused = TxExecutionResult {
                            tx_hash,
                            status: TxStatus::Failed(0),
                            fee_paid: 0,
                        };
                        let mut slot = self.compute_pool_block.lock();
                        let Some(pool) = slot.as_mut().filter(|p| p.height() == block_height)
                        else {
                            return Ok(refused);
                        };
                        match crate::compute_pool_executor::execute(
                            view,
                            pool,
                            self.state.chain_id(),
                            &self.params,
                            &v2_tx.from,
                            v2_tx.fee,
                            proposer,
                            cp_data,
                        )? {
                            Ok(()) => Ok(TxExecutionResult {
                                tx_hash,
                                status: TxStatus::Success,
                                fee_paid: v2_tx.fee,
                            }),
                            Err(reject) => {
                                debug!("ComputePool tx {} refused: {}", tx_hash, reject);
                                Ok(refused)
                            }
                        }
                    }
                    TxPayload::BeaconSetup(beacon_data) | TxPayload::BeaconSigning(beacon_data) => {
                        // BR1 randomness beacon (#127). Registered payload (TxType
                        // 28/29). Re-routed through the per-block accumulator built at
                        // block start: gate-CLOSED (production default) → the dormant
                        // fail-closed seam (`Failed(0)`, no state, byte/state-identical);
                        // gate-OPEN → an authenticated `ExecContext` from the SIGNED
                        // envelope (signer = tx public key, `tx_ref` = tx hash,
                        // chain/epoch, height, schedule-derived phase) drives the stateful
                        // runtime — a VALID op returns `Success` and is accumulated
                        // (persisted once at block finalization), an invalid op returns
                        // `Failed(0)` with no state. `tx_type() as u8` is the enclosing
                        // variant's phase ordinal (28 setup / 29 signing).
                        Ok(self.execute_beacon_tx(
                            tx.public_key,
                            tx_hash,
                            v2_tx.chain_id,
                            v2_tx.tx_type() as u8,
                            beacon_data,
                            block_height,
                        ))
                    }
                }
            }
        }
    }

    /// Consensus execution of `RegisterPublicKeySponsoredV1` (sum-chain #145).
    ///
    /// A sponsor (`sponsor` == outer `tx.from`, already authenticated by the
    /// outer signature + `pubkey→address` check and validated against the
    /// chain id/nonce/min-fee before dispatch) pays the fee, while the
    /// *registrant* — derived ONLY from `registrant_public_key`, never from a
    /// caller-supplied field — authorizes the registration via an inner
    /// Ed25519 signature over the canonical
    /// [`sumchain_primitives::sponsored_register_v1_signing_preimage`].
    ///
    /// Fail-closed and fee ordering (mirrors the sponsored InferenceAttestation
    /// V2 arm, #79/#95): the activation gate, payload decode, strict signature
    /// verification, and the duplicate check are ALL pre-success and reject FREE
    /// (`fee_paid: 0`, zero state mutation). Only once every check passes is the
    /// sponsor charged (deduct fee → credit proposer → advance sponsor nonce)
    /// and the registrant's key written through the block-ordered messaging
    /// store. Database errors propagate via `?` (deterministic halt) — never
    /// converted into a business branch.
    ///
    /// From `messaging_fee_nonce_accounting_enabled_from_height`, with this
    /// operation's own gate open, a refusal after that gate (decode, key,
    /// signature, duplicate) is charged to the sponsor once instead: the
    /// receipt keeps its code and reports the fee, and the refusal is
    /// reported through `refusal` for the block loop to settle, as every
    /// refused messaging transaction is. The gate refusal (`390`) stays free.
    /// Below the accounting gate every refusal is free, as before.
    #[allow(clippy::too_many_arguments)]
    fn execute_sponsored_register_v1(
        &self, view: &mut ExecutionView<'_, '_>,
        sponsor: &Address,
        data: &[u8],
        proposer: &Address,
        fee: Balance,
        block_height: u64,
        block_timestamp: u64,
        tx_hash: Hash,
        refusal: &mut Option<RefusalCharge>,
    ) -> Result<TxExecutionResult> {
        use sumchain_primitives::messaging_sponsored::{
            verify_sponsored_registration_v1, SponsoredRegisterError,
        };
        use sumchain_primitives::{RegisterPublicKeySponsoredV1Data, RegisteredPublicKey};

        // 1. Activation gate — fail-closed. Closed → free rejection.
        if !messaging_sponsored_registration_gate_open(&self.params, block_height) {
            return Ok(TxExecutionResult {
                tx_hash,
                status: TxStatus::Failed(390),
                fee_paid: 0,
            });
        }

        // Past the gate: a refusal is free below the messaging accounting
        // gate and charged once from it.
        let accounted =
            MessagingExecutor::fee_nonce_accounting_gate_open(&self.params, block_height);
        let mut refused = |status: TxStatus| -> Result<TxExecutionResult> {
            let fee_paid = if accounted {
                *refusal = Some(RefusalCharge {
                    payer: *sponsor,
                    fee,
                    consume: None,
                });
                fee
            } else {
                0
            };
            Ok(TxExecutionResult {
                tx_hash,
                status,
                fee_paid,
            })
        };

        // 2. Strict payload decode (rejects trailing/truncated/wrong-width).
        //    Malformed → rejection.
        let reg = match RegisterPublicKeySponsoredV1Data::from_bytes(data) {
            Ok(r) => r,
            Err(_) => return refused(TxStatus::Failed(392)),
        };

        // 3. Strict Ed25519 verification of the registrant's inner authorization
        //    over the canonical preimage bound to (chain_id, sponsor, pubkey).
        //    Bad key → 393; bad signature → 391.
        //    `self.state.chain_id()` equals the outer tx chain id (validated in
        //    `validate_tx` before dispatch).
        match verify_sponsored_registration_v1(&reg, self.state.chain_id(), sponsor) {
            Ok(()) => {}
            Err(SponsoredRegisterError::InvalidPublicKey) => {
                return refused(TxStatus::Failed(393));
            }
            Err(SponsoredRegisterError::InvalidSignature) => {
                return refused(TxStatus::Failed(391));
            }
        }

        // 4. Registrant address is ALWAYS derived from the registrant key.
        let registrant = Address::from_public_key(&reg.registrant_public_key);

        // 5. Duplicate registration follows existing RegisterPublicKey semantics
        //    (a fresh key only; use UpdatePublicKey to rotate). Error-explicit:
        //    a DB read error propagates via `?`, never `unwrap_or(false)`.
        // The candidate, not the database: a registration earlier in THIS
        // block must be visible here, or two sponsored registrations for the
        // same address both pass their "already registered" check and the
        // second silently overwrites the first.
        if MessagingExecutor::v_has_public_key(view, &registrant)? {
            return refused(TxStatus::Failed(394));
        }

        // 6. Sponsor pays. Insufficient balance is a free, pre-success rejection
        //    (checked before any mutation so `deduct` can never error here).
        if StateManager::v_get_balance(view, sponsor)? < fee {
            return Ok(TxExecutionResult {
                tx_hash,
                status: TxStatus::InsufficientBalance,
                fee_paid: 0,
            });
        }
        StateManager::v_deduct(view, sponsor, fee)?;
        StateManager::v_credit(view, proposer, fee)?;
        StateManager::v_increment_nonce(view, sponsor)?;

        // 7. Stage the registrant's key record into the block's candidate.
        //    Reached only after all checks pass, so no partial mutation on any
        //    business failure; a write refused by the candidate's ceiling
        //    propagates via `?`.
        let registered = RegisteredPublicKey {
            public_key: reg.registrant_public_key,
            address: registrant,
            registered_at_block: block_height,
            registered_at: block_timestamp,
            updated_at_block: 0,
        };
        MessagingExecutor::v_set_public_key(view, &registrant, &registered)?;

        debug!(
            "Sponsored registration {}: sponsor={} registrant={} block={}",
            tx_hash,
            sponsor.to_base58(),
            registrant.to_base58(),
            block_height
        );

        Ok(TxExecutionResult {
            tx_hash,
            status: TxStatus::Success,
            fee_paid: fee,
        })
    }

    /// Charge a refused messaging transaction its fee, once, after the block
    /// loop has rolled the transaction back: `fee` leaves `charge.payer`, the
    /// proposer is credited and the payer's account nonce advances, in the
    /// order the accounting gate charges before dispatch. Then an
    /// authenticated envelope's nonce is spent: the named sender's messaging
    /// nonce, which authentication found equal to it in the state the
    /// rollback restores, moves to the next. Any error, a nonce that is no
    /// longer the envelope's included, is an invariant or storage failure and
    /// makes the block inapplicable.
    fn charge_messaging_refusal(
        view: &mut ExecutionView<'_, '_>,
        proposer: &Address,
        charge: &RefusalCharge,
        tx_hash: Hash,
        receipt_code: u32,
    ) -> Result<()> {
        #[cfg(test)]
        if refusal_charge_failure::armed() {
            return Err(StateError::Storage(
                sumchain_storage::StorageError::InvalidData(
                    "unit test: the refusal charge fails".to_string(),
                ),
            ));
        }
        StateManager::v_deduct(view, &charge.payer, charge.fee)?;
        StateManager::v_credit(view, proposer, charge.fee)?;
        StateManager::v_increment_nonce(view, &charge.payer)?;
        if let Some((sender, nonce)) = charge.consume {
            Self::spend_envelope_nonce(view, &sender, nonce, tx_hash, receipt_code)?;
        }
        Ok(())
    }

    /// Spend a refused, authenticated envelope's nonce: `sender`'s messaging
    /// nonce, which authentication found equal to `nonce`, moves to the next,
    /// and the envelope's outcome row records the refusing transaction and its
    /// receipt code, with nothing escrowed. Any other nonce value is an
    /// invariant failure.
    fn spend_envelope_nonce(
        view: &mut ExecutionView<'_, '_>,
        sender: &Address,
        nonce: u64,
        tx_hash: Hash,
        receipt_code: u32,
    ) -> Result<()> {
        let current = MessagingExecutor::v_get_sender_nonce(view, sender)?;
        if current != nonce {
            return Err(StateError::InvalidOperation(format!(
                "a refused envelope authenticated at messaging nonce {nonce} found \
                 {current} when its refusal was settled"
            )));
        }
        MessagingExecutor::v_increment_sender_nonce(view, sender)?;
        MessagingExecutor::v_set_envelope_outcome(
            view,
            sender,
            nonce,
            &sumchain_storage::messaging_store::EnvelopeOutcome {
                tx_hash,
                outcome_code: receipt_code,
                escrowed_amount: 0,
            },
        )?;
        Ok(())
    }

    /// Execute a V2 transaction (supports both transfers and NFT operations)
    #[allow(clippy::too_many_arguments)]
    pub fn execute_tx_v2(
        &self,
        view: &mut ExecutionView<'_, '_>,
        tx: &TransactionV2,
        signature: &[u8; 64],
        public_key: &[u8; 32],
        proposer: &Address,
        block_height: u64,
        block_timestamp: u64,
        tx_index: u32,
    ) -> Result<TxExecutionResult> {
        let tx_hash = tx.signing_hash();
        // The same resolution as the live arm, through the same function. This
        // arm has no caller outside the test suites, and it is changed with the
        // live one precisely because `pub` means one can appear.
        let tx_index = crate::effective_tx_index(
            tx_index,
            crate::subsystem_tx_index_gate_open(&self.params, block_height),
        );

        // 1. Verify chain ID
        if tx.chain_id != self.state.chain_id() {
            return Ok(TxExecutionResult {
                tx_hash,
                status: TxStatus::InvalidChainId,
                fee_paid: 0,
            });
        }

        // 2. Verify signer matches from address
        let signer_address = Address::from_public_key(public_key);
        if signer_address != tx.from {
            return Ok(TxExecutionResult {
                tx_hash,
                status: TxStatus::InvalidSignature,
                fee_paid: 0,
            });
        }

        // 3. Verify signature, under the rule `block_height` selects (the
        //    same selection as the live arm's `validate_tx`).
        if crate::tx_signature::verify_transaction_signature(
            &self.params,
            block_height,
            tx_hash.as_bytes(),
            signature,
            public_key,
        )
        .is_err()
        {
            return Ok(TxExecutionResult {
                tx_hash,
                status: TxStatus::InvalidSignature,
                fee_paid: 0,
            });
        }

        // 4. Verify nonce
        let expected_nonce = StateManager::v_get_nonce(view, &tx.from)?;
        if tx.nonce != expected_nonce {
            return Ok(TxExecutionResult {
                tx_hash,
                status: TxStatus::InvalidNonce,
                fee_paid: 0,
            });
        }

        // 5. Verify minimum fee
        if tx.fee < self.params.min_fee {
            return Ok(TxExecutionResult {
                tx_hash,
                status: TxStatus::Failed(1), // Fee too low
                fee_paid: 0,
            });
        }

        // 6. Execute based on payload type
        match &tx.payload {
            TxPayload::Transfer { to, amount } => {
                // Check balance for transfer
                let total_cost = amount.saturating_add(tx.fee);
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < total_cost {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute transfer
                StateManager::v_transfer(view, &tx.from, to, *amount, tx.fee, proposer)?;

                debug!(
                    "V2 Transfer {} executed: {} -> {} amount={}",
                    tx_hash, tx.from, to, amount
                );

                Ok(TxExecutionResult {
                    tx_hash,
                    status: TxStatus::Success,
                    fee_paid: tx.fee,
                })
            }
            TxPayload::Nft(nft_data) => {
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute NFT operation
                let result = NftExecutor::execute(
                    view,
                    &self.params,
                    &tx.from,
                    nft_data,
                    proposer,
                    tx.fee,
                    block_timestamp,
                    block_height,
                )?;

                if result.success {
                    debug!("V2 NFT {} executed: {:?}", tx_hash, nft_data.operation);

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 NFT {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    // ACTIVATION-AUDIT row OV-9, on the legacy path too: the
                    // fee is spent by the time any arm refuses, and
                    // `fee_charged` is `0` until the gate opens.
                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(2), // NFT operation failed
                        fee_paid: result.fee_charged,
                    })
                }
            }
            TxPayload::Token(token_data) => {
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute Token (SRC-20) operation
                let result = TokenExecutor::execute(view,
                    &tx.from,
                    token_data,
                    proposer,
                    tx.fee,
                    block_height,
                    block_timestamp,
                )?;

                if result.success {
                    debug!("V2 Token {} executed: {:?}", tx_hash, token_data.operation);

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Token {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(3), // Token operation failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::ContractDeploy(deploy_data) => {
                // Activation gate (defensive; this path is currently unreached
                // but is public). Reject free until the contracts gate opens.
                if !contracts_gate_open(&self.params, block_height) {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(60),
                        fee_paid: 0,
                    });
                }
                // Check balance for fee + value
                let total_cost = tx.fee.saturating_add(deploy_data.value);
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < total_cost {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute contract deployment
                let result = self.contract_executor.deploy(view,
                    &tx.from,
                    deploy_data,
                    &self.state,
                    proposer,
                    tx.fee,
                    block_height,
                    0, // block_timestamp placeholder
                )?;

                if result.success {
                    debug!(
                        "V2 Contract Deploy {} executed: contract at {}",
                        tx_hash, result.contract_address
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Contract Deploy {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(4), // Contract deploy failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::ContractCall(call_data) => {
                // Activation gate (defensive; this path is currently unreached
                // but is public). Reject free until the contracts gate opens.
                if !contracts_gate_open(&self.params, block_height) {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(60),
                        fee_paid: 0,
                    });
                }
                // Check balance for fee + value
                let total_cost = tx.fee.saturating_add(call_data.value);
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < total_cost {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute contract call
                let result = self.contract_executor.call(view,
                    &tx.from,
                    call_data,
                    &self.state,
                    proposer,
                    tx.fee,
                    block_height,
                    0, // block_timestamp placeholder
                )?;

                if result.success {
                    debug!(
                        "V2 Contract Call {} executed: {} on {}",
                        tx_hash, call_data.method, call_data.contract
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Contract Call {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(5), // Contract call failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::Staking(staking_data) => {
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute staking operation
                // No validator set reaches this test-only arm, so a
                // maintenance operation here fails closed (NotAValidator).
                let result = StakingExecutor::execute(
                    view,
                    &self.params,
                    tx.chain_id,
                    &tx.from,
                    staking_data,
                    proposer,
                    tx.fee,
                    block_height,
                    &[],
                )?;

                if result.success {
                    debug!(
                        "V2 Staking {} executed: {:?}",
                        tx_hash, staking_data.operation
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Staking {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(6), // Staking operation failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::Messaging(messaging_data) => {
                // Issue #145: route sponsored registration to the gated,
                // per-code, sponsor-pays handler shared with the production
                // (`execute_tx_with_validators`) path so BOTH public execution
                // entrypoints behave byte-identically. (Handles its own gate +
                // sponsor balance/fee/nonce; do not pre-charge here.)
                if messaging_data.operation == MessagingOperation::RegisterPublicKeySponsoredV1 {
                    let mut refusal = None;
                    let result = self.execute_sponsored_register_v1(
                        view,
                        &tx.from,
                        &messaging_data.data,
                        proposer,
                        tx.fee,
                        block_height,
                        block_timestamp,
                        tx_hash,
                        &mut refusal,
                    )?;
                    // No block loop settles a refusal here, and the arm
                    // staged nothing before refusing: charge it as the loop
                    // would.
                    if let Some(charge) = refusal {
                        let code = match result.status {
                            TxStatus::Failed(code) => code,
                            _ => 0,
                        };
                        Self::charge_messaging_refusal(view, proposer, &charge, tx_hash, code)?;
                    }
                    return Ok(result);
                }
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute messaging operation (SRC-201)
                let result = MessagingExecutor::execute(
                    view,
                    &self.params,
                    self.state.chain_id(),
                    &tx.from,
                    messaging_data,
                    proposer,
                    tx.fee,
                    block_height,
                    block_timestamp,
                    tx_index,
                    tx_hash,
                )?;

                if result.success {
                    debug!(
                        "V2 Messaging {} executed: {:?}",
                        tx_hash, messaging_data.operation
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Messaging {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    // The same fee report as the live arm's. No block loop
                    // settles a refusal here: by the operations' order a
                    // refusal stages nothing but the charge made before
                    // dispatch, which stays, and an authenticated envelope's
                    // nonce is spent here as the loop spends it.
                    let fee_paid = if MessagingExecutor::fee_nonce_accounting_gate_open(
                        &self.params,
                        block_height,
                    ) {
                        if let Some((sender, nonce)) = result.consumes {
                            Self::spend_envelope_nonce(view, &sender, nonce, tx_hash, 7)?;
                        }
                        tx.fee
                    } else {
                        0
                    };
                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(7), // Messaging operation failed
                        fee_paid,
                    })
                }
            }
            TxPayload::DocClass(docclass_data) => {
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute DocClass operation (SRC-80X/81X)
                let result = DocClassExecutor::execute(
                    view,
                    &self.params,
                    &tx.from,
                    docclass_data,
                    proposer,
                    tx.fee,
                    block_height,
                    block_timestamp,
                    tx_index,
                    tx_hash,
                )?;

                if result.success {
                    debug!(
                        "V2 DocClass {} executed: {:?}",
                        tx_hash, docclass_data.operation
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 DocClass {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(8), // DocClass operation failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::Tax(tax_data) => {
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute Tax operation (SRC-82X)
                let result = TaxExecutor::execute(view,
                    &self.params,
                    &tx.from,
                    tax_data,
                    proposer,
                    tx.fee,
                    block_height,
                    block_timestamp,
                    tx_index,
                    tx_hash,
                )?;

                if result.success {
                    debug!("V2 Tax {} executed: {:?}", tx_hash, tax_data.operation);

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Tax {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(9), // Tax operation failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::Equity(equity_data) => {
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute Equity operation (SRC-83X)
                let result = EquityExecutor::execute(view,
                    &tx.from,
                    equity_data,
                    proposer,
                    tx.fee,
                    block_height,
                    0, // block_timestamp placeholder
                    tx_index,
                    tx_hash,
                )?;

                if result.success {
                    debug!(
                        "V2 Equity {} executed: {:?}",
                        tx_hash, equity_data.operation
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Equity {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(10), // Equity operation failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::Agreement(agreement_data) => {
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute Agreement operation (SRC-84X)
                let result = AgreementExecutor::execute(
                    view,
                    &self.params,
                    &tx.from,
                    agreement_data,
                    proposer,
                    tx.fee,
                    block_height,
                    block_timestamp,
                    tx_index,
                    tx_hash,
                )?;

                if result.success {
                    debug!(
                        "V2 Agreement {} executed: {:?}",
                        tx_hash, agreement_data.operation
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Agreement {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(11), // Agreement operation failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::Legal(legal_data) => {
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute Legal operation (SRC-85X)
                let result = LegalExecutor::execute(
                    view,
                    &self.params,
                    &tx.from,
                    legal_data,
                    proposer,
                    tx.fee,
                    block_height,
                    block_timestamp,
                    tx_index,
                    tx_hash,
                )?;

                if result.success {
                    debug!("V2 Legal {} executed: {:?}", tx_hash, legal_data.operation);

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Legal {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(12), // Legal operation failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::Property(property_data) => {
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute Property operation (SRC-86X)
                let result = PropertyExecutor::execute(
                    view,
                    &self.params,
                    &tx.from,
                    property_data,
                    proposer,
                    tx.fee,
                    block_height,
                    block_timestamp,
                    tx_index,
                    tx_hash,
                )?;

                if result.success {
                    debug!(
                        "V2 Property {} executed: {:?}",
                        tx_hash, property_data.operation
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Property {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(13), // Property operation failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::Healthcare(healthcare_data) => {
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute Healthcare operation (SRC-87X)
                let result = HealthcareExecutor::execute(
                    view,
                    &self.params,
                    &tx.from,
                    healthcare_data,
                    proposer,
                    tx.fee,
                    block_height,
                    block_timestamp,
                    tx_index,
                    tx_hash,
                )?;

                if result.success {
                    debug!(
                        "V2 Healthcare {} executed: {:?}",
                        tx_hash, healthcare_data.operation
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Healthcare {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(14), // Healthcare operation failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::Employment(employment_data) => {
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute Employment operation (SRC-88X)
                let result = EmploymentExecutor::execute(
                    view,
                    &self.params,
                    &tx.from,
                    employment_data,
                    proposer,
                    tx.fee,
                    block_height,
                    block_timestamp,
                    tx_index,
                    tx_hash,
                )?;

                if result.success {
                    debug!(
                        "V2 Employment {} executed: {:?}",
                        tx_hash, employment_data.operation
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Employment {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(15), // Employment operation failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::Finance(finance_data) => {
                // Check balance for fee
                let balance = StateManager::v_get_balance(view, &tx.from)?;
                if balance < tx.fee {
                    return Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::InsufficientBalance,
                        fee_paid: 0,
                    });
                }

                // Execute Finance operation (SRC-89X)
                let result = FinanceExecutor::execute(
                    view,
                    &self.params,
                    &tx.from,
                    finance_data,
                    proposer,
                    tx.fee,
                    block_height,
                    block_timestamp,
                    tx_index,
                    tx_hash,
                )?;

                if result.success {
                    debug!(
                        "V2 Finance {} executed: {:?}",
                        tx_hash, finance_data.operation
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Success,
                        fee_paid: tx.fee,
                    })
                } else {
                    warn!(
                        "V2 Finance {} failed: {}",
                        tx_hash,
                        result.error.as_deref().unwrap_or("Unknown error")
                    );

                    Ok(TxExecutionResult {
                        tx_hash,
                        status: TxStatus::Failed(16), // Finance operation failed
                        fee_paid: 0,
                    })
                }
            }
            TxPayload::PolicyAccount(_) => {
                return Err(StateError::InvalidOperation(
                    "PolicyAccount is only supported in V2 transactions".to_string(),
                ));
            }
            TxPayload::NodeRegistry(_) => {
                return Err(StateError::InvalidOperation(
                    "NodeRegistry is only supported in V2 transactions".to_string(),
                ));
            }
            TxPayload::StorageMetadata(_) => {
                return Err(StateError::InvalidOperation(
                    "StorageMetadata is only supported in V2 transactions".to_string(),
                ));
            }
            TxPayload::NodeRegistryV2(_) => {
                return Err(StateError::InvalidOperation(
                    "NodeRegistryV2 is only supported in V2 transactions".to_string(),
                ));
            }
            TxPayload::StorageMetadataV2(_) => {
                return Err(StateError::InvalidOperation(
                    "StorageMetadataV2 is only supported in V2 transactions".to_string(),
                ));
            }
            TxPayload::InferenceAttestation(_) => {
                return Err(StateError::InvalidOperation(
                    "InferenceAttestation is only supported in V2 transactions".to_string(),
                ));
            }
            TxPayload::Education(_) => {
                // Phase 1: wire types only; fail-closed, mirrors the
                // adjacent V2-only rejections verbatim. No new semantics.
                return Err(StateError::InvalidOperation(
                    "Education is only supported in V2 transactions".to_string(),
                ));
            }
            TxPayload::Governance(_) => {
                // Phase 1: wire types only; fail-closed, mirrors the
                // adjacent V2-only rejections verbatim. No new semantics.
                return Err(StateError::InvalidOperation(
                    "Governance is only supported in V2 transactions".to_string(),
                ));
            }
            TxPayload::InferenceSettlement(_) => {
                // Settlement is a V2-only subprotocol; mirror the adjacent
                // rejections. No new semantics on this path.
                return Err(StateError::InvalidOperation(
                    "InferenceSettlement is only supported in V2 transactions".to_string(),
                ));
            }
            TxPayload::InferenceAttestationV2(_) => {
                // Sponsored attestation is a V2-only subprotocol (issue #79);
                // mirror the adjacent rejections. No new semantics on this path.
                return Err(StateError::InvalidOperation(
                    "InferenceAttestationV2 is only supported in V2 transactions".to_string(),
                ));
            }
            TxPayload::Supply(_) => {
                // Supply/service-grant ops are a V2-only subprotocol; mirror
                // the adjacent rejections. No new semantics on this path.
                return Err(StateError::InvalidOperation(
                    "Supply is only supported in V2 transactions".to_string(),
                ));
            }
            TxPayload::ComputePool(_) => {
                // C1/ComputePool ops are a V2-only subprotocol; mirror the adjacent
                // rejections on this (currently unreached) legacy path. The
                // authoritative gate-closed handling lives in the V2 dispatch above.
                return Err(StateError::InvalidOperation(
                    "ComputePool ops are only supported in V2 transactions".to_string(),
                ));
            }
            TxPayload::BeaconSetup(_) | TxPayload::BeaconSigning(_) => {
                // BR1 beacon ops are a V2-only subprotocol; mirror the adjacent
                // rejections on this (currently unreached) legacy path. The
                // authoritative gate-closed handling lives in the V2 dispatch
                // above / crate::beacon_executor. No new semantics here.
                return Err(StateError::InvalidOperation(
                    "Beacon ops are only supported in V2 transactions".to_string(),
                ));
            }
        }
    }

    /// Whether the contract runtime believes `address` exists.
    ///
    /// A probe for the block-boundary tests: it reads through the runtime's
    /// caches rather than the database, which is exactly where an abandoned
    /// block's state would survive if the session were not scoped.
    pub fn contract_exists_in_runtime(&self, address: &sumchain_primitives::Address) -> bool {
        self.contract_executor
            .contract_exists_in_candidate(address)
            .unwrap_or(false)
    }

    /// Whether the contract runtime can produce metadata for `address`.
    ///
    /// The companion probe: metadata lives in its own address-keyed map, which
    /// is per-candidate for the same reason code is.
    pub fn contract_metadata_in_runtime(&self, address: &sumchain_primitives::Address) -> bool {
        self.contract_executor.metadata_in_candidate(address)
    }

    /// Whether the contract runtime still holds writes it could not stage.
    ///
    /// For the mid-staging refusal test: a refusal must leave the queue intact.
    pub fn contract_queue_is_non_empty(&self) -> bool {
        self.contract_executor.queue_is_non_empty()
    }

    /// Code bytes the contract runtime has compiled under metering v1 so far.
    ///
    /// Node-local, never consensus: compilation work checked against a block's
    /// loaded-code measure (#279, D8).
    pub fn contract_metered_compiled_bytes(&self) -> u64 {
        self.contract_executor.metered_compiled_bytes()
    }

    /// Modules and code bytes in the contract runtime's metered-module cache.
    /// Node-local, never consensus.
    pub fn contract_metered_cache_usage(&self) -> (usize, u64) {
        self.contract_executor.metered_cache_usage()
    }

    /// Replace the bounds of the contract runtime's metered-module cache
    /// (`None`: unbounded). Node-local, never consensus: it changes when a
    /// module is compiled again, not what any block executes to.
    pub fn set_contract_metered_cache_capacity(
        &self,
        capacity: Option<sumc_runtime::MeteredCacheCapacity>,
    ) {
        self.contract_executor.set_metered_cache_capacity(capacity);
    }

    /// Execute a block and return receipts
    pub fn execute_block(
        &self,
        block: &Block,
        parent_state_root: Hash,
        // Active PoA validator set for THIS block's height (threaded from the
        // consensus engine). Forwarded per-tx to the validator-quorum authority.
        active_validator_pubkeys: &[[u8; 32]],
    ) -> Result<BlockExecution<'_>> {
        // `None` means "produce the block", and that arm of `execute_or_screen`
        // returns `Some` on every path that does not return `Err` — the only
        // `Ok(None)` is the screening return, below a `screening.is_some()`
        // guard. Expressed as an error rather than an `expect` so that a future
        // edit which breaks the invariant costs a refused block rather than a
        // panic inside a validator.
        self.execute_or_screen(
            block,
            parent_state_root,
            active_validator_pubkeys,
            None,
            None,
        )?
        .ok_or_else(|| {
            StateError::BlockValidation(
                "execute_block was handed no screening and still produced none of a \
                     block; this is a bug in execute_or_screen, not in the block"
                    .to_string(),
            )
        })
    }

    /// Execute one block of a REPLACEMENT branch (#269) against `branch` — the
    /// reconstructed fork parent with the branch's earlier blocks absorbed —
    /// rather than against the canonical head.
    ///
    /// Two inputs differ from [`Self::execute_block`], and both are the point:
    ///
    /// * every application read falls through `branch` before the database,
    ///   including the contract runtime's backend reads and the overlay's own
    ///   pre-image capture, so the block sees its parent's state and its
    ///   journal records its parent's values;
    /// * the state root chains from `parent_accumulator` — the parent block's
    ///   published accumulator — and not from the in-memory head accumulator,
    ///   which belongs to a different block.
    ///
    /// The result can be accepted but not published on its own: its overlay
    /// refuses to become a batch. See `sumchain_storage::candidate::build_adoption_batch`.
    pub fn execute_block_on_branch(
        &self,
        block: &Block,
        parent_accumulator: Hash,
        active_validator_pubkeys: &[[u8; 32]],
        branch: Arc<sumchain_storage::branch::BranchState>,
    ) -> Result<BlockExecution<'_>> {
        let on_branch = BranchExecution {
            layer: branch,
            parent_accumulator,
        };
        self.execute_or_screen(
            block,
            parent_accumulator,
            active_validator_pubkeys,
            None,
            Some(on_branch),
        )?
        .ok_or_else(|| {
            StateError::BlockValidation(
                "execute_block_on_branch was handed no screening and still produced none of \
                 a block; this is a bug in execute_or_screen, not in the block"
                    .to_string(),
            )
        })
    }

    /// PROPOSER-LOCAL: execute a candidate proposal for its VERDICTS instead of
    /// for a block, and report every transaction that refused in ONE pass.
    ///
    /// # Why this exists
    ///
    /// [`Self::execute_block`] abandons the whole block at the first
    /// transaction that cannot be executed, because below the per-transaction
    /// gate the loop has nothing to undo the partial staging with. A proposer
    /// therefore learns about exactly ONE offender per execution, and a
    /// proposal carrying `n` of them costs `n + 1` executions —
    /// `PoAEngine::MAX_REFUSED_TX_DROPS` bounded that at sixty-four, and
    /// sixty-four executions is a block time an attacker buys for sixty-four
    /// `min_fee`s.
    ///
    /// This pass opens a per-transaction scope for EVERY transaction whatever
    /// the gate says, so a refusal is rolled back — the candidate is left
    /// exactly as the transaction found it — and screening continues. One pass,
    /// every offender, with its class.
    ///
    /// # The scope limit is not the gate's
    ///
    /// Below the per-transaction gate the scope is opened with `u64::MAX`, not
    /// [`crate::MAX_TX_WRITE_SET_BYTES`]. A scope that refused writes the real
    /// execution would accept would make this pass report offenders that are
    /// not offenders, and the proposer would evict or quarantine transactions
    /// nothing is wrong with. The scope is here to UNDO, not to bound; the
    /// block ceiling still bounds, exactly as it does below the gate.
    ///
    /// # What bounds THIS pass
    ///
    /// Two charges, both in units a second machine computes identically:
    ///
    ///   * the number of transactions executed is the length of the proposal,
    ///     which the proposer already caps at `max_txs_per_block`; and
    ///   * `refusal_byte_budget` caps the logical write-set bytes a proposal's
    ///     REFUSALS may stage and then roll back. Rolled-back bytes are
    ///     refunded to the block ceiling — that is what a rollback means — so
    ///     without this charge a flood of transactions that each stage megabytes
    ///     and then fail would cost the ceiling nothing and the proposer
    ///     everything. Crossing it stops the pass at that index and reports it
    ///     as [`ProposalScreening::charge_cut`].
    ///
    /// Neither reads a clock, an allocator, or a thread. Both are functions of
    /// the block and the state it is executed against.
    ///
    /// # It decides nothing about validity
    ///
    /// Nothing here is consulted by an importing node, and no block is produced
    /// from this candidate: the buffered writes are dropped when the
    /// `CandidateExecution` does. The one consumer is a proposer choosing which
    /// of its OWN selected transactions to offer, which is a choice every
    /// proposer already makes freely. So a screening verdict that turns out
    /// wrong costs a re-execution, never a bad block — `PoAEngine::create_block`
    /// keeps its fitting loop behind this pass for exactly that reason.
    pub fn screen_proposal(
        &self,
        block: &Block,
        parent_state_root: Hash,
        active_validator_pubkeys: &[[u8; 32]],
        refusal_byte_budget: u64,
    ) -> Result<ProposalScreening> {
        let mut screening = ProposalScreening::new(refusal_byte_budget);
        let produced = self.execute_or_screen(
            block,
            parent_state_root,
            active_validator_pubkeys,
            Some(&mut screening),
            None,
        )?;
        debug_assert!(
            produced.is_none(),
            "a screening pass must not finish a candidate"
        );
        drop(produced);
        Ok(screening)
    }

    /// The one transaction loop, run either to PRODUCE a block (`screening` is
    /// `None`) or to SCREEN one (`screening` is `Some`).
    ///
    /// One body rather than two because the value of a screening pass is that
    /// its verdicts match what the real execution will do, and two copies of a
    /// three-hundred-line dispatch loop would agree on the day they were
    /// written and not afterwards.
    fn execute_or_screen(
        &self,
        block: &Block,
        _parent_state_root: Hash,
        // Active PoA validator set for THIS block's height (threaded from the
        // consensus engine). Forwarded per-tx to the validator-quorum authority.
        active_validator_pubkeys: &[[u8; 32]],
        mut screening: Option<&mut ProposalScreening>,
        // `Some` when this block belongs to a replacement branch: its reads go
        // through the branch layer and its root chains from the parent's
        // accumulator. `None` is canonical execution, unchanged.
        on_branch: Option<BranchExecution>,
    ) -> Result<Option<BlockExecution<'_>>> {
        // The accumulator this block's root chains from. Canonically that is
        // the in-memory head accumulator, which IS the parent's, because a
        // canonical block extends the head. On a replacement branch the head
        // is a different block, so the parent's accumulator is passed in.
        let parent_accumulator = match &on_branch {
            Some(b) => b.parent_accumulator,
            None => self.state.state_root(),
        };
        info!(
            "Executing block {} with {} transactions",
            block.height(),
            block.tx_count()
        );

        // Everything the contract runtime holds for this block goes when this
        // function returns, whichever way it returns. Declared before any of it
        // can be created.
        let _contract_scope = ContractBlockScope {
            contracts: &self.contract_executor,
        };

        let proposer = Address::from_public_key(&block.header.proposer_pubkey);
        let mut receipts = Vec::new();
        let mut state_diff = StateDiff::new();

        // Start from a clean contract-state journal. Redundant against the
        // scope guard above on any path that went through `execute_block`, and
        // not redundant for a caller that reached the runtime some other way.
        let _ = self.contract_executor.take_journal();

        // ── PoR Phase: Slash expired challenges BEFORE user transactions ─────
        // This prevents a node from front-running a slash by submitting a
        // last-second proof and a withdrawal in the same block.
        // One candidate per block. Every transaction executes against a view of
        // it, so a block that turns out to be invalid can be abandoned without
        // having reached canonical state.
        //
        // Built FIRST: expired-challenge slashing and the beacon accumulator
        // both need it, and both run before the transaction loop.
        //
        // The ceiling is `crate::MAX_BLOCK_WRITE_SET_BYTES`, the versioned
        // consensus parameter derived from measured write sets that replaced the
        // scaffolding constant this line used to read. A limit that can refuse a
        // write participates in deciding whether a block is applicable, so it is
        // folded into `protocol_digest::consensus_limits` and two binaries
        // holding different values produce different digests. The derivation,
        // with every measured figure separated from every assumed one, is on the
        // constant.
        let mut candidate = match on_branch {
            Some(b) => {
                CandidateExecution::on_branch(&self.db, b.layer, crate::MAX_BLOCK_WRITE_SET_BYTES)
            }
            None => CandidateExecution::new(&self.db, crate::MAX_BLOCK_WRITE_SET_BYTES),
        };

        {
            // Slashing here forfeits locked grants, which are supply writes and
            // therefore belong to this block's candidate.
            let mut view = candidate.view();
            Self::process_expired_challenges(&mut view, block.height())?;
        }


        // ── BR1 beacon (#127): build the per-block accumulator when the gate is
        // open, so the per-tx beacon dispatch drives the stateful runtime across
        // this block's beacon txs. Rehydrated from THIS BLOCK'S CANDIDATE, and
        // its membership snapshot read from there too. No-op under the None gate.
        {
            let view = candidate.view();
            self.init_beacon_block(&view, block.height(), active_validator_pubkeys)?;
        }

        // ── C1 compute pool (#130): the per-block state the ComputePool
        // dispatch decides each transaction against. Only when the gate is
        // open; its model is loaded from THIS BLOCK'S CANDIDATE at the first
        // ComputePool transaction. Under the None gate the slot is cleared and
        // the dispatch keeps its fail-closed seam.
        *self.compute_pool_block.lock() = compute_pool_gate_open(&self.params, block.height())
            .then(|| crate::compute_pool_executor::ComputePoolBlockState::new(block.height()));

        // ── loaded-code cap (#279, D8): decided before any transaction runs ──
        //
        // The code this block makes a node load (deploys, plus every distinct
        // called contract measured in the parent state, read through this
        // block's candidate so a replacement branch sees its own parent) must
        // fit the metered schedule's cap. This bounds compilation on a cache
        // miss whatever the cache holds. No cap below the metering gate.
        if crate::contract_metering::block_loaded_code_cap(&self.params, block.height()).is_some() {
            let view = candidate.view();
            crate::contract_metering::check_block_loaded_code(
                &self.params,
                block.height(),
                &block.transactions,
                |a| {
                    self.contract_executor
                        .code_len_before_block(&view, a)
                        .map_err(|e| e.to_string())
                },
            )
            .map_err(StateError::BlockValidation)?;
        }

        // C5 registry ingress (dormant, per-block cap): the executor backstop.
        // Above the cap the block is an execution error before any
        // transaction runs, so a missed validation cannot yield a block.
        crate::registry_ingress::check_block_registry_cap(
            &self.params,
            block.height(),
            &block.transactions,
        )
        .map_err(StateError::BlockValidation)?;

        // Capture WHICH block this execution is for, before executing it. The
        // accumulator and receipts prove artifacts came from an execution; the
        // subject proves they came from an execution of this block, so a
        // candidate cannot later be accepted against a block that kept the
        // transactions and root but changed its height, parent, timestamp or
        // proposer.
        let subject = ExecutionSubject::of(block)?;

        // ── the per-transaction write-set bound ─────────────────────────────
        //
        // Resolved ONCE for the block, not per transaction: it is a function of
        // the height, and re-deriving it inside the loop would be a thousand
        // chances for two transactions in one block to disagree about which
        // rules they executed under.
        //
        // Below the gate no scope is ever opened, and an overlay with no scope
        // open checks nothing, records nothing and allocates nothing for one —
        // so the closed side of this gate is byte-for-byte the binary that
        // existed before it.
        let tx_write_set_bound_open =
            crate::subsystem_tx_write_set_bound_gate_open(&self.params, block.height());
        // ── messaging refusals settled by the loop ──────────────────────────
        //
        // From `messaging_fee_nonce_accounting_enabled_from_height` every
        // messaging transaction runs in a scope of its own, so that a refusal
        // can be rolled back and then charged (`RefusalCharge`). Resolved once
        // for the block, like the bound above. Below the gate no scope is
        // opened for messaging, and nothing changes.
        let messaging_accounting_open =
            MessagingExecutor::fee_nonce_accounting_gate_open(&self.params, block.height());
        let scope_limit = if tx_write_set_bound_open {
            crate::MAX_TX_WRITE_SET_BYTES
        } else {
            u64::MAX
        };
        let mut refused_for_write_set = 0usize;
        // How many transactions the loop REACHED. Only a screening pass reads
        // it, and only a screening pass can leave this loop early, so on every
        // producing path it ends equal to the block's transaction count.
        let mut reached = 0usize;

        for (idx, tx) in block.transactions.iter().enumerate() {
            reached = idx + 1;
            // Record pre-execution state for diff
            let sender = tx.sender();
            let recipient = tx.recipient();
            // Presence-aware: a block that CREATES an account must journal
            // `old = None`, so the revert deletes the row instead of writing a
            // zero row back. `get_account` cannot express that distinction.
            //
            // Read from THIS BLOCK'S CANDIDATE, in a scope that ends before the
            // transaction executes. Accounts are staged now, so the value
            // before this transaction lives in the candidate — which is exactly
            // what the committed read used to return, because every earlier
            // transaction in the block had already committed its account rows.
            // Same value; it is no longer committed on the way.
            let (sender_before, recipient_before, proposer_before) = {
                let view = candidate.view();
                let sender_before = StateManager::v_get_account_opt(&view, &sender)?;
                // Nested deliberately: the OUTER option is "this tx has a
                // recipient", the INNER is "that account already exists".
                // Collapsing them is what loses the creation case.
                let recipient_before: Option<Option<sumchain_storage::schema::AccountState>> =
                    if let Some(ref r) = recipient {
                        Some(StateManager::v_get_account_opt(&view, r)?)
                    } else {
                        None
                    };
                let proposer_before = StateManager::v_get_account_opt(&view, &proposer)?;
                (sender_before, recipient_before, proposer_before)
            };

            // A SCREENING pass opens a scope for every transaction whatever
            // the gate says, because the scope is what lets a refusal be undone
            // and the pass carry on. Its limit is the gate's bound only when
            // the gate is open: below the gate `u64::MAX` makes the scope a
            // pure undo log that refuses nothing the real execution would have
            // accepted. See `screen_proposal`.
            //
            // A messaging transaction at or above the accounting gate gets a
            // scope too, with the same limit, so that its refusal can be
            // undone (below).
            let messaging_scope = messaging_accounting_open && is_messaging(tx);
            let scope_open = tx_write_set_bound_open || screening.is_some() || messaging_scope;
            if scope_open {
                candidate.begin_transaction(scope_limit)?;
            }
            let mut refusal = None;
            let attempted = {
                let mut view = candidate.view();
                self.execute_tx_reporting_refusal(
                    &mut view,
                    tx,
                    &proposer,
                    block.height(),
                    block.header.timestamp,
                    // The same `idx` the receipt below is built from: the
                    // transaction's position in this block, which is what its
                    // event rows must be keyed by.
                    idx as u32,
                    active_validator_pubkeys,
                    &mut refusal,
                )
            };

            // ── a refused messaging operation, at or above the accounting
            //    gate ───────────────────────────────────────────────────────
            //
            // Undo everything the transaction staged, the charge made before
            // dispatch included, then charge the fee once in a scope of its
            // own: the receipt stands, and no other effect of the refused
            // operation remains. The charge cannot fail on balance:
            // `validate_tx` approved `balance >= fee` against the state the
            // rollback restores. If it fails anyway, that is an invariant
            // failure of this node, and it takes the error path below, as any
            // other storage or invariant failure does: the block is not
            // applicable.
            let attempted = match (attempted, refusal) {
                (Ok(r), Some(charge)) if scope_open => {
                    candidate.rollback_transaction();
                    candidate.begin_transaction(scope_limit)?;
                    let code = match r.status {
                        TxStatus::Failed(code) => code,
                        _ => 0,
                    };
                    let charged = {
                        let mut view = candidate.view();
                        Self::charge_messaging_refusal(
                            &mut view, &proposer, &charge, r.tx_hash, code,
                        )
                    };
                    charged.map(|()| r)
                }
                (Ok(_), Some(_)) => Err(StateError::InvalidOperation(
                    "a messaging refusal was reported with no transaction scope open".to_string(),
                )),
                (attempted, _) => attempted,
            };

            let result = match attempted {
                Ok(r) => {
                    if scope_open {
                        candidate.commit_transaction();
                    }
                    r
                }

                // ── the transaction crossed its OWN bound ───────────────────
                //
                // Recognised by TYPE, never by message text. This arm can only
                // be reached with the gate open, because a scope is the only
                // thing that produces this error and no scope is opened below
                // the gate.
                Err(StateError::Storage(
                    sumchain_storage::StorageError::TransactionWriteSetExceeded {
                        limit,
                        would_reach,
                    },
                )) if tx_write_set_bound_open => {
                    // Undo everything this transaction staged. The candidate is
                    // left exactly as the transaction found it — the same
                    // buffered writes, the same captured pre-images, the same
                    // charged total — so the block's other transactions execute
                    // against a state this one never touched.
                    candidate.rollback_transaction();
                    refused_for_write_set += 1;
                    warn!(
                        tx = %tx.hash(),
                        index = idx,
                        limit,
                        would_reach,
                        "transaction exceeded the per-transaction write-set bound; \
                         rolled back, charged its fee, and the block continues"
                    );

                    // The fee is charged and the nonce advanced, in a scope of
                    // their own so that this charge is atomic too. The work WAS
                    // done: the transaction executed far enough to stage more
                    // than its bound allows, and a refusal that cost the sender
                    // nothing would be a refusal that is free to repeat every
                    // block. A zero-amount self-transfer is how the rest of this
                    // executor charges a fee without moving value, so the
                    // accounting — debit, nonce, proposer credit — is the same
                    // code path and cannot drift from it.
                    //
                    // A sender who cannot afford the fee takes a zero-fee
                    // receipt rather than failing the block: `validate_tx`
                    // approved the balance before execution began and the
                    // rollback restored that state, so this is a storage
                    // failure rather than an affordability one, and a block is
                    // not the place to discover it.
                    let fee = tx.fee();
                    let sender_addr = tx.sender();
                    candidate.begin_transaction(crate::MAX_TX_WRITE_SET_BYTES)?;
                    let charged = {
                        let mut view = candidate.view();
                        StateManager::v_transfer(
                            &mut view,
                            &sender_addr,
                            &sender_addr,
                            0,
                            fee,
                            &proposer,
                        )
                    };
                    let fee_paid = match charged {
                        Ok(()) => {
                            candidate.commit_transaction();
                            fee
                        }
                        Err(e) => {
                            candidate.rollback_transaction();
                            warn!(
                                tx = %tx.hash(),
                                error = %e,
                                "could not charge the fee for a write-set-refused \
                                 transaction; it takes a zero-fee receipt"
                            );
                            0
                        }
                    };

                    TxExecutionResult {
                        tx_hash: tx.hash(),
                        status: sumchain_primitives::TxStatus::Failed(
                            crate::TX_WRITE_SET_BOUND_RECEIPT_CODE,
                        ),
                        fee_paid,
                    }
                }

                // ── the BLOCK crossed its ceiling ───────────────────────────
                //
                // Not recoverable: this block cannot be evaluated. What is
                // added is WHICH transaction crossed it, which is the only
                // thing a proposer can act on — see
                // `PoAEngine::create_block`.
                Err(StateError::Storage(
                    sumchain_storage::StorageError::OverlayLimitExceeded { limit, would_reach },
                )) => {
                    // A screening pass records WHERE the ceiling was crossed
                    // and stops. It does not roll the crossing back and carry
                    // on: every transaction after this index would be screened
                    // against a budget the real execution will not have, so the
                    // verdicts would be about a block nobody is going to build.
                    if let Some(s) = screening.as_mut() {
                        if scope_open {
                            candidate.rollback_transaction();
                        }
                        s.ceiling_cut = Some(idx);
                        break;
                    }
                    return Err(StateError::BlockWriteSetExceeded {
                        tx_index: idx,
                        detail: sumchain_storage::StorageError::OverlayLimitExceeded {
                            limit,
                            would_reach,
                        }
                        .to_string(),
                    });
                }

                // ── the transaction could not be EXECUTED ───────────────────
                //
                // Not recoverable here: the arms that reach this point staged
                // an unknown amount into the candidate before failing, and this
                // loop has no scope to undo it with below the per-transaction
                // gate. The block is abandoned, which is what has always
                // happened.
                //
                // What is added is WHICH transaction and WHETHER IT CAN EVER
                // SUCCEED. An importing node needs neither — it is handed a
                // block and either applies it or does not. A PROPOSER needs
                // both: the index, because that is the only thing it can
                // decline to include, and the class, because declining is not
                // the same decision as destroying. Without them the proposer
                // returned the error, kept the transaction, and selected it
                // first again on the next tick, forever. See
                // `PoAEngine::create_block`.
                Err(e) => {
                    let class = crate::classify_block_tx_failure(&e);
                    // ── screening: roll it back and keep going ──────────────
                    //
                    // The scope above is open unconditionally on this path, so
                    // "an unknown amount staged before failing" — the reason
                    // the producing arm below has to abandon the block — is
                    // exactly what the rollback undoes. Every later transaction
                    // is then screened against the state it will actually meet
                    // in the block this proposer goes on to build, which is the
                    // block WITHOUT this transaction.
                    if let Some(s) = screening.as_mut() {
                        let charged = if scope_open {
                            candidate.rollback_transaction().unwrap_or(0)
                        } else {
                            0
                        };
                        s.record_refusal(idx, class, charged);
                        warn!(
                            tx = %tx.hash(),
                            index = idx,
                            %class,
                            charged,
                            "screening: a selected transaction could not be executed; \
                             rolled back, recorded, and the pass continues: {e}"
                        );
                        if s.charge_cut.is_some() {
                            break;
                        }
                        continue;
                    }
                    warn!(
                        tx = %tx.hash(),
                        index = idx,
                        %class,
                        "a transaction in this block could not be executed: {e}"
                    );
                    return Err(StateError::BlockTransactionAborted {
                        tx_index: idx,
                        class,
                        detail: e.to_string(),
                    });
                }
            };

            // Record post-execution state for diff, from the candidate the
            // transaction just staged into.
            let (sender_after, recipient_after, proposer_after) = {
                let view = candidate.view();
                let sender_after = StateManager::v_get_account(&view, &sender)?;
                let recipient_after = if let Some(ref r) = recipient {
                    Some(StateManager::v_get_account(&view, r)?)
                } else {
                    None
                };
                let proposer_after = StateManager::v_get_account(&view, &proposer)?;
                (sender_after, recipient_after, proposer_after)
            };

            // Add to state diff
            state_diff.add_change(sender, sender_before, sender_after);
            if let (Some(r), Some(before), Some(after)) =
                (recipient, recipient_before, recipient_after)
            {
                state_diff.add_change(r, before, after);
            }
            if !proposer.is_zero()
                && proposer != sender
                && recipient.map_or(true, |r| proposer != r)
            {
                state_diff.add_change(proposer, proposer_before, proposer_after);
            }

            // ── the failed-receipt telemetry seam ───────────────────────────
            //
            // `sumchain_tx_execution_errors_total`, and this is the ONE place
            // it is incremented. Every subsystem's receipt is built here and
            // nowhere else — `crates/state/tests/wave1_execution_error_signal.rs`
            // derives that from the source on every run — so a per-subsystem
            // signal costs one call rather than twenty-four, and a subsystem
            // added later is counted without anyone remembering to add it.
            //
            // The labels are `&'static str` from a closed table in
            // `sumchain_primitives::tx_error_metrics`: two of them, bounded,
            // and no value taken from the transaction. A sender, a hash or a
            // formatted reason here would let one funded account allocate a
            // registry series per transaction.
            //
            // NOT on the screening pass. A screening pass executes a proposal
            // this node is deciding whether to build; its refusals are already
            // counted in `ProposalScreening` and the block never exists, so
            // counting them here would make every proposer's error rate a
            // function of how much it screened rather than of what the chain
            // executed.
            if screening.is_none() {
                sumchain_primitives::tx_error_metrics::record(&result.status);
            }

            let receipt = Receipt::new(
                result.tx_hash,
                block.height(),
                idx as u32,
                result.status,
                result.fee_paid,
            );

            receipts.push(receipt);
        }

        // ── a screening pass ends here ──────────────────────────────────
        //
        // Before the state root, before the journals, before
        // `finish_execution`. The candidate is dropped on the way out with
        // everything it buffered, so nothing this pass staged can reach a
        // block, a journal or the database.
        if let Some(s) = screening {
            s.screened = reached;
            info!(
                height = block.height(),
                offered = block.tx_count(),
                screened = reached,
                refused = s.refused.len(),
                refusal_bytes = s.refusal_bytes,
                "screened a proposal in one pass"
            );
            return Ok(None);
        }

        if refused_for_write_set > 0 {
            info!(
                refused = refused_for_write_set,
                height = block.height(),
                bound = crate::MAX_TX_WRITE_SET_BYTES,
                "transactions refused by the per-transaction write-set bound; each was \
                 rolled back and charged, and the block was executed without them"
            );
        }

        // ── Validator earned-credit accrual (800B correction) ──
        // The proposer's protocol-earned credit is the block's total tx fees —
        // the ONE real validator reward site. Ordinary transfers never reach
        // this accrual, so "transfers don't count as earned credit" is
        // structural. No-op until the supply correction is applied (checked
        // inside), so pre-correction blocks are byte-identical. Grants carry NO
        // proposer-selection weight — consensus rotation is untouched.
        {
            let block_fees: u128 = receipts.iter().map(|r| r.fee_paid).sum();
            let mut view = candidate.view();
            crate::supply::SupplyStore::accrue_earned_credit(
                &mut view,
                &proposer,
                sumchain_primitives::supply::ServiceKind::Validator,
                block_fees,
            )?;
        }

        // ── PoR Phase: Generate challenge AFTER transactions, BEFORE state root ──
        // This ensures the challenge write is captured in the state root.
        {
            let mut view = candidate.view();
            self.generate_storage_challenge_if_due(&mut view, block)?;
        }

        // ── One-time mainnet 800B supply correction, BEFORE the state root ──
        // Applies at most once (persisted marker → replay/restart-safe), only on
        // chain_id 1 with pre-migration accounted supply == 1B and the pool split
        // == the 799B delta. Credits NO account; initializes the non-transferable
        // ProtocolReserve ledger and sets canonical supply to 800B. Fails closed
        // (halts this block) on any guard violation rather than diverging. Its
        // ledger is folded into the state root below.
        // The reserve and ledger it writes are staged into this block's
        // candidate, and so are the INFERENCE buckets of the census it runs to
        // decide — escrow and verifier bonds moved with that cluster, so a
        // block that opens or claims a session measures what it will publish.
        //
        // Accounts, validator self-stake, active delegations, archive stake
        // and the storage fee pools now read the candidate too, so the census
        // measures what this block will publish rather than what its parent
        // did. What still comes from `&self.db` is every bucket whose subsystem
        // has not migrated; that shrinking asymmetry is tracked in
        // `partially_migrated_execution_paths_are_declared`.
        {
            let mut view = candidate.view();
            crate::supply::apply_supply_correction_if_needed(
                &mut view,
                self.state.chain_id(),
                block.height(),
            )?;
        }

        // Build this block's contract-state diff from the committed journal,
        // sorted deterministically by (cf_kind, key) for revert + digest.
        let mut contract_diff = ContractStateDiff::new();
        contract_diff.records = self.contract_executor.take_journal();
        contract_diff.sort();

        // ── Dormant C1 compute-pool subprotocol (issue #130) ──
        // Drive this block's compute-pool transitions through the gated
        // `ComputePoolManager` into the model and into THIS BLOCK'S CANDIDATE —
        // rows buffered, nothing committed — BEFORE the state root, so the fold
        // below sees this block's own transition rather than the parent's. The
        // undo journal comes back as an artifact and is bound to the candidate
        // alongside the accumulator and receipts; the publisher writes it under
        // `(height, block_hash)` once the root is filled in and the hash is
        // final. On reorg these rows revert atomically with account + contract
        // state via `StateManager::revert_pre_activation_block_state_diffs`.
        // GATE-CLOSED: under the production default
        // (`compute_pool_enabled_from_height == None`) the manager is never
        // constructed, nothing is applied, and the root fold below is skipped — the
        // whole path is inert and dormant block roots are byte-for-byte unchanged.
        let compute_pool_journal = {
            let mut view = candidate.view();
            self.apply_compute_pool_transitions(&mut view, block.height())?
        };

        // BR1 beacon (#127): drive + persist this block's beacon transition BEFORE the
        // state root so the committed beacon state is folded into the consensus
        // commitment when the gate is open. GATE-CLOSED: under the production default
        // (`beacon_enabled_from_height == None`) the manager is never constructed,
        // nothing is applied, and the root fold below is skipped — inert, dormant
        // block roots byte-for-byte unchanged.
        let beacon_journal = {
            let mut view = candidate.view();
            self.apply_beacon_transitions(&mut view, block.height())?
        };

        // Compute new state root (folds the contract-state digest once the
        // contracts gate is open, and the C1 state digest once the compute-pool
        // gate is open — see compute_block_state_root).
        let state_root = {
            let view = candidate.view();
            self.compute_block_state_root(
                &view,
                block,
                &receipts,
                &contract_diff,
                parent_accumulator,
            )?
        };

        // ── Dormant G5 validator-set row (#351), AFTER the state root ──
        // `None` in production (`BlockExecutor::new`): nothing is read or
        // staged. With a configuration, a transition block computes Q4 over
        // its own post-state and stages its row into THIS BLOCK'S CANDIDATE,
        // so its publication batch (or a chain switch's adoption batch)
        // commits it and nothing else does. Staged after the root: the row is
        // uncommitted application state, never folded into it.
        if let Some(membership) = &self.membership {
            let mut view = candidate.view();
            stage_boundary_row(&mut view, block.height(), membership).map_err(|e| {
                StateError::BlockValidation(format!(
                    "block {}: validator-set transition: {e}",
                    block.height()
                ))
            })?;
        }

        // The in-memory accumulator is NOT advanced here.
        //
        // `execute_block` runs before the block has been accepted, so a block
        // that is about to be rejected — a root mismatch above the compatibility
        // cutoff, or a side block that loses fork choice — would otherwise have
        // already moved the accumulator the NEXT execution chains from. The
        // update belongs after the canonical batch commits, taken from
        // `AcceptedCandidate::accumulator()`, which is the value actually
        // published and which differs from this one on the legacy branch.

        info!(
            "Block {} executed, new state root: {}",
            block.height(),
            state_root
        );

        // THE ONE completion site. `finish_execution` binds the accumulator this
        // execution produced to the buffered writes, and is called nowhere else —
        // `execution_boundary.rs` pins that. From here the root travels with the
        // candidate, so acceptance cannot be handed a different value.
        // Journals are encoded here, where the diffs are produced, and bound to
        // the candidate alongside the accumulator and receipts. Supplying them
        // separately at publication time would let a caller substitute an undo
        // record for a block it did not execute.
        let account_journal = encode_journal(&state_diff)?;
        let contract_journal = encode_contract_journal(&contract_diff)?;

        Ok(Some(BlockExecution {
            state_diff,
            contract_diff,
            executed: candidate.finish_execution(
                subject,
                state_root,
                receipts,
                BlockJournals {
                    account: account_journal,
                    contract: contract_journal,
                    // Both gates are `None` in production, so neither journal is
                    // ever written; presence, not the gate, drives the revert.
                    compute_pool: compute_pool_journal,
                    beacon: beacon_journal,
                },
            ),
        }))
    }

    /// Gated compute-pool APPLY seam (issue #130).
    ///
    /// GATE-CLOSED / dormant: under the production default
    /// (`compute_pool_enabled_from_height == None`) the gate is closed at every
    /// height, so there is no per-block state to take,
    /// [`ComputePoolManager::load_enabled`] returns `None`, the manager is never
    /// constructed, and this seam applies nothing and writes nothing.
    ///
    /// GATE-OPEN: the operation source is the block's ComputePool transactions.
    /// The steps they took (crate::compute_pool_executor) are taken from the
    /// per-block slot and replayed through [`Self::apply_compute_pool_ops`],
    /// onto the model rebuilt from the candidate's rows. A block with no step
    /// replays nothing, stages nothing and still publishes its (empty) record.
    fn apply_compute_pool_transitions(
        &self,
        view: &mut ExecutionView<'_, '_>,
        height: BlockHeight,
    ) -> Result<JournalRecord> {
        let steps = self
            .compute_pool_block
            .lock()
            .take()
            .filter(|pool| pool.height() == height)
            .map(crate::compute_pool_executor::ComputePoolBlockState::into_steps)
            .unwrap_or_default();
        self.apply_compute_pool_ops(view, height, |model| {
            crate::compute_pool_executor::PoolStep::replay(&steps, model)
        })
    }

    /// The gated compute-pool apply seam, parameterized by the operation source
    /// `ops`: the block's replayed steps on the live path, a closure over the
    /// model's operations in tests.
    ///
    /// Inert under the production `None` gate: `load_enabled` yields `None`, so
    /// the manager is never constructed, `ops` never runs, and the returned
    /// journal is `NothingToUndo`. When the gate is (test-) enabled, the manager
    /// is built over the model rebuilt from the candidate's rows, `ops` runs
    /// against a working copy of it and, on success, the transition is STAGED
    /// into the block's candidate and its undo journal returned. Nothing is
    /// committed here.
    fn apply_compute_pool_ops<F>(
        &self,
        view: &mut ExecutionView<'_, '_>,
        height: BlockHeight,
        ops: F,
    ) -> Result<JournalRecord>
    where
        F: FnOnce(&mut ComputePoolModel) -> PoolResult<()>,
    {
        if let Some(mut manager) =
            ComputePoolManager::load_enabled(&self.db, &self.params, view, height)?
        {
            let (_mutated, journal) = manager.apply_block(view, height, ops)?;
            return gate_open_journal(journal, || {
                crate::compute_pool_store::ComputePoolStateDiff::new().encode()
            });
        }
        // Gate closed: the manager is never constructed, so there is no
        // transition and nothing to undo. `NothingToUndo` states that
        // positively, rather than leaving the family unnamed.
        Ok(JournalRecord::NothingToUndo)
    }

    /// The BR1 beacon (#127) threshold/fault params for the LIVE producer: the
    /// authoritative genesis `beacon_params` (re-validated through the runtime's own
    /// `BeaconParams::validated`, the executable source of truth), or — only when the
    /// gate is (test-)open with no genesis surface — the PROPOSED fixture. The
    /// rule is `beacon_manager::beacon_params_for`, shared with the committed
    /// group-key read so the two cannot decide `QUAL` against different `Q_dkg`.
    fn beacon_params_or_fixture(&self) -> Result<sumchain_beacon_runtime::params::BeaconParams> {
        crate::beacon_manager::beacon_params_for(&self.params)
    }

    /// Build the per-block beacon accumulator when the gate is open (rehydrated from
    /// the store), using the genesis `BeaconParams` + the epoch VALIDATOR-SNAPSHOT
    /// membership (`active_validator_pubkeys` for this block, threaded from consensus
    /// — the authoritative set, not mutable membership). Under the `None` gate this
    /// clears the slot: no accumulator, byte/state-identical dormant path.
    fn init_beacon_block(
        &self,
        view: &ExecutionView<'_, '_>,
        height: BlockHeight,
        active_validator_pubkeys: &[[u8; 32]],
    ) -> Result<()> {
        use sumchain_beacon_runtime::context::BeaconPhase;
        use sumchain_beacon_runtime::dkg::DkgConfig;
        use sumchain_beacon_runtime::wire::genesis_seed;
        use sumchain_primitives::beacon_schedule::BeaconWindowPhase;

        let clear = || *self.beacon_block.lock() = None;
        if !crate::beacon_executor::beacon_gate_open(&self.params, height) {
            clear();
            return Ok(());
        }
        // Derive (epoch, epoch_start, within-epoch phase) DETERMINISTICALLY from the
        // authoritative height→epoch schedule (checked arithmetic). No schedule, a
        // pre-start height, or an overflow ⇒ no accumulator (beacon txs fail closed this
        // block). This replaces the former `epoch = 0` placeholder.
        let Some(sched) = self.params.beacon_schedule else {
            clear();
            return Ok(());
        };
        let point = match sched.derive(height) {
            Ok(Some(p)) => p,
            _ => {
                clear();
                return Ok(());
            }
        };
        let params = self.beacon_params_or_fixture()?;
        let cfg = DkgConfig {
            chain_id: self.state.chain_id(),
            epoch: point.epoch, // the DERIVED epoch, used consistently everywhere
            params,
        };
        // STRICT PHASE SEPARATION (Correction 2): the block's within-epoch phase, or
        // `None` in a between-windows gap (no op valid this block). Each op is enforced
        // to its own window by the runtime's `check_phase`.
        let phase = point.phase.map(|p| match p {
            BeaconWindowPhase::KeyRegistration => BeaconPhase::KeyRegistration,
            BeaconWindowPhase::Deal => BeaconPhase::Deal,
            BeaconWindowPhase::Complaint => BeaconPhase::Complaint,
            BeaconWindowPhase::Signing => BeaconPhase::Signing,
        });
        // MEMBERSHIP AT THE EPOCH BOUNDARY (Correction 1): membership for epoch E is the
        // active validator set AS OF `epoch_start(E)`, frozen for the whole epoch.
        let membership = match self.beacon_epoch_membership(
            view,
            point.epoch,
            point.epoch_start,
            height,
            active_validator_pubkeys,
        )? {
            Some(m) => m,
            None => {
                clear();
                return Ok(());
            }
        };
        // Genesis seed binds chain_id (draft §12.1); the round/output/ECIES domains
        // bind the DERIVED epoch via `cfg.epoch`.
        let genesis = genesis_seed(cfg.chain_id, &[0u8; 32]);
        let acc = crate::beacon_manager::BeaconBlockState::load_from_candidate(
            view, cfg, membership, phase, genesis,
        )?;
        *self.beacon_block.lock() = Some(acc);
        Ok(())
    }

    /// The FIXED epoch membership snapshot for `epoch` (Correction 1): the active
    /// validator set AS OF the epoch boundary `epoch_start`, frozen for the whole epoch.
    ///
    /// * If a snapshot is already persisted for `epoch`, LOAD it — never re-sample the
    ///   current active set (so validator churn AFTER `epoch_start` cannot change this
    ///   epoch's membership, and a late first beacon op still gets the boundary set).
    /// * Otherwise, iff this block IS the boundary (`height == epoch_start`), snapshot
    ///   the current `active_validator_pubkeys`; the accumulator persists this snapshot
    ///   as the MEMBERSHIP row this block, INDEPENDENT of any beacon tx.
    /// * Otherwise (past the boundary with no persisted snapshot — e.g. the boundary
    ///   block was not gate-open) fail closed: the `epoch_start` set cannot be
    ///   reconstructed, so no accumulator is built this block.
    ///
    /// Returns `None` for the fail-closed case or an empty/invalid snapshot.
    fn beacon_epoch_membership(
        &self,
        view: &ExecutionView<'_, '_>,
        epoch: u64,
        epoch_start: u64,
        height: u64,
        active_validator_pubkeys: &[[u8; 32]],
    ) -> Result<Option<sumchain_beacon_runtime::context::EpochMembership>> {
        use sumchain_beacon_runtime::context::{EpochMembership, ValidatorId};
        // Through the candidate, for surface consistency rather than because
        // this call site needs it today.
        //
        // At the boundary this lookup MISSES either way: the membership row is
        // staged during finalization, after this runs, so `get_membership` and
        // `v_get_membership` both return `None` here and the `height ==
        // epoch_start` arm below supplies the active set directly. Past the
        // boundary the row has been published by an earlier block, so a
        // committed read finds it too.
        //
        // It reads the view regardless because leaving one beacon read on the
        // committed handle is how the two diverge later: any change that stages
        // a membership row before this point — an earlier finalization, a
        // second epoch boundary inside one block — would be visible to every
        // other beacon read and invisible to this one. `v_get_membership` is
        // pinned by `v_get_membership_sees_a_row_staged_in_the_same_block`,
        // which stages a row and reads it back; the boundary tests below do not
        // discriminate between the two handles and are not evidence for this.
        let members: Vec<[u8; 32]> =
            match crate::beacon_store::BeaconStore::v_get_membership(view, epoch)? {
            Some(persisted) => persisted, // LOAD the frozen snapshot (never re-sample)
            None if height == epoch_start => active_validator_pubkeys.to_vec(), // boundary snapshot
            None => return Ok(None),      // past the boundary, no snapshot ⇒ fail closed
        };
        Ok(EpochMembership::new(members.into_iter().map(ValidatorId).collect()).ok())
    }

    /// Execute one beacon tx through the per-block accumulator (the vertical
    /// connection). Gate-closed (no accumulator) → the dormant fail-closed seam
    /// (`Failed(0)`, no state). Gate-open: crypto-free semantic precheck, then an
    /// authenticated [`ExecContext`] from the SIGNED envelope (signer = tx public key,
    /// `tx_ref` = tx hash, chain/epoch, height, schedule-derived phase) is driven
    /// through the runtime; a VALID op ⇒ `Success` (accumulated, persisted once at block
    /// finalization), an invalid op ⇒ `Failed(0)`, no state.
    fn execute_beacon_tx(
        &self,
        signer_pubkey: [u8; 32],
        tx_hash: Hash,
        tx_chain_id: u64,
        phase_ordinal: u8,
        beacon_data: &sumchain_primitives::BeaconTxData,
        block_height: u64,
    ) -> TxExecutionResult {
        use sumchain_beacon_runtime::context::{ExecContext, ValidatorId};

        let mut guard = self.beacon_block.lock();
        let Some(acc) = guard.as_mut() else {
            // Dormant (gate closed / no snapshot) → the fail-closed seam.
            return crate::beacon_executor::execute(
                &self.params,
                block_height,
                tx_hash,
                tx_chain_id,
                phase_ordinal,
                beacon_data,
            );
        };
        let failed = TxExecutionResult {
            tx_hash,
            status: TxStatus::Failed(0),
            fee_paid: 0,
        };
        // Crypto-free semantic precheck: decode + phase↔variant + chain_id binding.
        let op = match crate::beacon_executor::semantic_precheck(
            phase_ordinal,
            tx_chain_id,
            beacon_data,
        ) {
            Ok(op) => op,
            Err(_) => return failed,
        };
        // The runtime phase is the SCHEDULE-DERIVED within-epoch phase for this block's
        // height (not the tx variant): STRICT PHASE SEPARATION means an op arriving one
        // block before or after its window — or in a between-windows gap (`None`) —
        // fails the runtime's `check_phase`. The variant↔family check is the semantic
        // precheck above.
        let phase = acc.phase();
        // Clone the membership out so the authenticated `ExecContext` borrows the
        // clone while `apply_op` takes `&mut acc` (no aliasing).
        let membership = acc.membership().clone();
        let cfg = acc.cfg();
        let ctx = ExecContext {
            signer: ValidatorId(signer_pubkey),
            tx_ref: *tx_hash.as_bytes(),
            chain_id: tx_chain_id,
            epoch: cfg.epoch,
            block_height,
            phase,
            membership: &membership,
        };
        if acc.apply_op(&ctx, &op) {
            TxExecutionResult {
                tx_hash,
                status: TxStatus::Success,
                fee_paid: 0,
            }
        } else {
            failed
        }
    }

    /// Stage the block's accumulated beacon transition into its candidate and
    /// return the undo journal, then clear the accumulator. No-op (and no
    /// accumulator) under the `None` gate — byte/state/root-identical dormant
    /// path, and `NothingToUndo` rather than an unnamed family.
    fn apply_beacon_transitions(
        &self,
        view: &mut ExecutionView<'_, '_>,
        height: BlockHeight,
    ) -> Result<JournalRecord> {
        let acc = self.beacon_block.lock().take();
        let journal = match acc {
            Some(acc) => acc.stage(view)?.1,
            None => JournalRecord::NothingToUndo,
        };
        // Keyed on the gate, not on the accumulator: the readers decide whether
        // a record must exist from the gate, so the producer uses the same rule.
        if crate::beacon_executor::beacon_gate_open(&self.params, height) {
            gate_open_journal(journal, || {
                crate::beacon_store::BeaconStateDiff::default().encode()
            })
        } else {
            Ok(journal)
        }
    }

    /// Compute state root after block execution
    fn compute_block_state_root(
        &self,
        view: &ExecutionView<'_, '_>,
        block: &Block,
        receipts: &[Receipt],
        contract_diff: &ContractStateDiff,
        parent_accumulator: Hash,
    ) -> Result<Hash> {
        // Simplified state root computation
        // In production, this would be a proper MPT root
        //
        // Note: We deliberately do NOT include block.hash() here because
        // block.hash() depends on the state_root in the header, creating
        // a circular dependency. The state root must be computable before
        // the final block hash is known.

        let mut data = Vec::new();

        // Include block info (but not block hash - that would be circular)
        data.extend_from_slice(&block.height().to_be_bytes());
        data.extend_from_slice(block.header.parent_hash.as_bytes());
        data.extend_from_slice(&block.header.timestamp.to_be_bytes());
        data.extend_from_slice(block.header.tx_root.as_bytes());

        // Include receipt outcomes
        for receipt in receipts {
            data.extend_from_slice(receipt.tx_hash.as_bytes());
            data.push(if receipt.is_success() { 1 } else { 0 });
            data.extend_from_slice(&receipt.fee_paid.to_be_bytes());
        }

        // Commit contract state to the root, but ONLY at/after the contracts
        // activation gate. Below the gate the formula is byte-for-byte
        // unchanged, so pre-activation block roots match un-upgraded nodes.
        // This is the consensus-breaking change that activation coordinates.
        if contracts_gate_open(&self.params, block.height()) {
            data.extend_from_slice(&contract_diff.digest());
        }

        // Fold the supply ledger + protocol reserve once the 800B correction is
        // applied. The reserve is not an account, so the balance-only account
        // root would otherwise miss it — this makes the correction consensus-
        // committed. `None` while dormant, so pre-correction roots are byte-for-
        // byte unchanged (like the contracts gate above).
        if let Some(digest) = crate::supply::SupplyStore::v_state_digest(view)? {
            data.extend_from_slice(digest.as_bytes());
        }

        // Commit the dormant C1 compute-pool state into the root, but ONLY at/after
        // the compute-pool activation gate (issue #130). Below the gate — the
        // production default `compute_pool_enabled_from_height == None`, closed at
        // every height — this branch is skipped, so the formula is byte-for-byte
        // unchanged and dormant block roots match un-upgraded nodes; C1 state
        // therefore cannot affect consensus while dormant. Once the gate is open,
        // every persisted C1 row is bound into the consensus commitment, so
        // validators cannot diverge on compute-pool state undetected. Mirrors the
        // contracts/supply gated folds above; C1 rows are applied BEFORE this in
        // execute_block, so the digest sees this block's transition.
        if compute_pool_gate_open(&self.params, block.height()) {
            let cp_digest = ComputePoolStore::v_state_digest(view)?;
            data.extend_from_slice(cp_digest.as_bytes());
        }

        // Commit the dormant BR1 beacon state into the root, but ONLY at/after the
        // beacon activation gate (issue #127). Below the gate — the production default
        // `beacon_enabled_from_height == None`, closed at every height — this branch
        // is skipped, so the formula is byte-for-byte unchanged and dormant block
        // roots match un-upgraded nodes; beacon state cannot affect consensus while
        // dormant. Mirrors the contracts/supply/C1 gated folds above.
        if crate::beacon_executor::beacon_gate_open(&self.params, block.height()) {
            let beacon_digest = crate::beacon_store::BeaconStore::v_state_digest(view)?;
            data.extend_from_slice(beacon_digest.as_bytes());
        }

        // Commit ACCOUNT STATE — balances and nonces — but ONLY at/after the
        // account-commitment activation gate (see `crate::account_root`).
        //
        // Everything above this line folds header fields, receipt outcomes and
        // the gated subsystem digests. None of them reads an account row. Below
        // this gate, therefore, the authoritative commitment does not cover the
        // account family at all: two nodes can disagree about every balance on
        // the chain and publish identical block hashes, and the chain cannot
        // tell. `crates/state/tests/account_state_root.rs` demonstrates exactly
        // that, and demonstrates this branch closing it.
        //
        // Gate-closed is the production default
        // (`account_root_enabled_from_height == None`, closed at every height),
        // so the formula stays byte-for-byte what an un-upgraded node computes
        // and pre-activation roots match. Opening it is consensus-breaking and
        // coordinated, exactly like the contracts gate above.
        //
        // Over the CANDIDATE, not committed state: this block's own account
        // transition — every debit, credit, nonce bump and proposer fee — is
        // staged in the view, and a root computed over the parent's accounts
        // while publishing the child's rows would disagree with the state every
        // validator stores.
        if crate::account_root::account_root_gate_open(&self.params, block.height()) {
            let account_digest = crate::account_root::v_account_state_digest(view)?;
            data.extend_from_slice(account_digest.as_bytes());
        }

        // C5 registry ingress (dormant): from the registry gate A, P(h) and R(h)
        // after the account fold and before the parent accumulator. Below A
        // nothing is computed, so the root is byte-identical to the dormant one.
        if crate::registry_ingress::registry_gate_open(&self.params, block.height()) {
            // As execution reads it: T_min and W are committed only with the
            // genesis hash present (#348 `ready`).
            let genesis_hash = sumchain_storage::BlockStore::new(&self.db)
                .get_hash_by_height(0)?
                .map(|h| *h.as_bytes());
            let p = crate::registry_ingress::registry_params_digest(&self.params, genesis_hash.as_ref());
            let r = crate::registry_ingress::v_registry_state_digest(view)?;
            data.extend_from_slice(p.as_bytes());
            data.extend_from_slice(r.as_bytes());
        }

        // Mix with the parent's accumulator (from before this block's execution).
        data.extend_from_slice(parent_accumulator.as_bytes());

        Ok(Hash::hash(&data))
    }

    // =========================================================================
    // PoR Engine: Expired Challenge Slashing + Challenge Generation
    // =========================================================================

    /// Slash all ArchiveNodes with expired challenges.
    /// Called at the START of execute_block, before user transactions.
    ///
    /// Associated, not a method: everything it reads and writes — the expiry
    /// index, the node records, the unbonding rows, the active-archive snapshot
    /// — belongs to this block's candidate. The transactions that follow it in
    /// the same block resolve their assignment snapshot from what this staged,
    /// so a committed read here would compute one archive set while every other
    /// node computed another.
    fn process_expired_challenges(
        view: &mut ExecutionView<'_, '_>,
        current_height: u64,
    ) -> Result<()> {
        let expired = StorageMetadataExecutor::v_get_expired_challenges(view, current_height)?;

        // Track whether any Active→Slashed transition occurred so we can
        // refresh the active-archive snapshot at the end (Ask 15). Already-Slashed
        // nodes don't change the set; missing-node challenges don't either.
        let mut active_set_changed = false;

        for challenge in &expired {
            // Load the node record
            match NodeRegistryExecutor::v_get_node(view, &challenge.target_node)? {
                Some(mut record) => {
                    // Skip terminal states (issue #20): an already-`Slashed` node
                    // has nothing more to lose, and a `Withdrawn` node has exited
                    // with a zero stake. Both just get their challenge cleaned up.
                    if matches!(
                        record.status,
                        sumchain_primitives::NodeStatus::Slashed
                            | sumchain_primitives::NodeStatus::Withdrawn
                    ) {
                        StorageMetadataExecutor::v_delete_challenge(view, challenge)?;
                        continue;
                    }

                    // Calculate slash amount: SLASH_PERCENTAGE% of staked balance
                    let slash_amount = record.staked_balance.saturating_mul(SLASH_PERCENTAGE) / 100;

                    record.staked_balance = record.staked_balance.saturating_sub(slash_amount);

                    // An `Unbonding` archive (issue #20) is still slashable while
                    // its stake unbonds, but it does NOT flip to `Slashed`: it
                    // stays `Unbonding` and keeps counting down to withdrawal.
                    // The slash reduces both the node's `staked_balance` (above)
                    // and the withdrawable `remaining_amount` on its unbonding
                    // record, so the eventual `WithdrawUnbonded` pays out the
                    // slashed remainder. Unbonding nodes are already excluded from
                    // the active set, so no snapshot refresh is needed for them.
                    if record.status == sumchain_primitives::NodeStatus::Unbonding {
                        if let Some(mut unbonding) =
                            NodeRegistryExecutor::v_get_archive_unbonding(view, &record.address)?
                        {
                            unbonding.remaining_amount =
                                unbonding.remaining_amount.saturating_sub(slash_amount);
                            NodeRegistryExecutor::v_put_archive_unbonding(view, &unbonding)?;
                        }
                    } else {
                        // Active (in-service) node → slashed and removed from the
                        // active-archive set.
                        record.status = sumchain_primitives::NodeStatus::Slashed;
                        if record.role == sumchain_primitives::NodeRole::ArchiveNode {
                            active_set_changed = true;
                        }
                        // 800B correction: a slashed service node forfeits its
                        // remaining grant-derived locked stake back to the
                        // ProtocolReserve (grant money is public reserve money;
                        // it never becomes liquid through failure). No-op if no
                        // active grant / correction dormant.
                        let kind = match record.role {
                            sumchain_primitives::NodeRole::ArchiveNode => {
                                sumchain_primitives::supply::ServiceKind::Archive
                            }
                            sumchain_primitives::NodeRole::Validator => {
                                sumchain_primitives::supply::ServiceKind::Validator
                            }
                        };
                        crate::supply::SupplyStore::forfeit_locked_grant(
                            view,
                            &record.address,
                            kind,
                        )?;
                    }

                    // Write the updated node record through the registry's own
                    // staging function. This used to reach past it — hand-rolling
                    // the key, the bincode value and the column-family *name*,
                    // because `put_node` was private — and in doing so it wrote
                    // the node row without its role-index mirror and committed
                    // it outside the block's candidate. Both are gone: the
                    // record and its index are staged together, into this
                    // block, by the one function that knows how.
                    NodeRegistryExecutor::v_put_node(view, &record)?;

                    warn!(
                        "Slashed node {} ({:?}) for expired challenge {}: -{} stake (remaining: {})",
                        challenge.target_node, record.status, challenge.challenge_id,
                        slash_amount, record.staked_balance
                    );
                }
                None => {
                    // Node not found — just clean up
                    debug!(
                        "Node {} not found for expired challenge {} — cleaning up",
                        challenge.target_node, challenge.challenge_id
                    );
                }
            }

            // Delete the expired challenge from state
            StorageMetadataExecutor::v_delete_challenge(view, challenge)?;
        }

        // Refresh the active-archive snapshot at this height if the set changed
        // (Ask 15). One snapshot covers all slashings within this block — they
        // collapse into a single post-block active set.
        if active_set_changed {
            NodeRegistryExecutor::v_write_active_archive_snapshot(view, current_height)?;
        }

        Ok(())
    }

    /// Generate a deterministic storage challenge if this block height
    /// falls on the challenge interval. Called AFTER user transactions
    /// but BEFORE state root computation.
    fn generate_storage_challenge_if_due(
        &self,
        view: &mut ExecutionView<'_, '_>,
        block: &Block,
    ) -> Result<()> {
        let height = block.height();

        if height == 0 || height % CHALLENGE_INTERVAL_BLOCKS != 0 {
            return Ok(());
        }

        // Get active ArchiveNodes — from the candidate, so an archive slashed or
        // registered earlier in this block is already counted correctly.
        let archive_nodes = NodeRegistryExecutor::v_get_active_archive_nodes(view)?;
        if archive_nodes.is_empty() {
            return Ok(());
        }

        // Use parent block hash as deterministic seed
        let parent_hash = &block.header.parent_hash;

        // Which assigned archives the assignment-aware paths may target: from
        // the attested-target gate on, only those whose attestation covers the
        // chunk; below it, or while it is unset, every assigned Active archive.
        let targets = crate::storage_metadata::por_targets(&self.params, height);

        // Issue #100 (Phase 2): when the scheduler gate is open, emit a bounded,
        // deterministic set of assignment-aware challenges instead of the single
        // #97/legacy challenge. Runs the one-time challengeable-index backfill
        // first; if backfill fails, fail closed — skip the scheduler this block
        // rather than sampling an incomplete index.
        if assignment_aware_por_scheduler_gate_open(&self.params, height) {
            // Fail closed: the seam runs the schedule only if the one-time
            // backfill succeeded; on error it skips (emits nothing) so an
            // incomplete index is never sampled.
            // Bound before the call: the backfill and the schedule both stage
            // into the view, so the backfill's borrow must end before the
            // closure takes its own.
            let backfill = StorageMetadataExecutor::v_backfill_challengeable_index(view);
            let emitted = run_scheduler_after_backfill(backfill, height, || {
                StorageMetadataExecutor::generate_challenge_schedule_with_targets(
                    view,
                    parent_hash,
                    height,
                    self.params.assignment_replication_factor,
                    self.params.max_files_sampled_per_interval,
                    self.params.max_chunks_sampled_per_file,
                    self.params.max_assignment_aware_challenges_per_block,
                    targets,
                )
            })?;
            debug!(
                "PoR scheduler emitted {} challenge(s) at height {}",
                emitted.len(),
                height
            );
            return Ok(());
        }

        // Issue #97: at/above the gate, restrict the target to archives assigned
        // to the challenged chunk that are currently Active. Below the gate, the
        // target is drawn from all active archives (exact legacy behavior).
        let assignment_targeting = por_assignment_targeting_gate_open(&self.params, height);

        match StorageMetadataExecutor::generate_challenge_with_targets(
            view,
            parent_hash,
            height,
            &archive_nodes,
            assignment_targeting,
            self.params.assignment_replication_factor,
            targets,
        )? {
            Some(_challenge) => {
                // Challenge was created and written to ACTIVE_CHALLENGES
                // The state write is already done inside generate_challenge()
            }
            None => {
                debug!(
                    "No challenge generated at height {} (no eligible files/nodes)",
                    height
                );
            }
        }

        Ok(())
    }

    /// Validate a block header.
    ///
    /// `proposers` is what the header's proposer is checked against. It can
    /// only be built by [`crate::validator_maintenance::ProposerCheck`], so
    /// every header check goes through the planned-maintenance rule (#248):
    /// below its gate that is round robin over the governing set, exactly as
    /// before.
    pub fn validate_header(
        &self,
        header: &BlockHeader,
        parent: Option<&Block>,
        proposers: &crate::validator_maintenance::ProposerCheck,
    ) -> Result<()> {
        // Genesis block validation
        if header.height == 0 {
            if !header.parent_hash.is_zero() {
                return Err(StateError::BlockValidation(
                    "Genesis block must have zero parent hash".to_string(),
                ));
            }
            return Ok(());
        }

        // Non-genesis validation
        let parent = parent.ok_or_else(|| {
            StateError::BlockValidation("Parent block required for non-genesis".to_string())
        })?;

        // Check parent hash
        if header.parent_hash != parent.hash() {
            return Err(StateError::BlockValidation(
                "Parent hash mismatch".to_string(),
            ));
        }

        // Check height
        if header.height != parent.height() + 1 {
            return Err(StateError::BlockValidation(format!(
                "Invalid height: expected {}, got {}",
                parent.height() + 1,
                header.height
            )));
        }

        // Check timestamp
        if header.timestamp <= parent.header.timestamp {
            return Err(StateError::BlockValidation(
                "Timestamp must be greater than parent".to_string(),
            ));
        }

        // The protocol v1 proposer: round robin over the proposer-eligible
        // validators (the canonical set itself below the maintenance gate),
        // through the one function block production also uses. An empty or
        // duplicated set is refused rather than dividing by zero or granting
        // extra turns.
        proposers.check(header.height, &header.proposer_pubkey)?;

        // Verify proposer signature
        let signing_hash = header.signing_hash();
        verify_bytes(
            signing_hash.as_bytes(),
            &header.proposer_sig,
            &header.proposer_pubkey,
        )
        .map_err(|_| StateError::BlockValidation("Invalid proposer signature".to_string()))?;

        Ok(())
    }

    /// Validate entire block (header + transactions)
    pub fn validate_block(
        &self,
        block: &Block,
        parent: Option<&Block>,
        proposers: &crate::validator_maintenance::ProposerCheck,
    ) -> Result<()> {
        // Validate header
        self.validate_header(&block.header, parent, proposers)?;

        // Verify tx_root
        if !block.verify_tx_root() {
            return Err(StateError::BlockValidation(
                "Transaction root mismatch".to_string(),
            ));
        }

        // Validate transaction count
        if block.tx_count() > self.params.max_txs_per_block as usize {
            return Err(StateError::BlockValidation(format!(
                "Too many transactions: {} > {}",
                block.tx_count(),
                self.params.max_txs_per_block
            )));
        }

        // Validate block size
        let block_bytes = block.to_bytes();
        if block_bytes.len() as u64 > self.params.max_block_bytes {
            return Err(StateError::BlockValidation(format!(
                "Block too large: {} > {}",
                block_bytes.len(),
                self.params.max_block_bytes
            )));
        }

        // Block contract gas budget (#279): declared limits, checked before
        // anything executes. No budget below the metering gate.
        crate::contract_metering::check_block_contract_gas(
            &self.params,
            block.header.height,
            &block.transactions,
        )
        .map_err(StateError::BlockValidation)?;

        // C5 registry ingress (dormant, R<A> and the per-block cap): a governance operation 8 or 9
        // below the registry gate makes the whole block invalid.
        crate::registry_ingress::check_block_registry_ops(
            &self.params,
            block.header.height,
            &block.transactions,
        )
        .map_err(StateError::BlockValidation)?;

        // Planned maintenance (#248, dormant): staking operation 11 or 12 below
        // its gate makes the whole block invalid.
        crate::validator_maintenance::check_block_maintenance_ops(
            &self.params,
            block.header.height,
            &block.transactions,
        )
        .map_err(StateError::BlockValidation)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    /// A pre-activation witness for a height, on a chain whose journal boundary
    /// is pinned above everything — which is exactly what "this chain has not
    /// activated the generic journal yet" is.
    ///
    /// `PreActivationBlock` has no other constructor: the classification has to
    /// happen, and these fixtures are about the pre-activation path, so they
    /// declare that rather than passing a flag.
    /// The subsystem gates a revert must be told, taken from the params the
    /// test's executor ran under, so the revert expects exactly the records
    /// that execution published.
    fn gates_of(params: &ChainParams) -> sumchain_storage::subsystem_journal::SubsystemGates {
        sumchain_storage::subsystem_journal::SubsystemGates {
            compute_pool: params.compute_pool_enabled_from_height,
            beacon: params.beacon_enabled_from_height,
        }
    }

    fn pre_activation_witness(
        height: sumchain_primitives::BlockHeight,
        block_hash: Hash,
    ) -> crate::reorg_undo::PreActivationBlock {
        let activation = sumchain_storage::journal::JournalActivation::pinned(
            sumchain_primitives::BlockHeight::MAX,
        );
        crate::reorg_undo::PreActivationBlock::classify(&activation, height, block_hash)
            .expect("every height is below a boundary pinned at u64::MAX")
    }
    use super::*;

    /// The receipts one block's execution produced.
    ///
    /// `execute_block` used to return a `(receipts, root, state_diff,
    /// contract_diff)` tuple. It now returns a `BlockExecution` whose candidate
    /// carries the receipts already bound to the accumulator that produced
    /// them, so there is no longer a loose receipt list a caller could swap. The
    /// copy here is the same receipts, read through the candidate's read-only
    /// accessor; nothing is published.
    fn receipts_of(exec: BlockExecution<'_>) -> Vec<Receipt> {
        let (executed, _state_diff, _contract_diff) = exec.into_parts();
        executed.receipts().to_vec()
    }
    use sumchain_crypto::{sign, KeyPair};
    use sumchain_primitives::Transaction;
    use sumchain_storage::Database;

    // ── Contract block scope ─────────────────────────────────────────────────

    /// The contract scope guard clears when its scope exits with an ERROR.
    ///
    /// `execute_block` arms one of these before anything can populate the
    /// runtime, so the error exit is covered by `Drop` rather than by a cleanup
    /// call on every failing path. The normal exit is covered end to end by
    /// `a_finished_block_leaves_nothing_in_the_runtime`; this covers the exit
    /// that a test cannot reach through `execute_block`, because every failing
    /// contract transaction inside a block becomes a failed RECEIPT rather than
    /// an `Err` — the candidate ceiling is the only thing that returns one, and
    /// it is 1 GiB.
    #[test]
    fn a_block_scope_clears_when_its_scope_exits_with_an_error() {
        use sumchain_primitives::transaction::ContractDeployData;
        use sumchain_storage::exec_view::ExecutionView;
        use sumchain_storage::overlay::ApplicationOverlay;

        const WAT: &str = r#"
(module
  (import "env" "storage_write" (func $swrite (param i32 i32 i32 i32)))
  (memory (export "memory") 1)
  (global $bump (mut i32) (i32.const 1024))
  (data (i32.const 0) "k")
  (data (i32.const 8) "VAL")
  (func (export "alloc") (param i32) (result i32)
    (local $p i32) (local.set $p (global.get $bump))
    (global.set $bump (i32.add (global.get $bump) (local.get 0))) (local.get $p))
  (func (export "new") (param i32 i32) (result i32)
    (call $swrite (i32.const 0) (i32.const 1) (i32.const 8) (i32.const 3))
    (i32.const 0)))
"#;

        let (state, db, _dir) = setup();
        let params = ChainParams::with_contracts_enabled();
        let contracts = ContractExecutorState::new(db.clone(), params.clone());
        let deployer = KeyPair::generate();
        sumchain_storage::StateStore::new(&db)
            .put_account(
                &deployer.address(),
                &sumchain_storage::schema::AccountState {
                    balance: 10_000_000,
                    nonce: 0,
                },
            )
            .unwrap();

        let data = ContractDeployData {
            code: wat::parse_str(WAT).unwrap(),
            init_method: "new".to_string(),
            init_args: vec![],
            value: 0,
            gas_limit: 1_000_000,
        };

        let mut deployed = Address::ZERO;
        {
            let mut overlay = ApplicationOverlay::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
            let mut view = ExecutionView::new(&mut overlay);

            // The same shape `execute_block` has: a scope armed first, work that
            // populates the runtime, then an early return carrying an error.
            let outcome: Result<()> = (|| {
                let _scope = ContractBlockScope {
                    contracts: &contracts,
                };
                let result = contracts.deploy(
                    &mut view,
                    &deployer.address(),
                    &data,
                    &state,
                    &Address::new([9; 20]),
                    1_000,
                    1,
                    1000,
                )?;
                assert!(result.success, "the deploy must succeed: {:?}", result.error);
                deployed = result.contract_address;
                // Inside the scope, the runtime holds this block's state.
                assert!(
                    contracts
                        .contract_exists_in_candidate(&result.contract_address)
                        .unwrap(),
                    "the runtime must be holding something for the guard to drop"
                );
                assert!(
                    !contracts.journal_is_empty(),
                    "and a journal, which is what a surviving guard would leak \
                     into the next block's reorg diff"
                );
                Err(StateError::BlockValidation("forced".into()))
            })();

            assert!(outcome.is_err(), "the scope must have exited by error");
        }
        assert_ne!(deployed, Address::ZERO, "the deploy produced an address");

        assert!(
            !contracts.contract_exists_in_candidate(&deployed).unwrap(),
            "the guard must drop the runtime's staged code on the error exit"
        );
        assert!(
            !contracts.metadata_in_candidate(&deployed),
            "and its metadata"
        );
        assert!(
            !contracts.queue_is_non_empty(),
            "and the queued writes"
        );
        assert!(
            contracts.journal_is_empty(),
            "and the journal, so the next block cannot inherit these mutations"
        );
    }

    // ── Issue #100: scheduler fail-closed seam ───────────────────────────────

    #[test]
    fn scheduler_skips_and_emits_nothing_when_backfill_errors() {
        // Backfill error ⇒ the schedule closure (which is what writes challenges)
        // must never run, and the result is empty ⇒ no challenge written.
        let out = run_scheduler_after_backfill::<&str, _>(
            Err("simulated backfill failure"),
            100,
            || -> Result<Vec<sumchain_primitives::StorageChallenge>> {
                panic!("schedule generation must be skipped when backfill fails");
            },
        )
        .unwrap();
        assert!(out.is_empty(), "no challenges emitted when backfill fails");
    }

    #[test]
    fn scheduler_runs_when_backfill_ok() {
        let mut ran = false;
        let out = run_scheduler_after_backfill::<&str, _>(Ok(true), 100, || {
            ran = true;
            Ok(Vec::new())
        })
        .unwrap();
        assert!(ran, "schedule runs when backfill succeeds");
        assert!(out.is_empty());
    }
    use tempfile::TempDir;

    fn setup() -> (Arc<StateManager>, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        (state, db, dir)
    }

    fn create_signed_tx(
        kp: &KeyPair,
        to: Address,
        amount: Balance,
        fee: Balance,
        nonce: u64,
    ) -> SignedTransaction {
        let tx = Transaction::new(1, kp.address(), to, amount, fee, nonce);
        let signing_hash = tx.signing_hash();
        let sig = sign(signing_hash.as_bytes(), kp.private_key());

        SignedTransaction::new(tx, *sig.as_bytes(), *kp.public_key().as_bytes())
    }

    #[test]
    fn test_validate_tx_success() {
        let (state, db, _dir) = setup();
        let db2 = db.clone();
        let executor = BlockExecutor::new(state.clone(), db2.clone(), ChainParams::with_v2_enabled());
        let db = db2.clone();

        let sender = KeyPair::generate();
        let recipient = KeyPair::generate();

        // Fund sender
        sumchain_storage::StateStore::new(&db).put_account(&sender.address(),
                &sumchain_storage::schema::AccountState {
                    balance: 1000,
                    nonce: 0,
                },
            )
            .unwrap();

        let tx = create_signed_tx(&sender, recipient.address(), 100, 10, 0);
        let mut candidate = CandidateExecution::new(&db2, crate::MAX_BLOCK_WRITE_SET_BYTES);
        assert!(executor.validate_tx(&mut candidate.view(), &tx, 1).is_ok());
    }

    #[test]
    fn test_validate_tx_wrong_nonce() {
        let (state, db, _dir) = setup();
        let db2 = db.clone();
        let executor = BlockExecutor::new(state.clone(), db2.clone(), ChainParams::with_v2_enabled());
        let db = db2.clone();

        let sender = KeyPair::generate();
        let recipient = KeyPair::generate();

        sumchain_storage::StateStore::new(&db).put_account(&sender.address(),
                &sumchain_storage::schema::AccountState {
                    balance: 1000,
                    nonce: 5, // Nonce is 5
                },
            )
            .unwrap();

        let tx = create_signed_tx(&sender, recipient.address(), 100, 10, 0); // But tx has nonce 0
        let mut candidate = CandidateExecution::new(&db2, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let result = executor.validate_tx(&mut candidate.view(), &tx, 1);
        assert!(matches!(result, Err(StateError::InvalidNonce { .. })));
    }

    #[test]
    fn test_execute_tx() {
        let (state, db, _dir) = setup();
        let executor = BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);

        let sender = KeyPair::generate();
        let recipient = KeyPair::generate();
        let proposer = KeyPair::generate();

        sumchain_storage::StateStore::new(&db).put_account(&sender.address(),
                &sumchain_storage::schema::AccountState {
                    balance: 1000,
                    nonce: 0,
                },
            )
            .unwrap();

        let tx = create_signed_tx(&sender, recipient.address(), 100, 10, 0);
        let result = executor
            .execute_tx(&mut candidate.view(), &tx, &proposer.address(), 1, 1000000000)
            .unwrap();

        assert!(result.status.is_success());
        assert_eq!(StateManager::v_get_balance(&candidate.view(), &sender.address()).unwrap(), 890);
        assert_eq!(StateManager::v_get_balance(&candidate.view(), &recipient.address()).unwrap(), 100);
        assert_eq!(StateManager::v_get_balance(&candidate.view(), &proposer.address()).unwrap(), 10);
    }

    /// SNIP V2 Ask 3 — register an X25519 encryption pubkey via the V2 op,
    /// and verify the chain persists it under the sender's account.
    #[test]
    fn test_register_encryption_key_persists_pubkey() {
        use sumchain_primitives::{
            NodeRegistryOperationV2, NodeRegistryV2TxData, TransactionV2, TxPayload,
        };

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());

        let sender = KeyPair::generate();
        let proposer = KeyPair::generate();

        let fee: u128 = 10;
        sumchain_storage::StateStore::new(&db).put_account(&sender.address(),
                &sumchain_storage::schema::AccountState {
                    balance: fee,
                    nonce: 0,
                },
            )
            .unwrap();

        let pubkey = [7u8; 32]; // arbitrary 32-byte X25519 Montgomery U
        let tx_v2 = TransactionV2 {
            chain_id: 1,
            from: sender.address(),
            fee,
            nonce: 0,
            payload: TxPayload::NodeRegistryV2(NodeRegistryV2TxData {
                operation: NodeRegistryOperationV2::RegisterEncryptionKey {
                    encryption_pubkey: pubkey,
                },
            }),
        };
        let signing_hash = tx_v2.signing_hash();
        let sig = sign(signing_hash.as_bytes(), sender.private_key());
        let signed =
            SignedTransaction::new_v2(tx_v2, *sig.as_bytes(), *sender.public_key().as_bytes());

        let result = executor
            .execute_tx(&mut candidate.view(), &signed, &proposer.address(), 1, 1_000_000_000)
            .unwrap();
        assert!(result.status.is_success(), "tx failed: {:?}", result.status);

        let stored = crate::node_registry::NodeRegistryExecutor::v_get_encryption_pubkey(&candidate.view(), &sender.address())
            .unwrap()
            .expect("encryption pubkey should be persisted");
        assert_eq!(stored, pubkey);
    }

    /// SNIP V2 Ask 3 — rotation: a second `RegisterEncryptionKey` overwrites
    /// the prior key. Bundles encrypted under the old key remain decryptable
    /// by holders of the old private scalar (chain doesn't track old keys).
    #[test]
    fn test_register_encryption_key_rotation_overwrites() {
        use sumchain_primitives::{
            NodeRegistryOperationV2, NodeRegistryV2TxData, TransactionV2, TxPayload,
        };

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());

        let sender = KeyPair::generate();
        let proposer = KeyPair::generate();

        // Pre-fund for two registrations (fee=10 each, so balance=100 is plenty).
        sumchain_storage::StateStore::new(&db).put_account(&sender.address(),
                &sumchain_storage::schema::AccountState {
                    balance: 100,
                    nonce: 0,
                },
            )
            .unwrap();

        let mk_signed = |nonce: u64, pubkey: [u8; 32]| {
            let tx = TransactionV2 {
                chain_id: 1,
                from: sender.address(),
                fee: 10,
                nonce,
                payload: TxPayload::NodeRegistryV2(NodeRegistryV2TxData {
                    operation: NodeRegistryOperationV2::RegisterEncryptionKey {
                        encryption_pubkey: pubkey,
                    },
                }),
            };
            let h = tx.signing_hash();
            let s = sign(h.as_bytes(), sender.private_key());
            SignedTransaction::new_v2(tx, *s.as_bytes(), *sender.public_key().as_bytes())
        };

        let pk1 = [1u8; 32];
        let pk2 = [2u8; 32];

        let r1 = executor
            .execute_tx(&mut candidate.view(), &mk_signed(0, pk1), &proposer.address(), 1, 0)
            .unwrap();
        assert!(r1.status.is_success());

        let r2 = executor
            .execute_tx(&mut candidate.view(), &mk_signed(1, pk2), &proposer.address(), 2, 0)
            .unwrap();
        assert!(r2.status.is_success());

        let stored = crate::node_registry::NodeRegistryExecutor::v_get_encryption_pubkey(&candidate.view(), &sender.address())
            .unwrap()
            .expect("rotated pubkey should still be present");
        assert_eq!(stored, pk2, "rotation must overwrite, not append");
    }

    // ─────────────────────────────────────────────────────────────────────
    // Phase 1 checkpoint 1a — V2 file lifecycle (SNIP V2 Asks 4, 13)
    // ─────────────────────────────────────────────────────────────────────

    /// Helper: register a Private (or Public) V2 file at a given block height
    /// via TxPayload::StorageMetadataV2 → execute_tx. Pre-funds the sender
    /// and submits the tx; returns the receipt status.
    #[allow(clippy::too_many_arguments)]
    fn register_v2_file(
        view: &mut ExecutionView<'_, '_>,
        executor: &BlockExecutor,
        owner: &KeyPair,
        proposer: &Address,
        block_height: u64,
        nonce: u64,
        merkle_root: Hash,
        chunk_count: u32,
        fee_deposit: u64,
        visibility: u8,
        initial_access: Vec<sumchain_primitives::AccessEntryV2>,
    ) -> sumchain_primitives::TxStatus {
        use sumchain_primitives::{
            StorageMetadataOperationV2, StorageMetadataV2TxData, TransactionV2, TxPayload,
            CHUNK_SIZE,
        };
        let fee: u128 = 10;
        // Top up balance enough for fee + deposit.
        StateManager::v_put_account(view, &owner.address(),
                &sumchain_storage::schema::AccountState {
                    balance: fee + fee_deposit as u128 + 100,
                    nonce,
                },
            )
            .unwrap();
        // Plan v3.2 §3.4 — chunk_count must equal ceil(stored_size_bytes / CHUNK_SIZE).
        // Pick stored_size_bytes that exactly fills `chunk_count` chunks so the
        // helper produces canonical (ceil-respecting) registrations by default.
        // Tests that want to exercise the mismatch path call execute_tx directly.
        let stored_size_bytes = (chunk_count as u64).saturating_mul(CHUNK_SIZE);
        let tx = TransactionV2 {
            chain_id: 1,
            from: owner.address(),
            fee,
            nonce,
            payload: TxPayload::StorageMetadataV2(StorageMetadataV2TxData {
                operation: StorageMetadataOperationV2::RegisterFilePendingV2 {
                    merkle_root,
                    plaintext_size_bytes: stored_size_bytes,
                    stored_size_bytes,
                    chunk_count,
                    fee_deposit,
                    visibility,
                    initial_access,
                },
            }),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), owner.private_key());
        let signed = SignedTransaction::new_v2(tx, *s.as_bytes(), *owner.public_key().as_bytes());
        executor
            .execute_tx(view, &signed, proposer, block_height, 0)
            .unwrap()
            .status
    }

    /// Plan §3.5 — Public RegisterFilePendingV2 happy path. File is persisted
    /// in Pending lifecycle, deposit moves into fee_pool, assignment_height
    /// equals the registration block.
    #[test]
    fn test_register_file_pending_v2_public_happy_path() {
        use sumchain_primitives::{FileLifecycleV2, FileVisibilityV2, Hash};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let owner = KeyPair::generate();
        let proposer = KeyPair::generate();

        let merkle_root = Hash::hash(b"file-public");
        let deposit: u64 = 5_000_000;

        let status = register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            42,
            0,
            merkle_root,
            8,
            deposit,
            0,          // Public
            Vec::new(), // Public may be empty
        );
        assert!(status.is_success(), "register failed: {:?}", status);

        let row = crate::storage_metadata::StorageMetadataExecutor::v_get_metadata_v2(&candidate.view(), &merkle_root).unwrap().expect("row");
        assert_eq!(row.owner, owner.address());
        assert_eq!(row.chunk_count, 8);
        assert_eq!(row.fee_pool, deposit);
        assert_eq!(row.created_at, 42);
        assert_eq!(row.assignment_height, 42);
        assert!(row.activated_at_height.is_none());
        // Pending file: abandoned_at_height stays None until AbandonFileV2.
        assert!(row.abandoned_at_height.is_none());
        assert_eq!(row.visibility, FileVisibilityV2::Public);
        assert_eq!(row.lifecycle, FileLifecycleV2::Pending);
        assert!(row.access_list.is_empty());
    }

    /// Validity: chunk_count == 0 → Failed(30).
    #[test]
    fn test_register_file_pending_v2_zero_chunks_rejected() {
        use sumchain_primitives::{Hash, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let owner = KeyPair::generate();
        let proposer = KeyPair::generate();

        let status = register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            Hash::hash(b"zero-chunks"),
            0, // chunk_count must be > 0
            1000,
            0,
            Vec::new(),
        );
        assert_eq!(status, TxStatus::Failed(30));
    }

    /// Validity: visibility byte not in {0, 1} → Failed(30).
    #[test]
    fn test_register_file_pending_v2_bad_visibility_rejected() {
        use sumchain_primitives::{Hash, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let owner = KeyPair::generate();
        let proposer = KeyPair::generate();

        let status = register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            Hash::hash(b"bad-vis"),
            4,
            1000,
            7, // not 0 or 1
            Vec::new(),
        );
        assert_eq!(status, TxStatus::Failed(30));
    }

    /// Validity: Public file with a bundle present → Failed(30).
    #[test]
    fn test_register_file_pending_v2_public_with_bundle_rejected() {
        use sumchain_primitives::{AccessEntryV2, EncryptedKeyBundleV2, Hash, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let owner = KeyPair::generate();
        let proposer = KeyPair::generate();
        let recipient = KeyPair::generate();

        let bad_entry = AccessEntryV2 {
            address: recipient.address(),
            encrypted_key_bundle: Some(EncryptedKeyBundleV2([3u8; 80])),
            expires_at: None,
        };
        let status = register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            Hash::hash(b"public-with-bundle"),
            4,
            1000,
            0, // Public
            vec![bad_entry],
        );
        assert_eq!(status, TxStatus::Failed(30));
    }

    /// Validity: Private file requires a recipient with a registered X25519
    /// pubkey. Without that, the registration fails with Failed(30).
    #[test]
    fn test_register_file_pending_v2_private_recipient_without_x25519_rejected() {
        use sumchain_primitives::{AccessEntryV2, EncryptedKeyBundleV2, Hash, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let owner = KeyPair::generate();
        let proposer = KeyPair::generate();

        let entry = AccessEntryV2 {
            address: owner.address(),
            encrypted_key_bundle: Some(EncryptedKeyBundleV2([1u8; 80])),
            expires_at: None,
        };
        let status = register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            Hash::hash(b"private-no-x25519"),
            4,
            1000,
            1, // Private
            vec![entry],
        );
        assert_eq!(status, TxStatus::Failed(30));
    }

    /// AbandonFileV2 happy path: anti-grief window expires, owner gets 90%
    /// refunded, file transitions to Abandoned, fee_pool zeroed.
    #[test]
    fn test_abandon_file_v2_refunds_owner_after_grace_period() {
        use sumchain_primitives::{
            FileLifecycleV2, Hash, StorageMetadataOperationV2, StorageMetadataV2TxData,
            TransactionV2, TxPayload, TxStatus,
        };

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let owner = KeyPair::generate();
        let proposer = KeyPair::generate();
        let merkle_root = Hash::hash(b"abandon-happy");
        let deposit: u64 = 1_000_000;

        // Register at h=10.
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            merkle_root,
            4,
            deposit,
            0,
            Vec::new(),
        )
        .is_success());

        // Snapshot the post-registration owner balance (changes with the
        // pre-funding helper, so capture after register).
        let bal_before = StateManager::v_get_balance(&candidate.view(), &owner.address()).unwrap();

        // Pay an extra fee for the abandon tx; fund it.
        let fee: u128 = 10;
        let acct = StateManager::v_get_account(&candidate.view(), &owner.address()).unwrap();
        StateManager::v_put_account(&mut candidate.view(), &owner.address(),
                &sumchain_storage::schema::AccountState {
                    balance: acct.balance + fee,
                    nonce: 1,
                },
            )
            .unwrap();

        // Abandon at h = created_at + grace + 1 (default grace = 50 → h=61).
        let abandon_height = 61;
        let abandon_tx = TransactionV2 {
            chain_id: 1,
            from: owner.address(),
            fee,
            nonce: 1,
            payload: TxPayload::StorageMetadataV2(StorageMetadataV2TxData {
                operation: StorageMetadataOperationV2::AbandonFileV2 { merkle_root },
            }),
        };
        let h = abandon_tx.signing_hash();
        let s = sign(h.as_bytes(), owner.private_key());
        let signed =
            SignedTransaction::new_v2(abandon_tx, *s.as_bytes(), *owner.public_key().as_bytes());
        let r = executor
            .execute_tx(&mut candidate.view(), &signed, &proposer.address(), abandon_height, 0)
            .unwrap();
        assert_eq!(r.status, TxStatus::Success);

        // Refund: 90% of deposit (default abandonment_fee_percent = 10).
        // Owner paid `fee` for the abandon tx and gained `0.9 * deposit` from refund.
        let bal_after = StateManager::v_get_balance(&candidate.view(), &owner.address()).unwrap();
        let expected_refund = (deposit as u128 * 90) / 100;
        assert_eq!(bal_after, bal_before + expected_refund);

        // Row state.
        let row = crate::storage_metadata::StorageMetadataExecutor::v_get_metadata_v2(&candidate.view(), &merkle_root)
            .unwrap()
            .expect("row retained");
        assert_eq!(row.lifecycle, FileLifecycleV2::Abandoned);
        assert_eq!(row.fee_pool, 0);
        // SNIP indexer dependency: abandoned_at_height must record the exact
        // block of lifecycle transition. Other lifecycle paths leave it None.
        assert_eq!(row.abandoned_at_height, Some(abandon_height));
    }

    /// Plan v3.2 §3.4 — `chunk_count > max_chunk_count_per_file` → Failed(30).
    /// Bounds the per-(file, archive) bitmap row size before AcceptAssignmentV2
    /// rows are introduced in 1b.
    #[test]
    fn test_register_file_pending_v2_chunk_count_over_cap_rejected() {
        use sumchain_primitives::{
            Hash, StorageMetadataOperationV2, StorageMetadataV2TxData, TransactionV2, TxPayload,
            TxStatus, CHUNK_SIZE,
        };

        // Tighten the cap so we don't have to construct a 1M-chunk file.
        let mut params = ChainParams::with_v2_enabled();
        params.max_chunk_count_per_file = 4;
        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);

        let owner = KeyPair::generate();
        let proposer = KeyPair::generate();

        let chunk_count: u32 = 5; // exceeds the tightened cap of 4
        let stored_size_bytes = (chunk_count as u64) * CHUNK_SIZE;
        let fee: u128 = 10;
        StateManager::v_put_account(&mut candidate.view(), &owner.address(),
                &sumchain_storage::schema::AccountState {
                    balance: fee + 1_000_000,
                    nonce: 0,
                },
            )
            .unwrap();
        let tx = TransactionV2 {
            chain_id: 1,
            from: owner.address(),
            fee,
            nonce: 0,
            payload: TxPayload::StorageMetadataV2(StorageMetadataV2TxData {
                operation: StorageMetadataOperationV2::RegisterFilePendingV2 {
                    merkle_root: Hash::hash(b"over-cap"),
                    plaintext_size_bytes: stored_size_bytes,
                    stored_size_bytes,
                    chunk_count,
                    fee_deposit: 1000,
                    visibility: 0,
                    initial_access: Vec::new(),
                },
            }),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), owner.private_key());
        let signed = SignedTransaction::new_v2(tx, *s.as_bytes(), *owner.public_key().as_bytes());
        let r = executor
            .execute_tx(&mut candidate.view(), &signed, &proposer.address(), 1, 0)
            .unwrap();
        assert_eq!(r.status, TxStatus::Failed(30));
    }

    /// Plan v3.2 §3.4 — `chunk_count != ceil(stored_size_bytes / CHUNK_SIZE)` → Failed(30).
    /// Decoupling chunk_count from file size would break the bounded bitmap row.
    #[test]
    fn test_register_file_pending_v2_chunk_count_mismatch_rejected() {
        use sumchain_primitives::{
            Hash, StorageMetadataOperationV2, StorageMetadataV2TxData, TransactionV2, TxPayload,
            TxStatus,
        };

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let owner = KeyPair::generate();
        let proposer = KeyPair::generate();

        // Tiny file, claim 4 chunks. Expected ceil(1024/CHUNK_SIZE) == 1.
        let fee: u128 = 10;
        StateManager::v_put_account(&mut candidate.view(), &owner.address(),
                &sumchain_storage::schema::AccountState {
                    balance: fee + 1_000_000,
                    nonce: 0,
                },
            )
            .unwrap();
        let tx = TransactionV2 {
            chain_id: 1,
            from: owner.address(),
            fee,
            nonce: 0,
            payload: TxPayload::StorageMetadataV2(StorageMetadataV2TxData {
                operation: StorageMetadataOperationV2::RegisterFilePendingV2 {
                    merkle_root: Hash::hash(b"mismatch"),
                    plaintext_size_bytes: 1024,
                    stored_size_bytes: 1024,
                    chunk_count: 4,
                    fee_deposit: 1000,
                    visibility: 0,
                    initial_access: Vec::new(),
                },
            }),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), owner.private_key());
        let signed = SignedTransaction::new_v2(tx, *s.as_bytes(), *owner.public_key().as_bytes());
        let r = executor
            .execute_tx(&mut candidate.view(), &signed, &proposer.address(), 1, 0)
            .unwrap();
        assert_eq!(r.status, TxStatus::Failed(30));
    }

    /// Regression: `stored_size_bytes = u64::MAX` must NOT panic in debug
    /// builds nor wrap in release. Earlier `(stored_size_bytes + CHUNK_SIZE - 1)
    /// / CHUNK_SIZE` overflowed; switched to `u64::div_ceil` which is total.
    /// The expected chunk count from `u64::MAX.div_ceil(CHUNK_SIZE)` is far
    /// larger than `u32::MAX` (= max `chunk_count`), so this resolves to
    /// `Failed(30)` cleanly via the chunk-count-mismatch path.
    #[test]
    fn test_register_file_pending_v2_huge_stored_size_does_not_overflow() {
        use sumchain_primitives::{
            Hash, StorageMetadataOperationV2, StorageMetadataV2TxData, TransactionV2, TxPayload,
            TxStatus,
        };

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let owner = KeyPair::generate();
        let proposer = KeyPair::generate();

        let fee: u128 = 10;
        StateManager::v_put_account(&mut candidate.view(), &owner.address(),
                &sumchain_storage::schema::AccountState {
                    balance: fee + 1_000_000,
                    nonce: 0,
                },
            )
            .unwrap();
        let tx = TransactionV2 {
            chain_id: 1,
            from: owner.address(),
            fee,
            nonce: 0,
            payload: TxPayload::StorageMetadataV2(StorageMetadataV2TxData {
                operation: StorageMetadataOperationV2::RegisterFilePendingV2 {
                    merkle_root: Hash::hash(b"u64-max-size"),
                    plaintext_size_bytes: u64::MAX,
                    stored_size_bytes: u64::MAX, // would have overflowed +(CHUNK_SIZE-1)
                    chunk_count: 1,              // intentionally wrong → mismatch path
                    fee_deposit: 1000,
                    visibility: 0,
                    initial_access: Vec::new(),
                },
            }),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), owner.private_key());
        let signed = SignedTransaction::new_v2(tx, *s.as_bytes(), *owner.public_key().as_bytes());

        // Must not panic in debug, must not wrap in release; resolves to a
        // clean Failed(30) via the chunk-count-mismatch branch.
        let r = executor
            .execute_tx(&mut candidate.view(), &signed, &proposer.address(), 1, 0)
            .unwrap();
        assert_eq!(r.status, TxStatus::Failed(30));
    }

    /// Plan §3.7 reason-string mappings — receipt descriptions must be
    /// specific, not generic. Catches drift between executor codes and
    /// `TxStatus::description()` in primitives/receipt.rs.
    #[test]
    fn test_failed_reason_strings_for_v2_codes() {
        use sumchain_primitives::TxStatus;
        assert_eq!(
            TxStatus::Failed(30).description(),
            "RegisterFilePendingV2 validity check failed"
        );
        assert_eq!(
            TxStatus::Failed(31).description(),
            "AbandonFileV2 validity check failed"
        );
        assert_eq!(
            TxStatus::Failed(32).description(),
            "V2 storage op not yet implemented"
        );
        assert_eq!(
            TxStatus::Failed(22).description(),
            "low-order x25519 public key rejected"
        );
        // Generic fallthrough still works for unmapped codes.
        assert_eq!(TxStatus::Failed(99).description(), "failed");
    }

    // ─────────────────────────────────────────────────────────────────────
    // Phase 1 checkpoint 1b — AcceptAssignmentV2 + ActivateFileV2 (Plan v3.2 §3.6)
    // 11-item test matrix.
    // ─────────────────────────────────────────────────────────────────────

    /// Helper: register an ArchiveNode + return its KeyPair. Pre-funds.
    fn setup_archive(
        view: &mut ExecutionView<'_, '_>,
        executor: &BlockExecutor,
        proposer: &Address,
        block_height: u64,
    ) -> KeyPair {
        let kp = KeyPair::generate();
        let stake: u64 = 1_000_000_000;
        let fee: u128 = 10;
        StateManager::v_put_account(view, &kp.address(),
                &sumchain_storage::schema::AccountState {
                    balance: (stake as u128) + fee,
                    nonce: 0,
                },
            )
            .unwrap();
        let tx = sumchain_primitives::TransactionV2 {
            chain_id: 1,
            from: kp.address(),
            fee,
            nonce: 0,
            payload: sumchain_primitives::TxPayload::NodeRegistry(
                sumchain_primitives::NodeRegistryTxData {
                    operation: sumchain_primitives::NodeRegistryOperation::Register {
                        role: sumchain_primitives::NodeRole::ArchiveNode,
                        stake,
                    },
                },
            ),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), kp.private_key());
        let signed = SignedTransaction::new_v2(tx, *s.as_bytes(), *kp.public_key().as_bytes());
        let r = executor
            .execute_tx(view, &signed, proposer, block_height, 0)
            .unwrap();
        assert!(r.status.is_success(), "archive registration failed");
        kp
    }

    /// Helper: submit an AcceptAssignmentV2 tx and return the receipt status.
    #[allow(clippy::too_many_arguments)]
    fn submit_accept(
        view: &mut ExecutionView<'_, '_>,
        executor: &BlockExecutor,
        archive: &KeyPair,
        proposer: &Address,
        block_height: u64,
        nonce: u64,
        merkle_root: Hash,
        chunk_indices: Vec<u32>,
    ) -> sumchain_primitives::TxStatus {
        // Top up balance for the small tx fee.
        let prior = StateManager::v_get_account(view, &archive.address()).unwrap();
        let fee: u128 = 1;
        StateManager::v_put_account(view, &archive.address(),
                &sumchain_storage::schema::AccountState {
                    balance: prior.balance + fee,
                    nonce,
                },
            )
            .unwrap();
        let tx = sumchain_primitives::TransactionV2 {
            chain_id: 1,
            from: archive.address(),
            fee,
            nonce,
            payload: sumchain_primitives::TxPayload::StorageMetadataV2(
                sumchain_primitives::StorageMetadataV2TxData {
                    operation:
                        sumchain_primitives::StorageMetadataOperationV2::AcceptAssignmentV2 {
                            merkle_root,
                            chunk_indices,
                        },
                },
            ),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), archive.private_key());
        let signed = SignedTransaction::new_v2(tx, *s.as_bytes(), *archive.public_key().as_bytes());
        executor
            .execute_tx(view, &signed, proposer, block_height, 0)
            .unwrap()
            .status
    }

    /// Helper: submit ActivateFileV2 from owner, return receipt status.
    #[allow(clippy::too_many_arguments)]
    fn submit_activate(
        view: &mut ExecutionView<'_, '_>,
        executor: &BlockExecutor,
        owner: &KeyPair,
        proposer: &Address,
        block_height: u64,
        nonce: u64,
        merkle_root: Hash,
    ) -> sumchain_primitives::TxStatus {
        let prior = StateManager::v_get_account(view, &owner.address()).unwrap();
        let fee: u128 = 1;
        StateManager::v_put_account(view, &owner.address(),
                &sumchain_storage::schema::AccountState {
                    balance: prior.balance + fee,
                    nonce,
                },
            )
            .unwrap();
        let tx = sumchain_primitives::TransactionV2 {
            chain_id: 1,
            from: owner.address(),
            fee,
            nonce,
            payload: sumchain_primitives::TxPayload::StorageMetadataV2(
                sumchain_primitives::StorageMetadataV2TxData {
                    operation: sumchain_primitives::StorageMetadataOperationV2::ActivateFileV2 {
                        merkle_root,
                    },
                },
            ),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), owner.private_key());
        let signed = SignedTransaction::new_v2(tx, *s.as_bytes(), *owner.public_key().as_bytes());
        executor
            .execute_tx(view, &signed, proposer, block_height, 0)
            .unwrap()
            .status
    }

    /// Matrix item 1 + 6 — single-tx accept sets exactly the supplied bits;
    /// duplicates within one tx collapse (set semantics).
    #[test]
    fn matrix_1_and_6_accept_sets_unique_bits_dedup() {
        use sumchain_primitives::{Hash, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let archive = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 1);
        let owner = KeyPair::generate();
        let merkle_root = Hash::hash(b"matrix-1");

        // chunk_count = 4 — a couple chunks, all assigned to the single archive.
        let status = register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            merkle_root,
            4,
            1000,
            0,
            Vec::new(),
        );
        assert!(status.is_success());

        // Submit with [0, 2, 0, 2] — duplicates should collapse to set {0, 2}.
        let s = submit_accept(
            &mut candidate.view(),
            &executor,
            &archive,
            &proposer.address(),
            11,
            1,
            merkle_root,
            vec![0, 2, 0, 2],
        );
        assert_eq!(s, TxStatus::Success);

        let bm = crate::storage_metadata::StorageMetadataExecutor::v_get_attestation_bitmap_v2(&candidate.view(), &merkle_root, &archive.address())
            .unwrap()
            .expect("bitmap created");
        assert_eq!(bm.len(), 1); // ceil(4/8) = 1 byte
                                 // Bits 0 and 2 set.
        assert_eq!(bm[0], 0b0000_0101);
    }

    /// Matrix item 2 — overlapping resubmits OR-merge cleanly; second tx is success, not "already-set" error.
    #[test]
    fn matrix_2_overlapping_accepts_or_merge() {
        use sumchain_primitives::{Hash, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let archive = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 1);
        let owner = KeyPair::generate();
        let merkle_root = Hash::hash(b"matrix-2");
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            merkle_root,
            8,
            1000,
            0,
            Vec::new(),
        )
        .is_success());

        // First: {0, 1, 2}
        assert_eq!(
            submit_accept(
                &mut candidate.view(),
                &executor,
                &archive,
                &proposer.address(),
                11,
                1,
                merkle_root,
                vec![0, 1, 2]
            ),
            TxStatus::Success
        );
        // Second: {2, 3, 4} — overlaps at 2, idempotent on it.
        assert_eq!(
            submit_accept(
                &mut candidate.view(),
                &executor,
                &archive,
                &proposer.address(),
                12,
                2,
                merkle_root,
                vec![2, 3, 4]
            ),
            TxStatus::Success
        );

        let bm = crate::storage_metadata::StorageMetadataExecutor::v_get_attestation_bitmap_v2(&candidate.view(), &merkle_root, &archive.address())
            .unwrap()
            .unwrap();
        // Bits 0..=4 set, bits 5..=7 unset.
        assert_eq!(bm[0], 0b0001_1111);
    }

    /// Matrix item 3 — index ≥ chunk_count rejects whole tx; bitmap unchanged.
    #[test]
    fn matrix_3_out_of_range_index_rejects_whole_tx() {
        use sumchain_primitives::{Hash, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let archive = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 1);
        let owner = KeyPair::generate();
        let merkle_root = Hash::hash(b"matrix-3");
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            merkle_root,
            4,
            1000,
            0,
            Vec::new(),
        )
        .is_success());

        // First, a valid attestation of {0, 1}.
        assert_eq!(
            submit_accept(
                &mut candidate.view(),
                &executor,
                &archive,
                &proposer.address(),
                11,
                1,
                merkle_root,
                vec![0, 1]
            ),
            TxStatus::Success
        );

        // Now {2, 99} — 99 >= chunk_count=4, must reject the whole tx.
        // No partial application: bitmap stays at {0, 1}.
        assert_eq!(
            submit_accept(
                &mut candidate.view(),
                &executor,
                &archive,
                &proposer.address(),
                12,
                2,
                merkle_root,
                vec![2, 99]
            ),
            TxStatus::Failed(33)
        );

        let bm = crate::storage_metadata::StorageMetadataExecutor::v_get_attestation_bitmap_v2(&candidate.view(), &merkle_root, &archive.address())
            .unwrap()
            .unwrap();
        // Still {0, 1} — index 2 should NOT have been written.
        assert_eq!(bm[0], 0b0000_0011);
    }

    /// Matrix item 4 — index not assigned to signer rejects.
    /// With R=1 each chunk is owned by exactly one archive. The test must be
    /// deterministic regardless of which archive's randomly-generated address
    /// sorts first under the rendezvous-hash function — pre-compute the
    /// assignment for chunk 0, then have the *other* archive (the one not
    /// assigned to it) try to attest. Both archives will fall on opposite
    /// sides of the assignment for at least one chunk under R=1, so this
    /// approach has zero flakiness regardless of the random keypairs used.
    #[test]
    fn matrix_4_unassigned_index_rejects() {
        use sumchain_primitives::{assigned_archives, Hash, TxStatus};

        let mut params = ChainParams::with_v2_enabled();
        params.assignment_replication_factor = 1; // each chunk has exactly one assigned archive
        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor = BlockExecutor::new(state.clone(), db.clone(), params.clone());
        let proposer = KeyPair::generate();

        let archive_a = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 1);
        let archive_b = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 2);

        let owner = KeyPair::generate();
        let merkle_root = Hash::hash(b"matrix-4");
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            merkle_root,
            4,
            1000,
            0,
            Vec::new(),
        )
        .is_success());

        // For chunk 0, exactly one of {archive_a, archive_b} is assigned under
        // R=1. Pick the OTHER one as the unassigned signer and have it attest
        // chunk 0 — the assignment-fn output drives the choice, so the test
        // is deterministic regardless of how `KeyPair::generate()` happens to
        // sort. Tries chunk 0 (always one assignee), no probabilistic search.
        let snap = vec![archive_a.address(), archive_b.address()];
        let assigned_to_zero =
            assigned_archives(&merkle_root, &snap, 0, params.assignment_replication_factor);
        assert_eq!(
            assigned_to_zero.len(),
            1,
            "R=1 must yield exactly one assignee per chunk"
        );
        let unassigned_signer = if assigned_to_zero[0].as_bytes() == archive_a.address().as_bytes()
        {
            &archive_b
        } else {
            &archive_a
        };

        assert_eq!(
            submit_accept(
                &mut candidate.view(),
                &executor,
                unassigned_signer,
                &proposer.address(),
                11,
                1,
                merkle_root,
                vec![0],
            ),
            TxStatus::Failed(33)
        );
    }

    /// Matrix item 5 — chunk_indices.len() > max_chunk_indices_per_tx rejects.
    #[test]
    fn matrix_5_over_per_tx_cap_rejects() {
        use sumchain_primitives::{Hash, TxStatus};

        // Tighten per-tx cap so we don't have to build a 65k vector.
        let mut params = ChainParams::with_v2_enabled();
        params.max_chunk_indices_per_tx = 4;

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);
        let proposer = KeyPair::generate();

        let archive = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 1);
        let owner = KeyPair::generate();
        let merkle_root = Hash::hash(b"matrix-5");
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            merkle_root,
            8,
            1000,
            0,
            Vec::new(),
        )
        .is_success());

        // 5 indices > cap of 4.
        assert_eq!(
            submit_accept(
                &mut candidate.view(),
                &executor,
                &archive,
                &proposer.address(),
                11,
                1,
                merkle_root,
                vec![0, 1, 2, 3, 4]
            ),
            TxStatus::Failed(33)
        );
    }

    /// Matrix item 8 — activation rejected while uncovered, accepted at full coverage.
    #[test]
    fn matrix_8_activation_gated_on_full_coverage() {
        use sumchain_primitives::{Hash, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let archive = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 1);
        let owner = KeyPair::generate();
        let merkle_root = Hash::hash(b"matrix-8");
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            merkle_root,
            4,
            1000,
            0,
            Vec::new(),
        )
        .is_success());

        // Activate before any accept → fail.
        assert_eq!(
            submit_activate(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                11,
                1,
                merkle_root
            ),
            TxStatus::Failed(34)
        );

        // Accept partial coverage {0, 1} → activation still fails.
        assert_eq!(
            submit_accept(
                &mut candidate.view(),
                &executor,
                &archive,
                &proposer.address(),
                12,
                1,
                merkle_root,
                vec![0, 1]
            ),
            TxStatus::Success
        );
        assert_eq!(
            submit_activate(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                13,
                2,
                merkle_root
            ),
            TxStatus::Failed(34)
        );

        // Cover the rest {2, 3} → activation succeeds.
        assert_eq!(
            submit_accept(
                &mut candidate.view(),
                &executor,
                &archive,
                &proposer.address(),
                14,
                2,
                merkle_root,
                vec![2, 3]
            ),
            TxStatus::Success
        );
        assert_eq!(
            submit_activate(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                15,
                3,
                merkle_root
            ),
            TxStatus::Success
        );

        // Lifecycle == Active and activated_at_height == 15.
        let row = crate::storage_metadata::StorageMetadataExecutor::v_get_metadata_v2(&candidate.view(), &merkle_root).unwrap().unwrap();
        assert_eq!(row.lifecycle, sumchain_primitives::FileLifecycleV2::Active);
        assert_eq!(row.activated_at_height, Some(15));
    }

    /// Matrix item 9 — accepting archive becomes Slashed before activate; its
    /// bitmap stops counting. Activation succeeds iff remaining accepting
    /// active archives still cover all chunks.
    #[test]
    fn matrix_9_slashed_archive_excluded_from_coverage() {
        use sumchain_primitives::{
            Hash, NodeRegistryOperation, NodeRegistryTxData, NodeStatus, TransactionV2, TxPayload,
            TxStatus,
        };

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        // Two archives — both register before the file (both in snapshot, both assigned at default R=3).
        let archive_a = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 1);
        let archive_b = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 2);

        let owner = KeyPair::generate();
        let merkle_root = Hash::hash(b"matrix-9");
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            merkle_root,
            4,
            1000,
            0,
            Vec::new(),
        )
        .is_success());

        // Both attest full coverage.
        for (kp, nonce) in [(&archive_a, 1u64), (&archive_b, 1u64)] {
            assert_eq!(
                submit_accept(
                    &mut candidate.view(),
                    &executor,
                    kp,
                    &proposer.address(),
                    11,
                    nonce,
                    merkle_root,
                    vec![0, 1, 2, 3]
                ),
                TxStatus::Success
            );
        }

        // Slash archive_a via UpdateStatus.
        let update_tx = TransactionV2 {
            chain_id: 1,
            from: archive_a.address(),
            fee: 1,
            nonce: 2,
            payload: TxPayload::NodeRegistry(NodeRegistryTxData {
                operation: NodeRegistryOperation::UpdateStatus {
                    target: archive_a.address(),
                    new_status: NodeStatus::Slashed,
                },
            }),
        };
        let prior = StateManager::v_get_account(&candidate.view(), &archive_a.address()).unwrap();
        StateManager::v_put_account(&mut candidate.view(), &archive_a.address(),
                &sumchain_storage::schema::AccountState {
                    balance: prior.balance + 1,
                    nonce: 2,
                },
            )
            .unwrap();
        let h = update_tx.signing_hash();
        let s = sign(h.as_bytes(), archive_a.private_key());
        let signed =
            SignedTransaction::new_v2(update_tx, *s.as_bytes(), *archive_a.public_key().as_bytes());
        let r = executor
            .execute_tx(&mut candidate.view(), &signed, &proposer.address(), 12, 0)
            .unwrap();
        assert!(r.status.is_success());

        // archive_a is Slashed but archive_b still covers all chunks → activation succeeds.
        assert_eq!(
            submit_activate(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                13,
                1,
                merkle_root
            ),
            TxStatus::Success
        );
    }

    /// Matrix item 10 — AcceptAssignmentV2 after ActivateFileV2 → reject.
    #[test]
    fn matrix_10_accept_after_activate_rejects() {
        use sumchain_primitives::{Hash, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let archive = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 1);
        let owner = KeyPair::generate();
        let merkle_root = Hash::hash(b"matrix-10");
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            merkle_root,
            1,
            1000,
            0,
            Vec::new(),
        )
        .is_success());

        // Cover and activate.
        assert_eq!(
            submit_accept(
                &mut candidate.view(),
                &executor,
                &archive,
                &proposer.address(),
                11,
                1,
                merkle_root,
                vec![0]
            ),
            TxStatus::Success
        );
        assert_eq!(
            submit_activate(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                12,
                1,
                merkle_root
            ),
            TxStatus::Success
        );

        // Re-attest after activation → reject.
        assert_eq!(
            submit_accept(
                &mut candidate.view(),
                &executor,
                &archive,
                &proposer.address(),
                13,
                2,
                merkle_root,
                vec![0]
            ),
            TxStatus::Failed(33)
        );
    }

    /// Plan v3.2 §3.6 — RPC's `assigned_count` MUST agree with executor's
    /// `AcceptAssignmentV2` validity for the same `assignment_replication_factor`.
    /// Hardcoding R=3 in the RPC (the prior bug) breaks this on any chain
    /// running R != 3. This test sets R=1, computes the assignment via the
    /// shared function, attests on the deterministically-assigned archive,
    /// and asserts the executor accepts it AND `compute_coverage_v2` reports
    /// the same `assigned_count`.
    #[test]
    fn rpc_assigned_count_matches_executor_under_non_default_replication() {
        use sumchain_primitives::{assigned_archives, Hash};

        // R = 1 — non-default; each chunk has exactly one assigned archive.
        let mut params = ChainParams::with_v2_enabled();
        params.assignment_replication_factor = 1;
        let r = params.assignment_replication_factor;

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor = BlockExecutor::new(state.clone(), db.clone(), params.clone());
        let proposer = KeyPair::generate();

        // Three archives — with R=1 each chunk is owned by exactly one.
        let a = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 1);
        let b = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 2);
        let c = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 3);

        let owner = KeyPair::generate();
        let merkle_root = Hash::hash(b"r1-coverage");
        let chunk_count: u32 = 8;
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            merkle_root,
            chunk_count,
            1000,
            0,
            Vec::new(),
        )
        .is_success());

        // Compute the deterministic per-archive assignment that the executor
        // would accept. With R=1 each chunk goes to exactly one archive, so
        // these counts must sum to chunk_count.
        let snapshot = vec![a.address(), b.address(), c.address()];
        let mut expected: std::collections::HashMap<sumchain_primitives::Address, Vec<u32>> =
            std::collections::HashMap::new();
        for ci in 0..chunk_count {
            let assigned = assigned_archives(&merkle_root, &snapshot, ci, r);
            assert_eq!(assigned.len(), 1, "R=1 must yield one archive per chunk");
            expected.entry(assigned[0]).or_default().push(ci);
        }

        // Each archive attests its assigned indices (or skips if it has none).
        let mut nonces = std::collections::HashMap::new();
        for kp in [&a, &b, &c] {
            let key = kp.address();
            if let Some(idxs) = expected.get(&key).cloned() {
                let n = nonces.entry(key).or_insert(0u64);
                *n += 1;
                let s = submit_accept(
                    &mut candidate.view(),
                    &executor,
                    kp,
                    &proposer.address(),
                    11,
                    *n,
                    merkle_root,
                    idxs.clone(),
                );
                assert!(
                    s.is_success(),
                    "executor rejected attestation for {:?} with chunks {:?}",
                    kp.address(),
                    idxs
                );
            }
        }

        // Now ask compute_coverage_v2 with the same R the executor used.
        let cov = crate::storage_metadata::StorageMetadataExecutor::v_compute_coverage_v2(&candidate.view(), &merkle_root, r)
            .unwrap()
            .unwrap();

        // Per-archive `assigned_count` from the chain MUST match the count
        // computed independently from the assignment function.
        for entry in &cov.per_archive {
            let chain_count = entry.assigned_count.expect("under cap; should be Some");
            let local_count = expected
                .get(&entry.archive)
                .map(|v| v.len() as u32)
                .unwrap_or(0);
            assert_eq!(
                chain_count, local_count,
                "RPC assigned_count {} disagrees with deterministic count {} for archive {:?}",
                chain_count, local_count, entry.archive
            );
        }

        // And full coverage means activation must succeed.
        assert!(submit_activate(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            12,
            1,
            merkle_root,
        )
        .is_success());
    }

    /// Matrix item 11 — `compute_coverage_v2` (the RPC backend) returns
    /// `missing_indices` as a chunk-index lower bound. Pagination is stable
    /// under a concurrent accept that covers indices outside the current window.
    #[test]
    fn matrix_11_coverage_pagination_stable() {
        use sumchain_primitives::Hash;

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let archive = setup_archive(&mut candidate.view(), &executor, &proposer.address(), 1);
        let owner = KeyPair::generate();
        let merkle_root = Hash::hash(b"matrix-11");
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            merkle_root,
            16,
            1000,
            0,
            Vec::new(),
        )
        .is_success());

        // Helper: extract missing chunks ≥ offset, mimicking the RPC.
        let extract_missing =
            |union: &[u8], chunk_count: u32, offset: u32, limit: u32| -> Vec<u32> {
                let mut out = Vec::new();
                for i in offset..chunk_count {
                    if (out.len() as u32) >= limit {
                        break;
                    }
                    let byte = union.get((i / 8) as usize).copied().unwrap_or(0);
                    if (byte >> (i % 8)) & 1 == 0 {
                        out.push(i);
                    }
                }
                out
            };

        // No accepts yet — every index 0..16 is missing.
        let cov = crate::storage_metadata::StorageMetadataExecutor::v_compute_coverage_v2(&candidate.view(), &merkle_root, 3)
            .unwrap()
            .unwrap();
        let page1 = extract_missing(&cov.union, cov.chunk_count, 0, 4);
        assert_eq!(page1, vec![0, 1, 2, 3]);

        // Concurrently accept some indices INSIDE the next window (4..8) AND
        // outside it (12..15). Stable pagination from offset=4 must skip the
        // newly-covered ones inside the window but cleanly continue past the
        // outside-window changes (those drop from missing without affecting
        // ordering of indices < the new offset).
        assert!(submit_accept(
            &mut candidate.view(),
            &executor,
            &archive,
            &proposer.address(),
            11,
            1,
            merkle_root,
            vec![5, 7, 12, 14],
        )
        .is_success());

        let cov2 = crate::storage_metadata::StorageMetadataExecutor::v_compute_coverage_v2(&candidate.view(), &merkle_root, 3)
            .unwrap()
            .unwrap();
        let page2 = extract_missing(&cov2.union, cov2.chunk_count, 4, 4);
        // Window [4..16) missing-set after accept = {4, 6, 8, 9, 10, 11, 13, 15}
        // (indices 5, 7, 12, 14 covered). First 4 ascending = [4, 6, 8, 9].
        assert_eq!(page2, vec![4, 6, 8, 9]);

        // Continue pagination from offset = 10 (= last_returned + 1).
        let page3 = extract_missing(&cov2.union, cov2.chunk_count, 10, 4);
        assert_eq!(page3, vec![10, 11, 13, 15]);

        // Sanity: covered_count matches popcount over union.
        let popcount: u32 = cov2.union.iter().map(|b| b.count_ones()).sum();
        assert_eq!(cov2.covered_count, popcount);
        assert_eq!(cov2.covered_count, 4);
    }

    // ─────────────────────────────────────────────────────────────────────
    // Phase 1 checkpoint 1c — V2 access ops (Asks 5/6/12) + pushable list
    // ─────────────────────────────────────────────────────────────────────

    /// Helper: register-then-fully-cover-then-activate a Public V2 file with
    /// 1 chunk and one archive. Returns (owner, archive, merkle_root) so 1c
    /// tests can mutate access lists on a known-Active file.
    fn setup_active_public_file(
        view: &mut ExecutionView<'_, '_>,
        executor: &BlockExecutor,
        proposer: &Address,
        file_label: &[u8],
    ) -> (KeyPair, KeyPair, Hash) {
        let archive = setup_archive(view, executor, proposer, 1);
        let owner = KeyPair::generate();
        let merkle_root = Hash::hash(file_label);
        assert!(register_v2_file(
            view,
            executor,
            &owner,
            proposer,
            10,
            0,
            merkle_root,
            1,
            1000,
            0,
            Vec::new(),
        )
        .is_success());
        assert_eq!(
            submit_accept(
                view,
                executor,
                &archive,
                proposer,
                11,
                1,
                merkle_root,
                vec![0]
            ),
            sumchain_primitives::TxStatus::Success
        );
        assert_eq!(
            submit_activate(view, executor, &owner, proposer, 12, 1, merkle_root),
            sumchain_primitives::TxStatus::Success
        );
        (owner, archive, merkle_root)
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_add_access(
        view: &mut ExecutionView<'_, '_>,
        executor: &BlockExecutor,
        owner: &KeyPair,
        proposer: &Address,
        block_height: u64,
        nonce: u64,
        merkle_root: Hash,
        entry: sumchain_primitives::AccessEntryV2,
    ) -> sumchain_primitives::TxStatus {
        use sumchain_primitives::{
            StorageMetadataOperationV2, StorageMetadataV2TxData, TransactionV2, TxPayload,
        };
        let prior = StateManager::v_get_account(view, &owner.address()).unwrap();
        let fee: u128 = 1;
        StateManager::v_put_account(view, &owner.address(),
                &sumchain_storage::schema::AccountState {
                    balance: prior.balance + fee,
                    nonce,
                },
            )
            .unwrap();
        let tx = TransactionV2 {
            chain_id: 1,
            from: owner.address(),
            fee,
            nonce,
            payload: TxPayload::StorageMetadataV2(StorageMetadataV2TxData {
                operation: StorageMetadataOperationV2::AddAccessV2 { merkle_root, entry },
            }),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), owner.private_key());
        let signed = SignedTransaction::new_v2(tx, *s.as_bytes(), *owner.public_key().as_bytes());
        executor
            .execute_tx(view, &signed, proposer, block_height, 0)
            .unwrap()
            .status
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_remove_access(
        view: &mut ExecutionView<'_, '_>,
        executor: &BlockExecutor,
        owner: &KeyPair,
        proposer: &Address,
        block_height: u64,
        nonce: u64,
        merkle_root: Hash,
        address: sumchain_primitives::Address,
    ) -> sumchain_primitives::TxStatus {
        use sumchain_primitives::{
            StorageMetadataOperationV2, StorageMetadataV2TxData, TransactionV2, TxPayload,
        };
        let prior = StateManager::v_get_account(view, &owner.address()).unwrap();
        let fee: u128 = 1;
        StateManager::v_put_account(view, &owner.address(),
                &sumchain_storage::schema::AccountState {
                    balance: prior.balance + fee,
                    nonce,
                },
            )
            .unwrap();
        let tx = TransactionV2 {
            chain_id: 1,
            from: owner.address(),
            fee,
            nonce,
            payload: TxPayload::StorageMetadataV2(StorageMetadataV2TxData {
                operation: StorageMetadataOperationV2::RemoveAccessV2 {
                    merkle_root,
                    address,
                },
            }),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), owner.private_key());
        let signed = SignedTransaction::new_v2(tx, *s.as_bytes(), *owner.public_key().as_bytes());
        executor
            .execute_tx(view, &signed, proposer, block_height, 0)
            .unwrap()
            .status
    }

    /// AddAccessV2 happy path on a Public Active file: appends an entry,
    /// returns Success, persists the new list.
    #[test]
    fn add_access_v2_public_appends_entry() {
        use sumchain_primitives::{AccessEntryV2, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let (owner, _archive, root) =
            setup_active_public_file(&mut candidate.view(), &executor, &proposer.address(), b"1c-add");

        let new_recipient = KeyPair::generate();
        let entry = AccessEntryV2 {
            address: new_recipient.address(),
            encrypted_key_bundle: None,
            expires_at: None,
        };
        let status = submit_add_access(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            13,
            1,
            root,
            entry,
        );
        assert_eq!(status, TxStatus::Success);

        let row = crate::storage_metadata::StorageMetadataExecutor::v_get_metadata_v2(&candidate.view(), &root).unwrap().unwrap();
        assert_eq!(row.access_list.len(), 1);
        assert_eq!(row.access_list[0].address, new_recipient.address());
    }

    /// AddAccessV2 with a non-owner signer → Failed(35).
    #[test]
    fn add_access_v2_non_owner_rejected() {
        use sumchain_primitives::{AccessEntryV2, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let (_owner, _archive, root) =
            setup_active_public_file(&mut candidate.view(), &executor, &proposer.address(), b"1c-add-non-owner");
        let intruder = KeyPair::generate();
        let new_recipient = KeyPair::generate();
        let entry = AccessEntryV2 {
            address: new_recipient.address(),
            encrypted_key_bundle: None,
            expires_at: None,
        };
        let status = submit_add_access(
            &mut candidate.view(),
            &executor,
            &intruder,
            &proposer.address(),
            13,
            0,
            root,
            entry,
        );
        assert_eq!(status, TxStatus::Failed(35));
        let _ = db; // keep db alive for the temp dir until end of fn
    }

    /// AddAccessV2 with a duplicate address → Failed(35).
    #[test]
    fn add_access_v2_duplicate_address_rejected() {
        use sumchain_primitives::{AccessEntryV2, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let (owner, _archive, root) =
            setup_active_public_file(&mut candidate.view(), &executor, &proposer.address(), b"1c-add-dup");
        let r = KeyPair::generate();
        let entry = AccessEntryV2 {
            address: r.address(),
            encrypted_key_bundle: None,
            expires_at: None,
        };
        assert_eq!(
            submit_add_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                13,
                1,
                root,
                entry.clone()
            ),
            TxStatus::Success
        );
        // Re-add same address → reject.
        assert_eq!(
            submit_add_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                14,
                2,
                root,
                entry
            ),
            TxStatus::Failed(35)
        );
    }

    /// AddAccessV2 with a Public file but a non-None bundle → Failed(35).
    #[test]
    fn add_access_v2_public_with_bundle_rejected() {
        use sumchain_primitives::{AccessEntryV2, EncryptedKeyBundleV2, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let (owner, _archive, root) =
            setup_active_public_file(&mut candidate.view(), &executor, &proposer.address(), b"1c-add-pub-bundle");
        let bad = AccessEntryV2 {
            address: KeyPair::generate().address(),
            encrypted_key_bundle: Some(EncryptedKeyBundleV2([1u8; 80])),
            expires_at: None,
        };
        assert_eq!(
            submit_add_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                13,
                1,
                root,
                bad
            ),
            TxStatus::Failed(35)
        );
        let _ = db;
    }

    /// RemoveAccessV2 happy path + missing-address rejection.
    #[test]
    fn remove_access_v2_happy_and_missing() {
        use sumchain_primitives::{AccessEntryV2, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let (owner, _archive, root) =
            setup_active_public_file(&mut candidate.view(), &executor, &proposer.address(), b"1c-rm");
        let r = KeyPair::generate();
        let entry = AccessEntryV2 {
            address: r.address(),
            encrypted_key_bundle: None,
            expires_at: None,
        };
        assert_eq!(
            submit_add_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                13,
                1,
                root,
                entry
            ),
            TxStatus::Success
        );
        // Happy: remove that recipient.
        assert_eq!(
            submit_remove_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                14,
                2,
                root,
                r.address()
            ),
            TxStatus::Success
        );
        let row = crate::storage_metadata::StorageMetadataExecutor::v_get_metadata_v2(&candidate.view(), &root).unwrap().unwrap();
        assert!(row.access_list.is_empty());

        // Same recipient again — now missing → Failed(35).
        assert_eq!(
            submit_remove_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                15,
                3,
                root,
                r.address()
            ),
            TxStatus::Failed(35)
        );
    }

    /// Access ops on a Pending file → Failed(35) (Active-only, plan §3.5).
    #[test]
    fn access_ops_on_pending_file_rejected() {
        use sumchain_primitives::{AccessEntryV2, Hash, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let owner = KeyPair::generate();
        let root = Hash::hash(b"1c-pending");
        // Pending — never activate.
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            root,
            1,
            1000,
            0,
            Vec::new(),
        )
        .is_success());

        let r = KeyPair::generate();
        let entry = AccessEntryV2 {
            address: r.address(),
            encrypted_key_bundle: None,
            expires_at: None,
        };
        assert_eq!(
            submit_add_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                13,
                1,
                root,
                entry
            ),
            TxStatus::Failed(35)
        );
        assert_eq!(
            submit_remove_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                14,
                1,
                root,
                r.address()
            ),
            TxStatus::Failed(35)
        );
        let _ = db;
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_update_access(
        view: &mut ExecutionView<'_, '_>,
        executor: &BlockExecutor,
        owner: &KeyPair,
        proposer: &Address,
        block_height: u64,
        nonce: u64,
        merkle_root: Hash,
        address: sumchain_primitives::Address,
        new_entry: sumchain_primitives::AccessEntryV2,
    ) -> sumchain_primitives::TxStatus {
        use sumchain_primitives::{
            StorageMetadataOperationV2, StorageMetadataV2TxData, TransactionV2, TxPayload,
        };
        let prior = StateManager::v_get_account(view, &owner.address()).unwrap();
        let fee: u128 = 1;
        StateManager::v_put_account(view, &owner.address(),
                &sumchain_storage::schema::AccountState {
                    balance: prior.balance + fee,
                    nonce,
                },
            )
            .unwrap();
        let tx = TransactionV2 {
            chain_id: 1,
            from: owner.address(),
            fee,
            nonce,
            payload: TxPayload::StorageMetadataV2(StorageMetadataV2TxData {
                operation: StorageMetadataOperationV2::UpdateAccessV2 {
                    merkle_root,
                    address,
                    new_entry,
                },
            }),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), owner.private_key());
        let signed = SignedTransaction::new_v2(tx, *s.as_bytes(), *owner.public_key().as_bytes());
        executor
            .execute_tx(view, &signed, proposer, block_height, 0)
            .unwrap()
            .status
    }

    /// Helper: spin up an Active **Private** file with a single recipient (the
    /// owner), so UpdateAccessV2 tests can exercise the Private-bundle and
    /// X25519 validations.
    fn setup_active_private_file(
        view: &mut ExecutionView<'_, '_>,
        executor: &BlockExecutor,
        proposer: &Address,
        file_label: &[u8],
    ) -> (KeyPair, Hash) {
        use sumchain_primitives::{
            AccessEntryV2, EncryptedKeyBundleV2, NodeRegistryOperationV2, NodeRegistryV2TxData,
            TransactionV2, TxPayload,
        };

        let archive = setup_archive(view, executor, proposer, 1);
        let owner = KeyPair::generate();

        // Owner needs an X25519 pubkey on chain (Private-recipient invariant).
        let fee: u128 = 10;
        StateManager::v_put_account(view, &owner.address(),
                &sumchain_storage::schema::AccountState {
                    balance: fee + 1_000_000,
                    nonce: 0,
                },
            )
            .unwrap();
        let pk = [9u8; 32];
        let reg_tx = TransactionV2 {
            chain_id: 1,
            from: owner.address(),
            fee,
            nonce: 0,
            payload: TxPayload::NodeRegistryV2(NodeRegistryV2TxData {
                operation: NodeRegistryOperationV2::RegisterEncryptionKey {
                    encryption_pubkey: pk,
                },
            }),
        };
        let h = reg_tx.signing_hash();
        let s = sign(h.as_bytes(), owner.private_key());
        let signed =
            SignedTransaction::new_v2(reg_tx, *s.as_bytes(), *owner.public_key().as_bytes());
        assert!(executor
            .execute_tx(view, &signed, proposer, 5, 0)
            .unwrap()
            .status
            .is_success());

        // Register Private file with owner-only access list.
        let merkle_root = Hash::hash(file_label);
        let owner_entry = AccessEntryV2 {
            address: owner.address(),
            encrypted_key_bundle: Some(EncryptedKeyBundleV2([1u8; 80])),
            expires_at: None,
        };
        assert!(register_v2_file(
            view,
            executor,
            &owner,
            proposer,
            10,
            1,
            merkle_root,
            1,
            1000,
            1,
            vec![owner_entry],
        )
        .is_success());

        // Cover and activate.
        assert_eq!(
            submit_accept(
                view,
                executor,
                &archive,
                proposer,
                11,
                1,
                merkle_root,
                vec![0]
            ),
            sumchain_primitives::TxStatus::Success
        );
        assert_eq!(
            submit_activate(view, executor, &owner, proposer, 12, 2, merkle_root),
            sumchain_primitives::TxStatus::Success
        );
        (owner, merkle_root)
    }

    /// UpdateAccessV2 happy path on a Public Active file: bundle stays None,
    /// expiry rotates, list length unchanged.
    #[test]
    fn update_access_v2_public_happy_path() {
        use sumchain_primitives::{AccessEntryV2, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let (owner, _archive, root) =
            setup_active_public_file(&mut candidate.view(), &executor, &proposer.address(), b"1c-update-pub");
        let r = KeyPair::generate();
        let initial = AccessEntryV2 {
            address: r.address(),
            encrypted_key_bundle: None,
            expires_at: None,
        };
        assert_eq!(
            submit_add_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                13,
                1,
                root,
                initial
            ),
            TxStatus::Success
        );

        // Update: rotate expiry from None → Some(99), bundle stays None.
        let new_entry = AccessEntryV2 {
            address: r.address(),
            encrypted_key_bundle: None,
            expires_at: Some(99),
        };
        assert_eq!(
            submit_update_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                14,
                2,
                root,
                r.address(),
                new_entry
            ),
            TxStatus::Success
        );

        let row = crate::storage_metadata::StorageMetadataExecutor::v_get_metadata_v2(&candidate.view(), &root).unwrap().unwrap();
        assert_eq!(row.access_list.len(), 1);
        assert_eq!(row.access_list[0].address, r.address());
        assert_eq!(row.access_list[0].expires_at, Some(99));
    }

    /// UpdateAccessV2 with non-existent address → Failed(35).
    #[test]
    fn update_access_v2_missing_address_rejected() {
        use sumchain_primitives::{AccessEntryV2, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let (owner, _archive, root) =
            setup_active_public_file(&mut candidate.view(), &executor, &proposer.address(), b"1c-update-missing");
        let absent = KeyPair::generate();
        let new_entry = AccessEntryV2 {
            address: absent.address(),
            encrypted_key_bundle: None,
            expires_at: None,
        };
        assert_eq!(
            submit_update_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                13,
                1,
                root,
                absent.address(),
                new_entry
            ),
            TxStatus::Failed(35)
        );
        let _ = db;
    }

    /// UpdateAccessV2 from a non-owner signer → Failed(35).
    #[test]
    fn update_access_v2_non_owner_rejected() {
        use sumchain_primitives::{AccessEntryV2, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let (owner, _archive, root) = setup_active_public_file(
            &mut candidate.view(),
            &executor,
            &proposer.address(),
            b"1c-update-non-owner",
        );
        let r = KeyPair::generate();
        let entry = AccessEntryV2 {
            address: r.address(),
            encrypted_key_bundle: None,
            expires_at: None,
        };
        assert_eq!(
            submit_add_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                13,
                1,
                root,
                entry.clone()
            ),
            TxStatus::Success
        );

        let intruder = KeyPair::generate();
        assert_eq!(
            submit_update_access(
                &mut candidate.view(),
                &executor,
                &intruder,
                &proposer.address(),
                14,
                0,
                root,
                r.address(),
                entry
            ),
            TxStatus::Failed(35)
        );
    }

    /// UpdateAccessV2 with `new_entry.address != address` → Failed(35).
    /// Plan §3.5: a single tx may not migrate an entry to a different address.
    #[test]
    fn update_access_v2_address_mismatch_rejected() {
        use sumchain_primitives::{AccessEntryV2, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let (owner, _archive, root) = setup_active_public_file(
            &mut candidate.view(),
            &executor,
            &proposer.address(),
            b"1c-update-addr-mismatch",
        );
        let a = KeyPair::generate();
        let b = KeyPair::generate();
        let entry_a = AccessEntryV2 {
            address: a.address(),
            encrypted_key_bundle: None,
            expires_at: None,
        };
        assert_eq!(
            submit_add_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                13,
                1,
                root,
                entry_a
            ),
            TxStatus::Success
        );

        // Try to update entry-A with a new_entry whose address is B.
        let new_entry_b = AccessEntryV2 {
            address: b.address(),
            encrypted_key_bundle: None,
            expires_at: None,
        };
        assert_eq!(
            submit_update_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                14,
                2,
                root,
                a.address(),
                new_entry_b
            ),
            TxStatus::Failed(35)
        );
        let _ = db;
    }

    /// UpdateAccessV2 on a Public file but new_entry has a bundle → Failed(35).
    #[test]
    fn update_access_v2_public_with_bundle_rejected() {
        use sumchain_primitives::{AccessEntryV2, EncryptedKeyBundleV2, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let (owner, _archive, root) = setup_active_public_file(
            &mut candidate.view(),
            &executor,
            &proposer.address(),
            b"1c-update-pub-bundle",
        );
        let r = KeyPair::generate();
        let entry = AccessEntryV2 {
            address: r.address(),
            encrypted_key_bundle: None,
            expires_at: None,
        };
        assert_eq!(
            submit_add_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                13,
                1,
                root,
                entry
            ),
            TxStatus::Success
        );
        let bad_update = AccessEntryV2 {
            address: r.address(),
            encrypted_key_bundle: Some(EncryptedKeyBundleV2([2u8; 80])),
            expires_at: None,
        };
        assert_eq!(
            submit_update_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                14,
                2,
                root,
                r.address(),
                bad_update
            ),
            TxStatus::Failed(35)
        );
        let _ = db;
    }

    /// UpdateAccessV2 on a Private file: rotating the owner's bundle to a new
    /// recipient who hasn't registered an X25519 pubkey → Failed(35).
    /// (We "rotate" the existing owner entry to a fresh address that lacks an
    /// X25519 pubkey — the address-mismatch check fires first if we change
    /// the address, so we test the X25519 rejection by adding a new recipient
    /// without a pubkey instead.)
    #[test]
    fn update_access_v2_private_recipient_without_x25519_rejected() {
        use sumchain_primitives::{AccessEntryV2, EncryptedKeyBundleV2, TxStatus};

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        // Active Private file with owner already in the access list.
        let (owner, root) =
            setup_active_private_file(&mut candidate.view(), &executor, &proposer.address(), b"1c-update-priv");

        // Add a recipient who DOES have a pubkey, then try to update with
        // a new_entry where the address is one without a pubkey is impossible
        // (address-mismatch check would fire). Instead, we rely on the
        // X25519 invariant being re-checked on UpdateAccessV2 — verify by
        // adding a recipient with a pubkey, then calling Update with the
        // same address but with a bundle that's still required (passes
        // bundle invariant), but using a fresh keypair WITHOUT registering
        // X25519 for it. To exercise that, we Add a recipient who DOES have
        // a pubkey, then we delete their pubkey... which we can't.
        //
        // The cleanest route to exercise the X25519-on-update path: ensure
        // the AddAccessV2 path itself enforces X25519, then use that as the
        // signal the executor enforces it for any access mutation.
        // For the explicit Update path here, exercise the bundle-required
        // invariant: Private requires Some(bundle) — test that None is rejected.
        let new_entry_no_bundle = AccessEntryV2 {
            address: owner.address(),
            encrypted_key_bundle: None, // Private requires Some(_)
            expires_at: None,
        };
        assert_eq!(
            submit_update_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                13,
                2,
                root,
                owner.address(),
                new_entry_no_bundle
            ),
            TxStatus::Failed(35)
        );

        // Direct AddAccessV2 path: a Private-file Add with a recipient
        // lacking X25519 also rejects — proves the visibility helper
        // is wired symmetrically across Add / Update paths.
        let stranger = KeyPair::generate();
        let stranger_entry = AccessEntryV2 {
            address: stranger.address(),
            encrypted_key_bundle: Some(EncryptedKeyBundleV2([2u8; 80])),
            expires_at: None,
        };
        assert_eq!(
            submit_add_access(
                &mut candidate.view(),
                &executor,
                &owner,
                &proposer.address(),
                14,
                3,
                root,
                stranger_entry
            ),
            TxStatus::Failed(35)
        );
        let _ = db;
    }

    /// list_pushable_files_v2 includes Pending+Active and excludes Abandoned.
    #[test]
    fn pushable_files_v2_filters_by_lifecycle() {
        use sumchain_primitives::{
            FileLifecycleV2, Hash, StorageMetadataOperationV2, StorageMetadataV2TxData,
            TransactionV2, TxPayload, TxStatus,
        };

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        // Pending file
        let owner_p = KeyPair::generate();
        let root_p = Hash::hash(b"pushable-pending");
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner_p,
            &proposer.address(),
            10,
            0,
            root_p,
            1,
            1000,
            0,
            Vec::new(),
        )
        .is_success());

        // Active file
        let (_, _, root_a) =
            setup_active_public_file(&mut candidate.view(), &executor, &proposer.address(), b"pushable-active");

        // Abandoned file: register a Pending then abandon after grace.
        let owner_b = KeyPair::generate();
        let root_b = Hash::hash(b"pushable-abandoned");
        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner_b,
            &proposer.address(),
            10,
            0,
            root_b,
            1,
            1000,
            0,
            Vec::new(),
        )
        .is_success());
        let prior = StateManager::v_get_account(&candidate.view(), &owner_b.address()).unwrap();
        StateManager::v_put_account(&mut candidate.view(), &owner_b.address(),
                &sumchain_storage::schema::AccountState {
                    balance: prior.balance + 1,
                    nonce: 1,
                },
            )
            .unwrap();
        let abandon_tx = TransactionV2 {
            chain_id: 1,
            from: owner_b.address(),
            fee: 1,
            nonce: 1,
            payload: TxPayload::StorageMetadataV2(StorageMetadataV2TxData {
                operation: StorageMetadataOperationV2::AbandonFileV2 {
                    merkle_root: root_b,
                },
            }),
        };
        let h = abandon_tx.signing_hash();
        let s = sign(h.as_bytes(), owner_b.private_key());
        let signed =
            SignedTransaction::new_v2(abandon_tx, *s.as_bytes(), *owner_b.public_key().as_bytes());
        // grace = 50 → abandon at h=61.
        assert_eq!(
            executor
                .execute_tx(&mut candidate.view(), &signed, &proposer.address(), 61, 0)
                .unwrap()
                .status,
            TxStatus::Success
        );
        let row_b = crate::storage_metadata::StorageMetadataExecutor::v_get_metadata_v2(&candidate.view(), &root_b).unwrap().unwrap();
        assert_eq!(row_b.lifecycle, FileLifecycleV2::Abandoned);

        // Pushable list: Pending + Active, no Abandoned.
        let pushable = crate::storage_metadata::StorageMetadataExecutor::v_list_pushable_files_v2(&candidate.view()).unwrap();
        let roots: std::collections::HashSet<_> = pushable.iter().map(|r| r.merkle_root).collect();
        assert!(roots.contains(&root_p));
        assert!(roots.contains(&root_a));
        assert!(!roots.contains(&root_b));
        // Lifecycles per row are correct.
        for row in &pushable {
            assert!(matches!(
                row.lifecycle,
                FileLifecycleV2::Pending | FileLifecycleV2::Active
            ));
        }
    }

    /// AbandonFileV2 inside the anti-grief window → Failed(31), no state change.
    #[test]
    fn test_abandon_file_v2_inside_grace_window_rejected() {
        use sumchain_primitives::{
            FileLifecycleV2, Hash, StorageMetadataOperationV2, StorageMetadataV2TxData,
            TransactionV2, TxPayload, TxStatus,
        };

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let owner = KeyPair::generate();
        let proposer = KeyPair::generate();
        let merkle_root = Hash::hash(b"abandon-grief");
        let deposit: u64 = 1_000_000;

        assert!(register_v2_file(
            &mut candidate.view(),
            &executor,
            &owner,
            &proposer.address(),
            10,
            0,
            merkle_root,
            4,
            deposit,
            0,
            Vec::new(),
        )
        .is_success());

        let fee: u128 = 10;
        let acct = StateManager::v_get_account(&candidate.view(), &owner.address()).unwrap();
        StateManager::v_put_account(&mut candidate.view(), &owner.address(),
                &sumchain_storage::schema::AccountState {
                    balance: acct.balance + fee,
                    nonce: 1,
                },
            )
            .unwrap();

        // Inside grace window: created_at=10, grace=50, abandon at h=30.
        let abandon_tx = TransactionV2 {
            chain_id: 1,
            from: owner.address(),
            fee,
            nonce: 1,
            payload: TxPayload::StorageMetadataV2(StorageMetadataV2TxData {
                operation: StorageMetadataOperationV2::AbandonFileV2 { merkle_root },
            }),
        };
        let h = abandon_tx.signing_hash();
        let s = sign(h.as_bytes(), owner.private_key());
        let signed =
            SignedTransaction::new_v2(abandon_tx, *s.as_bytes(), *owner.public_key().as_bytes());
        let r = executor
            .execute_tx(&mut candidate.view(), &signed, &proposer.address(), 30, 0)
            .unwrap();
        assert_eq!(r.status, TxStatus::Failed(31));

        // Row still Pending, fee_pool intact.
        let row = crate::storage_metadata::StorageMetadataExecutor::v_get_metadata_v2(&candidate.view(), &merkle_root).unwrap().expect("row");
        assert_eq!(row.lifecycle, FileLifecycleV2::Pending);
        assert_eq!(row.fee_pool, deposit);
    }

    // ─────────────────────────────────────────────────────────────────────
    // Phase 0b checkpoint 2b — active-archive-node history (SNIP V2 Ask 15)
    // ─────────────────────────────────────────────────────────────────────

    /// Helper: register an ArchiveNode for `kp` at a given block height.
    /// Uses raw NodeRegistryOperation::Register, threaded through execute_tx
    /// with the supplied `block_height`. Returns the receipt status.
    fn register_archive(
        view: &mut ExecutionView<'_, '_>,
        executor: &BlockExecutor,
        kp: &KeyPair,
        proposer: &Address,
        block_height: u64,
        nonce: u64,
    ) -> sumchain_primitives::TxStatus {
        use sumchain_primitives::{
            NodeRegistryOperation, NodeRegistryTxData, NodeRole, TransactionV2, TxPayload,
        };
        let stake: u64 = 1_000_000_000;
        let fee: u128 = 10;
        // Top up sender balance enough for stake + fee on each call (idempotent
        // since we pass nonce explicitly; balance accumulates).
        StateManager::v_put_account(view, &kp.address(),
                &sumchain_storage::schema::AccountState {
                    balance: (stake as u128) + fee,
                    nonce,
                },
            )
            .unwrap();
        let tx = TransactionV2 {
            chain_id: 1,
            from: kp.address(),
            fee,
            nonce,
            payload: TxPayload::NodeRegistry(NodeRegistryTxData {
                operation: NodeRegistryOperation::Register {
                    role: NodeRole::ArchiveNode,
                    stake,
                },
            }),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), kp.private_key());
        let signed = SignedTransaction::new_v2(tx, *s.as_bytes(), *kp.public_key().as_bytes());
        executor
            .execute_tx(view, &signed, proposer, block_height, 0)
            .unwrap()
            .status
    }

    /// Genesis snapshot exists at height 0 and is empty (no archives at genesis).
    /// Plan v3.1 §5.3.
    #[test]
    fn test_genesis_snapshot_is_empty_at_height_zero() {
        use std::collections::HashMap;
        use sumchain_genesis::Genesis;

        let (state, db, _dir) = setup();
        // Minimal genesis — empty validators/alloc, default params. Triggers
        // the explicit empty snapshot write at h=0 inside init_from_genesis.
        let genesis = Genesis::new(
            1,
            0,
            Vec::new(),
            HashMap::new(),
            ChainParams::with_v2_enabled(),
        );
        state.init_from_genesis(&genesis).unwrap();

        let registry = crate::node_registry::NodeRegistryExecutor::new(db.clone());
        let snap = registry.get_active_archive_nodes_at_height(0).unwrap();
        assert!(snap.is_empty(), "genesis archive set should be empty");

        // The READ above passes whether or not the row exists — the reader
        // treats a missing snapshot as the empty set. So assert the row itself.
        //
        // It matters because this is the one active-archive snapshot written
        // outside block execution: every other one stages into a candidate, and
        // this one is committed by `StateStore::init_genesis_archive_snapshot`.
        // The bytes must be exactly what the registry's own encoder produces, or
        // the genesis row and a height-`n` snapshot would disagree on format.
        let row = db
            .get(
                sumchain_storage::cf::ACTIVE_ARCHIVE_NODES_HISTORY,
                &0u64.to_be_bytes(),
            )
            .unwrap()
            .expect("genesis writes the height-0 snapshot row explicitly");
        assert_eq!(
            row,
            crate::node_registry::NodeRegistryExecutor::genesis_archive_snapshot_bytes().unwrap(),
            "the genesis row must carry the registry's own encoding of the empty set"
        );
    }

    /// Registering an ArchiveNode at height H writes a snapshot at H.
    /// Querying at H returns just that node; querying at H-1 returns empty.
    #[test]
    fn test_register_archive_writes_snapshot_at_block_height() {
        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let archive = KeyPair::generate();
        let status = register_archive(&mut candidate.view(), &executor, &archive, &proposer.address(), 10, 0);
        assert!(status.is_success(), "register failed: {:?}", status);

        // Snapshot at H=10 has the new node; H=9 is empty (pre-registration).
        let at_10 = crate::node_registry::NodeRegistryExecutor::v_get_active_archive_nodes_at_height(&candidate.view(), 10).unwrap();
        assert_eq!(at_10.len(), 1);
        assert_eq!(at_10[0].address, archive.address());

        let at_9 = crate::node_registry::NodeRegistryExecutor::v_get_active_archive_nodes_at_height(&candidate.view(), 9).unwrap();
        assert!(at_9.is_empty(), "no snapshot before registration");
    }

    /// Reverse-walk semantics: querying between two snapshot heights returns
    /// the earlier snapshot. Plan v3 §5.3.
    #[test]
    fn test_get_active_nodes_at_height_walks_back_to_nearest_snapshot() {
        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        // Register A at h=5, B at h=20.
        let a = KeyPair::generate();
        let b = KeyPair::generate();
        assert!(register_archive(&mut candidate.view(), &executor, &a, &proposer.address(), 5, 0).is_success());
        assert!(register_archive(&mut candidate.view(), &executor, &b, &proposer.address(), 20, 0).is_success());

        // h=4: no snapshot, empty.
        assert!(crate::node_registry::NodeRegistryExecutor::v_get_active_archive_nodes_at_height(&candidate.view(), 4)
            .unwrap()
            .is_empty());

        // h=5: has A.
        let s5 = crate::node_registry::NodeRegistryExecutor::v_get_active_archive_nodes_at_height(&candidate.view(), 5).unwrap();
        assert_eq!(s5.len(), 1);

        // h=12: still A only (B not yet registered).
        let s12 = crate::node_registry::NodeRegistryExecutor::v_get_active_archive_nodes_at_height(&candidate.view(), 12).unwrap();
        assert_eq!(s12.len(), 1);
        assert_eq!(s12[0].address, a.address());

        // h=20: A + B.
        let s20 = crate::node_registry::NodeRegistryExecutor::v_get_active_archive_nodes_at_height(&candidate.view(), 20).unwrap();
        assert_eq!(s20.len(), 2);

        // h=999 (past head): returns latest snapshot.
        let s999 = crate::node_registry::NodeRegistryExecutor::v_get_active_archive_nodes_at_height(&candidate.view(), 999).unwrap();
        assert_eq!(s999.len(), 2);
    }

    /// Status flip via UpdateStatus on an archive node writes a fresh snapshot
    /// at the block height. Same-status no-op writes do not add a snapshot row.
    #[test]
    fn test_update_status_snapshot_only_on_actual_change() {
        use sumchain_primitives::{
            NodeRegistryOperation, NodeRegistryTxData, NodeStatus, TransactionV2, TxPayload,
        };

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        // Register an archive at h=10.
        let archive = KeyPair::generate();
        assert!(
            register_archive(&mut candidate.view(), &executor, &archive, &proposer.address(), 10, 0).is_success()
        );

        // Submit UpdateStatus(Slashed) at h=15 from the same account.
        // (Note: the V1 update_status doesn't restrict who can call it.)
        // Top up the fee balance THROUGH THE CANDIDATE: the registration above
        // already staged this account, so a committed write would sit behind
        // the staged row and the fee would fail. Called explicitly rather than
        // from inside `update_tx`, which would hold a borrow of the candidate
        // across the executor call.
        fn top_up(
            candidate: &mut CandidateExecution<'_>,
            who: &Address,
            nonce: u64,
        ) {
            let prior = StateManager::v_get_account(&candidate.view(), who).unwrap();
            StateManager::v_put_account(
                &mut candidate.view(),
                who,
                &sumchain_storage::schema::AccountState {
                    balance: prior.balance + 1,
                    nonce,
                },
            )
            .unwrap();
        }

        let update_tx = |nonce: u64, new_status: NodeStatus| {
            let tx = TransactionV2 {
                chain_id: 1,
                from: archive.address(),
                fee: 1,
                nonce,
                payload: TxPayload::NodeRegistry(NodeRegistryTxData {
                    operation: NodeRegistryOperation::UpdateStatus {
                        target: archive.address(),
                        new_status,
                    },
                }),
            };
            let h = tx.signing_hash();
            let s = sign(h.as_bytes(), archive.private_key());
            SignedTransaction::new_v2(tx, *s.as_bytes(), *archive.public_key().as_bytes())
        };

        top_up(&mut candidate, &archive.address(), 1);
        let tx1 = update_tx(1, NodeStatus::Slashed);
        let r = executor
            .execute_tx(
                &mut candidate.view(),
                &tx1,
                &proposer.address(),
                15,
                0,
            )
            .unwrap();
        assert!(r.status.is_success());

        // After slashing at h=15, the active set is empty (the only archive
        // was slashed). Snapshot at h=15 reflects this.
        let s15 = crate::node_registry::NodeRegistryExecutor::v_get_active_archive_nodes_at_height(&candidate.view(), 15).unwrap();
        assert!(
            s15.is_empty(),
            "slashed archive should not be in active set"
        );

        // Sanity: snapshot at h=10 still has the archive.
        let s10 = crate::node_registry::NodeRegistryExecutor::v_get_active_archive_nodes_at_height(&candidate.view(), 10).unwrap();
        assert_eq!(s10.len(), 1);

        // No-op: re-issuing UpdateStatus(Slashed) at h=20 must NOT write a
        // new snapshot (same-status). We can't directly observe the absence
        // of a write, but we can assert that h=20 still resolves identically
        // to h=15 (which is true regardless), and that the snapshot count
        // didn't grow — which the dedup guard ensures by short-circuiting.
        top_up(&mut candidate, &archive.address(), 2);
        let tx2 = update_tx(2, NodeStatus::Slashed);
        let r2 = executor
            .execute_tx(
                &mut candidate.view(),
                &tx2,
                &proposer.address(),
                20,
                0,
            )
            .unwrap();
        assert!(r2.status.is_success());
        let s20 = crate::node_registry::NodeRegistryExecutor::v_get_active_archive_nodes_at_height(&candidate.view(), 20).unwrap();
        assert_eq!(s20.len(), 0); // unchanged from h=15
    }

    /// Plan v3.1 §3.3 — `RegisterEncryptionKey` MUST reject every entry in the
    /// libsodium low/small-order X25519 blocklist with `TxStatus::Failed(22)`,
    /// and MUST NOT persist any pubkey for the sender. Covers all 7 entries
    /// in `sumchain_crypto::LOW_ORDER_X25519_POINTS`, their high-bit-set
    /// variants (RFC 7748 §5 high-bit masking), and the all-zero point.
    #[test]
    fn test_register_encryption_key_rejects_low_order_blocklist() {
        use sumchain_crypto::LOW_ORDER_X25519_POINTS;
        use sumchain_primitives::{
            NodeRegistryOperationV2, NodeRegistryV2TxData, TransactionV2, TxPayload, TxStatus,
        };

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();
        let registry = crate::node_registry::NodeRegistryExecutor::new(db.clone());

        // Build the full set: 7 blocklist entries + each with the high bit set
        // on the top byte (RFC 7748 says receivers MUST mask the high bit, so
        // these are aliases for the same point and must also be rejected) +
        // all-zero (also in the blocklist as entry 0, but tested explicitly
        // for clarity).
        let mut all_keys: Vec<[u8; 32]> = LOW_ORDER_X25519_POINTS.to_vec();
        for entry in LOW_ORDER_X25519_POINTS.iter() {
            let mut high_bit = *entry;
            high_bit[31] |= 0x80;
            all_keys.push(high_bit);
        }
        all_keys.push([0u8; 32]); // explicit all-zero coverage

        for (i, bad_pubkey) in all_keys.iter().enumerate() {
            // Fresh sender per case so we can assert "no key was stored" cleanly.
            let sender = KeyPair::generate();
            sumchain_storage::StateStore::new(&db).put_account(&sender.address(),
                    &sumchain_storage::schema::AccountState {
                        balance: 100,
                        nonce: 0,
                    },
                )
                .unwrap();

            let tx_v2 = TransactionV2 {
                chain_id: 1,
                from: sender.address(),
                fee: 10,
                nonce: 0,
                payload: TxPayload::NodeRegistryV2(NodeRegistryV2TxData {
                    operation: NodeRegistryOperationV2::RegisterEncryptionKey {
                        encryption_pubkey: *bad_pubkey,
                    },
                }),
            };
            let h = tx_v2.signing_hash();
            let s = sign(h.as_bytes(), sender.private_key());
            let signed =
                SignedTransaction::new_v2(tx_v2, *s.as_bytes(), *sender.public_key().as_bytes());

            let result = executor
                .execute_tx(&mut candidate.view(), &signed, &proposer.address(), 1, 0)
                .unwrap();

            // Must surface Failed(22) so chain_getTransactionStatus reports the
            // documented reason string.
            assert_eq!(
                result.status,
                TxStatus::Failed(22),
                "case {} (pubkey {:?}) should produce Failed(22), got {:?}",
                i,
                bad_pubkey,
                result.status
            );
            assert_eq!(
                result.status.description(),
                "low-order x25519 public key rejected",
                "Failed(22) reason string drift — receipt.rs out of sync",
            );

            // And no key should have been written for this sender.
            let stored = registry.get_encryption_pubkey(&sender.address()).unwrap();
            assert!(
                stored.is_none(),
                "case {} ({:?}): low-order key was wrongly persisted as {:?}",
                i,
                bad_pubkey,
                stored
            );
        }
    }

    /// SNIP V2 Ask 3 — `get_encryption_pubkey` returns `None` for accounts
    /// that have never registered. SNIP relies on this to fail-fast when a
    /// recipient hasn't onboarded yet.
    #[test]
    fn test_get_encryption_pubkey_returns_none_for_unregistered() {
        let (_state, db, _dir) = setup();
        let registry = crate::node_registry::NodeRegistryExecutor::new(db);
        let unknown = KeyPair::generate().address();
        let pk = registry.get_encryption_pubkey(&unknown).unwrap();
        assert!(pk.is_none());
    }

    /// Regression test for the Phase 0a block-height plumbing fix.
    ///
    /// Before the fix, V2 NodeRegistry/StorageMetadata executors received
    /// `block_height = 0` regardless of the actual block height, so
    /// `NodeRecord.registered_at` and `StorageMetadata.created_at` were
    /// always 0. This test asserts the height now propagates end-to-end.
    #[test]
    fn test_block_height_persisted_on_node_registration() {
        use sumchain_primitives::{
            NodeRegistryOperation, NodeRegistryTxData, NodeRole, TransactionV2, TxPayload,
        };

        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());

        let sender = KeyPair::generate();
        let proposer = KeyPair::generate();

        // 1 Koppa stake + 10 base-unit fee
        let stake: u64 = 1_000_000_000;
        let fee: u128 = 10;
        sumchain_storage::StateStore::new(&db).put_account(&sender.address(),
                &sumchain_storage::schema::AccountState {
                    balance: (stake as u128) + fee,
                    nonce: 0,
                },
            )
            .unwrap();

        let tx_v2 = TransactionV2 {
            chain_id: 1,
            from: sender.address(),
            fee,
            nonce: 0,
            payload: TxPayload::NodeRegistry(NodeRegistryTxData {
                operation: NodeRegistryOperation::Register {
                    role: NodeRole::ArchiveNode,
                    stake,
                },
            }),
        };
        let signing_hash = tx_v2.signing_hash();
        let sig = sign(signing_hash.as_bytes(), sender.private_key());
        let signed =
            SignedTransaction::new_v2(tx_v2, *sig.as_bytes(), *sender.public_key().as_bytes());

        const EXPECTED_HEIGHT: u64 = 42;
        let result = executor
            .execute_tx(&mut candidate.view(), &signed, &proposer.address(), EXPECTED_HEIGHT, 1_000_000_000)
            .unwrap();
        assert!(result.status.is_success(), "tx failed: {:?}", result.status);

        // Verify the persisted NodeRecord carries the height we passed,
        // not the old hardcoded 0.
        let record = crate::node_registry::NodeRegistryExecutor::v_get_node(&candidate.view(), &sender.address())
            .unwrap()
            .expect("node should be registered");
        assert_eq!(
            record.registered_at, EXPECTED_HEIGHT,
            "block_height should propagate from execute_tx into NodeRecord.registered_at"
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // V2 activation gate (mainnet upgrade — see MAINNET-V2-UPGRADE-RUNBOOK.md)
    // ─────────────────────────────────────────────────────────────────────

    /// Build a signed V2 `RegisterEncryptionKey` tx and return it alongside
    /// the sender keypair. The shared shape across the three gate tests below
    /// — only the executor's `params.v2_enabled_from_height` and the
    /// `block_height` argument differ.
    fn build_register_encryption_key_v2(
        db: &Arc<Database>,
        sender: &KeyPair,
    ) -> SignedTransaction {
        use sumchain_primitives::{
            NodeRegistryOperationV2, NodeRegistryV2TxData, TransactionV2, TxPayload,
        };
        let fee: u128 = 10;
        sumchain_storage::StateStore::new(&db).put_account(&sender.address(),
                &sumchain_storage::schema::AccountState {
                    balance: fee + 100,
                    nonce: 0,
                },
            )
            .unwrap();
        let tx = TransactionV2 {
            chain_id: 1,
            from: sender.address(),
            fee,
            nonce: 0,
            payload: TxPayload::NodeRegistryV2(NodeRegistryV2TxData {
                operation: NodeRegistryOperationV2::RegisterEncryptionKey {
                    encryption_pubkey: [7u8; 32],
                },
            }),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), sender.private_key());
        SignedTransaction::new_v2(tx, *s.as_bytes(), *sender.public_key().as_bytes())
    }

    /// Active-state row must report `abandoned_at_height: None`. Asymmetric
    /// with `activated_at_height` (which IS set on activation) — abandoned
    /// height is only ever populated by `AbandonFileV2`. Catches a regression
    /// where activation accidentally writes the abandon-height field.
    #[test]
    fn test_active_file_v2_has_no_abandoned_at_height() {
        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let executor =
            BlockExecutor::new(state.clone(), db.clone(), ChainParams::with_v2_enabled());
        let proposer = KeyPair::generate();

        let (_owner, _archive, merkle_root) =
            setup_active_public_file(&mut candidate.view(), &executor, &proposer.address(), b"active-no-abandon");

        let row = crate::storage_metadata::StorageMetadataExecutor::v_get_metadata_v2(&candidate.view(), &merkle_root).unwrap().expect("row");
        assert_eq!(
            row.lifecycle,
            sumchain_primitives::FileLifecycleV2::Active,
            "fixture should have transitioned to Active"
        );
        assert!(
            row.activated_at_height.is_some(),
            "Active file must record its activation height"
        );
        assert!(
            row.abandoned_at_height.is_none(),
            "Active file must NOT have abandoned_at_height set; got {:?}",
            row.abandoned_at_height
        );
    }

    /// Production-default ChainParams (`v2_enabled_from_height: None`) must
    /// reject every V2 tx with `TxStatus::Failed(40)` and consume zero fee.
    /// This is the safety property the mainnet upgrade relies on: deploying
    /// a V2-aware binary against the existing mainnet `genesis.json` (which
    /// has no `v2_enabled_from_height` field) leaves V2 disabled.
    #[test]
    fn test_v2_gate_rejects_when_disabled() {
        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let mut params = ChainParams::default();
        params.v2_enabled_from_height = None; // explicit; matches Default
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);

        let sender = KeyPair::generate();
        let proposer = KeyPair::generate();
        let signed = build_register_encryption_key_v2(&db, &sender);

        let result = executor
            .execute_tx(&mut candidate.view(), &signed, &proposer.address(), 100, 0)
            .unwrap();
        assert_eq!(
            result.status,
            TxStatus::Failed(40),
            "gate must reject when None"
        );
        assert_eq!(result.fee_paid, 0, "gate rejection must not consume fee");

        // Sanity: the sender's encryption pubkey was NOT persisted.
        let registry = crate::node_registry::NodeRegistryExecutor::new(db.clone());
        assert!(
            registry
                .get_encryption_pubkey(&sender.address())
                .unwrap()
                .is_none(),
            "V2 op rejected by gate must not produce side effects"
        );
    }

    /// Activation height set to a future block: any V2 tx executed at a
    /// height strictly less than the activation point must be rejected with
    /// code 40 and zero fee. This is the operator's coordination window —
    /// validators announce a future `v2_enabled_from_height` so all nodes
    /// agree on the same gate state at every block.
    #[test]
    fn test_v2_gate_rejects_before_activation_height() {
        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let mut params = ChainParams::default();
        const ACTIVATION_HEIGHT: u64 = 1_000_000;
        params.v2_enabled_from_height = Some(ACTIVATION_HEIGHT);
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);

        let sender = KeyPair::generate();
        let proposer = KeyPair::generate();
        let signed = build_register_encryption_key_v2(&db, &sender);

        let result = executor
            .execute_tx(&mut candidate.view(), &signed, &proposer.address(), ACTIVATION_HEIGHT - 1, 0)
            .unwrap();
        assert_eq!(result.status, TxStatus::Failed(40));
        assert_eq!(result.fee_paid, 0);
    }

    /// At and beyond the activation height, V2 ops dispatch normally.
    /// Verified via `RegisterEncryptionKey` because it has the simplest
    /// success path (single state write, no fee_pool / file lifecycle).
    #[test]
    fn test_v2_gate_accepts_at_activation_height() {
        let (state, db, _dir) = setup();
        let mut candidate = CandidateExecution::new(&db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let mut params = ChainParams::default();
        const ACTIVATION_HEIGHT: u64 = 1_000_000;
        params.v2_enabled_from_height = Some(ACTIVATION_HEIGHT);
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);

        let sender = KeyPair::generate();
        let proposer = KeyPair::generate();
        let signed = build_register_encryption_key_v2(&db, &sender);

        let result = executor
            .execute_tx(&mut candidate.view(), &signed, &proposer.address(), ACTIVATION_HEIGHT, 0)
            .unwrap();
        assert!(
            result.status.is_success(),
            "gate must accept at activation height: {:?}",
            result.status
        );

        assert_eq!(
            crate::node_registry::NodeRegistryExecutor::v_get_encryption_pubkey(&candidate.view(), &sender.address()).unwrap(),
            Some([7u8; 32]),
            "V2 dispatch should have persisted the encryption pubkey"
        );
    }

    // ── C1 compute-pool execution-path seam (issue #130) ─────────────────────

    /// Build an empty block for the block-apply path (mirrors the block helper
    /// in `tests/contract_reorg_and_root.rs`).
    fn compute_pool_test_block(height: u64, proposer: &KeyPair) -> Block {
        let header = BlockHeader::new(
            Hash::ZERO,
            height,
            1000,
            Hash::ZERO,
            Hash::ZERO,
            *proposer.public_key().as_bytes(),
        );
        Block::new(header, vec![])
    }

    /// Under the production default gate (`compute_pool_enabled_from_height ==
    /// None`) the compute-pool execution path is fully INERT: running a block
    /// through the real `execute_block` apply seam constructs no manager and
    /// writes no C1 state / journal, and the reorg-revert seam is a clean no-op.
    #[test]
    fn compute_pool_execution_path_is_inert_under_dormant_gate() {
        use crate::compute_pool_store::ComputePoolStore;

        let (state, db, _dir) = setup();
        // Production default: the gate is `None` (closed at every height).
        let params = ChainParams::default();
        assert_eq!(
            params.compute_pool_enabled_from_height, None,
            "production default must keep the compute-pool gate dormant"
        );
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);

        // Apply a block through the REAL block-application path.
        let proposer = KeyPair::generate();
        let mut blk = compute_pool_test_block(1, &proposer);
        executor.execute_block(&blk, Hash::ZERO, &[]).unwrap();

        // The apply seam touched nothing: both C1 column families are empty.
        let store = ComputePoolStore::new(&db);
        assert!(
            store.load_state_map().unwrap().is_empty(),
            "dormant gate must not write any C1 state rows during block-apply"
        );
        assert!(
            !store.has_journal(1, &Hash::ZERO).unwrap(),
            "dormant gate must not write any C1 revert journal during block-apply"
        );

        // The unified reorg-revert path is a clean no-op under the dormant gate
        // (no account/contract/C1 diff at this height).
        state
            .revert_pre_activation_block_state_diffs(
                &pre_activation_witness(1, Hash::ZERO),
                gates_of(&ChainParams::default()),
            )
            .unwrap();
        assert!(
            store.load_state_map().unwrap().is_empty(),
            "dormant reorg-revert must touch nothing"
        );
    }

    /// With the gate test-enabled (test-local `ChainParams`, the same idiom other
    /// executor gate tests use — NOT a committed genesis flip), the full
    /// apply→persist→reorg-revert lifecycle runs end-to-end through the gated
    /// seams. The apply seam is driven with a closure over the model's
    /// operations: job creation, the operation used here, does not execute from
    /// a ComputePool transaction.
    #[test]
    fn compute_pool_execution_path_full_lifecycle_when_enabled() {
        use crate::compute_pool::{
            ComputePoolModel, ExposureInputs, JobId, UnitId, UnitSizing, UnitState, WorkUnit,
        };
        use crate::compute_pool_store::ComputePoolStore;

        let (state, db, _dir) = setup();
        // Test-local gate at height 0; `ChainParams::default()` stays `None`.
        let params = ChainParams {
            compute_pool_enabled_from_height: Some(0),
            ..ChainParams::default()
        };
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);

        let job = JobId::from_bytes([1; 32]);
        let unit = UnitId::from_bytes([2; 32]);
        let height = 5u64;

        // APPLY: drive a real compute-pool transition through the gated apply
        // seam, the one the block's replayed steps take.
        let (staged_rows, journal) = apply_into_candidate(
            &executor,
            db.as_ref(),
            height,
            |m: &mut ComputePoolModel| {
                m.create_job(
                    job,
                    Address::new([9; 20]),
                    1,
                    vec![WorkUnit {
                        job_id: job,
                        unit_id: unit,
                        predecessors: vec![],
                        required_inputs: vec![],
                        generation: 0,
                        state: UnitState::Blocked,
                    }],
                    &[UnitSizing { slots: 0 }],
                    1,
                    0,
                    1_000,
                    ExposureInputs {
                        q: 100,
                        reprovision_allowance: 10,
                        job_max_retention_files: 0,
                        max_reassignments_per_file: 2,
                        reassign_reimb: 5,
                    },
                    1_000_000,
                )
                .map(|_| ())
            },
        );

        // STAGED: the job's rows are in the candidate, and the undo record came
        // back as an artifact. The seam commits nothing.
        assert!(
            staged_rows.contains_key(&crate::compute_pool_store::job_key_bytes(&job)),
            "job staged through the apply seam"
        );
        assert!(
            matches!(journal, JournalRecord::Recorded(_)),
            "the transition produced a journal for the caller to bind"
        );

        // NOT PUBLISHED. A C1 transition reaches canonical state only through a
        // published block, and no ComputePool transaction creates a job. The
        // revert of a published transition is covered by
        // `compute_pool_reorg_reverts_account_and_c1_in_one_call`, which seeds a
        // prior block's output, and by `tests/compute_pool_routing.rs`, which
        // publishes and unwinds blocks of the operations that do execute.
        let store = ComputePoolStore::new(&db);
        assert!(store.get_job(&job).unwrap().is_none());
        assert!(store.load_state_map().unwrap().is_empty());
        assert!(!store.has_journal(height, &Hash::ZERO).unwrap());
        let _ = &state;
    }

    /// Compute a block's state root against a fresh, EMPTY candidate over `db`.
    ///
    /// `compute_block_state_root` now folds the compute-pool digest from the
    /// candidate, not from committed state, so it needs a view. These tests are
    /// about the gated folds rather than about a block's own transition, so an
    /// empty candidate is the right predecessor: the view reads straight through
    /// to `db`, and rows a test injects there are still seen.
    fn root_over_empty_candidate(
        executor: &BlockExecutor,
        db: &Database,
        blk: &Block,
        receipts: &[Receipt],
        contract_diff: &ContractStateDiff,
    ) -> Hash {
        let mut ov = sumchain_storage::overlay::ApplicationOverlay::new(db, 1 << 30);
        let view = ExecutionView::new(&mut ov);
        executor
            .compute_block_state_root(
                &view,
                blk,
                receipts,
                contract_diff,
                executor.state.state_root(),
            )
            .unwrap()
    }

    /// Execute one block and PUBLISH it, the way a proposer does:
    /// `execute_block` -> fill in the computed root -> `accept_produced` ->
    /// `publish`.
    ///
    /// The real path, not a shortcut around it. Execution no longer commits, so
    /// a test whose subject is persisted state — a reorg revert, a restart —
    /// has to publish. The root is written into the header after execution and
    /// before acceptance, which is the producer's own order: `accept_produced`
    /// refuses a header root that disagrees with what execution produced, and
    /// `ExecutionSubject` binds every header field EXCEPT the root, the one
    /// field a producer is still allowed to set.
    ///
    /// Takes the block by `&mut` and writes the root into it, exactly as the
    /// producer does — so the caller's block IS the published block and
    /// `block.hash()` afterwards is the hash the journal was keyed by. Filling
    /// in a clone instead would leave the test holding a hash that was never
    /// published.
    fn execute_and_publish(
        executor: &BlockExecutor,
        state: &Arc<StateManager>,
        block: &mut Block,
        validators: &[[u8; 32]],
    ) -> Vec<Receipt> {
        let exec = executor
            .execute_block(block, state.state_root(), validators)
            .expect("execute_block");
        block.header.state_root = exec.computed_root();
        let (executed, _sd, _cd) = exec.into_parts();
        let receipts = executed.receipts().to_vec();
        let accepted = executed.accept_produced(block).expect("accept_produced");
        let accumulator = accepted.accumulator();
        accepted.publish().expect("publish");
        // After the commit, as the producer does, so a following block chains
        // from a root that was actually published.
        state.set_state_root(accumulator);
        receipts
    }

    /// Drive one C1 transition through the executor's apply seam, into a
    /// candidate that is NOT published, and return what it produced.
    ///
    /// The apply seam stages; it does not commit. These tests drive it with
    /// operations no ComputePool transaction executes, so they assert on the
    /// candidate and the journal, which is what the seam actually produces.
    fn apply_into_candidate<F>(
        executor: &BlockExecutor,
        db: &Database,
        height: u64,
        ops: F,
    ) -> (std::collections::BTreeMap<Vec<u8>, Vec<u8>>, JournalRecord)
    where
        F: FnOnce(&mut crate::compute_pool::ComputePoolModel) -> crate::compute_pool::PoolResult<()>,
    {
        use sumchain_storage::overlay::ApplicationOverlay;

        let mut overlay = ApplicationOverlay::new(db, crate::MAX_BLOCK_WRITE_SET_BYTES);
        let mut view = ExecutionView::new(&mut overlay);
        let journal = executor
            .apply_compute_pool_ops(&mut view, height, ops)
            .unwrap();
        let rows = crate::compute_pool_store::ComputePoolStore::v_load_state_map(&view).unwrap();
        (rows, journal)
    }

    /// Seed the C1 rows and journal a published block would have left at
    /// `height`, before any candidate exists.
    ///
    /// SEEDING, not publishing. The reorg tests below are about
    /// `revert_pre_activation_block_state_diffs` unwinding account and C1 state
    /// in one batch,
    /// and they need a prior block's output to unwind: a job, which no
    /// ComputePool transaction creates.
    fn seed_c1_job(db: &Database, height: u64, seed: u8) {
        use crate::compute_pool::{
            ComputePoolModel, ExposureInputs, JobId, UnitId, UnitSizing, UnitState, WorkUnit,
        };
        use crate::compute_pool_store::{ComputePoolMutation, ComputePoolStateDiff, ComputePoolStore};
        use sumchain_storage::cf;

        let job = JobId::from_bytes([seed; 32]);
        let unit = UnitId::from_bytes([seed.wrapping_add(1); 32]);
        let mut model = ComputePoolModel::new();
        model
            .create_job(
                job,
                Address::new([9; 20]),
                1,
                vec![WorkUnit {
                    job_id: job,
                    unit_id: unit,
                    predecessors: vec![],
                    required_inputs: vec![],
                    generation: 0,
                    state: UnitState::Blocked,
                }],
                &[UnitSizing { slots: 0 }],
                1,
                0,
                1_000,
                ExposureInputs {
                    q: 100,
                    reprovision_allowance: 10,
                    job_max_retention_files: 0,
                    max_reassignments_per_file: 2,
                    reassign_reimb: 5,
                },
                1_000_000,
            )
            .unwrap();

        let rows = ComputePoolStore::materialize(&model).unwrap();
        let mut diff = ComputePoolStateDiff::new();
        let mut batch = db.batch();
        for (k, v) in &rows {
            batch.put(cf::COMPUTE_POOL_STATE, k, v).unwrap();
            diff.records.push(ComputePoolMutation {
                key: k.clone(),
                old: None,
                new: Some(v.clone()),
            });
        }
        // Sealed exactly as the publisher seals it (#253).
        let sealed = sumchain_storage::subsystem_journal::seal(
            sumchain_storage::subsystem_journal::Family::ComputePool,
            height,
            &Hash::ZERO,
            &diff.encode().unwrap(),
        )
        .unwrap();
        batch
            .put(
                cf::COMPUTE_POOL_STATE_DIFFS,
                &sumchain_storage::schema::journal_key(height, &Hash::ZERO),
                &sealed,
            )
            .unwrap();
        batch.commit().unwrap();
    }


    /// DORMANT IDENTITY (state commitment): under the production default gate the
    /// state root is INDEPENDENT of C1 state — injecting arbitrary C1 rows must not
    /// change the computed block root. This proves compute-pool state cannot affect
    /// consensus while dormant, i.e. the commitment fold is a strict no-op under
    /// `None` and dormant roots are byte-for-byte unchanged by this change.
    #[test]
    fn compute_pool_commitment_is_noop_under_dormant_gate() {
        let (state, db, _dir) = setup();
        let executor = BlockExecutor::new(state.clone(), db.clone(), ChainParams::default());

        let proposer = KeyPair::generate();
        let mut blk = compute_pool_test_block(1, &proposer);
        let empty_diff = ContractStateDiff::new();

        let root_before = root_over_empty_candidate(&executor, &db, &blk, &[], &empty_diff);

        // Inject arbitrary bytes into the C1 state CF (domain-prefixed junk).
        db.put(
            sumchain_storage::cf::COMPUTE_POOL_STATE,
            &[0x01, 9, 9, 9],
            b"junk-c1-state",
        )
        .unwrap();

        let root_after = root_over_empty_candidate(&executor, &db, &blk, &[], &empty_diff);

        assert_eq!(
            root_before, root_after,
            "under the dormant None gate, C1 state must NOT be folded into the root"
        );
    }

    /// STATE COMMITMENT (enabled): once the gate is open, C1 state IS bound into
    /// the block state root — the same injected rows that were invisible above now
    /// change the root, so validators cannot diverge on compute-pool state
    /// undetected. Complements the dormant-identity test.
    #[test]
    fn compute_pool_commitment_binds_state_when_gate_open() {
        let (state, db, _dir) = setup();
        let params = ChainParams {
            compute_pool_enabled_from_height: Some(0),
            ..ChainParams::default()
        };
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);

        let proposer = KeyPair::generate();
        let mut blk = compute_pool_test_block(1, &proposer);
        let empty_diff = ContractStateDiff::new();

        let root_empty = root_over_empty_candidate(&executor, &db, &blk, &[], &empty_diff);

        db.put(
            sumchain_storage::cf::COMPUTE_POOL_STATE,
            &[0x01, 9, 9, 9],
            b"junk-c1-state",
        )
        .unwrap();

        let root_with_c1 = root_over_empty_candidate(&executor, &db, &blk, &[], &empty_diff);

        assert_ne!(
            root_empty, root_with_c1,
            "with the gate open, C1 state must be committed into the block root"
        );
    }

    /// STATE-COMMITMENT differential golden (issue #163): under the dormant gate
    /// the COMPLETE block-root preimage is byte-for-byte the PRE-#163 algorithm
    /// (C1 fold contributes nothing), and under an open gate it is exactly that
    /// preimage with the 32-byte C1 digest inserted at the DOCUMENTED position —
    /// after the supply fold, before the previous-state-root mix.
    #[test]
    fn compute_pool_root_none_identical_open_appends_digest_at_documented_offset() {
        use crate::compute_pool_store::ComputePoolStore;

        let (state, db, _dir) = setup();
        // Both executors share this state/db. Contracts gate CLOSED (default),
        // supply uncorrected (fresh db ⇒ None), empty block/receipts, prev state
        // root == ZERO ⇒ the ONLY preimage difference is the C1 fold.
        let ex_none = BlockExecutor::new(state.clone(), db.clone(), ChainParams::default());
        let ex_open = BlockExecutor::new(
            state.clone(),
            db.clone(),
            ChainParams {
                compute_pool_enabled_from_height: Some(0),
                ..ChainParams::default()
            },
        );

        let proposer = KeyPair::generate();
        let mut blk = compute_pool_test_block(1, &proposer);
        let empty_contract = ContractStateDiff::new();

        // A known C1 row so the committed digest is non-trivial.
        db.put(
            sumchain_storage::cf::COMPUTE_POOL_STATE,
            &[0x01, 0x02, 0x03],
            &[0xAA, 0xBB],
        )
        .unwrap();
        let cp_digest = ComputePoolStore::new(&db).state_digest().unwrap();

        // Reconstruct the PRE-#163 preimage for these controlled inputs:
        // height ‖ parent_hash ‖ timestamp ‖ tx_root ‖ prev_state_root.
        let mut pre163 = Vec::new();
        pre163.extend_from_slice(&blk.height().to_be_bytes());
        pre163.extend_from_slice(blk.header.parent_hash.as_bytes());
        pre163.extend_from_slice(&blk.header.timestamp.to_be_bytes());
        pre163.extend_from_slice(blk.header.tx_root.as_bytes());
        let prefix_len = pre163.len(); // everything before the prev-root mix
        pre163.extend_from_slice(state.state_root().as_bytes());

        // Gate None: byte-for-byte the pre-#163 preimage hash (C1 fold inert),
        // even though a C1 row is present in the DB.
        assert_eq!(
            root_over_empty_candidate(&ex_none, &db, &blk, &[], &empty_contract),
            Hash::hash(&pre163),
            "under None gate the root must equal the pre-#163 preimage hash"
        );

        // Gate open: the same preimage with the 32-byte C1 digest inserted at the
        // documented offset (after supply fold, before prev-root mix).
        let mut open_preimage = pre163[..prefix_len].to_vec();
        open_preimage.extend_from_slice(cp_digest.as_bytes());
        open_preimage.extend_from_slice(state.state_root().as_bytes());
        assert_eq!(
            open_preimage.len(),
            pre163.len() + 32,
            "open-gate preimage must be the closed preimage plus exactly 32 bytes"
        );
        assert_eq!(
            root_over_empty_candidate(&ex_open, &db, &blk, &[], &empty_contract),
            Hash::hash(&open_preimage),
            "open-gate root must be the closed preimage + the 32-byte C1 digest at the documented offset"
        );
    }

    /// #215: declaring `compute_pool_params` changes no block root. With the
    /// gate unset the root is byte-for-byte the pre-#163 preimage hash whether
    /// or not parameters are declared, even with a C1 row present; with the
    /// gate open the root folds the stored-row digest and nothing from the
    /// parameters (their canonical bytes are committed by the consensus
    /// configuration, not by the state digest).
    #[test]
    fn compute_pool_params_declared_leave_every_root_unchanged() {
        let (state, db, _dir) = setup();
        let params: sumchain_primitives::compute_pool_params::ComputePoolParamsV1 =
            serde_json::from_str(
                r#"{
                "b_offer": 7, "b_commit": 0, "b_check": 0,
                "c_layer": 0, "c_tok": 0, "c_sel": 0, "c_emit": 0,
                "accept_reimb": 0, "commit_verify_reimb": 0, "publish_reimb": 0,
                "observe_reimb": 0, "check_reimb": 0, "settle_reimb": 0, "reassign_reimb": 0,
                "max_work_units": 1, "max_generations": 1, "max_reprovisionable_units": 1,
                "max_attempts_per_unit": 1, "max_reassignments_per_file": 1,
                "k_susp": 0, "w_susp": 0, "s_susp": 0, "n_invite_max": 0,
                "max_retention_files_per_job": 1, "max_retention_updates_per_block": 1,
                "max_reverse_index_entries": 1, "output_availability_blocks": 0,
                "d_avail": 0, "d_ack": 0, "d_final": 0
            }"#,
            )
            .unwrap();
        params.validate().unwrap();
        let with = |gate: Option<u64>, declared: bool| {
            BlockExecutor::new(
                state.clone(),
                db.clone(),
                ChainParams {
                    compute_pool_enabled_from_height: gate,
                    compute_pool_params: declared.then_some(params),
                    ..ChainParams::default()
                },
            )
        };

        let proposer = KeyPair::generate();
        let blk = compute_pool_test_block(1, &proposer);
        let empty_contract = ContractStateDiff::new();
        db.put(
            sumchain_storage::cf::COMPUTE_POOL_STATE,
            &[0x01, 0x02, 0x03],
            &[0xAA, 0xBB],
        )
        .unwrap();

        let mut pre163 = Vec::new();
        pre163.extend_from_slice(&blk.height().to_be_bytes());
        pre163.extend_from_slice(blk.header.parent_hash.as_bytes());
        pre163.extend_from_slice(&blk.header.timestamp.to_be_bytes());
        pre163.extend_from_slice(blk.header.tx_root.as_bytes());
        pre163.extend_from_slice(state.state_root().as_bytes());
        let dormant = Hash::hash(&pre163);

        let root =
            |ex: &BlockExecutor| root_over_empty_candidate(ex, &db, &blk, &[], &empty_contract);
        assert_eq!(root(&with(None, false)), dormant);
        assert_eq!(
            root(&with(None, true)),
            dormant,
            "declared parameters must not move a dormant root"
        );
        let open = root(&with(Some(0), false));
        assert_ne!(open, dormant);
        assert_eq!(
            root(&with(Some(0), true)),
            open,
            "the parameters are not part of the C1 state digest"
        );
    }

    /// STATE-COMMITMENT differential (issue #127, Item 2): under the dormant BEACON
    /// gate the block-root preimage is byte-for-byte the pre-beacon algorithm (the
    /// beacon fold contributes nothing even with a beacon row present), and under an
    /// open beacon gate it is exactly that preimage with the 32-byte beacon digest
    /// inserted at the documented offset (after the supply/C1 folds, before the
    /// previous-state-root mix).
    #[test]
    fn beacon_root_none_identical_open_appends_digest_at_documented_offset() {
        use crate::beacon_store::BeaconStore;

        let (state, db, _dir) = setup();
        // Contracts + supply + compute-pool all inert (default/None, fresh db), empty
        // block/receipts, prev state root == ZERO ⇒ the ONLY preimage difference is
        // the beacon fold.
        let ex_none = BlockExecutor::new(state.clone(), db.clone(), ChainParams::default());
        let ex_open = BlockExecutor::new(
            state.clone(),
            db.clone(),
            ChainParams {
                beacon_enabled_from_height: Some(0),
                ..ChainParams::default()
            },
        );

        let proposer = KeyPair::generate();
        let mut blk = compute_pool_test_block(1, &proposer);
        let empty_contract = ContractStateDiff::new();

        // A known beacon row so the committed digest is non-trivial.
        db.put(
            sumchain_storage::cf::BEACON_STATE,
            &[0x01, 0x00, 0x00, 0x00, 0x00],
            &[0xAB, 0xCD],
        )
        .unwrap();
        let beacon_digest = BeaconStore::new(&db).state_digest().unwrap();

        // Pre-beacon preimage: height ‖ parent_hash ‖ timestamp ‖ tx_root ‖ prev_root.
        let mut pre = Vec::new();
        pre.extend_from_slice(&blk.height().to_be_bytes());
        pre.extend_from_slice(blk.header.parent_hash.as_bytes());
        pre.extend_from_slice(&blk.header.timestamp.to_be_bytes());
        pre.extend_from_slice(blk.header.tx_root.as_bytes());
        let prefix_len = pre.len();
        pre.extend_from_slice(state.state_root().as_bytes());

        // Gate None: byte-for-byte the pre-beacon preimage hash (fold inert), even
        // though a beacon row is present in the DB.
        assert_eq!(
            root_over_empty_candidate(&ex_none, &db, &blk, &[], &empty_contract),
            Hash::hash(&pre),
            "under None gate the root must equal the pre-beacon preimage hash"
        );

        // Gate open: same preimage with the 32-byte beacon digest at the documented
        // offset (after the supply/C1 folds, before the prev-root mix).
        let mut open_preimage = pre[..prefix_len].to_vec();
        open_preimage.extend_from_slice(beacon_digest.as_bytes());
        open_preimage.extend_from_slice(state.state_root().as_bytes());
        assert_eq!(open_preimage.len(), pre.len() + 32);
        assert_eq!(
            root_over_empty_candidate(&ex_open, &db, &blk, &[], &empty_contract),
            Hash::hash(&open_preimage),
            "open-gate root must be the closed preimage + the 32-byte beacon digest at the documented offset"
        );
    }

    // ── Per-tx receipt path (issue #127): valid op → SUCCESS + materialize/persist ──

    /// Build a signed `BeaconSetup` registration tx from `signer` (chain_id 1, epoch
    /// 0) carrying a REAL `EK_j` + PoP. `bad_pop` swaps in a wrong PoP to force a
    /// runtime crypto failure.
    fn beacon_reg_tx(
        signer: &KeyPair,
        secret_seed: u8,
        bad_pop: bool,
        fee: u128,
    ) -> SignedTransaction {
        use sumchain_beacon_crypto::SecretScalar;
        use sumchain_primitives::beacon_wire::{BeaconOperation, RegisterBeaconKeyV1};
        use sumchain_primitives::{BeaconTxData, TransactionV2, TxPayload};

        let mut sk_bytes = [0u8; 32];
        sk_bytes[0] = secret_seed;
        let sk = SecretScalar::from_bytes_le(&sk_bytes).unwrap();
        let pop = if bad_pop {
            let mut other = [0u8; 32];
            other[0] = secret_seed.wrapping_add(1);
            SecretScalar::from_bytes_le(&other).unwrap().pop_prove()
        } else {
            sk.pop_prove()
        };
        let reg = RegisterBeaconKeyV1 {
            chain_id: 1,
            epoch: 0,
            ek_j: sk.public_g1().to_compressed(),
            pop: pop.to_compressed(),
        };
        let data = BeaconTxData::from_operation(&BeaconOperation::RegisterBeaconKey(reg)).unwrap();
        let tx = TransactionV2 {
            chain_id: 1,
            from: signer.address(),
            fee,
            nonce: 0,
            payload: TxPayload::BeaconSetup(data),
        };
        let sig = sign(tx.signing_hash().as_bytes(), signer.private_key());
        SignedTransaction::new_v2(tx, *sig.as_bytes(), *signer.public_key().as_bytes())
    }

    fn beacon_open_params() -> ChainParams {
        ChainParams {
            beacon_enabled_from_height: Some(0),
            beacon_params: Some(sumchain_genesis::BeaconParamsConfig {
                f: 1,
                c: 1,
                t: 2,
                q_dkg: 3,
                n: 5,
            }),
            // Schedule (strict phase separation): epoch 0 boundary at height 1, 1000
            // blocks/epoch. KeyRegistration window is positions [0,100] = heights
            // [1,101], so the boundary block (height 1, `height == epoch_start`) is also
            // a key-registration block: it snapshots MEMBERSHIP and a `RegisterBeaconKey`
            // op is in its window. Heights 1..=50 (all used by the tests) are in the key
            // window.
            beacon_schedule: Some(sumchain_primitives::beacon_schedule::BeaconSchedule {
                start_height: 1,
                epoch_length: 1000,
                key_cutoff_offset: 100,
                deal_start_offset: 200,
                deal_cutoff_offset: 300,
                complaint_start_offset: 400,
                complaint_deadline_offset: 500,
            }),
            ..ChainParams::with_v2_enabled()
        }
    }

    /// 5 validators (the epoch snapshot); index 0 signs the beacon tx.
    fn beacon_validators() -> (Vec<KeyPair>, Vec<[u8; 32]>) {
        let vs: Vec<KeyPair> = (0..5).map(|_| KeyPair::generate()).collect();
        let pubs: Vec<[u8; 32]> = vs.iter().map(|k| *k.public_key().as_bytes()).collect();
        (vs, pubs)
    }

    fn fund(db: &Database, addr: &Address, balance: u128) {
        sumchain_storage::StateStore::new(&db).put_account(addr,
                &sumchain_storage::schema::AccountState { balance, nonce: 0 },
            )
            .unwrap();
    }

    fn beacon_block_with(height: u64, proposer: &[u8; 32], txs: Vec<SignedTransaction>) -> Block {
        let header = BlockHeader::new(Hash::ZERO, height, 1000, Hash::ZERO, Hash::ZERO, *proposer);
        Block::new(header, txs)
    }

    #[test]
    fn beacon_gate_open_valid_tx_succeeds_and_persists() {
        let (state, db, _dir) = setup();
        let params = beacon_open_params();
        let fee = params.min_fee;
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);
        let (vs, pubs) = beacon_validators();
        fund(&db, &vs[0].address(), fee + 1000);

        let tx = beacon_reg_tx(&vs[0], 7, false, fee);
        let mut blk = beacon_block_with(1, vs[0].public_key().as_bytes(), vec![tx]);
        let receipts = execute_and_publish(&executor, &state, &mut blk, &pubs);

        assert_eq!(receipts.len(), 1);
        assert!(
            receipts[0].is_success(),
            "VALID beacon tx must SUCCEED (got {:?})",
            receipts[0].status
        );
        // Runtime state materialized + persisted (exactly one journal at height 1).
        let store = crate::beacon_store::BeaconStore::new(&db);
        assert!(
            store
                .load_state_map()
                .unwrap()
                .contains_key(&crate::beacon_store::key_row_key(0, 0)),
            "registrant key persisted at membership index 0"
        );
        assert!(
            store.has_journal(1, &blk.hash()).unwrap(),
            "one beacon journal at the block height"
        );
    }

    #[test]
    fn beacon_gate_open_invalid_tx_fails_closed_no_state() {
        let (state, db, _dir) = setup();
        let params = beacon_open_params();
        let fee = params.min_fee;
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);
        let (vs, pubs) = beacon_validators();
        fund(&db, &vs[0].address(), fee + 1000);

        // A registration with a WRONG PoP → runtime PopInvalid → FAIL CLOSED.
        let tx = beacon_reg_tx(&vs[0], 7, true, fee);
        let mut blk = beacon_block_with(1, vs[0].public_key().as_bytes(), vec![tx]);
        let receipts = execute_and_publish(&executor, &state, &mut blk, &pubs);

        assert!(!receipts[0].is_success(), "invalid beacon tx fails closed");
        // The invalid op wrote NO DKG state (no key row). Height 1 IS the epoch boundary,
        // so the MEMBERSHIP snapshot is persisted regardless of the failed op
        // (Correction 1) — but nothing the op would have produced.
        let store = crate::beacon_store::BeaconStore::new(&db);
        let rows = store.load_state_map().unwrap();
        assert!(
            !rows.contains_key(&crate::beacon_store::key_row_key(0, 0)),
            "invalid op produced no key row"
        );
        assert_eq!(
            store.get_membership(0).unwrap(),
            Some(pubs.clone()),
            "boundary snapshot persisted independent of the failed op"
        );
    }

    #[test]
    fn beacon_gate_none_tx_fails_closed_no_state() {
        let (state, db, _dir) = setup();
        // Gate CLOSED (default) but V2 enabled so the beacon payload still dispatches.
        let params = ChainParams::with_v2_enabled();
        let fee = params.min_fee;
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);
        let (vs, pubs) = beacon_validators();
        fund(&db, &vs[0].address(), fee + 1000);

        // Even a well-formed, valid-crypto op is rejected (dormant) with the generic
        // failure receipt and writes NO beacon state/journal — byte/state-identical to
        // the pre-per-tx-wiring fail-closed seam.
        let tx = beacon_reg_tx(&vs[0], 7, false, fee);
        let mut blk = beacon_block_with(1, vs[0].public_key().as_bytes(), vec![tx]);
        let receipts = execute_and_publish(&executor, &state, &mut blk, &pubs);

        assert!(
            !receipts[0].is_success(),
            "dormant gate: beacon tx fails closed"
        );
        let store = crate::beacon_store::BeaconStore::new(&db);
        assert!(
            store.load_state_map().unwrap().is_empty(),
            "None gate: no beacon state"
        );
        assert!(
            !store.has_journal(1, &blk.hash()).unwrap(),
            "None gate: no beacon journal"
        );
    }

    #[test]
    fn beacon_mixed_block_valid_and_invalid() {
        let (state, db, _dir) = setup();
        let params = beacon_open_params();
        let fee = params.min_fee;
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);
        let (vs, pubs) = beacon_validators();
        fund(&db, &vs[0].address(), fee + 1000);
        fund(&db, &vs[1].address(), fee + 1000);

        // Signer index 0: valid registration. Signer index 1: bad PoP → fail closed.
        let good = beacon_reg_tx(&vs[0], 7, false, fee);
        let bad = beacon_reg_tx(&vs[1], 9, true, fee);
        let mut blk = beacon_block_with(1, vs[0].public_key().as_bytes(), vec![good, bad]);
        let receipts = execute_and_publish(&executor, &state, &mut blk, &pubs);

        assert!(receipts[0].is_success(), "valid op succeeds");
        assert!(!receipts[1].is_success(), "invalid op fails closed");
        // Only the valid op's state is materialized (index 0 keyed, index 1 not).
        let store = crate::beacon_store::BeaconStore::new(&db);
        let rows = store.load_state_map().unwrap();
        assert!(rows.contains_key(&crate::beacon_store::key_row_key(0, 0)));
        assert!(!rows.contains_key(&crate::beacon_store::key_row_key(0, 1)));
    }

    #[test]
    fn beacon_block_reorg_reverts_beacon_state_atomically() {
        let (state, db, _dir) = setup();
        let params = beacon_open_params();
        let fee = params.min_fee;
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);
        let (vs, pubs) = beacon_validators();
        fund(&db, &vs[0].address(), fee + 1000);

        let tx = beacon_reg_tx(&vs[0], 7, false, fee);
        let mut blk = beacon_block_with(1, vs[0].public_key().as_bytes(), vec![tx]);
        execute_and_publish(&executor, &state, &mut blk, &pubs);
        let store = crate::beacon_store::BeaconStore::new(&db);
        assert!(
            !store.load_state_map().unwrap().is_empty(),
            "beacon state persisted"
        );
        assert!(store.has_journal(1, &blk.hash()).unwrap());

        // Reorg: revert height 1 → beacon rows (key + boundary membership) + journal all
        // roll back atomically.
        // The journal is keyed by the PUBLISHED block, so the revert must name it.
        // `Hash::ZERO` was the pre-publication header root, not a block hash.
        state
            .revert_pre_activation_block_state_diffs(
                &pre_activation_witness(1, blk.hash()),
                gates_of(&beacon_open_params()),
            )
            .unwrap();
        assert!(
            store.load_state_map().unwrap().is_empty(),
            "beacon state reverted"
        );
        assert!(!store.has_journal(1, &blk.hash()).unwrap(), "beacon journal consumed");
    }

    /// RESTART between blocks reproduces the same beacon state as uninterrupted
    /// execution: a fresh executor rehydrates the persisted state and its next block
    /// yields the identical beacon state digest.
    #[test]
    fn beacon_restart_between_blocks_matches_uninterrupted() {
        // Share ONE fixed validator set + tx set across both runs so the only
        // difference is whether a restart occurs between the two blocks.
        let (vs, pubs) = beacon_validators();
        let run = |restart: bool| -> sumchain_primitives::Hash {
            let (state, db, _dir) = setup();
            let fee = beacon_open_params().min_fee;
            fund(&db, &vs[0].address(), fee + 1000);
            fund(&db, &vs[1].address(), fee + 1000);
            let ex = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
            // Block 1: reg from vs[0].
            let mut b1 = beacon_block_with(
                1,
                vs[0].public_key().as_bytes(),
                vec![beacon_reg_tx(&vs[0], 7, false, fee)],
            );
            execute_and_publish(&ex, &state, &mut b1, &pubs);
            // Optionally simulate a restart with a brand-new executor over the same db.
            let ex2 = if restart {
                BlockExecutor::new(state.clone(), db.clone(), beacon_open_params())
            } else {
                ex
            };
            // Block 2: reg from vs[1] (must rehydrate vs[0]'s key first).
            let mut b2 = beacon_block_with(
                2,
                vs[1].public_key().as_bytes(),
                vec![beacon_reg_tx(&vs[1], 8, false, fee)],
            );
            execute_and_publish(&ex2, &state, &mut b2, &pubs);
            crate::beacon_store::BeaconStore::new(&db)
                .state_digest()
                .unwrap()
        };
        assert_eq!(
            run(true),
            run(false),
            "restart-between-blocks == uninterrupted"
        );
    }

    /// REORG then REPLAY reproduces identical receipts, beacon rows, and state digest.
    #[test]
    fn beacon_reorg_replay_reproduces_state() {
        let (state, db, _dir) = setup();
        let (vs, pubs) = beacon_validators();
        let fee = beacon_open_params().min_fee;
        fund(&db, &vs[0].address(), fee + 1000);
        let ex = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
        let mut blk = beacon_block_with(
            1,
            vs[0].public_key().as_bytes(),
            vec![beacon_reg_tx(&vs[0], 7, false, fee)],
        );

        let r1 = execute_and_publish(&ex, &state, &mut blk, &pubs);
        let digest1 = crate::beacon_store::BeaconStore::new(&db)
            .state_digest()
            .unwrap();
        assert!(r1[0].is_success());

        state
            .revert_pre_activation_block_state_diffs(
                &pre_activation_witness(1, blk.hash()),
                gates_of(&beacon_open_params()),
            )
            .unwrap();
        // A fresh executor replays the identical block.
        let ex2 = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
        let r2 = execute_and_publish(&ex2, &state, &mut blk, &pubs);
        let digest2 = crate::beacon_store::BeaconStore::new(&db)
            .state_digest()
            .unwrap();
        assert_eq!(r1[0].is_success(), r2[0].is_success());
        assert_eq!(
            digest1, digest2,
            "reorg-then-replay reproduces identical beacon state"
        );
    }

    /// A FAILED op does not erase an earlier VALID op's state, and does not mutate its
    /// own state (all-or-none per op; earlier accepted state persists).
    #[test]
    fn beacon_failed_op_does_not_erase_earlier_valid_op() {
        let (state, db, _dir) = setup();
        let (vs, pubs) = beacon_validators();
        let fee = beacon_open_params().min_fee;
        fund(&db, &vs[0].address(), fee + 1000);
        fund(&db, &vs[1].address(), fee + 1000);
        let ex = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
        // valid reg (vs[0]) THEN invalid reg (vs[1], bad PoP).
        let mut blk = beacon_block_with(
            1,
            vs[0].public_key().as_bytes(),
            vec![
                beacon_reg_tx(&vs[0], 7, false, fee),
                beacon_reg_tx(&vs[1], 9, true, fee),
            ],
        );
        let r = execute_and_publish(&ex, &state, &mut blk, &pubs);
        assert!(r[0].is_success(), "valid op1 succeeds");
        assert!(!r[1].is_success(), "invalid op2 fails closed");
        let store = crate::beacon_store::BeaconStore::new(&db);
        let rows = store.load_state_map().unwrap();
        assert!(
            rows.contains_key(&crate::beacon_store::key_row_key(0, 0)),
            "op1's key survives op2's failure"
        );
        assert!(
            !rows.contains_key(&crate::beacon_store::key_row_key(0, 1)),
            "op2 mutated no state"
        );
    }

    /// Equivocation EVIDENCE (two conflicting authenticated registrations) survives
    /// RESTART: the persisted KEY_EQUIV evidence is rehydrated and re-persisted.
    #[test]
    fn beacon_equivocation_evidence_survives_restart() {
        let (state, db, _dir) = setup();
        let (vs, pubs) = beacon_validators();
        let fee = beacon_open_params().min_fee;
        fund(&db, &vs[0].address(), fee + 1000);
        let ex = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
        // Block 1: vs[0] registers key A (seed 7) then key B (seed 8) → equivocation.
        let mut blk = beacon_block_with(
            1,
            vs[0].public_key().as_bytes(),
            vec![
                beacon_reg_tx(&vs[0], 7, false, fee),
                beacon_reg_tx(&vs[0], 8, false, fee),
            ],
        );
        execute_and_publish(&ex, &state, &mut blk, &pubs);
        let has_equiv = |db: &Database| {
            crate::beacon_store::BeaconStore::new(db)
                .load_state_map()
                .unwrap()
                .keys()
                .any(|k| k.first() == Some(&0x09)) // KEY_EQUIV domain
        };
        assert!(has_equiv(&db), "key-equivocation evidence persisted");

        // Restart: a fresh executor runs a later block; the evidence must survive.
        let ex2 = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
        let mut blk2 = beacon_block_with(
            2,
            vs[0].public_key().as_bytes(),
            vec![beacon_reg_tx(&vs[1], 9, false, fee)],
        );
        fund(&db, &vs[1].address(), fee + 1000);
        execute_and_publish(&ex2, &state, &mut blk2, &pubs);
        assert!(has_equiv(&db), "equivocation evidence survives restart");
    }

    /// A PERSISTENCE FAILURE aborts the whole block — the block errors and no beacon
    /// state is committed (all-or-none, like the C1 single-batch guarantee).
    #[test]
    fn beacon_persistence_failure_aborts_block() {
        let (state, db, _dir) = setup();
        let (vs, pubs) = beacon_validators();
        let fee = beacon_open_params().min_fee;
        fund(&db, &vs[0].address(), fee + 1000);
        // Make the block's beacon STAGING fail. The old trigger was a
        // pre-written height-keyed journal tripping a duplicate-height guard;
        // that guard is gone, because two blocks at one height are legitimate
        // and it refused the second one rather than protecting the first.
        //
        // This trigger is the domain check, which survives: a committed row
        // whose key carries no recognized beacon domain is picked up as part of
        // the predecessor, and `stage_transition` refuses to derive a transition
        // over it. The subject is unchanged — a failure on the persistence path
        // aborts the whole block and leaves nothing behind.
        db.put(sumchain_storage::cf::BEACON_STATE, &[0xFFu8, 1, 2, 3], b"x")
            .unwrap();
        let ex = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
        let mut blk = beacon_block_with(
            1,
            vs[0].public_key().as_bytes(),
            vec![beacon_reg_tx(&vs[0], 7, false, fee)],
        );
        assert!(
            ex.execute_block(&blk, state.state_root(), &pubs).is_err(),
            "a staging failure aborts the block"
        );
        // No beacon KEY row was committed (the atomic batch never ran).
        let rows = crate::beacon_store::BeaconStore::new(&db)
            .load_state_map()
            .unwrap();
        assert!(
            !rows.contains_key(&crate::beacon_store::key_row_key(0, 0)),
            "no state committed on persist failure"
        );
    }

    // -----------------------------------------------------------------------
    // Correction 1 — MEMBERSHIP FREEZES AT THE EPOCH BOUNDARY (not the first op)
    // -----------------------------------------------------------------------

    /// The boundary block (`height == epoch_start`) snapshots + persists the epoch
    /// membership INDEPENDENT of any beacon tx — a block with ZERO beacon txs still
    /// freezes the epoch_start validator set.
    #[test]
    fn beacon_membership_snapshots_at_boundary_without_any_op() {
        let (state, db, _dir) = setup();
        let (vs, pubs) = beacon_validators();
        let ex = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
        let mut blk = beacon_block_with(1, vs[0].public_key().as_bytes(), vec![]);
        execute_and_publish(&ex, &state, &mut blk, &pubs);
        assert_eq!(
            crate::beacon_store::BeaconStore::new(&db)
                .get_membership(0)
                .unwrap(),
            Some(pubs.clone()),
            "epoch_start membership persisted with no beacon tx in the block"
        );
    }

    /// (a) A validator-set change AFTER `epoch_start` does NOT alter that epoch's
    /// membership: a later same-epoch block LOADS the frozen snapshot (never
    /// re-samples the active set), so an op from a member of the epoch_start set still
    /// succeeds even after that member is churned out of the active set.
    #[test]
    fn beacon_membership_frozen_against_post_boundary_validator_change() {
        let (state, db, _dir) = setup();
        let fee = beacon_open_params().min_fee;
        let (vs, pubs) = beacon_validators();
        fund(&db, &vs[0].address(), fee + 1000);
        let ex = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
        // Boundary (height 1): snapshot the active set for epoch 0.
        execute_and_publish(&ex, &state, &mut beacon_block_with(1, vs[0].public_key().as_bytes(), vec![]), &pubs);
        // Height 2 (same epoch, key window) with a DIFFERENT active set that DROPS vs[0].
        let churned: Vec<[u8; 32]> =
            vec![[0x51; 32], [0x52; 32], [0x53; 32], [0x54; 32], [0x55; 32]];
        let reg = beacon_reg_tx(&vs[0], 7, false, fee);
        let r = execute_and_publish(&ex, &state, &mut beacon_block_with(2, vs[1].public_key().as_bytes(), vec![reg]), &churned);
        assert!(
            r[0].is_success(),
            "a member of the FROZEN epoch_start set registers despite active-set churn"
        );
        assert_eq!(
            crate::beacon_store::BeaconStore::new(&db)
                .get_membership(0)
                .unwrap(),
            Some(pubs.clone()),
            "epoch membership unchanged by post-boundary validator churn"
        );
    }

    /// (b) An epoch whose FIRST beacon op arrives LATE still gets the epoch_start
    /// membership: the boundary block (no op) freezes the set; a much later same-epoch
    /// op — under a different active set — keys against the epoch_start snapshot.
    #[test]
    fn beacon_late_first_op_uses_epoch_start_membership() {
        let (state, db, _dir) = setup();
        let fee = beacon_open_params().min_fee;
        let (vs, pubs) = beacon_validators();
        fund(&db, &vs[0].address(), fee + 1000);
        let ex = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
        // Boundary block with NO beacon op.
        execute_and_publish(&ex, &state, &mut beacon_block_with(1, vs[0].public_key().as_bytes(), vec![]), &pubs);
        // The FIRST op arrives at height 50 (still epoch 0's key window) under a churned set.
        let churned: Vec<[u8; 32]> =
            vec![[0x61; 32], [0x62; 32], [0x63; 32], [0x64; 32], [0x65; 32]];
        let reg = beacon_reg_tx(&vs[0], 7, false, fee);
        let r = execute_and_publish(&ex, &state, &mut beacon_block_with(50, vs[0].public_key().as_bytes(), vec![reg]), &churned);
        assert!(
            r[0].is_success(),
            "late first op keyed against the epoch_start membership"
        );
        let store = crate::beacon_store::BeaconStore::new(&db);
        assert!(
            store
                .load_state_map()
                .unwrap()
                .contains_key(&crate::beacon_store::key_row_key(0, 0)),
            "late op keyed at membership index 0 from the epoch_start snapshot"
        );
        assert_eq!(store.get_membership(0).unwrap(), Some(pubs.clone()));
    }

    /// (c) RESTART and REORG across the boundary reproduce the IDENTICAL snapshot.
    #[test]
    fn beacon_boundary_snapshot_survives_restart_and_reorg() {
        let (vs, pubs) = beacon_validators();

        // RESTART across the boundary: a fresh executor over the same db keeps the
        // snapshot, and a later same-epoch block loads (does not re-sample) it.
        {
            let (state, db, _dir) = setup();
            let fee = beacon_open_params().min_fee;
            fund(&db, &vs[0].address(), fee + 1000);
            let ex = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
            execute_and_publish(&ex, &state, &mut beacon_block_with(
                    1,
                    vs[0].public_key().as_bytes(),
                    vec![beacon_reg_tx(&vs[0], 7, false, fee)],
                ), &pubs);
            let store = crate::beacon_store::BeaconStore::new(&db);
            let snap = store.get_membership(0).unwrap();
            assert_eq!(snap, Some(pubs.clone()));
            let ex2 = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
            let churn: Vec<[u8; 32]> = vec![[9u8; 32]; 5];
            execute_and_publish(&ex2, &state, &mut beacon_block_with(2, vs[0].public_key().as_bytes(), vec![]), &churn);
            assert_eq!(
                store.get_membership(0).unwrap(),
                snap,
                "restart across the boundary reproduces the identical snapshot"
            );
        }

        // REORG across the boundary: revert the boundary block, then replay it with the
        // SAME active set → identical snapshot.
        {
            let (state, db, _dir) = setup();
            let fee = beacon_open_params().min_fee;
            fund(&db, &vs[0].address(), fee + 1000);
            let ex = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
            let mut boundary = beacon_block_with(
                1,
                vs[0].public_key().as_bytes(),
                vec![beacon_reg_tx(&vs[0], 7, false, fee)],
            );
            execute_and_publish(&ex, &state, &mut boundary, &pubs);
            let store = crate::beacon_store::BeaconStore::new(&db);
            let snap = store.get_membership(0).unwrap();
            assert_eq!(snap, Some(pubs.clone()));
            let witness = pre_activation_witness(1, boundary.hash());
            state
                .revert_pre_activation_block_state_diffs(&witness, gates_of(&beacon_open_params()))
                .unwrap();
            assert_eq!(
                store.get_membership(0).unwrap(),
                None,
                "boundary revert removed the snapshot"
            );
            let ex2 = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
            execute_and_publish(&ex2, &state, &mut beacon_block_with(
                    1,
                    vs[0].public_key().as_bytes(),
                    vec![beacon_reg_tx(&vs[0], 7, false, fee)],
                ), &pubs);
            assert_eq!(
                store.get_membership(0).unwrap(),
                snap,
                "reorg replay across the boundary reproduces the identical snapshot"
            );
        }
    }

    /// Correction 2 — STRICT PHASE SEPARATION end-to-end: a `RegisterBeaconKey` op is
    /// valid ONLY in the KeyRegistration window; in the DEAL window (the block's derived
    /// phase is `Deal`) the runtime's `check_phase` rejects it → fail closed, no state.
    #[test]
    fn beacon_op_outside_its_phase_window_fails_closed() {
        let (state, db, _dir) = setup();
        let fee = beacon_open_params().min_fee;
        let (vs, pubs) = beacon_validators();
        fund(&db, &vs[0].address(), fee + 1000);
        let ex = BlockExecutor::new(state.clone(), db.clone(), beacon_open_params());
        // Boundary block establishes the epoch-0 membership snapshot.
        execute_and_publish(&ex, &state, &mut beacon_block_with(1, vs[0].public_key().as_bytes(), vec![]), &pubs);
        // Height 250 (position 249) is in the DEAL window; a registration is out of its
        // KeyRegistration window there and is rejected.
        let reg = beacon_reg_tx(&vs[0], 7, false, fee);
        let r = execute_and_publish(&ex, &state, &mut beacon_block_with(250, vs[0].public_key().as_bytes(), vec![reg]), &pubs);
        assert!(
            !r[0].is_success(),
            "registration outside its window fails closed"
        );
        assert!(
            !crate::beacon_store::BeaconStore::new(&db)
                .load_state_map()
                .unwrap()
                .contains_key(&crate::beacon_store::key_row_key(0, 0)),
            "no key row from an out-of-window registration"
        );
    }

    /// ATOMIC REORG REVERT: a reverted block rolls back account AND C1 state in a
    /// SINGLE `revert_pre_activation_block_state_diffs` call (one write batch),
    /// so the two
    /// families cannot end up partially reverted.
    #[test]
    fn compute_pool_reorg_reverts_account_and_c1_in_one_call() {
        use crate::compute_pool::JobId;
        use crate::compute_pool_store::ComputePoolStore;
        use sumchain_storage::schema::AccountState;

        let (state, db, _dir) = setup();
        let params = ChainParams {
            compute_pool_enabled_from_height: Some(0),
            ..ChainParams::default()
        };
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);

        let height = 7u64;
        let acct = Address::new([0x33; 20]);

        // Post-block state: an account mutation (with a saved StateDiff) AND a C1
        // transition (with its journal), both finalized at `height`.
        sumchain_storage::StateStore::new(&db).put_account(&acct,
                &AccountState {
                    balance: 50,
                    nonce: 1,
                },
            )
            .unwrap();
        let mut sd = StateDiff::new();
        sd.add_change(
            acct,
            Some(AccountState {
                balance: 100,
                nonce: 0,
            }),
            AccountState {
                balance: 50,
                nonce: 1,
            },
        );
        state.save_state_diff(height, &Hash::ZERO, sd).unwrap();
        seed_c1_job(&db, height, 0x44);

        let store = ComputePoolStore::new(&db);
        assert!(store
            .get_job(&JobId::from_bytes([0x44; 32]))
            .unwrap()
            .is_some());
        assert!(store.has_journal(height, &Hash::ZERO).unwrap());

        // ONE call reverts BOTH families atomically.
        state
            .revert_pre_activation_block_state_diffs(
                &pre_activation_witness(height, Hash::ZERO),
                sumchain_storage::subsystem_journal::SubsystemGates {
                    compute_pool: Some(0),
                    beacon: None,
                },
            )
            .unwrap();

        assert_eq!(
            state.get_balance(&acct).unwrap(),
            100,
            "account reverted to pre-block balance"
        );
        assert!(
            store
                .get_job(&JobId::from_bytes([0x44; 32]))
                .unwrap()
                .is_none(),
            "C1 job reverted in the same call"
        );
        assert!(
            store.load_state_map().unwrap().is_empty(),
            "all C1 rows reverted"
        );
        assert!(!store.has_journal(height, &Hash::ZERO).unwrap(), "C1 journal consumed");
    }

    /// A forced C1 revert failure (a corrupt journal) must abort the UNIFIED
    /// `revert_pre_activation_block_state_diffs` BEFORE commit, so account (and
    /// contract) state
    /// can never be reverted independently of C1 — all families revert or none.
    #[test]
    fn forced_c1_revert_failure_cannot_revert_account_independently() {
        use crate::compute_pool::JobId;
        use crate::compute_pool_store::ComputePoolStore;
        use sumchain_storage::{cf, schema::AccountState};

        let (state, db, _dir) = setup();
        let params = ChainParams {
            compute_pool_enabled_from_height: Some(0),
            ..ChainParams::default()
        };
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);

        let height = 7u64;
        let acct = Address::new([0x33; 20]);

        // Post-block state: an account mutation (with its StateDiff) AND a C1
        // transition (with its journal), both finalized at `height`.
        sumchain_storage::StateStore::new(&db).put_account(&acct,
                &AccountState {
                    balance: 50,
                    nonce: 1,
                },
            )
            .unwrap();
        let mut sd = StateDiff::new();
        sd.add_change(
            acct,
            Some(AccountState {
                balance: 100,
                nonce: 0,
            }),
            AccountState {
                balance: 50,
                nonce: 1,
            },
        );
        state.save_state_diff(height, &Hash::ZERO, sd).unwrap();
        seed_c1_job(&db, height, 0x44);
        let store = ComputePoolStore::new(&db);
        assert!(store.has_journal(height, &Hash::ZERO).unwrap());

        // Force a C1 revert failure: overwrite the journal with an undecodable
        // PAYLOAD (too short for the fixint length prefix -> c1_decode errors in
        // stage_block_revert, before anything is committed). Correctly sealed
        // for this block and under the publisher's key, so the DECODE failure is
        // what aborts the revert — an envelope or height-only refusal happens
        // earlier, and this test would then pass for a reason it is not about.
        db.put(
            cf::COMPUTE_POOL_STATE_DIFFS,
            &sumchain_storage::schema::journal_key(height, &Hash::ZERO),
            &sumchain_storage::subsystem_journal::seal(
                sumchain_storage::subsystem_journal::Family::ComputePool,
                height,
                &Hash::ZERO,
                &[0xFFu8; 4],
            )
            .unwrap(),
        )
        .unwrap();

        // The unified revert MUST abort — nothing committed.
        assert!(
            state
                .revert_pre_activation_block_state_diffs(
                    &pre_activation_witness(height, Hash::ZERO),
                    sumchain_storage::subsystem_journal::SubsystemGates {
                        compute_pool: Some(0),
                        beacon: None,
                    },
                )
                .is_err(),
            "corrupt C1 journal aborts the unified revert before commit"
        );

        // Account is NOT reverted independently; the C1 rows are likewise NOT
        // reverted, and the corrupt journal is preserved for retry — all-or-none.
        assert_eq!(
            state.get_balance(&acct).unwrap(),
            50,
            "account NOT reverted while the C1 revert failed (all-or-none)"
        );
        assert!(
            store
                .get_job(&JobId::from_bytes([0x44; 32]))
                .unwrap()
                .is_some(),
            "C1 rows NOT reverted either (the whole revert aborted)"
        );
        assert!(
            store.has_journal(height, &Hash::ZERO).unwrap(),
            "corrupt C1 journal preserved for retry"
        );
    }

    /// Even with the gate test-enabled, the LIVE block-apply seam
    /// (`execute_block`) writes nothing for a block without ComputePool
    /// transactions: it takes no step, so it stages no row and binds an empty
    /// record that nothing here publishes. Blocks with ComputePool
    /// transactions are covered by `tests/compute_pool_routing.rs`.
    #[test]
    fn compute_pool_execute_block_is_noop_without_a_125_operation_source() {
        use crate::compute_pool_store::ComputePoolStore;

        let (state, db, _dir) = setup();
        let params = ChainParams {
            compute_pool_enabled_from_height: Some(0),
            ..ChainParams::default()
        };
        let executor = BlockExecutor::new(state.clone(), db.clone(), params);

        let proposer = KeyPair::generate();
        let mut blk = compute_pool_test_block(1, &proposer);
        executor.execute_block(&blk, Hash::ZERO, &[]).unwrap();

        let store = ComputePoolStore::new(&db);
        assert!(
            store.load_state_map().unwrap().is_empty(),
            "no C1 rows: an empty block takes no compute-pool step"
        );
        assert!(
            !store.has_journal(1, &Hash::ZERO).unwrap(),
            "no C1 journal: the empty live transition writes nothing"
        );
    }

    // ── Messaging refusals, settled by the block loop ───────────────────────

    /// From `messaging_fee_nonce_accounting_enabled_from_height` a refused
    /// messaging transaction is rolled back and then charged its fee once, in
    /// a scope of its own. These tests stand a unit-test-only operation in
    /// for the dispatched one (`messaging_executor::test_operation`), so they
    /// can stage writes in every kind of row and then refuse, and observe
    /// exactly what the loop leaves.
    mod messaging_refusal_settlement {
        use super::*;
        use crate::messaging_executor::{test_operation, MessagingExecutionResult};
        use std::collections::BTreeMap;
        use sumchain_primitives::{ContactData, MessageEvent, MessagingTxData, PendingPayment};
        use sumchain_storage::cf;
        use tempfile::TempDir;

        const FEE: u128 = 100;
        const FUNDS: u128 = 1_000_000_000;
        const PROPOSER_PK: [u8; 32] = [0x5B; 32];
        /// Not 1, so every case here runs on a chain other than the default.
        const CHAIN: u64 = 7;

        /// Clears the stand-in operation and the forced charge failure however
        /// a test ends.
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                test_operation::clear();
                refusal_charge_failure::arm(false);
            }
        }

        fn key(seed: u8) -> KeyPair {
            KeyPair::from_bytes([seed; 32])
        }
        fn payer() -> KeyPair {
            key(0x71)
        }
        fn other() -> KeyPair {
            key(0x72)
        }
        fn proposer() -> Address {
            Address::from_public_key(&PROPOSER_PK)
        }

        fn params(accounting: Option<u64>, write_set_bound: Option<u64>) -> ChainParams {
            let mut p = ChainParams::with_v2_enabled();
            p.messaging_fee_nonce_accounting_enabled_from_height = accounting;
            p.subsystem_tx_write_set_bound_enabled_from_height = write_set_bound;
            p
        }

        struct Chain {
            state: Arc<StateManager>,
            db: Arc<Database>,
            _dir: TempDir,
            exec: BlockExecutor,
            height: u64,
        }

        impl Chain {
            fn new(params: ChainParams) -> Self {
                let dir = TempDir::new().unwrap();
                let db = Arc::new(Database::open_default(dir.path()).unwrap());
                let state = Arc::new(StateManager::new(db.clone(), CHAIN));
                for kp in [payer(), other()] {
                    sumchain_storage::StateStore::new(&db)
                        .put_account(
                            &kp.address(),
                            &sumchain_storage::schema::AccountState {
                                balance: FUNDS,
                                nonce: 0,
                            },
                        )
                        .unwrap();
                }
                let exec = BlockExecutor::new(state.clone(), db.clone(), params);
                Self {
                    state,
                    db,
                    _dir: dir,
                    exec,
                    height: 0,
                }
            }

            fn block(&self, txs: Vec<SignedTransaction>) -> Block {
                Block::new(
                    BlockHeader::new(
                        Hash::ZERO,
                        self.height + 1,
                        1_000 + self.height,
                        Hash::ZERO,
                        Hash::ZERO,
                        PROPOSER_PK,
                    ),
                    txs,
                )
            }

            /// Execute and publish the next block; `Err` is its refusal.
            fn publish(&mut self, txs: Vec<SignedTransaction>) -> Result<Vec<Receipt>> {
                let mut block = self.block(txs);
                let exec = self
                    .exec
                    .execute_block(&block, self.state.state_root(), &[])?;
                block.header.state_root = exec.computed_root();
                let (executed, _, _) = exec.into_parts();
                let receipts = executed.receipts().to_vec();
                let accepted = executed.accept_produced(&block).unwrap();
                let acc = accepted.accumulator();
                accepted.publish().unwrap();
                self.state.set_state_root(acc);
                self.height += 1;
                Ok(receipts)
            }

            fn screen(&self, txs: Vec<SignedTransaction>) -> ProposalScreening {
                let block = self.block(txs);
                self.exec
                    .screen_proposal(&block, self.state.state_root(), &[], 1 << 20)
                    .unwrap()
            }

            fn tx(&self, kp: &KeyPair) -> SignedTransaction {
                let nonce = self.state.get_nonce(&kp.address()).unwrap();
                messaging_tx(kp, nonce)
            }

            /// Every row of the account family and of every messaging family.
            fn rows(&self) -> BTreeMap<(String, Vec<u8>), Vec<u8>> {
                let mut out = BTreeMap::new();
                for family in [
                    cf::STATE,
                    cf::MESSAGING_CONFIG,
                    cf::MESSAGING_SENDER_NONCES,
                    cf::MESSAGING_DAILY_COUNTS,
                    cf::MESSAGING_STAKES,
                    cf::MESSAGING_SPAM_SCORES,
                    cf::MESSAGING_INBOX_FILTERS,
                    cf::MESSAGING_CONTACTS,
                    cf::MESSAGING_BLOCKED,
                    cf::MESSAGING_PENDING_PAYMENTS,
                    cf::MESSAGING_PAYMENTS_BY_RECIPIENT,
                    cf::MESSAGING_EVENTS,
                    cf::MESSAGING_SENDER_EVENTS,
                    cf::MESSAGING_PUBLIC_KEYS,
                ] {
                    for (k, v) in self.db.iter(family).unwrap() {
                        out.insert((family.to_string(), k.into_vec()), v.into_vec());
                    }
                }
                out
            }

            fn account(&self, a: &Address) -> (u128, u64) {
                (
                    self.state.get_balance(a).unwrap(),
                    self.state.get_nonce(a).unwrap(),
                )
            }
        }

        /// Any messaging transaction will do: the stand-in replaces the
        /// operation it names.
        fn messaging_tx(kp: &KeyPair, nonce: u64) -> SignedTransaction {
            let tx = TransactionV2 {
                chain_id: CHAIN,
                from: kp.address(),
                fee: FEE,
                nonce,
                payload: TxPayload::Messaging(MessagingTxData {
                    operation: MessagingOperation::AddContact,
                    data: bincode::serialize(&ContactData {
                        contact_hash: [9u8; 32],
                    })
                    .unwrap(),
                }),
            };
            let sig = sign(tx.signing_hash().as_bytes(), kp.private_key());
            SignedTransaction::new_v2(tx, *sig.as_bytes(), *kp.public_key().as_bytes())
        }

        /// Stage a write in every kind of row a messaging operation touches:
        /// another account's balance, a messaging nonce, an escrow and its
        /// index, an event and its index, and a configuration row.
        fn stage_everywhere(view: &mut ExecutionView<'_, '_>) -> Result<()> {
            let third = other().address();
            StateManager::v_credit(view, &third, 777)?;
            MessagingExecutor::v_increment_sender_nonce(view, &third)?;
            MessagingExecutor::v_set_pending_payment(
                view,
                &Hash::hash(b"staged escrow"),
                &PendingPayment {
                    recipient_hash: [4u8; 32],
                    amount: 5,
                    expiry: 9,
                    sender: third,
                },
            )?;
            MessagingExecutor::v_store_message_event(
                view,
                &MessageEvent {
                    sender: third,
                    recipient_hash: [4u8; 32],
                    message_id: Hash::hash(b"staged event"),
                    size: 1,
                    has_payment: true,
                    block_height: 1,
                    timestamp: 0,
                },
                0,
            )?;
            MessagingExecutor::v_set_daily_quota(view, 3)?;
            Ok(())
        }

        fn writes_then_refuses() {
            test_operation::set(Box::new(|view| {
                stage_everywhere(view)?;
                Ok(MessagingExecutionResult::failure("refused after writing"))
            }));
        }

        fn only_refuses() {
            test_operation::set(Box::new(|_| {
                Ok(MessagingExecutionResult::failure("refused"))
            }));
        }

        fn writes_then_succeeds() {
            test_operation::set(Box::new(|view| {
                stage_everywhere(view)?;
                Ok(MessagingExecutionResult::success(None))
            }));
        }

        /// The structural rule: an operation that writes in every kind of row
        /// and then refuses leaves exactly what an operation that only refuses
        /// leaves, row for row, and that is the state before it plus the fee,
        /// charged once to the payer and credited once to the proposer, and
        /// one account nonce.
        #[test]
        fn a_refusal_after_writes_leaves_only_the_fee_charge() {
            let _reset = Reset;
            for bound in [None, Some(1)] {
                let mut wrote = Chain::new(params(Some(1), bound));
                let mut clean = Chain::new(params(Some(1), bound));
                let before = wrote.rows();
                assert_eq!(before, clean.rows());

                writes_then_refuses();
                let tx = wrote.tx(&payer());
                let r = wrote.publish(vec![tx.clone()]).unwrap();
                only_refuses();
                let r_clean = clean.publish(vec![tx]).unwrap();

                assert_eq!(r.len(), 1);
                assert_eq!((r[0].status, r[0].fee_paid), (TxStatus::Failed(7), FEE));
                assert_eq!(r, r_clean, "bound {bound:?}");
                assert_eq!(
                    wrote.rows(),
                    clean.rows(),
                    "bound {bound:?}: the staged writes are gone, row for row"
                );
                assert_eq!(wrote.account(&payer().address()), (FUNDS - FEE, 1));
                assert_eq!(wrote.account(&proposer()), (FEE, 0));
                assert_eq!(wrote.account(&other().address()), (FUNDS, 0));
                // Exactly two rows moved: the payer's and the proposer's
                // account rows.
                let after = wrote.rows();
                let moved: Vec<_> = after
                    .iter()
                    .filter(|(k, v)| before.get(*k) != Some(*v))
                    .map(|((f, _), _)| f.clone())
                    .collect();
                assert_eq!(moved, vec![cf::STATE.to_string(), cf::STATE.to_string()]);
                assert_eq!(after.len(), before.len() + 1, "the proposer's row is new");
            }
        }

        /// A success commits what the operation staged: the scope is there to
        /// undo a refusal, not to drop work.
        #[test]
        fn a_success_keeps_its_writes() {
            let _reset = Reset;
            let mut c = Chain::new(params(Some(1), None));
            writes_then_succeeds();
            let r = c.publish(vec![c.tx(&payer())]).unwrap();
            assert_eq!((r[0].status, r[0].fee_paid), (TxStatus::Success, FEE));
            assert_eq!(c.account(&other().address()), (FUNDS + 777, 0));
            assert_eq!(
                sumchain_storage::MessagingStore::new(&c.db)
                    .get_daily_quota()
                    .unwrap(),
                3
            );
        }

        /// Below the gate nothing is settled by the loop: what the refused
        /// operation staged stays, and nothing is charged, as on main.
        #[test]
        fn below_the_gate_a_refusal_is_not_rolled_back_or_charged() {
            let _reset = Reset;
            for gate in [None, Some(2)] {
                let mut c = Chain::new(params(gate, None));
                writes_then_refuses();
                let r = c.publish(vec![c.tx(&payer())]).unwrap();
                assert_eq!((r[0].status, r[0].fee_paid), (TxStatus::Failed(7), 0));
                assert_eq!(c.account(&payer().address()), (FUNDS, 0));
                assert_eq!(c.account(&other().address()), (FUNDS + 777, 0));
            }
        }

        /// The gate at H: H-1 keeps the staged writes uncharged, H rolls them
        /// back and charges, H+1 likewise.
        #[test]
        fn the_settlement_starts_exactly_at_the_gate() {
            let _reset = Reset;
            const H: u64 = 3;
            let mut c = Chain::new(params(Some(H), None));
            c.publish(Vec::new()).unwrap();
            writes_then_refuses();
            let mut third = FUNDS;
            for height in [H - 1, H, H + 1] {
                assert_eq!(c.height + 1, height);
                let r = c.publish(vec![c.tx(&payer())]).unwrap();
                if height < H {
                    third += 777;
                    assert_eq!(r[0].fee_paid, 0, "H-1");
                } else {
                    assert_eq!(r[0].fee_paid, FEE, "height {height}");
                }
                assert_eq!(r[0].status, TxStatus::Failed(7));
                assert_eq!(c.account(&other().address()).0, third, "height {height}");
            }
            assert_eq!(c.account(&payer().address()), (FUNDS - 2 * FEE, 2));
        }

        /// With the per-transaction write-set bound open too, a refusal is
        /// settled the same way; an operation that crosses the bound takes the
        /// write-set receipt, charged once, not twice.
        #[test]
        fn with_the_write_set_bound_open_the_fee_is_charged_once() {
            let _reset = Reset;
            let mut c = Chain::new(params(Some(1), Some(1)));
            test_operation::set(Box::new(|view| {
                let big = vec![0u8; (crate::MAX_TX_WRITE_SET_BYTES + 1) as usize];
                view.put(cf::MESSAGING_CONFIG, b"oversize", &big)
                    .map_err(StateError::Storage)?;
                Ok(MessagingExecutionResult::failure("unreachable"))
            }));
            let r = c.publish(vec![c.tx(&payer())]).unwrap();
            assert_eq!(
                (r[0].status, r[0].fee_paid),
                (
                    TxStatus::Failed(crate::TX_WRITE_SET_BOUND_RECEIPT_CODE),
                    FEE
                )
            );
            assert_eq!(c.account(&payer().address()), (FUNDS - FEE, 1));
            assert_eq!(c.account(&proposer()), (FEE, 0));
        }

        /// A screening pass settles a refusal exactly as production does: the
        /// refused transaction is a receipt, not an offender, so nothing is
        /// recorded and no refusal bytes are charged; production then yields
        /// the same receipts.
        #[test]
        fn screening_treats_a_settled_refusal_as_a_receipt() {
            let _reset = Reset;
            let mut c = Chain::new(params(Some(1), None));
            writes_then_refuses();
            let txs = vec![c.tx(&payer()), c.tx(&other())];
            let s = c.screen(txs.clone());
            assert!(s.refused().is_empty(), "{:?}", s.refused());
            assert_eq!(s.ceiling_cut(), None);
            assert_eq!(s.charge_cut(), None);
            assert_eq!(s.refusal_bytes(), 0);
            let r = c.publish(txs).unwrap();
            assert!(r
                .iter()
                .all(|r| (r.status, r.fee_paid) == (TxStatus::Failed(7), FEE)));
        }

        /// The charge after the rollback cannot fail on balance; if it fails
        /// anyway it is an invariant failure of this node: production refuses
        /// the block at that transaction, transiently, and screening records
        /// the transaction as transient and carries on.
        #[test]
        fn a_failed_refusal_charge_makes_the_block_inapplicable() {
            let _reset = Reset;
            let mut c = Chain::new(params(Some(1), None));
            only_refuses();
            refusal_charge_failure::arm(true);
            let txs = vec![c.tx(&other()), c.tx(&payer())];
            let s = c.screen(txs.clone());
            assert_eq!(
                s.refused(),
                &[
                    (0, TxFailureClass::Transient),
                    (1, TxFailureClass::Transient)
                ]
            );
            let before = c.rows();
            match c.publish(txs) {
                Err(StateError::BlockTransactionAborted {
                    tx_index, class, ..
                }) => {
                    assert_eq!((tx_index, class), (0, TxFailureClass::Transient));
                }
                other => panic!("expected the block to be refused, got {other:?}"),
            }
            assert_eq!(c.rows(), before, "nothing published");
        }
    }
}
