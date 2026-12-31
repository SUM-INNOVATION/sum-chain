//! **G5 validator-set transitions (#266): semantics ratified 2026-10-21;
//! wired behind a dormant configuration (#351); no values; not activated.**
//!
//! This module implements the G5 semantics the owner ratified on 2026-10-21:
//! * Q0, Q1, Q2 and Q4 with N_min = 5;
//! * Q5;
//! * `max_validators` ≤ 29,127;
//! * S1(a) and S2(a).
//!
//! The ratification selects no activation height, stake minimum, epoch length
//! or `max_validators` value, and nothing here does either.
//!
//! **Wired, and dormant (#351).** Every use of these rules outside this module
//! goes through one configuration, [`G5Membership`], and no production path
//! has one:
//! * `sumchain-state`'s `BlockExecutor` holds an optional [`G5Membership`],
//!   `None` unless `BlockExecutor::with_dormant_membership` is called.
//! * `sumchain-consensus`'s `PoAEngine` calls it, and builds the
//!   configuration, iff its genesis carries the membership surface
//!   (`ChainParams::membership`). Every genesis document load
//!   refuses the surface (dormant, unallocated), so every production engine
//!   runs without one.
//! * With `None`, execution, header validation, the proposer, restart, reorg
//!   and rollback are what they were before the wiring: no `vset/` row is
//!   written or read, and [`check_stored_rows`] does not run.
//! * With one, the rules govern no height at or above the activation height
//!   unless certified finality is active at or below it (G2-d,
//!   [`G5Membership::require_certified_finality`]). This binary can apply no
//!   manifest, so it halts before the activation height; tests stand in for
//!   the manifest.
//! * `tests/validator_set_g5.rs` fails if another production file names this
//!   module, if a production source builds the configuration other than from
//!   the surface, or names the test stand-in, and
//!   `tests/validator_set_record_dormant.rs` fails if anything else names the
//!   row codec or the state seam.
//!
//! What the wiring does with a configuration is listed under *The wiring
//! (#351)* below.
//!
//! Membership is still the static genesis list (protocol v1, #272). The
//! consensus engine refuses `staking.epoch_length != 0` and stake-weighted
//! selection, and it refuses a database holding a legacy stored epoch set.
//! Nothing here activates dynamic membership.
//!
//! # The ratified rules
//!
//! L > 0 is the configuration's own epoch length (the membership surface's,
//! never `staking.epoch_length`, which stays 0). A is the activation height, the first
//! height these rules govern (A = 0 is "from genesis"). F = max(A, 1) is the
//! first block executed under them. E_a = ⌊F / L⌋ is the *anchor epoch*.
//!
//! | id | rule | here |
//! |----|------|------|
//! | Q0 | The set in block T's post-state governs T+1 onward; a certificate for height h verifies against `set(h)`. | [`EpochSchedule::governing_epoch`], [`resolve_set`] |
//! | Q1 | Only a block T where (T+1) mod L = 0 writes `row[(T+1)/L]`. Epoch numbers are absolute: epoch(h) = ⌊h/L⌋. Epoch 0 is the genesis list. A missing row is an error, except for the named exceptions below. | [`EpochSchedule::transition_epoch`], [`stage_transition_row`], [`resolve_set`] |
//! | Q2 | A set governs blocks only once its transition block e·L − 1 is certified. | [`EpochSchedule::transition_block`], [`require_transition_certified`] |
//! | Q4 | Eligible: Active, not jailed, self-stake + delegations ≥ `min_validator_stake`. Order by that total descending, then typed key id ascending (the 33-byte `key_scheme ‖ key_id`, which for Ed25519 is the public-key order); at most one entry per operator; truncate to `max_validators`, which must be ≤ [`EFFECTIVE_VALIDATOR_CAP`] (29,127). A read error fails the block. Below N_min = 5 the previous set carries forward, never the genesis list. | [`select_members`], [`read_candidates`] |
//! | Q5 | Rows in the `STATE` family under `vset/` ‖ epoch (u64 big-endian). A database holding legacy rows resynchronizes from genesis. | [`VsetLayout`], [`check_stored_rows`] |
//!
//! ## Exceptions to the missing-row rule ([`RowlessEpoch`])
//!
//! An epoch e is *rowless* exactly when e ≤ E_a, i.e. its transition block
//! e·L − 1 would precede F. A rowless epoch is governed by the anchor
//! membership: it has no row, needs no certificate, and no block writes it.
//! Every other epoch's row is required, and a missing one is an error, never a
//! fallback. There are exactly three cases, checked in this order:
//!
//! * [`RowlessEpoch::Genesis`] (Q1): epoch 0.
//! * [`RowlessEpoch::GenesisBlockNeverTransitions`] (S1(a)): L = 1 and e = 1.
//!   Its transition block would be block 0, which genesis initialization
//!   creates and nothing executes. So with L = 1, heights 0 and 1 use the
//!   genesis membership and block 1 writes `row[2]`.
//! * [`RowlessEpoch::ActivationAnchor`] (S2(a)): 1 ≤ e ≤ E_a otherwise, so
//!   e·L − 1 < A. Its transition block ran before activation and wrote nothing.
//!   Activation itself writes nothing. The first row is `row[E_a + 1]`, written
//!   by block (E_a + 1)·L − 1, the first boundary at or after F. Q4 computes it
//!   over that block's post-state, with the anchor membership as `previous`.
//!   * If A is one block before a boundary, block A itself is that first
//!     transition.
//!   * If A is on a boundary, the whole epoch A/L is an anchor.
//!   * If A is after a boundary, the anchor covers the rest of its epoch.
//!
//! With A = 0 and L ≥ 2, only [`RowlessEpoch::Genesis`] occurs, and the rules
//! are the ledger's Q0–Q2 as written.
//!
//! ## The anchor membership (assumption)
//!
//! The anchor is the authenticated static membership that precedes
//! activation. Under G2-d (protocol v1) that is the genesis list: the
//! ConsensusConfigV1 field 0x0003 (`validators`, declared order) that the
//! node's ConsensusConfig commitment authenticates (#268). It cannot change
//! before activation, because the engine refuses `staking.epoch_length != 0`
//! and stake-weighted selection.
//!
//! This module does not decode the ConsensusConfig, so it cannot authenticate
//! the list itself. The `genesis` argument of [`resolve_set`], the anchor
//! `previous` of [`select_members`] and the anchor of [`G5Membership::new`]
//! must be exactly that list. The wiring takes it from there:
//! the engine's constructor reads field 0x0003 of the node's verified
//! ConsensusConfig record and refuses a record that is missing or that
//! differs from the genesis list the engine runs.
//!
//! **Assumption.** Static membership does not change before activation. If it
//! ever could, this anchor would have to be revisited.
//!
//! ## Derived properties
//!
//! * **Overflow.** Every step that can overflow is checked:
//!   * T + 1 (`checked_add`). T = `u64::MAX` is refused with
//!     [`G5Error::HeightOverflow`], since the height it would govern does not
//!     exist.
//!   * e·L − 1 (`checked_mul`, `checked_sub`), refused with
//!     [`G5Error::EpochOverflow`].
//!
//!   ⌊h/L⌋, (T+1) mod L, ⌊(T+1)/L⌋ and ⌊F/L⌋ cannot overflow, and L = 0 is
//!   unrepresentable ([`EpochSchedule::new`] refuses it). No step saturates or
//!   wraps.
//! * **Certifying a transition block.** Block T = e·L − 1 lies in epoch e − 1
//!   (T < e·L). By Q0 its certificate verifies against the epoch e − 1 set
//!   (the anchor membership if e − 1 is rowless), never against the `row[e]`
//!   it writes. By Q2, `row[e]` governs from e·L only once that preceding set
//!   has certified T.
//! * **Stored rows (Q5).** [`check_stored_rows`] runs before these rules first
//!   govern a database, and at every start after that. It refuses:
//!   * any entry in the pre-#266 `validator_sets` column family, whatever its
//!     key and value, decodable or not ("resynchronize from genesis");
//!   * a `vset/` key that is not 13 bytes;
//!   * a `vset/` row for a rowless epoch.
//!
//!   A static-membership database holds none of these, so it passes with
//!   nothing to migrate:
//!   * the only writer of `validator_sets` is the engine's epoch update, which
//!     returns before writing when L = 0;
//!   * protocol v1 refuses L ≠ 0 at construction;
//!   * nothing writes `vset/` rows without a configuration, and no production
//!     path constructs one.
//!
//! # The wiring (#351)
//!
//! What a [`G5Membership`] makes the executor and the engine do. None of it
//! runs without one.
//!
//! * **Publication batch (Q1, Q4).** The executor calls [`stage_boundary_row`]
//!   once for each block it executes, after every transaction and every
//!   post-transaction phase, through that block's own [`ExecutionView`]:
//!   * a block that is not a transition block stages nothing;
//!   * a transition block computes Q4 over its own post-state
//!     ([`read_candidates_in`]), with the set that governs it as `previous`,
//!     and stages the row into its own candidate.
//!
//!   The row is therefore committed by that block's publication batch (or by
//!   a chain switch's adoption batch) and by nothing else. It is staged after
//!   the block's state root is computed and is not folded into it: there is
//!   no Q3-commit.
//! * **Header validation and the proposer (Q0, Q2).** The set for block H is
//!   [`governing_set`]: Q2 first, then [`resolve_set`] over the rows of H's
//!   parent's ancestry, never a "latest" row. Its `certified` argument is the
//!   highest certified height on that ancestry: the height the reorg and
//!   rollback guard reads (`crate::certified_guard::certified_block`), capped
//!   at the height where the ancestry leaves the canonical chain. With that
//!   cap, a set whose transition block lies above the fork point never
//!   governs, so every row that governs is on the canonical chain the
//!   certified block is on.
//! * **Restart.** [`check_restart`] runs [`check_stored_rows`], then resolves
//!   the set for the height after the canonical head from committed state. A
//!   missing or corrupt row refuses the start. The engine keeps no membership
//!   in memory under a configuration: every use resolves from committed rows,
//!   or from a replacement branch's layer.
//! * **Reorg and rollback.** Rows are journalled application state (#313):
//!   * unwinding a block that wrote a row removes the row in the same batch
//!     as the rest of the unwind;
//!   * a replacement block stages its own row on its branch, its set is read
//!     through [`BranchRows`], and the adoption batch commits its row with the
//!     rest of the branch.
//! * **Stored rows (Q5).** [`check_stored_rows`] runs when the engine is
//!   constructed with a configuration, before the rules govern the database in
//!   that process, and again whenever the engine loads its chain.
//!
//! # Not in this module
//!
//! * **Values.** No `epoch_length`, activation height, stake minimum or
//!   `max_validators` is chosen here; each one is a parameter.
//!   [`EFFECTIVE_VALIDATOR_CAP`] is a ratified upper bound, not a value for
//!   `max_validators`.
//!   N_min is a parameter too. The ratified value, 5, is
//!   `pool_topology::PRODUCT_MINIMUM` in `sumchain-genesis`, which this crate
//!   cannot name. The engine's constructor passes it.
//! * **Activation, heights and gates.** None chosen. The gate is the genesis
//!   membership surface, refused at every genesis load until #352
//!   allocates it and values exist. `staking.epoch_length != 0` stays refused
//!   for good: a configuration carries its own epoch length.
//! * **Q3-commit.** Rows stay uncommitted application state (#313, D2). Folding
//!   a set digest into the state root is a separate, gated decision.
//! * **Committed reads.** [`read_candidates`] reads committed state through a
//!   [`Database`]. The wiring uses [`read_candidates_in`], which reads the
//!   block's own [`ExecutionView`].
//! * **Certificates.** This module reads no certified height: the caller
//!   passes it. The engine passes the height of
//!   `crate::certified_guard::certified_block`, the one reader of the
//!   finalized pointer of the certified-commit layout (`crate::certified_meta`),
//!   which fails closed. It does not re-verify certificates; that is the
//!   start-up audit's.
//! * **The engine's legacy-row refusal.** It is unchanged and runs with or
//!   without a configuration. [`check_stored_rows`] is its G5 counterpart and
//!   runs only with one.

use std::cmp::Ordering;

use sumchain_primitives::{Balance, BlockHeight};

use crate::branch::BranchState;
use crate::db::{cf, Database};
use crate::exec_view::ExecutionView;
use crate::schema::{
    decode_delegation, decode_delegator_list, decode_validator, DelegationStore, StakingStore,
};
use crate::validator_set_record::{ValidatorSetRecord, ValidatorSetRecordError};
use crate::validator_set_state::{
    read, stage_insert, Presence, RowSource, StateError, ValidatorSetLayout,
};
use crate::StorageError;

/// A member's typed key id (#351): what every stored row holds.
pub use crate::validator_set_record::TypedKeyId;

/// The ratified upper bound on `max_validators` (VS-6 option (a),
/// 2026-10-21): the most validators the ConsensusConfigV1 field 0x0003 can
/// encode under its 1 MiB field bound, 4 + 36 · 29,127 = 2^20
/// (`consensus_config::codec::MAX_ENCODABLE_VALIDATORS`, #338). It is below
/// the 65,535 vote/certificate cap. A bound, not a chosen `max_validators`.
pub const EFFECTIVE_VALIDATOR_CAP: usize = 29_127;

/// Q5 layout: `STATE` family, key `vset/` ‖ epoch (u64 big-endian).
///
/// Disjoint from the account rows (`acct` ‖ address), the only range the
/// `STATE` family's readers and the account-root digest scan, because no key
/// beginning `vset/` begins `acct`; [`VsetLayout::row_key`] is checked against
/// that in the tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VsetLayout;

impl VsetLayout {
    /// The key prefix shared by every row.
    pub fn prefix() -> &'static [u8] {
        b"vset/"
    }

    /// The row key for `epoch`.
    pub fn row_key(epoch: u64) -> Vec<u8> {
        let mut k = Self::prefix().to_vec();
        k.extend_from_slice(&epoch.to_be_bytes());
        k
    }
}

impl ValidatorSetLayout for VsetLayout {
    fn row_location(&self, key: u64) -> (&'static str, Vec<u8>) {
        (cf::STATE, Self::row_key(key))
    }
}

/// Why a G5 step refused.
#[derive(Debug, thiserror::Error)]
pub enum G5Error {
    #[error("the membership epoch length is 0: no schedule, no transitions")]
    StaticMembership,
    #[error(
        "block {height} is not a transition block for epoch length {epoch_length} (first dynamic \
         block {first_dynamic_block})"
    )]
    NotATransitionBlock {
        height: BlockHeight,
        epoch_length: u64,
        first_dynamic_block: BlockHeight,
    },
    #[error("block {height} has no successor height: T + 1 overflows u64")]
    HeightOverflow { height: BlockHeight },
    #[error("the transition block of epoch {epoch} ({epoch} × {epoch_length} − 1) overflows u64")]
    EpochOverflow { epoch: u64, epoch_length: u64 },
    #[error(
        "the legacy validator_sets column family holds an entry (key {key:02x?}): pre-#266 \
         epoch-set history is neither adopted nor ignored; resynchronize from genesis"
    )]
    LegacyEpochSet { key: Vec<u8> },
    #[error("validator-set row key {key:02x?} is not `vset/` followed by an 8-byte epoch")]
    MalformedRowKey { key: Vec<u8> },
    #[error(
        "a validator-set row is stored for epoch {epoch}, which is rowless ({why:?}); no \
         transition block writes it"
    )]
    RowForRowlessEpoch { epoch: u64, why: RowlessEpoch },
    #[error("scanning stored validator-set rows failed: {0}")]
    Scan(StorageError),
    #[error(
        "the set for height {height} (epoch {epoch}) is written by block {transition}, which is \
         not certified (certified height {certified:?})"
    )]
    TransitionNotCertified {
        height: BlockHeight,
        epoch: u64,
        transition: BlockHeight,
        certified: Option<BlockHeight>,
    },
    #[error("validator-set row: {0}")]
    Row(#[from] StateError),
    #[error("validator-set record: {0}")]
    Record(#[from] ValidatorSetRecordError),
    #[error("reading staking state for the transition failed: {0}")]
    StakingRead(StorageError),
    #[error("the previous set is empty; a carried-forward set must have members")]
    EmptyPrevious,
    #[error(
        "the staking state yields operator {operator:02x?} twice; a set has at most one entry per \
         operator"
    )]
    DuplicateOperator { operator: [u8; 32] },
    #[error(
        "the validator-set row for epoch {epoch} names a member whose key scheme the \
         configuration does not permit; every configuration this binary loads permits Ed25519 \
         only"
    )]
    SchemeNotPermitted { epoch: u64 },
    #[error("max_validators {configured} is above the effective validator cap {cap}")]
    MaxValidatorsAboveCap { configured: usize, cap: usize },
    #[error(
        "height {height} is at or above the membership activation height {activation}, and \
         certified finality is not active at or below it (active from {certified_finality_from:?}); \
         dynamic membership needs certified finality first (G2-d): halting before the \
         activation height"
    )]
    CertifiedFinalityNotActive {
        height: BlockHeight,
        activation: BlockHeight,
        certified_finality_from: Option<BlockHeight>,
    },
    #[error("the anchor membership is refused: {0}")]
    Anchor(ValidatorSetRecordError),
    #[error(
        "the certified finalized pointer cannot be read ({0}); refusing rather than guessing \
         which transitions are certified"
    )]
    CertifiedPointer(String),
}

/// Why an epoch has no row: the named exceptions to Q1's missing-row rule. Any
/// epoch that is none of these needs its row, and a missing one is an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowlessEpoch {
    /// Q1: epoch 0 is the genesis list.
    Genesis,
    /// S1(a): with L = 1, epoch 1's transition block would be block 0, which
    /// genesis initialization creates and nothing executes.
    GenesisBlockNeverTransitions,
    /// S2(a): an epoch e ≥ 1 whose transition block e·L − 1 ran before
    /// activation (e ≤ E_a), including the epoch containing activation.
    ActivationAnchor,
}

/// When the rules apply: epoch length L > 0 and activation height A.
///
/// Both are the caller's values (the membership surface's, which an
/// allocated, coordinated upgrade would select); the ratification chose
/// neither, and nothing here does. Protocol v1 static membership has no schedule:
/// [`EpochSchedule::new`] refuses L = 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochSchedule {
    epoch_length: u64,
    activation: BlockHeight,
}

impl EpochSchedule {
    pub fn new(epoch_length: u64, activation: BlockHeight) -> Result<Self, G5Error> {
        if epoch_length == 0 {
            return Err(G5Error::StaticMembership);
        }
        Ok(Self {
            epoch_length,
            activation,
        })
    }

    pub fn epoch_length(&self) -> u64 {
        self.epoch_length
    }

    pub fn activation(&self) -> BlockHeight {
        self.activation
    }

    /// F = max(A, 1), the first block executed under these rules. Block 0 is
    /// created by genesis initialization and never executed, so it is never a
    /// transition block (S1(a)).
    pub fn first_dynamic_block(&self) -> BlockHeight {
        self.activation.max(1)
    }

    /// E_a = ⌊F / L⌋: it and every earlier epoch are rowless.
    pub fn anchor_epoch(&self) -> u64 {
        self.first_dynamic_block() / self.epoch_length
    }

    /// Which exception, if any, makes `epoch` rowless; `None` means its row is
    /// required.
    pub fn rowless(&self, epoch: u64) -> Option<RowlessEpoch> {
        if epoch == 0 {
            Some(RowlessEpoch::Genesis)
        } else if epoch > self.anchor_epoch() {
            None
        } else if self.epoch_length == 1 && epoch == 1 {
            Some(RowlessEpoch::GenesisBlockNeverTransitions)
        } else {
            Some(RowlessEpoch::ActivationAnchor)
        }
    }

    /// Q0 + Q1: the epoch whose set governs `height`, ⌊height / L⌋.
    pub fn governing_epoch(&self, height: BlockHeight) -> u64 {
        height / self.epoch_length
    }

    /// Q1: the epoch whose row block `height` writes, if it is a transition
    /// block. A block at or after F with (T+1) mod L = 0 writes `row[(T+1)/L]`,
    /// never a rowless epoch's. `None` for every other block, including block
    /// 0 and every block before activation. T = `u64::MAX` is refused.
    pub fn transition_epoch(&self, height: BlockHeight) -> Result<Option<u64>, G5Error> {
        if height < self.first_dynamic_block() {
            return Ok(None);
        }
        let next = height
            .checked_add(1)
            .ok_or(G5Error::HeightOverflow { height })?;
        Ok((next % self.epoch_length == 0).then_some(next / self.epoch_length))
    }

    /// Q2: the block that writes `epoch`'s row, e·L − 1 (the block T with
    /// T+1 = e·L). `None` for a rowless epoch. An unrepresentable e·L − 1 is
    /// refused.
    pub fn transition_block(&self, epoch: u64) -> Result<Option<BlockHeight>, G5Error> {
        if self.rowless(epoch).is_some() {
            return Ok(None);
        }
        epoch
            .checked_mul(self.epoch_length)
            .and_then(|end| end.checked_sub(1))
            .map(Some)
            .ok_or(G5Error::EpochOverflow {
                epoch,
                epoch_length: self.epoch_length,
            })
    }
}

/// Q0 + Q1: the ordered set that validates `height`, read from `rows`
/// (committed state, or a block's own view).
///
/// A rowless epoch ([`RowlessEpoch`]) is governed by `genesis`, which must be
/// the authenticated anchor membership (module docs). For every other epoch
/// the row is required: a missing, corrupt or foreign row is an error, never
/// "fall back to genesis". For a transition block e·L − 1 this is the epoch
/// e − 1 set, the one that certifies it.
pub fn resolve_set<S>(
    rows: &S,
    genesis: &[[u8; 32]],
    height: BlockHeight,
    schedule: &EpochSchedule,
) -> Result<Vec<[u8; 32]>, G5Error>
where
    S: RowSource + ?Sized,
{
    let epoch = schedule.governing_epoch(height);
    if schedule.rowless(epoch).is_some() {
        return Ok(genesis.to_vec());
    }
    let record = read(rows, &VsetLayout, epoch, Presence::Required)?
        .expect("a required read returns a row or an error");
    // The configuration in force decides the permitted scheme, and
    // every configuration this binary loads permits Ed25519 only. The row
    // codec assigns no other scheme, so this refuses nothing today; it is
    // where a member of another scheme would be refused.
    record
        .ed25519_members()
        .ok_or(G5Error::SchemeNotPermitted { epoch })
}

/// Q2: the set for `height` may govern only once its transition block is
/// certified (by the preceding set). A rowless epoch needs no transition.
pub fn require_transition_certified(
    height: BlockHeight,
    schedule: &EpochSchedule,
    certified_height: Option<BlockHeight>,
) -> Result<(), G5Error> {
    let epoch = schedule.governing_epoch(height);
    let Some(transition) = schedule.transition_block(epoch)? else {
        return Ok(());
    };
    match certified_height {
        Some(c) if c >= transition => Ok(()),
        certified => Err(G5Error::TransitionNotCertified {
            height,
            epoch,
            transition,
            certified,
        }),
    }
}

/// One staking validator as Q4 sees it.
///
/// `pubkey` is the 32-byte key of the validator's staking row. It is both the
/// operator (the row the stake, delegations and status belong to) and, until
/// the key-source decision (B9-a) gives a validator a separate consensus key,
/// the Ed25519 key the set names. [`Candidate::operator`] and
/// [`Candidate::typed_key`] keep the two roles apart in the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub pubkey: [u8; 32],
    pub active: bool,
    pub jailed: bool,
    pub self_stake: Balance,
    pub delegated: Balance,
}

impl Candidate {
    fn total(&self) -> Balance {
        self.self_stake.saturating_add(self.delegated)
    }

    /// The operator: the staking row this candidate is.
    pub fn operator(&self) -> [u8; 32] {
        self.pubkey
    }

    /// The typed key id the set would name: scheme 1, the row's Ed25519 key.
    pub fn typed_key(&self) -> TypedKeyId {
        TypedKeyId::ed25519(self.pubkey)
    }
}

/// The outcome of Q4 for one transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// At least `n_min` eligible validators: the new ordered set.
    Selected(Vec<[u8; 32]>),
    /// Fewer than `n_min` eligible: the previous set, unchanged. Never the
    /// genesis list unless the previous set is the genesis list.
    CarriedForward {
        members: Vec<[u8; 32]>,
        eligible: usize,
    },
}

impl Selection {
    pub fn members(&self) -> &[[u8; 32]] {
        match self {
            Selection::Selected(m) => m,
            Selection::CarriedForward { members, .. } => members,
        }
    }
}

/// Q4: the members of the next set.
///
/// Eligible: active, not jailed, self-stake + delegations ≥ `min_stake`.
/// Ordered by that total descending, then typed key id ascending (so
/// equal totals have one order on every node; for Ed25519 keys it is the
/// public-key order), truncated to `max_validators`, which is refused above
/// [`EFFECTIVE_VALIDATOR_CAP`]. Candidates naming one operator twice are
/// refused, never counted twice. Below `n_min` (ratified: 5) eligible
/// validators the `previous` set carries forward unchanged. At the first
/// transition after activation, `previous` is the anchor membership.
pub fn select_members(
    candidates: &[Candidate],
    min_stake: Balance,
    max_validators: usize,
    n_min: usize,
    previous: &[[u8; 32]],
) -> Result<Selection, G5Error> {
    if max_validators > EFFECTIVE_VALIDATOR_CAP {
        return Err(G5Error::MaxValidatorsAboveCap {
            configured: max_validators,
            cap: EFFECTIVE_VALIDATOR_CAP,
        });
    }
    // At most one entry per operator: a staking read that yields one operator
    // twice fails the block rather than counting it twice.
    let mut operators = std::collections::BTreeSet::new();
    for c in candidates {
        if !operators.insert(c.operator()) {
            return Err(G5Error::DuplicateOperator {
                operator: c.operator(),
            });
        }
    }
    let mut eligible: Vec<&Candidate> = candidates
        .iter()
        .filter(|c| c.active && !c.jailed && c.total() >= min_stake)
        .collect();
    eligible.sort_by(|a, b| match b.total().cmp(&a.total()) {
        Ordering::Equal => a.typed_key().cmp(&b.typed_key()),
        other => other,
    });
    eligible.truncate(max_validators);
    if eligible.len() < n_min {
        if previous.is_empty() {
            return Err(G5Error::EmptyPrevious);
        }
        return Ok(Selection::CarriedForward {
            members: previous.to_vec(),
            eligible: eligible.len(),
        });
    }
    // The row codec applies protocol v1's own set rule over typed key ids
    // (non-empty, no typed key id twice, no shared component key).
    let typed: Vec<TypedKeyId> = eligible.iter().map(|c| c.typed_key()).collect();
    ValidatorSetRecord::new(0, typed)?;
    let members: Vec<[u8; 32]> = eligible.iter().map(|c| c.pubkey).collect();
    Ok(Selection::Selected(members))
}

/// Q4 inputs from committed staking state. Any read failure is an error: no
/// delegation total defaults to zero.
pub fn read_candidates(db: &Database) -> Result<Vec<Candidate>, G5Error> {
    let staking = StakingStore::new(db);
    let delegation = DelegationStore::new(db);
    let validators = staking.get_all_validators().map_err(G5Error::StakingRead)?;
    let mut out = Vec::with_capacity(validators.len());
    for v in validators {
        let delegated = delegation
            .get_total_delegated_to_validator(&v.pubkey)
            .map_err(G5Error::StakingRead)?;
        out.push(Candidate {
            pubkey: v.pubkey,
            active: v.status == sumchain_primitives::ValidatorStatus::Active,
            jailed: v.is_jailed(),
            self_stake: v.stake,
            delegated,
        });
    }
    Ok(out)
}

/// Q1 write: stage `members` as the row block `height` writes.
///
/// Refuses a block that is not a transition block (including every block
/// before activation, and block 0), and (through the seam) an occupied row:
/// each epoch's row is written once, by its transition block.
pub fn stage_transition_row(
    view: &mut ExecutionView<'_, '_>,
    height: BlockHeight,
    schedule: &EpochSchedule,
    members: Vec<[u8; 32]>,
) -> Result<u64, G5Error> {
    let epoch = schedule
        .transition_epoch(height)?
        .ok_or(G5Error::NotATransitionBlock {
            height,
            epoch_length: schedule.epoch_length(),
            first_dynamic_block: schedule.first_dynamic_block(),
        })?;
    let record = ValidatorSetRecord::from_ed25519(epoch, members)?;
    stage_insert(view, &VsetLayout, &record)?;
    Ok(epoch)
}

/// Q5: the stored-row preconditions for running these rules over `db`,
/// checked before they first govern it and at every start after that.
///
/// Refuses any entry at all in the legacy `validator_sets` family (a key-only
/// scan, so an undecodable value refuses too), a `vset/` key that is not
/// `vset/` ‖ 8 bytes, and a row for a rowless epoch. A static-membership
/// database has none of these and passes with nothing to migrate. Read errors
/// are propagated, never read as "no rows".
pub fn check_stored_rows(db: &Database, schedule: &EpochSchedule) -> Result<(), G5Error> {
    let mut legacy = db
        .iter_checked_from(cf::VALIDATOR_SETS, None)
        .map_err(G5Error::Scan)?;
    if let Some(entry) = legacy.next() {
        let (key, _) = entry.map_err(G5Error::Scan)?;
        return Err(G5Error::LegacyEpochSet { key: key.to_vec() });
    }
    let prefix = VsetLayout::prefix();
    for entry in db
        .iter_checked_from(cf::STATE, Some(prefix))
        .map_err(G5Error::Scan)?
    {
        let (key, _) = entry.map_err(G5Error::Scan)?;
        let Some(suffix) = key.strip_prefix(prefix) else {
            break;
        };
        let epoch = <[u8; 8]>::try_from(suffix)
            .map(u64::from_be_bytes)
            .map_err(|_| G5Error::MalformedRowKey { key: key.to_vec() })?;
        if let Some(why) = schedule.rowless(epoch) {
            return Err(G5Error::RowForRowlessEpoch { epoch, why });
        }
    }
    Ok(())
}

// ── The wiring (#351) ────────────────────────────────────────────────────────

/// The configuration the dormant wiring (#351) runs these rules under: the
/// schedule, the Q4 parameters and the anchor membership.
///
/// No production path constructs one (module docs). Every value is the
/// caller's. The ratification chose none of them except N_min = 5, which the
/// engine's dormant constructor passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G5Membership {
    schedule: EpochSchedule,
    n_min: usize,
    max_validators: usize,
    min_stake: Balance,
    anchor: Vec<[u8; 32]>,
    /// The height from which certified finality is active, if it is (G2-d).
    /// `None` unless [`G5Membership::with_certified_finality_from`] sets it.
    certified_finality_from: Option<BlockHeight>,
}

impl G5Membership {
    /// Refuses `max_validators` above [`EFFECTIVE_VALIDATOR_CAP`], and an
    /// anchor protocol v1 could not run (empty, or naming a validator twice:
    /// the row codec's own set rule). `anchor` must be the authenticated
    /// static membership (module docs).
    pub fn new(
        schedule: EpochSchedule,
        n_min: usize,
        max_validators: usize,
        min_stake: Balance,
        anchor: Vec<[u8; 32]>,
    ) -> Result<Self, G5Error> {
        if max_validators > EFFECTIVE_VALIDATOR_CAP {
            return Err(G5Error::MaxValidatorsAboveCap {
                configured: max_validators,
                cap: EFFECTIVE_VALIDATOR_CAP,
            });
        }
        ValidatorSetRecord::from_ed25519(0, anchor.clone()).map_err(G5Error::Anchor)?;
        Ok(Self {
            schedule,
            n_min,
            max_validators,
            min_stake,
            anchor,
            certified_finality_from: None,
        })
    }

    /// This configuration, with certified finality active from `height`.
    ///
    /// That height is set by an applied sequence-1 manifest,
    /// which this binary cannot apply; only tests call this, as the stand-in
    /// for it. Without it every height at or above the activation height is
    /// refused ([`Self::require_certified_finality`]).
    pub fn with_certified_finality_from(mut self, height: BlockHeight) -> Self {
        self.certified_finality_from = Some(height);
        self
    }

    /// The height from which certified finality is active, if it is.
    pub fn certified_finality_from(&self) -> Option<BlockHeight> {
        self.certified_finality_from
    }

    /// G2-d and the #351 engine check:
    /// the rules may govern `height` at or above the activation height A
    /// only if certified finality is active at or below A. Below A nothing is
    /// required (the anchor governs). Otherwise the engine halts before A.
    pub fn require_certified_finality(&self, height: BlockHeight) -> Result<(), G5Error> {
        let activation = self.schedule.activation();
        if height < activation {
            return Ok(());
        }
        match self.certified_finality_from {
            Some(from) if from <= activation => Ok(()),
            certified_finality_from => Err(G5Error::CertifiedFinalityNotActive {
                height,
                activation,
                certified_finality_from,
            }),
        }
    }

    pub fn schedule(&self) -> &EpochSchedule {
        &self.schedule
    }

    pub fn n_min(&self) -> usize {
        self.n_min
    }

    pub fn max_validators(&self) -> usize {
        self.max_validators
    }

    pub fn min_stake(&self) -> Balance {
        self.min_stake
    }

    /// The membership that governs every rowless epoch.
    pub fn anchor(&self) -> &[[u8; 32]] {
        &self.anchor
    }
}

/// What a transition block staged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedTransition {
    /// The epoch whose row was staged.
    pub epoch: u64,
    /// The Q4 outcome the row holds.
    pub selection: Selection,
}

/// Q4 inputs from the block's own view: the post-state of every write the
/// block has staged so far, over its parent's state (committed state, or a
/// replacement branch's layer).
///
/// The same rows and the same arithmetic as [`read_candidates`]: every entry
/// of the validators family, and each validator's delegations through the
/// delegation index. Any read or decode failure is an error, and so is a
/// delegation total that overflows: no total defaults to zero or saturates.
pub fn read_candidates_in(view: &ExecutionView<'_, '_>) -> Result<Vec<Candidate>, G5Error> {
    let mut validators = Vec::new();
    for item in view
        .prefix_iter(cf::VALIDATORS, &[])
        .map_err(G5Error::StakingRead)?
    {
        let (_, value) = item.map_err(G5Error::StakingRead)?;
        validators.push(decode_validator(&value).map_err(G5Error::StakingRead)?);
    }
    let mut out = Vec::with_capacity(validators.len());
    for v in validators {
        let delegators = match view
            .get(cf::DELEGATION_VALIDATOR_INDEX, &v.pubkey)
            .map_err(G5Error::StakingRead)?
        {
            Some(bytes) => decode_delegator_list(&bytes).map_err(G5Error::StakingRead)?,
            None => Vec::new(),
        };
        let mut delegated: Balance = 0;
        for delegator in delegators {
            let key = DelegationStore::delegation_key(&delegator, &v.pubkey);
            let Some(bytes) = view
                .get(cf::DELEGATIONS, &key)
                .map_err(G5Error::StakingRead)?
            else {
                continue;
            };
            let amount = decode_delegation(&bytes)
                .map_err(G5Error::StakingRead)?
                .amount;
            delegated = delegated.checked_add(amount).ok_or_else(|| {
                G5Error::StakingRead(StorageError::InvalidData(format!(
                    "the delegations to validator {:02x?} overflow a balance",
                    v.pubkey
                )))
            })?;
        }
        out.push(Candidate {
            pubkey: v.pubkey,
            active: v.status == sumchain_primitives::ValidatorStatus::Active,
            jailed: v.is_jailed(),
            self_stake: v.stake,
            delegated,
        });
    }
    Ok(out)
}

/// Q1 + Q4 for one executed block, through its own view: the executor's one
/// call, made after every transaction and post-transaction phase.
///
/// A block that is not a transition block reads and stages nothing. A
/// transition block T resolves the set that governs it (`previous`: the
/// anchor at the first transition after activation), computes Q4 over its own
/// post-state and stages the row it writes. Every failure fails the block.
pub fn stage_boundary_row(
    view: &mut ExecutionView<'_, '_>,
    height: BlockHeight,
    membership: &G5Membership,
) -> Result<Option<StagedTransition>, G5Error> {
    membership.require_certified_finality(height)?;
    if membership.schedule.transition_epoch(height)?.is_none() {
        return Ok(None);
    }
    let previous = resolve_set(&*view, &membership.anchor, height, &membership.schedule)?;
    let candidates = read_candidates_in(view)?;
    let selection = select_members(
        &candidates,
        membership.min_stake,
        membership.max_validators,
        membership.n_min,
        &previous,
    )?;
    let epoch = stage_transition_row(
        view,
        height,
        &membership.schedule,
        selection.members().to_vec(),
    )?;
    Ok(Some(StagedTransition { epoch, selection }))
}

/// Q0 + Q2: the set that validates block `height`, read from `rows`, the rows
/// of the block's parent's ancestry.
///
/// G2-d is checked first ([`G5Membership::require_certified_finality`]), then
/// Q2: a set whose transition block is not at or below
/// `certified` does not govern, and the block cannot be validated or proposed
/// yet. `certified` is the highest certified height on the parent's ancestry
/// (module docs: the guard's certified height, capped at the fork point).
pub fn governing_set<S>(
    rows: &S,
    height: BlockHeight,
    membership: &G5Membership,
    certified: Option<BlockHeight>,
) -> Result<Vec<[u8; 32]>, G5Error>
where
    S: RowSource + ?Sized,
{
    membership.require_certified_finality(height)?;
    require_transition_certified(height, &membership.schedule, certified)?;
    resolve_set(rows, &membership.anchor, height, &membership.schedule)
}

/// Q5 and the restart rule: [`check_stored_rows`], then the set that governs
/// the height after the canonical head `head_height`, resolved from committed
/// state. A missing or corrupt required row is an error, never a fallback.
pub fn check_restart(
    db: &Database,
    membership: &G5Membership,
    head_height: BlockHeight,
) -> Result<Vec<[u8; 32]>, G5Error> {
    check_stored_rows(db, &membership.schedule)?;
    // A head at or above A without certified finality active at or below A
    // was accepted against G2-d. A head below A starts, and halts before A.
    membership.require_certified_finality(head_height)?;
    let next = head_height.checked_add(1).ok_or(G5Error::HeightOverflow {
        height: head_height,
    })?;
    resolve_set(db, &membership.anchor, next, &membership.schedule)
}

/// Rows as a block of a replacement branch sees them: the branch layer (the
/// reconstructed fork parent plus the branch's earlier blocks) over committed
/// state.
pub struct BranchRows<'a> {
    layer: &'a BranchState,
    db: &'a Database,
}

impl<'a> BranchRows<'a> {
    pub fn new(layer: &'a BranchState, db: &'a Database) -> Self {
        Self { layer, db }
    }
}

impl RowSource for BranchRows<'_> {
    fn get_row(&self, cf: &str, key: &[u8]) -> crate::Result<Option<Vec<u8>>> {
        self.layer.get(self.db, cf, key)
    }
}
