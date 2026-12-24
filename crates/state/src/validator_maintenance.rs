//! Planned validator maintenance (#248): admission, state rows and proposer
//! eligibility. DORMANT behind `validator_maintenance_enabled_from_height`,
//! which every genesis load refuses until the gate is allocated.
//!
//! A validator in the governing set schedules a bounded window with staking
//! operation 11 and may cancel it with operation 12, both signed with its own
//! consensus key. While an honoured window is in force the validator is
//! skipped by proposer selection:
//!
//! ```text
//! eligible(h) = [v ∈ S(h), in canonical order : v not in an honoured window at h]
//! proposer(h) = eligible(h)[h mod |eligible(h)|]
//! ```
//!
//! Nothing else changes: the validator stays bonded and in the set, every
//! quorum function still takes `|S(h)|`, and activation and expiry follow from
//! the height alone. Below the gate, `eligible(h) = S(h)` exactly.
//!
//! # Rows (all in the `STATE` family, under `vmnt/`)
//!
//! | key | value | bytes |
//! |---|---|---|
//! | `vmnt/w/` ‖ address | `SVMW` · u16 1 · sequence · start · end · reason u16 · admitted_at | 40 |
//! | `vmnt/n/` ‖ address | `SVMN` · u16 1 · next_sequence | 14 |
//! | `vmnt/e/` ‖ address | `SVME` · u16 1 · last_end | 14 |
//!
//! Every write goes through [`ExecutionView`], so the generic application
//! journal records each key's pre-block value and every reorg, rollback and
//! restart path restores the rows exactly. A row that fails its exact decode is
//! corruption: it is an error, never read as absent.

use sumchain_genesis::{ChainParams, VALIDATOR_MAINTENANCE_MIN_ACTIVE};
use sumchain_primitives::proposer::{check_validator_set, round_robin_proposer};
use sumchain_primitives::staking::{StakingOperation, StakingTxData};
use sumchain_primitives::validator_maintenance::{
    ValidatorMaintenanceCancelV1, ValidatorMaintenanceV1,
};
use sumchain_primitives::{Address, BlockHeight, SignedTransaction, TxInner, TxPayload};
use sumchain_storage::cf;
use sumchain_storage::exec_view::ExecutionView;
use sumchain_wire::b0::codec::{DecodeError, Reader, Writer};

use crate::{Result, StateError};

// ── the ratified #248 profile (2026-09-05) ──────────────────────────────────

/// Minimum governing-set size for any window to be admitted or honoured.
/// Provisional consensus-configuration id 0x2b00.
pub const MIN_ACTIVE_VALIDATORS: u64 = VALIDATOR_MAINTENANCE_MIN_ACTIVE;
/// `start ≥ inclusion + NOTICE_BLOCKS`. Id 0x2b01.
pub const NOTICE_BLOCKS: u64 = 10_000;
/// `end − start ≤ MAX_WINDOW_BLOCKS`. Id 0x2b02.
pub const MAX_WINDOW_BLOCKS: u64 = 1_200;
/// A cancel is accepted while `inclusion + CANCEL_CUTOFF_BLOCKS ≤ start`. Id 0x2b03.
pub const CANCEL_CUTOFF_BLOCKS: u64 = 100;
/// `start ≥ last_end + COOLDOWN_BLOCKS`. Id 0x2b04.
pub const COOLDOWN_BLOCKS: u64 = 10_000;
/// The `−1` in `capacity = n − quorum − 1`: one unexpected fault. Id 0x2b05.
pub const RESERVED_FAULT_SLOTS: u64 = 1;

/// The four profile values a test may shorten. The minimum (7) and the
/// reserved fault slot (1) are never overridden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// Advance notice, in blocks.
    pub notice: u64,
    /// Maximum window length, in blocks.
    pub max_window: u64,
    /// Cancellation cutoff before `start`, in blocks.
    pub cancel_cutoff: u64,
    /// Cooldown after a window's end, in blocks.
    pub cooldown: u64,
}

impl Profile {
    /// The ratified values.
    pub const RATIFIED: Profile = Profile {
        notice: NOTICE_BLOCKS,
        max_window: MAX_WINDOW_BLOCKS,
        cancel_cutoff: CANCEL_CUTOFF_BLOCKS,
        cooldown: COOLDOWN_BLOCKS,
    };

    /// The profile a chain runs: the ratified one, unless a test built its
    /// parameters in memory with `validator_maintenance_test_limits`, which
    /// every genesis document load refuses.
    pub fn of(params: &ChainParams) -> Profile {
        match params.validator_maintenance_test_limits {
            Some((notice, max_window, cancel_cutoff, cooldown)) => Profile {
                notice,
                max_window,
                cancel_cutoff,
                cooldown,
            },
            None => Profile::RATIFIED,
        }
    }
}

/// Whether the maintenance gate is open at `height`.
pub fn gate_open(params: &ChainParams, height: BlockHeight) -> bool {
    matches!(params.validator_maintenance_enabled_from_height, Some(g) if height >= g)
}

/// Signatures needed from a set of `n`: `⌊2n/3⌋ + 1`, the least count strictly
/// above two-thirds of `n`. That characterization is the one the certified-
/// finality crate pins for its own `quorum` for every `n` (its test
/// `quorum_is_the_least_count_strictly_above_two_thirds_for_every_n`), and the
/// BFT engine's `two_thirds_threshold` is the same expression; this crate's
/// tests pin it here for every `n ≤ 65,535`, so the functions agree without
/// this crate depending on that one.
pub fn quorum(n: u64) -> u64 {
    (u128::from(n) * 2 / 3 + 1) as u64
}

/// Planned-absence capacity: `n − quorum(n) − 1`, saturating at 0.
pub fn capacity(n: u64) -> u64 {
    n.saturating_sub(quorum(n).saturating_add(RESERVED_FAULT_SLOTS))
}

// ── rows ────────────────────────────────────────────────────────────────────

/// A point reader over some state: a view, the committed database, or a branch
/// layer. Maintenance never scans; it reads its rows by key.
pub type RowReader<'a> = dyn Fn(&[u8]) -> Result<Option<Vec<u8>>> + 'a;

/// The prefix every maintenance row shares. Disjoint from `acct` and `vset/`.
pub const ROW_PREFIX: &[u8] = b"vmnt/";
const WINDOW_PREFIX: &[u8] = b"vmnt/w/";
const NEXT_SEQUENCE_PREFIX: &[u8] = b"vmnt/n/";
const LAST_END_PREFIX: &[u8] = b"vmnt/e/";

fn key(prefix: &[u8], address: &Address) -> Vec<u8> {
    let mut k = Vec::with_capacity(prefix.len() + 20);
    k.extend_from_slice(prefix);
    k.extend_from_slice(address.as_bytes());
    k
}

/// `vmnt/w/` ‖ address.
pub fn window_key(address: &Address) -> Vec<u8> {
    key(WINDOW_PREFIX, address)
}

/// `vmnt/n/` ‖ address.
pub fn next_sequence_key(address: &Address) -> Vec<u8> {
    key(NEXT_SEQUENCE_PREFIX, address)
}

/// `vmnt/e/` ‖ address.
pub fn last_end_key(address: &Address) -> Vec<u8> {
    key(LAST_END_PREFIX, address)
}

/// A validator's current or most recent non-cancelled window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowRow {
    /// The schedule's sequence.
    pub sequence: u64,
    /// First height of the window.
    pub start: u64,
    /// First height after the window.
    pub end: u64,
    /// The schedule's reason code.
    pub reason: u16,
    /// The height of the block that admitted it.
    pub admitted_at: u64,
}

impl WindowRow {
    /// Row magic.
    pub const MAGIC: [u8; 4] = *b"SVMW";
    /// Row schema.
    pub const SCHEMA: u16 = 1;
    /// Encoded length.
    pub const LEN: usize = 4 + 2 + 8 + 8 + 8 + 2 + 8; // 40

    /// The fixed 40-byte encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&Self::MAGIC);
        w.u16(Self::SCHEMA);
        w.u64(self.sequence);
        w.u64(self.start);
        w.u64(self.end);
        w.u16(self.reason);
        w.u64(self.admitted_at);
        w.into_bytes()
    }

    /// Exact decode; anything else is corruption.
    pub fn decode_exact(bytes: &[u8]) -> std::result::Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.read_array::<4>("WindowRow.magic")? != Self::MAGIC {
            return Err(DecodeError::BadTag { ctx: "WindowRow" });
        }
        let schema = r.read_u16("WindowRow.schema")?;
        if schema != Self::SCHEMA {
            return Err(DecodeError::BadFixedScalar {
                ctx: "WindowRow.schema",
                value: u64::from(schema),
            });
        }
        let row = Self {
            sequence: r.read_u64("WindowRow.sequence")?,
            start: r.read_u64("WindowRow.start")?,
            end: r.read_u64("WindowRow.end")?,
            reason: r.read_u16("WindowRow.reason")?,
            admitted_at: r.read_u64("WindowRow.admitted_at")?,
        };
        r.finish("WindowRow")?;
        if row.start == 0 || row.end <= row.start {
            return Err(DecodeError::BadValue {
                ctx: "WindowRow.window",
            });
        }
        Ok(row)
    }

    /// Whether the window is in force at `height`: `start ≤ height < end`.
    pub fn in_force(&self, height: BlockHeight) -> bool {
        self.start <= height && height < self.end
    }
}

/// A `u64` row: `magic[4] · u16 1 · value u64` (14 bytes).
fn encode_u64_row(magic: [u8; 4], value: u64) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(&magic);
    w.u16(1);
    w.u64(value);
    w.into_bytes()
}

fn decode_u64_row(
    magic: [u8; 4],
    ctx: &'static str,
    bytes: &[u8],
) -> std::result::Result<u64, DecodeError> {
    let mut r = Reader::new(bytes);
    if r.read_array::<4>(ctx)? != magic {
        return Err(DecodeError::BadTag { ctx });
    }
    let schema = r.read_u16(ctx)?;
    if schema != 1 {
        return Err(DecodeError::BadFixedScalar {
            ctx,
            value: u64::from(schema),
        });
    }
    let v = r.read_u64(ctx)?;
    r.finish(ctx)?;
    Ok(v)
}

/// `vmnt/n/` row magic.
pub const NEXT_SEQUENCE_MAGIC: [u8; 4] = *b"SVMN";
/// `vmnt/e/` row magic.
pub const LAST_END_MAGIC: [u8; 4] = *b"SVME";
/// Encoded length of the two `u64` rows.
pub const U64_ROW_LEN: usize = 4 + 2 + 8; // 14

/// Encode a next-sequence row.
pub fn encode_next_sequence(next: u64) -> Vec<u8> {
    encode_u64_row(NEXT_SEQUENCE_MAGIC, next)
}

/// Encode a last-end row.
pub fn encode_last_end(last_end: u64) -> Vec<u8> {
    encode_u64_row(LAST_END_MAGIC, last_end)
}

fn corrupt(what: &str, address: &Address, e: DecodeError) -> StateError {
    StateError::ValidatorMaintenanceStateCorrupt(format!(
        "the {what} row of validator {} does not decode ({e:?}); proposer selection and \
         maintenance admission stop rather than read it as absent",
        hex::encode(address.as_bytes())
    ))
}

/// Read `address`'s window row through `get` (any state: a view, the
/// committed database, a branch layer).
pub fn read_window(get: &RowReader<'_>, address: &Address) -> Result<Option<WindowRow>> {
    match get(&window_key(address))? {
        None => Ok(None),
        Some(b) => WindowRow::decode_exact(&b)
            .map(Some)
            .map_err(|e| corrupt("window", address, e)),
    }
}

fn read_next_sequence(get: &RowReader<'_>, address: &Address) -> Result<u64> {
    match get(&next_sequence_key(address))? {
        None => Ok(0),
        Some(b) => decode_u64_row(NEXT_SEQUENCE_MAGIC, "NextSequenceRow", &b)
            .map_err(|e| corrupt("next-sequence", address, e)),
    }
}

fn read_last_end(get: &RowReader<'_>, address: &Address) -> Result<Option<u64>> {
    match get(&last_end_key(address))? {
        None => Ok(None),
        Some(b) => decode_u64_row(LAST_END_MAGIC, "LastEndRow", &b)
            .map(Some)
            .map_err(|e| corrupt("last-end", address, e)),
    }
}

// ── proposer eligibility ────────────────────────────────────────────────────

/// The proposer-eligible validators at `height`, in `set`'s canonical order.
///
/// `set` is the governing set `S(h)` and `get` reads the post-state of the
/// block's parent on that block's own branch. Below the gate, and wherever the
/// windows in force cannot be honoured (a set below seven, or more windows than
/// `capacity(|S|)`; unreachable while membership is static), the result is
/// `set` itself: exactly today's rule. The output is a filter of `set`, never a
/// reordering, and it is never empty for a non-empty `set`:
/// `|eligible| ≥ n − capacity(n) = quorum(n) + 1`.
pub fn eligible_set(
    height: BlockHeight,
    set: &[[u8; 32]],
    params: &ChainParams,
    get: &RowReader<'_>,
) -> Result<Vec<[u8; 32]>> {
    if !gate_open(params, height) {
        return Ok(set.to_vec());
    }
    let n = set.len() as u64;
    if n < MIN_ACTIVE_VALIDATORS {
        return Ok(set.to_vec());
    }
    let mut eligible = Vec::with_capacity(set.len());
    let mut in_force = 0u64;
    for v in set {
        match read_window(get, &Address::from_public_key(v))? {
            Some(w) if w.in_force(height) => in_force += 1,
            _ => eligible.push(*v),
        }
    }
    if in_force > capacity(n) {
        return Ok(set.to_vec());
    }
    Ok(eligible)
}

/// How many heights past the head a proposer PROJECTED from the head state is
/// exact: `min(notice, cancel_cutoff)`, which is 100 under
/// the ratified profile.
///
/// A projection reads the head's post-state. It is not the consensus-verified
/// proposer of a block: that is the key the block's header names, checked by
/// header validation against the block's OWN parent state. The two agree for
/// every height in `head + 1 ..= head + projection_horizon(params)`, because no
/// block after the head can change `eligible(h)` for those heights:
///
/// * a schedule takes effect no sooner than `notice` blocks after inclusion;
/// * a cancel is included at least `cancel_cutoff` blocks before its window
///   starts;
/// * a pruning overwrite only removes a window that has already ended;
/// * membership is static (protocol v1's genesis list; the dormant dynamic
///   membership wiring refuses this gate), and the gate and the profile are
///   fixed by the chain parameters.
///
/// The projection assumes the head's chain stays canonical over the window: a
/// reorg below the head, or any future membership or stake rule that takes
/// effect inside the window, voids it. Past `head + horizon` a projection is
/// a forecast only.
pub fn projection_horizon(params: &ChainParams) -> u64 {
    let p = Profile::of(params);
    p.notice.min(p.cancel_cutoff)
}

/// What a block header's proposer is checked against. Built only here, so
/// every header check goes through the maintenance rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposerCheck {
    rule: Rule,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Rule {
    /// `proposer = eligible[h mod |eligible|]`.
    RoundRobin(Vec<[u8; 32]>),
    /// The parent state is not available at this check: the proposer must be
    /// a member of the set; the exact check runs where the parent state is.
    MemberOf(Vec<[u8; 32]>),
}

impl ProposerCheck {
    /// The exact check: round robin over [`eligible_set`] from the parent state.
    pub fn at_parent_state(
        height: BlockHeight,
        set: &[[u8; 32]],
        params: &ChainParams,
        get: &RowReader<'_>,
    ) -> Result<Self> {
        Ok(Self {
            rule: Rule::RoundRobin(eligible_set(height, set, params, get)?),
        })
    }

    /// A check made where the block's parent state does not exist yet: a
    /// side-branch arrival, or the branch walk before reconstruction. Below the
    /// gate it IS the exact check (round robin over `set`, exactly as before).
    /// From the gate it requires membership of `set` only; such a block is
    /// never executed or adopted until the branch switch has checked it
    /// exactly on its own reconstructed parent.
    pub fn without_parent_state(
        height: BlockHeight,
        set: &[[u8; 32]],
        params: &ChainParams,
    ) -> Self {
        let rule = if gate_open(params, height) {
            Rule::MemberOf(set.to_vec())
        } else {
            Rule::RoundRobin(set.to_vec())
        };
        Self { rule }
    }

    /// Below the gate, or for a static check: round robin over `set`.
    pub fn round_robin_over(set: &[[u8; 32]]) -> Self {
        Self {
            rule: Rule::RoundRobin(set.to_vec()),
        }
    }

    /// Whether this check is exact (round robin over a known eligible set).
    pub fn is_exact(&self) -> bool {
        matches!(self.rule, Rule::RoundRobin(_))
    }

    /// The expected proposer of `height`, for an exact check.
    pub fn expected(&self, height: BlockHeight) -> std::result::Result<Option<[u8; 32]>, String> {
        match &self.rule {
            Rule::RoundRobin(eligible) => round_robin_proposer(height, eligible)
                .map(Some)
                .map_err(|e| e.to_string()),
            Rule::MemberOf(_) => Ok(None),
        }
    }

    /// Check `proposer` for `height`. The messages for the exact rule are the
    /// ones header validation has always produced.
    pub fn check(&self, height: BlockHeight, proposer: &[u8; 32]) -> Result<()> {
        match &self.rule {
            Rule::RoundRobin(eligible) => {
                let expected = round_robin_proposer(height, eligible)
                    .map_err(|e| StateError::BlockValidation(format!("no proposer: {e}")))?;
                if *proposer != expected {
                    return Err(StateError::BlockValidation(format!(
                        "Invalid proposer for height {height}: expected {expected:?}"
                    )));
                }
                Ok(())
            }
            Rule::MemberOf(set) => {
                check_validator_set(set)
                    .map_err(|e| StateError::BlockValidation(format!("no proposer: {e}")))?;
                if !set.contains(proposer) {
                    return Err(StateError::BlockValidation(format!(
                        "Invalid proposer for height {height}: {proposer:?} is not in the validator set"
                    )));
                }
                Ok(())
            }
        }
    }
}

// ── admission ───────────────────────────────────────────────────────────────

/// Why an included maintenance operation failed (a receipt, not an invalid
/// block). The fee is charged and the nonce advances; no row is written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MaintenanceRefusal {
    /// M2/C2.
    #[error("WrongChain: the payload names chain {payload}, the transaction chain {tx}")]
    WrongChain { payload: u64, tx: u64 },
    /// M3/C3.
    #[error("NotSender: the payload names a validator other than the transaction sender")]
    NotSender,
    /// M4/C4.
    #[error("NotAValidator: the sender is not a member of the governing validator set")]
    NotAValidator,
    /// M4/C4, two members derive the same address.
    #[error(
        "AmbiguousValidatorAddress: two members of the validator set derive the sender's address"
    )]
    AmbiguousValidatorAddress,
    /// M5: the deterministic refusal below seven.
    #[error(
        "BelowMinimumValidatorSet: the validator set has {n} members; maintenance needs at least 7"
    )]
    BelowMinimumValidatorSet { n: u64 },
    /// M6, `sequence < next`.
    #[error("StaleSequence: expected sequence {expected}, got {got}")]
    StaleSequence { expected: u64, got: u64 },
    /// M6, `sequence > next`.
    #[error("FutureSequence: expected sequence {expected}, got {got}")]
    FutureSequence { expected: u64, got: u64 },
    /// M6, the sequence cannot advance.
    #[error("SequenceExhausted: the validator's maintenance sequence cannot advance")]
    SequenceExhausted,
    /// M7.
    #[error("InsufficientNotice: start {start} is before the earliest permitted start {earliest}")]
    InsufficientNotice { start: u64, earliest: u64 },
    /// M7, `h + notice` overflows.
    #[error("HeightOverflow: the notice period from height {height} overflows")]
    HeightOverflow { height: u64 },
    /// M8.
    #[error("WindowTooLong: the window is {len} blocks; the maximum is {max}")]
    WindowTooLong { len: u64, max: u64 },
    /// M9.
    #[error("OutstandingWindow: the validator's window ending at {end} is pending or in force")]
    OutstandingWindow { end: u64 },
    /// M10.
    #[error("CooldownNotElapsed: start {start} is before the end of the cooldown after the prior window ({earliest})")]
    CooldownNotElapsed { start: u64, earliest: u64 },
    /// M11.
    #[error(
        "CapacityExceeded: {count} windows would be in force at height {at}; the capacity is {cap}"
    )]
    CapacityExceeded { at: u64, count: u64, cap: u64 },
    /// C5, no window.
    #[error("NoSuchWindow: the validator has no window to cancel")]
    NoSuchWindow,
    /// C5, a different window.
    #[error("WindowMismatch: the stored window is sequence {sequence} from {start}")]
    WindowMismatch { sequence: u64, start: u64 },
    /// C6.
    #[error("PastCancelCutoff: a cancel must be included at or before height {latest}")]
    PastCancelCutoff { latest: u64 },
}

/// A decoded maintenance operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoded {
    /// Operation 11.
    Schedule(ValidatorMaintenanceV1),
    /// Operation 12.
    Cancel(ValidatorMaintenanceCancelV1),
}

/// M0/C0 and M1/C1: refuse below the gate (the block is invalid) and decode
/// exactly (an undecodable payload makes the block invalid). Runs before any
/// state is touched, the fee included.
pub fn decode_operation(
    params: &ChainParams,
    height: BlockHeight,
    staking: &StakingTxData,
) -> Result<Decoded> {
    if !gate_open(params, height) {
        return Err(StateError::ValidatorMaintenanceNotActivated);
    }
    match staking.operation {
        StakingOperation::ScheduleMaintenance => {
            ValidatorMaintenanceV1::decode_exact(&staking.data)
                .map(Decoded::Schedule)
                .map_err(|e| {
                    StateError::BlockValidation(format!("Invalid maintenance schedule data: {e:?}"))
                })
        }
        StakingOperation::CancelMaintenance => {
            ValidatorMaintenanceCancelV1::decode_exact(&staking.data)
                .map(Decoded::Cancel)
                .map_err(|e| {
                    StateError::BlockValidation(format!("Invalid maintenance cancel data: {e:?}"))
                })
        }
        other => Err(StateError::InvalidOperation(format!(
            "{other:?} is not a maintenance operation"
        ))),
    }
}

/// The planned-maintenance operation `tx` carries, if any: staking operation
/// 11 or 12. The one classifier block validation and mempool admission share.
pub fn maintenance_op_of(tx: &SignedTransaction) -> Option<StakingOperation> {
    match &tx.inner {
        TxInner::V2(v2) => match &v2.payload {
            TxPayload::Staking(s) if s.operation.is_maintenance() => Some(s.operation),
            _ => None,
        },
        TxInner::Legacy(_) => None,
    }
}

/// Dormant refusal in block validation: below
/// the gate, a block carrying staking operation 11 or 12 is invalid.
/// Authoritative, checked in `BlockExecutor::validate_block` before anything
/// executes, so import, the pre-unwind branch walk and the branch switch all
/// refuse it. [`decode_operation`] refuses the same operations below the gate
/// as the executor backstop, and mempool admission refuses them first.
pub fn check_block_maintenance_ops(
    params: &ChainParams,
    height: BlockHeight,
    txs: &[SignedTransaction],
) -> std::result::Result<(), String> {
    if gate_open(params, height) {
        return Ok(());
    }
    match txs.iter().position(|t| maintenance_op_of(t).is_some()) {
        Some(i) => Err(format!(
            "planned-maintenance operation below its activation height: transaction {i} at \
             height {height}"
        )),
        None => Ok(()),
    }
}

/// M2–M4 / C2–C4: the payload's chain and validator, and the member of `set`
/// it names.
fn resolve_member(
    payload_chain: u64,
    payload_address: &[u8; 20],
    chain_id: u64,
    sender: &Address,
    set: &[[u8; 32]],
) -> std::result::Result<(), MaintenanceRefusal> {
    if payload_chain != chain_id {
        return Err(MaintenanceRefusal::WrongChain {
            payload: payload_chain,
            tx: chain_id,
        });
    }
    if payload_address != sender.as_bytes() {
        return Err(MaintenanceRefusal::NotSender);
    }
    match set
        .iter()
        .filter(|v| Address::from_public_key(v) == *sender)
        .count()
    {
        0 => Err(MaintenanceRefusal::NotAValidator),
        1 => Ok(()),
        _ => Err(MaintenanceRefusal::AmbiguousValidatorAddress),
    }
}

/// M11: the most windows in force at any height of `[start, end)`, counting
/// the new one, over `others` (every other member's window).
pub fn peak_concurrency(start: u64, end: u64, others: &[WindowRow]) -> (u64, u64) {
    let mut points = vec![start];
    points.extend(
        others
            .iter()
            .map(|a| a.start)
            .filter(|&s| start < s && s < end),
    );
    let mut best = (start, 0u64);
    for p in points {
        let c = 1 + others.iter().filter(|a| a.in_force(p)).count() as u64;
        if c > best.1 {
            best = (p, c);
        }
    }
    best
}

/// Apply a decoded maintenance operation that passed [`decode_operation`].
/// The caller has charged the fee and advanced the nonce. `Ok(Err(_))` is a
/// semantic refusal: nothing was written.
pub fn apply(
    view: &mut ExecutionView<'_, '_>,
    params: &ChainParams,
    chain_id: u64,
    sender: &Address,
    set: &[[u8; 32]],
    height: BlockHeight,
    op: Decoded,
) -> Result<std::result::Result<(), MaintenanceRefusal>> {
    let profile = Profile::of(params);
    match op {
        Decoded::Schedule(p) => {
            if let Err(r) = resolve_member(p.chain_id, &p.validator_address, chain_id, sender, set)
            {
                return Ok(Err(r));
            }
            let n = set.len() as u64;
            if n < MIN_ACTIVE_VALIDATORS {
                return Ok(Err(MaintenanceRefusal::BelowMinimumValidatorSet { n }));
            }
            let (window, next, last_end, others) = {
                let get = |k: &[u8]| -> Result<Option<Vec<u8>>> { Ok(view.get(cf::STATE, k)?) };
                let window = read_window(&get, sender)?;
                let next = read_next_sequence(&get, sender)?;
                let last_end = read_last_end(&get, sender)?;
                let mut others = Vec::new();
                for v in set {
                    let a = Address::from_public_key(v);
                    if a == *sender {
                        continue;
                    }
                    if let Some(w) = read_window(&get, &a)? {
                        others.push(w);
                    }
                }
                (window, next, last_end, others)
            };
            // M6.
            if p.sequence < next {
                return Ok(Err(MaintenanceRefusal::StaleSequence {
                    expected: next,
                    got: p.sequence,
                }));
            }
            if p.sequence > next {
                return Ok(Err(MaintenanceRefusal::FutureSequence {
                    expected: next,
                    got: p.sequence,
                }));
            }
            let Some(next_after) = p.sequence.checked_add(1) else {
                return Ok(Err(MaintenanceRefusal::SequenceExhausted));
            };
            // M7.
            let Some(earliest) = height.checked_add(profile.notice) else {
                return Ok(Err(MaintenanceRefusal::HeightOverflow { height }));
            };
            if p.start_height < earliest {
                return Ok(Err(MaintenanceRefusal::InsufficientNotice {
                    start: p.start_height,
                    earliest,
                }));
            }
            // M8 (`end > start` holds from decoding).
            let len = p.end_height - p.start_height;
            if len > profile.max_window {
                return Ok(Err(MaintenanceRefusal::WindowTooLong {
                    len,
                    max: profile.max_window,
                }));
            }
            // M9.
            if let Some(w) = window {
                if height < w.end {
                    return Ok(Err(MaintenanceRefusal::OutstandingWindow { end: w.end }));
                }
            }
            // M10.
            let prior_end = window.map(|w| w.end).or(last_end);
            if let Some(prior_end) = prior_end {
                let earliest = prior_end.checked_add(profile.cooldown);
                if earliest.is_none_or(|e| p.start_height < e) {
                    return Ok(Err(MaintenanceRefusal::CooldownNotElapsed {
                        start: p.start_height,
                        earliest: earliest.unwrap_or(u64::MAX),
                    }));
                }
            }
            // M11.
            let cap = capacity(n);
            let (at, count) = peak_concurrency(p.start_height, p.end_height, &others);
            if count > cap {
                return Ok(Err(MaintenanceRefusal::CapacityExceeded { at, count, cap }));
            }
            // Effects, after every check.
            if let Some(w) = window {
                view.put(cf::STATE, &last_end_key(sender), &encode_last_end(w.end))?;
            }
            let row = WindowRow {
                sequence: p.sequence,
                start: p.start_height,
                end: p.end_height,
                reason: p.reason,
                admitted_at: height,
            };
            view.put(cf::STATE, &window_key(sender), &row.encode())?;
            view.put(
                cf::STATE,
                &next_sequence_key(sender),
                &encode_next_sequence(next_after),
            )?;
            Ok(Ok(()))
        }
        Decoded::Cancel(c) => {
            if let Err(r) = resolve_member(c.chain_id, &c.validator_address, chain_id, sender, set)
            {
                return Ok(Err(r));
            }
            let window = {
                let get = |k: &[u8]| -> Result<Option<Vec<u8>>> { Ok(view.get(cf::STATE, k)?) };
                read_window(&get, sender)?
            };
            // C5.
            let Some(w) = window else {
                return Ok(Err(MaintenanceRefusal::NoSuchWindow));
            };
            if w.sequence != c.target_sequence || w.start != c.target_start_height {
                return Ok(Err(MaintenanceRefusal::WindowMismatch {
                    sequence: w.sequence,
                    start: w.start,
                }));
            }
            // C6: `h + cutoff ≤ start`.
            let latest = w.start.saturating_sub(profile.cancel_cutoff);
            if height
                .checked_add(profile.cancel_cutoff)
                .is_none_or(|x| x > w.start)
            {
                return Ok(Err(MaintenanceRefusal::PastCancelCutoff { latest }));
            }
            view.delete(cf::STATE, &window_key(sender))?;
            Ok(Ok(()))
        }
    }
}

/// Startup refusal: while the gate is unset, a database holding any
/// maintenance row is refused. Such rows can only come from a chain or binary
/// with the gate set; ignoring them would silently change the proposer
/// schedule once the gate opened.
pub fn refuse_rows_while_dormant(
    params: &ChainParams,
    db: &sumchain_storage::Database,
) -> Result<()> {
    if params.validator_maintenance_enabled_from_height.is_some() {
        return Ok(());
    }
    if let Some(entry) = db.iter_checked_from(cf::STATE, Some(ROW_PREFIX))?.next() {
        let (k, _) = entry?;
        if k.starts_with(ROW_PREFIX) {
            return Err(StateError::ValidatorMaintenanceStateCorrupt(format!(
                "this database holds planned-maintenance state (key {}), but \
                 validator_maintenance_enabled_from_height is unset; this node will neither \
                 adopt nor ignore it",
                hex::encode(&k)
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_matches_the_ratified_table() {
        for (n, q, cap) in [
            (5u64, 4u64, 0u64),
            (6, 5, 0),
            (7, 5, 1),
            (8, 6, 1),
            (9, 7, 1),
            (10, 7, 2),
            (11, 8, 2),
            (12, 9, 2),
            (13, 9, 3),
        ] {
            assert_eq!(quorum(n), q, "n = {n}");
            assert_eq!(capacity(n), cap, "n = {n}");
        }
        assert_eq!(capacity(0), 0);
        assert_eq!(capacity(1), 0);
    }

    #[test]
    fn rows_have_the_adopted_sizes_and_round_trip() {
        let w = WindowRow {
            sequence: 3,
            start: 20_000,
            end: 21_200,
            reason: 1,
            admitted_at: 9_000,
        };
        let b = w.encode();
        assert_eq!(b.len(), WindowRow::LEN);
        assert_eq!(WindowRow::LEN, 40);
        assert_eq!(WindowRow::decode_exact(&b).unwrap(), w);
        assert_eq!(encode_next_sequence(4).len(), U64_ROW_LEN);
        assert_eq!(encode_last_end(21_200).len(), 14);
        assert_eq!(
            decode_u64_row(NEXT_SEQUENCE_MAGIC, "n", &encode_next_sequence(4)).unwrap(),
            4
        );
        assert!(decode_u64_row(LAST_END_MAGIC, "e", &encode_next_sequence(4)).is_err());
        let mut long = b.clone();
        long.push(0);
        assert!(WindowRow::decode_exact(&long).is_err());
        assert!(WindowRow::decode_exact(&b[..39]).is_err());
    }

    #[test]
    fn keys_are_disjoint_from_accounts_and_validator_sets() {
        let a = Address::new([0x41; 20]);
        for k in [window_key(&a), next_sequence_key(&a), last_end_key(&a)] {
            assert!(k.starts_with(ROW_PREFIX));
            assert!(!k.starts_with(b"acct"));
            assert!(!k.starts_with(b"vset/"));
            assert_eq!(k.len(), 7 + 20);
        }
    }

    #[test]
    fn peak_concurrency_counts_at_window_starts() {
        let w = |start, end| WindowRow {
            sequence: 0,
            start,
            end,
            reason: 0,
            admitted_at: 0,
        };
        // Two windows that each overlap the new one but not each other.
        let others = [w(100, 200), w(300, 400)];
        assert_eq!(peak_concurrency(150, 350, &others).1, 2);
        // Touching windows do not overlap.
        assert_eq!(peak_concurrency(200, 300, &others).1, 1);
        // Both overlap each other and the new one.
        let others = [w(100, 400), w(150, 450)];
        assert_eq!(peak_concurrency(200, 300, &others).1, 3);
    }
}
