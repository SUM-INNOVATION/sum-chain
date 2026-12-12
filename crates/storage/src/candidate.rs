//! Candidate execution as a typestate: execute, accept, then — and only then —
//! publish.
//!
//! The overlay makes a candidate branch abandonable. It does not, by itself,
//! make acceptance mandatory: anything holding the overlay could convert it into
//! a batch whenever it liked. That is the failure this module removes.
//!
//! ```text
//! CandidateExecution  --view()-->  ExecutionView   (execute here)
//!         |
//!    finish_execution(computed_root)     <- binds execution's own accumulator
//!         |
//!   ExecutedCandidate
//!         |
//!    accept_produced(&block) | accept_imported(&block)
//!         |
//!         +-- Err  -> the candidate is CONSUMED and dropped: rollback
//!         |
//!         +-- Ok   -> AcceptedCandidate --publish(transition)--> committed
//! ```
//!
//! [`ApplicationOverlay::into_batch`] is crate-private, so [`AcceptedCandidate`]
//! is the only way to reach a publishable batch from outside this crate. An
//! UNACCEPTED candidate cannot publish: there is no expression that produces a
//! batch from one, so the ordering is carried by the types rather than by a
//! comment asking callers to remember.
//!
//! Acceptance takes `self` by value. A rejection therefore does not merely
//! refuse publication: it destroys the candidate, and since the overlay never
//! wrote anything, that is a complete rollback with nothing to undo.
//!
//! Execution helpers receive `&mut ExecutionView` and never the candidate, so
//! nothing reachable from execution can accept or publish.
//!
//! # Acceptance cannot be handed a root
//!
//! An earlier version exposed `verify(computed, expected)` taking two
//! caller-supplied hashes, so `verify(h, h)` succeeded. Replacing it with a
//! single `computed` parameter was not enough either: a caller could still pass
//! `block.header.state_root` and manufacture acceptance without using
//! execution's result at all.
//!
//! So the accumulator is BOUND rather than supplied.
//! [`CandidateExecution::finish_execution`] is the only exit from execution and
//! carries the computed root into [`ExecutedCandidate`]; the acceptance methods
//! take only `&Block`. There is no `Hash` parameter for a caller to fill in.
//!
use sumchain_primitives::{Block, BlockHeight, Hash, Receipt};

use crate::db::{cf, Database, WriteBatch};
use crate::exec_view::ExecutionView;
use crate::overlay::ApplicationOverlay;
use crate::{Result, StorageError};

/// Stage removal of the rows [`AcceptedCandidate::publish`] derived from a block
/// that is being ABANDONED, for the rows where abandonment is not enough.
///
/// The inverse of publication's index writes, and it lives here so the two
/// cannot drift: a family added to `publish` and not to this is a row that
/// survives its own branch.
///
/// Published rows divide in two, and only one half belongs here.
///
/// * **Branch-safe, and deliberately KEPT.** `BLOCKS[block_hash]` and
///   `TRANSACTIONS[tx_hash]` are keyed by the hash of their own contents, so an
///   abandoned branch's rows cannot shadow the adopted branch's. Keeping them is
///   what lets a node reorg BACK: an ancestor walk reads parents out of
///   `BLOCKS`, and a branch deleted on abandonment can never be re-adopted.
///   Journals are not here either — the unwind that consumes them deletes them.
///
/// * **Branch-unsafe, and removed.** `BLOCK_HEIGHT[height]` is keyed by height
///   alone, so leaving it would point the canonical height index at an abandoned
///   block — including at heights a shorter adopted branch never republishes.
///   `RECEIPTS[tx_hash]` is keyed by the transaction hash, but its CONTENTS
///   (status, fee) are branch-specific. The two address indexes are keyed by
///   `(address, height, tx_index)` with no branch identity at all, so a stale row
///   is indistinguishable from a canonical one.
///
/// Takes a borrowed batch: the caller puts this, the state restore and the head
/// reset in one atomic write, which is what gives an interrupted unwind a single
/// resting state.
pub fn stage_deindex(batch: &mut WriteBatch<'_>, block: &Block) -> Result<()> {
    let height = block.height();
    batch.delete(cf::BLOCK_HEIGHT, &height.to_be_bytes())?;
    for (tx_index, tx) in block.transactions.iter().enumerate() {
        let tx_index = u32::try_from(tx_index)
            .map_err(|_| StorageError::InvalidData("transaction index exceeds u32".to_string()))?;
        batch.delete(cf::RECEIPTS, tx.hash().as_bytes())?;
        batch.delete(
            cf::TX_BY_SENDER,
            &crate::schema::TxIndexStore::sender_key(&tx.sender(), height, tx_index),
        )?;
        if let Some(recipient) = tx.recipient() {
            batch.delete(
                cf::TX_BY_RECIPIENT,
                &crate::schema::TxIndexStore::recipient_key(&recipient, height, tx_index),
            )?;
        }
    }
    Ok(())
}

/// Stage every canonical record [`AcceptedCandidate::publish`] writes for one
/// block — block by hash and by height, transactions, address indexes,
/// receipts, the four legacy journals, the generic application journal, the
/// format watermark and the head pointer — into `overlay`.
///
/// One function for both publication paths, so a single-block publish and a
/// branch adoption cannot disagree about what a published block consists of.
fn stage_publication(
    overlay: &mut ApplicationOverlay<'_>,
    block: &Block,
    receipts: &[Receipt],
    journals: &BlockJournals,
    application_journal_bytes: &[u8],
) -> Result<()> {
    let block_hash = block.hash();
    let height = block.height();

    overlay.put(cf::BLOCKS, block_hash.as_bytes(), &block.to_bytes())?;
    overlay.put(
        cf::BLOCK_HEIGHT,
        &height.to_be_bytes(),
        block_hash.as_bytes(),
    )?;

    for (tx_index, tx) in block.transactions.iter().enumerate() {
        let tx_index = u32::try_from(tx_index)
            .map_err(|_| StorageError::InvalidData("transaction index exceeds u32".to_string()))?;
        let tx_hash = tx.hash();
        overlay.put(cf::TRANSACTIONS, tx_hash.as_bytes(), &tx.to_bytes())?;
        overlay.put(
            cf::TX_BY_SENDER,
            &crate::schema::TxIndexStore::sender_key(&tx.sender(), height, tx_index),
            tx_hash.as_bytes(),
        )?;
        // Conditional, matching `index_transaction`'s own `if let Some`.
        if let Some(recipient) = tx.recipient() {
            overlay.put(
                cf::TX_BY_RECIPIENT,
                &crate::schema::TxIndexStore::recipient_key(&recipient, height, tx_index),
                tx_hash.as_bytes(),
            )?;
        }
    }

    // `Receipt::to_bytes`, the same call `ReceiptStore::put` makes.
    // Re-deriving the encoding would duplicate the contract and let the two
    // drift apart silently.
    for receipt in receipts {
        overlay.put(
            cf::RECEIPTS,
            receipt.tx_hash.as_bytes(),
            &receipt.to_bytes(),
        )?;
    }

    let jkey = crate::schema::journal_key(height, &block_hash);
    for (cf_name, record) in [
        (cf::STATE_DIFFS, &journals.account),
        (cf::CONTRACT_STATE_DIFFS, &journals.contract),
    ] {
        if let JournalRecord::Recorded(bytes) = record {
            overlay.put(cf_name, &jkey, bytes)?;
        }
    }
    // The compute-pool and beacon records are sealed with the identity of
    // the block they undo (#253), here because this is the first point at
    // which the block hash is final. Readers open them against the block
    // they were asked to revert and refuse any other.
    for (cf_name, family, record) in [
        (
            cf::COMPUTE_POOL_STATE_DIFFS,
            crate::subsystem_journal::Family::ComputePool,
            &journals.compute_pool,
        ),
        (
            cf::BEACON_STATE_DIFFS,
            crate::subsystem_journal::Family::Beacon,
            &journals.beacon,
        ),
    ] {
        if let JournalRecord::Recorded(payload) = record {
            let sealed = crate::subsystem_journal::seal(family, height, &block_hash, payload)
                .map_err(|e| StorageError::InvalidData(e.to_string()))?;
            overlay.put(cf_name, &jkey, &sealed)?;
        }
    }

    // The generic journal is staged like everything else, so its bytes are
    // charged against the SAME ceiling as execution's writes and the block's
    // derived records. A block cannot buy unbounded undo data for free: if
    // the journal does not fit, `stage` refuses here, `publish` returns the
    // error, and `into_batch` below is never reached — so nothing canonical
    // moves.
    //
    // Unconditional, including for a block that wrote nothing. An empty
    // journal is the positive statement "this block touched no application
    // row"; a MISSING row cannot be told apart from a block published by a
    // binary that wrote no journal at all.
    overlay.put(cf::APPLICATION_JOURNAL, &jkey, application_journal_bytes)?;

    // The record format watermark, stamped in the SAME batch as the block.
    //
    // The scan over the journal family is exact only while the records are
    // there, and pruning removes them. This row does not get pruned, so a
    // node whose newer records have aged out still refuses a downgrade to a
    // binary that cannot read the format it published under. Writing it on
    // every publish rather than once keeps it exactly as durable as the
    // chain — there is no window in which a block exists under a format the
    // watermark does not cover.
    overlay.put(
        cf::META,
        crate::journal::FORMAT_HIGH_WATER_META_KEY,
        &crate::journal::format_high_water_stamp(),
    )?;

    overlay.put(
        cf::META,
        crate::schema::meta_keys::LATEST_BLOCK_HASH,
        block_hash.as_bytes(),
    )?;
    overlay.put(
        cf::META,
        crate::schema::meta_keys::LATEST_BLOCK_HEIGHT,
        &height.to_be_bytes(),
    )?;

    Ok(())
}

/// A block being executed against buffered state. Nothing here has touched the
/// database.
pub struct CandidateExecution<'db> {
    overlay: ApplicationOverlay<'db>,
}

impl<'db> CandidateExecution<'db> {
    /// Begin executing a candidate against `db`, buffering up to `limit`
    /// logical write-set bytes.
    ///
    /// `limit` is explicit because it is a versioned consensus parameter derived
    /// from measured write sets — a ceiling that can refuse a write participates
    /// in deciding whether a block is applicable. It is not defaulted here.
    pub fn new(db: &'db Database, limit: u64) -> Self {
        Self {
            overlay: ApplicationOverlay::new(db, limit),
        }
    }

    /// Begin executing one block of a REPLACEMENT branch: reads fall through to
    /// `branch` — the reconstructed fork parent plus the branch's earlier
    /// blocks — before the database. Same `limit` as [`Self::new`]; the ceiling
    /// is a consensus parameter and does not change because the block is on a
    /// branch. Such a candidate can be accepted but never published on its own:
    /// see [`AcceptedCandidate::into_speculative`] and [`build_adoption_batch`].
    pub fn on_branch(
        db: &'db Database,
        branch: std::sync::Arc<crate::branch::BranchState>,
        limit: u64,
    ) -> Self {
        Self {
            overlay: ApplicationOverlay::on_branch(db, branch, limit),
        }
    }

    /// The handle execution reads and writes through.
    pub fn view(&mut self) -> ExecutionView<'_, 'db> {
        ExecutionView::new(&mut self.overlay)
    }

    /// Logical write-set bytes buffered so far.
    pub fn logical_bytes(&self) -> u64 {
        self.overlay.logical_bytes()
    }

    pub fn is_empty(&self) -> bool {
        self.overlay.is_empty()
    }

    // ── Per-transaction scopes ──────────────────────────────────────────────
    //
    // Drawn HERE rather than inside `ExecutionView`, and the difference is the
    // point: the view is what an executor arm holds, and an arm that could
    // close its own scope could hide its own charge from the bound measuring
    // it. A transaction boundary is the block executor's to draw, and the block
    // executor is what holds a `CandidateExecution`.

    /// Open a scope bounding what the next transaction may charge.
    /// See [`ApplicationOverlay::begin_transaction`].
    pub fn begin_transaction(&mut self, limit: u64) -> Result<()> {
        self.overlay.begin_transaction(limit)
    }

    /// Close the open scope, keeping what it staged. Returns what it charged.
    pub fn commit_transaction(&mut self) -> Option<u64> {
        self.overlay.commit_transaction()
    }

    /// Close the open scope, undoing everything it staged. Returns what it had
    /// charged before being undone.
    pub fn rollback_transaction(&mut self) -> Option<u64> {
        self.overlay.rollback_transaction()
    }

    /// Conclude execution, binding everything it produced to the candidate.
    ///
    /// This is the only way to leave `CandidateExecution`, and the subject, the
    /// accumulator, the receipts and all four journals travel with the buffered
    /// writes from here on.
    ///
    /// It is `pub` because `sumchain-state` calls it across a crate boundary, so
    /// visibility cannot confine it to one call site. What confines it is the
    /// source guard in `execution_boundary.rs`, which fails on a second call
    /// site, together with `BlockExecution` being opaque so a candidate can only
    /// reach a caller through `execute_block`. Neither is a language-level
    /// guarantee, and this comment says so rather than letting the shape imply
    /// one. Acceptance and publication therefore take no artifacts: a caller
    /// cannot hand them a root, a receipt set, or a journal, and in particular
    /// cannot substitute artifacts from somewhere other than this execution.
    ///
    /// Binding the receipts matters beyond their hashes. Pairing each receipt to
    /// its transaction by hash catches a reordered or missing set, but not an
    /// altered `status` or `fee_paid` — and those are hashed into the
    /// accumulator, so a substituted set publishes receipts that disagree with
    /// the root the same block committed to.
    pub fn finish_execution(
        self,
        subject: ExecutionSubject,
        computed_root: Hash,
        receipts: Vec<Receipt>,
        journals: BlockJournals,
    ) -> ExecutedCandidate<'db> {
        ExecutedCandidate {
            overlay: self.overlay,
            subject,
            computed_root,
            receipts,
            journals,
        }
    }
}

/// A candidate whose execution is complete, carrying everything it produced.
///
/// The accumulator, receipts and journals are bound, not supplied. Nothing
/// downstream accepts them as parameters.
pub struct ExecutedCandidate<'db> {
    overlay: ApplicationOverlay<'db>,
    /// The block this execution was performed for.
    subject: ExecutionSubject,
    computed_root: Hash,
    receipts: Vec<Receipt>,
    journals: BlockJournals,
}

impl<'db> ExecutedCandidate<'db> {
    /// The accumulator execution produced.
    pub fn computed_root(&self) -> Hash {
        self.computed_root
    }

    pub fn logical_bytes(&self) -> u64 {
        self.overlay.logical_bytes()
    }

    /// The journals execution produced. READ-ONLY, like [`receipts`](Self::receipts):
    /// a shared reference can be inspected but not substituted, so a caller
    /// cannot swap in an undo record for a block it did not execute.
    pub fn journals(&self) -> &BlockJournals {
        &self.journals
    }

    /// The receipts execution produced. READ-ONLY: a shared slice cannot be
    /// substituted, only inspected. Exists so the not-yet-migrated PoA paths can
    /// still write receipts directly until publication is wired.
    pub fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }

    /// Check the bound receipts pair with the block's transactions.
    ///
    /// `RECEIPTS` is keyed by transaction hash, so a mispaired set writes a
    /// receipt under a transaction it does not describe, and the row looks
    /// perfectly well-formed afterwards.
    /// The block presented at acceptance must be the block that was executed.
    fn check_subject(&self, block: &Block) -> Result<()> {
        let presented = ExecutionSubject::of(block)?;
        if let Some(field) = self.subject.first_difference(&presented) {
            return Err(StorageError::InvalidData(format!(
                "block {} at height {} differs from the block this candidate was \
                 executed for, in its {field}; refusing to publish an execution \
                 against a different block",
                block.hash(),
                block.height()
            )));
        }
        Ok(())
    }

    fn check_receipts(&self, block: &Block) -> Result<()> {
        let txs = &block.transactions;
        if self.receipts.len() != txs.len() {
            return Err(StorageError::InvalidData(format!(
                "block {} at height {} has {} transactions but execution bound {} \
                 receipts; a canonical transition carries exactly one per transaction",
                block.hash(),
                block.height(),
                txs.len(),
                self.receipts.len()
            )));
        }
        for (i, (tx, receipt)) in txs.iter().zip(self.receipts.iter()).enumerate() {
            let expected = tx.hash();
            if receipt.tx_hash != expected {
                return Err(StorageError::InvalidData(format!(
                    "receipt {i} describes transaction {} but block {} carries {} at that \
                     position; receipts must pair with transactions in block order",
                    receipt.tx_hash,
                    block.hash(),
                    expected
                )));
            }
        }
        Ok(())
    }

    /// Accept a candidate the node PRODUCED.
    ///
    /// The proposer computes the accumulator and writes it into the header it is
    /// about to sign, so there is no independent value to check it against — a
    /// comparison here is of a number with itself. This is acceptance by
    /// construction, and the evidence says so: [`Acceptance::Produced`], never
    /// `ExactRoot`.
    pub fn accept_produced<'a>(self, block: &'a Block) -> Result<AcceptedCandidate<'db, 'a>> {
        if block.header.state_root != self.computed_root {
            return Err(StorageError::InvalidData(format!(
                "producer bug: block {} at height {} carries header root {} but its own \
                 execution produced {}; refusing to publish",
                block.hash(),
                block.height(),
                block.header.state_root,
                self.computed_root
            )));
        }
        self.check_subject(block)?;
        self.check_receipts(block)?;
        let accumulator = self.computed_root;
        Ok(self.into_accepted(block, accumulator, Acceptance::Produced))
    }

    /// Accept — or reject — a candidate the node IMPORTED.
    ///
    /// Both sides of the comparison are owned here: the expected root is read
    /// from `block.header.state_root`, the computed root was bound at execution
    /// completion. The caller supplies only the block.
    ///
    /// The cutoff is internal. A caller-supplied height, or worse a boolean,
    /// would let any call site opt into force-adoption.
    pub fn accept_imported<'a>(self, block: &'a Block) -> Result<AcceptedCandidate<'db, 'a>> {
        self.check_subject(block)?;
        self.check_receipts(block)?;
        let header = block.header.state_root;
        let computed = self.computed_root;
        let height = block.height();

        if computed == header {
            return Ok(self.into_accepted(block, computed, Acceptance::ExactRoot));
        }
        if height <= legacy_cutoff() {
            // Adopt the header's root so the accumulator stays aligned for the
            // next block, exactly as the existing PoA path does. NOT a
            // verification.
            return Ok(self.into_accepted(
                block,
                header,
                Acceptance::LegacyCompatibility { computed, header },
            ));
        }
        Err(StorageError::InvalidData(format!(
            "state root mismatch at height {height}: header={header}, computed={computed}; \
             discarding the candidate without publishing"
        )))
    }

    fn into_accepted<'a>(
        self,
        block: &'a Block,
        accumulator: Hash,
        acceptance: Acceptance,
    ) -> AcceptedCandidate<'db, 'a> {
        AcceptedCandidate {
            overlay: self.overlay,
            accumulator,
            block,
            acceptance,
            receipts: self.receipts,
            journals: self.journals,
            publication_meta: Vec::new(),
        }
    }
}

/// The block an execution was performed FOR, normalized.
///
/// Binding the accumulator, receipts and journals proves they came from an
/// execution. It does not prove they came from an execution of THIS block: a
/// candidate executed for block A could be accepted against a block B that
/// keeps A's transactions and computed root while changing its height, parent,
/// timestamp or proposer. Every one of those is consensus-relevant, and the
/// resulting publication would store B's header beside A's state.
///
/// So the subject is captured before execution and compared at acceptance.
///
/// Covers every header field and the exact transaction bytes in order. Excludes
/// exactly two, both derived AFTER the execution being described:
///
/// * `state_root` — computed by the execution itself; on the produce path the
///   proposer writes it into the header afterwards, so requiring it to match
///   here would make the subject uncapturable before execution.
/// * `proposer_sig` — applied after the root is filled in.
///
/// Transactions are bound by a domain-separated commitment rather than by a copy
/// of their bytes. An earlier version kept a `Vec<Vec<u8>>` of every serialized
/// transaction — a second copy of the block's entire payload, held outside the
/// overlay's checked limit, which is the same unaccounted duplication removed
/// from the publication path. The commitment is 32 bytes regardless of block
/// size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionSubject {
    parent_hash: Hash,
    height: BlockHeight,
    timestamp: u64,
    tx_root: Hash,
    proposer_pubkey: [u8; 32],
    /// Domain-separated commitment over the canonical serialization of the whole
    /// transaction vector. Binds count, order, contents and signatures together,
    /// because all of them are inside that serialization.
    transactions: Hash,
}

/// Domain separator for the transaction commitment.
///
/// Without it the digest is just "blake3 of some bincode", and a value computed
/// over a different structure that happens to serialize identically would
/// collide with it. The tag makes the commitment mean this and nothing else.
const SUBJECT_TX_DOMAIN: &[u8] = b"sumchain.execution_subject.transactions.v1";

impl ExecutionSubject {
    /// Capture the subject of an execution about to be performed for `block`.
    ///
    /// The transaction vector is serialized STRAIGHT INTO the hasher —
    /// `blake3::Hasher` implements `io::Write` — so no intermediate buffer of
    /// the block's payload is ever allocated. No `to_bytes()`, no `collect()`,
    /// no block-sized temporary.
    pub fn of(block: &Block) -> Result<Self> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SUBJECT_TX_DOMAIN);
        bincode::serialize_into(&mut hasher, &block.transactions)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;

        Ok(Self {
            parent_hash: block.header.parent_hash,
            height: block.header.height,
            timestamp: block.header.timestamp,
            tx_root: block.header.tx_root,
            proposer_pubkey: block.header.proposer_pubkey,
            transactions: Hash::new(*hasher.finalize().as_bytes()),
        })
    }

    /// The first field that differs, so an error names the discrepancy instead
    /// of saying only "mismatch".
    fn first_difference(&self, other: &Self) -> Option<&'static str> {
        if self.height != other.height {
            return Some("height");
        }
        if self.parent_hash != other.parent_hash {
            return Some("parent hash");
        }
        if self.timestamp != other.timestamp {
            return Some("timestamp");
        }
        if self.proposer_pubkey != other.proposer_pubkey {
            return Some("proposer");
        }
        if self.tx_root != other.tx_root {
            return Some("transaction root");
        }
        if self.transactions != other.transactions {
            // One commitment covers count, order, bytes and signatures; which of
            // them changed is not recoverable from the digest, and saying so is
            // better than naming a specific cause the digest cannot identify.
            return Some("transactions (count, order, contents or signatures)");
        }
        None
    }
}

/// The historical compatibility window. A mismatch at or below this height is
/// force-adopted rather than refused.
///
/// A consensus rule, reproduced unchanged from PoA so both acceptance paths can
/// share one publisher. This module does not decide whether it should exist —
/// the P1 design replaces it with an exact allowlist of verified canonical
/// records. Until that lands, removing or widening it here would be a consensus
/// change.
pub const LEGACY_ROOT_COMPATIBILITY_HEIGHT: BlockHeight = 496_720;

#[cfg(feature = "test-hooks")]
thread_local! {
    static LEGACY_CUTOFF_OVERRIDE: std::cell::Cell<Option<BlockHeight>> =
        const { std::cell::Cell::new(None) };
}

/// Set (or clear) this thread's override of the legacy compatibility window.
/// Test-only: compiled solely under the `test-hooks` feature, which no
/// production build enables.
#[cfg(feature = "test-hooks")]
pub fn set_legacy_cutoff_for_tests(cutoff: Option<BlockHeight>) {
    LEGACY_CUTOFF_OVERRIDE.with(|c| c.set(cutoff));
}

/// The legacy window's upper height: [`LEGACY_ROOT_COMPATIBILITY_HEIGHT`] in
/// every production build.
fn legacy_cutoff() -> BlockHeight {
    #[cfg(feature = "test-hooks")]
    if let Some(h) = LEGACY_CUTOFF_OVERRIDE.with(|c| c.get()) {
        return h;
    }
    LEGACY_ROOT_COMPATIBILITY_HEIGHT
}

/// Why a candidate was accepted. Distinct variants because they are not the same
/// claim, and collapsing them would let a force-adopted mismatch be reported as
/// a verified root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acceptance {
    /// This node produced the block; the header root is what its own execution
    /// computed. Acceptance by construction, not by comparison.
    Produced,
    /// An imported block whose header root equals the computed root.
    ExactRoot,
    /// An imported block at or below [`LEGACY_ROOT_COMPATIBILITY_HEIGHT`] whose
    /// roots disagree. The HEADER's root is published. A compatibility
    /// allowance, not a verification.
    LegacyCompatibility { computed: Hash, header: Hash },
}

impl Acceptance {
    /// Whether the published accumulator was actually checked against execution.
    pub fn is_verified(&self) -> bool {
        matches!(self, Acceptance::ExactRoot)
    }
}

/// One block's undo journal for one state family.
///
/// `NothingToUndo` is a positive statement, not an omission: the block mutated
/// nothing in that family. A variant rather than an empty slice, because an
/// empty `Vec` is indistinguishable from a caller who forgot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalRecord {
    Recorded(Vec<u8>),
    NothingToUndo,
}

/// All four per-block undo journals.
///
/// A struct with four required fields rather than four parameters: every family
/// must be named, so a block cannot silently omit one, and the set travels as a
/// unit from execution to publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockJournals {
    pub account: JournalRecord,
    pub contract: JournalRecord,
    pub compute_pool: JournalRecord,
    pub beacon: JournalRecord,
}

/// A candidate accepted for publication, carrying the evidence for why and every
/// artifact its execution produced.
///
/// Named for what it is. The earlier name, `VerifiedCandidate`, would have been
/// a lie for the legacy branch: a force-adopted mismatch is accepted, not
/// verified, and a type that says otherwise makes the dishonesty invisible at
/// every call site.
pub struct AcceptedCandidate<'db, 'a> {
    overlay: ApplicationOverlay<'db>,
    accumulator: Hash,
    block: &'a Block,
    acceptance: Acceptance,
    receipts: Vec<Receipt>,
    journals: BlockJournals,
    /// C5 registry freeze (dormant): `cf::META` rows staged in this block's publish
    /// batch after the generic journal is derived, so no unwind removes them.
    publication_meta: Vec<(Vec<u8>, Vec<u8>)>,
}

impl std::fmt::Debug for AcceptedCandidate<'_, '_> {
    /// Omits the overlay: a buffered write set is block-controlled and large,
    /// and a panic message is not the place for it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptedCandidate")
            .field("block_hash", &self.block.hash())
            .field("height", &self.block.height())
            .field("accumulator", &self.accumulator)
            .field("acceptance", &self.acceptance)
            .finish_non_exhaustive()
    }
}

impl<'db, 'a> AcceptedCandidate<'db, 'a> {
    /// C5 registry freeze (dormant): add one `cf::META` row to this block's publish
    /// batch, outside the generic journal.
    pub fn with_publication_meta(mut self, key: &[u8], value: &[u8]) -> Self {
        self.publication_meta.push((key.to_vec(), value.to_vec()));
        self
    }

    /// The accumulator that will be published — the computed root, except on the
    /// legacy branch where it is the header's.
    pub fn accumulator(&self) -> Hash {
        self.accumulator
    }

    pub fn acceptance(&self) -> &Acceptance {
        &self.acceptance
    }

    pub fn block_hash(&self) -> Hash {
        self.block.hash()
    }

    pub(crate) fn parent_hash(&self) -> Hash {
        self.block.header.parent_hash
    }

    pub fn height(&self) -> BlockHeight {
        self.block.height()
    }

    pub fn logical_bytes(&self) -> u64 {
        self.overlay.logical_bytes()
    }

    /// Publish this candidate as the canonical chain state.
    ///
    /// THE ONLY publication function, and it takes no artifacts. Every record it
    /// writes is derived from the block and the receipts and journals bound at
    /// execution completion, so there is no parameter through which a caller
    /// could substitute a different outcome, fee, or undo record.
    ///
    /// Writes the COMPLETE canonical set in one batch: state rows, block by hash
    /// and by height, every transaction, every receipt, both address indexes,
    /// all four journals, and the latest-head metadata. Records are staged
    /// through the overlay, so block-derived rows are charged against the same
    /// logical ceiling as execution's, and conversion to a RocksDB batch happens
    /// only once every one has been accepted.
    pub fn publish(mut self) -> Result<()> {
        let block = self.block;
        let block_hash = block.hash();
        let height = block.height();

        self.stage_canonical_set()?;

        self.overlay.into_batch()?.commit()?;

        // ── only now, with the commit durable, report the adoption ───────────
        //
        // After the commit, never before. A warning emitted at acceptance would
        // announce that a block's header root was adopted even when staging or
        // the commit then failed and nothing was published — an operator reading
        // logs would believe unverified state had entered the chain when it had
        // not. One line per published block, carrying both roots so the
        // divergence is recoverable.
        if let Acceptance::LegacyCompatibility { computed, header } = &self.acceptance {
            tracing::warn!(
                height,
                block = %block_hash,
                computed_root = %computed,
                published_root = %header,
                cutoff = LEGACY_ROOT_COMPATIBILITY_HEIGHT,
                "published a block whose computed root does not match its header, under the \
                 historical compatibility allowance; the header's root was adopted and this \
                 block's state is NOT verified"
            );
        }
        Ok(())
    }

    /// Stage the complete canonical set [`Self::publish`] writes for this block
    /// into the overlay, and hand the overlay back UNCOMMITTED.
    ///
    /// For the dormant certified-commit seam (`crate::certified`) only, which
    /// must add the certificate and the finalized pointer to the SAME batch
    /// before anything is written. Crate-private, so it is not a second public
    /// publisher: the seam is the only caller, and it commits the result in one
    /// durable write or not at all.
    pub(crate) fn into_staged_overlay(
        mut self,
    ) -> Result<(ApplicationOverlay<'db>, &'a Block, Acceptance)> {
        self.stage_canonical_set()?;
        Ok((self.overlay, self.block, self.acceptance))
    }

    /// Derive the generic journal, then stage every publication row.
    ///
    /// Shared by [`Self::publish`] and [`Self::into_staged_overlay`], so the
    /// certified path cannot publish a different canonical set from the
    /// ordinary one.
    fn stage_canonical_set(&mut self) -> Result<()> {
        let block = self.block;
        let block_hash = block.hash();
        let height = block.height();

        // ── derive the generic application journal, BEFORE anything is staged ──
        //
        // Order is the load-bearing part. At this instant the overlay holds
        // exactly what block execution wrote and nothing else: the only handle
        // execution was ever given is `ExecutionView`, `finish_execution`
        // consumed the candidate, and neither `ExecutedCandidate` nor this type
        // exposes the overlay. So the pre-image map IS the block's application
        // write set, and reading it here needs no allowlist to separate
        // application families from the block, transaction, receipt and metadata
        // rows staged below — those rows do not exist yet.
        //
        // Both halves of the key come from the one `&Block` this candidate was
        // accepted against, and the record repeats them inside its own header.
        // There is no parameter through which a caller could pair one block's
        // undo data with another block's key, and no path that keys by height
        // alone — issue #253's defect is not expressible here.
        let application_journal = crate::journal::ApplicationJournal::bind(
            height,
            block_hash,
            self.overlay.journal_entries()?,
        )?;
        let application_journal_bytes = application_journal.encode()?;

        stage_publication(
            &mut self.overlay,
            block,
            &self.receipts,
            &self.journals,
            &application_journal_bytes,
        )?;
        for (key, value) in &self.publication_meta {
            self.overlay.put(cf::META, key, value)?;
        }
        Ok(())
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// REPLACEMENT BRANCHES (#269)
// ═══════════════════════════════════════════════════════════════════════════

/// One accepted block of a replacement branch, with everything its publication
/// will need, owned — so the overlay it executed in can be dropped and its net
/// writes absorbed into the branch layer before the next block runs.
///
/// Holds no database handle and cannot publish anything. The only consumer is
/// [`build_adoption_batch`], which runs once the whole branch is accepted.
#[derive(Debug)]
pub struct SpeculativeBlock {
    block: Block,
    accumulator: Hash,
    acceptance: Acceptance,
    receipts: Vec<Receipt>,
    journals: BlockJournals,
    /// This block's generic undo record. Its pre-images were read from the
    /// branch layer — the state this block actually executed on — so it undoes
    /// this block on THIS branch, which is the only chain it will ever be on.
    application_journal: crate::journal::ApplicationJournal,
    /// The value each key this block wrote holds after it (`None` deleted).
    net_writes: Vec<(String, Vec<u8>, Option<Vec<u8>>)>,
}

impl SpeculativeBlock {
    pub fn block(&self) -> &Block {
        &self.block
    }

    /// The accumulator the next block of the branch chains from.
    pub fn accumulator(&self) -> Hash {
        self.accumulator
    }

    pub fn acceptance(&self) -> &Acceptance {
        &self.acceptance
    }

    pub fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }

    /// Key-plus-value bytes of the net write set.
    pub fn write_bytes(&self) -> u64 {
        self.net_writes
            .iter()
            .map(|(_, k, v)| k.len() as u64 + v.as_ref().map_or(0, |v| v.len() as u64))
            .sum()
    }

    /// The net write set, for absorbing into the branch layer.
    pub fn net_writes(&self) -> impl Iterator<Item = (&str, &[u8], Option<&[u8]>)> {
        self.net_writes
            .iter()
            .map(|(c, k, v)| (c.as_str(), k.as_slice(), v.as_deref()))
    }
}

impl AcceptedCandidate<'_, '_> {
    /// Keep this accepted block as one step of a replacement branch instead of
    /// publishing it.
    ///
    /// Derives the generic journal exactly as [`Self::publish`] does — from the
    /// overlay's pre-images, before anything else is staged — and takes the net
    /// write set, so the overlay (and the branch layer it holds) can be released.
    pub fn into_speculative(self) -> Result<SpeculativeBlock> {
        let application_journal = crate::journal::ApplicationJournal::bind(
            self.block.height(),
            self.block.hash(),
            self.overlay.journal_entries()?,
        )?;
        let net_writes = self
            .overlay
            .net_writes()
            .into_iter()
            .map(|(c, k, v)| (c.to_string(), k.to_vec(), v.map(<[u8]>::to_vec)))
            .collect();
        Ok(SpeculativeBlock {
            block: self.block.clone(),
            accumulator: self.accumulator,
            acceptance: self.acceptance,
            receipts: self.receipts,
            journals: self.journals,
            application_journal,
            net_writes,
        })
    }
}

/// [`stage_deindex`], into an overlay rather than a batch, so it composes with
/// the adopted branch's publication in one buffered write set.
fn stage_deindex_into(overlay: &mut ApplicationOverlay<'_>, block: &Block) -> Result<()> {
    let height = block.height();
    overlay.delete(cf::BLOCK_HEIGHT, &height.to_be_bytes())?;
    for (tx_index, tx) in block.transactions.iter().enumerate() {
        let tx_index = u32::try_from(tx_index)
            .map_err(|_| StorageError::InvalidData("transaction index exceeds u32".to_string()))?;
        overlay.delete(cf::RECEIPTS, tx.hash().as_bytes())?;
        overlay.delete(
            cf::TX_BY_SENDER,
            &crate::schema::TxIndexStore::sender_key(&tx.sender(), height, tx_index),
        )?;
        if let Some(recipient) = tx.recipient() {
            overlay.delete(
                cf::TX_BY_RECIPIENT,
                &crate::schema::TxIndexStore::recipient_key(&recipient, height, tx_index),
            )?;
        }
    }
    Ok(())
}

/// What a branch adoption committed, for reporting after the commit.
#[derive(Debug, Clone, Default)]
pub struct AdoptionReport {
    /// Logical bytes the adoption write set charged.
    pub logical_bytes: u64,
    /// Rows the batch writes or deletes.
    pub rows: usize,
    /// Adopted blocks force-adopted under the legacy compatibility window, with
    /// both roots, to be reported once the commit is durable.
    pub legacy_adoptions: Vec<(BlockHeight, Hash, Hash, Hash)>,
}

/// Build the ONE batch that switches the canonical chain from an abandoned
/// suffix to a fully validated replacement branch.
///
/// Everything the switch changes is in it, so the database holds either the
/// complete old chain or the complete new one and never anything between:
///
/// * every application row the abandoned suffix or the replacement touched, set
///   to its value at the replacement's tip — read from `branch`, which holds the
///   reconstructed fork parent with every replacement block absorbed on top;
/// * the abandoned blocks' height-index, receipt and address-index rows removed,
///   and their journal rows (`abandoned_journal_rows`) deleted;
/// * every replacement block published exactly as [`AcceptedCandidate::publish`]
///   would publish it, in order, ending with the head pointer at the tip.
///
/// Staged through an overlay over the committed database, so later stages win
/// over earlier ones for the same key (a replacement block's height row over the
/// abandoned block's deletion) and every byte is charged against `limit`. The
/// limit is a LOCAL budget: exceeding it is
/// [`StorageError::OverlayLimitExceeded`] from this function, which a caller
/// must treat as a local fail-stop, not as a verdict on the branch.
///
/// Nothing is written until the caller commits the returned batch.
pub fn build_adoption_batch<'db>(
    db: &'db Database,
    abandoned: &[Block],
    abandoned_journal_rows: &[(String, Vec<u8>)],
    branch: &crate::branch::BranchState,
    adopted: &[SpeculativeBlock],
    limit: u64,
) -> Result<(WriteBatch<'db>, AdoptionReport)> {
    if adopted.is_empty() {
        return Err(StorageError::InvalidData(
            "an adoption needs at least one replacement block".to_string(),
        ));
    }
    let mut overlay = ApplicationOverlay::new(db, limit);

    for (cf_name, key, value) in branch.entries() {
        match value {
            Some(v) => overlay.put(cf_name, key, v)?,
            None => overlay.delete(cf_name, key)?,
        }
    }
    for block in abandoned {
        stage_deindex_into(&mut overlay, block)?;
    }
    for (cf_name, key) in abandoned_journal_rows {
        overlay.delete(cf_name, key)?;
    }

    let mut report = AdoptionReport::default();
    for spec in adopted {
        let bytes = spec.application_journal.encode()?;
        stage_publication(
            &mut overlay,
            &spec.block,
            &spec.receipts,
            &spec.journals,
            &bytes,
        )?;
        if let Acceptance::LegacyCompatibility { computed, header } = &spec.acceptance {
            report.legacy_adoptions.push((
                spec.block.height(),
                spec.block.hash(),
                *computed,
                *header,
            ));
        }
    }

    report.logical_bytes = overlay.logical_bytes();
    report.rows = overlay.len();
    Ok((overlay.into_batch()?, report))
}
