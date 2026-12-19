//! Dormant library code for the consensus-foundation rules ratified on
//! 2026-10-16 (group G2; #270 certified finality, #268 upgrade authorization),
//! the encoding conventions of byte group A1 ratified on 2026-10-17, the
//! finality vote format (group V) ratified on 2026-10-17, and the signer-state
//! elements of group A2 (#340) that the owner adopted on 2026-10-22, as
//! enumerated in the decision ledger, with the conflict archive ratified on
//! 2026-10-23 and the remaining nine signer elements adopted on 2026-11-09
//! (B6); consensus use remains dormant. The evidence records of group A3 (B3) were
//! adopted on 2026-11-09.
//!
//! # This is NOT certified finality
//!
//! Nothing in this crate makes the chain final. There is no consensus core
//! (rounds, timeouts, gossip), no network protocol, no signing of votes, no
//! certificate storage and no activation. The A1 conventions below fix how
//! integers and rounds are encoded and how a certificate's signer count is
//! checked. The frozen object layouts are the vote ([`vote`]: decode, verify
//! under E1, count) and the certificate ([`certificate`]: encode, decode,
//! verify every reconstructed PRECOMMIT under E1), and the evidence records
//! ([`evidence`]: encode, decode, verify). No production path calls these codecs.
//! No consensus, storage or RPC code calls this crate. The node names it in
//! two modules only:
//!
//! * `crates/node/src/finality_signer.rs` (#350, B6), whose operator commands
//!   `sumchain signer init` and `sumchain signer status` create and inspect
//!   the signer state; no node path opens a signer or produces a vote;
//! * `crates/node/src/finality_verifier.rs` (#350 item 1, the verifier half;
//!   D1, adopted 2026-11-29), the certificate verifier over [`context`]
//!   (`C_run` and the genesis set below the first applied manifest). No node
//!   path builds it: the start-up audit still refuses every certificate.
//!
//! `tests/dormant.rs`, narrowed with the owner's authorization (2026-11-09,
//! and for the verifier 2026-11-29), permits exactly that wiring: it fails on
//! any other consumer, on the signer wiring using anything but the signer
//! modules, on the verifier using anything but [`context`], on any other
//! caller in the node, and on the wiring opening or driving a signer.
//! The code exists so that the ratified *semantics* are implemented and tested
//! before any bytes are reviewed; wiring it in is a separate, reviewed change.
//!
//! # Ratified rules and where they live
//!
//! | Rule | Ratified semantics (2026-10-16) | Implemented here |
//! |------|----------------------------------|------------------|
//! | G2-a | A block is published as canonical only together with a verified certificate, its post-state and the finalized pointer, in one durable atomic batch. | Not here: the storage half is the dormant `sumchain-storage` certified-commit seam (#292). |
//! | G2-b | Signer state is durable before any signature is released; exclusive ownership; explicit initialization; fail-closed recovery. | [`signer`]; the file-backed store and recovery rules in [`signer_file`], proof-gated height advancement, and the prevote-quorum proof in [`proofs`] (the elements enumerated on 2026-10-22 and, with B6, on 2026-11-09 are adopted: see [`signer_file`]); the exclusive lock of a real signer directory in [`signer_lock`] |
//! | G2-c | Quorum-signed, sequence-chained bootstrap authorization shipped with the release. Genesis membership authenticates the first bootstrap only; handshake announcements never authorize or halt; conflicting fully verified authorizations halt safely without reverting accepted history; late arrival does not invalidate authentic applied history. | [`bootstrap`] |
//! | G2-d | No dynamic membership before certified finality. | [`containment`], enforced when an authorization is recorded as applied |
//!
//! | Byte rule | Ratified encoding convention (A1, 2026-10-17) | Implemented here |
//! |-----------|-----------------------------------------------|------------------|
//! | D0 | Integers little-endian in new finality and upgrade objects and preimages; big-endian only in database keys. | [`encoding`]: separate [`encoding::LeWriter`]/[`encoding::LeReader`] and [`encoding::KeyWriter`]/[`encoding::KeyReader`] types |
//! | D4 | Every round field is a `u32` with `round ≤ 2^20`. | [`encoding::Round`] |
//! | D2 | The certificate carries no explicit validator count; it is implied by the validator-set commitment. | [`certificate::check_signers`] |
//!
//! | Object | Ratified format (group V, 2026-10-17) | Implemented here |
//! |--------|----------------------------------------|------------------|
//! | `FinalityVoteV1` | 113-byte body (V-1), `D_VOTE ‖ body` 139-byte pure-Ed25519 preimage, 184-byte wire (V-5), `step = vote_type + 1` (V-2), all-zero `block_id` = nil (V-3), validator-set commitment (V-4), canonical non-small-order keys (V-6); verified under E1 (`verify_strict`) | [`vote`] |
//!
//! | Object | Ratified format (group C, 2026-10-19) | Implemented here |
//! |--------|----------------------------------------|------------------|
//! | `FinalityCertificateV1` | `FCRTv1\0`, schema 1, the field order of [`certificate`], `119 + 66·k` bytes; strictly ascending indices; the validator-set commitment resolved to the authenticated set; `q(n) ≤ k ≤ n`; non-nil `block_id`; every entry a reconstructed PRECOMMIT verified under E1; any invalid entry refuses the whole certificate. Storage is not decided. | [`certificate::FinalityCertificateV1`], [`certificate::verify_certificate`] |
//!
//! | Object | Adopted by the owner, 2026-11-09 (decision ledger, "2026-11-09 owner ADOPTION addendum", B3); dormant, no node wiring | Implemented here |
//! |--------|------|------------------|
//! | `EquivocationEvidenceV1` (A3) | `FEVDv1\0`, schema 1, 363 bytes: two ratified vote bodies and signatures for one slot, `A.block_id < B.block_id` (nil against non-nil is a conflict; identical bodies are a duplicate, never evidence); both votes checked as a vote is before it counts | [`evidence::EquivocationEvidenceV1`], [`evidence::verify_evidence`] |
//! | `UpgradeConflictEvidenceV1` (A3) | `UCEVv1\0`, schema 1, `573 + Σ_A (2 + L) + Σ_B (2 + L)` bytes with each entry's `L` from the authenticated configuration (B3 item 3 as amended 2026-12-19), which is `573 + 66·(k_a + k_b)` under every configuration in force; the manifests opaque but for their signer count and entry indices; both verified by an injected manifest verifier, one sequence, `digest(A) < digest(B)` | [`evidence::UpgradeConflictEvidenceV1`], [`evidence::verify_upgrade_conflict`] |
//!
//! | Object | Frozen 2026-12-19 (decision ledger), with signature lengths from the authenticated configuration (B3 as amended); dormant, no node wiring | Implemented here |
//! |--------|------|------------------|
//! | `ConsensusUpgradeManifestV1` (A4, B4) | `CUPMv1\0`, schema 1, a 276-byte body (M1–M5); identity `BLAKE3(D_MDIGEST ‖ body)`; signed message `D_MSIGN ‖ body` (320 bytes); `278 + Σ (2 + L)` bytes with each entry's scheme and length from the authenticated configuration; Ed25519 under E1 the only scheme implemented; PQ-mandatory quorum and no-weakening transition rules; sequence 1 only (M4) for the v1 verifier | [`manifest`] |
//! | D5 | The first valid record per slot is kept, under versioned keys in the existing `meta` column family (no new column family). No penalty. | Not here: `sumchain-storage` (`evidence_meta`) |
//!
//! | Object | Elements adopted by the owner, 2026-10-22 (decision ledger, as enumerated there); dormant, no node wiring | Implemented here |
//! |--------|------|------------------|
//! | Signer state (group A2) | the 413-byte `SignerStateV1` with the halt flag; the full-state mirror and context-bound proof digest; trimmed, re-verified side-file objects with the size bound; R0/R1 only; `PolkaProofV1`; recovery with `R > H`, floor `R + 1` and a verified resume certificate against the node's chain; permanent preservation of completed archives. **RATIFIED by the owner, 2026-10-23 (decision ledger, "2026-10-23 owner decisions (later)"); dormant:** the conflict archive as one unit (the files `conflict-H.{state,evidence,resume,receipt}`, never overwritten or deleted once completed; the 185-byte `RecoveryReceipt` and `SIGNER-RECOVERY/v1`; the resume-certificate evidence context; the archive durable before the recovered record; R1 over a halted mirror only with a verified matching archive). **ADOPTED by the owner, 2026-11-09 (decision ledger, B6: the nine enumerated elements, as one unit); dormant:** the persistence protocol G/P0/P1/P2; the file names `signer.v1`, `signer.v1.tmp`, `proof.tmp`, `proof-<hex>.v1`; the mirror's database key `finality/signer-mirror/v1`; the degraded open and orphan cleanup; conflict-evidence verification; the trimming of the resume certificate; the initialization refusals; successor floors above signed heights; the request bounds. Verified only within the bounds and limits of the ratification packet (§6–§7, summarised in #340). | [`signer_file`], [`proofs`], [`signer`] |
//!
//! | Rule | Adopted by the owner, 2026-11-29 (decision ledger, D1); dormant, no node path builds it | Implemented here |
//! |------|------|------------------|
//! | E-a | A vote or certificate binds to the commitment and validator set in force at its height: `C_run` below the first applied manifest's height, that manifest's commitment from it; the static genesis set under G2-d. | [`context`]; the manifest path is refused until its format is adopted (D2) |
//! | E-cover | The finality constants that decide validity become COMMITTED configuration fields, ids allocated with #352. | Not here: census rows `PENDING finality-e-cover` (`crates/consensus/tests/data/consensus_constants_census.tsv`) |
//!
//! # Still unratified (deliberately absent)
//!
//! * Every other object layout: handshake hint,
//!   the validator-set commitment's preimage, and the
//!   composition of every database key, including how a certificate is
//!   stored (byte groups A4–A5 and the storage forms). Types here are
//!   plain Rust structs;
//!   where a digest or signature is needed it is supplied by the caller or an
//!   injected trait, and the tests use synthetic digests.
//! * Round-aware proposer selection and any header change.
//! * The consensus library (adoption is a separate decision).
//! * Notice values: [`bootstrap::BootstrapState::accept`] takes the notice as
//!   a caller-supplied argument with no default.
//! * Activation of anything.
//!
//! # Old binaries cannot be made to halt
//!
//! The halt-before-activation rule in [`bootstrap`] only exists in a binary
//! that contains this framework. A binary built without it cannot recognise an
//! authorization, so no authorization can stop it: the framework must be
//! deployed in an earlier release than the first authorization it is expected
//! to enforce.
//!
//! # Before wiring
//!
//! This crate is in the constants census
//! (`crates/consensus/tests/consensus_config_census.rs`). Under E-cover
//! (adopted with D1, 2026-11-29) the constants that decide whether a vote,
//! certificate or polka proof verifies are classified `PENDING
//! finality-e-cover`: committed configuration fields whose ids #352
//! allocates. The census refuses a PENDING row once any of them is a field.
//! When more of this is wired into a node path, widen `tests/dormant.rs` only
//! to the newly reviewed callers, in the same reviewed change.

pub mod bootstrap;
pub mod certificate;
pub mod containment;
pub mod context;
pub mod encoding;
pub mod evidence;
pub mod manifest;
pub mod proofs;
pub mod signer;
pub mod signer_file;
pub mod signer_lock;
pub mod vote;

/// A 32-byte digest. How it is computed (hash function, domain separation) is
/// decided by the unratified encodings, so this crate only compares digests.
pub type Digest = [u8; 32];
