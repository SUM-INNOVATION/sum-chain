//! RPC type definitions for JSON serialization.

use serde::{Deserialize, Serialize};
use sumchain_primitives::{BlockHeight, Nonce, Timestamp};

/// A validator's quorum approval, as supplied to an unsigned-tx builder.
///
/// Validator-gated actions (governance `RegisterAsset` / validator-cancel,
/// settlement `ResolveDispute`) are authorized by a quorum of the active PoA
/// validator set; the approvals are Ed25519 signatures collected off-chain over
/// the action's domain-separated signing bytes. Both fields are hex.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorApprovalInput {
    /// Validator Ed25519 public key, hex (64 chars).
    pub pubkey: String,
    /// Ed25519 signature over the action's signing bytes, hex (128 chars).
    pub signature: String,
}

/// Block info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockInfo {
    pub hash: String,
    pub height: BlockHeight,
    pub parent_hash: String,
    pub timestamp: Timestamp,
    pub tx_root: String,
    pub state_root: String,
    pub proposer: String,
    pub tx_count: usize,
    pub transactions: Vec<String>, // Transaction hashes
}

/// Transaction info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionInfo {
    pub hash: String,
    pub from: String,
    pub to: String,
    pub amount: String,
    pub fee: String,
    pub nonce: Nonce,
    pub chain_id: u64,
    pub signature: String,
    pub block_height: Option<BlockHeight>,
    pub status: Option<String>,
    /// Wire-stable machine token for the transaction's domain/type, derived from
    /// the (already-public) payload at read time — never persisted. Examples:
    /// `"Transfer"`, `"Token"`, `"StorageMetadataV2"`, `"Governance"`.
    pub tx_type: String,
    /// Inner-operation machine token when the payload carries one (e.g. `"Mint"`,
    /// `"CastVote"`, `"RegisterFilePendingV2"`); `null` otherwise.
    pub action: Option<String>,
    /// Hex on-chain asset reference taken directly from the payload (SRC-20
    /// `token_id`, NFT `collection_id`); `null` when the payload has no direct
    /// asset id. Never inferred.
    pub asset_ref: Option<String>,
    /// Coarse asset class hint for the payload: `"native"`, `"src20"`, `"nft"`,
    /// or `null`. Lets clients decide whether `asset_ref` resolves to token
    /// metadata; the human token name is resolved client-side via
    /// `token_getToken` (not embedded here, to keep list responses cheap).
    pub asset_kind: Option<String>,
}

/// Account info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountInfo {
    pub address: String,
    pub balance: String,
    pub nonce: Nonce,
}

/// Health check response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub chain_id: u64,
    pub height: BlockHeight,
    pub peer_count: usize,
    pub is_validator: bool,
    pub is_synced: bool,
}

/// Send transaction response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendTxResponse {
    pub tx_hash: String,
}

/// Receipt info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptInfo {
    pub tx_hash: String,
    pub block_height: BlockHeight,
    pub tx_index: u32,
    pub status: String,
    pub fee_paid: String,
}

/// Canonical-supply report (800B correction). All amounts are base-unit
/// decimal strings (u128-safe for JSON). `automatic_emissions_enabled` is
/// always `false` — the chain has no block-reward/inflation path; supply can
/// only change via the one-time correction and NativeEligibility governance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupplyInfo {
    /// Canonical supply immediately after the correction (800B), or the 1B
    /// genesis supply while the correction is pending.
    pub initial_canonical_supply: String,
    /// initial + total governance mints.
    pub current_canonical_supply: String,
    /// Live Σ of all account balances (incl. the burn sink).
    pub accounted_account_supply: String,
    /// Balance of the `Address::ZERO` burn sink.
    pub burned_supply: String,
    /// Σ remaining across all ProtocolReserve pools (0 while pending).
    pub protocol_reserve_remaining: String,
    /// Σ locked-unclaimed across all service grants.
    pub outstanding_grant_unclaimed: String,
    pub total_minted_by_migration: String,
    pub total_minted_by_governance: String,
    /// `0x` + 64 hex chars — BLAKE3 of the migration domain string.
    pub migration_id: String,
    pub migration_applied: bool,
    pub migration_activation_height: u64,
    /// Always `false`: no block rewards, no inflation, no hidden mint.
    pub automatic_emissions_enabled: bool,

    // ── Native-supply census diagnostics (whole-ledger scan; see
    //    `native_supply_snapshot`). Report which ledgers hold native Koppa and
    //    what the correction measures, so the 800B correction is auditable. ──
    /// Live economic supply = Σ every native-Koppa bucket (accounts incl. burn +
    /// stake + delegations + archive stake + fee pools + escrow + bonds). This
    /// is the value the correction measures; `pending_reserve_delta = target −
    /// this`.
    pub economic_supply_before_reserve: String,
    /// Staked/locked native Koppa outside plain balances (validator self-stake +
    /// active delegations + archive stake).
    pub staked_or_locked: String,
    /// Native Koppa escrowed in open inference sessions.
    pub escrowed: String,
    /// Native Koppa bonded by inference verifiers.
    pub bonded: String,
    /// Native Koppa held in storage fee pools (V1 + V2).
    pub fee_pools: String,
    /// The 800B target canonical supply.
    pub target_canonical_supply: String,
    /// Reserve delta the correction would mint now (`target − economic_supply`);
    /// `0` once applied.
    pub pending_reserve_delta: String,
    /// Precise reason the correction is inert this evaluation: `not_withheld`
    /// (would apply / is applied — see `migration_applied`), `already_applied`,
    /// `wrong_chain_id`, `migration_id_mismatch`, `economic_supply_zero`,
    /// `economic_supply_over_target`, `reserve_delta_zero`, `arithmetic_overflow`,
    /// or `snapshot_error`.
    pub migration_withheld_reason: String,
}

/// ProtocolReserve pool balances (base-unit decimal strings).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolReserveInfo {
    pub validator_pool_remaining: String,
    pub archive_pool_remaining: String,
    pub compute_pool_remaining: String,
    pub ecosystem_pool_remaining: String,
    pub governance_reserve_remaining: String,
    pub total_remaining: String,
}

/// A service-grant ledger record for `(address, service_kind)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceGrantInfo {
    pub recipient: String,
    /// `Validator` | `Archive` | `Compute`.
    pub service_kind: String,
    pub total_grant: String,
    pub liquid_claimed: String,
    pub locked_remaining: String,
    pub earned_credit_total: String,
    pub earned_credit_used_for_unlock: String,
    /// min(locked_remaining, unused earned credit) — claimable via unlock now.
    pub unlockable_now: String,
    pub created_at_height: u64,
    /// `Active` | `Suspended` | `Forfeited` | `Completed`.
    pub status: String,
}

/// Service-grant eligibility snapshot for `(address, service_kind)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceGrantEligibilityInfo {
    pub address: String,
    pub service_kind: String,
    /// Whether claiming is enabled at all (`service_grants_enabled_from_height`).
    pub claiming_enabled: bool,
    /// Milestone counters (archive: PoR proofs; compute: settlement claims).
    pub por_proofs: u64,
    pub settlement_claims: u64,
    pub denied_disputes: u64,
    /// Milestone value already awarded (base units, decimal string).
    pub milestone_awarded: String,
    /// Whether this address is one of the excluded genesis validators
    /// (validator kind only).
    pub genesis_validator_excluded: bool,
}

/// No-key builder request for supply/service-grant transactions. The unsigned
/// tx is signed offline by `from`; no private keys touch the RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupplyBuildRequest {
    pub from: String,
    /// `validator` | `archive` | `compute` (case-insensitive).
    pub service_kind: String,
    pub fee: Option<u128>,
    pub nonce: Option<u64>,
    pub chain_id: Option<u64>,
}

/// One public, address-keyed registry label for an address (issue #64). Either
/// an institution/issuer **name** (`kind: "institution"`) or a **role/class**
/// label proven by a public registry (`kind: "role"`). Never fabricated: every
/// label comes from an existing public registry the address is registered in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressLabel {
    /// Display text — an institution/issuer name, or a role/class label.
    pub label: String,
    /// `"institution"` (a real registered name) or `"role"` (a role/class only).
    pub kind: String,
    /// Which public registry produced the label: `DocClassIssuer`,
    /// `EmploymentIssuer`, `TaxIssuer`, `FinanceIssuer`, or `NodeRegistry`.
    pub source: String,
    /// Registry status of the entry (e.g. `Active`, `Suspended`, `Revoked`).
    pub status: String,
}

/// Public registry labels resolved for a single address at read time (issue #64).
/// This is a **current** on-chain registry view — it does not assert the label
/// was valid at any historical transaction height. Point lookup only: the caller
/// must already know the address. The raw `address` is always echoed so callers
/// keep it visible/copyable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressLabelsInfo {
    /// The queried address, base58 (echoed for display alongside the label).
    pub address: String,
    /// Deterministic primary label for compact display: the first `Active`
    /// institution name, else the first `Active` label, else `null`.
    pub primary_label: Option<String>,
    /// All resolved labels, in a fixed source order.
    pub labels: Vec<AddressLabel>,
}

/// OmniNode `InferenceAttestation` record as exposed over RPC.
/// Wire-stable; all binary fields are hex-encoded with `0x` prefix
/// except `session_id` (UTF-8 string, OmniNode-defined) and addresses
/// (base58, chain default).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceAttestationInfo {
    /// OmniNode-supplied session identifier (UTF-8 string).
    pub session_id: String,
    /// Verifier's chain Address (base58 with checksum).
    pub verifier_address: String,
    /// `0x` + 64 hex chars of the model identity hash.
    pub model_hash: String,
    /// `0x` + 64 hex chars of the SNIP V2 Merkle root of the manifest blob.
    pub manifest_root: String,
    /// `0x` + 64 hex chars of the canonical response hash.
    pub response_hash: String,
    /// `0x` + 64 hex chars of the SNIP V2 Merkle root of the proof blob.
    pub proof_root: String,
    /// `0x` + 128 hex chars of the verifier's Ed25519 signature over
    /// `STAGE4_DOMAIN || bincode(digest)`.
    pub verifier_signature: String,
    /// Block height at which the chain included this attestation.
    pub included_at_height: u64,
    /// `0x` + 64 hex chars of the tx hash that committed this attestation.
    pub tx_hash: String,
    /// True iff `current_height >= included_at_height + finality_depth`, on
    /// the answering node's own head: the local-depth rule, not certified
    /// network finality (#270).
    pub finalized: bool,
    /// How the answering node decides `finalized`, as
    /// [`sumchain_consensus::FinalityMechanism::name`] — `"local-depth"` under
    /// protocol v1: local confirmation depth, not certified network finality.
    /// Added beside the existing fields, which keep their names and values.
    pub finality_mechanism: String,
}

/// Additive sponsor metadata for a **sponsored (v2)** inference attestation
/// (issue #95). Returned by `sum_getInferenceAttestationSponsor`; the RPC yields
/// `null` for v1 direct attestations (no sponsor) and for absent attestations.
/// Observability-only — the sponsor is never the attestation identity and
/// settlement never reads it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceAttestationSponsorInfo {
    /// Sponsor (outer tx payer) chain Address (base58 with checksum).
    pub sponsor_address: String,
    /// Block height at which the sponsored attestation was included.
    pub submitted_at_height: u64,
    /// `0x` + 64 hex chars of the outer (sponsor-signed) tx hash.
    pub tx_hash: String,
}

/// Builder request for a **sponsored** (v2) inference attestation (issue #79).
/// No private keys — the returned unsigned tx is signed offline by the
/// **sponsor/payer** (`from`), while the **verifier** is identified by
/// `verifier_public_key` and its `verifier_signature` over the digest. Sponsored
/// attestation changes who pays to submit, not who made the attestation. All
/// binary fields are `0x`+hex.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SponsoredAttestationBuildRequest {
    /// Sponsor/payer address (base58) — the outer tx sender + fee payer.
    pub from: String,
    /// OmniNode session identifier (UTF-8 string).
    pub session_id: String,
    /// `0x` + 64 hex — model identity hash.
    pub model_hash: String,
    /// `0x` + 64 hex — manifest Merkle root.
    pub manifest_root: String,
    /// `0x` + 64 hex — canonical response hash.
    pub response_hash: String,
    /// `0x` + 64 hex — proof Merkle root.
    pub proof_root: String,
    /// `0x` + 64 hex — the verifier's raw Ed25519 public key (attestation identity).
    pub verifier_public_key: String,
    /// `0x` + 128 hex — the verifier's signature over `DOMAIN_TAG || bincode(digest)`.
    pub verifier_signature: String,
    pub fee: Option<u128>,
}

/// Unsigned-tx build response for a sponsored attestation (issue #79).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SponsoredAttestationBuildResponse {
    /// Bincode-encoded unsigned `TransactionV2` (hex, `0x`-prefixed).
    pub unsigned_tx: String,
    /// Hash the sponsor signs (hex, `0x`-prefixed).
    pub signing_hash: String,
    /// Sponsor/payer address (base58).
    pub from: String,
    pub nonce: u64,
    pub fee: u128,
    pub chain_id: u64,
}

/// Status of a specific `InferenceAttestation` tx, queried by tx hash.
///
/// **Re-exported from `sumchain-primitives`** — the type and the pure
/// classifier function ([`sumchain_primitives::inference_attestation::classify_inference_attestation_status`])
/// live in primitives so the classifier can be unit-tested without
/// pulling in the storage / rocksdb transitive dependency chain. The
/// RPC layer just plumbs the chain's stored inputs into the classifier
/// and returns the result.
pub use sumchain_primitives::inference_attestation::InferenceAttestationStatusInfo;

/// Validator info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorInfo {
    pub public_key: String,
    pub address: String,
    /// Whether this validator is the PROJECTED proposer at `current_height`,
    /// computed by the engine from the current head state; not a statement
    /// about who signed an existing block (that is the block header's key).
    pub is_current_proposer: bool,
}

/// Validator set info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorSetInfo {
    pub validators: Vec<ValidatorInfo>,
    pub current_height: BlockHeight,
    /// Index of the PROJECTED proposer at `current_height` (see
    /// [`ValidatorInfo::is_current_proposer`]). Field name unchanged for
    /// client compatibility.
    pub current_proposer_index: usize,
}

/// Node info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Node version
    pub version: String,
    /// Chain ID
    pub chain_id: u64,
    /// Network name
    pub network: String,
    /// Local peer ID (if P2P is enabled)
    pub peer_id: Option<String>,
    /// Whether running as validator
    pub is_validator: bool,
    /// Current block height
    pub current_height: BlockHeight,
    /// Connected peer count
    pub peer_count: usize,
    /// Mempool size
    pub mempool_size: usize,
    /// Node uptime in seconds
    pub uptime_seconds: u64,
}

/// One access-list entry in `StorageFileInfoV2.access_list` (Plan v3.2 §3.1, §4).
/// Wire-shape mirror of `sumchain_primitives::AccessEntryV2` with the address
/// rendered as a base58 string and the encrypted bundle as `0x`-prefixed hex
/// (`None` → JSON `null` for Public files).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessEntryRpcV2 {
    /// Recipient address, base58.
    pub address: String,
    /// `Some("0x…")` for Private; `None` for Public. Always 80 bytes when Some.
    pub encrypted_key_bundle: Option<String>,
    /// Optional access expiry (block height); `None` = never expires.
    pub expires_at: Option<u64>,
}

/// Wire-shape response for `storage_getFileInfoV2` (Plan v3.2 §4, Ask 6).
/// Pagination on `access_list` lets very-Private files (~148-recipient cap)
/// fit comfortably under default RPC body limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageFileInfoV2 {
    /// Hex-encoded merkle root.
    pub merkle_root: String,
    /// Base58 owner.
    pub owner: String,
    pub plaintext_size_bytes: u64,
    pub stored_size_bytes: u64,
    pub chunk_count: u32,
    /// Locked Koppa for PoR settlement / abandonment refund.
    pub fee_pool: u64,
    /// Block height of `RegisterFilePendingV2`.
    pub created_at: u64,
    /// `Some(height)` once `ActivateFileV2` lands; `None` while Pending or Abandoned.
    pub activated_at_height: Option<u64>,
    /// `Some(height)` once `AbandonFileV2` lands; `None` while Pending or Active.
    /// Surfaced for off-chain indexers (SNIP `IngestOutcome::AbandonedOnChain`).
    pub abandoned_at_height: Option<u64>,
    /// Block height of the active-archive snapshot used for chunk assignment.
    pub assignment_height: u64,
    /// `0` = Public, `1` = Private.
    pub visibility: u8,
    /// `0` = Pending, `1` = Active, `2` = Abandoned.
    pub lifecycle: u8,
    /// Window of access-list entries from `[access_offset .. access_offset + access_limit)`.
    pub access_list: Vec<AccessEntryRpcV2>,
    /// Total entries in the file's access list (independent of the returned window).
    pub access_total: u32,
    /// Echoed back from the request.
    pub access_offset: u32,
    /// Reserved for `Ask 10` (file rotation); always JSON `null` in V2.
    pub predecessor_root: Option<String>,
}

/// One row of `storage_getPushableFilesV2` (Plan v3.2 §4, Ask 9). Slim — just
/// what an archive node needs to decide whether a push is worth accepting
/// without a follow-up `storage_getFileInfoV2` call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushableFileInfoV2 {
    pub merkle_root: String,
    pub chunk_count: u32,
    /// `0` = Pending (still ramping up), `1` = Active (resync push).
    /// Abandoned files are excluded from this RPC.
    pub lifecycle: u8,
    pub created_at: u64,
}

/// Request for `storage_buildReassignChunksV2` (issue #80) — a **no-key**
/// unsigned-tx builder for the owner-triggered `ReassignChunksV2` op. Handles no
/// private keys, performs no signing/execution, and does **no** owner/gate
/// pre-authorization beyond decoding `merkle_root` — the executor remains
/// authoritative. The Rust CLI wallet builds this tx locally and does not need
/// this method; it exists for non-Rust clients (e.g. a web SNIP wallet).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageBuildReassignChunksV2Request {
    /// File owner address (base58) — the signer/sender of the eventual tx.
    pub from: String,
    /// `0x`+hex (or bare hex) of the file's 32-byte merkle root.
    pub merkle_root: String,
    /// Optional fee in base units; defaults to the standard build fee.
    pub fee: Option<u128>,
}

/// Unsigned-tx build response for storage builders (issue #80). Mirrors the
/// governance / OmniNode builder shape: hex-encoded unsigned `TransactionV2` +
/// the signing hash the client signs. No keys, no signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageBuildResponse {
    /// Bincode-encoded unsigned `TransactionV2` (hex, `0x`-prefixed).
    pub unsigned_tx: String,
    /// Hash the client signs (hex, `0x`-prefixed).
    pub signing_hash: String,
    /// Signer/sender address (base58).
    pub from: String,
    pub nonce: u64,
    pub fee: u128,
    pub chain_id: u64,
}

/// Wire-shape response for `storage_getAssignmentCoverageV2` (Plan v3.2 §4).
/// SNIP V2 Phase 1b — surfaces the per-file coverage state that
/// `AcceptAssignmentV2` builds up and that `ActivateFileV2` gates on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssignmentCoverageV2 {
    pub chunk_count: u32,
    /// Popcount over the OR of all snapshot-active archive bitmaps.
    pub covered_count: u32,
    /// `covered_count == chunk_count && lifecycle == Pending`.
    pub can_activate_now: bool,
    /// `chunk_count - covered_count` over the whole file (not just the window).
    pub missing_total: u32,
    /// Echoed back. `missing_offset` is a chunk-index lower bound (NOT an
    /// offset into the filtered missing list) — see plan §4.
    pub missing_offset: u32,
    /// Ascending list of `i >= missing_offset` where coverage[i] == 0,
    /// capped at `missing_limit` from the request.
    pub missing_indices: Vec<u32>,
    /// One entry per archive in the file's **epoch-0** snapshot, kept
    /// epoch-0-only for backward-compatibility (issue #62). Reassignment-aware
    /// clients should read `per_epoch` instead. `per_archive` is always returned
    /// in full (bounded by snapshot size, typically O(10) entries).
    pub per_archive: Vec<ArchiveCoverageSummaryV2>,
    /// All assignment epoch heights, ascending (issue #62):
    /// `[assignment_height, ...reassignment heights]`. A file with no
    /// reassignment has exactly one entry.
    pub assignment_epochs: Vec<u64>,
    /// The latest assignment epoch height (== `assignment_epochs.last()`).
    pub latest_assignment_epoch: u64,
    /// The chain's coverage-gap predicate (issue #62): true iff an archive in
    /// the file's LATEST assignment epoch's snapshot is no longer currently
    /// active (it exited, was slashed or is unbonding). This is the same
    /// predicate `ReassignChunksV2` checks, and it is necessary but not
    /// sufficient for one to be accepted: the transaction is also refused
    /// below the reassignment activation gate (330), for an unknown file
    /// (331), from a sender other than the file owner (332), for an
    /// `Abandoned` file (333), and when the file was already reassigned at
    /// the same height (334). After a reassignment the latest snapshot is
    /// all-active, so this returns `false` until another archive leaves.
    pub reassignment_needed: bool,
    /// Per-epoch coverage detail (issue #62). Each entry's `per_archive` and
    /// `covered_count` are self-consistent for that epoch — no mixing of
    /// epoch-0 and reassignment-epoch data. The top-level `covered_count` /
    /// `missing_indices` are the aggregate across all epochs.
    pub per_epoch: Vec<AssignmentEpochCoverageV2>,
}

/// One epoch's coverage detail within `AssignmentCoverageV2.per_epoch` (issue
/// #62). `epoch_height` names the active-archive snapshot used for this epoch's
/// assignment (query `storage_getActiveNodesAtHeight(epoch_height)` to re-derive
/// it client-side).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssignmentEpochCoverageV2 {
    /// Block height of this epoch's assignment snapshot.
    pub epoch_height: u64,
    /// True for epoch 0 (the file's original `assignment_height`).
    pub is_epoch_zero: bool,
    /// Chunks covered by currently-Active attesters **in this epoch** only.
    pub covered_count: u32,
    /// Per-archive summary for this epoch's snapshot; `assigned_count` /
    /// `attested_count` are both scoped to this epoch.
    pub per_archive: Vec<ArchiveCoverageSummaryV2>,
}

/// One row of `AssignmentCoverageV2.per_archive`. Popcount summaries only;
/// raw bitmaps are never serialized into the RPC response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveCoverageSummaryV2 {
    /// Base58-encoded archive address.
    pub archive: String,
    /// Number of chunks assigned to this archive by the deterministic
    /// rendezvous-hash assignment function. `Some(n)` when the chain
    /// computed it (chunk_count <= `MAX_ASSIGNED_COUNT_CHUNK_COUNT`,
    /// currently 16,384); `None` for files large enough that the chain
    /// declines to compute — clients must run the assignment function
    /// locally for those files. Bounds RPC-call cost.
    pub assigned_count: Option<u32>,
    /// Popcount of this archive's attestation bitmap row, or 0 if no row yet.
    pub attested_count: u32,
    /// True iff this archive's node-registry status is currently `Active`.
    /// Snapshot-Slashed archives don't count toward `covered_count`.
    pub currently_active: bool,
}

/// Live consensus parameters as configured at this node, returned by
/// `chain_getChainParams`. Matches the chain's actual `ChainParams` —
/// reads from the node's live config, NOT hardcoded defaults — so SNIP
/// clients can pin their `assignment_replication_factor` etc. to whatever
/// the chain is actually using right now.
///
/// Wire shape is intentionally flat (no nested `staking`/`messaging`/`docclass`
/// sub-configs) since SNIP V2 clients don't use those. They can be added
/// later if needed without breaking the existing fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainParamsInfo {
    pub chain_id: u64,
    pub block_time_ms: u64,
    pub max_block_bytes: u64,
    pub max_txs_per_block: u32,
    pub min_fee: u128,
    pub finality_depth: u64,
    pub storage_fee_per_byte: u128,
    pub max_metadata_bytes: u64,
    // SNIP V2 params (Plan v3.2 §3.4).
    pub max_access_list_bytes: u64,
    pub activation_grace_blocks: u64,
    pub abandonment_fee_percent: u64,
    pub max_chunk_count_per_file: u32,
    pub max_chunk_indices_per_tx: u32,
    pub assignment_replication_factor: u32,
    /// Block height at which V2 storage ops become valid. `null` (JSON) or
    /// `None` (Rust) means V2 is disabled — every V2 tx receipts as
    /// `Failed(40)` at this chain. Clients use this to know whether to
    /// even attempt V2 ops, and (for hosted environments) at what height
    /// V2 will activate.
    pub v2_enabled_from_height: Option<u64>,
    /// Block height at which the OmniNode `InferenceAttestation` subprotocol
    /// activates.
    ///
    /// `null` (JSON) or `None` (Rust) means OmniNode is disabled.
    /// User-submitted `InferenceAttestation` txs are rejected at mempool
    /// admission with `OmniNodeNotActivated` and produce no receipt; any tx
    /// that bypasses admission and reaches executor dispatch receipts as
    /// `Failed(50)`.
    ///
    /// OmniNode clients read this to decide whether to attempt attestation
    /// submission, and (for hosted environments) at what height the
    /// subprotocol will activate. Additive field — appended after
    /// `v2_enabled_from_height`.
    pub omninode_enabled_from_height: Option<u64>,

    /// Block height at which the SRC-817/818 Education suite activates.
    ///
    /// `null` (JSON) / `None` (Rust) = education dormant: education txs
    /// are rejected at mempool admission (`EducationNotActivated`) /
    /// executor dispatch (`Failed(70)`). A height value means education
    /// ops are executable from that block onward.
    ///
    /// Operators read this to verify activation state on each validator
    /// post runtime-`genesis.json` edit (see
    /// `docs/SUBPROTOCOLS/EDUCATION-ACTIVATION.md`). Additive field —
    /// appended after `omninode_enabled_from_height`.
    pub education_enabled_from_height: Option<u64>,
    /// Governance activation gate (issue #50 / v2 #88-#92).
    pub governance_enabled_from_height: Option<u64>,
    /// Monetary-policy gate (800B correction): ReserveRelease* / MonetaryPolicyMint.
    pub monetary_policy_enabled_from_height: Option<u64>,
    /// Service-grant claiming gate (800B correction).
    pub service_grants_enabled_from_height: Option<u64>,
    /// Base OmniNode inference-settlement activation gate (issue #61). `null` /
    /// `None` means settlement ops are rejected (`Failed(350)`). Clients read
    /// this to know whether escrow-funded settlement is live.
    pub inference_settlement_enabled_from_height: Option<u64>,
    /// Consistency/plurality settlement mode gate (issue #77) — a separate
    /// post-supply extension of base settlement.
    pub inference_settlement_consistency_enabled_from_height: Option<u64>,
    /// Verifier bonding + slashing gate (issue #78) — a separate post-supply
    /// extension of base settlement.
    pub inference_verifier_bonding_enabled_from_height: Option<u64>,
    /// SRC-201 sponsored public-key registration gate (issue #145). `null` /
    /// `None` means `RegisterPublicKeySponsoredV1` is unavailable and rejects
    /// (`Failed(390)`); `Some(h)` means it executes from block height `h`.
    /// Operators read this to verify every validator observes the same
    /// activation configuration before the chosen height (mixed-version
    /// activation is forbidden). Additive field — appended after
    /// `inference_verifier_bonding_enabled_from_height`.
    pub messaging_sponsored_registration_enabled_from_height: Option<u64>,
    /// Sponsored inference attestation (v2 envelope) gate (issue #79; exposed
    /// for #135). `null` / `None` means the sponsored/relayed
    /// `InferenceAttestationV2` path is dormant and rejects free (`Failed(54)`);
    /// `Some(h)` means it executes from block height `h`. v1 attestation is
    /// governed only by `omninode_enabled_from_height`. Read straight from the
    /// chain's live `ChainParams`, like every other gate here. Additive field —
    /// appended after `messaging_sponsored_registration_enabled_from_height`.
    pub omninode_sponsored_attestation_enabled_from_height: Option<u64>,
    /// Configured governance parameters, when present in the deployed genesis.
    pub governance: Option<GovernanceParamsInfo>,
}

/// Public snapshot of the configured `GovernanceParams` (no key material; the
/// treasury is reported only as configured/not, to avoid implying a controller).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceParamsInfo {
    pub validator_authority_threshold_bps: u16,
    pub quorum_bps: u16,
    pub pass_threshold_bps: u16,
    pub voting_period_blocks: u64,
    pub max_snapshot_holders: u32,
    /// Native-eligibility Koppa floor (base units, decimal string).
    pub min_koppa_for_eligibility: String,
    /// Proposal bond (base units, decimal string).
    pub proposal_bond: String,
    pub treasury_configured: bool,
}

/// One archive-node record as returned by `storage_getActiveNodesAtHeight`
/// (Phase 0b, SNIP V2 Ask 15). Mirrors `sumchain_primitives::NodeRecord` with
/// fields rendered for JSON consumers — addresses base58-encoded, balance as
/// a native `u64` (no string wrapping), role/status as Rust `Debug`-cased
/// strings (`"ArchiveNode"`, `"Active"`, `"Slashed"`).
///
/// Lookup contract is the SNIP-facing one, locked by JSON shape tests in
/// [crate::server] — adding fields requires bumping the contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRecordInfo {
    /// Operator address, base58-encoded.
    pub address: String,
    /// Role string — currently always `"ArchiveNode"` here, but kept generic
    /// so we don't have to bump the wire shape if other roles join later.
    pub role: String,
    /// Staked balance in Koppa base units.
    pub staked_balance: u64,
    /// Status string: `"Active"` or `"Slashed"`.
    pub status: String,
    /// Block height the node was registered at (post Phase 0a fix; will be
    /// non-zero for archives registered after that fix landed).
    pub registered_at: BlockHeight,
}

/// Pending archive-node unbonding record as returned by
/// `storage_getArchiveUnbonding` (issue #20). Mirrors
/// [`sumchain_primitives::ArchiveUnbondingRecord`] for JSON consumers — the
/// operator address is base58-encoded and all amounts/heights are native `u64`.
///
/// `remaining_amount` is what `WithdrawUnbonded` will credit back; it starts
/// equal to `amount` and is reduced if the archive is slashed for an expired
/// challenge while unbonding. Withdrawal is permitted once chain height reaches
/// `unlock_height`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveUnbondingInfo {
    /// Archive-node operator address, base58-encoded.
    pub operator: String,
    /// Amount that began unbonding (the node's full stake at `BeginUnstake`).
    pub amount: u64,
    /// Height at which unbonding began.
    pub started_height: BlockHeight,
    /// Height at/after which `WithdrawUnbonded` is allowed.
    pub unlock_height: BlockHeight,
    /// Amount still withdrawable, reduced by any slashes during unbonding.
    pub remaining_amount: u64,
}

/// Block-height info for `chain_getBlockHeight` (Phase 0b, SNIP V2 Ask 8).
///
/// Returns the requested height (latest or finalized) along with a tag echoing
/// which view was returned. Callers that don't care can leave `finality` unset
/// in the request and will get the latest height.
///
/// **What "finalized" means:** the highest block this node has finalized under
/// the PoA engine's local-depth rule (a block is final once this node's own
/// head is `finality_depth` blocks above it). It is NOT certified network
/// finality: there are no votes and no certificate, another node may report a
/// different height, and the operator rollback command can lower it (#270). The `"finalized"` view
/// says so in `finality_mechanism`; the `"latest"` view makes no finality claim
/// and carries no label. The experimental BFT engine, whose `current_height()`
/// is one past its head, is refused at startup (#271), so `"latest"` is the
/// head on every serving node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockHeightInfo {
    pub height: BlockHeight,
    /// "finalized" or "latest" — echoes which view the caller asked for.
    pub finality: String,
    /// On the `"finalized"` view only: how this node decided `height` is final,
    /// as [`sumchain_consensus::FinalityMechanism::name`] — `"local-depth"`
    /// under protocol v1. Absent from the `"latest"` view, which is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finality_mechanism: Option<String>,
}

/// `chain_getActivationStatus` — the activation parameters this node is running
/// under, as one comparable value plus the heights behind it.
///
/// An activation height coordinates a consensus change only if every validator
/// holds the same one. They are distributed as a runtime `genesis.json` per
/// validator; before this, comparing them meant reading two files field by
/// field, and a mistyped digit stayed invisible until blocks were refused at
/// the height it named.
///
/// The `digest` is the comparison. Two operators read one hex string to each
/// other, or a monitor scrapes it from both nodes; identical means identical
/// configuration. It is deliberately not a consensus value — nothing rejects a
/// peer over it — because the chain already rejects the blocks a disagreement
/// produces. This is the earlier signal, available before the height arrives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivationStatusInfo {
    /// Domain-separated digest over the chain identity and every activation
    /// height. The value to compare between nodes.
    pub digest: String,
    /// Domain-separated digest over the chain identity, every activation height
    /// AND every consensus-relevant constant compiled into this BINARY
    /// (`sumchain_state::protocol_digest`).
    ///
    /// `digest` above answers "do our genesis files agree". This answers "do our
    /// binaries enforce the same activation heights and compiled limits". Two
    /// binaries built from different commits can report the same `digest` and
    /// different `protocol_digest`. It is folded into `handshake_digest`, which
    /// is the value peers compare.
    pub protocol_digest: String,
    /// The value this node declares to its peers at the sync handshake, and
    /// compares theirs against: BLAKE3-256 of `"sumchain/protocol-digest/v2"`,
    /// `protocol_digest` and the running consensus-configuration commitment
    /// (`chain_getConsensusConfig.running_commitment`)
    /// (`sumchain_consensus::consensus_config::handshake`).
    ///
    /// It answers "do our nodes run the same consensus configuration": two
    /// nodes that differ only in a non-gate genesis value such as `min_fee`
    /// report the same `protocol_digest` and different `handshake_digest`, and
    /// refuse each other. A monitor scraping it sees exactly what the nodes
    /// compare. Not a consensus value: nothing in a block holds it.
    pub handshake_digest: String,
    pub chain_id: u64,
    /// Chain height this status was read at, so a scrape carries its own
    /// context.
    pub current_height: BlockHeight,
    /// Every gate this binary knows, in the digest's fixed order. `height` is
    /// `null` for a gate that is dormant — distinct from `0`, which is "active
    /// from genesis".
    pub gates: Vec<ActivationGateInfo>,
}

/// One activation gate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivationGateInfo {
    pub gate: String,
    pub height: Option<u64>,
    /// Whether the chain has reached it. `false` for a dormant gate.
    pub active: bool,
}

/// `chain_getSyncCapability` — what this node may claim about its own history.
///
/// A node seeded from a snapshot holds canonical state and NO undo records, and
/// cannot reconstruct state below the height it was seeded at. Both bound what
/// it may advertise and what it may serve, and neither is visible from outside
/// unless the node says so.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncCapabilityInfo {
    /// Height a snapshot was imported at, or `null` for a node that executed
    /// its own history.
    pub imported_at: Option<BlockHeight>,
    /// Whether this binary's snapshot format can perform a fast sync at all.
    /// `false` while the format does not carry every state family a sync needs.
    pub fast_sync_available: bool,
    /// Families a sync requires and this format does not carry.
    pub missing_families: Vec<String>,
    /// Lowest height this node can answer a historical STATE question for.
    /// `null` means no restriction.
    pub state_history_floor: Option<BlockHeight>,
    /// First height this node holds an undo record for. `null` means no
    /// restriction.
    pub journal_history_begins_at: Option<BlockHeight>,
    /// Deepest reorg this node may ADVERTISE at `current_height`.
    pub usable_reorg_depth: u64,
    pub current_height: BlockHeight,
    /// Account rows stored in `cf::STATE`.
    ///
    /// The number the account-state commitment folds once per block, and the
    /// number its per-block cost is linear in. Not the count of accounts holding
    /// value: a row whose balance and nonce are both zero costs exactly as much
    /// to fold as one that holds the whole supply. Exposed so the operational
    /// threshold on it can be monitored rather than estimated.
    pub account_rows: u64,
    /// What an operator seed did to this node's SRC-201 public-key registry, or
    /// `null` on a node whose registry came from its own execution.
    ///
    /// The family is read by consensus, so two nodes holding different
    /// registries produce different receipts for identical blocks. Served here
    /// because this is where a peer already asks what a node may claim about its
    /// own history, and because comparing digests answers "were we seeded from
    /// the same set?" before the first messaging transaction rather than after a
    /// diverged state root.
    pub messaging_registry_seed: Option<MessagingRegistrySeedInfo>,
}

/// Operator-applied provenance for this node's SRC-201 public-key registry.
///
/// Present only on a node where `sumchain import-registered-keys` ran. That
/// command refuses above genesis height and into a non-empty registry, so the
/// presence of this object means an INITIAL CONDITION was applied, not that
/// executed state was rewritten.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessagingRegistrySeedInfo {
    /// Height the database was at when the seed was applied. Zero by
    /// construction.
    pub seeded_at_height: BlockHeight,
    /// How many registrations were written.
    pub key_count: u64,
    /// blake3, in hex, over the seeded set in address order. The value two
    /// validators compare: equal digests mean equal registries.
    pub digest: String,
}

/// `chain_getConsensusConfig` — the consensus configuration this node runs
/// and the baseline its database recorded (#268).
///
/// Local accountability, not network agreement: `status` is
/// `unverified-local-baseline`, meaning the node computed the value from its
/// own genesis and binary. Equal commitments on two nodes mean equal rules;
/// nothing here shows that any two nodes were compared.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusConfigInfo {
    /// Encoding schema of the recorded baseline (and of `running_commitment`).
    pub schema: u16,
    /// `unverified-local-baseline`, or `not-recorded` before the first start
    /// that records one.
    pub status: String,
    /// Always `false` in this release: nothing binds the commitment to peers.
    pub network_agreement: bool,
    /// The recorded baseline commitment, hex.
    pub commitment: Option<String>,
    /// Height at which this database first recorded a baseline.
    pub baseline_height: Option<BlockHeight>,
    /// The commitment first recorded.
    pub initial_commitment: Option<String>,
    /// What THIS process computes from the genesis it was started with, in
    /// the schema this binary writes.
    pub running_commitment: Option<String>,
    /// Whether the running configuration equals the recorded baseline,
    /// compared in the schema the record holds, as the startup check compares.
    /// A record of an older schema that carries the running rules matches,
    /// although its commitment differs from `running_commitment`.
    pub matches_baseline: Option<bool>,
    /// The rules the running engine implements, as named rule codes.
    pub rules: ConsensusRulesInfo,
    /// Every field of the recorded baseline: scalars as values, byte strings,
    /// lists and addresses as a digest only.
    pub fields: Vec<ConsensusConfigFieldInfo>,
    /// The append-only transition history, oldest first.
    pub transitions: Vec<ConsensusConfigTransitionInfo>,
}

/// Rule codes, named.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusRulesInfo {
    pub engine: String,
    pub finality: String,
    pub finality_depth: Option<u64>,
    pub quorum: String,
    pub fork_choice: String,
    pub proposer: String,
    pub membership: String,
    pub unfinalized_production: String,
    pub block_timestamp: String,
    pub protocol_version: Option<u16>,
}

/// One configuration field.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusConfigFieldInfo {
    pub id: u16,
    pub name: String,
    pub value: String,
}

/// One accepted change to the baseline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusConfigTransitionInfo {
    pub seq: u64,
    /// `gate-reschedule` or `operator-acknowledged`.
    pub kind: String,
    pub at_height: BlockHeight,
    pub from: String,
    pub to: String,
    pub changed_fields: Vec<String>,
}

/// Transaction status V2 for `chain_getTransactionStatus` (Phase 0b, SNIP V2 Ask 11).
///
/// Distinguishes mempool / included-but-unfinalized / finalized states so
/// clients don't have to compose `get_receipt` + `is_block_finalized` themselves.
///
/// `Dropped`: this node's pool evicted the transaction above a gap in its
/// account's or its named sender's nonces (`GAP_HOLD_SELECTIONS`), with no
/// receipt, and has not admitted it since. The node keeps a bounded,
/// in-memory history of such evictions (at most as many entries as its pool
/// has places, the oldest forgotten first; empty after a restart), so the
/// same transaction may later read `Unknown`. A canonical receipt takes
/// precedence, then a place in the pool (`Pending`). `Dropped` is a local
/// observation: another node may still hold the transaction or carry it in a
/// block. It is not proof of non-delivery; clients must not sign a new
/// transaction for the same intent because of it alone, and should keep
/// checking the canonical receipt and what their intent needs (for a
/// sponsored envelope, the sender's messaging nonce and whether the message
/// executed). Other evictions (a full pool, revalidation after a chain
/// switch) are not recorded and read `Unknown`.
///
/// `Failed { block_height }` reports the block in which the failure was
/// recorded but does **not** encode whether that block is finalized. Under
/// PoA (depth=3 by default) a `Failed` receipt in an unfinalized block can
/// still disappear on reorg — even though the failure modes are deterministic
/// against pre-state, a reorg replaces the entire block, so the failed receipt
/// goes with it (the same tx might re-enter the mempool or land in a
/// successor block).
///
/// **SNIP guidance:** treat `Failed` as terminal only once
/// `block_height <= chain_getBlockHeight("finalized").height`. Until that
/// inequality holds, `Failed` should be treated as a *probable* terminal
/// state that may revert to `Pending` or `Unknown` after a reorg.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TxStatusV2 {
    /// We have no record of this hash (never seen, or evicted from mempool without trace).
    Unknown,
    /// In the mempool, awaiting inclusion.
    Pending,
    /// Included in a block but not yet finalized — may reorg under PoA.
    Included { block_height: BlockHeight },
    /// The block is at or below this node's local finalized height (the
    /// local-depth rule: `finality_depth` blocks on top of it on THIS node).
    /// Not certified network finality (#270).
    Finalized {
        block_height: BlockHeight,
        /// How this node decided the block is final, as
        /// [`sumchain_consensus::FinalityMechanism::name`] — `"local-depth"`
        /// under protocol v1. Added beside the existing fields, which keep
        /// their names and values.
        finality_mechanism: String,
    },
    /// Executed and reverted, or rejected pre-execution.
    Failed { block_height: Option<BlockHeight>, reason: String },
    /// Evicted from this node's pool above a gap, with no receipt, and not
    /// admitted since: a local observation (see the type's documentation).
    Dropped,
}

/// Finality info for `get_finality`.
///
/// Every height here is this node's local view (#270): `finalized_height` is
/// the highest block this node has finalized under the local-depth rule, not a
/// height any validator quorum certified. `finality_mechanism` names the rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalityInfo {
    /// Last finalized block height (local finality, see above)
    pub finalized_height: BlockHeight,
    /// Last finalized block hash
    pub finalized_hash: String,
    /// Current block height (head)
    pub current_height: BlockHeight,
    /// Finality depth (number of confirmations required)
    pub finality_depth: u64,
    /// Number of blocks awaiting finality
    pub pending_finality: u64,
    /// How this node decides finality, as
    /// [`sumchain_consensus::FinalityMechanism::name`] — `"local-depth"` under
    /// protocol v1: local confirmation depth, not certified network finality.
    pub finality_mechanism: String,
}

/// Peer info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPeerInfo {
    /// Peer ID
    pub peer_id: String,
    /// Known addresses
    pub addresses: Vec<String>,
    /// Connection state
    pub state: String,
    /// Connection direction (inbound/outbound)
    pub direction: Option<String>,
    /// Reputation score
    pub score: i64,
    /// Seconds since first seen
    pub first_seen_secs: u64,
    /// Seconds since last seen
    pub last_seen_secs: u64,
    /// Number of successful connections
    pub successful_connections: u32,
    /// Number of failed connections
    pub failed_connections: u32,
    /// Whether peer is banned
    pub is_banned: bool,
    /// Tags/labels for this peer
    pub tags: Vec<String>,
}

/// P2P network stats for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pStats {
    /// Total known peers
    pub total_known_peers: usize,
    /// Currently connected peers
    pub connected_peers: usize,
    /// Inbound connections
    pub inbound_connections: usize,
    /// Outbound connections
    pub outbound_connections: usize,
    /// Banned peers count
    pub banned_peers: usize,
    /// Maximum total connections allowed
    pub max_connections: usize,
    /// Maximum inbound connections allowed
    pub max_inbound: usize,
    /// Maximum outbound connections allowed
    pub max_outbound: usize,
}

// ============================================================================
// NFT (SUM-721) Types
// ============================================================================

/// NFT collection info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftCollectionInfo {
    /// Collection ID (hex)
    pub collection_id: String,
    /// Collection name
    pub name: String,
    /// Collection symbol
    pub symbol: String,
    /// Collection description
    pub description: String,
    /// Owner address
    pub owner: String,
    /// Maximum supply (0 = unlimited)
    pub max_supply: u64,
    /// Current total supply
    pub total_supply: u64,
    /// Whether tokens can be transferred
    pub transferable: bool,
    /// Whether tokens can be burned
    pub burnable: bool,
    /// Whether metadata can be updated
    pub metadata_updatable: bool,
    /// Royalty in basis points (100 = 1%)
    pub royalty_bps: u16,
    /// Royalty recipient address
    pub royalty_recipient: String,
    /// Base URI for metadata
    pub base_uri: Option<String>,
    /// Creation timestamp (milliseconds)
    pub created_at: u64,
}

/// NFT token info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftTokenInfo {
    /// Collection ID (hex)
    pub collection_id: String,
    /// Token ID
    pub token_id: u64,
    /// Current owner address
    pub owner: String,
    /// Original creator address
    pub creator: String,
    /// Token metadata (JSON string or hex for binary)
    pub metadata: String,
    /// Whether this is a certified document
    pub is_document: bool,
    /// Token URI type (onchain, ipfs, url)
    pub uri_type: String,
    /// Token URI value
    pub uri_value: Option<String>,
    /// Approved address for transfer
    pub approved: Option<String>,
    /// Whether token is locked
    pub locked: bool,
    /// Number of transfers
    pub transfer_count: u32,
    /// Minting timestamp (milliseconds)
    pub minted_at: u64,
}

/// List of tokens owned by an address
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftOwnerTokens {
    /// Owner address
    pub owner: String,
    /// Total count of tokens owned
    pub count: u64,
    /// List of (collection_id, token_id) pairs
    pub tokens: Vec<NftTokenRef>,
}

/// Reference to an NFT token
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftTokenRef {
    /// Collection ID (hex)
    pub collection_id: String,
    /// Token ID
    pub token_id: u64,
}

/// NFT operation result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftOperationResult {
    /// Transaction hash
    pub tx_hash: String,
    /// Whether operation succeeded
    pub success: bool,
    /// Collection ID (if applicable)
    pub collection_id: Option<String>,
    /// Token ID (if applicable)
    pub token_id: Option<u64>,
    /// Error message if failed
    pub error: Option<String>,
}

// ============================================================================
// SRC-20 Token Types
// ============================================================================

/// SRC-20 token info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenInfo {
    /// Token ID (hex)
    pub token_id: String,
    /// Token name
    pub name: String,
    /// Token symbol
    pub symbol: String,
    /// Decimal places
    pub decimals: u8,
    /// Token owner address
    pub owner: String,
    /// Current total supply
    pub total_supply: String,
    /// Maximum supply (0 = unlimited)
    pub max_supply: String,
    /// Whether new tokens can be minted
    pub mintable: bool,
    /// Whether tokens can be burned
    pub burnable: bool,
    /// Whether the token can be paused
    pub pausable: bool,
    /// Whether token transfers are currently paused
    pub paused: bool,
    /// Creation timestamp (milliseconds)
    pub created_at: u64,
    /// Creation block height
    pub created_at_block: u64,
}

/// Token balance for a specific holder
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenBalance {
    /// Token ID (hex)
    pub token_id: String,
    /// Token symbol
    pub symbol: String,
    /// Decimal places
    pub decimals: u8,
    /// Balance in base units
    pub balance: String,
}

/// Token allowance info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenAllowance {
    /// Token ID (hex)
    pub token_id: String,
    /// Owner address
    pub owner: String,
    /// Spender address
    pub spender: String,
    /// Allowance amount in base units
    pub allowance: String,
}

/// List of tokens owned by an address
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenHoldings {
    /// Owner address
    pub owner: String,
    /// Total count of different tokens held
    pub count: u64,
    /// List of token balances
    pub tokens: Vec<TokenBalance>,
}

/// Token transfer event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenTransferEvent {
    /// Token ID (hex)
    pub token_id: String,
    /// From address
    pub from: String,
    /// To address
    pub to: String,
    /// Amount transferred
    pub amount: String,
    /// Block height
    pub block_height: u64,
    /// Transaction hash
    pub tx_hash: String,
}

/// Token operation result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenOperationResult {
    /// Transaction hash
    pub tx_hash: String,
    /// Whether operation succeeded
    pub success: bool,
    /// Token ID (if applicable)
    pub token_id: Option<String>,
    /// Error message if failed
    pub error: Option<String>,
}

// ============================================================================
// Smart Contract (SUMC) Types
// ============================================================================

/// Contract info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractInfo {
    /// Contract address
    pub address: String,
    /// Code hash (hex)
    pub code_hash: String,
    /// Owner address
    pub owner: String,
    /// Contract balance in Koppa
    pub balance: String,
    /// Whether the contract is upgradeable
    pub upgradeable: bool,
    /// Deployment timestamp (milliseconds)
    pub deployed_at: u64,
    /// Deployment block height
    pub deployed_at_block: u64,
}

/// Contract deployment result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractDeployResult {
    /// Transaction hash
    pub tx_hash: String,
    /// Deployed contract address
    pub contract_address: String,
    /// Code hash (hex)
    pub code_hash: String,
    /// Gas used
    pub gas_used: u64,
    /// Whether deployment succeeded
    pub success: bool,
    /// Error message if failed
    pub error: Option<String>,
}

/// Contract call result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractCallResult {
    /// Transaction hash (for write calls)
    pub tx_hash: Option<String>,
    /// Return data (hex encoded)
    pub return_data: String,
    /// Gas used
    pub gas_used: u64,
    /// Whether call succeeded
    pub success: bool,
    /// Error message if failed
    pub error: Option<String>,
    /// Events emitted during execution
    pub events: Vec<ContractEventInfo>,
}

/// Contract event info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractEventInfo {
    /// Contract that emitted the event
    pub contract: String,
    /// Event topics (hex encoded)
    pub topics: Vec<String>,
    /// Event data (hex encoded)
    pub data: String,
}

/// View call request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewCallRequest {
    /// Contract address
    pub contract: String,
    /// Method name to call
    pub method: String,
    /// Arguments (hex encoded)
    pub args: String,
    /// Optional caller address (for access control)
    pub from: Option<String>,
}

/// Contract storage query result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractStorageResult {
    /// Contract address
    pub contract: String,
    /// Storage key (hex)
    pub key: String,
    /// Storage value (hex), None if not found
    pub value: Option<String>,
}

/// Gas estimation result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GasEstimateResult {
    /// Estimated gas needed
    pub gas_estimate: u64,
    /// Gas price in Koppa per gas unit
    pub gas_price: String,
    /// Total estimated cost in Koppa
    pub total_cost: String,
}

// ============================================================================
// Staking Types
// ============================================================================

/// Staking validator info for RPC responses (includes stake info)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StakingValidatorInfo {
    /// Validator's public key (hex)
    pub pubkey: String,
    /// Validator's address (base58)
    pub address: String,
    /// Self-staked amount in base units
    pub stake: String,
    /// Commission rate in basis points (100 = 1%)
    pub commission_bps: u16,
    /// Validator status (Active, Inactive, Jailed, Unbonding)
    pub status: String,
    /// Block height when validator joined
    pub joined_at: u64,
    /// Block height when validator can unjail (0 if not jailed)
    pub jailed_until: u64,
    /// Number of times this validator has been slashed
    pub slash_count: u32,
    /// Accumulated rewards (not yet claimed)
    pub pending_rewards: String,
    /// Optional metadata (e.g., name, website)
    pub metadata: Option<String>,
}

/// Staking summary for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StakingSummary {
    /// Total number of validators
    pub total_validators: usize,
    /// Number of active validators
    pub active_validators: usize,
    /// Total staked amount across all validators
    pub total_stake: String,
    /// Minimum stake required to be a validator
    pub min_validator_stake: String,
    /// Maximum number of validators allowed
    pub max_validators: u32,
    /// Current unbonding period in blocks
    pub unbonding_period: u64,
}

/// Staking parameters info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StakingParamsInfo {
    /// Minimum stake required to be a validator
    pub min_validator_stake: String,
    /// Maximum number of active validators
    pub max_validators: u32,
    /// Unbonding period in blocks
    pub unbonding_period: u64,
    /// Maximum commission rate in basis points
    pub max_commission_bps: u16,
    /// Slash penalty for double signing (basis points)
    pub double_sign_slash_bps: u16,
    /// Slash penalty for downtime (basis points)
    pub downtime_slash_bps: u16,
    /// Jail duration for double signing (blocks)
    pub double_sign_jail_duration: u64,
    /// Jail duration for downtime (blocks)
    pub downtime_jail_duration: u64,
    /// Number of missed blocks before downtime slash
    pub downtime_threshold: u64,
}

// ============================================================================
// Delegation Types
// ============================================================================

/// Delegation info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationRpcInfo {
    /// Delegator address (base58)
    pub delegator: String,
    /// Validator address (base58)
    pub validator_address: String,
    /// Validator public key (hex)
    pub validator_pubkey: String,
    /// Delegated amount in base units
    pub amount: String,
    /// Pending rewards in base units
    pub pending_rewards: String,
    /// Block height when delegation started
    pub delegated_at: u64,
}

/// Unbonding delegation info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnbondingDelegationRpcInfo {
    /// Delegator address (base58)
    pub delegator: String,
    /// Validator address (base58)
    pub validator_address: String,
    /// Validator public key (hex)
    pub validator_pubkey: String,
    /// Amount being unbonded in base units
    pub amount: String,
    /// Block height when unbonding completes
    pub completion_height: u64,
    /// Whether unbonding is complete
    pub is_complete: bool,
}

/// Delegator summary for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegatorSummary {
    /// Delegator address (base58)
    pub delegator: String,
    /// Total amount delegated across all validators
    pub total_delegated: String,
    /// Total pending rewards across all validators
    pub total_pending_rewards: String,
    /// Total amount in unbonding
    pub total_unbonding: String,
    /// Number of active delegations
    pub delegation_count: usize,
    /// Number of pending unbondings
    pub unbonding_count: usize,
}

/// Validator delegation summary for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorDelegationSummary {
    /// Validator public key (hex)
    pub validator_pubkey: String,
    /// Validator address (base58)
    pub validator_address: String,
    /// Total delegated to this validator
    pub total_delegated: String,
    /// Number of delegators
    pub delegator_count: usize,
}

// ============================================================================
// Slashing Types
// ============================================================================

/// Slashing record info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlashingRecordRpcInfo {
    /// Validator public key (hex)
    pub validator_pubkey: String,
    /// Validator address (base58)
    pub validator_address: String,
    /// Evidence type (DoubleSign or Downtime)
    pub evidence_type: String,
    /// Block height when slashing occurred
    pub slashed_at: u64,
    /// Amount slashed from validator stake
    pub validator_slash_amount: String,
    /// Amount slashed from delegations
    pub delegation_slash_amount: String,
    /// Block height until validator is jailed
    pub jailed_until: u64,
    /// Whether validator is permanently jailed (tombstoned)
    pub tombstoned: bool,
    /// Slash fraction in basis points (100 = 1%)
    pub slash_fraction_bps: u16,
}

/// Validator signing info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorSigningRpcInfo {
    /// Validator public key (hex)
    pub validator_pubkey: String,
    /// Validator address (base58)
    pub validator_address: String,
    /// Block height when validator started signing
    pub start_height: u64,
    /// Index offset for missed blocks tracking
    pub index_offset: u64,
    /// Number of missed blocks in current window
    pub missed_blocks_counter: u64,
    /// Whether validator is tombstoned (permanently jailed)
    pub tombstoned: bool,
    /// Block height until validator is jailed (0 if not jailed)
    pub jailed_until: u64,
}

/// Slashing summary for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlashingSummary {
    /// Total number of slashing events
    pub total_slashing_events: usize,
    /// Total amount slashed from validators
    pub total_validator_slashed: String,
    /// Total amount slashed from delegations
    pub total_delegation_slashed: String,
    /// Number of tombstoned validators
    pub tombstoned_count: usize,
    /// Number of currently jailed validators
    pub jailed_count: usize,
}

// ============================================================================
// Validator Set Types
// ============================================================================

/// Validator entry in a validator set for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorSetEntryRpcInfo {
    /// Validator public key (hex)
    pub pubkey: String,
    /// Validator address (base58)
    pub address: String,
    /// Total voting power (stake + delegations)
    pub voting_power: String,
    /// Commission rate in basis points
    pub commission_bps: u16,
    /// Voting power percentage in basis points (100 = 1%)
    pub power_percentage_bps: u16,
}

/// Active validator set for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorSetRpcInfo {
    /// Epoch number
    pub epoch: u64,
    /// Block height when set became active
    pub active_from: u64,
    /// List of validators
    pub validators: Vec<ValidatorSetEntryRpcInfo>,
    /// Total voting power in the set
    pub total_voting_power: String,
    /// Proposer seed (hex)
    pub proposer_seed: String,
}

/// Epoch info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochInfo {
    /// Current epoch number
    pub current_epoch: u64,
    /// Current block height
    pub current_height: u64,
    /// Epoch length in blocks
    pub epoch_length: u64,
    /// First block of current epoch
    pub epoch_start_height: u64,
    /// Last block of current epoch
    pub epoch_end_height: u64,
    /// Blocks remaining in current epoch
    pub blocks_remaining: u64,
    /// Whether stake-weighted selection is enabled
    pub stake_weighted_selection: bool,
}

// ============================================================================
// BR1 Beacon / DKG RPC Types (#127)
// ============================================================================
//
// Read-only views of the beacon rows committed state holds, and of the one
// value derived from them (`BeaconGroupKeyInfo`). Every byte field is
// `0x`-prefixed hex. `epoch` is the beacon epoch of the genesis
// `beacon_schedule`, not the `epoch_getInfo` epoch.

/// One finalized beacon round, as committed state holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconOutputInfo {
    /// Beacon epoch.
    pub epoch: u64,
    /// Round within the epoch.
    pub round: u64,
    /// The 32-byte beacon output `beacon_r`.
    pub output: String,
    /// The combined round signature `Σ_r` the output was derived from:
    /// canonical compressed G2, 96 bytes.
    pub sigma_r: String,
}

/// An epoch's group public key and the `QUAL` it is summed over.
///
/// Not a stored value: the runtime's own `QUAL` determination over the
/// epoch's committed DKG rows, made once those rows can no longer change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconGroupKeyInfo {
    /// Beacon epoch.
    pub epoch: u64,
    /// `PK_E = Σ_{i∈QUAL} C_{i,0}`: canonical compressed G1, 48 bytes.
    pub group_key: String,
    /// Qualified dealer indices, ascending: every member that dealt and was
    /// not disqualified.
    pub qual: Vec<u32>,
}

/// The membership snapshot the beacon froze for an epoch at its boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconMembershipSnapshotInfo {
    /// Beacon epoch.
    pub epoch: u64,
    /// Committee size `n`: the number of members.
    pub n: u32,
    /// Member identities, 32 bytes each, in membership order: position `j` is
    /// membership index `j`, whose share evaluation point is `x_j = j + 1`.
    pub members: Vec<String>,
}

/// The authenticated record reference stored with a key, a deal or a piece of
/// equivocation evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconSignedRecordInfo {
    /// Signer identity, 32 bytes: the signing transaction's public key.
    pub signer: String,
    /// Hash of the signed transaction that carried the record, 32 bytes.
    pub tx_ref: String,
    /// The canonical carrier bytes that transaction carried.
    pub carrier: String,
}

/// A registered epoch encryption key `EK_j`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgKeyInfo {
    /// Membership index `j`.
    pub validator_index: u32,
    /// `EK_j`, canonical compressed G1, 48 bytes.
    pub ek: String,
    /// The registration that was accepted.
    pub record: BeaconSignedRecordInfo,
}

/// An accepted deal from dealer `i` to recipient `j`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgDealInfo {
    /// Dealer index `i`.
    pub dealer_i: u32,
    /// Recipient index `j`.
    pub recipient_j: u32,
    /// The dealer's Feldman commitments `C_{i,0..T-1}`, canonical compressed
    /// G1, 48 bytes each.
    pub commitments: Vec<String>,
    /// ECIES carrier `R_ij`, canonical compressed G1, 48 bytes.
    pub r_ij: String,
    /// ECIES ciphertext `ct_ij`, 48 bytes.
    pub ct_ij: String,
    /// The deal that was accepted.
    pub record: BeaconSignedRecordInfo,
}

/// A `(dealer, recipient)` pair whose complaint was adjudicated with effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgComplaintPairInfo {
    /// Dealer index `i`.
    pub dealer_i: u32,
    /// Recipient (complainant) index `j`.
    pub recipient_j: u32,
}

/// Retained evidence of two conflicting key registrations by one member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgKeyEquivocationInfo {
    /// Membership index that equivocated.
    pub validator_index: u32,
    /// The registration that stayed authoritative.
    pub first: BeaconSignedRecordInfo,
    /// The conflicting registration.
    pub second: BeaconSignedRecordInfo,
}

/// Retained evidence of two conflicting deals by one dealer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgDealEquivocationInfo {
    /// Dealer index `i`.
    pub dealer_i: u32,
    /// The deal that was accepted first.
    pub first: BeaconSignedRecordInfo,
    /// The conflicting deal.
    pub second: BeaconSignedRecordInfo,
}

/// Every DKG row committed state holds for one beacon epoch.
///
/// A record of what was accepted, not a reconstruction: complaint bodies and
/// partial signatures are not persisted and so are absent, and nothing derived
/// from these rows — `QUAL`, the group key, verification keys — is included.
/// `QUAL` and the group key are `beacon_getGroupKey`'s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgTranscriptInfo {
    /// Beacon epoch.
    pub epoch: u64,
    /// Registered encryption keys, ascending by `validator_index`.
    pub keys: Vec<DkgKeyInfo>,
    /// Accepted deals, ascending by `(dealer_i, recipient_j)`.
    pub deals: Vec<DkgDealInfo>,
    /// Dealer indices disqualified by a complaint verdict or by equivocation,
    /// ascending.
    pub disqualified: Vec<u32>,
    /// Recipient indices whose complaint was adjudicated false (the
    /// `SlashFalseAccuser` verdict), ascending. Both lists record verdicts;
    /// nothing in execution moves stake on them.
    pub false_accusers: Vec<u32>,
    /// Adjudicated complaint pairs, ascending.
    pub adjudicated: Vec<DkgComplaintPairInfo>,
    /// Retained key-equivocation evidence.
    pub key_equivocations: Vec<DkgKeyEquivocationInfo>,
    /// Retained deal-equivocation evidence.
    pub deal_equivocations: Vec<DkgDealEquivocationInfo>,
}

// ============================================================================
// C1 compute pool (#130): read-only views of committed pool rows
// ============================================================================

/// One input a work unit requires from a predecessor's output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolRequiredInputInfo {
    /// The predecessor unit's 32-byte id.
    pub predecessor: String,
    /// The predecessor output slot this unit reads, 32 bytes.
    pub required_output_slot_id: String,
    /// The predecessor output manifest's `ObjectCommitmentV1::identity()`, 32
    /// bytes, not its Merkle root (D2-7.1). The key keeps the name the read
    /// was ratified with.
    pub pred_output_manifest_root: String,
    /// The required slot object's `ObjectCommitmentV1::identity()`, 32 bytes
    /// (D2-7.1). The key keeps its ratified name too.
    pub required_slot_state_object_root: String,
}

/// The assignment recorded for one work item `(job, unit, generation)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolAssignmentInfo {
    /// The winning offer's 32-byte bond id.
    pub winner_offer_bond_id: String,
    /// The winner's payment address (base58).
    pub winner_payment_addr: String,
}

/// The write-once accepted leaf recorded for one work item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolAcceptedLeafInfo {
    /// The accepting offer's 32-byte bond id.
    pub offer_bond_id: String,
    /// The commit bond's 32-byte id.
    pub commit_bond_id: String,
    /// Bytes reserved by the acceptance, as a decimal string (u128).
    pub accepted_bytes: String,
}

/// One work unit of a compute-pool job, as committed state holds it.
///
/// `generation` is the unit's current generation, and `(job_id, unit_id,
/// generation)` is the work item `assignment` and `accepted_leaf` are read
/// for. Either is `null` when no such row is held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolUnitInfo {
    /// The job's 32-byte id.
    pub job_id: String,
    /// The unit's 32-byte id.
    pub unit_id: String,
    /// The unit's current generation.
    pub generation: u64,
    /// Lifecycle state: `blocked`, `eligible`, `assigned`, `accepted`,
    /// `reassignable` or `assignment_halted`.
    pub state: String,
    /// Predecessor unit ids (32 bytes each), in stored order.
    pub predecessors: Vec<String>,
    /// Inputs required from predecessors, in stored order.
    pub required_inputs: Vec<PoolRequiredInputInfo>,
    /// The assignment for the current generation's work item, if held.
    pub assignment: Option<PoolAssignmentInfo>,
    /// The accepted leaf for the current generation's work item, if held.
    pub accepted_leaf: Option<PoolAcceptedLeafInfo>,
}

/// The capacity reservation held against one offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolReservationInfo {
    /// Capacity the reservation was opened with, decimal string (u128).
    pub offered: String,
    /// Capacity reserved so far, decimal string (u128); never above `offered`.
    pub reserved: String,
}

/// One bonded offer, as committed state holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolOfferInfo {
    /// The offer's 32-byte bond id.
    pub offer_bond_id: String,
    /// The offering identity (base58).
    pub identity: String,
    /// The payment address (base58).
    pub payment_addr: String,
    /// Offered capacity in bytes, decimal string (u128).
    pub offered_bytes: String,
    /// The identity's offer sequence number.
    pub offer_seq: u64,
    /// Bond locked by the offer, decimal string (u128).
    pub bond_locked: String,
    /// Whether this is the identity's one active offer.
    pub active: bool,
    /// The reservation held against this offer, if any.
    pub reservation: Option<PoolReservationInfo>,
}

// ============================================================================
// SRC-201 Messaging RPC Types
// ============================================================================

/// Messaging quota info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessagingQuotaInfo {
    /// Sender address
    pub address: String,
    /// Daily quota limit
    pub daily_quota: u32,
    /// Messages used today
    pub used_today: u32,
    /// Remaining messages
    pub remaining: u32,
    /// Whether sender has trust stake
    pub has_trust_stake: bool,
    /// Trust stake amount (if any)
    pub trust_stake: Option<String>,
}

/// A sender's committed messaging nonce, for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessagingSenderNonceInfo {
    /// Sender address
    pub address: String,
    /// How many messages this address has sent (sponsored or direct), as the
    /// canonical chain records it; the `nonce` the next sponsored envelope
    /// from this sender must carry (in consensus from the envelope
    /// verification gate on).
    pub nonce: u64,
}

/// Registered public key info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyInfo {
    /// The Ed25519 public key (hex)
    pub public_key: String,
    /// Address that registered this key
    pub address: String,
    /// Block height when registered
    pub registered_at_block: u64,
    /// Timestamp when registered
    pub registered_at: u64,
    /// Block height when last updated (0 if never updated)
    pub updated_at_block: u64,
}

/// Messaging configuration info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessagingConfigInfo {
    /// Daily message quota per sender
    pub daily_quota: u32,
    /// Maximum message size in bytes
    pub max_message_size: u32,
    /// Minimum trust stake amount
    pub min_trust_stake: String,
    /// Whether gas sponsorship is enabled, as execution applies the flag: an
    /// absent row reads as disabled (the committed default), any non-zero
    /// stored byte as enabled.
    pub sponsorship_enabled: bool,
}

/// Inbox filter info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxFilterInfo {
    /// Filter mode: "accept_all", "contacts_only", "staked_only"
    pub mode: String,
}

/// Message event info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageEventInfo {
    /// Transaction hash that created this message
    pub tx_hash: String,
    /// Block height
    pub block_height: u64,
    /// Sender address
    pub sender: String,
    /// Recipient hash (BLAKE3 of recipient address)
    pub recipient_hash: String,
    /// Content type code
    pub content_type: u8,
    /// Message flags
    pub flags: u16,
    /// Whether the message moved a payment into escrow: a paid send, or a
    /// relayed message executed at or above the envelope gate that carried a
    /// positive amount. It stays true after the payment is claimed or
    /// refunded; `messaging_getPaymentStatus` reports where it stands. From
    /// the envelope gate a paid send of amount 0 reports false; below the
    /// gate it keeps its historical `true` (judged at the message's inclusion
    /// height), while `messaging_getPaymentStatus` reports it `none` at every
    /// height.
    pub has_payment: bool,
    /// Payment amount (if has_payment)
    pub payment_amount: Option<String>,
}

/// Message data info for RPC responses (includes encrypted payload)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageDataInfo {
    /// Transaction hash
    pub tx_hash: String,
    /// Block height
    pub block_height: u64,
    /// Sender address (base58)
    pub sender: String,
    /// Recipient hash (hex with 0x prefix)
    pub recipient_hash: String,
    /// Encrypted message data (hex with 0x prefix)
    pub message_data: String,
    /// Sender's public key (hex with 0x prefix)
    pub sender_pubkey: String,
    /// Whether the relayed message paid an amount into escrow: only at or
    /// above the envelope gate, where the named sender funds it; never below
    /// it. It stays true after the payment is claimed or refunded;
    /// `messaging_getPaymentStatus` reports where it stands.
    pub has_payment: bool,
    /// Payment amount (if has_payment)
    pub payment_amount: Option<String>,
}

/// The signed envelope an executed relayed message carried, as the stored
/// transaction holds it (`messaging_getSponsoredEnvelope`). Every field is
/// read from the stored transaction; nothing is derived. A client looking
/// for the exact envelope it signed matches all of them, not the content
/// alone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SponsoredEnvelopeInfo {
    /// The relayed transaction's hash (hex with 0x prefix)
    pub tx_hash: String,
    /// The height of the block that executed it
    pub block_height: u64,
    /// The sender's public key the envelope names (hex with 0x prefix)
    pub sender_pubkey: String,
    /// Recipient hash (hex with 0x prefix)
    pub recipient_hash: String,
    /// Encrypted message data (hex with 0x prefix)
    pub message_data: String,
    /// The envelope's signature (hex with 0x prefix)
    pub envelope_signature: String,
    /// The envelope's nonce
    pub envelope_nonce: u64,
    /// The envelope's expiry, in Unix seconds
    pub envelope_expiry: u64,
}

/// What became of a message's payment, as the canonical chain executed it
/// (`messaging_getPaymentStatus`). A payment exists only where the chain
/// moved one: an amount named in a payload is never evidence on its own.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentStatusInfo {
    /// The message id: the transaction's hash (hex with 0x prefix).
    pub message_id: String,
    /// `not_included` (no canonical receipt), `refused` (the receipt is not
    /// a success), `none` (executed, no payment), `escrowed` (executed, the
    /// escrow row present) or `settled` (executed, the escrow row gone:
    /// claimed, or refunded after expiry).
    pub status: String,
    /// The amount paid, for `escrowed` (from the escrow row) and `settled`
    /// (from the transaction, which equals what was escrowed).
    pub amount: Option<String>,
    /// The paying sender (base58), for `escrowed` and `settled`.
    pub sender: Option<String>,
    /// The recipient hash (hex with 0x prefix), for `escrowed` and `settled`.
    pub recipient_hash: Option<String>,
    /// The escrow's expiry, for `escrowed`.
    pub escrow_expiry: Option<u64>,
    /// The height of the block that executed the transaction.
    pub included_at_height: Option<u64>,
    /// The receipt's status, described.
    pub receipt_status: Option<String>,
    /// True for a relayed message executed below the envelope gate whose
    /// envelope named an amount: under that rule no amount moved, and the
    /// event flag stored for it is not evidence of a payment.
    pub legacy_amount_unbacked: bool,
}

/// What spent a sponsored envelope's nonce (`messaging_getEnvelopeOutcome`),
/// read from the envelope-outcome row the chain wrote when it was spent, or,
/// for a nonce spent without such a row, that it was spent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeOutcomeInfo {
    /// The envelope's named sender (base58).
    pub sender: String,
    /// The envelope's nonce.
    pub nonce: u64,
    /// The transaction that carried the envelope and spent the nonce (hex
    /// with 0x prefix). Under front-running, the first includer's. Absent
    /// for `spent_without_outcome`: no row records what spent it.
    pub tx_hash: Option<String>,
    /// `executed` or `refused` (from the outcome row), or
    /// `spent_without_outcome`: the nonce is below the sender's current
    /// messaging nonce and no outcome row exists. It was spent by the
    /// sender's own direct or paid send, which revokes any envelope signed
    /// at that nonce, or by a sponsored message executed below the envelope
    /// gate.
    pub outcome: String,
    /// That transaction's receipt code: 0 for success, otherwise the
    /// `Failed` code. Absent for `spent_without_outcome`.
    pub receipt_code: Option<u32>,
    /// The amount that transaction escrowed (decimal), `0` when none
    /// (always `0` for `spent_without_outcome`).
    pub escrowed_amount: String,
    /// The height of the block that carried it; absent for
    /// `spent_without_outcome`.
    pub block_height: Option<u64>,
}

/// Pending payment info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPaymentInfo {
    /// Message ID (tx hash)
    pub message_id: String,
    /// Sender address
    pub sender: String,
    /// Recipient hash (hex)
    pub recipient_hash: String,
    /// Payment amount
    pub amount: String,
    /// Expiry timestamp
    pub expiry: u64,
}

/// Submit sponsored message request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitSponsoredMessageRequest {
    /// Encoded SRC-201 message (hex)
    pub message_data: String,
    /// Recipient hash (hex)
    pub recipient_hash: String,
    /// Sender's signature (hex)
    pub signature: String,
    /// Sender's public key (hex)
    pub sender_pubkey: String,
    /// Sender's message nonce
    pub nonce: u64,
    /// Expiry timestamp
    pub expiry: u64,
    /// Optional payment the named sender makes into escrow (decimal); `"0"`
    /// names none. Relayed only for a block at or above the envelope
    /// verification height (`messaging_submitSponsored`).
    pub koppa_amount: Option<String>,
}

/// Sponsored registration request — lets a user register their messaging public
/// key without holding any Koppa (the relayer/sponsor pays the fee). The server
/// builds, signs, and submits a `RegisterPublicKeySponsoredV1` transaction; it
/// performs NO consensus-state write itself (issue #145).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SponsoredRegistrationRequest {
    /// Registrant Ed25519 public key (hex, 32 bytes). The registrant address is
    /// derived from this on-chain; never supplied separately.
    pub public_key: String,
    /// Registrant Ed25519 signature (hex, 64 bytes) over the exact canonical
    /// RegisterPublicKeySponsoredV1 preimage (issue #145):
    ///
    /// ```text
    /// "SUMCHAIN/SRC-201/REGISTER-SPONSORED/v1" || chain_id.to_le_bytes()
    ///     || sponsor_address[20] || registrant_public_key[32]
    /// ```
    ///
    /// `chain_id` comes from `chain_getChainId`; `sponsor_address` is the
    /// relayer's published sponsor address (the tx `from`). This REPLACES the
    /// legacy `"SUMCHAIN_REGISTER:{public_key_hex}"` string convention, which is
    /// no longer accepted and is never interpreted as a V1 authorization.
    pub signature: String,
}

/// Sponsored registration response.
///
/// A truthful *submission* result — NOT a confirmation of registration. The
/// server has built, signed, and broadcast a `RegisterPublicKeySponsoredV1`
/// transaction; registration takes effect only once that tx is included and
/// executed by consensus. Clients should poll `account_getPublicKey` (or the
/// tx receipt) to confirm.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SponsoredRegistrationResponse {
    /// The registrant address derived from `public_key`.
    pub address: String,
    /// `true` iff the transaction was constructed, signed, admitted to the
    /// mempool, AND broadcast. This means *submitted/pending*, never
    /// *already registered*.
    pub success: bool,
    /// Canonical transaction hash (hex) when `success == true`; `None` on a
    /// preflight/build/submit failure.
    pub tx_hash: Option<String>,
    /// Error message when `success == false`.
    pub error: Option<String>,
}

/// Spam report info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpamReportInfo {
    /// Address of the reported sender
    pub sender: String,
    /// Current spam score
    pub spam_score: u32,
    /// Number of reports
    pub report_count: u32,
    /// Whether sender is restricted
    pub is_restricted: bool,
}

// ============================================================================
// DocClass Types (SRC-80X/81X)
// ============================================================================

/// DocClass identity root info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocClassIdentityInfo {
    /// Identity ID (hex)
    pub identity_id: String,
    /// Subject commitment (hex)
    pub subject_commitment: String,
    /// Primary controller address
    pub controller: String,
    /// Additional controller addresses
    pub additional_controllers: Vec<String>,
    /// Active keys
    pub keys: Vec<DocClassKeyInfo>,
    /// Service endpoints
    pub services: Vec<DocClassServiceInfo>,
    /// Creation timestamp
    pub created_at: u64,
    /// Last update timestamp
    pub updated_at: u64,
    /// Identity status
    pub status: String,
}

/// DocClass key info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocClassKeyInfo {
    /// Key ID
    pub key_id: String,
    /// Key type
    pub key_type: String,
    /// Public key (hex)
    pub public_key: String,
    /// Key purposes
    pub purposes: Vec<String>,
    /// When key was added
    pub added_at: u64,
    /// Expiry timestamp (0 = no expiry)
    pub expires_at: u64,
    /// Whether key is active
    pub active: bool,
}

/// DocClass service endpoint info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocClassServiceInfo {
    /// Service ID
    pub service_id: String,
    /// Service type
    pub service_type: String,
    /// Endpoint URL
    pub endpoint: String,
    /// Optional description
    pub description: Option<String>,
}

/// DocClass credential info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocClassCredentialInfo {
    /// Credential ID (hex)
    pub credential_id: String,
    /// Document subcode (e.g., 802, 810)
    pub subcode: u16,
    /// Subcode name
    pub subcode_name: String,
    /// Subject commitment (hex)
    pub subject_commitment: String,
    /// Issuer address
    pub issuer: String,
    /// Jurisdiction code
    pub jurisdiction: String,
    /// Schema hash (hex)
    pub schema_hash: String,
    /// Content commitment (hex)
    pub content_commitment: String,
    /// Issuance timestamp
    pub issued_at: u64,
    /// Valid from timestamp
    pub valid_from: u64,
    /// Expiry timestamp (0 = no expiry)
    pub expires_at: u64,
    /// Revocation status
    pub revocation_status: String,
    /// If superseded, the new credential ID
    pub superseded_by: Option<String>,
    /// Credential metadata (if applicable)
    pub metadata: Option<DocClassCredentialMetadata>,
    /// Payload hash (hex) - encrypted document reference
    pub payload_hash: Option<String>,
    /// Payload hint - storage location (e.g., IPFS CID)
    pub payload_hint: Option<String>,
}

/// DocClass credential metadata for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocClassCredentialMetadata {
    /// Credential title
    pub title: String,
    /// Credential type
    pub credential_type: String,
    /// Program/field (if applicable)
    pub program: Option<String>,
    /// Issue date
    pub issue_date: String,
    /// Completion date (if applicable)
    pub completion_date: Option<String>,
}

/// DocClass issuer info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocClassIssuerInfo {
    /// Issuer address
    pub address: String,
    /// Issuer name
    pub name: String,
    /// Issuer type
    pub issuer_type: String,
    /// Authorized jurisdictions
    pub jurisdictions: Vec<String>,
    /// Authorized document subcodes
    pub authorized_subcodes: Vec<u16>,
    /// Active keys
    pub keys: Vec<DocClassIssuerKeyInfo>,
    /// Registration timestamp
    pub registered_at: u64,
    /// Last update timestamp
    pub updated_at: u64,
    /// Issuer status
    pub status: String,
    /// Stake amount
    pub stake_amount: String,
}

/// DocClass issuer key info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocClassIssuerKeyInfo {
    /// Key ID
    pub key_id: String,
    /// Public key (hex)
    pub public_key: String,
    /// Key type
    pub key_type: String,
    /// When key was added
    pub added_at: u64,
    /// Expiry timestamp
    pub expires_at: u64,
    /// Whether key is active
    pub active: bool,
    /// Whether this is the primary key
    pub is_primary: bool,
}

/// DocClass configuration info for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
///
/// The four original fields report the rules EXECUTION applies to the next
/// block (#280), not configured or default values: when `docclass` is unset
/// in genesis they are `"0"`, `false`, `0` and `null`, because execution then
/// applies no stake rule, no validity bound and no administrator. What genesis
/// configures is in `configured_values`.
pub struct DocClassConfigInfo {
    /// Stake an issuer registration must carry; `"0"` when none is required.
    pub min_issuer_stake: String,
    /// Whether a registration below `min_issuer_stake` is refused.
    pub require_issuer_stake: bool,
    /// Longest credential validity window accepted, in milliseconds; `0`
    /// when no bound is enforced.
    pub max_credential_validity: u64,
    /// Administrator address execution recognises, base58, if any.
    pub admin: Option<String>,
    /// Whether genesis configures `docclass` at all.
    #[serde(default)]
    pub configured: bool,
    /// Height of the block these rules apply to: the next block.
    #[serde(default)]
    pub effective_at_height: u64,
    /// The values genesis configures, verbatim; `null` when unset.
    #[serde(default)]
    pub configured_values: Option<DocClassConfiguredInfo>,
}

/// `docclass` as written in genesis. Which of these execution applies depends
/// on activation gates; the effective rules are the fields of
/// [`DocClassConfigInfo`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocClassConfiguredInfo {
    pub min_issuer_stake: String,
    pub require_issuer_stake: bool,
    pub max_credential_validity: u64,
    pub admin: Option<String>,
}

/// DocClass summary for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocClassSummary {
    /// Total identity roots
    pub total_identities: u64,
    /// Total credentials issued
    pub total_credentials: u64,
    /// Total active issuers
    pub total_issuers: u64,
    /// Total revocations
    pub total_revocations: u64,
}

// ============================================================================
// Transaction History Types
// ============================================================================

/// Transaction history entry for RPC responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionHistoryEntry {
    /// Transaction hash
    pub tx_hash: String,
    /// Block height where transaction was included
    pub block_height: BlockHeight,
    /// Transaction index within the block
    pub tx_index: u32,
    /// Sender address
    pub from: String,
    /// Recipient address (empty for contract creation)
    pub to: String,
    /// Amount transferred
    pub amount: String,
    /// Fee paid
    pub fee: String,
    /// Transaction status (success/failed)
    pub status: String,
    /// Block timestamp
    pub timestamp: Timestamp,
    /// Wire-stable machine token for the transaction's domain/type, derived from
    /// the payload at read time. See [`TransactionInfo::tx_type`].
    pub tx_type: String,
    /// Inner-operation machine token when the payload carries one; `null`
    /// otherwise. See [`TransactionInfo::action`].
    pub action: Option<String>,
    /// Hex on-chain asset reference (SRC-20 `token_id`, NFT `collection_id`) when
    /// a direct payload field; `null` otherwise.
    pub asset_ref: Option<String>,
    /// Coarse asset class hint (`"native"`/`"src20"`/`"nft"`/`null`).
    pub asset_kind: Option<String>,
}

/// Registered minters of a single SRC-20 token (token-scoped, read-only).
///
/// A compact projection of public token config for one token id — the owner is
/// always an implicit minter and is returned separately from the explicitly
/// registered `minters`. This is intentionally token-scoped: there is no
/// address→tokens ("what can this address mint") endpoint, by design.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenMintersInfo {
    /// Hex token id.
    pub token_id: String,
    /// Base58 token owner (implicit minter).
    pub owner: String,
    /// Base58 explicitly-registered minter addresses.
    pub minters: Vec<String>,
}

/// Transaction history response with pagination
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionHistoryResponse {
    /// Address queried
    pub address: String,
    /// List of transactions
    pub transactions: Vec<TransactionHistoryEntry>,
    /// Total count of transactions for this address
    pub total_count: u64,
    /// Whether there are more transactions
    pub has_more: bool,
    /// Current page offset
    pub offset: u64,
    /// Page limit
    pub limit: u32,
}

// =============================================================================
// SRC-88X Employment & HR RPC Types
// =============================================================================

/// Employment issuer info for RPC responses (SRC-881)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmploymentIssuerInfo {
    /// Issuer address
    pub issuer_address: String,
    /// Issuer class
    pub issuer_class: String,
    /// Display name (public, e.g., "SUM INNOVATION INC")
    pub display_name: String,
    /// Issuer commitment (hex)
    pub issuer_commitment: String,
    /// Jurisdiction code
    pub jurisdiction: String,
    /// Policy ID (hex)
    pub policy_id: String,
    /// Issuer status
    pub status: String,
    /// Risk level
    pub risk_level: String,
    /// Registered at block height
    pub registered_at_height: u64,
    /// Created timestamp
    pub created_at: u64,
    /// Updated timestamp
    pub updated_at: u64,
}

/// Employment credential info for RPC responses (SRC-882)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmploymentCredentialInfo {
    /// Employment ID (hex)
    pub employment_id: String,
    /// Employee wallet address (token owner)
    pub employee_address: String,
    /// Employee reference/commitment (hex)
    pub employee_ref: String,
    /// Employer reference/commitment (hex)
    pub employer_ref: String,
    /// Employment status
    pub status: String,
    /// Tenure commitment (hex)
    pub tenure_commitment: String,
    /// Role commitment (hex, optional)
    pub role_commitment: Option<String>,
    /// Employment type
    pub employment_type: String,
    /// Valid from timestamp
    pub valid_from: u64,
    /// Expiry timestamp (0 = no expiry)
    pub expiry: u64,
    /// Policy ID (hex)
    pub policy_id: String,
    /// Revocation reference (hex, optional)
    pub revocation_ref: Option<String>,
    /// Issuer address
    pub issuer_address: String,
    /// Issuer display name (public, e.g., "SUM INNOVATION INC")
    pub issuer_name: String,
    /// Issuer class
    pub issuer_class: String,
    /// Is currently valid
    pub is_valid: bool,
    /// Created timestamp
    pub created_at: u64,
    /// Updated timestamp
    pub updated_at: u64,
}

/// Income attestation info for RPC responses (SRC-883)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomeAttestationInfo {
    /// Attestation ID (hex)
    pub attestation_id: String,
    /// Holder wallet address (token owner)
    pub holder_address: String,
    /// Subject reference (hex)
    pub subject_ref: String,
    /// Employment ID (hex, optional)
    pub employment_id: Option<String>,
    /// Income bracket commitment (hex)
    pub bracket_commitment: String,
    /// Period commitment (hex)
    pub period_commitment: String,
    /// Currency code
    pub currency_code: String,
    /// Attestation type
    pub attestation_type: String,
    /// Valid from timestamp
    pub valid_from: u64,
    /// Expiry timestamp
    pub expiry: u64,
    /// Policy ID (hex)
    pub policy_id: String,
    /// Issuer address
    pub issuer_address: String,
    /// Is currently valid
    pub is_valid: bool,
    /// Created timestamp
    pub created_at: u64,
}

/// Employment verification result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmploymentVerificationResult {
    /// Is the employee currently employed
    pub is_employed: bool,
    /// Matching credential (if employed)
    pub credential: Option<EmploymentCredentialInfo>,
    /// Verification timestamp
    pub verified_at: u64,
}

/// Employment summary for an address
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmploymentSummary {
    /// Employee reference (hex)
    pub employee_ref: String,
    /// Total credentials
    pub total_credentials: u32,
    /// Active credentials
    pub active_credentials: u32,
    /// Ended credentials
    pub ended_credentials: u32,
    /// List of active employment
    pub active_employment: Vec<EmploymentCredentialInfo>,
}

// =============================================================================
// SRC-88X Employment Write Operation Request/Response Types
// =============================================================================

/// Request to register as an employment issuer (SRC-881)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterEmploymentIssuerRequest {
    /// Issuer's private key (hex, 32 bytes) - used to sign the transaction
    ///
    /// Deprecated custodial signing: off by default (see `crate::custodial`).
    /// Held redacted and zeroized; never shown by `Debug`.
    pub private_key: crate::custodial::CustodialKeyHex,
    /// Issuer class (e.g., "Employer", "PayrollProcessor", "GigPlatform")
    pub issuer_class: String,
    /// Display name (public, e.g., "SUM INNOVATION INC")
    pub display_name: String,
    /// Issuer commitment (hex, 32 bytes) - commitment to company info
    pub issuer_commitment: String,
    /// Jurisdiction code (ISO 3166-1 alpha-2, e.g., "US", "GB")
    pub jurisdiction_code: String,
    /// Policy ID (hex, 32 bytes) - governing policy for this issuer
    pub policy_id: String,
}

/// Response for issuer registration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterEmploymentIssuerResponse {
    /// Whether registration was successful
    pub success: bool,
    /// Transaction hash (if successful)
    pub tx_hash: Option<String>,
    /// Issuer address (derived from private key)
    pub issuer_address: String,
    /// Error message (if failed)
    pub error: Option<String>,
}

/// Request to create an employment credential (SRC-882)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEmploymentCredentialRequest {
    /// Issuer's private key (hex, 32 bytes) - must be registered issuer
    ///
    /// Deprecated custodial signing: off by default (see `crate::custodial`).
    /// Held redacted and zeroized; never shown by `Debug`.
    pub private_key: crate::custodial::CustodialKeyHex,
    /// Employee wallet address (base58) - will own the credential token
    pub employee_address: String,
    /// Employee reference (hex, 32 bytes) - commitment to employee identity
    pub employee_ref: String,
    /// Employer reference (hex, 32 bytes) - commitment to employer identity
    pub employer_ref: String,
    /// Tenure commitment (hex, 32 bytes) - commitment to start date
    pub tenure_commitment: String,
    /// Optional role commitment (hex, 32 bytes)
    pub role_commitment: Option<String>,
    /// Employment type (e.g., "FullTime", "PartTime", "Contract")
    pub employment_type: String,
    /// Valid from timestamp (milliseconds)
    pub valid_from: u64,
    /// Expiry timestamp (0 = no expiry)
    pub expiry: u64,
    /// Policy ID (hex, 32 bytes)
    pub policy_id: String,
}

/// Response for credential creation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEmploymentCredentialResponse {
    /// Whether creation was successful
    pub success: bool,
    /// Transaction hash (if successful)
    pub tx_hash: Option<String>,
    /// Employment ID (hex, if successful)
    pub employment_id: Option<String>,
    /// Error message (if failed)
    pub error: Option<String>,
}

/// Request to revoke an employment credential (SRC-882)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeEmploymentCredentialRequest {
    /// Issuer's private key (hex, 32 bytes) - must be the original issuer
    ///
    /// Deprecated custodial signing: off by default (see `crate::custodial`).
    /// Held redacted and zeroized; never shown by `Debug`.
    pub private_key: crate::custodial::CustodialKeyHex,
    /// Employment ID to revoke (hex, 32 bytes)
    pub employment_id: String,
    /// Revocation reason (optional, for audit trail)
    pub reason: Option<String>,
}

/// Response for credential revocation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeEmploymentCredentialResponse {
    /// Whether revocation was successful
    pub success: bool,
    /// Transaction hash (if successful)
    pub tx_hash: Option<String>,
    /// Revocation reference (hex, 32 bytes - hash of revocation data)
    pub revocation_ref: Option<String>,
    /// Error message (if failed)
    pub error: Option<String>,
}

/// Request to revoke an academic credential (SRC-810/811/812)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeAcademicCredentialRequest {
    /// Issuer's private key (hex, 32 bytes) - must be the original issuer
    ///
    /// Deprecated custodial signing: off by default (see `crate::custodial`).
    /// Held redacted and zeroized; never shown by `Debug`.
    pub private_key: crate::custodial::CustodialKeyHex,
    /// Credential ID to revoke (hex, 32 bytes)
    pub credential_id: String,
    /// Revocation reason code (0=Unspecified, 1=KeyCompromise, 2=IssuerCompromise,
    /// 3=AffiliationChanged, 4=Superseded, 5=CessationOfOperation, 6=CertificateHold,
    /// 7=PrivilegeWithdrawn)
    pub reason: Option<u8>,
    /// Optional reason details (human-readable)
    pub reason_details: Option<String>,
}

/// Response for academic credential revocation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeAcademicCredentialResponse {
    /// Whether revocation was successful
    pub success: bool,
    /// Transaction hash (if successful)
    pub tx_hash: Option<String>,
    /// Credential ID (hex)
    pub credential_id: Option<String>,
    /// Error message (if failed)
    pub error: Option<String>,
}

// =============================================================================
// SRC-81X Academic Credential RPC Types
// =============================================================================

/// Request to register as an academic issuer (educational institution)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterAcademicIssuerRequest {
    /// Issuer's private key (hex, 32 bytes) - used to sign the transaction
    ///
    /// Deprecated custodial signing: off by default (see `crate::custodial`).
    /// Held redacted and zeroized; never shown by `Debug`.
    pub private_key: crate::custodial::CustodialKeyHex,
    /// Institution name (e.g., "SUM Hypothesis Institute Technology")
    pub institution_name: String,
    /// Institution type (e.g., "University", "College", "CertificationBody")
    pub institution_type: String,
    /// Jurisdiction code (ISO 3166-1 alpha-2, e.g., "US", "GB")
    pub jurisdiction_code: String,
    /// Authorized document subcodes (e.g., [810, 811, 812] for transcript, diploma, enrollment)
    pub authorized_subcodes: Vec<u16>,
    /// Stake amount (must be >= 1000 Ϙ)
    pub stake_amount: String,
}

/// Response for academic issuer registration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterAcademicIssuerResponse {
    /// Whether registration was successful
    pub success: bool,
    /// Transaction hash (if successful)
    pub tx_hash: Option<String>,
    /// Issuer address (derived from private key)
    pub issuer_address: String,
    /// Error message (if failed)
    pub error: Option<String>,
}

/// Credential attribute for academic credentials
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialAttributeRpc {
    /// Attribute name (e.g., "program", "degree", "gpa")
    pub name: String,
    /// Attribute value commitment (hex, 32 bytes)
    pub value_commitment: String,
    /// Whether the attribute is private
    pub is_private: bool,
}

/// Academic credential metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcademicCredentialMetadata {
    /// Credential title (e.g., "Bachelor of Science in Computer Science")
    pub title: Option<String>,
    /// Program name
    pub program: Option<String>,
    /// Degree type (e.g., "Bachelor", "Master", "PhD")
    pub degree_type: Option<String>,
    /// Issue date (ISO 8601 format)
    pub issue_date: Option<String>,
    /// Completion date (ISO 8601 format)
    pub completion_date: Option<String>,
    /// IPFS CID for encrypted credential data (optional)
    pub ipfs_cid: Option<String>,
}

/// Request to issue an academic credential (SRC-810/811/812)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueAcademicCredentialRequest {
    /// Issuer's private key (hex, 32 bytes) - must be registered issuer
    ///
    /// Deprecated custodial signing: off by default (see `crate::custodial`).
    /// Held redacted and zeroized; never shown by `Debug`.
    pub private_key: crate::custodial::CustodialKeyHex,
    /// Document subcode (810=Transcript, 811=Diploma, 812=Enrollment)
    pub subcode: u16,
    /// Student/holder address (base58) - recipient of the credential
    pub holder_address: String,
    /// Subject commitment (hex, 32 bytes) - commitment to student identity
    pub subject_commitment: String,
    /// Schema hash (hex, 32 bytes) - commitment to credential schema
    pub schema_hash: String,
    /// Content commitment (hex, 32 bytes) - commitment to credential content
    pub content_commitment: String,
    /// Credential attributes (name-value pairs with commitments)
    pub attributes: Vec<CredentialAttributeRpc>,
    /// Metadata (optional human-readable info)
    pub metadata: Option<AcademicCredentialMetadata>,
    /// Valid from timestamp (milliseconds)
    pub valid_from: u64,
    /// Expiry timestamp (0 = no expiry)
    pub expires_at: u64,
}

/// Response for academic credential issuance
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueAcademicCredentialResponse {
    /// Whether issuance was successful
    pub success: bool,
    /// Transaction hash (if successful)
    pub tx_hash: Option<String>,
    /// Credential ID (hex, if successful)
    pub credential_id: Option<String>,
    /// Error message (if failed)
    pub error: Option<String>,
}

// ============================================================================
// SRC-817/818 Education suite — read-only RPC views (Phase 4)
//
// RPC-facing projections of the Phase 2 stored records. Decoupled from
// internal bincode layout so storage can evolve without breaking the
// public JSON contract. Privacy: every byte field is a commitment /
// ref / institutional address; the ONLY student identifier is
// `student_commitment` (a hash, never an address). No raw grade,
// submission body, answer key, decryption material, or PII.
// 32-byte fields => `0x` + 64 hex. Addresses => base58 (chain
// canonical, same as other RPC types). Status => numeric code + label.
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentAccessPolicyInfo {
    pub opens_at: Option<u64>,
    pub closes_at: Option<u64>,
    pub grace_until: Option<u64>,
    pub audience_kind: u8,
    pub audience_label: String,
    /// Present only for the `IndividualStudent` audience — a
    /// `student_commitment` (hash), never a raw address.
    pub audience_student_commitment: Option<String>,
    pub revoke_on_course_archive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedSnipRefInfo {
    /// `0x` + 64 hex — SNIP object content root. Pointer only; no
    /// payload or decryption material is ever exposed.
    pub content_root: String,
    pub snip_file_id: Option<String>,
    pub size_bytes: u64,
    pub schema_version: u32,
    pub access_policy: ContentAccessPolicyInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntryInfo {
    pub catalog_id: String,
    pub institution_id: String,
    pub department: String,
    pub course_code: String,
    pub course_title: Option<String>,
    pub title_commitment: Option<String>,
    pub course_level: u8,
    pub credit_hours: Option<u16>,
    pub credit_commitment: Option<String>,
    pub prerequisites_count: u32,
    pub prerequisites_root: String,
    pub accreditation_count: u32,
    pub accreditation_root: String,
    pub status_code: u8,
    pub status_label: String,
    pub version: u32,
    pub supersedes: Option<String>,
    pub superseded_by: Option<String>,
    /// Sponsoring institution/admin address (base58). NOT a student.
    pub owner: String,
    pub created_at_height: u64,
    pub updated_at_height: u64,
    pub nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogContentRefInfo {
    pub kind: u8,
    pub kind_label: String,
    pub r#ref: ManagedSnipRefInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfferingInfo {
    pub offering_id: String,
    pub catalog_id: String,
    pub term: String,
    pub section: String,
    pub instruction_start_at: u64,
    pub instruction_end_at: u64,
    pub final_grade_submission_deadline: u64,
    /// Sponsoring institution/admin address (base58). NOT a student.
    pub owner: String,
    pub status_code: u8,
    pub status_label: String,
    pub instructor_count: u32,
    pub instructor_root: String,
    pub content_count: u32,
    pub content_root: String,
    pub assessment_count: u32,
    pub assessment_root: String,
    pub enrollment_count: u32,
    pub enrollment_root: String,
    pub created_at_height: u64,
    pub updated_at_height: u64,
    pub nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentInfo {
    pub offering_id: String,
    pub assessment_id: String,
    pub kind: u8,
    pub kind_label: String,
    pub instructions: ManagedSnipRefInfo,
    pub spec_commitment: String,
    pub opens_at: u64,
    pub due_at: u64,
    pub max_attempts: u16,
    pub weight_bps: u16,
    /// Commitment only — the answer key plaintext is never on-chain.
    pub answer_key_commitment: Option<String>,
    pub answer_key_access: Option<ContentAccessPolicyInfo>,
    pub status_code: u8,
    pub status_label: String,
    pub created_at_height: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentLinkInfo {
    /// Scoped pseudonym (hash), never a raw address.
    pub student_commitment: String,
    pub enrollment_ref: String,
    pub linked_at_height: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmissionReceiptInfo {
    pub offering_id: String,
    pub assessment_id: String,
    pub student_commitment: String,
    pub attempt: u16,
    pub submission_commitment: String,
    /// SNIP pointer to the student-owned work — no payload exposed.
    pub work: ManagedSnipRefInfo,
    pub student_auth_commitment: Option<String>,
    pub enrollment_ref: String,
    /// Sponsor/relayer/LMS submitter address (base58). NOT the student.
    pub submitter: String,
    pub late: bool,
    pub submitted_at_height: u64,
    pub submitted_at_ts: u64,
    pub status_code: u8,
    pub status_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GradeRecordInfo {
    pub offering_id: String,
    pub assessment_id: String,
    pub student_commitment: String,
    /// Commitment ONLY — the raw grade value is never on-chain.
    pub grade_commitment: String,
    pub feedback: Option<ManagedSnipRefInfo>,
    /// Grader institutional address (base58). NOT a student.
    pub grader: String,
    pub grader_role: u8,
    pub graded_at_height: u64,
    pub status_code: u8,
    pub status_label: String,
    pub finalized: bool,
}

// =============================================================================
// SRC-82X Tax registry read DTOs (issue #26 — registry-only, no subject data)
// =============================================================================

/// Public view of a Tax claim-type registry entry. Administrative metadata
/// only; `schema_hash` is an opaque BLAKE3 hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxClaimTypeInfo {
    pub claim_type: String,
    pub schema_hash: String,
    pub risk_level: String,
    pub recommended_validity_secs: u64,
    pub required_issuer_classes: Vec<Vec<String>>,
    pub status: String,
    pub version: u32,
    pub created_at: u64,
    pub updated_at: u64,
}

impl From<&sumchain_primitives::tax::TaxClaimTypeEntry> for TaxClaimTypeInfo {
    fn from(e: &sumchain_primitives::tax::TaxClaimTypeEntry) -> Self {
        Self {
            claim_type: e.claim_type.clone(),
            schema_hash: format!("0x{}", hex::encode(e.schema_hash)),
            risk_level: format!("{:?}", e.risk_level),
            recommended_validity_secs: e.recommended_validity_secs,
            required_issuer_classes: e
                .required_issuer_classes
                .iter()
                .map(|g| g.iter().map(|c| format!("{:?}", c)).collect())
                .collect(),
            status: format!("{:?}", e.status),
            version: e.version,
            created_at: e.created_at,
            updated_at: e.updated_at,
        }
    }
}

/// Public view of a Tax issuer registry entry. `address` is public by design;
/// `attributes_hash`/`attributes_schema_hash` are opaque hashes (not decoded).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxIssuerInfo {
    pub address: String,
    pub tax_class: String,
    pub jurisdictions: Vec<String>,
    pub attributes_hash: String,
    pub attributes_schema_hash: String,
    pub registered_at: u64,
    pub updated_at: u64,
    pub status: String,
    pub expires_at: Option<u64>,
}

impl From<&sumchain_primitives::tax::TaxIssuer> for TaxIssuerInfo {
    fn from(i: &sumchain_primitives::tax::TaxIssuer) -> Self {
        Self {
            address: i.address.to_base58(),
            tax_class: format!("{:?}", i.tax_class),
            jurisdictions: i.jurisdictions.clone(),
            attributes_hash: format!("0x{}", hex::encode(i.attributes_hash)),
            attributes_schema_hash: format!("0x{}", hex::encode(i.attributes_schema_hash)),
            registered_at: i.registered_at,
            updated_at: i.updated_at,
            status: format!("{:?}", i.status),
            expires_at: i.expires_at,
        }
    }
}

/// Issuer-class requirements for a Tax policy (class groups + quorum rule).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxIssuerRequirementsInfo {
    pub groups: Vec<Vec<String>>,
    pub quorum: String,
}

impl From<&sumchain_primitives::tax::IssuerRequirements> for TaxIssuerRequirementsInfo {
    fn from(r: &sumchain_primitives::tax::IssuerRequirements) -> Self {
        Self {
            groups: r
                .groups
                .iter()
                .map(|g| g.iter().map(|c| format!("{:?}", c)).collect())
                .collect(),
            quorum: format!("{:?}", r.quorum),
        }
    }
}

/// Public view of a Tax policy template. `policy_id` is an opaque hash;
/// `creator` is public by design.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxPolicyInfo {
    pub policy_id: String,
    pub template: String,
    pub claim_types: Vec<String>,
    pub issuer_requirements: TaxIssuerRequirementsInfo,
    pub jurisdictions: Vec<String>,
    pub tax_years: Vec<u32>,
    pub max_age_secs: u64,
    pub revocation_check: bool,
    pub creator: String,
    pub created_at: u64,
}

impl From<&sumchain_primitives::tax::TaxPolicy> for TaxPolicyInfo {
    fn from(p: &sumchain_primitives::tax::TaxPolicy) -> Self {
        Self {
            policy_id: format!("0x{}", hex::encode(p.policy_id)),
            template: format!("{:?}", p.template),
            claim_types: p.claim_types.clone(),
            issuer_requirements: TaxIssuerRequirementsInfo::from(&p.issuer_requirements),
            jurisdictions: p.jurisdictions.clone(),
            tax_years: p.tax_years.clone(),
            max_age_secs: p.max_age_secs,
            revocation_check: p.revocation_check,
            creator: p.creator.to_base58(),
            created_at: p.created_at,
        }
    }
}

// =============================================================================
// SRC-83X Equity registry read DTOs (issue #26 — registry/admin records only;
// NO holder/balance/ownership/proof/snapshot/governance/corporate-action data,
// and NO issued_shares/aggregate ownership).
// =============================================================================

/// On-chain entity service endpoint (admin metadata; endpoint is not
/// validated, resolved, enriched, or labeled).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EquityServiceInfo {
    pub service_id: String,
    pub service_type: String,
    pub endpoint: String,
}

impl From<&sumchain_primitives::equity::EntityService> for EquityServiceInfo {
    fn from(s: &sumchain_primitives::equity::EntityService) -> Self {
        Self {
            service_id: s.service_id.clone(),
            service_type: format!("{:?}", s.service_type),
            endpoint: s.endpoint.clone(),
        }
    }
}

/// Public view of an SRC-831 entity profile. `subject_id`, `name_commitment`,
/// `registration_commitment`, `metadata_hash` are opaque hashes (not decoded).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EquityEntityInfo {
    pub subject_id: String,
    pub org_type: String,
    pub name_commitment: String,
    pub jurisdiction: Option<String>,
    pub registration_commitment: Option<String>,
    pub controller_model: String,
    pub controllers: Vec<String>,
    pub multisig_threshold: Option<u8>,
    pub services: Vec<EquityServiceInfo>,
    pub metadata_hash: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub status: String,
}

impl From<&sumchain_primitives::equity::EntityProfile> for EquityEntityInfo {
    fn from(e: &sumchain_primitives::equity::EntityProfile) -> Self {
        Self {
            subject_id: format!("0x{}", hex::encode(e.subject_id)),
            org_type: format!("{:?}", e.org_type),
            name_commitment: format!("0x{}", hex::encode(e.name_commitment)),
            jurisdiction: e.jurisdiction.clone(),
            registration_commitment: e
                .registration_commitment
                .map(|h| format!("0x{}", hex::encode(h))),
            controller_model: format!("{:?}", e.controller_model),
            controllers: e.controllers.iter().map(|a| a.to_base58()).collect(),
            multisig_threshold: e.multisig_threshold,
            services: e.services.iter().map(EquityServiceInfo::from).collect(),
            metadata_hash: format!("0x{}", hex::encode(e.metadata_hash)),
            created_at: e.created_at,
            updated_at: e.updated_at,
            status: format!("{:?}", e.status),
        }
    }
}

/// Public view of an SRC-833 share class. Aggregate/holder data is excluded:
/// no `issued_shares`, balances, or holders. Rights hashes are opaque.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EquityShareClassInfo {
    pub issuer_subject: String,
    pub class_id: String,
    pub share_class_type: String,
    pub name: String,
    pub symbol: String,
    pub authorized_shares: String,
    pub votes_per_share: u64,
    pub economic_rights_hash: String,
    pub liquidation_preference_hash: Option<String>,
    pub dividend_policy_hash: Option<String>,
    pub conversion_rules_hash: Option<String>,
    pub controller: String,
    pub par_value: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
    pub status: String,
}

impl From<&sumchain_primitives::equity::EquityToken> for EquityShareClassInfo {
    fn from(t: &sumchain_primitives::equity::EquityToken) -> Self {
        Self {
            issuer_subject: format!("0x{}", hex::encode(t.issuer_subject)),
            class_id: format!("0x{}", hex::encode(t.class_id)),
            share_class_type: format!("{:?}", t.share_class_type),
            name: t.name.clone(),
            symbol: t.symbol.clone(),
            authorized_shares: t.authorized_shares.to_string(),
            votes_per_share: t.votes_per_share,
            economic_rights_hash: format!("0x{}", hex::encode(t.economic_rights_hash)),
            liquidation_preference_hash: t
                .liquidation_preference_hash
                .map(|h| format!("0x{}", hex::encode(h))),
            dividend_policy_hash: t.dividend_policy_hash.map(|h| format!("0x{}", hex::encode(h))),
            conversion_rules_hash: t.conversion_rules_hash.map(|h| format!("0x{}", hex::encode(h))),
            controller: t.controller.to_base58(),
            par_value: t.par_value.map(|v| v.to_string()),
            created_at: t.created_at,
            updated_at: t.updated_at,
            status: format!("{:?}", t.status),
        }
    }
}

/// Class-level controller config (SRC-834). Control policy only — no whitelist
/// entries, lockups, or per-holder restrictions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EquityTradingWindowInfo {
    pub start_day: u8,
    pub end_day: u8,
    pub months: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EquityControllerConfigInfo {
    pub address: String,
    pub whitelist_enabled: bool,
    pub trading_windows: Vec<EquityTradingWindowInfo>,
    pub transfer_limit: String,
    pub governance_policy_id: String,
    pub paused: bool,
}

impl From<&sumchain_primitives::equity::EquityControllerConfig> for EquityControllerConfigInfo {
    fn from(c: &sumchain_primitives::equity::EquityControllerConfig) -> Self {
        Self {
            address: c.address.to_base58(),
            whitelist_enabled: c.whitelist_enabled,
            trading_windows: c
                .trading_windows
                .iter()
                .map(|w| EquityTradingWindowInfo {
                    start_day: w.start_day,
                    end_day: w.end_day,
                    months: w.months,
                })
                .collect(),
            transfer_limit: c.transfer_limit.to_string(),
            governance_policy_id: format!("0x{}", hex::encode(c.governance_policy_id)),
            paused: c.paused,
        }
    }
}

// =============================================================================
// SRC-84X Agreement executor-link read DTO (issue #26 — executor links only;
// NO agreement commitments, parties, attachments, signatures, attestations,
// IP actions, proofs, events, or off-chain content).
// =============================================================================

/// Public view of an SRC-846 executor link: the executor/automation binding
/// for an agreement. Ids/commitments are opaque `0x` hashes; `executor_contract`
/// is a contract address. `activation_proof_id` is an opaque reference only —
/// no proof content is read or exposed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutorLinkInfo {
    pub link_id: String,
    pub agreement_id: String,
    pub executor_contract: String,
    pub executor_interface_id: String,
    pub terms_commitment: String,
    pub activation_policy_id: String,
    pub state: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub created_at_height: u64,
    pub activation_proof_id: Option<String>,
}

impl From<&sumchain_primitives::agreement::ExecutorLink> for ExecutorLinkInfo {
    fn from(l: &sumchain_primitives::agreement::ExecutorLink) -> Self {
        Self {
            link_id: format!("0x{}", hex::encode(l.link_id)),
            agreement_id: format!("0x{}", hex::encode(l.agreement_id)),
            executor_contract: l.executor_contract.to_base58(),
            executor_interface_id: format!("0x{}", hex::encode(l.executor_interface_id)),
            terms_commitment: format!("0x{}", hex::encode(l.terms_commitment)),
            activation_policy_id: format!("0x{}", hex::encode(l.activation_policy_id)),
            state: format!("{:?}", l.state),
            created_at: l.created_at,
            updated_at: l.updated_at,
            created_at_height: l.created_at_height,
            activation_proof_id: l.activation_proof_id.map(|p| format!("0x{}", hex::encode(p))),
        }
    }
}

// =============================================================================
// SRC-86X Property asset-anchor read DTO (issue #26 — asset registry/admin
// records only; NO title events, encumbrances, coverage, claims, proofs,
// system events, owner/holder/insured/claimant identities, off-chain content,
// public_reference, or payout/loss/premium amounts).
// =============================================================================

/// Public view of an SRC-861 asset anchor: the property/asset identity record.
/// Ids/commitments are opaque `0x` hashes; `issuer_address` is the registrant
/// address (public by design). `public_reference` and `attachments` are
/// deliberately omitted — the asset anchor carries no party/owner identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetInfo {
    pub asset_id: String,
    pub asset_commitment: String,
    pub asset_type: String,
    pub jurisdiction_code: String,
    pub policy_id: String,
    pub issuer_class: String,
    pub issuer_address: String,
    pub status: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub anchored_at_height: u64,
    pub related_assets: Vec<String>,
}

impl From<&sumchain_primitives::property::AssetAnchor> for AssetInfo {
    fn from(a: &sumchain_primitives::property::AssetAnchor) -> Self {
        Self {
            asset_id: format!("0x{}", hex::encode(a.asset_id)),
            asset_commitment: format!("0x{}", hex::encode(a.asset_commitment)),
            asset_type: format!("{:?}", a.asset_type),
            jurisdiction_code: a.jurisdiction_code.clone(),
            policy_id: format!("0x{}", hex::encode(a.policy_id)),
            issuer_class: format!("{:?}", a.issuer_class),
            issuer_address: a.issuer_address.to_base58(),
            status: format!("{:?}", a.status),
            created_at: a.created_at,
            updated_at: a.updated_at,
            anchored_at_height: a.anchored_at_height,
            related_assets: a.related_assets.iter().map(|id| format!("0x{}", hex::encode(id))).collect(),
        }
    }
}

// =============================================================================
// SRC-89X Finance issuer-registry read DTO (issue #26 — institution issuer
// profiles only; NO address proofs, bank-standing credentials, KYC
// attestations, proofs, events, subject/holder records, balances/brackets,
// account/identity/methods commitments, or any by-subject query).
// =============================================================================

/// Public view of an SRC-891 finance issuer profile: a financial
/// institution / utility issuer registration. `issuer_address` is the
/// institution address (public by design); `issuer_commitment` and `policy_id`
/// are opaque `0x` hashes. This record carries no subject/customer data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinanceIssuerInfo {
    pub issuer_address: String,
    pub issuer_class: String,
    pub issuer_commitment: String,
    pub jurisdiction_code: String,
    pub policy_id: String,
    pub status: String,
    pub registered_at_height: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

impl From<&sumchain_primitives::finance::FinanceIssuerProfile> for FinanceIssuerInfo {
    fn from(i: &sumchain_primitives::finance::FinanceIssuerProfile) -> Self {
        Self {
            issuer_address: i.issuer_address.to_base58(),
            issuer_class: format!("{:?}", i.issuer_class),
            issuer_commitment: format!("0x{}", hex::encode(i.issuer_commitment)),
            jurisdiction_code: i.jurisdiction_code.clone(),
            policy_id: format!("0x{}", hex::encode(i.policy_id)),
            status: format!("{:?}", i.status),
            registered_at_height: i.registered_at_height,
            created_at: i.created_at,
            updated_at: i.updated_at,
        }
    }
}

// =============================================================================
// SRC-85X Legal case-anchor read DTO (issue #26 — case/docket anchors only;
// NO case_type, public_reference, related_cases, parties, process events,
// court orders, benefit determinations, proofs, events, attachments, subject
// nullifiers, or any by-case/by-subject query. Sealed cases are never returned
// (filtered in the RPC handler layer).
// =============================================================================

/// Public view of an SRC-851 case/docket anchor. Ids/commitments are opaque
/// `0x` hashes; `issuer_address` is the court/agency address (public by
/// design). `case_type`, `public_reference`, and `related_cases` are
/// deliberately omitted; sealed cases are never surfaced.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseInfo {
    pub case_id: String,
    pub case_commitment: String,
    pub jurisdiction_code: String,
    pub policy_id: String,
    pub issuer_class: String,
    pub issuer_address: String,
    pub status: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub anchored_at_height: u64,
}

impl From<&sumchain_primitives::legal::CaseAnchor> for CaseInfo {
    fn from(c: &sumchain_primitives::legal::CaseAnchor) -> Self {
        Self {
            case_id: format!("0x{}", hex::encode(c.case_id)),
            case_commitment: format!("0x{}", hex::encode(c.case_commitment)),
            jurisdiction_code: c.jurisdiction_code.clone(),
            policy_id: format!("0x{}", hex::encode(c.policy_id)),
            issuer_class: format!("{:?}", c.issuer_class),
            issuer_address: c.issuer_address.to_base58(),
            status: format!("{:?}", c.status),
            created_at: c.created_at,
            updated_at: c.updated_at,
            anchored_at_height: c.anchored_at_height,
        }
    }
}

// =============================================================================
// SRC-871 Healthcare institutional provider read DTO (issue #41 — institutional
// provider registry records only; NO provider_type, public_reference,
// attachments, network_affiliations, and NO membership / consent / prescription
// / proof / event / member / patient / subject data). The RPC layer restricts
// results to an explicit allowlist of organizational provider types.
// =============================================================================

/// Public view of an SRC-871 provider profile, restricted by the RPC layer to
/// institutional (organizational) provider types. Ids/commitments are opaque
/// `0x` hashes; `issuer_address` is the registrant address. `provider_type`,
/// `public_reference`, `attachments`, and `network_affiliations` are omitted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthcareProviderInfo {
    pub provider_id: String,
    pub provider_commitment: String,
    pub specialties_commitment: Option<String>,
    pub credentials_commitment: Option<String>,
    pub jurisdiction_code: String,
    pub policy_id: String,
    pub issuer_class: String,
    pub issuer_address: String,
    pub status: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub registered_at_height: u64,
}

impl From<&sumchain_primitives::healthcare::ProviderProfile> for HealthcareProviderInfo {
    fn from(p: &sumchain_primitives::healthcare::ProviderProfile) -> Self {
        Self {
            provider_id: format!("0x{}", hex::encode(p.provider_id)),
            provider_commitment: format!("0x{}", hex::encode(p.provider_commitment)),
            specialties_commitment: p.specialties_commitment.map(|c| format!("0x{}", hex::encode(c))),
            credentials_commitment: p.credentials_commitment.map(|c| format!("0x{}", hex::encode(c))),
            jurisdiction_code: p.jurisdiction_code.clone(),
            policy_id: format!("0x{}", hex::encode(p.policy_id)),
            issuer_class: format!("{:?}", p.issuer_class),
            issuer_address: p.issuer_address.to_base58(),
            status: format!("{:?}", p.status),
            created_at: p.created_at,
            updated_at: p.updated_at,
            registered_at_height: p.registered_at_height,
        }
    }
}

// ============================================================================
// No-key unsigned-transaction builders (issue #89)
//
// Four families — Token (SRC-20), NFT (SUM-721), Staking, and NodeRegistry —
// each get ONE builder method taking a tagged operation request. The builder
// assembles an unsigned `TransactionV2` (filling `chain_id` + `nonce` from state
// when the request omits them) and returns the hex-encoded bytes plus the
// signing hash. **No private keys, no signing, no submit, no execution, no
// authorization.** The client signs `signing_hash` with the `from` key locally
// and submits via `sum_sendRawTransaction`. All authority checks are left to the
// executor. Addresses are base58 Strings, hashes/bytes are hex Strings.
// ============================================================================

/// Shared unsigned-tx build response for the issue-#89 family builders. Mirrors
/// the storage / governance / OmniNode builder shape: hex-encoded unsigned
/// `TransactionV2` + the signing hash the client signs. No keys, no signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxBuildResponse {
    /// Bincode-encoded unsigned `TransactionV2` (hex, `0x`-prefixed).
    pub unsigned_tx: String,
    /// Hash the client signs (hex, `0x`-prefixed).
    pub signing_hash: String,
    /// Signer/sender address (base58).
    pub from: String,
    pub nonce: u64,
    pub fee: u128,
    pub chain_id: u64,
}

// ── Token (SRC-20) ──────────────────────────────────────────────────────────

/// A single SRC-20 token operation, tagged by `op`. Addresses base58, amounts
/// native. Mirrors `sumchain_primitives::token_ops::*`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TokenBuildOp {
    Create {
        name: String,
        symbol: String,
        decimals: u8,
        initial_supply: u128,
        max_supply: u128,
        mintable: bool,
        burnable: bool,
        pausable: bool,
    },
    Mint { to: String, amount: u128 },
    Burn { amount: u128 },
    Transfer { to: String, amount: u128 },
    Approve { spender: String, amount: u128 },
    TransferFrom { from: String, to: String, amount: u128 },
    Pause,
    Unpause,
    TransferOwnership { new_owner: String },
    AddMinter { minter: String },
    RemoveMinter { minter: String },
}

/// Request for `token_buildTransaction` (issue #89). `token_id` is hex; leave it
/// `None` for `Create` (the builder uses the zero id). `nonce`/`chain_id` are
/// fetched from state when omitted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenBuildRequest {
    /// Sender/signer address (base58).
    pub from: String,
    pub fee: Option<u128>,
    pub nonce: Option<u64>,
    pub chain_id: Option<u64>,
    /// Token id (hex); `None` (or zero) for `Create`.
    pub token_id: Option<String>,
    #[serde(flatten)]
    pub op: TokenBuildOp,
}

// ── NFT (SUM-721) ───────────────────────────────────────────────────────────

/// Collection-config sub-object for `CreateCollection`. Mirrors
/// `sumchain_nft::collection::CollectionConfig` with the recipient as base58.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftCollectionConfigInput {
    pub max_supply: u64,
    pub transferable: bool,
    pub burnable: bool,
    pub metadata_updatable: bool,
    pub owner_only_minting: bool,
    pub royalty_bps: u16,
    /// Royalty recipient address (base58).
    pub royalty_recipient: String,
}

/// One batch-mint request row (base58 recipient, hex metadata).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftBatchMintRequestInput {
    pub to: String,
    /// Metadata bytes, hex.
    pub metadata: String,
}

/// A single SUM-721 NFT operation, tagged by `op`. Addresses base58, metadata
/// bytes hex. Mirrors `sumchain_nft::ops::*`. `SetApprovalForAll` is
/// intentionally omitted (unimplemented in the executor).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum NftBuildOp {
    CreateCollection {
        name: String,
        symbol: String,
        description: String,
        config: NftCollectionConfigInput,
        base_uri: Option<String>,
    },
    Mint {
        to: String,
        /// Metadata bytes, hex.
        metadata: String,
        uri_type: String,
        uri_value: Option<String>,
    },
    MintDocument {
        to: String,
        metadata: String,
        uri_type: String,
        uri_value: Option<String>,
    },
    BatchMint { requests: Vec<NftBatchMintRequestInput> },
    Transfer { to: String },
    Approve { approved: Option<String> },
    Burn,
    /// Raw replacement metadata bytes, hex (NOT a struct — passed through as-is).
    UpdateMetadata { metadata: String },
    TransferCollectionOwnership { new_owner: String },
    UpdateCollectionConfig {
        new_royalty_recipient: Option<String>,
        new_base_uri: Option<String>,
    },
    LockToken,
    UnlockToken,
}

/// Request for `nft_buildTransaction` (issue #89). `collection_id` is hex,
/// `token_id` is the numeric token id (0 for collection-level ops).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftBuildRequest {
    /// Sender/signer address (base58).
    pub from: String,
    pub fee: Option<u128>,
    pub nonce: Option<u64>,
    pub chain_id: Option<u64>,
    /// Collection id (hex).
    pub collection_id: String,
    /// Token id (0 for collection-level ops).
    pub token_id: u64,
    #[serde(flatten)]
    pub op: NftBuildOp,
}

// ── Staking ─────────────────────────────────────────────────────────────────

/// A single staking operation, tagged by `op`. Validator pubkeys are hex,
/// amounts native. Mirrors `sumchain_primitives::staking::*`. Covers all 11
/// `StakingOperation` variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum StakingBuildOp {
    CreateValidator {
        stake: u128,
        commission_bps: u16,
        /// Metadata bytes, hex.
        metadata: String,
    },
    AddStake { amount: u128 },
    Unstake { amount: u128 },
    UpdateValidator {
        commission_bps: Option<u16>,
        /// Metadata bytes, hex; `None` keeps current.
        metadata: Option<String>,
    },
    Unjail,
    ClaimRewards,
    Delegate {
        /// Validator public key (hex, 32 bytes).
        validator_pubkey: String,
        amount: u128,
    },
    Undelegate {
        validator_pubkey: String,
        amount: u128,
    },
    ClaimDelegationRewards {
        validator_pubkey: String,
    },
    WithdrawUnbonded {
        /// Validator public key (hex); `None` withdraws all.
        validator_pubkey: Option<String>,
    },
    /// Double-sign misbehaviour evidence (hex fields).
    SubmitDoubleSignEvidence {
        validator_pubkey: String,
        height: u64,
        block_hash_1: String,
        signature_1: String,
        block_hash_2: String,
        signature_2: String,
        submitted_at: u64,
    },
    /// Downtime misbehaviour evidence.
    SubmitDowntimeEvidence {
        validator_pubkey: String,
        start_height: u64,
        end_height: u64,
        missed_blocks: u64,
        submitted_at: u64,
    },
}

/// Request for `staking_buildTransaction` (issue #89).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StakingBuildRequest {
    /// Sender/signer address (base58).
    pub from: String,
    pub fee: Option<u128>,
    pub nonce: Option<u64>,
    pub chain_id: Option<u64>,
    #[serde(flatten)]
    pub op: StakingBuildOp,
}

// ── NodeRegistry ────────────────────────────────────────────────────────────

/// A single node-registry operation, tagged by `op`. Mirrors
/// `sumchain_primitives::node_registry::*`. `UpdateStatus` is intentionally
/// omitted (privileged/internal, no user authorization). `RegisterEncryptionKey`
/// routes to the V2 payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum NodeRegistryBuildOp {
    Register {
        /// Node role: `"validator"` or `"archive_node"`.
        role: String,
        stake: u64,
    },
    BeginUnstake { amount: u64 },
    WithdrawUnbonded,
    RegisterEncryptionKey {
        /// X25519 encryption pubkey (hex, 32 bytes).
        encryption_pubkey: String,
    },
}

/// Request for `nodeRegistry_buildTransaction` (issue #89).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRegistryBuildRequest {
    /// Sender/signer address (base58).
    pub from: String,
    pub fee: Option<u128>,
    pub nonce: Option<u64>,
    pub chain_id: Option<u64>,
    #[serde(flatten)]
    pub op: NodeRegistryBuildOp,
}

// ── DocClass (non-custodial) ────────────────────────────────────────────────

/// A single DocClass issuer or academic-credential operation, tagged by `op`.
///
/// Every field is public data: addresses base58, 32-byte values hex, the
/// sender's PUBLIC key where the registry records it. There is no private-key
/// field, and `docclass_buildTransaction` never signs. Optional fields are
/// filled by the node when omitted (timestamps from the latest block, an
/// issue's institution and jurisdiction from the sender's issuer record); a
/// client that wants to compare the node's bytes with its own passes them all.
/// Mirrors `sumchain_primitives::docclass_build::DocClassBuildOp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DocClassBuildOpRequest {
    RegisterAcademicIssuer {
        name: String,
        /// ISO 3166-1 alpha-2.
        jurisdiction: String,
        /// Each of 810, 811, 812.
        subcodes: Vec<u16>,
        stake_amount: u128,
        /// The sender's Ed25519 public key (hex, 32 bytes). Must derive to `from`.
        public_key: String,
        /// Milliseconds; defaults to the latest block's timestamp.
        registered_at: Option<u64>,
        metadata: Option<String>,
    },
    IssueAcademicCredential {
        holder_address: String,
        /// 810, 811 or 812.
        subcode: u16,
        subject_commitment: String,
        schema_hash: String,
        content_commitment: String,
        /// Defaults to the sender's registered issuer name.
        institution_id: Option<String>,
        /// Defaults to the sender's first registered jurisdiction.
        jurisdiction: Option<String>,
        metadata: DocClassCredentialMetadataRecord,
        /// Milliseconds; defaults to the latest block's timestamp.
        issued_at: Option<u64>,
        valid_from: u64,
        /// 0 = no expiry.
        expires_at: u64,
        payload_hash: Option<String>,
        payload_hint: Option<String>,
    },
    RevokeCredential {
        credential_id: String,
        /// `RevocationReason` code.
        reason: u8,
    },
    SuspendCredential {
        credential_id: String,
        /// `RevocationReason` code.
        reason: u8,
    },
    ReactivateCredential {
        credential_id: String,
    },
    SupersedeCredential {
        old_credential_id: String,
        new_credential_id: String,
    },
    /// Replace the sender's issuer record with `issuer`.
    UpdateIssuer {
        issuer: DocClassIssuerRecord,
    },
    RotateIssuerKey {
        new_key: DocClassIssuerKeyRecord,
        old_key_id: String,
    },
    /// The sender itself, or any issuer when the sender is the DocClass admin.
    DeactivateIssuer {
        issuer_address: String,
    },
}

/// Public credential metadata, as `CredentialMetadata` holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocClassCredentialMetadataRecord {
    pub title: String,
    pub credential_type: String,
    pub program: Option<String>,
    pub issue_date: String,
    pub completion_date: Option<String>,
    #[serde(default)]
    pub attributes: Vec<DocClassAttributeRecord>,
}

/// One public (non-PII) credential attribute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocClassAttributeRecord {
    pub name: String,
    pub value: String,
}

/// A complete issuer record, field for field as `DocClassIssuer` stores it.
/// Enum fields use the names `docclass_getIssuer` reports (`"Educational"`,
/// `"Active"`, `"Ed25519"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocClassIssuerRecord {
    pub address: String,
    pub name: String,
    pub issuer_type: String,
    pub jurisdictions: Vec<String>,
    pub authorized_subcodes: Vec<u16>,
    pub keys: Vec<DocClassIssuerKeyRecord>,
    pub registered_at: u64,
    pub updated_at: u64,
    pub status: String,
    pub stake_amount: u128,
    pub metadata: Option<String>,
}

/// An issuer key, field for field as `IssuerKey` stores it. `public_key` hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocClassIssuerKeyRecord {
    pub key_id: String,
    pub public_key: String,
    pub key_type: String,
    pub added_at: u64,
    pub expires_at: u64,
    pub active: bool,
    pub is_primary: bool,
}

/// Request for `docclass_buildTransaction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocClassBuildRequest {
    /// Sender/signer address (base58).
    pub from: String,
    pub fee: Option<u128>,
    pub nonce: Option<u64>,
    pub chain_id: Option<u64>,
    #[serde(flatten)]
    pub op: DocClassBuildOpRequest,
}

/// Response of `docclass_buildTransaction`: the shared unsigned-transaction
/// fields, plus the id an issue creates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocClassBuildResponse {
    #[serde(flatten)]
    pub tx: TxBuildResponse,
    /// For `issue_academic_credential`, the new credential's id (hex).
    pub credential_id: Option<String>,
}

// ── Employment (non-custodial) ──────────────────────────────────────────────

/// A single Employment (SRC-88X) issuer or credential operation, tagged by `op`.
///
/// Every field is public data: addresses base58, 32-byte values hex. There is
/// no private-key field, and `employment_buildTransaction` never signs.
/// Optional fields are filled by the node when omitted (heights and timestamps
/// from the latest block, a credential's issuer name and class from the
/// sender's issuer record, a revocation's employee from the stored credential);
/// a client that wants to compare the node's bytes with its own passes them
/// all. Mirrors `sumchain_primitives::employment_build::EmploymentBuildOp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EmploymentBuildOpRequest {
    RegisterIssuer {
        /// `GovernmentLabor`, `PayrollProcessor`, `RegulatedHrPlatform`, `Peo`,
        /// `Employer`, `HrPlatform`, `StaffingAgency` or `GigPlatform`.
        issuer_class: String,
        display_name: String,
        issuer_commitment: String,
        /// ISO 3166-1 alpha-2, optionally with a subdivision.
        jurisdiction_code: String,
        policy_id: String,
        /// Defaults to the latest block's height.
        registered_at_height: Option<u64>,
        /// Milliseconds; defaults to the latest block's timestamp.
        registered_at: Option<u64>,
    },
    CreateEmployment {
        employee_address: String,
        employee_ref: String,
        employer_ref: String,
        tenure_commitment: String,
        role_commitment: Option<String>,
        /// `FullTime`, `PartTime`, `Contract`, `Temporary`, `Internship`,
        /// `Freelance` or `Gig`.
        employment_type: String,
        valid_from: u64,
        /// 0 = no expiry.
        expiry: u64,
        policy_id: String,
        /// Defaults to the sender's registered display name.
        issuer_name: Option<String>,
        /// Defaults to the sender's registered issuer class.
        issuer_class: Option<String>,
        /// Milliseconds; defaults to the latest block's timestamp.
        created_at: Option<u64>,
    },
    RevokeEmployment {
        employment_id: String,
        /// Defaults to the stored credential's employee.
        employee_address: Option<String>,
        /// Defaults to the reference the custodial method derives from the
        /// employment id, `revoked_at` and `reason`.
        revocation_ref: Option<String>,
        /// Milliseconds, used only to derive an omitted `revocation_ref`;
        /// defaults to the latest block's timestamp.
        revoked_at: Option<u64>,
        /// Used only to derive an omitted `revocation_ref` (hashed, never
        /// stored).
        reason: Option<String>,
    },
}

/// Request for `employment_buildTransaction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmploymentBuildRequest {
    /// Sender/signer address (base58).
    pub from: String,
    pub fee: Option<u128>,
    pub nonce: Option<u64>,
    pub chain_id: Option<u64>,
    #[serde(flatten)]
    pub op: EmploymentBuildOpRequest,
}

/// Response of `employment_buildTransaction`: the shared unsigned-transaction
/// fields, plus the id a create produces.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmploymentBuildResponse {
    #[serde(flatten)]
    pub tx: TxBuildResponse,
    /// For `create_employment`, the new credential's employment id (hex).
    pub employment_id: Option<String>,
}
