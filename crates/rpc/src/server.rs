//! RPC server implementation.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use jsonrpsee::server::{Server, ServerHandle};
use sumchain_consensus::{ConsensusQuery, FinalityMechanism};
use sumchain_primitives::{Address, Block, Hash, SignedTransaction, MessagingTxData, MessagingOperation, SponsoredMessage, TxPayload};
use sumchain_state::beacon_store::{BeaconStore, StoredDkgTranscript, StoredSignedRef};
use sumchain_state::compute_pool::{JobId, OfferBondId, UnitId, UnitState, WorkItemKey};
use sumchain_state::compute_pool_store::{ComputePoolStore, StoredOffer, StoredWorkUnit};
use sumchain_state::inference_attestation_executor::InferenceAttestationExecutor;
use sumchain_state::education_executor::{
    EducationExecutor, StoredAssessment, StoredCatalogEntry, StoredEnrollmentLink,
    StoredGradeRecord, StoredOffering, StoredSubmissionReceipt, MAX_EDU_LIST_LIMIT,
};
use sumchain_state::{Mempool, StateManager};
use crate::address_arg::{parse_address_arg, parse_base58_address_arg};
use crate::pagination::page_of;
use sumchain_storage::{BlockStore, Database, DelegationStore, DocClassStore, EmploymentCredentialStore, EmploymentIssuerStore, IncomeAttestationStore, MessagingStore, NftStore, PolicyAccountStorage, ReceiptStore, SlashingStore, StakingStore, TokenStore, TxIndexStore, TxStore, ValidatorSetStore, MESSAGING_LIST_DEFAULT};
use tokio::sync::mpsc;
use tracing::info;

use crate::api::SumChainApiServer;
use crate::auth::{ApiKeyValidator, RpcAuthConfig};
use crate::health::HealthCheck;
use crate::metrics::{Metrics, MetricsSnapshot};
use crate::governance_types::*;
use crate::policy_account_types::*;
use crate::rate_limit::{RateLimitConfig, RateLimiter};
use crate::types::*;
use crate::custodial::{
    custodial_keypair, CustodialFamily, CustodialKeyError, CustodialSigningMethods,
    CUSTODIAL_KEY_NOT_HEX, CUSTODIAL_KEY_WRONG_LENGTH,
};
use crate::{RpcError, Result};

/// Node version constant
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default fee (Koppa base units) for policy-account builder helpers when the
/// request omits one. Matches the house default used by other write builders
/// (0.001 Koppa).
const POLICY_DEFAULT_FEE: u128 = 1_000_000;
const GOV_DEFAULT_FEE: u128 = 1_000_000;

/// Parse a Tax issuer class from its variant name (as emitted by the read
/// DTOs) for the `tax_getIssuersByClass` filter.
fn parse_tax_issuer_class(s: &str) -> Option<sumchain_primitives::tax::TaxIssuerClass> {
    use sumchain_primitives::tax::TaxIssuerClass;
    match s {
        "TaxAuthority" => Some(TaxIssuerClass::TaxAuthority),
        "EmployerPayroll" => Some(TaxIssuerClass::EmployerPayroll),
        "BankBroker" => Some(TaxIssuerClass::BankBroker),
        "AuditorCpa" => Some(TaxIssuerClass::AuditorCpa),
        "TaxFilingProvider" => Some(TaxIssuerClass::TaxFilingProvider),
        _ => None,
    }
}

/// Parse an Equity org type from its variant name (as emitted by the read
/// DTOs) for the `equity_getEntitiesByOrgType` filter.
fn parse_equity_org_type(s: &str) -> Option<sumchain_primitives::equity::OrgType> {
    use sumchain_primitives::equity::OrgType;
    match s {
        "Corporation" => Some(OrgType::Corporation),
        "LLC" => Some(OrgType::LLC),
        "Partnership" => Some(OrgType::Partnership),
        "DAO" => Some(OrgType::DAO),
        "Foundation" => Some(OrgType::Foundation),
        "Trust" => Some(OrgType::Trust),
        "Cooperative" => Some(OrgType::Cooperative),
        "Other" => Some(OrgType::Other),
        _ => None,
    }
}

/// SRC-871 institutional-provider allowlist (issue #41). Default-deny: only
/// these organizational provider types are exposed via the healthcare provider
/// reads. Every other type — individual clinicians, non-allowlisted org/plan
/// types, membership orgs, and `Other` — is excluded.
fn is_institutional_provider(t: sumchain_primitives::healthcare::ProviderType) -> bool {
    use sumchain_primitives::healthcare::ProviderType;
    matches!(
        t,
        ProviderType::Hospital
            | ProviderType::HealthInsurer
            | ProviderType::Clinic
            | ProviderType::Pharmacy
            | ProviderType::Laboratory
    )
}

/// `0x`-prefixed hex of stored beacon bytes, unchanged.
fn beacon_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// A C1 row that cannot be reported as committed state holds it: an internal
/// error, never `null`.
fn pool_corrupt(what: String) -> RpcError {
    RpcError::Internal(format!("compute-pool state is inconsistent: {what}"))
}

fn pool_unit_state_name(state: UnitState) -> &'static str {
    match state {
        UnitState::Blocked => "blocked",
        UnitState::Eligible => "eligible",
        UnitState::Assigned => "assigned",
        UnitState::Accepted => "accepted",
        UnitState::Reassignable => "reassignable",
        UnitState::AssignmentHalted => "assignment_halted",
    }
}

/// `pool_getUnit`'s answer for a held unit: the unit row, plus the
/// assignment and accepted leaf of its current generation's work item. Every
/// row is checked against the key it was read under.
fn pool_unit_info(
    store: &ComputePoolStore<'_>,
    job: &JobId,
    unit: &UnitId,
    u: &StoredWorkUnit,
) -> Result<PoolUnitInfo> {
    if &u.job_id != job.as_bytes() || &u.unit_id != unit.as_bytes() {
        return Err(pool_corrupt(format!(
            "the unit row stored under ({}, {}) names ({}, {})",
            beacon_hex(job.as_bytes()),
            beacon_hex(unit.as_bytes()),
            beacon_hex(&u.job_id),
            beacon_hex(&u.unit_id)
        )));
    }
    let state = u
        .state()
        .map_err(|e| pool_corrupt(format!("unit state: {e}")))?;
    let item = WorkItemKey::new(*job, *unit, u.generation);
    let same_item = |j: &[u8; 32], un: &[u8; 32], g: u64| {
        j == job.as_bytes() && un == unit.as_bytes() && g == u.generation
    };

    let assignment = match store
        .get_assignment(&item)
        .map_err(|e| pool_corrupt(format!("assignment row: {e}")))?
    {
        Some(a) if same_item(&a.job_id, &a.unit_id, a.generation) => Some(PoolAssignmentInfo {
            winner_offer_bond_id: beacon_hex(&a.winner_offer_bond_id),
            winner_payment_addr: Address::new(a.winner_payment_addr).to_base58(),
        }),
        Some(_) => {
            return Err(pool_corrupt(
                "an assignment row names a different work item than its key".to_string(),
            ))
        }
        None => None,
    };
    let accepted_leaf = match store
        .get_accepted_leaf(&item)
        .map_err(|e| pool_corrupt(format!("accepted-leaf row: {e}")))?
    {
        Some(l) if same_item(&l.job_id, &l.unit_id, l.generation) => Some(PoolAcceptedLeafInfo {
            offer_bond_id: beacon_hex(&l.offer_bond_id),
            commit_bond_id: beacon_hex(&l.commit_bond_id),
            accepted_bytes: l.accepted_bytes.to_string(),
        }),
        Some(_) => {
            return Err(pool_corrupt(
                "an accepted-leaf row names a different work item than its key".to_string(),
            ))
        }
        None => None,
    };

    Ok(PoolUnitInfo {
        job_id: beacon_hex(&u.job_id),
        unit_id: beacon_hex(&u.unit_id),
        generation: u.generation,
        state: pool_unit_state_name(state).to_string(),
        predecessors: u.predecessors.iter().map(|p| beacon_hex(p)).collect(),
        required_inputs: u
            .required_inputs
            .iter()
            .map(|ri| PoolRequiredInputInfo {
                predecessor: beacon_hex(&ri.predecessor),
                required_output_slot_id: beacon_hex(&ri.required_output_slot_id),
                pred_output_manifest_root: beacon_hex(&ri.pred_output_manifest_identity),
                required_slot_state_object_root: beacon_hex(
                    &ri.required_slot_state_object_identity,
                ),
            })
            .collect(),
        assignment,
        accepted_leaf,
    })
}

/// `pool_getOffer`'s answer for a held offer: the offer row, checked against
/// its key and against the one-active-offer index, plus its reservation.
fn pool_offer_info(
    store: &ComputePoolStore<'_>,
    id: &OfferBondId,
    o: &StoredOffer,
) -> Result<PoolOfferInfo> {
    if &o.offer_bond_id != id.as_bytes() {
        return Err(pool_corrupt(format!(
            "the offer row stored under {} names {}",
            beacon_hex(id.as_bytes()),
            beacon_hex(&o.offer_bond_id)
        )));
    }
    let identity = Address::new(o.identity);
    let indexed = store
        .active_offer_of(&identity)
        .map_err(|e| pool_corrupt(format!("active-offer index: {e}")))?;
    match (o.active, indexed) {
        (true, Some(x)) if x == *id => {}
        (false, Some(x)) if x == *id => {
            return Err(pool_corrupt(format!(
                "the active-offer index names inactive offer {}",
                beacon_hex(id.as_bytes())
            )))
        }
        (false, _) => {}
        (true, _) => {
            return Err(pool_corrupt(format!(
                "active offer {} is not its identity's indexed active offer",
                beacon_hex(id.as_bytes())
            )))
        }
    }
    let reservation = match store
        .get_reservation(id)
        .map_err(|e| pool_corrupt(format!("reservation row: {e}")))?
    {
        Some(r) if &r.offer_bond_id == id.as_bytes() => Some(PoolReservationInfo {
            offered: r.offered.to_string(),
            reserved: r.reserved.to_string(),
        }),
        Some(_) => {
            return Err(pool_corrupt(
                "a reservation row names a different offer than its key".to_string(),
            ))
        }
        None => None,
    };
    Ok(PoolOfferInfo {
        offer_bond_id: beacon_hex(&o.offer_bond_id),
        identity: identity.to_base58(),
        payment_addr: Address::new(o.payment_addr).to_base58(),
        offered_bytes: o.offered_bytes.to_string(),
        offer_seq: o.offer_seq,
        bond_locked: o.bond_locked.to_string(),
        active: o.active,
        reservation,
    })
}

fn beacon_record_info(r: &StoredSignedRef) -> BeaconSignedRecordInfo {
    BeaconSignedRecordInfo {
        signer: beacon_hex(&r.signer),
        tx_ref: beacon_hex(&r.tx_ref),
        carrier: beacon_hex(&r.carrier),
    }
}

/// The wire view of a stored DKG transcript: every row, as stored, in the
/// store's canonical order. Nothing is derived from the rows.
fn dkg_transcript_info(epoch: u64, t: &StoredDkgTranscript) -> DkgTranscriptInfo {
    DkgTranscriptInfo {
        epoch,
        keys: t
            .keys
            .iter()
            .map(|k| DkgKeyInfo {
                validator_index: k.validator_index,
                ek: beacon_hex(&k.ek),
                record: beacon_record_info(&k.record),
            })
            .collect(),
        deals: t
            .deals
            .iter()
            .map(|d| DkgDealInfo {
                dealer_i: d.dealer_i,
                recipient_j: d.recipient_j,
                commitments: d.commitments.iter().map(|c| beacon_hex(c)).collect(),
                r_ij: beacon_hex(&d.r_ij),
                ct_ij: beacon_hex(&d.ct_ij),
                record: beacon_record_info(&d.record),
            })
            .collect(),
        disqualified: t.disqualified.iter().map(|d| d.dealer_i).collect(),
        false_accusers: t.false_accusers.iter().map(|f| f.recipient_j).collect(),
        adjudicated: t
            .adjudicated
            .iter()
            .map(|a| DkgComplaintPairInfo {
                dealer_i: a.dealer_i,
                recipient_j: a.recipient_j,
            })
            .collect(),
        key_equivocations: t
            .key_equivocations
            .iter()
            .map(|e| DkgKeyEquivocationInfo {
                validator_index: e.validator_index,
                first: beacon_record_info(&e.first),
                second: beacon_record_info(&e.second),
            })
            .collect(),
        deal_equivocations: t
            .deal_equivocations
            .iter()
            .map(|e| DkgDealEquivocationInfo {
                dealer_i: e.dealer_i,
                first: beacon_record_info(&e.first),
                second: beacon_record_info(&e.second),
            })
            .collect(),
    }
}

/// Classify a transaction's status given its receipt (if any), mempool presence,
/// and a finality check. Pure function — extracted from `chain_get_transaction_status`
/// to make the dispatch logic testable without a full RPC server harness.
///
/// `mechanism` is the engine's own [`ConsensusQuery::finality_mechanism`], the
/// same handle `is_finalized` answers from, so a `Finalized` status names the
/// rule that produced it.
pub(crate) fn classify_tx_status(
    receipt: Option<&sumchain_primitives::Receipt>,
    in_mempool: bool,
    is_finalized: impl Fn(sumchain_primitives::BlockHeight) -> bool,
    mechanism: FinalityMechanism,
) -> TxStatusV2 {
    if let Some(receipt) = receipt {
        return if receipt.is_success() {
            if is_finalized(receipt.block_height) {
                TxStatusV2::Finalized {
                    block_height: receipt.block_height,
                    finality_mechanism: mechanism.name().to_string(),
                }
            } else {
                TxStatusV2::Included { block_height: receipt.block_height }
            }
        } else {
            TxStatusV2::Failed {
                block_height: Some(receipt.block_height),
                reason: receipt.status.description().to_string(),
            }
        };
    }
    if in_mempool {
        TxStatusV2::Pending
    } else {
        TxStatusV2::Unknown
    }
}

/// `status` with this node's eviction history applied: what would read
/// `Unknown` (no canonical receipt, not in this node's pool) reads `Dropped`
/// when this node's pool evicted it above a gap and has not admitted it since
/// (`Mempool::evicted_above_a_gap`). A receipt and a place in the pool take
/// precedence; every other status is unchanged.
///
/// `Dropped` is a local observation: another node may still hold the
/// transaction or carry it in a block, and after a restart, or once the
/// bounded history has forgotten it, this node reads `Unknown` again. It is
/// not proof of non-delivery; a client should not sign a new transaction for
/// the same intent because of it alone.
pub(crate) fn report_local_eviction(status: TxStatusV2, evicted_here: bool) -> TxStatusV2 {
    match status {
        TxStatusV2::Unknown if evicted_here => TxStatusV2::Dropped,
        other => other,
    }
}

/// Peer info provider function type
pub type PeerInfoProvider = Arc<dyn Fn() -> Vec<RpcPeerInfo> + Send + Sync>;
/// P2P stats provider function type
pub type P2pStatsProvider = Arc<dyn Fn() -> P2pStats + Send + Sync>;

/// How long a contract RPC waits for an execution slot before reporting busy.
const CONTRACT_EXEC_QUEUE_WAIT: Duration = Duration::from_secs(5);

/// RPC server timeout configuration
#[derive(Debug, Clone)]
pub struct RpcTimeoutConfig {
    /// Request timeout (how long before a request times out)
    pub request_timeout: Duration,
    /// Connection timeout for new connections
    pub connection_timeout: Duration,
    /// Maximum number of concurrent connections
    pub max_connections: u32,
    /// Maximum request body size in bytes
    pub max_request_body_size: u32,
    /// Maximum response body size in bytes
    pub max_response_body_size: u32,
}

impl Default for RpcTimeoutConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(30),
            connection_timeout: Duration::from_secs(10),
            max_connections: 100,
            max_request_body_size: 10 * 1024 * 1024, // 10MB
            max_response_body_size: 10 * 1024 * 1024, // 10MB
        }
    }
}

impl RpcTimeoutConfig {
    /// Create a config with short timeouts for testing
    pub fn for_testing() -> Self {
        Self {
            request_timeout: Duration::from_secs(5),
            connection_timeout: Duration::from_secs(2),
            max_connections: 10,
            max_request_body_size: 1024 * 1024, // 1MB
            max_response_body_size: 1024 * 1024, // 1MB
        }
    }

    /// Create a config with no timeouts (use with caution)
    pub fn no_timeout() -> Self {
        Self {
            request_timeout: Duration::from_secs(0), // 0 means no timeout
            connection_timeout: Duration::from_secs(0),
            max_connections: 1000,
            max_request_body_size: 100 * 1024 * 1024, // 100MB
            max_response_body_size: 100 * 1024 * 1024, // 100MB
        }
    }
}

/// RPC server
/// The chain identity an RPC server serves, for `chain_getActivationStatus`.
#[derive(Debug, Clone, Copy)]
struct GenesisIdentity {
    digest: sumchain_primitives::Hash,
    /// The activation heights AND this binary's consensus constants.
    protocol_digest: Option<sumchain_primitives::Hash>,
    /// The protocol digest and the running consensus configuration: the value
    /// the node declares to its peers.
    handshake_digest: Option<sumchain_primitives::Hash>,
    chain_id: u64,
}

pub struct RpcServer {
    db: Arc<Database>,
    state: Arc<StateManager>,
    mempool: Arc<Mempool>,
    /// The consensus handle, narrowed to reads.
    ///
    /// `ConsensusQuery` (`crates/consensus/src/engine.rs`) is the trait; it
    /// carries no `import_block`, `propose_block`, `start`, `stop` or
    /// `init_genesis`. This is the same `Arc<PoAEngine>` the node event loop
    /// holds — what changed is that the RPC server's VIEW of it cannot drive
    /// consensus. A handler that reaches for proposal acceptance or fork choice
    /// from an HTTP request, with no `PeerId` for
    /// `Node::admit_peer_block`'s participation check to judge, now fails to
    /// compile rather than merely failing a source scan.
    ///
    /// The type is pinned by `consensus_handle_is_query_only` below and the
    /// absence of the capability from the type by
    /// `crates/rpc/tests/consensus_capability_probe.rs`.
    consensus: Arc<dyn ConsensusQuery>,
    tx_sender: mpsc::Sender<SignedTransaction>,
    peer_count: Arc<dyn Fn() -> usize + Send + Sync>,
    peer_id: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    is_synced: Arc<dyn Fn() -> bool + Send + Sync>,
    auth_validator: Arc<ApiKeyValidator>,
    rate_limiter: Arc<RateLimiter>,
    metrics: Arc<Metrics>,
    health_check: Arc<HealthCheck>,
    /// Optional peer info provider for get_peers RPC
    peer_info_provider: Option<PeerInfoProvider>,
    /// Optional P2P stats provider for get_p2p_stats RPC
    p2p_stats_provider: Option<P2pStatsProvider>,
    /// Timeout configuration
    timeout_config: RpcTimeoutConfig,
    /// Consensus chain parameters. Read by RPCs that need to compute against
    /// consensus values (e.g. SNIP V2 `assignment_replication_factor` for
    /// `storage_getAssignmentCoverageV2`). Defaults to `ChainParams::default()`;
    /// production callers MUST set via `with_chain_params` to match the chain
    /// they're serving.
    chain_params: sumchain_genesis::ChainParams,
    /// The chain identity this server is serving, for `chain_getActivationStatus`.
    ///
    /// `None` when the server was built without a genesis — the digest cannot
    /// then be produced, and the RPC says so rather than returning a digest over
    /// defaults, which would compare EQUAL between two nodes that share nothing.
    genesis_identity: Option<GenesisIdentity>,
    /// The consensus configuration this binary computes from the genesis it was
    /// given, for `chain_getConsensusConfig`. `None` without a genesis, or if it
    /// could not be computed — reported as absent rather than fabricated.
    running_consensus_config: Option<sumchain_consensus::consensus_config::ConsensusConfig>,
    /// Contract executor for smart contract RPCs
    contract_executor: Option<Arc<sumchain_state::ContractExecutorState>>,
    /// Executors for `contract_call` and `contract_estimateGas`, one per slot.
    /// Each has its own staged-write cache, so concurrent executions never
    /// share state; a request waits briefly for a free one, then gets "busy".
    /// Empty: those methods run on `contract_executor` with one slot.
    contract_exec_pool: Arc<parking_lot::Mutex<Vec<Arc<sumchain_state::ContractExecutorState>>>>,
    /// Free slots in `contract_exec_pool` (or the single default slot).
    contract_exec_permits: Arc<tokio::sync::Semaphore>,
    /// Which custodial signing families (methods that take a raw private
    /// key) this node serves. Both off unless the operator opts in; see
    /// `crate::custodial`.
    custodial: CustodialSigningMethods,
    /// Held by a relay request (`messaging_submitSponsored`,
    /// `messaging_registerSponsored`) from choosing the nonces it signs at
    /// until its transaction is in the pool, so two requests read the pool
    /// one after the other and are never given the same nonce.
    relay_lock: Arc<tokio::sync::Mutex<()>>,
}

/// The consensus handle this server holds is the READ view, and nothing wider.
///
/// This is a compile-time assertion, not a runtime one: the body binds
/// `&RpcServer.consensus` at type `&Arc<dyn ConsensusQuery>`. An unsizing
/// coercion cannot reach inside a `&Arc<_>`, so if the field is ever widened
/// back to `Arc<dyn ConsensusEngine>` — or to a concrete `Arc<PoAEngine>` — this
/// stops compiling and the whole crate's tests stop building with it.
///
/// What it establishes: the type of the handle. What it does NOT establish: that
/// the type is incapable. That half is
/// `crates/rpc/tests/consensus_capability_probe.rs`, which compiles
/// `import_block` against `dyn ConsensusQuery` and asserts rustc rejects it. The
/// two together are the chain — this handle has that type, and that type cannot
/// do it.
#[test]
fn consensus_handle_is_query_only() {
    fn anchor(server: &RpcServer) -> &Arc<dyn ConsensusQuery> {
        &server.consensus
    }
    let _: fn(&RpcServer) -> &Arc<dyn ConsensusQuery> = anchor;
}

impl RpcServer {
    /// Create a new RPC server
    #[allow(dead_code)]
    pub fn new(
        db: Arc<Database>,
        state: Arc<StateManager>,
        mempool: Arc<Mempool>,
        consensus: Arc<dyn ConsensusQuery>,
        tx_sender: mpsc::Sender<SignedTransaction>,
        peer_count: Arc<dyn Fn() -> usize + Send + Sync>,
    ) -> Self {
        Self::with_full_config(
            db,
            state,
            mempool,
            consensus,
            tx_sender,
            peer_count,
            Arc::new(|| None),
            Arc::new(|| true), // Default to synced
            RpcAuthConfig::disabled(),
            RateLimitConfig::disabled(),
            Arc::new(Metrics::new()),
        )
    }

    /// Create a new RPC server with authentication config
    #[allow(dead_code)]
    pub fn with_auth(
        db: Arc<Database>,
        state: Arc<StateManager>,
        mempool: Arc<Mempool>,
        consensus: Arc<dyn ConsensusQuery>,
        tx_sender: mpsc::Sender<SignedTransaction>,
        peer_count: Arc<dyn Fn() -> usize + Send + Sync>,
        auth_config: RpcAuthConfig,
    ) -> Self {
        Self::with_full_config(
            db,
            state,
            mempool,
            consensus,
            tx_sender,
            peer_count,
            Arc::new(|| None),
            Arc::new(|| true), // Default to synced
            auth_config,
            RateLimitConfig::disabled(),
            Arc::new(Metrics::new()),
        )
    }

    /// Create a new RPC server with auth and rate limit config
    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    pub fn with_config(
        db: Arc<Database>,
        state: Arc<StateManager>,
        mempool: Arc<Mempool>,
        consensus: Arc<dyn ConsensusQuery>,
        tx_sender: mpsc::Sender<SignedTransaction>,
        peer_count: Arc<dyn Fn() -> usize + Send + Sync>,
        auth_config: RpcAuthConfig,
        rate_limit_config: RateLimitConfig,
    ) -> Self {
        Self::with_full_config(
            db,
            state,
            mempool,
            consensus,
            tx_sender,
            peer_count,
            Arc::new(|| None),
            Arc::new(|| true), // Default to synced
            auth_config,
            rate_limit_config,
            Arc::new(Metrics::new()),
        )
    }

    /// Create a new RPC server with full configuration including metrics
    #[allow(clippy::too_many_arguments)]
    pub fn with_full_config(
        db: Arc<Database>,
        state: Arc<StateManager>,
        mempool: Arc<Mempool>,
        consensus: Arc<dyn ConsensusQuery>,
        tx_sender: mpsc::Sender<SignedTransaction>,
        peer_count: Arc<dyn Fn() -> usize + Send + Sync>,
        peer_id: Arc<dyn Fn() -> Option<String> + Send + Sync>,
        is_synced: Arc<dyn Fn() -> bool + Send + Sync>,
        auth_config: RpcAuthConfig,
        rate_limit_config: RateLimitConfig,
        metrics: Arc<Metrics>,
    ) -> Self {
        let auth_validator = Arc::new(ApiKeyValidator::new(&auth_config));
        let rate_limiter = Arc::new(RateLimiter::new(rate_limit_config));

        // Create health check provider
        let is_synced_clone = is_synced.clone();
        let peer_count_clone = peer_count.clone();
        let consensus_clone = consensus.clone();
        let health_check = Arc::new(HealthCheck::new(
            is_synced_clone,
            peer_count_clone,
            Arc::new(move || consensus_clone.current_height()),
        ));

        Self {
            db,
            state,
            mempool,
            consensus,
            tx_sender,
            peer_count,
            peer_id,
            is_synced,
            auth_validator,
            rate_limiter,
            metrics,
            health_check,
            peer_info_provider: None,
            p2p_stats_provider: None,
            timeout_config: RpcTimeoutConfig::default(),
            contract_executor: None,
            contract_exec_pool: Arc::new(parking_lot::Mutex::new(Vec::new())),
            contract_exec_permits: Arc::new(tokio::sync::Semaphore::new(1)),
            chain_params: sumchain_genesis::ChainParams::default(),
            genesis_identity: None,
            running_consensus_config: None,
            custodial: CustodialSigningMethods::default(),
            relay_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Serve the custodial signing families `methods` enables. Off by default:
    /// a server built without this call refuses all six methods.
    pub fn with_custodial_signing_methods(mut self, methods: CustodialSigningMethods) -> Self {
        self.custodial = methods;
        self
    }

    /// Which custodial signing families this server serves. Used by the node
    /// crate's wiring test.
    pub fn custodial_signing_methods(&self) -> CustodialSigningMethods {
        self.custodial
    }

    /// Set the consensus chain parameters this server should reference for
    /// RPCs that depend on consensus values (currently:
    /// `storage_getAssignmentCoverageV2` reads `assignment_replication_factor`).
    /// Production callers MUST call this with the same `ChainParams` the
    /// chain is running, otherwise the RPC's reported `assigned_count` per
    /// archive will disagree with `AcceptAssignmentV2` validity.
    pub fn with_chain_params(mut self, params: sumchain_genesis::ChainParams) -> Self {
        self.chain_params = params;
        self
    }

    /// Supply the genesis this node is serving, for `chain_getActivationStatus`.
    ///
    /// Takes the genesis rather than the digest so the server cannot be handed a
    /// digest that does not correspond to its own parameters. A failure to
    /// compute it is carried as `None` — the RPC reports the digest unavailable,
    /// which is a true statement, where a fabricated one would not be.
    pub fn with_genesis(mut self, genesis: &sumchain_genesis::Genesis) -> Self {
        self.running_consensus_config =
            sumchain_consensus::consensus_config::build(genesis).ok();
        // Computed from the same genesis, so the values cannot describe
        // different configurations. `None` if one cannot be computed, reported
        // as unavailable rather than fabricated.
        let protocol_digest = sumchain_state::protocol_digest::protocol_digest(genesis).ok();
        let handshake_digest = protocol_digest
            .zip(self.running_consensus_config.as_ref())
            .map(|(p, running)| sumchain_consensus::consensus_config::handshake_digest(p, running));
        self.genesis_identity = genesis
            .activation_digest()
            .ok()
            .map(|digest| GenesisIdentity {
                digest,
                protocol_digest,
                handshake_digest,
                chain_id: genesis.chain_id,
            });
        self
    }

    /// Set the peer info provider for get_peers RPC
    pub fn with_peer_info(mut self, provider: PeerInfoProvider) -> Self {
        self.peer_info_provider = Some(provider);
        self
    }

    /// Set the P2P stats provider for get_p2p_stats RPC
    pub fn with_p2p_stats(mut self, provider: P2pStatsProvider) -> Self {
        self.p2p_stats_provider = Some(provider);
        self
    }

    /// Set the timeout configuration
    pub fn with_timeout(mut self, config: RpcTimeoutConfig) -> Self {
        self.timeout_config = config;
        self
    }

    /// Set the contract executor for smart contract RPCs
    /// Whether a contract executor is wired (powers contract_* RPCs). Used by
    /// the node crate's production-wiring tripwire test.
    pub fn has_contract_executor(&self) -> bool {
        self.contract_executor.is_some()
    }

    /// Whether the wired contract executor runs under node-local budgets
    /// (`ContractExecutorState::new_local`). Wiring tripwire, like the above.
    pub fn contract_executor_is_local(&self) -> bool {
        self.contract_executor
            .as_ref()
            .is_some_and(|e| e.local_limits().is_some())
    }

    /// Whether this server can produce the activation digest.
    ///
    /// Exists for the wiring tripwire in the node crate: a server built without
    /// a genesis answers `chain_getActivationStatus` with "unavailable", which
    /// is honest and useless, and the failure is invisible until an operator
    /// tries to compare two nodes during an activation.
    pub fn has_genesis_identity(&self) -> bool {
        self.genesis_identity.is_some()
    }

    pub fn with_contract_executor(mut self, executor: Arc<sumchain_state::ContractExecutorState>) -> Self {
        self.contract_executor = Some(executor);
        self
    }

    /// Serve `contract_call` and `contract_estimateGas` from these executors,
    /// one execution per executor at a time (at least one executor).
    pub fn with_contract_exec_pool(
        mut self,
        pool: Vec<Arc<sumchain_state::ContractExecutorState>>,
    ) -> Self {
        let n = pool.len().max(1);
        self.contract_exec_pool = Arc::new(parking_lot::Mutex::new(pool));
        self.contract_exec_permits = Arc::new(tokio::sync::Semaphore::new(n));
        self
    }

    /// Whether every execution executor runs under node-local budgets.
    pub fn contract_exec_pool_is_local(&self) -> bool {
        let pool = self.contract_exec_pool.lock();
        !pool.is_empty() && pool.iter().all(|e| e.local_limits().is_some())
    }

    /// Run one contract execution on the blocking pool with an executor of its
    /// own, after waiting at most `CONTRACT_EXEC_QUEUE_WAIT` for one to be
    /// free. The executor and its slot come back only when the execution has
    /// returned, so a slot is never reused while its work is still running.
    async fn run_contract_exec<T, F>(&self, f: F) -> std::result::Result<T, RpcError>
    where
        T: Send + 'static,
        F: FnOnce(&sumchain_state::ContractExecutorState) -> T + Send + 'static,
    {
        let permit = tokio::time::timeout(
            CONTRACT_EXEC_QUEUE_WAIT,
            self.contract_exec_permits.clone().acquire_owned(),
        )
        .await
        .map_err(|_| RpcError::Internal("contract execution busy, retry later".to_string()))?
        .map_err(|e| RpcError::Internal(e.to_string()))?;
        let pool = self.contract_exec_pool.clone();
        let popped = pool.lock().pop();
        let (executor, pooled) = match popped {
            Some(e) => (e, true),
            None => (
                self.contract_executor.clone().ok_or_else(|| {
                    RpcError::Internal("Contract executor not available".to_string())
                })?,
                false,
            ),
        };
        tokio::task::spawn_blocking(move || {
            let out = f(&executor);
            if pooled {
                pool.lock().push(executor);
            }
            drop(permit);
            out
        })
        .await
        .map_err(|e| RpcError::Internal(format!("contract execution task: {}", e)))
    }

    /// Get the auth validator (for adding/removing keys at runtime)
    pub fn auth_validator(&self) -> &Arc<ApiKeyValidator> {
        &self.auth_validator
    }

    /// Get the rate limiter
    pub fn rate_limiter(&self) -> &Arc<RateLimiter> {
        &self.rate_limiter
    }

    /// Get the metrics collector
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// Get the health check provider
    pub fn health_check(&self) -> &Arc<HealthCheck> {
        &self.health_check
    }

    /// Get the timeout configuration
    pub fn timeout_config(&self) -> &RpcTimeoutConfig {
        &self.timeout_config
    }

    /// Start the RPC server
    pub async fn start(self, addr: SocketAddr) -> std::result::Result<ServerHandle, std::io::Error> {
        info!("Starting RPC server on {}", addr);
        if self.auth_validator.is_enabled() {
            info!("RPC authentication is ENABLED");
        } else {
            info!("RPC authentication is DISABLED (all requests allowed)");
        }
        if self.rate_limiter.is_enabled() {
            info!("RPC rate limiting is ENABLED");
        } else {
            info!("RPC rate limiting is DISABLED");
        }
        if self.custodial.docclass {
            tracing::warn!(
                "DEPRECATED: custodial DocClass signing methods are ENABLED \
                 ([rpc] unsafe_custodial_docclass_methods). They take a caller's private key; \
                 clients should use docclass_buildTransaction and sign locally"
            );
        }
        if self.custodial.employment {
            tracing::warn!(
                "DEPRECATED: custodial employment signing methods are ENABLED \
                 ([rpc] unsafe_custodial_employment_methods). They take a caller's private key; \
                 clients should use employment_buildTransaction and sign locally"
            );
        }
        info!(
            "RPC timeouts: request={:?}, max_connections={}",
            self.timeout_config.request_timeout,
            self.timeout_config.max_connections
        );

        // jsonrpsee 0.24+ moved these limits off ServerBuilder onto ServerConfig
        // (#205/#207). The VALUES are unchanged — same limits, new plumbing.
        let config = jsonrpsee::server::ServerConfig::builder()
            .max_connections(self.timeout_config.max_connections)
            .max_request_body_size(self.timeout_config.max_request_body_size)
            .max_response_body_size(self.timeout_config.max_response_body_size)
            .build();

        let server = Server::builder()
            .set_config(config)
            .build(addr)
            .await?;

        let handle = server.start(self.into_rpc());

        info!("RPC server started");
        Ok(handle)
    }

    /// Convert block to RPC type
    fn block_to_info(&self, block: &Block) -> BlockInfo {
        BlockInfo {
            hash: block.hash().to_hex(),
            height: block.height(),
            parent_hash: block.header.parent_hash.to_hex(),
            timestamp: block.header.timestamp,
            tx_root: block.header.tx_root.to_hex(),
            state_root: block.header.state_root.to_hex(),
            proposer: hex::encode(block.header.proposer_pubkey),
            tx_count: block.tx_count(),
            transactions: block.transactions.iter().map(|tx| tx.hash().to_hex()).collect(),
        }
    }

    /// Derive read-time semantic labels for a transaction from its already-public
    /// payload. Returns `(tx_type, action, asset_ref, asset_kind)`.
    ///
    /// Nothing here is persisted or inferred beyond what the payload proves:
    /// `tx_type`/`action` are the enum variant identifiers, `asset_ref` is a
    /// direct payload field (SRC-20 `token_id` / NFT `collection_id`), and
    /// `asset_kind` is a coarse class hint. Consumers (SDK/explorer/SUMaillet)
    /// map these stable machine tokens to human labels.
    fn tx_semantics(
        tx: &SignedTransaction,
    ) -> (String, Option<String>, Option<String>, Option<String>) {
        use sumchain_primitives::{TxInner, TxType};

        // Leading variant identifier of a `{:?}` rendering, so struct/tuple
        // variants that carry fields still yield a clean token.
        fn ident(dbg: String) -> String {
            dbg.chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect()
        }
        fn to_hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{:02x}", b)).collect()
        }

        let tx_type = match tx.tx_type() {
            TxType::Transfer => "Transfer",
            TxType::Nft => "Nft",
            TxType::Token => "Token",
            TxType::ContractDeploy => "ContractDeploy",
            TxType::ContractCall => "ContractCall",
            TxType::Staking => "Staking",
            TxType::Messaging => "Messaging",
            TxType::DocClass => "DocClass",
            TxType::Tax => "Tax",
            TxType::Equity => "Equity",
            TxType::Agreement => "Agreement",
            TxType::Legal => "Legal",
            TxType::Property => "Property",
            TxType::Healthcare => "Healthcare",
            TxType::Employment => "Employment",
            TxType::Finance => "Finance",
            TxType::PolicyAccount => "PolicyAccount",
            TxType::NodeRegistry => "NodeRegistry",
            TxType::StorageMetadata => "StorageMetadata",
            TxType::NodeRegistryV2 => "NodeRegistryV2",
            TxType::StorageMetadataV2 => "StorageMetadataV2",
            TxType::InferenceAttestation => "InferenceAttestation",
            TxType::Education => "Education",
            TxType::Governance => "Governance",
            TxType::InferenceSettlement => "InferenceSettlement",
            TxType::InferenceAttestationV2 => "InferenceAttestationV2",
            TxType::Supply => "Supply",
            TxType::ComputePool => "ComputePool",
            TxType::BeaconSetup => "BeaconSetup",
            TxType::BeaconSigning => "BeaconSigning",
        }
        .to_string();

        let payload = match &tx.inner {
            // Legacy envelope is always a native Koppa transfer.
            TxInner::Legacy(_) => {
                return (tx_type, None, None, Some("native".to_string()));
            }
            TxInner::V2(v2) => &v2.payload,
        };

        let action = match payload {
            TxPayload::Transfer { .. }
            | TxPayload::ContractDeploy(_)
            | TxPayload::ContractCall(_)
            | TxPayload::InferenceAttestation(_)
            | TxPayload::InferenceAttestationV2(_)
            | TxPayload::Supply(_) => None,
            TxPayload::Nft(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Token(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Staking(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Messaging(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::DocClass(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Tax(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Equity(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Agreement(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Legal(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Property(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Healthcare(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Employment(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Finance(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::PolicyAccount(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::NodeRegistry(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::StorageMetadata(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::NodeRegistryV2(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::StorageMetadataV2(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Governance(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::InferenceSettlement(d) => Some(ident(format!("{:?}", d.operation))),
            TxPayload::Education(d) => {
                Some(format!("{}Op{}", ident(format!("{:?}", d.standard)), d.operation))
            }
            // Beacon (#125): surface the decoded beacon op sub-tag
            // (RegisterBeaconKey/DkgDeal/…) for observability; malformed bytes
            // display as no action (non-panicking display path).
            TxPayload::BeaconSetup(d) | TxPayload::BeaconSigning(d) => d
                .decode_operation()
                .ok()
                .map(|op| ident(format!("{:?}", op.wire_op()))),
            // C1/ComputePool (#130): surface the decoded op id for observability;
            // malformed bytes display as no action (non-panicking display path).
            TxPayload::ComputePool(d) => d
                .decode_operation()
                .ok()
                .map(|op| ident(format!("ComputePool:{:#06x}", op.op()))),
        };

        let asset_ref = match payload {
            TxPayload::Token(d) => {
                if d.token_id == [0u8; 32] {
                    None
                } else {
                    Some(to_hex(&d.token_id))
                }
            }
            TxPayload::Nft(d) => Some(to_hex(&d.collection_id)),
            _ => None,
        };

        let asset_kind = match payload {
            TxPayload::Transfer { .. } => Some("native"),
            TxPayload::Token(_) => Some("src20"),
            TxPayload::Nft(_) => Some("nft"),
            _ => None,
        }
        .map(|s| s.to_string());

        (tx_type, action, asset_ref, asset_kind)
    }

    /// Convert transaction to RPC type
    fn tx_to_info(&self, tx: &SignedTransaction, receipt: Option<&sumchain_primitives::Receipt>) -> TransactionInfo {
        let (tx_type, action, asset_ref, asset_kind) = Self::tx_semantics(tx);
        TransactionInfo {
            hash: tx.hash().to_hex(),
            from: tx.sender().to_base58(),
            to: tx.recipient().map(|r| r.to_base58()).unwrap_or_default(),
            amount: tx.amount().to_string(),
            fee: tx.fee().to_string(),
            nonce: tx.nonce(),
            chain_id: tx.chain_id(),
            signature: hex::encode(tx.signature),
            block_height: receipt.map(|r| r.block_height),
            status: receipt.map(|r| r.status.description().to_string()),
            tx_type,
            action,
            asset_ref,
            asset_kind,
        }
    }

    /// Parse an address argument: base58, the `r0` agent form, or hex
    /// ([`parse_address_arg`]).
    fn parse_address(&self, s: &str) -> Result<Address> {
        parse_address_arg(s)
            .map_err(|_| RpcError::InvalidParams(format!("Invalid address: {}", s)))
    }

    /// Assemble an unsigned policy-account `TransactionV2`, filling chain id and
    /// the sender's current nonce. Returns bincode(tx) hex + signing hash. The
    /// builder never signs; the client signs `signing_hash` with the `from`
    /// key and submits the resulting transaction via `sum_sendRawTransaction`.
    fn build_unsigned_policy_tx(
        &self,
        from: Address,
        fee: u128,
        data: sumchain_primitives::policy_account::PolicyAccountTxData,
    ) -> Result<PolicyBuildResponse> {
        use sumchain_primitives::{TransactionV2, TxPayload};
        let nonce = self
            .state
            .get_nonce(&from)
            .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {}", e)))?;
        let chain_id = self.state.chain_id();
        let tx = TransactionV2 {
            chain_id,
            from,
            fee,
            nonce,
            payload: TxPayload::PolicyAccount(data),
        };
        let signing_hash = tx.signing_hash();
        let unsigned = bincode::serialize(&tx)
            .map_err(|e| RpcError::Internal(format!("Failed to encode tx: {}", e)))?;
        Ok(PolicyBuildResponse {
            unsigned_tx: format!("0x{}", hex::encode(unsigned)),
            signing_hash: format!("0x{}", hex::encode(signing_hash.as_bytes())),
            from: from.to_base58(),
            nonce,
            fee,
            chain_id,
            policy_account_id: None,
            address: None,
            proposal_id: None,
            action_hash: None,
        })
    }

    /// Build an unsigned `TxPayload::Governance` transaction (no private key).
    /// Fills `chain_id` + `nonce`; returns the unsigned bytes + signing hash.
    fn build_unsigned_governance_tx(
        &self,
        from: Address,
        fee: u128,
        data: sumchain_primitives::governance::GovernanceTxData,
    ) -> Result<GovBuildResponse> {
        use sumchain_primitives::{TransactionV2, TxPayload};
        let nonce = self
            .state
            .get_nonce(&from)
            .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {}", e)))?;
        let chain_id = self.state.chain_id();
        let tx = TransactionV2 { chain_id, from, fee, nonce, payload: TxPayload::Governance(data) };
        let signing_hash = tx.signing_hash();
        let unsigned = bincode::serialize(&tx)
            .map_err(|e| RpcError::Internal(format!("Failed to encode tx: {}", e)))?;
        Ok(GovBuildResponse {
            unsigned_tx: format!("0x{}", hex::encode(unsigned)),
            signing_hash: format!("0x{}", hex::encode(signing_hash.as_bytes())),
            from: from.to_base58(),
            nonce,
            fee,
            chain_id,
            // The proposal id depends on the execution block height (unknown at
            // build time); discover via gov_listProposals after inclusion.
            proposal_id: None,
        })
    }

    /// Build an unsigned `TransactionV2` carrying an inference-settlement
    /// operation (issue #61). No private keys — returns the hex-encoded unsigned
    /// tx + signing hash for the client to sign.
    fn build_unsigned_settlement_tx(
        &self,
        from: Address,
        fee: u128,
        operation: sumchain_primitives::inference_settlement::InferenceSettlementOperation,
    ) -> std::result::Result<
        crate::inference_settlement_types::OmniSettlementBuildResponse,
        jsonrpsee::types::ErrorObjectOwned,
    > {
        use sumchain_primitives::inference_settlement::InferenceSettlementTxData;
        use sumchain_primitives::{TransactionV2, TxPayload};
        let nonce = self
            .state
            .get_nonce(&from)
            .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {}", e)))?;
        let chain_id = self.state.chain_id();
        let data = InferenceSettlementTxData { operation };
        let tx = TransactionV2 {
            chain_id,
            from,
            fee,
            nonce,
            payload: TxPayload::InferenceSettlement(data),
        };
        let signing_hash = tx.signing_hash();
        let unsigned = bincode::serialize(&tx)
            .map_err(|e| RpcError::Internal(format!("Failed to encode tx: {}", e)))?;
        Ok(crate::inference_settlement_types::OmniSettlementBuildResponse {
            unsigned_tx: format!("0x{}", hex::encode(unsigned)),
            signing_hash: format!("0x{}", hex::encode(signing_hash.as_bytes())),
            from: from.to_base58(),
            nonce,
            fee,
            chain_id,
        })
    }

    /// Convert an on-disk `InferenceAttestationRecord` to its RPC view.
    /// All binary fields hex-encoded with `0x` prefix; addresses use
    /// base58 with checksum (chain's canonical Address::to_base58).
    /// `finalized` is computed against live chain height + chain-param
    /// `finality_depth` — same convention as `is_block_finalized` RPC — and
    /// labelled with the engine's finality rule, local depth (#270).
    fn attestation_record_to_info(
        &self,
        record: &sumchain_primitives::inference_attestation::InferenceAttestationRecord,
        verifier_address: &Address,
    ) -> crate::types::InferenceAttestationInfo {
        let current = self.consensus.current_height();
        let finality_depth = self.consensus.finality_depth();
        let finalized = current >= record.included_at_height.saturating_add(finality_depth);
        crate::types::InferenceAttestationInfo {
            session_id: record.digest.session_id.clone(),
            verifier_address: verifier_address.to_base58(),
            model_hash: format!("0x{}", hex::encode(record.digest.model_hash)),
            manifest_root: format!("0x{}", hex::encode(record.digest.manifest_root)),
            response_hash: format!("0x{}", hex::encode(record.digest.response_hash)),
            proof_root: format!("0x{}", hex::encode(record.digest.proof_root)),
            verifier_signature: format!("0x{}", hex::encode(record.verifier_signature)),
            included_at_height: record.included_at_height,
            tx_hash: record.tx_hash.to_hex(),
            finalized,
            finality_mechanism: self.consensus.finality_mechanism().name().to_string(),
        }
    }

    /// Parse a `0x`-prefixed (or bare) 64-hex-char string into `[u8;32]`.
    /// Used for education id/commitment params (never an address).
    fn parse_hex32(&self, s: &str) -> Result<[u8; 32]> {
        edu_parse_hex32(s).map_err(RpcError::InvalidParams)
    }

    /// Parse a service-kind selector (`validator` | `archive` | `compute`,
    /// case-insensitive) for the supply/service-grant RPCs.
    fn parse_service_kind(&self, s: &str) -> Result<sumchain_primitives::supply::ServiceKind> {
        use sumchain_primitives::supply::ServiceKind;
        match s.to_ascii_lowercase().as_str() {
            "validator" => Ok(ServiceKind::Validator),
            "archive" => Ok(ServiceKind::Archive),
            "compute" => Ok(ServiceKind::Compute),
            other => Err(RpcError::InvalidParams(format!(
                "invalid service_kind '{other}' (expected validator|archive|compute)"
            ))),
        }
    }

    /// Decode builder-supplied validator approvals (hex pubkey + hex signature)
    /// into wire `ValidatorApproval`s embedded in the unsigned tx.
    fn parse_approvals(
        &self,
        inputs: &[crate::types::ValidatorApprovalInput],
    ) -> Result<Vec<sumchain_primitives::ValidatorApproval>> {
        inputs
            .iter()
            .map(|a| {
                let pk = hex::decode(a.pubkey.trim_start_matches("0x"))
                    .map_err(|_| RpcError::InvalidParams("invalid approval pubkey hex".into()))?;
                let sig = hex::decode(a.signature.trim_start_matches("0x"))
                    .map_err(|_| RpcError::InvalidParams("invalid approval signature hex".into()))?;
                let pubkey: [u8; 32] = pk
                    .try_into()
                    .map_err(|_| RpcError::InvalidParams("approval pubkey must be 32 bytes".into()))?;
                let signature: [u8; 64] = sig.try_into().map_err(|_| {
                    RpcError::InvalidParams("approval signature must be 64 bytes".into())
                })?;
                Ok(sumchain_primitives::ValidatorApproval { pubkey, signature })
            })
            .collect()
    }

    // ── the state-history floor ─────────────────────────────────────────────
    //
    // A node seeded from a state snapshot at height `h` holds canonical state at
    // `h` and nothing below it: the blocks were never on this machine, the undo
    // records were never transmitted, and replaying the range is the sync the
    // import existed to avoid. Every historical question below `h` therefore has
    // two possible honest answers and only one of them is available — and the
    // dangerous part is that the UNAVAILABLE one looks exactly like the ordinary
    // "nothing here": `null` from a block lookup, an empty list, `false` from a
    // finality check.
    //
    // These two helpers are the whole mechanism. `history_floor` reads the one
    // recorded import height that the startup log and `chain_getSyncCapability`
    // also read, so the three cannot drift. `refuse_below_history_floor` is the
    // refusal, with its own error code, so a caller can tell "absent" from "I
    // cannot know" without parsing prose.

    /// The lowest height this node may answer a historical question for, or
    /// `None` for a node that executed its own chain and is unrestricted.
    fn history_floor(&self) -> Result<Option<u64>> {
        sumchain_state::snapshot::imported_at(&self.db)
            .map_err(|e| RpcError::Internal(e.to_string()))
    }

    /// Refuse `height` if this node cannot know the answer.
    ///
    /// Callers come in two shapes and both are correct:
    ///
    /// * **Unconditional** — the path would otherwise produce a WRONG answer
    ///   rather than no answer. `storage_getActiveNodesAtHeight` walks backwards
    ///   to the nearest snapshot, so below the floor it returns whatever it finds
    ///   at the bottom of this node's history, which the caller cannot
    ///   distinguish from a correct answer. It must refuse before looking.
    /// * **On absence** — the path produces a real answer when it has the data
    ///   and an indistinguishable "nothing" when it does not. A block lookup that
    ///   FOUND the block knows something and should say it; one that found
    ///   nothing below the floor must say it cannot know rather than `null`.
    fn refuse_below_history_floor(&self, height: u64) -> Result<()> {
        match self.history_floor()? {
            Some(floor) if height < floor => Err(RpcError::BelowHistoryFloor(format!(
                "height {height} is below this node's state-history floor {floor}: it was \
                 seeded from a snapshot at {floor} and holds no state or blocks below that \
                 height. This is not an assertion that nothing exists at {height} — this \
                 node cannot know. Query a node that replayed this range."
            ))),
            _ => Ok(()),
        }
    }

    /// Parse hash from string
    fn parse_hash(&self, s: &str) -> Result<Hash> {
        Hash::from_hex(s)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid hash: {}", e)))
    }

    /// Decode a variable-length hex string (with or without `0x` prefix) into
    /// bytes. Used by the issue-#89 family builders for opaque metadata blobs.
    fn parse_hex_bytes(&self, s: &str) -> Result<Vec<u8>> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        hex::decode(s).map_err(|e| RpcError::InvalidParams(format!("Invalid hex bytes: {}", e)))
    }

    /// Parse a 64-byte Ed25519 signature from hex (with or without `0x`).
    fn parse_sig64(&self, s: &str) -> Result<[u8; 64]> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid signature: {}", e)))?;
        if bytes.len() != 64 {
            return Err(RpcError::InvalidParams(format!(
                "Invalid signature length: expected 64, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }

    /// Assemble an unsigned `TransactionV2` for the issue-#89 no-key family
    /// builders. Uses the request-supplied `nonce`/`chain_id` when present, else
    /// fetches them from state; defaults `fee` to `GOV_DEFAULT_FEE`. No keys, no
    /// signing, no execution — returns the hex bytes + signing hash only.
    fn assemble_unsigned_family_tx(
        &self,
        from: Address,
        fee: Option<u128>,
        nonce: Option<u64>,
        chain_id: Option<u64>,
        payload: TxPayload,
    ) -> Result<crate::types::TxBuildResponse> {
        use sumchain_primitives::TransactionV2;
        let fee = fee.unwrap_or(GOV_DEFAULT_FEE);
        let nonce = match nonce {
            Some(n) => n,
            None => self
                .state
                .get_nonce(&from)
                .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {}", e)))?,
        };
        let chain_id = chain_id.unwrap_or_else(|| self.state.chain_id());
        let tx = TransactionV2 { chain_id, from, fee, nonce, payload };
        let signing_hash = tx.signing_hash();
        let unsigned = bincode::serialize(&tx)
            .map_err(|e| RpcError::Internal(format!("Failed to encode tx: {}", e)))?;
        Ok(crate::types::TxBuildResponse {
            unsigned_tx: format!("0x{}", hex::encode(unsigned)),
            signing_hash: format!("0x{}", hex::encode(signing_hash.as_bytes())),
            from: from.to_base58(),
            nonce,
            fee,
            chain_id,
        })
    }

    /// Parse collection ID from hex string
    fn parse_collection_id(&self, s: &str) -> Result<[u8; 32]> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid collection ID: {}", e)))?;
        if bytes.len() != 32 {
            return Err(RpcError::InvalidParams(format!(
                "Invalid collection ID length: expected 32, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }

    /// Parse token ID from hex string
    fn parse_token_id(&self, s: &str) -> Result<[u8; 32]> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid token ID: {}", e)))?;
        if bytes.len() != 32 {
            return Err(RpcError::InvalidParams(format!(
                "Invalid token ID length: expected 32, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }

    /// Parse public key from hex string
    fn parse_pubkey(&self, s: &str) -> Result<[u8; 32]> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid public key: {}", e)))?;
        if bytes.len() != 32 {
            return Err(RpcError::InvalidParams(format!(
                "Invalid public key length: expected 32, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }

    /// Convert Address (20 bytes) to delegator key format (32 bytes, padded with zeros)
    fn address_to_delegator_key(&self, addr: &Address) -> [u8; 32] {
        let mut key = [0u8; 32];
        key[..20].copy_from_slice(addr.as_bytes());
        key
    }

    /// Convert delegator key (32 bytes) back to Address (first 20 bytes)
    fn delegator_key_to_address(&self, key: &[u8; 32]) -> Address {
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&key[..20]);
        Address::new(arr)
    }

    /// The account nonce a relay signs its next transaction at, for the
    /// sponsor key `sponsor`, when that transaction would land in a block at
    /// `inclusion_height`.
    ///
    /// The first nonce at or above the committed one that no transaction this
    /// node holds from `sponsor` takes. A held transaction takes its nonce when
    /// executing it advances the account nonce. Below
    /// `messaging_fee_nonce_accounting_enabled_from_height` a relayed
    /// `SendMessage` does not, so relays share the committed nonce there, as
    /// they always have; from that gate on every messaging operation does, so
    /// each relay takes the next nonce, and the producer carries one sender's
    /// transactions in nonce order (`Mempool::select_for_block`). The caller
    /// holds `relay_lock` from here until its transaction is in the pool.
    ///
    /// The pool is read before the committed nonce. The node commits a block
    /// before it removes the block's transactions from the pool, so a block
    /// committed between the two reads is seen in one of them: either its
    /// transactions are still held, or the committed nonce is past them. Read
    /// the other way round, the committed nonce could predate the block and
    /// the pool no longer hold its transactions, and the relay would sign at a
    /// nonce the block already used.
    ///
    /// A chain switch is the exception: the engine offers the abandoned
    /// branch's transactions back to the pool only after the switch has
    /// committed, so for that moment the committed nonce has gone back while
    /// the returned wrappers are not yet held. A request in that window can be
    /// given a nonce a returned wrapper holds; one of the two then takes
    /// `InvalidNonce`, uncharged, and its client asks for a fresh wrapper (the
    /// protocol in the `messaging_submitSponsored` API doc).
    ///
    /// The allocation assumes one relay process per sponsor key: a second
    /// process holding the same key allocates from its own pool and lock, and
    /// the two collide. Operate one relay per sponsor key.
    fn relay_sponsor_nonce(
        &self,
        sponsor: &Address,
        inclusion_height: u64,
    ) -> std::result::Result<u64, RpcError> {
        let pending = self.mempool.get_by_sender(sponsor);
        #[cfg(test)]
        relay_read_hook::between_reads();
        let committed = self
            .state
            .get_nonce(sponsor)
            .map_err(|e| RpcError::Internal(format!("Failed to get sponsor nonce: {e}")))?;
        let accounting = sumchain_state::MessagingExecutor::fee_nonce_accounting_gate_open(
            &self.chain_params,
            inclusion_height,
        );
        let held: BTreeSet<u64> = pending
            .iter()
            .filter(|tx| {
                accounting || sumchain_state::mempool::advances_nonce_below_accounting_gate(tx)
            })
            .map(|tx| tx.nonce())
            .filter(|n| *n >= committed)
            .collect();
        Ok(first_free_from(committed, &held))
    }

    /// Whether this node's pool holds a sponsored registration of the key
    /// `registrant_key`, from any sponsor, whose registrant signature verifies
    /// for the sponsor that relays it. Such a registration would execute
    /// before, or instead of, one requested now, and the later of the two is
    /// refused in the block.
    ///
    /// The pool is read in place; only a registration naming this key has its
    /// signature checked.
    fn sponsored_registration_pending(&self, registrant_key: &[u8; 32], chain_id: u64) -> bool {
        use sumchain_primitives::{
            verify_sponsored_registration_v1, RegisterPublicKeySponsoredV1Data,
        };
        self.mempool
            .filter_map_held(|tx| {
                let d = messaging_data(tx)?;
                if d.operation != MessagingOperation::RegisterPublicKeySponsoredV1 {
                    return None;
                }
                let reg = RegisterPublicKeySponsoredV1Data::from_bytes(&d.data).ok()?;
                (reg.registrant_public_key == *registrant_key).then(|| (tx.sender(), reg))
            })
            .iter()
            .any(|(sponsor, reg)| verify_sponsored_registration_v1(reg, chain_id, sponsor).is_ok())
    }

    /// The nonces of the version-2 `SendMessage` envelopes from the sender
    /// whose key is `sender_key` that this node's pool holds, relayed by any
    /// sponsor, for `chain_id`.
    ///
    /// The pool is read in place. Each pooled `SendMessage` is decoded and its
    /// sender key compared first; only an envelope from this sender has its
    /// signature verified, after the pool's lock is released. The signature
    /// checks one request costs are therefore bounded by the envelopes from
    /// its own sender that the pool holds, not by the size of the pool.
    fn pending_v2_envelope_nonces(&self, sender_key: &[u8; 32], chain_id: u64) -> Vec<u64> {
        self.mempool
            .filter_map_held(|tx| relayed_envelope_from(tx, sender_key))
            .into_iter()
            .filter(|m| sumchain_primitives::verify_sponsored_send_v2(m, chain_id).is_ok())
            .map(|m| m.nonce)
            .collect()
    }

    /// The amounts named by `sender_key`'s version-2 envelopes pending in this
    /// node's pool, relayed by any sponsor, summed (`Some(0)` names none).
    fn pending_v2_envelope_amounts(&self, sender_key: &[u8; 32], chain_id: u64) -> u128 {
        self.mempool
            .filter_map_held(|tx| relayed_envelope_from(tx, sender_key))
            .into_iter()
            .filter(|m| sumchain_primitives::verify_sponsored_send_v2(m, chain_id).is_ok())
            .fold(0u128, |sum, m| {
                sum.saturating_add(m.koppa_amount.unwrap_or(0))
            })
    }

    /// Whether this node's pool holds the registrant's own `RegisterPublicKey`:
    /// from `registrant`, signed by the key that address derives from. It
    /// would execute before, or instead of, a sponsored registration of the
    /// same address, which the block would then refuse.
    fn direct_registration_pending(&self, registrant: &Address) -> bool {
        self.mempool.get_by_sender(registrant).iter().any(|tx| {
            let sumchain_primitives::TxInner::V2(v2) = &tx.inner else {
                return false;
            };
            matches!(
                messaging_data(tx),
                Some(d) if d.operation == MessagingOperation::RegisterPublicKey
            ) && Address::from_public_key(&tx.public_key) == *registrant
                && sumchain_crypto::verify_bytes_strict(
                    v2.signing_hash().as_bytes(),
                    &tx.signature,
                    &tx.public_key,
                )
                .is_ok()
        })
    }

    /// The sender's committed messaging nonce, and the nonces at or above it
    /// of the version-2 envelopes from that sender this node's pool holds.
    /// The pool is read before the committed nonce (see
    /// [`Self::relay_sponsor_nonce`]).
    fn envelope_sequence(
        &self,
        sender_key: &[u8; 32],
        sender: &Address,
        chain_id: u64,
    ) -> std::result::Result<(u64, BTreeSet<u64>), RpcError> {
        let pending = self.pending_v2_envelope_nonces(sender_key, chain_id);
        #[cfg(test)]
        relay_read_hook::between_reads();
        let committed = MessagingStore::new(&self.db)
            .get_sender_nonce(sender)
            .map_err(|e| {
                RpcError::Internal(format!("Failed to read the sender's messaging nonce: {e}"))
            })?;
        Ok((
            committed,
            pending.into_iter().filter(|n| *n >= committed).collect(),
        ))
    }

    /// Whether this node's pool holds a relayed `SendMessage` carrying the
    /// same signed string-form envelope as `m`: the same sender key,
    /// signature, nonce, expiry, recipient and content, from any sponsor.
    /// The pool is read in place, comparing the sender key first.
    fn string_form_envelope_pending(&self, m: &SponsoredMessage) -> bool {
        self.mempool
            .filter_map_held(|tx| relayed_envelope_from(tx, &m.sender_pubkey))
            .iter()
            .any(|p| {
                p.signature == m.signature
                    && p.nonce == m.nonce
                    && p.expiry == m.expiry
                    && p.recipient_hash == m.recipient_hash
                    && p.message_data == m.message_data
            })
    }

    /// The height the next block will have: the chain tip plus one. A store
    /// read error is surfaced, never read as a tip of 0.
    fn relay_inclusion_height(&self) -> std::result::Result<u64, RpcError> {
        match BlockStore::new(&self.db).get_latest() {
            Ok(Some(block)) => Ok(block.header.height.saturating_add(1)),
            Ok(None) => Ok(1),
            Err(e) => Err(RpcError::Internal(format!(
                "Failed to read chain tip during sponsored-message preflight: {e}"
            ))),
        }
    }

    /// The RPC view of a stored message event.
    ///
    /// `has_payment` is the stored flag where it is backed by an escrow: for a
    /// paid send, and for a relayed message executed at or above the envelope
    /// gate (there the flag is set exactly when the escrow is written). Below
    /// the gate a relayed message's flag followed the amount its envelope
    /// claimed, which moved nothing, so it is not reported. A paid send of
    /// amount 0 included at or above the envelope gate escrowed no value and
    /// reports no payment; below the gate it keeps its earlier `true`. The
    /// gate is judged at the event's height, the transaction's canonical
    /// inclusion height, never the height of the query. The flag and the
    /// transaction outlive the escrow row, so a claimed or refunded payment
    /// is still reported. A refused attempt stores no event. A message whose
    /// transaction this node does not hold reports no payment.
    fn message_event_info(
        &self,
        e: sumchain_primitives::MessageEvent,
    ) -> std::result::Result<MessageEventInfo, RpcError> {
        let has_payment = e.has_payment && self.payment_backed(&e)?;
        Ok(MessageEventInfo {
            tx_hash: format!("0x{}", hex::encode(e.message_id.as_bytes())),
            block_height: e.block_height,
            sender: e.sender.to_base58(),
            recipient_hash: format!("0x{}", hex::encode(e.recipient_hash)),
            content_type: 0, // Not stored in MessageEvent
            flags: 0,        // Not stored in MessageEvent
            has_payment,
            payment_amount: None, // Amount not stored in MessageEvent
        })
    }

    /// Whether an event's stored payment flag is backed by an escrow of value,
    /// judged at the event's height (the transaction's canonical inclusion
    /// height). A paid send: below the envelope gate always, as before; from
    /// the gate only for a positive amount (a paid send of amount 0 escrowed
    /// no value). A relayed message: only from the envelope gate, where the
    /// flag is set exactly when the escrow was written. Below the gate a
    /// relayed message's flag followed the amount its envelope named, and
    /// nothing moved.
    fn payment_backed(
        &self,
        e: &sumchain_primitives::MessageEvent,
    ) -> std::result::Result<bool, RpcError> {
        use sumchain_primitives::TxInner;
        let tx = TxStore::new(&self.db)
            .get(&e.message_id)
            .map_err(|err| RpcError::Internal(err.to_string()))?;
        let gate_open =
            sumchain_state::MessagingExecutor::sponsored_envelope_verification_gate_open(
                &self.chain_params,
                e.block_height,
            );
        Ok(match tx.as_ref().map(|t| &t.inner) {
            Some(TxInner::V2(v2)) => match &v2.payload {
                TxPayload::Messaging(d)
                    if d.operation == MessagingOperation::SendMessageWithPayment =>
                {
                    if gate_open {
                        let paid: sumchain_primitives::SendMessageWithPaymentData =
                            bincode::deserialize(&d.data).map_err(|err| {
                                RpcError::Internal(format!("Failed to deserialize message: {err}"))
                            })?;
                        paid.koppa_amount > 0
                    } else {
                        true
                    }
                }
                TxPayload::Messaging(d) => {
                    d.operation == MessagingOperation::SendMessage && gate_open
                }
                _ => false,
            },
            _ => false,
        })
    }
}

/// A hook between the relay's pool read and its committed-nonce read, for
/// this crate's unit tests only: a test can commit a block exactly there.
/// Compiled out of every other build.
#[cfg(test)]
pub(crate) mod relay_read_hook {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
    }

    /// Runs `f` at the next point between the two reads on this thread.
    pub(crate) fn install(f: impl FnOnce() + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(crate) fn between_reads() {
        if let Some(f) = HOOK.with(|h| h.borrow_mut().take()) {
            f();
        }
    }
}

/// The messaging payload `tx` carries, if it is a messaging transaction.
fn messaging_data(tx: &SignedTransaction) -> Option<&MessagingTxData> {
    match &tx.inner {
        sumchain_primitives::TxInner::V2(v2) => match &v2.payload {
            TxPayload::Messaging(d) => Some(d),
            _ => None,
        },
        _ => None,
    }
}

/// The first value at or above `from` that `held` does not contain.
fn first_free_from(from: u64, held: &BTreeSet<u64>) -> u64 {
    let mut n = from;
    while held.contains(&n) {
        n += 1;
    }
    n
}

/// The envelope a relayed `SendMessage` carries, when it decodes and names
/// `sender_key` as its sender. Its signature is not checked here: the caller
/// verifies the version-2 form, so that a string-form envelope, whose nonce
/// below the envelope gate is never read, claims no place in the sender's
/// sequence.
fn relayed_envelope_from(
    tx: &SignedTransaction,
    sender_key: &[u8; 32],
) -> Option<SponsoredMessage> {
    let d = messaging_data(tx)?;
    if d.operation != MessagingOperation::SendMessage {
        return None;
    }
    let m: SponsoredMessage = bincode::deserialize(&d.data).ok()?;
    (m.sender_pubkey == *sender_key).then_some(m)
}

#[async_trait::async_trait]
impl SumChainApiServer for RpcServer {
    async fn chain_id(&self) -> std::result::Result<u64, jsonrpsee::types::ErrorObjectOwned> {
        Ok(self.state.chain_id())
    }

    async fn get_latest_block(&self) -> std::result::Result<BlockInfo, jsonrpsee::types::ErrorObjectOwned> {
        let block_store = BlockStore::new(&self.db);

        let block = block_store
            .get_latest()
            .map_err(|e| RpcError::Internal(e.to_string()))?
            .ok_or_else(|| RpcError::NotFound("No blocks found".to_string()))?;

        Ok(self.block_to_info(&block))
    }

    async fn get_block_by_height(
        &self,
        height: u64,
    ) -> std::result::Result<Option<BlockInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let block_store = BlockStore::new(&self.db);

        let block = block_store
            .get_by_height(height)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        // Found is found: a node that holds the block knows the answer whatever
        // its floor says. An ABSENCE below the floor is the ambiguous case —
        // `null` here would claim the chain has no block at this height, which
        // this node is in no position to claim.
        if block.is_none() {
            self.refuse_below_history_floor(height)?;
        }

        Ok(block.map(|b| self.block_to_info(&b)))
    }

    async fn get_block_by_hash(
        &self,
        hash: String,
    ) -> std::result::Result<Option<BlockInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let hash = self.parse_hash(&hash)?;
        let block_store = BlockStore::new(&self.db);

        let block = block_store
            .get_by_hash(&hash)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(block.map(|b| self.block_to_info(&b)))
    }

    async fn get_balance(
        &self,
        address: String,
    ) -> std::result::Result<String, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;
        let balance = self
            .state
            .get_balance(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(balance.to_string())
    }

    async fn get_nonce(
        &self,
        address: String,
    ) -> std::result::Result<u64, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;
        let nonce = self
            .state
            .get_nonce(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(nonce)
    }

    async fn get_account(
        &self,
        address: String,
    ) -> std::result::Result<AccountInfo, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;
        let account = self
            .state
            .get_account(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(AccountInfo {
            address: addr.to_base58(),
            balance: account.balance.to_string(),
            nonce: account.nonce,
        })
    }

    async fn send_raw_transaction(
        &self,
        raw_tx: String,
    ) -> std::result::Result<SendTxResponse, jsonrpsee::types::ErrorObjectOwned> {
        let tx = SignedTransaction::from_hex(&raw_tx)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid transaction: {}", e)))?;

        let tx_hash = tx.hash();

        // Add to mempool
        self.mempool
            .add(tx.clone())
            .map_err(|e| RpcError::TxRejected(e.to_string()))?;

        // Send to network via channel
        self.tx_sender
            .send(tx)
            .await
            .map_err(|e| RpcError::Internal(format!("Failed to broadcast: {}", e)))?;

        info!("Transaction {} submitted", tx_hash);

        Ok(SendTxResponse {
            tx_hash: tx_hash.to_hex(),
        })
    }

    async fn get_transaction(
        &self,
        tx_hash: String,
    ) -> std::result::Result<Option<TransactionInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let hash = self.parse_hash(&tx_hash)?;

        let tx_store = TxStore::new(&self.db);
        let receipt_store = ReceiptStore::new(&self.db);

        let tx = tx_store
            .get(&hash)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        match tx {
            Some(tx) => {
                let receipt = receipt_store
                    .get(&hash)
                    .map_err(|e| RpcError::Internal(e.to_string()))?;

                Ok(Some(self.tx_to_info(&tx, receipt.as_ref())))
            }
            None => {
                // Check mempool
                if let Some(tx) = self.mempool.get(&hash) {
                    Ok(Some(self.tx_to_info(&tx, None)))
                } else {
                    Ok(None)
                }
            }
        }
    }

    async fn get_receipt(
        &self,
        tx_hash: String,
    ) -> std::result::Result<Option<ReceiptInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let hash = self.parse_hash(&tx_hash)?;
        let receipt_store = ReceiptStore::new(&self.db);

        let receipt = receipt_store
            .get(&hash)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(receipt.map(|r| ReceiptInfo {
            tx_hash: r.tx_hash.to_hex(),
            block_height: r.block_height,
            tx_index: r.tx_index,
            status: r.status.description().to_string(),
            fee_paid: r.fee_paid.to_string(),
        }))
    }

    async fn health(&self) -> std::result::Result<HealthResponse, jsonrpsee::types::ErrorObjectOwned> {
        Ok(HealthResponse {
            status: "ok".to_string(),
            chain_id: self.state.chain_id(),
            height: self.consensus.current_height(),
            peer_count: (self.peer_count)(),
            is_validator: self.consensus.is_validator(),
            is_synced: (self.is_synced)(),
        })
    }

    async fn pending_tx_count(&self) -> std::result::Result<usize, jsonrpsee::types::ErrorObjectOwned> {
        Ok(self.mempool.len())
    }

    async fn eth_block_number(&self) -> std::result::Result<String, jsonrpsee::types::ErrorObjectOwned> {
        let height = self.consensus.current_height();
        Ok(format!("0x{:x}", height))
    }

    async fn eth_get_balance(
        &self,
        address: String,
        _block: Option<String>,
    ) -> std::result::Result<String, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;
        let balance = self
            .state
            .get_balance(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        // Return balance in hex format (Ethereum-compatible)
        Ok(format!("0x{:x}", balance))
    }

    async fn get_pending_transactions(&self) -> std::result::Result<Vec<TransactionInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let pending = self.mempool.get_all();
        let txs: Vec<TransactionInfo> = pending
            .iter()
            .map(|tx| self.tx_to_info(tx, None))
            .collect();
        Ok(txs)
    }

    async fn get_validators(&self) -> std::result::Result<ValidatorSetInfo, jsonrpsee::types::ErrorObjectOwned> {
        let validators = self.consensus.validators();
        let current_height = self.consensus.current_height();
        // The engine's PROJECTED proposer rather than a copy of its rule: round
        // robin over the proposer-eligible validators read from the current
        // head state (#248; the set itself below the maintenance gate). It is
        // a projection, not the consensus-verified signer of an existing block.
        // An empty or duplicated set (which the engine refuses) is an error
        // here instead of a division by zero.
        sumchain_primitives::proposer::check_validator_set(&validators)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        let current_proposer = self.consensus.get_proposer(current_height);
        // Present by construction: the proposer is drawn from `validators`.
        let proposer_index = validators
            .iter()
            .position(|v| *v == current_proposer)
            .unwrap_or_default();

        let validator_infos: Vec<ValidatorInfo> = validators
            .iter()
            .map(|pubkey| {
                // Address is the 20-byte derived address
                let address = Address::from_public_key(pubkey);
                // Public key displayed as base58 (same format as in genesis)
                ValidatorInfo {
                    public_key: bs58::encode(pubkey).into_string(),
                    address: address.to_base58(),
                    is_current_proposer: *pubkey == current_proposer,
                }
            })
            .collect();

        Ok(ValidatorSetInfo {
            validators: validator_infos,
            current_height,
            current_proposer_index: proposer_index,
        })
    }

    async fn get_blocks(
        &self,
        from_height: u64,
        to_height: u64,
    ) -> std::result::Result<Vec<BlockInfo>, jsonrpsee::types::ErrorObjectOwned> {
        if to_height < from_height {
            return Err(RpcError::InvalidParams("to_height must be >= from_height".to_string()).into());
        }

        // Limit to prevent DoS
        const MAX_BLOCKS: u64 = 100;
        if to_height - from_height > MAX_BLOCKS {
            return Err(RpcError::InvalidParams(format!("Cannot fetch more than {} blocks at once", MAX_BLOCKS)).into());
        }

        let block_store = BlockStore::new(&self.db);
        let mut blocks = Vec::new();

        for height in from_height..=to_height {
            match block_store
                .get_by_height(height)
                .map_err(|e| RpcError::Internal(e.to_string()))?
            {
                Some(block) => blocks.push(self.block_to_info(&block)),
                // A range is worse than a single lookup: a short list is not
                // obviously short, so a caller that asked for 100 blocks and got
                // 40 reads it as "the chain has 40 there". Refuse the whole
                // range rather than return a truncation that looks complete.
                None => self.refuse_below_history_floor(height)?,
            }
        }

        Ok(blocks)
    }

    async fn get_metrics(&self) -> std::result::Result<MetricsSnapshot, jsonrpsee::types::ErrorObjectOwned> {
        // Update dynamic metrics before snapshot
        self.metrics.blocks.set_height(self.consensus.current_height());
        self.metrics.p2p.set_peer_count((self.peer_count)());
        self.metrics.mempool.set_size(self.mempool.len());

        Ok(self.metrics.snapshot())
    }

    async fn node_info(&self) -> std::result::Result<NodeInfo, jsonrpsee::types::ErrorObjectOwned> {
        Ok(NodeInfo {
            version: VERSION.to_string(),
            chain_id: self.state.chain_id(),
            network: format!("sumchain-{}", self.state.chain_id()),
            peer_id: (self.peer_id)(),
            is_validator: self.consensus.is_validator(),
            current_height: self.consensus.current_height(),
            peer_count: (self.peer_count)(),
            mempool_size: self.mempool.len(),
            uptime_seconds: self.metrics.uptime_seconds(),
        })
    }

    async fn get_finality(&self) -> std::result::Result<FinalityInfo, jsonrpsee::types::ErrorObjectOwned> {
        let finalized_height = self.consensus.finalized_height();
        let finalized_hash = self.consensus.finalized_hash();
        let current_height = self.consensus.current_height();
        let finality_depth = self.consensus.finality_depth();

        // Calculate pending finality (blocks that are not yet finalized)
        let pending_finality = if current_height > finalized_height {
            current_height - finalized_height
        } else {
            0
        };

        Ok(FinalityInfo {
            finalized_height,
            finalized_hash: finalized_hash.to_hex(),
            current_height,
            finality_depth,
            pending_finality,
            finality_mechanism: self.consensus.finality_mechanism().name().to_string(),
        })
    }

    async fn is_block_finalized(&self, height: u64) -> std::result::Result<bool, jsonrpsee::types::ErrorObjectOwned> {
        // `false` is the answer for "not yet final" AND for "I have no history
        // here", and the two are opposite in consequence: a caller waiting for
        // finality on a height below this node's floor would wait forever on a
        // block that finalised long ago. Unconditional, because the predicate
        // answers from consensus state rather than from a lookup that can be
        // observed to have failed.
        self.refuse_below_history_floor(height)?;
        Ok(self.consensus.is_finalized(height))
    }

    async fn chain_get_supply_info(
        &self,
    ) -> std::result::Result<crate::types::SupplyInfo, jsonrpsee::types::ErrorObjectOwned> {
        let store = sumchain_state::supply::SupplyStore::new(self.db.clone());
        let internal = |e: sumchain_state::StateError| RpcError::Internal(e.to_string());
        let ledger = store.get_ledger().map_err(internal)?;
        let reserve_total = store
            .get_reserve()
            .map_err(internal)?
            .map(|r| r.total_remaining())
            .unwrap_or(0);
        let agg = store.get_aggregate().map_err(internal)?;
        let accounted = sumchain_state::supply::accounted_account_supply(&self.db).map_err(internal)?;
        let burned = self
            .state
            .get_balance(&Address::ZERO)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        // Native-supply census + correction assessment (whole-ledger scan;
        // sanctioned for RPC diagnostics only). Write-free, infallible: a scan
        // failure surfaces as `migration_withheld_reason = "snapshot_error"`.
        let assessment = sumchain_state::supply::assess_supply_correction(
            &self.db,
            self.state.chain_id(),
            ledger.migration_applied,
            ledger.migration_id,
        );
        let snap = &assessment.snapshot;
        Ok(crate::types::SupplyInfo {
            initial_canonical_supply: ledger.initial_canonical_supply.to_string(),
            current_canonical_supply: ledger.current_canonical_supply().to_string(),
            accounted_account_supply: accounted.to_string(),
            burned_supply: burned.to_string(),
            protocol_reserve_remaining: reserve_total.to_string(),
            outstanding_grant_unclaimed: agg.outstanding_grant_unclaimed.to_string(),
            total_minted_by_migration: ledger.total_minted_by_migration.to_string(),
            total_minted_by_governance: ledger.total_minted_by_governance.to_string(),
            migration_id: ledger.migration_id.to_hex(),
            migration_applied: ledger.migration_applied,
            migration_activation_height: ledger.migration_activation_height,
            automatic_emissions_enabled: false,
            economic_supply_before_reserve: assessment.economic_supply.to_string(),
            staked_or_locked: snap.staked_or_locked().unwrap_or(0).to_string(),
            escrowed: snap.inference_escrow.to_string(),
            bonded: snap.inference_verifier_bonds.to_string(),
            fee_pools: snap.fee_pools().unwrap_or(0).to_string(),
            target_canonical_supply:
                sumchain_primitives::supply::TARGET_CANONICAL_SUPPLY.to_string(),
            pending_reserve_delta: assessment.reserve_delta.to_string(),
            migration_withheld_reason: assessment.reason.as_str().to_string(),
        })
    }

    async fn chain_get_protocol_reserve(
        &self,
    ) -> std::result::Result<Option<crate::types::ProtocolReserveInfo>, jsonrpsee::types::ErrorObjectOwned>
    {
        let store = sumchain_state::supply::SupplyStore::new(self.db.clone());
        let reserve = store
            .get_reserve()
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(reserve.map(|r| crate::types::ProtocolReserveInfo {
            validator_pool_remaining: r.validator_pool_remaining.to_string(),
            archive_pool_remaining: r.archive_pool_remaining.to_string(),
            compute_pool_remaining: r.compute_pool_remaining.to_string(),
            ecosystem_pool_remaining: r.ecosystem_pool_remaining.to_string(),
            governance_reserve_remaining: r.governance_reserve_remaining.to_string(),
            total_remaining: r.total_remaining().to_string(),
        }))
    }

    async fn chain_get_service_grant(
        &self,
        address: String,
        service_kind: String,
    ) -> std::result::Result<Option<crate::types::ServiceGrantInfo>, jsonrpsee::types::ErrorObjectOwned>
    {
        let addr = self.parse_address(&address)?;
        let kind = self.parse_service_kind(&service_kind)?;
        let store = sumchain_state::supply::SupplyStore::new(self.db.clone());
        let internal = |e: sumchain_state::StateError| RpcError::Internal(e.to_string());
        let grant = match store.get_grant(&addr, kind).map_err(internal)? {
            Some(g) => g,
            None => return Ok(None),
        };
        let earned = store.get_earned_credit(&addr, kind).map_err(internal)?;
        let unlockable = grant
            .locked_remaining
            .min(earned.saturating_sub(grant.earned_credit_used_for_unlock));
        Ok(Some(crate::types::ServiceGrantInfo {
            recipient: grant.recipient.to_base58(),
            service_kind: kind.as_str().to_string(),
            total_grant: grant.total_grant.to_string(),
            liquid_claimed: grant.liquid_claimed.to_string(),
            locked_remaining: grant.locked_remaining.to_string(),
            earned_credit_total: earned.to_string(),
            earned_credit_used_for_unlock: grant.earned_credit_used_for_unlock.to_string(),
            unlockable_now: unlockable.to_string(),
            created_at_height: grant.created_at_height,
            status: format!("{:?}", grant.status),
        }))
    }

    async fn chain_get_service_grant_eligibility(
        &self,
        address: String,
        service_kind: String,
    ) -> std::result::Result<crate::types::ServiceGrantEligibilityInfo, jsonrpsee::types::ErrorObjectOwned>
    {
        let addr = self.parse_address(&address)?;
        let kind = self.parse_service_kind(&service_kind)?;
        let store = sumchain_state::supply::SupplyStore::new(self.db.clone());
        let m = store
            .get_milestones(&addr, kind)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        let claiming_enabled = matches!(
            self.chain_params.service_grants_enabled_from_height,
            Some(h) if self.consensus.current_height() >= h
        );
        let excluded = kind == sumchain_primitives::supply::ServiceKind::Validator
            && sumchain_primitives::supply::genesis_validator_excluded_addresses()
                .iter()
                .any(|a| a == &addr);
        Ok(crate::types::ServiceGrantEligibilityInfo {
            address: addr.to_base58(),
            service_kind: kind.as_str().to_string(),
            claiming_enabled,
            por_proofs: m.por_proofs,
            settlement_claims: m.settlement_claims,
            denied_disputes: m.denied_disputes,
            milestone_awarded: m.awarded.to_string(),
            genesis_validator_excluded: excluded,
        })
    }

    async fn chain_build_claim_service_grant(
        &self,
        request: crate::types::SupplyBuildRequest,
    ) -> std::result::Result<crate::types::TxBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        let from = self.parse_address(&request.from)?;
        let kind = self.parse_service_kind(&request.service_kind)?;
        let payload = TxPayload::Supply(sumchain_primitives::supply::SupplyTxData {
            operation: sumchain_primitives::supply::SupplyOperation::ClaimServiceGrant {
                service_kind: kind,
            },
        });
        Ok(self.assemble_unsigned_family_tx(from, request.fee, request.nonce, request.chain_id, payload)?)
    }

    async fn chain_build_unlock_service_grant(
        &self,
        request: crate::types::SupplyBuildRequest,
    ) -> std::result::Result<crate::types::TxBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        let from = self.parse_address(&request.from)?;
        let kind = self.parse_service_kind(&request.service_kind)?;
        let payload = TxPayload::Supply(sumchain_primitives::supply::SupplyTxData {
            operation: sumchain_primitives::supply::SupplyOperation::UnlockServiceGrant {
                service_kind: kind,
            },
        });
        Ok(self.assemble_unsigned_family_tx(from, request.fee, request.nonce, request.chain_id, payload)?)
    }

    async fn chain_get_chain_params(
        &self,
    ) -> std::result::Result<ChainParamsInfo, jsonrpsee::types::ErrorObjectOwned> {
        // Read from the live ChainParams plumbed into RpcServer at construction
        // (Phase 1b: `with_chain_params(self.genesis.params.clone())`). Do NOT
        // call `ChainParams::default()` here — that would silently disagree
        // with the chain's actual config on any non-default setting.
        let p = &self.chain_params;
        Ok(ChainParamsInfo {
            chain_id: self.state.chain_id(),
            block_time_ms: p.block_time_ms,
            max_block_bytes: p.max_block_bytes,
            max_txs_per_block: p.max_txs_per_block,
            min_fee: p.min_fee,
            finality_depth: p.finality_depth,
            storage_fee_per_byte: p.storage_fee_per_byte,
            max_metadata_bytes: p.max_metadata_bytes,
            max_access_list_bytes: p.max_access_list_bytes,
            activation_grace_blocks: p.activation_grace_blocks,
            abandonment_fee_percent: p.abandonment_fee_percent,
            max_chunk_count_per_file: p.max_chunk_count_per_file,
            max_chunk_indices_per_tx: p.max_chunk_indices_per_tx,
            assignment_replication_factor: p.assignment_replication_factor,
            v2_enabled_from_height: p.v2_enabled_from_height,
            omninode_enabled_from_height: p.omninode_enabled_from_height,
            education_enabled_from_height: p.education_enabled_from_height,
            governance_enabled_from_height: p.governance_enabled_from_height,
            monetary_policy_enabled_from_height: p.monetary_policy_enabled_from_height,
            service_grants_enabled_from_height: p.service_grants_enabled_from_height,
            inference_settlement_enabled_from_height: p.inference_settlement_enabled_from_height,
            inference_settlement_consistency_enabled_from_height: p
                .inference_settlement_consistency_enabled_from_height,
            inference_verifier_bonding_enabled_from_height: p
                .inference_verifier_bonding_enabled_from_height,
            messaging_sponsored_registration_enabled_from_height: p
                .messaging_sponsored_registration_enabled_from_height,
            omninode_sponsored_attestation_enabled_from_height: p
                .omninode_sponsored_attestation_enabled_from_height,
            governance: p.governance.as_ref().map(|g| crate::types::GovernanceParamsInfo {
                validator_authority_threshold_bps: g.validator_authority_threshold_bps,
                quorum_bps: g.quorum_bps,
                pass_threshold_bps: g.pass_threshold_bps,
                voting_period_blocks: g.voting_period_blocks,
                max_snapshot_holders: g.max_snapshot_holders,
                min_koppa_for_eligibility: g.min_koppa_for_eligibility.to_string(),
                proposal_bond: g.proposal_bond.to_string(),
                treasury_configured: g.treasury.is_some(),
            }),
        })
    }

    async fn chain_get_activation_status(
        &self,
    ) -> std::result::Result<crate::types::ActivationStatusInfo, jsonrpsee::types::ErrorObjectOwned>
    {
        let current_height = self.consensus.current_height();
        // Built from the SAME `activation_heights` list the digest folds, in the
        // same order, so what an operator reads here and what they compare are
        // the same set. A second hand-maintained list here would be a place for
        // the two to disagree.
        let gates = self
            .chain_params
            .activation_heights()
            .into_iter()
            .map(|(gate, height)| crate::types::ActivationGateInfo {
                gate: gate.to_string(),
                height,
                active: matches!(height, Some(h) if current_height >= h),
            })
            .collect();

        // The digest covers chain identity as well as the heights, so it is
        // computed from the genesis this node holds rather than from
        // `chain_params` alone.
        let (digest, protocol_digest, handshake_digest, chain_id) = match &self.genesis_identity {
            Some(id) => {
                let shown = |d: Option<sumchain_primitives::Hash>| {
                    d.map(|d| d.to_string())
                        .unwrap_or_else(|| "unavailable".to_string())
                };
                (
                    id.digest.to_string(),
                    shown(id.protocol_digest),
                    shown(id.handshake_digest),
                    id.chain_id,
                )
            }
            // An RPC server constructed without a genesis cannot produce the
            // comparable value. Saying so is better than returning a digest over
            // defaults, which would compare equal between two nodes that share
            // nothing — the exact false agreement this value exists to prevent.
            None => (
                "unavailable: this RPC server was not given a genesis".to_string(),
                "unavailable: this RPC server was not given a genesis".to_string(),
                "unavailable: this RPC server was not given a genesis".to_string(),
                0,
            ),
        };

        Ok(crate::types::ActivationStatusInfo {
            digest,
            protocol_digest,
            handshake_digest,
            chain_id,
            current_height,
            gates,
        })
    }

    async fn chain_get_sync_capability(
        &self,
    ) -> std::result::Result<crate::types::SyncCapabilityInfo, jsonrpsee::types::ErrorObjectOwned>
    {
        let current_height = self.consensus.current_height();
        let cap = sumchain_state::sync_capability(&self.db, current_height)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        let account_rows = sumchain_state::account_root::account_row_count(&self.db)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(crate::types::SyncCapabilityInfo {
            imported_at: cap.imported_at,
            fast_sync_available: cap.fast_sync_available,
            missing_families: cap.missing_families.iter().map(|s| s.to_string()).collect(),
            state_history_floor: cap.state_history_floor,
            journal_history_begins_at: cap.journal_history_begins_at,
            usable_reorg_depth: cap.usable_reorg_depth,
            current_height,
            account_rows,
            messaging_registry_seed: cap.messaging_registry_seed.as_ref().map(|seed| {
                crate::types::MessagingRegistrySeedInfo {
                    seeded_at_height: seed.seeded_at_height,
                    key_count: seed.key_count,
                    digest: seed.digest.clone(),
                }
            }),
        })
    }

    async fn chain_get_consensus_config(
        &self,
    ) -> std::result::Result<crate::types::ConsensusConfigInfo, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_consensus::consensus_config as ccfg;

        let record =
            ccfg::read_record(&self.db).map_err(|e| RpcError::Internal(e.to_string()))?;
        let transitions =
            ccfg::read_transitions(&self.db).map_err(|e| RpcError::Internal(e.to_string()))?;
        let running = self.running_consensus_config.as_ref();
        // Describe the recorded baseline when there is one; before the first
        // recording start, describe what this binary runs.
        let described = record.as_ref().map(|r| &r.config).or(running);

        let fields = described
            .map(|c| {
                c.fields()
                    .iter()
                    .map(|f| crate::types::ConsensusConfigFieldInfo {
                        id: f.id,
                        name: c
                            .spec(f.id)
                            .map(|s| s.name.to_string())
                            .unwrap_or_default(),
                        value: f.value.render(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(crate::types::ConsensusConfigInfo {
            schema: described.map_or(ccfg::PRODUCTION.writes.number, |c| c.schema().number),
            status: record
                .as_ref()
                .map(|r| r.status.label().to_string())
                .unwrap_or_else(|| "not-recorded".to_string()),
            network_agreement: false,
            commitment: record.as_ref().map(|r| r.commitment.to_string()),
            baseline_height: record.as_ref().map(|r| r.baseline_height),
            initial_commitment: record.as_ref().map(|r| r.initial_commitment.to_string()),
            running_commitment: running.map(|c| c.commitment().to_string()),
            // Compared as the startup check compares: in the schema the record
            // holds. A record of an older schema matches when it carries the
            // running rules with every newer field absent.
            matches_baseline: match (record.as_ref(), running) {
                (Some(r), Some(c)) => Some(
                    r.commitment == c.commitment()
                        || r.config
                            .extend_to(c.schema())
                            .is_ok_and(|moved| moved == *c),
                ),
                _ => None,
            },
            rules: {
                let r = ccfg::fields::RuleNames::of(described);
                crate::types::ConsensusRulesInfo {
                    engine: r.engine,
                    finality: r.finality,
                    finality_depth: r.finality_depth,
                    quorum: r.quorum,
                    fork_choice: r.fork_choice,
                    proposer: r.proposer,
                    membership: r.membership,
                    unfinalized_production: r.unfinalized_production,
                    block_timestamp: r.block_timestamp,
                    protocol_version: r.protocol_version,
                }
            },
            fields,
            transitions: transitions
                .iter()
                .map(|t| crate::types::ConsensusConfigTransitionInfo {
                    seq: t.seq,
                    kind: t.kind.label().to_string(),
                    at_height: t.at_height,
                    from: t.old_commitment.to_string(),
                    to: t.new_commitment.to_string(),
                    changed_fields: t
                        .changed_ids
                        .iter()
                        .map(|id| {
                            ccfg::fields::spec_for(*id)
                                .map(|s| s.name.to_string())
                                .unwrap_or_else(|| format!("{id:#06x}"))
                        })
                        .collect(),
                })
                .collect(),
        })
    }

    async fn chain_get_block_height(
        &self,
        finality: Option<String>,
    ) -> std::result::Result<BlockHeightInfo, jsonrpsee::types::ErrorObjectOwned> {
        // Default to latest; "finalized" returns this node's local-depth
        // finalized head, labelled with the rule that produced it (#270).
        match finality.as_deref() {
            Some("finalized") => Ok(BlockHeightInfo {
                height: self.consensus.finalized_height(),
                finality: "finalized".to_string(),
                finality_mechanism: Some(self.consensus.finality_mechanism().name().to_string()),
            }),
            None | Some("latest") => Ok(BlockHeightInfo {
                height: self.consensus.current_height(),
                finality: "latest".to_string(),
                finality_mechanism: None,
            }),
            Some(other) => Err(RpcError::InvalidParams(format!(
                "finality must be \"latest\" or \"finalized\", got {:?}",
                other
            ))
            .into()),
        }
    }

    async fn chain_get_transaction_status(
        &self,
        tx_hash: String,
    ) -> std::result::Result<TxStatusV2, jsonrpsee::types::ErrorObjectOwned> {
        let hash = self.parse_hash(&tx_hash)?;

        let receipt = ReceiptStore::new(&self.db)
            .get(&hash)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        let in_mempool = self.mempool.get(&hash).is_some();

        Ok(report_local_eviction(
            classify_tx_status(
                receipt.as_ref(),
                in_mempool,
                |h| self.consensus.is_finalized(h),
                self.consensus.finality_mechanism(),
            ),
            self.mempool.evicted_above_a_gap(&hash),
        ))
    }

    async fn get_peers(&self) -> std::result::Result<Vec<RpcPeerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        match &self.peer_info_provider {
            Some(provider) => Ok(provider()),
            None => Ok(Vec::new()), // Return empty if not configured
        }
    }

    async fn get_p2p_stats(&self) -> std::result::Result<P2pStats, jsonrpsee::types::ErrorObjectOwned> {
        match &self.p2p_stats_provider {
            Some(provider) => Ok(provider()),
            None => {
                // Return basic stats from peer_count if full provider not available
                let peer_count = (self.peer_count)();
                Ok(P2pStats {
                    total_known_peers: peer_count,
                    connected_peers: peer_count,
                    inbound_connections: 0,
                    outbound_connections: peer_count,
                    banned_peers: 0,
                    max_connections: 100,
                    max_inbound: 50,
                    max_outbound: 50,
                })
            }
        }
    }

    // ========================================================================
    // SUM Chain Native Aliases (sum_* prefix)
    // These delegate to the unprefixed methods for brand consistency
    // ========================================================================

    async fn sum_block_number(&self) -> std::result::Result<u64, jsonrpsee::types::ErrorObjectOwned> {
        Ok(self.consensus.current_height())
    }

    async fn sum_get_latest_block(&self) -> std::result::Result<BlockInfo, jsonrpsee::types::ErrorObjectOwned> {
        self.get_latest_block().await
    }

    async fn sum_get_block_by_height(
        &self,
        height: u64,
    ) -> std::result::Result<Option<BlockInfo>, jsonrpsee::types::ErrorObjectOwned> {
        self.get_block_by_height(height).await
    }

    async fn sum_get_balance(
        &self,
        address: String,
    ) -> std::result::Result<String, jsonrpsee::types::ErrorObjectOwned> {
        self.get_balance(address).await
    }

    async fn sum_get_nonce(&self, address: String) -> std::result::Result<u64, jsonrpsee::types::ErrorObjectOwned> {
        self.get_nonce(address).await
    }

    async fn sum_resolve_address_labels(
        &self,
        address: String,
    ) -> std::result::Result<crate::types::AddressLabelsInfo, jsonrpsee::types::ErrorObjectOwned> {
        use crate::types::{AddressLabel, AddressLabelsInfo};
        let addr = self.parse_address(&address)?;
        let internal = |e: sumchain_storage::StorageError| RpcError::Internal(e.to_string());
        let mut labels: Vec<AddressLabel> = Vec::new();

        // Fixed source order (DocClass, Employment, Tax, Finance, Node) — this is
        // also the primary-label tie-break order. Every lookup is a single keyed
        // DB get; no enumeration, no scan.

        // 1. DocClass issuer — public institution name.
        if let Some(i) = DocClassStore::new(&self.db).issuers().get(&addr).map_err(internal)? {
            labels.push(AddressLabel {
                label: i.name.clone(),
                kind: "institution".to_string(),
                source: "DocClassIssuer".to_string(),
                status: format!("{:?}", i.status),
            });
        }
        // 2. Employment issuer — public display name.
        if let Some(i) = EmploymentIssuerStore::new(&self.db).get(&addr).map_err(internal)? {
            labels.push(AddressLabel {
                label: i.display_name.clone(),
                kind: "institution".to_string(),
                source: "EmploymentIssuer".to_string(),
                status: format!("{:?}", i.status),
            });
        }
        // 3. Tax issuer — role/class only (no public name).
        if let Some(i) = sumchain_storage::TaxIssuerStore::new(&self.db).get(&addr).map_err(internal)? {
            labels.push(AddressLabel {
                label: i.tax_class.name().to_string(),
                kind: "role".to_string(),
                source: "TaxIssuer".to_string(),
                status: format!("{:?}", i.status),
            });
        }
        // 4. Finance issuer — role/class only (no public name).
        if let Some(i) = sumchain_storage::FinanceIssuerStore::new(&self.db).get(&addr).map_err(internal)? {
            labels.push(AddressLabel {
                label: i.issuer_class.name().to_string(),
                kind: "role".to_string(),
                source: "FinanceIssuer".to_string(),
                status: format!("{:?}", i.status),
            });
        }
        // 5. Node registry — public role (Validator / Archive Node).
        if let Some(rec) = sumchain_state::NodeRegistryExecutor::new(self.db.clone())
            .get_node(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            let role = match rec.role {
                sumchain_primitives::NodeRole::Validator => "Validator",
                sumchain_primitives::NodeRole::ArchiveNode => "Archive Node",
            };
            labels.push(AddressLabel {
                label: role.to_string(),
                kind: "role".to_string(),
                source: "NodeRegistry".to_string(),
                status: format!("{:?}", rec.status),
            });
        }

        // Deterministic primary: first Active institution name, else first Active
        // label, else none. Non-Active entries remain in `labels` with their true
        // status so callers can dim/tag them.
        let primary_label = labels
            .iter()
            .find(|l| l.kind == "institution" && l.status == "Active")
            .or_else(|| labels.iter().find(|l| l.status == "Active"))
            .map(|l| l.label.clone());

        Ok(AddressLabelsInfo { address: addr.to_base58(), primary_label, labels })
    }

    async fn sum_send_raw_transaction(
        &self,
        raw_tx: String,
    ) -> std::result::Result<SendTxResponse, jsonrpsee::types::ErrorObjectOwned> {
        self.send_raw_transaction(raw_tx).await
    }

    async fn sum_get_transaction(
        &self,
        tx_hash: String,
    ) -> std::result::Result<Option<TransactionInfo>, jsonrpsee::types::ErrorObjectOwned> {
        self.get_transaction(tx_hash).await
    }

    async fn sum_get_receipt(
        &self,
        tx_hash: String,
    ) -> std::result::Result<Option<ReceiptInfo>, jsonrpsee::types::ErrorObjectOwned> {
        self.get_receipt(tx_hash).await
    }

    async fn sum_get_pending_transactions(&self) -> std::result::Result<Vec<TransactionInfo>, jsonrpsee::types::ErrorObjectOwned> {
        self.get_pending_transactions().await
    }

    async fn sum_get_validators(&self) -> std::result::Result<ValidatorSetInfo, jsonrpsee::types::ErrorObjectOwned> {
        self.get_validators().await
    }

    // ====================================================================
    // OmniNode `InferenceAttestation` endpoints (Phase 4 read-only RPC)
    // ====================================================================

    async fn sum_get_inference_attestation(
        &self,
        session_id: String,
        verifier_address: String,
    ) -> std::result::Result<Option<crate::types::InferenceAttestationInfo>, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::inference_attestation::inference_attestation_key;
        let addr = self.parse_address(&verifier_address)?;
        let key = inference_attestation_key(&session_id, &addr);
        let executor = InferenceAttestationExecutor::new(self.db.clone());
        let maybe = executor
            .get(&key)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(maybe.map(|record| self.attestation_record_to_info(&record, &addr)))
    }

    async fn sum_list_inference_attestations(
        &self,
        session_id: String,
    ) -> std::result::Result<Vec<crate::types::InferenceAttestationInfo>, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::inference_attestation::inference_attestation_key;
        let executor = InferenceAttestationExecutor::new(self.db.clone());
        let verifiers = executor
            .list_verifiers_by_session(&session_id)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        let mut out = Vec::with_capacity(verifiers.len());
        for verifier in verifiers {
            let key = inference_attestation_key(&session_id, &verifier);
            if let Some(record) = executor
                .get(&key)
                .map_err(|e| RpcError::Internal(e.to_string()))?
            {
                out.push(self.attestation_record_to_info(&record, &verifier));
            }
        }
        Ok(out)
    }

    async fn sum_get_inference_attestation_sponsor(
        &self,
        session_id: String,
        verifier_address: String,
    ) -> std::result::Result<Option<crate::types::InferenceAttestationSponsorInfo>, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::inference_attestation::inference_attestation_key;
        let addr = self.parse_address(&verifier_address)?;
        let key = inference_attestation_key(&session_id, &addr);
        let executor = InferenceAttestationExecutor::new(self.db.clone());
        let maybe = executor
            .get_sponsor(&key)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(maybe.map(|sp| crate::types::InferenceAttestationSponsorInfo {
            sponsor_address: sp.sponsor.to_base58(),
            submitted_at_height: sp.submitted_at_height,
            tx_hash: sp.tx_hash.to_hex(),
        }))
    }

    async fn sum_get_inference_attestation_status(
        &self,
        tx_hash: String,
    ) -> std::result::Result<crate::types::InferenceAttestationStatusInfo, jsonrpsee::types::ErrorObjectOwned> {
        let hash = self.parse_hash(&tx_hash)?;

        // Fetch the four inputs the pure classifier needs.
        let tx_store = TxStore::new(&self.db);
        let stored_tx = tx_store
            .get(&hash)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        let mempool_tx = self.mempool.get(&hash);
        let receipt_store = ReceiptStore::new(&self.db);
        let receipt = receipt_store
            .get(&hash)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        // A `"finalized"` status names the rule that produced it (#270), from
        // the same engine whose head and depth the classifier was handed.
        Ok(sumchain_primitives::inference_attestation::classify_inference_attestation_status(
            stored_tx.as_ref(),
            mempool_tx.as_ref(),
            receipt.as_ref(),
            self.consensus.current_height(),
            self.consensus.finality_depth(),
        )
        .with_finality_mechanism(self.consensus.finality_mechanism().name()))
    }

    async fn sum_build_sponsored_inference_attestation(
        &self,
        request: crate::types::SponsoredAttestationBuildRequest,
    ) -> std::result::Result<crate::types::SponsoredAttestationBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_primitives::inference_attestation::{
            InferenceAttestationDigest, InferenceAttestationV2TxData,
        };
        use sumchain_primitives::{TransactionV2, TxPayload};

        // `from` is the sponsor/payer — the outer sender. The verifier is carried
        // in the envelope; the builder never conflates the two.
        let from = self.parse_address(&request.from)?;
        let digest = InferenceAttestationDigest {
            session_id: request.session_id,
            model_hash: self.parse_hex32(&request.model_hash)?,
            manifest_root: self.parse_hex32(&request.manifest_root)?,
            response_hash: self.parse_hex32(&request.response_hash)?,
            proof_root: self.parse_hex32(&request.proof_root)?,
        };
        let verifier_public_key = self.parse_hex32(&request.verifier_public_key)?;
        let sig_bytes = hex::decode(request.verifier_signature.trim_start_matches("0x"))
            .map_err(|_| RpcError::InvalidParams("invalid verifier_signature hex".into()))?;
        let verifier_signature: [u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| RpcError::InvalidParams("verifier_signature must be 64 bytes".into()))?;

        let fee = request.fee.unwrap_or(GOV_DEFAULT_FEE);
        let nonce = self
            .state
            .get_nonce(&from)
            .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {}", e)))?;
        let chain_id = self.state.chain_id();
        let tx = TransactionV2 {
            chain_id,
            from,
            fee,
            nonce,
            payload: TxPayload::InferenceAttestationV2(InferenceAttestationV2TxData {
                digest,
                verifier_public_key,
                verifier_signature,
            }),
        };
        let signing_hash = tx.signing_hash();
        let unsigned = bincode::serialize(&tx)
            .map_err(|e| RpcError::Internal(format!("Failed to encode tx: {}", e)))?;
        Ok(crate::types::SponsoredAttestationBuildResponse {
            unsigned_tx: format!("0x{}", hex::encode(unsigned)),
            signing_hash: format!("0x{}", hex::encode(signing_hash.as_bytes())),
            from: from.to_base58(),
            nonce,
            fee,
            chain_id,
        })
    }

    // ========================================================================
    // SRC-817/818 Education suite — read-only RPC (Phase 4)
    // Read-only: never touches executor/mempool/fee/nonce. Reads work
    // regardless of the education activation gate. Student lookup is
    // ONLY by `student_commitment` (a hash, never an address).
    // ========================================================================

    async fn src817_get_catalog_entry(
        &self,
        catalog_id: String,
    ) -> std::result::Result<Option<CatalogEntryInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&catalog_id)?;
        let ex = EducationExecutor::new(self.db.clone());
        let rec = ex.get_catalog(&id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(rec.as_ref().map(edu_catalog_to_info))
    }

    async fn src817_get_catalog_content(
        &self,
        catalog_id: String,
    ) -> std::result::Result<Vec<CatalogContentRefInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&catalog_id)?;
        let ex = EducationExecutor::new(self.db.clone());
        let rows = ex
            .get_catalog_content(&id)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(|(kind, m)| CatalogContentRefInfo {
                kind,
                kind_label: edu_content_kind_label(kind),
                r#ref: edu_snip_to_info(&m),
            })
            .collect())
    }

    async fn src817_list_catalogs_by_institution(
        &self,
        institution_id: String,
        limit: Option<u32>,
    ) -> std::result::Result<Vec<CatalogEntryInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&institution_id)?;
        let lim = limit.map(|l| l as usize).unwrap_or(MAX_EDU_LIST_LIMIT);
        let ex = EducationExecutor::new(self.db.clone());
        let rows = ex
            .list_catalogs_by_institution(&id, lim)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(rows.iter().map(edu_catalog_to_info).collect())
    }

    async fn src817_list_catalogs_by_code(
        &self,
        department: String,
        course_code: String,
        limit: Option<u32>,
    ) -> std::result::Result<Vec<CatalogEntryInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let lim = limit.map(|l| l as usize).unwrap_or(MAX_EDU_LIST_LIMIT);
        let ex = EducationExecutor::new(self.db.clone());
        let rows = ex
            .list_catalogs_by_code(&department, &course_code, lim)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(rows.iter().map(edu_catalog_to_info).collect())
    }

    async fn src818_get_offering(
        &self,
        offering_id: String,
    ) -> std::result::Result<Option<OfferingInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&offering_id)?;
        let ex = EducationExecutor::new(self.db.clone());
        let rec = ex.get_offering(&id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(rec.as_ref().map(edu_offering_to_info))
    }

    async fn src818_list_offerings_by_catalog(
        &self,
        catalog_id: String,
        limit: Option<u32>,
    ) -> std::result::Result<Vec<OfferingInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&catalog_id)?;
        let lim = limit.map(|l| l as usize).unwrap_or(MAX_EDU_LIST_LIMIT);
        let ex = EducationExecutor::new(self.db.clone());
        let rows = ex
            .list_offerings_by_catalog(&id, lim)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(rows.iter().map(edu_offering_to_info).collect())
    }

    async fn src818_list_assessments(
        &self,
        offering_id: String,
        limit: Option<u32>,
    ) -> std::result::Result<Vec<AssessmentInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&offering_id)?;
        let lim = limit.map(|l| l as usize).unwrap_or(MAX_EDU_LIST_LIMIT);
        let ex = EducationExecutor::new(self.db.clone());
        let rows = ex
            .list_assessments(&id, lim)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(rows.iter().map(edu_assessment_to_info).collect())
    }

    async fn src818_get_assessment(
        &self,
        offering_id: String,
        assessment_id: String,
    ) -> std::result::Result<Option<AssessmentInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let oid = self.parse_hex32(&offering_id)?;
        let aid = self.parse_hex32(&assessment_id)?;
        let ex = EducationExecutor::new(self.db.clone());
        let rec = ex
            .get_assessment(&oid, &aid)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(rec.as_ref().map(edu_assessment_to_info))
    }

    async fn src818_get_enrollment_link(
        &self,
        offering_id: String,
        student_commitment: String,
    ) -> std::result::Result<Option<EnrollmentLinkInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let oid = self.parse_hex32(&offering_id)?;
        let sc = self.parse_hex32(&student_commitment)?;
        let ex = EducationExecutor::new(self.db.clone());
        let rec = ex
            .get_enrollment_link(&oid, &sc)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(rec.as_ref().map(edu_enrollment_to_info))
    }

    async fn src818_get_submission_receipt(
        &self,
        offering_id: String,
        assessment_id: String,
        student_commitment: String,
        attempt: u16,
    ) -> std::result::Result<Option<SubmissionReceiptInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let oid = self.parse_hex32(&offering_id)?;
        let aid = self.parse_hex32(&assessment_id)?;
        let sc = self.parse_hex32(&student_commitment)?;
        let ex = EducationExecutor::new(self.db.clone());
        let rec = ex
            .get_submission_receipt(&oid, &aid, &sc, attempt)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(rec.as_ref().map(edu_submission_to_info))
    }

    async fn src818_list_submissions_by_student_commitment(
        &self,
        student_commitment: String,
        limit: Option<u32>,
    ) -> std::result::Result<Vec<SubmissionReceiptInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let sc = self.parse_hex32(&student_commitment)?;
        let lim = limit.map(|l| l as usize).unwrap_or(MAX_EDU_LIST_LIMIT);
        let ex = EducationExecutor::new(self.db.clone());
        let rows = ex
            .list_submissions_by_student_commitment(&sc, lim)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(rows.iter().map(edu_submission_to_info).collect())
    }

    async fn src818_get_grade_record(
        &self,
        offering_id: String,
        assessment_id: String,
        student_commitment: String,
    ) -> std::result::Result<Option<GradeRecordInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let oid = self.parse_hex32(&offering_id)?;
        let aid = self.parse_hex32(&assessment_id)?;
        let sc = self.parse_hex32(&student_commitment)?;
        let ex = EducationExecutor::new(self.db.clone());
        let rec = ex
            .get_grade_record(&oid, &aid, &sc)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(rec.as_ref().map(edu_grade_to_info))
    }

    // ========================================================================
    // NFT (SUM-721) Endpoints
    // ========================================================================

    async fn nft_get_collection(
        &self,
        collection_id: String,
    ) -> std::result::Result<Option<NftCollectionInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let collection_bytes = self.parse_collection_id(&collection_id)?;
        let nft_store = NftStore::new(&self.db);

        let collection = nft_store
            .get_collection(&collection_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(collection.map(|c| NftCollectionInfo {
            collection_id: format!("0x{}", hex::encode(collection_bytes)),
            name: c.name,
            symbol: c.symbol,
            description: c.description,
            owner: c.owner.to_base58(),
            max_supply: c.max_supply,
            total_supply: c.total_supply,
            transferable: c.transferable,
            burnable: c.burnable,
            metadata_updatable: c.metadata_updatable,
            royalty_bps: c.royalty_bps,
            royalty_recipient: c.royalty_recipient.to_base58(),
            base_uri: c.base_uri,
            created_at: c.created_at,
        }))
    }

    async fn nft_get_token(
        &self,
        collection_id: String,
        token_id: u64,
    ) -> std::result::Result<Option<NftTokenInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let collection_bytes = self.parse_collection_id(&collection_id)?;
        let nft_store = NftStore::new(&self.db);

        let token = nft_store
            .get_token(&collection_bytes, token_id)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(token.map(|t| NftTokenInfo {
            collection_id: format!("0x{}", hex::encode(t.collection_id)),
            token_id: t.token_id,
            owner: t.owner.to_base58(),
            creator: t.creator.to_base58(),
            metadata: if t.metadata.is_empty() {
                String::new()
            } else {
                // Try to parse as JSON, otherwise hex encode
                String::from_utf8(t.metadata.clone())
                    .unwrap_or_else(|_| format!("0x{}", hex::encode(&t.metadata)))
            },
            is_document: t.is_document,
            uri_type: t.uri_type,
            uri_value: t.uri_value,
            approved: t.approved.map(|a| a.to_base58()),
            locked: t.locked,
            transfer_count: t.transfer_count,
            minted_at: t.minted_at,
        }))
    }

    async fn nft_get_tokens_by_owner(
        &self,
        owner: String,
    ) -> std::result::Result<NftOwnerTokens, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&owner)?;
        let nft_store = NftStore::new(&self.db);

        let tokens = nft_store
            .get_owner_tokens(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let token_refs: Vec<NftTokenRef> = tokens
            .iter()
            .map(|(cid, tid)| NftTokenRef {
                collection_id: format!("0x{}", hex::encode(cid)),
                token_id: *tid,
            })
            .collect();

        Ok(NftOwnerTokens {
            owner: addr.to_base58(),
            count: token_refs.len() as u64,
            tokens: token_refs,
        })
    }

    async fn nft_get_tokens_in_collection(
        &self,
        collection_id: String,
    ) -> std::result::Result<Vec<u64>, jsonrpsee::types::ErrorObjectOwned> {
        let collection_bytes = self.parse_collection_id(&collection_id)?;
        let nft_store = NftStore::new(&self.db);

        let tokens = nft_store
            .get_collection_tokens(&collection_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(tokens)
    }

    async fn nft_balance_of(
        &self,
        owner: String,
    ) -> std::result::Result<u64, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&owner)?;
        let nft_store = NftStore::new(&self.db);

        let count = nft_store
            .get_owner_token_count(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(count)
    }

    async fn nft_owner_of(
        &self,
        collection_id: String,
        token_id: u64,
    ) -> std::result::Result<Option<String>, jsonrpsee::types::ErrorObjectOwned> {
        let collection_bytes = self.parse_collection_id(&collection_id)?;
        let nft_store = NftStore::new(&self.db);

        let token = nft_store
            .get_token(&collection_bytes, token_id)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(token.map(|t| t.owner.to_base58()))
    }

    async fn nft_token_exists(
        &self,
        collection_id: String,
        token_id: u64,
    ) -> std::result::Result<bool, jsonrpsee::types::ErrorObjectOwned> {
        let collection_bytes = self.parse_collection_id(&collection_id)?;
        let nft_store = NftStore::new(&self.db);

        let exists = nft_store
            .token_exists(&collection_bytes, token_id)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(exists)
    }

    // ========================================================================
    // SRC-20 Token Endpoints
    // ========================================================================

    async fn token_get_token(
        &self,
        token_id: String,
    ) -> std::result::Result<Option<TokenInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let token_bytes = self.parse_token_id(&token_id)?;
        let token_store = TokenStore::new(&self.db);

        match token_store.get_token(&token_bytes) {
            Ok(Some(data)) => Ok(Some(TokenInfo {
                token_id: format!("0x{}", hex::encode(token_bytes)),
                name: data.name,
                symbol: data.symbol,
                decimals: data.decimals,
                owner: Address::new({
                    let mut arr = [0u8; 20];
                    arr.copy_from_slice(data.owner.as_bytes());
                    arr
                }).to_base58(),
                total_supply: data.total_supply.to_string(),
                max_supply: data.max_supply.to_string(),
                mintable: data.mintable,
                burnable: data.burnable,
                pausable: data.pausable,
                paused: data.paused,
                created_at: data.created_at,
                created_at_block: data.created_at_block,
            })),
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn token_get_minters(
        &self,
        token_id: String,
    ) -> std::result::Result<Option<TokenMintersInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let token_bytes = self.parse_token_id(&token_id)?;
        let token_store = TokenStore::new(&self.db);
        // Base58-encode a stored token-config `Address` the same way the rest of
        // the token RPC does.
        fn addr_b58(a: &sumchain_primitives::Address) -> String {
            Address::new({
                let mut arr = [0u8; 20];
                arr.copy_from_slice(a.as_bytes());
                arr
            })
            .to_base58()
        }
        match token_store.get_token(&token_bytes) {
            Ok(Some(data)) => Ok(Some(TokenMintersInfo {
                token_id: format!("0x{}", hex::encode(token_bytes)),
                owner: addr_b58(&data.owner),
                minters: data.minters.iter().map(addr_b58).collect(),
            })),
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn token_balance_of(
        &self,
        token_id: String,
        owner: String,
    ) -> std::result::Result<String, jsonrpsee::types::ErrorObjectOwned> {
        let token_bytes = self.parse_token_id(&token_id)?;
        let owner_addr = self.parse_address(&owner)?;

        let token_store = TokenStore::new(&self.db);
        let balance = token_store
            .get_balance(&token_bytes, &owner_addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(balance.to_string())
    }

    async fn token_get_tokens_by_owner(
        &self,
        owner: String,
    ) -> std::result::Result<TokenHoldings, jsonrpsee::types::ErrorObjectOwned> {
        let owner_addr = self.parse_address(&owner)?;

        let token_store = TokenStore::new(&self.db);
        let token_ids = token_store
            .get_holder_tokens(&owner_addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let mut tokens = Vec::new();
        for token_id_vec in &token_ids {
            if token_id_vec.len() != 32 {
                continue;
            }
            let mut token_bytes = [0u8; 32];
            token_bytes.copy_from_slice(token_id_vec);

            if let Ok(Some(token_data)) = token_store.get_token(&token_bytes) {
                if let Ok(balance) = token_store.get_balance(&token_bytes, &owner_addr) {
                    tokens.push(TokenBalance {
                        token_id: format!("0x{}", hex::encode(token_bytes)),
                        symbol: token_data.symbol,
                        decimals: token_data.decimals,
                        balance: balance.to_string(),
                    });
                }
            }
        }

        Ok(TokenHoldings {
            owner: owner_addr.to_base58(),
            count: tokens.len() as u64,
            tokens,
        })
    }

    async fn token_allowance(
        &self,
        token_id: String,
        owner: String,
        spender: String,
    ) -> std::result::Result<String, jsonrpsee::types::ErrorObjectOwned> {
        let token_bytes = self.parse_token_id(&token_id)?;
        let owner_addr = self.parse_address(&owner)?;
        let spender_addr = self.parse_address(&spender)?;

        let token_store = TokenStore::new(&self.db);
        let allowance = token_store
            .get_allowance(&token_bytes, &owner_addr, &spender_addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(allowance.to_string())
    }

    async fn token_total_supply(
        &self,
        token_id: String,
    ) -> std::result::Result<String, jsonrpsee::types::ErrorObjectOwned> {
        let token_bytes = self.parse_token_id(&token_id)?;
        let token_store = TokenStore::new(&self.db);

        match token_store.get_token(&token_bytes) {
            Ok(Some(data)) => Ok(data.total_supply.to_string()),
            Ok(None) => Err(RpcError::NotFound("Token not found".to_string()).into()),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn token_exists(
        &self,
        token_id: String,
    ) -> std::result::Result<bool, jsonrpsee::types::ErrorObjectOwned> {
        let token_bytes = self.parse_token_id(&token_id)?;
        let token_store = TokenStore::new(&self.db);

        let exists = token_store
            .token_exists(&token_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(exists)
    }

    // ========================================================================
    // Smart Contract (SUMC) Endpoints
    // ========================================================================

    async fn contract_get_contract(
        &self,
        address: String,
    ) -> std::result::Result<Option<ContractInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;

        // Get contract executor if available
        if let Some(ref executor) = self.contract_executor {
            if let Some(metadata) = executor.get_metadata(&addr) {
                let balance = self.state.get_balance(&addr)
                    .map_err(|e| RpcError::Internal(e.to_string()))?;

                return Ok(Some(ContractInfo {
                    address: addr.to_base58(),
                    code_hash: format!("0x{}", hex::encode(metadata.code_hash)),
                    owner: metadata.owner.to_base58(),
                    balance: balance.to_string(),
                    upgradeable: metadata.upgradeable,
                    deployed_at: metadata.deployed_at,
                    deployed_at_block: metadata.deployed_block,
                }));
            }
        }

        Ok(None)
    }

    async fn contract_is_contract(
        &self,
        address: String,
    ) -> std::result::Result<bool, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;

        if let Some(ref executor) = self.contract_executor {
            let exists = executor.contract_exists(&addr)
                .map_err(|e| RpcError::Internal(e.to_string()))?;
            return Ok(exists);
        }

        Ok(false)
    }

    async fn contract_call(
        &self,
        request: ViewCallRequest,
    ) -> std::result::Result<ContractCallResult, jsonrpsee::types::ErrorObjectOwned> {
        let contract_addr = self.parse_address(&request.contract)?;
        let from_addr = if let Some(ref from) = request.from {
            Some(self.parse_address(from)?)
        } else {
            None
        };

        let args = hex::decode(request.args.trim_start_matches("0x"))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid args hex: {}", e)))?;

        if self.contract_executor.is_some() {
            // Get current block info
            let block_store = BlockStore::new(&self.db);
            let height = block_store.get_latest_height()
                .map_err(|e| RpcError::Internal(e.to_string()))?
                .unwrap_or(0);
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();

            let method = request.method.clone();
            let chain_id = self.state.chain_id();
            let outcome = self
                .run_contract_exec(move |executor| {
                    executor.view_call(
                        &contract_addr,
                        &method,
                        args,
                        from_addr,
                        height,
                        timestamp,
                        chain_id,
                    )
                })
                .await?;
            match outcome {
                Ok(return_data) => {
                    return Ok(ContractCallResult {
                        tx_hash: None,
                        return_data: format!("0x{}", hex::encode(&return_data)),
                        gas_used: 0, // View calls don't consume gas
                        success: true,
                        error: None,
                        events: Vec::new(),
                    });
                }
                Err(e) => {
                    return Ok(ContractCallResult {
                        tx_hash: None,
                        return_data: String::new(),
                        gas_used: 0,
                        success: false,
                        error: Some(e.to_string()),
                        events: Vec::new(),
                    });
                }
            }
        }

        Err(RpcError::Internal("Contract executor not available".to_string()).into())
    }

    async fn contract_estimate_gas(
        &self,
        request: ViewCallRequest,
    ) -> std::result::Result<GasEstimateResult, jsonrpsee::types::ErrorObjectOwned> {
        let contract_addr = self.parse_address(&request.contract)?;
        let from_addr = match request.from {
            Some(ref from) => Some(self.parse_address(from)?),
            None => None,
        };
        let args = hex::decode(request.args.trim_start_matches("0x"))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid args hex: {}", e)))?;

        let executor = self
            .contract_executor
            .as_ref()
            .ok_or_else(|| RpcError::Internal("Contract executor not available".to_string()))?;

        if !executor
            .contract_exists(&contract_addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            return Err(RpcError::InvalidParams("Contract not found".to_string()).into());
        }

        let height = BlockStore::new(&self.db)
            .get_latest_height()
            .map_err(|e| RpcError::Internal(e.to_string()))?
            .unwrap_or(0);
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Metered dry-run; surface failure/out-of-gas as an error, never a
        // fabricated estimate.
        let method = request.method.clone();
        let chain_id = self.state.chain_id();
        let gas_estimate = self
            .run_contract_exec(move |executor| {
                executor.estimate_gas(
                    &contract_addr,
                    &method,
                    args,
                    from_addr,
                    height,
                    timestamp,
                    chain_id,
                )
            })
            .await?
            .map_err(|e| RpcError::Internal(format!("gas estimation failed: {}", e)))?;

        let gas_price: u128 = 1_000_000; // 0.001 Koppa per gas unit
        let total_cost = (gas_estimate as u128) * gas_price;

        Ok(GasEstimateResult {
            gas_estimate,
            gas_price: gas_price.to_string(),
            total_cost: total_cost.to_string(),
        })
    }

    async fn contract_get_code_hash(
        &self,
        address: String,
    ) -> std::result::Result<Option<String>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;

        if let Some(ref executor) = self.contract_executor {
            if let Some(metadata) = executor.get_metadata(&addr) {
                return Ok(Some(format!("0x{}", hex::encode(metadata.code_hash))));
            }
        }

        Ok(None)
    }

    async fn contract_get_storage_at(
        &self,
        address: String,
        key: String,
    ) -> std::result::Result<Option<String>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;
        let key_bytes = hex::decode(key.trim_start_matches("0x"))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid storage key hex: {}", e)))?;

        let executor = self
            .contract_executor
            .as_ref()
            .ok_or_else(|| RpcError::Internal("Contract executor not available".to_string()))?;

        // Gate on contract existence: a non-contract (or unknown address)
        // returns None rather than an empty-vs-present ambiguity.
        if !executor
            .contract_exists(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            return Ok(None);
        }

        // Raw contract_storage CF key: address(20) || b':' || key.
        let mut full_key = Vec::with_capacity(addr.as_bytes().len() + 1 + key_bytes.len());
        full_key.extend_from_slice(addr.as_bytes());
        full_key.push(b':');
        full_key.extend_from_slice(&key_bytes);

        match self
            .db
            .get(sumchain_storage::cf::CONTRACT_STORAGE, &full_key)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            Some(value) => Ok(Some(format!("0x{}", hex::encode(value)))),
            None => Ok(None),
        }
    }

    async fn contract_get_balance(
        &self,
        address: String,
    ) -> std::result::Result<String, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;

        let balance = self.state.get_balance(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(balance.to_string())
    }

    // ========================================================================
    // Staking Endpoints
    // ========================================================================

    async fn staking_get_validator(
        &self,
        pubkey: String,
    ) -> std::result::Result<Option<StakingValidatorInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let pubkey_bytes = self.parse_pubkey(&pubkey)?;
        let staking_store = StakingStore::new(&self.db);

        match staking_store.get_validator(&pubkey_bytes) {
            Ok(Some(validator)) => {
                let address = Address::from_public_key(&validator.pubkey);
                Ok(Some(StakingValidatorInfo {
                    pubkey: format!("0x{}", hex::encode(validator.pubkey)),
                    address: address.to_base58(),
                    stake: validator.stake.to_string(),
                    commission_bps: validator.commission_bps,
                    status: format!("{:?}", validator.status),
                    joined_at: validator.joined_at,
                    jailed_until: validator.jailed_until,
                    slash_count: validator.slash_count,
                    pending_rewards: validator.pending_rewards.to_string(),
                    metadata: if validator.metadata.is_empty() {
                        None
                    } else {
                        String::from_utf8(validator.metadata).ok()
                    },
                }))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn staking_get_validators(
        &self,
    ) -> std::result::Result<Vec<StakingValidatorInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let staking_store = StakingStore::new(&self.db);

        let validators = staking_store
            .get_all_validators()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(validators
            .into_iter()
            .map(|v| {
                let address = Address::from_public_key(&v.pubkey);
                StakingValidatorInfo {
                    pubkey: format!("0x{}", hex::encode(v.pubkey)),
                    address: address.to_base58(),
                    stake: v.stake.to_string(),
                    commission_bps: v.commission_bps,
                    status: format!("{:?}", v.status),
                    joined_at: v.joined_at,
                    jailed_until: v.jailed_until,
                    slash_count: v.slash_count,
                    pending_rewards: v.pending_rewards.to_string(),
                    metadata: if v.metadata.is_empty() {
                        None
                    } else {
                        String::from_utf8(v.metadata).ok()
                    },
                }
            })
            .collect())
    }

    async fn staking_get_active_validators(
        &self,
    ) -> std::result::Result<Vec<StakingValidatorInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let staking_store = StakingStore::new(&self.db);

        let validators = staking_store
            .get_active_validators()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(validators
            .into_iter()
            .map(|v| {
                let address = Address::from_public_key(&v.pubkey);
                StakingValidatorInfo {
                    pubkey: format!("0x{}", hex::encode(v.pubkey)),
                    address: address.to_base58(),
                    stake: v.stake.to_string(),
                    commission_bps: v.commission_bps,
                    status: format!("{:?}", v.status),
                    joined_at: v.joined_at,
                    jailed_until: v.jailed_until,
                    slash_count: v.slash_count,
                    pending_rewards: v.pending_rewards.to_string(),
                    metadata: if v.metadata.is_empty() {
                        None
                    } else {
                        String::from_utf8(v.metadata).ok()
                    },
                }
            })
            .collect())
    }

    async fn staking_get_summary(
        &self,
    ) -> std::result::Result<StakingSummary, jsonrpsee::types::ErrorObjectOwned> {
        let staking_store = StakingStore::new(&self.db);

        let all_validators = staking_store
            .get_all_validators()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let active_validators = staking_store
            .get_active_validators()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let total_stake = staking_store
            .get_total_stake()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        // Get staking params from consensus/genesis
        let min_stake = 1_000_000_000_000_000_000u128; // 1e18 base units = 1B Koppa (must match StakingParams::default)
        let max_validators = 100u32;
        let unbonding_period = 100_800u64;

        Ok(StakingSummary {
            total_validators: all_validators.len(),
            active_validators: active_validators.len(),
            total_stake: total_stake.to_string(),
            min_validator_stake: min_stake.to_string(),
            max_validators,
            unbonding_period,
        })
    }

    async fn staking_get_params(
        &self,
    ) -> std::result::Result<StakingParamsInfo, jsonrpsee::types::ErrorObjectOwned> {
        // These are the default staking params - in production would come from genesis
        Ok(StakingParamsInfo {
            min_validator_stake: "1000000000000000000".to_string(), // 1e18 base units = 1B Koppa
            max_validators: 100,
            unbonding_period: 100_800, // ~7 days
            max_commission_bps: 10000, // 100%
            double_sign_slash_bps: 500, // 5%
            downtime_slash_bps: 10, // 0.1%
            double_sign_jail_duration: 14400, // ~24 hours
            downtime_jail_duration: 2400, // ~4 hours
            downtime_threshold: 500,
        })
    }

    async fn staking_get_total_stake(
        &self,
    ) -> std::result::Result<String, jsonrpsee::types::ErrorObjectOwned> {
        let staking_store = StakingStore::new(&self.db);

        let total_stake = staking_store
            .get_total_stake()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(total_stake.to_string())
    }

    async fn staking_get_validator_by_address(
        &self,
        address: String,
    ) -> std::result::Result<Option<StakingValidatorInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;
        let staking_store = StakingStore::new(&self.db);

        // Get all validators and find by address
        let validators = staking_store
            .get_all_validators()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        for v in validators {
            let validator_address = Address::from_public_key(&v.pubkey);
            if validator_address == addr {
                return Ok(Some(StakingValidatorInfo {
                    pubkey: format!("0x{}", hex::encode(v.pubkey)),
                    address: validator_address.to_base58(),
                    stake: v.stake.to_string(),
                    commission_bps: v.commission_bps,
                    status: format!("{:?}", v.status),
                    joined_at: v.joined_at,
                    jailed_until: v.jailed_until,
                    slash_count: v.slash_count,
                    pending_rewards: v.pending_rewards.to_string(),
                    metadata: if v.metadata.is_empty() {
                        None
                    } else {
                        String::from_utf8(v.metadata).ok()
                    },
                }));
            }
        }

        Ok(None)
    }

    // ========================================================================
    // Delegation Endpoints
    // ========================================================================

    async fn delegation_get_delegation(
        &self,
        delegator: String,
        validator_pubkey: String,
    ) -> std::result::Result<Option<DelegationRpcInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let delegator_addr = self.parse_address(&delegator)?;
        let delegator_key = self.address_to_delegator_key(&delegator_addr);
        let validator_bytes = self.parse_pubkey(&validator_pubkey)?;
        let delegation_store = DelegationStore::new(&self.db);

        match delegation_store.get_delegation(&delegator_key, &validator_bytes) {
            Ok(Some(delegation)) => {
                let validator_address = Address::from_public_key(&delegation.validator_pubkey);
                Ok(Some(DelegationRpcInfo {
                    delegator: delegator_addr.to_base58(),
                    validator_address: validator_address.to_base58(),
                    validator_pubkey: format!("0x{}", hex::encode(delegation.validator_pubkey)),
                    amount: delegation.amount.to_string(),
                    pending_rewards: delegation.pending_rewards.to_string(),
                    delegated_at: delegation.delegated_at,
                }))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn delegation_get_delegations_by_delegator(
        &self,
        delegator: String,
    ) -> std::result::Result<Vec<DelegationRpcInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let delegator_addr = self.parse_address(&delegator)?;
        let delegator_key = self.address_to_delegator_key(&delegator_addr);
        let delegation_store = DelegationStore::new(&self.db);

        let delegations = delegation_store
            .get_delegations_by_delegator(&delegator_key)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(delegations
            .into_iter()
            .map(|d| {
                let validator_address = Address::from_public_key(&d.validator_pubkey);
                let del_addr = self.delegator_key_to_address(&d.delegator);
                DelegationRpcInfo {
                    delegator: del_addr.to_base58(),
                    validator_address: validator_address.to_base58(),
                    validator_pubkey: format!("0x{}", hex::encode(d.validator_pubkey)),
                    amount: d.amount.to_string(),
                    pending_rewards: d.pending_rewards.to_string(),
                    delegated_at: d.delegated_at,
                }
            })
            .collect())
    }

    async fn delegation_get_delegations_by_validator(
        &self,
        validator_pubkey: String,
    ) -> std::result::Result<Vec<DelegationRpcInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let validator_bytes = self.parse_pubkey(&validator_pubkey)?;
        let delegation_store = DelegationStore::new(&self.db);

        let delegations = delegation_store
            .get_delegations_by_validator(&validator_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let validator_address = Address::from_public_key(&validator_bytes);

        Ok(delegations
            .into_iter()
            .map(|d| {
                let del_addr = self.delegator_key_to_address(&d.delegator);
                DelegationRpcInfo {
                    delegator: del_addr.to_base58(),
                    validator_address: validator_address.to_base58(),
                    validator_pubkey: format!("0x{}", hex::encode(d.validator_pubkey)),
                    amount: d.amount.to_string(),
                    pending_rewards: d.pending_rewards.to_string(),
                    delegated_at: d.delegated_at,
                }
            })
            .collect())
    }

    async fn delegation_get_delegator_summary(
        &self,
        delegator: String,
    ) -> std::result::Result<DelegatorSummary, jsonrpsee::types::ErrorObjectOwned> {
        let delegator_addr = self.parse_address(&delegator)?;
        let delegator_key = self.address_to_delegator_key(&delegator_addr);
        let delegation_store = DelegationStore::new(&self.db);

        let delegations = delegation_store
            .get_delegations_by_delegator(&delegator_key)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let unbondings = delegation_store
            .get_unbondings_by_delegator(&delegator_key)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let total_delegated: u128 = delegations.iter().map(|d| d.amount).sum();
        let total_pending_rewards: u128 = delegations.iter().map(|d| d.pending_rewards).sum();
        let total_unbonding: u128 = unbondings.iter().map(|u| u.amount).sum();

        Ok(DelegatorSummary {
            delegator: delegator_addr.to_base58(),
            total_delegated: total_delegated.to_string(),
            total_pending_rewards: total_pending_rewards.to_string(),
            total_unbonding: total_unbonding.to_string(),
            delegation_count: delegations.len(),
            unbonding_count: unbondings.len(),
        })
    }

    async fn delegation_get_unbonding_delegations(
        &self,
        delegator: String,
    ) -> std::result::Result<Vec<UnbondingDelegationRpcInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let delegator_addr = self.parse_address(&delegator)?;
        let delegator_key = self.address_to_delegator_key(&delegator_addr);
        let delegation_store = DelegationStore::new(&self.db);
        let current_height = self.consensus.current_height();

        let unbondings = delegation_store
            .get_unbondings_by_delegator(&delegator_key)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(unbondings
            .into_iter()
            .map(|u| {
                let validator_address = Address::from_public_key(&u.validator_pubkey);
                let del_addr = self.delegator_key_to_address(&u.delegator);
                UnbondingDelegationRpcInfo {
                    delegator: del_addr.to_base58(),
                    validator_address: validator_address.to_base58(),
                    validator_pubkey: format!("0x{}", hex::encode(u.validator_pubkey)),
                    amount: u.amount.to_string(),
                    completion_height: u.completion_height,
                    is_complete: current_height >= u.completion_height,
                }
            })
            .collect())
    }

    async fn delegation_get_validator_delegation_summary(
        &self,
        validator_pubkey: String,
    ) -> std::result::Result<ValidatorDelegationSummary, jsonrpsee::types::ErrorObjectOwned> {
        let validator_bytes = self.parse_pubkey(&validator_pubkey)?;
        let delegation_store = DelegationStore::new(&self.db);

        let delegations = delegation_store
            .get_delegations_by_validator(&validator_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let total_delegated: u128 = delegations.iter().map(|d| d.amount).sum();
        let validator_address = Address::from_public_key(&validator_bytes);

        Ok(ValidatorDelegationSummary {
            validator_pubkey: format!("0x{}", hex::encode(validator_bytes)),
            validator_address: validator_address.to_base58(),
            total_delegated: total_delegated.to_string(),
            delegator_count: delegations.len(),
        })
    }

    // ========================================================================
    // Slashing Endpoints
    // ========================================================================

    async fn slashing_get_records(
        &self,
        validator_pubkey: String,
    ) -> std::result::Result<Vec<SlashingRecordRpcInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let pubkey_bytes = self.parse_pubkey(&validator_pubkey)?;
        let slashing_store = SlashingStore::new(&self.db);

        let records = slashing_store
            .get_slashing_records(&pubkey_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let validator_address = Address::from_public_key(&pubkey_bytes);

        Ok(records
            .into_iter()
            .map(|r| SlashingRecordRpcInfo {
                validator_pubkey: format!("0x{}", hex::encode(r.validator_pubkey)),
                validator_address: validator_address.to_base58(),
                evidence_type: format!("{:?}", r.evidence_type),
                slashed_at: r.slashed_at,
                validator_slash_amount: r.validator_slash_amount.to_string(),
                delegation_slash_amount: r.delegation_slash_amount.to_string(),
                jailed_until: r.jailed_until,
                tombstoned: r.tombstoned,
                slash_fraction_bps: r.slash_fraction_bps,
            })
            .collect())
    }

    async fn slashing_get_signing_info(
        &self,
        validator_pubkey: String,
    ) -> std::result::Result<Option<ValidatorSigningRpcInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let pubkey_bytes = self.parse_pubkey(&validator_pubkey)?;
        let slashing_store = SlashingStore::new(&self.db);

        match slashing_store.get_signing_info(&pubkey_bytes) {
            Ok(Some(info)) => {
                let validator_address = Address::from_public_key(&pubkey_bytes);
                Ok(Some(ValidatorSigningRpcInfo {
                    validator_pubkey: format!("0x{}", hex::encode(info.validator_pubkey)),
                    validator_address: validator_address.to_base58(),
                    start_height: info.start_height,
                    index_offset: info.index_offset,
                    missed_blocks_counter: info.missed_blocks_counter,
                    tombstoned: info.tombstoned,
                    jailed_until: info.jailed_until,
                }))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn slashing_get_all_signing_info(
        &self,
    ) -> std::result::Result<Vec<ValidatorSigningRpcInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let slashing_store = SlashingStore::new(&self.db);

        let all_info = slashing_store
            .get_all_signing_info()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(all_info
            .into_iter()
            .map(|info| {
                let validator_address = Address::from_public_key(&info.validator_pubkey);
                ValidatorSigningRpcInfo {
                    validator_pubkey: format!("0x{}", hex::encode(info.validator_pubkey)),
                    validator_address: validator_address.to_base58(),
                    start_height: info.start_height,
                    index_offset: info.index_offset,
                    missed_blocks_counter: info.missed_blocks_counter,
                    tombstoned: info.tombstoned,
                    jailed_until: info.jailed_until,
                }
            })
            .collect())
    }

    async fn slashing_get_summary(
        &self,
    ) -> std::result::Result<SlashingSummary, jsonrpsee::types::ErrorObjectOwned> {
        let slashing_store = SlashingStore::new(&self.db);
        let staking_store = StakingStore::new(&self.db);

        // Get all slashing records
        let recent_records = slashing_store
            .get_recent_slashing_records(1000) // Get up to 1000 records for summary
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let total_slashing_events = recent_records.len();
        let mut total_validator_slashed: u128 = 0;
        let mut total_delegation_slashed: u128 = 0;

        for record in &recent_records {
            total_validator_slashed += record.validator_slash_amount;
            total_delegation_slashed += record.delegation_slash_amount;
        }

        // Count tombstoned and jailed validators
        let all_signing_info = slashing_store
            .get_all_signing_info()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let tombstoned_count = all_signing_info.iter().filter(|info| info.tombstoned).count();

        // Get jailed count from validators
        let all_validators = staking_store
            .get_all_validators()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let current_height = self.consensus.current_height();
        let jailed_count = all_validators
            .iter()
            .filter(|v| v.jailed_until > current_height)
            .count();

        Ok(SlashingSummary {
            total_slashing_events,
            total_validator_slashed: total_validator_slashed.to_string(),
            total_delegation_slashed: total_delegation_slashed.to_string(),
            tombstoned_count,
            jailed_count,
        })
    }

    async fn slashing_is_tombstoned(
        &self,
        validator_pubkey: String,
    ) -> std::result::Result<bool, jsonrpsee::types::ErrorObjectOwned> {
        let pubkey_bytes = self.parse_pubkey(&validator_pubkey)?;
        let slashing_store = SlashingStore::new(&self.db);

        let is_tombstoned = slashing_store
            .is_tombstoned(&pubkey_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(is_tombstoned)
    }

    async fn slashing_get_recent_records(
        &self,
        limit: u32,
    ) -> std::result::Result<Vec<SlashingRecordRpcInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let slashing_store = SlashingStore::new(&self.db);

        let records = slashing_store
            .get_recent_slashing_records(limit as usize)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(records
            .into_iter()
            .map(|r| {
                let validator_address = Address::from_public_key(&r.validator_pubkey);
                SlashingRecordRpcInfo {
                    validator_pubkey: format!("0x{}", hex::encode(r.validator_pubkey)),
                    validator_address: validator_address.to_base58(),
                    evidence_type: format!("{:?}", r.evidence_type),
                    slashed_at: r.slashed_at,
                    validator_slash_amount: r.validator_slash_amount.to_string(),
                    delegation_slash_amount: r.delegation_slash_amount.to_string(),
                    jailed_until: r.jailed_until,
                    tombstoned: r.tombstoned,
                    slash_fraction_bps: r.slash_fraction_bps,
                }
            })
            .collect())
    }

    // ========================================================================
    // Epoch & Validator Set Endpoints
    // ========================================================================

    async fn epoch_get_info(
        &self,
    ) -> std::result::Result<EpochInfo, jsonrpsee::types::ErrorObjectOwned> {
        let current_height = self.consensus.current_height();

        // Get staking params - use defaults for now
        // In production, this would come from genesis/state
        let epoch_length: u64 = 14400; // ~24 hours at 6s blocks
                                       // Protocol v1 selects proposers round robin; a node configured for
                                       // stake-weighted selection refuses to start, so a node answering this
                                       // call is never running it.
        let stake_weighted_selection = false;

        let current_epoch = current_height / epoch_length;
        let epoch_start_height = current_epoch * epoch_length;
        let epoch_end_height = epoch_start_height + epoch_length - 1;
        let blocks_remaining = if current_height <= epoch_end_height {
            epoch_end_height - current_height
        } else {
            0
        };

        Ok(EpochInfo {
            current_epoch,
            current_height,
            epoch_length,
            epoch_start_height,
            epoch_end_height,
            blocks_remaining,
            stake_weighted_selection,
        })
    }

    async fn validator_set_get_current(
        &self,
    ) -> std::result::Result<Option<ValidatorSetRpcInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let validator_set_store = ValidatorSetStore::new(&self.db);

        match validator_set_store.get_current_validator_set() {
            Ok(Some(set)) => {
                let total_vp = set.total_voting_power;
                let validators: Vec<ValidatorSetEntryRpcInfo> = set
                    .validators
                    .iter()
                    .map(|v| {
                        let address = Address::from_public_key(&v.pubkey);
                        let power_pct_bps = if total_vp > 0 {
                            ((v.voting_power as u128 * 10000) / total_vp) as u16
                        } else {
                            0
                        };
                        ValidatorSetEntryRpcInfo {
                            pubkey: format!("0x{}", hex::encode(v.pubkey)),
                            address: address.to_base58(),
                            voting_power: v.voting_power.to_string(),
                            commission_bps: v.commission_bps,
                            power_percentage_bps: power_pct_bps,
                        }
                    })
                    .collect();

                Ok(Some(ValidatorSetRpcInfo {
                    epoch: set.epoch,
                    active_from: set.active_from,
                    validators,
                    total_voting_power: total_vp.to_string(),
                    proposer_seed: format!("0x{}", hex::encode(set.proposer_seed)),
                }))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn validator_set_get_by_epoch(
        &self,
        epoch: u64,
    ) -> std::result::Result<Option<ValidatorSetRpcInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let validator_set_store = ValidatorSetStore::new(&self.db);

        match validator_set_store.get_validator_set(epoch) {
            Ok(Some(set)) => {
                let total_vp = set.total_voting_power;
                let validators: Vec<ValidatorSetEntryRpcInfo> = set
                    .validators
                    .iter()
                    .map(|v| {
                        let address = Address::from_public_key(&v.pubkey);
                        let power_pct_bps = if total_vp > 0 {
                            ((v.voting_power as u128 * 10000) / total_vp) as u16
                        } else {
                            0
                        };
                        ValidatorSetEntryRpcInfo {
                            pubkey: format!("0x{}", hex::encode(v.pubkey)),
                            address: address.to_base58(),
                            voting_power: v.voting_power.to_string(),
                            commission_bps: v.commission_bps,
                            power_percentage_bps: power_pct_bps,
                        }
                    })
                    .collect();

                Ok(Some(ValidatorSetRpcInfo {
                    epoch: set.epoch,
                    active_from: set.active_from,
                    validators,
                    total_voting_power: total_vp.to_string(),
                    proposer_seed: format!("0x{}", hex::encode(set.proposer_seed)),
                }))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn validator_set_get_proposer(
        &self,
        height: u64,
    ) -> std::result::Result<String, jsonrpsee::types::ErrorObjectOwned> {
        // PROJECTED from the current head state by the engine (#248): exact up
        // to head + 100 under the ratified profile, a forecast beyond it.
        let proposer = self.consensus.get_proposer(height);
        let address = Address::from_public_key(&proposer);
        Ok(address.to_base58())
    }

    // ========================================================================
    // BR1 Beacon / DKG (#127) — read-only views of committed beacon state
    // ========================================================================

    async fn beacon_get_output(
        &self,
        epoch: u64,
        round: u64,
    ) -> std::result::Result<Option<BeaconOutputInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let held = BeaconStore::new(&self.db)
            .get_finalized_round(epoch, round)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(held.map(|r| BeaconOutputInfo {
            epoch,
            round: r.round,
            output: beacon_hex(&r.output),
            sigma_r: beacon_hex(&r.sigma_r),
        }))
    }

    async fn beacon_get_group_key(
        &self,
        epoch: u64,
    ) -> std::result::Result<Option<BeaconGroupKeyInfo>, jsonrpsee::types::ErrorObjectOwned> {
        // The schedule and `Q_dkg` come from the chain parameters this server
        // was given; with the defaults (no schedule) the answer is `null`.
        let derived = sumchain_state::beacon_manager::committed_group_key(
            &self.db,
            &self.chain_params,
            self.state.chain_id(),
            epoch,
        )
        .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(derived.map(|k| BeaconGroupKeyInfo {
            epoch,
            group_key: beacon_hex(&k.group_key),
            qual: k.qual,
        }))
    }

    async fn beacon_get_membership_snapshot(
        &self,
        epoch: u64,
    ) -> std::result::Result<Option<BeaconMembershipSnapshotInfo>, jsonrpsee::types::ErrorObjectOwned>
    {
        let held = BeaconStore::new(&self.db)
            .get_membership(epoch)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(held.map(|members| BeaconMembershipSnapshotInfo {
            epoch,
            n: members.len() as u32,
            members: members.iter().map(|m| beacon_hex(m)).collect(),
        }))
    }

    async fn dkg_get_transcript(
        &self,
        epoch: u64,
    ) -> std::result::Result<Option<DkgTranscriptInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let held = BeaconStore::new(&self.db)
            .get_dkg_transcript(epoch)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        if held.is_empty() {
            return Ok(None);
        }
        Ok(Some(dkg_transcript_info(epoch, &held)))
    }

    // ========================================================================
    // C1 compute pool (#130) — read-only views of committed pool rows
    // ========================================================================

    async fn pool_get_unit(
        &self,
        job_id: String,
        unit_id: String,
    ) -> std::result::Result<Option<PoolUnitInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let job = JobId::from_bytes(self.parse_hex32(&job_id)?);
        let unit = UnitId::from_bytes(self.parse_hex32(&unit_id)?);
        let store = ComputePoolStore::new(&self.db);
        let held = store
            .get_unit(&job, &unit)
            .map_err(|e| pool_corrupt(format!("unit row: {e}")))?;
        match held {
            Some(u) => Ok(Some(pool_unit_info(&store, &job, &unit, &u)?)),
            None => Ok(None),
        }
    }

    async fn pool_get_offer(
        &self,
        offer_bond_id: String,
    ) -> std::result::Result<Option<PoolOfferInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = OfferBondId::from_bytes(self.parse_hex32(&offer_bond_id)?);
        let store = ComputePoolStore::new(&self.db);
        let held = store
            .get_offer(&id)
            .map_err(|e| pool_corrupt(format!("offer row: {e}")))?;
        match held {
            Some(o) => Ok(Some(pool_offer_info(&store, &id, &o)?)),
            None => Ok(None),
        }
    }

    // ========================================================================
    // SRC-201 Messaging Endpoints Implementation
    // ========================================================================

    async fn messaging_get_config(
        &self,
    ) -> std::result::Result<MessagingConfigInfo, jsonrpsee::types::ErrorObjectOwned> {
        let store = MessagingStore::new(&self.db);
        let daily_quota = store.get_daily_quota().map_err(|e| RpcError::Internal(e.to_string()))?;
        let max_message_size = store.get_max_message_size().map_err(|e| RpcError::Internal(e.to_string()))?;
        let min_trust_stake = store.get_min_trust_stake().map_err(|e| RpcError::Internal(e.to_string()))?;
        // The flag as execution applies it (an absent row reads as disabled).
        let sponsorship_enabled = sumchain_state::sponsorship_flag::sponsorship_enabled(&store)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(MessagingConfigInfo {
            daily_quota,
            max_message_size,
            min_trust_stake: min_trust_stake.to_string(),
            sponsorship_enabled,
        })
    }

    async fn messaging_get_quota(
        &self,
        address: String,
    ) -> std::result::Result<MessagingQuotaInfo, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let store = MessagingStore::new(&self.db);
        let base_quota = store.get_daily_quota().map_err(|e| RpcError::Internal(e.to_string()))?;
        let min_trust_stake = store.get_min_trust_stake().map_err(|e| RpcError::Internal(e.to_string()))?;
        let trust_stake = store.get_stake_balance(&addr).map_err(|e| RpcError::Internal(e.to_string()))?;

        // Get today's day number
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let today = (now / 86400) as u32;
        let used_today = store.get_daily_message_count(&addr, today).map_err(|e| RpcError::Internal(e.to_string()))?;

        // Staked senders get 5x quota
        let daily_quota = if trust_stake >= min_trust_stake {
            base_quota.saturating_mul(5)
        } else {
            base_quota
        };

        let remaining = daily_quota.saturating_sub(used_today);

        Ok(MessagingQuotaInfo {
            address: addr.to_base58(),
            daily_quota,
            used_today,
            remaining,
            has_trust_stake: trust_stake >= min_trust_stake,
            trust_stake: if trust_stake > 0 {
                Some(trust_stake.to_string())
            } else {
                None
            },
        })
    }

    async fn messaging_get_sender_nonce(
        &self,
        address: String,
    ) -> std::result::Result<MessagingSenderNonceInfo, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;
        // Committed state only: what the next sponsored envelope must carry as
        // judged against the canonical chain. Envelopes this node already
        // holds for the sender extend the sequence from here, one per pending
        // envelope.
        let nonce = MessagingStore::new(&self.db)
            .get_sender_nonce(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(MessagingSenderNonceInfo {
            address: addr.to_base58(),
            nonce,
        })
    }

    async fn messaging_get_inbox_filter(
        &self,
        address: String,
    ) -> std::result::Result<Option<InboxFilterInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        // Compute recipient hash from address
        let recipient_hash = *blake3::hash(addr.as_bytes()).as_bytes();

        let store = MessagingStore::new(&self.db);
        let filter = store.get_inbox_filter(&recipient_hash).map_err(|e| RpcError::Internal(e.to_string()))?;

        let mode = match filter {
            sumchain_primitives::InboxFilter::AcceptAll => "accept_all",
            sumchain_primitives::InboxFilter::ContactsOnly => "contacts_only",
            sumchain_primitives::InboxFilter::StakedOnly => "staked_only",
        };

        Ok(Some(InboxFilterInfo {
            mode: mode.to_string(),
        }))
    }

    async fn messaging_get_messages(
        &self,
        recipient_hash: String,
        limit: Option<u32>,
        _offset: Option<u32>,
    ) -> std::result::Result<Vec<MessageEventInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let hash_bytes = hex::decode(recipient_hash.strip_prefix("0x").unwrap_or(&recipient_hash))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid recipient hash: {}", e)))?;

        if hash_bytes.len() != 32 {
            return Err(RpcError::InvalidParams("Recipient hash must be 32 bytes".to_string()).into());
        }

        let mut hash_arr = [0u8; 32];
        hash_arr.copy_from_slice(&hash_bytes);

        let store = MessagingStore::new(&self.db);
        // Get messages from block 0 to latest (u64::MAX)
        let events = store
            .get_messages_by_recipient(&hash_arr, 0, u64::MAX, limit.unwrap_or(100) as usize)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let results = events
            .into_iter()
            .map(|e| self.message_event_info(e))
            .collect::<std::result::Result<Vec<MessageEventInfo>, RpcError>>()?;

        Ok(results)
    }

    async fn messaging_get_sent_messages(
        &self,
        sender: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<MessageEventInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&sender)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid sender address: {}", e)))?;

        let store = MessagingStore::new(&self.db);
        let limit = limit.map(|l| l as usize).unwrap_or(MESSAGING_LIST_DEFAULT);
        let offset = offset.unwrap_or(0) as usize;
        let events = store
            .get_messages_by_sender(&addr, limit, offset)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let results = events
            .into_iter()
            .map(|e| self.message_event_info(e))
            .collect::<std::result::Result<Vec<MessageEventInfo>, RpcError>>()?;

        Ok(results)
    }

    async fn messaging_get_message_by_tx_hash(
        &self,
        tx_hash: String,
    ) -> std::result::Result<Option<MessageEventInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let hash_bytes = hex::decode(tx_hash.strip_prefix("0x").unwrap_or(&tx_hash))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid tx hash: {}", e)))?;

        if hash_bytes.len() != 32 {
            return Err(RpcError::InvalidParams("Tx hash must be 32 bytes".to_string()).into());
        }

        let mut hash_arr = [0u8; 32];
        hash_arr.copy_from_slice(&hash_bytes);

        let store = MessagingStore::new(&self.db);
        match store.get_message_by_tx_hash(&hash_arr) {
            Ok(Some(event)) => Ok(Some(self.message_event_info(event)?)),
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn messaging_get_messages_in_block(
        &self,
        block_height: u64,
        limit: Option<u32>,
    ) -> std::result::Result<Vec<MessageEventInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let store = MessagingStore::new(&self.db);
        let events = store
            .get_messages_in_block(block_height, limit.unwrap_or(100) as usize)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        // An empty list at a height this node never held is not "no messages in
        // that block".
        if events.is_empty() {
            self.refuse_below_history_floor(block_height)?;
        }

        let results = events
            .into_iter()
            .map(|e| self.message_event_info(e))
            .collect::<std::result::Result<Vec<MessageEventInfo>, RpcError>>()?;

        Ok(results)
    }

    async fn messaging_get_message_data(
        &self,
        tx_hash: String,
    ) -> std::result::Result<Option<MessageDataInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let hash = Hash::from_hex(&tx_hash)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid tx hash: {}", e)))?;

        // Get the transaction from storage
        let tx_store = TxStore::new(&self.db);
        let tx = match tx_store.get(&hash) {
            Ok(Some(tx)) => tx,
            Ok(None) => return Ok(None),
            Err(e) => return Err(RpcError::Internal(e.to_string()).into()),
        };

        // Extract the payload from the transaction
        let payload = match &tx.inner {
            sumchain_primitives::TxInner::V2(tx_v2) => &tx_v2.payload,
            _ => return Err(RpcError::InvalidParams("Not a V2 transaction".to_string()).into()),
        };

        // Check if this is a messaging transaction
        let messaging_data = match payload {
            TxPayload::Messaging(data) => data,
            _ => return Err(RpcError::InvalidParams("Not a messaging transaction".to_string()).into()),
        };

        // Check if this is a SendMessage (sponsored) operation
        if messaging_data.operation != MessagingOperation::SendMessage {
            return Err(RpcError::InvalidParams("Not a sponsored message transaction".to_string()).into());
        }

        // A message exists only where the canonical chain executed it. A
        // transaction with no canonical receipt (never carried, or carried
        // only by a block that lost fork choice) or with a refused receipt
        // stored no message, so there is nothing to report: no sender, no
        // content, no payment. What is reported is the executed outcome, never
        // the raw payload alone.
        let receipt = match ReceiptStore::new(&self.db).get(&hash) {
            Ok(Some(receipt)) => receipt,
            Ok(None) => return Ok(None),
            Err(e) => return Err(RpcError::Internal(e.to_string()).into()),
        };
        if !receipt.status.is_success() {
            return Ok(None);
        }

        // Deserialize the SponsoredMessage from the data
        let sponsored_msg: SponsoredMessage = bincode::deserialize(&messaging_data.data)
            .map_err(|e| RpcError::Internal(format!("Failed to deserialize message: {}", e)))?;

        // The sender the executed message was stored under: the address of
        // the key the envelope names.
        let sender = Address::from_public_key(&sponsored_msg.sender_pubkey);
        let paid = if sumchain_state::MessagingExecutor::sponsored_envelope_verification_gate_open(
            &self.chain_params,
            receipt.block_height,
        ) {
            sponsored_msg.koppa_amount.unwrap_or(0)
        } else {
            0
        };

        // A payment is reported exactly where the chain executed one: from
        // the envelope gate a positive amount was paid into escrow by the
        // named sender (the receipt is a success); below it an envelope's
        // `koppa_amount` moved nothing, so none is reported. The amount is
        // read from the stored transaction, not the escrow row, so a claimed
        // or refunded payment is still reported.
        Ok(Some(MessageDataInfo {
            tx_hash: format!("0x{}", hex::encode(hash.as_bytes())),
            block_height: receipt.block_height,
            sender: sender.to_base58(),
            recipient_hash: format!("0x{}", hex::encode(sponsored_msg.recipient_hash)),
            message_data: format!("0x{}", hex::encode(&sponsored_msg.message_data)),
            sender_pubkey: format!("0x{}", hex::encode(sponsored_msg.sender_pubkey)),
            has_payment: paid > 0,
            payment_amount: (paid > 0).then(|| paid.to_string()),
        }))
    }

    async fn messaging_get_sponsored_envelope(
        &self,
        tx_hash: String,
    ) -> std::result::Result<Option<SponsoredEnvelopeInfo>, jsonrpsee::types::ErrorObjectOwned>
    {
        let hash = Hash::from_hex(&tx_hash)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid tx hash: {e}")))?;
        let tx = match TxStore::new(&self.db).get(&hash) {
            Ok(Some(tx)) => tx,
            Ok(None) => return Ok(None),
            Err(e) => return Err(RpcError::Internal(e.to_string()).into()),
        };
        // Only a relayed message: any other transaction is refused, as
        // `messaging_getMessageData` refuses it.
        let data = match &tx.inner {
            sumchain_primitives::TxInner::V2(v2) => match &v2.payload {
                TxPayload::Messaging(d) if d.operation == MessagingOperation::SendMessage => d,
                _ => {
                    return Err(RpcError::InvalidParams(
                        "Not a sponsored message transaction".to_string(),
                    )
                    .into())
                }
            },
            _ => return Err(RpcError::InvalidParams("Not a V2 transaction".to_string()).into()),
        };
        // Only one the canonical chain executed.
        let receipt = match ReceiptStore::new(&self.db).get(&hash) {
            Ok(Some(receipt)) => receipt,
            Ok(None) => return Ok(None),
            Err(e) => return Err(RpcError::Internal(e.to_string()).into()),
        };
        if !receipt.status.is_success() {
            return Ok(None);
        }
        let m: SponsoredMessage = bincode::deserialize(&data.data)
            .map_err(|e| RpcError::Internal(format!("Failed to deserialize message: {e}")))?;
        Ok(Some(SponsoredEnvelopeInfo {
            tx_hash: format!("0x{}", hex::encode(hash.as_bytes())),
            block_height: receipt.block_height,
            sender_pubkey: format!("0x{}", hex::encode(m.sender_pubkey)),
            recipient_hash: format!("0x{}", hex::encode(m.recipient_hash)),
            message_data: format!("0x{}", hex::encode(&m.message_data)),
            envelope_signature: format!("0x{}", hex::encode(m.signature)),
            envelope_nonce: m.nonce,
            envelope_expiry: m.expiry,
        }))
    }

    async fn messaging_get_payment_status(
        &self,
        message_id: String,
    ) -> std::result::Result<PaymentStatusInfo, jsonrpsee::types::ErrorObjectOwned> {
        let hash = Hash::from_hex(&message_id)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid message ID: {e}")))?;
        let mut info = PaymentStatusInfo {
            message_id: format!("0x{}", hex::encode(hash.as_bytes())),
            status: "not_included".to_string(),
            amount: None,
            sender: None,
            recipient_hash: None,
            escrow_expiry: None,
            included_at_height: None,
            receipt_status: None,
            legacy_amount_unbacked: false,
        };
        // The canonical receipt first: a transaction stored without one was
        // never carried, or only by a block that lost fork choice.
        let receipt = match ReceiptStore::new(&self.db).get(&hash) {
            Ok(Some(receipt)) => receipt,
            Ok(None) => return Ok(info),
            Err(e) => return Err(RpcError::Internal(e.to_string()).into()),
        };
        let tx = match TxStore::new(&self.db).get(&hash) {
            Ok(Some(tx)) => tx,
            Ok(None) => {
                return Err(RpcError::Internal(
                    "a canonical receipt without its transaction".to_string(),
                )
                .into())
            }
            Err(e) => return Err(RpcError::Internal(e.to_string()).into()),
        };
        let (from, data) = match &tx.inner {
            sumchain_primitives::TxInner::V2(v2) => match &v2.payload {
                TxPayload::Messaging(d)
                    if d.operation == MessagingOperation::SendMessage
                        || d.operation == MessagingOperation::SendMessageWithPayment =>
                {
                    (v2.from, d)
                }
                _ => {
                    return Err(
                        RpcError::InvalidParams("Not a message transaction".to_string()).into(),
                    )
                }
            },
            _ => return Err(RpcError::InvalidParams("Not a V2 transaction".to_string()).into()),
        };
        info.included_at_height = Some(receipt.block_height);
        info.receipt_status = Some(receipt.status.description().to_string());
        if !receipt.status.is_success() {
            info.status = "refused".to_string();
            return Ok(info);
        }

        // What the executed transaction paid, by the rule it executed under.
        let (paid, sender, recipient_hash) = if data.operation
            == MessagingOperation::SendMessageWithPayment
        {
            let d: sumchain_primitives::SendMessageWithPaymentData =
                bincode::deserialize(&data.data).map_err(|e| {
                    RpcError::Internal(format!("Failed to deserialize message: {e}"))
                })?;
            (d.koppa_amount, from, d.recipient_hash)
        } else {
            let m: SponsoredMessage = bincode::deserialize(&data.data)
                .map_err(|e| RpcError::Internal(format!("Failed to deserialize message: {e}")))?;
            let named = Address::from_public_key(&m.sender_pubkey);
            if sumchain_state::MessagingExecutor::sponsored_envelope_verification_gate_open(
                &self.chain_params,
                receipt.block_height,
            ) {
                (m.koppa_amount.unwrap_or(0), named, m.recipient_hash)
            } else {
                // The earlier rule: no amount moved.
                info.legacy_amount_unbacked = m.koppa_amount.is_some();
                (0, named, m.recipient_hash)
            }
        };
        if paid == 0 {
            info.status = "none".to_string();
            return Ok(info);
        }
        match MessagingStore::new(&self.db).get_pending_payment(&hash) {
            Ok(Some(escrow)) => {
                info.status = "escrowed".to_string();
                info.amount = Some(escrow.amount.to_string());
                info.sender = Some(escrow.sender.to_base58());
                info.recipient_hash = Some(format!("0x{}", hex::encode(escrow.recipient_hash)));
                info.escrow_expiry = Some(escrow.expiry);
            }
            Ok(None) => {
                info.status = "settled".to_string();
                info.amount = Some(paid.to_string());
                info.sender = Some(sender.to_base58());
                info.recipient_hash = Some(format!("0x{}", hex::encode(recipient_hash)));
            }
            Err(e) => return Err(RpcError::Internal(e.to_string()).into()),
        }
        Ok(info)
    }

    async fn messaging_get_envelope_outcome(
        &self,
        sender: String,
        nonce: u64,
    ) -> std::result::Result<Option<EnvelopeOutcomeInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&sender)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {e}")))?;
        let store = MessagingStore::new(&self.db);
        let outcome = match store.get_envelope_outcome(&addr, nonce) {
            Ok(Some(outcome)) => outcome,
            Ok(None) => {
                // No row. A nonce below the sender's current messaging nonce
                // was spent all the same, by an operation that writes none:
                // the sender's own direct or paid send (which revokes an
                // envelope signed at it) or a sponsored message executed
                // below the envelope gate. What spent it is not recorded.
                let current = store
                    .get_sender_nonce(&addr)
                    .map_err(|e| RpcError::Internal(e.to_string()))?;
                if nonce < current {
                    return Ok(Some(EnvelopeOutcomeInfo {
                        sender: addr.to_base58(),
                        nonce,
                        tx_hash: None,
                        outcome: "spent_without_outcome".to_string(),
                        receipt_code: None,
                        escrowed_amount: "0".to_string(),
                        block_height: None,
                    }));
                }
                return Ok(None);
            }
            Err(e) => return Err(RpcError::Internal(e.to_string()).into()),
        };
        let block_height = ReceiptStore::new(&self.db)
            .get(&outcome.tx_hash)
            .map_err(|e| RpcError::Internal(e.to_string()))?
            .map(|r| r.block_height);
        Ok(Some(EnvelopeOutcomeInfo {
            sender: addr.to_base58(),
            nonce,
            tx_hash: Some(format!("0x{}", hex::encode(outcome.tx_hash.as_bytes()))),
            outcome: if outcome.outcome_code == 0 {
                "executed".to_string()
            } else {
                "refused".to_string()
            },
            receipt_code: Some(outcome.outcome_code),
            escrowed_amount: outcome.escrowed_amount.to_string(),
            block_height,
        }))
    }

    async fn messaging_get_pending_payment(
        &self,
        message_id: String,
    ) -> std::result::Result<Option<PendingPaymentInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let hash = Hash::from_hex(&message_id)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid message ID: {}", e)))?;

        let store = MessagingStore::new(&self.db);
        match store.get_pending_payment(&hash) {
            Ok(Some(payment)) => Ok(Some(PendingPaymentInfo {
                message_id: format!("0x{}", hex::encode(hash.as_bytes())),
                sender: payment.sender.to_base58(),
                recipient_hash: format!("0x{}", hex::encode(payment.recipient_hash)),
                amount: payment.amount.to_string(),
                expiry: payment.expiry,
            })),
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn messaging_get_pending_payments(
        &self,
        recipient: String,
    ) -> std::result::Result<Vec<PendingPaymentInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&recipient)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid recipient address: {}", e)))?;
        let recipient_hash = sumchain_crypto::recipient_hash(&addr);

        let store = MessagingStore::new(&self.db);
        let payments = store
            .get_pending_payments_by_recipient(&recipient_hash)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let results: Vec<PendingPaymentInfo> = payments
            .into_iter()
            .map(|(message_id, payment)| PendingPaymentInfo {
                message_id: format!("0x{}", hex::encode(message_id.as_bytes())),
                sender: payment.sender.to_base58(),
                recipient_hash: format!("0x{}", hex::encode(payment.recipient_hash)),
                amount: payment.amount.to_string(),
                expiry: payment.expiry,
            })
            .collect();

        Ok(results)
    }

    async fn messaging_get_trust_stake(
        &self,
        address: String,
    ) -> std::result::Result<String, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let store = MessagingStore::new(&self.db);
        let stake = store.get_stake_balance(&addr).map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(stake.to_string())
    }

    async fn messaging_get_spam_score(
        &self,
        address: String,
    ) -> std::result::Result<SpamReportInfo, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let store = MessagingStore::new(&self.db);
        let spam_score = store.get_spam_score(&addr).map_err(|e| RpcError::Internal(e.to_string()))?;

        // Consider sender restricted if spam score is 50 or higher
        let is_restricted = spam_score >= 50;

        Ok(SpamReportInfo {
            sender: addr.to_base58(),
            spam_score,
            report_count: 0, // Not tracked separately in current implementation
            is_restricted,
        })
    }

    async fn messaging_is_contact(
        &self,
        owner: String,
        contact: String,
    ) -> std::result::Result<bool, jsonrpsee::types::ErrorObjectOwned> {
        let owner_addr = parse_address_arg(&owner)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid owner address: {}", e)))?;

        let contact_addr = parse_address_arg(&contact)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid contact address: {}", e)))?;

        // Compute hashes
        let owner_hash = *blake3::hash(owner_addr.as_bytes()).as_bytes();
        let contact_hash = *blake3::hash(contact_addr.as_bytes()).as_bytes();

        let store = MessagingStore::new(&self.db);
        store
            .is_contact(&owner_hash, &contact_hash)
            .map_err(|e| RpcError::Internal(e.to_string()).into())
    }

    async fn messaging_is_blocked(
        &self,
        owner: String,
        sender: String,
    ) -> std::result::Result<bool, jsonrpsee::types::ErrorObjectOwned> {
        let owner_addr = parse_address_arg(&owner)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid owner address: {}", e)))?;

        let sender_addr = parse_address_arg(&sender)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid sender address: {}", e)))?;

        // Compute owner hash
        let owner_hash = *blake3::hash(owner_addr.as_bytes()).as_bytes();

        let store = MessagingStore::new(&self.db);
        store
            .is_blocked(&owner_hash, &sender_addr)
            .map_err(|e| RpcError::Internal(e.to_string()).into())
    }

    async fn messaging_submit_sponsored(
        &self,
        request: SubmitSponsoredMessageRequest,
    ) -> std::result::Result<SendTxResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::{MessagingOperation, MessagingTxData, SponsoredMessage, TransactionV2};

        // With sponsorship disabled, execution refuses every sponsored message
        // ("Sponsorship disabled"), so the relay refuses it here instead of
        // signing and broadcasting a transaction that can only fail. Same rule
        // as execution; checked before the sponsor key is loaded.
        let sponsorship_enabled =
            sumchain_state::sponsorship_flag::sponsorship_enabled(&MessagingStore::new(&self.db))
                .map_err(|e| RpcError::Internal(e.to_string()))?;
        if !sponsorship_enabled {
            return Err(RpcError::TxRejected(
                "sponsorship is disabled on this chain: a sponsored message would be refused at execution"
                    .to_string(),
            )
            .into());
        }

        // Load sponsor keypair from environment variable or default path
        #[cfg(test)]
        relay_stages::record("key_load");
        let sponsor_key_path = std::env::var("SUMAIL_SPONSOR_KEY")
            .unwrap_or_else(|_| "keys/sumail.json".to_string());

        let key_json = std::fs::read_to_string(&sponsor_key_path)
            .map_err(|e| RpcError::Internal(format!(
                "Sponsor key not configured. Set SUMAIL_SPONSOR_KEY env var or place key at keys/sumail.json: {}", e
            )))?;

        let key_bytes: [u8; 32] = serde_json::from_str(&key_json)
            .map_err(|e| RpcError::Internal(format!("Invalid sponsor key format: {}", e)))?;

        let sponsor_keypair = sumchain_crypto::KeyPair::from_bytes(key_bytes);

        // Parse sender's public key
        let sender_pubkey_hex = request.sender_pubkey.strip_prefix("0x").unwrap_or(&request.sender_pubkey);
        let sender_pubkey_bytes = hex::decode(sender_pubkey_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid sender pubkey hex: {}", e)))?;

        if sender_pubkey_bytes.len() != 32 {
            return Err(RpcError::InvalidParams("Sender pubkey must be 32 bytes".to_string()).into());
        }

        let mut sender_pubkey: [u8; 32] = [0u8; 32];
        sender_pubkey.copy_from_slice(&sender_pubkey_bytes);

        // Derive sender address from public key
        let sender_address = Address::from_public_key(&sender_pubkey);

        // Verify sender has registered their public key.
        //
        // issue #145: this is an ADVISORY preflight (consensus re-checks at execution
        // time) and mutates no state, but a DB read error must not masquerade as
        // "unregistered". Surface it as an internal error instead of silently
        // reshaping it into a client-facing "must register first" message.
        let store = MessagingStore::new(&self.db);
        let sender_registered = store.has_public_key(&sender_address).map_err(|e| {
            RpcError::Internal(format!("Failed to read sender registration state: {e}"))
        })?;
        if !sender_registered {
            return Err(RpcError::InvalidParams(
                "Sender must register public key first via messaging_registerSponsored".to_string()
            ).into());
        }

        // Parse signature
        let sig_hex = request.signature.strip_prefix("0x").unwrap_or(&request.signature);
        let sig_bytes = hex::decode(sig_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid signature hex: {}", e)))?;

        if sig_bytes.len() != 64 {
            return Err(RpcError::InvalidParams("Signature must be 64 bytes".to_string()).into());
        }

        let mut sig_array: [u8; 64] = [0u8; 64];
        sig_array.copy_from_slice(&sig_bytes);

        // Parse message data
        let message_data_hex = request.message_data.strip_prefix("0x").unwrap_or(&request.message_data);
        let message_data = hex::decode(message_data_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid message data hex: {}", e)))?;

        // Parse recipient hash
        let recipient_hash_hex = request.recipient_hash.strip_prefix("0x").unwrap_or(&request.recipient_hash);
        let recipient_hash_bytes = hex::decode(recipient_hash_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid recipient hash hex: {}", e)))?;

        if recipient_hash_bytes.len() != 32 {
            return Err(RpcError::InvalidParams("Recipient hash must be 32 bytes".to_string()).into());
        }

        let mut recipient_hash: [u8; 32] = [0u8; 32];
        recipient_hash.copy_from_slice(&recipient_hash_bytes);

        // Parse optional koppa amount
        let koppa_amount = if let Some(ref amount_str) = request.koppa_amount {
            let amount: u128 = amount_str.parse()
                .map_err(|_| RpcError::InvalidParams("Invalid koppa_amount format".to_string()))?;
            if amount > 0 { Some(amount) } else { None }
        } else {
            None
        };

        // Build the SponsoredMessage structure (includes sender_pubkey for executor to derive real sender)
        let sponsored_msg = SponsoredMessage {
            message_data,
            recipient_hash,
            signature: sig_array,
            sender_pubkey,
            nonce: request.nonce,
            expiry: request.expiry,
            koppa_amount,
        };

        // Which envelope forms the block this transaction would land in
        // accepts, judged at the next block's height: from
        // `messaging_sponsored_envelope_verification_enabled_from_height` on,
        // the version-2 envelope only; below it, either the string form, as
        // before, or the version-2 envelope, which the executor below the gate
        // also executes. Accepting version 2 early lets a client switch as soon
        // as this relay is deployed, so an envelope relayed before the gate is
        // still valid if it lands at or above it. An advisory preflight either
        // way (consensus re-checks at execution). A store read error is not
        // treated as a tip of 0: it is surfaced.
        let chain_id = self.state.chain_id();
        let inclusion_height = self.relay_inclusion_height()?;
        let v2_only = sumchain_state::MessagingExecutor::sponsored_envelope_verification_gate_open(
            &self.chain_params,
            inclusion_height,
        );
        let v2_signed =
            sumchain_primitives::verify_sponsored_send_v2(&sponsored_msg, chain_id).is_ok();
        let v2_envelope = v2_only || v2_signed;

        if v2_envelope {
            // The version-2 rule, as the executor applies it from the gate: a
            // strict signature by the named sender over the version-2
            // preimage, and (checked below, with the pool) the sender's next
            // messaging nonce. An amount (`koppa_amount` above; "0" names none
            // and is relayed as none) is paid into escrow by the named sender
            // only in a block at or above the gate; a block below it moves
            // nothing, so there an envelope naming one is refused.
            if sponsored_msg.koppa_amount.is_some() && !v2_only {
                return Err(RpcError::InvalidParams(format!(
                    "A sponsored payment (koppa_amount) is relayed only for a block at or \
                     above the envelope verification height; the next block is \
                     {inclusion_height}. Send the payment as SendMessageWithPayment"
                ))
                .into());
            }
            if !v2_signed {
                return Err(RpcError::InvalidParams(
                    "Invalid sender signature: from the envelope verification height on the \
                     signature is over the version-2 envelope preimage \
                     (SPONSORED_SEND_V2_TAG || chain_id || sender_pubkey || recipient_hash || \
                     blake3(message_data) || nonce || expiry || amount, big-endian)"
                        .to_string(),
                )
                .into());
            }
        } else {
            // Below the gate, and not the version-2 form: the sender's
            // signature over the string form
            // "SUMCHAIN_SPONSORED_MSG:{nonce}:{expiry}:{recipient_hash}:{message_data_hash}",
            // under the strict rule, the rule the mempool's inclusion policy
            // applies to the same envelope, so the relay and the pool agree.
            let message_data_hash = blake3::hash(&sponsored_msg.message_data);
            let sign_message = format!(
                "SUMCHAIN_SPONSORED_MSG:{}:{}:{}:{}",
                request.nonce,
                request.expiry,
                recipient_hash_hex,
                hex::encode(message_data_hash.as_bytes())
            );

            if sumchain_crypto::verify_bytes_strict(
                sign_message.as_bytes(),
                &sig_array,
                &sender_pubkey,
            )
            .is_err()
            {
                return Err(RpcError::InvalidParams(
                    "Invalid sender signature: neither the version-2 envelope preimage nor the \
                     string form verifies"
                        .to_string(),
                )
                .into());
            }
        }

        // Check expiry
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if request.expiry < now {
            return Err(RpcError::InvalidParams(
                "Sponsored message request has expired".to_string(),
            )
            .into());
        }

        let messaging_data = MessagingTxData {
            operation: MessagingOperation::SendMessage, // Use sponsored message operation
            data: bincode::serialize(&sponsored_msg)
                .map_err(|e| RpcError::Internal(format!("Failed to serialize sponsored message: {}", e)))?,
        };

        // From here until the transaction is in the pool, one relay request at
        // a time: the envelope sequence and the sponsor nonce are both read from
        // what this node already holds, and two requests must not be given the
        // same one.
        let relay_guard = self.relay_lock.lock().await;
        let sponsor_address = sponsor_keypair.address();
        let fee = 1_000_000u128; // 0.001 Koppa fee

        if v2_envelope {
            // The envelope nonce must be the sender's next messaging nonce: the
            // committed one, extended by each version-2 envelope from this
            // sender this node's pool holds, relayed by this sponsor or any
            // other. One envelope per (sender, nonce): a second could only be
            // refused in the block, at its sponsor's expense. The pool is read
            // before the committed nonce: the node commits a block before it
            // removes the block's transactions from the pool, so a block
            // committed between the two reads is seen in one of them.
            let (committed, held) =
                self.envelope_sequence(&sender_pubkey, &sender_address, chain_id)?;
            let next = first_free_from(committed, &held);
            if sponsored_msg.nonce < committed {
                return Err(RpcError::InvalidParams(format!(
                    "Envelope nonce {} is already used: the sender's messaging nonce is {committed} \
                     (messaging_getSenderNonce)",
                    sponsored_msg.nonce
                ))
                .into());
            }
            if held.contains(&sponsored_msg.nonce) {
                return Err(RpcError::InvalidParams(format!(
                    "An envelope from this sender at nonce {} is already pending in this node's pool",
                    sponsored_msg.nonce
                ))
                .into());
            }
            if sponsored_msg.nonce != next {
                return Err(RpcError::InvalidParams(format!(
                    "Envelope nonce {} is not the sender's next messaging nonce {next} \
                     (messaging_getSenderNonce reports {committed}; each envelope from this \
                     sender pending in this node's pool adds one)",
                    sponsored_msg.nonce
                ))
                .into());
            }
            if let Some(amount) = sponsored_msg.koppa_amount {
                // Advisory preflight (the block re-checks): the named sender
                // holds the amount beyond what its envelopes already pending
                // in this node's pool name, and beyond this wrapper's fee when
                // it is this relay's own sponsor key (affordability after the
                // fee, as the block judges it). An envelope its sender cannot
                // fund is refused in the block, charged to this sponsor, and
                // spends the sender's nonce.
                let pending = self.pending_v2_envelope_amounts(&sender_pubkey, chain_id);
                let balance = self.state.get_balance(&sender_address).map_err(|e| {
                    RpcError::Internal(format!("Failed to read the sender's balance: {e}"))
                })?;
                let own_fee = if sender_address == sponsor_address {
                    fee
                } else {
                    0
                };
                if balance < amount.saturating_add(pending).saturating_add(own_fee) {
                    return Err(RpcError::InvalidParams(format!(
                        "The named sender cannot fund koppa_amount {amount}: its balance is \
                         {balance}, its envelopes pending in this node's pool already name \
                         {pending}, and this wrapper's fee from its own balance is {own_fee}"
                    ))
                    .into());
                }
            }
        } else if self.string_form_envelope_pending(&sponsored_msg) {
            // The string form carries no envelope nonce, so the sequence above
            // does not apply; a second wrapper of the same signed envelope is
            // refused while one is pending in this node's pool (a client
            // resubmitting after a restart, say).
            return Err(RpcError::InvalidParams(
                "This signed envelope is already pending in this node's pool".to_string(),
            )
            .into());
        }

        let sponsor_nonce = self.relay_sponsor_nonce(&sponsor_address, inclusion_height)?;

        // Create the messaging transaction
        // tx.from = sponsor_address (matches the signer)
        // The real message sender is in the SponsoredMessage.sender_pubkey
        let tx = TransactionV2::messaging(
            chain_id,
            sponsor_address, // Sponsor address as tx.from (matches signer)
            fee,
            sponsor_nonce,
            messaging_data,
        );

        // Sign the transaction with sponsor's key
        #[cfg(test)]
        relay_stages::record("sign");
        let signing_hash = tx.signing_hash();
        let signature = sumchain_crypto::sign(signing_hash.as_bytes(), sponsor_keypair.private_key());
        let signed_tx = SignedTransaction::new_v2(
            tx,
            *signature.as_bytes(),
            *sponsor_keypair.public_key().as_bytes(),
        );

        let tx_hash = signed_tx.hash();

        // Add to mempool. A refusal here (a full pool, or the sponsor's
        // per-sender limit) is reported, and nothing is broadcast.
        self.mempool
            .add(signed_tx.clone())
            .map_err(|e| RpcError::TxRejected(format!("Mempool rejected: {}", e)))?;
        drop(relay_guard);

        // Broadcast to network
        #[cfg(test)]
        relay_stages::record("broadcast");
        self.tx_sender
            .send(signed_tx)
            .await
            .map_err(|e| RpcError::Internal(format!("Failed to broadcast: {}", e)))?;

        tracing::info!(
            "Sponsored message submitted: {} (sponsor: {}, sender: {})",
            tx_hash,
            sponsor_address.to_base58(),
            sender_address.to_base58()
        );

        Ok(SendTxResponse {
            tx_hash: tx_hash.to_hex(),
        })
    }

    async fn messaging_register_sponsored(
        &self,
        request: SponsoredRegistrationRequest,
    ) -> std::result::Result<SponsoredRegistrationResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::{
            verify_sponsored_registration_v1, MessagingOperation, MessagingTxData,
            RegisterPublicKeySponsoredV1Data, SponsoredRegisterError, TransactionV2,
        };

        // ── Read-only preflight (issue #145). NO consensus-state write happens
        //    in this handler; registration occurs ONLY through block-ordered
        //    execution of the constructed transaction. ──

        // Chain id for the inner preimage + the outer tx.
        let chain_id = self.state.chain_id();

        // Activation state at the current tip. Refuse — BEFORE loading the
        // sponsor key, touching the mempool, consuming a nonce, or building a tx
        // — when the gate is closed (`None`) or not yet active (tip < height).
        let current_height = match BlockStore::new(&self.db).get_latest() {
            Ok(Some(block)) => block.header.height,
            Ok(None) => 0,
            Err(e) => {
                // Fail closed: a store read error must NOT be silently treated as
                // tip height 0, which could spuriously satisfy `Some(0)` and
                // activate the gate. Surface it as an RPC internal error.
                return Err(RpcError::Internal(format!(
                    "Failed to read chain tip during sponsored-registration preflight: {e}"
                ))
                .into());
            }
        };
        let gate_active = matches!(
            self.chain_params.messaging_sponsored_registration_enabled_from_height,
            Some(h) if current_height >= h
        );
        if !gate_active {
            return Ok(SponsoredRegistrationResponse {
                address: String::new(),
                success: false,
                tx_hash: None,
                error: Some(
                    "Sponsored registration is not active on this chain \
                     (messaging_sponsored_registration_enabled_from_height is unset or \
                     its activation height has not been reached)."
                        .to_string(),
                ),
            });
        }

        // Parse the registrant public key (32 bytes) and derive its address.
        let pubkey_hex = request.public_key.strip_prefix("0x").unwrap_or(&request.public_key);
        let pubkey_bytes = hex::decode(pubkey_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid public key hex: {}", e)))?;
        if pubkey_bytes.len() != 32 {
            return Ok(SponsoredRegistrationResponse {
                address: String::new(),
                success: false,
                tx_hash: None,
                error: Some("Public key must be 32 bytes".to_string()),
            });
        }
        let mut registrant_public_key: [u8; 32] = [0u8; 32];
        registrant_public_key.copy_from_slice(&pubkey_bytes);
        let registrant_address = Address::from_public_key(&registrant_public_key);

        // Parse the registrant signature (64 bytes).
        let sig_hex = request.signature.strip_prefix("0x").unwrap_or(&request.signature);
        let sig_bytes = hex::decode(sig_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid signature hex: {}", e)))?;
        if sig_bytes.len() != 64 {
            return Ok(SponsoredRegistrationResponse {
                address: registrant_address.to_base58(),
                success: false,
                tx_hash: None,
                error: Some("Signature must be 64 bytes".to_string()),
            });
        }
        let mut registrant_signature: [u8; 64] = [0u8; 64];
        registrant_signature.copy_from_slice(&sig_bytes);

        // Load the sponsor key ONLY after preflight passes.
        let sponsor_key_path = std::env::var("SUMAIL_SPONSOR_KEY")
            .unwrap_or_else(|_| "keys/sumail.json".to_string());
        let key_json = std::fs::read_to_string(&sponsor_key_path).map_err(|e| {
            RpcError::Internal(format!(
                "Sponsor key not configured. Set SUMAIL_SPONSOR_KEY env var or place key at keys/sumail.json: {}",
                e
            ))
        })?;
        let key_bytes: [u8; 32] = serde_json::from_str(&key_json)
            .map_err(|e| RpcError::Internal(format!("Invalid sponsor key format: {}", e)))?;
        let sponsor_keypair = sumchain_crypto::KeyPair::from_bytes(key_bytes);
        let sponsor_address = sponsor_keypair.address();

        // Build the V1 payload (registrant material only) and locally verify the
        // registrant signature over the exact canonical preimage bound to
        // (chain_id, sponsor_address, registrant_public_key) for fast client
        // feedback. Consensus re-verifies this strictly regardless.
        let reg = RegisterPublicKeySponsoredV1Data {
            registrant_public_key,
            registrant_signature,
        };
        match verify_sponsored_registration_v1(&reg, chain_id, &sponsor_address) {
            Ok(()) => {}
            Err(SponsoredRegisterError::InvalidPublicKey) => {
                return Ok(SponsoredRegistrationResponse {
                    address: registrant_address.to_base58(),
                    success: false,
                    tx_hash: None,
                    error: Some("Invalid registrant public key (not a canonical Ed25519 point)".to_string()),
                });
            }
            Err(SponsoredRegisterError::InvalidSignature) => {
                return Ok(SponsoredRegistrationResponse {
                    address: registrant_address.to_base58(),
                    success: false,
                    tx_hash: None,
                    error: Some(
                        "Invalid registrant signature over the RegisterPublicKeySponsoredV1 preimage \
                         (check chain_id and the relayer sponsor address)."
                            .to_string(),
                    ),
                });
            }
        }

        // Construct the RegisterPublicKeySponsoredV1 transaction as the sponsor.
        let messaging_data = MessagingTxData {
            operation: MessagingOperation::RegisterPublicKeySponsoredV1,
            data: reg.to_bytes(),
        };
        // The same sponsor key as `messaging_submitSponsored`, so the same
        // nonce allocation, under the same lock, until the transaction is in
        // the pool. A message relayed after this registration takes the next
        // sponsor nonce, which is valid only if the registration executes: a
        // registration refused in the block (an address already registered,
        // 394) is free and advances nothing. So a registration is taken only
        // for an address that is not registered and has no registration
        // pending in this node's pool, sponsored or its own. These are checked
        // under the lock, the pool before the committed state: a block committed
        // between the two reads is seen in one of them (the node commits a
        // block before it removes the block's transactions from the pool).
        let inclusion_height = self.relay_inclusion_height()?;
        let relay_guard = self.relay_lock.lock().await;
        if self.sponsored_registration_pending(&registrant_public_key, chain_id) {
            return Ok(SponsoredRegistrationResponse {
                address: registrant_address.to_base58(),
                success: false,
                tx_hash: None,
                error: Some(
                    "A sponsored registration of this public key is already pending; the \
                     address is registered once that transaction executes."
                        .to_string(),
                ),
            });
        }
        if self.direct_registration_pending(&registrant_address) {
            return Ok(SponsoredRegistrationResponse {
                address: registrant_address.to_base58(),
                success: false,
                tx_hash: None,
                error: Some(
                    "This address's own registration (RegisterPublicKey) is already pending; \
                     it is registered once that transaction executes."
                        .to_string(),
                ),
            });
        }
        let registered = MessagingStore::new(&self.db)
            .has_public_key(&registrant_address)
            .map_err(|e| {
                RpcError::Internal(format!(
                    "Failed to read the registrant's registration state: {e}"
                ))
            })?;
        if registered {
            return Ok(SponsoredRegistrationResponse {
                address: registrant_address.to_base58(),
                success: false,
                tx_hash: None,
                error: Some(
                    "This address is already registered; use UpdatePublicKey to change its key."
                        .to_string(),
                ),
            });
        }
        let sponsor_nonce = self.relay_sponsor_nonce(&sponsor_address, inclusion_height)?;
        let fee = 1_000_000u128; // 0.001 Koppa fee, same as messaging_submitSponsored.
        let tx = TransactionV2::messaging(chain_id, sponsor_address, fee, sponsor_nonce, messaging_data);
        let signing_hash = tx.signing_hash();
        let signature = sumchain_crypto::sign(signing_hash.as_bytes(), sponsor_keypair.private_key());
        let signed_tx = SignedTransaction::new_v2(
            tx,
            *signature.as_bytes(),
            *sponsor_keypair.public_key().as_bytes(),
        );
        let tx_hash = signed_tx.hash();

        // Admit to mempool + broadcast. A failure here is NOT reported as success.
        if let Err(e) = self.mempool.add(signed_tx.clone()) {
            return Ok(SponsoredRegistrationResponse {
                address: registrant_address.to_base58(),
                success: false,
                tx_hash: None,
                error: Some(format!("Mempool rejected: {}", e)),
            });
        }
        drop(relay_guard);
        if let Err(e) = self.tx_sender.send(signed_tx).await {
            // Broadcast failed after mempool admission. Roll back the local
            // admission so the tx is not left pending on this node alone —
            // leaving it would reintroduce exactly the node-local divergence
            // this subprotocol exists to prevent. Then report failure.
            self.mempool.remove(&tx_hash);
            return Ok(SponsoredRegistrationResponse {
                address: registrant_address.to_base58(),
                success: false,
                tx_hash: None,
                error: Some(format!("Failed to broadcast: {}", e)),
            });
        }

        tracing::info!(
            "Sponsored registration submitted: tx={} sponsor={} registrant={}",
            tx_hash,
            sponsor_address.to_base58(),
            registrant_address.to_base58()
        );

        // Truthful: submitted/pending, NOT already registered. The registrant's
        // key becomes live only when this tx is included and executed.
        Ok(SponsoredRegistrationResponse {
            address: registrant_address.to_base58(),
            success: true,
            tx_hash: Some(tx_hash.to_hex()),
            error: None,
        })
    }

    async fn account_get_public_key(
        &self,
        address: String,
    ) -> std::result::Result<Option<PublicKeyInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let store = MessagingStore::new(&self.db);
        match store.get_public_key(&addr) {
            Ok(Some(key)) => Ok(Some(PublicKeyInfo {
                public_key: format!("0x{}", hex::encode(key.public_key)),
                address: key.address.to_base58(),
                registered_at_block: key.registered_at_block,
                registered_at: key.registered_at,
                updated_at_block: key.updated_at_block,
            })),
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn account_get_encryption_public_key(
        &self,
        address: String,
    ) -> std::result::Result<Option<String>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;
        let registry = sumchain_state::NodeRegistryExecutor::new(self.db.clone());
        match registry
            .get_encryption_pubkey(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            Some(pk) => Ok(Some(format!("0x{}", hex::encode(pk)))),
            None => Ok(None),
        }
    }

    // ========================================================================
    // SRC-80X/81X DocClass Endpoints
    // ========================================================================

    async fn docclass_get_config(
        &self,
    ) -> std::result::Result<DocClassConfigInfo, jsonrpsee::types::ErrorObjectOwned> {
        // Read from the live `ChainParams` plumbed into `RpcServer` at
        // construction, the way `chain_getChainParams` does.
        //
        // ACTIVATION-AUDIT row AU-37: these four values were HARDCODED here --
        // a 1000 SUM minimum, `require_issuer_stake: true` and a ten-year
        // validity -- while `DocClassParams` declared all four and execution
        // read one of them. An operator querying the node was told about rules
        // that were neither the ones configured nor the ones applied. Reporting
        // the configuration is not a consensus change and is not gated; what IS
        // gated is whether execution reads `require_issuer_stake`
        // (`docclass_issuer_stake_requirement_enabled_from_height`).
        //
        // `max_credential_validity` and `initial_issuers` are still read by no
        // execution path, so this endpoint now reports the operator's own
        // configured values rather than a literal, and the row stays open on
        // them.
        //
        // #280: reporting `unwrap_or_default()` told clients about a stake rule
        // that execution does not apply when `docclass` is unset. The fields now
        // report the rules the NEXT block executes under, derived by the state
        // crate from the same parameters and gate decisions execution uses;
        // the configured values are reported separately.
        let height = self.consensus.current_height().saturating_add(1);
        let rules = sumchain_state::DocClassExecutor::effective_rules(&self.chain_params, height);
        Ok(DocClassConfigInfo {
            min_issuer_stake: rules.min_issuer_stake.to_string(),
            require_issuer_stake: rules.issuer_stake_required,
            max_credential_validity: rules.max_credential_validity.unwrap_or(0),
            admin: rules.admin.map(|a| a.to_base58()),
            configured: rules.configured,
            effective_at_height: height,
            configured_values: self.chain_params.docclass.as_ref().map(|p| {
                crate::types::DocClassConfiguredInfo {
                    min_issuer_stake: p.min_issuer_stake.to_string(),
                    require_issuer_stake: p.require_issuer_stake,
                    max_credential_validity: p.max_credential_validity,
                    admin: p.admin.clone(),
                }
            }),
        })
    }

    async fn docclass_get_summary(
        &self,
    ) -> std::result::Result<DocClassSummary, jsonrpsee::types::ErrorObjectOwned> {
        let store = DocClassStore::new(&self.db);

        // A COUNT, not a page (SC-7). `get_all().len()` built a `Vec` holding
        // every issuer in the family to produce one `u64`. Bounding the answer
        // here would make it wrong rather than short, so the reader retains
        // nothing instead of returning less.
        let total_issuers = store
            .issuers()
            .count()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        // Note: Identity/credential/revocation counts would require full iteration
        // For now, return placeholder values - in production would add count methods to stores
        Ok(DocClassSummary {
            total_identities: 0, // Would need to iterate DOCCLASS_IDENTITY_ROOTS
            total_credentials: 0, // Would need to iterate DOCCLASS_CREDENTIALS + DOCCLASS_ELIGIBILITY
            total_issuers,
            total_revocations: 0, // Would need to iterate DOCCLASS_REVOCATIONS
        })
    }

    async fn docclass_get_identity(
        &self,
        identity_id: String,
    ) -> std::result::Result<Option<DocClassIdentityInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id_bytes: [u8; 32] = hex::decode(identity_id.trim_start_matches("0x"))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid identity ID hex: {}", e)))?
            .try_into()
            .map_err(|_| RpcError::InvalidParams("Identity ID must be 32 bytes".to_string()))?;

        let store = DocClassStore::new(&self.db);
        let identity = store
            .identity_roots()
            .get(&id_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(identity.map(|i| self.identity_to_rpc_info(&i)))
    }

    async fn docclass_get_identity_by_controller(
        &self,
        controller: String,
    ) -> std::result::Result<Option<DocClassIdentityInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&controller)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid controller address: {}", e)))?;

        let store = DocClassStore::new(&self.db);
        // This method returns ONE identity and always did — it took `.next()`
        // off a `Vec` that `get_by_controller` had filled with every matching
        // root first (SC-7). Asking for a page of one stops the scan at the
        // first match. No parameter is added and no caller sees a different
        // answer: the bound is on what the node builds, not on what it says.
        let identities = store
            .identity_roots()
            .get_by_controller_paged(&addr, sumchain_storage::PageSpec::new(0, 1))
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(identities.into_iter().next().map(|i| self.identity_to_rpc_info(&i)))
    }

    async fn docclass_get_credential(
        &self,
        credential_id: String,
    ) -> std::result::Result<Option<DocClassCredentialInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id_bytes: [u8; 32] = hex::decode(credential_id.trim_start_matches("0x"))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid credential ID hex: {}", e)))?
            .try_into()
            .map_err(|_| RpcError::InvalidParams("Credential ID must be 32 bytes".to_string()))?;

        let store = DocClassStore::new(&self.db);

        // Try eligibility first
        if let Some(eligibility) = store
            .eligibility()
            .get(&id_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            return Ok(Some(self.eligibility_to_rpc_info(&eligibility)));
        }

        // Try academic credential
        if let Some(credential) = store
            .credentials()
            .get(&id_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            return Ok(Some(self.academic_to_rpc_info(&credential)));
        }

        Ok(None)
    }

    async fn docclass_get_credentials_by_subject(
        &self,
        subject_commitment: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<DocClassCredentialInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let commitment_bytes: [u8; 32] = hex::decode(subject_commitment.trim_start_matches("0x"))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid subject commitment hex: {}", e)))?
            .try_into()
            .map_err(|_| RpcError::InvalidParams("Subject commitment must be 32 bytes".to_string()))?;

        // Two stores are concatenated, so the page cannot be pushed into
        // either one alone — but each READ is now bounded by the horizon of
        // the requested page, so neither store can contribute more rows than
        // the page could possibly need (SC-7).
        let page = page_of("docclass_getCredentialsBySubject", limit, offset)?;
        let store = DocClassStore::new(&self.db);
        let horizon = sumchain_storage::PageSpec::new(0, page.offset().saturating_add(page.limit()));

        let mut results = Vec::new();

        // Get eligibility attestations by subject
        let eligibilities = store
            .eligibility()
            .get_by_subject_paged(&commitment_bytes, horizon)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        for eligibility in eligibilities {
            results.push(self.eligibility_to_rpc_info(&eligibility));
        }

        // Get academic credentials by subject
        let credentials = store
            .credentials()
            .get_by_subject_paged(&commitment_bytes, horizon)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        for credential in credentials {
            results.push(self.academic_to_rpc_info(&credential));
        }

        Ok(results.into_iter().skip(page.offset()).take(page.limit()).collect())
    }

    async fn docclass_get_credentials_by_issuer(
        &self,
        issuer: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<DocClassCredentialInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&issuer)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid issuer address: {}", e)))?;

        // As for `docclass_getCredentialsBySubject`: each of the two reads is
        // bounded by the page horizon before they are concatenated (SC-7).
        let page = page_of("docclass_getCredentialsByIssuer", limit, offset)?;
        let store = DocClassStore::new(&self.db);
        let horizon = sumchain_storage::PageSpec::new(0, page.offset().saturating_add(page.limit()));

        let mut results = Vec::new();

        // Get eligibility attestations by issuer
        let eligibilities = store
            .eligibility()
            .get_by_issuer_paged(&addr, horizon)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        for eligibility in eligibilities {
            results.push(self.eligibility_to_rpc_info(&eligibility));
        }

        // Get academic credentials by issuer
        let credentials = store
            .credentials()
            .get_by_issuer_paged(&addr, horizon)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        for credential in credentials {
            results.push(self.academic_to_rpc_info(&credential));
        }

        Ok(results.into_iter().skip(page.offset()).take(page.limit()).collect())
    }

    async fn docclass_is_credential_valid(
        &self,
        credential_id: String,
    ) -> std::result::Result<bool, jsonrpsee::types::ErrorObjectOwned> {
        let id_bytes: [u8; 32] = hex::decode(credential_id.trim_start_matches("0x"))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid credential ID hex: {}", e)))?
            .try_into()
            .map_err(|_| RpcError::InvalidParams("Credential ID must be 32 bytes".to_string()))?;

        let store = DocClassStore::new(&self.db);

        // Check if revoked via revocation store
        if store
            .revocations()
            .is_revoked(&id_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            return Ok(false);
        }

        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        // Check eligibility attestation
        if let Some(eligibility) = store
            .eligibility()
            .get(&id_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            // Check revocation status
            if !eligibility.revocation_status.is_valid() {
                return Ok(false);
            }
            // Check expiry
            if eligibility.expires_at > 0 && eligibility.expires_at < current_time {
                return Ok(false);
            }
            return Ok(true);
        }

        // Check academic credential
        if let Some(credential) = store
            .credentials()
            .get(&id_bytes)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            // Check revocation status
            if !credential.revocation_status.is_valid() {
                return Ok(false);
            }
            // Check expiry
            if credential.expires_at > 0 && credential.expires_at < current_time {
                return Ok(false);
            }
            return Ok(true);
        }

        // Credential not found
        Ok(false)
    }

    async fn docclass_get_issuer(
        &self,
        address: String,
    ) -> std::result::Result<Option<DocClassIssuerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let store = DocClassStore::new(&self.db);
        let issuer = store
            .issuers()
            .get(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(issuer.map(|i| self.issuer_to_rpc_info(&i)))
    }

    async fn docclass_get_issuers(
        &self,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<DocClassIssuerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        // This method has always ADVERTISED `limit`/`offset` — and always
        // applied them to a `Vec` that `get_all` had already filled with every
        // issuer in the family (SC-7). The skip and the take now happen inside
        // the scan, and an over-large `limit` is refused rather than accepted
        // and quietly honoured against an unbounded read.
        let page = page_of("docclass_getIssuers", limit, offset)?;
        let store = DocClassStore::new(&self.db);

        let issuers = store
            .issuers()
            .get_all_paged(page)
            .map_err(|e| RpcError::Internal(e.to_string()))?
            .iter()
            .map(|i| self.issuer_to_rpc_info(i))
            .collect();

        Ok(issuers)
    }

    async fn docclass_get_issuers_by_jurisdiction(
        &self,
        jurisdiction: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<DocClassIssuerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("docclass_getIssuersByJurisdiction", limit, offset)?;
        let store = DocClassStore::new(&self.db);

        let issuers = store
            .issuers()
            .get_by_jurisdiction_paged(&jurisdiction, page)
            .map_err(|e| RpcError::Internal(e.to_string()))?
            .iter()
            .map(|i| self.issuer_to_rpc_info(i))
            .collect();

        Ok(issuers)
    }

    // ── SRC-82X Tax registry reads (issue #26) ──────────────────────────────

    async fn tax_get_claim_type(
        &self,
        claim_type: String,
    ) -> std::result::Result<Option<TaxClaimTypeInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let store = sumchain_storage::TaxClaimTypeStore::new(&self.db);
        let entry = store.get(&claim_type).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(entry.as_ref().map(TaxClaimTypeInfo::from))
    }

    async fn tax_list_claim_types(
        &self,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<TaxClaimTypeInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("tax_listClaimTypes", limit, offset)?;
        let store = sumchain_storage::TaxClaimTypeStore::new(&self.db);
        let all = store.list_all_paged(page).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(all.iter().map(TaxClaimTypeInfo::from).collect())
    }

    async fn tax_get_issuer(
        &self,
        address: String,
    ) -> std::result::Result<Option<TaxIssuerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;
        let store = sumchain_storage::TaxIssuerStore::new(&self.db);
        let issuer = store.get(&addr).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(issuer.as_ref().map(TaxIssuerInfo::from))
    }

    async fn tax_get_active_issuers(
        &self,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<TaxIssuerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("tax_getActiveIssuers", limit, offset)?;
        let store = sumchain_storage::TaxIssuerStore::new(&self.db);
        let issuers = store.list_active_paged(page).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(issuers.iter().map(TaxIssuerInfo::from).collect())
    }

    async fn tax_get_issuers_by_class(
        &self,
        tax_class: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<TaxIssuerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("tax_getIssuersByClass", limit, offset)?;
        let class = parse_tax_issuer_class(&tax_class)
            .ok_or_else(|| RpcError::InvalidParams(format!("Unknown tax issuer class: {}", tax_class)))?;
        let store = sumchain_storage::TaxIssuerStore::new(&self.db);
        let issuers = store
            .list_by_class_paged(class, page)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(issuers.iter().map(TaxIssuerInfo::from).collect())
    }

    async fn tax_get_policy(
        &self,
        policy_id: String,
    ) -> std::result::Result<Option<TaxPolicyInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&policy_id)?;
        let store = sumchain_storage::TaxPolicyStore::new(&self.db);
        let policy = store.get(&id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(policy.as_ref().map(TaxPolicyInfo::from))
    }

    async fn tax_list_policies(
        &self,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<TaxPolicyInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("tax_listPolicies", limit, offset)?;
        let store = sumchain_storage::TaxPolicyStore::new(&self.db);
        let all = store.list_all_paged(page).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(all.iter().map(TaxPolicyInfo::from).collect())
    }

    // ── SRC-83X Equity registry reads (issue #26) ───────────────────────────

    async fn equity_get_entity(
        &self,
        subject_id: String,
    ) -> std::result::Result<Option<EquityEntityInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&subject_id)?;
        let store = sumchain_storage::EntityProfileStore::new(&self.db);
        let entity = store.get(&id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(entity.as_ref().map(EquityEntityInfo::from))
    }

    async fn equity_get_active_entities(
        &self,
    ) -> std::result::Result<Vec<EquityEntityInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let store = sumchain_storage::EntityProfileStore::new(&self.db);
        let entities = store.list_active().map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(entities.iter().map(EquityEntityInfo::from).collect())
    }

    async fn equity_get_entities_by_org_type(
        &self,
        org_type: String,
    ) -> std::result::Result<Vec<EquityEntityInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let org = parse_equity_org_type(&org_type)
            .ok_or_else(|| RpcError::InvalidParams(format!("Unknown org type: {}", org_type)))?;
        let store = sumchain_storage::EntityProfileStore::new(&self.db);
        let entities = store.list_by_org_type(org).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(entities.iter().map(EquityEntityInfo::from).collect())
    }

    async fn equity_get_entities_by_controller(
        &self,
        controller: String,
    ) -> std::result::Result<Vec<EquityEntityInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&controller)?;
        let store = sumchain_storage::EntityProfileStore::new(&self.db);
        let entities = store.get_by_controller(&addr).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(entities.iter().map(EquityEntityInfo::from).collect())
    }

    async fn equity_get_share_class(
        &self,
        class_id: String,
    ) -> std::result::Result<Option<EquityShareClassInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&class_id)?;
        let store = sumchain_storage::EquityTokenStore::new(&self.db);
        let token = store.get(&id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(token.as_ref().map(EquityShareClassInfo::from))
    }

    async fn equity_get_active_share_classes(
        &self,
    ) -> std::result::Result<Vec<EquityShareClassInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let store = sumchain_storage::EquityTokenStore::new(&self.db);
        let tokens = store.list_active().map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(tokens.iter().map(EquityShareClassInfo::from).collect())
    }

    async fn equity_get_share_classes_by_issuer(
        &self,
        issuer_subject: String,
    ) -> std::result::Result<Vec<EquityShareClassInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&issuer_subject)?;
        let store = sumchain_storage::EquityTokenStore::new(&self.db);
        let tokens = store.get_by_issuer(&id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(tokens.iter().map(EquityShareClassInfo::from).collect())
    }

    async fn equity_get_controller_config(
        &self,
        class_id: String,
    ) -> std::result::Result<Option<EquityControllerConfigInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&class_id)?;
        let store = sumchain_storage::EquityControllerStore::new(&self.db);
        let cfg = store.get(&id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(cfg.as_ref().map(EquityControllerConfigInfo::from))
    }

    // ── SRC-84X Agreement executor-link reads (issue #26) ───────────────────

    async fn agreement_get_executor_link(
        &self,
        link_id: String,
    ) -> std::result::Result<Option<ExecutorLinkInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&link_id)?;
        let store = sumchain_storage::ExecutorLinkStore::new(&self.db);
        let link = store.get(&id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(link.as_ref().map(ExecutorLinkInfo::from))
    }

    async fn agreement_get_executor_links_by_agreement(
        &self,
        agreement_id: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<ExecutorLinkInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("agreement_getExecutorLinksByAgreement", limit, offset)?;
        let id = self.parse_hex32(&agreement_id)?;
        let store = sumchain_storage::ExecutorLinkStore::new(&self.db);
        let links = store
            .get_by_agreement_paged(&id, page)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(links.iter().map(ExecutorLinkInfo::from).collect())
    }

    async fn agreement_get_executor_links_by_executor(
        &self,
        executor_address: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<ExecutorLinkInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("agreement_getExecutorLinksByExecutor", limit, offset)?;
        let addr = self.parse_address(&executor_address)?;
        let store = sumchain_storage::ExecutorLinkStore::new(&self.db);
        let links = store
            .get_by_executor_paged(&addr, page)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(links.iter().map(ExecutorLinkInfo::from).collect())
    }

    async fn agreement_get_active_executor_links(
        &self,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<ExecutorLinkInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("agreement_getActiveExecutorLinks", limit, offset)?;
        let store = sumchain_storage::ExecutorLinkStore::new(&self.db);
        let links = store.list_active_paged(page).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(links.iter().map(ExecutorLinkInfo::from).collect())
    }

    // ── SRC-86X Property asset-anchor reads (issue #26) ─────────────────────

    async fn property_get_asset(
        &self,
        asset_id: String,
    ) -> std::result::Result<Option<AssetInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&asset_id)?;
        let store = sumchain_storage::AssetStore::new(&self.db);
        let asset = store.get(&id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(asset.as_ref().map(AssetInfo::from))
    }

    async fn property_get_active_assets(
        &self,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<AssetInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("property_getActiveAssets", limit, offset)?;
        let store = sumchain_storage::AssetStore::new(&self.db);
        let assets = store.list_active_paged(page).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(assets.iter().map(AssetInfo::from).collect())
    }

    async fn property_get_assets_by_jurisdiction(
        &self,
        jurisdiction: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<AssetInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("property_getAssetsByJurisdiction", limit, offset)?;
        let store = sumchain_storage::AssetStore::new(&self.db);
        let assets = store
            .get_by_jurisdiction_paged(&jurisdiction, page)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(assets.iter().map(AssetInfo::from).collect())
    }

    // ── SRC-89X Finance issuer-registry reads (issue #26) ───────────────────

    async fn finance_get_issuer(
        &self,
        issuer_address: String,
    ) -> std::result::Result<Option<FinanceIssuerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&issuer_address)?;
        let store = sumchain_storage::FinanceIssuerStore::new(&self.db);
        let issuer = store.get(&addr).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(issuer.as_ref().map(FinanceIssuerInfo::from))
    }

    async fn finance_get_active_issuers(
        &self,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<FinanceIssuerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("finance_getActiveIssuers", limit, offset)?;
        let store = sumchain_storage::FinanceIssuerStore::new(&self.db);
        let issuers = store.list_active_paged(page).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(issuers.iter().map(FinanceIssuerInfo::from).collect())
    }

    async fn finance_get_issuers_by_jurisdiction(
        &self,
        jurisdiction: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<FinanceIssuerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("finance_getIssuersByJurisdiction", limit, offset)?;
        let store = sumchain_storage::FinanceIssuerStore::new(&self.db);
        let issuers = store
            .get_by_jurisdiction_paged(&jurisdiction, page)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(issuers.iter().map(FinanceIssuerInfo::from).collect())
    }

    // ── SRC-85X Legal case-anchor reads (issue #26) ─────────────────────────
    // Sealed cases are never returned; filtering is applied here in the RPC
    // layer (no storage change).

    async fn legal_get_case(
        &self,
        case_id: String,
    ) -> std::result::Result<Option<CaseInfo>, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::legal::CaseStatus;
        let id = self.parse_hex32(&case_id)?;
        let store = sumchain_storage::CaseStore::new(&self.db);
        let case = store.get(&id).map_err(|e| RpcError::Internal(e.to_string()))?;
        // Sealed cases must never be returned; report as not found.
        Ok(case
            .filter(|c| c.status != CaseStatus::Sealed)
            .as_ref()
            .map(CaseInfo::from))
    }

    async fn legal_get_active_cases(
        &self,
    ) -> std::result::Result<Vec<CaseInfo>, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::legal::CaseStatus;
        let store = sumchain_storage::CaseStore::new(&self.db);
        // list_active() returns open (Filed/Active) anchors; defensively drop
        // any Sealed just in case the helper contract changes.
        let cases = store.list_active().map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(cases
            .iter()
            .filter(|c| c.status != CaseStatus::Sealed)
            .map(CaseInfo::from)
            .collect())
    }

    async fn legal_get_cases_by_jurisdiction(
        &self,
        jurisdiction: String,
    ) -> std::result::Result<Vec<CaseInfo>, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::legal::CaseStatus;
        let store = sumchain_storage::CaseStore::new(&self.db);
        let cases = store
            .get_by_jurisdiction(&jurisdiction)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        // Jurisdiction index returns all statuses incl. Sealed; filter them out.
        Ok(cases
            .iter()
            .filter(|c| c.status != CaseStatus::Sealed)
            .map(CaseInfo::from)
            .collect())
    }

    // ── SRC-871 Healthcare institutional provider reads (issue #41) ──────────
    // The provider store is broad (mixes organizations and individual
    // clinicians); this RPC layer restricts results to an explicit allowlist of
    // organizational provider types. No new store/index/CF.

    async fn healthcare_get_institutional_provider(
        &self,
        provider_id: String,
    ) -> std::result::Result<Option<HealthcareProviderInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&provider_id)?;
        let store = sumchain_storage::ProviderStore::new(&self.db);
        let provider = store.get(&id).map_err(|e| RpcError::Internal(e.to_string()))?;
        // Return None (indistinguishable from not-found) for non-allowlisted
        // provider types; status-agnostic for allowlisted institutions.
        Ok(provider
            .filter(|p| is_institutional_provider(p.provider_type))
            .as_ref()
            .map(HealthcareProviderInfo::from))
    }

    async fn healthcare_get_active_institutional_providers(
        &self,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<HealthcareProviderInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("healthcare_getActiveInstitutionalProviders", limit, offset)?;
        let store = sumchain_storage::ProviderStore::new(&self.db);
        // The institutional allowlist used to be applied AFTER list_active()
        // had built every active provider; a page whose filter ran afterwards
        // would also have been a page of the wrong thing. Both predicates now
        // run inside one bounded scan, so `limit` counts the rows the caller
        // actually receives.
        let providers = store
            .list_active_filtered_paged(page, |p| is_institutional_provider(p.provider_type))
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(providers.iter().map(HealthcareProviderInfo::from).collect())
    }

    // ── On-chain governance v1 (issue #50) — builders + reads ────────────────

    async fn gov_build_create_proposal(
        &self,
        request: GovBuildCreateProposalRequest,
    ) -> std::result::Result<GovBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::governance::{
            CreateProposalRequest, ExternalRef, GovAssetKind, GovernanceOperation, GovernanceTxData,
        };
        let from = self.parse_address(&request.from)?;
        let token_id = self.parse_hex32(&request.token_id)?;
        let class = parse_gov_class(&request.class)
            .ok_or_else(|| RpcError::InvalidParams(format!("Unknown class: {}", request.class)))?;
        let execution_kind = parse_execution_kind(&request.execution_kind)
            .ok_or_else(|| RpcError::InvalidParams(format!("Unknown execution_kind: {}", request.execution_kind)))?;
        let content_hash = self.parse_hex32(&request.external_ref_content_hash)?;
        let treasury_beneficiary = match &request.treasury_beneficiary {
            Some(s) => Some(self.parse_address(s)?),
            None => None,
        };
        let req = CreateProposalRequest {
            asset: GovAssetKind::Src20Token(token_id),
            class,
            execution_kind,
            external_ref: ExternalRef { url: request.external_ref_url, content_hash },
            treasury_beneficiary,
            treasury_amount: request.treasury_amount,
        };
        let data = GovernanceTxData {
            operation: GovernanceOperation::CreateProposal,
            data: bincode::serialize(&req).map_err(|e| RpcError::Internal(e.to_string()))?,
        };
        let fee = request.fee.unwrap_or(GOV_DEFAULT_FEE);
        Ok(self.build_unsigned_governance_tx(from, fee, data)?)
    }

    async fn gov_build_cast_vote(
        &self,
        request: GovBuildCastVoteRequest,
    ) -> std::result::Result<GovBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::governance::{CastVoteRequest, GovernanceOperation, GovernanceTxData};
        let from = self.parse_address(&request.from)?;
        let proposal_id = self.parse_hex32(&request.proposal_id)?;
        let choice = parse_vote_choice(&request.choice)
            .ok_or_else(|| RpcError::InvalidParams(format!("Unknown choice: {}", request.choice)))?;
        let req = CastVoteRequest { proposal_id, choice };
        let data = GovernanceTxData {
            operation: GovernanceOperation::CastVote,
            data: bincode::serialize(&req).map_err(|e| RpcError::Internal(e.to_string()))?,
        };
        let fee = request.fee.unwrap_or(GOV_DEFAULT_FEE);
        Ok(self.build_unsigned_governance_tx(from, fee, data)?)
    }

    async fn gov_build_execute_proposal(
        &self,
        request: GovBuildExecuteProposalRequest,
    ) -> std::result::Result<GovBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::governance::{ExecuteProposalRequest, GovernanceOperation, GovernanceTxData};
        let from = self.parse_address(&request.from)?;
        let proposal_id = self.parse_hex32(&request.proposal_id)?;
        let req = ExecuteProposalRequest { proposal_id };
        let data = GovernanceTxData {
            operation: GovernanceOperation::ExecuteProposal,
            data: bincode::serialize(&req).map_err(|e| RpcError::Internal(e.to_string()))?,
        };
        let fee = request.fee.unwrap_or(GOV_DEFAULT_FEE);
        Ok(self.build_unsigned_governance_tx(from, fee, data)?)
    }

    async fn gov_build_cancel_proposal(
        &self,
        request: GovBuildCancelProposalRequest,
    ) -> std::result::Result<GovBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::governance::{CancelProposalRequest, GovernanceOperation, GovernanceTxData};
        let from = self.parse_address(&request.from)?;
        let proposal_id = self.parse_hex32(&request.proposal_id)?;
        let req = CancelProposalRequest {
            proposal_id,
            approvals: self.parse_approvals(&request.approvals)?,
        };
        let data = GovernanceTxData {
            operation: GovernanceOperation::CancelProposal,
            data: bincode::serialize(&req).map_err(|e| RpcError::Internal(e.to_string()))?,
        };
        let fee = request.fee.unwrap_or(GOV_DEFAULT_FEE);
        Ok(self.build_unsigned_governance_tx(from, fee, data)?)
    }

    // ── Governance v2: native-Koppa eligibility builders (#91) ──────────────

    async fn gov_build_register_qualifying_asset(
        &self,
        request: GovBuildRegisterQualifyingAssetRequest,
    ) -> std::result::Result<GovBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::governance::{
            GovernanceOperation, GovernanceTxData, RegisterQualifyingAssetRequest,
        };
        let from = self.parse_address(&request.from)?;
        let token_id = self.parse_hex32(&request.token_id)?;
        let req = RegisterQualifyingAssetRequest {
            token_id,
            min_balance: request.min_balance,
            effective_height: request.effective_height,
            approvals: self.parse_approvals(&request.approvals)?,
        };
        let data = GovernanceTxData {
            operation: GovernanceOperation::RegisterQualifyingAsset,
            data: bincode::serialize(&req).map_err(|e| RpcError::Internal(e.to_string()))?,
        };
        let fee = request.fee.unwrap_or(GOV_DEFAULT_FEE);
        Ok(self.build_unsigned_governance_tx(from, fee, data)?)
    }

    async fn gov_build_cast_native_vote(
        &self,
        request: GovBuildCastNativeVoteRequest,
    ) -> std::result::Result<GovBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::governance::{
            CastVoteRequest, GovernanceOperation, GovernanceTxData,
        };
        // Native votes reuse the CastVote payload path (weight = 1 per address).
        let from = self.parse_address(&request.from)?;
        let proposal_id = self.parse_hex32(&request.proposal_id)?;
        let choice = parse_vote_choice(&request.choice)
            .ok_or_else(|| RpcError::InvalidParams(format!("Unknown choice: {}", request.choice)))?;
        let req = CastVoteRequest { proposal_id, choice };
        let data = GovernanceTxData {
            operation: GovernanceOperation::CastVote,
            data: bincode::serialize(&req).map_err(|e| RpcError::Internal(e.to_string()))?,
        };
        let fee = request.fee.unwrap_or(GOV_DEFAULT_FEE);
        Ok(self.build_unsigned_governance_tx(from, fee, data)?)
    }

    async fn gov_get_native_eligibility(
        &self,
        proposal_id: String,
        address: String,
    ) -> std::result::Result<bool, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&proposal_id)?;
        let addr = self.parse_address(&address)?;
        let store = sumchain_storage::GovStore::new(&self.db);
        let w = store.get_snapshot(&id, &addr).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(matches!(w, Some(weight) if weight > 0))
    }

    async fn gov_list_qualifying_assets(
        &self,
    ) -> std::result::Result<Vec<GovQualifyingAssetInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let store = sumchain_storage::GovStore::new(&self.db);
        let assets =
            store.list_qualifying_assets().map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(assets
            .into_iter()
            .map(|a| GovQualifyingAssetInfo {
                token_id: format!("0x{}", hex::encode(a.token_id)),
                min_balance: a.min_balance.to_string(),
                effective_height: a.effective_height,
            })
            .collect())
    }

    // ── Governance v2: SRC-833 controller-attested equity vote builders (#92) ─

    async fn gov_build_register_equity_class(
        &self,
        request: GovBuildRegisterEquityClassRequest,
    ) -> std::result::Result<GovBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::governance::{
            GovernanceOperation, GovernanceTxData, RegisterEquityClassRequest,
        };
        let from = self.parse_address(&request.from)?;
        let class_id = self.parse_hex32(&request.class_id)?;
        let req = RegisterEquityClassRequest {
            class_id,
            create_threshold: request.create_threshold,
            effective_height: request.effective_height,
            approvals: self.parse_approvals(&request.approvals)?,
        };
        let data = GovernanceTxData {
            operation: GovernanceOperation::RegisterEquityClass,
            data: bincode::serialize(&req).map_err(|e| RpcError::Internal(e.to_string()))?,
        };
        let fee = request.fee.unwrap_or(GOV_DEFAULT_FEE);
        Ok(self.build_unsigned_governance_tx(from, fee, data)?)
    }

    async fn gov_build_cast_equity_vote(
        &self,
        request: GovBuildCastEquityVoteRequest,
    ) -> std::result::Result<GovBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::governance::{
            CastEquityVoteRequest, GovernanceOperation, GovernanceTxData,
        };
        let from = self.parse_address(&request.from)?;
        let proposal_id = self.parse_hex32(&request.proposal_id)?;
        let holder_commitment = self.parse_hex32(&request.holder_commitment)?;
        let controller_pubkey = self.parse_hex32(&request.controller_pubkey)?;
        let controller_sig = self.parse_sig64(&request.controller_sig)?;
        let mut merkle_path = Vec::with_capacity(request.merkle_path.len());
        for e in &request.merkle_path {
            merkle_path.push(self.parse_hex32(e)?);
        }
        let choice = parse_vote_choice(&request.choice)
            .ok_or_else(|| RpcError::InvalidParams(format!("Unknown choice: {}", request.choice)))?;
        let req = CastEquityVoteRequest {
            proposal_id,
            holder_commitment,
            shares: request.shares,
            merkle_path,
            controller_pubkey,
            controller_sig,
            choice,
        };
        let data = GovernanceTxData {
            operation: GovernanceOperation::CastEquityVote,
            data: bincode::serialize(&req).map_err(|e| RpcError::Internal(e.to_string()))?,
        };
        let fee = request.fee.unwrap_or(GOV_DEFAULT_FEE);
        Ok(self.build_unsigned_governance_tx(from, fee, data)?)
    }

    async fn gov_get_equity_class_voting(
        &self,
        class_id: String,
    ) -> std::result::Result<Option<GovEquityClassVotingInfo>, jsonrpsee::types::ErrorObjectOwned>
    {
        let cid = self.parse_hex32(&class_id)?;
        let equity = sumchain_storage::EquityStore::new(&self.db);
        let token = equity.tokens().get(&cid).map_err(|e| RpcError::Internal(e.to_string()))?;
        let Some(token) = token else { return Ok(None) };
        // Chain-derived balances root — no holder table is ever returned.
        let root = sumchain_storage::equity_balances_root(&self.db, &cid)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(Some(GovEquityClassVotingInfo {
            class_id: format!("0x{}", hex::encode(cid)),
            balances_root: format!("0x{}", hex::encode(root)),
            votes_per_share: token.votes_per_share,
            voting: token.votes_per_share > 0,
        }))
    }

    // ── OmniNode Inference Settlement (issue #61) ───────────────────────────

    async fn omninode_get_inference_session(
        &self,
        session_id: String,
    ) -> std::result::Result<Option<crate::inference_settlement_types::InferenceSessionInfo>, jsonrpsee::types::ErrorObjectOwned>
    {
        use crate::inference_settlement_types::{
            InferenceBondRequirementInfo, InferenceConsistencyInfo, InferenceSessionInfo,
        };
        let exec = sumchain_state::inference_settlement_executor::InferenceSettlementExecutor::new(
            self.db.clone(),
        );
        let s = exec.get_session(&session_id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(s.map(|s| InferenceSessionInfo {
            session_id: s.session_id,
            funder: s.funder.to_base58(),
            reward_per_verifier: s.reward_per_verifier,
            max_verifiers: s.max_verifiers,
            remaining_escrow: s.remaining_escrow,
            claims_count: s.claims_count,
            dispute_window_blocks: s.dispute_window_blocks,
            status: format!("{:?}", s.status),
            created_at_height: s.created_at_height,
            expires_at_height: s.expires_at_height,
            consistency: s.consistency.map(|c| InferenceConsistencyInfo {
                min_matching_verifiers: c.min_matching_verifiers,
                threshold_bps: c.threshold_bps,
            }),
            bond_requirement: s.bond_requirement.map(|b| InferenceBondRequirementInfo {
                min_bond: b.min_bond,
                slash_bps_on_denied_dispute: b.slash_bps_on_denied_dispute,
            }),
        }))
    }

    async fn omninode_get_inference_claims(
        &self,
        session_id: String,
    ) -> std::result::Result<Vec<crate::inference_settlement_types::InferenceClaimInfo>, jsonrpsee::types::ErrorObjectOwned>
    {
        use crate::inference_settlement_types::InferenceClaimInfo;
        let exec = sumchain_state::inference_settlement_executor::InferenceSettlementExecutor::new(
            self.db.clone(),
        );
        let claims = exec.list_claims(&session_id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(claims
            .into_iter()
            .map(|c| InferenceClaimInfo {
                session_id: c.session_id,
                verifier: c.verifier.to_base58(),
                amount: c.amount,
                claimed_at_height: c.claimed_at_height,
                status: format!("{:?}", c.status),
            })
            .collect())
    }

    async fn omninode_get_inference_disputes(
        &self,
        session_id: String,
    ) -> std::result::Result<Vec<crate::inference_settlement_types::InferenceDisputeInfo>, jsonrpsee::types::ErrorObjectOwned>
    {
        use crate::inference_settlement_types::InferenceDisputeInfo;
        let exec = sumchain_state::inference_settlement_executor::InferenceSettlementExecutor::new(
            self.db.clone(),
        );
        let disputes =
            exec.list_disputes(&session_id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(disputes
            .into_iter()
            .map(|d| InferenceDisputeInfo {
                session_id: d.session_id,
                verifier: d.verifier.to_base58(),
                opener: d.opener.to_base58(),
                evidence_commitment: format!("0x{}", hex::encode(d.evidence_commitment)),
                status: format!("{:?}", d.status),
                opened_at_height: d.opened_at_height,
                resolved_at_height: d.resolved_at_height,
                allow_claim: d.allow_claim,
            })
            .collect())
    }

    async fn omninode_get_claimable_reward(
        &self,
        session_id: String,
        verifier: String,
    ) -> std::result::Result<crate::inference_settlement_types::ClaimableRewardInfo, jsonrpsee::types::ErrorObjectOwned>
    {
        use crate::inference_settlement_types::{ClaimConsistencyEval, ClaimableRewardInfo};
        use sumchain_primitives::inference_attestation::inference_attestation_key;
        use sumchain_primitives::inference_settlement::InferenceDisputeStatus;

        let v = self.parse_address(&verifier)?;
        let sexec = sumchain_state::inference_settlement_executor::InferenceSettlementExecutor::new(
            self.db.clone(),
        );
        let aexec = sumchain_state::inference_attestation_executor::InferenceAttestationExecutor::new(
            self.db.clone(),
        );
        // A maturity height embeds the local-depth finality count, so a
        // response that carries one names that rule (#270); one without a
        // maturity height makes no finality claim and is unchanged.
        let mechanism = self.consensus.finality_mechanism().name();
        let base = |eligible, amount, unlock: Option<u64>, reason: &str| ClaimableRewardInfo {
            session_id: session_id.clone(),
            verifier: v.to_base58(),
            eligible,
            amount,
            unlock_height: unlock,
            reason: reason.to_string(),
            consistency: None,
            bond: None,
            finality_mechanism: unlock.map(|_| mechanism.to_string()),
        };

        let session = match sexec.get_session(&session_id).map_err(|e| RpcError::Internal(e.to_string()))? {
            Some(s) => s,
            None => return Ok(base(false, None, None, "session not found")),
        };
        if !matches!(session.status, sumchain_primitives::InferenceSessionStatus::Open) {
            return Ok(base(false, None, None, "session not open"));
        }
        let att = aexec
            .get(&inference_attestation_key(&session_id, &v))
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        let att = match att {
            Some(a) => a,
            None => return Ok(base(false, None, None, "no attestation for verifier")),
        };
        // Maturity = finality (attestation finalized) + dispute window elapsed.
        let unlock = att
            .included_at_height
            .saturating_add(self.consensus.finality_depth())
            .saturating_add(session.dispute_window_blocks);
        if sexec.get_claim(&session_id, &v).map_err(|e| RpcError::Internal(e.to_string()))?.is_some() {
            return Ok(base(false, None, Some(unlock), "already claimed"));
        }
        if let Some(d) = sexec.get_dispute(&session_id, &v).map_err(|e| RpcError::Internal(e.to_string()))? {
            match d.status {
                InferenceDisputeStatus::Open => return Ok(base(false, None, Some(unlock), "blocked by open dispute")),
                InferenceDisputeStatus::ResolvedDenyClaim => return Ok(base(false, None, Some(unlock), "claim denied by dispute")),
                InferenceDisputeStatus::ResolvedAllowClaim => {}
            }
        }
        if session.claims_count >= session.max_verifiers {
            return Ok(base(false, None, Some(unlock), "max_verifiers reached"));
        }
        if session.remaining_escrow < session.reward_per_verifier {
            return Ok(base(false, None, Some(unlock), "insufficient remaining escrow"));
        }
        let current = self.consensus.current_height();
        if current < unlock {
            return Ok(base(false, Some(session.reward_per_verifier), Some(unlock), "not yet mature"));
        }
        use crate::inference_settlement_types::ClaimBondEval;
        // Evaluation mirrors the executor's claim order: consistency (#77) decides
        // eligibility first, then the bond requirement (#78). Both evals are surfaced
        // for observability; the first unsatisfied one flips `eligible` false.
        let mut consistency_eval: Option<ClaimConsistencyEval> = None;
        let mut consistency_ok = true;
        if let Some(cfg) = session.consistency {
            let matching = sexec
                .consistency_group_size(&session_id, &att.digest, current, self.consensus.finality_depth())
                .map_err(|e| RpcError::Internal(e.to_string()))?;
            let meets_min = matching >= cfg.min_matching_verifiers;
            let meets_bps = cfg.threshold_bps == 0
                || (matching as u64 * 10_000
                    >= session.max_verifiers as u64 * cfg.threshold_bps as u64);
            consistency_ok = meets_min && meets_bps;
            consistency_eval = Some(ClaimConsistencyEval {
                required_min: cfg.min_matching_verifiers,
                threshold_bps: cfg.threshold_bps,
                max_verifiers: session.max_verifiers,
                matching_count: matching,
                satisfied: consistency_ok,
            });
        }

        let mut bond_eval: Option<ClaimBondEval> = None;
        let mut bond_ok = true;
        if let Some(req_bond) = session.bond_requirement {
            let record = sexec.get_verifier(&v).map_err(|e| RpcError::Internal(e.to_string()))?;
            let (status, bond_val, satisfied) = match &record {
                None => ("unregistered".to_string(), None, false),
                Some(r) => {
                    let active = matches!(r.status, sumchain_primitives::InferenceVerifierStatus::Active);
                    let ok = active && r.bond >= req_bond.min_bond;
                    (format!("{:?}", r.status), Some(r.bond), ok)
                }
            };
            bond_ok = satisfied;
            bond_eval = Some(ClaimBondEval {
                required_min: req_bond.min_bond,
                verifier_bond: bond_val,
                status,
                satisfied,
            });
        }

        let eligible = consistency_ok && bond_ok;
        let reason = if !consistency_ok {
            "insufficient consistency"
        } else if !bond_ok {
            "insufficient verifier bond"
        } else {
            "eligible"
        };
        Ok(ClaimableRewardInfo {
            session_id: session_id.clone(),
            verifier: v.to_base58(),
            eligible,
            amount: Some(session.reward_per_verifier),
            unlock_height: Some(unlock),
            reason: reason.to_string(),
            consistency: consistency_eval,
            bond: bond_eval,
            finality_mechanism: Some(mechanism.to_string()),
        })
    }

    async fn omninode_get_inference_consistency(
        &self,
        session_id: String,
    ) -> std::result::Result<crate::inference_settlement_types::InferenceConsistencyReport, jsonrpsee::types::ErrorObjectOwned>
    {
        use crate::inference_settlement_types::{
            InferenceConsistencyGroupInfo, InferenceConsistencyInfo, InferenceConsistencyReport,
        };
        use sumchain_primitives::inference_attestation::inference_attestation_key;
        use sumchain_primitives::inference_settlement::InferenceDisputeStatus;

        let sexec = sumchain_state::inference_settlement_executor::InferenceSettlementExecutor::new(
            self.db.clone(),
        );
        let aexec = sumchain_state::inference_attestation_executor::InferenceAttestationExecutor::new(
            self.db.clone(),
        );
        let session = sexec
            .get_session(&session_id)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        let (consistency, max_verifiers) = match &session {
            Some(s) => (
                s.consistency.map(|c| InferenceConsistencyInfo {
                    min_matching_verifiers: c.min_matching_verifiers,
                    threshold_bps: c.threshold_bps,
                }),
                s.max_verifiers,
            ),
            None => (None, 0),
        };

        let hx = |b: &[u8; 32]| format!("0x{}", hex::encode(b));
        let height = self.consensus.current_height();
        let finality_depth = self.consensus.finality_depth();

        // Group verifiers by the full digest tuple. Keyed by the concatenated
        // 128 bytes so `response_hash` alone never merges distinct tuples.
        let mut groups: std::collections::HashMap<[u8; 128], (sumchain_primitives::inference_attestation::InferenceAttestationDigest, Vec<String>, u32)> =
            std::collections::HashMap::new();
        for vf in aexec
            .list_verifiers_by_session(&session_id)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            let att = match aexec
                .get(&inference_attestation_key(&session_id, &vf))
                .map_err(|e| RpcError::Internal(e.to_string()))?
            {
                Some(a) => a,
                None => continue,
            };
            let mut key = [0u8; 128];
            key[..32].copy_from_slice(&att.digest.model_hash);
            key[32..64].copy_from_slice(&att.digest.manifest_root);
            key[64..96].copy_from_slice(&att.digest.response_hash);
            key[96..].copy_from_slice(&att.digest.proof_root);
            // Eligible = finalized at current height AND not open/denied disputed.
            let finalized = att.included_at_height.saturating_add(finality_depth) <= height;
            let disputed = matches!(
                sexec
                    .get_dispute(&session_id, &vf)
                    .map_err(|e| RpcError::Internal(e.to_string()))?
                    .map(|d| d.status),
                Some(InferenceDisputeStatus::Open) | Some(InferenceDisputeStatus::ResolvedDenyClaim)
            );
            let entry = groups
                .entry(key)
                .or_insert_with(|| (att.digest.clone(), Vec::new(), 0));
            entry.1.push(vf.to_base58());
            if finalized && !disputed {
                entry.2 = entry.2.saturating_add(1);
            }
        }

        let mut groups: Vec<InferenceConsistencyGroupInfo> = groups
            .into_values()
            .map(|(digest, verifiers, eligible)| InferenceConsistencyGroupInfo {
                model_hash: hx(&digest.model_hash),
                manifest_root: hx(&digest.manifest_root),
                response_hash: hx(&digest.response_hash),
                proof_root: hx(&digest.proof_root),
                verifier_count: verifiers.len() as u32,
                eligible_count: eligible,
                verifiers,
            })
            .collect();
        // Deterministic ordering: eligible desc, then total desc, then tuple hex.
        groups.sort_by(|a, b| {
            b.eligible_count
                .cmp(&a.eligible_count)
                .then(b.verifier_count.cmp(&a.verifier_count))
                .then(a.model_hash.cmp(&b.model_hash))
                .then(a.response_hash.cmp(&b.response_hash))
                .then(a.proof_root.cmp(&b.proof_root))
        });

        Ok(InferenceConsistencyReport {
            session_id,
            consistency,
            max_verifiers,
            groups,
            finality_mechanism: self.consensus.finality_mechanism().name().to_string(),
        })
    }

    async fn omninode_build_open_inference_session(
        &self,
        request: crate::inference_settlement_types::OmniBuildOpenSessionRequest,
    ) -> std::result::Result<crate::inference_settlement_types::OmniSettlementBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_primitives::inference_settlement::*;
        let from = self.parse_address(&request.from)?;
        let op = InferenceSettlementOperation::OpenSession(OpenInferenceSessionRequest {
            session_id: request.session_id,
            reward_per_verifier: request.reward_per_verifier,
            max_verifiers: request.max_verifiers,
            dispute_window_blocks: request.dispute_window_blocks,
            expires_at_height: request.expires_at_height,
            deposit: request.deposit,
            consistency: request.consistency.map(|c| InferenceConsistencyConfig {
                min_matching_verifiers: c.min_matching_verifiers,
                threshold_bps: c.threshold_bps,
            }),
            bond_requirement: request.bond_requirement.map(|b| InferenceVerifierBondRequirement {
                min_bond: b.min_bond,
                slash_bps_on_denied_dispute: b.slash_bps_on_denied_dispute,
            }),
        });
        self.build_unsigned_settlement_tx(from, request.fee.unwrap_or(GOV_DEFAULT_FEE), op)
    }

    async fn omninode_build_fund_inference_session(
        &self,
        request: crate::inference_settlement_types::OmniBuildFundSessionRequest,
    ) -> std::result::Result<crate::inference_settlement_types::OmniSettlementBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_primitives::inference_settlement::*;
        let from = self.parse_address(&request.from)?;
        let op = InferenceSettlementOperation::FundSession(FundInferenceSessionRequest {
            session_id: request.session_id,
            amount: request.amount,
        });
        self.build_unsigned_settlement_tx(from, request.fee.unwrap_or(GOV_DEFAULT_FEE), op)
    }

    async fn omninode_build_claim_inference_reward(
        &self,
        request: crate::inference_settlement_types::OmniBuildClaimRewardRequest,
    ) -> std::result::Result<crate::inference_settlement_types::OmniSettlementBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_primitives::inference_settlement::*;
        let from = self.parse_address(&request.from)?;
        let op = InferenceSettlementOperation::ClaimReward(ClaimInferenceRewardRequest {
            session_id: request.session_id,
        });
        self.build_unsigned_settlement_tx(from, request.fee.unwrap_or(GOV_DEFAULT_FEE), op)
    }

    async fn omninode_build_open_inference_dispute(
        &self,
        request: crate::inference_settlement_types::OmniBuildOpenDisputeRequest,
    ) -> std::result::Result<crate::inference_settlement_types::OmniSettlementBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_primitives::inference_settlement::*;
        let from = self.parse_address(&request.from)?;
        let verifier = self.parse_address(&request.verifier)?;
        let evidence_commitment = self.parse_hex32(&request.evidence_commitment)?;
        let op = InferenceSettlementOperation::OpenDispute(OpenInferenceDisputeRequest {
            session_id: request.session_id,
            verifier,
            evidence_commitment,
        });
        self.build_unsigned_settlement_tx(from, request.fee.unwrap_or(GOV_DEFAULT_FEE), op)
    }

    async fn omninode_build_resolve_inference_dispute(
        &self,
        request: crate::inference_settlement_types::OmniBuildResolveDisputeRequest,
    ) -> std::result::Result<crate::inference_settlement_types::OmniSettlementBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_primitives::inference_settlement::*;
        let from = self.parse_address(&request.from)?;
        let verifier = self.parse_address(&request.verifier)?;
        let approvals = self.parse_approvals(&request.approvals)?;
        let op = InferenceSettlementOperation::ResolveDispute(ResolveInferenceDisputeRequest {
            session_id: request.session_id,
            verifier,
            allow_claim: request.allow_claim,
            approvals,
        });
        self.build_unsigned_settlement_tx(from, request.fee.unwrap_or(GOV_DEFAULT_FEE), op)
    }

    async fn omninode_build_refund_inference_session(
        &self,
        request: crate::inference_settlement_types::OmniBuildRefundSessionRequest,
    ) -> std::result::Result<crate::inference_settlement_types::OmniSettlementBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_primitives::inference_settlement::*;
        let from = self.parse_address(&request.from)?;
        let op = InferenceSettlementOperation::RefundSession(RefundInferenceSessionRequest {
            session_id: request.session_id,
        });
        self.build_unsigned_settlement_tx(from, request.fee.unwrap_or(GOV_DEFAULT_FEE), op)
    }

    // ── Verifier bonding (issue #78) ──
    async fn omninode_get_verifier(
        &self,
        verifier: String,
    ) -> std::result::Result<Option<crate::inference_settlement_types::InferenceVerifierInfo>, jsonrpsee::types::ErrorObjectOwned>
    {
        use crate::inference_settlement_types::InferenceVerifierInfo;
        let v = self.parse_address(&verifier)?;
        let sexec = sumchain_state::inference_settlement_executor::InferenceSettlementExecutor::new(
            self.db.clone(),
        );
        let r = sexec.get_verifier(&v).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(r.map(|r| InferenceVerifierInfo {
            verifier: r.verifier.to_base58(),
            bond: r.bond,
            status: format!("{:?}", r.status),
            registered_at_height: r.registered_at_height,
            unbonding_started_height: r.unbonding_started_height,
            unlock_height: r.unlock_height,
        }))
    }

    async fn omninode_build_register_verifier(
        &self,
        request: crate::inference_settlement_types::OmniBuildRegisterVerifierRequest,
    ) -> std::result::Result<crate::inference_settlement_types::OmniSettlementBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_primitives::inference_settlement::*;
        let from = self.parse_address(&request.from)?;
        let op = InferenceSettlementOperation::RegisterVerifier(RegisterVerifierRequest {
            bond: request.bond,
        });
        self.build_unsigned_settlement_tx(from, request.fee.unwrap_or(GOV_DEFAULT_FEE), op)
    }

    async fn omninode_build_add_verifier_bond(
        &self,
        request: crate::inference_settlement_types::OmniBuildAddVerifierBondRequest,
    ) -> std::result::Result<crate::inference_settlement_types::OmniSettlementBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_primitives::inference_settlement::*;
        let from = self.parse_address(&request.from)?;
        let op = InferenceSettlementOperation::AddVerifierBond(AddVerifierBondRequest {
            amount: request.amount,
        });
        self.build_unsigned_settlement_tx(from, request.fee.unwrap_or(GOV_DEFAULT_FEE), op)
    }

    async fn omninode_build_begin_verifier_unbond(
        &self,
        request: crate::inference_settlement_types::OmniBuildVerifierBondActionRequest,
    ) -> std::result::Result<crate::inference_settlement_types::OmniSettlementBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_primitives::inference_settlement::*;
        let from = self.parse_address(&request.from)?;
        self.build_unsigned_settlement_tx(
            from,
            request.fee.unwrap_or(GOV_DEFAULT_FEE),
            InferenceSettlementOperation::BeginVerifierUnbond,
        )
    }

    async fn omninode_build_withdraw_verifier_bond(
        &self,
        request: crate::inference_settlement_types::OmniBuildVerifierBondActionRequest,
    ) -> std::result::Result<crate::inference_settlement_types::OmniSettlementBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_primitives::inference_settlement::*;
        let from = self.parse_address(&request.from)?;
        self.build_unsigned_settlement_tx(
            from,
            request.fee.unwrap_or(GOV_DEFAULT_FEE),
            InferenceSettlementOperation::WithdrawVerifierBond,
        )
    }

    async fn gov_get_proposal(
        &self,
        proposal_id: String,
    ) -> std::result::Result<Option<GovProposalInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&proposal_id)?;
        let store = sumchain_storage::GovStore::new(&self.db);
        let p = store.get_proposal(&id).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(p.as_ref().map(GovProposalInfo::from))
    }

    async fn gov_list_proposals(
        &self,
    ) -> std::result::Result<Vec<GovProposalInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let store = sumchain_storage::GovStore::new(&self.db);
        let all = store.list_proposals().map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(all.iter().map(GovProposalInfo::from).collect())
    }

    async fn gov_list_active_proposals(
        &self,
    ) -> std::result::Result<Vec<GovProposalInfo>, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::governance::GovProposalStatus;
        let store = sumchain_storage::GovStore::new(&self.db);
        let active = store
            .list_proposals_by_status(GovProposalStatus::Voting)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(active.iter().map(GovProposalInfo::from).collect())
    }

    async fn registry_dry_run_admit(
        &self,
        request: crate::registry_types::RegistryDryRunRequest,
    ) -> std::result::Result<
        crate::registry_types::RegistryDryRunResponse,
        jsonrpsee::types::ErrorObjectOwned,
    > {
        // Two reads and a pure function: the request's bytes, the latest
        // height, and `registry_types::dry_run_response`, which applies the
        // canonical `dry_run_admit`. No store is opened for writing, no
        // transaction is built or submitted, and no registry status changes.
        let record = crate::registry_types::parse_record_hex(&request.record)
            .map_err(RpcError::InvalidParams)?;
        let chain_height = BlockStore::new(&self.db)
            .get_latest_height()
            .map_err(|e| RpcError::Internal(e.to_string()))?
            .unwrap_or(0);
        Ok(crate::registry_types::dry_run_response(&record, chain_height))
    }

    async fn registry_get_record(
        &self,
        id: String,
    ) -> std::result::Result<
        Option<crate::registry_types::RegistryRecordView>,
        jsonrpsee::types::ErrorObjectOwned,
    > {
        let id = self.parse_hex32(&id)?;
        let held = crate::registry_types::read_record(&self.db, &id)?;
        Ok(held.as_ref().map(crate::registry_types::record_view))
    }

    async fn registry_get_records(
        &self,
        start_after: Option<String>,
        limit: Option<u32>,
    ) -> std::result::Result<
        Vec<crate::registry_types::RegistryRecordView>,
        jsonrpsee::types::ErrorObjectOwned,
    > {
        let start_after = start_after
            .as_deref()
            .map(|s| self.parse_hex32(s))
            .transpose()?;
        let page = page_of("registry_getRecords", limit, None)?;
        let records =
            crate::registry_types::read_records(&self.db, start_after.as_ref(), page.limit())?;
        Ok(records
            .iter()
            .map(crate::registry_types::record_view)
            .collect())
    }

    async fn gov_get_tally(
        &self,
        proposal_id: String,
    ) -> std::result::Result<Option<GovTallyInfo>, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::governance::VoteChoice;
        let id = self.parse_hex32(&proposal_id)?;
        let store = sumchain_storage::GovStore::new(&self.db);
        if store.get_proposal(&id).map_err(|e| RpcError::Internal(e.to_string()))?.is_none() {
            return Ok(None);
        }
        let snapshot_total: u128 = store
            .list_snapshot(&id)
            .map_err(|e| RpcError::Internal(e.to_string()))?
            .iter()
            .map(|(_, w)| *w)
            .sum();
        let (mut yes, mut no, mut abstain): (u128, u128, u128) = (0, 0, 0);
        for v in store.list_votes(&id).map_err(|e| RpcError::Internal(e.to_string()))? {
            match v.choice {
                VoteChoice::Yes => yes += v.weight,
                VoteChoice::No => no += v.weight,
                VoteChoice::Abstain => abstain += v.weight,
            }
        }
        let participation = yes + no + abstain;
        let (quorum_met, passed, projected_status) = match self.chain_params.governance.as_ref() {
            Some(gp) => {
                if participation == 0 {
                    (Some(false), Some(false), "Expired".to_string())
                } else {
                    let q = participation.saturating_mul(10_000)
                        >= (gp.quorum_bps as u128).saturating_mul(snapshot_total);
                    let p = yes.saturating_mul(10_000)
                        >= (gp.pass_threshold_bps as u128).saturating_mul(yes + no);
                    let status = if !q {
                        "QuorumNotMet"
                    } else if p {
                        "Passed"
                    } else {
                        "Rejected"
                    };
                    (Some(q), Some(p), status.to_string())
                }
            }
            None => (None, None, "CountsOnly".to_string()),
        };
        Ok(Some(GovTallyInfo {
            proposal_id: format!("0x{}", hex::encode(id)),
            snapshot_total: snapshot_total.to_string(),
            yes: yes.to_string(),
            no: no.to_string(),
            abstain: abstain.to_string(),
            participation: participation.to_string(),
            quorum_met,
            passed,
            projected_status,
        }))
    }

    async fn gov_get_vote(
        &self,
        proposal_id: String,
        voter: String,
    ) -> std::result::Result<Option<GovVoteInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&proposal_id)?;
        let addr = self.parse_address(&voter)?;
        let store = sumchain_storage::GovStore::new(&self.db);
        let v = store.get_vote(&id, &addr).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(v.as_ref().map(GovVoteInfo::from))
    }

    async fn gov_get_voting_power(
        &self,
        proposal_id: String,
        holder: String,
    ) -> std::result::Result<Option<GovVotingPowerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&proposal_id)?;
        let addr = self.parse_address(&holder)?;
        let store = sumchain_storage::GovStore::new(&self.db);
        let w = store.get_snapshot(&id, &addr).map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(w.map(|weight| GovVotingPowerInfo {
            proposal_id: format!("0x{}", hex::encode(id)),
            holder: addr.to_base58(),
            weight: weight.to_string(),
        }))
    }

    async fn gov_list_eligible_assets(
        &self,
    ) -> std::result::Result<Vec<GovAssetInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let store = sumchain_storage::GovStore::new(&self.db);
        let assets = store.list_assets().map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(assets.iter().map(GovAssetInfo::from).collect())
    }

    async fn docclass_can_issue(
        &self,
        issuer: String,
        subcode: u16,
        jurisdiction: String,
    ) -> std::result::Result<bool, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&issuer)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid issuer address: {}", e)))?;

        let doc_subcode = sumchain_primitives::DocSubcode::from_u16(subcode)
            .ok_or_else(|| RpcError::InvalidParams(format!("Invalid subcode: {}", subcode)))?;

        let store = DocClassStore::new(&self.db);
        store
            .issuers()
            .can_issue_subcode(&addr, doc_subcode, &jurisdiction)
            .map_err(|e| RpcError::Internal(e.to_string()).into())
    }

    // ========================================================================
    // Transaction History Endpoints Implementation
    // ========================================================================

    async fn sum_get_transactions_by_address(
        &self,
        address: String,
        limit: Option<u32>,
        offset: Option<u64>,
    ) -> std::result::Result<TransactionHistoryResponse, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let limit = limit.unwrap_or(50).min(100) as usize;
        let offset = offset.unwrap_or(0);

        let tx_index_store = TxIndexStore::new(&self.db);
        let (entries, has_more) = tx_index_store
            .get_transactions_by_address(&addr, None, limit + 1)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let tx_store = TxStore::new(&self.db);
        let block_store = BlockStore::new(&self.db);
        let receipt_store = ReceiptStore::new(&self.db);

        let mut transactions = Vec::new();
        for entry in entries.into_iter().skip(offset as usize).take(limit) {
            if let Ok(Some(tx)) = tx_store.get(&entry.tx_hash) {
                let status = receipt_store
                    .get(&entry.tx_hash)
                    .ok()
                    .flatten()
                    .map(|r| format!("{:?}", r.status))
                    .unwrap_or_else(|| "unknown".to_string());

                let timestamp = block_store
                    .get_by_height(entry.block_height)
                    .ok()
                    .flatten()
                    .map(|b| b.header.timestamp)
                    .unwrap_or(0);

                let (tx_type, action, asset_ref, asset_kind) = Self::tx_semantics(&tx);
                transactions.push(TransactionHistoryEntry {
                    tx_hash: entry.tx_hash.to_hex(),
                    block_height: entry.block_height,
                    tx_index: entry.tx_index,
                    from: tx.sender().to_base58(),
                    to: tx.recipient().map(|a| a.to_base58()).unwrap_or_default(),
                    amount: tx.amount().to_string(),
                    fee: tx.fee().to_string(),
                    status,
                    timestamp,
                    tx_type,
                    action,
                    asset_ref,
                    asset_kind,
                });
            }
        }

        let total_count = tx_index_store
            .get_transaction_count(&addr)
            .unwrap_or(0);

        Ok(TransactionHistoryResponse {
            address: addr.to_base58(),
            transactions,
            total_count,
            has_more,
            offset,
            limit: limit as u32,
        })
    }

    async fn sum_get_transactions_by_sender(
        &self,
        address: String,
        limit: Option<u32>,
        offset: Option<u64>,
    ) -> std::result::Result<TransactionHistoryResponse, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let limit = limit.unwrap_or(50).min(100) as usize;
        let offset = offset.unwrap_or(0);

        let tx_index_store = TxIndexStore::new(&self.db);
        let (entries, has_more) = tx_index_store
            .get_transactions_by_sender(&addr, None, limit + 1)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let tx_store = TxStore::new(&self.db);
        let block_store = BlockStore::new(&self.db);
        let receipt_store = ReceiptStore::new(&self.db);

        let mut transactions = Vec::new();
        for entry in entries.into_iter().skip(offset as usize).take(limit) {
            if let Ok(Some(tx)) = tx_store.get(&entry.tx_hash) {
                let status = receipt_store
                    .get(&entry.tx_hash)
                    .ok()
                    .flatten()
                    .map(|r| format!("{:?}", r.status))
                    .unwrap_or_else(|| "unknown".to_string());

                let timestamp = block_store
                    .get_by_height(entry.block_height)
                    .ok()
                    .flatten()
                    .map(|b| b.header.timestamp)
                    .unwrap_or(0);

                let (tx_type, action, asset_ref, asset_kind) = Self::tx_semantics(&tx);
                transactions.push(TransactionHistoryEntry {
                    tx_hash: entry.tx_hash.to_hex(),
                    block_height: entry.block_height,
                    tx_index: entry.tx_index,
                    from: tx.sender().to_base58(),
                    to: tx.recipient().map(|a| a.to_base58()).unwrap_or_default(),
                    amount: tx.amount().to_string(),
                    fee: tx.fee().to_string(),
                    status,
                    timestamp,
                    tx_type,
                    action,
                    asset_ref,
                    asset_kind,
                });
            }
        }

        Ok(TransactionHistoryResponse {
            address: addr.to_base58(),
            transactions,
            total_count: 0, // Not computed for sender-only queries
            has_more,
            offset,
            limit: limit as u32,
        })
    }

    async fn sum_get_transactions_by_recipient(
        &self,
        address: String,
        limit: Option<u32>,
        offset: Option<u64>,
    ) -> std::result::Result<TransactionHistoryResponse, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let limit = limit.unwrap_or(50).min(100) as usize;
        let offset = offset.unwrap_or(0);

        let tx_index_store = TxIndexStore::new(&self.db);
        let (entries, has_more) = tx_index_store
            .get_transactions_by_recipient(&addr, None, limit + 1)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let tx_store = TxStore::new(&self.db);
        let block_store = BlockStore::new(&self.db);
        let receipt_store = ReceiptStore::new(&self.db);

        let mut transactions = Vec::new();
        for entry in entries.into_iter().skip(offset as usize).take(limit) {
            if let Ok(Some(tx)) = tx_store.get(&entry.tx_hash) {
                let status = receipt_store
                    .get(&entry.tx_hash)
                    .ok()
                    .flatten()
                    .map(|r| format!("{:?}", r.status))
                    .unwrap_or_else(|| "unknown".to_string());

                let timestamp = block_store
                    .get_by_height(entry.block_height)
                    .ok()
                    .flatten()
                    .map(|b| b.header.timestamp)
                    .unwrap_or(0);

                let (tx_type, action, asset_ref, asset_kind) = Self::tx_semantics(&tx);
                transactions.push(TransactionHistoryEntry {
                    tx_hash: entry.tx_hash.to_hex(),
                    block_height: entry.block_height,
                    tx_index: entry.tx_index,
                    from: tx.sender().to_base58(),
                    to: tx.recipient().map(|a| a.to_base58()).unwrap_or_default(),
                    amount: tx.amount().to_string(),
                    fee: tx.fee().to_string(),
                    status,
                    timestamp,
                    tx_type,
                    action,
                    asset_ref,
                    asset_kind,
                });
            }
        }

        Ok(TransactionHistoryResponse {
            address: addr.to_base58(),
            transactions,
            total_count: 0, // Not computed for recipient-only queries
            has_more,
            offset,
            limit: limit as u32,
        })
    }

    async fn sum_get_transaction_count(
        &self,
        address: String,
    ) -> std::result::Result<u64, jsonrpsee::types::ErrorObjectOwned> {
        let addr = parse_address_arg(&address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let tx_index_store = TxIndexStore::new(&self.db);
        tx_index_store
            .get_transaction_count(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()).into())
    }

    // =========================================================================
    // SRC-88X Employment & HR Endpoints Implementation
    // =========================================================================

    async fn employment_get_issuer(
        &self,
        issuer_address: String,
    ) -> std::result::Result<Option<EmploymentIssuerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let address = parse_base58_address_arg(&issuer_address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let store = EmploymentIssuerStore::new(&self.db);
        match store.get(&address) {
            Ok(Some(issuer)) => Ok(Some(self.employment_issuer_to_rpc(&issuer))),
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn employment_list_issuers(
        &self,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<EmploymentIssuerInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("employment_listIssuers", limit, offset)?;
        let store = EmploymentIssuerStore::new(&self.db);
        match store.list_active_paged(page) {
            Ok(issuers) => Ok(issuers.iter().map(|i| self.employment_issuer_to_rpc(i)).collect()),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn employment_get_credential(
        &self,
        employment_id: String,
    ) -> std::result::Result<Option<EmploymentCredentialInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id_bytes = hex::decode(employment_id.strip_prefix("0x").unwrap_or(&employment_id))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid employment ID: {}", e)))?;

        if id_bytes.len() != 32 {
            return Err(RpcError::InvalidParams("Employment ID must be 32 bytes".to_string()).into());
        }

        let mut id_arr = [0u8; 32];
        id_arr.copy_from_slice(&id_bytes);

        let store = EmploymentCredentialStore::new(&self.db);
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        match store.get(&id_arr) {
            Ok(Some(cred)) => Ok(Some(self.employment_credential_to_rpc(&cred, current_time))),
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn employment_get_credentials_by_employee(
        &self,
        employee_ref: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<EmploymentCredentialInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("employment_getCredentialsByEmployee", limit, offset)?;
        let ref_bytes = hex::decode(employee_ref.strip_prefix("0x").unwrap_or(&employee_ref))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid employee ref: {}", e)))?;

        if ref_bytes.len() != 32 {
            return Err(RpcError::InvalidParams("Employee ref must be 32 bytes".to_string()).into());
        }

        let mut ref_arr = [0u8; 32];
        ref_arr.copy_from_slice(&ref_bytes);

        let store = EmploymentCredentialStore::new(&self.db);
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        match store.get_by_employee_paged(&ref_arr, page) {
            Ok(creds) => Ok(creds.iter().map(|c| self.employment_credential_to_rpc(c, current_time)).collect()),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn employment_get_active_credentials_by_employee(
        &self,
        employee_ref: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<EmploymentCredentialInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("employment_getActiveCredentialsByEmployee", limit, offset)?;
        let ref_bytes = hex::decode(employee_ref.strip_prefix("0x").unwrap_or(&employee_ref))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid employee ref: {}", e)))?;

        if ref_bytes.len() != 32 {
            return Err(RpcError::InvalidParams("Employee ref must be 32 bytes".to_string()).into());
        }

        let mut ref_arr = [0u8; 32];
        ref_arr.copy_from_slice(&ref_bytes);

        let store = EmploymentCredentialStore::new(&self.db);
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        match store.get_active_by_employee_paged(&ref_arr, current_time, page) {
            Ok(creds) => Ok(creds.iter().map(|c| self.employment_credential_to_rpc(c, current_time)).collect()),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn employment_get_credentials_by_employer(
        &self,
        employer_ref: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<EmploymentCredentialInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("employment_getCredentialsByEmployer", limit, offset)?;
        let ref_bytes = hex::decode(employer_ref.strip_prefix("0x").unwrap_or(&employer_ref))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid employer ref: {}", e)))?;

        if ref_bytes.len() != 32 {
            return Err(RpcError::InvalidParams("Employer ref must be 32 bytes".to_string()).into());
        }

        let mut ref_arr = [0u8; 32];
        ref_arr.copy_from_slice(&ref_bytes);

        let store = EmploymentCredentialStore::new(&self.db);
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        match store.get_by_employer_paged(&ref_arr, page) {
            Ok(creds) => Ok(creds.iter().map(|c| self.employment_credential_to_rpc(c, current_time)).collect()),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn employment_verify_employment(
        &self,
        employee_ref: String,
        employer_ref: String,
    ) -> std::result::Result<EmploymentVerificationResult, jsonrpsee::types::ErrorObjectOwned> {
        let employee_bytes = hex::decode(employee_ref.strip_prefix("0x").unwrap_or(&employee_ref))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid employee ref: {}", e)))?;
        let employer_bytes = hex::decode(employer_ref.strip_prefix("0x").unwrap_or(&employer_ref))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid employer ref: {}", e)))?;

        if employee_bytes.len() != 32 || employer_bytes.len() != 32 {
            return Err(RpcError::InvalidParams("References must be 32 bytes".to_string()).into());
        }

        let mut employee_arr = [0u8; 32];
        let mut employer_arr = [0u8; 32];
        employee_arr.copy_from_slice(&employee_bytes);
        employer_arr.copy_from_slice(&employer_bytes);

        let store = EmploymentCredentialStore::new(&self.db);
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        // NOT paginated, deliberately (SC-2). This is a yes/no question, and
        // a page would answer "not employed" for an employee whose matching
        // credential fell past the page boundary. The `.find()` moves into the
        // store walk instead: it stops at the first match and retains one
        // credential, and the answer is identical for every input.
        let matching = store
            .find_active_by_employee_and_employer(&employee_arr, &employer_arr, current_time)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(EmploymentVerificationResult {
            is_employed: matching.is_some(),
            credential: matching.map(|c| self.employment_credential_to_rpc(&c, current_time)),
            verified_at: current_time,
        })
    }

    async fn employment_get_summary(
        &self,
        employee_ref: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<EmploymentSummary, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("employment_getSummary", limit, offset)?;
        let ref_bytes = hex::decode(employee_ref.strip_prefix("0x").unwrap_or(&employee_ref))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid employee ref: {}", e)))?;

        if ref_bytes.len() != 32 {
            return Err(RpcError::InvalidParams("Employee ref must be 32 bytes".to_string()).into());
        }

        let mut ref_arr = [0u8; 32];
        ref_arr.copy_from_slice(&ref_bytes);

        let store = EmploymentCredentialStore::new(&self.db);
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        // The three counts are over EVERY credential and stay exact — a page
        // would make them wrong rather than short. Only `active_employment`,
        // which is a list, is bounded (SC-2). The store folds the counts one
        // credential at a time and retains only the page, so the whole set is
        // never held.
        let summary = store
            .summarize_by_employee(&ref_arr, current_time, page)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(EmploymentSummary {
            employee_ref: format!("0x{}", hex::encode(&ref_arr)),
            total_credentials: summary.total,
            active_credentials: summary.active,
            ended_credentials: summary.ended,
            active_employment: summary
                .active_page
                .iter()
                .map(|c| self.employment_credential_to_rpc(c, current_time))
                .collect(),
        })
    }

    async fn employment_get_income_attestation(
        &self,
        attestation_id: String,
    ) -> std::result::Result<Option<IncomeAttestationInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id_bytes = hex::decode(attestation_id.strip_prefix("0x").unwrap_or(&attestation_id))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid attestation ID: {}", e)))?;

        if id_bytes.len() != 32 {
            return Err(RpcError::InvalidParams("Attestation ID must be 32 bytes".to_string()).into());
        }

        let mut id_arr = [0u8; 32];
        id_arr.copy_from_slice(&id_bytes);

        let store = IncomeAttestationStore::new(&self.db);
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        match store.get(&id_arr) {
            Ok(Some(att)) => Ok(Some(self.income_attestation_to_rpc(&att, current_time))),
            Ok(None) => Ok(None),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn employment_get_income_attestations_by_subject(
        &self,
        subject_ref: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<IncomeAttestationInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("employment_getIncomeAttestationsBySubject", limit, offset)?;
        let ref_bytes = hex::decode(subject_ref.strip_prefix("0x").unwrap_or(&subject_ref))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid subject ref: {}", e)))?;

        if ref_bytes.len() != 32 {
            return Err(RpcError::InvalidParams("Subject ref must be 32 bytes".to_string()).into());
        }

        let mut ref_arr = [0u8; 32];
        ref_arr.copy_from_slice(&ref_bytes);

        let store = IncomeAttestationStore::new(&self.db);
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        match store.get_by_subject_paged(&ref_arr, page) {
            Ok(atts) => Ok(atts.iter().map(|a| self.income_attestation_to_rpc(a, current_time)).collect()),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    // =========================================================================
    // SRC-88X Employment - Address-based queries (token ownership)
    // =========================================================================

    async fn employment_get_credentials_by_employee_address(
        &self,
        employee_address: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<EmploymentCredentialInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("employment_getCredentialsByEmployeeAddress", limit, offset)?;
        let address = parse_base58_address_arg(&employee_address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let store = EmploymentCredentialStore::new(&self.db);
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        match store.get_by_employee_address_paged(&address, page) {
            Ok(creds) => Ok(creds.iter().map(|c| self.employment_credential_to_rpc(c, current_time)).collect()),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn employment_get_active_credentials_by_employee_address(
        &self,
        employee_address: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<EmploymentCredentialInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("employment_getActiveCredentialsByEmployeeAddress", limit, offset)?;
        let address = parse_base58_address_arg(&employee_address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let store = EmploymentCredentialStore::new(&self.db);
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        match store.get_active_by_employee_address_paged(&address, current_time, page) {
            Ok(creds) => Ok(creds.iter().map(|c| self.employment_credential_to_rpc(c, current_time)).collect()),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    async fn employment_get_income_attestations_by_holder_address(
        &self,
        holder_address: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<IncomeAttestationInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let page = page_of("employment_getIncomeAttestationsByHolderAddress", limit, offset)?;
        let address = parse_base58_address_arg(&holder_address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid address: {}", e)))?;

        let store = IncomeAttestationStore::new(&self.db);
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        match store.get_by_holder_address_paged(&address, page) {
            Ok(atts) => Ok(atts.iter().map(|a| self.income_attestation_to_rpc(a, current_time)).collect()),
            Err(e) => Err(RpcError::Internal(e.to_string()).into()),
        }
    }

    // =========================================================================
    // SRC-88X Employment Write Operations (Token-gated access)
    // =========================================================================

    async fn employment_register_issuer(
        &self,
        request: RegisterEmploymentIssuerRequest,
    ) -> std::result::Result<RegisterEmploymentIssuerResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::employment::{
            EmploymentIssuerClass, EmploymentIssuerProfile, EmploymentOperation, EmploymentTxData,
            IssuerStatus,
        };
        use sumchain_primitives::{TransactionV2, TxPayload};

        // Off unless this node opted in: refused before the key or any other
        // field of the request is used.
        self.custodial.admit(CustodialFamily::Employment, "employment_registerIssuer")?;
        let keypair = match custodial_keypair(&request.private_key) {
            Ok(kp) => kp,
            Err(CustodialKeyError::NotHex) => {
                return Err(RpcError::InvalidParams(CUSTODIAL_KEY_NOT_HEX.to_string()).into());
            }
            Err(CustodialKeyError::WrongLength) => {
                return Ok(RegisterEmploymentIssuerResponse {
                    success: false,
                    tx_hash: None,
                    issuer_address: String::new(),
                    error: Some(CUSTODIAL_KEY_WRONG_LENGTH.to_string()),
                });
            }
        };
        let issuer_address = keypair.address();

        // Parse issuer class
        let issuer_class = match request.issuer_class.as_str() {
            "GovernmentLabor" => EmploymentIssuerClass::GovernmentLabor,
            "PayrollProcessor" => EmploymentIssuerClass::PayrollProcessor,
            "RegulatedHrPlatform" => EmploymentIssuerClass::RegulatedHrPlatform,
            "Peo" => EmploymentIssuerClass::Peo,
            "Employer" => EmploymentIssuerClass::Employer,
            "HrPlatform" => EmploymentIssuerClass::HrPlatform,
            "StaffingAgency" => EmploymentIssuerClass::StaffingAgency,
            "GigPlatform" => EmploymentIssuerClass::GigPlatform,
            _ => {
                return Ok(RegisterEmploymentIssuerResponse {
                    success: false,
                    tx_hash: None,
                    issuer_address: issuer_address.to_base58(),
                    error: Some(format!("Invalid issuer class: {}. Valid values: GovernmentLabor, PayrollProcessor, RegulatedHrPlatform, Peo, Employer, HrPlatform, StaffingAgency, GigPlatform", request.issuer_class)),
                });
            }
        };

        // Parse issuer commitment
        let commitment_hex = request.issuer_commitment.strip_prefix("0x").unwrap_or(&request.issuer_commitment);
        let commitment_bytes = hex::decode(commitment_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid issuer commitment hex: {}", e)))?;

        if commitment_bytes.len() != 32 {
            return Ok(RegisterEmploymentIssuerResponse {
                success: false,
                tx_hash: None,
                issuer_address: issuer_address.to_base58(),
                error: Some("Issuer commitment must be 32 bytes".to_string()),
            });
        }

        let mut issuer_commitment = [0u8; 32];
        issuer_commitment.copy_from_slice(&commitment_bytes);

        // Parse policy ID
        let policy_hex = request.policy_id.strip_prefix("0x").unwrap_or(&request.policy_id);
        let policy_bytes = hex::decode(policy_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid policy ID hex: {}", e)))?;

        if policy_bytes.len() != 32 {
            return Ok(RegisterEmploymentIssuerResponse {
                success: false,
                tx_hash: None,
                issuer_address: issuer_address.to_base58(),
                error: Some("Policy ID must be 32 bytes".to_string()),
            });
        }

        let mut policy_id = [0u8; 32];
        policy_id.copy_from_slice(&policy_bytes);

        // Check if issuer already exists
        let store = EmploymentIssuerStore::new(&self.db);
        if store.exists(&issuer_address).unwrap_or(false) {
            return Ok(RegisterEmploymentIssuerResponse {
                success: false,
                tx_hash: None,
                issuer_address: issuer_address.to_base58(),
                error: Some("Issuer already registered".to_string()),
            });
        }

        // Get current block info for timestamps
        let block_store = BlockStore::new(&self.db);
        let (block_height, block_timestamp) = match block_store.get_latest() {
            Ok(Some(block)) => (block.header.height, block.header.timestamp),
            _ => (0, std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64),
        };

        // Create the issuer profile
        let issuer_profile = EmploymentIssuerProfile {
            issuer_address,
            issuer_class,
            display_name: request.display_name.clone(),
            issuer_commitment,
            jurisdiction_code: request.jurisdiction_code.clone(),
            policy_id,
            status: IssuerStatus::Active,
            registered_at_height: block_height,
            created_at: block_timestamp,
            updated_at: block_timestamp,
        };

        // Serialize the issuer profile
        let issuer_data = bincode::serialize(&issuer_profile)
            .map_err(|e| RpcError::Internal(format!("Failed to serialize issuer profile: {}", e)))?;

        // Create employment transaction data
        // For issuer registration, the issuer is both sender and recipient (they own their issuer profile token)
        let employment_tx_data = EmploymentTxData {
            operation: EmploymentOperation::RegisterIssuer,
            data: issuer_data,
            recipient: issuer_address,
        };

        // Get nonce for the issuer address
        let nonce = self.state.get_nonce(&issuer_address)
            .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {}", e)))?;

        // Create the transaction
        let chain_id = self.state.chain_id();
        let fee = 1_000_000u128; // 0.001 Koppa fee

        let tx = TransactionV2 {
            chain_id,
            from: issuer_address,
            fee,
            nonce,
            payload: TxPayload::Employment(employment_tx_data),
        };

        // Sign the transaction
        let signing_hash = tx.signing_hash();
        let signature = sumchain_crypto::sign(signing_hash.as_bytes(), keypair.private_key());
        let signed_tx = SignedTransaction::new_v2(
            tx,
            *signature.as_bytes(),
            *keypair.public_key().as_bytes(),
        );

        let tx_hash = signed_tx.hash();

        // Add to mempool
        if let Err(e) = self.mempool.add(signed_tx.clone()) {
            return Ok(RegisterEmploymentIssuerResponse {
                success: false,
                tx_hash: None,
                issuer_address: issuer_address.to_base58(),
                error: Some(format!("Transaction rejected: {}", e)),
            });
        }

        // Broadcast to network
        if let Err(e) = self.tx_sender.send(signed_tx).await {
            return Ok(RegisterEmploymentIssuerResponse {
                success: false,
                tx_hash: Some(tx_hash.to_hex()),
                issuer_address: issuer_address.to_base58(),
                error: Some(format!("Failed to broadcast: {}", e)),
            });
        }

        info!("Employment issuer registration submitted: {} (tx: {})", issuer_address, tx_hash);

        Ok(RegisterEmploymentIssuerResponse {
            success: true,
            tx_hash: Some(tx_hash.to_hex()),
            issuer_address: issuer_address.to_base58(),
            error: None,
        })
    }

    async fn employment_create_credential(
        &self,
        request: CreateEmploymentCredentialRequest,
    ) -> std::result::Result<CreateEmploymentCredentialResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::employment::{
            EmploymentCredential, EmploymentOperation, EmploymentStatus, EmploymentTxData,
            EmploymentType,
        };
        use sumchain_primitives::{TransactionV2, TxPayload};

        // Off unless this node opted in: refused before the key or any other
        // field of the request is used.
        self.custodial.admit(CustodialFamily::Employment, "employment_createCredential")?;
        let keypair = match custodial_keypair(&request.private_key) {
            Ok(kp) => kp,
            Err(CustodialKeyError::NotHex) => {
                return Err(RpcError::InvalidParams(CUSTODIAL_KEY_NOT_HEX.to_string()).into());
            }
            Err(CustodialKeyError::WrongLength) => {
                return Ok(CreateEmploymentCredentialResponse {
                    success: false,
                    tx_hash: None,
                    employment_id: None,
                    error: Some(CUSTODIAL_KEY_WRONG_LENGTH.to_string()),
                });
            }
        };
        let issuer_address = keypair.address();

        // Verify issuer is registered and active
        let issuer_store = EmploymentIssuerStore::new(&self.db);
        let issuer = match issuer_store.get(&issuer_address) {
            Ok(Some(i)) => i,
            Ok(None) => {
                return Ok(CreateEmploymentCredentialResponse {
                    success: false,
                    tx_hash: None,
                    employment_id: None,
                    error: Some("Issuer not registered. Register first with employment_registerIssuer".to_string()),
                });
            }
            Err(e) => {
                return Ok(CreateEmploymentCredentialResponse {
                    success: false,
                    tx_hash: None,
                    employment_id: None,
                    error: Some(format!("Failed to check issuer: {}", e)),
                });
            }
        };

        if !issuer.status.is_active() {
            return Ok(CreateEmploymentCredentialResponse {
                success: false,
                tx_hash: None,
                employment_id: None,
                error: Some("Issuer is not active".to_string()),
            });
        }

        // Parse employee address
        let employee_address = parse_base58_address_arg(&request.employee_address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid employee address: {}", e)))?;

        // Parse employee reference
        let employee_ref_hex = request.employee_ref.strip_prefix("0x").unwrap_or(&request.employee_ref);
        let employee_ref_bytes = hex::decode(employee_ref_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid employee ref hex: {}", e)))?;

        if employee_ref_bytes.len() != 32 {
            return Ok(CreateEmploymentCredentialResponse {
                success: false,
                tx_hash: None,
                employment_id: None,
                error: Some("Employee ref must be 32 bytes".to_string()),
            });
        }

        let mut employee_ref = [0u8; 32];
        employee_ref.copy_from_slice(&employee_ref_bytes);

        // Parse employer reference
        let employer_ref_hex = request.employer_ref.strip_prefix("0x").unwrap_or(&request.employer_ref);
        let employer_ref_bytes = hex::decode(employer_ref_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid employer ref hex: {}", e)))?;

        if employer_ref_bytes.len() != 32 {
            return Ok(CreateEmploymentCredentialResponse {
                success: false,
                tx_hash: None,
                employment_id: None,
                error: Some("Employer ref must be 32 bytes".to_string()),
            });
        }

        let mut employer_ref = [0u8; 32];
        employer_ref.copy_from_slice(&employer_ref_bytes);

        // Parse tenure commitment
        let tenure_hex = request.tenure_commitment.strip_prefix("0x").unwrap_or(&request.tenure_commitment);
        let tenure_bytes = hex::decode(tenure_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid tenure commitment hex: {}", e)))?;

        if tenure_bytes.len() != 32 {
            return Ok(CreateEmploymentCredentialResponse {
                success: false,
                tx_hash: None,
                employment_id: None,
                error: Some("Tenure commitment must be 32 bytes".to_string()),
            });
        }

        let mut tenure_commitment = [0u8; 32];
        tenure_commitment.copy_from_slice(&tenure_bytes);

        // Parse optional role commitment
        let role_commitment = if let Some(ref role_hex_str) = request.role_commitment {
            let role_hex = role_hex_str.strip_prefix("0x").unwrap_or(role_hex_str);
            let role_bytes = hex::decode(role_hex)
                .map_err(|e| RpcError::InvalidParams(format!("Invalid role commitment hex: {}", e)))?;

            if role_bytes.len() != 32 {
                return Ok(CreateEmploymentCredentialResponse {
                    success: false,
                    tx_hash: None,
                    employment_id: None,
                    error: Some("Role commitment must be 32 bytes".to_string()),
                });
            }

            let mut role = [0u8; 32];
            role.copy_from_slice(&role_bytes);
            Some(role)
        } else {
            None
        };

        // Parse employment type
        let employment_type = match request.employment_type.as_str() {
            "FullTime" => EmploymentType::FullTime,
            "PartTime" => EmploymentType::PartTime,
            "Contract" => EmploymentType::Contract,
            "Temporary" => EmploymentType::Temporary,
            "Internship" => EmploymentType::Internship,
            "Freelance" => EmploymentType::Freelance,
            "Gig" => EmploymentType::Gig,
            _ => {
                return Ok(CreateEmploymentCredentialResponse {
                    success: false,
                    tx_hash: None,
                    employment_id: None,
                    error: Some(format!("Invalid employment type: {}. Valid values: FullTime, PartTime, Contract, Temporary, Internship, Freelance, Gig", request.employment_type)),
                });
            }
        };

        // Parse policy ID
        let policy_hex = request.policy_id.strip_prefix("0x").unwrap_or(&request.policy_id);
        let policy_bytes = hex::decode(policy_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid policy ID hex: {}", e)))?;

        if policy_bytes.len() != 32 {
            return Ok(CreateEmploymentCredentialResponse {
                success: false,
                tx_hash: None,
                employment_id: None,
                error: Some("Policy ID must be 32 bytes".to_string()),
            });
        }

        let mut policy_id = [0u8; 32];
        policy_id.copy_from_slice(&policy_bytes);

        // Get current timestamp
        let block_store = BlockStore::new(&self.db);
        let (_, block_timestamp) = match block_store.get_latest() {
            Ok(Some(block)) => (block.header.height, block.header.timestamp),
            _ => (0, std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64),
        };

        // Generate employment ID
        let nonce = self.state.get_nonce(&issuer_address)
            .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {}", e)))?;
        let employment_id = EmploymentCredential::generate_id(
            &employee_ref,
            &employer_ref,
            &tenure_commitment,
            nonce,
        );

        // Create the credential
        let credential = EmploymentCredential {
            employment_id,
            employee_address,
            employee_ref,
            employer_ref,
            status: EmploymentStatus::Active,
            tenure_commitment,
            role_commitment,
            employment_type,
            valid_from: request.valid_from,
            expiry: request.expiry,
            policy_id,
            revocation_ref: None,
            issuer_address,
            issuer_name: issuer.display_name.clone(),
            issuer_class: issuer.issuer_class,
            created_at: block_timestamp,
            updated_at: block_timestamp,
        };

        // Serialize the credential
        let credential_data = bincode::serialize(&credential)
            .map_err(|e| RpcError::Internal(format!("Failed to serialize credential: {}", e)))?;

        // Create employment transaction data
        // The employee is the recipient - they own the credential token
        let employment_tx_data = EmploymentTxData {
            operation: EmploymentOperation::CreateEmployment,
            data: credential_data,
            recipient: employee_address,
        };

        // Create the transaction
        let chain_id = self.state.chain_id();
        let fee = 1_000_000u128; // 0.001 Koppa fee

        let tx = TransactionV2 {
            chain_id,
            from: issuer_address,
            fee,
            nonce,
            payload: TxPayload::Employment(employment_tx_data),
        };

        // Sign the transaction
        let signing_hash = tx.signing_hash();
        let signature = sumchain_crypto::sign(signing_hash.as_bytes(), keypair.private_key());
        let signed_tx = SignedTransaction::new_v2(
            tx,
            *signature.as_bytes(),
            *keypair.public_key().as_bytes(),
        );

        let tx_hash = signed_tx.hash();

        // Add to mempool
        if let Err(e) = self.mempool.add(signed_tx.clone()) {
            return Ok(CreateEmploymentCredentialResponse {
                success: false,
                tx_hash: None,
                employment_id: None,
                error: Some(format!("Transaction rejected: {}", e)),
            });
        }

        // Broadcast to network
        if let Err(e) = self.tx_sender.send(signed_tx).await {
            return Ok(CreateEmploymentCredentialResponse {
                success: false,
                tx_hash: Some(tx_hash.to_hex()),
                employment_id: Some(format!("0x{}", hex::encode(employment_id))),
                error: Some(format!("Failed to broadcast: {}", e)),
            });
        }

        info!("Employment credential creation submitted: {:?} (tx: {})", employment_id, tx_hash);

        Ok(CreateEmploymentCredentialResponse {
            success: true,
            tx_hash: Some(tx_hash.to_hex()),
            employment_id: Some(format!("0x{}", hex::encode(employment_id))),
            error: None,
        })
    }

    async fn employment_revoke_credential(
        &self,
        request: RevokeEmploymentCredentialRequest,
    ) -> std::result::Result<RevokeEmploymentCredentialResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::employment::{EmploymentOperation, EmploymentTxData};
        use sumchain_primitives::{TransactionV2, TxPayload};

        // Off unless this node opted in: refused before the key or any other
        // field of the request is used.
        self.custodial.admit(CustodialFamily::Employment, "employment_revokeCredential")?;
        let keypair = match custodial_keypair(&request.private_key) {
            Ok(kp) => kp,
            Err(CustodialKeyError::NotHex) => {
                return Err(RpcError::InvalidParams(CUSTODIAL_KEY_NOT_HEX.to_string()).into());
            }
            Err(CustodialKeyError::WrongLength) => {
                return Ok(RevokeEmploymentCredentialResponse {
                    success: false,
                    tx_hash: None,
                    revocation_ref: None,
                    error: Some(CUSTODIAL_KEY_WRONG_LENGTH.to_string()),
                });
            }
        };
        let caller_address = keypair.address();

        // Parse employment ID
        let id_hex = request.employment_id.strip_prefix("0x").unwrap_or(&request.employment_id);
        let id_bytes = hex::decode(id_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid employment ID hex: {}", e)))?;

        if id_bytes.len() != 32 {
            return Ok(RevokeEmploymentCredentialResponse {
                success: false,
                tx_hash: None,
                revocation_ref: None,
                error: Some("Employment ID must be 32 bytes".to_string()),
            });
        }

        let mut employment_id = [0u8; 32];
        employment_id.copy_from_slice(&id_bytes);

        // Get the credential to verify ownership
        let cred_store = EmploymentCredentialStore::new(&self.db);
        let credential = match cred_store.get(&employment_id) {
            Ok(Some(c)) => c,
            Ok(None) => {
                return Ok(RevokeEmploymentCredentialResponse {
                    success: false,
                    tx_hash: None,
                    revocation_ref: None,
                    error: Some("Credential not found".to_string()),
                });
            }
            Err(e) => {
                return Ok(RevokeEmploymentCredentialResponse {
                    success: false,
                    tx_hash: None,
                    revocation_ref: None,
                    error: Some(format!("Failed to get credential: {}", e)),
                });
            }
        };

        // Verify caller is the original issuer
        if credential.issuer_address != caller_address {
            return Ok(RevokeEmploymentCredentialResponse {
                success: false,
                tx_hash: None,
                revocation_ref: None,
                error: Some("Only the original issuer can revoke this credential".to_string()),
            });
        }

        // Check if already revoked
        if credential.revocation_ref.is_some() {
            return Ok(RevokeEmploymentCredentialResponse {
                success: false,
                tx_hash: None,
                revocation_ref: credential.revocation_ref.map(|r| format!("0x{}", hex::encode(r))),
                error: Some("Credential is already revoked".to_string()),
            });
        }

        // Get current timestamp
        let block_store = BlockStore::new(&self.db);
        let block_timestamp = match block_store.get_latest() {
            Ok(Some(block)) => block.header.timestamp,
            _ => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        };

        // Generate revocation reference (hash of employment_id + timestamp + optional reason)
        let mut hasher = blake3::Hasher::new();
        hasher.update(&employment_id);
        hasher.update(&block_timestamp.to_le_bytes());
        if let Some(ref reason) = request.reason {
            hasher.update(reason.as_bytes());
        }
        let revocation_ref: [u8; 32] = *hasher.finalize().as_bytes();

        // Create revocation data structure
        #[derive(serde::Serialize)]
        struct RevocationData {
            employment_id: [u8; 32],
            revocation_ref: [u8; 32],
            timestamp: u64,
            reason: Option<String>,
        }

        let revocation_data = RevocationData {
            employment_id,
            revocation_ref,
            timestamp: block_timestamp,
            reason: request.reason.clone(),
        };

        let data = bincode::serialize(&revocation_data)
            .map_err(|e| RpcError::Internal(format!("Failed to serialize revocation data: {}", e)))?;

        // Create employment transaction data
        let employment_tx_data = EmploymentTxData {
            operation: EmploymentOperation::RevokeEmployment,
            data,
            recipient: credential.employee_address, // The employee still owns the (now revoked) token
        };

        // Get nonce
        let nonce = self.state.get_nonce(&caller_address)
            .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {}", e)))?;

        // Create the transaction
        let chain_id = self.state.chain_id();
        let fee = 1_000_000u128; // 0.001 Koppa fee

        let tx = TransactionV2 {
            chain_id,
            from: caller_address,
            fee,
            nonce,
            payload: TxPayload::Employment(employment_tx_data),
        };

        // Sign the transaction
        let signing_hash = tx.signing_hash();
        let signature = sumchain_crypto::sign(signing_hash.as_bytes(), keypair.private_key());
        let signed_tx = SignedTransaction::new_v2(
            tx,
            *signature.as_bytes(),
            *keypair.public_key().as_bytes(),
        );

        let tx_hash = signed_tx.hash();

        // Add to mempool
        if let Err(e) = self.mempool.add(signed_tx.clone()) {
            return Ok(RevokeEmploymentCredentialResponse {
                success: false,
                tx_hash: None,
                revocation_ref: None,
                error: Some(format!("Transaction rejected: {}", e)),
            });
        }

        // Broadcast to network
        if let Err(e) = self.tx_sender.send(signed_tx).await {
            return Ok(RevokeEmploymentCredentialResponse {
                success: false,
                tx_hash: Some(tx_hash.to_hex()),
                revocation_ref: Some(format!("0x{}", hex::encode(revocation_ref))),
                error: Some(format!("Failed to broadcast: {}", e)),
            });
        }

        info!("Employment credential revocation submitted: {:?} (tx: {})", employment_id, tx_hash);

        Ok(RevokeEmploymentCredentialResponse {
            success: true,
            tx_hash: Some(tx_hash.to_hex()),
            revocation_ref: Some(format!("0x{}", hex::encode(revocation_ref))),
            error: None,
        })
    }

    async fn docclass_register_academic_issuer(
        &self,
        request: RegisterAcademicIssuerRequest,
    ) -> std::result::Result<RegisterAcademicIssuerResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::docclass::{
            DocClassIssuer, DocClassIssuerStatus, DocClassIssuerType, DocClassOperation,
            DocClassTxData, DocSubcode, IssuerKey, KeyType,
        };
        use sumchain_primitives::{TransactionV2, TxPayload};

        // Off unless this node opted in: refused before the key or any other
        // field of the request is used.
        self.custodial.admit(CustodialFamily::DocClass, "docclass_registerAcademicIssuer")?;
        let keypair = match custodial_keypair(&request.private_key) {
            Ok(kp) => kp,
            Err(CustodialKeyError::NotHex) => {
                return Err(RpcError::InvalidParams(CUSTODIAL_KEY_NOT_HEX.to_string()).into());
            }
            Err(CustodialKeyError::WrongLength) => {
                return Ok(RegisterAcademicIssuerResponse {
                    success: false,
                    tx_hash: None,
                    issuer_address: String::new(),
                    error: Some(CUSTODIAL_KEY_WRONG_LENGTH.to_string()),
                });
            }
        };
        let issuer_address = keypair.address();

        // Parse stake amount
        let stake_amount: u128 = request.stake_amount.parse()
            .map_err(|e| RpcError::InvalidParams(format!("Invalid stake amount: {}", e)))?;

        // Validate minimum stake (1000 Ϙ = 1_000_000_000 Koppa)
        const MIN_STAKE: u128 = 1_000_000_000;
        if stake_amount < MIN_STAKE {
            return Ok(RegisterAcademicIssuerResponse {
                success: false,
                tx_hash: None,
                issuer_address: issuer_address.to_base58(),
                error: Some(format!("Minimum stake is {} Koppa (1000 Ϙ)", MIN_STAKE)),
            });
        }

        // Validate balance
        let balance = self.state.get_balance(&issuer_address)
            .map_err(|e| RpcError::Internal(format!("Failed to get balance: {}", e)))?;

        if balance < stake_amount {
            return Ok(RegisterAcademicIssuerResponse {
                success: false,
                tx_hash: None,
                issuer_address: issuer_address.to_base58(),
                error: Some(format!("Insufficient balance. Have: {} Koppa, Need: {} Koppa", balance, stake_amount)),
            });
        }

        // Parse jurisdiction code
        if request.jurisdiction_code.len() != 2 {
            return Ok(RegisterAcademicIssuerResponse {
                success: false,
                tx_hash: None,
                issuer_address: issuer_address.to_base58(),
                error: Some("Jurisdiction code must be ISO 3166-1 alpha-2 (2 characters)".to_string()),
            });
        }

        // Validate authorized subcodes (must be educational: 810, 811, 812)
        for &subcode in &request.authorized_subcodes {
            if !(810..=812).contains(&subcode) {
                return Ok(RegisterAcademicIssuerResponse {
                    success: false,
                    tx_hash: None,
                    issuer_address: issuer_address.to_base58(),
                    error: Some(format!("Invalid subcode: {}. Educational issuers can only use 810 (Transcript), 811 (Diploma), 812 (Enrollment)", subcode)),
                });
            }
        }

        if request.authorized_subcodes.is_empty() {
            return Ok(RegisterAcademicIssuerResponse {
                success: false,
                tx_hash: None,
                issuer_address: issuer_address.to_base58(),
                error: Some("At least one authorized subcode is required".to_string()),
            });
        }

        // Get current timestamp
        let block_store = BlockStore::new(&self.db);
        let block_timestamp = match block_store.get_latest() {
            Ok(Some(block)) => block.header.timestamp,
            _ => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        };

        // Create issuer key
        let issuer_key = IssuerKey {
            key_id: "primary-key".to_string(),
            public_key: *keypair.public_key().as_bytes(),
            key_type: KeyType::Ed25519,
            added_at: block_timestamp,
            expires_at: 0, // No expiry
            active: true,
            is_primary: true,
        };

        // Parse subcodes
        let subcodes: Vec<DocSubcode> = request.authorized_subcodes.iter().map(|&code| {
            match code {
                810 => DocSubcode::AcademicTranscript,
                811 => DocSubcode::Diploma,
                812 => DocSubcode::EnrollmentVerification,
                _ => DocSubcode::AcademicTranscript, // Default fallback
            }
        }).collect();

        // Get first subcode for transaction before moving subcodes
        let subcode = subcodes[0];

        // Create issuer struct
        let issuer = DocClassIssuer {
            address: issuer_address,
            name: request.institution_name.clone(),
            issuer_type: DocClassIssuerType::Educational,
            jurisdictions: vec![request.jurisdiction_code.clone()],
            authorized_subcodes: subcodes,
            keys: vec![issuer_key],
            registered_at: block_timestamp,
            updated_at: block_timestamp,
            status: DocClassIssuerStatus::Active,
            stake_amount,
            metadata: None,
        };

        // Serialize the issuer data
        let issuer_data = bincode::serialize(&issuer)
            .map_err(|e| RpcError::Internal(format!("Failed to serialize issuer: {}", e)))?;

        // Create DocClass transaction data
        // Use first authorized subcode as the subcode for the transaction
        let docclass_tx_data = DocClassTxData {
            operation: DocClassOperation::RegisterIssuer,
            subcode,
            data: issuer_data,
            recipient: issuer_address, // Issuer is the recipient
        };

        // Create the transaction
        let chain_id = self.state.chain_id();
        let nonce = self.state.get_nonce(&issuer_address)
            .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {}", e)))?;
        let fee = 1_000_000u128; // 0.001 Koppa fee

        let tx = TransactionV2 {
            chain_id,
            from: issuer_address,
            fee,
            nonce,
            payload: TxPayload::DocClass(docclass_tx_data),
        };

        // Sign the transaction
        let signing_hash = tx.signing_hash();
        let signature = sumchain_crypto::sign(signing_hash.as_bytes(), keypair.private_key());
        let signed_tx = SignedTransaction::new_v2(
            tx,
            *signature.as_bytes(),
            *keypair.public_key().as_bytes(),
        );

        let tx_hash = signed_tx.hash();

        // Add to mempool
        if let Err(e) = self.mempool.add(signed_tx.clone()) {
            return Ok(RegisterAcademicIssuerResponse {
                success: false,
                tx_hash: None,
                issuer_address: issuer_address.to_base58(),
                error: Some(format!("Transaction rejected: {}", e)),
            });
        }

        // Broadcast to network
        if let Err(e) = self.tx_sender.send(signed_tx).await {
            return Ok(RegisterAcademicIssuerResponse {
                success: false,
                tx_hash: Some(tx_hash.to_hex()),
                issuer_address: issuer_address.to_base58(),
                error: Some(format!("Failed to broadcast: {}", e)),
            });
        }

        info!("Academic issuer registration submitted: {} (tx: {})", issuer_address, tx_hash);

        Ok(RegisterAcademicIssuerResponse {
            success: true,
            tx_hash: Some(tx_hash.to_hex()),
            issuer_address: issuer_address.to_base58(),
            error: None,
        })
    }

    async fn docclass_issue_academic_credential(
        &self,
        request: IssueAcademicCredentialRequest,
    ) -> std::result::Result<IssueAcademicCredentialResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::docclass::{
            AcademicCredential, CredentialAttribute, CredentialMetadata, DocClassOperation,
            DocClassTxData, DocSubcode, RevocationStatus,
        };
        use sumchain_primitives::{TransactionV2, TxPayload};
        use sumchain_storage::DocClassIssuerStore;

        // Off unless this node opted in: refused before the key or any other
        // field of the request is used.
        self.custodial.admit(CustodialFamily::DocClass, "docclass_issueAcademicCredential")?;
        let keypair = match custodial_keypair(&request.private_key) {
            Ok(kp) => kp,
            Err(CustodialKeyError::NotHex) => {
                return Err(RpcError::InvalidParams(CUSTODIAL_KEY_NOT_HEX.to_string()).into());
            }
            Err(CustodialKeyError::WrongLength) => {
                return Ok(IssueAcademicCredentialResponse {
                    success: false,
                    tx_hash: None,
                    credential_id: None,
                    error: Some(CUSTODIAL_KEY_WRONG_LENGTH.to_string()),
                });
            }
        };
        let issuer_address = keypair.address();

        // Verify issuer is registered and active
        let issuer_store = DocClassIssuerStore::new(&self.db);
        let issuer = match issuer_store.get(&issuer_address) {
            Ok(Some(i)) => i,
            Ok(None) => {
                return Ok(IssueAcademicCredentialResponse {
                    success: false,
                    tx_hash: None,
                    credential_id: None,
                    error: Some("Issuer not registered. Register first with docclass_registerAcademicIssuer".to_string()),
                });
            }
            Err(e) => {
                return Ok(IssueAcademicCredentialResponse {
                    success: false,
                    tx_hash: None,
                    credential_id: None,
                    error: Some(format!("Failed to check issuer: {}", e)),
                });
            }
        };

        if !issuer.status.can_issue() {
            return Ok(IssueAcademicCredentialResponse {
                success: false,
                tx_hash: None,
                credential_id: None,
                error: Some("Issuer is not active or cannot issue credentials".to_string()),
            });
        }

        // Validate subcode
        let subcode = match request.subcode {
            810 => DocSubcode::AcademicTranscript,
            811 => DocSubcode::Diploma,
            812 => DocSubcode::EnrollmentVerification,
            _ => {
                return Ok(IssueAcademicCredentialResponse {
                    success: false,
                    tx_hash: None,
                    credential_id: None,
                    error: Some(format!("Invalid subcode: {}. Valid values: 810 (Transcript), 811 (Diploma), 812 (Enrollment)", request.subcode)),
                });
            }
        };

        // Verify issuer is authorized for this subcode
        if !issuer.authorized_subcodes.contains(&subcode) {
            return Ok(IssueAcademicCredentialResponse {
                success: false,
                tx_hash: None,
                credential_id: None,
                error: Some(format!("Issuer not authorized for subcode {}", request.subcode)),
            });
        }

        // Parse holder address
        let holder_address = parse_base58_address_arg(&request.holder_address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid holder address: {}", e)))?;

        // Parse subject commitment
        let subject_hex = request.subject_commitment.strip_prefix("0x").unwrap_or(&request.subject_commitment);
        let subject_bytes = hex::decode(subject_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid subject commitment hex: {}", e)))?;

        if subject_bytes.len() != 32 {
            return Ok(IssueAcademicCredentialResponse {
                success: false,
                tx_hash: None,
                credential_id: None,
                error: Some("Subject commitment must be 32 bytes".to_string()),
            });
        }

        let mut subject_commitment = [0u8; 32];
        subject_commitment.copy_from_slice(&subject_bytes);

        // Parse schema hash
        let schema_hex = request.schema_hash.strip_prefix("0x").unwrap_or(&request.schema_hash);
        let schema_bytes = hex::decode(schema_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid schema hash hex: {}", e)))?;

        if schema_bytes.len() != 32 {
            return Ok(IssueAcademicCredentialResponse {
                success: false,
                tx_hash: None,
                credential_id: None,
                error: Some("Schema hash must be 32 bytes".to_string()),
            });
        }

        let mut schema_hash = [0u8; 32];
        schema_hash.copy_from_slice(&schema_bytes);

        // Parse content commitment
        let content_hex = request.content_commitment.strip_prefix("0x").unwrap_or(&request.content_commitment);
        let content_bytes = hex::decode(content_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid content commitment hex: {}", e)))?;

        if content_bytes.len() != 32 {
            return Ok(IssueAcademicCredentialResponse {
                success: false,
                tx_hash: None,
                credential_id: None,
                error: Some("Content commitment must be 32 bytes".to_string()),
            });
        }

        let mut content_commitment = [0u8; 32];
        content_commitment.copy_from_slice(&content_bytes);

        // Parse attributes - convert RPC format to credential format
        let mut attributes: Vec<CredentialAttribute> = Vec::new();
        for attr in &request.attributes {
            // For now, store the commitment hex as the value
            // In a real implementation, this would be the non-PII public value
            attributes.push(CredentialAttribute {
                name: attr.name.clone(),
                value: attr.value_commitment.clone(),
            });
        }

        // Get current timestamp
        let block_store = BlockStore::new(&self.db);
        let block_timestamp = match block_store.get_latest() {
            Ok(Some(block)) => block.header.timestamp,
            _ => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        };

        // Get issuer jurisdiction
        let jurisdiction = issuer.jurisdictions.first()
            .ok_or_else(|| RpcError::Internal("Issuer has no jurisdictions".to_string()))?
            .clone();

        // Generate credential ID
        let nonce = self.state.get_nonce(&issuer_address)
            .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {}", e)))?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(&subject_commitment);
        hasher.update(issuer_address.as_bytes());
        hasher.update(&nonce.to_le_bytes());
        hasher.update(&(request.subcode as u16).to_le_bytes());
        let credential_id: [u8; 32] = *hasher.finalize().as_bytes();

        // Create metadata
        let metadata = CredentialMetadata {
            title: request.metadata.as_ref()
                .and_then(|m| m.title.clone())
                .unwrap_or_else(|| format!("Credential {}", request.subcode)),
            credential_type: match request.subcode {
                810 => "academic_transcript".to_string(),
                811 => "diploma".to_string(),
                812 => "enrollment_verification".to_string(),
                _ => "academic_credential".to_string(),
            },
            program: request.metadata.as_ref().and_then(|m| m.program.clone()),
            issue_date: request.metadata.as_ref()
                .and_then(|m| m.issue_date.clone())
                .unwrap_or_else(|| {
                    // Simple timestamp-based date formatting
                    let days_since_epoch = (block_timestamp / 1000) / 86400;
                    let year = 1970 + (days_since_epoch / 365);
                    format!("{}-01-01", year) // Simplified date format
                }),
            completion_date: request.metadata.as_ref().and_then(|m| m.completion_date.clone()),
            attributes,
        };

        // Create the credential
        let credential = AcademicCredential {
            credential_id,
            subject_address: holder_address,
            subcode,
            subject_commitment,
            issuer: issuer_address,
            institution_id: issuer.name.clone(),
            jurisdiction: jurisdiction.clone(),
            schema_hash,
            content_commitment,
            metadata,
            issued_at: block_timestamp,
            valid_from: request.valid_from,
            expires_at: request.expires_at,
            payload_hash: request.metadata.as_ref()
                .and_then(|m| m.ipfs_cid.as_ref())
                .and_then(|cid| {
                    // Convert IPFS CID to hash if provided
                    let hash_bytes = blake3::hash(cid.as_bytes());
                    Some(*hash_bytes.as_bytes())
                }),
            payload_hint: request.metadata.as_ref()
                .and_then(|m| m.ipfs_cid.clone())
                .map(|cid| format!("ipfs://{}", cid)),
            encryption_meta: None,
            issuer_signature: [0u8; 64], // Will be filled by transaction processor
            issuer_key_id: "primary-key".to_string(),
            revocation_status: RevocationStatus::Active,
            superseded_by: None,
        };

        // Serialize the credential
        let credential_data = bincode::serialize(&credential)
            .map_err(|e| RpcError::Internal(format!("Failed to serialize credential: {}", e)))?;

        // Create DocClass transaction data
        let docclass_tx_data = DocClassTxData {
            operation: DocClassOperation::IssueCredential,
            subcode,
            data: credential_data,
            recipient: holder_address, // Holder is the recipient
        };

        // Create the transaction
        let chain_id = self.state.chain_id();
        let fee = 1_000_000u128; // 0.001 Koppa fee

        let tx = TransactionV2 {
            chain_id,
            from: issuer_address,
            fee,
            nonce,
            payload: TxPayload::DocClass(docclass_tx_data),
        };

        // Sign the transaction
        let signing_hash = tx.signing_hash();
        let signature = sumchain_crypto::sign(signing_hash.as_bytes(), keypair.private_key());
        let signed_tx = SignedTransaction::new_v2(
            tx,
            *signature.as_bytes(),
            *keypair.public_key().as_bytes(),
        );

        let tx_hash = signed_tx.hash();

        // Add to mempool
        if let Err(e) = self.mempool.add(signed_tx.clone()) {
            return Ok(IssueAcademicCredentialResponse {
                success: false,
                tx_hash: None,
                credential_id: None,
                error: Some(format!("Transaction rejected: {}", e)),
            });
        }

        // Broadcast to network
        if let Err(e) = self.tx_sender.send(signed_tx).await {
            return Ok(IssueAcademicCredentialResponse {
                success: false,
                tx_hash: Some(tx_hash.to_hex()),
                credential_id: Some(format!("0x{}", hex::encode(credential_id))),
                error: Some(format!("Failed to broadcast: {}", e)),
            });
        }

        info!("Academic credential issuance submitted: {:?} (tx: {})", credential_id, tx_hash);

        Ok(IssueAcademicCredentialResponse {
            success: true,
            tx_hash: Some(tx_hash.to_hex()),
            credential_id: Some(format!("0x{}", hex::encode(credential_id))),
            error: None,
        })
    }

    async fn docclass_revoke_academic_credential(
        &self,
        request: RevokeAcademicCredentialRequest,
    ) -> std::result::Result<RevokeAcademicCredentialResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::docclass::{
            DocClassOperation, DocClassTxData, DocSubcode, RevocationReason,
        };
        use sumchain_primitives::{TransactionV2, TxPayload};

        // Off unless this node opted in: refused before the key or any other
        // field of the request is used.
        self.custodial.admit(CustodialFamily::DocClass, "docclass_revokeAcademicCredential")?;
        let keypair = match custodial_keypair(&request.private_key) {
            Ok(kp) => kp,
            Err(CustodialKeyError::NotHex) => {
                return Err(RpcError::InvalidParams(CUSTODIAL_KEY_NOT_HEX.to_string()).into());
            }
            Err(CustodialKeyError::WrongLength) => {
                return Ok(RevokeAcademicCredentialResponse {
                    success: false,
                    tx_hash: None,
                    credential_id: None,
                    error: Some(CUSTODIAL_KEY_WRONG_LENGTH.to_string()),
                });
            }
        };
        let caller_address = keypair.address();

        // Parse credential ID
        let id_hex = request.credential_id.strip_prefix("0x").unwrap_or(&request.credential_id);
        let id_bytes = hex::decode(id_hex)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid credential ID hex: {}", e)))?;

        if id_bytes.len() != 32 {
            return Ok(RevokeAcademicCredentialResponse {
                success: false,
                tx_hash: None,
                credential_id: None,
                error: Some("Credential ID must be 32 bytes".to_string()),
            });
        }

        let mut credential_id = [0u8; 32];
        credential_id.copy_from_slice(&id_bytes);

        // Verify caller is a registered issuer
        let issuer_store = sumchain_storage::DocClassIssuerStore::new(&self.db);
        match issuer_store.get(&caller_address) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return Ok(RevokeAcademicCredentialResponse {
                    success: false,
                    tx_hash: None,
                    credential_id: None,
                    error: Some("Caller is not a registered issuer".to_string()),
                });
            }
            Err(e) => {
                return Ok(RevokeAcademicCredentialResponse {
                    success: false,
                    tx_hash: None,
                    credential_id: None,
                    error: Some(format!("Failed to check issuer: {}", e)),
                });
            }
        };

        // Parse revocation reason
        let reason = match request.reason.unwrap_or(0) {
            0 => RevocationReason::Unspecified,
            1 => RevocationReason::KeyCompromise,
            2 => RevocationReason::IssuerCompromise,
            3 => RevocationReason::AffiliationChanged,
            4 => RevocationReason::Superseded,
            5 => RevocationReason::CessationOfOperation,
            6 => RevocationReason::CertificateHold,
            7 => RevocationReason::PrivilegeWithdrawn,
            _ => RevocationReason::Unspecified,
        };

        // Create revocation data
        #[derive(serde::Serialize)]
        struct RevokeData {
            credential_id: [u8; 32],
            reason: RevocationReason,
        }

        let revoke_data = RevokeData {
            credential_id,
            reason,
        };

        let data = bincode::serialize(&revoke_data)
            .map_err(|e| RpcError::Internal(format!("Failed to serialize: {}", e)))?;

        // Create DocClass transaction
        let docclass_tx_data = DocClassTxData {
            operation: DocClassOperation::RevokeCredential,
            subcode: DocSubcode::Diploma, // subcode context
            data,
            recipient: caller_address, // issuer is the caller
        };

        // Get nonce
        let nonce = self.state.get_nonce(&caller_address)
            .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {}", e)))?;

        // Create the transaction
        let chain_id = self.state.chain_id();
        let fee = 1_000_000u128;

        let tx = TransactionV2 {
            chain_id,
            from: caller_address,
            fee,
            nonce,
            payload: TxPayload::DocClass(docclass_tx_data),
        };

        // Sign the transaction
        let signing_hash = tx.signing_hash();
        let signature = sumchain_crypto::sign(signing_hash.as_bytes(), keypair.private_key());
        let signed_tx = SignedTransaction::new_v2(
            tx,
            *signature.as_bytes(),
            *keypair.public_key().as_bytes(),
        );

        let tx_hash = signed_tx.hash();

        // Add to mempool
        if let Err(e) = self.mempool.add(signed_tx.clone()) {
            return Ok(RevokeAcademicCredentialResponse {
                success: false,
                tx_hash: None,
                credential_id: None,
                error: Some(format!("Transaction rejected: {}", e)),
            });
        }

        // Broadcast to network
        if let Err(e) = self.tx_sender.send(signed_tx).await {
            return Ok(RevokeAcademicCredentialResponse {
                success: false,
                tx_hash: Some(tx_hash.to_hex()),
                credential_id: Some(format!("0x{}", hex::encode(credential_id))),
                error: Some(format!("Failed to broadcast: {}", e)),
            });
        }

        info!("Academic credential revocation submitted: {:?} (tx: {})", credential_id, tx_hash);

        Ok(RevokeAcademicCredentialResponse {
            success: true,
            tx_hash: Some(tx_hash.to_hex()),
            credential_id: Some(format!("0x{}", hex::encode(credential_id))),
            error: None,
        })
    }

    async fn docclass_get_academic_credentials_by_holder(
        &self,
        holder_address: String,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> std::result::Result<Vec<DocClassCredentialInfo>, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::docclass::DocSubcode;
        use sumchain_storage::DocClassStore;

        let page = page_of("docclass_getAcademicCredentialsByHolder", limit, offset)?;

        // Parse holder address
        let holder = parse_base58_address_arg(&holder_address)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid holder address: {}", e)))?;

        let docclass_store = DocClassStore::new(&self.db);

        // One bounded scan, not three unbounded ones (SC-7). This looped over
        // the three academic subcodes calling `get_by_subcode`, which returns
        // every credential of that subcode in the family, and filtered each
        // whole result by holder afterwards: three full family scans per call,
        // three whole-family `Vec`s, for a result that is normally a handful of
        // rows. Both predicates are now inside a single scan.
        //
        // A read error no longer becomes an empty list. The old loop logged the
        // failure and carried on with the other subcodes, so a caller could be
        // told an employee holds no diploma because the read for it failed.
        let credentials = docclass_store
            .credentials()
            .get_by_holder_in_subcodes_paged(
                &holder,
                &[
                    DocSubcode::AcademicTranscript,
                    DocSubcode::Diploma,
                    DocSubcode::EnrollmentVerification,
                ],
                page,
            )
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        // The conversion stays inline rather than moving to
        // `academic_to_rpc_info`: that helper hex-encodes WITHOUT the `0x`
        // prefix this method has always emitted, and changing a field's
        // encoding is a different change from bounding a read.
        Ok(credentials
            .into_iter()
            .map(|credential| DocClassCredentialInfo {
                credential_id: format!("0x{}", hex::encode(credential.credential_id)),
                subcode: credential.subcode as u16,
                subcode_name: match credential.subcode {
                    DocSubcode::AcademicTranscript => "AcademicTranscript".to_string(),
                    DocSubcode::Diploma => "Diploma".to_string(),
                    DocSubcode::EnrollmentVerification => "EnrollmentVerification".to_string(),
                    other => format!("{:?}", other),
                },
                subject_commitment: format!("0x{}", hex::encode(credential.subject_commitment)),
                issuer: credential.issuer.to_base58(),
                jurisdiction: credential.jurisdiction.clone(),
                schema_hash: format!("0x{}", hex::encode(credential.schema_hash)),
                content_commitment: format!("0x{}", hex::encode(credential.content_commitment)),
                issued_at: credential.issued_at,
                valid_from: credential.valid_from,
                expires_at: credential.expires_at,
                revocation_status: match credential.revocation_status {
                    sumchain_primitives::docclass::RevocationStatus::Active => "Active".to_string(),
                    sumchain_primitives::docclass::RevocationStatus::Suspended => "Suspended".to_string(),
                    sumchain_primitives::docclass::RevocationStatus::Revoked => "Revoked".to_string(),
                    sumchain_primitives::docclass::RevocationStatus::Superseded => "Superseded".to_string(),
                    sumchain_primitives::docclass::RevocationStatus::Expired => "Expired".to_string(),
                },
                superseded_by: credential.superseded_by.map(|id| format!("0x{}", hex::encode(id))),
                metadata: Some(DocClassCredentialMetadata {
                    title: credential.metadata.title,
                    credential_type: credential.metadata.credential_type,
                    program: credential.metadata.program,
                    issue_date: credential.metadata.issue_date,
                    completion_date: credential.metadata.completion_date,
                }),
                payload_hash: credential.payload_hash.map(|h| format!("0x{}", hex::encode(h))),
                payload_hint: credential.payload_hint.clone(),
            })
            .collect())
    }

    async fn policy_build_create_account(
        &self,
        request: BuildCreateAccountRequest,
    ) -> std::result::Result<PolicyBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::policy_account::{PolicyAccount, PolicyAccountOperation, PolicyAccountTxData};
        use sumchain_state::policy_account_executor::CreatePolicyAccountRequest as ExecCreate;

        let from = self.parse_address(&request.from)?;
        let mut members = Vec::with_capacity(request.members.len());
        for m in &request.members {
            members.push(m.to_member().map_err(RpcError::InvalidParams)?);
        }
        let policy = request.policy.to_config().map_err(RpcError::InvalidParams)?;
        let salt = hex::decode(request.salt.strip_prefix("0x").unwrap_or(&request.salt))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid salt hex: {}", e)))?;

        let id = PolicyAccount::compute_id(&members, &salt);
        let address = PolicyAccount::id_to_address(&id);

        let exec_req = ExecCreate { members, policy, salt };
        let data = PolicyAccountTxData {
            operation: PolicyAccountOperation::Create,
            data: bincode::serialize(&exec_req)
                .map_err(|e| RpcError::Internal(format!("encode failed: {}", e)))?,
            recipient: from,
        };
        let fee = request.fee.unwrap_or(POLICY_DEFAULT_FEE);
        let mut resp = self.build_unsigned_policy_tx(from, fee, data)?;
        resp.policy_account_id = Some(format!("0x{}", hex::encode(id)));
        resp.address = Some(address.to_base58());
        Ok(resp)
    }

    async fn policy_get_account(&self, policy_account_id: String) -> std::result::Result<PolicyAccountInfo, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&policy_account_id)?;
        let account = PolicyAccountStorage::new(&self.db)
            .policy_accounts()
            .get(&id)
            .map_err(|e| RpcError::Internal(e.to_string()))?
            .ok_or_else(|| RpcError::InvalidParams("Policy account not found".to_string()))?;
        Ok(PolicyAccountInfo::from_account(&account))
    }

    async fn policy_get_account_by_address(&self, address: String) -> std::result::Result<Option<PolicyAccountInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&address)?;
        let account = PolicyAccountStorage::new(&self.db)
            .policy_accounts()
            .get_by_address(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(account.map(|a| PolicyAccountInfo::from_account(&a)))
    }

    async fn policy_list_member_accounts(&self, member_address: String) -> std::result::Result<Vec<PolicyAccountInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&member_address)?;
        let accounts = PolicyAccountStorage::new(&self.db)
            .policy_accounts()
            .list_by_member(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(accounts.iter().map(PolicyAccountInfo::from_account).collect())
    }

    async fn policy_build_submit_proposal(
        &self,
        request: BuildSubmitProposalRequest,
    ) -> std::result::Result<PolicyBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::policy_account::{PolicyAccountOperation, PolicyAccountTxData, Proposal};
        use sumchain_primitives::Hash;
        use sumchain_state::policy_account_executor::SubmitProposalRequest as ExecSubmit;

        let from = self.parse_address(&request.from)?;
        let policy_account_id = self.parse_hex32(&request.policy_account_id)?;
        let action_payload = hex::decode(request.action_data.strip_prefix("0x").unwrap_or(&request.action_data))
            .map_err(|e| RpcError::InvalidParams(format!("Invalid action_data hex: {}", e)))?;

        let mut approvals = Vec::with_capacity(request.approvals.len());
        for a in &request.approvals {
            approvals.push(a.to_member_approval().map_err(RpcError::InvalidParams)?);
        }

        // Derive the proposal id against the account's current policy nonce.
        let account = PolicyAccountStorage::new(&self.db)
            .policy_accounts()
            .get(&policy_account_id)
            .map_err(|e| RpcError::Internal(e.to_string()))?
            .ok_or_else(|| RpcError::InvalidParams("Policy account not found".to_string()))?;
        let action_hash = Hash::hash(&action_payload);
        let proposal_id = Proposal::compute_id(&policy_account_id, account.nonce, &action_hash);

        let exec_req = ExecSubmit {
            policy_account_id,
            action_payload,
            approvals,
            expires_at: request.expires_at,
        };
        let data = PolicyAccountTxData {
            operation: PolicyAccountOperation::SubmitProposal,
            data: bincode::serialize(&exec_req)
                .map_err(|e| RpcError::Internal(format!("encode failed: {}", e)))?,
            recipient: from,
        };
        let fee = request.fee.unwrap_or(POLICY_DEFAULT_FEE);
        let mut resp = self.build_unsigned_policy_tx(from, fee, data)?;
        resp.proposal_id = Some(format!("0x{}", hex::encode(proposal_id)));
        resp.action_hash = Some(format!("0x{}", hex::encode(action_hash.as_bytes())));
        Ok(resp)
    }

    async fn policy_build_execute_proposal(
        &self,
        request: BuildExecuteProposalRequest,
    ) -> std::result::Result<PolicyBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::policy_account::{PolicyAccountOperation, PolicyAccountTxData};
        use sumchain_state::policy_account_executor::ExecuteProposalRequest as ExecExec;

        let from = self.parse_address(&request.from)?;
        let proposal_id = self.parse_hex32(&request.proposal_id)?;
        let exec_req = ExecExec { proposal_id };
        let data = PolicyAccountTxData {
            operation: PolicyAccountOperation::ExecuteProposal,
            data: bincode::serialize(&exec_req)
                .map_err(|e| RpcError::Internal(format!("encode failed: {}", e)))?,
            recipient: from,
        };
        let fee = request.fee.unwrap_or(POLICY_DEFAULT_FEE);
        Ok(self.build_unsigned_policy_tx(from, fee, data)?)
    }

    async fn policy_build_cancel_proposal(
        &self,
        request: BuildCancelProposalRequest,
    ) -> std::result::Result<PolicyBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::policy_account::{PolicyAccountOperation, PolicyAccountTxData};

        let from = self.parse_address(&request.from)?;
        let proposal_id = self.parse_hex32(&request.proposal_id)?;
        // CancelProposal's executor decodes a raw `ProposalId`, not a request
        // wrapper — encode the 32-byte id directly so the on-chain payload is
        // exactly `CancelProposal + ProposalId`.
        let data = PolicyAccountTxData {
            operation: PolicyAccountOperation::CancelProposal,
            data: bincode::serialize(&proposal_id)
                .map_err(|e| RpcError::Internal(format!("encode failed: {}", e)))?,
            recipient: from,
        };
        let fee = request.fee.unwrap_or(POLICY_DEFAULT_FEE);
        Ok(self.build_unsigned_policy_tx(from, fee, data)?)
    }

    async fn policy_get_proposal(&self, proposal_id: String) -> std::result::Result<ProposalInfo, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&proposal_id)?;
        let proposal = PolicyAccountStorage::new(&self.db)
            .proposals()
            .get(&id)
            .map_err(|e| RpcError::Internal(e.to_string()))?
            .ok_or_else(|| RpcError::InvalidParams("Proposal not found".to_string()))?;
        Ok(ProposalInfo::from_proposal(&proposal))
    }

    async fn policy_list_proposals(&self, policy_account_id: String) -> std::result::Result<Vec<ProposalInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&policy_account_id)?;
        let proposals = PolicyAccountStorage::new(&self.db)
            .proposals()
            .list_by_policy_account(&id)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(proposals.iter().map(ProposalInfo::from_proposal).collect())
    }

    async fn policy_list_pending_proposals(&self, policy_account_id: String) -> std::result::Result<Vec<ProposalInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let id = self.parse_hex32(&policy_account_id)?;
        let proposals = PolicyAccountStorage::new(&self.db)
            .proposals()
            .list_pending(&id)
            .map_err(|e| RpcError::Internal(e.to_string()))?;
        Ok(proposals.iter().map(ProposalInfo::from_proposal).collect())
    }

    async fn storage_get_access_list(
        &self,
        merkle_root: String,
    ) -> std::result::Result<Option<serde_json::Value>, jsonrpsee::types::ErrorObjectOwned> {
        let hash = self.parse_hash(&merkle_root)?;

        let executor = sumchain_state::StorageMetadataExecutor::new(self.db.clone());
        let meta = executor
            .get_metadata(&hash)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        match meta {
            Some(m) => Ok(Some(serde_json::json!({
                "merkle_root": format!("0x{}", hex::encode(m.merkle_root.as_bytes())),
                "owner": m.owner.to_base58(),
                "total_size_bytes": m.total_size_bytes,
                "access_list": m.access_list.iter().map(|a| a.to_base58()).collect::<Vec<_>>(),
                "fee_pool": m.fee_pool,
                "created_at": m.created_at,
            }))),
            None => Ok(None),
        }
    }

    async fn storage_get_active_challenges(
        &self,
        node_address: String,
    ) -> std::result::Result<Vec<serde_json::Value>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&node_address)?;

        let executor = sumchain_state::StorageMetadataExecutor::new(self.db.clone());
        let challenges = executor
            .get_challenges_by_node(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let result: Vec<serde_json::Value> = challenges
            .iter()
            .map(|c| serde_json::json!({
                "challenge_id": format!("0x{}", hex::encode(c.challenge_id.as_bytes())),
                "merkle_root": format!("0x{}", hex::encode(c.merkle_root.as_bytes())),
                "chunk_index": c.chunk_index,
                "target_node": c.target_node.to_base58(),
                "created_at_height": c.created_at_height,
                "expires_at_height": c.expires_at_height,
            }))
            .collect();

        Ok(result)
    }

    async fn storage_get_funded_files(
        &self,
    ) -> std::result::Result<Vec<serde_json::Value>, jsonrpsee::types::ErrorObjectOwned> {
        let executor = sumchain_state::StorageMetadataExecutor::new(self.db.clone());

        let roots = executor
            .get_funded_file_roots()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        let mut files = Vec::with_capacity(roots.len());
        for root in &roots {
            if let Some(m) = executor
                .get_metadata(root)
                .map_err(|e| RpcError::Internal(e.to_string()))?
            {
                files.push(serde_json::json!({
                    "merkle_root": format!("0x{}", hex::encode(m.merkle_root.as_bytes())),
                    "owner": m.owner.to_base58(),
                    "total_size_bytes": m.total_size_bytes,
                    "access_list": m.access_list.iter().map(|a| a.to_base58()).collect::<Vec<_>>(),
                    "fee_pool": m.fee_pool,
                    "created_at": m.created_at,
                }));
            }
        }

        Ok(files)
    }

    async fn storage_get_node_record(
        &self,
        node_address: String,
    ) -> std::result::Result<Option<serde_json::Value>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&node_address)?;

        let executor = sumchain_state::NodeRegistryExecutor::new(self.db.clone());
        let record = executor
            .get_node(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        match record {
            Some(r) => Ok(Some(serde_json::json!({
                "address": r.address.to_base58(),
                "role": format!("{:?}", r.role),
                "staked_balance": r.staked_balance,
                "status": format!("{:?}", r.status),
                "registered_at": r.registered_at,
            }))),
            None => Ok(None),
        }
    }

    async fn storage_get_archive_unbonding(
        &self,
        operator_address: String,
    ) -> std::result::Result<Option<ArchiveUnbondingInfo>, jsonrpsee::types::ErrorObjectOwned> {
        let addr = self.parse_address(&operator_address)?;

        let executor = sumchain_state::NodeRegistryExecutor::new(self.db.clone());
        let record = executor
            .get_archive_unbonding(&addr)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(record.map(|r| ArchiveUnbondingInfo {
            operator: r.operator.to_base58(),
            amount: r.amount,
            started_height: r.started_height,
            unlock_height: r.unlock_height,
            remaining_amount: r.remaining_amount,
        }))
    }

    async fn storage_get_file_info_v2(
        &self,
        merkle_root: String,
        access_offset: Option<u32>,
        access_limit: Option<u32>,
    ) -> std::result::Result<Option<StorageFileInfoV2>, jsonrpsee::types::ErrorObjectOwned> {
        let root = self.parse_hash(&merkle_root)?;
        let offset = access_offset.unwrap_or(0);
        // Default 256, hard cap 1024 — keeps RPC body small on Private files
        // (1024 entries × ~110B = 110 KB, fits comfortably under the default
        // max_response_body_size = 10 MB).
        let limit = access_limit.unwrap_or(256).min(1024);

        let storage = sumchain_state::StorageMetadataExecutor::new(self.db.clone());
        let row = match storage
            .get_metadata_v2(&root)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            Some(r) => r,
            None => return Ok(None),
        };

        let total = row.access_list.len() as u32;
        let start = (offset as usize).min(row.access_list.len());
        let end = start.saturating_add(limit as usize).min(row.access_list.len());
        let window: Vec<AccessEntryRpcV2> = row.access_list[start..end]
            .iter()
            .map(|e| AccessEntryRpcV2 {
                address: e.address.to_base58(),
                encrypted_key_bundle: e
                    .encrypted_key_bundle
                    .as_ref()
                    .map(|b| format!("0x{}", hex::encode(b.0))),
                expires_at: e.expires_at,
            })
            .collect();

        Ok(Some(StorageFileInfoV2 {
            merkle_root: row.merkle_root.to_hex(),
            owner: row.owner.to_base58(),
            plaintext_size_bytes: row.plaintext_size_bytes,
            stored_size_bytes: row.stored_size_bytes,
            chunk_count: row.chunk_count,
            fee_pool: row.fee_pool,
            created_at: row.created_at,
            activated_at_height: row.activated_at_height,
            abandoned_at_height: row.abandoned_at_height,
            assignment_height: row.assignment_height,
            visibility: row.visibility as u8,
            lifecycle: row.lifecycle as u8,
            access_list: window,
            access_total: total,
            access_offset: offset,
            predecessor_root: row.predecessor_root.map(|h| h.to_hex()),
        }))
    }

    async fn storage_get_pushable_files_v2(
        &self,
        offset: Option<u32>,
        limit: Option<u32>,
    ) -> std::result::Result<Vec<PushableFileInfoV2>, jsonrpsee::types::ErrorObjectOwned> {
        let off = offset.unwrap_or(0) as usize;
        let lim = limit.unwrap_or(256).min(1024) as usize;

        let storage = sumchain_state::StorageMetadataExecutor::new(self.db.clone());
        let mut files = storage
            .list_pushable_files_v2()
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        // RocksDB prefix iteration over `[b'F', b'2', merkle_root]` returns
        // rows in lex-asc order on the merkle_root, so the natural iteration
        // order is already stable. Sort defensively in case storage layout
        // ever changes — cheap relative to the list size.
        files.sort_by(|a, b| a.merkle_root.as_bytes().cmp(b.merkle_root.as_bytes()));

        let start = off.min(files.len());
        let end = start.saturating_add(lim).min(files.len());
        Ok(files[start..end]
            .iter()
            .map(|r| PushableFileInfoV2 {
                merkle_root: r.merkle_root.to_hex(),
                chunk_count: r.chunk_count,
                lifecycle: r.lifecycle as u8,
                created_at: r.created_at,
            })
            .collect())
    }

    async fn storage_get_assignment_coverage_v2(
        &self,
        merkle_root: String,
        missing_offset: Option<u32>,
        missing_limit: Option<u32>,
    ) -> std::result::Result<Option<AssignmentCoverageV2>, jsonrpsee::types::ErrorObjectOwned> {
        let root = self.parse_hash(&merkle_root)?;
        // Default 1024, hard cap 16384 per plan §4.
        let limit = missing_limit.unwrap_or(1024).min(16384);
        let offset = missing_offset.unwrap_or(0);

        let storage = sumchain_state::StorageMetadataExecutor::new(self.db.clone());
        let registry = sumchain_state::NodeRegistryExecutor::new(self.db.clone());

        // Read replication_factor from the consensus params this server was
        // configured with — must match the value the executor uses to
        // validate `AcceptAssignmentV2`, otherwise SNIP clients see wrong
        // `assigned_count` per archive.
        let replication_factor = self.chain_params.assignment_replication_factor;

        let summary = match storage
            .compute_coverage_v2(&root, &registry, replication_factor)
            .map_err(|e| RpcError::Internal(e.to_string()))?
        {
            Some(s) => s,
            None => return Ok(None),
        };

        // Per-archive wire entries. `assigned_count` is `Some(n)` when chunk_count
        // was small enough for the chain to compute it (under the safety cap);
        // otherwise `None` is rendered to JSON — clients with very large files
        // compute counts locally via the deterministic assignment function.
        fn map_per_archive(
            entries: &[sumchain_state::storage_metadata::ArchivePerEntry],
        ) -> Vec<ArchiveCoverageSummaryV2> {
            entries
                .iter()
                .map(|p| ArchiveCoverageSummaryV2 {
                    archive: p.archive.to_base58(),
                    assigned_count: p.assigned_count,
                    attested_count: p.attested_count,
                    currently_active: p.currently_active,
                })
                .collect()
        }

        // Top-level `per_archive` is epoch-0-only (issue #62, backward-compatible).
        let per_archive_wire = map_per_archive(&summary.per_archive);

        // Per-epoch detail (issue #62). Reassignment-aware clients read this.
        let per_epoch_wire: Vec<AssignmentEpochCoverageV2> = summary
            .per_epoch
            .iter()
            .map(|e| AssignmentEpochCoverageV2 {
                epoch_height: e.epoch_height,
                is_epoch_zero: e.is_epoch_zero,
                covered_count: e.covered_count,
                per_archive: map_per_archive(&e.per_archive),
            })
            .collect();

        // Compute missing_indices window over the AGGREGATE union: ascending
        // i >= offset where union[i] == 0.
        let mut missing_indices = Vec::new();
        for i in offset..summary.chunk_count {
            if (missing_indices.len() as u32) >= limit {
                break;
            }
            let byte = summary.union.get((i / 8) as usize).copied().unwrap_or(0);
            if (byte >> (i % 8)) & 1 == 0 {
                missing_indices.push(i);
            }
        }

        let missing_total = summary.chunk_count - summary.covered_count;
        let can_activate_now = summary.covered_count == summary.chunk_count
            && summary.lifecycle == sumchain_primitives::FileLifecycleV2::Pending;

        Ok(Some(AssignmentCoverageV2 {
            chunk_count: summary.chunk_count,
            covered_count: summary.covered_count,
            can_activate_now,
            missing_total,
            missing_offset: offset,
            missing_indices,
            per_archive: per_archive_wire,
            assignment_epochs: summary.assignment_epochs.clone(),
            latest_assignment_epoch: summary.latest_assignment_epoch,
            reassignment_needed: summary.reassignment_needed,
            per_epoch: per_epoch_wire,
        }))
    }

    async fn storage_get_active_nodes_at_height(
        &self,
        height: u64,
    ) -> std::result::Result<Vec<NodeRecordInfo>, jsonrpsee::types::ErrorObjectOwned> {
        // Historical state, on a node that may not have any at this height.
        //
        // `get_active_archive_nodes_at_height` walks BACKWARDS to the nearest
        // snapshot. On a node seeded from a state snapshot that walk runs off
        // the bottom of the history this machine holds and returns whatever it
        // finds there — an answer the caller cannot distinguish from a correct
        // one. Refusing is the only honest response, and the predicate is shared
        // so every historical path applies the same rule.
        //
        // UNCONDITIONAL, unlike the block lookups: this path does not fail
        // visibly below the floor, it succeeds wrongly.
        self.refuse_below_history_floor(height)?;

        let executor = sumchain_state::NodeRegistryExecutor::new(self.db.clone());
        let records = executor
            .get_active_archive_nodes_at_height(height)
            .map_err(|e| RpcError::Internal(e.to_string()))?;

        Ok(records
            .into_iter()
            .map(|r| NodeRecordInfo {
                address: r.address.to_base58(),
                role: format!("{:?}", r.role),
                staked_balance: r.staked_balance,
                status: format!("{:?}", r.status),
                registered_at: r.registered_at,
            })
            .collect())
    }

    async fn storage_build_reassign_chunks_v2(
        &self,
        request: crate::types::StorageBuildReassignChunksV2Request,
    ) -> std::result::Result<crate::types::StorageBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use sumchain_primitives::storage_metadata::{
            StorageMetadataOperationV2, StorageMetadataV2TxData,
        };
        use sumchain_primitives::{TransactionV2, TxPayload};

        // No keys, no signing, no execution. Only decode + shape: parse the owner
        // address and the 32-byte merkle root, then assemble the unsigned tx. All
        // authority (owner check, gate, lifecycle, no-op) is left to the executor.
        let from = self.parse_address(&request.from)?;
        let merkle_root = self.parse_hash(&request.merkle_root)?;
        let fee = request.fee.unwrap_or(GOV_DEFAULT_FEE);
        let nonce = self
            .state
            .get_nonce(&from)
            .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {}", e)))?;
        let chain_id = self.state.chain_id();
        let tx = TransactionV2 {
            chain_id,
            from,
            fee,
            nonce,
            payload: TxPayload::StorageMetadataV2(StorageMetadataV2TxData {
                operation: StorageMetadataOperationV2::ReassignChunksV2 { merkle_root },
            }),
        };
        let signing_hash = tx.signing_hash();
        let unsigned = bincode::serialize(&tx)
            .map_err(|e| RpcError::Internal(format!("Failed to encode tx: {}", e)))?;
        Ok(crate::types::StorageBuildResponse {
            unsigned_tx: format!("0x{}", hex::encode(unsigned)),
            signing_hash: format!("0x{}", hex::encode(signing_hash.as_bytes())),
            from: from.to_base58(),
            nonce,
            fee,
            chain_id,
        })
    }

    // ── No-key unsigned-tx family builders (issue #89) ──────────────────────

    async fn token_build_transaction(
        &self,
        request: crate::types::TokenBuildRequest,
    ) -> std::result::Result<crate::types::TxBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::token_ops::*;
        use sumchain_primitives::transaction::{TokenOperation, TokenTxData};
        use sumchain_primitives::TxPayload;

        let from = self.parse_address(&request.from)?;
        // Token id: hex when provided, else zero (Create).
        let token_id = match &request.token_id {
            Some(s) => self.parse_token_id(s)?,
            None => [0u8; 32],
        };
        let (operation, data): (TokenOperation, Vec<u8>) = match request.op {
            crate::types::TokenBuildOp::Create {
                name,
                symbol,
                decimals,
                initial_supply,
                max_supply,
                mintable,
                burnable,
                pausable,
            } => (
                TokenOperation::Create,
                bincode::serialize(&CreateTokenData {
                    name,
                    symbol,
                    decimals,
                    initial_supply,
                    max_supply,
                    mintable,
                    burnable,
                    pausable,
                })
                .map_err(|e| RpcError::Internal(format!("Failed to encode op: {}", e)))?,
            ),
            crate::types::TokenBuildOp::Mint { to, amount } => (
                TokenOperation::Mint,
                bincode::serialize(&TokenMintData { to: self.parse_address(&to)?, amount })
                    .map_err(|e| RpcError::Internal(format!("Failed to encode op: {}", e)))?,
            ),
            crate::types::TokenBuildOp::Burn { amount } => (
                TokenOperation::Burn,
                bincode::serialize(&TokenBurnData { amount })
                    .map_err(|e| RpcError::Internal(format!("Failed to encode op: {}", e)))?,
            ),
            crate::types::TokenBuildOp::Transfer { to, amount } => (
                TokenOperation::Transfer,
                bincode::serialize(&TokenTransferData { to: self.parse_address(&to)?, amount })
                    .map_err(|e| RpcError::Internal(format!("Failed to encode op: {}", e)))?,
            ),
            crate::types::TokenBuildOp::Approve { spender, amount } => (
                TokenOperation::Approve,
                bincode::serialize(&TokenApproveData {
                    spender: self.parse_address(&spender)?,
                    amount,
                })
                .map_err(|e| RpcError::Internal(format!("Failed to encode op: {}", e)))?,
            ),
            crate::types::TokenBuildOp::TransferFrom { from: sub_from, to, amount } => (
                TokenOperation::TransferFrom,
                bincode::serialize(&TokenTransferFromData {
                    from: self.parse_address(&sub_from)?,
                    to: self.parse_address(&to)?,
                    amount,
                })
                .map_err(|e| RpcError::Internal(format!("Failed to encode op: {}", e)))?,
            ),
            crate::types::TokenBuildOp::Pause => (TokenOperation::Pause, vec![]),
            crate::types::TokenBuildOp::Unpause => (TokenOperation::Unpause, vec![]),
            crate::types::TokenBuildOp::TransferOwnership { new_owner } => (
                TokenOperation::TransferOwnership,
                bincode::serialize(&TokenTransferOwnershipData {
                    new_owner: self.parse_address(&new_owner)?,
                })
                .map_err(|e| RpcError::Internal(format!("Failed to encode op: {}", e)))?,
            ),
            crate::types::TokenBuildOp::AddMinter { minter } => (
                TokenOperation::AddMinter,
                bincode::serialize(&TokenMinterData { minter: self.parse_address(&minter)? })
                    .map_err(|e| RpcError::Internal(format!("Failed to encode op: {}", e)))?,
            ),
            crate::types::TokenBuildOp::RemoveMinter { minter } => (
                TokenOperation::RemoveMinter,
                bincode::serialize(&TokenMinterData { minter: self.parse_address(&minter)? })
                    .map_err(|e| RpcError::Internal(format!("Failed to encode op: {}", e)))?,
            ),
        };
        let payload = TxPayload::Token(TokenTxData { token_id, operation, data });
        Ok(self.assemble_unsigned_family_tx(
            from,
            request.fee,
            request.nonce,
            request.chain_id,
            payload,
        )?)
    }

    async fn nft_build_transaction(
        &self,
        request: crate::types::NftBuildRequest,
    ) -> std::result::Result<crate::types::TxBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_nft::collection::CollectionConfig;
        use sumchain_nft::ops::*;
        use sumchain_primitives::transaction::{NftOperation, NftTxData};
        use sumchain_primitives::TxPayload;

        let from = self.parse_address(&request.from)?;
        let collection_id = self.parse_collection_id(&request.collection_id)?;
        let token_id = request.token_id;
        let enc = |v: &[u8]| -> Vec<u8> { v.to_vec() };
        let ser = |b: std::result::Result<Vec<u8>, bincode::Error>| -> Result<Vec<u8>> {
            b.map_err(|e| RpcError::Internal(format!("Failed to encode op: {}", e)))
        };
        let (operation, data): (NftOperation, Vec<u8>) = match request.op {
            crate::types::NftBuildOp::CreateCollection {
                name,
                symbol,
                description,
                config,
                base_uri,
            } => {
                let config = CollectionConfig {
                    max_supply: config.max_supply,
                    transferable: config.transferable,
                    burnable: config.burnable,
                    metadata_updatable: config.metadata_updatable,
                    owner_only_minting: config.owner_only_minting,
                    royalty_bps: config.royalty_bps,
                    royalty_recipient: self.parse_address(&config.royalty_recipient)?,
                };
                (
                    NftOperation::CreateCollection,
                    ser(bincode::serialize(&CreateCollectionData {
                        name,
                        symbol,
                        description,
                        config,
                        base_uri,
                    }))?,
                )
            }
            crate::types::NftBuildOp::Mint { to, metadata, uri_type, uri_value } => (
                NftOperation::Mint,
                ser(bincode::serialize(&NftMintData {
                    to: self.parse_address(&to)?,
                    metadata: enc(&self.parse_hex_bytes(&metadata)?),
                    uri_type,
                    uri_value,
                }))?,
            ),
            crate::types::NftBuildOp::MintDocument { to, metadata, uri_type, uri_value } => (
                NftOperation::MintDocument,
                ser(bincode::serialize(&NftMintData {
                    to: self.parse_address(&to)?,
                    metadata: enc(&self.parse_hex_bytes(&metadata)?),
                    uri_type,
                    uri_value,
                }))?,
            ),
            crate::types::NftBuildOp::BatchMint { requests } => {
                let mut reqs = Vec::with_capacity(requests.len());
                for r in requests {
                    reqs.push(NftBatchMintRequest {
                        to: self.parse_address(&r.to)?,
                        metadata: self.parse_hex_bytes(&r.metadata)?,
                    });
                }
                (
                    NftOperation::BatchMint,
                    ser(bincode::serialize(&NftBatchMintData { requests: reqs }))?,
                )
            }
            crate::types::NftBuildOp::Transfer { to } => (
                NftOperation::Transfer,
                ser(bincode::serialize(&NftTransferData { to: self.parse_address(&to)? }))?,
            ),
            crate::types::NftBuildOp::Approve { approved } => {
                let approved = match approved {
                    Some(a) => Some(self.parse_address(&a)?),
                    None => None,
                };
                (
                    NftOperation::Approve,
                    ser(bincode::serialize(&NftApproveData { approved }))?,
                )
            }
            crate::types::NftBuildOp::Burn => (NftOperation::Burn, vec![]),
            // UpdateMetadata carries the raw replacement bytes directly (no struct).
            crate::types::NftBuildOp::UpdateMetadata { metadata } => {
                (NftOperation::UpdateMetadata, self.parse_hex_bytes(&metadata)?)
            }
            crate::types::NftBuildOp::TransferCollectionOwnership { new_owner } => (
                NftOperation::TransferCollectionOwnership,
                ser(bincode::serialize(&NftTransferCollectionOwnershipData {
                    new_owner: self.parse_address(&new_owner)?,
                }))?,
            ),
            crate::types::NftBuildOp::UpdateCollectionConfig {
                new_royalty_recipient,
                new_base_uri,
            } => {
                let new_royalty_recipient = match new_royalty_recipient {
                    Some(a) => Some(self.parse_address(&a)?),
                    None => None,
                };
                (
                    NftOperation::UpdateCollectionConfig,
                    ser(bincode::serialize(&NftUpdateCollectionConfigData {
                        new_royalty_recipient,
                        new_base_uri,
                    }))?,
                )
            }
            crate::types::NftBuildOp::LockToken => (NftOperation::LockToken, vec![]),
            crate::types::NftBuildOp::UnlockToken => (NftOperation::UnlockToken, vec![]),
        };
        let payload =
            TxPayload::Nft(NftTxData { collection_id, token_id, operation, data });
        Ok(self.assemble_unsigned_family_tx(
            from,
            request.fee,
            request.nonce,
            request.chain_id,
            payload,
        )?)
    }

    async fn staking_build_transaction(
        &self,
        request: crate::types::StakingBuildRequest,
    ) -> std::result::Result<crate::types::TxBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::staking::*;
        use sumchain_primitives::TxPayload;

        let from = self.parse_address(&request.from)?;
        let ser = |b: std::result::Result<Vec<u8>, bincode::Error>| -> Result<Vec<u8>> {
            b.map_err(|e| RpcError::Internal(format!("Failed to encode op: {}", e)))
        };
        let (operation, data): (StakingOperation, Vec<u8>) = match request.op {
            crate::types::StakingBuildOp::CreateValidator { stake, commission_bps, metadata } => (
                StakingOperation::CreateValidator,
                ser(bincode::serialize(&CreateValidatorData {
                    stake,
                    commission_bps,
                    metadata: self.parse_hex_bytes(&metadata)?,
                }))?,
            ),
            crate::types::StakingBuildOp::AddStake { amount } => (
                StakingOperation::AddStake,
                ser(bincode::serialize(&AddStakeData { amount }))?,
            ),
            crate::types::StakingBuildOp::Unstake { amount } => (
                StakingOperation::Unstake,
                ser(bincode::serialize(&UnstakeData { amount }))?,
            ),
            crate::types::StakingBuildOp::UpdateValidator { commission_bps, metadata } => {
                let metadata = match metadata {
                    Some(m) => Some(self.parse_hex_bytes(&m)?),
                    None => None,
                };
                (
                    StakingOperation::UpdateValidator,
                    ser(bincode::serialize(&UpdateValidatorData { commission_bps, metadata }))?,
                )
            }
            crate::types::StakingBuildOp::Unjail => (StakingOperation::Unjail, vec![]),
            crate::types::StakingBuildOp::ClaimRewards => (StakingOperation::ClaimRewards, vec![]),
            crate::types::StakingBuildOp::Delegate { validator_pubkey, amount } => (
                StakingOperation::Delegate,
                ser(bincode::serialize(&DelegateData {
                    validator_pubkey: self.parse_pubkey(&validator_pubkey)?,
                    amount,
                }))?,
            ),
            crate::types::StakingBuildOp::Undelegate { validator_pubkey, amount } => (
                StakingOperation::Undelegate,
                ser(bincode::serialize(&UndelegateData {
                    validator_pubkey: self.parse_pubkey(&validator_pubkey)?,
                    amount,
                }))?,
            ),
            crate::types::StakingBuildOp::ClaimDelegationRewards { validator_pubkey } => (
                StakingOperation::ClaimDelegationRewards,
                ser(bincode::serialize(&ClaimDelegationRewardsData {
                    validator_pubkey: self.parse_pubkey(&validator_pubkey)?,
                }))?,
            ),
            crate::types::StakingBuildOp::WithdrawUnbonded { validator_pubkey } => {
                let validator_pubkey = match validator_pubkey {
                    Some(p) => Some(self.parse_pubkey(&p)?),
                    None => None,
                };
                (
                    StakingOperation::WithdrawUnbonded,
                    ser(bincode::serialize(&WithdrawUnbondedData { validator_pubkey }))?,
                )
            }
            crate::types::StakingBuildOp::SubmitDoubleSignEvidence {
                validator_pubkey,
                height,
                block_hash_1,
                signature_1,
                block_hash_2,
                signature_2,
                submitted_at,
            } => {
                let evidence = DoubleSignEvidence {
                    validator_pubkey: self.parse_pubkey(&validator_pubkey)?,
                    height,
                    block_hash_1: self.parse_pubkey(&block_hash_1)?,
                    signature_1: self.parse_sig64(&signature_1)?,
                    block_hash_2: self.parse_pubkey(&block_hash_2)?,
                    signature_2: self.parse_sig64(&signature_2)?,
                    submitted_at,
                };
                (
                    StakingOperation::SubmitEvidence,
                    ser(bincode::serialize(&SubmitEvidenceData {
                        evidence_type: EvidenceType::DoubleSign,
                        evidence: ser(bincode::serialize(&evidence))?,
                    }))?,
                )
            }
            crate::types::StakingBuildOp::SubmitDowntimeEvidence {
                validator_pubkey,
                start_height,
                end_height,
                missed_blocks,
                submitted_at,
            } => {
                let evidence = DowntimeEvidence {
                    validator_pubkey: self.parse_pubkey(&validator_pubkey)?,
                    start_height,
                    end_height,
                    missed_blocks,
                    submitted_at,
                };
                (
                    StakingOperation::SubmitEvidence,
                    ser(bincode::serialize(&SubmitEvidenceData {
                        evidence_type: EvidenceType::Downtime,
                        evidence: ser(bincode::serialize(&evidence))?,
                    }))?,
                )
            }
        };
        let payload = TxPayload::Staking(StakingTxData { operation, data });
        Ok(self.assemble_unsigned_family_tx(
            from,
            request.fee,
            request.nonce,
            request.chain_id,
            payload,
        )?)
    }

    async fn node_registry_build_transaction(
        &self,
        request: crate::types::NodeRegistryBuildRequest,
    ) -> std::result::Result<crate::types::TxBuildResponse, jsonrpsee::types::ErrorObjectOwned> {
        use sumchain_primitives::node_registry::{
            NodeRegistryOperation, NodeRegistryOperationV2, NodeRegistryTxData,
            NodeRegistryV2TxData, NodeRole,
        };
        use sumchain_primitives::TxPayload;

        let from = self.parse_address(&request.from)?;
        let payload = match request.op {
            crate::types::NodeRegistryBuildOp::Register { role, stake } => {
                let role = match role.to_ascii_lowercase().as_str() {
                    "validator" => NodeRole::Validator,
                    "archive_node" | "archivenode" => NodeRole::ArchiveNode,
                    other => {
                        return Err(RpcError::InvalidParams(format!(
                            "Invalid node role: {}",
                            other
                        ))
                        .into())
                    }
                };
                TxPayload::NodeRegistry(NodeRegistryTxData {
                    operation: NodeRegistryOperation::Register { role, stake },
                })
            }
            crate::types::NodeRegistryBuildOp::BeginUnstake { amount } => {
                TxPayload::NodeRegistry(NodeRegistryTxData {
                    operation: NodeRegistryOperation::BeginUnstake { amount },
                })
            }
            crate::types::NodeRegistryBuildOp::WithdrawUnbonded => {
                TxPayload::NodeRegistry(NodeRegistryTxData {
                    operation: NodeRegistryOperation::WithdrawUnbonded,
                })
            }
            crate::types::NodeRegistryBuildOp::RegisterEncryptionKey { encryption_pubkey } => {
                TxPayload::NodeRegistryV2(NodeRegistryV2TxData {
                    operation: NodeRegistryOperationV2::RegisterEncryptionKey {
                        encryption_pubkey: self.parse_pubkey(&encryption_pubkey)?,
                    },
                })
            }
        };
        Ok(self.assemble_unsigned_family_tx(
            from,
            request.fee,
            request.nonce,
            request.chain_id,
            payload,
        )?)
    }

    async fn docclass_build_transaction(
        &self,
        request: crate::types::DocClassBuildRequest,
    ) -> std::result::Result<crate::types::DocClassBuildResponse, jsonrpsee::types::ErrorObjectOwned>
    {
        use crate::docclass_build::{
            needs_issuer_record, op_from_request, DocClassRequestDefaults,
        };
        use sumchain_primitives::docclass_build::{build_docclass_tx, DocClassTxContext};

        // No keys, no signing, no execution. Reads only: the sender's nonce, the
        // chain id, the latest block's timestamp and, for an issue that omits
        // them, the sender's issuer record. Authority stays with the executor.
        let from = self.parse_address(&request.from)?;
        let fee = request.fee.unwrap_or(GOV_DEFAULT_FEE);
        let nonce = match request.nonce {
            Some(n) => n,
            None => self
                .state
                .get_nonce(&from)
                .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {e}")))?,
        };
        let chain_id = request.chain_id.unwrap_or_else(|| self.state.chain_id());
        let now_ms = match BlockStore::new(&self.db).get_latest() {
            Ok(Some(block)) => block.header.timestamp,
            _ => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        };
        let mut defaults = DocClassRequestDefaults {
            now_ms,
            ..Default::default()
        };
        if needs_issuer_record(&request.op) {
            if let Some(issuer) = sumchain_storage::DocClassIssuerStore::new(&self.db)
                .get(&from)
                .map_err(|e| RpcError::Internal(format!("Failed to read issuer: {e}")))?
            {
                defaults.issuer_name = Some(issuer.name.clone());
                defaults.issuer_jurisdiction = issuer.jurisdictions.first().cloned();
            }
        }
        let op = op_from_request(&request.op, &defaults).map_err(RpcError::InvalidParams)?;
        let built = build_docclass_tx(
            &DocClassTxContext {
                chain_id,
                from,
                nonce,
                fee,
            },
            &op,
        )
        .map_err(|e| RpcError::InvalidParams(e.to_string()))?;
        let signing_hash = built.tx.signing_hash();
        let unsigned = bincode::serialize(&built.tx)
            .map_err(|e| RpcError::Internal(format!("Failed to encode tx: {e}")))?;
        Ok(crate::types::DocClassBuildResponse {
            tx: crate::types::TxBuildResponse {
                unsigned_tx: format!("0x{}", hex::encode(unsigned)),
                signing_hash: format!("0x{}", hex::encode(signing_hash.as_bytes())),
                from: from.to_base58(),
                nonce,
                fee,
                chain_id,
            },
            credential_id: built
                .credential_id
                .map(|id| format!("0x{}", hex::encode(id))),
        })
    }

    async fn employment_build_transaction(
        &self,
        request: crate::types::EmploymentBuildRequest,
    ) -> std::result::Result<
        crate::types::EmploymentBuildResponse,
        jsonrpsee::types::ErrorObjectOwned,
    > {
        use crate::docclass_build::parse_hex32;
        use crate::employment_build::{
            needs_credential, needs_issuer_record, op_from_request, EmploymentRequestDefaults,
        };
        use sumchain_primitives::employment_build::{build_employment_tx, EmploymentTxContext};

        // No keys, no signing, no execution. Reads only: the sender's nonce, the
        // chain id, the latest block's height and timestamp, and, when the
        // request omits them, the sender's issuer record or the credential being
        // revoked. Authority stays with the executor.
        let from = self.parse_address(&request.from)?;
        let fee = request.fee.unwrap_or(GOV_DEFAULT_FEE);
        let nonce = match request.nonce {
            Some(n) => n,
            None => self
                .state
                .get_nonce(&from)
                .map_err(|e| RpcError::Internal(format!("Failed to get nonce: {e}")))?,
        };
        let chain_id = request.chain_id.unwrap_or_else(|| self.state.chain_id());
        // The same latest-block reading the custodial methods use.
        let (latest_height, now_ms) = match BlockStore::new(&self.db).get_latest() {
            Ok(Some(block)) => (block.header.height, block.header.timestamp),
            _ => (
                0,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64,
            ),
        };
        let mut defaults = EmploymentRequestDefaults {
            now_ms,
            latest_height,
            ..Default::default()
        };
        if needs_issuer_record(&request.op) {
            if let Some(issuer) = EmploymentIssuerStore::new(&self.db)
                .get(&from)
                .map_err(|e| RpcError::Internal(format!("Failed to read issuer: {e}")))?
            {
                defaults.issuer = Some((issuer.display_name.clone(), issuer.issuer_class));
            }
        }
        if let Some(id) = needs_credential(&request.op) {
            let id = parse_hex32("employment_id", id).map_err(RpcError::InvalidParams)?;
            if let Some(credential) = EmploymentCredentialStore::new(&self.db)
                .get(&id)
                .map_err(|e| RpcError::Internal(format!("Failed to read credential: {e}")))?
            {
                defaults.employee_address = Some(credential.employee_address);
            }
        }
        let op = op_from_request(&request.op, &defaults).map_err(RpcError::InvalidParams)?;
        let built = build_employment_tx(
            &EmploymentTxContext {
                chain_id,
                from,
                nonce,
                fee,
            },
            &op,
        )
        .map_err(|e| RpcError::InvalidParams(e.to_string()))?;
        let signing_hash = built.tx.signing_hash();
        let unsigned = bincode::serialize(&built.tx)
            .map_err(|e| RpcError::Internal(format!("Failed to encode tx: {e}")))?;
        Ok(crate::types::EmploymentBuildResponse {
            tx: crate::types::TxBuildResponse {
                unsigned_tx: format!("0x{}", hex::encode(unsigned)),
                signing_hash: format!("0x{}", hex::encode(signing_hash.as_bytes())),
                from: from.to_base58(),
                nonce,
                fee,
                chain_id,
            },
            employment_id: built
                .employment_id
                .map(|id| format!("0x{}", hex::encode(id))),
        })
    }
}

// Helper methods for DocClass RPC conversions
impl RpcServer {
    fn identity_to_rpc_info(&self, identity: &sumchain_primitives::IdentityRoot) -> DocClassIdentityInfo {
        DocClassIdentityInfo {
            identity_id: hex::encode(identity.identity_id),
            subject_commitment: hex::encode(identity.subject_commitment),
            controller: identity.controller.to_base58(),
            additional_controllers: identity.additional_controllers.iter().map(|c| c.to_base58()).collect(),
            keys: identity.keys.iter().map(|k| DocClassKeyInfo {
                key_id: k.key_id.clone(),
                key_type: format!("{:?}", k.key_type),
                public_key: hex::encode(k.public_key),
                purposes: k.purposes.iter().map(|p| format!("{:?}", p)).collect(),
                added_at: k.added_at,
                expires_at: k.expires_at,
                active: k.active,
            }).collect(),
            services: identity.services.iter().map(|s| DocClassServiceInfo {
                service_id: s.service_id.clone(),
                service_type: s.service_type.clone(),
                endpoint: s.endpoint.clone(),
                description: s.description.clone(),
            }).collect(),
            created_at: identity.created_at,
            updated_at: identity.updated_at,
            status: format!("{:?}", identity.status),
        }
    }

    fn eligibility_to_rpc_info(&self, eligibility: &sumchain_primitives::EligibilityAttestation) -> DocClassCredentialInfo {
        DocClassCredentialInfo {
            credential_id: hex::encode(eligibility.credential_id),
            subcode: eligibility.subcode.as_u16(),
            subcode_name: eligibility.subcode.name().to_string(),
            subject_commitment: hex::encode(eligibility.subject_commitment),
            issuer: eligibility.issuer.to_base58(),
            jurisdiction: eligibility.jurisdiction.clone(),
            schema_hash: hex::encode(eligibility.schema_hash),
            content_commitment: hex::encode(eligibility.content_commitment),
            issued_at: eligibility.issued_at,
            valid_from: eligibility.valid_from,
            expires_at: eligibility.expires_at,
            revocation_status: format!("{:?}", eligibility.revocation_status),
            superseded_by: eligibility.superseded_by.map(|id| hex::encode(id)),
            metadata: None,
            payload_hash: None,
            payload_hint: None,
        }
    }

    fn academic_to_rpc_info(&self, credential: &sumchain_primitives::AcademicCredential) -> DocClassCredentialInfo {
        DocClassCredentialInfo {
            credential_id: hex::encode(credential.credential_id),
            subcode: credential.subcode.as_u16(),
            subcode_name: credential.subcode.name().to_string(),
            subject_commitment: hex::encode(credential.subject_commitment),
            issuer: credential.issuer.to_base58(),
            jurisdiction: credential.jurisdiction.clone(),
            schema_hash: hex::encode(credential.schema_hash),
            content_commitment: hex::encode(credential.content_commitment),
            issued_at: credential.issued_at,
            valid_from: credential.valid_from,
            expires_at: credential.expires_at,
            revocation_status: format!("{:?}", credential.revocation_status),
            superseded_by: credential.superseded_by.map(|id| hex::encode(id)),
            metadata: Some(DocClassCredentialMetadata {
                title: credential.metadata.title.clone(),
                credential_type: credential.metadata.credential_type.clone(),
                program: credential.metadata.program.clone(),
                issue_date: credential.metadata.issue_date.clone(),
                completion_date: credential.metadata.completion_date.clone(),
            }),
            payload_hash: credential.payload_hash.map(|h| format!("0x{}", hex::encode(h))),
            payload_hint: credential.payload_hint.clone(),
        }
    }

    fn issuer_to_rpc_info(&self, issuer: &sumchain_primitives::DocClassIssuer) -> DocClassIssuerInfo {
        DocClassIssuerInfo {
            address: issuer.address.to_base58(),
            name: issuer.name.clone(),
            issuer_type: format!("{:?}", issuer.issuer_type),
            jurisdictions: issuer.jurisdictions.clone(),
            authorized_subcodes: issuer.authorized_subcodes.iter().map(|s| s.as_u16()).collect(),
            keys: issuer.keys.iter().map(|k| DocClassIssuerKeyInfo {
                key_id: k.key_id.clone(),
                public_key: hex::encode(k.public_key),
                key_type: format!("{:?}", k.key_type),
                added_at: k.added_at,
                expires_at: k.expires_at,
                active: k.active,
                is_primary: k.is_primary,
            }).collect(),
            registered_at: issuer.registered_at,
            updated_at: issuer.updated_at,
            status: format!("{:?}", issuer.status),
            stake_amount: issuer.stake_amount.to_string(),
        }
    }

    // Helper methods for employment conversions
    fn employment_issuer_to_rpc(&self, issuer: &sumchain_primitives::employment::EmploymentIssuerProfile) -> EmploymentIssuerInfo {
        EmploymentIssuerInfo {
            issuer_address: issuer.issuer_address.to_base58(),
            issuer_class: format!("{:?}", issuer.issuer_class),
            display_name: issuer.display_name.clone(),
            issuer_commitment: format!("0x{}", hex::encode(issuer.issuer_commitment)),
            jurisdiction: issuer.jurisdiction_code.clone(),
            policy_id: format!("0x{}", hex::encode(issuer.policy_id)),
            status: format!("{:?}", issuer.status),
            risk_level: issuer.issuer_class.default_risk_level().name().to_string(),
            registered_at_height: issuer.registered_at_height,
            created_at: issuer.created_at,
            updated_at: issuer.updated_at,
        }
    }

    fn employment_credential_to_rpc(&self, cred: &sumchain_primitives::employment::EmploymentCredential, current_time: u64) -> EmploymentCredentialInfo {
        EmploymentCredentialInfo {
            employment_id: format!("0x{}", hex::encode(cred.employment_id)),
            employee_address: cred.employee_address.to_base58(),
            employee_ref: format!("0x{}", hex::encode(cred.employee_ref)),
            employer_ref: format!("0x{}", hex::encode(cred.employer_ref)),
            status: cred.status.name().to_string(),
            tenure_commitment: format!("0x{}", hex::encode(cred.tenure_commitment)),
            role_commitment: cred.role_commitment.map(|r| format!("0x{}", hex::encode(r))),
            employment_type: format!("{:?}", cred.employment_type),
            valid_from: cred.valid_from,
            expiry: cred.expiry,
            policy_id: format!("0x{}", hex::encode(cred.policy_id)),
            revocation_ref: cred.revocation_ref.map(|r| format!("0x{}", hex::encode(r))),
            issuer_address: cred.issuer_address.to_base58(),
            issuer_name: cred.issuer_name.clone(),
            issuer_class: format!("{:?}", cred.issuer_class),
            is_valid: cred.is_valid(current_time),
            created_at: cred.created_at,
            updated_at: cred.updated_at,
        }
    }

    fn income_attestation_to_rpc(&self, att: &sumchain_primitives::employment::IncomeAttestation, current_time: u64) -> IncomeAttestationInfo {
        IncomeAttestationInfo {
            attestation_id: format!("0x{}", hex::encode(att.attestation_id)),
            holder_address: att.holder_address.to_base58(),
            subject_ref: format!("0x{}", hex::encode(att.subject_ref)),
            employment_id: att.employment_id.map(|e| format!("0x{}", hex::encode(e))),
            bracket_commitment: att.threshold_commitment.map(|c| format!("0x{}", hex::encode(c))).unwrap_or_else(|| "none".to_string()),
            period_commitment: format!("0x{}", hex::encode(att.period_commitment)),
            currency_code: format!("{:?}", att.income_bracket),
            attestation_type: format!("{:?}", att.period_type),
            valid_from: att.valid_from,
            expiry: att.expiry,
            policy_id: format!("0x{}", hex::encode(att.policy_id)),
            issuer_address: att.issuer_address.to_base58(),
            is_valid: att.is_valid(current_time),
            created_at: att.created_at,
        }
    }
}

// ============================================================================
// Phase 0b checkpoint 1 — RPC contract tests (SNIP V2 Asks 8, 11)
//
// These tests cover the dispatch logic and JSON wire shape for
// chain_getBlockHeight + chain_getTransactionStatus without requiring a full
// RpcServer harness. The dispatch logic is in `classify_tx_status` (above);
// for `chain_getBlockHeight`, the parameter→branch mapping is exercised
// indirectly via the `BlockHeightInfo` JSON shape tests since that contract
// is what SNIP serializes against.
// ============================================================================
// ============================================================================
// SRC-817/818 Education suite — stored → RPC-view converters (Phase 4)
// Pure functions; no DB access. 32-byte fields => 0x+hex; Addresses =>
// base58 (chain canonical). Status/kind/audience => numeric + label.
// Never emits raw grade/submission/answer-key/decryption material —
// the stored records only ever hold commitments + refs.
// ============================================================================

fn edu_hex0x(b: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(b))
}

/// Parse a `0x`-prefixed (or bare) 64-hex string into `[u8;32]`.
/// Free fn so it is unit-testable without an `RpcServer`.
fn edu_parse_hex32(s: &str) -> std::result::Result<[u8; 32], String> {
    let trimmed = s.strip_prefix("0x").unwrap_or(s);
    let bytes =
        hex::decode(trimmed).map_err(|_| format!("Invalid hex32: {s}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "expected 32 bytes (64 hex chars), got {}",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn edu_cat_status_label(c: u8) -> String {
    match c {
        0 => "Draft",
        1 => "Active",
        2 => "Deprecated",
        3 => "Archived",
        _ => "Unknown",
    }
    .to_string()
}

fn edu_off_status_label(c: u8) -> String {
    match c {
        0 => "Draft",
        1 => "Active",
        2 => "EnrollmentClosed",
        3 => "Completed",
        4 => "Archived",
        5 => "Suspended",
        6 => "Cancelled",
        _ => "Unknown",
    }
    .to_string()
}

fn edu_assess_status_label(c: u8) -> String {
    match c {
        0 => "Draft",
        1 => "Open",
        2 => "Closed",
        3 => "Graded",
        _ => "Unknown",
    }
    .to_string()
}

fn edu_content_kind_label(c: u8) -> String {
    match c {
        0 => "Description",
        1 => "LearningOutcomes",
        2 => "DefaultSyllabus",
        3 => "DefaultAssessmentPolicy",
        _ => "Unknown",
    }
    .to_string()
}

fn edu_policy_to_info(
    p: &sumchain_primitives::education::ContentAccessPolicy,
) -> crate::types::ContentAccessPolicyInfo {
    use sumchain_primitives::education::AccessAudience::*;
    let (kind, label, sc) = match &p.audience {
        Public => (0u8, "Public", None),
        EnrolledStudents => (1, "EnrolledStudents", None),
        InstructorsOnly => (2, "InstructorsOnly", None),
        StaffOnly => (3, "StaffOnly", None),
        IndividualStudent(c) => (4, "IndividualStudent", Some(edu_hex0x(c))),
    };
    crate::types::ContentAccessPolicyInfo {
        opens_at: p.opens_at,
        closes_at: p.closes_at,
        grace_until: p.grace_until,
        audience_kind: kind,
        audience_label: label.to_string(),
        audience_student_commitment: sc,
        revoke_on_course_archive: p.revoke_on_course_archive,
    }
}

fn edu_snip_to_info(
    m: &sumchain_primitives::education::ManagedSnipRef,
) -> crate::types::ManagedSnipRefInfo {
    crate::types::ManagedSnipRefInfo {
        content_root: edu_hex0x(&m.snip_ref.content_root),
        snip_file_id: m.snip_ref.snip_file_id.as_ref().map(edu_hex0x),
        size_bytes: m.snip_ref.size_bytes,
        schema_version: m.snip_ref.schema_version,
        access_policy: edu_policy_to_info(&m.access_policy),
    }
}

fn edu_catalog_to_info(c: &StoredCatalogEntry) -> crate::types::CatalogEntryInfo {
    crate::types::CatalogEntryInfo {
        catalog_id: edu_hex0x(&c.catalog_id),
        institution_id: edu_hex0x(&c.institution_id),
        department: c.department.clone(),
        course_code: c.course_code.clone(),
        course_title: c.course_title.clone(),
        title_commitment: c.title_commitment.as_ref().map(edu_hex0x),
        course_level: c.course_level,
        credit_hours: c.credit_hours,
        credit_commitment: c.credit_commitment.as_ref().map(edu_hex0x),
        prerequisites_count: c.prerequisites_count,
        prerequisites_root: edu_hex0x(&c.prerequisites_root),
        accreditation_count: c.accreditation_count,
        accreditation_root: edu_hex0x(&c.accreditation_root),
        status_code: c.status,
        status_label: edu_cat_status_label(c.status),
        version: c.version,
        supersedes: c.supersedes.as_ref().map(edu_hex0x),
        superseded_by: c.superseded_by.as_ref().map(edu_hex0x),
        owner: c.owner.to_base58(),
        created_at_height: c.created_at_height,
        updated_at_height: c.updated_at_height,
        nonce: c.nonce,
    }
}

fn edu_offering_to_info(o: &StoredOffering) -> crate::types::OfferingInfo {
    crate::types::OfferingInfo {
        offering_id: edu_hex0x(&o.offering_id),
        catalog_id: edu_hex0x(&o.catalog_id),
        term: o.term.clone(),
        section: o.section.clone(),
        instruction_start_at: o.instruction_start_at,
        instruction_end_at: o.instruction_end_at,
        final_grade_submission_deadline: o.final_grade_submission_deadline,
        owner: o.owner.to_base58(),
        status_code: o.status,
        status_label: edu_off_status_label(o.status),
        instructor_count: o.instructor_count,
        instructor_root: edu_hex0x(&o.instructor_root),
        content_count: o.content_count,
        content_root: edu_hex0x(&o.content_root),
        assessment_count: o.assessment_count,
        assessment_root: edu_hex0x(&o.assessment_root),
        enrollment_count: o.enrollment_count,
        enrollment_root: edu_hex0x(&o.enrollment_root),
        created_at_height: o.created_at_height,
        updated_at_height: o.updated_at_height,
        nonce: o.nonce,
    }
}

fn edu_assessment_to_info(a: &StoredAssessment) -> crate::types::AssessmentInfo {
    crate::types::AssessmentInfo {
        offering_id: edu_hex0x(&a.offering_id),
        assessment_id: edu_hex0x(&a.assessment_id),
        kind: a.kind,
        kind_label: match a.kind {
            0 => "Assignment",
            1 => "Exam",
            2 => "Quiz",
            3 => "Project",
            _ => "Unknown",
        }
        .to_string(),
        instructions: edu_snip_to_info(&a.instructions),
        spec_commitment: edu_hex0x(&a.spec_commitment),
        opens_at: a.opens_at,
        due_at: a.due_at,
        max_attempts: a.max_attempts,
        weight_bps: a.weight_bps,
        answer_key_commitment: a.answer_key_commitment.as_ref().map(edu_hex0x),
        answer_key_access: a.answer_key_access.as_ref().map(edu_policy_to_info),
        status_code: a.status,
        status_label: edu_assess_status_label(a.status),
        created_at_height: a.created_at_height,
    }
}

fn edu_enrollment_to_info(
    e: &StoredEnrollmentLink,
) -> crate::types::EnrollmentLinkInfo {
    crate::types::EnrollmentLinkInfo {
        student_commitment: edu_hex0x(&e.student_commitment),
        enrollment_ref: edu_hex0x(&e.enrollment_ref),
        linked_at_height: e.linked_at_height,
    }
}

fn edu_submission_to_info(
    s: &StoredSubmissionReceipt,
) -> crate::types::SubmissionReceiptInfo {
    crate::types::SubmissionReceiptInfo {
        offering_id: edu_hex0x(&s.offering_id),
        assessment_id: edu_hex0x(&s.assessment_id),
        student_commitment: edu_hex0x(&s.student_commitment),
        attempt: s.attempt,
        submission_commitment: edu_hex0x(&s.submission_commitment),
        work: edu_snip_to_info(&s.work),
        student_auth_commitment: s.student_auth_commitment.as_ref().map(edu_hex0x),
        enrollment_ref: edu_hex0x(&s.enrollment_ref),
        submitter: s.submitter.to_base58(),
        late: s.late,
        submitted_at_height: s.submitted_at_height,
        submitted_at_ts: s.submitted_at_ts,
        status_code: s.status,
        status_label: match s.status {
            0 => "Submitted",
            1 => "Graded",
            2 => "Resubmitted",
            3 => "Voided",
            _ => "Unknown",
        }
        .to_string(),
    }
}

fn edu_grade_to_info(g: &StoredGradeRecord) -> crate::types::GradeRecordInfo {
    crate::types::GradeRecordInfo {
        offering_id: edu_hex0x(&g.offering_id),
        assessment_id: edu_hex0x(&g.assessment_id),
        student_commitment: edu_hex0x(&g.student_commitment),
        grade_commitment: edu_hex0x(&g.grade_commitment),
        feedback: g.feedback.as_ref().map(edu_snip_to_info),
        grader: g.grader.to_base58(),
        grader_role: g.grader_role,
        graded_at_height: g.graded_at_height,
        status_code: g.status,
        status_label: match g.status {
            0 => "Provisional",
            1 => "Finalized",
            2 => "Revised",
            _ => "Unknown",
        }
        .to_string(),
        finalized: g.finalized,
    }
}

#[cfg(test)]
mod phase_0b_rpc_tests {
    // The pure `classify_inference_attestation_status` tests now live
    // in `sumchain-primitives` (with the classifier itself) so they
    // can run without the rpc crate's storage transitive deps. See
    // `crates/primitives/tests/inference_attestation_fixtures.rs`.
    use super::*;
    use sumchain_primitives::{Hash, Receipt, TxStatus};

    fn mk_receipt(status: TxStatus, block_height: u64) -> Receipt {
        Receipt::new(Hash::hash(b"tx"), block_height, 0, status, 10)
    }

    // ------- classify_tx_status --------------------------------------------

    /// The eviction history only turns `Unknown` into `Dropped`: a receipt
    /// and a place in the pool take precedence.
    #[test]
    fn a_local_eviction_reads_dropped_only_without_a_receipt_or_a_place_in_the_pool() {
        let unknown = classify_tx_status(None, false, |_| true, FinalityMechanism::LocalDepth);
        assert!(matches!(
            report_local_eviction(unknown.clone(), true),
            TxStatusV2::Dropped
        ));
        assert!(matches!(
            report_local_eviction(unknown, false),
            TxStatusV2::Unknown
        ));
        let pending = classify_tx_status(None, true, |_| true, FinalityMechanism::LocalDepth);
        assert!(matches!(
            report_local_eviction(pending, true),
            TxStatusV2::Pending
        ));
        for (receipt, finalized) in [
            (mk_receipt(TxStatus::Success, 7), true),
            (mk_receipt(TxStatus::Success, 7), false),
            (mk_receipt(TxStatus::InvalidNonce, 7), true),
        ] {
            let status = classify_tx_status(
                Some(&receipt),
                false,
                |_| finalized,
                FinalityMechanism::LocalDepth,
            );
            let expected = serde_json::to_value(&status).unwrap();
            assert_eq!(
                serde_json::to_value(report_local_eviction(status, true)).unwrap(),
                expected
            );
        }
        assert_eq!(
            serde_json::to_value(TxStatusV2::Dropped).unwrap(),
            serde_json::json!({ "kind": "dropped" })
        );
    }

    #[test]
    fn classify_unknown_when_no_receipt_and_no_mempool() {
        let s = classify_tx_status(None, false, |_| true, FinalityMechanism::LocalDepth);
        assert!(matches!(s, TxStatusV2::Unknown));
    }

    #[test]
    fn classify_pending_when_in_mempool_only() {
        let s = classify_tx_status(None, true, |_| true, FinalityMechanism::LocalDepth);
        assert!(matches!(s, TxStatusV2::Pending));
    }

    #[test]
    fn classify_finalized_when_success_receipt_in_finalized_block() {
        let r = mk_receipt(TxStatus::Success, 42);
        let s = classify_tx_status(Some(&r), false, |h| h == 42, FinalityMechanism::LocalDepth);
        match s {
            TxStatusV2::Finalized {
                block_height,
                finality_mechanism,
            } => {
                assert_eq!(block_height, 42);
                assert_eq!(finality_mechanism, "local-depth");
            }
            other => panic!("expected Finalized, got {other:?}"),
        }
    }

    #[test]
    fn classify_included_when_success_receipt_in_unfinalized_block() {
        let r = mk_receipt(TxStatus::Success, 42);
        let s = classify_tx_status(Some(&r), false, |_| false, FinalityMechanism::LocalDepth);
        assert!(matches!(s, TxStatusV2::Included { block_height: 42 }));
    }

    #[test]
    fn classify_failed_carries_block_height_and_reason() {
        let r = mk_receipt(TxStatus::InvalidNonce, 17);
        let s = classify_tx_status(Some(&r), false, |_| true, FinalityMechanism::LocalDepth);
        match s {
            TxStatusV2::Failed { block_height, reason } => {
                assert_eq!(block_height, Some(17));
                assert_eq!(reason, "invalid nonce");
            }
            other => panic!("expected Failed, got {:?}", other),
        }
    }

    #[test]
    fn classify_failed_does_not_depend_on_finality() {
        // Documented caveat: Failed { block_height } is returned regardless
        // of whether the block is finalized. SNIP treats this as terminal.
        let r = mk_receipt(TxStatus::Failed(7), 99);
        let finalized =
            classify_tx_status(Some(&r), false, |_| true, FinalityMechanism::LocalDepth);
        let unfinalized =
            classify_tx_status(Some(&r), false, |_| false, FinalityMechanism::LocalDepth);
        assert!(matches!(finalized,   TxStatusV2::Failed { block_height: Some(99), .. }));
        assert!(matches!(unfinalized, TxStatusV2::Failed { block_height: Some(99), .. }));
    }

    #[test]
    fn classify_receipt_takes_precedence_over_mempool() {
        // Edge case: tx is both in receipt store and mempool (e.g., mempool
        // hasn't pruned yet after inclusion). Receipt wins.
        let r = mk_receipt(TxStatus::Success, 5);
        let s = classify_tx_status(Some(&r), true, |h| h == 5, FinalityMechanism::LocalDepth);
        assert!(matches!(
            s,
            TxStatusV2::Finalized {
                block_height: 5,
                ..
            }
        ));
    }

    // ------- TxStatusV2 JSON wire shape ------------------------------------

    #[test]
    fn tx_status_v2_json_shape_unknown() {
        let json = serde_json::to_value(&TxStatusV2::Unknown).unwrap();
        assert_eq!(json, serde_json::json!({ "kind": "unknown" }));
    }

    #[test]
    fn tx_status_v2_json_shape_pending() {
        let json = serde_json::to_value(&TxStatusV2::Pending).unwrap();
        assert_eq!(json, serde_json::json!({ "kind": "pending" }));
    }

    #[test]
    fn tx_status_v2_json_shape_included() {
        let json = serde_json::to_value(&TxStatusV2::Included { block_height: 42 }).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "kind": "included", "block_height": 42 })
        );
    }

    #[test]
    fn tx_status_v2_json_shape_finalized() {
        let v = TxStatusV2::Finalized {
            block_height: 100,
            finality_mechanism: FinalityMechanism::LocalDepth.name().to_string(),
        };
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "kind": "finalized",
                "block_height": 100,
                "finality_mechanism": "local-depth"
            })
        );
    }

    /// #270: the label is ADDED. Every key the `Finalized` shape had before
    /// keeps its value, and a reader that knows only those keys — SNIP's
    /// `TxStatusV2` — still decodes it, because neither side denies unknown
    /// fields.
    #[test]
    fn tx_status_v2_finalized_label_is_additive() {
        let json = serde_json::to_value(classify_tx_status(
            Some(&mk_receipt(TxStatus::Success, 100)),
            false,
            |_| true,
            FinalityMechanism::LocalDepth,
        ))
        .unwrap();
        let obj = json.as_object().unwrap();
        assert_eq!(obj["kind"], "finalized");
        assert_eq!(obj["block_height"], 100);
        assert_eq!(obj["finality_mechanism"], "local-depth");
        assert_eq!(obj.len(), 3, "exactly one key added: {json}");

        #[derive(serde::Deserialize, Debug, PartialEq)]
        #[serde(tag = "kind", rename_all = "snake_case")]
        enum PreLabelReader {
            Finalized { block_height: u64 },
        }
        assert_eq!(
            serde_json::from_value::<PreLabelReader>(json).unwrap(),
            PreLabelReader::Finalized { block_height: 100 }
        );
    }

    /// The statuses that make no finality claim are byte-for-byte unchanged.
    #[test]
    fn tx_status_v2_other_kinds_carry_no_label() {
        for (status, expected) in [
            (
                classify_tx_status(None, false, |_| true, FinalityMechanism::LocalDepth),
                serde_json::json!({ "kind": "unknown" }),
            ),
            (
                classify_tx_status(None, true, |_| true, FinalityMechanism::LocalDepth),
                serde_json::json!({ "kind": "pending" }),
            ),
            (
                classify_tx_status(
                    Some(&mk_receipt(TxStatus::Success, 9)),
                    false,
                    |_| false,
                    FinalityMechanism::LocalDepth,
                ),
                serde_json::json!({ "kind": "included", "block_height": 9 }),
            ),
            (
                classify_tx_status(
                    Some(&mk_receipt(TxStatus::InvalidNonce, 9)),
                    false,
                    |_| true,
                    FinalityMechanism::LocalDepth,
                ),
                serde_json::json!({ "kind": "failed", "block_height": 9, "reason": "invalid nonce" }),
            ),
        ] {
            assert_eq!(serde_json::to_value(&status).unwrap(), expected);
        }
    }

    #[test]
    fn tx_status_v2_json_shape_failed_with_height() {
        let v = TxStatusV2::Failed {
            block_height: Some(7),
            reason: "invalid nonce".to_string(),
        };
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "kind": "failed", "block_height": 7, "reason": "invalid nonce" })
        );
    }

    #[test]
    fn tx_status_v2_json_shape_failed_without_height() {
        let v = TxStatusV2::Failed {
            block_height: None,
            reason: "rejected".to_string(),
        };
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "kind": "failed", "block_height": null, "reason": "rejected" })
        );
    }

    #[test]
    fn tx_status_v2_json_round_trip() {
        let cases = vec![
            TxStatusV2::Unknown,
            TxStatusV2::Pending,
            TxStatusV2::Included { block_height: 1 },
            TxStatusV2::Finalized {
                block_height: 2,
                finality_mechanism: "local-depth".to_string(),
            },
            TxStatusV2::Failed { block_height: Some(3), reason: "x".to_string() },
            TxStatusV2::Dropped,
        ];
        for c in cases {
            let s = serde_json::to_string(&c).unwrap();
            let back: TxStatusV2 = serde_json::from_str(&s).unwrap();
            // PartialEq isn't derived; compare via re-serialization.
            assert_eq!(s, serde_json::to_string(&back).unwrap());
        }
    }

    // ------- BlockHeightInfo JSON wire shape -------------------------------

    #[test]
    fn block_height_info_json_shape() {
        let v = BlockHeightInfo {
            height: 42,
            finality: "finalized".to_string(),
            finality_mechanism: Some("local-depth".to_string()),
        };
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "height": 42,
                "finality": "finalized",
                "finality_mechanism": "local-depth"
            })
        );
    }

    /// The `"latest"` view makes no finality claim, so it carries no label and
    /// its JSON is exactly what it was before #270.
    #[test]
    fn block_height_info_latest_json_shape_is_unchanged() {
        let v = BlockHeightInfo {
            height: 7,
            finality: "latest".to_string(),
            finality_mechanism: None,
        };
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "height": 7, "finality": "latest" })
        );
    }

    #[test]
    fn block_height_info_round_trip() {
        let v = BlockHeightInfo {
            height: 7,
            finality: "latest".to_string(),
            finality_mechanism: None,
        };
        let s = serde_json::to_string(&v).unwrap();
        let back: BlockHeightInfo = serde_json::from_str(&s).unwrap();
        assert_eq!(back.height, 7);
        assert_eq!(back.finality, "latest");
        assert_eq!(back.finality_mechanism, None);
        // A response from a node without the label still decodes.
        let old: BlockHeightInfo =
            serde_json::from_str(r#"{"height":42,"finality":"finalized"}"#).unwrap();
        assert_eq!(old.finality_mechanism, None);
    }

    // ------- NodeRecordInfo JSON wire shape (Ask 15) ------------------------

    #[test]
    fn node_record_info_json_shape() {
        let v = NodeRecordInfo {
            address: "1A1zP1eP".to_string(),
            role: "ArchiveNode".to_string(),
            staked_balance: 1_000_000_000,
            status: "Active".to_string(),
            registered_at: 42,
        };
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "address": "1A1zP1eP",
                "role": "ArchiveNode",
                "staked_balance": 1_000_000_000u64,
                "status": "Active",
                "registered_at": 42u64,
            })
        );
    }

    // ------- AssignmentCoverageV2 JSON wire shape (Phase 1b, Ask 12) ---------

    /// Plan v3.2 §4 — wire-shape lock. SNIP clients serialize against this
    /// struct; field-name drift or `Option<u32>` → `u32` regressions break
    /// SNIP code that already shipped against the documented shape.
    #[test]
    fn assignment_coverage_v2_json_shape() {
        let v = AssignmentCoverageV2 {
            chunk_count: 4,
            covered_count: 3,
            can_activate_now: false,
            missing_total: 1,
            missing_offset: 0,
            missing_indices: vec![3],
            per_archive: vec![ArchiveCoverageSummaryV2 {
                archive: "ArchiveAddr1".to_string(),
                assigned_count: Some(2),
                attested_count: 2,
                currently_active: true,
            }],
            assignment_epochs: vec![100],
            latest_assignment_epoch: 100,
            reassignment_needed: false,
            per_epoch: vec![AssignmentEpochCoverageV2 {
                epoch_height: 100,
                is_epoch_zero: true,
                covered_count: 3,
                per_archive: vec![ArchiveCoverageSummaryV2 {
                    archive: "ArchiveAddr1".to_string(),
                    assigned_count: Some(2),
                    attested_count: 2,
                    currently_active: true,
                }],
            }],
        };
        let got = serde_json::to_value(&v).unwrap();
        let want = serde_json::json!({
            "chunk_count": 4,
            "covered_count": 3,
            "can_activate_now": false,
            "missing_total": 1,
            "missing_offset": 0,
            "missing_indices": [3],
            "per_archive": [{
                "archive": "ArchiveAddr1",
                "assigned_count": 2,
                "attested_count": 2,
                "currently_active": true,
            }],
            "assignment_epochs": [100],
            "latest_assignment_epoch": 100,
            "reassignment_needed": false,
            "per_epoch": [{
                "epoch_height": 100,
                "is_epoch_zero": true,
                "covered_count": 3,
                "per_archive": [{
                    "archive": "ArchiveAddr1",
                    "assigned_count": 2,
                    "attested_count": 2,
                    "currently_active": true,
                }],
            }],
        });
        assert_eq!(got, want);
    }

    /// `assigned_count == None` (large-file path, above the
    /// MAX_ASSIGNED_COUNT_CHUNK_COUNT cap) must serialize as JSON null —
    /// SNIP clients use that as the signal to compute counts locally via the
    /// deterministic assignment function.
    #[test]
    fn assignment_coverage_v2_assigned_count_none_serializes_as_null() {
        let v = AssignmentCoverageV2 {
            chunk_count: 100_000,
            covered_count: 0,
            can_activate_now: false,
            missing_total: 100_000,
            missing_offset: 0,
            missing_indices: Vec::new(),
            per_archive: vec![ArchiveCoverageSummaryV2 {
                archive: "BigArchive".to_string(),
                assigned_count: None,
                attested_count: 0,
                currently_active: true,
            }],
            assignment_epochs: vec![0],
            latest_assignment_epoch: 0,
            reassignment_needed: false,
            per_epoch: vec![AssignmentEpochCoverageV2 {
                epoch_height: 0,
                is_epoch_zero: true,
                covered_count: 0,
                per_archive: vec![ArchiveCoverageSummaryV2 {
                    archive: "BigArchive".to_string(),
                    assigned_count: None,
                    attested_count: 0,
                    currently_active: true,
                }],
            }],
        };
        let got = serde_json::to_value(&v).unwrap();
        assert_eq!(
            got["per_archive"][0]["assigned_count"],
            serde_json::Value::Null
        );
        // The per_epoch mirror also renders `assigned_count` as JSON null.
        assert_eq!(
            got["per_epoch"][0]["per_archive"][0]["assigned_count"],
            serde_json::Value::Null
        );
    }

    /// Round-trip — every field deserializes back to the same value, locking
    /// the deserialize side too (catches the case where a SNIP client serializes
    /// the struct, sends it back, and we have to read it).
    #[test]
    fn assignment_coverage_v2_round_trip() {
        let v = AssignmentCoverageV2 {
            chunk_count: 16,
            covered_count: 10,
            can_activate_now: false,
            missing_total: 6,
            missing_offset: 4,
            missing_indices: vec![6, 8, 9, 12, 14, 15],
            per_archive: vec![
                ArchiveCoverageSummaryV2 {
                    archive: "A".to_string(),
                    assigned_count: Some(5),
                    attested_count: 4,
                    currently_active: true,
                },
                ArchiveCoverageSummaryV2 {
                    archive: "B".to_string(),
                    assigned_count: None,
                    attested_count: 6,
                    currently_active: false,
                },
            ],
            assignment_epochs: vec![50, 120],
            latest_assignment_epoch: 120,
            reassignment_needed: true,
            per_epoch: vec![
                AssignmentEpochCoverageV2 {
                    epoch_height: 50,
                    is_epoch_zero: true,
                    covered_count: 8,
                    per_archive: vec![ArchiveCoverageSummaryV2 {
                        archive: "A".to_string(),
                        assigned_count: Some(5),
                        attested_count: 4,
                        currently_active: true,
                    }],
                },
                AssignmentEpochCoverageV2 {
                    epoch_height: 120,
                    is_epoch_zero: false,
                    covered_count: 2,
                    per_archive: vec![ArchiveCoverageSummaryV2 {
                        archive: "C".to_string(),
                        assigned_count: Some(3),
                        attested_count: 2,
                        currently_active: true,
                    }],
                },
            ],
        };
        let s = serde_json::to_string(&v).unwrap();
        let back: AssignmentCoverageV2 = serde_json::from_str(&s).unwrap();
        // Re-serialize and compare strings — PartialEq isn't derived on the type.
        assert_eq!(serde_json::to_string(&back).unwrap(), s);
    }

    // ------- StorageFileInfoV2 / PushableFileInfoV2 JSON wire shapes (Phase 1c, Asks 4/6/9/12/13) -------

    #[test]
    fn storage_file_info_v2_json_shape() {
        let v = StorageFileInfoV2 {
            merkle_root: "deadbeef".to_string(),
            owner: "OwnerAddr".to_string(),
            plaintext_size_bytes: 1024,
            stored_size_bytes: 1024,
            chunk_count: 1,
            fee_pool: 5_000_000,
            created_at: 100,
            activated_at_height: Some(105),
            abandoned_at_height: None,
            assignment_height: 100,
            visibility: 0,
            lifecycle: 1,
            access_list: vec![AccessEntryRpcV2 {
                address: "Recipient1".to_string(),
                encrypted_key_bundle: None,
                expires_at: None,
            }],
            access_total: 1,
            access_offset: 0,
            predecessor_root: None,
        };
        let got = serde_json::to_value(&v).unwrap();
        let want = serde_json::json!({
            "merkle_root": "deadbeef",
            "owner": "OwnerAddr",
            "plaintext_size_bytes": 1024,
            "stored_size_bytes": 1024,
            "chunk_count": 1,
            "fee_pool": 5000000,
            "created_at": 100,
            "activated_at_height": 105,
            "abandoned_at_height": null,
            "assignment_height": 100,
            "visibility": 0,
            "lifecycle": 1,
            "access_list": [{
                "address": "Recipient1",
                "encrypted_key_bundle": null,
                "expires_at": null,
            }],
            "access_total": 1,
            "access_offset": 0,
            "predecessor_root": null,
        });
        assert_eq!(got, want);
    }

    /// Private file: `encrypted_key_bundle` serializes as `0x`-prefixed hex.
    #[test]
    fn access_entry_rpc_v2_private_bundle_serializes_as_hex() {
        let e = AccessEntryRpcV2 {
            address: "PrivAddr".to_string(),
            encrypted_key_bundle: Some(format!("0x{}", "ab".repeat(80))),
            expires_at: Some(12345),
        };
        let got = serde_json::to_value(&e).unwrap();
        assert_eq!(got["encrypted_key_bundle"].as_str().unwrap().len(), 162); // 0x + 160 hex chars
        assert!(got["encrypted_key_bundle"].as_str().unwrap().starts_with("0x"));
        assert_eq!(got["expires_at"], 12345);
    }

    #[test]
    fn pushable_file_info_v2_json_shape() {
        let v = PushableFileInfoV2 {
            merkle_root: "abc123".to_string(),
            chunk_count: 8,
            lifecycle: 0, // Pending
            created_at: 50,
        };
        let got = serde_json::to_value(&v).unwrap();
        assert_eq!(
            got,
            serde_json::json!({
                "merkle_root": "abc123",
                "chunk_count": 8,
                "lifecycle": 0,
                "created_at": 50,
            })
        );
    }

    #[test]
    fn storage_file_info_v2_round_trip() {
        let v = StorageFileInfoV2 {
            merkle_root: "rt".to_string(),
            owner: "owner".to_string(),
            plaintext_size_bytes: 1,
            stored_size_bytes: 1,
            chunk_count: 1,
            fee_pool: 0,
            created_at: 0,
            activated_at_height: None,
            abandoned_at_height: Some(42),
            assignment_height: 0,
            visibility: 1,
            lifecycle: 2, // Abandoned — sets abandoned_at_height to Some
            access_list: Vec::new(),
            access_total: 0,
            access_offset: 0,
            predecessor_root: Some("predecessor-hash".to_string()),
        };
        let s = serde_json::to_string(&v).unwrap();
        let back: StorageFileInfoV2 = serde_json::from_str(&s).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), s);
    }

    // ------- ChainParamsInfo JSON wire shape (Phase 2) ----------------------

    /// Plan v3.2 + reviewer advice: `chain_getChainParams` must return live
    /// values, never hardcoded library defaults. This shape test locks the
    /// flat layout (no nested sub-configs) and JSON field names so SNIP
    /// clients can deserialize stably.
    #[test]
    fn chain_params_info_json_shape() {
        let v = ChainParamsInfo {
            chain_id: 1337,
            block_time_ms: 2000,
            max_block_bytes: 1_000_000,
            max_txs_per_block: 1000,
            min_fee: 1,
            finality_depth: 3,
            storage_fee_per_byte: 100,
            max_metadata_bytes: 16_384,
            max_access_list_bytes: 16_384,
            activation_grace_blocks: 50,
            abandonment_fee_percent: 10,
            max_chunk_count_per_file: 1_048_576,
            max_chunk_indices_per_tx: 65_536,
            assignment_replication_factor: 3,
            v2_enabled_from_height: None,  // disabled (production-safe default)
            omninode_enabled_from_height: None,  // disabled (production-safe default)
            education_enabled_from_height: None,  // disabled (production-safe default)
            governance_enabled_from_height: None,
            monetary_policy_enabled_from_height: None,
            service_grants_enabled_from_height: None,
            inference_settlement_enabled_from_height: None,
            inference_settlement_consistency_enabled_from_height: None,
            inference_verifier_bonding_enabled_from_height: None,
            messaging_sponsored_registration_enabled_from_height: None,
            omninode_sponsored_attestation_enabled_from_height: None,
            governance: None,
        };
        let got = serde_json::to_value(&v).unwrap();
        let want = serde_json::json!({
            "chain_id": 1337,
            "block_time_ms": 2000,
            "max_block_bytes": 1_000_000,
            "max_txs_per_block": 1000,
            "min_fee": 1,
            "finality_depth": 3,
            "storage_fee_per_byte": 100,
            "max_metadata_bytes": 16_384,
            "max_access_list_bytes": 16_384,
            "activation_grace_blocks": 50,
            "abandonment_fee_percent": 10,
            "max_chunk_count_per_file": 1_048_576,
            "max_chunk_indices_per_tx": 65_536,
            "assignment_replication_factor": 3,
            "v2_enabled_from_height": null,
            "omninode_enabled_from_height": null,
            "education_enabled_from_height": null,
            "governance_enabled_from_height": null,
            "monetary_policy_enabled_from_height": null,
            "service_grants_enabled_from_height": null,
            "inference_settlement_enabled_from_height": null,
            "inference_settlement_consistency_enabled_from_height": null,
            "inference_verifier_bonding_enabled_from_height": null,
            "messaging_sponsored_registration_enabled_from_height": null,
            "omninode_sponsored_attestation_enabled_from_height": null,
            "governance": null,
        });
        assert_eq!(got, want);
        // #135: the sponsored-attestation gate is a present key (serialized as
        // `null` while unset), never omitted.
        assert!(got
            .as_object()
            .unwrap()
            .contains_key("omninode_sponsored_attestation_enabled_from_height"));
    }

    #[test]
    fn chain_params_info_round_trip() {
        let v = ChainParamsInfo {
            chain_id: 9001,
            block_time_ms: 3000,
            max_block_bytes: 2_000_000,
            max_txs_per_block: 500,
            min_fee: 100_000,
            finality_depth: 6,
            storage_fee_per_byte: 200,
            max_metadata_bytes: 32_768,
            max_access_list_bytes: 32_768,
            activation_grace_blocks: 150,
            abandonment_fee_percent: 5,
            max_chunk_count_per_file: 524_288,
            max_chunk_indices_per_tx: 32_768,
            assignment_replication_factor: 5,
            v2_enabled_from_height: Some(1_000_000),  // activation height
            omninode_enabled_from_height: Some(1_250_000),  // distinct activation height
            education_enabled_from_height: Some(1_500_000),  // distinct activation height
            governance_enabled_from_height: Some(1_600_000),
            monetary_policy_enabled_from_height: Some(1_700_000),
            service_grants_enabled_from_height: Some(1_800_000),
            inference_settlement_enabled_from_height: Some(1_900_000),  // distinct activation height
            inference_settlement_consistency_enabled_from_height: Some(2_000_000),  // distinct
            inference_verifier_bonding_enabled_from_height: Some(2_100_000),  // distinct
            messaging_sponsored_registration_enabled_from_height: Some(2_200_000),  // distinct
            omninode_sponsored_attestation_enabled_from_height: Some(2_300_000),  // distinct
            governance: None,
        };
        let s = serde_json::to_string(&v).unwrap();
        let back: ChainParamsInfo = serde_json::from_str(&s).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), s);
        assert_eq!(back.v2_enabled_from_height, Some(1_000_000));
        assert_eq!(back.omninode_enabled_from_height, Some(1_250_000));
        assert_eq!(back.education_enabled_from_height, Some(1_500_000));
        assert_eq!(back.inference_settlement_enabled_from_height, Some(1_900_000));
        assert_eq!(back.inference_settlement_consistency_enabled_from_height, Some(2_000_000));
        assert_eq!(back.inference_verifier_bonding_enabled_from_height, Some(2_100_000));
        assert_eq!(back.messaging_sponsored_registration_enabled_from_height, Some(2_200_000));
        assert_eq!(back.omninode_sponsored_attestation_enabled_from_height, Some(2_300_000));
        // #135: a `Some` gate serializes as the bare height under its own key.
        let json: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(
            json["omninode_sponsored_attestation_enabled_from_height"],
            serde_json::json!(2_300_000)
        );
    }

    #[test]
    fn node_record_info_round_trip() {
        let v = NodeRecordInfo {
            address: "TestAddr".to_string(),
            role: "ArchiveNode".to_string(),
            staked_balance: 12345,
            status: "Slashed".to_string(),
            registered_at: 100,
        };
        let s = serde_json::to_string(&v).unwrap();
        let back: NodeRecordInfo = serde_json::from_str(&s).unwrap();
        assert_eq!(back.address, "TestAddr");
        assert_eq!(back.role, "ArchiveNode");
        assert_eq!(back.staked_balance, 12345);
        assert_eq!(back.status, "Slashed");
        assert_eq!(back.registered_at, 100);
    }
}


#[cfg(test)]
mod education_rpc_phase4_tests {
    use super::*;
    use sumchain_primitives::education::{
        AccessAudience, ContentAccessPolicy, ManagedSnipRef, SnipRef,
    };
    use sumchain_primitives::Address;

    fn snip() -> ManagedSnipRef {
        ManagedSnipRef {
            snip_ref: SnipRef {
                content_root: [0x11; 32],
                snip_file_id: Some([0x22; 32]),
                size_bytes: 4096,
                schema_version: 1,
            },
            access_policy: ContentAccessPolicy {
                opens_at: Some(1),
                closes_at: None,
                grace_until: None,
                audience: AccessAudience::IndividualStudent([0x33; 32]),
                revoke_on_course_archive: true,
            },
        }
    }

    #[test]
    fn parse_hex32_accepts_0x_and_bare_rejects_bad() {
        let bare = "ab".repeat(32);
        assert_eq!(edu_parse_hex32(&bare).unwrap(), [0xab; 32]);
        assert_eq!(
            edu_parse_hex32(&format!("0x{bare}")).unwrap(),
            [0xab; 32]
        );
        assert!(edu_parse_hex32("0xzz").is_err()); // non-hex
        assert!(edu_parse_hex32("0xabcd").is_err()); // too short
        assert!(edu_parse_hex32(&"ab".repeat(33)).is_err()); // too long
    }

    #[test]
    fn managed_snip_ref_info_round_trips_and_hex_encodes() {
        let info = edu_snip_to_info(&snip());
        assert_eq!(info.content_root, format!("0x{}", "11".repeat(32)));
        assert_eq!(info.snip_file_id.as_deref(), Some(format!("0x{}", "22".repeat(32)).as_str()));
        assert_eq!(info.access_policy.audience_kind, 4);
        assert_eq!(info.access_policy.audience_label, "IndividualStudent");
        assert_eq!(
            info.access_policy.audience_student_commitment,
            Some(format!("0x{}", "33".repeat(32)))
        );
        let j = serde_json::to_string(&info).unwrap();
        let back: crate::types::ManagedSnipRefInfo = serde_json::from_str(&j).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), j);
    }

    #[test]
    fn catalog_to_info_shape_and_owner_base58() {
        let owner = Address::from([7u8; 20]);
        let c = StoredCatalogEntry {
            catalog_id: [1; 32],
            institution_id: [2; 32],
            department: "CS".into(),
            course_code: "CS101".into(),
            course_title: Some("Intro".into()),
            title_commitment: None,
            course_level: 0,
            credit_hours: Some(3),
            credit_commitment: None,
            prerequisites_count: 0,
            prerequisites_root: [0; 32],
            accreditation_count: 0,
            accreditation_root: [0; 32],
            status: 1,
            version: 1,
            supersedes: None,
            superseded_by: None,
            owner,
            created_at_height: 10,
            updated_at_height: 11,
            nonce: 7,
        };
        let info = edu_catalog_to_info(&c);
        assert_eq!(info.catalog_id, format!("0x{}", "01".repeat(32)));
        assert_eq!(info.status_code, 1);
        assert_eq!(info.status_label, "Active");
        assert_eq!(info.owner, owner.to_base58());
        // Round-trip the JSON contract.
        let j = serde_json::to_string(&info).unwrap();
        let back: crate::types::CatalogEntryInfo = serde_json::from_str(&j).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), j);
    }

    #[test]
    fn submission_receipt_info_privacy_no_raw_student_address() {
        // A distinctive 20-byte "raw student address" pattern that must
        // never appear in the serialized receipt view.
        const FORBIDDEN_STUDENT_ADDR: [u8; 20] = [0x7E; 20];
        let submitter = Address::from([9u8; 20]); // sponsor (allowed)
        let r = StoredSubmissionReceipt {
            offering_id: [1; 32],
            assessment_id: [2; 32],
            student_commitment: [0x44; 32], // hash, never an address
            attempt: 0,
            submission_commitment: [0x55; 32],
            work: snip(),
            student_auth_commitment: None,
            enrollment_ref: [0x66; 32],
            submitter,
            late: false,
            submitted_at_height: 5,
            submitted_at_ts: 99,
            status: 0,
        };
        let info = edu_submission_to_info(&r);
        let j = serde_json::to_string(&info).unwrap();
        // No raw student address pattern anywhere in the response.
        let forbidden_hex = hex::encode(FORBIDDEN_STUDENT_ADDR);
        assert!(!j.contains(&forbidden_hex));
        // Student only as a 32-byte commitment.
        assert_eq!(info.student_commitment, format!("0x{}", "44".repeat(32)));
        // Submitter is the sponsor (base58), explicitly not the student.
        assert_eq!(info.submitter, submitter.to_base58());
        assert_ne!(info.submitter, info.student_commitment);
        let back: crate::types::SubmissionReceiptInfo = serde_json::from_str(&j).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), j);
    }

    #[test]
    fn grade_record_info_exposes_commitment_not_raw_grade() {
        let g = StoredGradeRecord {
            offering_id: [1; 32],
            assessment_id: [2; 32],
            student_commitment: [0x44; 32],
            grade_commitment: [0xAB; 32],
            feedback: Some(snip()),
            grader: Address::from([3u8; 20]),
            grader_role: 1,
            graded_at_height: 7,
            status: 1,
            finalized: true,
        };
        let info = edu_grade_to_info(&g);
        // Only a commitment is present; there is no raw-grade field on
        // the type at all (compile-time guarantee) and the value is the
        // committed hash.
        assert_eq!(info.grade_commitment, format!("0x{}", "ab".repeat(32)));
        assert_eq!(info.status_label, "Finalized");
        assert!(info.finalized);
        let j = serde_json::to_string(&info).unwrap();
        let back: crate::types::GradeRecordInfo = serde_json::from_str(&j).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), j);
    }

    #[test]
    fn status_labels_cover_all_codes() {
        for c in 0u8..=3 {
            assert_ne!(edu_cat_status_label(c), "Unknown");
        }
        for c in 0u8..=6 {
            assert_ne!(edu_off_status_label(c), "Unknown");
        }
        assert_eq!(edu_cat_status_label(99), "Unknown");
        assert_eq!(edu_off_status_label(99), "Unknown");
    }

    // ── JSON shape / round-trip for the remaining Info types ──

    fn pol() -> crate::types::ContentAccessPolicyInfo {
        edu_policy_to_info(&ContentAccessPolicy {
            opens_at: Some(1),
            closes_at: Some(9),
            grace_until: None,
            audience: AccessAudience::EnrolledStudents,
            revoke_on_course_archive: true,
        })
    }

    fn round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(v: &T) -> String {
        let j = serde_json::to_string(v).unwrap();
        let back: T = serde_json::from_str(&j).unwrap();
        let j2 = serde_json::to_string(&back).unwrap();
        assert_eq!(j, j2, "round-trip mismatch");
        j
    }

    #[test]
    fn content_access_policy_info_shape() {
        let p = pol();
        assert_eq!(p.audience_kind, 1);
        assert_eq!(p.audience_label, "EnrolledStudents");
        assert!(p.audience_student_commitment.is_none());
        let j = round_trip(&p);
        for k in ["opens_at", "closes_at", "grace_until", "audience_kind", "audience_label", "audience_student_commitment", "revoke_on_course_archive"] {
            assert!(j.contains(k), "missing field {k}");
        }
    }

    #[test]
    fn managed_snip_ref_and_catalog_content_ref_info_shape() {
        let m = edu_snip_to_info(&snip());
        round_trip(&m);
        let c = crate::types::CatalogContentRefInfo {
            kind: 2,
            kind_label: edu_content_kind_label(2),
            r#ref: m,
        };
        assert_eq!(c.kind_label, "DefaultSyllabus");
        let j = round_trip(&c);
        assert!(j.contains("\"ref\""), "field must serialize as `ref`");
        assert!(j.contains("\"kind\"") && j.contains("\"kind_label\""));
    }

    #[test]
    fn offering_info_shape() {
        let o = StoredOffering {
            offering_id: [1; 32],
            catalog_id: [2; 32],
            term: "2026FA".into(),
            section: "A".into(),
            instruction_start_at: 1,
            instruction_end_at: 2,
            final_grade_submission_deadline: 3,
            owner: Address::from([8u8; 20]),
            status: 2,
            instructor_count: 1,
            instructor_root: [3; 32],
            content_count: 0,
            content_root: [0; 32],
            assessment_count: 0,
            assessment_root: [0; 32],
            enrollment_count: 0,
            enrollment_root: [0; 32],
            created_at_height: 5,
            updated_at_height: 6,
            nonce: 7,
        };
        let i = edu_offering_to_info(&o);
        assert_eq!(i.status_code, 2);
        assert_eq!(i.status_label, "EnrollmentClosed");
        assert_eq!(i.offering_id, format!("0x{}", "01".repeat(32)));
        assert_eq!(i.owner, o.owner.to_base58());
        round_trip(&i);
    }

    #[test]
    fn assessment_info_shape() {
        let a = StoredAssessment {
            offering_id: [1; 32],
            assessment_id: [2; 32],
            kind: 1,
            instructions: snip(),
            spec_commitment: [3; 32],
            opens_at: 0,
            due_at: 100,
            max_attempts: 2,
            weight_bps: 1000,
            answer_key_commitment: Some([0xAB; 32]),
            answer_key_access: Some(ContentAccessPolicy {
                opens_at: None,
                closes_at: None,
                grace_until: None,
                audience: AccessAudience::StaffOnly,
                revoke_on_course_archive: true,
            }),
            status: 1,
            created_at_height: 9,
        };
        let i = edu_assessment_to_info(&a);
        assert_eq!(i.kind_label, "Exam");
        assert_eq!(i.status_label, "Open");
        // Answer key is a commitment only — never plaintext.
        assert_eq!(i.answer_key_commitment, Some(format!("0x{}", "ab".repeat(32))));
        assert!(i.answer_key_access.is_some());
        round_trip(&i);
    }

    #[test]
    fn enrollment_link_info_shape() {
        let e = StoredEnrollmentLink {
            student_commitment: [0x44; 32],
            enrollment_ref: [0x66; 32],
            linked_at_height: 12,
        };
        let i = edu_enrollment_to_info(&e);
        assert_eq!(i.student_commitment, format!("0x{}", "44".repeat(32)));
        let j = round_trip(&i);
        // Only commitment + ref + height — no address-shaped field.
        assert!(j.contains("student_commitment") && j.contains("enrollment_ref"));
    }

    // ── DB-backed read-path tests (executor helper + converter, the
    //    exact substance each RPC handler runs) ──

    use sumchain_crypto::{sign, KeyPair};
    use sumchain_genesis::ChainParams;
    use sumchain_primitives::education::{
        catalog_op, offering_op, student_commitment, AddAssessmentData, AssessmentKind,
        CourseLevel, CreateCatalogEntryData, CreateOfferingData, EducationStandard,
        EducationTxData, GradeSubmissionData, LinkEnrollmentData, OpenEnrollmentData,
        PublishCatalogContentData, SubmitAssignmentReceiptData,
    };
    use sumchain_primitives::{SignedTransaction, TransactionV2, TxPayload};
    use sumchain_state::executor::BlockExecutor;
    use sumchain_state::state::StateManager;
    use sumchain_storage::Database;
    use std::sync::Arc;
    use tempfile::TempDir;

    const CID_CHAIN: u64 = 1;
    const FEE: u128 = 1_000;

    fn p_enabled() -> ChainParams {
        let mut p = ChainParams::default();
        p.education_enabled_from_height = Some(0);
        p
    }

    fn etx(sp: &KeyPair, nonce: u64, std_: EducationStandard, op: u16, data: Vec<u8>) -> SignedTransaction {
        let tx = TransactionV2 {
            chain_id: CID_CHAIN,
            from: sp.address(),
            fee: FEE,
            nonce,
            payload: TxPayload::Education(EducationTxData {
                standard: std_,
                operation: op,
                data,
                recipient: Address::ZERO,
            }),
        };
        let h = tx.signing_hash();
        let s = sign(h.as_bytes(), sp.private_key());
        SignedTransaction::new_v2(tx, *s.as_bytes(), *sp.public_key().as_bytes())
    }

    fn b<T: serde::Serialize>(v: &T) -> Vec<u8> {
        bincode::serialize(v).unwrap()
    }

    /// Publish one block carrying `txs`, the way a proposer does: execute,
    /// bind the root that execution produced into the header, accept, commit.
    ///
    /// `BlockExecutor::execute_tx` now stages into the block's
    /// `ExecutionView`, and nothing it writes reaches canonical storage until
    /// the candidate is published. These fixtures read back through the
    /// COMMITTED `EducationExecutor` — the same reader the RPC handlers use —
    /// so the block has to be published or the reads find nothing. Height and
    /// block timestamp are supplied per call, so each seed step still executes
    /// at exactly the height and timestamp it did before.
    fn publish(
        state: &Arc<StateManager>,
        ex: &BlockExecutor,
        height: u64,
        timestamp: u64,
        proposer: &KeyPair,
        txs: Vec<SignedTransaction>,
    ) -> Vec<sumchain_primitives::Receipt> {
        use sumchain_primitives::{Block, BlockHeader, Hash};

        let header = BlockHeader::new(
            Hash::ZERO,
            height,
            timestamp,
            Hash::ZERO,
            Hash::ZERO,
            *proposer.public_key().as_bytes(),
        );
        let mut block = Block::new(header, txs);
        let exec = ex
            .execute_block(&block, state.state_root(), &[])
            .expect("execute_block");
        block.header.state_root = exec.computed_root();
        let (executed, _state_diff, _contract_diff) = exec.into_parts();
        let receipts = executed.receipts().to_vec();
        let accepted = executed.accept_produced(&block).expect("accept_produced");
        let accumulator = accepted.accumulator();
        accepted.publish().expect("publish");
        // The next block chains from the root that was actually published.
        state.set_state_root(accumulator);
        receipts
    }

    /// Commit a full education chain; return db + key ids for read tests.
    // `run!` advances the nonce and height counters uniformly, so the last
    // expansion's increments are dead. That was true before this fixture
    // published blocks too — it was simply unreachable by the lint while the
    // module did not compile.
    #[allow(unused_assignments)]
    fn seed() -> (TempDir, Arc<Database>, [u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), CID_CHAIN));
        let ex = BlockExecutor::new(state.clone(), db.clone(), p_enabled());
        let sp = KeyPair::generate();
        let prop = KeyPair::generate();
        sumchain_storage::StateStore::new(&db).put_account(&sp.address(), &sumchain_storage::schema::AccountState { balance: 1_000_000, nonce: 0 })
            .unwrap();
        let inst = [0x21u8; 32];
        let cid = sumchain_primitives::education::catalog_id(&inst, "CS", "101", 1, 1);
        let mut n = 0u64;
        let mut hh = 1u64;
        macro_rules! run {
            ($s:expr,$o:expr,$d:expr) => {{
                let rs = publish(&state, &ex, hh, 50, &prop, vec![etx(&sp, n, $s, $o, $d)]);
                assert_eq!(rs.len(), 1, "one transaction in, one receipt out");
                let r = &rs[0];
                assert!(matches!(r.status, sumchain_primitives::TxStatus::Success), "seed step: {:?}", r.status);
                n += 1; hh += 1;
            }};
        }
        run!(EducationStandard::CourseCatalog, catalog_op::CREATE_CATALOG_ENTRY, b(&CreateCatalogEntryData {
            catalog_id: cid, institution_id: inst, department: "CS".into(), course_code: "101".into(),
            course_title: Some("Intro".into()), title_commitment: None, course_level: CourseLevel::Undergraduate as u8,
            credit_hours: Some(3), credit_commitment: None, prerequisites_count: 0, prerequisites_root: None,
            version: 1, supersedes: None, nonce: 1,
        }));
        run!(EducationStandard::CourseCatalog, catalog_op::PUBLISH_CATALOG_CONTENT, b(&PublishCatalogContentData {
            catalog_id: cid, description_ref: Some(snip()), learning_outcomes_ref: None,
            default_syllabus_ref: None, default_assessment_policy_ref: None, nonce: 2,
        }));
        let oid = sumchain_primitives::education::offering_id(&cid, "2026FA", "A", &Address::ZERO, 1);
        run!(EducationStandard::CourseOffering, offering_op::CREATE_OFFERING, b(&CreateOfferingData {
            offering_id: oid, catalog_id: cid, term: "2026FA".into(), section: "A".into(),
            instruction_start_at: 0, instruction_end_at: 1000, final_grade_submission_deadline: 2000, nonce: 1,
        }));
        run!(EducationStandard::CourseOffering, offering_op::OPEN_ENROLLMENT, b(&OpenEnrollmentData { offering_id: oid, nonce: 2 }));
        let aid = [0x5au8; 32];
        run!(EducationStandard::CourseOffering, offering_op::ADD_ASSESSMENT, b(&AddAssessmentData {
            offering_id: oid, assessment_id: aid, kind: AssessmentKind::Assignment as u8, instructions: snip(),
            spec_commitment: [0; 32], opens_at: 0, due_at: 100, max_attempts: 2, weight_bps: 1000,
            answer_key_commitment: None, answer_key_access: None, nonce: 3,
        }));
        let sc = student_commitment(&[0xC1; 32], &oid, &[0xD1; 32]);
        run!(EducationStandard::CourseOffering, offering_op::LINK_ENROLLMENT, b(&LinkEnrollmentData {
            offering_id: oid, student_commitment: sc, enrollment_ref: [0xEE; 32], nonce: 4,
        }));
        run!(EducationStandard::CourseOffering, offering_op::SUBMIT_ASSIGNMENT, b(&SubmitAssignmentReceiptData {
            offering_id: oid, assessment_id: aid, student_commitment: sc, submission_commitment: [0xAA; 32],
            work: snip(), attempt: 0, enrollment_ref: [0xEE; 32], student_auth_commitment: None,
        }));
        run!(EducationStandard::CourseOffering, offering_op::GRADE_SUBMISSION, b(&GradeSubmissionData {
            offering_id: oid, assessment_id: aid, student_commitment: sc, grade_commitment: [0x12; 32],
            feedback: Some(snip()), grader_role: 1, nonce: 8,
        }));
        (dir, db, cid, oid, aid, sc)
    }

    #[test]
    fn db_backed_reads_present_and_missing() {
        let (_d, db, cid, oid, aid, sc) = seed();
        let ex = EducationExecutor::new(db.clone());

        // Present.
        let c = ex.get_catalog(&cid).unwrap().unwrap();
        let ci = edu_catalog_to_info(&c);
        assert_eq!(ci.catalog_id, edu_hex0x(&cid));
        assert_eq!(ci.status_label, "Active"); // published -> Active

        let content = ex.get_catalog_content(&cid).unwrap();
        assert_eq!(content.len(), 1); // only description_ref set
        assert_eq!(content[0].0, 0); // kind Description

        let o = ex.get_offering(&oid).unwrap().unwrap();
        assert_eq!(edu_offering_to_info(&o).status_label, "Active");

        let asmts = ex.list_assessments(&oid, 256).unwrap();
        assert_eq!(asmts.len(), 1);
        let ai = edu_assessment_to_info(&asmts[0]);
        assert_eq!(ai.assessment_id, edu_hex0x(&aid));

        assert!(ex.get_assessment(&oid, &aid).unwrap().is_some());
        let link = ex.get_enrollment_link(&oid, &sc).unwrap().unwrap();
        assert_eq!(edu_enrollment_to_info(&link).student_commitment, edu_hex0x(&sc));

        let rec = ex.get_submission_receipt(&oid, &aid, &sc, 0).unwrap().unwrap();
        assert_eq!(edu_submission_to_info(&rec).submission_commitment, edu_hex0x(&[0xAA; 32]));

        let subs = ex.list_submissions_by_student_commitment(&sc, 256).unwrap();
        assert_eq!(subs.len(), 1);

        let g = ex.get_grade_record(&oid, &aid, &sc).unwrap().unwrap();
        assert_eq!(edu_grade_to_info(&g).grade_commitment, edu_hex0x(&[0x12; 32]));

        // Missing → None.
        assert!(ex.get_catalog(&[0xFF; 32]).unwrap().is_none());
        assert!(ex.get_offering(&[0xFF; 32]).unwrap().is_none());
        assert!(ex.get_assessment(&oid, &[0xFF; 32]).unwrap().is_none());
        assert!(ex.get_enrollment_link(&oid, &[0xFF; 32]).unwrap().is_none());
        assert!(ex.get_submission_receipt(&oid, &aid, &sc, 99).unwrap().is_none());
        assert!(ex.get_grade_record(&oid, &[0xFF; 32], &sc).unwrap().is_none());
        assert!(ex.get_catalog_content(&[0xFF; 32]).unwrap().is_empty());
    }

    #[test]
    fn db_backed_list_by_index_and_limit_clamp() {
        // 3 catalogs under one institution; assert limit clamp.
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), CID_CHAIN));
        let bex = BlockExecutor::new(state.clone(), db.clone(), p_enabled());
        let sp = KeyPair::generate();
        let prop = KeyPair::generate();
        sumchain_storage::StateStore::new(&db).put_account(&sp.address(), &sumchain_storage::schema::AccountState { balance: 1_000_000, nonce: 0 }).unwrap();
        let inst = [0x31u8; 32];
        for (i, code) in ["A", "B", "C"].iter().enumerate() {
            let cid = sumchain_primitives::education::catalog_id(&inst, "CS", code, 1, 1);
            let data = b(&CreateCatalogEntryData {
                catalog_id: cid, institution_id: inst, department: "CS".into(), course_code: (*code).into(),
                course_title: None, title_commitment: None, course_level: 0, credit_hours: Some(3),
                credit_commitment: None, prerequisites_count: 0, prerequisites_root: None, version: 1,
                supersedes: None, nonce: 1,
            });
            let tx = etx(
                &sp,
                i as u64,
                EducationStandard::CourseCatalog,
                catalog_op::CREATE_CATALOG_ENTRY,
                data,
            );
            let rs = publish(&state, &bex, (i as u64) + 1, 0, &prop, vec![tx]);
            assert_eq!(rs.len(), 1, "one transaction in, one receipt out");
            let r = &rs[0];
            assert!(matches!(r.status, sumchain_primitives::TxStatus::Success));
        }
        let ex = EducationExecutor::new(db.clone());
        assert_eq!(ex.list_catalogs_by_institution(&inst, 256).unwrap().len(), 3);
        // Clamp: requesting 2 returns at most 2.
        assert_eq!(ex.list_catalogs_by_institution(&inst, 2).unwrap().len(), 2);
        // by_code returns exactly the one matching (department, code).
        assert_eq!(ex.list_catalogs_by_code("CS", "B", 256).unwrap().len(), 1);
        assert_eq!(ex.list_catalogs_by_code("CS", "ZZ", 256).unwrap().len(), 0);
        // offerings-by-catalog empty when none.
        assert!(ex.list_offerings_by_catalog(&[0x99; 32], 256).unwrap().is_empty());
    }

    #[test]
    fn bad_hex_param_is_invalid_params() {
        // The handler path's only failure mode before the executor is
        // hex parsing; assert it maps to InvalidParams (no panic, no
        // Internal). edu_parse_hex32 backs RpcServer::parse_hex32.
        assert!(edu_parse_hex32("nothex").is_err());
        assert!(edu_parse_hex32("0x1234").is_err());
        assert!(edu_parse_hex32(&"00".repeat(32)).is_ok());
    }

    #[test]
    fn all_response_types_privacy_serialization_scan() {
        // Build one of EVERY education Info response from seeded DB rows
        // and assert the combined JSON exposes no raw student address,
        // raw grade, submission body, answer-key plaintext, or SNIP
        // decryption material.
        const FORBIDDEN_STUDENT_ADDR: [u8; 20] = [0x7E; 20];
        let (_d, db, cid, oid, aid, sc) = seed();
        let ex = EducationExecutor::new(db.clone());

        let mut blobs: Vec<String> = Vec::new();
        blobs.push(serde_json::to_string(&edu_catalog_to_info(&ex.get_catalog(&cid).unwrap().unwrap())).unwrap());
        for (k, m) in ex.get_catalog_content(&cid).unwrap() {
            blobs.push(serde_json::to_string(&crate::types::CatalogContentRefInfo {
                kind: k, kind_label: edu_content_kind_label(k), r#ref: edu_snip_to_info(&m),
            }).unwrap());
        }
        blobs.push(serde_json::to_string(&edu_offering_to_info(&ex.get_offering(&oid).unwrap().unwrap())).unwrap());
        blobs.push(serde_json::to_string(&edu_assessment_to_info(&ex.get_assessment(&oid, &aid).unwrap().unwrap())).unwrap());
        blobs.push(serde_json::to_string(&edu_enrollment_to_info(&ex.get_enrollment_link(&oid, &sc).unwrap().unwrap())).unwrap());
        blobs.push(serde_json::to_string(&edu_submission_to_info(&ex.get_submission_receipt(&oid, &aid, &sc, 0).unwrap().unwrap())).unwrap());
        blobs.push(serde_json::to_string(&edu_grade_to_info(&ex.get_grade_record(&oid, &aid, &sc).unwrap().unwrap())).unwrap());
        let all = blobs.join("\n");

        // No raw student address pattern anywhere.
        assert!(!all.contains(&hex::encode(FORBIDDEN_STUDENT_ADDR)));
        // No raw-grade / plaintext / decryption-material field names.
        for banned in [
            "grade_value", "raw_grade", "plaintext", "answer_key_plaintext",
            "decryption", "decrypt_key", "submission_body", "work_bytes",
            "private_key", "secret",
        ] {
            assert!(!all.contains(banned), "leaked banned token: {banned}");
        }
        // Grade is exposed ONLY as a commitment.
        let gi = edu_grade_to_info(&ex.get_grade_record(&oid, &aid, &sc).unwrap().unwrap());
        assert_eq!(gi.grade_commitment, edu_hex0x(&[0x12; 32]));
        // Student appears only as a 32-byte commitment hex (64 chars).
        let si = edu_submission_to_info(&ex.get_submission_receipt(&oid, &aid, &sc, 0).unwrap().unwrap());
        assert_eq!(si.student_commitment, edu_hex0x(&sc));
        assert!(si.submitter != si.student_commitment);
    }
}

#[cfg(test)]
mod policy_rpc_tests {
    //! Coverage for the policy-account RPC surface (issue #23): the six read
    //! handlers and four no-key `policy_build*` helpers, driven through a real
    //! `RpcServer` over a temp-backed state. Builder outputs are decoded back
    //! into a `TransactionV2` and asserted field-by-field.
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::policy_account::{
        ActionClass, PolicyAccount, PolicyAccountOperation, PolicyAccountStatus, PolicyAccountTxData,
        PolicyConfig, PolicyMember, PolicyProfile, Proposal, ProposalStatus,
    };
    use sumchain_primitives::{Hash, TransactionV2, TxPayload};
    use sumchain_state::policy_account_executor::{
        CreatePolicyAccountRequest as ExecCreate, ExecuteProposalRequest as ExecExec,
        SubmitProposalRequest as ExecSubmit,
    };
    use sumchain_state::MempoolConfig;
    use tempfile::TempDir;

    fn server() -> (RpcServer, Arc<Database>, Arc<StateManager>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1_000_000u128)]),
            ChainParams::with_v2_enabled(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(64);
        let srv = RpcServer::new(
            db.clone(),
            state.clone(),
            mempool,
            engine,
            tx_sender,
            Arc::new(|| 0usize),
        );
        (srv, db, state, dir)
    }

    fn single_member_account(db: &Arc<Database>, member: &KeyPair) -> PolicyAccount {
        let members = vec![PolicyMember::new(member.address())];
        let salt = vec![7u8; 32];
        let id = PolicyAccount::compute_id(&members, &salt);
        let address = PolicyAccount::id_to_address(&id);
        let account = PolicyAccount {
            id,
            address,
            members,
            policy: PolicyConfig { profile: PolicyProfile::Personal, overrides: vec![] },
            nonce: 0,
            status: PolicyAccountStatus::Active,
            created_at: 0,
            created_timestamp: 0,
        };
        PolicyAccountStorage::new(db).policy_accounts().put(&account).unwrap();
        account
    }

    fn put_proposal(db: &Arc<Database>, account: &PolicyAccount, proposer: &KeyPair) -> Proposal {
        let action_data = vec![1u8, 2, 3];
        let action_hash = Hash::hash(&action_data);
        let id = Proposal::compute_id(&account.id, account.nonce, &action_hash);
        let proposal = Proposal {
            id,
            policy_account_id: account.id,
            policy_nonce: account.nonce,
            proposer: proposer.address(),
            action_class: ActionClass::TransferNative,
            action_data,
            action_hash,
            approvals: vec![],
            status: ProposalStatus::Pending,
            expires_at: 9_000_000_000_000,
            created_at: 0,
            created_height: 0,
        };
        PolicyAccountStorage::new(db).proposals().put(&proposal).unwrap();
        proposal
    }

    fn decode_tx(resp: &PolicyBuildResponse) -> TransactionV2 {
        let raw = hex::decode(resp.unsigned_tx.trim_start_matches("0x")).unwrap();
        bincode::deserialize(&raw).unwrap()
    }

    fn policy_payload(tx: &TransactionV2) -> &PolicyAccountTxData {
        match &tx.payload {
            TxPayload::PolicyAccount(d) => d,
            other => panic!("expected PolicyAccount payload, got {:?}", other),
        }
    }

    // ---------------- reads ----------------

    #[tokio::test]
    async fn read_get_account_and_by_address_and_member_list() {
        let (srv, db, _state, _dir) = server();
        let m = KeyPair::generate();
        let account = single_member_account(&db, &m);
        let id_hex = format!("0x{}", hex::encode(account.id));

        let by_id = srv.policy_get_account(id_hex.clone()).await.unwrap();
        assert_eq!(by_id.id, id_hex);
        assert_eq!(by_id.members.len(), 1);
        assert_eq!(by_id.nonce, 0);
        assert_eq!(by_id.status, "Active");

        let by_addr = srv.policy_get_account_by_address(account.address.to_base58()).await.unwrap();
        assert!(by_addr.is_some());
        assert_eq!(by_addr.unwrap().id, id_hex);

        // Unknown address -> None (not an error).
        let none = srv.policy_get_account_by_address(KeyPair::generate().address().to_base58()).await.unwrap();
        assert!(none.is_none());

        let mine = srv.policy_list_member_accounts(m.address().to_base58()).await.unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].id, id_hex);
    }

    #[tokio::test]
    async fn read_get_account_not_found_is_error() {
        let (srv, _db, _state, _dir) = server();
        let missing = format!("0x{}", hex::encode([9u8; 32]));
        assert!(srv.policy_get_account(missing).await.is_err());
    }

    #[tokio::test]
    async fn read_proposal_get_and_lists() {
        let (srv, db, _state, _dir) = server();
        let m = KeyPair::generate();
        let account = single_member_account(&db, &m);
        let proposal = put_proposal(&db, &account, &m);
        let pid_hex = format!("0x{}", hex::encode(proposal.id));
        let id_hex = format!("0x{}", hex::encode(account.id));

        let got = srv.policy_get_proposal(pid_hex.clone()).await.unwrap();
        assert_eq!(got.id, pid_hex);
        assert_eq!(got.status, "Pending");
        assert_eq!(got.action_class, "TransferNative");

        let all = srv.policy_list_proposals(id_hex.clone()).await.unwrap();
        assert_eq!(all.len(), 1);
        let pending = srv.policy_list_pending_proposals(id_hex).await.unwrap();
        assert_eq!(pending.len(), 1);
    }

    // ---------------- builders ----------------

    #[tokio::test]
    async fn build_create_account_encodes_unsigned_create() {
        let (srv, _db, _state, _dir) = server();
        let from = KeyPair::generate();
        let member = KeyPair::generate();
        let req = BuildCreateAccountRequest {
            from: from.address().to_base58(),
            members: vec![PolicyMemberInfo { address: member.address().to_base58(), weight: 1 }],
            policy: PolicyConfigInfo { profile: "Personal".to_string(), overrides: vec![] },
            salt: format!("0x{}", hex::encode([3u8; 32])),
            fee: None,
        };
        let resp = srv.policy_build_create_account(req).await.unwrap();

        // No signing happened; defaults filled.
        assert_eq!(resp.from, from.address().to_base58());
        assert_eq!(resp.nonce, 0);
        assert_eq!(resp.chain_id, 1);
        assert_eq!(resp.fee, POLICY_DEFAULT_FEE);

        let tx = decode_tx(&resp);
        assert_eq!(tx.from, from.address());
        assert_eq!(tx.chain_id, 1);
        assert_eq!(resp.signing_hash, format!("0x{}", hex::encode(tx.signing_hash().as_bytes())));

        let data = policy_payload(&tx);
        assert!(matches!(data.operation, PolicyAccountOperation::Create));
        let inner: ExecCreate = bincode::deserialize(&data.data).unwrap();
        assert_eq!(inner.members.len(), 1);
        assert_eq!(inner.members[0].address, member.address());
        assert_eq!(inner.salt, vec![3u8; 32]);

        // Derived ids match canonical computation.
        let expect_id = PolicyAccount::compute_id(&inner.members, &inner.salt);
        assert_eq!(resp.policy_account_id, Some(format!("0x{}", hex::encode(expect_id))));
        assert_eq!(resp.address, Some(PolicyAccount::id_to_address(&expect_id).to_base58()));
    }

    #[tokio::test]
    async fn build_submit_proposal_encodes_unsigned_submit() {
        let (srv, db, _state, _dir) = server();
        let m = KeyPair::generate();
        let account = single_member_account(&db, &m);
        let action = TxPayload::Transfer { to: KeyPair::generate().address(), amount: 5 };
        let action_payload = bincode::serialize(&action).unwrap();
        let approval = ApprovalInfo {
            approver_address: m.address().to_base58(),
            approver_pubkey: format!("0x{}", hex::encode(m.public_key().as_bytes())),
            signature: format!("0x{}", hex::encode([0u8; 64])),
        };
        let req = BuildSubmitProposalRequest {
            from: m.address().to_base58(),
            policy_account_id: format!("0x{}", hex::encode(account.id)),
            action_data: format!("0x{}", hex::encode(&action_payload)),
            approvals: vec![approval],
            expires_at: 9_000_000_000_000,
            fee: Some(2_500),
        };
        let resp = srv.policy_build_submit_proposal(req).await.unwrap();
        assert_eq!(resp.fee, 2_500);

        let tx = decode_tx(&resp);
        let data = policy_payload(&tx);
        assert!(matches!(data.operation, PolicyAccountOperation::SubmitProposal));
        let inner: ExecSubmit = bincode::deserialize(&data.data).unwrap();
        assert_eq!(inner.policy_account_id, account.id);
        assert_eq!(inner.action_payload, action_payload);
        assert_eq!(inner.approvals.len(), 1);
        assert_eq!(inner.approvals[0].approver_pubkey, *m.public_key().as_bytes());

        // Derived proposal id/action hash against the account's current nonce.
        let ah = Hash::hash(&action_payload);
        let pid = Proposal::compute_id(&account.id, account.nonce, &ah);
        assert_eq!(resp.proposal_id, Some(format!("0x{}", hex::encode(pid))));
        assert_eq!(resp.action_hash, Some(format!("0x{}", hex::encode(ah.as_bytes()))));
    }

    /// ACTIVATION-AUDIT row PA-1: the proposal id this helper returns is
    /// ADVISORY, and goes stale the moment the account's policy nonce moves.
    ///
    /// The helper derives the id from the account's COMMITTED nonce while
    /// building the transaction. The executor recomputes it at execution time
    /// against the nonce the CANDIDATE holds. Between the two, any proposal
    /// accepted against the same account advances that nonce, so a client that
    /// built at nonce N and was included after another proposal landed holds an
    /// id the chain never assigned.
    ///
    /// The audit classifies this REACHABLE and **not consensus-relevant**, and
    /// the second assertion below is what that rests on: the id is not in the
    /// transaction. The unsigned payload this helper returns is an `ExecSubmit`
    /// carrying the account id, the action bytes, the approvals and the expiry,
    /// and nothing else -- so no signature covers the id, execution consumes
    /// none, and the whole consequence is a client-side mismatch. The blocker
    /// document declines to call it a defect; this test fixes the behaviour in
    /// place so that judgement can be re-made against something checkable
    /// rather than re-read.
    #[tokio::test]
    async fn the_built_proposal_id_is_advisory_and_stale_once_the_nonce_moves() {
        let (srv, db, _state, _dir) = server();
        let m = KeyPair::generate();
        let account = single_member_account(&db, &m);
        let action = TxPayload::Transfer {
            to: KeyPair::generate().address(),
            amount: 5,
        };
        let action_payload = bincode::serialize(&action).unwrap();
        let build = |from: &KeyPair| BuildSubmitProposalRequest {
            from: from.address().to_base58(),
            policy_account_id: format!("0x{}", hex::encode(account.id)),
            action_data: format!("0x{}", hex::encode(&action_payload)),
            approvals: vec![ApprovalInfo {
                approver_address: from.address().to_base58(),
                approver_pubkey: format!("0x{}", hex::encode(from.public_key().as_bytes())),
                signature: format!("0x{}", hex::encode([0u8; 64])),
            }],
            expires_at: 9_000_000_000_000,
            fee: Some(2_500),
        };

        let at_zero = srv.policy_build_submit_proposal(build(&m)).await.unwrap();
        let ah = Hash::hash(&action_payload);
        let id_at_zero = Proposal::compute_id(&account.id, 0, &ah);
        assert_eq!(
            at_zero.proposal_id,
            Some(format!("0x{}", hex::encode(id_at_zero))),
            "PA-1: the advisory id is derived against the COMMITTED nonce"
        );

        // The id is not in the transaction. This is the whole of "not
        // consensus-relevant": nothing signs it and execution consumes none.
        let tx = decode_tx(&at_zero);
        let data = policy_payload(&tx);
        let inner: ExecSubmit = bincode::deserialize(&data.data).unwrap();
        assert_eq!(inner.policy_account_id, account.id);
        assert_eq!(inner.action_payload, action_payload);
        assert_eq!(inner.expires_at, 9_000_000_000_000);
        assert!(
            !bincode::serialize(&inner)
                .unwrap()
                .windows(32)
                .any(|w| w == id_at_zero),
            "PA-1: the derived id appears nowhere in the payload the sender \
             signs, so it binds nothing and the mismatch is client-side only"
        );

        // Another proposal lands against the same account and advances the
        // policy nonce. Nothing about the transaction built above changes.
        let mut advanced = account.clone();
        advanced.nonce = 1;
        PolicyAccountStorage::new(&db)
            .policy_accounts()
            .put(&advanced)
            .unwrap();

        let at_one = srv.policy_build_submit_proposal(build(&m)).await.unwrap();
        let id_at_one = Proposal::compute_id(&account.id, 1, &ah);
        assert_eq!(
            at_one.proposal_id,
            Some(format!("0x{}", hex::encode(id_at_one)))
        );
        assert_ne!(
            id_at_zero, id_at_one,
            "PA-1: the SAME action against the SAME account derives a different \
             id once the nonce has moved -- so the id returned to a client \
             whose transaction is included after another proposal lands is not \
             the id the executor assigns"
        );
        assert_ne!(
            at_zero.proposal_id, at_one.proposal_id,
            "PA-1: and that difference is what the helper hands back"
        );

        // The rest of the built transaction is unchanged by the nonce move,
        // which is what makes the mismatch an ID mismatch and not a different
        // transaction.
        let tx_after = decode_tx(&at_one);
        assert_eq!(
            bincode::deserialize::<ExecSubmit>(&policy_payload(&tx_after).data)
                .unwrap()
                .action_payload,
            action_payload
        );
    }

    #[tokio::test]
    async fn build_execute_proposal_encodes_request_wrapper() {
        let (srv, _db, _state, _dir) = server();
        let from = KeyPair::generate();
        let pid = [4u8; 32];
        let resp = srv
            .policy_build_execute_proposal(BuildExecuteProposalRequest {
                from: from.address().to_base58(),
                proposal_id: format!("0x{}", hex::encode(pid)),
                fee: None,
            })
            .await
            .unwrap();
        let tx = decode_tx(&resp);
        let data = policy_payload(&tx);
        assert!(matches!(data.operation, PolicyAccountOperation::ExecuteProposal));
        let inner: ExecExec = bincode::deserialize(&data.data).unwrap();
        assert_eq!(inner.proposal_id, pid);
        assert_eq!(resp.signing_hash, format!("0x{}", hex::encode(tx.signing_hash().as_bytes())));
    }

    #[tokio::test]
    async fn build_cancel_proposal_encodes_raw_proposal_id() {
        // Blocker fix: the cancel payload must be exactly `CancelProposal`
        // plus a raw `ProposalId` (32 bytes), NOT an ExecuteProposalRequest
        // wrapper.
        let (srv, _db, _state, _dir) = server();
        let from = KeyPair::generate();
        let pid = [6u8; 32];
        let resp = srv
            .policy_build_cancel_proposal(BuildCancelProposalRequest {
                from: from.address().to_base58(),
                proposal_id: format!("0x{}", hex::encode(pid)),
                fee: None,
            })
            .await
            .unwrap();
        let tx = decode_tx(&resp);
        let data = policy_payload(&tx);
        assert!(matches!(data.operation, PolicyAccountOperation::CancelProposal));

        // Exactly the 32-byte id — bincode of a single [u8;32] is 32 raw bytes.
        assert_eq!(data.data.len(), 32, "cancel payload must be a raw ProposalId");
        assert_eq!(data.data, pid.to_vec());
        let decoded: [u8; 32] = bincode::deserialize(&data.data).unwrap();
        assert_eq!(decoded, pid);

        assert_eq!(resp.signing_hash, format!("0x{}", hex::encode(tx.signing_hash().as_bytes())));
    }
}

#[cfg(test)]
mod messaging_rpc_tests {
    //! Coverage for messaging_getSentMessages and messaging_getPendingPayments
    //! (issue #24) over a real RpcServer, reading only the new indexes.
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::{Address, Hash, MessageEvent, PendingPayment};
    use sumchain_state::MempoolConfig;
    use tempfile::TempDir;

    fn server() -> (RpcServer, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1_000_000u128)]),
            ChainParams::with_v2_enabled(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(64);
        let srv = RpcServer::new(db.clone(), state, mempool, engine, tx_sender, Arc::new(|| 0usize));
        (srv, db, dir)
    }

    fn event(sender: &Address, block: u64, tag: u8) -> MessageEvent {
        MessageEvent {
            sender: *sender,
            recipient_hash: [1u8; 32],
            message_id: Hash::hash(&[block as u8, tag]),
            size: 10,
            has_payment: false,
            block_height: block,
            timestamp: 0,
        }
    }

    #[tokio::test]
    async fn get_sent_messages_paginates_over_index() {
        let (srv, db, _dir) = server();
        let alice = Address::new([0xAA; 20]);
        let store = MessagingStore::new(&db);
        store.store_message_event(&event(&alice, 1, 0), 0).unwrap();
        store.store_message_event(&event(&alice, 2, 0), 0).unwrap();
        store.store_message_event(&event(&alice, 3, 0), 0).unwrap();

        let all = srv
            .messaging_get_sent_messages(alice.to_base58(), Some(100), Some(0))
            .await
            .unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].sender, alice.to_base58());
        assert_eq!(all[0].block_height, 1);

        // offset 1, limit 1 -> the middle event.
        let page = srv
            .messaging_get_sent_messages(alice.to_base58(), Some(1), Some(1))
            .await
            .unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].block_height, 2);

        // Unknown sender -> empty.
        let empty = srv
            .messaging_get_sent_messages(Address::new([0xCC; 20]).to_base58(), None, None)
            .await
            .unwrap();
        assert!(empty.is_empty());
    }

    #[tokio::test]
    async fn get_pending_payments_lists_for_recipient() {
        let (srv, db, _dir) = server();
        let recipient = Address::new([0xDD; 20]);
        let rh = sumchain_crypto::recipient_hash(&recipient);
        let id = Hash::hash(b"pay1");
        MessagingStore::new(&db)
            .set_pending_payment(
                &id,
                &PendingPayment { recipient_hash: rh, amount: 250, expiry: 9, sender: Address::new([1; 20]) },
            )
            .unwrap();

        let listed = srv.messaging_get_pending_payments(recipient.to_base58()).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].message_id, format!("0x{}", hex::encode(id.as_bytes())));
        assert_eq!(listed[0].amount, "250");

        // Unrelated recipient -> empty.
        let empty = srv
            .messaging_get_pending_payments(Address::new([0xEE; 20]).to_base58())
            .await
            .unwrap();
        assert!(empty.is_empty());
    }

    #[tokio::test]
    async fn invalid_address_is_rejected() {
        let (srv, _db, _dir) = server();
        assert!(srv.messaging_get_sent_messages("not-an-address".to_string(), None, None).await.is_err());
        assert!(srv.messaging_get_pending_payments("not-an-address".to_string()).await.is_err());
    }

    // Issue #20: storage_getArchiveUnbonding read shape.
    #[tokio::test]
    async fn archive_unbonding_read_roundtrips_and_absent_is_none() {
        let (srv, db, _dir) = server();
        let op = Address::new([0x2A; 20]);

        // No record yet -> None.
        assert!(srv
            .storage_get_archive_unbonding(op.to_base58())
            .await
            .unwrap()
            .is_none());

        // Seed the committed row this read-shape test is about. The registry's
        // own writer stages into a block candidate now, and this test has no
        // block — it is asserting the RPC decode of an already-published row —
        // so the fixture writes the row directly rather than pretending to
        // execute one.
        let mut batch = db.batch();
        batch
            .put(
                sumchain_storage::cf::ARCHIVE_UNBONDING,
                op.as_bytes(),
                &bincode::serialize(&sumchain_primitives::ArchiveUnbondingRecord {
                    operator: op,
                    amount: 1_000_000_000,
                    started_height: 7,
                    unlock_height: 107,
                    remaining_amount: 950_000_000,
                })
                .unwrap(),
            )
            .unwrap();
        batch.commit().unwrap();

        let info = srv
            .storage_get_archive_unbonding(op.to_base58())
            .await
            .unwrap()
            .expect("record present");
        assert_eq!(info.operator, op.to_base58());
        assert_eq!(info.amount, 1_000_000_000);
        assert_eq!(info.started_height, 7);
        assert_eq!(info.unlock_height, 107);
        assert_eq!(info.remaining_amount, 950_000_000);

        // Malformed address is rejected, not silently None.
        assert!(srv
            .storage_get_archive_unbonding("not-an-address".to_string())
            .await
            .is_err());
    }

    // Issue #61: settlement builder round-trip + empty reads.
    #[tokio::test]
    async fn omninode_build_open_session_roundtrips() {
        use crate::inference_settlement_types::OmniBuildOpenSessionRequest;
        use sumchain_primitives::inference_settlement::InferenceSettlementOperation;
        use sumchain_primitives::{TransactionV2, TxPayload};
        let (srv, _db, _dir) = server();
        let from = KeyPair::generate();
        let resp = srv
            .omninode_build_open_inference_session(OmniBuildOpenSessionRequest {
                from: from.address().to_base58(),
                session_id: "s".to_string(),
                reward_per_verifier: 1_000_000,
                max_verifiers: 2,
                dispute_window_blocks: 10,
                expires_at_height: 1000,
                deposit: 2_000_000,
                fee: Some(1000),
                consistency: None,
                bond_requirement: None,
            })
            .await
            .unwrap();
        assert_eq!(resp.from, from.address().to_base58());
        assert_eq!(resp.fee, 1000);
        let bytes = hex::decode(resp.unsigned_tx.trim_start_matches("0x")).unwrap();
        let tx = TransactionV2::from_bytes(&bytes).unwrap();
        match tx.payload {
            TxPayload::InferenceSettlement(d) => match d.operation {
                InferenceSettlementOperation::OpenSession(o) => {
                    assert_eq!(o.session_id, "s");
                    assert_eq!(o.deposit, 2_000_000);
                    assert_eq!(o.max_verifiers, 2);
                }
                other => panic!("wrong op: {:?}", other),
            },
            other => panic!("wrong payload: {:?}", other),
        }
    }

    #[tokio::test]
    async fn omninode_settlement_reads_empty_and_reason() {
        let (srv, _db, _dir) = server();
        assert!(srv.omninode_get_inference_session("nope".to_string()).await.unwrap().is_none());
        assert!(srv.omninode_get_inference_claims("nope".to_string()).await.unwrap().is_empty());
        assert!(srv.omninode_get_inference_disputes("nope".to_string()).await.unwrap().is_empty());
        let c = srv
            .omninode_get_claimable_reward("nope".to_string(), KeyPair::generate().address().to_base58())
            .await
            .unwrap();
        assert!(!c.eligible);
        assert_eq!(c.reason, "session not found");
    }

    // Issue #77: consistency read groups attestations by the FULL digest tuple.
    #[tokio::test]
    async fn omninode_get_inference_consistency_groups_by_full_tuple() {
        use sumchain_primitives::inference_attestation::{
            inference_attestation_key, session_index_key, InferenceAttestationDigest,
            InferenceAttestationRecord,
        };
        let (srv, db, _dir) = server();

        let mk = |v: u8, tuple: (u8, u8, u8, u8)| {
            let verifier = sumchain_primitives::Address::new([v; 20]);
            let digest = InferenceAttestationDigest {
                session_id: "s".to_string(),
                model_hash: [tuple.0; 32],
                manifest_root: [tuple.1; 32],
                response_hash: [tuple.2; 32],
                proof_root: [tuple.3; 32],
            };
            let rec = InferenceAttestationRecord {
                digest,
                verifier_signature: [0u8; 64],
                included_at_height: 1,
                tx_hash: sumchain_primitives::Hash::new([v; 32]),
            };
            // `InferenceAttestationExecutor::put` is gone: the writer moved onto
            // the block's `ExecutionView` as `stage`, and the candidate it
            // stages into can only reach canonical storage through block
            // publication, which is crate-private to `sumchain-storage`. The
            // handler under test is a COMMITTED reader
            // (`list_verifiers_by_session` + `get`), so this fixture needs
            // committed rows, and writes exactly the pair `put` wrote in one
            // atomic batch: the canonical record and its session-id index
            // entry. No sponsor row — `put` was called with `None` here, and
            // wrote none.
            let value = bincode::serialize(&rec).unwrap();
            let mut batch = db.batch();
            batch
                .put(
                    sumchain_storage::cf::INFERENCE_ATTESTATIONS,
                    &inference_attestation_key("s", &verifier),
                    &value,
                )
                .unwrap();
            batch
                .put(
                    sumchain_storage::cf::INFERENCE_ATTESTATIONS_BY_SESSION,
                    &session_index_key("s", &verifier),
                    &[],
                )
                .unwrap();
            batch.commit().unwrap();
        };
        // Two verifiers agree on tuple A; one holds tuple B; a fourth shares only
        // response_hash with A but differs elsewhere → its own singleton group.
        mk(0x11, (1, 2, 3, 4));
        mk(0x22, (1, 2, 3, 4));
        mk(0x33, (9, 9, 9, 9));
        mk(0x44, (7, 7, 3, 7)); // same response_hash (3), different tuple

        let report = srv.omninode_get_inference_consistency("s".to_string()).await.unwrap();
        assert_eq!(report.session_id, "s");
        assert!(report.consistency.is_none(), "no session opened → no config");
        // Three distinct full tuples ⇒ three groups; response_hash alone never merges.
        assert_eq!(report.groups.len(), 3, "groups: {:?}", report.groups);
        // Sorted: the 2-member tuple-A group is first.
        assert_eq!(report.groups[0].verifier_count, 2);
        assert_eq!(report.groups[0].verifiers.len(), 2);
        assert!(report.groups[1..].iter().all(|g| g.verifier_count == 1));
    }

    // Issue #78: verifier bond builder round-trip + read of a persisted record.
    #[tokio::test]
    async fn omninode_verifier_bond_builder_and_read() {
        use crate::inference_settlement_types::OmniBuildRegisterVerifierRequest;
        use sumchain_primitives::inference_settlement::{
            verifier_key, InferenceSettlementOperation, InferenceVerifierRecord, InferenceVerifierStatus,
        };
        use sumchain_primitives::{TransactionV2, TxPayload};
        let (srv, db, _dir) = server();
        let from = KeyPair::generate();

        // Builder returns an unsigned RegisterVerifier(bond) tx.
        let resp = srv
            .omninode_build_register_verifier(OmniBuildRegisterVerifierRequest {
                from: from.address().to_base58(),
                bond: 5_000_000,
                fee: Some(1000),
            })
            .await
            .unwrap();
        let bytes = hex::decode(resp.unsigned_tx.trim_start_matches("0x")).unwrap();
        match TransactionV2::from_bytes(&bytes).unwrap().payload {
            TxPayload::InferenceSettlement(d) => match d.operation {
                InferenceSettlementOperation::RegisterVerifier(r) => assert_eq!(r.bond, 5_000_000),
                other => panic!("wrong op: {:?}", other),
            },
            other => panic!("wrong payload: {:?}", other),
        }

        // Unknown verifier → None; a persisted record reads back.
        assert!(srv
            .omninode_get_verifier(from.address().to_base58())
            .await
            .unwrap()
            .is_none());
        let rec = InferenceVerifierRecord {
            verifier: from.address(),
            bond: 5_000_000,
            status: InferenceVerifierStatus::Active,
            registered_at_height: 7,
            unbonding_started_height: None,
            unlock_height: None,
        };
        db.put(
            sumchain_storage::db::cf::INFERENCE_VERIFIERS,
            &verifier_key(&from.address()),
            &bincode::serialize(&rec).unwrap(),
        )
        .unwrap();
        let info = srv
            .omninode_get_verifier(from.address().to_base58())
            .await
            .unwrap()
            .expect("record present");
        assert_eq!(info.bond, 5_000_000);
        assert_eq!(info.status, "Active");
    }

    // Issue #79: sponsored attestation builder round-trip (payer != verifier).
    #[tokio::test]
    async fn sum_build_sponsored_attestation_roundtrips() {
        use crate::types::SponsoredAttestationBuildRequest;
        use sumchain_primitives::inference_attestation::InferenceAttestationV2TxData;
        use sumchain_primitives::{TransactionV2, TxPayload};
        let (srv, _db, _dir) = server();
        let sponsor = KeyPair::generate();
        let verifier = KeyPair::generate();
        let vpk = *verifier.public_key().as_bytes();

        let resp = srv
            .sum_build_sponsored_inference_attestation(SponsoredAttestationBuildRequest {
                from: sponsor.address().to_base58(),
                session_id: "sess-79".to_string(),
                model_hash: format!("0x{}", hex::encode([1u8; 32])),
                manifest_root: format!("0x{}", hex::encode([2u8; 32])),
                response_hash: format!("0x{}", hex::encode([3u8; 32])),
                proof_root: format!("0x{}", hex::encode([4u8; 32])),
                verifier_public_key: format!("0x{}", hex::encode(vpk)),
                verifier_signature: format!("0x{}", hex::encode([7u8; 64])),
                fee: Some(1000),
            })
            .await
            .unwrap();
        // The builder attributes the outer tx to the SPONSOR/payer.
        assert_eq!(resp.from, sponsor.address().to_base58());
        assert_eq!(resp.fee, 1000);

        let bytes = hex::decode(resp.unsigned_tx.trim_start_matches("0x")).unwrap();
        let tx = TransactionV2::from_bytes(&bytes).unwrap();
        assert_eq!(tx.from, sponsor.address(), "outer sender is the sponsor");
        match tx.payload {
            TxPayload::InferenceAttestationV2(InferenceAttestationV2TxData {
                digest,
                verifier_public_key,
                ..
            }) => {
                assert_eq!(digest.session_id, "sess-79");
                assert_eq!(digest.model_hash, [1u8; 32]);
                // The verifier identity in the envelope is the VERIFIER's key,
                // never the sponsor's.
                assert_eq!(verifier_public_key, vpk);
                assert_ne!(verifier_public_key, *sponsor.public_key().as_bytes());
            }
            other => panic!("wrong payload: {:?}", other),
        }
    }

    // Issue #80: no-key ReassignChunksV2 builder round-trip + invalid-root reject.
    #[tokio::test]
    async fn storage_build_reassign_chunks_v2_roundtrips() {
        use crate::types::StorageBuildReassignChunksV2Request;
        use sumchain_primitives::storage_metadata::StorageMetadataOperationV2;
        use sumchain_primitives::{Hash, TransactionV2, TxPayload};
        let (srv, _db, _dir) = server();
        let owner = KeyPair::generate();
        let root = Hash::hash(b"some-file-merkle-root");

        let resp = srv
            .storage_build_reassign_chunks_v2(StorageBuildReassignChunksV2Request {
                from: owner.address().to_base58(),
                merkle_root: format!("0x{}", hex::encode(root.as_bytes())),
                fee: Some(1000),
            })
            .await
            .unwrap();
        assert_eq!(resp.from, owner.address().to_base58());
        assert_eq!(resp.fee, 1000);

        // Decodes to exactly ReassignChunksV2 { merkle_root } with the owner as sender.
        let bytes = hex::decode(resp.unsigned_tx.trim_start_matches("0x")).unwrap();
        let tx = TransactionV2::from_bytes(&bytes).unwrap();
        assert_eq!(tx.from, owner.address());
        // The signing hash the client signs matches the assembled tx.
        assert_eq!(
            resp.signing_hash,
            format!("0x{}", hex::encode(tx.signing_hash().as_bytes()))
        );
        match tx.payload {
            TxPayload::StorageMetadataV2(d) => match d.operation {
                StorageMetadataOperationV2::ReassignChunksV2 { merkle_root } => {
                    assert_eq!(merkle_root, root);
                }
                other => panic!("wrong op: {:?}", other),
            },
            other => panic!("wrong payload: {:?}", other),
        }

        // Invalid merkle_root is rejected (decode/shape only — no execution).
        assert!(srv
            .storage_build_reassign_chunks_v2(StorageBuildReassignChunksV2Request {
                from: owner.address().to_base58(),
                merkle_root: "not-a-hash".to_string(),
                fee: None,
            })
            .await
            .is_err());
    }

    // ── Sponsored registration (issue #145) RPC behavior ──────────────────

    use crate::types::SponsoredRegistrationRequest;
    use sumchain_crypto::sign as ed_sign;
    use sumchain_primitives::{
        sponsored_register_v1_signing_preimage, MessagingOperation, RegisterPublicKeySponsoredV1Data,
        TxPayload,
    };

    /// Build an RpcServer with the sponsored-registration gate open from height 0
    /// and a real broadcast receiver kept alive by the caller.
    fn server_gate_open() -> (
        RpcServer,
        Arc<Database>,
        Arc<Mempool>,
        mpsc::Receiver<sumchain_primitives::SignedTransaction>,
        TempDir,
    ) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1_000_000u128)]),
            ChainParams::with_v2_enabled(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, rx) = mpsc::channel(64);
        let mut params = ChainParams::with_v2_enabled();
        params.messaging_sponsored_registration_enabled_from_height = Some(0);
        let srv = RpcServer::new(db.clone(), state, mempool.clone(), engine, tx_sender, Arc::new(|| 0usize))
            .with_chain_params(params);
        (srv, db, mempool, rx, dir)
    }

    fn signed_request(
        registrant: &KeyPair,
        chain_id: u64,
        sponsor_addr: &Address,
    ) -> SponsoredRegistrationRequest {
        let pk = *registrant.public_key().as_bytes();
        let preimage = sponsored_register_v1_signing_preimage(chain_id, sponsor_addr, &pk);
        let sig = *ed_sign(&preimage, registrant.private_key()).as_bytes();
        SponsoredRegistrationRequest {
            public_key: format!("0x{}", hex::encode(pk)),
            signature: format!("0x{}", hex::encode(sig)),
        }
    }

    #[tokio::test]
    async fn sponsored_registration_closed_gate_preflight_refuses_before_key_load() {
        // Default server(): gate is None → closed. Even with NO sponsor key
        // configured, the handler returns the gate-closed response — proving the
        // preflight refuses BEFORE loading the sponsor key / touching the
        // mempool / consuming a nonce / writing state.
        std::env::remove_var("SUMAIL_SPONSOR_KEY");
        let (srv, db, _dir) = server();
        let registrant = KeyPair::generate();
        // Any sponsor addr here; the request never gets far enough to matter.
        let req = signed_request(&registrant, 1, &Address::ZERO);

        let resp = srv.messaging_register_sponsored(req).await.unwrap();
        assert!(!resp.success, "closed gate must not report success");
        assert!(resp.tx_hash.is_none());
        let err = resp.error.unwrap();
        assert!(err.contains("not active"), "expected gate message, got: {err}");
        assert!(
            !err.contains("Sponsor key"),
            "must NOT have tried to load the sponsor key: {err}"
        );
        // No registration write happened.
        assert!(!MessagingStore::new(&db)
            .has_public_key(&registrant.address())
            .unwrap());
    }

    #[tokio::test]
    async fn sponsored_registration_open_gate_submits_pending_without_registering() {
        // One test owns the process-global SUMAIL_SPONSOR_KEY env var; the
        // closed-gate test never reads env, so there is no cross-test race.
        let (srv, db, mempool, mut rx, dir) = server_gate_open();

        // Deterministic sponsor key file.
        let sponsor = KeyPair::from_bytes([7u8; 32]);
        let sponsor_addr = sponsor.address();
        let key_path = dir.path().join("sponsor.json");
        std::fs::write(&key_path, serde_json::to_string(sponsor.private_key().as_bytes()).unwrap())
            .unwrap();
        std::env::set_var("SUMAIL_SPONSOR_KEY", &key_path);

        let registrant = KeyPair::generate();

        // (a) Invalid registrant signature → clear rejection, nothing submitted.
        let mut bad = signed_request(&registrant, 1, &sponsor_addr);
        bad.signature = format!("0x{}", hex::encode([0u8; 64]));
        let resp_bad = srv.messaging_register_sponsored(bad).await.unwrap();
        assert!(!resp_bad.success);
        assert!(resp_bad.tx_hash.is_none());
        assert!(resp_bad.error.unwrap().to_lowercase().contains("signature"));
        assert!(mempool.is_empty(), "invalid sig must not enter the mempool");

        // (b) Valid request → builds the exact op, submits, returns tx_hash, and
        //     does NOT register (submitted/pending, not already registered).
        let good = signed_request(&registrant, 1, &sponsor_addr);
        let resp = srv.messaging_register_sponsored(good).await.unwrap();
        assert!(resp.success, "valid request should submit: {:?}", resp.error);
        assert_eq!(resp.address, registrant.address().to_base58());
        let tx_hash_hex = resp.tx_hash.expect("tx_hash present on submission");
        assert_eq!(mempool.len(), 1, "exactly one tx submitted");

        // The broadcast tx carries the exact RegisterPublicKeySponsoredV1 op,
        // paid by the sponsor (tx.from), and decodes to the registrant material.
        let broadcast = rx.try_recv().expect("broadcast tx received");
        assert_eq!(broadcast.hash().to_hex(), tx_hash_hex);
        let partb_hash = broadcast.hash();
        match broadcast.inner() {
            sumchain_primitives::TxInner::V2(v2) => {
                assert_eq!(v2.from, sponsor_addr, "sponsor pays (tx.from == sponsor)");
                match &v2.payload {
                    TxPayload::Messaging(m) => {
                        assert_eq!(m.operation, MessagingOperation::RegisterPublicKeySponsoredV1);
                        let decoded = RegisterPublicKeySponsoredV1Data::from_bytes(&m.data).unwrap();
                        assert_eq!(decoded.registrant_public_key, *registrant.public_key().as_bytes());
                    }
                    other => panic!("wrong payload: {:?}", other),
                }
            }
            other => panic!("expected V2, got {:?}", other),
        }

        // Critically: the RPC performed NO consensus-state write. Registration
        // only happens when the tx is executed by consensus.
        assert!(
            !MessagingStore::new(&db).has_public_key(&registrant.address()).unwrap(),
            "RPC must not register directly; only submit"
        );

        // (c) Broadcast failure rolls back the mempool admission and is not
        //     reported as success. Drain the earlier submission first so the
        //     mempool starts empty, then drop the receiver so the sponsor
        //     channel send fails; use a fresh registrant to avoid the mempool
        //     dedup path masking the broadcast error.
        assert!(
            mempool.remove(&partb_hash).is_some(),
            "part-(b) tx should be present to drain"
        );
        assert!(mempool.is_empty(), "precondition: mempool drained before the failing submit");
        drop(rx);
        let registrant2 = KeyPair::generate();
        let good2 = signed_request(&registrant2, 1, &sponsor_addr);
        let resp2 = srv.messaging_register_sponsored(good2).await.unwrap();
        assert!(!resp2.success, "broadcast failure must not report success");
        assert!(resp2.tx_hash.is_none());
        assert!(resp2.error.unwrap().to_lowercase().contains("broadcast"));
        // The admitted tx was rolled back on broadcast failure → the mempool is
        // empty, never left locally pending (which would refork the node).
        assert!(
            mempool.is_empty(),
            "broadcast failure must roll back the mempool admission"
        );

        std::env::remove_var("SUMAIL_SPONSOR_KEY");
    }
}

#[cfg(test)]
mod contract_rpc_tests {
    //! Coverage for contract_getStorageAt + contract_estimateGas (issue #25).
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::{sign, KeyPair};
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::transaction::ContractDeployData;
    use sumchain_primitives::{Address, TransactionV2};
    use sumchain_state::executor::BlockExecutor;
    use sumchain_state::{ContractExecutorState, MempoolConfig};
    use tempfile::TempDir;

    // `new` writes key "k"->"VAL"; `one`/`two` write 1/2 slots; `boom` traps.
    const WAT: &str = r#"
    (module
      (import "env" "storage_write" (func $sw (param i32 i32 i32 i32)))
      (memory (export "memory") 1)
      (global $bump (mut i32) (i32.const 1024))
      (data (i32.const 0) "k")
      (data (i32.const 8) "VAL")
      (data (i32.const 16) "k2")
      (func (export "alloc") (param i32) (result i32)
        (local $p i32) (local.set $p (global.get $bump))
        (global.set $bump (i32.add (global.get $bump) (local.get 0))) (local.get $p))
      (func (export "new") (param i32 i32) (result i32)
        (call $sw (i32.const 0) (i32.const 1) (i32.const 8) (i32.const 3)) (i32.const 0))
      (func (export "one") (param i32 i32) (result i32)
        (call $sw (i32.const 0) (i32.const 1) (i32.const 8) (i32.const 3)) (i32.const 0))
      (func (export "two") (param i32 i32) (result i32)
        (call $sw (i32.const 0) (i32.const 1) (i32.const 8) (i32.const 3))
        (call $sw (i32.const 16) (i32.const 2) (i32.const 8) (i32.const 3)) (i32.const 0))
      (func (export "boom") (param i32 i32) (result i32) (unreachable))
      (func (export "forever") (param i32 i32) (result i32) (loop $l (br $l)) (i32.const 0))
      (func (export "overwrite") (param i32 i32) (result i32)
        (call $sw (i32.const 0) (i32.const 1) (i32.const 16) (i32.const 2)) (i32.const 0)))
    "#;

    /// Publish one block carrying `txs`, the way a proposer does: execute, bind
    /// the root that execution produced into the header, accept, commit.
    ///
    /// Execution stages into the block's candidate and nothing it stages
    /// reaches canonical storage until the candidate is published. Every read
    /// these tests make is a committed one, so the block has to be published.
    fn publish_block(
        state: &Arc<StateManager>,
        ex: &BlockExecutor,
        height: u64,
        timestamp: u64,
        proposer: &KeyPair,
        txs: Vec<SignedTransaction>,
    ) -> Vec<sumchain_primitives::Receipt> {
        use sumchain_primitives::BlockHeader;

        let header = BlockHeader::new(
            Hash::ZERO,
            height,
            timestamp,
            Hash::ZERO,
            Hash::ZERO,
            *proposer.public_key().as_bytes(),
        );
        let mut block = Block::new(header, txs);
        let exec = ex
            .execute_block(&block, state.state_root(), &[])
            .expect("execute_block");
        block.header.state_root = exec.computed_root();
        let (executed, _state_diff, _contract_diff) = exec.into_parts();
        let receipts = executed.receipts().to_vec();
        let accepted = executed.accept_produced(&block).expect("accept_produced");
        let accumulator = accepted.accumulator();
        accepted.publish().expect("publish");
        state.set_state_root(accumulator);
        receipts
    }

    // Returns (server, deployed contract address).
    fn server_with_contract() -> (RpcServer, Address, TempDir) {
        server_with_contract_exec(false)
    }

    // As above; `local` serves contract RPCs from a `new_local` executor, as
    // the production node does.
    fn server_with_contract_exec(local: bool) -> (RpcServer, Address, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let params = ChainParams::with_contracts_enabled();

        // Deploy a storage-writing contract through the shared executor.
        let cexec = Arc::new(ContractExecutorState::new(db.clone(), params.clone()));
        let deployer = KeyPair::generate();
        let proposer = KeyPair::generate();
        sumchain_storage::StateStore::new(&db).put_account(
                &deployer.address(),
                &sumchain_storage::schema::AccountState { balance: 10_000_000, nonce: 0 },
            )
            .unwrap();
        let deploy_data = ContractDeployData {
            code: wat::parse_str(WAT).unwrap(),
            init_method: "new".to_string(),
            init_args: vec![],
            value: 0,
            gas_limit: 5_000_000,
        };
        // Both tests below read COMMITTED contract state -- `contract_exists`
        // and `get_metadata` are explicitly canonical reads, and
        // `contract_get_storage_at` looks the row up in the `CONTRACT_STORAGE`
        // CF directly. Execution STAGES contract code, metadata and storage
        // into the block's candidate, so a deploy that is never published
        // leaves canonical state empty and every one of those reads answers
        // "no such contract". The deploy therefore runs as a real transaction
        // in a block that is then published, which is also how a contract
        // actually reaches the chain.
        let bex = BlockExecutor::new(state.clone(), db.clone(), params.clone());
        let tx = TransactionV2 {
            chain_id: 1,
            from: deployer.address(),
            fee: 1_000,
            nonce: 0,
            payload: TxPayload::ContractDeploy(deploy_data),
        };
        let sig = sign(tx.signing_hash().as_bytes(), deployer.private_key());
        let signed =
            SignedTransaction::new_v2(tx, *sig.as_bytes(), *deployer.public_key().as_bytes());
        let receipts = publish_block(&state, &bex, 1, 1000, &proposer, vec![signed]);
        assert_eq!(receipts.len(), 1, "one transaction in, one receipt out");
        assert!(
            matches!(receipts[0].status, sumchain_primitives::TxStatus::Success),
            "deploy failed: {:?}",
            receipts[0].status
        );

        // The deployed address, read back from the canonical metadata CF. The
        // deploy result used to carry it; a transaction receipt does not, and
        // recomputing the address rule here would let the fixture and the
        // runtime drift apart silently. Exactly one contract exists, so the
        // single metadata key IS the address -- and that it is there at all is
        // itself evidence the block published.
        let deployed: Vec<Address> = db
            .iter(sumchain_storage::cf::CONTRACT_METADATA)
            .unwrap()
            .map(|(k, _)| {
                let mut bytes = [0u8; 20];
                bytes.copy_from_slice(&k);
                Address::new(bytes)
            })
            .collect();
        assert_eq!(deployed.len(), 1, "fixture deploys exactly one contract");
        let addr = deployed[0];

        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1_000_000u128)]),
            params,
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(64);
        let local_exec = || {
            Arc::new(ContractExecutorState::new_local(
                db.clone(),
                genesis.params.clone(),
                sumc_runtime::LocalExecutionLimits::DEFAULT,
            ))
        };
        let (cexec, pool) = if local {
            (local_exec(), vec![local_exec(), local_exec()])
        } else {
            (cexec, Vec::new())
        };
        let mut srv = RpcServer::new(
            db.clone(),
            state,
            mempool,
            engine,
            tx_sender,
            Arc::new(|| 0usize),
        )
        .with_contract_executor(cexec);
        if !pool.is_empty() {
            srv = srv.with_contract_exec_pool(pool);
        }
        (srv, addr, dir)
    }

    fn view(contract: &Address, method: &str) -> ViewCallRequest {
        ViewCallRequest {
            contract: contract.to_base58(),
            method: method.to_string(),
            args: "0x".to_string(),
            from: None,
        }
    }

    #[tokio::test]
    async fn get_storage_at_present_missing_and_invalid() {
        let (srv, addr, _dir) = server_with_contract();

        // Present slot "k" (0x6b) -> "VAL" (0x56414c).
        let got = srv.contract_get_storage_at(addr.to_base58(), "0x6b".to_string()).await.unwrap();
        assert_eq!(got, Some("0x56414c".to_string()));

        // Missing slot -> None.
        let missing = srv.contract_get_storage_at(addr.to_base58(), "0xdead".to_string()).await.unwrap();
        assert!(missing.is_none());

        // Unknown contract address -> None (gated on existence).
        let none = srv
            .contract_get_storage_at(Address::new([9u8; 20]).to_base58(), "0x6b".to_string())
            .await
            .unwrap();
        assert!(none.is_none());

        // Invalid key hex -> error.
        assert!(srv.contract_get_storage_at(addr.to_base58(), "0xzz".to_string()).await.is_err());
    }

    #[tokio::test]
    async fn estimate_gas_varies_with_work_and_fails_loudly() {
        let (srv, addr, _dir) = server_with_contract();

        let one = srv.contract_estimate_gas(view(&addr, "one")).await.unwrap();
        let two = srv.contract_estimate_gas(view(&addr, "two")).await.unwrap();
        assert!(one.gas_estimate > 0, "estimate should be a real metered value");
        assert!(two.gas_estimate > one.gas_estimate, "more storage work => more gas");

        // A trapping method returns an error, not a fabricated estimate.
        assert!(srv.contract_estimate_gas(view(&addr, "boom")).await.is_err());
        // Unknown contract -> error.
        assert!(srv.contract_estimate_gas(view(&Address::new([9u8; 20]), "one")).await.is_err());
    }

    /// #279: a non-terminating method answers within the local budget, in the
    /// API's existing failure shapes; ordinary calls and estimates are unchanged.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_budgets_end_non_terminating_contract_rpcs() {
        let (srv, addr, _dir) = server_with_contract_exec(true);
        assert!(srv.contract_executor_is_local());

        let call = tokio::time::timeout(
            Duration::from_secs(30),
            srv.contract_call(view(&addr, "forever")),
        )
        .await
        .expect("contract_call returned")
        .unwrap();
        assert!(!call.success);
        assert!(
            call.error
                .as_deref()
                .unwrap_or("")
                .contains("local execution budget exhausted"),
            "{:?}",
            call.error
        );
        let est = tokio::time::timeout(
            Duration::from_secs(30),
            srv.contract_estimate_gas(view(&addr, "forever")),
        )
        .await
        .expect("contract_estimateGas returned");
        assert!(est.is_err());

        // Same answers as the block-path executor for ordinary work.
        let (plain, paddr, _d2) = server_with_contract_exec(false);
        for m in ["one", "two"] {
            let a = srv
                .contract_estimate_gas(view(&addr, m))
                .await
                .unwrap()
                .gas_estimate;
            let b = plain
                .contract_estimate_gas(view(&paddr, m))
                .await
                .unwrap()
                .gas_estimate;
            assert_eq!(a, b, "{m}");
        }
        assert!(srv.contract_call(view(&addr, "one")).await.unwrap().success);
    }

    /// With every execution slot taken, a contract RPC reports busy instead of
    /// queueing without bound.
    #[tokio::test]
    async fn contract_rpcs_report_busy_when_every_slot_is_taken() {
        let (srv, addr, _dir) = server_with_contract_exec(true);
        let _held = srv
            .contract_exec_permits
            .clone()
            .acquire_many_owned(2)
            .await
            .unwrap();
        let err = srv
            .contract_estimate_gas(view(&addr, "one"))
            .await
            .unwrap_err();
        assert!(err.message().contains("busy"), "{}", err.message());
    }

    /// The operator budget ends the execution itself, not just the response:
    /// the slot comes back only when the worker returns, and it does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_budget_exhausted_execution_releases_its_worker() {
        let (srv, addr, _dir) = server_with_contract_exec(true);
        for _ in 0..4 {
            let r = srv.contract_call(view(&addr, "forever")).await.unwrap();
            assert!(!r.success);
        }
        // Every slot is free again and every executor is back in the pool.
        assert_eq!(srv.contract_exec_permits.available_permits(), 2);
        assert_eq!(srv.contract_exec_pool.lock().len(), 2);
        assert!(srv.contract_call(view(&addr, "one")).await.unwrap().success);
    }

    /// A burst of non-terminating requests runs at most `slots` at a time;
    /// the rest wait or get "busy"; nothing is left running afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_burst_cannot_exceed_the_execution_slots() {
        let (srv, addr, _dir) = server_with_contract_exec(true);
        let srv = Arc::new(srv);
        let started = std::time::Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let srv = srv.clone();
            tasks.push(tokio::spawn(async move {
                srv.contract_call(view(&addr, "forever"))
                    .await
                    .map(|r| r.success)
            }));
        }
        let mut answered = 0;
        for t in tasks {
            match t.await.unwrap() {
                Ok(success) => {
                    assert!(!success);
                    answered += 1;
                }
                Err(e) => assert!(e.message().contains("busy"), "{}", e.message()),
            }
        }
        assert!(answered >= 2);
        // 16 executions of ~0.3 s each over 2 slots, plus queue waits.
        assert!(started.elapsed() < Duration::from_secs(30));
        assert_eq!(srv.contract_exec_permits.available_permits(), 2);
        assert_eq!(srv.contract_exec_pool.lock().len(), 2);
    }

    /// A view that writes leaves committed state and every executor's write
    /// queue untouched.
    #[tokio::test]
    async fn a_writing_view_changes_nothing_canonical() {
        let (srv, addr, _dir) = server_with_contract_exec(true);
        let r = srv.contract_call(view(&addr, "overwrite")).await.unwrap();
        assert!(r.success, "{:?}", r.error);
        let got = srv
            .contract_get_storage_at(addr.to_base58(), "0x6b".to_string())
            .await
            .unwrap();
        assert_eq!(
            got,
            Some("0x56414c".to_string()),
            "committed value unchanged"
        );
        assert!(srv
            .contract_exec_pool
            .lock()
            .iter()
            .all(|e| e.queued_write_count() == 0));
        assert_eq!(
            srv.contract_executor.as_ref().unwrap().queued_write_count(),
            0
        );
    }
}

#[cfg(test)]
mod tax_rpc_tests {
    //! Issue #26: Tax registry read RPCs over a real RpcServer (registry data
    //! only — claim types, issuers, policies).
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::tax::{
        ClaimTypeStatus, IssuerRequirements, QuorumRule, TaxClaimTypeEntry, TaxIssuer,
        TaxIssuerClass, TaxIssuerStatus, TaxPolicy, TaxPolicyTemplate, TaxRiskLevel,
    };
    use sumchain_primitives::Address;
    use sumchain_state::MempoolConfig;
    use sumchain_storage::{TaxClaimTypeStore, TaxIssuerStore, TaxPolicyStore};
    use tempfile::TempDir;

    fn server() -> (RpcServer, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1u128)]),
            ChainParams::default(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(8);
        let srv = RpcServer::new(db.clone(), state, mempool, engine, tx_sender, Arc::new(|| 0usize));
        (srv, db, dir)
    }

    fn seed(db: &Arc<Database>, active_issuer: Address, revoked_issuer: Address) {
        let ct = |id: &str| TaxClaimTypeEntry {
            claim_type: id.to_string(),
            schema_hash: [1u8; 32],
            risk_level: TaxRiskLevel::Medium,
            recommended_validity_secs: 86_400,
            required_issuer_classes: vec![vec![TaxIssuerClass::TaxAuthority]],
            status: ClaimTypeStatus::Active,
            version: 1,
            created_at: 100,
            updated_at: 100,
        };
        let cts = TaxClaimTypeStore::new(db);
        cts.put(&ct("tax.filed.return")).unwrap();
        cts.put(&ct("tax.paid.status")).unwrap();

        let iss = |addr: Address, class: TaxIssuerClass, status: TaxIssuerStatus| TaxIssuer {
            address: addr,
            tax_class: class,
            jurisdictions: vec!["US".to_string()],
            attributes_hash: [2u8; 32],
            attributes_schema_hash: [3u8; 32],
            registered_at: 200,
            updated_at: 200,
            status,
            expires_at: None,
        };
        let is = TaxIssuerStore::new(db);
        is.put(&iss(active_issuer, TaxIssuerClass::TaxAuthority, TaxIssuerStatus::Active)).unwrap();
        is.put(&iss(revoked_issuer, TaxIssuerClass::BankBroker, TaxIssuerStatus::Revoked)).unwrap();

        let ps = TaxPolicyStore::new(db);
        ps.put(&TaxPolicy {
            policy_id: [7u8; 32],
            template: TaxPolicyTemplate::Filed,
            claim_types: vec!["tax.filed.return".to_string()],
            issuer_requirements: IssuerRequirements {
                groups: vec![vec![TaxIssuerClass::AuditorCpa]],
                quorum: QuorumRule::Any,
            },
            jurisdictions: vec!["US".to_string()],
            tax_years: vec![2024],
            max_age_secs: 31_536_000,
            revocation_check: true,
            creator: Address::new([9u8; 20]),
            created_at: 300,
        })
        .unwrap();
    }

    #[tokio::test]
    async fn claim_type_reads() {
        let (srv, db, _dir) = server();
        seed(&db, Address::new([0xA1; 20]), Address::new([0xB2; 20]));

        let got = srv.tax_get_claim_type("tax.filed.return".to_string()).await.unwrap().unwrap();
        assert_eq!(got.claim_type, "tax.filed.return");
        assert_eq!(got.status, "Active");
        assert_eq!(got.risk_level, "Medium");
        assert_eq!(got.schema_hash, format!("0x{}", hex::encode([1u8; 32])));
        assert_eq!(got.required_issuer_classes, vec![vec!["TaxAuthority".to_string()]]);

        assert!(srv.tax_get_claim_type("tax.nope".to_string()).await.unwrap().is_none());
        assert_eq!(srv.tax_list_claim_types(None, None).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn issuer_reads() {
        let (srv, db, _dir) = server();
        let a = Address::new([0xA1; 20]);
        seed(&db, a, Address::new([0xB2; 20]));

        let got = srv.tax_get_issuer(a.to_base58()).await.unwrap().unwrap();
        assert_eq!(got.address, a.to_base58());
        assert_eq!(got.tax_class, "TaxAuthority");
        assert_eq!(got.attributes_hash, format!("0x{}", hex::encode([2u8; 32])));
        assert_eq!(got.status, "Active");

        assert!(srv.tax_get_issuer(Address::new([0xCC; 20]).to_base58()).await.unwrap().is_none());
        // Only the Active issuer.
        assert_eq!(srv.tax_get_active_issuers(None, None).await.unwrap().len(), 1);
        // Class filter + invalid class error.
        assert_eq!(srv.tax_get_issuers_by_class("TaxAuthority".to_string(), None, None).await.unwrap().len(), 1);
        assert_eq!(srv.tax_get_issuers_by_class("AuditorCpa".to_string(), None, None).await.unwrap().len(), 0);
        assert!(srv.tax_get_issuers_by_class("Bogus".to_string(), None, None).await.is_err());
    }

    #[tokio::test]
    async fn policy_reads() {
        let (srv, db, _dir) = server();
        seed(&db, Address::new([0xA1; 20]), Address::new([0xB2; 20]));

        let id_hex = format!("0x{}", hex::encode([7u8; 32]));
        let got = srv.tax_get_policy(id_hex.clone()).await.unwrap().unwrap();
        assert_eq!(got.policy_id, id_hex);
        assert_eq!(got.template, "Filed");
        assert_eq!(got.issuer_requirements.quorum, "Any");
        assert_eq!(got.creator, Address::new([9u8; 20]).to_base58());

        assert!(srv.tax_get_policy(format!("0x{}", hex::encode([0u8; 32]))).await.unwrap().is_none());
        assert_eq!(srv.tax_list_policies(None, None).await.unwrap().len(), 1);
    }
}

#[cfg(test)]
mod equity_rpc_tests {
    //! Issue #26: Equity registry read RPCs over a real RpcServer (entities,
    //! share classes, controller config only — no holder/ownership data).
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::equity::{
        ControllerModel, EntityProfile, EntityStatus, EquityControllerConfig, EquityToken, OrgType,
        ShareClassType, TokenStatus,
    };
    use sumchain_primitives::Address;
    use sumchain_state::MempoolConfig;
    use sumchain_storage::{EntityProfileStore, EquityControllerStore, EquityTokenStore};
    use tempfile::TempDir;

    fn server() -> (RpcServer, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1u128)]),
            ChainParams::default(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(8);
        let srv = RpcServer::new(db.clone(), state, mempool, engine, tx_sender, Arc::new(|| 0usize));
        (srv, db, dir)
    }

    fn seed(db: &Arc<Database>, ctrl: Address) {
        let es = EntityProfileStore::new(db);
        es.put(&EntityProfile {
            subject_id: [0xE1; 32],
            org_type: OrgType::Corporation,
            name_commitment: [1u8; 32],
            jurisdiction: Some("US-DE".to_string()),
            registration_commitment: None,
            controller_model: ControllerModel::SingleSigner,
            controllers: vec![ctrl],
            multisig_threshold: None,
            services: vec![],
            metadata_hash: [2u8; 32],
            created_at: 100,
            updated_at: 100,
            status: EntityStatus::Active,
        })
        .unwrap();

        let ts = EquityTokenStore::new(db);
        ts.put(&EquityToken {
            issuer_subject: [0xE1; 32],
            class_id: [0xA1; 32],
            share_class_type: ShareClassType::Common,
            name: "Common".to_string(),
            symbol: "CMN".to_string(),
            authorized_shares: 1_000_000,
            issued_shares: 250_000,
            votes_per_share: 1,
            economic_rights_hash: [3u8; 32],
            liquidation_preference_hash: None,
            dividend_policy_hash: None,
            conversion_rules_hash: None,
            controller: Address::new([9u8; 20]),
            par_value: Some(1),
            created_at: 200,
            updated_at: 200,
            status: TokenStatus::Active,
        })
        .unwrap();

        let cs = EquityControllerStore::new(db);
        cs.put(
            &[0xA1; 32],
            &EquityControllerConfig {
                address: Address::new([7u8; 20]),
                whitelist_enabled: true,
                trading_windows: vec![],
                transfer_limit: 0,
                governance_policy_id: [4u8; 32],
                paused: false,
            },
        )
        .unwrap();
    }

    #[tokio::test]
    async fn entity_reads() {
        let (srv, db, _dir) = server();
        let ctrl = Address::new([0xC1; 20]);
        seed(&db, ctrl);
        let id = format!("0x{}", hex::encode([0xE1; 32]));

        let got = srv.equity_get_entity(id.clone()).await.unwrap().unwrap();
        assert_eq!(got.subject_id, id);
        assert_eq!(got.org_type, "Corporation");
        assert_eq!(got.name_commitment, format!("0x{}", hex::encode([1u8; 32])));
        assert_eq!(got.controllers, vec![ctrl.to_base58()]);

        assert!(srv.equity_get_entity(format!("0x{}", hex::encode([0u8; 32]))).await.unwrap().is_none());
        assert_eq!(srv.equity_get_active_entities().await.unwrap().len(), 1);
        assert_eq!(srv.equity_get_entities_by_org_type("Corporation".to_string()).await.unwrap().len(), 1);
        assert_eq!(srv.equity_get_entities_by_org_type("LLC".to_string()).await.unwrap().len(), 0);
        assert!(srv.equity_get_entities_by_org_type("Bogus".to_string()).await.is_err());
        assert_eq!(srv.equity_get_entities_by_controller(ctrl.to_base58()).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn share_class_reads_exclude_issued_shares() {
        let (srv, db, _dir) = server();
        seed(&db, Address::new([0xC1; 20]));
        let cid = format!("0x{}", hex::encode([0xA1; 32]));

        let got = srv.equity_get_share_class(cid.clone()).await.unwrap().unwrap();
        assert_eq!(got.class_id, cid);
        assert_eq!(got.symbol, "CMN");
        assert_eq!(got.share_class_type, "Common");
        assert_eq!(got.authorized_shares, "1000000");
        // issued_shares must NOT be present: serialize to JSON and assert absence.
        let json = serde_json::to_string(&got).unwrap();
        assert!(!json.contains("issued_shares"), "issued_shares must not be exposed");
        assert!(json.contains("authorized_shares"));

        assert!(srv.equity_get_share_class(format!("0x{}", hex::encode([0u8; 32]))).await.unwrap().is_none());
        assert_eq!(srv.equity_get_active_share_classes().await.unwrap().len(), 1);
        assert_eq!(
            srv.equity_get_share_classes_by_issuer(format!("0x{}", hex::encode([0xE1; 32]))).await.unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn controller_config_read() {
        let (srv, db, _dir) = server();
        seed(&db, Address::new([0xC1; 20]));
        let cid = format!("0x{}", hex::encode([0xA1; 32]));

        let got = srv.equity_get_controller_config(cid).await.unwrap().unwrap();
        assert!(got.whitelist_enabled);
        assert_eq!(got.governance_policy_id, format!("0x{}", hex::encode([4u8; 32])));
        assert!(srv.equity_get_controller_config(format!("0x{}", hex::encode([0u8; 32]))).await.unwrap().is_none());
    }
}

#[cfg(test)]
mod agreement_rpc_tests {
    //! Issue #26: Agreement executor-link read RPCs over a real RpcServer.
    //! Executor links only — no commitments/parties/signatures/etc.
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::agreement::{ExecutorLink, ExecutorState};
    use sumchain_primitives::Address;
    use sumchain_state::MempoolConfig;
    use sumchain_storage::ExecutorLinkStore;
    use tempfile::TempDir;

    fn server() -> (RpcServer, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1u128)]),
            ChainParams::default(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(8);
        let srv = RpcServer::new(db.clone(), state, mempool, engine, tx_sender, Arc::new(|| 0usize));
        (srv, db, dir)
    }

    fn seed(db: &Arc<Database>, exec: Address) {
        let store = ExecutorLinkStore::new(db);
        store
            .put(&ExecutorLink {
                link_id: [0x01; 32],
                agreement_id: [0xA1; 32],
                executor_contract: exec,
                executor_interface_id: [1u8; 32],
                terms_commitment: [2u8; 32],
                activation_policy_id: [3u8; 32],
                state: ExecutorState::Active,
                created_at: 100,
                updated_at: 100,
                created_at_height: 5,
                activation_proof_id: None,
            })
            .unwrap();
    }

    #[tokio::test]
    async fn executor_link_reads() {
        let (srv, db, _dir) = server();
        let exec = Address::new([0xE1; 20]);
        seed(&db, exec);
        let lid = format!("0x{}", hex::encode([0x01; 32]));
        let aid = format!("0x{}", hex::encode([0xA1; 32]));

        let got = srv.agreement_get_executor_link(lid.clone()).await.unwrap().unwrap();
        assert_eq!(got.link_id, lid);
        assert_eq!(got.agreement_id, aid);
        assert_eq!(got.executor_contract, exec.to_base58());
        assert_eq!(got.state, "Active");
        assert_eq!(got.activation_proof_id, None);

        // Excluded/deferred fields must never appear in the serialized DTO.
        let json = serde_json::to_string(&got).unwrap();
        for banned in ["parties", "attachments", "hint_uri", "signed", "payload_hash", "encryption"] {
            assert!(!json.contains(banned), "ExecutorLinkInfo leaked banned field: {}", banned);
        }

        assert!(srv.agreement_get_executor_link(format!("0x{}", hex::encode([0u8; 32]))).await.unwrap().is_none());
        assert_eq!(srv.agreement_get_executor_links_by_agreement(aid, None, None).await.unwrap().len(), 1);
        assert_eq!(srv.agreement_get_executor_links_by_executor(exec.to_base58(), None, None).await.unwrap().len(), 1);
        assert_eq!(srv.agreement_get_active_executor_links(None, None).await.unwrap().len(), 1);
    }
}

#[cfg(test)]
mod property_rpc_tests {
    //! Issue #26: Property asset-anchor read RPCs over a real RpcServer.
    //! Asset anchors only — no title/encumbrance/coverage/claim/proof/event
    //! reads, no party identities, no public_reference, no off-chain content.
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::property::{AssetAnchor, AssetStatus, AssetType, PropertyIssuerClass};
    use sumchain_primitives::Address;
    use sumchain_state::MempoolConfig;
    use sumchain_storage::AssetStore;
    use tempfile::TempDir;

    fn server() -> (RpcServer, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1u128)]),
            ChainParams::default(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(8);
        let srv = RpcServer::new(db.clone(), state, mempool, engine, tx_sender, Arc::new(|| 0usize));
        (srv, db, dir)
    }

    fn asset(asset_id: [u8; 32], jurisdiction: &str, issuer: Address, status: AssetStatus) -> AssetAnchor {
        AssetAnchor {
            asset_id,
            asset_commitment: [2u8; 32],
            asset_type: AssetType::SingleFamilyResidence,
            jurisdiction_code: jurisdiction.to_string(),
            // opt-in real-world identifier — must NOT surface in the DTO
            public_reference: Some("APN-1234-567-890".to_string()),
            policy_id: [3u8; 32],
            issuer_class: PropertyIssuerClass::LandRegistry,
            issuer_address: issuer,
            status,
            created_at: 1000,
            updated_at: 1100,
            anchored_at_height: 5,
            related_assets: vec![[0xAB; 32]],
            attachments: vec![],
        }
    }

    #[tokio::test]
    async fn asset_anchor_reads() {
        let (srv, db, _dir) = server();
        let store = AssetStore::new(&db);
        let issuer = Address::new([0xE1; 20]);
        store.put(&asset([0x01; 32], "US-CA-LA", issuer, AssetStatus::Active)).unwrap();
        store.put(&asset([0x02; 32], "US-CA-LA", issuer, AssetStatus::Deregistered)).unwrap();
        store.put(&asset([0x03; 32], "US-NY-NY", issuer, AssetStatus::Active)).unwrap();

        let aid = format!("0x{}", hex::encode([0x01; 32]));
        let got = srv.property_get_asset(aid.clone()).await.unwrap().unwrap();
        assert_eq!(got.asset_id, aid);
        assert_eq!(got.asset_type, "SingleFamilyResidence");
        assert_eq!(got.jurisdiction_code, "US-CA-LA");
        assert_eq!(got.issuer_class, "LandRegistry");
        assert_eq!(got.issuer_address, issuer.to_base58());
        assert_eq!(got.status, "Active");
        assert_eq!(got.anchored_at_height, 5);
        assert_eq!(got.related_assets, vec![format!("0x{}", hex::encode([0xAB; 32]))]);

        // Excluded/deferred fields must never appear in the serialized DTO.
        let json = serde_json::to_string(&got).unwrap();
        for banned in [
            "public_reference", "attachments", "hint_uri", "encryption", "grantor",
            "grantee", "holder", "obligor", "insured", "claimant", "premium", "loss_amount", "proof",
        ] {
            assert!(!json.contains(banned), "AssetInfo leaked banned field: {}", banned);
        }

        assert!(srv.property_get_asset(format!("0x{}", hex::encode([0u8; 32]))).await.unwrap().is_none());
        // list_active excludes the Deregistered asset
        assert_eq!(srv.property_get_active_assets(None, None).await.unwrap().len(), 2);
        assert_eq!(srv.property_get_assets_by_jurisdiction("US-CA-LA".to_string(), None, None).await.unwrap().len(), 2);
        assert_eq!(srv.property_get_assets_by_jurisdiction("US-NY-NY".to_string(), None, None).await.unwrap().len(), 1);
        assert_eq!(srv.property_get_assets_by_jurisdiction("US-TX-AU".to_string(), None, None).await.unwrap().len(), 0);
    }
}

#[cfg(test)]
mod finance_rpc_tests {
    //! Issue #26: Finance issuer-registry read RPCs over a real RpcServer.
    //! Institution issuer profiles only — no address proofs, bank-standing,
    //! KYC attestations, proofs, events, or any subject/holder data.
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::finance::{FinanceIssuerClass, FinanceIssuerProfile, FinanceIssuerStatus};
    use sumchain_primitives::Address;
    use sumchain_state::MempoolConfig;
    use sumchain_storage::FinanceIssuerStore;
    use tempfile::TempDir;

    fn server() -> (RpcServer, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1u128)]),
            ChainParams::default(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(8);
        let srv = RpcServer::new(db.clone(), state, mempool, engine, tx_sender, Arc::new(|| 0usize));
        (srv, db, dir)
    }

    fn issuer(addr: Address, jurisdiction: &str, status: FinanceIssuerStatus) -> FinanceIssuerProfile {
        FinanceIssuerProfile {
            issuer_address: addr,
            issuer_class: FinanceIssuerClass::RegulatedBank,
            issuer_commitment: [2u8; 32],
            jurisdiction_code: jurisdiction.to_string(),
            policy_id: [3u8; 32],
            status,
            registered_at_height: 5,
            created_at: 1000,
            updated_at: 1100,
        }
    }

    #[tokio::test]
    async fn finance_issuer_reads() {
        let (srv, db, _dir) = server();
        let store = FinanceIssuerStore::new(&db);
        let a = Address::new([0xA1; 20]);
        let b = Address::new([0xB2; 20]);
        let c = Address::new([0xC3; 20]);
        store.put(&issuer(a, "US", FinanceIssuerStatus::Active)).unwrap();
        store.put(&issuer(b, "US", FinanceIssuerStatus::Revoked)).unwrap();
        store.put(&issuer(c, "GB", FinanceIssuerStatus::Active)).unwrap();

        let got = srv.finance_get_issuer(a.to_base58()).await.unwrap().unwrap();
        assert_eq!(got.issuer_address, a.to_base58());
        assert_eq!(got.issuer_class, "RegulatedBank");
        assert_eq!(got.issuer_commitment, format!("0x{}", hex::encode([2u8; 32])));
        assert_eq!(got.jurisdiction_code, "US");
        assert_eq!(got.status, "Active");
        assert_eq!(got.registered_at_height, 5);

        // Excluded sensitive surfaces must never appear in the serialized DTO.
        let json = serde_json::to_string(&got).unwrap();
        for banned in [
            "subject", "holder", "account", "balance", "bracket", "kyc", "aml",
            "identity", "tenure", "address_commitment", "postal", "proof",
        ] {
            assert!(!json.contains(banned), "FinanceIssuerInfo leaked banned field: {}", banned);
        }

        // unknown address -> None
        assert!(srv.finance_get_issuer(Address::new([0u8; 20]).to_base58()).await.unwrap().is_none());
        // list_active excludes the Revoked issuer
        assert_eq!(srv.finance_get_active_issuers(None, None).await.unwrap().len(), 2);
        assert_eq!(srv.finance_get_issuers_by_jurisdiction("US".to_string(), None, None).await.unwrap().len(), 2);
        assert_eq!(srv.finance_get_issuers_by_jurisdiction("GB".to_string(), None, None).await.unwrap().len(), 1);
        assert_eq!(srv.finance_get_issuers_by_jurisdiction("FR".to_string(), None, None).await.unwrap().len(), 0);
    }
}

#[cfg(test)]
mod legal_rpc_tests {
    //! Issue #26: Legal case-anchor read RPCs over a real RpcServer.
    //! Case/docket anchors only — no case_type/public_reference/related_cases,
    //! no process events/orders/benefits/proofs/parties. Sealed cases are
    //! never returned.
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::legal::{CaseAnchor, CaseStatus, CaseType, LegalIssuerClass};
    use sumchain_primitives::Address;
    use sumchain_state::MempoolConfig;
    use sumchain_storage::CaseStore;
    use tempfile::TempDir;

    fn server() -> (RpcServer, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1u128)]),
            ChainParams::default(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(8);
        let srv = RpcServer::new(db.clone(), state, mempool, engine, tx_sender, Arc::new(|| 0usize));
        (srv, db, dir)
    }

    fn case(case_id: [u8; 32], jurisdiction: &str, status: CaseStatus, related: Vec<[u8; 32]>) -> CaseAnchor {
        CaseAnchor {
            case_id,
            case_commitment: [2u8; 32],
            jurisdiction_code: jurisdiction.to_string(),
            // stigmatizing category + docket ref — must NOT surface in the DTO
            case_type: Some(CaseType::Criminal),
            public_reference: Some("2024-CR-12345".to_string()),
            policy_id: [3u8; 32],
            issuer_class: LegalIssuerClass::CourtSystem,
            issuer_address: Address::new([0xE1; 20]),
            status,
            created_at: 1000,
            updated_at: 1100,
            anchored_at_height: 5,
            related_cases: related,
        }
    }

    #[tokio::test]
    async fn case_anchor_reads_exclude_sealed_and_sensitive_fields() {
        let (srv, db, _dir) = server();
        let store = CaseStore::new(&db);
        // Active case in US-NY with a populated related_cases link.
        let linked = [0xCC; 32];
        store.put(&case([0x01; 32], "US-NY", CaseStatus::Active, vec![linked])).unwrap();
        store.put(&case([0x02; 32], "US-NY", CaseStatus::Filed, vec![])).unwrap();
        store.put(&case([0x03; 32], "US-NY", CaseStatus::Closed, vec![])).unwrap();
        store.put(&case([0x04; 32], "US-NY", CaseStatus::Sealed, vec![])).unwrap();
        store.put(&case([0x05; 32], "US-CA", CaseStatus::Active, vec![])).unwrap();

        let aid = format!("0x{}", hex::encode([0x01; 32]));
        let got = srv.legal_get_case(aid.clone()).await.unwrap().unwrap();
        assert_eq!(got.case_id, aid);
        assert_eq!(got.case_commitment, format!("0x{}", hex::encode([2u8; 32])));
        assert_eq!(got.jurisdiction_code, "US-NY");
        assert_eq!(got.issuer_class, "CourtSystem");
        assert_eq!(got.issuer_address, Address::new([0xE1; 20]).to_base58());
        assert_eq!(got.status, "Active");
        assert_eq!(got.anchored_at_height, 5);

        // Omitted/excluded fields must never appear in the serialized DTO —
        // including the populated related_cases link id.
        let json = serde_json::to_string(&got).unwrap();
        let linked_hex = hex::encode(linked);
        for banned in [
            "case_type", "Criminal", "public_reference", "2024-CR", "related_cases",
            linked_hex.as_str(), "parties", "party", "attachments", "hint_uri",
            "order", "benefit", "subject", "nullifier", "proof", "event",
        ] {
            assert!(!json.contains(banned), "CaseInfo leaked banned field: {}", banned);
        }

        // Sealed case must be reported as not found by get.
        assert!(srv.legal_get_case(format!("0x{}", hex::encode([0x04; 32]))).await.unwrap().is_none());
        // Unknown id -> None.
        assert!(srv.legal_get_case(format!("0x{}", hex::encode([0u8; 32]))).await.unwrap().is_none());

        // Active list = open (Filed/Active), excludes Sealed and Closed.
        let active = srv.legal_get_active_cases().await.unwrap();
        assert_eq!(active.len(), 3); // 0x01 Active, 0x02 Filed, 0x05 Active
        assert!(active.iter().all(|c| c.status == "Active" || c.status == "Filed"));

        // Jurisdiction list excludes the Sealed case (0x04).
        let ny = srv.legal_get_cases_by_jurisdiction("US-NY".to_string()).await.unwrap();
        assert_eq!(ny.len(), 3); // 0x01, 0x02, 0x03 (Closed retained); 0x04 Sealed excluded
        assert!(ny.iter().all(|c| c.status != "Sealed"));
        assert_eq!(srv.legal_get_cases_by_jurisdiction("US-CA".to_string()).await.unwrap().len(), 1);
        assert_eq!(srv.legal_get_cases_by_jurisdiction("US-TX".to_string()).await.unwrap().len(), 0);
    }
}

#[cfg(test)]
mod healthcare_rpc_tests {
    //! Issue #41: Healthcare institutional-only provider read RPCs over a real
    //! RpcServer. Organizational providers only (explicit allowlist); no
    //! individual clinicians, memberships, consents, prescriptions, proofs,
    //! events, or member/patient/subject data; no by-network query.
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::healthcare::{
        HealthcareIssuerClass, ProviderProfile, ProviderStatus, ProviderType,
    };
    use sumchain_primitives::Address;
    use sumchain_state::MempoolConfig;
    use sumchain_storage::ProviderStore;
    use tempfile::TempDir;

    fn server() -> (RpcServer, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1u128)]),
            ChainParams::default(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(8);
        let srv = RpcServer::new(db.clone(), state, mempool, engine, tx_sender, Arc::new(|| 0usize));
        (srv, db, dir)
    }

    fn provider(id: u8, ptype: ProviderType, status: ProviderStatus) -> ProviderProfile {
        ProviderProfile {
            provider_id: [id; 32],
            provider_commitment: [2u8; 32],
            provider_type: ptype,
            jurisdiction_code: "US-CA".to_string(),
            // individual-identifier field — must never surface in the DTO
            public_reference: Some("NPI-1234".to_string()),
            specialties_commitment: Some([3u8; 32]),
            credentials_commitment: Some([4u8; 32]),
            policy_id: [5u8; 32],
            issuer_class: HealthcareIssuerClass::AccreditationBody,
            issuer_address: Address::new([0xE1; 20]),
            status,
            created_at: 1000,
            updated_at: 1100,
            registered_at_height: 5,
            network_affiliations: vec![[0xAB; 32]],
            attachments: vec![],
        }
    }

    const ALLOWLIST: [ProviderType; 5] = [
        ProviderType::Hospital,
        ProviderType::HealthInsurer,
        ProviderType::Clinic,
        ProviderType::Pharmacy,
        ProviderType::Laboratory,
    ];

    // Representative non-allowlisted types: individual clinicians, org/plan
    // types outside the allowlist, a membership org, and Other.
    const EXCLUDED: [ProviderType; 10] = [
        ProviderType::Physician,
        ProviderType::Specialist,
        ProviderType::MentalHealthProvider,
        ProviderType::Dentist,
        ProviderType::Chiropractor,
        ProviderType::Telemedicine,
        ProviderType::Medicare,
        ProviderType::NursingFacility,
        ProviderType::GymFitness,
        ProviderType::Other,
    ];

    #[tokio::test]
    async fn allowlisted_institutions_returned() {
        let (srv, db, _dir) = server();
        let store = ProviderStore::new(&db);
        for (i, t) in ALLOWLIST.iter().enumerate() {
            store.put(&provider(i as u8 + 1, *t, ProviderStatus::Active)).unwrap();
        }
        // each allowlisted type is returned by get and present in the active list
        for i in 0..ALLOWLIST.len() {
            let pid = format!("0x{}", hex::encode([i as u8 + 1; 32]));
            assert!(srv.healthcare_get_institutional_provider(pid).await.unwrap().is_some());
        }
        assert_eq!(srv.healthcare_get_active_institutional_providers(None, None).await.unwrap().len(), 5);
    }

    #[tokio::test]
    async fn non_allowlisted_types_excluded() {
        let (srv, db, _dir) = server();
        let store = ProviderStore::new(&db);
        for (i, t) in EXCLUDED.iter().enumerate() {
            store.put(&provider(i as u8 + 1, *t, ProviderStatus::Active)).unwrap();
        }
        // get returns None for every excluded type; active list is empty
        for i in 0..EXCLUDED.len() {
            let pid = format!("0x{}", hex::encode([i as u8 + 1; 32]));
            assert!(
                srv.healthcare_get_institutional_provider(pid).await.unwrap().is_none(),
                "excluded provider type leaked via get: {:?}", EXCLUDED[i]
            );
        }
        assert_eq!(srv.healthcare_get_active_institutional_providers(None, None).await.unwrap().len(), 0);
    }

    #[tokio::test]
    async fn active_list_excludes_inactive_but_get_is_status_agnostic() {
        let (srv, db, _dir) = server();
        let store = ProviderStore::new(&db);
        // allowlisted but Suspended: absent from active list, still gettable by id
        store.put(&provider(1, ProviderType::Hospital, ProviderStatus::Suspended)).unwrap();
        store.put(&provider(2, ProviderType::Pharmacy, ProviderStatus::Active)).unwrap();

        assert_eq!(srv.healthcare_get_active_institutional_providers(None, None).await.unwrap().len(), 1);

        let suspended = srv
            .healthcare_get_institutional_provider(format!("0x{}", hex::encode([1u8; 32])))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(suspended.status, "Suspended");
        assert_eq!(suspended.jurisdiction_code, "US-CA");
        assert_eq!(suspended.issuer_class, "AccreditationBody");
        assert_eq!(suspended.issuer_address, Address::new([0xE1; 20]).to_base58());
        assert_eq!(suspended.registered_at_height, 5);

        // Omitted/excluded fields must never appear in the serialized DTO.
        let json = serde_json::to_string(&suspended).unwrap();
        let net_hex = hex::encode([0xAB; 32]);
        for banned in [
            "provider_type", "Hospital", "public_reference", "NPI-1234", "attachments",
            "network_affiliations", net_hex.as_str(), "member", "patient", "subject",
            "nullifier", "consent", "prescription", "medication", "proof", "event",
        ] {
            assert!(!json.contains(banned), "HealthcareProviderInfo leaked banned field: {}", banned);
        }
    }
}

#[cfg(test)]
mod governance_rpc_tests {
    //! Issue #50 Phase 4: governance builders (unsigned tx, no keys) + reads
    //! over a real RpcServer. Governance stays dormant; reads are gate-agnostic.
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::governance::{
        ExecutionKind, ExternalRef, GovAsset, GovAssetKind, GovAssetStatus, GovProposal,
        GovProposalClass, GovProposalStatus, GovVote, GovernanceParams, VoteChoice, WeightRule,
    };
    use sumchain_primitives::{Address, TransactionV2, TxPayload};
    use sumchain_state::MempoolConfig;
    use sumchain_storage::GovStore;
    use tempfile::TempDir;

    const TOKEN: [u8; 32] = [0x7A; 32];

    fn gov_params() -> GovernanceParams {
        GovernanceParams {
            validator_authority_threshold_bps: 6_667,
            quorum_bps: 2_000,
            pass_threshold_bps: 5_000,
            voting_period_blocks: 100,
            max_snapshot_holders: 64,
            proposal_bond: 0,
            treasury: None,
            min_koppa_for_eligibility: 0,
        }
    }

    fn server(governance: Option<GovernanceParams>) -> (RpcServer, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let mut params = ChainParams::with_v2_enabled();
        params.governance_enabled_from_height = Some(0);
        params.governance = governance;
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1u128)]),
            params.clone(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(8);
        let srv = RpcServer::new(db.clone(), state, mempool, engine, tx_sender, Arc::new(|| 0usize))
            .with_chain_params(params);
        (srv, db, dir)
    }

    fn proposal(id: u8, status: GovProposalStatus) -> GovProposal {
        GovProposal {
            id: [id; 32],
            proposer: Address::new([0xA1; 20]),
            class: GovProposalClass::RoutineProcess,
            execution_kind: ExecutionKind::RecordOnly,
            external_ref: ExternalRef { url: "https://x/pr/1".into(), content_hash: [0xAB; 32] },
            asset: GovAssetKind::Src20Token(TOKEN),
            voting_start_height: 5,
            status,
            created_at: 1000,
            created_at_height: 5,
            expires_at: 1000,
            bond: 0,
            bond_state: sumchain_primitives::governance::BondState::Escrowed,
            treasury_beneficiary: None,
            treasury_amount: None,
        }
    }

    #[tokio::test]
    async fn builder_create_proposal_decodes_and_carries_no_key() {
        let (srv, _db, _dir) = server(Some(gov_params()));
        let from = Address::new([0x11; 20]);
        let resp = srv
            .gov_build_create_proposal(GovBuildCreateProposalRequest {
                from: from.to_base58(),
                token_id: format!("0x{}", hex::encode(TOKEN)),
                class: "RoutineProcess".into(),
                execution_kind: "RecordOnly".into(),
                external_ref_url: "https://x/pr/1".into(),
                external_ref_content_hash: format!("0x{}", hex::encode([0xAB; 32])),
                treasury_beneficiary: None,
                treasury_amount: None,
                fee: None,
            })
            .await
            .unwrap();
        assert_eq!(resp.from, from.to_base58());
        assert_eq!(resp.nonce, 0);
        assert_eq!(resp.chain_id, 1);
        assert_eq!(resp.fee, GOV_DEFAULT_FEE);
        assert!(resp.proposal_id.is_none(), "no build-time proposal id in v1");

        // The response carries no key material; decode the unsigned tx.
        let bytes = hex::decode(resp.unsigned_tx.strip_prefix("0x").unwrap()).unwrap();
        let tx: TransactionV2 = bincode::deserialize(&bytes).unwrap();
        assert_eq!(tx.nonce, 0);
        assert_eq!(tx.chain_id, 1);
        match tx.payload {
            TxPayload::Governance(g) => {
                assert_eq!(g.operation, sumchain_primitives::governance::GovernanceOperation::CreateProposal);
                let req: sumchain_primitives::governance::CreateProposalRequest =
                    bincode::deserialize(&g.data).unwrap();
                assert_eq!(req.asset, GovAssetKind::Src20Token(TOKEN));
                assert_eq!(req.class, GovProposalClass::RoutineProcess);
            }
            other => panic!("expected Governance payload, got {:?}", other),
        }
        // Signing hash present; serialized DTO exposes no private-key field.
        assert!(resp.signing_hash.starts_with("0x"));
        assert!(!serde_json::to_string(&resp).unwrap().contains("private"));
    }

    #[tokio::test]
    async fn builders_cast_vote_and_execute_encode_ops_and_fee_override() {
        let (srv, _db, _dir) = server(Some(gov_params()));
        let from = Address::new([0x11; 20]);
        let pid = format!("0x{}", hex::encode([1u8; 32]));

        let vote = srv
            .gov_build_cast_vote(GovBuildCastVoteRequest { from: from.to_base58(), proposal_id: pid.clone(), choice: "Yes".into(), fee: Some(42) })
            .await
            .unwrap();
        assert_eq!(vote.fee, 42, "fee override");
        let tx: TransactionV2 = bincode::deserialize(&hex::decode(vote.unsigned_tx.strip_prefix("0x").unwrap()).unwrap()).unwrap();
        assert!(matches!(tx.payload, TxPayload::Governance(g) if g.operation == sumchain_primitives::governance::GovernanceOperation::CastVote));

        let exec = srv
            .gov_build_execute_proposal(GovBuildExecuteProposalRequest { from: from.to_base58(), proposal_id: pid, fee: None })
            .await
            .unwrap();
        let tx: TransactionV2 = bincode::deserialize(&hex::decode(exec.unsigned_tx.strip_prefix("0x").unwrap()).unwrap()).unwrap();
        assert!(matches!(tx.payload, TxPayload::Governance(g) if g.operation == sumchain_primitives::governance::GovernanceOperation::ExecuteProposal));

        // Invalid enum inputs are rejected.
        assert!(srv.gov_build_cast_vote(GovBuildCastVoteRequest { from: from.to_base58(), proposal_id: format!("0x{}", hex::encode([1u8;32])), choice: "Maybe".into(), fee: None }).await.is_err());
    }

    #[tokio::test]
    async fn reads_map_proposals_and_active_filter() {
        let (srv, db, _dir) = server(Some(gov_params()));
        let store = GovStore::new(&db);
        store.put_proposal(&proposal(1, GovProposalStatus::Voting)).unwrap();
        store.put_proposal(&proposal(2, GovProposalStatus::Recorded)).unwrap();

        let one = srv.gov_get_proposal(format!("0x{}", hex::encode([1u8; 32]))).await.unwrap().unwrap();
        assert_eq!(one.status, "Voting");
        assert_eq!(one.asset_token_id, format!("0x{}", hex::encode(TOKEN)));
        assert!(srv.gov_get_proposal(format!("0x{}", hex::encode([9u8; 32]))).await.unwrap().is_none());
        assert_eq!(srv.gov_list_proposals().await.unwrap().len(), 2);
        assert_eq!(srv.gov_list_active_proposals().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn tally_with_params_computes_quorum_and_pass() {
        let (srv, db, _dir) = server(Some(gov_params()));
        let store = GovStore::new(&db);
        let pid = [1u8; 32];
        store.put_proposal(&proposal(1, GovProposalStatus::Voting)).unwrap();
        // snapshot total 1000; A=600 votes Yes, B=400 no vote.
        let a = Address::new([0xA1; 20]);
        let b = Address::new([0xB2; 20]);
        store.put_snapshot(&pid, &a, 600).unwrap();
        store.put_snapshot(&pid, &b, 400).unwrap();
        store.put_vote(&GovVote { proposal_id: pid, voter: a, weight: 600, choice: VoteChoice::Yes, cast_at_height: 6 }).unwrap();

        let t = srv.gov_get_tally(format!("0x{}", hex::encode(pid))).await.unwrap().unwrap();
        assert_eq!(t.snapshot_total, "1000");
        assert_eq!(t.yes, "600");
        assert_eq!(t.participation, "600");
        assert_eq!(t.quorum_met, Some(true)); // 600/1000 = 60% >= 20%
        assert_eq!(t.passed, Some(true));     // 600/600 = 100% >= 50%
        assert_eq!(t.projected_status, "Passed");
    }

    #[tokio::test]
    async fn tally_without_params_is_counts_only() {
        let (srv, db, _dir) = server(None); // governance params absent
        let store = GovStore::new(&db);
        let pid = [1u8; 32];
        store.put_proposal(&proposal(1, GovProposalStatus::Voting)).unwrap();
        store.put_snapshot(&pid, &Address::new([0xA1; 20]), 100).unwrap();

        let t = srv.gov_get_tally(format!("0x{}", hex::encode(pid))).await.unwrap().unwrap();
        assert_eq!(t.quorum_met, None);
        assert_eq!(t.passed, None);
        assert_eq!(t.projected_status, "CountsOnly");
    }

    #[tokio::test]
    async fn vote_and_voting_power_and_assets() {
        let (srv, db, _dir) = server(Some(gov_params()));
        let store = GovStore::new(&db);
        let pid = [1u8; 32];
        let voter = Address::new([0x11; 20]);
        store.put_vote(&GovVote { proposal_id: pid, voter, weight: 250, choice: VoteChoice::Yes, cast_at_height: 6 }).unwrap();
        store.put_snapshot(&pid, &voter, 250).unwrap();
        store.put_asset(&GovAsset { asset: GovAssetKind::Src20Token(TOKEN), create_threshold: 10, vote_weight_rule: WeightRule::Linear, status: GovAssetStatus::Enabled, effective_height: 0 }).unwrap();

        let v = srv.gov_get_vote(format!("0x{}", hex::encode(pid)), voter.to_base58()).await.unwrap().unwrap();
        assert_eq!(v.weight, "250");
        assert_eq!(v.choice, "Yes");
        let vp = srv.gov_get_voting_power(format!("0x{}", hex::encode(pid)), voter.to_base58()).await.unwrap().unwrap();
        assert_eq!(vp.weight, "250");
        // Missing rows → None.
        assert!(srv.gov_get_vote(format!("0x{}", hex::encode(pid)), Address::new([0x99; 20]).to_base58()).await.unwrap().is_none());
        assert!(srv.gov_get_voting_power(format!("0x{}", hex::encode(pid)), Address::new([0x99; 20]).to_base58()).await.unwrap().is_none());

        let assets = srv.gov_list_eligible_assets().await.unwrap();
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0].token_id, format!("0x{}", hex::encode(TOKEN)));
        assert_eq!(assets[0].status, "Enabled");
    }

    #[tokio::test]
    async fn dormant_reads_are_empty_and_safe() {
        let (srv, _db, _dir) = server(None); // no params, empty store
        assert!(srv.gov_list_proposals().await.unwrap().is_empty());
        assert!(srv.gov_list_active_proposals().await.unwrap().is_empty());
        assert!(srv.gov_list_eligible_assets().await.unwrap().is_empty());
        assert!(srv.gov_get_proposal(format!("0x{}", hex::encode([1u8; 32]))).await.unwrap().is_none());
        assert!(srv.gov_get_tally(format!("0x{}", hex::encode([1u8; 32]))).await.unwrap().is_none());
    }

    // ── Governance v2 reads/builders (#91 native, #92 equity) ────────────────

    #[tokio::test]
    async fn v2_builders_are_no_key_and_decode() {
        let (srv, _db, _dir) = server(Some(gov_params()));
        let from = Address::new([0x11; 20]);

        // Register-qualifying-asset builder decodes to the right op, no keys.
        let r = srv.gov_build_register_qualifying_asset(GovBuildRegisterQualifyingAssetRequest {
            from: from.to_base58(), token_id: format!("0x{}", hex::encode(TOKEN)), min_balance: 50,
            effective_height: 0, approvals: vec![], fee: None,
        }).await.unwrap();
        let tx: TransactionV2 = bincode::deserialize(&hex::decode(r.unsigned_tx.strip_prefix("0x").unwrap()).unwrap()).unwrap();
        match tx.payload {
            TxPayload::Governance(g) => assert_eq!(g.operation, sumchain_primitives::governance::GovernanceOperation::RegisterQualifyingAsset),
            _ => panic!("wrong payload"),
        }

        // Cast-equity-vote builder carries all data fields (no signing keys).
        let r = srv.gov_build_cast_equity_vote(GovBuildCastEquityVoteRequest {
            from: from.to_base58(), proposal_id: format!("0x{}", hex::encode([1u8; 32])),
            holder_commitment: format!("0x{}", hex::encode([2u8; 32])), shares: 10,
            merkle_path: vec![format!("0x{}", hex::encode([3u8; 32]))],
            controller_pubkey: format!("0x{}", hex::encode([4u8; 32])),
            controller_sig: format!("0x{}", hex::encode([5u8; 64])), choice: "Yes".into(), fee: None,
        }).await.unwrap();
        let tx: TransactionV2 = bincode::deserialize(&hex::decode(r.unsigned_tx.strip_prefix("0x").unwrap()).unwrap()).unwrap();
        match tx.payload {
            TxPayload::Governance(g) => {
                assert_eq!(g.operation, sumchain_primitives::governance::GovernanceOperation::CastEquityVote);
                let req: sumchain_primitives::governance::CastEquityVoteRequest = bincode::deserialize(&g.data).unwrap();
                assert_eq!(req.shares, 10);
                assert_eq!(req.holder_commitment, [2u8; 32]);
            }
            _ => panic!("wrong payload"),
        }
    }

    #[tokio::test]
    async fn v2_reads_native_eligibility_and_qualifying_and_equity_no_holder_table() {
        let (srv, db, _dir) = server(Some(gov_params()));
        let store = GovStore::new(&db);

        // Native eligibility: snapshot weight>0 → true.
        let pid = [7u8; 32];
        let addr = Address::new([0x11; 20]);
        store.put_snapshot(&pid, &addr, 1).unwrap();
        assert!(srv.gov_get_native_eligibility(format!("0x{}", hex::encode(pid)), addr.to_base58()).await.unwrap());
        assert!(!srv.gov_get_native_eligibility(format!("0x{}", hex::encode(pid)), Address::new([0x99; 20]).to_base58()).await.unwrap());

        // Qualifying registry read.
        store.put_qualifying_asset(&sumchain_storage::QualifyingAsset { token_id: [1; 32], min_balance: 10, effective_height: 0 }).unwrap();
        let qa = srv.gov_list_qualifying_assets().await.unwrap();
        assert_eq!(qa.len(), 1);
        assert_eq!(qa[0].min_balance, "10");

        // Equity-class voting read exposes ONLY root/params — never a holder table.
        let class_id = [0xEC; 32];
        let equity = sumchain_storage::EquityStore::new(&db);
        equity.tokens().put(&sumchain_primitives::equity::EquityToken {
            issuer_subject: [1u8; 32], class_id, share_class_type: sumchain_primitives::equity::ShareClassType::Common,
            name: "C".into(), symbol: "C".into(), authorized_shares: 100, issued_shares: 30, votes_per_share: 2,
            economic_rights_hash: [7u8; 32], liquidation_preference_hash: None, dividend_policy_hash: None,
            conversion_rules_hash: None, controller: Address::new([0xC0; 20]), par_value: None, created_at: 0,
            updated_at: 0, status: sumchain_primitives::equity::TokenStatus::Active,
        }).unwrap();
        equity.balances().set_balance(&class_id, &[0x11; 32], 30).unwrap();
        let info = srv.gov_get_equity_class_voting(format!("0x{}", hex::encode(class_id))).await.unwrap().unwrap();
        assert_eq!(info.votes_per_share, 2);
        assert!(info.voting);
        // Privacy guard: the serialized response exposes NO holder→balance table
        // (only the aggregate chain-derived root + params). `votes_per_share` /
        // `balances_root` are aggregates, not per-holder rows, so the guard
        // targets holder-row terms.
        let json = serde_json::to_string(&info).unwrap();
        for banned in ["holder", "commitment", "holders"] {
            assert!(!json.contains(banned), "equity voting read must not expose '{}': {}", banned, json);
        }
        // No per-holder balance array (the aggregate `balances_root` is allowed).
        assert!(!json.contains("\"balances\""), "no holder balances array: {}", json);
        // Absent class → None.
        assert!(srv.gov_get_equity_class_voting(format!("0x{}", hex::encode([0xAA; 32]))).await.unwrap().is_none());
    }
}

#[cfg(test)]
mod tx_semantics_tests {
    //! Coverage for read-time transaction semantic labels (`tx_semantics`) and
    //! the token-scoped `token_getMinters` handler (issue #64). Both are derived
    //! from already-public data; nothing here persists or infers beyond the
    //! payload / token config.
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::governance::{GovernanceOperation, GovernanceTxData};
    use sumchain_primitives::inference_attestation::{
        InferenceAttestationDigest, InferenceAttestationTxData,
    };
    use sumchain_primitives::storage_metadata::{
        StorageMetadataOperationV2, StorageMetadataV2TxData,
    };
    use sumchain_primitives::{
        Address, Hash, NftOperation, NftTxData, SignedTransaction, TokenOperation, TokenTxData,
        Transaction, TransactionV2, TxPayload,
    };
    use sumchain_state::MempoolConfig;
    use sumchain_storage::Src20TokenData;
    use tempfile::TempDir;

    fn v2(payload: TxPayload) -> SignedTransaction {
        let tx = TransactionV2 {
            chain_id: 1,
            from: Address::new([1u8; 20]),
            fee: 1000,
            nonce: 0,
            payload,
        };
        SignedTransaction::new_v2(tx, [0u8; 64], [0u8; 32])
    }

    #[test]
    fn legacy_transfer_is_native() {
        let tx = SignedTransaction::new(
            Transaction {
                chain_id: 1,
                from: Address::new([1u8; 20]),
                to: Address::new([2u8; 20]),
                amount: 5,
                fee: 1000,
                nonce: 0,
            },
            [0u8; 64],
            [0u8; 32],
        );
        let (t, a, r, k) = RpcServer::tx_semantics(&tx);
        assert_eq!(t, "Transfer");
        assert_eq!(a, None);
        assert_eq!(r, None);
        assert_eq!(k.as_deref(), Some("native"));
    }

    #[test]
    fn v2_transfer_is_native() {
        let tx = v2(TxPayload::Transfer { to: Address::new([2u8; 20]), amount: 7 });
        let (t, a, _r, k) = RpcServer::tx_semantics(&tx);
        assert_eq!(t, "Transfer");
        assert_eq!(a, None);
        assert_eq!(k.as_deref(), Some("native"));
    }

    #[test]
    fn token_mint_action_and_asset() {
        let tx = v2(TxPayload::Token(TokenTxData {
            token_id: [9u8; 32],
            operation: TokenOperation::Mint,
            data: vec![],
        }));
        let (t, a, r, k) = RpcServer::tx_semantics(&tx);
        assert_eq!(t, "Token");
        assert_eq!(a.as_deref(), Some("Mint"));
        assert_eq!(r.as_deref(), Some("09".repeat(32).as_str()));
        assert_eq!(k.as_deref(), Some("src20"));
    }

    #[test]
    fn token_create_zero_id_has_no_asset_ref() {
        let tx = v2(TxPayload::Token(TokenTxData {
            token_id: [0u8; 32],
            operation: TokenOperation::Create,
            data: vec![],
        }));
        let (_t, a, r, _k) = RpcServer::tx_semantics(&tx);
        assert_eq!(a.as_deref(), Some("Create"));
        assert_eq!(r, None);
    }

    #[test]
    fn nft_asset_ref_is_collection() {
        let tx = v2(TxPayload::Nft(NftTxData {
            collection_id: [7u8; 32],
            token_id: 3,
            operation: NftOperation::Mint,
            data: vec![],
        }));
        let (t, a, r, k) = RpcServer::tx_semantics(&tx);
        assert_eq!(t, "Nft");
        assert_eq!(a.as_deref(), Some("Mint"));
        assert_eq!(r.as_deref(), Some("07".repeat(32).as_str()));
        assert_eq!(k.as_deref(), Some("nft"));
    }

    #[test]
    fn storage_v2_reassign_action() {
        let tx = v2(TxPayload::StorageMetadataV2(StorageMetadataV2TxData {
            operation: StorageMetadataOperationV2::ReassignChunksV2 { merkle_root: Hash::hash(b"f") },
        }));
        let (t, a, r, k) = RpcServer::tx_semantics(&tx);
        assert_eq!(t, "StorageMetadataV2");
        assert_eq!(a.as_deref(), Some("ReassignChunksV2"));
        assert_eq!(r, None);
        assert_eq!(k, None);
    }

    #[test]
    fn governance_castvote_action() {
        let tx = v2(TxPayload::Governance(GovernanceTxData {
            operation: GovernanceOperation::CastVote,
            data: vec![],
        }));
        let (t, a, _r, _k) = RpcServer::tx_semantics(&tx);
        assert_eq!(t, "Governance");
        assert_eq!(a.as_deref(), Some("CastVote"));
    }

    #[test]
    fn inference_attestation_has_no_action() {
        let digest = InferenceAttestationDigest {
            session_id: "s".into(),
            model_hash: [0u8; 32],
            manifest_root: [0u8; 32],
            response_hash: [0u8; 32],
            proof_root: [0u8; 32],
        };
        let tx = v2(TxPayload::InferenceAttestation(InferenceAttestationTxData {
            digest,
            verifier_signature: [0u8; 64],
        }));
        let (t, a, r, k) = RpcServer::tx_semantics(&tx);
        assert_eq!(t, "InferenceAttestation");
        assert_eq!(a, None);
        assert_eq!(r, None);
        assert_eq!(k, None);
    }

    fn server() -> (RpcServer, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1_000_000u128)]),
            ChainParams::with_v2_enabled(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator))
                .unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(64);
        let srv = RpcServer::new(db.clone(), state, mempool, engine, tx_sender, Arc::new(|| 0usize));
        (srv, db, dir)
    }

    fn put_token(db: &Arc<Database>, id: [u8; 32], owner: Address, minters: Vec<Address>) {
        let data = Src20TokenData {
            name: "T".into(),
            symbol: "T".into(),
            decimals: 9,
            owner,
            total_supply: 0,
            max_supply: 0,
            mintable: true,
            burnable: false,
            pausable: false,
            paused: false,
            minters,
            created_at: 0,
            created_at_block: 0,
        };
        TokenStore::new(db).put_token(&id, &data).unwrap();
    }

    #[tokio::test]
    async fn minters_owner_and_explicit_then_removed_reflects_live() {
        let (srv, db, _dir) = server();
        let owner = Address::new([3u8; 20]);
        let minter = Address::new([4u8; 20]);
        let id = [1u8; 32];
        put_token(&db, id, owner, vec![minter]);
        let hex_id = format!("0x{}", hex::encode(id));

        let info = srv.token_get_minters(hex_id.clone()).await.unwrap().unwrap();
        assert_eq!(info.owner, owner.to_base58());
        assert_eq!(info.minters, vec![minter.to_base58()]);

        // Minter removed → read reflects current config immediately (no staleness).
        put_token(&db, id, owner, vec![]);
        let info2 = srv.token_get_minters(hex_id).await.unwrap().unwrap();
        assert_eq!(info2.owner, owner.to_base58());
        assert!(info2.minters.is_empty());
    }

    #[tokio::test]
    async fn minters_absent_token_is_none() {
        let (srv, _db, _dir) = server();
        let hex_id = format!("0x{}", hex::encode([9u8; 32]));
        assert!(srv.token_get_minters(hex_id).await.unwrap().is_none());
    }
}

#[cfg(test)]
mod family_builder_tests {
    //! Issue #89: no-key unsigned-tx family builders (token / nft / staking /
    //! nodeRegistry). Each test builds a couple of representative ops, decodes the
    //! `unsigned_tx`, and asserts the payload round-trips to the exact op with the
    //! right fields; the signing hash matches; invalid inputs are rejected. No
    //! keys, no signing, no execution here — pure assembly.
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::{Address, TransactionV2, TxPayload};
    use sumchain_state::MempoolConfig;
    use tempfile::TempDir;

    fn server() -> (RpcServer, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1_000_000u128)]),
            ChainParams::with_v2_enabled(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(64);
        let srv = RpcServer::new(db.clone(), state, mempool, engine, tx_sender, Arc::new(|| 0usize));
        (srv, db, dir)
    }

    fn decode(unsigned_tx: &str) -> TransactionV2 {
        let bytes = hex::decode(unsigned_tx.trim_start_matches("0x")).unwrap();
        TransactionV2::from_bytes(&bytes).unwrap()
    }

    #[tokio::test]
    async fn token_build_transaction_roundtrips() {
        use crate::types::{TokenBuildOp, TokenBuildRequest};
        use sumchain_primitives::token_ops::{CreateTokenData, TokenMintData};
        use sumchain_primitives::transaction::TokenOperation;

        let (srv, _db, _dir) = server();
        let owner = KeyPair::generate();
        let to = KeyPair::generate();

        // Create: token_id omitted -> zero id.
        let resp = srv
            .token_build_transaction(TokenBuildRequest {
                from: owner.address().to_base58(),
                fee: Some(1234),
                nonce: Some(7),
                chain_id: Some(1),
                token_id: None,
                op: TokenBuildOp::Create {
                    name: "Foo".into(),
                    symbol: "FOO".into(),
                    decimals: 6,
                    initial_supply: 1000,
                    max_supply: 5000,
                    mintable: true,
                    burnable: false,
                    pausable: true,
                },
            })
            .await
            .unwrap();
        assert_eq!(resp.from, owner.address().to_base58());
        assert_eq!(resp.fee, 1234);
        assert_eq!(resp.nonce, 7);
        let tx = decode(&resp.unsigned_tx);
        assert_eq!(tx.from, owner.address());
        assert_eq!(
            resp.signing_hash,
            format!("0x{}", hex::encode(tx.signing_hash().as_bytes()))
        );
        match tx.payload {
            TxPayload::Token(d) => {
                assert_eq!(d.token_id, [0u8; 32]);
                assert_eq!(d.operation, TokenOperation::Create);
                let c: CreateTokenData = bincode::deserialize(&d.data).unwrap();
                assert_eq!(c.name, "Foo");
                assert_eq!(c.symbol, "FOO");
                assert_eq!(c.decimals, 6);
                assert_eq!(c.initial_supply, 1000);
                assert_eq!(c.max_supply, 5000);
                assert!(c.mintable && c.pausable && !c.burnable);
            }
            other => panic!("wrong payload: {:?}", other),
        }

        // Mint: token_id hex provided, nonce/chain_id fetched from state.
        let token_id = [0xABu8; 32];
        let resp = srv
            .token_build_transaction(TokenBuildRequest {
                from: owner.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                token_id: Some(format!("0x{}", hex::encode(token_id))),
                op: TokenBuildOp::Mint { to: to.address().to_base58(), amount: 42 },
            })
            .await
            .unwrap();
        assert_eq!(resp.chain_id, 1);
        assert_eq!(resp.nonce, 0);
        let tx = decode(&resp.unsigned_tx);
        match tx.payload {
            TxPayload::Token(d) => {
                assert_eq!(d.token_id, token_id);
                assert_eq!(d.operation, TokenOperation::Mint);
                let m: TokenMintData = bincode::deserialize(&d.data).unwrap();
                assert_eq!(m.to, to.address());
                assert_eq!(m.amount, 42);
            }
            other => panic!("wrong payload: {:?}", other),
        }

        // Pause: empty data.
        let resp = srv
            .token_build_transaction(TokenBuildRequest {
                from: owner.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                token_id: Some(format!("0x{}", hex::encode(token_id))),
                op: TokenBuildOp::Pause,
            })
            .await
            .unwrap();
        match decode(&resp.unsigned_tx).payload {
            TxPayload::Token(d) => {
                assert_eq!(d.operation, TokenOperation::Pause);
                assert!(d.data.is_empty());
            }
            other => panic!("wrong payload: {:?}", other),
        }

        // Invalid recipient address -> Err.
        assert!(srv
            .token_build_transaction(TokenBuildRequest {
                from: owner.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                token_id: None,
                op: TokenBuildOp::Mint { to: "not-an-address".into(), amount: 1 },
            })
            .await
            .is_err());
    }

    #[tokio::test]
    async fn nft_build_transaction_roundtrips() {
        use crate::types::{NftBuildOp, NftBuildRequest, NftCollectionConfigInput};
        use sumchain_nft::ops::{CreateCollectionData, NftMintData};
        use sumchain_primitives::transaction::NftOperation;

        let (srv, _db, _dir) = server();
        let owner = KeyPair::generate();
        let recip = KeyPair::generate();
        let collection_id = [0x11u8; 32];

        // CreateCollection.
        let resp = srv
            .nft_build_transaction(NftBuildRequest {
                from: owner.address().to_base58(),
                fee: Some(9),
                nonce: None,
                chain_id: None,
                collection_id: format!("0x{}", hex::encode(collection_id)),
                token_id: 0,
                op: NftBuildOp::CreateCollection {
                    name: "Art".into(),
                    symbol: "ART".into(),
                    description: "desc".into(),
                    config: NftCollectionConfigInput {
                        max_supply: 100,
                        transferable: true,
                        burnable: false,
                        metadata_updatable: true,
                        owner_only_minting: false,
                        royalty_bps: 250,
                        royalty_recipient: recip.address().to_base58(),
                    },
                    base_uri: Some("ipfs://x".into()),
                },
            })
            .await
            .unwrap();
        let tx = decode(&resp.unsigned_tx);
        assert_eq!(tx.from, owner.address());
        assert_eq!(
            resp.signing_hash,
            format!("0x{}", hex::encode(tx.signing_hash().as_bytes()))
        );
        match tx.payload {
            TxPayload::Nft(d) => {
                assert_eq!(d.collection_id, collection_id);
                assert_eq!(d.operation, NftOperation::CreateCollection);
                let c: CreateCollectionData = bincode::deserialize(&d.data).unwrap();
                assert_eq!(c.name, "Art");
                assert_eq!(c.config.royalty_bps, 250);
                assert_eq!(c.config.royalty_recipient, recip.address());
                assert_eq!(c.base_uri.as_deref(), Some("ipfs://x"));
            }
            other => panic!("wrong payload: {:?}", other),
        }

        // Mint with hex metadata + token_id echoed through.
        let resp = srv
            .nft_build_transaction(NftBuildRequest {
                from: owner.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                collection_id: format!("0x{}", hex::encode(collection_id)),
                token_id: 5,
                op: NftBuildOp::Mint {
                    to: recip.address().to_base58(),
                    metadata: "0xdeadbeef".into(),
                    uri_type: "onchain".into(),
                    uri_value: None,
                },
            })
            .await
            .unwrap();
        match decode(&resp.unsigned_tx).payload {
            TxPayload::Nft(d) => {
                assert_eq!(d.token_id, 5);
                assert_eq!(d.operation, NftOperation::Mint);
                let m: NftMintData = bincode::deserialize(&d.data).unwrap();
                assert_eq!(m.to, recip.address());
                assert_eq!(m.metadata, vec![0xde, 0xad, 0xbe, 0xef]);
                assert_eq!(m.uri_type, "onchain");
            }
            other => panic!("wrong payload: {:?}", other),
        }

        // UpdateMetadata carries raw bytes directly (not a struct).
        let resp = srv
            .nft_build_transaction(NftBuildRequest {
                from: owner.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                collection_id: format!("0x{}", hex::encode(collection_id)),
                token_id: 5,
                op: NftBuildOp::UpdateMetadata { metadata: "0x0102".into() },
            })
            .await
            .unwrap();
        match decode(&resp.unsigned_tx).payload {
            TxPayload::Nft(d) => {
                assert_eq!(d.operation, NftOperation::UpdateMetadata);
                assert_eq!(d.data, vec![0x01, 0x02]);
            }
            other => panic!("wrong payload: {:?}", other),
        }

        // Invalid collection id hex -> Err.
        assert!(srv
            .nft_build_transaction(NftBuildRequest {
                from: owner.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                collection_id: "zz".into(),
                token_id: 0,
                op: NftBuildOp::Burn,
            })
            .await
            .is_err());
    }

    #[tokio::test]
    async fn staking_build_transaction_roundtrips() {
        use crate::types::{StakingBuildOp, StakingBuildRequest};
        use sumchain_primitives::staking::{
            CreateValidatorData, DelegateData, EvidenceType, StakingOperation, SubmitEvidenceData,
        };

        let (srv, _db, _dir) = server();
        let from = KeyPair::generate();
        let val = KeyPair::generate();
        let val_pubkey = *val.public_key().as_bytes();

        // CreateValidator with hex metadata.
        let resp = srv
            .staking_build_transaction(StakingBuildRequest {
                from: from.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                op: StakingBuildOp::CreateValidator {
                    stake: 1_000,
                    commission_bps: 500,
                    metadata: "0xcafe".into(),
                },
            })
            .await
            .unwrap();
        let tx = decode(&resp.unsigned_tx);
        assert_eq!(tx.from, from.address());
        assert_eq!(
            resp.signing_hash,
            format!("0x{}", hex::encode(tx.signing_hash().as_bytes()))
        );
        match tx.payload {
            TxPayload::Staking(d) => {
                assert_eq!(d.operation, StakingOperation::CreateValidator);
                let c: CreateValidatorData = bincode::deserialize(&d.data).unwrap();
                assert_eq!(c.stake, 1_000);
                assert_eq!(c.commission_bps, 500);
                assert_eq!(c.metadata, vec![0xca, 0xfe]);
            }
            other => panic!("wrong payload: {:?}", other),
        }

        // Delegate: validator pubkey hex.
        let resp = srv
            .staking_build_transaction(StakingBuildRequest {
                from: from.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                op: StakingBuildOp::Delegate {
                    validator_pubkey: format!("0x{}", hex::encode(val_pubkey)),
                    amount: 77,
                },
            })
            .await
            .unwrap();
        match decode(&resp.unsigned_tx).payload {
            TxPayload::Staking(d) => {
                assert_eq!(d.operation, StakingOperation::Delegate);
                let dd: DelegateData = bincode::deserialize(&d.data).unwrap();
                assert_eq!(dd.validator_pubkey, val_pubkey);
                assert_eq!(dd.amount, 77);
            }
            other => panic!("wrong payload: {:?}", other),
        }

        // Unjail: no data.
        let resp = srv
            .staking_build_transaction(StakingBuildRequest {
                from: from.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                op: StakingBuildOp::Unjail,
            })
            .await
            .unwrap();
        match decode(&resp.unsigned_tx).payload {
            TxPayload::Staking(d) => {
                assert_eq!(d.operation, StakingOperation::Unjail);
                assert!(d.data.is_empty());
            }
            other => panic!("wrong payload: {:?}", other),
        }

        // SubmitEvidence (downtime) -> wrapped SubmitEvidenceData with type tag.
        let resp = srv
            .staking_build_transaction(StakingBuildRequest {
                from: from.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                op: StakingBuildOp::SubmitDowntimeEvidence {
                    validator_pubkey: format!("0x{}", hex::encode(val_pubkey)),
                    start_height: 1,
                    end_height: 9,
                    missed_blocks: 8,
                    submitted_at: 10,
                },
            })
            .await
            .unwrap();
        match decode(&resp.unsigned_tx).payload {
            TxPayload::Staking(d) => {
                assert_eq!(d.operation, StakingOperation::SubmitEvidence);
                let ev: SubmitEvidenceData = bincode::deserialize(&d.data).unwrap();
                assert_eq!(ev.evidence_type, EvidenceType::Downtime);
                assert!(!ev.evidence.is_empty());
            }
            other => panic!("wrong payload: {:?}", other),
        }

        // Invalid pubkey (wrong length) -> Err.
        assert!(srv
            .staking_build_transaction(StakingBuildRequest {
                from: from.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                op: StakingBuildOp::Delegate { validator_pubkey: "0x1234".into(), amount: 1 },
            })
            .await
            .is_err());
    }

    #[tokio::test]
    async fn node_registry_build_transaction_roundtrips() {
        use crate::types::{NodeRegistryBuildOp, NodeRegistryBuildRequest};
        use sumchain_primitives::node_registry::{
            NodeRegistryOperation, NodeRegistryOperationV2, NodeRole,
        };

        let (srv, _db, _dir) = server();
        let from = KeyPair::generate();

        // Register (archive_node role).
        let resp = srv
            .node_registry_build_transaction(NodeRegistryBuildRequest {
                from: from.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                op: NodeRegistryBuildOp::Register { role: "archive_node".into(), stake: 500 },
            })
            .await
            .unwrap();
        let tx = decode(&resp.unsigned_tx);
        assert_eq!(tx.from, from.address());
        assert_eq!(
            resp.signing_hash,
            format!("0x{}", hex::encode(tx.signing_hash().as_bytes()))
        );
        match tx.payload {
            TxPayload::NodeRegistry(d) => match d.operation {
                NodeRegistryOperation::Register { role, stake } => {
                    assert_eq!(role, NodeRole::ArchiveNode);
                    assert_eq!(stake, 500);
                }
                other => panic!("wrong op: {:?}", other),
            },
            other => panic!("wrong payload: {:?}", other),
        }

        // RegisterEncryptionKey routes to the V2 payload.
        let enc_key = [0x22u8; 32];
        let resp = srv
            .node_registry_build_transaction(NodeRegistryBuildRequest {
                from: from.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                op: NodeRegistryBuildOp::RegisterEncryptionKey {
                    encryption_pubkey: format!("0x{}", hex::encode(enc_key)),
                },
            })
            .await
            .unwrap();
        match decode(&resp.unsigned_tx).payload {
            TxPayload::NodeRegistryV2(d) => match d.operation {
                NodeRegistryOperationV2::RegisterEncryptionKey { encryption_pubkey } => {
                    assert_eq!(encryption_pubkey, enc_key);
                }
            },
            other => panic!("wrong payload: {:?}", other),
        }

        // Invalid role -> Err.
        assert!(srv
            .node_registry_build_transaction(NodeRegistryBuildRequest {
                from: from.address().to_base58(),
                fee: None,
                nonce: None,
                chain_id: None,
                op: NodeRegistryBuildOp::Register { role: "wizard".into(), stake: 1 },
            })
            .await
            .is_err());

        // Invalid from address -> Err.
        assert!(srv
            .node_registry_build_transaction(NodeRegistryBuildRequest {
                from: "not-an-address".into(),
                fee: None,
                nonce: None,
                chain_id: None,
                op: NodeRegistryBuildOp::WithdrawUnbonded,
            })
            .await
            .is_err());
    }
}

#[cfg(test)]
mod address_label_tests {
    //! Issue #64: `sum_resolveAddressLabels` — public, point-lookup registry
    //! label resolution. Seeds address-keyed registries directly and asserts the
    //! resolved labels, deterministic primary, empty/null fallback, and that no
    //! private/holder data is serialized.
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::docclass::{DocClassIssuer, DocClassIssuerStatus, DocClassIssuerType};
    use sumchain_primitives::employment::{EmploymentIssuerClass, EmploymentIssuerProfile, IssuerStatus};
    use sumchain_primitives::tax::{TaxIssuer, TaxIssuerClass, TaxIssuerStatus};
    use sumchain_primitives::Address;
    use sumchain_state::MempoolConfig;
    use tempfile::TempDir;

    fn server() -> (RpcServer, Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1_000_000u128)]),
            ChainParams::with_v2_enabled(),
        );
        let engine = Arc::new(
            PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator)).unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(64);
        let srv = RpcServer::new(db.clone(), state, mempool, engine, tx_sender, Arc::new(|| 0usize));
        (srv, db, dir)
    }

    fn seed_docclass(db: &Arc<Database>, addr: Address, name: &str, status: DocClassIssuerStatus) {
        let issuer = DocClassIssuer {
            address: addr,
            name: name.to_string(),
            issuer_type: DocClassIssuerType::Educational,
            jurisdictions: vec!["US".to_string()],
            authorized_subcodes: vec![],
            keys: vec![],
            registered_at: 1,
            updated_at: 1,
            status,
            stake_amount: 0,
            metadata: None,
        };
        DocClassStore::new(db).issuers().put(&issuer).unwrap();
    }

    fn seed_employment(db: &Arc<Database>, addr: Address, display_name: &str) {
        let issuer = EmploymentIssuerProfile {
            issuer_address: addr,
            issuer_class: EmploymentIssuerClass::PayrollProcessor,
            display_name: display_name.to_string(),
            issuer_commitment: [0u8; 32],
            jurisdiction_code: "US".to_string(),
            policy_id: [0u8; 32],
            status: IssuerStatus::Active,
            registered_at_height: 1,
            created_at: 1,
            updated_at: 1,
        };
        EmploymentIssuerStore::new(db).put(&issuer).unwrap();
    }

    fn seed_tax(db: &Arc<Database>, addr: Address) {
        let issuer = TaxIssuer {
            address: addr,
            tax_class: TaxIssuerClass::TaxAuthority,
            jurisdictions: vec!["US".to_string()],
            attributes_hash: [0u8; 32],
            attributes_schema_hash: [0u8; 32],
            registered_at: 1,
            updated_at: 1,
            status: TaxIssuerStatus::Active,
            expires_at: None,
        };
        sumchain_storage::TaxIssuerStore::new(db).put(&issuer).unwrap();
    }

    #[tokio::test]
    async fn docclass_issuer_resolves_institution_name() {
        let (srv, db, _dir) = server();
        let a = KeyPair::generate().address();
        seed_docclass(&db, a, "SUM Hypothesis Institute", DocClassIssuerStatus::Active);

        let out = srv.sum_resolve_address_labels(a.to_base58()).await.unwrap();
        assert_eq!(out.address, a.to_base58(), "raw address echoed");
        assert_eq!(out.primary_label.as_deref(), Some("SUM Hypothesis Institute"));
        assert_eq!(out.labels.len(), 1);
        assert_eq!(out.labels[0].label, "SUM Hypothesis Institute");
        assert_eq!(out.labels[0].kind, "institution");
        assert_eq!(out.labels[0].source, "DocClassIssuer");
        assert_eq!(out.labels[0].status, "Active");
    }

    #[tokio::test]
    async fn employment_issuer_resolves_display_name() {
        let (srv, db, _dir) = server();
        let a = KeyPair::generate().address();
        seed_employment(&db, a, "Acme Payroll");

        let out = srv.sum_resolve_address_labels(a.to_base58()).await.unwrap();
        assert_eq!(out.primary_label.as_deref(), Some("Acme Payroll"));
        assert_eq!(out.labels[0].kind, "institution");
        assert_eq!(out.labels[0].source, "EmploymentIssuer");
    }

    #[tokio::test]
    async fn unregistered_address_returns_empty_labels_null_primary() {
        let (srv, _db, _dir) = server();
        let a = KeyPair::generate().address();
        let out = srv.sum_resolve_address_labels(a.to_base58()).await.unwrap();
        assert!(out.labels.is_empty(), "no registry ⇒ empty labels");
        assert!(out.primary_label.is_none(), "no registry ⇒ null primary");
        assert_eq!(out.address, a.to_base58(), "raw address still echoed");
    }

    #[tokio::test]
    async fn role_only_source_has_kind_role() {
        let (srv, db, _dir) = server();
        let a = KeyPair::generate().address();
        seed_tax(&db, a);
        let out = srv.sum_resolve_address_labels(a.to_base58()).await.unwrap();
        assert_eq!(out.labels.len(), 1);
        assert_eq!(out.labels[0].kind, "role", "tax issuer is role-only, no fabricated name");
        assert_eq!(out.labels[0].source, "TaxIssuer");
        assert_eq!(out.primary_label.as_deref(), Some(out.labels[0].label.as_str()));
    }

    #[tokio::test]
    async fn multiple_sources_pick_deterministic_institution_primary() {
        let (srv, db, _dir) = server();
        let a = KeyPair::generate().address();
        // Same address registered as both a DocClass institution (name) AND a Tax
        // issuer (role). Primary must be the institution name; source order fixed.
        seed_docclass(&db, a, "Dual Institute", DocClassIssuerStatus::Active);
        seed_tax(&db, a);

        let out = srv.sum_resolve_address_labels(a.to_base58()).await.unwrap();
        assert_eq!(out.labels.len(), 2);
        assert_eq!(out.labels[0].source, "DocClassIssuer", "DocClass sorts first");
        assert_eq!(out.labels[1].source, "TaxIssuer");
        assert_eq!(out.primary_label.as_deref(), Some("Dual Institute"), "institution name beats role");
    }

    #[tokio::test]
    async fn no_private_or_holder_data_serialized() {
        let (srv, db, _dir) = server();
        let a = KeyPair::generate().address();
        seed_docclass(&db, a, "Privacy Institute", DocClassIssuerStatus::Active);
        seed_tax(&db, a);
        let out = srv.sum_resolve_address_labels(a.to_base58()).await.unwrap();
        let json = serde_json::to_string(&out).unwrap();
        // Only the public label surface is serialized.
        for k in ["\"address\"", "\"primary_label\"", "\"labels\"", "\"kind\"", "\"source\"", "\"status\""] {
            assert!(json.contains(k), "missing expected key {k}");
        }
        // No private registry internals leak through.
        for forbidden in ["commitment", "attributes_hash", "policy_id", "jurisdiction", "holder", "stake", "private", "mnemonic", "seed"] {
            assert!(!json.contains(forbidden), "leaked private field: {forbidden}");
        }
    }

    /// #309: the `r0` agent form names the same account as the plain form, and
    /// the answer still prints the plain form.
    #[tokio::test]
    async fn agent_form_resolves_like_the_plain_form_and_is_echoed_plain() {
        let (srv, db, _dir) = server();
        let a = KeyPair::generate().address();
        seed_docclass(&db, a, "Agent Institute", DocClassIssuerStatus::Active);
        let plain = srv.sum_resolve_address_labels(a.to_base58()).await.unwrap();
        for arg in [a.to_raddress(), a.to_hex()] {
            let out = srv.sum_resolve_address_labels(arg.clone()).await.unwrap();
            assert_eq!(out.address, a.to_base58(), "{arg}: echoed in the plain form");
            assert_eq!(
                serde_json::to_value(&out).unwrap(),
                serde_json::to_value(&plain).unwrap(),
                "{arg}"
            );
        }
        // `r0` followed by anything but a plain address is -32602; never read as hex.
        for arg in [format!("r0{}", a.to_hex()), "r0".to_string()] {
            let err = srv.sum_resolve_address_labels(arg.clone()).await.unwrap_err();
            assert_eq!(err.code(), -32602, "{arg}");
        }
    }

    /// #309: `r0` is a text form only. The answer depends on the account and
    /// never on the form: one key gives one answer in every form, and two keys
    /// give two answers whichever forms they are written in.
    #[tokio::test]
    async fn the_answer_follows_the_account_not_the_text_form() {
        let (srv, db, _dir) = server();
        let registered = KeyPair::generate().address();
        let unregistered = KeyPair::generate().address();
        seed_docclass(&db, registered, "Form Institute", DocClassIssuerStatus::Active);
        seed_tax(&db, registered);

        let mut answers = Vec::new();
        for a in [registered, unregistered] {
            let forms = [a.to_base58(), a.to_raddress(), a.to_hex()];
            let first = serde_json::to_value(srv.sum_resolve_address_labels(forms[0].clone()).await.unwrap()).unwrap();
            for arg in &forms[1..] {
                let out = srv.sum_resolve_address_labels(arg.clone()).await.unwrap();
                assert_eq!(serde_json::to_value(&out).unwrap(), first, "{arg}");
            }
            answers.push(first);
        }
        assert_eq!(answers[0]["primary_label"], "Form Institute");
        assert_eq!(answers[0]["labels"].as_array().unwrap().len(), 2);
        assert!(answers[1]["primary_label"].is_null());
        assert!(answers[1]["labels"].as_array().unwrap().is_empty());
        // The agent form of the unregistered key does not borrow the other's labels.
        let crossed = srv.sum_resolve_address_labels(unregistered.to_raddress()).await.unwrap();
        assert_ne!(serde_json::to_value(&crossed).unwrap(), answers[0]);
    }

    /// #309: a method that takes base58 only takes the `r0` form too, and still
    /// refuses hex.
    #[tokio::test]
    async fn base58_only_method_takes_the_agent_form_and_still_refuses_hex() {
        let (srv, db, _dir) = server();
        let a = KeyPair::generate().address();
        seed_employment(&db, a, "Agent Payroll");
        let plain = srv.employment_get_issuer(a.to_base58()).await.unwrap().expect("seeded");
        let agent = srv.employment_get_issuer(a.to_raddress()).await.unwrap().expect("seeded");
        assert_eq!(agent.issuer_address, a.to_base58());
        assert_eq!(
            serde_json::to_value(&agent).unwrap(),
            serde_json::to_value(&plain).unwrap()
        );
        assert_eq!(srv.employment_get_issuer(a.to_hex()).await.unwrap_err().code(), -32602);
    }
}

#[cfg(test)]
mod registry_dry_run_rpc_tests {
    //! Issue #238: `registry_dryRunAdmit` over a real `RpcServer` and RocksDB,
    //! through jsonrpsee's JSON path. The verdict must be exactly the canonical
    //! `dry_run_admit`'s, and a call must leave every byte on disk unchanged.
    use super::*;
    use crate::registry_types::{dry_run_admit, dry_run_response, DryRunContext, RefusalReason};
    use std::collections::{BTreeMap, HashMap};
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_state::MempoolConfig;
    use sumchain_wire::registry_wire::{RegistryRecordV1, RegistryStatus};
    use tempfile::TempDir;

    fn server_over(dir: &TempDir) -> (RpcServer, Arc<Database>, Arc<StateManager>) {
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::from_bytes([7u8; 32]);
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1u128)]),
            ChainParams::default(),
        );
        let engine = Arc::new(
            PoAEngine::new(
                db.clone(),
                state.clone(),
                mempool.clone(),
                &genesis,
                Some(validator),
            )
            .unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(8);
        let srv = RpcServer::new(
            db.clone(),
            state.clone(),
            mempool,
            engine,
            tx_sender,
            Arc::new(|| 0usize),
        );
        (srv, db, state)
    }

    /// A record every rule admits, given the chain height it is evaluated at.
    fn admissible(chain_height: u64) -> RegistryRecordV1 {
        RegistryRecordV1 {
            id: [0x11; 32],
            proof_system_id: 2, // B0-FINAL: Risc0
            audit_commitment: [0xAA; 32],
            source_commitment: [0xBB; 32],
            ceremony_commitment: [0xCC; 32],
            verifier_binary_version: 3,
            activation_height: chain_height + 1,
            status: RegistryStatus::Enabled,
            approval_threshold_bps: 6_667,
        }
    }

    fn hex_of(r: &RegistryRecordV1) -> String {
        format!("0x{}", hex::encode(r.try_encode().unwrap()))
    }

    /// Call the method the way a client does: JSON in, JSON out.
    async fn call_json(srv: RpcServer, params: serde_json::Value) -> serde_json::Value {
        let module = srv.into_rpc();
        let req = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "registry_dryRunAdmit", "params": [params]
        })
        .to_string();
        let (resp, _rx) = module.raw_json_request(&req, 1).await.unwrap();
        serde_json::from_str(resp.get()).unwrap()
    }

    async fn call(
        srv: RpcServer,
        record_hex: &str,
    ) -> crate::registry_types::RegistryDryRunResponse {
        let v = call_json(srv, serde_json::json!({ "record": record_hex })).await;
        assert!(v.get("error").is_none(), "unexpected error: {v}");
        serde_json::from_value(v["result"].clone()).unwrap()
    }

    fn tags(r: &crate::registry_types::RegistryDryRunResponse) -> Vec<&str> {
        r.refusals.iter().map(|x| x.tag()).collect()
    }

    /// Every row in every column family, to prove a call leaves disk unchanged.
    fn snapshot(db: &Database) -> BTreeMap<(&'static str, Vec<u8>), Vec<u8>> {
        let mut out = BTreeMap::new();
        for cf in sumchain_storage::db::ALL_CFS {
            for (k, v) in db.full_iter(cf).unwrap() {
                out.insert((*cf, k.to_vec()), v.to_vec());
            }
        }
        out
    }

    async fn height(dir: &TempDir) -> u64 {
        let (srv, _, _) = server_over(dir);
        call(srv, &hex_of(&admissible(0))).await.evaluated_at_height
    }

    #[tokio::test]
    async fn an_admissible_candidate_is_admitted_and_echoed_without_being_stored() {
        let dir = TempDir::new().unwrap();
        let h = height(&dir).await;
        let r = admissible(h);
        let (srv, _, _) = server_over(&dir);
        let out = call(srv, &hex_of(&r)).await;
        assert!(out.admissible, "{:?}", out.refusals);
        assert!(out.refusals.is_empty());
        assert_eq!(out.admitted_proof_systems, vec![2]);
        let c = out.candidate.expect("decodable candidate is echoed");
        assert_eq!(c.id, format!("0x{}", "11".repeat(32)));
        assert_eq!(
            (c.proof_system_id, c.activation_height, c.status.as_str()),
            (2, h + 1, "enabled")
        );
    }

    #[tokio::test]
    async fn every_typed_refusal_is_returned_as_its_tag_through_json() {
        let dir = TempDir::new().unwrap();
        let h = height(&dir).await;
        let base = admissible(h);
        let cases: Vec<(RegistryRecordV1, &str)> = vec![
            (
                RegistryRecordV1 {
                    proof_system_id: 1,
                    ..base.clone()
                },
                "unknown_proof_system",
            ),
            (
                RegistryRecordV1 {
                    approval_threshold_bps: 10_001,
                    ..base.clone()
                },
                "threshold_out_of_range",
            ),
            (
                RegistryRecordV1 {
                    approval_threshold_bps: 0,
                    ..base.clone()
                },
                "threshold_out_of_range",
            ),
            (
                RegistryRecordV1 {
                    audit_commitment: [0; 32],
                    ..base.clone()
                },
                "commitment_unset",
            ),
            (
                RegistryRecordV1 {
                    source_commitment: [0; 32],
                    ..base.clone()
                },
                "commitment_unset",
            ),
            (
                RegistryRecordV1 {
                    ceremony_commitment: [0; 32],
                    ..base.clone()
                },
                "commitment_unset",
            ),
            (
                RegistryRecordV1 {
                    status: RegistryStatus::Disabled,
                    ..base.clone()
                },
                "not_admissible_status",
            ),
            (
                RegistryRecordV1 {
                    activation_height: h,
                    ..base.clone()
                },
                "activation_height_not_future",
            ),
        ];
        for (r, want) in cases {
            let (srv, _, _) = server_over(&dir);
            let out = call(srv, &hex_of(&r)).await;
            assert!(!out.admissible, "{want}");
            assert_eq!(tags(&out), vec![want], "exactly one, typed reason");
            assert!(
                out.candidate.is_some(),
                "a refused but decodable candidate is still observable"
            );
        }

        // malformed_record, with the decoder's own classification.
        let good = base.try_encode().unwrap();
        let mut bad_tag = good.clone();
        bad_tag[0] ^= 0xFF;
        let mut bad_enum = good.clone();
        let status_at = good.len() - 3; // `status` (u8) precedes the trailing u16 threshold
        assert_eq!(
            bad_enum[status_at], 0,
            "layout assumption: Enabled = 0 at this offset"
        );
        // No third RegistryStatus. The frozen decoder classifies an unknown
        // status byte as `BadValue` (`RegistryStatus::from_u8`); that is the
        // behaviour preserved here, not re-decided.
        bad_enum[status_at] = 2;
        let malformed: Vec<(Vec<u8>, &str)> = vec![
            (bad_tag, "bad_tag"),
            (good[..good.len() - 1].to_vec(), "truncated"),
            ([good.as_slice(), &[0u8][..]].concat(), "trailing_bytes"),
            (bad_enum, "bad_value"),
            (vec![], "truncated"),
        ];
        for (bytes, kind) in malformed {
            let (srv, _, _) = server_over(&dir);
            let out = call(srv, &format!("0x{}", hex::encode(&bytes))).await;
            assert!(!out.admissible);
            assert!(out.candidate.is_none(), "{kind}: nothing decodable to echo");
            match out.refusals.as_slice() {
                [RefusalReason::MalformedRecord { kind: k, .. }] => assert_eq!(k, kind),
                other => panic!("{kind}: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn unknown_proof_systems_and_status_values_are_refused_never_admitted() {
        let dir = TempDir::new().unwrap();
        let h = height(&dir).await;
        for id in [0u16, 1, 3, 99, u16::MAX] {
            let (srv, _, _) = server_over(&dir);
            let out = call(
                srv,
                &hex_of(&RegistryRecordV1 {
                    proof_system_id: id,
                    ..admissible(h)
                }),
            )
            .await;
            assert!(!out.admissible, "proof system {id}");
            assert!(out.refusals.contains(&RefusalReason::UnknownProofSystem {
                proof_system_id: id
            }));
        }
        assert!(RegistryStatus::from_u8(2, "t").is_err(), "no third status");
    }

    #[tokio::test]
    async fn boundary_values() {
        let dir = TempDir::new().unwrap();
        let h = height(&dir).await;
        // The first future height is admitted; the current one is not.
        let (srv, _, _) = server_over(&dir);
        assert!(call(srv, &hex_of(&admissible(h))).await.admissible);
        let (srv, _, _) = server_over(&dir);
        let at = call(
            srv,
            &hex_of(&RegistryRecordV1 {
                activation_height: h,
                ..admissible(h)
            }),
        )
        .await;
        assert_eq!(tags(&at), vec!["activation_height_not_future"]);
        // The basis-point range is inclusive at 10_000.
        for (bps, ok) in [
            // Zero is refused: the canonical validator-quorum rule rejects it.
            (0u16, false),
            (1, true),
            (10_000, true),
            (10_001, false),
            (u16::MAX, false),
        ] {
            let (srv, _, _) = server_over(&dir);
            let out = call(
                srv,
                &hex_of(&RegistryRecordV1 {
                    approval_threshold_bps: bps,
                    ..admissible(h)
                }),
            )
            .await;
            assert_eq!(out.admissible, ok, "bps {bps}");
        }
        // Largest activation height and the extreme ids still evaluate normally.
        let (srv, _, _) = server_over(&dir);
        let r = RegistryRecordV1 {
            activation_height: u64::MAX,
            id: [0xFF; 32],
            ..admissible(h)
        };
        assert!(call(srv, &hex_of(&r)).await.admissible);
    }

    #[tokio::test]
    async fn malformed_requests_are_invalid_params_not_refusals() {
        let dir = TempDir::new().unwrap();
        for bad in ["0xzz", "abc", "0x1"] {
            let (srv, _, _) = server_over(&dir);
            let v = call_json(srv, serde_json::json!({ "record": bad })).await;
            assert_eq!(v["error"]["code"], -32602, "{bad}: {v}");
        }
        // Unknown and missing request fields are rejected rather than ignored.
        for params in [
            serde_json::json!({ "record": "0x00", "chain_height": 5 }),
            serde_json::json!({ "allowed_proof_systems": [1] }),
            serde_json::json!("0x00"),
        ] {
            let (srv, _, _) = server_over(&dir);
            let v = call_json(srv, params.clone()).await;
            assert!(v.get("error").is_some(), "{params}: {v}");
            assert!(v.get("result").is_none());
        }
        // Bare hex without the prefix is accepted.
        let (srv, _, _) = server_over(&dir);
        let bare = hex::encode(admissible(0).try_encode().unwrap());
        assert!(call(srv, &bare).await.candidate.is_some());
    }

    #[tokio::test]
    async fn repeated_calls_agree_with_each_other_and_with_the_canonical_function() {
        let dir = TempDir::new().unwrap();
        let h = height(&dir).await;
        let inputs: Vec<RegistryRecordV1> = vec![
            admissible(h),
            RegistryRecordV1 {
                proof_system_id: 9,
                approval_threshold_bps: u16::MAX,
                audit_commitment: [0; 32],
                status: RegistryStatus::Disabled,
                activation_height: 0,
                ..admissible(h)
            },
        ];
        for r in inputs {
            let bytes = r.try_encode().unwrap();
            let mut seen = Vec::new();
            for _ in 0..3 {
                let (srv, _, _) = server_over(&dir);
                seen.push(call(srv, &hex_of(&r)).await);
            }
            assert!(seen.windows(2).all(|w| w[0] == w[1]), "deterministic");
            assert_eq!(seen[0], dry_run_response(&bytes, h));
            let canonical = dry_run_admit(
                &bytes,
                DryRunContext {
                    chain_height: h,
                    allowed_proof_systems: &[2],
                },
            );
            assert_eq!(
                (seen[0].admissible, &seen[0].refusals),
                (canonical.admissible, &canonical.refusals)
            );
        }
    }

    #[tokio::test]
    async fn a_call_changes_nothing_on_disk_and_a_reopened_node_answers_the_same() {
        let dir = TempDir::new().unwrap();
        let h = height(&dir).await;
        let requests = [
            hex_of(&admissible(h)),
            hex_of(&RegistryRecordV1 {
                approval_threshold_bps: 0,
                ..admissible(h)
            }),
            hex_of(&RegistryRecordV1 {
                proof_system_id: 1,
                ..admissible(h)
            }),
            hex_of(&RegistryRecordV1 {
                status: RegistryStatus::Disabled,
                ..admissible(h)
            }),
            "0x".to_string(),
        ];
        let mut first = Vec::new();
        {
            let (_, db, state) = server_over(&dir);
            // Every server is built BEFORE the snapshot, so only the calls
            // themselves fall between the two snapshots.
            let servers: Vec<RpcServer> = requests
                .iter()
                .map(|_| server_over_shared(&db, &state).0)
                .collect();
            let before = snapshot(&db);
            let root = state.state_root();
            for (srv, req) in servers.into_iter().zip(&requests) {
                first.push(call(srv, req).await);
            }
            assert_eq!(snapshot(&db), before, "no row written, changed or deleted");
            assert_eq!(state.state_root(), root, "state root unchanged");
        }
        // Restart: every handle above dropped; RocksDB reopened from disk.
        for (req, want) in requests.iter().zip(&first) {
            let (srv, _, _) = server_over(&dir);
            assert_eq!(&call(srv, req).await, want);
        }
    }

    /// A second server over the SAME open database, as concurrent requests see it.
    fn server_over_shared(db: &Arc<Database>, state: &Arc<StateManager>) -> (RpcServer, (), ()) {
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::from_bytes([7u8; 32]);
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1u128)]),
            ChainParams::default(),
        );
        let engine = Arc::new(
            PoAEngine::new(
                db.clone(),
                state.clone(),
                mempool.clone(),
                &genesis,
                Some(validator),
            )
            .unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(8);
        (
            RpcServer::new(
                db.clone(),
                state.clone(),
                mempool,
                engine,
                tx_sender,
                Arc::new(|| 0usize),
            ),
            (),
            (),
        )
    }

    #[tokio::test]
    async fn a_refused_candidate_is_observably_different_from_a_disabled_one() {
        let dir = TempDir::new().unwrap();
        let h = height(&dir).await;
        let (srv, _, _) = server_over(&dir);
        let refused = call(
            srv,
            &hex_of(&RegistryRecordV1 {
                proof_system_id: 1,
                ..admissible(h)
            }),
        )
        .await;
        let (srv, _, _) = server_over(&dir);
        let disabled = call(
            srv,
            &hex_of(&RegistryRecordV1 {
                status: RegistryStatus::Disabled,
                ..admissible(h)
            }),
        )
        .await;

        // Both are refused, for different typed reasons, and the record's own
        // status is reported as it is — never rewritten to `disabled`.
        assert_eq!(tags(&refused), vec!["unknown_proof_system"]);
        assert_eq!(refused.candidate.as_ref().unwrap().status, "enabled");
        assert_eq!(tags(&disabled), vec!["not_admissible_status"]);
        assert_eq!(disabled.candidate.as_ref().unwrap().status, "disabled");
        assert_ne!(refused.refusals, disabled.refusals);
    }
}

#[cfg(test)]
mod relay_read_order_tests {
    //! The relay reads the pool before the committed nonce, both for the
    //! sponsor nonce and for a sender's envelope sequence. A block committed
    //! between the two reads (the node writes the block, then removes its
    //! transactions from the pool) is then seen in one of them. The hook in
    //! `relay_read_hook` places such a commit exactly between the reads.
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_primitives::{sponsored_send_v2_signing_preimage, TransactionV2};
    use sumchain_state::MempoolConfig;
    use sumchain_storage::schema::AccountState;
    use sumchain_storage::StateStore;
    use tempfile::TempDir;

    const CHAIN_ID: u64 = 1;

    /// A server whose next block is at or above the accounting gate, so
    /// every pending messaging transaction of the sponsor holds its nonce.
    fn server() -> (RpcServer, Arc<Database>, Arc<Mempool>, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), CHAIN_ID));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            CHAIN_ID,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1_000_000u128)]),
            ChainParams::with_v2_enabled(),
        );
        let engine = Arc::new(
            PoAEngine::new(
                db.clone(),
                state.clone(),
                mempool.clone(),
                &genesis,
                Some(validator),
            )
            .unwrap(),
        );
        let (tx_sender, _rx) = mpsc::channel(64);
        let mut params = ChainParams::with_v2_enabled();
        params.messaging_sponsored_envelope_verification_enabled_from_height = Some(1);
        params.messaging_fee_nonce_accounting_enabled_from_height = Some(1);
        let srv = RpcServer::new(
            db.clone(),
            state,
            mempool.clone(),
            engine,
            tx_sender,
            Arc::new(|| 0usize),
        )
        .with_chain_params(params);
        (srv, db, mempool, dir)
    }

    /// `sponsor`'s relayed `SendMessage` of `envelope` at account nonce `nonce`.
    fn wrapper(sponsor: &KeyPair, nonce: u64, envelope: &SponsoredMessage) -> SignedTransaction {
        let tx = TransactionV2::messaging(
            CHAIN_ID,
            sponsor.address(),
            1_000_000,
            nonce,
            MessagingTxData {
                operation: MessagingOperation::SendMessage,
                data: bincode::serialize(envelope).unwrap(),
            },
        );
        let sig = sumchain_crypto::sign(tx.signing_hash().as_bytes(), sponsor.private_key());
        SignedTransaction::new_v2(tx, *sig.as_bytes(), *sponsor.public_key().as_bytes())
    }

    /// `sender`'s version-2 envelope at `nonce`.
    fn envelope(sender: &KeyPair, nonce: u64) -> SponsoredMessage {
        let mut m = SponsoredMessage {
            message_data: vec![1, 2, 3],
            recipient_hash: [9u8; 32],
            signature: [0u8; 64],
            sender_pubkey: *sender.public_key().as_bytes(),
            nonce,
            expiry: u64::MAX,
            koppa_amount: None,
        };
        let preimage = sponsored_send_v2_signing_preimage(CHAIN_ID, &m);
        m.signature = *sumchain_crypto::sign(&preimage, sender.private_key()).as_bytes();
        m
    }

    /// The sponsor's wrapper at nonce 0 is pending; a block carrying it is
    /// committed between the relay's two reads (the sponsor's nonce becomes 1,
    /// then the wrapper leaves the pool). The relay's next sponsor nonce is 1,
    /// not the nonce the block used.
    #[test]
    fn a_block_committed_between_the_reads_is_seen_by_the_sponsor_nonce() {
        let (srv, db, mempool, _dir) = server();
        let sponsor = KeyPair::from_bytes([0x65; 32]);
        let carried = wrapper(&sponsor, 0, &envelope(&KeyPair::from_bytes([0x64; 32]), 0));
        mempool.add(carried.clone()).unwrap();
        assert_eq!(srv.relay_sponsor_nonce(&sponsor.address(), 1).unwrap(), 1);

        let (db2, mempool2, address) = (db.clone(), mempool.clone(), sponsor.address());
        relay_read_hook::install(move || {
            StateStore::new(&db2)
                .put_account(
                    &address,
                    &AccountState {
                        balance: 1,
                        nonce: 1,
                    },
                )
                .unwrap();
            assert!(mempool2.remove(&carried.hash()).is_some());
        });
        assert_eq!(
            srv.relay_sponsor_nonce(&sponsor.address(), 1).unwrap(),
            1,
            "the nonce the committed block used is not given again"
        );
        assert!(mempool.is_empty(), "the hook ran");
    }

    /// carol's envelope at nonce 0 is pending in another sponsor's wrapper; a
    /// block carrying it is committed between the relay's two reads (carol's
    /// messaging nonce becomes 1, then the wrapper leaves the pool). Her next
    /// envelope nonce is 1, not the one the block used.
    #[test]
    fn a_block_committed_between_the_reads_is_seen_by_the_envelope_sequence() {
        let (srv, db, mempool, _dir) = server();
        let carol = KeyPair::from_bytes([0x64; 32]);
        let carried = wrapper(&KeyPair::from_bytes([0x67; 32]), 0, &envelope(&carol, 0));
        mempool.add(carried.clone()).unwrap();
        let key = *carol.public_key().as_bytes();
        let (committed, held) = srv
            .envelope_sequence(&key, &carol.address(), CHAIN_ID)
            .unwrap();
        assert_eq!(first_free_from(committed, &held), 1);

        let (db2, mempool2, address) = (db.clone(), mempool.clone(), carol.address());
        relay_read_hook::install(move || {
            MessagingStore::new(&db2)
                .set_sender_nonce(&address, 1)
                .unwrap();
            assert!(mempool2.remove(&carried.hash()).is_some());
        });
        let (committed, held) = srv
            .envelope_sequence(&key, &carol.address(), CHAIN_ID)
            .unwrap();
        assert_eq!(
            first_free_from(committed, &held),
            1,
            "the envelope nonce the committed block used is not taken again"
        );
        assert!(mempool.is_empty(), "the hook ran");
    }
}

/// The stages of `messaging_submitSponsored` a unit test can observe: the key
/// load, the signing and the broadcast, recorded per thread (a `#[tokio::test]`
/// runs its handler on its own thread). Compiled only for this crate's unit
/// tests; a release build has no recorder and no call to it.
#[cfg(test)]
mod relay_stages {
    use std::cell::RefCell;

    thread_local! {
        static SEEN: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn record(stage: &'static str) {
        SEEN.with(|s| s.borrow_mut().push(stage));
    }

    /// The stages recorded on this thread since the last call, cleared.
    pub(super) fn take() -> Vec<&'static str> {
        SEEN.with(|s| std::mem::take(&mut *s.borrow_mut()))
    }
}

#[cfg(test)]
mod sponsorship_reporting_tests {
    //! `messaging_getConfig` reports sponsorship as execution applies it, and
    //! the sponsored relay refuses, before loading the sponsor key, signing or
    //! broadcasting, what execution would refuse (one rule:
    //! `sumchain_state::messaging_view::sponsorship_enabled_from_row`). A
    //! storage error reading the flag is an error, never "disabled".
    use super::*;
    use std::collections::HashMap;
    use sumchain_consensus::PoAEngine;
    use sumchain_crypto::KeyPair;
    use sumchain_genesis::{ChainParams, Genesis};
    use sumchain_state::MempoolConfig;
    use sumchain_storage::cf;
    use sumchain_storage::messaging_store::config_keys;
    use tempfile::TempDir;
    use tokio::sync::mpsc::error::TryRecvError;

    /// JSON-RPC codes of `RpcError::TxRejected` and `RpcError::Internal`.
    const TX_REJECTED: i32 = -32002;
    const INTERNAL: i32 = -32603;

    struct Served {
        srv: RpcServer,
        /// The database the RPC server reads.
        db: Arc<Database>,
        mempool: Arc<Mempool>,
        /// The broadcast channel's receiving end: whatever the relay
        /// broadcasts arrives here.
        broadcast: mpsc::Receiver<SignedTransaction>,
        _dirs: Vec<TempDir>,
    }

    /// A server whose RPC reads `rpc_db` (a fresh database when `None`); the
    /// engine and state run over their own fresh database.
    fn serve(rpc_db: Option<(Arc<Database>, TempDir)>) -> Served {
        let dir = TempDir::new().unwrap();
        let chain_db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(chain_db.clone(), 1));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let validator = KeyPair::generate();
        let genesis = Genesis::new(
            1,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1_000_000u128)]),
            ChainParams::with_v2_enabled(),
        );
        let engine = Arc::new(
            PoAEngine::new(
                chain_db.clone(),
                state.clone(),
                mempool.clone(),
                &genesis,
                Some(validator),
            )
            .unwrap(),
        );
        let (db, mut dirs) = match rpc_db {
            Some((db, rpc_dir)) => (db, vec![rpc_dir]),
            None => (chain_db, vec![]),
        };
        dirs.push(dir);
        let (tx_sender, broadcast) = mpsc::channel(64);
        let srv = RpcServer::new(
            db.clone(),
            state,
            mempool.clone(),
            engine,
            tx_sender,
            Arc::new(|| 0usize),
        );
        Served { srv, db, mempool, broadcast, _dirs: dirs }
    }

    fn request() -> SubmitSponsoredMessageRequest {
        let sender = KeyPair::generate();
        SubmitSponsoredMessageRequest {
            message_data: hex::encode([0u8; 8]),
            recipient_hash: hex::encode([1u8; 32]),
            signature: hex::encode([0u8; 64]),
            sender_pubkey: hex::encode(sender.public_key().as_bytes()),
            nonce: 0,
            expiry: u64::MAX,
            koppa_amount: None,
        }
    }

    /// Nothing was signed into the pool or broadcast.
    fn assert_nothing_relayed(s: &mut Served, case: &str) {
        assert!(s.mempool.is_empty(), "{case}: nothing may enter the pool");
        assert!(
            matches!(s.broadcast.try_recv(), Err(TryRecvError::Empty)),
            "{case}: nothing may be broadcast"
        );
    }

    #[tokio::test]
    async fn get_config_reports_sponsorship_as_execution_applies_it() {
        let s = serve(None);
        // Absent: execution reads it as disabled, so the report says disabled.
        assert!(MessagingStore::new(&s.db).sponsorship_enabled_row().unwrap().is_none());
        assert!(!s.srv.messaging_get_config().await.unwrap().sponsorship_enabled);
        // Explicitly enabled, then explicitly disabled.
        MessagingStore::new(&s.db).set_sponsorship_enabled(true).unwrap();
        assert!(s.srv.messaging_get_config().await.unwrap().sponsorship_enabled);
        MessagingStore::new(&s.db).set_sponsorship_enabled(false).unwrap();
        assert!(!s.srv.messaging_get_config().await.unwrap().sponsorship_enabled);
        // A non-zero byte other than 1 reads as enabled, as execution's decoder does.
        s.db.put(cf::MESSAGING_CONFIG, config_keys::SPONSORSHIP_ENABLED, &[2]).unwrap();
        assert!(s.srv.messaging_get_config().await.unwrap().sponsorship_enabled);
    }

    #[tokio::test]
    async fn absent_or_false_is_refused_before_key_load_signing_or_broadcast() {
        let mut s = serve(None);
        for case in ["absent", "explicit false"] {
            if case == "explicit false" {
                MessagingStore::new(&s.db).set_sponsorship_enabled(false).unwrap();
            }
            relay_stages::take();
            let err = s.srv.messaging_submit_sponsored(request()).await.unwrap_err();
            assert_eq!(err.code(), TX_REJECTED, "{case}: {err:?}");
            assert!(
                err.message().contains("sponsorship is disabled"),
                "{case}: expected the sponsorship refusal, got: {}",
                err.message()
            );
            assert_eq!(
                relay_stages::take(),
                Vec::<&str>::new(),
                "{case}: no key load, no signing, no broadcast"
            );
            assert_nothing_relayed(&mut s, case);
        }
    }

    #[tokio::test]
    async fn explicit_true_proceeds_to_the_key_load_as_before() {
        // The request is not a valid envelope, so whatever the key load finds
        // (this test neither sets nor reads SUMAIL_SPONSOR_KEY itself), the
        // relay stops after it and before signing. The full signed and
        // broadcast path with the flag enabled is
        // `tests/sponsored_relay_envelope_form.rs`.
        let mut s = serve(None);
        MessagingStore::new(&s.db).set_sponsorship_enabled(true).unwrap();
        relay_stages::take();
        let err = s.srv.messaging_submit_sponsored(request()).await.unwrap_err();
        assert!(
            !err.message().contains("sponsorship is disabled"),
            "enabled: must not be the sponsorship refusal: {}",
            err.message()
        );
        assert_eq!(
            relay_stages::take(),
            vec!["key_load"],
            "enabled: the relay reached the key load"
        );
        assert_nothing_relayed(&mut s, "enabled, invalid envelope");
    }

    /// A database whose stored sponsorship row cannot be read: the row is
    /// compacted into a table file and the first byte of its key in that
    /// file's data block is flipped, so reading it fails the block checksum,
    /// a real storage error. The file's key range holds only that row, so the
    /// other configuration reads never open it.
    fn database_whose_sponsorship_read_fails() -> (Arc<Database>, TempDir) {
        let dir = TempDir::new().unwrap();
        {
            let db = Database::open_default(dir.path()).unwrap();
            MessagingStore::new(&db).set_sponsorship_enabled(true).unwrap();
            // Compaction flushes the family's memtable into a table file.
            db.compact().unwrap();
        }
        let key = config_keys::SPONSORSHIP_ENABLED;
        let mut corrupted = 0;
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "sst") {
                let mut bytes = std::fs::read(&path).unwrap();
                if let Some(at) = bytes.windows(key.len()).position(|w| w == key) {
                    bytes[at] ^= 0xff;
                    std::fs::write(&path, &bytes).unwrap();
                    corrupted += 1;
                }
            }
        }
        assert!(corrupted >= 1, "the sponsorship row must have reached a table file");
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        (db, dir)
    }

    #[tokio::test]
    async fn a_storage_error_reading_the_flag_is_an_internal_error_not_disabled() {
        let mut s = serve(Some(database_whose_sponsorship_read_fails()));
        // The shared reader propagates the storage error.
        assert!(
            sumchain_state::sponsorship_flag::sponsorship_enabled(&MessagingStore::new(&s.db))
                .is_err(),
            "the reader must return the storage error, not a value"
        );
        // messaging_getConfig: an internal error, not `sponsorship_enabled: false`.
        let err = s.srv.messaging_get_config().await.unwrap_err();
        assert_eq!(err.code(), INTERNAL, "getConfig: {err:?}");
        // The relay: an internal error, not the sponsorship refusal, and
        // nothing loaded, signed or broadcast.
        relay_stages::take();
        let err = s.srv.messaging_submit_sponsored(request()).await.unwrap_err();
        assert_eq!(err.code(), INTERNAL, "relay: {err:?}");
        assert!(
            !err.message().contains("sponsorship is disabled"),
            "relay: a read error must not read as disabled: {}",
            err.message()
        );
        assert_eq!(relay_stages::take(), Vec::<&str>::new(), "relay: stopped at the read");
        assert_nothing_relayed(&mut s, "read error");
    }
}
