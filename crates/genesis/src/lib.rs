//! # SUM Chain Genesis
//!
//! Genesis configuration for initializing a new SUM Chain network.
//! Includes chain parameters, initial validators, and prefunded accounts.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

use sumchain_crypto::{check_validator_key, PublicKey, ValidatorKeyRule};
use sumchain_primitives::{
    Address, Balance, Block, ChainId, GovernanceParams, Hash, StakingParams, Timestamp,
    DEFAULT_DAILY_QUOTA, DEFAULT_MAX_MESSAGE_SIZE, DEFAULT_MIN_TRUST_STAKE,
};
use thiserror::Error;

pub mod compute_pool_retention;
pub mod compute_pool_retention_inputs;
pub mod pool_topology;

/// The most validators a genesis may list (VS-6 option (a), ratified
/// 2026-10-21).
///
/// ConsensusConfigV1 field 0x0003 encodes a u32 count followed by, for each
/// validator, a u32 length and 32 key bytes. Under the 1 MiB field bound,
/// 4 + 36 · 29,127 = 2^20. This is `MAX_ENCODABLE_VALIDATORS` in
/// `sumchain-consensus`'s ConsensusConfig codec, which this crate cannot name;
/// `crates/consensus/tests/genesis_validator_rules.rs` pins the two equal. It
/// is below the 65,535 vote and certificate cap.
pub const MAX_GENESIS_VALIDATORS: usize = 29_127;

/// Planned validator maintenance (#248): the ratified minimum size of the
/// governing validator set below which no maintenance window is admitted or
/// honoured. The one definition: the genesis load rule (L2) and
/// `sumchain_state::validator_maintenance` both read it. Provisional
/// consensus-configuration id 0x2b00.
pub const VALIDATOR_MAINTENANCE_MIN_ACTIVE: u64 = 7;

/// Genesis configuration errors
#[derive(Debug, Error)]
pub enum GenesisError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Invalid validator public key: {0}")]
    InvalidValidator(String),

    #[error("Invalid address: {0}")]
    InvalidAddress(String),

    /// Two allocation keys name the same account. Refused whatever the
    /// spellings and balances: keeping either, or summing them, would be a
    /// choice the genesis author did not write down, and before this refusal
    /// the choice was made by map iteration order (#276).
    #[error(
        "Duplicate genesis allocation for address {address}: written as {first:?} and \
         {second:?}. Each account may be allocated once."
    )]
    DuplicateAllocation {
        address: String,
        first: String,
        second: String,
    },

    #[error("No validators specified")]
    NoValidators,

    /// More validators than ConsensusConfig field 0x0003 can encode (VS-6).
    #[error(
        "genesis lists {n} validators; a validator set holds at most {max} (the ConsensusConfig \
         validator field's bound)"
    )]
    TooManyValidators { n: usize, max: usize },

    /// A validator key breaks a per-key construction rule (VS-5): it does not
    /// decode, is not canonically encoded, or is a small-order point.
    #[error("invalid genesis validator key: validator[{index}] {key} {rule}")]
    InvalidValidatorKey {
        index: usize,
        key: String,
        rule: ValidatorKeyRule,
    },

    #[error("Genesis already initialized")]
    AlreadyInitialized,

    /// A subsystem activation gate was set (`Some(_)`) before the typed
    /// parameter structure it requires exists. Fail-closed: the gate cannot be
    /// opened until its parameters are defined and validated. `gate` is the
    /// stable field name (issue references belong in source comments / PR text,
    /// never in this runtime string).
    #[error(
        "subsystem activation gate '{gate}' cannot be enabled: its required \
         parameter structure does not exist yet"
    )]
    IncompleteSubsystemActivation { gate: &'static str },

    /// A `beacon_params` config (issue #127) violates the ratified §7.4 threshold /
    /// fault inequalities and is rejected at genesis load. The params surface may be
    /// declared ahead of activation, but only if internally consistent.
    #[error("invalid beacon_params: {reason}")]
    InvalidBeaconParams { reason: &'static str },

    /// A `compute_pool_params` declaration (issue #215) fails the structural
    /// validation of `ComputePoolParamsV1` (a zero cap or an overflowing u128
    /// total). The surface may be declared while the gate stays dormant, but
    /// only if structurally valid.
    #[error("invalid compute_pool_params: {reason}")]
    InvalidComputePoolParams { reason: String },

    /// A declared `compute_pool_params` breaks retention relation 1 or 2
    /// (issue #129), the two checked whenever the parameters are declared.
    #[error("invalid compute_pool_params: {0}")]
    InvalidComputePoolRetention(compute_pool_retention::RetentionRelationError),

    /// `compute_pool_enabled_from_height` is set over declared parameters and
    /// the retention relations refuse it: an input is undefined, or a
    /// relation does not hold (issue #129).
    #[error("compute_pool_enabled_from_height refused: {0}")]
    ComputePoolActivationRefused(compute_pool_retention_inputs::RetentionActivationError),

    /// `compute_pool_enabled_from_height` is set over fewer genesis validators
    /// than the pool-activation product minimum (issue #126). The error reports
    /// the count and the three #126 bounds; it does not evaluate the separate
    /// maintenance/operational minimum.
    #[error("{0}")]
    PoolActivationTopology(pool_topology::BelowProductMinimum),

    /// A staking configuration protocol v1 cannot run: stake-weighted proposer
    /// selection, or dynamic epochs that would change validator membership.
    /// Refused at load, never coerced into round robin or static membership.
    #[error("{0}")]
    StakingProtocolV1(sumchain_primitives::staking::StakingV1Refusal),

    /// The genesis validator list cannot serve as the canonical round-robin
    /// set (it lists a validator twice).
    #[error("invalid genesis validator set: {0}")]
    InvalidValidatorSet(sumchain_primitives::proposer::ProposerSelectionError),

    /// `account_root_enabled_from_height` is `Some(_)` while
    /// `application_journal_enabled_from_height` is `None`.
    ///
    /// `None` on the journal gate is not "off" — it means OBSERVED FROM CHAIN,
    /// and what each node observes is its own first journalled height. That is a
    /// node-local answer, which is harmless while the journal is node-local undo
    /// metadata and fatal once the account commitment depends on it: two
    /// validators would hold different boundaries, and discover the difference
    /// at a reorg rather than at boot.
    #[error(
        "account_root_enabled_from_height is Some({account_root}) while \
         application_journal_enabled_from_height is None. The account commitment folds \
         account state into the block state root, so a reorg reaching a height where the \
         root covers account rows must be able to restore those rows from a generic \
         journal. `None` on the journal gate does not mean 'always required' — it means \
         each node OBSERVES its own boundary from its own journal history, which is a \
         node-local value two validators can disagree about. Pin \
         application_journal_enabled_from_height to a height at or below {account_root}"
    )]
    AccountRootWithoutJournalGate { account_root: u64 },

    /// The journal gate activates LATER than the account-root gate, leaving a
    /// band of heights whose state root covers account rows that no generic
    /// journal can restore.
    #[error(
        "application_journal_enabled_from_height is Some({journal}), later than \
         account_root_enabled_from_height Some({account_root}). Heights \
         {account_root}..{journal} would commit account state to the block state root \
         while their undo record is only the four legacy per-subsystem journals, which do \
         not cover every family a block writes. A reorg into that band could neither \
         revert nor agree. The journal gate must be at or below the account-root gate"
    )]
    JournalGateAfterAccountRoot { journal: u64, account_root: u64 },

    /// A `beacon_schedule` config (issue #127) is internally inconsistent and is
    /// rejected at genesis load (not an activation height — declared dormant).
    #[error("invalid beacon_schedule: {reason}")]
    InvalidBeaconSchedule { reason: &'static str },

    /// A remediation gate is open while
    /// `peer_protocol_declaration_required_from_height` is `None`.
    ///
    /// `None` on that field is not "off" — it is phase one, in which a peer
    /// that declares no protocol digest is admitted to consensus. That is the
    /// correct answer only while every node enforces the same rules. Opening a
    /// remediation gate ends that, and leaves an undeclared peer
    /// indistinguishable from one running the pre-remediation binary: it may
    /// still propose blocks this node must reject, and still move this node's
    /// fork choice before it does.
    #[error(
        "{gate} is Some({height}) while peer_protocol_declaration_required_from_height \
         is None. That gate changes what a block means from height {height}, and \
         `None` does not mean 'enforce always' — it means a peer that declares no \
         protocol digest is admitted to consensus forever. Above {height} such a peer \
         is indistinguishable from one running the unremediated binary. Set \
         peer_protocol_declaration_required_from_height to a height at or below {height}"
    )]
    RemediationGateWithoutPeerProtocolEnforcement { gate: &'static str, height: u64 },

    /// Enforcement begins LATER than the first remediation activation, leaving
    /// a band of heights in which the rules have already diverged and an
    /// undeclared peer is still admitted.
    #[error(
        "peer_protocol_declaration_required_from_height is Some({enforcement}), later \
         than {gate} Some({height}). Heights {height}..{enforcement} would execute the \
         remediated rules while still admitting peers that have declared nothing about \
         which rules THEY execute — which is the one band in which an undeclared peer \
         and an incompatible one cannot be told apart. Enforcement must be at or below \
         the first remediation activation"
    )]
    PeerProtocolEnforcementAfterRemediationGate {
        enforcement: u64,
        gate: &'static str,
        height: u64,
    },

    /// `messaging_sponsored_envelope_verification_enabled_from_height` and
    /// `messaging_fee_nonce_accounting_enabled_from_height` are set apart:
    /// one without the other, or at two heights.
    #[error(
        "messaging_sponsored_envelope_verification_enabled_from_height is {envelope:?} and \
         messaging_fee_nonce_accounting_enabled_from_height is {accounting:?}. The two \
         gates name one rule for sponsored messages: from the first an envelope is \
         authenticated and its amount is paid by its sender, from the second a refused \
         envelope is charged to its relayer and spends its nonce. Apart, an envelope's \
         authorization could be refused without being spent, or spent without being \
         authenticated. Set both to the same height, or leave both unset"
    )]
    MessagingEnvelopeAndAccountingGatesApart {
        envelope: Option<u64>,
        accounting: Option<u64>,
    },

    /// `healthcare_consent_subject_signature_enabled_from_height` is `Some(_)`
    /// while `healthcare_authorization_enabled_from_height` is `None`.
    ///
    /// The grant gate makes `GrantConsent` carry the subject's own signature.
    /// That guarantee is CONDITIONAL on the other gate: with `authorization`
    /// closed, `SupersedeConsent` checks nothing about the sender and mints the
    /// very record the grant gate refuses to let `GrantConsent` mint. `None` on
    /// the authorization gate is not "off for now" — it is never, so the second
    /// route stays open at every height.
    #[error(
        "healthcare_consent_subject_signature_enabled_from_height is Some({grant}) while \
         healthcare_authorization_enabled_from_height is None. The grant gate makes \
         GrantConsent carry the subject's own signature, but SupersedeConsent is not \
         gated by it and, with authorization closed, checks NOTHING about the sender — \
         so a stranger still mints a consent naming any subject, which is the record \
         the grant gate exists to refuse. Set \
         healthcare_authorization_enabled_from_height to a height at or below {grant}"
    )]
    ConsentGrantGateWithoutHealthcareAuthorization { grant: u64 },

    /// The authorization gate activates LATER than the consent-grant gate,
    /// leaving a band of heights in which the grant guarantee is advertised and
    /// the supersession route around it is still open.
    #[error(
        "healthcare_authorization_enabled_from_height is Some({authorization}), later \
         than healthcare_consent_subject_signature_enabled_from_height Some({grant}). \
         Heights {grant}..{authorization} would require the subject's signature on \
         GrantConsent while SupersedeConsent still accepts any sender and mints the \
         same record — a guarantee that reads as closed and is not. The authorization \
         gate must be at or below the consent-grant gate"
    )]
    HealthcareAuthorizationAfterConsentGrantGate { authorization: u64, grant: u64 },

    /// The block contract gas budget is below the per-transaction ceiling
    /// while the metering gate is set (#279). A transaction declaring the
    /// ceiling could then never be included: every proposer skips it and every
    /// importer refuses a block carrying it.
    #[error(
        "max_block_contract_gas is Some({budget}), below max_contract_gas {ceiling}, while \
         contract_metering_enabled_from_height is set. A contract transaction declaring \
         the per-transaction ceiling could never be included in a block. The block budget \
         must be at least the per-transaction ceiling"
    )]
    BlockContractGasBelowTxCeiling { budget: u64, ceiling: u64 },

    /// `max_block_contract_gas` set while `contract_metering_enabled_from_height`
    /// is not (#279). The budget is read only above the metering gate, so
    /// without it the value would be inert, yet a consensus configuration would
    /// still record it.
    #[error(
        "max_block_contract_gas = {budget} is set while contract_metering_enabled_from_height \
         is not. The budget only applies above the metering gate; set both, or neither"
    )]
    BlockContractGasWithoutMetering { budget: u64 },

    /// `max_contract_deploy_gas` set while `contract_metering_enabled_from_height`
    /// is not (#279). The deploy ceiling is read only above the metering gate,
    /// so without it the value would be inert, yet a consensus configuration
    /// would still record it.
    #[error(
        "max_contract_deploy_gas = {ceiling} is set while contract_metering_enabled_from_height \
         is not. The deploy ceiling only applies above the metering gate; set both, or neither"
    )]
    ContractDeployGasWithoutMetering { ceiling: u64 },

    /// The deploy ceiling is below the per-transaction ceiling (#279). It only
    /// ever raises the bound a deploy may declare; a lower value would make a
    /// deploy cheaper to bound than a call, which no configuration means.
    #[error(
        "max_contract_deploy_gas is Some({deploy}), below max_contract_gas {ceiling}. The \
         deploy ceiling raises the bound a contract deploy may declare and must be at least \
         the per-transaction ceiling"
    )]
    ContractDeployGasBelowTxCeiling { deploy: u64, ceiling: u64 },

    /// The block contract gas budget is below the deploy ceiling (#279). A
    /// deploy declaring the deploy ceiling could then never be included: every
    /// proposer skips it and every importer refuses a block carrying it.
    #[error(
        "max_block_contract_gas is Some({budget}), below max_contract_deploy_gas {deploy}. A \
         contract deploy declaring the deploy ceiling could never be included in a block. The \
         block budget must be at least the deploy ceiling"
    )]
    BlockContractGasBelowDeployCeiling { budget: u64, deploy: u64 },

    /// C5 registry ingress (#128) is dormant. Its activation gate, its governance
    /// parameters and the test-only limit override are not allocated in any
    /// consensus-configuration schema this binary writes, so a genesis document
    /// that sets any of them is refused at load
    /// ([`ChainParams::refuse_unallocated_registry_ingress`]): the dormant code
    /// paths cannot be reached on a live chain until the allocation is ratified.
    #[error(
        "{field} is set, but the C5 registry ingress parameters are not allocated in any \
         consensus-configuration schema this binary writes (dormant, provisional): refused"
    )]
    RegistryIngressNotAllocated { field: &'static str },

    /// A load-time rule for the C5 registry gate A (#128, README §16 §1.4)
    /// fails. Dormant: every genesis document load refuses the gate outright
    /// first ([`GenesisError::RegistryIngressNotAllocated`]); these rules are
    /// what the activation change applies in its place.
    #[error("registry_enabled_from_height = {gate} refused: {rule}")]
    RegistryGateLoadRule { gate: u64, rule: &'static str },

    /// A planned-maintenance field (#248) is set, but the gate and its test
    /// override are not allocated in any consensus-configuration schema this
    /// binary writes. Every genesis document load refuses them
    /// ([`ChainParams::refuse_unallocated_validator_maintenance`]).
    #[error(
        "{field} is set, but planned validator maintenance (#248) is not allocated in any \
         consensus-configuration schema this binary writes (dormant, provisional): refused"
    )]
    ValidatorMaintenanceNotAllocated { field: &'static str },

    /// A load-time rule for the planned-maintenance gate G (#248) fails.
    /// Dormant: every genesis document load refuses the gate outright first
    /// ([`GenesisError::ValidatorMaintenanceNotAllocated`]); these rules are
    /// what the activation change applies in its place.
    #[error("validator_maintenance_enabled_from_height = {gate} refused: {rule}")]
    ValidatorMaintenanceLoadRule { gate: u64, rule: String },

    /// The G5 membership surface (#351) is dormant. None of it is
    /// allocated in any consensus-configuration schema this binary writes, so
    /// a genesis document that sets it is refused at load
    /// ([`ChainParams::refuse_unallocated_membership`]) on every network.
    #[error(
        "membership is set, but the G5 membership surface is not allocated in any \
         consensus-configuration schema this binary writes (dormant, provisional): refused"
    )]
    MembershipNotAllocated,

    /// A load-time rule for the G5 membership surface fails. Dormant: every
    /// genesis document load refuses the surface outright first
    /// ([`GenesisError::MembershipNotAllocated`]); these rules are what the
    /// allocation applies in its place.
    #[error("membership refused: {rule}")]
    MembershipLoadRule { rule: &'static str },
}

pub type Result<T> = std::result::Result<T, GenesisError>;

/// Genesis JSON adapter for the one remaining human-edited address in the
/// activation params — `governance.treasury`. It is written as a **base58**
/// string (consistent with `validators` and `alloc` keys), not a raw byte array.
///
/// This is JSON-only and does not change `Address`'s global serde or any
/// bincode/wire/storage encoding; the runtime `GovernanceParams` keeps using
/// [`Address`]. A legacy `[u8; 20]` array is still accepted on input for
/// backward compatibility; serialization always emits base58.
mod addr_json {
    use super::{Address, GovernanceParams};
    use serde::de::{self, SeqAccess, Visitor};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::fmt;

    /// (De)serializes an [`Address`] as a base58 string; accepts a legacy 20-byte
    /// array on input.
    pub(super) struct Base58Address(pub Address);

    impl Serialize for Base58Address {
        fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
            s.serialize_str(&self.0.to_base58())
        }
    }

    impl<'de> Deserialize<'de> for Base58Address {
        fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Address;
                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    f.write_str("a base58 address string or a 20-byte array")
                }
                fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Address, E> {
                    Address::from_base58(v)
                        .map_err(|e| de::Error::custom(format!("invalid base58 address: {e}")))
                }
                fn visit_seq<A: SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> std::result::Result<Address, A::Error> {
                    let mut bytes = [0u8; 20];
                    for (i, b) in bytes.iter_mut().enumerate() {
                        *b = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i, &"20 bytes"))?;
                    }
                    if seq.next_element::<u8>()?.is_some() {
                        return Err(de::Error::invalid_length(21, &"exactly 20 bytes"));
                    }
                    Ok(Address::new(bytes))
                }
            }
            d.deserialize_any(V).map(Base58Address)
        }
    }

    /// JSON proxy for [`GovernanceParams`]: base58 `treasury`, plain numeric
    /// threshold/tally params. Unknown fields are refused (#268).
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct GovernanceParamsJson {
        validator_authority_threshold_bps: u16,
        quorum_bps: u16,
        pass_threshold_bps: u16,
        voting_period_blocks: u64,
        max_snapshot_holders: u32,
        #[serde(default)]
        proposal_bond: u128,
        #[serde(default)]
        treasury: Option<Base58Address>,
        #[serde(default)]
        min_koppa_for_eligibility: u128,
    }

    impl From<&GovernanceParams> for GovernanceParamsJson {
        fn from(g: &GovernanceParams) -> Self {
            Self {
                validator_authority_threshold_bps: g.validator_authority_threshold_bps,
                quorum_bps: g.quorum_bps,
                pass_threshold_bps: g.pass_threshold_bps,
                voting_period_blocks: g.voting_period_blocks,
                max_snapshot_holders: g.max_snapshot_holders,
                proposal_bond: g.proposal_bond,
                treasury: g.treasury.map(Base58Address),
                min_koppa_for_eligibility: g.min_koppa_for_eligibility,
            }
        }
    }

    impl From<GovernanceParamsJson> for GovernanceParams {
        fn from(j: GovernanceParamsJson) -> Self {
            GovernanceParams {
                validator_authority_threshold_bps: j.validator_authority_threshold_bps,
                quorum_bps: j.quorum_bps,
                pass_threshold_bps: j.pass_threshold_bps,
                voting_period_blocks: j.voting_period_blocks,
                max_snapshot_holders: j.max_snapshot_holders,
                proposal_bond: j.proposal_bond,
                treasury: j.treasury.map(|b| b.0),
                min_koppa_for_eligibility: j.min_koppa_for_eligibility,
            }
        }
    }

    /// `#[serde(with = "addr_json::opt_governance")]` for `Option<GovernanceParams>`.
    pub(super) mod opt_governance {
        use super::{
            Deserialize, Deserializer, GovernanceParams, GovernanceParamsJson, Serializer,
        };
        pub fn serialize<S: Serializer>(
            v: &Option<GovernanceParams>,
            s: S,
        ) -> std::result::Result<S::Ok, S::Error> {
            match v {
                Some(g) => s.serialize_some(&GovernanceParamsJson::from(g)),
                None => s.serialize_none(),
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> std::result::Result<Option<GovernanceParams>, D::Error> {
            Ok(Option::<GovernanceParamsJson>::deserialize(d)?.map(Into::into))
        }
    }
}

/// Strict genesis readers for the two parameter structures that `ChainParams`
/// takes from the published `sumchain-wire` crate: `StakingParams` and
/// `BeaconSchedule` (#268).
///
/// Both derive a plain `Deserialize` in `sumchain-wire`, a byte-frozen crate
/// published for other consumers; adding `deny_unknown_fields` there would
/// change what every consumer of that crate accepts. The genesis document reads
/// them through serde's remote derive instead: each mirror lists the same
/// fields with the same types and no serde attributes (the wire types have
/// none: no defaults, renames or aliases), refuses any other field, and builds
/// the wire type with a complete struct literal, so a field added to either
/// wire type does not compile here until it is mirrored. Serialization is
/// untouched: the fields keep the wire types' own `Serialize`.
mod strict_json {
    use serde::{Deserialize, Deserializer};
    use sumchain_primitives::beacon_schedule::BeaconSchedule;
    use sumchain_primitives::{Balance, StakingParams};

    #[derive(Deserialize)]
    #[serde(remote = "StakingParams", deny_unknown_fields)]
    struct StrictStakingParams {
        min_validator_stake: Balance,
        max_validators: u32,
        unbonding_period: u64,
        max_commission_bps: u16,
        double_sign_slash_bps: u16,
        downtime_slash_bps: u16,
        double_sign_jail_duration: u64,
        downtime_jail_duration: u64,
        downtime_threshold: u64,
        epoch_length: u64,
        stake_weighted_selection: bool,
    }

    #[derive(Deserialize)]
    #[serde(remote = "BeaconSchedule", deny_unknown_fields)]
    struct StrictBeaconSchedule {
        start_height: u64,
        epoch_length: u64,
        key_cutoff_offset: u64,
        deal_start_offset: u64,
        deal_cutoff_offset: u64,
        complaint_start_offset: u64,
        complaint_deadline_offset: u64,
    }

    /// `Option<StakingParams>` read strictly. With `#[serde(default)]` on the
    /// field, absent and `null` are both `None`, as before.
    pub(super) fn opt_staking<'de, D: Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Option<StakingParams>, D::Error> {
        #[derive(Deserialize)]
        struct Strict(#[serde(with = "StrictStakingParams")] StakingParams);
        Ok(Option::<Strict>::deserialize(d)?.map(|s| s.0))
    }

    /// `Option<BeaconSchedule>` read strictly; absent and `null` are `None`.
    pub(super) fn opt_beacon_schedule<'de, D: Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Option<BeaconSchedule>, D::Error> {
        #[derive(Deserialize)]
        struct Strict(#[serde(with = "StrictBeaconSchedule")] BeaconSchedule);
        Ok(Option::<Strict>::deserialize(d)?.map(|s| s.0))
    }
}

/// Chain parameters
///
/// Unknown fields are refused (#268), here and in every structure nested in
/// it, and the error names the field: a misspelled gate used to parse as "not
/// set". This changes only which documents are accepted. A document that was
/// accepted before is read to exactly the same values, so for it every
/// parameter value, the genesis hash, the activation and protocol digests and
/// the consensus-configuration commitment are unchanged.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainParams {
    /// Target block time in milliseconds
    pub block_time_ms: u64,
    /// Maximum block size in bytes
    pub max_block_bytes: u64,
    /// Maximum transactions per block
    pub max_txs_per_block: u32,
    /// Minimum transaction fee
    pub min_fee: Balance,
    /// Finality depth - blocks are considered final after this many confirmations
    /// For PoA, this should be at least 2/3 of validator count
    #[serde(default = "default_finality_depth")]
    pub finality_depth: u64,
    /// Storage fee per byte for NFT metadata (prevents state bloat attacks)
    #[serde(default = "default_storage_fee_per_byte")]
    pub storage_fee_per_byte: Balance,
    /// Maximum metadata size in bytes for NFT tokens
    #[serde(default = "default_max_metadata_bytes")]
    pub max_metadata_bytes: u64,
    /// Minimum gas limit for contract transactions
    #[serde(default = "default_min_contract_gas")]
    pub min_contract_gas: u64,
    /// Maximum gas limit for contract transactions
    #[serde(default = "default_max_contract_gas")]
    pub max_contract_gas: u64,
    /// Staking parameters (optional - uses defaults if not specified)
    #[serde(default, deserialize_with = "strict_json::opt_staking")]
    pub staking: Option<StakingParams>,
    /// SRC-201 Messaging parameters (optional - uses defaults if not specified)
    #[serde(default)]
    pub messaging: Option<MessagingParams>,
    /// SRC-80X/81X DocClass parameters (optional - uses defaults if not specified)
    #[serde(default)]
    pub docclass: Option<DocClassParams>,
    // ─── SNIP V2 (Phase 1) parameters ──────────────────────────────────────
    /// Maximum bincode-serialized size of a V2 file's `access_list` (bytes).
    /// Plan v3.1 §3.4 — 200 Private entries = ~22 KB, so the cap drives the
    /// effective recipient limit (~148 Private at default).
    #[serde(default = "default_max_access_list_bytes")]
    pub max_access_list_bytes: u64,
    /// Grace period after `ActivateFileV2` (in blocks) during which PoR
    /// challenges are suppressed for that file. Plan §3.5, Ask 12.
    #[serde(default = "default_activation_grace_blocks")]
    pub activation_grace_blocks: u64,
    /// Percentage (0–100) of `fee_pool` retained on `AbandonFileV2`. The
    /// remainder is refunded to the owner. Plan §3.5, Ask 13.
    #[serde(default = "default_abandonment_fee_percent")]
    pub abandonment_fee_percent: u64,
    /// Cap on `chunk_count` per V2 file. Bounds the per-`(file, archive)`
    /// `AcceptAssignmentV2` bitmap row size at `ceil(N/8)` bytes — at the
    /// default of 1,048,576 chunks that's 128 KB worst-case per archive.
    /// Plan v3.2 §3.4.
    #[serde(default = "default_max_chunk_count_per_file")]
    pub max_chunk_count_per_file: u32,
    /// Cap on `chunk_indices.len()` in a single `AcceptAssignmentV2` tx.
    /// Bounds tx size; archives with larger assignments split across multiple
    /// txs (the bitmap OR-merge means partial submissions accumulate cleanly).
    /// Plan v3.2 §3.4.
    #[serde(default = "default_max_chunk_indices_per_tx")]
    pub max_chunk_indices_per_tx: u32,
    /// Number of archive nodes assigned to each chunk by the deterministic
    /// rendezvous-hash assignment function. The actual replication factor
    /// is `min(assignment_replication_factor, snapshot.len())`, so genesis
    /// chains with fewer archives still produce coherent assignments.
    /// Plan v3.2 §3.6.
    #[serde(default = "default_assignment_replication_factor")]
    pub assignment_replication_factor: u32,
    /// Block height at which V2 storage operations (`NodeRegistryV2`,
    /// `StorageMetadataV2`) become valid. `None` (the default) means V2 is
    /// disabled entirely — every V2 tx receipts as `TxStatus::Failed(40)`
    /// without consuming the sender's fee.
    ///
    /// Production safety: `#[serde(default)]` resolves a missing field to
    /// `None`, so an existing mainnet `genesis.json` upgraded to a V2-aware
    /// binary stays V2-disabled until the operator explicitly sets a
    /// future activation height.
    ///
    /// To enable V2 from genesis (dev / SNIP local-mirror): set to `Some(0)`.
    /// To activate at a future block on a live chain: set to `Some(target_height)`.
    #[serde(default)]
    pub v2_enabled_from_height: Option<u64>,

    /// Block height at which the OmniNode `InferenceAttestation` subprotocol
    /// activates. `None` = disabled forever; `Some(h)` = ops from block `h`
    /// onward. Mirrors the SNIP V2 activation pattern above.
    ///
    /// Production safety: `#[serde(default)]` resolves a missing field to
    /// `None`, so an existing mainnet `genesis.json` upgraded to an
    /// OmniNode-aware binary stays disabled until the operator explicitly
    /// sets a future activation height.
    ///
    /// Dev / OmniNode Stage 5: set to `Some(0)` to activate from genesis.
    #[serde(default)]
    pub omninode_enabled_from_height: Option<u64>,

    /// Sponsored inference attestation (v2 envelope) activation gate (issue #79).
    /// `None` (default) = the sponsored/relayed submission path is dormant: a
    /// `TxPayload::InferenceAttestationV2` is rejected free (`Failed(54)`, no fee).
    /// v1 attestation (`sender == verifier`) is unaffected — it is governed only by
    /// `omninode_enabled_from_height`. Sponsored attestation changes who *pays* to
    /// submit, not who made the attestation. `#[serde(default)]` keeps existing
    /// `genesis.json` dormant.
    #[serde(default)]
    pub omninode_sponsored_attestation_enabled_from_height: Option<u64>,

    /// Block height at which the SRC-817/818 Education-LMS suite
    /// activates. `None` = disabled forever; `Some(h)` = education txs
    /// executable from block `h` onward. Mirrors the OmniNode/SNIP V2
    /// activation pattern.
    ///
    /// Production safety: `#[serde(default)]` resolves a missing field
    /// to `None`, so an existing mainnet `genesis.json` upgraded to an
    /// Education-aware binary stays disabled until the operator
    /// explicitly sets a future activation height.
    ///
    /// Dev: set to `Some(0)` to activate from genesis.
    #[serde(default)]
    pub education_enabled_from_height: Option<u64>,

    /// Block height at which production-capable smart contracts activate
    /// (persistent storage, reorg-reversible contract state, root-committed).
    /// `None` = disabled forever; `Some(h)` = `ContractDeploy`/`ContractCall`
    /// execute from block `h` onward. Below the gate they are rejected free
    /// (no fee, no state). Mirrors the V2/OmniNode/Education activation pattern.
    ///
    /// Production safety: `#[serde(default)]` resolves a missing field to
    /// `None`, so an existing mainnet `genesis.json` upgraded to a
    /// contract-aware binary stays disabled until operators coordinate an
    /// explicit activation height. Activation changes the block state-root
    /// formula, so it is a consensus-breaking, validator-coordinated upgrade.
    ///
    /// Dev: set to `Some(0)` to activate from genesis.
    #[serde(default)]
    pub contracts_enabled_from_height: Option<u64>,

    /// Block height at which the ACCOUNT-STATE COMMITMENT enters the block
    /// state root (balances and nonces). `None` (the default) = the account
    /// digest is not folded at any height and the root formula is byte-for-byte
    /// the one an un-upgraded node computes; `Some(h)` = every block at height
    /// `h` or above folds it.
    ///
    /// This closes a consensus hole rather than enabling a subprotocol. Below
    /// the gate the authoritative commitment does not cover account state at
    /// all: `compute_block_state_root` never reads the account rows, so two
    /// nodes can disagree about every balance on the chain and still publish
    /// identical block hashes. Any state-root-based verification — light
    /// client, fast-sync check, fraud proof — is blind to account state until
    /// this is set.
    ///
    /// Production safety: `#[serde(default)]` resolves a missing field to
    /// `None`, so an existing mainnet `genesis.json` upgraded to a
    /// commitment-aware binary keeps producing byte-identical roots until
    /// operators coordinate an explicit activation height. Adding a field to
    /// the root is consensus-breaking: above the activation height an
    /// un-upgraded node computes a different root for the same block and
    /// rejects it, which is the intended, detectable, coordinated split.
    /// Mirrors the V2/OmniNode/Education/Contracts activation pattern.
    ///
    /// Dev: set to `Some(0)` to commit to account state from genesis.
    ///
    /// # Ordered against the journal gate, and validated
    ///
    /// [`ChainParams::validate`] enforces
    /// `application_journal_enabled_from_height <= account_root_enabled_from_height`,
    /// and rejects `Some(_)` here while the journal gate is `None`. Once the
    /// root covers account state, a reorg into that range must be able to
    /// RESTORE account rows, and only the generic application journal restores
    /// every family a block wrote. `None` on the journal gate means "each node
    /// observes its own boundary", which is a node-local value and therefore not
    /// something a consensus commitment may rest on.
    #[serde(default)]
    pub account_root_enabled_from_height: Option<u64>,

    /// Block height at which on-chain governance v1 activates. `None` =
    /// disabled forever; `Some(h)` = `TxPayload::Governance` operations
    /// execute from block `h` onward. Below the gate they are rejected free
    /// (no fee, no state). Mirrors the V2/OmniNode/Education/Contracts
    /// activation pattern.
    ///
    /// Production safety: `#[serde(default)]` resolves a missing field to
    /// `None`, so an existing mainnet `genesis.json` upgraded to a
    /// governance-aware binary stays dormant until operators coordinate an
    /// explicit activation height (a consensus-relevant, validator-coordinated
    /// upgrade). See docs/specs/GOVERNANCE-V1.md.
    ///
    /// Dev: set to `Some(0)` to activate from genesis.
    #[serde(default)]
    pub governance_enabled_from_height: Option<u64>,

    /// On-chain governance v1 network parameters (validator-quorum authority +
    /// tally params + snapshot bound). `None` = not configured (governance
    /// operations are rejected even above the height gate). No mainnet defaults;
    /// set only for a coordinated activation or in tests. See
    /// docs/specs/GOVERNANCE-V1.md.
    ///
    /// `treasury` is a base58 address string in `genesis.json` (see
    /// [`addr_json`]); the runtime struct keeps using [`Address`]. There is no
    /// council address — validator-gated actions use validator-quorum approvals.
    #[serde(default, with = "addr_json::opt_governance")]
    pub governance: Option<GovernanceParams>,

    /// Block height at which archive-node stake withdrawal (issue #20) activates.
    /// `None` = disabled forever; `Some(h)` = `BeginUnstake` / `WithdrawUnbonded`
    /// execute from block `h` onward. Below the gate they are rejected free (no
    /// fee, no state). Mirrors the V2/OmniNode/Education/Contracts/Governance
    /// activation pattern; SNIP V2 is already active on mainnet, so archive
    /// withdrawal ships behind its own coordinated gate.
    ///
    /// Production safety: `#[serde(default)]` resolves a missing field to `None`,
    /// so an existing mainnet `genesis.json` stays dormant until operators
    /// coordinate an explicit activation height.
    #[serde(default)]
    pub archive_unbonding_enabled_from_height: Option<u64>,

    /// Number of blocks an archive node's stake stays locked after `BeginUnstake`
    /// before `WithdrawUnbonded` is allowed (issue #20). Only consulted once
    /// `archive_unbonding_enabled_from_height` is set. Distinct from validator
    /// staking's `unbonding_period`.
    #[serde(default = "default_archive_unbonding_period_blocks")]
    pub archive_unbonding_period_blocks: u64,

    /// Archive-node chunk reassignment activation gate (issue #62). `None` = the
    /// reassignment subprotocol is dormant: `ReassignChunksV2` and post-activation
    /// (Active-file) `AcceptAssignmentV2` re-attestation are rejected. Set to a
    /// height via a coordinated validator upgrade to activate. `#[serde(default)]`
    /// keeps existing mainnet `genesis.json` dormant.
    #[serde(default)]
    pub archive_reassignment_enabled_from_height: Option<u64>,

    /// Assignment-aware PoR challenge targeting activation gate (issue #97,
    /// Phase 1). `None` (default) = legacy targeting: a storage challenge's
    /// `target_node` is drawn from *all* globally-active archives, which can
    /// challenge/slash a bystander not assigned to the challenged `(file,
    /// chunk)`. When `Some(h)` and `block_height >= h`, the same file/chunk
    /// candidate is selected as before, but the target is drawn only from the
    /// archives assigned to that chunk (under the file's latest assignment
    /// epoch) that are currently Active; if none, the challenge is skipped for
    /// that interval. Distinct from
    /// `archive_reassignment_enabled_from_height` (#62) and from the Phase 2
    /// bounded scheduler gate (#100). `#[serde(default)]` keeps existing
    /// `genesis.json` on legacy behavior.
    #[serde(default)]
    pub por_assignment_targeting_enabled_from_height: Option<u64>,

    /// Service-grant claiming gate (800B supply correction). `None` (default) =
    /// all `Supply` transactions (grant claim / unlock) are rejected free
    /// (`Failed(380)`, no fee, no state). The one-time supply correction and
    /// earned-credit/milestone ACCRUAL are independent of this gate (they key
    /// off the persisted correction marker); only CLAIMING is gated. Set via a
    /// coordinated upgrade once final pool/cohort numbers are ratified.
    #[serde(default)]
    pub service_grants_enabled_from_height: Option<u64>,

    /// Monetary-policy governance gate. `None` (default) = `ReserveRelease*`
    /// and `MonetaryPolicyMint` governance proposals cannot be created or
    /// executed (fail-closed). When set, those classes remain executable ONLY
    /// through NativeEligibility (native Koppa consensus) governance at the
    /// hardcoded 6667 bps threshold — never validator-quorum, never SRC-20/
    /// equity governance.
    #[serde(default)]
    pub monetary_policy_enabled_from_height: Option<u64>,

    /// Validator inactivity lifecycle parameters (DORMANT — documented design).
    /// Automatic missed-block tracking is NOT persisted by consensus today
    /// (`record_missed_block` has no callers), so automatic jailing/forfeiture
    /// CANNOT be implemented honestly yet and remains fail-closed. These
    /// parameters ship so the schedule is chain-visible and a future PR that
    /// adds real signing-info tracking can activate enforcement without a
    /// params change. Window ~7 days at 3s blocks.
    #[serde(default = "default_validator_inactivity_window_blocks")]
    pub validator_inactivity_window_blocks: u64,
    /// Missed-block warning threshold (bps of the window). Dormant; see above.
    #[serde(default = "default_validator_inactivity_warn_bps")]
    pub validator_inactivity_warn_bps: u16,
    /// Missed-block inactive threshold (bps). Dormant; see above.
    #[serde(default = "default_validator_inactivity_inactive_bps")]
    pub validator_inactivity_inactive_bps: u16,
    /// Missed-block removal/jail threshold (bps). Dormant; see above.
    #[serde(default = "default_validator_inactivity_removal_bps")]
    pub validator_inactivity_removal_bps: u16,
    /// Unbond/reclaim delay after removal (blocks). Dormant; see above.
    #[serde(default = "default_validator_reclaim_delay_blocks")]
    pub validator_reclaim_delay_blocks: u64,

    /// Bounded assignment-aware PoR *scheduler* activation gate (issue #100,
    /// Phase 2). `None` (default) = the scheduler is dormant and challenge
    /// generation is exactly the post-#101 single-challenge path. When `Some(h)`
    /// and `block_height >= h`, each challenge interval emits a bounded,
    /// deterministic *set* of assignment-aware challenges instead of one.
    /// Distinct from `por_assignment_targeting_enabled_from_height` (#97, Phase
    /// 1) — the two gates are never shared. `#[serde(default)]` keeps existing
    /// `genesis.json` on the pre-scheduler path.
    #[serde(default)]
    pub assignment_aware_por_scheduler_enabled_from_height: Option<u64>,

    /// Hard cap on challenges emitted per interval by the #100 scheduler — the
    /// primary per-block cost bound. Only consulted when the scheduler gate is
    /// open.
    #[serde(default = "default_max_assignment_aware_challenges_per_block")]
    pub max_assignment_aware_challenges_per_block: u32,

    /// Cap on distinct files sampled per interval by the #100 scheduler. Only
    /// consulted when the scheduler gate is open.
    #[serde(default = "default_max_files_sampled_per_interval")]
    pub max_files_sampled_per_interval: u32,

    /// Cap on chunk indices sampled per file per interval by the #100 scheduler.
    /// Only consulted when the scheduler gate is open.
    #[serde(default = "default_max_chunks_sampled_per_file")]
    pub max_chunks_sampled_per_file: u32,

    /// OmniNode Inference Settlement activation gate (issue #61). `None` = the
    /// settlement subprotocol is dormant; all settlement ops are rejected free
    /// (`Failed(350)`, no fee). Separate from `omninode_enabled_from_height` —
    /// attestation recording is unaffected either way. `#[serde(default)]` keeps
    /// existing mainnet `genesis.json` dormant.
    #[serde(default)]
    pub inference_settlement_enabled_from_height: Option<u64>,

    /// Upper bound on a session's per-session `dispute_window_blocks` (issue #61).
    /// Only consulted once settlement is enabled.
    #[serde(default = "default_inference_settlement_max_dispute_window_blocks")]
    pub inference_settlement_max_dispute_window_blocks: u64,

    /// Upper bound on a session's lifetime (`expires_at_height - created_at`) so
    /// escrow can't be locked indefinitely (issue #61). Only consulted once
    /// settlement is enabled.
    #[serde(default = "default_inference_settlement_max_session_duration_blocks")]
    pub inference_settlement_max_session_duration_blocks: u64,

    /// Validator-quorum threshold (basis points of the active PoA validator set)
    /// for inference-settlement dispute resolution (issue #61). `None` (default)
    /// means disputes are unavailable — `OpenDispute`/`ResolveDispute` are
    /// rejected. When `Some(bps)`, `ResolveDispute` requires validator approvals
    /// reaching `ceil(active_count * bps / 10000)` of the active validator set;
    /// there is no personal resolver address. `bps` must be `1..=10000`.
    #[serde(default)]
    pub inference_settlement_dispute_threshold_bps: Option<u16>,

    /// Consistency/plurality settlement mode activation gate (issue #77). `None`
    /// (default) = consistency mode is dormant: an `OpenSession` that requests a
    /// consistency config is rejected `Failed(361)`, and existing single-verifier
    /// v1 claims are unaffected. When `Some(h)` and `block_height >= h`, sessions
    /// may opt into a consistency rule and matured claims are evaluated against it.
    /// Independent of `inference_settlement_enabled_from_height` — consistency is a
    /// stricter claim rule layered on top of enabled settlement. `#[serde(default)]`
    /// keeps existing `genesis.json` dormant.
    #[serde(default)]
    pub inference_settlement_consistency_enabled_from_height: Option<u64>,

    /// Verifier bonding + slashing activation gate (issue #78). `None` (default) =
    /// bonding is dormant: bond-registry operations are rejected free (`Failed(364)`,
    /// no fee) and a session that requests a `bond_requirement` fails `Failed(364)`.
    /// Sessions without a bond requirement are unaffected. When `Some(h)` and
    /// `block_height >= h`, verifiers may register bonds and bond-required sessions
    /// enforce/slash. Independent of `inference_settlement_enabled_from_height`
    /// (bonding layers on enabled settlement). `#[serde(default)]` keeps existing
    /// `genesis.json` dormant.
    #[serde(default)]
    pub inference_verifier_bonding_enabled_from_height: Option<u64>,

    /// Unbonding delay (blocks) between `BeginVerifierUnbond` and a permitted
    /// `WithdrawVerifierBond` (issue #78). Only consulted once bonding is enabled.
    #[serde(default = "default_inference_verifier_unbonding_period_blocks")]
    pub inference_verifier_unbonding_period_blocks: u64,

    // ─── Dormant compute-pool / beacon activation gates ────────────────────
    // Minimal typed foundation for the ecosystem-devnet genesis (issue #118).
    // Both gates mirror the existing `*_enabled_from_height` idiom and stay
    // dormant (`None`). They are FAIL-CLOSED: they must remain `None` until
    // their required typed parameter structures exist — `ComputePoolParams`
    // (blocked on B0 #123 + C1 #130) and `BeaconParams` (blocked on BR1 #127).
    // No parameter struct, economic value, `Some(0)`, or `Some(h)` is
    // introduced here; enforcement lives in `ChainParams::validate()`.
    /// Compute-pool subprotocol activation gate. `None` (default) = dormant.
    /// Fail-closed: a `ChainParams` deserialized in isolation *may* hold
    /// `Some(h)`, but every genesis loaded through the authoritative
    /// `Genesis::validate()` path rejects any `Some(_)` until the
    /// `ComputePoolParams` surface + its validation exist.
    #[serde(default)]
    pub compute_pool_enabled_from_height: Option<u64>,

    /// Generic application-journal activation gate.
    ///
    /// **This journal's OWN gate.** It is deliberately not
    /// [`Self::compute_pool_enabled_from_height`] or
    /// [`Self::beacon_enabled_from_height`]: those two gate dormant consensus
    /// subsystems, they stay closed, and `Genesis::validate` rejects any
    /// `Some(_)` for them. Reusing one of those to switch on undo-journal
    /// enforcement would have tied a node-local storage decision to a consensus
    /// activation that changes which state a block commits.
    ///
    /// # What it gates, and what it does NOT
    ///
    /// It does **not** gate WRITING. `AcceptedCandidate::publish` writes a
    /// record for every block it publishes, with no gate to leave unset — that
    /// ungatedness is the specific defect this journal exists not to repeat, and
    /// it is pinned by
    /// `producer/the_write_side_is_ungated_so_no_configuration_can_leave_it_unwritten`.
    ///
    /// It gates the height from and above which a REVERT must find a record,
    /// and above which the generic journal — not the four legacy per-subsystem
    /// diffs — is the authoritative undo record for a block.
    ///
    /// * `None` (the default and the production rule) — **observed from the
    ///   chain**: the boundary is the lowest height for which this database
    ///   holds a record. A node that upgrades at height H publishes records from
    ///   H upward, so the lowest stored height IS where its journal history
    ///   begins, and the rule is right across an upgrade without anyone choosing
    ///   a number. A hardcoded height cannot be: too low demands records for
    ///   blocks an older binary published, too high leaves a window in which
    ///   nothing is required. `None` here is therefore NOT "off"; there is no
    ///   off.
    /// * `Some(h)` — **pinned**: every node answers "from when is a record
    ///   required" with `h` rather than with its own upgrade height. For a
    ///   deployment that wants a uniform, operator-visible boundary.
    ///
    /// # Not consensus
    ///
    /// The records are node-local: never hashed into a block, never folded into
    /// a state root, never sent over the wire. Two nodes disagreeing about this
    /// value cannot fork on the difference — one of them simply refuses a reorg
    /// the other would perform. That is why `Genesis::validate` admits `Some(_)`
    /// here, unlike the two dormant subsystem gates beside it.
    ///
    /// # Except once the account commitment depends on it
    ///
    /// [`Self::account_root_enabled_from_height`] folds account state into the
    /// authoritative block state root. From that height on, a node that cannot
    /// restore account rows during a reorg cannot agree about the root either.
    /// [`ChainParams::validate`] therefore enforces
    /// `application_journal_enabled_from_height <= account_root_enabled_from_height`
    /// and rejects `None` here whenever the account gate is open — a
    /// node-local, observed boundary is not a foundation a consensus commitment
    /// may stand on. Both `None` remains legal and is the production default.
    #[serde(default)]
    pub application_journal_enabled_from_height: Option<u64>,

    /// Threshold-BLS beacon activation gate. `None` (default) = dormant.
    /// Fail-closed: a `ChainParams` deserialized in isolation *may* hold
    /// `Some(h)`, but every genesis loaded through the authoritative
    /// `Genesis::validate()` path rejects any `Some(_)` until the
    /// `BeaconParams` surface + its validation exist.
    #[serde(default)]
    pub beacon_enabled_from_height: Option<u64>,

    /// BR1 randomness-beacon threshold/fault parameters (issue #127). `None`
    /// (default) = the typed surface is absent. When `Some`, it is VALIDATED at
    /// genesis load ([`BeaconParamsConfig::validate`], the draft §7.4 inequalities),
    /// so an inconsistent config is rejected. **The params surface existing does NOT
    /// activate the beacon:** [`Self::beacon_enabled_from_height`] stays `None` and
    /// `validate()` still rejects any `Some(_)` gate. This lets an operator declare
    /// the (audited, ratified) parameters ahead of a future coordinated activation
    /// without opening the gate. No economic magnitude or activation height here.
    #[serde(default)]
    pub beacon_params: Option<BeaconParamsConfig>,

    /// C1 compute-pool parameters (issue #215): the ratified
    /// `ComputePoolParamsV1` field list. `None` (default) = the typed surface
    /// is absent. When `Some`, every field is required (no compiled default
    /// exists for any of them) and the value is STRUCTURALLY validated at
    /// genesis load ([`ComputePoolParamsV1::validate`]), then against #129
    /// retention relations 1 and 2 ([`compute_pool_retention_inputs`]); no
    /// economic policy is asserted. **Declaring it does NOT activate the compute pool:**
    /// [`Self::compute_pool_enabled_from_height`] stays `None` and `validate()`
    /// still rejects any `Some(_)` gate. Nothing executes or commits state from
    /// these values today; the consensus configuration commits their canonical
    /// encoding under the schema-2 field `0x0720`. A node whose recorded
    /// configuration is still schema 1 refuses to start with them declared
    /// until its operator moves the record to schema 2.
    ///
    /// [`ComputePoolParamsV1::validate`]: sumchain_primitives::compute_pool_params::ComputePoolParamsV1::validate
    #[serde(default)]
    pub compute_pool_params: Option<sumchain_primitives::compute_pool_params::ComputePoolParamsV1>,

    /// BR1 randomness-beacon height→epoch **schedule** (issue #127). `None` (default)
    /// = absent. When `Some`, it is VALIDATED at genesis load
    /// (`BeaconSchedule::validate`: `epoch_length ≥ 1`, strictly-ordered phase offsets
    /// inside the epoch). It is the authoritative, deterministic map from block height
    /// to `(epoch, phase, cutoffs)` the executor uses for membership selection, tx
    /// validation, persistence keys, and replay domains. **It is NOT an activation
    /// height:** the gate ([`Self::beacon_enabled_from_height`]) stays `None` and
    /// `validate()` still rejects any `Some(_)` gate; the schedule is frozen config
    /// that may be declared ahead of a future coordinated activation.
    #[serde(default, deserialize_with = "strict_json::opt_beacon_schedule")]
    pub beacon_schedule: Option<sumchain_primitives::beacon_schedule::BeaconSchedule>,

    /// SRC-201 sponsored public-key registration activation gate (issue #145).
    ///
    /// This is a fully-implemented ACTIVATION gate, NOT a dormant-until-built
    /// gate: `None` (default) means the `RegisterPublicKeySponsoredV1` operation
    /// is unavailable and rejects free (`Failed(390)`, no fee, no state) at the
    /// state executor; `Some(h)` permits execution only when
    /// `block_height >= h`. Because it enables real block-ordered execution, it
    /// is deliberately NOT part of the reject-all [`ChainParams::validate`]
    /// (which only guards subsystems whose typed parameter surface does not yet
    /// exist — compute-pool / beacon). Enforcement lives in the state executor's
    /// gate check, mirroring `omninode_sponsored_attestation_enabled_from_height`
    /// and the other `*_enabled_from_height` activation idioms.
    ///
    /// Production-safe default `None`. Activation is a coordinated,
    /// mixed-version-forbidden validator upgrade: every validator must run the
    /// identical reviewed binary and observe the same chosen height BEFORE it is
    /// reached. Never set to `Some(_)` in a committed genesis in this branch.
    /// `#[serde(default)]` keeps every existing genesis file parse-compatible.
    #[serde(default)]
    pub messaging_sponsored_registration_enabled_from_height: Option<u64>,

    /// NFT block denial becomes a charged failure.
    ///
    /// Below the gate, an NFT operation that violates a block-level rule — a bad
    /// royalty, draining the sender inside the block — returns
    /// `StateError::BlockValidation` and makes the whole block unexecutable. At
    /// and above it the same conditions produce a `Failed` receipt that charges
    /// the sender and leaves the block valid.
    ///
    /// Two nodes that disagree about this height disagree about whether a block
    /// EXISTS, not merely about its root: the ungated node produces no block at
    /// all where the gated one produces a block carrying a failed receipt.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub nft_receipt_failure_enabled_from_height: Option<u64>,

    /// Registration stake is held instead of destroyed.
    ///
    /// Below the gate the stake debited at registration is credited to nobody and
    /// leaves the money supply. At and above it the stake is held by a keyless
    /// escrow address and refunded exactly once on deactivation.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub docclass_stake_escrow_enabled_from_height: Option<u64>,

    /// The DocClass identity index gets a key of its own.
    ///
    /// Below the gate the identity index shares a 32-byte key space in which two
    /// different subjects can collide. At and above it writes use a tagged
    /// 33-byte key no legacy key can equal; reads still fall back to the legacy
    /// key, so a collision committed BEFORE activation stays.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub docclass_subject_index_split_enabled_from_height: Option<u64>,

    /// Only the issuer may revoke a DocClass credential.
    ///
    /// Below the gate revocation standing is unchecked.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub docclass_revocation_standing_enabled_from_height: Option<u64>,

    /// Healthcare operations check the authority they were specified with.
    ///
    /// Below the gate the authorization rules in the subsystem's own specification
    /// are not enforced, so an operation can be performed by a party with no
    /// standing to perform it.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub healthcare_authorization_enabled_from_height: Option<u64>,

    /// Legal consolidate, transfer and supersession check authority.
    ///
    /// Below the gate these four operations accept any sender. Supersession in
    /// particular is three conditions and not one: the sender must hold the old
    /// record, the replacement must be issued by the sender, and it must concern
    /// the same subject — otherwise supersession is a way to overwrite someone
    /// else's record.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub legal_authorization_enabled_from_height: Option<u64>,

    /// A revoked finance issuer stops being an issuer.
    ///
    /// Below the gate revocation is recorded and then ignored by the operations
    /// that should consult it.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub finance_authorization_enabled_from_height: Option<u64>,

    /// A revoked employment issuer stops being an issuer.
    ///
    /// Below the gate revocation is recorded and then ignored by the operations
    /// that should consult it.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub employment_authorization_enabled_from_height: Option<u64>,

    /// Property operations bind to the row and the registry.
    ///
    /// Below the gate an operation need not be performed by a party the row or the
    /// registry gives standing to.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub property_authorization_enabled_from_height: Option<u64>,

    /// Tax operations bind to the row and the registry.
    ///
    /// Below the gate an operation need not be performed by a party the row or the
    /// registry gives standing to.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub tax_authorization_enabled_from_height: Option<u64>,

    /// Eight subsystems see the block's timestamp instead of a literal zero.
    ///
    /// Below the gate eight subsystems are handed `0` where the block's timestamp
    /// belongs, so every time-dependent rule in them evaluates at the epoch —
    /// a prescription validity window, for instance, is checked at time zero.
    /// At and above it they receive the real block timestamp.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub subsystem_block_timestamp_enabled_from_height: Option<u64>,

    /// Subsystem event rows are keyed by the transaction that produced them.
    ///
    /// Below the gate every dispatch arm hands the subsystem executors a literal
    /// `0` where the transaction's index within its block belongs. DocClass
    /// events are keyed `height || tx_index || event_index` and messaging events
    /// `recipient || height || tx_index`, so every event a block produces lands
    /// at one key and only the LAST survives: the family holds one row per block
    /// and every earlier event is silently overwritten. At and above the gate
    /// each arm passes the transaction's real index and the rows stop colliding.
    ///
    /// Distinct from `subsystem_block_timestamp_enabled_from_height` on purpose.
    /// That gate changes the CONTENTS of rows across eight subsystems and moves
    /// time-dependent validity with it; this one changes the KEYS and the COUNT
    /// of rows in two families, and therefore the size of a block's write set,
    /// which the candidate ceiling can refuse. They are different defects with
    /// different blast radii, and an operator must be able to sequence them.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub subsystem_tx_index_enabled_from_height: Option<u64>,

    /// A transaction's sizing inputs are bounded BEFORE the value they size is
    /// built.
    ///
    /// Below the gate an accumulating structure is decoded, appended to and
    /// re-encoded in full before `view.put` charges one byte against the
    /// candidate ceiling, and the payload that drives it is `bincode`-decoded
    /// with no length check ahead of it. So the ceiling bounds what a block may
    /// COMMIT; it bounds nothing about what one refused transaction may
    /// ALLOCATE. Measured at the release configuration -- a 1 GiB ceiling and
    /// 2,000,000-byte blocks -- one `AddKey` against a committed DocClass
    /// identity row peaks at 4.00x the row's size and churns 5.00x, and one
    /// such transaction grows that row by 1,899,873 bytes for one `min_fee`,
    /// so the row reaches the largest size a single write can still commit in
    /// a few hundred blocks and the transaction after that peaks above two
    /// gibibytes on its way to being refused.
    ///
    /// At and above the gate three checks fire before the allocation: a
    /// subsystem payload longer than `MAX_SUBSYSTEM_PAYLOAD_BYTES` is refused
    /// before it is decoded; a stored row whose encoding is longer than
    /// `MAX_ACCUMULATING_ROW_BYTES` is refused before it is decoded, which
    /// stops the row growing any further; and an NFT `BatchMint` naming more
    /// than `MAX_NFT_BATCH_MINT_REQUESTS` tokens is refused before the loop
    /// that rebuilds the owner index once per request.
    ///
    /// The limits themselves are binary constants, NOT fields here. An
    /// activation height is a number validators must agree on and this digest
    /// covers it; a size limit is a number validators must agree on and this
    /// digest does NOT cover anything that is not an `Option<u64>` gate. Two
    /// validators holding different limits would split at the first transaction
    /// between them, with nothing to compare. So the limit lives where the rest
    /// of the reviewed binary lives and only the height is configured.
    ///
    /// One field for both subsystems because it is one rule at one seam, and
    /// because a partial activation leaves the cheapest vector open -- an
    /// attacker refused by the DocClass bound simply moves to the NFT one.
    /// There is no configuration in which an operator wants one and not the
    /// other.
    ///
    /// Agreement's two accumulating indexes (ACTIVATION-AUDIT row AL-5) are a
    /// THIRD reader of the same field, added for the same reason: the party
    /// index and the executor index decode, append to and re-encode a whole
    /// stored row before `view.put` accounts for a byte, which is the rule
    /// above word for word, and an attacker refused by the DocClass or NFT
    /// bound moves to the Agreement one for the price of one `min_fee`.
    ///
    /// Employment's five accumulating indexes (ACTIVATION-AUDIT row AL-2) and
    /// Finance's four (row AL-4) are the FOURTH and FIFTH readers, on that same
    /// argument rather than on a new one. `v_put_credential` appends to three
    /// rows and `v_put_attestation` to two; `v_put_issuer`,
    /// `v_put_address_proof`, `v_put_bank_standing` and `v_put_kyc_attestation`
    /// append to one each. Every one of those decodes a whole stored row,
    /// pushes one entry and re-encodes the whole row before the candidate
    /// ceiling sees a byte — the sentence above, in two more subsystems — and
    /// each is reachable for one `min_fee` by any registered active issuer,
    /// which is the cheapest of the five. Activating the DocClass, NFT and
    /// Agreement bounds and not these two would close three vectors and leave
    /// the cheapest two open, which is the argument this comment already makes
    /// twice. The row BYTES are bounded, not the entry count, for the reason
    /// `MAX_ACCUMULATING_ROW_BYTES` gives: bounding the bytes subsumes it.
    ///
    /// The Finance jurisdiction index is now read by BOTH halves of this gate
    /// and they are independent: `MAX_INDEX_KEY_TEXT_BYTES` bounds the KEY
    /// `RegisterIssuer` writes, `MAX_ACCUMULATING_ROW_BYTES` bounds the VALUE
    /// it appends to, and a short jurisdiction code naming a row that has
    /// already accumulated a megabyte of addresses passes the first and must
    /// not pass the second.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub subsystem_allocation_bound_enabled_from_height: Option<u64>,

    /// One transaction's own logical write set is bounded, independently of
    /// the block's.
    ///
    /// `sumchain_state::MAX_BLOCK_WRITE_SET_BYTES` bounds a BLOCK's write set,
    /// and it cannot bound a transaction. A block's write set is not bounded by
    /// the block's size, because a read-modify-write charges the PRE-IMAGE of a
    /// row the block does not carry: a hundred-byte `AddKey` against a
    /// one-megabyte row charges two megabytes, and a `max_block_bytes` block
    /// holds a thousand of them.
    ///
    /// Below this gate the consequence lands on the whole block. The overlay
    /// refuses the write, the error leaves `execute_tx`, and
    /// `execute_block`'s loop propagates it — so ONE transaction makes the
    /// block unexecutable. On an importing node that is a correct refusal; on a
    /// PROPOSER it is a permanent halt, because `create_block` returns before
    /// signing, the mempool's selection is non-destructive and ordered by fee,
    /// and the same transaction is therefore selected first on every subsequent
    /// tick.
    ///
    /// At and above it, the transaction executes inside an overlay scope
    /// bounded by `sumchain_state::MAX_TX_WRITE_SET_BYTES`. Crossing the bound
    /// rolls that transaction's writes back — leaving the candidate exactly as
    /// the transaction found it — and yields a failed receipt that still pays
    /// the fee and advances the nonce, so the work is charged for. The block
    /// survives.
    ///
    /// The LIMIT is a binary constant and only the HEIGHT is configured, for
    /// the reason `sumchain_state::MAX_BLOCK_WRITE_SET_BYTES` gives at length:
    /// [`ChainParams::activation_heights`] and the activation digest cover
    /// `Option<u64>` gates and nothing else, so a configurable limit would be a
    /// consensus-relevant number that nothing in this tree compares between two
    /// validators.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared — including the halt
    /// above, which is a defect this gate schedules the repair of rather than
    /// one it repairs by existing.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub subsystem_tx_write_set_bound_enabled_from_height: Option<u64>,

    /// The Tax proof store and its subject index stop disagreeing.
    ///
    /// Three defects that share one invariant, and therefore one height
    /// (ACTIVATION-AUDIT rows OV-1, OV-2 and OV-3):
    ///
    ///   * `IssueClaim` is a blind overwrite. The proof id is chosen by the
    ///     sender, so any active issuer replaces any existing proof, and the
    ///     replaced proof's subject-index entry is left pointing at a row whose
    ///     subject is now somebody else's.
    ///   * `RevokeClaim` reads its 32-byte payload field as a PROOF ID while
    ///     calling it a subject nullifier, so a revocation naming a subject
    ///     finds nothing and a revocation naming a proof id succeeds.
    ///   * deleting a proof removes the proof row and leaves the subject-index
    ///     entry, so the index grows without bound and points at rows that are
    ///     gone.
    ///
    /// At and above the gate `IssueClaim` refuses a proof id already present,
    /// `RevokeClaim` resolves its payload through the subject index and revokes
    /// every proof recorded for that subject, and each deletion removes the
    /// matching index entry. Separating them would leave the subsystem
    /// inconsistent in a new way rather than an old one: index cleanup without
    /// the keying fix cleans the wrong subject, and the keying fix without index
    /// cleanup makes the dangling entries accumulate faster.
    ///
    /// The full statement of the rule is on
    /// `TaxExecutor::proof_lifecycle_activation`, the one accessor that reads
    /// this field.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    ///
    /// This declaration carried neither a doc comment nor its `#[serde(default)]`
    /// when it was found, alone among the gates: the merge that added it landed
    /// the field line and lost the block above it. `Option<u64>` is defaulted by
    /// serde whether the attribute is present or not — which is why
    /// `state/a_genesis_written_before_these_fields_still_parses_dormant` passed
    /// over it and why nothing had caught this — so the loss was documentation
    /// and consistency and not behaviour. Restored rather than left, because
    /// the next reader has no way to tell a deliberate omission from a scar.
    #[serde(default)]
    pub tax_proof_lifecycle_enabled_from_height: Option<u64>,

    /// An NFT approval or metadata rewrite answers to the same authority a
    /// transfer does.
    ///
    /// Three defects that are one question — which state does a token-mutating
    /// arm consult before it writes — and therefore one height
    /// (ACTIVATION-AUDIT rows OV-12, OV-13 and OV-14):
    ///
    ///   * `UpdateMetadata` accepts the token's CREATOR, which never changes, so
    ///     the minter rewrites the metadata of a token it sold, for the life of
    ///     the token.
    ///   * the `locked` flag is read by transfer and burn only, so a locked
    ///     token is still approvable and its metadata still rewritable.
    ///   * `Approve` never reads the collection, so an approval is recorded on a
    ///     token in a collection that forbids transfers.
    ///
    /// At and above the gate `UpdateMetadata` requires the current owner, and
    /// both `Approve` and `UpdateMetadata` refuse a locked token, and `Approve`
    /// refuses a non-transferable collection. Activating a subset leaves the
    /// hole the other two describe: an owner-only metadata rule still lets a
    /// locked token be rewritten, and a lock check on approval is worth nothing
    /// while the collection that forbids transfers is never read.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub nft_token_authority_enabled_from_height: Option<u64>,

    /// Agreement signature rows and the parties' `signed` flags agree.
    ///
    /// Two halves of one invariant, and therefore one height (ACTIVATION-AUDIT
    /// rows OV-28 and OV-29):
    ///
    ///   * a signature naming a party the agreement does not bind is stored
    ///     anyway, and rewrites the agreement row while flipping no flag;
    ///   * `RevokeSignature` deletes the signature row and leaves the party's
    ///     `signed` flag set, so an agreement stays `Executed` with the
    ///     signature that executed it gone.
    ///
    /// At and above the gate a signature must name a bound party, and revoking
    /// one clears that party's flag and returns an agreement that was `Executed`
    /// only because it was fully signed to `PendingSignatures`. Activating
    /// either alone leaves the two records disagreeing: flag-clearing without
    /// the party check can clear a flag some other signature set, and the party
    /// check without flag-clearing still lets a revocation strand an `Executed`
    /// status.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub agreement_signature_integrity_enabled_from_height: Option<u64>,

    /// A Healthcare write consults the row it is about to change.
    ///
    /// Two arms that write unconditionally, and therefore one height
    /// (ACTIVATION-AUDIT rows OV-17 and OV-20):
    ///
    ///   * `RenewMembership` sets `status = Active` whatever the status was, so
    ///     a membership terminated a transaction earlier is active again by the
    ///     end of the block;
    ///   * `RemoveNetworkAffiliation` and `RemoveDependent` write the row and
    ///     the index whether or not the thing being removed was ever there, so
    ///     removing an affiliation a provider never had CREATES an empty index
    ///     row and bumps `updated_at` on a row nothing changed.
    ///
    /// At and above the gate renewal refuses a membership that is `Cancelled`,
    /// `Terminated` or `Expired` — the statuses a renewal must not silently
    /// undo — and both removals are no-ops when there is nothing to remove.
    /// They share a height because they are one rule stated twice: a write arm
    /// must read the row before it decides, and an operator who enabled one
    /// while leaving the other would still be running a subsystem whose writes
    /// do not depend on what is there.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub healthcare_state_precondition_enabled_from_height: Option<u64>,

    /// A `VerifyProof` transaction stops reporting success for a proof that
    /// does not exist.
    ///
    /// **RETIRED AND SUPERSEDED by
    /// `subsystem_proof_unsupported_enabled_from_height`.** No
    /// execution path reads this field any longer. It removed two of the three
    /// false positives below and kept the third: above it, a payload naming a
    /// proof the subsystem happens to hold still returned SUCCESS from an
    /// operation called `VerifyProof`, which is read downstream as "verified"
    /// — and presence is not verification. The field, its accessor and its rows
    /// in every gate table are kept rather than deleted, because removing a
    /// declared field changes the activation digest's field set for a gate no
    /// chain has ever opened; setting it now changes nothing. The paragraphs
    /// below are the reasoning as it stood and are kept rather than rewritten,
    /// because the disagreement is the record.
    ///
    /// **This gate does not make anything verify a proof.** No proof verifier
    /// exists in this tree: nothing consumes `proof_data` against
    /// `public_inputs`, in any subsystem. What the six arms do below the gate
    /// (ACTIVATION-AUDIT rows AU-6, AU-12, AU-17, AU-20, AU-26 and AU-29, the
    /// same defects as PR-1 to PR-6) is deduct, credit, increment and return
    /// SUCCESS, without reading the payload at all — so a receipt says a proof
    /// verified when the chain holds no such proof, and a relying party reading
    /// receipts cannot tell the two apart. At and above the gate the payload
    /// must be the 32 bytes of a proof id and that proof must be present in the
    /// subsystem's proof family, or the operation is a failed receipt. What
    /// remains true above the gate is that presence is not verification, and
    /// the rows stay open on that half.
    ///
    /// Defining the payload as the proof id is a choice, and it is recorded as
    /// one: `crates/sumchain-wire` declares no request type for a `VerifyProof`
    /// payload, so `data` is free bytes today and the only reading under which
    /// the operation names anything at all is that it names the proof. The same
    /// choice was made, and recorded, for the `RevokeClaim` payload of
    /// `tax_proof_lifecycle_enabled_from_height`.
    ///
    /// ONE field for six subsystems, for the reason
    /// `subsystem_block_timestamp_enabled_from_height` is one field for eight:
    /// it is one rule, the six arms are character-for-character identical, and
    /// the blast radius is identical on both sides — a transaction that was a
    /// success receipt becomes a failed one. There is nothing to sequence, and
    /// an operator who closed five of the six would be shipping a chain in
    /// which the meaning of `VerifyProof` depended on which subsystem was
    /// asked.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub subsystem_proof_presence_enabled_from_height: Option<u64>,

    /// An NFT arm that writes metadata or a collection config applies the rules
    /// the CREATION arm applies.
    ///
    /// Three defects that are one question — does a later-write path enforce
    /// what the creation path enforces — and therefore one height
    /// (ACTIVATION-AUDIT rows OV-10, the first half of RY-2, and the
    /// zero-owner hazard recorded under RY-3):
    ///
    ///   * `execute_mint` checks `max_metadata_bytes` and charges
    ///     `storage_fee_per_byte`; `UpdateMetadata` takes the payload verbatim
    ///     as the new metadata with neither check, and `BatchMint` clones
    ///     per-request metadata with neither check, for any number of requests.
    ///     Both of those `ChainParams` values are SET in the release
    ///     `genesis.json` — `max_metadata_bytes: 16384`,
    ///     `storage_fee_per_byte: 100` — and bypassed on two of the three arms
    ///     that write metadata, so the chain's own stated limits apply to one
    ///     third of the paths that reach them.
    ///   * collection creation zeroes `royalty_recipient` when `royalty_bps` is
    ///     zero; `UpdateCollectionConfig` has no such rule and sets a recipient
    ///     on a collection that pays no royalty anyway.
    ///   * collection creation sets `owner` to the sender, so no collection is
    ///     ever created ownerless; `TransferCollectionOwnership` accepts
    ///     `Address::ZERO` — this tree's null sentinel, the value the same
    ///     creation arm writes into `royalty_recipient` to mean "none" — and a
    ///     collection left owned by it can never be reconfigured and, while
    ///     `owner_only_minting` is set, never minted in again, by anybody, at
    ///     any height, with no operation in the subsystem that undoes it.
    ///
    /// At and above the gate `UpdateMetadata` and `BatchMint` enforce the size
    /// limit and the per-byte storage fee, `UpdateCollectionConfig` refuses
    /// a recipient for a royalty of zero, and `TransferCollectionOwnership`
    /// refuses `Address::ZERO`. One height because they are one
    /// asymmetry: activating the metadata half alone would leave a collection
    /// whose config still accepts a field creation rejects, and activating the
    /// royalty half alone would leave the two metadata arms writing rows the
    /// chain says are too large. All three change a success receipt into a
    /// failed one and none can abort a block, so there is nothing to
    /// sequence.
    ///
    /// **This does not make a royalty payable.** RY-1 — a royalty recorded and
    /// never paid by any transfer — is untouched, and so is the half of RY-2
    /// that observes `NftUpdateCollectionConfigData` carries no
    /// `new_royalty_bps` at all: that is a wire change, not an executor change.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub nft_update_path_parity_enabled_from_height: Option<u64>,

    /// An operation that writes nothing stops reporting success.
    ///
    /// Three arms in three subsystems that charge the fee, advance the nonce
    /// and return a SUCCESS receipt having changed no row the operation names
    /// (ACTIVATION-AUDIT rows OV-6, OV-25 and OV-30):
    ///
    ///   * Legal `ConsolidateCase` repeated on a pair already consolidated:
    ///     `v_add_related_case` is `contains`-gated, so the append is skipped
    ///     and the primary case's `updated_at` — written only inside that
    ///     branch — is not written either;
    ///   * DocClass `UpdateCredential` writes nothing at all: after its
    ///     authorization check it deducts, credits, increments and returns,
    ///     with no `v_put_*` of any kind and no event;
    ///   * Agreement `AddParty` and `RemoveParty`, whose whole body is the
    ///     deduct, the credit, the increment and `success()`, under a comment
    ///     saying they "would require updating agreement parties".
    ///
    /// At and above the gate each returns a failed receipt instead. ONE height
    /// for the three, on the `subsystem_block_timestamp_enabled_from_height`
    /// argument rather than the per-subsystem one: it is a single rule about
    /// what a receipt MEANS, the blast radius is identical on all three sides
    /// (a success receipt becomes a failed one and no block can abort), and an
    /// operator who activated one of the three would be shipping a chain where
    /// a success receipt means "the operation happened" in Legal and "the fee
    /// was taken" in Agreement.
    ///
    /// **A failed receipt, not an implementation.** This does not make
    /// `AddParty` add a party or `UpdateCredential` update a credential: those
    /// need an operation semantics the subsystems do not define, and inventing
    /// one inside an executor would be a rule nobody set. What it removes is
    /// the receipt that says an absent effect happened.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub subsystem_no_op_receipt_enabled_from_height: Option<u64>,

    /// From this height, a peer must have DECLARED a protocol digest equal to
    /// ours before it may take part in consensus.
    ///
    /// # The gap this closes
    ///
    /// `sumchain_state::protocol_digest` refuses a peer that declares a
    /// DIFFERENT digest and admits a peer that declares NOTHING. Admitting
    /// silence is what makes the mechanism deployable: every validator running
    /// today predates the handshake, answers it with an inbound failure, and
    /// must stay exactly as usable as it is now.
    ///
    /// It stops being correct the moment a rule actually changes. Above the
    /// first remediation activation, an undeclared peer is indistinguishable
    /// from an incompatible one — both are nodes this binary cannot show it
    /// agrees with — and the difference between them now decides whether a
    /// block is valid.
    ///
    /// So the policy has two phases and this field is the boundary:
    ///
    /// | height | undeclared peer |
    /// |---|---|
    /// | below this, or this field unset | may participate, exactly as today |
    /// | at or above this | may not propose, vote, or move fork choice |
    ///
    /// A peer that declared a MATCHING digest participates in both phases; a
    /// peer that declared a DIFFERENT one participates in neither. Only the
    /// undeclared peer's treatment depends on this height.
    ///
    /// # Why it lives here rather than in the binary
    ///
    /// Two nodes holding different values partition the network: the one with
    /// the lower height refuses peers the other still talks to. That is the
    /// definition of a value that must be coordinated and comparable, which is
    /// what `ChainParams` plus [`ChainParams::activation_heights`] is for — the
    /// field is folded into the activation digest and therefore into the
    /// protocol digest, so a disagreement about WHEN to enforce is itself
    /// reported by the mechanism it configures.
    ///
    /// # The ordering constraint, enforced at load
    ///
    /// It must be at or below the first activation of any of the twenty
    /// [`REMEDIATION_GATES`], and it must be SET if any of them is:
    /// enforcement that begins after the rules changed protects nothing, and
    /// [`Genesis::validate`] refuses both shapes rather than leaving an
    /// operator to notice.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this field existed carries.
    /// `None` means phase one forever: no peer is ever refused for silence, so
    /// a node built from this commit peers exactly as a node built before it.
    #[serde(default)]
    pub peer_protocol_declaration_required_from_height: Option<u64>,
    /// A DocClass issuer stops being the author of its own authority.
    ///
    /// One rule, stated once (ACTIVATION-AUDIT row AU-34): `UpdateIssuer`
    /// deserializes a whole `DocClassIssuer` from the sender's payload and
    /// writes it over the registry row, so the registered issuer grants itself
    /// any subcode, declares any jurisdiction, and — the sharpest of the three
    /// — a SUSPENDED issuer restores itself to `Active` with one transaction.
    /// The stake half of the same wholesale write is already closed under
    /// [`Self::docclass_stake_escrow_enabled_from_height`]; this is the rest of
    /// it.
    ///
    /// At and above the gate `UpdateIssuer` keeps the recorded values of the
    /// five fields that decide what an issuer may do — `status`,
    /// `authorized_subcodes`, `jurisdictions`, `issuer_type` and
    /// `registered_at` — and writes only the descriptive ones the registry does
    /// not consult (`name`, `keys`, `metadata`, `updated_at`).
    ///
    /// ONE field for all five, because `v_can_issue_subcode` asks them as one
    /// question and so does the revocation-standing check: freezing `status`
    /// while leaving `authorized_subcodes` writable stops a suspended issuer
    /// reactivating itself and still lets an active one grant itself every
    /// subcode in the standard, and freezing the subcodes while leaving
    /// `jurisdictions` writable stops nothing at all, because an empty
    /// `jurisdictions` list already means "everywhere". An operator who
    /// activated a subset would be running a registry that is authoritative
    /// about some of an issuer's authority and stenographic about the rest,
    /// which is a state this tree has never been in and nobody has reasoned
    /// about.
    ///
    /// **What this gate deliberately does not add:** a path that legitimately
    /// changes an issuer's authority. There is none in this tree — the only
    /// writes to those fields are registration and this arm — so above the gate
    /// an issuer's authority is fixed at registration and can be ended by the
    /// admin's `DeactivateIssuer` and in no other way. Narrowing was considered
    /// and left out: a one-way narrow with no granting counterpart is a
    /// trapdoor, and offering it would be a new governance surface rather than
    /// a repair.
    /// An NFT receipt reports the fee the NFT executor actually took.
    ///
    /// ACTIVATION-AUDIT row OV-9. `NftExecutor::execute_ungated` calls
    /// `deduct_fee` BEFORE the dispatch match, so every guard below it refuses
    /// a transaction whose fee is already spent and whose nonce has already
    /// advanced. The receipt the block executor writes for that refusal says
    /// `fee_paid: 0`. The state and the receipt therefore disagree on every
    /// failed NFT transaction: the balance moved, the proposer was credited,
    /// and the receipt denies it.
    ///
    /// At and above the gate a failed NFT receipt carries the fee that was
    /// taken. It is still `0` for the one refusal that never reached
    /// `deduct_fee`'s writes -- an insufficient balance -- because there the
    /// receipt's zero is true.
    ///
    /// Its own height, not `nft_receipt_failure_enabled_from_height`'s. That
    /// gate decides whether a block EXISTS; this one changes a number in a
    /// receipt of a block that exists either way, and the receipts root is in
    /// the header, so it is a consensus change with a strictly smaller blast
    /// radius. An operator must be able to sequence them.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub docclass_issuer_authority_enabled_from_height: Option<u64>,

    /// A DocClass credential's revocation history is a history.
    ///
    /// Two defects that are one invariant, and therefore one height
    /// (ACTIVATION-AUDIT rows OV-23 and OV-24):
    ///
    ///   * `suspend_credential` has no current-status guard, so revoke, then
    ///     suspend, then reactivate returns a REVOKED credential to `Active`,
    ///     and the mirrored `revocation_status` on the credential row follows
    ///     it back;
    ///   * revocation records are keyed by `credential_id || revoked_at_height`,
    ///     so two records for one credential at one height are one row and the
    ///     later write silently replaces the earlier.
    ///
    /// At and above the gate `Revoked` and `Superseded` are terminal — suspend
    /// refuses them, and `reactivate` already refuses anything that is not
    /// `Suspended` — and each record is keyed by its transaction as well as its
    /// height, so a block that writes two records for one credential leaves
    /// two rows.
    ///
    /// They share a height because the guard the first half adds reads its
    /// answer out of the record series the second half repairs. Below the key
    /// widening the series is not a series: at any one height only the last
    /// write survives, so "the credential's current status" is a function of
    /// which transaction in the block wrote last rather than of what the block
    /// did, and a terminal-state guard fed by that is a guard nobody can reason
    /// about. The converse subset is no better: widening the key without the
    /// guard produces a faithful, complete, permanent record of a transition
    /// that should not have been possible.
    ///
    /// The widened key is a NEW key, 44 bytes against the legacy 40, so records
    /// written before activation keep their keys and their bytes; both readers
    /// accept either width and order by the key, under which a legacy record at
    /// a height sorts before a sequenced one at the same height — which is the
    /// order they were written in.
    /// An NFT receipt reports the fee the NFT executor actually took.
    ///
    /// ACTIVATION-AUDIT row OV-9. `NftExecutor::execute_ungated` calls
    /// `deduct_fee` BEFORE the dispatch match, so every guard below it refuses
    /// a transaction whose fee is already spent and whose nonce has already
    /// advanced. The receipt the block executor writes for that refusal says
    /// `fee_paid: 0`. The state and the receipt therefore disagree on every
    /// failed NFT transaction: the balance moved, the proposer was credited,
    /// and the receipt denies it.
    ///
    /// At and above the gate a failed NFT receipt carries the fee that was
    /// taken. It is still `0` for the one refusal that never reached
    /// `deduct_fee`'s writes -- an insufficient balance -- because there the
    /// receipt's zero is true.
    ///
    /// Its own height, not `nft_receipt_failure_enabled_from_height`'s. That
    /// gate decides whether a block EXISTS; this one changes a number in a
    /// receipt of a block that exists either way, and the receipts root is in
    /// the header, so it is a consensus change with a strictly smaller blast
    /// radius. An operator must be able to sequence them.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub nft_charged_receipt_enabled_from_height: Option<u64>,

    /// The two NFT token indexes empty the same way.
    ///
    /// ACTIVATION-AUDIT row OV-15. Emptying an owner's list DELETES the row;
    /// emptying a collection's list WRITES an empty list. Two families that
    /// hold the same kind of value disagree about what "no entries" looks like,
    /// so a node reasoning about state by row presence -- a pruner, a
    /// diff, an archive comparison -- gets a different answer from each, and
    /// the empty rows accumulate one per collection ever emptied and are never
    /// collected.
    ///
    /// At and above the gate emptying a collection's list deletes its row, as
    /// the owner index already does.
    ///
    /// Its own height rather than the receipt gates': this changes which ROWS
    /// exist, so it moves the state root for a transaction whose receipt is
    /// unchanged, and it is the only one of the NFT gates that does.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub docclass_revocation_record_enabled_from_height: Option<u64>,

    /// The subcode a DocClass credential is issued under decides what it is
    /// and what it is checked against.
    ///
    /// Two defects that are one question — what tells the chain which kind of
    /// credential this is — and therefore one height (ACTIVATION-AUDIT rows
    /// OV-27 and D-19b):
    ///
    ///   * `IssueCredential` selects its family by TRIAL DECODE: it tries
    ///     `AcademicCredential`, falls through to `EligibilityAttestation` on
    ///     failure, discards the first error, and never consults the
    ///     `DocSubcode` the transaction envelope declares;
    ///   * the schema validator dispatches on the credential's own `subcode`
    ///     field and covers three of them (810, 811, 812), returning `Valid`
    ///     for every other academic subcode and for every non-academic one, and
    ///     eligibility attestations are never schema-checked on any path at any
    ///     height.
    ///
    /// At and above the gate the envelope's subcode selects the family — an
    /// academic-class subcode decodes as an `AcademicCredential` or fails, 807
    /// decodes as an `EligibilityAttestation` or fails, and any other subcode is
    /// refused — the credential's own `subcode` field must agree with the
    /// envelope's, and the two subcodes the validator had no arm for (813, 814,
    /// 815) and the eligibility family are checked against the same core-field
    /// bounds the covered three are.
    ///
    /// They share a height because activating either alone leaves the
    /// subsystem inconsistent in a way it is not today. Widening the validator
    /// while the family is still chosen by trial decode means the wider
    /// validator is handed whichever shape happened to decode first, so a
    /// payload that decodes as both is validated as the family the sender did
    /// not declare — "the two schemas do not currently cross-decode, and
    /// nothing enforces that they never will" is the whole of OV-27's finding,
    /// and a validator is exactly the thing that makes cross-decoding matter.
    /// Making the envelope authoritative while the validator still returns
    /// `Valid` for everything outside 810–812 means the chain now insists on a
    /// declared type it does not then check, which is a stronger claim about
    /// the credential than it can back.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared. In particular the
    /// validator's own `activation_height` of 385,000 is untouched: below this
    /// gate the three covered subcodes are validated at that height exactly as
    /// before, and nothing else is validated at all. That height itself is moved
    /// only by [`Self::credential_schema_validation_enabled_from_height`] (#277).
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub docclass_credential_schema_enabled_from_height: Option<u64>,

    /// A DocClass identity root records what the chain decided, not only what
    /// the sender asserted.
    ///
    /// ACTIVATION-AUDIT row AU-35, in part. `create_identity_root` checks one
    /// thing -- that `controller == sender` -- and then stores the deserialized
    /// struct verbatim, so any funded account anchors a root claiming any
    /// `subject_commitment`, with any `status`, timestamps and schema hash, all
    /// from the payload. Two halves of that are closed here:
    ///
    ///   * a `subject_commitment` that some OTHER controller has already
    ///     anchored is refused, so a commitment is bound to its first
    ///     controller and a second account cannot anchor a root claiming a
    ///     subject that is already spoken for;
    ///   * `status` is written as `Active` by the executor rather than taken
    ///     from the payload, so a root cannot be created into a lifecycle state
    ///     that only `DeactivateIdentity` and `ReactivateIdentity` are supposed
    ///     to reach.
    ///
    /// They share a height because they are one sentence -- the row is the
    /// registry's, not the payload's -- and because the first-anchor rule is
    /// only worth anything if the row it finds is a row the chain wrote: a
    /// binding check that consults rows whose lifecycle state the sender chose
    /// is a check standing on the thing it is trying to fix.
    ///
    /// **What this does NOT close, and the row stays open on:** nothing binds
    /// the commitment to a PERSON. There is no signature, no external identity
    /// registry and no attestation in this tree to bind it to, so first-anchor
    /// is the strongest rule the available state supports, and it is squatting
    /// resistance rather than authentication. The timestamps
    /// (`created_at`, `updated_at`) are also left from the payload: the
    /// executor's own clock is zero until
    /// `subsystem_block_timestamp_enabled_from_height` opens, so writing them
    /// here would make this gate's repair depend silently on another gate's
    /// height -- which is the failure mode of a gate that ships looking
    /// activated and is not.
    /// The two NFT token indexes empty the same way.
    ///
    /// ACTIVATION-AUDIT row OV-15. Emptying an owner's list DELETES the row;
    /// emptying a collection's list WRITES an empty list. Two families that
    /// hold the same kind of value disagree about what "no entries" looks like,
    /// so a node reasoning about state by row presence -- a pruner, a
    /// diff, an archive comparison -- gets a different answer from each, and
    /// the empty rows accumulate one per collection ever emptied and are never
    /// collected.
    ///
    /// At and above the gate emptying a collection's list deletes its row, as
    /// the owner index already does.
    ///
    /// Its own height rather than the receipt gates': this changes which ROWS
    /// exist, so it moves the state root for a transaction whose receipt is
    /// unchanged, and it is the only one of the NFT gates that does.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub nft_index_symmetry_enabled_from_height: Option<u64>,

    /// An NFT collection id stops being a function of the block clock alone.
    ///
    /// ACTIVATION-AUDIT row CI-1. `CollectionId::new(sender, name, nonce)`
    /// takes the BLOCK TIMESTAMP as its whole nonce, and the NFT arm forwards
    /// the real one. Two blocks that share a timestamp therefore give the same
    /// sender the same id for the same collection name, and the second
    /// creation is refused as a duplicate -- by `Collection already exists`,
    /// which names a collection the sender does not have. A millisecond clock
    /// makes that unlikely rather than impossible: a proposer chooses the
    /// timestamp, block times are not guaranteed to advance it, and nothing in
    /// the executor requires it to.
    ///
    /// At and above the gate the sender's ACCOUNT NONCE is mixed into the
    /// preimage as well. It is consensus state, it is read from the same view
    /// the transaction executes against, and it is already incremented by
    /// `deduct_fee` before the creation arm runs, so two creations by one
    /// sender see two values whatever the clock did.
    ///
    /// **This changes collection IDs.** Every id minted at or above the height
    /// is a different 32 bytes from the one the same transaction would have
    /// produced below it, so activating this is not a rule that quietly starts
    /// applying -- it is a new address space for collections created after the
    /// height. Existing collections are untouched: nothing recomputes an id.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub docclass_identity_binding_enabled_from_height: Option<u64>,

    /// The DocClass issuer-stake rule the chain declares is the rule it
    /// applies.
    ///
    /// ACTIVATION-AUDIT row AU-37, in part. `DocClassParams::require_issuer_stake`
    /// is declared, defaulted to `true`, reported by `docclass_getConfig`, and
    /// read by no execution path: `register_issuer` consults `min_issuer_stake`
    /// alone and enforces it whenever it is non-zero, so an operator who set
    /// `require_issuer_stake: false` is running a chain that still demands the
    /// stake, and one who set it `true` alongside `min_issuer_stake: 0` is told
    /// a stake is required when none is.
    ///
    /// At and above the gate the minimum-stake check at registration runs only
    /// when `require_issuer_stake` is true, which is what the field says.
    ///
    /// **Two of AU-37's three fields are deliberately NOT closed here**, and
    /// the row stays open on them:
    ///
    ///   * `max_credential_validity` is documented "in seconds", while the
    ///     chain's own `Timestamp` is milliseconds and a credential's
    ///     `valid_from` and `expires_at` are payload values bound to no clock
    ///     at all. Comparing their difference against this field would bake in
    ///     a unit contract the tree does not state, and a wrong guess is a
    ///     consensus rule that refuses lawful credentials. It needs the unit
    ///     settled first, which is a specification decision and not a
    ///     remediation.
    ///   * `initial_issuers` is genesis STATE, not a rule an executor can
    ///     apply: honouring it means writing issuer rows into the genesis
    ///     state, which is a path this tree does not have.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub docclass_issuer_stake_requirement_enabled_from_height: Option<u64>,
    /// An NFT collection id stops being a function of the block clock alone.
    ///
    /// ACTIVATION-AUDIT row CI-1. `CollectionId::new(sender, name, nonce)`
    /// takes the BLOCK TIMESTAMP as its whole nonce, and the NFT arm forwards
    /// the real one. Two blocks that share a timestamp therefore give the same
    /// sender the same id for the same collection name, and the second
    /// creation is refused as a duplicate -- by `Collection already exists`,
    /// which names a collection the sender does not have. A millisecond clock
    /// makes that unlikely rather than impossible: a proposer chooses the
    /// timestamp, block times are not guaranteed to advance it, and nothing in
    /// the executor requires it to.
    ///
    /// At and above the gate the sender's ACCOUNT NONCE is mixed into the
    /// preimage as well. It is consensus state, it is read from the same view
    /// the transaction executes against, and it is already incremented by
    /// `deduct_fee` before the creation arm runs, so two creations by one
    /// sender see two values whatever the clock did.
    ///
    /// **This changes collection IDs.** Every id minted at or above the height
    /// is a different 32 bytes from the one the same transaction would have
    /// produced below it, so activating this is not a rule that quietly starts
    /// applying -- it is a new address space for collections created after the
    /// height. Existing collections are untouched: nothing recomputes an id.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub nft_collection_id_nonce_enabled_from_height: Option<u64>,

    /// `VerifyProof` refuses, as UNSUPPORTED, in every subsystem that has one.
    ///
    /// ACTIVATION-AUDIT rows AU-6, AU-12, AU-17, AU-20, AU-26 and AU-29 (= PR-1
    /// to PR-6), plus the Property `VerifyProof` arm that no row names. Below
    /// the gate all SEVEN arms are the same three statements -- deduct, credit,
    /// increment -- followed by `success()`, so the chain returns a receipt
    /// meaning "this proof verified" for a proof it has never held, for a
    /// payload that is not a proof id, and for a proof whose bytes nothing has
    /// ever looked at. At and above the gate every one of them returns a FAILED
    /// receipt whose reason is that the operation is unsupported, before the
    /// deduct -- which is where the sibling `SubmitProof` arm's duplicate-id
    /// refusal returns, so the fee treatment of a refused proof operation stays
    /// uniform within each subsystem.
    ///
    /// **Why refusal and not verification.** A verifier cannot be written from
    /// what this tree holds, and that was established from source rather than
    /// inherited: no proof system is in the workspace dependency graph (the zk
    /// crates exist only under `tools/`, which `Cargo.toml` EXCLUDES from the
    /// workspace so it has no dependency edge into production); no verifying
    /// key, circuit or trusted-setup artefact exists in source, `configs/`,
    /// `genesis.json` or `deploy/`; `crates/sumchain-wire` declares no
    /// verification-REQUEST type, so a `VerifyProof` payload carries no
    /// expected public inputs to check a proof against; and the `proof_data`
    /// and `public_inputs` fields of every subsystem envelope are read in
    /// exactly four places in the whole tree, all of which hash them into an
    /// identifier and none of which checks one against the other. An operation
    /// that cannot be performed must say so, not return success.
    ///
    /// **This SUPERSEDES `subsystem_proof_presence_enabled_from_height`**,
    /// whose branch is retired from the arms in the same change. That gate
    /// removed two of the three false positives and kept the third: above it, a
    /// payload naming a proof the subsystem happens to hold still returned
    /// SUCCESS, and a success receipt from an operation called `VerifyProof` is
    /// read as "verified" by anything downstream. Presence is not verification,
    /// so presence must not be reported as verification. The field, its
    /// accessor and its rows in every gate table are kept -- removing a
    /// declared `ChainParams` field changes the activation digest's field set
    /// for a gate no chain has ever opened -- but nothing on an execution path
    /// reads it any more, so there is no configuration of this binary in which
    /// `VerifyProof` returns a success receipt.
    ///
    /// ONE field for seven subsystems, for the reason
    /// `subsystem_block_timestamp_enabled_from_height` is one field for eight:
    /// it is one rule, the seven arms are the same three statements, and the
    /// blast radius is identical on every side -- a transaction that was a
    /// success receipt becomes a failed one. There is nothing to sequence, and
    /// an operator who closed six of the seven would be shipping a chain in
    /// which `VerifyProof` meant one thing in Legal and another in Property.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub subsystem_proof_unsupported_enabled_from_height: Option<u64>,

    /// A Property transition consults the status of the row it changes.
    ///
    /// ACTIVATION-AUDIT row OV-21. Three arms in `property_executor.rs` guard
    /// on the state they read -- `ReinstateCoverage` accepts only `Suspended`,
    /// `PayClaim` only `Approved` or `PartiallyApproved`, `ReopenClaim` only
    /// `Closed` or `Denied` -- and every other transition applies from any
    /// prior status whatever. So `UpdateAsset` returns a `Deregistered` asset
    /// to `Active`; a `Merged` asset is merged again into a third; and a `Paid`
    /// claim is closed, reopened, re-approved and PAID A SECOND TIME, which is
    /// the sharpest of them because the cycle walks around both of the guards
    /// the subsystem does have. `UpdateCoverage` does the same to
    /// `ReinstateCoverage`: it sets a `Cancelled` coverage back to `Active`
    /// without ever meeting the `Suspended` requirement that operation exists
    /// to impose.
    ///
    /// At and above the gate a row whose status is FINAL accepts no further
    /// operation. Final is not a judgement made here; it is the status a NAMED
    /// operation writes and that no named operation leaves:
    ///
    ///   * asset `Merged`, `Subdivided`, `Deregistered` -- written by
    ///     `MergeAssets`, `SubdivideAsset` and `DeregisterAsset`;
    ///   * title event `Superseded`, `Voided`;
    ///   * encumbrance `Released`, `Foreclosed`;
    ///   * coverage `Cancelled`, and NOT `Suspended`, which
    ///     `ReinstateCoverage` is the named way out of;
    ///   * claim `Paid` and `Withdrawn`, and NOT `Closed` or `Denied`, which
    ///     `ReopenClaim` is the named way out of.
    ///
    /// So the rule EXPLAINS the three guards that already exist rather than
    /// sitting beside them. `ReinstateCoverage` and `ReopenClaim` are exactly
    /// the named returns that keep `Suspended`, `Closed` and `Denied` off the
    /// list, and `PayClaim`'s guard is the one place the rule was already
    /// written down.
    ///
    /// Statuses reachable ONLY through a free-form `Update*` arm are
    /// deliberately NOT final here -- `AssetStatus::Destroyed`,
    /// `EncumbranceStatus::Voided`, `CoverageStatus::Expired` and the rest.
    /// They read as endings, and no operation in this subsystem is named for
    /// any of them; a gate that made them final would be choosing a lifecycle
    /// inside an executor rather than enforcing the one the arms already
    /// describe, which is the thing the audit refuses to do elsewhere.
    ///
    /// ONE field for five row types, because it is one rule and the five are
    /// the same sentence about different families. An operator who enforced it
    /// on claims and not on assets would be running a subsystem in which a
    /// merged asset can still be merged, which is the same defect under a
    /// different column family -- there is nothing to sequence and nothing a
    /// subset buys.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub property_state_precondition_enabled_from_height: Option<u64>,

    /// A Property merge records the relationship it asserts.
    ///
    /// ACTIVATION-AUDIT row OV-22, the merge half. `MergeAssets` writes
    /// `AssetStatus::Merged` onto the secondary and NOTHING else: the primary
    /// asset row is not touched at all, and `AssetAnchor.related_assets` -- the
    /// field the wire type carries, in its own words, "for subdivisions,
    /// mergers" -- stays empty on both sides.
    /// `PropertyAssetStore::add_related_asset` is the writer that would record
    /// it and has no caller anywhere in the tree (ACTIVATION-AUDIT row DE-7).
    /// A `Merged` asset therefore names nothing it was merged INTO, and the
    /// asset that absorbed it says nothing about the absorption, so the merge
    /// is unreadable from either row afterwards.
    ///
    /// At and above the gate a merge links both rows: the primary gains the
    /// secondary's id and the secondary gains the primary's, each idempotently
    /// -- `contains`, then push -- exactly as the committed twin writes it, and
    /// both rows carry the block's `updated_at`. BOTH directions, because the
    /// audit row names both halves of the omission: "records no relationship"
    /// and "never writes the primary asset". One direction would leave a
    /// `Merged` row still pointing nowhere.
    ///
    /// The write brings its own bound. `related_assets` becomes an accumulating
    /// list -- decoded, appended to and re-encoded on every merge -- which is
    /// precisely the shape ACTIVATION-AUDIT row AL-6 files as a defect wherever
    /// it already exists. Introducing an unbounded one would be adding that
    /// defect in the act of closing this one. So at the gate a merge is
    /// refused, before the fee, when either stored asset row already exceeds
    /// `MAX_ACCUMULATING_ROW_BYTES`. The bound belongs to THIS height rather
    /// than to `subsystem_allocation_bound_enabled_from_height` because an
    /// operator who opened this gate alone would otherwise be running the one
    /// accumulating row in the tree that nothing bounds.
    ///
    /// NOT the same rule as
    /// [`Self::property_state_precondition_enabled_from_height`], and
    /// deliberately a separate height. That one decides whether an operation
    /// APPLIES; this one decides what an operation that does apply RECORDS.
    /// They fail differently -- one lets a dead row move, the other loses a
    /// fact a live row asserted -- they are argued from different evidence, and
    /// either is coherent without the other: linking merges of any two assets
    /// is an improvement even where dead assets can still be merged, and
    /// refusing dead assets is an improvement even where no link is written.
    /// Sharing a height would mean an operator could not have the one it had
    /// reviewed.
    ///
    /// What this does NOT close: `SubdivideAsset` still creates no children and
    /// `TransferAsset` still moves no ownership. The audit records both as
    /// BLOCKED, STRUCTURAL and they stay so -- the subdivide payload names no
    /// child to create, and an asset row has no owner field to move -- and both
    /// are wire changes rather than executor changes.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub property_asset_relationship_enabled_from_height: Option<u64>,

    /// Agreement arms that need a party's authority refuse, as UNSUPPORTED.
    ///
    /// ACTIVATION-AUDIT rows AU-9, AU-10 and AU-11. Below the gate a signature
    /// names its party in its own payload and nothing compares that party to
    /// the sender, so any funded account signs on behalf of any party and
    /// carries a two-party agreement to `Executed` alone (AU-9); the
    /// `signature` bytes it carries are stored and checked against nothing
    /// (AU-10); and any funded account terminates, voids or supersedes any
    /// agreement, revokes any IP action, and drives any executor link through
    /// its whole lifecycle (AU-11). At and above the gate every one of those
    /// arms returns a FAILED receipt whose reason is that the operation is
    /// unsupported, before the deduct -- which is where this executor's other
    /// refusals return, so a refused Agreement transaction writes nothing and
    /// costs nothing, exactly as `Agreement not found` already does.
    ///
    /// **Why refusal and not a guard.** There is nothing to compare a sender
    /// to. `AgreementCommitment` carries no address at all, and `PartyRef` is
    /// either a 32-byte commitment or a 32-byte subject id -- neither is an
    /// `Address`, and neither can be turned into one without inventing the
    /// mapping. Verifying the stored `signature` is no better off: it would
    /// need a canonical signing input, and this subsystem defines none. Both
    /// repairs are wire changes to `crates/sumchain-wire/src/agreement.rs`, and
    /// an executor that guessed either would be enforcing a rule nobody set.
    ///
    /// **What the gate deliberately leaves reachable.** `CommitAgreement`,
    /// `RecordIpAction`, `LinkExecutor` and the three attestation arms. The
    /// first three CREATE a row under an id of the sender's choosing and
    /// nothing existing is harmed by them; the attestation arms already check
    /// `issuer_address == sender`, which is the guard the rest of the subsystem
    /// is missing, and are the reason this defect is specific rather than
    /// architectural. So the family is not stranded: an agreement can still be
    /// recorded. What it can no longer do is CHANGE, which is the half that
    /// today any stranger can do.
    ///
    /// **`UpdateAgreement` is in the gate although AU-11 does not name it.**
    /// It takes an `AgreementStatus` straight from the payload and writes it
    /// over any agreement, with `Agreement not found` as its only guard -- so
    /// it reaches `Terminated`, `Voided` and `Superseded`, the three states
    /// AU-11 is about, and a gate that closed the arms the row names while
    /// leaving this one open would close nothing. `RevokeSignature` is in for
    /// the same reason on AU-9's side: it deletes any signature row for any
    /// sender, and authorising the writing of a signature while leaving its
    /// deletion open is not an authorization rule.
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub agreement_party_authority_unsupported_enabled_from_height: Option<u64>,

    /// A consent records the subject's own signature over the grant.
    ///
    /// ACTIVATION-AUDIT row AU-3, the GRANT half. Below the gate `GrantConsent`
    /// checks `issuer_address == sender` and nothing else, so a disclosure
    /// authorization naming any person is recorded by the issuer alone and the
    /// person it is about never participates. The REVOCATION half is already
    /// remedied under `healthcare_authorization_enabled_from_height`, so today
    /// a subject can withdraw a consent they were never asked to give.
    ///
    /// At and above the gate the `GrantConsent` payload is a
    /// `ConsentGrantRequest`: the envelope, the subject's ed25519 public key
    /// and the subject's signature over
    /// `ConsentEnvelope::grant_signing_input`, a domain-separated digest of the
    /// fields that decide what is being disclosed, about whom, to whom and for
    /// how long. The key must derive to the envelope's own `subject_address`
    /// and the signature must verify. The issuer still has to be the sender, so
    /// the transaction carries BOTH parties: the issuer signs the transaction,
    /// the subject signs the consent.
    ///
    /// **Why a signature, and not a sender check.** The obvious cheap repair --
    /// require the SUBJECT to send the transaction -- was written out and
    /// rejected on what it costs: `issuer_address` would then be unverified,
    /// and anyone could record a consent attributing the disclosure to an
    /// issuer who had nothing to do with it. That trades a false claim about
    /// the subject for a false claim about the issuer. A `SignedTransaction`
    /// carries exactly one signature, so no sender check can make a
    /// two-party record out of a one-party transaction; the second party's
    /// agreement has to be IN the payload, which is what this gate puts there.
    ///
    /// **A versioned payload, not a new field on the stored row.**
    /// `ConsentEnvelope` is what the consent family stores and what
    /// `healthcare_store` encodes; appending to it would change what an
    /// existing encoding decodes to on disk. `ConsentGrantRequest` wraps it
    /// instead, so the stored bytes are unchanged and only the TRANSACTION
    /// payload is versioned: below the gate the payload is a bare envelope, at
    /// and above it the wrapper, and each side refuses the other's encoding
    /// rather than silently reinterpreting it.
    ///
    /// **This gate may not be opened without
    /// [`Self::healthcare_authorization_enabled_from_height`] at or below it,
    /// and that is ENFORCED rather than advised.** `SupersedeConsent` is not
    /// gated here and, with authorization closed, checks nothing about the
    /// sender — so it mints the very record this gate refuses to let
    /// `GrantConsent` mint. [`ChainParams::validate`] rejects the pair, on the
    /// genesis path through [`Genesis::validate`] and on the restart path
    /// through `sumchain_state::account_root::validate_runtime_activation`.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub healthcare_consent_subject_signature_enabled_from_height: Option<u64>,

    /// Issuer self-registration refuses, as UNSUPPORTED, where no registrar
    /// exists.
    ///
    /// ACTIVATION-AUDIT rows AU-18 (Tax) and AU-21 (Finance). Below the gate
    /// `RegisterIssuer` in both subsystems takes the applicant's own payload
    /// and writes it to the issuer registry: the guards are `address == sender`
    /// and "not already registered", and the CLASS and the STATUS come from the
    /// payload. So any funded account registers itself as an ACTIVE
    /// `TaxAuthority` or an ACTIVE `CentralBank` in one transaction, and the
    /// registry -- which is publicly readable and which every other
    /// authorization rule in those subsystems resolves against -- says so. At
    /// and above the gate both arms return a FAILED receipt whose reason is
    /// that the operation is unsupported, before the deduct, where each
    /// subsystem's other registration refusals already return.
    ///
    /// **Why refusal and not a registrar.** A registry authorizes nothing it
    /// does not take from the applicant. Making these arms meaningful needs an
    /// authority the chain names -- a registrar address, a governance action, a
    /// genesis-seeded set -- and no `ChainParams` field names one for either
    /// subsystem, nothing in `genesis.json` seeds either registry, and no
    /// governance path in this tree writes to them. Inventing one inside an
    /// executor would be a rule nobody set, and picking WHICH classes may
    /// self-assert would be the same invention in a smaller font.
    ///
    /// **What it costs, stated plainly.** With no registrar, a chain at this
    /// height has no way to get a Tax or Finance issuer at all, so the arms
    /// that require one can never be satisfied and those subsystems are
    /// deferred rather than repaired. That is the intended trade: a deferred
    /// subsystem records nothing, and an open one records an authority that
    /// authorized itself. Nothing is stranded that ever worked, because there
    /// has never been a lawful issuer to strand -- every registration this
    /// chain could accept today is a self-assertion.
    ///
    /// ONE field for two subsystems, for the reason
    /// `subsystem_proof_unsupported_enabled_from_height` is one field for
    /// seven: it is one rule and the two arms are the same four statements. An
    /// operator who closed one of the two would be shipping a chain in which
    /// "the registry authorizes registrations" was true in Finance and false in
    /// Tax.
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub subsystem_issuer_self_registration_unsupported_enabled_from_height: Option<u64>,

    /// Property `SubmitProof` refuses, as UNSUPPORTED.
    ///
    /// ACTIVATION-AUDIT row AU-32. Below the gate the arm checks nothing about
    /// the sender and nothing about the proof: its only guard is a duplicate
    /// id, and everything else -- the profile, the policy ids, the subject
    /// nullifier, the validity window and the proof bytes -- is written from
    /// the payload verbatim. So any funded account writes any row into the
    /// Property proof family, under any subject it likes. At and above the gate
    /// the arm returns a FAILED receipt whose reason is that the operation is
    /// unsupported, before the deduct, where its own duplicate-id refusal
    /// already returns.
    ///
    /// **Why refusal and not an issuer check.** `PropertyProofEnvelope` carries
    /// no issuer address, and Property has no issuer registry at all -- no
    /// `v_get_issuer` exists in `property_executor.rs` or in
    /// `property_view.rs`, and no `ChainParams` field names a Property
    /// registrar. There is neither an address in the payload to check nor a
    /// registry to check it against.
    ///
    /// **And nothing downstream is stranded**, which is what decided this one.
    /// The only consumer of a Property proof row is
    /// `PropertyOperation::VerifyProof`, and that arm already refuses as
    /// UNSUPPORTED under `subsystem_proof_unsupported_enabled_from_height`. A
    /// submission at this height therefore stores a row that nothing can read
    /// back for any purpose -- so refusing it removes an unauthenticated write
    /// and takes no capability with it.
    ///
    /// Its own height, and not the `VerifyProof` one, because they are
    /// different rules about different arms: that gate is about a verifier this
    /// tree does not have, this one is about an issuer this subsystem does not
    /// record. An operator must be able to sequence them, and a reader of
    /// either receipt must be able to tell which claim was refused.
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub property_proof_submission_unsupported_enabled_from_height: Option<u64>,

    /// A collection cannot record a royalty this chain will never pay.
    ///
    /// ACTIVATION-AUDIT row RY-1. Below the gate `CreateCollection` stores
    /// `royalty_bps` and `royalty_recipient` from the payload, both are
    /// returned over JSON-RPC by `nft_getCollection`, and no execution path
    /// consults either: `execute_transfer` and `v_transfer_token` move a token
    /// and no balance at all. A marketplace reading the chain is told a royalty
    /// exists that the chain has no code to pay. At and above the gate a
    /// creation whose `royalty_bps` is non-zero returns a FAILED receipt
    /// whose reason is that royalty enforcement is unsupported. A collection
    /// with no royalty is created exactly as before.
    ///
    /// **Why refusal and not payment.** A transfer carries no consideration for
    /// a royalty to be a fraction of: `NftTransferData` is `{ to }`, `NftTxData`
    /// carries a collection, a token, an operation and free bytes, and the only
    /// value-bearing payload on the transaction is a NATIVE transfer that
    /// carries no NFT. Adding a price field would not be enough either -- a
    /// `Transfer` is signed by the SELLER and names the buyer, while
    /// `SignedTransaction` carries one signature checked against `from`, so a
    /// price alone would authorise debiting an account whose holder signed
    /// nothing. Paying a royalty needs a two-sided order, a standing listing or
    /// an escrowed bid: a new wire type and, for two of the three, a new state
    /// family. That is a protocol, not a field, and it is not something an
    /// executor may decide.
    ///
    /// **What the gate closes is the CLAIM, not the payment.** The unsafe
    /// operation here is recording -- and publishing over RPC -- a promise the
    /// chain cannot keep. Refusing it strands nothing: no royalty has ever been
    /// paid on this chain, so no collection loses income it was receiving, and
    /// a creator who wants one can wait for the protocol rather than be told by
    /// the chain that they already have one.
    ///
    /// It only reaches CREATION because creation is the only place
    /// `royalty_bps` can ever be set: `NftUpdateCollectionConfigData` has no
    /// `new_royalty_bps` field at all (RY-2's second half), and a recipient on
    /// a zero-royalty collection is already refused by
    /// `nft_update_path_parity_enabled_from_height`. Collections created BELOW
    /// this height keep the royalty they recorded; a gate changes what a node
    /// does next, not what a chain already wrote.
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub nft_unpayable_royalty_refused_enabled_from_height: Option<u64>,

    /// A DocClass credential stops carrying a signature nothing can check.
    ///
    /// ACTIVATION-AUDIT row AU-33. No signature is verified anywhere in
    /// DocClass: `issuer_signature` on a credential and on an attestation is
    /// stored verbatim and read by nothing, and the revocation record the
    /// executor builds writes `[0u8; 64]` into a field the wire type documents
    /// as "Signature over the revocation". Every signature field in the
    /// subsystem is decorative.
    ///
    /// **Verification was examined against the tree's OWN convention and
    /// refused, rather than invented.** The convention is the one
    /// `healthcare_consent_subject_signature_enabled_from_height` uses: a
    /// domain separator, a blake3 digest over an explicitly enumerated
    /// fixed-width field set built ON the wire type
    /// (`ConsentEnvelope::grant_signing_input` under
    /// `SRC874-CONSENT-GRANT:v1:`), and an ed25519 check whose public key is IN
    /// the payload and must derive to an address IN the payload. DocClass can
    /// satisfy none of the three.
    ///
    ///   * **No key on the wire.** `AcademicCredential`, `EligibilityAttestation`
    ///     and `RevocationRecord` carry `issuer: Address` (or `revoker`) and
    ///     `issuer_key_id: String` -- a NAME, not a key. Resolving it needs
    ///     `DocClassIssuer.keys`, and nothing states which entry answers: the
    ///     list carries `active`, `is_primary` and `expires_at`, and no rule
    ///     says whether a signature made under a key later rotated out still
    ///     verifies. The consent construction is registry-free precisely so
    ///     that question cannot arise.
    ///   * **No registry on the issuance path either.** A credential is issued
    ///     through `v_can_issue_subcode`, so a subcode an issuer is not
    ///     registered for is refused -- but the KEY LIST is never consulted,
    ///     and the field would be the first thing to consult it.
    ///   * **No canonical field set.** The consent digest hashes fixed-width
    ///     values and one-byte tags only, and says so, because a preimage over
    ///     variable-length data needs a length convention. A DocClass credential
    ///     is half `String` and `Option<String>` -- `jurisdiction`,
    ///     `institution_id`, `payload_hint`, `issuer_key_id`, and an arbitrary
    ///     list of `CredentialAttribute` name/value pairs. Choosing which are
    ///     covered, in what order, and how a string is framed is writing
    ///     standard.
    ///
    /// A verification rule that computes the WRONG preimage refuses every
    /// LAWFUL credential, so a guess here is worse than the gap. It stays
    /// UNSUPPORTED, and at and above the gate that is said out loud: an
    /// `IssueCredential` whose `issuer_signature` is not sixty-four zero bytes,
    /// or whose `issuer_key_id` is not empty, returns a FAILED receipt before
    /// the deduct. A credential that asserts no signature is issued exactly as
    /// before. The gate closes the CLAIM, not the credential.
    ///
    /// **What it cannot close**, stated rather than left to be discovered: the
    /// revocation record still writes `[0u8; 64]`, because the field is not
    /// optional and removing it changes the stored encoding -- a consensus
    /// change with nothing to put there. Zero is at least the honest value.
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub docclass_signature_unsupported_enabled_from_height: Option<u64>,

    /// `DocClassParams::max_credential_validity` bounds a credential's validity
    /// window, in the chain's own timestamp unit.
    ///
    /// ACTIVATION-AUDIT row AU-37, the `max_credential_validity` third. The
    /// field is declared, defaulted, reported over `docclass_getConfig` -- and
    /// read by no execution path, so a credential declaring `valid_from: 0` and
    /// `expires_at: u64::MAX` is accepted and the unbounded window is stored.
    ///
    /// **The unit is settled from the code, not from the field name.** The
    /// chain's canonical block timestamp is MILLISECONDS since the Unix epoch:
    /// `PoaEngine::current_timestamp` builds it with
    /// `SystemTime::now().duration_since(UNIX_EPOCH).as_millis()`
    /// (`crates/consensus/src/poa.rs`), and `BlockHeader::timestamp` documents
    /// itself "(ms since epoch)". A credential's `valid_from` and `expires_at`
    /// are the same `Timestamp` alias as that field, so the difference between
    /// them is a duration in milliseconds, and
    /// [`DocClassParams::max_credential_validity`] is a duration in
    /// milliseconds too. That is now what its own doc comment says; it
    /// previously said seconds, which matched no clock in this tree.
    ///
    /// At and above the gate an issuance whose `expires_at` exceeds
    /// `valid_from` by more than a non-zero `max_credential_validity` returns a
    /// FAILED receipt before the deduct. `0` keeps its documented meaning of NO
    /// LIMIT and is the default, so an operator who has configured nothing sees
    /// no change at the height; `expires_at == 0` keeps its documented meaning
    /// of no expiry and is not bounded, because bounding it would refuse the
    /// credential the field's own comment calls unexpiring.
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub docclass_credential_validity_bound_enabled_from_height: Option<u64>,

    /// An attribute key no allowlist covers is REFUSED rather than admitted.
    ///
    /// ACTIVATION-AUDIT row D-19b, the half no height closed.
    /// `docclass_credential_schema_enabled_from_height` extended the length
    /// bounds to every academic subcode and left the attribute KEYS
    /// unrestricted for the subcodes whose standard lists none -- 813, 814, 815
    /// and every later academic subcode -- because inventing three allowlists
    /// in a remediation pass would be writing standard. So above that gate an
    /// SRC-813 credential carrying an attribute named `ssn` is VALID, while the
    /// same key on an SRC-810 transcript is refused by the allowlist that
    /// subcode does have.
    ///
    /// The allowlist is still not invented here. The other reading of "no
    /// allowlist exists" is taken instead: if the standard for a subcode names
    /// no public attribute, then EVERY attribute key on it is unknown, and an
    /// unknown key fails closed. At and above the gate a credential on an
    /// uncovered subcode carrying ANY attribute returns a FAILED receipt; one
    /// carrying NO attributes is issued exactly as before, and the three
    /// covered subcodes keep the allowlists they already have. That refuses a
    /// key nobody has classified without deciding which keys would be lawful --
    /// the decision the row says is a policy decision, and which this gate
    /// leaves open for a later standard to make by supplying an allowlist.
    ///
    /// Its own height rather than the schema one, because they are different
    /// rules: that gate extends CHECKS that already existed to families that
    /// lacked them, this one refuses a family's attributes outright. An
    /// operator must be able to take the first without the second.
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub docclass_unknown_attribute_refused_enabled_from_height: Option<u64>,

    /// An operation carrying a `policy_id` this chain cannot resolve REFUSES.
    ///
    /// ACTIVATION-AUDIT row AU-8. Thirteen wire types across three subsystems
    /// carry a `policy_id: [u8; 32]` -- Healthcare `ProviderProfile`,
    /// `MembershipRecord`, `ConsentEnvelope` and `Prescription`; Property
    /// `AssetAnchor`, `TitleEvent`, `Encumbrance`, `InsuranceCoverage` and
    /// `InsuranceClaim`; Agreement `AgreementCommitment`, `AttestationPacket`,
    /// `IpRightsAction` and `ExecutorLink`'s `activation_policy_id`. Every one
    /// of them is written from the payload and consulted by no guard.
    ///
    /// **The ambiguity, which is the whole of it.** Nothing in this tree states
    /// whether such a `policy_id` is a POLICY-ACCOUNT id or a COMMITMENT to an
    /// off-chain policy document. `PolicyAccountExecutor::v_get_policy_account`
    /// exists and is reachable, so "consult the registry" is mechanically
    /// available -- and no subsystem executor names `PolicyAccount` at all, no
    /// `policy_id` in any fixture is a policy-account key, and the two are
    /// typed identically, so the compiler cannot tell them apart either.
    /// Binding them would be inventing the binding; binding them WRONG would
    /// refuse every lawful transaction whose `policy_id` is a document
    /// commitment. Resolving the ambiguity is a specification decision.
    ///
    /// So it is not resolved. At and above the gate the affected arms refuse a
    /// NON-ZERO `policy_id`, before the deduct, with a reason that names the
    /// ambiguity. `[0u8; 32]` is this tree's absent sentinel and stays
    /// accepted, so every operation that names no policy is unaffected, and the
    /// gate takes away exactly the claim the chain cannot back: that a record
    /// is governed by a policy it cannot identify.
    ///
    /// **The three proof envelopes are deliberately out of reach.**
    /// `HealthcareProofEnvelope`, `PropertyProofEnvelope` and
    /// `AgreementProofEnvelope` carry `policy_ids: Vec<PolicyId>` and are not
    /// touched here, because the arms that write and read them already refuse:
    /// Property `SubmitProof` under
    /// [`Self::property_proof_submission_unsupported_enabled_from_height`], and
    /// every `VerifyProof` under
    /// [`Self::subsystem_proof_unsupported_enabled_from_height`]. Adding a
    /// third refusal to an operation two gates already refuse would say nothing
    /// new.
    ///
    /// ONE field for three subsystems, on the
    /// `subsystem_proof_unsupported_enabled_from_height` argument: one
    /// ambiguity, thirteen identical guards, the same blast radius on each
    /// side. There is no configuration in which an operator wants a `policy_id`
    /// to be unresolvable in Property and meaningful in Healthcare.
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub subsystem_ambiguous_policy_id_refused_enabled_from_height: Option<u64>,

    /// `UpdateCollectionConfig` stops recording a royalty arrangement.
    ///
    /// ACTIVATION-AUDIT rows RY-2 and RY-3, the residue
    /// [`Self::nft_unpayable_royalty_refused_enabled_from_height`] does not
    /// reach. That gate refuses a non-zero `royalty_bps` at CREATION, which is
    /// the only place `royalty_bps` can be set. It leaves the update path:
    /// `NftUpdateCollectionConfigData` carries `new_royalty_recipient`, and
    /// `nft_update_path_parity_enabled_from_height` refuses it only for a
    /// collection whose `royalty_bps` is ZERO -- the rule creation applies. A
    /// collection created BELOW the creation gate keeps its non-zero
    /// `royalty_bps`, so its recipient stays settable, re-settable and
    /// published by `nft_getCollection`, for ever.
    ///
    /// **No NFT transfer on this chain carries consideration.**
    /// `NftTransferData` is `{ to }`; `execute_transfer` and `v_transfer_token`
    /// move a token and no balance; nothing anywhere computes a royalty amount.
    /// So the recipient field records who would be paid out of a price that does
    /// not exist. At and above the gate an `UpdateCollectionConfig` carrying a
    /// `new_royalty_recipient` returns a FAILED receipt, for every collection,
    /// before any field is written -- and an update that carries only
    /// `new_base_uri` is applied exactly as before.
    ///
    /// Its own height rather than the parity one, because they are different
    /// claims: parity is about the update path applying the rule CREATION
    /// applies, and would be right even if royalties were paid; this is about
    /// the operation being unpayable at all. An operator must be able to take
    /// the first without the second, and a reader of either receipt must be
    /// able to tell which claim was refused. Nothing is stranded: no royalty has
    /// ever been paid on this chain, so no recipient loses income, and a
    /// collection's existing recipient keeps whatever value it already held --
    /// a gate changes what a node does next, not what a chain already wrote.
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub nft_royalty_operation_unsupported_enabled_from_height: Option<u64>,

    /// The credential schema validator runs from a chain-defined height.
    ///
    /// Issue #277. `SchemaValidator` (`crates/state/src/schema_validator.rs`)
    /// skips every check below its compiled-in
    /// `SchemaValidatorConfig::default().activation_height` (385,000). That
    /// height is not a chain parameter, so every network -- whatever its
    /// genesis says -- admits credential metadata the validator would refuse
    /// for its first 385,000 blocks, and two binaries compiled with different
    /// constants would disagree about transaction validity.
    ///
    /// At and above this gate the validator runs regardless of the compiled-in
    /// height. Below it the compiled-in height keeps governing exactly as
    /// before, so history is unchanged: validation is active from
    /// `min(this gate, 385,000)`. The gate can only bring validation EARLIER;
    /// it never switches it off where the compiled-in height already has it
    /// on. What the validator checks, and which families reach it (see
    /// [`Self::docclass_credential_schema_enabled_from_height`]), is unchanged.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub credential_schema_validation_enabled_from_height: Option<u64>,

    /// A contract call that returns an error rolls back its staged storage
    /// writes.
    ///
    /// Issue #279. The runtime rolls back the staged writes of a call that
    /// FAILS (a trap, `success == false`), but a call that returns `Err` after
    /// guest code has run -- the guest `alloc` placing the arguments wrote and
    /// then failed, or the method wrote and then returned an unreadable value
    /// -- left them in the runtime's write cache. The transaction gets the
    /// failed receipt `Failed(5)` and pays its fee, yet its writes stay
    /// visible to later contract calls in the block and are committed by the
    /// next successful call or deploy there, into contract storage and the
    /// state root.
    ///
    /// At and above this height such a call rolls its staged writes back, as a
    /// failed call's are. Receipt status, fee and nonce of the erroring
    /// transaction are unchanged; what changes is that its writes no longer
    /// reach later transactions or the block's contract state. Below it, or
    /// while unset, execution is exactly as before. Inert while
    /// [`Self::contracts_enabled_from_height`] is closed, since no contract
    /// runs; it should open at or before that gate.
    ///
    /// Relationship to [`Self::contract_metering_enabled_from_height`]: metered
    /// execution rolls back every failing call's writes by construction, so
    /// an erroring call is rolled back at height `h` when `h` reaches either
    /// gate. This gate decides only below the metering gate; no order between
    /// the two is required, and set above it, it changes nothing.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub contract_error_rollback_enabled_from_height: Option<u64>,

    /// Messaging reads the block timestamp in seconds for its time rules.
    ///
    /// Issue #278. The block timestamp is MILLISECONDS since the Unix epoch
    /// (`BlockHeader::timestamp`, built by the proposer with `as_millis()`).
    /// The messaging executor applies three rules written in SECONDS to it: the
    /// daily-quota bucket (`timestamp / 86400`), a pending payment's expiry
    /// (`timestamp + 7 * 24 * 3600`, compared against the claiming block's
    /// timestamp), and a sponsored message's client-signed `expiry`, which
    /// `messaging_submitSponsored` checks against `as_secs()`. Once
    /// [`Self::subsystem_block_timestamp_enabled_from_height`] opens, the quota
    /// window is 86.4 seconds, a payment expires about ten minutes after it is
    /// sent, and every sponsored message is already expired.
    ///
    /// At and above this height those three rules compare against the block
    /// timestamp divided by 1000 (whole seconds). Rows that RECORD a time --
    /// `MessageEvent::timestamp`, `RegisteredPublicKey::registered_at` -- keep
    /// the block timestamp unchanged. While the block-timestamp gate is closed
    /// the executor sees zero, which is zero in either unit, so this gate is
    /// inert until that one opens; it should open at or before it.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub messaging_timestamp_units_enabled_from_height: Option<u64>,

    /// A transaction-borne node-registry `UpdateStatus` is refused.
    ///
    /// `NodeRegistryOperation::UpdateStatus { target, new_status }` sets any
    /// registered node's status, and the operation relates neither its sender
    /// to `target` nor the requested change to the current status. The RPC
    /// builder documents it as "privileged/internal and intentionally
    /// unsupported", and no specification names a privileged caller. The
    /// voluntary transitions have their own sender-scoped operations
    /// (`Register`, `BeginUnstake`, `WithdrawUnbonded`), and slashing has a
    /// system path that needs no transaction (expired-challenge slashing in
    /// block execution).
    ///
    /// At and above this height an `UpdateStatus` transaction fails as any
    /// other failed node-registry operation does: the receipt is `Failed(18)`,
    /// and no node record or active-archive snapshot changes. A non-zero fee
    /// is charged and advances the nonce. A zero fee, possible only where
    /// `min_fee` is 0, charges nothing and leaves the nonce where it was, as
    /// for every other failed node-registry operation. Every other
    /// node-registry operation, and expired-challenge slashing, are unchanged
    /// at every height.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    ///
    /// It is consensus-configuration field `0x1043`, which only schema 3 can
    /// express. A node whose recorded configuration is schema 1 or 2 refuses
    /// to start with it set, naming the stopped-node
    /// `acknowledge-consensus-config-schema` that moves the record to schema 3;
    /// genesis validation also requires
    /// `peer_protocol_declaration_required_from_height` at or below it.
    #[serde(default)]
    pub node_registry_update_status_unsupported_enabled_from_height: Option<u64>,

    /// `BeginUnstake` counts only the sender's own open storage challenges
    /// (#369).
    ///
    /// An archive with an open retrievability challenge cannot begin unbonding
    /// (code 324). Below this height the check reads the challenge node index
    /// from `[b'N', sender]` onward without stopping at the sender's keys, so
    /// it also counts the open challenges of every archive whose address sorts
    /// after the sender's, and an archive with no challenge of its own can be
    /// refused. At and above this height only challenges whose node-index key
    /// is `[b'N', sender, challenge_id]` count.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    ///
    /// It is consensus-configuration field `0x1044`, which only schema 4 can
    /// express. A node whose recorded configuration is schema 1, 2 or 3
    /// refuses to start with it set, naming the stopped-node
    /// `acknowledge-consensus-config-schema` that moves the record to schema 4;
    /// genesis validation also requires
    /// `peer_protocol_declaration_required_from_height` at or below it.
    #[serde(default)]
    pub archive_unbonding_own_challenges_enabled_from_height: Option<u64>,

    /// A storage challenge targets only an archive that attested the chunk.
    ///
    /// On the assignment-aware challenge paths (the targeting gate
    /// `por_assignment_targeting_enabled_from_height` and the scheduler gate
    /// `assignment_aware_por_scheduler_enabled_from_height`) the target is
    /// drawn from the archives assigned to the challenged chunk that are
    /// currently Active. Activation needs only the union of attestations to
    /// cover each chunk, so an assigned archive that never attested the chunk
    /// (and so need not hold it) can be drawn, fail to answer, and be slashed.
    ///
    /// At and above this height an assigned, currently Active archive is a
    /// target only if its attestation in the file's latest assignment epoch
    /// covers the chunk; when no assigned archive qualifies, the challenge for
    /// that chunk is skipped, as when no assigned archive is Active. The legacy
    /// path (both gates above closed) is unchanged at every height.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    ///
    /// It is consensus-configuration field `0x1045`, which only schema 4 can
    /// express, with the same start-up refusal and peer-declaration rule as
    /// `0x1044` above.
    #[serde(default)]
    pub por_attested_targets_enabled_from_height: Option<u64>,

    /// Transaction signatures are checked with the strict Ed25519 rule.
    ///
    /// Below this height, or while it is unset, a transaction's signature is
    /// checked with `sumchain_crypto::verify_bytes`, exactly as every existing
    /// block was checked, so historical blocks execute, import and replay as
    /// they did. At and above it, the signature of every transaction in a
    /// block at that height is checked with
    /// `sumchain_crypto::verify_bytes_strict` (canonical encodings, no
    /// small-order components), for every transaction. Mempool admission
    /// applies the rule of
    /// the height a transaction would be included at, the next block's.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    ///
    /// It is consensus-configuration field `0x1046`, which only schema 4 can
    /// express, with the same start-up refusal and peer-declaration rule as
    /// `0x1044` above.
    #[serde(default)]
    pub strict_transaction_signatures_enabled_from_height: Option<u64>,

    /// The legacy staking `SubmitEvidence` operation is refused.
    ///
    /// Below this height, or while it is unset, `SubmitEvidence` executes
    /// exactly as before. At and above it, a `SubmitEvidence` transaction,
    /// `DoubleSign` or `Downtime`, is refused before its payload is read. A
    /// refused transaction is charged as any other failed staking operation is:
    /// the fee is debited, the proposer credited and the nonce advanced (all
    /// three only when the fee is nonzero), and the receipt is `Failed(6)` with
    /// `fee_paid: 0`.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    ///
    /// It is consensus-configuration field `0x1047`, which only schema 4 can
    /// express, with the same start-up refusal and peer-declaration rule as
    /// `0x1044` above.
    #[serde(default)]
    pub staking_submit_evidence_unsupported_enabled_from_height: Option<u64>,

    /// A sponsored `SendMessage` carries a version-2 sender envelope, verified
    /// in consensus.
    ///
    /// Below this height, or while it is unset, a sponsored `SendMessage`
    /// executes exactly as before, under the earlier envelope rule, so
    /// historical blocks execute, import and replay as they did.
    /// At and above it, the envelope is accepted only when its `signature`
    /// verifies strictly, by the key it names as the sender, over the
    /// version-2 preimage
    /// (`sumchain_wire::messaging::sponsored_send_v2_signing_preimage`, which
    /// binds the chain, the sender key, the recipient, the message bytes, the
    /// nonce, the expiry and the amount), the sender is registered, and its
    /// `nonce` equals the sender's current messaging nonce; then the nonce is
    /// advanced and the message stored, as before. A positive amount the
    /// envelope names is a payment by the named sender, who signed it: the
    /// sender's balance must cover it, and it is debited from the sender and
    /// written to the existing pending-payment escrow; the relayer pays only
    /// the fee. An amount of 0 names no payment. An envelope that fails any
    /// check, an amount the sender cannot cover included, is an ordinary
    /// failed messaging operation: no message is stored, and it is charged as
    /// the accounting gate (set at the same height) charges any refusal. A
    /// stored event reports a payment exactly when the escrow was written.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Clients must sign the version-2
    /// preimage from this height on. Never `Some(_)` in a committed genesis in
    /// this branch.
    ///
    /// It is consensus-configuration field `0x1048`, which only schema 5 can
    /// express. A node whose recorded configuration is schema 1, 2, 3 or 4
    /// refuses to start with it set, naming the stopped-node
    /// `acknowledge-consensus-config-schema` that moves the record to schema 5;
    /// genesis validation also requires
    /// `peer_protocol_declaration_required_from_height` at or below it, and
    /// `messaging_fee_nonce_accounting_enabled_from_height` at the same
    /// height. Set, it also commits the compiled envelope tag (field `0x252b`),
    /// so scheduling it on a running chain is an
    /// `acknowledge-consensus-config`, not a reschedule alone.
    #[serde(default)]
    pub messaging_sponsored_envelope_verification_enabled_from_height: Option<u64>,

    /// Every messaging operation is charged its fee and advances the sender's
    /// account nonce, once, whether it succeeds or is refused.
    ///
    /// Below this height, or while it is unset, the messaging operations
    /// charge as before. At and above it, the
    /// messaging executor charges every operation before dispatching it, as
    /// the other V2 arms charge: the fee leaves the sender, the proposer is
    /// credited and the sender's account nonce advances, exactly once, on
    /// success and on refusal alike; the two operations that charged for
    /// themselves charge nothing more, and end with the balances and nonces
    /// they ended with before. A refused operation's receipt reports the fee
    /// it was charged.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    ///
    /// It is consensus-configuration field `0x1049`, which only schema 5 can
    /// express, with the same start-up refusal, peer-declaration rule and
    /// equal-height rule as `0x1048` above.
    #[serde(default)]
    pub messaging_fee_nonce_accounting_enabled_from_height: Option<u64>,

    /// Contract execution is metered (#279).
    ///
    /// Below this height a contract deploy or call runs on the unmetered
    /// engine (`sumc_runtime::ENGINE_IDENTITY`), which charges gas on host
    /// calls only: no instruction, memory-growth, bulk-operation, recursion or
    /// compile bound, and a recursion depth set by the native stack. At and
    /// above it the block executor runs contracts on metering v1
    /// (`sumc_runtime::METERED_ENGINE_IDENTITY`): fuel charged before each basic
    /// block, dynamic charges before bulk operations and memory growth, a
    /// 256-page memory ceiling, a deterministic stack limit, host lengths
    /// bounded and charged before copying, and deploy charged per code byte
    /// before compiling — all against the transaction's `gas_limit`. Failure
    /// semantics are those of today's trap path: a call fails with
    /// `Failed(5)`, a deploy with `Failed(4)`, the fee is charged, the nonce
    /// advances and staged writes roll back.
    ///
    /// The same gate enables [`Self::max_block_contract_gas`] and
    /// [`Self::max_contract_deploy_gas`], and implies the error rollback of
    /// [`Self::contract_error_rollback_enabled_from_height`] at and above it,
    /// whether or not that gate is set.
    ///
    /// The engine identity (`wasmer-singlepass-5+sumc-cost-v1`) and cost
    /// schedule (`sumc-cost-v1`) behind it are ratified (#279, owner
    /// 2026-12-20; `sumc_runtime::metering::METERING_VALUES_RATIFIED`). Setting
    /// this height commits both as consensus-configuration fields `0x2716` and
    /// `0x2717`. It is a remediation gate (`REMEDIATION_GATES`), so
    /// `peer_protocol_declaration_required_from_height` must be at or below it.
    ///
    /// Production-safe default `None`, which is what an absent field resolves
    /// to and what every genesis written before this gate existed carries.
    /// `None` closes the gate, and a closed gate means a node executes exactly
    /// what it executed before this field was declared.
    ///
    /// Activation is a consensus change and a coordinated validator upgrade:
    /// every validator must run the identical reviewed binary and observe the
    /// same height BEFORE it is reached. Never `Some(_)` in a committed genesis
    /// in this branch.
    #[serde(default)]
    pub contract_metering_enabled_from_height: Option<u64>,

    /// Upper bound on the summed DECLARED `gas_limit` of the contract
    /// transactions (`ContractDeploy`, `ContractCall`) in one block (#279).
    ///
    /// Read only where [`Self::contract_metering_enabled_from_height`] is open.
    /// Declared limits, not gas used, so an importer refuses an over-budget
    /// block before executing any of it, and a proposer skips a contract
    /// transaction that would not fit and carries on with the rest. The sum is
    /// checked arithmetic: an overflowing sum is over budget.
    ///
    /// `None` is no block limit (each transaction is still bounded by
    /// `max_contract_gas`). Ratified activation value (#279, D2): 100,000,000,
    /// set in the activation genesis edit together with the gate.
    #[serde(default)]
    pub max_block_contract_gas: Option<u64>,

    /// Upper bound on the DECLARED `gas_limit` of a `ContractDeploy` where
    /// [`Self::contract_metering_enabled_from_height`] is open (#279).
    ///
    /// Above the metering gate a deploy pays per code byte before compiling, so
    /// a contract of a useful size can need more gas than a call. This raises
    /// the bound a deploy may declare. Calls, views and estimates stay bounded
    /// by `max_contract_gas`.
    ///
    /// Ratified behaviour (#279, D3): the ceiling bounds the WHOLE deploy,
    /// meaning validation, compilation, instantiation and the init call, from
    /// one budget.
    ///
    /// `None`, and every height below the gate, keep the bound a deploy has
    /// today: `max_contract_gas`. Set, it requires the gate, must be at least
    /// `max_contract_gas`, and a set `max_block_contract_gas` must be at least
    /// it, so any admissible deploy fits an otherwise empty block.
    ///
    /// Ratified activation value (#279, D2): 80,000,000, set in the activation
    /// genesis edit together with the gate. It admits about 128 KiB of code.
    #[serde(default)]
    pub max_contract_deploy_gas: Option<u64>,

    /// C5 registry ingress (#128, dormant; #348 README §16): the registry
    /// activation gate A (provisional name). Below A a block carrying a
    /// governance operation 8 or 9 is invalid; from A they execute and the
    /// state root folds P(h) and R(h). Not in `activation_heights()`, not
    /// allocated in any consensus-configuration schema (the allocation is
    /// provisional), so a genesis document load refuses it if set
    /// ([`ChainParams::refuse_unallocated_registry_ingress`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_enabled_from_height: Option<u64>,
    /// C5 (dormant; refused if set): T_min (no value is proposed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_min_timelock_blocks: Option<u64>,
    /// C5 (dormant; refused if set): W (no value is proposed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_max_approval_window: Option<u64>,
    /// Tests only (refused if set in a genesis): overrides the compiled `REGISTRY_LIMITS`
    /// (max_records, max_ops_per_block) to model a binary built with other
    /// limits. Never in a production binary: the limits are compiled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_test_limits: Option<(u32, u16)>,

    /// Planned validator maintenance (#248, dormant): the activation gate G.
    /// From G a validator may schedule (staking operation 11) and cancel
    /// (operation 12) a bounded maintenance window, and a validator inside an
    /// honoured window is skipped by proposer selection; below G a block
    /// carrying either operation is invalid and proposer selection is exactly
    /// round robin over the set. Not in `activation_heights()` and not
    /// allocated in any consensus-configuration schema (provisional id
    /// 0x104c), so a genesis document load refuses it if set
    /// ([`ChainParams::refuse_unallocated_validator_maintenance`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator_maintenance_enabled_from_height: Option<u64>,
    /// Tests only (refused if set in a genesis): overrides the compiled #248
    /// profile `(notice, max_window, cancel_cutoff, cooldown)` so an in-process
    /// test can run whole windows quickly. The minimum validator count (7) and
    /// the reserved fault slot (1) are never overridden. Never in a production
    /// binary: the profile is compiled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator_maintenance_test_limits: Option<(u64, u64, u64, u64)>,

    /// #351 G5 validator-set membership surface:
    /// the typed, all-or-nothing gate for dynamic membership. DORMANT and
    /// PROVISIONAL: no value is chosen, and none of it is allocated in any
    /// consensus-configuration schema this binary writes, so a genesis
    /// document load refuses it if set
    /// ([`ChainParams::refuse_unallocated_membership`]). It is not in
    /// `activation_heights()` either; it joins the configuration with its
    /// field ids at allocation. Present, the engine runs the G5 rules from
    /// its activation height, and only once certified finality is active at
    /// or below that height (G2-d). `staking.epoch_length != 0` stays refused
    /// for good: the surface carries its own epoch length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership: Option<MembershipParams>,
}

/// The G5 membership surface (#351): every value present or none.
///
/// One struct, so a partial surface does not parse, and unknown fields are
/// refused. Every value is the caller's; none is chosen anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipParams {
    /// A: the first height the G5 rules govern.
    pub activation_height: u64,
    /// L > 0: the G5 epoch length. Separate from `staking.epoch_length`,
    /// which stays 0.
    pub epoch_length: u64,
    /// Q4's minimum self-stake plus delegations. Separate from
    /// `staking.min_validator_stake`, CreateValidator's floor.
    pub min_validator_stake: Balance,
    /// Q4's `max_validators`: from the ratified N_min (5) to the ratified cap
    /// (29,127). Separate from `staking.max_validators`, the registration cap.
    pub max_validators: u32,
}

fn default_inference_verifier_unbonding_period_blocks() -> u64 {
    201_600 // ~7 days at 3s blocks — matches the archive-node unbonding default.
}

fn default_inference_settlement_max_dispute_window_blocks() -> u64 {
    201_600 // ~7 days at 3s blocks — a generous ceiling; sessions pick smaller.
}

fn default_inference_settlement_max_session_duration_blocks() -> u64 {
    2_592_000 // ~90 days at 3s blocks — ceiling on escrow lock-up.
}

fn default_archive_unbonding_period_blocks() -> u64 {
    201_600 // ~7 days at 3s blocks; a safe non-trivial unbonding delay
}

fn default_finality_depth() -> u64 {
    3 // Default: 3 blocks for finality
}

fn default_storage_fee_per_byte() -> Balance {
    100 // 100 base units per byte (~0.0000001 Koppa per byte)
}

fn default_max_metadata_bytes() -> u64 {
    16384 // 16 KB max metadata size
}

fn default_min_contract_gas() -> u64 {
    21000 // Similar to Ethereum's base gas
}

fn default_max_contract_gas() -> u64 {
    10_000_000 // 10M gas limit per transaction
}

fn default_max_access_list_bytes() -> u64 {
    16_384 // matches max_metadata_bytes; ~148 Private recipients per file
}

fn default_activation_grace_blocks() -> u64 {
    50 // ~100s at 2s blocks; SNIP can request 150 if 5min wall-clock is needed
}

fn default_abandonment_fee_percent() -> u64 {
    10 // 10% of fee_pool retained on abandonment
}

fn default_max_chunk_count_per_file() -> u32 {
    1_048_576 // 1 TB at CHUNK_SIZE = 1 MB; 128 KB bitmap row max
}

fn default_max_chunk_indices_per_tx() -> u32 {
    65_536 // bounds AcceptAssignmentV2 tx size; multi-tx OR-merge handles larger sets
}

fn default_assignment_replication_factor() -> u32 {
    3 // baseline R=3; effective R is min(this, active_snapshot_size)
}

fn default_max_assignment_aware_challenges_per_block() -> u32 {
    16 // issue #100: bounded per-interval challenge budget
}

fn default_max_files_sampled_per_interval() -> u32 {
    8 // issue #100: files inspected per interval
}

fn default_max_chunks_sampled_per_file() -> u32 {
    4 // issue #100: chunks sampled per file per interval
}

fn default_validator_inactivity_window_blocks() -> u64 {
    20_160 // ~7 days of proposer slots at target cadence (dormant design param)
}
fn default_validator_inactivity_warn_bps() -> u16 {
    1_000 // 10% missed (dormant)
}
fn default_validator_inactivity_inactive_bps() -> u16 {
    3_300 // 33% missed (dormant)
}
fn default_validator_inactivity_removal_bps() -> u16 {
    5_000 // 50% missed (dormant)
}
fn default_validator_reclaim_delay_blocks() -> u64 {
    201_600 // ~7 days at 3s blocks (dormant)
}

/// SRC-201 Messaging Parameters. Unknown fields are refused (#268).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessagingParams {
    /// Daily free message quota per address
    #[serde(default = "default_msg_daily_quota")]
    pub daily_quota: u32,
    /// Maximum message size in bytes
    #[serde(default = "default_msg_max_size")]
    pub max_message_size: u32,
    /// Minimum stake for trusted sender tier
    #[serde(default = "default_msg_min_stake")]
    pub min_trust_stake: Balance,
    /// Enable gas sponsorship for messages
    #[serde(default = "default_sponsorship_enabled")]
    pub sponsorship_enabled: bool,
    /// Initial sponsorship fund (Koppa)
    #[serde(default)]
    pub initial_sponsorship_fund: Balance,
    /// Registry admin address (optional)
    #[serde(default)]
    pub registry_admin: Option<String>,
    /// Spam score threshold for restrictions
    #[serde(default = "default_spam_threshold")]
    pub spam_threshold: u32,
    /// High spam score requiring stake
    #[serde(default = "default_high_spam_threshold")]
    pub high_spam_threshold: u32,
    /// Cooldown blocks before stake withdrawal
    #[serde(default = "default_stake_cooldown")]
    pub stake_cooldown_blocks: u64,
}

fn default_msg_daily_quota() -> u32 {
    DEFAULT_DAILY_QUOTA
}

fn default_msg_max_size() -> u32 {
    DEFAULT_MAX_MESSAGE_SIZE
}

fn default_msg_min_stake() -> Balance {
    DEFAULT_MIN_TRUST_STAKE
}

fn default_sponsorship_enabled() -> bool {
    true
}

fn default_spam_threshold() -> u32 {
    50
}

fn default_high_spam_threshold() -> u32 {
    80
}

fn default_stake_cooldown() -> u64 {
    50400 // ~7 days at 12s blocks
}

impl Default for MessagingParams {
    fn default() -> Self {
        Self {
            daily_quota: default_msg_daily_quota(),
            max_message_size: default_msg_max_size(),
            min_trust_stake: default_msg_min_stake(),
            sponsorship_enabled: default_sponsorship_enabled(),
            initial_sponsorship_fund: 0,
            registry_admin: None,
            spam_threshold: default_spam_threshold(),
            high_spam_threshold: default_high_spam_threshold(),
            stake_cooldown_blocks: default_stake_cooldown(),
        }
    }
}

/// SRC-80X/81X DocClass Parameters. Unknown fields are refused (#268).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocClassParams {
    /// Minimum stake required for issuer registration
    #[serde(default = "default_docclass_min_issuer_stake")]
    pub min_issuer_stake: Balance,
    /// DocClass admin address (optional)
    #[serde(default)]
    pub admin: Option<String>,
    /// Initial registered issuers (for bootstrapping)
    #[serde(default)]
    pub initial_issuers: Vec<String>,
    /// Credential validity period limit, in MILLISECONDS (0 = no limit).
    ///
    /// The unit is the chain's canonical block timestamp unit, read from the
    /// code rather than guessed from the field name: `PoaEngine::current_timestamp`
    /// builds a block's timestamp with `SystemTime::now().duration_since(UNIX_EPOCH)
    /// .as_millis()` (`crates/consensus/src/poa.rs`), and `BlockHeader::timestamp`
    /// documents itself "(ms since epoch)". A credential's `valid_from` and
    /// `expires_at` are the same `Timestamp` alias as that field, so
    /// `expires_at - valid_from` is a duration in milliseconds and this bound
    /// has to be one too.
    ///
    /// This comment said "in seconds" until the unit was settled. It matched no
    /// clock in this tree, and nothing read the field, so nothing was wrong at
    /// runtime -- but a bound applied under the wrong unit is a consensus rule
    /// that refuses lawful credentials by a factor of a thousand, which is why
    /// the unit was established before the reader was written. Read by
    /// `DocClassExecutor` at and above
    /// [`ChainParams::docclass_credential_validity_bound_enabled_from_height`],
    /// and by nothing below it.
    #[serde(default)]
    pub max_credential_validity: u64,
    /// Whether to require issuer stake for registration
    #[serde(default = "default_require_issuer_stake")]
    pub require_issuer_stake: bool,
}

fn default_docclass_min_issuer_stake() -> Balance {
    1_000_000_000_000 // 1000 Koppa (10^12 base units)
}

fn default_require_issuer_stake() -> bool {
    true
}

impl Default for DocClassParams {
    fn default() -> Self {
        Self {
            min_issuer_stake: default_docclass_min_issuer_stake(),
            admin: None,
            initial_issuers: Vec::new(),
            max_credential_validity: 0, // No limit
            require_issuer_stake: default_require_issuer_stake(),
        }
    }
}

impl Default for ChainParams {
    fn default() -> Self {
        Self {
            block_time_ms: 2000,        // 2 seconds
            max_block_bytes: 1_000_000, // 1 MB
            max_txs_per_block: 1000,
            min_fee: 1,
            finality_depth: default_finality_depth(),
            storage_fee_per_byte: default_storage_fee_per_byte(),
            max_metadata_bytes: default_max_metadata_bytes(),
            min_contract_gas: default_min_contract_gas(),
            max_contract_gas: default_max_contract_gas(),
            staking: Some(StakingParams::default()),
            messaging: Some(MessagingParams::default()),
            docclass: Some(DocClassParams::default()),
            max_access_list_bytes: default_max_access_list_bytes(),
            activation_grace_blocks: default_activation_grace_blocks(),
            abandonment_fee_percent: default_abandonment_fee_percent(),
            max_chunk_count_per_file: default_max_chunk_count_per_file(),
            max_chunk_indices_per_tx: default_max_chunk_indices_per_tx(),
            assignment_replication_factor: default_assignment_replication_factor(),
            // Production-safe default: V2 disabled. Tests and dev genesis
            // (snip-mirror, local) opt in via `with_v2_enabled()` or by
            // setting the field explicitly in their genesis JSON.
            v2_enabled_from_height: None,
            // Production-safe default: OmniNode subprotocol disabled.
            // Activation is coordinated separately, after the chain has
            // shipped Phase 2-4 of the InferenceAttestation work.
            omninode_enabled_from_height: None,
            omninode_sponsored_attestation_enabled_from_height: None,
            // Production-safe default: Education-LMS suite disabled.
            // Activation is coordinated separately, post Phase 2-6.
            education_enabled_from_height: None,
            // Production-safe default: smart contracts dormant. Activation is a
            // coordinated, consensus-breaking validator upgrade (changes the
            // state-root formula); never set in default/mainnet config.
            contracts_enabled_from_height: None,
            // Production-safe default: the account-state commitment is NOT
            // folded into the block state root. Activation is a coordinated,
            // consensus-breaking validator upgrade (it adds a field to the
            // root); never set in default/mainnet config without one.
            account_root_enabled_from_height: None,
            // Production-safe default: on-chain governance dormant. Activation
            // is a coordinated validator upgrade; never set in default/mainnet
            // config. See docs/specs/GOVERNANCE-V1.md.
            governance_enabled_from_height: None,
            // No governance parameters configured by default.
            governance: None,
            // Production-safe default: archive-node withdrawal dormant (issue
            // #20). Activation is a coordinated validator upgrade.
            archive_unbonding_enabled_from_height: None,
            archive_unbonding_period_blocks: default_archive_unbonding_period_blocks(),
            // Production-safe default: archive-node chunk reassignment dormant
            // (issue #62). Activation is a coordinated validator upgrade.
            archive_reassignment_enabled_from_height: None,
            // Production-safe default: legacy PoR challenge targeting (issue
            // #97). Activation is a coordinated validator upgrade.
            por_assignment_targeting_enabled_from_height: None,
            // Production-safe defaults: service-grant claiming and monetary-
            // policy governance dormant; validator-inactivity schedule is a
            // dormant design parameterization (no auto-tracking exists yet).
            service_grants_enabled_from_height: None,
            monetary_policy_enabled_from_height: None,
            validator_inactivity_window_blocks: default_validator_inactivity_window_blocks(),
            validator_inactivity_warn_bps: default_validator_inactivity_warn_bps(),
            validator_inactivity_inactive_bps: default_validator_inactivity_inactive_bps(),
            validator_inactivity_removal_bps: default_validator_inactivity_removal_bps(),
            validator_reclaim_delay_blocks: default_validator_reclaim_delay_blocks(),
            // Production-safe default: bounded PoR scheduler dormant (issue
            // #100). Activation is a coordinated validator upgrade.
            assignment_aware_por_scheduler_enabled_from_height: None,
            max_assignment_aware_challenges_per_block:
                default_max_assignment_aware_challenges_per_block(),
            max_files_sampled_per_interval: default_max_files_sampled_per_interval(),
            max_chunks_sampled_per_file: default_max_chunks_sampled_per_file(),
            // Production-safe default: OmniNode inference settlement dormant
            // (issue #61). Activation is a coordinated validator upgrade.
            inference_settlement_enabled_from_height: None,
            inference_settlement_max_dispute_window_blocks:
                default_inference_settlement_max_dispute_window_blocks(),
            inference_settlement_max_session_duration_blocks:
                default_inference_settlement_max_session_duration_blocks(),
            inference_settlement_dispute_threshold_bps: None,
            inference_settlement_consistency_enabled_from_height: None,
            inference_verifier_bonding_enabled_from_height: None,
            inference_verifier_unbonding_period_blocks:
                default_inference_verifier_unbonding_period_blocks(),
            // Production-safe defaults: compute-pool and beacon subsystems
            // dormant. Fail-closed until their typed parameter surfaces exist
            // (issue #118 foundation).
            compute_pool_enabled_from_height: None,
            beacon_enabled_from_height: None,
            // Production default: the application-journal boundary is OBSERVED
            // from this node's own journal history rather than pinned. Not an
            // "off" position — the write side is ungated, so the first block a
            // node publishes establishes the boundary and every block from there
            // up is required to have a record.
            application_journal_enabled_from_height: None,
            // Production-safe default: no beacon parameter surface (typed config
            // absent). The gate above stays dormant regardless.
            beacon_params: None,
            // Production-safe default: no beacon schedule declared.
            beacon_schedule: None,
            // Production-safe default: no compute-pool parameter surface. No
            // value is compiled in for any of its fields.
            compute_pool_params: None,
            // Production-safe default: sponsored public-key registration (issue
            // #145) unavailable. Activation is a coordinated validator upgrade;
            // never set in default/mainnet config.
            messaging_sponsored_registration_enabled_from_height: None,
            // Production-safe default: nft block denial becomes a charged failure — dormant.
            nft_receipt_failure_enabled_from_height: None,
            // Production-safe default: registration stake is held instead of destroyed — dormant.
            docclass_stake_escrow_enabled_from_height: None,
            // Production-safe default: the docclass identity index gets a key of its own — dormant.
            docclass_subject_index_split_enabled_from_height: None,
            // Production-safe default: only the issuer may revoke a docclass credential — dormant.
            docclass_revocation_standing_enabled_from_height: None,
            // Production-safe default: healthcare operations check the authority they were specified with — dormant.
            healthcare_authorization_enabled_from_height: None,
            // Production-safe default: legal consolidate, transfer and supersession check authority — dormant.
            legal_authorization_enabled_from_height: None,
            // Production-safe default: a revoked finance issuer stops being an issuer — dormant.
            finance_authorization_enabled_from_height: None,
            // Production-safe default: a revoked employment issuer stops being an issuer — dormant.
            employment_authorization_enabled_from_height: None,
            // Production-safe default: property operations bind to the row and the registry — dormant.
            property_authorization_enabled_from_height: None,
            // Production-safe default: tax operations bind to the row and the registry — dormant.
            tax_authorization_enabled_from_height: None,
            // Production-safe default: eight subsystems see the block's timestamp instead of a literal zero — dormant.
            subsystem_block_timestamp_enabled_from_height: None,
            subsystem_tx_index_enabled_from_height: None,
            subsystem_allocation_bound_enabled_from_height: None,
            subsystem_tx_write_set_bound_enabled_from_height: None,
            // Production-safe default: the tax proof store and its subject index stop disagreeing — dormant.
            tax_proof_lifecycle_enabled_from_height: None,
            // Production-safe default: an nft approval or metadata rewrite answers to the owner, the lock and the collection — dormant.
            nft_token_authority_enabled_from_height: None,
            // Production-safe default: agreement signature rows and the parties' signed flags agree — dormant.
            agreement_signature_integrity_enabled_from_height: None,
            // Production-safe default: a healthcare write consults the row it is about to change — dormant.
            healthcare_state_precondition_enabled_from_height: None,
            // Production-safe default: VerifyProof stops succeeding for a proof that does not exist — dormant.
            subsystem_proof_presence_enabled_from_height: None,
            // Production-safe default: the nft update arms apply the creation arm's rules — dormant.
            nft_update_path_parity_enabled_from_height: None,
            // Production-safe default: an operation that writes nothing stops reporting success — dormant.
            subsystem_no_op_receipt_enabled_from_height: None,
            // Production-safe default: phase one — silence is never a refusal — dormant.
            peer_protocol_declaration_required_from_height: None,
            // Production-safe default: a docclass issuer stops rewriting its own authority — dormant.
            docclass_issuer_authority_enabled_from_height: None,
            // Production-safe default: a credential's revocation history is a history — dormant.
            docclass_revocation_record_enabled_from_height: None,
            // Production-safe default: the declared subcode decides the family and the check — dormant.
            docclass_credential_schema_enabled_from_height: None,
            // Production-safe default: an identity root records what the chain decided — dormant.
            docclass_identity_binding_enabled_from_height: None,
            // Production-safe default: the declared issuer-stake rule is the rule applied — dormant.
            docclass_issuer_stake_requirement_enabled_from_height: None,
            // Production-safe default: a failed nft receipt reports the fee that was taken — dormant.
            nft_charged_receipt_enabled_from_height: None,
            // Production-safe default: the two nft token indexes empty the same way — dormant.
            nft_index_symmetry_enabled_from_height: None,
            // Production-safe default: a collection id stops being a function of the block clock alone — dormant.
            nft_collection_id_nonce_enabled_from_height: None,
            // Production-safe default: VerifyProof stops claiming to verify — dormant.
            subsystem_proof_unsupported_enabled_from_height: None,
            // Production-safe default: a property transition consults the status of the row it changes — dormant.
            property_state_precondition_enabled_from_height: None,
            // Production-safe default: a property merge records the relationship it asserts — dormant.
            property_asset_relationship_enabled_from_height: None,
            // Production-safe default: Agreement arms needing a party's authority refuse as unsupported — dormant.
            agreement_party_authority_unsupported_enabled_from_height: None,
            // Production-safe default: a consent carries the subject's own signature — dormant.
            healthcare_consent_subject_signature_enabled_from_height: None,
            // Production-safe default: issuer self-registration refuses where no registrar exists — dormant.
            subsystem_issuer_self_registration_unsupported_enabled_from_height: None,
            // Production-safe default: Property SubmitProof refuses as unsupported — dormant.
            property_proof_submission_unsupported_enabled_from_height: None,
            // Production-safe default: a collection cannot record a royalty this chain will never pay — dormant.
            nft_unpayable_royalty_refused_enabled_from_height: None,
            // Production-safe default: a DocClass credential carrying a signature nothing checks refuses — dormant.
            docclass_signature_unsupported_enabled_from_height: None,
            // Production-safe default: a credential's validity window is bounded by the configured maximum — dormant.
            docclass_credential_validity_bound_enabled_from_height: None,
            // Production-safe default: an attribute key no allowlist covers refuses — dormant.
            docclass_unknown_attribute_refused_enabled_from_height: None,
            // Production-safe default: an operation carrying an unresolvable policy_id refuses — dormant.
            subsystem_ambiguous_policy_id_refused_enabled_from_height: None,
            // Production-safe default: UpdateCollectionConfig stops recording a royalty arrangement — dormant.
            nft_royalty_operation_unsupported_enabled_from_height: None,
            // Production-safe default: the credential schema validator keeps its compiled-in activation height — dormant.
            credential_schema_validation_enabled_from_height: None,
            // Production-safe default: a contract call returning an error keeps its staged writes as before — dormant.
            contract_error_rollback_enabled_from_height: None,
            // Production-safe default: messaging keeps reading the block timestamp as before — dormant.
            messaging_timestamp_units_enabled_from_height: None,
            // Production-safe default: a node-registry UpdateStatus executes as before — dormant.
            node_registry_update_status_unsupported_enabled_from_height: None,
            // Production-safe default: BeginUnstake's challenge check reads as before — dormant.
            archive_unbonding_own_challenges_enabled_from_height: None,
            // Production-safe default: a storage challenge may target any assigned, Active archive — dormant.
            por_attested_targets_enabled_from_height: None,
            // Production-safe default: transaction signatures are checked as before — dormant.
            strict_transaction_signatures_enabled_from_height: None,
            // Production-safe default: SubmitEvidence executes as before — dormant.
            staking_submit_evidence_unsupported_enabled_from_height: None,
            // Production-safe default: a sponsored envelope executes as before — dormant.
            messaging_sponsored_envelope_verification_enabled_from_height: None,
            // Production-safe default: messaging operations charge as before — dormant.
            messaging_fee_nonce_accounting_enabled_from_height: None,
            // Production-safe default: contracts run on the unmetered engine — dormant.
            contract_metering_enabled_from_height: None,
            // No block-level contract gas budget (inert while the metering gate is closed).
            max_block_contract_gas: None,
            // No separate deploy ceiling: deploys stay bounded by max_contract_gas.
            max_contract_deploy_gas: None,
            // C5 registry ingress: dormant, no gate.
            registry_enabled_from_height: None,
            registry_min_timelock_blocks: None,
            registry_max_approval_window: None,
            registry_test_limits: None,
            // Planned validator maintenance (#248): dormant, no gate.
            validator_maintenance_enabled_from_height: None,
            validator_maintenance_test_limits: None,
            // #351 G5 membership surface: dormant, no surface.
            membership: None,
        }
    }
}

impl ChainParams {
    /// Convenience for tests + dev genesis JSONs where V2 should be enabled
    /// from genesis. Production chains MUST NOT use this — they should set
    /// `v2_enabled_from_height` explicitly to a chosen activation height
    /// (or leave it `None`) in their `genesis.json`.
    pub fn with_v2_enabled() -> Self {
        Self {
            v2_enabled_from_height: Some(0),
            ..Self::default()
        }
    }

    /// Convenience for tests + dev genesis where smart contracts should be
    /// enabled from genesis (also enables V2, since contract txs are V2).
    /// Production chains MUST NOT use this — set `contracts_enabled_from_height`
    /// explicitly to a coordinated activation height.
    pub fn with_contracts_enabled() -> Self {
        Self {
            v2_enabled_from_height: Some(0),
            contracts_enabled_from_height: Some(0),
            ..Self::default()
        }
    }
}

impl ChainParams {
    /// Calculate required fee for storing NFT metadata
    /// Returns base_fee + (metadata_bytes * storage_fee_per_byte)
    pub fn calculate_nft_storage_fee(&self, metadata_bytes: usize) -> Balance {
        let storage_fee = (metadata_bytes as u128).saturating_mul(self.storage_fee_per_byte);
        self.min_fee.saturating_add(storage_fee)
    }

    /// Validate metadata size against limits
    pub fn validate_metadata_size(&self, metadata_bytes: usize) -> bool {
        metadata_bytes as u64 <= self.max_metadata_bytes
    }

    /// Validate the dormant subsystem activation gates that do not yet have a
    /// typed parameter surface.
    ///
    /// `compute_pool_enabled_from_height` and `beacon_enabled_from_height` are
    /// fail-closed: they must remain `None` until their required parameter
    /// structures exist (`ComputePoolParams`, blocked on B0 #123 + C1 #130;
    /// `BeaconParams`, blocked on BR1 #127). This method does not — and cannot
    /// — prevent constructing a `ChainParams` (in code or by deserializing one
    /// in isolation) that carries `Some(h)`. The guarantee is loader-level:
    /// [`Genesis::validate`] calls this, so every genesis admitted through the
    /// authoritative loader rejects any `Some(_)` for these gates.
    ///
    /// Without the validator set, the #126 topology guard cannot run here; it
    /// runs in [`Genesis::validate`], which passes the set. The compute-pool
    /// gate is refused further down either way.
    /// C5 registry ingress (#128) is dormant: refuse a genesis document that
    /// sets the registry gate, T_min, W or the test-only limit override. None
    /// is allocated in any consensus-configuration schema this binary writes,
    /// so a genesis that set one would change execution without changing any
    /// digest.
    ///
    /// Called by [`Genesis::validate`], the check every genesis document load
    /// runs ([`Genesis::from_file`], [`Genesis::from_json`]); every node
    /// command builds its chain parameters from such a load, so no chain can
    /// set these. It is not part of [`Self::validate`], the runtime activation
    /// check, so that tests which build a chain in memory with
    /// [`Genesis::new`] can model the activation; nothing in production
    /// constructs chain parameters that way.
    pub fn refuse_unallocated_registry_ingress(&self) -> Result<()> {
        for (field, set) in [
            ("registry_enabled_from_height", self.registry_enabled_from_height.is_some()),
            ("registry_min_timelock_blocks", self.registry_min_timelock_blocks.is_some()),
            ("registry_max_approval_window", self.registry_max_approval_window.is_some()),
            ("registry_test_limits", self.registry_test_limits.is_some()),
        ] {
            if set {
                return Err(GenesisError::RegistryIngressNotAllocated { field });
            }
        }
        Ok(())
    }

    /// Planned validator maintenance (#248) is dormant: refuse a genesis
    /// document that sets the gate or the test-only profile override. Neither
    /// is allocated in any consensus-configuration schema this binary writes,
    /// so a genesis that set one would change block validity and proposer
    /// selection without changing any digest.
    ///
    /// Called by [`Genesis::validate`], the check every genesis document load
    /// runs, so no chain can set them. Not part of [`Self::validate`], so tests
    /// that build a chain in memory with [`Genesis::new`] can model the
    /// activation.
    pub fn refuse_unallocated_validator_maintenance(&self) -> Result<()> {
        for (field, set) in [
            (
                "validator_maintenance_enabled_from_height",
                self.validator_maintenance_enabled_from_height.is_some(),
            ),
            (
                "validator_maintenance_test_limits",
                self.validator_maintenance_test_limits.is_some(),
            ),
        ] {
            if set {
                return Err(GenesisError::ValidatorMaintenanceNotAllocated { field });
            }
        }
        Ok(())
    }

    /// The G5 membership surface (#351) is dormant: refuse a genesis
    /// document that sets it. Nothing of it is allocated in any
    /// consensus-configuration schema this binary writes, so a genesis that
    /// set it would change which validators sign without changing any digest.
    ///
    /// Called by [`Genesis::validate`], the check every genesis document load
    /// runs, on every network. Not part of [`Self::validate`], the runtime
    /// check, so that tests which build a chain in memory with
    /// [`Genesis::new`] can model the surface; nothing in production builds
    /// chain parameters that way.
    pub fn refuse_unallocated_membership(&self) -> Result<()> {
        if self.membership.is_some() {
            return Err(GenesisError::MembershipNotAllocated);
        }
        Ok(())
    }

    /// Planned validator maintenance (#248): the load-time rules for the gate
    /// G, checked in this order when G is set:
    ///
    /// * L1: the test-only profile override is never loaded;
    /// * L2: the genesis validator list has at least
    ///   [`VALIDATOR_MAINTENANCE_MIN_ACTIVE`] (7) entries: the load-time half
    ///   of the deterministic refusal below seven;
    /// * L3: `peer_protocol_declaration_required_from_height` is set and at
    ///   most G, so a binary that predates the rule refuses the post-activation
    ///   protocol explicitly;
    /// * L4: `application_journal_enabled_from_height` is set and at most G,
    ///   so every maintenance row is journal-reversible from its first write.
    ///
    /// L5 (G above the chain head on a node's first start with the gate) is the
    /// activation-recording rule every new gate follows once it joins
    /// `activation_heights()` in the allocation change.
    ///
    /// With G unset nothing else is required. DORMANT: every genesis document
    /// load refuses the gate first
    /// ([`Self::refuse_unallocated_validator_maintenance`]); the activation
    /// change replaces that refusal with this check, and until then it is
    /// called by tests only.
    pub fn check_validator_maintenance_load_rules(&self, validator_count: usize) -> Result<()> {
        let Some(gate) = self.validator_maintenance_enabled_from_height else {
            return Ok(());
        };
        let refuse = |rule: String| Err(GenesisError::ValidatorMaintenanceLoadRule { gate, rule });
        if self.validator_maintenance_test_limits.is_some() {
            return refuse("L1: the test-only profile override is never loaded".to_string());
        }
        if (validator_count as u64) < VALIDATOR_MAINTENANCE_MIN_ACTIVE {
            return refuse(format!(
                "L2: the genesis validator list has {validator_count} entries; planned \
                 maintenance needs at least {VALIDATOR_MAINTENANCE_MIN_ACTIVE}"
            ));
        }
        match self.peer_protocol_declaration_required_from_height {
            Some(p) if p <= gate => {}
            _ => {
                return refuse(
                    "L3: peer_protocol_declaration_required_from_height must be set and at \
                     most the maintenance gate"
                        .to_string(),
                )
            }
        }
        match self.application_journal_enabled_from_height {
            Some(j) if j <= gate => {}
            _ => {
                return refuse(
                    "L4: application_journal_enabled_from_height must be set and at most the \
                     maintenance gate"
                        .to_string(),
                )
            }
        }
        Ok(())
    }

    /// The load-time rules for the G5 membership surface, in this order:
    ///
    /// 1. `epoch_length` is at least 1;
    /// 2. `max_validators` is at least the ratified N_min,
    ///    [`pool_topology::PRODUCT_MINIMUM`] (5), and at most the ratified
    ///    cap, [`MAX_GENESIS_VALIDATORS`] (29,127; VS-6(a));
    /// 3. `staking.epoch_length` is 0: the legacy staking epochs stay refused
    ///    for good, whatever the surface says.
    ///
    /// With no surface nothing is required. DORMANT: every genesis document
    /// load refuses the surface first
    /// ([`Self::refuse_unallocated_membership`]). The allocation replaces
    /// that refusal with this check; until then it is called by tests only.
    /// Whether certified finality is active at or below the activation height
    /// is not a load rule: it is the state an applied manifest
    /// creates, which the engine checks.
    pub fn check_membership_load_rules(&self) -> Result<()> {
        let Some(m) = &self.membership else {
            return Ok(());
        };
        let refuse = |rule| Err(GenesisError::MembershipLoadRule { rule });
        if m.epoch_length == 0 {
            return refuse("membership.epoch_length must be at least 1");
        }
        if (m.max_validators as usize) < pool_topology::PRODUCT_MINIMUM {
            return refuse("membership.max_validators must be at least N_min = 5");
        }
        if m.max_validators as usize > MAX_GENESIS_VALIDATORS {
            return refuse("membership.max_validators must be at most 29127");
        }
        if self.staking.as_ref().is_some_and(|s| s.epoch_length != 0) {
            return refuse(
                "staking.epoch_length must stay 0; the surface carries its own epoch length",
            );
        }
        Ok(())
    }

    /// C5 registry ingress (#128): the load-time rules for the registry gate
    /// A (README §16 §1.4), checked in this order:
    ///
    /// 1. the test-only limit override is never loaded;
    /// 2. with A set: T_min and W are both set;
    /// 3. `governance` is set, and `governance_enabled_from_height` is set and
    ///    at most A;
    /// 4. `application_journal_enabled_from_height` is set and at most A;
    /// 5. A is above [`REGISTRY_GATE_LEGACY_ROOT_HEIGHT`], below which an
    ///    imported root is adopted rather than verified, so the root fold of
    ///    P(h) and R(h) would bind nothing;
    /// 6. `peer_protocol_declaration_required_from_height` is set and at most A.
    ///
    /// With A unset nothing else is required. DORMANT: every genesis document
    /// load refuses every C5 field first
    /// ([`Self::refuse_unallocated_registry_ingress`]), because the fields are
    /// not allocated in any consensus-configuration schema. The activation
    /// change replaces that refusal with this check; until then it is called
    /// by tests only. The value ranges of T_min and W are the wire's
    /// (`RegistryIngressParams::validate`), applied at execution.
    pub fn check_registry_gate_load_rules(&self) -> Result<()> {
        if self.registry_test_limits.is_some() {
            return Err(GenesisError::RegistryIngressNotAllocated {
                field: "registry_test_limits",
            });
        }
        let Some(gate) = self.registry_enabled_from_height else {
            return Ok(());
        };
        let refuse = |rule| Err(GenesisError::RegistryGateLoadRule { gate, rule });
        if self.registry_min_timelock_blocks.is_none() || self.registry_max_approval_window.is_none() {
            return refuse("registry_min_timelock_blocks and registry_max_approval_window must both be set");
        }
        if self.governance.is_none() {
            return refuse("governance must be set");
        }
        if !matches!(self.governance_enabled_from_height, Some(g) if g <= gate) {
            return refuse("governance_enabled_from_height must be set and at most the registry gate");
        }
        if !matches!(self.application_journal_enabled_from_height, Some(j) if j <= gate) {
            return refuse("application_journal_enabled_from_height must be set and at most the registry gate");
        }
        if gate <= REGISTRY_GATE_LEGACY_ROOT_HEIGHT {
            return refuse("the registry gate must be above the legacy root compatibility height 496720");
        }
        if !matches!(self.peer_protocol_declaration_required_from_height, Some(p) if p <= gate) {
            return refuse(
                "peer_protocol_declaration_required_from_height must be set and at most the registry gate",
            );
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_over(None)
    }

    /// [`Self::validate`], with the #126 pool topology guard applied to
    /// `validators` (the genesis validator list) when it is given.
    fn validate_over(&self, validators: Option<&[[u8; 32]]>) -> Result<()> {
        // ── protocol v1 proposer and membership rules, first ────────────────
        //
        // Round-robin proposers over the static genesis validator set. A
        // stake-weighted or dynamic-epoch staking section is refused here, and
        // again by the consensus engine's constructor, through the same
        // `StakingParams::check_protocol_v1`.
        if let Some(staking) = &self.staking {
            staking
                .check_protocol_v1()
                .map_err(GenesisError::StakingProtocolV1)?;
        }
        if self.compute_pool_enabled_from_height.is_some() {
            // The validator-topology guard (#126), before anything else on the
            // activation path: pool enablement over fewer than
            // `pool_topology::PRODUCT_MINIMUM` validators is refused. The set
            // is the genesis validator list, which the protocol v1 rule just
            // above makes the whole, static, live membership; the guard adds no
            // epoch rule of its own. At or above the minimum nothing is
            // admitted by it: every refusal below still applies.
            if let Some(validators) = validators {
                pool_topology::check_pool_activation(validators)
                    .map_err(GenesisError::PoolActivationTopology)?;
            }
            // The activation path. With parameters declared, they are checked
            // before the refusal below, and the retention relations refuse
            // first while any of their inputs is undefined (#129). Absent
            // parameters are refused exactly as before.
            if let Some(cp) = &self.compute_pool_params {
                self.validate_compute_pool_params(cp)?;
                compute_pool_retention_inputs::check_activation(
                    cp,
                    self.finality_depth,
                    compute_pool_retention_inputs::UnsourcedRetentionInputs::undefined(),
                )
                .map_err(GenesisError::ComputePoolActivationRefused)?;
            }
            return Err(GenesisError::IncompleteSubsystemActivation {
                gate: "compute_pool_enabled_from_height",
            });
        }
        // ── block contract gas budget: only with the gate (#279) ───────────────
        //
        // A budget without the metering gate is inert, and is refused rather
        // than recorded: the budget is set together with the gate, or not at all.
        if let (None, Some(budget)) = (
            self.contract_metering_enabled_from_height,
            self.max_block_contract_gas,
        ) {
            return Err(GenesisError::BlockContractGasWithoutMetering { budget });
        }
        // ── block contract gas budget >= per-transaction ceiling (#279) ─────
        //
        // Structural only; it ratifies neither value. Checked whenever both the
        // metering gate and the budget are set (the budget is inert otherwise),
        // so any single admissible contract transaction fits an otherwise empty
        // block and selection and import stay total.
        if let (Some(_), Some(budget)) = (
            self.contract_metering_enabled_from_height,
            self.max_block_contract_gas,
        ) {
            if budget < self.max_contract_gas {
                return Err(GenesisError::BlockContractGasBelowTxCeiling {
                    budget,
                    ceiling: self.max_contract_gas,
                });
            }
        }
        // ── deploy ceiling: only with the gate, between the tx ceiling and the
        //    block budget (#279) ──────────────────────────────────────────────
        //
        // Structural only; it ratifies no value.
        if let Some(deploy) = self.max_contract_deploy_gas {
            if self.contract_metering_enabled_from_height.is_none() {
                return Err(GenesisError::ContractDeployGasWithoutMetering { ceiling: deploy });
            }
            if deploy < self.max_contract_gas {
                return Err(GenesisError::ContractDeployGasBelowTxCeiling {
                    deploy,
                    ceiling: self.max_contract_gas,
                });
            }
            if let Some(budget) = self.max_block_contract_gas {
                if budget < deploy {
                    return Err(GenesisError::BlockContractGasBelowDeployCeiling {
                        budget,
                        deploy,
                    });
                }
            }
        }
        if self.beacon_enabled_from_height.is_some() {
            return Err(GenesisError::IncompleteSubsystemActivation {
                gate: "beacon_enabled_from_height",
            });
        }
        // ── the undo-before-commitment ordering, enforced at load ───────────
        //
        //     application_journal_enabled_from_height <= account_root_enabled_from_height
        //
        // The account-root gate folds account state into the authoritative block
        // state root. Above it, a node that cannot RESTORE account rows during a
        // reorg cannot agree about the root either — it is stuck with a state it
        // can neither revert nor justify. The generic application journal is the
        // only record that restores every family a block wrote, so it must be
        // authoritative from at or before the height the commitment starts.
        //
        // `None` on the journal gate is rejected here rather than treated as
        // "always on". `None` means OBSERVED FROM CHAIN — each node's boundary
        // is its own first journalled height — which is fine for node-local undo
        // metadata and not fine once consensus output depends on it: two
        // validators would hold different boundaries and find out at a reorg.
        // Opening the account commitment therefore forces the journal boundary
        // to be CHAIN-DEFINED, written in the same genesis document, covered by
        // the same genesis identity, and read the same way by every validator.
        //
        // Both `None` is legal and is the production default: no commitment, no
        // requirement.
        //
        // This is a LOAD-time check, so an inconsistent pair is refused before a
        // block executes rather than at the boundary 100,000 blocks later.
        match (
            self.application_journal_enabled_from_height,
            self.account_root_enabled_from_height,
        ) {
            (_, None) => {}
            (None, Some(account_root)) => {
                return Err(GenesisError::AccountRootWithoutJournalGate { account_root })
            }
            (Some(journal), Some(account_root)) if journal > account_root => {
                return Err(GenesisError::JournalGateAfterAccountRoot {
                    journal,
                    account_root,
                })
            }
            (Some(_), Some(_)) => {}
        }

        // ── the enforcement-before-divergence ordering, enforced at load ────
        //
        //     peer_protocol_declaration_required_from_height
        //         <= min(height of any open REMEDIATION_GATES)
        //
        // Below the first remediation activation every node — old binary, new
        // binary, declared, silent — executes the same rules, so admitting a
        // peer that has declared nothing costs nothing, and that is exactly why
        // the protocol-digest handshake was deployable in the first place.
        //
        // At that height the rules diverge, and silence stops being harmless:
        // an undeclared peer is now indistinguishable from one running the
        // unremediated binary, and the only two things this node can say about
        // it are both false. So enforcement must have begun by then.
        //
        // Both directions are refused, because both produce the same band of
        // heights in which the guarantee is absent: enforcement set LATER than
        // the gate leaves an explicit window, and enforcement left `None`
        // leaves an unbounded one. `None` on this field does not mean "always
        // enforce" — it means phase one forever.
        //
        // Both `None` is legal and is the production default: no remediation
        // gate open, no requirement.
        //
        // A LOAD-time check, so the pair is refused before a block executes
        // rather than at the activation height itself.
        match (
            self.peer_protocol_declaration_required_from_height,
            self.remediation_activation_floor(),
        ) {
            (_, None) => {}
            (None, Some((gate, height))) => {
                return Err(
                    GenesisError::RemediationGateWithoutPeerProtocolEnforcement { gate, height },
                )
            }
            (Some(enforcement), Some((gate, height))) if enforcement > height => {
                return Err(GenesisError::PeerProtocolEnforcementAfterRemediationGate {
                    enforcement,
                    gate,
                    height,
                })
            }
            (Some(_), Some(_)) => {}
        }

        // ── the two sponsored-messaging gates, at one height ────────────────
        //
        //     messaging_sponsored_envelope_verification_enabled_from_height
        //         == messaging_fee_nonce_accounting_enabled_from_height
        //
        // Both unset, or both set to the same height. The envelope gate
        // authenticates a sponsored envelope and executes its amount as a
        // payment; the accounting gate charges every refusal once and spends
        // an authenticated envelope's nonce. Apart, there is a band in which an
        // authorization is refused and stays valid, or one that is never
        // authenticated is charged. Checked after the peer-declaration
        // ordering, which applies to each gate on its own.
        match (
            self.messaging_sponsored_envelope_verification_enabled_from_height,
            self.messaging_fee_nonce_accounting_enabled_from_height,
        ) {
            (None, None) => {}
            (Some(envelope), Some(accounting)) if envelope == accounting => {}
            (envelope, accounting) => {
                return Err(GenesisError::MessagingEnvelopeAndAccountingGatesApart {
                    envelope,
                    accounting,
                })
            }
        }

        // ── the healthcare consent-grant ordering, enforced at load ─────────
        //
        //     healthcare_authorization_enabled_from_height
        //         <= healthcare_consent_subject_signature_enabled_from_height
        //
        // The grant gate makes `GrantConsent` carry the SUBJECT's own signature
        // over the consent. What it does not reach is `SupersedeConsent`, which
        // carries a replacement `ConsentEnvelope` and is gated by the
        // AUTHORIZATION height instead. Below that height supersession checks
        // nothing about the sender at all (ACTIVATION-AUDIT row AU-1), so a
        // stranger supersedes any consent that exists with a replacement naming
        // any subject they like — which mints exactly the record `GrantConsent`
        // has just been stopped from minting.
        //
        // So the grant gate's guarantee is CONDITIONAL on the other gate, and a
        // conditional guarantee that is only written down is one an operator can
        // activate half of. It was written down — in the field's doc comment and
        // in `the_grant_gate_alone_does_not_close_supersession` — and it is
        // enforced here so that the half-activation is not merely discouraged.
        //
        // `None` on the authorization gate is refused when the grant gate is
        // open, for the same reason the journal pair refuses it: `None` is not
        // "later", it is never, so the supersession route stays open at every
        // height above the grant gate rather than for a bounded band.
        //
        // Both `None` is legal and is the production default: no grant gate, no
        // requirement. Authorization open alone is legal too — it is a strictly
        // stronger configuration than the default and closes AU-1's arm without
        // claiming anything about the grant arm.
        //
        // A LOAD-time check, on the genesis path through [`Genesis::validate`]
        // and on the restart path through
        // `sumchain_state::account_root::validate_runtime_activation`, so the
        // pair is refused before a block executes rather than at the boundary.
        match (
            self.healthcare_authorization_enabled_from_height,
            self.healthcare_consent_subject_signature_enabled_from_height,
        ) {
            (_, None) => {}
            (None, Some(grant)) => {
                return Err(GenesisError::ConsentGrantGateWithoutHealthcareAuthorization { grant })
            }
            (Some(authorization), Some(grant)) if authorization > grant => {
                return Err(GenesisError::HealthcareAuthorizationAfterConsentGrantGate {
                    authorization,
                    grant,
                })
            }
            (Some(_), Some(_)) => {}
        }

        // The beacon PARAMETER surface (#127) MAY be declared while the gate stays
        // dormant — but only if internally consistent (draft §7.4). This validates
        // the config at load; it does NOT open the gate (still rejected above).
        if let Some(bp) = &self.beacon_params {
            bp.validate()?;
        }
        // The compute-pool PARAMETER surface (#215) MAY likewise be declared
        // while the gate stays dormant, but only if structurally valid and
        // within retention relations 1 and 2 (#129). It does NOT open the gate
        // (still rejected above).
        if let Some(cp) = &self.compute_pool_params {
            self.validate_compute_pool_params(cp)?;
        }
        // The beacon SCHEDULE (#127) MAY likewise be declared dormant, but only if
        // internally consistent (epoch_length ≥ 1, strictly-ordered phase offsets).
        // Not an activation height — the gate stays rejected above.
        if let Some(sched) = &self.beacon_schedule {
            sched
                .validate()
                .map_err(|e| GenesisError::InvalidBeaconSchedule {
                    reason: e_reason(e),
                })?;
        }
        Ok(())
    }
}

impl ChainParams {
    /// A declared `ComputePoolParamsV1`, gate set or not: the `&self`
    /// structural validation (#215), then retention relations 1 and 2 against
    /// [`Self::finality_depth`] (#129). Relations 3 and 4 need inputs that are
    /// undefined; see [`compute_pool_retention_inputs`].
    fn validate_compute_pool_params(
        &self,
        cp: &sumchain_primitives::compute_pool_params::ComputePoolParamsV1,
    ) -> Result<()> {
        cp.validate()
            .map_err(|e| GenesisError::InvalidComputePoolParams {
                reason: e.to_string(),
            })?;
        compute_pool_retention_inputs::validate_declared(cp, self.finality_depth)
            .map_err(GenesisError::InvalidComputePoolRetention)
    }
}

/// Map a schedule error to a stable reason string (kept out of `validate` for
/// brevity).
fn e_reason(e: sumchain_primitives::beacon_schedule::BeaconScheduleError) -> &'static str {
    use sumchain_primitives::beacon_schedule::BeaconScheduleError as E;
    match e {
        E::ZeroEpochLength => "epoch_length must be >= 1",
        E::UnorderedOffsets => {
            "phase offsets must satisfy strict separation: key_cutoff < deal_start <= \
             deal_cutoff < complaint_start <= complaint_deadline, with a non-empty \
             signing window (complaint_deadline + 1 < epoch_length)"
        }
        E::Overflow => "beacon epoch derivation overflowed u64",
    }
}

/// BR1 randomness-beacon threshold / fault parameters as an authoritative genesis
/// config surface (issue #127). A plain, self-contained serde struct: it deliberately
/// does NOT depend on `sumchain-beacon-runtime` (which links `blst`), so the genesis
/// crate stays free of the pairing linkage. Its [`validate`](Self::validate) enforces
/// the SAME ratified §7.4 inequalities as `sumchain_beacon_runtime::BeaconParams::
/// validated`; the state producer re-validates through that runtime constructor (the
/// single source of truth for the executable runtime), so the two cannot silently
/// diverge — a mismatch would fail the runtime's own construction. Unknown
/// fields are refused (#268).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeaconParamsConfig {
    /// Byzantine faults tolerated `f`.
    pub f: u32,
    /// Additional crash slack `c`.
    pub c: u32,
    /// Reconstruction threshold `T` (partials to combine; commitment count/deal).
    pub t: u32,
    /// QUAL / qualification size `Q_dkg`.
    pub q_dkg: u32,
    /// Committee size `n` (membership-snapshot cardinality).
    pub n: u32,
}

impl BeaconParamsConfig {
    /// Validate the draft §7.4 inequalities. **Delegates to the single shared
    /// predicate** `sumchain_primitives::beacon_schedule::validate_beacon_params` —
    /// the SAME rule the runtime's `BeaconParams::validated` uses — so genesis and the
    /// runtime accept/reject exactly the same parameter space (no drift).
    pub fn validate(&self) -> Result<()> {
        sumchain_primitives::beacon_schedule::validate_beacon_params(
            self.f, self.c, self.t, self.q_dkg, self.n,
        )
        .map_err(|v| GenesisError::InvalidBeaconParams { reason: v.reason() })
    }
}

/// Domain separator for the genesis activation digest.
///
/// Versioned in the string: a future digest that covers a different field set is
/// a different value under a different domain, so the two can never be compared
/// by accident.
pub const GENESIS_ACTIVATION_DIGEST_DOMAIN: &[u8] = b"sumchain/genesis-activation/v1";

impl ChainParams {
    /// Every activation height this binary knows, in a FIXED declared order.
    ///
    /// The order is the digest's order and must never be permuted: reordering
    /// changes the digest without changing a single height, which would read to
    /// an operator as a genesis mismatch that is not one.
    ///
    /// The list is exhaustive by test, not by discipline —
    /// `genesis_activation_digest.rs::every_activation_height_is_covered_by_the_digest`
    /// reads the field declarations out of this file and fails if one is missing
    /// here. A gate added to `ChainParams` and forgotten here would otherwise be
    /// a height that two validators could silently disagree about.
    pub fn activation_heights(&self) -> Vec<(&'static str, Option<u64>)> {
        vec![
            (
                "v2_enabled_from_height",
                self.v2_enabled_from_height,
            ),
            (
                "omninode_enabled_from_height",
                self.omninode_enabled_from_height,
            ),
            (
                "omninode_sponsored_attestation_enabled_from_height",
                self.omninode_sponsored_attestation_enabled_from_height,
            ),
            (
                "education_enabled_from_height",
                self.education_enabled_from_height,
            ),
            (
                "contracts_enabled_from_height",
                self.contracts_enabled_from_height,
            ),
            (
                "account_root_enabled_from_height",
                self.account_root_enabled_from_height,
            ),
            (
                "governance_enabled_from_height",
                self.governance_enabled_from_height,
            ),
            (
                "archive_unbonding_enabled_from_height",
                self.archive_unbonding_enabled_from_height,
            ),
            (
                "archive_reassignment_enabled_from_height",
                self.archive_reassignment_enabled_from_height,
            ),
            (
                "por_assignment_targeting_enabled_from_height",
                self.por_assignment_targeting_enabled_from_height,
            ),
            (
                "service_grants_enabled_from_height",
                self.service_grants_enabled_from_height,
            ),
            (
                "monetary_policy_enabled_from_height",
                self.monetary_policy_enabled_from_height,
            ),
            (
                "assignment_aware_por_scheduler_enabled_from_height",
                self.assignment_aware_por_scheduler_enabled_from_height,
            ),
            (
                "inference_settlement_enabled_from_height",
                self.inference_settlement_enabled_from_height,
            ),
            (
                "inference_settlement_consistency_enabled_from_height",
                self.inference_settlement_consistency_enabled_from_height,
            ),
            (
                "inference_verifier_bonding_enabled_from_height",
                self.inference_verifier_bonding_enabled_from_height,
            ),
            (
                "compute_pool_enabled_from_height",
                self.compute_pool_enabled_from_height,
            ),
            (
                "application_journal_enabled_from_height",
                self.application_journal_enabled_from_height,
            ),
            (
                "beacon_enabled_from_height",
                self.beacon_enabled_from_height,
            ),
            (
                "messaging_sponsored_registration_enabled_from_height",
                self.messaging_sponsored_registration_enabled_from_height,
            ),
            (
                "nft_receipt_failure_enabled_from_height",
                self.nft_receipt_failure_enabled_from_height,
            ),
            (
                "docclass_stake_escrow_enabled_from_height",
                self.docclass_stake_escrow_enabled_from_height,
            ),
            (
                "docclass_subject_index_split_enabled_from_height",
                self.docclass_subject_index_split_enabled_from_height,
            ),
            (
                "docclass_revocation_standing_enabled_from_height",
                self.docclass_revocation_standing_enabled_from_height,
            ),
            (
                "healthcare_authorization_enabled_from_height",
                self.healthcare_authorization_enabled_from_height,
            ),
            (
                "legal_authorization_enabled_from_height",
                self.legal_authorization_enabled_from_height,
            ),
            (
                "finance_authorization_enabled_from_height",
                self.finance_authorization_enabled_from_height,
            ),
            (
                "employment_authorization_enabled_from_height",
                self.employment_authorization_enabled_from_height,
            ),
            (
                "property_authorization_enabled_from_height",
                self.property_authorization_enabled_from_height,
            ),
            (
                "tax_authorization_enabled_from_height",
                self.tax_authorization_enabled_from_height,
            ),
            (
                "subsystem_block_timestamp_enabled_from_height",
                self.subsystem_block_timestamp_enabled_from_height,
            ),
            (
                "subsystem_tx_index_enabled_from_height",
                self.subsystem_tx_index_enabled_from_height,
            ),
            (
                "subsystem_allocation_bound_enabled_from_height",
                self.subsystem_allocation_bound_enabled_from_height,
            ),
            (
                "subsystem_tx_write_set_bound_enabled_from_height",
                self.subsystem_tx_write_set_bound_enabled_from_height,
            ),
            (
                "tax_proof_lifecycle_enabled_from_height",
                self.tax_proof_lifecycle_enabled_from_height,
            ),
            (
                "nft_token_authority_enabled_from_height",
                self.nft_token_authority_enabled_from_height,
            ),
            (
                "agreement_signature_integrity_enabled_from_height",
                self.agreement_signature_integrity_enabled_from_height,
            ),
            (
                "healthcare_state_precondition_enabled_from_height",
                self.healthcare_state_precondition_enabled_from_height,
            ),
            (
                "subsystem_proof_presence_enabled_from_height",
                self.subsystem_proof_presence_enabled_from_height,
            ),
            (
                "nft_update_path_parity_enabled_from_height",
                self.nft_update_path_parity_enabled_from_height,
            ),
            (
                "subsystem_no_op_receipt_enabled_from_height",
                self.subsystem_no_op_receipt_enabled_from_height,
            ),
            (
                "peer_protocol_declaration_required_from_height",
                self.peer_protocol_declaration_required_from_height,
            ),
            (
                "docclass_issuer_authority_enabled_from_height",
                self.docclass_issuer_authority_enabled_from_height,
            ),
            (
                "nft_charged_receipt_enabled_from_height",
                self.nft_charged_receipt_enabled_from_height,
            ),
            (
                "docclass_revocation_record_enabled_from_height",
                self.docclass_revocation_record_enabled_from_height,
            ),
            (
                "docclass_credential_schema_enabled_from_height",
                self.docclass_credential_schema_enabled_from_height,
            ),
            (
                "nft_index_symmetry_enabled_from_height",
                self.nft_index_symmetry_enabled_from_height,
            ),
            (
                "docclass_identity_binding_enabled_from_height",
                self.docclass_identity_binding_enabled_from_height,
            ),
            (
                "docclass_issuer_stake_requirement_enabled_from_height",
                self.docclass_issuer_stake_requirement_enabled_from_height,
            ),
            (
                "nft_collection_id_nonce_enabled_from_height",
                self.nft_collection_id_nonce_enabled_from_height,
            ),
            (
                "subsystem_proof_unsupported_enabled_from_height",
                self.subsystem_proof_unsupported_enabled_from_height,
            ),
            (
                "property_state_precondition_enabled_from_height",
                self.property_state_precondition_enabled_from_height,
            ),
            (
                "property_asset_relationship_enabled_from_height",
                self.property_asset_relationship_enabled_from_height,
            ),
            (
                "agreement_party_authority_unsupported_enabled_from_height",
                self.agreement_party_authority_unsupported_enabled_from_height,
            ),
            (
                "healthcare_consent_subject_signature_enabled_from_height",
                self.healthcare_consent_subject_signature_enabled_from_height,
            ),
            (
                "subsystem_issuer_self_registration_unsupported_enabled_from_height",
                self.subsystem_issuer_self_registration_unsupported_enabled_from_height,
            ),
            (
                "property_proof_submission_unsupported_enabled_from_height",
                self.property_proof_submission_unsupported_enabled_from_height,
            ),
            (
                "nft_unpayable_royalty_refused_enabled_from_height",
                self.nft_unpayable_royalty_refused_enabled_from_height,
            ),
            (
                "docclass_signature_unsupported_enabled_from_height",
                self.docclass_signature_unsupported_enabled_from_height,
            ),
            (
                "docclass_credential_validity_bound_enabled_from_height",
                self.docclass_credential_validity_bound_enabled_from_height,
            ),
            (
                "docclass_unknown_attribute_refused_enabled_from_height",
                self.docclass_unknown_attribute_refused_enabled_from_height,
            ),
            (
                "subsystem_ambiguous_policy_id_refused_enabled_from_height",
                self.subsystem_ambiguous_policy_id_refused_enabled_from_height,
            ),
            (
                "nft_royalty_operation_unsupported_enabled_from_height",
                self.nft_royalty_operation_unsupported_enabled_from_height,
            ),
            (
                "credential_schema_validation_enabled_from_height",
                self.credential_schema_validation_enabled_from_height,
            ),
            (
                "contract_error_rollback_enabled_from_height",
                self.contract_error_rollback_enabled_from_height,
            ),
            (
                "messaging_timestamp_units_enabled_from_height",
                self.messaging_timestamp_units_enabled_from_height,
            ),
            (
                "node_registry_update_status_unsupported_enabled_from_height",
                self.node_registry_update_status_unsupported_enabled_from_height,
            ),
            (
                "archive_unbonding_own_challenges_enabled_from_height",
                self.archive_unbonding_own_challenges_enabled_from_height,
            ),
            (
                "por_attested_targets_enabled_from_height",
                self.por_attested_targets_enabled_from_height,
            ),
            (
                "strict_transaction_signatures_enabled_from_height",
                self.strict_transaction_signatures_enabled_from_height,
            ),
            (
                "staking_submit_evidence_unsupported_enabled_from_height",
                self.staking_submit_evidence_unsupported_enabled_from_height,
            ),
            (
                "messaging_sponsored_envelope_verification_enabled_from_height",
                self.messaging_sponsored_envelope_verification_enabled_from_height,
            ),
            (
                "messaging_fee_nonce_accounting_enabled_from_height",
                self.messaging_fee_nonce_accounting_enabled_from_height,
            ),
            (
                "contract_metering_enabled_from_height",
                self.contract_metering_enabled_from_height,
            ),
        ]
    }

    /// The earliest height at which any of the twenty [`REMEDIATION_GATES`]
    /// changes behaviour, or `None` if every one of them is dormant.
    ///
    /// This is the deadline that
    /// [`ChainParams::peer_protocol_declaration_required_from_height`] must
    /// meet. Below it every node — declared, undeclared, old, new — executes
    /// the same rules, so admitting an undeclared peer costs nothing. At it,
    /// the rules diverge, and an undeclared peer becomes indistinguishable from
    /// one enforcing the other set.
    ///
    /// Looked up by NAME through [`ChainParams::activation_heights`] rather
    /// than by reading twenty fields again: the names are already exhaustive by
    /// test there, so a gate renamed on one side and not the other fails
    /// loudly here instead of silently dropping out of the floor.
    pub fn remediation_activation_floor(&self) -> Option<(&'static str, u64)> {
        let heights = self.activation_heights();
        let mut floor: Option<(&'static str, u64)> = None;
        for gate in REMEDIATION_GATES {
            let (name, height) = heights
                .iter()
                .find(|(n, _)| n == gate)
                .copied()
                .unwrap_or_else(|| {
                    panic!(
                        "remediation gate `{gate}` is not covered by                          activation_heights(); the two lists have drifted and                          the enforcement deadline would silently skip it"
                    )
                });
            if let Some(h) = height {
                if floor.is_none_or(|(_, best)| h < best) {
                    floor = Some((name, h));
                }
            }
        }
        floor
    }
}

/// The fifty-three remediation gates, by field name.
///
/// The count in this sentence has been wrong twice, both times because a wave
/// added gates and nothing checked the prose. It is checked now:
/// `tools/lane-b/gate-structure-check.py` pins this list against the WIRING
/// table as SETS, so the names cannot drift even while a sentence does.
///
/// Every one of them is dormant in `ChainParams::default()` and each opens a
/// rule change that a node built before it cannot reproduce. They are named
/// here — rather than only in the accessors that read them — because
/// [`ChainParams::peer_protocol_declaration_required_from_height`] has to be at
/// or below the first of them, and "the first of them" is not a question any
/// other list in this file can answer: `activation_heights()` also covers gates
/// that a live chain may legitimately have passed long ago.
///
/// Pinned against the accessor table in
/// `crates/state/tests/remediation_gates.rs`, which is the list the executors
/// actually read. A gate added there and not here would be a rule change this
/// deadline does not see; a merge that dropped one from either side is caught
/// by the same test.
/// The height up to which an imported block's state root is adopted rather
/// than verified: `sumchain_storage::candidate::LEGACY_ROOT_COMPATIBILITY_HEIGHT`,
/// mirrored here because this crate cannot depend on storage. A state test
/// pins the two equal. The C5 registry gate A must be above it (README §16 §1.4).
pub const REGISTRY_GATE_LEGACY_ROOT_HEIGHT: u64 = 496_720;

pub const REMEDIATION_GATES: &[&str] = &[
    "nft_receipt_failure_enabled_from_height",
    "docclass_stake_escrow_enabled_from_height",
    "docclass_subject_index_split_enabled_from_height",
    "docclass_revocation_standing_enabled_from_height",
    "healthcare_authorization_enabled_from_height",
    "legal_authorization_enabled_from_height",
    "finance_authorization_enabled_from_height",
    "employment_authorization_enabled_from_height",
    "property_authorization_enabled_from_height",
    "tax_authorization_enabled_from_height",
    "subsystem_block_timestamp_enabled_from_height",
    "subsystem_tx_index_enabled_from_height",
    "subsystem_allocation_bound_enabled_from_height",
    "tax_proof_lifecycle_enabled_from_height",
    "nft_token_authority_enabled_from_height",
    "agreement_signature_integrity_enabled_from_height",
    "healthcare_state_precondition_enabled_from_height",
    "subsystem_proof_presence_enabled_from_height",
    "nft_update_path_parity_enabled_from_height",
    "subsystem_no_op_receipt_enabled_from_height",
    "docclass_issuer_authority_enabled_from_height",
    "docclass_revocation_record_enabled_from_height",
    "docclass_credential_schema_enabled_from_height",
    "docclass_identity_binding_enabled_from_height",
    "docclass_issuer_stake_requirement_enabled_from_height",
    "nft_charged_receipt_enabled_from_height",
    "nft_index_symmetry_enabled_from_height",
    "nft_collection_id_nonce_enabled_from_height",
    "subsystem_proof_unsupported_enabled_from_height",
    "subsystem_tx_write_set_bound_enabled_from_height",
    "property_state_precondition_enabled_from_height",
    "property_asset_relationship_enabled_from_height",
    "agreement_party_authority_unsupported_enabled_from_height",
    "healthcare_consent_subject_signature_enabled_from_height",
    "subsystem_issuer_self_registration_unsupported_enabled_from_height",
    "property_proof_submission_unsupported_enabled_from_height",
    "nft_unpayable_royalty_refused_enabled_from_height",
    "docclass_signature_unsupported_enabled_from_height",
    "docclass_credential_validity_bound_enabled_from_height",
    "docclass_unknown_attribute_refused_enabled_from_height",
    "subsystem_ambiguous_policy_id_refused_enabled_from_height",
    "nft_royalty_operation_unsupported_enabled_from_height",
    "credential_schema_validation_enabled_from_height",
    "contract_error_rollback_enabled_from_height",
    "messaging_timestamp_units_enabled_from_height",
    "node_registry_update_status_unsupported_enabled_from_height",
    "archive_unbonding_own_challenges_enabled_from_height",
    "por_attested_targets_enabled_from_height",
    "strict_transaction_signatures_enabled_from_height",
    "staking_submit_evidence_unsupported_enabled_from_height",
    "messaging_sponsored_envelope_verification_enabled_from_height",
    "messaging_fee_nonce_accounting_enabled_from_height",
    "contract_metering_enabled_from_height",
];

/// What changed between the activation parameters a database was last started
/// under and the ones it is being started under now.
///
/// Three outcomes, and the distinction between them is the whole value: a
/// coordinated activation IS a change to `genesis.json`, so a startup check that
/// refused every change would refuse the thing it exists to protect. What must
/// be refused is a change to a gate the chain has ALREADY PASSED.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivationChange {
    /// A gate whose height is still in the future under both the old value and
    /// the new one. This is a coordinated activation being scheduled, rescheduled
    /// or cancelled, and it is legitimate — noisy, and legitimate.
    Retuned {
        gate: String,
        from: Option<u64>,
        to: Option<u64>,
    },
    /// A gate that had ALREADY FIRED under the recorded height and now carries a
    /// different one, or none.
    ///
    /// Blocks were produced under the old rule. Changing the height now does not
    /// change them; it changes what this binary believes about them, which is
    /// how a node computes a different root for a block it already accepted and
    /// discovers it during a reorg.
    AlreadyActive {
        gate: String,
        from: Option<u64>,
        to: Option<u64>,
    },
    /// A gate that was dormant (or scheduled ahead) and is now set to a height
    /// the chain has already passed.
    ///
    /// Every block between that height and the head was produced WITHOUT the
    /// rule. A node starting under this configuration would reject its own
    /// history, or worse, accept it and diverge from the moment it next
    /// recomputed a root.
    RetroactivelyOpened { gate: String, to: u64 },
}

impl ActivationChange {
    /// May a node start under this change?
    ///
    /// Only [`Self::Retuned`]. The other two describe a rule being changed
    /// underneath blocks that already exist, which is not a configuration
    /// change — it is a different chain wearing this one's database.
    pub fn is_permitted(&self) -> bool {
        matches!(self, ActivationChange::Retuned { .. })
    }

    pub fn gate(&self) -> &str {
        match self {
            ActivationChange::Retuned { gate, .. }
            | ActivationChange::AlreadyActive { gate, .. }
            | ActivationChange::RetroactivelyOpened { gate, .. } => gate,
        }
    }
}

impl std::fmt::Display for ActivationChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn h(v: &Option<u64>) -> String {
            match v {
                Some(n) => n.to_string(),
                None => "dormant".to_string(),
            }
        }
        match self {
            ActivationChange::Retuned { gate, from, to } => write!(
                f,
                "{gate}: {} -> {} (both still ahead of the chain; permitted)",
                h(from),
                h(to)
            ),
            ActivationChange::AlreadyActive { gate, from, to } => write!(
                f,
                "{gate}: {} -> {} — the chain has ALREADY PASSED {}; blocks exist \
                 under the old rule and this changes what they mean",
                h(from),
                h(to),
                h(from)
            ),
            ActivationChange::RetroactivelyOpened { gate, to } => write!(
                f,
                "{gate}: set to {to}, which the chain has already passed; every \
                 block above {to} was produced without this rule"
            ),
        }
    }
}

/// The gates that existed before this binary began recording activation heights.
///
/// # Why this list is closed
///
/// [`ChainParams::activation_changes`] can only compare against a record, and a
/// database written by a binary that never recorded one has nothing to compare
/// against. That is not a hypothetical: `ACTIVATION_META_KEY` does not exist in
/// the deployed binary, so the FIRST start of every node that upgrades to this
/// one has no record — and that start is exactly the one where thirteen gates
/// the operator has never configured before are most likely to carry a wrong
/// height.
///
/// On that start, a gate set at or below the current height means one of two
/// things, and the database cannot tell them apart:
///
///   * the chain genuinely passed that height under a binary that implemented
///     the rule — true for every gate on this list, because they shipped in the
///     binary that produced those blocks; or
///   * the rule is being applied retroactively to blocks produced without it,
///     which is [`ActivationChange::RetroactivelyOpened`] with no record to
///     detect it.
///
/// So this list is the grandfather clause, and it is CLOSED: it names the gates
/// that were already live, which is a historical fact and cannot grow. A gate
/// introduced after it — every one of the thirteen, and every future one —
/// is not on it, and must therefore be dated ahead of the chain on a first
/// start. That default is the safe direction: a new gate someone forgets to
/// think about is REFUSED with a message rather than silently believed.
///
/// Pinned by `every_grandfathered_gate_still_exists` and
/// `a_gate_this_binary_introduced_is_not_grandfathered`.
pub const GATES_PREDATING_ACTIVATION_RECORDING: &[&str] = &[
    "archive_reassignment_enabled_from_height",
    "archive_unbonding_enabled_from_height",
    "assignment_aware_por_scheduler_enabled_from_height",
    "beacon_enabled_from_height",
    "compute_pool_enabled_from_height",
    "contracts_enabled_from_height",
    "education_enabled_from_height",
    "governance_enabled_from_height",
    "inference_settlement_consistency_enabled_from_height",
    "inference_settlement_enabled_from_height",
    "inference_verifier_bonding_enabled_from_height",
    "messaging_sponsored_registration_enabled_from_height",
    "monetary_policy_enabled_from_height",
    "omninode_enabled_from_height",
    "omninode_sponsored_attestation_enabled_from_height",
    "por_assignment_targeting_enabled_from_height",
    "service_grants_enabled_from_height",
    "v2_enabled_from_height",
];

impl ChainParams {
    /// Compare these activation heights against the ones this database was last
    /// started under.
    ///
    /// `recorded` is `(gate name, height)` as persisted. A gate present here and
    /// absent from `recorded` is treated as having been dormant, which is what a
    /// binary that did not know the gate would have believed — so adding a gate
    /// to `ChainParams` and starting an old database is a [`Self::Retuned`] if
    /// the new height is ahead and a refusal if it is not.
    ///
    /// Unchanged gates produce nothing. The result is the change set, and an
    /// empty result means the configuration is identical.
    pub fn activation_changes(
        &self,
        recorded: &[(String, Option<u64>)],
        current_height: u64,
    ) -> Vec<ActivationChange> {
        let mut out = Vec::new();
        for (gate, now) in self.activation_heights() {
            let before = recorded
                .iter()
                .find(|(name, _)| name == gate)
                .map(|(_, h)| *h)
                .unwrap_or(None);
            if before == now {
                continue;
            }
            // Had the old height already fired? If so, nothing about this gate
            // may move: blocks exist that were produced under it.
            if matches!(before, Some(h) if h <= current_height) {
                out.push(ActivationChange::AlreadyActive {
                    gate: gate.to_string(),
                    from: before,
                    to: now,
                });
                continue;
            }
            // The old height had not fired. The new one must not have either.
            if let Some(h) = now {
                if h <= current_height {
                    out.push(ActivationChange::RetroactivelyOpened {
                        gate: gate.to_string(),
                        to: h,
                    });
                    continue;
                }
            }
            out.push(ActivationChange::Retuned {
                gate: gate.to_string(),
                from: before,
                to: now,
            });
        }
        out
    }

    /// Which gates a database with NO activation record must not be started
    /// under.
    ///
    /// [`Self::activation_changes`] needs a record. This is the case where there
    /// is none — the first start of an upgraded node — and it asks the only
    /// question that can still be asked: is this gate claiming to have fired for
    /// blocks this database already holds?
    ///
    /// A gate on [`GATES_PREDATING_ACTIVATION_RECORDING`] may be, and normally
    /// is: it shipped in the binary that produced those blocks, so
    /// `v2_enabled_from_height: Some(0)` on a chain at height 500,000 is the
    /// ordinary configuration and not a fault. Every other gate is one this
    /// binary introduced; no block below the head was produced under it, so a
    /// height at or below the head is retroactive by construction.
    ///
    /// Returns the refusals, empty when the configuration is startable. At
    /// `current_height` 0 the result is always empty: an empty chain has passed
    /// nothing, so no height is retroactive and a genesis may open any gate it
    /// likes at 0.
    pub fn retroactive_gates_on_a_first_start(&self, current_height: u64) -> Vec<ActivationChange> {
        if current_height == 0 {
            return Vec::new();
        }
        self.activation_heights()
            .into_iter()
            .filter(|(gate, _)| !GATES_PREDATING_ACTIVATION_RECORDING.contains(gate))
            .filter_map(|(gate, height)| match height {
                Some(h) if h <= current_height => Some(ActivationChange::RetroactivelyOpened {
                    gate: gate.to_string(),
                    to: h,
                }),
                _ => None,
            })
            .collect()
    }

    /// The activation heights as `(name, height)` pairs that own their strings,
    /// for persisting.
    pub fn recorded_activation_heights(&self) -> Vec<(String, Option<u64>)> {
        self.activation_heights()
            .into_iter()
            .map(|(name, h)| (name.to_string(), h))
            .collect()
    }
}

/// Genesis configuration
///
/// Read through `GenesisJson`, which refuses unknown fields (#268).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "GenesisJson")]
pub struct Genesis {
    /// Chain identifier
    pub chain_id: ChainId,
    /// Genesis timestamp (milliseconds since epoch)
    pub genesis_time: Timestamp,
    /// Validator public keys (base58 encoded)
    pub validators: Vec<String>,
    /// Initial account allocations (address -> balance).
    ///
    /// Keys may be written as base58 or hex; each account may appear once,
    /// however it is spelled. [`Genesis::canonical_alloc`] is the one place
    /// they are interpreted. A key repeated verbatim in the JSON is refused at
    /// parse time, because a map would otherwise keep one value silently.
    pub alloc: HashMap<String, Balance>,
    /// Chain parameters
    pub params: ChainParams,
}

/// The genesis document as it is read: [`Genesis`]'s fields, and nothing else
/// (#268).
///
/// An unknown field is refused, and the error names it; before, it was ignored,
/// so a parameter written next to `params` instead of inside it, or a
/// misspelled top-level name, vanished without a word. The one exception is a
/// top-level [`GenesisComment`], because the tracked network template
/// (`genesis/mainnet_genesis.json`) carries one. Inside `params` `_comment` is
/// an unknown field like any other.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisJson {
    chain_id: ChainId,
    genesis_time: Timestamp,
    validators: Vec<String>,
    #[serde(deserialize_with = "alloc_json::deserialize")]
    alloc: HashMap<String, Balance>,
    params: ChainParams,
    #[serde(rename = "_comment", default)]
    _comment: GenesisComment,
}

/// The top-level `_comment` of a genesis document: text for the people who
/// edit the file, and metadata only (#268).
///
/// It must be a JSON string; any other value, `null` included, is refused with
/// an error that names `_comment`. Its text is dropped when the document is
/// read, so it is not part of [`Genesis`], and nothing derived from a
/// [`Genesis`] (the genesis block and its hash, the genesis state, the
/// activation and protocol digests, the consensus-configuration commitment)
/// depends on it.
#[derive(Default)]
struct GenesisComment;

impl<'de> Deserialize<'de> for GenesisComment {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Text;
        impl serde::de::Visitor<'_> for Text {
            type Value = GenesisComment;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("`_comment` as a string (it is a text annotation, and nothing else)")
            }
            fn visit_str<E: serde::de::Error>(
                self,
                _text: &str,
            ) -> std::result::Result<GenesisComment, E> {
                Ok(GenesisComment)
            }
        }
        deserializer.deserialize_str(Text)
    }
}

impl From<GenesisJson> for Genesis {
    fn from(json: GenesisJson) -> Self {
        let GenesisJson {
            chain_id,
            genesis_time,
            validators,
            alloc,
            params,
            _comment: _,
        } = json;
        Genesis {
            chain_id,
            genesis_time,
            validators,
            alloc,
            params,
        }
    }
}

/// Allocation-map deserialization that refuses a key repeated verbatim.
mod alloc_json {
    use super::Balance;
    use serde::de::{self, MapAccess, Visitor};
    use serde::Deserializer;
    use std::collections::HashMap;
    use std::fmt;

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<HashMap<String, Balance>, D::Error> {
        struct AllocVisitor;
        impl<'de> Visitor<'de> for AllocVisitor {
            type Value = HashMap<String, Balance>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a map of address to balance")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = HashMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    let balance: Balance = map.next_value()?;
                    if out.contains_key(&key) {
                        return Err(de::Error::custom(format!(
                            "duplicate genesis allocation key {key:?}"
                        )));
                    }
                    out.insert(key, balance);
                }
                Ok(out)
            }
        }
        d.deserialize_map(AllocVisitor)
    }
}

/// Build an allocation map from `(address, balance)` entries, refusing any
/// account named twice — verbatim or under another spelling — instead of
/// letting a later insert overwrite an earlier one.
///
/// For tooling that assembles a genesis in code; the result still goes
/// through [`Genesis::validate`].
pub fn alloc_from_entries(
    entries: impl IntoIterator<Item = (String, Balance)>,
) -> Result<HashMap<String, Balance>> {
    let mut by_address: std::collections::BTreeMap<[u8; 20], String> = Default::default();
    let mut out = HashMap::new();
    for (key, balance) in entries {
        let address = canonical_address(&key)?;
        if let Some(first) = by_address.get(address.as_bytes()) {
            return Err(GenesisError::DuplicateAllocation {
                address: address.to_base58(),
                first: first.clone(),
                second: key,
            });
        }
        by_address.insert(*address.as_bytes(), key.clone());
        out.insert(key, balance);
    }
    Ok(out)
}

/// The one parser for a genesis allocation key: base58, else hex.
fn canonical_address(key: &str) -> Result<Address> {
    Address::from_base58(key)
        .or_else(|_| Address::from_hex(key))
        .map_err(|_| GenesisError::InvalidAddress(key.to_string()))
}

impl Genesis {
    /// Create a new genesis configuration
    pub fn new(
        chain_id: ChainId,
        genesis_time: Timestamp,
        validators: Vec<String>,
        alloc: HashMap<String, Balance>,
        params: ChainParams,
    ) -> Self {
        Self {
            chain_id,
            genesis_time,
            validators,
            alloc,
            params,
        }
    }

    /// Load genesis from a JSON file
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let contents = fs::read_to_string(path)?;
        let genesis: Genesis = serde_json::from_str(&contents)?;
        genesis.validate()?;
        Ok(genesis)
    }

    /// Save genesis to a JSON file
    pub fn to_file<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let contents = serde_json::to_string_pretty(self)?;
        fs::write(path, contents)?;
        Ok(())
    }

    /// Parse from JSON string
    pub fn from_json(json: &str) -> Result<Self> {
        let genesis: Genesis = serde_json::from_str(json)?;
        genesis.validate()?;
        Ok(genesis)
    }

    /// Serialize to JSON string
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Validate the genesis configuration
    pub fn validate(&self) -> Result<()> {
        // C5 registry ingress (#128): dormant, not allocated. First, so a
        // document that sets one hears this before any other rule.
        self.params.refuse_unallocated_registry_ingress()?;
        // Planned validator maintenance (#248): dormant, not allocated.
        self.params.refuse_unallocated_validator_maintenance()?;
        // The G5 membership surface (#351): dormant, not allocated.
        self.params.refuse_unallocated_membership()?;

        self.check_validator_rules()?;

        // Every allocation key parses, and no account is allocated twice under
        // any spelling (#276).
        self.canonical_alloc()?;

        // Fail-closed: reject any genesis that opens a subsystem gate whose
        // typed parameter surface does not exist yet (compute-pool / beacon).
        // The validator set goes with it, for the #126 pool topology guard.
        let validators = self.validator_pubkeys()?;
        self.params.validate_over(Some(&validators))?;

        Ok(())
    }

    /// The validator construction rules (VS-5 and VS-6(a), ratified
    /// 2026-10-21).
    ///
    /// The count is checked first, before any key is looked at: 1 to
    /// [`MAX_GENESIS_VALIDATORS`]. Then each key is checked in declared order:
    /// * it is base58 for 32 bytes;
    /// * it decodes to a curve point, is that point's canonical encoding, and
    ///   is not of small order ([`check_validator_key`]);
    /// * it is not a repeat of an earlier key.
    ///
    /// The first failure is refused, naming the index, the key and the rule.
    /// Nothing is repaired or dropped.
    ///
    /// The declared order is the canonical round-robin order, so a validator
    /// listed twice would get extra turns. A repeat is refused with the same
    /// error and positions as `proposer::check_validator_set`, in one pass
    /// rather than its quadratic one.
    fn check_validator_rules(&self) -> Result<()> {
        let n = self.validators.len();
        if n == 0 {
            return Err(GenesisError::NoValidators);
        }
        if n > MAX_GENESIS_VALIDATORS {
            return Err(GenesisError::TooManyValidators {
                n,
                max: MAX_GENESIS_VALIDATORS,
            });
        }
        let mut seen: HashMap<[u8; 32], usize> = HashMap::with_capacity(n);
        for (i, v) in self.validators.iter().enumerate() {
            let bytes: [u8; 32] = bs58::decode(v)
                .into_vec()
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| GenesisError::InvalidValidator(format!("validator[{i}]: {v}")))?;
            check_validator_key(&bytes).map_err(|rule| GenesisError::InvalidValidatorKey {
                index: i,
                key: v.clone(),
                rule,
            })?;
            if let Some(&first) = seen.get(&bytes) {
                return Err(GenesisError::InvalidValidatorSet(
                    sumchain_primitives::proposer::ProposerSelectionError::DuplicateValidator {
                        first,
                        second: i,
                    },
                ));
            }
            seen.insert(bytes, i);
        }
        Ok(())
    }

    /// Get validator public keys as bytes
    pub fn validator_pubkeys(&self) -> Result<Vec<[u8; 32]>> {
        self.validators
            .iter()
            .map(|v| {
                PublicKey::from_base58(v)
                    .map(|pk| *pk.as_bytes())
                    .map_err(|_| GenesisError::InvalidValidator(v.clone()))
            })
            .collect()
    }

    /// The proposer of the genesis block: the round-robin proposer of height 0,
    /// which is the first declared validator.
    pub fn genesis_proposer(&self) -> Result<[u8; 32]> {
        let pubkeys = self.validator_pubkeys()?;
        sumchain_primitives::proposer::round_robin_proposer(0, &pubkeys)
            .map_err(GenesisError::InvalidValidatorSet)
    }

    /// The allocations as `(address, balance)`, one per account, in ascending
    /// address order.
    ///
    /// The single interpretation of [`Genesis::alloc`]: genesis validation,
    /// state initialization, the genesis state root and block, and the
    /// activation digest all read allocations through here. Each key is
    /// decoded to its 20-byte address, and a second key naming an address
    /// already seen is refused — with equal or different balances, never
    /// resolved by keeping one or adding them. The order is fixed by the
    /// address, never by the map.
    ///
    /// Before #276 an account written under two spellings (base58 and hex, or
    /// hex in two letter cases) was accepted, and which balance was stored, and
    /// which root and genesis hash resulted, depended on map iteration order.
    /// For allocations without duplicates nothing changes: every consumer
    /// already sorted by address or wrote each account independently.
    pub fn canonical_alloc(&self) -> Result<Vec<(Address, Balance)>> {
        // Keys in a fixed order, so the refusal names the same pair every run.
        let mut keys: Vec<&String> = self.alloc.keys().collect();
        keys.sort();
        let mut seen: std::collections::BTreeMap<[u8; 20], (&String, Balance)> =
            Default::default();
        for key in keys {
            let address = canonical_address(key)?;
            if let Some((first, _)) = seen.get(address.as_bytes()) {
                return Err(GenesisError::DuplicateAllocation {
                    address: address.to_base58(),
                    first: (*first).clone(),
                    second: key.clone(),
                });
            }
            seen.insert(*address.as_bytes(), (key, self.alloc[key]));
        }
        Ok(seen
            .into_iter()
            .map(|(bytes, (_, balance))| (Address::from(bytes), balance))
            .collect())
    }

    /// Parse allocations into addresses and balances: [`Genesis::canonical_alloc`].
    pub fn parsed_alloc(&self) -> Result<Vec<(Address, Balance)>> {
        self.canonical_alloc()
    }

    /// Compute the initial state root from allocations
    pub fn compute_state_root(&self) -> Result<Hash> {
        let alloc = self.parsed_alloc()?;

        // Simple state root: hash of sorted (address, balance) pairs
        // In production, this would be a proper merkle patricia trie
        let mut sorted_alloc = alloc.clone();
        sorted_alloc.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

        let mut data = Vec::new();
        for (addr, balance) in sorted_alloc {
            data.extend_from_slice(addr.as_bytes());
            data.extend_from_slice(&balance.to_be_bytes());
        }

        Ok(Hash::hash(&data))
    }

    /// The genesis ACTIVATION DIGEST: one 32-byte value naming the chain and
    /// every height at which its behaviour changes.
    ///
    /// # What this is for
    ///
    /// An activation height is only a coordination mechanism if every validator
    /// holds the same one. Today the heights live in each validator's runtime
    /// `genesis.json`, which is distributed out of band and compared by eye; a
    /// single mistyped digit gives one node a different root formula at a
    /// different height, and nothing reports it until blocks start being
    /// refused. This digest turns that comparison into an equality: two
    /// operators read one hex string to each other, or a monitor scrapes it, and
    /// a difference is visible before the height arrives rather than after.
    ///
    /// It is deliberately NOT a consensus value. Nothing rejects a peer for
    /// disagreeing about it — the chain already rejects the blocks that
    /// disagreement produces, which is the detection the commitment provides.
    /// This is the earlier, cheaper signal.
    ///
    /// # What it covers
    ///
    /// The chain's identity (`chain_id`, `genesis_time`), its validator set in
    /// declared order, its allocations in ascending address order, and every
    /// activation height in [`ChainParams::activation_heights`] — each as a
    /// length-prefixed name, a presence byte and, when present, the height. The
    /// name is folded so that renaming a field, or moving a height from one gate
    /// to another, changes the digest.
    ///
    /// `None` and `Some(0)` are distinguished by the presence byte, which
    /// matters: "dormant forever" and "active from genesis" are opposite
    /// configurations.
    pub fn activation_digest(&self) -> Result<Hash> {
        let mut data = Vec::new();
        data.extend_from_slice(GENESIS_ACTIVATION_DIGEST_DOMAIN);
        data.extend_from_slice(&self.chain_id.to_be_bytes());
        data.extend_from_slice(&self.genesis_time.to_be_bytes());

        // Validators in DECLARED order: the order is the PoA proposer rotation,
        // so two genesis files holding the same set in a different order are
        // different chains and must digest differently.
        data.extend_from_slice(&(self.validators.len() as u64).to_be_bytes());
        for pubkey in self.validator_pubkeys()? {
            data.extend_from_slice(&pubkey);
        }

        // Allocations in ascending address order: a `HashMap` has no order of
        // its own, so without sorting this digest would depend on iteration
        // order and two identical files would disagree.
        let mut alloc: Vec<_> = self.parsed_alloc()?;
        alloc.sort_by_key(|(addr, _)| *addr);
        data.extend_from_slice(&(alloc.len() as u64).to_be_bytes());
        for (addr, balance) in &alloc {
            data.extend_from_slice(addr.as_bytes());
            data.extend_from_slice(&balance.to_be_bytes());
        }

        for (name, height) in self.params.activation_heights() {
            data.extend_from_slice(&(name.len() as u64).to_be_bytes());
            data.extend_from_slice(name.as_bytes());
            match height {
                Some(h) => {
                    data.push(1);
                    data.extend_from_slice(&h.to_be_bytes());
                }
                None => data.push(0),
            }
        }

        Ok(Hash::hash(&data))
    }

    /// Create the genesis block
    pub fn create_genesis_block(&self) -> Result<Block> {
        let state_root = self.compute_state_root()?;
        let proposer = self.genesis_proposer()?;

        let block = Block::genesis(state_root, proposer, self.genesis_time);

        // Genesis block doesn't need a real signature in PoA
        // (it's trusted as the starting point)

        Ok(block)
    }

    /// Create a default local development genesis
    pub fn local_dev(validator_pubkeys: &[&str], prefund_addresses: &[(&str, Balance)]) -> Self {
        let validators: Vec<String> = validator_pubkeys.iter().map(|s| s.to_string()).collect();

        // Never collapse a repeated entry into one: a duplicate is a mistake to
        // surface, not a value to pick (#276). Other spellings of one account
        // are refused by `validate`.
        let mut alloc: HashMap<String, Balance> = HashMap::new();
        for (addr, bal) in prefund_addresses {
            assert!(
                alloc.insert(addr.to_string(), *bal).is_none(),
                "local_dev: {addr} is prefunded twice"
            );
        }

        Self {
            chain_id: 1337, // Local dev chain ID
            genesis_time: 0,
            validators,
            alloc,
            params: ChainParams::default(),
        }
    }
}

/// Node configuration for connecting to a network
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Node name/identifier
    pub name: String,
    /// Path to node data directory
    pub data_dir: String,
    /// Listen address for P2P
    pub listen_addr: String,
    /// Bootstrap nodes to connect to
    pub bootnodes: Vec<String>,
    /// Path to node private key (for P2P identity)
    pub node_key_path: Option<String>,
    /// Whether this node is a validator
    pub is_validator: bool,
    /// Path to validator key (if is_validator)
    pub validator_key_path: Option<String>,
    /// RPC listen address
    pub rpc_addr: String,
    /// Enable RPC
    pub rpc_enabled: bool,
    /// Log level
    pub log_level: String,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            name: "sumchain-node".to_string(),
            data_dir: "data".to_string(),
            listen_addr: "/ip4/0.0.0.0/tcp/30303".to_string(),
            bootnodes: Vec::new(),
            node_key_path: None,
            is_validator: false,
            validator_key_path: None,
            rpc_addr: "127.0.0.1:8545".to_string(),
            rpc_enabled: true,
            log_level: "info".to_string(),
        }
    }
}

impl NodeConfig {
    /// Load from TOML file
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let contents = fs::read_to_string(path)?;
        // Using serde_json for simplicity; in production use toml crate
        let config: NodeConfig =
            serde_json::from_str(&contents).map_err(|e| GenesisError::Json(e))?;
        Ok(config)
    }

    /// Save to file
    pub fn to_file<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let contents = serde_json::to_string_pretty(self)?;
        fs::write(path, contents)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumchain_crypto::KeyPair;

    /// Plan v3.2 — existing `genesis.json` files (without the new V2 fields)
    /// must still deserialize cleanly. Any of the SNIP V2 params landing
    /// without `#[serde(default)]` would break old-genesis loads — this test
    /// catches that by deserializing a minimal-shape genesis and asserting the
    /// V2 fields fall back to their declared defaults.
    #[test]
    fn test_genesis_deserializes_without_v2_fields() {
        let json = r#"{
            "chain_id": 1337,
            "genesis_time": 0,
            "validators": [],
            "alloc": {},
            "params": {
                "block_time_ms": 2000,
                "max_block_bytes": 1000000,
                "max_txs_per_block": 1000,
                "min_fee": 1
            }
        }"#;
        let g: Genesis = serde_json::from_str(json).expect("old-shape genesis must deserialize");
        // Phase 1 v3.0 params.
        assert_eq!(
            g.params.max_access_list_bytes,
            default_max_access_list_bytes()
        );
        assert_eq!(
            g.params.activation_grace_blocks,
            default_activation_grace_blocks()
        );
        assert_eq!(
            g.params.abandonment_fee_percent,
            default_abandonment_fee_percent()
        );
        // v3.2 bitmap-attestation params.
        assert_eq!(
            g.params.max_chunk_count_per_file,
            default_max_chunk_count_per_file()
        );
        assert_eq!(
            g.params.max_chunk_indices_per_tx,
            default_max_chunk_indices_per_tx()
        );
        assert_eq!(
            g.params.assignment_replication_factor,
            default_assignment_replication_factor()
        );
        // v3.3 V2 activation gate: production-safe default is `None`
        // (V2 disabled). An old mainnet genesis upgraded to a V2-aware binary
        // must NOT auto-enable V2 — operator must set the field explicitly.
        assert_eq!(g.params.v2_enabled_from_height, None);
    }

    #[test]
    fn test_genesis_validation() {
        let kp = KeyPair::generate();
        let validator = kp.public_key().to_base58();
        let addr = kp.address().to_base58();

        let genesis = Genesis::new(
            1,
            0,
            vec![validator],
            HashMap::from([(addr, 1_000_000)]),
            ChainParams::default(),
        );

        assert!(genesis.validate().is_ok());
    }

    #[test]
    fn test_no_validators() {
        let genesis = Genesis::new(1, 0, vec![], HashMap::new(), ChainParams::default());

        assert!(matches!(
            genesis.validate(),
            Err(GenesisError::NoValidators)
        ));
    }

    #[test]
    fn test_invalid_validator() {
        let genesis = Genesis::new(
            1,
            0,
            vec!["not-a-valid-pubkey".to_string()],
            HashMap::new(),
            ChainParams::default(),
        );

        assert!(matches!(
            genesis.validate(),
            Err(GenesisError::InvalidValidator(_))
        ));
    }

    #[test]
    fn test_genesis_json_roundtrip() {
        let kp = KeyPair::generate();
        let validator = kp.public_key().to_base58();

        let genesis = Genesis::new(
            1337,
            12345,
            vec![validator],
            HashMap::new(),
            ChainParams::default(),
        );

        let json = genesis.to_json().unwrap();
        let parsed = Genesis::from_json(&json).unwrap();

        assert_eq!(genesis.chain_id, parsed.chain_id);
        assert_eq!(genesis.genesis_time, parsed.genesis_time);
        assert_eq!(genesis.validators, parsed.validators);
    }

    #[test]
    fn test_create_genesis_block() {
        let kp = KeyPair::generate();
        let validator = kp.public_key().to_base58();
        let addr = kp.address().to_base58();

        let genesis = Genesis::new(
            1,
            1000,
            vec![validator],
            HashMap::from([(addr, 1_000_000)]),
            ChainParams::default(),
        );

        let block = genesis.create_genesis_block().unwrap();

        assert_eq!(block.height(), 0);
        assert!(block.header.parent_hash.is_zero());
        assert!(block.transactions.is_empty());
    }

    #[test]
    fn test_state_root_deterministic() {
        let kp = KeyPair::generate();
        let validator = kp.public_key().to_base58();
        let addr = kp.address().to_base58();

        let genesis = Genesis::new(
            1,
            0,
            vec![validator],
            HashMap::from([(addr, 1_000_000)]),
            ChainParams::default(),
        );

        let root1 = genesis.compute_state_root().unwrap();
        let root2 = genesis.compute_state_root().unwrap();

        assert_eq!(root1, root2);
    }

    // ── Validator-quorum activation params (base58, no council/resolver) ──────

    fn gov_params_with_treasury(treasury: Option<Address>) -> GovernanceParams {
        GovernanceParams {
            validator_authority_threshold_bps: 6667,
            quorum_bps: 2000,
            pass_threshold_bps: 5000,
            voting_period_blocks: 7200,
            max_snapshot_holders: 10000,
            proposal_bond: 0,
            treasury,
            min_koppa_for_eligibility: 0,
        }
    }

    #[test]
    fn governance_treasury_round_trips_as_base58() {
        let treasury = Address::new([0x11; 20]);
        let mut p = ChainParams::default();
        p.governance = Some(gov_params_with_treasury(Some(treasury)));
        let json = serde_json::to_string(&p).unwrap();
        // treasury emitted as a base58 string, not a byte array.
        assert!(
            json.contains(&format!("\"treasury\":\"{}\"", treasury.to_base58())),
            "treasury not base58: {json}"
        );
        assert!(!json.contains("\"council\""), "no council field: {json}");
        assert!(
            !json.contains("dispute_resolver"),
            "no resolver field: {json}"
        );
        // round-trips.
        let p2: ChainParams = serde_json::from_str(&json).unwrap();
        let gp = p2.governance.unwrap();
        assert_eq!(gp.validator_authority_threshold_bps, 6667);
        assert_eq!(gp.treasury, Some(treasury));
    }

    #[test]
    fn dispute_threshold_bps_round_trips() {
        let mut p = ChainParams::default();
        p.inference_settlement_dispute_threshold_bps = Some(6667);
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("\"inference_settlement_dispute_threshold_bps\":6667"));
        let p2: ChainParams = serde_json::from_str(&json).unwrap();
        assert_eq!(p2.inference_settlement_dispute_threshold_bps, Some(6667));
    }

    #[test]
    fn consistency_gate_defaults_none_and_round_trips() {
        // Issue #77: dormant by default; absent from a pre-#77 genesis.json decodes
        // to None (serde default); an explicit height round-trips.
        let p = ChainParams::default();
        assert_eq!(p.inference_settlement_consistency_enabled_from_height, None);
        // Older genesis without the key still loads (serde default).
        let mut value = serde_json::to_value(&p).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("inference_settlement_consistency_enabled_from_height");
        let back: ChainParams = serde_json::from_value(value).unwrap();
        assert_eq!(
            back.inference_settlement_consistency_enabled_from_height,
            None
        );
        // Explicit activation height round-trips.
        let mut p2 = ChainParams::default();
        p2.inference_settlement_consistency_enabled_from_height = Some(8_900_000);
        let json = serde_json::to_string(&p2).unwrap();
        let p3: ChainParams = serde_json::from_str(&json).unwrap();
        assert_eq!(
            p3.inference_settlement_consistency_enabled_from_height,
            Some(8_900_000)
        );
    }

    #[test]
    fn sponsored_attestation_gate_default_and_round_trip() {
        // Issue #79: dormant by default; absent-from-genesis decodes to None;
        // explicit height round-trips. v1 attestation is unaffected.
        let p = ChainParams::default();
        assert_eq!(p.omninode_sponsored_attestation_enabled_from_height, None);
        let mut value = serde_json::to_value(&p).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("omninode_sponsored_attestation_enabled_from_height");
        let back: ChainParams = serde_json::from_value(value).unwrap();
        assert_eq!(
            back.omninode_sponsored_attestation_enabled_from_height,
            None
        );
        let mut p2 = ChainParams::default();
        p2.omninode_sponsored_attestation_enabled_from_height = Some(9_100_000);
        let json = serde_json::to_string(&p2).unwrap();
        let p3: ChainParams = serde_json::from_str(&json).unwrap();
        assert_eq!(
            p3.omninode_sponsored_attestation_enabled_from_height,
            Some(9_100_000)
        );
    }

    #[test]
    fn verifier_bonding_params_default_and_round_trip() {
        // Issue #78: dormant by default; unbonding period has a non-zero default;
        // absent-from-genesis decodes cleanly; explicit height round-trips.
        let p = ChainParams::default();
        assert_eq!(p.inference_verifier_bonding_enabled_from_height, None);
        assert!(p.inference_verifier_unbonding_period_blocks > 0);
        // Older genesis without the keys still loads (serde defaults).
        let mut value = serde_json::to_value(&p).unwrap();
        let obj = value.as_object_mut().unwrap();
        obj.remove("inference_verifier_bonding_enabled_from_height");
        obj.remove("inference_verifier_unbonding_period_blocks");
        let back: ChainParams = serde_json::from_value(value).unwrap();
        assert_eq!(back.inference_verifier_bonding_enabled_from_height, None);
        assert_eq!(
            back.inference_verifier_unbonding_period_blocks,
            p.inference_verifier_unbonding_period_blocks
        );
        // Explicit activation height round-trips.
        let mut p2 = ChainParams::default();
        p2.inference_verifier_bonding_enabled_from_height = Some(9_000_000);
        let json = serde_json::to_string(&p2).unwrap();
        let p3: ChainParams = serde_json::from_str(&json).unwrap();
        assert_eq!(
            p3.inference_verifier_bonding_enabled_from_height,
            Some(9_000_000)
        );
    }

    #[test]
    fn defaults_need_no_council_or_resolver() {
        let p = ChainParams::default();
        assert!(p.governance.is_none());
        assert_eq!(p.inference_settlement_dispute_threshold_bps, None);
        let json = serde_json::to_string(&p).unwrap();
        assert!(!json.contains("council"));
        assert!(!json.contains("dispute_resolver"));
        assert!(json.contains("inference_settlement_dispute_threshold_bps"));
    }

    #[test]
    fn invalid_base58_treasury_rejected() {
        let treasury = Address::new([0x11; 20]);
        let mut p = ChainParams::default();
        p.governance = Some(gov_params_with_treasury(Some(treasury)));
        let json = serde_json::to_string(&p).unwrap();
        let bad = json.replace(&treasury.to_base58(), "not-valid-base58-0OIl");
        assert!(
            serde_json::from_str::<ChainParams>(&bad).is_err(),
            "invalid base58 must reject"
        );
    }

    #[test]
    fn legacy_array_treasury_still_accepted() {
        // Backward compat: a legacy [u8;20] array still deserializes to the same address.
        let treasury = Address::new([0x11; 20]);
        let mut p = ChainParams::default();
        p.governance = Some(gov_params_with_treasury(Some(treasury)));
        let json = serde_json::to_string(&p).unwrap();
        let arr = serde_json::to_string(&vec![0x11u8; 20]).unwrap();
        let legacy = json.replace(&format!("\"{}\"", treasury.to_base58()), &arr);
        let p2: ChainParams = serde_json::from_str(&legacy).expect("legacy array treasury parses");
        assert_eq!(p2.governance.unwrap().treasury, Some(treasury));
    }

    // ─── Issue #118: dormant compute-pool / beacon activation-gate foundation ──
    //
    // These tests pin the AUTHORITATIVE-LOADER boundary. A `ChainParams`
    // deserialized in isolation (raw `serde_json::from_str::<ChainParams>`) may
    // still hold `Some(h)` for either gate — that is by design and is NOT what
    // these tests claim. The guarantee under test is that every genesis admitted
    // through `Genesis::from_json` / `Genesis::from_file` (which call
    // `Genesis::validate` → `ChainParams::validate`) rejects any `Some(_)` until
    // the gate's typed parameter surface exists. The real committed
    // `genesis/local_genesis.json` is used as the valid-genesis base so the
    // validator/alloc checks always pass and only the gate behavior is isolated.

    /// The committed local genesis, used as a valid base for gate mutation.
    const LOCAL_GENESIS_JSON: &str = include_str!("../../../genesis/local_genesis.json");

    /// Parse the committed local genesis into a mutable JSON value.
    fn local_genesis_value() -> serde_json::Value {
        serde_json::from_str(LOCAL_GENESIS_JSON).expect("local genesis is valid JSON")
    }

    /// The committed local genesis over five synthetic validators. The #126
    /// topology guard refuses the compute-pool gate over the local genesis's
    /// three before any other check on that path, so tests of the refusals
    /// after it start from a set it admits.
    fn pool_ready_value() -> serde_json::Value {
        let mut v = local_genesis_value();
        v["validators"] = serde_json::json!((1..=5u8)
            .map(|i| KeyPair::from_bytes([i; 32]).public_key().to_base58())
            .collect::<Vec<_>>());
        v
    }

    // Test 1 — missing fields are accepted as `None` by the authoritative loader.
    #[test]
    fn foundation_gates_absent_default_to_none_and_loader_accepts() {
        // The committed local genesis carries neither key.
        assert!(!LOCAL_GENESIS_JSON.contains("compute_pool_enabled_from_height"));
        assert!(!LOCAL_GENESIS_JSON.contains("beacon_enabled_from_height"));
        let g = Genesis::from_json(LOCAL_GENESIS_JSON)
            .expect("committed local genesis must load through the authoritative loader");
        assert_eq!(g.params.compute_pool_enabled_from_height, None);
        assert_eq!(g.params.beacon_enabled_from_height, None);
    }

    // Test 2 — explicit JSON `null` is accepted as `None` by the loader.
    #[test]
    fn foundation_gates_explicit_null_decode_to_none_and_loader_accepts() {
        let mut v = local_genesis_value();
        v["params"]["compute_pool_enabled_from_height"] = serde_json::Value::Null;
        v["params"]["beacon_enabled_from_height"] = serde_json::Value::Null;
        let s = serde_json::to_string(&v).unwrap();
        let g = Genesis::from_json(&s).expect("explicit-null gates must load as None");
        assert_eq!(g.params.compute_pool_enabled_from_height, None);
        assert_eq!(g.params.beacon_enabled_from_height, None);
    }

    // Test 3a — `Some(0)` on compute-pool is rejected INDEPENDENTLY (beacon absent).
    #[test]
    fn foundation_compute_pool_some_zero_rejected_by_loader() {
        let mut v = pool_ready_value();
        v["params"]["compute_pool_enabled_from_height"] = serde_json::json!(0u64);
        let s = serde_json::to_string(&v).unwrap();
        match Genesis::from_json(&s) {
            Err(GenesisError::IncompleteSubsystemActivation { gate }) => {
                assert_eq!(gate, "compute_pool_enabled_from_height");
            }
            other => panic!("expected IncompleteSubsystemActivation, got {other:?}"),
        }
    }

    // Test 3b — `Some(0)` on beacon is rejected INDEPENDENTLY (compute-pool absent).
    #[test]
    fn foundation_beacon_some_zero_rejected_by_loader() {
        let mut v = local_genesis_value();
        v["params"]["beacon_enabled_from_height"] = serde_json::json!(0u64);
        let s = serde_json::to_string(&v).unwrap();
        match Genesis::from_json(&s) {
            Err(GenesisError::IncompleteSubsystemActivation { gate }) => {
                assert_eq!(gate, "beacon_enabled_from_height");
            }
            other => panic!("expected IncompleteSubsystemActivation, got {other:?}"),
        }
    }

    // Issue #127 Item 1a: the beacon PARAMS surface may be declared while the gate
    // stays dormant, but only if internally consistent (§7.4). Default is None.
    #[test]
    fn beacon_params_config_validation() {
        // Default genesis has no beacon params and a dormant gate.
        let g =
            Genesis::from_json(&serde_json::to_string(&local_genesis_value()).unwrap()).unwrap();
        assert_eq!(g.params.beacon_params, None);
        assert_eq!(g.params.beacon_enabled_from_height, None);

        // A VALID params config is accepted at load (gate still None).
        let valid = BeaconParamsConfig {
            f: 1,
            c: 1,
            t: 2,
            q_dkg: 3,
            n: 5,
        };
        assert!(valid.validate().is_ok());
        let mut v = local_genesis_value();
        v["params"]["beacon_params"] = serde_json::to_value(valid).unwrap();
        let g = Genesis::from_json(&serde_json::to_string(&v).unwrap()).unwrap();
        assert_eq!(g.params.beacon_params, Some(valid));
        assert_eq!(
            g.params.beacon_enabled_from_height, None,
            "params surface does NOT open the gate"
        );

        // An INVALID config (T < f+1) is rejected at load.
        let invalid = BeaconParamsConfig {
            f: 1,
            c: 1,
            t: 1,
            q_dkg: 3,
            n: 5,
        };
        assert!(invalid.validate().is_err());
        let mut v = local_genesis_value();
        v["params"]["beacon_params"] = serde_json::to_value(invalid).unwrap();
        assert!(matches!(
            Genesis::from_json(&serde_json::to_string(&v).unwrap()),
            Err(GenesisError::InvalidBeaconParams { .. })
        ));

        // Params present but gate Some ⇒ still rejected (gate cannot open yet).
        let mut v = local_genesis_value();
        v["params"]["beacon_params"] = serde_json::to_value(valid).unwrap();
        v["params"]["beacon_enabled_from_height"] = serde_json::json!(0u64);
        assert!(matches!(
            Genesis::from_json(&serde_json::to_string(&v).unwrap()),
            Err(GenesisError::IncompleteSubsystemActivation {
                gate: "beacon_enabled_from_height"
            })
        ));
    }

    /// #215: the compute-pool parameter surface is absent by default, may be
    /// declared while the gate stays dormant if structurally valid, requires
    /// every field, and never opens the gate.
    #[test]
    fn compute_pool_params_config_validation() {
        use sumchain_primitives::compute_pool_params::ComputePoolParamsV1;

        let g =
            Genesis::from_json(&serde_json::to_string(&local_genesis_value()).unwrap()).unwrap();
        assert_eq!(g.params.compute_pool_params, None);
        assert_eq!(ChainParams::default().compute_pool_params, None);
        assert!(!LOCAL_GENESIS_JSON.contains("compute_pool_params"));

        // TEST_ONLY values: every `max_*` cap 1, output_availability_blocks
        // 200 (the relation-1 floor, #129), everything else 0.
        let valid = serde_json::json!({
            "b_offer": 0, "b_commit": 0, "b_check": 0,
            "c_layer": 0, "c_tok": 0, "c_sel": 0, "c_emit": 0,
            "accept_reimb": 0, "commit_verify_reimb": 0, "publish_reimb": 0,
            "observe_reimb": 0, "check_reimb": 0, "settle_reimb": 0, "reassign_reimb": 0,
            "max_work_units": 1, "max_generations": 1, "max_reprovisionable_units": 1,
            "max_attempts_per_unit": 1, "max_reassignments_per_file": 1,
            "k_susp": 0, "w_susp": 0, "s_susp": 0, "n_invite_max": 0,
            "max_retention_files_per_job": 1, "max_retention_updates_per_block": 1,
            "max_reverse_index_entries": 1, "output_availability_blocks": 200,
            "d_avail": 0, "d_ack": 0, "d_final": 0
        });
        let mut v = local_genesis_value();
        v["params"]["compute_pool_params"] = valid.clone();
        let g = Genesis::from_json(&serde_json::to_string(&v).unwrap()).unwrap();
        let declared: ComputePoolParamsV1 = serde_json::from_value(valid.clone()).unwrap();
        assert_eq!(g.params.compute_pool_params, Some(declared));
        assert_eq!(
            g.params.compute_pool_enabled_from_height, None,
            "params surface does NOT open the gate"
        );

        // A structurally invalid declaration (a zero cap) is rejected at load.
        let mut v = local_genesis_value();
        let mut zero_cap = valid.clone();
        zero_cap["max_generations"] = serde_json::json!(0);
        v["params"]["compute_pool_params"] = zero_cap;
        match Genesis::from_json(&serde_json::to_string(&v).unwrap()) {
            Err(GenesisError::InvalidComputePoolParams { reason }) => {
                assert!(reason.contains("max_generations"), "{reason}")
            }
            other => panic!("expected InvalidComputePoolParams, got {other:?}"),
        }

        // An overflowing u128 total is rejected at load (text, not Value: the
        // number exceeds u64).
        let mut v = local_genesis_value();
        v["params"]["compute_pool_params"] = valid.clone();
        let text = serde_json::to_string(&v)
            .unwrap()
            .replace("\"b_offer\":0", &format!("\"b_offer\":{}", u128::MAX))
            .replace("\"b_check\":0", "\"b_check\":1");
        assert!(matches!(
            Genesis::from_json(&text),
            Err(GenesisError::InvalidComputePoolParams { .. })
        ));

        // No field has a default: a declaration missing one does not parse.
        let mut v = local_genesis_value();
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("d_final");
        v["params"]["compute_pool_params"] = missing;
        assert!(Genesis::from_json(&serde_json::to_string(&v).unwrap()).is_err());

        // Params present but gate Some ⇒ still rejected, now first by the
        // retention relations' undefined inputs (#129).
        let mut v = pool_ready_value();
        v["params"]["compute_pool_params"] = valid;
        v["params"]["compute_pool_enabled_from_height"] = serde_json::json!(0u64);
        assert!(matches!(
            Genesis::from_json(&serde_json::to_string(&v).unwrap()),
            Err(GenesisError::ComputePoolActivationRefused(
                compute_pool_retention_inputs::RetentionActivationError::InputsUndefined(_)
            ))
        ));
    }

    /// #129 wiring, TEST_ONLY declaration (not proposed values): every
    /// `max_*` cap 1, `output_availability_blocks` on the relation-1 floor
    /// (200), everything else 0.
    fn retention_test_params() -> serde_json::Value {
        serde_json::json!({
            "b_offer": 0, "b_commit": 0, "b_check": 0,
            "c_layer": 0, "c_tok": 0, "c_sel": 0, "c_emit": 0,
            "accept_reimb": 0, "commit_verify_reimb": 0, "publish_reimb": 0,
            "observe_reimb": 0, "check_reimb": 0, "settle_reimb": 0, "reassign_reimb": 0,
            "max_work_units": 1, "max_generations": 1, "max_reprovisionable_units": 1,
            "max_attempts_per_unit": 1, "max_reassignments_per_file": 1,
            "k_susp": 0, "w_susp": 0, "s_susp": 0, "n_invite_max": 0,
            "max_retention_files_per_job": 1, "max_retention_updates_per_block": 1,
            "max_reverse_index_entries": 1, "output_availability_blocks": 200,
            "d_avail": 0, "d_ack": 0, "d_final": 0
        })
    }

    /// Load the local genesis, over five validators (`pool_ready_value`),
    /// with `edit` applied to its `params`.
    fn load_with(edit: impl FnOnce(&mut serde_json::Value)) -> Result<Genesis> {
        let mut v = pool_ready_value();
        edit(&mut v["params"]);
        Genesis::from_json(&serde_json::to_string(&v).unwrap())
    }

    /// #129: absent parameters are unchanged — nothing is checked, and a set
    /// gate is refused with the same error as before.
    #[test]
    fn retention_absent_parameters_are_unchanged() {
        let g = load_with(|_| {}).unwrap();
        assert_eq!(g.params.compute_pool_params, None);
        assert!(matches!(
            load_with(|p| p["compute_pool_enabled_from_height"] = serde_json::json!(0u64)),
            Err(GenesisError::IncompleteSubsystemActivation {
                gate: "compute_pool_enabled_from_height"
            })
        ));
    }

    /// #129: a declaration below the relation-1 floor fails at genesis load,
    /// gate unset or set, with the exact relation error.
    #[test]
    fn retention_relation_1_fails_at_genesis_load() {
        use compute_pool_retention::RetentionRelationError as R;
        for gate in [None, Some(0u64)] {
            let r = load_with(|p| {
                let mut cp = retention_test_params();
                cp["output_availability_blocks"] = serde_json::json!(199);
                p["compute_pool_params"] = cp;
                p["compute_pool_enabled_from_height"] = serde_json::json!(gate);
            });
            match r {
                Err(GenesisError::InvalidComputePoolRetention(e)) => assert_eq!(
                    e,
                    R::OutputAvailabilityBelowPorRound {
                        output_availability_blocks: 199,
                        floor: 200
                    },
                    "gate {gate:?}"
                ),
                other => {
                    panic!("gate {gate:?}: expected InvalidComputePoolRetention, got {other:?}")
                }
            }
        }
        let msg = load_with(|p| {
            let mut cp = retention_test_params();
            cp["output_availability_blocks"] = serde_json::json!(0);
            p["compute_pool_params"] = cp;
        })
        .unwrap_err()
        .to_string();
        assert_eq!(
            msg,
            "invalid compute_pool_params: output_availability_blocks = 0 is below \
             2 x CHALLENGE_INTERVAL_BLOCKS = 200"
        );
    }

    /// #129: relation 2 is checked against `ChainParams::finality_depth`.
    #[test]
    fn retention_relation_2_uses_the_chain_finality_depth() {
        use compute_pool_retention::RetentionRelationError as R;
        let with_depth = |depth: u64, oab: u64| {
            load_with(|p| {
                let mut cp = retention_test_params();
                cp["output_availability_blocks"] = serde_json::json!(oab);
                p["compute_pool_params"] = cp;
                p["finality_depth"] = serde_json::json!(depth);
            })
        };
        match with_depth(500, 500) {
            Err(GenesisError::InvalidComputePoolRetention(e)) => assert_eq!(
                e,
                R::OutputAvailabilityNotAboveFinality {
                    output_availability_blocks: 500,
                    finality_depth: 500
                }
            ),
            other => panic!("expected InvalidComputePoolRetention, got {other:?}"),
        }
        let g = with_depth(500, 501).unwrap();
        assert_eq!(g.params.finality_depth, 500);
        // The default depth (3) is below the relation-1 floor, so the floor
        // decides at the default.
        assert_eq!(load_with(|_| {}).unwrap().params.finality_depth, 3);
    }

    /// #129: a valid declaration loads while dormant, although relations 3 and
    /// 4 cannot be checked; with the gate set the same declaration is refused
    /// because their inputs are undefined, naming each one.
    #[test]
    fn retention_activation_is_refused_while_inputs_are_undefined() {
        use compute_pool_retention_inputs::{
            MissingInputs, RetentionActivationError, RetentionInput as I,
        };
        let g = load_with(|p| p["compute_pool_params"] = retention_test_params()).unwrap();
        assert!(g.params.compute_pool_params.is_some());
        assert_eq!(g.params.compute_pool_enabled_from_height, None);

        for gate in [0u64, 1, 1_000_000] {
            let r = load_with(|p| {
                p["compute_pool_params"] = retention_test_params();
                p["compute_pool_enabled_from_height"] = serde_json::json!(gate);
            });
            match r {
                Err(GenesisError::ComputePoolActivationRefused(e)) => assert_eq!(
                    e,
                    RetentionActivationError::InputsUndefined(MissingInputs(vec![
                        I::PerBlockBudgetNs,
                        I::TRecomputeP99Ns,
                        I::RMax,
                        I::RetentionChunkCap,
                        I::MaxIndexedEpochs
                    ]))
                ),
                other => {
                    panic!("gate {gate}: expected ComputePoolActivationRefused, got {other:?}")
                }
            }
        }
        let msg = load_with(|p| {
            p["compute_pool_params"] = retention_test_params();
            p["compute_pool_enabled_from_height"] = serde_json::json!(0u64);
        })
        .unwrap_err()
        .to_string();
        assert!(
            msg.starts_with("compute_pool_enabled_from_height refused: "),
            "{msg}"
        );
        for needle in [
            "per_block_budget_ns (relation 3",
            "t_recompute_p99_ns (relation 3",
            "r_max (relation 4",
        ] {
            assert!(msg.contains(needle), "{needle:?} not in {msg:?}");
        }
    }

    /// #129: on the activation path a structurally invalid declaration is
    /// refused by its structural error, before the retention relations.
    #[test]
    fn retention_activation_checks_structure_first() {
        let r = load_with(|p| {
            let mut cp = retention_test_params();
            cp["max_generations"] = serde_json::json!(0);
            cp["output_availability_blocks"] = serde_json::json!(0);
            p["compute_pool_params"] = cp;
            p["compute_pool_enabled_from_height"] = serde_json::json!(0u64);
        });
        match r {
            Err(GenesisError::InvalidComputePoolParams { reason }) => {
                assert!(reason.contains("max_generations"), "{reason}")
            }
            other => panic!("expected InvalidComputePoolParams, got {other:?}"),
        }
    }

    // Test 4 — a future `Some(h)` is rejected too (not just `Some(0)`), per gate.
    #[test]
    fn foundation_gates_future_height_rejected_by_loader() {
        for gate in [
            "compute_pool_enabled_from_height",
            "beacon_enabled_from_height",
        ] {
            let mut v = pool_ready_value();
            v["params"][gate] = serde_json::json!(9_000_000u64);
            let s = serde_json::to_string(&v).unwrap();
            match Genesis::from_json(&s) {
                Err(GenesisError::IncompleteSubsystemActivation { gate: g }) => {
                    assert_eq!(g, gate);
                }
                other => panic!("expected IncompleteSubsystemActivation for {gate}, got {other:?}"),
            }
        }
    }

    // Test 5 — the existing committed genesis fixtures still load: this change
    //          never regresses any of them. Every committed fixture still
    //          deserializes with the two gates dormant (`None`), and NONE fails
    //          the authoritative loader because of the new gates
    //          (`IncompleteSubsystemActivation`). `testnet`/`mainnet` are
    //          placeholder templates whose *validator* keys are not real base58
    //          — they fail `validate()` for that pre-existing, unrelated reason,
    //          exactly as they did before this change — so full `from_file`
    //          admission is asserted only for `local`, which has real keys.
    #[test]
    fn foundation_existing_committed_genesis_fixtures_still_load() {
        for rel in [
            "/../../genesis/local_genesis.json",
            "/../../genesis/testnet_genesis.json",
            "/../../genesis/mainnet_genesis.json",
        ] {
            let path = format!("{}{}", env!("CARGO_MANIFEST_DIR"), rel);
            let contents = std::fs::read_to_string(&path).expect("fixture readable");
            // Still deserializes; the two new gates default to dormant `None`.
            let g: Genesis =
                serde_json::from_str(&contents).unwrap_or_else(|e| panic!("{path}: {e:?}"));
            assert_eq!(g.params.compute_pool_enabled_from_height, None, "{path}");
            assert_eq!(g.params.beacon_enabled_from_height, None, "{path}");
            // The authoritative loader never rejects a committed fixture *for the
            // new gates*. (It may reject placeholder templates for their existing
            // invalid validator keys — that predates and is unrelated to #118.)
            match Genesis::from_file(&path) {
                Ok(_)
                | Err(GenesisError::InvalidValidator(_))
                | Err(GenesisError::InvalidAddress(_)) => {}
                Err(GenesisError::IncompleteSubsystemActivation { gate }) => {
                    panic!("{path}: new gate '{gate}' must not reject a committed fixture")
                }
                Err(e) => panic!("{path}: unexpected pre-existing failure {e:?}"),
            }
        }
        // The real-validator fixture loads fully through the authoritative loader.
        let local = format!(
            "{}/../../genesis/local_genesis.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let g = Genesis::from_file(&local).expect("local genesis must fully load");
        assert_eq!(g.params.compute_pool_enabled_from_height, None);
        assert_eq!(g.params.beacon_enabled_from_height, None);
    }

    // Test 6 — serialization round-trip preserves both `None` gate fields.
    #[test]
    fn foundation_default_serialization_round_trip_preserves_none_gates() {
        let p = ChainParams::default();
        assert_eq!(p.compute_pool_enabled_from_height, None);
        assert_eq!(p.beacon_enabled_from_height, None);
        let json = serde_json::to_string(&p).unwrap();
        // Both keys are emitted (a real round-trip, not a serde-default rescue).
        assert!(json.contains("compute_pool_enabled_from_height"));
        assert!(json.contains("beacon_enabled_from_height"));
        let back: ChainParams = serde_json::from_str(&json).unwrap();
        assert_eq!(back.compute_pool_enabled_from_height, None);
        assert_eq!(back.beacon_enabled_from_height, None);
    }

    // ── Sponsored registration activation gate (issue #145) ──────────────────

    // Default None; a pre-#145 genesis without the key decodes to None; an
    // explicit height round-trips.
    #[test]
    fn sponsored_registration_gate_default_none_absent_and_round_trip() {
        let p = ChainParams::default();
        assert_eq!(p.messaging_sponsored_registration_enabled_from_height, None);
        // Absent from an older genesis → serde default None.
        let mut value = serde_json::to_value(&p).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("messaging_sponsored_registration_enabled_from_height");
        let back: ChainParams = serde_json::from_value(value).unwrap();
        assert_eq!(
            back.messaging_sponsored_registration_enabled_from_height,
            None
        );
        // Explicit height round-trips.
        let p2 = ChainParams {
            messaging_sponsored_registration_enabled_from_height: Some(12_345_678),
            ..Default::default()
        };
        let json = serde_json::to_string(&p2).unwrap();
        let p3: ChainParams = serde_json::from_str(&json).unwrap();
        assert_eq!(
            p3.messaging_sponsored_registration_enabled_from_height,
            Some(12_345_678)
        );
    }

    // Explicit JSON `null` decodes to None (and the loader accepts it).
    #[test]
    fn sponsored_registration_gate_explicit_null_decodes_none() {
        let mut v = local_genesis_value();
        v["params"]["messaging_sponsored_registration_enabled_from_height"] =
            serde_json::Value::Null;
        let s = serde_json::to_string(&v).unwrap();
        let g = Genesis::from_json(&s).expect("explicit-null gate must load as None");
        assert_eq!(
            g.params
                .messaging_sponsored_registration_enabled_from_height,
            None
        );
    }

    // CRITICAL: unlike the dormant compute-pool / beacon gates, this is a
    // fully-implemented ACTIVATION gate — the authoritative loader MUST ACCEPT
    // `Some(h)` (it is deliberately NOT part of the reject-all `validate()`).
    #[test]
    fn sponsored_registration_gate_some_height_accepted_by_loader() {
        for h in [0u64, 9_000_000u64] {
            let mut v = local_genesis_value();
            v["params"]["messaging_sponsored_registration_enabled_from_height"] =
                serde_json::json!(h);
            let s = serde_json::to_string(&v).unwrap();
            let g = Genesis::from_json(&s).unwrap_or_else(|e| {
                panic!("activation gate Some({h}) must be accepted by the loader, got {e:?}")
            });
            assert_eq!(
                g.params
                    .messaging_sponsored_registration_enabled_from_height,
                Some(h)
            );
        }
    }

    // Serialization emits the key and round-trips None (a real round-trip, not a
    // serde-default rescue).
    #[test]
    fn sponsored_registration_gate_default_serialization_round_trip() {
        let p = ChainParams::default();
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("messaging_sponsored_registration_enabled_from_height"));
        let back: ChainParams = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.messaging_sponsored_registration_enabled_from_height,
            None
        );
    }

    // Every committed genesis fixture still loads AND leaves the gate dormant —
    // no committed genesis activates sponsored registration.
    #[test]
    fn committed_genesis_never_activates_sponsored_registration_gate() {
        for rel in [
            "/../../genesis/local_genesis.json",
            "/../../genesis/testnet_genesis.json",
            "/../../genesis/mainnet_genesis.json",
            "/../../genesis.json",
        ] {
            let path = format!("{}{}", env!("CARGO_MANIFEST_DIR"), rel);
            let contents = match std::fs::read_to_string(&path) {
                Ok(c) => c,
                Err(_) => continue, // not every layout ships every fixture
            };
            assert!(
                !contents.contains("messaging_sponsored_registration_enabled_from_height"),
                "{path}: committed genesis must not carry the sponsored-registration gate"
            );
            let g: Genesis =
                serde_json::from_str(&contents).unwrap_or_else(|e| panic!("{path}: {e:?}"));
            assert_eq!(
                g.params
                    .messaging_sponsored_registration_enabled_from_height,
                None,
                "{path}: gate must be dormant"
            );
        }
    }

    // Test 7 — the foundation adds NO activation / RPC / executor / state /
    //          template behavior: the gates are inert dormant fields validated
    //          fail-closed. `validate` takes `&self` (cannot mutate/activate),
    //          is pure, and accepts the dormant default. Nothing here introduces
    //          a `with_*_enabled` constructor, an activation predicate, a param
    //          struct, an `n_min` floor, a registry, or a `chain_getChainParams`
    //          surface — those remain deferred to their defining issues.
    #[test]
    fn foundation_adds_no_activation_or_runtime_behavior() {
        let p = ChainParams::default();
        // Dormant default is accepted; validation is pure (idempotent, no mutation).
        assert!(p.validate().is_ok());
        assert!(p.validate().is_ok());
        assert_eq!(p.compute_pool_enabled_from_height, None);
        assert_eq!(p.beacon_enabled_from_height, None);
        // A committed genesis loaded through the authoritative loader is admitted
        // with the gates dormant — no activation side effect occurs.
        let g = Genesis::from_json(LOCAL_GENESIS_JSON).unwrap();
        assert_eq!(g.params.compute_pool_enabled_from_height, None);
        assert_eq!(g.params.beacon_enabled_from_height, None);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // The undo-before-commitment ordering:
    //     application_journal_enabled_from_height <= account_root_enabled_from_height
    // ─────────────────────────────────────────────────────────────────────────

    /// Opening the account commitment while the journal gate is `None` is
    /// REFUSED at load.
    ///
    /// `None` is not "off" and it is not "always required": it means each node
    /// observes its own boundary from its own journal history. That is a
    /// node-local number. The account commitment is consensus output. Resting
    /// the second on the first is how two honest validators end up holding
    /// different boundaries and finding out at a reorg, which is precisely the
    /// failure this rejection exists to make unreachable.
    #[test]
    fn the_account_commitment_cannot_open_over_an_observed_journal_boundary() {
        let mut p = ChainParams::default();
        p.account_root_enabled_from_height = Some(1_000);
        p.application_journal_enabled_from_height = None;
        let err = p.validate().expect_err("None journal gate must be refused");
        assert!(
            matches!(
                err,
                GenesisError::AccountRootWithoutJournalGate {
                    account_root: 1_000
                }
            ),
            "{err}"
        );
        // And through the authoritative loader, not only the method.
        let mut g = Genesis::from_json(LOCAL_GENESIS_JSON).unwrap();
        g.params.account_root_enabled_from_height = Some(1_000);
        g.params.application_journal_enabled_from_height = None;
        assert!(
            g.validate().is_err(),
            "Genesis::validate must refuse it too"
        );
    }

    /// A journal gate LATER than the account gate is refused, naming the band.
    ///
    /// Heights in `[account_root, journal)` would commit account state to the
    /// block state root while their only undo record is the four legacy
    /// per-subsystem journals, which do not cover every family a block writes. A
    /// reorg into that band could neither revert nor agree.
    #[test]
    fn a_journal_gate_later_than_the_account_gate_is_refused() {
        let mut p = ChainParams::default();
        p.account_root_enabled_from_height = Some(1_000);
        p.application_journal_enabled_from_height = Some(1_001);
        let err = p
            .validate()
            .expect_err("later journal gate must be refused");
        assert!(
            matches!(
                err,
                GenesisError::JournalGateAfterAccountRoot {
                    journal: 1_001,
                    account_root: 1_000
                }
            ),
            "{err}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // The healthcare consent-grant ordering:
    //     healthcare_authorization_enabled_from_height
    //         <= healthcare_consent_subject_signature_enabled_from_height
    // ─────────────────────────────────────────────────────────────────────────

    /// A genesis whose params satisfy every OTHER load ordering, with the
    /// healthcare pair supplied by the caller.
    ///
    /// `peer_protocol_declaration_required_from_height` has to be at or below
    /// the first open remediation gate, and both halves of this pair are
    /// remediation gates — so without it every case below would be refused for
    /// the wrong reason and prove nothing about this one.
    fn healthcare_pair(authorization: Option<u64>, grant: Option<u64>) -> ChainParams {
        ChainParams {
            healthcare_authorization_enabled_from_height: authorization,
            healthcare_consent_subject_signature_enabled_from_height: grant,
            peer_protocol_declaration_required_from_height: Some(0),
            ..ChainParams::default()
        }
    }

    /// Opening the consent-grant gate while authorization stays `None` is
    /// REFUSED at load.
    ///
    /// The grant gate stops `GrantConsent` recording a consent the subject never
    /// signed. It does not reach `SupersedeConsent`, which is gated by
    /// AUTHORIZATION and, below it, checks nothing about the sender — so the
    /// same record is minted by another arm. `None` there is not "later", it is
    /// never, so the second route would stay open at every height.
    #[test]
    fn the_consent_grant_gate_cannot_open_over_a_closed_healthcare_authorization() {
        let p = healthcare_pair(None, Some(1_000));
        let err = p
            .validate()
            .expect_err("the grant gate alone must be refused");
        assert!(
            matches!(
                err,
                GenesisError::ConsentGrantGateWithoutHealthcareAuthorization { grant: 1_000 }
            ),
            "{err}"
        );
        // And through the authoritative loader, not only the method — which is
        // the path every genesis load takes.
        let mut g = Genesis::from_json(LOCAL_GENESIS_JSON).unwrap();
        g.params = healthcare_pair(None, Some(1_000));
        assert!(
            g.validate().is_err(),
            "Genesis::validate must refuse it too"
        );
    }

    /// An authorization gate LATER than the grant gate is refused, naming the
    /// band in which the guarantee reads as closed and is not.
    #[test]
    fn a_healthcare_authorization_gate_later_than_the_consent_grant_gate_is_refused() {
        let p = healthcare_pair(Some(1_001), Some(1_000));
        let err = p
            .validate()
            .expect_err("a later authorization gate must be refused");
        assert!(
            matches!(
                err,
                GenesisError::HealthcareAuthorizationAfterConsentGrantGate {
                    authorization: 1_001,
                    grant: 1_000
                }
            ),
            "{err}"
        );
    }

    /// The legal healthcare orderings, including both `None` — the production
    /// default, which must stay loadable — and authorization alone, which is
    /// strictly stronger than the default and claims nothing about the grant arm.
    #[test]
    fn the_legal_healthcare_consent_orderings_are_admitted() {
        for (authorization, grant) in [
            (None, None),               // production default
            (Some(0), None),            // authorization alone, from genesis
            (Some(1_000), None),        // authorization alone, at a height
            (Some(1_000), Some(1_000)), // same height: both rules arrive together
            (Some(500), Some(1_000)),   // authorization strictly earlier
            (Some(0), Some(0)),         // both from genesis
        ] {
            healthcare_pair(authorization, grant)
                .validate()
                .unwrap_or_else(|e| panic!("({authorization:?}, {grant:?}) must be legal: {e}"));
        }
    }

    /// The legal orderings, including both `None` — which is the production
    /// default and must stay loadable.
    #[test]
    fn the_legal_gate_orderings_are_admitted() {
        for (journal, account_root) in [
            (None, None),               // production default: no commitment, no pin
            (Some(0), None),            // journal pinned, commitment still closed
            (Some(1_000), None),        // ditto, at a height
            (Some(1_000), Some(1_000)), // same height: the journal is authoritative
            // from the first block the root covers
            (Some(500), Some(1_000)), // journal strictly earlier
            (Some(0), Some(0)),       // both from genesis
        ] {
            let mut p = ChainParams::default();
            p.application_journal_enabled_from_height = journal;
            p.account_root_enabled_from_height = account_root;
            p.validate()
                .unwrap_or_else(|e| panic!("({journal:?}, {account_root:?}) must be legal: {e}"));
        }
    }

    /// Every committed genesis fixture satisfies the ordering.
    ///
    /// Not a restatement of the rule: it is the check that no shipped chain
    /// document is already inconsistent, which is the only way the rule could be
    /// true in code and false in production.
    #[test]
    fn every_committed_genesis_satisfies_the_gate_ordering() {
        for rel in [
            "/../../genesis/local_genesis.json",
            "/../../genesis/testnet_genesis.json",
            "/../../genesis/mainnet_genesis.json",
            "/../../genesis.json",
        ] {
            let path = format!("{}{}", env!("CARGO_MANIFEST_DIR"), rel);
            let contents = match std::fs::read_to_string(&path) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let g: Genesis =
                serde_json::from_str(&contents).unwrap_or_else(|e| panic!("{path}: {e:?}"));
            // `params.validate()` and not `Genesis::validate()`: the shipped
            // testnet fixture carries placeholder validator keys, which is a
            // separate, deliberate fact about that file and not this rule.
            g.params
                .validate()
                .unwrap_or_else(|e| panic!("{path}: committed chain params must validate: {e}"));
            match (
                g.params.application_journal_enabled_from_height,
                g.params.account_root_enabled_from_height,
            ) {
                (_, None) => {}
                (Some(j), Some(a)) => assert!(j <= a, "{path}: journal gate {j} > account {a}"),
                (None, Some(a)) => panic!("{path}: account gate {a} over an observed journal"),
            }
        }
    }

    /// Both gates are CHAIN-DEFINED: they serialize into the genesis document,
    /// round-trip, and are therefore covered by whatever identity that document
    /// has. An operator cannot set one in genesis and the other somewhere else,
    /// because there is nowhere else to set either.
    #[test]
    fn both_gates_live_in_the_genesis_document_and_round_trip() {
        let mut g = Genesis::from_json(LOCAL_GENESIS_JSON).unwrap();
        g.params.application_journal_enabled_from_height = Some(500);
        g.params.account_root_enabled_from_height = Some(1_000);
        let json = g.to_json().unwrap();
        assert!(json.contains("application_journal_enabled_from_height"));
        assert!(json.contains("account_root_enabled_from_height"));
        let back = Genesis::from_json(&json).expect("a consistent pair round-trips and validates");
        assert_eq!(
            back.params.application_journal_enabled_from_height,
            Some(500)
        );
        assert_eq!(back.params.account_root_enabled_from_height, Some(1_000));

        // The loader is the enforcement point: an inconsistent document does not
        // parse into a usable Genesis at all.
        let bad = json.replace(
            "\"application_journal_enabled_from_height\": 500",
            "\"application_journal_enabled_from_height\": null",
        );
        assert_ne!(bad, json, "the substitution must actually apply");
        assert!(
            Genesis::from_json(&bad).is_err(),
            "an inconsistent genesis must be refused by the loader, not only by validate()"
        );
    }
}
