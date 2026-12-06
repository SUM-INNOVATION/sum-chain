//! On-chain governance v1 executor (issue #50, P3 — RecordOnly lifecycle).
//!
//! Registry (`RegisterAsset`), proposal creation with an atomic `TOKEN_BALANCES`
//! snapshot, voting, lazy tally, RecordOnly execution, and cancellation — all
//! behind the P1 activation gate and requiring `ChainParams::governance`.
//!
//! Governance failure-code namespace (`crates/primitives/src/receipt.rs`):
//! - `300` gate closed              · `301` params absent
//! - `302` undecodable/unsupported  · `303` registry/eligibility
//! - `304` create threshold not met · `305` snapshot holder bound exceeded
//! - `306` proposal not found/wrong status · `307` voting closed/expired
//! - `308` no snapshot weight        · `309` duplicate vote
//! - `310` on-chain execution not supported for this proposal (non-treasury,
//!   or treasury not configured / beneficiary+amount absent)
//! - `311` insufficient balance to post the proposal bond
//! - `312` insufficient governance treasury balance for the payout
//!
//! Governance-v2 codes (native-Koppa eligibility #91, SRC-833 equity vote #92):
//! - `313` native mode not enabled/configured (no qualifying registry / params)
//! - `314` native create found an insufficient (0) eligible set
//! - `315` no qualifying-asset holders (empty electorate before Koppa filter)
//! - `316` qualifying asset not allowlisted / registry empty at register/create
//! - `317` equity mode not enabled, or the class is non-voting (votes_per_share=0)
//! - `318` invalid equity vote (bad merkle proof / bad/mismatched controller
//!   signature / root not frozen for this proposal)
//!
//! C5 registry ingress (#242, PROPOSED, dormant): [`execute_registry_ingress`],
//! reached by no transaction decode (operations 8 and 9 are NOT
//! `GovernanceOperation` variants; adding them is the separately authorized
//! activation change). No new code: `302` (pre-semantic) while a named
//! parameter or the genesis block hash is missing, or the payload does not
//! decode; `303` (semantic) for every refusal after that. See
//! [`crate::registry_ingress`].
//!
//! Treasury execution (P6b): a passed `TreasurySpend` + `OnChain` proposal pays
//! a single native-Koppa amount from `GovernanceParams::treasury` to the
//! proposal's beneficiary and moves to `Executed`. It is the only auto-exec
//! path; every other `OnChain` class still fails `310`, and no chain-param /
//! validator / consensus state is ever mutated.
//!
//! Deposit bond (P6a): when `GovernanceParams::proposal_bond > 0`, creating a
//! proposal escrows the bond to the keyless [`gov_escrow_address`] (the proposer
//! must cover `fee + bond`). On a terminal transition the bond is returned to
//! the proposer (Passed/Recorded, Rejected, proposer cancel) or burned to
//! `Address::ZERO` (QuorumNotMet, Expired, council cancel).
//!
//! Fee/nonce (Policy-B): gate/params/undecodable are pre-semantic (no fee, no
//! nonce, no state). A decoded op that fails semantically charges the fee and
//! advances the nonce (when the sender can cover it). Success charges the fee
//! and advances the nonce exactly once, then persists.


use sumchain_genesis::ChainParams;
use sumchain_primitives::governance::{
    equity_vote_signing_bytes, generate_proposal_id, gov_escrow_address, BondState,
    CancelProposalRequest, CastEquityVoteRequest, CastVoteRequest, CreateProposalRequest,
    ExecuteProposalRequest, ExecutionKind, GovAsset, GovAssetKind, GovAssetStatus, GovProposal,
    GovProposalClass, GovProposalStatus, GovVote, GovernanceOperation, GovernanceParams,
    GovernanceTxData, RegisterAssetRequest, RegisterEquityClassRequest,
    RegisterQualifyingAssetRequest, VoteChoice, WeightRule,
};
use sumchain_primitives::{Address, Balance, Hash, TxStatus};
use sumchain_storage::exec_view::ExecutionView;
use sumchain_storage::{equity_merkle_verify, EquityClassRoot, QualifyingAsset};

/// Fixed pass threshold (bps) for `NativeEligibility` 1-address-1-vote proposals
/// when no explicit config is present (#91). 6667 bps ≈ two-thirds of yes+no.
pub const NATIVE_PASS_THRESHOLD_BPS: u128 = 6667;

use crate::equity_executor::EquityExecutor;
use crate::registry_ingress::{self, RegistryIngressContext, RegistryIngressOp};
use sumchain_wire::registry_ingress::{RegistryDisableV1, RegistryRegisterV1};
use sumchain_wire::registry_wire::RegistryRecordV1;
use crate::token_executor::TokenExecutor;
use crate::executor::TxExecutionResult;
use crate::governance_view as gv;
use crate::{Result, StateManager};

/// Whether the governance activation gate is open at `block_height`.
#[inline]
pub fn gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.governance_enabled_from_height, Some(h) if block_height >= h)
}

/// Whether the monetary-policy gate (800B correction — `ReserveRelease*` /
/// `MonetaryPolicyMint` classes) is open at `block_height`. Dormant by default.
#[inline]
fn monetary_policy_gate_open(params: &ChainParams, block_height: u64) -> bool {
    matches!(params.monetary_policy_enabled_from_height, Some(h) if block_height >= h)
}

fn decode<T: serde::de::DeserializeOwned>(data: &[u8]) -> std::result::Result<T, ()> {
    bincode::deserialize(data).map_err(|_| ())
}

fn result(tx_hash: Hash, status: TxStatus, fee_paid: Balance) -> TxExecutionResult {
    TxExecutionResult { tx_hash, status, fee_paid }
}

/// Bond settlement staged alongside a terminal proposal update.
enum BondSettlement {
    /// No bond movement (bond disabled, or non-terminal update).
    None,
    /// Return the escrowed bond to the proposal's proposer.
    Return(u128),
    /// Burn the escrowed bond (credit `Address::ZERO`).
    Burn(u128),
}

/// A single native-Koppa treasury payout staged by a passed `TreasurySpend` +
/// `OnChain` proposal (P6b). Deducted from the configured governance treasury
/// and credited to the beneficiary; nothing else is touched.
struct TreasuryPayout {
    from_treasury: Address,
    to: Address,
    amount: u128,
}

/// A passed monetary-policy action (800B correction): a ProtocolReserve pool
/// release or a canonical-supply mint. Only ever staged for a passed
/// `OnChain + NativeEligibility` proposal of the matching class — validator-
/// quorum and SRC-20/equity governance can never stage one.
enum MonetaryAction {
    Release {
        pool: sumchain_primitives::supply::ReservePool,
        to: Address,
        amount: u128,
        proposal_id: [u8; 32],
        reason_hash: Hash,
    },
    Mint {
        to: Address,
        amount: u128,
        proposal_id: [u8; 32],
        reason_hash: Hash,
    },
}

/// Writes staged by a successful validation, applied only after the fee is charged.
enum Prepared {
    RegisterAsset(GovAsset),
    CreateProposal {
        proposal: GovProposal,
        snapshot: Vec<(Address, u128)>,
        /// Equity-class root frozen for this proposal (#92, EquityClass only).
        equity_root: Option<EquityClassRoot>,
    },
    CastVote(GovVote),
    /// Register a native-eligibility qualifying SRC-20 (#91).
    RegisterQualifyingAsset(QualifyingAsset),
    /// Register an SRC-833 equity share class as a governance asset (#92).
    RegisterEquityClass(GovAsset),
    /// A controller-attested equity vote + its commitment dedup mark (#92).
    CastEquityVote { vote: GovVote, holder_commitment: [u8; 32] },
    /// A registered record, or a disabled one replacing its stored row (C5).
    RegistryRecord(RegistryRecordV1),
    ProposalUpdate {
        proposal: GovProposal,
        settlement: BondSettlement,
        /// Treasury payout for a passed `TreasurySpend` + `OnChain` proposal.
        payout: Option<TreasuryPayout>,
        /// Monetary-policy action for a passed NativeEligibility
        /// `ReserveRelease*` / `MonetaryPolicyMint` proposal (800B correction).
        monetary: Option<MonetaryAction>,
    },
}

/// Execute a `TxPayload::Governance` transaction. `nonce` is the tx nonce
/// (mixed into proposal-id derivation); `from` pays the fee, `proposer` is
/// credited.
#[allow(clippy::too_many_arguments)]
/// Takes the chain id, not the `&Arc<StateManager>` it used to come from:
/// that handle reached committed state for a single `chain_id()` call, which
/// is a constant of the chain rather than block state.
pub fn execute(
    view: &mut ExecutionView<'_, '_>,
    chain_id: sumchain_primitives::ChainId,
    params: &ChainParams,
    gov: &GovernanceTxData,
    from: &Address,
    nonce: u64,
    fee: Balance,
    proposer: &Address,
    block_height: u64,
    block_timestamp: u64,
    tx_hash: Hash,
    // Active PoA validator set for the block being executed (threaded from
    // consensus). Validator-gated actions authorize against exactly this set —
    // never StakingStore/ValidatorSetStore.
    active_validator_pubkeys: &[[u8; 32]],
) -> Result<TxExecutionResult> {
    // ── Pre-semantic: gate / params / decode (no fee, no nonce, no state) ────
    if !gate_open(params, block_height) {
        return Ok(result(tx_hash, TxStatus::Failed(300), 0));
    }
    let Some(gp) = params.governance.as_ref() else {
        return Ok(result(tx_hash, TxStatus::Failed(301), 0));
    };

    let validated: std::result::Result<Prepared, Stop> = match gov.operation {
        GovernanceOperation::RegisterAsset => match decode::<RegisterAssetRequest>(&gov.data) {
            Err(()) => return Ok(result(tx_hash, TxStatus::Failed(302), 0)),
            Ok(req) => validate_register(view, gp, &req, chain_id, active_validator_pubkeys),
        },
        GovernanceOperation::CreateProposal => match decode::<CreateProposalRequest>(&gov.data) {
            Err(()) => return Ok(result(tx_hash, TxStatus::Failed(302), 0)),
            Ok(req) => validate_create(view,
                gp,
                from,
                nonce,
                block_height,
                block_timestamp,
                &req,
                monetary_policy_gate_open(params, block_height),
            ),
        },
        GovernanceOperation::CastVote => match decode::<CastVoteRequest>(&gov.data) {
            Err(()) => return Ok(result(tx_hash, TxStatus::Failed(302), 0)),
            Ok(req) => validate_vote(view, gp, from, block_height, &req),
        },
        GovernanceOperation::ExecuteProposal => match decode::<ExecuteProposalRequest>(&gov.data) {
            Err(()) => return Ok(result(tx_hash, TxStatus::Failed(302), 0)),
            Ok(req) => validate_execute(
                view,
                gp,
                block_height,
                &req,
                monetary_policy_gate_open(params, block_height),
            ),
        },
        GovernanceOperation::CancelProposal => match decode::<CancelProposalRequest>(&gov.data) {
            Err(()) => return Ok(result(tx_hash, TxStatus::Failed(302), 0)),
            Ok(req) => validate_cancel(view, gp, from, &req, chain_id, active_validator_pubkeys),
        },
        GovernanceOperation::RegisterQualifyingAsset => {
            match decode::<RegisterQualifyingAssetRequest>(&gov.data) {
                Err(()) => return Ok(result(tx_hash, TxStatus::Failed(302), 0)),
                Ok(req) => validate_register_qualifying(
                    view,
                    gp,
                    &req,
                    chain_id,
                    active_validator_pubkeys,
                ),
            }
        }
        GovernanceOperation::RegisterEquityClass => {
            match decode::<RegisterEquityClassRequest>(&gov.data) {
                Err(()) => return Ok(result(tx_hash, TxStatus::Failed(302), 0)),
                Ok(req) => validate_register_equity_class(
                    view,
                    gp,
                    &req,
                    chain_id,
                    active_validator_pubkeys,
                ),
            }
        }
        GovernanceOperation::CastEquityVote => match decode::<CastEquityVoteRequest>(&gov.data) {
            Err(()) => return Ok(result(tx_hash, TxStatus::Failed(302), 0)),
            Ok(req) => validate_equity_vote(view, gp, from, chain_id, block_height, &req),
        },
        // C5 registry ingress (dormant): the block executor dispatches 8 and 9 to
        // `execute_registry_ingress` behind the registry gate; reaching here
        // is a wiring error, refused as an execution error (fail-closed).
        GovernanceOperation::RegistryRegister | GovernanceOperation::RegistryDisable => {
            return Err(crate::StateError::BlockValidation(
                "registry operations are dispatched by the block executor, never here".into(),
            ));
        }
    };

    // A storage failure during validation fails execution: no receipt, no fee,
    // no nonce, no write. A semantic refusal keeps its code.
    let validated: std::result::Result<Prepared, u32> = match validated {
        Ok(prepared) => Ok(prepared),
        Err(Stop::Refuse(code)) => Err(code),
        Err(Stop::Storage(e)) => return Err(e),
    };

    settle(view, from, fee, proposer, block_height, tx_hash, validated)
}

/// C5 registry ingress (#242, PROPOSED, dormant): governance-v1's handling of
/// a register or disable, with the same gate, parameters and Policy-B
/// settlement as [`execute`].
///
/// No transaction decode reaches this: `GovernanceOperation` has no variant for
/// either operation, so a governance transaction naming 8 or 9 is refused at
/// decode exactly as before, and a block holding one is rejected. Only a direct
/// call (the tests) runs it. Wiring it to the wire is the separately
/// authorized activation change.
#[allow(clippy::too_many_arguments)]
pub fn execute_registry_ingress(
    view: &mut ExecutionView<'_, '_>,
    chain_id: sumchain_primitives::ChainId,
    params: &ChainParams,
    op: RegistryIngressOp,
    data: &[u8],
    from: &Address,
    fee: Balance,
    proposer: &Address,
    block_height: u64,
    tx_hash: Hash,
    active_validator_pubkeys: &[[u8; 32]],
    registry: RegistryIngressContext<'_>,
) -> Result<TxExecutionResult> {
    // ── Pre-semantic (no fee, no nonce, no state) ────────────────────────────
    if !gate_open(params, block_height) {
        return Ok(result(tx_hash, TxStatus::Failed(300), 0));
    }
    let Some(gp) = params.governance.as_ref() else {
        return Ok(result(tx_hash, TxStatus::Failed(301), 0));
    };
    // Unready (a named parameter or the genesis hash missing) is
    // pre-semantic, like an undecodable payload.
    let Some(ready) = registry_ingress::ready(&registry) else {
        return Ok(result(tx_hash, TxStatus::Failed(302), 0));
    };
    let validated = match op {
        RegistryIngressOp::Register => match RegistryRegisterV1::decode_exact(data) {
            Err(_) => return Ok(result(tx_hash, TxStatus::Failed(302), 0)),
            Ok(req) => registry_ingress::validate_register(
                view,
                gp,
                &ready,
                chain_id,
                block_height,
                active_validator_pubkeys,
                &req,
            )?,
        },
        RegistryIngressOp::Disable => match RegistryDisableV1::decode_exact(data) {
            Err(_) => return Ok(result(tx_hash, TxStatus::Failed(302), 0)),
            Ok(req) => registry_ingress::validate_disable(
                view,
                &ready,
                chain_id,
                block_height,
                active_validator_pubkeys,
                &req,
            )?,
        },
    };
    settle(
        view,
        from,
        fee,
        proposer,
        block_height,
        tx_hash,
        validated.map(Prepared::RegistryRecord),
    )
}

/// The semantic half of every governance operation: Policy-B fee and nonce,
/// then the staged writes.
fn settle(
    view: &mut ExecutionView<'_, '_>,
    from: &Address,
    fee: Balance,
    proposer: &Address,
    block_height: u64,
    tx_hash: Hash,
    validated: std::result::Result<Prepared, u32>,
) -> Result<TxExecutionResult> {
    // ── Semantic: apply Policy-B fee/nonce ───────────────────────────────────
    let balance = StateManager::v_get_balance(view, from)?;
    let fee_affordable = balance >= fee;
    match validated {
        Err(code) => {
            if fee_affordable {
                charge(view, from, proposer, fee)?;
                Ok(result(tx_hash, TxStatus::Failed(code), fee))
            } else {
                // Semantic failure but the sender cannot cover the fee: no charge.
                Ok(result(tx_hash, TxStatus::Failed(code), 0))
            }
        }
        Ok(prepared) => {
            // Creating a proposal also escrows the deposit bond; the sender must
            // cover `fee + bond`. Other ops post no bond.
            let bond = match &prepared {
                Prepared::CreateProposal { proposal, .. } => proposal.bond,
                _ => 0,
            };
            if balance < fee.saturating_add(bond) {
                if fee_affordable && bond > 0 {
                    // Valid proposal, can pay the fee but not the bond: charge the
                    // fee + advance nonce (Policy-B) and fail with a bond code.
                    charge(view, from, proposer, fee)?;
                    return Ok(result(tx_hash, TxStatus::Failed(311), fee));
                }
                // Cannot even cover the fee: reject free.
                return Ok(result(tx_hash, TxStatus::Failed(302), 0));
            }
            // Treasury payout affordability (312): checked before any state
            // mutation, so an underfunded treasury leaves the proposal live
            // (Voting) with its bond escrowed. Semantic failure ⇒ charge the fee.
            if let Prepared::ProposalUpdate { payout: Some(p), .. } = &prepared {
                if StateManager::v_get_balance(view, &p.from_treasury)? < p.amount {
                    charge(view, from, proposer, fee)?;
                    return Ok(result(tx_hash, TxStatus::Failed(312), fee));
                }
            }
            // Reserve-release affordability (385): a release must fit its pool.
            // Checked before any state mutation; underfunded pool ⇒ fee-paid
            // failure, proposal stays live (mirrors the 312 pattern).
            if let Prepared::ProposalUpdate {
                monetary: Some(MonetaryAction::Release { pool, amount, .. }),
                ..
            } = &prepared
            {
                // The candidate's reserve: a release earlier in this block has
                // already drawn the pool down, and the bound check below must
                // see that.
                // A read error fails execution; only an absent reserve is 0.
                let reserve = crate::supply::SupplyStore::v_get_reserve(view)?;
                let remaining = match (reserve, pool) {
                    (Some(r), sumchain_primitives::supply::ReservePool::Ecosystem) => {
                        r.ecosystem_pool_remaining
                    }
                    (Some(r), sumchain_primitives::supply::ReservePool::GovernanceReserve) => {
                        r.governance_reserve_remaining
                    }
                    (None, _) => 0,
                };
                if remaining < *amount {
                    charge(view, from, proposer, fee)?;
                    return Ok(result(tx_hash, TxStatus::Failed(385), fee));
                }
            }
            charge(view, from, proposer, fee)?;
            apply_bond(view, &prepared)?;
            apply_treasury(view, &prepared)?;
            apply_monetary(view, &prepared, block_height)?;
            apply(view, prepared)?;
            Ok(result(tx_hash, TxStatus::Success, fee))
        }
    }
}

/// Apply the bond escrow (proposal create) or settlement (terminal update) to
/// native balances. Runs after the fee is charged, so `fee + bond` affordability
/// has already been checked for the create path.
fn apply_bond(view: &mut ExecutionView<'_, '_>, prepared: &Prepared) -> Result<()> {
    let escrow = gov_escrow_address();
    match prepared {
        // Escrow: proposer (== `from` at creation) funds the escrow.
        Prepared::CreateProposal { proposal, .. } if proposal.bond > 0 => {
            StateManager::v_deduct(view, &proposal.proposer, proposal.bond)?;
            StateManager::v_credit(view, &escrow, proposal.bond)?;
        }
        Prepared::ProposalUpdate { proposal, settlement, .. } => match settlement {
            BondSettlement::Return(amount) if *amount > 0 => {
                StateManager::v_deduct(view, &escrow, *amount)?;
                StateManager::v_credit(view, &proposal.proposer, *amount)?;
            }
            BondSettlement::Burn(amount) if *amount > 0 => {
                StateManager::v_deduct(view, &escrow, *amount)?;
                StateManager::v_credit(view, &Address::ZERO, *amount)?;
            }
            _ => {}
        },
        _ => {}
    }
    Ok(())
}

/// Apply a staged treasury payout: deduct from the governance treasury and
/// credit the beneficiary. Runs after the treasury-balance (312) check, so the
/// deduct cannot underflow. No other account or chain state is touched.
fn apply_treasury(view: &mut ExecutionView<'_, '_>, prepared: &Prepared) -> Result<()> {
    if let Prepared::ProposalUpdate { payout: Some(p), .. } = prepared {
        StateManager::v_deduct(view, &p.from_treasury, p.amount)?;
        StateManager::v_credit(view, &p.to, p.amount)?;
    }
    Ok(())
}

/// Apply a staged monetary-policy action (800B correction). A Release moves
/// pool ledger supply into the recipient's account (canonical unchanged); a
/// Mint grows canonical supply and credits the recipient. Both write an
/// append-only audit event keyed by the proposal id. Only reachable from a
/// passed `OnChain + NativeEligibility` proposal (enforced at creation AND
/// execution) with the monetary-policy gate open.
fn apply_monetary(
    view: &mut ExecutionView<'_, '_>,
    prepared: &Prepared,
    height: u64,
) -> Result<()> {
    if let Prepared::ProposalUpdate { monetary: Some(action), .. } = prepared {
            match action {
            MonetaryAction::Release { pool, to, amount, proposal_id, reason_hash } => {
                crate::supply::SupplyStore::apply_reserve_release(
                    view, *pool, to, *amount, *proposal_id, *reason_hash, height,
                )?;
                StateManager::v_credit(view, to, *amount)?;
            }
            MonetaryAction::Mint { to, amount, proposal_id, reason_hash } => {
                crate::supply::SupplyStore::apply_monetary_mint(
                    view, to, *amount, *proposal_id, *reason_hash, height,
                )?;
                StateManager::v_credit(view, to, *amount)?;
            }
        }
    }
    Ok(())
}

fn charge(
    view: &mut ExecutionView<'_, '_>,
    from: &Address,
    proposer: &Address,
    fee: Balance,
) -> Result<()> {
    StateManager::v_deduct(view, from, fee)?;
    StateManager::v_credit(view, proposer, fee)?;
    StateManager::v_increment_nonce(view, from)?;
    Ok(())
}

fn apply(view: &mut ExecutionView<'_, '_>, prepared: Prepared) -> Result<()> {
    match prepared {
        Prepared::RegisterAsset(asset) => gv::v_put_asset(view, &asset)?,
        Prepared::CreateProposal { proposal, snapshot, equity_root } => {
            gv::v_create_proposal(view, &proposal, &snapshot)?;
            // Freeze the equity-class root for this proposal (#92), if any.
            if let Some(root) = equity_root {
                gv::v_put_equity_class_root(view, &proposal.id, &root)?;
            }
        }
        Prepared::CastVote(vote) => gv::v_put_vote(view, &vote)?,
        Prepared::RegisterQualifyingAsset(asset) => gv::v_put_qualifying_asset(view, &asset)?,
        Prepared::RegisterEquityClass(asset) => gv::v_put_asset(view, &asset)?,
        Prepared::CastEquityVote { vote, holder_commitment } => {
            gv::v_record_equity_vote(view, &vote, &holder_commitment)?
        }
        Prepared::RegistryRecord(record) => registry_ingress::v_put_record(view, &record)?,
        Prepared::ProposalUpdate { proposal, .. } => gv::v_put_proposal(view, &proposal)?,
    }
    Ok(())
}

/// Why a validator stopped.
enum Stop {
    /// A semantic refusal: a receipt with this code, under Policy-B fee and
    /// nonce, exactly as before.
    Refuse(u32),
    /// A read of stored state failed, or a stored row did not decode. Execution
    /// fails with this error, the way the executor treats every other storage
    /// failure; it never becomes a receipt.
    Storage(crate::StateError),
}

impl From<u32> for Stop {
    fn from(code: u32) -> Self {
        Stop::Refuse(code)
    }
}

impl From<crate::StateError> for Stop {
    fn from(e: crate::StateError) -> Self {
        Stop::Storage(e)
    }
}

// ── Per-operation validation ──────────────────────────────────────────────────
//
// Each validator returns `Err(Stop::Refuse(code))` for a semantic failure,
// settled as a receipt with that code, and `Err(Stop::Storage(_))` when a read
// of stored state fails or a stored row does not decode. The second is an
// execution error and never a receipt: a node-local failure must not become a
// consensus-visible outcome.

fn validate_register(
    view: &ExecutionView<'_, '_>,
    gp: &GovernanceParams,
    req: &RegisterAssetRequest,
    chain_id: sumchain_primitives::ChainId,
    active_validator_pubkeys: &[[u8; 32]],
) -> std::result::Result<Prepared, Stop> {
    // Validator-quorum authority (replaces the former single council address).
    // `tx.from` is only the fee payer; authority comes from the approvals.
    let signing = sumchain_primitives::validator_authority::register_asset_signing_bytes(
        chain_id,
        &req.token_id,
        req.create_threshold,
        req.effective_height,
    );
    if crate::validator_quorum::verify_validator_quorum(
        &req.approvals,
        &signing,
        active_validator_pubkeys,
        gp.validator_authority_threshold_bps,
    )
    .is_err()
    {
        return Err(Stop::Refuse(303));
    }
    // Token must exist and be fixed-supply / non-mintable.
    match TokenExecutor::v_get_token(view, &req.token_id)? {
        Some(t) if !t.mintable => {}
        _ => return Err(Stop::Refuse(303)),
    }
    Ok(Prepared::RegisterAsset(GovAsset {
        asset: GovAssetKind::Src20Token(req.token_id),
        create_threshold: req.create_threshold,
        vote_weight_rule: WeightRule::Linear,
        status: GovAssetStatus::Enabled,
        effective_height: req.effective_height,
    }))
}

/// Register a native-eligibility qualifying SRC-20 (#91). Validator-quorum
/// authorized (reuses the RegisterAsset signing bytes with
/// `create_threshold = min_balance`). The token must exist. Also ensures the
/// `NativeEligibility` governance asset is registered (idempotent-on-put via the
/// caller) so native proposals can be created. Code 316 on authority/token
/// failure.
fn validate_register_qualifying(
    // `&mut`: this validator WRITES. It back-fills the NativeEligibility asset
    // when the first qualifying asset is registered, which is existing
    // behaviour and is preserved here rather than tidied into `apply`.
    view: &mut ExecutionView<'_, '_>,
    gp: &GovernanceParams,
    req: &RegisterQualifyingAssetRequest,
    chain_id: sumchain_primitives::ChainId,
    active_validator_pubkeys: &[[u8; 32]],
) -> std::result::Result<Prepared, Stop> {
    let signing = sumchain_primitives::validator_authority::register_asset_signing_bytes(
        chain_id,
        &req.token_id,
        req.min_balance,
        req.effective_height,
    );
    if crate::validator_quorum::verify_validator_quorum(
        &req.approvals,
        &signing,
        active_validator_pubkeys,
        gp.validator_authority_threshold_bps,
    )
    .is_err()
    {
        return Err(Stop::Refuse(316));
    }
    // The SRC-20 token must exist (any supply model — a qualifying asset is an
    // eligibility gate, not a vote-weight token).
    if TokenExecutor::v_get_token(view, &req.token_id)?.is_none() {
        return Err(Stop::Refuse(316));
    }
    // Ensure the NativeEligibility governance asset exists so native proposals
    // can be created. Registering the first qualifying asset enables the mode.
    if gv::v_get_asset(view, &GovAssetKind::NativeEligibility)?.is_none() {
        gv::v_put_asset(
            view,
            &GovAsset {
                asset: GovAssetKind::NativeEligibility,
                create_threshold: 0,
                vote_weight_rule: WeightRule::OneAddressOneVote,
                status: GovAssetStatus::Enabled,
                effective_height: req.effective_height,
            },
        )
        .map_err(|_| 316u32)?;
    }
    Ok(Prepared::RegisterQualifyingAsset(QualifyingAsset {
        token_id: req.token_id,
        min_balance: req.min_balance,
        effective_height: req.effective_height,
    }))
}

/// Register an SRC-833 equity share class as a governance asset (#92).
/// Validator-quorum authorized. The class must exist and be voting
/// (`votes_per_share > 0`). Registers a `GovAsset::EquityClass` with
/// `SharesTimesVotesPerShare`. Code 317 for a non-voting/missing class, 303 for
/// an authority failure (matches the RegisterAsset convention).
fn validate_register_equity_class(
    view: &ExecutionView<'_, '_>,
    gp: &GovernanceParams,
    req: &RegisterEquityClassRequest,
    chain_id: sumchain_primitives::ChainId,
    active_validator_pubkeys: &[[u8; 32]],
) -> std::result::Result<Prepared, Stop> {
    let signing = sumchain_primitives::validator_authority::register_equity_class_signing_bytes(
        chain_id,
        &req.class_id,
        req.create_threshold,
        req.effective_height,
    );
    if crate::validator_quorum::verify_validator_quorum(
        &req.approvals,
        &signing,
        active_validator_pubkeys,
        gp.validator_authority_threshold_bps,
    )
    .is_err()
    {
        return Err(Stop::Refuse(303));
    }
    let token = EquityExecutor::v_get_equity_token(view, &req.class_id)?
        .ok_or(317u32)?;
    if token.votes_per_share == 0 {
        return Err(Stop::Refuse(317));
    }
    Ok(Prepared::RegisterEquityClass(GovAsset {
        asset: GovAssetKind::EquityClass(req.class_id),
        create_threshold: req.create_threshold,
        vote_weight_rule: WeightRule::SharesTimesVotesPerShare,
        status: GovAssetStatus::Enabled,
        effective_height: req.effective_height,
    }))
}

/// Cast an SRC-833 controller-attested equity vote (#92). Verifies, in order:
///   1. the class exists and is voting (votes_per_share > 0)  → 317
///   2. a balances root is frozen for this proposal          → 318
///   3. the Merkle proof proves (holder_commitment, shares) under that root → 318
///   4. `Address::from_public_key(controller_pubkey) == class.controller` AND
///      Ed25519(controller_sig) over `equity_vote_signing_bytes(...)` verifies → 318
///   5. `(proposal_id, holder_commitment)` not already used  → 309
///   6. weight = shares * votes_per_share; records a `GovVote` + marks used.
/// The proposal must be in `Voting` and inside the voting window (306 / 307).
fn validate_equity_vote(
    view: &ExecutionView<'_, '_>,
    gp: &GovernanceParams,
    from: &Address,
    chain_id: sumchain_primitives::ChainId,
    height: u64,
    req: &CastEquityVoteRequest,
) -> std::result::Result<Prepared, Stop> {
    let proposal = match gv::v_get_proposal(view, &req.proposal_id)? {
        Some(p) if p.status == GovProposalStatus::Voting => p,
        _ => return Err(Stop::Refuse(306)),
    };
    // Must be an EquityClass proposal.
    let class_id = match proposal.asset {
        GovAssetKind::EquityClass(cid) => cid,
        _ => return Err(Stop::Refuse(306)),
    };
    // Voting window (height-based).
    if height > proposal.voting_start_height + gp.voting_period_blocks {
        return Err(Stop::Refuse(307));
    }

    // (1) class voting.
    let token = EquityExecutor::v_get_equity_token(view, &class_id)?
        .ok_or(317u32)?;
    if token.votes_per_share == 0 {
        return Err(Stop::Refuse(317));
    }

    // (2) root frozen for this proposal.
    let frozen = match gv::v_get_equity_class_root(view, &req.proposal_id)? {
        Some(r) if r.class_id == class_id => r,
        _ => return Err(Stop::Refuse(318)),
    };

    // (3) Merkle proof of (holder_commitment, shares) under the frozen root.
    // The leaf index is recovered from the class's current sorted holder set;
    // because a proposal freezes the root at creation and equity balances are
    // static within the vote window in these flows, the on-chain holder ordering
    // matches the frozen root. Recompute the proof deterministically and require
    // it to reproduce the frozen root with the submitted path.
    if !equity_vote_merkle_ok(view, &class_id, &frozen.balances_root, req)? {
        return Err(Stop::Refuse(318));
    }

    // (4) controller identity + signature.
    if Address::from_public_key(&req.controller_pubkey) != token.controller {
        return Err(Stop::Refuse(318));
    }
    let signing = equity_vote_signing_bytes(
        chain_id,
        &req.proposal_id,
        &class_id,
        &frozen.balances_root,
        &req.holder_commitment,
        req.shares,
        from,
    );
    if sumchain_crypto::verify_bytes(&signing, &req.controller_sig, &req.controller_pubkey).is_err() {
        return Err(Stop::Refuse(318));
    }

    // (5) dedup on (proposal, holder_commitment).
    if gv::v_is_equity_commitment_used(view, &req.proposal_id, &req.holder_commitment)?
    {
        return Err(Stop::Refuse(309));
    }

    // (6) weight = shares * votes_per_share.
    let weight = (req.shares as u128).saturating_mul(frozen.votes_per_share as u128);
    let vote = GovVote {
        proposal_id: req.proposal_id,
        voter: *from,
        weight,
        choice: req.choice,
        cast_at_height: height,
    };
    Ok(Prepared::CastEquityVote { vote, holder_commitment: req.holder_commitment })
}

/// Verify the submitted Merkle path proves `(holder_commitment, shares)` under
/// `balances_root` (#92). The leaf index is derived from the class's sorted
/// holder set (commitments unique per class); the submitted `merkle_path` must
/// then fold to the frozen root under the same rules the chain used to build it.
fn equity_vote_merkle_ok(
    view: &ExecutionView<'_, '_>,
    class_id: &[u8; 32],
    balances_root: &[u8; 32],
    req: &CastEquityVoteRequest,
) -> Result<bool> {
    // A storage read error is an execution error, not "the proof does not
    // verify": it must not become a receipt.
    let mut holders = EquityExecutor::v_get_equity_holders(view, class_id)?;
    holders.sort_by(|a, b| a.0.cmp(&b.0));
    let idx = match holders.iter().position(|(hc, _)| hc == &req.holder_commitment) {
        Some(i) => i as u64,
        None => return Ok(false),
    };
    Ok(equity_merkle_verify(
        balances_root,
        &req.holder_commitment,
        req.shares,
        idx,
        &req.merkle_path,
    ))
}

#[allow(clippy::too_many_arguments)]
fn validate_create(
    view: &mut ExecutionView<'_, '_>,
    gp: &GovernanceParams,
    from: &Address,
    nonce: u64,
    height: u64,
    timestamp: u64,
    req: &CreateProposalRequest,
    monetary_gate_open: bool,
) -> std::result::Result<Prepared, Stop> {

    // 800B correction: monetary-policy classes are enforced at CREATION as well
    // as execution. They require the monetary-policy gate (387) and the
    // NativeEligibility asset — native Koppa consensus voting at the fixed
    // 6667 bps (388). SRC-20 / equity assets (and thus any validator-quorum-
    // admitted electorate) can never carry these classes.
    if matches!(
        req.class,
        GovProposalClass::ReserveReleaseEcosystem
            | GovProposalClass::ReserveReleaseGovernance
            | GovProposalClass::MonetaryPolicyMint
    ) {
        if !monetary_gate_open {
            return Err(Stop::Refuse(387));
        }
        if req.asset != GovAssetKind::NativeEligibility {
            return Err(Stop::Refuse(388));
        }
    }

    // Asset must be registered, enabled, and effective at this height. A missing
    // registration maps to a mode-specific "not enabled" code for the v2 kinds
    // (313 native, 317 equity), and to the generic 303 for SRC-20.
    let not_enabled_code = match req.asset {
        GovAssetKind::NativeEligibility => 313u32,
        GovAssetKind::EquityClass(_) => 317u32,
        GovAssetKind::Src20Token(_) => 303u32,
    };
    let asset = match gv::v_get_asset(view, &req.asset)? {
        Some(a) if a.status == GovAssetStatus::Enabled && a.effective_height <= height => a,
        _ => return Err(Stop::Refuse(not_enabled_code)),
    };

    // Build the frozen snapshot per asset kind. `equity_root` is set only for an
    // EquityClass proposal (frozen root binding).
    let (snapshot, equity_root): (Vec<(Address, u128)>, Option<EquityClassRoot>) = match req.asset {
        GovAssetKind::Src20Token(token_id) => {
            // Proposer must meet the per-asset create threshold (live balance).
            let bal = gv::v_token_balance(view, &token_id, from)?;
            if bal < asset.create_threshold {
                return Err(Stop::Refuse(304));
            }
            let cap = gp.max_snapshot_holders as usize;
            let snap = gv::v_scan_token_holders(view, &token_id, cap)?;
            if snap.len() > cap {
                return Err(Stop::Refuse(305));
            }
            (snap, None)
        }
        GovAssetKind::NativeEligibility => {
            (build_native_eligibility_snapshot(view, gp, height)?, None)
        }
        GovAssetKind::EquityClass(class_id) => {
            let (snap, root) =
                build_equity_class_snapshot(view, gp, from, height, &class_id, &asset)?;
            (snap, Some(root))
        }
    };

    let id = generate_proposal_id(from, &req.asset, &req.external_ref.content_hash, height, nonce);
    let proposal = GovProposal {
        id,
        proposer: *from,
        class: req.class,
        execution_kind: req.execution_kind,
        external_ref: req.external_ref.clone(),
        asset: req.asset,
        voting_start_height: height,
        status: GovProposalStatus::Voting,
        created_at: timestamp,
        created_at_height: height,
        expires_at: timestamp, // informational; the height-based window is authoritative
        bond: gp.proposal_bond,
        bond_state: BondState::Escrowed,
        // Treasury payout target (pass-through; enforced at execution for a
        // TreasurySpend + OnChain proposal, ignored otherwise).
        treasury_beneficiary: req.treasury_beneficiary,
        treasury_amount: req.treasury_amount,
    };
    Ok(Prepared::CreateProposal { proposal, snapshot, equity_root })
}

/// Build the native-Koppa 1-address-1-vote eligibility snapshot at creation
/// height (#91). Electorate = holders of an allowlisted, effective qualifying
/// SRC-20 (balance >= that asset's `min_balance`) whose native Koppa balance is
/// >= `gp.min_koppa_for_eligibility`. Deduped; each eligible address weight = 1.
/// Bounded by `gp.max_snapshot_holders` (305). Codes: 316 empty registry, 315 no
/// qualifying holders, 314 empty eligible set after the Koppa filter.
fn build_native_eligibility_snapshot(
    view: &mut ExecutionView<'_, '_>,
    gp: &GovernanceParams,
    height: u64,
) -> std::result::Result<Vec<(Address, u128)>, Stop> {
    let qualifying = gv::v_list_effective_qualifying_assets(view, height)?;
    if qualifying.is_empty() {
        return Err(Stop::Refuse(316));
    }
    let cap = gp.max_snapshot_holders as usize;

    // Collect the union of qualifying-asset holders (balance >= min_balance),
    // deduped. Scan each qualifying token's holders; bound total work.
    let mut eligible: std::collections::BTreeSet<Address> = std::collections::BTreeSet::new();
    let mut any_holder = false;
    for qa in &qualifying {
        // scan_token_holders returns up to cap+1 holders with non-zero balance.
        let holders = gv::v_scan_token_holders(view, &qa.token_id, cap)?;
        for (addr, bal) in holders {
            if bal < qa.min_balance {
                continue;
            }
            any_holder = true;
            // Native Koppa floor at creation height (current state == creation
            // height, executed in-block).
            let koppa = StateManager::v_get_balance(view, &addr)?;
            if (koppa as u128) < gp.min_koppa_for_eligibility {
                continue;
            }
            eligible.insert(addr);
            if eligible.len() > cap {
                return Err(Stop::Refuse(305));
            }
        }
    }
    if !any_holder {
        return Err(Stop::Refuse(315));
    }
    if eligible.is_empty() {
        return Err(Stop::Refuse(314));
    }
    Ok(eligible.into_iter().map(|a| (a, 1u128)).collect())
}

/// Build the frozen equity-class snapshot for an EquityClass proposal (#92).
/// Computes the chain-derived `EQUITY_BALANCES` Merkle root now and freezes it to
/// the proposal. The proposer must meet the class create threshold (measured as
/// total voting weight `sum(shares) * votes_per_share`). The GOV_SNAPSHOTS rows
/// store `snapshot_total` as a single synthetic entry keyed by the escrow-style
/// zero address so tally quorum can divide against it without a holder table.
/// Code 317 if the class is non-voting (votes_per_share == 0) or missing.
#[allow(clippy::too_many_arguments)]
fn build_equity_class_snapshot(
    view: &ExecutionView<'_, '_>,
    gp: &GovernanceParams,
    _from: &Address,
    _height: u64,
    class_id: &[u8; 32],
    asset: &GovAsset,
) -> std::result::Result<(Vec<(Address, u128)>, EquityClassRoot), Stop> {
    let token = EquityExecutor::v_get_equity_token(view, class_id)?
        .ok_or(317u32)?;
    if token.votes_per_share == 0 {
        return Err(Stop::Refuse(317));
    }
    // Chain-derived root over the class's EQUITY_BALANCES (never client-supplied).
    let balances_root = EquityExecutor::v_equity_balances_root(view, class_id)?;

    // Total voting weight across the class = sum(shares) * votes_per_share.
    let holders = EquityExecutor::v_get_equity_holders(view, class_id)?;
    let total_shares: u128 = holders.iter().map(|(_, s)| *s as u128).sum();
    let snapshot_total = total_shares.saturating_mul(token.votes_per_share as u128);

    // Bound: number of holder leaves must respect the snapshot-holder cap.
    if holders.len() > gp.max_snapshot_holders as usize {
        return Err(Stop::Refuse(305));
    }
    // Create threshold is measured against the class's total voting weight.
    if snapshot_total < asset.create_threshold {
        return Err(Stop::Refuse(304));
    }

    let root = EquityClassRoot {
        class_id: *class_id,
        balances_root,
        votes_per_share: token.votes_per_share,
        frozen_height: _height,
    };
    // Store snapshot_total as one synthetic row so tally quorum has a denominator
    // without exposing any holder→balance mapping. Keyed by Address::ZERO.
    let snapshot = vec![(Address::ZERO, snapshot_total)];
    Ok((snapshot, root))
}

fn validate_vote(
    view: &ExecutionView<'_, '_>,
    gp: &GovernanceParams,
    from: &Address,
    height: u64,
    req: &CastVoteRequest,
) -> std::result::Result<Prepared, Stop> {
    let proposal = match gv::v_get_proposal(view, &req.proposal_id)? {
        Some(p) if p.status == GovProposalStatus::Voting => p,
        _ => return Err(Stop::Refuse(306)),
    };
    // Voting window (height-based).
    if height > proposal.voting_start_height + gp.voting_period_blocks {
        return Err(Stop::Refuse(307));
    }
    // Weight comes only from the frozen snapshot, never live balance.
    let weight = match gv::v_get_snapshot(view, &req.proposal_id, from)? {
        Some(w) if w > 0 => w,
        _ => return Err(Stop::Refuse(308)),
    };
    // One vote per (proposal, voter).
    if gv::v_get_vote(view, &req.proposal_id, from)?.is_some() {
        return Err(Stop::Refuse(309));
    }
    Ok(Prepared::CastVote(GovVote {
        proposal_id: req.proposal_id,
        voter: *from,
        weight,
        choice: req.choice,
        cast_at_height: height,
    }))
}

fn validate_execute(
    view: &ExecutionView<'_, '_>,
    gp: &GovernanceParams,
    height: u64,
    req: &ExecuteProposalRequest,
    monetary_gate_open: bool,
) -> std::result::Result<Prepared, Stop> {
    let mut proposal = match gv::v_get_proposal(view, &req.proposal_id)? {
        Some(p) if p.status == GovProposalStatus::Voting => p,
        _ => return Err(Stop::Refuse(306)),
    };
    // Voting must be closed.
    if height <= proposal.voting_start_height + gp.voting_period_blocks {
        return Err(Stop::Refuse(307));
    }

    // Tally over the frozen snapshot + cast votes.
    let snapshot_total: u128 = gv::v_list_snapshot(view, &req.proposal_id)?
        .iter()
        .map(|(_, w)| *w)
        .sum();
    let (mut yes, mut no, mut abstain): (u128, u128, u128) = (0, 0, 0);
    for v in gv::v_list_votes(view, &req.proposal_id)? {
        match v.choice {
            VoteChoice::Yes => yes += v.weight,
            VoteChoice::No => no += v.weight,
            VoteChoice::Abstain => abstain += v.weight,
        }
    }
    let participation = yes + no + abstain;

    // Native-eligibility proposals pass at a fixed 6667 bps of (yes+no) (#91);
    // SRC-20 and equity proposals use the configured `pass_threshold_bps`.
    let pass_bps: u128 = match proposal.asset {
        GovAssetKind::NativeEligibility => NATIVE_PASS_THRESHOLD_BPS,
        _ => gp.pass_threshold_bps as u128,
    };

    let new_status = if participation == 0 {
        GovProposalStatus::Expired
    } else if participation.saturating_mul(10_000)
        < (gp.quorum_bps as u128).saturating_mul(snapshot_total)
    {
        GovProposalStatus::QuorumNotMet
    } else if yes.saturating_mul(10_000) >= pass_bps.saturating_mul(yes + no) {
        GovProposalStatus::Passed
    } else {
        GovProposalStatus::Rejected
    };

    let mut payout = None;
    let mut monetary = None;
    if new_status == GovProposalStatus::Passed {
        match proposal.execution_kind {
            ExecutionKind::RecordOnly => proposal.status = GovProposalStatus::Recorded,
            ExecutionKind::OnChain => match proposal.class {
                GovProposalClass::TreasurySpend => {
                    match (gp.treasury, proposal.treasury_beneficiary, proposal.treasury_amount) {
                        (Some(treasury), Some(to), Some(amount)) if amount > 0 => {
                            proposal.status = GovProposalStatus::Executed;
                            payout = Some(TreasuryPayout { from_treasury: treasury, to, amount });
                        }
                        // Treasury not configured, or beneficiary/amount missing/zero:
                        // no funds move; the proposal stays live for a later cancel.
                        _ => return Err(Stop::Refuse(310)),
                    }
                }
                // 800B correction: monetary-policy classes. Executable ONLY via
                // NativeEligibility (native Koppa consensus, fixed 6667 bps —
                // enforced above by the pass threshold) — a proposal created
                // under validator-quorum-registered SRC-20 or equity assets is
                // rejected here (388) even if it somehow passed creation. The
                // monetary-policy gate must also be open (387).
                GovProposalClass::ReserveReleaseEcosystem
                | GovProposalClass::ReserveReleaseGovernance
                | GovProposalClass::MonetaryPolicyMint => {
                    if !monetary_gate_open {
                        return Err(Stop::Refuse(387));
                    }
                    if proposal.asset != GovAssetKind::NativeEligibility {
                        return Err(Stop::Refuse(388));
                    }
                    match (proposal.treasury_beneficiary, proposal.treasury_amount) {
                        (Some(to), Some(amount)) if amount > 0 => {
                            let reason_hash = Hash::new(proposal.external_ref.content_hash);
                            proposal.status = GovProposalStatus::Executed;
                            monetary = Some(match proposal.class {
                                GovProposalClass::ReserveReleaseEcosystem => MonetaryAction::Release {
                                    pool: sumchain_primitives::supply::ReservePool::Ecosystem,
                                    to,
                                    amount,
                                    proposal_id: proposal.id,
                                    reason_hash,
                                },
                                GovProposalClass::ReserveReleaseGovernance => MonetaryAction::Release {
                                    pool: sumchain_primitives::supply::ReservePool::GovernanceReserve,
                                    to,
                                    amount,
                                    proposal_id: proposal.id,
                                    reason_hash,
                                },
                                _ => MonetaryAction::Mint {
                                    to,
                                    amount,
                                    proposal_id: proposal.id,
                                    reason_hash,
                                },
                            });
                        }
                        _ => return Err(Stop::Refuse(310)),
                    }
                }
                // Every other class is unsupported on-chain (310).
                _ => return Err(Stop::Refuse(310)),
            },
        }
    } else {
        proposal.status = new_status;
    }

    // Settle the bond on this terminal transition: return on a good-faith
    // outcome (Recorded / Executed / Rejected), burn on spam / low turnout
    // (QuorumNotMet / Expired).
    let settlement = settle_bond(&mut proposal, |status| {
        matches!(
            status,
            GovProposalStatus::Recorded | GovProposalStatus::Executed | GovProposalStatus::Rejected
        )
    });
    Ok(Prepared::ProposalUpdate { proposal, settlement, payout, monetary })
}

/// Resolve a proposal's bond as it reaches a terminal state. `is_return`
/// decides, from the (already-set) terminal `status`, whether the bond is
/// returned; otherwise it is burned. Records the `bond_state` transition and
/// returns the matching balance-settlement instruction. A no-op when the bond
/// is `0` or already settled.
fn settle_bond(
    proposal: &mut GovProposal,
    is_return: impl Fn(GovProposalStatus) -> bool,
) -> BondSettlement {
    if proposal.bond == 0 || proposal.bond_state != BondState::Escrowed {
        return BondSettlement::None;
    }
    if is_return(proposal.status) {
        proposal.bond_state = BondState::Returned;
        BondSettlement::Return(proposal.bond)
    } else {
        proposal.bond_state = BondState::Burned;
        BondSettlement::Burn(proposal.bond)
    }
}

fn validate_cancel(
    view: &ExecutionView<'_, '_>,
    gp: &GovernanceParams,
    from: &Address,
    req: &CancelProposalRequest,
    chain_id: sumchain_primitives::ChainId,
    active_validator_pubkeys: &[[u8; 32]],
) -> std::result::Result<Prepared, Stop> {
    let mut proposal = match gv::v_get_proposal(view, &req.proposal_id)? {
        Some(p) => p,
        None => return Err(Stop::Refuse(306)),
    };
    // Only cancellable while Created/Voting.
    if !matches!(proposal.status, GovProposalStatus::Created | GovProposalStatus::Voting) {
        return Err(Stop::Refuse(306));
    }
    // Authority: the proposer may cancel with no approvals; anyone else needs a
    // validator quorum (replaces the former single council address).
    let is_proposer = proposal.proposer == *from;
    if !is_proposer {
        let signing = sumchain_primitives::validator_authority::cancel_proposal_signing_bytes(
            chain_id,
            &req.proposal_id,
        );
        if crate::validator_quorum::verify_validator_quorum(
            &req.approvals,
            &signing,
            active_validator_pubkeys,
            gp.validator_authority_threshold_bps,
        )
        .is_err()
        {
            return Err(Stop::Refuse(306));
        }
    }
    proposal.status = GovProposalStatus::Cancelled;
    // Proposer cancel returns the bond (clean withdrawal); validator-quorum cancel
    // burns it (anti-spam force).
    let settlement = settle_bond(&mut proposal, |_| is_proposer);
    Ok(Prepared::ProposalUpdate { proposal, settlement, payout: None, monetary: None })
}
