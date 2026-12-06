//! C5 registry ingress (#128) is dormant: its activation gate, its two
//! governance parameters and the test-only limit override are not allocated in
//! any consensus-configuration schema this binary writes, so every genesis
//! document load refuses each of them when set. With all four absent, loading
//! is unchanged.

use std::collections::HashMap;

use sumchain_crypto::KeyPair;
use sumchain_genesis::{ChainParams, Genesis, GenesisError};

/// A one-validator genesis document over `params`.
fn document(params: ChainParams) -> Genesis {
    let v = KeyPair::from_bytes([1; 32]);
    Genesis::new(
        4242,
        0,
        vec![v.public_key().to_base58()],
        HashMap::from([(v.address().to_base58(), 1_000u128)]),
        params,
    )
}

/// The field the document check refuses, if it refuses for this reason, both
/// through `Genesis::validate` and through a `to_json` / `from_json` load.
fn refusal(params: &ChainParams) -> Option<&'static str> {
    let g = document(params.clone());
    let direct = match g.validate() {
        Err(GenesisError::RegistryIngressNotAllocated { field }) => Some(field),
        _ => None,
    };
    let loaded = match Genesis::from_json(&g.to_json().unwrap()) {
        Err(GenesisError::RegistryIngressNotAllocated { field }) => Some(field),
        _ => None,
    };
    assert_eq!(direct, loaded, "validate and from_json agree");
    direct
}

#[test]
fn every_unallocated_registry_field_is_refused_when_set() {
    let base = ChainParams::default();
    assert_eq!(refusal(&base), None, "all four absent: not refused for this reason");

    let mut p = base.clone();
    p.registry_enabled_from_height = Some(10);
    assert_eq!(refusal(&p), Some("registry_enabled_from_height"));

    let mut p = base.clone();
    p.registry_min_timelock_blocks = Some(1);
    assert_eq!(refusal(&p), Some("registry_min_timelock_blocks"));

    let mut p = base.clone();
    p.registry_max_approval_window = Some(1);
    assert_eq!(refusal(&p), Some("registry_max_approval_window"));

    let mut p = base;
    p.registry_test_limits = Some((1, 1));
    assert_eq!(refusal(&p), Some("registry_test_limits"));
}

#[test]
fn a_default_genesis_still_validates() {
    ChainParams::default().validate().expect("the default chain parameters validate");
    document(ChainParams::default()).validate().expect("a default document validates");
}

/// The refusal is the genesis document's, not the runtime activation check's
/// (`ChainParams::validate`), which in-memory test chains run.
#[test]
fn the_runtime_check_leaves_the_registry_fields_to_the_document_check() {
    let p = ChainParams {
        registry_enabled_from_height: Some(10),
        registry_min_timelock_blocks: Some(1),
        registry_max_approval_window: Some(1),
        ..ChainParams::default()
    };
    p.validate().expect("the runtime check does not read the registry fields");
    assert_eq!(refusal(&p), Some("registry_enabled_from_height"));
}

// ── The §1.4 load rules the activation change applies in place of the refusal ──

const A: u64 = 496_721;

fn governance() -> sumchain_primitives::governance::GovernanceParams {
    sumchain_primitives::governance::GovernanceParams {
        validator_authority_threshold_bps: 6_667,
        quorum_bps: 2_000,
        pass_threshold_bps: 5_000,
        voting_period_blocks: 100,
        max_snapshot_holders: 16,
        proposal_bond: 0,
        treasury: None,
        min_koppa_for_eligibility: 0,
    }
}

/// A configuration every §1.4 rule accepts.
fn loadable() -> ChainParams {
    ChainParams {
        registry_enabled_from_height: Some(A),
        registry_min_timelock_blocks: Some(2),
        registry_max_approval_window: Some(50),
        governance: Some(governance()),
        governance_enabled_from_height: Some(A),
        application_journal_enabled_from_height: Some(A),
        peer_protocol_declaration_required_from_height: Some(A),
        ..ChainParams::default()
    }
}

fn rule(p: &ChainParams) -> String {
    p.check_registry_gate_load_rules().unwrap_err().to_string()
}

#[test]
fn the_load_rules_accept_a_complete_gate_and_an_unset_one() {
    loadable().check_registry_gate_load_rules().expect("every rule holds");
    ChainParams::default()
        .check_registry_gate_load_rules()
        .expect("no gate: nothing required");
    // Dormant: even the loadable configuration is refused at document load.
    assert_eq!(refusal(&loadable()), Some("registry_enabled_from_height"));
}

#[test]
fn each_load_rule_refuses_with_its_exact_message() {
    let prefix = format!("registry_enabled_from_height = {A} refused: ");
    let cases: Vec<(&str, ChainParams)> = vec![
        (
            "registry_min_timelock_blocks and registry_max_approval_window must both be set",
            ChainParams { registry_min_timelock_blocks: None, ..loadable() },
        ),
        (
            "registry_min_timelock_blocks and registry_max_approval_window must both be set",
            ChainParams { registry_max_approval_window: None, ..loadable() },
        ),
        ("governance must be set", ChainParams { governance: None, ..loadable() }),
        (
            "governance_enabled_from_height must be set and at most the registry gate",
            ChainParams { governance_enabled_from_height: None, ..loadable() },
        ),
        (
            "governance_enabled_from_height must be set and at most the registry gate",
            ChainParams { governance_enabled_from_height: Some(A + 1), ..loadable() },
        ),
        (
            "application_journal_enabled_from_height must be set and at most the registry gate",
            ChainParams { application_journal_enabled_from_height: None, ..loadable() },
        ),
        (
            "application_journal_enabled_from_height must be set and at most the registry gate",
            ChainParams { application_journal_enabled_from_height: Some(A + 1), ..loadable() },
        ),
        (
            "peer_protocol_declaration_required_from_height must be set and at most the registry gate",
            ChainParams { peer_protocol_declaration_required_from_height: None, ..loadable() },
        ),
        (
            "peer_protocol_declaration_required_from_height must be set and at most the registry gate",
            ChainParams { peer_protocol_declaration_required_from_height: Some(A + 1), ..loadable() },
        ),
    ];
    for (message, p) in cases {
        assert_eq!(rule(&p), format!("{prefix}{message}"));
    }
}

#[test]
fn the_gate_must_be_above_the_legacy_root_height() {
    use sumchain_genesis::REGISTRY_GATE_LEGACY_ROOT_HEIGHT as LEGACY;
    let at = |gate: u64| ChainParams {
        registry_enabled_from_height: Some(gate),
        governance_enabled_from_height: Some(0),
        application_journal_enabled_from_height: Some(0),
        peer_protocol_declaration_required_from_height: Some(0),
        ..loadable()
    };
    assert_eq!(
        rule(&at(LEGACY)),
        format!(
            "registry_enabled_from_height = {LEGACY} refused: the registry gate must be above \
             the legacy root compatibility height 496720"
        )
    );
    at(LEGACY + 1).check_registry_gate_load_rules().expect("one above: accepted");
}

#[test]
fn the_test_only_limit_override_is_never_loaded() {
    let p = ChainParams { registry_test_limits: Some((1, 1)), ..loadable() };
    assert!(matches!(
        p.check_registry_gate_load_rules(),
        Err(GenesisError::RegistryIngressNotAllocated { field: "registry_test_limits" })
    ));
    let p = ChainParams { registry_test_limits: Some((1, 1)), ..ChainParams::default() };
    assert!(p.check_registry_gate_load_rules().is_err(), "even with no gate");
}

#[test]
fn the_not_allocated_refusal_has_its_exact_message() {
    let p = ChainParams { registry_enabled_from_height: Some(A), ..ChainParams::default() };
    assert_eq!(
        document(p).validate().unwrap_err().to_string(),
        "registry_enabled_from_height is set, but the C5 registry ingress parameters are not \
         allocated in any consensus-configuration schema this binary writes (dormant, \
         provisional): refused"
    );
}
