//! Planned validator maintenance (#248) is dormant: its activation gate and
//! the test-only profile override are not allocated in any
//! consensus-configuration schema this binary writes, so every genesis
//! document load refuses each of them when set (E13). With both absent,
//! loading is unchanged. The load rules L1–L4 that the activation change will
//! apply in place of the refusal are pinned here too, including L2, the
//! load-time half of the deterministic refusal below seven validators (E11).

use std::collections::HashMap;

use sumchain_crypto::KeyPair;
use sumchain_genesis::{ChainParams, Genesis, GenesisError, VALIDATOR_MAINTENANCE_MIN_ACTIVE};

/// A genesis document with `n` validators over `params`.
fn document_n(params: ChainParams, n: u8) -> Genesis {
    let keys: Vec<KeyPair> = (1..=n).map(|i| KeyPair::from_bytes([i; 32])).collect();
    Genesis::new(
        4242,
        0,
        keys.iter().map(|k| k.public_key().to_base58()).collect(),
        HashMap::from([(keys[0].address().to_base58(), 1_000u128)]),
        params,
    )
}

/// The field the document check refuses for this reason, if any, through both
/// `Genesis::validate` and a `to_json` / `from_json` load.
fn refusal(params: &ChainParams) -> Option<&'static str> {
    let g = document_n(params.clone(), 7);
    let direct = match g.validate() {
        Err(GenesisError::ValidatorMaintenanceNotAllocated { field }) => Some(field),
        _ => None,
    };
    let loaded = match Genesis::from_json(&g.to_json().unwrap()) {
        Err(GenesisError::ValidatorMaintenanceNotAllocated { field }) => Some(field),
        _ => None,
    };
    assert_eq!(direct, loaded, "validate and from_json agree");
    direct
}

#[test]
fn both_unallocated_maintenance_fields_are_refused_when_set() {
    let base = ChainParams::default();
    assert_eq!(
        refusal(&base),
        None,
        "both absent: not refused for this reason"
    );

    let mut p = base.clone();
    p.validator_maintenance_enabled_from_height = Some(10);
    assert_eq!(
        refusal(&p),
        Some("validator_maintenance_enabled_from_height")
    );

    let mut p = base.clone();
    p.validator_maintenance_test_limits = Some((20, 12, 3, 20));
    assert_eq!(refusal(&p), Some("validator_maintenance_test_limits"));

    // Height 0 and u64::MAX are refused the same way: there is no "harmless" value.
    for g in [0, u64::MAX] {
        let mut p = base.clone();
        p.validator_maintenance_enabled_from_height = Some(g);
        assert_eq!(
            refusal(&p),
            Some("validator_maintenance_enabled_from_height")
        );
    }
}

#[test]
fn the_refusal_names_the_issue_and_the_field() {
    let p = ChainParams {
        validator_maintenance_enabled_from_height: Some(10),
        ..ChainParams::default()
    };
    let e = document_n(p, 7).validate().unwrap_err().to_string();
    assert!(
        e.contains("validator_maintenance_enabled_from_height"),
        "{e}"
    );
    assert!(e.contains("#248"), "{e}");
    assert!(e.contains("not allocated"), "{e}");
}

#[test]
fn unset_fields_are_not_serialized() {
    let json = document_n(ChainParams::default(), 7).to_json().unwrap();
    assert!(
        !json.contains("validator_maintenance"),
        "dormant fields stay out of documents"
    );
}

/// The refusal is the document's, not the runtime activation check's
/// (`ChainParams::validate`), which in-memory test chains run.
#[test]
fn the_runtime_check_leaves_the_maintenance_fields_to_the_document_check() {
    let p = ChainParams {
        validator_maintenance_enabled_from_height: Some(10),
        validator_maintenance_test_limits: Some((20, 12, 3, 20)),
        ..ChainParams::default()
    };
    p.validate()
        .expect("the runtime check does not read the maintenance fields");
    assert_eq!(
        refusal(&p),
        Some("validator_maintenance_enabled_from_height")
    );
}

// ── L1–L4: what the activation change applies in place of the refusal ──────

const G: u64 = 1_000_000;

fn loadable() -> ChainParams {
    ChainParams {
        validator_maintenance_enabled_from_height: Some(G),
        peer_protocol_declaration_required_from_height: Some(G),
        application_journal_enabled_from_height: Some(G),
        ..ChainParams::default()
    }
}

fn rule(p: &ChainParams, n: usize) -> String {
    p.check_validator_maintenance_load_rules(n)
        .unwrap_err()
        .to_string()
}

#[test]
fn the_load_rules_accept_a_complete_gate_and_an_unset_one() {
    assert_eq!(VALIDATOR_MAINTENANCE_MIN_ACTIVE, 7);
    loadable()
        .check_validator_maintenance_load_rules(7)
        .expect("every rule holds at n = 7");
    ChainParams::default()
        .check_validator_maintenance_load_rules(0)
        .expect("no gate: nothing required, at any set size");
    // Dormant: even the loadable configuration is refused at document load.
    assert_eq!(
        refusal(&loadable()),
        Some("validator_maintenance_enabled_from_height")
    );
}

#[test]
fn l1_the_test_override_is_never_loaded() {
    let p = ChainParams {
        validator_maintenance_test_limits: Some((1, 1, 1, 1)),
        ..loadable()
    };
    assert!(rule(&p, 7).contains("L1"), "{}", rule(&p, 7));
}

/// E11, load-time point: with the gate set, fewer than seven genesis
/// validators is a deterministic refusal; seven is accepted.
#[test]
fn l2_below_seven_genesis_validators_is_refused() {
    for n in 0..7usize {
        let msg = rule(&loadable(), n);
        assert_eq!(
            msg,
            format!(
                "validator_maintenance_enabled_from_height = {G} refused: L2: the genesis \
                 validator list has {n} entries; planned maintenance needs at least 7"
            )
        );
    }
    for n in [7usize, 8, 10, 100] {
        loadable()
            .check_validator_maintenance_load_rules(n)
            .expect("n >= 7 accepted");
    }
}

#[test]
fn l3_the_peer_protocol_declaration_must_be_set_and_not_later_than_the_gate() {
    for p in [
        ChainParams {
            peer_protocol_declaration_required_from_height: None,
            ..loadable()
        },
        ChainParams {
            peer_protocol_declaration_required_from_height: Some(G + 1),
            ..loadable()
        },
    ] {
        assert!(rule(&p, 7).contains("L3"), "{}", rule(&p, 7));
    }
    ChainParams {
        peer_protocol_declaration_required_from_height: Some(G - 1),
        ..loadable()
    }
    .check_validator_maintenance_load_rules(7)
    .expect("earlier than the gate is fine");
}

#[test]
fn l4_the_application_journal_must_be_set_and_not_later_than_the_gate() {
    for p in [
        ChainParams {
            application_journal_enabled_from_height: None,
            ..loadable()
        },
        ChainParams {
            application_journal_enabled_from_height: Some(G + 1),
            ..loadable()
        },
    ] {
        assert!(rule(&p, 7).contains("L4"), "{}", rule(&p, 7));
    }
}

#[test]
fn the_rules_are_checked_in_order() {
    // Everything wrong at once: L1 is reported.
    let p = ChainParams {
        validator_maintenance_test_limits: Some((1, 1, 1, 1)),
        peer_protocol_declaration_required_from_height: None,
        application_journal_enabled_from_height: None,
        ..loadable()
    };
    assert!(rule(&p, 3).contains("L1"));
    let p = ChainParams {
        validator_maintenance_test_limits: None,
        ..p
    };
    assert!(rule(&p, 3).contains("L2"));
    assert!(rule(&p, 7).contains("L3"));
}
