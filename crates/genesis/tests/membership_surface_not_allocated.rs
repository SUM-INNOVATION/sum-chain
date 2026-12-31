//! The G5 membership surface (#351) is dormant: none
//! of it is allocated in any consensus-configuration schema this binary
//! writes, so every genesis document load refuses it when set, on every
//! network. With it absent, loading is unchanged. The load rules the
//! allocation will apply in place of the refusal are pinned here too.

use std::collections::HashMap;

use sumchain_crypto::KeyPair;
use sumchain_genesis::{ChainParams, Genesis, GenesisError, MembershipParams};
use sumchain_primitives::StakingParams;

/// A one-validator genesis document over `params`.
fn document(chain_id: u64, params: ChainParams) -> Genesis {
    let v = KeyPair::from_bytes([1; 32]);
    Genesis::new(
        chain_id,
        0,
        vec![v.public_key().to_base58()],
        HashMap::from([(v.address().to_base58(), 1_000u128)]),
        params,
    )
}

/// A surface whose values pass every load rule. Test fixtures, not proposals.
fn surface() -> MembershipParams {
    MembershipParams {
        activation_height: 1_000,
        epoch_length: 100,
        min_validator_stake: 1,
        max_validators: 7,
    }
}

fn with_surface(m: MembershipParams) -> ChainParams {
    ChainParams {
        membership: Some(m),
        ..ChainParams::default()
    }
}

/// Whether the document check refuses for this reason, both through
/// `Genesis::validate` and through a `to_json` / `from_json` load.
fn refused(chain_id: u64, params: &ChainParams) -> bool {
    let g = document(chain_id, params.clone());
    let direct = matches!(g.validate(), Err(GenesisError::MembershipNotAllocated));
    let loaded = matches!(
        Genesis::from_json(&g.to_json().unwrap()),
        Err(GenesisError::MembershipNotAllocated)
    );
    assert_eq!(direct, loaded, "validate and from_json agree");
    direct
}

/// Refused on every network: mainnet's chain id 1, the devnet's 1337 and any
/// other, whatever the values.
#[test]
fn the_surface_is_refused_at_every_genesis_load_on_every_network() {
    for chain_id in [1u64, 1337, 4242] {
        assert!(
            !refused(chain_id, &ChainParams::default()),
            "absent: not refused"
        );
        assert!(
            refused(chain_id, &with_surface(surface())),
            "chain {chain_id}"
        );
        // Values that fail the load rules are refused by the same refusal,
        // first: nothing about the surface is read before it.
        let mut bad = surface();
        bad.epoch_length = 0;
        bad.max_validators = 0;
        assert!(refused(chain_id, &with_surface(bad)), "chain {chain_id}");
    }
}

#[test]
fn a_default_genesis_still_validates_and_never_names_the_surface() {
    ChainParams::default().validate().unwrap();
    let g = document(4242, ChainParams::default());
    g.validate().unwrap();
    // Absent is not serialized: every existing genesis document, and so its
    // canonical JSON and digests, is unchanged.
    assert!(!g.to_json().unwrap().contains("membership"));
}

/// The refusal is the genesis document's, not the runtime check's
/// (`ChainParams::validate`), which in-memory test chains run.
#[test]
fn the_runtime_check_leaves_the_surface_to_the_document_check() {
    let p = with_surface(surface());
    p.validate()
        .expect("the runtime check does not read the surface");
    assert!(refused(4242, &p));
}

/// The surface is not in `activation_heights()` (it is not allocated), so it
/// changes no activation or protocol digest. That is why a load must refuse
/// it: two validators that disagreed about it would agree on every digest.
#[test]
fn the_surface_changes_no_activation_height_and_is_therefore_refused() {
    let plain = ChainParams::default();
    let set = with_surface(surface());
    assert_eq!(plain.activation_heights(), set.activation_heights());
    assert!(refused(4242, &set));
}

/// All-or-nothing: a partial surface does not parse, and neither does an
/// unknown field inside it.
#[test]
fn a_partial_surface_or_an_unknown_field_does_not_parse() {
    let full = serde_json::to_value(surface()).unwrap();
    for missing in [
        "activation_height",
        "epoch_length",
        "min_validator_stake",
        "max_validators",
    ] {
        let mut partial = full.clone();
        partial.as_object_mut().unwrap().remove(missing);
        assert!(
            serde_json::from_value::<MembershipParams>(partial).is_err(),
            "without {missing}"
        );
    }
    let mut extra = full.clone();
    extra
        .as_object_mut()
        .unwrap()
        .insert("key_scheme".to_string(), serde_json::json!(1));
    assert!(serde_json::from_value::<MembershipParams>(extra).is_err());
    assert_eq!(
        serde_json::from_value::<MembershipParams>(full).unwrap(),
        surface()
    );
}

/// The load rules the allocation applies in place of the refusal: L ≥ 1;
/// N_min (5) ≤ `max_validators` ≤ 29,127; `staking.epoch_length` stays 0.
#[test]
fn the_load_rules_for_the_allocation() {
    ChainParams::default()
        .check_membership_load_rules()
        .unwrap();
    with_surface(surface())
        .check_membership_load_rules()
        .unwrap();

    let rule = |m: MembershipParams| match with_surface(m).check_membership_load_rules() {
        Err(GenesisError::MembershipLoadRule { rule }) => rule,
        other => panic!("{other:?}"),
    };
    let mut m = surface();
    m.epoch_length = 0;
    assert!(rule(m).contains("epoch_length"));
    for (max, ok) in [(4u32, false), (5, true), (29_127, true), (29_128, false)] {
        let mut m = surface();
        m.max_validators = max;
        assert_eq!(
            with_surface(m).check_membership_load_rules().is_ok(),
            ok,
            "max_validators {max}"
        );
    }

    // The legacy staking epochs stay refused for good, surface or not.
    let p = ChainParams {
        membership: Some(surface()),
        staking: Some(StakingParams {
            epoch_length: 10,
            ..StakingParams::default()
        }),
        ..ChainParams::default()
    };
    assert!(matches!(
        p.check_membership_load_rules(),
        Err(GenesisError::MembershipLoadRule { rule }) if rule.contains("staking.epoch_length")
    ));
}
