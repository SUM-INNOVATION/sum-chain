//! C5 registry ingress (#128, dormant): the (v) handshake
//! cell. X runs the same binary, genesis and test-only gate A (set on the test's chain parameters; a genesis refuses it) as the honest
//! node, with one registry value changed (T_min, W or the governance
//! threshold). Each digest comes from `protocol_digest`, the function the node
//! calls at startup for the value it declares; each declaration is classified
//! by `PeerCompatRegistry`, the registry the node consults. No wire exchange
//! is run.

use std::collections::HashMap;

use sumchain_crypto::KeyPair;
use sumchain_genesis::{ChainParams, Genesis};
use sumchain_p2p::{PeerCompat, PeerCompatRegistry, PeerId};
use sumchain_primitives::governance::GovernanceParams;
use sumchain_state::protocol_digest::protocol_digest;

const CHAIN_ID: u64 = 4242;
/// test-only registry gate A.
const A: u64 = 6;

/// The consensus test's parameters (`c5_registry_activation.rs`).
fn params(t_min: u64, window: u64, bps: u16) -> ChainParams {
    ChainParams {
        application_journal_enabled_from_height: Some(1),
        finality_depth: 1_000_000,
        governance_enabled_from_height: Some(0),
        governance: Some(GovernanceParams {
            validator_authority_threshold_bps: bps,
            quorum_bps: 2_000,
            pass_threshold_bps: 5_000,
            voting_period_blocks: 100,
            max_snapshot_holders: 16,
            proposal_bond: 0,
            treasury: None,
            min_koppa_for_eligibility: 0,
        }),
        registry_enabled_from_height: Some(A),
        registry_min_timelock_blocks: Some(t_min),
        registry_max_approval_window: Some(window),
        ..ChainParams::with_v2_enabled()
    }
}

fn genesis(p: ChainParams) -> Genesis {
    let keys = [KeyPair::from_bytes([1; 32]), KeyPair::from_bytes([2; 32])];
    Genesis::new(
        CHAIN_ID,
        0,
        keys.iter().map(|k| k.public_key().to_base58()).collect(),
        keys.iter()
            .map(|k| (k.address().to_base58(), 1_000_000_000u128))
            .collect::<HashMap<_, _>>(),
        p,
    )
}

#[test]
fn x_with_mismatched_values_declares_the_honest_protocol_digest_and_is_verified() {
    let ours = protocol_digest(&genesis(params(2, 50, 6_667))).unwrap();
    for (which, p) in [
        ("T_min", params(3, 50, 6_667)),
        ("W", params(2, 51, 6_667)),
        ("threshold", params(2, 50, 7_000)),
    ] {
        let theirs = protocol_digest(&genesis(p)).unwrap();
        assert_eq!(theirs, ours, "{which}: X declares the honest digest");
        // Enforcing from height 0: the strictest phase.
        let registry = PeerCompatRegistry::new(ours, Some(0));
        let x = PeerId::random();
        assert!(registry.on_declaration(x, theirs), "{which}");
        assert_eq!(registry.status(&x), PeerCompat::Verified, "{which}");
        assert!(registry.may_participate_in_consensus(&x, A), "{which}");
        println!(
            "C5-OBS handshake {which}: honest {ours}, X {theirs}, X classified {:?}",
            registry.status(&x)
        );
    }

    // Control: one activation height changed, so another digest, refused.
    let mut other = params(2, 50, 6_667);
    other.governance_enabled_from_height = Some(1);
    let other = protocol_digest(&genesis(other)).unwrap();
    assert_ne!(other, ours);
    let registry = PeerCompatRegistry::new(ours, Some(0));
    let y = PeerId::random();
    assert!(!registry.on_declaration(y, other));
    assert_eq!(registry.status(&y), PeerCompat::Incompatible);
}
