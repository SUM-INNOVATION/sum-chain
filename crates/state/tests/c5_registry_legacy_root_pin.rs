//! C5 registry ingress (#128, dormant): the genesis crate's mirror of the
//! legacy root compatibility height, which the registry gate A must exceed
//! (README §16 §1.4), is the storage constant the import comparison reads.

#[test]
fn the_registry_gate_legacy_root_height_is_the_storage_constant() {
    assert_eq!(
        sumchain_genesis::REGISTRY_GATE_LEGACY_ROOT_HEIGHT,
        sumchain_storage::candidate::LEGACY_ROOT_COMPATIBILITY_HEIGHT
    );
}
