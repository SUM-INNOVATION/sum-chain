//! One rule for reading the sponsorship flag.
//!
//! Execution reads an absent `sponsorship_enabled` row as
//! `DEFAULT_SPONSORSHIP_ENABLED` (disabled) and any non-zero byte as enabled.
//! Every reader outside execution (the RPC's configuration report, the relay
//! preflight) goes through the same function. These tests pin the rule and
//! show, on a real chain, that what the reader reports is what a block
//! executes: absent, explicitly enabled and explicitly disabled.

mod track_a_support;

use sumchain_primitives::messaging::{RegisterPublicKeyData, SetSponsorshipEnabledData};
use sumchain_primitives::{MessagingOperation, TxStatus};
use sumchain_state::messaging_view::{sponsorship_enabled_from_row, DEFAULT_SPONSORSHIP_ENABLED};
use sumchain_state::sponsorship_flag::sponsorship_enabled;
use sumchain_storage::cf;
use sumchain_storage::messaging_store::config_keys;
use track_a_support::*;

#[test]
fn the_rule_reads_an_absent_row_as_the_committed_default_and_any_nonzero_byte_as_enabled() {
    // Checked when the test compiles: the committed default is disabled.
    const _: () = assert!(!DEFAULT_SPONSORSHIP_ENABLED, "the committed default is disabled");
    assert!(!sponsorship_enabled_from_row(None), "absent reads as disabled");
    assert!(sponsorship_enabled_from_row(Some(&[1])), "1 reads as enabled");
    assert!(!sponsorship_enabled_from_row(Some(&[0])), "0 reads as disabled");
    assert!(
        sponsorship_enabled_from_row(Some(&[2])),
        "any non-zero byte reads as enabled, as execution's decoder does"
    );
    assert!(!sponsorship_enabled_from_row(Some(&[])), "an empty value reads as 0");
}

/// Register carol's messaging key, without touching the sponsorship flag.
fn chain_with_carol_registered() -> Chain {
    let mut c = Chain::new(base());
    let tx = c.tx(
        &carol(),
        op(
            MessagingOperation::RegisterPublicKey,
            &RegisterPublicKeyData {
                public_key: *carol().public_key().as_bytes(),
            },
        ),
    );
    assert_eq!(c.one(tx).status, TxStatus::Success);
    c
}

fn set_sponsorship(c: &mut Chain, enabled: bool) {
    let tx = c.tx(
        &admin(),
        op(
            MessagingOperation::SetSponsorshipEnabled,
            &SetSponsorshipEnabledData { enabled },
        ),
    );
    assert_eq!(c.one(tx).status, TxStatus::Success, "admin sets sponsorship {enabled}");
}

/// A sponsored send from carol to bob, relayed by the sponsor; its receipt.
fn sponsored_send(c: &mut Chain) -> TxStatus {
    let nonce = c.msg_nonce(&carol().address());
    let m = c.v2(&carol(), &bob().address(), nonce, None);
    let tx = c.tx(&sponsor(), sponsored(&m));
    c.one(tx).status
}

#[test]
fn what_the_reader_reports_is_what_a_block_executes_absent_enabled_disabled() {
    let mut c = chain_with_carol_registered();

    // Absent: no row has ever been written.
    assert_eq!(
        c.store().sponsorship_enabled_row().unwrap(),
        None,
        "this chain has no sponsorship row yet"
    );
    assert!(!sponsorship_enabled(&c.store()).unwrap(), "absent reports as disabled");
    let nonce_before = c.msg_nonce(&carol().address());
    assert_ne!(
        sponsored_send(&mut c),
        TxStatus::Success,
        "execution refuses a sponsored send while the row is absent"
    );
    assert_eq!(
        c.msg_nonce(&carol().address()),
        nonce_before,
        "the refused send consumed no messaging nonce"
    );

    // Explicitly enabled.
    set_sponsorship(&mut c, true);
    assert!(sponsorship_enabled(&c.store()).unwrap(), "enabled reports as enabled");
    let nonce_before = c.msg_nonce(&carol().address());
    assert_eq!(
        sponsored_send(&mut c),
        TxStatus::Success,
        "execution carries a sponsored send while enabled"
    );
    assert_eq!(c.msg_nonce(&carol().address()), nonce_before + 1);

    // Explicitly disabled.
    set_sponsorship(&mut c, false);
    assert!(!sponsorship_enabled(&c.store()).unwrap(), "disabled reports as disabled");
    let nonce_before = c.msg_nonce(&carol().address());
    assert_ne!(
        sponsored_send(&mut c),
        TxStatus::Success,
        "execution refuses a sponsored send while disabled"
    );
    assert_eq!(c.msg_nonce(&carol().address()), nonce_before);
}

#[test]
fn a_nonzero_byte_other_than_one_reads_as_enabled_for_the_reader_and_for_execution() {
    let mut c = chain_with_carol_registered();
    // A byte no current writer produces, written directly: the reader and the
    // executor must still agree on it.
    c.db
        .put(cf::MESSAGING_CONFIG, config_keys::SPONSORSHIP_ENABLED, &[2])
        .unwrap();
    assert!(sponsorship_enabled(&c.store()).unwrap());
    assert_eq!(sponsored_send(&mut c), TxStatus::Success);
}
