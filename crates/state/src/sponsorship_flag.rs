//! The messaging sponsorship flag, read from committed state by readers outside
//! execution: the RPC's configuration report and the relay's preflight.
//!
//! The rule itself is [`sponsorship_enabled_from_row`], which execution applies
//! in `messaging_view`. This file only reads the row through a store and hands
//! it to that rule.
//!
//! It is kept apart from `messaging_view` because that file holds the
//! executor's in-consensus writes. `crates/storage/tests/messaging_write_site_inventory.rs`
//! counts any file that names the store type and calls a writing store method
//! as an out-of-consensus write site. This read needs the store and calls no
//! writer, so it lives here and that inventory stays exact.

use sumchain_storage::MessagingStore;

use crate::messaging_view::sponsorship_enabled_from_row;

/// The sponsorship flag as execution applies it
/// ([`sponsorship_enabled_from_row`]), read from committed state through a
/// store. A storage error is returned, never read as disabled.
pub fn sponsorship_enabled(store: &MessagingStore<'_>) -> sumchain_storage::Result<bool> {
    Ok(sponsorship_enabled_from_row(
        store.sponsorship_enabled_row()?.as_deref(),
    ))
}
