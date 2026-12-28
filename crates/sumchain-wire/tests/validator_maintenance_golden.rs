//! Append-only GOLDEN FIXTURES for planned validator maintenance (#248).
//!
//! These pin the adopted #248 byte surface:
//!  * `ValidatorMaintenanceV1` (63 bytes, magic `VMNTv1\0`) and
//!    `ValidatorMaintenanceCancelV1` (53 bytes, magic `VMCNv1\0`), schema 1;
//!  * every decode refusal (magic, schema, truncation at every length,
//!    trailing bytes, the value rules);
//!  * `StakingOperation::ScheduleMaintenance = 11` and `CancelMaintenance = 12`,
//!    and their serde/bincode VARIANT INDEX inside `TxPayload::Staking`, which
//!    must equal the discriminant;
//!  * the unchanged bytes of the existing staking operations 0–10.
//!
//! The hex below was assembled from the offset tables independently of the
//! Rust encoder (little-endian `struct.pack` of each field), so the encoder is
//! checked against the specification rather than against itself. Fixtures are
//! never edited once merged; a new vector is a new entry. The suite runs on
//! x86_64 and aarch64 in CI.

// These tests cover items that need the `std` feature.
#![cfg(feature = "std")]

use sumchain_wire::b0::codec::DecodeError;
use sumchain_wire::staking::{StakingOperation, StakingTxData};
use sumchain_wire::transaction::{TransactionV2, TxPayload, TxType};
use sumchain_wire::validator_maintenance::{
    reason, ValidatorMaintenanceCancelV1, ValidatorMaintenanceV1,
};
use sumchain_wire::Address;

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex")
}

// ── positive vectors ────────────────────────────────────────────────────────

/// V1: chain 1, address 0x11×20, window [20000, 21200), sequence 0, reason 1.
const V1_HEX: &str = "564d4e54763100010001000000000000001111111111111111111111111111111111111111204e000000000000d05200000000000000000000000000000100";
/// V2: the cancel of V1 (target sequence 0, target start 20000).
const V2_HEX: &str = "564d434e7631000100010000000000000011111111111111111111111111111111111111110000000000000000204e000000000000";
/// V3: chain 1337, address 01..14, window [100, 1300), sequence 7, reasons 0..=4.
const V3_HEX: [&str; 5] = [
    "564d4e54763100010039050000000000000102030405060708090a0b0c0d0e0f10111213146400000000000000140500000000000007000000000000000000",
    "564d4e54763100010039050000000000000102030405060708090a0b0c0d0e0f10111213146400000000000000140500000000000007000000000000000100",
    "564d4e54763100010039050000000000000102030405060708090a0b0c0d0e0f10111213146400000000000000140500000000000007000000000000000200",
    "564d4e54763100010039050000000000000102030405060708090a0b0c0d0e0f10111213146400000000000000140500000000000007000000000000000300",
    "564d4e54763100010039050000000000000102030405060708090a0b0c0d0e0f10111213146400000000000000140500000000000007000000000000000400",
];
/// V4a: the smallest legal window, [1, 2).
const V4A_HEX: &str = "564d4e547631000100010000000000000022222222222222222222222222222222222222220100000000000000020000000000000000000000000000000000";
/// V4b: heights and sequence at 2^32 + 3 (catches a 32-bit truncation).
const V4B_HEX: &str = "564d4e547631000100010000000000000022222222222222222222222222222222222222220300000001000000b30400000100000003000000010000000400";
/// V4c: the top of the range: chain u64::MAX, window [u64::MAX - 1, u64::MAX).
const V4C_HEX: &str = "564d4e547631000100ffffffffffffffff2222222222222222222222222222222222222222feffffffffffffffffffffffffffffffffffffffffffffff0200";
/// V5a/V5b: all-zero and all-0xff addresses (wire-legal; execution refuses them).
const V5A_HEX: &str = "564d4e547631000100010000000000000000000000000000000000000000000000000000000a000000000000000b0000000000000000000000000000000000";
const V5B_HEX: &str = "564d4e5476310001000100000000000000ffffffffffffffffffffffffffffffffffffffff0a000000000000000b0000000000000000000000000000000000";
/// V6: a cancel with every u64 at u64::MAX and an all-0xff address.
const V6_HEX: &str = "564d434e7631000100ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

/// V7: `TransactionV2 { chain 1, from 0x11×20, fee 1_000_000, nonce 7,
/// Staking { ScheduleMaintenance, data: V1 } }` (131 bytes).
const TX_SCHED_HEX: &str = "0100000000000000111111111111111111111111111111111111111140420f000000000000000000000000000700000000000000050000000b0000003f00000000000000564d4e54763100010001000000000000001111111111111111111111111111111111111111204e000000000000d05200000000000000000000000000000100";
/// V8: the same with nonce 8 and `CancelMaintenance { data: V2 }` (121 bytes).
const TX_CANCEL_HEX: &str = "0100000000000000111111111111111111111111111111111111111140420f000000000000000000000000000800000000000000050000000c0000003500000000000000564d434e7631000100010000000000000011111111111111111111111111111111111111110000000000000000204e000000000000";

fn v1() -> ValidatorMaintenanceV1 {
    ValidatorMaintenanceV1 {
        chain_id: 1,
        validator_address: [0x11; 20],
        start_height: 20_000,
        end_height: 21_200,
        sequence: 0,
        reason: reason::SOFTWARE_UPGRADE,
    }
}

fn v2() -> ValidatorMaintenanceCancelV1 {
    ValidatorMaintenanceCancelV1 {
        chain_id: 1,
        validator_address: [0x11; 20],
        target_sequence: 0,
        target_start_height: 20_000,
    }
}

fn schedule_golden(v: ValidatorMaintenanceV1, hex_str: &str) {
    let bytes = v.try_encode().unwrap();
    assert_eq!(hex::encode(&bytes), hex_str);
    assert_eq!(bytes.len(), ValidatorMaintenanceV1::LEN);
    assert_eq!(
        ValidatorMaintenanceV1::decode_exact(&unhex(hex_str)).unwrap(),
        v
    );
}

fn cancel_golden(v: ValidatorMaintenanceCancelV1, hex_str: &str) {
    let bytes = v.try_encode().unwrap();
    assert_eq!(hex::encode(&bytes), hex_str);
    assert_eq!(bytes.len(), ValidatorMaintenanceCancelV1::LEN);
    assert_eq!(
        ValidatorMaintenanceCancelV1::decode_exact(&unhex(hex_str)).unwrap(),
        v
    );
}

#[test]
fn sizes_and_magics_are_the_adopted_ones() {
    assert_eq!(ValidatorMaintenanceV1::LEN, 63);
    assert_eq!(ValidatorMaintenanceCancelV1::LEN, 53);
    assert_eq!(
        ValidatorMaintenanceV1::MAGIC,
        [0x56, 0x4d, 0x4e, 0x54, 0x76, 0x31, 0x00]
    );
    assert_eq!(
        ValidatorMaintenanceCancelV1::MAGIC,
        [0x56, 0x4d, 0x43, 0x4e, 0x76, 0x31, 0x00]
    );
    assert_eq!(ValidatorMaintenanceV1::SCHEMA_VERSION, 1);
    assert_eq!(ValidatorMaintenanceCancelV1::SCHEMA_VERSION, 1);
}

#[test]
fn v1_schedule_and_v2_cancel_are_frozen() {
    schedule_golden(v1(), V1_HEX);
    cancel_golden(v2(), V2_HEX);
}

#[test]
fn v3_every_reason_code_is_frozen() {
    for (r, hex_str) in V3_HEX.iter().enumerate() {
        schedule_golden(
            ValidatorMaintenanceV1 {
                chain_id: 1337,
                validator_address: core::array::from_fn(|i| i as u8 + 1),
                start_height: 100,
                end_height: 1_300,
                sequence: 7,
                reason: r as u16,
            },
            hex_str,
        );
    }
    assert_eq!(reason::MAX, 4);
}

#[test]
fn v4_edge_heights_are_frozen() {
    schedule_golden(
        ValidatorMaintenanceV1 {
            chain_id: 1,
            validator_address: [0x22; 20],
            start_height: 1,
            end_height: 2,
            sequence: 0,
            reason: reason::UNSPECIFIED,
        },
        V4A_HEX,
    );
    const H32: u64 = (1 << 32) + 3;
    schedule_golden(
        ValidatorMaintenanceV1 {
            chain_id: 1,
            validator_address: [0x22; 20],
            start_height: H32,
            end_height: H32 + 1_200,
            sequence: H32,
            reason: reason::SECURITY_PATCH,
        },
        V4B_HEX,
    );
    schedule_golden(
        ValidatorMaintenanceV1 {
            chain_id: u64::MAX,
            validator_address: [0x22; 20],
            start_height: u64::MAX - 1,
            end_height: u64::MAX,
            sequence: u64::MAX,
            reason: reason::HOST_OR_HARDWARE,
        },
        V4C_HEX,
    );
}

#[test]
fn v5_extreme_addresses_are_wire_legal() {
    for (addr, hex_str) in [([0x00; 20], V5A_HEX), ([0xff; 20], V5B_HEX)] {
        schedule_golden(
            ValidatorMaintenanceV1 {
                chain_id: 1,
                validator_address: addr,
                start_height: 10,
                end_height: 11,
                sequence: 0,
                reason: reason::UNSPECIFIED,
            },
            hex_str,
        );
    }
    cancel_golden(
        ValidatorMaintenanceCancelV1 {
            chain_id: u64::MAX,
            validator_address: [0xff; 20],
            target_sequence: u64::MAX,
            target_start_height: u64::MAX,
        },
        V6_HEX,
    );
}

// ── the staking envelope: ops 11/12 and their bincode variant index ─────────

#[test]
fn v7_v8_staking_envelope_pins_variant_index_11_and_12() {
    let sched = TransactionV2 {
        chain_id: 1,
        from: Address::new([0x11; 20]),
        fee: 1_000_000,
        nonce: 7,
        payload: TxPayload::Staking(StakingTxData::new(
            StakingOperation::ScheduleMaintenance,
            v1().try_encode().unwrap(),
        )),
    };
    assert_eq!(hex::encode(sched.to_bytes()), TX_SCHED_HEX);
    assert_eq!(sched.to_bytes().len(), 131);
    assert_eq!(
        TransactionV2::from_bytes(&unhex(TX_SCHED_HEX)).unwrap(),
        sched
    );
    assert_eq!(sched.tx_type(), TxType::Staking);

    let cancel = TransactionV2 {
        chain_id: 1,
        from: Address::new([0x11; 20]),
        fee: 1_000_000,
        nonce: 8,
        payload: TxPayload::Staking(StakingTxData::new(
            StakingOperation::CancelMaintenance,
            v2().try_encode().unwrap(),
        )),
    };
    assert_eq!(hex::encode(cancel.to_bytes()), TX_CANCEL_HEX);
    assert_eq!(cancel.to_bytes().len(), 121);
    assert_eq!(
        TransactionV2::from_bytes(&unhex(TX_CANCEL_HEX)).unwrap(),
        cancel
    );

    // chain_id(8) + from(20) + fee(16) + nonce(8) = 52: the TxPayload tag (5),
    // then the StakingOperation VARIANT INDEX as u32 LE, then the u64 data length.
    const PAYLOAD_TAG: usize = 8 + 20 + 16 + 8;
    let s = unhex(TX_SCHED_HEX);
    let c = unhex(TX_CANCEL_HEX);
    let u32_at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u64_at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    assert_eq!(
        u32_at(&s, PAYLOAD_TAG),
        5,
        "TxPayload::Staking is variant 5"
    );
    assert_eq!(
        u32_at(&s, PAYLOAD_TAG + 4),
        11,
        "ScheduleMaintenance index == discriminant"
    );
    assert_eq!(
        u32_at(&c, PAYLOAD_TAG + 4),
        12,
        "CancelMaintenance index == discriminant"
    );
    assert_eq!(u64_at(&s, PAYLOAD_TAG + 8), 63);
    assert_eq!(u64_at(&c, PAYLOAD_TAG + 8), 53);
    assert_eq!(
        &s[PAYLOAD_TAG + 16..],
        &unhex(V1_HEX)[..],
        "the manual-codec bytes, verbatim"
    );
    assert_eq!(&c[PAYLOAD_TAG + 16..], &unhex(V2_HEX)[..]);
}

/// Every existing staking operation keeps its variant index: appending 11 and
/// 12 moved nothing.
#[test]
fn existing_staking_operation_indices_are_unchanged() {
    let ops = [
        StakingOperation::CreateValidator,
        StakingOperation::AddStake,
        StakingOperation::Unstake,
        StakingOperation::UpdateValidator,
        StakingOperation::Unjail,
        StakingOperation::ClaimRewards,
        StakingOperation::Delegate,
        StakingOperation::Undelegate,
        StakingOperation::ClaimDelegationRewards,
        StakingOperation::WithdrawUnbonded,
        StakingOperation::SubmitEvidence,
        StakingOperation::ScheduleMaintenance,
        StakingOperation::CancelMaintenance,
    ];
    for (i, op) in ops.into_iter().enumerate() {
        let tx = TransactionV2 {
            chain_id: 1,
            from: Address::new([0x11; 20]),
            fee: 0,
            nonce: 0,
            payload: TxPayload::Staking(StakingTxData::new(op, Vec::new())),
        };
        let b = tx.to_bytes();
        let index = u32::from_le_bytes(b[56..60].try_into().unwrap());
        assert_eq!(index as usize, i, "{op:?}");
        assert_eq!(op as u8 as usize, i, "{op:?} discriminant");
        assert_eq!(StakingOperation::from_byte(i as u8), Some(op));
    }
    assert_eq!(StakingOperation::from_byte(13), None);
}

// ── negative vectors: every refusal ─────────────────────────────────────────

#[test]
fn a_wrong_magic_is_bad_tag_including_the_other_operations_magic() {
    let mut b = unhex(V1_HEX);
    b[0] ^= 1;
    assert_eq!(
        ValidatorMaintenanceV1::decode_exact(&b),
        Err(DecodeError::BadTag {
            ctx: "ValidatorMaintenanceV1"
        })
    );
    let mut b = unhex(V2_HEX);
    b[6] = 1;
    assert_eq!(
        ValidatorMaintenanceCancelV1::decode_exact(&b),
        Err(DecodeError::BadTag {
            ctx: "ValidatorMaintenanceCancelV1"
        })
    );
    // A cancel's bytes under the schedule decoder, and the reverse.
    assert_eq!(
        ValidatorMaintenanceV1::decode_exact(&unhex(V2_HEX)),
        Err(DecodeError::BadTag {
            ctx: "ValidatorMaintenanceV1"
        })
    );
    assert_eq!(
        ValidatorMaintenanceCancelV1::decode_exact(&unhex(V1_HEX)),
        Err(DecodeError::BadTag {
            ctx: "ValidatorMaintenanceCancelV1"
        })
    );
}

#[test]
fn schema_versions_other_than_1_are_refused() {
    for sv in [0u16, 2, u16::MAX] {
        let mut b = unhex(V1_HEX);
        b[7..9].copy_from_slice(&sv.to_le_bytes());
        assert_eq!(
            ValidatorMaintenanceV1::decode_exact(&b),
            Err(DecodeError::BadFixedScalar {
                ctx: "ValidatorMaintenanceV1.schema_version",
                value: u64::from(sv),
            })
        );
        let mut b = unhex(V2_HEX);
        b[7..9].copy_from_slice(&sv.to_le_bytes());
        assert_eq!(
            ValidatorMaintenanceCancelV1::decode_exact(&b),
            Err(DecodeError::BadFixedScalar {
                ctx: "ValidatorMaintenanceCancelV1.schema_version",
                value: u64::from(sv),
            })
        );
    }
}

/// The field a read at byte offset `len` falls in, for a truncated input.
fn schedule_field_at(len: usize) -> &'static str {
    match len {
        0..=6 => "ValidatorMaintenanceV1.magic",
        7..=8 => "ValidatorMaintenanceV1.schema_version",
        9..=16 => "ValidatorMaintenanceV1.chain_id",
        17..=36 => "ValidatorMaintenanceV1.validator_address",
        37..=44 => "ValidatorMaintenanceV1.start_height",
        45..=52 => "ValidatorMaintenanceV1.end_height",
        53..=60 => "ValidatorMaintenanceV1.sequence",
        _ => "ValidatorMaintenanceV1.reason",
    }
}

fn cancel_field_at(len: usize) -> &'static str {
    match len {
        0..=6 => "ValidatorMaintenanceCancelV1.magic",
        7..=8 => "ValidatorMaintenanceCancelV1.schema_version",
        9..=16 => "ValidatorMaintenanceCancelV1.chain_id",
        17..=36 => "ValidatorMaintenanceCancelV1.validator_address",
        37..=44 => "ValidatorMaintenanceCancelV1.target_sequence",
        _ => "ValidatorMaintenanceCancelV1.target_start_height",
    }
}

#[test]
fn truncation_at_every_length_names_the_field() {
    let full = unhex(V1_HEX);
    for len in 0..ValidatorMaintenanceV1::LEN {
        match ValidatorMaintenanceV1::decode_exact(&full[..len]) {
            Err(DecodeError::Truncated { ctx, .. }) => {
                assert_eq!(ctx, schedule_field_at(len), "len {len}")
            }
            other => panic!("len {len}: expected Truncated, got {other:?}"),
        }
    }
    let full = unhex(V2_HEX);
    for len in 0..ValidatorMaintenanceCancelV1::LEN {
        match ValidatorMaintenanceCancelV1::decode_exact(&full[..len]) {
            Err(DecodeError::Truncated { ctx, .. }) => {
                assert_eq!(ctx, cancel_field_at(len), "len {len}")
            }
            other => panic!("len {len}: expected Truncated, got {other:?}"),
        }
    }
}

#[test]
fn one_trailing_byte_is_refused() {
    let mut b = unhex(V1_HEX);
    b.push(0);
    assert_eq!(
        ValidatorMaintenanceV1::decode_exact(&b),
        Err(DecodeError::TrailingBytes {
            remaining: 1,
            ctx: "ValidatorMaintenanceV1"
        })
    );
    let mut b = unhex(V2_HEX);
    b.push(0);
    assert_eq!(
        ValidatorMaintenanceCancelV1::decode_exact(&b),
        Err(DecodeError::TrailingBytes {
            remaining: 1,
            ctx: "ValidatorMaintenanceCancelV1"
        })
    );
}

fn schedule_with(f: impl FnOnce(&mut Vec<u8>)) -> Result<ValidatorMaintenanceV1, DecodeError> {
    let mut b = unhex(V1_HEX);
    f(&mut b);
    ValidatorMaintenanceV1::decode_exact(&b)
}

#[test]
fn the_value_rules_are_refused_at_decode_and_at_encode() {
    let bad = |ctx| DecodeError::BadValue { ctx };
    // start_height = 0.
    assert_eq!(
        schedule_with(|b| b[37..45].copy_from_slice(&0u64.to_le_bytes())),
        Err(bad("ValidatorMaintenanceV1.start_height"))
    );
    // end_height == start_height (zero-length) and end_height < start_height.
    assert_eq!(
        schedule_with(|b| b[45..53].copy_from_slice(&20_000u64.to_le_bytes())),
        Err(bad("ValidatorMaintenanceV1.end_height"))
    );
    assert_eq!(
        schedule_with(|b| b[45..53].copy_from_slice(&19_999u64.to_le_bytes())),
        Err(bad("ValidatorMaintenanceV1.end_height"))
    );
    // reason 5 and 0xffff.
    for r in [5u16, u16::MAX] {
        assert_eq!(
            schedule_with(|b| b[61..63].copy_from_slice(&r.to_le_bytes())),
            Err(bad("ValidatorMaintenanceV1.reason"))
        );
    }
    // A cancel whose target start height is 0.
    let mut b = unhex(V2_HEX);
    b[45..53].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(
        ValidatorMaintenanceCancelV1::decode_exact(&b),
        Err(bad("ValidatorMaintenanceCancelV1.target_start_height"))
    );

    // The encoder refuses the same values.
    let mut s = v1();
    s.end_height = s.start_height;
    assert_eq!(
        s.try_encode(),
        Err(bad("ValidatorMaintenanceV1.end_height"))
    );
    let mut s = v1();
    s.start_height = 0;
    assert_eq!(
        s.try_encode(),
        Err(bad("ValidatorMaintenanceV1.start_height"))
    );
    let mut s = v1();
    s.reason = 5;
    assert_eq!(s.try_encode(), Err(bad("ValidatorMaintenanceV1.reason")));
    let mut c = v2();
    c.target_start_height = 0;
    assert_eq!(
        c.try_encode(),
        Err(bad("ValidatorMaintenanceCancelV1.target_start_height"))
    );
}

/// A truncated input is reported as truncated even when its present fields are
/// also out of range: every field is read before any value rule runs.
#[test]
fn truncation_is_reported_before_value_rules() {
    let mut b = unhex(V1_HEX);
    b[37..45].copy_from_slice(&0u64.to_le_bytes()); // start_height = 0
    b.truncate(60);
    assert!(matches!(
        ValidatorMaintenanceV1::decode_exact(&b),
        Err(DecodeError::Truncated {
            ctx: "ValidatorMaintenanceV1.sequence",
            ..
        })
    ));
}
