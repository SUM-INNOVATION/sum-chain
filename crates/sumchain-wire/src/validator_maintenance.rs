//! Planned validator maintenance wire (#248): the schedule and cancel payloads.
//!
//! DORMANT: these are consensus BYTES only. They travel as the `data` of
//! [`crate::staking::StakingOperation::ScheduleMaintenance`] (11) and
//! [`crate::staking::StakingOperation::CancelMaintenance`] (12) inside
//! `TxPayload::Staking`, and execution is gate-closed behind
//! `validator_maintenance_enabled_from_height`, which every genesis load
//! refuses until the gate is allocated.
//!
//! The conventions are those of the frozen manual codecs (`beacon_wire`,
//! `compute_pool_wire`): a 7-byte magic, a `u16` schema version, fixed-width
//! little-endian fields, `decode_exact` refusing trailing bytes, and no reserved
//! bytes. A change to either layout is a new schema version or a new magic.
//!
//! Neither payload carries a public key or a signature. The validator is named
//! by its 20-byte address, which execution requires to equal the transaction
//! sender; authority is the outer transaction signature, made with the
//! validator's own consensus key.
//!
//! # `ValidatorMaintenanceV1` (schedule), 63 bytes
//!
//! | off | len | field | type | decode rule |
//! |---|---|---|---|---|
//! | 0 | 7 | magic | `[u8; 7]` | `b"VMNTv1\0"`, else `BadTag` |
//! | 7 | 2 | schema_version | u16 LE | `1`, else `BadFixedScalar` |
//! | 9 | 8 | chain_id | u64 LE | (execution: equals the transaction's) |
//! | 17 | 20 | validator_address | `[u8; 20]` | (execution: equals the sender) |
//! | 37 | 8 | start_height | u64 LE | `> 0`, else `BadValue` |
//! | 45 | 8 | end_height (exclusive) | u64 LE | `> start_height`, else `BadValue` |
//! | 53 | 8 | sequence | u64 LE | (execution: the validator's next sequence) |
//! | 61 | 2 | reason | u16 LE | `<= 4`, else `BadValue` |
//!
//! # `ValidatorMaintenanceCancelV1` (cancel), 53 bytes
//!
//! | off | len | field | type | decode rule |
//! |---|---|---|---|---|
//! | 0 | 7 | magic | `[u8; 7]` | `b"VMCNv1\0"`, else `BadTag` |
//! | 7 | 2 | schema_version | u16 LE | `1`, else `BadFixedScalar` |
//! | 9 | 8 | chain_id | u64 LE | (execution: equals the transaction's) |
//! | 17 | 20 | validator_address | `[u8; 20]` | (execution: equals the sender) |
//! | 37 | 8 | target_sequence | u64 LE | (execution: the stored window's) |
//! | 45 | 8 | target_start_height | u64 LE | `> 0`, else `BadValue` |
//!
//! # Decode order
//!
//! Magic, then schema version, then every field is read (a short input fails
//! with `Truncated`, naming the field it stopped in), then the value rules in
//! field order, then — in `decode_exact` — the trailing-bytes check.

use crate::b0::codec::{DecodeError, Reader, Writer};

/// Reason codes a schedule may carry. Execution ignores the value; the set is
/// closed, so any other value is malformed and a new code needs a new schema.
pub mod reason {
    /// No reason given.
    pub const UNSPECIFIED: u16 = 0;
    /// A software upgrade.
    pub const SOFTWARE_UPGRADE: u16 = 1;
    /// Host or hardware work.
    pub const HOST_OR_HARDWARE: u16 = 2;
    /// Network work.
    pub const NETWORK: u16 = 3;
    /// A security patch.
    pub const SECURITY_PATCH: u16 = 4;
    /// The largest defined code.
    pub const MAX: u16 = SECURITY_PATCH;
}

/// A validator's self-signed schedule for one maintenance window
/// `[start_height, end_height)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidatorMaintenanceV1 {
    /// Chain id, `u64_le`. Execution requires it to equal the transaction's.
    pub chain_id: u64,
    /// The validator's 20-byte address. Execution requires it to equal the
    /// transaction sender.
    pub validator_address: [u8; 20],
    /// First height of the window, `u64_le`, `> 0`.
    pub start_height: u64,
    /// First height after the window (exclusive end), `u64_le`, `> start_height`.
    pub end_height: u64,
    /// The validator's maintenance sequence: its next unused value.
    pub sequence: u64,
    /// A [`reason`] code, `<= reason::MAX`.
    pub reason: u16,
}

impl ValidatorMaintenanceV1 {
    /// Seven-byte structure magic: `V M N T v 1 NUL`.
    pub const MAGIC: [u8; 7] = *b"VMNTv1\0";
    /// The only schema version this binary encodes or accepts.
    pub const SCHEMA_VERSION: u16 = 1;
    /// Documented total, asserted against the encoder in tests.
    pub const LEN: usize = 7 + 2 + 8 + 20 + 8 + 8 + 8 + 2; // 63

    /// The value rules a decoded schedule satisfies: `start_height > 0`,
    /// `end_height > start_height`, `reason <= reason::MAX`.
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.start_height == 0 {
            return Err(DecodeError::BadValue {
                ctx: "ValidatorMaintenanceV1.start_height",
            });
        }
        if self.end_height <= self.start_height {
            return Err(DecodeError::BadValue {
                ctx: "ValidatorMaintenanceV1.end_height",
            });
        }
        if self.reason > reason::MAX {
            return Err(DecodeError::BadValue {
                ctx: "ValidatorMaintenanceV1.reason",
            });
        }
        Ok(())
    }

    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&Self::MAGIC);
        w.u16(Self::SCHEMA_VERSION);
        w.u64(self.chain_id);
        w.bytes(&self.validator_address);
        w.u64(self.start_height);
        w.u64(self.end_height);
        w.u64(self.sequence);
        w.u16(self.reason);
        w.into_bytes()
    }

    /// Canonical encode: [`validate`](Self::validate), then the fixed 63 bytes.
    pub fn try_encode(&self) -> Result<Vec<u8>, DecodeError> {
        self.validate()?;
        Ok(self.encode())
    }

    /// Decode from a reader (see the module's decode order).
    pub fn decode(r: &mut Reader) -> Result<Self, DecodeError> {
        let magic = r.read_array::<7>("ValidatorMaintenanceV1.magic")?;
        if magic != Self::MAGIC {
            return Err(DecodeError::BadTag {
                ctx: "ValidatorMaintenanceV1",
            });
        }
        let sv = r.read_u16("ValidatorMaintenanceV1.schema_version")?;
        if sv != Self::SCHEMA_VERSION {
            return Err(DecodeError::BadFixedScalar {
                ctx: "ValidatorMaintenanceV1.schema_version",
                value: u64::from(sv),
            });
        }
        let v = Self {
            chain_id: r.read_u64("ValidatorMaintenanceV1.chain_id")?,
            validator_address: r.read_array::<20>("ValidatorMaintenanceV1.validator_address")?,
            start_height: r.read_u64("ValidatorMaintenanceV1.start_height")?,
            end_height: r.read_u64("ValidatorMaintenanceV1.end_height")?,
            sequence: r.read_u64("ValidatorMaintenanceV1.sequence")?,
            reason: r.read_u16("ValidatorMaintenanceV1.reason")?,
        };
        v.validate()?;
        Ok(v)
    }

    /// Decode consuming exactly `bytes` (rejects trailing).
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let v = Self::decode(&mut r)?;
        r.finish("ValidatorMaintenanceV1")?;
        Ok(v)
    }
}

/// A validator's self-signed cancellation of its pending window, identified by
/// the window's sequence and start height.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidatorMaintenanceCancelV1 {
    /// Chain id, `u64_le`. Execution requires it to equal the transaction's.
    pub chain_id: u64,
    /// The validator's 20-byte address. Execution requires it to equal the
    /// transaction sender.
    pub validator_address: [u8; 20],
    /// The sequence of the window being cancelled.
    pub target_sequence: u64,
    /// The start height of the window being cancelled, `> 0`.
    pub target_start_height: u64,
}

impl ValidatorMaintenanceCancelV1 {
    /// Seven-byte structure magic: `V M C N v 1 NUL`.
    pub const MAGIC: [u8; 7] = *b"VMCNv1\0";
    /// The only schema version this binary encodes or accepts.
    pub const SCHEMA_VERSION: u16 = 1;
    /// Documented total, asserted against the encoder in tests.
    pub const LEN: usize = 7 + 2 + 8 + 20 + 8 + 8; // 53

    /// The value rule a decoded cancel satisfies: `target_start_height > 0`.
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.target_start_height == 0 {
            return Err(DecodeError::BadValue {
                ctx: "ValidatorMaintenanceCancelV1.target_start_height",
            });
        }
        Ok(())
    }

    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&Self::MAGIC);
        w.u16(Self::SCHEMA_VERSION);
        w.u64(self.chain_id);
        w.bytes(&self.validator_address);
        w.u64(self.target_sequence);
        w.u64(self.target_start_height);
        w.into_bytes()
    }

    /// Canonical encode: [`validate`](Self::validate), then the fixed 53 bytes.
    pub fn try_encode(&self) -> Result<Vec<u8>, DecodeError> {
        self.validate()?;
        Ok(self.encode())
    }

    /// Decode from a reader (see the module's decode order).
    pub fn decode(r: &mut Reader) -> Result<Self, DecodeError> {
        let magic = r.read_array::<7>("ValidatorMaintenanceCancelV1.magic")?;
        if magic != Self::MAGIC {
            return Err(DecodeError::BadTag {
                ctx: "ValidatorMaintenanceCancelV1",
            });
        }
        let sv = r.read_u16("ValidatorMaintenanceCancelV1.schema_version")?;
        if sv != Self::SCHEMA_VERSION {
            return Err(DecodeError::BadFixedScalar {
                ctx: "ValidatorMaintenanceCancelV1.schema_version",
                value: u64::from(sv),
            });
        }
        let v = Self {
            chain_id: r.read_u64("ValidatorMaintenanceCancelV1.chain_id")?,
            validator_address: r
                .read_array::<20>("ValidatorMaintenanceCancelV1.validator_address")?,
            target_sequence: r.read_u64("ValidatorMaintenanceCancelV1.target_sequence")?,
            target_start_height: r.read_u64("ValidatorMaintenanceCancelV1.target_start_height")?,
        };
        v.validate()?;
        Ok(v)
    }

    /// Decode consuming exactly `bytes` (rejects trailing).
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let v = Self::decode(&mut r)?;
        r.finish("ValidatorMaintenanceCancelV1")?;
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_match_the_encoder() {
        let s = ValidatorMaintenanceV1 {
            chain_id: 1,
            validator_address: [0x11; 20],
            start_height: 20_000,
            end_height: 21_200,
            sequence: 0,
            reason: reason::SOFTWARE_UPGRADE,
        };
        assert_eq!(s.try_encode().unwrap().len(), ValidatorMaintenanceV1::LEN);
        assert_eq!(ValidatorMaintenanceV1::LEN, 63);
        let c = ValidatorMaintenanceCancelV1 {
            chain_id: 1,
            validator_address: [0x11; 20],
            target_sequence: 0,
            target_start_height: 20_000,
        };
        assert_eq!(
            c.try_encode().unwrap().len(),
            ValidatorMaintenanceCancelV1::LEN
        );
        assert_eq!(ValidatorMaintenanceCancelV1::LEN, 53);
    }

    #[test]
    fn the_two_magics_differ_and_are_seven_bytes() {
        assert_ne!(
            ValidatorMaintenanceV1::MAGIC,
            ValidatorMaintenanceCancelV1::MAGIC
        );
        assert_eq!(&ValidatorMaintenanceV1::MAGIC, b"VMNTv1\0");
        assert_eq!(&ValidatorMaintenanceCancelV1::MAGIC, b"VMCNv1\0");
    }
}
