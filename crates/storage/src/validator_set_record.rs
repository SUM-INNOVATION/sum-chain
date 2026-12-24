//! Validator-set state row: a DORMANT, pure codec for #266.
//!
//! Only the G5 rules (`crate::validator_set_g5`, dormant, #351) read or write
//! this row, through the equally dormant [`crate::validator_set_state`]. It
//! has no column family of its own; the node, consensus, state and RPC crates
//! do not name it; and this module performs no I/O.
//! `tests/validator_set_record_dormant.rs` fails if any of that changes.
//! Membership is still the static genesis list (protocol v1, #272), the legacy
//! `ValidatorSetStore` and its epoch-keyed `validator_sets` rows are untouched,
//! and the startup refusal of any stored legacy row is unchanged.
//!
//! # What it provides
//!
//! The bytes of one validator set held as ordinary application state: a row
//! written during block execution, published with the block and reverted by the
//! generic application journal (see [`crate::validator_set_state`]). Each row
//! carries a schema version, the caller's key it is stored under and the
//! ordered members, and is refused unless it agrees with the key it is read
//! under. Every malformed, foreign, truncated, extended or mismatched row is an
//! error; nothing is defaulted, skipped or repaired.
//!
//! # Why the row names no block
//!
//! The superseded version 1 (a side record staged at publication) carried its
//! own block's height and hash. A row written during execution cannot: the
//! block hash covers the state root, which execution is still computing. It
//! does not need to either: sibling blocks execute on separate overlays and
//! branch layers, so two competing blocks never share a row. Version 1 bytes
//! were never stored by any release, and this binary refuses them.
//!
//! # What is deliberately NOT decided here
//!
//! * **What the key means.** It is the caller's: an epoch number, a transition
//!   height or anything else the effective-height and transition-block
//!   decisions (#266 Q0, Q1) settle on. It is carried and checked against the
//!   row's location, never interpreted, and no value (not even 0) is refused.
//! * **Effective height.** No field says from which height the members validate
//!   blocks, whether there is an activation delay, or how either relates to
//!   finality.
//! * **Finality.** Nothing here assumes any block is, or must be, final.
//! * **Where rows live.** No column family is added: a family in
//!   [`crate::db::ALL_CFS`] is created on every node's database when it opens,
//!   and a binary without that family then refuses to open the database (see
//!   `Database::is_corruption_error`). The family and key come from the
//!   caller's layout.
//! * **Whether the row is committed.** These are storage-format bytes, not
//!   consensus bytes. Nothing folds them into a state root or a header.
//! * **The transition rule.** Who is a member and in what order is decided by
//!   whoever computes the set. The row keeps the order it is given; the only
//!   rules it applies are protocol v1's own set rule
//!   ([`sumchain_primitives::proposer::check_validator_set`]: at least one
//!   member and no member twice), stated over typed key ids, and the rule
//!   that every member's key scheme is an assigned one.
//! * **Voting power, commission and proposer seeds.** Not carried: no protocol
//!   v1 consumer reads them (the proposer, the validator-quorum authority and the
//!   beacon membership snapshot all take an ordered list of public keys). A later
//!   version can add fields; this one refuses any other version.
//!
//! # Members are typed key ids (#351)
//!
//! Each member is a typed key id: a key scheme byte followed by a 32-byte key
//! id. For scheme 1, Ed25519, the key id IS the 32-byte public key, so an
//! all-Ed25519 row holds the same keys in the same order a version 2 row held,
//! each behind a `0x01`. A key of another scheme would be named by a 32-byte
//! digest of the scheme and the key, so no member slot changes width when a
//! scheme is added; no other scheme is assigned, and this binary refuses
//! every scheme byte other than 1 on decode, as it refuses an unknown version.
//!
//! The order of typed key ids is the byte order of their 33-byte encodings:
//! scheme first, then key id. For an all-Ed25519 set it is the order of the
//! public keys.
//!
//! Which scheme a member's signatures are verified under is not read from
//! this byte alone: the authenticated configuration in force decides the
//! permitted scheme, and a member whose scheme it does not permit is refused
//! by the consumer. Every configuration this binary can load permits Ed25519
//! only.
//!
//! # Row format (version 3)
//!
//! ```text
//! offset  size  field
//!      0     4  magic          b"SVSR"
//!      4     2  version        u16, big-endian, = 3
//!      6     8  key            u64, big-endian
//!     14     4  member count   u32, big-endian, >= 1
//!     18  33*n  members        key_scheme u8 ‖ key_id [u8; 32], in row order
//! ```
//!
//! Exactly `18 + 33 * n` bytes. Fixed widths, so every accepted row has one
//! encoding and re-encodes to the bytes it was read from. Big-endian like the
//! other storage records in this crate.
//!
//! Version 2 (`18 + 32 * n`, raw public keys) is retired before first use, as
//! version 1 was: only the dormant G5 configuration writes a row, and no
//! production path constructs one, so no release stored either. This binary
//! refuses both.

use sumchain_primitives::proposer::ProposerSelectionError;

/// First four bytes of every row.
pub const MAGIC: [u8; 4] = *b"SVSR";

/// The only row version this binary writes or reads. Versions 1 and 2 were
/// never stored by any release.
pub const VERSION: u16 = 3;

/// Bytes before the first member.
pub const HEADER_LEN: usize = 4 + 2 + 8 + 4;

/// Length of one member: a key scheme byte and a 32-byte key id.
pub const MEMBER_LEN: usize = 1 + 32;

/// Key scheme 1: Ed25519. Its key id is the 32-byte public key itself. The
/// only scheme this binary assigns.
pub const KEY_SCHEME_ED25519: u8 = 1;

/// A member of a validator set: its key scheme and its 32-byte key id.
///
/// Only an assigned scheme can be constructed or decoded, so every value in
/// hand names Ed25519 today. Ordered by scheme, then key id: the byte order
/// of the 33-byte encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypedKeyId {
    // Declaration order is the ordering: scheme first, then the key id.
    scheme: u8,
    key_id: [u8; 32],
}

impl TypedKeyId {
    /// The typed key id of an Ed25519 public key: scheme 1, the key itself.
    pub fn ed25519(public_key: [u8; 32]) -> Self {
        Self {
            scheme: KEY_SCHEME_ED25519,
            key_id: public_key,
        }
    }

    /// The key scheme byte.
    pub fn scheme(&self) -> u8 {
        self.scheme
    }

    /// The 32-byte key id.
    pub fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }

    /// The Ed25519 public key this id names, or `None` for another scheme.
    pub fn ed25519_key(&self) -> Option<[u8; 32]> {
        (self.scheme == KEY_SCHEME_ED25519).then_some(self.key_id)
    }

    /// The 33-byte encoding: `key_scheme ‖ key_id`.
    pub fn to_bytes(&self) -> [u8; MEMBER_LEN] {
        let mut out = [0u8; MEMBER_LEN];
        out[0] = self.scheme;
        out[1..].copy_from_slice(&self.key_id);
        out
    }

    /// Decode a 33-byte member. `Err` carries the scheme byte when it is not
    /// an assigned scheme.
    fn from_member_bytes(bytes: &[u8; MEMBER_LEN]) -> Result<Self, u8> {
        match bytes[0] {
            KEY_SCHEME_ED25519 => {
                let key_id: [u8; 32] = bytes[1..].try_into().expect("32-byte slice");
                Ok(Self::ed25519(key_id))
            }
            other => Err(other),
        }
    }
}

/// Why a row was refused. Every variant is a refusal: no caller may treat one
/// as "no set here".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ValidatorSetRecordError {
    #[error("validator-set row is {len} bytes, shorter than its {HEADER_LEN}-byte header")]
    Truncated { len: usize },
    #[error("validator-set row does not begin with its magic")]
    BadMagic,
    #[error("validator-set row has version {found}; this binary reads only version {VERSION}")]
    UnsupportedVersion { found: u16 },
    #[error("validator-set row read under key {expected} records key {found}")]
    KeyMismatch { expected: u64, found: u64 },
    #[error(
        "validator-set row declares {declared} member(s) but carries {actual} byte(s) of \
         members; each member is {MEMBER_LEN} bytes"
    )]
    LengthMismatch { declared: u32, actual: usize },
    #[error("validator-set row has {count} members, more than its u32 count field holds")]
    TooManyMembers { count: usize },
    #[error(
        "validator-set row member {index} has key scheme {scheme}, which this binary does not \
         assign; only scheme {KEY_SCHEME_ED25519} (Ed25519) is assigned"
    )]
    UnknownKeyScheme { index: usize, scheme: u8 },
    #[error("validator-set row members are not a protocol v1 validator set: {0}")]
    InvalidMembers(ProposerSelectionError),
}

/// Protocol v1's set rule over typed key ids: at least one member, and no
/// typed key id twice. The verdicts, positions included, are those of
/// `check_validator_set` over the keys of an all-Ed25519 set.
///
/// No two members may share a component key either. For scheme 1 a member's
/// only component is its key id, so that is the duplicate rule; no other
/// scheme is assigned.
fn check_members(members: &[TypedKeyId]) -> Result<(), ValidatorSetRecordError> {
    if members.is_empty() {
        return Err(ValidatorSetRecordError::InvalidMembers(
            ProposerSelectionError::EmptyValidatorSet,
        ));
    }
    for (second, m) in members.iter().enumerate().skip(1) {
        if let Some(first) = members[..second].iter().position(|w| w == m) {
            return Err(ValidatorSetRecordError::InvalidMembers(
                ProposerSelectionError::DuplicateValidator { first, second },
            ));
        }
    }
    Ok(())
}

/// One validator set, under the caller's key.
///
/// Fields are private so that every value in hand has passed
/// [`ValidatorSetRecord::new`] or a decode: the member list is non-empty and
/// distinct, every scheme is assigned, and its length fits the row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorSetRecord {
    key: u64,
    members: Vec<TypedKeyId>,
}

impl ValidatorSetRecord {
    /// A row for `key`. Refuses a member list protocol v1 could not rotate
    /// over (empty, or a typed key id twice) and one too long for the count
    /// field. The order given is kept.
    pub fn new(key: u64, members: Vec<TypedKeyId>) -> Result<Self, ValidatorSetRecordError> {
        if u32::try_from(members.len()).is_err() {
            return Err(ValidatorSetRecordError::TooManyMembers {
                count: members.len(),
            });
        }
        check_members(&members)?;
        Ok(Self { key, members })
    }

    /// [`Self::new`] for a set of Ed25519 public keys, in their order.
    pub fn from_ed25519(key: u64, keys: Vec<[u8; 32]>) -> Result<Self, ValidatorSetRecordError> {
        Self::new(key, keys.into_iter().map(TypedKeyId::ed25519).collect())
    }

    /// Carried, not interpreted: see the module documentation.
    pub fn key(&self) -> u64 {
        self.key
    }

    /// The members, in row order.
    pub fn members(&self) -> &[TypedKeyId] {
        &self.members
    }

    /// The members as Ed25519 public keys, in row order, or `None` if any
    /// member has another scheme. Every row this binary accepts is
    /// all-Ed25519, because no other scheme is assigned.
    pub fn ed25519_members(&self) -> Option<Vec<[u8; 32]>> {
        self.members.iter().map(TypedKeyId::ed25519_key).collect()
    }

    /// The row's only encoding.
    pub fn encode(&self) -> Vec<u8> {
        let count = u32::try_from(self.members.len()).expect("checked by every constructor");
        let mut out = Vec::with_capacity(HEADER_LEN + MEMBER_LEN * self.members.len());
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.extend_from_slice(&self.key.to_be_bytes());
        out.extend_from_slice(&count.to_be_bytes());
        for member in &self.members {
            out.extend_from_slice(&member.to_bytes());
        }
        out
    }

    /// Decode a row read under `key`, or refuse it.
    ///
    /// The key check runs before the members are looked at, so a row stored
    /// under another key is refused as such rather than for whatever else may
    /// be wrong with it. The member bytes must be exactly what the count
    /// declares: a short row and a row with trailing bytes are both refused,
    /// and nothing is allocated for members until the length agrees. Then
    /// every member's scheme must be assigned, then the set rule applies.
    pub fn decode_for(bytes: &[u8], key: u64) -> Result<Self, ValidatorSetRecordError> {
        if bytes.len() < HEADER_LEN {
            return Err(ValidatorSetRecordError::Truncated { len: bytes.len() });
        }
        let (header, body) = bytes.split_at(HEADER_LEN);
        if header[0..4] != MAGIC {
            return Err(ValidatorSetRecordError::BadMagic);
        }
        let version = u16::from_be_bytes(header[4..6].try_into().expect("2-byte slice"));
        if version != VERSION {
            return Err(ValidatorSetRecordError::UnsupportedVersion { found: version });
        }
        let found = u64::from_be_bytes(header[6..14].try_into().expect("8-byte slice"));
        if found != key {
            return Err(ValidatorSetRecordError::KeyMismatch {
                expected: key,
                found,
            });
        }
        let declared = u32::from_be_bytes(header[14..18].try_into().expect("4-byte slice"));
        // In u64: a u32 count times 33 cannot overflow it on any target.
        if declared as u64 * MEMBER_LEN as u64 != body.len() as u64 {
            return Err(ValidatorSetRecordError::LengthMismatch {
                declared,
                actual: body.len(),
            });
        }
        let members = body
            .chunks_exact(MEMBER_LEN)
            .enumerate()
            .map(|(index, m)| {
                TypedKeyId::from_member_bytes(m.try_into().expect("33-byte chunk"))
                    .map_err(|scheme| ValidatorSetRecordError::UnknownKeyScheme { index, scheme })
            })
            .collect::<Result<Vec<_>, _>>()?;
        check_members(&members)?;
        Ok(Self { key, members })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumchain_primitives::ValidatorSet;

    fn member(b: u8) -> TypedKeyId {
        TypedKeyId::ed25519([b; 32])
    }

    fn record() -> ValidatorSetRecord {
        ValidatorSetRecord::new(14_400, vec![member(3), member(1), member(2)]).unwrap()
    }

    #[test]
    fn a_row_round_trips_under_its_own_key_and_keeps_member_order() {
        let r = record();
        let bytes = r.encode();
        let back = ValidatorSetRecord::decode_for(&bytes, 14_400).unwrap();
        assert_eq!(back, r);
        assert_eq!(back.members(), &[member(3), member(1), member(2)]);
        assert_eq!(back.key(), 14_400);
        // One encoding per row: what was accepted re-encodes to itself.
        assert_eq!(back.encode(), bytes);
    }

    /// The version 3 layout, byte for byte: 18 + 33·n, big-endian, each
    /// member `key_scheme ‖ key_id`, scheme 1 = Ed25519 with the raw key.
    #[test]
    fn the_row_layout_is_fixed() {
        let r =
            ValidatorSetRecord::from_ed25519(0x0102_0304_0506_0708, vec![[0xA1; 32], [0xB2; 32]])
                .unwrap();
        let mut want = Vec::new();
        want.extend_from_slice(b"SVSR");
        want.extend_from_slice(&[0, 3]);
        want.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        want.extend_from_slice(&[0, 0, 0, 2]);
        want.push(0x01);
        want.extend_from_slice(&[0xA1; 32]);
        want.push(0x01);
        want.extend_from_slice(&[0xB2; 32]);
        assert_eq!(r.encode(), want);
        assert_eq!(want.len(), HEADER_LEN + 2 * 33);
        assert_eq!(HEADER_LEN, 18);
        assert_eq!(MEMBER_LEN, 33);
        assert_eq!(KEY_SCHEME_ED25519, 1);
        // And in the other direction: the pinned bytes decode to the row.
        assert_eq!(
            ValidatorSetRecord::decode_for(&want, 0x0102_0304_0506_0708).unwrap(),
            r
        );
        // Seven members: 249 bytes.
        let seven =
            ValidatorSetRecord::from_ed25519(1, (1..=7).map(|b| [b; 32]).collect()).unwrap();
        assert_eq!(seven.encode().len(), 249);
    }

    /// An all-Ed25519 version 3 row is the version 2 row with `0x01` before
    /// each member and the version field set to 3: same keys, same order.
    #[test]
    fn an_all_ed25519_row_is_the_version_2_row_with_a_scheme_byte_per_member() {
        let keys = vec![[0x07; 32], [0x03; 32], [0x05; 32]];
        let v3 = ValidatorSetRecord::from_ed25519(9, keys.clone())
            .unwrap()
            .encode();
        let mut v2 = Vec::new();
        v2.extend_from_slice(b"SVSR");
        v2.extend_from_slice(&2u16.to_be_bytes());
        v2.extend_from_slice(&9u64.to_be_bytes());
        v2.extend_from_slice(&3u32.to_be_bytes());
        for k in &keys {
            v2.extend_from_slice(k);
        }
        let mut lifted = v2[..HEADER_LEN].to_vec();
        lifted[4..6].copy_from_slice(&3u16.to_be_bytes());
        for k in &keys {
            lifted.push(KEY_SCHEME_ED25519);
            lifted.extend_from_slice(k);
        }
        assert_eq!(v3, lifted);
        let back = ValidatorSetRecord::decode_for(&v3, 9).unwrap();
        assert_eq!(back.ed25519_members(), Some(keys));
    }

    #[test]
    fn a_row_read_under_another_key_is_refused() {
        let a = ValidatorSetRecord::new(7, vec![member(1)]).unwrap();
        assert_eq!(
            ValidatorSetRecord::decode_for(&a.encode(), 8),
            Err(ValidatorSetRecordError::KeyMismatch {
                expected: 8,
                found: 7
            })
        );
    }

    #[test]
    fn every_truncation_and_every_extension_is_refused() {
        let bytes = record().encode();
        let open = |b: &[u8]| ValidatorSetRecord::decode_for(b, 14_400);
        for cut in 0..bytes.len() {
            let err = open(&bytes[..cut]).unwrap_err();
            if cut < HEADER_LEN {
                assert_eq!(
                    err,
                    ValidatorSetRecordError::Truncated { len: cut },
                    "cut {cut}"
                );
            } else {
                assert!(
                    matches!(
                        err,
                        ValidatorSetRecordError::LengthMismatch { declared: 3, .. }
                    ),
                    "cut {cut}: {err}"
                );
            }
        }
        for extra in [1usize, 31, 32, 33, 34] {
            let mut long = bytes.clone();
            long.resize(long.len() + extra, 0x01);
            assert!(
                matches!(
                    open(&long),
                    Err(ValidatorSetRecordError::LengthMismatch { declared: 3, .. })
                ),
                "extra {extra}"
            );
        }
    }

    #[test]
    fn foreign_and_unknown_version_rows_are_refused() {
        let bytes = record().encode();
        let open = |b: &[u8]| ValidatorSetRecord::decode_for(b, 14_400);

        let mut magic = bytes.clone();
        magic[0] ^= 0xFF;
        assert_eq!(open(&magic), Err(ValidatorSetRecordError::BadMagic));

        for v in [0u16, 1, 2, 4, u16::MAX] {
            let mut version = bytes.clone();
            version[4..6].copy_from_slice(&v.to_be_bytes());
            assert_eq!(
                open(&version),
                Err(ValidatorSetRecordError::UnsupportedVersion { found: v })
            );
        }

        // The legacy epoch-keyed row format (bincode `ValidatorSet`) is never
        // read as a row.
        let legacy = bincode::serialize(&ValidatorSet::new(
            1,
            14_400,
            vec![sumchain_primitives::ValidatorSetEntry::new([1u8; 32], 1, 0)],
            [0u8; 32],
        ))
        .unwrap();
        assert!(open(&legacy).is_err());
    }

    /// Version 2 (raw 32-byte keys) is retired before first use: a
    /// well-formed version 2 row is refused by its version, never read with
    /// 33-byte members or as Ed25519 keys.
    #[test]
    fn a_version_2_row_is_refused_by_its_version() {
        let mut v2 = Vec::new();
        v2.extend_from_slice(b"SVSR");
        v2.extend_from_slice(&2u16.to_be_bytes());
        v2.extend_from_slice(&14_400u64.to_be_bytes());
        v2.extend_from_slice(&2u32.to_be_bytes());
        v2.extend_from_slice(&[1u8; 32]);
        v2.extend_from_slice(&[2u8; 32]);
        assert_eq!(
            ValidatorSetRecord::decode_for(&v2, 14_400),
            Err(ValidatorSetRecordError::UnsupportedVersion { found: 2 })
        );
    }

    #[test]
    fn the_superseded_side_record_is_refused_by_its_version() {
        // Version 1 framing: magic, version 1, height, block hash, epoch,
        // count, members. No release wrote it; this binary must not read it as
        // a state row.
        let mut v1 = Vec::new();
        v1.extend_from_slice(b"SVSR");
        v1.extend_from_slice(&1u16.to_be_bytes());
        v1.extend_from_slice(&14_400u64.to_be_bytes());
        v1.extend_from_slice(&[0xAA; 32]);
        v1.extend_from_slice(&1u64.to_be_bytes());
        v1.extend_from_slice(&1u32.to_be_bytes());
        v1.extend_from_slice(&[1u8; 32]);
        assert_eq!(
            ValidatorSetRecord::decode_for(&v1, 14_400),
            Err(ValidatorSetRecordError::UnsupportedVersion { found: 1 })
        );
    }

    #[test]
    fn a_count_that_disagrees_with_the_members_is_refused_without_allocating() {
        let bytes = record().encode();
        let open = |b: &[u8]| ValidatorSetRecord::decode_for(b, 14_400);
        for declared in [0u32, 2, 4, u32::MAX] {
            let mut lying = bytes.clone();
            lying[14..18].copy_from_slice(&declared.to_be_bytes());
            assert_eq!(
                open(&lying),
                Err(ValidatorSetRecordError::LengthMismatch {
                    declared,
                    actual: 3 * 33
                }),
                "declared {declared}"
            );
        }
    }

    /// Every scheme byte other than 1 is refused on decode, naming the
    /// member, whatever its key id; 0 included.
    #[test]
    fn an_unassigned_key_scheme_is_refused_naming_the_member() {
        let bytes = record().encode();
        for scheme in [0u8, 2, 3, 0x7F, 0xFF] {
            let mut other = bytes.clone();
            other[HEADER_LEN + MEMBER_LEN] = scheme; // member 1
            assert_eq!(
                ValidatorSetRecord::decode_for(&other, 14_400),
                Err(ValidatorSetRecordError::UnknownKeyScheme { index: 1, scheme }),
                "scheme {scheme}"
            );
        }
    }

    /// Typed key ids order by their 33-byte encoding: scheme, then key id.
    /// Within scheme 1 that is the public-key order.
    #[test]
    fn typed_key_ids_order_by_their_encoding() {
        let mut ids = vec![member(9), member(1), member(5)];
        ids.sort();
        assert_eq!(ids, vec![member(1), member(5), member(9)]);
        let mut raw = [[9u8; 32], [1u8; 32], [5u8; 32]];
        raw.sort();
        assert_eq!(
            ids.iter()
                .map(|i| i.ed25519_key().unwrap())
                .collect::<Vec<_>>(),
            raw.to_vec()
        );
        for (a, b) in [(member(1), member(2)), (member(0x80), member(0x81))] {
            assert_eq!(a.cmp(&b), a.to_bytes().cmp(&b.to_bytes()));
        }
        let id = member(0x42);
        assert_eq!(id.scheme(), KEY_SCHEME_ED25519);
        assert_eq!(id.key_id(), &[0x42; 32]);
        assert_eq!(id.to_bytes()[0], 1);
        assert_eq!(&id.to_bytes()[1..], &[0x42; 32]);
    }

    #[test]
    fn empty_or_duplicated_member_lists_are_refused_on_both_sides() {
        assert!(matches!(
            ValidatorSetRecord::new(1, vec![]),
            Err(ValidatorSetRecordError::InvalidMembers(
                ProposerSelectionError::EmptyValidatorSet
            ))
        ));
        assert!(matches!(
            ValidatorSetRecord::new(1, vec![member(1), member(2), member(1)]),
            Err(ValidatorSetRecordError::InvalidMembers(
                ProposerSelectionError::DuplicateValidator {
                    first: 0,
                    second: 2
                }
            ))
        ));
        // The same verdict, positions included, as protocol v1's own rule
        // over the keys.
        let keys = vec![[1u8; 32], [2u8; 32], [1u8; 32]];
        assert_eq!(
            ValidatorSetRecord::from_ed25519(1, keys.clone()).unwrap_err(),
            ValidatorSetRecordError::InvalidMembers(
                sumchain_primitives::proposer::check_validator_set(&keys).unwrap_err()
            )
        );

        // Hand-built bytes a constructor would never produce.
        let header = |count: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(&MAGIC);
            b.extend_from_slice(&VERSION.to_be_bytes());
            b.extend_from_slice(&5u64.to_be_bytes());
            b.extend_from_slice(&count.to_be_bytes());
            b
        };
        assert!(matches!(
            ValidatorSetRecord::decode_for(&header(0), 5),
            Err(ValidatorSetRecordError::InvalidMembers(
                ProposerSelectionError::EmptyValidatorSet
            ))
        ));
        let mut dup = header(2);
        dup.extend_from_slice(&member(4).to_bytes());
        dup.extend_from_slice(&member(4).to_bytes());
        assert!(matches!(
            ValidatorSetRecord::decode_for(&dup, 5),
            Err(ValidatorSetRecordError::InvalidMembers(
                ProposerSelectionError::DuplicateValidator { .. }
            ))
        ));
    }

    #[test]
    fn the_key_is_not_interpreted_by_this_codec() {
        // What the key means (an epoch, a height or anything else) is the
        // caller's. The codec takes no position: any key, including 0 and
        // u64::MAX, round-trips.
        for key in [0, 1, 14_399, 14_400, u64::MAX] {
            let r = ValidatorSetRecord::new(key, vec![member(1)]).unwrap();
            let back = ValidatorSetRecord::decode_for(&r.encode(), key).unwrap();
            assert_eq!(back.key(), key);
        }
    }
}
