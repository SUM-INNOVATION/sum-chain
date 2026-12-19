//! `ConsensusUpgradeManifestV1` (G2 group A4, item B4): the manifest
//! specification frozen on 2026-12-19 (decision ledger), with signature
//! lengths derived from the authenticated configuration (B3 as amended the
//! same day). DORMANT: no node path decodes, verifies or applies a manifest.
//! `tests/dormant.rs` and `tests/manifest_dormant.rs` fail if one does.
//!
//! # Body: exactly 276 bytes, little-endian (A1 D0)
//!
//! | Offset | Width | Field | Rule |
//! |---|---|---|---|
//! | 0 | 7 | magic [`MANIFEST_MAGIC`] `CUPMv1\0` | exact; names the body format only, never a signature scheme |
//! | 7 | 2 | `schema` u16 | [`MANIFEST_SCHEMA`] = 1 |
//! | 9 | 8 | `chain_id` u64 | = the authenticating configuration's chain id |
//! | 17 | 32 | `genesis_block_hash` | = the configuration's genesis block hash |
//! | 49 | 8 | `sequence` u64 | ≥ 1; [`ManifestVerifierV1`] accepts only 1 (M4) |
//! | 57 | 32 | `previous_manifest_digest` | all zero exactly when `sequence` = 1 |
//! | 89 | 32 | `old_config_commitment` | ≠ new |
//! | 121 | 32 | `new_config_commitment` | ≠ old |
//! | 153 | 2 | `protocol_version` u16 | ≥ 2 |
//! | 155 | 8 | `checkpoint_height` u64 | < signing deadline |
//! | 163 | 32 | `checkpoint_block_hash` | ≠ 0 |
//! | 195 | 8 | `activation_height` u64 (H) | > signing deadline |
//! | 203 | 8 | `signing_deadline_height` u64 | H − deadline ≥ the injected notice |
//! | 211 | 32 | `validator_set_commitment` | = the authenticating set's commitment |
//! | 243 | 1 | `quorum_rule` u8 | [`QUORUM_RULE_HEADCOUNT`] = 1, q(n) = ⌊2n/3⌋ + 1 (M5) |
//! | 244 | 32 | `handler_digest` | [`handler_digest`] (M2) |
//!
//! * **Identity** ([`ManifestBodyV1::digest`]): `BLAKE3(D_MDIGEST ‖ body)`.
//!   Signatures and their scheme are outside it, so one body is one manifest
//!   whoever signs it and under whichever scheme.
//! * **Signed message (M1)** ([`ManifestBodyV1::signed_message`]):
//!   `D_MSIGN ‖ body`, 320 bytes, the same for every signer and every scheme.
//!   It carries the chain identity (offsets 9 and 17), the sequence (49) and
//!   the predecessor (57, and its configuration at 89).
//!
//! # Wire: `body ‖ k u16 ‖ k × (validator_index u16 ‖ signature[L])`
//!
//! Each entry's signature length `L` is the length of the scheme that the
//! authenticated configuration of the authenticating set assigns to that
//! entry's member (B3 item 3 as amended). A manifest is therefore
//! `278 + Σ (2 + L)` bytes, which is `278 + 66·k` under Ed25519. Entries are
//! read in order; a length is never inferred from the total, and without the
//! configuration nothing past offset 278 is parsed.
//!
//! # Schemes, from the configuration
//!
//! A [`ConfiguredSet`] (the authenticated configuration of a validator set)
//! assigns each member a scheme; a [`SchemeSet`] (the verifiers this binary
//! has) gives each scheme its signature length, whether it is PQ-capable (a
//! post-quantum scheme, or a hybrid that contains one), and its one pinned
//! verifier. Production knows exactly
//! one scheme, [`SignatureScheme::Ed25519Strict`] (E1), through
//! [`Ed25519Only`]. No post-quantum scheme, number, domain or field is
//! allocated: a configuration naming a scheme this binary cannot verify is
//! refused as unsupported before any entry is parsed.
//!
//! # Post-quantum (PQ) authorization
//!
//! * **PQ quorum**: while [`ConfiguredSet::pq_mandatory`] holds, only entries
//!   from PQ-capable members count toward q(n). Ed25519 entries are still
//!   verified but never counted, so an Ed25519-only quorum in a mixed set is
//!   refused.
//! * **Reachability** ([`check_configuration`]): a configuration with PQ
//!   authorization mandatory has at least q(n) PQ-capable members.
//! * **No weakening** ([`check_transition`]): a transition never clears the
//!   mandatory flag, never moves a PQ-capable member to a non-PQ scheme, and
//!   keeps the PQ quorum reachable.
//!
//! Every configuration in force names no scheme and no PQ flag, so every
//! member is Ed25519, nothing is mandatory, and these rules reduce to today's
//! headcount.
//!
//! # Not here
//!
//! The applied-history record, the halt framework, the handler, notice and
//! activation values, the bootstrap wiring (`bootstrap.rs` still verifies
//! caller-supplied digests) and every field id. Authenticating a later
//! sequence `s ≥ 2` by the set its predecessor established is the caller's
//! choice of [`ConfiguredSet`]; [`ManifestVerifierV1`] refuses `s ≥ 2` (M4).

use std::fmt::Debug;

use ed25519_dalek::VerifyingKey;
use thiserror::Error;

use crate::certificate::quorum;
use crate::encoding::{DecodeError, LeReader, LeWriter};
use crate::evidence::{
    ManifestFraming, ManifestIdentity, ManifestRefusal, ManifestVerifier, MANIFEST_FIXED_LEN,
    MANIFEST_SIGNER_COUNT_OFFSET,
};
use crate::vote::{verify_e1, AuthenticatedValidatorSet, ValidatorSetError, SIGNATURE_LEN};
use crate::Digest;

/// The manifest-identity domain, `SUMCHAIN/CONSENSUS-UPGRADE-MANIFEST/v1\0`
/// (39 bytes).
pub const D_MDIGEST: [u8; 39] = *b"SUMCHAIN/CONSENSUS-UPGRADE-MANIFEST/v1\0";
/// The signing domain (M1), `SUMCHAIN/CONSENSUS-UPGRADE-MANIFEST/SIGN/v1\0`
/// (44 bytes).
pub const D_MSIGN: [u8; 44] = *b"SUMCHAIN/CONSENSUS-UPGRADE-MANIFEST/SIGN/v1\0";
/// The handler-identity domain (M2), `SUMCHAIN/CONSENSUS-UPGRADE-HANDLER/v1\0`
/// (38 bytes).
pub const D_HANDLER: [u8; 38] = *b"SUMCHAIN/CONSENSUS-UPGRADE-HANDLER/v1\0";
/// The manifest magic, `CUPMv1\0` (7 bytes). It names the body format only.
pub const MANIFEST_MAGIC: [u8; 7] = *b"CUPMv1\0";
/// The only accepted body `schema`.
pub const MANIFEST_SCHEMA: u16 = 1;
/// The only accepted `quorum_rule`: headcount, q(n) = ⌊2n/3⌋ + 1 (M5).
pub const QUORUM_RULE_HEADCOUNT: u8 = 1;
/// The body length.
pub const BODY_LEN: usize = 276;
/// The signed message length, `D_MSIGN ‖ body`.
pub const SIGNED_MESSAGE_LEN: usize = D_MSIGN.len() + BODY_LEN;
/// The longest handler name (M2).
pub const MAX_HANDLER_NAME_LEN: usize = 64;

const _: () = assert!(
    SIGNED_MESSAGE_LEN == 320
        && MANIFEST_SIGNER_COUNT_OFFSET == BODY_LEN
        && MANIFEST_FIXED_LEN == BODY_LEN + 2
);

/// Why a handler name was refused (M2): 1–64 bytes of `[a-z0-9-]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HandlerNameError {
    #[error("the handler name is empty")]
    Empty,
    #[error("the handler name is {0} bytes; at most 64")]
    TooLong(usize),
    #[error("handler name byte {0:#04x} is not in [a-z0-9-]")]
    BadByte(u8),
}

/// The handler identity (M2): `BLAKE3(D_HANDLER ‖ name_len u8 ‖ name ‖
/// handler_version u16 LE)`, with a name of 1–64 bytes of `[a-z0-9-]`.
pub fn handler_digest(name: &[u8], handler_version: u16) -> Result<Digest, HandlerNameError> {
    if name.is_empty() {
        return Err(HandlerNameError::Empty);
    }
    if name.len() > MAX_HANDLER_NAME_LEN {
        return Err(HandlerNameError::TooLong(name.len()));
    }
    if let Some(&b) = name
        .iter()
        .find(|&&b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    {
        return Err(HandlerNameError::BadByte(b));
    }
    let len = u8::try_from(name.len()).expect("checked above");
    let mut hasher = blake3::Hasher::new();
    hasher.update(&D_HANDLER);
    hasher.update(&[len]);
    hasher.update(name);
    hasher.update(&handler_version.to_le_bytes());
    Ok(*hasher.finalize().as_bytes())
}

/// Why a manifest body (or the fixed part of a manifest) was refused, before
/// any configuration is consulted. Nothing is recorded on any refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ManifestDecodeError {
    /// Too short for the field being read.
    #[error(transparent)]
    Framing(#[from] DecodeError),
    #[error("the magic is not CUPMv1\\0")]
    Magic,
    #[error("schema {0} is not 1")]
    Schema(u16),
    #[error("quorum rule {0} is not 1 (headcount)")]
    QuorumRule(u8),
    #[error("sequence 0")]
    SequenceZero,
    #[error("the previous-manifest digest must be all zero exactly when the sequence is 1")]
    PreviousDigest,
    #[error("the new configuration commitment equals the old")]
    UnchangedCommitment,
    #[error("protocol version {0} is below 2")]
    ProtocolVersion(u16),
    #[error("the checkpoint block hash is all zero")]
    ZeroCheckpointHash,
    #[error("checkpoint < signing deadline < activation height does not hold")]
    HeightOrder,
    #[error("activation height − signing deadline is below the notice")]
    Notice,
}

/// The 276-byte manifest body. A value may break the body rules (tests build
/// such values to check refusals); [`ManifestBodyV1::decode`] never returns
/// one, and [`ManifestBodyV1::check`] reports the first broken rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ManifestBodyV1 {
    pub chain_id: u64,
    pub genesis_block_hash: Digest,
    pub sequence: u64,
    pub previous_manifest_digest: Digest,
    pub old_config_commitment: Digest,
    pub new_config_commitment: Digest,
    pub protocol_version: u16,
    pub checkpoint_height: u64,
    pub checkpoint_block_hash: Digest,
    pub activation_height: u64,
    pub signing_deadline_height: u64,
    pub validator_set_commitment: Digest,
    pub handler_digest: Digest,
}

impl ManifestBodyV1 {
    /// The 276 body bytes. The magic, schema and quorum rule are the only
    /// accepted values, written here and checked on decode.
    pub fn encode(&self) -> [u8; BODY_LEN] {
        let mut w = LeWriter::new();
        w.bytes(&MANIFEST_MAGIC)
            .u16(MANIFEST_SCHEMA)
            .u64(self.chain_id)
            .bytes(&self.genesis_block_hash)
            .u64(self.sequence)
            .bytes(&self.previous_manifest_digest)
            .bytes(&self.old_config_commitment)
            .bytes(&self.new_config_commitment)
            .u16(self.protocol_version)
            .u64(self.checkpoint_height)
            .bytes(&self.checkpoint_block_hash)
            .u64(self.activation_height)
            .u64(self.signing_deadline_height)
            .bytes(&self.validator_set_commitment)
            .u8(QUORUM_RULE_HEADCOUNT)
            .bytes(&self.handler_digest);
        w.into_bytes()
            .try_into()
            .expect("the body layout is 276 bytes")
    }

    /// Strict decode of exactly 276 body bytes, then [`ManifestBodyV1::check`]
    /// with `notice_blocks` (the notice value is unratified, so the caller
    /// supplies it).
    pub fn decode(bytes: &[u8], notice_blocks: u64) -> Result<ManifestBodyV1, ManifestDecodeError> {
        let mut r = LeReader::new(bytes);
        let magic = r.array::<7>()?;
        let schema = r.u16()?;
        let body = ManifestBodyV1 {
            chain_id: r.u64()?,
            genesis_block_hash: r.array()?,
            sequence: r.u64()?,
            previous_manifest_digest: r.array()?,
            old_config_commitment: r.array()?,
            new_config_commitment: r.array()?,
            protocol_version: r.u16()?,
            checkpoint_height: r.u64()?,
            checkpoint_block_hash: r.array()?,
            activation_height: r.u64()?,
            signing_deadline_height: r.u64()?,
            validator_set_commitment: r.array()?,
            handler_digest: [0; 32],
        };
        let quorum_rule = r.u8()?;
        let handler_digest = r.array()?;
        r.finish()?;
        if magic != MANIFEST_MAGIC {
            return Err(ManifestDecodeError::Magic);
        }
        if schema != MANIFEST_SCHEMA {
            return Err(ManifestDecodeError::Schema(schema));
        }
        if quorum_rule != QUORUM_RULE_HEADCOUNT {
            return Err(ManifestDecodeError::QuorumRule(quorum_rule));
        }
        let body = ManifestBodyV1 {
            handler_digest,
            ..body
        };
        body.check(notice_blocks)?;
        Ok(body)
    }

    /// The body rules, in the frozen order (after magic, schema and quorum
    /// rule, which only [`ManifestBodyV1::decode`] can see).
    pub fn check(&self, notice_blocks: u64) -> Result<(), ManifestDecodeError> {
        if self.sequence == 0 {
            return Err(ManifestDecodeError::SequenceZero);
        }
        if (self.sequence == 1) != (self.previous_manifest_digest == [0; 32]) {
            return Err(ManifestDecodeError::PreviousDigest);
        }
        if self.old_config_commitment == self.new_config_commitment {
            return Err(ManifestDecodeError::UnchangedCommitment);
        }
        if self.protocol_version < 2 {
            return Err(ManifestDecodeError::ProtocolVersion(self.protocol_version));
        }
        if self.checkpoint_block_hash == [0; 32] {
            return Err(ManifestDecodeError::ZeroCheckpointHash);
        }
        if !(self.checkpoint_height < self.signing_deadline_height
            && self.signing_deadline_height < self.activation_height)
        {
            return Err(ManifestDecodeError::HeightOrder);
        }
        if self.activation_height - self.signing_deadline_height < notice_blocks {
            return Err(ManifestDecodeError::Notice);
        }
        Ok(())
    }

    /// The manifest identity, `BLAKE3(D_MDIGEST ‖ body)`: independent of every
    /// signature and of the scheme.
    pub fn digest(&self) -> Digest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&D_MDIGEST);
        hasher.update(&self.encode());
        *hasher.finalize().as_bytes()
    }

    /// The 320-byte message every signer signs under every scheme (M1):
    /// `D_MSIGN ‖ body`.
    pub fn signed_message(&self) -> [u8; SIGNED_MESSAGE_LEN] {
        let mut out = [0u8; SIGNED_MESSAGE_LEN];
        out[..D_MSIGN.len()].copy_from_slice(&D_MSIGN);
        out[D_MSIGN.len()..].copy_from_slice(&self.encode());
        out
    }
}

/// The signature schemes this binary can verify. One verifier per
/// scheme, pinned; a failure is never retried under another scheme or
/// implementation.
pub trait SchemeSet {
    type Scheme: Copy + Eq + Debug;
    /// The scheme's signature length, or `None` when this binary has no
    /// verifier for it (unsupported).
    fn signature_len(&self, scheme: Self::Scheme) -> Option<usize>;
    /// Whether the scheme is post-quantum capable: a post-quantum scheme, or a
    /// hybrid that contains one.
    fn pq_capable(&self, scheme: Self::Scheme) -> bool;
    /// The one verifier for `scheme` over `message`.
    fn verify(&self, scheme: Self::Scheme, key: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

/// The authenticated configuration of a validator set: the chain identity it
/// is for, its commitment, its members in order with their keys and schemes,
/// and whether PQ authorization is mandatory. Every value comes from the
/// authenticated configuration, never from a manifest's bytes.
pub trait ConfiguredSet {
    type Scheme: Copy + Eq + Debug;
    fn chain_id(&self) -> u64;
    fn genesis_block_hash(&self) -> Digest;
    fn validator_set_commitment(&self) -> Digest;
    /// n: the number of members.
    fn member_count(&self) -> u16;
    /// Member `index`'s key, `None` at or above n.
    fn member_key(&self, index: u16) -> Option<&[u8]>;
    /// Member `index`'s scheme, `None` at or above n.
    fn member_scheme(&self, index: u16) -> Option<Self::Scheme>;
    /// The configuration's PQ-authorization flag; false when absent.
    fn pq_mandatory(&self) -> bool;
}

/// The one signature scheme this binary knows. No other scheme is allocated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureScheme {
    /// Ed25519, RFC 8032 pure, verified under E1 (`verify_strict`), 64-byte
    /// signatures, 32-byte keys.
    Ed25519Strict,
}

/// The production [`SchemeSet`]: Ed25519 under E1 only. Not PQ-capable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ed25519Only;

impl SchemeSet for Ed25519Only {
    type Scheme = SignatureScheme;
    fn signature_len(&self, scheme: SignatureScheme) -> Option<usize> {
        match scheme {
            SignatureScheme::Ed25519Strict => Some(SIGNATURE_LEN),
        }
    }
    fn pq_capable(&self, scheme: SignatureScheme) -> bool {
        match scheme {
            SignatureScheme::Ed25519Strict => false,
        }
    }
    fn verify(
        &self,
        scheme: SignatureScheme,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        match scheme {
            SignatureScheme::Ed25519Strict => {
                let (Ok(key), Ok(signature)) = (
                    <&[u8; 32]>::try_from(key),
                    <&[u8; SIGNATURE_LEN]>::try_from(signature),
                ) else {
                    return false;
                };
                VerifyingKey::from_bytes(key).is_ok_and(|key| verify_e1(&key, message, signature))
            }
        }
    }
}

/// The authenticating configuration of sequence 1 (M4): the genesis set in
/// declared order, committed under `D_VALSET/v1`, every member Ed25519 under
/// E1, PQ authorization not mandatory (no configuration in force names a
/// scheme or a PQ flag).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisConfiguredSet {
    chain_id: u64,
    genesis_block_hash: Digest,
    set: AuthenticatedValidatorSet,
}

impl GenesisConfiguredSet {
    /// The genesis set for `chain_id` and `genesis_block_hash`.
    pub fn new(chain_id: u64, genesis_block_hash: Digest, set: AuthenticatedValidatorSet) -> Self {
        GenesisConfiguredSet {
            chain_id,
            genesis_block_hash,
            set,
        }
    }

    /// The genesis set from its keys in declared order, its commitment derived
    /// (VS-1, VS-4) and every construction rule applied (VS-3, V-6).
    pub fn from_keys(
        chain_id: u64,
        genesis_block_hash: Digest,
        keys: &[[u8; 32]],
    ) -> Result<Self, ValidatorSetError> {
        Ok(Self::new(
            chain_id,
            genesis_block_hash,
            AuthenticatedValidatorSet::from_keys(keys)?,
        ))
    }
}

impl ConfiguredSet for GenesisConfiguredSet {
    type Scheme = SignatureScheme;
    fn chain_id(&self) -> u64 {
        self.chain_id
    }
    fn genesis_block_hash(&self) -> Digest {
        self.genesis_block_hash
    }
    fn validator_set_commitment(&self) -> Digest {
        *self.set.commitment()
    }
    fn member_count(&self) -> u16 {
        self.set.len()
    }
    fn member_key(&self, index: u16) -> Option<&[u8]> {
        self.set.key(index).map(|key| key.as_bytes().as_slice())
    }
    fn member_scheme(&self, index: u16) -> Option<SignatureScheme> {
        (index < self.set.len()).then_some(SignatureScheme::Ed25519Strict)
    }
    fn pq_mandatory(&self) -> bool {
        false
    }
}

/// The framing a configuration gives a manifest's signer entries (B3 as
/// amended): each member's scheme length.
pub struct ConfiguredFraming<'a, C, S> {
    pub config: &'a C,
    pub schemes: &'a S,
}

impl<C, S> ManifestFraming for ConfiguredFraming<'_, C, S>
where
    C: ConfiguredSet,
    S: SchemeSet<Scheme = C::Scheme>,
{
    fn signature_len(&self, index: u16) -> Option<usize> {
        self.schemes
            .signature_len(self.config.member_scheme(index)?)
    }
}

/// One signer entry: a member index and its signature, whose length is its
/// member's configured scheme length.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignerEntry {
    pub index: u16,
    pub signature: Vec<u8>,
}

/// A decoded manifest: a body and its signer entries in ascending index order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusUpgradeManifestV1 {
    body: ManifestBodyV1,
    signers: Vec<SignerEntry>,
}

impl ConsensusUpgradeManifestV1 {
    /// A manifest from its parts, unchecked ([`decode`] and [`authenticate`]
    /// check).
    pub fn new(body: ManifestBodyV1, signers: Vec<SignerEntry>) -> Self {
        ConsensusUpgradeManifestV1 { body, signers }
    }
    pub fn body(&self) -> &ManifestBodyV1 {
        &self.body
    }
    pub fn signers(&self) -> &[SignerEntry] {
        &self.signers
    }
    /// The manifest identity: the body's digest.
    pub fn digest(&self) -> Digest {
        self.body.digest()
    }
    /// `body ‖ k u16 ‖ k × (index u16 ‖ signature)`, the exact inverse of
    /// [`decode`] for every manifest it accepts.
    pub fn encode(&self) -> Vec<u8> {
        let k = u16::try_from(self.signers.len()).expect("at most 65,535 signer entries");
        let mut w = LeWriter::new();
        w.bytes(&self.body.encode()).u16(k);
        for entry in &self.signers {
            w.u16(entry.index).bytes(&entry.signature);
        }
        w.into_bytes()
    }
}

/// The length of a manifest whose signers are `indices` under `config`
/// (B3 as amended): `278 + Σ (2 + L)`, or `None` if an index is not a member
/// or its scheme is unsupported.
pub fn manifest_wire_len<C, S>(indices: &[u16], config: &C, schemes: &S) -> Option<usize>
where
    C: ConfiguredSet,
    S: SchemeSet<Scheme = C::Scheme>,
{
    indices.iter().try_fold(MANIFEST_FIXED_LEN, |len, &index| {
        len.checked_add(2)?
            .checked_add(schemes.signature_len(config.member_scheme(index)?)?)
    })
}

/// Why a manifest was refused. Nothing is recorded on any refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ManifestError {
    #[error(transparent)]
    Decode(#[from] ManifestDecodeError),
    #[error("sequence {0} is not authenticated by this verifier (genesis authenticates sequence 1 only)")]
    SequenceNotAuthenticated(u64),
    #[error("the manifest is for another chain id")]
    WrongChain,
    #[error("the manifest is for another genesis block")]
    WrongGenesis,
    #[error("signed for a validator set other than the authenticating one")]
    ValidatorSetMismatch,
    #[error("member {index}'s configured scheme has no verifier in this binary")]
    UnsupportedScheme { index: u16 },
    #[error("no signer entries")]
    NoSigners,
    #[error("signer index {index} is not a member")]
    IndexOutOfRange { index: u16 },
    #[error("signer indices must be strictly ascending")]
    IndicesNotAscending,
    #[error("{counted} counted signatures; {needed} needed")]
    NoQuorum { counted: u16, needed: u16 },
    #[error("the signature of member {index} does not verify")]
    BadSignature { index: u16 },
}

/// Steps 1–11 of the frozen order: the fixed part of a manifest (at least 278
/// bytes) and its body rules. Returns the body; nothing past offset 278 is
/// read.
pub fn decode_body(bytes: &[u8], notice_blocks: u64) -> Result<ManifestBodyV1, ManifestError> {
    if bytes.len() < MANIFEST_FIXED_LEN {
        return Err(ManifestDecodeError::Framing(DecodeError::Truncated {
            needed: MANIFEST_FIXED_LEN,
            remaining: bytes.len(),
        })
        .into());
    }
    Ok(ManifestBodyV1::decode(&bytes[..BODY_LEN], notice_blocks)?)
}

/// Steps 13–18 for a body already decoded from `bytes`: the configuration's
/// chain identity and set, every member's scheme supported, then the signer
/// entries read one by one at their configured lengths, and the end of input.
/// `config` must be the authenticating configuration of the body's sequence
/// (genesis for 1, else the set applied manifest `s − 1` established); the
/// caller resolves it and never guesses.
pub fn decode_signers<C, S>(
    bytes: &[u8],
    body: ManifestBodyV1,
    config: &C,
    schemes: &S,
) -> Result<ConsensusUpgradeManifestV1, ManifestError>
where
    C: ConfiguredSet,
    S: SchemeSet<Scheme = C::Scheme>,
{
    if body.chain_id != config.chain_id() {
        return Err(ManifestError::WrongChain);
    }
    if body.genesis_block_hash != config.genesis_block_hash() {
        return Err(ManifestError::WrongGenesis);
    }
    if body.validator_set_commitment != config.validator_set_commitment() {
        return Err(ManifestError::ValidatorSetMismatch);
    }
    let n = config.member_count();
    for index in 0..n {
        let supported = config
            .member_scheme(index)
            .and_then(|scheme| schemes.signature_len(scheme))
            .is_some();
        if !supported {
            return Err(ManifestError::UnsupportedScheme { index });
        }
    }
    let mut r = LeReader::new(bytes.get(BODY_LEN..).unwrap_or_default());
    let k = r.u16().map_err(ManifestDecodeError::from)?;
    if k == 0 {
        return Err(ManifestError::NoSigners);
    }
    let mut signers = Vec::with_capacity(usize::from(k.min(n)));
    let mut previous: Option<u16> = None;
    for _ in 0..k {
        let index = r.u16().map_err(ManifestDecodeError::from)?;
        if previous.is_some_and(|p| index <= p) {
            return Err(ManifestError::IndicesNotAscending);
        }
        if index >= n {
            return Err(ManifestError::IndexOutOfRange { index });
        }
        previous = Some(index);
        let len = config
            .member_scheme(index)
            .and_then(|scheme| schemes.signature_len(scheme))
            .ok_or(ManifestError::UnsupportedScheme { index })?;
        let signature = r.bytes(len).map_err(ManifestDecodeError::from)?.to_vec();
        signers.push(SignerEntry { index, signature });
    }
    r.finish().map_err(ManifestDecodeError::from)?;
    Ok(ConsensusUpgradeManifestV1 { body, signers })
}

/// Steps 1–18: [`decode_body`], then [`decode_signers`] under `config`.
pub fn decode<C, S>(
    bytes: &[u8],
    notice_blocks: u64,
    config: &C,
    schemes: &S,
) -> Result<ConsensusUpgradeManifestV1, ManifestError>
where
    C: ConfiguredSet,
    S: SchemeSet<Scheme = C::Scheme>,
{
    let body = decode_body(bytes, notice_blocks)?;
    decode_signers(bytes, body, config, schemes)
}

/// A manifest that decoded and authenticated against its configuration.
/// Only [`authenticate`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedManifest {
    manifest: ConsensusUpgradeManifestV1,
    digest: Digest,
}

impl VerifiedManifest {
    pub fn manifest(&self) -> &ConsensusUpgradeManifestV1 {
        &self.manifest
    }
    pub fn digest(&self) -> Digest {
        self.digest
    }
    pub fn sequence(&self) -> u64 {
        self.manifest.body.sequence
    }
}

/// Steps 19–20: the quorum, then every signature. While PQ authorization is
/// mandatory, only entries from PQ-capable members count. Every entry must
/// verify under its member's configured scheme with that scheme's one
/// verifier; any failure refuses the whole manifest (no trimming, no
/// fallback). `manifest` must come from [`decode`] under the same `config`.
pub fn authenticate<C, S>(
    manifest: &ConsensusUpgradeManifestV1,
    config: &C,
    schemes: &S,
) -> Result<VerifiedManifest, ManifestError>
where
    C: ConfiguredSet,
    S: SchemeSet<Scheme = C::Scheme>,
{
    let n = config.member_count();
    let mandatory = config.pq_mandatory();
    let mut counted: u16 = 0;
    for entry in &manifest.signers {
        let scheme = config
            .member_scheme(entry.index)
            .ok_or(ManifestError::IndexOutOfRange { index: entry.index })?;
        if !mandatory || schemes.pq_capable(scheme) {
            counted += 1;
        }
    }
    let needed = quorum(n);
    if counted < needed {
        return Err(ManifestError::NoQuorum { counted, needed });
    }
    let message = manifest.body.signed_message();
    for entry in &manifest.signers {
        let index = entry.index;
        let (Some(scheme), Some(key)) = (config.member_scheme(index), config.member_key(index))
        else {
            return Err(ManifestError::IndexOutOfRange { index });
        };
        if schemes.signature_len(scheme) != Some(entry.signature.len())
            || !schemes.verify(scheme, key, &message, &entry.signature)
        {
            return Err(ManifestError::BadSignature { index });
        }
    }
    Ok(VerifiedManifest {
        digest: manifest.digest(),
        manifest: manifest.clone(),
    })
}

/// [`decode`] then [`authenticate`].
pub fn decode_and_authenticate<C, S>(
    bytes: &[u8],
    notice_blocks: u64,
    config: &C,
    schemes: &S,
) -> Result<VerifiedManifest, ManifestError>
where
    C: ConfiguredSet,
    S: SchemeSet<Scheme = C::Scheme>,
{
    let manifest = decode(bytes, notice_blocks, config, schemes)?;
    authenticate(&manifest, config, schemes)
}

/// Why a configuration, or a transition between configurations, breaks the PQ
/// authorization rules (decision ledger, 2026-12-19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TransitionRefusal {
    #[error("member {index}'s configured scheme has no verifier in this binary")]
    UnsupportedScheme { index: u16 },
    #[error("PQ authorization is mandatory but only {pq_capable} members are PQ-capable; {needed} needed")]
    PqQuorumUnreachable { pq_capable: u16, needed: u16 },
    #[error("the transition clears mandatory PQ authorization")]
    MandatoryCleared,
    #[error("member {index} moves from a PQ-capable scheme to one that is not")]
    MemberDowngraded { index: u16 },
}

/// Reachability: a configuration with PQ authorization mandatory has at least q(n)
/// PQ-capable members, so a PQ quorum stays reachable. Every member's scheme
/// must be supported.
pub fn check_configuration<C, S>(config: &C, schemes: &S) -> Result<(), TransitionRefusal>
where
    C: ConfiguredSet,
    S: SchemeSet<Scheme = C::Scheme>,
{
    let n = config.member_count();
    let mut pq_capable: u16 = 0;
    for index in 0..n {
        let scheme = config
            .member_scheme(index)
            .filter(|&scheme| schemes.signature_len(scheme).is_some())
            .ok_or(TransitionRefusal::UnsupportedScheme { index })?;
        if schemes.pq_capable(scheme) {
            pq_capable += 1;
        }
    }
    let needed = quorum(n);
    if config.pq_mandatory() && pq_capable < needed {
        return Err(TransitionRefusal::PqQuorumUnreachable { pq_capable, needed });
    }
    Ok(())
}

/// No weakening, for a manifest authenticated by `authenticating` that
/// governs `governed`: mandatory PQ authorization never turns off; a member
/// present in both whose scheme is PQ-capable stays PQ-capable (a hybrid may
/// become the pure post-quantum scheme, and the reverse); and the governed
/// configuration keeps a PQ quorum reachable. Members are matched by index,
/// as membership is static (G2-d). A binary refuses to accept a transition
/// that fails.
pub fn check_transition<A, G, S>(
    authenticating: &A,
    governed: &G,
    schemes: &S,
) -> Result<(), TransitionRefusal>
where
    A: ConfiguredSet,
    G: ConfiguredSet<Scheme = A::Scheme>,
    S: SchemeSet<Scheme = A::Scheme>,
{
    if authenticating.pq_mandatory() && !governed.pq_mandatory() {
        return Err(TransitionRefusal::MandatoryCleared);
    }
    let shared = authenticating.member_count().min(governed.member_count());
    for index in 0..shared {
        let (Some(before), Some(after)) = (
            authenticating.member_scheme(index),
            governed.member_scheme(index),
        ) else {
            return Err(TransitionRefusal::UnsupportedScheme { index });
        };
        if schemes.pq_capable(before) && !schemes.pq_capable(after) {
            return Err(TransitionRefusal::MemberDowngraded { index });
        }
    }
    check_configuration(governed, schemes)
}

/// The dormant v1 manifest verifier: sequence 1 only (M4), authenticated by
/// the genesis set, Ed25519 under E1, with an injected notice. Implements the
/// evidence module's [`ManifestVerifier`] for the upgrade-conflict record.
#[derive(Debug, Clone)]
pub struct ManifestVerifierV1<'a> {
    pub genesis: &'a GenesisConfiguredSet,
    pub notice_blocks: u64,
}

impl ManifestVerifierV1<'_> {
    /// Decode and authenticate `bytes` as a sequence-1 manifest.
    pub fn verify_manifest(&self, bytes: &[u8]) -> Result<VerifiedManifest, ManifestError> {
        let body = decode_body(bytes, self.notice_blocks)?;
        if body.sequence != 1 {
            return Err(ManifestError::SequenceNotAuthenticated(body.sequence));
        }
        let manifest = decode_signers(bytes, body, self.genesis, &Ed25519Only)?;
        authenticate(&manifest, self.genesis, &Ed25519Only)
    }
}

impl ManifestVerifier for ManifestVerifierV1<'_> {
    fn verify(&self, manifest: &[u8]) -> Result<ManifestIdentity, ManifestRefusal> {
        self.verify_manifest(manifest)
            .map(|verified| ManifestIdentity {
                sequence: verified.sequence(),
                digest: verified.digest(),
            })
            .map_err(|refusal| ManifestRefusal(refusal.to_string()))
    }
}
