//! The height-scoped vote context (`context`, D1 E-a, adopted 2026-11-29):
//! below the first applied manifest's height a vote or certificate verifies
//! only against `C_run` and the static genesis set; from that height the
//! manifest path is refused, because no manifest format is adopted.
//!
//! Every key is a test-only key from a seed `[i; 32]`, and `C_run` here is a
//! synthetic digest: the node computes the real one (`build(genesis)`), and
//! its adapter's tests check that.

use ed25519_dalek::{Signer, SigningKey};
use sumchain_finality_foundations::certificate::{
    quorum, CertificateEntry, CertificateError, CertificateVerifyError, FinalityCertificateV1,
    SignerSetError,
};
use sumchain_finality_foundations::context::{
    verify_certificate_at, HeightRule, HeightScopedContext, HeightScopedRefusal, ManifestHistory,
};
use sumchain_finality_foundations::encoding::Round;
use sumchain_finality_foundations::vote::{
    self, validator_set_commitment, FinalityVoteV1, SignedFinalityVoteV1, ValidatorSetError,
    VoteContext, VoteType, VoteVerifyError,
};
use sumchain_finality_foundations::Digest;

const C_RUN: Digest = [0xc5; 32];
const OTHER_COMMITMENT: Digest = [0xc6; 32];
const BLOCK: Digest = [0xb1; 32];
/// The first applied manifest's height in the tests that record one.
const H_M: u64 = 1_000;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// Signing keys of the genesis set of `n`: seeds 1..=n.
fn genesis_keys(n: u8) -> Vec<SigningKey> {
    (1..=n).map(key).collect()
}

/// Signing keys of another set of `n`: seeds 101..=100+n.
fn other_keys(n: u8) -> Vec<SigningKey> {
    (101..=100 + n).map(key).collect()
}

fn public(keys: &[SigningKey]) -> Vec<[u8; 32]> {
    keys.iter().map(|k| k.verifying_key().to_bytes()).collect()
}

fn context(n: u8, manifests: ManifestHistory) -> HeightScopedContext {
    HeightScopedContext::new(C_RUN, &public(&genesis_keys(n)), manifests)
        .expect("a valid genesis set")
}

/// A certificate for (`height`, [`BLOCK`]) under `commitment`, naming the set
/// of `set_keys`, with PRECOMMITs signed by `signing[i]` for each index.
fn certificate(
    commitment: Digest,
    height: u64,
    set_keys: &[SigningKey],
    signing: &[SigningKey],
    indices: &[u16],
) -> FinalityCertificateV1 {
    let valset = validator_set_commitment(&public(set_keys)).expect("a valid set");
    let entries = indices
        .iter()
        .map(|&i| {
            let precommit = FinalityVoteV1 {
                consensus_config_commitment: commitment,
                height,
                block_id: BLOCK,
                round: Round::ZERO,
                vote_type: VoteType::Precommit,
                validator_set_commitment: valset,
                validator_index: i,
            };
            CertificateEntry {
                validator_index: i,
                signature: signing[usize::from(i)]
                    .sign(&precommit.preimage())
                    .to_bytes(),
            }
        })
        .collect();
    FinalityCertificateV1 {
        consensus_config_commitment: commitment,
        height,
        block_id: BLOCK,
        round: Round::ZERO,
        validator_set_commitment: valset,
        entries,
    }
}

/// The genesis set's own certificate under `C_run` at `height`, all signers.
fn genesis_certificate(n: u8, height: u64) -> Vec<u8> {
    let keys = genesis_keys(n);
    let indices: Vec<u16> = (0..u16::from(n)).collect();
    certificate(C_RUN, height, &keys, &keys, &indices)
        .encode()
        .expect("encodes")
}

fn verify_error(ctx: &HeightScopedContext, height: u64, bytes: &[u8]) -> CertificateVerifyError {
    match verify_certificate_at(ctx, height, &BLOCK, bytes) {
        Err(HeightScopedRefusal::Certificate(CertificateError::Verify(e))) => e,
        other => panic!("expected a verification refusal, got {other:?}"),
    }
}

// ── accepted ────────────────────────────────────────────────────────────────

#[test]
fn the_genesis_sets_certificate_under_c_run_verifies() {
    for manifests in [
        ManifestHistory::NoneApplied,
        ManifestHistory::FirstAppliedAt { height: H_M },
    ] {
        let ctx = context(2, manifests);
        for height in [0, 1, 7, H_M - 1] {
            let verified =
                verify_certificate_at(&ctx, height, &BLOCK, &genesis_certificate(2, height))
                    .unwrap_or_else(|e| panic!("{manifests:?} at {height}: {e}"));
            assert_eq!(verified.signers().indices(), &[0, 1]);
            assert_eq!(verified.signers().validator_count(), 2);
        }
    }
}

#[test]
fn exactly_a_quorum_of_the_genesis_set_verifies() {
    // n = 4: q = 3.
    assert_eq!(quorum(4), 3);
    let keys = genesis_keys(4);
    let ctx = context(4, ManifestHistory::NoneApplied);
    let bytes = certificate(C_RUN, 9, &keys, &keys, &[0, 1, 3])
        .encode()
        .unwrap();
    let verified = verify_certificate_at(&ctx, 9, &BLOCK, &bytes).expect("a quorum verifies");
    assert_eq!(verified.signers().indices(), &[0, 1, 3]);
}

// ── refused: commitment, set, signatures, height ────────────────────────────

#[test]
fn a_certificate_under_another_commitment_is_refused() {
    let keys = genesis_keys(2);
    let ctx = context(2, ManifestHistory::NoneApplied);
    let bytes = certificate(OTHER_COMMITMENT, 5, &keys, &keys, &[0, 1])
        .encode()
        .unwrap();
    assert_eq!(
        verify_error(&ctx, 5, &bytes),
        CertificateVerifyError::ConfigCommitmentMismatch
    );
}

#[test]
fn a_certificate_from_another_validator_set_is_refused() {
    let other = other_keys(2);
    let ctx = context(2, ManifestHistory::NoneApplied);
    // Another set's own, correctly signed certificate.
    let bytes = certificate(C_RUN, 5, &other, &other, &[0, 1])
        .encode()
        .unwrap();
    assert_eq!(
        verify_error(&ctx, 5, &bytes),
        CertificateVerifyError::ValidatorSetCommitmentMismatch
    );
    // The genesis set's commitment, signed by keys outside it.
    let bytes = certificate(C_RUN, 5, &genesis_keys(2), &other, &[0, 1])
        .encode()
        .unwrap();
    assert_eq!(
        verify_error(&ctx, 5, &bytes),
        CertificateVerifyError::Signature { index: 0 }
    );
}

#[test]
fn fewer_signers_than_the_quorum_are_refused() {
    let keys = genesis_keys(4);
    let ctx = context(4, ManifestHistory::NoneApplied);
    let bytes = certificate(C_RUN, 5, &keys, &keys, &[0, 2])
        .encode()
        .unwrap();
    assert_eq!(
        verify_error(&ctx, 5, &bytes),
        CertificateVerifyError::Signers(SignerSetError::BelowQuorum {
            k: 2,
            quorum: 3,
            n: 4
        })
    );
    // n = 2 needs both.
    let keys = genesis_keys(2);
    let ctx = context(2, ManifestHistory::NoneApplied);
    let bytes = certificate(C_RUN, 5, &keys, &keys, &[1]).encode().unwrap();
    assert!(matches!(
        verify_error(&ctx, 5, &bytes),
        CertificateVerifyError::Signers(SignerSetError::BelowQuorum {
            k: 1,
            quorum: 2,
            n: 2
        })
    ));
}

#[test]
fn a_certificate_for_another_height_or_block_is_refused() {
    let ctx = context(2, ManifestHistory::NoneApplied);
    let bytes = genesis_certificate(2, 5);
    assert_eq!(
        verify_error(&ctx, 6, &bytes),
        CertificateVerifyError::HeightMismatch {
            named: 5,
            committed: 6
        }
    );
    assert_eq!(
        verify_certificate_at(&ctx, 5, &[0xb2; 32], &bytes),
        Err(HeightScopedRefusal::Certificate(CertificateError::Verify(
            CertificateVerifyError::BlockMismatch
        )))
    );
}

#[test]
fn every_single_byte_flip_is_refused() {
    let ctx = context(2, ManifestHistory::NoneApplied);
    let bytes = genesis_certificate(2, 5);
    verify_certificate_at(&ctx, 5, &BLOCK, &bytes).expect("the original verifies");
    for i in 0..bytes.len() {
        let mut flipped = bytes.clone();
        flipped[i] ^= 0x01;
        assert!(
            verify_certificate_at(&ctx, 5, &BLOCK, &flipped).is_err(),
            "a flip at byte {i} verified"
        );
    }
}

// ── the C_run rule and the manifest path ────────────────────────────────────

#[test]
fn c_run_and_the_genesis_set_decide_every_height_below_the_first_manifest() {
    let none = context(2, ManifestHistory::NoneApplied);
    for height in [0, 1, H_M, u64::MAX] {
        assert_eq!(none.rule_at(height), HeightRule::Genesis);
        assert_eq!(none.consensus_config_commitment(height), Some(C_RUN));
        assert_eq!(
            none.validator_set(height).map(|s| *s.commitment()),
            Some(validator_set_commitment(&public(&genesis_keys(2))).unwrap())
        );
    }
    let recorded = context(2, ManifestHistory::FirstAppliedAt { height: H_M });
    assert_eq!(recorded.rule_at(H_M - 1), HeightRule::Genesis);
    assert_eq!(recorded.consensus_config_commitment(H_M - 1), Some(C_RUN));
    assert!(recorded.validator_set(H_M - 1).is_some());
    for height in [H_M, H_M + 1, u64::MAX] {
        assert_eq!(
            recorded.rule_at(height),
            HeightRule::ManifestPending {
                first_manifest_height: H_M
            }
        );
        assert_eq!(recorded.consensus_config_commitment(height), None);
        assert!(recorded.validator_set(height).is_none());
    }
    // A manifest at height 0 leaves no height to C_run.
    let at_zero = context(2, ManifestHistory::FirstAppliedAt { height: 0 });
    assert!(matches!(
        at_zero.rule_at(0),
        HeightRule::ManifestPending { .. }
    ));
}

#[test]
fn the_manifest_path_is_refused_even_for_a_c_run_certificate() {
    let ctx = context(2, ManifestHistory::FirstAppliedAt { height: H_M });
    for height in [H_M, H_M + 1] {
        // Correctly signed by the genesis set under C_run: still refused,
        // because from H_M the commitment is the manifest's.
        assert_eq!(
            verify_certificate_at(&ctx, height, &BLOCK, &genesis_certificate(2, height)),
            Err(HeightScopedRefusal::ManifestPathPending {
                height,
                first_manifest_height: H_M
            })
        );
    }
    // Refused before the bytes are decoded.
    assert!(matches!(
        verify_certificate_at(&ctx, H_M, &BLOCK, b"not a certificate"),
        Err(HeightScopedRefusal::ManifestPathPending { .. })
    ));
    // Below H_M the same bytes are decoded and refused as bytes.
    assert!(matches!(
        verify_certificate_at(&ctx, H_M - 1, &BLOCK, b"not a certificate"),
        Err(HeightScopedRefusal::Certificate(CertificateError::Decode(
            _
        )))
    ));
}

// ── votes use the same context ──────────────────────────────────────────────

fn signed_vote(commitment: Digest, height: u64, vote_type: VoteType) -> SignedFinalityVoteV1 {
    let keys = genesis_keys(2);
    let v = FinalityVoteV1 {
        consensus_config_commitment: commitment,
        height,
        block_id: BLOCK,
        round: Round::ZERO,
        vote_type,
        validator_set_commitment: validator_set_commitment(&public(&keys)).unwrap(),
        validator_index: 1,
    };
    SignedFinalityVoteV1 {
        vote: v,
        signature: keys[1].sign(&v.preimage()).to_bytes(),
    }
}

#[test]
fn votes_bind_to_the_same_height_scoped_commitment() {
    let ctx = context(2, ManifestHistory::FirstAppliedAt { height: H_M });
    for vote_type in [VoteType::Prevote, VoteType::Precommit] {
        vote::verify(&signed_vote(C_RUN, 3, vote_type), &ctx).expect("C_run below H_M");
        assert_eq!(
            vote::verify(&signed_vote(OTHER_COMMITMENT, 3, vote_type), &ctx),
            Err(VoteVerifyError::ConfigCommitmentMismatch)
        );
        assert_eq!(
            vote::verify(&signed_vote(C_RUN, H_M, vote_type), &ctx),
            Err(VoteVerifyError::NoConfigCommitment { height: H_M })
        );
    }
}

// ── the genesis set's construction rules ────────────────────────────────────

#[test]
fn the_genesis_set_is_refused_as_any_authenticated_set_is() {
    assert_eq!(
        HeightScopedContext::new(C_RUN, &[], ManifestHistory::NoneApplied),
        Err(ValidatorSetError::Empty)
    );
    let k = public(&genesis_keys(1))[0];
    assert_eq!(
        HeightScopedContext::new(C_RUN, &[k, k], ManifestHistory::NoneApplied),
        Err(ValidatorSetError::Duplicate {
            first: 0,
            second: 1
        })
    );
    // The identity point is of small order (V-6).
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert_eq!(
        HeightScopedContext::new(C_RUN, &[identity], ManifestHistory::NoneApplied),
        Err(ValidatorSetError::SmallOrder { index: 0 })
    );
    let ctx = context(3, ManifestHistory::NoneApplied);
    assert_eq!(ctx.c_run(), &C_RUN);
    assert_eq!(ctx.genesis_set().len(), 3);
    assert_eq!(ctx.manifests(), ManifestHistory::NoneApplied);
}
