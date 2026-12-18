//! The node's own vote context at a height, under D1 (E-a), adopted by the
//! owner on 2026-11-29 (decision ledger): votes and certificates bind to the
//! consensus-config commitment and the validator set in force at their height.
//! DORMANT: no production path builds a context or verifies anything with it.
//!
//! # The rule
//!
//! * **Below the first applied bootstrap manifest's activation height**, the
//!   effective commitment is `C_run`: the commitment of the configuration the
//!   binary builds from genesis, in the schema it writes. The caller supplies
//!   it; this crate computes no configuration.
//! * **From the first applied manifest's height**, it is that manifest's new
//!   configuration commitment. The manifest format is not adopted (B4; the
//!   next decision, D2), so this binary cannot apply or read a manifest. A
//!   height at or above a recorded first-manifest height is therefore refused,
//!   never verified against `C_run`.
//! * **The validator set** at every height below the first manifest is the
//!   static genesis set in declared order (G2-d: no dynamic membership before
//!   certified finality; ConsensusConfig field `0x0003 validators`). The
//!   caller checks that the configuration's membership rule is the static
//!   one before building a context.
//!
//! Both values are the node's own and never taken from the vote or the
//! certificate. The same context serves vote verification
//! ([`crate::vote::verify`]), certificate verification
//! ([`crate::certificate::verify_certificate`]) and the signer's proof checks
//! ([`crate::proofs::ConsensusProofs`]).
//!
//! # What is not here
//!
//! * The manifest path: no codec, digest or verifier (D2).
//! * Dynamic membership (#351, D5): the set is the genesis set or nothing.
//! * Any field id for the finality constants: their census rows are PENDING
//!   until #352 allocates them (D1, E-cover).

use thiserror::Error;

use crate::certificate::{decode_and_verify_certificate, CertificateError, VerifiedCertificate};
use crate::vote::{AuthenticatedValidatorSet, ValidatorSetError, VoteContext};
use crate::Digest;

/// What the node knows about applied bootstrap manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestHistory {
    /// No manifest has been applied: every height uses `C_run`. A binary
    /// without the manifest codec can be in no other state.
    NoneApplied,
    /// The first applied manifest activates at `height`. Heights from it on
    /// need that manifest's commitment, which this binary cannot read.
    FirstAppliedAt { height: u64 },
}

/// Which rule decides the commitment and the set at a height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeightRule {
    /// `C_run` and the static genesis set.
    Genesis,
    /// The manifest path. Refused: the manifest format is not adopted.
    ManifestPending { first_manifest_height: u64 },
}

/// The effective commitment and validator set at every height, per E-a.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeightScopedContext {
    c_run: Digest,
    genesis_set: AuthenticatedValidatorSet,
    manifests: ManifestHistory,
}

impl HeightScopedContext {
    /// A context from `C_run` and the genesis validator keys in declared
    /// order. The set's commitment is derived from the keys (VS-1, VS-4), and
    /// the keys are refused as [`AuthenticatedValidatorSet::from_keys`]
    /// refuses them: empty, over the u16 capacity, undecodable,
    /// non-canonical, small-order (V-6) or duplicate.
    pub fn new(
        c_run: Digest,
        genesis_keys: &[[u8; 32]],
        manifests: ManifestHistory,
    ) -> Result<HeightScopedContext, ValidatorSetError> {
        Ok(HeightScopedContext {
            c_run,
            genesis_set: AuthenticatedValidatorSet::from_keys(genesis_keys)?,
            manifests,
        })
    }

    /// `C_run`, the commitment below the first applied manifest.
    pub fn c_run(&self) -> &Digest {
        &self.c_run
    }

    /// The static genesis set, authenticated below the first applied
    /// manifest.
    pub fn genesis_set(&self) -> &AuthenticatedValidatorSet {
        &self.genesis_set
    }

    /// What this context knows about applied manifests.
    pub fn manifests(&self) -> ManifestHistory {
        self.manifests
    }

    /// The rule in force at `height`.
    pub fn rule_at(&self, height: u64) -> HeightRule {
        match self.manifests {
            ManifestHistory::FirstAppliedAt { height: first } if height >= first => {
                HeightRule::ManifestPending {
                    first_manifest_height: first,
                }
            }
            _ => HeightRule::Genesis,
        }
    }
}

impl VoteContext for HeightScopedContext {
    fn consensus_config_commitment(&self, height: u64) -> Option<Digest> {
        match self.rule_at(height) {
            HeightRule::Genesis => Some(self.c_run),
            HeightRule::ManifestPending { .. } => None,
        }
    }

    fn validator_set(&self, height: u64) -> Option<&AuthenticatedValidatorSet> {
        match self.rule_at(height) {
            HeightRule::Genesis => Some(&self.genesis_set),
            HeightRule::ManifestPending { .. } => None,
        }
    }
}

/// Why stored certificate bytes were refused at a height.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HeightScopedRefusal {
    #[error(
        "height {height} is at or above the first applied manifest's height \
         {first_manifest_height}: its commitment is the manifest's, and this binary cannot \
         read a manifest (the manifest format is not adopted)"
    )]
    ManifestPathPending {
        height: u64,
        first_manifest_height: u64,
    },
    #[error(transparent)]
    Certificate(#[from] CertificateError),
}

/// Verify certificate `bytes` committing (`height`, `block_id`) against
/// `context`. A height on the manifest path is refused before the bytes are
/// decoded; every other height is decoded and verified by
/// [`decode_and_verify_certificate`] against `C_run` and the genesis set.
pub fn verify_certificate_at(
    context: &HeightScopedContext,
    height: u64,
    block_id: &Digest,
    bytes: &[u8],
) -> Result<VerifiedCertificate, HeightScopedRefusal> {
    if let HeightRule::ManifestPending {
        first_manifest_height,
    } = context.rule_at(height)
    {
        return Err(HeightScopedRefusal::ManifestPathPending {
            height,
            first_manifest_height,
        });
    }
    Ok(decode_and_verify_certificate(
        bytes, height, block_id, context,
    )?)
}
