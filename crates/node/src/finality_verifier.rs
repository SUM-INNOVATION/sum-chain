//! The production finality-certificate verifier (#350 item 1, the verifier
//! half): D1 (E-a), adopted by the owner on 2026-11-29 (decision ledger).
//!
//! [`ProductionCertificateVerifier`] is the storage seam's
//! `CertificateVerifier` over the finality foundations' height-scoped
//! context: a stored certificate verifies only if it commits exactly the
//! (height, block) being checked, binds `C_run` and the static genesis set at
//! that height, and carries a quorum of valid PRECOMMIT signatures from that
//! set (E1).
//!
//! * `C_run` is the commitment of [`build`] of this node's genesis, in the
//!   schema the binary writes: the running configuration, never the one
//!   recorded in a database. The handshake digest (B2) binds it together
//!   with the protocol digest, so a peer running a different configuration
//!   declares a different handshake digest and is refused at connect. The
//!   converse does not hold: a peer that shares this `C_run` can still be
//!   refused for a different protocol digest.
//! * The validator set is ConsensusConfig field `0x0003 validators` in
//!   declared order. It is accepted only while field `0x0015` is the static
//!   genesis membership rule (G2-d).
//! * No manifest can be applied by this binary (the manifest format is not
//!   adopted, D2), so its history is [`ManifestHistory::NoneApplied`].
//!
//! DORMANT. No node path builds this verifier: the start-up audit
//! (`sumchain_storage::certified_guard::audit_at_start`) still runs with a
//! verifier that refuses every certificate, and no path imports, syncs or
//! transports a certificate. Replacing that verifier in the audit is a
//! separate, reviewed wiring change. `crates/finality-foundations/tests/
//! dormant.rs` fails if any production source file other than this one
//! names this module, except `main.rs`'s `mod finality_verifier;`
//! declaration, and it limits this module to the foundations' `context`.

use sumchain_consensus::consensus_config::fields::MEMBERSHIP_STATIC_GENESIS;
use sumchain_consensus::consensus_config::{build, Value};
use sumchain_finality_foundations::context::{
    verify_certificate_at, HeightScopedContext, ManifestHistory,
};
use sumchain_genesis::Genesis;
use sumchain_primitives::{BlockHeight, Hash};
use sumchain_storage::certified::{CertificateRefusal, CertificateVerifier};

/// ConsensusConfig field `0x0003 validators`.
const VALIDATORS_FIELD: u16 = 0x0003;
/// ConsensusConfig field `0x0015` membership rule.
const MEMBERSHIP_RULE_FIELD: u16 = 0x0015;

/// The certificate verifier for this node's genesis under D1.
#[cfg_attr(not(test), allow(dead_code))] // dormant: no node path verifies a certificate
pub struct ProductionCertificateVerifier {
    context: HeightScopedContext,
}

impl ProductionCertificateVerifier {
    /// The verifier for `genesis`. Refused when the running configuration
    /// cannot be built (the inputs on which node start already fails), when
    /// its membership rule is not the static genesis rule, and when the
    /// genesis validator keys break a construction rule of an authenticated
    /// set (empty, duplicate, undecodable, non-canonical or small-order).
    #[cfg_attr(not(test), allow(dead_code))] // dormant: no node path verifies a certificate
    pub fn for_genesis(genesis: &Genesis) -> Result<Self, String> {
        let running =
            build(genesis).map_err(|e| format!("building the running configuration: {e}"))?;
        match running.get(MEMBERSHIP_RULE_FIELD) {
            Some(Value::U8(MEMBERSHIP_STATIC_GENESIS)) => {}
            other => {
                return Err(format!(
                    "the membership rule (field 0x0015) is {other:?}, not the static genesis \
                     rule: the validator set at a height is not the genesis set"
                ))
            }
        }
        let keys = match running.get(VALIDATORS_FIELD) {
            Some(Value::List(items)) => items
                .iter()
                .map(|k| <[u8; 32]>::try_from(k.as_slice()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "a validator key (field 0x0003) is not 32 bytes".to_string())?,
            other => return Err(format!("the validators field (0x0003) is {other:?}")),
        };
        let context = HeightScopedContext::new(
            *running.commitment().as_bytes(),
            &keys,
            ManifestHistory::NoneApplied,
        )
        .map_err(|e| format!("the genesis validator set: {e}"))?;
        Ok(Self { context })
    }

    /// The height-scoped context the verifier checks against.
    #[cfg_attr(not(test), allow(dead_code))] // dormant: no node path verifies a certificate
    pub fn context(&self) -> &HeightScopedContext {
        &self.context
    }
}

impl CertificateVerifier for ProductionCertificateVerifier {
    fn verify(
        &self,
        height: BlockHeight,
        block_hash: &Hash,
        certificate: &[u8],
    ) -> Result<(), CertificateRefusal> {
        verify_certificate_at(&self.context, height, block_hash.as_bytes(), certificate)
            .map(drop)
            .map_err(|e| {
                CertificateRefusal(format!(
                    "the certificate stored for block {block_hash} at height {height} does not \
                     verify: {e}"
                ))
            })
    }
}

#[cfg(test)]
#[path = "../tests/unit/finality_verifier_tests.rs"]
mod tests;
