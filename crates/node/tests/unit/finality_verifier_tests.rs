//! The production certificate verifier (`crate::finality_verifier`, #350 item
//! 1, D1 E-a): `C_run` is this genesis's running configuration, the set is its
//! declared validators, and certificates go through the real storage seam and
//! start-up recovery (`recover_v1`). The audit the node runs still refuses
//! every certificate: the verifier is dormant.
//!
//! A unit-test module, included by `#[path]` from `finality_verifier.rs`
//! because the node is a binary crate. Every key is a test-only key from a
//! seed; every block is synthetic.

use std::collections::HashMap;

use sumchain_consensus::consensus_config::build;
use sumchain_crypto::KeyPair;
use sumchain_finality_foundations::certificate::{CertificateEntry, FinalityCertificateV1};
use sumchain_finality_foundations::context::{HeightRule, ManifestHistory};
use sumchain_finality_foundations::encoding::Round;
use sumchain_finality_foundations::vote::{
    validator_set_commitment, FinalityVoteV1, VoteContext, VoteType,
};
use sumchain_finality_foundations::Digest;
use sumchain_genesis::{ChainParams, Genesis};
use sumchain_primitives::{Block, BlockHeader, BlockHeight, Hash};
use sumchain_storage::candidate::{
    BlockJournals, CandidateExecution, ExecutedCandidate, ExecutionSubject, JournalRecord,
};
use sumchain_storage::certified::{
    CertificateRefusal, CertificateVerifier, CertifiedError, CertifiedStore, FinalizedPointer,
    Recovery,
};
use sumchain_storage::certified_guard::audit_at_start;
use sumchain_storage::certified_meta::{certificate_key, recover_v1, MetaLayoutV1, RecoverV1Error};
use sumchain_storage::db::{cf, Database};
use tempfile::TempDir;

use super::ProductionCertificateVerifier;

/// `n` test keys from seeds `[40 + first + i; 32]`.
fn keys_from(first: u8, n: u8) -> Vec<KeyPair> {
    (0..n)
        .map(|i| KeyPair::from_bytes([40 + first + i; 32]))
        .collect()
}

fn validators(n: u8) -> Vec<KeyPair> {
    keys_from(1, n)
}

fn genesis_of(chain_id: u64, keys: &[KeyPair]) -> Genesis {
    Genesis::new(
        chain_id,
        1_734_624_000_000,
        keys.iter().map(|k| k.public_key().to_base58()).collect(),
        HashMap::from([(keys[0].address().to_base58(), 1_000_000u128)]),
        ChainParams::default(),
    )
}

fn c_run(genesis: &Genesis) -> Digest {
    *build(genesis).expect("builds").commitment().as_bytes()
}

fn public(keys: &[KeyPair]) -> Vec<[u8; 32]> {
    keys.iter().map(|k| *k.public_key().as_bytes()).collect()
}

/// A certificate for (`height`, `block`) under `commitment`, naming the set of
/// `set`, with PRECOMMITs signed by `signers` at `indices`.
fn certificate(
    commitment: Digest,
    height: u64,
    block: &Hash,
    set: &[KeyPair],
    signers: &[KeyPair],
    indices: &[u16],
) -> Vec<u8> {
    let valset = validator_set_commitment(&public(set)).expect("a valid set");
    let block_id = *block.as_bytes();
    let entries = indices
        .iter()
        .map(|&i| {
            let precommit = FinalityVoteV1 {
                consensus_config_commitment: commitment,
                height,
                block_id,
                round: Round::ZERO,
                vote_type: VoteType::Precommit,
                validator_set_commitment: valset,
                validator_index: i,
            };
            CertificateEntry {
                validator_index: i,
                signature: sumchain_crypto::sign(
                    &precommit.preimage(),
                    signers[usize::from(i)].private_key(),
                )
                .to_bytes(),
            }
        })
        .collect();
    FinalityCertificateV1 {
        consensus_config_commitment: commitment,
        height,
        block_id,
        round: Round::ZERO,
        validator_set_commitment: valset,
        entries,
    }
    .encode()
    .expect("encodes")
}

// ── chain fixtures (as in crates/storage/tests/certified_meta_v1.rs) ────────

fn root_for(height: BlockHeight, tag: u64) -> Hash {
    Hash::hash(&[height.to_be_bytes(), tag.to_be_bytes()].concat())
}

fn child(parent: &Block, tag: u64) -> Block {
    let height = parent.height() + 1;
    Block::new(
        BlockHeader::new(
            parent.hash(),
            height,
            1_000 + height * 10 + tag,
            Hash::ZERO,
            root_for(height, tag),
            [7u8; 32],
        ),
        Vec::new(),
    )
}

fn executed<'d>(db: &'d Database, block: &Block) -> ExecutedCandidate<'d> {
    let mut cand = CandidateExecution::new(db, 1 << 20);
    cand.view()
        .put(
            cf::STATE,
            format!("test-acct:{}", block.height()).as_bytes(),
            &block.hash().as_bytes()[..],
        )
        .unwrap();
    cand.finish_execution(
        ExecutionSubject::of(block).unwrap(),
        block.header.state_root,
        Vec::new(),
        BlockJournals {
            account: JournalRecord::NothingToUndo,
            contract: JournalRecord::NothingToUndo,
            compute_pool: JournalRecord::NothingToUndo,
            beacon: JournalRecord::NothingToUndo,
        },
    )
}

/// A database holding a synthetic genesis block, published by the ordinary
/// path, and its child, not yet published.
fn chain(dir: &TempDir) -> (Database, Block) {
    let db = Database::open_default(dir.path()).expect("open");
    let g = Block::new(
        BlockHeader::new(Hash::ZERO, 0, 1_000, Hash::ZERO, root_for(0, 0), [7u8; 32]),
        Vec::new(),
    );
    executed(&db, &g)
        .accept_produced(&g)
        .unwrap()
        .publish()
        .unwrap();
    let b = child(&g, 0);
    (db, b)
}

/// The seam takes its verifier by value.
struct Seam<'a>(&'a ProductionCertificateVerifier);

impl CertificateVerifier for Seam<'_> {
    fn verify(
        &self,
        height: BlockHeight,
        block_hash: &Hash,
        certificate: &[u8],
    ) -> Result<(), CertificateRefusal> {
        self.0.verify(height, block_hash, certificate)
    }
}

fn commit(
    db: &Database,
    verifier: &ProductionCertificateVerifier,
    block: &Block,
    certificate: &[u8],
) -> Result<FinalizedPointer, CertifiedError> {
    let accepted = executed(db, block).accept_imported(block).unwrap();
    CertifiedStore::new(db, MetaLayoutV1, Seam(verifier)).commit(accepted, certificate)
}

// ═════════════════════════════════════════════════════════════════════════════

#[test]
fn c_run_is_the_running_configuration_and_the_set_is_the_declared_validators() {
    let keys = validators(2);
    let genesis = genesis_of(7, &keys);
    let verifier = ProductionCertificateVerifier::for_genesis(&genesis).expect("builds");
    let ctx = verifier.context();
    assert_eq!(ctx.c_run(), &c_run(&genesis));
    assert_eq!(ctx.manifests(), ManifestHistory::NoneApplied);
    assert_eq!(
        ctx.genesis_set().commitment(),
        &validator_set_commitment(&genesis.validator_pubkeys().unwrap()).unwrap()
    );
    for height in [0, 1, u64::MAX] {
        assert_eq!(ctx.rule_at(height), HeightRule::Genesis);
        assert_eq!(
            ctx.consensus_config_commitment(height),
            Some(c_run(&genesis))
        );
    }
    // Another chain id is another running configuration.
    assert_ne!(c_run(&genesis_of(8, &keys)), c_run(&genesis));
}

#[test]
fn the_genesis_sets_certificate_commits_and_recovers_through_the_seam() {
    let dir = TempDir::new().unwrap();
    let (db, block) = chain(&dir);
    let keys = validators(2);
    let genesis = genesis_of(7, &keys);
    let verifier = ProductionCertificateVerifier::for_genesis(&genesis).unwrap();
    let cert = certificate(c_run(&genesis), 1, &block.hash(), &keys, &keys, &[0, 1]);
    let pointer = commit(&db, &verifier, &block, &cert).expect("a valid certificate commits");
    assert_eq!((pointer.height, pointer.hash), (1, block.hash()));
    match recover_v1(&db, &verifier).expect("recovery re-verifies it") {
        Recovery::Finalized(p) => assert_eq!((p.height, p.hash), (1, block.hash())),
        other => panic!("expected the certified block, got {other:?}"),
    }
    // Dormant: the audit the node runs has no verifier and refuses it.
    assert!(audit_at_start(&db).is_err());
}

#[test]
fn recovery_refuses_one_flipped_byte_of_the_stored_certificate() {
    let dir = TempDir::new().unwrap();
    let (db, block) = chain(&dir);
    let keys = validators(2);
    let genesis = genesis_of(7, &keys);
    let verifier = ProductionCertificateVerifier::for_genesis(&genesis).unwrap();
    let cert = certificate(c_run(&genesis), 1, &block.hash(), &keys, &keys, &[0, 1]);
    commit(&db, &verifier, &block, &cert).unwrap();
    let mut flipped = cert.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    db.put(cf::META, &certificate_key(1, &block.hash()), &flipped)
        .unwrap();
    // Recovery reports a stored certificate that no longer verifies as a
    // corrupt record, carrying the verifier's refusal.
    match recover_v1(&db, &verifier) {
        Err(RecoverV1Error::Seam(CertifiedError::Corrupt(why))) => {
            assert!(why.starts_with("stored certificate: "), "{why}");
            assert!(why.contains("at height 1 does not verify"), "{why}");
            assert!(why.contains("does not verify under E1"), "{why}");
        }
        other => panic!("expected the stored certificate to be refused, got {other:?}"),
    }
}

#[test]
fn certificates_of_another_commitment_set_quorum_or_height_are_refused_and_nothing_is_written() {
    let keys = validators(4);
    let genesis = genesis_of(7, &keys);
    let verifier = ProductionCertificateVerifier::for_genesis(&genesis).unwrap();
    let other = keys_from(5, 4);
    let other_chain = c_run(&genesis_of(8, &keys));
    let mine = c_run(&genesis);
    let cases: Vec<(&str, Box<dyn Fn(&Hash) -> Vec<u8> + '_>, &str)> = vec![
        (
            "another chain's running configuration",
            Box::new(|h| certificate(other_chain, 1, h, &keys, &keys, &[0, 1, 2])),
            "consensus-config commitment",
        ),
        (
            "another validator set",
            Box::new(|h| certificate(mine, 1, h, &other, &other, &[0, 1, 2])),
            "validator-set commitment",
        ),
        (
            "keys outside the genesis set",
            Box::new(|h| certificate(mine, 1, h, &keys, &other, &[0, 1, 2])),
            "does not verify under E1",
        ),
        (
            "fewer signers than the quorum",
            Box::new(|h| certificate(mine, 1, h, &keys, &keys, &[0, 3])),
            "below the quorum",
        ),
        (
            "another height",
            Box::new(|h| certificate(mine, 2, h, &keys, &keys, &[0, 1, 2])),
            "names height 2",
        ),
    ];
    for (what, make, why) in cases {
        let dir = TempDir::new().unwrap();
        let (db, block) = chain(&dir);
        let refused = commit(&db, &verifier, &block, &make(&block.hash()));
        match refused {
            Err(CertifiedError::CertificateRefused { reason, .. }) => {
                assert!(reason.0.contains(why), "{what}: {}", reason.0)
            }
            other => panic!("{what}: expected a refused certificate, got {other:?}"),
        }
        assert!(
            db.get(cf::META, &certificate_key(1, &block.hash()))
                .unwrap()
                .is_none(),
            "{what}: a refused certificate was written"
        );
        assert!(matches!(
            recover_v1(&db, &verifier),
            Ok(Recovery::NeverCertified)
        ));
    }
}

#[test]
fn the_adapter_refuses_directly_with_the_block_and_height() {
    let keys = validators(1);
    let genesis = genesis_of(7, &keys);
    let verifier = ProductionCertificateVerifier::for_genesis(&genesis).unwrap();
    let block = Hash::hash(b"block");
    let cert = certificate(c_run(&genesis), 3, &block, &keys, &keys, &[0]);
    // n = 1: one signer is the quorum.
    verifier.verify(3, &block, &cert).expect("verifies");
    let refusal = verifier
        .verify(3, &Hash::hash(b"another block"), &cert)
        .unwrap_err();
    assert!(refusal.0.contains("at height 3"), "{}", refusal.0);
    assert!(verifier.verify(3, &block, &cert[1..]).is_err());
}

#[test]
fn a_genesis_whose_validators_repeat_has_no_verifier() {
    let k = validators(1).remove(0);
    let again = KeyPair::from_bytes(*k.private_key().as_bytes());
    let genesis = genesis_of(7, &[k, again]);
    assert!(ProductionCertificateVerifier::for_genesis(&genesis).is_err());
}
