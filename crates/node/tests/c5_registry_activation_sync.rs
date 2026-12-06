//! C5 registry ingress (#128, dormant): a block below the
//! registry gate A carrying a governance operation 8, delivered through the
//! block-sync codec (`SyncCodec`, `SyncResponse::Blocks`) into import, is
//! refused exactly as the same block delivered as gossip bytes
//! (`Block::from_bytes`) into the PoA import. Test-only A, set on the test's chain parameters.

use std::collections::HashMap;
use std::sync::Arc;

use futures::io::Cursor;
use libp2p_request_response::Codec;
use libp2p_swarm::StreamProtocol;
use sumchain_consensus::{ConsensusEngine, ConsensusQuery, PoAEngine};
use sumchain_crypto::{sign, KeyPair};
use sumchain_genesis::{ChainParams, Genesis};
use sumchain_p2p::sync::{SyncCodec, SyncResponse};
use sumchain_primitives::governance::{GovernanceOperation, GovernanceParams, GovernanceTxData};
use sumchain_primitives::{Block, BlockHeader, Hash, SignedTransaction, TransactionV2, TxPayload};
use sumchain_state::{Mempool, MempoolConfig, StateManager};
use sumchain_storage::{cf, Database};
use tempfile::TempDir;

const CHAIN_ID: u64 = 4242;
/// test-only registry gate A.
const A: u64 = 3;

fn node(g: &Genesis) -> (Arc<PoAEngine>, Arc<Database>, TempDir) {
    let dir = TempDir::new().unwrap();
    let db = Arc::new(Database::open_default(dir.path()).unwrap());
    let state = Arc::new(StateManager::new(db.clone(), CHAIN_ID));
    let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
    let engine = Arc::new(PoAEngine::new(db.clone(), state, mempool, g, None).unwrap());
    engine.init_genesis(g).unwrap();
    (engine, db, dir)
}

/// A block at height 1 (< A) on genesis, carrying one governance operation 8,
/// signed by its rightful proposer.
fn below_a_block(g: &Genesis, validator: &KeyPair, genesis: &Block) -> Block {
    let sender = KeyPair::from_bytes([0x5A; 32]);
    let tx = TransactionV2 {
        chain_id: CHAIN_ID,
        from: sender.address(),
        fee: 1,
        nonce: 0,
        payload: TxPayload::Governance(GovernanceTxData {
            operation: GovernanceOperation::RegistryRegister,
            data: vec![0xC5; 5],
        }),
    };
    let sig = sign(tx.signing_hash().as_bytes(), sender.private_key());
    let tx = SignedTransaction::new_v2(tx, *sig.as_bytes(), *sender.public_key().as_bytes());
    let mut b = Block::new(
        BlockHeader::new(
            genesis.hash(),
            1,
            genesis.header.timestamp + 1_000,
            Hash::ZERO,
            Hash::new([7u8; 32]),
            *validator.public_key().as_bytes(),
        ),
        vec![tx],
    );
    b.header.tx_root = b.compute_tx_root();
    // Round-robin: the proposer of height 1 is validator (1 mod n).
    let validators = g.validator_pubkeys().unwrap();
    assert_eq!(
        validators[(1 % validators.len() as u64) as usize],
        *validator.public_key().as_bytes()
    );
    let s = sign(b.header.signing_hash().as_bytes(), validator.private_key());
    b.header.set_signature(*s.as_bytes());
    b
}

/// Write `blocks` with the codec's own `write_response`, read them back with
/// `read_response`.
async fn through_sync_codec(blocks: Vec<Block>) -> Vec<Block> {
    let protocol = StreamProtocol::new("/sumchain/sync/test");
    let mut wire = Cursor::new(Vec::new());
    SyncCodec
        .write_response(&protocol, &mut wire, SyncResponse::Blocks(blocks))
        .await
        .unwrap();
    let mut read = Cursor::new(wire.into_inner());
    match SyncCodec.read_response(&protocol, &mut read).await.unwrap() {
        SyncResponse::Blocks(b) => b,
        other => panic!("not blocks: {other:?}"),
    }
}

#[tokio::test]
async fn a_synced_block_below_a_with_operation_8_is_refused_like_poa_import() {
    let validator = KeyPair::from_bytes([0x41; 32]);
    let params = ChainParams {
        registry_enabled_from_height: Some(A),
        ..ChainParams::with_v2_enabled()
    };
    let g = Genesis::new(
        CHAIN_ID,
        0,
        vec![validator.public_key().to_base58()],
        HashMap::from([(validator.address().to_base58(), 1_000_000u128)]),
        params,
    );

    // Through the sync codec into import.
    let (engine, db, _d1) = node(&g);
    let genesis = engine.get_block_by_height(0).unwrap();
    let block = below_a_block(&g, &validator, &genesis);
    let synced = through_sync_codec(vec![block.clone()]).await;
    assert_eq!(
        synced,
        vec![block.clone()],
        "the codec round-trips the block"
    );
    let sync_err = engine
        .import_block(synced[0].clone())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        sync_err.contains("registry operation below its activation height"),
        "{sync_err}"
    );
    assert_eq!(engine.current_height(), 0);
    assert!(db
        .get(cf::BLOCKS, block.hash().as_bytes())
        .unwrap()
        .is_none());

    // The same block as gossip bytes into the PoA import: the same refusal.
    let (engine2, _db2, _d2) = node(&g);
    let gossiped = Block::from_bytes(&block.to_bytes()).unwrap();
    let poa_err = engine2
        .import_block(gossiped)
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(sync_err, poa_err, "the sync path refuses it the same way");
    println!("C5-OBS sync: {sync_err:?}");
}

/// Gate A with the named registry values and a governance threshold.
fn valued(t_min: u64, window: u64, bps: u16) -> ChainParams {
    ChainParams {
        application_journal_enabled_from_height: Some(1),
        finality_depth: 1_000_000,
        governance_enabled_from_height: Some(0),
        governance: Some(GovernanceParams {
            validator_authority_threshold_bps: bps,
            quorum_bps: 2_000,
            pass_threshold_bps: 5_000,
            voting_period_blocks: 100,
            max_snapshot_holders: 16,
            proposal_bond: 0,
            treasury: None,
            min_koppa_for_eligibility: 0,
        }),
        registry_enabled_from_height: Some(A),
        registry_min_timelock_blocks: Some(t_min),
        registry_max_approval_window: Some(window),
        ..ChainParams::with_v2_enabled()
    }
}

/// (v) on the sync path: X, with one registry value changed, refuses the
/// synced block below A with exactly the honest node's error.
#[tokio::test]
async fn x_with_mismatched_values_refuses_the_synced_block_below_a_like_the_honest_node() {
    let validator = KeyPair::from_bytes([0x41; 32]);
    let g = |t_min: u64, window: u64, bps: u16| {
        Genesis::new(
            CHAIN_ID,
            0,
            vec![validator.public_key().to_base58()],
            HashMap::from([(validator.address().to_base58(), 1_000_000u128)]),
            valued(t_min, window, bps),
        )
    };
    let gh = g(2, 50, 6_667);
    let (honest, _dbh, _dh) = node(&gh);
    let genesis = honest.get_block_by_height(0).unwrap();
    let block = below_a_block(&gh, &validator, &genesis);
    let synced = through_sync_codec(vec![block.clone()]).await;
    assert_eq!(synced, vec![block.clone()]);
    let eh = honest
        .import_block(synced[0].clone())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        eh.contains("registry operation below its activation height"),
        "{eh}"
    );
    for (which, gx) in [
        ("T_min", g(3, 50, 6_667)),
        ("W", g(2, 51, 6_667)),
        ("threshold", g(2, 50, 7_000)),
    ] {
        let (x, xdb, _dx) = node(&gx);
        assert_eq!(
            x.get_block_by_height(0).unwrap().hash(),
            genesis.hash(),
            "{which}: one genesis block"
        );
        let ex = x
            .import_block(synced[0].clone())
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(ex, eh, "{which}: refused exactly as the honest node");
        assert_eq!(x.current_height(), 0);
        assert!(xdb
            .get(cf::BLOCKS, block.hash().as_bytes())
            .unwrap()
            .is_none());
        println!("C5-OBS sync below A {which}: {ex:?}");
    }
}
