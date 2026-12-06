//! C5 registry ingress (#128, dormant): operations 8 and 9 are on the wire.
//! `send_raw_transaction` decodes a governance transaction naming operation 8
//! or 9, and the mempool refuses it at admission: this server's mempool has no
//! registry admission context, like every node's today, and without one both
//! operations are refused at every height (fail-closed). The mempool stays
//! empty. An index past 9 is still refused at decode.

use std::collections::HashMap;
use std::sync::Arc;

use sumchain_consensus::PoAEngine;
use sumchain_crypto::KeyPair;
use sumchain_genesis::{ChainParams, Genesis};
use sumchain_primitives::governance::{GovernanceOperation, GovernanceTxData};
use sumchain_primitives::{SignedTransaction, TransactionV2, TxPayload};
use sumchain_rpc::api::SumChainApiServer;
use sumchain_rpc::server::RpcServer;
use sumchain_state::{Mempool, MempoolConfig, StateManager};
use sumchain_storage::Database;
use tempfile::TempDir;
use tokio::sync::mpsc;

const DATA: [u8; 5] = [0xC5; 5];

fn server() -> (RpcServer, Arc<Mempool>, TempDir) {
    let dir = TempDir::new().unwrap();
    let db = Arc::new(Database::open_default(dir.path()).unwrap());
    let state = Arc::new(StateManager::new(db.clone(), 1));
    let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
    let validator = KeyPair::generate();
    let genesis = Genesis::new(
        1,
        0,
        vec![validator.public_key().to_base58()],
        HashMap::from([(validator.address().to_base58(), 1u128)]),
        ChainParams::with_v2_enabled(),
    );
    let engine = Arc::new(
        PoAEngine::new(db.clone(), state.clone(), mempool.clone(), &genesis, Some(validator))
            .unwrap(),
    );
    let (tx_sender, _rx) = mpsc::channel(8);
    let srv = RpcServer::new(db, state, mempool.clone(), engine, tx_sender, Arc::new(|| 0usize));
    (srv, mempool, dir)
}

/// A signed governance transaction naming `operation`, as hex.
fn raw(operation: GovernanceOperation) -> String {
    let kp = KeyPair::from_bytes([0x5A; 32]);
    let tx = TransactionV2 {
        chain_id: 1,
        from: kp.address(),
        fee: 1,
        nonce: 0,
        payload: TxPayload::Governance(GovernanceTxData {
            operation,
            data: DATA.to_vec(),
        }),
    };
    let sig = sumchain_crypto::sign(tx.signing_hash().as_bytes(), kp.private_key());
    SignedTransaction::new_v2(tx, *sig.as_bytes(), *kp.public_key().as_bytes()).to_hex()
}

/// [`raw`] for operation 7 with the operation index re-encoded as `op`.
fn raw_with_op(op: u32) -> String {
    let bytes = hex::decode(raw(GovernanceOperation::CastEquityVote)).unwrap();
    let marker: Vec<u8> = [
        &23u32.to_le_bytes()[..],
        &7u32.to_le_bytes(),
        &(DATA.len() as u64).to_le_bytes(),
        &DATA,
    ]
    .concat();
    let at: Vec<usize> = bytes
        .windows(marker.len())
        .enumerate()
        .filter(|(_, w)| *w == marker.as_slice())
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at.len(), 1);
    let mut out = bytes;
    out[at[0] + 4..at[0] + 8].copy_from_slice(&op.to_le_bytes());
    hex::encode(out)
}

const ADMISSION: &str = "registry operation refused at admission: the next block is below \
     the registry activation height";

#[tokio::test]
async fn send_raw_transaction_decodes_operations_8_and_9_and_admission_refuses_them() {
    let (srv, mempool, _dir) = server();
    for operation in [
        GovernanceOperation::RegistryRegister,
        GovernanceOperation::RegistryDisable,
    ] {
        let raw = raw(operation);
        assert!(SignedTransaction::from_hex(&raw).is_ok(), "{operation:?} decodes");
        let err = srv.send_raw_transaction(raw).await.unwrap_err();
        assert_eq!(err.code(), -32002, "{operation:?}");
        assert_eq!(
            err.message(),
            format!("Block validation failed: {ADMISSION}"),
            "{operation:?}"
        );
        assert!(mempool.is_empty(), "{operation:?} reached the mempool");
    }
}

#[tokio::test]
async fn send_raw_transaction_refuses_an_index_past_9_at_decode() {
    let (srv, mempool, _dir) = server();
    for op in [10u32, 11] {
        let err = srv.send_raw_transaction(raw_with_op(op)).await.unwrap_err();
        let expected = format!("invalid value: integer `{op}`, expected variant index 0 <= i < 10");
        assert_eq!(err.code(), -32602, "op {op}: invalid params");
        assert!(
            err.message().contains("Invalid transaction") && err.message().contains(&expected),
            "op {op}: {}",
            err.message()
        );
        assert!(mempool.is_empty(), "op {op} reached the mempool");
    }
}
