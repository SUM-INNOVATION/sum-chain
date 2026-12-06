//! C5 registry ingress (#128, dormant): RPC submission of a
//! governance operation 8 or 9 under the C5 activation height rule.
//! `send_raw_transaction` decodes, then calls `Mempool::add`, whose registry
//! admission refuses while `head + 1 < A` (a test-only A, set on the test's chain parameters).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use sumchain_consensus::PoAEngine;
use sumchain_crypto::KeyPair;
use sumchain_genesis::{ChainParams, Genesis};
use sumchain_primitives::governance::{GovernanceOperation, GovernanceTxData};
use sumchain_primitives::{SignedTransaction, TransactionV2, TxPayload};
use sumchain_rpc::api::SumChainApiServer;
use sumchain_rpc::server::RpcServer;
use sumchain_state::mempool::RegistryAdmission;
use sumchain_state::{Mempool, MempoolConfig, StateManager};
use sumchain_storage::Database;
use tempfile::TempDir;
use tokio::sync::mpsc;

const CHAIN_ID: u64 = 4242;
/// test-only registry gate A.
const A: u64 = 6;

struct Rig {
    srv: RpcServer,
    mempool: Arc<Mempool>,
    height: Arc<AtomicU64>,
    _rx: mpsc::Receiver<SignedTransaction>,
    _dir: TempDir,
}

fn rig() -> Rig {
    let dir = TempDir::new().unwrap();
    let db = Arc::new(Database::open_default(dir.path()).unwrap());
    let state = Arc::new(StateManager::new(db.clone(), CHAIN_ID));
    let params = ChainParams {
        registry_enabled_from_height: Some(A),
        ..ChainParams::with_v2_enabled()
    };
    let height = Arc::new(AtomicU64::new(0));
    let mempool = Arc::new(
        Mempool::new(MempoolConfig::default()).with_registry_admission(RegistryAdmission {
            params: Arc::new(params.clone()),
            current_height: height.clone(),
        }),
    );
    let validator = KeyPair::from_bytes([0x41; 32]);
    let genesis = Genesis::new(
        CHAIN_ID,
        0,
        vec![validator.public_key().to_base58()],
        HashMap::from([(validator.address().to_base58(), 1u128)]),
        params,
    );
    let engine = Arc::new(
        PoAEngine::new(
            db.clone(),
            state.clone(),
            mempool.clone(),
            &genesis,
            Some(validator),
        )
        .unwrap(),
    );
    let (tx_sender, rx) = mpsc::channel(8);
    let srv = RpcServer::new(
        db,
        state,
        mempool.clone(),
        engine,
        tx_sender,
        Arc::new(|| 0usize),
    );
    Rig {
        srv,
        mempool,
        height,
        _rx: rx,
        _dir: dir,
    }
}

fn raw(op: GovernanceOperation, nonce: u64) -> String {
    let kp = KeyPair::from_bytes([0x5A; 32]);
    let tx = TransactionV2 {
        chain_id: CHAIN_ID,
        from: kp.address(),
        fee: 1,
        nonce,
        payload: TxPayload::Governance(GovernanceTxData {
            operation: op,
            data: vec![0xC5; 5],
        }),
    };
    let sig = sumchain_crypto::sign(tx.signing_hash().as_bytes(), kp.private_key());
    SignedTransaction::new_v2(tx, *sig.as_bytes(), *kp.public_key().as_bytes()).to_hex()
}

#[tokio::test]
async fn send_raw_transaction_refuses_operations_8_and_9_below_a_and_admits_them_at_a() {
    let r = rig();
    // head + 1 = A − 1.
    r.height.store(A - 2, Ordering::Relaxed);
    for (op, nonce) in [
        (GovernanceOperation::RegistryRegister, 0),
        (GovernanceOperation::RegistryDisable, 1),
    ] {
        let err = r
            .srv
            .send_raw_transaction(raw(op, nonce))
            .await
            .unwrap_err();
        assert!(
            err.message().contains("refused at admission"),
            "{op:?}: {}",
            err.message()
        );
        assert!(r.mempool.is_empty(), "{op:?} reached the mempool");
    }
    // head + 1 = A.
    r.height.store(A - 1, Ordering::Relaxed);
    for (op, nonce) in [
        (GovernanceOperation::RegistryRegister, 0),
        (GovernanceOperation::RegistryDisable, 1),
    ] {
        r.srv
            .send_raw_transaction(raw(op, nonce))
            .await
            .unwrap_or_else(|e| panic!("{op:?}: {}", e.message()));
    }
    assert_eq!(r.mempool.len(), 2);
}
