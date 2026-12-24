//! C5 registry ingress (#128, dormant): the C5 activation
//! height rule `R<A>` (#348 README §16) on both import paths, through reorg
//! replay, at admission, and in the state root.
//!
//! The registry gate A, T_min and W are test-only values, set directly on the test's chain parameters (a genesis refuses them). All keys are
//! synthetic.

use sumchain_state::validator_maintenance::ProposerCheck;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use sumchain_consensus::reorg::{execute_rollback, plan_rollback};
use sumchain_consensus::{ConsensusEngine, ConsensusQuery, PoAEngine};
use sumchain_crypto::{sign, KeyPair};
use sumchain_genesis::{ChainParams, Genesis};
use sumchain_primitives::governance::{GovernanceOperation, GovernanceParams, GovernanceTxData};
use sumchain_primitives::validator_authority::ValidatorApproval;
use sumchain_primitives::{
    Address, Block, BlockHeader, Hash, SignedTransaction, Transaction, TransactionV2, TxPayload,
    TxStatus,
};
use sumchain_state::mempool::RegistryAdmission;
use sumchain_state::registry_ingress::{
    registry_record_key, D_REGISTRY_PARAMS, D_REGISTRY_STATE, MAX_REGISTRY_RECORDS, REGISTRY_LIMITS,
};
use sumchain_state::reorg_undo::ActivatedJournal;
use sumchain_state::{BlockExecutor, Mempool, MempoolConfig, StateManager};
use sumchain_storage::db::ALL_CFS;
use sumchain_storage::journal::ActivationSource;
use sumchain_storage::subsystem_journal::SubsystemGates;
use sumchain_storage::{cf, BlockStore, Database, ReceiptStore};
use sumchain_wire::registry_ingress::{
    registry_disable_signing_bytes, registry_register_signing_bytes, RegistryDisableV1,
    RegistryRegisterV1,
};
use sumchain_wire::registry_wire::{RegistryRecordV1, RegistryStatus};
use tempfile::TempDir;

/// Synthetic, not mainnet: chain id 1 runs the mainnet supply correction.
const CHAIN_ID: u64 = 4242;
/// test-only registry gate A.
const A: u64 = 6;
/// test-only named parameters.
const T_MIN: u64 = 2;
const WINDOW: u64 = 50;
const GOV_BPS: u16 = 6_667;
const BELOW_A: &str = "registry operation below its activation height";

fn key(i: u8) -> KeyPair {
    KeyPair::from_bytes([i; 32])
}

fn pk(k: &KeyPair) -> [u8; 32] {
    *k.public_key().as_bytes()
}

fn params(gate: Option<u64>) -> ChainParams {
    ChainParams {
        application_journal_enabled_from_height: Some(1),
        finality_depth: 1_000_000,
        governance_enabled_from_height: Some(0),
        governance: Some(GovernanceParams {
            validator_authority_threshold_bps: GOV_BPS,
            quorum_bps: 2_000,
            pass_threshold_bps: 5_000,
            voting_period_blocks: 100,
            max_snapshot_holders: 16,
            proposal_bond: 0,
            treasury: None,
            min_koppa_for_eligibility: 0,
        }),
        registry_enabled_from_height: gate,
        registry_min_timelock_blocks: Some(T_MIN),
        registry_max_approval_window: Some(WINDOW),
        ..ChainParams::with_v2_enabled()
    }
}

fn genesis(validators: &[KeyPair], funded: &[&KeyPair], p: ChainParams) -> Genesis {
    let mut alloc = HashMap::new();
    for k in validators.iter().chain(funded.iter().copied()) {
        alloc.insert(k.address().to_base58(), 1_000_000_000u128);
    }
    Genesis::new(
        CHAIN_ID,
        0,
        validators
            .iter()
            .map(|v| v.public_key().to_base58())
            .collect(),
        alloc,
        p,
    )
}

fn transfer(from: &KeyPair, to: Address, amount: u128, nonce: u64) -> SignedTransaction {
    let tx = Transaction::new(CHAIN_ID, from.address(), to, amount, 10, nonce);
    let sig = sign(tx.signing_hash().as_bytes(), from.private_key());
    SignedTransaction::new(tx, *sig.as_bytes(), pk(from))
}

fn record(id: u8) -> RegistryRecordV1 {
    RegistryRecordV1 {
        id: [id; 32],
        proof_system_id: 2,
        audit_commitment: [0xA1; 32],
        source_commitment: [0xB2; 32],
        ceremony_commitment: [0xC3; 32],
        verifier_binary_version: 1,
        activation_height: 100,
        status: RegistryStatus::Enabled,
        approval_threshold_bps: GOV_BPS,
    }
}

/// A governance operation 8 (register) from `from`, approved by every
/// validator in `keys`.
fn register_tx(
    from: &KeyPair,
    nonce: u64,
    rec: &RegistryRecordV1,
    genesis_hash: &Hash,
    keys: &[KeyPair],
) -> SignedTransaction {
    let valid_until = A + 10;
    let msg = registry_register_signing_bytes(CHAIN_ID, genesis_hash.as_bytes(), valid_until, rec)
        .unwrap();
    let mut approvals: Vec<ValidatorApproval> = keys
        .iter()
        .map(|k| ValidatorApproval {
            pubkey: pk(k),
            signature: sign(&msg, k.private_key()).to_bytes(),
        })
        .collect();
    approvals.sort_by(|a, b| a.pubkey.cmp(&b.pubkey));
    let data = RegistryRegisterV1 {
        valid_until,
        record: rec.clone(),
        approvals,
    }
    .try_encode()
    .unwrap();
    let tx = TransactionV2 {
        chain_id: CHAIN_ID,
        from: from.address(),
        fee: 1_000,
        nonce,
        payload: TxPayload::Governance(GovernanceTxData {
            operation: GovernanceOperation::RegistryRegister,
            data,
        }),
    };
    let sig = sign(tx.signing_hash().as_bytes(), from.private_key());
    SignedTransaction::new_v2(tx, *sig.as_bytes(), pk(from))
}

// ── a block builder off the node under test: its own database ─────────────

struct Builder {
    _dir: TempDir,
    db: Arc<Database>,
    state: Arc<StateManager>,
    executor: BlockExecutor,
    keys: Vec<KeyPair>,
    validators: Vec<[u8; 32]>,
    head: Block,
    salt: u64,
}

impl Builder {
    fn new(g: &Genesis, keys: &[KeyPair], salt: u64) -> Self {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), CHAIN_ID));
        let engine = PoAEngine::new(
            db.clone(),
            state.clone(),
            Arc::new(Mempool::new(MempoolConfig::default())),
            g,
            None,
        )
        .unwrap();
        let head = engine.init_genesis(g).unwrap();
        drop(engine);
        let executor = BlockExecutor::new(state.clone(), db.clone(), g.params.clone());
        Self {
            _dir: dir,
            db,
            state,
            executor,
            keys: keys
                .iter()
                .map(|k| KeyPair::from_bytes(*k.private_key().as_bytes()))
                .collect(),
            validators: g.validator_pubkeys().unwrap(),
            head,
            salt,
        }
    }

    fn proposer(&self, height: u64) -> KeyPair {
        let want = self.validators[(height % self.validators.len() as u64) as usize];
        let k = self.keys.iter().find(|k| pk(k) == want).unwrap();
        KeyPair::from_bytes(*k.private_key().as_bytes())
    }

    /// The next block's header and transactions, unsigned and unexecuted.
    fn next(&self, txs: Vec<SignedTransaction>) -> Block {
        let height = self.head.height() + 1;
        let mut b = Block::new(
            BlockHeader::new(
                self.head.hash(),
                height,
                self.head.header.timestamp + 10 + self.salt,
                Hash::ZERO,
                Hash::ZERO,
                pk(&self.proposer(height)),
            ),
            txs,
        );
        b.header.tx_root = b.compute_tx_root();
        b
    }

    fn follow(&mut self, b: &Block) {
        let exec = self
            .executor
            .execute_block(b, self.state.state_root(), &self.validators)
            .unwrap();
        let (executed, _, _) = exec.into_parts();
        let accepted = executed.accept_imported(b).unwrap();
        let acc = accepted.accumulator();
        accepted.publish().unwrap();
        self.state.set_state_root(acc);
        self.head = b.clone();
    }

    /// Execute, sign, publish and return the next block.
    fn produce(&mut self, txs: Vec<SignedTransaction>) -> Block {
        let mut b = self.next(txs);
        let exec = self
            .executor
            .execute_block(&b, self.state.state_root(), &self.validators)
            .unwrap();
        b.header.state_root = exec.computed_root();
        let proposer = self.proposer(b.height());
        let s = sign(b.header.signing_hash().as_bytes(), proposer.private_key());
        b.header.set_signature(*s.as_bytes());
        let (executed, _, _) = exec.into_parts();
        let accepted = executed.accept_produced(&b).unwrap();
        let acc = accepted.accumulator();
        accepted.publish().unwrap();
        self.state.set_state_root(acc);
        self.head = b.clone();
        b
    }

    /// A signed, never-executed next block carrying `txs` (what a faulty or
    /// malicious proposer would send), with an arbitrary state root. Advances
    /// the builder's head WITHOUT executing, so later `forged` children chain.
    fn forge(&mut self, txs: Vec<SignedTransaction>) -> Block {
        let mut b = self.next(txs);
        b.header.state_root = Hash::new([7u8; 32]);
        let proposer = self.proposer(b.height());
        let s = sign(b.header.signing_hash().as_bytes(), proposer.private_key());
        b.header.set_signature(*s.as_bytes());
        self.head = b.clone();
        b
    }
}

// ── the node under test ──────────────────────────────────────────────────────

struct Node {
    _dir: TempDir,
    db: Arc<Database>,
    state: Arc<StateManager>,
    engine: Arc<PoAEngine>,
    /// The validator key's seed, if this node produces.
    key: Option<[u8; 32]>,
}

impl Node {
    fn new(g: &Genesis) -> Self {
        Self::with_key(g, None)
    }

    fn with_key(g: &Genesis, key: Option<[u8; 32]>) -> Self {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), CHAIN_ID));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let engine = Arc::new(
            PoAEngine::new(
                db.clone(),
                state.clone(),
                mempool,
                g,
                key.map(KeyPair::from_bytes),
            )
            .unwrap(),
        );
        engine.init_genesis(g).unwrap();
        Self {
            _dir: dir,
            db,
            state,
            engine,
            key,
        }
    }

    /// Stop: close every handle and keep the directory.
    fn close(self) -> (TempDir, Option<[u8; 32]>) {
        let Node {
            _dir: dir,
            db,
            state,
            engine,
            key,
        } = self;
        drop(engine);
        drop(state);
        assert_eq!(Arc::strong_count(&db), 1, "every database handle closed");
        drop(db);
        (dir, key)
    }

    /// Start on an existing directory under `g`. A refusal at start hands the
    /// directory back with the message.
    fn open(dir: TempDir, key: Option<[u8; 32]>, g: &Genesis) -> Result<Self, (String, TempDir)> {
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), CHAIN_ID));
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let engine = match PoAEngine::new(
            db.clone(),
            state.clone(),
            mempool,
            g,
            key.map(KeyPair::from_bytes),
        ) {
            Ok(e) => Arc::new(e),
            Err(e) => {
                drop(state);
                drop(db);
                return Err((e.to_string(), dir));
            }
        };
        engine.load_chain().unwrap();
        Ok(Self {
            _dir: dir,
            db,
            state,
            engine,
            key,
        })
    }

    async fn import(&self, b: &Block) -> sumchain_consensus::Result<()> {
        self.engine.import_block(b.clone()).await
    }

    /// Close every handle and reopen the same directory: a restart.
    fn reopen(self, g: &Genesis) -> Self {
        let (dir, key) = self.close();
        Self::open(dir, key, g).map_err(|(e, _)| e).unwrap()
    }

    /// The operator rollback (`sumchain rollback`), with the node stopped:
    /// `plan_rollback` + `execute_rollback`, then a restart.
    fn rolled_back(self, g: &Genesis, to: u64) -> Self {
        {
            let store = BlockStore::new(&self.db);
            let journals = ActivatedJournal::resolve(
                &self.db,
                ActivationSource::ObservedFromChain,
                SubsystemGates::DORMANT,
            )
            .unwrap();
            let plan = plan_rollback(&store, to, 100, &journals.activation()).unwrap();
            let rollback_state = StateManager::new(self.db.clone(), 0);
            execute_rollback(
                &self.db,
                &rollback_state,
                &plan,
                &journals,
                journals.policy(),
            )
            .unwrap();
        }
        self.reopen(g)
    }

    /// The stopped-node recovery rollback (`--release-registry-freeze`) to `to`.
    fn try_recovery(&self, to: u64) -> Result<(), String> {
        let store = BlockStore::new(&self.db);
        let journals = ActivatedJournal::resolve(
            &self.db,
            ActivationSource::ObservedFromChain,
            SubsystemGates::DORMANT,
        )
        .unwrap();
        let plan =
            plan_rollback(&store, to, 100, &journals.activation()).map_err(|e| e.to_string())?;
        let rollback_state = StateManager::new(self.db.clone(), 0);
        sumchain_consensus::reorg::registry_freeze_recovery_rollback(
            &self.db,
            &rollback_state,
            &plan,
            &journals,
            journals.policy(),
            A,
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    fn freeze_row(&self) -> Option<Vec<u8>> {
        self.db
            .get(
                cf::META,
                sumchain_state::registry_ingress::REGISTRY_FREEZE_META_KEY,
            )
            .unwrap()
    }

    fn registry_row(&self, id: u8) -> Option<Vec<u8>> {
        self.db
            .get(cf::STATE, &registry_record_key(&[id; 32]))
            .unwrap()
    }
}

type Rows = BTreeMap<(String, Vec<u8>), Vec<u8>>;

fn rows(db: &Database) -> Rows {
    let mut out = BTreeMap::new();
    for cf_name in ALL_CFS {
        for entry in db.iter_checked_from(cf_name, None).unwrap() {
            let (k, v) = entry.unwrap();
            out.insert((cf_name.to_string(), k.into_vec()), v.into_vec());
        }
    }
    out
}

/// Every row, without the content-addressed archive rows of `blocks`.
fn rows_without_archive(db: &Database, blocks: &[Block]) -> Rows {
    let mut skip = BTreeSet::new();
    for b in blocks {
        skip.insert((cf::BLOCKS.to_string(), b.hash().as_bytes().to_vec()));
        for tx in &b.transactions {
            skip.insert((cf::TRANSACTIONS.to_string(), tx.hash().as_bytes().to_vec()));
        }
    }
    let mut r = rows(db);
    for k in &skip {
        r.remove(k);
    }
    r
}

fn archive(db: &Database, b: &Block) {
    db.put(cf::BLOCKS, b.hash().as_bytes(), &b.to_bytes())
        .unwrap();
    for tx in &b.transactions {
        db.put(cf::TRANSACTIONS, tx.hash().as_bytes(), &tx.to_bytes())
            .unwrap();
    }
}

/// Feed a competing branch: interior blocks archived as a side branch, the
/// tip imported (which triggers the switch).
async fn feed_branch(n: &Node, branch: &[Block]) -> sumchain_consensus::Result<()> {
    let (tip, interior) = branch.split_last().unwrap();
    for b in interior {
        archive(&n.db, b);
    }
    n.import(tip).await
}

/// Root verification at every height (the legacy window would otherwise
/// adopt a header root at these small heights).
fn verify_roots() {
    sumchain_storage::candidate::set_legacy_cutoff_for_tests(Some(0));
}

fn reset() {
    sumchain_storage::candidate::set_legacy_cutoff_for_tests(None);
}

struct World {
    g: Genesis,
    keys: Vec<KeyPair>,
    alice: KeyPair,
    bob: KeyPair,
}

fn world(gate: Option<u64>) -> World {
    let keys = vec![key(1), key(2)];
    let alice = key(0x61);
    let bob = key(0x62);
    let g = genesis(&keys, &[&alice, &bob], params(gate));
    World {
        g,
        keys,
        alice,
        bob,
    }
}

// ── (1) PoA import path ─────────────────────────────────────────────────────

#[tokio::test]
async fn poa_import_refuses_operation_8_below_a_and_accepts_it_at_a() {
    verify_roots();
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let node = Node::new(&w.g);
    let genesis_hash = b.head.hash();
    for _ in 1..A - 1 {
        let blk = b.produce(vec![]);
        node.import(&blk).await.unwrap();
    }
    assert_eq!(node.engine.current_height(), A - 2);
    let reg = register_tx(&w.alice, 0, &record(7), &genesis_hash, &w.keys);

    // A − 1: refused whole, before execution.
    let mut probe = Builder::new(&w.g, &w.keys, 0);
    for blk in 1..A - 1 {
        let x = BlockStore::new(&b.db).get_by_height(blk).unwrap().unwrap();
        probe.follow(&x);
    }
    let bad = probe.forge(vec![reg.clone()]);
    assert_eq!(bad.height(), A - 1);
    let before = rows(&node.db);
    let balance = node.state.get_balance(&w.alice.address()).unwrap();
    let err = node.import(&bad).await.unwrap_err().to_string();
    assert!(err.contains(BELOW_A), "{err}");
    assert_eq!(node.engine.current_height(), A - 2);
    assert!(node
        .db
        .get(cf::BLOCKS, bad.hash().as_bytes())
        .unwrap()
        .is_none());
    assert!(
        ReceiptStore::new(&node.db)
            .get(&reg.hash())
            .unwrap()
            .is_none(),
        "no receipt"
    );
    assert_eq!(
        node.state.get_balance(&w.alice.address()).unwrap(),
        balance,
        "no fee"
    );
    assert_eq!(node.state.get_nonce(&w.alice.address()).unwrap(), 0);
    assert!(node.registry_row(7).is_none(), "no state");
    assert_eq!(rows(&node.db), before, "nothing written");

    // A: accepted, with a normal receipt and the record stored.
    let at_a_minus_1 = b.produce(vec![]);
    node.import(&at_a_minus_1).await.unwrap();
    let at_a = b.produce(vec![reg.clone()]);
    assert_eq!(at_a.height(), A);
    node.import(&at_a).await.unwrap();
    assert_eq!(node.engine.current_height(), A);
    let receipt = ReceiptStore::new(&node.db)
        .get(&reg.hash())
        .unwrap()
        .expect("a receipt");
    assert_eq!(receipt.status, TxStatus::Success, "{receipt:?}");
    assert_eq!(receipt.fee_paid, 1_000);
    assert_eq!(node.state.get_nonce(&w.alice.address()).unwrap(), 1);
    assert_eq!(
        node.state.get_balance(&w.alice.address()).unwrap(),
        balance - 1_000
    );
    assert_eq!(node.registry_row(7), Some(record(7).try_encode().unwrap()));
    assert_eq!(node.state.state_root(), at_a.header.state_root);
    reset();
}

// ── (2) the reorg import path ───────────────────────────────────────────────

#[tokio::test]
async fn reorg_import_refuses_operation_8_below_a_and_adopts_it_at_a() {
    verify_roots();
    let w = world(Some(A));
    let mut x = Builder::new(&w.g, &w.keys, 0);
    let node = Node::new(&w.g);
    let genesis_hash = x.head.hash();
    let shared = x.produce(vec![transfer(&w.alice, w.bob.address(), 1, 0)]);
    node.import(&shared).await.unwrap();
    // The canonical chain to height A.
    let mut canonical = Vec::new();
    for _ in 2..=A {
        let blk = x.produce(vec![]);
        node.import(&blk).await.unwrap();
        canonical.push(blk);
    }
    assert_eq!(node.engine.current_height(), A);
    let reg = register_tx(&w.alice, 1, &record(9), &genesis_hash, &w.keys);

    // A longer branch from height 1 carrying operation 8 at A − 1: refused
    // before unwinding; the canonical chain is unchanged.
    let mut y = Builder::new(&w.g, &w.keys, 1);
    y.follow(&shared);
    let mut branch = Vec::new();
    for _ in 2..A - 1 {
        branch.push(y.produce(vec![]));
    }
    branch.push(y.forge(vec![reg.clone()]));
    assert_eq!(branch.last().unwrap().height(), A - 1);
    for _ in 0..3 {
        branch.push(y.forge(vec![]));
    }
    let before = rows_without_archive(&node.db, &branch);
    let head = node.engine.best_block_hash();
    let err = feed_branch(&node, &branch).await.unwrap_err().to_string();
    assert!(err.contains(BELOW_A), "{err}");
    assert!(err.contains("reorg refused before unwinding"), "{err}");
    assert_eq!(
        rows_without_archive(&node.db, &branch),
        before,
        "the canonical chain moved"
    );
    assert_eq!(node.engine.best_block_hash(), head);
    assert!(node.registry_row(9).is_none());

    // A longer branch from height 1 carrying operation 8 at A: adopted, with a
    // normal receipt.
    let mut z = Builder::new(&w.g, &w.keys, 2);
    z.follow(&shared);
    let mut good = Vec::new();
    for _ in 2..A {
        good.push(z.produce(vec![]));
    }
    good.push(z.produce(vec![reg.clone()]));
    assert_eq!(good.last().unwrap().height(), A);
    good.push(z.produce(vec![]));
    feed_branch(&node, &good)
        .await
        .expect("the branch is adopted");
    assert_eq!(node.engine.best_block_hash(), good.last().unwrap().hash());
    let receipt = ReceiptStore::new(&node.db)
        .get(&reg.hash())
        .unwrap()
        .expect("a receipt");
    assert_eq!(receipt.status, TxStatus::Success);
    assert_eq!(receipt.block_height, A);
    assert_eq!(node.registry_row(9), Some(record(9).try_encode().unwrap()));
    assert_eq!(
        node.state.state_root(),
        good.last().unwrap().header.state_root
    );
    reset();
}

// ── (3) reorg replay across A ───────────────────────────────────────────────

#[tokio::test]
async fn reorg_replay_across_a_reproduces_every_root_and_refuses_op_8_below_a() {
    verify_roots();
    let w = world(Some(A));
    let mut x = Builder::new(&w.g, &w.keys, 0);
    let node = Node::new(&w.g);
    let genesis_hash = x.head.hash();
    let mut prefix = Vec::new();
    for i in 0..A - 3 {
        let blk = x.produce(vec![transfer(&w.alice, w.bob.address(), 1, i)]);
        node.import(&blk).await.unwrap();
        prefix.push(blk);
    }
    let fork = A - 3;
    // Canonical: across A without a registry operation (P and R folded, R empty).
    for _ in fork + 1..=A + 1 {
        let blk = x.produce(vec![]);
        node.import(&blk).await.unwrap();
    }
    assert_eq!(node.engine.current_height(), A + 1);

    // The replacement re-executes from below A to above it, with a register
    // at A + 1 and transfers on both sides of A.
    let mut y = Builder::new(&w.g, &w.keys, 1);
    for b in &prefix {
        y.follow(b);
    }
    let mut branch = Vec::new();
    let mut nonce = fork;
    for h in fork + 1..=A + 3 {
        let mut txs = vec![transfer(&w.alice, w.bob.address(), 1, nonce)];
        nonce += 1;
        if h == A + 1 {
            txs.push(register_tx(
                &w.alice,
                nonce,
                &record(3),
                &genesis_hash,
                &w.keys,
            ));
            nonce += 1;
        }
        branch.push(y.produce(txs));
    }
    feed_branch(&node, &branch)
        .await
        .expect("the replacement is adopted");
    assert_eq!(node.engine.best_block_hash(), branch.last().unwrap().hash());
    // Every replayed block's root was verified against its header (roots are
    // checked at every height here); the node ends exactly where the builder
    // that produced the branch is.
    assert_eq!(node.state.state_root(), y.state.state_root());
    for b in &branch {
        let stored = BlockStore::new(&node.db)
            .get_by_height(b.height())
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.header.state_root,
            b.header.state_root,
            "height {}",
            b.height()
        );
    }
    assert!(node.registry_row(3).is_some());

    // A replacement crossing A whose register sits at A − 1: refused whole.
    let mut v = Builder::new(&w.g, &w.keys, 3);
    for b in &prefix {
        v.follow(b);
    }
    let mut bad = Vec::new();
    for h in fork + 1..=A + 4 {
        if h == A - 1 {
            bad.push(v.forge(vec![register_tx(
                &w.alice,
                fork,
                &record(4),
                &genesis_hash,
                &w.keys,
            )]));
        } else if h < A - 1 {
            bad.push(v.produce(vec![]));
        } else {
            bad.push(v.forge(vec![]));
        }
    }
    let before = rows_without_archive(&node.db, &bad);
    let err = feed_branch(&node, &bad).await.unwrap_err().to_string();
    assert!(err.contains(BELOW_A), "{err}");
    assert_eq!(
        rows_without_archive(&node.db, &bad),
        before,
        "the canonical chain moved"
    );
    assert!(node.registry_row(4).is_none());
    reset();
}

// ── (4) admission ───────────────────────────────────────────────────────────

#[test]
fn mempool_admission_refuses_below_a_and_admits_at_a() {
    let w = world(Some(A));
    let genesis_hash = Hash::new([0x47; 32]);
    let reg = register_tx(&w.alice, 0, &record(5), &genesis_hash, &w.keys);
    let height = Arc::new(AtomicU64::new(A - 2));
    let pool = Mempool::new(MempoolConfig::default()).with_registry_admission(RegistryAdmission {
        params: Arc::new(w.g.params.clone()),
        current_height: height.clone(),
    });
    // head + 1 = A − 1: refused, nothing held.
    let err = pool.add(reg.clone()).unwrap_err().to_string();
    assert!(err.contains("refused at admission"), "{err}");
    assert!(pool.is_empty());
    // A transfer is unaffected.
    pool.add(transfer(&w.bob, w.alice.address(), 1, 0)).unwrap();
    // head + 1 = A: admitted.
    height.store(A - 1, std::sync::atomic::Ordering::Relaxed);
    pool.add(reg.clone()).unwrap();
    assert_eq!(pool.len(), 2);
    // Without an admission context: refused at every height (fail-closed).
    let bare = Mempool::new(MempoolConfig::default());
    assert!(bare.add(reg).is_err());
}

#[tokio::test]
async fn the_producer_skips_operation_8_below_a_with_its_sender_tail() {
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let genesis_hash = b.head.hash();
    for _ in 1..A - 1 {
        b.produce(vec![]);
    }
    let selected = sumchain_state::registry_ingress::select_registry_ops_for_block(
        &w.g.params,
        A - 1,
        vec![
            transfer(&w.bob, w.alice.address(), 1, 0),
            register_tx(&w.alice, 0, &record(6), &genesis_hash, &w.keys),
            transfer(&w.alice, w.bob.address(), 1, 1),
        ],
    );
    assert_eq!(
        selected.len(),
        1,
        "the register and the sender's later transfer are skipped"
    );
    let at_a = sumchain_state::registry_ingress::select_registry_ops_for_block(
        &w.g.params,
        A,
        vec![register_tx(&w.alice, 0, &record(6), &genesis_hash, &w.keys)],
    );
    assert_eq!(at_a.len(), 1);
}

/// The backstop: executed without `validate_block`, an operation 8 below A is
/// an execution error, never a receipt.
#[tokio::test]
async fn the_executor_backstop_errors_below_a_even_without_validation() {
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let genesis_hash = b.head.hash();
    for _ in 1..A - 1 {
        b.produce(vec![]);
    }
    let blk = b.next(vec![register_tx(
        &w.alice,
        0,
        &record(2),
        &genesis_hash,
        &w.keys,
    )]);
    assert_eq!(blk.height(), A - 1);
    let err = match b
        .executor
        .execute_block(&blk, b.state.state_root(), &b.validators)
    {
        Ok(_) => panic!("executed below A"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("executed below its activation height"),
        "{err}"
    );
}

// ── (5) the root at A − 1 and at A ──────────────────────────────────────────

/// The root preimage this fixture's folds produce (contracts, compute-pool,
/// beacon and account gates closed; the supply digest folded when the supply
/// ledger is applied): header fields and receipt outcomes, the supply digest,
/// then `tail`, then the parent accumulator.
fn expected_root(
    b: &Block,
    receipts: &[sumchain_primitives::Receipt],
    supply: Option<Hash>,
    tail: &[u8],
    parent_acc: Hash,
) -> Hash {
    let mut data = Vec::new();
    data.extend_from_slice(&b.height().to_be_bytes());
    data.extend_from_slice(b.header.parent_hash.as_bytes());
    data.extend_from_slice(&b.header.timestamp.to_be_bytes());
    data.extend_from_slice(b.header.tx_root.as_bytes());
    for r in receipts {
        data.extend_from_slice(r.tx_hash.as_bytes());
        data.push(u8::from(r.is_success()));
        data.extend_from_slice(&r.fee_paid.to_be_bytes());
    }
    if let Some(d) = supply {
        data.extend_from_slice(d.as_bytes());
    }
    data.extend_from_slice(tail);
    data.extend_from_slice(parent_acc.as_bytes());
    Hash::hash(&data)
}

#[tokio::test]
async fn the_root_at_a_minus_1_is_the_dormant_root_and_at_a_folds_p_and_r() {
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let genesis_hash = b.head.hash();
    for i in 0..A - 2 {
        b.produce(vec![transfer(&w.alice, w.bob.address(), 1, i)]);
    }
    let dormant = BlockExecutor::new(b.state.clone(), b.db.clone(), params(None));

    // A − 1: the gate-A root equals the dormant executor's and the dormant
    // formula, byte for byte.
    let blk = b.next(vec![transfer(&w.alice, w.bob.address(), 1, A - 2)]);
    let parent = b.state.state_root();
    let supply = sumchain_state::supply::SupplyStore::new(b.db.clone())
        .state_digest()
        .unwrap();
    let with_gate = b
        .executor
        .execute_block(&blk, parent, &b.validators)
        .unwrap();
    let root_gate = with_gate.computed_root();
    let (exec_gate, _, _) = with_gate.into_parts();
    let receipts = exec_gate.receipts().to_vec();
    drop(exec_gate);
    let without = dormant.execute_block(&blk, parent, &b.validators).unwrap();
    assert_eq!(
        root_gate,
        without.computed_root(),
        "A − 1: identical to the dormant root"
    );
    drop(without);
    assert_eq!(
        root_gate,
        expected_root(&blk, &receipts, supply, &[], parent)
    );
    let at_a_minus_1 = b.produce(blk.transactions.clone());
    assert_eq!(at_a_minus_1.header.state_root, root_gate);

    // A: P(A) and R(A) after the account position, before the accumulator.
    let reg = register_tx(&w.alice, A - 1, &record(8), &genesis_hash, &w.keys);
    let blk = b.next(vec![reg]);
    let parent = b.state.state_root();
    let supply = sumchain_state::supply::SupplyStore::new(b.db.clone())
        .state_digest()
        .unwrap();
    let exec = b
        .executor
        .execute_block(&blk, parent, &b.validators)
        .unwrap();
    let root_a = exec.computed_root();
    let (executed, _, _) = exec.into_parts();
    let receipts = executed.receipts().to_vec();
    drop(executed);
    assert!(receipts[0].is_success(), "{:?}", receipts[0]);
    let mut p = D_REGISTRY_PARAMS.to_vec();
    // P(h) commits both limits first (owner 2026-10-26), from the one source.
    p.extend_from_slice(&REGISTRY_LIMITS.max_records.to_be_bytes());
    p.extend_from_slice(&REGISTRY_LIMITS.max_ops_per_block.to_be_bytes());
    p.push(1);
    p.extend_from_slice(&GOV_BPS.to_be_bytes());
    p.push(1);
    p.extend_from_slice(&T_MIN.to_be_bytes());
    p.extend_from_slice(&WINDOW.to_be_bytes());
    let mut r = D_REGISTRY_STATE.to_vec();
    r.extend_from_slice(&[8u8; 32]);
    r.extend_from_slice(&record(8).try_encode().unwrap());
    r.extend_from_slice(&1u64.to_be_bytes());
    let tail = [
        Hash::hash(&p).as_bytes().to_vec(),
        Hash::hash(&r).as_bytes().to_vec(),
    ]
    .concat();
    assert_eq!(
        root_a,
        expected_root(&blk, &receipts, supply, &tail, parent),
        "A: P and R folded"
    );
    assert_ne!(
        root_a,
        expected_root(&blk, &receipts, supply, &[], parent),
        "A differs from the dormant formula"
    );
}

// ── W4 matrix, UNTESTED cells ───────────────────────────────────────────────

const ROOT_MISMATCH: &str = "state root mismatch";

/// The honest parameters with one value changed.
fn mismatched(which: &str) -> ChainParams {
    let mut p = params(Some(A));
    let l = REGISTRY_LIMITS;
    match which {
        "T_min" => p.registry_min_timelock_blocks = Some(T_MIN + 1),
        "W" => p.registry_max_approval_window = Some(WINDOW + 1),
        "threshold" => {
            p.governance
                .as_mut()
                .unwrap()
                .validator_authority_threshold_bps = 7_000
        }
        // A binary built with a different compiled limit (owner 2026-10-26:
        // both limits are committed in P(h)).
        "max_records" => p.registry_test_limits = Some((l.max_records + 1, l.max_ops_per_block)),
        "max_ops_per_block" => p.registry_test_limits = Some((l.max_records, l.max_ops_per_block + 1)),
        _ => unreachable!(),
    }
    p
}

/// Two validators; X runs the same binary and gate A with one value
/// changed. Below A: X's builder produces the honest blocks byte for byte,
/// and X imports them (cell "mismatch below A"). At A, with no registry
/// operation: X refuses the honest block, the honest node refuses X's.
async fn mismatched_from_a(which: &str) {
    verify_roots();
    let keys = vec![key(1), key(2)];
    let (alice, bob) = (key(0x61), key(0x62));
    let gh = genesis(&keys, &[&alice, &bob], params(Some(A)));
    let gx = genesis(&keys, &[&alice, &bob], mismatched(which));
    let mut h = Builder::new(&gh, &keys, 0);
    let mut xb = Builder::new(&gx, &keys, 0);
    assert_eq!(h.head.hash(), xb.head.hash(), "{which}: one genesis block");
    let honest = Node::new(&gh);
    let x = Node::new(&gx);
    for i in 0..A - 1 {
        let txs = vec![transfer(&alice, bob.address(), 1, i)];
        let hb = h.produce(txs.clone());
        let xk = xb.produce(txs);
        assert_eq!(
            hb.header.state_root,
            xk.header.state_root,
            "{which}: root at {}",
            hb.height()
        );
        assert_eq!(hb.hash(), xk.hash(), "{which}: block at {}", hb.height());
        honest.import(&hb).await.unwrap();
        x.import(&hb).await.unwrap();
    }
    assert_eq!(
        x.state.state_root(),
        honest.state.state_root(),
        "{which}: A − 1"
    );

    let at_a = h.produce(vec![]);
    let x_at_a = xb.produce(vec![]);
    assert!(at_a.transactions.is_empty() && x_at_a.transactions.is_empty());
    assert_ne!(
        at_a.header.state_root, x_at_a.header.state_root,
        "{which}: P(A) differs"
    );

    // (a) X refuses the honest block at A.
    let refused = x.import(&at_a).await.unwrap_err().to_string();
    assert!(refused.contains(ROOT_MISMATCH), "{which}: {refused}");
    // (c) What X does next, as far as these calls show.
    let retry = x.import(&at_a).await.unwrap_err().to_string();
    assert!(retry.contains(ROOT_MISMATCH), "{which}: {retry}");
    assert_eq!(
        x.engine.current_height(),
        A - 1,
        "{which}: X's head stays at A − 1"
    );
    assert!(x
        .db
        .get(cf::BLOCKS, at_a.hash().as_bytes())
        .unwrap()
        .is_none());
    println!(
        "C5-OBS {which}: X import(honest A) = {refused:?}; retry = {retry:?}; X head = {}; X halted = {:?}",
        x.engine.current_height(),
        x.engine.halted_reason()
    );
    assert!(x.engine.halted_reason().is_none(), "{which}: X not halted");
    // (b) The honest node refuses X's block at A, and accepts the honest one.
    let refused_h = honest.import(&x_at_a).await.unwrap_err().to_string();
    assert!(refused_h.contains(ROOT_MISMATCH), "{which}: {refused_h}");
    honest.import(&at_a).await.unwrap();
    assert_eq!(honest.engine.current_height(), A);
    println!(
        "C5-OBS {which}: honest import(X's A) = {refused_h:?}; honest halted = {:?}",
        honest.engine.halted_reason()
    );
    assert!(
        honest.engine.halted_reason().is_none(),
        "{which}: honest not halted"
    );
    reset();
}

#[tokio::test]
async fn mismatched_t_min_from_a_refuses_both_ways_at_a_and_agrees_below_a() {
    mismatched_from_a("T_min").await;
}

#[tokio::test]
async fn mismatched_window_from_a_refuses_both_ways_at_a_and_agrees_below_a() {
    mismatched_from_a("W").await;
}

#[tokio::test]
async fn mismatched_threshold_from_a_refuses_both_ways_at_a_and_agrees_below_a() {
    mismatched_from_a("threshold").await;
}

/// Owner 2026-10-26: P(h) commits both consensus limits. Two nodes differing
/// only in one compiled limit (modelled by the test-only override) compute
/// equal roots below A and different roots at A with an empty registry and no
/// registry operation, and each refuses the other's block at A.
#[tokio::test]
async fn nodes_with_different_registry_limits_refuse_each_others_block_at_a() {
    mismatched_from_a("max_records").await;
    mismatched_from_a("max_ops_per_block").await;
}

/// (d) Three validators, round-robin, X (different threshold) holding the
/// slot at A. Shows: what honest nodes and X do at and after X's slot.
#[tokio::test]
async fn rotation_with_x_holding_the_slot_at_a() {
    verify_roots();
    let keys = vec![key(1), key(2), key(3)];
    let (alice, bob) = (key(0x61), key(0x62));
    let gh = genesis(&keys, &[&alice, &bob], params(Some(A)));
    let gx = genesis(&keys, &[&alice, &bob], mismatched("threshold"));
    let validators = gh.validator_pubkeys().unwrap();
    let x_key = validators[(A % 3) as usize];
    let mut h = Builder::new(&gh, &keys, 0);
    let mut xb = Builder::new(&gx, &keys, 0);
    let (n1, n2, x) = (Node::new(&gh), Node::new(&gh), Node::new(&gx));
    for i in 0..A - 1 {
        let txs = vec![transfer(&alice, bob.address(), 1, i)];
        let hb = h.produce(txs.clone());
        xb.produce(txs);
        for n in [&n1, &n2, &x] {
            n.import(&hb).await.unwrap();
        }
    }
    // X's slot: X produces A (signed by X, the rightful proposer).
    let x_at_a = xb.produce(vec![]);
    assert_eq!(x_at_a.header.proposer_pubkey, x_key);
    let e1 = n1.import(&x_at_a).await.unwrap_err().to_string();
    let e2 = n2.import(&x_at_a).await.unwrap_err().to_string();
    assert!(
        e1.contains(ROOT_MISMATCH) && e2.contains(ROOT_MISMATCH),
        "{e1} / {e2}"
    );
    x.import(&x_at_a)
        .await
        .expect("X accepts its own block at A");
    // An honest validator that is not the slot holder signing a block at A.
    let other = keys.iter().find(|k| pk(k) != x_key).unwrap();
    let mut honest_at_a = h.next(vec![]);
    let honest_root = {
        let exec = h
            .executor
            .execute_block(&honest_at_a, h.state.state_root(), &h.validators)
            .unwrap();
        exec.computed_root()
    };
    honest_at_a.header.state_root = honest_root;
    honest_at_a.header.proposer_pubkey = pk(other);
    let sig = sign(
        honest_at_a.header.signing_hash().as_bytes(),
        other.private_key(),
    );
    honest_at_a.header.set_signature(*sig.as_bytes());
    let e3 = n1.import(&honest_at_a).await.unwrap_err().to_string();
    // X signing the next height (A + 1, not its slot) on its own block A.
    let mut x_next = xb.next(vec![]);
    let x_signer = keys.iter().find(|k| pk(k) == x_key).unwrap();
    x_next.header.proposer_pubkey = x_key;
    x_next.header.state_root = Hash::new([9u8; 32]);
    let sig = sign(
        x_next.header.signing_hash().as_bytes(),
        x_signer.private_key(),
    );
    x_next.header.set_signature(*sig.as_bytes());
    let e4 = x.import(&x_next).await.unwrap_err().to_string();
    assert!(
        e3.contains(&format!("Invalid proposer for height {A}")),
        "{e3}"
    );
    assert!(
        e4.contains(&format!("Invalid proposer for height {}", A + 1)),
        "{e4}"
    );
    for n in [&n1, &n2, &x] {
        assert!(n.engine.halted_reason().is_none());
    }
    assert_eq!(n1.engine.current_height(), A - 1);
    assert_eq!(n2.engine.current_height(), A - 1);
    assert_eq!(x.engine.current_height(), A);
    println!(
        "C5-OBS rotation: honest import(X's A) = {e1:?}; honest import(non-slot honest A) = {e3:?}; \
         X import(X-signed A+1) = {e4:?}; heads n1={} n2={} x={}; halted n1={:?} x={:?}",
        n1.engine.current_height(),
        n2.engine.current_height(),
        x.engine.current_height(),
        n1.engine.halted_reason(),
        x.engine.halted_reason()
    );
    reset();
}

/// Rollback re-import across A: roll back below A, re-import forward; every
/// root is reproduced, and an operation 8 below A is refused on the way.
#[tokio::test]
async fn rollback_below_a_then_reimport_reproduces_every_root_and_refuses_op_8_below_a() {
    verify_roots();
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let genesis_hash = b.head.hash();
    let node = Node::new(&w.g);
    let mut chain = Vec::new();
    let mut nonce = 0;
    for h in 1..=A + 2 {
        let mut txs = vec![transfer(&w.alice, w.bob.address(), 1, nonce)];
        nonce += 1;
        if h == A + 1 {
            txs.push(register_tx(
                &w.alice,
                nonce,
                &record(1),
                &genesis_hash,
                &w.keys,
            ));
            nonce += 1;
        }
        let blk = b.produce(txs);
        node.import(&blk).await.unwrap();
        chain.push(blk);
    }
    let root = node.state.state_root();
    let state_rows: Vec<_> = rows(&node.db)
        .into_iter()
        .filter(|((f, _), _)| f == cf::STATE)
        .collect();
    assert!(node.registry_row(1).is_some());

    let target = A - 2;
    let node = node.rolled_back(&w.g, target);
    assert_eq!(node.engine.current_height(), target);
    assert!(
        node.registry_row(1).is_none(),
        "the register is rolled back"
    );

    // On the way forward: an operation 8 at A − 1 is refused.
    let mut probe = Builder::new(&w.g, &w.keys, 0);
    for blk in &chain[..target as usize] {
        probe.follow(blk);
    }
    let bad = probe.forge(vec![register_tx(
        &w.alice,
        target,
        &record(2),
        &genesis_hash,
        &w.keys,
    )]);
    assert_eq!(bad.height(), A - 1);
    let err = node.import(&bad).await.unwrap_err().to_string();
    assert!(err.contains(BELOW_A), "{err}");

    for blk in &chain[target as usize..] {
        node.import(blk)
            .await
            .unwrap_or_else(|e| panic!("re-import {}: {e}", blk.height()));
    }
    assert_eq!(node.engine.current_height(), A + 2);
    assert_eq!(
        node.state.state_root(),
        root,
        "the accumulator is reproduced"
    );
    let after: Vec<_> = rows(&node.db)
        .into_iter()
        .filter(|((f, _), _)| f == cf::STATE)
        .collect();
    assert_eq!(after, state_rows, "the STATE family is reproduced");
    assert!(node.registry_row(1).is_some());
    reset();
}

// ── against #348 3c1ed248: (v) below A, R_empty, the size bound, storage ─────

/// (v) below A: X (one value changed) and the honest node meet an operation-8
/// block at A − 1. Its gossip bytes decode to the same block (decoding takes
/// no chain parameters), and X refuses it on import with exactly the honest
/// node's error. Mempool admission gives X exactly the honest outcome: below
/// A refused with the same error, at A admitted.
async fn mismatched_below_a_matches_honest(which: &str) {
    verify_roots();
    let keys = vec![key(1), key(2)];
    let (alice, bob) = (key(0x61), key(0x62));
    let gh = genesis(&keys, &[&alice, &bob], params(Some(A)));
    let gx = genesis(&keys, &[&alice, &bob], mismatched(which));
    let mut h = Builder::new(&gh, &keys, 0);
    let genesis_hash = h.head.hash();
    let (honest, x) = (Node::new(&gh), Node::new(&gx));
    for _ in 1..A - 1 {
        let blk = h.produce(vec![]);
        honest.import(&blk).await.unwrap();
        x.import(&blk).await.unwrap();
    }
    let reg = register_tx(&alice, 0, &record(7), &genesis_hash, &keys);
    let bad = h.forge(vec![reg.clone()]);
    assert_eq!(bad.height(), A - 1);

    let decoded = Block::from_bytes(&bad.to_bytes()).unwrap();
    assert_eq!(decoded, bad, "{which}: decodes");
    let eh = honest.import(&decoded).await.unwrap_err().to_string();
    let ex = x.import(&decoded).await.unwrap_err().to_string();
    assert!(eh.contains(BELOW_A), "{eh}");
    assert_eq!(ex, eh, "{which}: X refuses it exactly as the honest node");
    for n in [&honest, &x] {
        assert_eq!(n.engine.current_height(), A - 2);
        assert!(n
            .db
            .get(cf::BLOCKS, bad.hash().as_bytes())
            .unwrap()
            .is_none());
        assert!(n.engine.halted_reason().is_none());
    }

    let height = Arc::new(AtomicU64::new(A - 2));
    let pool = |g: &Genesis| {
        Mempool::new(MempoolConfig::default()).with_registry_admission(RegistryAdmission {
            params: Arc::new(g.params.clone()),
            current_height: height.clone(),
        })
    };
    let (ph, px) = (pool(&gh), pool(&gx));
    let ah = ph.add(reg.clone()).unwrap_err().to_string();
    let ax = px.add(reg.clone()).unwrap_err().to_string();
    assert!(ah.contains("refused at admission"), "{ah}");
    assert_eq!(
        ax, ah,
        "{which}: X's admission refuses it exactly as honest"
    );
    height.store(A - 1, std::sync::atomic::Ordering::Relaxed);
    ph.add(reg.clone()).unwrap();
    px.add(reg).unwrap();
    println!("C5-OBS below A {which}: import = {ex:?}; admission = {ax:?}");
    reset();
}

#[tokio::test]
async fn mismatched_t_min_below_a_decode_import_and_admission_match_honest() {
    mismatched_below_a_matches_honest("T_min").await;
}

#[tokio::test]
async fn mismatched_window_below_a_decode_import_and_admission_match_honest() {
    mismatched_below_a_matches_honest("W").await;
}

#[tokio::test]
async fn mismatched_threshold_below_a_decode_import_and_admission_match_honest() {
    mismatched_below_a_matches_honest("threshold").await;
}

/// R(A) with an empty registry: the root at A folds P(A), then
/// BLAKE3(`D_REGISTRY_STATE` ‖ 0u64), after the account position and before
/// the parent accumulator.
#[tokio::test]
async fn the_root_at_a_with_an_empty_registry_folds_r_empty() {
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    for i in 0..A - 1 {
        b.produce(vec![transfer(&w.alice, w.bob.address(), 1, i)]);
    }
    let blk = b.next(vec![transfer(&w.alice, w.bob.address(), 1, A - 1)]);
    assert_eq!(blk.height(), A);
    let parent = b.state.state_root();
    let supply = sumchain_state::supply::SupplyStore::new(b.db.clone())
        .state_digest()
        .unwrap();
    let exec = b
        .executor
        .execute_block(&blk, parent, &b.validators)
        .unwrap();
    let root_a = exec.computed_root();
    let (executed, _, _) = exec.into_parts();
    let receipts = executed.receipts().to_vec();
    drop(executed);
    let mut p = D_REGISTRY_PARAMS.to_vec();
    // P(h) commits both limits first (owner 2026-10-26), from the one source.
    p.extend_from_slice(&REGISTRY_LIMITS.max_records.to_be_bytes());
    p.extend_from_slice(&REGISTRY_LIMITS.max_ops_per_block.to_be_bytes());
    p.push(1);
    p.extend_from_slice(&GOV_BPS.to_be_bytes());
    p.push(1);
    p.extend_from_slice(&T_MIN.to_be_bytes());
    p.extend_from_slice(&WINDOW.to_be_bytes());
    // `Hash::hash` is BLAKE3 (`sumchain-wire/src/hash.rs`).
    let r_empty = Hash::hash(&[D_REGISTRY_STATE, &0u64.to_be_bytes()].concat());
    let tail = [Hash::hash(&p).as_bytes().as_slice(), r_empty.as_bytes()].concat();
    assert_eq!(
        root_a,
        expected_root(&blk, &receipts, supply, &tail, parent),
        "A: P(A) and R_empty folded"
    );
    let produced = b.produce(blk.transactions.clone());
    assert_eq!(produced.header.state_root, root_a);
}

/// `n` valid records seeded as rows straight into `db` (a fixture: no
/// transaction stores them), each a `RegistryRecordV1` under its own id.
fn seed_records(db: &Database, n: u64) {
    for i in 0..n {
        let mut id = [0xEE; 32];
        id[..8].copy_from_slice(&i.to_be_bytes());
        let rec = RegistryRecordV1 { id, ..record(0) };
        db.put(
            cf::STATE,
            &registry_record_key(&id),
            &rec.try_encode().unwrap(),
        )
        .unwrap();
    }
}

/// A register at A, through the PoA import, with `seeded` records already
/// stored on the producer and on the node. Returns the node's receipt, whether
/// the register's row exists, and the sender's nonce.
async fn register_at_a_with(seeded: u64) -> (sumchain_primitives::Receipt, bool, u64) {
    verify_roots();
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let node = Node::new(&w.g);
    let genesis_hash = b.head.hash();
    for _ in 1..A {
        let blk = b.produce(vec![]);
        node.import(&blk).await.unwrap();
    }
    seed_records(&b.db, seeded);
    seed_records(&node.db, seeded);
    let reg = register_tx(&w.alice, 0, &record(7), &genesis_hash, &w.keys);
    let at_a = b.produce(vec![reg.clone()]);
    node.import(&at_a).await.unwrap();
    assert_eq!(node.engine.current_height(), A);
    assert_eq!(node.state.state_root(), at_a.header.state_root);
    let receipt = ReceiptStore::new(&node.db)
        .get(&reg.hash())
        .unwrap()
        .expect("a receipt");
    let out = (
        receipt,
        node.registry_row(7).is_some(),
        node.state.get_nonce(&w.alice.address()).unwrap(),
    );
    reset();
    out
}

/// The size bound through the PoA import: with `MAX_REGISTRY_RECORDS` records
/// stored, a register at A is refused 303 (fee and nonce settle, no row); with
/// one fewer, the same register succeeds.
#[tokio::test]
async fn a_register_at_a_at_the_size_limit_is_refused_303_through_poa_import() {
    let (at_limit, stored, nonce) = register_at_a_with(MAX_REGISTRY_RECORDS).await;
    assert_eq!(at_limit.status, TxStatus::Failed(303), "{at_limit:?}");
    assert_eq!(at_limit.fee_paid, 1_000);
    assert!(!stored, "no row at the limit");
    assert_eq!(nonce, 1);
    let (below, stored, nonce) = register_at_a_with(MAX_REGISTRY_RECORDS - 1).await;
    assert_eq!(below.status, TxStatus::Success, "{below:?}");
    assert!(stored);
    assert_eq!(nonce, 1);
    println!(
        "C5-OBS size bound: at {MAX_REGISTRY_RECORDS} = {at_limit:?}; at one fewer = {below:?}"
    );
}

/// A storage failure in the registry dispatch is a block-execution failure,
/// never a receipt. A row of the wrong shape under the register's id, written
/// into the importing node only, makes it refuse the producer's block at A as
/// an aborted transaction: no receipt, no row written, head unchanged.
#[tokio::test]
async fn a_storage_error_in_the_registry_dispatch_aborts_the_block_never_a_receipt() {
    verify_roots();
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let node = Node::new(&w.g);
    let genesis_hash = b.head.hash();
    for _ in 1..A {
        let blk = b.produce(vec![]);
        node.import(&blk).await.unwrap();
    }
    node.db
        .put(
            cf::STATE,
            &registry_record_key(&[7; 32]),
            &[0xBA, 0xD0, 0x0F],
        )
        .unwrap();
    let reg = register_tx(&w.alice, 0, &record(7), &genesis_hash, &w.keys);
    let at_a = b.produce(vec![reg.clone()]);
    let before = rows(&node.db);
    let err = node.import(&at_a).await.unwrap_err().to_string();
    let retry = node.import(&at_a).await.unwrap_err().to_string();
    println!(
        "C5-OBS storage error: import = {err:?}; retry = {retry:?}; head = {}; halted = {:?}",
        node.engine.current_height(),
        node.engine.halted_reason()
    );
    assert!(
        err.contains("transaction 0 in this block could not be executed"),
        "{err}"
    );
    assert!(err.contains("registry record"), "{err}");
    assert_eq!(retry, err);
    assert_eq!(node.engine.current_height(), A - 1);
    assert!(ReceiptStore::new(&node.db)
        .get(&reg.hash())
        .unwrap()
        .is_none());
    assert_eq!(rows(&node.db), before, "nothing written");
    assert!(node.engine.halted_reason().is_none());
    reset();
}

// ── the per-block cap (#348 README §12.1 (b)), PROPOSED value 8 ──────────────

const CAP: &str = "registry operations above the per-block cap";

/// `n` registers from `from`, nonces `first..first + n`, ids 20, 21, ….
fn registers(
    from: &KeyPair,
    first: u64,
    n: u8,
    genesis_hash: &Hash,
    keys: &[KeyPair],
) -> Vec<SignedTransaction> {
    (0..n)
        .map(|i| register_tx(from, first + i as u64, &record(20 + i), genesis_hash, keys))
        .collect()
}

/// PoA import at A: a block with 8 registry operations is accepted (8
/// `Success` receipts); one with 9 is refused whole, with no receipt, fee,
/// nonce or state change.
#[tokio::test]
async fn the_per_block_cap_accepts_8_and_refuses_9_on_poa_import() {
    verify_roots();
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let node = Node::new(&w.g);
    let genesis_hash = b.head.hash();
    for _ in 1..A {
        let blk = b.produce(vec![]);
        node.import(&blk).await.unwrap();
    }
    let nine = registers(&w.alice, 0, 9, &genesis_hash, &w.keys);

    let mut probe = Builder::new(&w.g, &w.keys, 0);
    for h in 1..A {
        probe.follow(&BlockStore::new(&b.db).get_by_height(h).unwrap().unwrap());
    }
    let bad = probe.forge(nine.clone());
    assert_eq!(bad.height(), A);
    let before = rows(&node.db);
    let err = node.import(&bad).await.unwrap_err().to_string();
    assert!(err.contains(CAP), "{err}");
    let retry = node.import(&bad).await.unwrap_err().to_string();
    assert_eq!(retry, err);
    assert_eq!(node.engine.current_height(), A - 1);
    assert_eq!(rows(&node.db), before, "no receipt, fee, nonce or state");
    assert!(node.engine.halted_reason().is_none());

    let eight = nine[..8].to_vec();
    let at_a = b.produce(eight.clone());
    node.import(&at_a).await.unwrap();
    assert_eq!(node.engine.current_height(), A);
    for tx in &eight {
        let r = ReceiptStore::new(&node.db)
            .get(&tx.hash())
            .unwrap()
            .unwrap();
        assert_eq!(r.status, TxStatus::Success, "{r:?}");
    }
    assert_eq!(node.state.get_nonce(&w.alice.address()).unwrap(), 8);
    assert!(node.registry_row(27).is_some() && node.registry_row(28).is_none());
    println!("C5-OBS cap PoA import: 9 at A = {err:?}; 8 at A accepted");
    reset();
}

/// The reorg path: a longer branch whose interior block at A carries 9
/// registry operations is refused before unwinding, and the canonical chain
/// is unchanged. A longer branch with 8 at A is replayed across A (roots
/// verified at every height) and adopted.
#[tokio::test]
async fn reorg_import_and_replay_refuse_9_registry_ops_at_a_and_adopt_8() {
    verify_roots();
    let w = world(Some(A));
    let mut x = Builder::new(&w.g, &w.keys, 0);
    let node = Node::new(&w.g);
    let genesis_hash = x.head.hash();
    let shared = x.produce(vec![transfer(&w.alice, w.bob.address(), 1, 0)]);
    node.import(&shared).await.unwrap();
    for _ in 2..=A {
        let blk = x.produce(vec![]);
        node.import(&blk).await.unwrap();
    }
    assert_eq!(node.engine.current_height(), A);
    let nine = registers(&w.alice, 1, 9, &genesis_hash, &w.keys);

    let mut y = Builder::new(&w.g, &w.keys, 1);
    y.follow(&shared);
    let mut branch = Vec::new();
    for _ in 2..A {
        branch.push(y.produce(vec![]));
    }
    branch.push(y.forge(nine.clone()));
    assert_eq!(branch.last().unwrap().height(), A);
    for _ in 0..3 {
        branch.push(y.forge(vec![]));
    }
    let before = rows_without_archive(&node.db, &branch);
    let head = node.engine.best_block_hash();
    let err = feed_branch(&node, &branch).await.unwrap_err().to_string();
    assert!(err.contains(CAP), "{err}");
    assert_eq!(
        rows_without_archive(&node.db, &branch),
        before,
        "the canonical chain moved"
    );
    assert_eq!(node.engine.best_block_hash(), head);

    let mut z = Builder::new(&w.g, &w.keys, 2);
    z.follow(&shared);
    let mut good = Vec::new();
    for _ in 2..A {
        good.push(z.produce(vec![]));
    }
    good.push(z.produce(nine[..8].to_vec()));
    good.push(z.produce(vec![]));
    feed_branch(&node, &good)
        .await
        .expect("the branch is adopted");
    assert_eq!(node.engine.best_block_hash(), good.last().unwrap().hash());
    assert_eq!(node.state.state_root(), z.state.state_root());
    for b in &good {
        let stored = BlockStore::new(&node.db)
            .get_by_height(b.height())
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.header.state_root,
            b.header.state_root,
            "height {}",
            b.height()
        );
    }
    for tx in &nine[..8] {
        let r = ReceiptStore::new(&node.db)
            .get(&tx.hash())
            .unwrap()
            .unwrap();
        assert_eq!((r.status, r.block_height), (TxStatus::Success, A));
    }
    assert!(ReceiptStore::new(&node.db)
        .get(&nine[8].hash())
        .unwrap()
        .is_none());
    println!("C5-OBS cap reorg: 9 at A = {err:?}; 8 at A adopted");
    reset();
}

/// The producer and the mempool, through the real engine. One validator and
/// ten funded senders, one register each (the mempool orders by fee, so one
/// sender per register keeps nonces out of it). At head + 1 = A, admission
/// takes all 10 (none refused for the count). The block at A includes 8, and
/// an independent node accepts it. The 2 left stay pending, and the next
/// block includes them.
#[tokio::test]
async fn the_producer_includes_8_and_the_mempool_keeps_the_rest_pending() {
    verify_roots();
    let keys = vec![key(1)];
    let senders: Vec<KeyPair> = (0..10u8).map(|i| key(0x70 + i)).collect();
    let funded: Vec<&KeyPair> = senders.iter().collect();
    let g = genesis(&keys, &funded, params(Some(A)));
    let dir = TempDir::new().unwrap();
    let db = Arc::new(Database::open_default(dir.path()).unwrap());
    let state = Arc::new(StateManager::new(db.clone(), CHAIN_ID));
    let height = Arc::new(AtomicU64::new(0));
    let pool = Arc::new(
        Mempool::new(MempoolConfig::default()).with_registry_admission(RegistryAdmission {
            params: Arc::new(g.params.clone()),
            current_height: height.clone(),
        }),
    );
    let engine = PoAEngine::new(db.clone(), state.clone(), pool.clone(), &g, Some(key(1))).unwrap();
    let genesis_block = engine.init_genesis(&g).unwrap();
    let follower = Node::new(&g);
    for _ in 1..A {
        let blk = engine.propose_block(vec![]).await.unwrap();
        follower.import(&blk).await.unwrap();
    }
    height.store(A - 1, std::sync::atomic::Ordering::Relaxed);

    let ten: Vec<SignedTransaction> = senders
        .iter()
        .enumerate()
        .map(|(i, s)| register_tx(s, 0, &record(20 + i as u8), &genesis_block.hash(), &keys))
        .collect();
    for tx in &ten {
        pool.add(tx.clone())
            .expect("admission refuses none for the count");
    }
    assert_eq!(pool.len(), 10);

    let at_a = engine
        .propose_block(pool.select_for_block(100))
        .await
        .unwrap();
    assert_eq!(at_a.height(), A);
    assert_eq!(at_a.transactions.len(), 8, "the producer includes 8");
    follower
        .import(&at_a)
        .await
        .expect("the capped block is valid");
    assert_eq!(pool.len(), 2, "the other 2 stay pending");

    height.store(A, std::sync::atomic::Ordering::Relaxed);
    let next = engine
        .propose_block(pool.select_for_block(100))
        .await
        .unwrap();
    assert_eq!(next.transactions.len(), 2);
    follower.import(&next).await.unwrap();
    assert_eq!(pool.len(), 0);
    for tx in &ten {
        let r = ReceiptStore::new(&follower.db)
            .get(&tx.hash())
            .unwrap()
            .unwrap();
        assert_eq!(r.status, TxStatus::Success, "{r:?}");
    }
    println!(
        "C5-OBS cap producer: block A carried {}, block A+1 carried {}; pool after A = 2",
        at_a.transactions.len(),
        next.transactions.len()
    );
    reset();
}

/// The selection itself: from A at most 8, a skipped operation takes its
/// sender's later transactions, another sender's transfer is unaffected.
#[test]
fn the_producer_selection_keeps_8_and_skips_the_rest_with_the_sender_tail() {
    let w = world(Some(A));
    let gh = Hash::new([0x47; 32]);
    let mut txs = registers(&w.alice, 0, 9, &gh, &w.keys);
    txs.push(transfer(&w.alice, w.bob.address(), 1, 9));
    txs.push(transfer(&w.bob, w.alice.address(), 1, 0));
    let selected =
        sumchain_state::registry_ingress::select_registry_ops_for_block(&w.g.params, A, txs);
    assert_eq!(selected.len(), 9, "8 registers and bob's transfer");
    assert_eq!(
        selected
            .iter()
            .filter(|t| t.sender() == w.bob.address())
            .count(),
        1
    );
    let below = sumchain_state::registry_ingress::select_registry_ops_for_block(
        &w.g.params,
        A - 1,
        registers(&w.alice, 0, 3, &gh, &w.keys),
    );
    assert!(below.is_empty(), "below A none");
}

// ── the freeze (#348 README §17 (a)): comparison and rollback persistence ────

/// The 41-byte record, the startup comparison (README §17 (a), revised: no
/// row means nothing frozen yet, at any head), and that the row survives a
/// plain operator rollback below A. The row is written here with `db.put`,
/// standing in for the first publish at or above A; the publish-batch write,
/// the startup and acknowledgement refusals and the recovery rollback are
/// covered by the tests that follow.
#[tokio::test]
async fn the_freeze_check_refuses_a_changed_value_even_after_a_rollback_below_a() {
    use sumchain_state::registry_ingress::{
        check_registry_freeze, registry_freeze_record, REGISTRY_FREEZE_META_KEY,
    };
    verify_roots();
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let node = Node::new(&w.g);
    for _ in 1..=A + 1 {
        let blk = b.produce(vec![]);
        node.import(&blk).await.unwrap();
    }
    let record = registry_freeze_record(&w.g.params, A).unwrap();
    assert_eq!(record.len(), 41);
    node.db
        .put(cf::META, REGISTRY_FREEZE_META_KEY, &record)
        .unwrap();
    let stored = |n: &Node| n.db.get(cf::META, REGISTRY_FREEZE_META_KEY).unwrap();

    assert_eq!(node.engine.current_height(), A + 1);
    check_registry_freeze(&w.g.params, stored(&node).as_deref()).expect("unchanged values start");
    for which in ["T_min", "W", "threshold"] {
        let e = check_registry_freeze(&mismatched(which), stored(&node).as_deref()).unwrap_err();
        assert!(e.contains("frozen at activation"), "{which}: {e}");
    }

    // A rollback below A: the row stays, so the freeze does too.
    let node = node.rolled_back(&w.g, A - 2);
    assert_eq!(node.engine.current_height(), A - 2);
    assert_eq!(
        stored(&node),
        Some(record.clone()),
        "the rollback leaves the row"
    );
    for which in ["T_min", "W", "threshold"] {
        let e = check_registry_freeze(&mismatched(which), stored(&node).as_deref()).unwrap_err();
        println!("C5-OBS freeze after rollback to A-2, {which}: {e:?}");
    }
    check_registry_freeze(&w.g.params, stored(&node).as_deref()).unwrap();

    // No row (before the first verified import, at any head): nothing is
    // frozen, start continues. An unreadable row is refused.
    assert!(check_registry_freeze(&mismatched("W"), None).is_ok());
    assert!(check_registry_freeze(&w.g.params, None).is_ok());
    assert!(check_registry_freeze(&w.g.params, Some(&record[..40])).is_err());
    reset();
}

// ── the revised freeze rule: bind at the first publish at or above A ─────────

const FROZEN: &str = "frozen at activation";

fn freeze_row_of(p: &ChainParams, first_height: u64) -> Vec<u8> {
    sumchain_state::registry_ingress::registry_freeze_record(p, first_height).unwrap()
}

/// The next block, produced by whichever of `nodes` holds the slot and
/// imported by every other one (each must accept it).
async fn step(nodes: &[&Node], g: &Genesis) -> Block {
    let validators = g.validator_pubkeys().unwrap();
    let height = nodes[0].engine.current_height() + 1;
    let slot = validators[(height % validators.len() as u64) as usize];
    let proposer = nodes
        .iter()
        .find(|n| n.key.map(|k| pk(&KeyPair::from_bytes(k))) == Some(slot))
        .expect("the slot holder is one of the nodes");
    let blk = proposer.engine.propose_block(vec![]).await.unwrap();
    for n in nodes {
        if n.engine.current_height() < height {
            n.import(&blk).await.unwrap();
        }
    }
    blk
}

fn two_validators() -> (Vec<KeyPair>, Genesis) {
    let keys = vec![key(1), key(2)];
    let g = genesis(&keys, &[], params(Some(A)));
    (keys, g)
}

/// The proposer of A binds at its OWN publish: no row through A − 1, the row
/// (its values, first_height A) in the batch that published its block A.
#[tokio::test]
async fn the_first_proposer_at_a_binds_at_its_own_publish() {
    verify_roots();
    let (keys, g) = two_validators();
    let slot_a = g.validator_pubkeys().unwrap()[(A % 2) as usize];
    let (p_key, q_key) = if pk(&keys[0]) == slot_a {
        (1u8, 2u8)
    } else {
        (2, 1)
    };
    let p = Node::with_key(&g, Some([p_key; 32]));
    let q = Node::with_key(&g, Some([q_key; 32]));
    while p.engine.current_height() < A - 1 {
        step(&[&p, &q], &g).await;
    }
    assert!(
        p.freeze_row().is_none() && q.freeze_row().is_none(),
        "nothing bound below A"
    );
    let a = p.engine.propose_block(vec![]).await.unwrap();
    assert_eq!(a.height(), A);
    assert_eq!(
        p.freeze_row(),
        Some(freeze_row_of(&g.params, A)),
        "bound at its own publish"
    );
    assert!(
        q.freeze_row().is_none(),
        "the importer has not published A yet"
    );
    reset();
}

/// A node that only imports binds at the import that publishes its first
/// block at or above A.
#[tokio::test]
async fn the_first_importer_binds_at_its_import() {
    verify_roots();
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let node = Node::new(&w.g);
    for _ in 1..A {
        node.import(&b.produce(vec![])).await.unwrap();
    }
    assert!(node.freeze_row().is_none());
    node.import(&b.produce(vec![])).await.unwrap();
    assert_eq!(node.freeze_row(), Some(freeze_row_of(&w.g.params, A)));
    node.import(&b.produce(vec![])).await.unwrap();
    assert_eq!(
        node.freeze_row(),
        Some(freeze_row_of(&w.g.params, A)),
        "never rewritten"
    );
    reset();
}

/// Restart: the same values run; each changed value is refused at start and
/// by the acknowledgement; the same values run again afterwards.
#[tokio::test]
async fn a_bound_node_restarts_with_the_same_values_and_refuses_changed_ones() {
    verify_roots();
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let node = Node::new(&w.g);
    for _ in 1..=A + 1 {
        node.import(&b.produce(vec![])).await.unwrap();
    }
    let node = node.reopen(&w.g);
    assert_eq!(node.engine.current_height(), A + 1, "same values: runs");
    let (mut dir, key) = node.close();
    for which in ["T_min", "W", "threshold"] {
        let gx = genesis(&w.keys, &[&w.alice, &w.bob], mismatched(which));
        let (e, d) = match Node::open(dir, key, &gx) {
            Err(r) => r,
            Ok(_) => panic!("{which}: started under a changed value"),
        };
        assert!(e.contains(FROZEN), "{which}: {e}");
        dir = d;
        println!("C5-OBS freeze restart {which}: {e:?}");
    }
    let node = Node::open(dir, key, &w.g).map_err(|(e, _)| e).unwrap();
    let gx = genesis(&w.keys, &[&w.alice, &w.bob], mismatched("threshold"));
    let ack = sumchain_consensus::consensus_config::record::acknowledge(
        &node.db,
        &gx,
        node.engine.current_height(),
        Hash::ZERO,
        Hash::ZERO,
    )
    .unwrap_err()
    .to_string();
    assert!(ack.contains(FROZEN), "{ack}");
    node.import(&b.produce(vec![])).await.unwrap();
    reset();
}

/// A proposer with mismatched values holds A's slot: it binds at its own
/// block A, its peer refuses that block, and a restart under the corrected
/// values is refused (no silent switch). The explicit recovery rollback
/// removes block A and the row in one batch; under the corrected values it
/// starts, produces A again (re-signing A, only after that explicit step),
/// its peer accepts it, and both continue.
#[tokio::test]
async fn a_mismatched_proposer_binds_is_rejected_and_recovers_through_the_explicit_rollback() {
    verify_roots();
    let (keys, gh) = two_validators();
    let gx = genesis(&keys, &[], mismatched("threshold"));
    let slot_a = gh.validator_pubkeys().unwrap()[(A % 2) as usize];
    let (x_key, h_key) = if pk(&keys[0]) == slot_a {
        (1u8, 2u8)
    } else {
        (2, 1)
    };
    let x = Node::with_key(&gx, Some([x_key; 32]));
    let h = Node::with_key(&gh, Some([h_key; 32]));
    while x.engine.current_height() < A - 1 {
        step(&[&x, &h], &gh).await;
    }
    let wrong_a = x.engine.propose_block(vec![]).await.unwrap();
    assert_eq!(
        x.freeze_row(),
        Some(freeze_row_of(&gx.params, A)),
        "bound to its own values"
    );
    let refused = h.import(&wrong_a).await.unwrap_err().to_string();
    assert!(refused.contains(ROOT_MISMATCH), "{refused}");
    assert!(h.freeze_row().is_none());

    // No silent switch: the corrected values are refused while the row exists.
    let (dir, key) = x.close();
    let (e, dir) = match Node::open(dir, key, &gh) {
        Err(r) => r,
        Ok(_) => panic!("switched values with the row present"),
    };
    assert!(e.contains(FROZEN), "{e}");
    let x = Node::open(dir, key, &gx).map_err(|(e, _)| e).unwrap();

    // The explicit recovery rollback below first_height (= A).
    x.try_recovery(A - 1).expect("recovery rollback");
    assert!(x.freeze_row().is_none(), "row removed");
    let x = {
        let (dir, key) = x.close();
        Node::open(dir, key, &gh).map_err(|(e, _)| e).unwrap()
    };
    assert_eq!(
        x.engine.current_height(),
        A - 1,
        "block A removed with the row"
    );

    let right_a = x.engine.propose_block(vec![]).await.unwrap();
    assert_ne!(right_a.hash(), wrong_a.hash());
    assert_eq!(
        right_a.header.proposer_pubkey,
        wrong_a.header.proposer_pubkey
    );
    h.import(&right_a)
        .await
        .expect("the peer accepts the corrected A");
    assert_eq!(x.freeze_row(), Some(freeze_row_of(&gh.params, A)));
    assert_eq!(h.freeze_row(), Some(freeze_row_of(&gh.params, A)));
    // Synced from its peer from here on.
    for _ in 0..3 {
        step(&[&x, &h], &gh).await;
    }
    assert_eq!(x.engine.current_height(), A + 3);
    assert_eq!(x.state.state_root(), h.state.state_root());
    println!(
        "C5-OBS freeze proposer: wrong A {} refused by peer ({refused:?}); restart under corrected values: {e:?}; \
         after the recovery rollback, A re-signed as {} and accepted",
        wrong_a.hash(),
        right_a.hash()
    );
    reset();
}

/// An importer with mismatched values never publishes A (the root check
/// refuses it first), so it never binds; correcting the values and restarting
/// is enough.
#[tokio::test]
async fn a_mismatched_importer_never_binds_and_a_config_fix_plus_restart_recovers_it() {
    verify_roots();
    let w = world(Some(A));
    let gx = genesis(&w.keys, &[&w.alice, &w.bob], mismatched("W"));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let y = Node::new(&gx);
    let mut chain = Vec::new();
    for _ in 1..=A + 1 {
        chain.push(b.produce(vec![]));
    }
    for blk in &chain[..(A - 1) as usize] {
        y.import(blk).await.unwrap();
    }
    let e = y
        .import(&chain[(A - 1) as usize])
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains(ROOT_MISMATCH), "{e}");
    assert!(y.freeze_row().is_none(), "never bound");
    let y = {
        let (dir, key) = y.close();
        Node::open(dir, key, &w.g).map_err(|(e, _)| e).unwrap()
    };
    for blk in &chain[(A - 1) as usize..] {
        y.import(blk).await.unwrap();
    }
    assert_eq!(y.freeze_row(), Some(freeze_row_of(&w.g.params, A)));
    reset();
}

/// An ordinary rollback below A keeps the row: changed values stay refused,
/// and the re-import does not rewrite it. The recovery rollback refuses a
/// target at or above first_height and a database without a row; below
/// first_height it removes the row.
#[tokio::test]
async fn an_ordinary_rollback_below_a_keeps_the_record_and_the_recovery_rollback_removes_it() {
    verify_roots();
    let w = world(Some(A));
    let gx = genesis(&w.keys, &[&w.alice, &w.bob], mismatched("T_min"));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let node = Node::new(&w.g);
    let mut chain = Vec::new();
    for _ in 1..=A + 2 {
        let blk = b.produce(vec![]);
        node.import(&blk).await.unwrap();
        chain.push(blk);
    }
    let row = freeze_row_of(&w.g.params, A);
    assert_eq!(node.freeze_row(), Some(row.clone()));
    let e = node.try_recovery(A + 1).unwrap_err();
    assert!(e.contains("below the freeze record's first height"), "{e}");

    let node = node.rolled_back(&w.g, A - 2);
    assert_eq!(
        node.freeze_row(),
        Some(row.clone()),
        "an ordinary rollback keeps it"
    );
    let (dir, key) = node.close();
    let (e, dir) = match Node::open(dir, key, &gx) {
        Err(r) => r,
        Ok(_) => panic!("changed values after an ordinary rollback"),
    };
    assert!(e.contains(FROZEN), "{e}");
    let node = Node::open(dir, key, &w.g).map_err(|(e, _)| e).unwrap();
    for blk in &chain[(A - 2) as usize..] {
        node.import(blk).await.unwrap();
    }
    assert_eq!(
        node.freeze_row(),
        Some(row),
        "the re-import does not rewrite it"
    );

    node.try_recovery(A - 2)
        .expect("recovery below first_height");
    assert!(node.freeze_row().is_none());
    let e = node.try_recovery(A - 3).unwrap_err();
    assert!(e.contains("no registry freeze record"), "{e}");
    assert_eq!(
        node.db
            .get(
                cf::META,
                sumchain_state::registry_ingress::REGISTRY_GATE_PIN_META_KEY
            )
            .unwrap(),
        Some(sumchain_state::registry_ingress::registry_gate_pin(A)),
        "A pinned in the same batch"
    );
    let (dir, key) = node.close();
    // After the recovery: A stays pinned; only the three values may change.
    let moved_a = genesis(&w.keys, &[&w.alice, &w.bob], params(Some(A + 5)));
    let (e, dir) = match Node::open(dir, key, &moved_a) {
        Err(r) => r,
        Ok(_) => panic!("moved A after the recovery rollback"),
    };
    assert!(e.contains("pinned"), "{e}");
    let node = Node::open(dir, key, &gx).map_err(|(e, _)| e).unwrap();
    assert_eq!(node.engine.current_height(), A - 2);
    println!("C5-OBS freeze gate pin: {e:?}");
    reset();
}

/// One validator: it produces A through A + 3 with no peer and no deadlock,
/// binds at its own block A, restarts and produces on under the same values,
/// and refuses each changed value at start.
#[tokio::test]
async fn a_single_validator_produces_through_a_plus_3_restarts_and_refuses_changed_values() {
    verify_roots();
    let keys = vec![key(1)];
    let g = genesis(&keys, &[], params(Some(A)));
    let v = Node::with_key(&g, Some([1; 32]));
    for _ in 1..=A + 3 {
        v.engine.propose_block(vec![]).await.unwrap();
    }
    assert_eq!(v.engine.current_height(), A + 3);
    assert_eq!(v.freeze_row(), Some(freeze_row_of(&g.params, A)));
    let v = v.reopen(&g);
    v.engine.propose_block(vec![]).await.unwrap();
    assert_eq!(v.engine.current_height(), A + 4);
    let (mut dir, key) = v.close();
    for which in ["T_min", "W", "threshold"] {
        let gx = genesis(&keys, &[], mismatched(which));
        let (e, d) = match Node::open(dir, key, &gx) {
            Err(r) => r,
            Ok(_) => panic!("{which}: started under a changed value"),
        };
        assert!(e.contains(FROZEN), "{which}: {e}");
        dir = d;
    }
    let v = Node::open(dir, key, &g).map_err(|(e, _)| e).unwrap();
    assert_eq!(v.engine.current_height(), A + 4);
    reset();
}

// ── (exact) the refusals word for word (owner 2026-11-29) ────────────────────
//
// Every live chain runs with every C5 field unset: a genesis that sets one is
// refused (`GenesisError::RegistryIngressNotAllocated`). The first group is
// therefore today's behaviour. Operations 8 and 9 decode, and are refused at
// block validity, by the executor backstop, at admission and by the producer,
// at every height, changing nothing. The second group is the same refusals
// below a test-only A, and the per-block cap from A.

/// The C5 fields of every live chain: all unset.
fn live_params() -> ChainParams {
    ChainParams {
        registry_enabled_from_height: None,
        registry_min_timelock_blocks: None,
        registry_max_approval_window: None,
        registry_test_limits: None,
        ..params(None)
    }
}

fn live_world() -> World {
    let keys = vec![key(1), key(2)];
    let alice = key(0x61);
    let bob = key(0x62);
    let g = genesis(&keys, &[&alice, &bob], live_params());
    World {
        g,
        keys,
        alice,
        bob,
    }
}

fn disable_tx(
    from: &KeyPair,
    nonce: u64,
    id: u8,
    genesis_hash: &Hash,
    keys: &[KeyPair],
) -> SignedTransaction {
    let valid_until = A + 10;
    let rid = record(id).id;
    let msg = registry_disable_signing_bytes(CHAIN_ID, genesis_hash.as_bytes(), valid_until, &rid);
    let mut approvals: Vec<ValidatorApproval> = keys
        .iter()
        .map(|k| ValidatorApproval {
            pubkey: pk(k),
            signature: sign(&msg, k.private_key()).to_bytes(),
        })
        .collect();
    approvals.sort_by(|a, b| a.pubkey.cmp(&b.pubkey));
    let data = RegistryDisableV1 {
        valid_until,
        id: rid,
        approvals,
    }
    .try_encode()
    .unwrap();
    let tx = TransactionV2 {
        chain_id: CHAIN_ID,
        from: from.address(),
        fee: 1_000,
        nonce,
        payload: TxPayload::Governance(GovernanceTxData {
            operation: GovernanceOperation::RegistryDisable,
            data,
        }),
    };
    let sig = sign(tx.signing_hash().as_bytes(), from.private_key());
    SignedTransaction::new_v2(tx, *sig.as_bytes(), pk(from))
}

impl Builder {
    /// The next block carrying `txs`, signed by its proposer, with an
    /// arbitrary root; the head does not move.
    fn signed_next(&self, txs: Vec<SignedTransaction>) -> Block {
        let mut b = self.next(txs);
        b.header.state_root = Hash::new([7u8; 32]);
        let proposer = self.proposer(b.height());
        let s = sign(b.header.signing_hash().as_bytes(), proposer.private_key());
        b.header.set_signature(*s.as_bytes());
        b
    }
}

fn below_a_message(index: usize, height: u64) -> String {
    format!(
        "Block validation failed: registry operation below its activation height: \
         transaction {index} at height {height}"
    )
}

fn backstop_message(index: usize, height: u64) -> String {
    format!(
        "transaction {index} in this block could not be executed (temporarily ineligible): \
         Block validation failed: registry operation executed below its activation height \
         {height}"
    )
}

const ADMISSION_MESSAGE: &str = "Block validation failed: registry operation refused at \
     admission: the next block is below the registry activation height";

/// Operation 8 and operation 9, each from alice at nonce 0.
fn both_ops(w: &World, genesis_hash: &Hash) -> [(&'static str, SignedTransaction); 2] {
    [
        ("register", register_tx(&w.alice, 0, &record(9), genesis_hash, &w.keys)),
        ("disable", disable_tx(&w.alice, 0, 9, genesis_hash, &w.keys)),
    ]
}

#[tokio::test]
async fn gate_unset_block_validity_refuses_8_and_9_at_every_height_word_for_word() {
    let w = live_world();
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let genesis_hash = b.head.hash();
    for height in 1..=12u64 {
        for (which, op) in both_ops(&w, &genesis_hash) {
            let lead = transfer(&w.bob, w.alice.address(), 1, 0);
            for (index, txs) in [(0, vec![op.clone()]), (1, vec![lead, op.clone()])] {
                let blk = b.signed_next(txs);
                assert_eq!(blk.height(), height);
                let err = b
                    .executor
                    .validate_block(&blk, Some(&b.head), &ProposerCheck::round_robin_over(&b.validators))
                    .unwrap_err()
                    .to_string();
                assert_eq!(err, below_a_message(index, height), "{which} at {height}");
            }
        }
        b.produce(vec![]);
    }
}

#[tokio::test]
async fn gate_unset_the_executor_backstop_refuses_word_for_word_and_writes_nothing() {
    let w = live_world();
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let genesis_hash = b.head.hash();
    for _ in 0..3 {
        b.produce(vec![]);
    }
    let before = rows(&b.db);
    for (which, op) in both_ops(&w, &genesis_hash) {
        let blk = b.next(vec![transfer(&w.bob, w.alice.address(), 1, 0), op]);
        let err = match b
            .executor
            .execute_block(&blk, b.state.state_root(), &b.validators)
        {
            Ok(_) => panic!("{which}: executed with the gate unset"),
            Err(e) => e.to_string(),
        };
        assert_eq!(err, backstop_message(1, blk.height()), "{which}");
    }
    assert_eq!(rows(&b.db), before, "nothing written");
}

#[test]
fn gate_unset_admission_refuses_8_and_9_word_for_word_at_every_height() {
    let w = live_world();
    let genesis_hash = Hash::new([0x47; 32]);
    let height = Arc::new(AtomicU64::new(0));
    let pool = Mempool::new(MempoolConfig::default()).with_registry_admission(RegistryAdmission {
        params: Arc::new(w.g.params.clone()),
        current_height: height.clone(),
    });
    let bare = Mempool::new(MempoolConfig::default());
    for head in [0, A - 2, A - 1, A, 1_000_000, u64::MAX - 1, u64::MAX] {
        height.store(head, std::sync::atomic::Ordering::Relaxed);
        for (which, op) in both_ops(&w, &genesis_hash) {
            let err = pool.add(op.clone()).unwrap_err().to_string();
            assert_eq!(err, ADMISSION_MESSAGE, "{which} at head {head}");
            let err = bare.add(op).unwrap_err().to_string();
            assert_eq!(err, ADMISSION_MESSAGE, "{which}, no context");
        }
    }
    assert!(pool.is_empty() && bare.is_empty(), "nothing held");
    pool.add(transfer(&w.bob, w.alice.address(), 1, 0)).unwrap();
    assert_eq!(pool.len(), 1, "other transactions are unaffected");
}

#[test]
fn gate_unset_the_producer_skips_8_and_9_with_their_sender_tails_at_every_height() {
    let w = live_world();
    let genesis_hash = Hash::new([0x47; 32]);
    for height in [1, A - 1, A, 1_000_000, u64::MAX] {
        for (which, op) in both_ops(&w, &genesis_hash) {
            let lead = transfer(&w.bob, w.alice.address(), 1, 0);
            let tail = transfer(&w.alice, w.bob.address(), 1, 1);
            let selected = sumchain_state::registry_ingress::select_registry_ops_for_block(
                &w.g.params,
                height,
                vec![lead.clone(), op, tail],
            );
            assert_eq!(
                selected.iter().map(|t| t.hash()).collect::<Vec<_>>(),
                vec![lead.hash()],
                "{which} at {height}: the operation and alice's later transfer are skipped"
            );
        }
    }
}

#[tokio::test]
async fn gate_unset_both_import_paths_refuse_8_and_9_and_change_nothing() {
    verify_roots();
    let w = live_world();
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let node = Node::new(&w.g);
    let genesis_hash = b.head.hash();
    for _ in 0..4 {
        let blk = b.produce(vec![]);
        node.import(&blk).await.unwrap();
    }
    for (which, op) in both_ops(&w, &genesis_hash) {
        let bad = b.signed_next(vec![op.clone()]);
        let before = rows(&node.db);
        // Gossip bytes and direct import decode the same block.
        let decoded = Block::from_bytes(&bad.to_bytes()).expect("operations 8 and 9 decode");
        assert_eq!(decoded.hash(), bad.hash());
        let err = node.import(&decoded).await.unwrap_err().to_string();
        assert_eq!(
            err,
            format!("State error: {}", below_a_message(0, bad.height())),
            "{which}"
        );
        assert_eq!(node.engine.current_height(), 4, "{which}");
        assert_eq!(rows(&node.db), before, "{which}: nothing written");
        assert!(ReceiptStore::new(&node.db).get(&op.hash()).unwrap().is_none());
    }
    reset();
}

#[tokio::test]
async fn below_a_and_at_a_the_refusals_are_word_for_word() {
    let w = world(Some(A));
    let mut b = Builder::new(&w.g, &w.keys, 0);
    let genesis_hash = b.head.hash();
    for _ in 1..A - 1 {
        b.produce(vec![]);
    }
    // A − 1: block validity and the backstop.
    for (which, op) in both_ops(&w, &genesis_hash) {
        let blk = b.signed_next(vec![op.clone()]);
        assert_eq!(blk.height(), A - 1);
        let err = b
            .executor
            .validate_block(&blk, Some(&b.head), &ProposerCheck::round_robin_over(&b.validators))
            .unwrap_err()
            .to_string();
        assert_eq!(err, below_a_message(0, A - 1), "{which}");
        let blk = b.next(vec![op]);
        let err = match b
            .executor
            .execute_block(&blk, b.state.state_root(), &b.validators)
        {
            Ok(_) => panic!("{which}: executed below A"),
            Err(e) => e.to_string(),
        };
        assert_eq!(err, backstop_message(0, A - 1), "{which}");
    }
    b.produce(vec![]);
    // A: block validity accepts up to the cap and refuses one more.
    let cap = REGISTRY_LIMITS.max_ops_per_block as u64;
    let ops: Vec<SignedTransaction> = (0..=cap)
        .map(|n| register_tx(&w.alice, n, &record(10 + n as u8), &genesis_hash, &w.keys))
        .collect();
    let at_cap = b.signed_next(ops[..cap as usize].to_vec());
    assert_eq!(at_cap.height(), A);
    b.executor
        .validate_block(&at_cap, Some(&b.head), &ProposerCheck::round_robin_over(&b.validators))
        .expect("at the cap: valid");
    let over = b.signed_next(ops);
    let err = b
        .executor
        .validate_block(&over, Some(&b.head), &ProposerCheck::round_robin_over(&b.validators))
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        format!(
            "Block validation failed: registry operations above the per-block cap at height {A}: \
             {}, at most {cap}",
            cap + 1
        )
    );
}
