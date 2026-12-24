//! Planned validator maintenance (#248) at the engine level, and #252's
//! rollback, restart, reorg and crash requirements, on real on-disk RocksDB.
//!
//! Every block reaches canonical state through the real paths: `PoAEngine`
//! import (header check, execution, publication), the branch switch
//! (`branch_switch::validate_replacement` on reconstructed parent state), and
//! the operator rollback (`reorg::execute_rollback`). A restart drops every
//! handle and reopens the directory.
//!
//! Test map (#248 acceptance and #252): P1 boundaries, P3 one rule and the
//! census, R1 reorg, J1–J9 (#252), L1 liveness at n = 7 with its controls.
//!
//! The gate and a short test profile (notice 8, max window 4, cutoff 2,
//! cooldown 8) are set in parameters built in memory, which a genesis document
//! load would refuse: the mechanism is dormant.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sumchain_consensus::branch_switch::failpoints::{arm, Failpoint};
use sumchain_consensus::reorg::{execute_rollback, plan_rollback};
use sumchain_consensus::{ConsensusEngine, ConsensusQuery, PoAEngine};
use sumchain_crypto::{sign, KeyPair};
use sumchain_genesis::{ChainParams, Genesis};
use sumchain_primitives::staking::{StakingOperation, StakingTxData};
use sumchain_primitives::validator_maintenance::{
    reason, ValidatorMaintenanceCancelV1, ValidatorMaintenanceV1,
};
use sumchain_primitives::{Block, BlockHeader, Hash, SignedTransaction, TransactionV2, TxStatus};
use sumchain_state::reorg_undo::ActivatedJournal;
use sumchain_state::validator_maintenance::{self as vm, ProposerCheck};
use sumchain_state::{BlockExecutor, Mempool, MempoolConfig, StateManager};
use sumchain_storage::db::ALL_CFS;
use sumchain_storage::journal::ActivationSource;
use sumchain_storage::subsystem_journal::SubsystemGates;
use sumchain_storage::{cf, BlockStore, Database, ReceiptStore};
use tempfile::TempDir;

const CHAIN_ID: u64 = 1337;
const NOTICE: u64 = 8;
const MAX_WINDOW: u64 = 4;
const CUTOFF: u64 = 2;
const COOLDOWN: u64 = 8;
const FEE: u128 = 10;

fn key(i: u8) -> KeyPair {
    KeyPair::from_bytes([i; 32])
}

fn copy(k: &KeyPair) -> KeyPair {
    KeyPair::from_bytes(*k.private_key().as_bytes())
}

fn pk(k: &KeyPair) -> [u8; 32] {
    *k.public_key().as_bytes()
}

fn params(gate: Option<u64>) -> ChainParams {
    ChainParams {
        application_journal_enabled_from_height: Some(1),
        finality_depth: 1_000_000,
        validator_maintenance_enabled_from_height: gate,
        validator_maintenance_test_limits: gate.map(|_| (NOTICE, MAX_WINDOW, CUTOFF, COOLDOWN)),
        ..ChainParams::default()
    }
}

/// `n` validators (seeds 1..=n), each funded, in canonical order.
fn genesis(n: u8, gate: Option<u64>) -> (Genesis, Vec<KeyPair>) {
    let keys: Vec<KeyPair> = (1..=n).map(key).collect();
    let alloc: HashMap<String, u128> = keys
        .iter()
        .map(|k| (k.address().to_base58(), 1_000_000_000u128))
        .collect();
    let g = Genesis::new(
        CHAIN_ID,
        0,
        keys.iter().map(|k| k.public_key().to_base58()).collect(),
        alloc,
        params(gate),
    );
    (g, keys)
}

fn staking_tx(k: &KeyPair, nonce: u64, op: StakingOperation, data: Vec<u8>) -> SignedTransaction {
    let tx = TransactionV2::staking(
        CHAIN_ID,
        k.address(),
        FEE,
        nonce,
        StakingTxData::new(op, data),
    );
    let sig = sign(tx.signing_hash().as_bytes(), k.private_key());
    SignedTransaction::new_v2(tx, *sig.as_bytes(), pk(k))
}

fn schedule_tx(k: &KeyPair, nonce: u64, start: u64, end: u64, sequence: u64) -> SignedTransaction {
    let p = ValidatorMaintenanceV1 {
        chain_id: CHAIN_ID,
        validator_address: *k.address().as_bytes(),
        start_height: start,
        end_height: end,
        sequence,
        reason: reason::SOFTWARE_UPGRADE,
    };
    staking_tx(
        k,
        nonce,
        StakingOperation::ScheduleMaintenance,
        p.try_encode().unwrap(),
    )
}

fn cancel_tx(k: &KeyPair, nonce: u64, sequence: u64, start: u64) -> SignedTransaction {
    let c = ValidatorMaintenanceCancelV1 {
        chain_id: CHAIN_ID,
        validator_address: *k.address().as_bytes(),
        target_sequence: sequence,
        target_start_height: start,
    };
    staking_tx(
        k,
        nonce,
        StakingOperation::CancelMaintenance,
        c.try_encode().unwrap(),
    )
}

/// The proposer of `height` from `db`'s committed state, through the one rule.
fn proposer_from(db: &Database, p: &ChainParams, set: &[[u8; 32]], height: u64) -> [u8; 32] {
    let get = |k: &[u8]| -> sumchain_state::Result<Option<Vec<u8>>> { Ok(db.get(cf::STATE, k)?) };
    ProposerCheck::at_parent_state(height, set, p, &get)
        .unwrap()
        .expected(height)
        .unwrap()
        .unwrap()
}

/// Every `vmnt/` row.
fn vmnt(db: &Database) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in db
        .iter_checked_from(cf::STATE, Some(vm::ROW_PREFIX))
        .unwrap()
    {
        let (k, v) = e.unwrap();
        if !k.starts_with(vm::ROW_PREFIX) {
            break;
        }
        out.insert(k.into_vec(), v.into_vec());
    }
    out
}

type Rows = BTreeMap<(String, Vec<u8>), Vec<u8>>;

fn rows(db: &Database) -> Rows {
    let mut out = BTreeMap::new();
    for cf_name in ALL_CFS {
        for e in db.iter_checked_from(cf_name, None).unwrap() {
            let (k, v) = e.unwrap();
            out.insert((cf_name.to_string(), k.into_vec()), v.into_vec());
        }
    }
    out
}

/// The content-addressed rows a block contributes (kept for blocks a node saw).
fn archive_keys(blocks: &[Block]) -> BTreeSet<(String, Vec<u8>)> {
    let mut out = BTreeSet::new();
    for b in blocks {
        out.insert((cf::BLOCKS.to_string(), b.hash().as_bytes().to_vec()));
        for tx in &b.transactions {
            out.insert((cf::TRANSACTIONS.to_string(), tx.hash().as_bytes().to_vec()));
        }
    }
    out
}

fn without(mut r: Rows, keys: &BTreeSet<(String, Vec<u8>)>) -> Rows {
    for k in keys {
        r.remove(k);
    }
    r
}

fn first_difference(l: &Rows, r: &Rows) -> String {
    let lk: BTreeSet<_> = l.keys().collect();
    let rk: BTreeSet<_> = r.keys().collect();
    let only_l: Vec<_> = lk.difference(&rk).take(3).collect();
    let only_r: Vec<_> = rk.difference(&lk).take(3).collect();
    let differ: Vec<_> = lk
        .intersection(&rk)
        .filter(|k| l[**k] != r[**k])
        .take(3)
        .collect();
    format!("only left: {only_l:?}; only right: {only_r:?}; values differ: {differ:?}")
}

// ── a block builder off the node under test ─────────────────────────────────

struct Builder {
    _dir: TempDir,
    db: Arc<Database>,
    state: Arc<StateManager>,
    executor: BlockExecutor,
    params: ChainParams,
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
            params: g.params.clone(),
            keys: keys.iter().map(copy).collect(),
            validators: g.validator_pubkeys().unwrap(),
            head,
            salt,
        }
    }

    /// The rightful proposer of `height` on this builder's chain.
    fn proposer(&self, height: u64) -> KeyPair {
        let want = proposer_from(&self.db, &self.params, &self.validators, height);
        copy(self.keys.iter().find(|k| pk(k) == want).unwrap())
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

    fn produce(&mut self, txs: Vec<SignedTransaction>) -> Block {
        let p = self.proposer(self.head.height() + 1);
        self.produce_signed(&p, txs)
    }

    /// Produce the next block signed by `proposer`, rightful or not.
    fn produce_signed(&mut self, proposer: &KeyPair, txs: Vec<SignedTransaction>) -> Block {
        let height = self.head.height() + 1;
        let mut b = Block::new(
            BlockHeader::new(
                self.head.hash(),
                height,
                self.head.header.timestamp + 10 + self.salt,
                Hash::ZERO,
                Hash::ZERO,
                pk(proposer),
            ),
            txs,
        );
        b.header.tx_root = b.compute_tx_root();
        let exec = self
            .executor
            .execute_block(&b, self.state.state_root(), &self.validators)
            .unwrap();
        b.header.state_root = exec.computed_root();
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

    fn produce_n(&mut self, n: u64) -> Vec<Block> {
        (0..n).map(|_| self.produce(Vec::new())).collect()
    }
}

// ── the node under test ─────────────────────────────────────────────────────

struct Node {
    dir: TempDir,
    db: Arc<Database>,
    state: Arc<StateManager>,
    engine: Arc<PoAEngine>,
    key: Option<KeyPair>,
}

impl Node {
    fn new(g: &Genesis) -> Self {
        Self::with_key(g, None)
    }

    fn with_key(g: &Genesis, key: Option<KeyPair>) -> Self {
        let dir = TempDir::new().unwrap();
        let n = Self::open(dir, g, key);
        n.engine.init_genesis(g).unwrap();
        n
    }

    fn open(dir: TempDir, g: &Genesis, key: Option<KeyPair>) -> Self {
        let db = Arc::new(Database::open_default(dir.path()).unwrap());
        let state = Arc::new(StateManager::new(db.clone(), CHAIN_ID));
        let engine = Arc::new(
            PoAEngine::new(
                db.clone(),
                state.clone(),
                Arc::new(Mempool::new(MempoolConfig::default())),
                g,
                key.as_ref().map(copy),
            )
            .unwrap(),
        );
        Self {
            dir,
            db,
            state,
            engine,
            key,
        }
    }

    /// Close every handle and reopen the same directory.
    fn restart(self, g: &Genesis) -> Self {
        let Node {
            dir,
            db,
            state,
            engine,
            key,
        } = self;
        drop(engine);
        drop(state);
        assert_eq!(
            Arc::strong_count(&db),
            1,
            "every database handle must be closed"
        );
        drop(db);
        let n = Self::open(dir, g, key);
        n.engine.load_chain().unwrap();
        n
    }

    async fn import(&self, b: &Block) -> sumchain_consensus::Result<()> {
        self.engine.import_block(b.clone()).await
    }

    async fn import_all(&self, blocks: &[Block]) {
        for b in blocks {
            self.import(b)
                .await
                .unwrap_or_else(|e| panic!("import {}: {e}", b.height()));
        }
    }

    fn head(&self) -> Block {
        BlockStore::new(&self.db).get_latest().unwrap().unwrap()
    }

    fn status(&self, tx: &SignedTransaction) -> Option<TxStatus> {
        ReceiptStore::new(&self.db)
            .get(&tx.hash())
            .unwrap()
            .map(|r| r.status)
    }
}

/// Archive a side block the way `archive_noncanonical` does.
fn archive(db: &Database, b: &Block) {
    db.put(cf::BLOCKS, b.hash().as_bytes(), &b.to_bytes())
        .unwrap();
    for tx in &b.transactions {
        db.put(cf::TRANSACTIONS, tx.hash().as_bytes(), &tx.to_bytes())
            .unwrap();
    }
}

/// Archive every block but the tip, then import the tip: the switch.
async fn feed_branch(n: &Node, branch: &[Block]) -> sumchain_consensus::Result<()> {
    let (tip, interior) = branch.split_last().unwrap();
    for b in interior {
        archive(&n.db, b);
    }
    n.import(tip).await
}

/// The operator rollback to `to`, as `sumchain rollback` runs it.
fn roll_back(n: &Node, to: u64) {
    let journals = ActivatedJournal::resolve(
        &n.db,
        ActivationSource::from_configured_height(Some(1)),
        SubsystemGates::DORMANT,
    )
    .unwrap();
    let plan = plan_rollback(&BlockStore::new(&n.db), to, 64, &journals.activation()).unwrap();
    execute_rollback(&n.db, &n.state, &plan, &journals, journals.policy()).unwrap();
}

fn journal_row(db: &Database, b: &Block) -> Option<Vec<u8>> {
    db.get(
        cf::APPLICATION_JOURNAL,
        &sumchain_storage::schema::journal_key(b.height(), &b.hash()),
    )
    .unwrap()
}

// ── P1, P3: boundaries and one rule ─────────────────────────────────────────

/// Validator index 3 schedules at height 1 the window [9, 13). Its canonical
/// order is kept; the eligible list in the window is [0, 1, 2, 4, 5, 6].
fn expected_index(h: u64, start: u64, end: u64) -> usize {
    if (start..end).contains(&h) {
        [0usize, 1, 2, 4, 5, 6][(h % 6) as usize]
    } else {
        (h % 7) as usize
    }
}

#[tokio::test]
async fn p1_p3_the_window_excludes_its_validator_at_exactly_its_heights() {
    arm(None);
    let (g, keys) = genesis(7, Some(1));
    let mut b = Builder::new(&g, &keys, 0);
    let (start, end) = (1 + NOTICE, 1 + NOTICE + MAX_WINDOW); // [9, 13)
    let sched = schedule_tx(&keys[3], 0, start, end, 0);
    let mut chain = vec![b.produce(vec![sched.clone()])];
    chain.extend(b.produce_n(15));
    let x = Node::new(&g);
    x.import_all(&chain).await;
    assert_eq!(x.status(&sched), Some(TxStatus::Success));
    let set = g.validator_pubkeys().unwrap();
    for blk in &chain {
        let h = blk.height();
        assert_eq!(
            blk.header.proposer_pubkey,
            set[expected_index(h, start, end)],
            "block {h}"
        );
    }
    // The engine's own schedule (production, RPC) agrees at every boundary.
    for h in [start - 1, start, end - 1, end, end + 1] {
        assert_eq!(
            x.engine.get_proposer(h),
            set[expected_index(h, start, end)],
            "h = {h}"
        );
    }
    // Index 3 had the static slots 10 (10 mod 7 = 3) inside the window: it is skipped.
    assert_ne!(chain[9].header.proposer_pubkey, set[3]);
    // The quorum is a function of |S|, which a window never changes.
    assert_eq!(x.engine.validators().len(), 7);
}

#[tokio::test]
async fn p1_inside_the_window_the_static_proposer_is_refused_at_import() {
    arm(None);
    let (g, keys) = genesis(7, Some(1));
    let mut b = Builder::new(&g, &keys, 0);
    let (start, end) = (1 + NOTICE, 1 + NOTICE + MAX_WINDOW);
    let mut chain = vec![b.produce(vec![schedule_tx(&keys[3], 0, start, end, 0)])];
    chain.extend(b.produce_n(start - 2)); // up to height start - 1
    let x = Node::new(&g);
    x.import_all(&chain).await;
    // Height 9: the round-robin proposer over S is index 2 (9 mod 7); the
    // eligible proposer is index 4 (9 mod 6 = 3 -> [0,1,2,4,5,6][3]).
    let wrong = b.produce_signed(&copy(&keys[2]), Vec::new());
    let e = x.import(&wrong).await.unwrap_err().to_string();
    assert!(e.contains("Invalid proposer"), "{e}");
    assert_eq!(x.head().height(), start - 1);
}

#[tokio::test]
async fn below_the_gate_the_schedule_is_round_robin_over_the_set() {
    arm(None);
    let (g, keys) = genesis(7, None);
    let mut b = Builder::new(&g, &keys, 0);
    let chain = b.produce_n(16);
    let x = Node::new(&g);
    x.import_all(&chain).await;
    let set = g.validator_pubkeys().unwrap();
    for blk in &chain {
        assert_eq!(blk.header.proposer_pubkey, set[(blk.height() % 7) as usize]);
    }
    for h in 0..40u64 {
        assert_eq!(x.engine.get_proposer(h), set[(h % 7) as usize]);
    }
    assert!(vmnt(&x.db).is_empty());
}

// ── census: every proposer computation goes through the maintenance rule ─────

fn source_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if name != "target" && name != "tests" && name != "third_party" {
                source_files(&p, out);
            }
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Outside these files no production code calls the round-robin function
/// directly; every header check takes a `ProposerCheck`, which only the
/// maintenance module builds.
#[test]
fn census_every_proposer_computation_goes_through_the_maintenance_rule() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    // file (relative to crates/) -> why a direct call there is correct.
    let allowed: BTreeMap<&str, &str> = BTreeMap::from([
        (
            "sumchain-wire/src/proposer.rs",
            "the definition and its tests",
        ),
        (
            "sumchain-wire/src/staking.rs",
            "ValidatorSet helper over a stored set, no consensus caller",
        ),
        (
            "state/src/validator_maintenance.rs",
            "the one rule: round robin over eligible_set",
        ),
        (
            "genesis/src/lib.rs",
            "height 0, the genesis block, below every gate",
        ),
        (
            "consensus/src/membership.rs",
            "dormant G5 arrival path; PoAEngine::new_with_dormant_membership refuses the gate",
        ),
    ]);
    let needle = ["round_robin", "_proposer("].concat();
    let mut files = Vec::new();
    for c in std::fs::read_dir(crates).unwrap() {
        let src = c.unwrap().path().join("src");
        if src.is_dir() {
            source_files(&src, &mut files);
        }
    }
    let mut found = BTreeSet::new();
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        if text.contains(&needle) {
            let rel = f
                .strip_prefix(crates)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            found.insert(rel);
        }
    }
    for rel in &found {
        assert!(
            allowed.contains_key(rel.as_str()),
            "{rel} calls the round-robin function directly; route it through \
             sumchain_state::validator_maintenance::ProposerCheck"
        );
    }
    // The allowlist names real call sites, so it cannot go stale silently.
    for rel in allowed.keys() {
        assert!(
            found.contains(*rel),
            "allowlisted {rel} no longer calls it; remove it"
        );
    }
}

// ── The deferred exact check completes before adoption ──────────────────────

/// A canonical chain of 1 + 3 blocks, and a longer branch from block 1 that
/// schedules validator 3's window [10, 14) and whose block 10 is signed by
/// validator 3 itself: the round-robin proposer over S (10 mod 7), excluded by
/// the window. Every block passes the pre-unwind membership check; only the
/// exact check on the reconstructed parent state can refuse block 10.
fn excluded_proposer_branch() -> (Genesis, Vec<Block>, Vec<Block>, Vec<Block>) {
    let (g, keys) = genesis(7, Some(1));
    let mut a = Builder::new(&g, &keys, 0);
    let mut b = Builder::new(&g, &keys, 1);
    let prefix = vec![a.produce(Vec::new())];
    b.follow(&prefix[0]);
    let canonical = a.produce_n(3);
    let start = 2 + NOTICE;
    let mut branch = vec![b.produce(vec![schedule_tx(&keys[3], 0, start, start + MAX_WINDOW, 0)])];
    branch.extend(b.produce_n(start - 3));
    branch.push(b.produce_signed(&copy(&keys[3]), Vec::new()));
    branch.extend(b.produce_n(2));
    (g, prefix, canonical, branch)
}

/// The deferred proposer check completes on the
/// reconstructed parent state before the branch is adopted, and a failure
/// leaves the current chain intact: head, tip, state root, the stored best
/// chain and every row, before and after a restart.
#[tokio::test]
async fn i1_a_branch_failing_the_deferred_exact_check_is_refused_before_adoption() {
    arm(None);
    let (g, prefix, canonical, branch) = excluded_proposer_branch();
    let x = Node::new(&g);
    x.import_all(&prefix).await;
    x.import_all(&canonical).await;
    let tip = canonical.last().unwrap().clone();
    let before = rows(&x.db);
    let e = feed_branch(&x, &branch).await.unwrap_err().to_string();
    assert!(e.contains("Invalid proposer"), "{e}");
    let intact = |n: &Node, what: &str| {
        assert_eq!(
            n.engine.best_block_hash(),
            tip.hash(),
            "{what}: in-memory head"
        );
        assert_eq!(n.engine.current_height(), tip.height(), "{what}: height");
        assert_eq!(
            n.state.state_root(),
            tip.header.state_root,
            "{what}: state root"
        );
        assert_eq!(n.head().hash(), tip.hash(), "{what}: stored best chain");
        assert!(
            vmnt(&n.db).is_empty(),
            "{what}: the branch's schedule never landed"
        );
        let after = without(rows(&n.db), &archive_keys(&branch));
        assert!(
            after == before,
            "{what}: {}",
            first_difference(&after, &before)
        );
    };
    intact(&x, "after the refusal");
    let x = x.restart(&g);
    intact(&x, "after a restart");
}

// ── The dormant refusal at import ───────────────────────────────────────────

fn signed_child(parent: &Block, proposer: &KeyPair, txs: Vec<SignedTransaction>) -> Block {
    let mut blk = Block::new(
        BlockHeader::new(
            parent.hash(),
            parent.height() + 1,
            parent.header.timestamp + 10,
            Hash::ZERO,
            Hash::ZERO,
            pk(proposer),
        ),
        txs,
    );
    blk.header.tx_root = blk.compute_tx_root();
    let s = sign(blk.header.signing_hash().as_bytes(), proposer.private_key());
    blk.header.set_signature(*s.as_bytes());
    blk
}

/// Below the gate (unset, or set above the height) a block
/// carrying staking operation 11 or 12 is refused at import, from its
/// rightful proposer, and the chain is unchanged.
#[tokio::test]
async fn i3_import_refuses_a_block_carrying_a_dormant_maintenance_operation() {
    arm(None);
    for gate in [None, Some(1_000)] {
        let (g, keys) = genesis(7, gate);
        let mut b = Builder::new(&g, &keys, 0);
        let chain = b.produce_n(2);
        let x = Node::new(&g);
        x.import_all(&chain).await;
        let head = x.head();
        let root = x.state.state_root();
        for tx in [
            schedule_tx(&keys[3], 0, 2_000, 2_004, 0),
            cancel_tx(&keys[3], 0, 0, 2_000),
        ] {
            let blk = signed_child(&head, &b.proposer(3), vec![tx]);
            let e = x.import(&blk).await.unwrap_err().to_string();
            assert!(
                e.contains("planned-maintenance operation below its activation height"),
                "gate {gate:?}: {e}"
            );
            assert_eq!(x.head().hash(), head.hash());
            assert_eq!(x.state.state_root(), root);
        }
    }
}

// ── Projected proposers and the horizon ─────────────────────────────────────

/// The engine projects proposers from the current head
/// state. Within `projection_horizon` (min(notice, cutoff): 100 ratified, 2
/// in this test profile) the projection is what consensus later verifies;
/// beyond it a cancel can still change the schedule, so it is a forecast.
#[tokio::test]
async fn i5_the_projection_is_exact_within_the_horizon_and_a_forecast_beyond_it() {
    arm(None);
    assert_eq!(vm::projection_horizon(&ChainParams::default()), 100);
    let (g, keys) = genesis(7, Some(1));
    let horizon = vm::projection_horizon(&g.params);
    assert_eq!(horizon, CUTOFF.min(NOTICE));
    let set = g.validator_pubkeys().unwrap();
    let mut b = Builder::new(&g, &keys, 0);
    let mut chain = vec![b.produce(vec![schedule_tx(&keys[3], 0, 9, 13, 0)])];
    chain.extend(b.produce_n(5)); // head 6; window [9, 13)
    let x = Node::new(&g);
    x.import_all(&chain).await;
    let head = x.head().height();
    assert_eq!(head, 6);
    let projected: Vec<[u8; 32]> = (head + 1..=head + 12)
        .map(|h| x.engine.get_proposer(h))
        .collect();
    // Height 7 cancels the window (7 + 2 <= 9): allowed, and past the horizon.
    let mut rest = vec![b.produce(vec![cancel_tx(&keys[3], 1, 0, 9)])];
    rest.extend(b.produce_n(11)); // heights 8..=18
    x.import_all(&rest).await;
    for d in 0..horizon as usize {
        assert_eq!(
            rest[d].header.proposer_pubkey,
            projected[d],
            "height {}: within the horizon the projection is the verified proposer",
            head + 1 + d as u64
        );
    }
    // Height 10: projected with the window (validator 3 excluded), verified
    // without it (10 mod 7 = 3, validator 3 proposes).
    assert_ne!(projected[3], set[3]);
    assert_eq!(rest[3].header.proposer_pubkey, set[3]);
}

// ── R1: reorg ───────────────────────────────────────────────────────────────

/// A shared block 1, then the canonical side carries validator 3's schedule
/// at block 2, and a longer replacement branch does not.
struct Fork {
    g: Genesis,
    prefix: Vec<Block>,
    with_schedule: Vec<Block>,
    without: Vec<Block>,
}

fn fork(with_len: u64, without_len: u64) -> Fork {
    let (g, keys) = genesis(7, Some(1));
    let mut a = Builder::new(&g, &keys, 0);
    let mut b = Builder::new(&g, &keys, 1);
    let prefix = vec![a.produce(Vec::new())];
    b.follow(&prefix[0]);
    let start = 2 + NOTICE; // [10, 14)
    let mut with_schedule =
        vec![a.produce(vec![schedule_tx(&keys[3], 0, start, start + MAX_WINDOW, 0)])];
    with_schedule.extend(a.produce_n(with_len - 1));
    let without = b.produce_n(without_len);
    Fork {
        g,
        prefix,
        with_schedule,
        without,
    }
}

#[tokio::test]
async fn r1_a_schedule_reorged_out_excludes_no_one() {
    arm(None);
    let f = fork(3, 14);
    let x = Node::new(&f.g);
    x.import_all(&f.prefix).await;
    x.import_all(&f.with_schedule).await;
    assert_eq!(vmnt(&x.db).len(), 2, "window and next-sequence rows");
    feed_branch(&x, &f.without)
        .await
        .expect("the longer branch is adopted");
    assert_eq!(x.head().hash(), f.without.last().unwrap().hash());
    assert!(
        vmnt(&x.db).is_empty(),
        "the reorged-out schedule leaves no row"
    );
    let set = f.g.validator_pubkeys().unwrap();
    for blk in &f.without {
        assert_eq!(blk.header.proposer_pubkey, set[(blk.height() % 7) as usize]);
    }
    for h in 10..14 {
        assert_eq!(x.engine.get_proposer(h), set[(h % 7) as usize], "h = {h}");
    }
}

#[tokio::test]
async fn r1_a_branch_whose_window_is_in_force_is_checked_exactly_on_its_own_parents() {
    arm(None);
    // The replacement carries the schedule and runs through the window.
    let f = fork(14, 3);
    let x = Node::new(&f.g);
    x.import_all(&f.prefix).await;
    x.import_all(&f.without).await;
    feed_branch(&x, &f.with_schedule)
        .await
        .expect("adopted; every block checked exactly");
    assert_eq!(x.head().hash(), f.with_schedule.last().unwrap().hash());
    assert_eq!(vmnt(&x.db).len(), 2);
    // A node that only ever followed that branch has the same database.
    let y = Node::new(&f.g);
    y.import_all(&f.prefix).await;
    y.import_all(&f.with_schedule).await;
    let l = without(rows(&x.db), &archive_keys(&f.without));
    let r = rows(&y.db);
    assert!(l == r, "{}", first_difference(&l, &r));
}

#[tokio::test]
async fn r1_a_branch_with_the_static_proposer_inside_its_window_is_refused_by_the_switch() {
    arm(None);
    let (g, keys) = genesis(7, Some(1));
    let mut a = Builder::new(&g, &keys, 0);
    let mut b = Builder::new(&g, &keys, 1);
    let prefix = vec![a.produce(Vec::new())];
    b.follow(&prefix[0]);
    let canonical = a.produce_n(3);
    let start = 2 + NOTICE; // [10, 14)
    let mut branch = vec![b.produce(vec![schedule_tx(&keys[3], 0, start, start + MAX_WINDOW, 0)])];
    branch.extend(b.produce_n(start - 3)); // heights 3..=start-1
                                           // Height 10, inside the window: signed by the round-robin-over-S proposer
                                           // (index 3, 10 mod 7) — the validator on maintenance — not the eligible one.
    branch.push(b.produce_signed(&copy(&keys[3]), Vec::new()));
    branch.extend(b.produce_n(2));
    let x = Node::new(&g);
    x.import_all(&prefix).await;
    x.import_all(&canonical).await;
    let before = rows(&x.db);
    let e = feed_branch(&x, &branch).await.unwrap_err().to_string();
    assert!(e.contains("Invalid proposer"), "{e}");
    assert_eq!(x.head().hash(), canonical.last().unwrap().hash());
    let after = without(rows(&x.db), &archive_keys(&branch));
    assert!(after == before, "{}", first_difference(&after, &before));
}

// ── J1–J9: #252 ─────────────────────────────────────────────────────────────

/// J1: schedule commit -> restart -> identical rows, root and eligibility.
#[tokio::test]
async fn j1_a_committed_schedule_survives_a_restart_exactly() {
    arm(None);
    let (g, keys) = genesis(7, Some(1));
    let mut b = Builder::new(&g, &keys, 0);
    let chain = vec![b.produce(vec![schedule_tx(&keys[3], 0, 9, 13, 0)])];
    let x = Node::new(&g);
    x.import_all(&chain).await;
    let (rows_before, root, nonce) = (
        vmnt(&x.db),
        x.state.state_root(),
        x.state.get_nonce(&keys[3].address()).unwrap(),
    );
    let schedule_before: Vec<[u8; 32]> = (8..15).map(|h| x.engine.get_proposer(h)).collect();
    let x = x.restart(&g);
    assert_eq!(vmnt(&x.db), rows_before);
    assert_eq!(x.state.state_root(), root);
    assert_eq!(x.state.get_nonce(&keys[3].address()).unwrap(), nonce);
    let schedule_after: Vec<[u8; 32]> = (8..15).map(|h| x.engine.get_proposer(h)).collect();
    assert_eq!(schedule_after, schedule_before);
    assert_eq!(rows_before.len(), 2);
}

/// J2: cancel commit -> rollback (operator, and branch switch) -> the window
/// and the prior nonce are restored.
#[tokio::test]
async fn j2_rolling_back_a_cancel_restores_the_window_and_nonce() {
    arm(None);
    let (g, keys) = genesis(7, Some(1));
    let mut a = Builder::new(&g, &keys, 0);
    let b1 = a.produce(vec![schedule_tx(&keys[3], 0, 9, 13, 0)]);
    let b2 = a.produce(vec![cancel_tx(&keys[3], 1, 0, 9)]);
    // Operator rollback.
    let x = Node::new(&g);
    x.import_all(&[b1.clone()]).await;
    let after_b1 = (vmnt(&x.db), x.state.state_root());
    x.import_all(&[b2.clone()]).await;
    assert_eq!(vmnt(&x.db).len(), 1, "window deleted, next-sequence kept");
    roll_back(&x, 1);
    let x = x.restart(&g);
    assert_eq!(vmnt(&x.db), after_b1.0);
    assert_eq!(x.state.state_root(), after_b1.1);
    assert_eq!(x.state.get_nonce(&keys[3].address()).unwrap(), 1);
    // Branch switch to a longer branch without the cancel.
    let mut c = Builder::new(&g, &keys, 1);
    c.follow(&b1);
    let branch = c.produce_n(3);
    let y = Node::new(&g);
    y.import_all(&[b1, b2]).await;
    feed_branch(&y, &branch).await.unwrap();
    assert_eq!(vmnt(&y.db), after_b1.0);
    assert_eq!(y.state.get_nonce(&keys[3].address()).unwrap(), 1);
}

/// J3: schedule commit -> rollback -> both rows absent (not zero).
#[tokio::test]
async fn j3_rolling_back_a_schedule_leaves_no_row() {
    arm(None);
    let (g, keys) = genesis(7, Some(1));
    let mut a = Builder::new(&g, &keys, 0);
    let b1 = a.produce(Vec::new());
    let b2 = a.produce(vec![schedule_tx(&keys[3], 0, 10, 14, 0)]);
    let x = Node::new(&g);
    x.import_all(&[b1.clone()]).await;
    let before = without(rows(&x.db), &BTreeSet::new());
    x.import_all(&[b2.clone()]).await;
    roll_back(&x, 1);
    let x = x.restart(&g);
    assert!(vmnt(&x.db).is_empty());
    assert_eq!(x.state.get_nonce(&keys[3].address()).unwrap(), 0);
    let after = without(rows(&x.db), &archive_keys(&[b2]));
    assert!(after == before, "{}", first_difference(&after, &before));
}

/// J4: pruning commit -> rollback -> the pruned row returns byte for byte.
#[tokio::test]
async fn j4_rolling_back_a_pruning_overwrite_restores_the_old_window() {
    arm(None);
    let (g, keys) = genesis(7, Some(1));
    let mut a = Builder::new(&g, &keys, 0);
    let mut chain = vec![a.produce(vec![schedule_tx(&keys[3], 0, 9, 13, 0)])];
    chain.extend(a.produce_n(11)); // heights 2..=12
                                   // Height 13 >= end: the next schedule overwrites the expired window and
                                   // moves its end into LE. start = 13 + 8 meets the notice and the cooldown.
    let prune = a.produce(vec![schedule_tx(&keys[3], 1, 21, 23, 1)]);
    let x = Node::new(&g);
    x.import_all(&chain).await;
    let before = vmnt(&x.db);
    x.import_all(&[prune.clone()]).await;
    let pruned = vmnt(&x.db);
    assert_eq!(pruned.len(), 3, "W overwritten, NS advanced, LE written");
    assert_eq!(
        pruned[&vm::last_end_key(&keys[3].address())],
        vm::encode_last_end(13)
    );
    roll_back(&x, 12);
    let x = x.restart(&g);
    assert_eq!(vmnt(&x.db), before, "the old window, NS = 1 and no LE");
}

/// J5: a multi-transaction block -> rollback -> the whole pre-block state.
#[tokio::test]
async fn j5_rolling_back_a_multi_transaction_block_restores_everything() {
    arm(None);
    let (g, keys) = genesis(7, Some(1));
    let mut a = Builder::new(&g, &keys, 0);
    let b1 = a.produce(Vec::new());
    let multi = a.produce(vec![
        schedule_tx(&keys[3], 0, 10, 14, 0),
        cancel_tx(&keys[3], 1, 0, 10),
        schedule_tx(&keys[5], 0, 11, 15, 0),
    ]);
    let x = Node::new(&g);
    x.import_all(&[b1]).await;
    let before = rows(&x.db);
    x.import_all(&[multi.clone()]).await;
    for tx in &multi.transactions {
        assert_eq!(x.status(tx), Some(TxStatus::Success));
    }
    let v = vmnt(&x.db);
    assert!(!v.contains_key(&vm::window_key(&keys[3].address())));
    assert!(v.contains_key(&vm::next_sequence_key(&keys[3].address())));
    assert!(v.contains_key(&vm::window_key(&keys[5].address())));
    roll_back(&x, 1);
    let x = x.restart(&g);
    let after = without(rows(&x.db), &archive_keys(&[multi]));
    assert!(after == before, "{}", first_difference(&after, &before));
}

/// J6: rollback -> reapply the same block -> identical root and journal bytes.
#[tokio::test]
async fn j6_reapplying_a_rolled_back_block_reproduces_root_and_journal() {
    arm(None);
    let (g, keys) = genesis(7, Some(1));
    let mut a = Builder::new(&g, &keys, 0);
    let b1 = a.produce(Vec::new());
    let b2 = a.produce(vec![schedule_tx(&keys[3], 0, 10, 14, 0)]);
    let x = Node::new(&g);
    x.import_all(&[b1, b2.clone()]).await;
    let (root, journal, rows_after) = (x.state.state_root(), journal_row(&x.db, &b2), vmnt(&x.db));
    assert!(journal.is_some());
    roll_back(&x, 1);
    let x = x.restart(&g);
    assert_eq!(
        journal_row(&x.db, &b2),
        None,
        "the journal is consumed by the rollback"
    );
    x.import_all(&[b2.clone()]).await;
    assert_eq!(x.state.state_root(), root);
    assert_eq!(journal_row(&x.db, &b2), journal);
    assert_eq!(vmnt(&x.db), rows_after);
}

/// J7: restart inside an in-force window -> identical eligibility and proposer.
#[tokio::test]
async fn j7_a_restart_inside_a_window_keeps_eligibility() {
    arm(None);
    let (g, keys) = genesis(7, Some(1));
    let mut a = Builder::new(&g, &keys, 0);
    let mut chain = vec![a.produce(vec![schedule_tx(&keys[3], 0, 9, 13, 0)])];
    chain.extend(a.produce_n(9)); // head 10, inside [9, 13)
    let rest = a.produce_n(6);
    let x = Node::new(&g);
    x.import_all(&chain).await;
    let before: Vec<[u8; 32]> = (9..15).map(|h| x.engine.get_proposer(h)).collect();
    let x = x.restart(&g);
    let after: Vec<[u8; 32]> = (9..15).map(|h| x.engine.get_proposer(h)).collect();
    assert_eq!(after, before);
    x.import_all(&rest).await; // 11..=16 continue under the same rule
    assert_eq!(x.head().height(), 16);
}

/// J8: crash and failure points of the branch switch, with maintenance rows
/// on both sides -> recoverable on reopen, never a mixture.
async fn inject(fp: Failpoint) -> (Fork, Node, Rows, sumchain_consensus::Result<()>) {
    arm(None);
    let f = fork(3, 6);
    let x = Node::new(&f.g);
    x.import_all(&f.prefix).await;
    x.import_all(&f.with_schedule).await;
    let before = rows(&x.db);
    let (tip, interior) = f.without.split_last().unwrap();
    for b in interior {
        archive(&x.db, b);
    }
    arm(Some(fp));
    let r = x.import(tip).await;
    arm(None);
    (f, x, before, r)
}

async fn old_chain_after_restart(f: &Fork, x: Node, before: &Rows) {
    let x = x.restart(&f.g);
    assert_eq!(
        x.engine.best_block_hash(),
        f.with_schedule.last().unwrap().hash()
    );
    let after = without(rows(&x.db), &archive_keys(&f.without));
    assert!(after == *before, "{}", first_difference(&after, before));
    assert_eq!(vmnt(&x.db).len(), 2);
}

async fn new_chain_after_restart(f: &Fork, x: Node) {
    let x = x.restart(&f.g);
    assert_eq!(x.engine.best_block_hash(), f.without.last().unwrap().hash());
    assert!(vmnt(&x.db).is_empty());
    let y = Node::new(&f.g);
    y.import_all(&f.prefix).await;
    y.import_all(&f.without).await;
    let l = without(rows(&x.db), &archive_keys(&f.with_schedule));
    let r = rows(&y.db);
    assert!(l == r, "{}", first_difference(&l, &r));
}

#[tokio::test]
async fn j8_a_speculative_failure_changes_nothing() {
    let (f, x, before, r) = inject(Failpoint::SpeculativeExecution(2)).await;
    assert!(r.is_err());
    old_chain_after_restart(&f, x, &before).await;
}

#[tokio::test]
async fn j8_a_failure_before_commit_changes_nothing() {
    let (f, x, before, r) = inject(Failpoint::BeforeCommit).await;
    assert!(r.is_err());
    old_chain_after_restart(&f, x, &before).await;
}

#[tokio::test]
async fn j8_a_failed_commit_changes_nothing() {
    let (f, x, before, r) = inject(Failpoint::CommitFails).await;
    assert!(r.is_err());
    old_chain_after_restart(&f, x, &before).await;
}

#[tokio::test]
async fn j8_a_crash_before_commit_recovers_the_old_chain() {
    let (f, x, before, _r) = inject(Failpoint::CrashBeforeCommit).await;
    old_chain_after_restart(&f, x, &before).await;
}

#[tokio::test]
async fn j8_a_crash_after_commit_recovers_the_new_chain() {
    let (f, x, _before, _r) = inject(Failpoint::CrashAfterCommit).await;
    new_chain_after_restart(&f, x).await;
}

/// J9: competing blocks at one height have distinct journal keys, and
/// switching a -> b -> a restores the window exactly each time.
#[tokio::test]
async fn j9_competing_blocks_at_one_height_do_not_share_a_journal() {
    arm(None);
    let (g, keys) = genesis(7, Some(1));
    let mut a = Builder::new(&g, &keys, 0);
    let mut b = Builder::new(&g, &keys, 1);
    let b1 = a.produce(Vec::new());
    b.follow(&b1);
    let a2 = a.produce(vec![schedule_tx(&keys[3], 0, 10, 14, 0)]);
    let b_branch = b.produce_n(2); // b2, b3
    let a_more = a.produce_n(2); // a3, a4
    assert_eq!(a2.height(), b_branch[0].height());
    assert_ne!(
        sumchain_storage::schema::journal_key(2, &a2.hash()),
        sumchain_storage::schema::journal_key(2, &b_branch[0].hash())
    );
    let x = Node::new(&g);
    x.import_all(&[b1, a2.clone()]).await;
    let with_window = vmnt(&x.db);
    assert_eq!(with_window.len(), 2);
    assert!(journal_row(&x.db, &a2).is_some());
    feed_branch(&x, &b_branch).await.unwrap();
    assert!(vmnt(&x.db).is_empty());
    assert!(journal_row(&x.db, &b_branch[0]).is_some());
    let mut back = vec![a2.clone()];
    back.extend(a_more);
    feed_branch(&x, &back).await.unwrap();
    assert_eq!(vmnt(&x.db), with_window);
    assert!(journal_row(&x.db, &a2).is_some());
}

// ── L1: liveness at n = 7, with its controls ────────────────────────────────

struct Net {
    keys: Vec<KeyPair>,
    nodes: Vec<Node>,
    running: Vec<bool>,
}

impl Net {
    fn new(n: u8) -> Self {
        let (g, keys) = genesis(n, Some(1));
        let nodes = keys
            .iter()
            .map(|k| Node::with_key(&g, Some(copy(k))))
            .collect();
        Net {
            running: vec![true; keys.len()],
            keys,
            nodes,
        }
    }

    fn reference(&self) -> usize {
        self.running.iter().position(|r| *r).unwrap()
    }

    /// The next block from its rightful proposer, imported by every running
    /// node. `None` is a stall: the proposer of the height is not running.
    async fn step(&self, txs: Vec<SignedTransaction>) -> Option<Block> {
        let r = self.reference();
        let height = self.nodes[r].engine.current_height() + 1;
        let want = self.nodes[r].engine.get_proposer(height);
        for (i, n) in self.nodes.iter().enumerate() {
            if self.running[i] {
                assert_eq!(
                    n.engine.get_proposer(height),
                    want,
                    "node {i} agrees on the proposer of {height}"
                );
            }
        }
        let p = self
            .keys
            .iter()
            .position(|k| pk(k) == want)
            .expect("a member proposes");
        if !self.running[p] {
            return None;
        }
        let b = self.nodes[p].engine.propose_block(txs).await.unwrap();
        assert_eq!(b.height(), height);
        for (i, n) in self.nodes.iter().enumerate() {
            if self.running[i] && i != p {
                n.import(&b)
                    .await
                    .unwrap_or_else(|e| panic!("node {i} imports {height}: {e}"));
            }
        }
        for (i, n) in self.nodes.iter().enumerate() {
            if self.running[i] {
                assert_eq!(n.head().hash(), b.hash(), "node {i} at {height}");
                assert_eq!(
                    n.state.state_root(),
                    b.header.state_root,
                    "node {i} root at {height}"
                );
            }
        }
        Some(b)
    }
}

const V: usize = 3;

#[tokio::test]
async fn l1_seven_validators_keep_producing_while_one_is_on_maintenance() {
    arm(None);
    let mut net = Net::new(7);
    let (start, end) = (1 + NOTICE, 1 + NOTICE + MAX_WINDOW); // [9, 13)
    let sched = schedule_tx(&net.keys[V], 0, start, end, 0);
    let mut produced = vec![net.step(vec![sched.clone()]).await.expect("height 1")];
    assert_eq!(net.nodes[0].status(&sched), Some(TxStatus::Success));
    while net.nodes[0].engine.current_height() + 1 < start {
        produced.push(net.step(Vec::new()).await.expect("before the window"));
    }
    // The validator goes down for its declared window.
    net.running[V] = false;
    let mut missed = Vec::new();
    for h in start..end {
        let b = net
            .step(Vec::new())
            .await
            .unwrap_or_else(|| panic!("height {h} stalled"));
        assert_ne!(b.header.proposer_pubkey, pk(&net.keys[V]));
        missed.push(b);
    }
    // It returns at `end`, catches up, and takes its next slot.
    net.running[V] = true;
    net.nodes[V].import_all(&missed).await;
    let mut took_slot = false;
    for _ in 0..14 {
        let b = net.step(Vec::new()).await.expect("after the window");
        took_slot |= b.header.proposer_pubkey == pk(&net.keys[V]);
    }
    assert!(took_slot, "the validator proposes again after its window");
    let head = net.nodes[0].head().hash();
    assert!(net.nodes.iter().all(|n| n.head().hash() == head));
}

/// Negative control: the same outage with no schedule stalls at the
/// validator's first slot, as it does today.
#[tokio::test]
async fn l1_control_without_a_schedule_the_same_outage_stalls() {
    arm(None);
    let mut net = Net::new(7);
    let start = 1 + NOTICE;
    while net.nodes[0].engine.current_height() + 1 < start {
        net.step(Vec::new()).await.expect("before the outage");
    }
    net.running[V] = false;
    let mut height = start;
    loop {
        match net.step(Vec::new()).await {
            Some(_) => height += 1,
            None => break,
        }
        assert!(height < start + 7, "a stall must come within one rotation");
    }
    assert_eq!(height % 7, V as u64, "stalled at the validator's own slot");
}

/// Control: at n = 6 the schedule is refused (below seven) and the outage
/// stalls at the validator's slot.
#[tokio::test]
async fn l1_control_at_six_the_schedule_is_refused_and_the_outage_stalls() {
    arm(None);
    let mut net = Net::new(6);
    let start = 1 + NOTICE;
    let sched = schedule_tx(&net.keys[V], 0, start, start + MAX_WINDOW, 0);
    net.step(vec![sched.clone()]).await.expect("height 1");
    assert_eq!(net.nodes[0].status(&sched), Some(TxStatus::Failed(6)));
    assert!(vmnt(&net.nodes[0].db).is_empty());
    while net.nodes[0].engine.current_height() + 1 < start {
        net.step(Vec::new()).await.expect("before the outage");
    }
    net.running[V] = false;
    let mut height = start;
    while net.step(Vec::new()).await.is_some() {
        height += 1;
        assert!(height < start + 6);
    }
    assert_eq!(height % 6, V as u64);
}
