//! Planned validator maintenance (#248): admission rules M0–M11 and C0–C6,
//! the explicit nonce advance, the rows, and the eligible-set function, on a
//! real RocksDB through the real publication path.
//!
//! Test map (#248 acceptance and the adopted rules): E1 notice, E2 window length and
//! malformed windows, E3 bond/status/quorum unchanged, E4 capacity, E5 cancel
//! cutoff, E8 replay, E9 outstanding window, E10 cooldown, E11 below seven
//! (admission point), E12 not activated, E13 corrupt rows, E14 identity, the
//! §4.3 nonce rule, P2 pinned eligible table, P4 never empty.
//!
//! The gate is opened in test-local parameters built in memory, which a
//! genesis document load would refuse (the gate is dormant).

mod common;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use common::{publish_block, seed_balance, setup_with_params, CHAIN_ID};
use sumchain_crypto::{sign, KeyPair};
use sumchain_genesis::ChainParams;
use sumchain_primitives::staking::{StakingOperation, StakingTxData};
use sumchain_primitives::validator_maintenance::{
    reason, ValidatorMaintenanceCancelV1, ValidatorMaintenanceV1,
};
use sumchain_primitives::{
    Address, Block, BlockHeader, Hash, Receipt, SignedTransaction, TransactionV2, TxStatus,
};
use sumchain_state::executor::BlockExecutor;
use sumchain_state::mempool::MaintenanceAdmission;
use sumchain_state::state::StateManager;
use sumchain_state::validator_maintenance::{
    self as vm, Decoded, MaintenanceRefusal, ProposerCheck, WindowRow,
};
use sumchain_state::{Mempool, MempoolConfig, StateError};
use sumchain_storage::{cf, Database};
use tempfile::TempDir;

const FEE: u128 = 1_000;
const FUNDS: u128 = 1_000_000_000;
/// A funded account that is not a validator.
const OUTSIDER: u8 = 0x77;

fn key(seed: u8) -> KeyPair {
    KeyPair::from_bytes([seed; 32])
}

fn gate_from(g: u64) -> ChainParams {
    ChainParams {
        validator_maintenance_enabled_from_height: Some(g),
        ..ChainParams::default()
    }
}

struct World {
    _dir: TempDir,
    db: Arc<Database>,
    state: Arc<StateManager>,
    executor: BlockExecutor,
    params: ChainParams,
    keys: Vec<KeyPair>,
    set: Vec<[u8; 32]>,
}

/// `n` validators (seeds 1..=n), every one funded, plus the funded outsider.
fn world(n: u8, params: ChainParams) -> World {
    let (state, db, dir, executor) = setup_with_params(params.clone());
    let keys: Vec<KeyPair> = (1..=n).map(key).collect();
    for k in keys.iter().chain(std::iter::once(&key(OUTSIDER))) {
        seed_balance(&db, &k.address(), FUNDS);
    }
    let set = keys.iter().map(|k| *k.public_key().as_bytes()).collect();
    World {
        _dir: dir,
        db,
        state,
        executor,
        params,
        keys,
        set,
    }
}

impl World {
    fn addr(&self, who: usize) -> Address {
        self.keys[who].address()
    }

    fn publish(&self, height: u64, txs: Vec<SignedTransaction>) -> Vec<Receipt> {
        publish_block(
            &self.state,
            &self.executor,
            height,
            &self.set[0],
            txs,
            &self.set,
        )
    }

    /// Apply one operation directly on a throw-away candidate over committed
    /// state: the exact refusal, with nothing published.
    fn apply_as(
        &self,
        height: u64,
        sender: &Address,
        set: &[[u8; 32]],
        op: Decoded,
    ) -> Result<(), MaintenanceRefusal> {
        let mut c = common::candidate(&self.db);
        let mut view = c.view();
        vm::apply(&mut view, &self.params, CHAIN_ID, sender, set, height, op)
            .expect("no storage error")
    }

    fn apply(&self, height: u64, who: usize, op: Decoded) -> Result<(), MaintenanceRefusal> {
        let sender = self.addr(who);
        let set = self.set.clone();
        self.apply_as(height, &sender, &set, op)
    }

    fn window(&self, who: usize) -> Option<WindowRow> {
        let db = &self.db;
        vm::read_window(&|k: &[u8]| Ok(db.get(cf::STATE, k)?), &self.addr(who)).unwrap()
    }

    fn nonce(&self, who: usize) -> u64 {
        self.state.get_nonce(&self.addr(who)).unwrap()
    }

    /// Every `vmnt/` row, exactly.
    fn vmnt_rows(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        family_prefix(&self.db, cf::STATE, vm::ROW_PREFIX)
    }

    fn schedule(&self, who: usize, start: u64, end: u64, sequence: u64) -> ValidatorMaintenanceV1 {
        ValidatorMaintenanceV1 {
            chain_id: CHAIN_ID,
            validator_address: *self.addr(who).as_bytes(),
            start_height: start,
            end_height: end,
            sequence,
            reason: reason::SOFTWARE_UPGRADE,
        }
    }

    fn cancel(&self, who: usize, sequence: u64, start: u64) -> ValidatorMaintenanceCancelV1 {
        ValidatorMaintenanceCancelV1 {
            chain_id: CHAIN_ID,
            validator_address: *self.addr(who).as_bytes(),
            target_sequence: sequence,
            target_start_height: start,
        }
    }

    fn schedule_tx(
        &self,
        who: usize,
        nonce: u64,
        fee: u128,
        p: ValidatorMaintenanceV1,
    ) -> SignedTransaction {
        staking_tx(
            &self.keys[who],
            nonce,
            fee,
            StakingOperation::ScheduleMaintenance,
            p.try_encode().unwrap(),
        )
    }

    fn cancel_tx(
        &self,
        who: usize,
        nonce: u64,
        fee: u128,
        c: ValidatorMaintenanceCancelV1,
    ) -> SignedTransaction {
        staking_tx(
            &self.keys[who],
            nonce,
            fee,
            StakingOperation::CancelMaintenance,
            c.try_encode().unwrap(),
        )
    }
}

fn staking_tx(
    kp: &KeyPair,
    nonce: u64,
    fee: u128,
    op: StakingOperation,
    data: Vec<u8>,
) -> SignedTransaction {
    let tx = TransactionV2::staking(
        CHAIN_ID,
        kp.address(),
        fee,
        nonce,
        StakingTxData::new(op, data),
    );
    let sig = sign(tx.signing_hash().as_bytes(), kp.private_key());
    SignedTransaction::new_v2(tx, *sig.as_bytes(), *kp.public_key().as_bytes())
}

fn family_prefix(db: &Database, family: &str, prefix: &[u8]) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in db.iter_checked_from(family, Some(prefix)).unwrap() {
        let (k, v) = entry.unwrap();
        if !k.starts_with(prefix) {
            break;
        }
        out.insert(k.into_vec(), v.into_vec());
    }
    out
}

fn family(db: &Database, name: &str) -> BTreeMap<Vec<u8>, Vec<u8>> {
    family_prefix(db, name, &[])
}

fn statuses(r: &[Receipt]) -> Vec<TxStatus> {
    r.iter().map(|r| r.status).collect()
}

// ── E1 notice ───────────────────────────────────────────────────────────────

#[test]
fn e1_the_notice_edge_is_exactly_ten_thousand_blocks() {
    let w = world(7, gate_from(1));
    let h = 100;
    assert_eq!(
        w.apply(
            h,
            0,
            Decoded::Schedule(w.schedule(0, h + 9_999, h + 10_100, 0))
        ),
        Err(MaintenanceRefusal::InsufficientNotice {
            start: h + 9_999,
            earliest: h + 10_000
        })
    );
    assert_eq!(
        w.apply(
            h,
            0,
            Decoded::Schedule(w.schedule(0, h + 10_000, h + 10_100, 0))
        ),
        Ok(())
    );
    let top = u64::MAX - 5;
    assert_eq!(
        w.apply(
            top,
            0,
            Decoded::Schedule(w.schedule(0, u64::MAX - 2, u64::MAX, 0))
        ),
        Err(MaintenanceRefusal::HeightOverflow { height: top })
    );
}

// ── E2 window length; malformed windows ─────────────────────────────────────

#[test]
fn e2_the_window_may_be_at_most_1200_blocks() {
    let w = world(7, gate_from(1));
    let s = 10_100;
    assert_eq!(
        w.apply(100, 0, Decoded::Schedule(w.schedule(0, s, s + 1_200, 0))),
        Ok(())
    );
    assert_eq!(
        w.apply(100, 0, Decoded::Schedule(w.schedule(0, s, s + 1_201, 0))),
        Err(MaintenanceRefusal::WindowTooLong {
            len: 1_201,
            max: 1_200
        })
    );
}

#[test]
fn e2_a_malformed_window_is_a_decode_error_that_makes_the_block_invalid() {
    let w = world(7, gate_from(1));
    // end == start (zero-length) and end < start, assembled as raw bytes.
    for end in [10_100u64, 10_099] {
        let mut b = w.schedule(0, 10_100, 10_200, 0).try_encode().unwrap();
        b[45..53].copy_from_slice(&end.to_le_bytes());
        let staking = StakingTxData::new(StakingOperation::ScheduleMaintenance, b.clone());
        assert!(matches!(
            vm::decode_operation(&w.params, 100, &staking),
            Err(StateError::BlockValidation(_))
        ));
        let tx = staking_tx(&w.keys[0], 0, FEE, StakingOperation::ScheduleMaintenance, b);
        let block = Block::new(
            BlockHeader::new(Hash::ZERO, 100, 1000, Hash::ZERO, Hash::ZERO, w.set[0]),
            vec![tx],
        );
        let e = w
            .executor
            .execute_block(&block, w.state.state_root(), &w.set)
            .err()
            .expect("block invalid");
        assert!(
            e.to_string().contains("Invalid maintenance schedule data"),
            "{e}"
        );
    }
    assert!(w.vmnt_rows().is_empty());
}

// ── E3 bond, status and quorum unchanged ────────────────────────────────────

#[test]
fn e3_maintenance_never_touches_bond_status_or_membership() {
    let w = world(7, gate_from(1));
    let watched = [cf::VALIDATORS, cf::DELEGATIONS, cf::UNBONDING_DELEGATIONS];
    let snapshot = |w: &World| {
        let mut m: Vec<BTreeMap<Vec<u8>, Vec<u8>>> =
            watched.iter().map(|f| family(&w.db, f)).collect();
        m.push(family_prefix(&w.db, cf::STATE, b"vset/"));
        m
    };
    let before = snapshot(&w);
    let q = vm::quorum(w.set.len() as u64);
    assert_eq!(
        statuses(&w.publish(
            100,
            vec![w.schedule_tx(0, 0, FEE, w.schedule(0, 10_100, 10_200, 0))]
        )),
        vec![TxStatus::Success]
    );
    assert_eq!(snapshot(&w), before, "after schedule");
    assert_eq!(
        statuses(&w.publish(200, vec![w.cancel_tx(0, 1, FEE, w.cancel(0, 0, 10_100))])),
        vec![TxStatus::Success]
    );
    assert_eq!(snapshot(&w), before, "after cancel");
    assert_eq!(
        vm::quorum(w.set.len() as u64),
        q,
        "the quorum reads |S|, which is unchanged"
    );
}

// ── E4 capacity ─────────────────────────────────────────────────────────────

#[test]
fn e4_capacity_at_seven_is_one_window_and_touching_windows_do_not_overlap() {
    let w = world(7, gate_from(1));
    assert_eq!(vm::capacity(7), 1);
    w.publish(
        100,
        vec![w.schedule_tx(0, 0, FEE, w.schedule(0, 10_100, 10_200, 0))],
    );
    assert_eq!(
        w.apply(101, 1, Decoded::Schedule(w.schedule(1, 10_150, 10_250, 0))),
        Err(MaintenanceRefusal::CapacityExceeded {
            at: 10_150,
            count: 2,
            cap: 1
        })
    );
    // A window that starts before A's and runs into it: counted at A's start.
    assert_eq!(
        w.apply(40, 1, Decoded::Schedule(w.schedule(1, 10_050, 10_101, 0))),
        Err(MaintenanceRefusal::CapacityExceeded {
            at: 10_100,
            count: 2,
            cap: 1
        })
    );
    // [10_200, 10_300) and [10_040, 10_100) touch A's [10_100, 10_200) and do
    // not overlap it.
    assert_eq!(
        w.apply(101, 1, Decoded::Schedule(w.schedule(1, 10_200, 10_300, 0))),
        Ok(())
    );
    assert_eq!(
        w.apply(40, 1, Decoded::Schedule(w.schedule(1, 10_040, 10_100, 0))),
        Ok(())
    );
}

#[test]
fn e4_capacity_at_ten_is_two_windows_with_an_exact_sweep() {
    let w = world(10, gate_from(1));
    assert_eq!(vm::capacity(10), 2);
    w.publish(
        100,
        vec![
            w.schedule_tx(0, 0, FEE, w.schedule(0, 10_100, 10_200, 0)),
            w.schedule_tx(1, 0, FEE, w.schedule(1, 10_300, 10_400, 0)),
        ],
    );
    // Overlaps both, which do not overlap each other: at most two at once.
    assert_eq!(
        w.apply(101, 2, Decoded::Schedule(w.schedule(2, 10_150, 10_350, 0))),
        Ok(())
    );
    w.publish(
        101,
        vec![w.schedule_tx(3, 0, FEE, w.schedule(3, 10_150, 10_250, 0))],
    );
    // Now [10_150, 10_200) holds windows 0 and 3: a third there is refused.
    assert_eq!(
        w.apply(102, 2, Decoded::Schedule(w.schedule(2, 10_120, 10_180, 0))),
        Err(MaintenanceRefusal::CapacityExceeded {
            at: 10_150,
            count: 3,
            cap: 2
        })
    );
}

// ── E5 cancel cutoff and cancel identity ────────────────────────────────────

#[test]
fn e5_a_cancel_is_accepted_until_exactly_one_hundred_blocks_before_start() {
    let w = world(7, gate_from(1));
    let s = 10_100;
    w.publish(
        100,
        vec![w.schedule_tx(0, 0, FEE, w.schedule(0, s, s + 100, 0))],
    );
    assert_eq!(
        w.apply(s - 100, 0, Decoded::Cancel(w.cancel(0, 0, s))),
        Ok(())
    );
    for h in [s - 99, s, s + 50, s + 100] {
        assert_eq!(
            w.apply(h, 0, Decoded::Cancel(w.cancel(0, 0, s))),
            Err(MaintenanceRefusal::PastCancelCutoff { latest: s - 100 }),
            "h = {h}"
        );
    }
    assert_eq!(
        w.apply(200, 0, Decoded::Cancel(w.cancel(0, 0, s + 1))),
        Err(MaintenanceRefusal::WindowMismatch {
            sequence: 0,
            start: s
        })
    );
    assert_eq!(
        w.apply(200, 0, Decoded::Cancel(w.cancel(0, 1, s))),
        Err(MaintenanceRefusal::WindowMismatch {
            sequence: 0,
            start: s
        })
    );
    assert_eq!(
        w.apply(200, 1, Decoded::Cancel(w.cancel(1, 0, s))),
        Err(MaintenanceRefusal::NoSuchWindow)
    );
    // A replayed cancel after a real one finds no window.
    w.publish(200, vec![w.cancel_tx(0, 1, FEE, w.cancel(0, 0, s))]);
    assert_eq!(w.window(0), None);
    assert_eq!(
        w.apply(201, 0, Decoded::Cancel(w.cancel(0, 0, s))),
        Err(MaintenanceRefusal::NoSuchWindow)
    );
}

// ── E8 replay; E9 outstanding; E10 cooldown ─────────────────────────────────

#[test]
fn e8_replays_are_refused_by_nonce_and_by_sequence() {
    let w = world(7, gate_from(1));
    let p = w.schedule(0, 10_100, 10_200, 0);
    let tx = w.schedule_tx(0, 0, FEE, p);
    assert_eq!(
        statuses(&w.publish(100, vec![tx.clone()])),
        vec![TxStatus::Success]
    );
    // The identical signed transaction again: the account nonce refuses it.
    assert_eq!(
        statuses(&w.publish(101, vec![tx])),
        vec![TxStatus::InvalidNonce]
    );
    // The same payload under a fresh nonce: the sequence refuses it.
    let rows = w.vmnt_rows();
    assert_eq!(
        statuses(&w.publish(102, vec![w.schedule_tx(0, 1, FEE, p)])),
        vec![TxStatus::Failed(6)]
    );
    assert_eq!(w.vmnt_rows(), rows, "a refusal writes no row");
    assert_eq!(
        w.apply(103, 0, Decoded::Schedule(p)),
        Err(MaintenanceRefusal::StaleSequence {
            expected: 1,
            got: 0
        })
    );
    assert_eq!(
        w.apply(103, 0, Decoded::Schedule(w.schedule(0, 30_000, 30_100, 2))),
        Err(MaintenanceRefusal::FutureSequence {
            expected: 1,
            got: 2
        })
    );
}

#[test]
fn e9_a_validator_has_at_most_one_outstanding_window() {
    let w = world(7, gate_from(1));
    w.publish(
        100,
        vec![w.schedule_tx(0, 0, FEE, w.schedule(0, 10_100, 10_200, 0))],
    );
    for h in [101, 10_100, 10_199] {
        assert_eq!(
            w.apply(
                h,
                0,
                Decoded::Schedule(w.schedule(0, h + 20_000, h + 20_100, 1))
            ),
            Err(MaintenanceRefusal::OutstandingWindow { end: 10_200 }),
            "h = {h}"
        );
    }
}

#[test]
fn e10_the_cooldown_edge_and_the_pruning_overwrite() {
    let w = world(7, gate_from(1));
    let (s, e) = (10_100, 10_200);
    w.publish(100, vec![w.schedule_tx(0, 0, FEE, w.schedule(0, s, e, 0))]);
    // At h = e the window has ended. start = e + 10_000 meets both the notice
    // and the cooldown exactly; one block less is refused by the notice first.
    assert_eq!(
        w.apply(
            e,
            0,
            Decoded::Schedule(w.schedule(0, e + 9_999, e + 10_100, 1))
        ),
        Err(MaintenanceRefusal::InsufficientNotice {
            start: e + 9_999,
            earliest: e + 10_000
        })
    );
    assert_eq!(
        statuses(&w.publish(
            e,
            vec![w.schedule_tx(0, 1, FEE, w.schedule(0, e + 10_000, e + 10_100, 1))]
        )),
        vec![TxStatus::Success]
    );
    let row = w.window(0).unwrap();
    assert_eq!(
        (row.sequence, row.start, row.end, row.admitted_at),
        (1, e + 10_000, e + 10_100, e)
    );
    let db = &w.db;
    let le = db
        .get(cf::STATE, &vm::last_end_key(&w.addr(0)))
        .unwrap()
        .unwrap();
    assert_eq!(
        le,
        vm::encode_last_end(e),
        "the overwritten window's end moved into LE"
    );
}

#[test]
fn e10_a_cancelled_window_starts_no_cooldown() {
    let w = world(7, gate_from(1));
    w.publish(
        100,
        vec![w.schedule_tx(0, 0, FEE, w.schedule(0, 10_100, 10_200, 0))],
    );
    w.publish(150, vec![w.cancel_tx(0, 1, FEE, w.cancel(0, 0, 10_100))]);
    assert_eq!(
        w.apply(151, 0, Decoded::Schedule(w.schedule(0, 10_151, 10_200, 1))),
        Ok(())
    );
    let db = &w.db;
    assert_eq!(
        db.get(cf::STATE, &vm::last_end_key(&w.addr(0))).unwrap(),
        None
    );
}

// ── E11 below seven (admission point) ───────────────────────────────────────

#[test]
fn e11_admission_below_seven_is_a_deterministic_refusal() {
    for n in [1u8, 5, 6] {
        let w = world(n, gate_from(1));
        assert_eq!(
            w.apply(100, 0, Decoded::Schedule(w.schedule(0, 10_100, 10_200, 0))),
            Err(MaintenanceRefusal::BelowMinimumValidatorSet { n: u64::from(n) }),
            "n = {n}"
        );
        // Included, it is a failed receipt and writes nothing.
        assert_eq!(
            statuses(&w.publish(
                100,
                vec![w.schedule_tx(0, 0, FEE, w.schedule(0, 10_100, 10_200, 0))]
            )),
            vec![TxStatus::Failed(6)]
        );
        assert!(w.vmnt_rows().is_empty());
    }
    let w = world(7, gate_from(1));
    assert_eq!(
        w.apply(100, 0, Decoded::Schedule(w.schedule(0, 10_100, 10_200, 0))),
        Ok(())
    );
}

// ── E12 not activated ───────────────────────────────────────────────────────

#[test]
fn e12_below_the_gate_a_block_carrying_either_operation_is_invalid() {
    for params in [ChainParams::default(), gate_from(1_000)] {
        let w = world(7, params);
        for tx in [
            w.schedule_tx(0, 0, FEE, w.schedule(0, 20_000, 20_100, 0)),
            w.cancel_tx(0, 0, FEE, w.cancel(0, 0, 20_000)),
        ] {
            let block = Block::new(
                BlockHeader::new(Hash::ZERO, 999, 1000, Hash::ZERO, Hash::ZERO, w.set[0]),
                vec![tx],
            );
            let e = w
                .executor
                .execute_block(&block, w.state.state_root(), &w.set)
                .err()
                .expect("invalid");
            assert!(e.to_string().contains("not activated"), "{e}");
        }
        assert_eq!(w.nonce(0), 0, "nothing was charged");
    }
    // At the gate the same bytes execute.
    let w = world(7, gate_from(1_000));
    assert_eq!(
        statuses(&w.publish(
            1_000,
            vec![w.schedule_tx(0, 0, FEE, w.schedule(0, 11_000, 11_100, 0))]
        )),
        vec![TxStatus::Success]
    );
}

#[test]
fn e12_the_mempool_refuses_below_the_gate_and_without_a_context() {
    let w = world(7, gate_from(1_000));
    let tx = w.schedule_tx(0, 0, FEE, w.schedule(0, 20_000, 20_100, 0));
    let bare = Mempool::new(MempoolConfig::default());
    assert!(matches!(
        bare.add(tx.clone()),
        Err(StateError::ValidatorMaintenanceNotActivated)
    ));
    let height = Arc::new(AtomicU64::new(998));
    let pool =
        Mempool::new(MempoolConfig::default()).with_maintenance_admission(MaintenanceAdmission {
            params: Arc::new(w.params.clone()),
            current_height: height.clone(),
        });
    assert!(matches!(
        pool.add(tx.clone()),
        Err(StateError::ValidatorMaintenanceNotActivated)
    ));
    height.store(999, std::sync::atomic::Ordering::Relaxed);
    pool.add(tx).expect("the next block is at the gate");
    // A payload that can never decode is refused permanently from the gate.
    let mut b = w.schedule(1, 20_000, 20_100, 0).try_encode().unwrap();
    b[61] = 9;
    let bad = staking_tx(&w.keys[1], 0, FEE, StakingOperation::ScheduleMaintenance, b);
    assert!(matches!(
        pool.add(bad),
        Err(StateError::TransactionPermanentlyUnincludable(_))
    ));
}

// ── E13 corrupt and stray rows ──────────────────────────────────────────────

#[test]
fn e13_a_corrupt_row_halts_eligibility_and_admission() {
    let w = world(7, gate_from(1));
    w.db.put(cf::STATE, &vm::window_key(&w.addr(3)), b"garbage")
        .unwrap();
    let db = &w.db;
    let get = |k: &[u8]| -> sumchain_state::Result<Option<Vec<u8>>> { Ok(db.get(cf::STATE, k)?) };
    assert!(matches!(
        vm::eligible_set(5, &w.set, &w.params, &get),
        Err(StateError::ValidatorMaintenanceStateCorrupt(_))
    ));
    assert!(ProposerCheck::at_parent_state(5, &w.set, &w.params, &get).is_err());
    let mut c = common::candidate(&w.db);
    let mut view = c.view();
    let r = vm::apply(
        &mut view,
        &w.params,
        CHAIN_ID,
        &w.addr(3),
        &w.set,
        5,
        Decoded::Schedule(w.schedule(3, 20_000, 20_100, 0)),
    );
    assert!(matches!(
        r,
        Err(StateError::ValidatorMaintenanceStateCorrupt(_))
    ));
}

#[test]
fn e13_rows_with_the_gate_unset_are_refused_at_startup() {
    let w = world(7, ChainParams::default());
    vm::refuse_rows_while_dormant(&w.params, &w.db).expect("no rows: fine");
    w.db.put(
        cf::STATE,
        &vm::next_sequence_key(&w.addr(0)),
        &vm::encode_next_sequence(1),
    )
    .unwrap();
    assert!(matches!(
        vm::refuse_rows_while_dormant(&w.params, &w.db),
        Err(StateError::ValidatorMaintenanceStateCorrupt(_))
    ));
    vm::refuse_rows_while_dormant(&gate_from(1), &w.db)
        .expect("with the gate set, rows are expected");
}

// ── E14 identity ────────────────────────────────────────────────────────────

#[test]
fn e14_only_a_member_may_schedule_for_itself_on_this_chain() {
    let w = world(7, gate_from(1));
    let outsider = key(OUTSIDER).address();
    let mut p = w.schedule(0, 10_100, 10_200, 0);
    p.validator_address = *outsider.as_bytes();
    assert_eq!(
        w.apply_as(100, &outsider, &w.set, Decoded::Schedule(p)),
        Err(MaintenanceRefusal::NotAValidator)
    );
    // Validator 1 naming validator 0.
    assert_eq!(
        w.apply(100, 1, Decoded::Schedule(w.schedule(0, 10_100, 10_200, 0))),
        Err(MaintenanceRefusal::NotSender)
    );
    let mut p = w.schedule(0, 10_100, 10_200, 0);
    p.chain_id = CHAIN_ID + 1;
    assert_eq!(
        w.apply(100, 0, Decoded::Schedule(p)),
        Err(MaintenanceRefusal::WrongChain {
            payload: CHAIN_ID + 1,
            tx: CHAIN_ID
        })
    );
    // Two members deriving the sender's address: fail closed.
    let mut dup = w.set.clone();
    dup[6] = dup[0];
    assert_eq!(
        w.apply_as(
            100,
            &w.addr(0),
            &dup,
            Decoded::Schedule(w.schedule(0, 10_100, 10_200, 0))
        ),
        Err(MaintenanceRefusal::AmbiguousValidatorAddress)
    );
}

// ── §4.3 the nonce advances exactly once ───────────────────────────────────

#[test]
fn the_nonce_advances_exactly_once_at_zero_and_nonzero_fee() {
    let params = ChainParams {
        min_fee: 0,
        ..gate_from(1)
    };
    let w = world(7, params);
    // Fee 0, success.
    let tx = w.schedule_tx(0, 0, 0, w.schedule(0, 10_100, 10_200, 0));
    assert_eq!(
        statuses(&w.publish(100, vec![tx.clone()])),
        vec![TxStatus::Success]
    );
    assert_eq!(w.nonce(0), 1);
    assert_eq!(
        statuses(&w.publish(101, vec![tx])),
        vec![TxStatus::InvalidNonce],
        "no replay at fee 0"
    );
    // Fee 0, semantic refusal.
    assert_eq!(
        statuses(&w.publish(
            102,
            vec![w.schedule_tx(0, 1, 0, w.schedule(0, 50_000, 50_100, 0))]
        )),
        vec![TxStatus::Failed(6)]
    );
    assert_eq!(w.nonce(0), 2);
    // Fee > 0, success and refusal: one step each, and the fee is charged.
    let before = w.state.get_balance(&w.addr(1)).unwrap();
    assert_eq!(
        statuses(&w.publish(
            103,
            vec![w.schedule_tx(1, 0, FEE, w.schedule(1, 10_300, 10_400, 0))]
        )),
        vec![TxStatus::Success]
    );
    assert_eq!(w.nonce(1), 1);
    assert_eq!(
        statuses(&w.publish(
            104,
            vec![w.schedule_tx(1, 1, FEE, w.schedule(1, 10_300, 10_400, 0))]
        )),
        vec![TxStatus::Failed(6)]
    );
    assert_eq!(w.nonce(1), 2);
    assert_eq!(w.state.get_balance(&w.addr(1)).unwrap(), before - 2 * FEE);
}

// ── P2 pinned eligible table; P4 never empty ────────────────────────────────

fn getter(
    rows: &HashMap<Vec<u8>, Vec<u8>>,
) -> impl Fn(&[u8]) -> sumchain_state::Result<Option<Vec<u8>>> + '_ {
    move |k: &[u8]| Ok(rows.get(k).cloned())
}

fn set_of(n: u8) -> Vec<[u8; 32]> {
    (1..=n).map(|i| *key(i).public_key().as_bytes()).collect()
}

fn window_row(start: u64, end: u64) -> Vec<u8> {
    WindowRow {
        sequence: 0,
        start,
        end,
        reason: 0,
        admitted_at: 0,
    }
    .encode()
}

/// The proposer of `h` with validator `index` (of n = 7) in `[start, end)`.
fn proposer_with_window(h: u64, index: usize, start: u64, end: u64) -> [u8; 32] {
    let set = set_of(7);
    let mut rows = HashMap::new();
    rows.insert(
        vm::window_key(&Address::from_public_key(&set[index])),
        window_row(start, end),
    );
    let get = getter(&rows);
    ProposerCheck::at_parent_state(h, &set, &gate_from(1), &get)
        .unwrap()
        .expected(h)
        .unwrap()
        .unwrap()
}

/// Worked out by hand from residues, not by the formula under test, so every
/// CI architecture must produce exactly these. Validator 2 is in a window;
/// the eligible list is then [0, 1, 3, 4, 5, 6].
///
/// 2^32 ≡ 4 (mod 6) and 2^64 ≡ 4 (mod 6); 2^32 ≡ 4 (mod 7).
#[test]
fn p2_the_eligible_proposer_schedule_is_pinned() {
    let set = set_of(7);
    let e = [0usize, 1, 3, 4, 5, 6];
    let table: &[(u64, u64, u64, usize)] = &[
        // (h, start, end, expected index into `set`)
        (99, 100, 106, 1),                              // before: 99 mod 7 = 1
        (100, 100, 106, e[100 % 6]),                    // 100 mod 6 = 4 -> set[5]
        (101, 100, 106, e[5]),                          // -> set[6]
        (105, 100, 106, e[3]),                          // 105 mod 6 = 3 -> set[4]
        (106, 100, 106, 1),                             // after: 106 mod 7 = 1
        ((1 << 32) + 3, 1 << 32, (1 << 32) + 10, e[1]), // (4 + 3) mod 6 = 1
        ((1 << 32) + 3, 1, 2, 0),                       // out of window: (4 + 3) mod 7 = 0
        (u64::MAX - 1, u64::MAX - 5, u64::MAX, e[2]),   // (4 - 2) mod 6 = 2 -> set[3]
    ];
    for &(h, start, end, want) in table {
        assert_eq!(proposer_with_window(h, 2, start, end), set[want], "h = {h}");
    }
    assert_eq!(e[100 % 6], 5);
}

/// P4: for every n in 7..=13 and every set of in-force windows up to the
/// capacity, the eligible list is the set minus exactly those, in order, and
/// never shorter than quorum + 1. One window over capacity honours none (S7).
#[test]
fn p4_the_eligible_list_is_never_empty() {
    for n in 7u8..=13 {
        let set = set_of(n);
        let cap = vm::capacity(u64::from(n)) as usize;
        let q = vm::quorum(u64::from(n)) as usize;
        for mask in 0u32..(1 << n) {
            let k = mask.count_ones() as usize;
            if k > cap + 1 {
                continue;
            }
            let mut rows = HashMap::new();
            for (i, v) in set.iter().enumerate() {
                if mask & (1 << i) != 0 {
                    rows.insert(
                        vm::window_key(&Address::from_public_key(v)),
                        window_row(10, 20),
                    );
                }
            }
            let get = getter(&rows);
            let eligible = vm::eligible_set(15, &set, &gate_from(1), &get).unwrap();
            if k <= cap {
                let want: Vec<[u8; 32]> = set
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) == 0)
                    .map(|(_, v)| *v)
                    .collect();
                assert_eq!(eligible, want, "n = {n}, mask = {mask:b}");
                assert!(eligible.len() > q, "n = {n}: |eligible| >= q + 1");
            } else {
                assert_eq!(eligible, set, "n = {n}: over capacity honours none");
            }
        }
    }
}

/// S7 / E11, per-height point: below seven no window is honoured.
#[test]
fn below_seven_no_window_is_honoured_at_any_height() {
    for n in [5u8, 6] {
        let set = set_of(n);
        let mut rows = HashMap::new();
        rows.insert(
            vm::window_key(&Address::from_public_key(&set[0])),
            window_row(10, 20),
        );
        let get = getter(&rows);
        assert_eq!(
            vm::eligible_set(15, &set, &gate_from(1), &get).unwrap(),
            set
        );
    }
}

/// Below the gate no row is even read: a corrupt row cannot matter.
#[test]
fn below_the_gate_eligibility_is_the_set_without_reading_rows() {
    let set = set_of(7);
    let failing = |_k: &[u8]| -> sumchain_state::Result<Option<Vec<u8>>> {
        Err(StateError::ValidatorMaintenanceStateCorrupt(
            "must not be read".into(),
        ))
    };
    assert_eq!(
        vm::eligible_set(5, &set, &ChainParams::default(), &failing).unwrap(),
        set
    );
    assert_eq!(
        vm::eligible_set(5, &set, &gate_from(6), &failing).unwrap(),
        set
    );
}

// ── the quorum the capacity rule uses ───────────────────────────────────────

/// For every validator count the certificate encodings allow, the capacity
/// quorum is the least count strictly above two-thirds of `n` (the
/// characterization `finality_foundations::certificate::quorum` is pinned to)
/// and the capacity is `n − quorum − 1`, saturating.
#[test]
fn the_capacity_quorum_is_the_least_count_above_two_thirds_for_every_n() {
    for n in 1..=u64::from(u16::MAX) {
        let q = vm::quorum(n);
        assert!(3 * q > 2 * n, "n = {n}: q = {q} is not above 2n/3");
        assert!(3 * (q - 1) <= 2 * n, "n = {n}: q - 1 is already above 2n/3");
        assert!(q <= n, "n = {n}");
        assert_eq!(vm::capacity(n), n.saturating_sub(q + 1), "n = {n}");
    }
    let table = [
        (5u64, 0u64),
        (6, 0),
        (7, 1),
        (8, 1),
        (9, 1),
        (10, 2),
        (13, 3),
    ];
    for (n, cap) in table {
        assert_eq!(vm::capacity(n), cap, "n = {n}");
    }
    assert_eq!(vm::MIN_ACTIVE_VALIDATORS, 7);
    assert_eq!(vm::RESERVED_FAULT_SLOTS, 1);
}

// ── The dormant refusal in block validation ─────────────────────────────────

/// A properly signed block at height 1 on a genesis parent, proposed by the
/// round-robin proposer of height 1 (index 1).
fn signed_block_at_1(w: &World, txs: Vec<SignedTransaction>) -> (Block, Block) {
    let parent = Block::genesis(Hash::ZERO, w.set[0], 1);
    let mut b = Block::new(
        BlockHeader::new(
            parent.hash(),
            1,
            parent.header.timestamp + 1,
            Hash::ZERO,
            Hash::ZERO,
            w.set[1],
        ),
        txs,
    );
    b.header.tx_root = b.compute_tx_root();
    let sig = sign(b.header.signing_hash().as_bytes(), w.keys[1].private_key());
    b.header.set_signature(*sig.as_bytes());
    (parent, b)
}

/// Below the gate a block carrying staking
/// operation 11 or 12 is invalid in block validation itself, before anything
/// executes, whatever its payload.
#[test]
fn i3_block_validation_refuses_a_dormant_maintenance_operation() {
    for params in [ChainParams::default(), gate_from(2)] {
        let w = world(7, params);
        let check = ProposerCheck::round_robin_over(&w.set);
        for tx in [
            w.schedule_tx(0, 0, FEE, w.schedule(0, 10_001, 10_100, 0)),
            w.cancel_tx(0, 0, FEE, w.cancel(0, 0, 10_001)),
        ] {
            let (parent, b) = signed_block_at_1(&w, vec![tx]);
            let e = w
                .executor
                .validate_block(&b, Some(&parent), &check)
                .unwrap_err()
                .to_string();
            assert!(
                e.contains(
                    "planned-maintenance operation below its activation height: transaction 0 \
                     at height 1"
                ),
                "{e}"
            );
        }
        // Positive control: the same block without it is valid.
        let (parent, b) = signed_block_at_1(&w, Vec::new());
        w.executor
            .validate_block(&b, Some(&parent), &check)
            .expect("an empty block is valid");
    }
    // At the gate the operation passes block validation; execution decides the rest.
    let w = world(7, gate_from(1));
    let (parent, b) = signed_block_at_1(
        &w,
        vec![w.schedule_tx(0, 0, FEE, w.schedule(0, 10_001, 10_100, 0))],
    );
    w.executor
        .validate_block(&b, Some(&parent), &ProposerCheck::round_robin_over(&w.set))
        .expect("valid at the gate");
    assert_eq!(
        vm::check_block_maintenance_ops(&w.params, 1, &b.transactions),
        Ok(())
    );
}
