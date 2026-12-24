//! #279, D8: the per-block loaded-code cap.
//!
//! Compiling a contract on a metered-cache miss is outside gas accounting, so
//! gas never depends on cache state. What bounds a block's compilation work is
//! the code it makes a node load: its deployed code plus the code of every
//! distinct contract it calls, measured in the parent state. The cap is decided
//! before anything executes, applies only above the metering gate, and never
//! depends on what a node's cache holds.

mod common;
use common::{fund, publish_block, setup_with_params, CHAIN_ID};

use std::collections::HashMap;
use sumc_runtime::{metering, ContractExecutor, MeteredCacheCapacity};
use sumchain_crypto::{sign, KeyPair};
use sumchain_genesis::ChainParams;
use sumchain_primitives::transaction::{ContractCallData, ContractDeployData};
use sumchain_primitives::{
    Address, Block, BlockHeader, Hash, SignedTransaction, TransactionV2, TxPayload, TxStatus,
};
use sumchain_state::{
    block_loaded_code_cap, check_block_loaded_code, loaded_code_bytes,
    select_within_block_loaded_code, StateError,
};

const FEE: u128 = 1_000;
const FUNDS: u128 = 100_000_000;
/// Data bytes per test contract: five of them load more than the 256 KiB cap,
/// four fit under it.
const DATA: usize = 60 * 1024;

/// The ratified deploy ceiling (#279, D2): a DATA-sized contract costs about
/// 38M gas to deploy at 600 gas per code byte.
const DEPLOY_CEILING: u64 = 80_000_000;

fn cap() -> u64 {
    u64::from(metering::METERED_COST_SCHEDULE.max_block_loaded_code_bytes)
}

/// The 512-byte per-contract floor (#279, D8).
fn floor() -> u64 {
    u64::from(metering::METERED_COST_SCHEDULE.min_loaded_code_bytes)
}

fn params(gate: Option<u64>) -> ChainParams {
    let mut p = ChainParams::with_contracts_enabled();
    p.contract_metering_enabled_from_height = gate;
    if gate.is_some() {
        p.max_contract_deploy_gas = Some(DEPLOY_CEILING);
    }
    p
}

fn signed(kp: &KeyPair, nonce: u64, payload: TxPayload) -> SignedTransaction {
    let tx = TransactionV2 {
        chain_id: CHAIN_ID,
        from: kp.address(),
        fee: FEE,
        nonce,
        payload,
    };
    let sig = sign(tx.signing_hash().as_bytes(), kp.private_key());
    SignedTransaction::new_v2(tx, *sig.as_bytes(), *kp.public_key().as_bytes())
}

/// A contract whose code carries `fill` bytes of data, so its length is known.
fn code(fill: u8) -> Vec<u8> {
    let data: String = std::iter::repeat_n(char::from(b'a' + fill % 26), DATA).collect();
    let wat = format!(
        r#"(module
  (memory (export "memory") 1)
  (data (i32.const 0) "{data}")
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "new") (param i32 i32) (result i32) (i32.const 0))
  (func (export "get") (param i32 i32) (result i32) (i32.const 0)))"#
    );
    wat::parse_str(wat).unwrap()
}

/// A contract like [`code`] whose `put` writes one storage row, so a block's
/// state root depends on its execution.
fn writer_code(fill: u8) -> Vec<u8> {
    let data: String = std::iter::repeat_n(char::from(b'a' + fill % 26), DATA).collect();
    let wat = format!(
        r#"(module
  (import "env" "storage_write" (func $swrite (param i32 i32 i32 i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "{data}")
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "new") (param i32 i32) (result i32) (i32.const 0))
  (func (export "put") (param i32 i32) (result i32)
    (call $swrite (i32.const 0) (i32.const 1) (i32.const 8) (i32.const 3))
    (i32.const 0)))"#
    );
    wat::parse_str(wat).unwrap()
}

fn deploy_tx(kp: &KeyPair, nonce: u64, code: Vec<u8>) -> SignedTransaction {
    deploy_tx_with_init(kp, nonce, code, "new")
}

fn deploy_tx_with_init(kp: &KeyPair, nonce: u64, code: Vec<u8>, init: &str) -> SignedTransaction {
    deploy_tx_with(kp, nonce, code, init, DEPLOY_CEILING)
}

/// A deploy declaring `gas_limit`: the ceiling above the gate, `max_contract_gas`
/// below it.
fn deploy_tx_with(
    kp: &KeyPair,
    nonce: u64,
    code: Vec<u8>,
    init: &str,
    gas_limit: u64,
) -> SignedTransaction {
    signed(
        kp,
        nonce,
        TxPayload::ContractDeploy(ContractDeployData {
            code,
            init_method: init.to_string(),
            init_args: vec![],
            value: 0,
            gas_limit,
        }),
    )
}

fn call_tx(kp: &KeyPair, nonce: u64, contract: Address) -> SignedTransaction {
    call_method_tx(kp, nonce, contract, "get")
}

fn call_method_tx(kp: &KeyPair, nonce: u64, contract: Address, method: &str) -> SignedTransaction {
    signed(
        kp,
        nonce,
        TxPayload::ContractCall(ContractCallData {
            contract,
            method: method.to_string(),
            args: vec![],
            value: 0,
            gas_limit: 1_000_000,
        }),
    )
}

fn transfer(kp: &KeyPair, nonce: u64) -> SignedTransaction {
    signed(
        kp,
        nonce,
        TxPayload::Transfer {
            to: Address::new([8u8; 20]),
            amount: 1,
        },
    )
}

fn deployer() -> KeyPair {
    KeyPair::from_bytes([0x51; 32])
}

fn caller() -> KeyPair {
    KeyPair::from_bytes([0x52; 32])
}

fn proposer() -> KeyPair {
    KeyPair::from_bytes([0x53; 32])
}

/// A fake parent-state lookup.
fn lookup(map: &HashMap<Address, u64>) -> impl FnMut(&Address) -> Result<Option<u64>, String> + '_ {
    move |a| Ok(map.get(a).copied())
}

// ── the rule, over a fake parent state ─────────────────────────────────────

#[test]
fn the_cap_applies_only_where_the_gate_is_open() {
    assert_eq!(cap(), 256 * 1024);
    let p = params(Some(5));
    assert_eq!(block_loaded_code_cap(&p, 4), None);
    assert_eq!(block_loaded_code_cap(&p, 5), Some(cap()));
    assert_eq!(block_loaded_code_cap(&params(None), u64::MAX), None);
    // Below the gate nothing is checked, however much code a block loads.
    let a = Address::new([1u8; 20]);
    let huge = HashMap::from([(a, u64::MAX)]);
    assert!(check_block_loaded_code(&p, 4, &[call_tx(&caller(), 0, a)], lookup(&huge)).is_ok());
}

#[test]
fn deploys_and_distinct_called_contracts_are_counted_once() {
    let (a, b) = (Address::new([1u8; 20]), Address::new([2u8; 20]));
    let parent = HashMap::from([(a, 100), (b, 40)]);
    let k = caller();
    let txs = vec![
        call_tx(&k, 0, a),
        call_tx(&k, 1, a), // the same contract again: nothing more
        call_tx(&k, 2, b),
        deploy_tx(&k, 3, vec![0u8; 7]),
        transfer(&k, 4), // not contract code
    ];
    // Each loaded contract counts at least the 512-byte floor.
    assert_eq!(
        loaded_code_bytes(&txs, lookup(&parent)).unwrap(),
        3 * floor()
    );
}

#[test]
fn a_contract_absent_from_the_parent_state_adds_nothing() {
    // Deployed earlier in the same block (its deploy was counted), or nowhere.
    let fresh = Address::new([9u8; 20]);
    let txs = vec![
        deploy_tx(&deployer(), 0, vec![0u8; 11]),
        call_tx(&caller(), 0, fresh),
    ];
    assert_eq!(
        loaded_code_bytes(&txs, lookup(&HashMap::new())).unwrap(),
        floor()
    );
}

#[test]
fn the_cap_is_exact_and_the_sum_is_checked_arithmetic() {
    let p = params(Some(1));
    let (a, b) = (Address::new([1u8; 20]), Address::new([2u8; 20]));
    let k = caller();
    let at = HashMap::from([(a, cap())]);
    assert!(check_block_loaded_code(&p, 1, &[call_tx(&k, 0, a)], lookup(&at)).is_ok());
    let over = HashMap::from([(a, cap()), (b, 1)]);
    let err = check_block_loaded_code(
        &p,
        1,
        &[call_tx(&k, 0, a), call_tx(&k, 1, b)],
        lookup(&over),
    )
    .unwrap_err();
    assert!(err.contains("cap"), "{err}");
    let overflow = HashMap::from([(a, u64::MAX), (b, 1)]);
    let err =
        loaded_code_bytes(&[call_tx(&k, 0, a), call_tx(&k, 1, b)], lookup(&overflow)).unwrap_err();
    assert!(err.contains("overflows"), "{err}");
}

#[test]
fn the_proposer_skips_what_does_not_fit_and_keeps_the_rest() {
    let p = params(Some(1));
    let (a, b, c) = (
        Address::new([1u8; 20]),
        Address::new([2u8; 20]),
        Address::new([3u8; 20]),
    );
    let parent = HashMap::from([(a, cap() - 2 * floor()), (b, 3 * floor()), (c, 5)]);
    let (x, y, z) = (caller(), deployer(), proposer());
    let txs = vec![
        call_tx(&x, 0, a), // fits: two floors left
        call_tx(&y, 0, b), // three floors do not fit: skipped
        transfer(&y, 1),   // y's later nonce: skipped with it
        transfer(&z, 0),   // not contract code: kept
        call_tx(&z, 1, c), // 5 bytes count one floor: fits, one floor left
        call_tx(&x, 1, a), // already loaded: free
    ];
    let hashes = |v: &[SignedTransaction]| v.iter().map(|t| t.hash()).collect::<Vec<_>>();
    let kept = select_within_block_loaded_code(&p, 1, txs.clone(), lookup(&parent));
    assert_eq!(
        hashes(&kept),
        hashes(&[
            txs[0].clone(),
            txs[3].clone(),
            txs[4].clone(),
            txs[5].clone()
        ])
    );
    assert!(check_block_loaded_code(&p, 1, &kept, lookup(&parent)).is_ok());
    // Below the gate the selection is untouched.
    assert_eq!(
        hashes(&select_within_block_loaded_code(
            &p,
            0,
            txs.clone(),
            lookup(&parent)
        )),
        hashes(&txs)
    );
}

// ── the rule in block execution ────────────────────────────────────────────

/// A chain with five deployed DATA-sized contracts (deployed across two blocks,
/// so no single block loads more than the cap), returning their addresses.
fn chain_with_five_contracts(
    gate: Option<u64>,
) -> (
    std::sync::Arc<sumchain_state::state::StateManager>,
    sumchain_state::BlockExecutor,
    tempfile::TempDir,
    Vec<Address>,
) {
    let (state, _db, ex, dir, addrs) = chain_with_five_contracts_and_db(gate);
    (state, ex, dir, addrs)
}

/// [`chain_with_five_contracts`], also returning its database.
fn chain_with_five_contracts_and_db(
    gate: Option<u64>,
) -> (
    std::sync::Arc<sumchain_state::state::StateManager>,
    std::sync::Arc<sumchain_storage::Database>,
    sumchain_state::BlockExecutor,
    tempfile::TempDir,
    Vec<Address>,
) {
    let (state, db, dir, ex) = setup_with_params(params(gate));
    fund(&db, &deployer(), FUNDS);
    fund(&db, &caller(), FUNDS);
    let pk = *proposer().public_key().as_bytes();
    let d = deployer();
    // Heights 1 and 2: metered (the ceiling) when the gate is open by then,
    // unmetered (`max_contract_gas`) otherwise.
    let gas = if gate.is_some_and(|g| g <= 1) {
        DEPLOY_CEILING
    } else {
        ChainParams::default().max_contract_gas
    };
    let receipts = publish_block(
        &state,
        &ex,
        1,
        &pk,
        (0..3)
            .map(|n| deploy_tx_with(&d, n, code(n as u8), "new", gas))
            .collect(),
        &[],
    );
    assert!(
        receipts.iter().all(|r| r.status == TxStatus::Success),
        "{receipts:?}"
    );
    let receipts = publish_block(
        &state,
        &ex,
        2,
        &pk,
        (3..5)
            .map(|n| deploy_tx_with(&d, n, code(n as u8), "new", gas))
            .collect(),
        &[],
    );
    assert!(
        receipts.iter().all(|r| r.status == TxStatus::Success),
        "{receipts:?}"
    );
    let addrs = (0..5)
        .map(|n| ContractExecutor::compute_address(&d.address(), n))
        .collect();
    (state, db, ex, dir, addrs)
}

fn block(height: u64, txs: Vec<SignedTransaction>) -> Block {
    let header = BlockHeader::new(
        Hash::ZERO,
        height,
        1000,
        Hash::ZERO,
        Hash::ZERO,
        *proposer().public_key().as_bytes(),
    );
    Block::new(header, txs)
}

fn calls(addrs: &[Address]) -> Vec<SignedTransaction> {
    let k = caller();
    addrs
        .iter()
        .enumerate()
        .map(|(i, a)| call_tx(&k, i as u64, *a))
        .collect()
}

#[test]
fn an_importer_refuses_an_over_cap_block_before_executing_it() {
    let (state, ex, _dir, addrs) = chain_with_five_contracts(Some(1));
    let one = code(0).len() as u64;
    assert!(4 * one <= cap() && 5 * one > cap(), "fixture sizes: {one}");
    let root = state.state_root();
    let nonce = state.get_nonce(&caller().address()).unwrap();

    match ex.execute_block(&block(3, calls(&addrs)), root, &[]) {
        Err(StateError::BlockValidation(m)) => assert!(m.contains("cap"), "{m}"),
        Err(e) => panic!("wrong refusal: {e}"),
        Ok(_) => panic!("an over-cap block executed"),
    }
    // Refused before anything ran: no state moved.
    assert_eq!(state.state_root(), root);
    assert_eq!(state.get_nonce(&caller().address()).unwrap(), nonce);

    // Four distinct contracts fit, and repeating one costs nothing more.
    let mut four = addrs[..4].to_vec();
    four.push(addrs[0]);
    let exec = ex
        .execute_block(&block(3, calls(&four)), root, &[])
        .expect("within the cap");
    assert!(exec
        .into_parts()
        .0
        .receipts()
        .iter()
        .all(|r| r.status == TxStatus::Success));
}

#[test]
fn below_the_gate_the_same_block_executes_as_before() {
    // The gate opens far above: the five-contract block is not capped.
    let (state, ex, _dir, addrs) = chain_with_five_contracts(Some(1_000_000));
    let exec = ex
        .execute_block(&block(3, calls(&addrs)), state.state_root(), &[])
        .expect("no cap below the gate");
    assert!(exec
        .into_parts()
        .0
        .receipts()
        .iter()
        .all(|r| r.status == TxStatus::Success));
}

#[test]
fn the_verdict_does_not_depend_on_the_cache() {
    // Node A has executed calls to every contract (warm cache); node B has not.
    let (state_a, ex_a, _da, addrs) = chain_with_five_contracts(Some(1));
    let pk = *proposer().public_key().as_bytes();
    let k = caller();
    let warm: Vec<_> = addrs[..4]
        .iter()
        .enumerate()
        .map(|(i, a)| call_tx(&k, i as u64, *a))
        .collect();
    publish_block(&state_a, &ex_a, 3, &pk, warm, &[]);
    let warm: Vec<_> = vec![call_tx(&k, 4, addrs[4])];
    publish_block(&state_a, &ex_a, 4, &pk, warm, &[]);

    let (state_b, ex_b, _db, addrs_b) = chain_with_five_contracts(Some(1));
    assert_eq!(addrs, addrs_b);
    let over = |n: u64| {
        let k = caller();
        addrs
            .iter()
            .enumerate()
            .map(|(i, a)| call_tx(&k, n + i as u64, *a))
            .collect::<Vec<_>>()
    };
    let verdict_a = ex_a
        .execute_block(&block(5, over(5)), state_a.state_root(), &[])
        .is_ok();
    let verdict_b = ex_b
        .execute_block(&block(3, over(0)), state_b.state_root(), &[])
        .is_ok();
    assert!(
        !verdict_a && !verdict_b,
        "both refuse: warm {verdict_a}, cold {verdict_b}"
    );
}

#[test]
fn the_proposer_reads_code_lengths_from_canonical_state() {
    let (_state, db, _dir, ex) = setup_with_params(params(Some(1)));
    drop(ex);
    let missing = Address::new([7u8; 20]);
    assert_eq!(
        sumchain_state::committed_contract_code_len(&db, &missing).unwrap(),
        None
    );
    let (state, ex, dir, addrs) = chain_with_five_contracts(Some(1));
    drop((state, ex));
    let db = std::sync::Arc::new(sumchain_storage::Database::open_default(dir.path()).unwrap());
    for (n, a) in addrs.iter().enumerate() {
        assert_eq!(
            sumchain_state::committed_contract_code_len(&db, a).unwrap(),
            Some(code(n as u8).len() as u64)
        );
    }
}

// ── the bound itself: what a node compiles never exceeds the measure ───────
//
// Agreeing verdicts on warm and cold nodes do not by themselves bound anything.
// These count the bytes a node actually compiles while executing a block and
// hold them to the block's loaded-code measure. The cold node is a fresh
// executor over the same database, as after a restart, so every load misses.

/// Executes `txs` as block `height` on `ex` (without committing it) and returns
/// the bytes it compiled, the block's loaded-code measure over the committed
/// parent state, and each transaction's status.
fn compiled_against_measure(
    state: &std::sync::Arc<sumchain_state::state::StateManager>,
    db: &std::sync::Arc<sumchain_storage::Database>,
    ex: &sumchain_state::BlockExecutor,
    height: u64,
    txs: Vec<SignedTransaction>,
) -> (u64, u64, Vec<TxStatus>) {
    let measure =
        loaded_code_bytes(&txs, |a| sumchain_state::committed_contract_code_len(db, a)).unwrap();
    let before = ex.contract_metered_compiled_bytes();
    let exec = ex
        .execute_block(&block(height, txs), state.state_root(), &[])
        .expect("within the cap");
    let statuses = exec
        .into_parts()
        .0
        .receipts()
        .iter()
        .map(|r| r.status.clone())
        .collect();
    (
        ex.contract_metered_compiled_bytes() - before,
        measure,
        statuses,
    )
}

#[test]
fn repeated_calls_and_a_deploy_with_its_init_compile_no_more_than_the_measure() {
    let (state, db, warm, _dir, addrs) = chain_with_five_contracts_and_db(Some(1));
    let cold = sumchain_state::BlockExecutor::new(state.clone(), db.clone(), params(Some(1)));
    let d = deployer();
    let next = state.get_nonce(&d.address()).unwrap();
    let fresh = ContractExecutor::compute_address(&d.address(), next);
    let k = caller();
    let txs = || {
        vec![
            call_tx(&k, 0, addrs[0]),
            call_tx(&k, 1, addrs[1]),
            call_tx(&k, 2, addrs[0]),
            call_tx(&k, 3, addrs[1]),
            deploy_tx(&d, next, code(9)), // compiled once; its init reuses it
            call_tx(&k, 4, fresh),        // deployed in this block: nothing more
            call_tx(&k, 5, addrs[0]),
        ]
    };
    let one = code(0).len() as u64;

    let (compiled, measure, statuses) = compiled_against_measure(&state, &db, &cold, 3, txs());
    assert!(
        statuses.iter().all(|s| *s == TxStatus::Success),
        "{statuses:?}"
    );
    assert_eq!(measure, 3 * one);
    assert_eq!(
        compiled, measure,
        "a cold node compiles each load exactly once"
    );

    // A warm node compiles only the deploy.
    let (compiled, measure_warm, _) = compiled_against_measure(&state, &db, &warm, 3, txs());
    assert_eq!(measure_warm, measure);
    assert_eq!(compiled, one);
}

#[test]
fn a_failed_deploy_does_not_make_counted_code_compile_again() {
    // Contract 0's code is deployed again, twice, with an init that does not
    // exist, so each deploy compiles and then fails. Calls to contract 0 come
    // before, between and after. Each failed deploy is counted; the calls after
    // it must find the code still compiled.
    let (state, db, _warm, _dir, addrs) = chain_with_five_contracts_and_db(Some(1));
    let cold = sumchain_state::BlockExecutor::new(state.clone(), db.clone(), params(Some(1)));
    let d = deployer();
    let next = state.get_nonce(&d.address()).unwrap();
    let k = caller();
    let txs = vec![
        call_tx(&k, 0, addrs[0]),
        deploy_tx_with_init(&d, next, code(0), "absent"),
        call_tx(&k, 1, addrs[0]),
        deploy_tx_with_init(&d, next + 1, code(0), "absent"),
        call_tx(&k, 2, addrs[0]),
    ];
    let one = code(0).len() as u64;

    let (compiled, measure, statuses) = compiled_against_measure(&state, &db, &cold, 3, txs);
    assert_eq!(statuses[1], statuses[3]);
    assert_ne!(statuses[1], TxStatus::Success, "{statuses:?}");
    assert!(
        [0, 2, 4].iter().all(|&i| statuses[i] == TxStatus::Success),
        "{statuses:?}"
    );
    assert_eq!(measure, 3 * one);
    assert_eq!(
        compiled, measure,
        "compiled {compiled} of a {measure}-byte measure"
    );
}

// ── a bounded module cache (#279) ──────────────────────────────────────────
//
// The block executor's metered-module cache is trimmed to a node-local
// capacity between blocks, least recently used first, and never while a block
// runs. With the smallest possible cache a block still compiles no more than
// its measure, and no capacity changes what any block executes to.

/// A capacity that keeps nothing past a block boundary.
fn no_cache() -> Option<MeteredCacheCapacity> {
    Some(MeteredCacheCapacity {
        max_code_bytes: 0,
        max_modules: 0,
    })
}

#[test]
fn with_no_cache_room_a_block_still_compiles_each_loaded_contract_once() {
    let (state, db, _warm, _dir, addrs) = chain_with_five_contracts_and_db(Some(1));
    let cold = sumchain_state::BlockExecutor::new(state.clone(), db.clone(), params(Some(1)));
    cold.set_contract_metered_cache_capacity(no_cache());
    let k = caller();
    // Three contracts, each called three times, interleaved.
    let txs = || {
        (0..9)
            .map(|i| call_tx(&k, i, addrs[i as usize % 3]))
            .collect::<Vec<_>>()
    };
    let one = code(0).len() as u64;
    for _ in 0..2 {
        let (compiled, measure, statuses) = compiled_against_measure(&state, &db, &cold, 3, txs());
        assert!(
            statuses.iter().all(|s| *s == TxStatus::Success),
            "{statuses:?}"
        );
        assert_eq!(measure, 3 * one);
        assert_eq!(
            compiled, measure,
            "within a block each loaded contract compiles once"
        );
        // Trimmed at the block boundary: nothing is kept for the next block,
        // which compiles again and is measured again.
        assert_eq!(cold.contract_metered_cache_usage(), (0, 0));
    }
}

#[test]
fn between_blocks_the_cache_keeps_the_most_recently_used_modules() {
    let (state, db, _warm, _dir, addrs) = chain_with_five_contracts_and_db(Some(1));
    let cold = sumchain_state::BlockExecutor::new(state.clone(), db.clone(), params(Some(1)));
    let one = code(0).len() as u64;
    cold.set_contract_metered_cache_capacity(Some(MeteredCacheCapacity {
        max_code_bytes: 2 * one,
        max_modules: 16,
    }));

    // Contracts 0, 1, 2 are loaded in that order; 1 and 2 are the most recent.
    let (compiled, _, _) = compiled_against_measure(&state, &db, &cold, 3, calls(&addrs[..3]));
    assert_eq!(compiled, 3 * one);
    assert_eq!(cold.contract_metered_cache_usage(), (2, 2 * one));

    // 1 and 2 are still compiled; 0 was evicted and compiles again.
    let (compiled, _, _) = compiled_against_measure(&state, &db, &cold, 3, calls(&addrs[1..3]));
    assert_eq!(compiled, 0);
    let (compiled, measure, _) =
        compiled_against_measure(&state, &db, &cold, 3, calls(&addrs[..1]));
    assert_eq!((compiled, measure), (one, one));
}

#[test]
fn after_every_block_the_cache_is_within_its_capacity() {
    // The setup leaves five modules cached; the bound is two.
    let (state, _db, ex, _dir, _addrs) = chain_with_five_contracts_and_db(Some(1));
    assert_eq!(ex.contract_metered_cache_usage().0, 5);
    ex.set_contract_metered_cache_capacity(Some(MeteredCacheCapacity {
        max_code_bytes: u64::MAX,
        max_modules: 2,
    }));
    let pk = *proposer().public_key().as_bytes();
    let d = deployer();
    let first = state.get_nonce(&d.address()).unwrap();
    for n in 0..4u64 {
        let receipts = publish_block(
            &state,
            &ex,
            3 + n,
            &pk,
            vec![deploy_tx(&d, first + n, code(10 + n as u8))],
            &[],
        );
        assert!(receipts.iter().all(|r| r.status == TxStatus::Success));
        assert!(
            ex.contract_metered_cache_usage().0 <= 2,
            "{:?} after block {}",
            ex.contract_metered_cache_usage(),
            3 + n
        );
    }
}

#[test]
fn cache_capacity_changes_no_outcome() {
    // The same blocks on three identical chains whose caches differ: one keeps
    // nothing, one has the default bound, one is unbounded. Receipts and state
    // roots must match block for block.
    let run = |capacity: Option<MeteredCacheCapacity>| {
        let (state, _db, ex, _dir, addrs) = chain_with_five_contracts_and_db(Some(1));
        ex.set_contract_metered_cache_capacity(capacity);
        let pk = *proposer().public_key().as_bytes();
        let (d, k) = (deployer(), caller());
        let next = state.get_nonce(&d.address()).unwrap();
        let w = ContractExecutor::compute_address(&d.address(), next);
        let blocks = vec![
            vec![
                deploy_tx(&d, next, writer_code(7)),
                call_method_tx(&k, 0, w, "put"),
                call_tx(&k, 1, addrs[0]),
            ],
            vec![
                call_tx(&k, 2, addrs[1]),
                call_method_tx(&k, 3, w, "put"),
                deploy_tx_with_init(&d, next + 1, code(0), "absent"),
                call_tx(&k, 4, addrs[0]),
            ],
            vec![
                call_tx(&k, 5, addrs[2]),
                call_tx(&k, 6, addrs[3]),
                call_method_tx(&k, 7, w, "put"),
            ],
        ];
        let mut outcomes = Vec::new();
        for (i, txs) in blocks.into_iter().enumerate() {
            let receipts = publish_block(&state, &ex, 3 + i as u64, &pk, txs, &[]);
            outcomes.push((receipts, state.state_root()));
        }
        (outcomes, ex.contract_metered_compiled_bytes())
    };
    let (none, compiled_none) = run(no_cache());
    let (default, compiled_default) = run(Some(MeteredCacheCapacity::DEFAULT));
    let (unbounded, compiled_unbounded) = run(None);
    assert!(
        none[0].0.iter().any(|r| r.status == TxStatus::Success)
            && none[1].0.iter().any(|r| r.status != TxStatus::Success),
        "the blocks exercise success and failure: {none:?}"
    );
    assert_eq!(none, default);
    assert_eq!(default, unbounded);
    assert_eq!(compiled_default, compiled_unbounded);
    assert!(
        compiled_none > compiled_default,
        "the empty cache compiled again: {compiled_none} vs {compiled_default}"
    );
}

// ── the 512-byte floor and the exact cap (#279, D8, ratified 2026-12-20) ───

#[test]
fn the_floor_raises_small_contracts_and_leaves_larger_ones() {
    assert_eq!(floor(), 512);
    let k = caller();
    let a = Address::new([1u8; 20]);
    for (len, counted) in [
        (1u64, 512u64),
        (511, 512),
        (512, 512),
        (513, 513),
        (60_000, 60_000),
    ] {
        let parent = HashMap::from([(a, len)]);
        assert_eq!(
            loaded_code_bytes(&[call_tx(&k, 0, a)], lookup(&parent)).unwrap(),
            counted,
            "call of a {len}-byte contract"
        );
        assert_eq!(
            loaded_code_bytes(
                &[deploy_tx(&k, 0, vec![0u8; len as usize])],
                lookup(&HashMap::new())
            )
            .unwrap(),
            counted,
            "deploy of {len} bytes"
        );
    }
}

/// A distinct address per index.
fn nth(i: u64) -> Address {
    let mut b = [0xaau8; 20];
    b[..8].copy_from_slice(&i.to_be_bytes());
    Address::new(b)
}

#[test]
fn many_tiny_contracts_are_held_to_cap_over_floor_distinct_loads() {
    let p = params(Some(1));
    let n = cap() / floor();
    assert_eq!(n, 512);
    // 513 contracts of 64 bytes: 32 KiB of code, far below the cap by bytes.
    let parent: HashMap<Address, u64> = (0..=n).map(|i| (nth(i), 64)).collect();
    assert!((n + 1) * 64 < cap());
    let k = caller();
    let calls = |m: u64| (0..m).map(|i| call_tx(&k, i, nth(i))).collect::<Vec<_>>();

    assert_eq!(
        loaded_code_bytes(&calls(n), lookup(&parent)).unwrap(),
        cap()
    );
    assert!(check_block_loaded_code(&p, 1, &calls(n), lookup(&parent)).is_ok());
    let err = check_block_loaded_code(&p, 1, &calls(n + 1), lookup(&parent)).unwrap_err();
    assert!(err.contains("cap"), "{err}");

    // A proposer keeps exactly 512 of the 513.
    let kept = select_within_block_loaded_code(&p, 1, calls(n + 1), lookup(&parent));
    assert_eq!(kept.len() as u64, n);
    assert!(check_block_loaded_code(&p, 1, &kept, lookup(&parent)).is_ok());

    // Calling an already-loaded contract again adds nothing.
    let mut again = calls(n);
    again.push(call_tx(&k, n, nth(0)));
    assert!(check_block_loaded_code(&p, 1, &again, lookup(&parent)).is_ok());
}

#[test]
fn a_deploy_of_exactly_the_cap_fits_the_measure_and_one_byte_more_does_not() {
    let p = params(Some(1));
    let d = deployer();
    let none = HashMap::new();
    let at = deploy_tx(&d, 0, vec![0u8; cap() as usize]);
    assert!(check_block_loaded_code(&p, 1, &[at], lookup(&none)).is_ok());
    let over = deploy_tx(&d, 0, vec![0u8; cap() as usize + 1]);
    let err = check_block_loaded_code(&p, 1, &[over], lookup(&none)).unwrap_err();
    assert!(err.contains("cap"), "{err}");
}

#[test]
fn a_cap_sized_deploy_passes_the_cap_and_fails_on_gas_before_compiling() {
    // 1,000,000 + 600 × 262,144 = 158,286,400 gas, above the 80M ceiling: the
    // deploy is charged out of gas before anything is compiled.
    assert_eq!(
        metering::METERED_COST_SCHEDULE.deploy_cost(cap() as usize),
        158_286_400
    );
    let (state, db, _dir, ex) = setup_with_params(params(Some(1)));
    fund(&db, &deployer(), FUNDS);
    let pk = *proposer().public_key().as_bytes();
    let d = deployer();
    let before = ex.contract_metered_compiled_bytes();
    let receipts = publish_block(
        &state,
        &ex,
        1,
        &pk,
        vec![deploy_tx(&d, 0, vec![0u8; cap() as usize])],
        &[],
    );
    assert_eq!(receipts.len(), 1);
    assert_ne!(receipts[0].status, TxStatus::Success, "{receipts:?}");
    assert_eq!(
        ex.contract_metered_compiled_bytes(),
        before,
        "nothing compiled"
    );

    // One byte more: the block is refused before anything executes.
    let root = state.state_root();
    let over = block(2, vec![deploy_tx(&d, 1, vec![0u8; cap() as usize + 1])]);
    match ex.execute_block(&over, root, &[]) {
        Err(StateError::BlockValidation(m)) => assert!(m.contains("cap"), "{m}"),
        Err(e) => panic!("wrong refusal: {e}"),
        Ok(_) => panic!("an over-cap deploy executed"),
    }
    assert_eq!(state.state_root(), root);
}

/// A distinct minimal contract (its `get` returns `i`).
fn tiny_code(i: u32) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
  (memory (export "memory") 1)
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "new") (param i32 i32) (result i32) (i32.const 0))
  (func (export "get") (param i32 i32) (result i32) (i32.const {i})))"#
    ))
    .unwrap()
}

#[test]
fn the_cold_cache_worst_case_block_compiles_512_tiny_contracts_and_no_more() {
    // The worst case the floor allows: cap ÷ floor distinct tiny contracts, all
    // cache misses on a cold node. Deployed over four blocks first.
    let (state, db, _dir, ex) = setup_with_params(params(Some(1)));
    fund(&db, &deployer(), FUNDS);
    fund(&db, &caller(), FUNDS);
    let pk = *proposer().public_key().as_bytes();
    let d = deployer();
    let n = (cap() / floor()) as u32;
    // Their lengths differ by a byte (the constant's encoding); all are below
    // the floor.
    let tiny: u64 = (0..n).map(|i| tiny_code(i).len() as u64).sum();
    assert!((0..=n).all(|i| (tiny_code(i).len() as u64) < floor()));
    for b in 0..4u32 {
        let txs = (b * 128..(b + 1) * 128)
            .map(|i| deploy_tx(&d, u64::from(i), tiny_code(i)))
            .collect();
        let receipts = publish_block(&state, &ex, 1 + u64::from(b), &pk, txs, &[]);
        assert!(receipts.iter().all(|r| r.status == TxStatus::Success));
    }
    let addrs: Vec<Address> = (0..=n)
        .map(|i| ContractExecutor::compute_address(&d.address(), u64::from(i)))
        .collect();
    // A 513th contract, deployed in its own block.
    let receipts = publish_block(
        &state,
        &ex,
        5,
        &pk,
        vec![deploy_tx(&d, u64::from(n), tiny_code(n))],
        &[],
    );
    assert_eq!(receipts[0].status, TxStatus::Success);

    let cold = sumchain_state::BlockExecutor::new(state.clone(), db.clone(), params(Some(1)));
    let (compiled, measure, statuses) =
        compiled_against_measure(&state, &db, &cold, 6, calls(&addrs[..n as usize]));
    assert!(
        statuses.iter().all(|s| *s == TxStatus::Success),
        "{statuses:?}"
    );
    assert_eq!(measure, cap(), "512 distinct loads count 512 floors");
    assert_eq!(compiled, tiny, "every load compiled once, on a miss");
    assert_eq!(cold.contract_metered_cache_usage().0, n as usize);

    // The 513th distinct contract in the same block is over the cap.
    let root = state.state_root();
    match cold.execute_block(&block(6, calls(&addrs)), root, &[]) {
        Err(StateError::BlockValidation(m)) => assert!(m.contains("cap"), "{m}"),
        Err(e) => panic!("wrong refusal: {e}"),
        Ok(_) => panic!("513 distinct loads executed"),
    }
}
