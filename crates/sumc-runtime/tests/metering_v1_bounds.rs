//! #279: the execution bounds of the ratified `sumc-cost-v1` schedule,
//! demonstrated deterministically.
//!
//! Every assertion is on gas charged and on where execution is refused, never
//! on time: each class edge is charged exactly its weight, admitted at the
//! exact budget and refused one gas below it; adversarial workloads (growth
//! storms, deep recursion, call_indirect and br_table fan-out, float loops,
//! maximum-size deploys, many tiny contracts) stop where the schedule says.
//! Timings are in `metering_v1_bench.rs` (ignored by default).

use std::sync::Arc;
use sumc_runtime::metering::{self, prescan, CostScheduleV1};
use sumc_runtime::{
    ContractExecutor, ContractStorage, ExecutionContext, ExecutionMode, ExecutionResult,
    MemoryStorage, RuntimeError,
};
use sumchain_primitives::Address;

const S: CostScheduleV1 = CostScheduleV1::V1;
const M: ExecutionMode = ExecutionMode::MeteredV1;
/// A budget no workload here exhausts unless it is meant to.
const RICH: u64 = 1_000_000_000;

fn ctx(gas_limit: u64) -> ExecutionContext {
    let caller = Address::new([7u8; 20]);
    ExecutionContext {
        caller,
        origin: caller,
        value: 0,
        gas_limit,
        block_height: 1,
        block_timestamp: 1000,
        chain_id: 1,
    }
}

fn executor() -> ContractExecutor {
    ContractExecutor::new(Arc::new(ContractStorage::new(Arc::new(
        MemoryStorage::new(),
    ))))
}

fn deployed(wat: &str) -> (ContractExecutor, Address) {
    let ex = executor();
    let addr = ex
        .deploy_with_mode(M, wat::parse_str(wat).unwrap(), "new", vec![], ctx(RICH), 0)
        .expect("deploy")
        .contract_address;
    (ex, addr)
}

fn call(
    ex: &ContractExecutor,
    addr: Address,
    method: &str,
    args: Vec<u8>,
    limit: u64,
) -> ExecutionResult {
    ex.call_with_mode(M, addr, method, args, ctx(limit))
        .unwrap_or_else(|e| panic!("{method} at {limit}: {e}"))
}

/// `method` costs exactly `expected`: it succeeds at that budget, using all of
/// it, and fails out of gas one gas below it, with the whole budget spent.
fn assert_exact(ex: &ContractExecutor, addr: Address, method: &str, args: &[u8], expected: u64) {
    let r = call(ex, addr, method, args.to_vec(), RICH);
    assert!(r.success, "{method}: {:?}", r.error);
    assert_eq!(r.gas_used, expected, "{method}: charged");
    let r = call(ex, addr, method, args.to_vec(), expected);
    assert!(r.success, "{method} at its exact budget: {:?}", r.error);
    assert_eq!(r.gas_used, expected, "{method} at its exact budget");
    let r = call(ex, addr, method, args.to_vec(), expected - 1);
    assert!(!r.success, "{method} one gas short succeeded");
    assert_eq!(
        r.error.as_deref(),
        Some(metering::OUT_OF_GAS_MESSAGE),
        "{method}"
    );
    assert_eq!(
        r.gas_used,
        expected - 1,
        "{method}: the whole budget is spent"
    );
}

fn instantiation(wat: &str) -> u64 {
    prescan(&wat::parse_str(wat).unwrap(), &S)
        .unwrap()
        .instantiation_cost(&S)
}

// ── the ratified values ─────────────────────────────────────────────────────

#[test]
fn the_schedule_is_the_ratified_table() {
    let s = S;
    let gas = [
        ("op_default", s.op_default, 1),
        ("op_load_store", s.op_load_store, 2),
        ("op_call", s.op_call, 4),
        ("op_br_table", s.op_br_table, 2),
        ("op_heavy", s.op_heavy, 4),
        ("op_float", s.op_float, 32),
        ("op_memory_size", s.op_memory_size, 2),
        ("op_memory_grow", s.op_memory_grow, 8),
        ("memory_grow_per_page", s.memory_grow_per_page, 6_144),
        ("op_bulk", s.op_bulk, 2),
        ("bulk_per_unit", s.bulk_per_unit, 1),
        ("bulk_unit", s.bulk_unit, 16),
        ("table_unit", s.table_unit, 1),
        ("call_base", s.call_base, 40_000),
        ("storage_read_base", s.storage_read_base, 400),
        ("storage_read_per_key_byte", s.storage_read_per_key_byte, 1),
        (
            "storage_read_per_value_byte",
            s.storage_read_per_value_byte,
            1,
        ),
        ("storage_write_base", s.storage_write_base, 5_000),
        ("storage_write_per_byte", s.storage_write_per_byte, 50),
        ("storage_remove", s.storage_remove, 500),
        ("host_copy_per_byte", s.host_copy_per_byte, 1),
        ("deploy_base", s.deploy_base, 1_000_000),
        ("deploy_per_code_byte", s.deploy_per_code_byte, 600),
        ("instantiate_per_data_unit", s.instantiate_per_data_unit, 1),
    ];
    for (name, got, want) in gas {
        assert_eq!(got, want, "{name}");
    }
    let limits = [
        ("max_memory_pages", s.max_memory_pages, 256),
        ("max_table_elements", s.max_table_elements, 8_192),
        ("max_tables", s.max_tables, 4),
        (
            "max_total_table_elements",
            s.max_total_table_elements,
            16_384,
        ),
        ("max_stack_units", s.max_stack_units, 16_384),
        ("frame_overhead_units", s.frame_overhead_units, 8),
        ("host_frame_units", s.host_frame_units, 512),
        ("max_key_len", s.max_key_len, 256),
        ("max_value_len", s.max_value_len, 65_536),
        ("max_return_data_len", s.max_return_data_len, 65_536),
        (
            "max_block_loaded_code_bytes",
            s.max_block_loaded_code_bytes,
            262_144,
        ),
        ("min_loaded_code_bytes", s.min_loaded_code_bytes, 512),
    ];
    for (name, got, want) in limits {
        assert_eq!(got, want, "{name}");
    }
}

/// The exact field 0x2717 bytes: `tag_len ‖ "sumc-cost-v1" ‖ 24 × u64 BE ‖
/// 12 × u32 BE`, in declared field order.
#[test]
fn the_committed_bytes_are_the_ratified_table_in_order() {
    let mut want = vec![12u8];
    want.extend_from_slice(b"sumc-cost-v1");
    for v in [
        1u64, 2, 4, 2, 4, 32, 2, 8, 6_144, 2, 1, 16, 1, 40_000, 400, 1, 1, 5_000, 50, 500, 1,
        1_000_000, 600, 1,
    ] {
        want.extend_from_slice(&v.to_be_bytes());
    }
    for v in [
        256u32, 8_192, 4, 16_384, 16_384, 8, 512, 256, 65_536, 65_536, 262_144, 512,
    ] {
        want.extend_from_slice(&v.to_be_bytes());
    }
    assert_eq!(want.len(), 253);
    assert_eq!(S.encode(), want);
    assert_eq!(metering::METERED_COST_SCHEDULE.encode(), want);
}

// ── every class edge, charged exactly ───────────────────────────────────────

/// Every function returns pointer 0, which carries no return data, so none is
/// charged for it.
const CLASSES: &str = r#"
(module
  (type $v (func))
  (memory (export "memory") 1)
  (table 1 funcref)
  (elem (i32.const 0) $nop)
  (func $nop)
  (func (export "new") (param i32 i32) (result i32) (i32.const 0))
  (func (export "base") (param i32 i32) (result i32) (i32.const 0))
  (func (export "load") (param i32 i32) (result i32) (drop (i32.load (i32.const 0))) (i32.const 0))
  (func (export "load8") (param i32 i32) (result i32) (drop (i64.load8_u (i32.const 0))) (i32.const 0))
  (func (export "store") (param i32 i32) (result i32) (i64.store (i32.const 64) (i64.const 1)) (i32.const 0))
  (func (export "f64load") (param i32 i32) (result i32) (drop (f64.load (i32.const 0))) (i32.const 0))
  (func (export "f32store") (param i32 i32) (result i32) (f32.store (i32.const 64) (f32.const 1)) (i32.const 0))
  (func (export "fadd") (param i32 i32) (result i32) (drop (f64.add (f64.const 1) (f64.const 2))) (i32.const 0))
  (func (export "fconst") (param i32 i32) (result i32) (drop (f64.const 1)) (i32.const 0))
  (func (export "freinterpret") (param i32 i32) (result i32) (drop (i64.reinterpret_f64 (f64.const 1))) (i32.const 0))
  (func (export "fcmp") (param i32 i32) (result i32) (drop (f32.lt (f32.const 1) (f32.const 2))) (i32.const 0))
  (func (export "fconv") (param i32 i32) (result i32) (drop (f64.convert_i64_s (i64.const 1))) (i32.const 0))
  (func (export "ftrunc_sat") (param i32 i32) (result i32) (drop (i64.trunc_sat_f64_s (f64.const 1))) (i32.const 0))
  (func (export "fsqrt") (param i32 i32) (result i32) (drop (f64.sqrt (f64.const 4))) (i32.const 0))
  (func (export "fneg") (param i32 i32) (result i32) (drop (f32.neg (f32.const 1))) (i32.const 0))
  (func (export "div") (param i32 i32) (result i32) (drop (i64.div_u (i64.const 7) (i64.const 3))) (i32.const 0))
  (func (export "rem") (param i32 i32) (result i32) (drop (i32.rem_s (i32.const 7) (i32.const 3))) (i32.const 0))
  (func (export "msize") (param i32 i32) (result i32) (drop (memory.size)) (i32.const 0))
  (func (export "call") (param i32 i32) (result i32) (call $nop) (i32.const 0))
  (func (export "call_indirect") (param i32 i32) (result i32) (call_indirect (type $v) (i32.const 0)) (i32.const 0))
  (func (export "brtable") (param i32 i32) (result i32) (block $b (br_table $b $b (i32.const 0))) (i32.const 0))
)
"#;

#[test]
fn each_operator_class_is_charged_exactly_its_weight() {
    // One page, and one table element plus one segment item (1 each).
    let inst = instantiation(CLASSES);
    assert_eq!(inst, 6_144 + 2);
    let fixed = S.call_base + inst;
    // Each body is its operators' weights; the function's closing `end` and a
    // `drop` or `i32.const` around the operator under test cost 1 each.
    let cases: [(&str, u64); 21] = [
        ("base", 1 + 1),                      // i32.const, end
        ("load", 1 + 2 + 1 + 1 + 1),          // const, i32.load (2), drop, const, end
        ("load8", 1 + 2 + 1 + 1 + 1),         // i64.load8_u is a load (2)
        ("store", 1 + 1 + 2 + 1 + 1),         // const, const, i64.store (2), const, end
        ("f64load", 1 + 2 + 1 + 1 + 1),       // a float load is a load, not a float op
        ("f32store", 1 + 1 + 2 + 1 + 1),      // likewise a float store
        ("fadd", 1 + 1 + 32 + 1 + 1 + 1),     // f64.add (32)
        ("fconst", 1 + 1 + 1 + 1),            // a float const is default (1)
        ("freinterpret", 1 + 1 + 1 + 1 + 1),  // reinterpret is default (1)
        ("fcmp", 1 + 1 + 32 + 1 + 1 + 1),     // f32.lt (32)
        ("fconv", 1 + 32 + 1 + 1 + 1),        // f64.convert_i64_s (32)
        ("ftrunc_sat", 1 + 32 + 1 + 1 + 1),   // i64.trunc_sat_f64_s (32)
        ("fsqrt", 1 + 32 + 1 + 1 + 1),        // f64.sqrt (32)
        ("fneg", 1 + 32 + 1 + 1 + 1),         // f32.neg (32)
        ("div", 1 + 1 + 4 + 1 + 1 + 1),       // i64.div_u (4)
        ("rem", 1 + 1 + 4 + 1 + 1 + 1),       // i32.rem_s (4)
        ("msize", 2 + 1 + 1 + 1),             // memory.size (2)
        ("call", 4 + 1 + 1 + 1),              // call (4), const, end; $nop's end (1)
        ("call_indirect", 1 + 4 + 1 + 1 + 1), // const, call_indirect (4), const, end; $nop (1)
        // [block] [const br_table (2)] [end] [const end]: the branch lands
        // after the block's `end`, so that one-operator block is never
        // charged.
        ("brtable", 1 + (1 + 2) + (1 + 1)),
        ("new", 1 + 1),
    ];
    let (ex, addr) = deployed(CLASSES);
    for (method, body) in cases {
        assert_exact(&ex, addr, method, &[], fixed + body);
    }
}

#[test]
fn the_call_base_and_instantiation_are_charged_before_any_guest_code() {
    let (ex, addr) = deployed(CLASSES);
    let inst = instantiation(CLASSES);
    // Below the call base: refused before the call starts.
    match ex.call_with_mode(M, addr, "base", vec![], ctx(S.call_base - 1)) {
        Err(RuntimeError::OutOfGas { .. }) => {}
        other => panic!("expected out of gas at the call base, got {other:?}"),
    }
    // The base paid, instantiation not: out of gas, nothing ran.
    for limit in [S.call_base, S.call_base + inst - 1] {
        let r = call(&ex, addr, "base", vec![], limit);
        assert_eq!(r.error.as_deref(), Some(metering::OUT_OF_GAS_MESSAGE));
        assert_eq!(r.gas_used, limit);
    }
    // Base and instantiation paid, the body (2) not.
    let r = call(&ex, addr, "base", vec![], S.call_base + inst + 1);
    assert_eq!(r.error.as_deref(), Some(metering::OUT_OF_GAS_MESSAGE));
    assert!(call(&ex, addr, "base", vec![], S.call_base + inst + 2).success);
}

// ── memory growth: per page requested, before it happens ────────────────────

fn grow_module(ns: &[u32]) -> String {
    let mut w = String::from(
        "(module (memory (export \"memory\") 1)\n (func (export \"new\") (param i32 i32) (result i32) (i32.const 0))\n",
    );
    for n in ns {
        // Returns [len=4][memory.grow's result] at pointer 64.
        w.push_str(&format!(
            " (func (export \"grow_{n}\") (param i32 i32) (result i32)\n   \
             (i32.store (i32.const 64) (i32.const 4))\n   \
             (i32.store (i32.const 68) (memory.grow (i32.const {n})))\n   (i32.const 64))\n"
        ));
    }
    w.push(')');
    w
}

#[test]
fn memory_growth_is_charged_per_page_requested_even_when_refused() {
    let ns = [0u32, 1, 255, 256, 1_000];
    let wat = grow_module(&ns);
    let (ex, addr) = deployed(&wat);
    let fixed = S.call_base + instantiation(&wat);
    assert_eq!(instantiation(&wat), 6_144);
    // const const store(2) | const const grow(8) store(2) | const end = 18;
    // plus 4 bytes of return data.
    for n in ns {
        let method = format!("grow_{n}");
        let expected = fixed + 18 + u64::from(n) * 6_144 + 4;
        assert_exact(&ex, addr, &method, &[], expected);
        let r = call(&ex, addr, &method, vec![], RICH);
        let old = i32::from_le_bytes(r.return_value[..4].try_into().unwrap());
        // From one page: up to 255 more fit under the 256-page ceiling.
        let want = if n <= 255 { 1 } else { -1 };
        assert_eq!(old, want, "{method}");
    }
}

const STORM: &str = r#"
(module
  (memory (export "memory") 1)
  (func (export "new") (param i32 i32) (result i32) (i32.const 0))
  (func (export "storm") (param i32 i32) (result i32)
    (loop $l (drop (memory.grow (i32.const 1))) (br $l))
    (i32.const 0))
  (func (export "huge") (param i32 i32) (result i32)
    (drop (memory.grow (i32.const 0x7fffffff)))
    (i32.const 0))
)
"#;

#[test]
fn a_growth_storm_stops_out_of_gas_with_the_whole_budget_spent() {
    // Each iteration: const grow(8) drop br = 11, plus 6,144 for its page.
    let plan = prescan(&wat::parse_str(STORM).unwrap(), &S).unwrap();
    assert_eq!(plan.block_costs(1).unwrap(), &[1, 11, 1, 2]);
    let (ex, addr) = deployed(STORM);
    for budget in [1_000_000u64, 10_000_000, 100_000_000] {
        for method in ["storm", "huge"] {
            let r = call(&ex, addr, method, vec![], budget);
            assert!(!r.success, "{method}");
            assert_eq!(
                r.error.as_deref(),
                Some(metering::OUT_OF_GAS_MESSAGE),
                "{method}"
            );
            assert_eq!(r.gas_used, budget, "{method}");
        }
    }
    // A request for 2^31 - 1 pages is charged before growing: out of gas at
    // any budget below 2^31 - 1 × 6,144 ≈ 1.3 × 10^13.
    assert!(RICH < 0x7fff_ffffu64 * S.memory_grow_per_page);
    let r = call(&ex, addr, "huge", vec![], RICH);
    assert_eq!(r.error.as_deref(), Some(metering::OUT_OF_GAS_MESSAGE));
}

// ── bulk memory per 16 bytes, table operations per element ──────────────────

#[test]
fn bulk_memory_is_charged_per_16_bytes_rounded_up() {
    let ns = [0u32, 1, 15, 16, 17, 65_536];
    let mut wat = String::from(
        "(module (memory (export \"memory\") 2)\n (func (export \"new\") (param i32 i32) (result i32) (i32.const 0))\n",
    );
    for n in ns {
        // Zeros filled and copied above the return pointer's word.
        wat.push_str(&format!(
            " (func (export \"fill_{n}\") (param i32 i32) (result i32) \
             (memory.fill (i32.const 16) (i32.const 0) (i32.const {n})) (i32.const 0))\n \
             (func (export \"copy_{n}\") (param i32 i32) (result i32) \
             (memory.copy (i32.const 16) (i32.const 65536) (i32.const {n})) (i32.const 0))\n"
        ));
    }
    wat.push(')');
    let (ex, addr) = deployed(&wat);
    let fixed = S.call_base + instantiation(&wat);
    assert_eq!(instantiation(&wat), 2 * 6_144);
    for n in ns {
        // const const const fill/copy(2) const end = 7, plus ⌈n / 16⌉.
        let expected = fixed + 7 + u64::from(n).div_ceil(16);
        assert_exact(&ex, addr, &format!("fill_{n}"), &[], expected);
        assert_exact(&ex, addr, &format!("copy_{n}"), &[], expected);
    }
}

#[test]
fn table_operations_are_charged_per_element() {
    let fills = [0u32, 1, 16, 17, 64];
    let grows = [1u32, 64, 65];
    let mut wat = String::from(
        "(module (memory (export \"memory\") 1) (table $t 64 128 funcref)\n \
         (func (export \"new\") (param i32 i32) (result i32) (i32.const 0))\n",
    );
    for n in fills {
        wat.push_str(&format!(
            " (func (export \"tfill_{n}\") (param i32 i32) (result i32) \
             (table.fill $t (i32.const 0) (ref.null func) (i32.const {n})) (i32.const 0))\n"
        ));
    }
    for n in grows {
        wat.push_str(&format!(
            " (func (export \"tgrow_{n}\") (param i32 i32) (result i32) \
             (drop (table.grow $t (ref.null func) (i32.const {n}))) (i32.const 0))\n"
        ));
    }
    wat.push(')');
    let (ex, addr) = deployed(&wat);
    // One page and 64 initial table elements, one gas each.
    assert_eq!(instantiation(&wat), 6_144 + 64);
    let fixed = S.call_base + instantiation(&wat);
    for n in fills {
        // const ref.null const table.fill(2) const end = 7, plus n.
        assert_exact(
            &ex,
            addr,
            &format!("tfill_{n}"),
            &[],
            fixed + 7 + u64::from(n),
        );
    }
    for n in grows {
        // ref.null const table.grow(2) drop const end = 7, plus n — charged
        // whether or not the table can grow that far (64 can, 65 cannot).
        assert_exact(
            &ex,
            addr,
            &format!("tgrow_{n}"),
            &[],
            fixed + 7 + u64::from(n),
        );
    }
}

// ── deep recursion: bounded by stack units, whatever the budget ─────────────

const REC: &str = r#"
(module
  (memory (export "memory") 1)
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "new") (param i32 i32) (result i32) (i32.const 0))
  (func $rec (param $n i32) (result i32)
    (if (result i32) (i32.eqz (local.get $n))
      (then (i32.const 0))
      (else (call $rec (i32.sub (local.get $n) (i32.const 1))))))
  (func (export "run") (param $p i32) (param $l i32) (result i32)
    (drop (call $rec (i32.load (local.get $p))))
    (i32.const 0)))
"#;

fn arg(n: u32) -> Vec<u8> {
    n.to_le_bytes().to_vec()
}

#[test]
fn deep_recursion_is_charged_per_level_and_stops_at_the_stack_limit() {
    let plan = prescan(&wat::parse_str(REC).unwrap(), &S).unwrap();
    let frame = plan.frame_units(2).unwrap();
    // run makes n + 1 nested calls to $rec, each pushing its frame.
    let max = S.max_stack_units / frame - 1;
    let (ex, addr) = deployed(REC);
    let gas = |n: u32| {
        let r = call(&ex, addr, "run", arg(n), RICH);
        assert!(r.success, "depth {n}: {:?}", r.error);
        r.gas_used
    };
    // Every level costs the same.
    let level = gas(11) - gas(10);
    assert!(level > 0);
    assert_eq!(gas(101) - gas(100), level);
    assert_eq!(gas(max) - gas(max - 1), level);
    // One level deeper: refused by the stack limit with gas to spare.
    let r = call(&ex, addr, "run", arg(max + 1), RICH);
    assert_eq!(r.error.as_deref(), Some(metering::STACK_LIMIT_MESSAGE));
    assert!(r.gas_used < RICH);
    // The budget does not move the limit: exactly enough for depth `max`
    // succeeds, and the same budget cannot buy one more level.
    let at_max = gas(max);
    assert_exact(&ex, addr, "run", &arg(max), at_max);
    let r = call(&ex, addr, "run", arg(max + 1), at_max + level);
    assert_eq!(r.error.as_deref(), Some(metering::STACK_LIMIT_MESSAGE));
}

// ── call_indirect: the largest frame, whichever function is called ──────────

fn indirect_module() -> String {
    format!(
        r#"(module
  (type $r (func (param i32) (result i32)))
  (memory (export "memory") 1)
  (table 2 funcref)
  (elem (i32.const 0) $rec_ind $big)
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "new") (param i32 i32) (result i32) (i32.const 0))
  (func $rec_ind (param $n i32) (result i32)
    (if (result i32) (i32.eqz (local.get $n))
      (then (i32.const 0))
      (else (call_indirect (type $r) (i32.sub (local.get $n) (i32.const 1)) (i32.const 0)))))
  (func $big (param i32) (result i32) {} (i32.const 0))
  (func (export "run") (param $p i32) (param $l i32) (result i32)
    (drop (call_indirect (type $r) (i32.load (local.get $p)) (i32.const 0)))
    (i32.const 0)))"#,
        "(local i64)".repeat(200)
    )
}

#[test]
fn call_indirect_recursion_is_charged_the_largest_frame() {
    let wat = indirect_module();
    let plan = prescan(&wat::parse_str(&wat).unwrap(), &S).unwrap();
    let frames: Vec<u32> = (0..5).map(|i| plan.frame_units(i).unwrap()).collect();
    let largest = *frames.iter().max().unwrap();
    assert_eq!(largest, frames[3], "$big has the largest frame");
    assert!(largest > 200 && frames[2] < 20, "{frames:?}");
    // Every call_indirect pushes the largest frame, so the depth is set by
    // $big even though only $rec_ind is ever called.
    let max = S.max_stack_units / largest - 1;
    let direct_max = S.max_stack_units / frames[2] - 1;
    assert!(max * 10 < direct_max, "{max} vs {direct_max}");
    let (ex, addr) = deployed(&wat);
    assert!(call(&ex, addr, "run", arg(max), RICH).success);
    let r = call(&ex, addr, "run", arg(max + 1), RICH);
    assert_eq!(r.error.as_deref(), Some(metering::STACK_LIMIT_MESSAGE));
}

#[test]
fn call_indirect_and_br_table_cost_the_same_whatever_their_fan_out() {
    // A table of 1,000 entries; calling the first or the last costs the same.
    let mut wat = String::from(
        "(module (type $r (func (param i32) (result i32)))\n (memory (export \"memory\") 1)\n \
         (table 1000 funcref)\n",
    );
    wat.push_str(&format!(" (elem (i32.const 0) {})\n", "$f ".repeat(1_000)));
    wat.push_str(
        " (func $f (param i32) (result i32) (local.get 0))\n \
         (func (export \"new\") (param i32 i32) (result i32) (i32.const 0))\n",
    );
    for k in [0u32, 999] {
        wat.push_str(&format!(
            " (func (export \"ci_{k}\") (param i32 i32) (result i32) \
             (drop (call_indirect (type $r) (i32.const 0) (i32.const {k}))) (i32.const 0))\n"
        ));
    }
    for targets in [1usize, 1_000] {
        for index in [0u32, 5_000] {
            wat.push_str(&format!(
                " (func (export \"bt_{targets}_{index}\") (param i32 i32) (result i32) \
                 (block $b (br_table {}$b (i32.const {index}))) (i32.const 0))\n",
                "$b ".repeat(targets)
            ));
        }
    }
    wat.push(')');
    let (ex, addr) = deployed(&wat);
    // One page; 1,000 table elements and 1,000 segment items, one gas each.
    assert_eq!(instantiation(&wat), 6_144 + 2_000);
    let fixed = S.call_base + instantiation(&wat);
    // const const call_indirect(4) drop const end = 9; $f: local.get end = 2.
    for k in [0u32, 999] {
        assert_exact(&ex, addr, &format!("ci_{k}"), &[], fixed + 9 + 2);
    }
    // [block] [const br_table(2)] [const end] = 6 (the branch skips the
    // block's `end`), for 1 or 1,000 targets and an in-range or default index.
    for targets in [1usize, 1_000] {
        for index in [0u32, 5_000] {
            assert_exact(&ex, addr, &format!("bt_{targets}_{index}"), &[], fixed + 6);
        }
    }
}

// ── float-heavy loops ───────────────────────────────────────────────────────

fn float_loop(k: u32) -> String {
    format!(
        r#" (func (export "fl_{k}") (param i32 i32) (result i32) (local $x f64) (local $i i32)
   (loop $l
     (local.set $x (f64.add (local.get $x) (f64.const 1)))
     (local.set $x (f64.mul (local.get $x) (f64.const 3)))
     (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const {k}))))
   (i32.const 0))
"#
    )
}

#[test]
fn a_float_loop_pays_32_per_float_operator_every_iteration() {
    let mut wat = String::from(
        "(module (memory (export \"memory\") 1)\n (func (export \"new\") (param i32 i32) (result i32) (i32.const 0))\n",
    );
    for k in [1u32, 1_000, 100_000_000] {
        wat.push_str(&float_loop(k));
    }
    wat.push(')');
    let plan = prescan(&wat::parse_str(&wat).unwrap(), &S).unwrap();
    // [loop] [2 floats × 32 + 13 others = 77] [end] [const end]
    assert_eq!(plan.block_costs(1).unwrap(), &[1, 77, 1, 2]);
    let (ex, addr) = deployed(&wat);
    let fixed = S.call_base + instantiation(&wat);
    for k in [1u32, 1_000] {
        assert_exact(
            &ex,
            addr,
            &format!("fl_{k}"),
            &[],
            fixed + 77 * u64::from(k) + 4,
        );
    }
    // 10^8 iterations would need 7.7 × 10^9 gas: out of gas at the per-call
    // ceiling, with the whole budget spent.
    let r = call(&ex, addr, "fl_100000000", vec![], 10_000_000);
    assert_eq!(r.error.as_deref(), Some(metering::OUT_OF_GAS_MESSAGE));
    assert_eq!(r.gas_used, 10_000_000);
}

// ── host functions: charged before copying ──────────────────────────────────

const HOST: &str = r#"
(module
  (import "env" "storage_read"  (func $sread  (param i32 i32) (result i32)))
  (import "env" "storage_write" (func $swrite (param i32 i32 i32 i32)))
  (memory (export "memory") 1)
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "new") (param i32 i32) (result i32) (i32.const 0))
  (func (export "read_miss") (param i32 i32) (result i32)
    (i32.store8 (i32.const 16) (i32.const 120))
    (drop (call $sread (i32.const 16) (i32.const 1)))
    (i32.const 0))
  (func (export "write_8") (param i32 i32) (result i32)
    (i32.store8 (i32.const 16) (i32.const 107))
    (call $swrite (i32.const 16) (i32.const 1) (i32.const 32) (i32.const 8))
    (i32.const 0))
)
"#;

#[test]
fn storage_host_calls_are_charged_their_base_and_per_byte_rates() {
    let (ex, addr) = deployed(HOST);
    let fixed = S.call_base + instantiation(HOST);
    // const const store8(2) | const const call(4) drop | const end = 13;
    // a missing 1-byte key: 400 + 1.
    assert_exact(&ex, addr, "read_miss", &[], fixed + 13 + 400 + 1);
    // const const store8(2) | const ×4 call(4) | const end = 14;
    // 5,000 + 50 × (1 key + 8 value bytes).
    assert_exact(&ex, addr, "write_8", &[], fixed + 14 + 5_000 + 50 * 9);
}

// ── deploy size: charged per code byte before compiling ─────────────────────

const MIN_DEPLOY: &str = r#"(module (memory (export "memory") 1)
  (func (export "new") (param i32 i32) (result i32) (i32.const 0)))"#;

fn leb128(mut n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// `code` with one custom section appended, so the module is exactly `len`
/// bytes. Custom sections are ignored by the pre-scan and the engine.
fn padded(code: &[u8], len: usize) -> Vec<u8> {
    for header in 1..=5usize {
        // section id ‖ leb(size) ‖ leb(name_len = 1) ‖ "p" ‖ payload
        let Some(size) = len.checked_sub(code.len() + 1 + header) else {
            continue;
        };
        if leb128(size).len() != header || size < 2 {
            continue;
        }
        let mut out = code.to_vec();
        out.push(0);
        out.extend(leb128(size));
        out.extend([1, b'p']);
        out.resize(len, 0);
        return out;
    }
    panic!("cannot pad {} bytes to {len}", code.len());
}

#[test]
fn the_largest_deploy_the_80m_ceiling_admits_is_exact_to_the_byte() {
    const CEILING: u64 = 80_000_000;
    let base = wat::parse_str(MIN_DEPLOY).unwrap();
    // Charged: 1,000,000 + 600 × len before compiling, then one page (6,144)
    // and the init body (i32.const end = 2).
    let fixed = S.deploy_base + 6_144 + 2;
    let largest = ((CEILING - fixed) / S.deploy_per_code_byte) as usize;
    assert_eq!(largest, 131_656);
    let gas = |len: usize| fixed + S.deploy_per_code_byte * len as u64;
    assert_eq!(gas(largest), 79_999_746);
    assert!(gas(largest + 1) > CEILING);

    let at = padded(&base, largest);
    assert_eq!(at.len(), largest);
    let ex = executor();
    let r = ex
        .deploy_with_mode(M, at, "new", vec![], ctx(CEILING), 0)
        .expect("the largest admissible deploy");
    assert_eq!(r.gas_used, gas(largest));

    let ex = executor();
    assert!(ex
        .deploy_with_mode(
            M,
            padded(&base, largest + 1),
            "new",
            vec![],
            ctx(CEILING),
            0
        )
        .is_err());
    let addr = ContractExecutor::compute_address(&ctx(0).caller, 0);
    assert!(!ex.contract_exists(&addr).unwrap());
}

#[test]
fn a_256_kib_deploy_is_refused_out_of_gas_before_anything_compiles() {
    let base = wat::parse_str(MIN_DEPLOY).unwrap();
    let cap = S.max_block_loaded_code_bytes as usize;
    for len in [cap, cap + 1] {
        assert!(S.deploy_cost(len) > 80_000_000, "{len}");
        let ex = executor();
        match ex.deploy_with_mode(M, padded(&base, len), "new", vec![], ctx(80_000_000), 0) {
            Err(RuntimeError::OutOfGas { .. }) => {}
            other => panic!("{len}: expected out of gas before compiling, got {other:?}"),
        }
        assert_eq!(ex.metered_compiled_bytes(), 0, "{len}: nothing compiled");
    }
}

// ── many tiny contracts: compiled on a miss, never charged for it ───────────

fn tiny(i: u32) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module (memory (export "memory") 1)
             (func (export "new") (param i32 i32) (result i32) (i32.const 0))
             (func (export "get") (param i32 i32) (result i32) (drop (i32.const {i})) (i32.const 0)))"#
    ))
    .unwrap()
}

#[test]
fn the_floor_bound_worst_case_compiles_every_contract_once_and_charges_no_miss() {
    let n = S.max_block_loaded_code_bytes / S.min_loaded_code_bytes;
    assert_eq!(n, 512);
    let storage = Arc::new(ContractStorage::new(Arc::new(MemoryStorage::new())));
    let deployer = ContractExecutor::new(storage.clone());
    let mut addrs = Vec::new();
    let mut bytes = 0u64;
    for i in 0..n {
        let code = tiny(i);
        bytes += code.len() as u64;
        assert_eq!(S.loaded_size(code.len() as u64), 512, "counts the floor");
        addrs.push(
            deployer
                .deploy_with_mode(M, code, "new", vec![], ctx(RICH), u64::from(i))
                .unwrap()
                .contract_address,
        );
    }
    // Each contract counts the 512-byte floor: together exactly the cap.
    assert_eq!(
        u64::from(n) * u64::from(S.min_loaded_code_bytes),
        u64::from(S.max_block_loaded_code_bytes)
    );

    // A cold node: every first call misses and compiles; gas is the same as
    // on the warm deployer, whose cache holds every module (R-C1).
    let cold = ContractExecutor::new(storage.clone());
    for a in &addrs {
        let c = cold
            .call_with_mode(M, *a, "get", vec![], ctx(RICH))
            .unwrap();
        let w = deployer
            .call_with_mode(M, *a, "get", vec![], ctx(RICH))
            .unwrap();
        assert!(c.success && w.success);
        assert_eq!(c.gas_used, w.gas_used, "gas never depends on the cache");
        // const drop const end = 4.
        assert_eq!(c.gas_used, S.call_base + 6_144 + 4);
    }
    assert_eq!(cold.metered_compiled_bytes(), bytes, "each compiled once");
    assert_eq!(cold.metered_cache_usage(), (n as usize, bytes));
    // Calling them all again compiles nothing more.
    for a in &addrs {
        cold.call_with_mode(M, *a, "get", vec![], ctx(RICH))
            .unwrap();
    }
    assert_eq!(cold.metered_compiled_bytes(), bytes);
}
