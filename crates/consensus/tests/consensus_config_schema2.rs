//! ConsensusConfig schema 2 (#268): the append-only successor of the frozen
//! schema 1, and the explicit, acknowledged move of a stored schema-1 record
//! into it.
//!
//! Every upgrade test starts from `tests/data/consensus_config_schema1_db.tsv`:
//! the exact `cf::META` entries the schema-1 release writes (a baseline, a
//! gate reschedule and an operator acknowledgement), loaded into a fresh
//! database byte for byte.
//!
//! The release that wrote schema 2 read schemas 1 and 2 and wrote 2:
//! [`SCHEMA_2_RELEASE`] models it, and is this file's subject. This binary
//! writes schema 5 ([`PRODUCTION`], `consensus_config_schema5.rs`) and still
//! runs a schema-2 record as it stands. The release before schema 2 read and
//! wrote schema 1 and knew schema 2 only as a draft: [`PREVIOUS`] models it, for
//! what an older binary does with a schema-2 database. [`TEST_SCHEMA_2`] adds
//! one test-only example field to exercise the mechanism. Nothing here
//! registers a production field.

use std::cell::Cell;

use sumchain_consensus::consensus_config::{
    self as ccfg,
    codec::commitment_of,
    fields::{FieldSpec, ListOrder, Ty},
    record::{
        acknowledge_schema_transition_with, acknowledge_with, check_at_startup_with,
        pending_schema_transition_for, pending_schema_transition_with, read_record_with,
        read_transitions_with, RECORD_KEY, TRANSITION_PREFIX,
    },
    schema::SCHEMA_2_ADDED,
    AddedField, ConfigError, ConsensusConfig, Schema, SchemaPolicy, Source, StartupOutcome,
    TransitionKind, Value, PRODUCTION, SCHEMA_1, SCHEMA_2,
};
use sumchain_crypto::KeyPair;
use sumchain_genesis::{ChainParams, Genesis};
use sumchain_primitives::compute_pool_params::ComputePoolParamsV1;
use sumchain_primitives::Hash;
use sumchain_storage::{cf, Database};
use tempfile::TempDir;

// ── test-only schema 2 ──────────────────────────────────────────────────────

thread_local! {
    /// The value the test-only example field computes, per test thread.
    static EXAMPLE: Cell<Option<u64>> = const { Cell::new(None) };
}

fn example_value(_: &Genesis) -> Value {
    EXAMPLE.with(|c| c.get()).map_or(Value::Absent, Value::U64)
}

fn set_example(v: Option<u64>) {
    EXAMPLE.with(|c| c.set(v));
}

/// An id no production schema uses: test only.
const EXAMPLE_ID: u16 = 0x7f00;

const fn example_spec(id: u16, name: &'static str, optional: bool) -> FieldSpec {
    FieldSpec {
        id,
        name,
        ty: Ty::U64,
        optional,
        item_width: None,
        list_order: ListOrder::SortedUnique,
    }
}

/// What a #277/#278-style change appends to `SCHEMA_2_ADDED`, here a
/// test-only parameter so that it can be moved freely.
const EXAMPLE_FIELD: AddedField = AddedField {
    spec: example_spec(EXAMPLE_ID, "test_only_example_parameter", true),
    source: Source::Param(example_value),
};

/// The real schema 2's registered fields followed by [`EXAMPLE_FIELD`]: every gate
/// `ChainParams` declares keeps its id, so the test schema builds.
const TEST_ADDED_ARRAY: [AddedField; SCHEMA_2_ADDED.len() + 1] = {
    let mut out = [EXAMPLE_FIELD; SCHEMA_2_ADDED.len() + 1];
    let mut i = 0;
    while i < SCHEMA_2_ADDED.len() {
        out[i] = SCHEMA_2_ADDED[i];
        i += 1;
    }
    out
};
const TEST_ADDED: &[AddedField] = &TEST_ADDED_ARRAY;

/// Ids the real schema 2 adds, ascending.
fn real_added_ids() -> Vec<u16> {
    let mut ids: Vec<u16> = SCHEMA_2_ADDED.iter().map(|a| a.spec.id).collect();
    ids.sort();
    ids
}

/// Ids the test schema 2 adds, ascending.
fn test_added_ids() -> Vec<u16> {
    let mut ids = real_added_ids();
    ids.push(EXAMPLE_ID);
    ids.sort();
    ids
}

static TEST_SCHEMA_2: Schema = Schema {
    number: 2,
    previous: Some(&SCHEMA_1),
    added: TEST_ADDED,
};

/// [`TEST_SCHEMA_2`] plus the draft schema 3, as [`PRODUCTION`] knows it.
static TEST_SCHEMA_3: Schema = Schema {
    number: 3,
    previous: Some(&TEST_SCHEMA_2),
    added: ccfg::schema::SCHEMA_3_ADDED,
};

/// [`TEST_SCHEMA_3`] plus schema 4, as [`PRODUCTION`] knows it.
static TEST_SCHEMA_4: Schema = Schema {
    number: 4,
    previous: Some(&TEST_SCHEMA_3),
    added: ccfg::schema::SCHEMA_4_ADDED,
};

/// [`TEST_SCHEMA_4`] plus schema 5, as [`PRODUCTION`] knows it.
static TEST_SCHEMA_5: Schema = Schema {
    number: 5,
    previous: Some(&TEST_SCHEMA_4),
    added: ccfg::schema::SCHEMA_5_ADDED,
};

/// A binary that reads schemas 1 and 2 and writes 2.
static ENABLED: SchemaPolicy = SchemaPolicy {
    reads: &[&SCHEMA_1, &TEST_SCHEMA_2],
    writes: &TEST_SCHEMA_2,
    knows: &TEST_SCHEMA_5,
};

/// The previous release's shape — reads and writes schema 1, schema 2 a draft —
/// with the example field registered in the draft.
static DRAFT: SchemaPolicy = SchemaPolicy {
    reads: &[&SCHEMA_1],
    writes: &SCHEMA_1,
    knows: &TEST_SCHEMA_5,
};

/// The release before schema 2: it read and wrote schema 1 and knew the real
/// schema 2 only as a draft.
static PREVIOUS: SchemaPolicy = SchemaPolicy {
    reads: &[&SCHEMA_1],
    writes: &SCHEMA_1,
    knows: &ccfg::SCHEMA_5,
};

/// The release that wrote schema 2: it read schemas 1 and 2, wrote 2, and knew
/// schema 3 only as a draft.
static SCHEMA_2_RELEASE: SchemaPolicy = SchemaPolicy {
    reads: &[&SCHEMA_1, &SCHEMA_2],
    writes: &SCHEMA_2,
    knows: &ccfg::SCHEMA_5,
};

// ── the schema-1 fixture ────────────────────────────────────────────────────

/// Commitments the schema-1 release computed for g0, g1, g2.
const C0: &str = "0x1e861d23f2ad2d49dc2de0fb827ca35f8cdc42c39a3245aa76272a7564ef2e62";
const C1: &str = "0xb9ec368e6f5ae51ebce84e1fdc0cd45b0aa447a5d6be478653990a6b538efb8f";
const C2: &str = "0x35d735e97b2c566a64adf1e64e993a91e279e84ee771dde6333d82fd53428d59";

fn h(s: &str) -> Hash {
    Hash::from_hex(s).unwrap()
}

fn g0() -> Genesis {
    let v = KeyPair::from_bytes([12u8; 32]);
    Genesis::new(
        1,
        1_734_624_000_000,
        vec![v.public_key().to_base58()],
        std::collections::HashMap::from([(v.address().to_base58(), 1_000_000u128)]),
        ChainParams::default(),
    )
}
fn g1() -> Genesis {
    let mut g = g0();
    g.params.nft_receipt_failure_enabled_from_height = Some(1_000);
    g
}
fn g2() -> Genesis {
    let mut g = g1();
    g.params.max_contract_gas += 1;
    g
}

/// Height of the fixture's last write.
const HEIGHT: u64 = 20;

fn fixture_entries() -> Vec<(Vec<u8>, Vec<u8>)> {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/consensus_config_schema1_db.tsv"),
    )
    .unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (k, v) = l.split_once('\t').expect("key\tvalue");
            (hex::decode(k).unwrap(), hex::decode(v).unwrap())
        })
        .collect()
}

/// A database holding exactly the fixture's entries.
fn schema_1_database() -> (TempDir, Database) {
    let dir = TempDir::new().unwrap();
    let db = Database::open_default(dir.path()).unwrap();
    let mut batch = db.batch();
    for (k, v) in fixture_entries() {
        batch.put(cf::META, &k, &v).unwrap();
    }
    batch.commit_durable().unwrap();
    (dir, db)
}

/// Every `consensus_config/` entry, in key order.
fn entries(db: &Database) -> Vec<(Vec<u8>, Vec<u8>)> {
    db.prefix_iter_checked(cf::META, b"consensus_config/")
        .unwrap()
        .map(|e| e.unwrap())
        .take_while(|(k, _)| k.starts_with(b"consensus_config/"))
        .map(|(k, v)| (k.to_vec(), v.to_vec()))
        .collect()
}

fn transition_key(seq: u64) -> Vec<u8> {
    let mut k = TRANSITION_PREFIX.to_vec();
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

/// The commitment the fixture's record moves to under `policy`.
fn moved_commitment(db: &Database, policy: &SchemaPolicy) -> Hash {
    pending_schema_transition_with(db, policy)
        .unwrap()
        .expect("a transition is available")
        .new
}

/// The fixture moved to schema 2 under `ENABLED`.
fn transitioned() -> (TempDir, Database, Hash) {
    let (dir, db) = schema_1_database();
    let new = moved_commitment(&db, &ENABLED);
    acknowledge_schema_transition_with(&db, HEIGHT, h(C2), new, &ENABLED).unwrap();
    (dir, db, new)
}

// ── schema 1 stays as released ──────────────────────────────────────────────

/// The fixture is what the schema-1 path writes, byte for byte: the previous
/// release's behaviour, reproduced by this binary's code under [`PREVIOUS`].
#[test]
fn the_fixture_is_what_the_schema_1_path_still_writes() {
    let dir = TempDir::new().unwrap();
    let db = Database::open_default(dir.path()).unwrap();
    check_at_startup_with(&db, &g0(), 0, &PREVIOUS).unwrap();
    check_at_startup_with(&db, &g1(), 10, &PREVIOUS).unwrap();
    acknowledge_with(&db, &g2(), HEIGHT, h(C1), h(C2), &PREVIOUS).unwrap();
    assert_eq!(entries(&db), fixture_entries());

    let (_d, fx) = schema_1_database();
    let r = ccfg::read_record(&fx).unwrap().unwrap();
    assert_eq!(r.config.schema().number, 1);
    assert_eq!(r.initial_commitment, h(C0));
    assert_eq!(r.commitment, h(C2));
    let kinds: Vec<_> = ccfg::read_transitions(&fx)
        .unwrap()
        .iter()
        .map(|t| t.kind)
        .collect();
    assert_eq!(
        kinds,
        [
            TransitionKind::GateReschedule,
            TransitionKind::OperatorAcknowledged
        ]
    );
}

/// The schema-2 release ran a released schema-1 database exactly as it stood —
/// compared in schema 1, never re-encoded, however often it started — and
/// offered the explicit move to schema 2. The previous release offered none.
#[test]
fn the_schema_2_release_runs_a_schema_1_database_as_it_is_and_offers_the_transition() {
    let (_d, db) = schema_1_database();
    for _ in 0..3 {
        assert_eq!(
            check_at_startup_with(&db, &g2(), HEIGHT, &SCHEMA_2_RELEASE).unwrap(),
            StartupOutcome::Unchanged { commitment: h(C2) }
        );
    }
    let r = read_record_with(&db, &SCHEMA_2_RELEASE).unwrap().unwrap();
    assert_eq!(r.config.schema().number, 1);
    let pending = pending_schema_transition_with(&db, &SCHEMA_2_RELEASE)
        .unwrap()
        .expect("schema 2 is offered");
    assert_eq!((pending.from_schema, pending.to_schema), (1, 2));
    assert_eq!(pending.old, h(C2));
    assert_eq!(
        pending.new,
        r.config.extend_to(&SCHEMA_2).unwrap().commitment()
    );
    assert_eq!(entries(&db), fixture_entries(), "nothing written at start");

    assert_eq!(
        pending_schema_transition_with(&db, &PREVIOUS).unwrap(),
        None
    );
    let err = acknowledge_schema_transition_with(&db, HEIGHT, h(C2), h(C2), &PREVIOUS).unwrap_err();
    assert!(
        err.to_string().contains("already recorded in schema 1"),
        "{err}"
    );
    assert_eq!(entries(&db), fixture_entries());
}

#[test]
fn schema_2_is_frozen_and_was_written() {
    // Registered in append order: #277's, #279's and #278's gates, #215's
    // compute-pool parameter group (outside the gate range), #279's
    // metering gate, block budget, engine identity, cost schedule and deploy
    // gas ceiling, then the compiled constant #278's rule reads.
    let ids: Vec<(u16, &str)> = SCHEMA_2_ADDED
        .iter()
        .map(|a| (a.spec.id, a.spec.name))
        .collect();
    assert_eq!(
        ids,
        [
            (0x103f, "credential_schema_validation_enabled_from_height"),
            (0x1042, "contract_error_rollback_enabled_from_height"),
            (0x1040, "messaging_timestamp_units_enabled_from_height"),
            (0x0720, "compute_pool_params"),
            (0x1041, "contract_metering_enabled_from_height"),
            (0x0115, "max_block_contract_gas"),
            (0x2716, "sumc_runtime::metering::METERED_ENGINE_IDENTITY"),
            (0x2717, "sumc_runtime::metering::METERED_COST_SCHEDULE"),
            (0x0116, "max_contract_deploy_gas"),
            (
                0x252a,
                "sumchain_state::messaging_executor::MESSAGING_TIMESTAMP_MS_PER_SECOND"
            ),
        ]
    );
    // Every gate registered so far is dormant in every default genesis.
    let defaults = ChainParams::default().activation_heights();
    for added in SCHEMA_2_ADDED
        .iter()
        .filter(|a| matches!(a.source, Source::Gate))
    {
        assert_eq!(
            defaults
                .iter()
                .find(|(n, _)| *n == added.spec.name)
                .map(|(_, h)| *h),
            Some(None),
            "{} is a dormant ChainParams gate",
            added.spec.name
        );
    }
    let cp = SCHEMA_2_ADDED.iter().find(|a| a.spec.id == 0x0720).unwrap();
    assert!(matches!(cp.source, Source::Param(_)));
    assert_eq!(cp.spec.ty, Ty::Bytes);
    assert_eq!(cp.spec.item_width, Some(321));
    assert!(cp.spec.optional);
    let ms = SCHEMA_2_ADDED.iter().find(|a| a.spec.id == 0x252a).unwrap();
    assert!(matches!(ms.source, Source::Param(_)));
    assert_eq!(ms.spec.ty, Ty::U128);
    assert!(ms.spec.optional);
    assert_eq!(SCHEMA_2.number, 2);
    // The release that wrote it read schemas 1 and 2.
    assert!(std::ptr::eq(SCHEMA_2_RELEASE.writes, &SCHEMA_2));
    assert_eq!(
        SCHEMA_2_RELEASE
            .reads
            .iter()
            .map(|s| s.number)
            .collect::<Vec<_>>(),
        [1, 2]
    );
    // This binary keeps reading it for good and writes schema 5, which extends
    // it; schema 2 itself is unchanged.
    assert!(PRODUCTION.reads.iter().any(|s| std::ptr::eq(*s, &SCHEMA_2)));
    assert!(std::ptr::eq(PRODUCTION.writes, &ccfg::SCHEMA_5));
    assert!(ccfg::SCHEMA_5.extends(&SCHEMA_2));
    PRODUCTION.check().unwrap();
    SCHEMA_2_RELEASE.check().unwrap();
    PREVIOUS.check().unwrap();
    ENABLED.check().unwrap();
    DRAFT.check().unwrap();
}

// ── a draft field is registered, never activated ────────────────────────────

/// Dormant, a field added after schema 1 leaves the schema-1 configuration —
/// and so every rule it describes — exactly as before; set, it refuses.
#[test]
fn a_draft_field_is_held_dormant_and_refused_when_set() {
    set_example(None);
    assert_eq!(
        ccfg::build_with(&g2(), &DRAFT).unwrap(),
        ccfg::build_with(&g2(), &PREVIOUS).unwrap()
    );
    assert_eq!(ccfg::build_with(&g2(), &DRAFT).unwrap().commitment(), h(C2));

    set_example(Some(5));
    let err = ccfg::build_with(&g2(), &DRAFT).unwrap_err();
    assert!(
        err.to_string().contains("test_only_example_parameter"),
        "{err}"
    );

    let (_d, db) = schema_1_database();
    let err = check_at_startup_with(&db, &g2(), HEIGHT, &DRAFT).unwrap_err();
    assert!(matches!(err, ConfigError::Refused(_)), "{err}");
    assert!(err.to_string().contains("not activate"), "{err}");
    assert_eq!(entries(&db), fixture_entries());
    set_example(None);
}

// ── upgrade from a schema-1 database ────────────────────────────────────────

#[test]
fn a_schema_2_binary_runs_a_schema_1_database_unchanged_until_acknowledged() {
    set_example(None);
    let (_d, db) = schema_1_database();
    // Starts, compares in schema 1, re-encodes nothing — however often.
    for _ in 0..2 {
        assert_eq!(
            check_at_startup_with(&db, &g2(), HEIGHT, &ENABLED).unwrap(),
            StartupOutcome::Unchanged { commitment: h(C2) }
        );
        assert_eq!(entries(&db), fixture_entries());
    }
    let pending = pending_schema_transition_with(&db, &ENABLED)
        .unwrap()
        .unwrap();
    assert_eq!((pending.from_schema, pending.to_schema), (1, 2));
    assert_eq!(pending.old, h(C2));
    let recorded = read_record_with(&db, &ENABLED).unwrap().unwrap();
    assert_eq!(
        pending.new,
        recorded
            .config
            .extend_to(&TEST_SCHEMA_2)
            .unwrap()
            .commitment()
    );
    assert_ne!(pending.new, h(C2), "the schema is part of the commitment");
}

#[test]
fn the_schema_transition_must_name_both_commitments_exactly() {
    let (_d, db) = schema_1_database();
    let new = moved_commitment(&db, &ENABLED);
    let zero = Hash::from([0u8; 32]);
    for (old, n) in [(zero, new), (h(C2), zero), (h(C2), h(C2)), (new, new)] {
        let err = acknowledge_schema_transition_with(&db, HEIGHT, old, n, &ENABLED).unwrap_err();
        assert!(matches!(err, ConfigError::Refused(_)), "{err}");
    }
    assert_eq!(entries(&db), fixture_entries());
}

#[test]
fn the_schema_transition_moves_the_record_and_keeps_its_history() {
    set_example(None);
    let (_d, db) = schema_1_database();
    let fixture = fixture_entries();
    let new = moved_commitment(&db, &ENABLED);

    let done = acknowledge_schema_transition_with(&db, HEIGHT, h(C2), new, &ENABLED).unwrap();
    assert_eq!(done.seq, 3);
    assert_eq!((done.from_schema, done.to_schema), (1, 2));
    assert_eq!((done.from, done.to), (h(C2), new));
    assert_eq!(done.added, test_added_ids());

    let r = read_record_with(&db, &ENABLED).unwrap().unwrap();
    assert_eq!(r.config.schema().number, 2);
    assert_eq!(r.commitment, new);
    assert_eq!(r.initial_commitment, h(C0), "history start preserved");
    assert_eq!(r.baseline_height, 0);
    assert_eq!(r.transition_count, 3);
    assert_eq!(r.config.get(EXAMPLE_ID), Some(&Value::Absent));

    // The schema-1 history is untouched, byte for byte.
    let after = entries(&db);
    assert_eq!(after[1], fixture[1]);
    assert_eq!(after[2], fixture[2]);
    // The new entry keeps the schema-1 encoding it replaced.
    let history = read_transitions_with(&db, &ENABLED).unwrap();
    let t = &history[2];
    assert_eq!(t.kind, TransitionKind::SchemaTransition);
    assert_eq!(t.kind.label(), "schema-transition");
    assert_eq!(t.at_height, HEIGHT);
    assert_eq!(t.changed_ids, test_added_ids());
    let old = ConsensusConfig::decode(&t.old_encoding).expect("a schema-1 encoding");
    assert_eq!(old.schema().number, 1);
    assert_eq!(commitment_of(&t.old_encoding), h(C2));
    let fixture_record = ccfg::read_record(&{
        let (_d2, fx) = schema_1_database();
        fx
    })
    .unwrap()
    .unwrap();
    assert_eq!(old, fixture_record.config);

    // Restart: the moved record matches, nothing is pending, a second
    // transition has nothing to do.
    for _ in 0..2 {
        assert_eq!(
            check_at_startup_with(&db, &g2(), HEIGHT, &ENABLED).unwrap(),
            StartupOutcome::Unchanged { commitment: new }
        );
    }
    assert_eq!(pending_schema_transition_with(&db, &ENABLED).unwrap(), None);
    let err = acknowledge_schema_transition_with(&db, HEIGHT, new, new, &ENABLED).unwrap_err();
    assert!(err.to_string().contains("already recorded"), "{err}");
    assert_eq!(read_transitions_with(&db, &ENABLED).unwrap().len(), 3);
}

/// After the move, a schema-2 field is a field like any other: setting it is
/// refused at start and accepted only by the existing acknowledgement.
#[test]
fn after_the_transition_schema_2_fields_follow_the_existing_rules() {
    let (_d, db, new) = transitioned();
    set_example(Some(7));
    let err = check_at_startup_with(&db, &g2(), HEIGHT, &ENABLED).unwrap_err();
    assert!(
        err.to_string().contains("test_only_example_parameter"),
        "{err}"
    );
    assert!(
        err.to_string().contains("acknowledge-consensus-config"),
        "{err}"
    );
    let now = ccfg::build_with(&g2(), &ENABLED).unwrap().commitment();
    let done = acknowledge_with(&db, &g2(), HEIGHT, new, now, &ENABLED).unwrap();
    assert_eq!(done.seq, 4);
    assert_eq!(done.changes[0].id, EXAMPLE_ID);
    assert_eq!(
        check_at_startup_with(&db, &g2(), HEIGHT, &ENABLED).unwrap(),
        StartupOutcome::Unchanged { commitment: now }
    );
    set_example(None);
}

/// Before the move, a value only schema 2 can express refuses — at start and
/// in the field-level acknowledgement — and names the schema transition. The
/// two are never combined.
#[test]
fn before_the_transition_a_schema_2_value_refuses_and_names_the_transition() {
    let (_d, db) = schema_1_database();
    let new = moved_commitment(&db, &ENABLED);
    set_example(Some(5));
    let err = check_at_startup_with(&db, &g2(), HEIGHT, &ENABLED).unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, ConfigError::Refused(_)), "{msg}");
    assert!(msg.contains("acknowledge-consensus-config-schema"), "{msg}");
    assert!(msg.contains(C2), "{msg}");
    assert!(msg.contains(&new.to_string()), "{msg}");
    let err = acknowledge_with(&db, &g2(), HEIGHT, h(C2), new, &ENABLED).unwrap_err();
    assert!(err.to_string().contains("schema 1 cannot express"), "{err}");
    assert_eq!(entries(&db), fixture_entries());
    set_example(None);
}

#[test]
fn a_fresh_database_records_schema_2_directly() {
    set_example(None);
    let dir = TempDir::new().unwrap();
    let db = Database::open_default(dir.path()).unwrap();
    let out = check_at_startup_with(&db, &g2(), 0, &ENABLED).unwrap();
    let expected = ccfg::build_with(&g2(), &ENABLED).unwrap();
    assert_eq!(expected.schema().number, 2);
    assert_eq!(
        out,
        StartupOutcome::Initialized {
            commitment: expected.commitment(),
            baseline_height: 0
        }
    );
    let r = read_record_with(&db, &ENABLED).unwrap().unwrap();
    assert_eq!(r.config, expected);
    assert_eq!(r.transition_count, 0);
    assert_eq!(pending_schema_transition_with(&db, &ENABLED).unwrap(), None);
}

/// The real schema 2: the schema-2 release's transition re-encodes, adding
/// only its registered fields, all absent. This binary runs the result as it
/// stands.
#[test]
fn the_real_schema_2_transition_adds_only_its_registered_fields_absent() {
    let (_d, db) = schema_1_database();
    let new = moved_commitment(&db, &SCHEMA_2_RELEASE);
    let done =
        acknowledge_schema_transition_with(&db, HEIGHT, h(C2), new, &SCHEMA_2_RELEASE).unwrap();
    assert_eq!(done.added, real_added_ids());
    let r = read_record_with(&db, &SCHEMA_2_RELEASE).unwrap().unwrap();
    for id in real_added_ids() {
        assert_eq!(r.config.get(id), Some(&Value::Absent), "{id:#06x}");
    }
    assert!(done.added.contains(&0x0720), "{:?}", done.added);
    for policy in [&SCHEMA_2_RELEASE, &PRODUCTION] {
        assert_eq!(
            check_at_startup_with(&db, &g2(), HEIGHT, policy).unwrap(),
            StartupOutcome::Unchanged { commitment: new }
        );
    }
    // The previous release refuses it.
    assert!(matches!(
        read_record_with(&db, &PREVIOUS),
        Err(ConfigError::RecordCorrupt(_))
    ));
}

// ── older binaries ──────────────────────────────────────────────────────────

/// The previous release — it reads only schema 1 — refuses a schema-2 record,
/// whether a database moved to schema 2 or a fresh one the schema-2 release
/// created, and rewrites nothing. This binary runs either as it stands.
#[test]
fn a_schema_1_binary_refuses_a_schema_2_record() {
    let (_d, moved) = schema_1_database();
    let new = moved_commitment(&moved, &SCHEMA_2_RELEASE);
    acknowledge_schema_transition_with(&moved, HEIGHT, h(C2), new, &SCHEMA_2_RELEASE).unwrap();
    let fresh_dir = TempDir::new().unwrap();
    let fresh = Database::open_default(fresh_dir.path()).unwrap();
    check_at_startup_with(&fresh, &g2(), 0, &SCHEMA_2_RELEASE).unwrap();

    for db in [&moved, &fresh] {
        let before = entries(db);
        let err = read_record_with(db, &PREVIOUS).unwrap_err();
        assert!(matches!(err, ConfigError::RecordCorrupt(_)), "{err}");
        assert!(err.to_string().contains("schema 2"), "{err}");
        assert!(err.to_string().contains("newer binary"), "{err}");

        let err = check_at_startup_with(db, &g2(), HEIGHT, &PREVIOUS).unwrap_err();
        assert!(err.to_string().contains("newer binary"), "{err}");
        assert!(acknowledge_with(db, &g2(), HEIGHT, h(C2), h(C2), &PREVIOUS).is_err());
        assert!(acknowledge_schema_transition_with(db, HEIGHT, h(C2), h(C2), &PREVIOUS).is_err());

        let raw = db.get(cf::META, RECORD_KEY).unwrap().unwrap();
        assert_eq!(
            ConsensusConfig::decode_with(&raw[87..], PREVIOUS.reads),
            Err(ConfigError::UnknownSchema(2))
        );
        assert_eq!(&entries(db), &before, "nothing rewritten");

        // This binary starts on it.
        assert!(matches!(
            ccfg::check_at_startup(db, &g2(), HEIGHT).unwrap(),
            StartupOutcome::Unchanged { .. }
        ));
    }
}

// ── interrupted transition ──────────────────────────────────────────────────

/// The record and its transition are one durable batch. A crash before the
/// batch commits leaves the schema-1 database, from which the transition can
/// simply be run again.
#[test]
fn a_crash_before_the_batch_commits_leaves_schema_1_and_can_be_retried() {
    let (dir, db) = schema_1_database();
    let new = moved_commitment(&db, &ENABLED);
    // Stage the transition's batch and lose it, as a crash would.
    {
        let mut batch = db.batch();
        batch.put(cf::META, &transition_key(3), b"staged").unwrap();
        drop(batch);
    }
    drop(db);
    let db = Database::open_default(dir.path()).unwrap();
    assert_eq!(entries(&db), fixture_entries());
    assert_eq!(
        check_at_startup_with(&db, &g2(), HEIGHT, &ENABLED).unwrap(),
        StartupOutcome::Unchanged { commitment: h(C2) }
    );
    acknowledge_schema_transition_with(&db, HEIGHT, h(C2), new, &ENABLED).unwrap();
    assert_eq!(
        read_record_with(&db, &ENABLED)
            .unwrap()
            .unwrap()
            .config
            .schema()
            .number,
        2
    );
}

/// A crash after the batch commits leaves schema 2, complete, across a
/// reopen; running the transition again changes nothing.
#[test]
fn a_crash_after_the_batch_commits_leaves_schema_2_complete() {
    let (dir, db, new) = transitioned();
    let after = entries(&db);
    drop(db);
    let db = Database::open_default(dir.path()).unwrap();
    assert_eq!(entries(&db), after);
    assert_eq!(
        check_at_startup_with(&db, &g2(), HEIGHT, &ENABLED).unwrap(),
        StartupOutcome::Unchanged { commitment: new }
    );
    assert!(acknowledge_schema_transition_with(&db, HEIGHT, h(C2), new, &ENABLED).is_err());
    assert_eq!(entries(&db), after);
}

/// A database holding only half of the transition — which one batch rules
/// out, and only damage can produce — is refused, never repaired or recreated.
#[test]
fn half_a_transition_is_refused_and_never_repaired() {
    let (_d, moved, _new) = transitioned();
    let moved_entries = entries(&moved);
    let new_record = moved_entries[0].clone();
    let new_transition = moved_entries[3].clone();

    // Transition entry written, record not.
    let (_d1, db) = schema_1_database();
    db.put(cf::META, &new_transition.0, &new_transition.1)
        .unwrap();
    let before = entries(&db);
    for policy in [&ENABLED, &PRODUCTION] {
        let err = check_at_startup_with(&db, &g2(), HEIGHT, policy).unwrap_err();
        assert!(matches!(err, ConfigError::RecordCorrupt(_)), "{err}");
    }
    assert!(acknowledge_schema_transition_with(&db, HEIGHT, h(C2), h(C2), &ENABLED).is_err());
    assert_eq!(entries(&db), before);

    // Record written, transition entry not.
    let (_d2, db) = schema_1_database();
    db.put(cf::META, &new_record.0, &new_record.1).unwrap();
    let before = entries(&db);
    let err = check_at_startup_with(&db, &g2(), HEIGHT, &ENABLED).unwrap_err();
    assert!(matches!(err, ConfigError::RecordCorrupt(_)), "{err}");
    assert_eq!(entries(&db), before);
}

// ── corruption ──────────────────────────────────────────────────────────────

fn tamper(db: &Database, key: &[u8], f: impl FnOnce(&mut Vec<u8>)) {
    let mut raw = db.get(cf::META, key).unwrap().unwrap();
    f(&mut raw);
    db.put(cf::META, key, &raw).unwrap();
}

/// Offsets inside a transition entry.
const T_KIND: usize = 2 + 8;
const T_CHANGED_IDS: usize = 2 + 8 + 1 + 8 + 32 + 32 + 2;

type Damage = Box<dyn Fn(&Database)>;

#[test]
fn a_damaged_schema_2_database_is_refused_and_never_recreated() {
    let cases: Vec<(&str, Damage)> = vec![
        (
            "schema transition's old encoding flipped",
            Box::new(|db| tamper(db, &transition_key(3), |r| *r.last_mut().unwrap() ^= 1)),
        ),
        (
            "schema transition lists another field",
            Box::new(|db| tamper(db, &transition_key(3), |r| r[T_CHANGED_IDS] ^= 1)),
        ),
        (
            "an acknowledgement relabelled a schema transition",
            Box::new(|db| tamper(db, &transition_key(2), |r| r[T_KIND] = 3)),
        ),
        (
            "schema transition relabelled an acknowledgement and a gate",
            Box::new(|db| tamper(db, &transition_key(3), |r| r[T_KIND] = 9)),
        ),
        (
            "record schema unknown to every binary",
            Box::new(|db| tamper(db, RECORD_KEY, |r| r[87 + 7] = 3)),
        ),
        (
            "record encoding flipped",
            Box::new(|db| tamper(db, RECORD_KEY, |r| *r.last_mut().unwrap() ^= 1)),
        ),
        (
            "schema-1 history entry removed",
            Box::new(|db| db.delete(cf::META, &transition_key(1)).unwrap()),
        ),
    ];
    for (what, damage) in cases {
        let (_d, db, _new) = transitioned();
        damage(&db);
        let before = entries(&db);
        let err = check_at_startup_with(&db, &g2(), HEIGHT, &ENABLED).unwrap_err();
        assert!(
            matches!(err, ConfigError::RecordCorrupt(_)),
            "{what}: {err}"
        );
        assert!(
            acknowledge_schema_transition_with(&db, HEIGHT, h(C2), h(C2), &ENABLED).is_err(),
            "{what}"
        );
        assert_eq!(entries(&db), before, "{what}: rewritten");
    }
}

/// A schema-1 database carrying a forged schema transition is refused: there
/// is no schema it re-encodes into.
#[test]
fn a_schema_transition_in_a_schema_1_history_is_refused() {
    let (_d, db) = schema_1_database();
    tamper(&db, &transition_key(2), |r| r[T_KIND] = 3);
    for policy in [&PRODUCTION, &ENABLED] {
        let err = check_at_startup_with(&db, &g2(), HEIGHT, policy).unwrap_err();
        assert!(matches!(err, ConfigError::RecordCorrupt(_)), "{err}");
    }
}

// ── the registry rules ──────────────────────────────────────────────────────

const REUSES_A_SCHEMA_1_ID: &[AddedField] = &[AddedField {
    spec: example_spec(0x0001, "chain_id_again", true),
    source: Source::Param(example_value),
}];
const REUSES_A_SCHEMA_1_NAME: &[AddedField] = &[AddedField {
    spec: example_spec(EXAMPLE_ID, "chain_id", true),
    source: Source::Param(example_value),
}];
const REQUIRED: &[AddedField] = &[AddedField {
    spec: example_spec(EXAMPLE_ID, "required_example", false),
    source: Source::Param(example_value),
}];
const GATE_OUTSIDE_RANGE: &[AddedField] = &[AddedField {
    spec: example_spec(EXAMPLE_ID, "example_enabled_from_height", true),
    source: Source::Gate,
}];
const PARAM_IN_GATE_RANGE: &[AddedField] = &[AddedField {
    spec: example_spec(0x1ffe, "example_param", true),
    source: Source::Param(example_value),
}];
static BAD_1: Schema = Schema {
    number: 2,
    previous: Some(&SCHEMA_1),
    added: REUSES_A_SCHEMA_1_ID,
};
static BAD_2: Schema = Schema {
    number: 2,
    previous: Some(&SCHEMA_1),
    added: REUSES_A_SCHEMA_1_NAME,
};
static BAD_3: Schema = Schema {
    number: 2,
    previous: Some(&SCHEMA_1),
    added: REQUIRED,
};
static BAD_4: Schema = Schema {
    number: 2,
    previous: Some(&SCHEMA_1),
    added: GATE_OUTSIDE_RANGE,
};
static BAD_5: Schema = Schema {
    number: 2,
    previous: Some(&SCHEMA_1),
    added: PARAM_IN_GATE_RANGE,
};
static BAD_6: Schema = Schema {
    number: 3,
    previous: Some(&SCHEMA_1),
    added: TEST_ADDED,
};
/// A gate registered in a schema but unknown to `ChainParams`: its value
/// cannot be computed, so building refuses rather than commit an absence.
const UNKNOWN_GATE: &[AddedField] = &[AddedField {
    spec: example_spec(0x1ffd, "no_such_gate_enabled_from_height", true),
    source: Source::Gate,
}];
static UNKNOWN_GATE_SCHEMA: Schema = Schema {
    number: 2,
    previous: Some(&SCHEMA_1),
    added: UNKNOWN_GATE,
};

static UNKNOWN_GATE_POLICY: SchemaPolicy = SchemaPolicy {
    reads: &[&SCHEMA_1, &UNKNOWN_GATE_SCHEMA],
    writes: &UNKNOWN_GATE_SCHEMA,
    knows: &UNKNOWN_GATE_SCHEMA,
};

#[test]
fn a_malformed_registry_refuses_to_build() {
    for bad in [&BAD_1, &BAD_2, &BAD_3, &BAD_4, &BAD_5, &BAD_6] {
        assert!(bad.check().is_err(), "{:?}", bad.added[0].spec.name);
        let policy = Box::leak(Box::new(SchemaPolicy {
            reads: Box::leak(Box::new([&SCHEMA_1 as &'static Schema])),
            writes: &SCHEMA_1,
            knows: bad,
        }));
        assert!(matches!(
            ccfg::build_with(&g0(), policy),
            Err(ConfigError::Build(_))
        ));
    }
    UNKNOWN_GATE_SCHEMA.check().unwrap();
    let policy = &UNKNOWN_GATE_POLICY;
    assert!(ccfg::build_with(&g0(), policy).is_err());
}

/// The test schema encodes and decodes under the same strict rules as
/// schema 1, and its added field is bound by the commitment.
#[test]
fn a_schema_2_encoding_round_trips_and_binds_its_added_field() {
    set_example(Some(9));
    let c = ccfg::build_with(&g2(), &ENABLED).unwrap();
    let bytes = c.encode();
    assert_eq!(u16::from_le_bytes([bytes[7], bytes[8]]), 2);
    assert_eq!(
        ConsensusConfig::decode_with(&bytes, ENABLED.reads).unwrap(),
        c
    );
    // The previous release does not read schema 2; this binary reads the real
    // schema 2, which has no test-only field.
    assert_eq!(
        ConsensusConfig::decode_with(&bytes, PREVIOUS.reads),
        Err(ConfigError::UnknownSchema(2))
    );
    assert!(matches!(
        ConsensusConfig::decode(&bytes),
        Err(ConfigError::Malformed(_))
    ));
    set_example(Some(10));
    assert_ne!(
        ccfg::build_with(&g2(), &ENABLED).unwrap().commitment(),
        c.commitment()
    );
    // A schema-2 encoding missing its added field is refused.
    let schema_1_bytes = ccfg::build_with(&g2(), &PREVIOUS).unwrap().encode();
    let mut forged = schema_1_bytes.clone();
    forged[7..9].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(
        ConsensusConfig::decode_with(&forged, ENABLED.reads),
        Err(ConfigError::Malformed(_))
    ));
    set_example(None);
}

// ── #277's gate on a released schema-1 database ─────────────────────────────

/// Id of `credential_schema_validation_enabled_from_height` (#277).
const CREDENTIAL_GATE: u16 = 0x103f;

fn with_credential_gate(h: Option<u64>) -> Genesis {
    let mut g = g2();
    g.params.credential_schema_validation_enabled_from_height = h;
    g
}

/// The upgrade path for #277's gate, from the schema-1 record a released
/// binary wrote:
///
/// * dormant, this binary starts on it and rewrites nothing, as the previous
///   release did;
/// * set, the previous release refuses (it records schema 1), and this binary
///   refuses too, naming the schema transition, until the operator moves the
///   record explicitly;
/// * after the move, the same genesis is accepted at start as an ordinary gate
///   reschedule of 0x103f alone, recorded in the history after the schema-1
///   entries, which stay as they were;
/// * a height the chain has already passed is refused, as for every gate.
#[test]
fn the_credential_gate_on_a_schema_1_database_waits_for_the_schema_transition() {
    let ahead = HEIGHT + 1_000;
    let (_d, db) = schema_1_database();

    // Dormant: unchanged, under both binaries.
    let dormant = with_credential_gate(None);
    assert_eq!(
        check_at_startup_with(&db, &dormant, HEIGHT, &PREVIOUS).unwrap(),
        StartupOutcome::Unchanged { commitment: h(C2) }
    );
    assert_eq!(
        check_at_startup_with(&db, &dormant, HEIGHT, &PRODUCTION).unwrap(),
        StartupOutcome::Unchanged { commitment: h(C2) }
    );
    assert_eq!(entries(&db), fixture_entries());

    // Set: the previous release cannot record it.
    let set = with_credential_gate(Some(ahead));
    let err = check_at_startup_with(&db, &set, HEIGHT, &PREVIOUS).unwrap_err();
    assert!(matches!(err, ConfigError::Refused(_)), "{err}");
    assert!(
        err.to_string()
            .contains("credential_schema_validation_enabled_from_height"),
        "{err}"
    );
    assert_eq!(entries(&db), fixture_entries());

    // Set, this binary, record still schema 1: refused, naming the move.
    let new = moved_commitment(&db, &PRODUCTION);
    let err = check_at_startup_with(&db, &set, HEIGHT, &PRODUCTION).unwrap_err();
    assert!(matches!(err, ConfigError::Refused(_)), "{err}");
    assert!(
        err.to_string()
            .contains("acknowledge-consensus-config-schema"),
        "{err}"
    );
    let computed = ccfg::build_with(&set, &PRODUCTION).unwrap().commitment();
    let err = acknowledge_with(&db, &set, HEIGHT, h(C2), computed, &PRODUCTION).unwrap_err();
    assert!(err.to_string().contains("schema 1 cannot express"), "{err}");
    assert_eq!(entries(&db), fixture_entries());

    // The explicit move: 0x103f arrives absent; the history is kept.
    let moved = acknowledge_schema_transition_with(&db, HEIGHT, h(C2), new, &PRODUCTION).unwrap();
    assert!(moved.added.contains(&CREDENTIAL_GATE), "{:?}", moved.added);
    let r = read_record_with(&db, &PRODUCTION).unwrap().unwrap();
    assert_eq!(r.config.get(CREDENTIAL_GATE), Some(&Value::Absent));
    let fixture = fixture_entries();
    let after = entries(&db);
    assert_eq!(after[1..3], fixture[1..3], "schema-1 history untouched");

    // A passed height is still refused after the move.
    let passed = with_credential_gate(Some(HEIGHT));
    let err = check_at_startup_with(&db, &passed, HEIGHT, &PRODUCTION).unwrap_err();
    assert!(err.to_string().contains("already passed"), "{err}");

    // A future height is now an ordinary gate reschedule of 0x103f alone.
    let out = check_at_startup_with(&db, &set, HEIGHT, &PRODUCTION).unwrap();
    let StartupOutcome::GatesRescheduled { from, to, changes } = out else {
        panic!("expected a gate reschedule, got {out:?}");
    };
    assert_eq!((from, to), (new, computed));
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].id, CREDENTIAL_GATE);
    assert_eq!(
        (&changes[0].from, &changes[0].to),
        (&Value::Absent, &Value::U64(ahead))
    );
    let history = read_transitions_with(&db, &PRODUCTION).unwrap();
    let kinds: Vec<_> = history.iter().map(|t| t.kind).collect();
    assert_eq!(
        kinds,
        [
            TransitionKind::GateReschedule,
            TransitionKind::OperatorAcknowledged,
            TransitionKind::SchemaTransition,
            TransitionKind::GateReschedule,
        ]
    );
    assert_eq!(history[3].changed_ids, vec![CREDENTIAL_GATE]);
    assert_eq!(
        check_at_startup_with(&db, &set, HEIGHT, &PRODUCTION).unwrap(),
        StartupOutcome::Unchanged {
            commitment: computed
        }
    );
}

/// Id of `messaging_timestamp_units_enabled_from_height` (#278) and of the
/// constant its rule reads.
const MESSAGING_GATE: u16 = 0x1040;
const MESSAGING_MS_PER_SECOND: u16 = 0x252a;

/// #278's gate, after the schema transition, moves two fields: the height and
/// the constant committed while the gate is set. The constant is not a gate,
/// so start refuses and names the acknowledgement instead of recording a
/// reschedule; acknowledged, both are recorded together.
#[test]
fn the_messaging_gate_on_a_transitioned_database_is_acknowledged_with_its_constant() {
    let ahead = HEIGHT + 1_000;
    let (_d, db) = schema_1_database();
    let new = moved_commitment(&db, &PRODUCTION);
    ccfg::acknowledge_schema_transition(&db, HEIGHT, h(C2), new).unwrap();

    let mut set = g2();
    set.params.messaging_timestamp_units_enabled_from_height = Some(ahead);
    let before = entries(&db);
    let err = ccfg::check_at_startup(&db, &set, HEIGHT).unwrap_err();
    assert!(matches!(err, ConfigError::Refused(_)), "{err}");
    let msg = err.to_string();
    assert!(msg.contains("MESSAGING_TIMESTAMP_MS_PER_SECOND"), "{msg}");
    assert!(msg.contains("acknowledge-consensus-config"), "{msg}");
    assert_eq!(entries(&db), before, "nothing recorded");

    let computed = ccfg::build(&set).unwrap().commitment();
    let ack = ccfg::acknowledge(&db, &set, HEIGHT, new, computed).unwrap();
    let mut ids: Vec<u16> = ack.changes.iter().map(|c| c.id).collect();
    ids.sort();
    assert_eq!(ids, [MESSAGING_GATE, MESSAGING_MS_PER_SECOND]);
    assert_eq!(
        ccfg::check_at_startup(&db, &set, HEIGHT).unwrap(),
        StartupOutcome::Unchanged {
            commitment: computed
        }
    );
}

// ── #215: the compute-pool parameters ──────────────────────────────────────

/// TEST_ONLY values (no proposed parameter): every cap 1,
/// `output_availability_blocks` on the #129 relation-1 floor (200), everything
/// else 0.
fn test_only_compute_pool_params() -> ComputePoolParamsV1 {
    let text = r#"{
        "b_offer": 0, "b_commit": 0, "b_check": 0,
        "c_layer": 0, "c_tok": 0, "c_sel": 0, "c_emit": 0,
        "accept_reimb": 0, "commit_verify_reimb": 0, "publish_reimb": 0,
        "observe_reimb": 0, "check_reimb": 0, "settle_reimb": 0, "reassign_reimb": 0,
        "max_work_units": 1, "max_generations": 1, "max_reprovisionable_units": 1,
        "max_attempts_per_unit": 1, "max_reassignments_per_file": 1,
        "k_susp": 0, "w_susp": 0, "s_susp": 0, "n_invite_max": 0,
        "max_retention_files_per_job": 1, "max_retention_updates_per_block": 1,
        "max_reverse_index_entries": 1, "output_availability_blocks": 200,
        "d_avail": 0, "d_ack": 0, "d_final": 0
    }"#;
    serde_json::from_str(text).unwrap()
}

/// Undeclared, the parameters leave the schema-1 configuration — and its
/// commitment — exactly as released, and are absent in schema 2.
#[test]
fn undeclared_compute_pool_params_change_nothing() {
    assert_eq!(g2().params.compute_pool_params, None);
    assert_eq!(
        ccfg::build_with(&g2(), &PREVIOUS).unwrap().commitment(),
        h(C2)
    );
    let real = ccfg::build(&g2()).unwrap();
    assert_eq!(real.get(0x0720), Some(&Value::Absent));
}

/// Declared, a binary that records schema 1 refuses to start (a draft field
/// is never activated); a schema-2 binary commits the canonical encoding.
#[test]
fn declared_compute_pool_params_are_refused_by_schema_1_and_committed_by_schema_2() {
    let p = test_only_compute_pool_params();
    let mut g = g2();
    g.params.compute_pool_params = Some(p);
    // Admitted by genesis validation (g2 itself carries an unrelated gate
    // the loader refuses, so check over the default parameters).
    let mut admitted = g0().params;
    admitted.compute_pool_params = Some(p);
    admitted.validate().unwrap();

    let err = ccfg::build_with(&g, &PREVIOUS).unwrap_err();
    assert!(err.to_string().contains("compute_pool_params"), "{err}");

    let c = ccfg::build_with(&g, &PRODUCTION).unwrap();
    assert_eq!(c.get(0x0720), Some(&Value::Bytes(p.try_encode().unwrap())));
    let absent = ccfg::build_with(&g2(), &PRODUCTION).unwrap();
    assert_ne!(c.commitment(), absent.commitment());

    // One field changed, one commitment changed.
    let mut q = p;
    q.d_final = 1;
    let mut g_q = g2();
    g_q.params.compute_pool_params = Some(q);
    assert_ne!(
        ccfg::build_with(&g_q, &PRODUCTION).unwrap().commitment(),
        c.commitment()
    );
}

// ── a field-level difference is made in one schema ──────────────────────────

/// `diff` refuses two configurations of different schemas in every build —
/// the check is a runtime refusal, not a debug assertion — rather than walking
/// the fields they share and dropping the ones the newer schema adds.
#[test]
fn a_difference_across_schemas_is_refused_in_every_build() {
    set_example(None);
    let one = ccfg::build_with(&g2(), &PREVIOUS).unwrap();
    assert_eq!(one.schema().number, 1);

    // The same rules carried into a schema with an added field: the shared
    // fields are equal, so a cross-schema walk would report no difference.
    let two = one.extend_to(&TEST_SCHEMA_2).unwrap();
    // The real schema 2, its added fields absent: still refused.
    let real_two = one.extend_to(&SCHEMA_2).unwrap();
    // A schema-2 configuration whose added field is set: a cross-schema walk
    // would drop exactly the field that moved.
    set_example(Some(5));
    let two_set = ccfg::build_with(&g2(), &ENABLED).unwrap();
    set_example(None);
    assert_eq!(two_set.get(EXAMPLE_ID), Some(&Value::U64(5)));

    for (a, b) in [
        (&one, &two),
        (&two, &one),
        (&one, &real_two),
        (&real_two, &one),
        (&one, &two_set),
        (&two_set, &one),
    ] {
        let err = a.diff(b).unwrap_err();
        assert!(matches!(err, ConfigError::Refused(_)), "{err}");
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("schema {}", a.schema().number))
                && msg.contains(&format!("schema {}", b.schema().number)),
            "{msg}"
        );
    }
}

/// Within one schema the difference is unchanged, including on the field a
/// later schema adds.
#[test]
fn a_difference_within_one_schema_is_reported_field_by_field() {
    set_example(None);
    let one = ccfg::build_with(&g2(), &PREVIOUS).unwrap();
    assert_eq!(one.diff(&one).unwrap(), Vec::new());
    let ids: Vec<u16> = ccfg::build_with(&g0(), &PREVIOUS)
        .unwrap()
        .diff(&one)
        .unwrap()
        .into_iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(ids.len(), 2, "{ids:?}");

    let absent = one.extend_to(&TEST_SCHEMA_2).unwrap();
    set_example(Some(5));
    let set = ccfg::build_with(&g2(), &ENABLED).unwrap();
    set_example(None);
    let changes = absent.diff(&set).unwrap();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].id, EXAMPLE_ID);
    assert_eq!(changes[0].name, "test_only_example_parameter");
    assert_eq!(
        (&changes[0].from, &changes[0].to),
        (&Value::Absent, &Value::U64(5))
    );
}

/// The startup comparison and the acknowledgement diff in the record's schema,
/// so a schema-1 record under a binary that writes schema 2 still gets a
/// field-level difference, not a cross-schema refusal.
#[test]
fn record_comparisons_stay_in_the_record_schema() {
    set_example(None);
    let (_d, db) = schema_1_database();
    let mut changed = g2();
    changed.params.max_contract_gas += 1;
    let err = check_at_startup_with(&db, &changed, HEIGHT, &ENABLED).unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, ConfigError::Refused(_)), "{msg}");
    assert!(msg.contains("max_contract_gas"), "{msg}");
    assert!(!msg.contains("cannot compare"), "{msg}");

    let now = ccfg::build_with(&changed, &PREVIOUS).unwrap().commitment();
    let ack = acknowledge_with(&db, &changed, HEIGHT, h(C2), now, &ENABLED).unwrap();
    assert_eq!(ack.changes.len(), 1);
    assert_eq!(ack.changes[0].name, "max_contract_gas");
}

// ── older schemas stay readable ─────────────────────────────────────────────

/// A binary that reads schema 2 but has dropped schema 1 cannot verify a
/// history that moved from schema 1: the schema transition's kept encoding is
/// unreadable to it, and it refuses to start. This is why `reads` only grows.
#[test]
fn dropping_an_older_schema_from_reads_refuses_a_transitioned_history() {
    static DROPPED_SCHEMA_1: SchemaPolicy = SchemaPolicy {
        reads: &[&TEST_SCHEMA_2],
        writes: &TEST_SCHEMA_2,
        knows: &TEST_SCHEMA_5,
    };
    DROPPED_SCHEMA_1.check().unwrap();
    set_example(None);
    let (_d, db, new) = transitioned();
    let before = entries(&db);
    // The record itself is schema 2 and decodes; only the history fails.
    let err = read_record_with(&db, &DROPPED_SCHEMA_1).unwrap_err();
    assert!(matches!(err, ConfigError::RecordCorrupt(_)), "{err}");
    assert!(err.to_string().contains("unreadable encoding"), "{err}");
    let err = check_at_startup_with(&db, &g2(), HEIGHT, &DROPPED_SCHEMA_1).unwrap_err();
    assert!(matches!(err, ConfigError::RecordCorrupt(_)), "{err}");
    assert_eq!(entries(&db), before);
    // Keeping schema 1 readable, the same database starts.
    assert_eq!(
        check_at_startup_with(&db, &g2(), HEIGHT, &ENABLED).unwrap(),
        StartupOutcome::Unchanged { commitment: new }
    );
}

/// The pending transition computed from an already read record is the one
/// read from the database, before and after the transition.
#[test]
fn the_pending_transition_of_a_read_record_matches_the_database() {
    set_example(None);
    let (_d, db) = schema_1_database();
    for policy in [&ENABLED, &PRODUCTION, &DRAFT, &PRODUCTION] {
        let record = read_record_with(&db, policy).unwrap();
        assert_eq!(
            pending_schema_transition_for(record.as_ref(), policy),
            pending_schema_transition_with(&db, policy).unwrap()
        );
    }
    assert!(pending_schema_transition_for(None, &ENABLED).is_none());
    let (_d, db, _new) = transitioned();
    let record = read_record_with(&db, &ENABLED).unwrap();
    assert!(record.is_some());
    assert_eq!(
        pending_schema_transition_for(record.as_ref(), &ENABLED),
        None
    );
    assert_eq!(pending_schema_transition_with(&db, &ENABLED).unwrap(), None);
}

/// #279: the metering gate and block budget are registered in the draft and
/// held dormant — unset, the schema-1 configuration is unchanged; set, this
/// binary refuses rather than run a rule it does not record.
/// The wire order is ascending id, not registration order: the real schema 2
/// with `SCHEMA_2_ADDED` listed in reverse encodes every genesis, with every
/// schema-2 field set or none, to the same bytes and commitment. The list's
/// order is history (append-only); it is never format.
#[test]
fn schema_2_encodes_in_id_order_whatever_the_registration_order() {
    let reversed: Vec<AddedField> = SCHEMA_2_ADDED.iter().rev().copied().collect();
    let schema: &'static Schema = Box::leak(Box::new(Schema {
        number: 2,
        previous: Some(&SCHEMA_1),
        added: Box::leak(reversed.into_boxed_slice()),
    }));
    let reads: &'static [&'static Schema] = Box::leak(Box::new([&SCHEMA_1, schema]));
    let three: &'static Schema = Box::leak(Box::new(Schema {
        number: 3,
        previous: Some(schema),
        added: ccfg::schema::SCHEMA_3_ADDED,
    }));
    let four: &'static Schema = Box::leak(Box::new(Schema {
        number: 4,
        previous: Some(three),
        added: ccfg::schema::SCHEMA_4_ADDED,
    }));
    let knows: &'static Schema = Box::leak(Box::new(Schema {
        number: 5,
        previous: Some(four),
        added: ccfg::schema::SCHEMA_5_ADDED,
    }));
    let policy: &'static SchemaPolicy = Box::leak(Box::new(SchemaPolicy {
        reads,
        writes: schema,
        knows,
    }));
    schema.check().unwrap();
    let ids = |s: &'static Schema| s.specs().iter().map(|f| f.id).collect::<Vec<_>>();
    assert_eq!(ids(schema), ids(&SCHEMA_2));
    assert!(ids(&SCHEMA_2).windows(2).all(|w| w[0] < w[1]));

    let mut all_set = g2();
    all_set.params.credential_schema_validation_enabled_from_height = Some(5_000);
    all_set.params.contract_error_rollback_enabled_from_height = Some(6_000);
    // The metering gate and the values it commits are covered in
    // `consensus_config_metering.rs`; the budget is never committed without it.
    for genesis in [g2(), all_set] {
        let a = ccfg::build_with(&genesis, &SCHEMA_2_RELEASE).unwrap();
        let b = ccfg::build_with(&genesis, policy).unwrap();
        assert_eq!(a.encode(), b.encode());
        assert_eq!(a.commitment(), b.commitment());
    }
}

/// The metering fields are dormant until the gate is set: the previous
/// release's schema-1 encoding is unchanged, a schema-1 binary cannot hold the
/// gate, this binary commits the ratified values with it (#279), and a budget
/// without the gate is never built.
#[test]
fn the_contract_metering_fields_are_dormant() {
    assert_eq!(
        ccfg::build_with(&g2(), &PREVIOUS).unwrap().commitment(),
        h(C2)
    );
    let mut g = g2();
    g.params.contract_metering_enabled_from_height = Some(1_000);
    let err = ccfg::build_with(&g, &PREVIOUS).unwrap_err().to_string();
    assert!(
        err.contains("contract_metering_enabled_from_height"),
        "{err}"
    );
    assert!(err.contains("does not record"), "{err}");
    let c = ccfg::build_with(&g, &ccfg::PRODUCTION).unwrap();
    assert_eq!(
        c.get(ccfg::schema::METERED_ENGINE_IDENTITY_ID),
        Some(&ccfg::Value::Bytes(
            sumc_runtime::metering::METERED_ENGINE_IDENTITY
                .as_bytes()
                .to_vec()
        ))
    );
    let mut g = g2();
    g.params.max_block_contract_gas = Some(100_000_000);
    let err = ccfg::build_with(&g, &PREVIOUS).unwrap_err().to_string();
    assert!(err.contains("max_block_contract_gas"), "{err}");
    let err = ccfg::build(&g).unwrap_err().to_string();
    assert!(err.contains("0x0115"), "{err}");
}
