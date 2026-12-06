//! Stored retention trackers (#129), end to end.
//!
//! Every row here is written the way a block's state is: through the
//! `ExecutionView` of a candidate, published by `AcceptedCandidate::publish`,
//! undone from the generic application journal publication leaves, and moved
//! by the one adoption batch of a replacement branch. The layout is a test
//! layout in an existing family; no production layout exists. The limits are
//! test values, not proposals.

use std::collections::BTreeSet;
use std::sync::Arc;

use sumchain_primitives::{Address, Block, BlockHeader, Hash};
use sumchain_state::compute_pool::{
    JobId, PoolError, RecomputeCursor, RetentionReverseIndex, ReverseIndexLimits,
    TrackerIndexRecord, TrackerKey,
};
use sumchain_state::retention_tracker_store::{
    self as store, Namespaces, Presence, RecordError, RetentionLayout, RowKind, TrackerState,
    TrackerStoreError,
};
use sumchain_storage::branch::BranchState;
use sumchain_storage::candidate::{
    build_adoption_batch, BlockJournals, CandidateExecution, ExecutionSubject, JournalRecord,
    SpeculativeBlock,
};
use sumchain_storage::db::{cf, Database, ALL_CFS};
use sumchain_storage::exec_view::ExecutionView;
use sumchain_storage::journal::ApplicationJournal;
use sumchain_storage::schema::{journal_key, AccountState, StateStore};
use tempfile::TempDir;

const LIMIT: u64 = 1 << 22;

/// Above the legacy root-compatibility window, so a root mismatch is refused.
const VERIFIED_HEIGHT: u64 = 1_000_000;

const PREFIX: &[u8] = b"rt/";

struct TestLayout;

impl RetentionLayout for TestLayout {
    fn namespace(&self, kind: RowKind) -> (&'static str, Vec<u8>) {
        let tag: &[u8] = match kind {
            RowKind::TrackerState => b"rt/s/",
            RowKind::IndexRecord => b"rt/i/",
            RowKind::ArchiveMember => b"rt/a/",
            RowKind::FileMember => b"rt/f/",
            RowKind::JobMember => b"rt/j/",
            RowKind::JobEntries => b"rt/n/",
            RowKind::Cursor => b"rt/c",
            RowKind::ArchiveGeneration => b"rt/g/",
        };
        (cf::STATE, tag.to_vec())
    }
}

fn ns() -> Namespaces {
    Namespaces::check(&TestLayout).unwrap()
}

fn limits() -> ReverseIndexLimits {
    ReverseIndexLimits {
        max_entries_per_job: 1_000,
        r_max: 8,
        retention_chunk_cap: 64,
        max_indexed_epochs: 4,
    }
}

fn db() -> (Database, TempDir) {
    let dir = TempDir::new().unwrap();
    (Database::open_default(dir.path()).unwrap(), dir)
}

fn tk(b: u8) -> TrackerKey {
    TrackerKey::from_bytes([b; 32])
}

fn job(b: u8) -> JobId {
    JobId::from_bytes([b; 32])
}

fn addr(b: u8) -> Address {
    Address::new([b; 20])
}

fn file(b: u8) -> Hash {
    Hash::new([b; 32])
}

fn record(j: u8, f: u8, epochs: &[u64], archives: &[u8]) -> TrackerIndexRecord {
    TrackerIndexRecord {
        job_id: job(j),
        file_root: file(f),
        r_job: 2,
        interval_version: 1,
        chunk_count: 4,
        epochs: epochs.iter().copied().collect(),
        archives: archives.iter().copied().map(addr).collect(),
    }
}

fn fresh_state(key: TrackerKey) -> TrackerState {
    TrackerState::new(key, 2, 4, vec![], None, None).unwrap()
}

fn block(parent: Hash, height: u64, tag: u64) -> Block {
    let header = BlockHeader::new(
        parent,
        height,
        1_000 + tag,
        Hash::hash(&tag.to_be_bytes()),
        Hash::hash(b"root"),
        [0u8; 32],
    );
    Block::new(header, Vec::new())
}

fn journals() -> BlockJournals {
    BlockJournals {
        account: JournalRecord::NothingToUndo,
        contract: JournalRecord::NothingToUndo,
        compute_pool: JournalRecord::NothingToUndo,
        beacon: JournalRecord::NothingToUndo,
    }
}

type Writes<'f> = Box<dyn FnOnce(&mut ExecutionView<'_, '_>) -> Result<(), TrackerStoreError> + 'f>;

fn publish(d: &Database, b: &Block, writes: Writes<'_>) -> Result<(), String> {
    let mut cand = CandidateExecution::new(d, LIMIT);
    {
        let mut view = cand.view();
        writes(&mut view).map_err(|e| e.to_string())?;
    }
    cand.finish_execution(
        ExecutionSubject::of(b).unwrap(),
        b.header.state_root,
        Vec::new(),
        journals(),
    )
    .accept_imported(b)
    .map_err(|e| e.to_string())?
    .publish()
    .map_err(|e| e.to_string())
}

fn start(key: u8, rec: TrackerIndexRecord) -> Writes<'static> {
    Box::new(move |v| store::start_tracking(v, &ns(), &fresh_state(tk(key)), &rec, &limits()))
}

fn journal_of(d: &Database, b: &Block) -> ApplicationJournal {
    let bytes = d
        .get(cf::APPLICATION_JOURNAL, &journal_key(b.height(), &b.hash()))
        .unwrap()
        .expect("a published block leaves a journal");
    ApplicationJournal::decode_for(&bytes, b.height(), &b.hash()).unwrap()
}

fn undo(d: &Database, b: &Block) {
    let j = journal_of(d, b);
    j.check_current_matches_after(d).unwrap();
    j.undo_batch(d).unwrap().commit().unwrap();
}

/// Every retention row, in key order.
fn rows(d: &Database) -> Vec<(Vec<u8>, Vec<u8>)> {
    d.iter(cf::STATE)
        .unwrap()
        .filter(|(k, _)| k.starts_with(PREFIX))
        .map(|(k, v)| (k.to_vec(), v.to_vec()))
        .collect()
}

fn whole_db(d: &Database) -> BTreeSet<(String, Vec<u8>, Vec<u8>)> {
    let mut out = BTreeSet::new();
    for name in ALL_CFS {
        if let Ok(it) = d.iter(name) {
            for (k, v) in it {
                out.insert((name.to_string(), k.to_vec(), v.to_vec()));
            }
        }
    }
    out
}

/// Everything the store answers about the given trackers, jobs, files and
/// archives, read from `rows`.
fn answers(
    rows: &(impl store::RowSource + ?Sized),
    keys: &[u8],
    jobs: &[u8],
    files: &[u8],
    archives: &[u8],
) -> String {
    let ns = ns();
    let mut out = String::new();
    for &k in keys {
        out += &format!(
            "{k}: {:?} {:?}\n",
            store::index_record(rows, &ns, &tk(k), Presence::Required).ok(),
            store::tracker_state(rows, &ns, &tk(k), Presence::Required).ok()
        );
    }
    for &j in jobs {
        out += &format!(
            "job {j}: {:?} {}\n",
            store::trackers_for_job(rows, &ns, &job(j)).unwrap(),
            store::job_entry_count(rows, &ns, &job(j)).unwrap()
        );
    }
    for &f in files {
        out += &format!(
            "file {f}: {:?}\n",
            store::file_entries(rows, &ns, &file(f)).unwrap()
        );
    }
    for &a in archives {
        out += &format!(
            "archive {a}: {:?}\n",
            store::trackers_for_archive(rows, &ns, &addr(a)).unwrap()
        );
    }
    out += &format!("cursor {:?}\n", store::recompute_cursor(rows, &ns).unwrap());
    out
}

// ── R1: rows land only with their block ────────────────────────────────────

#[test]
fn r1_rows_land_only_when_their_block_is_published() {
    let (d, _g) = db();
    let b = block(Hash::hash(b"g"), 1, 1);
    let mut cand = CandidateExecution::new(&d, LIMIT);
    {
        let mut view = cand.view();
        store::start_tracking(
            &mut view,
            &ns(),
            &fresh_state(tk(1)),
            &record(1, 1, &[5], &[1, 2]),
            &limits(),
        )
        .unwrap();
        // Execution reads its own writes.
        assert_eq!(
            store::trackers_for_archive(&view, &ns(), &addr(2)).unwrap(),
            vec![tk(1)]
        );
    }
    assert!(rows(&d).is_empty(), "nothing lands before publication");
    cand.finish_execution(
        ExecutionSubject::of(&b).unwrap(),
        b.header.state_root,
        Vec::new(),
        journals(),
    )
    .accept_imported(&b)
    .unwrap()
    .publish()
    .unwrap();
    assert_eq!(store::job_entry_count(&d, &ns(), &job(1)).unwrap(), 4);
    assert_eq!(
        store::index_record(&d, &ns(), &tk(1), Presence::Required).unwrap(),
        Some(record(1, 1, &[5], &[1, 2]))
    );
}

#[test]
fn r1_failed_publication_writes_nothing() {
    let (d, _g) = db();
    let before = whole_db(&d);

    // An abandoned candidate.
    {
        let mut cand = CandidateExecution::new(&d, LIMIT);
        let mut view = cand.view();
        store::start_tracking(
            &mut view,
            &ns(),
            &fresh_state(tk(1)),
            &record(1, 1, &[5], &[1]),
            &limits(),
        )
        .unwrap();
    }
    assert_eq!(whole_db(&d), before, "abandoned");

    // A root mismatch above the legacy window.
    let b = block(Hash::hash(b"p"), VERIFIED_HEIGHT, 1);
    let mut cand = CandidateExecution::new(&d, LIMIT);
    {
        let mut view = cand.view();
        store::start_tracking(
            &mut view,
            &ns(),
            &fresh_state(tk(1)),
            &record(1, 1, &[5], &[1]),
            &limits(),
        )
        .unwrap();
    }
    let err = cand
        .finish_execution(
            ExecutionSubject::of(&b).unwrap(),
            Hash::hash(b"another root"),
            Vec::new(),
            journals(),
        )
        .accept_imported(&b)
        .expect_err("refused");
    assert!(err.to_string().contains("state root mismatch"), "{err}");
    assert_eq!(whole_db(&d), before, "root mismatch");

    // A write over the block's ceiling.
    {
        let mut cand = CandidateExecution::new(&d, 128);
        let mut view = cand.view();
        let err = store::start_tracking(
            &mut view,
            &ns(),
            &fresh_state(tk(1)),
            &record(1, 1, &[5, 6], &[1, 2, 3]),
            &limits(),
        )
        .expect_err("over the ceiling");
        assert!(matches!(err, TrackerStoreError::Storage(_)), "{err}");
    }
    assert_eq!(whole_db(&d), before, "over the ceiling");
}

// ── R2: undo is the generic journal ────────────────────────────────────────

#[test]
fn r2_undo_restores_every_row_exactly() {
    let (d, _g) = db();
    let b1 = block(Hash::hash(b"g"), 1, 1);
    publish(
        &d,
        &b1,
        Box::new(|v| {
            store::start_tracking(
                v,
                &ns(),
                &fresh_state(tk(1)),
                &record(1, 1, &[5], &[1, 2]),
                &limits(),
            )?;
            store::start_tracking(
                v,
                &ns(),
                &fresh_state(tk(2)),
                &record(1, 2, &[5, 6], &[2]),
                &limits(),
            )
        }),
    )
    .unwrap();
    let after_b1 = rows(&d);

    let b2 = block(b1.hash(), 2, 2);
    publish(
        &d,
        &b2,
        Box::new(|v| {
            store::replace_dependencies(
                v,
                &ns(),
                &tk(1),
                [6u64, 7].into_iter().collect(),
                [addr(3)].into_iter().collect(),
                &limits(),
            )?;
            store::update_state(
                v,
                &ns(),
                &TrackerState::new(tk(1), 2, 4, vec![(addr(3), 1)], Some(2), Some(2)).unwrap(),
            )?;
            store::stop_tracking(v, &ns(), &tk(2))?;
            store::store_cursor(v, &ns(), &RecomputeCursor::after(tk(1)))
        }),
    )
    .unwrap();
    assert_ne!(rows(&d), after_b1);
    assert!(store::trackers_for_archive(&d, &ns(), &addr(2))
        .unwrap()
        .is_empty());

    undo(&d, &b2);
    assert_eq!(
        rows(&d),
        after_b1,
        "back to the state b1 left, byte for byte"
    );
    undo(&d, &b1);
    assert!(
        rows(&d).is_empty(),
        "every inserted row is deleted, not emptied"
    );
}

#[test]
fn r2_apply_a_undo_a_apply_b_equals_b_alone() {
    let parent = Hash::hash(b"g");
    let a = block(parent, 1, 1);
    let b = block(parent, 1, 2);
    let writes_b = || start(9, record(4, 4, &[1, 2], &[7, 8]));

    let (alone, _g1) = db();
    publish(&alone, &b, writes_b()).unwrap();

    let (d, _g2) = db();
    publish(&d, &a, start(1, record(1, 1, &[5], &[1, 2]))).unwrap();
    undo(&d, &a);
    publish(&d, &b, writes_b()).unwrap();
    assert_eq!(rows(&d), rows(&alone));
}

// ── R3: competing branches ─────────────────────────────────────────────────

#[test]
fn r3_competing_blocks_hold_separate_trackers_and_adoption_switches_them() {
    let (d, _g) = db();
    let p = block(Hash::hash(b"g"), 1, 1);
    publish(&d, &p, start(1, record(1, 1, &[5], &[1, 2]))).unwrap();
    let parent_rows = rows(&d);

    // Canonical child: reassigns tracker 1 and starts tracker 2.
    let a = block(p.hash(), 2, 10);
    publish(
        &d,
        &a,
        Box::new(|v| {
            store::replace_dependencies(
                v,
                &ns(),
                &tk(1),
                [5u64].into_iter().collect(),
                [addr(3)].into_iter().collect(),
                &limits(),
            )?;
            store::start_tracking(
                v,
                &ns(),
                &fresh_state(tk(2)),
                &record(1, 2, &[5], &[3]),
                &limits(),
            )
        }),
    )
    .unwrap();

    // A sibling over the fork parent rebuilt from the child's journal.
    let b = block(p.hash(), 2, 20);
    let mut layer = BranchState::new(LIMIT);
    layer.restore_parent(&d, &journal_of(&d, &a)).unwrap();
    let layer = Arc::new(layer);
    let spec: SpeculativeBlock = {
        let mut cand = CandidateExecution::on_branch(&d, layer.clone(), LIMIT);
        {
            let mut view = cand.view();
            // The sibling sees the parent's trackers, not the child's.
            assert_eq!(
                store::trackers_for_archive(&view, &ns(), &addr(1)).unwrap(),
                vec![tk(1)]
            );
            assert!(store::trackers_for_archive(&view, &ns(), &addr(3))
                .unwrap()
                .is_empty());
            assert_eq!(store::job_entry_count(&view, &ns(), &job(1)).unwrap(), 4);
            store::stop_tracking(&mut view, &ns(), &tk(1)).unwrap();
            store::start_tracking(
                &mut view,
                &ns(),
                &fresh_state(tk(3)),
                &record(2, 1, &[6], &[4]),
                &limits(),
            )
            .unwrap();
        }
        cand.finish_execution(
            ExecutionSubject::of(&b).unwrap(),
            b.header.state_root,
            Vec::new(),
            journals(),
        )
        .accept_imported(&b)
        .unwrap()
        .into_speculative()
        .unwrap()
    };
    assert!(store::index_record(&d, &ns(), &tk(2), Presence::Required).is_ok());

    let mut layer = Arc::try_unwrap(layer).expect("released");
    layer.absorb_net_writes(spec.net_writes()).unwrap();
    let (batch, _) = build_adoption_batch(
        &d,
        std::slice::from_ref(&a),
        &[(
            cf::APPLICATION_JOURNAL.to_string(),
            journal_key(a.height(), &a.hash()).to_vec(),
        )],
        &layer,
        std::slice::from_ref(&spec),
        LIMIT,
    )
    .unwrap();
    batch.commit().unwrap();

    // The sibling's view is canonical: tracker 1 and 2 gone, 3 tracked.
    assert!(store::index_record(&d, &ns(), &tk(1), Presence::Absent).is_ok());
    assert!(store::index_record(&d, &ns(), &tk(2), Presence::Absent).is_ok());
    assert_eq!(
        store::trackers_for_job(&d, &ns(), &job(2)).unwrap(),
        vec![tk(3)]
    );
    assert_eq!(store::job_entry_count(&d, &ns(), &job(1)).unwrap(), 0);

    // And the adopted block is undone from its own journal.
    undo(&d, &b);
    assert_eq!(rows(&d), parent_rows);
}

// ── Reopen ─────────────────────────────────────────────────────────────────

#[test]
fn reopen_reads_back_identical_state() {
    let dir = TempDir::new().unwrap();
    let (before_rows, before_answers) = {
        let d = Database::open_default(dir.path()).unwrap();
        let b1 = block(Hash::hash(b"g"), 1, 1);
        publish(&d, &b1, start(1, record(1, 1, &[5, 6], &[1, 2]))).unwrap();
        let b2 = block(b1.hash(), 2, 2);
        publish(
            &d,
            &b2,
            Box::new(|v| {
                store::update_state(
                    v,
                    &ns(),
                    &TrackerState::new(
                        tk(1),
                        2,
                        4,
                        vec![(addr(1), 3), (addr(2), 4)],
                        Some(2),
                        Some(2),
                    )
                    .unwrap(),
                )?;
                store::store_cursor(v, &ns(), &RecomputeCursor::after(tk(1)))
            }),
        )
        .unwrap();
        (rows(&d), answers(&d, &[1, 2], &[1], &[1], &[1, 2]))
    };
    let d = Database::open_default(dir.path()).unwrap();
    assert_eq!(rows(&d), before_rows);
    assert_eq!(answers(&d, &[1, 2], &[1], &[1], &[1, 2]), before_answers);
    assert_eq!(
        store::tracker_state(&d, &ns(), &tk(1), Presence::Required)
            .unwrap()
            .unwrap()
            .coverage_satisfied_since_height(),
        Some(2)
    );
}

// ── Absent versus empty ────────────────────────────────────────────────────

#[test]
fn absent_and_empty_are_distinct_and_both_survive() {
    let dir = TempDir::new().unwrap();
    let d = Database::open_default(dir.path()).unwrap();
    // Nothing stored: absent everywhere.
    assert!(matches!(
        store::tracker_state(&d, &ns(), &tk(1), Presence::Required),
        Err(TrackerStoreError::Missing {
            kind: RowKind::TrackerState
        })
    ));
    assert_eq!(
        store::tracker_state(&d, &ns(), &tk(1), Presence::Absent).unwrap(),
        None
    );
    assert_eq!(store::job_entry_count(&d, &ns(), &job(1)).unwrap(), 0);
    assert_eq!(store::recompute_cursor(&d, &ns()).unwrap(), None);

    // A tracker with no dependencies, no archives and no since: empty, not
    // absent. A cursor stored at the start: present, not absent.
    let b = block(Hash::hash(b"g"), 1, 1);
    publish(
        &d,
        &b,
        Box::new(|v| {
            store::start_tracking(
                v,
                &ns(),
                &fresh_state(tk(1)),
                &record(1, 1, &[5], &[]),
                &limits(),
            )?;
            store::store_cursor(v, &ns(), &RecomputeCursor::start())
        }),
    )
    .unwrap();
    drop(d);
    let d = Database::open_default(dir.path()).unwrap();
    let s = store::tracker_state(&d, &ns(), &tk(1), Presence::Required)
        .unwrap()
        .unwrap();
    assert!(s.dependency_generations().is_empty());
    assert_eq!(s.coverage_satisfied_since_height(), None);
    assert!(matches!(
        store::tracker_state(&d, &ns(), &tk(1), Presence::Absent),
        Err(TrackerStoreError::Unexpected { .. })
    ));
    assert!(store::index_record(&d, &ns(), &tk(1), Presence::Required)
        .unwrap()
        .unwrap()
        .archives
        .is_empty());
    assert_eq!(store::job_entry_count(&d, &ns(), &job(1)).unwrap(), 2);
    assert_eq!(
        store::recompute_cursor(&d, &ns()).unwrap(),
        Some(RecomputeCursor::start())
    );

    // Stopping the last tracker prunes every row it owned, including the
    // job's count: the namespace holds only the cursor.
    let b2 = block(b.hash(), 2, 2);
    publish(
        &d,
        &b2,
        Box::new(|v| store::stop_tracking(v, &ns(), &tk(1)).map(|_| ())),
    )
    .unwrap();
    let left = rows(&d);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].0, b"rt/c".to_vec());
}

// ── R4: malformed rows fail closed ─────────────────────────────────────────

#[test]
fn r4_malformed_rows_are_refused_on_read_and_never_overwritten() {
    let (d, _g) = db();
    publish(
        &d,
        &block(Hash::hash(b"g"), 1, 1),
        start(1, record(1, 1, &[5], &[1])),
    )
    .unwrap();
    let mut state_key = b"rt/s/".to_vec();
    state_key.extend_from_slice(&[1; 32]);
    let mut index_key = b"rt/i/".to_vec();
    index_key.extend_from_slice(&[1; 32]);
    let good_index = d.get(cf::STATE, &index_key).unwrap().unwrap();

    let read_index = |d: &Database| store::index_record(d, &ns(), &tk(1), Presence::Required);

    // Truncated, extended, another version, another key.
    for (what, bytes) in [
        ("truncated", good_index[..good_index.len() - 1].to_vec()),
        ("extended", [good_index.clone(), vec![0]].concat()),
        ("version", {
            let mut b = good_index.clone();
            b[5] = 9;
            b
        }),
        ("foreign key", {
            let mut b = good_index.clone();
            b[6] ^= 1;
            b
        }),
        ("bad count", {
            let mut b = good_index.clone();
            let at = 6 + 32 * 3 + 12;
            b[at..at + 4].copy_from_slice(&7u32.to_be_bytes());
            b
        }),
    ] {
        d.put(cf::STATE, &index_key, &bytes).unwrap();
        assert!(
            matches!(
                read_index(&d),
                Err(TrackerStoreError::Record {
                    kind: RowKind::IndexRecord,
                    ..
                })
            ),
            "{what}"
        );
        // Every write that would touch it refuses and stages nothing.
        let before = whole_db(&d);
        for writes in [
            start(1, record(1, 1, &[5], &[1])),
            Box::new(|v: &mut ExecutionView<'_, '_>| {
                store::replace_dependencies(
                    v,
                    &ns(),
                    &tk(1),
                    [5u64].into_iter().collect(),
                    BTreeSet::new(),
                    &limits(),
                )
            }) as Writes<'static>,
            Box::new(|v: &mut ExecutionView<'_, '_>| {
                store::stop_tracking(v, &ns(), &tk(1)).map(|_| ())
            }),
        ] {
            let err = publish(&d, &block(Hash::hash(b"g"), 2, 2), writes).unwrap_err();
            assert!(err.contains("IndexRecord row is refused"), "{what}: {err}");
        }
        assert_eq!(whole_db(&d), before, "{what}");
    }
    d.put(cf::STATE, &index_key, &good_index).unwrap();

    // A state row copied under another tracker's key.
    let good_state = d.get(cf::STATE, &state_key).unwrap().unwrap();
    let mut other_key = b"rt/s/".to_vec();
    other_key.extend_from_slice(&[2; 32]);
    d.put(cf::STATE, &other_key, &good_state).unwrap();
    assert!(matches!(
        store::tracker_state(&d, &ns(), &tk(2), Presence::Required),
        Err(TrackerStoreError::Record {
            source: RecordError::KeyMismatch,
            ..
        })
    ));
    d.delete(cf::STATE, &other_key).unwrap();

    // A member row whose value names another tracker, and a member key of the
    // wrong length, in a bucket.
    let mut member = b"rt/a/".to_vec();
    member.extend_from_slice(&[1; 20]);
    member.extend_from_slice(&[1; 32]);
    let good_member = d.get(cf::STATE, &member).unwrap().unwrap();
    let mut forged = good_member.clone();
    forged[6 + 20] ^= 1;
    d.put(cf::STATE, &member, &forged).unwrap();
    assert!(matches!(
        store::trackers_for_archive(&d, &ns(), &addr(1)),
        Err(TrackerStoreError::Record {
            kind: RowKind::ArchiveMember,
            source: RecordError::KeyMismatch
        })
    ));
    d.put(cf::STATE, &member, &good_member).unwrap();
    let mut short = member.clone();
    short.pop();
    d.put(cf::STATE, &short, &good_member).unwrap();
    assert!(matches!(
        store::trackers_for_archive(&d, &ns(), &addr(1)),
        Err(TrackerStoreError::MalformedKey { .. })
    ));
    d.delete(cf::STATE, &short).unwrap();

    // A job count of zero is never written, so it is never read.
    let mut count_key = b"rt/n/".to_vec();
    count_key.extend_from_slice(&[1; 32]);
    let mut zero = d.get(cf::STATE, &count_key).unwrap().unwrap();
    let n = zero.len();
    zero[n - 8..].copy_from_slice(&0u64.to_be_bytes());
    d.put(cf::STATE, &count_key, &zero).unwrap();
    assert!(matches!(
        store::job_entry_count(&d, &ns(), &job(1)),
        Err(TrackerStoreError::Record {
            source: RecordError::Zero { .. },
            ..
        })
    ));
}

// ── R5: every write states what it expects ─────────────────────────────────

#[test]
fn r5_refused_writes_stage_nothing() {
    let (d, _g) = db();
    publish(
        &d,
        &block(Hash::hash(b"g"), 1, 1),
        start(1, record(1, 1, &[5], &[1])),
    )
    .unwrap();
    let before = whole_db(&d);
    let next = || block(Hash::hash(b"g"), 2, 2);

    let cases: Vec<(&str, Writes<'static>, &str)> = vec![
        (
            "tracked key",
            start(1, record(1, 1, &[5], &[1])),
            "already indexed",
        ),
        (
            "unknown key",
            Box::new(|v| {
                store::replace_dependencies(
                    v,
                    &ns(),
                    &tk(9),
                    [5u64].into_iter().collect(),
                    BTreeSet::new(),
                    &limits(),
                )
            }),
            "unknown",
        ),
        (
            "stop unknown",
            Box::new(|v| store::stop_tracking(v, &ns(), &tk(9)).map(|_| ())),
            "unknown",
        ),
        (
            "state for another r_job",
            Box::new(|v| {
                store::update_state(
                    v,
                    &ns(),
                    &TrackerState::new(tk(1), 3, 4, vec![], None, None).unwrap(),
                )
                .map(|_| ())
            }),
            "r_job",
        ),
        ("no epoch", start(2, record(1, 2, &[], &[1])), "epoch"),
    ];
    for (what, writes, needle) in cases {
        let err = publish(&d, &next(), writes).unwrap_err();
        assert!(err.to_lowercase().contains(needle), "{what}: {err}");
        assert_eq!(whole_db(&d), before, "{what}");
    }

    // A state row stored without an index row refuses a start for its key.
    let mut state_key = b"rt/s/".to_vec();
    state_key.extend_from_slice(&[5; 32]);
    d.put(cf::STATE, &state_key, &fresh_state(tk(5)).encode())
        .unwrap();
    let before = whole_db(&d);
    let err = publish(&d, &next(), start(5, record(1, 5, &[5], &[1]))).unwrap_err();
    assert!(err.contains("TrackerState row is expected"), "{err}");
    assert_eq!(whole_db(&d), before);
}

// ── R6: the stored indexes answer as the kernel does ───────────────────────

#[test]
fn r6_the_stored_indexes_match_the_kernel_through_a_long_sequence() {
    let (d, _g) = db();
    let tight = ReverseIndexLimits {
        max_entries_per_job: 12,
        r_max: 2,
        retention_chunk_cap: 4,
        max_indexed_epochs: 3,
    };
    let mut kernel = RetentionReverseIndex::new();
    let mut seed: u64 = 0x5EED;
    let mut rand = |n: u64| {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) % n
    };
    let mut parent = Hash::hash(b"g");
    let (mut refused, mut applied) = (0, 0);
    for step in 0..240u64 {
        let key = (rand(6) + 1) as u8;
        let epochs: BTreeSet<u64> = (0..rand(4)).map(|_| rand(5)).collect();
        let archives: BTreeSet<Address> = (0..rand(6)).map(|_| addr((rand(5) + 1) as u8)).collect();
        let op = rand(3);
        let rec = TrackerIndexRecord {
            job_id: job(key % 2 + 1),
            file_root: file(key % 3 + 1),
            r_job: rand(3) as u32,
            interval_version: 1,
            chunk_count: (rand(3) + 1) as u32,
            epochs: epochs.clone(),
            archives: archives.clone(),
        };
        let expected: Result<(), PoolError> = match op {
            0 => kernel.insert_tracker(tk(key), rec.clone(), &tight),
            1 => kernel.replace_dependencies(&tk(key), epochs.clone(), archives.clone(), &tight),
            _ => kernel.remove_tracker(&tk(key)).map(|_| ()),
        };
        let b = block(parent, step + 1, step);
        let got = publish(
            &d,
            &b,
            Box::new(move |v| match op {
                0 => {
                    let state =
                        TrackerState::new(tk(key), rec.r_job, rec.chunk_count, vec![], None, None)
                            .unwrap();
                    store::start_tracking(v, &ns(), &state, &rec, &tight)
                }
                1 => store::replace_dependencies(v, &ns(), &tk(key), epochs, archives, &tight),
                _ => store::stop_tracking(v, &ns(), &tk(key)).map(|_| ()),
            }),
        );
        match (&expected, &got) {
            (Ok(()), Ok(())) => {
                applied += 1;
                parent = b.hash();
            }
            (Err(e), Err(g)) => {
                refused += 1;
                assert!(
                    g.contains(&e.to_string()),
                    "step {step}: kernel {e}, store {g}"
                );
            }
            _ => panic!("step {step}: kernel {expected:?}, store {got:?}"),
        }
        // Every answer agrees.
        for k in 1..=6u8 {
            let stored = match store::index_record(&d, &ns(), &tk(k), Presence::Absent) {
                Ok(_) => None,
                Err(TrackerStoreError::Unexpected { .. }) => {
                    store::index_record(&d, &ns(), &tk(k), Presence::Required).unwrap()
                }
                Err(e) => panic!("step {step}: tracker {k}: {e}"),
            };
            assert_eq!(
                stored,
                kernel.tracker(&tk(k)).cloned(),
                "step {step}: tracker {k}"
            );
        }
        for j in 1..=2u8 {
            assert_eq!(
                store::trackers_for_job(&d, &ns(), &job(j)).unwrap(),
                kernel
                    .trackers_for_job(&job(j))
                    .copied()
                    .collect::<Vec<_>>(),
                "step {step}: job {j}"
            );
            assert_eq!(
                store::job_entry_count(&d, &ns(), &job(j)).unwrap(),
                kernel.job_entry_count(&job(j)),
                "step {step}: job {j} count"
            );
        }
        for f in 1..=3u8 {
            assert_eq!(
                store::file_entries(&d, &ns(), &file(f)).unwrap(),
                kernel.file_entries(&file(f)).copied().collect::<Vec<_>>(),
                "step {step}: file {f}"
            );
        }
        for a in 1..=5u8 {
            assert_eq!(
                store::trackers_for_archive(&d, &ns(), &addr(a)).unwrap(),
                kernel
                    .trackers_for_archive(&addr(a))
                    .copied()
                    .collect::<Vec<_>>(),
                "step {step}: archive {a}"
            );
        }
        let changed_a = [addr(1), addr(3)];
        let changed_f = [file(2)];
        assert_eq!(
            store::affected_trackers(&d, &ns(), &changed_a, &changed_f).unwrap(),
            kernel.affected_trackers(&changed_a, &changed_f),
            "step {step}: affected"
        );
    }
    assert!(
        applied > 40 && refused > 40,
        "both sides exercised: {applied} applied, {refused} refused"
    );
}

// ── R7: namespaces ─────────────────────────────────────────────────────────

struct Bad(
    &'static str,
    &'static [u8],
    Option<(RowKind, &'static [u8])>,
);

impl RetentionLayout for Bad {
    fn namespace(&self, kind: RowKind) -> (&'static str, Vec<u8>) {
        if let Some((k, p)) = self.2 {
            if k == kind {
                return (self.0, p.to_vec());
            }
        }
        let (_, base) = TestLayout.namespace(kind);
        let mut prefix = self.1.to_vec();
        prefix.extend_from_slice(&base);
        (self.0, prefix)
    }
}

#[test]
fn r7_layouts_that_reach_other_namespaces_are_refused() {
    let refused = |layout: Bad, needle: &str| {
        let err = Namespaces::check(&layout).unwrap_err().to_string();
        assert!(err.contains(needle), "{err}");
    };
    refused(Bad(cf::COMPUTE_POOL_STATE, b"x", None), "folded in full");
    refused(Bad(cf::BEACON_STATE, b"x", None), "folded in full");
    refused(
        Bad("no_such_family", b"x", None),
        "not one the database opens",
    );
    refused(Bad(cf::STATE, b"", Some((RowKind::Cursor, b""))), "empty");
    refused(
        Bad(cf::STATE, b"", Some((RowKind::Cursor, b"acct"))),
        "account range",
    );
    refused(
        Bad(cf::STATE, b"", Some((RowKind::Cursor, b"ac"))),
        "account range",
    );
    refused(Bad(cf::STATE, b"acct", None), "account range");
    refused(
        Bad(cf::STATE, b"", Some((RowKind::Cursor, b"rt/s/x"))),
        "overlaps",
    );
    Namespaces::check(&TestLayout).unwrap();
}

#[test]
fn r7_tracker_rows_beside_accounts_leave_the_account_digest_unchanged() {
    let (d, _g) = db();
    let accounts = StateStore::new(&d);
    for b in [0x01u8, 0x7F, 0xFE] {
        accounts
            .put_account(
                &Address::new([b; 20]),
                &AccountState {
                    balance: u128::from(b),
                    nonce: 1,
                },
            )
            .unwrap();
    }
    let mut cand = CandidateExecution::new(&d, LIMIT);
    let mut view = cand.view();
    let before = sumchain_state::account_root::v_account_state_digest(&view).unwrap();
    store::start_tracking(
        &mut view,
        &ns(),
        &fresh_state(tk(1)),
        &record(1, 1, &[5, 6], &[1, 2, 3]),
        &limits(),
    )
    .unwrap();
    store::store_cursor(&mut view, &ns(), &RecomputeCursor::after(tk(1))).unwrap();
    let after = sumchain_state::account_root::v_account_state_digest(&view).unwrap();
    assert_eq!(before, after);
}

// ── Owner 2026-11-29: 129-A, C, D, E, F adopted (semantics only) ──────────
//
// Generation tracking (129-E), invalidation at the read (129-A R-H3, scope
// (4)), and the bounded recompute (129-D R-S1, R-S2). Which epochs count
// (129-B) stays pending: dependency sets and coverage are test inputs here.
// No limit below is a proposal.

use std::collections::BTreeMap;

/// A test chain: publishes one block per step on top of the last.
struct Chain {
    d: Database,
    _g: TempDir,
    parent: Hash,
    height: u64,
}

impl Chain {
    fn new() -> Self {
        let (d, g) = db();
        Self {
            d,
            _g: g,
            parent: Hash::hash(b"g"),
            height: 0,
        }
    }

    /// Publish the next block with `writes`; on refusal nothing advances.
    fn step(&mut self, writes: Writes<'_>) -> Result<Block, String> {
        let b = block(self.parent, self.height + 1, self.height + 1);
        publish(&self.d, &b, writes)?;
        self.parent = b.hash();
        self.height += 1;
        Ok(b)
    }
}

/// A test stand-in for what 129-B will decide: each tracker's dependency set
/// and whether it is covered at the recompute point.
#[derive(Clone, Default)]
struct Inputs {
    deps: BTreeMap<TrackerKey, BTreeSet<Address>>,
    covered: BTreeSet<TrackerKey>,
}

impl store::RecomputeInputs for Inputs {
    fn dependencies(
        &self,
        key: &TrackerKey,
        _record: &TrackerIndexRecord,
    ) -> Result<BTreeSet<Address>, TrackerStoreError> {
        Ok(self.deps.get(key).cloned().unwrap_or_default())
    }

    fn coverage_ok(
        &self,
        key: &TrackerKey,
        _record: &TrackerIndexRecord,
    ) -> Result<bool, TrackerStoreError> {
        Ok(self.covered.contains(key))
    }
}

fn set(archives: &[u8]) -> BTreeSet<Address> {
    archives.iter().copied().map(addr).collect()
}

fn bump(archive: u8, gate: Option<u64>, height: u64) -> Writes<'static> {
    Box::new(move |v| {
        store::bump_archive_generation(v, &ns(), &addr(archive), gate, height).map(|_| ())
    })
}

/// Start tracker `key` on archives `archives`, recording their generations
/// `generations`, with `since`.
fn start_with(key: u8, archives: &[u8], generations: &[u64], since: Option<u64>) -> Writes<'static> {
    let rec = record(1, key, &[1], archives);
    let deps: Vec<(Address, u64)> = archives
        .iter()
        .zip(generations)
        .map(|(&a, &g)| (addr(a), g))
        .collect();
    let state = TrackerState::new(tk(key), 2, 4, deps, since, since).unwrap();
    Box::new(move |v| store::start_tracking(v, &ns(), &state, &rec, &limits()))
}

fn generation_row(archive: u8, value: u64) -> Vec<u8> {
    let mut out = b"SRGN".to_vec();
    out.extend_from_slice(&store::VERSION.to_be_bytes());
    out.extend_from_slice(addr(archive).as_bytes());
    out.extend_from_slice(&value.to_be_bytes());
    out
}

fn generation_key(archive: u8) -> Vec<u8> {
    let mut key = b"rt/g/".to_vec();
    key.extend_from_slice(addr(archive).as_bytes());
    key
}

// ── R8: the per-archive generation (129-E) ─────────────────────────────────

#[test]
fn r8_absent_reads_zero_and_each_bump_writes_one_more() {
    let mut c = Chain::new();
    assert_eq!(store::archive_generation(&c.d, &ns(), &addr(1)).unwrap(), 0);
    c.step(bump(1, Some(0), 1)).unwrap();
    assert_eq!(store::archive_generation(&c.d, &ns(), &addr(1)).unwrap(), 1);
    c.step(bump(1, Some(0), 2)).unwrap();
    assert_eq!(store::archive_generation(&c.d, &ns(), &addr(1)).unwrap(), 2);
    assert_eq!(store::archive_generation(&c.d, &ns(), &addr(2)).unwrap(), 0);
}

#[test]
fn r8_below_the_pool_gate_nothing_is_written() {
    for (gate, height) in [(None, 1), (None, u64::MAX), (Some(10), 9), (Some(u64::MAX), 1)] {
        let mut c = Chain::new();
        let before = whole_db(&c.d);
        let result = std::cell::Cell::new(Some(0));
        c.step(Box::new(|v| {
            result.set(store::bump_archive_generation(v, &ns(), &addr(1), gate, height)?);
            Ok(())
        }))
        .unwrap();
        assert_eq!(result.get(), None, "{gate:?} at {height}: nothing bumped");
        let after = whole_db(&c.d);
        let retention: Vec<_> = after
            .difference(&before)
            .filter(|(family, key, _)| family == cf::STATE && key.starts_with(PREFIX))
            .collect();
        assert!(retention.is_empty(), "{gate:?} at {height}: {retention:?}");
    }
    // At the gate, one is written.
    let mut c = Chain::new();
    c.step(bump(1, Some(10), 10)).unwrap();
    assert_eq!(rows(&c.d), vec![(generation_key(1), generation_row(1, 1))]);
}

#[test]
fn r8_a_same_block_round_trip_bumps_twice() {
    let mut c = Chain::new();
    c.step(Box::new(|v| {
        // Active -> Slashed, then Slashed -> Active, in one block.
        assert_eq!(
            store::bump_archive_generation(v, &ns(), &addr(1), Some(0), 1)?,
            Some(1)
        );
        assert_eq!(
            store::bump_archive_generation(v, &ns(), &addr(1), Some(0), 1)?,
            Some(2)
        );
        Ok(())
    }))
    .unwrap();
    assert_eq!(store::archive_generation(&c.d, &ns(), &addr(1)).unwrap(), 2);
}

#[test]
fn r8_apply_a_undo_a_apply_b_equals_b_alone() {
    let parent = Hash::hash(b"g");
    let a = block(parent, 1, 1);
    let b = block(parent, 1, 2);
    let (alone, _g1) = db();
    publish(&alone, &b, bump(2, Some(0), 1)).unwrap();

    let (d, _g2) = db();
    publish(
        &d,
        &a,
        Box::new(|v| {
            store::bump_archive_generation(v, &ns(), &addr(1), Some(0), 1)?;
            store::bump_archive_generation(v, &ns(), &addr(1), Some(0), 1)?;
            store::bump_archive_generation(v, &ns(), &addr(2), Some(0), 1)?;
            Ok(())
        }),
    )
    .unwrap();
    undo(&d, &a);
    assert!(rows(&d).is_empty(), "the undo restores no generation row");
    publish(&d, &b, bump(2, Some(0), 1)).unwrap();
    assert_eq!(rows(&d), rows(&alone));
}

#[test]
fn r8_overflow_fails_the_step_and_stages_nothing() {
    let mut c = Chain::new();
    c.step(Box::new(|v| {
        v.put(cf::STATE, &generation_key(1), &generation_row(1, u64::MAX))?;
        Ok(())
    }))
    .unwrap();
    let before = rows(&c.d);
    let err = c.step(bump(1, Some(0), 2)).unwrap_err();
    assert_eq!(
        err,
        format!(
            "retention tracker store: {}",
            PoolError::Overflow("archive status generation")
        )
    );
    assert_eq!(rows(&c.d), before);
}

#[test]
fn r8_malformed_generation_rows_are_refused_never_read_as_zero() {
    let zero = generation_row(1, 0);
    let other = generation_row(2, 5);
    let mut magic = generation_row(1, 5);
    magic[0] = b'X';
    let truncated = generation_row(1, 5)[..10].to_vec();
    let mut extended = generation_row(1, 5);
    extended.push(0);
    for (what, bytes, needle) in [
        ("zero", zero, "of zero"),
        ("another archive", other, "another key"),
        ("magic", magic, "magic"),
        ("truncated", truncated, "shorter"),
        ("extended", extended, "where its counts require"),
    ] {
        let mut c = Chain::new();
        c.step(Box::new(move |v| {
            v.put(cf::STATE, &generation_key(1), &bytes)?;
            Ok(())
        }))
        .unwrap();
        let err = store::archive_generation(&c.d, &ns(), &addr(1))
            .unwrap_err()
            .to_string();
        assert!(err.contains("ArchiveGeneration") && err.contains(needle), "{what}: {err}");
        let before = rows(&c.d);
        assert!(c.step(bump(1, Some(0), 2)).is_err(), "{what}: no overwrite");
        assert_eq!(rows(&c.d), before, "{what}");
    }
}

// ── R9: Dirty and RetentionSatisfied at the read (129-A R-H3) ──────────────

#[test]
fn r9_a_bump_makes_every_dependent_dirty_at_once_with_no_tracker_write() {
    let mut c = Chain::new();
    c.step(start_with(1, &[1, 2], &[0, 0], Some(1))).unwrap();
    c.step(start_with(2, &[2, 3], &[0, 0], Some(1))).unwrap();
    c.step(start_with(3, &[3], &[0], Some(1))).unwrap();
    let deps = |k: u8| match k {
        1 => set(&[1, 2]),
        2 => set(&[2, 3]),
        _ => set(&[3]),
    };
    for k in 1..=3 {
        assert!(!store::tracker_dirty_at_read(&c.d, &ns(), &tk(k), &deps(k)).unwrap());
    }
    let trackers = |d: &Database| {
        (1..=3)
            .map(|k| store::tracker_state(d, &ns(), &tk(k), Presence::Required).unwrap())
            .collect::<Vec<_>>()
    };
    let before = trackers(&c.d);

    // In the block that bumps archive 2, a read after the bump is Dirty.
    c.step(Box::new(move |v| {
        assert!(!store::tracker_dirty_at_read(&*v, &ns(), &tk(1), &set(&[1, 2]))?);
        store::bump_archive_generation(v, &ns(), &addr(2), Some(0), 4)?;
        assert!(store::tracker_dirty_at_read(&*v, &ns(), &tk(1), &set(&[1, 2]))?);
        Ok(())
    }))
    .unwrap();
    assert!(store::tracker_dirty_at_read(&c.d, &ns(), &tk(1), &deps(1)).unwrap());
    assert!(store::tracker_dirty_at_read(&c.d, &ns(), &tk(2), &deps(2)).unwrap());
    assert!(!store::tracker_dirty_at_read(&c.d, &ns(), &tk(3), &deps(3)).unwrap());
    assert_eq!(trackers(&c.d), before, "no tracker row was written");
}

#[test]
fn r9_a_changed_dependency_set_is_dirty() {
    let mut c = Chain::new();
    c.step(start_with(1, &[1, 2], &[0, 0], Some(1))).unwrap();
    for deps in [set(&[1]), set(&[1, 2, 3]), set(&[2, 3]), set(&[])] {
        assert!(
            store::tracker_dirty_at_read(&c.d, &ns(), &tk(1), &deps).unwrap(),
            "{deps:?}"
        );
    }
    assert!(!store::tracker_dirty_at_read(&c.d, &ns(), &tk(1), &set(&[2, 1])).unwrap());
}

#[test]
fn r9_retention_satisfied_needs_clean_since_and_the_interval() {
    const OAB: u64 = 50;
    let mut c = Chain::new();
    c.step(start_with(1, &[1], &[0], Some(100))).unwrap();
    c.step(start_with(2, &[1], &[0], None)).unwrap();
    c.step(start_with(3, &[1], &[0], Some(u64::MAX - 10))).unwrap();
    let sat = |d: &Database, k: u8, head: u64| {
        store::retention_satisfied_at_read(d, &ns(), &tk(k), &set(&[1]), head, OAB).unwrap()
    };
    assert!(!sat(&c.d, 1, 149), "boundary - 1");
    assert!(sat(&c.d, 1, 150), "boundary");
    assert!(!sat(&c.d, 2, u64::MAX), "no since");
    assert!(!sat(&c.d, 3, u64::MAX), "since + interval overflows");
    // A stale since never settles: after the bump, not even far past it.
    c.step(bump(1, Some(0), 4)).unwrap();
    assert!(!sat(&c.d, 1, 150));
    assert!(!sat(&c.d, 1, u64::MAX));
}

#[test]
fn r9_reads_of_an_unknown_tracker_or_a_bad_row_are_errors() {
    let mut c = Chain::new();
    let unknown = store::retention_satisfied_at_read(&c.d, &ns(), &tk(9), &set(&[]), 1, 1)
        .unwrap_err()
        .to_string();
    assert_eq!(
        unknown,
        "retention tracker store: a TrackerState row is required and none is stored"
    );
    c.step(start_with(1, &[1], &[0], Some(1))).unwrap();
    c.step(Box::new(|v| {
        v.put(cf::STATE, &generation_key(1), &generation_row(1, 0))?;
        Ok(())
    }))
    .unwrap();
    let err = store::tracker_dirty_at_read(&c.d, &ns(), &tk(1), &set(&[1]))
        .unwrap_err()
        .to_string();
    assert!(err.contains("ArchiveGeneration"), "{err}");
}

// ── R10: the bounded recompute (129-D R-S1, R-S2) ──────────────────────────

fn plan(c: &Chain, height: u64, bound: u64, inputs: &Inputs) -> store::RecomputePlan {
    store::plan_recompute(&c.d, &ns(), height, bound, inputs).unwrap()
}

fn apply(plan: store::RecomputePlan) -> Writes<'static> {
    Box::new(move |v| store::apply_recompute(v, &ns(), &plan))
}

fn selected(p: &store::RecomputePlan) -> Vec<TrackerKey> {
    p.updates.iter().map(|s| s.key()).collect()
}

#[test]
fn r10_a_recompute_sets_since_to_its_block_only_with_coverage() {
    let mut c = Chain::new();
    c.step(start_with(1, &[1], &[0], None)).unwrap();
    c.step(start_with(2, &[1], &[0], None)).unwrap();
    c.step(bump(1, Some(0), 3)).unwrap();
    let mut inputs = Inputs::default();
    inputs.deps.insert(tk(1), set(&[1, 2]));
    inputs.deps.insert(tk(2), set(&[1]));
    inputs.covered.insert(tk(1));

    let p = plan(&c, 20, 10, &inputs);
    assert_eq!(selected(&p), vec![tk(1), tk(2)]);
    c.step(apply(p)).unwrap();
    let one = store::tracker_state(&c.d, &ns(), &tk(1), Presence::Required)
        .unwrap()
        .unwrap();
    assert_eq!(one.coverage_satisfied_since_height(), Some(20));
    assert_eq!(one.last_computed_height(), Some(20));
    assert_eq!(one.dependency_generations(), &[(addr(1), 1), (addr(2), 0)]);
    let two = store::tracker_state(&c.d, &ns(), &tk(2), Presence::Required)
        .unwrap()
        .unwrap();
    assert_eq!(two.coverage_satisfied_since_height(), None, "not covered");
    assert_eq!(two.last_computed_height(), Some(20));
    // Tracker 1 is now clean against the same inputs.
    assert!(!store::tracker_dirty_at_read(&c.d, &ns(), &tk(1), &set(&[1, 2])).unwrap());
}

#[test]
fn r10_a_clean_satisfied_tracker_is_never_selected_and_nothing_is_staged() {
    let mut c = Chain::new();
    c.step(start_with(1, &[1], &[0], Some(5))).unwrap();
    let mut inputs = Inputs::default();
    inputs.deps.insert(tk(1), set(&[1]));
    inputs.covered.insert(tk(1));
    let p = plan(&c, 20, 10, &inputs);
    assert!(p.updates.is_empty());
    let before = whole_db(&c.d);
    c.step(apply(p)).unwrap();
    let after = whole_db(&c.d);
    let retention: Vec<_> = after
        .symmetric_difference(&before)
        .filter(|(family, key, _)| family == cf::STATE && key.starts_with(PREFIX))
        .collect();
    assert!(retention.is_empty(), "{retention:?}");
    assert_eq!(
        store::tracker_state(&c.d, &ns(), &tk(1), Presence::Required)
            .unwrap()
            .unwrap()
            .coverage_satisfied_since_height(),
        Some(5)
    );
}

#[test]
fn r10_after_a_reassignment_since_restarts_at_the_next_covered_recompute() {
    const OAB: u64 = 10;
    let mut c = Chain::new();
    c.step(start_with(1, &[1, 2], &[0, 0], Some(1))).unwrap();
    let sat = |c: &Chain, deps: &BTreeSet<Address>, head: u64| {
        store::retention_satisfied_at_read(&c.d, &ns(), &tk(1), deps, head, OAB).unwrap()
    };
    assert!(sat(&c, &set(&[1, 2]), 11));
    // Reassignment at h = 30: the file's dependency set becomes {1, 3}.
    let moved = set(&[1, 3]);
    assert!(!sat(&c, &moved, 30));
    assert!(!sat(&c, &moved, u64::MAX), "the earlier since never survives");
    let mut inputs = Inputs::default();
    inputs.deps.insert(tk(1), moved.clone());
    // Not covered at h' = 31: since None.
    c.step(apply(plan(&c, 31, 1, &inputs))).unwrap();
    assert!(!sat(&c, &moved, u64::MAX));
    // Covered at h' = 32: since = 32.
    inputs.covered.insert(tk(1));
    c.step(apply(plan(&c, 32, 1, &inputs))).unwrap();
    assert!(!sat(&c, &moved, 32 + OAB - 1));
    assert!(sat(&c, &moved, 32 + OAB));
}

#[test]
fn r10_the_bound_defers_the_rest_and_overflow_clears_nothing() {
    let mut c = Chain::new();
    for k in 1..=5 {
        c.step(start_with(k, &[1], &[0], Some(1))).unwrap();
    }
    c.step(bump(1, Some(0), 6)).unwrap();
    let mut inputs = Inputs::default();
    for k in 1..=5 {
        inputs.deps.insert(tk(k), set(&[1]));
        inputs.covered.insert(tk(k));
    }
    let dirty = |c: &Chain| {
        (1..=5u8)
            .filter(|&k| store::tracker_dirty_at_read(&c.d, &ns(), &tk(k), &set(&[1])).unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(dirty(&c), vec![1, 2, 3, 4, 5]);

    // Bound 0: nothing selected, nothing written, the cursor unchanged.
    let p = plan(&c, 7, 0, &inputs);
    assert!(p.updates.is_empty());
    assert_eq!(p.next, RecomputeCursor::start());

    let p = plan(&c, 7, 2, &inputs);
    assert_eq!(selected(&p), vec![tk(1), tk(2)]);
    c.step(apply(p)).unwrap();
    assert_eq!(dirty(&c), vec![3, 4, 5], "past the bound: still Dirty");
    let p = plan(&c, 8, 2, &inputs);
    assert_eq!(selected(&p), vec![tk(3), tk(4)]);
    c.step(apply(p)).unwrap();
    // A new bump re-dirties 1 and 2 before the cursor wraps.
    c.step(bump(1, Some(0), 9)).unwrap();
    let p = plan(&c, 10, 2, &inputs);
    assert_eq!(selected(&p), vec![tk(5), tk(1)], "after the cursor, wrapping");
    c.step(apply(p)).unwrap();
    assert_eq!(
        store::recompute_cursor(&c.d, &ns()).unwrap(),
        Some(RecomputeCursor::after(tk(1)))
    );
}

#[test]
fn r10_the_selection_is_the_kernel_cursor_selection() {
    let mut seed: u64 = 0xD7A;
    let mut rand = |n: u64| {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) % n
    };
    let mut c = Chain::new();
    for k in 1..=9u8 {
        let since = if rand(2) == 0 { None } else { Some(1) };
        c.step(start_with(k, &[1, 2], &[0, 0], since)).unwrap();
    }
    let mut cursor = RecomputeCursor::start();
    for round in 0..30u64 {
        let mut inputs = Inputs::default();
        for k in 1..=9u8 {
            let deps = if rand(3) == 0 { set(&[1]) } else { set(&[1, 2]) };
            inputs.deps.insert(tk(k), deps);
            if rand(2) == 0 {
                inputs.covered.insert(tk(k));
            }
        }
        if rand(4) == 0 {
            c.step(bump((rand(2) + 1) as u8, Some(0), c.height + 1)).unwrap();
        }
        let eligible: BTreeSet<TrackerKey> = (1..=9u8)
            .filter(|&k| {
                let state = store::tracker_state(&c.d, &ns(), &tk(k), Presence::Required)
                    .unwrap()
                    .unwrap();
                state.coverage_satisfied_since_height().is_none()
                    || store::tracker_dirty_at_read(&c.d, &ns(), &tk(k), &inputs.deps[&tk(k)])
                        .unwrap()
            })
            .map(tk)
            .collect();
        let bound = rand(4);
        let expected = cursor.select(&eligible, bound);
        let p = plan(&c, 100 + round, bound, &inputs);
        assert_eq!(selected(&p), expected.selected, "round {round}");
        assert_eq!(p.next, expected.next, "round {round}");
        cursor = expected.next;
        c.step(apply(p)).unwrap();
    }
}

#[test]
fn r10_a_recompute_is_undone_exactly() {
    let mut c = Chain::new();
    c.step(start_with(1, &[1], &[0], None)).unwrap();
    let before = rows(&c.d);
    let mut inputs = Inputs::default();
    inputs.deps.insert(tk(1), set(&[1, 2]));
    inputs.covered.insert(tk(1));
    let b = c.step(apply(plan(&c, 5, 1, &inputs))).unwrap();
    assert_ne!(rows(&c.d), before);
    undo(&c.d, &b);
    assert_eq!(rows(&c.d), before);
}

#[test]
fn r10_an_input_error_fails_the_plan() {
    struct Failing;
    impl store::RecomputeInputs for Failing {
        fn dependencies(
            &self,
            _key: &TrackerKey,
            _record: &TrackerIndexRecord,
        ) -> Result<BTreeSet<Address>, TrackerStoreError> {
            Err(TrackerStoreError::Mismatch { what: "test input" })
        }
        fn coverage_ok(
            &self,
            _key: &TrackerKey,
            _record: &TrackerIndexRecord,
        ) -> Result<bool, TrackerStoreError> {
            Ok(true)
        }
    }
    let mut c = Chain::new();
    c.step(start_with(1, &[1], &[0], None)).unwrap();
    let err = store::plan_recompute(&c.d, &ns(), 5, 1, &Failing)
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        "retention tracker store: the tracker state and index disagree on test input"
    );
}

// ── 129-C R-R2: no tracker with R_job = 0 ──────────────────────────────────

#[test]
fn a_tracker_with_r_job_zero_is_refused_by_store_and_kernel_alike() {
    let mut rec = record(1, 1, &[1], &[1]);
    rec.r_job = 0;
    let state = TrackerState::new(tk(1), 0, 4, vec![], None, None).unwrap();
    let mut kernel = RetentionReverseIndex::new();
    assert_eq!(
        kernel.insert_tracker(tk(1), rec.clone(), &limits()),
        Err(PoolError::RetentionTrackerZeroReplication)
    );
    let mut c = Chain::new();
    let before = whole_db(&c.d);
    let err = c
        .step(Box::new(move |v| store::start_tracking(v, &ns(), &state, &rec, &limits())))
        .unwrap_err();
    assert_eq!(err, "retention tracker store: retention tracker has R_job = 0");
    assert_eq!(whole_db(&c.d), before, "nothing staged");
}
