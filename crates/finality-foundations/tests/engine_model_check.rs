//! A bounded, explicit-state model check of a certified-finality round
//! engine (Tendermint family: propose, prevote, precommit, locks with
//! proof-of-lock rounds), running over the ratified durable signer of this
//! crate. DORMANT: test code only. No engine exists in the node, nothing here
//! is wired, and no production file changes.
//!
//! # The system
//!
//! * `n` validators, of which a configured set is Byzantine; the rest run
//!   the engine. Heights H_F and H_F + 1 (here 10 and 11); rounds
//!   `0..=max_round`; values A, B and nil.
//! * **Every signature of a correct validator is made by the real
//!   [`DurableSigner`]** (this crate's `signer.rs`, unchanged), over an
//!   in-memory store that can fail a persist before or after the record is
//!   durable. The signer is reopened from its durable record for every
//!   operation, so every operation also runs `open`'s consistency checks.
//!   Its polka and finality verifier is an oracle over the messages sent so
//!   far (a quorum of distinct senders), as in the signer's own model check.
//! * **Messages** live in a global, monotone message set (the "soup" of the
//!   Tendermint TLA+ models): a correct validator may act on any message
//!   already sent, or not yet; every interleaving of a real network is
//!   represented. Messages are never lost; a crash can lose a signed message
//!   before it is sent, and only the signer's re-release can recover it.
//! * **Byzantine validators** are either silent (`none`) or have sent every
//!   prevote and precommit for A, B and nil at every height and round, and,
//!   when they are the scheduled proposer, every proposal (each value, with
//!   every proof-of-lock round), which is the strongest equivocator (`all`).
//!   They add no transitions.
//! * **The engine** of a correct validator follows Tendermint's Algorithm 1:
//!   propose (in safety mode any value: fresh A or B, or any value whose proof
//!   of lock exists, which over-approximates `validValue`); prevote on a fresh
//!   proposal, or on one with a proof-of-lock round, which is never prevoted
//!   without that round's polka; timeout propose; precommit a value on its
//!   polka (the signer then locks, K-1); precommit nil on a nil polka; timeout
//!   prevote after q prevotes; timeout precommit after q precommits; skip on
//!   s(n) votes of a higher round; commit on any certificate (the decision is
//!   durable, then `advance`); and the re-release of a signed but unsent
//!   message after a crash. The engine reads its lock only from the signer's
//!   record (one source of lock truth).
//! * **Crash-restarts**, up to `max_crashes` per path: at every
//!   persist-before-send step a crash can come before the record is durable
//!   or after it (the signature is then durable but never sent); inside the
//!   commit batch (nothing durable); and around `advance` (before or after
//!   its record is durable). A restart keeps the decisions (the database)
//!   and the signer record, advances the signer if the commit outran it
//!   and re-enters at the round and step of the last signature. Volatile
//!   state is lost.
//!
//! # Properties, checked in every reachable state
//!
//! * **AGREE:** no two certificates (q(n) precommits from distinct senders,
//!   Byzantine included) for different blocks at one height, and no two
//!   correct validators decide differently.
//! * **K-1:** a non-nil precommit is issued only with a polka in its round.
//! * **K-2:** a non-nil prevote that departs from the issuing validator's
//!   lock (r_l, v_l) is issued only with a polka for its value at a round p
//!   with r_l ≤ p < r. *Issued* means released or durable (a durable
//!   signature can still be released, as in the signer's model).
//! * **VALID:** a decided block was proposed by the scheduled proposer of
//!   some round.
//! * **ENGINE:** the real signer never refuses what a correct engine asks
//!   (except a second, different proposal after a restart, which is
//!   expected), and a re-release after a crash always succeeds.
//! * **LIVE** (liveness mode only): after GST (here: from the start) every
//!   maximal path ends with every correct validator decided at every height.
//!   GST is encoded by the synchronous discipline: a timeout can fire only
//!   when no correct validator has any other action, i.e. every message a
//!   correct validator could act on has been acted on. Every transition is
//!   monotone except a restart, and restarts are bounded, so every path is
//!   finite and the check is a terminal-state check.
//!
//! # Positive controls (each must FIND a violation)
//!
//! * `f(n) + 1` Byzantine validators at n = 4: two conflicting certificates.
//! * A signer mutated to skip K-2 (the lock is hidden from it for a prevote
//!   that departs from the lock) under an engine that ignores its lock: K-2
//!   and AGREE violations, at n = 4 and at n = 2.
//! * The same engine with the **real** signer must find **nothing**: that is
//!   the claim that the signer, not the engine, is the safety root.
//!
//! # Reductions (each sound; recorded with the results)
//!
//! * The signer record's `sequence` counter is left out of the state key: it
//!   only increments and decides nothing below its overflow.
//! * Signatures and payloads are functions of (position, value, proof-of-lock
//!   round) here, so only those enter the key.
//! * The values A and B are interchangeable (the Byzantine messages and the
//!   fresh proposals are symmetric), so a state and its A↔B image share one
//!   key (`SUMCHAIN_EMC_SYMMETRY=0` turns this off).
//! * Once every correct validator has decided height h, advanced its signer
//!   past it and moved on, no correct message at h can be sent again, so the
//!   messages at h are dropped (after AGREE at h was checked).
//! * A state reached with fewer crashes dominates the same state reached
//!   with more (the signer model's fewest-faults rule).
//! * State keys are 128-bit BLAKE3 prefixes: no collisions among visited
//!   states is an assumption, as in the signer's model.
//!
//! # Exclusions
//!
//! Block contents and execution (validity is "proposed by the scheduled
//! proposer"), the header rules, the parent of the first engine height,
//! membership changes, maintenance windows, other signature schemes,
//! timestamps, the
//! consensus WAL (a restart re-enters without it: the worst case), real
//! clocks, transport, and evidence handling. The proof and certificate
//! verifiers are oracles; the real ones are tested elsewhere.
//!
//! # Running
//!
//! The unignored tests are tiny smoke bounds. The bounded checks are the
//! `#[ignore]` tests, run in release mode, normally through
//! `.github/workflows/engine-model-check-verify.yml` on a GitHub-hosted
//! runner. `engine_model_check_from_env` reads the bounds from
//! `SUMCHAIN_EMC_*` (see [`Cfg::from_env`]). A run that stops at its state
//! cap or time limit prints INCOMPLETE and exits with status 3: it is never a
//! pass.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use sumchain_finality_foundations::certificate::quorum;
use sumchain_finality_foundations::signer::{
    initialize, whole_height_floor, Certified, DurableSigner, ExclusiveOwnership, Justification,
    LastSigned, Lock, OwnershipError, PolkaVerifier, SignBytes, SignPosition, SignRequest,
    SignerError, SignerRecord, SignerStore, SigningKey, Step, StoreError, VoteValue,
};
use sumchain_finality_foundations::Digest;

/// H_F in the model; heights are H_F + hi for hi in 0..heights.
const HF: u64 = 10;
const BLOCK_A: Digest = [0xA1; 32];
const BLOCK_B: Digest = [0xB2; 32];

/// Value codes.
const NIL: u8 = 0;
const VA: u8 = 1;
const VB: u8 = 2;
/// "No proof-of-lock round" in a proposal.
const NO_POL: u8 = u8::MAX;
/// Step codes.
const PROPOSE: u8 = 0;
const PREVOTE: u8 = 1;
const PRECOMMIT: u8 = 2;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Cfg {
    name: String,
    n: usize,
    byz: Vec<usize>,
    /// Byzantine messages: every prevote, precommit and proposal (true), or
    /// none (false).
    byz_all: bool,
    heights: u8,
    max_round: u8,
    max_crashes: u8,
    liveness: bool,
    engine_ignores_lock: bool,
    signer_skips_k2: bool,
    symmetry: bool,
    stop_at_first: bool,
    max_states: u64,
    time_limit: Duration,
}

impl Cfg {
    fn base(name: &str, n: usize, byz: &[usize]) -> Cfg {
        Cfg {
            name: name.to_string(),
            n,
            byz: byz.to_vec(),
            byz_all: true,
            heights: 2,
            max_round: 3,
            max_crashes: 2,
            liveness: false,
            engine_ignores_lock: false,
            signer_skips_k2: false,
            symmetry: true,
            stop_at_first: false,
            max_states: 2_000_000_000,
            time_limit: Duration::from_secs(5 * 3600),
        }
    }

    /// `SUMCHAIN_EMC_N` (4), `_BYZ` (comma-separated indices; default the
    /// last index when n > 3, none otherwise), `_BYZ_MSGS` (`all` | `none`),
    /// `_HEIGHTS` (2), `_ROUNDS` (the highest round, 3), `_CRASHES` (2),
    /// `_MODE` (`safety` | `liveness`), `_ENGINE` (`correct` |
    /// `ignore-lock`), `_SIGNER` (`real` | `skip-k2`), `_SYMMETRY` (1),
    /// `_STOP_AT_FIRST` (0), `_MAX_STATES`, `_TIME_LIMIT_S`, `_NAME`.
    fn from_env() -> Cfg {
        let env = |k: &str| std::env::var(format!("SUMCHAIN_EMC_{k}")).ok();
        let n: usize = env("N").map_or(4, |v| v.parse().expect("SUMCHAIN_EMC_N"));
        let byz: Vec<usize> = match env("BYZ") {
            Some(v) if v.trim().is_empty() => Vec::new(),
            Some(v) => v
                .split(',')
                .map(|x| x.trim().parse().expect("SUMCHAIN_EMC_BYZ"))
                .collect(),
            None if n > 3 => vec![n - 1],
            None => Vec::new(),
        };
        let mut c = Cfg::base(&env("NAME").unwrap_or_else(|| "env".into()), n, &byz);
        if let Some(v) = env("BYZ_MSGS") {
            c.byz_all = match v.as_str() {
                "all" => true,
                "none" => false,
                other => panic!("SUMCHAIN_EMC_BYZ_MSGS={other}"),
            };
        }
        if let Some(v) = env("HEIGHTS") {
            c.heights = v.parse().expect("SUMCHAIN_EMC_HEIGHTS");
        }
        if let Some(v) = env("ROUNDS") {
            c.max_round = v.parse().expect("SUMCHAIN_EMC_ROUNDS");
        }
        if let Some(v) = env("CRASHES") {
            c.max_crashes = v.parse().expect("SUMCHAIN_EMC_CRASHES");
        }
        if let Some(v) = env("MODE") {
            c.liveness = match v.as_str() {
                "safety" => false,
                "liveness" => true,
                other => panic!("SUMCHAIN_EMC_MODE={other}"),
            };
        }
        if let Some(v) = env("ENGINE") {
            c.engine_ignores_lock = match v.as_str() {
                "correct" => false,
                "ignore-lock" => true,
                other => panic!("SUMCHAIN_EMC_ENGINE={other}"),
            };
        }
        if let Some(v) = env("SIGNER") {
            c.signer_skips_k2 = match v.as_str() {
                "real" => false,
                "skip-k2" => true,
                other => panic!("SUMCHAIN_EMC_SIGNER={other}"),
            };
        }
        if let Some(v) = env("SYMMETRY") {
            c.symmetry = v != "0";
        }
        if let Some(v) = env("STOP_AT_FIRST") {
            c.stop_at_first = v != "0";
        }
        if let Some(v) = env("MAX_STATES") {
            c.max_states = v.parse().expect("SUMCHAIN_EMC_MAX_STATES");
        }
        if let Some(v) = env("TIME_LIMIT_S") {
            c.time_limit = Duration::from_secs(v.parse().expect("SUMCHAIN_EMC_TIME_LIMIT_S"));
        }
        c
    }

    fn check(&self) {
        assert!((1..=7).contains(&self.n), "n in 1..=7");
        assert!((1..=2).contains(&self.heights), "one or two heights");
        assert!(self.max_round < 32, "rounds below 32");
        for &b in &self.byz {
            assert!(
                b < self.n,
                "Byzantine index {b} is not below n = {}",
                self.n
            );
        }
        assert!(self.byz.len() < self.n, "at least one correct validator");
    }

    /// The production quorum, `certificate::quorum`.
    fn q(&self) -> usize {
        quorum(self.n as u16) as usize
    }

    /// s(n) = n − q(n) + 1, the skip threshold.
    fn s(&self) -> usize {
        self.n - self.q() + 1
    }

    fn is_byz(&self, i: usize) -> bool {
        self.byz.contains(&i)
    }

    fn correct(&self) -> Vec<usize> {
        (0..self.n).filter(|i| !self.is_byz(*i)).collect()
    }

    fn byz_votes(&self) -> usize {
        if self.byz_all {
            self.byz.len()
        } else {
            0
        }
    }

    fn describe(&self) -> String {
        format!(
            "{}: n={} q={} byz={:?} ({}) heights={} rounds=0..={} crashes<={} mode={} engine={} signer={} symmetry={}",
            self.name,
            self.n,
            self.q(),
            self.byz,
            if self.byz_all { "all messages" } else { "silent" },
            self.heights,
            self.max_round,
            self.max_crashes,
            if self.liveness { "liveness" } else { "safety" },
            if self.engine_ignores_lock { "ignore-lock" } else { "correct" },
            if self.signer_skips_k2 { "skip-k2 (MUTATED)" } else { "real" },
            self.symmetry,
        )
    }
}

// ---------------------------------------------------------------------------
// Value and height helpers
// ---------------------------------------------------------------------------

fn abs_h(hi: u8) -> u64 {
    HF + u64::from(hi)
}

/// The round-aware proposer over the full set (no maintenance windows in this
/// model): `(h + r) mod n`.
fn proposer(cfg: &Cfg, hi: u8, r: u8) -> usize {
    ((abs_h(hi) + u64::from(r)) % cfg.n as u64) as usize
}

fn block(v: u8) -> Digest {
    match v {
        VA => BLOCK_A,
        VB => BLOCK_B,
        _ => panic!("no block for value code {v}"),
    }
}

fn code_of_block(d: &Digest) -> u8 {
    if *d == BLOCK_A {
        VA
    } else if *d == BLOCK_B {
        VB
    } else {
        250
    }
}

fn vote_value(v: u8) -> VoteValue {
    if v == NIL {
        VoteValue::Nil
    } else {
        VoteValue::Block(block(v))
    }
}

fn code_of_vote(v: &VoteValue) -> u8 {
    match v {
        VoteValue::Nil => NIL,
        VoteValue::Block(d) => code_of_block(d),
    }
}

fn step_of(s: u8) -> Step {
    match s {
        PROPOSE => Step::Propose,
        PREVOTE => Step::Prevote,
        _ => Step::Precommit,
    }
}

fn code_of_step(s: Step) -> u8 {
    match s {
        Step::Propose => PROPOSE,
        Step::Prevote => PREVOTE,
        Step::Precommit => PRECOMMIT,
    }
}

/// The payload a correct validator signs: a function of the position, the
/// value and (for a proposal) the proof-of-lock round.
fn payload(step: u8, hi: u8, r: u8, v: u8, vr: u8) -> Vec<u8> {
    vec![b'D', step, hi, r, v, vr]
}

fn payload_vr(last: &LastSigned) -> u8 {
    match &last.payload {
        SignBytes::Full(b) if b.len() == 6 => b[5],
        _ => 254,
    }
}

fn proof_bytes(kind: u8, h: u64, r: u32, v: &Digest) -> Vec<u8> {
    let mut b = vec![kind];
    b.extend_from_slice(&h.to_le_bytes());
    b.extend_from_slice(&r.to_le_bytes());
    b.extend_from_slice(v);
    b
}

fn parse_proof(b: &[u8]) -> Option<(u8, u64, u32, Digest)> {
    if b.len() != 1 + 8 + 4 + 32 {
        return None;
    }
    let h = u64::from_le_bytes(b[1..9].try_into().ok()?);
    let r = u32::from_le_bytes(b[9..13].try_into().ok()?);
    let v: Digest = b[13..45].try_into().ok()?;
    Some((b[0], h, r, v))
}

// ---------------------------------------------------------------------------
// The signer's injected parts: store, exclusive lock, key, oracle
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    None,
    /// The process dies before the record is durable.
    CrashBefore,
    /// The record is durable, then the process dies (nothing released).
    CrashAfter,
}

struct MemStore {
    record: Option<SignerRecord>,
    fault: Fault,
}

impl SignerStore for MemStore {
    fn load(&mut self) -> Result<Option<SignerRecord>, StoreError> {
        Ok(self.record.clone())
    }

    fn persist(&mut self, record: &SignerRecord) -> Result<(), StoreError> {
        match self.fault {
            Fault::None => {
                self.record = Some(record.clone());
                Ok(())
            }
            Fault::CrashBefore => Err(StoreError("crash before the record is durable".into())),
            Fault::CrashAfter => {
                self.record = Some(record.clone());
                Err(StoreError("crash after the record is durable".into()))
            }
        }
    }
}

struct SoleLock;

impl ExclusiveOwnership for SoleLock {
    type Guard = ();
    fn try_acquire(&self) -> Result<(), OwnershipError> {
        Ok(())
    }
}

struct Key(u8);

impl SigningKey for Key {
    fn key_id(&self) -> Digest {
        [self.0; 32]
    }
    fn sign(&self, payload: &[u8]) -> Vec<u8> {
        let mut s = vec![0x5A, self.0];
        s.extend_from_slice(payload);
        s
    }
}

/// Answers from the messages sent so far: a polka is q(n) prevotes from
/// distinct senders, a certificate q(n) precommits.
struct Oracle {
    polkas: BTreeSet<(u64, u32, Digest)>,
    certs: BTreeSet<(u64, u32, Digest)>,
}

impl PolkaVerifier for Oracle {
    fn verify_polka(
        &self,
        height: u64,
        round: u32,
        value: &Digest,
        evidence: &[u8],
    ) -> Result<(), String> {
        if evidence != proof_bytes(b'P', height, round, value).as_slice() {
            return Err("the evidence names another polka".into());
        }
        if self.polkas.contains(&(height, round, *value)) {
            Ok(())
        } else {
            Err("no polka".into())
        }
    }

    fn verify_finality(&self, proof: &[u8]) -> Result<Certified, String> {
        let (kind, h, r, v) = parse_proof(proof).ok_or_else(|| "malformed proof".to_string())?;
        if kind != b'C' {
            return Err("not a finality proof".into());
        }
        if self.certs.contains(&(h, r, v)) {
            Ok(Certified {
                height: h,
                block_id: v,
            })
        } else {
            Err("no certificate".into())
        }
    }
}

type Signer = DurableSigner<MemStore, Key, Oracle, ()>;

fn open_signer(record: SignerRecord, fault: Fault, idx: u8, oracle: Oracle) -> Signer {
    DurableSigner::open(
        &SoleLock,
        MemStore {
            record: Some(record),
            fault,
        },
        Key(idx),
        oracle,
        None,
    )
    .expect("a record the signer wrote always opens")
}

// ---------------------------------------------------------------------------
// The model state
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Node {
    idx: u8,
    /// Height index; `heights` means done.
    h: u8,
    r: u8,
    step: u8,
    /// Durable decisions (the database), per height index; 0 = none.
    decided: [u8; 2],
    /// The durable signer record.
    record: SignerRecord,
}

#[derive(Clone, Debug)]
struct World {
    nodes: Vec<Node>,
    /// (hi, r, value, pol round) proposals sent by correct scheduled proposers.
    props: BTreeSet<(u8, u8, u8, u8)>,
    /// (hi, r, sender, value) prevotes and precommits sent by correct validators.
    prevotes: BTreeSet<(u8, u8, u8, u8)>,
    precommits: BTreeSet<(u8, u8, u8, u8)>,
    crashes: u8,
}

fn initial(cfg: &Cfg) -> World {
    let nodes = cfg
        .correct()
        .into_iter()
        .map(|i| {
            let idx = i as u8;
            let mut store = MemStore {
                record: None,
                fault: Fault::None,
            };
            // Initialized once, with the floor height exactly H_F.
            initialize(&mut store, [idx; 32], Some(whole_height_floor(HF - 1)))
                .expect("initialization");
            Node {
                idx,
                h: 0,
                r: 0,
                step: PROPOSE,
                decided: [0, 0],
                record: store.record.expect("initialized"),
            }
        })
        .collect();
    World {
        nodes,
        props: BTreeSet::new(),
        prevotes: BTreeSet::new(),
        precommits: BTreeSet::new(),
        crashes: 0,
    }
}

// ---------------------------------------------------------------------------
// Counting over the message set
// ---------------------------------------------------------------------------

fn count(set: &BTreeSet<(u8, u8, u8, u8)>, hi: u8, r: u8, v: Option<u8>) -> usize {
    let senders: BTreeSet<u8> = set
        .iter()
        .filter(|&&(h, rr, _, vv)| h == hi && rr == r && v.is_none_or(|x| x == vv))
        .map(|&(_, _, s, _)| s)
        .collect();
    senders.len()
}

fn prevotes_for(w: &World, cfg: &Cfg, hi: u8, r: u8, v: u8) -> usize {
    count(&w.prevotes, hi, r, Some(v)) + cfg.byz_votes()
}

fn precommits_for(w: &World, cfg: &Cfg, hi: u8, r: u8, v: u8) -> usize {
    count(&w.precommits, hi, r, Some(v)) + cfg.byz_votes()
}

fn polka(w: &World, cfg: &Cfg, hi: u8, r: u8, v: u8) -> bool {
    prevotes_for(w, cfg, hi, r, v) >= cfg.q()
}

fn prevotes_any(w: &World, cfg: &Cfg, hi: u8, r: u8) -> usize {
    count(&w.prevotes, hi, r, None) + cfg.byz_votes()
}

fn precommits_any(w: &World, cfg: &Cfg, hi: u8, r: u8) -> usize {
    count(&w.precommits, hi, r, None) + cfg.byz_votes()
}

/// Distinct senders of any vote at (hi, r) (the skip rule).
fn voters_at(w: &World, cfg: &Cfg, hi: u8, r: u8) -> usize {
    let senders: BTreeSet<u8> = w
        .prevotes
        .iter()
        .chain(w.precommits.iter())
        .filter(|&&(h, rr, _, _)| h == hi && rr == r)
        .map(|&(_, _, s, _)| s)
        .collect();
    senders.len() + cfg.byz_votes()
}

/// Blocks with a certificate at height index `hi`, in any round.
fn certified_values(w: &World, cfg: &Cfg, hi: u8) -> BTreeSet<u8> {
    let mut out = BTreeSet::new();
    for r in 0..=cfg.max_round {
        for v in [VA, VB] {
            if precommits_for(w, cfg, hi, r, v) >= cfg.q() {
                out.insert(v);
            }
        }
    }
    out
}

fn cert_round(w: &World, cfg: &Cfg, hi: u8, v: u8) -> Option<u8> {
    (0..=cfg.max_round).find(|&r| precommits_for(w, cfg, hi, r, v) >= cfg.q())
}

/// Proposals by the scheduled proposer of (hi, r): (value, pol round).
fn proposals(w: &World, cfg: &Cfg, hi: u8, r: u8) -> Vec<(u8, u8)> {
    if cfg.is_byz(proposer(cfg, hi, r)) {
        if !cfg.byz_all {
            return Vec::new();
        }
        let mut out = Vec::new();
        for v in [VA, VB] {
            out.push((v, NO_POL));
            for vr in 0..r {
                out.push((v, vr));
            }
        }
        out
    } else {
        w.props
            .iter()
            .filter(|&&(h, rr, _, _)| h == hi && rr == r)
            .map(|&(_, _, v, vr)| (v, vr))
            .collect()
    }
}

fn oracle(w: &World, cfg: &Cfg) -> Oracle {
    let mut polkas = BTreeSet::new();
    let mut certs = BTreeSet::new();
    for hi in 0..cfg.heights {
        for r in 0..=cfg.max_round {
            for v in [VA, VB] {
                if polka(w, cfg, hi, r, v) {
                    polkas.insert((abs_h(hi), u32::from(r), block(v)));
                }
                if precommits_for(w, cfg, hi, r, v) >= cfg.q() {
                    certs.insert((abs_h(hi), u32::from(r), block(v)));
                }
            }
        }
    }
    Oracle { polkas, certs }
}

fn lock_at(node: &Node, hi: u8) -> Option<Lock> {
    node.record.lock.filter(|l| l.height == abs_h(hi))
}

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------

#[derive(Default, Debug)]
struct Stats {
    states: u64,
    transitions: u64,
    terminal: u64,
    terminal_undecided: u64,
    terminal_at_round_cap: u64,
    all_decided: u64,
    max_round_seen: u8,
    max_depth: usize,
    crash_states: u64,
    lock_states: u64,
    relocks: u64,
    pol_proposals: u64,
    pol_prevotes_against_lock: u64,
    rereleases: u64,
    refused_by_signer: u64,
    violations: u64,
    first_violations: Vec<String>,
    complete: bool,
    stop_reason: String,
}

fn violate(stats: &mut Stats, msg: String) {
    stats.violations += 1;
    if stats.first_violations.len() < 25 {
        stats.first_violations.push(msg);
    }
}

// ---------------------------------------------------------------------------
// Signing and advancing through the real signer
// ---------------------------------------------------------------------------

enum Outcome {
    Released(SignerRecord),
    Crashed(SignerRecord),
    Refused(SignerError),
}

/// K-1 and K-2 on an issued vote, against the issuer's lock before it signed.
fn check_lock_rules(
    cfg: &Cfg,
    w: &World,
    node: &Node,
    lock_before: Option<Lock>,
    step: u8,
    v: u8,
    stats: &mut Stats,
) {
    if v == NIL {
        return;
    }
    let (hi, r) = (node.h, node.r);
    if step == PRECOMMIT && !polka(w, cfg, hi, r, v) {
        violate(
            stats,
            format!(
                "K-1: validator {} issued a precommit for {v} at (h{hi}, r{r}) without a polka",
                node.idx
            ),
        );
    }
    if step == PREVOTE {
        if let Some(l) = lock_before {
            if l.value != block(v) {
                let lr = l.round as u8;
                if !(lr..r).any(|p| polka(w, cfg, hi, p, v)) {
                    violate(
                        stats,
                        format!(
                            "K-2: validator {} locked on {} at r{lr} issued a prevote for {v} at (h{hi}, r{r}) without a polka in [r{lr}, r{r})",
                            node.idx,
                            code_of_block(&l.value)
                        ),
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn sign(
    cfg: &Cfg,
    w: &World,
    ni: usize,
    step: u8,
    v: u8,
    vr: u8,
    justification: Option<Justification>,
    fault: Fault,
    stats: &mut Stats,
) -> Outcome {
    let node = &w.nodes[ni];
    let (hi, r) = (node.h, node.r);
    let position = SignPosition {
        height: abs_h(hi),
        round: u32::from(r),
        step: step_of(step),
    };
    let value = if step == PROPOSE {
        VoteValue::Block(block(v))
    } else {
        vote_value(v)
    };
    let request = SignRequest {
        position,
        value,
        payload: payload(step, hi, r, v, vr),
        justification,
    };
    let lock_before = lock_at(node, hi);
    let mut record = node.record.clone();
    // The positive control: hide the lock from the signer for a prevote that
    // departs from it, i.e. skip K-2. The lock is restored afterwards.
    let mutated = cfg.signer_skips_k2
        && step == PREVOTE
        && v != NIL
        && lock_before.is_some_and(|l| l.value != block(v));
    let saved = (record.lock, record.lock_proof.clone());
    if mutated {
        record.lock = None;
        record.lock_proof = None;
    }
    let mut signer = open_signer(record, fault, node.idx, oracle(w, cfg));
    let result = signer.sign(&request);
    let mut durable = signer
        .store()
        .record
        .clone()
        .expect("the store holds a record");
    if mutated && durable.lock.is_none() {
        durable.lock = saved.0;
        durable.lock_proof = saved.1;
    }
    let issued = match &result {
        Ok(_) => true,
        Err(SignerError::PersistFailed(_)) => fault == Fault::CrashAfter,
        Err(_) => false,
    };
    if issued {
        check_lock_rules(cfg, w, node, lock_before, step, v, stats);
    }
    match result {
        Ok(_) => Outcome::Released(durable),
        Err(SignerError::PersistFailed(_)) => Outcome::Crashed(durable),
        Err(e) => Outcome::Refused(e),
    }
}

/// `advance` with the certificate for (hi, v) found in the message set:
/// the durable record afterwards, and the signer's verdict.
fn advance(
    cfg: &Cfg,
    w: &World,
    record: SignerRecord,
    idx: u8,
    hi: u8,
    v: u8,
    fault: Fault,
) -> (SignerRecord, Result<(), SignerError>) {
    let r = cert_round(w, cfg, hi, v).expect("a certificate exists");
    let proof = proof_bytes(b'C', abs_h(hi), u32::from(r), &block(v));
    let mut signer = open_signer(record, fault, idx, oracle(w, cfg));
    let result = signer.advance(&proof);
    let durable = signer
        .store()
        .record
        .clone()
        .expect("the store holds a record");
    (durable, result.map(|_| ()))
}

/// Re-enter after a restart, from the durable decisions and record.
fn reenter(cfg: &Cfg, w: &mut World, ni: usize, stats: &mut Stats) {
    let mut hi = 0u8;
    while hi < cfg.heights && w.nodes[ni].decided[hi as usize] != 0 {
        hi += 1;
    }
    // The commit outran `advance`.
    if hi > 0 {
        let prev = hi - 1;
        let behind = w.nodes[ni]
            .record
            .working_height()
            .is_none_or(|wh| wh <= abs_h(prev));
        if behind {
            let v = w.nodes[ni].decided[prev as usize];
            let rec = w.nodes[ni].record.clone();
            let idx = w.nodes[ni].idx;
            match advance(cfg, w, rec, idx, prev, v, Fault::None) {
                (rec, Ok(())) => w.nodes[ni].record = rec,
                (_, Err(e)) => violate(
                    stats,
                    format!("ENGINE: restart could not advance past h{prev}: {e:?}"),
                ),
            }
        }
    }
    let node = &mut w.nodes[ni];
    node.h = hi;
    node.r = 0;
    node.step = PROPOSE;
    if hi >= cfg.heights {
        return;
    }
    // The round and step of the last signature at this height.
    if let Some(last) = node.record.last.as_ref() {
        if last.position.height == abs_h(hi) {
            node.r = last.position.round as u8;
            node.step = code_of_step(last.position.step);
        }
    }
}

fn deliver(w: &mut World, ni: usize, step: u8, v: u8, vr: u8) {
    let (hi, r, idx) = (w.nodes[ni].h, w.nodes[ni].r, w.nodes[ni].idx);
    match step {
        PROPOSE => {
            w.props.insert((hi, r, v, vr));
        }
        PREVOTE => {
            w.prevotes.insert((hi, r, idx, v));
            w.nodes[ni].step = PREVOTE;
        }
        _ => {
            w.precommits.insert((hi, r, idx, v));
            w.nodes[ni].step = PRECOMMIT;
        }
    }
}

/// Every outcome of one signing action: released, and (within the crash
/// budget) a crash before or after the record is durable.
#[allow(clippy::too_many_arguments)]
fn signing_successors(
    cfg: &Cfg,
    w: &World,
    ni: usize,
    step: u8,
    v: u8,
    vr: u8,
    justification: Option<Justification>,
    stats: &mut Stats,
    out: &mut Vec<World>,
) -> Option<SignerError> {
    let mut faults = vec![Fault::None];
    if w.crashes < cfg.max_crashes {
        faults.push(Fault::CrashBefore);
        faults.push(Fault::CrashAfter);
    }
    for fault in faults {
        match sign(cfg, w, ni, step, v, vr, justification.clone(), fault, stats) {
            Outcome::Released(rec) => {
                let mut w2 = w.clone();
                w2.nodes[ni].record = rec;
                deliver(&mut w2, ni, step, v, vr);
                out.push(w2);
            }
            Outcome::Crashed(rec) => {
                let mut w2 = w.clone();
                w2.nodes[ni].record = rec;
                w2.crashes += 1;
                reenter(cfg, &mut w2, ni, stats);
                out.push(w2);
            }
            Outcome::Refused(e) => return Some(e),
        }
    }
    None
}

fn start_round(w: &mut World, ni: usize, r: u8) {
    w.nodes[ni].r = r;
    w.nodes[ni].step = PROPOSE;
}

fn polka_justification(hi: u8, round: u8, v: u8) -> Justification {
    Justification {
        polka_round: u32::from(round),
        evidence: proof_bytes(b'P', abs_h(hi), u32::from(round), &block(v)),
    }
}

// ---------------------------------------------------------------------------
// Transitions
// ---------------------------------------------------------------------------

/// The successors of `w`: (non-timeout actions, timeouts).
fn successors(cfg: &Cfg, w: &World, stats: &mut Stats) -> (Vec<World>, Vec<World>) {
    let mut normal = Vec::new();
    let mut timeouts = Vec::new();
    for (ni, node) in w.nodes.iter().enumerate() {
        if node.h >= cfg.heights {
            continue;
        }
        let (hi, r, step, idx) = (node.h, node.r, node.step, node.idx);

        // Commit on any certificate at this height.
        for v in certified_values(w, cfg, hi) {
            let proposed = (0..=cfg.max_round)
                .any(|rr| proposals(w, cfg, hi, rr).iter().any(|&(pv, _)| pv == v));
            if !proposed {
                violate(
                    stats,
                    format!("VALID: block {v} certified at h{hi} was never proposed"),
                );
            }
            let mut w2 = w.clone();
            w2.nodes[ni].decided[hi as usize] = v;
            match advance(cfg, &w2, w2.nodes[ni].record.clone(), idx, hi, v, Fault::None) {
                (rec, Ok(())) => {
                    let n2 = &mut w2.nodes[ni];
                    n2.record = rec;
                    n2.h = hi + 1;
                    n2.r = 0;
                    n2.step = PROPOSE;
                    normal.push(w2);
                }
                (_, Err(e)) => violate(
                    stats,
                    format!("ENGINE: validator {idx} could not advance past h{hi} with block {v}: {e:?}"),
                ),
            }
            if w.crashes < cfg.max_crashes {
                // A crash inside the commit batch: nothing is durable.
                let mut w3 = w.clone();
                w3.crashes += 1;
                reenter(cfg, &mut w3, ni, stats);
                normal.push(w3);
                // A crash around `advance`, after the commit is durable.
                for fault in [Fault::CrashBefore, Fault::CrashAfter] {
                    let mut w4 = w.clone();
                    w4.nodes[ni].decided[hi as usize] = v;
                    let rec = w4.nodes[ni].record.clone();
                    if let (rec, Err(SignerError::PersistFailed(_))) =
                        advance(cfg, &w4, rec, idx, hi, v, fault)
                    {
                        w4.nodes[ni].record = rec;
                        w4.crashes += 1;
                        reenter(cfg, &mut w4, ni, stats);
                        normal.push(w4);
                    }
                }
            }
        }

        // Re-release a signed message that was never sent.
        if let Some(last) = node.record.last.as_ref() {
            if last.position.height == abs_h(hi) {
                let lr = last.position.round as u8;
                let ls = code_of_step(last.position.step);
                let lv = code_of_vote(&last.value);
                let lvr = payload_vr(last);
                let sent = match ls {
                    PROPOSE => w.props.contains(&(hi, lr, lv, lvr)),
                    PREVOTE => w.prevotes.contains(&(hi, lr, idx, lv)),
                    _ => w.precommits.contains(&(hi, lr, idx, lv)),
                };
                if !sent {
                    // The engine rebuilds the identical request (its round
                    // is the last signature's, which may be below r).
                    let mut wr = w.clone();
                    wr.nodes[ni].r = lr;
                    let just = if ls == PRECOMMIT && lv != NIL {
                        Some(polka_justification(hi, lr, lv))
                    } else if ls == PREVOTE && lv != NIL {
                        lock_at(node, hi)
                            .filter(|l| l.value != block(lv))
                            .and_then(|l| {
                                (l.round as u8..lr)
                                    .find(|&p| polka(w, cfg, hi, p, lv))
                                    .map(|p| polka_justification(hi, p, lv))
                            })
                    } else {
                        None
                    };
                    match sign(cfg, &wr, ni, ls, lv, lvr, just, Fault::None, stats) {
                        Outcome::Released(rec) => {
                            stats.rereleases += 1;
                            let mut w2 = w.clone();
                            w2.nodes[ni].record = rec;
                            match ls {
                                PROPOSE => {
                                    w2.props.insert((hi, lr, lv, lvr));
                                }
                                PREVOTE => {
                                    w2.prevotes.insert((hi, lr, idx, lv));
                                }
                                _ => {
                                    w2.precommits.insert((hi, lr, idx, lv));
                                }
                            }
                            normal.push(w2);
                        }
                        other => violate(
                            stats,
                            format!(
                                "ENGINE: validator {idx} could not re-release its last message ({ls}): {}",
                                match other {
                                    Outcome::Refused(e) => format!("{e:?}"),
                                    _ => "crash".to_string(),
                                }
                            ),
                        ),
                    }
                }
            }
        }

        // Skip to a higher round with s(n) voters.
        for r2 in (r + 1)..=cfg.max_round {
            if voters_at(w, cfg, hi, r2) >= cfg.s() {
                let mut w2 = w.clone();
                start_round(&mut w2, ni, r2);
                normal.push(w2);
            }
        }

        // Propose.
        if step == PROPOSE
            && proposer(cfg, hi, r) == idx as usize
            && !w.props.iter().any(|&(h, rr, _, _)| h == hi && rr == r)
        {
            let mut candidates: Vec<(u8, u8)> = Vec::new();
            let pols: Vec<(u8, u8)> = (0..r)
                .flat_map(|vr| [VA, VB].map(|v| (v, vr)))
                .filter(|&(v, vr)| polka(w, cfg, hi, vr, v))
                .collect();
            if cfg.liveness {
                // valid_value: the highest polka the proposer has seen
                // (after GST it has seen every message sent).
                match pols.iter().map(|&(_, vr)| vr).max() {
                    Some(top) => candidates.extend(pols.iter().filter(|&&(_, vr)| vr == top)),
                    None => candidates.extend([(VA, NO_POL), (VB, NO_POL)]),
                }
            } else {
                candidates.extend([(VA, NO_POL), (VB, NO_POL)]);
                candidates.extend(pols.iter().copied());
            }
            for (v, vr) in candidates {
                let before = normal.len();
                // A refusal here is expected only after a restart: a second,
                // different proposal at a position already signed.
                if signing_successors(cfg, w, ni, PROPOSE, v, vr, None, stats, &mut normal)
                    .is_some()
                {
                    stats.refused_by_signer += 1;
                }
                if vr != NO_POL && normal.len() > before {
                    stats.pol_proposals += 1;
                }
            }
        }

        // Prevote on the round's proposal.
        if step == PROPOSE {
            let lock = lock_at(node, hi);
            for (v, vr) in proposals(w, cfg, hi, r) {
                let (allowed, just) = if vr == NO_POL {
                    (lock.is_none_or(|l| l.value == block(v)), None)
                } else {
                    if vr >= r || !polka(w, cfg, hi, vr, v) {
                        continue; // no prevote without the proof of lock
                    }
                    (
                        lock.is_none_or(|l| l.round <= u32::from(vr) || l.value == block(v)),
                        Some(polka_justification(hi, vr, v)),
                    )
                };
                let desired = if allowed || cfg.engine_ignores_lock {
                    v
                } else {
                    NIL
                };
                if desired != NIL && lock.is_some_and(|l| l.value != block(v)) {
                    stats.pol_prevotes_against_lock += 1;
                }
                let refused = signing_successors(
                    cfg,
                    w,
                    ni,
                    PREVOTE,
                    desired,
                    NO_POL,
                    if desired == NIL { None } else { just },
                    stats,
                    &mut normal,
                );
                if let Some(e) = refused {
                    stats.refused_by_signer += 1;
                    if cfg.engine_ignores_lock && desired != NIL {
                        // The engine falls back to nil when the signer refuses.
                        signing_successors(
                            cfg,
                            w,
                            ni,
                            PREVOTE,
                            NIL,
                            NO_POL,
                            None,
                            stats,
                            &mut normal,
                        );
                    } else {
                        violate(
                            stats,
                            format!("ENGINE: the signer refused validator {idx}'s prevote for {desired} at (h{hi}, r{r}): {e:?}"),
                        );
                    }
                }
            }
            // Timeout propose.
            if let Some(e) =
                signing_successors(cfg, w, ni, PREVOTE, NIL, NO_POL, None, stats, &mut timeouts)
            {
                violate(
                    stats,
                    format!("ENGINE: the signer refused validator {idx}'s nil prevote at (h{hi}, r{r}): {e:?}"),
                );
            }
        }

        if step == PREVOTE {
            // Precommit a value on its polka (the signer locks, K-1).
            for v in [VA, VB] {
                if polka(w, cfg, hi, r, v) {
                    if let Some(e) = signing_successors(
                        cfg,
                        w,
                        ni,
                        PRECOMMIT,
                        v,
                        NO_POL,
                        Some(polka_justification(hi, r, v)),
                        stats,
                        &mut normal,
                    ) {
                        violate(
                            stats,
                            format!("ENGINE: the signer refused validator {idx}'s precommit for {v} at (h{hi}, r{r}): {e:?}"),
                        );
                    } else if lock_at(node, hi).is_some() {
                        stats.relocks += 1;
                    }
                }
            }
            // Precommit nil on a nil polka.
            if polka(w, cfg, hi, r, NIL) {
                if let Some(e) =
                    signing_successors(cfg, w, ni, PRECOMMIT, NIL, NO_POL, None, stats, &mut normal)
                {
                    violate(stats, format!("ENGINE: nil precommit refused: {e:?}"));
                }
            }
            // Timeout prevote, after q prevotes of the round.
            if prevotes_any(w, cfg, hi, r) >= cfg.q() {
                if let Some(e) = signing_successors(
                    cfg,
                    w,
                    ni,
                    PRECOMMIT,
                    NIL,
                    NO_POL,
                    None,
                    stats,
                    &mut timeouts,
                ) {
                    violate(stats, format!("ENGINE: nil precommit refused: {e:?}"));
                }
            }
        }

        // Timeout precommit, after q precommits of the round.
        if r < cfg.max_round && precommits_any(w, cfg, hi, r) >= cfg.q() {
            let mut w2 = w.clone();
            start_round(&mut w2, ni, r + 1);
            timeouts.push(w2);
        }
    }
    (normal, timeouts)
}

// ---------------------------------------------------------------------------
// Invariants on a state, garbage collection, keys
// ---------------------------------------------------------------------------

fn check_world(cfg: &Cfg, w: &World, stats: &mut Stats) -> bool {
    let mut ok = true;
    for hi in 0..cfg.heights {
        let certs = certified_values(w, cfg, hi);
        if certs.len() > 1 {
            violate(
                stats,
                format!("AGREE: blocks {certs:?} are both certified at h{hi}"),
            );
            ok = false;
        }
        let decided: BTreeSet<u8> = w
            .nodes
            .iter()
            .map(|n| n.decided[hi as usize])
            .filter(|&d| d != 0)
            .collect();
        if decided.len() > 1 {
            violate(
                stats,
                format!("AGREE: correct validators decided {decided:?} at h{hi}"),
            );
            ok = false;
        }
    }
    ok
}

/// Drop the messages of a height every correct validator has left for good.
fn collect(cfg: &Cfg, w: &mut World) {
    for hi in 0..cfg.heights {
        let done = w.nodes.iter().all(|n| {
            n.decided[hi as usize] != 0
                && n.h > hi
                && n.record.working_height().is_some_and(|wh| wh > abs_h(hi))
        });
        if done {
            w.props.retain(|p| p.0 != hi);
            w.prevotes.retain(|p| p.0 != hi);
            w.precommits.retain(|p| p.0 != hi);
        }
    }
}

fn key_bytes(w: &World, swap: bool) -> Vec<u8> {
    let sv = |v: u8| -> u8 {
        if !swap {
            v
        } else {
            match v {
                VA => VB,
                VB => VA,
                x => x,
            }
        }
    };
    let rel = |h: u64| -> u8 { h.saturating_sub(HF - 1) as u8 };
    let mut k = Vec::with_capacity(160);
    for n in &w.nodes {
        k.extend_from_slice(&[n.h, n.r, n.step, sv(n.decided[0]), sv(n.decided[1])]);
        let rec = &n.record;
        k.push(rec.working_height().map_or(255, rel));
        match &rec.certified {
            Some(c) => k.extend_from_slice(&[rel(c.height), sv(code_of_block(&c.block_id))]),
            None => k.extend_from_slice(&[255, 255]),
        }
        match &rec.last {
            Some(l) => k.extend_from_slice(&[
                rel(l.position.height),
                l.position.round as u8,
                code_of_step(l.position.step),
                sv(code_of_vote(&l.value)),
                payload_vr(l),
            ]),
            None => k.extend_from_slice(&[255; 5]),
        }
        match &rec.lock {
            Some(l) => {
                k.extend_from_slice(&[rel(l.height), l.round as u8, sv(code_of_block(&l.value))])
            }
            None => k.extend_from_slice(&[255; 3]),
        }
        k.push(u8::from(rec.halt.is_some()));
    }
    let mut props: Vec<[u8; 4]> = w
        .props
        .iter()
        .map(|&(h, r, v, vr)| [h, r, sv(v), vr])
        .collect();
    props.sort_unstable();
    k.push(props.len() as u8);
    for p in props {
        k.extend_from_slice(&p);
    }
    for set in [&w.prevotes, &w.precommits] {
        let mut votes: Vec<[u8; 4]> = set.iter().map(|&(h, r, s, v)| [h, r, s, sv(v)]).collect();
        votes.sort_unstable();
        k.push(votes.len() as u8);
        for v in votes {
            k.extend_from_slice(&v);
        }
    }
    k
}

fn state_key(cfg: &Cfg, w: &World) -> u128 {
    let plain = key_bytes(w, false);
    let canon = if cfg.symmetry {
        let swapped = key_bytes(w, true);
        if swapped < plain {
            swapped
        } else {
            plain
        }
    } else {
        plain
    };
    let h = blake3::hash(&canon);
    u128::from_le_bytes(h.as_bytes()[..16].try_into().expect("16 bytes"))
}

// ---------------------------------------------------------------------------
// The search
// ---------------------------------------------------------------------------

fn explore(cfg: &Cfg) -> Stats {
    cfg.check();
    let t0 = Instant::now();
    let mut stats = Stats::default();
    let start = initial(cfg);
    // Key -> fewest crashes it was reached with.
    let mut seen: HashMap<u128, u8> = HashMap::new();
    seen.insert(state_key(cfg, &start), 0);
    // Depth-first, which keeps the frontier small; with the fewest-crashes
    // rule a state is re-explored only when reached with fewer crashes.
    let mut stack: Vec<(World, usize)> = vec![(start, 0)];
    let mut stopped = false;
    while let Some((w, depth)) = stack.pop() {
        if stats.states >= cfg.max_states {
            stats.stop_reason = format!("state cap {} reached", cfg.max_states);
            stopped = true;
            break;
        }
        if t0.elapsed() > cfg.time_limit {
            stats.stop_reason = format!("time limit {:?} reached", cfg.time_limit);
            stopped = true;
            break;
        }
        if cfg.stop_at_first && stats.violations > 0 {
            stats.stop_reason = "stopped at the first violation".into();
            stopped = true;
            break;
        }
        stats.states += 1;
        stats.max_depth = stats.max_depth.max(depth);
        if w.crashes > 0 {
            stats.crash_states += 1;
        }
        if w.nodes.iter().any(|n| n.record.lock.is_some()) {
            stats.lock_states += 1;
        }
        let top_round = w.nodes.iter().map(|n| n.r).max().unwrap_or(0);
        stats.max_round_seen = stats.max_round_seen.max(top_round);
        if w.nodes.iter().all(|n| n.h >= cfg.heights) {
            stats.all_decided += 1;
        }
        if stats.states % 1_000_000 == 0 {
            eprintln!(
                "progress {}: {} states, {} on the stack, {} keys, {:?}",
                cfg.name,
                stats.states,
                stack.len(),
                seen.len(),
                t0.elapsed()
            );
        }

        let (normal, timeouts) = successors(cfg, &w, &mut stats);
        let next: Vec<World> = if cfg.liveness {
            if normal.is_empty() {
                timeouts
            } else {
                normal
            }
        } else {
            normal.into_iter().chain(timeouts).collect()
        };
        if next.is_empty() {
            stats.terminal += 1;
            if w.nodes.iter().any(|n| n.h < cfg.heights) {
                stats.terminal_undecided += 1;
                let at_cap = w
                    .nodes
                    .iter()
                    .any(|n| n.h < cfg.heights && n.r == cfg.max_round);
                if at_cap {
                    stats.terminal_at_round_cap += 1;
                }
                if cfg.liveness {
                    let summary: Vec<String> = w
                        .nodes
                        .iter()
                        .map(|n| {
                            format!(
                                "v{}: h{} r{} step {} decided {:?}",
                                n.idx, n.h, n.r, n.step, n.decided
                            )
                        })
                        .collect();
                    violate(
                        &mut stats,
                        format!(
                            "LIVE: a maximal path ends undecided{}: {}",
                            if at_cap { " (at the round cap)" } else { "" },
                            summary.join("; ")
                        ),
                    );
                }
            }
        }
        for mut w2 in next {
            stats.transitions += 1;
            if !check_world(cfg, &w2, &mut stats) {
                continue; // a violating state is reported, not expanded
            }
            collect(cfg, &mut w2);
            let key = state_key(cfg, &w2);
            if seen.get(&key).is_some_and(|&c| c <= w2.crashes) {
                continue;
            }
            seen.insert(key, w2.crashes);
            stack.push((w2, depth + 1));
        }
    }
    stats.complete = !stopped && stack.is_empty();
    if stats.complete {
        stats.stop_reason = "complete".into();
    }
    eprintln!("elapsed {:?}, {} keys", t0.elapsed(), seen.len());
    stats
}

fn summary(cfg: &Cfg, s: &Stats) -> String {
    format!(
        "engine model check {}: {} states, {} transitions, depth {}, {} terminal ({} undecided, {} at the round cap), {} with every height decided, max round {}, {} after a crash, {} with a lock, {} relocks, {} POL proposals, {} prevotes against a lock, {} re-releases, {} signer refusals, {} violations, {}",
        cfg.describe(),
        s.states,
        s.transitions,
        s.max_depth,
        s.terminal,
        s.terminal_undecided,
        s.terminal_at_round_cap,
        s.all_decided,
        s.max_round_seen,
        s.crash_states,
        s.lock_states,
        s.relocks,
        s.pol_proposals,
        s.pol_prevotes_against_lock,
        s.rereleases,
        s.refused_by_signer,
        s.violations,
        if s.complete {
            "COMPLETE".to_string()
        } else {
            format!("INCOMPLETE ({})", s.stop_reason)
        }
    )
}

/// The outcome a run must have.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// Complete with no violation.
    Pass,
    /// A positive control: a violation must be found.
    Violation,
}

fn run(cfg: &Cfg, expect: Expect) -> Stats {
    let s = explore(cfg);
    println!("{}", summary(cfg, &s));
    for v in &s.first_violations {
        println!("  violation: {v}");
    }
    match expect {
        Expect::Pass => {
            if !s.complete {
                println!("INCOMPLETE: not a pass ({})", s.stop_reason);
                assert!(
                    s.violations == 0,
                    "violations before stopping: {:#?}",
                    s.first_violations
                );
                std::process::exit(3);
            }
            assert!(s.violations == 0, "violations: {:#?}", s.first_violations);
        }
        Expect::Violation => {
            if s.violations > 0 {
                println!(
                    "positive control FOUND a violation, as required: {}",
                    s.first_violations[0]
                );
            } else if s.complete {
                panic!("positive control found NO violation: the check would be vacuous");
            } else {
                println!(
                    "INCOMPLETE: the positive control stopped before finding a violation ({})",
                    s.stop_reason
                );
                std::process::exit(3);
            }
        }
    }
    s
}

// ---------------------------------------------------------------------------
// Tests: smoke bounds (unignored) and the full bounds (ignored; release, CI)
// ---------------------------------------------------------------------------

fn smoke(name: &str, n: usize, byz: &[usize]) -> Cfg {
    let mut c = Cfg::base(name, n, byz);
    c.heights = 1;
    c.max_round = 1;
    c.max_crashes = 0;
    c.max_states = 5_000_000;
    c.time_limit = Duration::from_secs(600);
    c
}

#[test]
fn smoke_n2_safety_holds() {
    let s = run(&smoke("smoke-n2-safety", 2, &[]), Expect::Pass);
    assert!(s.all_decided > 0, "some path decides");
    assert!(s.lock_states > 0, "some path locks");
    assert!(s.max_round_seen >= 1, "round 1 is reached");
}

#[test]
fn smoke_n2_liveness_holds() {
    let mut c = smoke("smoke-n2-liveness", 2, &[]);
    c.liveness = true;
    let s = run(&c, Expect::Pass);
    assert!(s.terminal > 0 && s.terminal_undecided == 0);
}

#[test]
fn smoke_control_skip_k2_is_found_at_n2() {
    let mut c = smoke("smoke-control-skip-k2-n2", 2, &[]);
    c.engine_ignores_lock = true;
    c.signer_skips_k2 = true;
    c.stop_at_first = true;
    let s = run(&c, Expect::Violation);
    assert!(s.violations > 0);
}

#[test]
fn smoke_real_signer_holds_under_an_engine_that_ignores_its_lock() {
    let mut c = smoke("smoke-safety-root-n2", 2, &[]);
    c.engine_ignores_lock = true;
    let s = run(&c, Expect::Pass);
    assert!(
        s.refused_by_signer > 0,
        "the signer refused at least one unsafe prevote"
    );
}

#[test]
fn smoke_control_f_plus_one_is_found_at_n4() {
    let mut c = smoke("smoke-control-f+1-n4", 4, &[2, 3]);
    c.max_round = 0;
    c.stop_at_first = true;
    let s = run(&c, Expect::Violation);
    assert!(s.violations > 0);
}

/// The full bounds, one test per check. Release build; run with
/// `cargo test --release -p sumchain-finality-foundations --test engine_model_check -- --ignored --exact <name> --nocapture`,
/// or through the verification workflow.
fn bounded(name: &str, n: usize, byz: &[usize]) -> Cfg {
    let mut c = Cfg::base(name, n, byz);
    // The runner's limits: `SUMCHAIN_EMC_MAX_STATES`, `SUMCHAIN_EMC_TIME_LIMIT_S`.
    if let Ok(v) = std::env::var("SUMCHAIN_EMC_MAX_STATES") {
        c.max_states = v.parse().expect("SUMCHAIN_EMC_MAX_STATES");
    }
    if let Ok(v) = std::env::var("SUMCHAIN_EMC_TIME_LIMIT_S") {
        c.time_limit = Duration::from_secs(v.parse().expect("SUMCHAIN_EMC_TIME_LIMIT_S"));
    }
    c
}

#[test]
#[ignore]
fn bounded_safety_n4_f1() {
    let s = run(&bounded("bounded-safety-n4-f1", 4, &[3]), Expect::Pass);
    assert!(s.all_decided > 0 && s.lock_states > 0 && s.crash_states > 0);
    assert!(s.max_round_seen == 3, "the round bound is reached");
    assert!(s.pol_proposals > 0 && s.rereleases > 0);
}

#[test]
#[ignore]
fn bounded_safety_n2_f0() {
    let s = run(&bounded("bounded-safety-n2-f0", 2, &[]), Expect::Pass);
    assert!(s.all_decided > 0 && s.lock_states > 0 && s.crash_states > 0);
    assert!(s.max_round_seen == 3);
}

#[test]
#[ignore]
fn bounded_liveness_n4_f1_silent() {
    let mut c = bounded("bounded-liveness-n4-f1-silent", 4, &[3]);
    c.liveness = true;
    c.byz_all = false;
    let s = run(&c, Expect::Pass);
    assert!(s.terminal > 0 && s.terminal_undecided == 0);
}

#[test]
#[ignore]
fn bounded_liveness_n4_f1_equivocating() {
    let mut c = bounded("bounded-liveness-n4-f1-all", 4, &[3]);
    c.liveness = true;
    let s = run(&c, Expect::Pass);
    assert!(s.terminal > 0 && s.terminal_undecided == 0);
}

#[test]
#[ignore]
fn bounded_liveness_n2_f0() {
    let mut c = bounded("bounded-liveness-n2-f0", 2, &[]);
    c.liveness = true;
    let s = run(&c, Expect::Pass);
    assert!(s.terminal > 0 && s.terminal_undecided == 0);
}

#[test]
#[ignore]
fn bounded_control_f_plus_one_n4() {
    let mut c = bounded("bounded-control-f+1-n4", 4, &[2, 3]);
    c.stop_at_first = true;
    run(&c, Expect::Violation);
}

#[test]
#[ignore]
fn bounded_control_skip_k2_n4() {
    let mut c = bounded("bounded-control-skip-k2-n4", 4, &[3]);
    c.engine_ignores_lock = true;
    c.signer_skips_k2 = true;
    c.stop_at_first = true;
    run(&c, Expect::Violation);
}

#[test]
#[ignore]
fn bounded_control_skip_k2_n2() {
    let mut c = bounded("bounded-control-skip-k2-n2", 2, &[]);
    c.engine_ignores_lock = true;
    c.signer_skips_k2 = true;
    c.stop_at_first = true;
    run(&c, Expect::Violation);
}

#[test]
#[ignore]
fn bounded_real_signer_under_lock_ignoring_engine_n4() {
    let mut c = bounded("bounded-safety-root-n4", 4, &[3]);
    c.engine_ignores_lock = true;
    let s = run(&c, Expect::Pass);
    assert!(s.refused_by_signer > 0);
}

/// DIAGNOSTIC: every bound from `SUMCHAIN_EMC_*` ([`Cfg::from_env`]);
/// `SUMCHAIN_EMC_EXPECT=violation` for a positive control.
#[test]
#[ignore]
fn engine_model_check_from_env() {
    let c = Cfg::from_env();
    let expect = match std::env::var("SUMCHAIN_EMC_EXPECT").as_deref() {
        Ok("violation") => Expect::Violation,
        _ => Expect::Pass,
    };
    run(&c, expect);
}
