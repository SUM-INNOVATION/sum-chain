//! The certified-commit seam (#270) is DORMANT: no crate outside
//! `sumchain-storage` may use it until the certificate encoding and the
//! storage layout are ratified and an activation is authorized. (The commit
//! rule itself, G2-a, was ratified on 2026-10-16.) Wiring it in must be a
//! deliberate change that deletes this test.
//!
//! One reviewed exception (D1, adopted 2026-11-29): the node's production
//! certificate verifier implements the seam's `CertificateVerifier`, and its
//! unit tests exercise it against a `CertifiedStore`. The exception is the
//! minimum those two files need, and the seam stays dormant:
//!
//! * Each file reaches the seam through one `use sumchain_storage::certified`
//!   line that imports exactly the items listed for it, and it uses every one
//!   of them: no other path, re-export or rename of the seam module or its
//!   items. The verifier imports only the trait and its refusal type: it
//!   can implement the trait, but it cannot build a store, commit, or name a
//!   layout.
//! * The unit tests are compiled only as the verifier's `#[cfg(test)]`
//!   module, and no other file compiles them, so no production build contains
//!   a store outside storage.
//! * No node path builds the verifier: `crates/finality-foundations/tests/
//!   dormant.rs` enforces it, and any other file that names
//!   `ProductionCertificateVerifier` fails here too, as a use of
//!   `CertificateVerifier`.
//!
//! Any other file, name, import or inclusion still fails here. The scan takes
//! the `crates/` directory as an argument; the `the_scan_*` tests run it over
//! synthetic trees and show that it still refuses forbidden production wiring.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The names through which code reaches the seam.
const SEAM_NAMES: &[&str] = &[
    "certified::",
    "CertifiedStore",
    "CertificateVerifier",
    "CertifiedLayout",
];
/// The one way a permitted file may reach the seam: a `use` line.
const SEAM_IMPORT: &str = "use sumchain_storage::certified::";
/// The dormant D1 verifier (paths relative to `crates/`).
const VERIFIER: &str = "node/src/finality_verifier.rs";
/// Its unit tests.
const VERIFIER_TESTS: &str = "node/tests/unit/finality_verifier_tests.rs";
/// How the verifier compiles its unit tests: as its test-only module.
const VERIFIER_TEST_MODULE: [&str; 3] = [
    "#[cfg(test)]",
    "#[path = \"../tests/unit/finality_verifier_tests.rs\"]",
    "mod tests;",
];
/// The files outside storage that may use the seam, and the seam items each
/// imports: exactly these, and each one used.
const PERMITTED: &[(&str, &[&str])] = &[
    (VERIFIER, &["CertificateRefusal", "CertificateVerifier"]),
    (
        VERIFIER_TESTS,
        &[
            "CertificateRefusal",
            "CertificateVerifier",
            "CertifiedError",
            "CertifiedStore",
            "FinalizedPointer",
            "Recovery",
        ],
    ),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The lines of `src` that are code: trimmed, not blank, not comments.
fn code(src: &str) -> impl Iterator<Item = &str> {
    src.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
}

/// How often `word` occurs in the code of `src` as a whole identifier.
fn uses_of(src: &str, word: &str) -> usize {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    code(src)
        .map(|l| {
            l.match_indices(word)
                .filter(|(i, _)| {
                    !l[..*i].chars().next_back().is_some_and(ident)
                        && !l[i + word.len()..].chars().next().is_some_and(ident)
                })
                .count()
        })
        .sum()
}

/// The items a permitted file imports from the seam, sorted, or why its use
/// of the seam is not one `use sumchain_storage::certified::..;` line of
/// plain names.
fn seam_imports(src: &str) -> Result<Vec<String>, String> {
    let paths = src.matches("certified::").count();
    if paths != 1 {
        return Err(format!(
            "names `certified::` {paths} times, not once in its import"
        ));
    }
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let renamed = src.match_indices("certified").any(|(i, w)| {
        let after = &src[i + w.len()..];
        !src[..i].chars().next_back().is_some_and(ident)
            && after.starts_with(char::is_whitespace)
            && after
                .trim_start()
                .strip_prefix("as")
                .is_some_and(|r| !r.starts_with(ident))
    });
    if renamed {
        return Err("renames the seam module (`certified as`)".to_string());
    }
    let at = src
        .find(SEAM_IMPORT)
        .filter(|&at| {
            src[..at]
                .rsplit('\n')
                .next()
                .is_some_and(|l| l.trim().is_empty())
        })
        .ok_or_else(|| "reaches the seam other than by a `use` line".to_string())?;
    let rest = &src[at + SEAM_IMPORT.len()..];
    let list = rest[..rest.find(';').unwrap_or(rest.len())].trim();
    let list = list
        .strip_prefix('{')
        .and_then(|l| l.strip_suffix('}'))
        .unwrap_or(list);
    let mut items = Vec::new();
    for item in list.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        if !item.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return Err(format!("imports `{item}` from the seam, not a plain name"));
        }
        items.push(item.to_string());
    }
    items.sort();
    Ok(items)
}

/// Every use of the seam under `crates` (a `crates/` directory) that this
/// guard refuses, sorted, and the number of source files scanned. Storage,
/// which owns the seam, is not scanned.
fn refused_uses(crates: &Path) -> (Vec<String>, usize) {
    let mut hits = Vec::new();
    for (rel, _) in PERMITTED {
        if !crates.join(rel).is_file() {
            hits.push(format!("{rel} is permitted but missing"));
        }
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(crates).unwrap() {
        let dir = entry.unwrap().path();
        if dir.file_name().is_some_and(|n| n == "storage") {
            continue;
        }
        for sub in ["src", "tests", "benches", "examples"] {
            let d = dir.join(sub);
            if d.is_dir() {
                rust_files(&d, &mut files);
            }
        }
    }
    for f in &files {
        let src = std::fs::read_to_string(f).unwrap();
        let rel = f
            .strip_prefix(crates)
            .ok()
            .and_then(|p| p.to_str())
            .unwrap_or_default()
            .replace('\\', "/");
        match PERMITTED.iter().find(|(p, _)| *p == rel) {
            None => {
                for name in SEAM_NAMES {
                    if src.contains(name) {
                        hits.push(format!("{rel} uses {name}"));
                    }
                }
            }
            Some((_, items)) => {
                let mut want: Vec<&str> = items.to_vec();
                want.sort_unstable();
                match seam_imports(&src) {
                    Ok(got) if got == want => {}
                    Ok(got) => hits.push(format!(
                        "{rel} imports {got:?} from the seam, not exactly {want:?}"
                    )),
                    Err(why) => hits.push(format!("{rel} {why}")),
                }
                for name in SEAM_NAMES.iter().filter(|n| **n != "certified::") {
                    if src.contains(name) && !items.contains(name) {
                        hits.push(format!("{rel} uses {name}"));
                    }
                }
                for item in *items {
                    if uses_of(&src, item) < 2 {
                        hits.push(format!("{rel} imports {item} without using it"));
                    }
                }
            }
        }
        if rel != VERIFIER
            && code(&src).any(|l| {
                l.contains("finality_verifier_tests")
                    && (l.contains("#[path") || l.contains("include!"))
            })
        {
            hits.push(format!("{rel} compiles the verifier's unit tests"));
        }
    }
    if let Ok(src) = std::fs::read_to_string(crates.join(VERIFIER)) {
        let lines: Vec<&str> = code(&src).collect();
        let named: Vec<usize> = (0..lines.len())
            .filter(|&i| lines[i].contains("finality_verifier_tests"))
            .collect();
        let gated = matches!(named.as_slice(), [i] if *i > 0
            && lines[i - 1..].starts_with(&VERIFIER_TEST_MODULE));
        if !gated {
            hits.push(format!(
                "{VERIFIER} compiles its unit tests other than as its #[cfg(test)] module"
            ));
        }
    }
    hits.sort();
    (hits, files.len())
}

#[test]
fn no_crate_outside_storage_uses_the_certified_seam() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let (hits, scanned) = refused_uses(&crates);
    assert!(
        scanned > 100,
        "the scan found too few sources to mean anything"
    );
    assert!(
        hits.is_empty(),
        "the dormant certified seam is referenced outside storage:\n{}",
        hits.join("\n")
    );
}

/// The seam adds no column family: what it writes goes where an injected
/// layout says, into families that already exist.
#[test]
fn the_seam_declares_no_column_family_or_key() {
    let src =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/certified.rs")).unwrap();
    assert!(
        !src.contains("pub const"),
        "the seam must not define keys, families or encodings"
    );
    let db = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/db.rs")).unwrap();
    let finality_families: Vec<&str> = db
        .lines()
        .map(str::trim)
        .filter(|l| {
            l.starts_with("pub const") && (l.contains("CERTIFICATE") || l.contains("FINALITY"))
        })
        .collect();
    assert!(
        finality_families.is_empty(),
        "no certificate or finality column family may be added by this seam: {finality_families:?}"
    );
}

// ── positive controls: the scan over synthetic trees ────────────────────────

/// The verifier as the guard accepts it: it implements the trait, nothing more.
const ACCEPTED_VERIFIER: &str = r#"use sumchain_storage::certified::{CertificateRefusal, CertificateVerifier};

pub struct ProductionCertificateVerifier;

impl CertificateVerifier for ProductionCertificateVerifier {
    fn verify(&self) -> Result<(), CertificateRefusal> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/unit/finality_verifier_tests.rs"]
mod tests;
"#;

/// Its unit tests as the guard accepts them.
const ACCEPTED_VERIFIER_TESTS: &str = r#"use sumchain_storage::certified::{
    CertificateRefusal, CertificateVerifier, CertifiedError, CertifiedStore, FinalizedPointer,
    Recovery,
};

use super::ProductionCertificateVerifier;

struct Seam<'a>(&'a ProductionCertificateVerifier);

impl CertificateVerifier for Seam<'_> {
    fn verify(&self) -> Result<(), CertificateRefusal> {
        self.0.verify()
    }
}

fn commit(store: CertifiedStore) -> Result<FinalizedPointer, CertifiedError> {
    store.commit()
}

fn recover(store: CertifiedStore) -> Recovery {
    store.recover()
}
"#;

/// A `crates/` tree the scan accepts: the permitted files, node production
/// code that runs the start-up audit (not the seam), and storage, which owns
/// the seam.
fn accepted_tree() -> BTreeMap<String, String> {
    [
        (VERIFIER, ACCEPTED_VERIFIER),
        (VERIFIER_TESTS, ACCEPTED_VERIFIER_TESTS),
        (
            "node/src/main.rs",
            "mod finality_verifier;\nmod node;\n\nfn main() {}\n",
        ),
        (
            "node/src/node.rs",
            "pub fn start(db: &Database) {\n    sumchain_storage::certified_guard::audit_at_start(db).unwrap();\n}\n",
        ),
        (
            "storage/src/certified.rs",
            "pub struct CertifiedStore;\npub trait CertificateVerifier {}\npub trait CertifiedLayout {}\n",
        ),
    ]
    .into_iter()
    .map(|(p, s)| (p.to_string(), s.to_string()))
    .collect()
}

/// In `tree`, `from` (exactly once in `file`) becomes `to`.
fn edit(tree: &mut BTreeMap<String, String>, file: &str, from: &str, to: &str) {
    let src = tree.get_mut(file).expect("the file is in the tree");
    assert_eq!(src.matches(from).count(), 1, "{from:?} once in {file}");
    *src = src.replacen(from, to, 1);
}

/// What the scan refuses in the accepted tree after `change`.
fn refused_after(change: impl FnOnce(&mut BTreeMap<String, String>)) -> Vec<String> {
    let mut tree = accepted_tree();
    change(&mut tree);
    let dir = tempfile::tempdir().unwrap();
    for (rel, src) in &tree {
        let path = dir.path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, src).unwrap();
    }
    refused_uses(dir.path()).0
}

#[test]
fn the_scan_accepts_the_permitted_files_with_exactly_their_items() {
    assert_eq!(refused_after(|_| {}), Vec::<String>::new());
}

/// Forbidden production wiring: the seam, or the verifier, on a node path or
/// in another crate.
#[test]
fn the_scan_refuses_the_seam_and_the_verifier_outside_the_permitted_files() {
    // The node commits through the seam.
    let hits = refused_after(|t| {
        edit(
            t,
            "node/src/node.rs",
            "    sumchain_storage::certified_guard::audit_at_start(db).unwrap();\n",
            "    let store = sumchain_storage::certified::CertifiedStore::new(db, layout, verifier);\n",
        )
    });
    assert_eq!(
        hits,
        [
            "node/src/node.rs uses CertifiedStore",
            "node/src/node.rs uses certified::"
        ]
    );
    // The node builds the D1 verifier.
    let hits = refused_after(|t| {
        edit(
            t,
            "node/src/node.rs",
            "pub fn start(db: &Database) {\n",
            "pub fn start(db: &Database) {\n    let v = crate::finality_verifier::ProductionCertificateVerifier::for_genesis(&genesis);\n",
        )
    });
    assert_eq!(hits, ["node/src/node.rs uses CertificateVerifier"]);
    // Another crate implements a verifier, or names a layout, in production
    // code or in its tests.
    let hits = refused_after(|t| {
        t.insert(
            "consensus/src/reorg.rs".into(),
            "impl sumchain_storage::certified::CertificateVerifier for V {}\n".into(),
        );
        t.insert(
            "rpc/tests/finality.rs".into(),
            "use sumchain_storage::certified::CertifiedLayout;\n".into(),
        );
    });
    assert_eq!(
        hits,
        [
            "consensus/src/reorg.rs uses CertificateVerifier",
            "consensus/src/reorg.rs uses certified::",
            "rpc/tests/finality.rs uses CertifiedLayout",
            "rpc/tests/finality.rs uses certified::",
        ]
    );
}

/// A permitted file gets no more than its items, only through its import.
#[test]
fn the_scan_refuses_any_other_seam_name_item_or_path_in_a_permitted_file() {
    // The verifier names a layout.
    let hits = refused_after(|t| {
        edit(
            t,
            VERIFIER,
            "{CertificateRefusal, CertificateVerifier}",
            "{CertificateRefusal, CertificateVerifier, CertifiedLayout}",
        )
    });
    assert_eq!(
        hits,
        [
            "node/src/finality_verifier.rs imports [\"CertificateRefusal\", \"CertificateVerifier\", \"CertifiedLayout\"] from the seam, not exactly [\"CertificateRefusal\", \"CertificateVerifier\"]",
            "node/src/finality_verifier.rs uses CertifiedLayout",
        ]
    );
    // The verifier imports a store.
    let hits = refused_after(|t| {
        edit(
            t,
            VERIFIER,
            "{CertificateRefusal, CertificateVerifier}",
            "{CertificateRefusal, CertificateVerifier, CertifiedStore}",
        )
    });
    assert_eq!(
        hits,
        [
            "node/src/finality_verifier.rs imports [\"CertificateRefusal\", \"CertificateVerifier\", \"CertifiedStore\"] from the seam, not exactly [\"CertificateRefusal\", \"CertificateVerifier\"]",
            "node/src/finality_verifier.rs uses CertifiedStore",
        ]
    );
    // The verifier imports another seam item, one that is not a seam name.
    let hits = refused_after(|t| {
        edit(
            t,
            VERIFIER,
            "{CertificateRefusal, CertificateVerifier}",
            "{CertificateRefusal, CertificateVerifier, CommitStep}",
        )
    });
    assert_eq!(
        hits,
        ["node/src/finality_verifier.rs imports [\"CertificateRefusal\", \"CertificateVerifier\", \"CommitStep\"] from the seam, not exactly [\"CertificateRefusal\", \"CertificateVerifier\"]"]
    );
    // The verifier reaches the seam by a second path.
    let hits = refused_after(|t| {
        edit(
            t,
            VERIFIER,
            "        Ok(())\n",
            "        let _ = sumchain_storage::certified::Recovery::NeverCertified;\n        Ok(())\n",
        )
    });
    assert_eq!(
        hits,
        ["node/src/finality_verifier.rs names `certified::` 2 times, not once in its import"]
    );
    // The verifier re-exports the seam.
    let hits = refused_after(|t| {
        edit(
            t,
            VERIFIER,
            "use sumchain_storage::certified::",
            "pub use sumchain_storage::certified::",
        )
    });
    assert_eq!(
        hits,
        ["node/src/finality_verifier.rs reaches the seam other than by a `use` line"]
    );
    // The verifier renames the seam module to reach its other items.
    let hits = refused_after(|t| {
        edit(
            t,
            VERIFIER,
            "{CertificateRefusal, CertificateVerifier};\n",
            "{CertificateRefusal, CertificateVerifier};\nuse sumchain_storage::certified as seam;\n\ntype Step = seam::CommitStep;\n",
        )
    });
    assert_eq!(
        hits,
        ["node/src/finality_verifier.rs renames the seam module (`certified as`)"]
    );
    // The verifier renames an item on import.
    let hits = refused_after(|t| {
        edit(
            t,
            VERIFIER,
            "{CertificateRefusal, CertificateVerifier}",
            "{CertificateRefusal, CertificateVerifier as Seam}",
        )
    });
    assert_eq!(
        hits,
        ["node/src/finality_verifier.rs imports `CertificateVerifier as Seam` from the seam, not a plain name"]
    );
    // The unit tests keep an item they no longer use: the permission is stale.
    let hits = refused_after(|t| {
        edit(
            t,
            VERIFIER_TESTS,
            "\nfn recover(store: CertifiedStore) -> Recovery {\n    store.recover()\n}\n",
            "",
        )
    });
    assert_eq!(
        hits,
        ["node/tests/unit/finality_verifier_tests.rs imports Recovery without using it"]
    );
}

/// The unit tests, which build a store, compile only under `cfg(test)`.
#[test]
fn the_scan_refuses_the_unit_tests_outside_their_test_module() {
    let hits = refused_after(|t| edit(t, VERIFIER, "#[cfg(test)]\n", ""));
    assert_eq!(
        hits,
        ["node/src/finality_verifier.rs compiles its unit tests other than as its #[cfg(test)] module"]
    );
    let hits = refused_after(|t| {
        edit(
            t,
            "node/src/main.rs",
            "mod node;\n",
            "mod node;\n#[path = \"../tests/unit/finality_verifier_tests.rs\"]\nmod verifier_tests;\n",
        )
    });
    assert_eq!(
        hits,
        ["node/src/main.rs compiles the verifier's unit tests"]
    );
}

/// A permission for a file that no longer exists is reported, not kept.
#[test]
fn the_scan_reports_a_missing_permitted_file() {
    let hits = refused_after(|t| {
        t.remove(VERIFIER_TESTS);
    });
    assert_eq!(
        hits,
        ["node/tests/unit/finality_verifier_tests.rs is permitted but missing"]
    );
}
