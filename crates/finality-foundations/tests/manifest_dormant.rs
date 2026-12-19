//! The manifest module (`ConsensusUpgradeManifestV1`, the specification
//! frozen 2026-12-19) stays DORMANT: nothing outside this crate names it, and
//! inside this crate no other module calls it.
//!
//! `tests/dormant.rs` already limits the node's reviewed signer adapters to
//! the signer modules. This test adds the manifest-specific invariants, so a
//! future wiring change has to edit it deliberately:
//!
//! * no source file of any other crate names `finality_foundations::manifest`
//!   or the manifest verifier;
//! * no other module of this crate calls into `manifest` (doc comments may
//!   link to it);
//! * the node's permitted uses in `tests/dormant.rs` do not include it.

use std::path::{Path, PathBuf};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn crate_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Lines that are code, not comments.
fn code_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|line| {
        let t = line.trim_start();
        !(t.starts_with("//") || t.starts_with("/*") || t.starts_with('*'))
    })
}

#[test]
fn no_other_crate_names_the_manifest_module() {
    let needles = [
        "finality_foundations::manifest",
        "ManifestVerifierV1",
        "GenesisConfiguredSet",
        "decode_and_authenticate",
    ];
    let mut files = Vec::new();
    for entry in std::fs::read_dir(repo().join("crates")).unwrap() {
        let dir = entry.unwrap().path();
        if dir.is_dir() && dir.file_name().is_some_and(|n| n != "finality-foundations") {
            rust_files(&dir, &mut files);
        }
    }
    assert!(files.len() > 100, "scanned {} files", files.len());
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        for needle in needles {
            assert!(
                !text.contains(needle),
                "{} names {needle}: the manifest module is dormant",
                path.display()
            );
        }
    }
}

#[test]
fn no_other_module_of_this_crate_calls_the_manifest_module() {
    let mut files = Vec::new();
    rust_files(&crate_dir().join("src"), &mut files);
    for path in files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name == "manifest.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for line in code_lines(&text) {
            assert!(
                !line.contains("manifest::"),
                "{name} calls into the manifest module: {line}"
            );
        }
    }
}

/// The whole `PERMITTED_USES` table of `tests/dormant.rs`, from its
/// declaration to the `];` that closes it: it may span many lines (one entry
/// per adapter file).
fn permitted_uses_table(guard: &str) -> Vec<&str> {
    let mut table = Vec::new();
    for line in guard
        .lines()
        .skip_while(|line| !line.starts_with("const PERMITTED_USES"))
    {
        table.push(line);
        if line.trim_end().ends_with("];") {
            return table;
        }
    }
    panic!("tests/dormant.rs: PERMITTED_USES is not closed by `];`");
}

#[test]
fn the_node_adapters_may_not_use_the_manifest_module() {
    let guard = std::fs::read_to_string(crate_dir().join("tests/dormant.rs")).unwrap();
    let table = permitted_uses_table(&guard);
    // The table read is the real one: it names the signer adapters' modules.
    assert!(
        table.iter().any(|line| line.contains("\"signer\"")),
        "tests/dormant.rs PERMITTED_USES was not found or not parsed: {table:?}"
    );
    for line in &table {
        assert!(
            !line.contains("manifest"),
            "the node's permitted uses include the manifest module: {line}"
        );
    }
}
