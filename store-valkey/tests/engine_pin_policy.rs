// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Holds the engine pin to the fleet's tag plus one locked commit, and the documentation to that model.

/// The tag the SDK row follows; `Cargo.lock` holds the commit it resolved to.
const TAG: &str = "engine-green";

fn read(rel: &str) -> String {
    let path = format!("{}/../{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn is_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[test]
fn the_engine_pin_is_documented_as_a_tag_with_the_commit_in_the_lock() {
    let manifest = read("Cargo.toml");
    let row = manifest
        .lines()
        .find(|l| l.starts_with("busbar-plugin-sdk = "))
        .expect("the root SDK row");
    assert!(row.contains(&format!("tag = \"{TAG}\"")), "{row}");
    assert!(!row.contains("rev =") && !row.contains("branch ="), "{row}");

    let lock = read("Cargo.lock");
    let commits: std::collections::BTreeSet<&str> = lock
        .lines()
        .filter(|l| l.starts_with("source = ") && l.contains("/GetBusbar/busbar.git?"))
        .map(|l| {
            let (from, commit) = l.trim_end_matches('"').split_once('#').expect("a commit");
            assert!(from.ends_with(&format!("?tag={TAG}")), "{l}");
            assert!(is_commit(commit), "{l}");
            commit
        })
        .collect();
    assert_eq!(commits.len(), 1, "one engine commit: {commits:?}");

    // CI rewrites the file to the commit it resolved the tag to.
    let pin = read(".busbar-ref");
    assert!(pin.trim() == TAG || is_commit(pin.trim()), "{pin}");

    let contributing = read("CONTRIBUTING.md");
    assert!(
        !contributing.contains("commit in `.busbar-ref`"),
        "CONTRIBUTING.md calls the tag in `.busbar-ref` a commit"
    );
    assert!(
        contributing.contains("`Cargo.lock` records the commit"),
        "CONTRIBUTING.md does not say where the exact commit is pinned"
    );
}

#[test]
fn the_readme_leaves_the_commit_to_the_lock() {
    let readme = read("README.md");
    assert!(readme.contains("commit recorded in `Cargo.lock`"));
    let named = readme
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find(|word| is_commit(word));
    assert_eq!(
        named, None,
        "a commit in the README goes stale at the next lock refresh"
    );
}
