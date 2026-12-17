// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const BANNED_CRYPTO: &[&str] = &[
    "rustls",
    "rustls-webpki",
    "tokio-rustls",
    "hyper-rustls",
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "aws-lc-fips-sys",
    "openssl",
    "openssl-sys",
    "native-tls",
    "boring",
    "boring-sys",
    "libsodium-sys",
    "sodiumoxide",
    "sha1",
    "sha2",
    "sha3",
    "md-5",
    "md5",
    "hmac",
    "aes",
    "aes-gcm",
    "chacha20",
    "chacha20poly1305",
    "cipher",
    "digest",
    "hkdf",
    "pbkdf2",
    "p256",
    "p384",
    "p521",
    "rsa",
    "ed25519",
    "ed25519-dalek",
    "curve25519-dalek",
    "x25519-dalek",
    "blake2",
    "blake3",
    "aead",
    "rcgen",
    "x509-parser",
    "str0m-aws-lc-rs",
    "str0m-rust-crypto",
    "str0m-openssl",
    "str0m-apple-crypto",
    "str0m-wincrypto",
];

fn is_banned(name: &str) -> bool {
    BANNED_CRYPTO.contains(&name)
}

fn is_banned_ident(ident: &str) -> bool {
    BANNED_CRYPTO.iter().any(|crate_name| {
        crate_name.len() == ident.len()
            && crate_name
                .bytes()
                .zip(ident.bytes())
                .all(|(a, b)| (a == b'-' && b == b'_') || a == b)
    })
}

fn find_lockfile(start: &Path) -> Option<PathBuf> {
    let mut dir = Some(start);
    while let Some(cur) = dir {
        let candidate = cur.join("Cargo.lock");
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = cur.parent();
    }
    None
}

fn parse_direct_deps(manifest: &str, include_dev: bool) -> Vec<String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Other,
        Normal,
        Dev,
    }

    let mut section = Section::Other;
    // Alias (the manifest's key) -> package name; a `package =` override replaces the alias.
    let mut deps: BTreeMap<String, String> = BTreeMap::new();
    // Inside a `[dependencies.<alias>]` table: that alias, whose `package =` line renames it.
    let mut table: Option<String> = None;
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line[1..line.len() - 1].trim();
            table = None;
            section = if header == "dependencies"
                || header == "build-dependencies"
                || header.ends_with(".dependencies")
                || header.ends_with(".build-dependencies")
            {
                Section::Normal
            } else if header == "dev-dependencies" || header.ends_with(".dev-dependencies") {
                Section::Dev
            } else if let Some((alias, dev)) = dependency_table(header) {
                if !dev || include_dev {
                    deps.entry(alias.clone()).or_insert_with(|| alias.clone());
                    table = Some(alias);
                }
                Section::Other
            } else {
                Section::Other
            };
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        if let Some(alias) = &table {
            if lhs.trim().trim_matches('"') == "package" {
                if let Some(pkg) = quoted(rhs) {
                    deps.insert(alias.clone(), pkg);
                }
            }
            continue;
        }
        let active = match section {
            Section::Normal => true,
            Section::Dev => include_dev,
            Section::Other => false,
        };
        if !active {
            continue;
        }
        // A dotted key (`ring.workspace = true`, `ring.package = "x"`) names its dependency before the dot.
        let mut parts = lhs.split('.').map(|p| p.trim().trim_matches('"'));
        let key = parts.next().unwrap_or("");
        if key.is_empty() {
            continue;
        }
        let pkg = match parts.next() {
            Some("package") => quoted(rhs),
            Some(_) => None,
            None => extract_quoted_field(rhs, "package"),
        };
        match pkg {
            Some(pkg) => {
                deps.insert(key.to_owned(), pkg);
            }
            None => {
                deps.entry(key.to_owned()).or_insert_with(|| key.to_owned());
            }
        }
    }
    deps.into_values()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// `dependencies.<alias>` (also build-, dev- and `target.<cfg>.` forms): the alias, and whether it is dev-only.
fn dependency_table(header: &str) -> Option<(String, bool)> {
    for (kind, dev) in [
        ("dependencies", false),
        ("build-dependencies", false),
        ("dev-dependencies", true),
    ] {
        let alias = header
            .strip_prefix(kind)
            .and_then(|rest| rest.strip_prefix('.'))
            .or_else(|| {
                header
                    .rsplit_once(&format!(".{kind}."))
                    .map(|(_, rest)| rest)
            });
        if let Some(alias) = alias {
            let alias = alias.trim().trim_matches('"');
            if !alias.is_empty() && !alias.contains('.') {
                return Some((alias.to_owned(), dev));
            }
        }
    }
    None
}

/// The first `"..."` string of a TOML value.
fn quoted(rhs: &str) -> Option<String> {
    let inner = rhs.trim().strip_prefix('"')?;
    inner.find('"').map(|end| inner[..end].to_owned())
}

fn extract_quoted_field(rhs: &str, field: &str) -> Option<String> {
    let mut rest = rhs;
    while let Some(pos) = rest.find(field) {
        let after = rest[pos + field.len()..].trim_start();
        if let Some(after_eq) = after.strip_prefix('=') {
            let val = after_eq.trim_start();
            if let Some(inner) = val.strip_prefix('"') {
                if let Some(end) = inner.find('"') {
                    return Some(inner[..end].to_owned());
                }
            }
        }
        rest = &rest[pos + field.len()..];
    }
    None
}

fn parse_lock_graph(lock: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut in_deps = false;

    for raw in lock.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            current = None;
            in_deps = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(name) = rest.strip_suffix('"') {
                current = Some(name.to_owned());
                graph.entry(name.to_owned()).or_default();
            }
            continue;
        }
        if line.starts_with("dependencies = [") {
            in_deps = !line.ends_with(']');
            continue;
        }
        if in_deps {
            if line == "]" {
                in_deps = false;
                continue;
            }
            if let (Some(pkg), Some(start)) = (current.as_ref(), line.find('"')) {
                let tail = &line[start + 1..];
                if let Some(end) = tail.find('"') {
                    if let Some(dep) = tail[..end].split_whitespace().next() {
                        graph.entry(pkg.clone()).or_default().insert(dep.to_owned());
                    }
                }
            }
        }
    }
    graph
}

fn check_lock_bfs(pkg_name: &str, direct_deps: &[String], lock_path: &Path) {
    let Ok(lock_text) = fs::read_to_string(lock_path) else {
        return;
    };
    let graph = parse_lock_graph(&lock_text);
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<Vec<String>> = VecDeque::new();
    for dep in direct_deps {
        if visited.insert(dep.clone()) {
            queue.push_back(vec![pkg_name.to_owned(), dep.clone()]);
        }
    }
    while let Some(path) = queue.pop_front() {
        let Some(node) = path.last() else {
            continue;
        };
        if is_banned(node) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{}' reachable via {}",
                node,
                path.join(" -> ")
            );
        }
        if let Some(neighbors) = graph.get(node) {
            for next in neighbors {
                if visited.insert(next.clone()) {
                    let mut next_path = path.clone();
                    next_path.push(next.clone());
                    queue.push_back(next_path);
                }
            }
        }
    }
}

fn scan_source_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    paths.sort();
    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if name == "tests" {
                continue;
            }
            scan_source_dir(&path);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if name == "tests.rs" || name.starts_with("test_") {
                continue;
            }
            scan_source_file(&path);
        }
    }
}

fn scan_source_file(path: &Path) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let mut in_block_comment = false;
    let mut pending_cfg_test = false;
    let mut test_brace_depth: usize = 0;

    for (idx, raw_line) in text.lines().enumerate() {
        let code = strip_comments(raw_line, &mut in_block_comment);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if test_brace_depth > 0 {
            for ch in trimmed.chars() {
                if ch == '{' {
                    test_brace_depth += 1;
                } else if ch == '}' {
                    test_brace_depth = test_brace_depth.saturating_sub(1);
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("#[cfg(test)]") {
            let r = rest.trim();
            if r.contains('{') {
                let opens = r.chars().filter(|&c| c == '{').count();
                let closes = r.chars().filter(|&c| c == '}').count();
                test_brace_depth = opens.saturating_sub(closes);
                pending_cfg_test = false;
            } else {
                pending_cfg_test = !r.ends_with(';');
            }
            continue;
        }
        if pending_cfg_test {
            if trimmed.starts_with("#[") {
                continue;
            }
            if trimmed.contains('{') {
                let opens = trimmed.chars().filter(|&c| c == '{').count();
                let closes = trimmed.chars().filter(|&c| c == '}').count();
                test_brace_depth = opens.saturating_sub(closes);
                pending_cfg_test = false;
                continue;
            }
            if trimmed.ends_with(';') {
                pending_cfg_test = false;
                continue;
            }
            continue;
        }
        if let Some(hit) = find_banned_reference(trimmed) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crypto reference '{}' at {}:{}",
                hit,
                path.display(),
                idx + 1
            );
        }
    }
}

fn strip_comments(line: &str, in_block_comment: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if *in_block_comment {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            *in_block_comment = true;
            i += 2;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_banned_reference(line: &str) -> Option<&str> {
    if let Some(after) = line.strip_prefix("extern crate ") {
        let name = after
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or("");
        if is_banned_ident(name) {
            return Some(name);
        }
    }
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let ident = &line[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j + 1 < bytes.len()
                && bytes[j] == b':'
                && bytes[j + 1] == b':'
                && is_banned_ident(ident)
            {
                return Some(ident);
            }
        } else {
            i += 1;
        }
    }
    None
}

fn main() {
    println!("cargo::rerun-if-changed=Cargo.toml");
    println!("cargo::rerun-if-changed=src");
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR"));
    let pkg_name = env::var("CARGO_PKG_NAME").expect("Cargo sets CARGO_PKG_NAME");
    let include_dev = env::var_os("CARGO_PRIMARY_PACKAGE").is_some()
        || env::var("BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV")
            .map(|v| v == "1")
            .unwrap_or(false);

    let manifest_path = manifest_dir.join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", manifest_path.display()));
    let direct_deps = parse_direct_deps(&manifest, include_dev);
    for dep in &direct_deps {
        if is_banned(dep) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{}' declared directly in {}",
                dep,
                manifest_path.display()
            );
        }
    }

    if let Some(lock_path) = find_lockfile(&manifest_dir) {
        println!("cargo::rerun-if-changed={}", lock_path.display());
        check_lock_bfs(&pkg_name, &direct_deps, &lock_path);
    }

    scan_source_dir(&manifest_dir.join("src"));
}
