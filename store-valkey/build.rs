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

fn strip_toml_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'#' if !in_double && !in_single => return raw[..i].trim(),
            _ => {}
        }
        i += 1;
    }
    raw.trim()
}

fn split_toml_dotted(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if in_double {
            if ch == '\\' {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            } else if ch == '"' {
                in_double = false;
            } else {
                current.push(ch);
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '.' => {
                    let seg = current.trim();
                    if !seg.is_empty() {
                        parts.push(seg.to_owned());
                    }
                    current.clear();
                }
                _ => current.push(ch),
            }
        }
    }
    let seg = current.trim();
    if !seg.is_empty() {
        parts.push(seg.to_owned());
    }
    parts
}

fn split_toml_kv(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'=' if !in_double && !in_single => {
                return Some((line[..i].trim(), line[i + 1..].trim()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_toml_string_literal(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            } else if ch == '"' {
                return Some(out);
            } else {
                out.push(ch);
            }
        }
        None
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        rest.find('\'').map(|end| rest[..end].to_owned())
    } else {
        None
    }
}

fn parse_inline_table(rhs: &str) -> Vec<(String, String)> {
    let trimmed = rhs.trim();
    let Some(after_open) = trimmed.strip_prefix('{') else {
        return Vec::new();
    };
    let inner = after_open.strip_suffix('}').unwrap_or(after_open);
    let bytes = inner.as_bytes();
    let mut entries = Vec::new();
    let mut start = 0;
    let mut in_double = false;
    let mut in_single = false;
    let mut depth = 0usize;
    let mut i = 0;
    while i <= bytes.len() {
        let at_end = i == bytes.len();
        let is_sep = !at_end && !in_double && !in_single && depth == 0 && bytes[i] == b',';
        if at_end || is_sep {
            let entry = inner[start..i].trim();
            if let Some((k, v)) = split_toml_kv(entry) {
                let parts = split_toml_dotted(k);
                let mut iter = parts.into_iter();
                if let (Some(key), None) = (iter.next(), iter.next()) {
                    entries.push((key, v.to_owned()));
                }
            }
            start = i + 1;
        } else {
            match bytes[i] {
                b'\\' if in_double => {
                    i += 2;
                    continue;
                }
                b'"' if !in_single => in_double = !in_double,
                b'\'' if !in_double => in_single = !in_single,
                b'[' | b'{' if !in_double && !in_single => depth += 1,
                b']' | b'}' if !in_double && !in_single => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        i += 1;
    }
    entries
}

/// `manifest` as logical lines: comments dropped, strings written as one-line basic strings, and a bracketed value
/// that spans lines joined into one.
fn toml_logical_lines(manifest: &str) -> Vec<String> {
    let chars: Vec<char> = manifest.chars().collect();
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut depth = 0usize;
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '"' | '\'' => {
                i = push_toml_string(&chars, i, &mut line);
                continue;
            }
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '\n' if depth == 0 => lines.push(std::mem::take(&mut line)),
            '\n' => line.push(' '),
            ch => {
                match ch {
                    '[' | '{' => depth += 1,
                    ']' | '}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                line.push(ch);
            }
        }
        i += 1;
    }
    lines.push(line);
    lines
}

/// Appends the string that opens at `open` to `line` as a one-line basic string; returns the index just past it.
fn push_toml_string(chars: &[char], open: usize, line: &mut String) -> usize {
    let quote = chars[open];
    let run = |at: usize| chars[at..].iter().take_while(|&&c| c == quote).count();
    let width = if run(open) >= 3 { 3 } else { 1 };
    let mut i = open + width;
    line.push('"');
    while i < chars.len() {
        match chars[i] {
            // A multi-line string may end in quotes of its own, so its last three quotes close it.
            c if c == quote && (width == 1 || run(i) == 3) => {
                i += width;
                break;
            }
            '\\' if quote == '"' => {
                line.push('\\');
                i += 1;
                if i < chars.len() {
                    line.push(if chars[i] == '\n' { ' ' } else { chars[i] });
                }
            }
            c @ ('\\' | '"') => line.extend(['\\', c]),
            '\n' => line.push(' '),
            c => line.push(c),
        }
        i += 1;
    }
    line.push('"');
    i
}

fn dep_section_offset(path: &[String], include_dev: bool, workspace_only: bool) -> Option<usize> {
    if workspace_only {
        return (path.len() >= 2 && path[0] == "workspace" && path[1] == "dependencies")
            .then_some(2);
    }
    if let Some(first) = path.first().map(String::as_str) {
        if matches!(first, "dependencies" | "build-dependencies")
            || (include_dev && first == "dev-dependencies")
        {
            return Some(1);
        }
        if first == "target"
            && path.get(2).is_some_and(|s| {
                matches!(s.as_str(), "dependencies" | "build-dependencies")
                    || (include_dev && s == "dev-dependencies")
            })
        {
            return Some(3);
        }
    }
    None
}

fn parse_dep_entries(
    manifest: &str,
    include_dev: bool,
    workspace_only: bool,
) -> BTreeMap<(Vec<String>, String), (Option<String>, bool)> {
    let mut current_table: Vec<String> = Vec::new();
    let mut entries: BTreeMap<(Vec<String>, String), (Option<String>, bool)> = BTreeMap::new();

    for entry in toml_logical_lines(manifest) {
        let line = entry.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if line.starts_with("[[") {
                current_table.clear();
                continue;
            }
            let header = line[1..line.len() - 1].trim();
            current_table = split_toml_dotted(header);
            if let Some(dep_idx) = dep_section_offset(&current_table, include_dev, workspace_only) {
                if let Some(dep_key) = current_table.get(dep_idx) {
                    entries
                        .entry((current_table[..dep_idx].to_vec(), dep_key.clone()))
                        .or_insert((None, false));
                }
            }
            continue;
        }
        let Some((lhs, rhs)) = split_toml_kv(line) else {
            continue;
        };
        let lhs_parts = split_toml_dotted(lhs);
        if lhs_parts.is_empty() {
            continue;
        }
        let mut full_path = Vec::with_capacity(current_table.len() + lhs_parts.len());
        full_path.extend(current_table.iter().cloned());
        full_path.extend(lhs_parts);
        let Some(dep_idx) = dep_section_offset(&full_path, include_dev, workspace_only) else {
            continue;
        };
        let Some(dep_key) = full_path.get(dep_idx).cloned() else {
            continue;
        };
        let scope = full_path[..dep_idx].to_vec();
        let rest = &full_path[dep_idx + 1..];
        let state = entries.entry((scope, dep_key)).or_insert((None, false));
        match rest {
            [] => {
                for (k, v) in parse_inline_table(rhs) {
                    match k.as_str() {
                        "package" => {
                            if let Some(pkg) = parse_toml_string_literal(&v) {
                                state.0 = Some(pkg);
                            }
                        }
                        "workspace" if v == "true" => {
                            state.1 = true;
                        }
                        _ => {}
                    }
                }
            }
            [sub] if sub == "package" => {
                if let Some(pkg) = parse_toml_string_literal(rhs) {
                    state.0 = Some(pkg);
                }
            }
            [sub] if sub == "workspace" && rhs.trim() == "true" => {
                state.1 = true;
            }
            _ => {}
        }
    }
    entries
}

fn is_workspace_root(manifest: &str) -> bool {
    manifest
        .lines()
        .map(strip_toml_comment)
        .any(|line| line == "[workspace]" || line.starts_with("[workspace."))
}

fn parse_workspace_dep_renames(manifest_dir: &Path) -> (Option<PathBuf>, BTreeMap<String, String>) {
    let mut dir = manifest_dir.parent();
    for _ in 0..5 {
        let Some(cur) = dir else {
            break;
        };
        let candidate = cur.join("Cargo.toml");
        if candidate.is_file() {
            if let Ok(text) = fs::read_to_string(&candidate) {
                if is_workspace_root(&text) {
                    let mut renames = BTreeMap::new();
                    for ((_, dep_key), (pkg, _)) in parse_dep_entries(&text, false, true) {
                        if let Some(real_pkg) = pkg {
                            renames.insert(dep_key, real_pkg);
                        }
                    }
                    return (Some(candidate), renames);
                }
            }
        }
        dir = cur.parent();
    }
    (None, BTreeMap::new())
}

fn parse_direct_deps(
    manifest: &str,
    include_dev: bool,
    workspace_renames: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    for ((_, dep_key), (pkg, uses_workspace)) in parse_dep_entries(manifest, include_dev, false) {
        let resolved = match pkg {
            Some(real_pkg) => real_pkg,
            None if uses_workspace => workspace_renames.get(&dep_key).cloned().unwrap_or(dep_key),
            None => dep_key,
        };
        deps.insert(resolved);
    }
    deps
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

fn check_lock_bfs(
    pkg_name: &str,
    direct_deps: &BTreeSet<String>,
    dev_only_deps: &BTreeSet<String>,
    lock_path: &Path,
) {
    let lock_text = fs::read_to_string(lock_path).unwrap_or_else(|e| {
        panic!(
            "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: cannot read {}: {e}",
            lock_path.display()
        )
    });
    let graph = parse_lock_graph(&lock_text);
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<Vec<String>> = VecDeque::new();
    for dep in direct_deps {
        // A name the lock does not hold is an unresolved alias, whose real package would go unjudged.
        if !graph.contains_key(dep) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: direct dependency '{}' is not in {}",
                dep,
                lock_path.display()
            );
        }
        if visited.insert(dep.clone()) {
            queue.push_back(vec![pkg_name.to_owned(), dep.clone()]);
        }
    }
    if let Some(lock_deps) = graph.get(pkg_name) {
        for dep in lock_deps {
            if !dev_only_deps.contains(dep) && visited.insert(dep.clone()) {
                queue.push_back(vec![pkg_name.to_owned(), dep.clone()]);
            }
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
    if let Some((line, hit)) = find_banned_reference(&production_tokens(&tokenize(&text))) {
        panic!(
            "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crypto reference '{}' at {}:{}",
            hit,
            path.display(),
            line
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Ident(&'a str),
    PathSep,
    Punct(u8),
}

// Code tokens with their 1-based lines; comments, lifetimes and string and char literals yield none.
fn tokenize(text: &str) -> Vec<(usize, Token<'_>)> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut line = 1;
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        let mut token = None;
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => i = block_comment_end(bytes, i),
            b'"' => i = string_end(bytes, i),
            b'\'' => i = quote_end(text, i),
            b':' if bytes.get(i + 1) == Some(&b':') => {
                i += 2;
                token = Some(Token::PathSep);
            }
            b if is_ident_byte(b) => {
                if let Some(end) = raw_string_end(bytes, i) {
                    i = end;
                } else {
                    // The raw identifier `r#name` is the name `name`.
                    if bytes[i..].starts_with(b"r#")
                        && bytes.get(i + 2).is_some_and(|b| is_ident_byte(*b))
                    {
                        i += 2;
                    }
                    let name = i;
                    i = ident_end(bytes, i);
                    token = Some(Token::Ident(&text[name..i]));
                }
            }
            b => {
                i += 1;
                if !b.is_ascii_whitespace() {
                    token = Some(Token::Punct(b));
                }
            }
        }
        if let Some(token) = token {
            tokens.push((line, token));
        }
        // A literal ending in a dangling escape may step past the end of the text.
        i = i.min(bytes.len());
        line += bytes[start..i].iter().filter(|b| **b == b'\n').count();
    }
    tokens
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || !b.is_ascii()
}

fn ident_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && is_ident_byte(bytes[i]) {
        i += 1;
    }
    i
}

fn block_comment_end(bytes: &[u8], mut i: usize) -> usize {
    let mut depth = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"/*") {
            depth += 1;
            i += 2;
        } else if bytes[i..].starts_with(b"*/") {
            depth -= 1;
            i += 2;
            if depth == 0 {
                break;
            }
        } else {
            i += 1;
        }
    }
    i
}

// `open` is the opening quote of a string with escapes.
fn string_end(bytes: &[u8], open: usize) -> usize {
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    i
}

// The end of the raw string (`r"`, `br#"`, `cr##"`, ...) starting at `start`, if one does.
fn raw_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let rest = &bytes[start..];
    let prefix = if rest.starts_with(b"r") {
        1
    } else if rest.starts_with(b"br") || rest.starts_with(b"cr") {
        2
    } else {
        return None;
    };
    let hashes = hash_run(&rest[prefix..]);
    if rest.get(prefix + hashes) != Some(&b'"') {
        return None;
    }
    let mut i = prefix + hashes + 1;
    while i < rest.len() {
        if rest[i] == b'"' && hash_run(&rest[i + 1..]) >= hashes {
            return Some(start + i + 1 + hashes);
        }
        i += 1;
    }
    Some(bytes.len())
}

fn hash_run(bytes: &[u8]) -> usize {
    bytes.iter().take_while(|b| **b == b'#').count()
}

// `open` is a single quote: the end of the char literal or the lifetime it opens.
fn quote_end(text: &str, open: usize) -> usize {
    let bytes = text.as_bytes();
    let mut chars = text[open + 1..].chars();
    match (chars.next(), chars.next()) {
        (Some('\\'), _) => {
            // The escaped character may itself be a quote.
            let mut i = open + 3;
            while i < bytes.len() && bytes[i] != b'\'' {
                i += 1;
            }
            i + 1
        }
        (Some(c), Some('\'')) => open + 1 + c.len_utf8() + 1,
        _ => ident_end(bytes, open + 1),
    }
}

const CFG_TEST: [Token<'static>; 7] = [
    Token::Punct(b'#'),
    Token::Punct(b'['),
    Token::Ident("cfg"),
    Token::Punct(b'('),
    Token::Ident("test"),
    Token::Punct(b')'),
    Token::Punct(b']'),
];

// Everything outside the items marked `#[cfg(test)]`.
fn production_tokens<'a>(tokens: &[(usize, Token<'a>)]) -> Vec<(usize, Token<'a>)> {
    let mut kept = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let marked = (0..CFG_TEST.len()).all(|k| token_at(tokens, i + k) == Some(CFG_TEST[k]));
        if marked {
            i = item_end(tokens, i + CFG_TEST.len());
        } else {
            kept.push(tokens[i]);
            i += 1;
        }
    }
    kept
}

fn token_at<'a>(tokens: &[(usize, Token<'a>)], i: usize) -> Option<Token<'a>> {
    tokens.get(i).map(|(_, token)| *token)
}

// The end of the bracketed group opening at `open`.
fn group_end(tokens: &[(usize, Token<'_>)], open: usize) -> usize {
    let mut depth = 0usize;
    for (i, (_, token)) in tokens.iter().enumerate().skip(open) {
        match token {
            Token::Punct(b'(' | b'[' | b'{') => depth += 1,
            Token::Punct(b')' | b']' | b'}') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    tokens.len()
}

// The end of the item, statement, field, variant, parameter or match arm starting at `at`: past its body, `;` or
// `,`, or at the bracket that closes the item around it.
fn item_end(tokens: &[(usize, Token<'_>)], at: usize) -> usize {
    let mut i = at;
    loop {
        i = match (token_at(tokens, i), token_at(tokens, i + 1)) {
            (Some(Token::Punct(b'#')), Some(Token::Punct(b'['))) => group_end(tokens, i + 1),
            (Some(Token::Ident("pub")), Some(Token::Punct(b'('))) => group_end(tokens, i + 1),
            (Some(Token::Ident("pub")), _) => i + 1,
            _ => break,
        };
    }
    // Items and statements separate generics and bounds with commas; only the other forms end at one.
    let comma_ends = !matches!(
        token_at(tokens, i),
        Some(Token::Ident(
            "async"
                | "const"
                | "enum"
                | "extern"
                | "fn"
                | "impl"
                | "let"
                | "mod"
                | "static"
                | "struct"
                | "trait"
                | "type"
                | "union"
                | "use"
        ))
    );
    while let Some(token) = token_at(tokens, i) {
        match token {
            Token::Punct(b'{') => {
                i = group_end(tokens, i);
                // `S { .. } =>`, `use a::{..};`, `if .. {..} else {..}` and the like go on after a brace group.
                let goes_on = matches!(
                    token_at(tokens, i),
                    Some(Token::Punct(b'=' | b'.' | b'?' | b';' | b',') | Token::Ident("else"))
                );
                if !goes_on {
                    return i;
                }
            }
            Token::Punct(b'(' | b'[') => i = group_end(tokens, i),
            Token::Punct(b')' | b']' | b'}') => return i,
            Token::Punct(b';') => return i + 1,
            Token::Punct(b',') if comma_ends => return i + 1,
            _ => i += 1,
        }
    }
    i
}

// A banned crate named as a path segment (`ring::..`) or as the root of a `use` or `extern crate` item.
fn find_banned_reference<'a>(tokens: &[(usize, Token<'a>)]) -> Option<(usize, &'a str)> {
    for (i, (line, token)) in tokens.iter().enumerate() {
        let Token::Ident(ident) = *token else {
            continue;
        };
        let next = token_at(tokens, i + 1);
        // `use` goes first: in `use ::ring as r;` it too is followed by a `::`.
        let named = match ident {
            "extern" if next == Some(Token::Ident("crate")) => match token_at(tokens, i + 2) {
                Some(Token::Ident(name)) => Some(name),
                _ => None,
            },
            "use" => banned_use_root(tokens, i + 1),
            _ if next == Some(Token::PathSep) => Some(ident),
            _ => None,
        };
        if let Some(name) = named.filter(|name| is_banned_ident(name)) {
            return Some((*line, name));
        }
    }
    None
}

// The banned crate, if any, at a root of the `use` tree starting at `at`.
fn banned_use_root<'a>(tokens: &[(usize, Token<'a>)], at: usize) -> Option<&'a str> {
    match token_at(tokens, at)? {
        Token::PathSep => banned_use_root(tokens, at + 1),
        Token::Ident(name) => is_banned_ident(name).then_some(name),
        Token::Punct(b'{') => {
            let end = group_end(tokens, at);
            let mut member = at + 1;
            while member < end {
                if let Some(name) = banned_use_root(tokens, member) {
                    return Some(name);
                }
                while member < end && token_at(tokens, member) != Some(Token::Punct(b',')) {
                    member = match token_at(tokens, member) {
                        Some(Token::Punct(b'{')) => group_end(tokens, member),
                        _ => member + 1,
                    };
                }
                member += 1;
            }
            None
        }
        Token::Punct(_) => None,
    }
}

fn main() {
    println!("cargo::rerun-if-changed=Cargo.toml");
    println!("cargo::rerun-if-changed=src");
    println!("cargo::rerun-if-env-changed=BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV");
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
    let (ws_manifest, workspace_renames) = parse_workspace_dep_renames(&manifest_dir);
    if let Some(ws_path) = ws_manifest {
        println!("cargo::rerun-if-changed={}", ws_path.display());
    }
    let direct_deps = parse_direct_deps(&manifest, include_dev, &workspace_renames);
    let dev_only_deps: BTreeSet<String> = if include_dev {
        BTreeSet::new()
    } else {
        parse_direct_deps(&manifest, true, &workspace_renames)
            .difference(&direct_deps)
            .cloned()
            .collect()
    };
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
        check_lock_bfs(&pkg_name, &direct_deps, &dev_only_deps, &lock_path);
    }

    scan_source_dir(&manifest_dir.join("src"));
}
