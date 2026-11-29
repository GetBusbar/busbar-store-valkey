// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies plugin source files do not reference raw `busbar_plugin_sdk` wire/ABI paths.

use std::collections::BTreeSet;

const ROOT: &str = "busbar_plugin_sdk";

const MODULES: &[&str] = &[
    "__wire", "records", "ffi", "types", "call", "wire", "bridge", "kinds",
];

const PAIRS: &[(&str, &str)] = &[
    ("need", "need"),
    ("need", "ChainBytes"),
    ("host", "Host"),
    ("host", "HostFns"),
    ("secret", "tag"),
    ("auth", "tag"),
    ("hook", "tag"),
    ("export", "tag"),
    ("store", "tag"),
    ("plane", "tag"),
    ("transport", "tag"),
];

const ITEMS: &[&str] = &["Call", "RawOut", "Status", "HostFns"];

#[derive(PartialEq)]
enum Tok {
    Word(String),
    Path,
    Open,
    Close,
    Comma,
    Semi,
    Star,
}

/// Every banned SDK path `src` names, spelled in full or through a name an import binds.
fn scan(src: &str) -> Vec<(usize, String)> {
    let toks = tokens(src);
    let mut walk = Walk {
        toks: &toks,
        importing: false,
        bindings: BTreeSet::new(),
        found: Vec::new(),
    };
    // An import may sit below its use, so the file is walked until a pass binds nothing new.
    loop {
        let known = walk.bindings.len();
        walk.file();
        if walk.bindings.len() == known {
            return walk.found;
        }
    }
}

/// One file's walk. A path here is the segments below `ROOT`, so the SDK crate itself is the empty path.
struct Walk<'a> {
    toks: &'a [(usize, Tok)],
    importing: bool,
    bindings: BTreeSet<(String, Vec<String>)>,
    found: Vec<(usize, String)>,
}

impl Walk<'_> {
    fn file(&mut self) {
        let toks = self.toks;
        self.importing = false;
        self.found.clear();
        let mut at = 0;
        while let Some((_, tok)) = toks.get(at) {
            let mut next = at + 1;
            match tok {
                Tok::Semi => self.importing = false,
                Tok::Word(word) if word == "use" => self.importing = true,
                Tok::Word(word) if word == "crate" && self.is_word(at.checked_sub(1), "extern") => {
                    self.importing = true;
                }
                Tok::Word(word) => {
                    for mut path in self.paths_named(at, word) {
                        next = next.max(self.after_segment(at, word, &mut path));
                    }
                }
                _ => {}
            }
            at = next;
        }
    }

    fn is_word(&self, at: Option<usize>, word: &str) -> bool {
        matches!(at.and_then(|at| self.toks.get(at)), Some((_, Tok::Word(w))) if w == word)
    }

    /// The SDK paths the word at `at` stands for when it starts a path.
    fn paths_named(&self, at: usize, word: &str) -> Vec<Vec<String>> {
        if word == ROOT {
            return vec![Vec::new()];
        }
        let nested = at > 0 && self.toks[at - 1].1 == Tok::Path;
        if nested && !self.is_word(at.checked_sub(2), "self") {
            return Vec::new();
        }
        self.bindings
            .iter()
            .filter(|(name, _)| name == word)
            .map(|(_, path)| path.clone())
            .collect()
    }

    /// Follows the segment at `at`, already on `path`: into its children, or binds it where an import ends.
    fn after_segment(&mut self, at: usize, segment: &str, path: &mut Vec<String>) -> usize {
        let toks = self.toks;
        let tok = |at: usize| toks.get(at).map(|(_, tok)| tok);
        let (name, end) = match (tok(at + 1), tok(at + 2)) {
            (Some(Tok::Path), _) => return self.tree(at + 2, path),
            (Some(Tok::Word(kw)), Some(Tok::Word(alias))) if kw == "as" => (alias.as_str(), at + 3),
            _ => (segment, at + 1),
        };
        // No banned path has three segments, so a name bound to two cannot start one.
        if self.importing && name != ROOT && path.len() < 2 {
            self.bindings.insert((name.to_owned(), path.clone()));
        }
        end
    }

    fn tree(&mut self, at: usize, path: &mut Vec<String>) -> usize {
        let toks = self.toks;
        match toks.get(at) {
            Some((_, Tok::Word(seg))) if seg == "self" => {
                let name = path.last().cloned().unwrap_or_else(|| ROOT.to_owned());
                self.after_segment(at, &name, path)
            }
            Some((line, Tok::Word(seg))) => {
                path.push(seg.clone());
                if banned(path) {
                    self.found
                        .push((*line, format!("{ROOT}::{}", path.join("::"))));
                }
                let end = self.after_segment(at, seg, path);
                path.pop();
                end
            }
            Some((line, Tok::Star)) => {
                if glob_hides_a_banned_name(path) {
                    let named: String = path.iter().flat_map(|seg| [seg.as_str(), "::"]).collect();
                    self.found.push((*line, format!("{ROOT}::{named}*")));
                }
                at + 1
            }
            Some((_, Tok::Open)) => {
                let mut i = at + 1;
                while let Some((_, t)) = toks.get(i) {
                    match t {
                        Tok::Close => return i + 1,
                        Tok::Comma => i += 1,
                        _ => {
                            let next = self.tree(i, path);
                            i = next.max(i + 1);
                        }
                    }
                }
                i
            }
            _ => at,
        }
    }
}

fn banned(path: &[String]) -> bool {
    match path {
        [first] => MODULES.contains(&first.as_str()) || ITEMS.contains(&first.as_str()),
        [first, second] => PAIRS.contains(&(first.as_str(), second.as_str())),
        _ => false,
    }
}

/// Whether a glob import at `path` would bind a banned name without spelling it.
fn glob_hides_a_banned_name(path: &[String]) -> bool {
    match path {
        [] => true,
        [module] => PAIRS.iter().any(|(first, _)| module == first),
        _ => false,
    }
}

fn tokens(src: &str) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let (mut line, mut chars) = (1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => skip_to(&mut chars, &mut line, "\n"),
            ('/', Some('*'), _) => skip_to(&mut chars, &mut line, "*/"),
            ('"', _, _) => skip_string(&mut chars, &mut line, None),
            ('\'', Some('\\'), _) => skip_to(&mut chars, &mut line, "'"),
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (':', Some(':'), _) => {
                chars.next();
                out.push((line, Tok::Path));
            }
            ('{', _, _) => out.push((line, Tok::Open)),
            ('}', _, _) => out.push((line, Tok::Close)),
            (',', _, _) => out.push((line, Tok::Comma)),
            (';', _, _) => out.push((line, Tok::Semi)),
            ('*', _, _) => out.push((line, Tok::Star)),
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                if matches!(word.as_str(), "r" | "br" | "cr") {
                    let mut look = chars.clone();
                    let mut hashes = 0;
                    while look.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    if look.next_if_eq(&'"').is_some() {
                        chars = look;
                        skip_string(&mut chars, &mut line, Some(hashes));
                        continue;
                    }
                    if word == "r" && hashes == 1 {
                        // A raw identifier: the word after the `#` is the name.
                        chars.next();
                        continue;
                    }
                }
                out.push((line, Tok::Word(word)));
            }
            _ => {}
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn skip_to(chars: &mut Chars<'_>, line: &mut usize, end: &str) {
    let mut tail = String::new();
    for c in chars.by_ref() {
        if c == '\n' {
            *line += 1;
        }
        tail.push(c);
        if tail.ends_with(end) {
            return;
        }
    }
}

/// Skips the rest of a string; `raw` is a raw string's hash count, and only a plain string has escapes.
fn skip_string(chars: &mut Chars<'_>, line: &mut usize, raw: Option<usize>) {
    while let Some(c) = chars.next() {
        match c {
            '\\' if raw.is_none() => *line += usize::from(chars.next() == Some('\n')),
            '\n' => *line += 1,
            '"' if (0..raw.unwrap_or(0)).all(|_| chars.next_if_eq(&'#').is_some()) => return,
            _ => {}
        }
    }
}

fn scan_dir(dir: &std::path::Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                scan_dir(&path, found);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            for (line, sdk_path) in scan(&std::fs::read_to_string(&path).expect("a source file")) {
                found.push(format!("{}:{line}: names `{sdk_path}`", path.display()));
            }
        }
    }
}

#[test]
fn the_source_names_no_sdk_wire_path() {
    let mut found = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        scan_dir(&std::path::Path::new(krate).join("src"), &mut found);
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}

#[test]
fn a_banned_path_behind_an_alias_or_a_parent_import_is_reported() {
    for src in [
        "use busbar_plugin_sdk as sdk; fn f() { sdk::ffi::x() }",
        "use sdk::ffi::X; use busbar_plugin_sdk as sdk;",
        "extern crate busbar_plugin_sdk as sdk; fn f() { sdk::ffi::x() }",
        "use busbar_plugin_sdk::host; type T = host::HostFns;",
        "use busbar_plugin_sdk::{host as h}; type T = h::HostFns;",
        "use busbar_plugin_sdk::host::{self as h}; type T = h::HostFns;",
        "use busbar_plugin_sdk::{self as s}; type T = s::records::R;",
        "use busbar_plugin_sdk as sdk; use sdk::host as h; type T = h::HostFns;",
        "use busbar_plugin_sdk::host::*;",
        "use busbar_plugin_sdk::*;",
    ] {
        assert!(!scan(src).is_empty(), "missed: {src}");
    }
}

#[test]
fn a_raw_identifier_or_backslash_raw_string_hides_no_later_code() {
    for src in [
        "let r#type = 1; use busbar_plugin_sdk::ffi::X;",
        "use busbar_plugin_sdk::r#ffi::X;",
        r##"let p = r"\"; use busbar_plugin_sdk::ffi::X;"##,
        r##"let p = cr#"""#; use busbar_plugin_sdk::ffi::X;"##,
    ] {
        assert_eq!(
            scan(src),
            [(1_usize, "busbar_plugin_sdk::ffi".to_owned())],
            "source: {src}"
        );
    }
}

#[test]
fn an_allowed_or_unrelated_path_is_not_reported() {
    for src in [
        "busbar_plugin_sdk::export!(x::PLUGIN);",
        "use busbar_plugin_sdk::typed::store::{self as wire}; type T = wire::InfoRec;",
        "use busbar_plugin_sdk::host::{level, Digest};",
        "use busbar_plugin_sdk::typed::store; fn f() { store::tag; }",
        "use busbar_plugin_sdk::typed::store::*;",
        "use busbar_plugin_sdk::host; fn f() { other::host::HostFns; }",
        "use super::*; fn f() { host::HostFns; ffi::x(); }",
    ] {
        assert!(scan(src).is_empty(), "reported: {src}");
    }
}

#[test]
fn a_wire_path_in_a_raw_string_is_not_reported() {
    for src in [
        r##"let s = r#"busbar_plugin_sdk::ffi"#;"##,
        r##"let s = br"busbar_plugin_sdk::ffi";"##,
        r##"let s = "\"busbar_plugin_sdk::ffi";"##,
    ] {
        assert!(scan(src).is_empty(), "reported: {src}");
    }
}

#[test]
fn a_string_before_a_wire_path_keeps_its_line_number() {
    for src in [
        "let s = r#\"x\n\"#;\nuse busbar_plugin_sdk::ffi::X;",
        "let s = \"x\\\n y\";\nuse busbar_plugin_sdk::ffi::X;",
    ] {
        assert_eq!(
            scan(src),
            [(3_usize, "busbar_plugin_sdk::ffi".to_owned())],
            "source: {src}"
        );
    }
}
