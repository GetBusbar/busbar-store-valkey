// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compiles the shadow-crypto gate (`build.rs`) and runs it against fixture workspaces it must refuse or pass.

use std::env::consts::EXE_SUFFIX;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/build.rs");
const BARE_ROOT: &str = "[workspace]\nmembers = [\"subject\"]\n";
const BARE_LOCK: &str = "[[package]]\nname = \"subject\"\nversion = \"0.0.0\"\n";
const RING_LOCK: &str = "[[package]]\nname = \"ring\"\nversion = \"0.17.0\"\n\n\
                         [[package]]\nname = \"subject\"\nversion = \"0.0.0\"\n\
                         dependencies = [\n \"ring\",\n]\n";

struct Gate {
    dir: PathBuf,
    bin: PathBuf,
}

impl Gate {
    // `name` keeps parallel tests out of each other's directories.
    fn build(name: &str) -> Gate {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("shadow-crypto-gate")
            .join(name);
        fs::create_dir_all(&dir).expect("create the gate directory");
        let bin = dir.join(format!("gate{EXE_SUFFIX}"));
        let beside_cargo = Path::new(env!("CARGO")).with_file_name(format!("rustc{EXE_SUFFIX}"));
        let rustc = if beside_cargo.is_file() {
            beside_cargo
        } else {
            PathBuf::from("rustc")
        };
        let out = Command::new(rustc)
            .args(["--edition", "2021", "--crate-name", "gate", "-o"])
            .arg(&bin)
            .arg(SCRIPT)
            .output()
            .expect("rustc runs");
        assert!(
            out.status.success(),
            "build.rs compiles: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Gate { dir, bin }
    }

    // The gate's refusal of the package at `package`, if it refuses.
    fn judge(&self, package: &Path, name: &str) -> Option<String> {
        let out = Command::new(&self.bin)
            .env("CARGO_MANIFEST_DIR", package)
            .env("CARGO_PKG_NAME", name)
            .env_remove("CARGO_PRIMARY_PACKAGE")
            .env_remove("BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV")
            .output()
            .expect("the gate runs");
        if out.status.success() {
            return None;
        }
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(
            stderr.contains("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE"),
            "a refusal must be the gate's own: {stderr}"
        );
        Some(stderr)
    }

    // The refusal of member `subject` with these `[dependencies]` rows and this source.
    fn refusal(&self, root: &str, lock: &str, rows: &str, lib: &str) -> Option<String> {
        let workspace = self.dir.join("workspace");
        let package = workspace.join("subject");
        fs::create_dir_all(package.join("src")).expect("create the package");
        let manifest = format!("[package]\nname = \"subject\"\n\n[dependencies]\n{rows}\n");
        for (path, text) in [
            (workspace.join("Cargo.toml"), root),
            (workspace.join("Cargo.lock"), lock),
            (package.join("Cargo.toml"), manifest.as_str()),
            (package.join("src").join("lib.rs"), lib),
        ] {
            fs::write(path, text).expect("write a fixture file");
        }
        self.judge(&package, "subject")
    }
}

#[test]
fn a_dependency_renamed_in_the_workspace_table_is_judged_by_its_package() {
    let gate = Gate::build("workspace-rename");
    for entry in [
        "foo = { package = \"ring\", version = \"0.17\" }",
        "foo = { version = \"0.17\", package = 'ring' }",
        "foo.package = \"ring\"",
    ] {
        let root = format!("{BARE_ROOT}\n[workspace.dependencies]\n{entry}\n");
        for rows in [
            "foo = { workspace = true }",
            "foo.workspace = true",
            "[dependencies.foo]\nworkspace = true",
        ] {
            let refusal = gate.refusal(&root, RING_LOCK, rows, "");
            assert!(
                refusal.as_ref().is_some_and(|r| r.contains("'ring'")),
                "{entry} used as {rows}: {refusal:?}"
            );
        }
    }
}

#[test]
fn a_single_quoted_manifest_string_is_read() {
    let gate = Gate::build("single-quotes");
    for rows in [
        "foo = { package = 'ring', version = '0.17' }",
        "foo.package = 'ring'",
        "'ring' = \"0.17\"",
        "[dependencies.foo]\npackage = 'ring'",
    ] {
        let refusal = gate.refusal(BARE_ROOT, RING_LOCK, rows, "");
        assert!(
            refusal.as_ref().is_some_and(|r| r.contains("'ring'")),
            "{rows}: {refusal:?}"
        );
    }
}

#[test]
fn a_direct_dependency_the_lock_does_not_hold_is_refused() {
    let gate = Gate::build("missing-node");
    let refusal = gate.refusal(BARE_ROOT, BARE_LOCK, "foo = \"1\"", "");
    assert!(
        refusal.as_ref().is_some_and(|r| r.contains("'foo'")),
        "{refusal:?}"
    );
}

#[test]
fn a_comment_marker_or_brace_in_a_literal_hides_no_later_code() {
    let gate = Gate::build("literals");
    for (lib, line) in [
        ("const P: &str = \"a/*\";\nuse ring::digest;\n", 2),
        ("fn p() { let u = \"redis://h\"; ring::rand::x(); }\n", 1),
        ("const P: &str = r#\"/*\"#;\nfn p() { ring::x(); }\n", 2),
        ("const P: &str = r#\"\"/*\"#;\nfn p() { ring::x(); }\n", 2),
        (
            "fn p() {\n    match rest.strip_prefix(\"//\") { Some(_) => ring::x(), _ => {} }\n}\n",
            2,
        ),
        (
            "#[cfg(test)]\nmod t {\n    const C: char = '{';\n}\nfn p() { ring::x(); }\n",
            5,
        ),
    ] {
        let refusal = gate.refusal(BARE_ROOT, BARE_LOCK, "", lib);
        let at = format!("lib.rs:{line}");
        assert!(
            refusal
                .as_ref()
                .is_some_and(|r| r.contains("'ring'") && r.contains(&at)),
            "{lib}: {refusal:?}"
        );
    }
}

#[test]
fn a_banned_name_in_a_literal_or_comment_is_not_a_reference() {
    let gate = Gate::build("not-code");
    for lib in [
        "const P: &str = \"ring::x\";\n",
        "/* /* */ ring::x */\n",
        "/* ring::x */\n",
        "// ring::x\n",
    ] {
        assert_eq!(gate.refusal(BARE_ROOT, BARE_LOCK, "", lib), None, "{lib}");
    }
}

#[test]
fn both_crates_run_the_same_gate_and_pass_it() {
    let logic = Path::new(env!("CARGO_MANIFEST_DIR"));
    let plugin = logic.with_file_name("store-valkey-plugin");
    let read = |krate: &Path| fs::read_to_string(krate.join("build.rs")).expect("a build script");
    assert!(
        read(logic) == read(plugin.as_path()),
        "store-valkey/build.rs and store-valkey-plugin/build.rs must be identical"
    );
    let gate = Gate::build("real-crates");
    for (krate, name) in [
        (logic, "busbar-store-valkey"),
        (plugin.as_path(), "busbar-store-valkey-plugin"),
    ] {
        assert_eq!(gate.judge(krate, name), None, "{name}");
    }
}

#[test]
fn a_rename_to_an_allowed_package_passes() {
    let gate = Gate::build("allowed-rename");
    let root = format!(
        "{BARE_ROOT}\n[workspace.dependencies]\nserde_yaml = {{ package = \"serde_yaml_ng\", version = \"0.10\" }}\n"
    );
    let lock = RING_LOCK.replace("ring", "serde_yaml_ng");
    let rows = "serde_yaml = { workspace = true }";
    assert_eq!(gate.refusal(&root, &lock, rows, ""), None);
}

#[test]
fn a_transitive_banned_dependency_is_refused() {
    let gate = Gate::build("transitive-banned");
    let lock = "[[package]]\nname = \"ring\"\nversion = \"0.17.0\"\n\n\
                [[package]]\nname = \"middle\"\nversion = \"1.0.0\"\n\
                dependencies = [\n \"ring\",\n]\n\n\
                [[package]]\nname = \"subject\"\nversion = \"0.0.0\"\n\
                dependencies = [\n \"middle\",\n]\n";
    let refusal = gate.refusal(BARE_ROOT, lock, "middle = \"1.0\"", "");
    assert!(
        refusal
            .as_ref()
            .is_some_and(|r| r.contains("'ring'") && r.contains("subject -> middle -> ring")),
        "{refusal:?}"
    );
}
