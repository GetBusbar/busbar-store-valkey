// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The actual Valkey door and its cdylib through the SDK's safe test host (`busbar_plugin_test`):
//! a store library asked for as another kind is refused at load, and the Statement declares
//! exactly the needs `declares.json` names. Moved from `conformance.rs` and
//! `support/connection_ownership.rs`; assertions unchanged.

use busbar_plugin_test::{rendering_of, Host, Image, Refused, Secret as SecretKind};

/// The plugin package's library: `Image::cdylib` finds its build.
const LIB: &str = "busbar_store_valkey_plugin";

fn host() -> Host {
    Host::new(busbar_contract::services::test_caller_binding())
}

#[test]
fn a_store_library_asked_for_as_a_secret_is_refused() {
    let e = match host().secret(
        Image::<SecretKind>::cdylib(LIB, busbar_store_valkey::door),
        "valkey-native-plugin",
        b"{}",
    ) {
        Ok(_) => panic!("a store library loaded as secret"),
        Err(Refused::Load(e)) => e.to_string(),
        Err(other) => panic!("a store library asked for as a secret is refused at load: {other:?}"),
    };
    assert!(
        e.contains("the manifest states kind Store, not Secret"),
        "{e}"
    );
}

#[test]
fn valkey_declares_exactly_its_statement_needs_and_requested_profile() {
    let rendering = rendering_of(busbar_store_valkey::door).unwrap();
    let statement = busbar_contract::abi::mechanism::rendering::read(&rendering).unwrap();
    let declares: serde_json::Value =
        serde_json::from_str(include_str!("../../store-valkey/declares.json")).unwrap();
    let mut stated: Vec<_> = statement
        .needs
        .iter()
        .map(|n| n.transport.as_str())
        .collect();
    stated.sort();
    stated.dedup();
    let mut declared: Vec<_> = declares["needs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    declared.sort();
    declared.dedup();
    assert_eq!(stated, declared);
    if std::env::var_os("BUSBAR_EXPECT_RELEASE").is_some() {
        #[cfg(debug_assertions)]
        panic!("release profile requested");
    }
}
