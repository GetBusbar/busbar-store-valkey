// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_abi::fail::refused;

fn err(json: &str) -> String {
    let e = settle(json.as_bytes()).expect_err(&format!("{json} must be refused"));
    assert_eq!(e.code(), refused::R_CONFIG, "{json}");
    e.text().to_owned()
}

fn ok(json: &str) -> Settled {
    settle(json.as_bytes()).unwrap_or_else(|e| panic!("{json}: {}", e.text()))
}

fn canonical(s: &Settled) -> serde_json::Value {
    serde_json::from_slice(s.canonical.as_deref().expect("a converted bag")).unwrap()
}

#[test]
fn a_canonical_bag_is_a_fixed_point() {
    let s = ok(r#"{"url":"redis://127.0.0.1:6379/0","durability":"local","input_budget":4096}"#);
    assert!(s.canonical.is_none());
    assert!(s.core_cfg.is_empty() && s.removed.is_empty());
    assert_eq!(s.budget, 4096);
}

#[test]
fn a_1_5_5_bag_gains_durability_local_and_the_default_budget() {
    let s = ok(r#"{"url":"redis://127.0.0.1:6379/0"}"#);
    assert!(s.local);
    assert_eq!(s.budget, 67_108_864);
    assert_eq!(
        canonical(&s),
        serde_json::json!({"url":"redis://127.0.0.1:6379/0","durability":"local","input_budget":67_108_864})
    );
    // The canonical bag it states opens to no further conversion.
    let again = settle(s.canonical.as_deref().unwrap()).unwrap();
    assert!(
        again.canonical.is_none(),
        "the canonical bag is a fixed point"
    );
}

#[test]
fn a_connect_timeout_leaves_the_bag_for_core_limits() {
    let s = ok(r#"{"url":"redis://127.0.0.1:6379/0","connect_timeout_ms":250}"#);
    assert_eq!(
        s.core_cfg,
        vec![(
            core_cfg::LIMITS,
            "",
            br#"{"connect_timeout_ms":250}"#.to_vec()
        )]
    );
    assert!(canonical(&s).get("connect_timeout_ms").is_none());
    assert!(s.removed.iter().any(|l| l.contains("connect_timeout_ms")));
}

/// 1.5.5 read `connect_timeout_ms` only when `as_u64()` took it and it was above 0; any other value
/// used the default, so the conversion drops it (and says so) rather than refusing the bag.
#[test]
fn a_connect_timeout_1_5_5_ignored_is_dropped_with_a_line() {
    for bad in ["\"5000\"", "1.5", "-3", "0", "true", "[]", "{}", "null"] {
        let s = ok(&format!(
            r#"{{"url":"redis://127.0.0.1:6379/0","connect_timeout_ms":{bad}}}"#
        ));
        assert!(s.core_cfg.is_empty(), "{bad}");
        assert!(canonical(&s).get("connect_timeout_ms").is_none(), "{bad}");
        assert!(
            s.removed.iter().any(|l| l.contains("connect_timeout_ms")),
            "{bad}"
        );
    }
}

#[test]
fn a_1_5_5_durability_is_replaced_by_local() {
    // 1.5.5 ignored the key and used the store as durable.
    let s = ok(r#"{"url":"redis://h","durability":"ephemeral"}"#);
    assert_eq!(canonical(&s)["durability"], "local");
    assert!(s
        .removed
        .iter()
        .any(|l| l.starts_with("replaced settings.durability with local")));
}

#[test]
fn every_other_key_is_dropped_one_line_each_without_its_value() {
    let s = ok(r#"{"url":"redis://h","urll":"sk-secret-value","license_key":"x"}"#);
    assert_eq!(s.removed.len(), 2);
    assert!(s.removed.iter().all(|l| !l.contains("sk-secret-value")));
    let kept = canonical(&s);
    assert!(kept.get("urll").is_none() && kept.get("license_key").is_none());
}

#[test]
fn a_current_bag_is_read_as_written_and_a_bad_one_is_refused() {
    assert_eq!(
        err(r#"{"url":"redis://h","input_budget":0,"durability":"local"}"#),
        "invalid valkey plugin config: `input_budget` must be a positive integer (bytes)"
    );
    assert!(
        err(r#"{"url":"redis://h","input_budget":4096,"durability":"quorum"}"#)
            .contains("`quorum` is not supported")
    );
    assert!(
        err(r#"{"url":"redis://h","input_budget":4096,"durability":7}"#)
            .contains("`durability` must be local, got a number")
    );
    // A current bag without a durability states `local` back.
    let s = ok(r#"{"url":"redis://h","input_budget":4096}"#);
    assert_eq!(canonical(&s)["durability"], "local");
}

#[test]
fn settings_refuse_a_url_that_is_not_a_non_empty_string() {
    for (bad, want) in [
        ("5", "`url` must be a non-empty string, got a number"),
        ("\"\"", "`url` must be a non-empty string"),
        ("[]", "`url` must be a non-empty string, got an array"),
    ] {
        assert_eq!(
            err(&format!(r#"{{"url":{bad}}}"#)),
            format!("invalid valkey plugin config: {want}"),
            "{bad}"
        );
    }
}

/// A missing (or null) `url` and a settings document that is no object are refused in the one
/// grammar: `invalid valkey plugin config: ...`, naming the JSON type, never the value.
#[test]
fn every_settings_refusal_starts_with_the_one_prefix() {
    for json in ["{}", r#"{"url":null}"#, ""] {
        assert_eq!(
            err(json),
            "invalid valkey plugin config: `url` is required (a redis:// connection string)"
        );
    }
    for (json, got) in [
        ("[]", "an array"),
        ("\"redis://h\"", "a string"),
        ("5", "a number"),
        ("true", "a boolean"),
        ("null", "null"),
    ] {
        assert_eq!(
            err(json),
            format!("invalid valkey plugin config: expected a JSON object, got {got}"),
            "{json}"
        );
    }
    assert!(err("{not json").starts_with("invalid valkey plugin config: "));
}

#[test]
fn a_url_parse_refusal_is_not_worded_as_a_failed_connect() {
    let e = err(r#"{"url":"http://127.0.0.1:6379/0"}"#);
    assert!(e.starts_with("invalid valkey plugin config: url: "), "{e}");
    assert!(
        !e.contains("failed to connect"),
        "nothing was connected: {e}"
    );
}

#[test]
fn insecure_is_refused_with_its_code_and_never_echoes_the_password() {
    let e = err(r#"{"url":"rediss://u:zq9pw@cache.internal:6380/0#insecure"}"#);
    assert!(e.contains("BUSBAR-3143"), "{e}");
    assert!(!e.contains("zq9pw"), "{e}");
}

/// TRANSPORT-SECURITY-POLICY §5: the store states what it dials and core judges it. A plaintext URL to a
/// host that is not loopback is no refusal of the store's (BUSBAR-3141 and BUSBAR-3146 are deleted).
#[test]
fn plaintext_is_stated_never_refused_by_the_store() {
    for url in [
        "redis://10.255.255.1:6379/0",
        "redis://:pw@cache.internal:6379/0",
        "valkey://cache.internal",
    ] {
        let s = ok(&format!(r#"{{"url":"{url}"}}"#));
        assert!(!s.target.tls, "{url}");
    }
    assert!(ok(r#"{"url":"rediss://cache.internal:6380/0"}"#).target.tls);
    assert_eq!(
        ok(r#"{"url":"unix:///run/valkey.sock"}"#).target.addr,
        "unix:/run/valkey.sock"
    );
}

/// The schema `describe` states accepts every bag `settle` accepts (round 31) and refuses a bag with no url.
#[test]
fn the_schema_covers_every_shape_open_accepts() {
    let schema: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for bag in [
        r#"{"url":"redis://h"}"#,
        r#"{"url":"redis://h","connect_timeout_ms":"never a number"}"#,
        r#"{"url":"redis://h","durability":"local","input_budget":4096}"#,
        r#"{"url":"redis://h","durability":"ephemeral"}"#,
        r#"{"url":"redis://h","license_key":"x","urll":1}"#,
    ] {
        let value: serde_json::Value = serde_json::from_str(bag).unwrap();
        assert!(validator.is_valid(&value), "{bag}");
    }
    let none: serde_json::Value = serde_json::json!({});
    assert!(!validator.is_valid(&none));
}

/// NO-SKIP-VALKEY-EPHEMERAL: this store's static describe facts never carry `FB_EPHEMERAL` (it is a durable
/// store, and an ephemeral image is core's absent-store default), so a current bag asking for `ephemeral` is
/// refused here with the store's own reason, never opened into core's describe-facts disagreement.
#[test]
fn a_current_bag_asking_for_ephemeral_is_refused_with_the_stores_own_reason() {
    let text = err(r#"{"url":"redis://h","durability":"ephemeral","input_budget":4096}"#);
    assert!(
        text.contains("durability `ephemeral` is not supported"),
        "{text}"
    );
    assert!(text.contains("module: memory"), "{text}");
}
