// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::fail::refused;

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
            CoreSection::Limits,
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
    let s = ok(r#"{"url":"redis://h","urll":"sk-secret-value","dropped_key":"x"}"#);
    assert_eq!(s.removed.len(), 2);
    assert!(s.removed.iter().all(|l| !l.contains("sk-secret-value")));
    let kept = canonical(&s);
    assert!(kept.get("urll").is_none() && kept.get("dropped_key").is_none());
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
        r#"{"url":"redis://h","durability":"local","input_budget":16777216}"#,
        r#"{"url":"redis://h","durability":"ephemeral"}"#,
        r#"{"url":"redis://h","dropped_key":"x","urll":1}"#,
    ] {
        let value: serde_json::Value = serde_json::from_str(bag).unwrap();
        assert!(validator.is_valid(&value), "{bag}");
    }
    let none: serde_json::Value = serde_json::json!({});
    assert!(!validator.is_valid(&none));
}

#[test]
fn legacy_durability_shapes_pass_schema_and_convert_without_weakening_current_bags() {
    let schema: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for durability in [
        serde_json::json!(null),
        serde_json::json!(true),
        serde_json::json!(7),
        serde_json::json!([]),
        serde_json::json!({}),
    ] {
        let mut bag = serde_json::json!({"url": "redis://h", "durability": durability});
        assert!(validator.is_valid(&bag), "legacy {bag}");
        let settled = ok(&bag.to_string());
        assert_eq!(canonical(&settled)["durability"], "local");

        bag["input_budget"] = serde_json::json!(4096);
        assert!(!validator.is_valid(&bag), "current {bag}");
        assert!(err(&bag.to_string()).contains("`durability` must be local"));
        // With a valid budget the durability alone decides the schema's answer.
        bag["input_budget"] = serde_json::json!(16_777_216);
        assert!(!validator.is_valid(&bag), "current {bag}");
    }
    // A current bag takes only `local`: every other string is refused by the schema as `open` refuses it.
    for durability in ["ephemeral", "quorum", "fast", ""] {
        let bag = serde_json::json!({"url": "redis://h", "durability": durability, "input_budget": 16_777_216});
        assert!(!validator.is_valid(&bag), "current {bag}");
        err(&bag.to_string());
    }
    let bag =
        serde_json::json!({"url": "redis://h", "durability": "local", "input_budget": 16_777_216});
    assert!(validator.is_valid(&bag), "current {bag}");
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

/// busbar#463: the canonical bag is written byte for byte as serde_json wrote it (key order, spacing,
/// every string escape), so the converted CONFIG core stores back is unchanged.
#[test]
fn the_canonical_bag_is_written_as_serde_json_wrote_it() {
    let url = "redis://u:p\"q\\r\u{1}\u{1f}\u{8}\u{c}\n\r\t\u{e9}\u{7f}@h:6379/0";
    for durability in [None, Some("ephemeral")] {
        let mut bag = serde_json::Map::new();
        bag.insert("url".to_owned(), serde_json::Value::from(url));
        if let Some(d) = durability {
            bag.insert("durability".to_owned(), serde_json::Value::from(d));
        }
        let bytes = serde_json::to_vec(&serde_json::Value::Object(bag)).unwrap();
        let s = settle(&bytes).unwrap_or_else(|e| panic!("{}", e.text()));
        let want = serde_json::to_vec(&serde_json::json!({
            "url": url,
            "durability": "local",
            "input_budget": 67_108_864u64,
        }))
        .unwrap();
        assert_eq!(s.canonical.as_deref(), Some(&want[..]));
    }
}

/// busbar#463: the bag's own reader refuses as malformed exactly the documents the serde_json
/// reading refused, and decodes every escape of a member name and of the URL.
#[test]
fn the_bag_reader_refuses_exactly_what_serde_json_refused() {
    let nested = |n: usize| {
        format!(
            r#"{{"url":"redis://h","x":{}{}}}"#,
            "[".repeat(n),
            "]".repeat(n)
        )
        .into_bytes()
    };
    let mut docs: Vec<Vec<u8>> = [
        r#"{"url":"redis://h"}"#,
        " \t\r\n{\"url\":\"redis://h\"} \n",
        r#"{"url":"redis://h",}"#,
        r#"{"url":"redis://h"} x"#,
        r#"{"url":"redis://h"}{}"#,
        r#"{"url":"redis://h","s":"a\qb"}"#,
        r#"{"url":"redis://h","s":"\ud800"}"#,
        r#"{"url":"redis://h","s":"\udc00"}"#,
        r#"{"url":"redis://h","s":"\ud800\u0041"}"#,
        r#"{"url":"redis://h","s":"\ud83d\ude00"}"#,
        r#"{"url":"redis://h","s":"\u00G0"}"#,
        "{\"url\":\"redis://h\",\"s\":\"a\tb\"}",
        r#"{"url":"redis://h","n":01}"#,
        r#"{"url":"redis://h","n":-}"#,
        r#"{"url":"redis://h","n":1.}"#,
        r#"{"url":"redis://h","n":1e}"#,
        r#"{"url":"redis://h","n":.5}"#,
        r#"{"url":"redis://h","n":-0.5E+10}"#,
        r#"{"url":"redis://h","t":tru}"#,
        r#"{"url":"redis://h","a":[1,2,]}"#,
        r#"{"url":"redis://h" "b":1}"#,
        r#"{"url":"redis://h","o":{"k":}}"#,
        r#"{"url":"redis://h","o":{"k":1,"k":[true,false,null,"s",{}]}}"#,
        r#"{"\u0075rl":"redis:\/\/h"}"#,
        r#"{url:"redis://h"}"#,
        "nope",
        "[1]",
        "\"s\"",
        "7",
        "null",
        "true",
    ]
    .iter()
    .map(|doc| doc.as_bytes().to_vec())
    .collect();
    docs.push(b"{\"url\":\"redis://h\",\"s\":\"\xff\"}".to_vec());
    docs.push(b"\xef\xbb\xbf{\"url\":\"redis://h\"}".to_vec());
    docs.push(nested(126));
    docs.push(nested(127));
    for doc in docs {
        let theirs = serde_json::from_slice::<serde_json::Value>(&doc).is_ok();
        let ours = settle(&doc).map_or_else(|e| !e.text().ends_with("not valid JSON"), |_| true);
        assert_eq!(ours, theirs, "{}", String::from_utf8_lossy(&doc));
    }
    let s = ok(
        r#" { "\u0075rl" : "redis:\/\/u:p\u00e9\ud83d\ude00\"\\@h\/0" , "p\u006f\u006fl" : [1, {"a": null}] } "#,
    );
    let (_, pass) = s.target.auth.as_ref().expect("AUTH configured");
    assert_eq!(pass.as_slice(), "p\u{e9}\u{1F600}\"\\".as_bytes());
    assert!(s
        .removed
        .iter()
        .any(|l| l == "removed settings.pool: the valkey store never used this setting"));
}

/// `input_budget` reads every whole number the schema's `integer` admits (a fraction or an exponent that is
/// whole), saturates one past the address space, and refuses anything else with the one sentence.
#[test]
fn the_budget_reads_every_whole_number_the_schema_admits() {
    let budget = |n: &str| {
        ok(&format!(
            r#"{{"url":"redis://h","durability":"local","input_budget":{n}}}"#
        ))
        .budget
    };
    assert_eq!(budget("4096"), 4096);
    assert_eq!(budget("4096.0"), 4096);
    assert_eq!(budget("1e3"), 1000);
    assert_eq!(budget("18446744073709551615"), isize::MAX as usize);
    assert_eq!(budget("1e30"), isize::MAX as usize);
    assert_eq!(budget("1e400"), isize::MAX as usize);
    for bad in [
        "0", "0.0", "-1", "-1e3", "1.5", "1e-400", "\"4096\"", "null", "true",
    ] {
        assert_eq!(
            err(&format!(
                r#"{{"url":"redis://h","durability":"local","input_budget":{bad}}}"#
            )),
            "invalid valkey plugin config: `input_budget` must be a positive integer (bytes)",
            "{bad}"
        );
    }
}

/// #14: `input_budget` is read exactly from its decimal text, never through a float: a fraction too small for an
/// f64 to keep is still a fraction, a whole number past 2^53 keeps its last digit, and a whole number whose
/// exponent is past f64's range saturates one past the address space like any other.
#[test]
fn the_budget_is_read_exactly_without_float_rounding() {
    let doc = |n: &str| format!(r#"{{"url":"redis://h","durability":"local","input_budget":{n}}}"#);
    // Expected values are u64 so the table compiles on 32-bit targets; each saturates at `isize::MAX` there.
    let cap = isize::MAX as u64;
    for (n, want) in [
        ("9007199254740993.0", 9_007_199_254_740_993_u64),
        ("9007199254740993", 9_007_199_254_740_993),
        ("90071992547409930e-1", 9_007_199_254_740_993),
        ("1e400", cap),
        ("1E+99999999999999999999999", cap),
        ("9223372036854775807", cap),
        ("9223372036854775808.000", cap),
        ("0.5e1", 5),
        ("1.5e1", 15),
        ("150e-1", 15),
        ("0.00100e3", 1),
    ] {
        let want = usize::try_from(want.min(cap)).unwrap_or(isize::MAX as usize);
        assert_eq!(ok(&doc(n)).budget, want, "{n}");
    }
    for bad in [
        "9007199254740992.5",
        "16777216.00000000000000001",
        "15e-1",
        "1e-99999999999999999999999",
        "0e400",
        "-0",
        "-0.0",
        "-0e0",
        "-1e400",
    ] {
        assert_eq!(
            err(&doc(bad)),
            "invalid valkey plugin config: `input_budget` must be a positive integer (bytes)",
            "{bad}"
        );
    }
}

/// B1 (STORE-ATOMIC, lane 1A): `open` refuses an input budget below the store's declared `max_out` (the one commit
/// bound core sizes a commit by, 16 MiB), R_CONFIG naming both numbers. `max_out` itself opens, and so does the
/// default: a bag without `input_budget` (a 1.5.x bag) settles to 64 MiB.
#[test]
fn a_budget_below_max_out_is_refused_naming_both_numbers_and_the_defaults_open() {
    let max_out = usize::try_from(crate::store::OUT_MAX).expect("16 MiB fits usize");
    assert_eq!(max_out, 16 << 20, "the declared max_out");
    let below = budget_floor(max_out - 1);
    assert!(below.is_err(), "a budget one byte under max_out is refused");
    let fail = below.expect_err("asserted above");
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert_eq!(
        fail.text(),
        "input_budget 16777215 is below this store's max_out 16777216: core sizes one commit up to max_out, so \
         a smaller input budget would refuse it; set input_budget to at least 16777216 or omit it"
    );
    assert!(budget_floor(max_out).is_ok(), "a budget of max_out opens");
    for json in [
        r#"{"url":"redis://h"}"#,
        r#"{"url":"redis://h","connect_timeout_ms":250,"junk":1}"#,
    ] {
        let settled = ok(json);
        assert_eq!(settled.budget, 67_108_864, "{json}");
        assert!(
            budget_floor(settled.budget).is_ok(),
            "the default budget opens: {json}"
        );
    }
}

/// s1 (designer 1, STORE-ATOMIC-POINTS 21:44): the schema's minimum for `input_budget` equals `max_out`, pinned to the
/// const `open`'s floor reads. Only a current bag carries `input_budget` (a bag holding it is read as 1.6; a 1.5.x bag
/// has none and gains 64 MiB, u1), so the minimum is the property's own and the schema refuses what the floor refuses.
#[test]
fn the_schema_minimum_is_max_out() {
    let schema: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
    assert_eq!(
        schema["properties"]["input_budget"]["minimum"],
        serde_json::json!(crate::store::OUT_MAX),
        "input_budget's minimum is max_out"
    );
    let validator = jsonschema::validator_for(&schema).unwrap();
    for (n, accepted) in [(16_777_215u64, false), (16_777_216, true)] {
        let bag = serde_json::json!({"url": "redis://h", "durability": "local", "input_budget": n});
        assert_eq!(validator.is_valid(&bag), accepted, "schema: {bag}");
        let settled = ok(&bag.to_string());
        assert_eq!(
            budget_floor(settled.budget).is_ok(),
            accepted,
            "open: {bag}"
        );
    }
}

/// u1 (designer 1, STORE-ATOMIC-POINTS 21:44): an upgraded config always opens. In this store a bag without
/// `input_budget` is the 1.5.x bag (a bag holding one is read as 1.6, and `open` refuses its budget under `max_out`),
/// so a 1.5.x bag never carries a budget to drop: every legacy shape settles to the 64 MiB default, which the floor
/// opens, and states that budget back.
#[test]
fn every_1_5_x_bag_settles_to_a_budget_the_floor_opens() {
    for json in [
        r#"{"url":"redis://h"}"#,
        r#"{"url":"redis://h","connect_timeout_ms":250}"#,
        r#"{"url":"redis://h","connect_timeout_ms":"never a number","durability":"quorum"}"#,
        r#"{"url":"redis://h","dropped_key":"x","budget":4096,"input_budget_bytes":4096}"#,
    ] {
        let settled = ok(json);
        assert_eq!(settled.budget, 67_108_864, "{json}");
        assert!(budget_floor(settled.budget).is_ok(), "{json}");
        assert_eq!(canonical(&settled)["input_budget"], 67_108_864, "{json}");
    }
}

#[test]
fn unrecognized_durability_string_and_whitespace_only_input_are_refused() {
    assert_eq!(
        err(r#"{"url":"redis://h","input_budget":4096,"durability":"regional"}"#),
        "invalid valkey plugin config: `durability` must be local, got a string"
    );
    assert_eq!(
        err("   \t\r\n  "),
        "invalid valkey plugin config: `url` is required (a redis:// connection string)"
    );
}

#[test]
fn whole_decimal_reads_signed_zeros_as_zero() {
    for zero in ["0", "-0", "0.0", "-0.0", "0e0", "-0e0", "-0.00e-400"] {
        assert_eq!(whole_decimal(zero.as_bytes()), Some(0), "{zero}");
    }
    for negative in ["-1", "-0.1", "-1e0", "-1e400"] {
        assert_eq!(whole_decimal(negative.as_bytes()), None, "{negative}");
    }
}
