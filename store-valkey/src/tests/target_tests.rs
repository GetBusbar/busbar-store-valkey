// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn assert_auth(target: &Target, user: Option<&str>, password: &str) {
    let (got_user, got_password) = target.auth.as_ref().expect("AUTH configured");
    assert_eq!(got_user.as_deref(), user);
    assert_eq!(got_password.as_slice(), password.as_bytes());
}

/// A clearly synthetic password generated at test time, so no credential-shaped literal sits in
/// source: `test-only-<tag>-<random hex>`.
pub(crate) fn test_secret(tag: &str) -> String {
    use std::hash::BuildHasher;
    let hex = std::collections::hash_map::RandomState::new().hash_one(tag);
    format!("test-only-{tag}-{hex:016x}")
}

/// An unencoded password starting with `?` moves the userinfo `@` into the query: the refusal must
/// not echo the query's first key (a password fragment) or a `protocol=` value.
#[test]
fn a_password_split_at_question_mark_is_not_echoed_in_the_refusal() {
    let part = test_secret("part");
    for url in [
        format!("redis://default:?{part}=x@valkey.internal:6379"),
        format!("redis://default:?protocol={part}@valkey.internal:6379"),
    ] {
        let err = parse_target(&url).expect_err("refused").to_string();
        assert!(!err.contains(&part), "{url}: secret echoed: {err}");
    }
}

#[test]
fn tls_url_scheme_is_accepted() {
    let t = parse_target("rediss://:pw@localhost:6380/0").expect("a rediss URL parses");
    assert!(t.tls);
    assert_eq!(t.addr, "localhost:6380");
    assert_auth(&t, None, "pw");
}

/// The `valkeys://` spelling reads as `rediss://`: TLS, always verified; `#insecure` is refused
/// with its code (BUSBAR-3143), whichever spelling carries it.
#[test]
fn valkeys_scheme_selects_tls_and_insecure_is_refused() {
    let t = parse_target("valkeys://host").expect("a valkeys URL parses");
    assert!(t.tls, "valkeys:// is TLS, verified");
    assert_eq!(t.addr, "host:6379");
    for url in ["valkeys://host#insecure", "rediss://h:6380/#insecure"] {
        let e = parse_target(url)
            .expect_err("#insecure is refused")
            .to_string();
        assert!(
            e.starts_with("BUSBAR-3143: #insecure is no longer read"),
            "{url}: {e}"
        );
    }
    assert!(!parse_target("valkey://host").unwrap().tls);
}

/// The URL reads as the upstream driver read it: user, percent-decoded password, port, database,
/// IPv6 literals, and its refusals in its words.
#[test]
fn urls_parse_as_the_upstream_driver_read_them() {
    let t = parse_target("redis://alice:p%40ss@db.internal:7000/3").unwrap();
    assert_eq!(
        (t.addr.as_str(), t.host.as_str(), t.tls, t.db),
        ("db.internal:7000", "db.internal", false, 3)
    );
    assert_auth(&t, Some("alice"), "p@ss");
    let t = parse_target("valkey://[::1]/").unwrap();
    assert_eq!(
        (t.addr.as_str(), t.host.as_str(), t.db),
        ("[::1]:6379", "::1", 0)
    );
    assert!(parse_target("redis://h").unwrap().auth.is_none());
    assert_eq!(
        parse_target("not-a-valkey-url").unwrap_err().to_string(),
        "Redis URL did not parse - InvalidClientConfig"
    );
    assert_eq!(
        parse_target("redis://h/x").unwrap_err().to_string(),
        "Invalid database number - InvalidClientConfig"
    );
    assert!(parse_target("http://h").is_err());
    assert_eq!(
        parse_target("redis://0.0.0.0:6379")
            .unwrap_err()
            .to_string(),
        "Cannot connect to a wildcard address (0.0.0.0 or ::) - InvalidClientConfig"
    );
    assert_eq!(
        parse_target("redis://h/?protocol=9")
            .unwrap_err()
            .to_string(),
        "Invalid protocol version - InvalidClientConfig: 9"
    );
    assert!(parse_target("redis://h/?protocol=resp3").is_ok());

    assert!(parse_target("rediss://h:6380/").unwrap().tls);
    assert_eq!(
        parse_target("rediss://h/#other").unwrap_err().to_string(),
        "a URL fragment is not supported - InvalidClientConfig"
    );
}

/// The unix-socket URLs 1.5.5's driver read (VALKEY-UNIX): the path is the connector's
/// `unix:<path>` target, the database, user and password come from the query.
#[test]
fn unix_socket_urls_parse_as_the_upstream_driver_read_them() {
    for url in [
        "redis+unix:///run/valkey.sock",
        "unix:///run/valkey.sock",
        "valkey+unix:///run/valkey.sock",
        "unix:/run/valkey.sock",
    ] {
        let t = parse_target(url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(
            (t.addr.as_str(), t.tls, t.db),
            ("unix:/run/valkey.sock", false, 0)
        );
        assert!(t.auth.is_none());
    }
    for (url, addr) in [
        ("unix:///run/cache%3A", "unix:/run/cache:"),
        ("unix:///run/cache%7C", "unix:/run/cache|"),
    ] {
        assert_eq!(parse_target(url).unwrap().addr, addr);
    }
    let t = parse_target("redis+unix:///run/v.sock?db=2&user=%25al&pass=%26%3F+x").unwrap();
    assert_eq!(t.db, 2);
    assert_auth(&t, Some("%al"), "&? x");
    assert_eq!(
        parse_target("unix:///run/v.sock?db=x")
            .unwrap_err()
            .to_string(),
        "Invalid database number - InvalidClientConfig"
    );
    // A path or user that is not UTF-8 is refused, never dialled or sent as a rewritten name.
    assert_eq!(
        parse_target("unix:///run/%FF.sock")
            .unwrap_err()
            .to_string(),
        "Socket path is not valid UTF-8 - InvalidClientConfig"
    );
    assert_eq!(
        parse_target("unix:///run/v.sock?user=%FF&pass=x")
            .unwrap_err()
            .to_string(),
        "Username is not valid UTF-8 string - InvalidClientConfig"
    );
}

#[test]
fn debug_output_redacts_the_url_password() {
    let password = test_secret("debug");
    let t = parse_target(&format!("rediss://user:{password}@host:6379/0")).unwrap();
    let out = format!("{t:?}");
    assert!(!out.contains(&password), "password leaked: {out}");
    assert!(out.contains("<redacted>"), "no redaction marker: {out}");
}

/// TRANSPORT-SECURITY-POLICY §5 (D4: a 1.5.5 opt-in is never converted): `#insecure` is refused
/// with the text that names the secure options for this host and the one explicit acceptance,
/// whatever scheme carries it.
#[test]
fn insecure_is_refused_with_the_policy_text() {
    let text = |host: &str| {
        format!(
            "BUSBAR-3143: #insecure is no longer read: busbar, not the store URL, decides \
             certificate verification. Remove #insecure. Then either make the server verifiable \
             (its CA under advanced.tls.trust_anchors, or pin its key under \
             advanced.tls.destinations, match: {host}, verify: pin), or accept the risk with \
             insecure_transport: {{ accept: unverified_tls, reason: \"<why>\" }} on this instance."
        )
    };
    for (url, host) in [
        ("rediss://cache.internal:6380/0#insecure", "cache.internal"),
        ("valkeys://10.0.0.7#insecure", "10.0.0.7"),
        ("redis://127.0.0.1:6379/#insecure", "127.0.0.1"),
    ] {
        let e = parse_target(url).expect_err(url).to_string();
        assert_eq!(e, text(host), "{url}");
    }
    let e = parse_target("rediss://u:zq9pw@cache.internal:6380/0#insecure")
        .unwrap_err()
        .to_string();
    assert!(
        !e.contains("zq9pw") && !e.contains("--migrate-config"),
        "{e}"
    );
}

#[test]
fn the_unix_socket_query_password_never_reaches_an_error_or_a_debug() {
    let s = test_secret("unix");
    let encoded = format!("{s}%40w0rd");
    let decoded = format!("{s}@w0rd");
    for (url, secret) in [
        (format!("valkey+unix:///run/v.sock?pass={s}"), s.as_str()),
        (
            format!("valkey+unix:///run/v.sock?db=1&password={s}"),
            s.as_str(),
        ),
        (
            format!("unix:///run/v.sock?user=al&pass={encoded}"),
            encoded.as_str(),
        ),
    ] {
        let shown = match parse_target(&url) {
            Ok(t) => format!("{t:?}"),
            Err(e) => e.to_string(),
        };
        assert!(
            !shown.contains(secret) && !shown.contains(&decoded),
            "{shown}"
        );
    }
    let e = parse_target(&format!("valkey+unix:///run/v.sock?pass={s}&db=notanumber"))
        .expect_err("a bad db is refused")
        .to_string();
    assert!(!e.contains(&s), "{e}");
}

#[test]
fn an_unknown_url_parameter_is_refused_not_ignored() {
    for url in [
        "redis://127.0.0.1:6379/0?timeout=5",
        "valkey+unix:///run/v.sock?db=1&password=x",
        "redis://u:12?abc@127.0.0.1:6379/0",
    ] {
        assert!(parse_target(url).is_err(), "{url} must be refused");
    }
    let e = parse_target("redis://127.0.0.1:6379/0?timeout=5")
        .unwrap_err()
        .to_string();
    assert!(e.contains("timeout") && e.contains("not supported"), "{e}");
    let e = parse_target("redis://u:12?abc@127.0.0.1:6379/0")
        .unwrap_err()
        .to_string();
    assert!(!e.contains("abc"), "the password tail leaked: {e}");
    for ok in [
        "redis://127.0.0.1:6379/0?protocol=resp2",
        "valkey+unix:///run/v.sock?db=1&user=al&pass=x",
    ] {
        parse_target(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
}

/// Ladder S21 pin: URL userinfo percent-decoding, table form. A `%` not followed by two hex digits
/// stays literal, either-case hex decodes, and bytes that are not UTF-8 refuse.
#[test]
fn userinfo_percent_decoding_table() {
    for (input, decoded) in [
        ("plain", Some("plain")),
        ("p%40ss", Some("p@ss")),
        ("bad%zz", Some("bad%zz")),
        ("%", Some("%")),
        ("%4", Some("%4")),
        ("%%41", Some("%A")),
        ("%4%41", Some("%4A")),
        ("a%2Fb%2fc", Some("a/b/c")),
        ("%e2%82%AC", Some("\u{20ac}")),
        ("%ff", None),
        ("%c3", None),
    ] {
        assert_eq!(percent_decode_utf8(input).as_deref(), decoded, "{input}");
    }
}

/// A 1.5.5 `rediss://…#insecure` URL is refused with a fix the operator can follow (BUSBAR-3143: remove
/// `#insecure`, list the CA under `advanced.tls.destinations`), and the text names no retired
/// `--migrate-config` flag.
#[test]
fn insecure_is_refused_with_a_fix_the_operator_can_follow() {
    let refused = parse_target("rediss://h:6380#insecure")
        .expect_err("refused")
        .to_string();
    for needed in ["BUSBAR-3143", "#insecure", "advanced.tls.destinations"] {
        assert!(refused.contains(needed), "{needed}: {refused}");
    }
    assert!(!refused.contains("--migrate-config"), "{refused}");
}

/// TRANSPORT-SECURITY-POLICY §5 and §8 valkey P arm: the scheme to ENDPOINT table `check` declares.
/// `rediss://` and `valkeys://` are TLS_REQUIRED; `redis://` and `valkey://` are TLS_NONE; every unix
/// spelling is a `unix:` dest with TLS_NONE (core refuses each plaintext one without `accept: plaintext`;
/// loopback and unix get no exemption from the store either).
#[test]
fn the_scheme_table_states_each_endpoint_mode() {
    use busbar_plugin_sdk::need::need_flag::{TLS_NONE, TLS_REQUIRED};
    for (url, addr, tls) in [
        (
            "rediss://cache.internal:6380/0",
            "cache.internal:6380",
            TLS_REQUIRED,
        ),
        (
            "valkeys://cache.internal",
            "cache.internal:6379",
            TLS_REQUIRED,
        ),
        (
            "redis://cache.internal:6379/0",
            "cache.internal:6379",
            TLS_NONE,
        ),
        ("valkey://cache.internal", "cache.internal:6379", TLS_NONE),
        ("redis://127.0.0.1:6379/0", "127.0.0.1:6379", TLS_NONE),
        (
            "redis+unix:///run/valkey.sock",
            "unix:/run/valkey.sock",
            TLS_NONE,
        ),
        (
            "valkey+unix:///run/valkey.sock",
            "unix:/run/valkey.sock",
            TLS_NONE,
        ),
        ("unix:///run/valkey.sock", "unix:/run/valkey.sock", TLS_NONE),
    ] {
        let t = parse_target(url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(
            (t.addr.as_str(), crate::door::tls_of(&t)),
            (addr, tls),
            "{url}"
        );
    }
}

/// DES-store-zeroizing-residual T3 (store-valkey #11): the AUTH password is held by the SDK's wiping
/// `SecureVec`, not a `zeroize::Zeroizing` wrapper, on both the userinfo and the unix `?pass=` paths;
/// percent-decoding still yields the decoded bytes, and a password that is not UTF-8 keeps the
/// upstream driver's refusal text.
#[test]
fn the_auth_password_is_held_by_the_sdk_secure_vec() {
    use busbar_plugin_sdk::secure::SecureVec;
    let t = parse_target("redis://u:p%40ss@host").expect("parses");
    let (_, pass): &(Option<String>, SecureVec) = t.auth.as_ref().expect("AUTH configured");
    assert_eq!(pass.as_slice(), b"p@ss");
    let u = parse_target("valkey+unix:///run/v.sock?pass=p%40ss").expect("parses");
    let (_, pass): &(Option<String>, SecureVec) = u.auth.as_ref().expect("AUTH configured");
    assert_eq!(pass.as_slice(), b"p@ss");
    let decoded: Option<SecureVec> = password("p%40ss").expect("UTF-8");
    assert_eq!(decoded.as_deref(), Some(&b"p@ss"[..]));
    assert_eq!(
        password("%ff").err(),
        Some("Password is not valid UTF-8 string")
    );
}

/// busbar#463: the hand split reads every part as `url::Url` read it (the parser it replaces, a
/// dev-dependency only to prove this), and refuses what it refused.
#[test]
fn the_split_reads_each_part_as_url_did() {
    for text in [
        "redis://alice:p%40ss@db.internal:7000/3",
        "rediss://:pw@localhost:6380/0",
        "valkey://[::1]/",
        "valkey://[0:0:0:0:0:0:0:1]:7001/./2/",
        "Redis://U:P@H.Example/0?protocol=resp3&x=1+2&&y&z=%zz",
        "redis://u:p@ss@h:0/0#insecure",
        "redis://h",
        "redis:///0",
        "unix:/run/valkey.sock",
        "unix:///run/v%20s.sock?db=2&pass=a%26b",
        "redis+unix://localhost/run/v.sock",
        "redis:opaque?x=1#f",
        "  redis://u:p\t@h\u{e9}st/0\n",
        "redis://u:12?abc@127.0.0.1:6379/0",
    ] {
        let url = url::Url::parse(text).expect(text);
        let held = held(text);
        let parts = split(std::str::from_utf8(&held).expect(text)).expect(text);
        assert!(parts.scheme.eq_ignore_ascii_case(url.scheme()), "{text}");
        assert_eq!(
            percent_decode_utf8(parts.user),
            percent_decode_utf8(url.username()),
            "{text}"
        );
        assert_eq!(
            password(parts.password).map(|p| p.map(|p| p.as_slice().to_vec())),
            password(url.password().unwrap_or("")).map(|p| p.map(|p| p.as_slice().to_vec())),
            "{text}"
        );
        let host = |h: &Option<Host>| match h {
            Some(Host::Domain(d)) => Some(d.clone()),
            Some(Host::Ipv6(v6)) => Some(v6.to_string()),
            None => None,
        };
        let theirs = match url.host() {
            Some(url::Host::Domain(d)) => Some(d.to_owned()),
            Some(url::Host::Ipv4(v4)) => Some(v4.to_string()),
            Some(url::Host::Ipv6(v6)) => Some(v6.to_string()),
            None => None,
        };
        assert_eq!(host(&parts.host), theirs, "{text}");
        assert_eq!(parts.port, url.port(), "{text}");
        assert_eq!(
            parts.path.as_ref().map(|s| s.join("/")),
            url.path_segments().map(|s| s.collect::<Vec<_>>().join("/")),
            "{text}"
        );
        assert_eq!(parts.query, url.query(), "{text}");
        assert_eq!(parts.fragment, url.fragment(), "{text}");
        let ours: Vec<(Vec<u8>, Vec<u8>)> = query_pairs(parts.query.unwrap_or(""))
            .iter()
            .map(|(k, v)| (k.as_slice().to_vec(), v.as_slice().to_vec()))
            .collect();
        let theirs: Vec<(Vec<u8>, Vec<u8>)> = url
            .query_pairs()
            .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect();
        assert_eq!(ours, theirs, "{text}");
    }
    for refused in [
        "not-a-valkey-url",
        "1redis://h",
        "redis://h:99999/0",
        "redis://h:8x/0",
        "redis://:6379/0",
        "redis://u:p@/0",
        "redis://h^/0",
        "redis://[::1/0",
        "redis://[zz]/0",
    ] {
        assert!(url::Url::parse(refused).is_err(), "{refused}");
        assert!(split(refused).is_err(), "{refused}");
    }
}

#[test]
fn unix_socket_urls_refuse_fragments() {
    for url in [
        "unix:///tmp/valkey.sock#frag",
        "redis+unix:///tmp/valkey.sock#insecure",
        "valkey+unix:///tmp/valkey.sock#x",
    ] {
        assert_eq!(
            parse_target(url).expect_err(url).to_string(),
            "a URL fragment is not supported - InvalidClientConfig",
            "{url}"
        );
    }
}

#[test]
fn target_covers_ipv6_wildcard_missing_host_userinfo_query_and_dot_segments() {
    assert_eq!(
        parse_target("redis://[::]:6379/0").unwrap_err().to_string(),
        "Cannot connect to a wildcard address (0.0.0.0 or ::) - InvalidClientConfig"
    );
    assert_eq!(
        parse_target("redis:///0").unwrap_err().to_string(),
        "Missing hostname - InvalidClientConfig"
    );
    assert_eq!(
        parse_target("redis://%FF:pw@h:6379/0")
            .unwrap_err()
            .to_string(),
        "Username is not valid UTF-8 string - InvalidClientConfig"
    );
    assert_eq!(
        parse_target("redis://u:%FF@h:6379/0")
            .unwrap_err()
            .to_string(),
        "Password is not valid UTF-8 string - InvalidClientConfig"
    );

    let user_only = parse_target("redis://alice@h:6379/0").unwrap();
    assert!(user_only.auth.is_none());

    let pw = test_secret("qpw");
    for url in [
        format!("redis://127.0.0.1:6379/0?password={pw}"),
        format!("redis://127.0.0.1:6379/0?password={pw}&extra=1"),
    ] {
        let err = parse_target(&url).unwrap_err().to_string();
        assert!(!err.contains(&pw), "{url}: {err}");
        assert!(err.contains("withheld"), "{url}: {err}");
    }

    for bad_unix in [
        "unix://remote/run/v.sock",
        "unix://[::1]/run/v.sock",
        "unix:relative.sock",
    ] {
        assert_eq!(
            parse_target(bad_unix).unwrap_err().to_string(),
            "Missing path - InvalidClientConfig",
            "{bad_unix}"
        );
    }
    assert_eq!(
        parse_target("redis+unix://localhost/run/v.sock")
            .unwrap()
            .addr,
        "unix:/run/v.sock"
    );
    assert!(parse_target("valkey+unix:///run/v.sock?user=al&pass=")
        .unwrap()
        .auth
        .is_none());
    let multi = parse_target(
        "valkey+unix:///run/v.sock?user=a&user=b&pass=p1&pass=p2&db=1&db=4&protocol=resp2",
    )
    .unwrap();
    assert_eq!(multi.db, 4);
    assert_auth(&multi, Some("b"), "p2");
    assert_eq!(
        parse_target("valkey+unix:///run/v.sock?protocol=9")
            .unwrap_err()
            .to_string(),
        "Invalid protocol version - InvalidClientConfig: 9"
    );

    assert_eq!(parse_target("redis://h/a/../2").unwrap().db, 2);
    assert_eq!(
        parse_target("unix:///a/b/../%2e/v.sock").unwrap().addr,
        "unix:/a/v.sock"
    );
    assert_eq!(
        parse_target("unix:///a/b/%2e%2e/c/.%2e/d/%2e./v.sock")
            .unwrap()
            .addr,
        "unix:/a/v.sock"
    );
    assert_eq!(parse_target("unix:///a/b/..").unwrap().addr, "unix:/a/");

    for negative in [
        "redis://127.0.0.1:6379/-1",
        "rediss://127.0.0.1:6379/-42",
        "redis+unix:///run/v.sock?db=-1",
        "valkey+unix:///run/v.sock?db=-7",
    ] {
        assert_eq!(
            parse_target(negative).unwrap_err().to_string(),
            "Invalid database number - InvalidClientConfig",
            "{negative}"
        );
    }
}
