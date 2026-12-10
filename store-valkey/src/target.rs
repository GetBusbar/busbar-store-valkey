// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WHAT THE STORE CONNECTS TO: the settings' URL, read exactly as the upstream driver reads one (`redis`
//! 1.7.1's `IntoConnectionInfo for &str`) and stated as the one endpoint `check` declares and `open` dials
//! (TRANSPORT-SECURITY-POLICY §5, valkey row).
//!
//! `rediss://` and `valkeys://` are `TLS_REQUIRED`; `redis://` and `valkey://` are `TLS_NONE`; `unix://`,
//! `redis+unix://` and `valkey+unix://` are `unix:<path>` with `TLS_NONE`. Core judges every one of them like any
//! other endpoint of its class: the store has no loopback, unix or plaintext rule of its own. 1.5.5's `#insecure`
//! fragment is refused (BUSBAR-3143), never converted.
//!
//! Off the request path: the URL is parsed once, at `check` and `open`.
//!
//! The URL is split here, in place, over one wiping copy of its text (busbar#463): `url::Url`, which the upstream
//! driver parsed it with, keeps the whole URL, password included, in a serialization `String` and its query pairs
//! in plain buffers, all dropped unwiped. The split reads every part as `url::Url` read these non-special URLs
//! (WHATWG), which the tests check against it; query names and values decode into wiping buffers.

use crate::resp::{ErrorKind, RedisError, RedisResult};
use busbar_plugin_sdk::secure::SecureVec;
use std::fmt::Write as _;

/// What the store connects to, parsed once from its settings' URL.
#[derive(Clone)]
pub(crate) struct Target {
    /// The connection's destination as the OPEN states it: `host:port`, or `unix:<path>`.
    pub(crate) addr: String,
    /// The host name (the TLS name the connection is verified against; empty for a unix socket).
    pub(crate) host: String,
    /// `rediss://` / `valkeys://`: the host secures the connection before its first byte, always verified.
    pub(crate) tls: bool,
    /// `AUTH` (`user`, `password`), when the URL carries a password.
    pub(crate) auth: Option<(Option<String>, SecureVec)>,
    /// `SELECT`, when the URL names a database other than 0.
    pub(crate) db: i64,
}

impl std::fmt::Debug for Target {
    /// Every field but the URL password, which prints as `<redacted>`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("addr", &self.addr)
            .field("host", &self.host)
            .field("tls", &self.tls)
            .field(
                "auth",
                &self.auth.as_ref().map(|(user, _)| (user, "<redacted>")),
            )
            .field("db", &self.db)
            .finish()
    }
}

/// The refusal of 1.5.5's `#insecure` fragment (BUSBAR-3143; TRANSPORT-SECURITY-POLICY §5, D4: a
/// 1.5.5 opt-in is never converted): the secure options for `host` and the one explicit acceptance.
fn insecure_refused(host: &str) -> RedisError {
    RedisError::refused(format!(
        "BUSBAR-3143: #insecure is no longer read: busbar, not the store URL, decides certificate \
         verification. Remove #insecure. Then either make the server verifiable (its CA under \
         advanced.tls.trust_anchors, or pin its key under advanced.tls.destinations, match: \
         {host}, verify: pin), or accept the risk with insecure_transport: {{ accept: \
         unverified_tls, reason: \"<why>\" }} on this instance."
    ))
}

/// The upstream driver's refusal of a URL, word for word.
fn url_refused(why: &'static str) -> RedisError {
    RedisError::from((ErrorKind::InvalidClientConfig, why))
}

/// Percent-decode public URL components (the upstream driver's username reading): a `%` not
/// followed by two hex digits stays literal; bytes that are not UTF-8 refuse.
fn percent_decode_utf8(s: &str) -> Option<String> {
    percent_encoding::percent_decode_str(s)
        .decode_utf8()
        .ok()
        .map(std::borrow::Cow::into_owned)
}

/// The schemes the store reads.
const SCHEMES: [&str; 7] = [
    "redis",
    "rediss",
    "valkey",
    "valkeys",
    "redis+unix",
    "valkey+unix",
    "unix",
];

/// A URL's host as `url::Url` read a non-special URL's.
enum Host {
    /// Its text, controls and non-ASCII percent-encoded.
    Domain(String),
    /// A bracketed IPv6 literal.
    Ipv6(std::net::Ipv6Addr),
}

/// The URL's parts, borrowed from the held text (still percent-encoded).
struct Parts<'a> {
    scheme: &'a str,
    user: &'a str,
    /// Empty when the URL carries none.
    password: &'a str,
    host: Option<Host>,
    port: Option<u16>,
    /// The path's segments, dot segments resolved; `None` when the path is empty or opaque.
    path: Option<Vec<&'a str>>,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

/// The URL text as `url::Url` read it, in a wiping buffer: trimmed of surrounding C0 controls and
/// spaces, every ASCII tab and newline inside removed.
fn held(text: &str) -> SecureVec {
    let text = text.trim_matches(|c: char| c <= ' ');
    let mut out = SecureVec::zeroed(text.len());
    let mut n = 0;
    let kept = text.bytes().filter(|b| !matches!(b, b'\t' | b'\n' | b'\r'));
    for (slot, b) in out.iter_mut().zip(kept) {
        *slot = b;
        n += 1;
    }
    out.truncate(n);
    out
}

/// Split a URL as WHATWG reads a non-special one:
/// `scheme:[//[user[:password]@]host[:port]]path[?query][#fragment]`; `Err` where `url::Url` refused.
fn split(text: &str) -> Result<Parts<'_>, ()> {
    let (scheme, rest) = text.split_once(':').ok_or(())?;
    let mut letters = scheme.bytes();
    let is_scheme = letters.next().is_some_and(|b| b.is_ascii_alphabetic())
        && letters.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !is_scheme {
        return Err(());
    }
    let (rest, fragment) = match rest.split_once('#') {
        Some((rest, fragment)) => (rest, Some(fragment)),
        None => (rest, None),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((rest, query)) => (rest, Some(query)),
        None => (rest, None),
    };
    let (authority, path) = match rest.strip_prefix("//") {
        Some(after) => after.find('/').map_or((after, ""), |at| after.split_at(at)),
        None => ("", rest),
    };
    // The LAST `@` ends the userinfo (an earlier one is password text); its first `:` ends the user.
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(at) => (authority.get(..at), authority.get(at + 1..).unwrap_or("")),
        None => (None, authority),
    };
    let (user, password) =
        userinfo.map_or(("", ""), |info| info.split_once(':').unwrap_or((info, "")));
    // The port follows the first `:` outside an IPv6 literal's brackets.
    let mut bracketed = false;
    let end = hostport
        .bytes()
        .position(|b| {
            match b {
                b'[' => bracketed = true,
                b']' => bracketed = false,
                b':' if !bracketed => return true,
                _ => {}
            }
            false
        })
        .unwrap_or(hostport.len());
    let host = hostport.get(..end).unwrap_or("");
    let port = hostport.get(end + 1..);
    if host.is_empty() && (port.is_some() || userinfo.is_some()) {
        return Err(());
    }
    let port = match port {
        None | Some("") => None,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => Some(p.parse::<u16>().map_err(drop)?),
        Some(_) => return Err(()),
    };
    let host = if host.is_empty() {
        None
    } else {
        Some(opaque_host(host)?)
    };
    Ok(Parts {
        scheme,
        user,
        password,
        host,
        port,
        path: segments(path),
        query,
        fragment,
    })
}

/// A non-special URL's host: an IPv6 literal, or any text without a forbidden host character,
/// controls and non-ASCII percent-encoded.
fn opaque_host(raw: &str) -> Result<Host, ()> {
    if let Some(inner) = raw.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or(())?;
        return inner.parse().map(Host::Ipv6).map_err(drop);
    }
    let forbidden = [
        '\0', '\t', '\n', '\r', ' ', '#', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|',
    ];
    if raw.contains(forbidden) {
        return Err(());
    }
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if (0x20..0x7F).contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    Ok(Host::Domain(out))
}

fn is_dot(segment: &str) -> bool {
    segment == "." || segment.eq_ignore_ascii_case("%2e")
}

fn is_dot_dot(segment: &str) -> bool {
    ["..", ".%2e", "%2e.", "%2e%2e"]
        .into_iter()
        .any(|dots| segment.eq_ignore_ascii_case(dots))
}

/// The segments of a path that starts with `/`, after `.` and `..` segments are resolved.
fn segments(path: &str) -> Option<Vec<&str>> {
    let rest = path.strip_prefix('/')?;
    let all: Vec<&str> = rest.split('/').collect();
    let final_index = all.len().saturating_sub(1);
    let mut kept: Vec<&str> = Vec::new();
    for (index, segment) in all.into_iter().enumerate() {
        let last = index == final_index;
        if is_dot_dot(segment) {
            kept.pop();
            if last {
                kept.push("");
            }
        } else if is_dot(segment) {
            if last {
                kept.push("");
            }
        } else {
            kept.push(segment);
        }
    }
    Some(kept)
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// One query name or value, form-decoded (`+` is a space, `%XX` a byte, a `%` without two hex
/// digits stays) into a wiping buffer: a query can carry the password (`?pass=`).
fn form_decoded(raw: &str) -> SecureVec {
    let bytes = raw.as_bytes();
    let mut out = SecureVec::zeroed(bytes.len());
    let mut n = 0;
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        let (byte, step) = match b {
            b'+' => (b' ', 1),
            b'%' => match (
                bytes.get(at + 1).copied().and_then(hex_digit),
                bytes.get(at + 2).copied().and_then(hex_digit),
            ) {
                (Some(hi), Some(lo)) => (hi << 4 | lo, 3),
                _ => (b'%', 1),
            },
            _ => (b, 1),
        };
        if let Some(slot) = out.get_mut(n) {
            *slot = byte;
            n += 1;
        }
        at += step;
    }
    out.truncate(n);
    out
}

/// The query's `name=value` pairs in order (empty pieces skipped), each decoded into a wiping buffer.
fn query_pairs(query: &str) -> Vec<(SecureVec, SecureVec)> {
    query
        .split('&')
        .filter(|piece| !piece.is_empty())
        .map(|piece| {
            let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
            (form_decoded(name), form_decoded(value))
        })
        .collect()
}

/// The last value of the query parameter `name`.
fn last<'p>(pairs: &'p [(SecureVec, SecureVec)], name: &str) -> Option<&'p SecureVec> {
    pairs
        .iter()
        .rev()
        .find(|(k, _)| k.as_slice() == name.as_bytes())
        .map(|(_, v)| v)
}

/// Every query parameter a URL form reads is named in `known`; any other one is REFUSED (the
/// upstream driver ignored it silently, which would leave an operator believing a setting applied).
/// The parameter's name is echoed only when the URL carries no password: a password written
/// unencoded can split at `?` and arrive here as a "name" (one holding the `@` that ended it).
fn check_query(
    pairs: &[(SecureVec, SecureVec)],
    query: Option<&str>,
    known: &[&str],
    has_secret: bool,
) -> RedisResult<()> {
    match pairs
        .iter()
        .find(|(k, _)| !known.iter().any(|name| k.as_slice() == name.as_bytes()))
    {
        None => Ok(()),
        Some((k, _)) if has_secret || k.contains(&b'@') || query_has_at(query) => Err(url_refused(
            "an unknown URL parameter is not supported (its name is withheld: the URL carries a password)",
        )),
        Some((k, _)) => Err(RedisError::from((
            ErrorKind::InvalidClientConfig,
            "URL parameter is not supported by this store",
            String::from_utf8_lossy(k).into_owned(),
        ))),
    }
}

/// The raw query holds an `@`: the sign that a password written unencoded split the userinfo at
/// `?`, so every name and value in the query may be password text.
fn query_has_at(query: Option<&str>) -> bool {
    query.is_some_and(|q| q.contains('@'))
}

/// The upstream driver's `protocol=` query check (`2`/`resp2`/`3`/`resp3`). The store speaks
/// RESP2 whatever it says: every reply it reads converts the same either way.
fn check_protocol(pairs: &[(SecureVec, SecureVec)], query: Option<&str>) -> RedisResult<()> {
    match last(pairs, "protocol") {
        None => Ok(()),
        Some(p) if matches!(p.as_slice(), b"2" | b"resp2" | b"3" | b"resp3") => Ok(()),
        Some(_) if query_has_at(query) => Err(url_refused(
            "Invalid protocol version (its value is withheld: the URL may carry a password)",
        )),
        Some(p) => Err(RedisError::from((
            ErrorKind::InvalidClientConfig,
            "Invalid protocol version",
            String::from_utf8_lossy(p).into_owned(),
        ))),
    }
}

/// The URL's password (its raw, percent-encoded userinfo text), percent-decoded in place into a
/// wiping buffer (decoding never lengthens it, so the buffer is sized once and truncated); `None`
/// when empty; `Err` when it is not UTF-8 (the upstream driver's refusal, reported after the URL's
/// other checks). The refused bytes wipe as the buffer drops.
fn password(p: &str) -> Result<Option<SecureVec>, &'static str> {
    if p.is_empty() {
        return Ok(None);
    }
    let mut out = SecureVec::zeroed(p.len());
    let mut n = 0;
    for (slot, b) in out.iter_mut().zip(percent_encoding::percent_decode_str(p)) {
        *slot = b;
        n += 1;
    }
    out.truncate(n);
    match std::str::from_utf8(&out) {
        Ok(_) => Ok(Some(out)),
        Err(_) => Err("Password is not valid UTF-8 string"),
    }
}

/// Parse a Valkey URL exactly as the upstream driver reads it: `redis://[user[:password]@]host[:port][/db]`,
/// `rediss://` for TLS (its `#insecure` fragment is refused: BUSBAR-3143), the `valkey://` / `valkeys://`
/// spellings, and the unix-socket URLs `unix://`, `redis+unix://`, `valkey+unix://` (`?db=`, `?user=`, `?pass=`).
///
/// # Errors
/// The upstream driver's own refusal text, or the store's (BUSBAR-3143); never the password.
pub(crate) fn parse_target(input: &str) -> RedisResult<Target> {
    let held = held(input);
    let parts = std::str::from_utf8(&held)
        .ok()
        .and_then(|text| split(text).ok())
        .filter(|parts| {
            SCHEMES
                .iter()
                .any(|scheme| parts.scheme.eq_ignore_ascii_case(scheme))
        })
        .ok_or_else(|| url_refused("Redis URL did not parse"))?;
    let pairs = query_pairs(parts.query.unwrap_or(""));
    if ["unix", "redis+unix", "valkey+unix"]
        .iter()
        .any(|scheme| parts.scheme.eq_ignore_ascii_case(scheme))
    {
        return parse_unix(&parts, pairs);
    }
    let secret = password(parts.password);
    let host = match &parts.host {
        Some(Host::Domain(d)) => d.clone(),
        Some(Host::Ipv6(v6)) => v6.to_string(),
        None => return Err(url_refused("Missing hostname")),
    };
    if host == "0.0.0.0" || host == "::" {
        return Err(url_refused(
            "Cannot connect to a wildcard address (0.0.0.0 or ::)",
        ));
    }
    let port = parts.port.unwrap_or(6379);
    let tls = ["rediss", "valkeys"]
        .iter()
        .any(|scheme| parts.scheme.eq_ignore_ascii_case(scheme));
    match parts.fragment {
        None => {}
        Some("insecure") => return Err(insecure_refused(&host)),
        Some(_) => return Err(url_refused("a URL fragment is not supported")),
    }
    check_protocol(&pairs, parts.query)?;
    check_query(
        &pairs,
        parts.query,
        &["protocol"],
        !parts.password.is_empty()
            || last(&pairs, "pass").is_some()
            || last(&pairs, "password").is_some(),
    )?;
    let path = parts.path.as_ref().map(|s| s.join("/")).unwrap_or_default();
    let db = match path.trim_matches('/') {
        "" => 0,
        path => path
            .parse::<i64>()
            .map_err(|_| url_refused("Invalid database number"))?,
    };
    let user = if parts.user.is_empty() {
        None
    } else {
        Some(
            percent_decode_utf8(parts.user)
                .ok_or_else(|| url_refused("Username is not valid UTF-8 string"))?,
        )
    };
    let secret = secret.map_err(url_refused)?;
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(Target {
        addr,
        host,
        tls,
        auth: secret.map(|p| (user, p)),
        db,
    })
}

/// A unix-socket URL, as the upstream driver read it (`url::Url::to_file_path`): its path, with no
/// host but `localhost`, and `db` / `user` / `pass` from the query.
fn parse_unix(parts: &Parts<'_>, mut pairs: Vec<(SecureVec, SecureVec)>) -> RedisResult<Target> {
    if parts.fragment.is_some() {
        return Err(url_refused("a URL fragment is not supported"));
    }
    let local = match &parts.host {
        None => true,
        Some(Host::Domain(d)) => d == "localhost",
        Some(Host::Ipv6(_)) => false,
    };
    let path = parts
        .path
        .as_ref()
        .filter(|_| local)
        .ok_or_else(|| url_refused("Missing path"))?;
    let mut bytes = Vec::new();
    for segment in path {
        bytes.push(b'/');
        bytes.extend(percent_encoding::percent_decode_str(segment));
    }
    // A windows drive letter ends with a slash (`to_file_path`).
    let drive =
        matches!(bytes.as_slice(), [.., letter, b':' | b'|'] if letter.is_ascii_alphabetic());
    if drive && bytes.len() > 2 {
        bytes.push(b'/');
    }
    let db = match last(&pairs, "db") {
        Some(db) => std::str::from_utf8(db)
            .ok()
            .and_then(|db| db.parse::<i64>().ok())
            .ok_or_else(|| url_refused("Invalid database number"))?,
        None => 0,
    };
    check_protocol(&pairs, parts.query)?;
    check_query(
        &pairs,
        parts.query,
        &["db", "user", "pass", "protocol"],
        last(&pairs, "pass").is_some() || last(&pairs, "password").is_some(),
    )?;
    // Both are text: a byte sequence that is not UTF-8 is refused here, never rewritten into another name.
    let user = match last(&pairs, "user") {
        Some(u) => Some(
            std::str::from_utf8(u)
                .map_err(|_| url_refused("Username is not valid UTF-8 string"))?
                .to_owned(),
        ),
        None => None,
    };
    let path =
        String::from_utf8(bytes).map_err(|_| url_refused("Socket path is not valid UTF-8"))?;
    // A unix-socket URL carries its password in `?pass=` (the userinfo of a unix URL is not read):
    // the decoded value moves out of the query pairs, uncopied.
    let secret = pairs
        .iter()
        .rposition(|(k, _)| k.as_slice() == b"pass")
        .map(|at| pairs.swap_remove(at).1)
        .filter(|p| !p.is_empty());
    Ok(Target {
        addr: format!("unix:{path}"),
        host: String::new(),
        tls: false,
        auth: secret.map(|p| (user, p)),
        db,
    })
}

#[cfg(test)]
#[path = "tests/target_tests.rs"]
mod tests;
