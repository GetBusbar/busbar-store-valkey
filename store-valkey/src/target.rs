// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Valkey URL parser matching `redis` crate URL rules over a wiping buffer.
//! `rediss://`/`valkeys://` require TLS; `#insecure` is refused (BUSBAR-3143); all other TLS policy defers to core.
//! Parses in place over `SecureVec` so credentials never sit in plain `url::Url` buffers.

use crate::resp::{ErrorKind, RedisError, RedisResult};
use busbar_plugin_sdk::secure::SecureVec;
use std::fmt::Write as _;

#[derive(Clone)]
pub(crate) struct Target {
    pub(crate) addr: String,
    // TLS SNI hostname (empty for unix sockets).
    pub(crate) host: String,
    pub(crate) tls: bool,
    pub(crate) auth: Option<(Option<String>, SecureVec)>,
    pub(crate) db: i64,
}

impl std::fmt::Debug for Target {
    // Redact password.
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

fn insecure_refused(host: &str) -> RedisError {
    RedisError::refused(format!(
        "BUSBAR-3143: #insecure is no longer read: busbar, not the store URL, decides certificate \
         verification. Remove #insecure. Then either make the server verifiable (its CA under \
         advanced.tls.trust_anchors, or pin its key under advanced.tls.destinations, match: \
         {host}, verify: pin), or accept the risk with insecure_transport: {{ accept: \
         unverified_tls, reason: \"<why>\" }} on this instance."
    ))
}

fn url_refused(why: &'static str) -> RedisError {
    RedisError::from((ErrorKind::InvalidClientConfig, why))
}

fn percent_decode_utf8(s: &str) -> Option<String> {
    percent_encoding::percent_decode_str(s)
        .decode_utf8()
        .ok()
        .map(std::borrow::Cow::into_owned)
}

const SCHEMES: [&str; 7] = [
    "redis",
    "rediss",
    "valkey",
    "valkeys",
    "redis+unix",
    "valkey+unix",
    "unix",
];

enum Host {
    Domain(String),
    Ipv6(std::net::Ipv6Addr),
}

struct Parts<'a> {
    scheme: &'a str,
    user: &'a str,
    password: &'a str,
    host: Option<Host>,
    port: Option<u16>,
    path: Option<Vec<&'a str>>,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

// WHATWG URL preprocessing into SecureVec: trim C0/space ends and strip internal ASCII tabs/newlines.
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

// Form-decode into SecureVec so `?pass=` values are wiped on drop.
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

fn last<'p>(pairs: &'p [(SecureVec, SecureVec)], name: &str) -> Option<&'p SecureVec> {
    pairs
        .iter()
        .rev()
        .find(|(k, _)| k.as_slice() == name.as_bytes())
        .map(|(_, v)| v)
}

// Reject unknown query params; withhold the param name if the URL may carry a password
// (an unencoded '?' in a password splits userinfo and can leak password text into query names).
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

// '@' in the query suggests an unencoded '?' inside the password split userinfo.
fn query_has_at(query: Option<&str>) -> bool {
    query.is_some_and(|q| q.contains('@'))
}

// Accept redis-rs protocol values (`2`/`resp2`/`3`/`resp3`); the store always speaks RESP2.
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

// Percent-decode into SecureVec (never expands); validate UTF-8 after other URL checks.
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
            .ok()
            .filter(|db| *db >= 0 && *db <= i64::from(i32::MAX))
            .ok_or_else(|| url_refused("Invalid database number"))?,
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
    let db = match last(&pairs, "db") {
        Some(db) => std::str::from_utf8(db)
            .ok()
            .and_then(|db| db.parse::<i64>().ok())
            .filter(|db| *db >= 0 && *db <= i64::from(i32::MAX))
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
    // Unix URLs carry passwords in ?pass= (not userinfo); move out without copying.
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
