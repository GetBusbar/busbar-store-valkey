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

use crate::resp::{ErrorKind, RedisError, RedisResult};
use busbar_plugin_abi::secure::SecureVec;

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

/// Every query parameter a URL form reads is named in `known`; any other one is REFUSED (the
/// upstream driver ignored it silently, which would leave an operator believing a setting applied).
/// The parameter's name is echoed only when the URL carries no password: a password written
/// unencoded can split at `?` and arrive here as a "name" (one holding the `@` that ended it).
fn check_query(url: &url::Url, known: &[&str], has_secret: bool) -> RedisResult<()> {
    match url
        .query_pairs()
        .find(|(k, _)| !known.contains(&k.as_ref()))
    {
        None => Ok(()),
        Some((k, _)) if has_secret || k.contains('@') || query_has_at(url) => Err(url_refused(
            "an unknown URL parameter is not supported (its name is withheld: the URL carries a password)",
        )),
        Some((k, _)) => Err(RedisError::from((
            ErrorKind::InvalidClientConfig,
            "URL parameter is not supported by this store",
            k.into_owned(),
        ))),
    }
}

/// The raw query holds an `@`: the sign that a password written unencoded split the userinfo at
/// `?`, so every name and value in the query may be password text.
fn query_has_at(url: &url::Url) -> bool {
    url.query().is_some_and(|q| q.contains('@'))
}

/// The upstream driver's `protocol=` query check (`2`/`resp2`/`3`/`resp3`). The store speaks
/// RESP2 whatever it says: every reply it reads converts the same either way.
fn check_protocol(url: &url::Url) -> RedisResult<()> {
    match url.query_pairs().filter(|(k, _)| k == "protocol").last() {
        None => Ok(()),
        Some((_, p)) if matches!(p.as_ref(), "2" | "resp2" | "3" | "resp3") => Ok(()),
        Some((_, _)) if query_has_at(url) => Err(url_refused(
            "Invalid protocol version (its value is withheld: the URL may carry a password)",
        )),
        Some((_, p)) => Err(RedisError::from((
            ErrorKind::InvalidClientConfig,
            "Invalid protocol version",
            p.into_owned(),
        ))),
    }
}

/// The URL's password, percent-decoded in place into a wiping buffer (decoding never lengthens it, so
/// the buffer is sized once and truncated); `Err` when it is not UTF-8 (the upstream driver's refusal,
/// reported after the URL's other checks). The refused bytes wipe as the buffer drops.
fn password(url: &url::Url) -> Result<Option<SecureVec>, &'static str> {
    match url.password() {
        None | Some("") => Ok(None),
        Some(p) => {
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
    }
}

/// Parse a Valkey URL exactly as the upstream driver reads it: `redis://[user[:password]@]host[:port][/db]`,
/// `rediss://` for TLS (its `#insecure` fragment is refused: BUSBAR-3143), the `valkey://` / `valkeys://`
/// spellings, and the unix-socket URLs `unix://`, `redis+unix://`, `valkey+unix://` (`?db=`, `?user=`, `?pass=`).
///
/// # Errors
/// The upstream driver's own refusal text, or the store's (BUSBAR-3143); never the password.
pub(crate) fn parse_target(input: &str) -> RedisResult<Target> {
    let url = url::Url::parse(input)
        .ok()
        .filter(|u| {
            matches!(
                u.scheme(),
                "redis" | "rediss" | "valkey" | "valkeys" | "redis+unix" | "valkey+unix" | "unix"
            )
        })
        .ok_or_else(|| url_refused("Redis URL did not parse"))?;
    if matches!(url.scheme(), "unix" | "redis+unix" | "valkey+unix") {
        return parse_unix(&url);
    }
    let secret = password(&url);
    let host = match url.host() {
        Some(url::Host::Domain(d)) => d.to_string(),
        Some(url::Host::Ipv4(v4)) => v4.to_string(),
        Some(url::Host::Ipv6(v6)) => v6.to_string(),
        None => return Err(url_refused("Missing hostname")),
    };
    if host == "0.0.0.0" || host == "::" {
        return Err(url_refused(
            "Cannot connect to a wildcard address (0.0.0.0 or ::)",
        ));
    }
    let port = url.port().unwrap_or(6379);
    let tls = matches!(url.scheme(), "rediss" | "valkeys");
    match url.fragment() {
        None => {}
        Some("insecure") => return Err(insecure_refused(&host)),
        Some(_) => return Err(url_refused("a URL fragment is not supported")),
    }
    check_protocol(&url)?;
    check_query(
        &url,
        &["protocol"],
        url.password().is_some()
            || url
                .query_pairs()
                .any(|(key, _)| matches!(key.as_ref(), "pass" | "password")),
    )?;
    let db = match url.path().trim_matches('/') {
        "" => 0,
        path => path
            .parse::<i64>()
            .map_err(|_| url_refused("Invalid database number"))?,
    };
    let user = if url.username().is_empty() {
        None
    } else {
        Some(
            percent_decode_utf8(url.username())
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

/// A unix-socket URL, as the upstream driver read it: its path, and `db` / `user` / `pass` from
/// the query.
fn parse_unix(url: &url::Url) -> RedisResult<Target> {
    let path = url
        .to_file_path()
        .map_err(|()| url_refused("Missing path"))?;
    let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
    let db = match query.get("db") {
        Some(db) => db
            .parse::<i64>()
            .map_err(|_| url_refused("Invalid database number"))?,
        None => 0,
    };
    check_protocol(url)?;
    check_query(
        url,
        &["db", "user", "pass", "protocol"],
        query.contains_key("pass") || query.contains_key("password"),
    )?;
    let user = query.get("user").map(|u| u.to_string());
    // A unix-socket URL carries its password in `?pass=` (the userinfo of a unix URL is not read).
    let secret = query
        .get("pass")
        .filter(|p| !p.is_empty())
        .map(|p| SecureVec::from(p.as_bytes()));
    Ok(Target {
        addr: format!("unix:{}", path.display()),
        host: String::new(),
        tls: false,
        auth: secret.map(|p| (user, p)),
        db,
    })
}

#[cfg(test)]
#[path = "tests/target_tests.rs"]
mod tests;
