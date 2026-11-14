// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold-path failure formatting kept out of line from request-path modules (`resp`, `store`).

use busbar_plugin_sdk::secure::SecureVec;

#[cold]
pub(crate) fn lossy_line(text: &[u8]) -> String {
    format!("{}", String::from_utf8_lossy(text))
}

// Server states that pass by themselves, so the refusal may name them.
const TRANSIENT: [&str; 11] = [
    "LOADING",
    "BUSY",
    "MASTERDOWN",
    "READONLY",
    "NOAUTH",
    "OOM",
    "MISCONF",
    "NOREPLICAS",
    "TRYAGAIN",
    "CLUSTERDOWN",
    "UNKILLABLE",
];

// The fixed text for a server's refusal of AUTH: the server or a proxy may echo the credentials in its own. The
// leading words are the ones `RedisError::is_handshake_config` and `taints_connection` read.
// The text itself is wiped when it is dropped here.
#[cold]
pub(crate) fn auth_refusal(answer: String) -> String {
    let answer = SecureVec::from(answer.into_bytes());
    let answer = std::str::from_utf8(&answer).unwrap_or_default();
    let code = answer.split(' ').next().unwrap_or("");
    if let Some(known) = TRANSIENT.iter().find(|known| **known == code) {
        return format!("{known} the server could not process AUTH");
    }
    let fixed = if code == "WRONGPASS" {
        "WRONGPASS the server refused the configured credentials"
    } else if code == "NOPERM" {
        "NOPERM the server denied AUTH"
    } else if answer.starts_with("ERR AUTH") {
        "ERR AUTH the server has no password configured for this user"
    } else if answer.starts_with("ERR unknown command") {
        "ERR AUTH is not available on this server"
    } else {
        "ERR the server refused AUTH"
    };
    fixed.to_owned()
}

#[cold]
pub(crate) fn unavailable_in(
    op: &str,
    why: &dyn std::fmt::Display,
) -> busbar_plugin_sdk::fail::Fail {
    busbar_plugin_sdk::fail::Fail::failed_because(
        busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
        format!("valkey {op}: {why}"),
    )
}

#[cold]
pub(crate) fn as_unavailable(fail: busbar_plugin_sdk::fail::Fail) -> busbar_plugin_sdk::fail::Fail {
    busbar_plugin_sdk::fail::Fail::failed_because(
        busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
        fail.text().to_owned(),
    )
}

// Lossy UTF-8 plus control-char escaping so untrusted server bytes never reach logs or terminals raw.
#[cold]
pub(crate) fn printable(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for c in String::from_utf8_lossy(bytes).chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

#[cold]
pub(crate) fn limit_in(op: &str, why: &dyn std::fmt::Display) -> busbar_plugin_sdk::fail::Fail {
    busbar_plugin_sdk::fail::Fail::failed_because(
        busbar_plugin_sdk::fail::failed::F_LIMIT,
        format!("valkey {op}: {why}"),
    )
}

#[cold]
pub(crate) fn config_in(op: &str, why: &dyn std::fmt::Display) -> busbar_plugin_sdk::fail::Fail {
    busbar_plugin_sdk::fail::Fail::refused_because(
        busbar_plugin_sdk::fail::refused::R_CONFIG,
        format!("valkey {op}: {why}"),
    )
}
