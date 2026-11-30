// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (`resp`, `store`): failure text the request path
//! needs only when something already went wrong, written out of line.

/// One chunk of a server error line as refusal text: the valid run is kept, and an invalid run becomes one
/// U+FFFD, exactly as `String::from_utf8_lossy` replaces it. The request path owns the walk over the line's
/// chunks; this cold part only appends one.
#[cold]
pub(crate) fn lossy_chunk(out: &mut String, valid: &str, invalid: bool) {
    out.push_str(valid);
    if invalid {
        out.push(char::REPLACEMENT_CHARACTER);
    }
}

/// A FAILED F_UNAVAILABLE answer naming the op and why: the connection or the script did not answer, so the
/// outcome of a commit is unknown (core resolves it by readback). Never a byte that crossed the connection.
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

/// Bytes the server chose (a setting's value, a client list entry, a key name) as text an operator reads: invalid
/// UTF-8 replaced and every control character escaped, as a server error line is, so no byte that crossed the
/// connection reaches a terminal or a log line raw.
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

/// A FAILED F_LIMIT answer naming the op and why: a reply no budget holds, the same on every retry.
#[cold]
pub(crate) fn limit_in(op: &str, why: &dyn std::fmt::Display) -> busbar_plugin_sdk::fail::Fail {
    busbar_plugin_sdk::fail::Fail::failed_because(
        busbar_plugin_sdk::fail::failed::F_LIMIT,
        format!("valkey {op}: {why}"),
    )
}
