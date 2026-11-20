// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (`resp`, `store`): failure text the request path
//! needs only when something already went wrong, written out of line.

/// A server error line as refusal text, invalid UTF-8 replaced, owned by the error that carries it.
#[cold]
pub(crate) fn lossy_line(text: &[u8]) -> String {
    format!("{}", String::from_utf8_lossy(text))
}

/// A FAILED F_UNAVAILABLE answer naming the op and why: the connection or the script did not answer, so the
/// outcome of a commit is unknown (core resolves it by readback). Never a byte that crossed the connection.
#[cold]
pub(crate) fn unavailable_in(
    op: &str,
    why: &dyn std::fmt::Display,
) -> busbar_plugin_abi::fail::Fail {
    busbar_plugin_abi::fail::Fail::failed_because(
        busbar_plugin_abi::fail::failed::F_UNAVAILABLE,
        format!("valkey {op}: {why}"),
    )
}
