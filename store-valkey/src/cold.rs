// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (`resp`, `v4`): failure text the request path
//! needs only when something already went wrong, written out of line.

use busbar_contract::abi::sdk::conn::ConnFailure;

/// A connector failure's text, owned by the error that carries it.
#[cold]
pub(crate) fn failure_text(e: &ConnFailure) -> String {
    e.to_string()
}

/// A server error line as text, invalid UTF-8 replaced, owned by the error that carries it.
#[cold]
pub(crate) fn lossy_line(text: &[u8]) -> String {
    String::from_utf8_lossy(text).into_owned()
}
