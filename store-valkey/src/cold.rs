// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (`resp`, `store`): failure text the request path
//! needs only when something already went wrong, written out of line.

/// A server error line as refusal text, invalid UTF-8 replaced, owned by the error that carries it.
#[cold]
pub(crate) fn lossy_line(text: &[u8]) -> String {
    String::from_utf8_lossy(text).into_owned()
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
pub(crate) fn limit_in(op: &str, why: &dyn std::fmt::Display) -> busbar_plugin_abi::fail::Fail {
    busbar_plugin_abi::fail::Fail::failed_because(
        busbar_plugin_abi::fail::failed::F_LIMIT,
        format!("valkey {op}: {why}"),
    )
}

/// Crash injection for the native conformance subject (M17, `Subject::interrupt_next_commit`): a test arms the NEXT
/// commit on one dataset to be cut after a number of its native writes, as a killed process or a lost connection
/// cuts it. A commit's one native write is its `EVALSHA` of `commit.lua` (the script runs whole on the server's one
/// thread): a cut before it sends nothing, a cut after it loses only the answer. Outside `cfg(test)` nothing can arm
/// one and every commit runs whole.
pub(crate) struct Cut(Option<usize>);

impl Cut {
    /// The cut armed for this dataset's next commit; taking it disarms it.
    #[inline(never)]
    pub(crate) fn take(dataset: [u8; 16]) -> Self {
        #[cfg(test)]
        let armed = crate::cut::take(dataset);
        #[cfg(not(test))]
        let armed = {
            let _ = dataset;
            None
        };
        Self(armed)
    }

    /// The commit is about to make its next native write (after the last: to answer). FAILED when it is cut here,
    /// every write the cut was armed with having been made.
    #[inline(never)]
    pub(crate) fn at(&mut self) -> Result<(), busbar_plugin_abi::fail::Fail> {
        match &mut self.0 {
            Some(0) => Err(busbar_plugin_abi::fail::Fail::failed_because(
                busbar_plugin_abi::fail::failed::F_UNAVAILABLE,
                "the commit was cut by the test's crash injection",
            )),
            Some(left) => {
                *left -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }
}
