// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CONNECTION'S BYTES: one host connection (`need::Conn`, scoped to the chain that opened it) and the
//! buffer its replies arrive in, plus the wiping buffer a command is encoded into. The store holds no socket and
//! no TLS stack: the host dials, secures, pools and times out every connection (IF §6.1, §13); this module only
//! writes and reads through the Need steps.
//!
//! Off the request path in the sense of the lints: the per-op modules (`resp`, `store`) carry the marker, this
//! one is the plain byte plumbing under them.

use busbar_plugin_abi::need::need::{self, NeedErr};
use std::fmt;
use zeroize::Zeroize;

/// The most one READ step is asked for (the host clamps it to its own bound).
const READ_MAX: u32 = 64 * 1024;

/// A failed connection step: a fixed sentence naming the step, never bytes that crossed the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WireError(pub(crate) String);

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WireError {}

impl WireError {
    pub(crate) fn step(step: &str, e: NeedErr) -> Self {
        let why = match e {
            NeedErr::Denied => "denied by policy",
            NeedErr::Unavailable => "unavailable",
            NeedErr::Timeout => "timed out",
            NeedErr::Absent => "absent",
            NeedErr::Taken => "taken",
            NeedErr::Limit => "over a limit",
            NeedErr::Tls => "the TLS handshake or certificate failed",
            NeedErr::Closed => "closed by the peer",
            NeedErr::Skipped => "skipped",
            NeedErr::Invalid => "invalid",
        };
        Self(format!("{step}: {why}"))
    }
}

/// A byte buffer that wipes what it held when it is dropped and whenever it outgrows an allocation: a command
/// may carry a password, a stored value or a record, and none of it stays behind in freed memory.
pub(crate) struct Wiping {
    pub(crate) bytes: Vec<u8>,
}

impl Wiping {
    pub(crate) fn with_capacity(n: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(n),
        }
    }

    pub(crate) fn extend_from_slice(&mut self, more: &[u8]) {
        if self.bytes.capacity() - self.bytes.len() < more.len() {
            let want = self
                .bytes
                .len()
                .saturating_add(more.len())
                .max(self.bytes.capacity().saturating_mul(2));
            let mut grown = Vec::with_capacity(want);
            grown.extend_from_slice(&self.bytes);
            self.bytes.zeroize();
            self.bytes = grown;
        }
        self.bytes.extend_from_slice(more);
    }
}

impl std::ops::Deref for Wiping {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::ops::DerefMut for Wiping {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

impl Drop for Wiping {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for Wiping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Wiping([REDACTED])")
    }
}

/// The connection of one op: the host's `Conn` and the bytes read so far and not yet consumed. A connection the
/// op could not prove clean is discarded, so the host never pools it for the next op.
/// What the bytes travel over: the host's connection, or (tests only) a socket to a disposable server.
enum Io {
    Host(need::Conn),
    #[cfg(test)]
    Tcp(std::net::TcpStream),
}

pub(crate) struct Wire {
    conn: Option<Io>,
    /// Bytes read from the server, not yet consumed by a reply.
    input: Wiping,
    clean: bool,
    pooled: u64,
}

impl fmt::Debug for Wire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wire").field("clean", &self.clean).finish()
    }
}

impl Wire {
    pub(crate) fn new(conn: need::Conn, pooled: u64) -> Self {
        Self {
            conn: Some(Io::Host(conn)),
            input: Wiping::with_capacity(4096),
            clean: true,
            pooled,
        }
    }

    /// A wire over a socket to a disposable server (tests only; the shipped store only ever holds the host's).
    #[cfg(test)]
    pub(crate) fn tcp(stream: std::net::TcpStream) -> Self {
        Self {
            conn: Some(Io::Tcp(stream)),
            input: Wiping::with_capacity(4096),
            clean: true,
            pooled: 0,
        }
    }

    /// The pooled-connection id the host answered (per-connection state is keyed on it).
    pub(crate) fn pooled(&self) -> u64 {
        self.pooled
    }

    /// Not kept for the next op: the host closes it instead of pooling it.
    pub(crate) fn discard(&mut self) {
        self.clean = false;
    }

    /// Whether the op left the connection fit for the pool.
    pub(crate) fn is_clean(&self) -> bool {
        self.clean
    }

    /// Write every byte of `bytes`.
    pub(crate) async fn write_all(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        match self.conn.as_mut() {
            Some(Io::Host(conn)) => need::write(conn, bytes)
                .await
                .map_err(|e| WireError::step("write", e)),
            #[cfg(test)]
            Some(Io::Tcp(stream)) => {
                use std::io::Write;
                stream
                    .write_all(bytes)
                    .map_err(|_| WireError("write: the socket failed".into()))
            }
            None => Err(WireError("write: the connection is closed".into())),
        }
    }

    /// Read what has arrived, appending it to the buffer; the bytes added (0 = the server closed).
    pub(crate) async fn fill(&mut self) -> Result<usize, WireError> {
        let before = self.input.bytes.len();
        match self.conn.as_mut() {
            Some(Io::Host(conn)) => {
                // `read_into` appends in place and wipes any block it outgrows (IF §6.3, I11).
                need::read_into(conn, READ_MAX, &mut self.input.bytes)
                    .await
                    .map_err(|e| WireError::step("read", e))?;
            }
            #[cfg(test)]
            Some(Io::Tcp(stream)) => {
                use std::io::Read;
                let mut chunk = vec![0; READ_MAX as usize];
                let n = stream
                    .read(&mut chunk)
                    .map_err(|_| WireError("read: the socket failed".into()))?;
                self.input.bytes.extend_from_slice(&chunk[..n]);
            }
            None => return Err(WireError("read: the connection is closed".into())),
        }
        Ok(self.input.bytes.len() - before)
    }

    /// The buffered input, for a reply to be measured, parsed and drained in place.
    pub(crate) fn input<R>(&mut self, f: impl FnOnce(&mut Input<'_>) -> R) -> R {
        let mut view = Input {
            bytes: &mut self.input,
            drained: 0,
        };
        let out = f(&mut view);
        let drained = view.drained;
        self.input.consume(drained);
        out
    }

    /// Give the connection back: pooled when the op left it clean, closed otherwise.
    pub(crate) async fn close(mut self) {
        if let Some(Io::Host(conn)) = self.conn.take() {
            // CLOSE never fails (IF §6.1); a failure here changes nothing for the caller.
            let _ = need::close(conn, self.clean).await;
        }
    }
}

impl Wiping {
    /// Drop the first `n` bytes, wiping the room they held.
    fn consume(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        let n = n.min(self.bytes.len());
        self.bytes.copy_within(n.., 0);
        let keep = self.bytes.len() - n;
        self.bytes[keep..].zeroize();
        self.bytes.truncate(keep);
    }
}

/// The unread bytes of a connection: a view that can be sliced and drained (`drain(..n)` marks the first `n`
/// bytes consumed once the view is released).
pub(crate) struct Input<'a> {
    bytes: &'a mut Wiping,
    drained: usize,
}

impl Input<'_> {
    pub(crate) fn drain(&mut self, range: std::ops::RangeTo<usize>) {
        self.drained = self.drained.saturating_add(range.end);
    }

    fn live(&self) -> &[u8] {
        &self.bytes[self.drained.min(self.bytes.len())..]
    }
}

impl std::ops::Deref for Input<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.live()
    }
}
