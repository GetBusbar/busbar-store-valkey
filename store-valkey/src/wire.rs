// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-managed connection wrapper (`need::Conn`) and unread reply buffer.

use busbar_plugin_sdk::host::{Digest, Hash, HostExt};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::conn::Conn;
use busbar_plugin_sdk::typed::{Ctx, NeedErr};
use std::fmt;

const READ_MAX: u32 = 64 * 1024;

// The largest command one write can carry: the SDK refuses a step over 16 MiB, its own record heads included.
pub(crate) const WRITE_MAX: usize = (16 << 20) - 4096;

// Fixed error text naming the failed step; never includes bytes from the wire.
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

enum Io {
    Host(Conn, Ctx<'static>),
    #[cfg(test)]
    Socket(std::net::TcpStream),
}

// Any connection not proven clean is discarded so the host closes rather than pools it.
pub(crate) struct Wire {
    conn: Option<Io>,
    input: SecureVec,
    clean: bool,
    pooled: u64,
    // Host steps spent: one for each write and each read.
    steps: u64,
}

impl fmt::Debug for Wire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wire").field("clean", &self.clean).finish()
    }
}

impl Wire {
    pub(crate) fn new(cx: Ctx<'static>, conn: Conn, pooled: u64) -> Self {
        Self {
            conn: Some(Io::Host(conn, cx)),
            input: SecureVec::new(),
            clean: true,
            pooled,
            steps: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn socket(stream: std::net::TcpStream) -> Self {
        Self {
            conn: Some(Io::Socket(stream)),
            input: SecureVec::new(),
            clean: true,
            pooled: 0,
            steps: 0,
        }
    }

    pub(crate) fn pooled(&self) -> u64 {
        self.pooled
    }

    pub(crate) fn steps(&self) -> u64 {
        self.steps
    }

    pub(crate) fn discard(&mut self) {
        self.clean = false;
        self.input.clear();
        self.input.shrink_when_empty(0);
    }

    // Unexpected trailing bytes after a reply taint the connection so it is not pooled.
    pub(crate) fn finish_reply(&mut self) {
        if self.input.is_empty() {
            self.input.shrink_when_empty(READ_MAX as usize);
        } else {
            self.discard();
        }
    }

    pub(crate) fn is_clean(&self) -> bool {
        self.clean
    }

    pub(crate) fn sha1(&self, data: &[u8]) -> Option<[u8; 20]> {
        let Some(Io::Host(_, cx)) = &self.conn else {
            return None;
        };
        let mut digest = Digest::empty();
        cx.services()
            .digest_into(Hash::Sha1, data, &mut digest)
            .ok()?;
        <[u8; 20]>::try_from(digest.as_slice()).ok()
    }

    pub(crate) async fn write_all(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        if !self.clean {
            return Err(WireError("write: the connection was discarded".into()));
        }
        for chunk in bytes.chunks(WRITE_MAX) {
            self.steps = self.steps.saturating_add(1);
            match self.conn.as_mut() {
                Some(Io::Host(conn, cx)) => cx
                    .write(conn, chunk)
                    .await
                    .map_err(|e| WireError::step("write", e))?,
                #[cfg(test)]
                Some(Io::Socket(stream)) => std::io::Write::write_all(stream, chunk)
                    .map_err(|_| WireError::step("write", NeedErr::Closed))?,
                None => return Err(WireError("write: the connection is closed".into())),
            }
        }
        Ok(())
    }

    pub(crate) async fn fill(&mut self) -> Result<usize, WireError> {
        if !self.clean {
            return Err(WireError("read: the connection was discarded".into()));
        }
        self.steps = self.steps.saturating_add(1);
        let before = self.input.len();
        match self.conn.as_mut() {
            Some(Io::Host(conn, cx)) => {
                // read_into appends in place and wipes any buffer it outgrows.
                cx.read_into(conn, READ_MAX, &mut self.input)
                    .await
                    .map_err(|e| WireError::step("read", e))?;
            }
            #[cfg(test)]
            Some(Io::Socket(stream)) => {
                let mut chunk = [0u8; 4096];
                let n = std::io::Read::read(stream, &mut chunk)
                    .map_err(|_| WireError::step("read", NeedErr::Closed))?;
                self.input
                    .extend(&chunk[..n])
                    .map_err(|_| WireError("read: over a limit".into()))?;
            }
            None => return Err(WireError("read: the connection is closed".into())),
        }
        Ok(self.input.len() - before)
    }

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

    pub(crate) async fn close(mut self) {
        if let Some(Io::Host(conn, cx)) = self.conn.take() {
            let _ = cx.close(conn, self.clean).await;
        }
    }
}

pub(crate) struct Input<'a> {
    bytes: &'a mut SecureVec,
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
