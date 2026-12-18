// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A RESP2 client over the host's connector: the subset of the Valkey protocol this store speaks,
//! sans-IO. Every byte goes out and comes back through the op's one connection (the [`Wire`] over the
//! host's `need::Conn`); this module only encodes commands, parses replies and converts them to Rust values.
//! No socket, no TLS stack and no runtime of its own: the host's connector owns all three.
//!
//! Commands use the host-owned connection; atomic persistence is published by the store's scripts.

use std::fmt::{self, Write as _};

use crate::wire::{Wire, WireError};
use busbar_plugin_sdk::secure::SecureVec;

/// Decimal digits and sign for the widest integer this module writes.
const DECIMAL_CAPACITY: usize = 40;

/// An integer formatted in decimal on the stack.
struct Decimal {
    bytes: [u8; DECIMAL_CAPACITY],
    len: usize,
}

impl Decimal {
    fn new(n: impl fmt::Display) -> Self {
        use std::io::Write as _;
        let mut bytes = [0; DECIMAL_CAPACITY];
        let mut rest: &mut [u8] = &mut bytes;
        // Every integer this module frames fits the 40 bytes, so the write never runs short.
        let _ = write!(rest, "{n}");
        let len = DECIMAL_CAPACITY - rest.len();
        Self { bytes, len }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// What kind of failure a [`RedisError`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErrorKind {
    /// A reply that does not convert to the type asked for.
    TypeError,
    /// A reply that does not parse as RESP.
    Parse,
    /// A connection string that does not parse.
    InvalidClientConfig,
}

/// A failure's detail: the caller's own text, a fixed sentence, or a fixed lead naming the shape
/// of the reply that did not convert (never its content).
#[derive(Debug, Clone)]
pub(crate) enum Detail {
    Owned(String),
    Fixed(&'static str),
    Shape(&'static str, &'static str),
}

impl fmt::Display for Detail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Detail::Owned(text) => f.write_str(text),
            Detail::Fixed(text) => f.write_str(text),
            Detail::Shape(lead, shape) => {
                f.write_str(lead)?;
                f.write_str(shape)
            }
        }
    }
}

#[derive(Debug, Clone)]
enum Repr {
    Allocation,
    Limit(&'static str),
    General(ErrorKind, &'static str, Option<Detail>),
    Server(String),
    Io(String),
    /// The store's own refusal, its text verbatim (no `- Kind` suffix).
    Refused(String),
}

/// A command's failure. Its text is the upstream driver's shape (`desc - Kind: detail`), so the
/// store's error strings read as they did.
#[derive(Debug, Clone)]
pub(crate) struct RedisError {
    repr: Repr,
}

impl RedisError {
    pub(crate) fn allocation() -> Self {
        Self {
            repr: Repr::Allocation,
        }
    }

    pub(crate) fn is_allocation(&self) -> bool {
        matches!(self.repr, Repr::Allocation)
    }

    fn limit(what: &'static str) -> Self {
        Self {
            repr: Repr::Limit(what),
        }
    }

    pub(crate) fn is_limit(&self) -> bool {
        matches!(self.repr, Repr::Limit(_))
    }

    /// A connector failure: its sentence, taken as it is.
    #[must_use]
    pub(crate) fn io(e: WireError) -> Self {
        Self {
            repr: Repr::Io(e.0),
        }
    }

    /// The store's own refusal (a script the server lost, a refused URL form): `text` reads verbatim, in the
    /// siblings' `<op>: <reason>` shape.
    #[must_use]
    pub(crate) fn refused(text: impl Into<String>) -> Self {
        Self {
            repr: Repr::Refused(text.into()),
        }
    }

    /// Whether this is a store refusal ([`RedisError::refused`]), which reaches the caller as
    /// written.
    #[must_use]
    pub(crate) fn is_refusal(&self) -> bool {
        matches!(self.repr, Repr::Refused(_))
    }

    /// Whether this is a permanent capability denial: the server definitively said it cannot
    /// or will not execute this command. Transient server errors (`LOADING`, `BUSY`, `OOM`,
    /// `MASTERDOWN`, `READONLY`, `NOAUTH`) are **not** capability denials.
    #[must_use]
    pub(crate) fn is_capability_denial(&self) -> bool {
        let text = match &self.repr {
            Repr::Server(t) => t.as_str(),
            _ => return false,
        };
        text.starts_with("NOPERM")
            || text.starts_with("ERR unknown command")
            || text.starts_with("ERR unknown subcommand")
            || text.starts_with("ERR wrong number of arguments")
    }

    /// Whether this server error means the connection can no longer serve clean ops (unauthenticated,
    /// read-only replica, or server down) and must be discarded rather than pooled.
    pub(crate) fn taints_connection(&self) -> bool {
        let text = match &self.repr {
            Repr::Server(t) => t.as_str(),
            _ => return false,
        };
        text.starts_with("NOAUTH") || text.starts_with("READONLY") || text.starts_with("MASTERDOWN")
    }

    /// Whether this server error during handshake is a permanent auth or database config refusal.
    pub(crate) fn is_handshake_config(&self) -> bool {
        let text = match &self.repr {
            Repr::Server(t) => t.as_str(),
            _ => return false,
        };
        text.starts_with("WRONGPASS")
            || text.starts_with("NOPERM")
            || text.starts_with("ERR AUTH")
            || text.starts_with("ERR DB index is out of range")
    }

    /// Whether the server answered `NOSCRIPT`: an `EVALSHA` whose script it does not hold (nothing
    /// ran).
    pub(crate) fn is_noscript(&self) -> bool {
        matches!(&self.repr, Repr::Server(text) if text.starts_with("NOSCRIPT"))
    }

    /// Whether the failure's text holds `needle`, read in place (a script's deliberate error code).
    pub(crate) fn mentions(&self, needle: &str) -> bool {
        match &self.repr {
            Repr::Allocation => false,
            Repr::General(_, desc, detail) => {
                desc.contains(needle)
                    || match detail {
                        None => false,
                        Some(Detail::Owned(text)) => text.contains(needle),
                        Some(Detail::Fixed(text)) => text.contains(needle),
                        Some(Detail::Shape(lead, shape)) => {
                            lead.contains(needle) || shape.contains(needle)
                        }
                    }
            }
            Repr::Limit(text) => text.contains(needle),
            Repr::Server(text) | Repr::Io(text) | Repr::Refused(text) => text.contains(needle),
        }
    }

    /// A server error reply. Its text is kept as the server sent it; control characters are
    /// escaped where it is written out (Display), never echoed raw.
    fn server(text: String) -> Self {
        Self {
            repr: Repr::Server(text),
        }
    }

    pub(crate) fn type_error(what: Detail) -> Self {
        Self {
            repr: Repr::General(
                ErrorKind::TypeError,
                "Response was of incompatible type",
                Some(what),
            ),
        }
    }
}

impl From<(ErrorKind, &'static str)> for RedisError {
    fn from((kind, desc): (ErrorKind, &'static str)) -> Self {
        Self {
            repr: Repr::General(kind, desc, None),
        }
    }
}

impl From<(ErrorKind, &'static str, String)> for RedisError {
    fn from((kind, desc, detail): (ErrorKind, &'static str, String)) -> Self {
        Self {
            repr: Repr::General(kind, desc, Some(Detail::Owned(detail))),
        }
    }
}

impl fmt::Display for RedisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.repr {
            Repr::Allocation => f.write_str("command encoding exceeds an allocation limit"),
            Repr::Limit(text) => write!(f, "invalid RESP reply - {:?}: {text}", ErrorKind::Parse),
            Repr::General(kind, desc, detail) => {
                write!(f, "{desc} - {kind:?}")?;
                match detail {
                    Some(d) => write!(f, ": {d}"),
                    None => Ok(()),
                }
            }
            Repr::Server(t) => {
                for c in t.chars() {
                    if c.is_control() {
                        write!(f, "{}", c.escape_default())?;
                    } else {
                        f.write_char(c)?;
                    }
                }
                Ok(())
            }
            Repr::Io(t) | Repr::Refused(t) => f.write_str(t),
        }
    }
}

impl std::error::Error for RedisError {}

/// A command's result.
pub(crate) type RedisResult<T> = Result<T, RedisError>;

/// One RESP2 reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    /// The null bulk string or array.
    Nil,
    /// An integer.
    Int(i64),
    /// A bulk string.
    Data(Vec<u8>),
    /// A simple string (`+OK`).
    Status(String),
    /// An array.
    Array(Vec<Value>),
    /// An error reply.
    Error(String),
}

/// The deepest array nesting a reply may have; deeper is refused rather than recursed into.
pub(crate) const MAX_REPLY_DEPTH: usize = 32;
/// Maximum complete reply, including framing, accepted from a semi-trusted endpoint.
pub(crate) const MAX_REPLY_BYTES: usize = 512 * 1024 * 1024;
/// Status/error/integer/length lines are never bulk payloads.
const MAX_REPLY_LINE: usize = 64 * 1024;
/// Bound array object overhead as well as encoded bytes.
pub(crate) const MAX_REPLY_ELEMENTS: u64 = 1_000_000;

impl Value {
    /// The reply's kind, for error text: never its content.
    pub(crate) fn shape(&self) -> &'static str {
        match self {
            Value::Nil => "nil",
            Value::Int(_) => "integer",
            Value::Data(_) => "bulk string",
            Value::Status(_) => "status",
            Value::Array(_) => "array",
            Value::Error(_) => "error",
        }
    }
}

/// A CRLF-terminated line at `from`: its text and the offset after the terminator.
pub(crate) fn line(buf: &[u8], from: usize) -> Option<(&[u8], usize)> {
    let rest = buf.get(from..)?;
    let at = rest.windows(2).position(|w| w == b"\r\n")?;
    Some((&rest[..at], from + at + 2))
}

pub(crate) fn bad(what: &'static str) -> RedisError {
    RedisError {
        repr: Repr::General(
            ErrorKind::Parse,
            "invalid RESP reply",
            Some(Detail::Fixed(what)),
        ),
    }
}

pub(crate) fn int(t: &[u8]) -> RedisResult<i64> {
    std::str::from_utf8(t)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("a length or integer is not a number"))
}

/// A bulk or array length: `None` for the null (`-1`, RESP2's only one), an error for any other
/// negative.
pub(crate) fn length(t: &[u8]) -> RedisResult<Option<i64>> {
    match int(t)? {
        -1 => Ok(None),
        n if n < 0 => Err(bad("a negative length other than -1")),
        n => Ok(Some(n)),
    }
}

/// Where a measuring walk of one reply has got to, so a reply that arrives over many fills is
/// measured once, each element looked at once, not again from byte 0 at every fill. Valid only
/// while the buffer it measures only grows; start afresh ([`Frame::within`]) after a reply is
/// drained.
#[derive(Debug)]
struct Frame {
    /// Offset of the next element to measure.
    at: usize,
    /// Elements still to come in each array being walked, outermost first, under the root (the
    /// reply itself, its one element). Held in place: measuring a reply allocates nothing.
    open: [u64; MAX_REPLY_DEPTH + 1],
    /// How many of `open` are in use.
    depth: usize,
    /// Already searched prefix of an incomplete header.
    searched: usize,
    /// Total array entries declared in this frame.
    elements: u64,
    /// The most bytes the reply may hold.
    max_bytes: usize,
    /// Element headers looked at, over every call (tests prove a resumed walk never starts again).
    #[cfg(test)]
    steps: u64,
}

impl Frame {
    /// The walk of one reply of at most `max_bytes` (the instance's budget; the legacy ceiling
    /// where none is set).
    fn within(max_bytes: Option<usize>) -> Self {
        let mut open = [0; MAX_REPLY_DEPTH + 1];
        open[0] = 1;
        Self {
            at: 0,
            open,
            depth: 1,
            searched: 0,
            elements: 0,
            max_bytes: max_bytes.unwrap_or(MAX_REPLY_BYTES),
            #[cfg(test)]
            steps: 0,
        }
    }

    /// Measure on from where the last call stopped: the length of the whole reply at the front of
    /// `buf`, or `None` while `buf` does not hold it yet. Allocates and copies nothing.
    ///
    /// # Errors
    /// Bytes that are not RESP2, an array nested deeper than 32, or a length that overflows.
    fn measure(&mut self, buf: &[u8]) -> RedisResult<Option<usize>> {
        while self.depth > 0 {
            let top = self.depth - 1;
            if self.open[top] == 0 {
                self.depth -= 1;
                continue;
            }
            let Some(&tag) = buf.get(self.at) else {
                return Ok(None);
            };
            #[cfg(test)]
            {
                self.steps += 1;
            }
            if self.at >= self.max_bytes {
                return Err(RedisError::limit("reply exceeds the byte limit"));
            }
            let from = self.at + 1;
            let search = self.searched.max(from);
            let Some((_, next)) = line(buf, search) else {
                if buf.len().saturating_sub(from) > MAX_REPLY_LINE {
                    return Err(RedisError::limit("reply line exceeds the limit"));
                }
                self.searched = buf.len().saturating_sub(1).max(from);
                return Ok(None);
            };
            if next - from > MAX_REPLY_LINE {
                return Err(RedisError::limit("reply line exceeds the limit"));
            }
            if next > self.max_bytes {
                return Err(RedisError::limit("reply exceeds the byte limit"));
            }
            let text = &buf[from..next - 2];
            self.searched = 0;
            let after = match tag {
                b'+' | b'-' => next,
                b':' => {
                    int(text)?;
                    next
                }
                b'$' => match length(text)? {
                    None => next,
                    Some(n) => {
                        let n = usize::try_from(n).map_err(|_| bad("a bulk length overflows"))?;
                        let after = next
                            .checked_add(n)
                            .and_then(|end| end.checked_add(2))
                            .ok_or_else(|| bad("a bulk length overflows"))?;
                        if after > self.max_bytes {
                            return Err(RedisError::limit("reply exceeds the byte limit"));
                        }
                        if buf.len() < after {
                            return Ok(None);
                        }
                        if &buf[after - 2..after] != b"\r\n" {
                            return Err(bad("a bulk string is not terminated"));
                        }
                        after
                    }
                },
                b'*' => {
                    let n = length(text)?;
                    // The root is not an array: the depth is the arrays open above this one.
                    if self.depth > MAX_REPLY_DEPTH {
                        return Err(bad("arrays are nested too deeply"));
                    }
                    if let Some(n) = n.filter(|&n| n > 0) {
                        self.elements = self.elements.saturating_add(n.unsigned_abs());
                        if self.elements > MAX_REPLY_ELEMENTS {
                            return Err(RedisError::limit("reply exceeds the array element limit"));
                        }
                        // This array is one of its parent's elements: counted before its items.
                        self.open[top] -= 1;
                        self.open[self.depth] = n.unsigned_abs();
                        self.depth += 1;
                        self.at = next;
                        continue;
                    }
                    next
                }
                _ => return Err(bad("an unknown reply type")),
            };
            self.open[top] -= 1;
            self.at = after;
        }
        Ok(Some(self.at))
    }
}

/// Parse a reply, resuming `frame`'s measuring walk of `buf`.
fn parse_from(frame: &mut Frame, buf: &[u8]) -> RedisResult<Option<(Value, usize)>> {
    match frame.measure(buf)? {
        None => Ok(None),
        Some(_) => crate::reply::walk(buf, 0, 0),
    }
}

/// Room ahead of a command's arguments for what leads them on the wire, written when the command
/// is sent: its array header (`*`, any `usize`, CRLF) and, for a script call, `EVALSHA <sha> 1
/// <key>` (92 bytes with the store's key).
const ROOM: usize = 128;

/// A command's arguments, encoded as RESP2 bulk strings as they are written, behind room for what
/// leads them: from its first argument to the wire, a command is this one buffer, a script call
/// included. It wipes its bytes when dropped and whenever it outgrows an allocation, as arguments
/// may carry secrets.
pub(crate) struct Args {
    /// `ROOM` bytes of room (the lead right-aligned in it), then the encoded arguments.
    buf: SecureVec,
    /// Encoding failed; no partial command may be submitted.
    failed: bool,
    /// Bulk strings written.
    count: usize,
    /// Bytes the open bulk string still owes (`open` to `close`).
    owed: usize,
}

impl fmt::Debug for Args {
    /// Never the bytes: an argument may be a password or a stored value.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Args([REDACTED])")
    }
}

impl Args {
    pub(crate) fn new() -> Self {
        Self::over(SecureVec::new(), false)
    }

    /// Arguments expected to take about `room` bytes: one allocation while they fit it, where a
    /// buffer that grows copies and wipes what it holds at every doubling.
    pub(crate) fn sized(room: usize) -> Self {
        match SecureVec::with_capacity(ROOM.saturating_add(room)) {
            Ok(buf) => Self::over(buf, false),
            Err(_) => Self::over(SecureVec::new(), true),
        }
    }

    fn over(buf: SecureVec, failed: bool) -> Self {
        let mut args = Self {
            buf,
            failed,
            count: 0,
            owed: 0,
        };
        args.extend(&[0; ROOM]);
        args
    }

    /// A failed encoding is refused before any I/O.
    pub(crate) fn check(&self) -> RedisResult<()> {
        if self.failed {
            Err(RedisError::allocation())
        } else {
            Ok(())
        }
    }

    fn refuse(&mut self) {
        self.failed = true;
        self.buf.clear();
    }

    fn extend(&mut self, bytes: &[u8]) {
        if !self.failed && self.buf.extend(bytes).is_err() {
            self.refuse();
        }
    }

    /// Start one bulk string of `len` bytes: `raw` and `hex` then write exactly that many and
    /// `close` ends it, so a bulk string made of several pieces is written once, in place.
    pub(crate) fn open(&mut self, len: usize) {
        if self.owed != 0 {
            return self.refuse();
        }
        let digits = Decimal::new(len);
        self.extend(b"$");
        self.extend(digits.as_bytes());
        self.extend(b"\r\n");
        self.owed = len;
    }

    /// Bytes of the open bulk string.
    pub(crate) fn raw(&mut self, bytes: &[u8]) {
        match self.owed.checked_sub(bytes.len()) {
            Some(owed) => {
                self.owed = owed;
                self.extend(bytes);
            }
            None => self.refuse(),
        }
    }

    /// Bytes of the open bulk string: `bytes` in lower-case hex.
    pub(crate) fn hex(&mut self, bytes: &[u8]) {
        let mut digits = [0_u8; 64];
        for chunk in bytes.chunks(32) {
            let out = &mut digits[..chunk.len() * 2];
            if hex::encode_to_slice(chunk, out).is_err() {
                self.refuse();
                return;
            }
            self.raw(out);
        }
    }

    /// End the open bulk string. One that does not hold exactly the bytes `open` stated refuses
    /// the whole command: no frame with a wrong length is ever sent.
    pub(crate) fn close(&mut self) {
        match self.count.checked_add(1) {
            Some(count) if self.owed == 0 => {
                self.count = count;
                self.extend(b"\r\n");
            }
            _ => self.refuse(),
        }
    }

    /// One bulk string: `bytes`.
    pub(crate) fn bulk(&mut self, bytes: &[u8]) {
        self.open(bytes.len());
        self.raw(bytes);
        self.close();
    }

    /// One bulk string: `bytes` in lower-case hex.
    pub(crate) fn bulk_hex(&mut self, bytes: &[u8]) {
        self.open(bytes.len().saturating_mul(2));
        self.hex(bytes);
        self.close();
    }

    /// One bulk string: `n` in decimal.
    pub(crate) fn num(&mut self, n: impl fmt::Display) {
        self.bulk(Decimal::new(n).as_bytes());
    }

    /// The bulk strings written, each as its own bytes: for tests that drive a script directly.
    #[cfg(test)]
    pub(crate) fn bulks(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut at = ROOM;
        while at < self.buf.len() {
            let (len, next) = line(&self.buf, at + 1).expect("an encoded bulk header");
            let len: usize = std::str::from_utf8(len).unwrap().parse().unwrap();
            out.push(self.buf[next..next + len].to_vec());
            at = next + len + 2;
        }
        out
    }

    /// The whole command, from its array header: the lead `write` gives, right-aligned in the
    /// room ahead of the bulk strings. An encoding that failed, or left a bulk string open, is
    /// refused here, before any I/O.
    fn led(
        &mut self,
        write: impl FnOnce(&mut &mut [u8]) -> std::io::Result<()>,
    ) -> RedisResult<&[u8]> {
        if self.failed || self.owed != 0 {
            return Err(RedisError::allocation());
        }
        let mut lead = [0_u8; ROOM];
        let mut rest: &mut [u8] = &mut lead;
        write(&mut rest).map_err(|_| RedisError::allocation())?;
        let start = rest.len();
        self.buf[start..ROOM].copy_from_slice(&lead[..ROOM - start]);
        Ok(&self.buf[start..])
    }

    /// The whole command: its array header, then its bulk strings.
    pub(crate) fn encoded(&mut self) -> RedisResult<&[u8]> {
        use std::io::Write as _;
        let count = self.count;
        self.led(|lead| write!(lead, "*{count}\r\n"))
    }

    /// The whole command `EVALSHA <sha> 1 <key>` over these arguments: a script's call, led in
    /// place, so the arguments are never copied behind their command.
    pub(crate) fn script(&mut self, sha: &[u8], key: &str) -> RedisResult<&[u8]> {
        use std::io::Write as _;
        let count = self.count.saturating_add(4);
        self.led(|lead| {
            write!(lead, "*{count}\r\n$7\r\nEVALSHA\r\n${}\r\n", sha.len())?;
            lead.write_all(sha)?;
            write!(lead, "\r\n$1\r\n1\r\n${}\r\n{key}\r\n", key.len())
        })
    }
}

/// The most bulk strings a script answers (a scan page has five).
const MAX_ANSWER: usize = 5;

/// A script's reply read in place: its bulk strings, borrowed.
pub(crate) struct Answer<'a> {
    items: [&'a [u8]; MAX_ANSWER],
    len: usize,
}

impl<'a> Answer<'a> {
    /// The bulk strings, in order. A reply longer than any script answers reads as empty, which
    /// matches no answer.
    pub(crate) fn as_slice(&self) -> &[&'a [u8]] {
        &self.items[..self.len]
    }
}

/// A reply element's kind by its type byte, for error text (as [`Value::shape`] names it).
fn tag_shape(tag: Option<&u8>) -> &'static str {
    match tag {
        Some(b'$') => "bulk string",
        Some(b'+') => "status",
        Some(b':') => "integer",
        Some(b'*') => "array",
        Some(b'-') => "error",
        None => "nil",
        Some(_) => "unknown",
    }
}

/// One bulk string element of a measured reply: its bytes (`None` for nil) and the offset after it.
struct Bulk<'a> {
    bytes: Option<&'a [u8]>,
    next: usize,
}

/// The bulk string at `at` in a measured reply; `None` for any other element.
fn bulk_at(buf: &[u8], at: usize) -> RedisResult<Option<Bulk<'_>>> {
    if buf.get(at) != Some(&b'$') {
        return Ok(None);
    }
    let (text, next) = line(buf, at + 1).ok_or_else(|| bad("a reply ended early"))?;
    let Some(n) = length(text)? else {
        return Ok(Some(Bulk { bytes: None, next }));
    };
    let n = usize::try_from(n).map_err(|_| bad("a bulk length overflows"))?;
    let end = next
        .checked_add(n)
        .ok_or_else(|| bad("a bulk length overflows"))?;
    let bytes = buf
        .get(next..end)
        .ok_or_else(|| bad("a reply ended early"))?;
    Ok(Some(Bulk {
        bytes: Some(bytes),
        next: end + 2,
    }))
}

/// A measured reply's bulk strings, borrowed where they arrived, read as a `Vec<Vec<u8>>` conversion read
/// them: a nil element is empty, any other non-bulk element does not convert, and an
/// error reply is the server's refusal.
fn answer_in_place(buf: &[u8]) -> RedisResult<Answer<'_>> {
    let mut answer = Answer {
        items: [&[][..]; MAX_ANSWER],
        len: 0,
    };
    let not_bulk = |tag: Option<&u8>| {
        RedisError::type_error(Detail::Shape(
            "expected a bulk string, got ",
            tag_shape(tag),
        ))
    };
    match buf.first() {
        Some(b'-') => {
            let (text, _) = line(buf, 1).ok_or_else(|| bad("a reply ended early"))?;
            Err(RedisError::server(crate::cold::lossy_line(text)))
        }
        Some(b'*') => {
            let (text, mut at) = line(buf, 1).ok_or_else(|| bad("a reply ended early"))?;
            let Some(n) = length(text)? else {
                return Ok(answer);
            };
            for _ in 0..n {
                let Some(Bulk { bytes, next }) = bulk_at(buf, at)? else {
                    return Err(not_bulk(buf.get(at)));
                };
                if let Some(slot) = answer.items.get_mut(answer.len) {
                    *slot = bytes.unwrap_or(&[]);
                }
                answer.len += 1;
                at = next;
            }
            if answer.len > MAX_ANSWER {
                answer.len = 0;
            }
            Ok(answer)
        }
        Some(b'$') => {
            if let Some(Bulk {
                bytes: Some(bytes), ..
            }) = bulk_at(buf, 0)?
            {
                answer.items[0] = bytes;
                answer.len = 1;
            }
            Ok(answer)
        }
        tag => Err(not_bulk(tag)),
    }
}

/// ONE OP'S CONNECTION to the server, over its [`Wire`].
#[derive(Debug)]
pub(crate) struct Conn {
    wire: Wire,
    reply_budget: Option<usize>,
}

impl Conn {
    /// A connection over `wire` (connected, and secured where it must be).
    #[must_use]
    pub(crate) fn new(wire: Wire) -> Self {
        Self {
            wire,
            reply_budget: None,
        }
    }

    async fn send(&mut self, command: &[u8]) -> RedisResult<()> {
        self.wire.write_all(command).await.map_err(|e| {
            self.wire.discard();
            RedisError::io(e)
        })
    }

    /// `AUTH [user] password`. The password is written into the command's wiping buffer and
    /// nowhere else; the wire discards an interrupted exchange before it can be reused.
    pub(crate) async fn authenticate(
        &mut self,
        password: &[u8],
        user: Option<&str>,
    ) -> RedisResult<()> {
        self.request(&mut auth(password, user)).await.map(drop)
    }

    /// v4 resource admission follows its explicit instance budget. Legacy callers
    /// keep their existing parser limits. v4 packs rows into a bulk frame, so the
    /// legacy array-element cap never limits record/range cardinality.
    pub(crate) fn reply_budget(&mut self, budget: usize) {
        self.reply_budget = Some(budget);
    }

    pub(crate) fn configured_reply_budget(&self) -> Option<usize> {
        self.reply_budget
    }

    async fn fill_reply(&mut self) -> RedisResult<()> {
        let err = match self.wire.fill().await {
            Ok(0) => RedisError {
                repr: Repr::Io("the server closed the connection".into()),
            },
            Ok(_) => return Ok(()),
            Err(e) => RedisError::io(e),
        };
        self.wire.discard();
        Err(err)
    }

    async fn read(&mut self) -> RedisResult<Value> {
        let mut frame = Frame::within(self.reply_budget);
        loop {
            let got = self.wire.input(|i| -> RedisResult<Option<Value>> {
                Ok(parse_from(&mut frame, i)?.map(|(v, n)| {
                    i.drain(..n);
                    v
                }))
            });
            let got = match got {
                Ok(got) => got,
                Err(e) => {
                    self.wire.discard();
                    return Err(e);
                }
            };
            if let Some(v) = got {
                self.wire.finish_reply();
                return Ok(v);
            }
            self.fill_reply().await?;
        }
    }

    /// Send `command` (a whole encoded command) and read its reply in place: `read` sees the
    /// reply's bulk strings while they are still in the connection's buffer, so a script's answer
    /// is never copied out whole.
    pub(crate) async fn query_in_place<R>(
        &mut self,
        command: &[u8],
        read: impl FnOnce(&[&[u8]]) -> R,
    ) -> RedisResult<R> {
        self.send(command).await?;
        let mut frame = Frame::within(self.reply_budget);
        let mut read = Some(read);
        loop {
            let got = self.wire.input(|i| -> RedisResult<Option<RedisResult<R>>> {
                let Some(n) = frame.measure(i)? else {
                    return Ok(None);
                };
                let answered = match answer_in_place(&i[..n]) {
                    Ok(answer) => read
                        .take()
                        .map(|read| read(answer.as_slice()))
                        .ok_or_else(|| bad("a reply was read twice")),
                    Err(e) => Err(e),
                };
                i.drain(..n);
                Ok(Some(answered))
            });
            let got = match got {
                Ok(got) => got,
                Err(e) => {
                    self.wire.discard();
                    return Err(e);
                }
            };
            if let Some(answered) = got {
                if answered.as_ref().is_err_and(RedisError::taints_connection) {
                    self.wire.discard();
                } else {
                    self.wire.finish_reply();
                }
                return answered;
            }
            self.fill_reply().await?;
        }
    }

    /// One command's reply, built; an error reply is `Err`.
    ///
    /// # Errors
    /// The connection failed, or the server answered an error.
    pub(crate) async fn request(&mut self, command: &mut Args) -> RedisResult<Value> {
        self.send(command.encoded()?).await?;
        match self.read().await? {
            Value::Error(e) => {
                let err = RedisError::server(e);
                if err.taints_connection() {
                    self.wire.discard();
                }
                Err(err)
            }
            v => Ok(v),
        }
    }

    /// The connection's wire.
    pub(crate) fn wire(&mut self) -> &mut Wire {
        &mut self.wire
    }

    /// The op is done: the wire, to be given back to the host.
    pub(crate) fn into_wire(self) -> Wire {
        self.wire
    }
}

/// The command `name`, ready for its arguments.
#[must_use]
pub(crate) fn cmd(name: &str) -> Args {
    let mut args = Args::new();
    args.bulk(name.as_bytes());
    args
}

/// `AUTH [user] password`.
fn auth(password: &[u8], user: Option<&str>) -> Args {
    let mut auth = cmd("AUTH");
    if let Some(user) = user {
        auth.bulk(user.as_bytes());
    }
    auth.bulk(password);
    auth
}

#[cfg(test)]
#[path = "tests/resp_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
mod v4_budget_tests {
    use super::*;

    #[test]
    fn instance_reply_budget_preserves_legacy_default_and_has_no_lower_bulk_ceiling() {
        let header = format!("${}\r\n", MAX_REPLY_BYTES + 1);
        assert!(Frame::within(None).measure(header.as_bytes()).is_err());
        let mut frame = Frame::within(Some(MAX_REPLY_BYTES + 1024));
        assert_eq!(frame.measure(header.as_bytes()).unwrap(), None);
        assert!(Frame::within(Some(16)).measure(b"$32\r\n").is_err());
    }
}
