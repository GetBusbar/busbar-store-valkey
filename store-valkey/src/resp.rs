// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A RESP2 client over the host's connector: the subset of the Valkey protocol this store speaks,
//! sans-IO. Every byte goes out and comes back through the op's one connection (the store SDK's
//! [`Wire`]); this module only encodes commands, parses replies and converts them to Rust values.
//! No socket, no TLS stack and no runtime of its own: the host's connector owns all three.
//!
//! Commands use the host-owned connection; atomic persistence is published by the v4 script.

use std::fmt;

use busbar_contract::abi::sdk::conn::ConnFailure;
use busbar_contract::abi::sdk::cred::Cred;
use busbar_contract::abi::sdk::store::wire::Wire;

/// `n` in decimal, on the stack: 40 bytes hold any `i128`, the widest integer this module writes.
struct Decimal {
    bytes: [u8; 40],
    len: usize,
}

impl Decimal {
    fn new(n: impl fmt::Display) -> Self {
        use std::io::Write as _;
        let mut bytes = [0; 40];
        let mut rest: &mut [u8] = &mut bytes;
        // Every integer this module frames fits the 40 bytes, so the write never runs short.
        let _ = write!(rest, "{n}");
        let len = 40 - rest.len();
        Self { bytes, len }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Frame AUTH without reading any captured credential bytes.
fn auth_message(password: &Cred, user: Option<&str>) -> busbar_contract::abi::sdk::cred::Seal {
    use busbar_contract::abi::sdk::chip::{CredentialPart as Part, SealedValue};
    let password_len = Decimal::new(password.len());
    let sealed = match user {
        Some(user) => {
            let user_len = Decimal::new(user.len());
            SealedValue::compose(&[
                Part::Public(b"*3\r\n$4\r\nAUTH\r\n$"),
                Part::Public(user_len.as_bytes()),
                Part::Public(b"\r\n"),
                Part::Public(user.as_bytes()),
                Part::Public(b"\r\n$"),
                Part::Public(password_len.as_bytes()),
                Part::Public(b"\r\n"),
                Part::Credential(password),
                Part::Public(b"\r\n"),
            ])
        }
        None => SealedValue::compose(&[
            Part::Public(b"*2\r\n$4\r\nAUTH\r\n$"),
            Part::Public(password_len.as_bytes()),
            Part::Public(b"\r\n"),
            Part::Credential(password),
            Part::Public(b"\r\n"),
        ]),
    };
    sealed.field()
}

/// What kind of failure a [`RedisError`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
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
enum Detail {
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
    General(ErrorKind, &'static str, Option<Detail>),
    Server(String),
    Io(String),
    /// The store's own refusal, its text verbatim (no `- Kind` suffix).
    Refused(String),
}

/// A command's failure. Its text is the upstream driver's shape (`desc - Kind: detail`), so the
/// store's error strings read as they did.
#[derive(Debug, Clone)]
pub struct RedisError {
    repr: Repr,
}

impl RedisError {
    /// A connector failure.
    #[must_use]
    pub fn io(e: &ConnFailure) -> Self {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a connector failure owns its text, rendered once on the failure path"
        )]
        let text = e.to_string();
        Self {
            repr: Repr::Io(text),
        }
    }

    /// The store's own refusal of an op (an unknown id, a tombstoned id): `text` reads verbatim,
    /// with no ` - Client` suffix, in the siblings' `<op>: <reason>` shape.
    #[must_use]
    pub fn refused(text: impl Into<String>) -> Self {
        Self {
            repr: Repr::Refused(text.into()),
        }
    }

    /// Whether this is a store refusal ([`RedisError::refused`]), which reaches the caller as
    /// written.
    #[must_use]
    pub fn is_refusal(&self) -> bool {
        matches!(self.repr, Repr::Refused(_))
    }

    /// Whether this is a permanent capability denial: the server definitively said it cannot
    /// or will not execute this command. Transient server errors (`LOADING`, `BUSY`, `OOM`,
    /// `MASTERDOWN`, `READONLY`, `NOAUTH`) are **not** capability denials.
    #[must_use]
    pub fn is_capability_denial(&self) -> bool {
        let text = match &self.repr {
            Repr::Server(t) => t.as_str(),
            _ => return false,
        };
        text.starts_with("NOPERM")
            || text.starts_with("ERR unknown command")
            || text.starts_with("ERR unknown subcommand")
            || text.starts_with("ERR wrong number of arguments")
    }

    /// Whether the failure's text holds `needle`, read in place (a script's deliberate error code).
    pub(crate) fn mentions(&self, needle: &str) -> bool {
        match &self.repr {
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
            Repr::Server(text) | Repr::Io(text) | Repr::Refused(text) => text.contains(needle),
        }
    }

    /// Whether this is a type conversion error (the server replied successfully but the value
    /// could not be converted to the requested Rust type).
    #[must_use]
    pub fn is_type_error(&self) -> bool {
        matches!(self.repr, Repr::General(ErrorKind::TypeError, ..))
    }

    fn server(text: String) -> Self {
        if !text.chars().any(char::is_control) {
            return Self {
                repr: Repr::Server(text),
            };
        }
        // busbar:expect(bp::fresh_buffer, reason = "error: a server error carrying control characters is escaped once, on the error path")
        let mut escaped = String::with_capacity(text.len().saturating_add(16));
        for c in text.chars() {
            if c.is_control() {
                escaped.extend(c.escape_default());
            } else {
                escaped.push(c);
            }
        }
        Self {
            repr: Repr::Server(escaped),
        }
    }

    fn type_error(what: Detail) -> Self {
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
            Repr::General(kind, desc, detail) => {
                write!(f, "{desc} - {kind:?}")?;
                match detail {
                    Some(d) => write!(f, ": {d}"),
                    None => Ok(()),
                }
            }
            Repr::Server(t) | Repr::Io(t) | Repr::Refused(t) => f.write_str(t),
        }
    }
}

impl std::error::Error for RedisError {}

/// A command's result.
pub type RedisResult<T> = Result<T, RedisError>;

/// One RESP2 reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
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
const MAX_REPLY_DEPTH: usize = 32;
/// Maximum complete reply, including framing, accepted from a semi-trusted endpoint.
pub(crate) const MAX_REPLY_BYTES: usize = 512 * 1024 * 1024;
/// Status/error/integer/length lines are never bulk payloads.
const MAX_REPLY_LINE: usize = 64 * 1024;
/// Bound array object overhead as well as encoded bytes.
pub(crate) const MAX_REPLY_ELEMENTS: u64 = 1_000_000;

// Elements the measuring walk looked at, to prove a reply that arrives in many fills is measured
// in time linear in its size.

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
fn line(buf: &[u8], from: usize) -> Option<(&[u8], usize)> {
    let rest = buf.get(from..)?;
    let at = rest.windows(2).position(|w| w == b"\r\n")?;
    Some((&rest[..at], from + at + 2))
}

fn bad(what: &'static str) -> RedisError {
    RedisError {
        repr: Repr::General(
            ErrorKind::Parse,
            "invalid RESP reply",
            Some(Detail::Fixed(what)),
        ),
    }
}

fn int(t: &[u8]) -> RedisResult<i64> {
    std::str::from_utf8(t)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("a length or integer is not a number"))
}

/// A bulk or array length: `None` for the null (`-1`, RESP2's only one), an error for any other
/// negative.
fn length(t: &[u8]) -> RedisResult<Option<i64>> {
    match int(t)? {
        -1 => Ok(None),
        n if n < 0 => Err(bad("a negative length other than -1")),
        n => Ok(Some(n)),
    }
}

/// Where a measuring walk of one reply has got to, so a reply that arrives over many fills is
/// measured once, each element looked at once, not again from byte 0 at every fill. Valid only
/// while the buffer it measures only grows; start afresh ([`Frame::default`]) after a reply is
/// drained.
#[derive(Debug)]
struct Frame {
    /// Offset of the next element to measure.
    at: usize,
    /// Elements still to come in each array being walked, outermost first (`depth` of them):
    /// inline, so measuring a reply allocates nothing. The root and every array a reply may nest
    /// ([`MAX_REPLY_DEPTH`]) fit: a push past the depth limit is refused before it happens.
    open: [u64; MAX_REPLY_DEPTH + 2],
    /// How many entries of `open` are in use.
    depth: usize,
    /// Whether the root counter has been initialized.
    started: bool,
    /// Already searched prefix of an incomplete header.
    searched: usize,
    /// Total array entries declared in this frame.
    elements: u64,
    /// v4 uses the explicit instance allocation budget instead of the legacy byte ceiling.
    max_bytes: Option<usize>,
}

impl Default for Frame {
    fn default() -> Self {
        Self {
            at: 0,
            open: [0; MAX_REPLY_DEPTH + 2],
            depth: 0,
            started: false,
            searched: 0,
            elements: 0,
            max_bytes: None,
        }
    }
}

impl Frame {
    fn push(&mut self, n: u64) {
        self.open[self.depth] = n;
        self.depth += 1;
    }

    fn top(&mut self) -> Option<&mut u64> {
        self.depth.checked_sub(1).map(|i| &mut self.open[i])
    }

    /// Measure on from where the last call stopped: the length of the whole reply at the front of
    /// `buf`, or `None` while `buf` does not hold it yet. Allocates and copies nothing.
    ///
    /// # Errors
    /// Bytes that are not RESP2, an array nested deeper than 32, or a length that overflows.
    fn measure(&mut self, buf: &[u8]) -> RedisResult<Option<usize>> {
        if !self.started {
            self.started = true;
            self.push(1);
        }
        while let Some(&mut left) = self.top() {
            if left == 0 {
                self.depth -= 1;
                continue;
            }
            let Some(&tag) = buf.get(self.at) else {
                return Ok(None);
            };
            if self.at >= self.max_bytes.unwrap_or(MAX_REPLY_BYTES) {
                return Err(bad("reply exceeds the byte limit"));
            }
            let from = self.at + 1;
            let search = self.searched.max(from);
            let Some((_, next)) = line(buf, search) else {
                if buf.len().saturating_sub(from) > MAX_REPLY_LINE {
                    return Err(bad("reply line exceeds the limit"));
                }
                self.searched = buf.len().saturating_sub(1).max(from);
                return Ok(None);
            };
            if next - from > MAX_REPLY_LINE || next > self.max_bytes.unwrap_or(MAX_REPLY_BYTES) {
                return Err(bad("reply line exceeds the limit"));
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
                        if after > self.max_bytes.unwrap_or(MAX_REPLY_BYTES) {
                            return Err(bad("reply exceeds the byte limit"));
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
                            return Err(bad("reply exceeds the array element limit"));
                        }
                        // This array is one of its parent's elements: counted before its items.
                        if let Some(top) = self.top() {
                            *top -= 1;
                        }
                        self.push(n.unsigned_abs());
                        self.at = next;
                        continue;
                    }
                    next
                }
                _ => return Err(bad("an unknown reply type")),
            };
            if let Some(top) = self.top() {
                *top -= 1;
            }
            self.at = after;
        }
        Ok(Some(self.at))
    }
}

/// Parse a reply, resuming `frame`'s measuring walk of `buf`.
fn parse_from(frame: &mut Frame, buf: &[u8]) -> RedisResult<Option<(Value, usize)>> {
    match frame.measure(buf)? {
        None => Ok(None),
        Some(_) => walk(buf, 0, 0),
    }
}

// Parsed payloads also need wiping if a later sibling is malformed.
struct ParsedItems(Vec<Value>);
impl Drop for ParsedItems {
    fn drop(&mut self) {
        fn wipe(value: &mut Value) {
            use zeroize::Zeroize;
            match value {
                Value::Data(bytes) => bytes.zeroize(),
                Value::Status(text) | Value::Error(text) => text.zeroize(),
                Value::Array(items) => items.iter_mut().for_each(wipe),
                _ => {}
            }
        }
        self.0.iter_mut().for_each(wipe);
    }
}

/// One whole reply at `at` (already measured complete), built.
fn walk(buf: &[u8], at: usize, depth: usize) -> RedisResult<Option<(Value, usize)>> {
    let Some(&tag) = buf.get(at) else {
        return Ok(None);
    };
    let Some((text, next)) = line(buf, at + 1) else {
        return Ok(None);
    };
    match tag {
        b'+' => {
            #[expect(
                clippy::disallowed_methods,
                reason = "config: status lines answer the connect-time commands; a per-op script answers bulk strings"
            )]
            let status = String::from_utf8_lossy(text).into_owned();
            Ok(Some((Value::Status(status), next)))
        }
        b'-' => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: an error line is the failure the caller reads, owned once"
            )]
            let error = String::from_utf8_lossy(text).into_owned();
            Ok(Some((Value::Error(error), next)))
        }
        b':' => Ok(Some((Value::Int(int(text)?), next))),
        b'$' => {
            let Some(n) = length(text)? else {
                return Ok(Some((Value::Nil, next)));
            };
            let n = usize::try_from(n).map_err(|_| bad("a bulk length overflows"))?;
            let end = next
                .checked_add(n)
                .ok_or_else(|| bad("a bulk length overflows"))?;
            let after = end
                .checked_add(2)
                .ok_or_else(|| bad("a bulk length overflows"))?;
            if buf.len() < after {
                return Ok(None);
            }
            if &buf[end..after] != b"\r\n" {
                return Err(bad("a bulk string is not terminated"));
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "boot: replies are built only for connect-time, lifecycle and migration queries; a per-op script reply is read in place (Conn::query_in_place)"
            )]
            let data = buf[next..end].to_vec();
            Ok(Some((Value::Data(data), after)))
        }
        b'*' => {
            let Some(n) = length(text)? else {
                return Ok(Some((Value::Nil, next)));
            };
            if depth >= MAX_REPLY_DEPTH {
                return Err(bad("arrays are nested too deeply"));
            }
            let mut items = ParsedItems(Vec::with_capacity(
                usize::try_from(n).unwrap_or(0).min(4096),
            ));
            let mut at = next;
            for _ in 0..n {
                match walk(buf, at, depth + 1)? {
                    Some((v, after)) => {
                        items.0.push(v);
                        at = after;
                    }
                    None => return Ok(None),
                }
            }
            Ok(Some((Value::Array(std::mem::take(&mut items.0)), at)))
        }
        _ => Err(bad("an unknown reply type")),
    }
}

/// Room ahead of a command's arguments for its array header: `*`, any `usize` and CRLF.
const HEADER: usize = 1 + 20 + 2;

/// A command's arguments, encoded as RESP2 bulk strings as they are written, behind room for the
/// array header: from its first argument to the wire, a command is this one buffer. It wipes its
/// bytes when dropped and whenever it outgrows an allocation, as arguments may carry secrets.
pub struct Args {
    /// `HEADER` bytes of room (the header right-aligned in it), then the encoded arguments.
    buf: Vec<u8>,
    /// Where the array header starts.
    start: usize,
    /// Bulk strings written.
    count: usize,
}

impl Args {
    pub(crate) fn new() -> Self {
        let mut args = Self {
            buf: Vec::new(),
            start: HEADER,
            count: 0,
        };
        args.reserve(HEADER + 64);
        args.buf.resize(HEADER, 0);
        args.seal();
        args
    }

    /// Room for `more` bytes, moving to a larger allocation (and wiping the old one) when needed.
    fn reserve(&mut self, more: usize) {
        if self.buf.capacity() - self.buf.len() >= more {
            return;
        }
        let want = self
            .buf
            .len()
            .saturating_add(more)
            .max(self.buf.capacity().saturating_mul(2));
        // Growing in place would retire the old allocation without wiping the arguments in it.
        let mut old = std::mem::replace(&mut self.buf, Vec::with_capacity(want));
        self.buf.extend_from_slice(&old);
        zeroize::Zeroize::zeroize(&mut old);
    }

    /// Write the array header for the arguments so far, right-aligned in the room.
    fn seal(&mut self) {
        let count = Decimal::new(self.count);
        let digits = count.as_bytes();
        self.start = HEADER - (1 + digits.len() + 2);
        self.buf[self.start] = b'*';
        self.buf[self.start + 1..HEADER - 2].copy_from_slice(digits);
        self.buf[HEADER - 2..HEADER].copy_from_slice(b"\r\n");
    }

    /// One bulk string: `bytes`.
    pub fn bulk(&mut self, bytes: &[u8]) {
        let len = Decimal::new(bytes.len());
        self.reserve(1 + len.as_bytes().len() + 2 + bytes.len() + 2);
        self.buf.push(b'$');
        self.buf.extend_from_slice(len.as_bytes());
        self.buf.extend_from_slice(b"\r\n");
        self.buf.extend_from_slice(bytes);
        self.buf.extend_from_slice(b"\r\n");
        self.count += 1;
        self.seal();
    }

    /// One bulk string: `text` as it displays, written in place (measured first, so the length
    /// prefix is exact and nothing is formatted into a String).
    pub fn bulk_fmt(&mut self, text: fmt::Arguments<'_>) {
        struct Measure(usize);
        impl fmt::Write for Measure {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                self.0 += s.len();
                Ok(())
            }
        }
        struct Append<'a>(&'a mut Vec<u8>);
        impl fmt::Write for Append<'_> {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                self.0.extend_from_slice(s.as_bytes());
                Ok(())
            }
        }
        let mut measure = Measure(0);
        // Neither writer fails; a Display impl that errs leaves its bulk short and the server refuses it.
        let _ = fmt::write(&mut measure, text);
        let len = Decimal::new(measure.0);
        self.reserve(1 + len.as_bytes().len() + 2 + measure.0 + 2);
        self.buf.push(b'$');
        self.buf.extend_from_slice(len.as_bytes());
        self.buf.extend_from_slice(b"\r\n");
        let _ = fmt::write(&mut Append(&mut self.buf), text);
        self.buf.extend_from_slice(b"\r\n");
        self.count += 1;
        self.seal();
    }

    /// One bulk string: `parts`, one after another.
    pub fn bulk_parts(&mut self, parts: &[&[u8]]) {
        let total = parts.iter().map(|part| part.len()).sum::<usize>();
        let len = Decimal::new(total);
        self.reserve(1 + len.as_bytes().len() + 2 + total + 2);
        self.buf.push(b'$');
        self.buf.extend_from_slice(len.as_bytes());
        self.buf.extend_from_slice(b"\r\n");
        for part in parts {
            self.buf.extend_from_slice(part);
        }
        self.buf.extend_from_slice(b"\r\n");
        self.count += 1;
        self.seal();
    }

    /// Append an argument.
    pub fn arg<T: ToArgs>(&mut self, a: T) -> &mut Self {
        a.write_args(self);
        self
    }

    /// The bulk strings written, each as its own bytes: for tests that drive a script directly.
    #[cfg(test)]
    pub(crate) fn bulks(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut at = HEADER;
        while at < self.buf.len() {
            let (len, next) = line(&self.buf, at + 1).expect("an encoded bulk header");
            let len: usize = std::str::from_utf8(len).unwrap().parse().unwrap();
            out.push(self.buf[next..next + len].to_vec());
            at = next + len + 2;
        }
        out
    }

    /// Append arguments already encoded in `other`, as they are.
    fn append(&mut self, other: &Args) {
        let body = &other.buf[HEADER..];
        self.reserve(body.len());
        self.buf.extend_from_slice(body);
        self.count += other.count;
        self.seal();
    }

    /// The whole command: its array header, then its bulk strings.
    fn encoded(&self) -> &[u8] {
        &self.buf[self.start..]
    }
}

impl Drop for Args {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.buf);
    }
}

/// One piece of a bulk string an [`Encoder`] writes: bytes as they are, their lower-case hex
/// ([`crate::hex`]'s spelling), or a number in decimal.
#[derive(Clone, Copy)]
pub(crate) enum Part<'a> {
    Raw(&'a [u8]),
    Hex(&'a [u8]),
    Dec(u64),
}

impl Part<'_> {
    fn len(self) -> usize {
        match self {
            Part::Raw(b) => b.len(),
            Part::Hex(b) => b.len() * 2,
            Part::Dec(n) => decimal_len(n),
        }
    }

    fn write(self, out: &mut Vec<u8>) {
        match self {
            Part::Raw(b) => out.extend_from_slice(b),
            Part::Hex(b) => {
                for &b in b {
                    out.push(crate::HEX_DIGITS[usize::from(b >> 4)]);
                    out.push(crate::HEX_DIGITS[usize::from(b & 15)]);
                }
            }
            Part::Dec(n) => push_decimal(out, n),
        }
    }
}

/// Writes one command's bulk strings straight into its wire bytes. [`command`] runs the same
/// writer twice: once only counting (no `out`), once into a buffer of exactly the counted size,
/// so the command is built in one allocation that never grows (a growth would retire an
/// unwiped copy of the arguments).
pub(crate) struct Encoder<'o> {
    out: Option<&'o mut Vec<u8>>,
    args: usize,
    bytes: usize,
}

impl Encoder<'_> {
    /// One bulk string: the concatenation of `parts`.
    pub(crate) fn bulk(&mut self, parts: &[Part<'_>]) {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        self.args += 1;
        self.bytes += bulk_len(len);
        if let Some(out) = self.out.as_deref_mut() {
            out.push(b'$');
            push_decimal(out, len as u64);
            out.extend_from_slice(b"\r\n");
            for p in parts {
                p.write(out);
            }
            out.extend_from_slice(b"\r\n");
        }
    }

    /// One bulk string of `bytes`.
    pub(crate) fn arg(&mut self, bytes: &[u8]) {
        self.bulk(&[Part::Raw(bytes)]);
    }

    /// `count` bulk strings already encoded as `encoded`.
    pub(crate) fn splice(&mut self, encoded: &[u8], count: usize) {
        self.args += count;
        self.bytes += encoded.len();
        if let Some(out) = self.out.as_deref_mut() {
            out.extend_from_slice(encoded);
        }
    }
}

/// One command, as [`encode`] would frame the bulk strings `write` produces, built in ONE
/// exactly-sized wiping allocation, and how many bulk strings it holds. `write` must produce the
/// same strings each time it runs.
///
/// # Errors
/// What `write` returns (checked on the counting pass, before anything is allocated).
pub(crate) fn command<E>(
    write: impl Fn(&mut Encoder<'_>) -> Result<(), E>,
) -> Result<(zeroize::Zeroizing<Vec<u8>>, usize), E> {
    let mut count = Encoder {
        out: None,
        args: 0,
        bytes: 0,
    };
    write(&mut count)?;
    let total = header_len(count.args) + count.bytes;
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(total));
    out.push(b'*');
    push_decimal(&mut out, count.args as u64);
    out.extend_from_slice(b"\r\n");
    write(&mut Encoder {
        out: Some(&mut out),
        args: 0,
        bytes: 0,
    })?;
    debug_assert_eq!(out.len(), total);
    debug_assert_eq!(out.capacity(), total);
    Ok((out, count.args))
}

/// The size [`command`]'s framing gives the first `count` bulk strings of lengths `lens`, after
/// the array header: where the next string starts.
pub(crate) fn offset_after(count: usize, lens: &[usize]) -> usize {
    header_len(count) + lens.iter().map(|&n| bulk_len(n)).sum::<usize>()
}

/// A whole reply that is a flat array of at most [`FLAT_MAX`] bulk strings (the shape every v4
/// script answers), its strings borrowed from `reply`. Any other shape (an error, a nil, a
/// nested or non-bulk item) is `None`, for the general conversion to read.
const FLAT_MAX: usize = 8;
fn flat_bulks(reply: &[u8]) -> Option<([&[u8]; FLAT_MAX], usize)> {
    let (count, mut at) = line(reply, 1).filter(|_| reply.first() == Some(&b'*'))?;
    let count: usize = std::str::from_utf8(count).ok()?.parse().ok()?;
    if count > FLAT_MAX {
        return None;
    }
    let mut items: [&[u8]; FLAT_MAX] = [&[]; FLAT_MAX];
    for item in items.iter_mut().take(count) {
        if reply.get(at) != Some(&b'$') {
            return None;
        }
        let (len, next) = line(reply, at + 1)?;
        let len: usize = std::str::from_utf8(len).ok()?.parse().ok()?;
        let end = next.checked_add(len)?;
        if reply.get(end..end.checked_add(2)?)? != b"\r\n" {
            return None;
        }
        *item = &reply[next..end];
        at = end + 2;
    }
    (at == reply.len()).then_some((items, count))
}

/// What a command argument writes: one or more bulk strings.
pub trait ToArgs {
    /// Append this argument's bulk strings.
    fn write_args(&self, out: &mut Args);
}

impl<T: ToArgs + ?Sized> ToArgs for &T {
    fn write_args(&self, out: &mut Args) {
        (**self).write_args(out);
    }
}

impl ToArgs for str {
    fn write_args(&self, out: &mut Args) {
        out.bulk(self.as_bytes());
    }
}

impl ToArgs for String {
    fn write_args(&self, out: &mut Args) {
        out.bulk(self.as_bytes());
    }
}

impl ToArgs for [u8] {
    fn write_args(&self, out: &mut Args) {
        out.bulk(self);
    }
}

impl ToArgs for Vec<u8> {
    fn write_args(&self, out: &mut Args) {
        out.bulk(self);
    }
}

impl ToArgs for Args {
    fn write_args(&self, out: &mut Args) {
        out.append(self);
    }
}

macro_rules! numeric_args {
    ($($t:ty),*) => {$(
        impl ToArgs for $t {
            fn write_args(&self, out: &mut Args) {
                out.bulk(Decimal::new(self).as_bytes());
            }
        }
    )*};
}
numeric_args!(i128, i64, u64, i32, u32, usize, isize);

impl<T: ToArgs> ToArgs for [T] {
    fn write_args(&self, out: &mut Args) {
        for t in self {
            t.write_args(out);
        }
    }
}

impl<T: ToArgs> ToArgs for Vec<T> {
    fn write_args(&self, out: &mut Args) {
        self.as_slice().write_args(out);
    }
}

impl<T: ToArgs, const N: usize> ToArgs for [T; N] {
    fn write_args(&self, out: &mut Args) {
        self.as_slice().write_args(out);
    }
}

impl<A: ToArgs, B: ToArgs> ToArgs for (A, B) {
    fn write_args(&self, out: &mut Args) {
        self.0.write_args(out);
        self.1.write_args(out);
    }
}

/// A Rust value a reply converts to (the upstream driver's conversions, as the store used them).
pub trait FromValue: Sized {
    /// Convert one reply.
    ///
    /// # Errors
    /// A reply of another shape.
    fn from_value(v: Value) -> RedisResult<Self>;

    /// Convert an array's items (a tuple type takes them pairwise from a flat array).
    ///
    /// # Errors
    /// An item of another shape.
    fn from_values(items: Vec<Value>) -> RedisResult<Vec<Self>> {
        #[expect(
            clippy::disallowed_methods,
            reason = "config: arrays convert only for the connect-time and lifecycle queries; a per-op script reply is read in place (Conn::query_in_place)"
        )]
        let converted: RedisResult<Vec<Self>> = items.into_iter().map(Self::from_value).collect();
        converted
    }

    /// A bulk string as a `Vec<Self>`: `u8` takes it whole (a `Vec<u8>` is bytes); every other
    /// type hands it back.
    ///
    /// # Errors
    /// The bytes back, for the caller to convert as one item.
    fn from_bytes(bytes: Vec<u8>) -> Result<Vec<Self>, Vec<u8>> {
        Err(bytes)
    }
}

impl FromValue for () {
    fn from_value(_: Value) -> RedisResult<Self> {
        Ok(())
    }
}

impl FromValue for Value {
    fn from_value(v: Value) -> RedisResult<Self> {
        Ok(v)
    }
}

impl FromValue for String {
    fn from_value(v: Value) -> RedisResult<Self> {
        match v {
            Value::Data(b) => String::from_utf8(b)
                .map_err(|_| RedisError::type_error(Detail::Fixed("a bulk string is not UTF-8"))),
            Value::Status(s) => Ok(s),
            Value::Int(i) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "config: an integer read as text answers a connect-time INFO or CONFIG query"
                )]
                let text = i.to_string();
                Ok(text)
            }
            other => Err(RedisError::type_error(Detail::Shape(
                "expected a string, got ",
                other.shape(),
            ))),
        }
    }
}

macro_rules! numeric_from {
    ($($t:ty),*) => {$(
        impl FromValue for $t {
            fn from_value(v: Value) -> RedisResult<Self> {
                let parsed = match &v {
                    Value::Int(i) => <$t>::try_from(*i).ok(),
                    Value::Data(b) => std::str::from_utf8(b).ok().and_then(|s| s.parse().ok()),
                    Value::Status(s) => s.parse().ok(),
                    _ => None,
                };
                parsed.ok_or_else(|| {
                    RedisError::type_error(Detail::Shape(
                        concat!("expected an integer representable as ", stringify!($t), ", got "),
                        v.shape(),
                    ))
                })
            }
        }
    )*};
}
numeric_from!(i64, u64, u32);

impl FromValue for u8 {
    fn from_value(v: Value) -> RedisResult<Self> {
        match &v {
            Value::Int(i) => u8::try_from(*i).ok(),
            _ => None,
        }
        .ok_or_else(|| {
            RedisError::type_error(Detail::Shape("expected a byte, got a non-byte ", v.shape()))
        })
    }

    fn from_bytes(bytes: Vec<u8>) -> Result<Vec<Self>, Vec<u8>> {
        Ok(bytes)
    }
}

impl<T: FromValue> FromValue for Option<T> {
    fn from_value(v: Value) -> RedisResult<Self> {
        match v {
            Value::Nil => Ok(None),
            v => T::from_value(v).map(Some),
        }
    }
}

impl<T: FromValue> FromValue for Vec<T> {
    fn from_value(v: Value) -> RedisResult<Self> {
        match v {
            Value::Nil => Ok(Vec::new()),
            Value::Array(items) => T::from_values(items),
            Value::Data(b) => match T::from_bytes(b) {
                Ok(v) => Ok(v),
                Err(b) => Ok(vec![T::from_value(Value::Data(b))?]),
            },
            other => Ok(vec![T::from_value(other)?]),
        }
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
        _ => "nil",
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
            #[expect(
                clippy::disallowed_methods,
                reason = "error: an error line is the failure the caller reads, owned once"
            )]
            let error = String::from_utf8_lossy(text).into_owned();
            Err(RedisError::server(error))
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

fn is_array(v: &Value) -> bool {
    matches!(v, Value::Array(_))
}

impl<A: FromValue, B: FromValue> FromValue for (A, B) {
    fn from_value(v: Value) -> RedisResult<Self> {
        match v {
            Value::Array(items) if items.len() == 2 => {
                let mut it = items.into_iter();
                let (a, b) = (it.next(), it.next());
                Ok((
                    A::from_value(a.unwrap_or(Value::Nil))?,
                    B::from_value(b.unwrap_or(Value::Nil))?,
                ))
            }
            other => Err(RedisError::type_error(Detail::Shape(
                "expected a pair, got ",
                other.shape(),
            ))),
        }
    }

    fn from_values(items: Vec<Value>) -> RedisResult<Vec<Self>> {
        if items.iter().all(is_array) {
            #[expect(
                clippy::disallowed_methods,
                reason = "config: pairs are read only from connect-time and lifecycle replies (CONFIG GET, ACL)"
            )]
            let pairs = items.into_iter().map(Self::from_value).collect();
            return pairs;
        }
        if !items.len().is_multiple_of(2) {
            return Err(RedisError::type_error(Detail::Fixed(
                "pairs from an odd-length array",
            )));
        }
        // busbar:expect(bp::fresh_buffer, reason = "config: pairs are read only from connect-time and lifecycle replies (CONFIG GET, ACL)")
        let mut out = Vec::with_capacity(items.len() / 2);
        let mut it = items.into_iter();
        while let (Some(a), Some(b)) = (it.next(), it.next()) {
            out.push((A::from_value(a)?, B::from_value(b)?));
        }
        Ok(out)
    }
}

/// Consume the first `n` bytes of the input, wiping them. A reply that is the whole input (the
/// usual case: one command, one reply) is cleared in place; [`Input::drain`] would first copy it
/// into a fresh buffer only to wipe and free that copy.
fn consume(input: &mut busbar_contract::abi::sdk::store::wire::Input, n: usize) {
    if n == input.len() {
        input.clear();
    } else {
        input.drain(..n);
    }
}

/// ONE OP'S CONNECTION to the server, over its [`Wire`].
#[derive(Debug)]
pub struct Conn {
    wire: Wire,
    /// A `WATCH` is in force (no `EXEC` or `UNWATCH` has cleared it since).
    watching: bool,
    /// The measuring walk of the reply being read, resumed at each fill.
    frame: Frame,
    reply_budget: Option<usize>,
}

impl Conn {
    /// A connection over `wire` (connected, and secured where it must be).
    #[must_use]
    pub fn new(wire: Wire) -> Self {
        Self {
            wire,
            watching: false,
            frame: Frame::default(),
            reply_budget: None,
        }
    }

    async fn send<C: AsRef<[Vec<u8>]>>(&mut self, cmds: &[C]) -> RedisResult<()> {
        let needed: usize = cmds.iter().map(|c| encode_len(c.as_ref())).sum();
        // Its final size up front: the wiping buffer never grows (LINT-RULES LR-117).
        let mut out = zeroize::Zeroizing::new(Vec::with_capacity(needed));
        for c in cmds {
            encode(c.as_ref(), &mut out);
        }
        self.wire.write_all(&out).await.map_err(|e| {
            self.wire.discard();
            RedisError::io(&e)
        })
    }

    /// Run one command already encoded by [`command`] (never `WATCH`, `UNWATCH`, `EXEC` or
    /// `DISCARD`) and hand its reply, read as a `Vec<Vec<u8>>`, to `answer`. A reply that is a
    /// flat array of bulk strings is read IN PLACE: `answer` borrows its strings from the
    /// connection's input, so none is copied out first. Every other reply converts exactly as
    /// [`Cmd::query`] would convert it.
    ///
    /// # Errors
    /// As [`Cmd::query`].
    pub(crate) async fn query_encoded<R>(
        &mut self,
        command: &[u8],
        answer: impl FnOnce(&[&[u8]]) -> R,
    ) -> RedisResult<R> {
        self.send_encoded(command).await?;
        self.frame = Frame {
            max_bytes: self.reply_budget,
            ..Frame::default()
        };
        let mut answer = Some(answer);
        loop {
            let frame = &mut self.frame;
            let got = self
                .wire
                .input(|i| -> RedisResult<Option<Result<R, Value>>> {
                    let Some(n) = frame.measure(i)? else {
                        return Ok(None);
                    };
                    if let Some((items, count)) = flat_bulks(&i[..n]) {
                        let answer = answer.take().map(|f| f(&items[..count]));
                        consume(i, n);
                        return Ok(answer.map(Ok));
                    }
                    Ok(walk(i, 0, 0)?.map(|(v, n)| {
                        consume(i, n);
                        Err(v)
                    }))
                });
            let got = match got {
                Ok(got) => got,
                Err(e) => {
                    self.wire.discard();
                    return Err(e);
                }
            };
            match got {
                Some(Ok(done)) => return Ok(done),
                Some(Err(Value::Error(e))) => return Err(RedisError::server(e)),
                Some(Err(v)) => {
                    let rows = zeroize::Zeroizing::new(Vec::<Vec<u8>>::from_value(v)?);
                    let items: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
                    return match answer.take() {
                        Some(f) => Ok(f(&items)),
                        None => Err(bad("a reply was answered twice")),
                    };
                }
                None => {}
            }
            let n = self.wire.fill().await.map_err(|e| {
                self.wire.discard();
                RedisError::io(&e)
            })?;
            if n == 0 {
                self.wire.discard();
                return Err(RedisError {
                    repr: Repr::Io("the server closed the connection".into()),
                });
            }
        }
    }

    /// Authenticate with one owner-framed RESP command in SDK sealed custody. Neither the credential nor its
    /// packet enters the public command encoder; the wire retains the seal across partial writes
    /// and Pending, and discards an interrupted exchange before it can be reused.
    pub async fn authenticate(&mut self, password: &Cred, user: Option<&str>) -> RedisResult<()> {
        self.wire
            .write_sealed(auth_message(password, user))
            .await
            .map_err(|e| RedisError::io(&e))?;
        match self.read().await? {
            Value::Error(e) => Err(RedisError::server(e)),
            _ => Ok(()),
        }
    }

    /// v4 resource admission follows its explicit instance budget. Legacy callers
    /// keep their existing parser limits. v4 packs rows into a bulk frame, so the
    /// legacy array-element cap never limits record/range cardinality.
    pub(crate) fn reply_budget(&mut self, budget: usize) {
        self.reply_budget = Some(budget);
    }

    async fn read(&mut self) -> RedisResult<Value> {
        self.frame = Frame {
            max_bytes: self.reply_budget,
            ..Frame::default()
        };
        loop {
            let frame = &mut self.frame;
            let got = self.wire.input(|i| -> RedisResult<Option<Value>> {
                Ok(parse_from(frame, i)?.map(|(v, n)| {
                    consume(i, n);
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
                return Ok(v);
            }
            let n = self.wire.fill().await.map_err(|e| {
                self.wire.discard();
                RedisError::io(&e)
            })?;
            if n == 0 {
                self.wire.discard();
                return Err(RedisError {
                    repr: Repr::Io("the server closed the connection".into()),
                });
            }
        }
    }

    /// Run `command` and read its reply in place: `read` sees the reply's bulk strings while they
    /// are still in the connection's buffer, so a script's answer is never copied out whole.
    pub(crate) async fn query_in_place<R>(
        &mut self,
        command: &Cmd,
        read: impl FnOnce(&[&[u8]]) -> R,
    ) -> RedisResult<R> {
        self.send(command.args.encoded()).await?;
        self.frame = Frame {
            max_bytes: self.reply_budget,
            ..Frame::default()
        };
        let mut read = Some(read);
        loop {
            let frame = &mut self.frame;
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
                match command.watch {
                    Watch::Set => self.watching = true,
                    Watch::Clear => self.watching = false,
                    Watch::Keep => {}
                }
                return answered;
            }
            let n = self.wire.fill().await.map_err(|e| {
                self.wire.discard();
                RedisError::io(&e)
            })?;
            if n == 0 {
                self.wire.discard();
                return Err(RedisError {
                    repr: Repr::Io("the server closed the connection".into()),
                });
            }
        }
    }

    /// Length-prefixed native replication RDB transfer. Valkey does not append
    /// RESP's bulk CRLF to this payload. EOF-marker mode is never negotiated.
    pub(crate) async fn native_rdb_length(&mut self) -> RedisResult<u64> {
        loop {
            let length = self.wire.input(|input| -> RedisResult<Option<u64>> {
                // Replication sends bare newlines while the fork is pending.
                while matches!(input.first(), Some(b'\r' | b'\n')) {
                    input.drain(..1);
                }
                let Some(end) = input.windows(2).position(|v| v == b"\r\n") else {
                    if input.len() > 64 {
                        return Err(RedisError::refused("invalid native RDB length"));
                    }
                    return Ok(None);
                };
                if end > 64 || input.first() != Some(&b'$') {
                    return Err(RedisError::refused("invalid native RDB length"));
                }
                let raw = &input[1..end];
                if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
                    return Err(RedisError::refused("unsupported native RDB framing"));
                }
                let length = std::str::from_utf8(raw)
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|v| *v > 0)
                    .ok_or_else(|| RedisError::refused("invalid native RDB length"))?;
                input.drain(..end + 2);
                Ok(Some(length))
            })?;
            if let Some(length) = length {
                return Ok(length);
            }
            if self.wire.fill().await.map_err(|e| RedisError::io(&e))? == 0 {
                self.wire.discard();
                return Err(RedisError::refused("truncated native RDB header"));
            }
        }
    }

    /// Consume at most one admitted payload chunk without materializing the RDB.
    pub(crate) async fn native_rdb_chunk(
        &mut self,
        count: usize,
    ) -> RedisResult<zeroize::Zeroizing<Vec<u8>>> {
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(count)
            .map_err(|_| RedisError::refused("native RDB chunk allocation"))?;
        while bytes.len() < count {
            self.wire.input(|input| {
                let take = (count - bytes.len()).min(input.len());
                busbar_contract::secure::append(&mut bytes, &input[..take]);
                input.drain(..take);
            });
            if bytes.len() == count {
                break;
            }
            if self.wire.fill().await.map_err(|e| RedisError::io(&e))? == 0 {
                self.wire.discard();
                return Err(RedisError::refused("truncated native RDB payload"));
            }
        }
        Ok(bytes)
    }

    /// One command's reply; an error reply is `Err`.
    async fn request(&mut self, command: &Cmd) -> RedisResult<Value> {
        self.send(command.args.encoded()).await?;
        let v = self.read().await?;
        match command.watch {
            Watch::Set => self.watching = true,
            Watch::Clear => self.watching = false,
            Watch::Keep => {}
        }
        match v {
            Value::Error(e) => Err(RedisError::server(e)),
            v => Ok(v),
        }
    }

    /// The connection's wire.
    #[must_use]
    pub fn wire(&self) -> &Wire {
        &self.wire
    }

    /// The op is done with the connection: one that still has a `WATCH` in force (a body that left
    /// it in doubt) is not kept for the next op.
    pub fn settle(&self) {
        if self.watching {
            self.wire.discard();
        }
    }
}

/// What a command does to the connection's `WATCH`, read from its name once.
#[derive(Clone, Copy)]
enum Watch {
    Keep,
    Set,
    Clear,
}

/// One command.
pub struct Cmd {
    args: Args,
    watch: Watch,
}

impl fmt::Debug for Cmd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Cmd([REDACTED])")
    }
}
/// The command `name`.
#[must_use]
pub fn cmd(name: &str) -> Cmd {
    let watch = if name.eq_ignore_ascii_case("WATCH") {
        Watch::Set
    } else if ["UNWATCH", "EXEC", "DISCARD"]
        .iter()
        .any(|verb| name.eq_ignore_ascii_case(verb))
    {
        Watch::Clear
    } else {
        Watch::Keep
    };
    let mut args = Args::new();
    args.bulk(name.as_bytes());
    Cmd { args, watch }
}

impl Cmd {
    /// Append an argument.
    pub fn arg<T: ToArgs>(&mut self, a: T) -> &mut Self {
        a.write_args(&mut self.args);
        self
    }

    /// Append one argument: `text` as it displays, written straight into the command.
    pub fn arg_fmt(&mut self, text: fmt::Arguments<'_>) -> &mut Self {
        self.args.bulk_fmt(text);
        self
    }

    /// Run it and convert its reply.
    ///
    /// # Errors
    /// The connection failed, the server answered an error, or the reply does not convert.
    pub async fn query<T: FromValue>(&self, c: &mut Conn) -> RedisResult<T> {
        T::from_value(c.request(self).await?)
    }

    /// Run it for its effect.
    ///
    /// # Errors
    /// As [`Cmd::query`].
    pub async fn exec(&self, c: &mut Conn) -> RedisResult<()> {
        c.request(self).await.map(drop)
    }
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
        assert!(Frame::default().measure(header.as_bytes()).is_err());
        let mut frame = Frame {
            max_bytes: Some(MAX_REPLY_BYTES + 1024),
            ..Frame::default()
        };
        assert_eq!(frame.measure(header.as_bytes()).unwrap(), None);
        let mut frame = Frame {
            max_bytes: Some(16),
            ..Frame::default()
        };
        assert!(frame.measure(b"$32\r\n").is_err());
    }
}
