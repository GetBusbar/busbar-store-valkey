// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A RESP2 client over the host's connector: the subset of the Valkey protocol this store speaks,
//! sans-IO. Every byte goes out and comes back through the op's one connection (the store SDK's
//! [`Wire`]); this module only encodes commands, parses replies and converts them to Rust values.
//! No socket, no TLS stack and no runtime of its own: the host's connector owns all three.
//!
//! Commands use the host-owned connection; atomic persistence is published by the v4 script.

use std::fmt::{self, Write as _};

use busbar_contract::abi::sdk::conn::ConnFailure;
use busbar_contract::abi::sdk::cred::Cred;
use busbar_contract::abi::sdk::store::wire::Wire;
use busbar_contract::secure::SecureVec;

pub(crate) use crate::reply::FromValue;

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
        Self {
            repr: Repr::Io(crate::cold::failure_text(e)),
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

    /// Whether the server answered `NOSCRIPT`: an `EVALSHA` whose script it does not hold (nothing
    /// ran).
    pub(crate) fn is_noscript(&self) -> bool {
        matches!(&self.repr, Repr::Server(text) if text.starts_with("NOSCRIPT"))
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
pub(crate) const MAX_REPLY_DEPTH: usize = 32;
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
/// while the buffer it measures only grows; start afresh ([`Frame::default`]) after a reply is
/// drained.
#[derive(Debug, Default)]
struct Frame {
    /// Offset of the next element to measure.
    at: usize,
    /// Elements still to come in each array being walked, outermost first.
    open: Vec<u64>,
    /// Whether the root counter has been initialized.
    started: bool,
    /// Already searched prefix of an incomplete header.
    searched: usize,
    /// Total array entries declared in this frame.
    elements: u64,
    /// v4 uses the explicit instance allocation budget instead of the legacy byte ceiling.
    max_bytes: Option<usize>,
}

impl Frame {
    /// Measure on from where the last call stopped: the length of the whole reply at the front of
    /// `buf`, or `None` while `buf` does not hold it yet. Allocates and copies nothing.
    ///
    /// # Errors
    /// Bytes that are not RESP2, an array nested deeper than 32, or a length that overflows.
    fn measure(&mut self, buf: &[u8]) -> RedisResult<Option<usize>> {
        if !self.started {
            self.started = true;
            self.open.push(1);
        }
        while let Some(&left) = self.open.last() {
            if left == 0 {
                self.open.pop();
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
                    if self.open.len() > MAX_REPLY_DEPTH {
                        return Err(bad("arrays are nested too deeply"));
                    }
                    if let Some(n) = n.filter(|&n| n > 0) {
                        self.elements = self.elements.saturating_add(n.unsigned_abs());
                        if self.elements > MAX_REPLY_ELEMENTS {
                            return Err(bad("reply exceeds the array element limit"));
                        }
                        // This array is one of its parent's elements: counted before its items.
                        if let Some(top) = self.open.last_mut() {
                            *top -= 1;
                        }
                        self.open.push(n.unsigned_abs());
                        self.at = next;
                        continue;
                    }
                    next
                }
                _ => return Err(bad("an unknown reply type")),
            };
            if let Some(top) = self.open.last_mut() {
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
        Some(_) => crate::reply::walk(buf, 0, 0),
    }
}

/// Room ahead of a command's arguments for its array header: `*`, any `usize` and CRLF.
const HEADER: usize = 1 + 20 + 2;

/// A command's arguments, encoded as RESP2 bulk strings as they are written, behind room for the
/// array header: from its first argument to the wire, a command is this one buffer. It wipes its
/// bytes when dropped and whenever it outgrows an allocation, as arguments may carry secrets.
pub struct Args {
    /// `HEADER` bytes of room (the header right-aligned in it), then the encoded arguments.
    buf: SecureVec,
    /// Where the array header starts.
    start: usize,
    /// Bulk strings written.
    count: usize,
}

impl Args {
    pub(crate) fn new() -> Self {
        let mut args = Self {
            buf: SecureVec::with_capacity(HEADER + 64).unwrap_or_default(),
            start: HEADER,
            count: 0,
        };
        args.buf.extend_from_slice(&[0; HEADER]);
        args.seal();
        args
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
        self.buf.extend_from_slice(b"$");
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
        struct Append<'a>(&'a mut SecureVec);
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
        self.buf.extend_from_slice(b"$");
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
        self.buf.extend_from_slice(b"$");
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
        self.buf.extend_from_slice(body);
        self.count += other.count;
        self.seal();
    }

    /// The whole command: its array header, then its bulk strings.
    fn encoded(&self) -> &[u8] {
        &self.buf[self.start..]
    }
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

    async fn send(&mut self, command: &[u8]) -> RedisResult<()> {
        self.wire.write_all(command).await.map_err(|e| {
            self.wire.discard();
            RedisError::io(&e)
        })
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
    pub(crate) async fn native_rdb_chunk(&mut self, count: usize) -> RedisResult<SecureVec> {
        let mut bytes = SecureVec::with_capacity(count)
            .map_err(|_| RedisError::refused("native RDB chunk allocation"))?;
        while bytes.len() < count {
            self.wire.input(|input| {
                let take = (count - bytes.len()).min(input.len());
                bytes.extend_from_slice(&input[..take]);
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
