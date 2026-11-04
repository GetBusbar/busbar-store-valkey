// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Sans-IO RESP2 command encoder and streaming reply parser over [`Wire`].

use std::fmt::{self, Write as _};

use crate::wire::{Wire, WireError};
use busbar_plugin_sdk::secure::SecureVec;

// Fits i128 decimal digits plus sign.
const DECIMAL_CAPACITY: usize = 40;

struct Decimal {
    bytes: [u8; DECIMAL_CAPACITY],
    len: usize,
}

impl Decimal {
    fn new(n: impl fmt::Display) -> Self {
        use std::io::Write as _;
        let mut bytes = [0; DECIMAL_CAPACITY];
        let mut rest: &mut [u8] = &mut bytes;
        let _ = write!(rest, "{n}");
        let len = DECIMAL_CAPACITY - rest.len();
        Self { bytes, len }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErrorKind {
    TypeError,
    Parse,
    InvalidClientConfig,
}

// Shape names only the reply kind, never its payload.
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
    Refused(String),
}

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

    #[must_use]
    pub(crate) fn io(e: WireError) -> Self {
        Self {
            repr: Repr::Io(e.0),
        }
    }

    #[must_use]
    pub(crate) fn refused(text: impl Into<String>) -> Self {
        Self {
            repr: Repr::Refused(text.into()),
        }
    }

    #[must_use]
    pub(crate) fn is_refusal(&self) -> bool {
        matches!(self.repr, Repr::Refused(_))
    }

    // Permanent capability denials only (excludes transient LOADING/BUSY/OOM/MASTERDOWN/READONLY/NOAUTH).
    #[must_use]
    pub(crate) fn is_capability_denial(&self) -> bool {
        let text = match &self.repr {
            Repr::Server(t) => t.as_str(),
            _ => return false,
        };
        text.starts_with("NOPERM")
            // What a script answers for a command its user may not run.
            || text.starts_with("ERR ACL failure in script")
            || text.starts_with("ERR unknown command")
            || text.starts_with("ERR unknown subcommand")
            || text.starts_with("ERR wrong number of arguments")
    }

    // Server errors that invalidate the connection for pooling.
    pub(crate) fn taints_connection(&self) -> bool {
        let text = match &self.repr {
            Repr::Server(t) => t.as_str(),
            _ => return false,
        };
        text.starts_with("NOAUTH") || text.starts_with("READONLY") || text.starts_with("MASTERDOWN")
    }

    // Permanent handshake auth/db errors.
    pub(crate) fn is_handshake_config(&self) -> bool {
        let text = match &self.repr {
            Repr::Server(t) => t.as_str(),
            _ => return false,
        };
        text.starts_with("WRONGPASS")
            || text.starts_with("NOPERM")
            || text.starts_with("ERR AUTH")
            || text.starts_with("ERR DB index is out of range")
            || text.starts_with("ERR value is out of range")
            || text.starts_with("ERR invalid DB index")
    }

    // SELECT of a nonzero db on a cluster node: the topology is refused, not the setting.
    pub(crate) fn is_cluster_select(&self) -> bool {
        matches!(&self.repr, Repr::Server(text) if text.starts_with("ERR SELECT is not allowed in cluster mode"))
    }

    pub(crate) fn is_noscript(&self) -> bool {
        matches!(&self.repr, Repr::Server(text) if text.starts_with("NOSCRIPT"))
    }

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

    pub(crate) fn server(text: String) -> Self {
        Self {
            repr: Repr::Server(text),
        }
    }

    // Keeps only fixed text of a refused AUTH: the server's own may echo the credentials.
    fn without_auth_text(self) -> Self {
        match self.repr {
            Repr::Server(text) => Self::server(crate::cold::auth_refusal(text)),
            repr => Self { repr },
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

pub(crate) type RedisResult<T> = Result<T, RedisError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Nil,
    Int(i64),
    Data(Vec<u8>),
    Status(String),
    Array(Vec<Value>),
    Error(String),
}

// Reply DoS bounds.
pub(crate) const MAX_REPLY_DEPTH: usize = 32;
pub(crate) const MAX_REPLY_BYTES: usize = 512 * 1024 * 1024;
const MAX_REPLY_LINE: usize = 64 * 1024;
pub(crate) const MAX_REPLY_ELEMENTS: u64 = 1_000_000;

impl Value {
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

pub(crate) fn length(t: &[u8]) -> RedisResult<Option<i64>> {
    match int(t)? {
        -1 => Ok(None),
        n if n < 0 => Err(bad("a negative length other than -1")),
        n => Ok(Some(n)),
    }
}

// Incremental RESP2 frame measurer; valid only while the underlying buffer grows without draining.
#[derive(Debug)]
struct Frame {
    at: usize,
    // Remaining element counts per open array level (open[0] = 1 for the root reply).
    open: [u64; MAX_REPLY_DEPTH + 1],
    depth: usize,
    searched: usize,
    elements: u64,
    max_bytes: usize,
    #[cfg(test)]
    steps: u64,
}

impl Frame {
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

fn parse_from(frame: &mut Frame, buf: &[u8]) -> RedisResult<Option<(Value, usize)>> {
    match frame.measure(buf)? {
        None => Ok(None),
        Some(_) => crate::reply::walk(buf, 0, 0),
    }
}

// Leading scratch space for the RESP array header and EVALSHA <sha> 1 <key> prefix.
const ROOM: usize = 128;

// RESP2 argument buffer with ROOM leading bytes for the command header; SecureVec wipes secrets on drop/growth.
pub(crate) struct Args {
    buf: SecureVec,
    failed: bool,
    count: usize,
    // Bytes remaining in the currently open bulk string.
    owed: usize,
}

impl fmt::Debug for Args {
    // Redact bytes: arguments may contain passwords or stored values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Args([REDACTED])")
    }
}

impl Args {
    pub(crate) fn new() -> Self {
        Self::over(SecureVec::new(), false)
    }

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

    pub(crate) fn check(&self) -> RedisResult<()> {
        if self.failed {
            Err(RedisError::allocation())
        } else {
            Ok(())
        }
    }

    // An upper bound on the bytes this command is sent as.
    pub(crate) fn frame_len(&self) -> usize {
        self.buf.len()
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

    pub(crate) fn raw(&mut self, bytes: &[u8]) {
        match self.owed.checked_sub(bytes.len()) {
            Some(owed) => {
                self.owed = owed;
                self.extend(bytes);
            }
            None => self.refuse(),
        }
    }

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

    // Rejects the command if owed != 0 so length-mismatched frames are never sent.
    pub(crate) fn close(&mut self) {
        match self.count.checked_add(1) {
            Some(count) if self.owed == 0 => {
                self.count = count;
                self.extend(b"\r\n");
            }
            _ => self.refuse(),
        }
    }

    pub(crate) fn bulk(&mut self, bytes: &[u8]) {
        self.open(bytes.len());
        self.raw(bytes);
        self.close();
    }

    pub(crate) fn bulk_hex(&mut self, bytes: &[u8]) {
        self.open(bytes.len().saturating_mul(2));
        self.hex(bytes);
        self.close();
    }

    pub(crate) fn num(&mut self, n: impl fmt::Display) {
        self.bulk(Decimal::new(n).as_bytes());
    }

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

    // Right-aligns the command header in ROOM ahead of encoded args; rejects failed or unclosed builds.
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

    pub(crate) fn encoded(&mut self) -> RedisResult<&[u8]> {
        use std::io::Write as _;
        let count = self.count;
        self.led(|lead| write!(lead, "*{count}\r\n"))
    }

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

// Max bulk strings returned by any Lua script (scan page = 5).
const MAX_ANSWER: usize = 5;

pub(crate) struct Answer<'a> {
    items: [&'a [u8]; MAX_ANSWER],
    len: usize,
}

impl<'a> Answer<'a> {
    // Replies longer than MAX_ANSWER yield an empty slice so no pattern matches.
    pub(crate) fn as_slice(&self) -> &[&'a [u8]] {
        &self.items[..self.len]
    }
}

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

struct Bulk<'a> {
    bytes: Option<&'a [u8]>,
    next: usize,
}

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

#[derive(Debug)]
pub(crate) struct Conn {
    wire: Wire,
    reply_budget: Option<usize>,
}

impl Conn {
    #[must_use]
    pub(crate) fn new(wire: Wire) -> Self {
        Self {
            wire,
            reply_budget: None,
        }
    }

    pub(crate) async fn send(&mut self, command: &[u8]) -> RedisResult<()> {
        self.wire.write_all(command).await.map_err(|e| {
            self.wire.discard();
            RedisError::io(e)
        })
    }

    pub(crate) async fn authenticate(
        &mut self,
        password: &[u8],
        user: Option<&str>,
    ) -> RedisResult<()> {
        self.request(&mut auth(password, user))
            .await
            .map(drop)
            .map_err(RedisError::without_auth_text)
    }

    // Per-instance byte budget; v4 packs rows into one bulk frame so MAX_REPLY_ELEMENTS does not cap rows.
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

    // `last` is false while a pipeline still has replies to read, so bytes past this one are its next reply.
    pub(crate) async fn read(&mut self, last: bool) -> RedisResult<Value> {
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
                if last {
                    self.wire.finish_reply();
                }
                return Ok(v);
            }
            self.fill_reply().await?;
        }
    }

    // Parses the reply in place from the connection buffer without copying payloads out.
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

    pub(crate) async fn request(&mut self, command: &mut Args) -> RedisResult<Value> {
        self.send(command.encoded()?).await?;
        match self.read(true).await? {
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

    pub(crate) fn host_steps(&self) -> u64 {
        self.wire.steps()
    }

    pub(crate) fn wire(&mut self) -> &mut Wire {
        &mut self.wire
    }

    pub(crate) fn into_wire(self) -> Wire {
        self.wire
    }
}

#[must_use]
pub(crate) fn cmd(name: &str) -> Args {
    let mut args = Args::new();
    args.bulk(name.as_bytes());
    args
}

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
