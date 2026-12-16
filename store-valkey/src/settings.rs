// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SETTINGS BAG, and its conversion (ABI-MIN3-INTERFACE §7.2 round 31; MIGRATE-ON-BOOT r41 §A4 valkey).
//! Called from `open` and `check` on every load path. 1.6 reads `url`, `durability` (`local`, the only one)
//! and `input_budget`; a 1.5.x bag held `url` and maybe `connect_timeout_ms` and ignored every other key.
//!
//! The conversion: `url` is kept as written (core maps it back to the operator's reference); `connect_timeout_ms`
//! leaves the bag for core's limits (`CORE_CFG(LIMITS, "", {"connect_timeout_ms": n})`) only when it reads as a
//! positive integer, else it is dropped (1.5.5 used its default); a bag without `input_budget` is a 1.5.x bag,
//! whose `durability` (1.5.5 ignored it and used the store as durable) is replaced by `local`; `input_budget`
//! gains 67108864; every other key is dropped, one report line each naming the key and never its value. A bag
//! that already is canonical answers nothing (`canonical` is `None`), so a second `open` of the returned CONFIG
//! is a fixed point.
//!
//! Off the request path: it runs once per `check` or `open`.

use std::collections::BTreeMap;

use crate::target::{parse_target, Target};
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::CoreSection;

/// The JSON Schema of the settings bag: every shape `open` accepts (round 31).
pub(crate) const SCHEMA: &str = include_str!("v4/settings.schema.json");

/// The budget a bag without one is given.
pub(crate) const DEFAULT_BUDGET: u64 = 67_108_864;

const BAD: &str = "invalid valkey plugin config";

/// What `open` learned from the bag.
#[derive(Debug)]
pub(crate) struct Settled {
    /// What the store dials.
    pub(crate) target: Target,
    /// The most request or reply bytes one entry holds.
    pub(crate) budget: usize,
    /// The canonical bag, when the bag held anything the store converts; `None` = the bag was canonical.
    /// It carries the URL (and its password), so it is wiped when dropped.
    pub(crate) canonical: Option<SecureVec>,
    /// The core config fragments the older bag held: (section, name, value JSON).
    pub(crate) core_cfg: Vec<(CoreSection, &'static str, Vec<u8>)>,
    /// One line per converted or dropped key (its name, never its value).
    pub(crate) removed: Vec<String>,
}

fn config(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// Containers a bag may nest: the recursion limit of the serde_json reading the bag had (128
/// counted down, refused at zero, so 127 levels).
const DEPTH: usize = 128;

/// The bag is not one JSON document.
struct Malformed;

/// A JSON value's kind.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

fn kind_of(kind: Kind) -> &'static str {
    match kind {
        Kind::Null => "null",
        Kind::Bool => "a boolean",
        Kind::Number => "a number",
        Kind::String => "a string",
        Kind::Array => "an array",
        Kind::Object => "an object",
    }
}

/// One checked member value, borrowed from the bag: a string's raw text between its quotes (escapes
/// not decoded), any other value's whole text.
#[derive(Clone, Copy)]
struct Raw<'a> {
    kind: Kind,
    text: &'a [u8],
}

impl Raw<'_> {
    /// A number that reads as a u64 (serde_json's `as_u64` over its arbitrary-precision text).
    fn as_u64(&self) -> Option<u64> {
        if self.kind != Kind::Number {
            return None;
        }
        std::str::from_utf8(self.text).ok()?.parse().ok()
    }

    /// A byte count the schema's `integer` admits: a whole number, also when written with a fraction or an
    /// exponent (`4096.0`, `1e3`). One past the address space saturates at `isize::MAX` (the most any buffer
    /// can hold, so it bounds nothing smaller, however large the exponent); a negative number or a non-zero
    /// fraction is `None`. Read exactly from the decimal text, never through a float that would round.
    fn whole_bytes(&self) -> Option<u64> {
        if self.kind != Kind::Number {
            return None;
        }
        whole_decimal(self.text)
    }

    /// A string's decoded text (for a value that is not secret).
    fn text(&self) -> Option<String> {
        (self.kind == Kind::String).then(|| decoded_name(self.text))
    }
}

/// A JSON number's text (checked against JSON's grammar by [`Reader::number`]) as a whole byte count, exactly:
/// its significand times ten to its exponent, with no float in between. A negative number or a non-zero
/// fraction is `None`; a whole number past `isize::MAX`, however large its exponent, saturates there.
fn whole_decimal(text: &[u8]) -> Option<u64> {
    const CAP: u64 = isize::MAX as u64;
    let (signed, text) = match text.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (mantissa, exponent) = match text.iter().position(|b| matches!(b, b'e' | b'E')) {
        Some(at) => (text.get(..at)?, text.get(at + 1..)?),
        None => (text, &[][..]),
    };
    let (int, frac) = match mantissa.iter().position(|b| *b == b'.') {
        Some(at) => (mantissa.get(..at)?, mantissa.get(at + 1..)?),
        None => (mantissa, &[][..]),
    };
    let (negative, exponent) = match exponent.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, exponent),
    };
    let digits = || int.iter().chain(frac);
    if !digits().chain(exponent).all(u8::is_ascii_digit) {
        return None;
    }
    // The exponent's magnitude saturates: past u64 it saturates the value or leaves a fraction all the same.
    let magnitude = exponent.iter().fold(0u64, |n, b| {
        n.saturating_mul(10).saturating_add(u64::from(b - b'0'))
    });
    let total = int.len() + frac.len();
    let lead = digits().take_while(|b| **b == b'0').count();
    if lead == total {
        return Some(0);
    }
    // Every zero spelling (`-0`, `-0.0`, `-0e0`) is 0 above; any other negative number is none.
    if signed {
        return None;
    }
    let trail = digits().rev().take_while(|b| **b == b'0').count();
    let significant = total - lead - trail;
    // The value is the significant digits (the last one non-zero) times ten to `shift`.
    let magnitude = i128::from(magnitude);
    let exponent = if negative { -magnitude } else { magnitude };
    let shift = exponent - i128::try_from(frac.len()).ok()? + i128::try_from(trail).ok()?;
    if shift < 0 {
        return None;
    }
    // More than 19 whole digits is at least 10^19, past the cap.
    if i128::try_from(significant).ok()? + shift > 19 {
        return Some(CAP);
    }
    let n = digits()
        .skip(lead)
        .take(significant)
        .try_fold(0u64, |n, b| {
            n.checked_mul(10)?.checked_add(u64::from(b - b'0'))
        })
        .and_then(|n| n.checked_mul(10u64.checked_pow(u32::try_from(shift).ok()?)?));
    Some(n.map_or(CAP, |n| n.min(CAP)))
}

/// The bag's top-level value, as `settle` needs it.
enum Top<'a> {
    /// Not an object: its kind, for the refusal.
    Other(Kind),
    /// An object's members by name; a member named twice keeps its last value, as a JSON map did.
    Object(BTreeMap<String, Raw<'a>>),
}

/// The bag's own JSON reader (busbar#463). A general reader (serde_json) decodes an escaped string
/// through a plain scratch buffer it drops unwiped, and a `Value` tree owns every string in plain
/// memory; the URL with its password is one of them. This one checks the whole document in place
/// and borrows every value; only `url` is decoded, by `settle`, straight into a [`SecureVec`]. It
/// accepts what the serde_json reading accepted: one UTF-8 JSON document, any number form, paired
/// `\u` surrogates, at most 127 nested containers, whitespace around it and nothing else.
struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> Result<(), Malformed> {
        if self.peek() == Some(byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    fn word(&mut self, word: &[u8]) -> Result<(), Malformed> {
        if self
            .text
            .get(self.at..)
            .is_some_and(|rest| rest.starts_with(word))
        {
            self.at += word.len();
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    /// Four hex digits, as a number.
    fn hex4(&mut self) -> Result<u32, Malformed> {
        let digits = self.text.get(self.at..self.at + 4).ok_or(Malformed)?;
        let mut unit = 0;
        for digit in digits {
            unit = unit << 4 | char::from(*digit).to_digit(16).ok_or(Malformed)?;
        }
        self.at += 4;
        Ok(unit)
    }

    /// One string, the reader at its opening quote: its raw text between the quotes, every escape
    /// checked (a `\u` surrogate must pair) but nothing decoded or copied.
    fn string(&mut self) -> Result<&'a [u8], Malformed> {
        self.eat(b'"')?;
        let start = self.at;
        loop {
            match self.peek().ok_or(Malformed)? {
                b'"' => {
                    let raw = self.text.get(start..self.at).ok_or(Malformed)?;
                    self.at += 1;
                    return Ok(raw);
                }
                b'\\' => {
                    self.at += 1;
                    match self.peek().ok_or(Malformed)? {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.at += 1,
                        b'u' => {
                            self.at += 1;
                            let unit = self.hex4()?;
                            if (0xD800..0xDC00).contains(&unit) {
                                self.word(b"\\u")?;
                                if !(0xDC00..0xE000).contains(&self.hex4()?) {
                                    return Err(Malformed);
                                }
                            } else if (0xDC00..0xE000).contains(&unit) {
                                return Err(Malformed);
                            }
                        }
                        _ => return Err(Malformed),
                    }
                }
                0x00..=0x1F => return Err(Malformed),
                _ => self.at += 1,
            }
        }
    }

    /// Digits; how many.
    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    /// One number (JSON's grammar, any size): its raw text.
    fn number(&mut self) -> Result<&'a [u8], Malformed> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(Malformed),
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return Err(Malformed);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return Err(Malformed);
            }
        }
        self.text.get(start..self.at).ok_or(Malformed)
    }

    /// Check one value and step past it; `depth` is the containers still allowed.
    fn skip(&mut self, depth: usize) -> Result<(), Malformed> {
        match self.peek().ok_or(Malformed)? {
            b'{' => self.container(depth, b'}', true),
            b'[' => self.container(depth, b']', false),
            b'"' => self.string().map(drop),
            b't' => self.word(b"true"),
            b'f' => self.word(b"false"),
            b'n' => self.word(b"null"),
            _ => self.number().map(drop),
        }
    }

    /// The separator after a member or element: `true` at the container's end.
    fn next_or_end(&mut self, close: u8) -> Result<bool, Malformed> {
        self.space();
        match self.peek() {
            Some(b',') => {
                self.at += 1;
                self.space();
                Ok(false)
            }
            Some(c) if c == close => {
                self.at += 1;
                Ok(true)
            }
            _ => Err(Malformed),
        }
    }

    /// An array or object, the reader at its opening bracket.
    fn container(&mut self, depth: usize, close: u8, object: bool) -> Result<(), Malformed> {
        let depth = depth.checked_sub(1).filter(|d| *d > 0).ok_or(Malformed)?;
        self.at += 1;
        self.space();
        if self.peek() == Some(close) {
            self.at += 1;
            return Ok(());
        }
        loop {
            if object {
                self.string()?;
                self.space();
                self.eat(b':')?;
                self.space();
            }
            self.skip(depth)?;
            if self.next_or_end(close)? {
                return Ok(());
            }
        }
    }

    /// One value, checked and borrowed.
    fn value(&mut self, depth: usize) -> Result<Raw<'a>, Malformed> {
        let start = self.at;
        let kind = match self.peek().ok_or(Malformed)? {
            b'{' => Kind::Object,
            b'[' => Kind::Array,
            b'"' => {
                let text = self.string()?;
                return Ok(Raw {
                    kind: Kind::String,
                    text,
                });
            }
            b't' | b'f' => Kind::Bool,
            b'n' => Kind::Null,
            _ => Kind::Number,
        };
        self.skip(depth)?;
        let text = self.text.get(start..self.at).ok_or(Malformed)?;
        Ok(Raw { kind, text })
    }

    /// The bag object, the reader at its `{`: every member, checked and borrowed.
    fn members(&mut self) -> Result<BTreeMap<String, Raw<'a>>, Malformed> {
        let depth = DEPTH - 1;
        let mut members = BTreeMap::new();
        self.at += 1;
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(members);
        }
        loop {
            let name = decoded_name(self.string()?);
            self.space();
            self.eat(b':')?;
            self.space();
            let value = self.value(depth)?;
            members.insert(name, value);
            if self.next_or_end(b'}')? {
                return Ok(members);
            }
        }
    }
}

/// Decode a checked string's raw text into `out`, which is at least as long (no escape decodes
/// longer than it is written); the bytes written.
fn unescape(raw: &[u8], out: &mut [u8]) -> usize {
    let hex = |at: usize| {
        raw.get(at..at + 4).map_or(0, |digits| {
            digits.iter().fold(0, |unit, digit| {
                unit << 4 | char::from(*digit).to_digit(16).unwrap_or(0)
            })
        })
    };
    let mut n = 0;
    let mut at = 0;
    while let Some(&byte) = raw.get(at) {
        if byte != b'\\' {
            if let Some(slot) = out.get_mut(n) {
                *slot = byte;
                n += 1;
            }
            at += 1;
            continue;
        }
        let (c, step) = match raw.get(at + 1) {
            Some(b'b') => ('\u{8}', 2),
            Some(b'f') => ('\u{c}', 2),
            Some(b'n') => ('\n', 2),
            Some(b'r') => ('\r', 2),
            Some(b't') => ('\t', 2),
            Some(b'u') => {
                let unit = hex(at + 2);
                if (0xD800..0xDC00).contains(&unit) {
                    // A checked pair: `\uD8xx\uDCxx`, the low unit's digits six bytes on.
                    let code = 0x10000 + ((unit - 0xD800) << 10) + (hex(at + 8) & 0x3FF);
                    (
                        char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER),
                        12,
                    )
                } else {
                    (
                        char::from_u32(unit).unwrap_or(char::REPLACEMENT_CHARACTER),
                        6,
                    )
                }
            }
            Some(other) => (char::from(*other), 2),
            None => break,
        };
        at += step;
        if let Some(room) = out.get_mut(n..).filter(|room| room.len() >= c.len_utf8()) {
            n += c.encode_utf8(room).len();
        }
    }
    n
}

/// A member name, decoded (names are not secret).
fn decoded_name(raw: &[u8]) -> String {
    let mut out = vec![0; raw.len()];
    let n = unescape(raw, &mut out);
    out.truncate(n);
    String::from_utf8(out).unwrap_or_default()
}

/// Read the bag: one JSON document, an object or the kind it is instead.
fn read_bag(bytes: &[u8]) -> Result<Top<'_>, Malformed> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Malformed)?
        .as_bytes();
    let mut reader = Reader { text, at: 0 };
    reader.space();
    let top = if reader.peek() == Some(b'{') {
        Top::Object(reader.members()?)
    } else {
        Top::Other(reader.value(DEPTH)?.kind)
    };
    reader.space();
    if reader.at == text.len() {
        Ok(top)
    } else {
        Err(Malformed)
    }
}

/// A string member's raw text decoded into a wiping buffer (an escape never decodes longer than it
/// is written, so the buffer is sized once and truncated).
fn secret_text(raw: &[u8]) -> SecureVec {
    let mut out = SecureVec::zeroed(raw.len());
    let n = unescape(raw, &mut out);
    out.truncate(n);
    out
}

/// Decode one checked JSON string directly into wiping storage, without a general parser's scratch.
pub(crate) fn checked_secret_string(token: &str) -> Option<SecureVec> {
    let mut reader = Reader {
        text: token.as_bytes(),
        at: 0,
    };
    let raw = reader.string().ok()?;
    (reader.at == token.len()).then(|| secret_text(raw))
}

/// The canonical bag `{"durability":"…","input_budget":N,"url":"…"}`: the key order, compact spacing
/// and string escapes serde_json wrote it with, into a wiping buffer sized for the most the URL's
/// escapes can take, so it does not regrow.
fn canonical_bag(url: &[u8], durability: &str, budget: u64) -> Result<SecureVec, Fail> {
    let alloc = || Fail::failed_because(failed::F_LIMIT, "canonical settings allocation failed");
    let room = url
        .len()
        .checked_mul(6)
        .and_then(|n| n.checked_add(64 + durability.len()))
        .ok_or_else(alloc)?;
    let mut out = SecureVec::with_capacity(room).map_err(|_| alloc())?;
    out.extend(br#"{"durability":""#).map_err(|_| alloc())?;
    out.extend(durability.as_bytes()).map_err(|_| alloc())?;
    out.extend(br#"","input_budget":"#).map_err(|_| alloc())?;
    out.extend(budget.to_string().as_bytes())
        .map_err(|_| alloc())?;
    out.extend(br#","url":""#).map_err(|_| alloc())?;
    for &b in url {
        match b {
            b'"' => out.extend(br#"\""#).map_err(|_| alloc())?,
            b'\\' => out.extend(br"\\").map_err(|_| alloc())?,
            0x08 => out.extend(br"\b").map_err(|_| alloc())?,
            0x0C => out.extend(br"\f").map_err(|_| alloc())?,
            b'\n' => out.extend(br"\n").map_err(|_| alloc())?,
            b'\r' => out.extend(br"\r").map_err(|_| alloc())?,
            b'\t' => out.extend(br"\t").map_err(|_| alloc())?,
            0x00..=0x1F => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend(br"\u00").map_err(|_| alloc())?;
                out.extend(&[HEX[usize::from(b >> 4)], HEX[usize::from(b & 0xF)]])
                    .map_err(|_| alloc())?;
            }
            _ => out.push(b).map_err(|_| alloc())?,
        }
    }
    out.extend(br#""}"#).map_err(|_| alloc())?;
    Ok(out)
}

/// Reads the bag.
///
/// # Errors
/// REFUSED R_CONFIG: malformed JSON, a value that is not an object, a missing or unusable `url`, a URL the store
/// refuses, or a `durability` or `input_budget` that is not one of the accepted forms.
pub(crate) fn settle(bytes: &[u8]) -> Result<Settled, Fail> {
    let object = if bytes.trim_ascii().is_empty() {
        BTreeMap::new()
    } else {
        match read_bag(bytes) {
            Ok(Top::Object(object)) => object,
            Ok(Top::Other(kind)) => {
                return Err(config(format!(
                    "{BAD}: expected a JSON object, got {}",
                    kind_of(kind)
                )))
            }
            Err(Malformed) => return Err(config(format!("{BAD}: not valid JSON"))),
        }
    };
    let url = match object.get("url") {
        None => {
            return Err(config(format!(
                "{BAD}: `url` is required (a redis:// connection string)"
            )))
        }
        Some(raw) if raw.kind == Kind::Null => {
            return Err(config(format!(
                "{BAD}: `url` is required (a redis:// connection string)"
            )))
        }
        Some(raw) if raw.kind == Kind::String => secret_text(raw.text),
        Some(raw) => {
            return Err(config(format!(
                "{BAD}: `url` must be a non-empty string, got {}",
                kind_of(raw.kind)
            )))
        }
    };
    let text = std::str::from_utf8(&url)
        .ok()
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| config(format!("{BAD}: `url` must be a non-empty string")))?;
    let target = parse_target(text).map_err(|e| config(format!("{BAD}: url: {e}")))?;

    let mut removed = Vec::new();
    let mut core = Vec::new();
    let mut changed = false;
    // `connect_timeout_ms` is core's now.
    if let Some(timeout) = object.get("connect_timeout_ms") {
        changed = true;
        match timeout.as_u64().filter(|ms| *ms > 0) {
            Some(ms) => {
                removed
                    .push("moved settings.connect_timeout_ms to this instance's limits".to_owned());
                core.push((
                    CoreSection::Limits,
                    "",
                    format!("{{\"connect_timeout_ms\":{ms}}}").into_bytes(),
                ));
            }
            None => removed.push(
                "removed settings.connect_timeout_ms: not a positive integer, so 1.5.5 used its \
                 default"
                    .to_owned(),
            ),
        }
    }
    // A bag with `input_budget` is a 1.6 bag: its durability and budget are read as written.
    let current = object.contains_key("input_budget");
    let budget = match object.get("input_budget") {
        None => {
            changed = true;
            DEFAULT_BUDGET
        }
        Some(v) => v.whole_bytes().filter(|n| *n > 0).ok_or_else(|| {
            config(format!(
                "{BAD}: `input_budget` must be a positive integer (bytes)"
            ))
        })?,
    };
    let written = object.get("durability");
    let durability = match (current, written.map(|d| (d.kind, d.text()))) {
        (true, Some((_, Some(d)))) if d == "local" => d,
        // The store is durable only: its static describe facts never carry FB_EPHEMERAL (an FB_EPHEMERAL image is
        // core's absent-store default), so an instance answering DUR_EPHEMERAL could never open.
        (true, Some((_, Some(d)))) if d == "ephemeral" => {
            return Err(config(format!(
                "{BAD}: durability `ephemeral` is not supported: the valkey store is durable (`local`); \
                 for state lost on restart use the memory store (`store: {{module: memory}}`)"
            )))
        }
        (true, Some((_, Some(d)))) if d == "quorum" => {
            return Err(config(format!(
                "{BAD}: durability `quorum` is not supported (accepted: local)"
            )))
        }
        (true, Some((kind, _))) => {
            return Err(config(format!(
                "{BAD}: `durability` must be local, got {}",
                kind_of(kind)
            )))
        }
        (true, None) => {
            changed = true;
            "local".to_owned()
        }
        (false, Some(_)) => {
            changed = true;
            removed.push(
                "replaced settings.durability with local: 1.5.5 ignored it and used the store as \
                 durable"
                    .to_owned(),
            );
            "local".to_owned()
        }
        (false, None) => {
            changed = true;
            "local".to_owned()
        }
    };
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "url" | "durability" | "input_budget" | "connect_timeout_ms"
        ) {
            changed = true;
            removed.push(format!(
                "removed settings.{}: the valkey store never used this setting",
                key.escape_debug()
            ));
        }
    }
    let canonical = changed
        .then(|| canonical_bag(&url, &durability, budget))
        .transpose()?;
    Ok(Settled {
        target,
        budget: usize::try_from(budget).unwrap_or(usize::MAX),
        canonical,
        core_cfg: core,
        removed,
    })
}

/// B1 (STORE-ATOMIC, lane 1A): the store's declared `max_out` is the ONE commit bound core sizes a commit by
/// (row 12b, S5 (a)), so an instance input budget under it would refuse, R_INVALID for ever, a commit core is
/// entitled to send: `open` refuses such a budget, naming both numbers. The default ([`DEFAULT_BUDGET`]) is above it.
///
/// # Errors
/// REFUSED R_CONFIG: a budget below `max_out`.
pub(crate) fn budget_floor(budget: usize) -> Result<(), Fail> {
    let max_out = crate::store::OUT_MAX;
    if u64::try_from(budget).unwrap_or(u64::MAX) < max_out {
        return Err(config(format!(
            "input_budget {budget} is below this store's max_out {max_out}: core sizes one commit up to max_out, so \
             a smaller input budget would refuse it; set input_budget to at least {max_out} or omit it"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/settings_tests.rs"]
mod tests;
