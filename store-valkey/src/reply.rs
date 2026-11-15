// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OWNED RESP REPLIES, off the request path: the reply tree and its conversions to Rust values.
//! Only connect-time, lifecycle and migration queries build a reply tree (`Cmd::query`); every
//! per-op script reply is read in place (`Conn::query_in_place`) in the request-path module
//! `resp`. This module therefore carries no request-path marker.

use crate::resp::{
    bad, int, length, line, Detail, RedisError, RedisResult, Value, MAX_REPLY_DEPTH,
};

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
pub(crate) fn walk(buf: &[u8], at: usize, depth: usize) -> RedisResult<Option<(Value, usize)>> {
    let Some(&tag) = buf.get(at) else {
        return Ok(None);
    };
    let Some((text, next)) = line(buf, at + 1) else {
        return Ok(None);
    };
    match tag {
        b'+' => {
            let status = String::from_utf8_lossy(text).into_owned();
            Ok(Some((Value::Status(status), next)))
        }
        b'-' => {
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
            let pairs = items.into_iter().map(Self::from_value).collect();
            return pairs;
        }
        if !items.len().is_multiple_of(2) {
            return Err(RedisError::type_error(Detail::Fixed(
                "pairs from an odd-length array",
            )));
        }
        let mut out = Vec::with_capacity(items.len() / 2);
        let mut it = items.into_iter();
        while let (Some(a), Some(b)) = (it.next(), it.next()) {
            out.push((A::from_value(a)?, B::from_value(b)?));
        }
        Ok(out)
    }
}
