// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OWNED RESP REPLIES, off the request path: the reply tree. Only connect-time, lifecycle and
//! migration queries build one (`Conn::request`); every per-op script reply is read in place
//! (`Conn::query_in_place`) in the request-path module `resp`. This module therefore carries no
//! request-path marker.

use crate::resp::{bad, int, length, line, RedisResult, Value, MAX_REPLY_DEPTH};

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
