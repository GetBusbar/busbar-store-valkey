// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SERVER FIT, and the one round trip the store's own upgrade needs of a connection.
//!
//! `server_fit` is the check `open` runs (`door.rs` `upgrade`) after the store's own upgrade: dev's checks,
//! moved unchanged (eviction policy, version, cluster, role, AOF), their texts word for word. The
//! migration calls the same function after detect has chosen its arm, before it writes or names
//! anything (MIGRATE-ON-BOOT r41 §A5 valkey, "Server fit"). Once opened, `ValkeyStore` re-checks `server_fit`
//! on newly established connections and periodically on pooled connections.
//!
//! Off the hot path: it runs once per open, on migration, on untracked connections, and periodically on pooled
//! connections, so this module carries no request-path marker.

use crate::resp::{Args, Conn, RedisError, Value};
use busbar_plugin_sdk::secure::SecureVec;
use std::future::Future;
use std::pin::Pin;

/// The answers of a pipeline, in order; a failed exchange or a refused command may end it early.
pub(crate) type Replies<'a> = Pin<Box<dyn Future<Output = Vec<Result<Value, Fail>>> + Send + 'a>>;

/// A reply the server will give: boxed, so a generic caller stays `Send` inside the host's drive.
pub(crate) type Reply<'a, T> = Pin<Box<dyn Future<Output = Result<T, Fail>> + Send + 'a>>;

/// A command the server did not answer: its text, whether it was a capability denial (`NOPERM`, an
/// unknown command), whether it was the store's own refusal (`RedisError::refused`), whose text
/// reaches the caller as written, and whether it hit a fixed bound.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Fail {
    pub(crate) denied: bool,
    pub(crate) refused: bool,
    /// A reply over a byte or element limit, or a failed allocation: the same on every retry.
    pub(crate) limit: bool,
    pub(crate) text: String,
}

impl From<RedisError> for Fail {
    fn from(e: RedisError) -> Self {
        Self {
            denied: e.is_capability_denial(),
            refused: e.is_refusal(),
            limit: e.is_limit() || e.is_allocation(),
            text: e.to_string(),
        }
    }
}

/// What the fit check and the migration ask of one connection.
pub(crate) trait Server: Send {
    /// One command; a server error reply is `Err`.
    fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value>;
    /// Several commands, answered in order. The list ends at the first error unless the server
    /// takes them all in one round trip.
    fn call_all<'a>(&'a mut self, commands: &'a [&'a [&'a [u8]]]) -> Replies<'a> {
        Box::pin(async move {
            let mut out = Vec::with_capacity(commands.len());
            for command in commands {
                let answer = self.call(command).await;
                let failed = answer.is_err();
                out.push(answer);
                if failed {
                    break;
                }
            }
            out
        })
    }
    /// Host steps this connection has spent; 0 where nothing counts them.
    fn host_steps(&self) -> u64 {
        0
    }
    /// The store SDK has no timer step. Let the host await a keyless WAIT on the primary:
    /// an unreachable replica count makes the one-second timeout the poll interval.
    fn pause(&mut self) -> Reply<'_, ()> {
        Box::pin(async move {
            let args: [&[u8]; 3] = [b"WAIT", b"2147483647", b"1000"];
            self.call(&args).await.map(drop)
        })
    }
    /// Reply budget in bytes enforced by `scan.lua` on this connection.
    fn reply_budget(&self) -> usize {
        usize::try_from(crate::store::OUT_MAX).unwrap_or(usize::MAX)
    }
}

impl Server for Conn {
    fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
        Box::pin(async move {
            if args.is_empty() {
                return Err(Fail {
                    text: "an empty command".into(),
                    ..Fail::default()
                });
            }
            let mut command = Args::new();
            for arg in args {
                command.bulk(arg);
            }
            self.request(&mut command).await.map_err(Fail::from)
        })
    }
    // One write, then the replies: a fit check costs one round trip, not one a command.
    fn call_all<'a>(&'a mut self, commands: &'a [&'a [&'a [u8]]]) -> Replies<'a> {
        Box::pin(async move {
            let mut out = Vec::with_capacity(commands.len());
            let sent = match encoded(commands) {
                Ok(frame) => self.send(&frame).await,
                Err(e) => Err(e),
            };
            if let Err(e) = sent {
                out.push(Err(e.into()));
                return out;
            }
            let mut tainted = false;
            for left in (0..commands.len()).rev() {
                let answer = match self.read(left == 0).await {
                    Ok(Value::Error(text)) => {
                        let error = RedisError::server(text);
                        tainted |= error.taints_connection();
                        Err(error)
                    }
                    Ok(value) => Ok(value),
                    // The replies left unread went with the connection.
                    Err(e) => {
                        out.push(Err(e.into()));
                        return out;
                    }
                };
                out.push(answer.map_err(Fail::from));
            }
            if tainted {
                self.wire().discard();
            }
            out
        })
    }
    fn host_steps(&self) -> u64 {
        Conn::host_steps(self)
    }
    fn reply_budget(&self) -> usize {
        self.configured_reply_budget()
            .unwrap_or_else(|| usize::try_from(crate::store::OUT_MAX).unwrap_or(usize::MAX))
    }
}

fn encoded(commands: &[&[&[u8]]]) -> Result<SecureVec, RedisError> {
    let mut frame = SecureVec::new();
    for command in commands {
        let mut args = Args::new();
        for arg in *command {
            args.bulk(arg);
        }
        frame
            .extend(args.encoded()?)
            .map_err(|_| RedisError::allocation())?;
    }
    Ok(frame)
}

/// Why this server cannot hold a v4 store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unfit {
    /// `INFO server` names a major version below 8 (the number read).
    Version(u32),
    /// `INFO cluster` does not say `cluster_enabled:0`.
    Cluster,
    /// `ROLE` is not `master`.
    Role,
    /// The eviction policy is not `noeviction`, or could not be read: the refusal's text.
    Eviction(String),
    /// `durability: local` on a server without healthy AOF.
    Durability,
    /// The server could not be inspected: the fixed text.
    Inspect(&'static str),
    /// A required inspection command was definitively denied.
    Denied(&'static str),
}

impl Unfit {
    /// The open's own text for this refusal, as dev wrote it.
    pub(crate) fn text(&self) -> String {
        match self {
            Self::Version(_) => "Valkey v4 requires server 8 or newer".into(),
            Self::Cluster => "Valkey Cluster unsupported: endpoint routing and complete legacy \
                              namespace inspection are required"
                .into(),
            Self::Role => "v4 requires an authoritative writable primary".into(),
            Self::Eviction(text) => text.clone(),
            Self::Durability => "local durability requires healthy AOF with appendfsync always \
                                 and no fsync suppression"
                .into(),
            Self::Inspect(text) | Self::Denied(text) => (*text).into(),
        }
    }
}

/// Preserve capability denials separately from transient or unreadable inspection replies.
fn inspection(error: Fail, text: &'static str) -> Unfit {
    if error.denied {
        Unfit::Denied(text)
    } else {
        Unfit::Inspect(text)
    }
}

/// The server's fit for a v4 store with `local` durability (dev's checks, in dev's order).
///
/// # Errors
/// The first check the server fails.
pub(crate) async fn server_fit<S: Server>(s: &mut S, local: bool) -> Result<(), Unfit> {
    let commands: [&[&[u8]]; 6] = [
        &[b"CONFIG", b"GET", b"maxmemory-policy"],
        &[b"INFO", b"server"],
        &[b"INFO", b"cluster"],
        &[b"ROLE"],
        &[
            b"CONFIG",
            b"GET",
            b"appendonly",
            b"appendfsync",
            b"no-appendfsync-on-rewrite",
        ],
        &[b"INFO", b"persistence"],
    ];
    let mut answers = s.call_all(&commands).await.into_iter();
    let mut next = || {
        answers.next().unwrap_or_else(|| {
            Err(Fail {
                text: "the server answered fewer replies than commands".into(),
                ..Fail::default()
            })
        })
    };
    eviction(next())?;
    let server = info(next()).map_err(|e| inspection(e, "cannot inspect Valkey version"))?;
    let version = server
        .lines()
        .find_map(|line| line.strip_prefix("valkey_version:"))
        .or_else(|| {
            server
                .lines()
                .find_map(|line| line.strip_prefix("redis_version:"))
        })
        .and_then(|v| v.trim().split('.').next()?.parse::<u32>().ok())
        .ok_or(Unfit::Inspect("cannot establish Valkey version"))?;
    if version < 8 {
        return Err(Unfit::Version(version));
    }
    let cluster = info(next()).map_err(|e| inspection(e, "cannot inspect cluster topology"))?;
    if !cluster
        .lines()
        .any(|line| line.trim() == "cluster_enabled:0")
    {
        return Err(Unfit::Cluster);
    }
    let role = next().map_err(|e| inspection(e, "cannot inspect authoritative role"))?;
    if !matches!(&role, Value::Array(rows) if matches!(rows.first(), Some(Value::Data(name)) if name == b"master"))
    {
        return Err(Unfit::Role);
    }
    let config = next()
        .and_then(config_pairs)
        .map_err(|e| inspection(e, "cannot inspect durability configuration"))?;
    let configured = |k: &str, v: &str| {
        config
            .iter()
            .any(|(key, value)| key.as_slice() == k.as_bytes() && value.as_slice() == v.as_bytes())
    };
    let persistence =
        info(next()).map_err(|e| inspection(e, "cannot inspect persistence status"))?;
    let durable = configured("appendonly", "yes")
        && configured("appendfsync", "always")
        && configured("no-appendfsync-on-rewrite", "no")
        && persistence.lines().any(|v| v.trim() == "aof_enabled:1")
        && persistence
            .lines()
            .any(|v| v.trim() == "aof_last_write_status:ok");
    if local && !durable {
        return Err(Unfit::Durability);
    }
    Ok(())
}

/// The eviction policy must be `noeviction` (dev's `assert_noeviction`, its texts unchanged).
///
/// # Errors
/// [`Unfit::Eviction`] when `maxmemory-policy` is not `noeviction`, missing, or denied/refused, or
/// [`Unfit::Inspect`] when the query fails transiently or with an unreadable reply.
fn eviction(answer: Result<Value, Fail>) -> Result<(), Unfit> {
    let pairs = answer.and_then(config_pairs).map_err(|e| {
        if e.refused || e.denied {
            Unfit::Eviction(if e.refused {
                e.text
            } else {
                format!("valkey inspect eviction policy: {}", e.text)
            })
        } else {
            Unfit::Inspect("cannot inspect eviction policy")
        }
    })?;
    let policy = pairs
        .iter()
        .find(|(k, _)| k.as_slice() == b"maxmemory-policy")
        .map(|(_, v)| crate::cold::printable(v));
    match policy.as_deref() {
        Some("noeviction") => Ok(()),
        Some(other) => Err(Unfit::Eviction(format!(
            "maxmemory-policy is '{other}', not 'noeviction': an eviction policy \
             can silently drop any record core committed (a revocation or a ledger count among \
             them) under memory pressure with no error anywhere. \
             Refusing to start. Run `CONFIG SET maxmemory-policy noeviction` (and persist it in \
             the server's own config, since CONFIG SET does not survive a restart) before \
             pointing busbar at this instance."
        ))),
        None => Err(Unfit::Eviction(
            "CONFIG GET maxmemory-policy returned no value — either this server \
             restricts CONFIG GET via ACL, or something unexpected happened. Refusing to start: \
             cannot verify the noeviction invariant governance data durability depends on."
                .to_string(),
        )),
    }
}

/// An `INFO <section>` answer as text, retaining capability denials and transport failures.
fn info(answer: Result<Value, Fail>) -> Result<String, Fail> {
    let malformed = || Fail {
        text: "INFO answered something other than text".into(),
        ..Fail::default()
    };
    match answer? {
        Value::Data(bytes) => String::from_utf8(bytes).map_err(|_| malformed()),
        Value::Status(text) => Ok(text),
        _ => Err(malformed()),
    }
}

/// Names and values, as `CONFIG GET` answers them.
pub(crate) type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// `CONFIG GET` pairs, retaining capability denials and transport failures.
pub(crate) async fn config_get<S: Server>(s: &mut S, names: &[&[u8]]) -> Result<Pairs, Fail> {
    let mut args: Vec<&[u8]> = vec![b"CONFIG".as_slice(), b"GET".as_slice()];
    args.extend_from_slice(names);
    config_pairs(s.call(&args).await?)
}

fn config_pairs(answer: Value) -> Result<Pairs, Fail> {
    let shape = || Fail {
        text: "CONFIG GET answered something other than name/value pairs".into(),
        ..Fail::default()
    };
    let Value::Array(items) = answer else {
        return Err(shape());
    };
    let mut out = Vec::with_capacity(items.len() / 2);
    let mut items = items.into_iter();
    while let Some(key) = items.next() {
        match (key, items.next()) {
            (Value::Data(k), Some(Value::Data(v))) => out.push((k, v)),
            _ => return Err(shape()),
        }
    }
    Ok(out)
}
