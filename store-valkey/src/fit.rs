// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SERVER FIT, and the one round trip the store's own upgrade needs of a connection.
//!
//! `server_fit` is the check `connected()` runs first on every connect: dev's checks, moved
//! unchanged (eviction policy, version, cluster, role, AOF), their texts word for word. The
//! migration calls the same function after detect has chosen its arm, before it writes or names
//! anything (MIGRATE-ON-BOOT r41 §A5 valkey, "Server fit").
//!
//! Off the request path: it runs once per connect and once per migration, never per op, so this
//! module carries no request-path marker.

use crate::resp::{cmd, Conn, RedisError, Value};
use std::future::Future;
use std::pin::Pin;

/// A reply the server will give: boxed, so a generic caller stays `Send` inside the host's drive.
pub(crate) type Reply<'a, T> = Pin<Box<dyn Future<Output = Result<T, Fail>> + Send + 'a>>;

/// A command the server did not answer: its text, whether it was a capability denial (`NOPERM`, an
/// unknown command), and whether it was the store's own refusal (`RedisError::refused`), whose text
/// reaches the caller as written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Fail {
    pub(crate) denied: bool,
    pub(crate) refused: bool,
    pub(crate) text: String,
}

impl From<RedisError> for Fail {
    fn from(e: RedisError) -> Self {
        Self {
            denied: e.is_capability_denial(),
            refused: e.is_refusal(),
            text: e.to_string(),
        }
    }
}

/// What the fit check and the migration ask of one connection.
pub(crate) trait Server: Send {
    /// One command; a server error reply is `Err`.
    fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value>;
    /// `GET key`, its value read in place by `read` (the value never leaves the connection's
    /// buffer); `None` when the key is absent.
    fn peek<'a, R: Send + 'a>(
        &'a mut self,
        key: &'a [u8],
        read: fn(&[u8]) -> R,
    ) -> Reply<'a, Option<R>>;
    /// About one second: the poll interval of the live-writer retry and the lease wait. A blocking
    /// pop of a key nothing pushes: the server holds the reply for a second and writes nothing.
    fn pause(&mut self) -> Reply<'_, ()> {
        Box::pin(async move {
            let args: [&[u8]; 3] = [b"BLPOP", b"busbar:migrate:wait", b"1"];
            self.call(&args).await.map(drop)
        })
    }
}

impl Server for Conn {
    fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
        Box::pin(async move {
            let (name, rest) = args.split_first().ok_or_else(|| Fail {
                text: "an empty command".into(),
                ..Fail::default()
            })?;
            let name = std::str::from_utf8(name).map_err(|_| Fail {
                text: "a command name that is not text".into(),
                ..Fail::default()
            })?;
            let mut command = cmd(name);
            for arg in rest {
                command.arg(*arg);
            }
            command.query::<Value>(self).await.map_err(Fail::from)
        })
    }
    fn peek<'a, R: Send + 'a>(
        &'a mut self,
        key: &'a [u8],
        read: fn(&[u8]) -> R,
    ) -> Reply<'a, Option<R>> {
        Box::pin(async move {
            let mut command = cmd("GET");
            command.arg(key);
            self.query_in_place(&command, |answer| match answer {
                [value] => Some(read(value)),
                _ => None,
            })
            .await
            .map_err(Fail::from)
        })
    }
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
}

impl Unfit {
    /// `connected()`'s own text for this refusal, as dev wrote it.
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
            Self::Inspect(text) => (*text).into(),
        }
    }
}

/// The server's fit for a v4 store with `local` durability (dev's checks, in dev's order).
///
/// # Errors
/// The first check the server fails.
pub(crate) async fn server_fit<S: Server>(s: &mut S, local: bool) -> Result<(), Unfit> {
    eviction(s).await.map_err(Unfit::Eviction)?;
    let server = info(s, b"server")
        .await
        .ok_or(Unfit::Inspect("cannot inspect Valkey version"))?;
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
    let cluster = info(s, b"cluster")
        .await
        .ok_or(Unfit::Inspect("cannot inspect cluster topology"))?;
    if !cluster
        .lines()
        .any(|line| line.trim() == "cluster_enabled:0")
    {
        return Err(Unfit::Cluster);
    }
    let role = s
        .call(&[b"ROLE".as_slice()])
        .await
        .map_err(|_| Unfit::Inspect("cannot inspect authoritative role"))?;
    if !matches!(&role, Value::Array(rows) if matches!(rows.first(), Some(Value::Data(name)) if name == b"master"))
    {
        return Err(Unfit::Role);
    }
    let config = config_get(
        s,
        &[
            b"appendonly".as_slice(),
            b"appendfsync".as_slice(),
            b"no-appendfsync-on-rewrite".as_slice(),
        ],
    )
    .await
    .ok_or(Unfit::Inspect("cannot inspect durability configuration"))?;
    let configured = |k: &str, v: &str| {
        config
            .iter()
            .any(|(key, value)| key.as_slice() == k.as_bytes() && value.as_slice() == v.as_bytes())
    };
    let persistence = info(s, b"persistence")
        .await
        .ok_or(Unfit::Inspect("cannot inspect persistence status"))?;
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
/// The refusal's text (a failed query's text unredacted: the caller redacts).
pub(crate) async fn eviction<S: Server>(s: &mut S) -> Result<(), String> {
    let pairs = config_get_raw(s, &[b"maxmemory-policy".as_slice()])
        .await
        .map_err(|e| {
            if e.refused {
                e.text
            } else {
                format!("valkey inspect eviction policy: {}", e.text)
            }
        })?;
    let policy = pairs
        .iter()
        .find(|(k, _)| k.as_slice() == b"maxmemory-policy")
        .map(|(_, v)| String::from_utf8_lossy(v));
    match policy.as_deref() {
        Some("noeviction") => Ok(()),
        Some(other) => Err(format!(
            "maxmemory-policy is '{other}', not 'noeviction': an eviction policy \
             can silently drop a denylist entry (un-revoking a key) or a metering row \
             (destroying billing evidence) under memory pressure with no error anywhere. \
             Refusing to start. Run `CONFIG SET maxmemory-policy noeviction` (and persist it in \
             the server's own config, since CONFIG SET does not survive a restart) before \
             pointing busbar at this instance."
        )),
        None => Err(
            "CONFIG GET maxmemory-policy returned no value — either this server \
             restricts CONFIG GET via ACL, or something unexpected happened. Refusing to start: \
             cannot verify the noeviction invariant governance data durability depends on."
                .to_string(),
        ),
    }
}

/// `INFO <section>` as text; `None` when it fails or is not text.
async fn info<S: Server>(s: &mut S, section: &[u8]) -> Option<String> {
    match s.call(&[b"INFO".as_slice(), section]).await.ok()? {
        Value::Data(bytes) => String::from_utf8(bytes).ok(),
        Value::Status(text) => Some(text),
        _ => None,
    }
}

/// `CONFIG GET` of `names`, as (name, value) pairs; `None` when it fails or is not pairs.
pub(crate) async fn config_get<S: Server>(
    s: &mut S,
    names: &[&[u8]],
) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    config_get_raw(s, names).await.ok()
}

async fn config_get_raw<S: Server>(
    s: &mut S,
    names: &[&[u8]],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, Fail> {
    let mut args: Vec<&[u8]> = vec![b"CONFIG".as_slice(), b"GET".as_slice()];
    args.extend_from_slice(names);
    let shape = || Fail {
        text: "CONFIG GET answered something other than name/value pairs".into(),
        ..Fail::default()
    };
    let Value::Array(items) = s.call(&args).await? else {
        return Err(shape());
    };
    let mut out = Vec::with_capacity(items.len() / 2);
    for pair in items.chunks(2) {
        match pair {
            [Value::Data(k), Value::Data(v)] => out.push((k.clone(), v.clone())),
            _ => return Err(shape()),
        }
    }
    Ok(out)
}
