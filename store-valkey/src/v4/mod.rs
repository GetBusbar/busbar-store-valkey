// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Normal primitive backend. Legacy decoding and migration are independent.
//! Every candidate publishes exactly one native MSET after read-only preparation.

use crate::resp::{cmd, Args, Cmd, Conn, Value};
use crate::{Hex, ValkeyStore};
use busbar_contract::abi::sdk::conn::Host;
use busbar_contract::abi::sdk::store::v4::{
    backend::{Backend, CommitSlot, Committed},
    metadata,
};
use busbar_contract::abi::sdk::store::wire::drive_kept;
use busbar_contract::abi::sdk::store::{Op, Step};
use busbar_contract::persistence::{self as p, control, *};
use busbar_contract::redacted::Secret;
use std::sync::{Arc, Mutex, OnceLock};

mod bootstrap;

// Slot rows replaced receipts (STORE-TRANSACTIONS §2.6); a receipt-era dataset is refused.
use busbar_contract::abi::sdk::store::v4::slot::{
    PHYSICAL_VERSION, RECEIPT_ERA_REFUSAL, RECEIPT_ERA_VERSION,
};

busbar_contract::own_seal!(Own);
const META: &str = "busbar:v4:metadata";
#[cfg(test)]
const COMMON: &str = include_str!("common.lua");
#[cfg(test)]
const CONNECT: &str = include_str!("connect.lua");
#[cfg(test)]
const READ: &str = include_str!("read.lua");
#[cfg(test)]
const SCAN: &str = include_str!("scan.lua");
#[cfg(test)]
const COMMIT: &str = include_str!("commit.lua");

/// One per-op script's whole source, spelled at compile time: the common functions, then the
/// script; and the same behind the target guard. Each form is sent to the server once per process
/// with `SCRIPT LOAD` (again only after a `NOSCRIPT`), and every op sends `EVALSHA` of the SHA1
/// the server returned (WASTE-STORES W17).
struct Script {
    plain: &'static str,
    guarded: &'static str,
    plain_sha: OnceLock<[u8; SHA_LEN]>,
    guarded_sha: OnceLock<[u8; SHA_LEN]>,
}
/// A script SHA1 in hex, as `SCRIPT LOAD` answers it and `EVALSHA` takes it.
const SHA_LEN: usize = 40;
/// A script could not be loaded (or the server lost it twice in one op): nothing ran.
const SCRIPT_UNAVAILABLE: &str = "V4_SCRIPT_UNAVAILABLE";

impl Script {
    /// This form's SHA: the one this process already loaded, or a `SCRIPT LOAD` of the body when
    /// none is kept yet or on `reload` (the server answered `NOSCRIPT`). The answer must be 40 hex
    /// digits and, once kept, never changes: it is the SHA1 of a constant body.
    async fn sha(
        &self,
        c: &mut Conn,
        guarded: bool,
        reload: bool,
    ) -> Result<[u8; SHA_LEN], crate::resp::RedisError> {
        let (body, kept) = if guarded {
            (self.guarded, &self.guarded_sha)
        } else {
            (self.plain, &self.plain_sha)
        };
        if let (false, Some(sha)) = (reload, kept.get()) {
            return Ok(*sha);
        }
        let unavailable = || crate::resp::RedisError::refused(SCRIPT_UNAVAILABLE);
        let mut load = cmd("SCRIPT");
        load.arg("LOAD").arg(body);
        let sha = c
            .query_in_place(&load, |answer| match answer {
                [sha] => <[u8; SHA_LEN]>::try_from(*sha).ok(),
                _ => None,
            })
            .await
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        if !sha.iter().all(u8::is_ascii_hexdigit) || *kept.get_or_init(|| sha) != sha {
            return Err(unavailable());
        }
        Ok(sha)
    }
}

/// Send `EVALSHA` of `script`'s plain or guarded form, followed by what `tail` writes, and read
/// the reply in place with `read`. A `NOSCRIPT` answer means nothing ran: load once more and retry
/// once; a second `NOSCRIPT` is [`SCRIPT_UNAVAILABLE`].
async fn run_script<R>(
    c: &mut Conn,
    script: &Script,
    guarded: bool,
    tail: impl Fn(&mut Cmd),
    read: impl FnOnce(&[&[u8]]) -> R,
) -> Result<R, crate::resp::RedisError> {
    let unavailable = || crate::resp::RedisError::refused(SCRIPT_UNAVAILABLE);
    let mut read = Some(read);
    let mut reload = false;
    loop {
        let sha = script.sha(c, guarded, reload).await?;
        let mut command = cmd("EVALSHA");
        command.arg(&sha[..]);
        tail(&mut command);
        match c
            .query_in_place(&command, |answer| read.take().map(|read| read(answer)))
            .await
        {
            Err(e) if e.is_noscript() => {
                if reload {
                    return Err(unavailable());
                }
                reload = true;
            }
            Err(e) => return Err(e),
            Ok(Some(r)) => return Ok(r),
            Ok(None) => return Err(unavailable()),
        }
    }
}

macro_rules! script {
    ($file:literal) => {
        Script {
            plain: concat!(include_str!("common.lua"), "\n", include_str!($file)),
            // The guard a script runs behind while a native upgrade targets the dataset: the
            // upgrade's control record must still name the caller's token.
            guarded: concat!(
                "local raw=redis.call('GET',KEYS[2]); if not raw then return redis.error_reply('V4_SOURCE_CHANGED') end local c=cjson.decode(raw); local token=ARGV[#ARGV]; table.remove(ARGV); if c.stage<4 or #c.token~=32 or string.char(unpack(c.token))~=token then return redis.error_reply('V4_SOURCE_CHANGED') end\n",
                include_str!("common.lua"),
                "\n",
                include_str!($file)
            ),
            plain_sha: OnceLock::new(),
            guarded_sha: OnceLock::new(),
        }
    };
}

static EVAL_CONNECT: Script = script!("connect.lua");
static EVAL_READ: Script = script!("read.lua");
static EVAL_SCAN: Script = script!("scan.lua");
static EVAL_COMMIT: Script = script!("commit.lua");

/// This type and its owner seal stay private to the primitive door.
#[derive(Clone)]
struct OwnBackend(Arc<State>);
struct State {
    transport: ValkeyStore,
    owner: Own,
    info: OnceLock<BackendInfo>,
    proposed: BackendInfo,
    budget: usize,
    local: bool,
    bootstrap: Mutex<bootstrap::Session>,
    bootstrap_channels: busbar_contract::abi::sdk::store::wire::Channels,
}

busbar_contract::statement_extensions!(V4_EXTENSIONS:[
    (busbar_contract::abi::mechanism::extensions::EXT_REFERENCE_FIELDS,br#"["url"]"#),
]);
busbar_contract::store_v4_door!(OwnBackend, "busbar-store-valkey", env!("CARGO_PKG_VERSION"), 64, needs: crate::NEEDS,
    extensions: V4_EXTENSIONS,
    settings_schema: busbar_contract::abi::mechanism::call::Blob::json(include_bytes!("settings.schema.json")));

// Drive through the same kept connections, host connector, TLS and authentication
// as the transport. Never retry a sent commit or migrate a legacy namespace.
macro_rules! operation {
    ($this:expr,$op:expr,$me:ident,$conn:ident,$body:expr) => {{
        let $me = $this.clone();
        let pool = $me.0.transport.pool().clone();
        drive_kept($op, &pool, move |wire| {
            Box::pin(async move {
                let mut $conn = match $me.0.transport.conn(wire, Some("v4")).await {
                    Ok(conn) => conn,
                    Err(_) => return Err(Failure::Unavailable),
                };
                $conn.reply_budget($me.0.budget);
                let answer = $body;
                $conn.settle();
                answer
            })
        })
    }};
}

fn settings(bytes: &[u8]) -> Result<(zeroize::Zeroizing<Vec<u8>>, usize, bool), String> {
    use zeroize::Zeroize;
    #[expect(
        clippy::disallowed_types,
        reason = "config: the v4 settings are split once, at open, through one JSON tree wiped below"
    )]
    let mut value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "invalid valkey v4 settings")?;
    let split = match value.as_object_mut() {
        None => Err("valkey v4 settings must be an object"),
        Some(object) => {
            let budget = object
                .remove("input_budget")
                .and_then(|v| v.as_u64())
                .and_then(|v| usize::try_from(v).ok())
                .filter(|v| *v > 0 && *v <= isize::MAX as usize);
            let local = match budget {
                None => None,
                Some(_) => match object
                    .remove("durability")
                    .as_ref()
                    .and_then(|v| v.as_str())
                {
                    Some("local") => Some(true),
                    Some("ephemeral") => Some(false),
                    _ => None,
                },
            };
            match (budget, local) {
                (None, _) => Err("input_budget must be a positive allocation budget"),
                (Some(_), None) => Err("durability must be local or ephemeral"),
                (Some(budget), Some(local)) => {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "config: the transport's settings are written once, at open"
                    )]
                    let transport = serde_json::to_vec(&*object);
                    transport
                        .map(|transport| (zeroize::Zeroizing::new(transport), budget, local))
                        .map_err(|_| "invalid valkey v4 settings")
                }
            }
        }
    };
    let mut open = vec![&mut value];
    while let Some(node) = open.pop() {
        match node {
            serde_json::Value::String(text) => text.zeroize(),
            serde_json::Value::Array(items) => open.extend(items.iter_mut()),
            serde_json::Value::Object(fields) => open.extend(fields.values_mut()),
            _ => {}
        }
    }
    Ok(split?)
}

/// The dataset's key prefix, `busbar:v4:{<dataset hex>}:`, written where it is used.
#[derive(Clone, Copy)]
struct Prefix([u8; 16]);

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "busbar:v4:{{{}}}:", Hex(&self.0))
    }
}

/// The length of a record prefix, `<prefix>r:<namespace hex>:`.
const RECORD_PREFIX_LEN: usize = "busbar:v4:{".len() + 32 + "}:".len() + "r:".len() + 32 + 1;

#[cfg(test)]
fn prefix(info: BackendInfo) -> String {
    format!("{}", Prefix(info.dataset.0))
}
#[cfg(test)]
fn record(prefix: &str, namespace: [u8; 16], key: &[u8]) -> String {
    format!("{prefix}r:{}:{}", Hex(&namespace), Hex(key))
}
#[cfg(test)]
fn record_prefix(prefix: &str, namespace: [u8; 16]) -> String {
    format!("{prefix}r:{}:", Hex(&namespace))
}
#[cfg(test)]
fn persistent(info: BackendInfo) -> Vec<u8> {
    persisted(info).to_vec()
}
/// The connected metadata as it persists (always written ephemeral).
fn persisted(info: BackendInfo) -> [u8; metadata::ENCODED_SIZE] {
    metadata::encode(BackendInfo {
        durability: Durability::Ephemeral,
        ..info
    })
    .expect("valid connected metadata")
}
/// A time guard's two bounds, little-endian, empty where absent.
fn guard(args: &mut Args, time: Option<TimeGuard>) {
    let not_before = time.and_then(|v| v.not_before).map(|v| v.to_le_bytes());
    let before = time.and_then(|v| v.before).map(|v| v.to_le_bytes());
    args.bulk(not_before.as_ref().map_or(&[][..], |v| &v[..]));
    args.bulk(before.as_ref().map_or(&[][..], |v| &v[..]));
}
/// `EVALSHA` of the script's plain form over `args`, its reply read in place by `read`.
async fn eval_in_place<R>(
    c: &mut Conn,
    script: &Script,
    args: &Args,
    read: impl FnOnce(&[&[u8]]) -> R,
) -> Result<R, crate::resp::RedisError> {
    run_script(
        c,
        script,
        false,
        |command| {
            command.arg(1).arg(META).arg(args);
        },
        read,
    )
    .await
}
fn fault(error: &crate::resp::RedisError, commit: bool) -> Failure {
    // Only these deliberate script errors precede the publication instruction.
    if error.mentions("V4_CORRUPT") {
        Failure::Corrupt
    } else if error.mentions("V4_RESOURCE") {
        Failure::Refused
    } else if error.mentions(SCRIPT_UNAVAILABLE) || error.is_noscript() {
        // The script never ran, so even a commit had no effect.
        Failure::Unavailable
    } else if commit {
        Failure::Unknown
    } else {
        Failure::Unavailable
    }
}

fn owned(bytes: &[u8]) -> Result<Vec<u8>, Failure> {
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len())
        .map_err(|_| Failure::Overloaded)?;
    out.extend_from_slice(bytes);
    Ok(out)
}
fn u64bytes(bytes: &[u8]) -> Result<u64, Failure> {
    Ok(u64::from_le_bytes(
        bytes.try_into().map_err(|_| Failure::Corrupt)?,
    ))
}
fn take<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8], Failure> {
    let value = input.get(..count).ok_or(Failure::Corrupt)?;
    *input = &input[count..];
    Ok(value)
}
fn framed<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], Failure> {
    let count =
        u32::from_le_bytes(take(input, 4)?.try_into().map_err(|_| Failure::Corrupt)?) as usize;
    take(input, count)
}
impl OwnBackend {
    fn observation(&self, bytes: &[u8]) -> Result<ClockObservation, Failure> {
        Ok(ClockObservation {
            authority: self.info().clock_authority,
            unix_seconds: u64bytes(bytes)?,
        })
    }
    fn checked_info(&self, dataset: DatasetId) -> Result<BackendInfo, Failure> {
        let info = *self.0.info.get().ok_or(Failure::Unavailable)?;
        if info.dataset != dataset {
            return Err(Failure::Refused);
        }
        Ok(info)
    }
    async fn connected(&self, c: &mut Conn) -> Result<(), String> {
        self.0
            .transport
            .assert_noeviction(c)
            .await
            .map_err(|e| e.0)?;
        let server: String = cmd("INFO")
            .arg("server")
            .query(c)
            .await
            .map_err(|_| "cannot inspect Valkey version")?;
        let version = server
            .lines()
            .find_map(|line| line.strip_prefix("valkey_version:"))
            .or_else(|| {
                server
                    .lines()
                    .find_map(|line| line.strip_prefix("redis_version:"))
            })
            .and_then(|v| v.trim().split('.').next()?.parse::<u32>().ok())
            .ok_or("cannot establish Valkey version")?;
        if version < 8 {
            return Err("Valkey v4 requires server 8 or newer".into());
        }
        let cluster: String = cmd("INFO")
            .arg("cluster")
            .query(c)
            .await
            .map_err(|_| "cannot inspect cluster topology")?;
        if !cluster
            .lines()
            .any(|line| line.trim() == "cluster_enabled:0")
        {
            return Err("Valkey Cluster unsupported: endpoint routing and complete legacy namespace inspection are required".into());
        }
        let role: Value = cmd("ROLE")
            .query(c)
            .await
            .map_err(|_| "cannot inspect authoritative role")?;
        if !matches!(&role, Value::Array(rows) if matches!(rows.first(), Some(Value::Data(name)) if name == b"master"))
        {
            return Err("v4 requires an authoritative writable primary".into());
        }
        let config: Vec<(String, String)> = cmd("CONFIG")
            .arg("GET")
            .arg("appendonly")
            .arg("appendfsync")
            .arg("no-appendfsync-on-rewrite")
            .query(c)
            .await
            .map_err(|_| "cannot inspect durability configuration")?;
        let configured =
            |k: &str, v: &str| config.iter().any(|(key, value)| key == k && value == v);
        let persistence: String = cmd("INFO")
            .arg("persistence")
            .query(c)
            .await
            .map_err(|_| "cannot inspect persistence status")?;
        let durable = configured("appendonly", "yes")
            && configured("appendfsync", "always")
            && configured("no-appendfsync-on-rewrite", "no")
            && persistence.lines().any(|v| v.trim() == "aof_enabled:1")
            && persistence
                .lines()
                .any(|v| v.trim() == "aof_last_write_status:ok");
        if self.0.local && !durable {
            return Err("local durability requires healthy AOF with appendfsync always and no fsync suppression".into());
        }
        let mut args = Args::new();
        args.bulk(&persisted(self.0.proposed));
        args.bulk_fmt(format_args!("{}", Prefix(self.0.proposed.dataset.0)));
        let decoded = eval_in_place(
            c,
            &EVAL_CONNECT,
            &args,
            |answer| -> Result<BackendInfo, &'static str> {
                match answer {
                    [tag, bytes] if tag == b"metadata" => {
                        metadata::decode(bytes).map_err(|_| "malformed v4 metadata")
                    }
                    _ => Err("v4 refuses existing legacy or incomplete namespace"),
                }
            },
        )
        .await
        .map_err(|_| "v4 metadata initialization failed; reopen to inspect persistent state")?;
        let mut info = decoded?;
        if info.physical_version == RECEIPT_ERA_VERSION {
            return Err(RECEIPT_ERA_REFUSAL.into());
        }
        if info.physical_version != PHYSICAL_VERSION || info.durability != Durability::Ephemeral {
            return Err("unsupported persistent v4 physical metadata".into());
        }
        info.durability = if self.0.local {
            Durability::Local
        } else {
            Durability::Ephemeral
        };
        if *self.0.info.get_or_init(|| info) != info {
            return Err("opened dataset metadata changed".into());
        }
        Ok(())
    }
    fn commit_args(
        &self,
        candidate: &PreparedCandidate<Own>,
        info: BackendInfo,
        slot: CommitSlot,
    ) -> Result<Args, Failure> {
        let source = candidate.candidate();
        // PreparedCandidate::new validated it once (LINT-RULES R26).
        let base = Prefix(info.dataset.0);
        let id = source.id;
        let mut args = Args::new();
        args.bulk(&persisted(info));
        args.bulk_fmt(format_args!("{base}"));
        args.bulk(&info.dataset.0);
        args.bulk_fmt(format_args!("{base}s:{}", Hex(&id.writer)));
        args.bulk(candidate.fingerprint().as_slice());
        args.bulk(&id.execution_epoch.to_le_bytes());
        args.bulk(&id.writer_epoch.to_le_bytes());
        args.bulk_fmt(format_args!(
            "{base}r:{}:{}",
            Hex(&control::NAMESPACE.0),
            Hex(control::DATASET_KEY)
        ));
        args.bulk_fmt(format_args!(
            "{base}r:{}:{}",
            Hex(&control::NAMESPACE.0),
            Hex(&control::writer_key(id.writer))
        ));
        guard(&mut args, source.time);
        args.bulk(if control::initialization(candidate, info.dataset) {
            b"1"
        } else {
            b"0"
        });
        args.arg(slot.slot().unwrap_or(p::SLOT_SELF_FENCED));
        args.bulk_fmt(format_args!("{base}r:{}:", Hex(&control::NAMESPACE.0)));
        args.bulk_fmt(format_args!(
            "{base}r:{}:",
            Hex(&control::GENERATION_NAMESPACE.0)
        ));
        args.bulk(&slot.seq().to_le_bytes());
        // Initialize's emptiness proof counts every record `control::counts_toward_empty` counts.
        args.bulk_fmt(format_args!(
            "{base}r:{}:",
            Hex(&control::IMPORT_NAMESPACE.0)
        ));
        args.arg(source.predicates.len());
        for item in &source.predicates {
            args.bulk_fmt(format_args!(
                "{base}r:{}:{}",
                Hex(&item.address.namespace),
                Hex(&item.address.key)
            ));
            match &item.expected {
                ExpectedValue::Absent => args.bulk(&[0]),
                ExpectedValue::Exact(v) => args.bulk_parts(&[&[1], v.expose_own(&self.0.owner)]),
            }
        }
        args.arg(source.mutations.len());
        for item in &source.mutations {
            match item {
                Mutation::Put { address, value } => {
                    args.bulk(b"put");
                    args.bulk_fmt(format_args!(
                        "{base}r:{}:{}",
                        Hex(&address.namespace),
                        Hex(&address.key)
                    ));
                    args.bulk(value.expose_own(&self.0.owner));
                    args.bulk_fmt(format_args!("{}", Hex(&address.namespace)));
                }
                Mutation::Delete(address) => {
                    args.bulk(b"delete");
                    args.bulk_fmt(format_args!(
                        "{base}r:{}:{}",
                        Hex(&address.namespace),
                        Hex(&address.key)
                    ));
                    args.bulk(b"");
                    args.bulk_fmt(format_args!("{}", Hex(&address.namespace)));
                }
                Mutation::DeleteRange {
                    namespace,
                    prefix: raw,
                    exact_key_length,
                } => {
                    let bytes = usize::try_from(*exact_key_length)
                        .ok()
                        .and_then(|n| n.checked_mul(2))
                        .and_then(|n| n.checked_add(RECORD_PREFIX_LEN))
                        .ok_or(Failure::Refused)?;
                    args.bulk(b"range");
                    args.bulk_fmt(format_args!("{base}r:{}:{}", Hex(&namespace.0), Hex(raw)));
                    args.arg(bytes);
                    args.bulk_fmt(format_args!("{}", Hex(&namespace.0)));
                }
            }
        }
        Ok(args)
    }
}
impl Backend for OwnBackend {
    fn connect_prepared(
        &self,
        op: &mut Op<'_>,
        binding: &p::lifecycle::OpenBinding,
    ) -> Step<Result<(), String>> {
        self.connect_native_prepared(op, binding)
    }
    fn bootstrap(
        &self,
        op: &mut Op<'_>,
        request: &p::lifecycle::Request<Own>,
    ) -> Step<Result<p::lifecycle::Response<Own>, p::lifecycle::Error>> {
        self.bootstrap_native(op, request)
    }

    type Owner = Own;
    fn owner(&self) -> &Own {
        &self.0.owner
    }
    fn input_budget(&self) -> usize {
        self.0.budget
    }
    fn validate(bytes: &[u8]) -> Result<(), String> {
        let (bytes, _, _) = settings(bytes)?;
        ValkeyStore::from_settings(&bytes).map(drop)
    }
    fn open(
        bytes: &[u8],
        secrets: &[&[u8]],
        _: Option<Host<busbar_contract::plugin::markers::StoreKind>>,
    ) -> Result<Self, String> {
        let (bytes, budget, local) = settings(bytes)?;
        let transport = ValkeyStore::from_settings_lent(&bytes, secrets)?;
        fn id() -> Result<[u8; 16], String> {
            let mut value = [0; 16];
            #[expect(
                clippy::disallowed_methods,
                reason = "boot: a backend draws its three identities once, as it opens"
            )]
            let drawn = getrandom::fill(&mut value);
            drawn.map_err(|_| "OS identity allocation failed")?;
            if value == [0; 16] {
                return Err("OS identity allocation returned zero".into());
            }
            Ok(value)
        }
        let proposed = BackendInfo {
            dataset: DatasetId(id()?),
            atomic_domain: id()?,
            clock_authority: id()?,
            physical_version: PHYSICAL_VERSION,
            durability: Durability::Ephemeral,
        };
        Ok(Self(Arc::new(State {
            transport,
            owner: Own::here(),
            info: OnceLock::new(),
            proposed,
            budget,
            local,
            bootstrap: Mutex::new(bootstrap::Session::default()),
            bootstrap_channels: busbar_contract::abi::sdk::store::wire::Channels::new(2),
        })))
    }
    fn connect(&self, op: &mut Op<'_>) -> Step<Result<(), String>> {
        let me = self.clone();
        let pool = me.0.transport.pool().clone();
        drive_kept(op, &pool, move |wire| {
            Box::pin(async move {
                let mut c = me.0.transport.conn(wire, None).await.map_err(|e| e.0)?;
                let result = me.connected(&mut c).await;
                c.settle();
                result
            })
        })
    }
    fn info(&self) -> BackendInfo {
        *self.0.info.get().expect("metadata requested after connect")
    }
    fn read(&self, op: &mut Op<'_>, request: &p::Read) -> Step<Result<ReadResult<Own>, Failure>> {
        let info = match self.checked_info(request.dataset) {
            Ok(v) => v,
            Err(e) => return Step::Ready(Err(e)),
        };
        let base = Prefix(info.dataset.0);
        let mut args = Args::new();
        args.bulk(&persisted(info));
        guard(&mut args, request.time);
        for a in &request.addresses {
            args.bulk_fmt(format_args!(
                "{base}r:{}:{}",
                Hex(&a.namespace),
                Hex(&a.key)
            ));
        }
        let count = request.addresses.len();
        operation!(self, op, me, c, {
            me.native_eval(
                &mut c,
                &EVAL_READ,
                &args,
                |rows| -> Result<ReadResult<Own>, Failure> {
                    match rows {
                        [tag, time] if tag == b"time" => Ok(ReadResult::TimeGuardFailed {
                            observed_at: me.observation(time)?,
                        }),
                        [tag, time, bytes] if tag == b"values" => {
                            let mut input: &[u8] = bytes;
                            let mut values = Vec::new();
                            values
                                .try_reserve_exact(count)
                                .map_err(|_| Failure::Overloaded)?;
                            for _ in 0..count {
                                let tag = take(&mut input, 1)?[0];
                                values.push(match tag {
                                    0 => None,
                                    1 => Some(Secret::held(owned(framed(&mut input)?)?)),
                                    _ => return Err(Failure::Corrupt),
                                });
                            }
                            if !input.is_empty() {
                                return Err(Failure::Corrupt);
                            }
                            Ok(ReadResult::Values {
                                observed_at: me.observation(time)?,
                                values,
                            })
                        }
                        [tag] if tag == b"corrupt" => Err(Failure::Corrupt),
                        _ => Err(Failure::Corrupt),
                    }
                },
            )
            .await
            .map_err(|e| fault(&e, false))?
        })
    }
    fn scan(&self, op: &mut Op<'_>, request: &p::Scan) -> Step<Result<Page<Own>, Failure>> {
        let info = match self.checked_info(request.dataset) {
            Ok(v) => v,
            Err(e) => return Step::Ready(Err(e)),
        };
        if request.max_items == 0 || request.max_bytes == 0 {
            return Step::Ready(Err(Failure::Refused));
        }
        let base = Prefix(info.dataset.0);
        let ns = request.namespace.0;
        let mut args = Args::new();
        args.bulk(&persisted(info));
        args.bulk_fmt(format_args!("{base}"));
        args.bulk_fmt(format_args!(
            "{base}r:{}:{}",
            Hex(&control::GENERATION_NAMESPACE.0),
            Hex(&ns)
        ));
        let generation = request.generation.map(u64::to_le_bytes);
        args.bulk(generation.as_ref().map_or(&[][..], |v| &v[..]));
        args.bulk(if request.allow_change { b"1" } else { b"0" });
        match &request.after {
            Some(after) => args.bulk_fmt(format_args!("{}", Hex(after))),
            None => args.bulk(b""),
        }
        args.arg(request.max_items);
        args.arg(request.max_bytes);
        args.bulk_fmt(format_args!("{base}r:{}:", Hex(&ns)));
        args.bulk_fmt(format_args!("{}", Hex(&request.prefix)));
        args.bulk(if request.after.is_some() { b"1" } else { b"0" });
        operation!(self, op, me, c, {
            let _ = &me;
            me.native_eval(
                &mut c,
                &EVAL_SCAN,
                &args,
                |response| -> Result<Page<Own>, Failure> {
                    match response {
                        [tag, generation, bytes, next, more] if tag == b"page" => {
                            let mut input: &[u8] = bytes;
                            let mut rows = Vec::new();
                            while !input.is_empty() {
                                let key = owned(framed(&mut input)?)?;
                                let value = Secret::held(owned(framed(&mut input)?)?);
                                rows.try_reserve(1).map_err(|_| Failure::Overloaded)?;
                                rows.push((Address { namespace: ns, key }, value));
                            }
                            let next = match *more {
                                b"0" if next.is_empty() => None,
                                b"1" => Some(owned(next)?),
                                _ => return Err(Failure::Corrupt),
                            };
                            Ok(Page {
                                generation: u64bytes(generation)?,
                                rows,
                                next,
                            })
                        }
                        [tag] if tag == b"stale" => Err(Failure::StaleScan),
                        [tag] if tag == b"refused" => Err(Failure::Refused),
                        _ => Err(Failure::Corrupt),
                    }
                },
            )
            .await
            .map_err(|e| fault(&e, false))?
        })
    }
    fn commit(
        &self,
        op: &mut Op<'_>,
        request: &PreparedCandidate<Own>,
        slot: CommitSlot,
    ) -> Step<Result<Committed<Own>, Failure>> {
        let info = match self.checked_info(request.candidate().id.dataset) {
            Ok(v) => v,
            Err(e) => return Step::Ready(Err(e)),
        };
        let args = match self.commit_args(request, info, slot) {
            Ok(v) => v,
            Err(e) => return Step::Ready(Err(e)),
        };
        operation!(self, op, me, c, {
            me.native_eval(
                &mut c,
                &EVAL_COMMIT,
                &args,
                |response| -> Result<Committed<Own>, Failure> {
                    match response {
                        [tag] if tag == b"refused" => Err(Failure::Refused),
                        [tag] if tag == b"corrupt" => Err(Failure::Corrupt),
                        [tag, time] if tag == b"applied" => Ok(Committed {
                            // The server confirmed the commit landed. A garbled timestamp
                            // must not surface as Corrupt (which implies data damage).
                            observed_at: me.observation(time).map_err(|_| Failure::Unknown)?,
                            // Results are never echoed; core holds its own candidate.
                            decision: Decision::Applied(Secret::held(Vec::new())),
                        }),
                        [tag, time] => {
                            let observed_at = me.observation(time)?;
                            let decision = match *tag {
                                b"opconflict" => Decision::OpIdConflict,
                                b"fenced" => Decision::Fenced,
                                b"stale" if slot.slot().is_some() => Decision::Stale,
                                b"time" => Decision::TimeGuardFailed { observed_at },
                                b"condition" => Decision::ConditionConflict,
                                _ => return Err(Failure::Unknown),
                            };
                            Ok(Committed {
                                observed_at,
                                decision,
                            })
                        }
                        _ => Err(Failure::Unknown),
                    }
                },
            )
            .await
            .map_err(|e| fault(&e, true))?
        })
    }
    fn clock(
        &self,
        op: &mut Op<'_>,
        dataset: DatasetId,
    ) -> Step<Result<ClockObservation, Failure>> {
        let info = match self.checked_info(dataset) {
            Ok(v) => v,
            Err(e) => return Step::Ready(Err(e)),
        };
        let mut args = Args::new();
        args.bulk(&persisted(info));
        args.bulk(b"");
        args.bulk(b"");
        operation!(self, op, me, c, {
            me.native_eval(
                &mut c,
                &EVAL_READ,
                &args,
                |response| -> Result<ClockObservation, Failure> {
                    match response {
                        [tag, time, bytes] if tag == b"values" && bytes.is_empty() => {
                            me.observation(time)
                        }
                        _ => Err(Failure::Corrupt),
                    }
                },
            )
            .await
            .map_err(|e| fault(&e, false))?
        })
    }
}

#[cfg(test)]
mod tests;
