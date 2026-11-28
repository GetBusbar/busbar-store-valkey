// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE KIND IMPL: the Valkey store on the store kind (`busbar_plugin_sdk::Store`, IF §8.1). A store is a driver:
//! it runs the backend protocol and reports facts. Core owns candidates, fences, retries and readback.
//!
//! Every op is one connection the host dials, secures, pools and times out (`need::open`), and one `EVALSHA` of a
//! per-op script (`v4/*.lua`) that is one atomic native transaction: `read.lua` (also the clock), `scan.lua` and
//! `commit.lua` (STORE-TRANSACTIONS §2.5 M1: bind, slot row, fences, time guard, predicates, one MSET, generation
//! bump, then the namespace index kept exact and deleted keys removed). Ranges and scans walk a namespace's index
//! (`common.lua`), never the keyspace. The store decodes no control record and knows no writer, epoch, closure or
//! upgrade.
//!
//! `open` is the store's own upgrade (round 31): settings conversion (`settings`), then the 1.5.5 keyspace
//! conversion over the same connection (`migrate`, behind the recoverable gate `h.migrate_admit`), then the bind
//! to the dataset the marker names (`connect.lua`).

use crate::meta;
use crate::resp::{cmd, Args, Conn, RedisError};
use crate::target::Target;
use crate::wire::Wire;
use crate::Hex;
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{Digest, Hash, Host, HostExt};
use busbar_plugin_sdk::kinds::store::plumbing::{self as slot, CommitErr, CommitSlot, Cond, Mut};
use busbar_plugin_sdk::need::need::{self, Opened, Tls};
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::need::{egress, TrustHandle};
use busbar_plugin_sdk::records::{Out, Rec, RecErr, Records, Reply, Writer};
use busbar_plugin_sdk::{store as wire, Store};
use std::collections::BTreeSet;
use std::sync::{Mutex, OnceLock};

/// The native marker's key.
pub(crate) const META: &str = "busbar:v4:metadata";

/// The answer's own bound: one `read` answer or `scan` page, framing included, holds at most this many bytes (the
/// SDK `Reply`'s ceiling, 16 MiB, stated as `describe`'s `max_out`). `scan.lua` ends a page short of it.
pub(crate) const OUT_MAX: u64 = 16 << 20;

/// Connections whose AUTH and SELECT the store remembers (the host pools the sockets; IF §6.1 round 19).
const KNOWN_CONNECTIONS: usize = 64;

/// One per-op script's whole source, spelled at compile time: the common functions, then the script. It is
/// sent to the server once per process with `SCRIPT LOAD` (again only after a `NOSCRIPT`), and every op sends
/// `EVALSHA` of the SHA1 the server returned.
pub(crate) struct Script {
    body: &'static str,
    sha: OnceLock<[u8; SHA_LEN]>,
}
/// A script SHA1 in hex, as `SCRIPT LOAD` answers it and `EVALSHA` takes it.
pub(crate) const SHA_LEN: usize = 40;
/// A script could not be loaded (or the server lost it twice in one op): nothing ran.
pub(crate) const SCRIPT_UNAVAILABLE: &str = "V4_SCRIPT_UNAVAILABLE";

impl Script {
    /// This script's SHA: the one this process already loaded, or a `SCRIPT LOAD` of the body when none is
    /// kept yet or on `reload` (the server answered `NOSCRIPT`). The answer must be 40 hex digits and, once
    /// kept, never changes: it is the SHA1 of a constant body.
    async fn sha(&self, c: &mut Conn, reload: bool) -> Result<[u8; SHA_LEN], RedisError> {
        if let (false, Some(sha)) = (reload, self.sha.get()) {
            return Ok(*sha);
        }
        let unavailable = || RedisError::refused(SCRIPT_UNAVAILABLE);
        let mut load = cmd("SCRIPT");
        load.bulk(b"LOAD");
        load.bulk(self.body.as_bytes());
        let sha = c
            .query_in_place(load.encoded()?, |answer| match answer {
                [sha] => <[u8; SHA_LEN]>::try_from(*sha).ok(),
                _ => None,
            })
            .await
            .map_err(|e| if e.is_allocation() { e } else { unavailable() })?
            .ok_or_else(unavailable)?;
        if !sha.iter().all(u8::is_ascii_hexdigit) || *self.sha.get_or_init(|| sha) != sha {
            return Err(unavailable());
        }
        Ok(sha)
    }
}

/// Send `EVALSHA` of `script` over `args` (led in place: the arguments are the command's one buffer) and read
/// the reply in place with `read`. A `NOSCRIPT` answer means nothing ran: load once more and retry once; a
/// second `NOSCRIPT` is [`SCRIPT_UNAVAILABLE`].
pub(crate) async fn run_script<R>(
    c: &mut Conn,
    script: &Script,
    args: &mut Args,
    read: impl FnOnce(&[&[u8]]) -> R,
) -> Result<R, RedisError> {
    let unavailable = || RedisError::refused(SCRIPT_UNAVAILABLE);
    let mut read = Some(read);
    let mut reload = false;
    loop {
        let sha = script.sha(c, reload).await?;
        match c
            .query_in_place(args.script(&sha, META)?, |answer| {
                read.take().map(|read| read(answer))
            })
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
            body: concat!(include_str!("v4/common.lua"), "\n", include_str!($file)),
            sha: OnceLock::new(),
        }
    };
}

pub(crate) static EVAL_CONNECT: Script = script!("v4/connect.lua");
pub(crate) static EVAL_READ: Script = script!("v4/read.lua");
pub(crate) static EVAL_SCAN: Script = script!("v4/scan.lua");
pub(crate) static EVAL_COMMIT: Script = script!("v4/commit.lua");

/// The dataset's key prefix, `busbar:v4:{<dataset hex>}:`, written where it is used.
#[derive(Clone, Copy)]
pub(crate) struct Prefix(pub(crate) [u8; 16]);

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "busbar:v4:{{{}}}:", Hex(&self.0))
    }
}

/// The length of the dataset's key prefix, and of a record prefix, `<prefix>r:<namespace hex>:`.
const PREFIX_LEN: usize = "busbar:v4:{".len() + 32 + "}:".len();
pub(crate) const RECORD_PREFIX_LEN: usize = PREFIX_LEN + "r:".len() + 32 + 1;

pub(crate) fn invalid(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, text)
}

pub(crate) fn unavailable(text: impl Into<std::borrow::Cow<'static, str>>) -> Fail {
    Fail::failed_because(failed::F_UNAVAILABLE, text)
}

pub(crate) fn corrupt() -> Fail {
    Fail::failed_because(
        failed::F_INTERNAL,
        "the valkey store's data is inconsistent with its format",
    )
}

/// A script's failure as the answer core resolves: only these deliberate script errors precede the
/// publication instruction; anything else means the commit is unevaluated or unknown (core resolves it by
/// readback), which is FAILED.
pub(crate) fn fault(error: &RedisError, op: &str) -> Fail {
    if error.is_allocation() {
        Fail::failed(failed::F_LIMIT)
    } else if error.mentions("V4_CORRUPT") {
        corrupt()
    } else if error.mentions("V4_REPLY_BUDGET") {
        // A reply no budget holds is the same every time: a limit, as a full Reply is, not an outage to retry.
        crate::cold::limit_in(op, &"reply exceeds the byte limit")
    } else if error.mentions("V4_RESOURCE") {
        invalid("the request exceeds a bound of the valkey store")
    } else if error.mentions(SCRIPT_UNAVAILABLE) || error.is_noscript() {
        // The script never ran, so even a commit had no effect.
        crate::cold::unavailable_in(op, &"the store's script is unavailable on the server")
    } else {
        crate::cold::unavailable_in(op, error)
    }
}

/// A time guard's two bounds, little-endian, empty where absent.
fn guard(args: &mut Args, time: &wire::TimeGuard) -> Result<(), Fail> {
    if time.flags & !(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE) != 0 {
        return Err(RecErr::Size.into());
    }
    let not_before =
        (time.flags & wire::TIME_NOT_BEFORE != 0).then(|| time.not_before.to_le_bytes());
    let before = (time.flags & wire::TIME_BEFORE != 0).then(|| time.before.to_le_bytes());
    args.bulk(not_before.as_ref().map_or(&[][..], |v| &v[..]));
    args.bulk(before.as_ref().map_or(&[][..], |v| &v[..]));
    Ok(())
}

/// The next record, skipping the generic `METRIC` records any request may carry.
fn next<'a>(recs: &mut Records<'a>) -> Result<Option<Rec<'a>>, Fail> {
    loop {
        match recs.next_rec() {
            None => return Ok(None),
            Some(Err(e)) => return Err(e.into()),
            Some(Ok(rec)) if rec.tag == busbar_plugin_sdk::records::tag::METRIC => {}
            Some(Ok(rec)) => return Ok(Some(rec)),
        }
    }
}

/// The next record, which must carry `want`.
fn one<'a>(recs: &mut Records<'a>, want: u16) -> Result<Rec<'a>, Fail> {
    let rec = next(recs)?.ok_or(RecErr::Truncated)?;
    if rec.tag == want {
        Ok(rec)
    } else {
        Err(RecErr::Unknown(rec.tag).into())
    }
}

/// `u64` from the script's 8-byte little-endian time.
fn seconds(bytes: &[u8]) -> Result<u64, Fail> {
    Ok(u64::from_le_bytes(bytes.try_into().map_err(|_| corrupt())?))
}

fn take<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8], Fail> {
    let value = input.get(..count).ok_or_else(corrupt)?;
    *input = &input[count..];
    Ok(value)
}

fn framed<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], Fail> {
    let count = u32::from_le_bytes(take(input, 4)?.try_into().map_err(|_| corrupt())?);
    take(input, usize::try_from(count).map_err(|_| corrupt())?)
}

/// One instance: its target, the dataset its marker names and the connections it has already set up.
pub struct ValkeyStore {
    pub(crate) target: Target,
    /// The most request or reply bytes one entry holds.
    pub(crate) budget: usize,
    /// The opened dataset's facts (`info`).
    pub(crate) info: wire::InfoRec,
    /// The marker's exact bytes: every script binds to them (M1 step 1).
    pub(crate) marker: [u8; meta::ENCODED_SIZE],
    /// The canonical bag `open` converted an older one to, and the core fragments it held.
    pub(crate) canonical: Option<busbar_plugin_sdk::secure::SecureVec>,
    pub(crate) core_cfg: Vec<(u32, &'static str, Vec<u8>)>,
    /// Pooled-connection ids whose AUTH and SELECT already ran (IF §6.1 round 19: the plugin keeps what the
    /// server tied to a pooled socket, keyed by the id the host answers).
    pub(crate) ready: Mutex<BTreeSet<u64>>,
}

impl std::fmt::Debug for ValkeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValkeyStore")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

/// Dial one connection to `target` and make it ready (AUTH, SELECT) unless the host handed back a pooled one
/// this store already set up. The failure is a fixed sentence, never a byte that crossed the connection.
pub(crate) async fn dial(
    target: &Target,
    ready: &Mutex<BTreeSet<u64>>,
    budget: usize,
) -> Result<Conn, Fail> {
    let tls = if target.tls {
        Tls::Required {
            sni: &target.host,
            alpn: &[],
            trust: TrustHandle::NONE,
        }
    } else {
        Tls::None
    };
    let Opened {
        conn,
        reused,
        pooled,
        ..
    } = need::open(&target.addr, tls, egress::OPERATOR_INFRASTRUCTURE)
        .await
        .map_err(Fail::from)?;
    let known = reused && ready.lock().is_ok_and(|known| known.contains(&pooled));
    let mut c = Conn::new(Wire::new(conn, pooled));
    c.reply_budget(budget);
    if !known {
        if let Err(e) = handshake(target, &mut c).await {
            c.wire().discard();
            c.into_wire().close().await;
            return Err(crate::cold::unavailable_in("connect", &e));
        }
    }
    Ok(c)
}

async fn handshake(target: &Target, c: &mut Conn) -> Result<(), RedisError> {
    if let Some((user, pass)) = &target.auth {
        c.authenticate(pass, user.as_deref()).await?;
    }
    if target.db != 0 {
        let mut select = cmd("SELECT");
        select.num(target.db);
        c.request(&mut select).await?;
    }
    Ok(())
}

/// The op on connection `id` ended: one that ended clean is remembered as set up (the oldest forgotten to make room
/// for a new one), one that did not is forgotten.
fn remember(known: &mut BTreeSet<u64>, id: u64, clean: bool) {
    if clean {
        if !known.contains(&id) {
            if known.len() >= KNOWN_CONNECTIONS {
                known.pop_first();
            }
            known.insert(id);
        }
    } else {
        known.remove(&id);
    }
}

impl ValkeyStore {
    /// One commit of the encoded `args`: an encoding that failed is refused first, before the connection is asked
    /// for; then dial, run, give the connection back.
    async fn commit_with(&self, mut args: Args) -> Result<Reply, Fail> {
        args.check().map_err(|e| fault(&e, "commit"))?;
        let mut c = self.conn().await?;
        let out = self.commit_on(&mut c, &mut args).await;
        self.finish(c).await;
        out
    }

    /// One ready connection for one op.
    async fn conn(&self) -> Result<Conn, Fail> {
        dial(&self.target, &self.ready, self.budget).await
    }

    /// The op is done with the connection: pooled when it ended clean, closed when it did not.
    pub(crate) async fn finish(&self, c: Conn) {
        let wire = c.into_wire();
        if let Ok(mut known) = self.ready.lock() {
            remember(&mut known, wire.pooled(), wire.is_clean());
        }
        wire.close().await;
    }

    /// The reply budget `read.lua` packs within: the instance budget, but never more than the answer holds
    /// ([`OUT_MAX`]), so a read no answer can carry fails in the script, before its bytes cross the connection.
    fn read_budget(&self) -> u64 {
        u64::try_from(self.budget).map_or(OUT_MAX, |budget| budget.min(OUT_MAX))
    }

    fn admit(&self, request: &[u8]) -> Result<(), Fail> {
        if request.len() > self.budget {
            return Err(invalid("request exceeds the configured input_budget"));
        }
        Ok(())
    }

    fn bind(&self, dataset: [u8; 16]) -> Result<(), Fail> {
        if dataset == self.info.dataset {
            Ok(())
        } else {
            Err(invalid(
                "request names a dataset this instance did not open",
            ))
        }
    }

    /// The dataset's key prefix, `busbar:v4:{<dataset hex>}:`, into the open bulk string.
    fn base(&self, args: &mut Args) {
        args.raw(b"busbar:v4:{");
        args.hex(&self.info.dataset);
        args.raw(b"}:");
    }

    /// One bulk string: the dataset's key prefix.
    fn prefix(&self, args: &mut Args) {
        args.open(PREFIX_LEN);
        self.base(args);
        args.close();
    }

    /// One bulk string: a record's physical address, `<prefix>r:<namespace hex>:<key hex>` (a namespace's record
    /// prefix where the key is empty), written once, in place.
    fn address(&self, args: &mut Args, namespace: &[u8; 16], key: &[u8]) {
        args.open(RECORD_PREFIX_LEN.saturating_add(key.len().saturating_mul(2)));
        self.base(args);
        args.raw(b"r:");
        args.hex(namespace);
        args.raw(b":");
        args.hex(key);
        args.close();
    }

    /// One bulk string: a writer's slot hash, `<prefix>s:<writer hex>`.
    fn slots(&self, args: &mut Args, writer: &[u8]) {
        args.open(PREFIX_LEN + "s:".len() + writer.len().saturating_mul(2));
        self.base(args);
        args.raw(b"s:");
        args.hex(writer);
        args.close();
    }

    /// The `read` request as the script's arguments: the marker, the guard, the reply budget, one physical address per ADDRESS.
    fn read_args(&self, req: &[u8]) -> Result<(Args, usize), Fail> {
        self.admit(req)?;
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::READ_HEAD)?.pod::<wire::ReadHead>()?;
        self.bind(head.dataset)?;
        // An address (a prefix, its key in hex, its framing) is within four times its record's bytes.
        let mut args = Args::sized(req.len().saturating_mul(4));
        args.bulk(&self.marker);
        guard(&mut args, &head.guard)?;
        args.num(self.read_budget());
        let mut count = 0;
        while let Some(rec) = next(&mut recs)? {
            if rec.tag != wire::tag::ADDRESS {
                return Err(RecErr::Unknown(rec.tag).into());
            }
            let (address, key) = rec.pod_tail::<wire::AddressRec>()?;
            self.address(&mut args, &address.namespace, key);
            count += 1;
        }
        Ok((args, count))
    }

    /// The `scan` request as the script's arguments.
    fn scan_args(&self, req: &[u8]) -> Result<Args, Fail> {
        self.admit(req)?;
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::SCAN_HEAD)?.pod::<wire::ScanHead>()?;
        let prefix = one(&mut recs, wire::tag::SCAN_PREFIX)?.body;
        let after = if head.flags & wire::SCAN_FLAG_AFTER != 0 {
            Some(one(&mut recs, wire::tag::SCAN_AFTER)?.body)
        } else {
            None
        };
        if let Some(rec) = next(&mut recs)? {
            return Err(RecErr::Unknown(rec.tag).into());
        }
        if head.flags
            & !(wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_GENERATION | wire::SCAN_FLAG_ALLOW_CHANGE)
            != 0
        {
            return Err(RecErr::Size.into());
        }
        self.bind(head.dataset)?;
        let allow_change = head.flags & wire::SCAN_FLAG_ALLOW_CHANGE != 0;
        let pinned = head.flags & wire::SCAN_FLAG_GENERATION != 0;
        if head.max_rows == 0
            || head.max_bytes == 0
            || (!allow_change && after.is_some() && !pinned)
        {
            return Err(invalid(
                "a scan needs a nonzero page and, when continued, the generation it started at",
            ));
        }
        let ns = head.namespace;
        let mut args = Args::new();
        args.bulk(&self.marker);
        self.prefix(&mut args);
        self.address(&mut args, &wire::GENERATION_NS, &ns);
        let generation = pinned.then(|| head.generation.to_le_bytes());
        args.bulk(generation.as_ref().map_or(&[][..], |v| &v[..]));
        args.bulk(if allow_change { b"1" } else { b"0" });
        args.bulk_hex(after.unwrap_or_default());
        args.num(head.max_rows);
        args.num(head.max_bytes);
        self.address(&mut args, &ns, &[]);
        args.bulk_hex(prefix);
        args.bulk(if after.is_some() { b"1" } else { b"0" });
        args.num(self.budget);
        args.num(OUT_MAX);
        Ok(args)
    }

    /// One FENCE or PREDICATE as its physical address and expected bytes.
    fn condition(&self, args: &mut Args, c: &Cond<'_>) -> Result<(), Fail> {
        self.address(args, &c.namespace, c.key);
        match c.tag {
            wire::PREDICATE_ABSENT => args.bulk(&[0]),
            wire::PREDICATE_EXACT => present(args, c.expected),
            _ => return Err(RecErr::Size.into()),
        }
        Ok(())
    }

    /// The `commit` request as the script's arguments (the layout `commit.lua` states).
    fn commit_args(&self, req: &[u8], fingerprint: &[u8; 32]) -> Result<Args, Fail> {
        self.admit(req)?;
        let c = slot::try_decode_commit(Records::new(req)).map_err(|e| match e {
            // A malformed record is the SDK's REFUSED R_INVALID (`From<RecErr>`).
            slot::PrepareErr::Commit(CommitErr::Fault(_)) => Fail::refused(refused::R_INVALID),
            slot::PrepareErr::Allocation => Fail::failed(failed::F_LIMIT),
            slot::PrepareErr::Commit(CommitErr::Refused) => invalid(
                "a commit names a slot below 65,536 with a sequence of 1 or more, or the self-fenced \
                 slot with 0",
            ),
        })?;
        if c.head.codec != wire::CODEC_VERSION {
            return Err(invalid(
                "a commit names a candidate codec this store does not read",
            ));
        }
        // M1 step 1: bind to the opened dataset (the slot fields were validated by the decode).
        self.bind(c.head.id.dataset)?;
        let (field, seq) = match c.head.slot {
            CommitSlot::Slotted { slot, seq } => (slot, seq),
            CommitSlot::SelfFenced => (wire::SLOT_SELF_FENCED, 0),
        };
        // The candidate's own bytes, and a prefix and framing for each address and value in it.
        let parts = c.head.fences.len() + c.predicates.len() + c.mutations.len();
        let mut args = Args::sized(req.len().saturating_add(parts.saturating_mul(256)));
        args.bulk(&self.marker);
        self.prefix(&mut args);
        self.slots(&mut args, &c.head.id.writer);
        args.bulk(fingerprint);
        // The slot field is canonical decimal (the script checks it); a self-fenced send names 4294967295.
        args.num(field);
        args.bulk(&seq.to_le_bytes());
        guard(&mut args, &c.head.guard)?;
        self.address(&mut args, &wire::GENERATION_NS, &[]);
        args.num(c.head.fences.len());
        for fence in &c.head.fences {
            self.condition(&mut args, fence)?;
        }
        args.num(c.predicates.len());
        for predicate in &c.predicates {
            self.condition(&mut args, predicate)?;
        }
        args.num(c.mutations.len());
        for m in &c.mutations {
            self.mutation(&mut args, m)?;
        }
        Ok(args)
    }

    fn mutation(&self, args: &mut Args, m: &Mut<'_>) -> Result<(), Fail> {
        let ns = &m.namespace;
        match m.tag {
            wire::MUTATION_PUT => {
                args.bulk(b"put");
                self.address(args, ns, m.key);
                present(args, m.value);
            }
            wire::MUTATION_DELETE => {
                args.bulk(b"delete");
                self.address(args, ns, m.key);
                args.bulk(b"");
            }
            wire::MUTATION_DELETE_RANGE if *ns == wire::SLOT_NS => {
                // G1: the store's per-writer delete of every slot row (the decode guarantees a 16-byte writer).
                args.bulk(b"close");
                self.slots(args, m.key);
                args.bulk(b"");
            }
            wire::MUTATION_DELETE_RANGE => {
                let bytes = usize::try_from(m.exact_length)
                    .ok()
                    .and_then(|n| n.checked_mul(2))
                    .and_then(|n| n.checked_add(RECORD_PREFIX_LEN))
                    .ok_or_else(|| invalid("a range names a key length no key can have"))?;
                args.bulk(b"range");
                self.address(args, ns, m.key);
                args.num(bytes);
            }
            _ => return Err(RecErr::Size.into()),
        }
        args.bulk_hex(ns);
        Ok(())
    }

    /// One commit on `c`: the one `EVALSHA` of `commit.lua`, between the two crash-cut points (before it, after it;
    /// only tests arm them).
    async fn commit_on(&self, c: &mut Conn, args: &mut Args) -> Result<Reply, Fail> {
        args.check().map_err(|e| fault(&e, "commit"))?;
        let mut cut = Cut::take(self.info.dataset);
        cut.at()?;
        let mut reply = Reply::new();
        run_script(c, &EVAL_COMMIT, args, |rows| {
            self.commit_answer(rows, &mut reply)
        })
        .await
        .map_err(|e| fault(&e, "commit"))??;
        cut.at()?;
        Ok(reply)
    }

    /// Run one script on a fresh connection and give the connection back. An encoding that failed is refused
    /// here, before the connection is asked for.
    async fn eval<R>(
        &self,
        script: &Script,
        args: &mut Args,
        op: &str,
        read: impl FnOnce(&[&[u8]]) -> Result<R, Fail>,
    ) -> Result<R, Fail> {
        args.check().map_err(|e| fault(&e, op))?;
        let mut c = self.conn().await?;
        let out = run_script(&mut c, script, args, read).await;
        self.finish(c).await;
        out.map_err(|e| fault(&e, op))?
    }
}

/// One bulk string: a value as the store holds it, tagged present (1), written once, in place. An EXACT
/// condition expects the same bytes.
fn present(args: &mut Args, value: &[u8]) {
    args.open(value.len().saturating_add(1));
    args.raw(&[1]);
    args.raw(value);
    args.close();
}

impl ValkeyStore {
    /// `read.lua`'s answer as READ_DONE then one VALUE per address, in request order.
    fn read_answer(&self, rows: &[&[u8]], count: usize, reply: &mut Reply) -> Result<(), Fail> {
        let authority = self.info.clock_authority;
        let done = |code, time: &[u8]| -> Result<wire::ReadDone, Fail> {
            Ok(wire::ReadDone {
                code,
                _r: 0,
                observed_at: seconds(time)?,
                authority,
            })
        };
        match rows {
            [tag, time] if *tag == b"time" => {
                reply.put_pod(
                    wire::tag::READ_DONE,
                    &done(wire::READ_TIME_GUARD_FAILED, time)?,
                )?;
            }
            [tag, time, bytes] if *tag == b"values" => {
                reply.put_pod(wire::tag::READ_DONE, &done(wire::READ_VALUES, time)?)?;
                // One entry per address: the record as it is stored (its tag, then its value) behind its
                // length; an absent record has none.
                let mut input: &[u8] = bytes;
                for _ in 0..count {
                    match framed(&mut input)? {
                        [] => {
                            reply.put_pod(wire::tag::VALUE, &wire::ValueRec { found: 0, _r: 0 })?
                        }
                        [1, value @ ..] => reply.put_pod_tail(
                            wire::tag::VALUE,
                            &wire::ValueRec { found: 1, _r: 0 },
                            value,
                        )?,
                        _ => return Err(corrupt()),
                    }
                }
                if !input.is_empty() {
                    return Err(corrupt());
                }
            }
            _ => return Err(corrupt()),
        }
        Ok(())
    }

    /// `scan.lua`'s answer as SCAN_DONE, ROW* and NEXT when more remain.
    fn scan_answer(&self, rows: &[&[u8]], reply: &mut Reply) -> Result<(), Fail> {
        match rows {
            [tag, generation, bytes, next, more] if *tag == b"page" => {
                let more = match *more {
                    b"0" if next.is_empty() => false,
                    b"1" => true,
                    _ => return Err(corrupt()),
                };
                reply.put_pod(
                    wire::tag::SCAN_DONE,
                    &wire::ScanDone {
                        code: wire::SCAN_PAGE,
                        continuation: if more {
                            wire::SCAN_CONTINUE
                        } else {
                            wire::SCAN_EXHAUSTED
                        },
                        generation: seconds(generation)?,
                    },
                )?;
                let mut input: &[u8] = bytes;
                let mut row = busbar_plugin_sdk::secure::SecureVec::new();
                // One row: its key behind its length, then the record as it is stored (its tag, then its value)
                // behind its length.
                while !input.is_empty() {
                    let key = framed(&mut input)?;
                    let [1, value @ ..] = framed(&mut input)? else {
                        return Err(corrupt());
                    };
                    slot::write_row(reply, &mut row, key, value).map_err(|e| match e {
                        // A full reply is the SDK's FAILED F_LIMIT (`From<Full>`), as is a row that cannot be allocated.
                        slot::RowErr::Full(_) | slot::RowErr::Allocation => {
                            Fail::failed(failed::F_LIMIT)
                        }
                        slot::RowErr::Size => corrupt(),
                    })?;
                }
                if more {
                    reply.put(wire::tag::NEXT, next)?;
                }
            }
            [tag, generation] if *tag == b"stale" => {
                reply.put_pod(
                    wire::tag::SCAN_DONE,
                    &wire::ScanDone {
                        code: wire::SCAN_STALE,
                        continuation: wire::SCAN_EXHAUSTED,
                        generation: seconds(generation)?,
                    },
                )?;
            }
            [tag] if *tag == b"refused" => {
                return Err(invalid("one row is larger than the scan's max_bytes"))
            }
            _ => return Err(corrupt()),
        }
        Ok(())
    }

    /// `commit.lua`'s answer as one COMMITTED record (no RESULT, N5).
    fn commit_answer(&self, rows: &[&[u8]], reply: &mut Reply) -> Result<(), Fail> {
        let authority = self.info.clock_authority;
        let committed = match rows {
            [tag] if *tag == b"refused" => {
                return Err(invalid("a commit the valkey store refuses untouched"))
            }
            [tag] if *tag == b"corrupt" => return Err(corrupt()),
            [tag, time] => {
                let code = match *tag {
                    b"applied" => wire::COMMIT_APPLIED,
                    b"opconflict" => wire::COMMIT_OPID_CONFLICT,
                    b"fenced" => wire::COMMIT_FENCED,
                    b"stale" => wire::COMMIT_STALE,
                    b"time" => wire::COMMIT_TIME_GUARD_FAILED,
                    b"condition" => wire::COMMIT_CONDITION_CONFLICT,
                    _ => return Err(unavailable("valkey commit: an answer of no known kind")),
                };
                // The server confirmed the verdict. A garbled timestamp must not surface as corruption (which
                // implies data damage): the outcome is unknown, so FAILED, and core reads back.
                wire::Committed {
                    code,
                    _r: 0,
                    observed_at: seconds(time).map_err(|_| {
                        unavailable("valkey commit: an answer with no readable time")
                    })?,
                    authority,
                }
            }
            _ => return Err(unavailable("valkey commit: an answer of no known shape")),
        };
        reply.put_pod(wire::tag::COMMITTED, &committed)?;
        Ok(())
    }

    /// The clock's answer (`read.lua` over no addresses) as one CLOCK record.
    fn clock_answer(&self, rows: &[&[u8]], reply: &mut Reply) -> Result<(), Fail> {
        match rows {
            [tag, time, bytes] if *tag == b"values" && bytes.is_empty() => {
                reply.put_pod(
                    wire::tag::CLOCK,
                    &wire::ClockRec {
                        observed_at: seconds(time)?,
                        authority: self.info.clock_authority,
                    },
                )?;
                Ok(())
            }
            _ => Err(corrupt()),
        }
    }

    /// The `clock` request as the script's arguments.
    fn clock_args(&self, dataset: &[u8]) -> Result<Args, Fail> {
        self.bind(
            dataset
                .try_into()
                .map_err(|_| invalid("a dataset is 16 bytes"))?,
        )?;
        let mut args = Args::new();
        args.bulk(&self.marker);
        args.bulk(b"");
        args.bulk(b"");
        args.num(self.read_budget());
        Ok(args)
    }

    /// The candidate's fingerprint: the digest of exactly what core sent. A retry of the same candidate is the
    /// same bytes, so an equal sequence with an equal fingerprint replays its recorded verdict.
    fn commit_request(&self, h: &Host, bytes: &[u8]) -> Result<Args, Fail> {
        // The budget refusal comes before the digest: an over-budget candidate is never hashed.
        self.admit(bytes)?;
        let mut digest = Digest::empty();
        h.digest_into(Hash::Sha256, bytes, &mut digest)?;
        let fp = <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| {
            Fail::failed_because(failed::F_INTERNAL, "the host's SHA-256 is not 32 bytes")
        })?;
        self.commit_args(bytes, &fp)
    }
}

impl Store for ValkeyStore {
    async fn read(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let (mut args, count) = req.with(|bytes| self.read_args(bytes))?;
        let mut reply = Reply::new();
        self.eval(&EVAL_READ, &mut args, "read", |rows| {
            self.read_answer(rows, count, &mut reply)
        })
        .await?;
        Ok(reply)
    }

    async fn scan(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let mut args = req.with(|bytes| self.scan_args(bytes))?;
        let mut reply = Reply::new();
        self.eval(&EVAL_SCAN, &mut args, "scan", |rows| {
            self.scan_answer(rows, &mut reply)
        })
        .await?;
        Ok(reply)
    }

    async fn commit(&self, h: &'static Host, cand: ChainBytes) -> Result<Reply, Fail> {
        let args = cand.with(|bytes| self.commit_request(h, bytes))?;
        self.commit_with(args).await
    }

    async fn clock(&self, _h: &'static Host, dataset: ChainBytes) -> Result<Reply, Fail> {
        let mut args = dataset.with(|bytes| self.clock_args(bytes))?;
        let mut reply = Reply::new();
        self.eval(&EVAL_READ, &mut args, "clock", |rows| {
            self.clock_answer(rows, &mut reply)
        })
        .await?;
        Ok(reply)
    }

    fn info(&self, _h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
        out.put_pod(wire::tag::INFO, &self.info)?;
        Ok(())
    }
}

/// Crash injection for the native conformance subject (M17, `Subject::interrupt_next_commit`): a test arms the NEXT
/// commit on one dataset to be cut after a number of its native writes, as a killed process or a lost connection
/// cuts it. A commit's one native write is its `EVALSHA` of `commit.lua` (the script runs whole on the server's one
/// thread): a cut before it sends nothing, a cut after it loses only the answer. Outside `cfg(test)` nothing can arm
/// one and every commit runs whole: `take` answers no cut and `at` is a match on `None`, left for the compiler to
/// inline (V1: no forced call on the commit path for a no-op, so it lives here, not in `cold`).
pub(crate) struct Cut(Option<usize>);

impl Cut {
    /// The cut armed for this dataset's next commit; taking it disarms it.
    pub(crate) fn take(dataset: [u8; 16]) -> Self {
        #[cfg(test)]
        let armed = crate::cut::take(dataset);
        #[cfg(not(test))]
        let armed = {
            let _ = dataset;
            None
        };
        Self(armed)
    }

    /// The commit is about to make its next native write (after the last: to answer). FAILED when it is cut here,
    /// every write the cut was armed with having been made.
    pub(crate) fn at(&mut self) -> Result<(), Fail> {
        match &mut self.0 {
            Some(0) => Err(Fail::failed_because(
                failed::F_UNAVAILABLE,
                "the commit was cut by the test's crash injection",
            )),
            Some(left) => {
                *left -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }
}

#[cfg(test)]
#[path = "tests/store_tests.rs"]
mod tests;
