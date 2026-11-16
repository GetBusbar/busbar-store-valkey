// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Valkey [`Store`] implementation: host-managed connections plus atomic Lua scripts (`v4/*.lua`).
//! Ranges and scans walk namespace indexes (`common.lua`), never full keyspace scans.

use crate::fit::Unfit;
use crate::meta;
use crate::resp::{cmd, Args, Conn, RedisError};
use crate::target::Target;
use crate::wire::Wire;
use crate::Hex;
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::HostExt;
use busbar_plugin_sdk::typed::conn::{Opened, Tls};
use busbar_plugin_sdk::typed::store::plumbing::{self as slot, CommitSlot, Cond, Mut};
use busbar_plugin_sdk::typed::store::{
    self as wire, room, Bad, ClockRec, CommitReq, Committed, InfoRec, Read, ReadReq, Rows, Scan,
    ScanReq, Store, Values,
};
use busbar_plugin_sdk::typed::{egress, Ctx, TrustHandle};
use std::collections::BTreeSet;
use std::sync::Mutex;

pub(crate) const META: &str = "busbar:v4:metadata";

// Max reply size (16 MiB), matching describe's max_out; scan.lua stops short of it.
pub(crate) const OUT_MAX: u64 = 16 << 20;

// Floor enforced by settings::budget_floor; admitting against it ensures any valid instance can read/scan committed rows.
pub(crate) const MIN_REPLY_BUDGET: usize = OUT_MAX as usize;

// 5s in ns.
const FIT_RECHECK_INTERVAL_NS: u64 = 5_000_000_000;

fn decimal_digits(mut n: usize) -> usize {
    let mut digits = 1;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits
}

fn reply_bulk_bytes(n: usize) -> Option<usize> {
    n.checked_add(decimal_digits(n))?.checked_add(5)
}

// Checks whether a single (key, value) row plus continuation fits both OUT_MAX and RESP2 reply_budget.
pub(crate) fn scan_row_fits(key_len: usize, value_len: usize, reply_budget: usize) -> bool {
    let out_max = usize::try_from(OUT_MAX).unwrap_or(usize::MAX);
    if key_len > out_max
        || value_len > out_max
        || u32::try_from(key_len).is_err()
        || u32::try_from(value_len.saturating_add(1)).is_err()
    {
        return false;
    }
    let done = room(std::mem::size_of::<wire::ScanDone>());
    let row = room(std::mem::size_of::<wire::RowRec>() + key_len + value_len);
    let next = room(key_len);
    if done + row + next > out_max {
        return false;
    }
    let Some(packed) = 9usize
        .checked_add(key_len)
        .and_then(|n| n.checked_add(value_len))
    else {
        return false;
    };
    let Some(resp) = 4usize
        .checked_add(reply_bulk_bytes(4).unwrap_or(usize::MAX))
        .and_then(|n| n.checked_add(reply_bulk_bytes(8)?))
        .and_then(|n| n.checked_add(reply_bulk_bytes(packed)?))
        .and_then(|n| n.checked_add(reply_bulk_bytes(key_len)?))
        .and_then(|n| n.checked_add(reply_bulk_bytes(1)?))
    else {
        return false;
    };
    resp <= reply_budget
}

// Cap tracked pooled connection IDs (8 KiB max) to bound memory without churning handshakes.
const KNOWN_CONNECTIONS: usize = 1024;

pub(crate) struct Script {
    body: &'static str,
    sha: Mutex<Option<[u8; SHA_LEN]>>,
}
pub(crate) const SHA_LEN: usize = 40;
pub(crate) const SCRIPT_UNAVAILABLE: &str = "V4_SCRIPT_UNAVAILABLE";

impl Script {
    // Returns cached SHA or runs SCRIPT LOAD (verifying host SHA-1 when available); reload overwrites stale SHA.
    async fn sha(&self, c: &mut Conn, reload: bool) -> Result<[u8; SHA_LEN], RedisError> {
        let kept = self.sha.lock().ok().and_then(|kept| *kept);
        if let (false, Some(sha)) = (reload, kept) {
            return Ok(sha);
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
            .await?
            .ok_or_else(unavailable)?;
        if !sha.iter().all(u8::is_ascii_hexdigit) {
            return Err(unavailable());
        }
        if let Some(raw) = c.wire().sha1(self.body.as_bytes()) {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut expected = [0u8; SHA_LEN];
            for (i, b) in raw.into_iter().enumerate() {
                expected[i * 2] = HEX[usize::from(b >> 4)];
                expected[i * 2 + 1] = HEX[usize::from(b & 0x0f)];
            }
            if !sha.eq_ignore_ascii_case(&expected) {
                return Err(unavailable());
            }
        }
        if let Ok(mut kept) = self.sha.lock() {
            if kept.is_some_and(|prev| prev != sha && !reload) {
                return Err(unavailable());
            }
            *kept = Some(sha);
        }
        Ok(sha)
    }
}

// Runs EVALSHA, reloading and retrying once on NOSCRIPT.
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

// The namespace of the per-namespace record counts, defined once for the scripts and the reconcile.
macro_rules! count_ns_hex {
    () => {
        "6275736261722e636e742e7631000000"
    };
}
pub(crate) const COUNT_NS_HEX: &str = count_ns_hex!();

macro_rules! script {
    ($file:literal) => {
        Script {
            body: concat!(
                "local COUNT_NS='",
                count_ns_hex!(),
                "'\n",
                include_str!("v4/common.lua"),
                "\n",
                include_str!($file)
            ),
            sha: Mutex::new(None),
        }
    };
}

pub(crate) static EVAL_CONNECT: Script = script!("v4/connect.lua");
pub(crate) static EVAL_READ: Script = script!("v4/read.lua");
pub(crate) static EVAL_SCAN: Script = script!("v4/scan.lua");
pub(crate) static EVAL_COMMIT: Script = script!("v4/commit.lua");

#[derive(Clone, Copy)]
pub(crate) struct Prefix(pub(crate) [u8; 16]);

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "busbar:v4:{{{}}}:", Hex(&self.0))
    }
}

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

// Maps script/wire errors: pre-publication errors return explicit codes; unknown outcomes return F_UNAVAILABLE for readback.
pub(crate) fn fault(error: &RedisError, op: &str) -> Fail {
    if error.is_allocation() {
        Fail::failed(failed::F_LIMIT)
    } else if error.is_limit() {
        crate::cold::limit_in(op, error)
    } else if error.mentions("V4_CORRUPT") {
        corrupt()
    } else if error.mentions("V4_REPLY_BUDGET") {
        // Fixed reply bound recurs identically on retry; report F_LIMIT rather than F_UNAVAILABLE.
        crate::cold::limit_in(op, &"reply exceeds the byte limit")
    } else if error.mentions("V4_RESOURCE") {
        if op == "open" {
            crate::cold::limit_in(
                op,
                &"format-1 index upgrade exceeded the 1,000,000-key bound",
            )
        } else {
            invalid("the request exceeds a bound of the valkey store")
        }
    } else if error.mentions("NOPERM store publication") || error.is_capability_denial() {
        // Permanent ACL or missing-command denials; on commit a failover between retries
        // could mean an earlier send already succeeded, so report F_UNAVAILABLE instead.
        if op == "commit" {
            crate::cold::unavailable_in(op, error)
        } else {
            crate::cold::config_in(op, error)
        }
    } else if error.mentions(SCRIPT_UNAVAILABLE) || error.is_noscript() {
        // Script never ran, so commits had no effect.
        crate::cold::unavailable_in(op, &"the store's script is unavailable on the server")
    } else {
        crate::cold::unavailable_in(op, error)
    }
}

fn guard(args: &mut Args, time: &wire::TimeGuard) -> Result<(), Fail> {
    if time.flags & !(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE) != 0 {
        return Err(Bad::Malformed.fail());
    }
    let not_before =
        (time.flags & wire::TIME_NOT_BEFORE != 0).then(|| time.not_before.to_le_bytes());
    let before = (time.flags & wire::TIME_BEFORE != 0).then(|| time.before.to_le_bytes());
    args.bulk(not_before.as_ref().map_or(&[][..], |v| &v[..]));
    args.bulk(before.as_ref().map_or(&[][..], |v| &v[..]));
    Ok(())
}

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

/// Opened Valkey store instance.
pub struct ValkeyStore {
    pub(crate) target: Target,
    pub(crate) budget: usize,
    pub(crate) info: wire::InfoRec,
    // Exact metadata marker bytes bound by every Lua script.
    pub(crate) marker: [u8; meta::ENCODED_SIZE],
    pub(crate) canonical: Option<busbar_plugin_sdk::secure::SecureVec>,
    pub(crate) core_cfg: Vec<(busbar_plugin_sdk::typed::CoreSection, &'static str, Vec<u8>)>,
    // Pooled connection IDs whose AUTH and SELECT already succeeded.
    pub(crate) ready: Mutex<BTreeSet<u64>>,
    pub(crate) enforce_fit: bool,
    // Last host monotonic timestamp (ns) when server_fit passed.
    pub(crate) last_fit: Mutex<Option<u64>>,
}

impl std::fmt::Debug for ValkeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValkeyStore")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

fn unfit_refusal(unfit: &Unfit) -> Fail {
    match unfit {
        Unfit::Inspect(text) => unavailable(*text),
        // Incompatible server version or cluster mode is a permanent R_VERSION refusal.
        Unfit::Version(_) | Unfit::Cluster => {
            Fail::refused_because(refused::R_VERSION, unfit.text())
        }
        other => Fail::refused_because(refused::R_CONFIG, other.text()),
    }
}

pub(crate) async fn verify_server_fit(c: &mut Conn) -> Result<(), Fail> {
    crate::fit::server_fit(c, true)
        .await
        .map_err(|unfit| unfit_refusal(&unfit))
}

// In service, a server that is no longer the primary is a failover in progress. REFUSED would tell core that a
// commit it is re-sending never ran, when the first attempt may have been applied.
async fn recheck_server_fit(c: &mut Conn) -> Result<(), Fail> {
    crate::fit::server_fit(c, true)
        .await
        .map_err(|unfit| match unfit {
            Unfit::Role => unavailable(unfit.text()),
            other => unfit_refusal(&other),
        })
}

// Holds a periodic recheck for the one request that runs it. Unless it passes, however it ends, the next request
// checks again.
struct FitRecheck<'a> {
    last: &'a Mutex<Option<u64>>,
    passed: Option<u64>,
}

impl Drop for FitRecheck<'_> {
    fn drop(&mut self) {
        if let Ok(mut last) = self.last.lock() {
            *last = self.passed;
        }
    }
}

pub(crate) async fn dial(
    cx: Ctx<'static>,
    target: &Target,
    ready: &Mutex<BTreeSet<u64>>,
    budget: usize,
) -> Result<Conn, Fail> {
    let (c, _) = dial_raw(cx, target, ready, budget).await?;
    Ok(c)
}

async fn dial_raw(
    cx: Ctx<'static>,
    target: &Target,
    ready: &Mutex<BTreeSet<u64>>,
    budget: usize,
) -> Result<(Conn, bool), Fail> {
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
    } = cx
        .conn_open(&target.addr, tls, egress::OPERATOR_INFRASTRUCTURE)
        .await
        .map_err(Fail::from)?;
    let known = reused && ready.lock().is_ok_and(|known| known.contains(&pooled));
    let mut c = Conn::new(Wire::new(cx, conn, pooled));
    c.reply_budget(budget);
    if !known {
        if let Err(e) = handshake(target, &mut c).await {
            if let Ok(mut known) = ready.lock() {
                known.remove(&c.wire().pooled());
            }
            c.wire().discard();
            c.into_wire().close().await;
            return Err(handshake_refusal(&e));
        }
    }
    Ok((c, known))
}

fn handshake_refusal(e: &RedisError) -> Fail {
    if e.is_cluster_select() {
        unfit_refusal(&Unfit::Cluster)
    } else if e.is_handshake_config() {
        crate::cold::config_in("connect", e)
    } else {
        crate::cold::unavailable_in("connect", e)
    }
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

// Max RESP2 frame length accepted for a commit before chunked host writes. Four times OUT_MAX
// accommodates hex-encoded keys and RESP framing for any candidate sized up to max_out (16 MiB).
pub(crate) const COMMIT_FRAME_MAX: usize = (OUT_MAX as usize) * 4;

// Refuses, before any dial, a command that failed to encode or exceeds the commit wire ceiling.
fn sendable(args: &Args, op: &str) -> Result<(), Fail> {
    args.check().map_err(|e| fault(&e, op))?;
    if args.frame_len() > COMMIT_FRAME_MAX {
        return Err(invalid(
            "the request as encoded for valkey exceeds the 64 MiB commit frame ceiling",
        ));
    }
    Ok(())
}

impl ValkeyStore {
    async fn commit_with(&self, cx: Ctx<'static>, mut args: Args) -> Result<Committed, Fail> {
        sendable(&args, "commit")?;
        let mut c = self.conn(cx).await.map_err(crate::cold::as_unavailable)?;
        let out = self.commit_on(&mut c, &mut args).await;
        self.finish(c).await;
        out
    }

    async fn conn(&self, cx: Ctx<'static>) -> Result<Conn, Fail> {
        let (c, known) = dial_raw(cx, &self.target, &self.ready, self.budget).await?;
        self.check_conn_fit(c, known, cx.services().mono_ns()).await
    }

    async fn check_conn_fit(&self, mut c: Conn, known: bool, now: u64) -> Result<Conn, Fail> {
        if self.enforce_fit {
            if let Err(e) = self.admit_conn(&mut c, known, now).await {
                if let Ok(mut ready) = self.ready.lock() {
                    ready.remove(&c.wire().pooled());
                }
                c.wire().discard();
                c.into_wire().close().await;
                return Err(e);
            }
        }
        Ok(c)
    }

    // Whether this request must check the server; one that takes a stale recheck marks it taken.
    fn take_fit_check(&self, now: u64) -> bool {
        let Ok(mut last) = self.last_fit.lock() else {
            return true;
        };
        let passed = last.filter(|_| now != 0);
        let fresh = passed.is_some_and(|at| now.saturating_sub(at) < FIT_RECHECK_INTERVAL_NS);
        if passed.is_some() && !fresh {
            *last = Some(now);
        }
        !fresh
    }

    // Checks the server on a connection not seen before, and again once the last passed check is stale. One request
    // takes a stale recheck while the others go on; with no passed check to go on, every request checks for itself.
    async fn admit_conn(&self, c: &mut Conn, known: bool, now: u64) -> Result<(), Fail> {
        let due = self.take_fit_check(now);
        if known && !due {
            return Ok(());
        }
        let mut recheck = FitRecheck {
            last: &self.last_fit,
            passed: None,
        };
        recheck_server_fit(c).await?;
        recheck.passed = (now != 0).then_some(now);
        Ok(())
    }

    pub(crate) async fn finish(&self, c: Conn) {
        let wire = c.into_wire();
        if let Ok(mut known) = self.ready.lock() {
            remember(&mut known, wire.pooled(), wire.is_clean());
        }
        wire.close().await;
    }

    // Cap read.lua packing at min(budget, OUT_MAX) so oversized replies fail server-side.
    fn read_budget(&self) -> u64 {
        u64::try_from(self.budget).map_or(OUT_MAX, |budget| budget.min(OUT_MAX))
    }

    fn within(&self, size: usize) -> Result<(), Fail> {
        if size > self.budget {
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

    fn base(&self, args: &mut Args) {
        args.raw(b"busbar:v4:{");
        args.hex(&self.info.dataset);
        args.raw(b"}:");
    }

    fn prefix(&self, args: &mut Args) {
        args.open(PREFIX_LEN);
        self.base(args);
        args.close();
    }

    fn address(&self, args: &mut Args, namespace: &[u8; 16], key: &[u8]) {
        args.open(RECORD_PREFIX_LEN.saturating_add(key.len().saturating_mul(2)));
        self.base(args);
        args.raw(b"r:");
        args.hex(namespace);
        args.raw(b":");
        args.hex(key);
        args.close();
    }

    fn slots(&self, args: &mut Args, writer: &[u8]) {
        args.open(PREFIX_LEN + "s:".len() + writer.len().saturating_mul(2));
        self.base(args);
        args.raw(b"s:");
        args.hex(writer);
        args.close();
    }

    fn read_args(&self, head: &Read<'_>) -> Result<(Args, usize), Fail> {
        self.bind(head.dataset)?;
        let request = head
            .addresses()
            .fold(room(size_of::<wire::TimeGuard>() + 16), |n, (_, key)| {
                n.saturating_add(room(16 + key.len()))
            });
        let mut args = Args::sized(request.saturating_mul(4));
        args.bulk(&self.marker);
        guard(&mut args, &head.guard)?;
        args.num(self.read_budget());
        let mut count = 0;
        for (namespace, key) in head.addresses() {
            self.address(&mut args, &namespace, key);
            count += 1;
        }
        Ok((args, count))
    }

    fn scan_args(&self, head: &Scan<'_>) -> Result<Args, Fail> {
        let (prefix, after) = (head.prefix, head.after);
        if head.unknown_flags {
            return Err(Bad::Malformed.fail());
        }
        self.bind(head.dataset)?;
        let (allow_change, pinned) = (head.allow_change, head.pinned);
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

    fn condition(&self, args: &mut Args, c: &Cond<'_>) -> Result<(), Fail> {
        self.address(args, &c.namespace, c.key);
        match c.tag {
            wire::PREDICATE_ABSENT => args.bulk(&[0]),
            wire::PREDICATE_EXACT => present(args, c.expected),
            _ => return Err(Bad::Malformed.fail()),
        }
        Ok(())
    }

    fn commit_args(
        &self,
        c: &slot::Commit<'_>,
        size: usize,
        fingerprint: &[u8; 32],
    ) -> Result<Args, Fail> {
        if c.head.codec != wire::CODEC_VERSION {
            return Err(invalid(
                "a commit names a candidate codec this store does not read",
            ));
        }
        self.bind(c.head.id.dataset)?;
        let (field, seq) = match c.head.slot {
            CommitSlot::Slotted { slot, seq } => (slot, seq),
            CommitSlot::SelfFenced => (wire::SLOT_SELF_FENCED, 0),
        };
        let parts = c.head.fences.len() + c.predicates.len() + c.mutations.len();
        let mut args = Args::sized(size.saturating_add(parts.saturating_mul(256)));
        args.bulk(&self.marker);
        self.prefix(&mut args);
        self.slots(&mut args, &c.head.id.writer);
        args.bulk(fingerprint);
        // Canonical decimal slot index; self-fenced commits pass SLOT_SELF_FENCED (u32::MAX).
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
            // Emit a capacity sentinel so un-scannable rows fail with a capacity verdict after slot replay, before writes.
            wire::MUTATION_PUT
                if !scan_row_fits(
                    m.key.len(),
                    m.value.len(),
                    self.budget.min(MIN_REPLY_BUDGET),
                ) =>
            {
                args.bulk(b"capacity");
                args.bulk(b"");
                args.bulk(b"");
            }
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
                // Per-writer slot hash deletion (decode guarantees a 16-byte writer key).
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
            _ => return Err(Bad::Malformed.fail()),
        }
        args.bulk_hex(ns);
        Ok(())
    }

    async fn commit_on(&self, c: &mut Conn, args: &mut Args) -> Result<Committed, Fail> {
        let mut cut = Cut::take(self.info.dataset);
        cut.at()?;
        let committed = run_script(c, &EVAL_COMMIT, args, |rows| self.commit_answer(rows))
            .await
            .map_err(|e| fault(&e, "commit"))??;
        cut.at()?;
        Ok(committed)
    }

    async fn eval<R>(
        &self,
        cx: Ctx<'static>,
        script: &Script,
        args: &mut Args,
        op: &str,
        read: impl FnOnce(&[&[u8]]) -> Result<R, Fail>,
    ) -> Result<R, Fail> {
        sendable(args, op)?;
        let mut c = self.conn(cx).await?;
        let out = run_script(&mut c, script, args, read).await;
        self.finish(c).await;
        out.map_err(|e| fault(&e, op))?
    }
}

// Stored record framing: leading 0x01 presence tag followed by raw value bytes.
fn present(args: &mut Args, value: &[u8]) {
    args.open(value.len().saturating_add(1));
    args.raw(&[1]);
    args.raw(value);
    args.close();
}

impl ValkeyStore {
    fn read_answer(&self, rows: &[&[u8]], count: usize, out: &mut Values) -> Result<(), Fail> {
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
                out.done(&done(wire::READ_TIME_GUARD_FAILED, time)?)?;
            }
            [tag, time, bytes] if *tag == b"values" => {
                out.done(&done(wire::READ_VALUES, time)?)?;
                let mut input: &[u8] = bytes;
                for _ in 0..count {
                    match framed(&mut input)? {
                        [] => out.value(None)?,
                        [1, value @ ..] => out.value(Some(value))?,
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

    fn scan_answer(&self, rows: &[&[u8]], out: &mut Rows) -> Result<(), Fail> {
        match rows {
            [tag, generation, bytes, next, more] if *tag == b"page" => {
                let more = match *more {
                    b"0" if next.is_empty() => false,
                    b"1" => true,
                    _ => return Err(corrupt()),
                };
                out.done(&wire::ScanDone {
                    code: wire::SCAN_PAGE,
                    continuation: if more {
                        wire::SCAN_CONTINUE
                    } else {
                        wire::SCAN_EXHAUSTED
                    },
                    generation: seconds(generation)?,
                })?;
                let mut input: &[u8] = bytes;
                while !input.is_empty() {
                    let key = framed(&mut input)?;
                    let [1, value @ ..] = framed(&mut input)? else {
                        return Err(corrupt());
                    };
                    out.row(key, value)?;
                }
                if more {
                    out.next(next)?;
                }
            }
            [tag, generation] if *tag == b"stale" => {
                out.done(&wire::ScanDone {
                    code: wire::SCAN_STALE,
                    continuation: wire::SCAN_EXHAUSTED,
                    generation: seconds(generation)?,
                })?;
            }
            [tag] if *tag == b"refused" => {
                return Err(invalid("one row is larger than the scan's max_bytes"))
            }
            _ => return Err(corrupt()),
        }
        Ok(())
    }

    fn commit_answer(&self, rows: &[&[u8]]) -> Result<Committed, Fail> {
        let authority = self.info.clock_authority;
        let committed = match rows {
            [tag] if *tag == b"refused" => {
                return Err(invalid("a commit the valkey store refuses untouched"))
            }
            [tag] if *tag == b"corrupt" => return Err(corrupt()),
            [tag, time] => {
                let code = match *tag {
                    b"applied" => wire::COMMIT_APPLIED,
                    b"capacity" => wire::COMMIT_CAPACITY_REFUSED,
                    b"opconflict" => wire::COMMIT_OPID_CONFLICT,
                    b"fenced" => wire::COMMIT_FENCED,
                    b"stale" => wire::COMMIT_STALE,
                    b"time" => wire::COMMIT_TIME_GUARD_FAILED,
                    b"condition" => wire::COMMIT_CONDITION_CONFLICT,
                    _ => return Err(unavailable("valkey commit: an answer of no known kind")),
                };
                // Garbled timestamp after verdict must return F_UNAVAILABLE (not corrupt) so core resolves via readback.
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
        Ok(committed)
    }

    fn clock_answer(&self, rows: &[&[u8]]) -> Result<ClockRec, Fail> {
        match rows {
            [tag, time, bytes] if *tag == b"values" && bytes.is_empty() => Ok(ClockRec {
                observed_at: seconds(time)?,
                authority: self.info.clock_authority,
            }),
            _ => Err(corrupt()),
        }
    }

    fn clock_args(&self, dataset: [u8; 16]) -> Result<Args, Fail> {
        self.bind(dataset)?;
        let mut args = Args::new();
        args.bulk(&self.marker);
        args.bulk(b"");
        args.bulk(b"");
        args.num(self.read_budget());
        Ok(args)
    }
}

impl Store for ValkeyStore {
    const ATOMIC_COMMIT: bool = true;

    fn admit(&self, size: usize) -> Result<(), Fail> {
        self.within(size)
    }

    fn info(&self) -> InfoRec {
        self.info
    }

    async fn read(&self, cx: Ctx<'static>, q: ReadReq, out: &mut Values) -> Result<(), Fail> {
        let (mut args, count) = q.with(|read| self.read_args(read))?;
        self.eval(cx, &EVAL_READ, &mut args, "read", |rows| {
            self.read_answer(rows, count, out)
        })
        .await
    }

    async fn scan(&self, cx: Ctx<'static>, q: ScanReq, out: &mut Rows) -> Result<(), Fail> {
        let mut args = q.with(|scan| self.scan_args(scan))?;
        self.eval(cx, &EVAL_SCAN, &mut args, "scan", |rows| {
            self.scan_answer(rows, out)
        })
        .await
    }

    async fn commit(&self, cx: Ctx<'static>, c: CommitReq) -> Result<Committed, Fail> {
        let fp = c.fingerprint()?;
        let args = c.with(|commit| self.commit_args(commit, c.size(), &fp))?;
        self.commit_with(cx, args).await
    }

    async fn clock(&self, cx: Ctx<'static>, dataset: [u8; 16]) -> Result<ClockRec, Fail> {
        let mut args = self.clock_args(dataset)?;
        self.eval(cx, &EVAL_READ, &mut args, "clock", |rows| {
            self.clock_answer(rows)
        })
        .await
    }
}

// Test-only commit crash injection (cut before or after EVALSHA). No-op outside cfg(test); kept inline here.
pub(crate) struct Cut(Option<usize>);

impl Cut {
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

#[cfg(test)]
#[path = "tests/compat_tests.rs"]
mod compat_tests;
