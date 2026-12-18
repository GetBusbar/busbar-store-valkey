// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STORE'S OWN UPGRADE: a 1.5.5 keyspace brought to 1.6 by the store's own open
//! (MIGRATE-ON-BOOT r41 §5, §A4, §A5 valkey, §A9 item 6).
//!
//! The order is fixed: **detect** (the current path is one `GET busbar:v4:metadata`) →
//! **ephemeral guard** → **`server_fit`** (after the arm is chosen; never on text E or UNKNOWN) →
//! `CLIENT SETNAME busbar-1.6` → **live-writer check** (the server's idle `timeout` goes into the
//! report as a WARN) → **lease** (`busbar:migrate:lock`, a fencing token), re-detect under it →
//! **preflight** (a discarding conversion of the live names, which counts the recoverable
//! credentials) → **the recoverable gate** → clean `busbar:v4:*` → **poison** → **move** to
//! `busbar155:*` → **convert** from the saved copies into IMPORT → **verify** both ways →
//! live-writer check and **reappearance** → SUMMARY → lease `DEL` → **record** `busbar:v4:metadata`
//! as the final write of the same script. A fresh local db is one fenced call (mode F). Every write
//! is one call of the fenced script `MOVE155`, so a stalled node can never write after another took
//! the lease.
//!
//! A kill anywhere converges on the next boot: before the poison the keyspace is as 1.5.5 left it;
//! after it, detect finds the redo arm (the sentinel, no metadata, `busbar155:schema` = 6), which
//! deletes every `busbar:v4:*` key, finishes the move and converts again (P (33)).
//!
//! Off the request path: it runs once per open, before the first op, so this module carries no
//! request-path marker.

use crate::cells::{self, table, Cell};
use crate::fit::{config_get, server_fit, Fail, Reply, Server, Unfit};
use crate::meta::{self as metadata, PHYSICAL_VERSION};
use crate::resp::Value;
use crate::Hex;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::store::plumbing::{RECEIPT_ERA_REFUSAL, RECEIPT_ERA_VERSION};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// The native marker: present means current (the current path's one read).
pub(crate) const META: &[u8] = crate::store::META.as_bytes();
/// 1.5.5's schema marker (`6`), and its saved copy once the poison has run.
const SCHEMA: &[u8] = b"busbar:schema";
const SAVED_SCHEMA: &[u8] = b"busbar155:schema";
/// The lease: a fencing token, `SET NX PX` with 16 random bytes.
pub(crate) const LOCK: &[u8] = b"busbar:migrate:lock";
/// The sentinel the poison leaves under 1.5.5's names, and the migration connection's client name (op
/// connections carry none).
pub(crate) const SENTINEL: &[u8] = b"busbar-1.6";
/// The four 1.5.5 names the poison leaves holding the sentinel (1.5.5's own open fails on them).
pub(crate) const STUBS: [&[u8]; 4] = [
    b"busbar:schema",
    b"busbar:revision",
    b"busbar:denylist",
    b"busbar:audit",
];
/// 1.5.5's names, and their saved copies once moved.
const LIVE: &[u8] = b"busbar:";
const SAVED: &[u8] = b"busbar155:";
/// Every 1.5.5 family (native is `busbar:v4:*`).
const OLD: &[u8] = b"busbar:[^v]*";
const LEASE_MS: &[u8] = b"30000";
/// The live-writer check: retried every second for 10 s.
const LIVE_CHECKS: u32 = 10;
/// The sessions a live-writer refusal names; the rest are counted.
const LISTED_WRITERS: usize = 20;
/// A peer's lease is waited on every second for 15 minutes.
const LEASE_POLLS: u32 = 900;
/// Detects in a row that may find the keyspace changed under the lease before the store refuses.
const DETECTS: u32 = 3;
/// Members read, and IMPORT rows written, per page.
const PAGE: usize = 512;
/// Server work hint for SCAN and SSCAN, encoded as a command argument.
const SCAN_COUNT: &[u8] = b"1000";
/// Maximum cursor pages and distinct retained keys in one operation (and ZRANGE pages of one set).
const SCAN_LIMIT: usize = 1_000_000;
/// Maximum bytes of distinct keys one walk retains: the key cap alone bounds nothing when each key can be large.
const SCAN_BYTES: usize = 1 << 30;
/// A read-only walk renews the lease once per this many cursor pages.
const RENEW_PAGES: usize = 32;
/// Maximum read exchanges between renewals, also bounded by `LEASE_RENEW_INTERVAL`.
const RENEW_ITEMS: usize = 64;
/// An IMPORT write batch is flushed once it holds this many bytes, whatever its row count.
const BATCH_BYTES: usize = 8 << 20;
/// The most IMPORT row ids the preflight holds: 16 bytes each, but a B-tree of random ids costs about 25-30 bytes
/// per id, so 32 keeps the set within the bytes one walk retains.
const PREFLIGHT_IDS: usize = SCAN_BYTES / 32;

struct CursorBudget {
    pages: usize,
    max_pages: usize,
    max_keys: usize,
    bytes: usize,
}

impl CursorBudget {
    fn new() -> Self {
        Self::within(SCAN_LIMIT, SCAN_LIMIT)
    }

    fn within(max_pages: usize, max_keys: usize) -> Self {
        Self {
            pages: 0,
            max_pages,
            max_keys,
            bytes: 0,
        }
    }

    fn page(&mut self) -> Result<(), Refusal> {
        if self.pages >= self.max_pages {
            return Err(refuse(Word::Limit, "SCAN exceeds the page limit"));
        }
        self.pages += 1;
        Ok(())
    }

    fn retain(&self, count: usize) -> Result<(), Refusal> {
        if count > self.max_keys {
            return Err(refuse(Word::Limit, "SCAN exceeds the collected key limit"));
        }
        Ok(())
    }

    /// One more distinct key of `len` bytes kept.
    fn hold(&mut self, len: usize) -> Result<(), Refusal> {
        self.bytes = self.bytes.saturating_add(len);
        if self.bytes > SCAN_BYTES {
            return Err(refuse(Word::Limit, "SCAN exceeds the collected byte limit"));
        }
        Ok(())
    }
}

/// A `SCAN MATCH` walk, one page per [`KeyScan::next`] under one [`CursorBudget`]; each caller keeps its own
/// lease rule.
struct KeyScan {
    cursor: Option<Vec<u8>>,
    budget: CursorBudget,
}

impl KeyScan {
    fn new() -> Self {
        Self {
            cursor: Some(b"0".to_vec()),
            budget: CursorBudget::new(),
        }
    }

    /// The next page of keys matching `pattern`, or `None` once the cursor has come back to `0`.
    async fn next<S: Server>(
        &mut self,
        s: &mut S,
        pattern: &[u8],
    ) -> Result<Option<Vec<Vec<u8>>>, Refusal> {
        let Some(cursor) = self.cursor.take() else {
            return Ok(None);
        };
        self.budget.page()?;
        let (next, keys) = page(
            s,
            &[b"SCAN".as_slice()],
            &cursor,
            &[
                b"MATCH".as_slice(),
                pattern,
                b"COUNT".as_slice(),
                SCAN_COUNT,
            ],
        )
        .await?;
        if next != b"0" {
            self.cursor = Some(next);
        }
        Ok(Some(keys))
    }
}

/// SCAN callers use a literal prefix followed by `*`, except the legacy exclusion.
/// SSCAN members are opaque values and never pass through this check.
fn scan_name(pattern: &[u8], key: &[u8]) -> bool {
    if pattern == OLD {
        return key
            .strip_prefix(LIVE)
            .is_some_and(|rest| rest.first().is_some_and(|b| *b != b'v'));
    }
    pattern
        .strip_suffix(b"*")
        .is_some_and(|prefix| key.starts_with(prefix))
}

/// The fenced release: deletes the lease only while it is still this attempt's.
pub(crate) const RELEASE: &[u8] =
    b"if redis.call('GET',KEYS[1])==ARGV[1] then redis.call('DEL',KEYS[1]) return 1 end return 0";
/// Read-only server-side slice of `busbar:*` for `foreign()`: walks up to 50 SCAN pages per call.
pub(crate) const FOREIGN_SLICE: &[u8] = br"local cursor,prefix,meta,lock=ARGV[1],ARGV[2],ARGV[3],ARGV[4]
local stubs={}
for i=5,#ARGV do stubs[ARGV[i]]=true end
local pages=0
repeat
    pages=pages+1
    local page=redis.call('SCAN',cursor,'MATCH','busbar:*','COUNT',1000)
    cursor=page[1]
    for _,k in ipairs(page[2]) do
        local fam=string.sub(k,1,#prefix+2)
        if fam~=prefix..'r:' and fam~=prefix..'i:' and fam~=prefix..'s:' and fam~=prefix..'o:' and k~=meta and k~=lock then
            if not stubs[k] then return {cursor,1,pages} end
            if redis.call('TYPE',k).ok~='string' or redis.call('GET',k)~='busbar-1.6' then return {cursor,1,pages} end
        end
    end
until cursor=='0' or pages>=50
return {cursor,0,pages}";
/// Reconciles missing namespace index entries for present records of `prefix`, bounded to 50 SCAN pages per call.
const RECONCILE_SLICE: &[u8] = br"local cursor,prefix,gen_ns,cnt_ns=ARGV[1],ARGV[2],ARGV[3],ARGV[4]
local seen,namespaces,pages={},{},0
repeat
    pages=pages+1
    local page=redis.call('SCAN',cursor,'MATCH',prefix..'r:*','COUNT',1000)
    cursor=page[1]
    for _,k in ipairs(page[2]) do
        local ns,h=string.match(k,'^busbar:v4:{%x+}:r:(%x+):(%x*)$')
        if not ns or (#h%2~=0) then return redis.error_reply('V4_CORRUPT') end
        if ns~=gen_ns and ns~=cnt_ns then
            if redis.call('TYPE',k).ok~='string' or redis.call('GETRANGE',k,0,0)~=string.char(1) then
                return redis.error_reply('V4_CORRUPT')
            end
            local idx=prefix..'i:'..ns
            local kind=redis.call('TYPE',idx).ok
            if kind~='none' and kind~='zset' then return redis.error_reply('V4_CORRUPT') end
            if not redis.call('ZSCORE',idx,h) then
                if not redis.acl_check_cmd('ZADD',idx,'0',h) then
                    return redis.error_reply('NOPERM store open ZADD denied')
                end
                redis.call('ZADD',idx,0,h)
            end
            if not seen[ns] then seen[ns]=true; namespaces[#namespaces+1]=ns end
        end
    end
until cursor=='0' or pages>=50
return {cursor,pages,namespaces}";
/// Atomically synchronizes per-namespace live record counts after index reconciliation.
const SYNC_COUNTS: &[u8] = br"local prefix,cnt_ns=ARGV[1],ARGV[2]
for i=3,#ARGV do
    local ns=ARGV[i]
    local idx=prefix..'i:'..ns
    local kind=redis.call('TYPE',idx).ok
    if kind~='none' and kind~='zset' then return redis.error_reply('V4_CORRUPT') end
    local zc=redis.call('ZCARD',idx)
    local c_key=prefix..'r:'..cnt_ns..':'..ns
    local c_idx=prefix..'i:'..cnt_ns
    local c_kind=redis.call('TYPE',c_idx).ok
    if c_kind~='none' and c_kind~='zset' then return redis.error_reply('V4_CORRUPT') end
    local val=string.char(1)..tostring(zc)
    if zc>0 then
        if redis.call('TYPE',c_key).ok~='string' or redis.call('GET',c_key)~=val then
            if not redis.acl_check_cmd('SET',c_key,val) or not redis.acl_check_cmd('ZADD',c_idx,'0',ns) then
                return redis.error_reply('NOPERM store open SET denied')
            end
            redis.call('SET',c_key,val)
            redis.call('ZADD',c_idx,0,ns)
        end
    elseif redis.call('EXISTS',c_key)==1 then
        if not redis.acl_check_cmd('ZREM',c_idx,ns) or not redis.acl_check_cmd('DEL',c_key) then
            return redis.error_reply('NOPERM store open DEL denied')
        end
        redis.call('ZREM',c_idx,ns)
        redis.call('DEL',c_key)
    end
end
return 1";
/// Read-only batch `TYPE` for `metering()`.
pub(crate) const BATCH_TYPES: &[u8] =
    b"local out={} for i=1,#ARGV do out[i]=redis.call('TYPE',ARGV[i]).ok end return out";
/// Complete small metering sets in key order, stopping before the first split cursor or
/// oversized reply. The caller walks that set separately if no complete set fits.
const BATCH_SETS: &[u8] = br"local budget,held,out=tonumber(ARGV[1]),16,{}
for i=2,#ARGV do
    if redis.call('TYPE',ARGV[i]).ok~='set' then break end
    local page=redis.call('SSCAN',ARGV[i],0,'COUNT',64)
    if page[1]~='0' or #page[2]>64 then break end
    local cost=16
    for _,member in ipairs(page[2]) do cost=cost+16+#member end
    if held+cost>budget then break end
    held=held+cost
    out[#out+1]=page[2]
end
return out";
/// Read-only batch `HGETALL` for `usage()` and `metering()`, bounded by `ARGV[1]` bytes and returning
/// `{entries, split}` (`split == 1` when the budget stopped the batch early).
pub(crate) const BATCH_HASHES: &[u8] = br"local budget,held,out=tonumber(ARGV[1]),16,{}
for i=2,#ARGV do
    local k=ARGV[i]
    local t=redis.call('TYPE',k).ok
    if t=='none' then
        if held+32>budget then return {out,1} end
        held=held+32
        out[#out+1]={1,{}}
    elseif t=='hash' then
        local vals=redis.call('HGETALL',k)
        local cost=32
        for j=1,#vals do cost=cost+16+#vals[j] end
        if held+cost>budget then return {out,1} end
        held=held+cost
        out[#out+1]={1,vals}
    else
        if held+32>budget then return {out,1} end
        held=held+32
        out[#out+1]={0,{}}
    end
end
return {out,0}";
/// Read-only batch `HKEYS` for `source_rows()`, bounded by `ARGV[1]` bytes and returning
/// `{entries, split}` (`split == 1` when the budget stopped the batch early).
pub(crate) const BATCH_HKEYS: &[u8] = br"local budget,held,out=tonumber(ARGV[1]),16,{}
for i=2,#ARGV do
    local k=ARGV[i]
    local t=redis.call('TYPE',k).ok
    if t=='none' then
        if held+32>budget then return {out,1} end
        held=held+32
        out[#out+1]={1,{}}
    elseif t=='hash' then
        local fields=redis.call('HKEYS',k)
        local cost=32
        for j=1,#fields do cost=cost+16+#fields[j] end
        if held+cost>budget then return {out,1} end
        held=held+cost
        out[#out+1]={1,fields}
    else
        if held+32>budget then return {out,1} end
        held=held+32
        out[#out+1]={0,{}}
    end
end
return {out,0}";
/// THE FENCED SCRIPT. Mode P poisons (each stub's 1.5.5 value renamed to `busbar155:`, never over
/// a saved copy, then the sentinel), F is P then the lease `DEL` and marker (fresh), M moves a
/// page of names, I inserts a page of IMPORT rows (none may exist) and adds each to its namespace
/// index (`v4/common.lua`), D deletes a page (a record leaves its index too), C deletes the lease
/// then writes the marker (record), R renews. Each first proves the lease is still its own.
/// P/F preflight every stub write; C/F preflight publication and make the marker the final write.
pub(crate) const MOVE155: &[u8] = br"if redis.call('GET',KEYS[1])~=ARGV[1] then return 'LEASE_LOST' end
redis.call('PEXPIRE',KEYS[1],30000)
local m=ARGV[2]
local function saved(k) return 'busbar155:'..string.sub(k,8) end
local function indexed(k)
  local b,ns,h=string.match(k,'^(busbar:v4:{%x+}:)r:(%x+):(%x*)$')
  if b then return b..'i:'..ns,h end
end
local marker='busbar:v4:metadata'
-- Check exact commands and arguments: restricted ACL selectors must authorize each command
-- together. In F these checks must precede the poison, which has no saved schema to redo.
-- A denial is an error reply, not error(): a raised string reaches the client as
-- 'ERR user_script:N: NOPERM ...', which no longer reads as a capability denial.
if m=='F' or m=='C' then
  if not redis.acl_check_cmd('DEL',KEYS[1]) then return redis.error_reply('NOPERM migration lease DEL denied') end
  if not redis.acl_check_cmd('SET',marker,ARGV[3]) then return redis.error_reply('NOPERM migration marker SET denied') end
end
if m=='F' then
  local stubs={'busbar:schema','busbar:revision','busbar:denylist','busbar:audit'}
  if redis.call('TYPE',marker).ok~='none' then return 'INIT '..marker end
  for _,k in ipairs(stubs) do
    if redis.call('TYPE',k).ok~='none' then return 'INIT '..k end
    if not redis.acl_check_cmd('SET',k,'busbar-1.6') then return redis.error_reply('NOPERM migration stub SET denied') end
  end
  local cursor,pages=ARGV[4] or '0',0
  repeat
    pages=pages+1
    local page=redis.call('SCAN',cursor,'MATCH','busbar:*','COUNT',1000)
    cursor=page[1]
    for _,k in ipairs(page[2]) do
      if k~=KEYS[1] then return 'INIT '..k end
    end
  until cursor=='0' or pages>=50
  if cursor~='0' then return 'SCAN '..cursor end
  for _,k in ipairs(stubs) do
    redis.call('SET',k,'busbar-1.6')
  end
end
if m=='P' then
  local stubs={'busbar:schema','busbar:revision','busbar:denylist','busbar:audit'}
  if ARGV[3]=='redo' then
    for _,k in ipairs(stubs) do
      if redis.call('TYPE',k).ok~='string' or redis.call('GET',k)~='busbar-1.6' then return 'SENTINEL '..k end
    end
    return 'OK'
  end
  local old,destinations={},{}
  for i,k in ipairs(stubs) do
    local t=redis.call('TYPE',k).ok
    old[i]=t~='none' and not (t=='string' and redis.call('GET',k)=='busbar-1.6')
    if old[i] then
      destinations[i]=saved(k)
      if redis.call('EXISTS',destinations[i])==1 then return 'DUPLICATE '..k end
    end
  end
  -- No stub changes until every actual SET and conditional RENAME is authorized.
  -- Reuse each saved destination for both its ACL check and the corresponding write.
  for i,k in ipairs(stubs) do
    if not redis.acl_check_cmd('SET',k,'busbar-1.6') then return redis.error_reply('NOPERM migration stub SET denied') end
    if old[i] and not redis.acl_check_cmd('RENAME',k,destinations[i]) then
      return redis.error_reply('NOPERM migration stub RENAME denied')
    end
  end
  for i,k in ipairs(stubs) do
    if old[i] then redis.call('RENAME',k,destinations[i]) end
    redis.call('SET',k,'busbar-1.6')
  end
  return 'OK'
end
if m=='M' then
  for i=3,#ARGV do
    if redis.call('EXISTS',ARGV[i])==1 and redis.call('EXISTS',saved(ARGV[i]))==1 then return 'DUPLICATE '..ARGV[i] end
  end
  for i=3,#ARGV do
    if redis.call('EXISTS',ARGV[i])==1 then redis.call('RENAME',ARGV[i],saved(ARGV[i])) end
  end
  return 'OK'
end
if m=='I' then
  local seen={}
  for i=3,#ARGV,2 do
    if seen[ARGV[i]] or redis.call('EXISTS',ARGV[i])==1 then return 'EXISTS '..ARGV[i] end
    seen[ARGV[i]]=true
  end
  for i=3,#ARGV,2 do
    redis.call('SET',ARGV[i],ARGV[i+1])
    local idx,h=indexed(ARGV[i])
    if idx then redis.call('ZADD',idx,0,h) end
  end
  return 'OK'
end
if m=='D' then
  for i=3,#ARGV do
    local idx,h=indexed(ARGV[i])
    if idx then redis.call('ZREM',idx,h) end
    redis.call('DEL',ARGV[i])
  end
  return 'OK'
end
if m=='C' then
  local stubs={['busbar:schema']=true,['busbar:revision']=true,['busbar:denylist']=true,['busbar:audit']=true}
  for k,_ in pairs(stubs) do
    if redis.call('TYPE',k).ok~='string' or redis.call('GET',k)~='busbar-1.6' then return 'SENTINEL '..k end
  end
  local cursor,pages=ARGV[4] or '0',0
  repeat
    pages=pages+1
    local page=redis.call('SCAN',cursor,'MATCH','busbar:[^v]*','COUNT',1000)
    cursor=page[1]
    for _,k in ipairs(page[2]) do
      if k~=KEYS[1] and not stubs[k] then return 'LATE '..k end
    end
  until cursor=='0' or pages>=50
  if cursor~='0' then return 'SCAN '..cursor end
end
if m=='F' or m=='C' then
  -- No peer can interleave here. A failure before SET leaves no published marker; once
  -- SET succeeds, no later write can fail and send the caller into IMPORT cleanup.
  redis.call('DEL',KEYS[1])
  redis.call('SET',marker,ARGV[3])
  return 'OK'
end
if m=='R' then return 'OK' end
return redis.error_reply('MOVE155: unknown mode')";
/// A read-only batched `GET` of KEYS, in order (nil when absent), until `ARGV[1]` bytes are held (the first value
/// always, as one `GET` would); or the 1-based position of the first key that is not a string.
pub(crate) const BATCH_GET: &[u8] = br"local out,held,budget={},0,tonumber(ARGV[1])
for i=1,#KEYS do
  local t=redis.call('TYPE',KEYS[i]).ok
  if t=='none' then out[i]=false
  elseif t~='string' then return i
  else
    local n=redis.call('STRLEN',KEYS[i])
    if i>1 and held+n>budget then return out end
    held=held+n
    out[i]=redis.call('GET',KEYS[i])
  end
end
return out";
/// The verify's read-only page check: each `KEYS[i]` holds exactly `ARGV[i]` and is a score-0 member of its
/// namespace index; 0, or the 1-based position of the first row that is not.
pub(crate) const VERIFY: &[u8] = br"for i=1,#KEYS do
  local b,ns,h=string.match(KEYS[i],'^(busbar:v4:{%x+}:)r:(%x+):(%x*)$')
  if not b then return i end
  local idx=b..'i:'..ns
  if redis.call('TYPE',KEYS[i]).ok~='string' or redis.call('GET',KEYS[i])~=ARGV[i]
    or redis.call('TYPE',idx).ok~='zset' or redis.call('ZSCORE',idx,h)~='0' then return i end
end
return 0";
/// How a VERIFY refusal ends when the IMPORT rows it wrote were cleaned up.
const DELETED: &str = "the IMPORT rows were deleted";
/// What a live-writer refusal after the poison adds: the 1.5.5 data is no longer under 1.5.5's names.
const MOVED: &str = "; this upgrade already moved the 1.5.5 data to busbar155:* and left sentinels under its \
                     names, so a 1.5.5 started now finds none of it: once every 1.5.5 instance is stopped, start \
                     1.6.0 again to finish the upgrade, or restore the backup to go back to 1.5.5";
/// What a fenced call refuses with when another node holds the lease now.
const LEASE_LOST: &str = "another busbar 1.6 node took busbar:migrate:lock from this one, so this \
                          one wrote nothing more; start it again once that node is done";
/// The tags SUMMARY counts, 0 (SUMMARY itself) through [`table::LAST`] (heads are not counted).
const TAGS: usize = table::LAST as usize + 1;
/// The R0 tables by tag, for the report.
const TABLES: [&str; TAGS] = [
    "SUMMARY",
    "KEY",
    "CREDENTIAL",
    "REVISION",
    "DENY",
    "USAGE",
    "METERING",
    "AUDIT",
    "ROW",
];

/// One 1.5.5 record family copied as a legacy table (OP-S1..S3, DESIGN-REFINE R2): its table id, its role (the
/// retired tag its records held in 1.5.5), how many leading cells of a row are its key, and the 1.5.5 reference
/// name of every cell in row order (the sqlite v1.0.6 column names; valkey's own names are stated where they
/// differ). The store gives no column a meaning: what a column means is core's migrate with the plane's map.
struct Legacy {
    name: &'static str,
    role: u8,
    pk_cells: usize,
    names: &'static [&'static str],
}

/// `key:<id>` JSON as the sqlite `keys` columns (the JSON's `group` is `key_group`). valkey keeps no
/// `updated_at`, so the head names none.
const KEYS: Legacy = Legacy {
    name: "keys",
    role: table::KEY,
    pk_cells: 1,
    names: &[
        "id",
        "name",
        "key_group",
        "allowed_pools",
        "labels",
        "enabled",
        "generation_hash",
        "created_at",
        "expires_at",
        "deleted_at",
        "revision",
    ],
};

/// `usage:<bucket>:<window>` hashes as the sqlite `usage_windows` rows: the head row (the empty model) holds the
/// hash's `requests` and `billable_requests`, one row per model holds its `m:<model>:<tier>` fields, each tier
/// under the name [`USAGE_TIERS`] gives it.
const USAGE: Legacy = Legacy {
    name: "usage_windows",
    role: table::USAGE,
    pk_cells: 3,
    names: &[
        "window_start",
        "bucket_id",
        "model",
        "requests",
        "billable_requests",
        "tokens_input",
        "tokens_output",
        "tokens_cache_read",
        "tokens_cache_write",
    ],
};

const USAGE_REQUESTS: usize = 3;
const USAGE_BILLABLE_REQUESTS: usize = 4;

/// The tier of an `m:<model>:<tier>` field, by the position of its reference name in [`USAGE`]'s names
/// (`input` is `tokens_input`, and so on).
const USAGE_TIERS: [(&str, usize); 4] = [
    ("input", 5),
    ("output", 6),
    ("cache_read", 7),
    ("cache_write", 8),
];

/// Metering hashes as the sqlite `usage_metering` rows: the bucket is the set's name, every other cell the hash
/// field of the same name. The first [`METERING_TEXT`] cells are TEXT, the rest INTEGER (the sqlite types).
const METERING: Legacy = Legacy {
    name: "usage_metering",
    role: table::METERING,
    pk_cells: 4,
    names: &[
        "bucket",
        "key_id",
        "provider",
        "model",
        "key_group_at_use",
        "pricing_version",
        "requests",
        "billable_requests",
        "tokens_input",
        "tokens_output",
        "tokens_cache_read",
        "tokens_cache_write",
    ],
};
const METERING_TEXT: usize = 6;

/// What detect found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arm {
    /// `busbar:v4:metadata` holds this store's physical format.
    Current,
    /// An empty keyspace.
    Fresh,
    /// 1.5.5's format 6.
    Migrate,
    /// An interrupted upgrade: the sentinel, no metadata, and the saved schema 6.
    Redo,
}

impl Arm {
    fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Fresh => "fresh",
            Self::Migrate => "migrate",
            Self::Redo => "redo",
        }
    }
}

/// The refusal's word (busbar-migrate's vocabulary).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Word {
    Newer,
    Unsupported,
    Unknown,
    Config,
    LiveWriter,
    Verify,
    Store,
    /// A fixed bound of the upgrade: the same on every attempt, so never retried as an outage.
    Limit,
}

/// Why the store did not open. `word` is `None` for core's own text (the gate), returned unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) word: Option<Word>,
    pub(crate) text: String,
}

impl Refusal {
    /// `WORD: text`, or core's text as it came.
    pub(crate) fn render(&self) -> String {
        let word = match self.word {
            None => return self.text.clone(),
            Some(Word::Newer) => "NEWER",
            Some(Word::Unsupported) => "UNSUPPORTED",
            Some(Word::Unknown) => "UNKNOWN",
            Some(Word::Config) => "CONFIG",
            Some(Word::LiveWriter) => "LIVE_WRITER",
            Some(Word::Verify) => "VERIFY",
            Some(Word::Store) => "STORE",
            Some(Word::Limit) => "LIMIT",
        };
        format!("{word}: {}", self.text)
    }
}

fn refuse(word: Word, text: impl Into<String>) -> Refusal {
    Refusal {
        word: Some(word),
        text: text.into(),
    }
}

/// Fixed bounds are LIMIT and permanent capability denials are CONFIG. Only other failures are retryable.
fn command_err(what: &str) -> impl FnOnce(Fail) -> Refusal + '_ {
    move |fail| {
        let word = if fail.limit {
            Word::Limit
        } else if fail.denied {
            Word::Config
        } else {
            Word::Store
        };
        refuse(word, format!("valkey {what}: {}", fail.text))
    }
}

fn lossy(key: &[u8]) -> String {
    crate::cold::printable(key)
}

/// A value 1.5.5's own read fails on: UNKNOWN naming its key.
fn unread(key: &[u8], what: &str) -> Refusal {
    refuse(
        Word::Unknown,
        format!("{} is not what 1.5.5 reads: {what}", lossy(key)),
    )
}

/// The counts SUMMARY carries, by R0 tag (1..=LAST), and what the report adds.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tally {
    /// The source's rows, counted from `busbar155:*` independently of the converter (§A4).
    pub(crate) source: [u64; TAGS],
    /// IMPORT rows written.
    pub(crate) emitted: [u64; TAGS],
    /// The source rows those rows carry: one each (the store folds nothing).
    pub(crate) fold: [u64; TAGS],
    /// Legacy heads written (one per legacy table; not counted in SUMMARY).
    pub(crate) heads: u64,
    /// What 1.5.5 never returns: dangling members, rows in no index, and fields of no 1.5.5 column.
    pub(crate) ignored: u64,
    /// Credential rows whose `secret_form` is `"Recoverable"`.
    pub(crate) recoverable: u64,
}

/// What the attempt reports into MIGRATION_COMPLETED: the store, the arm, the per-tag counts, and
/// the idle-client WARN when the server closes idle clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) arm: Arm,
    pub(crate) tally: Tally,
    /// `CONFIG GET timeout` when it is not 0, in seconds.
    pub(crate) idle_timeout: Option<String>,
}

impl Report {
    /// The report's lines with `(is_warn, text)`, in order.
    pub(crate) fn lines_with_levels(&self) -> Vec<(bool, String)> {
        let t = &self.tally;
        let tables: Vec<String> = (1..TABLES.len())
            .map(|tag| format!("{} {} of {}", TABLES[tag], t.fold[tag], t.source[tag]))
            .collect();
        let mut lines = vec![
            (
                false,
                format!("store {}: arm {}", crate::NAME, self.arm.as_str()),
            ),
            (
                false,
                format!("rows imported of source rows: {}", tables.join(", ")),
            ),
            (
                false,
                format!(
                    "recoverable credentials {}, ignored {}",
                    t.recoverable, t.ignored
                ),
            ),
        ];
        if let Some(seconds) = &self.idle_timeout {
            lines.push((
                true,
                format!(
                    "WARN: this server closes clients idle for {seconds} s, so an idle 1.5.5 cannot \
                     be listed; confirm every 1.5.5 instance is stopped"
                ),
            ));
        }
        lines
    }

    /// The report's lines, in order.
    pub(crate) fn lines(&self) -> Vec<String> {
        self.lines_with_levels()
            .into_iter()
            .map(|(_, line)| line)
            .collect()
    }
}

/// What a 1.5.5 credential row says about its secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    Recoverable,
    Other,
    Malformed,
}

/// A credential row's form, read in place: `{"meta":{…,"secret_form":"Recoverable",…},"secret":…}`.
/// The secret is skipped, never copied.
pub(crate) fn form(row: &[u8]) -> Form {
    #[derive(serde::Deserialize)]
    struct Row {
        meta: Meta,
    }
    #[derive(serde::Deserialize)]
    struct Meta {
        #[serde(default)]
        secret_form: Option<String>,
    }
    match serde_json::from_slice::<Row>(row) {
        Err(_) => Form::Malformed,
        Ok(row) if row.meta.secret_form.as_deref() == Some("Recoverable") => Form::Recoverable,
        Ok(_) => Form::Other,
    }
}

type Sha256Fn = dyn Fn(&[u8]) -> Result<[u8; 32], String> + Sync;

/// The host's one-shot SHA-256 over a byte string: core performs it, the plugin holds no hash code of its own.
#[derive(Clone, Copy)]
pub(crate) struct HostSha<'a>(pub(crate) &'a Sha256Fn);

impl std::fmt::Debug for HostSha<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostSha")
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Plan<'a> {
    /// `durability: local`.
    pub(crate) local: bool,
    /// The URL's database: the live-writer check counts clients on it.
    pub(crate) db: i64,
    /// The native marker the record writes: this open's proposed metadata, as it persists.
    pub(crate) meta: Vec<u8>,
    /// IMPORT's record prefix in that dataset: `busbar:v4:{<dataset>}:r:<IMPORT_NS>:`.
    pub(crate) import: String,
    /// 16 fresh random bytes: this attempt's lease token (drawn from the host, never the OS).
    pub(crate) token: [u8; 16],
    /// The host's SHA-256: the chained digest of the converted rows and the preflight's row ids.
    pub(crate) sha256: HostSha<'a>,
}

/// The store's own upgrade, run by `open` before it binds (`connect.lua`). `Ok` is the arm the open then
/// serves, with the report of a migrate or redo arm.
///
/// # Errors
/// The arm's refusal. Before the poison nothing is written but the lease, which is released.
pub(crate) async fn run<S, G>(
    s: &mut S,
    plan: &Plan<'_>,
    gate: &mut G,
) -> Result<(Arm, Option<Report>), Refusal>
where
    S: Server,
    G: FnMut(u64) -> Result<(), String> + Send,
{
    for _ in 0..DETECTS {
        let arm = detect(s).await?;
        if arm == Arm::Current {
            return Ok((arm, None));
        }
        if !plan.local {
            return match arm {
                Arm::Fresh => Ok((arm, None)),
                _ => Err(refuse(
                    Word::Config,
                    "1.5.5 data found, but this store is configured ephemeral; set durability: \
                     local",
                )),
            };
        }
        if let Err(unfit) = server_fit(s, plan.local).await {
            return Err(fit_refusal(arm, &unfit));
        }
        let mut report = Report {
            arm,
            tally: Tally::default(),
            idle_timeout: None,
        };
        if arm != Arm::Fresh {
            let name: [&[u8]; 3] = [b"CLIENT", b"SETNAME", SENTINEL];
            s.call(&name).await.map_err(|f| {
                if !f.denied {
                    return command_err("CLIENT SETNAME")(f);
                }
                refuse(
                    Word::Config,
                    format!(
                        "CLIENT SETNAME was refused ({}): grant +client|setname for the upgrade",
                        f.text
                    ),
                )
            })?;
            report.idle_timeout = idle_timeout(s).await?;
            if let Err(refusal) = live_writers(s, plan.db).await {
                if refusal.word != Some(Word::LiveWriter) {
                    return Err(refusal);
                }
                // A peer 1.6 node that finished the upgrade since the detect serves through connections
                // that carry no client name: the keyspace is current, not held by a 1.5.5.
                if matches!(detect(s).await, Ok(Arm::Current)) {
                    return Ok((Arm::Current, None));
                }
                return Err(refusal);
            }
        }
        let lease = take_lease(s, &plan.token).await?;
        match detect_in(s, Some(&lease)).await {
            Ok(now) if now == arm => {}
            Ok(_) => {
                release(s, &lease).await;
                continue;
            }
            Err(refusal) => {
                release(s, &lease).await;
                return Err(refusal);
            }
        }
        let done = if arm == Arm::Fresh {
            fenced_scan(s, &lease, b"F", plan.meta.as_slice(), None).await
        } else {
            upgrade(s, plan, &lease, &mut report, gate).await
        };
        if let Err(refusal) = done {
            release(s, &lease).await;
            return Err(refusal);
        }
        return Ok((arm, (arm != Arm::Fresh).then_some(report)));
    }
    Err(refuse(
        Word::Unknown,
        "the keyspace changed under the lease on three detects in a row; nothing was written",
    ))
}

/// The migrate and redo arms under the lease.
async fn upgrade<S, G>(
    s: &mut S,
    plan: &Plan<'_>,
    lease: &str,
    report: &mut Report,
    gate: &mut G,
) -> Result<(), Refusal>
where
    S: Server,
    G: FnMut(u64) -> Result<(), String> + Send,
{
    if report.arm == Arm::Migrate {
        // Before the poison no release writes busbar155:*: a saved copy now would be imported as 1.5.5 data.
        no_saved_copies(s, lease).await?;
        // Every UNKNOWN the data can cause fires here, with the source untouched.
        struct Metered<'a, S> {
            inner: &'a mut S,
            calls: u64,
        }
        impl<S: Server> Server for Metered<'_, S> {
            fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
                self.calls += 1;
                self.inner.call(args)
            }
            fn pause(&mut self) -> Reply<'_, ()> {
                self.calls += 1;
                self.inner.pause()
            }
            fn reply_budget(&self) -> usize {
                self.inner.reply_budget()
            }
        }
        let mut seen = Tally::default();
        let mut discard = Sink::new(Mode::Discard, lease, &plan.import, plan.sha256);
        let mut metered = Metered { inner: s, calls: 0 };
        convert(&mut metered, LIVE, &mut discard, &mut seen).await?;
        // Each Valkey call consumes 2 host steps in the 10,000-step single-open ceiling; refuse before
        // poisoning if Write + Check would exceed the remaining open budget.
        let emitted = seen.emitted.iter().sum::<u64>() + seen.heads;
        let write_pages = emitted.div_ceil(PAGE as u64);
        let projected_calls = metered
            .calls
            .saturating_add(2_u64.saturating_mul(metered.calls.saturating_add(write_pages)));
        if projected_calls > 4_500 {
            return Err(refuse(
                Word::Limit,
                "the 1.5.5 keyspace exceeds the single-open host step budget; nothing was written",
            ));
        }
        report.tally.recoverable = seen.recoverable;
    } else {
        // Redo: an earlier attempt passed the preflight; the saved copies are counted first.
        report.tally.recoverable = preflight(s, lease).await?.recoverable;
    }
    if report.tally.recoverable > 0 {
        gate(report.tally.recoverable).map_err(|text| Refusal { word: None, text })?;
    }
    // Refuse before purging if busbar:v4:* holds any non-IMPORT key (e.g. a live post-upgrade
    // 1.6 database whose metadata key was deleted). Only leftover IMPORT keys may be purged.
    ensure_only_import_v4(s, lease, &plan.import).await?;
    purge(s, lease, b"busbar:v4:*").await?;
    let poison: &[&[u8]] = if report.arm == Arm::Redo {
        &[b"redo"]
    } else {
        &[]
    };
    fenced(s, lease, b"P", poison).await?;
    sweep(s, lease, true).await?;
    let mut done = data_step(s, plan, lease, report).await;
    if let Err(refusal) = &mut done {
        if refusal.text != LEASE_LOST {
            // Poison and move stay (run() releases the lease); the next boot redoes. A failed delete is redone
            // there, and the refusal says so rather than that the rows are gone.
            if let Err(failed) = purge(s, lease, format!("{}*", plan.import).as_bytes()).await {
                let instead = format!(
                    "deleting the IMPORT rows failed ({}); the next open deletes them, or binds if the server completed \
                     this upgrade before its answer was lost",
                    failed.render()
                );
                if refusal.text.contains(DELETED) {
                    refusal.text = refusal.text.replace(DELETED, &instead);
                } else {
                    refusal.text = format!("{}; {instead}", refusal.text);
                }
            }
        }
    }
    done
}

/// Convert from the saved copies, verify both ways, check for writers, write SUMMARY, record.
async fn data_step<S: Server>(
    s: &mut S,
    plan: &Plan<'_>,
    lease: &str,
    report: &mut Report,
) -> Result<(), Refusal> {
    let mut sink = Sink::new(Mode::Write, lease, &plan.import, plan.sha256);
    let mut tally = Tally::default();
    convert(s, SAVED, &mut sink, &mut tally).await?;
    let digest = sink.digest;
    // (i) Nothing invented: every IMPORT row re-derived byte for byte, and no other row.
    let mut check = Sink::new(Mode::Check, lease, &plan.import, plan.sha256);
    let mut again = Tally::default();
    convert(s, SAVED, &mut check, &mut again).await?;
    // The IMPORT rows as the namespace index counts them: every row is written (mode I) and deleted (mode D) with
    // its index member, and the index is counted without holding a key, whatever the number of rows.
    let index = plan.import.replacen("}:r:", "}:i:", 1);
    let index = index.strip_suffix(':').unwrap_or(&index);
    let written = count(s, &[b"ZCARD".as_slice(), index.as_bytes()]).await?;
    let wrote = tally.emitted.iter().sum::<u64>() + tally.heads;
    if written != wrote
        || again.fold != tally.fold
        || again.heads != tally.heads
        || check.digest != digest
    {
        return Err(refuse(
            Word::Verify,
            format!(
                "IMPORT holds {written} rows, but the conversion wrote {wrote}; the IMPORT rows \
                 were deleted"
            ),
        ));
    }
    // (ii) Nothing dropped: per table, the rows imported equal the source's own count.
    tally.source = source_rows(s, lease).await?;
    let counts = TABLES
        .iter()
        .zip(tally.source.iter().zip(&tally.fold))
        .skip(1);
    for (name, (source, fold)) in counts {
        if fold != source {
            return Err(refuse(
                Word::Verify,
                format!(
                    "{name}: the source holds {source} rows, but {fold} were imported; the IMPORT \
                     rows were deleted"
                ),
            ));
        }
    }
    sink.row(s, cells::key(table::SUMMARY, &[]), summary(&tally, &digest))
        .await?;
    sink.flush(s).await?;
    report.tally = Tally {
        recoverable: report.tally.recoverable,
        ..tally
    };
    // The point of no return: no 1.5.5 connected, and none wrote under its names since the move.
    live_writers(s, plan.db).await.map_err(|mut refusal| {
        if refusal.word == Some(Word::LiveWriter) {
            refusal.text.push_str(MOVED);
        }
        refusal
    })?;
    let (found, first) = sweep(s, lease, false).await?;
    if let Some(first) = first {
        return Err(refuse(
            Word::LiveWriter,
            format!(
                "{found} legacy keys appeared after the move, e.g. {}. Stop all writers and \
                 reconcile late writes with the saved data as described in the upgrade runbook \
                 before retrying. This attempt: {}",
                lossy(&first),
                report.lines().join("; ")
            ),
        ));
    }
    fenced_scan(s, lease, b"C", plan.meta.as_slice(), Some(plan.db)).await
}

/// The SUMMARY row (§A4): from 6 to this store's format, per table source, emitted and consumed
/// (0; core's), then headless (0: the store groups nothing, so finding a headless usage key is core's), ignored
/// and the digest of every row written, heads included.
fn summary(t: &Tally, digest: &[u8; 32]) -> Vec<u8> {
    let mut row = vec![Cell::Int(6), Cell::Int(i64::from(PHYSICAL_VERSION))];
    for (source, emitted) in t.source.iter().zip(&t.emitted).skip(1) {
        row.extend([int(*source), int(*emitted), Cell::Int(0)]);
    }
    row.extend([Cell::Int(0), int(t.ignored), Cell::Blob(digest)]);
    cells::value(&row)
}

fn int<'a>(v: u64) -> Cell<'a> {
    Cell::Int(i64::try_from(v).unwrap_or(i64::MAX))
}

/// Legacy unsigned fields must fit R0's signed integer cells without changing their value.
fn legacy_numbers<const N: usize>(
    key: &[u8],
    fields: [(&str, Option<u64>); N],
) -> Result<[Cell<'static>; N], Refusal> {
    let mut cells = [Cell::Null; N];
    for (cell, (field, value)) in cells.iter_mut().zip(fields) {
        if let Some(value) = value {
            *cell = Cell::Int(
                i64::try_from(value)
                    .map_err(|_| unread(key, &format!("{field} exceeds the R0 integer range")))?,
            );
        }
    }
    Ok(cells)
}

fn opt_text(v: Option<&str>) -> Cell<'_> {
    v.map_or(Cell::Null, Cell::Text)
}

/// Where converted rows go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Nowhere: the preflight.
    Discard,
    /// Into IMPORT, a page per fenced call.
    Write,
    /// Compared with what IMPORT holds: the verify.
    Check,
}

struct Sink<'a> {
    mode: Mode,
    sha: HostSha<'a>,
    lease: &'a str,
    import: &'a str,
    batch: Vec<SecureVec>,
    /// The rows so far, chained: sha256(previous ‖ key ‖ value).
    digest: [u8; 32],
    /// Bytes the write or check batch holds: it is flushed at [`BATCH_BYTES`] as well as at a page of rows.
    held: usize,
    /// The preflight (Discard) pass: the digest of every IMPORT key it would write.
    keys: BTreeSet<[u8; 16]>,
    /// The most ids `keys` holds before the preflight refuses ([`PREFLIGHT_IDS`]).
    max_ids: usize,
}

impl<'a> Sink<'a> {
    fn new(mode: Mode, lease: &'a str, import: &'a str, sha: HostSha<'a>) -> Self {
        Self {
            mode,
            sha,
            lease,
            import,
            batch: Vec::new(),
            digest: [0; 32],
            held: 0,
            keys: BTreeSet::new(),
            max_ids: PREFLIGHT_IDS,
        }
    }

    /// The host's SHA-256 of `parts` joined. The joined bytes may hold a credential row's secret, so they sit in a
    /// wiping buffer.
    fn sha256(&self, parts: &[&[u8]]) -> Result<[u8; 32], Refusal> {
        let allocation = |_| refuse(Word::Store, "migration digest allocation failed");
        let total = parts.iter().map(|p| p.len()).sum::<usize>();
        let mut joined = SecureVec::with_capacity(total).map_err(allocation)?;
        for part in parts {
            joined.extend(part).map_err(allocation)?;
        }
        (self.sha.0)(joined.as_slice()).map_err(|text| refuse(Word::Store, text))
    }

    /// One R0 row. The value is wiped once used: a credential row holds its secret.
    async fn row<S: Server>(
        &mut self,
        s: &mut S,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<(), Refusal> {
        let value = SecureVec::from(value);
        if !crate::store::scan_row_fits(
            key.len(),
            value.len(),
            s.reply_budget().min(crate::store::MIN_REPLY_BUDGET),
        ) {
            let physical = format!("{}{}", self.import, Hex(&key));
            let suffix = if self.mode == Mode::Discard {
                "nothing was written"
            } else {
                DELETED
            };
            return Err(refuse(
                Word::Limit,
                format!(
                    "IMPORT row {} exceeds the scan reply limit; {suffix}",
                    lossy(physical.as_bytes())
                ),
            ));
        }
        if self.mode == Mode::Discard {
            drop(value);
            // Two rows that convert to one IMPORT key would be refused by the write (mode I), after the poison:
            // the preflight refuses them here, with the source untouched.
            // 128 bits of SHA-256 per row: a collision is negligible at any row count, at half the memory.
            let digest = self.sha256(&[key.as_slice()])?;
            let mut id = [0_u8; 16];
            id.copy_from_slice(&digest[..16]);
            if self.keys.len() >= self.max_ids {
                return Err(refuse(
                    Word::Limit,
                    "the 1.5.5 keyspace holds more rows than the preflight checks; nothing was written",
                ));
            }
            if !self.keys.insert(id) {
                let physical = format!("{}{}", self.import, Hex(&key));
                return Err(refuse(
                    Word::Unknown,
                    format!(
                        "two 1.5.5 rows convert to one IMPORT row ({}); nothing was written",
                        lossy(physical.as_bytes())
                    ),
                ));
            }
        } else {
            self.digest =
                self.sha256(&[self.digest.as_slice(), key.as_slice(), value.as_slice()])?;
            let physical = format!("{}{}", self.import, Hex(&key)).into_bytes();
            let allocation = |_| refuse(Word::Store, "migration row allocation failed");
            let mut stored =
                SecureVec::with_capacity(value.len().saturating_add(1)).map_err(allocation)?;
            stored.push(1).map_err(allocation)?;
            stored.extend(&value).map_err(allocation)?;
            drop(value);
            // A page is written (mode I) or checked (`VERIFY`) per round trip, never a row at a time.
            self.held = self.held.saturating_add(physical.len() + stored.len());
            self.batch.push(SecureVec::from(physical));
            self.batch.push(stored);
            if self.batch.len() >= 2 * PAGE || self.held >= BATCH_BYTES {
                self.flush(s).await?;
            }
        }
        Ok(())
    }

    /// Writes or checks the page (a read-only pass also renews the lease), then wipes it.
    async fn flush<S: Server>(&mut self, s: &mut S) -> Result<(), Refusal> {
        let done = match self.mode {
            Mode::Write if self.batch.is_empty() => Ok(()),
            Mode::Write => {
                let page: Vec<&[u8]> = self.batch.iter().map(|v| v.as_slice()).collect();
                fenced(s, self.lease, b"I", &page).await
            }
            Mode::Check => match self.verify(s).await {
                Ok(()) => renew(s, self.lease).await,
                failed => failed,
            },
            Mode::Discard => renew(s, self.lease).await,
        };
        self.batch.clear();
        self.held = 0;
        done
    }

    /// The verify of one page in one read-only call ([`VERIFY`]): each IMPORT row holds exactly what the saved
    /// copies convert to, and is a score-0 member of its namespace index (a scan finds it).
    async fn verify<S: Server>(&self, s: &mut S) -> Result<(), Refusal> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let rows = (self.batch.len() / 2).to_string();
        let mut call: Vec<&[u8]> = Vec::with_capacity(3 + self.batch.len());
        call.extend_from_slice(&[b"EVAL".as_slice(), VERIFY, rows.as_bytes()]);
        call.extend(self.batch.iter().step_by(2).map(|v| v.as_slice()));
        call.extend(self.batch.iter().skip(1).step_by(2).map(|v| v.as_slice()));
        match s.call(&call).await.map_err(command_err("VERIFY"))? {
            Value::Int(0) => Ok(()),
            Value::Int(at) => {
                let physical = usize::try_from(at)
                    .ok()
                    .and_then(|at| self.batch.get(2 * at.checked_sub(1)?))
                    .map_or_else(|| "?".to_owned(), |p| lossy(p.as_slice()));
                Err(refuse(
                    Word::Verify,
                    format!(
                        "IMPORT row {physical} is not what busbar155:* converts to, or is missing \
                         from its namespace index; the IMPORT rows were deleted"
                    ),
                ))
            }
            other => Err(refuse(
                Word::Store,
                format!("VERIFY answered {}", other.shape()),
            )),
        }
    }
}

/// Renews the lease (mode R) on a read-only pass, so a long walk under it never outlives its 30 s.
async fn renew<S: Server>(s: &mut S, lease: &str) -> Result<(), Refusal> {
    fenced(s, lease, b"R", &[]).await
}

const LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(10);

struct LeaseKeepalive {
    ops: usize,
    last: Instant,
}

impl LeaseKeepalive {
    fn new() -> Self {
        Self {
            ops: 0,
            last: Instant::now(),
        }
    }

    async fn count<S: Server>(
        &mut self,
        s: &mut S,
        lease: &str,
        args: &[&[u8]],
    ) -> Result<u64, Refusal> {
        self.tick(s, lease).await?;
        count(s, args).await
    }

    async fn tick<S: Server>(&mut self, s: &mut S, lease: &str) -> Result<(), Refusal> {
        self.ops += 1;
        if self.ops >= RENEW_ITEMS || self.last.elapsed() >= LEASE_RENEW_INTERVAL {
            self.ops = 0;
            self.last = Instant::now();
            renew(s, lease).await?;
        }
        Ok(())
    }
}

async fn fenced_reply<S: Server>(
    s: &mut S,
    lease: &str,
    mode: &[u8],
    args: &[&[u8]],
) -> Result<String, Refusal> {
    let head: [&[u8]; 6] = [b"EVAL", MOVE155, b"1", LOCK, lease.as_bytes(), mode];
    let mut call: Vec<&[u8]> = Vec::with_capacity(head.len() + args.len());
    call.extend_from_slice(&head);
    call.extend_from_slice(args);
    match s.call(&call).await.map_err(command_err("MOVE155"))? {
        Value::Data(bytes) => Ok(crate::cold::printable(&bytes)),
        Value::Status(text) => Ok(crate::cold::printable(text.as_bytes())),
        other => Err(refuse(
            Word::Store,
            format!("MOVE155 answered {}", other.shape()),
        )),
    }
}

fn decode_fenced(answer: &str) -> Result<(), Refusal> {
    let (what, key) = answer.split_once(' ').unwrap_or((answer, ""));
    match what {
        "OK" => Ok(()),
        "LEASE_LOST" => Err(refuse(Word::LiveWriter, LEASE_LOST)),
        "INIT" => Err(refuse(
            Word::LiveWriter,
            format!(
                "{key} appeared during fresh initialization. Stop competing writers, check the \
                 selected database and retry detection without deleting the key"
            ),
        )),
        "DUPLICATE" => Err(refuse(
            Word::LiveWriter,
            format!(
                "{key} and its saved busbar155: copy both exist. Stop all writers, back up both \
                 copies and reconcile them as described in the upgrade runbook before retrying"
            ),
        )),
        "SENTINEL" => Err(refuse(
            Word::LiveWriter,
            format!(
                "the migration sentinel at {key} is missing, changed or of the wrong type. Stop \
                 all writers, preserve the database and investigate or restore the pre-upgrade backup"
            ),
        )),
        "LATE" => Err(refuse(
            Word::LiveWriter,
            format!(
                "{key} appeared after the move. Stop all writers and reconcile late writes \
                 with the saved data as described in the upgrade runbook before retrying"
            ),
        )),
        "EXISTS" => Err(refuse(
            Word::Unknown,
            format!("two 1.5.5 rows convert to one IMPORT row ({key}); nothing more was written"),
        )),
        _ => Err(refuse(
            Word::Store,
            format!("MOVE155 answered unexpectedly: {answer}"),
        )),
    }
}

/// One fenced call of `MOVE155` in `mode`.
async fn fenced<S: Server>(
    s: &mut S,
    lease: &str,
    mode: &[u8],
    args: &[&[u8]],
) -> Result<(), Refusal> {
    let answer = fenced_reply(s, lease, mode, args).await?;
    decode_fenced(&answer)
}

/// Runs `MOVE155` mode `F` or `C` in bounded 50-page SCAN slices until complete, re-checking live writers between
/// slices when `db` is `Some`.
async fn fenced_scan<S: Server>(
    s: &mut S,
    lease: &str,
    mode: &[u8],
    meta_arg: &[u8],
    db: Option<i64>,
) -> Result<(), Refusal> {
    let mut cursor: Option<Vec<u8>> = None;
    for slice in 0..SCAN_LIMIT {
        if slice > 0 {
            if let Some(db) = db {
                live_writers(s, db).await.map_err(|mut refusal| {
                    if refusal.word == Some(Word::LiveWriter) {
                        refusal.text.push_str(MOVED);
                    }
                    refusal
                })?;
            }
        }
        let reply = match cursor.as_deref() {
            None => fenced_reply(s, lease, mode, &[meta_arg]).await?,
            Some(cur) => fenced_reply(s, lease, mode, &[meta_arg, cur]).await?,
        };
        match reply.split_once(' ') {
            Some(("SCAN", next)) => cursor = Some(next.as_bytes().to_vec()),
            _ => return decode_fenced(&reply),
        }
    }
    Err(refuse(Word::Limit, "SCAN exceeds the page limit"))
}

/// Every 1.5.5 key but the stubs and the lease: moved to `busbar155:` a page per fenced call
/// (`apply`), or only counted (the reappearance rule). The count, and the first key found.
async fn sweep<S: Server>(
    s: &mut S,
    lease: &str,
    apply: bool,
) -> Result<(u64, Option<Vec<u8>>), Refusal> {
    let (mut found, mut first) = (0, None);
    let mut scan = KeyScan::new();
    while let Some(keys) = scan.next(s, OLD).await? {
        let keys: Vec<Vec<u8>> = keys
            .into_iter()
            .filter(|k| k.as_slice() != LOCK && !STUBS.contains(&k.as_slice()))
            .collect();
        found += keys.len() as u64;
        if first.is_none() {
            first = keys.first().cloned();
        }
        if apply && !keys.is_empty() {
            for batch in keys.chunks(PAGE) {
                let names: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
                fenced(s, lease, b"M", &names).await?;
            }
        } else {
            // A page that moves nothing still renews the lease: a whole-keyspace walk outlasts 30 s.
            renew(s, lease).await?;
        }
    }
    Ok((found, first))
}

fn is_lower_hex(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// True only for keys an interrupted migration's IMPORT write could have created:
/// `busbar:v4:{<32 lower-hex>}:r:<import_ns>:<non-empty even lower-hex>` or
/// `busbar:v4:{<32 lower-hex>}:i:<import_ns>`.
fn is_import_v4_key(key: &[u8], import_ns_hex: &str) -> bool {
    let Some(rest) = key.strip_prefix(b"busbar:v4:{") else {
        return false;
    };
    let Some(brace) = rest.iter().position(|&b| b == b'}') else {
        return false;
    };
    let dataset = &rest[..brace];
    if dataset.len() != 32 || !is_lower_hex(dataset) {
        return false;
    }
    let after = &rest[brace + 1..];
    let ns = import_ns_hex.as_bytes();
    if let Some(rem) = after.strip_prefix(b":r:") {
        rem.strip_prefix(ns)
            .and_then(|r| r.strip_prefix(b":"))
            .is_some_and(|h| !h.is_empty() && h.len().is_multiple_of(2) && is_lower_hex(h))
    } else if let Some(rem) = after.strip_prefix(b":i:") {
        rem == ns
    } else {
        false
    }
}

/// The migrate arm's check that `busbar155:*` is empty (under the lease): only the poison and the move write it, and
/// they run after this arm's preflight, so any key there is no 1.5.5 data and is refused with nothing written.
async fn no_saved_copies<S: Server>(s: &mut S, lease: &str) -> Result<(), Refusal> {
    let mut scan = KeyScan::new();
    while let Some(keys) = scan.next(s, b"busbar155:*").await? {
        if scan.budget.pages.is_multiple_of(RENEW_PAGES) {
            renew(s, lease).await?;
        }
        if let Some(key) = keys.first() {
            return Err(refuse(
                Word::Unknown,
                format!(
                    "{} exists before this upgrade moved anything, which no busbar release writes; delete \
                     busbar155:* (or restore the backup) and start 1.6.0 again; nothing was written",
                    lossy(key)
                ),
            ));
        }
    }
    Ok(())
}

/// Scans `busbar:*` under the lease and refuses any key that is neither a 1.5.5 name (`OLD`, which the move
/// takes) nor an IMPORT key: a live 1.6 database whose metadata was deleted is never purged, and a name the
/// move leaves behind (`busbar:v…` outside v4) never blocks the open only after the marker is written.
async fn ensure_only_import_v4<S: Server>(
    s: &mut S,
    lease: &str,
    import_prefix: &str,
) -> Result<(), Refusal> {
    let import_ns = import_prefix
        .split_once("}:r:")
        .and_then(|(_, rest)| rest.strip_suffix(':'))
        .filter(|ns| !ns.is_empty() && ns.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| refuse(Word::Unknown, "invalid IMPORT prefix in migration plan"))?;
    let mut scan = KeyScan::new();
    while let Some(keys) = scan.next(s, b"busbar:*").await? {
        if scan.budget.pages.is_multiple_of(RENEW_PAGES) {
            renew(s, lease).await?;
        }
        for key in keys {
            if scan_name(OLD, &key) || is_import_v4_key(&key, import_ns) {
                continue;
            }
            let text = if key.starts_with(b"busbar:v4:") {
                format!(
                    "busbar:v4:* holds non-IMPORT key {} while busbar:v4:metadata is absent; \
                     refusing to purge live v4 data",
                    lossy(&key)
                )
            } else {
                format!(
                    "{} is neither a 1.5.5 key nor a busbar 1.6 key; delete it (or restore the \
                     backup) and start 1.6.0 again; nothing more was written",
                    lossy(&key)
                )
            };
            return Err(refuse(Word::Unknown, text));
        }
    }
    Ok(())
}

/// Deletes every key matching `pattern` through the fence, a SCAN page at a time: nothing is kept, so any number
/// of keys is removed (a key present for the whole walk is always returned by SCAN).
async fn purge<S: Server>(s: &mut S, lease: &str, pattern: &[u8]) -> Result<(), Refusal> {
    let mut scan = KeyScan::new();
    while let Some(keys) = scan.next(s, pattern).await? {
        if keys.is_empty() {
            renew(s, lease).await?;
        }
        for batch in keys.chunks(PAGE) {
            let names: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
            fenced(s, lease, b"D", &names).await?;
        }
    }
    Ok(())
}

/// One page of a cursor command (`SCAN`, `SSCAN key`): `head`, the cursor, then `tail`.
async fn page<S: Server>(
    s: &mut S,
    head: &[&[u8]],
    cursor: &[u8],
    tail: &[&[u8]],
) -> Result<(Vec<u8>, Vec<Vec<u8>>), Refusal> {
    let mut args: Vec<&[u8]> = head.to_vec();
    args.push(cursor);
    args.extend_from_slice(tail);
    let shape = || {
        refuse(
            Word::Store,
            format!("{} answered something other than a page", lossy(head[0])),
        )
    };
    let answer = match s.call(&args).await {
        Ok(answer) => answer,
        Err(fail) if fail.text.starts_with("WRONGTYPE") => {
            return Err(unread(head[head.len() - 1], "it is not a set"));
        }
        Err(fail) => {
            let what = if head[0] == b"SSCAN" { "SSCAN" } else { "SCAN" };
            return Err(command_err(what)(fail));
        }
    };
    let Value::Array(answer) = answer else {
        return Err(shape());
    };
    let mut answer = answer.into_iter();
    let (Some(Value::Data(next)), Some(Value::Array(items)), None) =
        (answer.next(), answer.next(), answer.next())
    else {
        return Err(shape());
    };
    let pattern = if head[0] == b"SCAN" {
        Some(
            tail.windows(2)
                .find(|pair| pair[0] == b"MATCH")
                .map(|pair| pair[1])
                .ok_or_else(shape)?,
        )
    } else {
        None
    };
    let mut keys = Vec::with_capacity(items.len());
    for item in items {
        let Value::Data(key) = item else {
            return Err(shape());
        };
        if pattern.is_some_and(|p| !scan_name(p, &key)) {
            return Err(shape());
        }
        keys.push(key);
    }
    Ok((next, keys))
}

/// The bytes a key of a `SCAN` over 1.5.5's live names is charged beyond its length: the conversion after the move
/// walks the same keys under `busbar155:`, so the preflight holds them at that length and passes only what it can.
fn saved_growth(head: &[&[u8]], tail: &[&[u8]]) -> usize {
    let live = head.first().copied() == Some(b"SCAN".as_slice())
        && tail
            .windows(2)
            .find(|pair| pair[0] == b"MATCH")
            .is_some_and(|pair| pair[1].starts_with(LIVE));
    if live {
        SAVED.len() - LIVE.len()
    } else {
        0
    }
}

/// Every item of a cursor command, each once. It runs under the lease and renews it every [`RENEW_PAGES`] pages:
/// a walk of a large keyspace outlasts the lease's 30 s.
async fn cursor_all<S: Server>(
    s: &mut S,
    lease: &str,
    head: &[&[u8]],
    tail: &[&[u8]],
    keepalive: &mut LeaseKeepalive,
) -> Result<BTreeSet<Vec<u8>>, Refusal> {
    let mut out = BTreeSet::new();
    let mut cursor = b"0".to_vec();
    let mut budget = CursorBudget::new();
    let grow = saved_growth(head, tail);
    loop {
        budget.page()?;
        if budget.pages.is_multiple_of(RENEW_PAGES) {
            renew(s, lease).await?;
        }
        keepalive.tick(s, lease).await?;
        let (next, keys) = page(s, head, &cursor, tail).await?;
        for key in keys {
            if out.contains(&key) {
                continue;
            }
            if out.len() == budget.max_keys {
                budget.retain(out.len() + 1)?;
            }
            budget.hold(key.len() + grow)?;
            out.insert(key);
        }
        if next == b"0" {
            return Ok(out);
        }
        cursor = next;
    }
}

/// Every key matching `pattern`, each once (under the lease, as [`cursor_all`]).
async fn scan_all<S: Server>(
    s: &mut S,
    lease: &str,
    pattern: &[u8],
    keepalive: &mut LeaseKeepalive,
) -> Result<BTreeSet<Vec<u8>>, Refusal> {
    cursor_all(
        s,
        lease,
        &[b"SCAN".as_slice()],
        &[
            b"MATCH".as_slice(),
            pattern,
            b"COUNT".as_slice(),
            SCAN_COUNT,
        ],
        keepalive,
    )
    .await
}

/// `ZRANGE set start start+PAGE-1`, under the lease: every page after the first renews it, and a set that answers
/// more than [`SCAN_LIMIT`] full pages is refused (a server that never answers a short page cannot hold the open).
async fn zpage<S: Server>(
    s: &mut S,
    lease: &str,
    set: &[u8],
    start: usize,
) -> Result<Vec<Vec<u8>>, Refusal> {
    if start > 0 {
        if start / PAGE >= SCAN_LIMIT {
            return Err(refuse(Word::Limit, "ZRANGE exceeds the page limit"));
        }
        renew(s, lease).await?;
    }
    let (from, to) = (start.to_string(), (start + PAGE - 1).to_string());
    let range: [&[u8]; 4] = [b"ZRANGE", set, from.as_bytes(), to.as_bytes()];
    let members = match s.call(&range).await {
        Ok(Value::Array(members)) => members,
        Err(fail) if !fail.text.starts_with("WRONGTYPE") => {
            return Err(command_err("ZRANGE")(fail))
        }
        Ok(_) | Err(_) => return Err(unread(set, "it is not a sorted set")),
    };
    members
        .into_iter()
        .map(|m| match m {
            Value::Data(m) => Ok(m),
            _ => Err(unread(set, "a member is not a string")),
        })
        .collect()
}

const BATCH_HASH_COUNT: usize = 1024;

/// Fetch one nonempty prefix. Callers consume and drop its decoded fields before the next exchange.
async fn batch_hash_items<S: Server, T>(
    s: &mut S,
    script: &[u8],
    cmd: &str,
    keys: &[&[u8]],
    lease: &str,
    keepalive: &mut LeaseKeepalive,
    decode: impl Fn(&[u8], Vec<Value>) -> Result<T, Refusal>,
) -> Result<Vec<T>, Refusal> {
    let budget = s.reply_budget().clamp(1, BATCH_BYTES).to_string();
    let rest = &keys[..keys.len().min(BATCH_HASH_COUNT)];
    let mut out = Vec::with_capacity(rest.len());
    keepalive.tick(s, lease).await?;
    let mut args: Vec<&[u8]> = Vec::with_capacity(4 + rest.len());
    args.push(b"EVAL");
    args.push(script);
    args.push(b"0");
    args.push(budget.as_bytes());
    args.extend_from_slice(rest);
    let answer = s.call(&args).await.map_err(command_err(cmd))?;
    let Value::Array(mut parts) = answer else {
        return Err(refuse(
            Word::Store,
            format!("{cmd} batch answered {}", answer.shape()),
        ));
    };
    if parts.len() != 2 {
        return Err(refuse(
            Word::Store,
            format!(
                "{cmd} batch answered unexpected tuple length {}",
                parts.len()
            ),
        ));
    }
    let Value::Array(entries) = std::mem::replace(&mut parts[0], Value::Nil) else {
        return Err(refuse(
            Word::Store,
            format!("{cmd} batch entries is not an array"),
        ));
    };
    let split = match parts[1] {
        Value::Int(0) => false,
        Value::Int(1) => true,
        _ => {
            return Err(refuse(
                Word::Store,
                format!("{cmd} batch split flag is not 0 or 1"),
            ));
        }
    };
    if entries.len() > rest.len() || (!split && entries.len() != rest.len()) {
        return Err(refuse(
            Word::Store,
            format!(
                "{cmd} batch answered {} for {} keys (split={split})",
                entries.len(),
                rest.len()
            ),
        ));
    }
    if entries.is_empty() && split {
        return Err(refuse(
            Word::Limit,
            format!("{cmd} reply exceeds the reply budget"),
        ));
    }
    for (key, entry) in rest.iter().zip(entries) {
        let Value::Array(mut pair) = entry else {
            return Err(refuse(
                Word::Store,
                format!("{cmd} batch item is not an array"),
            ));
        };
        if pair.len() != 2 {
            return Err(refuse(
                Word::Store,
                format!("{cmd} batch item has wrong length"),
            ));
        }
        if !matches!(pair[0], Value::Int(1)) {
            return Err(unread(key, "it is not a hash"));
        }
        let Value::Array(items) = std::mem::replace(&mut pair[1], Value::Nil) else {
            return Err(unread(key, "it is not a hash"));
        };
        out.push(decode(key, items)?);
    }
    Ok(out)
}

/// Batch `TYPE` check for `metering`, returning the Valkey type string for each key.
async fn batch_types<S: Server>(
    s: &mut S,
    keys: &[&Vec<u8>],
    lease: &str,
    keepalive: &mut LeaseKeepalive,
) -> Result<Vec<String>, Refusal> {
    let mut out = Vec::with_capacity(keys.len());
    for chunk in keys.chunks(PAGE) {
        keepalive.tick(s, lease).await?;
        let mut args: Vec<&[u8]> = Vec::with_capacity(3 + chunk.len());
        args.push(b"EVAL");
        args.push(BATCH_TYPES);
        args.push(b"0");
        args.extend(chunk.iter().map(|k| k.as_slice()));
        let vals = match s.call(&args).await {
            Ok(Value::Array(items)) if items.len() == chunk.len() => items,
            Ok(Value::Array(items)) => {
                return Err(refuse(
                    Word::Store,
                    format!(
                        "TYPE batch answered {} for {} keys",
                        items.len(),
                        chunk.len()
                    ),
                ));
            }
            Ok(other) => {
                return Err(refuse(
                    Word::Store,
                    format!("TYPE batch answered {}", other.shape()),
                ));
            }
            Err(fail) => return Err(command_err("TYPE")(fail)),
        };
        for (key, val) in chunk.iter().zip(vals) {
            match val {
                Value::Status(kind) => out.push(kind),
                Value::Data(bytes) => out.push(
                    String::from_utf8(bytes).map_err(|_| unread(key, "TYPE returned non-UTF-8"))?,
                ),
                other => {
                    return Err(refuse(
                        Word::Store,
                        format!("TYPE answered {}", other.shape()),
                    ));
                }
            }
        }
    }
    Ok(out)
}

/// Batch `HGETALL` of raw hash pairs, bounded inside Lua by `s.reply_budget()`.
async fn batch_hgetall_raw<S: Server>(
    s: &mut S,
    keys: &[&[u8]],
    lease: &str,
    keepalive: &mut LeaseKeepalive,
) -> Result<Vec<Vec<(String, Vec<u8>)>>, Refusal> {
    batch_hash_items(
        s,
        BATCH_HASHES,
        "HGETALL",
        keys,
        lease,
        keepalive,
        |key, items| {
            let mut fields = Vec::with_capacity(items.len() / 2);
            let mut iter = items.into_iter();
            while let Some(field) = iter.next() {
                let (Value::Data(field), Some(Value::Data(value))) = (field, iter.next()) else {
                    return Err(unread(key, "a field is not a string"));
                };
                let field =
                    String::from_utf8(field).map_err(|_| unread(key, "a field is not text"))?;
                fields.push((field, value));
            }
            Ok(fields)
        },
    )
    .await
}

/// Batch `HKEYS` of hash field names, bounded inside Lua by `s.reply_budget()`.
async fn batch_hkeys_raw<S: Server>(
    s: &mut S,
    keys: &[&[u8]],
    lease: &str,
    keepalive: &mut LeaseKeepalive,
) -> Result<Vec<Vec<Vec<u8>>>, Refusal> {
    batch_hash_items(
        s,
        BATCH_HKEYS,
        "HKEYS",
        keys,
        lease,
        keepalive,
        |key, items| {
            let mut fields = Vec::with_capacity(items.len());
            for item in items {
                let Value::Data(field) = item else {
                    return Err(unread(key, "a field is not a string"));
                };
                fields.push(field);
            }
            Ok(fields)
        },
    )
    .await
}

/// Validate a nonnegative cardinality; EXISTS cannot exceed its supplied key count.
fn count_value(args: &[&[u8]], value: Value) -> Result<u64, Refusal> {
    let command = args.first().copied().unwrap_or(b"count");
    let invalid = || {
        refuse(
            Word::Store,
            format!("{} answered an invalid cardinality", lossy(command)),
        )
    };
    match value {
        Value::Int(n) => {
            let n = u64::try_from(n).map_err(|_| invalid())?;
            if command == b"EXISTS" && n > args.len().saturating_sub(1) as u64 {
                return Err(invalid());
            }
            Ok(n)
        }
        other => Err(refuse(
            Word::Store,
            format!("{} answered {}", lossy(command), other.shape()),
        )),
    }
}

/// A count reply (`ZCARD`, `SCARD`, `EXISTS`).
async fn count<S: Server>(s: &mut S, args: &[&[u8]]) -> Result<u64, Refusal> {
    count_value(args, s.call(args).await.map_err(command_err("count"))?)
}

fn text<'k>(bytes: &'k [u8], key: &[u8]) -> Result<&'k str, Refusal> {
    std::str::from_utf8(bytes).map_err(|_| unread(key, "a name is not text"))
}

/// A 1.5.5 credential pointer `<key_id>:<kind>:<slot>` (v1.0.7 `parse_slot_pointer`).
fn pointer(member: &[u8]) -> Option<()> {
    let (rest, slot) = std::str::from_utf8(member).ok()?.rsplit_once(':')?;
    rest.rsplit_once(':')?;
    slot.parse::<u8>().ok().map(drop)
}

/// THE CONVERTER: every R0 row of the keyspace under `root`, as 1.5.5's own reads return it.
async fn convert<S: Server>(
    s: &mut S,
    root: &[u8],
    sink: &mut Sink<'_>,
    t: &mut Tally,
) -> Result<(), Refusal> {
    keys(s, root, sink, t).await?;
    credentials(s, root, sink, t).await?;
    let at = [root, b"revision".as_slice()].concat();
    if let Some(v) = get(s, &at).await? {
        let n = text(&v, &at)?
            .parse::<i64>()
            .map_err(|_| unread(&at, "it is not an integer"))?;
        emit(s, sink, t, table::REVISION, &[], &[Cell::Int(n.max(0))], 1).await?;
    }
    let set = [root, b"denylist".as_slice()].concat();
    let subs = cursor_all(
        s,
        sink.lease,
        &[b"SSCAN".as_slice(), set.as_slice()],
        &[b"COUNT".as_slice(), SCAN_COUNT],
        &mut LeaseKeepalive::new(),
    )
    .await?;
    let subs: Vec<&Vec<u8>> = subs.iter().collect();
    for page in subs.chunks(PAGE) {
        let names: Vec<Vec<u8>> = page
            .iter()
            .map(|sub| [root, b"denylist:".as_slice(), sub.as_slice()].concat())
            .collect();
        let mut reasons = GetRows::new(&names);
        while let Some((at, reason)) = reasons.next(s, sink.lease).await? {
            let sub = &at[set.len() + 1..];
            let reason = reason.as_ref().map_or(&[][..], |r| r.as_slice());
            let (sub, reason) = (text(sub, &set)?, text(reason, at)?);
            let row = [Cell::Text(sub), Cell::Text(reason), Cell::Int(0)];
            emit(s, sink, t, table::DENY, &[Cell::Text(sub)], &row, 1).await?;
        }
    }
    usage(s, root, sink, t).await?;
    metering(s, root, sink, t).await?;
    let set = [root, b"audit".as_slice()].concat();
    let mut start = 0;
    loop {
        let members = zpage(s, sink.lease, &set, start).await?;
        for member in &members {
            let a: OldAudit = parse(member, &set)?;
            let [seq, ts] = legacy_numbers(&set, [("seq", Some(a.seq)), ("ts", Some(a.ts))])?;
            let row = [
                seq,
                ts,
                Cell::Text(&a.action),
                Cell::Text(&a.resource),
                Cell::Text(&a.outcome),
                Cell::Text(&a.principal),
                Cell::Text(&a.prev_hash),
                Cell::Text(&a.hash),
            ];
            emit(s, sink, t, table::AUDIT, &[seq], &row, 1).await?;
        }
        if members.len() < PAGE {
            break;
        }
        start += PAGE;
    }
    sink.flush(s).await
}

/// One converted row into the sink, counted.
async fn emit<S: Server>(
    s: &mut S,
    sink: &mut Sink<'_>,
    t: &mut Tally,
    tag: u8,
    key: &[Cell<'_>],
    value: &[Cell<'_>],
    fold: u64,
) -> Result<(), Refusal> {
    t.emitted[usize::from(tag)] += 1;
    t.fold[usize::from(tag)] += fold;
    sink.row(s, cells::key(tag, key), cells::value(value)).await
}

/// One legacy table's head (DESIGN-REFINE R2), written before its rows: key = the tag and the TEXT table id; value
/// = the table id, the role, the key-cell count, then the reference name of every cell of its rows.
async fn head<S: Server>(
    s: &mut S,
    sink: &mut Sink<'_>,
    t: &mut Tally,
    legacy: &Legacy,
) -> Result<(), Refusal> {
    let mut value = vec![
        Cell::Text(legacy.name),
        Cell::Int(i64::from(legacy.role)),
        Cell::Int(i64::try_from(legacy.pk_cells).unwrap_or(i64::MAX)),
    ];
    value.extend(legacy.names.iter().map(|name| Cell::Text(name)));
    t.heads += 1;
    let key = cells::key(table::HEAD, &[Cell::Text(legacy.name)]);
    sink.row(s, key, cells::value(&value)).await
}

/// One legacy row of `legacy` (`R0_ROW`): key = the tag, the table id and the row's leading key cells; value = the
/// table id, then the row's cells, one per reference name, as the 1.5.5 keyspace holds them.
async fn legacy_row<S: Server>(
    s: &mut S,
    sink: &mut Sink<'_>,
    t: &mut Tally,
    legacy: &Legacy,
    row: &[Cell<'_>],
) -> Result<(), Refusal> {
    let mut key = vec![Cell::Text(legacy.name)];
    key.extend_from_slice(&row[..legacy.pk_cells]);
    let mut value = vec![Cell::Text(legacy.name)];
    value.extend_from_slice(row);
    emit(s, sink, t, table::ROW, &key, &value, 1).await
}

fn parse<'j, T: serde::Deserialize<'j>>(json: &'j [u8], key: &[u8]) -> Result<T, Refusal> {
    serde_json::from_slice(json).map_err(|_| unread(key, "its JSON does not read"))
}

/// v1.0.7's `VirtualKey` JSON (1.5.5 `crates/api/src/store.rs`).
#[derive(serde::Deserialize)]
struct OldKey {
    id: String,
    generation_hash: String,
    name: String,
    #[serde(default)]
    allowed_pools: Option<Vec<String>>,
    enabled: bool,
    created_at: u64,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    deleted_at: Option<u64>,
    #[serde(default)]
    revision: u64,
}

/// v1.0.7's `CredentialSecret` JSON. Never printed: `secret` is the credential.
#[derive(serde::Deserialize)]
struct OldCredential<'a> {
    meta: OldMeta,
    #[serde(borrow)]
    secret: &'a serde_json::value::RawValue,
}

#[derive(serde::Deserialize)]
struct OldMeta {
    id: String,
    key_id: String,
    kind: String,
    slot: u8,
    public_id: String,
    secret_form: String,
    created_at: u64,
    updated_at: u64,
    expires_at: Option<u64>,
    revoked_at: Option<u64>,
    revoke_reason: Option<String>,
    revision: u64,
}

/// v1.0.7's `AuditRecord` JSON.
#[derive(serde::Deserialize)]
struct OldAudit {
    seq: u64,
    ts: u64,
    action: String,
    resource: String,
    outcome: String,
    principal: String,
    prev_hash: String,
    hash: String,
}

/// The `keys` legacy rows through `keys:byrev`: each key's JSON as the [`KEYS`] cells, values as stored.
async fn keys<S: Server>(
    s: &mut S,
    root: &[u8],
    sink: &mut Sink<'_>,
    t: &mut Tally,
) -> Result<(), Refusal> {
    head(s, sink, t, &KEYS).await?;
    let set = [root, b"keys:byrev".as_slice()].concat();
    let mut start = 0;
    loop {
        let members = zpage(s, sink.lease, &set, start).await?;
        let names: Vec<Vec<u8>> = members
            .iter()
            .map(|id| [root, b"key:".as_slice(), id.as_slice()].concat())
            .collect();
        let mut values = GetRows::new(&names);
        while let Some((at, json)) = values.next(s, sink.lease).await? {
            let Some(json) = json else {
                t.ignored += 1;
                continue;
            };
            let k: OldKey = parse(&json, at)?;
            let [created_at, expires_at, deleted_at, revision] = legacy_numbers(
                at,
                [
                    ("created_at", Some(k.created_at)),
                    ("expires_at", k.expires_at),
                    ("deleted_at", k.deleted_at),
                    ("revision", Some(k.revision)),
                ],
            )?;
            let encode = |e: String| unread(at, &format!("a field does not re-encode ({e})"));
            let pools = k
                .allowed_pools
                .as_ref()
                .map(|p| serde_json::to_string(p).map_err(|e| encode(e.to_string())))
                .transpose()?;
            let labels = serde_json::to_string(&k.labels).map_err(|e| encode(e.to_string()))?;
            let row = [
                Cell::Text(&k.id),
                Cell::Text(&k.name),
                opt_text(k.group.as_deref()),
                opt_text(pools.as_deref()),
                Cell::Text(&labels),
                Cell::Int(i64::from(k.enabled)),
                Cell::Text(&k.generation_hash),
                created_at,
                expires_at,
                deleted_at,
                revision,
            ];
            legacy_row(s, sink, t, &KEYS, &row).await?;
        }
        if members.len() < PAGE {
            return Ok(());
        }
        start += PAGE;
    }
}

/// CREDENTIAL rows through `creds:byrev`: members that parse as a pointer and whose row exists
/// (v1.0.7 `list_credentials_since`); the rest are dangling and ignored.
async fn credentials<S: Server>(
    s: &mut S,
    root: &[u8],
    sink: &mut Sink<'_>,
    t: &mut Tally,
) -> Result<(), Refusal> {
    let set = [root, b"creds:byrev".as_slice()].concat();
    let mut start = 0;
    loop {
        let members = zpage(s, sink.lease, &set, start).await?;
        // Only a member that is a pointer is read, a page of them per batched read.
        let rows: Vec<Vec<u8>> = members
            .iter()
            .filter(|m| pointer(m).is_some())
            .map(|m| [root, b"cred:".as_slice(), m.as_slice()].concat())
            .collect();
        t.ignored += (members.len() - rows.len()) as u64;
        let mut values = GetRows::new(&rows);
        while let Some((at, json)) = values.next(s, sink.lease).await? {
            let Some(json) = json else {
                t.ignored += 1;
                continue;
            };
            let (m, decoded) = {
                let c: OldCredential<'_> = parse(&json, at)?;
                let decoded = crate::settings::checked_secret_string(c.secret.get())
                    .ok_or_else(|| unread(at, "its JSON does not read"))?;
                (c.meta, decoded)
            };
            let [created_at, updated_at, expires_at, revoked_at, revision] = legacy_numbers(
                at,
                [
                    ("meta.created_at", Some(m.created_at)),
                    ("meta.updated_at", Some(m.updated_at)),
                    ("meta.expires_at", m.expires_at),
                    ("meta.revoked_at", m.revoked_at),
                    ("meta.revision", Some(m.revision)),
                ],
            )?;
            // serde's variant names, exact (§0, r36); the R0 cell takes 1.6's lowercase words.
            let form = match m.secret_form.as_str() {
                "None" => "none",
                "Recoverable" => "recoverable",
                "Digest" => "digest",
                _ => "",
            };
            if form.is_empty() {
                return Err(unread(
                    at,
                    "its secret_form is not None, Recoverable or Digest",
                ));
            }
            t.recoverable += u64::from(form == "recoverable");
            let secret =
                std::str::from_utf8(&decoded).map_err(|_| unread(at, "its secret is not text"))?;
            let row = [
                Cell::Text(&m.id),
                Cell::Text(&m.key_id),
                Cell::Text(&m.kind),
                Cell::Int(i64::from(m.slot)),
                Cell::Text(&m.public_id),
                if form == "none" {
                    Cell::Null
                } else {
                    Cell::Text(secret)
                },
                Cell::Text(form),
                created_at,
                updated_at,
                expires_at,
                revoked_at,
                opt_text(m.revoke_reason.as_deref()),
                revision,
            ];
            emit(s, sink, t, table::CREDENTIAL, &[Cell::Text(&m.id)], &row, 1).await?;
        }
        if members.len() < PAGE {
            return Ok(());
        }
        start += PAGE;
    }
}

/// The `usage_windows` legacy rows: per `usage:<bucket>:<window>` hash, its head row (the empty model) when the
/// hash holds `requests` or `billable_requests`, then one row per model of its `m:<model>:<tier>` fields. Every
/// value is copied as stored (a negative one stays negative; it must be an integer, as 1.5.5's read requires); a
/// count the hash does not hold is 0, as 1.5.5's read and sqlite's `DEFAULT 0` have it. A hash with no request
/// field has no head row: finding it headless is core's. A field of no 1.5.5 column (a tier other than the four,
/// any other name) is one 1.5.5 never wrote nor read: counted as ignored.
async fn usage<S: Server>(
    s: &mut S,
    root: &[u8],
    sink: &mut Sink<'_>,
    t: &mut Tally,
) -> Result<(), Refusal> {
    head(s, sink, t, &USAGE).await?;
    let base = [root, b"usage:".as_slice()].concat();
    let mut keepalive = LeaseKeepalive::new();
    let pattern = [base.as_slice(), b"*".as_slice()].concat();
    let names = scan_all(s, sink.lease, &pattern, &mut keepalive).await?;
    let name_refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    let mut remaining = name_refs.as_slice();
    while !remaining.is_empty() {
        let all_fields = batch_hgetall_raw(s, remaining, sink.lease, &mut keepalive).await?;
        let (chunk, rest) = remaining.split_at(all_fields.len());
        remaining = rest;
        for (name, fields) in chunk.iter().zip(all_fields) {
            let (bucket, window) = text(&name[base.len()..], name)?
                .rsplit_once(':')
                .and_then(|(b, w)| Some((b, i64::try_from(w.parse::<u64>().ok()?).ok()?)))
                .ok_or_else(|| unread(name, "it is not usage:<bucket>:<window>"))?;
            let mut requests: Option<Vec<Cell<'_>>> = None;
            let mut models = BTreeMap::<&str, Vec<Cell<'_>>>::new();
            for (field, value) in &fields {
                // Only a counter 1.5.5 reads must be an integer: an ignored field is never parsed.
                let v = || {
                    std::str::from_utf8(value)
                        .ok()
                        .and_then(|v| v.parse::<i64>().ok())
                        .map(Cell::Int)
                        .ok_or_else(|| unread(name, "a value is not an integer"))
                };
                // An empty model would share the head row's key: `m::<tier>` is a field 1.5.5 never wrote.
                let model = field
                    .strip_prefix("m:")
                    .and_then(|r| r.rsplit_once(':'))
                    .filter(|(m, _)| !m.is_empty());
                match (field.as_str(), model) {
                    ("requests", _) => {
                        let v = v()?;
                        requests.get_or_insert_with(|| usage_row(window, bucket, ""))
                            [USAGE_REQUESTS] = v;
                    }
                    ("billable_requests", _) => {
                        let v = v()?;
                        requests.get_or_insert_with(|| usage_row(window, bucket, ""))
                            [USAGE_BILLABLE_REQUESTS] = v;
                    }
                    (_, Some((model, tier))) => {
                        let row = models
                            .entry(model)
                            .or_insert_with(|| usage_row(window, bucket, model));
                        match USAGE_TIERS.iter().find(|(named, _)| *named == tier) {
                            Some((_, at)) => row[*at] = v()?,
                            None => t.ignored += 1,
                        }
                    }
                    _ => t.ignored += 1,
                }
            }
            for row in requests.iter().chain(models.values()) {
                legacy_row(s, sink, t, &USAGE, row).await?;
            }
        }
    }
    Ok(())
}

/// A `usage_windows` row of `model` (the empty model: the head row) whose counts the hash has not given yet: 0.
fn usage_row<'a>(window: i64, bucket: &'a str, model: &'a str) -> Vec<Cell<'a>> {
    let mut row = vec![Cell::Int(window), Cell::Text(bucket), Cell::Text(model)];
    row.resize(USAGE.names.len(), Cell::Int(0));
    row
}

/// Read a nonempty prefix of buckets. Keep members sorted and deduplicated per bucket so
/// the conversion digest is independent of SSCAN order, reply splits and cursor boundaries.
async fn metering_sets<S: Server>(
    s: &mut S,
    lease: &str,
    sets: &[&Vec<u8>],
    keepalive: &mut LeaseKeepalive,
) -> Result<Vec<BTreeSet<Vec<u8>>>, Refusal> {
    if sets.len() > 1 {
        let chunk = &sets[..sets.len().min(BATCH_HASH_COUNT)];
        let budget = s.reply_budget().clamp(1, BATCH_BYTES).to_string();
        let mut args = vec![b"EVAL".as_slice(), BATCH_SETS, b"0", budget.as_bytes()];
        args.extend(chunk.iter().map(|k| k.as_slice()));
        keepalive.tick(s, lease).await?;
        let malformed = || refuse(Word::Store, "invalid metering SSCAN batch");
        let Value::Array(groups) = s.call(&args).await.map_err(command_err("SSCAN"))? else {
            return Err(malformed());
        };
        if groups.len() > chunk.len() {
            return Err(malformed());
        }
        if !groups.is_empty() {
            let mut out = Vec::with_capacity(groups.len());
            for group in groups {
                let Value::Array(items) = group else {
                    return Err(malformed());
                };
                let mut members = BTreeSet::new();
                for item in items {
                    let Value::Data(member) = item else {
                        return Err(malformed());
                    };
                    members.insert(member);
                }
                out.push(members);
            }
            return Ok(out);
        }
    }
    let members = cursor_all(
        s,
        lease,
        &[b"SSCAN", sets[0].as_slice()],
        &[b"COUNT", SCAN_COUNT],
        keepalive,
    )
    .await?;
    Ok(vec![members])
}

/// The `usage_metering` legacy rows: each member of a `metering:<bucket>` set whose hash is non-empty, as v1.0.7
/// `list_metering` finds it, its fields under their own names (the reference names), values as stored: a counter
/// must be an integer and a negative one stays negative; a field the hash does not hold is `''` or 0, as 1.5.5's
/// read and sqlite's defaults have it. Dangling members, row hashes in no set and fields of no 1.5.5 column are
/// ignored (1.5.5 never returns them).
async fn metering<S: Server>(
    s: &mut S,
    root: &[u8],
    sink: &mut Sink<'_>,
    t: &mut Tally,
) -> Result<(), Refusal> {
    head(s, sink, t, &METERING).await?;
    let base = [root, b"metering:".as_slice()].concat();
    let mut keepalive = LeaseKeepalive::new();
    let pattern = [base.as_slice(), b"*".as_slice()].concat();
    let names = scan_all(s, sink.lease, &pattern, &mut keepalive).await?;
    // Classify metering bucket sets vs row hashes by actual Valkey TYPE so bucket names
    // containing ':' are never misclassified as row hashes and silently skipped.
    let name_refs: Vec<&Vec<u8>> = names.iter().collect();
    let types = batch_types(s, &name_refs, sink.lease, &mut keepalive).await?;
    let mut sets: Vec<&Vec<u8>> = Vec::new();
    let mut rows: Vec<&Vec<u8>> = Vec::new();
    for (name, kind) in name_refs.into_iter().zip(types) {
        if kind == "set" {
            sets.push(name);
        } else {
            rows.push(name);
        }
    }
    let mut unread_rows: BTreeSet<&[u8]> = rows.into_iter().map(Vec::as_slice).collect();
    let mut remaining = sets.as_slice();
    while !remaining.is_empty() {
        let groups = metering_sets(s, sink.lease, remaining, &mut keepalive).await?;
        let (batch, rest) = remaining.split_at(groups.len());
        remaining = rest;
        let mut row_keys = Vec::new();
        for (set, members) in batch.iter().zip(groups) {
            let bucket = text(&set[base.len()..], set)?;
            for member in members {
                let Some(rest) = member.strip_prefix(LIVE) else {
                    t.ignored += 1;
                    continue;
                };
                let at = [root, rest].concat();
                unread_rows.remove(at.as_slice());
                row_keys.push((bucket, at));
            }
        }
        let mut pending = row_keys.as_slice();
        while !pending.is_empty() {
            let keys: Vec<_> = pending
                .iter()
                .take(BATCH_HASH_COUNT)
                .map(|(_, key)| key.as_slice())
                .collect();
            let raw_rows = batch_hgetall_raw(s, &keys, sink.lease, &mut keepalive).await?;
            let (processed, rest) = pending.split_at(raw_rows.len());
            pending = rest;
            for ((bucket, at), raw_fields) in processed.iter().zip(&raw_rows) {
                if raw_fields.is_empty() {
                    t.ignored += 1;
                    continue;
                }
                let mut row = vec![Cell::Text(bucket)];
                row.resize(METERING_TEXT, Cell::Text(""));
                row.resize(METERING.names.len(), Cell::Int(0));
                for (field, raw_val) in raw_fields {
                    match METERING
                        .names
                        .iter()
                        .position(|name| *name == field.as_str())
                    {
                        // The bucket is the set's; a hash field of that name, or of no column, is not read.
                        Some(0) | None => t.ignored += 1,
                        Some(i) => {
                            let value = std::str::from_utf8(raw_val)
                                .map_err(|_| unread(at, "a field is not text"))?;
                            if i < METERING_TEXT {
                                row[i] = Cell::Text(value);
                            } else {
                                let v = value
                                    .parse::<i64>()
                                    .map_err(|_| unread(at, "a counter is not an integer"))?;
                                row[i] = Cell::Int(v);
                            }
                        }
                    }
                }
                legacy_row(s, sink, t, &METERING, &row).await?;
            }
        }
    }
    t.ignored += unread_rows.len() as u64;
    Ok(())
}

/// Count saved rows independently of conversion (§A4). Share one renewal clock across
/// tables, cursor pages and count batches, including walks of many small metering sets.
async fn source_rows<S: Server>(s: &mut S, lease: &str) -> Result<[u64; TAGS], Refusal> {
    // The legacy tables (keys, usage, metering) are counted together under R0_ROW, as they are written.
    let row = usize::from(table::ROW);
    let mut n = [0_u64; TAGS];
    let mut keepalive = LeaseKeepalive::new();
    let mut start = 0;
    loop {
        keepalive.tick(s, lease).await?;
        let members = zpage(s, lease, b"busbar155:keys:byrev", start).await?;
        let rows: Vec<Vec<u8>> = members
            .iter()
            .map(|id| [SAVED, b"key:".as_slice(), id.as_slice()].concat())
            .collect();
        if !rows.is_empty() {
            let mut exists: Vec<&[u8]> = vec![b"EXISTS".as_slice()];
            exists.extend(rows.iter().map(Vec::as_slice));
            n[row] += keepalive.count(s, lease, &exists).await?;
        }
        if members.len() < PAGE {
            break;
        }
        start += PAGE;
    }
    let mut start = 0;
    loop {
        keepalive.tick(s, lease).await?;
        let members = zpage(s, lease, b"busbar155:creds:byrev", start).await?;
        let rows: Vec<Vec<u8>> = members
            .iter()
            .filter(|m| pointer(m).is_some())
            .map(|m| [SAVED, b"cred:".as_slice(), m.as_slice()].concat())
            .collect();
        if !rows.is_empty() {
            let mut exists: Vec<&[u8]> = vec![b"EXISTS".as_slice()];
            exists.extend(rows.iter().map(Vec::as_slice));
            n[usize::from(table::CREDENTIAL)] += keepalive.count(s, lease, &exists).await?;
        }
        if members.len() < PAGE {
            break;
        }
        start += PAGE;
    }
    n[usize::from(table::REVISION)] = keepalive
        .count(s, lease, &[b"EXISTS", b"busbar155:revision"])
        .await?;
    n[usize::from(table::DENY)] = keepalive
        .count(s, lease, &[b"SCARD", b"busbar155:denylist"])
        .await?;
    let usage_names = scan_all(s, lease, b"busbar155:usage:*", &mut keepalive).await?;
    let usage_refs: Vec<&[u8]> = usage_names.iter().map(Vec::as_slice).collect();
    let mut remaining = usage_refs.as_slice();
    while !remaining.is_empty() {
        if remaining.len() < usage_refs.len() {
            renew(s, lease).await?;
        }
        let field_lists = batch_hkeys_raw(s, remaining, lease, &mut keepalive).await?;
        remaining = &remaining[field_lists.len()..];
        for fields in field_lists {
            let mut head = 0;
            let mut models = BTreeSet::new();
            for field in &fields {
                if field.as_slice() == b"requests" || field.as_slice() == b"billable_requests" {
                    head = 1;
                } else if let Some(rest) = field.strip_prefix(b"m:") {
                    if let Some(at) = rest.iter().rposition(|b| *b == b':').filter(|at| *at > 0) {
                        models.insert(&rest[..at]);
                    }
                }
            }
            n[row] += head + models.len() as u64;
        }
    }
    let names = scan_all(s, lease, b"busbar155:metering:*", &mut keepalive).await?;
    let name_refs: Vec<_> = names.iter().collect();
    let types = batch_types(s, &name_refs, lease, &mut keepalive).await?;
    let sets: Vec<_> = name_refs
        .into_iter()
        .zip(types)
        .filter_map(|(name, kind)| (kind == "set").then_some(name))
        .collect();
    let mut remaining = sets.as_slice();
    while !remaining.is_empty() {
        let groups = metering_sets(s, lease, remaining, &mut keepalive).await?;
        remaining = &remaining[groups.len()..];
        // EXISTS counts repeated references across buckets, but each member only once per set.
        let mut keys = groups
            .into_iter()
            .flatten()
            .filter_map(|m| Some([SAVED, m.strip_prefix(LIVE)?].concat()));
        loop {
            let batch: Vec<_> = keys.by_ref().take(PAGE).collect();
            if batch.is_empty() {
                break;
            }
            let mut exists: Vec<&[u8]> = vec![b"EXISTS"];
            exists.extend(batch.iter().map(Vec::as_slice));
            n[row] += keepalive.count(s, lease, &exists).await?;
        }
    }
    n[usize::from(table::AUDIT)] = keepalive
        .count(s, lease, &[b"ZCARD", b"busbar155:audit"])
        .await?;
    Ok(n)
}

/// The arm, from the markers alone: nothing is written and no lock is taken.
///
/// # Errors
/// NEWER, UNSUPPORTED (text E, a pre-release format), UNKNOWN, or STORE (the server failed).
pub(crate) async fn detect<S: Server>(s: &mut S) -> Result<Arm, Refusal> {
    detect_in(s, None).await
}

/// [`detect`], run under `lease` when one is held: its keyspace walk then renews it, as every walk under it does.
async fn detect_in<S: Server>(s: &mut S, lease: Option<&str>) -> Result<Arm, Refusal> {
    if let Some(marker) = get(s, META).await? {
        return verdict(&marker);
    }
    let refusal = match get(s, SCHEMA).await? {
        Some(value) if value == SENTINEL => match get(s, SAVED_SCHEMA)
            .await?
            .as_deref()
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|v| v.parse::<i64>().ok())
        {
            Some(6) => return Ok(Arm::Redo),
            _ => refuse(
                Word::Unknown,
                "busbar:schema is the 1.6 sentinel, but busbar:v4:metadata is absent and \
                 busbar155:schema is not 1.5.5's 6; nothing was written",
            ),
        },
        Some(value) => match std::str::from_utf8(&value)
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
        {
            Some(6) => return Ok(Arm::Migrate),
            Some(n) if n < 6 => text_e(&n.to_string()),
            _ => refuse(
                Word::Unknown,
                format!(
                    "busbar:schema is {:?}, which no busbar release wrote (1.5.5 writes 6); \
                     nothing was written",
                    lossy(&value)
                ),
            ),
        },
        None => match first_key(s, lease).await? {
            None => return Ok(Arm::Fresh),
            Some(_) => text_e("absent"),
        },
    };
    // A peer may have published the marker (finishing a fresh open or an upgrade) between the first read and the
    // legacy reads, so those mixed observations refuse nothing on their own: the marker read again decides.
    match get(s, META).await? {
        Some(marker) => verdict(&marker),
        None => Err(refusal),
    }
}

/// The native marker's verdict (the current path).
fn verdict(marker: &[u8]) -> Result<Arm, Refusal> {
    let Some(info) = metadata::decode(marker) else {
        return Err(refuse(
            Word::Unknown,
            "busbar:v4:metadata is not a v4 metadata record; nothing was written",
        ));
    };
    match info.physical_version {
        PHYSICAL_VERSION => Ok(Arm::Current),
        v if v > PHYSICAL_VERSION => Err(refuse(
            Word::Newer,
            format!(
                "busbar:v4:metadata names physical format {v}, newer than the {PHYSICAL_VERSION} \
                 this {} reads: start the busbar release that wrote it",
                crate::NAME
            ),
        )),
        RECEIPT_ERA_VERSION => Err(refuse(Word::Unsupported, RECEIPT_ERA_REFUSAL)),
        v => Err(refuse(
            Word::Unsupported,
            format!(
                "busbar:v4:metadata names physical format {v}, a 1.6 pre-release format no \
                 release reads: start 1.6.0 on an empty db and restore from 1.5.5"
            ),
        )),
    }
}

/// UNSUPPORTED text E: a keyspace from before 1.5.5's format 6, which 1.5.5 itself would delete.
fn text_e(found: &str) -> Refusal {
    refuse(
        Word::Unsupported,
        format!(
            "this valkey/redis keyspace has busbar:schema = {found}, from before busbar 1.5.5's \
             format 6 (store-redis v1.0.0 wrote 5). busbar 1.5.5 deletes every busbar:* key when \
             it opens it, so 'upgrade to 1.5.5 first' would erase this data, and 1.6.0 cannot \
             read it. Back up the keyspace now (BGSAVE, or DUMP the busbar:* keys) and export \
             what you need with your own tools; then start 1.6.0 on an empty db"
        ),
    )
}

/// `server_fit`'s refusal, its text chosen by the arm: version or cluster → UNSUPPORTED; role,
/// eviction or AOF → CONFIG with the open's own text (`Unfit::text`).
fn fit_refusal(arm: Arm, unfit: &Unfit) -> Refusal {
    let (server, keyspace) = match unfit {
        Unfit::Version(n) => (n.to_string(), format!("on redis/valkey {n}")),
        Unfit::Cluster => ("a cluster endpoint".into(), "on a cluster endpoint".into()),
        Unfit::Inspect(text) => return refuse(Word::Store, *text),
        Unfit::Role => {
            return refuse(
                Word::Config,
                format!(
                    "{}; point `url` at the primary, then start 1.6.0",
                    unfit.text()
                ),
            );
        }
        _ => {
            return refuse(
                Word::Config,
                format!("{}; fix the server setting, then start 1.6.0", unfit.text()),
            );
        }
    };
    let text = match arm {
        Arm::Fresh | Arm::Current => format!(
            "this redis/valkey server is {server}; busbar 1.6 needs a single-node server 8+: \
             point `url` at one, then start 1.6.0"
        ),
        Arm::Migrate => format!(
            "this 1.5.5 keyspace is {keyspace}; busbar 1.6 needs a single-node server 8+: \
             upgrade the server (the data moves with it), then start 1.6.0; 1.5.5 still runs on \
             it meanwhile"
        ),
        Arm::Redo => format!(
            "this interrupted upgrade's keyspace is {keyspace}; busbar 1.6 needs a single-node \
             server 8+: upgrade the server (the data moves with it), then start 1.6.0 to finish \
             the upgrade"
        ),
    };
    refuse(Word::Unsupported, text)
}

/// `CONFIG GET timeout`: `Some(seconds)` when the server closes idle clients.
async fn idle_timeout<S: Server>(s: &mut S) -> Result<Option<String>, Refusal> {
    let pairs = config_get(s, &[b"timeout".as_slice()]).await.map_err(|f| {
        if !f.denied {
            return command_err("CONFIG GET timeout")(f);
        }
        refuse(
            Word::Config,
            "CONFIG GET timeout was refused: grant +config|get for the upgrade (1.5.5 already \
                 needed it)",
        )
    })?;
    Ok(pairs
        .iter()
        .find(|(k, _)| k.as_slice() == b"timeout")
        .map(|(_, v)| crate::cold::printable(v))
        .filter(|v| v.trim() != "0"))
}

/// Refuses LIVE_WRITER while another client is connected to the store's db, retried every
/// second for 10 s.
async fn live_writers<S: Server>(s: &mut S, db: i64) -> Result<(), Refusal> {
    let denied = |cmd: &'static str, perm: &'static str| {
        move |f: Fail| {
            if f.limit {
                refuse(Word::Limit, format!("valkey {cmd}: {}", f.text))
            } else if f.denied {
                refuse(
                    Word::LiveWriter,
                    format!(
                        "{cmd} was refused (NOPERM), so a running 1.5.5 cannot be ruled out: \
                         grant {perm} (and +client|id, +client|list) for the upgrade"
                    ),
                )
            } else {
                refuse(Word::Store, format!("valkey {cmd}: {}", f.text))
            }
        }
    };
    let id: [&[u8]; 2] = [b"CLIENT", b"ID"];
    let own = match s
        .call(&id)
        .await
        .map_err(denied("CLIENT ID", "+client|id"))?
    {
        Value::Int(own) => own,
        other => {
            return Err(refuse(
                Word::Store,
                format!("CLIENT ID answered {}", other.shape()),
            ));
        }
    };
    let list: [&[u8]; 2] = [b"CLIENT", b"LIST"];
    let mut found = Vec::new();
    for check in 0..LIVE_CHECKS {
        if check > 0 {
            s.pause().await.map_err(command_err("pause"))?;
        }
        found = match s
            .call(&list)
            .await
            .map_err(denied("CLIENT LIST", "+client|list"))?
        {
            Value::Data(bytes) => others(&bytes, db, own),
            Value::Status(text) => others(text.as_bytes(), db, own),
            other => {
                return Err(refuse(
                    Word::Store,
                    format!("CLIENT LIST answered {}", other.shape()),
                ));
            }
        };
        if found.is_empty() {
            return Ok(());
        }
    }
    // A shared db can hold thousands of clients: the refusal names the first few and counts the rest.
    let more = found.len().saturating_sub(LISTED_WRITERS);
    found.truncate(LISTED_WRITERS);
    let tail = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    Err(refuse(
        Word::LiveWriter,
        format!(
            "stop every 1.5.5 instance; close the listed sessions on db {db}: {}{tail}",
            found.join(", ")
        ),
    ))
}

/// The clients in a `CLIENT LIST` answer that count as a live writer: connected to `db`, not
/// this connection (`own`), not named `busbar-1.6`, and not a replica or master link (`S`, `M`).
pub(crate) fn others(list: &[u8], db: i64, own: i64) -> Vec<String> {
    let text = String::from_utf8_lossy(list);
    let mut found = Vec::new();
    for line in text.lines() {
        let field = |name: &str| {
            line.split(' ')
                .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        };
        let Some(id) = field("id").and_then(|v| v.parse::<i64>().ok()) else {
            continue;
        };
        let name = field("name").unwrap_or("");
        if field("db").and_then(|v| v.parse::<i64>().ok()) != Some(db)
            || id == own
            || name.as_bytes() == SENTINEL
            || field("flags").unwrap_or("").contains(['S', 'M'])
        {
            continue;
        }
        found.push(crate::cold::printable(
            format!("id={id} addr={} name={name}", field("addr").unwrap_or("?")).as_bytes(),
        ));
    }
    found
}

/// Takes the lease, waiting every second for a peer's to go (15 minutes at most).
async fn take_lease<S: Server>(s: &mut S, token: &[u8; 16]) -> Result<String, Refusal> {
    let token = format!("{}", Hex(token));
    for poll in 0..=LEASE_POLLS {
        if poll > 0 {
            s.pause().await.map_err(command_err("pause"))?;
        }
        let set: [&[u8]; 6] = [b"SET", LOCK, token.as_bytes(), b"NX", b"PX", LEASE_MS];
        match s
            .call(&set)
            .await
            .map_err(command_err("SET busbar:migrate:lock"))?
        {
            Value::Nil => {}
            _ => return Ok(token),
        }
    }
    Err(refuse(
        Word::LiveWriter,
        "another busbar 1.6 node has held busbar:migrate:lock for 15 minutes; stop it or let it \
         finish, then start this one again",
    ))
}

/// Deletes the lease if it is still this attempt's (a lost lease is left to its holder).
async fn release<S: Server>(s: &mut S, token: &str) {
    let eval: [&[u8]; 5] = [b"EVAL", RELEASE, b"1", LOCK, token.as_bytes()];
    // A failed release leaves a lease that expires in 30 s; the refusal already stands.
    let _ = s.call(&eval).await;
}

/// The redo arm's count of 1.5.5 credential rows (read-only, under the lease): the saved copies
/// first, then any not moved yet.
pub(crate) async fn preflight<S: Server>(s: &mut S, lease: &str) -> Result<Tally, Refusal> {
    let roots: [&[u8]; 2] = [SAVED, LIVE];
    let mut set = Vec::new();
    for root in roots {
        set = [root, b"creds:byrev".as_slice()].concat();
        if count(s, &[b"EXISTS".as_slice(), set.as_slice()]).await? == 1 {
            break;
        }
    }
    let mut t = Tally::default();
    let mut start = 0;
    loop {
        let members = zpage(s, lease, &set, start).await?;
        let mut keys: Vec<_> = members
            .iter()
            .filter(|m| pointer(m).is_some())
            .map(|m| [SAVED, b"cred:".as_slice(), m.as_slice()].concat())
            .collect();
        t.ignored += (members.len() - keys.len()) as u64;
        // Only names of missing saved rows survive into the fallback pass.
        for root in roots {
            let mut missing = Vec::new();
            let mut rows = GetRows::new(&keys);
            while let Some((key, value)) = rows.next(s, lease).await? {
                match value {
                    None if root == SAVED => missing.push([LIVE, &key[SAVED.len()..]].concat()),
                    None => t.ignored += 1,
                    Some(bytes) => match form(bytes.as_slice()) {
                        Form::Malformed => return Err(unread(key, "its JSON does not read")),
                        Form::Recoverable => t.recoverable += 1,
                        Form::Other => {}
                    },
                }
            }
            keys = missing;
        }
        if members.len() < PAGE {
            return Ok(t);
        }
        start += PAGE;
    }
}

/// Whether the keyspace holds a `busbar:*` key that no store of the dataset under `prefix` wrote: anything but the
/// marker, the migration lease, the poison's stubs (each holding the sentinel) and the dataset's own records,
/// namespace indexes, slot rows and (so a receipt-era dataset reaches its explained refusal) receipts. Checked
/// server-side in bounded slices of SCAN pages so key names never cross the wire and other clients stay unblocked.
pub(crate) async fn foreign<S: Server>(s: &mut S, prefix: &[u8]) -> Result<bool, Refusal> {
    let mut cursor = b"0".to_vec();
    let mut total_pages = 0_usize;
    loop {
        let mut args: Vec<&[u8]> = Vec::with_capacity(7 + STUBS.len());
        args.push(b"EVAL");
        args.push(FOREIGN_SLICE);
        args.push(b"0");
        args.push(&cursor);
        args.push(prefix);
        args.push(META);
        args.push(LOCK);
        args.extend_from_slice(&STUBS);
        let items = match s.call(&args).await {
            Ok(Value::Array(items)) if items.len() == 3 => items,
            Ok(other) => {
                return Err(refuse(
                    Word::Store,
                    format!("foreign scan answered {}", other.shape()),
                ));
            }
            Err(fail) => return Err(command_err("SCAN")(fail)),
        };
        let mut iter = items.into_iter();
        let (Some(Value::Data(next_cursor)), Some(Value::Int(found)), Some(Value::Int(pages))) =
            (iter.next(), iter.next(), iter.next())
        else {
            return Err(refuse(
                Word::Store,
                "foreign scan answered an unexpected row",
            ));
        };
        let pages = usize::try_from(pages).unwrap_or(usize::MAX);
        total_pages = total_pages.saturating_add(pages);
        if total_pages > SCAN_LIMIT {
            return Err(refuse(Word::Limit, "SCAN exceeds the page limit"));
        }
        if found != 0 {
            return Ok(true);
        }
        if next_cursor == b"0" {
            return Ok(false);
        }
        cursor = next_cursor;
    }
}

/// Reconciles any missing namespace index entries and synchronizes per-namespace live record counts
/// on an already-bound dataset in bounded 50-page SCAN slices.
pub(crate) async fn reconcile_indexes<S: Server>(s: &mut S, prefix: &[u8]) -> Result<(), Refusal> {
    const COUNT_NS_HEX: &[u8] = b"6275736261722e636e742e7631000000";
    let gen_ns = format!("{}", Hex(&busbar_plugin_sdk::typed::store::GENERATION_NS));
    let mut cursor = b"0".to_vec();
    let mut total_pages = 0_usize;
    let mut namespaces: BTreeSet<Vec<u8>> = BTreeSet::new();
    fn reconcile_err(what: &str) -> impl FnOnce(Fail) -> Refusal + '_ {
        move |fail: Fail| {
            if fail.text.contains("V4_CORRUPT") {
                refuse(Word::Verify, format!("valkey {what}: {}", fail.text))
            } else {
                command_err(what)(fail)
            }
        }
    }
    loop {
        let args: [&[u8]; 7] = [
            b"EVAL",
            RECONCILE_SLICE,
            b"0",
            &cursor,
            prefix,
            gen_ns.as_bytes(),
            COUNT_NS_HEX,
        ];
        let items = match s.call(&args).await {
            Ok(Value::Array(items)) if items.len() == 3 => items,
            Ok(other) => {
                return Err(refuse(
                    Word::Store,
                    format!("reconcile scan answered {}", other.shape()),
                ));
            }
            Err(fail) => return Err(reconcile_err("reconcile")(fail)),
        };
        let mut iter = items.into_iter();
        let (Some(Value::Data(next_cursor)), Some(Value::Int(pages)), Some(Value::Array(ns_list))) =
            (iter.next(), iter.next(), iter.next())
        else {
            return Err(refuse(
                Word::Store,
                "reconcile scan answered an unexpected row",
            ));
        };
        let pages = usize::try_from(pages).unwrap_or(usize::MAX);
        total_pages = total_pages.saturating_add(pages);
        if total_pages > SCAN_LIMIT {
            return Err(refuse(Word::Limit, "SCAN exceeds the page limit"));
        }
        for item in ns_list {
            let Value::Data(ns) = item else {
                return Err(refuse(
                    Word::Store,
                    "reconcile scan answered a non-string namespace",
                ));
            };
            namespaces.insert(ns);
        }
        if next_cursor == b"0" {
            break;
        }
        cursor = next_cursor;
    }
    let ns_vec: Vec<Vec<u8>> = namespaces.into_iter().collect();
    for chunk in ns_vec.chunks(PAGE) {
        let mut args: Vec<&[u8]> = Vec::with_capacity(5 + chunk.len());
        args.push(b"EVAL");
        args.push(SYNC_COUNTS);
        args.push(b"0");
        args.push(prefix);
        args.push(COUNT_NS_HEX);
        args.extend(chunk.iter().map(Vec::as_slice));
        s.call(&args).await.map_err(reconcile_err("reconcile"))?;
    }
    Ok(())
}

/// Ordered GETs, retaining only the current reply in wiping buffers (credentials contain secrets).
struct GetRows<'a> {
    keys: &'a [Vec<u8>],
    values: std::vec::IntoIter<Option<SecureVec>>,
}

impl<'a> GetRows<'a> {
    fn new(keys: &'a [Vec<u8>]) -> Self {
        Self {
            keys,
            values: Vec::new().into_iter(),
        }
    }

    async fn next<S: Server>(
        &mut self,
        s: &mut S,
        lease: &str,
    ) -> Result<Option<(&'a [u8], Option<SecureVec>)>, Refusal> {
        let Some((key, remaining)) = self.keys.split_first() else {
            return Ok(None);
        };
        if self.values.as_slice().is_empty() {
            self.values = get_prefix(s, lease, self.keys).await?.into_iter();
        }
        let value = self
            .values
            .next()
            .ok_or_else(|| refuse(Word::Store, "empty batched GET"))?;
        self.keys = remaining;
        Ok(Some((key, value)))
    }
}

/// One budget-limited prefix of a nonempty key list, with nil entries preserved.
async fn get_prefix<S: Server>(
    s: &mut S,
    lease: &str,
    keys: &[Vec<u8>],
) -> Result<Vec<Option<SecureVec>>, Refusal> {
    let budget = (s.reply_budget() / 2).clamp(1, BATCH_BYTES).to_string();
    let shape = |what: &str| refuse(Word::Store, format!("batched GET answered {what}"));
    renew(s, lease).await?;
    let rest = &keys[..keys.len().min(PAGE)];
    let mut out = Vec::with_capacity(rest.len());
    let count = rest.len().to_string();
    let mut call: Vec<&[u8]> = Vec::with_capacity(rest.len() + 4);
    call.extend_from_slice(&[b"EVAL".as_slice(), BATCH_GET, count.as_bytes()]);
    call.extend(rest.iter().map(Vec::as_slice));
    call.push(budget.as_bytes());
    match s.call(&call).await.map_err(command_err("GET"))? {
        Value::Int(at) => {
            let key = usize::try_from(at)
                .ok()
                .and_then(|at| rest.get(at.checked_sub(1)?));
            return Err(key.map_or_else(
                || shape("an invalid position"),
                |key| unread(key, "it is not a string key"),
            ));
        }
        Value::Array(items) if !items.is_empty() && items.len() <= rest.len() => {
            for item in items {
                out.push(match item {
                    Value::Nil => None,
                    Value::Data(value) => Some(SecureVec::from(value)),
                    other => return Err(shape(other.shape())),
                });
            }
        }
        other => return Err(shape(other.shape())),
    }
    Ok(out)
}

/// `GET key`: `None` when absent.
async fn get<S: Server>(s: &mut S, key: &[u8]) -> Result<Option<Vec<u8>>, Refusal> {
    let args: [&[u8]; 2] = [b"GET", key];
    match s.call(&args).await {
        Ok(Value::Nil) => Ok(None),
        Ok(Value::Data(value)) => Ok(Some(value)),
        Err(fail) if !fail.text.starts_with("WRONGTYPE") => Err(command_err("GET")(fail)),
        Ok(_) | Err(_) => Err(unread(key, "it is not a string key")),
    }
}

/// The first `busbar:*` key other than the lease, if any; under `lease`, renewed every [`RENEW_PAGES`] pages.
async fn first_key<S: Server>(s: &mut S, lease: Option<&str>) -> Result<Option<Vec<u8>>, Refusal> {
    let mut scan = KeyScan::new();
    while let Some(keys) = scan.next(s, b"busbar:*").await? {
        if let Some(lease) = lease.filter(|_| scan.budget.pages.is_multiple_of(RENEW_PAGES)) {
            renew(s, lease).await?;
        }
        if let Some(key) = keys.into_iter().find(|k| k.as_slice() != LOCK) {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod tests;
