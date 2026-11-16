// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! On-boot 1.5.5 -> 1.6 keyspace migration: detect, server_fit, live-writer check, lease,
//! preflight + gate, poison, move to `busbar155:*`, convert to IMPORT, verify, SUMMARY, then record metadata.
//! All writes go through the lease-fenced `MOVE155` script; crashes converge via migrate (pre-poison) or redo (post-poison).

use crate::cells::{self, table, Cell};
use crate::fit::{config_get, server_fit, Fail, Reply, Server, Unfit};
use crate::meta::{self as metadata, PHYSICAL_VERSION};
use crate::resp::Value;
use crate::wire::WRITE_MAX;
use crate::Hex;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::store::plumbing::{RECEIPT_ERA_REFUSAL, RECEIPT_ERA_VERSION};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

pub(crate) const META: &[u8] = crate::store::META.as_bytes();
const SCHEMA: &[u8] = b"busbar:schema";
const SAVED_SCHEMA: &[u8] = b"busbar155:schema";
pub(crate) const LOCK: &[u8] = b"busbar:migrate:lock";
// Poison sentinel written to STUBS and CLIENT SETNAME for migration connections.
pub(crate) const SENTINEL: &[u8] = b"busbar-1.6";
pub(crate) const STUBS: [&[u8]; 4] = [
    b"busbar:schema",
    b"busbar:revision",
    b"busbar:denylist",
    b"busbar:audit",
];
const LIVE: &[u8] = b"busbar:";
const SAVED: &[u8] = b"busbar155:";
const OLD: &[u8] = b"busbar:[^v]*";
// Values the scripts share with this file, spelled once and pasted into the script text.
macro_rules! lease_ms {
    () => {
        30000
    };
}
macro_rules! slice_pages {
    () => {
        50
    };
}
const LEASE_MS: &[u8] = concat!(lease_ms!()).as_bytes();
const LIVE_CHECKS: u32 = 10;
const LISTED_WRITERS: usize = 20;
const LEASE_POLLS: u32 = 900;
const DETECTS: u32 = 3;
const PAGE: usize = 512;
const SCAN_COUNT: &[u8] = b"1000";
const SCAN_LIMIT: usize = 1_000_000;
const SCAN_BYTES: usize = 1 << 30;
const RENEW_PAGES: usize = 32;
const RENEW_ITEMS: usize = 64;
const BATCH_BYTES: usize = 1 << 20;
// One import row with its command: the script and the row's framing fit in what is left of the write.
const ROW_BYTES: usize = WRITE_MAX - (64 << 10);
// The pinned engine's store open step budget is 10,000. A write is one step and so is each read, however little it returns.
const OPEN_STEPS: u64 = 10_000;
// What one read is assumed to return at most: a TLS record.
const READ_BYTES: u64 = 16 << 10;
// A command answered in one read.
const CALL_STEPS: u64 = 2;
// The connect handshake, poison, SUMMARY, index count, live-writer polls and the opening connect script.
const FIXED_STEPS: u64 = 128;
// Pages per slice of the commit, fresh and dataset walks, and the steps the commit and the dataset walk spend on
// one (the commit also checks for live writers with CLIENT ID and CLIENT LIST).
const SLICE_PAGES: u64 = slice_pages!();
const SLICE_STEPS: u64 = 4 * CALL_STEPS;
// Records one slice of the dataset walk repairs before it lets other nodes' commits run, and the size it moves to
// on a dataset so large that slices of the first size would use up the open.
const WALK_RECORDS: u64 = 5_000;
const WALK_RECORDS_MAX: u64 = 50_000;
const WALK_SHORT_SLICES: usize = 1_000;
// Slices of the walk that finds a db fresh. A first open makes about four such walks, two steps a slice.
const FRESH_SLICES: usize = 1_000;
// Set in a dataset once its indexes and counts were reconciled in full: every script keeps them exact after that.
// It is named like an index because older builds refuse a key of any family they do not know.
const RECONCILED: &[u8] = b"i:reconciled";
// 16B id plus BTreeSet node overhead (~25-30B/entry) stays within SCAN_BYTES.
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

    fn hold(&mut self, len: usize) -> Result<(), Refusal> {
        self.bytes = self.bytes.saturating_add(len);
        if self.bytes > SCAN_BYTES {
            return Err(refuse(Word::Limit, "SCAN exceeds the collected byte limit"));
        }
        Ok(())
    }
}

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

// SCAN callers use literal `<prefix>*` except OLD; SSCAN members are opaque and skip this check.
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

pub(crate) const RELEASE: &[u8] =
    b"if redis.call('GET',KEYS[1])==ARGV[1] then redis.call('DEL',KEYS[1]) return 1 end return 0";
// Walks for a key that makes a db without a schema or a marker something other than new: the first live busbar:*
// key, and the first busbar155:* one, which ends the walk.
pub(crate) const FRESH_SLICE: &[u8] = concat!(
    r"local cursor,lock,live,pages=ARGV[1],ARGV[2],'',0
repeat
    pages=pages+1
    local page=redis.call('SCAN',cursor,'MATCH','busbar*','COUNT',1000)
    cursor=page[1]
    for _,k in ipairs(page[2]) do
        if string.sub(k,1,10)=='busbar155:' then return {'0',live,k} end
        if live=='' and k~=lock and string.sub(k,1,7)=='busbar:' then live=k end
    end
until cursor=='0' or pages>=",
    slice_pages!(),
    r"
return {cursor,live,''}"
)
.as_bytes();
// Walks a dataset in service for keys the store did not write and, when ARGV[7] is 1, puts back missing index
// members on the way. A repairing slice also ends after ARGV[8] records.
pub(crate) const WALK_SLICE: &[u8] = concat!(
    r"local cursor,prefix,gen_ns,cnt_ns,meta,lock=ARGV[1],ARGV[2],ARGV[3],ARGV[4],ARGV[5],ARGV[6]
local repair,limit=ARGV[7]=='1',tonumber(ARGV[8])
local stubs={}
for i=9,#ARGV do stubs[ARGV[i]]=true end
local seen,namespaces,pages,records={},{},0,0
repeat
    pages=pages+1
    local page=redis.call('SCAN',cursor,'MATCH','busbar:*','COUNT',1000)
    cursor=page[1]
    for _,k in ipairs(page[2]) do
        local fam=string.sub(k,1,#prefix+2)
        if fam==prefix..'r:' then
            if repair then
                records=records+1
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
                elseif ns==cnt_ns then
                    if not seen[h] then seen[h]=true; namespaces[#namespaces+1]=h end
                end
            end
        elseif fam~=prefix..'i:' and fam~=prefix..'s:' and fam~=prefix..'o:' and k~=meta and k~=lock then
            if not stubs[k] or redis.call('TYPE',k).ok~='string' or redis.call('GET',k)~='busbar-1.6' then
                return {cursor,1,pages,namespaces}
            end
        end
    end
until cursor=='0' or pages>=",
    slice_pages!(),
    r" or records>=limit
return {cursor,0,pages,namespaces}"
)
.as_bytes();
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
pub(crate) const BATCH_TYPES: &[u8] =
    b"local out={} for i=1,#ARGV do out[i]=redis.call('TYPE',ARGV[i]).ok end return out";
// Whole sets, as many as the reply budget holds. A member costs at least 16, so a set too large is not read here.
pub(crate) const BATCH_SETS: &[u8] = br"local budget,held,out=tonumber(ARGV[1]),16,{}
for i=2,#ARGV do
    if redis.call('TYPE',ARGV[i]).ok~='set' then break end
    if held+16+16*redis.call('SCARD',ARGV[i])>budget then break end
    local members,cost,cursor={},16,'0'
    repeat
        local page=redis.call('SSCAN',ARGV[i],cursor,'COUNT',1000)
        cursor=page[1]
        for _,member in ipairs(page[2]) do
            cost=cost+16+#member
            members[#members+1]=member
        end
    until cursor=='0' or held+cost>budget
    if held+cost>budget then break end
    held=held+cost
    out[#out+1]=members
end
return out";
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
// Lease-fenced migration script: P=poison, F=fresh init, M=move, I=insert IMPORT, D=delete, C=commit marker, R=renew.
pub(crate) const MOVE155: &[u8] = concat!(
    r"if redis.call('GET',KEYS[1])~=ARGV[1] then return 'LEASE_LOST' end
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
-- Renew the lease. The server checks maxmemory only until a script's first write, so that write is a SET: at the
-- limit the script stops here with nothing changed. A delete renews without the check, since it frees memory.
if m=='D' then
  redis.call('PEXPIRE',KEYS[1],",
    lease_ms!(),
    r")
else
  redis.call('SET',KEYS[1],ARGV[1],'XX','PX',",
    lease_ms!(),
    r")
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
  until cursor=='0' or pages>=",
    slice_pages!(),
    r"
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
  local stub_list={'busbar:schema','busbar:revision','busbar:denylist','busbar:audit'}
  local stubs={}
  for _,k in ipairs(stub_list) do
    stubs[k]=true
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
  until cursor=='0' or pages>=",
    slice_pages!(),
    r"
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
return redis.error_reply('MOVE155: unknown mode')"
)
.as_bytes();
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
pub(crate) const VERIFY: &[u8] = br"for i=1,#KEYS do
  local b,ns,h=string.match(KEYS[i],'^(busbar:v4:{%x+}:)r:(%x+):(%x*)$')
  if not b then return i end
  local idx=b..'i:'..ns
  if redis.call('TYPE',KEYS[i]).ok~='string' or redis.call('GET',KEYS[i])~=ARGV[i]
    or redis.call('TYPE',idx).ok~='zset' or redis.call('ZSCORE',idx,h)~='0' then return i end
end
return 0";
const DELETED: &str = "the IMPORT rows were deleted";
const MOVED: &str = "; this upgrade already moved the 1.5.5 data to busbar155:* and left sentinels under its \
                     names, so a 1.5.5 started now finds none of it: once every 1.5.5 instance is stopped, start \
                     1.6.0 again to finish the upgrade, or restore the backup to go back to 1.5.5";
const LEASE_LOST: &str = "another busbar 1.6 node took busbar:migrate:lock from this one, so this \
                          one wrote nothing more; start it again once that node is done";
const TAGS: usize = table::LAST as usize + 1;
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

// 1.5.5 record family copied as opaque R0_ROW/R0_HEAD entries (column semantics belong to core).
struct Legacy {
    name: &'static str,
    role: u8,
    pk_cells: usize,
    names: &'static [&'static str],
}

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

const USAGE_TIERS: [(&str, usize); 4] = [
    ("input", 5),
    ("output", 6),
    ("cache_read", 7),
    ("cache_write", 8),
];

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arm {
    Current,
    Fresh,
    Migrate,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Word {
    Newer,
    Unsupported,
    Unknown,
    Config,
    LiveWriter,
    Verify,
    Store,
    Limit,
}

// word == None carries core's gate refusal text verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) word: Option<Word>,
    pub(crate) text: String,
}

impl Refusal {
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

// Map fixed bounds to Limit and permanent capability denials to Config; other failures retry as Store.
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

fn unread(key: &[u8], what: &str) -> Refusal {
    refuse(
        Word::Unknown,
        format!("{} is not what 1.5.5 reads: {what}", lossy(key)),
    )
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tally {
    pub(crate) source: [u64; TAGS],
    pub(crate) emitted: [u64; TAGS],
    pub(crate) fold: [u64; TAGS],
    pub(crate) heads: u64,
    pub(crate) ignored: u64,
    pub(crate) recoverable: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) arm: Arm,
    pub(crate) tally: Tally,
    pub(crate) idle_timeout: Option<String>,
}

impl Report {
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
        lines.push((
            true,
            "the 1.5.5 data stays in this db under busbar155:*, recoverable credentials included, until you \
             delete it: do so once 1.6.0 is verified, as the upgrade runbook describes"
                .into(),
        ));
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

    pub(crate) fn lines(&self) -> Vec<String> {
        self.lines_with_levels()
            .into_iter()
            .map(|(_, line)| line)
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    Recoverable,
    Other,
    Malformed,
}

// Reads secret_form in place without copying the secret field.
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

#[derive(Clone, Copy)]
pub(crate) struct HostSha<'a>(pub(crate) &'a Sha256Fn);

impl std::fmt::Debug for HostSha<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostSha")
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Plan<'a> {
    pub(crate) local: bool,
    pub(crate) db: i64,
    pub(crate) meta: Vec<u8>,
    pub(crate) import: String,
    // 16 random bytes from host RNG for lease fencing.
    pub(crate) token: [u8; 16],
    pub(crate) sha256: HostSha<'a>,
}

// Counts the host steps of one open.
struct Metered<'a, S> {
    inner: &'a mut S,
    steps: u64,
    // Of those, the steps spent waiting for a peer's lease.
    waited: u64,
    // Of those, the reads after the first of replies that hold values, which `source_rows` never asks for.
    values: u64,
    limit: u64,
}

fn reply_len(value: &Value) -> u64 {
    match value {
        Value::Nil | Value::Int(_) => 24,
        Value::Data(bytes) => (bytes.len() as u64).saturating_add(16),
        Value::Status(text) | Value::Error(text) => (text.len() as u64).saturating_add(8),
        Value::Array(items) => items.iter().map(reply_len).fold(16, u64::saturating_add),
    }
}

// The steps of one call whose reply arrives READ_BYTES at a time.
fn call_steps(answer: &Result<Value, Fail>) -> u64 {
    answer.as_ref().map_or(CALL_STEPS, |value| {
        reply_len(value).div_ceil(READ_BYTES).saturating_add(1)
    })
}

impl<'m, S: Server> Metered<'m, S> {
    fn new(inner: &'m mut S) -> Self {
        Self {
            inner,
            steps: 0,
            waited: 0,
            values: 0,
            limit: OPEN_STEPS,
        }
    }

    #[cfg(test)]
    fn with_limit(inner: &'m mut S, limit: u64) -> Self {
        Self {
            inner,
            steps: 0,
            waited: 0,
            values: 0,
            limit,
        }
    }

    fn upgrade_limit(&self) -> u64 {
        self.limit - self.limit / 10
    }

    // Refuses with `text` what is projected to end past `limit` steps. A budget spent waiting for a peer says
    // nothing about the keyspace: the next open has it back.
    fn fits(&self, projected: u64, limit: u64, text: &str) -> Result<(), Refusal> {
        if projected <= limit {
            return Ok(());
        }
        if projected.saturating_sub(self.waited) <= limit {
            return Err(refuse(
                Word::Store,
                "waiting for another busbar 1.6 node's upgrade used up this open's host steps; start 1.6.0 again",
            ));
        }
        Err(refuse(Word::Limit, text))
    }
}

impl<S: Server> Server for Metered<'_, S> {
    fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
        Box::pin(async move {
            let before = self.inner.host_steps();
            let answer = self.inner.call(args).await;
            let spent = self.inner.host_steps().saturating_sub(before);
            let steps = call_steps(&answer).max(spent);
            self.steps = self.steps.saturating_add(steps);
            if args
                .get(1)
                .is_some_and(|at| *at == BATCH_GET || at.ends_with(b":audit"))
            {
                self.values = self.values.saturating_add(steps - CALL_STEPS);
            }
            answer
        })
    }
    fn pause(&mut self) -> Reply<'_, ()> {
        self.steps = self.steps.saturating_add(CALL_STEPS);
        self.inner.pause()
    }
    fn host_steps(&self) -> u64 {
        self.inner.host_steps()
    }
    fn reply_budget(&self) -> usize {
        self.inner.reply_budget()
    }
}

// What the read-only passes before the poison measured, in host steps.
struct Measured {
    // Spent by this open so far.
    used: u64,
    // One full-db SCAN that returns no key, lease renewals included.
    scan: u64,
    // The same, returning every busbar:* key.
    listed: u64,
    // One conversion without its writes; two of its reads are full-db SCANs.
    convert: u64,
    // Of that, what reading record values took.
    values: u64,
    flushes: u64,
    rows: u64,
}

impl Measured {
    // An upper bound on the steps of the whole open. A SCAN page holds about 1,000 keys, so it costs at most
    // two scripts.
    fn projected(&self) -> u64 {
        let calls = |n: u64| n.saturating_mul(CALL_STEPS);
        let scans = |n: u64| self.scan.saturating_mul(n);
        let converts = self.convert.saturating_mul(2);
        [
            self.used,
            // purge, then the sweep that moves the keys, then the one that finds none.
            self.listed.saturating_add(scans(2)),
            self.listed
                .saturating_add(scans(2))
                .saturating_add(calls(self.rows.div_ceil(PAGE as u64))),
            scans(2),
            // Write takes one call a batch; Check takes two, and renews once more at the end.
            converts,
            calls(self.flushes.saturating_mul(3).saturating_add(1)),
            // source_rows scans twice and takes at most two calls for each other call of a conversion.
            converts
                .saturating_sub(self.values.saturating_mul(2))
                .saturating_sub(scans(2)),
            // The imported rows are keys too: the six scans of the conversions and source_rows and the last sweep
            // with its renewals pass over them.
            calls(self.rows.div_ceil(1_000).saturating_mul(8)),
            self.scan
                .div_ceil(SLICE_PAGES.saturating_mul(CALL_STEPS))
                .saturating_mul(SLICE_STEPS),
            calls(self.rows.div_ceil(WALK_RECORDS)),
            FIXED_STEPS,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }
}

pub(crate) async fn run<S, G>(
    s: &mut S,
    plan: &Plan<'_>,
    gate: &mut G,
) -> Result<(Arm, Option<Report>), Refusal>
where
    S: Server,
    G: FnMut(u64) -> Result<(), String> + Send,
{
    let mut metered = Metered::new(s);
    run_metered(&mut metered, plan, gate).await
}

async fn run_metered<S, G>(
    s: &mut Metered<'_, S>,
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
                // A peer 1.6 node that finished migrating serves on unnamed connections; re-check before refusing LIVE_WRITER.
                if matches!(detect(s).await, Ok(Arm::Current)) {
                    return Ok((Arm::Current, None));
                }
                return Err(refusal);
            }
        }
        let before = s.steps;
        let lease = take_lease(s, &plan.token).await?;
        s.waited = s.waited.saturating_add(s.steps - before);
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

async fn upgrade<S, G>(
    s: &mut Metered<'_, S>,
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
        // Before poison no release writes busbar155:*; reject pre-existing keys rather than importing them.
        let start = s.steps;
        no_saved_copies(s, lease).await?;
        let scanned = s.steps;
        ensure_only_import_v4(s, lease, &plan.import).await?;
        let (listed, values) = (s.steps, s.values);
        let mut seen = Tally::default();
        let mut discard = Sink::new(Mode::Discard, lease, &plan.import, plan.sha256);
        convert(s, LIVE, &mut discard, &mut seen).await?;
        // Refuse before poisoning if the whole upgrade would not fit in this open.
        let measured = Measured {
            used: s.steps,
            scan: scanned - start,
            listed: listed - scanned,
            convert: s.steps - listed,
            values: s.values - values,
            flushes: discard.flushes,
            rows: seen
                .emitted
                .iter()
                .sum::<u64>()
                .saturating_add(seen.ignored),
        };
        s.fits(
            measured.projected(),
            s.upgrade_limit(),
            "the 1.5.5 keyspace exceeds the single-open host step budget; nothing was written: 1.5.5 still runs \
             on it. The upgrade runbook gives the approximate limits: move unrelated keys out of this db, or remove \
             usage, metering and audit history you no longer need",
        )?;
        report.tally.recoverable = seen.recoverable;
    } else {
        report.tally.recoverable = preflight(s, lease).await?.recoverable;
    }
    if report.tally.recoverable > 0 {
        gate(report.tally.recoverable).map_err(|text| Refusal { word: None, text })?;
    }
    if report.arm == Arm::Redo {
        // Refuse before purging if busbar:v4:* has non-IMPORT keys (e.g. live 1.6 db missing metadata).
        let pages = ensure_only_import_v4(s, lease, &plan.import).await?;
        // Twelve more calls a page follow: two in purge and in each sweep, and two scans in each conversion and in
        // source_rows. This lower bound refuses only a redo that cannot finish.
        let scans = pages.saturating_mul(12 * CALL_STEPS);
        s.fits(
            s.steps.saturating_add(scans),
            s.limit,
            "this db now holds too many keys to finish the interrupted upgrade within the single-open host \
             step budget; the 1.5.5 data is safe in busbar155:* and nothing more was written: move the \
             unrelated keys out of this db or raise the host limit, then start 1.6.0 again",
        )?;
    }
    // Re-check for live 1.5.5 writers just before purging/poisoning: a writer may have
    // started during the lease wait or preflight.
    live_writers(s, plan.db).await?;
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
            // Poison and move stay so the next boot redoes; report any cleanup purge failure explicitly.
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

async fn data_step<S: Server>(
    s: &mut Metered<'_, S>,
    plan: &Plan<'_>,
    lease: &str,
    report: &mut Report,
) -> Result<(), Refusal> {
    let mut sink = Sink::new(Mode::Write, lease, &plan.import, plan.sha256);
    let mut tally = Tally::default();
    let before = s.steps;
    convert(s, SAVED, &mut sink, &mut tally).await?;
    let digest = sink.digest;
    // Check reads all of it again. A redo has no other measure of the data: say why instead of being cut off.
    s.fits(
        s.steps.saturating_add(s.steps - before),
        s.limit,
        "the 1.5.5 data is too large to convert and verify within the single-open host step budget; the IMPORT rows \
         were deleted. The data is safe in busbar155:*: raise the host limit and start 1.6.0 again, or restore \
         the backup to go back to 1.5.5",
    )?;
    let mut check = Sink::new(Mode::Check, lease, &plan.import, plan.sha256);
    let mut again = Tally::default();
    convert(s, SAVED, &mut check, &mut again).await?;
    // Count IMPORT rows via ZCARD on the namespace index to avoid retaining keys in memory.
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

// SUMMARY row: [6, PHYSICAL_VERSION, (source, emitted, 0)*, headless=0, ignored, digest].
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Discard,
    Write,
    Check,
}

struct Sink<'a> {
    mode: Mode,
    sha: HostSha<'a>,
    lease: &'a str,
    import: &'a str,
    batch: Vec<SecureVec>,
    // Chained sha256(previous || key || value).
    digest: [u8; 32],
    held: usize,
    // Discard only: the batches Write would send, and the rows in the open one.
    flushes: u64,
    pending: usize,
    keys: BTreeSet<[u8; 16]>,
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
            flushes: 0,
            pending: 0,
            keys: BTreeSet::new(),
            max_ids: PREFLIGHT_IDS,
        }
    }

    // Joins parts in SecureVec because credential rows contain secrets.
    fn sha256(&self, parts: &[&[u8]]) -> Result<[u8; 32], Refusal> {
        let allocation = |_| refuse(Word::Store, "migration digest allocation failed");
        let total = parts.iter().map(|p| p.len()).sum::<usize>();
        let mut joined = SecureVec::with_capacity(total).map_err(allocation)?;
        for part in parts {
            joined.extend(part).map_err(allocation)?;
        }
        (self.sha.0)(joined.as_slice()).map_err(|text| refuse(Word::Store, text))
    }

    async fn row<S: Server>(
        &mut self,
        s: &mut S,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<(), Refusal> {
        let value = SecureVec::from(value);
        // What Write holds for the row: its hex key after the prefix, and the live tag before the value.
        let size = self.import.len() + 2 * key.len() + value.len() + 1;
        let scannable = crate::store::scan_row_fits(
            key.len(),
            value.len(),
            s.reply_budget().min(crate::store::MIN_REPLY_BUDGET),
        );
        if !scannable || size > ROW_BYTES {
            let limit = if scannable {
                "what one command can carry"
            } else {
                "the scan reply limit"
            };
            let physical = format!("{}{}", self.import, Hex(&key));
            let suffix = if self.mode == Mode::Discard {
                "nothing was written"
            } else {
                DELETED
            };
            return Err(refuse(
                Word::Limit,
                format!(
                    "IMPORT row {} exceeds {limit}; {suffix}",
                    lossy(physical.as_bytes())
                ),
            ));
        }
        // A batch is sent before the row that would take it past its size, so none outgrows one command.
        if self.held > 0 && self.held.saturating_add(size) > BATCH_BYTES {
            if self.mode == Mode::Discard {
                self.close_batch();
            } else {
                self.flush(s).await?;
            }
        }
        self.held = self.held.saturating_add(size);
        if self.mode == Mode::Discard {
            drop(value);
            // Detect duplicate IMPORT keys before poison; 128-bit SHA-256 halves preflight memory.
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
            self.pending += 1;
            if self.pending >= PAGE || self.held >= BATCH_BYTES {
                self.close_batch();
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
            self.batch.push(SecureVec::from(physical));
            self.batch.push(stored);
            if self.batch.len() >= 2 * PAGE || self.held >= BATCH_BYTES {
                self.flush(s).await?;
            }
        }
        Ok(())
    }

    fn close_batch(&mut self) {
        self.flushes += 1;
        self.pending = 0;
        self.held = 0;
    }

    async fn flush<S: Server>(&mut self, s: &mut S) -> Result<(), Refusal> {
        if self.pending > 0 {
            self.close_batch();
        }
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

async fn fenced<S: Server>(
    s: &mut S,
    lease: &str,
    mode: &[u8],
    args: &[&[u8]],
) -> Result<(), Refusal> {
    let answer = fenced_reply(s, lease, mode, args).await?;
    decode_fenced(&answer)
}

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
            // Empty pages still renew the lease so full-keyspace walks do not outlive 30s.
            renew(s, lease).await?;
        }
    }
    Ok((found, first))
}

fn is_lower_hex(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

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

// Answers the pages of the full-db SCAN it took.
async fn ensure_only_import_v4<S: Server>(
    s: &mut S,
    lease: &str,
    import_prefix: &str,
) -> Result<u64, Refusal> {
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
    Ok(scan.budget.pages as u64)
}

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

// Charge busbar155: prefix growth during preflight so post-move SCAN stays within SCAN_BYTES.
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

async fn hscan_all<S: Server>(
    s: &mut S,
    lease: &str,
    key: &[u8],
    keys_only: bool,
    keepalive: &mut LeaseKeepalive,
) -> Result<Vec<Value>, Refusal> {
    let mut fields: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut cursor = b"0".to_vec();
    let mut budget = CursorBudget::new();
    let shape = || refuse(Word::Store, "HSCAN answered something other than a page");
    loop {
        budget.page()?;
        if budget.pages.is_multiple_of(RENEW_PAGES) {
            renew(s, lease).await?;
        }
        keepalive.tick(s, lease).await?;
        let args: [&[u8]; 5] = [b"HSCAN", key, &cursor, b"COUNT", SCAN_COUNT];
        let answer = match s.call(&args).await {
            Ok(answer) => answer,
            Err(fail) if fail.text.starts_with("WRONGTYPE") => {
                return Err(unread(key, "it is not a hash"));
            }
            Err(fail) => return Err(command_err("HSCAN")(fail)),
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
        if !items.len().is_multiple_of(2) {
            return Err(shape());
        }
        let mut iter = items.into_iter();
        while let Some(field) = iter.next() {
            let (Value::Data(field), Some(Value::Data(value))) = (field, iter.next()) else {
                return Err(shape());
            };
            if fields.contains_key(&field) {
                continue;
            }
            if fields.len() == budget.max_keys {
                budget.retain(fields.len() + 1)?;
            }
            let cost = if keys_only {
                field.len()
            } else {
                field.len().saturating_add(value.len())
            };
            budget.hold(cost)?;
            fields.insert(field, if keys_only { Vec::new() } else { value });
        }
        if next == b"0" {
            let mut flat = Vec::with_capacity(if keys_only {
                fields.len()
            } else {
                fields.len().saturating_mul(2)
            });
            for (field, value) in fields {
                flat.push(Value::Data(field));
                if !keys_only {
                    flat.push(Value::Data(value));
                }
            }
            return Ok(flat);
        }
        cursor = next;
    }
}

async fn batch_hash_items<S: Server, T>(
    s: &mut S,
    script: &[u8],
    cmd: &str,
    keys: &[&[u8]],
    lease: &str,
    keepalive: &mut LeaseKeepalive,
    decode: impl Fn(&[u8], Vec<Value>) -> Result<T, Refusal>,
) -> Result<Vec<T>, Refusal> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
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
        let key = rest[0];
        let items = hscan_all(s, lease, key, cmd == "HKEYS", keepalive).await?;
        return Ok(vec![decode(key, items)?]);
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

async fn count<S: Server>(s: &mut S, args: &[&[u8]]) -> Result<u64, Refusal> {
    count_value(args, s.call(args).await.map_err(command_err("count"))?)
}

fn text<'k>(bytes: &'k [u8], key: &[u8]) -> Result<&'k str, Refusal> {
    std::str::from_utf8(bytes).map_err(|_| unread(key, "a name is not text"))
}

fn pointer(member: &[u8]) -> Option<()> {
    let (rest, slot) = std::str::from_utf8(member).ok()?.rsplit_once(':')?;
    rest.rsplit_once(':')?;
    slot.parse::<u8>().ok().map(drop)
}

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

// Never derive Debug: secret holds the credential.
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
            // Match 1.5.5 serde variant names; R0 uses lowercase.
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
                // Parse integer lazily so ignored fields never trigger parse errors.
                let v = || {
                    std::str::from_utf8(value)
                        .ok()
                        .and_then(|v| v.parse::<i64>().ok())
                        .map(Cell::Int)
                        .ok_or_else(|| unread(name, "a value is not an integer"))
                };
                // Empty model name would collide with the head row key.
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

fn usage_row<'a>(window: i64, bucket: &'a str, model: &'a str) -> Vec<Cell<'a>> {
    let mut row = vec![Cell::Int(window), Cell::Text(bucket), Cell::Text(model)];
    row.resize(USAGE.names.len(), Cell::Int(0));
    row
}

// Sort and deduplicate members per bucket so the conversion digest is independent of SSCAN order.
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
    // Classify bucket sets vs row hashes by Valkey TYPE so bucket names containing ':' are not skipped.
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
    let mut row_keys: Vec<(&str, Vec<u8>)> = Vec::new();
    while !remaining.is_empty() || !row_keys.is_empty() {
        // Rows are read a full batch at a time, whichever buckets they are in.
        while row_keys.len() < BATCH_HASH_COUNT && !remaining.is_empty() {
            let groups = metering_sets(s, sink.lease, remaining, &mut keepalive).await?;
            let (batch, rest) = remaining.split_at(groups.len());
            remaining = rest;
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
        }
        let mut pending = row_keys.as_slice();
        while pending.len() >= BATCH_HASH_COUNT || (remaining.is_empty() && !pending.is_empty()) {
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
                        // Bucket comes from the set name; ignore any "bucket" field or unknown columns.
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
        let read = row_keys.len() - pending.len();
        row_keys.drain(..read);
    }
    t.ignored += unread_rows.len() as u64;
    Ok(())
}

// Independently count saved source rows for verification under a shared lease keepalive.
async fn source_rows<S: Server>(s: &mut S, lease: &str) -> Result<[u64; TAGS], Refusal> {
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
    // EXISTS counts repeated references across buckets, but each member only once per set.
    let mut keys: Vec<Vec<u8>> = Vec::new();
    while !remaining.is_empty() || !keys.is_empty() {
        while keys.len() < PAGE && !remaining.is_empty() {
            let groups = metering_sets(s, lease, remaining, &mut keepalive).await?;
            remaining = &remaining[groups.len()..];
            keys.extend(
                groups
                    .into_iter()
                    .flatten()
                    .filter_map(|m| Some([SAVED, m.strip_prefix(LIVE)?].concat())),
            );
        }
        let whole = if remaining.is_empty() {
            keys.len()
        } else {
            keys.len() - keys.len() % PAGE
        };
        for batch in keys[..whole].chunks(PAGE) {
            let mut exists: Vec<&[u8]> = vec![b"EXISTS"];
            exists.extend(batch.iter().map(Vec::as_slice));
            n[row] += keepalive.count(s, lease, &exists).await?;
        }
        keys.drain(..whole);
    }
    n[usize::from(table::AUDIT)] = keepalive
        .count(s, lease, &[b"ZCARD", b"busbar155:audit"])
        .await?;
    Ok(n)
}

pub(crate) async fn detect<S: Server>(s: &mut S) -> Result<Arm, Refusal> {
    detect_in(s, None).await
}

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
        None => match fresh_walk(s, lease).await? {
            Found::Nothing => return Ok(Arm::Fresh),
            Found::Live => text_e("absent"),
            Found::Saved(key) => refuse(
                Word::Unknown,
                format!(
                    "this db holds the 1.5.5 data an earlier upgrade saved under busbar155:* (e.g. {}), but \
                     busbar:schema and busbar:v4:metadata are gone, so it is not started as a new store: restore \
                     the pre-upgrade backup, or delete busbar155:* if nothing in it is needed, then start 1.6.0 \
                     again; nothing was written",
                    lossy(&key)
                ),
            ),
        },
    };
    // Re-read META before refusing: a peer may have finished migrating between initial GET and legacy reads.
    match get(s, META).await? {
        Some(marker) => verdict(&marker),
        None => Err(refusal),
    }
}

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

// Clients on `db` excluding this connection (`own`), `busbar-1.6` peers,
// and replication links (flags `S` and `M`).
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

async fn release<S: Server>(s: &mut S, token: &str) {
    let eval: [&[u8]; 5] = [b"EVAL", RELEASE, b"1", LOCK, token.as_bytes()];
    // Best-effort release; an unreleased lease expires after 30s.
    let _ = s.call(&eval).await;
}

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

// Whether the dataset in service holds a key the store did not write. The first walk also reconciles the namespace
// indexes and counts, which a dataset written by an early build may lack, and records that it did.
pub(crate) async fn check_dataset<S: Server>(s: &mut S, prefix: &[u8]) -> Result<bool, Refusal> {
    let recorded = [prefix, RECONCILED].concat();
    let repair = get(s, &recorded).await?.is_none();
    if walk_dataset(s, prefix, repair).await? {
        return Ok(true);
    }
    if repair {
        let set: [&[u8]; 3] = [b"SET", &recorded, b"1"];
        s.call(&set).await.map_err(command_err("reconcile"))?;
    }
    Ok(false)
}

fn reconcile_err(fail: Fail) -> Refusal {
    if fail.text.contains("V4_CORRUPT") {
        refuse(Word::Verify, format!("valkey reconcile: {}", fail.text))
    } else {
        command_err("reconcile")(fail)
    }
}

async fn walk_dataset<S: Server>(s: &mut S, prefix: &[u8], repair: bool) -> Result<bool, Refusal> {
    let gen_ns = format!("{}", Hex(&busbar_plugin_sdk::typed::store::GENERATION_NS));
    let count_ns = crate::store::COUNT_NS_HEX.as_bytes();
    let mut cursor = b"0".to_vec();
    let mut total_pages = 0_usize;
    let mut slices = 0_usize;
    let mut namespaces: BTreeSet<Vec<u8>> = BTreeSet::new();
    loop {
        let records = if slices < WALK_SHORT_SLICES {
            WALK_RECORDS
        } else {
            WALK_RECORDS_MAX
        }
        .to_string();
        slices += 1;
        let flag: &[u8] = if repair { b"1" } else { b"0" };
        let mut args: Vec<&[u8]> = Vec::with_capacity(11 + STUBS.len());
        args.extend_from_slice(&[
            b"EVAL".as_slice(),
            WALK_SLICE,
            b"0",
            &cursor,
            prefix,
            gen_ns.as_bytes(),
        ]);
        args.extend_from_slice(&[count_ns, META, LOCK, flag, records.as_bytes()]);
        args.extend_from_slice(&STUBS);
        let items = match s.call(&args).await {
            Ok(Value::Array(items)) if items.len() == 4 => items,
            Ok(other) => {
                return Err(refuse(
                    Word::Store,
                    format!("dataset walk answered {}", other.shape()),
                ));
            }
            Err(fail) => return Err(reconcile_err(fail)),
        };
        let mut iter = items.into_iter();
        let (
            Some(Value::Data(next_cursor)),
            Some(Value::Int(found)),
            Some(Value::Int(pages)),
            Some(Value::Array(ns_list)),
        ) = (iter.next(), iter.next(), iter.next(), iter.next())
        else {
            return Err(refuse(
                Word::Store,
                "dataset walk answered an unexpected row",
            ));
        };
        if found != 0 {
            return Ok(true);
        }
        let pages = usize::try_from(pages).unwrap_or(usize::MAX);
        total_pages = total_pages.saturating_add(pages);
        if total_pages > SCAN_LIMIT {
            return Err(refuse(Word::Limit, "SCAN exceeds the page limit"));
        }
        for item in ns_list {
            let Value::Data(ns) = item else {
                return Err(refuse(
                    Word::Store,
                    "dataset walk answered a non-string namespace",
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
        args.push(count_ns);
        args.extend(chunk.iter().map(Vec::as_slice));
        s.call(&args).await.map_err(reconcile_err)?;
    }
    Ok(false)
}

// Streams batched GETs in SecureVec so only the current page of secrets is retained.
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

async fn get<S: Server>(s: &mut S, key: &[u8]) -> Result<Option<Vec<u8>>, Refusal> {
    let args: [&[u8]; 2] = [b"GET", key];
    match s.call(&args).await {
        Ok(Value::Nil) => Ok(None),
        Ok(Value::Data(value)) => Ok(Some(value)),
        Err(fail) if !fail.text.starts_with("WRONGTYPE") => Err(command_err("GET")(fail)),
        Ok(_) | Err(_) => Err(unread(key, "it is not a string key")),
    }
}

enum Found {
    Nothing,
    Live,
    Saved(Vec<u8>),
}

async fn fresh_walk<S: Server>(s: &mut S, lease: Option<&str>) -> Result<Found, Refusal> {
    let mut cursor = b"0".to_vec();
    let mut live = false;
    for slice in 0..FRESH_SLICES {
        if let Some(lease) = lease.filter(|_| slice > 0 && slice.is_multiple_of(RENEW_PAGES)) {
            renew(s, lease).await?;
        }
        let args: [&[u8]; 5] = [b"EVAL", FRESH_SLICE, b"0", &cursor, LOCK];
        let answer = s.call(&args).await.map_err(command_err("SCAN"))?;
        let shape = answer.shape();
        let row = match answer {
            Value::Array(items) => <[Value; 3]>::try_from(items).ok(),
            _ => None,
        };
        let Some([Value::Data(next), Value::Data(found), Value::Data(saved)]) = row else {
            return Err(refuse(Word::Store, format!("fresh scan answered {shape}")));
        };
        if !saved.is_empty() {
            return Ok(Found::Saved(saved));
        }
        live |= !found.is_empty();
        if next == b"0" {
            return Ok(if live { Found::Live } else { Found::Nothing });
        }
        cursor = next;
    }
    Err(refuse(
        Word::Limit,
        "this db holds more keys than a first open can check within the single-open host step budget; nothing \
         was written: point `url` at a db of busbar's own, or move the unrelated keys out of this one",
    ))
}

#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod tests;
