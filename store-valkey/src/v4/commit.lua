-- STORE-TRANSACTIONS §2.5 M1, one noninterleaved native script. The store knows no writer, epoch,
-- closure or upgrade: core fences, judges and retries.
-- ARGV: 1 metadata (exact), 2 dataset prefix, 3 slot hash key, 4 fingerprint, 5 slot field ('4294967295' =
-- self-fenced), 6 sequence LE8, 7 lower, 8 upper (UTC seconds LE8, or '' where absent), 9 generation record
-- prefix, then: nf, (physical key, expected)*nf for the FENCEs; np, (physical key, expected)*np for the
-- PREDICATEs, expected being '\0' (absent) or '\1'..bytes (exactly); nm, (kind, physical key or prefix, the value
-- as it is stored ('\1'..bytes) or the exact physical key length, namespace hex)*nm for the MUTATIONs, kind 'put',
-- 'delete', 'range' or 'close' (G1: key is the writer's slot hash, deleted after the MSET).
--
-- Step 1: bind to the opened dataset. Slot validation precedes any read: a self-fenced send (slot 4294967295)
-- carries sequence 0 and touches no slot row; a queue slot is canonical decimal below 65536 with a sequence of at
-- least 1. Anything else is refused untouched.
if get(KEYS[1])~=ARGV[1] then return {'corrupt'} end
local fenced_self=ARGV[5]=='4294967295'
if fenced_self then
    if ARGV[6]~=zero then return {'refused'} end
elseif #ARGV[5]<1 or #ARGV[5]>5 or not string.match(ARGV[5],'^%d+$')
    or (#ARGV[5]>1 and string.sub(ARGV[5],1,1)=='0') or tonumber(ARGV[5])>=65536
    or #ARGV[6]~=8 or ARGV[6]==zero then return {'refused'} end
-- Step 2, the slot row: 'BVS1' || seq LE8 || fp32 || verdict u8 || observed LE8. A lower sequence is STALE, an
-- equal one replays its recorded verdict or is an OPID_CONFLICT; neither writes anything.
if not fenced_self then
    local kind=redis.call('TYPE',ARGV[3]).ok
    if kind~='none' and kind~='hash' then error('V4_CORRUPT') end
    local row=redis.call('HGET',ARGV[3],ARGV[5])
    if row then
        if #row~=53 or string.sub(row,1,4)~='BVS1' then return {'corrupt'} end
        local order=cmp(ARGV[6],string.sub(row,5,12))
        if order<0 then return {'stale',now()} end
        if order==0 then
            if string.sub(row,13,44)~=ARGV[4] then return {'opconflict',now()} end
            local verdict,observed=string.byte(row,45),string.sub(row,46,53)
            if verdict==1 then return {'applied',observed} end
            if verdict==2 then return {'condition',observed} end
            if verdict==3 then return {'time',observed} end
            return {'corrupt'}
        end
    end
end
-- Every evaluated verdict, conflicts included, is recorded; self-fenced sends hold no row. Verdicts are the
-- SDK's slot::Verdict codes (1 applied, 2 conflict, 3 time guard) and the value is byte for byte
-- slot::SlotRow::encode_packed.
local function record(verdict,at)
    if not fenced_self then
        redis.call('HSET',ARGV[3],ARGV[5],'BVS1'..ARGV[6]..ARGV[4]..string.char(verdict)..at)
    end
end
-- One condition against the pre-mutation state: a record under the generation prefix is read as that
-- namespace's generation counter. An expected '\1'..bytes is exactly a present record as it is stored.
local function holds(k,e)
    local old
    if string.sub(k,1,#ARGV[9])==ARGV[9] then
        old=generation(k); old=old and string.char(1)..old
    else
        old=stored(k)
    end
    if e==string.char(0) then return old==nil end
    return old==e
end
local i=10
local nf=tonumber(ARGV[i]); i=i+1
local fenced=false
for f=1,nf do
    if not holds(ARGV[i],ARGV[i+1]) then fenced=true end
    i=i+2
end
-- Step 3: fences. Any failure answers FENCED and writes nothing, not even the slot row.
if fenced then return {'fenced',now()} end
local n=now()
-- Step 4: the time guard, then the predicates, are the verdict.
if not permits(n,ARGV[7],ARGV[8]) then record(3,n); return {'time',n} end
local np=tonumber(ARGV[i]); i=i+1
for p=1,np do
    if not holds(ARGV[i],ARGV[i+1]) then record(2,n); return {'condition',n} end
    i=i+2
end
-- Step 5: stage every effect against the pre-mutation state, in order (a later effect on a key replaces an
-- earlier one; a range selects its keys from the namespace index now), then remove deleted keys, publish the
-- puts with one MSET, keep the namespace indexes exact, drop closed writers' slot rows and record the slot
-- row last. A range walks only the index members under its prefix, never the keyspace.
local nm=tonumber(ARGV[i]); i=i+1
local base=ARGV[2]
local staged,order,present,spaces,closed={},{},{},{},{}
-- Keys a put of this commit staged that were absent before it: the only ones a later range finds outside the index.
local fresh={}
local function stage(k,v,indexed)
    if staged[k]==nil then
        order[#order+1]=k
        present[k]=stored(k)~=nil
    end
    -- A put after a delete of the same key counts too (a repeat only costs a second look).
    if v and not present[k] then fresh[#fresh+1]=k end
    -- Index membership is a claim about the pre-mutation state, even when this key was staged earlier.
    if indexed and not present[k] then error('V4_CORRUPT') end
    staged[k]=v
end
for m=1,nm do
    local kind,k,v,ns=ARGV[i],ARGV[i+1],ARGV[i+2],ARGV[i+3]; i=i+4
    if string.sub(k,1,#ARGV[9])==ARGV[9] then return {'refused'} end
    if kind=='put' then
        -- The value arrives as it is stored (tagged present), so it is never copied to add the tag.
        if string.byte(v,1)~=1 then return {'refused'} end
        stage(k,v)
    elseif kind=='delete' then
        stage(k,false)
    elseif kind=='range' then
        local p=string.sub(k,#base+36); local width=tonumber(v)-#base-35
        for _,h in ipairs(members(base..'i:'..ns,'['..p,'('..p..'g')) do
            if #h%2~=0 or not string.match(h,'^[0-9a-f]*$') then return {'corrupt'} end
            if #h==width then
                local at=base..'r:'..ns..':'..h
                stage(at,false,true)
            end
        end
        -- In order: a key an earlier mutation of this commit put, not yet in the index, is in the range too.
        local length=tonumber(v)
        for _,sk in ipairs(fresh) do
            if staged[sk] and #sk==length and string.sub(sk,1,#k)==k then staged[sk]=false end
        end
    elseif kind=='close' then
        closed[#closed+1]=k
    else return {'refused'} end
    spaces[ns]=true
end
local writes,adds,drops={},{},{}
local function put(k,v) writes[#writes+1]=k; writes[#writes+1]=v end
local function add_index(k) adds[#adds+1]={index_of(base,k)} end
for _,k in ipairs(order) do
    if staged[k] then
        put(k,staged[k]); if not present[k] then add_index(k) end
    elseif present[k] then
        local idx,h=index_of(base,k)
        drops[#drops+1]={idx,h,k}
    end
end
for ns,_ in pairs(spaces) do
    local k=ARGV[9]..ns; local old=generation(k)
    local bumped=inc(old or zero); if not bumped then return {'refused'} end
    put(k,string.char(1)..bumped)
    if not old then add_index(k) end
end
-- ZADD and ZREM must not discover a wrong-type index after the slot row or MSET is
-- published. Check each affected index once against the pre-publication state.
local checked_indexes={}
local function check_index(k)
    if checked_indexes[k] then return end
    local kind=redis.call('TYPE',k).ok
    if kind~='none' and kind~='zset' then error('V4_CORRUPT') end
    checked_indexes[k]=true
end
for _,a in ipairs(adds) do check_index(a[1]) end
for _,d in ipairs(drops) do check_index(d[1]) end
-- No authoritative write has occurred. Stage the slot bytes, reply and complete MSET arguments before
-- publication. Tail calls avoid unpack's stack cap; native command allocation and crash recovery still require
-- separate qualification.
local applied={'applied',n}
local write_count,close_count=#writes,#closed
local self_closed=false
if not fenced_self then
    for j=1,close_count do
        if closed[j]==ARGV[3] then self_closed=true; break end
    end
end
local packed
if not fenced_self and not self_closed then packed='BVS1'..ARGV[6]..ARGV[4]..string.char(1)..n end
local function emit(i, ...)
    if i==0 then
        -- Exact command/argument checks preserve ACL selector correlation. Check EVERY publication
        -- command actually executed by this commit before writing; a self-closing commit skips HSET
        -- and must not require HSET permission in preflight.
        if not fenced_self and not self_closed and not redis.acl_check_cmd('HSET',ARGV[3],ARGV[5],packed) then
            error('NOPERM store publication HSET denied')
        end
        if write_count>0 and not redis.acl_check_cmd('MSET',...) then
            error('NOPERM store publication MSET denied')
        end
        for _,a in ipairs(adds) do
            if not redis.acl_check_cmd('ZADD',a[1],'0',a[2]) then error('NOPERM store publication ZADD denied') end
        end
        for _,d in ipairs(drops) do
            if not redis.acl_check_cmd('ZREM',d[1],d[2]) or not redis.acl_check_cmd('DEL',d[3]) then
                error('NOPERM store publication record removal denied')
            end
        end
        for j=1,close_count do
            if not redis.acl_check_cmd('DEL',closed[j]) then
                error('NOPERM store publication DEL denied')
            end
        end
        -- Reclaim deleted keys first, then publish MSET payloads/generations and ZADD indexes, drop
        -- closed writers' slot hashes, and record the slot verdict strictly last (omitting HSET when
        -- this commit closed its own writer slot hash). Placing the slot marker last avoids recording
        -- Verdict::Applied ahead of an unexpected publication failure, though Valkey Lua scripts do
        -- not roll back prior writes and Valkey 8.1.1's scriptVerifyOOM stops rejecting allocating
        -- commands once a script is write-dirty (native OOM/failure recovery still requires separate
        -- qualification).
        for _,d in ipairs(drops) do redis.call('ZREM',d[1],d[2]); redis.call('DEL',d[3]) end
        if write_count>0 then redis.call('MSET',...) end
        for _,a in ipairs(adds) do redis.call('ZADD',a[1],'0',a[2]) end
        for j=1,close_count do redis.call('DEL',closed[j]) end
        if not fenced_self and not self_closed then redis.call('HSET',ARGV[3],ARGV[5],packed) end
        return applied
    end
    if i<128 then return emit(i-2,writes[i-1],writes[i],...) end
    return emit(i-128,writes[i-127],writes[i-126],writes[i-125],writes[i-124],writes[i-123],writes[i-122],writes[i-121],writes[i-120],writes[i-119],writes[i-118],writes[i-117],writes[i-116],writes[i-115],writes[i-114],writes[i-113],writes[i-112],writes[i-111],writes[i-110],writes[i-109],writes[i-108],writes[i-107],writes[i-106],writes[i-105],writes[i-104],writes[i-103],writes[i-102],writes[i-101],writes[i-100],writes[i-99],writes[i-98],writes[i-97],writes[i-96],writes[i-95],writes[i-94],writes[i-93],writes[i-92],writes[i-91],writes[i-90],writes[i-89],writes[i-88],writes[i-87],writes[i-86],writes[i-85],writes[i-84],writes[i-83],writes[i-82],writes[i-81],writes[i-80],writes[i-79],writes[i-78],writes[i-77],writes[i-76],writes[i-75],writes[i-74],writes[i-73],writes[i-72],writes[i-71],writes[i-70],writes[i-69],writes[i-68],writes[i-67],writes[i-66],writes[i-65],writes[i-64],writes[i-63],writes[i-62],writes[i-61],writes[i-60],writes[i-59],writes[i-58],writes[i-57],writes[i-56],writes[i-55],writes[i-54],writes[i-53],writes[i-52],writes[i-51],writes[i-50],writes[i-49],writes[i-48],writes[i-47],writes[i-46],writes[i-45],writes[i-44],writes[i-43],writes[i-42],writes[i-41],writes[i-40],writes[i-39],writes[i-38],writes[i-37],writes[i-36],writes[i-35],writes[i-34],writes[i-33],writes[i-32],writes[i-31],writes[i-30],writes[i-29],writes[i-28],writes[i-27],writes[i-26],writes[i-25],writes[i-24],writes[i-23],writes[i-22],writes[i-21],writes[i-20],writes[i-19],writes[i-18],writes[i-17],writes[i-16],writes[i-15],writes[i-14],writes[i-13],writes[i-12],writes[i-11],writes[i-10],writes[i-9],writes[i-8],writes[i-7],writes[i-6],writes[i-5],writes[i-4],writes[i-3],writes[i-2],writes[i-1],writes[i-0],...)
end
return emit(write_count)
