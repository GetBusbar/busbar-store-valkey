-- STORE-TRANSACTIONS §2.5 M1, one noninterleaved native script. The store knows no writer, epoch,
-- closure or upgrade: core fences, judges and retries.
-- ARGV: 1 metadata (exact), 2 dataset prefix, 3 slot hash key, 4 fingerprint, 5 slot field ('4294967295' =
-- self-fenced), 6 sequence LE8, 7 lower, 8 upper (UTC seconds LE8, or '' where absent), 9 generation record
-- prefix, then: nf, (physical key, expected)*nf for the FENCEs; np, (physical key, expected)*np for the
-- PREDICATEs, expected being '\0' (absent) or '\1'..bytes (exactly); nm, (kind, physical key or prefix, the value
-- as it is stored ('\1'..bytes) or the exact physical key length, namespace hex)*nm for the MUTATIONs, kind 'put',
-- 'delete', 'range' or 'close' (G1: key is the writer's slot hash, deleted after the MSET).
-- 'capacity' replaces a PUT that cannot fit a continued scan page. Its key and value are omitted.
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
        local stored_seq=string.sub(row,5,12)
        local stored_verdict=string.byte(row,45)
        if stored_seq==zero or (stored_verdict~=1 and stored_verdict~=2 and stored_verdict~=3) then
            return {'corrupt'}
        end
        local order=cmp(ARGV[6],stored_seq)
        if order<0 then return {'stale',now()} end
        if order==0 then
            if string.sub(row,13,44)~=ARGV[4] then return {'opconflict',now()} end
            local observed=string.sub(row,46,53)
            if stored_verdict==1 then return {'applied',observed} end
            if stored_verdict==2 then return {'condition',observed} end
            if stored_verdict==3 then return {'time',observed} end
            return {'corrupt'}
        end
    end
end
-- Every evaluated verdict, conflicts included, is recorded; self-fenced sends hold no row. Verdicts are the
-- SDK's slot::Verdict codes (1 applied, 2 conflict, 3 time guard) and the value is byte for byte
-- slot::SlotRow::encode_packed.
local function record(verdict,at)
    if not fenced_self then
        if not redis.acl_check_cmd('HSET',ARGV[3],ARGV[5],'x') then
            error('NOPERM store publication HSET denied')
        end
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
local COUNT_NS='6275736261722e636e742e7631000000'
local staged,order,present,spaces,rec_spaces,range_ns,closed={},{},{},{},{},{},{}
-- A range reads the index a page at a time, and the keys all of this commit's ranges select from it are capped:
-- an oversized range is refused (V4_RESOURCE) before any write, never staged whole in the script.
local RANGE_PAGE,RANGE_KEYS=1024,1000000
local RANGE_EXAMINED=2000000
local ranged,examined=0,0
-- The mutation number of each key's last put.
local put_at={}
-- Every range by the exact key length it selects, then by its prefix length: prefix -> its last mutation number.
local ranges={}
local function stage(k,v,indexed)
    if staged[k]==nil then
        order[#order+1]=k
        present[k]=has_record(k)
    end
    -- Index membership is a claim about the pre-mutation state, even when this key was staged earlier.
    if indexed and not present[k] then error('V4_CORRUPT') end
    staged[k]=v
end
for m=1,nm do
    local kind,k,v,ns=ARGV[i],ARGV[i+1],ARGV[i+2],ARGV[i+3]; i=i+4
    if kind=='capacity' then return {'capacity',n} end
    if string.sub(k,1,#ARGV[9])==ARGV[9]
        or string.sub(k,1,#base+35)==base..'r:'..COUNT_NS..':' then return {'refused'} end
    if kind=='put' then
        -- The value arrives as it is stored (tagged present), so it is never copied to add the tag.
        if string.byte(v,1)~=1 then return {'refused'} end
        stage(k,v); put_at[k]=m; rec_spaces[ns]=true
    elseif kind=='delete' then
        stage(k,false); rec_spaces[ns]=true
    elseif kind=='range' then
        range_ns[ns]=true; rec_spaces[ns]=true
        local length=tonumber(v)
        local p=string.sub(k,#base+36); local width=length-#base-35
        local idx,lo,hi=base..'i:'..ns,'['..p,'('..p..'g'
        -- A member longer than the width is skipped with every member sharing its first `width` hex digits
        -- (they sort together, before that prefix..'g'); the page after a skip starts small, so it wastes little.
        local limit=RANGE_PAGE
        while width>=0 do
            local page=members(idx,lo,hi,limit)
            local skip
            for _,h in ipairs(page) do
                examined=examined+1
                if examined>RANGE_EXAMINED then error('V4_RESOURCE') end
                if #h%2~=0 or not string.match(h,'^[0-9a-f]*$') then return {'corrupt'} end
                if #h==width then
                    ranged=ranged+1
                    if ranged>RANGE_KEYS then error('V4_RESOURCE') end
                    stage(base..'r:'..ns..':'..h,false,true)
                elseif #h>width then
                    skip=string.sub(h,1,width); break
                end
            end
            if skip then lo='['..skip..'g'; limit=math.min(16,RANGE_PAGE)
            elseif #page<limit then break
            else lo='('..page[#page]; limit=math.min(2*limit,RANGE_PAGE) end
        end
        -- A key an earlier put of this commit staged, not yet in the index, is in the range too: settled once
        -- every mutation is staged, by the last range after that key's last put.
        local widths=ranges[length]
        if not widths then widths={}; ranges[length]=widths end
        local at=widths[#k]
        if not at then at={}; widths[#k]=at end
        at[k]=m
    elseif kind=='close' then
        closed[#closed+1]=k
    else return {'refused'} end
    spaces[ns]=true
end
-- In order: every surviving staged put (whether fresh or a pre-existing record missing from the index)
-- is deleted by a range of a later mutation that selects it (its exact length and one of its prefixes);
-- a put after that range keeps it.
for _,sk in ipairs(order) do
    local widths=ranges[#sk]
    if staged[sk] and put_at[sk] and widths then
        for w,at in pairs(widths) do
            local r=at[string.sub(sk,1,w)]
            if r and r>put_at[sk] then staged[sk]=false; break end
        end
    end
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
-- Validate namespace index completeness for any range delete: if a namespace index is missing
-- members that this commit itself did not explicitly touch, a range delete would leave orphaned records.
local count_expected,touched_unindexed,delta_ns={},{},{}
for ns,_ in pairs(rec_spaces) do
    check_index(base..'i:'..ns)
    local c_raw=stored(base..'r:'..COUNT_NS..':'..ns)
    if c_raw~=nil then
        local cnt=tonumber(string.sub(c_raw,2))
        if not cnt or cnt<0 or cnt%1~=0 then error('V4_CORRUPT') end
        count_expected[ns]=cnt
    end
    touched_unindexed[ns]=0
end
for _,k in ipairs(order) do
    local ns=string.sub(k,#base+3,#base+34)
    local h=string.sub(k,#base+36)
    if present[k] and not redis.call('ZSCORE',base..'i:'..ns,h) then
        touched_unindexed[ns]=(touched_unindexed[ns] or 0)+1
    end
    local was=present[k] and 1 or 0
    local will=staged[k] and 1 or 0
    delta_ns[ns]=(delta_ns[ns] or 0)+(will-was)
end
for ns,_ in pairs(range_ns) do
    local exp=count_expected[ns]
    if exp~=nil then
        local zc=redis.call('ZCARD',base..'i:'..ns)
        if exp-zc~=touched_unindexed[ns] then return {'corrupt'} end
    end
end
local writes,adds,drops={},{},{}
local function put(k,v) writes[#writes+1]=k; writes[#writes+1]=v end
local function add_index(k) adds[#adds+1]={index_of(base,k)} end
-- Every surviving put is indexed, present or not: ZADD of a member already at score 0 changes nothing, and a
-- present record whose member went missing is made scan-visible again instead of staying invisible to scans.
for _,k in ipairs(order) do
    if staged[k] then
        put(k,staged[k]); add_index(k)
    elseif present[k] then
        local idx,h=index_of(base,k)
        drops[#drops+1]={idx,h,k}
    end
end
for ns,_ in pairs(rec_spaces) do
    local c_key=base..'r:'..COUNT_NS..':'..ns
    local exp=count_expected[ns]
    local d=delta_ns[ns] or 0
    if exp~=nil then
        if d~=0 then
            local nc=exp+d
            if nc<0 then error('V4_CORRUPT') end
            if nc>0 then
                put(c_key,string.char(1)..tostring(nc))
                add_index(c_key)
            else
                local idx,h=index_of(base,c_key)
                drops[#drops+1]={idx,h,c_key}
            end
        end
    else
        local zc=redis.call('ZCARD',base..'i:'..ns)
        local nc=zc+(touched_unindexed[ns] or 0)+d
        if nc>0 then
            put(c_key,string.char(1)..tostring(nc))
            add_index(c_key)
        end
    end
end
for ns,_ in pairs(spaces) do
    local k=ARGV[9]..ns; local old=generation(k)
    local bumped=inc(old or zero); if not bumped then return {'refused'} end
    put(k,string.char(1)..bumped)
    add_index(k)
end
for _,a in ipairs(adds) do check_index(a[1]) end
for _,d in ipairs(drops) do check_index(d[1]) end
-- No authoritative write has occurred. Stage the slot bytes and reply before publication. The MSET arguments go in
-- chunks of whole key/value pairs, each argument copied once by one unpack (well under its C stack limit) whatever
-- the commit's size. Only a script's first write is refused under the `noeviction` OOM check, so the first chunk
-- is where such a refusal lands, before any mutation. Native command allocation and crash recovery still require
-- separate qualification.
local MSET_CHUNK=4000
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
-- Exact command/argument checks preserve ACL selector correlation. Check EVERY publication
-- command actually executed by this commit before writing; a self-closing commit skips HSET
-- and must not require HSET permission in preflight.
if not fenced_self and not self_closed and not redis.acl_check_cmd('HSET',ARGV[3],ARGV[5],packed) then
    error('NOPERM store publication HSET denied')
end
for a=1,write_count,MSET_CHUNK do
    if not redis.acl_check_cmd('MSET',unpack(writes,a,math.min(a+MSET_CHUNK-1,write_count))) then
        error('NOPERM store publication MSET denied')
    end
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
-- Publish allocating writes (MSET payloads/generations and ZADD indexes) before deleting
-- keys so Valkey's `noeviction` OOM check still refuses before any mutation on mixed
-- delete+put commits, then reclaim deleted keys and closed writers' slot hashes, and record
-- the slot verdict strictly last (omitting HSET when this commit closed its own writer slot
-- hash). Placing the slot marker last avoids recording Verdict::Applied ahead of an
-- unexpected publication failure, though Valkey Lua scripts do not roll back prior writes.
for a=1,write_count,MSET_CHUNK do
    redis.call('MSET',unpack(writes,a,math.min(a+MSET_CHUNK-1,write_count)))
end
for _,a in ipairs(adds) do redis.call('ZADD',a[1],'0',a[2]) end
for _,d in ipairs(drops) do redis.call('ZREM',d[1],d[2]); redis.call('DEL',d[3]) end
for j=1,close_count do redis.call('DEL',closed[j]) end
if not fenced_self and not self_closed then redis.call('HSET',ARGV[3],ARGV[5],packed) end
return applied
