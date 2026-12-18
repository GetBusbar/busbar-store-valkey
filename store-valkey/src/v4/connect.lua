-- KEYS[1] metadata; ARGV[1] proposed exact metadata; ARGV[2] the generation namespace hex (its records are checked).
-- Answers {'metadata', marker} when this script itself checked the whole keyspace (a fresh one it initialized, a
-- format-1 dataset it indexed), {'bound', marker} when it only read the marker, {'refused'} otherwise.
-- The store's own upgrade (src/migrate.rs) has already run: a 1.5.5 keyspace is converted and the marker written,
-- or the keyspace is fresh. This script only binds to the dataset the marker names, or initializes a fresh one.
-- Marker format 2 is the indexed dataset (common.lua's namespace index, no tombstones). A format-1 dataset of the
-- current physical version is brought to format 2 here, once, in this one atomic step (ARC-5 self-migration):
-- every tombstone removed, every present record indexed, then the marker rewritten. A crash before the step
-- leaves format 1 and the next open redoes it; after it, the marker names format 2 and nothing is redone. A node
-- still running format 1 is fenced: every script it sends binds to the old marker bytes and is refused.
local gen_ns=ARGV[2]
local COUNT_NS='6275736261722e636e742e7631000000'
local function hex(s)
    return (string.gsub(s,'.',function(c) return string.format('%02x',string.byte(c)) end))
end
local function keys(pattern,index_prefix)
    local out,indexes,seen,cursor,pages={},{},{},'0',0
    repeat
        if pages>=1000000 then error('V4_RESOURCE') end
        pages=pages+1
        local page=redis.call('SCAN',cursor,'MATCH',pattern,'COUNT',1000); cursor=page[1]
        for _,k in ipairs(page[2]) do
            if string.sub(k,1,7)~='busbar:' then error('V4_CORRUPT') end
            if not seen[k] then
                seen[k]=true
                if index_prefix and string.sub(k,1,#index_prefix)==index_prefix then
                    indexes[#indexes+1]=k
                else
                    if #out>=1000000 then error('V4_RESOURCE') end
                    out[#out+1]=k
                end
            end
        end
    until cursor=='0'
    return out,indexes
end
local indexed='BSP4'..string.char(2,0,0,0)
local unindexed='BSP4'..string.char(1,0,0,0)
local existing=get(KEYS[1])
if existing then
    local format=string.sub(existing,1,8)
    if #existing~=64 or (format~=indexed and format~=unindexed) then return {'refused'} end
    -- An indexed dataset, and one of another physical version (refused by the open), only binds here: this script
    -- never walks a keyspace that is already in service, which would hold every other node's commits behind it
    -- for as long as the keyspace is large. The open looks for keys no store of this dataset wrote itself, a page
    -- at a time (src/migrate.rs `foreign`), with the same refusal.
    if format==indexed or string.sub(existing,57,60)~=string.sub(ARGV[1],57,60) then
        return {'bound',existing}
    end
    -- A format-1 dataset of this physical version, once: checked and indexed in this one atomic step.
    local prefix='busbar:v4:{'..hex(string.sub(existing,9,24))..'}:'
    -- The poison's stubs under 1.5.5's names (src/migrate.rs), each holding the sentinel.
    local stubs={['busbar:schema']=true,['busbar:revision']=true,['busbar:denylist']=true,['busbar:audit']=true}
    local all,indexes=keys('busbar:*',prefix..'i:')
    local tombstones,old_counts,to_index,counts={},{},{},{}
    for _,k in ipairs(all) do
        -- Records, namespace indexes and per-writer slot-row hashes are a current dataset's keys. Receipt keys
        -- ('o:') are admitted here only so a receipt-era dataset reaches the explained physical-version refusal.
        local family=string.sub(k,1,#prefix+2)
        local stub=stubs[k] and redis.call('TYPE',k).ok=='string' and redis.call('GET',k)=='busbar-1.6'
        -- The migration lease is a store key too: a peer booting beside this one holds it briefly.
        if k~=KEYS[1] and k~='busbar:migrate:lock' and not stub and family~=prefix..'r:' and family~=prefix..'i:'
            and family~=prefix..'s:' and family~=prefix..'o:' then return {'refused'} end
        -- Every record is checked before the first write: a script that errors keeps what it already wrote. Its key
        -- is whole bytes of hex (as scan.lua reads it), its value a tombstone or tagged present, a generation 9 bytes.
        if family==prefix..'r:' then
            local name=string.sub(k,#prefix+3)
            if redis.call('TYPE',k).ok~='string'
                or not string.match(name,'^'..string.rep('[0-9a-f]',32)..':[0-9a-f]*$') or (#name-33)%2~=0 then
                error('V4_CORRUPT')
            end
            local v=redis.call('GET',k)
            local ns=string.sub(name,1,32)
            if v==string.char(0) then
                tombstones[#tombstones+1]=k
            else
                if string.byte(v,1)~=1 then error('V4_CORRUPT') end
                if ns==gen_ns and (#v~=9 or string.sub(v,2)==zero) then error('V4_CORRUPT') end
                if ns==COUNT_NS then
                    local cnt=tonumber(string.sub(v,2))
                    if not cnt or cnt<0 or cnt%1~=0 then error('V4_CORRUPT') end
                    old_counts[#old_counts+1]=k
                else
                    local idx,h=index_of(prefix,k)
                    to_index[#to_index+1]={idx,h}
                    if ns~=gen_ns then
                        counts[ns]=(counts[ns] or 0)+1
                    end
                end
            end
        end
    end
    local upgraded=indexed..string.sub(existing,9)
    -- Preflight every write command ACL before mutating any index or deleting tombstones.
    for _,k in ipairs(indexes) do
        if not redis.acl_check_cmd('DEL',k) then return redis.error_reply('NOPERM store upgrade DEL denied') end
    end
    for _,k in ipairs(old_counts) do
        if not redis.acl_check_cmd('DEL',k) then return redis.error_reply('NOPERM store upgrade DEL denied') end
    end
    for _,k in ipairs(tombstones) do
        if not redis.acl_check_cmd('DEL',k) then return redis.error_reply('NOPERM store upgrade DEL denied') end
    end
    for _,entry in ipairs(to_index) do
        if not redis.acl_check_cmd('ZADD',entry[1],'0',entry[2]) then
            return redis.error_reply('NOPERM store upgrade ZADD denied')
        end
    end
    local cnt_idx=prefix..'i:'..COUNT_NS
    for ns,cnt in pairs(counts) do
        local c_key=prefix..'r:'..COUNT_NS..':'..ns
        if not redis.acl_check_cmd('SET',c_key,string.char(1)..tostring(cnt)) then
            return redis.error_reply('NOPERM store upgrade SET denied')
        end
        if not redis.acl_check_cmd('ZADD',cnt_idx,'0',ns) then
            return redis.error_reply('NOPERM store upgrade ZADD denied')
        end
    end
    if not redis.acl_check_cmd('SET',KEYS[1],upgraded) then
        return redis.error_reply('NOPERM store upgrade SET denied')
    end
    for _,k in ipairs(indexes) do redis.call('DEL',k) end
    for _,k in ipairs(old_counts) do redis.call('DEL',k) end
    for _,k in ipairs(tombstones) do redis.call('DEL',k) end
    for _,entry in ipairs(to_index) do redis.call('ZADD',entry[1],0,entry[2]) end
    for ns,cnt in pairs(counts) do
        redis.call('SET',prefix..'r:'..COUNT_NS..':'..ns,string.char(1)..tostring(cnt))
        redis.call('ZADD',cnt_idx,0,ns)
    end
    redis.call('SET',KEYS[1],upgraded)
    return {'metadata',upgraded}
end
-- A fresh name must never silently detach old or partially initialized data.
local all=keys('busbar:*')
if #all~=0 then return {'refused'} end
redis.call('MSET',KEYS[1],ARGV[1])
return {'metadata',ARGV[1]}
