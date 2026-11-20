-- Every helper below is read-only. A script writes only once its verdict is decided.
local zero = string.rep(string.char(0), 8)
local function cmp(a,b)
    for i=8,1,-1 do
        local x,y=string.byte(a,i),string.byte(b,i)
        if x<y then return -1 elseif x>y then return 1 end
    end
    return 0
end
local function inc(a)
    local t,carry={},1
    for i=1,8 do local n=string.byte(a,i)+carry; t[i]=string.char(n%256); carry=math.floor(n/256) end
    if carry~=0 then return nil end
    return table.concat(t)
end
local function get(k)
    local kind=redis.call('TYPE',k).ok
    if kind=='none' then return nil end
    if kind~='string' then error('V4_CORRUPT') end
    return redis.call('GET',k)
end
-- A record as it is stored: its tag (1 = present; format 2 keeps no tombstone), then its value. nil when absent.
-- The stored bytes are handed on as they are: a script that only tests, compares or returns a record never copies
-- its value to drop the tag.
local function stored(k)
    local v=get(k)
    if v and string.byte(v,1)~=1 then error('V4_CORRUPT') end
    return v
end
local function generation(k)
    local v=stored(k)
    if not v then return nil end
    if #v~=9 or string.sub(v,2)==zero then error('V4_CORRUPT') end
    return string.sub(v,2)
end
local function hex(s)
    return (string.gsub(s,'.',function(c) return string.format('%02x',string.byte(c)) end))
end
-- Hex pairs to their bytes (`string.gsub(h,'..',unhex)`): each pair is decoded once per script, then looked up.
local unhex=setmetatable({},{__index=function(t,s) local c=string.char(tonumber(s,16)); t[s]=c; return c end})
local function keys(pattern)
    local out,seen,cursor={},{},'0'
    repeat
        local page=redis.call('SCAN',cursor,'MATCH',pattern,'COUNT',1000); cursor=page[1]
        for _,k in ipairs(page[2]) do if not seen[k] then seen[k]=true; out[#out+1]=k end end
    until cursor=='0'
    return out
end
-- The namespace index: one sorted set per namespace, `<prefix>i:<namespace hex>`, holding the key hex of every
-- record present under `<prefix>r:<namespace hex>:` (all at score 0, so lexicographic order is key order). Every
-- script that writes or removes a record keeps it exact in the same atomic step, so range work walks only the
-- members it matches.
local function index_of(base,k)
    return base..'i:'..string.sub(k,#base+3,#base+34),string.sub(k,#base+36)
end
local function members(idx,lo,hi,limit)
    local kind=redis.call('TYPE',idx).ok
    if kind=='none' then return {} end
    if kind~='zset' then error('V4_CORRUPT') end
    if limit then return redis.call('ZRANGEBYLEX',idx,lo,hi,'LIMIT',0,limit) end
    return redis.call('ZRANGEBYLEX',idx,lo,hi)
end
-- The server's clock, UTC seconds, LE8.
local function now()
    local n=tonumber(redis.call('TIME')[1]); if not n then error('V4_CORRUPT') end
    local t={}
    for i=1,8 do t[i]=string.char(n%256); n=math.floor(n/256) end
    return table.concat(t)
end
local function permits(n,lower,upper)
    return (lower=='' or cmp(n,lower)>=0) and (upper=='' or cmp(n,upper)<0)
end
-- A length, LE32: what precedes each packed value of an answer.
local function le32(n)
    if n>=4294967296 then error('V4_RESOURCE') end
    return string.char(n%256,math.floor(n/256)%256,math.floor(n/65536)%256,math.floor(n/16777216))
end
