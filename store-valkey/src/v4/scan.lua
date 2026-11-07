-- meta, prefix, generation address, expected generation, allow change, cursor,
-- max items, max bytes, namespace record prefix, raw prefix hex, has cursor, reply budget, answer limit.
-- The page is read from the namespace index in key order: the members under the prefix, after the cursor when
-- continued, one more than the page holds (so a full page knows whether more remain). Every member is a present
-- record; one that is not is corruption.
-- The answer packs each row as its key behind its length (LE32), then the record as it is stored (its tag, then
-- its value) behind its length.
-- A page also ends where either reply limit is full, with the continuation that follows its last row: the RESP
-- reply (the reply budget, framing included) and the answer the store writes from it (the answer limit: SCAN_DONE,
-- one ROW record per row and NEXT, each an 8-byte record head and its body padded to 8). Only a row that no page
-- can hold, with its continuation, fails the scan.
if get(KEYS[1])~=ARGV[1] then return {'corrupt'} end
local generation=generation(ARGV[3]) or zero
if ARGV[4]~='' and ARGV[5]~='1' and generation~=ARGV[4] then return {'stale',generation} end
local p=ARGV[10]
local lo='['..p
-- Byte order, as ZRANGEBYLEX orders: Lua's string comparison follows the server's collation locale.
local function at_or_after(a,b)
    for i=1,math.min(#a,#b) do
        local x,y=string.byte(a,i),string.byte(b,i)
        if x~=y then return x>y end
    end
    return #a>=#b
end
if ARGV[11]=='1' and at_or_after(ARGV[6],p) then lo='('..ARGV[6] end
local idx=ARGV[2]..'i:'..string.sub(ARGV[9],#ARGV[2]+3,#ARGV[2]+34)
local out,bytes,count,last,more={},0,0,'',false
local packed,budget=0,tonumber(ARGV[12])
local maxitems,maxbytes=tonumber(ARGV[7]),tonumber(ARGV[8])
local outmax=tonumber(ARGV[13])
-- One answer record of an n-byte body: its head, then the body padded to 8 (the SDK's record_size).
local function rec(n) return 8*math.ceil((8+n)/8) end
-- The exact five-bulk RESP reply of a page packing b bytes with an n-byte continuation.
local function frame(b,n)
    return 4+reply_bulk_bytes(4)+reply_bulk_bytes(8)+reply_bulk_bytes(b)+reply_bulk_bytes(n)+reply_bulk_bytes(1)
end
-- The answer so far: SCAN_DONE (16-byte body), then each row's ROW record.
local room=rec(16)
-- Hex pairs to their bytes (`string.gsub(h,'..',unhex)`): each pair is decoded once per script, then looked up.
local unhex=setmetatable({},{__index=function(t,s) local c=string.char(tonumber(s,16)); t[s]=c; return c end})
-- Bound index materialization independently of maxitems: a small byte page must not first
-- allocate every matching member. Fetch one lookahead beyond the remaining row allowance.
while true do
    local limit=math.min(128,maxitems-count+1)
    local page=members(idx,lo,'('..p..'g',limit)
    for _,h in ipairs(page) do
        if #h%2~=0 or not string.match(h,'^[0-9a-f]*$') then return {'corrupt'} end
        -- The lookahead member only says that more remain: its record is not read.
        if count>=maxitems then more=true; break end
        local v=stored(ARGV[9]..h)
        if v==nil then error('V4_CORRUPT') end
        local keybytes=#h/2
        local size=keybytes+#v-1
        if bytes+size>maxbytes then
            if count==0 then return {'refused'} end
            more=true; break
        end
        -- Caller maxbytes counts only key/value bytes. Both reply limits are checked before the row is kept: the
        -- packed row (both length prefixes, the key and the stored record) within the exact RESP frame, and its
        -- ROW record (RowRec, key, value) within the answer.
        local size_packed=8+keybytes+#v
        local row_room=rec(8+keybytes+#v-1)
        if frame(packed+size_packed,0)>budget or row_room>outmax-room then
            if count==0 then error('V4_REPLY_BUDGET') end
            more=true; break
        end
        packed=packed+size_packed; room=room+row_room
        local raw=(string.gsub(h,'..',unhex))
        count=count+1; bytes=bytes+size; last=raw
        local n=#out
        out[n+1]=le32(#raw); out[n+2]=raw; out[n+3]=le32(#v); out[n+4]=v
    end
    if more or #page<limit then break end
    -- The fetched member is already hex; using the raw output cursor here changes key order.
    lo='('..page[#page]
end
-- When rows remain, the continuation must fit both limits too: give rows back until it does. A shorter page's
-- last key can be longer, so this loops.
if more then
    while count>0 and (frame(packed,#last)>budget or rec(#last)>outmax-room) do
        local n=#out
        local key,v=out[n-2],out[n]
        packed=packed-(8+#key+#v); room=room-rec(8+#key+#v-1); bytes=bytes-(#key+#v-1)
        out[n]=nil; out[n-1]=nil; out[n-2]=nil; out[n-3]=nil
        count=count-1
        last=count>0 and out[n-6] or ''
    end
    if count==0 then error('V4_REPLY_BUDGET') end
end
local cursor=more and last or ''
-- Already ensured above; kept as the last word before table.concat assembles the reply.
if frame(packed,#cursor)>budget then error('V4_REPLY_BUDGET') end
return {'page',generation,table.concat(out),cursor,more and '1' or '0'}
