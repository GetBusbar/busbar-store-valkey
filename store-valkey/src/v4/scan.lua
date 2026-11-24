-- meta, prefix, generation address, expected generation, allow change, cursor,
-- max items, max bytes, namespace record prefix, raw prefix hex, has cursor, reply budget.
-- The page is read from the namespace index in key order: the members under the prefix, after the cursor when
-- continued, one more than the page holds (so a full page knows whether more remain). Every member is a present
-- record; one that is not is corruption.
-- The answer packs each row as its key behind its length (LE32), then the record as it is stored (its tag, then
-- its value) behind its length.
if get(KEYS[1])~=ARGV[1] then return {'corrupt'} end
local generation=generation(ARGV[3]) or zero
if ARGV[4]~='' and ARGV[5]~='1' and generation~=ARGV[4] then return {'stale',generation} end
local p=ARGV[10]
local lo='['..p
if ARGV[11]=='1' and ARGV[6]>=p then lo='('..ARGV[6] end
local idx=ARGV[2]..'i:'..string.sub(ARGV[9],#ARGV[2]+3,#ARGV[2]+34)
local out,bytes,count,last,more={},0,0,'',false
local packed,budget=0,tonumber(ARGV[12])
local maxitems,maxbytes=tonumber(ARGV[7]),tonumber(ARGV[8])
-- Hex pairs to their bytes (`string.gsub(h,'..',unhex)`): each pair is decoded once per script, then looked up.
local unhex=setmetatable({},{__index=function(t,s) local c=string.char(tonumber(s,16)); t[s]=c; return c end})
-- Bound index materialization independently of maxitems: a small byte page must not first
-- allocate every matching member. Fetch one lookahead beyond the remaining row allowance.
while true do
    local limit=math.min(128,maxitems-count+1)
    local page=members(idx,lo,'('..p..'g',limit)
    for _,h in ipairs(page) do
        if #h%2~=0 or not string.match(h,'^[0-9a-f]*$') then return {'corrupt'} end
        local v=stored(ARGV[9]..h)
        if v==nil then error('V4_CORRUPT') end
        local keybytes=#h/2
        local size=keybytes+#v-1
        if count>=maxitems or bytes+size>maxbytes then
            if count==0 then return {'refused'} end
            more=true; break
        end
        -- Caller maxbytes counts only key/value bytes. Independently bound packed assembly,
        -- including both length prefixes and the stored presence tag, before concatenation.
        -- The connection parser remains authoritative for the complete RESP frame.
        local size_packed=8+keybytes+#v
        if size_packed>budget-packed then error('V4_REPLY_BUDGET') end
        packed=packed+size_packed
        local raw=(string.gsub(h,'..',unhex))
        count=count+1; bytes=bytes+size; last=raw
        local n=#out
        out[n+1]=le32(#raw); out[n+2]=raw; out[n+3]=le32(#v); out[n+4]=v
    end
    if more or #page<limit then break end
    -- The fetched member is already hex; using the raw output cursor here changes key order.
    lo='('..page[#page]
end
-- Only the final page knows its continuation length. Check the exact five-bulk frame
-- before table.concat; the incremental packed-byte check bounds intermediate assembly.
local next=more and last or ''
if 4+reply_bulk_bytes(4)+reply_bulk_bytes(8)+reply_bulk_bytes(packed)
    +reply_bulk_bytes(#next)+reply_bulk_bytes(1)>budget then error('V4_REPLY_BUDGET') end
return {'page',generation,table.concat(out),next,more and '1' or '0'}
