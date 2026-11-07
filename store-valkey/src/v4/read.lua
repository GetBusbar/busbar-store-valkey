-- metadata key, exact metadata; lower, upper, reply budget, then exact physical addresses.
-- The answer packs one entry per address, in order: the record as it is stored (its tag, then its value) behind
-- its length, LE32; an absent record is length 0. A record under the generation namespace is that namespace's
-- counter.
if get(KEYS[1])~=ARGV[1] then return {'corrupt'} end
local n=now()
if not permits(n,ARGV[2],ARGV[3]) then return {'time',n} end
-- The physical record delimiter for GENERATION_NS ('busbar.scan.v1' followed by two zero bytes).
local counters=':r:6275736261722e7363616e2e76310000:'
-- Bound the packed payload before retaining each row or concatenating it. RESP framing
-- remains subject to the connection parser's complete-frame budget.
local out,bytes,budget={},0,tonumber(ARGV[4])
for i=5,#ARGV do
    local v
    if string.find(ARGV[i],counters,1,true) then
        v=generation(ARGV[i]); v=v and string.char(1)..v
    else
        v=stored(ARGV[i])
    end
    local size=4+(v and #v or 0)
    if size>budget-bytes then error('V4_REPLY_BUDGET') end
    bytes=bytes+size
    out[#out+1]=le32(v and #v or 0)
    if v then out[#out+1]=v end
end
-- Three bulk strings under one array header: tag, clock and packed values.
if 4+reply_bulk_bytes(6)+reply_bulk_bytes(8)+reply_bulk_bytes(bytes)>budget then
    error('V4_REPLY_BUDGET')
end
return {'values',n,table.concat(out)}
