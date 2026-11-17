-- meta, prefix, generation address, expected generation, allow change, cursor,
-- max items, max bytes, namespace record prefix, raw prefix hex.
-- The page is read from the namespace index in key order: the members under the prefix, after the cursor when
-- continued, one more than the page holds (so a full page knows whether more remain). Every member is a present
-- record; one that is not is corruption.
if get(KEYS[1])~=ARGV[1] then return {'corrupt'} end
local generation=generation(ARGV[3]) or zero
if ARGV[4]~='' and ARGV[5]~='1' and generation~=ARGV[4] then return {'stale',generation} end
local p=ARGV[10]
local lo='['..p
if ARGV[11]=='1' and ARGV[6]>=p then lo='('..ARGV[6] end
local idx=ARGV[2]..'i:'..string.sub(ARGV[9],#ARGV[2]+3,#ARGV[2]+34)
local out,bytes,count,last,more={},0,0,'',false
local maxitems,maxbytes=tonumber(ARGV[7]),tonumber(ARGV[8])
for _,h in ipairs(members(idx,lo,'('..p..'g',maxitems+1)) do
    if #h%2~=0 or not string.match(h,'^[0-9a-f]*$') then return {'corrupt'} end
    local v=live(ARGV[9]..h)
    if v==nil then error('V4_CORRUPT') end
    local raw=(string.gsub(h,'..',function(s) return string.char(tonumber(s,16)) end))
    local size=#raw+#v
    if count>=maxitems or bytes+size>maxbytes then
        if count==0 then return {'refused'} end
        more=true; break
    end
    count=count+1; bytes=bytes+size; last=raw
    out[#out+1]=frame(raw)..frame(v)
end
return {'page',generation,table.concat(out),more and last or '',more and '1' or '0'}
