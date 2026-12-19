-- After common.lua: KEYS[3] configuration, [4] manifest, [5] legacy value,
-- [6..] unique blobs. ARGV: ttl, manifest, logical bytes, then (size, body)
-- per blob. An empty body means the probe found an existing immutable blob.
if not redis.call('HGET', KEYS[3], 'generation') then return {4} end
local format = redis.call('HGET', KEYS[3], 'format')
if format == 'legacy' then return {5} end
if format ~= 'deduplicated' then return redis.error_reply('response cache configuration format is invalid') end
local ttl = tonumber(ARGV[1])
local logical = tonumber(ARGV[3])
local entryLimit = tonumber(redis.call('HGET', KEYS[3], 'entry'))
if not entryLimit or entryLimit <= 0 then return redis.error_reply('response cache configuration entry limit is invalid') end
if logical > entryLimit then return {3} end
local limit = tonumber(redis.call('HGET', KEYS[3], 'limit'))
if not limit or limit < 0 then return redis.error_reply('response cache configuration budget is invalid') end
local manifestCost = string.len(ARGV[2]) + 2 * string.len(KEYS[4]) + 384
local delta = manifestCost - (tonumber(redis.call('HGET', KEYS[2], KEYS[4])) or 0)
local missing = {1}
local reused = 0
local existing = {}
local sizes = {}
local changedCosts = {}
local newLogical, newStored = 0, 0
local function validBlock(size, length, head)
  if length == size then return true end
  local marker = string.char(0) .. 'C2S1:' .. tostring(size) .. ':'
  return length > #marker and length < size and size <= 16777216 and string.sub(head, 1, #marker) == marker
end
for i = 6, #KEYS do
  local size = tonumber(ARGV[4 + (i-6)*2])
  local body = ARGV[5 + (i-6)*2]
  local exists = redis.call('EXISTS', KEYS[i]) == 1
  existing[i], sizes[i] = exists, size
  local cost = size + 2 * string.len(KEYS[i]) + 384
  local recorded = tonumber(redis.call('HGET', KEYS[2], KEYS[i])) or 0
  if not exists and string.len(body) == 0 then
    table.insert(missing, i-5)
  elseif exists and recorded ~= cost then
    local length = redis.call('STRLEN', KEYS[i])
    if length ~= size and not validBlock(size, length, redis.call('GETRANGE', KEYS[i], 0, 27)) then
      return redis.error_reply('response cache immutable block size mismatch')
    end
  end
  if string.len(body) > 0 and not validBlock(size, string.len(body), body) then
    return redis.error_reply('response cache block size is invalid')
  end
  if exists then reused = reused + size end
  if recorded ~= cost then
    delta = delta + cost - recorded
    changedCosts[i] = cost
  end
end
if limit > 0 and delta > 0 and used + delta > limit then return {2, used, delta} end
if #missing > 1 then return missing end
local expires = now + ttl
-- Every blob outlives ALL manifests that referenced it. Expiry only moves
-- forward, including concurrent writers and retries. No parent-chain lookup
-- or fragile expiry-notification reference counting is needed.
-- Add a 120s slack (blobTarget) when setting/refreshing blob deadlines so
-- rapid multi-turn conversations skip redundant PEXPIREAT + ZADD mutations
-- whenever the existing deadline already covers blobExpires.
local blobExpires = expires + 5000
local blobTarget = blobExpires + 120000
local deadlines, costs = {}, {}
local function flushIndexes()
  if #deadlines > 0 then
    redis.call('ZADD', KEYS[1], unpack(deadlines))
  end
  if #costs > 0 then
    redis.call('HSET', KEYS[2], unpack(costs))
  end
  deadlines, costs = {}, {}
end
for i = 6, #KEYS do
  local size = sizes[i]
  local body = ARGV[5 + (i-6)*2]
  if not existing[i] then
    redis.call('SET', KEYS[i], body)
    newLogical, newStored = newLogical + size, newStored + string.len(body)
  end
  local previous = tonumber(redis.call('ZSCORE', KEYS[1], KEYS[i])) or 0
  if not existing[i] or previous < blobExpires then
    local deadline = math.max(previous, blobTarget)
    -- Restore the physical deadline even when the accounting index outlived
    -- an evicted blob. Other writers may reference it for a longer TTL.
    redis.call('PEXPIREAT', KEYS[i], deadline)
    if previous ~= deadline then
      deadlines[#deadlines+1], deadlines[#deadlines+2] = deadline, KEYS[i]
    end
  end
  if changedCosts[i] then
    costs[#costs+1], costs[#costs+2] = KEYS[i], changedCosts[i]
  end
  -- Bound unpack/temporary tables even at the largest permitted history.
  if #deadlines >= 256 or #costs >= 256 then flushIndexes() end
end
flushIndexes()
-- Publish only after every referenced body exists and has a sufficient TTL.
redis.call('SET', KEYS[4], ARGV[2], 'PX', ttl)
redis.call('ZADD', KEYS[1], expires, KEYS[4])
redis.call('HSET', KEYS[2], KEYS[4], manifestCost, '@bytes', used + delta)
redis.call('DEL', KEYS[5])
return {0, used + delta, reused, newLogical, newStored}
