-- KEYS[1]: expiry index, KEYS[2]: accounted sizes. Values expire normally;
-- this durable index survives process restarts and does not depend on pub/sub.
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
local count = redis.call('ZCARD', KEYS[1])
local fields = redis.call('HLEN', KEYS[2])
local used
if count == 0 and fields == 0 then
  redis.call('HSET', KEYS[2], '@bytes', 0)
  used = 0
elseif fields ~= count + 1 then
  return redis.error_reply('response cache accounting index is inconsistent')
else
  local total = redis.call('HGET', KEYS[2], '@bytes')
  if not total then return redis.error_reply('response cache accounting index is inconsistent') end
  used = tonumber(total)
end
if not used or used < 0 then
  return redis.error_reply('response cache accounting total is invalid')
end
local expired = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', now, 'LIMIT', 0, 64)
-- Validate the entire bounded batch before mutation: Redis scripts do not
-- roll back earlier commands if a later command raises an error.
local released = 0
for _, key in ipairs(expired) do
  if string.sub(key, 1, 27) ~= 'codex:response:v2:manifest:' and
     string.sub(key, 1, 23) ~= 'codex:response:v2:blob:' then
    return redis.error_reply('response cache accounting key is invalid')
  end
  local size = tonumber(redis.call('HGET', KEYS[2], key))
  if not size or size < 0 then return redis.error_reply('response cache accounting size is invalid') end
  released = released + size
end
if released > used then return redis.error_reply('response cache accounting total is inconsistent') end
for _, key in ipairs(expired) do
  redis.call('DEL', key)
  redis.call('ZREM', KEYS[1], key)
  redis.call('HDEL', KEYS[2], key)
end
if #expired > 0 then
  used = used - released
  redis.call('HSET', KEYS[2], '@bytes', used)
end
