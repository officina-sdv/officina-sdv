-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors
-- SPDX-License-Identifier: Apache-2.0

-- Restricted health VM: base, table and safe os.time only. Cross-resource
-- identity and topology are attested by the observer, not read by this script.
local function evaluate()
  local metadata = obj.metadata
  local status = obj.status
  assert(type(metadata) == "table" and type(status) == "table")
  assert(metadata.deletionTimestamp == nil)
  assert(status.phase == "Ready" and status.state == "Created")
  assert(type(metadata.generation) == "number" and metadata.generation > 0)
  assert(status.observedGeneration == metadata.generation)
  local ceph = status.ceph
  assert(type(ceph) == "table")
  local a = metadata.annotations or {}
  local policy = a["officina-sdv.github.io/readiness-policy"]
  if policy == nil then
    assert(ceph.health == "HEALTH_OK")
    return "Ceph is healthy"
  end
  assert(type(policy) == "string" and #policy == 64)
  local allowed = {AUTH_INSECURE_KEYS_ALLOWED=true, AUTH_INSECURE_KEYS_CREATABLE=true}
  local details = ceph.details or {}
  assert(type(details) == "table")
  local findings = 0
  for name, value in pairs(details) do
    findings = findings + 1
    assert(findings <= 2 and allowed[name] and type(value) == "table")
    local fields = 0
    for key, unused in pairs(value) do
      assert(key == "severity" or key == "message")
      fields = fields + 1
    end
    assert(fields == 2 and value.severity == "HEALTH_WARN")
    assert(type(value.message) == "string" and #value.message > 0 and #value.message <= 4096)
  end
  assert((ceph.health == "HEALTH_OK" and findings == 0) or
         (ceph.health == "HEALTH_WARN" and findings >= 1))
  local prefix = "officina-sdv.github.io/cr-"
  local owned, bytes, used = 0, 0, {}
  for key, value in pairs(a) do
    assert(type(key) == "string")
    if key >= prefix and key < "officina-sdv.github.io/cr." then
      assert(type(value) == "string")
      owned = owned + 1
      bytes = bytes + #key + #value
      assert(owned <= 512 and bytes <= 65536)
    end
  end
  local function text(key, limit)
    local full = prefix .. key
    local value = a[full]
    assert(type(value) == "string" and #value > 0 and #value <= limit)
    assert(not used[full])
    used[full] = true
    return value
  end
  local function number(key)
    local value = text(key, 10)
    local n = tonumber(value)
    assert(n ~= nil and n >= 0 and n <= 2147483647 and n % 1 == 0 and tostring(n) == value)
    return n
  end
  local function identity(key)
    return text("identity-" .. key, 128)
  end
  assert(number("version") == 1 and text("policyDigest", 64) == policy)
  assert(identity("clusterUID") == metadata.uid)
  assert(number("identity-generation") == metadata.generation)
  assert(identity("fsid") == ceph.fsid and #ceph.fsid == 36)
  -- Check each UUID position using lexical prefix intervals. No string library
  -- is available: the finite alphabet and exact final equality bound the work.
  local prefixValue = ""
  local hex = {"0","1","2","3","4","5","6","7","8","9","a","b","c","d","e","f"}
  for position=1,36 do
    local alphabet = hex
    if position == 9 or position == 14 or position == 19 or position == 24 then alphabet = {"-"} end
    local matched = nil
    for _, character in ipairs(alphabet) do
      local candidate = prefixValue .. character
      if ceph.fsid >= candidate and ceph.fsid < candidate .. "\255" then matched = candidate; break end
    end
    assert(matched ~= nil)
    prefixValue = matched
  end
  assert(prefixValue == ceph.fsid)
  identity("storeUID")
  assert(number("identity-storeGeneration") > 0)
  local start, finish = number("startedAt"), number("completedAt")
  local now = require("os").time()
  assert(start > 0 and finish >= start and finish - start <= 10)
  assert(now >= finish and now - start < 55)
  assert(text("facts-fsid", 36) == ceph.fsid and number("facts-epoch") > 0)
  local n = number("facts-osds-count")
  local desired = a["officina-sdv.github.io/readiness-osds"]
  assert(type(desired) == "string" and tostring(n) == desired and n >= 3 and n <= 16)
  assert(number("facts-numOSDs") == n and number("facts-numUp") == n and number("facts-numIn") == n)
  local ids = {}
  for i=0,n-1 do
    local base = "facts-osds-" .. i .. "-"
    local id = number(base .. "id")
    assert(not ids[id]); ids[id] = true
    assert(number(base .. "up") == 1 and number(base .. "in") == 1)
  end
  local pgs = number("facts-numPGs")
  assert(pgs > 0 and number("facts-pgStates-count") == 1)
  assert(text("facts-pgStates-0-name", 128) == "active+clean")
  assert(number("facts-pgStates-0-count") == pgs)
  local pools = number("facts-pools-count")
  assert(pools >= 8 and pools <= 64 and number("facts-numPools") == pools)
  local names, poolids = {}, {}
  for i=0,pools-1 do
    local base = "facts-pools-" .. i .. "-"
    local id, name = number(base .. "id"), text(base .. "name",128)
    assert(not poolids[id] and not names[name]); poolids[id]=true; names[name]=true
    assert(number(base .. "type") == 1 and number(base .. "size") == 3 and number(base .. "minSize") == 2)
  end
  local store = a["officina-sdv.github.io/readiness-store"]
  assert(type(store) == "string" and #store > 0 and #store <= 63)
  assert(names[".rgw.root"])
  for _, suffix in ipairs({"control", "meta", "log", "buckets.index", "buckets.non-ec", "otp", "buckets.data"}) do
    assert(names[store .. ".rgw." .. suffix])
  end
  local checks = number("facts-checks-count")
  local health = text("facts-health", 16)
  assert((health == "HEALTH_OK" and checks == 0) or
         (health == "HEALTH_WARN" and checks >= 1 and checks <= 2))
  local warnings = {}
  for i=0,checks-1 do
    local base = "facts-checks-" .. i .. "-"
    local name = text(base .. "name", 64)
    assert(allowed[name] and not warnings[name]); warnings[name]=true
    assert(text(base .. "severity",16) == "HEALTH_WARN")
    text(base .. "message",4096)
    assert(text(base .. "muted",1) == "0")
  end
  local count = 0
  for unused, value in pairs(used) do count = count + 1 end
  assert(count == owned)
  local warnings = {}
  for _, name in ipairs({"AUTH_INSECURE_KEYS_ALLOWED", "AUTH_INSECURE_KEYS_CREATABLE"}) do
    if details[name] ~= nil then warnings[#warnings+1] = name end
  end
  return "Isolated PoC storage observation accepted; current warnings: " .. table.concat(warnings, ", ")
end
local ok, message = pcall(evaluate)
if ok then return {status="Healthy", message=message} end
return {status="Degraded", message="Ceph readiness unavailable, stale or outside the isolated PoC policy"}
