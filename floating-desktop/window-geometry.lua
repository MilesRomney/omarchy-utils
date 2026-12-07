-- Remember normal floating geometry independently of Omarchy's cascade layout.
-- State is data (hex-encoded TSV), never executable Lua. No window titles are
-- used as code or commands. Same-app windows reserve independent workspace slots.
local M = {}
local installed, ready, dirty = false, false, false
local records, live, closing, sequence = {}, {}, {}, 0
local filename, session
local poll_timer, save_timer
local LIMIT = 512

local function hex(value)
  value = tostring(value or "")
  return value == "" and "-" or (value:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
local function unhex(value)
  if value == "-" then return "" end
  if not value or #value > 4096 or #value % 2 ~= 0 or value:find("[^%x]") then return nil end
  return (value:gsub("%x%x", function(c) return string.char(tonumber(c, 16)) end))
end
local function owner(window) return session .. "/" .. tostring(window.stable_id) end
local function identity(window)
  if window.mapped == false then return nil end
  local app = window.initial_class
  if not app or app == "" then app = window.class end
  local ws = window.workspace
  if not app or app == "" or not ws then return nil end
  return app, ws.addressable_name or ws.name or tostring(ws.id)
end
local function normal(window)
  return window.floating and not window.hidden and (window.fullscreen or 0) == 0
      and window.monitor and window.at and window.size and window.size.x > 0 and window.size.y > 0
end
local function layout(monitor)
  local reserved = monitor.reserved or {}
  return table.concat({monitor.width,monitor.height,monitor.scale,monitor.transform or 0,
    reserved.left or 0,reserved.right or 0,reserved.top or 0,reserved.bottom or 0}, ":")
end

local function load()
  local file = io.open(filename, "r")
  if not file then return end
  if (file:seek("end") or 0) > 2 * 1024 * 1024 then file:close(); return end
  file:seek("set")
  if file:read("*l") ~= "omarchyutils-floating-geometry-v1" then file:close(); return end
  for line in file:lines() do
    if #records >= LIMIT then break end
    local fields = {}
    for field in line:gmatch("[^\t]+") do fields[#fields + 1] = field end
    if #fields == 12 then
      local app, ws, role, monitor, held = unhex(fields[1]), unhex(fields[2]), unhex(fields[4]), unhex(fields[5]), unhex(fields[12])
      local slot, x, y, width, height, stamp = tonumber(fields[3]), tonumber(fields[6]), tonumber(fields[7]), tonumber(fields[8]), tonumber(fields[9]), tonumber(fields[10])
      local saved_layout = unhex(fields[11]) or ""
      if app and ws and role and monitor and held and slot and slot % 1 == 0 and slot > 0
          and x and y and width and height and stamp and width > 0 and height > 0
          and math.abs(x) <= 100000 and math.abs(y) <= 100000 and width <= 100000 and height <= 100000
          and stamp >= 0 and stamp <= 1e12 then
        records[#records + 1] = { app = app, ws = ws, slot = slot, role = role, monitor = monitor,
          x = x, y = y, width = width, height = height, stamp = stamp, owner = held, layout = saved_layout }
        sequence = math.max(sequence, stamp)
      end
    end
  end
  file:close()
end

function M.flush()
  if not dirty or not filename then return end
  local temporary = filename .. ".tmp"
  local file = io.open(temporary, "w")
  if not file then print("OmarchyUtils: cannot write floating geometry: " .. temporary); return end
  local ok = file:write("omarchyutils-floating-geometry-v1\n")
  for _, record in ipairs(records) do
    if record.width then
      ok = ok and file:write(table.concat({hex(record.app), hex(record.ws), record.slot, hex(record.role), hex(record.monitor),
        record.x, record.y, record.width, record.height, record.stamp, hex(record.layout), hex(record.owner)}, "\t") .. "\n")
    end
  end
  local closed = file:close()
  -- The installer creates a private (0700) directory. Do not fork/wait here:
  -- Hyprland's SIGCHLD reaper makes os.execute() return ECHILD on success.
  if ok and closed and os.rename(temporary, filename) then dirty = false; return end
  os.remove(temporary)
  print("OmarchyUtils: could not save floating geometry")
end

local function reserve(window, app, ws)
  local held, role, best = owner(window), window.initial_title or "", nil
  local slots = {}
  for _, record in ipairs(records) do
    if record.app == app and record.ws == ws then
      slots[record.slot] = true
      if record.owner == held then return record end
      if record.owner == "" and (not best
          or (record.role == role and best.role ~= role)
          or ((record.role == role) == (best.role == role) and record.stamp > best.stamp)) then best = record end
    end
  end
  if not best then
    if #records >= LIMIT then
      for _, record in ipairs(records) do
        if record.owner == "" and (not best or record.stamp < best.stamp) then best = record end
      end
      if not best then return nil end
      for key in pairs(best) do best[key] = nil end
    else
      best = {}; records[#records + 1] = best
    end
    local slot = 1
    while slots[slot] do slot = slot + 1 end
    best.app, best.ws, best.slot, best.stamp = app, ws, slot, 0
  end
  best.owner, best.role = held, role
  dirty = true
  return best
end

local function remember(window, entry)
  if not normal(window) or entry.pending then return end
  local record, monitor = entry.record, window.monitor
  local x, y = window.at.x - monitor.x, window.at.y - monitor.y
  local width, height = window.size.x, window.size.y
  if record.x == x and record.y == y and record.width == width and record.height == height
      and record.monitor == monitor.name and record.layout == layout(monitor) then return end
  sequence = sequence + 1
  record.x, record.y, record.width, record.height = x, y, width, height
  record.monitor, record.stamp = monitor.name, sequence
  record.layout = layout(monitor)
  dirty = true
end

local function restore(window, entry)
  local record, monitor = entry.record, window.monitor
  if not normal(window) or not record.width then return end
  if record.monitor == monitor.name and record.layout == layout(monitor) then
    hl.dispatch(hl.dsp.window.resize({ window = window, x = record.width, y = record.height, relative = false }))
    hl.dispatch(hl.dsp.window.move({ window = window, x = monitor.x + record.x, y = monitor.y + record.y, relative = false }))
    return
  end
  local width, height = monitor.width / monitor.scale, monitor.height / monitor.scale
  if (monitor.transform or 0) % 2 == 1 then width, height = height, width end
  local reserved = monitor.reserved or {}
  local border = hl.get_config("general.border_size") or 0
  local bar = hl.get_config("plugin.hyprbars.bar_height") or 0
  local left, top = (reserved.left or 0) + border, (reserved.top or 0) + border + bar
  local right, bottom = width - (reserved.right or 0) - border, height - (reserved.bottom or 0) - border
  if right <= left or bottom <= top then return end
  width, height = math.min(record.width, right - left), math.min(record.height, bottom - top)
  local x, y = math.max(left, math.min(record.x, right - width)), math.max(top, math.min(record.y, bottom - height))
  hl.dispatch(hl.dsp.window.resize({ window = window, x = width, y = height, relative = false }))
  hl.dispatch(hl.dsp.window.move({ window = window, x = monitor.x + x, y = monitor.y + y, relative = false }))
end

local function later(window, entry)
  if entry.pending then return end
  entry.pending = true
  local address, id = window.address, owner(window)
  hl.timer(function()
    local current = hl.get_window("address:" .. address)
    if current and owner(current) == id and live[id] == entry then
      restore(current, entry)
      entry.pending = false
      remember(current, entry)
    else entry.pending = false end
  end, { type = "oneshot", timeout = 1 })
end

function M.scan()
  if not ready then return end
  local present, seen = {}, {}
  local windows = hl.get_windows()
  table.sort(windows, function(a, b) return a.stable_id < b.stable_id end)
  -- Retire vanished/closing owners BEFORE a replacement reserves a slot. Some
  -- clients briefly retain their old surface during the closing animation, or
  -- unmap and remap entirely between samples without a close callback here.
  for _, window in ipairs(windows) do
    local id = owner(window)
    present[id] = true
    local app, ws = identity(window)
    if app and not closing[id] then seen[id] = {app = app, ws = ws} end
  end
  for id, entry in pairs(live) do
    local current = seen[id]
    if not current or current.app ~= entry.record.app or current.ws ~= entry.record.ws then
      entry.record.owner = ""; live[id] = nil; dirty = true
    end
  end
  for id in pairs(closing) do if not present[id] then closing[id] = nil end end
  for _, window in ipairs(windows) do
    local app, ws = identity(window)
    if app and not closing[owner(window)] then
      local id = owner(window)
      local entry = live[id]
      if not entry then
        local record = reserve(window, app, ws)
        if record then entry = { record = record, floating = false }; live[id] = entry end
      end
      if entry then
        if normal(window) and not entry.floating and entry.record.width then later(window, entry)
        else remember(window, entry) end
        entry.floating = window.floating
      end
    end
  end
  -- The default desktop layout is changed by reloading config, rather than
  -- calling o.workspace_mode in this Lua context. Persist each changed sample
  -- so that reload can recover it before the new context arranges windows.
  M.flush()
end

function M.install(options)
  if installed then return end
  installed = true
  require("default.hypr.workspace-modes")
  local state = os.getenv("XDG_STATE_HOME") or (os.getenv("HOME") .. "/.local/state")
  filename = options and options.state_file or (state .. "/omarchyutils/floating-geometry/state.tsv")
  session = os.getenv("HYPRLAND_INSTANCE_SIGNATURE") or "session"
  load()
  local present = {}
  for _, window in ipairs(hl.get_windows()) do
    local app, ws = identity(window)
    if app then present[owner(window)] = {app = app, ws = ws} end
  end
  for _, record in ipairs(records) do
    local current = present[record.owner]
    if not current or current.app ~= record.app or current.ws ~= record.ws then record.owner = "" end
  end
  local workspace_mode = o.workspace_mode
  o.workspace_mode = function(spec)
    M.scan() -- Capture BEFORE Omarchy tiles/cascades the workspace's windows.
    M.flush() -- Mode changes can be followed immediately by a config reload.
    local result = workspace_mode(spec)
    if ready then
      M.scan()
      for _, window in ipairs(hl.get_windows()) do
        local entry = live[owner(window)]
        if entry and normal(window) then later(window, entry) end
      end
    end
    return result
  end
  hl.on("window.open", function() hl.timer(M.scan, {type = "oneshot", timeout = 1}) end)
  hl.on("window.close", function(window)
    closing[owner(window)] = true
    local entry = live[owner(window)]
    if entry then remember(window, entry); entry.record.owner = ""; live[owner(window)] = nil; dirty = true; M.flush() end
  end)
  hl.on("input.keyboard.key", M.scan)
  hl.on("hyprland.shutdown", function() M.scan(); M.flush() end)
  poll_timer = hl.timer(M.scan, {type = "repeat", timeout = 150})
  save_timer = hl.timer(M.flush, {type = "repeat", timeout = 1000})
  hl.timer(function() ready = true; M.scan() end, {type = "oneshot", timeout = 1})
end

return M
