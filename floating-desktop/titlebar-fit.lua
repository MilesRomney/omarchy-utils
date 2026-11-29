local fit = {}
local restore = {}

local function use_heavier_buttons()
  for _, monitor in ipairs(hl.get_monitors()) do
    if monitor.enabled ~= false and monitor.scale < 1.6 then return true end
  end
  return false
end

local function place(window, x, y, width, height)
  hl.dispatch(hl.dsp.window.resize({ window = window, x = width, y = height }))
  hl.dispatch(hl.dsp.window.move({ window = window, x = x, y = y }))
end

function fit.toggle(selector)
  local window = hl.get_window(selector)
  if not window or not window.floating or not window.monitor then return end

  -- A titlebar click can also restore a legacy, compositor-maximized window.
  if window.fullscreen == 1 then
    hl.dispatch(hl.dsp.window.fullscreen({ window = window, mode = "maximized", action = "unset" }))
    return
  end
  if window.fullscreen ~= 0 then return end

  local id = window.stable_id
  local previous = restore[id]
  local at, size = window.at, window.size
  if previous and previous.monitor == window.monitor.id
      and at.x == previous.fitted_at.x and at.y == previous.fitted_at.y
      and size.x == previous.fitted_size.x and size.y == previous.fitted_size.y then
    restore[id] = nil
    place(window, previous.at.x, previous.at.y, previous.size.x, previous.size.y)
    return
  end

  local monitor = window.monitor
  local width, height = monitor.width / monitor.scale, monitor.height / monitor.scale
  if monitor.transform % 2 == 1 then width, height = height, width end

  local reserved = monitor.reserved
  local border = hl.get_config("general.border_size") or 0
  local bar = hl.get_config("plugin.hyprbars.bar_height") or 30
  local left = math.ceil(monitor.x + reserved.left + border)
  local top = math.ceil(monitor.y + reserved.top + border + bar)
  local right = math.floor(monitor.x + width - reserved.right - border)
  local bottom = math.floor(monitor.y + height - reserved.bottom - border)
  if right <= left or bottom <= top then return end

  place(window, left, top, right - left, bottom - top)
  restore[id] = { monitor = monitor.id, at = at, size = size, fitted_at = window.at, fitted_size = window.size }
end

local function configure_double_click()
  if not hl.plugin.hyprbars then return end
  hl.config({ plugin = { hyprbars = {
    on_double_click = [[hyprctl eval 'require("hypr.omarchyutils-titlebar-fit").toggle("address:%WINDOW%")']],
  } } })
end

function fit.prepare_buttons()
  require("default.hypr.workspace-modes")
  local workspace_mode = o.workspace_mode
  local registered_heavy
  -- These Nerd Font glyphs have centered ink in Hyprbars' text layout.
  -- The Font Awesome square outline fills more of the slot at the same size.
  local symbols = {
    ["×"] = { icon = utf8.char(0xE20D), size = 17 },
    ["□"] = { icon = utf8.char(0xF096), size = 22 },
    ["−"] = { icon = utf8.char(0xF068) },
  }

  o.workspace_mode = function(spec)
    local heavy = use_heavier_buttons()
    local plugin_load = hl.plugin.load
    local bars, add_button
    local function adjust_registration()
      bars = hl.plugin.hyprbars
      if not bars or not bars.add_button then return end
      add_button = bars.add_button
      bars.add_button = function(button)
        local replacement = symbols[button.icon]
        if replacement then
          registered_heavy = heavy
          if heavy then
            button.icon = replacement.icon
            button.size = replacement.size or button.size
          end
        end
        return add_button(button)
      end
    end

    -- Omarchy may first load Hyprbars while entering Floating mode.
    -- Intercept only the button registrations made by that mode change.
    adjust_registration()
    hl.plugin.load = function(...)
      local result = plugin_load(...)
      if not add_button then adjust_registration() end
      return result
    end
    local ok, err = pcall(workspace_mode, spec)
    hl.plugin.load = plugin_load
    if add_button then bars.add_button = add_button end
    if not ok then error(err, 0) end
    configure_double_click()
  end

  -- Hyprbars has a shared button list and recreates it on config reload.
  hl.on("monitor.layout_changed", function()
    if registered_heavy ~= nil and registered_heavy ~= use_heavier_buttons() then
      registered_heavy = nil
      hl.exec_cmd("hyprctl reload")
    end
  end)
end

function fit.install()
  configure_double_click()
  hl.on("window.close", function(window)
    restore[window.stable_id] = nil
  end)
end

return fit
