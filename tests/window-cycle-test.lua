-- Exercise the shipped focus-cycle helper with the Omarchy 4.5 Lua API shape.
local active, windows, focused, raised
hl = {
  get_active_window = function() return active end,
  get_active_special_workspace = function() return nil end,
  get_active_workspace = function() return { id = 1 } end,
  get_windows = function() return windows end,
  dsp = {
    focus = function(value) return { kind = 'focus', target = value.window } end,
    window = { bring_to_top = function() return { kind = 'raise' } end },
  },
  dispatch = function(value)
    if value.kind == 'focus' then active = value.target; focused = active.address
    else raised = true end
  end,
}
local cycle = dofile(arg[1] or 'floating-desktop/window-cycle.lua')
local function window(id, app, workspace)
  return { stable_id = id, address = '0x' .. id, class = app, workspace = { id = workspace }, accepts_input = true, hidden = false }
end
local a,b,c,d = window(1,'browser',1),window(2,'editor',1),window(3,'browser',1),window(4,'browser',9)
windows = { c,d,a,b }; active = a
cycle.next(false); assert(focused == b.address and raised)
-- Reordering the floating stack after a raise must not create a two-window loop.
windows = { b,c,d,a }; cycle.next(false); assert(focused == c.address)
cycle.next(false); assert(focused == a.address)
cycle.next(true); assert(focused == c.address)
cycle.next(true); assert(focused == d.address)
cycle.next(true); assert(focused == a.address)
b.hidden = true; c.accepts_input = false
cycle.next(false); assert(focused == a.address)
active = nil; cycle.next(true)
print('8 focus-cycle checks passed')

local fit = dofile('floating-desktop/titlebar-fit.lua')
a.floating, a.fullscreen = true, 0
a.monitor = {
  id = 1, x = -1080, y = 0, width = 3840, height = 2160, scale = 2, transform = 1,
  reserved = { left = 0, right = 0, top = 32, bottom = 40 },
}
a.at, a.size = { x = -950, y = 150 }, { x = 700, y = 600 }
hl.get_window = function(selector)
  assert(selector == 'address:' .. a.address)
  return a
end
hl.get_config = function(key)
  return ({ ['general.border_size'] = 2, ['plugin.hyprbars.bar_height'] = 30 })[key]
end
hl.dsp.window.move = function(box) return { kind = 'move', box = box } end
hl.dsp.window.resize = function(box) return { kind = 'resize', box = box } end
local dispatch = hl.dispatch
hl.dispatch = function(value)
  if value.kind == 'move' then
    assert(value.box.window == a)
    a.at = { x = value.box.x, y = value.box.y }
  elseif value.kind == 'resize' then
    assert(value.box.window == a)
    a.size = { x = value.box.x, y = value.box.y }
  else
    dispatch(value)
  end
end

active = a
fit.toggle('address:' .. a.address)
assert(a.at.x == -1078 and a.at.y == 64 and a.size.x == 1076 and a.size.y == 1814)
assert(a.floating and a.fullscreen == 0)
b.hidden, c.accepts_input = false, true
cycle.next(false); assert(focused == b.address)
active = a
cycle.next(true); assert(focused == c.address)

fit.toggle('address:' .. a.address)
assert(a.at.x == -950 and a.at.y == 150 and a.size.x == 700 and a.size.y == 600)
print('Title-bar fit, cycling and restore checks passed')

local scale = 1.25
local buttons, callbacks, reloads = {}, {}, 0
local add_button = function(button) buttons[#buttons + 1] = button end
local load_plugin = function() hl.plugin.hyprbars = { add_button = add_button } end
hl.plugin = { load = load_plugin }
hl.get_monitors = function() return { { scale = scale }, { scale = 1, enabled = false } } end
hl.on = function(event, callback) callbacks[event] = callback end
hl.config = function() end
hl.exec_cmd = function(command)
  assert(command == 'hyprctl reload')
  reloads = reloads + 1
end
o = {}
package.preload['default.hypr.workspace-modes'] = function()
  o.workspace_mode = function()
    if not hl.plugin.hyprbars then hl.plugin.load() end
    hl.plugin.hyprbars.add_button({ icon = '□', action = 'maximize' })
    hl.plugin.hyprbars.add_button({ icon = '−', action = 'minimize' })
    hl.plugin.hyprbars.add_button({ icon = '×', action = 'close' })
  end
end
fit.prepare_buttons()
o.workspace_mode({})
assert(buttons[1].icon == utf8.char(0xF096) and buttons[1].size == 22)
assert(buttons[2].icon == utf8.char(0xF068) and buttons[3].icon == utf8.char(0xE20D))
assert(buttons[3].size == 17)
assert(buttons[1].action == 'maximize' and buttons[2].action == 'minimize' and buttons[3].action == 'close')
assert(hl.plugin.load == load_plugin and hl.plugin.hyprbars.add_button == add_button)
callbacks['monitor.layout_changed']()
assert(reloads == 0)
scale = 1.6
callbacks['monitor.layout_changed']()
callbacks['monitor.layout_changed']()
assert(reloads == 1)
o.workspace_mode({})
assert(buttons[4].icon == '□' and buttons[5].icon == '−' and buttons[6].icon == '×')
print('Scale-aware title-bar button checks passed')
