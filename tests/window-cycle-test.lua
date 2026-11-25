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
