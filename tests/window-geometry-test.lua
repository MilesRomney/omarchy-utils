-- Behavioral fixture for the installed Hyprland Lua helper; no live IPC.
local state = arg[1] or os.tmpname()
local windows, callbacks, timers = {}, {}, {}
local monitor = { name = 'fixture', x = -1500, y = 0, width = 1500, height = 1000, scale = 1, transform = 0,
  reserved = { left = 0, right = 0, top = 20, bottom = 10 } }
local function window(id, app, ws)
  return { stable_id = id, address = '0x' .. id, class = app, initial_class = app, initial_title = 'Main',
    workspace = { id = ws, name = tostring(ws) }, floating = true, fullscreen = 0, mapped = true,
    monitor = monitor, at = { x = -1300, y = 150 }, size = { x = 700, y = 500 } }
end
local function box(w, x, y, width, height)
  w.at, w.size = {x=x,y=y}, {x=width,y=height}
end
local function assert_box(w,x,y,width,height)
  assert(w.at.x==x and w.at.y==y and w.size.x==width and w.size.y==height,
    string.format('expected %s,%s %sx%s; got %s,%s %sx%s',x,y,width,height,w.at.x,w.at.y,w.size.x,w.size.y))
end
local function emit(event, ...)
  for _, fn in ipairs(callbacks[event] or {}) do fn(...) end
end
local function drain()
  for _ = 1, 10 do
    local due = timers; timers = {}
    if #due == 0 then return end
    for _, fn in ipairs(due) do fn() end
  end
  error('Timers did not settle')
end
hl = {
  get_windows = function() local out={};for _,w in ipairs(windows) do out[#out+1]=w end;return out end,
  get_window = function(selector)
    for _,w in ipairs(windows) do if 'address:'..w.address==selector then return w end end
  end,
  get_config = function(key) return ({ ['general.border_size']=2, ['plugin.hyprbars.bar_height']=30 })[key] end,
  timer = function(fn, spec) if spec.type=='oneshot' then timers[#timers+1]=fn end end,
  on = function(event, fn) callbacks[event]=callbacks[event] or {};table.insert(callbacks[event],fn) end,
  dsp = { window = {
    resize = function(spec) return {kind='resize',spec=spec} end,
    move = function(spec) return {kind='move',spec=spec} end,
  } },
  dispatch = function(action)
    local spec=action.spec; assert(spec.relative==false)
    if action.kind=='move' then spec.window.at={x=spec.x,y=spec.y}
    else spec.window.size={x=spec.x,y=spec.y} end
  end,
}
o = {}
package.preload['default.hypr.workspace-modes'] = function()
  o.workspace_mode = function(spec)
    for _, w in ipairs(windows) do
      if spec.default or w.workspace.id==spec.workspace then
        w.floating = (spec.default or spec.mode)=='floating'
        box(w,-1490,54,1200,900) -- Omarchy replaces geometry during arrangement.
      end
    end
  end
end
local function install(before_ready)
  callbacks,timers={},{}
  -- Reload resets Omarchy's functions and callbacks too.
  package.loaded['default.hypr.workspace-modes']=nil
  local module=dofile('floating-desktop/window-geometry.lua')
  module.install({state_file=state})
  if before_ready then before_ready() end
  drain()
  return module
end

local a=window(1,'editor',1); windows={a}
local geometry=install()
box(a,-1200,190,800,550);geometry.scan()
a.floating=false;box(a,-1490,54,1200,900);geometry.scan()
a.floating=true;box(a,-1000,200,600,400);geometry.scan();drain()
assert_box(a,-1200,190,800,550)
print('PASS individual tile/float round trip')

-- Snapshot inside the mode wrapper catches even a move since the last poll.
box(a,-1150,210,760,510)
o.workspace_mode({workspace=1,mode='dwindle'})
o.workspace_mode({workspace=1,mode='floating'});drain()
assert_box(a,-1150,210,760,510)
print('PASS workspace mode round trip, including latest unpolled geometry')

box(a,-1100,230,730,490);emit('window.close',a);windows={};geometry.scan()
local b=window(2,'editor',1);windows={b};emit('window.open',b);drain()
assert_box(b,-1100,230,730,490)
print('PASS close/reopen with a new stable ID')

-- A compositor may keep the closed surface in its window list while fading it.
-- It must not reclaim the slot just released by window.close.
emit('window.close',b);geometry.scan()
local replacement=window(20,'editor',1);windows={b,replacement}
emit('window.open',replacement);drain()
assert_box(replacement,-1100,230,730,490)
windows={replacement};geometry.scan();b=replacement
print('PASS closing animation cannot reclaim a freed geometry slot')

-- The old surface may disappear and its replacement map between two samples,
-- without a close callback being delivered to this Lua configuration.
box(b,-1350,170,680,470);geometry.scan()
replacement=window(21,'editor',1);windows={replacement}
geometry.scan();drain()
assert_box(replacement,-1350,170,680,470)
b=replacement
print('PASS stale owners are retired before allocating reopened windows')

local c=window(3,'editor',1);windows={b,c};emit('window.open',c);drain()
box(b,-1400,100,600,440);box(c,-800,300,650,500);geometry.scan()
emit('window.close',b);windows={c};geometry.scan()
local d=window(4,'editor',1);windows={c,d};emit('window.open',d);drain()
assert_box(d,-1400,100,600,440);assert_box(c,-800,300,650,500)
print('PASS concurrent same-app windows retain separate geometry')

local e=window(5,'editor',2);windows={c,d,e};emit('window.open',e);drain()
assert_box(e,-1300,150,700,500)
print('PASS app geometry is scoped to its workspace')

geometry.flush()
d.floating=false;box(d,-1490,54,1200,900);geometry.scan();geometry.flush()
geometry=install()
d.floating=true;box(d,-1000,200,600,400);geometry.scan();drain()
assert_box(d,-1400,100,600,440)
print('PASS reload while tiled preserves the last floating geometry')

geometry.flush();box(d,-1490,54,1200,900) -- Simulate a cascade while reloading.
geometry=install();assert_box(d,-1400,100,600,440)
print('PASS reload restores live window geometry from disk')

geometry=install(function() o.workspace_mode({default='dwindle'}) end)
assert(not d.floating)
geometry=install(function() o.workspace_mode({default='floating'}) end)
assert_box(d,-1400,100,600,440)
print('PASS default desktop layout changes across fresh config contexts')

box(d,-1550,10,600,440);geometry.scan()
d.floating=false;geometry.scan();d.floating=true;box(d,-1000,100,700,500);geometry.scan();drain()
assert_box(d,-1550,10,600,440)
box(d,-1400,100,600,440);geometry.scan()
print('PASS unchanged monitor preserves intentionally overlapping screen edges')

d.fullscreen=1;box(d,-1500,0,1500,1000);geometry.scan()
emit('window.close',d);windows={c,e};geometry.scan()
local f=window(6,'editor',1);windows={c,e,f};emit('window.open',f);drain()
assert_box(f,-1400,100,600,440)
print('PASS fullscreen geometry does not replace the normal floating rectangle')

f.floating=false;geometry.scan()
f.monitor={name='small',x=0,y=0,width=800,height=600,scale=2,transform=0,reserved={top=20,bottom=10}}
f.floating=true;geometry.scan();drain()
assert_box(f,2,52,396,236)
print('PASS changed monitor/scale clamps the saved rectangle into view')

-- A pending restore may outlive its target and the address may be reused.
f.floating=false;geometry.scan();f.floating=true;geometry.scan()
emit('window.close',f)
local g=window(7,'different-app',1);g.address=f.address;box(g,-1250,160,500,350)
windows={c,e,g};emit('window.open',g);drain()
assert_box(g,-1250,160,500,350)
print('PASS stale timer cannot move a replacement window at the same address')

geometry.flush()
local file=assert(io.open(state,'a'));file:write('os.execute("false")\ninvalid\tstate\n');file:close()
geometry=install();geometry.flush()
local saved=assert(io.open(state,'r'));assert(saved:read('*l')=='omarchyutils-floating-geometry-v1');saved:close()
print('PASS malformed state is ignored as data without execution')
os.remove(state);os.remove(state..'.tmp')
