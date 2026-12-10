local binds = { ['SUPER + CTRL + K'] = 'Herdr', ['SUPER + ALT + K'] = 'Old Tmux Help' }
local events, timers, current = {}, {}, { address = '0x1', stable_id = 1 }
o = { rebind = function(chord, label, action) binds[chord] = {label=label,action=action} end }
hl = {
  get_window = function() return current end,
  timer = function(fn,opts) assert(opts.timeout==50 and opts.type=='oneshot');timers[#timers+1]=fn end,
  dsp = { send_key_state = function(spec) return spec end },
  dispatch = function(spec) events[#events+1]=spec end,
}
local module=dofile('floating-desktop/macos-shortcuts.lua')
module.install()
assert(binds['SUPER + ALT + K'].action=='omarchy-menu-keybindings')
assert(binds['SUPER + CTRL + ALT + K'].action=='omarchy-menu-tmux-keybindings')
assert(binds['SUPER + CTRL + K']=='Herdr')
binds['SUPER + K'].action()
assert(#events==1 and events[1].mods=='CTRL' and events[1].key=='K' and events[1].state=='down' and events[1].window==nil)
timers[1]()
assert(#events==2 and events[2].state=='up' and events[2].window==nil)
module.ctrl_k(current)
assert(events[3].window=='address:0x1')
current={address='0x1',stable_id=2};timers[2]()
assert(#events==3) -- A delayed release cannot target a replacement at the same address.
print('Mac shortcut alias, down/up release, moved help chords, layer focus and Herdr checks passed')
