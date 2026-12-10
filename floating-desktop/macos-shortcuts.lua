-- Mac-style SUPER+K, using Omarchy's down/up split to avoid stuck modifiers.
local M = {}

function M.ctrl_k(window)
  -- Omitting a target sends to the focused surface, including layer-shell
  -- menus, just like Omarchy's universal clipboard shortcuts. Tests may target
  -- their own disposable window without changing the user's focus.
  local target = window and ("address:" .. window.address) or nil
  local id = window and window.stable_id or nil
  hl.dispatch(hl.dsp.send_key_state({ mods = "CTRL", key = "K", state = "down", window = target }))
  hl.timer(function()
    if target then
      local current = hl.get_window(target)
      if not current or current.stable_id ~= id then return end
    end
    hl.dispatch(hl.dsp.send_key_state({ mods = "CTRL", key = "K", state = "up", window = target }))
  end, { timeout = 50, type = "oneshot" })
end

function M.install()
  o.rebind("SUPER + K", "Application Ctrl+K", function() M.ctrl_k() end)
  -- Use the defaults' modifier order: this Hyprland version's unbind matches
  -- the original chord spelling even when another order has the same modmask.
  o.rebind("SUPER + ALT + K", "Keybindings", "omarchy-menu-keybindings")
  o.rebind("SUPER + CTRL + ALT + K", "Tmux keybindings", "omarchy-menu-tmux-keybindings")
end

return M
