-- Stable window order: raising floating windows must not turn cycling into
-- a two-window toggle. Class identifies an application across workspaces.
local cycle = {}

function cycle.next(same_app)
  local active = hl.get_active_window()
  if same_app and not active then return end
  local workspace = active and active.workspace or hl.get_active_special_workspace() or hl.get_active_workspace()
  if not same_app and not workspace then return end

  local windows = {}
  for _, window in ipairs(hl.get_windows()) do
    local matches = same_app and active.class ~= "" and window.class == active.class
      or not same_app and window.workspace and window.workspace.id == workspace.id
    if matches and window.accepts_input and not window.hidden then
      table.insert(windows, window)
    end
  end
  table.sort(windows, function(a, b) return a.stable_id < b.stable_id end)
  if #windows == 0 then return end

  local index = 0
  for i, window in ipairs(windows) do
    if active and window.address == active.address then index = i; break end
  end
  local target = windows[index % #windows + 1]
  hl.dispatch(hl.dsp.focus({ window = target }))
  hl.dispatch(hl.dsp.window.bring_to_top())
end

return cycle
