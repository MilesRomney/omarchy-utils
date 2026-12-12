// This runs inside the shell: reject malformed state and bound every label/list.
function number(value, fallback, min, max) {
  return typeof value === "number" && isFinite(value) && value >= min && value <= max ? value : fallback;
}
function label(value, max) {
  return typeof value === "string" ? value.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, "").slice(0, max || 256) : "";
}
function escapeMarkup(value) {
  return label(value, 512).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function empty() {
  return { version: 1, running: false, updated_at: 0, mode: "auto", active: false, budget_percent: 400,
    games: [], workloads: [], protected_count: 0, errors: [], summary: "" };
}
function parse(raw) {
  if (typeof raw !== "string" || raw.length > 1048576) return empty();
  var data;
  try { data = JSON.parse(raw); } catch (e) { return empty(); }
  if (!data || typeof data !== "object" || Array.isArray(data) || data.version !== 1) return empty();
  var result = empty();
  result.running = data.running === true;
  result.updated_at = number(data.updated_at, 0, 0, 1e12);
  result.mode = ["auto", "on", "off"].indexOf(data.mode) >= 0 ? data.mode : "auto";
  result.active = data.active === true;
  result.budget_percent = Math.round(number(data.budget_percent, 400, 100, 2000));
  result.protected_count = Math.round(number(data.protected_count, 0, 0, 100000));
  result.summary = label(data.summary, 500);
  result.games = (Array.isArray(data.games) ? data.games : []).slice(0, 32).filter(function(g) {
    return g && /^\d{1,12}$/.test(String(g.appid));
  }).map(function(g) { return { appid: String(g.appid), name: label(g.name, 256) || String(g.appid) }; });
  result.workloads = (Array.isArray(data.workloads) ? data.workloads : []).slice(0, 128).filter(function(w) {
    return w && typeof w.id === "string" && w.id.length > 0 && ["unit", "container"].indexOf(w.kind) >= 0;
  }).map(function(w) {
    return { id: label(w.id, 256), label: label(w.label, 256) || label(w.id, 256), kind: w.kind,
      cpu_percent: number(w.cpu_percent, 0, 0, 100000), limit_percent: number(w.limit_percent, 0, 0, 100000) };
  });
  result.errors = (Array.isArray(data.errors) ? data.errors : []).slice(0, 8).map(function(v) { return label(v, 600); }).filter(function(v) { return v !== ""; });
  return result;
}
function isLive(state, now) {
  return state.running && state.updated_at > 0 && now - state.updated_at < 15 && now >= state.updated_at - 5;
}
function usedCpu(state) {
  return state.workloads.reduce(function(sum, work) { return sum + work.cpu_percent; }, 0);
}
// Workload rows have no actions, so showing the busiest first does not move
// a target underneath the pointer while someone is making a decision.
function busiest(workloads) {
  return workloads.slice().sort(function(a, b) {
    return b.cpu_percent - a.cpu_percent || a.label.localeCompare(b.label) || a.id.localeCompare(b.id);
  });
}
function sectionIndex(value) {
  var normalized = String(value).toLowerCase().replace(/[ _-]/g, "");
  if (normalized === "0" || normalized === "optimizer") return 0;
  if (normalized === "1" || normalized === "shader" || normalized === "shaders" || normalized === "shaderworkshop") return 1;
  return -1;
}
