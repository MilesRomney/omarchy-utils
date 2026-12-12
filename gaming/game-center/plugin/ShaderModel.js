// Only bounded, validated state reaches the shell's long-lived UI process.
function number(value, fallback, min, max) {
  return typeof value === "number" && isFinite(value) && value >= min && value <= max ? value : fallback;
}
function label(value, max) {
  return typeof value === "string" ? value.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, "").slice(0, max || 256) : "";
}
function escapeMarkup(value) {
  return label(value, 256).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function empty() {
  return { running: false, updated_at: 0, limit_percent: 100, cpu_percent: 0, worker_count: 0, games: [], game_compilation: [], errors: [], enforced: false };
}
function parse(raw) {
  if (typeof raw !== "string" || raw.length > 1048576) return empty();
  var data;
  try { data = JSON.parse(raw); } catch (e) { return empty(); }
  if (!data || typeof data !== "object" || Array.isArray(data) || data.version !== 1) return empty();
  var result = empty();
  result.running = data.running === true;
  result.updated_at = number(data.updated_at, 0, 0, 1e12);
  result.limit_percent = Math.round(number(data.limit_percent, 100, 25, 400));
  result.cpu_percent = number(data.cpu_percent, 0, 0, 100000);
  result.worker_count = Math.round(number(data.worker_count, 0, 0, 100000));
  result.enforced = data.enforced === true;
  result.games = (Array.isArray(data.games) ? data.games : []).slice(0, 64).filter(function(g) {
    return g && /^\d{1,12}$/.test(String(g.appid));
  }).map(function(g) {
    return {
      appid: String(g.appid), name: label(g.name, 256) || String(g.appid),
      state: label(g.state, 40), percent: number(g.percent, null, 0, 100),
      completed: Math.floor(number(g.completed, 0, 0, 1e12)), total: Math.floor(number(g.total, 0, 0, 1e12)),
      workers: Math.round(number(g.workers, 0, 0, 100000)), updated_at: number(g.updated_at, 0, 0, 1e12)
    };
  });
  result.game_compilation = (Array.isArray(data.game_compilation) ? data.game_compilation : []).slice(0,16).filter(function(g) {
    return g && /^[1-9][0-9]{0,11}$/.test(String(g.appid));
  }).map(function(g) {
    return { appid: String(g.appid), name: label(g.name,256), state: ["compiling","sampling","no-activity"].indexOf(g.state)>=0 ? g.state : "no-activity",
      renderer: g.renderer === "DXVK" ? "DXVK" : "unknown", active_threads: Math.round(number(g.active_threads,0,0,2048)),
      compiler_threads: Math.round(number(g.compiler_threads,0,0,2048)), cpu_percent: number(g.cpu_percent,0,0,100000), percent:null, throttled:false };
  });
  result.errors = (Array.isArray(data.errors) ? data.errors : []).slice(0, 8).map(function(v) { return label(v, 500); }).filter(function(v) { return v !== ""; });
  return result;
}
function isLive(state, now) {
  return state.running && state.updated_at > 0 && now - state.updated_at < 12 && now >= state.updated_at - 5;
}
