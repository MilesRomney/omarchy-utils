/* Shared policy; subframes, resources and form submissions stay untouched. */
/* global module */
const ZenAppRouting = (() => {
  function origin(url) {
    try {
      const parsed = new URL(url);
      return ["http:", "https:"].includes(parsed.protocol) ? parsed.origin : null;
    } catch { return null; }
  }
  function external(app, url) {
    const target = origin(url);
    return !!target && !app.origins.includes(target);
  }
  function bridgeToken(url) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== "http:" || parsed.hostname !== "127.0.0.1" ||
          !parsed.port || parsed.search || parsed.hash) return null;
      return /^\/zen-app\/([a-f0-9]{64})$/.exec(parsed.pathname)?.[1] || null;
    } catch { return null; }
  }
  return { origin, external, bridgeToken };
})();
if (typeof module !== "undefined") module.exports = ZenAppRouting;
