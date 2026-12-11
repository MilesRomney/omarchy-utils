/* global browser */
"use strict";
(async () => {
  if (window === window.top && /^http:\/\/127\.0\.0\.1:\d+\/zen-app\/[a-f0-9]{64}$/.test(location.href)) {
    try {
      const response = await browser.runtime.sendMessage({ type: "bridge" });
      const update = () => {
        const status = document.getElementById("status");
        if (status) status.textContent = response?.setup ? "Helper connected. You can now launch Zen Apps." :
          response?.error ? `Helper error: ${response.error}` : "Opening your app…";
      };
      if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", update, { once: true });
      else update();
    } catch (error) { console.error("Zen App setup:", error); }
    return;
  }
  const app = await browser.runtime.sendMessage({ type: "context" }).catch(() => null);
  if (!app) return;
  function intercept(event) {
    if (!event.isTrusted || event.defaultPrevented ||
        (event.type === "click" ? event.button !== 0 : event.button !== 1)) return;
    const link = event.composedPath().find(node => node instanceof HTMLAnchorElement);
    if (!link || link.hasAttribute("download")) return;
    let url;
    try { url = new URL(link.href); } catch { return; }
    if (!["http:", "https:"].includes(url.protocol) || app.origins.includes(url.origin)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    browser.runtime.sendMessage({ type: "external-link", url: url.href }).then(result => {
      if (!result?.handled) location.assign(url.href);
    }).catch(() => location.assign(url.href));
  }
  window.addEventListener("click", intercept, true);
  window.addEventListener("auxclick", intercept, true);
})();
