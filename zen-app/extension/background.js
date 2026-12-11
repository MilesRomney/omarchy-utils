/* global browser, ZenAppRouting */
"use strict";
const HOST = "io.omarchyutils.zen_app";
const KEY = "omarchyutils-zen-app";
const appWindows = new Map();
const childTabs = new Map();
const launches = new Set();

async function native(message) {
  const result = await browser.runtime.sendNativeMessage(HOST, message);
  if (!result?.ok) throw new Error(result?.error || "Native helper failed");
  return result;
}

const initialized = (async () => {
  for (const win of await browser.windows.getAll()) {
    const saved = await browser.sessions.getWindowValue(win.id, KEY).catch(() => null);
    if (saved) appWindows.set(win.id, saved);
  }
})();

async function context(tabId, seen = new Set()) {
  await initialized;
  if (seen.has(tabId)) return null;
  seen.add(tabId);
  const tab = await browser.tabs.get(tabId).catch(() => null);
  if (!tab) return null;
  if (appWindows.has(tab.windowId)) return appWindows.get(tab.windowId);
  if (childTabs.has(tabId)) return childTabs.get(tabId);
  // window.open/target=_blank can navigate before tabs.onCreated has fired.
  if (tab.openerTabId !== undefined) {
    const parent = await context(tab.openerTabId, seen);
    if (parent) { childTabs.set(tabId, parent); return parent; }
  }
  return null;
}

async function openInZen(url, sourceTab) {
  const tab = await browser.tabs.get(sourceTab).catch(() => null);
  const windows = await browser.windows.getAll({ windowTypes: ["normal"] });
  const candidates = windows.filter(win => !win.incognito && !appWindows.has(win.id));
  const target = candidates.find(win => win.focused) || candidates[0];
  if (target) {
    const options = { windowId: target.id, url, active: true };
    if (tab?.cookieStoreId && tab.cookieStoreId !== "firefox-private") options.cookieStoreId = tab.cookieStoreId;
    await browser.tabs.create(options);
    await browser.windows.update(target.id, { focused: true });
  } else {
    const options = { type: "normal", url, focused: true };
    if (tab?.cookieStoreId && tab.cookieStoreId !== "firefox-private") options.cookieStoreId = tab.cookieStoreId;
    await browser.windows.create(options);
  }
}

async function openExternal(app, url, sourceTab) {
  const result = await native({ op: "external", app_id: app.id, url });
  if (result.target === "zen") await openInZen(url, sourceTab);
}

async function launch(sender) {
  const token = ZenAppRouting.bridgeToken(sender.tab?.url);
  if (!token || sender.frameId !== 0 || launches.has(token)) return { handled: false };
  launches.add(token);
  let win;
  try {
    const result = await native({ op: "claim", token });
    if (result.setup) {
      await native({ op: "complete", token, ok: true });
      return { setup: true };
    }
    const app = result.app;
    win = await browser.windows.create({ type: "popup", url: "about:blank",
      titlePreface: `${app.name} (Zen App) — `, width: 1200, height: 850, focused: true });
    appWindows.set(win.id, app);
    await browser.sessions.setWindowValue(win.id, KEY, app);
    await browser.tabs.update(win.tabs[0].id, { url: app.url });
    await native({ op: "complete", token, ok: true });
    // Do not close the bridge until the native launcher has the success result.
    await browser.tabs.remove(sender.tab.id);
    return { handled: true };
  } catch (error) {
    if (win) await browser.windows.remove(win.id).catch(() => {});
    await native({ op: "complete", token, ok: false, error: error.message }).catch(() => {});
    return { error: error.message };
  } finally { launches.delete(token); }
}

browser.runtime.onMessage.addListener(async (message, sender) => {
  if (!sender.tab) return undefined;
  if (message?.type === "bridge") return launch(sender);
  if (message?.type === "context") {
    const app = await context(sender.tab.id);
    return app ? { origins: app.origins } : null;
  }
  if (message?.type === "external-link") {
    const app = await context(sender.tab.id);
    if (!app || !ZenAppRouting.external(app, message.url)) return { handled: false };
    try {
      await openExternal(app, message.url, sender.tab.id);
      return { handled: true };
    } catch (error) { return { handled: false, error: error.message }; }
  }
  return undefined;
});

browser.webRequest.onBeforeRequest.addListener(async details => {
  if (details.tabId < 0 || details.method !== "GET") return {};
  const app = await context(details.tabId);
  if (!app || !ZenAppRouting.external(app, details.url)) return {};
  try {
    await openExternal(app, details.url, details.tabId);
    if (childTabs.has(details.tabId)) {
      // Navigation-target events can also mark a root app tab as inherited.
      // Check its actual window at cleanup time; never close an app's own tab.
      setTimeout(async () => {
        const tab = await browser.tabs.get(details.tabId).catch(() => null);
        if (tab && !appWindows.has(tab.windowId)) {
          await browser.tabs.remove(details.tabId).catch(() => {});
        }
      }, 0);
    }
    return { cancel: true };
  } catch (error) {
    console.error("Zen App external-link routing:", error);
    return {}; // A missing helper must not make a clicked link disappear.
  }
}, { urls: ["http://*/*", "https://*/*"], types: ["main_frame"] }, ["blocking"]);

browser.tabs.onRemoved.addListener(id => childTabs.delete(id));
browser.windows.onRemoved.addListener(id => appWindows.delete(id));
browser.webNavigation.onCreatedNavigationTarget.addListener(details => {
  // Some window.open popups have no openerTabId when their first request is
  // dispatched. This event supplies the source even for those windows.
  const inherited = context(details.sourceTabId);
  childTabs.set(details.tabId, inherited);
  inherited.then(app => {
    if (app) childTabs.set(details.tabId, app);
    else childTabs.delete(details.tabId);
  }).catch(() => childTabs.delete(details.tabId));
});

async function showInBrowser(tab) {
  const app = await context(tab.id);
  if (app && ZenAppRouting.origin(tab.url)) await openExternal(app, tab.url, tab.id);
}
browser.browserAction.onClicked.addListener(showInBrowser);
browser.commands.onCommand.addListener(async command => {
  if (command === "open-in-browser") {
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    if (tab) await showInBrowser(tab);
  }
});
