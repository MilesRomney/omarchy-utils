const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function fixture() {
  const event = () => ({addListener(callback) { this.callback = callback; }});
  const app = {id: 'test', origins: ['https://app.example']};
  const tabs = new Map([[1, {id: 1, windowId: 10}], [2, {id: 2, windowId: 10}],
    [3, {id: 3, windowId: 20, openerTabId: 2}]]);
  const removed = [];
  const browser = {
    runtime: {sendNativeMessage: async () => ({ok: true, target: 'system'}), onMessage: event()},
    windows: {getAll: async () => [{id: 10}], onRemoved: event()},
    sessions: {getWindowValue: async () => app},
    tabs: {get: async id => tabs.get(id), remove: async id => removed.push(id), onRemoved: event()},
    webRequest: {onBeforeRequest: event()},
    webNavigation: {onCreatedNavigationTarget: event()},
    browserAction: {onClicked: event()}, commands: {onCommand: event()},
  };
  const context = vm.createContext({browser, URL, setTimeout, console});
  for (const file of ['routing.js', 'background.js'])
    vm.runInContext(fs.readFileSync(path.join(__dirname, '../extension', file), 'utf8'), context);
  return {browser, removed};
}

test('external handoff never closes a tab belonging to an app window', async () => {
  const {browser, removed} = fixture();
  // A navigation-target event can leave inherited-child metadata on the root.
  browser.webNavigation.onCreatedNavigationTarget.callback({sourceTabId: 2, tabId: 1});
  const result = await browser.webRequest.onBeforeRequest.callback({tabId: 1, method: 'GET', url: 'https://external.example'});
  assert.equal(result.cancel, true);
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.deepEqual(removed, []);
});

test('external handoff still closes an inherited child popup', async () => {
  const {browser, removed} = fixture();
  browser.webNavigation.onCreatedNavigationTarget.callback({sourceTabId: 2, tabId: 3});
  const result = await browser.webRequest.onBeforeRequest.callback({tabId: 3, method: 'GET', url: 'https://external.example'});
  assert.equal(result.cancel, true);
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.deepEqual(removed, [3]);
});
