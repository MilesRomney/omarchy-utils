const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const model = vm.createContext({});
vm.runInContext(fs.readFileSync(path.join(__dirname, '../plugin/Model.js'), 'utf8'), model);
function state(overrides = {}) { return JSON.stringify({version: 1, running: true, updated_at: 100, ...overrides}); }
test('malformed or oversized state fails closed to offline', () => {
  for (const raw of ['{broken', '[]', '{}', ' '.repeat(1048577)]) assert.equal(model.parse(raw).running, false);
});
test('markup game titles remain literal while tooltip text is neutralized', () => {
  const malicious = '<img src="https://example.invalid/tracker"> & shader';
  const result = model.parse(state({games: [{appid: 123, name: malicious, percent: 0}]}));
  assert.equal(result.games[0].name, malicious);
  assert.equal(result.games[0].percent, 0);
  assert.equal(model.escapeMarkup(malicious), '&lt;img src=&quot;https://example.invalid/tracker&quot;&gt; &amp; shader');
});
test('invalid percent is unknown rather than fabricated progress', () => {
  const result = model.parse(state({games: [{appid: '123', name: 'Game', percent: -1}, {appid: '456', percent: null}]}));
  assert.equal(result.games[0].percent, null);
  assert.equal(result.games[1].percent, null);
});
test('limits, collections and strings are bounded', () => {
  const result = model.parse(state({limit_percent: 900, games: Array(100).fill({appid: '123', name: 'a'.repeat(2000)}), errors: Array(100).fill('x'.repeat(2000))}));
  assert.equal(result.limit_percent, 100);
  assert.equal(result.games.length, 64);
  assert.equal(result.games[0].name.length, 256);
  assert.equal(result.errors.length, 8);
  assert.equal(result.errors[0].length, 500);
});
test('stale daemon snapshots are not presented as live', () => {
  const result = model.parse(state());
  assert.equal(model.isLive(result, 105), true);
  assert.equal(model.isLive(result, 120), false);
  assert.equal(model.isLive(result, 10), false);
});
test('invalid game identifiers never become shell rows', () => {
  assert.equal(model.parse(state({games: [{appid: '../Steam', name: 'bad'}]})).games.length, 0);
});
test('in-game activity is bounded, separate, never throttled and never a percent', () => {
  const data=model.parse(state({game_compilation:[{appid:'123',name:'Overwatch',state:'compiling',renderer:'DXVK',active_threads:13,cpu_percent:1000,percent:50,throttled:true}]}));
  assert.equal(data.game_compilation[0].active_threads,13);
  assert.equal(data.game_compilation[0].cpu_percent,1000);
  assert.equal(data.game_compilation[0].percent,null);
  assert.equal(data.game_compilation[0].throttled,false);
  assert.equal(data.worker_count,0);
});
