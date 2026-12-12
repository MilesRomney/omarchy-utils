const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const model = vm.createContext({});
vm.runInContext(fs.readFileSync(path.join(__dirname, '../plugin/Model.js'), 'utf8'), model);
function state(data = {}) { return JSON.stringify({version:1,running:true,updated_at:100, ...data}); }
test('malformed and oversized snapshots fail closed', () => {
  for (const raw of ['{bad','[]','{}',' '.repeat(1048577)]) assert.equal(model.parse(raw).running,false);
});
test('untrusted names stay literal and shared tooltip markup is neutralized', () => {
  const label = '<img src="https://example.invalid/tracker"> & workload';
  const result=model.parse(state({games:[{appid:'2357570',name:label}],workloads:[{id:'safe.scope',label,kind:'unit'}]}));
  assert.equal(result.games[0].name,label); assert.equal(result.workloads[0].label,label);
  assert.equal(model.escapeMarkup(label),'&lt;img src=&quot;https://example.invalid/tracker&quot;&gt; &amp; workload');
});
test('invalid mode, budgets and accounting numbers are bounded', () => {
  const result=model.parse(state({mode:'execute',budget_percent:9000,active:'yes',protected_count:-1,workloads:[{id:'safe.scope',kind:'unit',cpu_percent:-5,limit_percent:Infinity}]}));
  assert.equal(result.mode,'auto'); assert.equal(result.active,false); assert.equal(result.budget_percent,400);
  assert.equal(result.protected_count,0); assert.equal(result.workloads[0].cpu_percent,0); assert.equal(result.workloads[0].limit_percent,0);
});
test('collections, names, summaries and diagnostics have limits', () => {
  const result=model.parse(state({games:Array(60).fill({appid:'123',name:'a'.repeat(2000)}),workloads:Array(300).fill({id:'x',label:'x'.repeat(2000),kind:'container'}),errors:Array(50).fill('e'.repeat(2000)),summary:'s'.repeat(2000)}));
  assert.equal(result.games.length,32); assert.equal(result.games[0].name.length,256);
  assert.equal(result.workloads.length,128); assert.equal(result.workloads[0].label.length,256);
  assert.equal(result.errors.length,8); assert.equal(result.errors[0].length,600); assert.equal(result.summary.length,500);
});
test('invalid identifiers and workload kinds do not become rows', () => {
  const result=model.parse(state({games:[{appid:'../x'}],workloads:[{id:'x',kind:'shell'},{id:'',kind:'unit'}]}));
  assert.equal(result.games.length,0); assert.equal(result.workloads.length,0);
});
test('stale and future snapshots are offline', () => {
  const result=model.parse(state()); assert.equal(model.isLive(result,105),true); assert.equal(model.isLive(result,120),false); assert.equal(model.isLive(result,80),false);
});
test('aggregate usage adds only sanitized workload CPU values', () => {
  const result=model.parse(state({workloads:[{id:'a',kind:'unit',cpu_percent:34},{id:'b',kind:'container',cpu_percent:40.5}]}));
  assert.equal(model.usedCpu(result),74.5);
});
