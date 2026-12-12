const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
function load(name){const model=vm.createContext({});vm.runInContext(fs.readFileSync(path.join(__dirname,'../plugin',name),'utf8'),model);return model;}
const optimizer=load('OptimizerModel.js');
const shader=load('ShaderModel.js');
function state(data={}){return JSON.stringify({version:1,running:true,updated_at:100,...data});}
for(const [name,model] of [['optimizer',optimizer],['shader',shader]]){
 test(`${name}: malformed and oversized snapshots fail closed`,()=>{for(const raw of ['{bad','[]','{}',' '.repeat(1048577)]) assert.equal(model.parse(raw).running,false);});
 test(`${name}: markup labels stay literal and shared tooltip sinks are escaped`,()=>{
  const attack='<img src="https://example.invalid/tracker"> & game';
  assert.equal(model.parse(state({games:[{appid:'2357570',name:attack}]})).games[0].name,attack);
  assert.equal(model.escapeMarkup(attack),'&lt;img src=&quot;https://example.invalid/tracker&quot;&gt; &amp; game');
 });
 test(`${name}: stale snapshots are offline`,()=>{const s=model.parse(state());assert.equal(model.isLive(s,105),true);assert.equal(model.isLive(s,120),false);assert.equal(model.isLive(s,80),false);});
 test(`${name}: invalid game IDs never become rows`,()=>{assert.equal(model.parse(state({games:[{appid:'../Steam'}]})).games.length,0);});
}
test('optimizer: modes, accounting, lists and strings are bounded',()=>{
 const s=optimizer.parse(state({mode:'shell',active:'true',budget_percent:9000,workloads:Array(300).fill({id:'test.scope',label:'x'.repeat(2000),kind:'unit',cpu_percent:-5}),errors:Array(50).fill('e'.repeat(2000))}));
 assert.equal(s.mode,'auto');assert.equal(s.active,false);assert.equal(s.budget_percent,400);assert.equal(s.workloads.length,128);assert.equal(s.workloads[0].label.length,256);assert.equal(s.workloads[0].cpu_percent,0);assert.equal(s.errors.length,8);
});
test('optimizer: busiest-first ordering preserves the input and uses stable ties',()=>{
 const s=optimizer.parse(state({workloads:[{id:'b',label:'Browser',kind:'unit',cpu_percent:20},{id:'c',label:'CI build',kind:'container',cpu_percent:90},{id:'a',label:'Agent',kind:'unit',cpu_percent:20}]}));
 const sorted=optimizer.busiest(s.workloads);assert.deepEqual(Array.from(sorted,w=>w.id),['c','a','b']);assert.deepEqual(Array.from(s.workloads,w=>w.id),['b','c','a']);
});
test('optimizer: section IPC accepts only known names',()=>{
 for(const text of ['optimizer','Optimizer','0'])assert.equal(optimizer.sectionIndex(text),0);
 for(const text of ['shaders','Shader Workshop','shader-workshop','1'])assert.equal(optimizer.sectionIndex(text),1);
 for(const text of ['../x','execute','2'])assert.equal(optimizer.sectionIndex(text),-1);
});
test('shader: unknown progress never turns into a percentage',()=>{const s=shader.parse(state({games:[{appid:'123',percent:-1},{appid:'124',percent:null}]}));assert.equal(s.games[0].percent,null);assert.equal(s.games[1].percent,null);});
test('shader: runtime activity stays observed-only with unknown completion',()=>{
 const s=shader.parse(state({game_compilation:[{appid:'2357570',name:'Overwatch',state:'compiling',renderer:'DXVK',active_threads:8,compiler_threads:13,cpu_percent:340,percent:100,throttled:true}]}));
 assert.equal(s.game_compilation[0].percent,null);assert.equal(s.game_compilation[0].throttled,false);assert.equal(s.game_compilation[0].active_threads,8);
});
test('shader: runtime lists and diagnostics are bounded',()=>{
 const s=shader.parse(state({game_compilation:Array(100).fill({appid:'2357570',name:'x'.repeat(1000),renderer:'unknown',state:'made-up'}),errors:Array(50).fill('e'.repeat(2000))}));
 assert.equal(s.game_compilation.length,16);assert.equal(s.game_compilation[0].name.length,256);assert.equal(s.game_compilation[0].state,'no-activity');assert.equal(s.errors.length,8);
});
