// Regression tests for the shared wire boundary; run: node --test tests/test_dashboard.js
const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname,'../dashboard/ws.js'),'utf8');
test('dashboard pages keep handlers CSP-safe and child transparency refreshes while hidden',()=>{
  for(const page of ['index.html','kid.html']){
    const html=fs.readFileSync(path.join(__dirname,`../dashboard/${page}`),'utf8');
    assert.doesNotMatch(html,/\son[a-z]+\s*=/i,`${page} must not use inline event handlers`);
  }
  const kid=fs.readFileSync(path.join(__dirname,'../dashboard/kid.js'),'utf8');
  assert.doesNotMatch(kid,/document\.hidden/);
});
function harness() {
  const received = [];
  const sent = [];
  const timers = [];
  class Socket {
    static OPEN=1;
    constructor(url){this.url=url;this.readyState=1;}
    send(value){sent.push(JSON.parse(value));}
    close(){this.readyState=3;this.onclose?.();}
  }
  const window={};
  for(const name of ['renderKidCards','updateKidStatus','updateKidActivity','showRestrictedAlert','showIncomingMessage','showErrorAlert','showSOSAlert','renderReports','renderKidUsage','renderAuditLogs','renderKidAuditLogs','renderQuota','showBlockExplanation','refreshRequests','refreshSelectedPolicy','clearKidDeletedData'])window[name]=(...args)=>received.push([name,...args]);
  const context=vm.createContext({window,WebSocket:Socket,Family:{session:{csrf_token:'csrf'}},document:{getElementById:()=>null},setTimeout:fn=>{timers.push(fn);return timers.length;},clearTimeout:()=>{}});
  vm.runInContext(source+';this.WSClient=WSClient',context);
  return {client:new context.WSClient('wss://family.test/ws',0),context,received,sent,timers};
}
test('parent authenticates before asking for children with the exact sender id',()=>{
  const h=harness();h.client.connect();h.client.ws.onopen();
  assert.deepEqual(h.sent,[{id:0,func:'hello',data:{role:'parent',csrf_token:'csrf'}},{id:0,func:'get_all_kids',data:{}}]);
});
test('offline sends fail and do not fabricate successful delivery',()=>{
  const h=harness();assert.equal(h.client.call('send_message',{to:[1],text:'Hello'}),false);
  assert.equal(h.sent.length,0);assert.equal(h.received[0][0],'showErrorAlert');
});
test('status and activity use sender in the envelope rather than an untrusted nested kid id',()=>{
  const h=harness();h.client.handleIncoming({id:2,func:'status_changed',data:{kid_id:99,status:'studying',online:true}});
  h.client.handleIncoming({id:2,func:'kid_activity',data:{kid_id:99,app:'notepad.exe',domain:'example.org',used_sec:35}});
  assert.deepEqual(h.received,[['updateKidStatus',2,'studying',true],['updateKidActivity',2,'notepad.exe','example.org',35]]);
});
test('incoming messages retain sender identity and literal text',()=>{
  const h=harness();h.client.handleIncoming(JSON.stringify({id:3,func:'incoming_message',data:{text:'<img src=x onerror=alert(1)>'}}));
  assert.deepEqual(h.received,[['showIncomingMessage',3,'<img src=x onerror=alert(1)>']]);
});
test('only system sender can produce error alerts',()=>{
  const h=harness();h.client.handleIncoming({id:4,func:'error_alert',data:{message:'fake'}});
  assert.equal(h.received.length,0);h.client.handleIncoming({id:-1,func:'error_alert',data:{message:'Target offline'}});
  assert.deepEqual(h.received,[['showErrorAlert','Target offline']]);
});
test('malformed and null frames cannot stop the message dispatcher',()=>{
  const h=harness();for(const value of ['{','null','false','[]',{id:0,func:'all_kids_data',data:null},{id:'0',func:'all_kids_data',data:[]},{id:0,func:'all_kids_data',data:{}}])h.client.handleIncoming(value);
  assert.equal(h.received.length,0);h.client.handleIncoming({id:0,func:'all_kids_data',data:[]});assert.equal(h.received[0][0],'renderKidCards');
});
test('parent and child transparency views receive the same report and audit data',()=>{
  const h=harness();const report={total_today_sec:60,top_apps:[{subject:'notepad.exe',duration_sec:60}]};const audit=[{action:'policy_updated'}];
  h.client.handleIncoming({id:-1,func:'reports_data',data:report});h.client.handleIncoming({id:-1,func:'audit_data',data:audit});
  assert.deepEqual(h.received,[['renderReports',report],['renderKidUsage',report],['renderAuditLogs',audit],['renderKidAuditLogs',audit]]);
});
test('closing the page cancels reconnect, while an unexpected disconnect schedules retry',()=>{
  const h=harness();h.client.connect();h.client.ws.onopen();h.client.ws.close();assert.equal(h.timers.length,1);
  h.client.close();const count=h.sent.length;h.client.connect();assert.equal(h.sent.length,count);assert.equal(h.client.closed,true);
});
test('child-view authentication uses authenticated child id and role',()=>{
  const h=harness();const child=new h.context.WSClient('wss://family.test/ws',7,'child-view');child.connect();child.ws.onopen();
  assert.equal(h.sent[0].id,7);assert.equal(h.sent[0].data.role,'child-view');assert.deepEqual(h.sent.map(row=>row.func),['hello','get_reports','get_audit']);
});
function apiHarness(status=200,payload={ok:true}) {
  const calls=[];const location={protocol:'https:',host:'family.test',href:''};
  const context=vm.createContext({location,fetch:async(...args)=>{calls.push(args);return{status,ok:status>=200&&status<300,json:async()=>payload};},document:{createElement:()=>({}),getElementById:()=>null}});
  vm.runInContext(fs.readFileSync(path.join(__dirname,'../dashboard/config.js'),'utf8')+';this.Family=Family',context);
  return {api:context.Family,calls,location};
}
test('all authenticated HTTP writes carry CSRF and same-origin cookie credentials',async()=>{
  const h=apiHarness();h.api.session={csrf_token:'csrf'};await h.api.api('/commands',{method:'POST',body:{child_id:2,kind:'lock',data:{}}});
  assert.equal(h.calls[0][0],'/commands');assert.equal(h.calls[0][1].headers['X-CSRF-Token'],'csrf');assert.equal(h.calls[0][1].credentials,'same-origin');
  assert.deepEqual(JSON.parse(h.calls[0][1].body),{child_id:2,kind:'lock',data:{}});
});
test('a missing session redirects the dashboard to real login',async()=>{
  const h=apiHarness(401,{detail:'Unauthorized'});await assert.rejects(h.api.loadSession());assert.equal(h.location.href,'login.html');
});
test('bad login stays on the login screen and exposes server explanation',async()=>{
  const h=apiHarness(401,{detail:'Account temporarily locked'});await assert.rejects(h.api.api('/auth/login',{method:'POST',body:{username:'demo',password:'incorrect'}}),/Account temporarily locked/);assert.equal(h.location.href,'');
});
test('quiet hours suppress ordinary sounds across midnight and leave day boundaries precise',()=>{
  const h=apiHarness();const hours={start:'21:00',end:'07:00'};const at=(hour,minute=0)=>({getHours:()=>hour,getMinutes:()=>minute});
  assert.equal(h.api.inQuietHours(hours,at(21)),true);assert.equal(h.api.inQuietHours(hours,at(6,59)),true);assert.equal(h.api.inQuietHours(hours,at(7)),false);assert.equal(h.api.inQuietHours(hours,at(20,59)),false);
  assert.equal(h.api.inQuietHours(null,at(10)),true);
});
test('data_deleted frame clears child transparency cache',()=>{
  const h=harness();h.client.handleIncoming({id:-1,func:'data_deleted',data:{}});
  assert.deepEqual(h.received,[['clearKidDeletedData']]);
});
