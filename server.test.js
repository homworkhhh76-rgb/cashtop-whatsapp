'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{createGateway}=require('./server');
test('Scoped user links, QR, pairing, one consented send, revocation and persistence',async()=>{
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'ct-test-')),admin='admin-test-32-characters-and-longer',key='mock-api-key',sessions=new Map(),calls=[];
const answer=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json'}});
async function upstream(url,opt){assert.equal(opt.headers['X-Api-Key'],key);const p=new URL(url).pathname,d=opt.body?JSON.parse(opt.body):null;calls.push({p,d});if(p==='/api/sessions'&&opt.method==='POST'){sessions.set(d.name,'SCAN_QR_CODE');return answer({});}if(p==='/api/sendText'){assert.equal(sessions.get(d.session),'WORKING');return answer({id:'test-message'});}let match=p.match(/^\/api\/sessions\/(ct_[a-f0-9]+)(\/logout)?$/);if(match){const id=match[1];if(!sessions.has(id))return answer({},404);if(opt.method==='DELETE'){sessions.delete(id);return answer({});}if(match[2]){sessions.set(id,'STOPPED');return answer({});}return answer({status:sessions.get(id)});}match=p.match(/^\/api\/(ct_[a-f0-9]+)\/auth\/(qr|request-code)$/);if(match){assert.equal(sessions.get(match[1]),'SCAN_QR_CODE');return match[2]==='qr'?new Response(new Uint8Array([137,80,78,71]),{headers:{'content-type':'image/png'}}):answer({code:'TEST-CODE'});}return answer({},404);}
const opts={base:'https://example.com',apiKey:key,adminToken:admin,dataDir:dir,upstreamFetch:upstream,rateLimit:false};
let app=createGateway(opts);await new Promise(r=>app.listen(0,'127.0.0.1',r));let base='http://127.0.0.1:'+app.address().port;const req=(p,t,d)=>fetch(base+'/api/'+p,{method:d===undefined?'GET':'POST',headers:{Authorization:'Bearer '+t,...(d===undefined?{}:{'Content-Type':'application/json'})},...(d===undefined?{}:{body:JSON.stringify(d)})});
try{
assert.equal((await req('admin/list','bad')).status,401);const a=await (await req('admin/create',admin,{label:'A'})).json();const b=await (await req('admin/create',admin,{label:'B'})).json();assert.notEqual(a.id,b.id);assert.notEqual(a.token,b.token);assert.ok(!fs.readFileSync(path.join(dir,'users.json'),'utf8').includes(a.token));assert.equal((await req('admin/list',a.token)).status,401);
assert.equal((await req('connect',a.token,{authorize:false})).status,400);assert.equal((await req('connect',a.token,{authorize:true,session:b.id})).status,200);
assert.equal((await (await req('status',b.token)).json()).status,'NEW');assert.equal((await req('qr',a.token)).status,200);assert.equal((await req('qr',b.token)).status,409);
assert.equal((await (await req('pair',a.token,{phone:'970591234567'})).json()).code,'TEST-CODE');sessions.set(a.id,'WORKING');
assert.equal((await req('send',a.token,{to:'970591234567',text:'test',consent:false})).status,400);assert.equal((await req('send',a.token,{to:'970591234567',text:'test',consent:true,session:b.id})).status,200);assert.equal(calls.find(c=>c.p==='/api/sendText').d.session,a.id);
assert.equal((await req('send',b.token,{to:'970591234567',text:'test',consent:true,session:a.id})).status,409);
assert.equal((await req('unlink',a.token,{})).status,200);assert.equal((await req('admin/revoke',admin,{id:a.id})).status,200);assert.equal((await req('status',a.token)).status,401);
await new Promise(r=>app.close(r));app=createGateway(opts);await new Promise(r=>app.listen(0,'127.0.0.1',r));base='http://127.0.0.1:'+app.address().port;
assert.equal((await req('status',a.token)).status,401);assert.equal((await req('status',b.token)).status,200);
}finally{await new Promise(r=>app.close(r));fs.rmSync(dir,{recursive:true,force:true});}
});
