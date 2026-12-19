'use strict';
const http=require('node:http'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const sha=v=>crypto.createHash('sha256').update(v).digest('hex');
const safe=(a,b)=>crypto.timingSafeEqual(Buffer.from(sha(a)),Buffer.from(sha(b)));
const fail=(status,message)=>Object.assign(new Error(message),{status});
function createGateway({base,apiKey,adminToken,dataDir,maxUsers=20,upstreamFetch=fetch,rateLimit=true}){
  if(!apiKey||!adminToken||adminToken.length<32)throw Error('Set WAHA_API_KEY and ADMIN_TOKEN (32+ random characters).');
  const url=new URL(base);if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash||url.pathname!=='/')throw Error('WAHA_URL must be a HTTPS origin.');
  fs.mkdirSync(dataDir,{recursive:true,mode:0o700});const dbFile=path.join(dataDir,'users.json');
  let users=fs.existsSync(dbFile)?JSON.parse(fs.readFileSync(dbFile,'utf8')):[];if(!Array.isArray(users))throw Error('Invalid database.');
  function save(next){const tmp=dbFile+'.tmp';fs.writeFileSync(tmp,JSON.stringify(next),{mode:0o600});fs.renameSync(tmp,dbFile);users=next;}
  const busy=new Set(),limits=new Map(),bursts=new Map();
  function throttle(key,ms){if(!rateLimit)return;const now=Date.now();if((limits.get(key)||0)>now)throw fail(429,'انتظر قليلاً قبل إعادة المحاولة.');limits.set(key,now+ms);}
  function burst(key,max,windowMs){if(!rateLimit)return;let b=bursts.get(key);const now=Date.now();if(!b||now>b.end)b={count:0,end:now+windowMs};b.count++;bursts.set(key,b);if(b.count>max)throw fail(429,'محاولات كثيرة، انتظر قليلاً.');}
  const cleanup=setInterval(()=>{const now=Date.now();for(const [k,v] of limits)if(v<now)limits.delete(k);for(const [k,v] of bursts)if(v.end<now)bursts.delete(k);},60000);cleanup.unref();
  async function locked(id,fn){if(busy.has(id))throw fail(409,'عملية جارية لهذا المستخدم.');busy.add(id);try{return await fn()}finally{busy.delete(id)}}
  async function waha(p,method='GET',data,image=false){let r;try{r=await upstreamFetch(url.origin+p,{method,headers:{'X-Api-Key':apiKey,Accept:image?'image/png':'application/json',...(data!==undefined?{'Content-Type':'application/json'}:{})},...(data!==undefined?{body:JSON.stringify(data)}:{}),signal:AbortSignal.timeout(20000),redirect:'error'});}catch{throw fail(502,'تعذر الاتصال بسيرفر واتساب.');}if(!r.ok){const code=r.status;throw fail(code===404?404:code===409||code===422?409:502,code===401||code===403?'تعذر توثيق الخادم؛ تواصل مع المسؤول.':'رفض سيرفر واتساب العملية ('+code+').');}if(image){const type=r.headers.get('content-type')||'';if(!/^image\/(png|jpeg|webp)(;|$)/i.test(type))throw fail(502,'لم يرجع الخادم صورة QR صالحة.');const bytes=Buffer.from(await r.arrayBuffer());if(bytes.length>1024*1024)throw fail(502,'صورة QR كبيرة جداً.');return {bytes,type};}const t=await r.text();try{return t?JSON.parse(t):{}}catch{throw fail(502,'رد غير صالح من سيرفر واتساب.');}}
  const sessionPath=u=>'/api/sessions/'+u.id;
  async function info(u){try{const s=await waha(sessionPath(u));return {status:String(s.status||'UNKNOWN'),label:u.label}}catch(e){if(e.status===404)return {status:'NEW',label:u.label};throw e}}
  function json(res,code,data){res.writeHead(code,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(data));}
  async function body(req){if(!String(req.headers['content-type']||'').startsWith('application/json'))throw fail(415,'JSON required');let bytes=0,chunks=[];for await(const c of req){bytes+=c.length;if(bytes>15000)throw fail(413,'طلب كبير جداً');chunks.push(c);}let d;try{d=JSON.parse(Buffer.concat(chunks).toString()||'{}')}catch{throw fail(400,'طلب غير صالح');}if(!d||typeof d!=='object'||Array.isArray(d))throw fail(400,'طلب غير صالح');return d;}
  const server=http.createServer(async(req,res)=>{
    res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','DENY');res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src blob: data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    try{
      const p=String(req.url||'').split('?')[0],m=req.method;
      if(m==='GET'&&(p==='/'||p==='/admin')){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});return res.end(fs.readFileSync(path.join(__dirname,'index.html')));}
      if(m==='GET'&&p==='/health')return json(res,200,{ok:true});
      if(!p.startsWith('/api/'))throw fail(404,'غير موجود');
      if(req.headers['sec-fetch-site']==='cross-site')throw fail(403,'طلب غير مسموح');
      if(!['GET','POST'].includes(m))throw fail(405,'غير مسموح');
      const raw=String(req.headers.authorization||'');const key=raw.startsWith('Bearer ')?raw.slice(7):'';
      const ip=(req.socket.remoteAddress||'unknown');
      if(p.startsWith('/api/admin/')){
        if(!safe(key,adminToken)){burst('bad-admin:'+ip,20,60000);throw fail(401,'رمز المسؤول غير صحيح');}
        if(p==='/api/admin/list'&&m==='GET')return json(res,200,{users:users.map(({id,label,active})=>({id,label,active}))});
        if(p==='/api/admin/create'&&m==='POST'){const d=await body(req);const label=typeof d.label==='string'?d.label.trim():'';if(!label||label.length>80)throw fail(400,'أدخل اسماً صحيحاً');if(users.filter(u=>u.active).length>=maxUsers)throw fail(409,'بلغت حد المستخدمين');const token=crypto.randomBytes(32).toString('base64url');const user={id:'ct_'+crypto.randomBytes(12).toString('hex'),label,hash:sha(token),active:true};save([...users,user]);return json(res,201,{id:user.id,token});}
        if(p==='/api/admin/revoke'&&m==='POST'){const d=await body(req);if(!users.some(u=>u.id===d.id))throw fail(404,'مستخدم غير موجود');if(busy.has(d.id))throw fail(409,'المستخدم لديه عملية جارية');save(users.map(u=>u.id===d.id?{...u,active:false}:u));return json(res,200,{ok:true});}
        throw fail(404,'غير موجود');
      }
      const u=/^[A-Za-z0-9_-]{43}$/.test(key)?users.find(u=>u.active&&u.hash===sha(key)):null;
      if(!u){burst('bad-invite:'+ip,30,60000);throw fail(401,'رابط الربط غير صالح أو تم إلغاؤه.');}
      burst('tenant:'+u.id,75,60000);
      const id=u.id,sp=sessionPath(u);
      if(p==='/api/status'&&m==='GET')return json(res,200,await info(u));
      if(p==='/api/qr'&&m==='GET'){throttle(id+':qr',2500);if((await info(u)).status!=='SCAN_QR_CODE')throw fail(409,'الرمز غير متاح الآن');const r=await waha('/api/'+id+'/auth/qr?format=image','GET',undefined,true);res.writeHead(200,{'Content-Type':r.type});return res.end(r.bytes);}
      if(m!=='POST')throw fail(404,'غير موجود');const d=await body(req);if(!users.some(x=>x.id===u.id&&x.active&&x.hash===u.hash))throw fail(401,'تم إلغاء الرابط');
      if(p==='/api/connect'){if(d.authorize!==true)throw fail(400,'يلزم موافقتك على الربط');throttle(id+':connect',5000);return json(res,200,await locked(id,async()=>{let s=await info(u);if(s.status==='NEW'){await waha('/api/sessions','POST',{name:id,start:true});s={status:'STARTING',label:u.label};}else if(['STOPPED','FAILED'].includes(s.status)){await waha(sp+(s.status==='FAILED'?'/restart':'/start'),'POST',{});s={status:'STARTING',label:u.label};}return s;}));}
      if(p==='/api/pair'){const phone=String(d.phone||'');if(!/^[1-9]\d{7,14}$/.test(phone))throw fail(400,'أدخل رقمك الدولي الصحيح');throttle(id+':pair',60000);return json(res,200,await locked(id,async()=>{if((await info(u)).status!=='SCAN_QR_CODE')throw fail(409,'انتظر وصول الجلسة إلى وضع الربط');const r=await waha('/api/'+id+'/auth/request-code','POST',{phoneNumber:phone});if(typeof r.code!=='string'||r.code.length>32)throw fail(502,'تعذر الحصول على كود الربط. جرّب QR.');return {code:r.code};}));}
      if(p==='/api/unlink'){throttle(id+':unlink',5000);return json(res,200,await locked(id,async()=>{if((await info(u)).status!=='NEW'){await waha(sp+'/logout','POST',{});try{await waha(sp,'DELETE')}catch(e){if(e.status!==404)throw e}}return {status:'NEW',label:u.label};}));}
      if(p==='/api/send'){const number=typeof d.to==='string'?d.to:'',text=typeof d.text==='string'?d.text.trim():'';if(d.consent!==true||! /^[1-9]\d{7,14}$/.test(number)||!text||text.length>2000)throw fail(400,'تحقق من رقم المستلم والنص والموافقة');throttle(id+':send',5000);return json(res,200,await locked(id,async()=>{if((await info(u)).status!=='WORKING')throw fail(409,'اربط حسابك أولاً');const data=await waha('/api/sendText','POST',{session:id,chatId:number+'@c.us',text});return {accepted:true,id:typeof data.id==='string'?data.id:undefined};}));}
      throw fail(404,'غير موجود');
    }catch(e){json(res,e.status||500,e.status?{error:e.message}:{error:'خطأ داخلي في الخادم'});}
  });
  server.on('close',()=>clearInterval(cleanup));return server;
}
module.exports={createGateway};
if(require.main===module){if(process.env.DROP_PRIVILEGES==='1'&&process.getuid?.()===0){const dir=process.env.DATA_DIR||'/data';fs.mkdirSync(dir,{recursive:true,mode:0o700});fs.chownSync(dir,1000,1000);process.setgid(1000);process.setuid(1000);}const server=createGateway({base:process.env.WAHA_URL||'https://waha-production-d655731c.up.railway.app',apiKey:process.env.WAHA_API_KEY,adminToken:process.env.ADMIN_TOKEN,dataDir:process.env.DATA_DIR||path.join(__dirname,'data'),maxUsers:Math.min(100,Math.max(1,Number(process.env.MAX_USERS)||20))});const port=Number(process.env.PORT)||8787;server.listen(port,'0.0.0.0',()=>console.log('CashTop gateway listening on '+port));}
