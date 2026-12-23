// Reviewed typed actions only. Target JavaScript runs in Chromium, never in Node.
import childProcess from 'node:child_process';
import {syncBuiltinESMExports} from 'node:module';
import readline from 'node:readline';
const spawn=childProcess.spawn;childProcess.spawn=(file,args,options)=>spawn(file,args,{...options,detached:false});syncBuiltinESMExports();
const {chromium}=await import('../../frontend/node_modules/@playwright/test/index.mjs');
const pending=new Map();let initialResolve;const initial=new Promise(r=>initialResolve=r);let sequence=0;
const input=readline.createInterface({input:process.stdin,crlfDelay:Infinity});
input.on('line',line=>{if(line.length>16777216){process.stderr.write('Browser IPC input frame budget exceeded\n');process.exit(2)};const value=JSON.parse(line);if(value.type==='init')initialResolve(value);else if(pending.has(value.id)){pending.get(value.id)(value);pending.delete(value.id);}});
const send=value=>process.stdout.write(JSON.stringify(value)+'\n');
const ask=(type,data)=>new Promise(resolve=>{const id=++sequence;pending.set(id,resolve);send({type,id,...data});});
const config=await initial;
const browser=await chromium.launch({executablePath:new URL('./browser_chrome.py',import.meta.url).pathname,headless:true,args:['--single-process','--no-zygote','--disable-crash-reporter','--disable-breakpad','--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run','--no-pings','--renderer-process-limit=1','--js-flags=--max-old-space-size=96']});
const privateValues=new Set((config.storage||[]).flatMap(o=>[...(o.localStorage||[]),...(o.sessionStorage||[])]).map(i=>i.value).filter(v=>typeof v==='string'&&v.length>=4));
const sanitize=value=>{if(typeof value==='string'){for(const secret of privateValues)value=value.split(secret).join('[REDACTED]');return value;}if(Array.isArray(value))return value.map(sanitize);if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,sanitize(v)]));return value;};
const masks=()=>[page.locator('input,textarea'),...[...privateValues].slice(0,32).map(v=>page.getByText(v.slice(0,120),{exact:false}))];
const timeline=[],consoleErrors=[],denials=[];const recordAction=action=>{timeline.push(action);send({type:'action',action});};let page;let protection=false;let previews=0,previewFailures=0;const preview=async()=>{if(config.capture&&previews<6){try{const bytes=await page.screenshot({type:'png',timeout:3000,animations:'disabled',mask:masks()});if(bytes.length<=262144){send({type:'preview',screenshot:bytes.toString('base64')});previews++;}}catch{previewFailures++;}}};
try{
 const context=await browser.newContext({javaScriptEnabled:true,serviceWorkers:'block',acceptDownloads:false,viewport:{width:1000,height:700}});
 await context.addInitScript(({origin,storage})=>{if(location.origin===origin){const state=storage.find(s=>s.origin===origin);for(const item of state?.localStorage||[])localStorage.setItem(item.name,item.value);for(const item of state?.sessionStorage||[])sessionStorage.setItem(item.name,item.value);}}, {origin:new URL(config.url).origin,storage:config.storage||[]});
 if(context.routeWebSocket)await context.routeWebSocket('**/*',socket=>socket.close());
 await context.route('**/*',async route=>{
  const request=route.request();
  if(!['GET','HEAD','POST'].includes(request.method())||!['document','script','stylesheet','xhr','fetch','other','image','font'].includes(request.resourceType())){denials.push({method:request.method(),reason:'unsupported method or resource type'});return route.abort('blockedbyclient');}
  const reply=await ask('fetch',{url:request.url(),method:request.method(),body:request.postData(),contentType:request.headers()['content-type']||'',referer:request.headers()['referer']||'',resourceType:request.resourceType()});
  if(!reply.ok){denials.push({reason:reply.reason||'scope broker denied request'});return route.abort('blockedbyclient');}
  if(reply.manualHandoff||reply.status===429||([401,403].includes(reply.status)&&request.resourceType()==='document'))protection=true;
  await route.fulfill({status:reply.status,headers:reply.headers,body:reply.bodyBase64?Buffer.from(reply.bodyBase64,'base64'):reply.body});
 });
 const observe=async()=>{const check=await ask('validate',{url:page.url()});if(!check.ok)throw Error('navigation left approved browser scope');const values=await page.evaluate(()=>{try{return [...Object.values(localStorage),...Object.values(sessionStorage)].filter(v=>v.length>=4&&v.length<=2048).slice(0,32)}catch{return []}});for(const v of values)if(privateValues.size<64)privateValues.add(v);return sanitize({objectiveSignal:await page.evaluate(()=>document.documentElement.dataset.hexVerified||null),title:(await page.title()).slice(0,160),url:page.url(),elements:await page.locator('a,input,button,select,textarea').evaluateAll(els=>els.slice(0,24).map(e=>({id:e.id.slice(0,80),tag:e.tagName.toLowerCase(),type:(e.type||'').slice(0,24),name:(e.name||'').slice(0,80),text:(e.innerText||'').slice(0,80)}))),text:(await page.locator('body').innerText({timeout:1000})).slice(0,2000),storage:await page.evaluate(()=>{try{return {localStorageKeys:Object.keys(localStorage).slice(0,16),sessionStorageKeys:Object.keys(sessionStorage).slice(0,16)}}catch{return {unavailable:true}}})});};
 let creatingPage=false;
 const wire=p=>{p.on('popup',popup=>popup.close());p.on('console',m=>{if(m.type()==='error'&&consoleErrors.length<8)consoleErrors.push(m.text().slice(0,160));});p.on('pageerror',e=>{if(consoleErrors.length<8)consoleErrors.push(e.message.slice(0,160));});p.on('dialog',d=>d.dismiss());p.on('download',d=>d.cancel());};
 context.on('page',p=>{if(!creatingPage||context.pages().length>2){denials.push({reason:'Unapproved popup blocked'});void p.close();}});
 creatingPage=true;page=await context.newPage();creatingPage=false;wire(page);
 await page.goto(config.url,{waitUntil:'domcontentloaded',timeout:80000});await page.waitForTimeout(100);
 let dom=await observe();recordAction({id:'initial-navigation',type:'navigate',status:'complete',at:Date.now(),dom});await preview();
 let ids=config.actions.map(a=>a.id);
 if(config.aiActions&&!protection){const choice=await ask('plan',{dom,privateStatePresent:privateValues.size>0,candidates:config.actions.map(({id,type,selector})=>({id,type,selector}))});if(!choice.ok)throw Error('bounded browser plan unavailable');ids=choice.actionIds;}
 ids=ids.slice(0,config.maxActions);
 const attempted=new Set();let rounds=config.aiActions?1:0,stopped=false;
 while(ids.length&&attempted.size<config.maxActions){
 for(const id of ids){
  if(attempted.has(id)||attempted.size>=config.maxActions)throw Error('duplicate or excessive browser action');attempted.add(id);
  if(protection){recordAction({id,type:'handoff',status:'stopped',reason:'Authentication, rate limit or protection requires operator handoff'});break;}
  const action=config.actions.find(a=>a.id===id);if(!action)throw Error('unapproved action ID');
  const started=Date.now();let requestStatus=null;
  try{
   if(action.type==='post'){const approval=(config.postRequests||[]).find(p=>p.path===new URL(action.url).pathname);if(!approval)throw Error('No exact POST approval');requestStatus=await page.evaluate(async({url,fields})=>{const response=await fetch(url,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(fields).toString()});return response.status;},{url:action.url,fields:approval.fields});}
   else if(action.type==='navigate')await page.goto(action.url,{waitUntil:'domcontentloaded',timeout:15000});
   else if(action.type==='tab'){if(context.pages().length>=2)throw Error('two-tab limit');creatingPage=true;page=await context.newPage();creatingPage=false;wire(page);await page.goto(action.url,{waitUntil:'domcontentloaded',timeout:15000});}
   else if(action.type==='wait')await page.waitForTimeout(action.milliseconds);
   else if(['fill','click','press'].includes(action.type)){
    const locator=page.locator(action.selector);if(await locator.count()!==1)throw Error('exact element not available');
    const element=await locator.evaluate(e=>({tag:e.tagName.toLowerCase(),type:e.type||'',formMethod:e.form?.method||'get',editable:e.isContentEditable,name:e.name||''}));
    if(action.type==='fill'){if(/captcha|password|secret|token|auth|csrf/i.test(element.name))throw Error('private or challenge field requires manual handoff');if(!['input','textarea'].includes(element.tag)||!['','text','search','email','url','textarea'].includes(element.type)||element.editable)throw Error('only approved benign text fields may be filled');await locator.fill(action.value,{timeout:1000});}
    else {if(!['get','post'].includes(element.formMethod.toLowerCase()))throw Error('unsupported form method');if(!['a','button','input'].includes(element.tag))throw Error('unsupported control');if(action.type==='click')await locator.click({timeout:8000});else await locator.press(action.value,{timeout:8000});}
   }
   await page.waitForTimeout(100);dom=await observe();recordAction({id,type:action.type,status:'complete',durationMs:Date.now()-started,at:started,httpStatus:requestStatus,dom});await preview();
  }catch(error){recordAction({id,type:action.type,status:'failed',reason:sanitize(String(error.message).slice(0,180)),at:started});stopped=true;break;}
 }
  if(!config.aiActions||stopped||protection||attempted.size>=config.maxActions||rounds>=3)break;
  const remaining=config.actions.filter(a=>!attempted.has(a.id));if(!remaining.length)break;
  const choice=await ask('plan',{dom,privateStatePresent:privateValues.size>0,candidates:remaining.map(({id,type,selector})=>({id,type,selector}))});if(!choice.ok)throw Error('bounded browser replan unavailable');rounds++;ids=choice.actionIds;
 }
 const privateState=await context.storageState(); // Only returned to protected broker storage.
 const storage=privateState.origins.filter(o=>o.origin===new URL(config.url).origin).map(o=>({...o,localStorage:o.localStorage.filter(i=>i.name.length<=80&&i.value.length<=2048).slice(0,16)}));
 const sessionStorage=await page.evaluate(()=>{try{return Object.entries(window.sessionStorage).filter(([k,v])=>k.length<=80&&v.length<=2048).slice(0,16).map(([name,value])=>({name,value}))}catch{return []}});
 const current=storage.find(o=>o.origin===new URL(config.url).origin);if(current)current.sessionStorage=sessionStorage;else storage.push({origin:new URL(config.url).origin,localStorage:[],sessionStorage});
 await page.locator('input,textarea').evaluateAll(els=>els.forEach(e=>{e.value='';e.setAttribute('value','');}));
 let screenshot=null;if(config.capture){try{const bytes=await page.screenshot({type:'png',timeout:4000,animations:'disabled',mask:masks()});if(bytes.length<=262144)screenshot=bytes.toString('base64');}catch{previewFailures++;}}
 await ask('complete',{result:{engine:'Playwright Chromium',policy:{interactive:true,ipSocketsDenied:true,javaScriptEnabled:true,serviceWorkersBlocked:true,networkBroker:'exact-origin pinned HTTP; GET/HEAD only'},timeline,dom,consoleErrors:sanitize(consoleErrors),previewFailures,denials:denials.slice(0,16),manualAuthenticationRequired:protection,screenshot,privateStorage:storage}});
 await context.close();
}finally{await browser.close();input.close();}
