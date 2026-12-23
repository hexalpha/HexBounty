import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
const spawn = childProcess.spawn;
childProcess.spawn = (file,args,options) => spawn(file,args,{...options,detached:false});
syncBuiltinESMExports();
const {chromium} = await import('../../frontend/node_modules/@playwright/test/index.mjs');
let text='';for await (const chunk of process.stdin){text+=chunk;if(text.length>100000)throw Error('bounded DOM input exceeded');}
const input=JSON.parse(text);
const browser=await chromium.launch({executablePath:new URL('./browser_chrome.py',import.meta.url).pathname,headless:true,args:['--single-process','--no-zygote','--disable-crash-reporter','--disable-breakpad','--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run','--no-pings','--renderer-process-limit=1','--js-flags=--max-old-space-size=96']});
try {
 const context=await browser.newContext({javaScriptEnabled:false,serviceWorkers:'block',acceptDownloads:false,viewport:{width:1000,height:700}});
 let blocked=0;await context.route('**/*',route=>{blocked++;return route.abort('blockedbyclient');});
 const page=await context.newPage();const errors=[];page.on('console',msg=>{if(msg.type()==='error'&&errors.length<8)errors.push(msg.text().slice(0,200));});
 await page.setContent(input.html,{waitUntil:'domcontentloaded',timeout:7000});
 const dom=await page.locator('body').evaluate(body=>({title:document.title.slice(0,160),forms:[...body.querySelectorAll('form')].slice(0,8).map(form=>({method:form.method,action:(form.getAttribute('action')||'').slice(0,512),fields:[...form.querySelectorAll('input,select,textarea')].slice(0,16).map(field=>({name:field.name.slice(0,80),type:field.type.slice(0,30)}))})),linkCount:body.querySelectorAll('a').length}));
 // Mask user-supplied form values and private form controls before capture.
 await page.locator('input,textarea').evaluateAll(fields=>fields.forEach(field=>{field.value='';field.setAttribute('value','');}));
 let screenshot=null;if(input.capture){const bytes=await page.screenshot({type:'png',fullPage:false,timeout:5000});if(bytes.length>262144)throw Error('screenshot exceeds evidence limit');screenshot=bytes.toString('base64');}
 process.stdout.write(JSON.stringify({engine:'Playwright Chromium',policy:{offline:true,ipSocketsDenied:true,javaScriptEnabled:false,serviceWorkersBlocked:true},dom,consoleErrors:errors,blockedResourceRequests:blocked,screenshot}));
 await context.close();
} finally {await browser.close();}
