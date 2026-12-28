/* Local, intercepted responses only. No live console connection. */
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const parts=fs.readFileSync('src/web_ui.h','utf8').split(/static const char WEB_UI_\w+\[\] =\n/).slice(1);
const [html,js]=parts.map(x=>x.trim().slice(0,-1).split('\n').map(JSON.parse).join(''));
const p={slot:'repo/demo@1234',name:'Sequence <demo>',filename:'A'.repeat(100)+'.elf',hooks:'mount',version:'1'};
const q={id:'abc',name:'Living room',steps:[{slot:p.slot,delay_ms:0},{slot:'!2000',delay_ms:0},{slot:'launch:PPSA12345',delay_ms:0}]};
const data={revision:1,payloads:[p],sequences:[q],games:[{tid:'PPSA12345',name:'Test Game'}],rules:[],elfldr_up:true,config_ok:true,history_ok:true,catalog_ok:true,loaded_count:1};
let status={id:0,busy:false,state:'idle'},post=[],errors=[];
(async()=>{
const browser=await chromium.launch({executablePath:process.env.CHROME,headless:true,chromiumSandbox:true});
try{
const page=await browser.newPage();
page.on('pageerror',e=>errors.push(String(e)));
await page.route('**/*',async route=>{
 const req=route.request(),u=new URL(req.url()),path=u.pathname;
 if(u.hostname!=='seqmgr.test')return route.abort();
 if(req.method()==='POST'){
  assert.equal(req.headers()['x-seqmgr'],'dummy');post.push(path);
  if(path==='/api/run')status={id:2,busy:true,state:'countdown',remaining:2300,seq_name:q.name};
  if(path==='/api/run/abort'){assert.equal(new URLSearchParams(req.postData()).get('run_id'),'2');status={id:2,busy:false,state:'aborted',detail:'Aborted'};}
  return route.fulfill({json:{run_id:2}});
 }
 if(path==='/run')return route.fulfill({contentType:'text/html',body:html,headers:{'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'unsafe-inline'"}});
 if(path==='/app.js')return route.fulfill({contentType:'text/javascript',body:js});
 if(path==='/api/session')return route.fulfill({json:{session:'dummy'}});
 if(path==='/api/state')return route.fulfill({json:data});
 if(path==='/api/run/status')return route.fulfill({json:status});
 if(path==='/api/processes')return route.fulfill({json:{processes:[]}});
 return route.fulfill({status:404,body:''});
});
await page.goto('http://seqmgr.test/run?id=abc');await page.waitForSelector('#seqList .item',{timeout:4000});
assert.equal(post.length,0);
for(const width of [390,768,960,961,1024,1280,1920]){
 await page.setViewportSize({width,height:850});
 const metrics=await page.evaluate(()=>[document.documentElement.scrollWidth,document.getElementById('seqList').clientWidth,...[...document.querySelectorAll('#seqList,#availList')].map(x=>x.scrollWidth-x.clientWidth)]);
 console.log(width,'document, list, horizontal overflow',metrics);
 assert(metrics[0]<=width&&metrics[2]<=1&&metrics[3]<=1);
}
await page.click('#navSet');await page.click('#rkReq');await page.click('#navDash');
assert(await page.isDisabled('#delayBtn'));
await page.click('#seqActions .primary',{timeout:3000});await page.waitForSelector('#abort',{timeout:2500});
await page.focus('#abort');await page.waitForTimeout(550);
assert.equal(await page.evaluate(()=>document.activeElement.id),'abort');
await page.click('#abort');await page.waitForFunction(()=>document.getElementById('runText').textContent.includes('aborted'),null,{timeout:4000});
assert.deepEqual(post,['/api/run','/api/run/abort']);assert.deepEqual(errors,[]);
console.log('PASS confirmation, navigation, launch barrier, stable focus and matching abort');
} finally {await browser.close();}
})().catch(e=>{console.error(e.message,errors);process.exitCode=1;});
