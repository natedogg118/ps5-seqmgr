/* Isolated loopback fixture. Only pin the randomly generated test certificate.
   No permanent trust changes and no browser-wide certificate bypass. */
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const {url,key,pin}=JSON.parse(fs.readFileSync(0,'utf8'));
assert.match(url,/^https:\/\/127\.0\.0\.1:\d+$/);
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROME,headless:true,chromiumSandbox:true,
   args:['--ignore-certificate-errors-spki-list='+pin]});
 let step='loading';
 try{
  const page=await browser.newPage();
  page.setDefaultTimeout(6500);
  const errors=[];
  page.on('pageerror',()=>errors.push(true));
  await page.route('**/*',r=>new URL(r.request().url()).origin===url?r.continue():r.abort());
  await page.goto(url+'/');
  await page.waitForSelector('#key');
  assert.equal(await page.locator('#key').getAttribute('type'),'password');
  for(const width of [390,768,1280]){
   await page.setViewportSize({width,height:800});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  }
  step='incorrect fixture key';
  await page.fill('#key','invalid-fixture-value');
  await page.click('#unlock button');
  await page.waitForFunction(()=>document.querySelector('#feedback').textContent.includes('not recognized'));
  assert(!(await page.inputValue('#key')));
  step='valid fixture key';
  await page.fill('#key',key);
  await page.click('#unlock button');
  await page.waitForSelector('#logout');
  await page.waitForSelector('#seqNodes .seq-node');
  assert(await page.evaluate(()=>document.cookie===''&&!localStorage.length&&!sessionStorage.length));
  assert(!page.url().includes(key));
  step='reloading';
  await page.reload();
  await page.waitForSelector('#seqNodes .seq-node');
  step='signing out';
  await page.click('#logout');
  await page.waitForSelector('#key');
  assert.equal(await page.evaluate(async()=>(await fetch('/api/state')).status),401);
  assert.equal(errors.length,0);
  console.log('PASS Chrome HTTPS key page, wrong-key feedback, dashboard, refresh and sign-out');
 }catch(e){
  console.error('Chrome fixture failed at '+step);
  process.exitCode=1;
 }finally{await browser.close();}
})().catch(()=>{console.error('Unable to start the isolated browser test');process.exitCode=1});
