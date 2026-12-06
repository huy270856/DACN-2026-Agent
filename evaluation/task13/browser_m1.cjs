/* Opt-in Chrome CDP functional QA; Node built-ins only, no downloads.
 * Usage: node evaluation/task13/browser_m1.cjs <fresh-output-path>
 * All app effects are MOCK_UI. Chrome keeps sandbox/security enabled.
 */
const fs=require('node:fs'),path=require('node:path'),{spawn,spawnSync}=require('node:child_process');
const root=path.resolve(__dirname,'../..');
if(process.argv[3]&&!/^[A-Za-z0-9-]{1,40}$/.test(process.argv[3]))throw Error('invalid run directory');
const out=path.resolve(process.argv[2]||'',...(process.argv[3]?[process.argv[3]]:[]));
if(!process.argv[2]||fs.existsSync(out)||!out.startsWith(path.join(root,'.tmp')+path.sep))throw Error('fresh output must be inside repository .tmp');
fs.mkdirSync(out,{recursive:true});
const chrome='C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const children=[],checks=[],errors=[];let ws,seq=0,pending=new Map(),origin,session;
const delay=ms=>new Promise(r=>setTimeout(r,ms));
const deadline=setTimeout(()=>{console.error('overall deadline');cleanup();process.exit(2)},90000);
function cleanup(){clearTimeout(deadline);try{ws?.close()}catch{}for(const child of [...children].reverse())try{if(child.exitCode===null&&child.pid){spawnSync('taskkill',['/PID',String(child.pid),'/T','/F'],{windowsHide:true,timeout:3000,stdio:'ignore'});child.kill()}}catch{}}
function child(exe,args){const p=spawn(exe,args,{cwd:root,windowsHide:true,stdio:['ignore','pipe','pipe']});children.push(p);fs.writeFileSync(path.join(out,'own-processes.json'),JSON.stringify(children.map(c=>({pid:c.pid,exitCode:c.exitCode})),null,2));p.stderr.on('data',()=>{});p.on('error',e=>errors.push(e.message));return p;}
function firstLine(p,timeout=8000){return new Promise((resolve,reject)=>{let text='';const timer=setTimeout(()=>reject(Error('fixture startup timeout')),timeout);p.stdout.on('data',d=>{text+=d;const n=text.indexOf('\n');if(n>=0){clearTimeout(timer);resolve(text.slice(0,n));}});p.once('exit',code=>{clearTimeout(timer);reject(Error('fixture startup exit '+code));});});}
function send(method,params={},sid=session){return new Promise((resolve,reject)=>{const id=++seq,timer=setTimeout(()=>{pending.delete(id);reject(Error('CDP timeout '+method))},6000);pending.set(id,{resolve,reject,timer});ws.send(JSON.stringify({id,method,params,...(sid?{sessionId:sid}:{})}));});}
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.text+' '+JSON.stringify(r.exceptionDetails.exception));return r.result.value;}
async function until(expression,timeout=9000){const end=Date.now()+timeout;while(Date.now()<end){if(await evaluate(expression))return;await delay(100)}throw Error('condition timed out '+expression);}
async function click(text){await evaluate(`(()=>{const b=[...document.querySelectorAll('button')].find(b=>b.textContent===${JSON.stringify(text)}&&!b.disabled);if(!b)throw Error('button missing '+${JSON.stringify(text)});b.click();return true})()`);}
function ok(name,value=true){if(!value)throw Error(name);checks.push({name,status:'PASS'});}
async function screenshot(name){const r=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});fs.writeFileSync(path.join(out,name+'.png'),Buffer.from(r.data,'base64'));}
(async()=>{
 try{
  const fixture=child('python',['-B','tests/ui/task13_m1_fixture.py','--output',path.join(out,'fixture')]);
  origin=JSON.parse(await firstLine(fixture)).origin;
  const profile=path.join(out,'chrome-profile');fs.mkdirSync(profile);
  const browser=child(chrome,['--headless=new','--remote-debugging-port=0','--user-data-dir='+profile,'--no-first-run','--no-default-browser-check','--disable-background-networking','about:blank']);
  const portFile=path.join(profile,'DevToolsActivePort');let end=Date.now()+10000;
  while(!fs.existsSync(portFile)&&Date.now()<end){if(browser.exitCode!==null)throw Error('Chrome startup exited '+browser.exitCode);await delay(100)}
  const lines=fs.readFileSync(portFile,'utf8').trim().split(/\r?\n/);
  ws=new WebSocket('ws://127.0.0.1:'+lines[0]+lines[1]);
  await new Promise((resolve,reject)=>{ws.onopen=resolve;ws.onerror=reject});
  ws.onmessage=({data})=>{const r=JSON.parse(data);if(r.id){const p=pending.get(r.id);if(!p)return;pending.delete(r.id);clearTimeout(p.timer);r.error?p.reject(Error(r.error.message)):p.resolve(r.result)}else if(r.method==='Runtime.exceptionThrown')errors.push(r.params.exceptionDetails.text);};
  const target=await send('Target.createTarget',{url:'about:blank'},null);
  session=(await send('Target.attachToTarget',{targetId:target.targetId,flatten:true},null)).sessionId;
  await send('Runtime.enable');await send('Page.enable');
  await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
  await send('Page.navigate',{url:origin+'/#/scan'});await until(`document.querySelector('#scan-mode')!==null`);
  ok('fixture visibly labels MOCK_UI',await evaluate(`document.querySelector('footer').textContent.includes('MOCK_UI')`));
  await click('Chọn file');await until(`!document.querySelector('button.primary').disabled`);await click('Bắt đầu quét');
  await until(`document.querySelector('#main')?.textContent.includes('Đã xử lý xong')`);ok('file FAST UI completion');
  await click('Chọn thư mục');await until(`!document.querySelector('#scan-limit').disabled`);
  await evaluate(`document.querySelector('#scan-mode').value='FULL'`);await click('Bắt đầu quét');
  await until(`document.querySelector('#main')?.textContent.includes('Đã xử lý, có file lỗi')`);ok('folder FULL explicit partial/error');
  await send('Page.reload');await until(`document.querySelector('#main')?.textContent.includes('Đã xử lý, có file lỗi')`);ok('reload retains terminal jobs');
  await click('Chọn thư mục');await until(`!document.querySelector('#scan-limit').disabled`);await evaluate(`document.querySelector('#scan-limit').value='0'`);await click('Bắt đầu quét');
  ok('invalid folder limit focus',await evaluate(`document.activeElement.id==='scan-limit'&&document.activeElement.getAttribute('aria-invalid')==='true'`));
  await evaluate(`document.querySelector('#scan-limit').value='50'`);await click('Theo dõi thư mục này');
  await until(`document.querySelector('#main')?.textContent.includes('Đang theo dõi')`);
  await until(`fetch('/api/v2/watches').then(r=>r.json()).then(r=>r.watches.some(w=>w.metrics.jobs_submitted>=1))`);
  ok('MOCK watch observation enqueues ordinary scan job');await screenshot('desktop-watch');
  ok('observation loss is explicit',await evaluate(`document.querySelector('#main').textContent.includes('thông báo tràn bộ đệm: 1')`));
  await click('Dừng theo dõi');await until(`document.querySelector('#main')?.textContent.includes('Đã dừng theo dõi')`);ok('watch start/stop UI');
  await evaluate(`location.hash='#/files'`);await until(`document.querySelector('a[href^="#/file/"]')!==null`);
  await evaluate(`document.querySelector('a[href^="#/file/"]').click()`);await until(`[...document.querySelectorAll('button')].some(b=>b.textContent==='Nhờ AI điều tra')`);
  await click('Nhờ AI điều tra');await until(`document.querySelector('#main')?.textContent.includes('AI đã điều tra xong.')`,12000);ok('durable MOCK AI report completion');
  await send('Page.reload');await until(`document.querySelector('#main')?.textContent.includes('AI đã điều tra xong.')`);ok('reload retains AI outcome');
  await screenshot('desktop-result');
  if(await evaluate(`document.documentElement.dataset.theme==='dark'`))await click('Giao diện sáng');
  await screenshot('desktop-result-light');
  await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]});
  await send('Emulation.setDeviceMetricsOverride',{width:375,height:812,deviceScaleFactor:1,mobile:false});
  await evaluate(`location.hash='#/scan'`);await until(`document.querySelector('#scan-mode')!==null`);
  ok('narrow viewport no horizontal overflow',await evaluate(`document.documentElement.scrollWidth<=innerWidth`));
  ok('reduced motion enabled',await evaluate(`matchMedia('(prefers-reduced-motion: reduce)').matches`));
  await evaluate(`document.querySelector('#skip').focus()`);await send('Input.dispatchKeyEvent',{type:'keyDown',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});await send('Input.dispatchKeyEvent',{type:'keyUp',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
  ok('skip link keyboard focus',await evaluate(`document.activeElement.id==='main'`));
  ok('form labels',await evaluate(`[...document.querySelectorAll('select,input')].every(e=>document.querySelector('label[for="'+e.id+'"]'))`));
  await screenshot('narrow-reduced-motion');
  await click('Chọn thư mục');await until(`!document.querySelector('#scan-limit').disabled`);await click('Bắt đầu quét');
  await until(`[...document.querySelectorAll('button')].some(b=>b.textContent==='Dừng sau file hiện tại'&&!b.disabled)`);await click('Dừng sau file hiện tại');
  await until(`fetch('/api/v2/jobs').then(r=>r.json()).then(r=>r.jobs[0].state==='CANCELLED')`);ok('cancel reaches terminal CANCELLED');
  const calls=JSON.parse(fs.readFileSync(path.join(out,'fixture','calls.json'),'utf8'));
  ok('scanner both modes executed',calls.some(c=>c.operation==='scan'&&c.fast)&&calls.some(c=>c.operation==='scan'&&!c.fast));
  ok('synthetic AI ran',calls.some(c=>c.operation==='AI'));
  ok('no uncaught browser exceptions',errors.length===0);
  await send('Browser.close',{},null).catch(()=>{});
  fs.writeFileSync(path.join(out,'result.json'),JSON.stringify({track:'MOCK_UI',status:'PASS',checks,errors,not_run:['real native picker dialog','real Win32 observation','real Qwen','native block/restore','screen reader audit']},null,2));
  console.log(JSON.stringify({status:'PASS',passed:checks.length,failed:0,output:out}));
 }catch(e){errors.push(e.stack||String(e));fs.writeFileSync(path.join(out,'result.json'),JSON.stringify({track:'MOCK_UI',status:'FAIL',checks,errors},null,2));console.error(e);process.exitCode=1}
 finally{cleanup()}
})();
