/* Optional local browser test. No external test libraries. */
import {createServer} from 'node:http'
import {spawn} from 'node:child_process'
import {mkdtemp,readFile,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import assert from 'node:assert/strict'
const chrome=process.env.CHROME || (process.platform==='win32'?'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe':'google-chrome')
const harness=String.raw`<!doctype html><meta charset="utf-8"><output>pending</output>
<iframe src="/project/index.html" width="1200" height="1000"></iframe>
<script>
const frame=document.querySelector('iframe'), out=document.querySelector('output')
const wait=async fn=>{for(let i=0;i<400;i++){if(fn())return;await new Promise(r=>setTimeout(r,20))}throw Error('timeout '+fn)}
function check(ok,msg){if(!ok)throw Error(msg)}
frame.onload=async()=>{
 try{
  const d=frame.contentDocument, el=id=>d.getElementById(id)
  await wait(()=>!el('run').disabled)
  check(el('notice').textContent.includes('No public lists'),'initial')
  const win=frame.contentWindow
  win.confirm=()=>false
  el('reload').click()
  check(el('cancel').hidden,'declined download')
  el('sample').click()
  await wait(()=>d.querySelectorAll('article').length===5)
  check(el('rows').textContent.includes('Host match') && el('rows').textContent.includes('Exact match'),'demo')
  for(const w of [1200,360]){
    frame.width=w
    await wait(()=>d.documentElement.clientWidth<=w)
    check(d.documentElement.scrollWidth<=w,'overflow')
  }
  el('public').click()
  el('input').value='private-input.example\n192.0.2.2\n2001:db8::1\n<img src=x>\n'+'b'.repeat(64)
  el('run').click()
  await wait(()=>d.querySelectorAll('article').length===5)
  check(!d.querySelector('article img,article a,.network'),'untrusted input')
  check([...d.querySelectorAll('article .pill')].map(x=>x.textContent).join(',')==='Unavailable,Restricted,Restricted,Invalid,Unsupported','results')
  win.confirm=()=>true
  el('reload').click()
  await wait(()=>!el('run').disabled)
  check(el('feeds').textContent.includes('rate limited'),'worker failure disclosure')
  el('forget').click()
  check(!el('input').value && !el('rows').children.length,'forget')
  const image=new win.Image()
  image.src='/project/countries.png'
  await wait(()=>image.complete)
  check(image.naturalWidth===224 && image.naturalHeight===199,'flag sprite')
  out.textContent='PASS'
 }catch(e){out.textContent=e.message+' '+frame.contentDocument.querySelector('#summary').textContent+' '+frame.contentDocument.querySelector('#notice').textContent}
}
</script>`
const requests=[]
const server=createServer(async(req,res)=>{
  const path=req.url
  requests.push(path)
  if(path==='/') {res.setHeader('Content-Type','text/html');res.end(harness);return}
  if(!/^\/project\/(index\.html|(?:style|countries)\.css|countries\.png|(?:app|core|network|offline|feeds|worker|transport)\.mjs)$/.test(path)) {
    res.writeHead(404).end();return
  }
  let data=await readFile(new URL('./site/'+path.slice(9),import.meta.url))
  // Stub the worker's upstream transport in this test server only.
  if(path.endsWith('/worker.mjs')) data="globalThis.fetch=async()=>new Response('',{status:429})\\n".replace('\\n','\n')+data.toString()
  res.setHeader('Content-Type',({html:'text/html',css:'text/css',png:'image/png',mjs:'text/javascript'})[path.split('.').at(-1)])
  res.end(data)
})
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve))
const profile=await mkdtemp(join(tmpdir(),'beacon-chrome-'))
try {
  let output=''
  const child=spawn(chrome,['--headless','--disable-background-networking','--disable-extensions','--no-first-run',
    '--user-data-dir='+profile,'--dump-dom','--virtual-time-budget=12000','http://127.0.0.1:'+server.address().port+'/'],
    {windowsHide:true,timeout:35000})
  child.stdout.on('data',d=>output+=d)
  child.stderr.resume()
  await new Promise((resolve,reject)=>{child.on('error',reject);child.on('close',resolve)})
  const result=output.match(/<output>(.*?)<\/output>/)?.[1]
  console.log('Chromium smoke:',result||output.slice(0,250))
  assert.equal(result,'PASS')
  assert.ok(requests.includes('/project/worker.mjs'))
  assert.ok(requests.every(x=>!x.includes('example')))
} finally {
  server.close()
  await rm(profile,{recursive:true,force:true,maxRetries:5,retryDelay:200})
}


