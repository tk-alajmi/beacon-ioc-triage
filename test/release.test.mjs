// Fictional .example names, documentation addresses and generated metadata only.
import test from 'node:test'
import assert from 'node:assert/strict'
import {readFile,readdir} from 'node:fs/promises'
import {api,raw,shards,compareIPs,parseFeed} from '../site/feeds.mjs'
import {refresh,merge,request,blobID} from '../site/transport.mjs'
import {analyze,parse,health,day} from '../site/core.mjs'
import {countryCode} from '../site/network.mjs'
import {offline} from '../site/offline.mjs'
const enc=new TextEncoder()
const json=x=>enc.encode(JSON.stringify(x))
const commit='a'.repeat(40), treeID='b'.repeat(40), date=new Date().toISOString()
const tree=[],files=new Map()
async function add(label,num,lines){
  const base='phishing-'+label+'-ACTIVE'
  const path=base+'/'+base+num+'.txt'
  const body=enc.encode(lines.join('\n')+'\n')
  files.set(raw+commit+'/'+path,body)
  tree.push({path,mode:'100644',type:'blob',size:body.length,sha:await blobID(body)})
}
const data=(n,fn)=>Array.from({length:n},(_,i)=>fn(i))
await add('IPs',1,['192.0.2.8'])
await add('domains',1,data(600,i=>'a'+i+'.example'))
await add('domains',2,data(600,i=>'b'+i+'.example'))
await add('links',1,data(1100,i=>'https://test.example/'+i))
async function get(url){
  if(url===api+'ref/heads/master')return json({object:{sha:commit}})
  if(url===api+'commits/'+commit)return json({sha:commit,committer:{date},tree:{sha:treeID}})
  if(url===api+'trees/'+treeID+'?recursive=1')return json({sha:treeID,truncated:false,tree})
  assert.ok(files.has(url))
  return files.get(url)
}
const call=async (s,db)=>(await analyze(s,db)).status
const db=await refresh({},get)
test('requests use only upstream metadata or pinned complete paths, independent of input',async()=>{
  const requests=[]
  const local=await refresh({},u=>{requests.push(u);return get(u)})
  await analyze('private-input.example',local)
  assert.equal(requests.length,7)
  assert.ok(requests.every(u=>!u.includes('private-input') && (u.startsWith(api)||u.startsWith(raw+commit+'/'))))
  assert.equal(local.Domain.keys.size,1200)
  assert.equal(local.URL.keys.size,1100)
  assert.ok(local.IP.error,'reserved fixture must never be listed')
})
test('browser transport omits credentials, caching and referral information',async()=>{
  const bytes=await request(api+'ref/heads/master',async (u,x)=>{
    assert.deepEqual([x.credentials,x.cache,x.redirect,x.referrerPolicy,x.mode],['omit','no-store','error','no-referrer','cors'])
    return new Response('ok')
  })
  assert.equal(bytes.length,2)
  await assert.rejects(request('https://outside.example/'),/Unknown source/)
})
test('empty, denied, rate-limited and malformed responses fail',async()=>{
  for(const r of [new Response(''),new Response('x',{status:403}),new Response('x',{status:429}),new Response('x',{headers:{'Content-Type':'text/html'}})])
    await assert.rejects(request(api,async()=>r))
  await assert.rejects(request(api,async()=>{throw Error('private-input.example')}),/CORS/)
  const timer=setTimeout(()=>{},500)
  try {await assert.rejects(request(api,(_,o)=>new Promise((_,reject)=>o.signal.addEventListener('abort',()=>reject(o.signal.reason))),10),/timed out/)}
  finally {clearTimeout(timer)}
})
test('exact URL, host-only evidence, domain shards, no inference and defanging',async()=>{
  assert.equal(await call('hxxps[:]//test[.]example/3',db),'Exact match')
  assert.equal(await call('https://b599.example/login',db),'Host match')
  assert.equal(await call('a1.example',db),'Exact match')
  assert.equal(await call('sub.a1.example',db),'No match')
  assert.equal(await call('https://test.example/absent',db),'No match')
  assert.equal(parse('https://a_b.example/café').value,'https://a_b.example/caf%C3%A9')
})
test('missing or mismatched second shard never publishes a partial list',async()=>{
  assert.throws(()=>shards(tree.filter(x=>!x.path.endsWith('2.txt')),'Domain'))
  for(const replacement of [new Uint8Array(),new Uint8Array(tree[2].size)]){
    const next=await refresh({},u=>u.endsWith('2.txt')?replacement:get(u))
    assert.equal(next.Domain.keys,undefined)
    assert.equal(await call('a1.example',next),'Unavailable')
    assert.equal(await call('https://test.example/missing',next),'Inconclusive')
    const kept=merge(db,next)
    assert.equal(health(kept.Domain),'Retained')
    assert.equal(kept.Domain.fetched,db.Domain.fetched)
    assert.equal(await call('b1.example',kept),'Exact match')
    assert.equal(await call('absent.example',kept),'Inconclusive')
    assert.equal(merge({Domain:{demo:true,keys:new Set(['x.example'])}},next).Domain.keys,undefined)
  }
})
test('truncated tree and connection failure cannot imply a negative result',async()=>{
  for(const load of [u=>u.includes('/trees/')?json({truncated:true,tree,sha:treeID}):get(u),async()=>{throw Error('fixture')}]) {
    const failed=await refresh({},load)
    assert.equal(await call('a1.example',failed),'Unavailable')
    assert.equal(await call('https://test.example/miss',failed),'Unavailable')
  }
})
test('stale, partial and malformed data retain honest uncertainty',async()=>{
  const part=parseFeed(enc.encode('name.example\n'.repeat(20)+'bad.example?q\n'),'Domain')
  assert.equal(part.skipped,1)
  assert.equal(part.reasons['path or query'],1)
  assert.equal(await call('missing.example',{Domain:{...db.Domain,skipped:1}}),'Inconclusive')
  assert.equal((await analyze('missing.example',db,Date.now()+3*day)).status,'Inconclusive')
  assert.throws(()=>parseFeed(enc.encode('<html>bad'),'URL'))
  assert.throws(()=>parseFeed(new Uint8Array([255]),'IP'))
})
test('overlap uses actual sets and a missing primary stays unknown',()=>{
  const aux={extra:{IP:new Set(['192.0.2.1','192.0.2.2'])}}
  assert.equal(compareIPs(aux,{keys:new Set(['192.0.2.1'])}).additional,1)
  assert.equal(compareIPs(aux,{keys:new Set(['192.0.2.3'])}).overlap,0)
  assert.equal(compareIPs(aux,{}).overlap,null)
})
test('restricted and malformed inputs cannot use the local reader',async()=>{
  for(const value of ['192.0.2.1','198.51.100.2','203.0.113.3','2001:db8::1','::1','::ffff:192.0.2.1','bad.example','999.1.2.3']){
    await assert.rejects(offline(value,new Blob(['test'])))
  }
  assert.equal(await call('2001:db8::1',db),'Restricted')
  assert.equal(await call('a'.repeat(32),db),'Unsupported')
  assert.equal(await call('b'.repeat(64),db),'Unsupported')
  assert.equal(countryCode('../../'),null)
  assert.equal(countryCode('sa'),'SA')
})
test('site consists only of permitted application files and has no persistence hooks',async()=>{
  const root=new URL('../site/',import.meta.url)
  const names=await readdir(root)
  assert.deepEqual(names.sort(),'index.html style.css countries.css countries.png NOTICE.txt app.mjs core.mjs network.mjs offline.mjs worker.mjs transport.mjs feeds.mjs'.split(' ').sort())
  for(const name of names.filter(n=>n.endsWith('.mjs'))){
    assert.doesNotMatch(await readFile(new URL(name,root),'utf8'),/localStorage|sessionStorage|indexedDB|caches\.|sendBeacon|innerHTML|createObjectURL|serviceWorker/)
  }
  const y=await readFile(new URL('../.github/workflows/pages.yml',import.meta.url),'utf8')
  assert.doesNotMatch(y,/actions\/cache|contents: write|git push|schedule:|secrets\./)
  assert.match(y,/persist-credentials: false/)
})
test('connection policy permits only local and GitHub feed hosts',async()=>{
  const root=new URL('../site/',import.meta.url)
  const html=await readFile(new URL('index.html',root),'utf8')
  assert.equal(html.match(/connect-src [^;]+/g)?.join(' '),
    "connect-src 'self' https://api.github.com https://raw.githubusercontent.com")
  for(const name of ['app.mjs','offline.mjs','network.mjs']){
    const source=await readFile(new URL(name,root),'utf8')
    assert.doesNotMatch(source,/\b(fetch|XMLHttpRequest|WebSocket|EventSource)\b/)
  }
})
