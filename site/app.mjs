import {merge} from './transport.mjs'
import {compareIPs} from './feeds.mjs'
import {kinds,feeds,health,analyze,defang} from './core.mjs'
const $=id=>document.getElementById(id)
function add(parent,tag,text,cls='') {
  const el=document.createElement(tag)
  el.textContent=text
  el.className=cls
  parent.append(el)
  return el
}
let db={}, demo=false, rows=[], busy=false
const lines=()=>$('input').value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean)
const mode=()=>demo?'SYNTHETIC DEMO':'Phishing.Database ACTIVE'
const utc=t=>t.slice(0,19).replace('T',' ')+' UTC'
const clean=s=>s.replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g,'�')
const evidenceText=s=>s.replace(/(Host )([^ ]+)/,(_,a,b)=>a+defang(b))
function lock(flag) {
  busy=flag
  for(const id of ['public','demo','reload','sample','clear','input','run']) $(id).disabled=flag
}
import {lookupEligible} from './network.mjs'
import {offline} from './offline.mjs'
let active=new AbortController()
function networkPanel(article,ip) {
  const panel=add(article,'div','','network')
  add(panel,'strong','Local country and ASN')
  const local=add(panel,'details','')
  add(local,'summary','Offline ASN lookup with a local IPtoASN file')
  const family=ip.includes(':')?'v6':'v4'
  add(local,'small','Choose ip2asn-'+family+'.tsv.gz or its extracted TSV. Nothing is uploaded. File age and origin are unverified. Network country is approximate. Flags may be missing or outdated.')
  const input=add(local,'input','')
  input.type='file'
  input.accept='.gz,.tsv'
  input.setAttribute('aria-label','Choose local IPtoASN file for '+ip)
  const output=add(local,'p','')
  output.setAttribute('role','status')
  input.onchange=async()=>{
    const file=input.files[0],signal=active.signal
    if(!file || demo || !panel.isConnected) return
    input.disabled=true
    output.textContent='Reading local ranges...'
    try {
      const record=await offline(ip,file,signal)
      if(signal.aborted) return
      if(!record) {output.textContent='No assigned range found in this file. Reputation unchanged.';return}
      output.textContent=['IPtoASN file',record.asn,record.description||'Description unavailable',record.code||'Country unavailable'].join(' | ')
      if(record.code && record.code!=='AQ') {
        const icon=add(output,'span','','flag flag-'+record.code.toLowerCase())
        icon.setAttribute('aria-hidden','true')
        output.prepend(icon)
      }
    } catch {output.textContent='Cannot verify this file. Use the matching IPtoASN TSV format.'}
    finally {input.disabled=false;input.value=''}
  }
}
function reset() {
  active.abort()
  active=new AbortController()
  rows=[]
  $('rows').replaceChildren()
  $('total').textContent='0'
  $('summary').textContent=''
  $('count').textContent=lines().length+' / 200 lines'
}
function coverage() {
  $('feeds').replaceChildren()
  let full=true
  for(const type of kinds) {
    const f=db[type]||{},state=health(f)
    full &&=state==='Loaded'
    const d=add($('feeds'),'details','')
    const s=add(d,'summary',type==='IP'?'IPv4':type)
    add(s,'span',state,'pill '+(demo?'sim':state==='Loaded'?'good':'warn'))
    add(s,'small',(f.keys?.size||0).toLocaleString()+' entries · '+(demo?'Fixture':f.fetched?'Fetched '+utc(f.fetched):'No snapshot'))
    if(demo) {add(d,'p','Synthetic records only.');continue}
    add(d,'p','phishing-'+feeds[type]+'-ACTIVE')
    if(f.error) add(d,'p',f.error)
    if(f.attempt) add(d,'p','Last attempt '+utc(f.attempt))
    if(f.fetched) {
      add(d,'p',f.shards+' shard(s) · '+f.skipped+' skipped rows')
      add(d,'p','Repository commit '+utc(f.commitTime)+' · '+f.commit)
      if(f.reasons) for(const [reason,n] of Object.entries(f.reasons)) add(d,'small',reason+' - '+n)
      if(f.extra) {
        add(d,'p','Also indexed separately: '+f.extra.IP.size+' IPv4 and '+f.extra.URL.size+' URL keys.')
        const c=compareIPs(f,db.IP)
        if(c && db.IP?.fetched && c.ipFetched===db.IP?.fetched && Number.isInteger(c.overlap))
          add(d,'p',c.basis+' in tab: '+c.overlap+' overlapping, '+c.additional+' additional IPv4 keys.')
        else add(d,'p','IPv4 overlap unverified for the displayed snapshots.')
      }
      if(f.error) add(d,'p','Last in-memory copy retained. Check its age before using any evidence.')
    }
  }
  $('notice').className=demo?'demo':full?'ready':''
  $('notice').textContent=demo?'Synthetic demo only. All listings are fictional. No external lookups.':
    full?'All three lists loaded. No match does not establish safety.':
    kinds.some(t=>db[t]?.keys?.size)?'Coverage incomplete or stale. Expand each source for details. A miss cannot establish safety.':
    'No public lists loaded. Choose Load feeds for local matching or try the synthetic demo.'
}
let worker
function modeSelect(useDemo) {
  if(busy) return
  reset()
  demo=useDemo
  $('public').setAttribute('aria-pressed',String(!demo))
  $('demo').setAttribute('aria-pressed',String(demo))
  $('source').textContent=mode()
  $('reload').hidden=demo
  $('downloadInfo').hidden=demo
  if(demo) {
    db={}
    const fixtures={IP:[],Domain:['signin.example'],URL:['https://invoice.example/review']}
    for(const type of kinds) db[type]={demo:true,keys:new Set(fixtures[type])}
  } else if(db.Domain?.demo) db={}
  coverage()
  lock(false)
}
function stop() {
  worker?.terminate()
  worker=null
  $('cancel').hidden=true
  lock(false)
}
function finish(next) {
  stop()
  db=merge(db,next)
  coverage()
  $('reload').textContent='Load feeds'
}
function failed(){
  const attempt=new Date().toISOString()
  finish(Object.fromEntries(kinds.map(t=>[t,{attempt,error:'Unable to run the feed reader. Use HTTPS or localhost.'}])))
}
function download(){
  if(busy||demo||!confirm('Download complete lists from GitHub? Expect roughly 16 MB or more. GitHub receives connection and site details. Inputs stay here.'))return
  reset()
  lock(true)
  $('cancel').hidden=false
  $('notice').textContent='Checking public feed metadata...'
  try {
    const task=new Worker(new URL('./worker.mjs',import.meta.url),{type:'module'})
    worker=task
    task.onmessage=({data})=>{
      if(task!==worker)return
      if(data.db) finish(data.db)
      else $('notice').textContent='Loading and validating '+data.type+' entries...'
    }
    task.onerror=task.onmessageerror=()=>{if(worker===task)failed()}
    // Only list sizes and shard counts leave the UI thread. Never pass analyst input.
    task.postMessage(Object.fromEntries(kinds.map(t=>[t,{count:db[t]?.keys?.size||0,shards:db[t]?.shards||0}])))
  } catch {failed()}
}
function render() {
  $('total').textContent=rows.length
  const hits=rows.filter(r=>r.status.endsWith('match') && r.status!=='No match').length
  $('summary').textContent=mode()+' · '+hits+' listed indicators or hosts · Checked '+utc(rows[0].checked)
  for(const r of rows) {
    const a=add($('rows'),'article',''), top=add(a,'div','','bar')
    add(top,'span',r.status,'pill '+(r.status==='Exact match'?'hit':r.status==='No match'?'':'warn'))
    add(top,'small',r.type)
    add(top,'code',clean(defang(r.value)))
    add(a,'p',r.note)
    if(!demo && r.type==='IP' && lookupEligible(r.value)) networkPanel(a,r.value)
    else if(!demo && r.type==='IP' && r.status==='Unsupported') add(a,'small','Network lookup unavailable outside approved public ranges.')
    if(r.evidence.length) {
      const d=add(a,'details','')
      add(d,'summary','Evidence · '+mode())
      for(const ev of r.evidence) add(d,'p',evidenceText(ev))
    }
  }
}
$('input').oninput=reset
$('clear').onclick=()=>{$('input').value='';reset();$('input').focus()}
$('sample').onclick=async()=>{
  if($('input').value && !confirm('Replace the current input with a synthetic batch?')) return
  $('input').value=['hxxps[:]//invoice[.]example/review','https://signin[.]example/login','unlisted[.]example','192[.]0[.]2[.]1','a'.repeat(32)].join('\n')
  modeSelect(true)
  $('run').click()
}
$('run').onclick=async()=>{
  if(busy) return
  reset()
  const batch=lines()
  if(!batch.length || batch.length>200 || batch.some(x=>x.length>4096)) {
    $('summary').textContent='Enter 1 to 200 nonempty lines, up to 4,096 characters each.'
    return
  }
  lock(true)
  try {
    coverage()
    const now=Date.now()
    rows=await Promise.all(batch.map(s=>analyze(s,db,now)))
    render()
  } catch {reset();$('summary').textContent='Analysis unavailable. Reload in a modern browser over HTTPS or localhost.'}
  finally {lock(false)}
}
$('input').onkeydown=e=>{if((e.ctrlKey||e.metaKey)&&e.key==='Enter') {e.preventDefault();$('run').click()}}
$('public').onclick=()=>modeSelect(false)
$('demo').onclick=()=>modeSelect(true)
$('reload').onclick=download
$('cancel').onclick=()=>{stop();coverage()}
function forget(){
  stop()
  db={}
  $('input').value=''
  modeSelect(false)
}
$('forget').onclick=forget
window.addEventListener('pagehide',forget)
window.addEventListener('pageshow',e=>{if(e.persisted)forget()})
modeSelect(false)
