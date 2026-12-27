import {parse,kinds,feeds} from './core.mjs'
const decode=bytes=>new TextDecoder('utf-8',{fatal:true}).decode(bytes)
const repo='Phishing-Database/Phishing.Database'
export const api='https://api.github.com/repos/'+repo+'/git/'
export const raw='https://raw.githubusercontent.com/'+repo+'/'
const sha=x=>typeof x==='string' && /^[a-f0-9]{40}$/.test(x)
const check=(condition,msg)=>{if(!condition) throw new Error(msg)}

export async function discover(get) {
  const json=async p=>JSON.parse(decode(await get(api+p)))
  const commit=(await json('ref/heads/master')).object?.sha
  check(sha(commit),'Bad branch reference')
  const meta=await json('commits/'+commit)
  check(meta.sha===commit && sha(meta.tree?.sha),'Bad commit')
  const commitTime=new Date(meta.committer.date).toISOString()
  check(Number.isFinite(Date.parse(commitTime)) && Date.parse(commitTime)<=Date.now()+300000,'Bad commit time')
  const tree=await json('trees/'+meta.tree.sha+'?recursive=1')
  check(tree.sha===meta.tree.sha && tree.truncated===false && Array.isArray(tree.tree),'Incomplete tree')
  return {commit,commitTime,tree:tree.tree}
}
export function shards(tree,type) {
  const dir='phishing-'+feeds[type]+'-ACTIVE'
  const prefix=dir+'/'+dir
  const files=tree.filter(x=>x.path.startsWith(dir+'/') && /\d+\.txt$/i.test(x.path))
    .sort((a,b)=>a.path.localeCompare(b.path,'en',{numeric:true}))
  check(files.length>=(type==='Domain'?2:1) && files.length<=40,'Missing expected shards')
  files.forEach((f,i)=>{
    check(f.path===prefix+(i+1)+'.txt' && f.type==='blob' && f.mode==='100644' &&
      sha(f.sha) && Number.isSafeInteger(f.size) && f.size>0 && f.size<=32000000,'Unexpected shard layout')
  })
  check(files.reduce((n,f)=>n+f.size,0)<=48000000,'Feed too large')
  return files
}
function rejectReason(value,p,type) {
  if(p?.blocked) return 'restricted'
  if(p?.type==='IP' && p.value.includes(':')) return 'unsupported IPv6'
  if(p) return 'unexpected type'
  if(value.length>4096) return 'too long'
  if(/[\s\x00-\x1f\x7f<>\"\\]/.test(value)) return 'unsafe character'
  const a=value.replace(/^https?:\/\//i,'').split(/[/?#]/)[0]
  if(a.includes('@')) return 'user info'
  if(/%(?![a-f0-9]{2})/i.test(value)) return 'malformed escape'
  if(type==='Domain' && /[/?#]/.test(value)) return 'path or query'
  if(type==='Domain' && a.includes(':')) return 'port or colon'
  if(a.includes('%')) return 'encoded host'
  if(a.includes('_')) return 'invalid underscore label'
  if(a.split('.').some(x=>x.length>63)) return 'long label'
  return 'invalid syntax'
}
export function parseFeed(body,type,keys=new Set(),extras={IP:new Set(),URL:new Set()}) {
  const text=new TextDecoder('utf-8',{fatal:true}).decode(body)
  check(!text.includes('\0') && !/<(?:!doctype|html|body|script)\b/i.test(text),'Unexpected content')
  const reasons={}
  let accepted=0,skipped=0,routed=0
  for(const line of text.split('\n')) {
    const value=line.trim()
    if(!value || value.startsWith('#')) continue
    const p=parse(value,false)
    if(type==='Domain' && !p?.blocked && (p?.type==='URL' || (p?.type==='IP' && !p.value.includes(':')))) {
      extras[p.type].add(p.value)
      routed++
      continue
    }
    if(p?.type!==type || p.blocked || (type==='IP' && p.value.includes(':'))) {
      const reason=rejectReason(value,p,type)
      reasons[reason]=(reasons[reason]||0)+1
      skipped++
      continue
    }
    keys.add(p.value)
    accepted++
  }
  check(accepted && (skipped+routed)*10<=accepted+skipped+routed,'Empty or incompatible shard')
  return {keys,skipped,reasons,extras,accepted}
}
// Compare the actual indexes selected for this run, including retained copies.
// Keep both sources independent so a future primary-feed loss cannot erase a hit.
export function compareIPs(domain,primary) {
  const ips=domain?.extra?.IP
  if(!(ips instanceof Set)) return {basis:'No supplementary index'}
  const total=ips.size
  if(!primary?.keys?.size) return {basis:'IP feed unavailable',total,overlap:null,additional:null}
  const set=primary.keys
  const overlap=[...ips].reduce((n,k)=>n+Number(set.has(k)),0)
  return {basis:primary.error?'Retained IP snapshot':'Updated IP snapshot',total,overlap,
    additional:total-overlap,ipFetched:primary.fetched}
}
