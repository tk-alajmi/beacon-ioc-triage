export const feeds = {IP:'IPs', Domain:'domains', URL:'links'}
export const kinds = Object.keys(feeds)
export const day = 86400000


function address(s) {
  if (/^\d+(\.\d+){3}$/.test(s)) {
    const parts=s.split('.')
    if(parts.some(p=>+p>255 || String(+p)!==p)) return
    const [a,b,c]=parts.map(Number)
    const blocked=a===0 || a===10 || a===127 || a>=224 || (a===100 && b>=64 && b<=127)
      || (a===169 && b===254) || (a===172 && b>=16 && b<=31)
      || (a===192 && (b===168 || (b===0 && [0,2].includes(c)) ||
        ['31.196','52.193','88.99','175.48'].includes(b+'.'+c)))
      || (a===198 && (b===18 || b===19 || (b===51 && c===100)))
      || (a===203 && b===0 && c===113)
    return {type:'IP',value:s,blocked}
  }
  if(s.startsWith('[')&&s.endsWith(']')) s=s.slice(1,-1)
  if(!s.includes(':') || !/^[a-f0-9:.]+$/i.test(s)) return
  try {
    const value=new URL('http://['+s+']/').hostname.slice(1,-1)
    const [a,b]=value.split(':').map(x=>parseInt(x||'0',16))
    return {type:'IP',value,blocked:a<0x2000 || a>0x3fff || a===0x2002 ||
      (a===0x2001 && (b<0x200 || b===0xdb8)) || (a===0x3fff && b<0x1000) ||
      value.startsWith('2620:4f:8000:')}
  } catch { return }
}
function host(s) {
  s=s.toLowerCase().replace(/\.$/,'')
  const ip=address(s)
  if(ip) return ip
  if(/[^\x00-\x7f]/.test(s) || s.includes('xn--')) {
    if(/[\/:#?@%\\]/.test(s)) return
    try {s=new URL('https://'+s+'/').hostname} catch {return}
    // Reject numeric aliases after IDNA processing.
    if(address(s)) return
  }
  if(s.length>253 || !s.includes('.') || !/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(s.split('.').at(-1))
    || s.split('.').some(p=>!/^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/.test(p))) return
  return {type:'Domain',value:s,blocked:/(^|\.)(local|internal|localhost|lan|home\.arpa|onion)$/.test(s)}
}
export function parse(raw,refang=true) {
  if(typeof raw!=='string' || raw.length>4096) return
  let s=raw.trim()
  if(!s || /[\s\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]|[<>"\\]/u.test(s)) return
  if(refang) {
    // Preserve literal defang-like strings in the path and query.
    s=s.replace(/^hxxp(s?)(?=:|\[:\])/i,'http$1').replace(/^(https?)\[:\]/i,'$1:')
    const pre=/^https?:\/\//i.exec(s)?.[0]||''
    const auth=s.slice(pre.length).split(/[/?#]/)[0]
    s=pre+auth.replace(/\[:\]/g,':').replace(/\[(?:\.|dot)\]|\(\.\)|\{\.\}/gi,'.')+s.slice(pre.length+auth.length)
  }
  if(/^(?:[a-f\d]{32}|[a-f\d]{64})$/i.test(s))
    return {type:s.length===32?'MD5':'SHA256',value:s.toLowerCase()}
  if(s.endsWith('.') && (/^[0-9.]+$/.test(s) || s.includes(':') && !s.includes('/'))) return
  if(!/^https?:\/\//i.test(s)) return host(s)
  const authority=s.split(/[/?#]/)[2]
  const parts=/^(\[[a-f\d:.]+\]|[^:@%\[\]]+)(?::\d{1,5})?$/i.exec(authority)
  if(!parts || /%(?![a-f\d]{2})/i.test(s)) return
  const h=host(parts[1])
  if(!h) return
  try {
    const u=new URL(s)
    u.hostname=u.hostname.replace(/\.$/,'')
    if(u.hostname.replace(/^\[|\]$/g,'')!==h.value || u.port==='0') return
    u.hash=''
    const canonical=u.href.replace(/%[a-f\d]{2}/gi,x=>x.toUpperCase())
    if(canonical.length>4096) return
    return {type:'URL',value:canonical,blocked:h.blocked,host:h}
  } catch { return }
}
export function health(f,now=Date.now()) {
  if(f?.demo) return 'Synthetic'
  if(!f?.fetched) return f?.error?'Failed':'Unavailable'
  if(f.error) return now-Date.parse(f.fetched)>2*day || now-Date.parse(f.commitTime)>3*day?'Retained (stale)':'Retained'
  if(now-Date.parse(f.fetched)>2*day || now-Date.parse(f.commitTime)>3*day) return 'Stale'
  return f.skipped?'Limited':'Loaded'
}
export async function analyze(raw,db,now=Date.now()) {
  const p=parse(raw), row={value:p?.value??raw,type:p?.type??'—',evidence:[],checked:new Date(now).toISOString()}
  const done=(status,note)=>({...row,status,note})
  if(!p) return done('Invalid','Check the syntax or length.')
  if(p.blocked) return done('Restricted','Private, special-use or local host. No lookup.')
  if(!kinds.includes(p.type)) return done('Unsupported','No file hash feed configured.')
  if(p.type==='IP' && p.value.includes(':')) return done('Unsupported','IPv6 phishing-feed matching is unsupported.')
  let exact=false,related=false,limited=false,any=false
  for(const target of [p,p.host].filter(Boolean)) {
    const f=db[target.type], state=health(f,now), direct=target===p
    const usable=!!f?.keys?.size && !(target.type==='IP' && target.value.includes(':'))
    const value=target.value
    const hit=usable && f.keys.has(value)
    // Supplemental exact evidence never substitutes for an unavailable primary feed.
    const extra=db.Domain?.extra?.[target.type]
    if(extra && extra.has(value)) {
      if(direct) exact=true
      else related=true
      const source=db.Domain, condition=health(source,now)
      // A duplicate corroborates an existing hit but does not reduce its primary coverage.
      if(!hit) limited ||= condition!=='Loaded'
      row.evidence.push([direct?'Exact':'Host '+target.value,'phishing-domains-ACTIVE (embedded '+target.type+')',
        'listed',condition,'fetched '+source.fetched,'commit '+source.commitTime,source.commit,source.error].filter(Boolean).join(' | '))
    }
    any ||= usable
    limited ||= !usable || !['Loaded','Synthetic'].includes(state)
    if(hit) { if(direct) exact=true; else related=true }
    row.evidence.push([direct?'Exact':'Host '+target.value,'phishing-'+feeds[target.type]+'-ACTIVE'+(f?.demo?' (synthetic)':''),
      usable?(hit?'listed':'absent from snapshot'):'not checked',
      target.type==='IP' && target.value.includes(':')?'IPv6 unsupported':state,
      f?.fetched?'fetched '+f.fetched:'',f?.commitTime?'commit '+f.commitTime:'',
      f?.commit||'',f?.shards?f.shards+' shard(s), '+f.skipped+' skipped':'',f?.attempt?'attempt '+f.attempt:'',f?.error||''].filter(Boolean).join(' · '))
  }
  const caveat=limited?' Coverage incomplete or stale.':''
  if(exact) return done('Exact match','Prioritize investigation.'+caveat)
  if(related) return done('Host match','Review the host. URL listing unconfirmed.'+caveat)
  return !any?done('Unavailable','No usable source.'):limited?done('Inconclusive','Missing, limited or outdated evidence.'):
    done('No match','Absent from checked lists. Safety unknown.')
}
export const defang=s=>s.replace(/https?:/gi,x=>x.length===6?'hxxps:':'hxxp:').replaceAll('.','[.]')
