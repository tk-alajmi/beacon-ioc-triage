import {api,raw,discover,shards,parseFeed} from './feeds.mjs'
import {kinds} from './core.mjs'

class SourceError extends Error {}
export async function request(url,fetcher=globalThis.fetch,ms=45000) {
  if(!url.startsWith(api) && !url.startsWith(raw)) throw new SourceError('Unknown source')
  const cap=url.startsWith(api)?8000000:32000000
  const signal=AbortSignal.timeout(ms)
  try {
    const r=await fetcher(url,{signal,mode:'cors',redirect:'error',credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer'})
    if(r.status===429||r.status===403) throw new SourceError('Access denied or rate limited. Try later.')
    if(r.status!==200 || !r.body || /html/i.test(r.headers.get('content-type')||'')) throw new SourceError('Invalid upstream response')
    const reader=r.body.getReader(), chunks=[]
    let length=0
    for(;;) {
      const {done,value}=await reader.read()
      if(done) break
      length+=value.length
      if(length>cap){await reader.cancel();throw new SourceError('Source exceeded size limit')}
      chunks.push(value)
    }
    if(!length) throw new SourceError('Empty upstream response')
    const out=new Uint8Array(length)
    let offset=0
    for(const chunk of chunks){out.set(chunk,offset);offset+=chunk.length}
    return out
  } catch(e) {
    if(e instanceof SourceError) throw e
    throw new SourceError(signal.aborted?'Request timed out':'Network or browser CORS failure')
  }
}

// Compare the Git object identifier supplied by the pinned tree, not an IOC digest.
export async function blobID(bytes) {
  const header=new TextEncoder().encode('blob '+bytes.length+'\0')
  const data=new Uint8Array(header.length+bytes.length)
  data.set(header);data.set(bytes,header.length)
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-1',data)),v=>v.toString(16).padStart(2,'0')).join('')
}
async function collect(type,meta,get,old) {
  const files=shards(meta.tree,type)
  if(files.length<(old?.shards||0)) throw new SourceError('Fewer shards than previous load')
  const keys=new Set(),extra={IP:new Set(),URL:new Set()},reasons={}
  let skipped=0
  for(const file of files){
    const bytes=await get(raw+meta.commit+'/'+file.path)
    if(bytes.length!==file.size||await blobID(bytes)!==file.sha) throw new SourceError('Incomplete or mismatched file')
    const part=parseFeed(bytes,type,keys,extra)
    skipped+=part.skipped
    for(const [name,n] of Object.entries(part.reasons)) reasons[name]=(reasons[name]||0)+n
    if(keys.size>1400000) throw new SourceError('Too many entries')
  }
  if(keys.size<Math.max(type==='IP'?100:1000,(old?.count||0)/2)) throw new SourceError('Unexpectedly small list')
  const fetched=new Date().toISOString()
  return {type,keys,extra:type==='Domain'?extra:undefined,reasons,skipped,shards:files.length,
    fetched,attempt:fetched,commit:meta.commit,commitTime:meta.commitTime}
}
function failure(e) {
  return {error:e instanceof SourceError?e.message:'Source structure or content failed validation',attempt:new Date().toISOString()}
}
export async function refresh(previous={},get=request,progress=()=>{}) {
  let meta
  const db={}
  try {meta=await discover(get)}
  catch(e){for(const type of kinds) db[type]=failure(e);return db}
  for(const type of kinds) {
    progress(type)
    try {db[type]=await collect(type,meta,get,previous[type])}
    catch(e){db[type]=failure(e)}
  }
  return db
}
export function merge(previous,next) {
  const result={}
  for(const type of kinds) {
    const f=next[type],old=previous[type]
    result[type]=f.error && old?.keys?.size && !old.demo?
      {...old,error:f.error,attempt:f.attempt}:f
  }
  return result
}
