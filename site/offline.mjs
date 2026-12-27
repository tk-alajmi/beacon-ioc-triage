import {countryCode,lookupEligible} from './network.mjs'

// Inclusive numeric bounds for the IPtoASN v4/v6 TSV (not the u32 variant).
function number(ip) {
  if(!ip.includes(':')) {
    const a=ip.split('.')
    if(a.length!==4 || a.some(x=>!/^(0|[1-9]\d{0,2})$/.test(x)||+x>255)) throw Error('IPv4')
    return a.reduce((n,x)=>256*n+Number(x),0)
  }
  if(!/^[0-9a-f:]+$/i.test(ip)) throw Error('IPv6')
  const halves=ip.split('::')
  if(halves.length>2) throw Error('IPv6')
  const left=halves[0]?halves[0].split(':'):[],right=halves[1]?halves[1].split(':'):[]
  const gap=8-left.length-right.length
  if(halves.length===2?gap<1:gap!==0) throw Error('IPv6')
  const all=[...left,...Array(gap).fill('0'),...right]
  if(all.some(x=>!/^[a-f\d]{1,4}$/i.test(x))) throw Error('IPv6')
  return BigInt('0x'+all.map(x=>x.padStart(4,'0')).join(''))
}
export async function offline(ip,file,signal) {
  if(!lookupEligible(ip)||!file.size||file.size>64000000) throw Error('Invalid input')
  signal?.throwIfAborted()
  const target=number(ip)
  const gz=new Uint8Array(await file.slice(0,2).arrayBuffer())
  let source=file.stream()
  if(gz[0]===31 && gz[1]===139) source=source.pipeThrough(new DecompressionStream('gzip'))
  const lines=source.pipeThrough(new TextDecoderStream('utf-8',{fatal:true}))
  let carry='',size=0,result=null
  function row(line) {
    if(!line || line.startsWith('#')) return
    const parts=line.split('\t')
    if(parts.length!==5 || line.length>2048) throw Error('Bad TSV')
    const [first,last,as,cc,name]=parts
    if(first.includes(':')!==last.includes(':')) throw Error('Mixed range')
    if(first.includes(':')!==ip.includes(':')) return
    const a=number(first),b=number(last)
    if(a>b || !/^\d{1,10}$/.test(as)) throw Error('Bad range')
    if(a>target||b<target||+as===0) return
    if(result || +as>=4294967295) throw Error('Ambiguous')
    result={asn:'AS'+Number(as),code:countryCode(cc),description:name.length<=200&&!/[\p{C}<>]/u.test(name)?name:''}
  }
  for await(const chunk of lines) {
    signal?.throwIfAborted()
    size+=chunk.length
    if(size>180000000) throw Error('Too large')
    const rows=(carry+chunk).split('\n')
    carry=rows.pop()
    if(carry.length>2048) throw Error('Bad row')
    for(const line of rows) row(line.replace(/\r$/,''))
  }
  signal?.throwIfAborted()
  row(carry.replace(/\r$/,''))
  return result
}
