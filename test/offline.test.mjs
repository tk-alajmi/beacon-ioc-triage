import test from 'node:test'
import assert from 'node:assert/strict'
import {gzipSync} from 'node:zlib'
import {offline} from '../site/offline.mjs'

// Construct fictional ranges in memory. Addresses are numeric inputs only.
const start='8.8.8.1', end='8.8.8.9'
const row=(low,high,code='sa')=>[low,high,64512,code,'Fixture'].join('\t')
const file=new Blob([row(start,end)])
test('IPv4 bounds are inclusive and misses stay empty',async()=>{
  for(const ip of [start,end])
    assert.deepEqual(await offline(ip,file),{asn:'AS64512',code:'SA',description:'Fixture'})
  assert.equal(await offline('8.8.8.10',file),null)
})
test('gzip IPv6 range with an unknown country still returns an ASN',async()=>{
  const bytes=gzipSync(row('2606:4700::1','2606:4700::ff','ZZ'))
  const record=await offline('2606:4700::2',new Blob([bytes]))
  assert.equal(record.code,null)
  assert.equal(record.asn,'AS64512')
})
test('mixed bounds, inverted ranges, duplicates and broken gzip fail',async()=>{
  for(const content of [row(start,'2606:4700::1'),row(end,start),
    row(start,end)+'\n'+row(start,end),new Uint8Array([31,139,0])])
    await assert.rejects(offline(start,new Blob([content])))
})
test('aborted scans and oversized files stop before reading',async()=>{
  await assert.rejects(offline(start,file,AbortSignal.abort()),{name:'AbortError'})
  await assert.rejects(offline(start,{size:64000001}),/Invalid input/)
})
