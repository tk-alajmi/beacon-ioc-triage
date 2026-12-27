// Minimal DOM and worker doubles for an offline test of the actual UI handlers.
import test from 'node:test'
import assert from 'node:assert/strict'

class Element {
  children=[]
  isConnected=true
  value=''
  setAttribute(k,v){this[k]=v}
  append(el){this.children.push(el)}
  prepend(el){this.children.unshift(el)}
  replaceChildren(){this.children=[]}
}
const elements=new Map()
function byId(id){
  if(!elements.has(id)) elements.set(id,new Element())
  return elements.get(id)
}
const created=[]
globalThis.document={getElementById:byId,createElement(tag){
  const el=new Element()
  el.tag=tag
  created.push(el)
  return el
}}
globalThis.window={addEventListener(){}}
let requests=0, workers=0, message
globalThis.fetch=()=>{requests++;throw Error('Unexpected request')}
globalThis.Worker=class {
  constructor(){workers++}
  postMessage(data){message=data}
  terminate(){}
}
await import('../site/app.mjs')
test('local file renders a flag without requests and consent gates the worker',async()=>{
  byId('input').value='8.8.8.8'
  await byId('run').onclick()
  const picker=created.find(el=>el.type==='file')
  picker.files=[new Blob([['8.8.8.8','8.8.8.8',64512,'SA','Fixture'].join('\t')])]
  await picker.onchange()
  assert.ok(created.some(el=>el.className==='flag flag-sa'))
  assert.equal(requests,0)
  globalThis.confirm=()=>false
  byId('reload').onclick()
  assert.equal(workers,0)
  globalThis.confirm=()=>true
  byId('reload').onclick()
  assert.equal(workers,1)
  assert.deepEqual(message,{
    IP:{count:0,shards:0},Domain:{count:0,shards:0},URL:{count:0,shards:0}
  })
  byId('forget').onclick()
  assert.equal(byId('input').value,'')
  assert.equal(byId('rows').children.length,0)
})
