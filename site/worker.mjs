import {refresh} from './transport.mjs'
self.onmessage=async ({data})=>{
  const db=await refresh(data,undefined,type=>self.postMessage({type}))
  self.postMessage({db})
}
