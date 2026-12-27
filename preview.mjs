import {createServer} from 'node:http'
import {readFile} from 'node:fs/promises'
const types={html:'text/html',png:'image/png',svg:'image/svg+xml',mjs:'text/javascript',css:'text/css',txt:'text/plain'}
const server=createServer(async(req,res)=>{
  const path=req.url==='/'?'/index.html':req.url
  if(!/^\/(index\.html|NOTICE\.txt|(?:style|countries)\.css|countries\.png|(?:core|app|network|offline|feeds|transport|worker)\.mjs)$/.test(path)) {
    res.writeHead(404).end()
    return
  }
  try {
    const data=await readFile(new URL('./site'+path,import.meta.url))
    res.writeHead(200,{'Content-Type':types[path.split('.').pop()]+'; charset=utf-8','Cache-Control':'no-store'})
    res.end(data)
  } catch {res.writeHead(500).end()}
})
server.listen(8080,'127.0.0.1',()=>console.log('Beacon: http://127.0.0.1:8080/  (Ctrl+C to stop)'))
