// Produce a self-contained demo with synthetic data and no network requests.
const fs=require('node:fs')
const read=name=>fs.readFileSync('server/'+name,'utf8')
function fixtures(){
 const ago=m=>new Date(Date.now()-60000*m).toISOString()
 const hosts=['web-01','db-02','worker-03'].map((Name,i)=>({Name,ID:'lab-'+i,OS:'linux',Arch:'amd64',IP:'192.0.2.'+(10+i),Online:i!==2,CPU:12+i*21,RAM:33+i*16,Disk:i===1?92:42,Seen:ago(i===2?18:0),Alerts:i===1?['磁盘']:i===2?['心跳超时']:[]}))
 const scans=[{Host:'lab-0',Running:2,Findings:2,Seen:ago(0),Containers:['api','proxy'].map((name,i)=>({id:'demo-'+i,name,total:1,processes:[{pid:401+i,ppid:1,name}]})),ConfigFailures:{'demo-0':['hostPID','privileged'],'demo-1':[]}}]
 const events=['容器特权模式','磁盘使用率过高','主机离线','管理员登录成功'].map((Title,i)=>({ID:String(i),Title,Source:hosts[i%3].Name,Level:['高','中','高','审计'][i],Detail:['api','92%','超时','admin'][i],Start:ago(20+i),Last:ago(0),Count:1}))
 let policy={CPU:85,RAM:85,Disk:90,Timeout:90,Interval:15}
 window.fetch=async(path,opt={})=>{
  const payload=JSON.parse(opt.body||'{}')
  const res=value=>({ok:true,status:value===undefined?204:200,json:async()=>value})
  if(path==='/hosts')return res(hosts)
  if(path==='/docker')return res(scans)
  if(path==='/trend')return res(Object.fromEntries([2,6,4,1,5,2,3].map((n,i)=>[ago((6-i)*1440).slice(0,10),n])))
  if(path==='/policy'){if(opt.body)policy=payload;return res(policy)}
  if(path.startsWith('/assets?')){
   const ID=path.split('=')[1]
   return res({ID,Seen:ago(1),Groups:[{kind:'process',rows:[{name:'init',value:'1',detail:'0'}]},{kind:'container',rows:ID==='lab-0'?scans[0].Containers.map(c=>({name:c.name,value:c.name+':demo',detail:'running'})):[]}]})
  }
  if(path==='/events')return res(events)
  if(path==='/events?docker=1')return res(events.slice(0,1))
  const e=events.find(e=>e.ID===path.split('/')[2])
  if(!e)return {ok:false,status:404}
  if(path.endsWith('ack'))e.Ack=ago(0)
  else{
   e.Reviews=[...e.Reviews||[],{...payload,At:ago(0)}]
   if(payload.Action!=='备注')e.Expires=payload.Action==='取消例外'?null:ago(-1440)
  }
  return res()
 }
}
const html=read('index.html').replace('<link rel="stylesheet" href="/console.css">',()=>'<style>'+read('console.css')+'</style>')
.replace('<script src="/console.js"></script>',()=>'<script>('+fixtures.toString()+')();'+read('console.js')+'</script>')
.replace('<script src="/baseline.js"></script>',()=>'<script>'+read('baseline.js')+'</script>')
.replace(/<form method="post" action="\/logout">.*?<\/form>/,'<b>离线模拟</b>')
fs.writeFileSync(process.argv[2]||'yezu-preview.html',html)
if(process.argv.includes('--serve')){
 const srv=require('node:http').createServer((q,r)=>{r.setHeader('Content-Type','text/html;charset=utf-8');r.end(html)})
 srv.listen(18984,'127.0.0.1')
 setTimeout(()=>srv.close(),180000)
}
