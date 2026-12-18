// Results are computed from the latest full configuration scan, independently of event history.
const checks = [
 ['privileged','特权模式','高','检查 Privileged 标志。核实所需权限后关闭特权模式。'],
 ['hostPID','共享宿主机 PID','高','检查 PID 命名空间。确认是否需要查看其他进程，优先使用独立命名空间。'],
 ['hostNetwork','共享宿主机网络','中','检查网络模式。确认是否需要主机网络，评估改用独立网络并映射必要端口。'],
 ['adminCap','额外管理权限','高','检查新增能力中的 SYS_ADMIN 或 ALL。按业务需要逐项缩减。'],
 ['dockerSocket','挂载 Docker 套接字','高','检查常见 Docker 套接字挂载。核实依赖，移除无关挂载。'],
 ['hostWrite','关键目录可写','高','核对宿主机根目录、配置和运行目录的写入需求，缩小挂载范围或改用只读。']
]
function baselineData(scans,hosts,now){
 const items=[], skipped=[]
 for(const scan of scans){
  const host=hosts.find(h=>h.ID===scan.Host)?.Name||scan.Host
  const age=now-Date.parse(scan.Seen)
  const containers=scan.Containers||[]
  const failed=scan.ConfigFailures
  const stale=!Number.isFinite(age)||age>150000||age< -60000
  if(stale||!failed||containers.length!==scan.Running||containers.some(c=>!Array.isArray(failed[c.id]))){
   skipped.push(host+(stale?'（过期或时间异常）':'（等待完整快照）'))
   continue
  }
  for(const c of containers){
   for(const [code,title,level,help] of checks){
    const result=failed[c.id].includes(code)?'未通过':'通过'
    items.push({host,hostID:scan.Host,name:c.name,id:c.id,seen:scan.Seen,code,title,level,help,result})
   }
  }
 }
 return {items,skipped}
}
function csvCell(value){
 const s=String(value)
 return '"'+(/^[\s]*[=+@-]/.test(s)?"'":"")+s.replaceAll('"','""')+'"'
}
function resultCSV(rows){
 return [['主机','主机 ID','容器','容器 ID','采集时间 UTC','检查项','级别','结果','核对建议'],
 ...rows.map(r=>[r.host,r.hostID,r.name,r.id,r.seen,r.title,r.level,r.result,r.help])]
 .map(line=>line.map(csvCell).join(',')).join('\r\n')
}
function renderBaseline(scans,hosts){
 const {items,skipped}=baselineData(scans,hosts,Date.now())
 const bad=items.filter(x=>x.result==='未通过')
 const stats=$('baseStats')
 stats.replaceChildren()
 const key=r=>r.hostID+'/'+r.id
 const percent=n=>n.toLocaleString('zh-CN',{style:'percent',maximumFractionDigits:1})
 for(const [name,value] of [['已检容器',items.length/checks.length],['有风险容器',new Set(bad.map(key)).size],['未通过项次',bad.length],['配置通过率',items.length?percent(1-bad.length/items.length):'—']]){
  add(add(stats,'article',name),'strong',value)
 }
 const container=$('byContainer'),rule=$('byRule')
 function draw(){
  const byHost=container.classList.contains('active')
  const q=$('baseSearch').value.trim().toLowerCase(),filter=$('baseFilter').value
  const rows=items.filter(r=>(!filter||r.result===filter)&&[r.host,r.hostID,r.name,r.id,r.title].join(' ').toLowerCase().includes(q))
  const root=$('baseRows')
  const open=new Set(Array.from(root.querySelectorAll('details[open]'),d=>d.dataset.key))
  root.replaceChildren()
  $('baseHint').textContent=(items.length?'筛选后 '+rows.length+' / '+items.length+' 项次，展开查看明细。':'暂无可统计的运行中容器。')+(skipped.length?' 未计入 '+skipped.join('、'):'')
  const groups=new Map()
  for(const r of rows){
   const k=byHost?key(r):r.code
   if(!groups.has(k))groups.set(k,[])
   groups.get(k).push(r)
  }
  for(const [k,list] of groups){
   const first=list[0],failed=list.filter(r=>r.result==='未通过').length
   const detail=add(root,'details','')
   detail.dataset.key=k;detail.open=open.has(k)
   const summary=add(detail,'summary',byHost?first.name+' · '+first.host+' · '+first.id.slice(0,12):first.title+' · '+first.level+'风险')
   add(summary,'span',failed+' 未通过 / '+list.length+' 项次',failed?'warn':'good')
   const table=add(detail,'table','')
   const head=add(table,'tr','')
   for(const t of [byHost?'检查项':'容器 / 主机','检查结果','采集时间','核对建议'])add(head,'th',t)
   for(const r of list){
    const tr=add(table,'tr','')
    const td=add(tr,'td',byHost?r.title:r.name)
    add(td,'small',byHost?r.level+'风险':r.host+' · '+r.id.slice(0,12))
    add(tr,'td',r.result,r.result==='通过'?'good':'warn')
    add(tr,'td',new Date(r.seen).toLocaleString())
    add(tr,'td',r.result==='通过'?'—':r.help)
   }
  }
  $('csv').disabled=!rows.length
  $('csv').onclick=()=>{
   const link=document.createElement('a')
   link.href=URL.createObjectURL(new Blob(['\uFEFF',resultCSV(rows)],{type:'text/csv;charset=utf-8'}))
   link.download='yezu-baseline.csv';link.click()
   setTimeout(()=>URL.revokeObjectURL(link.href),1000)
  }
 }
 for(const b of [container,rule])b.onclick=()=>{
  for(const el of [container,rule])el.classList.toggle('active',b===el)
  draw()
 }
 $('baseSearch').oninput=$('baseFilter').onchange=draw
 draw()
}
if(typeof module!=='undefined')module.exports={baselineData,resultCSV}
