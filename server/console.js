// Reports stay in this tab. Only selected display fields survive parsing.
function imageReport(doc){
 if(!Array.isArray(doc?.Results)||!doc.ArtifactName||doc.ArtifactType&&doc.ArtifactType!=='container_image')throw Error('请选择 Trivy 镜像 JSON 报告')
 const packages=new Map(),findings=[]
 for(const target of doc.Results){
  for(const pkg of target.Packages||[]){
   packages.set(JSON.stringify([target.Target,pkg.Name,pkg.Version]),[target.Target,pkg.Name,pkg.Version])
  }
  for(const v of target.Vulnerabilities||[]){
   packages.set(JSON.stringify([target.Target,v.PkgName,v.InstalledVersion]),[target.Target,v.PkgName,v.InstalledVersion])
   findings.push([v.Severity,v.VulnerabilityID,v.PkgName,v.InstalledVersion,v.FixedVersion||'未提供',target.Target])
  }
 }
 return {name:String(doc.ArtifactName),packages:[...packages.values()],findings,full:doc.Results.some(t=>Array.isArray(t.Packages))}
}
function clusterReport(doc){
 if(!Array.isArray(doc?.items)||!['List','PodList','NodeList'].includes(doc.kind))throw Error('请选择 kubectl 导出的 Node / Pod JSON 列表')
 const nodes=[],pods=[]
 for(const item of doc.items){
  const kind=item.kind||doc.kind.replace(/List$/,'')
  const name=item.metadata?.name
  if(!name)throw Error('缺少资源名称')
  if(kind==='Node'){
   const ready=item.status?.conditions?.find(x=>x.type==='Ready')?.status
   nodes.push([name,ready==='True'?'就绪':ready==='False'?'未就绪':'未知',item.status?.nodeInfo?.kubeletVersion||'—'])
  }else if(kind==='Pod'){
   const s=item.spec||{},risks=[]
   for(const key of ['hostNetwork','hostPID','hostIPC'])if(s[key])risks.push(key)
   for(const v of s.volumes||[])if(v.hostPath)risks.push('hostPath')
   const containers=[...s.containers||[],...s.initContainers||[],...s.ephemeralContainers||[]]
   for(const c of containers){
    if(c.securityContext?.privileged)risks.push(c.name+' 特权')
    if((c.securityContext?.runAsUser??s.securityContext?.runAsUser)===0)risks.push(c.name+' UID 0')
   }
   pods.push([item.metadata.namespace||'default',name,s.nodeName||'待调度',item.status?.phase||'未知',containers.map(c=>c.image).join(', '),[...new Set(risks)].join(' · ')||'未命中'])
  }else throw Error('仅接受 Node 和 Pod，请勿导入其他资源')
 }
 return {nodes,pods}
}
function flattenAssets(hosts,docs,scans){
 const rows=[]
 for(const h of hosts){
  const doc=docs.get(h.ID)
  rows.push(['主机',h.Name,h.ID,h.IP,h.OS,h.Online?'在线':'离线',h.Seen])
  for(const group of doc?.Groups||[]){
   if(!['container','port','process'].includes(group.kind))continue
   for(const item of group.rows||[]){
    const kind={container:'容器',port:'端口',process:'进程'}[group.kind]
    rows.push([kind,h.Name,h.ID,item.name,item.value,item.detail,doc.Seen])
    if(kind==='容器')rows.push(['镜像',h.Name,h.ID,item.value,item.name,item.detail,doc.Seen])
   }
  }
  for(const scan of scans.filter(r=>r.Host===h.ID)){
   for(const c of scan.Containers||[]){
    for(const p of c.processes||[])rows.push(['容器进程',h.Name,h.ID,p.name,c.name,'PID '+p.pid,scan.Seen])
   }
  }
 }
 return rows
}
function disposition(e,now=Date.now()){
 return e.Level==='审计'?'审计':e.End?'已恢复':Date.parse(e.Expires)>now?'例外中':e.Ack?'已确认':'待确认'
}
if(typeof module!=='undefined')module.exports={imageReport,clusterReport,flattenAssets,disposition}

async function request(path,payload){
 const res=await fetch(path,payload?{method:'POST',headers:{'Content-Type':'application/json','X-Yezu':'console'},body:JSON.stringify(payload)}:{})
 if(res.status===401){location.replace('/login');throw Error('会话已过期')}
 if(!res.ok)throw Error(res.status===409?'告警状态已变化，请刷新':res.status===400?'参数错误，请检查设置':'读取或保存失败，请重试')
 if(res.status!==204)return res.json()
}
function metrics(root,values){
 root.replaceChildren()
 for(const [title,n] of values)add(add(root,'article',title),'strong',n)
}
function table(root,headers,rows){
 root.replaceChildren()
 const t=add(root,'table',''),head=add(t,'tr','')
 headers.forEach(h=>add(head,'th',h))
 for(const row of rows){
  const tr=add(t,'tr','')
  row.forEach(v=>add(tr,'td',v??'—',['高','CRITICAL','HIGH','未就绪','待确认'].includes(v)?'warn':''))
 }
 if(!rows.length)add(root,'p','暂无匹配记录')
}
function grid(root,headers,rows,filters=[]){
 root.replaceChildren()
 const bar=add(root,'div',''),q=add(bar,'input',''),sel=add(bar,'select','')
 q.placeholder='搜索表格';sel.hidden=!filters.length
 add(sel,'option','全部');filters.forEach(v=>add(sel,'option',v))
 const body=add(root,'div','','scroll'),pager=add(root,'nav',''),prev=add(pager,'button','上一页'),label=add(pager,'span',''),next=add(pager,'button','下一页')
 let page=0
 function redraw(){
  const list=rows.filter(r=>(!sel.selectedIndex||r[0]===sel.value)&&r.join(' ').toLowerCase().includes(q.value.toLowerCase().trim()))
  table(body,headers,list.slice(page*25,page*25+25))
  prev.disabled=!page;next.disabled=(page+1)*25>=list.length
  label.textContent='共 '+list.length+' 条 · '+(page+1)+' / '+Math.max(1,Math.ceil(list.length/25))
 }
 q.oninput=sel.onchange=()=>{page=0;redraw()}
 prev.onclick=()=>{page--;redraw()};next.onclick=()=>{page++;redraw()};redraw()
}
let reportImage,reportCluster
function reportView(root,image){
 const report=image?reportImage:reportCluster
 add(root,'h1',image?'镜像安全':'Kubernetes')
 const box=add(root,'div','','panel')
 add(box,'p',image?'导入 Trivy 镜像 JSON 报告。报告仅在本标签页解析，刷新页面后清除。':'导入 kubectl 导出的节点与 Pod 列表。仅在本标签页解析，不读取集群凭据。')
 add(box,'code',image?'trivy image --format json --list-all-pkgs -o image.json IMAGE':'kubectl get nodes,pods -A -o json > cluster.json')
 const input=add(box,'input','');input.type='file';input.accept='.json';input.style.display='block'
 const error=add(box,'span','','warn')
 input.onchange=async()=>{
  const file=input.files[0];if(!file)return
  try{
   if(file.size>32*1024*1024)throw Error('报告不能超过 32 MiB')
   const raw=JSON.parse((await file.text()).replace(/^\\uFEFF/,''))
   if(image)reportImage=imageReport(raw);else reportCluster=clusterReport(raw)
   if(root.isConnected)openExtra(location.hash.slice(1))
  }catch(e){error.textContent=e instanceof SyntaxError?'JSON 格式错误':e.message}
 }
 if(!report)return
 add(box,'button','清除报告').onclick=()=>{if(image)reportImage=null;else reportCluster=null;openExtra(location.hash.slice(1))}
 const stats=add(root,'section','')
 if(image){
  const {packages,findings}=report
  add(box,'b',report.name)
  metrics(stats,[['报告中的软件包',packages.length],['漏洞记录',findings.length],['严重及高危',findings.filter(r=>['CRITICAL','HIGH'].includes(r[0])).length]])
  add(root,'h2','漏洞清单')
  grid(add(root,'div','','panel'),['级别','编号','软件包','安装版本','修复版本','目标'],findings,[...new Set(findings.map(r=>r[0]))])
  add(root,'h2',report.full?'组件清单':'漏洞涉及组件 · 报告未提供完整软件包列表')
  grid(add(root,'div','','panel'),['目标','组件','版本'],packages)
 }else{
  const {nodes,pods}=report
  metrics(stats,[['节点',nodes.length],['Pod',pods.length],['需复核 Pod',pods.filter(r=>r[5]!=='未命中').length]])
  add(root,'h2','节点');grid(add(root,'div','','panel'),['节点','状态','Kubelet'],nodes)
  add(root,'h2','Pod 与配置风险')
  grid(add(root,'div','','panel'),['命名空间','名称','节点','阶段','镜像','需复核配置'],pods,[...new Set(pods.map(r=>r[0]))])
 }
}
async function overview(root){
 const [hosts,scans,days,all]=await Promise.all(['/hosts','/docker','/trend','/events'].map(url=>request(url)))
 add(root,'h1','安全态势')
 add(root,'small','主机与容器使用最近快照 · 事件列表取最近 300 条，活动告警优先')
 const open=all.filter(e=>disposition(e)==='待确认')
 const fresh=scans.filter(s=>Date.now()-Date.parse(s.Seen)<=150000)
 metrics(add(root,'section',''),[['在线主机',hosts.filter(h=>h.Online).length+' / '+hosts.length],['运行中容器',fresh.reduce((n,s)=>n+s.Running,0)],['待确认',open.length],['高危待确认',open.filter(e=>e.Level==='高').length]])
 const charts=add(root,'div','','charts'),left=add(charts,'div','','panel')
 add(left,'h2','七日新增告警');add(left,'small','按首次触发统计 · UTC · 不含审计记录')
 const bars=add(left,'div','','bars'),max=Math.max(1,...Object.values(days))
 for(const [day,n] of Object.entries(days).sort()){
  const column=add(bars,'div','')
  add(column,'b',n);add(column,'i','').style.height=(2+110*n/max)+'px';add(column,'small',day.slice(5))
 }
 const right=add(charts,'div','','panel')
 add(right,'h2','待确认分布')
 for(const level of ['高','中','低']){
  const n=open.filter(e=>e.Level===level).length
  add(right,'p',level+'风险 · '+n)
  const meter=add(right,'progress','');meter.max=open.length||1;meter.value=n
 }
 const box=add(root,'div','','panel')
 const link=add(box,'button','进入告警中心 →');link.style.float='right';link.onclick=()=>location.hash='events'
 add(box,'h2','近期告警')
 table(box,['级别','事件','来源','状态','首次出现'],all.filter(e=>e.Level!=='审计').sort((a,b)=>Date.parse(b.Start)-Date.parse(a.Start)).slice(0,8).map(e=>[e.Level,e.Title,e.Source,disposition(e),stamp(e.Start)]))
}
async function catalog(root){
 add(root,'h1','资产中心')
 const [hosts,scans]=await Promise.all([request('/hosts'),request('/docker')])
 const docs=new Map(),queue=hosts.slice()
 await Promise.all(Array.from({length:4},async()=>{
  while(queue.length){
   const h=queue.shift()
   try{docs.set(h.ID,await request('/assets?id='+encodeURIComponent(h.ID)))}catch{}
  }
 }))
 const rows=flattenAssets(hosts,docs,scans)
 add(root,'small','按主机关联最近资产快照，镜像按容器引用计数。缺少资产快照的主机 '+(hosts.length-docs.size)+' 台。')
 metrics(add(root,'section',''),['主机','容器','镜像','容器进程'].map(k=>[k,rows.filter(x=>x[0]===k).length]))
 grid(add(root,'div','','panel'),['类别','主机','主机 ID','资产 / 地址','关联对象 / 值','详情','采集时间'],rows.map(r=>[...r.slice(0,6),stamp(r[6])]),['主机','容器','镜像','容器进程','进程','端口'])
}
async function policyView(root){
 const current=await request('/policy')
 add(root,'h1','策略中心')
 const form=add(root,'form','','panel')
 add(form,'h2','主机健康检查')
 add(form,'p','全局生效。保存后立即重新评估，并按设定周期检查。Agent 采样频率保持不变。')
 const inputs={}
 for(const [key,title,min,max] of [['CPU','CPU 使用率 (%)',1,100],['RAM','内存使用率 (%)',1,100],['Disk','磁盘使用率 (%)',1,100],['Timeout','心跳超时 (秒)',60,3600],['Interval','检查间隔 (秒)',10,300]]){
  const l=add(form,'label',title)
  inputs[key]=Object.assign(add(l,'input',''),{type:'number',min,max,required:true,value:current[key]})
 }
 const msg=add(form,'p','','good'),save=add(form,'button','保存并重新评估')
 form.onsubmit=async e=>{
  e.preventDefault()
  const p=Object.fromEntries(Object.entries(inputs).map(([k,i])=>[k,Number(i.value)]))
  save.disabled=true
  try{
   if(p.Interval>p.Timeout)throw Error('检查间隔不能大于心跳超时')
   await request('/policy',p)
   msg.className='good';msg.textContent='策略已保存，已请求重新评估'
  }catch(err){msg.className='warn';msg.textContent=err.message}
  finally{save.disabled=false}
 }
}
async function openExtra(key){
 const root=document.createElement('div')
 $('extra').replaceChildren(root)
 try{
  if(key==='overview')await overview(root)
  if(key==='catalog')await catalog(root)
  if(key==='images'||key==='cluster')reportView(root,key==='images')
  if(key==='policy')await policyView(root)
 }catch(err){add(root,'p',err.message,'warn')}
}
function reviewEvent(e){
 const dialog=$('review')
 $('reviewTitle').textContent=e.Title
 $('reviewDetail').textContent=e.Source+' · '+e.Detail
 $('history').replaceChildren()
 for(const item of e.Reviews||[])add($('history'),'p',stamp(item.At)+' · '+item.Action+' '+item.Note)
 $('reviewForm').hidden=!!e.End
 $('reviewNote').value='';$('reviewError').textContent=''
 $('reviewAction').value='备注'
 $('reviewForm').onsubmit=async ev=>{
  ev.preventDefault()
  try{
   await request('/events/'+e.ID+'/review',{Action:$('reviewAction').value,Note:$('reviewNote').value})
   dialog.close();await loadEvents()
  }catch(err){$('reviewError').textContent=err.message}
 }
 dialog.showModal()
}
