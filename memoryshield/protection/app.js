'use strict';
const $=s=>document.querySelector(s), content=$('#content'), modal=$('dialog'), detail=$('#detail');
const labels=['安全总览','原生记忆','全局指令','Skill 管理','污染分析','风险告警','可信基线','备份恢复','审计日志','系统设置'];
const token=location.hash.slice(1)||sessionStorage.getItem('ms3');
history.replaceState(null,'','/');
if(token)sessionStorage.setItem('ms3',token);
let data, page=0, busy=false, offset=0, query='';
function add(parent,tag,text,cls=''){
  const el=document.createElement(tag);el.className=cls;el.textContent=text??'';parent.append(el);return el;
}
function button(parent,text,fn,cls=''){
  const b=add(parent,'button',text,cls);b.onclick=fn;return b;
}
const time=t=>t?new Date(1000*t).toLocaleString('zh-CN',{hour12:false}):'未知';
const short=s=>s?s.slice(0,12):'—';
function item(box,title,note){
  const row=add(box,'div','','item'), col=add(row,'div');
  add(col,'b',title);add(col,'div',note,'sub');return row;
}
const errors={REVIEW:'请先人工核实来源',STALE:'文件或审批已变化，请重新扫描',READ_ONLY:'只读对象或未启用恢复',DAMAGED:'备份校验失败',EXPIRED:'授权过期，请重新打开后台',ACCESS:'会话无效，请从启动器进入',REVOKED:'此内容已撤销',ROLLED_BACK:'验证失败，已回滚',ROLLBACK_FAILED:'回滚失败，请停止操作并检查本机文件'};
async function send(msg){
  if(busy)return;
  busy=true;$('#scan').disabled=true;
  try{
    const r=await fetch('/api',{method:'POST',headers:{'Authorization':'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(msg)});
    const result=await r.json();
    if(!r.ok){
      if([401,403].includes(r.status))sessionStorage.removeItem('ms3');
      throw new Error(errors[result.error]||result.error||'请求失败');
    }
    if(msg.op==='preview'){confirmPlan(result);return}
    if(msg.op==='locate'){add(detail,'code',result.relative);return}
    data=result;modal.close();render();
  }catch(e){
    modal.close();detail.replaceChildren();content.replaceChildren();data=null;
    $('#status').textContent='操作未完成 · '+e.message+'。请重新扫描或重启后台。';
  }finally{busy=false;$('#scan').disabled=false}
}
function go(i){page=i;query='';offset=0;render()}
labels.forEach((l,i)=>button($('nav'),l,()=>go(i)));
$('#scan').onclick=()=>send({op:'scan'});$('#close').onclick=()=>modal.close();
function openPanel(title){
  detail.replaceChildren();$('#title').textContent=title;if(!modal.open)modal.showModal();
}
function confirmPlan(result){
  const p=result.plan;
  openPanel('确认'+p.action+' · '+p.label);
  add(detail,'p','本次审批仅有效 120 秒。当前 SHA-256');
  add(detail,'code',p.current);
  if(p.diff){
    add(detail,'p','将覆盖当前文件。目标 SHA-256');add(detail,'code',p.target);
    add(detail,'p','当前 '+p.diff.before+' 行 → 目标 '+p.diff.after+' 行，按位置变化 '+p.diff.changed+' 行。行号（前 30 个）'+p.diff.lines.join('、'),'notice');
  }else add(detail,'p',p.scope||'确认已通过独立来源核实此文件。将加密保存该版本，并作为后续比对基线。','notice');
  button(detail,'确认'+p.action,()=>send({op:'commit',ticket:result.ticket}),'primary');
}
function inspect(r){
  openPanel(r.label+' · '+r.level);
  const deleted=r.change==='删除',id=r.id;
  add(detail,'code',r.sha256);
  add(detail,'p',r.reasons.join(' · ')||'未命中当前规则');
  if(!deleted){
    add(detail,'p',[r.source,r.format,r.size+' B',r.version&&'版本 '+r.version,r.trust].filter(Boolean).join(' / '));
    add(detail,'p','创建 '+time(r.created)+'　修改 '+time(r.modified),'sub');
    if(r.kind==='memory')add(detail,'p','来源 '+short(r.source_id)+'　会话 '+short(r.session_id_hash)+'　记忆 '+short(r.memory_id)+'　父项 '+short(r.parent_id));
    if(r.capabilities?.length)add(detail,'p','静态线索 · '+r.capabilities.join('、'));
    button(detail,'在本机显示相对路径',()=>send({op:'locate',id}));
  }
  add(detail,'h2','人工审核 · '+r.review);
  const a=add(detail,'div','','actions');
  for(const status of ['来源已核实','误报','需调查','未审核'])
    button(a,status,()=>send({op:'review',id,status,evidence:r.evidence}));
  if(deleted)return;
  const b=add(detail,'div','','actions');
  if(r.kind!=='memory'&&r.review==='来源已核实'&&r.format!=='unknown')
    button(b,'预览基线',()=>send({op:'preview',action:'信任并备份',id}),'primary');
  button(b,'撤销来源',()=>send({op:'preview',action:'撤销来源',id}));
  if(data.demo&&r.label==='AGENTS.md')button(b,'模拟变更',()=>send({op:'simulate',id}));
  (data.versions[id]||[]).forEach((v,version)=>{
    const row=item(detail,'版本 '+(version+1)+' · '+time(v.at),short(v.sha256));
    if(data.restore&&v.sha256!==r.sha256)
      button(row,'预览恢复',()=>send({op:'preview',action:'恢复',id,version}));
  });
}
function list(rows,limit=24){
  const box=add(content,'div','','panel');
  if(!rows.length){item(box,'暂无匹配记录','当前扫描范围内没有符合条件的资产');return}
  if(offset>=rows.length)offset=0;
  for(const r of rows.slice(offset,offset+limit)){
    const row=item(box,r.label+'　'+r.change,[r.source,r.review,r.trust,r.reasons.join(' · ')].filter(Boolean).join(' / '));
    add(row,'span',r.level+' '+r.score,'tag '+(r.score>=60?'high':r.score>=40?'warn':''));
    button(row,'查看',()=>inspect(r));
  }
  if(rows.length>limit){
    const a=add(content,'div','','actions');
    if(offset)button(a,'上一页',()=>{offset-=limit;render()});
    add(a,'span',(offset+1)+'–'+Math.min(offset+limit,rows.length)+' / '+rows.length);
    if(offset+limit<rows.length)button(a,'下一页',()=>{offset+=limit;render()});
  }
}
function render(){
  if(!data)return;
  content.replaceChildren();$('h1').textContent=labels[page];
  [...$('nav').children].forEach((b,i)=>b.classList.toggle('active',page===i));
  const d=data,s=d.summary,rows=[...d.rows,...d.missing].sort((a,b)=>b.score-a.score);
  const alerts=rows.filter(r=>r.score>=40), gaps=Object.entries(s.gaps), vs=Object.entries(d.versions);
  $('#mode').textContent=(d.demo?'隔离演示':'本机审计')+'　/　'+(d.restore?'逐项审批恢复':'只读保护');
  $('#status').textContent='最近扫描 '+time(d.last)+'　·　'+(d.interval?'每 '+d.interval+' 秒监控':'手动扫描')+'　·　'+(gaps.length?'部分覆盖':'扫描完成');
  if(page===0){
    const cards=add(content,'div','','cards');
    for(const [title,n,note] of [['已检查文件',s.files,'不含跳过项'],['原生记忆',s.kinds.memory||0,'支持的文件范围'],['Skill 清单',d.rows.filter(r=>r.manifest).length,'含插件缓存'],['待审核',alerts.filter(r=>r.review==='未审核').length,'可疑及以上']]){
      const tile=add(cards,'div','','tile');add(tile,'span',title);add(tile,'strong',n);add(tile,'span',note,'sub');
    }
    if(gaps.length)add(content,'p','覆盖缺口 · '+gaps.map(([k,v])=>k+' × '+v).join('　'),'notice');
    const box=add(content,'div','','panel');
    item(box,'可信基线 · '+vs.length+' 项','未审核来源不会自动获得信任');
    item(box,'全局指令与配置',d.rows.filter(r=>['instruction','config'].includes(r.kind)).map(r=>r.label+' '+r.trust).join('　')||'未发现');
    const a=add(content,'div','','actions');
    for(const i of [5,6,7])button(a,labels[i],()=>go(i));
    add(content,'h2','优先复核');list(alerts.slice(0,6));return;
  }
  if(page===4){
    add(content,'p','文件中的引用与相同摘要只能提供线索。会话和来源均以摘要标识。');
    const box=add(content,'div','','panel');
    if(!d.links.length)item(box,'暂无关联','未取得可以关联的证据');
    for(const e of d.links){
      const row=item(box,'memory-'+e.parent.slice(0,10)+' → memory-'+e.child.slice(0,10),e.evidence+' / '+(e.cross_session===null?'会话未知':e.cross_session?'跨会话':'同会话'));
      button(row,'查看后继',()=>inspect(d.rows.find(r=>r.id===e.child)));
    }return;
  }
  if(page===8){
    const box=add(content,'div','','panel');
    for(const l of [...d.log].reverse())item(box,l.action+' · '+l.result,time(l.at)+' / '+l.actor+' / '+short(l.id));
    add(content,'h2','文件变化');
    for(const h of [...d.history].reverse())item(content,h.action+' · '+short(h.id),time(h.at)+' / '+short(h.before)+' → '+short(h.after));return;
  }
  if(page===9){
    add(content,'h2','扫描间隔');const a=add(content,'div','','actions');
    for(const seconds of [0,60,300,900])button(a,seconds?seconds/60+' 分钟':'手动',()=>send({op:'interval',seconds}),d.interval===seconds?'primary':'');
    add(content,'p','监控在本机进程退出时结束。覆盖全局指令、配置、记忆文件、技能及插件缓存。不会执行附带脚本。');
    add(content,'p','本地加密保存扫描历史和经审批的文件备份。原生记忆禁止备份正文和恢复。日志不展示文件正文。');return;
  }
  if(page===1)add(content,'p',Object.entries(s.stores).map(([k,v])=>k+' '+v).join(' / ')+' · 配置开关 '+({true:'开启',false:'关闭'}[s.config[0]?.memories]||'未确认'));
  if(page===2)add(content,'p','全局覆盖文件优先。配置中的 MCP 服务声明数为 '+(s.config[0]?.mcp_count??'未知')+'。');
  if(page===3)add(content,'p','静态能力线索需要人工复核。缓存目录存在不代表技能已启用。');
  if(page===6)add(content,'p','先查看文件并核实来源，再次打开详情预览并确认基线。原生记忆保持只读。');
  if(page===7)add(content,'p',d.restore?'查看已有备份的文件，选择历史版本预览差异。仅支持已存在的文件。':'恢复已锁定，仍可查看版本记录。');
  const matches=[null,r=>r.kind==='memory',r=>['config','instruction'].includes(r.kind),r=>r.kind==='skill',null,r=>r.score>=40,r=>r.kind!=='memory',r=>d.versions[r.id]];
  const a=add(content,'div','','actions'),input=add(a,'input');input.placeholder='搜索资产编号、状态、风险';input.value=query;
  function filter(){query=input.value.trim();offset=0;render()}
  input.onkeydown=e=>{if(e.key==='Enter')filter()};button(a,'筛选',filter);
  list(rows.filter(matches[page]).filter(r=>JSON.stringify(r).toLowerCase().includes(query.toLowerCase())));
}
send({op:'overview'});
setInterval(()=>{if(!modal.open&&!busy&&data&&document.activeElement?.tagName!=='INPUT'&&
  (data.interval&&Date.now()/1000-data.last>=data.interval||Date.now()/1000-data.last>3600))send({op:'overview'})},5000);
