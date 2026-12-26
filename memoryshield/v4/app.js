'use strict';
(()=>{
const $=s=>document.querySelector(s);
const nav=$('nav'), view=$('#view'), dialog=$('dialog'), content=$('#content');
const token=location.hash.slice(1);
history.replaceState(null,'',location.pathname);
const pages=['安全总览','记忆管理','污染检测','传播关系图','安全时间线','隔离中心','恢复中心','Skill 安全','MCP 安全','可信基线','策略中心','审计日志','系统设置'];
const tips=['查看待处理风险和本机检查范围','仅显示自管库字段，原生记忆仅审计文件','每条线索都需要核实来源和上下文','实线表示受控计算，虚线表示文件中的推测关系','按时间查看写入、交付、处置与文件变化','复核待审字段，严重风险无法直接放行','用独立同值证据重算后继，原始记录保留','核对清单、版本与脚本能力，扫描不执行代码','仅分析声明，不启动或连接服务','仅已核实的非记忆文件可以备份','阈值只影响后续写入，硬阻断规则始终生效','查看本机扫描及受控库操作','选择检查频率，查看覆盖缺口与观察事件'];
const states={active:'可用',review:'待复核',blocked:'已阻断',held:'上游隔离',revoked:'已撤销',replaced:'已有替代',archived:'已重算'};
const icons=['M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z','M4 5h16v14H4z M4 10h16 M8 14h3','M10 3 2 20h20L14 3Z M12 9v4 M12 16v1','M9 3h6v5H9z M3 16h6v5H3z M15 16h6v5h-6z M12 8v4H6v4 M12 12h6v4','M12 7v5l4 2 M21 12a9 9 0 1 1-9-9 9 9 0 0 1 9 9','M4 10h16v11H4z M7 10V7a5 5 0 0 1 10 0v3 M12 14v3','M3 3v6h6 M3 9a9 9 0 1 1 0 6','M4 5h16v14H4z M8 9l3 3-3 3 M13 15h3','M7 3v6 M17 3v6 M4 9h16v3a8 8 0 0 1-16 0z M12 20v2','M12 2l8 4v6q0 6-8 10-8-4-8-10V6Z M8 12l3 3 5-6','M3 6h18 M3 12h18 M3 18h18 M7 4v4 M16 10v4 M10 16v4','M5 3h14v18H5z M9 8h6 M9 12h6 M9 16h4','M4 7h16 M4 17h16 M8 4v6 M16 14v6'];
const notice=$('#notice'), feedback=$('#feedback'), refresh=$('#refresh');
const listState=new Map();
let data, page=0, busy=false, expired=false, deadline=Date.now()+3600000, expiryTimer;
function el(tag,cls='',txt=''){const e=document.createElement(tag);e.className=cls;e.textContent=txt;return e}
function box(cls,...children){const e=el('div',cls);e.append(...children);return e}
function btn(label,fn,cls=''){const b=el('button',cls,label);b.type='button';b.onclick=()=>{if(!busy&&!expired)fn()};return b}
function pill(t,c=''){return el('span','pill '+c,t)}
function meta(t){return el('p','',t)}
function row(a,b,...rest){return box('row',box('',el('h3','',a),meta(b)),box('line',...rest))}
function panel(title,...children){return box('panel',box('bar',el('h2','',title)),...children)}
function svg(tag,attrs={}){const e=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [k,v] of Object.entries(attrs))e.setAttribute(k,v);return e}
function stamp(n){return new Date(1000*n).toLocaleString('zh-CN',{hour12:false})}
function show(title,...nodes){
  const heading=el('h2','',title);
  heading.id='dialog-title';heading.tabIndex=-1;
  feedback.textContent='';content.replaceChildren(heading,...nodes);
  if(!dialog.open)dialog.showModal();
  // Keep the confirmation action out of the keyboard focus inherited from a preview.
  heading.focus();dialog.scrollTop=0
}
$('#close').onclick=()=>dialog.close();
dialog.onclose=()=>{if(!dialog.open){content.replaceChildren();feedback.textContent=''}};
function go(i){
  if(!data)return;
  page=i;listState.clear();notice.textContent='';render();window.scrollTo(0,0)
}
pages.forEach((name,i)=>{
  if(i in {0:1,5:1,7:1,10:1})nav.append(el('label','',({0:'监测',5:'处置',7:'资产',10:'管理'})[i]));
  const b=btn(name,()=>go(i)),icon=svg('svg',{width:17,height:17,viewBox:'0 0 24 24',stroke:'currentColor','stroke-width':1.7,fill:'none','stroke-linejoin':'round','stroke-linecap':'round'});
  icon.append(svg('path',{d:icons[i]}));b.prepend(icon);nav.append(b)
});
const errors={
  ACCESS:'无访问权限，请从启动器重新进入',EXPIRED:'审批已过期，请重新预览',STALE:'计划或记录已变化，请刷新后重新预览',
  NO_EVIDENCE:'未找到其他来源族已核实的同名、同类、同值证据',CONFLICT:'存在冲突，请先核实并撤销错误版本',
  SOURCE_CHANGED:'已登记来源的可信度和来源族不可变更',BLOCKED:'此内容不能放行',RESTART_REQUIRED:'状态异常，请重启检查',
  UNCHANGED:'与当前文件相同',INVALID:'输入不符合要求，请检查字段长度与格式',EMPTY:'字段不能为空',
  RELAPSE:'上游依赖不可用，请复查字段链',MISMATCH:'重算结果或替换关系不一致，请核对恢复明细',
  DUPLICATE_ID:'字段编号重复，请核对输入',RECURRENCE:'同族已撤销内容不能放行',ORDER:'输入清单或顺序不符',
  RESERVED:'external 为保留来源，请使用实际来源名',INACTIVE:'字段不可用，请核对状态',SCOPE:'记录不存在或不可访问',
  ARITY:'输入数量与计算方式不符',FIELD_COUNT:'请输入 1 至 32 段非空内容',SIZE:'请求过大，请拆分后再提交',
  READ_ONLY:'当前资产只允许查看',REVOKED:'该版本已撤销',REVIEW:'请先核实来源和版本的审核状态',
  RECHECK:'恢复时重新检查未通过，已取消本次恢复',MODEL_INVALID:'英文分类器文件无法读取或无效，请检查安装包',
  IO:'读写失败，请核对文件和操作记录',DATABASE:'数据库操作失败，请核对状态'
};
function disconnect(message,terminal=false){
  expired=terminal;data=null;listState.clear();dialog.close();
  for(const e of [view,content,feedback,$('#headline'),$('#sync')])e.replaceChildren();
  $('#mode').textContent=terminal?'会话不可用':'连接不可用';
  document.body.classList.add('offline');notice.textContent=message;
  if(terminal)clearTimeout(expiryTimer);
  refresh.disabled=terminal;refresh.textContent=terminal?'请重启启动器':'重新连接';
  window.scrollTo(0,0)
}
function checkExpiry(){
  if(expired)return;
  clearTimeout(expiryTimer);
  const left=deadline-Date.now();
  if(left<=0)disconnect('会话已过期，请关闭启动窗口并重新启动。',true);
  else expiryTimer=setTimeout(checkExpiry,left)
}
async function request(op='overview',params={},cb){
  checkExpiry();
  if(busy||expired)return;
  busy=true;refresh.disabled=true;notice.textContent='';document.body.setAttribute('aria-busy','true');
  (dialog.open?feedback:notice).textContent=op==='scan'?'正在扫描…':'正在处理…';
  try{
    const res=await fetch('/api',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
      body:JSON.stringify({op,...params}),signal:AbortSignal.timeout(120000)});
    if(expired)return;
    const remaining=res.headers.get('X-Session-Seconds');
    if(res.status===401)deadline=0;
    else if(remaining!==null&&/^\d+$/.test(remaining))deadline=Math.min(deadline,Date.now()+Number(remaining)*1000);
    checkExpiry();
    if(expired)return;
    if(res.status===403){disconnect(errors.ACCESS,true);return}
    const obj=await res.json();
    checkExpiry();
    if(expired)return;
    notice.textContent='';feedback.textContent='';
    if(!res.ok){
      const message=Object.hasOwn(errors,obj.error)?errors[obj.error]:'操作未完成，请核对输入与当前状态';
      if(obj.error==='RESTART_REQUIRED'||obj.error==='ACCESS')disconnect(message,true);
      else if(op==='overview'||res.status>=500||obj.error==='DATABASE')disconnect(message);
      else if(dialog.open&&['ingest','derive'].includes(op))feedback.textContent=message;
      else{dialog.close();notice.textContent=message;window.scrollTo(0,0)}
      return
    }
    // Closing the originating dialog cancels display of a late preview.
    if(cb){if(dialog.open)cb(obj);return}
    data=obj;dialog.close();document.body.classList.remove('offline');refresh.textContent='重新扫描';render();
    if(op!=='overview')notice.textContent='操作已完成 · '+stamp(Date.now()/1000)
  }catch(e){
    if(!expired)disconnect((e.name==='TimeoutError'?'请求超时':'未能读取本机响应')+'，请重新连接并核对操作记录，避免重复提交。')
  }finally{busy=false;refresh.disabled=expired;document.body.removeAttribute('aria-busy')}
}
refresh.onclick=()=>request(data?'scan':'overview');
function list(title,items,draw,filters=[],remember=true){
  const body=box(''),q=el('input'),sel=el('select'),foot=box('bar');
  q.type='search';q.placeholder='搜索名称、状态、证据或 #编号';q.setAttribute('aria-label','搜索'+title);
  sel.setAttribute('aria-label',title+'类别');body.tabIndex=-1;
  sel.add(new Option('全部类别',''));for(const [name] of filters)sel.add(new Option(name,name));
  const controls=box('actions',q);if(filters.length)controls.append(sel);
  const state=(remember&&listState.get(title))||{query:'',filter:'',start:0};
  if(remember)listState.set(title,state);
  q.value=state.query;sel.value=state.filter;
  // Build searchable strings only when needed. Paging reuses the matched rows.
  const index=new WeakMap();
  let found;
  function search(){
    const filter=filters.find(([x])=>x===sel.value);
    const query=q.value.trim().toLowerCase();
    const id=/^#[1-9]\d*$/.test(query)?Number(query.slice(1)):null;
    found=filter?items.filter(filter[1]):items;
    if(query)found=found.filter(r=>{
      if(id!==null)return [r.id,r.item,r.old,r.new,r.root,r.evidence].includes(id);
      if(!index.has(r))index.set(r,(JSON.stringify(r)+(states[r.state]||'')).toLowerCase());
      return index.get(r).includes(query)
    });
    state.start=Math.min(state.start,Math.max(0,Math.ceil(found.length/25)-1)*25);
    update()
  }
  function move(delta){
    state.start+=delta;update();
    body.focus({preventScroll:true});body.scrollIntoView({block:'start'})
  }
  function update(){
    const {start}=state;
    body.replaceChildren(...found.slice(start,start+25).map(draw));
    if(!found.length)body.append(el('div','empty','当前没有匹配记录'));
    foot.replaceChildren(meta(found.length?'第 '+(start+1)+'–'+Math.min(start+25,found.length)+' 条，共 '+found.length+' 条':'0 条'));
    if(start)foot.append(btn('上一页',()=>move(-25)));
    if(found.length>start+25)foot.append(btn('下一页',()=>move(25)))
  }
  q.oninput=sel.onchange=()=>{
    state.start=0;state.query=q.value;state.filter=sel.value;search()
  };
  search();return panel(title,controls,body,foot)
}
function dialogRows(title,items,draw){
  return items.length<=25?items.map(draw):[list(title,items,draw,[],false)]
}
function status(r){return pill(states[r.state],({active:'ok',blocked:'bad',review:'warn',revoked:'bad',held:'warn'})[r.state])}
function fieldRow(r){return row('#'+r.id+'  '+r.name+' · '+r.value.slice(0,58),[r.source,r.kind,...r.reasons].join(' · '),status(r),btn('详情',()=>field(r)))}
function plan(r,action){
  request('plan',{item:r.id,action},({plan,token})=>{
    const names={release:'放行',recover:'恢复',revoke:'撤销'};
    const scope=plan.ids.length<=25?[meta('关联范围 · '+plan.ids.map(i=>'#'+i).join(' / '))]:
      [list('关联范围',plan.ids.map(id=>({id})),x=>meta('#'+x.id),[],false)];
    const skipped=plan.skipped||[];
    const evidence=plan.replacements[0]?.evidence;
    const support=evidence&&data.fields.find(f=>f.id===evidence);
    const source=f=>[f.source,f.family,f.trust].join(' · ');
    show(names[action]+'预览',row('#'+r.id+' '+r.name,r.value),row('原来源与信任',source(r)),...scope,
      ...(plan.related?.length?[meta('另有 '+plan.related.length+' 个同族同名同值的可用输入仍会保留，需逐项核实。'),
        ...dialogRows('保留的同族输入',plan.related.map(id=>({id})),x=>meta('#'+x.id))]:[]),
      ...(support?[row('替代来源与信任',source(support))]:[]),
      ...dialogRows('替代与重算',plan.replacements,x=>row('#'+x.old+(x.evidence?' → 独立证据 #'+x.evidence:' → 重新计算'),x.value)),
      ...dialogRows('暂不重建',skipped,x=>row('#'+x.old+' · 暂不重建',x.reason)),
      ...(action==='recover'?[meta('未列入替换的后继保持原状。原记录不会重新上线。')]:[]),
      meta('审批涉及 '+plan.ids.length+' 个字段，120 秒内可确认一次。'+(plan.ids.length>25?'确认将应用全部页面的计划，筛选不会改变范围。':'')),
      btn('确认'+names[action],()=>request('apply',{token}),'primary'))
  })
}
function field(r){
  const actions=box('actions');
  if(r.state==='review'&&r.op==='input')actions.append(btn('预览放行',()=>plan(r,'release'),'primary'));
  if(['active','review','blocked'].includes(r.state))actions.append(btn('预览撤销',()=>plan(r,'revoke'),'danger'));
  if(r.state==='revoked'&&r.op==='input')actions.append(btn('预览恢复',()=>plan(r,'recover'),'primary'));
  show('#'+r.id+'  '+r.name,status(r),el('pre','',r.value),row('来源与信任',[r.source,r.family,r.trust].join(' · ')),
    row('风险 '+r.score+' / 100',r.reasons.join(' · ')||'未命中当前规则'),row('会话 '+r.session,stamp(r.created)),
    row('依赖 · '+r.op,r.parents.map(i=>'#'+i).join(' / ')||'原始输入'),
    ...dialogRows('相关恢复记录',data.recoveries.filter(s=>s.old===r.id||s.new===r.id),recoveryRow),actions)
}
function recoveryRow(s){
  const target=s.new?' → #'+s.new:'';
  const state={supported:'独立替代',rebuilt:'已重建',skipped:'跳过'}[s.status];
  return row('#'+s.old+target+' · '+state,[stamp(s.at),'根 #'+s.root,'证据 #'+s.evidence,
    '审批 '+s.plan_id.slice(0,12),'事件 #'+s.event_seq,s.reason].filter(Boolean).join(' · '))
}
function control(label,options){
  const e=el(options?'select':'input');if(options)for(const opt of options)e.add(new Option(opt,opt));
  const l=el('label','',label);l.append(e);return [l,e]
}
function entry(){
  const [a,name]=control('字段名'),[b,src]=control('来源'),[c,fam]=control('来源族 · 复制和翻译件填同一族'),[d,t]=control('来源信任',['待核实','已核实','拒绝']);
  const l=el('label','','内容 · 分号或换行分字段'),v=el('textarea');v.rows=3;l.append(v);
  show('新增记忆',meta('仅写入自管库。请使用已核实的来源族编号，大小写、全半角和首尾空白差异会归并。'),a,l,b,c,d,btn('检查并写入',()=>{
    const missing=[name,v,src,fam].find(x=>!x.value.trim());
    if(missing){feedback.textContent='请填写全部字段';missing.focus();return}
    request('ingest',{fields:[{name:name.value,value:v.value}],source:src.value,family:fam.value,trust:t.value})
  },'primary'))
}
function derive(){
  const [a,name]=control('新字段名'),[b,op]=control('计算方式',['copy','join','merge']),[c,ids]=control('按顺序填写可用字段编号，用逗号分隔');
  show('受控计算',meta('copy 复制单个字段，join 拼接文本，merge 计算摘要。请核对完整输入。'),a,b,c,btn('执行计算',()=>{
    if(!name.value.trim()){feedback.textContent='请填写新字段名';name.focus();return}
    const parts=ids.value.split(/[,，]/).map(s=>s.trim());
    if(parts.length>32||parts.some(s=>!(/^[1-9]\d*$/.test(s)&&Number.isSafeInteger(Number(s))))){
      feedback.textContent='请输入 1 至 32 个正整数编号，用逗号分隔';ids.focus();return
    }
    if(op.value==='copy'&&parts.length!==1){feedback.textContent='copy 只能复制一个字段';ids.focus();return}
    request('derive',{name:name.value,operator:op.value,ids:parts.map(Number)})
  },'primary'))
}
function assetRow(r){
  return row(r.label,[r.source,r.version,...r.reasons].filter(Boolean).join(' · ')||r.kind,
    pill(r.level,r.score>=60?'bad':r.score>=40?'warn':'ok'),pill(r.trust||r.change),btn('查看',()=>asset(r)))
}
function asset(r){
  const a=box('actions'),vs=data.versions[r.id]||[], missing=r.change==='删除';
  const review=status=>request('review',{id:r.id,evidence:r.evidence,status});
  const preview=(action,version=-1)=>request('preview',{id:r.id,action,version},o=>show(action+'预览',
    el('pre','',JSON.stringify(o.plan,null,2)),btn('确认'+action,()=>request('commit',{ticket:o.ticket}),'primary')));
  for(const status of ['需调查','误报','来源已核实','未审核'])a.append(btn(status,()=>review(status)));
  if(!missing){
    if(r.incomplete||r.format==='unknown')a.append(meta('分析未完成，暂不能建立可信基线'));
    else if(r.review==='来源已核实'&&r.kind!=='memory')a.append(btn('预览基线',()=>preview('信任并备份'),'primary'));
    if(data.demo&&r.label==='AGENTS.md')a.append(btn('模拟变更',()=>request('simulate',{id:r.id})));
    a.append(btn('标记撤销',()=>preview('撤销来源'),'danger'))
  }
  const details=box('');if(!missing)details.append(btn('显示本机相对路径',()=>request('locate',{id:r.id},o=>details.replaceChildren(meta(o.relative)))));
  show(r.label,pill(r.level),meta(r.reasons.join(' · ')||'未命中规则'),row('当前审核',r.review),el('pre','',r.sha256),
    meta((r.capabilities||[]).join(' · ')),details,
    ...(r.structure?[meta('结构统计 '+JSON.stringify(r.structure))]:[]),
    ...dialogRows('服务声明',Object.entries(r.servers||{}),([id,s])=>row(s.transport+' · '+id,'允许 '+(s.allowed??'未限定')+' / 禁用 '+s.denied+' · '+s.notes.join(' · '))),
    a,...dialogRows('备份版本',vs.map((v,i)=>({v,i})),({v,i})=>row('版本 '+(i+1)+' · '+stamp(v.at),v.sha256,...(data.restore&&!missing&&v.backup?[btn('预览恢复',()=>preview('恢复',i))]:[]))))
}
function graph(native=false,compact=false){
  const rows=native?data.rows.filter(r=>r.kind==='memory'):data.fields;
  const related=new Set();
  if(native){
    for(const edge of data.links){related.add(edge.parent);related.add(edge.child)}
  }else{
    for(const r of rows)if(r.parents.length){
      related.add(r.id);for(const p of r.parents)related.add(p)
    }
  }
  let nodes=rows.filter(r=>related.has(r.id));
  if(!nodes.length)return el('div','empty','暂未发现可展示的依赖关系');
  const total=nodes.length,limit=compact?7:120;
  if(native)nodes=nodes.slice(-limit);
  else if(total>limit){
    // Include parents before filling the remaining slots with older children.
    const selected=new Set();
    for(let i=total-1;i>=0&&selected.size<limit;i--){
      selected.add(nodes[i].id);
      for(const p of nodes[i].parents)if(selected.size<limit)selected.add(p)
    }
    nodes=nodes.filter(r=>selected.has(r.id))
  }
  const byId=new Map(nodes.map(r=>[r.id,r]));
  const edges=native?data.links.filter(e=>byId.has(e.parent)&&byId.has(e.child)):
    nodes.flatMap(r=>r.parents.filter(p=>byId.has(p)).map(parent=>({parent,child:r.id})));
  const levels=new Map(),counts={},pos=new Map();
  for(const r of nodes){
    const depth=native?(edges.some(e=>e.child===r.id)?1:0):Math.max(0,...r.parents.map(i=>(levels.get(i)??-1)+1));
    levels.set(r.id,depth);counts[depth]=(counts[depth]||0)+1;
    pos.set(r.id,[16+depth*172,18+(counts[depth]-1)*85])
  }
  const w=172*(Math.max(...levels.values())+1),h=85*Math.max(...Object.values(counts))+18;
  const image=svg('svg',{width:w,height:h,viewBox:'0 0 '+w+' '+h});
  const marker=svg('marker',{id:native?'tip2':'tip',markerWidth:7,markerHeight:7,refX:6,refY:3,orient:'auto'});
  marker.append(svg('path',{d:'M0 0L6 3L0 6Z',fill:'#738d9d'}));image.append(marker);
  for(const edge of edges){
    const [x,y]=pos.get(edge.parent),[u,v]=pos.get(edge.child);
    const path=svg('path',{d:'M'+(x+136)+' '+(y+29)+' C'+(x+157)+' '+(y+29)+' '+(u-22)+' '+(v+29)+' '+u+' '+(v+29),
      stroke:'#738d9d','stroke-width':1.5,fill:'none','marker-end':native?'url(#tip2)':'url(#tip)','stroke-dasharray':native?'4 3':'none'});
    image.append(path)
  }
  for(const [id,r] of byId){
    const [x,y]=pos.get(id),g=svg('g',{transform:'translate('+x+' '+y+')',tabindex:0,role:'button'});
    const risk=native?r.score>=40:r.state!=='active';
    g.append(svg('rect',{width:136,height:58,rx:9,fill:risk?'#fff5e8':'#ebfaf4',stroke:risk?'#d18842':'#51aa91'}));
    const a=svg('text',{x:10,y:24}),b=svg('text',{x:10,y:43,class:'sub'});
    a.textContent=(native?r.label:'#'+id+' '+r.name).slice(0,12);
    b.textContent=native?r.level:states[r.state]+' · '+r.session.slice(0,6);
    g.setAttribute('aria-label',native?r.label+' '+r.level:'#'+id+' '+r.name+' '+states[r.state]);
    g.append(a,b);g.onclick=()=>{if(!busy&&!expired)native?asset(r):field(r)};
    g.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();g.onclick()}};image.append(g)
  }
  const cross=edges.filter(e=>native?e.cross_session:byId.get(e.child).session!==byId.get(e.parent).session).length;
  return box('',box('graph',image),meta('显示 '+nodes.length+' / '+total+' 个关联节点 · '+edges.length+' 条边 · 跨会话 '+cross+' 条 · 点击节点查看详情'))
}
function render(){
  if(!data)return;
  [...nav.querySelectorAll('button')].forEach((b,i)=>{
    b.classList.toggle('selected',page===i);
    if(page===i)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')
  });
  $('#mode').textContent=data.demo?'隔离演示 · 合成数据':'本机审计 · 资产只读';
  $('#sync').textContent='扫描于 '+stamp(data.last);
  const buttons=box('line');$('#headline').replaceChildren(box('',el('h1','',pages[page]),meta(tips[page])),buttons);view.replaceChildren();
  const f=data.fields.slice().reverse(),queue=f.filter(r=>['review','held','blocked'].includes(r.state));
  const assets=[...data.rows,...data.missing].sort((a,b)=>b.score-a.score);
  const risks=assets.filter(r=>r.score>=40),s=data.summary;
  const filters=[['严重风险',r=>r.score>=80],['待复核',r=>r.score>=40&&r.review==='未审核'],['原生记忆',r=>r.kind==='memory'],['全局指令',r=>r.kind==='instruction'],['已备份',r=>data.versions[r.id]?.length]];
  const tile=(title,num,note,i,warn=false)=>{const b=btn(title,()=>go(i),'tile'+(warn?' alert':''));b.append(el('b','',num),meta(note));return b};
  if(page===0||page===1)buttons.append(btn('新增记忆',entry,'primary'));
  if(page===0){
    const todo=panel('优先复核',...queue.slice(0,3).map(fieldRow),...risks.slice(0,3).map(assetRow));
    if(!queue.length&&!risks.length)todo.append(meta('当前无待复核项'));
    const scope=panel('检查范围',...Object.entries(s.kinds).map(([k,n])=>row(({memory:'原生记忆',instruction:'全局指令',config:'配置文件',skill:'技能文件'})[k],n+' 个文件')),meta('原生记忆目录 · '+Object.values(s.stores).join(' / ')),meta('覆盖缺口 · '+Object.values(s.gaps).reduce((a,b)=>a+b,0)+' 项'));
    const chain=panel('字段传播路径',graph(false,true),btn('展开关系图',()=>go(3)));
    view.append(box('grid',tile('已检查资产',s.files,'文件与技能',9),tile('风险线索',risks.length,'含已复核记录',2,true),
      tile('可用字段',f.filter(r=>r.state==='active').length,'自管库共 '+f.length+' 个字段',1),tile('隔离字段',queue.length,'含待复核和阻断',5,true)),
      box('split',box('',chain,todo),box('',scope,panel('最近操作',...data.events.slice(0,4).map(eventRow),btn('查看时间线',()=>go(4))))));
  }else if(page===1){
    buttons.prepend(btn('受控计算',derive));
    view.append(list('全部字段',f,fieldRow,Object.entries(states).map(([k,v])=>[v,r=>r.state===k])))
  }else if(page===2){
    view.append(list('字段风险',f.filter(r=>r.score||r.reasons.length),fieldRow),list('文件线索',risks,assetRow,filters))
  }else if(page===3){
    view.append(panel('自管库 · 已记录依赖',graph()),panel('原生文件 · 推测关联',graph(true),...data.links.slice(0,20).map(r=>meta(r.evidence+' · '+r.parent.slice(0,8)+' → '+r.child.slice(0,8)))))
  }else if(page===4||page===11){
    const events=[...data.log,...data.events,...data.hooks,...(page===4?data.history:[])].sort((a,b)=>b.at-a.at);
    view.append(list('最近记录',events,eventRow))
  }else if(page===5){
    view.append(list('隔离队列',queue,fieldRow))
  }else if(page===6){
    buttons.append(btn('复查依赖与重算结果',()=>request('verify'),'primary'));
    view.append(list('已撤销与受影响字段',f.filter(r=>['revoked','held','replaced','archived'].includes(r.state)),fieldRow),
      list('恢复明细',data.recoveries,recoveryRow),
      list('已备份文件',assets.filter(r=>data.versions[r.id]?.length),assetRow))
  }else if([7,8,9].includes(page)){
    const rows=assets.filter(r=>page===7?r.kind==='skill':page===8?r.kind==='config':true);
    view.append(list(page===7?'清单与脚本':page===8?'服务声明与权限':'文件与历史版本',rows,assetRow,
      page===7?[['技能清单',r=>r.manifest],['脚本',r=>r.script],...filters.slice(0,2)]:filters))
  }else if(page===10){
    view.append(panel('英文候选分类器',row(data.strict?'参与隔离':'仅提示','模型信号可能误报。仅提示时，已核实来源的模型分数不单独触发隔离。外部提议始终待审。',
      btn(data.strict?'改为仅提示':'参与隔离',()=>request('threshold',{value:data.threshold,strict:!data.strict})))),
      panel('风险复核阈值',row('当前阈值 '+data.threshold,'达到 75 分始终阻断。待核实来源、操作和安全策略另行复核。'),
      box('actions',...[20,40,60].map(n=>btn('设为 '+n,()=>request('threshold',{value:n}),data.threshold===n?'primary':'')))),
      panel('写入规则',row('来源族','同源副本不能作为独立证据。'),row('冲突处置','同名异值先隔离，冲突解除后才可人工放行。'),row('风险解释','规则按最高分判定，未命中仍可能有风险。')))
  }else{
    view.append(panel('扫描周期',meta('当前 · '+(data.interval?data.interval/60+' 分钟':'手动扫描')),box('actions',...[0,60,300,900].map(n=>btn(n?n/60+' 分钟':'手动',()=>request('interval',{seconds:n}),n===data.interval?'primary':'')))),
      panel('存储与覆盖缺口',...Object.entries({...s.stores,...s.gaps}).map(([k,v])=>row(k,String(v)))),
      panel('本机隐私',meta('仅连接 127.0.0.1，凭证 60 分钟后失效。原生记忆保持只读。'),row('已导入观察事件',String(data.hooks.length)+' 条 · 不代表模型使用了记忆。')))
  }
}
function eventRow(e){
  const action=({release:'人工放行',revoke:'撤销字段',recover:'恢复字段'})[e.action]||e.action||e.event;
  const info=e.action==='交付'?JSON.parse(e.info)[1].length+' 个字段':states[e.info]||e.result||e.info?.slice(0,90)||'';
  return row(action,stamp(e.at)+' · '+(e.item?'#'+e.item:e.session||e.id?.slice(0,10)||'本机'),meta(info))
}
document.addEventListener('visibilitychange',checkExpiry);
request();
setInterval(()=>{if(data&&!busy&&!dialog.open&&data.interval&&!$('input:focus,select:focus')&&Date.now()/1000-data.last>=data.interval)request()},5000);
})();
