'use strict';
const $=id=>document.getElementById(id);
let token=location.hash.slice(1)||sessionStorage.getItem('session')||'';
history.replaceState(null,'','/');
if(token)sessionStorage.setItem('session',token);
const labels=Array.from(document.querySelectorAll('[data-en]'));
labels.forEach(n=>n.dataset.zh=n.textContent);
let en=false,data=null,selected=null,ticket=null,serial=0;
let previewSerial=0;
let connection='pending',lastSync=null,expires=0,loading=false;
const t=(zh,english)=>en?english:zh;
const statusName=x=>en?x:({LIVE:'生效',REVOKED:'撤销隔离',GAP:'缺口隔离',REBUILD:'重建隔离',UNKNOWN:'待验证',INACTIVE:'历史',SOURCE:'来源',SUPPORT:'独立支持'})[x]||x;
function tag(name,text,cls=''){
 const x=document.createElement(name);x.className=cls;x.textContent=text;return x
}
function notice(text,error=false){$('notice').textContent=text;$('notice').className=error?'error':''}
function showHealth(){
 if(!token)return;
 const left=Math.ceil((expires-Date.now())/1000);
 if(expires&&left<=0){lockSession();return}
 $('health').dataset.state=connection;
 const label={pending:t('正在连接','Connecting'),ready:t('服务在线','Connected'),
  frozen:t('作用域已冻结','Scope frozen'),
  offline:t('同步失败，已隐藏旧数据。正在自动重试。','Sync failed. Data hidden until reconnection. Retrying.')};
 if($('connection').textContent!==label[connection])$('connection').textContent=label[connection];
 $('lastSync').textContent=lastSync?t('上次同步 ','Last sync ')+lastSync.toLocaleTimeString(en?'en-GB':'zh-CN'):'';
 $('lifetime').className=left<=120?'soon':'';
 $('lifetime').textContent=expires?t('会话剩余 ','Session remaining ')+Math.floor(left/60)+':'+String(left%60).padStart(2,'0'):'';
}
function invalidatePreview(){
 ticket=null;previewSerial++;
 if($('preview').open)$('preview').close();
 $('diff').textContent='';
}
function lockSession(){
 if(!token)return;
 token='';sessionStorage.removeItem('session');ticket=null;data=null;selected=null;serial++;previewSerial++;
 document.querySelectorAll('dialog').forEach(d=>d.remove());
 document.body.replaceChildren(tag('main',t('会话已失效。请在服务终端按回车重新打开后台。','Session ended. Press Enter in the server terminal to reopen the console.'),'wrap'))
}
async function api(op,params={}){
 if(!token)throw Error('ACCESS');
 const r=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},
  signal:op==='overview'?AbortSignal.timeout(8000):undefined,body:JSON.stringify({op,...params})});
 if(r.status===401||r.status===403){lockSession();throw Error('ACCESS')}
 const v=await r.json();
 if(!r.ok||!token)throw Error(v.error||r.status);return v
}
async function guard(fn){
 try{await fn()}catch(e){if(token)notice(t('操作未完成 · ','Operation failed · ')+e.message,true)}
}
function button(text,fn,cls=''){
 const b=tag('button',text,cls);b.onclick=()=>guard(fn);return b
}
function focusNode(id){
 selected=id;draw();if(innerWidth<801)$('detail').parentNode.scrollIntoView({block:'center'})
}
function draw(){
 if(!data)return;
 const rows=data.rows, byId=new Map(rows.map(n=>[n.id,n]));
 if(!byId.has(selected))selected=(rows.find(n=>n.status==='LIVE')||rows[0])?.id;
 const n=byId.get(selected);
 $('stats').replaceChildren();
 for(const [key,count] of [[t('当前可用','Current'),rows.filter(x=>x.status==='LIVE').length],
 [t('已隔离','Isolated'),rows.filter(x=>['REVOKED','UNKNOWN','GAP','REBUILD'].includes(x.status)).length],
 [t('撤销代际','Revocation epoch'),data.state.epoch],[t('状态修订','State revision'),data.state.rev]]){
  let box=tag('div','');box.append(tag('span',key),tag('strong',count));$('stats').append(box)
 }
 $('records').replaceChildren();
 const q=$('search').value.toLocaleLowerCase();
 for(const x of rows.slice().reverse()){
  if(![x.key,x.origin,x.body].join(' ').toLocaleLowerCase().includes(q))continue;
  let b=button('',()=>focusNode(x.id),selected===x.id?'selected':'');
  b.append(tag('span','#'+x.seq+'  '+x.key),tag('span',x.origin||x.body||'—','meta'),tag('span',statusName(x.status),'tag '+x.status));
  $('records').append(b)
 }
 if(!$('records').childElementCount)$('records').append(tag('p',t('没有匹配的记录','No matching records')));
 $('title').textContent=n?'#'+n.seq+'  '+n.key:t('请选择记录','Select a record');
 const panel=$('detail');panel.replaceChildren();
 if(n){
  panel.append(tag('p',n.kind+' · v'+n.revision+' · '+n.coverage));
  panel.append(tag('div',n.origin||n.body||t('内容不可用','Content withheld'),'value'));
  let line=tag('div','');
  for(const p of n.parents)line.append(button(t('查看输入 #','Input #')+byId.get(p).seq,()=>focusNode(p)));
  panel.append(line);
  if(['LIVE','SOURCE','SUPPORT'].includes(n.status))
   panel.append(button(t('预览撤销','Preview revocation'),()=>preview('revoke',{id:n.id}),'danger'));
  if(!data.state.frozen&&['fact','preference'].includes(n.kind))panel.append(button(t('校验重放','Test replay'),async()=>{
   await api('replay',{id:n.id});notice(t('已核验，为当前版本','Verified as current'));await refresh()
  }))
 }
 $('cases').replaceChildren();
 if(data.state.frozen)$('cases').append(tag('p',t('冻结期间暂停恢复','Recovery unavailable while frozen')));
 else if(!data.incidents.length)$('cases').append(tag('p',t('尚无撤销事件','No revocations')));
 else for(const c of data.incidents)$('cases').append(button(t('预览恢复 · 事件 ','Review incident ')+c.epoch+' / '+byId.get(c.root).key,()=>preview('recover',{id:c.id})));
 $('log').replaceChildren();
 for(const entry of data.audit){
  let r=tag('div','');r.append(tag('span',entry.action+' · '+entry.actor),tag('span',new Date(entry.at*1000).toLocaleTimeString(),'meta'));$('log').append(r)
 }
 graph(rows)
}
function graph(rows){
 const root=$('graph');root.replaceChildren();
 function svg(name,attrs,parent=root){
  const n=document.createElementNS('http://www.w3.org/2000/svg',name);
  for(const k in attrs)n.setAttribute(k,attrs[k]);parent.append(n);return n
 }
 const marker=svg('marker',{id:'tip',refX:8,refY:4,markerWidth:9,markerHeight:8,orient:'auto'},svg('defs',{}));
 svg('path',{d:'M0 0L8 4L0 8Z',fill:'#7396a0'},marker);
 const positions=new Map(),counts=[];
 for(const r of rows){
  const depth=r.parents.reduce((d,id)=>Math.max(d,positions.get(id).depth+1),0);
  counts[depth]=(counts[depth]||0)+1;
  positions.set(r.id,{depth,x:12+depth*182,y:10+(counts[depth]-1)*74})
 }
 root.setAttribute('width',Math.max(200,counts.length*182));root.setAttribute('height',Math.max(1,...counts)*74+14);
 for(const r of rows){
  const {x,y}=positions.get(r.id);
  for(const p of r.parents){
   const a=positions.get(p);
   svg('path',{d:'M'+(a.x+138)+' '+(a.y+25)+' C'+(a.x+166)+' '+(a.y+25)+' '+(x-28)+' '+(y+25)+' '+x+' '+(y+25),stroke:'#7396a0',fill:'none','marker-end':'url(#tip)'})
  }
 }
 for(const r of rows){
  const {x,y}=positions.get(r.id),g=svg('g',{transform:'translate('+x+','+y+')'});
  svg('rect',{width:138,height:50,rx:8,stroke:selected===r.id?'#167767':'#c3d3dc','stroke-width':selected===r.id?2:1,
   fill:['LIVE','SUPPORT'].includes(r.status)?'#e4f5ef':['UNKNOWN','REVOKED','GAP','REBUILD'].includes(r.status)?'#fff0e4':'#f1f5f8'},g);
  svg('text',{x:9,y:20},g).textContent='#'+r.seq+' '+r.key.slice(0,6);
  svg('text',{x:9,y:39},g).textContent=statusName(r.status);g.onclick=()=>focusNode(r.id)
 }
}
async function preview(op,args){
 if(connection==='offline'||connection==='frozen')return;
 const turn=++previewSerial;
 ticket=null;
 let result;
 try{result=await api(op,args)}
 catch(error){if(turn===previewSerial)throw error;return}
 if(turn!==previewSerial||!token)return;
 ticket=result.ticket;
 $('caption').textContent={confirm:t('核对新证据','Check evidence'),revoke:t('撤销影响范围','Revocation impact'),recover:t('恢复候选','Recovery candidates')}[op];
 $('hint').textContent=op==='revoke'?t('将撤销选定根及提交时所有后继，包括预览后新增的依赖。','Includes descendants added before commit.'):
 op==='recover'?t('空候选保持空缺，需独立证据。','Missing candidates stay empty.'):t('确认来源、值和修订。','Check source, value and revision.');
 $('diff').textContent=JSON.stringify(result.display,null,2);
 $('apply').disabled=op==='recover'&&!result.display.some(r=>r.candidate!=null);
 $('preview').showModal()
}
async function refresh(){
 const turn=++serial,started=Date.now();
 loading=true;
 try{
  const {session_seconds,...v}=await api('overview');
  if(turn!==serial||!token)return;
  if(!Number.isInteger(session_seconds)||session_seconds<=0||!v.state||!Array.isArray(v.rows))throw Error('OVERVIEW');
  expires=started+session_seconds*1000;
  if(expires<=Date.now()){lockSession();return}
  connection=v.state.frozen?'frozen':'ready';
  if(v.state.frozen){invalidatePreview();$('entry').close()}
  if(!data||JSON.stringify(data)!==JSON.stringify(v)){data=v;draw()}
  lastSync=new Date();
  $('workspace').hidden=false;
  $('add').disabled=connection!=='ready';
 }catch(error){
  if(turn!==serial||!token)return;
  connection='offline';data=null;
  $('workspace').hidden=true;$('add').disabled=true;
  invalidatePreview();$('entry').close();
  if(error.name!=='TimeoutError'&&error.name!=='TypeError')console.warn('Overview unavailable',error.name);
  for(const id of ['stats','records','graph','detail','cases','log','title'])$(id).replaceChildren();
 }finally{
  if(turn===serial&&token){loading=false;showHealth()}
 }
}
$('apply').onclick=()=>guard(async()=>{
 if(!ticket||!$('preview').open)return;
 const approved=ticket;ticket=null;
 $('apply').disabled=true;$('preview').close();
 const result=await api('commit',{ticket:approved});
 if(result.id)selected=result.id;
 notice(t('提交成功','Committed'));await refresh()
});
$('form').onsubmit=e=>{
 e.preventDefault();const f=new FormData(e.target);const args=Object.fromEntries(f);args.support=f.has('support');
 $('entry').close();guard(()=>preview('confirm',args))
};
$('preview').oncancel=()=>{ticket=null;previewSerial++};
document.querySelectorAll('.cancel').forEach(n=>n.onclick=()=>{
 ticket=null;previewSerial++;n.closest('dialog').close()
});
$('lang').onclick=()=>{en=!en;document.documentElement.lang=en?'en':'zh-CN';labels.forEach(n=>n.textContent=en?n.dataset.en:n.dataset.zh);$('lang').textContent=en?'中文':'English';draw();showHealth()};
$('search').oninput=draw;$('reload').onclick=()=>guard(refresh);
$('add').onclick=()=>{ticket=null;previewSerial++;$('form').reset();$('entry').showModal()};
if(token){
 guard(refresh);
 setInterval(showHealth,1000);
 setInterval(()=>{if(token&&!loading&&!document.hidden)guard(refresh)},4000);
 document.addEventListener('visibilitychange',()=>{showHealth();if(token&&!document.hidden)guard(refresh)})
}else{
 document.body.replaceChildren(tag('main','请从服务终端按回车打开管理后台。 / Press Enter in the server terminal.','wrap'))
}
