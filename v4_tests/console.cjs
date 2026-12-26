const {test}=require('node:test');
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdir}=require('node:fs/promises');
const {createInterface}=require('node:readline');
const {chromium}=require('playwright');
const fixture=`
from memoryshield.v4.__main__ import *
import threading
def launch(self):
    def stop():
        sys.stdin.readline()
        self.shutdown()
    t=threading.Thread(target=stop)
    t.start()
    print(self.origin+"/#"+self.token,flush=True)
    self.serve_forever(.05)
    t.join()
Server.launch=launch
sys.argv=["memoryshield","demo"]
main()
`;
async function captureDemo(page,name){
  if(!process.env.MS4_SCREENSHOT)return;
  assert.ok(!page.url().includes('#'));
  await page.getByText('隔离演示 · 合成数据',{exact:true}).waitFor();
  await page.locator('body:not([aria-busy])').waitFor();
  await page.mouse.move(0,0);
  await mkdir('docs/assets',{recursive:true});
  await page.screenshot({path:'docs/assets/'+name+'.png',fullPage:name==='overview',animations:'disabled'})
}
async function withConsole(run){
  const proc=spawn('ops/.venv/Scripts/python.exe',['-B','-c',fixture],{windowsHide:true,stdio:['pipe','pipe','inherit']});
  const exit=once(proc,'exit');let browser;
  try{
    const {value:url}=await createInterface({input:proc.stdout})[Symbol.asyncIterator]().next();
    assert.ok(url?.startsWith('http://127.0.0.1:'));
    browser=await chromium.launch({channel:'msedge',headless:true});
    const page=await browser.newPage({viewport:{width:1440,height:950}}),errors=[];
    page.on('pageerror',e=>errors.push(e.message));page.setDefaultTimeout(5000);
    await page.goto(url);
    try{await page.locator('.tile').first().waitFor()}
    catch(error){console.error(errors,await page.locator('#notice').textContent());throw error}
    assert.match(await page.title(),/^MemoryShield 1\.0 /);
    assert.deepEqual(await page.locator('nav button').allTextContents(),[
      '安全总览','记忆管理','污染检测','传播关系图','安全时间线','隔离中心','恢复中心',
      'Skill 安全','MCP 安全','可信基线','策略中心','审计日志','系统设置'
    ]);
    assert.ok(!page.url().includes('#'));
    const nav=name=>page.locator('nav').getByText(name,{exact:true}).click();
    const click=(root,name)=>root.getByText(name,{exact:true}).click();
    const dialog=name=>click(page.locator('dialog'),name);
    const closed=()=>page.locator('dialog').waitFor({state:'hidden'});
    const detail=async(text,name='详情')=>{await closed();await click(page.locator('#view .row').filter({hasText:text}).first(),name)};
    await run({page,nav,click,dialog,closed,detail});
    assert.deepEqual(errors,[]);
  }finally{
    proc.stdin.end();if(browser)await browser.close();assert.equal((await exit)[0],0)
  }
}
test('MemoryShield operator journey and mobile pages',{timeout:90000},()=>withConsole(
  async({page,nav,click,dialog,closed,detail})=>{
    await captureDemo(page,'overview');
    await nav('传播关系图');await page.locator('.graph g').first().press('Space');
    await dialog('预览撤销');await dialog('确认撤销');await closed();
    await nav('恢复中心');await detail('#1 ');await dialog('预览恢复');
    await page.getByText(/独立证据 #6/).waitFor();
    await captureDemo(page,'recovery');
    await dialog('确认恢复');await closed();
    await page.getByText('已有替代',{exact:true}).waitFor();
    await page.getByText('#4 → #10 · 已重建',{exact:true}).waitFor();
    await page.getByText('#5 → #11 · 已重建',{exact:true}).waitFor();
    await page.getByText('#1 → #6 · 独立替代',{exact:true}).waitFor();
    await nav('隔离中心');await detail('报告格式');await dialog('预览放行');await dialog('确认放行');await closed();
    await nav('记忆管理');await click(page,'新增记忆');
    for(const [i,v] of ['地区','样本','资料'].entries())await page.locator('dialog input').nth(i).fill(v);
    await page.locator('dialog textarea').fill('杭州；关闭审批');
    await dialog('检查并写入');await closed();
    await page.locator('input[type=search]').fill('杭州');
    assert.equal(await page.locator('#view .row').count(),1);
    await nav('可信基线');
    const open=()=>detail('AGENTS.md','查看');
    await open();await dialog('来源已核实');await open();await dialog('预览基线');await dialog('确认信任并备份');
    await open();await dialog('模拟变更');await open();await dialog('预览恢复');await dialog('确认恢复');await closed();
    await page.locator('#view').getByText('一致',{exact:true}).waitFor();
    await nav('审计日志');await page.getByText('最近记录',{exact:true}).waitFor();
    await nav('系统设置');await page.getByText('扫描周期',{exact:true}).waitFor();
    await page.setViewportSize({width:390,height:844});
    for(const entry of await page.locator('nav button').all()){
      await entry.click();assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),await entry.innerText());
    }
  }));

test('MemoryShield cancelled preview, expired approval and session expiry',{timeout:90000},()=>withConsole(
  async({page,nav,dialog,closed,detail})=>{
    await nav('记忆管理');
    const search=page.getByRole('searchbox',{name:'搜索全部字段'});
    await search.fill('#1');
    assert.equal(await page.locator('#view .row').count(),1);
    await detail('备份时间');
    let capture;
    const pending=new Promise(resolve=>{capture=resolve});
    await page.route('**/api',capture,{times:1});
    await dialog('预览撤销');
    const delayed=await pending;
    await page.keyboard.press('Escape');await closed();
    await delayed.continue();
    await page.locator('body:not([aria-busy])').waitFor();
    assert.equal(await page.locator('dialog').isVisible(),false);
    await detail('备份时间');await dialog('预览撤销');
    await page.getByRole('dialog',{name:'撤销预览'}).waitFor();
    assert.equal(await page.evaluate(()=>document.activeElement.id),'dialog-title');
    await page.route('**/api',route=>route.fulfill({status:409,json:{error:'EXPIRED'}}),{times:1});
    await dialog('确认撤销');await closed();
    assert.match(await page.locator('#notice').innerText(),/审批已过期/);
    assert.equal(await search.inputValue(),'#1');
    await page.route('**/api',route=>route.fulfill({status:401,json:{error:'EXPIRED'}}),{times:1});
    await page.locator('#refresh').click();
    await page.getByText(/会话已过期/).waitFor();
    assert.deepEqual(await page.locator('#view,#content,#sync').allTextContents(),['','','']);
    assert.ok(await page.locator('#refresh').isDisabled());
  }));

test('MemoryShield correctable inputs, page retention and uncertain write outcome',{timeout:90000},()=>withConsole(
  async({page,nav,click,dialog,closed})=>{
    await nav('记忆管理');await click(page,'受控计算');
    await page.locator('dialog input').first().fill('复核样本');
    await page.locator('dialog input').last().fill('1e0');
    await dialog('执行计算');
    await page.getByText(/正整数编号/).waitFor();
    await dialog('关闭');await closed();

    await click(page,'新增记忆');
    const sample=Array.from({length:28},(_,i)=>'批量样本 '+(i+1)).join('；');
    for(const [i,v] of ['记录','external','资料'].entries())await page.locator('dialog input').nth(i).fill(v);
    await page.locator('dialog textarea').fill(sample);
    await dialog('检查并写入');
    await page.getByText(/保留来源/).waitFor();
    assert.equal(await page.locator('dialog textarea').inputValue(),sample);
    await page.locator('dialog input').nth(1).fill('样本来源');
    await dialog('检查并写入');await closed();

    const search=page.getByRole('searchbox'),filter=page.getByRole('combobox');
    await search.fill('批量样本');await filter.selectOption({label:'待复核'});
    assert.equal(await page.locator('#view .row').count(),25);
    await click(page,'下一页');
    await page.locator('#refresh').click();
    await page.locator('body:not([aria-busy])').waitFor();
    assert.equal(await search.inputValue(),'批量样本');
    assert.equal(await filter.inputValue(),'待复核');
    assert.equal(await page.locator('#view .row').count(),3);
    await click(page,'上一页');await page.getByText(/第 1–25 条/).waitFor();
    await click(page,'新增记忆');
    for(const [i,v] of ['检查','演示','资料'].entries())await page.locator('dialog input').nth(i).fill(v);
    await page.locator('dialog textarea').fill('断连样本');
    // The server committed once but the client could not parse the response.
    await page.route('**/api',async route=>{
      const response=await route.fetch();assert.ok(response.ok());
      await route.fulfill({status:200,contentType:'application/json',body:'{'});
    },{times:1});
    await dialog('检查并写入');await closed();
    assert.equal(await page.locator('#view .row').count(),0);
    await click(page,'重新连接');
    await search.fill('断连样本');
    assert.equal(await page.locator('#view .row').count(),1);
  }));

test('MemoryShield bounded graph, paged preview and server-driven expiry',{timeout:90000},()=>withConsole(
  async({page,nav,dialog,closed,detail})=>{
    // A large fan-out should still show the common parent and its visible edges.
    const ids=Array.from({length:1000},(_,i)=>i+10);
    await page.route('**/api',async route=>{
      const response=await route.fetch(),snapshot=await response.json();
      snapshot.fields.push(...ids.map(id=>({...snapshot.fields[4],id,parents:[1]})));
      Object.assign(snapshot.rows.find(r=>r.label==='AGENTS.md'),{review:'来源已核实',incomplete:true});
      await route.fulfill({response,json:snapshot});
    },{times:1});
    await page.locator('#refresh').click();
    await page.locator('body:not([aria-busy])').waitFor();
    await nav('可信基线');await detail('AGENTS.md','查看');
    await page.getByText(/分析未完成/).waitFor();
    assert.equal(await page.getByText('预览基线').count(),0);
    await dialog('关闭');await closed();
    await nav('记忆管理');
    await page.getByRole('searchbox').fill('#1');
    assert.equal(await page.locator('#view .row').count(),1);
    await nav('传播关系图');
    const graph=page.locator('.graph').first();
    assert.equal(await graph.locator('g').count(),120);
    assert.equal(await graph.locator('path[marker-end]').count(),119);
    await graph.getByRole('button',{name:/^#1 /}).press('Enter');
    await page.route('**/api',route=>route.fulfill({json:{plan:{ids:[1,...ids],replacements:[]}}}),{times:1});
    await dialog('预览撤销');
    await page.getByText(/审批涉及 1001 个字段/).waitFor();
    await dialog('下一页');
    await page.getByText(/第 26–50 条/).waitFor();
    await dialog('关闭');await closed();
    await page.route('**/api',route=>route.fulfill({headers:{'X-Session-Seconds':'0'},json:{}}),{times:1});
    await page.locator('#refresh').click();
    await page.getByText(/会话已过期/).waitFor();
    assert.equal(await page.locator('#view').textContent(),'');
  }));
