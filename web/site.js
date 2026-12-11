// Draw the repeated parts of the isometric cage without external artwork.
function segment(group,x1,y1,x2,y2) {
  const line=document.createElementNS('http://www.w3.org/2000/svg','line');
  for (const [attr,value] of Object.entries({x1,y1,x2,y2})) line.setAttribute(attr,value);
  document.getElementById(group).append(line);
}
for(let i=1;i<12;i++){
  const dx=183*i/12, y=178+95*i/12;
  for(const x of [117+dx,483-dx])segment('ribs',x,y,x,y+176);
}
for(let i=0;i<7;i++)segment('vents',329+i*8,314-i*4,329+i*8,339-i*4);

const samples=[
  '$ agentcage run --show-diff -- python3 refactor.py\n\n  project/ → 临时副本\n  .env     → __CAGED_SECRET_1__\n  app.py   → 已复制\n\n  等待沙盒运行',
  '$ python3 refactor.py\n\n  Docker  ·  网络关闭\n  app.py  ·  1 个文件有改动\n\n  写回前请审阅以下差异',
  'diff  /  app.py\n\n- print("hello")\n+ print("hello, world")\n\n  将此改动写回本地项目？'
];
const steps=[...document.querySelectorAll('[data-step]')];
const next=document.querySelector('#next');
const reject=document.querySelector('#reject');
const log=document.querySelector('#demoLog');
let stage=0;
function show(index){
  stage=index;
  steps.forEach((item,i)=>item.setAttribute('aria-pressed',String(i===index)));
  log.textContent=samples[index];
  next.textContent=['模拟运行 →','审阅差异 →','批准写回'][index];
  reject.hidden=index!==2;
}
function finish(approved){
  stage=3;
  log.textContent=approved
    ? '示例 · 已批准写回\n\n  已创建写回前的快照。\n  真实项目中，可使用以下命令撤回最近一次写回。\n\n  $ agentcage undo'
    : '示例 · 已放弃改动\n\n  没有文件写回。\n  副本中的修改已丢弃。';
  next.textContent='重新演示 ↻';
  reject.hidden=true;
}
steps.forEach((b,i)=>b.addEventListener('click',()=>show(i)));
next.addEventListener('click',()=>stage===2?finish(true):show((stage+1)%4));
reject.addEventListener('click',()=>finish(false));
show(0);

const notice=document.getElementById('notice');
let timer;
for(const button of document.querySelectorAll('.copy')){
  button.innerHTML='<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="8" y="8" width="13" height="13" rx="2"/><path d="M5 16H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v1"/></svg>';
  button.addEventListener('click',async()=>{
    const code=button.parentElement.querySelector('code');
    try{
      await navigator.clipboard.writeText(code.textContent);
      notice.textContent='命令已复制';
    }catch{
      const range=document.createRange();
      range.selectNodeContents(code);
      const selection=window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      notice.textContent='已选中命令，请手动复制';
    }
    clearTimeout(timer);
    timer=setTimeout(()=>{notice.textContent=''},2400);
  });
}
