'use strict';
const $=id=>document.getElementById(id);
const put=(tag,css='',text='')=>{const n=document.createElement(tag);n.className=css;n.textContent=text;return n};
const demo=typeof window.previewDesk==='function';
const token=location.hash.slice(1)||sessionStorage.getItem('desk');
if(location.hash){history.replaceState(null,'',location.pathname);sessionStorage.setItem('desk',token)}
let state,files=[],selected=new Set(),current=0,historyMode=false,split=innerWidth>800,busy=false,serial=0;
const labels={added:'新增',modified:'修改',deleted:'删除',applied:'可撤回',undone:'已撤回',pending:'待恢复'};
async function call(action,params={}){
  if(demo)return window.previewDesk(action,params);
  const response=await fetch('/desk',{method:'POST',headers:{'Content-Type':'application/json','X-Desk':token},body:JSON.stringify({action,...params})});
  if(!response.ok)throw Error(response.status===403?'会话已失效，请从终端重新打开。':'操作未完成，请刷新并检查是否有文件变动。');
  return response.json();
}
function note(message,error=false){$('status').classList.toggle('error',error);$('status').textContent=message}
function difference(file){
  const box=$('patch'), tree=put('div',split?'tree':'tree one');
  box.replaceChildren(tree);box.scrollTop=box.scrollLeft=0;
  $('path').textContent=file.name;
  $('split').setAttribute('aria-pressed',String(split));
  $('single').setAttribute('aria-pressed',String(!split));
  if(file.drifted)tree.append(put('div','meta','当前文件与快照不一致，已禁止撤回。'));
  if(file.note||file.binary||!file.lines.length)tree.append(put('div','meta',file.note||(file.binary?'二进制文件，无文本差异。':'无文本差异，请核对文件类型或权限。')));
  if(file.binary)return;
  if(split){
    const header=put('div','line');
    header.append(put('div','column','原始文件'),put('div','column','改动后'));tree.append(header);
  }
  let left=0,right=0,minus=[],plus=[];
  function cell(n,line,css=''){
    const c=put('div','cell '+css);c.append(put('i','',n),document.createTextNode(line));return c;
  }
  function row(...cells){const r=put('div','line');r.append(...cells);tree.append(r)}
  function flush(){
    for(let i=0;i<Math.max(minus.length,plus.length);i++)
      row(minus[i]||cell('','','pad'),plus[i]||cell('','','pad'));
    minus=[];plus=[];
  }
  file.lines.forEach((line,i)=>{
    if(i<2&&/^(---|\+\+\+) /.test(line))return;
    const range=line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)/);
    if(range){flush();left=+range[1];right=+range[2];tree.append(put('div','meta',line));return}
    const removed=line.startsWith('-'),added=line.startsWith('+');
    if(removed||added){
      const node=cell(removed?left++:right++,line,removed?'minus':'plus');
      if(split)(removed?minus:plus).push(node);else row(node);
    }else{
      flush();
      if(line.startsWith('\\'))tree.append(put('div','meta',line));
      else if(split)row(cell(left++,line),cell(right++,line));
      else {row(cell(right++,line));left++}
    }
  });
  flush();
}
function count(){
  $('summary').textContent=historyMode?'共 '+files.length+' 个文件':'已选 '+selected.size+' / '+files.length+' 个文件';
  $('approve').disabled=!selected.size||busy;
  $('all').textContent=selected.size===files.length?'取消全选':'全选';
}
function renderFiles(){
  const list=$('files');list.replaceChildren();
  $('count').textContent=files.length;
  files.forEach((file,i)=>{
    const line=put('div','file'+(i===current?' active':''));
    if(!historyMode){
      const input=put('input');input.type='checkbox';input.checked=selected.has(file.key);
      input.setAttribute('aria-label','选择 '+file.name);
      input.onchange=()=>{if(input.checked)selected.add(file.key);else selected.delete(file.key);count()};
      line.append(input);
    }
    const btn=put('button','',file.name);
    btn.append(put('small',file.kind,labels[file.kind]||'变化'));
    btn.onclick=()=>{current=i;for(const child of list.children)child.classList.toggle('active',child===line);difference(file)};
    line.append(btn);list.append(line);
  });
  count();if(files.length)difference(files[current]);
}
async function view(id){
  const turn=++serial;
  selected.clear();current=0;files=[];
  $('desk').hidden=$('empty').hidden=true;
  $('review').setAttribute('aria-pressed',String(!historyMode));
  $('history').setAttribute('aria-pressed',String(historyMode));
  $('snapshots').hidden=!historyMode||!state.history.length;
  $('title').textContent=historyMode?'项目快照':'待审阅的改动';
  $('project').textContent=state.project;
  $('all').hidden=$('approve').hidden=$('discard').hidden=historyMode;
  $('restore').hidden=!historyMode;
  $('scope').textContent=historyMode?'快照记录':'写回前自动备份';
  if(historyMode&&state.history.length){
    const snap=state.history.find(x=>x.id===id)||state.history[0];
    $('snapshot').replaceChildren(...state.history.map(x=>new Option(x.id+' · '+x.count+' 个文件',x.id)));
    $('snapshot').value=snap.id;
    const detail=await call('snapshot',{id:snap.id});
    if(turn!==serial)return;
    files=detail.files;$('command').textContent=snap.command;
    const drift=files.some(f=>f.drifted);
    $('restore').disabled=state.files.length>0||snap.status!=='applied'||drift;
    $('badge').textContent=drift?'文件已变动':labels[snap.status]||snap.status;
    $('tip').textContent=state.files.length?'请先处理待审阅的改动。':drift?'检测到后续修改，已禁止覆盖。':snap.status==='pending'?'请在终端检查待恢复的快照。':snap.status==='undone'?'此快照已撤回。':'撤回会恢复修改和删除的文件，并移除本次新增的文件。';
  }else if(!historyMode){
    files=state.files;$('command').textContent=state.command;$('tip').textContent='仅写回勾选的文件，未选中的改动将被丢弃。';
  }
  if(!files.length){
    $('empty').hidden=false;$('emptyTitle').textContent=historyMode?'暂无快照':'暂无待审批文件';
    $('emptyBody').textContent=historyMode?'批准写回后，快照会保存在当前项目。':'用 agentcage run --review-ui 启动下一次审阅。';
    $('other').textContent=historyMode?'返回审阅':'查看快照';return;
  }
  $('desk').hidden=false;renderFiles();
}
async function run(job){
  if(busy)return;
  busy=true;document.querySelector('main').inert=true;document.querySelector('header').inert=true;
  try{await job()}catch(e){note(e.message,true)}
  finally{busy=false;document.querySelector('main').inert=false;document.querySelector('header').inert=false;count()}
}
function confirmAction(title,description){
  const dialog=$('confirm');$('question').textContent=title;$('detail').textContent=description;
  return new Promise(resolve=>{dialog.returnValue='cancel';dialog.onclose=()=>resolve(dialog.returnValue==='yes');dialog.showModal()});
}
function change(action){
  return run(async()=>{
    const keys=[...selected],id=$('snapshot').value;
    const names=files.filter(f=>action!=='approve'||selected.has(f.key)).map(f=>f.name);
    const message={approve:'批准写回 '+keys.length+' 个文件？',reject:'丢弃这次的所有改动？',restore:'撤回快照 '+id+'？',close:'结束本地会话？'};
    const extra={approve:'未勾选的改动将被丢弃。',reject:'原工作区保持不变。',restore:'将还原修改、恢复删除并移除本次新增文件。',close:'未批准的改动会被丢弃。'};
    if(!await confirmAction(message[action],extra[action]+'\n'+(action==='close'?'':names.join('\n'))))return;
    state=await call(action,{keys,id});
    if(state.closed){sessionStorage.removeItem('desk');$('desk').hidden=$('snapshots').hidden=$('empty').hidden=true;document.querySelectorAll('header button,#refresh').forEach(b=>b.disabled=true);note('会话已结束。');return}
    historyMode=action!=='reject';
    note(({approve:'已写回所选文件，快照已创建。',reject:'已放弃改动，工作区未变更。',restore:'已撤回所选快照。'})[action]);
    await view(action==='restore'?id:null);
  });
}
function tab(value){run(async()=>{historyMode=value;note('');await view()})}
function refresh(){run(async()=>{note('');state=await call('state');await view($('snapshot').value)})}
$('refresh').onclick=refresh;
$('review').onclick=()=>tab(false);$('history').onclick=()=>tab(true);$('other').onclick=()=>tab(!historyMode);
$('snapshot').onchange=()=>run(async()=>{note('');await view($('snapshot').value)});
$('all').onclick=()=>{selected=selected.size===files.length?new Set():new Set(files.map(f=>f.key));renderFiles()};
for(const id of ['single','split'])$(id).onclick=()=>{split=id==='split';difference(files[current])};
$('approve').onclick=()=>change('approve');$('discard').onclick=()=>change('reject');$('restore').onclick=()=>change('restore');
$('close').onclick=()=>change('close');
if(demo){
  $('connection').textContent='示例项目';$('mode').textContent='模拟审批与撤回 · 不会访问本机文件';
  $('close').textContent='重置示例';$('close').onclick=()=>location.reload();
}
refresh();
