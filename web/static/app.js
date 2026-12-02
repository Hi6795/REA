'use strict';
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = n => n == null ? '—' : Number(n).toLocaleString('en-US');
const compact = n => n == null ? '—' : Number(n).toLocaleString('en-US', {maximumFractionDigits:0});
const bytes = n => n >= 1073741824 ? (n/1073741824).toFixed(2)+' GB' : n >= 1048576 ? (n/1048576).toFixed(1)+' MB' : n>=1024 ? (n/1024).toFixed(1)+' KB' : n+' B';
const hex = n => '0x' + Number(n).toString(16).toUpperCase().padStart(8,'0');
const safe = s => esc(s ?? '');
let project = sessionStorage.getItem('rf_project') || 'legacy-v022';
let currentView='overview', selectedFunction=null, currentFunction=null, functionsPage=1, functionsTotal=0;
let currentCodeTab='source', jobsCache=[], uploadsCache=[], overviewCache=null, selectedJobId=null;
let functionsQueryTimer, refreshTimer, toastTimer;
const requiredInput = new Set(['analyze','advanced_recovery','switch_repair','module_link','catalog_ingest','new_project']);
const viewNames={overview:'Overview',functions:'Function Explorer',files:'Binary Files',jobs:'Analysis Jobs',evidence:'Evidence & Reports',exports:'Export Center'};
async function api(path, options={}) {
  const response=await fetch('/api'+path, options);
  let data;try{data=await response.json()}catch{data={detail:'Unexpected response from server'}}
  if(!response.ok)throw new Error(typeof data.detail==='string'?data.detail:`Server returned ${response.status}`);
  return data;
}
function toast(message,error=false){const t=$('toast');t.textContent=message;t.className='visible'+(error?' error':'');clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.className='',4000)}
function setConnection(ok,text){const el=$('connectionStatus');el.classList.toggle('online',ok);el.classList.toggle('offline',!ok);el.lastElementChild.textContent=text|| (ok?'ENGINE CONNECTED':'SERVER UNAVAILABLE')}
async function initializeWorkspace(){
  try {await api('/health');setConnection(true);await loadProjects();await loadView(currentView)}
  catch(err){setConnection(false,'OFFLINE');toast(err.message,true)}
}
async function loadProjects(){
  const response=await api('/projects');const opts=response.projects;
  if(!opts.some(p=>p.id===project)){project=opts[0]?.id || 'legacy-v022';sessionStorage.setItem('rf_project',project)}
  $('projectSelect').innerHTML=opts.map(p=>`<option value="${esc(p.id)}">${esc(p.name)}${p.database_ready?'':' · unready'}</option>`).join('');
  $('projectSelect').value=project;
  updateProjectIdentity();
}
$('projectSelect').addEventListener('change',async e=>{project=e.target.value;sessionStorage.setItem('rf_project',project);
  currentFunction=null;selectedFunction=null;functionsPage=1;overviewCache=null;updateProjectIdentity();await loadView(currentView)});
function updateProjectIdentity(){
  const name=$('projectSelect').selectedOptions[0]?.textContent?.replace(' · unready','')||'Binary project';
  $('heroProjectName').textContent=name;
  $('heroProjectTag').textContent='ACTIVE PROJECT / '+name.slice(0,58);
}
function view(name){
  if(!viewNames[name])return;currentView=name;
  document.querySelectorAll('.view').forEach(el=>el.classList.toggle('active',el.id==='view-'+name));
  document.querySelectorAll('.nav-link').forEach(el=>el.classList.toggle('active',el.dataset.view===name));
  $('breadcrumbView').textContent=viewNames[name];$('sidebar').classList.remove('open');$('mobileOverlay').classList.remove('visible');
  window.scrollTo({top:0,behavior:'smooth'});loadView(name).catch(e=>toast(e.message,true));
}
document.querySelectorAll('[data-open-view]').forEach(btn=>btn.addEventListener('click',()=>view(btn.dataset.openView)));
document.querySelectorAll('.nav-link').forEach(btn=>btn.addEventListener('click',()=>view(btn.dataset.view)));
$('menuToggle').addEventListener('click',()=>{$('sidebar').classList.toggle('open');$('mobileOverlay').classList.toggle('visible')});
$('mobileOverlay').addEventListener('click',()=>{$('sidebar').classList.remove('open');$('mobileOverlay').classList.remove('visible')});
async function loadView(name){switch(name){case 'overview':return loadOverview();case 'functions':return loadFunctions();case 'files':return loadFiles();case 'jobs':return loadJobs();case 'evidence':return loadInsights();case 'exports':return;}}
async function loadOverview(){
  const s=await api('/overview?project_id='+encodeURIComponent(project));overviewCache=s;updateProjectIdentity();
  $('metricFunctions').textContent=fmt(s.functions);$('metricInstructions').textContent=fmt(s.instructions);
  $('metricEdges').textContent=fmt(s.edges);$('metricSource').textContent=fmt(s.source_bodies);
  $('heroHash').textContent='SHA-256 · '+(s.module?.sha256||'unavailable').slice(0,16)+'…';
  $('heroBinarySize').textContent=s.module?bytes(s.module.size).toUpperCase()+' / '+s.module.format:'NO MODULE';
  const stateColors={fully_decoded:'green',partially_decoded:'blue',unwind_range:'dim'};
  const stateLabels={fully_decoded:'Fully decoded (bounded)',partially_decoded:'Partially decoded',unwind_range:'Unwind range only'};
  $('coverageBars').innerHTML=Object.entries(stateLabels).map(([k,label])=>{
    const count=s.states[k]||0,pct=s.functions?count/s.functions*100:0;
    return `<div><div class="coverage-row-head"><span>${label}</span><strong>${fmt(count)} · ${pct.toFixed(1)}%</strong></div><div class="track"><div class="fill ${stateColors[k]}" style="width:${pct.toFixed(3)}%"></div></div></div>`
  }).join('');
  if(s.module){$('identityModule').textContent=s.module.id;$('identityFormat').textContent=s.module.format;
    $('identityHash').textContent=s.module.sha256;$('identityProject').textContent=$('projectSelect').selectedOptions[0]?.textContent||project}
}
async function loadFunctions(){
  const params=new URLSearchParams({project_id:project,q:$('functionSearch').value.trim(),state:$('functionState').value,
    source_only:$('sourceOnly').checked?'true':'false',page:String(functionsPage),limit:'30'});
  const d=await api('/functions?'+params);functionsTotal=d.total;
  $('functionCount').textContent=fmt(d.total)+' functions';const pages=Math.max(1,Math.ceil(d.total/30));
  $('pageNum').textContent=functionsPage+' / '+fmt(pages);$('functionPrev').disabled=functionsPage<=1;$('functionNext').disabled=functionsPage>=pages;
  $('functionList').innerHTML=d.items.length?d.items.map(f=>`<button class="function-row ${selectedFunction===f.rva?'active':''}" data-function="${f.rva}"><div class="function-left"><span class="function-address">${esc(f.address)}</span><span class="function-signature">${esc(f.signature||('sub_'+f.address.slice(2)+'()'))}</span></div><span class="function-state ${f.source_kind?'source':''}">${f.source_kind?'C++':f.state==='fully_decoded'?'DECODED':f.state==='partially_decoded'?'PARTIAL':'UNWIND'}</span></button>`).join(''):
    '<div class="table-empty">No indexed functions match these filters.</div>';
  $('functionList').querySelectorAll('[data-function]').forEach(btn=>btn.addEventListener('click',()=>selectFunction(Number(btn.dataset.function))));
  // Display a real first record on first visit, not fabricated source.
  if(!selectedFunction && d.items.length)await selectFunction(d.items[0].rva);
}
async function selectFunction(rva){
  selectedFunction=rva;document.querySelectorAll('.function-row').forEach(b=>b.classList.toggle('active',Number(b.dataset.function)===rva));
  $('inspectorEmpty').classList.add('hidden');$('inspectorContent').classList.remove('hidden');
  $('inspectName').textContent='sub_'+hex(rva).slice(2);$('codeViewer').textContent='Loading evidence…';
  try{currentFunction=await api('/functions/'+hex(rva)+'?project_id='+encodeURIComponent(project));
    $('inspectName').textContent=currentFunction.source?.signature?.split('(')[0] || 'sub_'+hex(rva).slice(2);
    $('inspectMeta').innerHTML=`<span>${hex(rva)}</span><span>${fmt(currentFunction.size)} bytes</span><span>${esc(currentFunction.state)}</span><span>${currentFunction.source?'SOURCE MAPPED':'UNRESOLVED SOURCE'}</span>`;
    showCodeTab(currentCodeTab);
  }catch(e){$('codeViewer').textContent='Failed to read function: '+e.message;toast(e.message,true)}
}
function highlightCode(code){
  // Escape before decoration, preventing content from ever becoming markup.
  return esc(code).split('\n').map(line=>{
    if(line.trim().startsWith('//')||line.trim().startsWith('#'))return `<span class="cm">${line}</span>`;
    return line.replace(/\b(uint64_t|uint32_t|int64_t|int32_t|int|void|bool|size_t|auto|const|return|if|else|switch|case|break|for|while|struct|class|static|extern|namespace)\b/g,'<span class="kw">$1</span>');
  }).join('\n');
}
function showCodeTab(tab){
  currentCodeTab=tab;document.querySelectorAll('.code-tab').forEach(b=>b.classList.toggle('active',b.dataset.codeTab===tab));
  if(!currentFunction)return;
  let text='',code=currentFunction;
  if(tab==='source'){
    text=code.source?.content||'// No C++ implementation has been recovered for this function.\n// See Assembly and IR + CFG for available evidence.\n// A decoded instruction record does not prove original source equivalence.';
  }else if(tab==='assembly'){
    text=code.instructions.map(i=>`${i.address}  ${String(i.encoding||'').padEnd(26)}  ${i.asm}`).join('\n') || 'No decoded instructions are currently available.';
    if(code.insn_count>code.instructions.length)text+='\n\n// Showing the first '+code.instructions.length+' of '+fmt(code.insn_count)+' recorded instructions.';
  }else if(tab==='ir'){
    text='// INTERMEDIATE REPRESENTATION\n'+(code.ir.length?code.ir.map(i=>`${hex(i.rva)} [${i.state}] ${JSON.stringify(i.node)}`).join('\n'):'No advanced IR records for this function.')+
      '\n\n// RECORDED CONTROL-FLOW EDGES\n'+(code.edges.length?code.edges.map(e=>`${hex(e.src_rva)} → ${hex(e.dst_rva)}   ${e.kind} (${e.confidence})`).join('\n'):'No recorded edges in this function.');
  }else{text=code.issues.length?code.issues.map(i=>`${hex(i.instruction_rva)}   ${i.stage}: ${i.problem}`).join('\n'):
    '// No advanced unresolved records in the displayed issue sample.\n// This does not establish behavioral equivalence.';
    if(code.failure)text+='\n\n// ORIGINAL FAILURE RECORD\n'+code.failure;
  }
  $('codeViewer').innerHTML=tab==='source'?'<code>'+highlightCode(text)+'</code>':'<code>'+esc(text)+'</code>';
  $('codeFooter').textContent=tab==='source'?(code.source?`${code.source.path} · ${code.source.validation||'Unverified behavior'}`:'No generated source for this function'):
    tab==='assembly'?`${code.instructions.length} instruction records displayed`:
    tab==='ir'?`${code.ir.length} IR nodes · ${code.edges.length} edges displayed`:`${code.issues.length} issue records displayed`;
}
document.querySelectorAll('.code-tab').forEach(b=>b.addEventListener('click',()=>showCodeTab(b.dataset.codeTab)));
$('copySource').addEventListener('click',async()=>{const s=currentFunction?.source?.content;if(!s){toast('No reconstructed source available for this function',true);return}
  try{await navigator.clipboard.writeText(s);toast('Source code copied')}catch{toast('Clipboard unavailable in this browser',true)}});
$('functionSearch').addEventListener('input',()=>{clearTimeout(functionsQueryTimer);functionsQueryTimer=setTimeout(()=>{functionsPage=1;selectedFunction=null;loadFunctions().catch(e=>toast(e.message,true))},280)});
$('functionState').addEventListener('change',()=>{functionsPage=1;selectedFunction=null;loadFunctions().catch(e=>toast(e.message,true))});
$('sourceOnly').addEventListener('change',()=>{functionsPage=1;selectedFunction=null;loadFunctions().catch(e=>toast(e.message,true))});
$('functionPrev').addEventListener('click',()=>{if(functionsPage>1){functionsPage--;selectedFunction=null;loadFunctions().catch(e=>toast(e.message,true))}});
$('functionNext').addEventListener('click',()=>{if(functionsPage*30<functionsTotal){functionsPage++;selectedFunction=null;loadFunctions().catch(e=>toast(e.message,true))}});
async function loadFiles(){
  if(!overviewCache)await loadOverview();
  const d=await api('/uploads');uploadsCache=d.items;renderUploads();updateJobUploadSelect();
}
function renderUploads(){
  const body=$('uploadRows');
  body.innerHTML=uploadsCache.length?uploadsCache.map(f=>`<tr><td><strong>${esc(f.original_name)}</strong></td><td>${esc(f.kind)}</td><td>${bytes(f.size)}</td><td><code title="${esc(f.sha256)}">${esc(f.sha256.slice(0,14))}…</code></td><td>${esc(f.created_at.slice(0,10))}</td><td><button class="btn btn-ghost btn-sm" data-use-upload="${esc(f.id)}">Use in job →</button></td></tr>`).join(''):
    '<tr><td colspan="6" class="table-empty">No uploaded binary evidence yet. Upload a file above.</td></tr>';
  body.querySelectorAll('[data-use-upload]').forEach(btn=>btn.addEventListener('click',()=>{view('jobs');$('jobUpload').value=btn.dataset.useUpload}));
}
$('refreshUploads').addEventListener('click',()=>loadFiles().catch(e=>toast(e.message,true)));
const uploadZone=$('uploadZone'),fileInput=$('binaryInput');
function handleFiles(files){if(files.length)uploadFile(files[0])}
uploadZone.addEventListener('click',()=>fileInput.click());
uploadZone.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();fileInput.click()}});
fileInput.addEventListener('change',()=>handleFiles(fileInput.files));
uploadZone.addEventListener('dragover',e=>{e.preventDefault();uploadZone.classList.add('dragging')});
uploadZone.addEventListener('dragleave',()=>uploadZone.classList.remove('dragging'));
uploadZone.addEventListener('drop',e=>{e.preventDefault();uploadZone.classList.remove('dragging');handleFiles(e.dataTransfer.files)});
function uploadFile(file){
  const fd=new FormData();fd.append('file',file);fd.append('project_id',project);
  const xhr=new XMLHttpRequest();xhr.open('POST','/api/uploads');
  $('uploadProgress').classList.remove('hidden');$('uploadFilename').textContent=file.name;$('uploadPercent').textContent='0%';$('uploadProgressBar').style.width='0%';
  xhr.upload.onprogress=e=>{if(e.lengthComputable){const pct=Math.round(e.loaded/e.total*100);$('uploadPercent').textContent=pct+'%';$('uploadProgressBar').style.width=pct+'%'}};
  xhr.onerror=()=>{toast('Network error during upload',true);$('uploadProgress').classList.add('hidden')};
  xhr.onload=()=>{
    $('uploadProgress').classList.add('hidden');fileInput.value='';
    let d={};try{d=JSON.parse(xhr.responseText)}catch{}
    if(xhr.status!==200){toast(d.detail||'Upload failed',true);return}
    toast(d.matches_baseline_eboot?'Matches legacy project binary':'File indexed as '+d.format+'. For a new ELF project, use Analysis Jobs → Initialize separate project.');
    loadFiles().catch(e=>toast(e.message,true));
  };xhr.send(fd);
}
function updateJobUploadSelect(){
  const selected=$('jobUpload').value;
  $('jobUpload').innerHTML='<option value="">No file selected</option>'+uploadsCache.map(f=>`<option value="${esc(f.id)}">${esc(f.original_name)} (${bytes(f.size)})</option>`).join('');
  if(uploadsCache.some(f=>f.id===selected))$('jobUpload').value=selected;
}
async function loadJobs(){
  const [jobs,uploads]=await Promise.all([api('/jobs?project_id='+encodeURIComponent(project)),api('/uploads')]);
  jobsCache=jobs.items;uploadsCache=uploads.items;updateJobUploadSelect();renderJobs();
  if(selectedJobId&&jobsCache.some(j=>j.id===selectedJobId))await showJob(selectedJobId);
}
function renderJobs(){
  const root=$('jobHistory');
  root.innerHTML=jobsCache.length?jobsCache.map(j=>`<button class="job-row ${selectedJobId===j.id?'active':''}" data-job-id="${esc(j.id)}"><div><strong>${esc(j.kind.replace(/_/g,' ').toUpperCase())}</strong><small>${esc(j.created_at.replace('T',' ').slice(0,19))} · ${esc(j.id.slice(0,8))}</small>${j.status==='completed'&&j.kind.startsWith('export_')?`<span class="download-link" data-download-id="${esc(j.id)}">⇩ Download ZIP</span>`:''}</div><span class="job-status ${esc(j.status)}">${esc(j.status.toUpperCase())}</span></button>`).join(''):'<div class="table-empty">No jobs have been submitted in this project.</div>';
  root.querySelectorAll('[data-job-id]').forEach(el=>el.addEventListener('click',e=>{
    if(e.target.dataset.downloadId){downloadJob(e.target.dataset.downloadId);return}
    showJob(el.dataset.jobId).catch(err=>toast(err.message,true));
  }));
}
async function showJob(id){
  selectedJobId=id;const j=await api('/jobs/'+encodeURIComponent(id));
  $('logTitle').textContent=j.kind.replace(/_/g,' ')+' · '+j.id.slice(0,8);
  $('logBadge').textContent=j.status.toUpperCase();
  $('jobLog').textContent=j.log_tail||'Job is queued. No log output yet.';
  if(j.status==='failed'&&j.error)$('jobLog').textContent+='\n'+j.error;
  if(j.artifact_ready)$('jobLog').textContent+='\n\n✓ Export archive passed integrity checks. Select Download ZIP from the job list.';
  renderJobs();
}
async function downloadJob(id){
  try {
    // One-time short-lived ticket permits native browser streaming (no huge in-memory Blob).
    const ticket=await api('/jobs/'+encodeURIComponent(id)+'/ticket',{method:'POST'});
    const link=document.createElement('a');link.href=ticket.download_url;link.rel='noreferrer';
    document.body.appendChild(link);link.click();link.remove();
    toast('Your ZIP download is starting');
  }catch(e){toast(e.message,true)}
}
async function startJob(kind){
  try{
    const u=$('jobUpload').value;
    if(requiredInput.has(kind)&&!u){toast('Select an uploaded input file before starting this operation',true);view('jobs');return}
    const body={kind,project_id:project,upload_id:u||null,parameters:{limit:Number($('jobLimit').value),offset:Number($('jobOffset').value)}};
    const result=await api('/jobs',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    selectedJobId=result.job_id;toast('Job queued · '+result.job_id.slice(0,8));view('jobs');await loadJobs();
  }catch(e){toast(e.message,true)}
}
$('startJob').addEventListener('click',()=>startJob($('jobKind').value));
$('refreshJobs').addEventListener('click',()=>loadJobs().catch(e=>toast(e.message,true)));
$('exportSource').addEventListener('click',()=>startJob('export_source'));
$('exportFull').addEventListener('click',()=>startJob('export_full'));
async function loadInsights(){
  const d=await api('/insights?project_id='+encodeURIComponent(project));
  drawEvidence('issueCategories',d.top_problems||[],'problem');
  drawEvidence('issueStages',d.issues_by_stage||[],'stage');
}
function drawEvidence(id,items,key){
  const max=Math.max(1,...items.map(i=>i.n));
  $(id).innerHTML=items.length?items.slice(0,9).map(i=>`<div><div class="evidence-item-head"><span title="${esc(i[key])}">${esc(i[key])}</span><strong>${fmt(i.n)}</strong></div><div class="evidence-track"><div style="width:${(i.n/max*100).toFixed(2)}%"></div></div></div>`).join(''):'<div class="table-empty">No issues recorded in this project.</div>';
}
refreshTimer=setInterval(()=>{if(document.hidden)return;
  if(currentView==='jobs')loadJobs().catch(()=>{});
},6000);
initializeWorkspace();