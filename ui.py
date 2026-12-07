"""Single-page UI."""

PAGE = r"""<!doctype html>
<html><head><meta charset="utf-8"><title>BugHunter Ultimate</title>
<style>
*{box-sizing:border-box}
body{margin:0;font:13px/1.45 ui-monospace,Consolas,monospace;background:#0d1117;color:#c9d1d9}
header{display:flex;gap:6px;align-items:center;padding:9px 12px;background:#161b22;
  border-bottom:1px solid #30363d;flex-wrap:wrap;position:sticky;top:0;z-index:5}
h1{font-size:13px;margin:0 10px 0 0;color:#58a6ff;font-weight:700}
button{font:inherit;padding:5px 9px;border:1px solid #30363d;border-radius:6px;
  background:#21262d;color:#c9d1d9;cursor:pointer}
button:hover{background:#30363d}
button.p{background:#238636;border-color:#2ea043;color:#fff}
button.d{background:#8b1a1a;border-color:#b62324;color:#fff}
select,input{font:inherit;padding:4px 5px;background:#0d1117;color:#c9d1d9;
  border:1px solid #30363d;border-radius:6px}
main{display:grid;grid-template-columns:1fr 360px;gap:9px;padding:9px}
.panel{background:#161b22;border:1px solid #30363d;border-radius:8px;overflow:hidden}
.panel h2{margin:0;padding:6px 9px;font-size:11px;background:#1c2128;
  border-bottom:1px solid #30363d;color:#8b949e;text-transform:uppercase}
table{width:100%;border-collapse:collapse}
th,td{padding:3px 7px;border-bottom:1px solid #21262d;text-align:left;
  vertical-align:top;font-size:12px}
th{color:#8b949e;font-weight:600;background:#1c2128;position:sticky;top:0}
tr:hover td{background:#1c2128}
.chip{display:inline-block;padding:1px 5px;border-radius:9px;font-size:10px;
  border:1px solid #30363d;color:#8b949e;margin-right:3px}
.chip.k{color:#d2a8ff;border-color:#6e40c9}
.chip.s{color:#7ee787;border-color:#238636}
.chip.r{color:#ffa657;border-color:#9e6a03}
.chip.h{color:#58a6ff;border-color:#1f6feb}
.scroll{max-height:calc(100vh - 210px);overflow:auto}
#log{height:230px;overflow:auto;padding:5px 7px;font-size:11px;white-space:pre-wrap}
#log div{border-bottom:1px solid #161b22}
.hit{color:#f85149;font-weight:700}
.good{color:#7ee787}.warn{color:#d29922}.run{color:#58a6ff}.err{color:#f85149}
#findings{max-height:calc(100vh - 170px);overflow:auto}
a{color:#58a6ff}.mut{color:#6e7681}
#pager{display:flex;gap:6px;align-items:center;padding:6px 9px;font-size:11px}
</style></head><body>
<header>
<h1>BugHunter Ultimate</h1>
<button class="p" onclick="post('/api/fetch?limit=300')">Fetch</button>
<button class="p" onclick="runFiltered()">Run filtered</button>
<button onclick="runChecked()">Run checked</button>
<button class="d" onclick="post('/api/stop')">Stop</button>
<select id="fplat" onchange="re()"><option value="">all platforms</option></select>
<select id="fkind" onchange="re()"><option value="">any type</option></select>
<select id="fstat" onchange="re()"><option value="">any status</option></select>
<input id="fq" placeholder="search" oninput="deb()" size="16">
<label class="mut"><input type="checkbox" id="fonly" onchange="re()"> enabled</label>
<span id="st" class="mut">idle</span>
</header>
<main>
<div class="panel"><h2>Programs <span id="cnt" class="mut"></span></h2>
<div class="scroll"><table><thead><tr><th><input type="checkbox" id="all"
onchange="allBox(this.checked)"></th><th>Program</th><th>Platform</th><th>Type</th>
<th>Status</th><th>Hosts</th><th></th></tr></thead><tbody id="rows"></tbody></table></div>
<div id="pager"></div></div>
<div>
<div class="panel" style="margin-bottom:9px"><h2>Findings
<a style="float:right" href="/api/export/csv">csv</a></h2>
<div id="findings"></div></div>
<div class="panel"><h2>Log</h2><div id="log"></div></div>
</div>
</main>
<script>
const $=id=>document.getElementById(id);
let page=1;
const esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function post(u,b){return fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify(b||{})}).then(r=>r.json()).then(j=>{if(j.msg)log(j.msg,'warn');return j})}
function allBox(v){document.querySelectorAll('.cb').forEach(c=>c.checked=v)}
function deb(){clearTimeout(window._d);window._d=setTimeout(re,300)}
function log(m,c){const d=document.createElement('div');d.className=c||'';
  d.textContent=m;$('log').prepend(d);while($('log').childNodes.length>350)$('log').lastChild.remove()}
function filters(){const f={};if($('fplat').value)f.platform=$('fplat').value;
  if($('fkind').value)f.kind=$('fkind').value;if($('fstat').value)f.status=$('fstat').value;
  if($('fq').value)f.q=$('fq').value;if($('fonly').checked)f.enabled=1;return f}
function re(){page=1;load()}
function runFiltered(){post('/api/run',{filter:filters(),limit:40})}
function runChecked(){const s=[...document.querySelectorAll('.cb:checked')].map(c=>c.value);
  if(!s.length)return log('check a program first','warn');post('/api/run',{slugs:s})}
async function load(){
  const p=new URLSearchParams(filters());p.set('page',page);p.set('per_page',100);
  const j=await (await fetch('/api/programs?'+p)).json();
  $('cnt').textContent='('+j.total+')';
  $('rows').innerHTML=j.rows.map(x=>`<tr>
    <td><input type="checkbox" class="cb" value="${esc(x.slug)}"></td>
    <td><b>${esc(x.name)}</b><div class="mut">${esc(x.slug)}</div></td>
    <td><span class="chip">${esc(x.platform||'-')}</span></td>
    <td><span class="chip k">${esc(x.kind)}</span></td>
    <td><span class="chip s">${esc(x.status)}</span></td>
    <td>${x.hosts?`<span class="chip h">${x.hosts}</span>`:'<span class="mut">-</span>'}</td>
    <td><button onclick="post('/api/toggle',{slug:'${esc(x.slug)}',on:${x.enabled?0:1}}).then(load)"
      >${x.enabled?'on':'off'}</button>
      <button onclick="post('/api/run',{slug:'${esc(x.slug)}'})">run</button></td></tr>`).join('')
    ||'<tr><td colspan="7" class="mut" style="padding:10px">no rows — press Fetch</td></tr>';
  $('pager').innerHTML=`<button onclick="pg(-1)" ${page<=1?'disabled':''}>prev</button>
    <span class="mut">page ${j.page} / ${j.pages}</span>
    <button onclick="pg(1)" ${page>=j.pages?'disabled':''}>next</button>`;
}
function pg(d){page=Math.max(1,page+d);load()}
async function findings(){
  const rows=await (await fetch('/api/findings')).json();
  $('findings').innerHTML=rows.map(f=>`<div style="padding:4px 7px;border-bottom:1px solid #21262d">
    <span class="chip ${f.vuln==='xss'?'r':'k'}">${esc(f.vuln)}</span>
    <b>${esc(f.host)}</b> <span class="mut">${esc(f.param)}</span>
    <div><a href="${esc(f.url)}" target="_blank">${esc(f.url).slice(0,60)}</a></div>
    <div class="mut">${esc(f.payload).slice(0,80)}</div></div>`).join('')
    ||'<div class="mut" style="padding:7px">none yet</div>';}
async function state(){
  const s=await (await fetch('/api/state')).json();
  $('st').textContent=s.running?`running ${s.done}/${s.total} ${s.program}`:'idle';
  $('st').className=s.running?'run':'mut';}
async function meta(){
  const m=await (await fetch('/api/meta')).json();
  const fill=(id,arr,first)=>$(id).innerHTML=`<option value="">${first}</option>`+
    arr.map(v=>`<option>${esc(v)}</option>`).join('');
  fill('fplat',m.platforms,'all platforms');fill('fkind',m.kinds,'any type');
  fill('fstat',m.statuses,'any status');}
const es=new EventSource('/api/logs');
es.onmessage=e=>{const j=JSON.parse(e.data);log(j.msg,j.level)};
load();meta();findings();
setInterval(state,2000);setInterval(findings,8000);setInterval(load,15000);
</script></body></html>"""