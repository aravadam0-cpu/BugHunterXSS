PAGE = """<!doctype html><html><head><meta charset=utf-8>
<title>XSS Sweeper</title><style>
:root{--bg:#0b0d10;--pn:#12161b;--ln:#232a33;--fg:#d8dee6;--mut:#7d8896;
--hit:#4ade80;--warn:#fbbf24;--run:#60a5fa;--err:#f87171}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:13px/1.45 ui-monospace,Consolas,monospace}
header{padding:10px 14px;border-bottom:1px solid var(--ln);display:flex;gap:8px;
align-items:center;position:sticky;top:0;background:var(--bg);z-index:5;flex-wrap:wrap}
h1{font-size:14px;margin:0 12px 0 0;letter-spacing:.5px}
button{background:var(--pn);color:var(--fg);border:1px solid var(--ln);
padding:5px 10px;border-radius:4px;cursor:pointer;font:inherit}
button:hover{border-color:var(--mut)}button.go{background:#132a3f;border-color:var(--run)}
#wrap{display:grid;grid-template-columns:1fr 1fr;height:calc(100vh - 45px)}
.pane{overflow:auto;border-right:1px solid var(--ln)}
.pane:last-child{border-right:0}
#progs{padding:8px}
.row{display:flex;gap:8px;align-items:center;padding:5px 7px;border:1px solid transparent;
border-radius:4px}.row:hover{background:var(--pn)}
.row.on{background:#101f16;border-color:#1f4433}
.row .nm{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.row .ct{color:var(--mut);font-size:11px}
#log{background:#08090b;padding:8px;font-size:12px;white-space:pre-wrap}
.l{display:block}.l.hit{color:var(--hit)}.l.warn{color:var(--warn)}
.l.run{color:var(--run)}.l.error{color:var(--err)}
#finds{padding:8px;border-top:1px solid var(--ln)}
.f{border:1px solid var(--ln);border-radius:4px;padding:6px 8px;margin-bottom:6px;
background:var(--pn);font-size:12px}
.f .t{color:var(--hit);font-weight:700}
.f .u{color:var(--mut);word-break:break-all;font-size:11px}
.f .p{background:#08090b;padding:4px 6px;margin-top:4px;border-radius:3px;
word-break:break-all;color:#fcd34d}
.tabs{display:flex;gap:6px;padding:6px 8px;border-bottom:1px solid var(--ln)}
.bar{padding:6px 14px;border-bottom:1px solid var(--ln);color:var(--mut);font-size:12px}
</style></head><body>
<header><h1>XSS SWEEPER</h1>
<button onclick=fetchProgs()>1. Fetch programs</button>
<button class=go onclick=start()>2. Start sweep</button>
<button onclick=stop()>Stop</button>
<button onclick=allOn(true)>All on</button><button onclick=allOn(false)>All off</button>
<button onclick=topTen()>Top 10</button>
<button onclick=resetDb()>Reset</button>
<a href="/api/export/json"><button>JSON</button></a>
<a href="/api/export/csv"><button>CSV</button></a>
<span id=st style="margin-left:auto;color:var(--mut)"></span></header>
<div class=bar id=bar>idle</div>
<div id=wrap>
<div class=pane><div id=progs></div></div>
<div class=pane><div class=tabs><b style="color:var(--run)">live log</b></div>
<div id=log></div><div class=tabs><b style="color:var(--hit)">findings</b></div>
<div id=finds></div></div></div>
<script>
const $=s=>document.querySelector(s);
function note(msg,cls){const s=document.createElement('span');
s.className='l '+(cls||'warn');s.textContent=new Date().toLocaleTimeString()+' '+msg;
$('#log').appendChild(s);$('#log').scrollTop=1e9}
window.onerror=(m,f,l)=>{note('JS ERROR '+m+' @'+l,'error');return false};
window.onunhandledrejection=e=>note('PROMISE '+e.reason,'error');
async function j(u,m,b){const r=await fetch(u,{method:m||'GET',cache:'no-store',
headers:{'Content-Type':'application/json'},body:b?JSON.stringify(b):null});
if(!r.ok)throw new Error(u+' '+r.status);return r.json()}
async function fetchProgs(){$('#bar').style.color='var(--mut)';
$('#bar').textContent='fetching program list + scopes…';
try{const r=await j('/api/fetch','POST');if(!r.ok)$('#bar').textContent=r.msg}
catch(e){$('#bar').textContent='fetch failed: '+e.message}
refresh()}
async function refresh(){try{const d=await j('/api/programs');
$('#progs').innerHTML=d.map(p=>`<div class="row ${p.enabled?'on':''}" data-slug="${p.slug}">
<input type=checkbox ${p.enabled?'checked':''} onchange="tog('${p.slug}',this.checked)">
<span class=nm>${p.name||p.slug}</span>
<span class=ct style="color:${p.hosts.length?'var(--hit)':'var(--mut)'}">
${p.fetched?(p.hosts.length?p.hosts.length+' hosts':'no web scope'):'—'}</span></div>`).join('')
||'<div style="color:var(--mut);padding:10px">nothing yet — click fetch</div>'}
catch(e){$('#progs').innerHTML='<div style="color:var(--err);padding:10px">list failed: '
+e.message+'</div>'}}
async function tog(s,on){try{await j('/api/toggle','POST',{slug:s,on})}catch(e){note('toggle '+e,'error')}}
async function allOn(on){for(const r of document.querySelectorAll('#progs .row')){
const c=r.querySelector('input');if(c.checked!==on){c.checked=on;await tog(r.dataset.slug,on)}}}
async function topTen(){const rows=[...document.querySelectorAll('#progs .row')]
.filter(r=>!r.textContent.includes('no web scope')).slice(0,10);
for(const r of rows){r.querySelector('input').checked=true;await tog(r.dataset.slug,true)}
note('selected '+rows.length+' programs','run')}
async function resetDb(){if(!confirm('clear all programs and findings?'))return;
await j('/api/reset','POST');refresh();$('#finds').innerHTML=''}
async function start(){try{const r=await j('/api/start','POST');
$('#bar').textContent=r.ok?'sweeping '+r.count+' programs':'error: '+r.msg;
$('#bar').style.color=r.ok?'var(--mut)':'var(--err)'}
catch(e){$('#bar').textContent='start failed: '+e.message}}
async function stop(){await j('/api/stop','POST')}
async function finds(){try{const d=await j('/api/findings');
$('#finds').innerHTML=d.map(f=>`<div class=f><div class=t>${f.proof.toUpperCase()} · ${f.ctx}</div>
<div class=u>${f.host} · param ${f.param}</div>
<div class=p>${f.payload.replace(/</g,'&lt;')}</div>
<div class=u><a href="${f.url}" target=_blank style="color:var(--mut)">${f.url}</a></div>
<div class=u>csp: ${(JSON.parse(f.csp||'{}').notes||[]).join('; ')||'none'}</div></div>`).join('')
||'<div style="color:var(--mut);padding:10px">none yet</div>'}
catch(e){}}
const es=new EventSource('/api/logs');
es.onmessage=e=>{const d=JSON.parse(e.data);const s=document.createElement('span');
s.className='l '+d.level;s.textContent=d.msg;$('#log').appendChild(s);
$('#log').scrollTop=1e9;if(d.level==='hit')finds()};
es.onerror=()=>note('log stream reconnecting','warn');
setInterval(async()=>{try{const s=await j('/api/state');
$('#st').textContent=s.running?`RUNNING ${s.done}/${s.total} · ${s.host}`:'idle'}catch(e){}},2000);
refresh();finds();setInterval(finds,6000);setInterval(refresh,5000);
</script></body></html>"""