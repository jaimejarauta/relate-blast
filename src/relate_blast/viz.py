"""Self-contained HTML viewer (inline SVG + vanilla JS, no network, no CDN) for the exposure subgraph.

Two views, both fed by the same Cypher exposure query run in Relate:
* Blast radius: the vulnerable package in the centre, its dependent chains fanning out ring by ring to
  the projects, coloured by severity; click a node to see the chain and a candidate upgrade.
* All chains: the whole exposure subgraph as columns (project -> direct -> transitive).
"""

from __future__ import annotations

import html
import json

from . import analysis, reach
from .advisories import sev_rank
from .store import Store
from .versions import vkey

MAX_FOCUS = 14  # vulnerable packages offered as the centre of the blast view
MAX_FOCUS_PATHS = 40
MAX_DRILLS = 12  # packages offered in the incident-drill ripple
DRILL_DEFAULT = "npm:braces"


def focus_data(rows: list[dict], index: dict | None = None) -> list[dict]:
    """Per vulnerable package: rings of dependents around it, edges, paths and a candidate upgrade version.

    ``ring`` is the hop distance from the vulnerable package (0 = centre); projects are placed on the
    outermost ring. ``gates`` are the nodes sitting on every path from a project to the vulnerable
    package, i.e. the places where one upgrade can cut the whole chain.
    """
    by_pkg: dict[str, list[dict]] = {}
    for r in rows:
        by_pkg.setdefault(r["package"], []).append(r)
    out = []
    for pkg, rs in by_pkg.items():
        adv: dict[str, dict] = {}
        fix = None
        for r in rs:
            adv[r["advisory"]] = {"id": r["advisory"], "severity": r["severity"], "summary": r["summary"], "fixed": r["fixed"]}
            if r["fixed"] and (fix is None or vkey(r["fixed"]) > vkey(fix)):
                fix = r["fixed"]
        unfixed = fix is None
        reopened: list[str] = []
        if fix and index is not None:
            fix, reopened = analysis.safe_version(index, pkg, fix)
            unfixed = fix is None
        all_paths = sorted({tuple([r["project"], *r["chain"]]) for r in rs}, key=lambda p: (len(p), p))
        paths = all_paths[:MAX_FOCUS_PATHS]  # drawn; gates below use every path so a hidden bypass is not ignored
        dist: dict[str, int] = {}
        for p in paths:
            for i, n in enumerate(p):
                dist[n] = min(dist.get(n, 99), len(p) - 1 - i)
        projects = sorted({p[0] for p in paths})
        outer = max(d for n, d in dist.items() if n not in projects) + 1
        ring = {n: (outer if n in projects else d) for n, d in dist.items()}
        by_proj: dict[str, list[tuple]] = {}
        for p in all_paths:
            by_proj.setdefault(p[0], []).append(p)
        gates = {
            pr: [n for n in ps[0][1:] if all(n in q for q in ps)] for pr, ps in sorted(by_proj.items())
        }
        out.append(
            {
                "id": pkg,
                "label": pkg.split(":", 1)[-1],
                "name": pkg.split(":", 1)[-1].rsplit("@", 1)[0],
                "worst": max((a["severity"] for a in adv.values()), key=sev_rank),
                "advisories": sorted(adv.values(), key=lambda a: (-sev_rank(a["severity"]), a["id"])),
                "fix_to": None if unfixed else fix,
                "reopened_by": reopened,
                "weight": (1 + sum(1 + sev_rank(a["severity"]) for a in adv.values()) ** 0.5) * len(projects) * len(paths),
                "nodes": [{"id": n, "ring": ring[n], "project": n in projects} for n in sorted(ring)],
                "edges": sorted({(p[i], p[i + 1]) for p in paths for i in range(len(p) - 1)}),
                "paths": [list(p) for p in paths],
                "total_paths": len(all_paths),
                "projects": projects,
                "gates": gates,
            }
        )
    out.sort(key=lambda f: (-f["weight"], f["id"]))
    return out[:MAX_FOCUS]


def drill_data(store: Store, limit: int = MAX_DRILLS) -> list[dict]:
    """The most widely reached packages (plus the demo drill), each with the projects it reaches and their shortest chains."""
    ri = reach.reach_index(store)
    picks = [r["package"] for r in reach.spof(store, limit, ri)]
    if DRILL_DEFAULT not in picks:
        picks.insert(0, DRILL_DEFAULT)
    out = []
    for spec in picks:
        d = reach.drill(store, spec, ri)
        if d["projects"]:
            out.append({"id": spec, "of": d["of"], "versions": d["versions_in_graph"], "projects": [{**p, "chain": [p["project"], *p["chain"]]} for p in d["projects"]]})
    return out


TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Blast: dependency blast radius</title>
<style>
/* Terminal-grade security tool: flat ink background, hairline rules, severity is the only colour. */
:root{--bg:#101317;--bg2:#171b20;--card:#14181d;--line:#2a3038;--fg:#e4e8ec;--mut:#8b95a1;--proj:#6fb1ff;--neu:#78828e;--hl:#f2f4f6;
--LOW:#5fb7d4;--MODERATE:#d9b44a;--HIGH:#e08a45;--CRITICAL:#e5484d;
--head:"Avenir Next Condensed","Roboto Condensed","Arial Narrow",system-ui,sans-serif;--mono:ui-monospace,"SF Mono",Menlo,monospace}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:13px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;min-height:100vh;font-variant-numeric:tabular-nums}
header{padding:12px 20px 8px;display:flex;flex-wrap:wrap;gap:4px 18px;align-items:baseline;justify-content:space-between;border-bottom:1px solid var(--line)}
h1{margin:0;font:600 22px/1 var(--head);letter-spacing:.02em}header p{margin:0;color:var(--mut);font-size:12px}
.tabs{padding:0 20px;display:flex;gap:2px;border-bottom:1px solid var(--line)}.tabs button{background:none;border:0;border-bottom:2px solid transparent;color:var(--mut);padding:8px 14px 8px;cursor:pointer;font:500 14px var(--head)}
.tabs button.on{color:var(--fg);border-bottom-color:var(--fg)}
:focus-visible{outline:2px solid var(--fg);outline-offset:2px}
main{display:grid;grid-template-columns:minmax(0,1fr) 380px;gap:0 24px;padding:14px 20px 24px}
@media (max-width:900px){main{grid-template-columns:1fr}}
.card{padding:0 0 4px;overflow:auto}
aside .card{margin-bottom:18px;padding-bottom:14px;border-bottom:1px solid var(--line)}
svg{width:100%;height:auto;display:block;margin:0 auto}#g{max-height:calc(100vh - 230px);min-height:480px}text{font-size:11px;fill:var(--fg);paint-order:stroke;stroke:var(--bg);stroke-width:3px;stroke-linejoin:round}
.chips{display:flex;flex-wrap:wrap;gap:4px;margin:0 0 8px}.chip{border:1px solid var(--line);background:none;color:var(--fg);border-radius:2px;padding:2px 8px;cursor:pointer;font:12px var(--mono)}
.chip i{display:inline-block;width:7px;height:7px;margin-right:6px}.chip.on{border-color:var(--fg);background:var(--bg2)}
.edge{fill:none;stroke:#3a424c;stroke-width:1;opacity:.6}.edge.on{stroke:var(--hl);stroke-width:2;opacity:1}
.node{cursor:pointer}.node.dim{opacity:.2}.node:hover circle,.node:hover rect{stroke:#fff;stroke-width:2}
.ringlbl{font-size:10px;fill:var(--mut);stroke:none}
code,pre{font:12px var(--mono)}pre{white-space:pre-wrap;margin:0;color:var(--mut)}
h2{font:600 15px/1.2 var(--head);margin:0 0 8px;letter-spacing:.01em}
.sev{display:inline-block;padding:0 6px;border-radius:2px;font-size:11px;color:#101317;font-weight:600}
.legend{display:flex;flex-wrap:wrap;gap:4px 16px;margin:8px 0 0;color:var(--mut);font-size:12px;align-items:center}
.scale{display:inline-flex;height:8px;width:110px;vertical-align:middle}.scale i{flex:1}
.fp{width:100%;border-collapse:collapse;font-size:12px}.fp th{color:var(--mut);font-weight:400;text-align:left;padding:0 6px 4px 0;border-bottom:1px solid var(--line)}
.fp td{padding:4px 6px 4px 0;border-bottom:1px solid #20262d;vertical-align:top}.fp .n{text-align:right;padding-right:0}
.fp td:first-child b{font:600 12px var(--mono)}.fp small{display:block;color:var(--mut);font-size:11px}.fp .ver{font:12px var(--mono);white-space:nowrap}.fp .dim{color:var(--mut)}
.lead{stroke:var(--mut);stroke-width:.75;fill:none;opacity:.7}
.step{display:flex;gap:8px;align-items:flex-start;margin:0 0 2px}.step u{display:block;width:8px;height:8px;margin-top:5px;flex:none;text-decoration:none}
.step.fix{margin-top:8px;padding:8px;border:1px solid var(--line);background:var(--bg2)}
.rail{border-left:1px solid var(--line);margin-left:4px;padding-left:12px}
.hidden{display:none}
#replay{margin:0 0 8px}.pulse{fill:none;stroke:var(--hl);stroke-width:1.5}
.rip{opacity:0;transition:opacity .45s}.rip.in{opacity:1}.edge.rip.in{opacity:.8}
@media (prefers-reduced-motion:reduce){.rip{transition:none}}
.big{font:600 34px/1 var(--head);margin:0 0 4px}
</style></head><body>
<header><h1>Blast radius</h1><p>__SUBTITLE__</p></header>
<div class="tabs"><button id="t1" class="on">Blast radius</button><button id="t2">Exposure chains</button><button id="t3">Incident drill</button></div>
<main><div class="card"><div id="v1"><div class="chips" id="chips"></div><svg id="g" role="img" aria-label="Blast radius graph: vulnerable package at the centre, dependent chains fanning out to projects"></svg></div>
<div id="v2" class="hidden"><svg id="g2" role="img" aria-label="All exposure chains"></svg></div>
<div id="v3" class="hidden"><p style="margin:0 0 6px;color:var(--mut)">The __NDRILL__ packages that most projects reach. For any other package run <code>blast drill PACKAGE</code>.</p><div class="chips" id="chips3"></div><button class="chip" id="replay">&#8635; replay</button><svg id="g3" role="img" aria-label="Incident drill: a package at the centre, the ripple of dependents spreading out to every project that reaches it"></svg></div>
<div class="legend"><span>Severity <span class="scale"><i style="background:var(--LOW)"></i><i style="background:var(--MODERATE)"></i><i style="background:var(--HIGH)"></i><i style="background:var(--CRITICAL)"></i></span> low to critical</span>
<span><span style="color:var(--proj)">&#9632;</span> project</span><span><span style="color:var(--neu)">&#9679;</span> package on a chain</span><span>node size = advisories</span><span>click a node: chain and upgrade path</span></div></div>
<aside><div class="card"><h2 id="dt">Upgrade path</h2><div id="detail">Click a project or a package on the graph.</div></div>
<div class="card"><h2>Fix plan (greedy cover)</h2><div id="plan"></div></div>
<div class="card"><h2>Cypher behind this view</h2><pre>__CYPHER__</pre></div></aside></main>
<script>
const D=__DATA__,NS='http://www.w3.org/2000/svg',SEV=['LOW','MODERATE','HIGH','CRITICAL'];
const col=s=>s==='CRITICAL'?'var(--CRITICAL)':s==='HIGH'?'var(--HIGH)':(s==='MODERATE'||s==='MEDIUM')?'var(--MODERATE)':s==='LOW'?'var(--LOW)':'var(--neu)';
const rk=s=>({CRITICAL:3,HIGH:2,MODERATE:1,MEDIUM:1,LOW:0})[s]??-1;
const short=id=>id.split(':').slice(-1)[0];
const el=(t,a,p)=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);if(p)p.appendChild(e);return e};
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const H=new URLSearchParams(location.hash.slice(1));
/* ---------- tab switch ---------- */
let act='1';const saved={};
function tab(n){saved[act]=[dt.textContent,detail.innerHTML];act=n; /* each tab keeps its own side panel */
  ['1','2','3'].forEach(i=>{document.getElementById('v'+i).classList.toggle('hidden',i!==n);document.getElementById('t'+i).classList.toggle('on',i===n)});
  if(saved[n]){dt.textContent=saved[n][0];detail.innerHTML=saved[n][1]}else if(n==='2'){dt.textContent='Exposure chains';detail.textContent='Click a project or a package on the graph.'}}
t1.onclick=()=>tab('1');t2.onclick=()=>tab('2');t3.onclick=()=>{tab('3');if(!drilled)drawDrill(0)};
/* ---------- blast radius (radial) ---------- */
const g=document.getElementById('g'),VB=720,C=VB/2;let cur=null,sel=null;
function layout(f){
  /* radial tree: the centre's dependents split the circle; each node's sector is shared among the dependents hanging off it */
  const rg={};f.nodes.forEach(n=>rg[n.id]=n);
  const inner={};f.edges.forEach(([a,b])=>{if(rg[b].ring<rg[a].ring)(inner[a]=inner[a]||[]).push(b)});
  const kids={};f.nodes.forEach(n=>{if(n.project||n.ring===0)return;const ps=(inner[n.id]||[]).slice().sort();const p=ps[0];if(p!==undefined)(kids[p]=kids[p]||[]).push(n.id)});
  const wt={},W=id=>wt[id]||(wt[id]=Math.max(1,(kids[id]||[]).reduce((s,c)=>s+W(c),0)));
  const ang={},span=(id,a0,a1)=>{ang[id]=(a0+a1)/2;let a=a0;(kids[id]||[]).sort().forEach(c=>{const w=(a1-a0)*W(c)/W(id);span(c,a,a+w);a+=w})};
  span(f.id,f.a0??-Math.PI/2,f.a0===undefined?1.5*Math.PI:f.a0+f.sweep);
  const pa={};f.projects.forEach(pr=>{let x=0,y=0;f.edges.forEach(([a,b])=>{if(a===pr){x+=Math.cos(ang[b]);y+=Math.sin(ang[b])}});pa[pr]=Math.atan2(y,x)});
  const k=Math.max(...f.nodes.filter(n=>!n.project).map(n=>n.ring)),R={};
  const r0=78,r1=C-92;for(let i=1;i<=k;i++)R[i]=k===1?r0+(r1-r0)/2:r0+(r1-r0)*(i-1)/(k-1);
  const Rp=C-62,pos={};
  f.projects.forEach(pr=>ang[pr]=pa[pr]);
  const byRing={};f.nodes.forEach(n=>{if(n.ring)(byRing[n.ring]=byRing[n.ring]||[]).push(n)});
  Object.entries(byRing).forEach(([r,ns])=>{ns.sort((a,b)=>ang[a.id]-ang[b.id]);const gap=26/(n0=>n0.project?Rp:R[r])(ns[0]);
    for(let it=0;it<40;it++){for(let i=1;i<ns.length;i++){const d=ang[ns[i].id]-ang[ns[i-1].id];if(d<gap){const m=(gap-d)/2;ang[ns[i].id]+=m;ang[ns[i-1].id]-=m}}}});
  f.nodes.forEach(n=>{if(n.ring===0){pos[n.id]=[C,C];return}const r=n.project?Rp:R[n.ring];pos[n.id]=[C+r*Math.cos(ang[n.id]),C+r*Math.sin(ang[n.id])]});
  return{pos,R,Rp,ang,k};
}
function nodeSev(id){return D.nsev[id]||null}
function drawFocus(i){
  cur=D.focus[i];sel=null;g.innerHTML='';g.setAttribute('viewBox',`0 0 ${VB} ${VB}`);
  document.querySelectorAll('.chip').forEach((c,j)=>c.classList.toggle('on',j===i));
  const f=cur,L=layout(f),P=L.pos,wc=col(f.worst);
  for(let r=1;r<=L.k;r++){el('circle',{cx:C,cy:C,r:L.R[r],fill:'none',stroke:'#262d36','stroke-dasharray':'2 5'},g);
    const t=el('text',{x:C+4,y:C-L.R[r]-3,class:'ringlbl'},g);t.textContent=r+(r===1?' hop':' hops')}
  el('circle',{cx:C,cy:C,r:L.Rp,fill:'none',stroke:'#262d36'},g);
  const eg=el('g',{},g),edges=f.edges.map(([a,b])=>{ // a depends on b: draw from b (inner) to a (outer) so the blast flows outward
    const[x1,y1]=P[b],[x2,y2]=P[a],mx=(x1+x2)/2+(C-(x1+x2)/2)*.12,my=(y1+y2)/2+(C-(y1+y2)/2)*.12;
    return{a,b,e:el('path',{class:'edge',d:`M${x1},${y1} Q${mx},${my} ${x2},${y2}`},eg)}});
  const nodes={},labels=[];f.nodes.forEach(n=>{const[x,y]=P[n.id],gg=el('g',{class:'node',transform:`translate(${x},${y})`},g),s=nodeSev(n.id);
    const adv=D.nadv[n.id]||0,isC=n.ring===0;
    if(n.project){el('rect',{x:-8,y:-8,width:16,height:16,rx:3,fill:'var(--proj)'},gg)}
    else if(isC){el('circle',{r:22,fill:wc,stroke:'#fff','stroke-width':2},gg);const t=el('text',{y:4,'text-anchor':'middle',style:'font-weight:700;font-size:13px;fill:#0b0f17;stroke:none'},gg);t.textContent=f.advisories.length}
    else el('circle',{r:s?Math.min(5+Math.sqrt(adv)*1.6,13):5,fill:s?col(s):'var(--neu)'},gg);
    if(!isC){const a=Math.atan2(y-C,x-C),right=Math.cos(a)>=-.05,txt=n.project?n.id:short(n.id)+(adv?`  (${adv})`:''),off=n.project?15:11;
      const t=el('text',{x:(right?1:-1)*off,y:4,'text-anchor':right?'start':'end',style:n.project?'font-weight:700;font-size:12px':''},gg);t.textContent=txt;
      labels.push({gg,t,x,y,right,off,dy:0,w:txt.length*(n.project?7:5.8)+4})}
    else{const t=el('text',{y:40,'text-anchor':'middle',style:'font-weight:700;font-size:12px'},gg);t.textContent=f.label}
    gg.addEventListener('click',()=>pick(n.id));nodes[n.id]={n,gg}});
  spread(labels);cur._ui={edges,nodes};
  const first=f.nodes.find(n=>n.id===H.get('sel'))?H.get('sel'):null;
  if(first)pick(first);else summary();
}
/* push overlapping labels apart vertically (both move half the overlap) and tie displaced ones to their node with a leader line */
function spread(L){
  const box=l=>{const x0=l.right?l.x+l.off:l.x-l.off-l.w,y0=l.y+l.dy-10;return{x0,x1:x0+l.w,y0,y1:y0+15}};
  for(let it=0;it<80;it++){let moved=false;L.sort((a,b)=>a.y+a.dy-b.y-b.dy);
    for(let i=0;i<L.length;i++)for(let j=i+1;j<L.length;j++){const p=box(L[i]),q=box(L[j]);
      if(p.x0<q.x1&&q.x0<p.x1&&p.y0<q.y1&&q.y0<p.y1){const m=(Math.min(p.y1,q.y1)-Math.max(p.y0,q.y0))/2+.5;
        if(L[i].y+L[i].dy<=L[j].y+L[j].dy){L[i].dy-=m;L[j].dy+=m}else{L[i].dy+=m;L[j].dy-=m}moved=true}}
    L.forEach(l=>{const p=box(l);L.forEach(o=>{ // other nodes' dots are obstacles too: step the label away, 2px at a time
      if(o!==l&&p.x0<o.x+7&&o.x-7<p.x1&&p.y0<o.y+7&&o.y-7<p.y1){l.dy+=l.y+l.dy>=o.y?2:-2;moved=true}})});
    if(!moved)break}
  L.forEach(l=>{if(Math.abs(l.dy)<3)return;const sx=l.right?1:-1;l.t.setAttribute('y',4+l.dy);
    const ln=el('path',{class:'lead',d:`M${sx*5},0 L${sx*(l.off-3)},${l.dy-3}`});l.gg.insertBefore(ln,l.t)});
}
function setHL(pathsOn){
  const ek=new Set(),nk=new Set();pathsOn.forEach(p=>{p.forEach(n=>nk.add(n));for(let i=0;i<p.length-1;i++)ek.add(p[i]+'>'+p[i+1])});
  cur._ui.edges.forEach(x=>x.e.setAttribute('class','edge'+(ek.has(x.a+'>'+x.b)?' on':'')));
  Object.values(cur._ui.nodes).forEach(o=>o.gg.setAttribute('class','node'+(!pathsOn.length||nk.has(o.n.id)?'':' dim')));
}
function summary(){
  setHL([]);const f=cur;dt.textContent='Blast radius of '+f.label;
  detail.innerHTML=`<p><span class="sev" style="background:${col(f.worst)}">${esc(f.worst)}</span> ${f.advisories.length} advisories, reaches <b>${f.projects.length}</b> project(s) over ${f.total_paths} chain(s).</p>
  <p>${f.fix_to?`Candidate upgrade for all of them: <b>${esc(f.name)} @ ${esc(f.fix_to)}</b>${f.reopened_by&&f.reopened_by.length?' (an advisory reopens lower versions: '+f.reopened_by.map(esc).join(', ')+')':''}.`:'No known safe version: at least one advisory has no released fix, or reopens every candidate.'}</p>
  <ul style="padding-left:16px;margin:6px 0">`+f.advisories.slice(0,6).map(a=>`<li><span class="sev" style="background:${col(a.severity)}">${esc(a.severity)}</span> ${esc(a.id)}<br><span style="color:var(--mut)">${esc((a.summary||'').length>90?(a.summary||'').slice(0,88).replace(/\s+\S*$/,'')+'…':(a.summary||''))}</span></li>`).join('')+(f.advisories.length>6?`<li>... ${f.advisories.length-6} more</li>`:'')+'</ul><p style="color:var(--mut)">Click a project to see its chain and the upgrade path.</p>';
}
function pick(id){
  const f=cur,on=f.paths.filter(p=>p.includes(id));setHL(on);sel=id;
  if(id===f.id){summary();return}
  dt.textContent='Upgrade path';
  const proj=on.map(p=>p[0]).filter((v,i,a)=>a.indexOf(v)===i),p0=on.slice().sort((a,b)=>a.length-b.length)[0];
  const chain=p0;
  let h=`<p style="margin:0 0 8px">${on.length} ${on.length==1?'chain':'chains'} from ${proj.map(esc).join(', ')} to <code>${esc(short(id))}</code>. Shortest:</p><div class="rail">`+
   chain.map((n,i)=>`<div class="step"><u style="background:${i===0?'var(--proj)':i===chain.length-1?col(f.worst):'var(--neu)'}"></u><span><code>${esc(i?short(n):n)}</code>${i===chain.length-1?' <span class="sev" style="background:'+col(f.worst)+'">'+esc(f.worst)+'</span>':''}</span></div>`).join('')+'</div>';
  const pr=p0[0],gates=(f.gates[pr]||[]).filter(n=>n!==f.id);
  h+=`<div class="step fix"><span><b>Candidate fix:</b> ${f.fix_to?`upgrade <code>${esc(f.name)}</code> to <b>${esc(f.fix_to)}</b>; addresses ${f.advisories.length} advisories in ${f.projects.map(esc).join(', ')} in this snapshot.`:'no safe known version for every advisory; replace or pin around <code>'+esc(f.label)+'</code>.'}
  ${gates.length?`<br><span style="color:var(--mut)">Every chain from <b>${esc(pr)}</b> runs through ${gates.map(n=>'<code>'+esc(short(n))+'</code>').join(', ')}: upgrading one of them cuts the exposure if its new release drops the vulnerable version.</span>`:''}</span></div>`;
  detail.innerHTML=h;
}
const chips=document.getElementById('chips');
D.focus.forEach((f,i)=>{const b=document.createElement('button');b.className='chip';b.innerHTML=`<i style="background:${col(f.worst)}"></i>${esc(f.label)} (${f.advisories.length})`;b.onclick=()=>{H.delete('sel');drawFocus(i)};chips.appendChild(b)});
/* ---------- all chains (columns) ---------- */
(function(){const svg=document.getElementById('g2'),cols={};D.nodes.forEach(n=>{(cols[n.col]=cols[n.col]||[]).push(n)});
 const nc=Math.max(...Object.keys(cols).map(Number))+1,CW=230,RH=26,PAD=20,rows=Math.max(...Object.values(cols).map(c=>c.length));
 const W=PAD*2+CW*nc,Hh=PAD*2+RH*rows;svg.setAttribute('viewBox',`0 0 ${W} ${Hh}`);const pos={};
 Object.entries(cols).forEach(([c,ns])=>{ns.sort((a,b)=>a.label.localeCompare(b.label));ns.forEach((n,i)=>{pos[n.id]=[PAD+CW*c+8,PAD+RH*i+RH/2]})});
 const edges=D.edges.map(([a,b])=>{const[x1,y1]=pos[a],[x2,y2]=pos[b];return{a,b,e:el('path',{class:'edge',d:`M${x1+6},${y1} C${x1+CW/2},${y1} ${x2-CW/2+40},${y2} ${x2-6},${y2}`},svg)}});
 const nodes={};D.nodes.forEach(n=>{const[x,y]=pos[n.id],gg=el('g',{class:'node',transform:`translate(${x},${y})`},svg),s=n.sev;
  if(n.kind==='project')el('rect',{x:-7,y:-7,width:14,height:14,fill:'var(--proj)'},gg);else el('circle',{r:n.adv?Math.min(5+Math.sqrt(n.adv)*1.4,13):5,fill:s?col(s):'var(--neu)'},gg);
  const t=el('text',{x:16,y:4},gg);t.textContent=n.label+(n.adv?`  (${n.adv})`:'');gg.addEventListener('click',()=>pick2(n.id));nodes[n.id]={n,gg}});
 function pick2(id){const onp=D.paths.filter(p=>p.includes(id)),inn=new Set(onp.flat()),ek=new Set();onp.forEach(p=>{for(let i=0;i<p.length-1;i++)ek.add(p[i]+'>'+p[i+1])});
  edges.forEach(x=>x.e.setAttribute('class','edge'+(ek.has(x.a+'>'+x.b)?' on':'')));Object.values(nodes).forEach(o=>o.gg.setAttribute('class','node'+(inn.has(o.n.id)?'':' dim')));
  dt.textContent=nodes[id].n.label;detail.innerHTML=`<p>${onp.length} path(s) through this node:</p><pre>`+onp.slice(0,8).map(p=>esc(p.join(' -> '))).join('\n')+'</pre>'}
})();
const SV={CRITICAL:'CRIT',HIGH:'HIGH',MODERATE:'MOD',MEDIUM:'MOD',LOW:'LOW'},ROLE={'direct dependency':'direct dep','transitive parent':'parent'};
const pnote=t=>`<p style="margin:0 0 6px;color:var(--mut)">${t}</p>`;
document.getElementById('plan').innerHTML=(D.n_steps>D.plan.length?pnote(`Showing ${D.plan.length} of ${D.n_steps} steps.`):'')+(D.uncovered&&D.plan.length?pnote(`${D.uncovered} exposure(s) are not covered by any step.`):'')+(D.plan.length?
 `<table class="fp"><tr><th>Package</th><th>Sev</th><th>Upgrade to</th><th class="n" title="exposures covered; downstream ones are unverified">Covers</th></tr>`+D.plan.map(s=>{const v=s.package.split('@').pop(),nm=short(s.package).slice(0,short(s.package).lastIndexOf('@'));
  return `<tr title="${esc(s.role)}: ${s.own} own, ${s.downstream} downstream (unverified)"><td><b>${esc(nm)}</b><small>${esc(v)} in ${s.projects.map(esc).join(', ')}</small></td><td><span class="sev" style="background:${col(s.worst)}">${SV[s.worst]||esc(s.worst)}</span></td><td class="ver${s.upgrade_to?'':' dim'}">${s.upgrade_to?esc(s.upgrade_to):esc(ROLE[s.role]||s.role)}</td><td class="n">${s.own+s.downstream}</td></tr>`}).join('')+'</table>'
 :(D.uncovered?'<p>No safe upgrade known: '+D.uncovered+' exposure(s) are not covered by any step.</p>':'<p>No exposure found.</p>'));
if(D.focus.length)drawFocus(Math.max(0,Math.min(Math.floor(+H.get('focus'))||0,D.focus.length-1)));else g.innerHTML='<text x="20" y="40">No exposure found.</text>';
/* ---------- incident drill (ripple) ---------- */
const g3=document.getElementById('g3');let drilled=false,timers=[],curD=0;
function drillView(d){
  /* chains run project -> ... -> package; the package becomes the centre, ring = hops from it, projects on the outer ring */
  const nodes={},edges=new Set();
  d.projects.forEach(p=>{const n=p.chain.length;p.chain.forEach((id,i)=>{const nid=i===n-1?d.id:id;nodes[nid]=nodes[nid]||{id:nid,ring:n-1-i,project:i===0};nodes[nid].ring=Math.min(nodes[nid].ring,n-1-i);
    if(i<n-1)edges.add(id+'>'+(i+1===n-1?d.id:p.chain[i+1]))})});
  const ps=d.projects.map(p=>p.project),outer=Math.max(0,...Object.values(nodes).filter(n=>!n.project).map(n=>n.ring))+1;
  Object.values(nodes).forEach(n=>{if(n.project)n.ring=outer});
  return{a0:-Math.PI,sweep:Math.PI,id:d.id,projects:ps,nodes:Object.values(nodes),edges:[...edges].map(e=>e.split('>')),outer};
}
function drawDrill(i){
  drilled=true;curD=i;timers.forEach(clearTimeout);timers=[];g3.innerHTML='';g3.setAttribute('viewBox',`0 0 ${VB} ${VB}`);
  const d=D.drills[i];if(!d)return;
  document.querySelectorAll('#chips3 .chip').forEach((c,j)=>c.classList.toggle('on',j===i));
  const f=drillView(d),L=layout(f),P=L.pos,still=matchMedia('(prefers-reduced-motion:reduce)').matches||H.has('still'),step=still?0:650;
  const at=(r,e)=>{e.setAttribute('class',(e.getAttribute('class')||'')+' rip');if(still)e.classList.add('in');else timers.push(setTimeout(()=>e.classList.add('in'),r*step))};
  for(let r=1;r<=L.k;r++)el('circle',{cx:C,cy:C,r:L.R[r],fill:'none',stroke:'#262d36','stroke-dasharray':'2 5'},g3);
  el('circle',{cx:C,cy:C,r:L.Rp,fill:'none',stroke:'#262d36'},g3);
  const eg=el('g',{},g3);
  f.edges.forEach(([a,b])=>{const[x1,y1]=P[b],[x2,y2]=P[a],mx=(x1+x2)/2+(C-(x1+x2)/2)*.12,my=(y1+y2)/2+(C-(y1+y2)/2)*.12;
    at(f.nodes.find(n=>n.id===a).ring,el('path',{class:'edge',d:`M${x1},${y1} Q${mx},${my} ${x2},${y2}`},eg))});
  const labels=[];
  f.nodes.forEach(n=>{const[x,y]=P[n.id],gg=el('g',{class:'node',transform:`translate(${x},${y})`},g3),isC=n.ring===0;
    if(n.project)el('rect',{x:-8,y:-8,width:16,height:16,rx:3,fill:'var(--proj)'},gg);
    else if(isC){el('circle',{r:22,fill:'var(--CRITICAL)',stroke:'#fff','stroke-width':2},gg);const t=el('text',{y:4,'text-anchor':'middle',style:'font-weight:700;font-size:13px;fill:#0b0f17;stroke:none'},gg);t.textContent=f.projects.length}
    else el('circle',{r:5,fill:'var(--neu)'},gg);
    if(isC){const t=el('text',{y:40,'text-anchor':'middle',style:'font-weight:700;font-size:12px'},gg);t.textContent=short(f.id)}
    else{const a=Math.atan2(y-C,x-C),right=Math.cos(a)>=-.05,txt=n.project?n.id:short(n.id),off=n.project?15:11;
      const t=el('text',{x:(right?1:-1)*off,y:4,'text-anchor':right?'start':'end',style:n.project?'font-weight:700;font-size:12px':''},gg);t.textContent=txt;
      labels.push({gg,t,x,y,right,off,dy:0,w:txt.length*(n.project?7:5.8)+4})}
    if(!isC)at(n.ring,gg);
    gg.addEventListener('click',()=>{const pr=d.projects.filter(p=>p.chain.includes(n.id)||n.id===d.id);if(pr.length)chains(d,pr)})});
  spread(labels);
  /* the ripple: an expanding ring from the package, one beat per hop */
  if(!still)for(let r=1;r<=L.k+1;r++){const rr=r<=L.k?L.R[r]:L.Rp;timers.push(setTimeout(()=>{const c=el('circle',{class:'pulse',cx:C,cy:C,r:6},g3),t0=performance.now();
    (function fr(t){const k=Math.max(0,Math.min(1,(t-t0)/step));c.setAttribute('r',6+(rr-6)*k);c.setAttribute('opacity',1-k);if(k<1)requestAnimationFrame(fr);else c.remove()})(t0)},(r-1)*step))}
  chains(d,d.projects);
}
function chains(d,pr){
  dt.textContent='Incident drill';const all=pr.length===d.projects.length;
  detail.innerHTML=`<p class="big">${d.projects.length} of ${d.of}</p><p style="margin:0 0 8px">projects reach <code>${esc(d.id)}</code> if it were compromised${d.versions.length?` (versions in the graph: ${d.versions.map(esc).join(', ')})`:''}.</p>
  <p style="margin:0 0 6px;color:var(--mut)">${all?'Shortest chain from each project:':'Shortest chain:'}</p>`+pr.map(p=>`<div class="rail" style="margin-bottom:8px">`+p.chain.map((n,i)=>`<div class="step"><u style="background:${i===0?'var(--proj)':i===p.chain.length-1?'var(--CRITICAL)':'var(--neu)'}"></u><span><code>${esc(i?short(n):n)}</code></span></div>`).join('')+`<div style="color:var(--mut);font-size:11px">${p.hops===0?'direct dependency':p.hops+' hop'+(p.hops==1?'':'s')+' down'}</div></div>`).join('');
}
D.drills.forEach((d,i)=>{const b=document.createElement('button');b.className='chip';b.innerHTML=`<i style="background:var(--CRITICAL)"></i>${esc(short(d.id))} (${d.projects.length}/${d.of})`;b.onclick=()=>drawDrill(i);chips3.appendChild(b)});
replay.onclick=()=>drawDrill(curD);
if(H.get('tab')==='2')tab('2');
if(H.get('tab')==='3'){tab('3');drawDrill(Math.max(0,D.drills.findIndex(d=>d.id===H.get('drill'))))}
</script></body></html>
"""


def _columns(rows: list[dict], adv: dict, max_nodes: int) -> dict:
    paths: set[tuple] = {tuple([r["project"], *r["chain"]]) for r in rows}
    worst: dict[tuple, int] = {}
    for r in rows:
        k = (r["project"], *r["chain"])
        worst[k] = max(worst.get(k, 0), sev_rank(r["severity"]))
    ordered = sorted(paths, key=lambda p: (-worst[p], len(p), p))
    keep: list[tuple] = []
    seen_nodes: set[str] = set()
    for p in ordered:
        if len(seen_nodes | set(p)) > max_nodes:
            continue
        keep.append(p)
        seen_nodes |= set(p)
    col: dict[str, int] = {}
    for p in keep:
        for i, n in enumerate(p):
            col[n] = max(col.get(n, 0), i)
    nodes = []
    for n in sorted(seen_nodes):
        a = adv.get(n, {})
        nodes.append(
            {
                "id": n,
                "label": n if col[n] == 0 else n.split(":", 1)[-1],
                "kind": "project" if col[n] == 0 else "package",
                "col": col[n],
                "adv": len(a),
                "sev": max(a.values(), key=sev_rank) if a else None,
            }
        )
    edges = sorted({(p[i], p[i + 1]) for p in keep for i in range(len(p) - 1)})
    return {"nodes": nodes, "edges": edges, "paths": [list(p) for p in keep], "total_paths": len(paths)}


def build(store: Store, project: str | None = None, min_severity: str | None = None, max_nodes: int = 120) -> str:
    with store.snapshot():
        return _build(store, project, min_severity, max_nodes)


def _build(store: Store, project: str | None, min_severity: str | None, max_nodes: int) -> str:
    rows = analysis.exposure(store, project, min_severity)
    adv: dict[str, dict[str, str]] = {}
    for r in rows:
        adv.setdefault(r["package"], {})[r["advisory"]] = r["severity"]
    cols = _columns(rows, adv, max_nodes)
    full_plan = analysis.fix_plan(store, project, min_severity)
    plan = full_plan["steps"][:8]
    index = analysis.advisory_index(store)
    data = {
        **{k: cols[k] for k in ("nodes", "edges", "paths")},
        "plan": plan,
        "uncovered": full_plan["uncovered"],
        "n_steps": len(full_plan["steps"]),
        "focus": focus_data(rows, index),
        "drills": drill_data(store),
        "nadv": {k: len(v) for k, v in adv.items()},
        "nsev": {k: max(v.values(), key=sev_rank) for k, v in adv.items()},
    }
    chains = len({(r["project"], tuple(r["chain"])) for r in rows})
    sub = (f"{len(rows)} advisory-path matches over {chains} chains" + (f" in {project}" if project else " across all projects") +
           f". Radial view: {min(MAX_FOCUS, len(adv))} of {len(adv)} vulnerable packages, up to {MAX_FOCUS_PATHS} chains each.")
    return (
        TEMPLATE.replace("__SUBTITLE__", html.escape(sub))
        .replace("__CYPHER__", analysis.EXPOSURE_CYPHER.strip().replace("<", "&lt;"))
        .replace("__NDRILL__", str(len(data["drills"])))
        .replace("__DATA__", json.dumps(data).replace("<", "\\u003c"))
    )
