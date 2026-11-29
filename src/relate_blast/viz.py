"""Self-contained HTML viewer (inline SVG + JS, no network) for the exposure subgraph."""

from __future__ import annotations

import json

from . import analysis
from .advisories import sev_rank
from .store import Store
from .versions import vkey

TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Blast: dependency blast radius</title>
<style>
:root{--bg:#f7f8fa;--fg:#14181f;--mut:#5b6573;--card:#fff;--line:#c9d0da;--proj:#1f6feb;--pkg:#8b95a5;--bad:#d1242f;--warn:#e08a00;--ok:#1a7f37;--hl:#7a3ff2}
@media (prefers-color-scheme:dark){:root{--bg:#0f1319;--fg:#e6eaf0;--mut:#98a2b3;--card:#171c24;--line:#2d3542;--proj:#58a6ff;--pkg:#6b7686;--bad:#ff6b6b;--warn:#f0a63a;--ok:#56d364;--hl:#b392f7}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif}
header{padding:14px 16px;border-bottom:1px solid var(--line)}h1{margin:0;font-size:18px}header p{margin:2px 0 0;color:var(--mut)}
main{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:12px;padding:12px 16px}
@media (max-width:860px){main{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px;overflow:auto}
svg{width:100%;height:auto;display:block}text{font-size:11px;fill:var(--fg)}
.edge{stroke:var(--line);stroke-width:1.2;fill:none}.edge.on{stroke:var(--hl);stroke-width:2.4}
.node{cursor:pointer}.node.dim{opacity:.25}
code,pre{font:12px ui-monospace,Menlo,monospace}pre{white-space:pre-wrap;margin:0;color:var(--mut)}
h2{font-size:13px;margin:0 0 8px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut)}
.sev{display:inline-block;padding:0 6px;border-radius:9px;font-size:11px;color:#fff}
.CRITICAL,.HIGH{background:var(--bad)}.MODERATE,.MEDIUM{background:var(--warn)}.LOW,.UNKNOWN{background:var(--pkg)}
ol{padding-left:18px;margin:0}li{margin:4px 0}.legend span{margin-right:12px}
</style></head><body>
<header><h1>Blast: dependency blast radius</h1>
<p>__SUBTITLE__ Click a node to light up every path through it.</p></header>
<main><div class="card"><svg id="g" role="img" aria-label="Dependency exposure graph"></svg>
<p class="legend"><span style="color:var(--proj)">&#9632; project</span><span style="color:var(--pkg)">&#9632; package</span><span style="color:var(--bad)">&#9679; vulnerable (size = advisories)</span></p></div>
<aside><div class="card" style="margin-bottom:12px"><h2>Fix plan (greedy cover)</h2><ol id="plan"></ol></div>
<div class="card"><h2 id="dt">Details</h2><div id="detail">Select a node.</div>
<h2 style="margin-top:14px">Cypher behind this view</h2><pre>__CYPHER__</pre></div></aside></main>
<script>
const D=__DATA__;
const svg=document.getElementById('g'),NS='http://www.w3.org/2000/svg';
const cols={};D.nodes.forEach(n=>{(cols[n.col]=cols[n.col]||[]).push(n)});
const nc=Math.max(...Object.keys(cols).map(Number))+1,CW=230,RH=26,PAD=20;
const rows=Math.max(...Object.values(cols).map(c=>c.length));
const W=PAD*2+CW*nc,H=PAD*2+RH*rows;svg.setAttribute('viewBox',`0 0 ${W} ${H}`);
const pos={};Object.entries(cols).forEach(([c,ns])=>{ns.sort((a,b)=>a.label.localeCompare(b.label));ns.forEach((n,i)=>{pos[n.id]=[PAD+CW*c+8,PAD+RH*i+RH/2]})});
const el=(t,a,p)=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);(p||svg).appendChild(e);return e};
const edges=D.edges.map(([a,b])=>{const[x1,y1]=pos[a],[x2,y2]=pos[b];const e=el('path',{class:'edge',d:`M${x1+6},${y1} C${x1+CW/2},${y1} ${x2-CW/2+40},${y2} ${x2-6},${y2}`});return{a,b,e}});
const nodes={};D.nodes.forEach(n=>{const[x,y]=pos[n.id];const g=el('g',{class:'node',transform:`translate(${x},${y})`});
 const bad=n.adv>0,r=n.kind==='project'?7:bad?Math.min(5+Math.sqrt(n.adv)*1.4,13):5;
 const c=n.kind==='project'?'var(--proj)':bad?'var(--bad)':'var(--pkg)';
 if(n.kind==='project')el('rect',{x:-7,y:-7,width:14,height:14,fill:c},g);else el('circle',{r,fill:c},g);
 const t=el('text',{x:16,y:4},g);t.textContent=n.label+(bad?`  (${n.adv})`:'');
 g.addEventListener('click',()=>pick(n.id));nodes[n.id]={n,g}});
function pick(id){const onp=D.paths.filter(p=>p.includes(id)),inn=new Set(onp.flat());
 const ek=new Set();onp.forEach(p=>{for(let i=0;i<p.length-1;i++)ek.add(p[i]+'>'+p[i+1])});
 edges.forEach(x=>x.e.setAttribute('class','edge'+(ek.has(x.a+'>'+x.b)?' on':'')));
 Object.values(nodes).forEach(o=>o.g.setAttribute('class','node'+(inn.has(o.n.id)?'':' dim')));
 const n=nodes[id].n;document.getElementById('dt').textContent=n.label;
 let h=`<p><code>${n.id}</code></p>`;
 if(n.advisories&&n.advisories.length){h+=`<p>${n.advisories.length} advisories (fixed in &ge; <b>${n.fix_to||'n/a'}</b>)</p><ul style="padding-left:16px">`+
  n.advisories.slice(0,12).map(a=>`<li><span class="sev ${a.severity}">${a.severity}</span> ${a.id}<br><span style="color:var(--mut)">${a.summary||''}</span></li>`).join('')+
  (n.advisories.length>12?`<li>... ${n.advisories.length-12} more</li>`:'')+'</ul>'}
 h+=`<p>${onp.length} path(s) through this node:</p><pre>`+onp.slice(0,8).map(p=>p.join(' -> ')).join('\n')+'</pre>';
 document.getElementById('detail').innerHTML=h}
document.getElementById('plan').innerHTML=D.plan.map(s=>`<li><b>${s.package}</b> <span class="sev ${s.worst}">${s.worst}</span><br>${s.role}${s.upgrade_to?', upgrade to &ge; '+s.upgrade_to:''}: clears ${s.clears} exposure(s) in ${s.projects.join(', ')}</li>`).join('')||'<li>No exposure found.</li>';
</script></body></html>
"""


def build(store: Store, project: str | None = None, min_severity: str | None = None, max_nodes: int = 120) -> str:
    rows = analysis.exposure(store, project, min_severity)
    adv: dict[str, dict] = {}
    for r in rows:
        a = adv.setdefault(r["package"], {"list": {}, "fix": None})
        a["list"][r["advisory"]] = {"id": r["advisory"], "severity": r["severity"], "summary": r["summary"]}
        if r["fixed"] and (a["fix"] is None or vkey(r["fixed"]) > vkey(a["fix"])):
            a["fix"] = r["fixed"]
    paths: set[tuple] = {tuple([r["project"], *r["chain"]]) for r in rows}
    # keep the worst paths if the picture would be unreadable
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
        is_proj = col[n] == 0
        a = adv.get(n, {"list": {}, "fix": None})
        nodes.append(
            {
                "id": n,
                "label": n if is_proj else n.split(":", 1)[-1],
                "kind": "project" if is_proj else "package",
                "col": col[n],
                "adv": len(a["list"]),
                "fix_to": a["fix"],
                "advisories": sorted(a["list"].values(), key=lambda x: -sev_rank(x["severity"])),
            }
        )
    edges = sorted({(p[i], p[i + 1]) for p in keep for i in range(len(p) - 1)})
    plan = analysis.fix_plan(store, project, min_severity)["steps"][:8]
    data = {"nodes": nodes, "edges": edges, "paths": [list(p) for p in keep], "plan": plan}
    sub = f"{len(rows)} exposure paths" + (f" in {project}" if project else " across all projects") + (
        f" (showing {len(keep)} of {len(paths)} distinct chains)" if len(keep) < len(paths) else ""
    ) + "."
    return (
        TEMPLATE.replace("__SUBTITLE__", sub)
        .replace("__CYPHER__", analysis.EXPOSURE_CYPHER.strip().replace("<", "&lt;"))
        .replace("__DATA__", json.dumps(data).replace("<", "\\u003c"))
    )
