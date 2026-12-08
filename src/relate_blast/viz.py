"""Self-contained HTML viewer (inline SVG + vanilla JS, no network, no CDN) for the exposure subgraph.

Two views, both fed by the same Cypher exposure query run in Relate:
* Blast radius: the vulnerable package in the centre, its dependent chains fanning out ring by ring to
  the projects, coloured by severity; click a node to see the chain and a candidate upgrade.
* All chains: the whole exposure subgraph as columns (project -> direct -> transitive).
"""

from __future__ import annotations

import html
import json

from . import advisories, analysis, ingest, reach
from .advisories import sev_rank
from .store import Store
from .versions import vkey

MAX_FOCUS = 14  # vulnerable packages offered as the centre of the blast view
MAX_FOCUS_PATHS = 40
MAX_DRILLS = 12  # packages offered in the incident-drill ripple
DRILL_DEFAULT = "npm:braces"
# advisories known to be newer than data/osv-snapshot.json that cover a target the plan calls clean (docs/REFERENCE.md "Sample output")
NEWER = {"npm:lodash@4.18.0": {"note": "GHSA-f23m-r3pf-42rh, newer than the snapshot, also covers 4.18.0: the fix for it is 4.18.1", "fix": "4.18.1"}}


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
            if r["fixed"] and (fix is None or vkey(r["fixed"], pkg.split(":", 1)[0]) > vkey(fix, pkg.split(":", 1)[0])):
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
                "n_projects": len(by_proj),  # counted over every chain, not only the drawn ones
                "n_direct": sum(1 for ps in by_proj.values() if any(len(q) == 2 for q in ps)),
                "projects": projects,
                "shortest": {pr: list(ps[0]) for pr, ps in sorted(by_proj.items())},  # every project, drawn or not
                "gates": gates,
            }
        )
    out.sort(key=lambda f: (-f["weight"], f["id"]))
    return out[:MAX_FOCUS]


def drill_data(store: Store, limit: int = MAX_DRILLS) -> list[dict]:
    """The most widely reached packages (plus the demo drill), each with the projects it reaches and their shortest chains."""
    picks = [r["package"] for r in reach.spof(store, limit)]
    pinned = DRILL_DEFAULT not in picks
    if pinned:
        picks.insert(0, DRILL_DEFAULT)
    out = []
    for spec in picks:
        d = reach.drill(store, spec)
        if d["projects"]:
            out.append({"id": spec, "of": d["of"], "versions": d["versions_in_graph"], "projects": [{**p, "chain": [p["project"], *p["chain"]]} for p in d["projects"]], "pinned": pinned and spec == DRILL_DEFAULT})
    return out


TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Blast: which of your projects use a package with a known security problem?</title>
<style>
/* Plain paper, dark ink, one teal accent. Severity is a light-to-dark ramp and is always written out as a word. */
:root{--bg:#fbfaf8;--panel:#f2f0eb;--line:#dcd8cf;--fg:#1d2024;--mut:#5a5f66;--acc:#0a6b5e;--edge:#bdb8ad;--neu:#8d9096;
--LOW:#86a9c4;--MODERATE:#e3b43e;--HIGH:#d9731f;--CRITICAL:#a3182b;--mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;font-variant-numeric:tabular-nums}
.wrap{max-width:1240px;margin:0 auto;padding:0 24px}
header{padding:20px 0 14px}header .wrap{display:flex;flex-wrap:wrap;gap:2px 16px;align-items:baseline}
h1{margin:0;font-size:22px;font-weight:700;letter-spacing:-.01em}header p{margin:0;color:var(--mut)}
.tabs{border-bottom:1px solid var(--line)}.tabs .wrap{display:flex;gap:4px}
.tabs button{background:none;border:0;border-bottom:3px solid transparent;margin-bottom:-1px;color:var(--mut);padding:10px 14px;cursor:pointer;font:600 15px system-ui,sans-serif}
.tabs button:hover{color:var(--fg)}.tabs button[aria-selected=true]{color:var(--fg);border-bottom-color:var(--acc)}
:focus-visible{outline:3px solid var(--acc);outline-offset:2px;border-radius:2px}
main.wrap{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:0 44px;padding-top:24px;padding-bottom:16px}
@media (max-width:900px){main.wrap{grid-template-columns:minmax(0,1fr)}.wrap{padding:0 16px}aside{margin-top:24px}}
h2{font-size:20px;line-height:1.25;margin:0 0 4px;font-weight:650}
h3{font-size:15px;margin:0 0 8px;font-weight:650}
.lede{margin:0 0 14px;color:var(--mut);max-width:62ch}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 10px}
.chip{border:1px solid var(--line);background:#fff;color:var(--fg);border-radius:4px;padding:4px 9px;cursor:pointer;font:13px var(--mono);display:inline-flex;gap:8px;align-items:baseline}
.chip:hover{border-color:var(--mut)}.chip[aria-pressed=true]{border-color:var(--acc);box-shadow:inset 0 0 0 1px var(--acc);background:#eef5f3}
.chip small{font:12px system-ui,sans-serif;color:var(--mut)}
.sev{display:inline-flex;gap:5px;align-items:center;font-size:13px;white-space:nowrap}.sev i{width:10px;height:10px;border-radius:50%;border:1px solid rgba(29,32,36,.55)}
.gwrap{overflow-x:auto;border-top:1px solid var(--line)}
svg{display:block;width:100%;height:auto;min-width:620px;margin:0 auto}#g,#g3{max-height:760px}
text{font-size:11.5px;fill:var(--fg);paint-order:stroke;stroke:var(--bg);stroke-width:3.5px;stroke-linejoin:round}
.ringlbl{font-size:10.5px;fill:var(--mut);stroke:none}.colhd{font-size:12px;font-weight:600;fill:var(--mut);stroke:none}
.edge{fill:none;stroke:var(--edge);stroke-width:1;opacity:.8}.edge.dir{stroke:var(--fg);opacity:.9}.edge.on{stroke:var(--acc);stroke-width:2.5;opacity:1}
.node{cursor:pointer}.node.dim{opacity:.25}.node:hover circle,.node:hover rect{stroke:var(--fg);stroke-width:2}
.node circle,.node rect{stroke:rgba(29,32,36,.55);stroke-width:1}
.lead{stroke:var(--mut);stroke-width:.75;fill:none;opacity:.7}.ring{fill:none;stroke:var(--line)}
.legend{display:flex;flex-wrap:wrap;gap:6px 22px;margin:4px 0 12px;color:var(--mut);font-size:13px;align-items:center}
.legend>span{display:inline-flex;gap:6px;align-items:center}
.sw{display:inline-block;width:11px;height:11px;border:1px solid rgba(29,32,36,.55);border-radius:50%}.sw.sq{border-radius:2px;background:var(--acc);border-color:var(--acc)}.sw.ink{background:var(--fg)}
code,pre{font:13px var(--mono)}pre{white-space:pre-wrap;margin:8px 0 0;color:var(--mut);background:var(--panel);padding:12px;border-radius:4px;overflow:auto}
aside{align-self:start;position:sticky;top:12px;border-top:1px solid var(--line);padding-top:16px}
@media (max-width:900px){aside{position:static}}
aside p{margin:0 0 10px}.mut{color:var(--mut)}
aside ul{padding-left:18px;margin:0 0 10px}aside li{margin-bottom:8px}
.hidden{display:none!important}
button.plain{border:1px solid var(--line);background:#fff;border-radius:4px;padding:4px 10px;cursor:pointer;font:13px system-ui,sans-serif;color:var(--fg)}button.plain:hover{border-color:var(--mut)}
.below{padding-top:20px;padding-bottom:40px;border-top:1px solid var(--line);margin-top:20px}
.fp{width:100%;max-width:760px;border-collapse:collapse;margin-top:8px}.fp th{color:var(--mut);font-weight:500;font-size:13px;text-align:left;padding:0 12px 6px 0;border-bottom:1px solid var(--line)}
.fp td{padding:7px 12px 7px 0;border-bottom:1px solid var(--line);vertical-align:top}.fp .n{text-align:right;padding-right:0}.fp td:first-child b{font:600 13px var(--mono)}
.fp .n small{max-width:230px;margin-left:auto}.fp small{display:block;color:var(--mut);font-size:13px}.fp .ver{font:13px var(--mono);white-space:nowrap}.fp .ver small{white-space:normal;max-width:220px}.fp .dim{color:var(--mut)}
details{margin-top:24px}summary{cursor:pointer;font-weight:600}
.scope{margin:24px 0 0;color:var(--mut);font-size:13px;max-width:80ch}
.strip{display:flex;flex-wrap:wrap;gap:10px;margin:0 0 14px}
.tile{background:#fff;border:1px solid var(--line);border-radius:6px;padding:8px 16px 9px;min-width:130px}
.tile b{display:flex;gap:0;align-items:center;font-size:28px;line-height:1.15;font-weight:700;font-family:var(--mono);letter-spacing:-.02em}
.tile b small{font-size:16px;font-weight:500;margin:0 6px;align-self:flex-end;padding-bottom:4px;color:var(--mut)}.tile b i{margin-right:8px;width:16px;height:16px;border-radius:50%;border:1px solid rgba(29,32,36,.55)}.tile span{font-size:13px;color:var(--mut)}
.tile.fix{border-color:var(--acc);background:#eef5f3}
.sevrows{display:grid;grid-template-columns:92px 1fr;gap:6px 8px;align-items:center;margin:0 0 10px}.sevrows .chips{margin:0}
.sevrows>.sev{font-weight:600;align-self:start;padding-top:5px}
.kick{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--mut);font-weight:650;margin:14px 0 6px}
.plist{list-style:none;padding:0!important;margin:0 0 4px}.plist li{margin:0 0 4px!important}
.plist button{display:flex;width:100%;gap:8px;align-items:center;background:none;border:0;padding:2px 0;cursor:pointer;font:13px var(--mono);color:var(--fg);text-align:left}
.plist button:hover{text-decoration:underline}.plist u{width:11px;height:11px;border-radius:2px;background:var(--acc);flex:none}
.hop{margin-left:auto;font:12px system-ui,sans-serif;color:var(--mut);border:1px solid var(--line);border-radius:10px;padding:0 8px;background:#fff}
.chain{display:flex;flex-wrap:wrap;align-items:center;gap:6px 0;list-style:none;padding:0!important;margin:2px 0 10px}
.chain li{font:12px var(--mono);border:1px solid var(--line);border-left:4px solid var(--neu);background:#fff;border-radius:3px;padding:2px 6px;margin:0!important}
.chain li+li{margin-left:24px!important;position:relative}.chain li+li::before{content:'\2192'/'';position:absolute;left:-19px;color:var(--mut);font:13px system-ui}
.fixline{background:#eef5f3;border-left:4px solid var(--acc);padding:8px 10px;font-weight:600;border-radius:3px;margin:12px 0 0}.fixline small{display:block;font-weight:400;color:var(--mut);margin-top:2px}
.advs{display:grid;grid-template-columns:auto 1fr;gap:6px 10px;align-items:start}.advs div{display:flex;flex-wrap:wrap;gap:4px}
.advs a{font:12px var(--mono);color:var(--acc);border:1px solid var(--line);background:#fff;border-radius:3px;padding:1px 5px;text-decoration:none}.advs a:hover{border-color:var(--acc);text-decoration:underline}
.node text.hov{display:none}.node:hover text.hov,.node:focus text.hov,.node.sel text.hov{display:inline}
.rip{opacity:0;transition:opacity .45s}.rip.in{opacity:1}.edge.rip.in{opacity:.8}.pulse{fill:none;stroke:var(--acc);stroke-width:1.5}
@media (prefers-reduced-motion:reduce){.rip{transition:none}}
</style></head><body>
<header><div class="wrap"><h1>Blast</h1><p>Which of your projects use a package with a known security problem? One answer for all your projects at once.</p></div></header>
<div class="tabs"><div class="wrap" role="tablist" aria-label="Views"><button id="t1" role="tab" aria-selected="true" aria-controls="v1">Blast radius</button><button id="t2" role="tab" aria-selected="false" aria-controls="v2" tabindex="-1">All chains</button><button id="t3" role="tab" aria-selected="false" aria-controls="v3" tabindex="-1">Incident drill</button></div></div>
<main class="wrap"><div>
<section id="v1" role="tabpanel" aria-labelledby="t1"><h2>Which of your projects does this package reach?</h2>
<div class="strip" id="a1" aria-live="polite"></div>
<div class="sevrows" id="chips" role="group" aria-label="Packages with known flaws, by worst severity"></div>
<div class="gwrap"><svg id="g" role="img" aria-label="Blast radius graph: the vulnerable package in the middle, dependency chains running out to your projects"></svg></div></section>
<section id="v2" role="tabpanel" aria-labelledby="t2" class="hidden"><h2>Every chain, side by side</h2>
<p class="lede">Each chain runs left to right, from a project to a package with a known flaw. A dark link from a project means the project installs that package directly. Click a name to keep only its chains.<span id="cols-note"></span></p>
<div class="gwrap"><svg id="g2" role="img" aria-label="All chains from projects to packages with known flaws, in columns"></svg></div></section>
<section id="v3" role="tabpanel" aria-labelledby="t3" class="hidden"><h2>If this package were compromised tomorrow, who is affected?</h2>
<p class="lede">No known flaw needed. Here are __NDRILL__ examples, ranked by how many projects reach them and how closely__DRILLPIN__. Any other: <code>blast drill PACKAGE</code>.__DRILLSCOPE__</p>
<div class="strip" id="a3" aria-live="polite"></div>
<div class="chips" id="chips3" role="group" aria-label="Packages to drill"></div><p style="margin:0 0 8px"><button class="plain" id="replay">Replay the spread</button></p>
<div class="gwrap"><svg id="g3" role="img" aria-label="Incident drill: a package in the middle, the damage spreading out step by step to every project that reaches it"></svg></div></section>
<div class="legend" id="legend" aria-label="Legend">
<span data-for="2"><span class="sev"><i style="background:var(--LOW)"></i>Low</span><span class="sev"><i style="background:var(--MODERATE)"></i>Moderate</span><span class="sev"><i style="background:var(--HIGH)"></i>High</span><span class="sev"><i style="background:var(--CRITICAL)"></i>Critical</span></span>
<span><i class="sw sq"></i> project</span>
<span data-for="12"><i class="sw" style="background:var(--neu)"></i> no known flaw</span>
<span data-for="3"><i class="sw ink"></i> compromised</span>
<span data-for="13">rings: steps from the centre</span></div></div>
<aside aria-live="polite"><h3 id="dt">Chain and upgrade path</h3><div id="detail">Click a name in the picture.</div></aside></main>
<div class="wrap below"><h2>Which upgrades fix the most?</h2>
<p class="lede">Work down the list. Each row could clear what the rows above it leave open, judged by the loaded advisories.</p><div id="plan"></div>
<details><summary>The query behind the first picture</summary><pre>__CYPHER__</pre></details>
<p class="scope">__SUBTITLE__</p></div>
<script>
const D=__DATA__,NS='http://www.w3.org/2000/svg';
const col=s=>s==='CRITICAL'?'var(--CRITICAL)':s==='HIGH'?'var(--HIGH)':(s==='MODERATE'||s==='MEDIUM')?'var(--MODERATE)':s==='LOW'?'var(--LOW)':'var(--neu)';
const sevName=s=>({CRITICAL:'Critical',HIGH:'High',MODERATE:'Moderate',MEDIUM:'Moderate',LOW:'Low'})[s]||esc(s);
const badge=s=>`<span class="sev"><i style="background:${col(s)}"></i>${sevName(s)}</span>`;
const short=id=>id.split(':').slice(-1)[0];
const cut=(s,n)=>s.length>n?s.slice(0,n-1)+'…':s;
const el=(t,a,p)=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);if(p)p.appendChild(e);return e};
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const plural=(n,a,b)=>n===1?a:b;
const H=new URLSearchParams(location.hash.slice(1));
/* schematic pieces: a big-number tile, a chain drawn as boxes and arrows, a hop count */
const tile=(big,cap,cls,dot)=>`<div class="tile ${cls||''}"><b>${dot?`<i style="background:${dot}" aria-hidden="true"></i>`:''}${big}</b><span>${cap}</span></div>`;
const chainHTML=(ch,last)=>`<ol class="chain" aria-label="Chain">`+ch.map((n,i)=>`<li style="border-left-color:${i===0?'var(--acc)':i===ch.length-1?last:'var(--neu)'}">${esc(i?short(n):n)}</li>`).join('')+'</ol>';
const hops=h=>h===0?'direct':h+' '+plural(h,'hop','hops');
/* a node is a button for keyboard users; the full name is its tooltip */
function wire(gg,full,fn){gg.setAttribute('tabindex','0');gg.setAttribute('role','button');gg.setAttribute('aria-label',full);el('title',{},gg).textContent=full;
  gg.addEventListener('click',fn);gg.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();fn()}})}
/* ---------- tabs ---------- */
let act='1';const saved={},TABS=['1','2','3'];
function tab(n,focus){saved[act]=[dt.textContent,detail.innerHTML];act=n; /* each tab keeps its own side panel */
  TABS.forEach(i=>{document.getElementById('v'+i).classList.toggle('hidden',i!==n);const b=document.getElementById('t'+i);b.setAttribute('aria-selected',i===n);b.tabIndex=i===n?0:-1});
  document.querySelectorAll('[data-for]').forEach(e=>e.classList.toggle('hidden',!e.dataset.for.includes(n)));
  if(focus)document.getElementById('t'+n).focus();
  if(saved[n]){dt.textContent=saved[n][0];detail.innerHTML=saved[n][1]}else if(n==='2'){dt.textContent='Chains through a name';detail.textContent='Click a project or a package in the picture.'}}
TABS.forEach(n=>{const b=document.getElementById('t'+n);b.onclick=()=>{tab(n);if(n==='3'&&!drilled)drawDrill(0)};
  b.onkeydown=e=>{const d={ArrowRight:1,ArrowLeft:-1}[e.key];if(!d)return;const m=TABS[(TABS.indexOf(n)+d+3)%3];tab(m,true);if(m==='3'&&!drilled)drawDrill(0)}});
/* ---------- blast radius (radial) ---------- */
const g=document.getElementById('g'),VB=720,C=VB/2;let cur=null;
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
const curve=(P,a,b)=>{const[x1,y1]=P[b],[x2,y2]=P[a],mx=(x1+x2)/2+(C-(x1+x2)/2)*.12,my=(y1+y2)/2+(C-(y1+y2)/2)*.12;return`M${x1},${y1} Q${mx},${my} ${x2},${y2}`};
function label(gg,x,y,n,txt,full,labels){ /* projects are always named; other packages only on hover, focus or selection */
  const a=Math.atan2(y-C,x-C),right=Math.cos(a)>=-.05,off=n.project?15:11,s=n.project?cut(txt,22):txt;
  const t=el('text',{x:(right?1:-1)*off,y:4,'text-anchor':right?'start':'end',style:n.project?'font-weight:700;font-size:13px':''},gg);t.textContent=s;
  if(n.project)labels.push({gg,t,x,y,right,off,dy:0,w:s.length*7.4+4});else t.setAttribute('class','hov')}
function drawFocus(i){
  cur=D.focus[i];g.innerHTML='';g.setAttribute('viewBox',`-70 0 ${VB+140} ${VB}`);
  document.querySelectorAll('#chips .chip').forEach(c=>c.setAttribute('aria-pressed',+c.dataset.i===i));
  const f=cur,L=layout(f),P=L.pos,wc=col(f.worst);
  for(let r=1;r<=L.k;r++){el('circle',{cx:C,cy:C,r:L.R[r],class:'ring','stroke-dasharray':'2 5'},g);
    const t=el('text',{x:C+4,y:C-L.R[r]-3,class:'ringlbl'},g);t.textContent=r}
  el('circle',{cx:C,cy:C,r:L.Rp,class:'ring'},g);
  const eg=el('g',{},g),edges=f.edges.map(([a,b])=>({a,b,e:el('path',{class:'edge',d:curve(P,a,b)},eg)}));
  const nodes={},labels=[];f.nodes.forEach(n=>{const[x,y]=P[n.id],gg=el('g',{class:'node',transform:`translate(${x},${y})`},g),s=D.nsev[n.id]||null,adv=D.nadv[n.id]||0,isC=n.ring===0;
    if(n.project)el('rect',{x:-8,y:-8,width:16,height:16,rx:2,fill:'var(--acc)'},gg);
    else if(isC)el('circle',{r:16,fill:wc,style:'stroke:var(--fg);stroke-width:2'},gg);
    else el('circle',{r:s?Math.min(5+Math.sqrt(adv)*1.6,13):5,fill:s?col(s):'var(--neu)'},gg);
    const full=n.project?n.id:short(n.id)+(s?`, worst ${sevName(s)}, ${adv} known ${plural(adv,'flaw','flaws')}`:'');
    if(isC){const t=el('text',{y:36,'text-anchor':'middle',style:'font-weight:700;font-size:13px'},gg);t.textContent=f.label}
    else label(gg,x,y,n,n.project?n.id:short(n.id),full,labels);
    wire(gg,full,()=>pick(n.id));nodes[n.id]={n,gg}});
  spread(labels);cur._ui={edges,nodes};
  const nd=f.n_direct,np=f.n_projects;
  a1.innerHTML=tile(`${np}<small>of</small>${D.nproj}`,`${plural(D.nproj,'project','projects')} reached, `+(nd===np?'all direct':nd===0?'none direct':`${nd} direct`))+
    tile(sevName(f.worst),'worst flaw','',col(f.worst))+
    (!f.fix_to?tile('none','no safe version found'):(nw=>nw?tile('&rarr; '+esc(nw.fix),`fix; snapshot result ${esc(f.fix_to)}`,'fix')
      :tile('&rarr; '+esc(f.fix_to),'fix: upgrade '+esc(f.name),'fix'))(newer(f.id,f.name,f.fix_to)));
  const first=f.nodes.find(n=>n.id===H.get('sel'))?H.get('sel'):null;
  if(first)pick(first);else summary();
}
/* push overlapping labels apart vertically and tie displaced ones to their node with a leader line */
function spread(L){
  const box=l=>{const x0=l.right?l.x+l.off:l.x-l.off-l.w,y0=l.y+l.dy-10;return{x0,x1:x0+l.w,y0,y1:y0+15}};
  for(let it=0;it<80;it++){let moved=false;L.sort((a,b)=>a.y+a.dy-b.y-b.dy);
    for(let i=0;i<L.length;i++)for(let j=i+1;j<L.length;j++){const p=box(L[i]),q=box(L[j]);
      if(p.x0<q.x1&&q.x0<p.x1&&p.y0<q.y1&&q.y0<p.y1){const m=(Math.min(p.y1,q.y1)-Math.max(p.y0,q.y0))/2+.5;
        if(L[i].y+L[i].dy<=L[j].y+L[j].dy){L[i].dy-=m;L[j].dy+=m}else{L[i].dy+=m;L[j].dy-=m}moved=true}}
    L.forEach(l=>{const p=box(l);L.forEach(o=>{ /* other nodes' dots are obstacles too: step the label away, 2px at a time */
      if(o!==l&&p.x0<o.x+7&&o.x-7<p.x1&&p.y0<o.y+7&&o.y-7<p.y1){l.dy+=l.y+l.dy>=o.y?2:-2;moved=true}})});
    if(!moved)break}
  L.forEach(l=>{if(Math.abs(l.dy)<3)return;const sx=l.right?1:-1;l.t.setAttribute('y',4+l.dy);
    const ln=el('path',{class:'lead',d:`M${sx*5},0 L${sx*(l.off-3)},${l.dy-3}`});l.gg.insertBefore(ln,l.t)});
}
function setHL(pathsOn,sel){
  const ek=new Set(),nk=new Set();pathsOn.forEach(p=>{p.forEach(n=>nk.add(n));for(let i=0;i<p.length-1;i++)ek.add(p[i]+'>'+p[i+1])});
  cur._ui.edges.forEach(x=>x.e.setAttribute('class','edge'+(ek.has(x.a+'>'+x.b)?' on':'')));
  Object.values(cur._ui.nodes).forEach(o=>o.gg.setAttribute('class','node'+(!pathsOn.length||nk.has(o.n.id)?'':' dim')+(o.n.id===sel?' sel':'')));
}
const newer=(id,name,to)=>D.newer[id.split(':')[0]+':'+name+'@'+to];
const fixLine=f=>{const nw=f.fix_to&&newer(f.id,f.name,f.fix_to);return `<div class="fixline">${nw?`Fix: upgrade ${esc(f.name)} to ${esc(nw.fix)}<small>snapshot result ${esc(f.fix_to)}; ${esc(nw.note)}</small>`:f.fix_to?`Fix: upgrade ${esc(f.name)} to ${esc(f.fix_to)}<small>checked against the loaded advisory snapshot only</small>`:`No safe version found: replace or pin around ${esc(f.label)}`}`+
  (f.reopened_by&&f.reopened_by.length?`<small>a flaw returns in lower versions: ${f.reopened_by.map(esc).join(', ')}</small>`:'')+'</div>'};
const projList=(f,ps)=>'<ul class="plist">'+ps.map(pr=>`<li><button type="button" data-p="${esc(pr)}"><u aria-hidden="true"></u>${esc(pr)}<span class="hop">${hops(f.shortest[pr].length-2)}</span></button></li>`).join('')+'</ul>';
const OSV='https://osv.dev/vulnerability/'; /* a plain link out; nothing is fetched */
function advHTML(f){const by={};f.advisories.forEach(a=>(by[sevName(a.severity)]=by[sevName(a.severity)]||[a.severity]).push(a));let n=0;
  return '<div class="advs">'+Object.values(by).map(([s,...as])=>`${badge(s)}<div>`+as.map(a=>++n>24?'':`<a href="${OSV+encodeURIComponent(a.id)}" target="_blank" rel="noopener noreferrer" title="${esc(a.summary||a.id)}">${esc(a.id)}</a>`).join('')+'</div>').join('')+'</div>'+
    (f.advisories.length>24?`<p class="mut" style="font-size:13px;margin:6px 0 0">+${f.advisories.length-24} more in <code>blast exposure</code></p>`:'')}
function wireList(){detail.querySelectorAll('.plist button').forEach(b=>b.onclick=()=>pick(b.dataset.p))}
function summary(){
  setHL([],cur.id);const f=cur,na=f.advisories.length,ps=Object.keys(f.shortest),deep=ps.slice().sort((a,b)=>f.shortest[b].length-f.shortest[a].length)[0];dt.textContent=f.label;
  detail.innerHTML=`<p class="kick">Projects reached &middot; ${f.total_paths} ${plural(f.total_paths,'chain','chains')}${f.paths.length<f.total_paths?`, ${f.paths.length} drawn`:''}</p>`+projList(f,ps)+
    `<p class="kick">Shortest chain from ${esc(deep)}</p>`+chainHTML(f.shortest[deep],col(f.worst))+fixLine(f)+
    `<p class="kick">${na} ${plural(na,'advisory','advisories')}</p>`+advHTML(f);wireList();
}
function pick(id){
  const f=cur,on=f.paths.filter(p=>p.includes(id));
  if(id===f.id){summary();return}
  setHL(on,id);
  const isP=id in f.shortest,p0=isP?f.shortest[id]:on.slice().sort((a,b)=>a.length-b.length)[0],proj=[...new Set(on.map(p=>p[0]))];
  dt.textContent=isP?id:short(id);
  let h=isP?'':`<p class="kick">On the way from</p>`+projList(f,proj);
  h+=`<p class="kick">Shortest chain${isP?` &middot; ${hops(p0.length-2)}`:''}</p>`+chainHTML(p0,col(f.worst))+fixLine(f);
  const pr=p0[0],gates=(f.gates[pr]||[]).filter(n=>n!==f.id);
  if(gates.length)h+=`<p class="mut" style="font-size:13px;margin:8px 0 0">Also cuts every chain from ${esc(pr)}: a release of ${gates.map(n=>'<code>'+esc(short(n))+'</code>').join(', ')} without the flawed version.</p>`;
  detail.innerHTML=h;wireList();
}
const chips=document.getElementById('chips'),SEVS=['CRITICAL','HIGH','MODERATE','LOW'],sevKey=s=>s==='MEDIUM'?'MODERATE':SEVS.includes(s)?s:'OTHER';
[...SEVS,'OTHER'].forEach(s=>{const fs=D.focus.map((f,i)=>[f,i]).filter(([f])=>sevKey(f.worst)===s);if(!fs.length)return;
  chips.insertAdjacentHTML('beforeend',s==='OTHER'?'<span class="sev">Other</span>':badge(s));const row=document.createElement('div');row.className='chips';chips.appendChild(row);
  fs.forEach(([f,i])=>{const b=document.createElement('button');b.className='chip';b.dataset.i=i;b.setAttribute('aria-pressed','false');b.textContent=f.label;b.onclick=()=>{H.delete('sel');drawFocus(i)};row.appendChild(b)})});
/* ---------- all chains (columns) ---------- */
document.getElementById('cols-note').textContent=D.shown_paths<D.total_paths?` Drawn: ${D.shown_paths} of ${D.total_paths} chains, most severe first.`:'';
(function(){const svg=document.getElementById('g2'),cols={};D.nodes.forEach(n=>{(cols[n.col]=cols[n.col]||[]).push(n)});
 if(!D.nodes.length){svg.parentNode.insertAdjacentHTML('beforeend','<p class="note">No chains to draw.</p>');svg.remove();return}
 const nc=Math.max(...Object.keys(cols).map(Number))+1,CW=230,RH=26,PAD=20,TOP=44,rows=Math.max(...Object.values(cols).map(c=>c.length));
 const W=PAD*2+CW*nc,Hh=TOP+PAD+RH*rows;svg.setAttribute('viewBox',`0 0 ${W} ${Hh}`);svg.style.cssText=`width:${W}px;max-width:none;height:${Hh}px`; /* natural size: the wrapper scrolls sideways */
 const pos={},pid=new Set(D.nodes.filter(n=>n.kind==='project').map(n=>n.id));
 for(let c=0;c<nc;c++)el('text',{x:PAD+CW*c+8,y:26,class:'colhd'},svg).textContent=['Your project','Packages'][c]||'';
 Object.entries(cols).forEach(([c,ns])=>{ns.sort((a,b)=>a.label.localeCompare(b.label));ns.forEach((n,i)=>{pos[n.id]=[PAD+CW*c+8,TOP+RH*i+RH/2]})});
 const edges=D.edges.map(([a,b])=>{const[x1,y1]=pos[a],[x2,y2]=pos[b];const k='edge'+(pid.has(a)?' dir':'');return{a,b,k,e:el('path',{class:k,d:`M${x1+6},${y1} C${x1+CW/2},${y1} ${x2-CW/2+40},${y2} ${x2-6},${y2}`},svg)}});
 const nodes={};D.nodes.forEach(n=>{const[x,y]=pos[n.id],gg=el('g',{class:'node',transform:`translate(${x},${y})`},svg),s=n.sev;
  if(n.kind==='project')el('rect',{x:-7,y:-7,width:14,height:14,rx:2,fill:'var(--acc)'},gg);else el('circle',{r:n.adv?Math.min(5+Math.sqrt(n.adv)*1.4,13):5,fill:s?col(s):'var(--neu)'},gg);
  const t=el('text',{x:16,y:4},gg);t.textContent=cut(n.label,26);wire(gg,n.label+(s?`, worst ${sevName(s)}`:''),()=>pick2(n.id));nodes[n.id]={n,gg}});
 function pick2(id){const onp=D.paths.filter(p=>p.includes(id)),inn=new Set(onp.flat()),ek=new Set();onp.forEach(p=>{for(let i=0;i<p.length-1;i++)ek.add(p[i]+'>'+p[i+1])});
  edges.forEach(x=>x.e.setAttribute('class',x.k+(ek.has(x.a+'>'+x.b)?' on':'')));Object.values(nodes).forEach(o=>o.gg.setAttribute('class','node'+(inn.has(o.n.id)?'':' dim')));
  const last=p=>col(D.nsev[p[p.length-1]]);
  dt.textContent=nodes[id].n.label;detail.innerHTML=`<p class="kick">${onp.length} drawn ${plural(onp.length,'chain','chains')}${onp.length>8?', first 8':''}</p>`+onp.slice(0,8).map(p=>chainHTML(p,last(p))).join('')}
})();
const pnote=t=>`<p class="mut" style="margin:0 0 6px">${t}</p>`;
document.getElementById('plan').innerHTML=pnote('Targets are checked against the loaded advisory snapshot only. Before you merge, run <code>blast diff OLD NEW --sync --fail-on-new</code> on the old and upgraded lockfiles. For current data, run <code>blast advisories sync</code> on your own store first.')+(D.n_steps>D.plan.length?pnote(`The first ${D.plan.length} of ${D.n_steps} steps.`):'')+(D.uncovered&&D.plan.length?pnote(`${D.uncovered} known ${plural(D.uncovered,'flaw is','flaws are')} not covered by any step.`):'')+(D.plan.length?
 `<table class="fp"><tr><th>Package</th><th>Severity</th><th>Upgrade to</th><th class="n" title="the first number is what the loaded advisories show for that package alone; the larger one depends on the new release dropping vulnerable dependencies">Could clear</th></tr>`+D.plan.map(s=>{const v=s.package.split('@').pop(),nm=short(s.package).slice(0,short(s.package).lastIndexOf('@'));
  return `<tr title="${esc(s.role)}: ${s.own} own, ${s.downstream} downstream (unverified)"><td><b>${esc(nm)}</b><small>${esc(v)} in ${s.projects.map(esc).join(', ')}</small></td><td>${badge(s.worst)}</td><td class="ver${s.upgrade_to?'':' dim'}">${s.upgrade_to?esc(s.upgrade_to)+(newer(s.package,nm,s.upgrade_to)?`<small>${esc(newer(s.package,nm,s.upgrade_to).note)}</small>`:''):esc(s.role==='direct dependency'?'direct dependency':'parent package')}</td><td class="n">${s.own}${s.downstream?`<small>up to ${s.own+s.downstream} if the new release drops its old dependencies</small>`:''}</td></tr>`}).join('')+'</table>'
 :(D.uncovered?'<p>The plan found no upgrade that covers '+D.uncovered+' known '+plural(D.uncovered,'flaw','flaws')+'.</p>':'<p>No known flaws found.</p>'));
/* open on the package that reaches the most projects (the cross-project story); #focus=N overrides */
const wide=D.focus.reduce((b,f,i)=>f.n_projects>D.focus[b].n_projects?i:b,0);
if(D.focus.length)drawFocus(H.has('focus')?Math.max(0,Math.min(Math.floor(+H.get('focus'))||0,D.focus.length-1)):wide);else{g.innerHTML='<text x="20" y="40">No known flaws found.</text>';a1.textContent='No known flaws found.'}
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
  drilled=true;curD=i;timers.forEach(clearTimeout);timers=[];g3.innerHTML='';g3.setAttribute('viewBox',`-70 0 ${VB+140} ${VB}`);
  const d=D.drills[i];if(!d)return;
  document.querySelectorAll('#chips3 .chip').forEach((c,j)=>c.setAttribute('aria-pressed',j===i));
  const f=drillView(d),L=layout(f),P=L.pos,still=matchMedia('(prefers-reduced-motion:reduce)').matches||H.has('still'),step=still?0:650;
  const at=(r,e)=>{e.setAttribute('class',(e.getAttribute('class')||'')+' rip');if(still)e.classList.add('in');else timers.push(setTimeout(()=>e.classList.add('in'),r*step))};
  for(let r=1;r<=L.k;r++)el('circle',{cx:C,cy:C,r:L.R[r],class:'ring','stroke-dasharray':'2 5'},g3);
  el('circle',{cx:C,cy:C,r:L.Rp,class:'ring'},g3);
  const eg=el('g',{},g3);
  f.edges.forEach(([a,b])=>at(f.nodes.find(n=>n.id===a).ring,el('path',{class:'edge',d:curve(P,a,b)},eg)));
  const labels=[];
  f.nodes.forEach(n=>{const[x,y]=P[n.id],gg=el('g',{class:'node',transform:`translate(${x},${y})`},g3),isC=n.ring===0;
    if(n.project)el('rect',{x:-8,y:-8,width:16,height:16,rx:2,fill:'var(--acc)'},gg);
    else if(isC)el('circle',{r:16,fill:'var(--fg)'},gg);
    else el('circle',{r:5,fill:'var(--neu)'},gg);
    if(isC){const t=el('text',{y:36,'text-anchor':'middle',style:'font-weight:700;font-size:13px'},gg);t.textContent=short(f.id)}
    else label(gg,x,y,n,n.project?n.id:short(n.id),'',labels);
    if(!isC)at(n.ring,gg);
    wire(gg,n.project?n.id:short(n.id),()=>{const pr=d.projects.filter(p=>p.chain.includes(n.id)||n.id===d.id);if(pr.length)chains(d,pr)})});
  spread(labels);
  /* the ripple: an expanding ring from the package, one beat per hop */
  if(!still)for(let r=1;r<=L.k+1;r++){const rr=r<=L.k?L.R[r]:L.Rp;timers.push(setTimeout(()=>{const c=el('circle',{class:'pulse',cx:C,cy:C,r:6},g3),t0=performance.now();
    (function fr(t){const k=Math.max(0,Math.min(1,(t-t0)/step));c.setAttribute('r',6+(rr-6)*k);c.setAttribute('opacity',1-k);if(k<1)requestAnimationFrame(fr);else c.remove()})(t0)},(r-1)*step))}
  const n=d.projects.length;
  a3.innerHTML=tile(`${n}<small>of</small>${d.of}`,`${plural(d.of,'project','projects')} affected`)+tile(esc(short(d.id)),'assumed compromised','','var(--fg)')+(d.versions.length?tile(d.versions.length,plural(d.versions.length,'version','versions')+' in the graph'):'');
  chains(d,d.projects);
}
function chains(d,pr){
  dt.textContent=short(d.id);
  detail.innerHTML=(d.versions.length?`<p class="kick">Versions</p><p style="font:13px var(--mono)">${d.versions.map(esc).join(', ')}</p>`:'')+
    `<p class="kick">Shortest ${plural(pr.length,'chain','chain per project')}</p>`+pr.map(p=>`<p style="margin:0 0 2px"><span class="hop" style="margin:0">${hops(p.hops)}</span></p>`+chainHTML(p.chain,'var(--fg)')).join('');
}
D.drills.forEach((d,i)=>{const b=document.createElement('button');b.className='chip';b.setAttribute('aria-pressed','false');b.innerHTML=`${esc(short(d.id))}<small>${d.projects.length} of ${d.of}</small>`;b.onclick=()=>drawDrill(i);chips3.appendChild(b)});
replay.onclick=()=>drawDrill(curD);
const lg=document.getElementById('legend');document.querySelectorAll('.gwrap').forEach(w=>w.before(lg.cloneNode(true)));lg.remove();
tab('1');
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
    drills = drill_data(store)
    data_nproj = 1 if project else drills[0]["of"] if drills else len({r["project"] for r in rows})  # a one-project view counts that project only
    data = {
        **{k: cols[k] for k in ("nodes", "edges", "paths", "total_paths")},
        "shown_paths": len(cols["paths"]),
        "plan": plan,
        "uncovered": full_plan["uncovered"],
        "n_steps": len(full_plan["steps"]),
        "focus": focus_data(rows, index),
        "drills": drills,
        "nproj": data_nproj,
        "nadv": {k: len(v) for k, v in adv.items()},
        "nsev": {k: max(v.values(), key=sev_rank) for k, v in adv.items()},
        "newer": NEWER,
    }
    sub = (f"This page covers the packages with known flaws" + (f" in {project}" if project else " across all projects") +
           f". The first picture shows the {min(MAX_FOCUS, len(adv))} that matter most, with up to {MAX_FOCUS_PATHS} chains each. "
           "The tables show the most severe items only (the plan stops at eight steps); the command line lists everything.")
    if not advisories.has_feed(store):
        sub += " No advisory feed is loaded, so an empty page proves nothing."
    if gaps := ingest.incomplete(store):
        sub += f" The graph is incomplete, so a clean answer is not proof: {'; '.join(gaps)}."
    return (
        TEMPLATE.replace("__SUBTITLE__", html.escape(sub))
        .replace("__CYPHER__", analysis.EXPOSURE_CYPHER.strip().replace("<", "&lt;"))
        .replace("__NDRILL__", str(sum(not d["pinned"] for d in drills)))
        .replace("__DRILLPIN__", "".join(f", plus the {html.escape(d['id'].split(':', 1)[-1])} example" for d in drills if d["pinned"]))
        .replace("__DRILLSCOPE__", html.escape(f" This tab covers every project in the workspace, not only {project}.") if project else "")
        .replace("__DATA__", json.dumps(data).replace("<", "\\u003c"))
    )
