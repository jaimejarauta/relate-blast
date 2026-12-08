#!/usr/bin/env python3
"""Build docs/video/blast-demo-v13.mp4 (+ .srt, narration-v13.txt):
 - a title card, then an animated opening (one project, its packages, one with a known security problem, two more projects reaching it);
 - the real `blast viz` page, recorded live with real clicks (lodash, then pillow, then braces and its chain, the All chains tab,
   then the lodash fix tile);
 - terminal shots that run the real `blast` commands at build time;
 - the MCP Inspector shots, cut from the v10 render (build/v10/scenes/mcp.mp4, made by tools/make_video_v10.py) and held on their last frame;
 - an end card, with the music credit in the corner for the last seconds.
Callouts (a small amber label with a leader line) point at the line, word or element they explain; they are timed so that each one
stays up at least 2.5 s and one second per three words, and changes a little after the subtitle does, not with it.
Voice: Kokoro (tools/tts_kokoro.py v13, cached in build/cache/tts). Music: "Where Dreams Drift" by Ketsa, CC BY 4.0.
From the repo root (needs .venv, ffmpeg, the v10 MCP scene and the voice already synthesised):
  uv run --with playwright python tools/make_video_v13.py"""
import os, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent; os.chdir(ROOT); sys.path.insert(0, str(ROOT / "tools"))
os.environ["PATH"] = f"{ROOT / '.venv/bin'}:{os.environ['PATH']}"
import narration_v13 as N
from playwright.sync_api import sync_playwright

V10 = {"__file__": str(ROOT / "tools" / "make_video_v10.py")}  # reuse the v10 encoder, camera and cursor code without running its build
exec(compile((ROOT / "tools" / "make_video_v10.py").read_text().rsplit("\nmain()", 1)[0], "make_video_v10.py", "exec"), V10)
encoder, finish, wavlen, ts, cam_at, mid = (V10[k] for k in ("encoder", "finish", "wavlen", "ts", "cam_at", "mid"))

B = ROOT / "build" / "v13"; V10["SC"] = B; OUT = ROOT / "docs" / "video"; MUSIC = OUT / "music" / "where-dreams-drift.mp3"
W, H, FPS = 1920, 1080, 30
LEAD, GAP, TAIL = N.PAUSES; WPS = 3.0; NOTE_MIN = 2.5
AMBER, RED = "#f0a030", "#a3182b"  # the accent and the viewer's Critical colour
DIFF = "blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json --fail-on-new"
RUN = [("# download Blast", "git clone https://github.com/jaimejarauta/relate-blast && cd relate-blast"),
       ("# install it", "uv sync --frozen && . .venv/bin/activate"),
       ("# open the page from this video", "blast viz -o blast.html && open blast.html"),
       ("# rank the upgrades for all projects", "blast fix"),
       ("# check a change before merging", "blast diff old/package-lock.json new/package-lock.json --fail-on-new")]

# shot -> footage, in screen order. The viewer shots are one continuous live recording.
SHOTS = {"title": ("card", 2.0), "intro": ("anim",), "who": ("viz",), "other": ("viz",), "chain": ("viz",), "allchains": ("viz",), "fixtile": ("viz",),
         "fixterm": ("term", "fix"), "diff": ("term", "diff"), "run": ("term", "run"),
         "mcpA": ("clip", "mcp", 2.5, 5.9), "mcpB": ("clip", "mcp", 5.9, 8.6), "mcpC": ("clip", "mcp", 8.6, 13.45), "close": ("card", 0)}
VIZ = [n for n, s in SHOTS.items() if s[0] == "viz"]
SHOWN = {"fixterm": [1, 1], "diff": [0, 1, 1, 2], "run": [0, 2, 5]}  # terminal commands on screen during each caption
BARS = {("fixterm", 0): ["s1"], ("fixterm", 1): ["s3", "s4"], ("diff", 1): ["o1"], ("diff", 2): ["o4", "o5", "o6", "o7"], ("diff", 3): ["c1", "e1"],
        ("run", 1): ["m0", "r0", "m1", "r1"], ("run", 2): ["m2", "r2", "m3", "r3", "m4", "r4"]}  # terminal lines marked with an amber bar
# callouts per caption. Targets: ("sel", css, text, anchor) on the live viewer, ("tok", line id, token) in a terminal, ("px", x, y) on a clip.
# Viewer and clip labels sit at (dx, dy) from the target; terminal labels sit in the free column right of the output.
# "delay": seconds after the caption starts (default 0.5).
CALL = {
    ("who", 0): [dict(t=("sel", "#chips .chip", "pillow@9.5.0", "left"), dx=-120, dy=400, text="Packages with a known security problem, worst first", delay=1.2)],
    ("chain", 1): [dict(t=("sel", "#detail .chain", None, "left"), dx=-60, dy=380, text="From the project, down to braces")],
    ("fixtile", 1): [dict(t=("sel", "#a1 .tile.fix", None, "right"), dx=70, dy=-24, text="4.18.1 is the safe version")],
    ("fixterm", 0): [dict(t=("tok", "s1", "potentially covers 55"), text="The top upgrade: 55 problems, in one project", delay=1.7)],
    ("fixterm", 1): [dict(t=("tok", "s4", "admin-portal, legacy-build, webshop"), text="One upgrade helps three projects"),
                     dict(t=("tok", "s4", "-> 4.18.0"), text="Demo data. The safe version is 4.18.1")],
    ("diff", 1): [dict(t=("tok", "o1", "introduced: 36"), text="36 new problems"), dict(t=("tok", "o1", "resolved: 23"), text="23 fixed")],
    ("diff", 2): [dict(t=("tok", "o7", "axios@1.6.0"), text="Most new ones come from axios")],
    ("diff", 3): [dict(t=("tok", "e1", "1"), text="Exit code 1: the check failed")],
    ("mcpA", 1): [dict(t=("px", 767, 481), dx=-40, dy=230, text="Read-only: nothing here can change the stored data")],
    ("mcpB", 0): [dict(t=("px", 353, 362), dx=300, dy=-18, text="check_lockfile_change answers pass or fail for a planned change")],
    ("mcpC", 0): [dict(t=("px", 1024, 677), dx=160, dy=-130, text="Demo data. The safe version is 4.18.1.", delay=4.35)],
}


def words(s): return len(s.split())
def clip(s): return V10["CACHE"] / "tts" / f"{V10['digest'](s, N.VOICE, N.SPEED, N.TRIM)}.wav"  # same voice cache as tools/tts_kokoro.py
def esc(s): return s.replace("&", "&amp;").replace("<", "&lt;")


def timeline():
    """{shot: start, dur, beats [{t0, t1, cap, wav}], notes [(start, end, k)]} and the total length."""
    tl, t = {}, 0.0
    for name, src in SHOTS.items():
        beats, notes, t0 = [], [], LEAD
        for k, (spoken, cap) in enumerate(N.NARR.get(name, [])):
            d = max(wavlen(clip(spoken)), words(cap) / WPS); beats.append(dict(t0=t0, t1=t0 + d, cap=cap, wav=clip(spoken))); nxt = t0 + d + GAP
            if (name, k) in CALL:
                cs = CALL[(name, k)]; a = t0 + max(c.get("delay", 0.5) for c in cs); need = max(NOTE_MIN, *(words(c["text"]) / WPS for c in cs))
                notes.append([a, a + need, k]); nxt = max(nxt, a + need - 0.4)  # the note outlasts the next subtitle's start by 0.4 s
            t0 = nxt
        foot = src[3] - src[2] if src[0] == "clip" else src[1] if src[0] == "card" and src[1] else 0
        dur = max(foot, beats[-1]["t1"] + TAIL if beats else 0, *(n[1] + 0.3 for n in notes))
        for n in notes:  # a note stays until just after the next subtitle starts, or the end of its shot
            nk = n[2] + 1; n[1] = min(max(n[1], beats[nk]["t0"] + 0.4) if nk < len(beats) else dur - 0.15, dur - 0.15)
        tl[name] = dict(start=t, dur=dur, beats=beats, notes=notes); t += dur
    return tl, t


def cut(src, a, b, dur, out, fade=""):
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", src, "-vf", f"trim=start={a:.3f}:end={b:.3f},setpts=PTS-STARTPTS,"
                    f"tpad=stop_mode=clone:stop_duration={dur:.3f},trim=duration={dur:.3f},fps={FPS}{fade}", "-an",
                    "-c:v", "libx264", "-preset", "medium", "-crf", "17", "-pix_fmt", "yuv420p", out], check=True)


# ---------- opening animation ----------
ANIM_HTML = '''<html><body style="margin:0;background:#0d1117;font-family:-apple-system,Helvetica,Arial,sans-serif"><svg id=s width=1920 height=1080></svg>
<script>
const NS='http://www.w3.org/2000/svg', s=document.getElementById('s'), A='%(amber)s', R='%(red)s';
const P={p1:[300,470],d1:[700,300],d2:[700,470],d3:[700,640],s1:[1000,250],s2:[1000,345],s3:[1000,440],s4:[1000,540],s5:[1000,640],s6:[1000,725],
 x:[1300,470],t2:[1300,640],p2:[1700,260],q2:[1560,380],p3:[1700,690],q3:[1560,525]};
const E=[['p1','d1'],['p1','d2'],['p1','d3'],['d1','s1'],['d1','s2'],['d2','s3'],['d2','s4'],['d3','s5'],['d3','s6'],['s3','x'],['s4','t2']];
const LIT=[['p1','d2'],['d2','s3'],['s3','x']], MORE=[['p2','q2'],['q2','x'],['p3','q3'],['q3','x']];
function el(n,a){const e=document.createElementNS(NS,n);for(const k in a)e.setAttribute(k,a[k]);s.appendChild(e);return e}
function line(a,b,st){return el('line',{x1:P[a][0],y1:P[a][1],x2:P[b][0],y2:P[b][1],...st})}
const lines=E.map(([a,b])=>line(a,b,{stroke:'#3a414a','stroke-width':2.5})), lit=LIT.map(([a,b])=>line(a,b,{stroke:A,'stroke-width':4})),
 more=MORE.map(([a,b])=>line(a,b,{stroke:A,'stroke-width':4}));
const dots={};for(const k of ['d1','d2','d3','s1','s2','s3','s4','s5','s6','x','t2','q2','q3'])dots[k]=el('circle',{cx:P[k][0],cy:P[k][1],r:k=='x'?20:13,fill:'#30363d',stroke:'#8b949e','stroke-width':2});
function sub(g,n,a){const e=document.createElementNS(NS,n);for(const k in a)e.setAttribute(k,a[k]);g.appendChild(e);return e}
function box(k,t){const g=el('g',{}),w=t.length*14+56;  // project boxes in a lighter shade of the viewer's project teal, readable on the dark ground
 sub(g,'rect',{x:P[k][0]-w/2,y:P[k][1]-30,width:w,height:60,rx:8,fill:'#161b22',stroke:'#2ea38f','stroke-width':3});
 sub(g,'text',{x:P[k][0],y:P[k][1]+9,'text-anchor':'middle',fill:'#e6edf3','font-size':26,'font-weight':600}).textContent=t;return g}
const b1=box('p1','your project'), b2=box('p2','another project'), b3=box('p3','a third project');
const lab=el('text',{x:1300,y:530,'text-anchor':'middle',fill:'#ff8f8f','font-size':24,'font-weight':600});lab.textContent='known security problem';
const src=el('text',{x:1300,y:566,'text-anchor':'middle',fill:'#d4a556','font-size':21});src.textContent='source: OSV.dev';
const c=(t,a,d)=>Math.min(Math.max((t-a)/d,0),1), ease=x=>x*x*(3-2*x);
function grow(e,p){const L=Math.hypot(e.x2.baseVal.value-e.x1.baseVal.value,e.y2.baseVal.value-e.y1.baseVal.value);e.setAttribute('stroke-dasharray',L);e.setAttribute('stroke-dashoffset',L*(1-ease(p)))}
function render(t,A0,B0,C0){
 b1.setAttribute('opacity',c(t,A0-0.4,0.5));
 E.forEach(([a,b],i)=>{const st=a=='p1'?A0+0.3+i*0.15:a[0]=='d'?A0+1.3+(i-3)*0.12:A0+2.4+(i-9)*0.15;grow(lines[i],c(t,st,0.5));dots[b].setAttribute('opacity',c(t,st+0.35,0.3))});
 const red=ease(c(t,A0+3.1,0.5));dots.x.setAttribute('fill',red?R:'#30363d');dots.x.setAttribute('opacity',Math.max(c(t,A0+2.75,0.3),0));
 dots.x.setAttribute('stroke',red?'#ff8f8f':'#8b949e');dots.x.setAttribute('r',20+6*Math.sin(Math.PI*c(t,A0+3.1,0.6)));lab.setAttribute('opacity',c(t,A0+3.3,0.4));
 lit.forEach((e,i)=>grow(e,c(t,A0+3.8+i*0.35,0.4)));src.setAttribute('opacity',c(t,B0+0.5,0.4));
 [[b2,0,1,'q2'],[b3,2,3,'q3']].forEach(([bx,i,j,q],n)=>{const st=C0+0.3+n*0.9;bx.setAttribute('opacity',c(t,st,0.4));grow(more[i],c(t,st+0.3,0.4));dots[q].setAttribute('opacity',c(t,st+0.5,0.2));grow(more[j],c(t,st+0.6,0.4))})}
render(0,9,9,9);
</script></body></html>''' % dict(amber=AMBER, red=RED)


def anim_scene(br, sc):
    pg = br.new_page(viewport={"width": W, "height": H}); pg.set_content(ANIM_HTML); enc = encoder(B / "intro.part.mp4")
    bt = [b["t0"] for b in sc["beats"]]
    for f in range(round(sc["dur"] * FPS)):
        pg.evaluate("a => render(...a)", [f / FPS, *bt]); enc.stdin.write(pg.screenshot(type="jpeg", quality=95))
    finish(enc, "intro"); pg.close(); (B / "intro.part.mp4").rename(B / "intro.mp4")


# ---------- the viewer, live ----------
def viz_scene(br, tl, resolved):
    html = B / "viz.html"; subprocess.run(["blast", "viz", "-o", str(html)], check=True, capture_output=True)
    pg = br.new_page(viewport={"width": W, "height": 1300}, device_scale_factor=2); pg.goto(html.as_uri()); pg.wait_for_timeout(900)
    chip = lambda s: pg.locator("#chips .chip", has_text=s); txt = lambda sel: pg.locator(sel).inner_text().replace("\n", " ")
    # the page must show what the narration says: lodash in 3 of 5 with 4.18.1 as the fix, pillow in 1 of 5 (ml-api), braces with a chain
    assert chip("lodash@4.17.15").get_attribute("aria-pressed") == "true" and "3 of 5" in txt("#a1") and "4.18.1" in txt("#a1 .tile.fix"), "viewer no longer opens on lodash, 3 of 5, 4.18.1"
    c_lo, c_pi, c_br = (mid(chip(s).bounding_box()) for s in ("lodash@4.17.15", "pillow@9.5.0", "braces@2.3.2"))
    chip("pillow@9.5.0").click(); pg.wait_for_timeout(300)
    assert "1 of 5" in txt("#a1") and "ml-api" in txt("#detail"), "pillow no longer reaches only ml-api"
    chip("braces@2.3.2").click(); pg.wait_for_timeout(300); assert pg.locator("#detail .chain").count(), "braces no longer shows a chain"
    c_t1, c_t2 = mid(pg.locator("#t1").bounding_box()), mid(pg.locator("#t2").bounding_box())
    c_fix = mid(pg.locator("#a1 .tile.fix").bounding_box()); pg.goto("about:blank"); pg.goto(html.as_uri()); pg.wait_for_timeout(900)
    t0 = tl[VIZ[0]]["start"]; T = lambda n, k: tl[n]["start"] - t0 + tl[n]["beats"][k]["t0"]; dur = sum(tl[n]["dur"] for n in VIZ)
    Top, Wide, Side, Tiles = (300, 0, 1340), (89, 120, 1742), (780, 120, 840), (330, 110, 900)
    cams = [(0, Top), (T("who", 2) - 0.4, Wide), (T("chain", 1) - 0.4, Side), (T("allchains", 0) - 0.4, (89, 60, 1742)), (T("fixtile", 0) - 0.4, Top), (T("fixtile", 1) - 0.4, Tiles)]  # the All chains picture is tall
    click = lambda p: lambda: (pg.mouse.click(*p), pg.wait_for_timeout(300))
    moves = [(T("other", 0), T("other", 0) + 0.8, c_pi), (T("chain", 0), T("chain", 0) + 0.8, c_br), (T("allchains", 0) - 0.4, T("allchains", 0) + 0.2, c_t2),
             (T("fixtile", 0) - 0.3, T("fixtile", 0) + 0.2, c_t1), (T("fixtile", 0) + 0.4, T("fixtile", 0) + 1.0, c_lo), (T("fixtile", 1) - 0.2, T("fixtile", 1) + 0.6, c_fix)]
    acts = [(T("other", 0) + 1.0, click(c_pi)), (T("chain", 0) + 1.0, click(c_br)), (T("allchains", 0) + 0.3, click(c_t2)),
            (T("fixtile", 0) + 0.25, click(c_t1)), (T("fixtile", 0) + 1.1, click(c_lo))]
    for n in VIZ:  # each callout target is measured on the live page once its camera has settled
        for a, _, k in tl[n]["notes"]:
            for i, c in enumerate(CALL[(n, k)]):
                def grab(n=n, k=k, i=i, c=c, at=tl[n]["start"] - t0 + a):
                    _, css, text, anchor = c["t"]; loc = pg.locator(css, has_text=text) if text else pg.locator(css)
                    b = loc.first.bounding_box(); x, y, w = cam_at(cams, at); s = W / w
                    r = ((b["x"] - x) * s, (b["y"] - y) * s, (b["x"] + b["width"] - x) * s, (b["y"] + b["height"] - y) * s)
                    resolved[(n, k, i)] = {"bottom": ((r[0] + r[2]) / 2, r[3]), "right": (r[2], (r[1] + r[3]) / 2), "top": ((r[0] + r[2]) / 2, r[1]), "left": (r[0], (r[1] + r[3]) / 2)}[anchor]
                acts.append((tl[n]["start"] - t0 + a - 0.05, grab))
    V10["mouse_scene"](pg, "vizblock", dur, cams, moves, acts, start=(1500, 700)); pg.close()
    for n in VIZ: cut(B / "vizblock.mp4", tl[n]["start"] - t0, tl[n]["start"] - t0 + tl[n]["dur"], tl[n]["dur"], B / f"{n}.mp4")


# ---------- terminal shots ----------
TERM_HTML = r'''<html><body style="margin:0;background:#0d1117"><div id=t style="padding:64px 80px;font:30px/1.45 Menlo,monospace;color:#d4dbe4;white-space:pre-wrap;overflow-wrap:anywhere;width:%dpx"></div>
<style>.ln{min-height:43px;margin:0 -20px;padding:0 20px}.d{opacity:.32}.hl{background:rgba(240,160,48,.13);box-shadow:inset 5px 0 0 #f0a030}
.p{color:#56d364}.c{color:#fff}.m{color:#8b949e}.k{display:inline-block;width:14px;height:32px;background:#d4dbe4;vertical-align:-5px}</style>
<script>
function draw(lines,hl){const f=new Set(hl);document.getElementById('t').innerHTML=lines.map(([id,cls,html])=>
 `<div id="L${id}" class="ln ${cls}${f.size&&!f.has(id)?' d':''}${f.has(id)?' hl':''}">${html||'&nbsp;'}</div>`).join('')}
function tok(id,t){const e=document.getElementById('L'+id),w=document.createTreeWalker(e,NodeFilter.SHOW_TEXT),ns=[];let s='';
 while(w.nextNode()){ns.push([w.currentNode,s.length]);s+=w.currentNode.data}const i=s.indexOf(t);if(i<0)return null;
 const at=k=>{for(let j=ns.length-1;j>=0;j--)if(ns[j][1]<=k)return[ns[j][0],k-ns[j][1]]};const[a,ao]=at(i),[b,bo]=at(i+t.length-1);
 const r=document.createRange();r.setStart(a,ao);r.setEnd(b,bo+1);const q=r.getClientRects()[0];return[q.left,q.top,q.right,q.bottom]}
</script></body></html>'''
TERM_W = {"fix": 1250, "diff": 1250, "run": 1760}  # fix and diff leave a column on the right for the callouts
PROMPT = '<span class=p>relate-blast $ </span>'


def term_blocks(name):
    """[(comment lines, (command id, command), output lines)] in screen order; lines are (id, text). Runs the real command."""
    if name == "fix":
        r = subprocess.run("blast fix --limit 4", shell=True, capture_output=True, text=True)
        if r.returncode: raise SystemExit(f"blast fix exited {r.returncode}\n{r.stderr}")
        steps = [l.strip() for l in r.stdout.splitlines() if re.match(r"\s*\d\. ", l)]
        assert len(steps) == 4 and "pillow" in steps[0] and "potentially covers 55" in steps[0] and "lodash@4.17.15 -> 4.18.0" in steps[3] \
            and "admin-portal, legacy-build, webshop" in steps[3], "blast fix output changed: re-check the callouts"
        return [([], ("c0", "blast fix --limit 4"), [(f"s{i + 1}", l) for i, l in enumerate(steps)])]
    if name == "diff":
        r = subprocess.run(DIFF, shell=True, capture_output=True, text=True)
        if r.returncode != 1: raise SystemExit(f"blast diff exited {r.returncode}, expected 1\n{r.stderr}")
        out = r.stdout.rstrip("\n").split("\n")[:8]
        assert "introduced: 36" in out[1] and "resolved: 23" in out[1] and all("axios@1.6.0" in l for l in out[4:8]), "blast diff output changed: re-check the callouts"
        return [([], ("c0", DIFF), [(f"o{i}", l) for i, l in enumerate(out)]), ([], ("c1", "echo $?"), [("e1", str(r.returncode))])]
    return [([(f"m{i}", c)], (f"r{i}", cmd), []) for i, (c, cmd) in enumerate(RUN)]


def term_html(blocks, shown, before, since):
    html, done = [], True
    for j, (pre, (cid, cmd), out) in enumerate(blocks[:shown]):
        s = 99 if j < before else since - (j - before) * 1.2  # commands new in this caption are typed one after another
        if s < 0: done = False; break
        n = round(len(cmd) * min(s / 0.8, 1))
        html += [[i, "", f"<span class=m>{esc(c)}</span>"] for i, c in pre]
        html.append([cid, "", PROMPT + f"<span class=c>{esc(cmd[:n])}</span>" + ("<span class=k></span>" if n < len(cmd) else "")])
        if s < 1.1: done = False; break
        html += [[i, "", esc(l)] for i, l in out]
    if done: html.append(["pr", "", PROMPT + "<span class=k></span>"])
    return html


def term_scene(br, shot, name, sc, resolved):
    blocks = term_blocks(name); beats = sc["beats"]; shown = SHOWN[shot]
    pg = br.new_page(viewport={"width": W, "height": H}, device_scale_factor=2); pg.set_content(TERM_HTML % TERM_W[name])
    pg.evaluate("a => draw(a[0], a[1])", [term_html(blocks, len(blocks), len(blocks), 0), []])  # the finished page: where each callout's word is
    for (n, k), cs in CALL.items():
        for i, c in enumerate(cs):
            if n == shot:
                r = pg.evaluate("a => tok(a[0], a[1])", list(c["t"][1:]))
                assert r, f"{shot}: '{c['t'][2]}' not on line {c['t'][1]}"; resolved[(n, k, i)] = r
    enc = encoder(B / f"{shot}.part.mp4"); last, data = None, b""
    for f in range(round(sc["dur"] * FPS)):
        t = f / FPS; k = max([i for i, b in enumerate(beats) if t >= b["t0"] - 0.05] or [0])
        html = term_html(blocks, shown[k], shown[k - 1] if k else 0, t - beats[k]["t0"])
        hl = BARS.get((shot, k), []) if t >= beats[0]["t0"] - 0.05 else []; key = (str(html), tuple(hl))
        if key != last: pg.evaluate("a => draw(a[0], a[1])", [html, hl]); data = pg.screenshot(type="jpeg", quality=95); last = key
        enc.stdin.write(data)
    finish(enc, shot); pg.close(); (B / f"{shot}.part.mp4").rename(B / f"{shot}.mp4")


# ---------- cards ----------
CARD = '''<body style="margin:0;background:#0d1117;color:#d4dbe4;font-family:-apple-system,Helvetica,Arial,sans-serif;height:1080px;display:flex;flex-direction:column;justify-content:center;align-items:center">%s</body>'''
TITLE = CARD % '''<div style="font:600 22px -apple-system,Helvetica,Arial,sans-serif;letter-spacing:.14em;text-transform:uppercase;color:#f0a030;border:1px solid rgba(240,160,48,.55);border-radius:5px;padding:6px 14px">Relate by Neo4j hackathon</div>
  <div style="margin-top:36px;font:700 128px/1 -apple-system,Helvetica,Arial,sans-serif;color:#fff">Blast</div>
  <div style="margin-top:34px;font:38px/1.4 -apple-system,Helvetica,Arial,sans-serif;max-width:1300px;text-align:center">Which of your projects use a package with a known security problem?</div>'''
CLOSE = CARD % '''<div style="font:700 120px/1 -apple-system,Helvetica,Arial,sans-serif;color:#fff">Blast</div>
  <div style="margin-top:30px;font:36px/1.4 -apple-system,Helvetica,Arial,sans-serif;max-width:1350px;text-align:center">Blast tells you which of your projects use a package with a known security problem.</div>
  <div style="margin-top:44px;font:34px Menlo,monospace;color:#56d364">github.com/jaimejarauta/relate-blast</div>
  <div style="margin-top:22px;font:26px -apple-system,Helvetica,Arial,sans-serif;color:#8b949e">Free and open source. Built on Relate.</div>
  <div style="margin-top:22px;width:64px;height:3px;background:#f0a030"></div>'''
CREDIT = '<div style="position:absolute;right:28px;bottom:14px;font:22px -apple-system,Helvetica,Arial,sans-serif;color:#9aa4ae">Music: "Where Dreams Drift" by Ketsa, licensed under CC BY 4.0</div>'


def card(br, shot, html, dur, fade_out):
    pg = br.new_page(viewport={"width": W, "height": H}); pg.set_content(html); pg.screenshot(path=B / f"{shot}.png"); pg.close()
    vf = f"scale={W}:{H}" + (f",fade=t=out:st={dur - 0.5:.3f}:d=0.5" if fade_out else "")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-loop", "1", "-framerate", str(FPS), "-i", B / f"{shot}.png", "-t", f"{dur:.3f}", "-vf", vf,
                    "-c:v", "libx264", "-preset", "medium", "-crf", "17", "-pix_fmt", "yuv420p", B / f"{shot}.mp4"], check=True)


# ---------- overlays: subtitles, callouts, credit ----------
CAP = ('<div style="position:absolute;left:0;right:0;bottom:46px;display:flex;justify-content:center"><div style="max-width:1380px;box-sizing:border-box;'
       'background:rgba(8,10,14,.82);color:#fff;font:500 29px/1.35 -apple-system,Helvetica,Arial,sans-serif;text-align:center;padding:9px 20px;border-radius:7px">{}</div></div>')
CALLOUT_JS = r'''([items, col]) => {
 const NS='http://www.w3.org/2000/svg', svg=document.createElementNS(NS,'svg'); svg.setAttribute('width',1920); svg.setAttribute('height',1080);
 svg.style.cssText='position:absolute;left:0;top:0'; document.body.appendChild(svg);
 const ln=(pts,w)=>{const p=document.createElementNS(NS,'polyline');p.setAttribute('points',pts.map(q=>q.join(',')).join(' '));
  p.setAttribute('fill','none');p.setAttribute('stroke','#f0a030');p.setAttribute('stroke-width',w);svg.appendChild(p)};
 const dot=(x,y)=>{const c=document.createElementNS(NS,'circle');c.setAttribute('cx',x);c.setAttribute('cy',y);c.setAttribute('r',5);c.setAttribute('fill','#f0a030');svg.appendChild(c)};
 let lastBottom=-1e9;
 items.sort((a,b)=>(a.rect?a.rect[3]:a.pt[1])-(b.rect?b.rect[3]:b.pt[1]));
 for(const it of items){const d=document.createElement('div');d.textContent=it.text;
  d.style.cssText='position:absolute;max-width:520px;font:600 26px/1.3 -apple-system,Helvetica,Arial,sans-serif;color:#ffd58a;background:rgba(13,17,23,.92);border:1px solid rgba(240,160,48,.75);border-radius:5px;padding:5px 11px';
  document.body.appendChild(d); const w=d.offsetWidth,h=d.offsetHeight;
  if(it.rect){const [x0,,x1,y1]=it.rect, yb=y1+3; let top=Math.max(yb-h/2,lastBottom+10); top=Math.min(top,930-h);
   d.style.left=col+'px'; d.style.top=top+'px'; lastBottom=top+h; ln([[x0,yb],[x1,yb]],2.5); ln([[x1,yb],[col-18,yb],[col,top+h/2]],2)}
  else{const [tx,ty]=it.pt; let L=tx+it.dx, T=Math.min(ty+it.dy,930-h); L=Math.max(20,Math.min(L,1900-w)); d.style.left=L+'px'; d.style.top=T+'px';
   const nx=Math.max(L,Math.min(tx,L+w)), ny=Math.max(T,Math.min(ty,T+h)); ln([[tx,ty],[nx,ny]],2); dot(tx,ty)}}}'''


def overlays(br, tl, total, resolved):
    (B / "ov").mkdir(exist_ok=True); pg = br.new_page(viewport={"width": W, "height": H}); ovs, caps = [], []
    def png(tag, html="", items=None, col=0):
        p = B / "ov" / f"{tag}.png"; pg.set_content(f'<body style="margin:0;background:transparent">{html}</body>')
        if items: pg.evaluate(CALLOUT_JS, [items, col])
        pg.screenshot(path=p, omit_background=True); return p
    for name, sc in tl.items():
        for k, b in enumerate(sc["beats"]):
            a, z = sc["start"] + b["t0"], sc["start"] + b["t1"]; caps.append((a, z, b["cap"], b["wav"]))
            ovs.append((a - 0.05, z + 0.15, png(f"{name}{k}c", CAP.format(esc(b["cap"])))))
        for a, z, k in sc["notes"]:
            items = []
            for i, c in enumerate(CALL[(name, k)]):
                kind = c["t"][0]; r = resolved.get((name, k, i)) if kind != "px" else c["t"][1:]
                assert r, f"callout {name} {k} {i} was not placed"
                items.append(dict(text=c["text"], rect=r) if kind == "tok" else dict(text=c["text"], pt=list(r), dx=c["dx"], dy=c["dy"]))
            ovs.append((sc["start"] + a, sc["start"] + z, png(f"{name}{k}n", items=items, col=TERM_W.get(SHOTS[name][-1], 0) + 110)))
    ovs.append((total - 6.0, total, png("credit", CREDIT)))
    pg.close(); return ovs, caps


def assemble(br, tl, total, resolved):
    ovs, caps = overlays(br, tl, total, resolved)
    norm = "".join(f"[{i}:v]fps={FPS},format=yuv420p,setsar=1,setpts=PTS-STARTPTS[s{i}];" for i in range(len(tl)))  # shots differ in colour range and pixel aspect
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *sum([["-i", B / f"{n}.mp4"] for n in tl], []), "-filter_complex",
                    norm + "".join(f"[s{i}]" for i in range(len(tl))) + f"concat=n={len(tl)}:v=1:a=0[v]", "-map", "[v]",
                    "-c:v", "libx264", "-preset", "medium", "-crf", "16", "-pix_fmt", "yuv420p", B / "silent.mp4"], check=True)
    ins = sum([["-i", c[3]] for c in caps], []); f = ";".join(f"[{i}:a]adelay={int(c[0] * 1000)}|{int(c[0] * 1000)}[a{i}]" for i, c in enumerate(caps))
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *ins, "-filter_complex", f + ";" + "".join(f"[a{i}]" for i in range(len(caps))) + f"amix=inputs={len(caps)}:normalize=0,apad=whole_dur={total:.2f}",
                    "-t", f"{total:.2f}", "-ar", "48000", B / "voice.wav"], check=True)
    music = ("[0:a]aformat=sample_rates=48000:channel_layouts=stereo,asplit[v][sc];"
             "[1:a]aformat=sample_rates=48000:channel_layouts=stereo,volume=-21dB,afade=t=in:d=2,afade=t=out:st=%.2f:d=3[m];"
             "[m][sc]sidechaincompress=threshold=0.02:ratio=6:attack=20:release=500[d];[v][d]amix=inputs=2:duration=longest:normalize=0,loudnorm=I=-16:TP=-1.5:LRA=9[a]" % (total - 3))
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", B / "voice.wav", "-stream_loop", "-1", "-i", MUSIC, "-filter_complex", music, "-map", "[a]", "-t", f"{total:.2f}", "-ar", "48000", B / "mix.wav"], check=True)
    oi = sum([["-i", o[2]] for o in ovs], []); chain, last = [], "0:v"
    for i, (a, z, _) in enumerate(ovs): chain.append(f"[{last}][{i + 2}:v]overlay=enable='between(t,{a:.3f},{z:.3f})'[v{i}]"); last = f"v{i}"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", B / "silent.mp4", "-i", B / "mix.wav", *oi, "-filter_complex", ";".join(chain), "-map", f"[{last}]", "-map", "1:a",
                    "-c:v", "libx264", "-preset", "medium", "-crf", "20", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", "-shortest", OUT / "blast-demo-v13.mp4"], check=True)
    (OUT / "blast-demo-v13.srt").write_text("\n".join(f"{i + 1}\n{ts(a)} --> {ts(b)}\n{c}\n" for i, (a, b, c, _) in enumerate(caps)))
    (OUT / "narration-v13.txt").write_text("\n\n".join(" ".join(c for _, c in beats) for beats in N.NARR.values()) + "\n")


def main():
    tl, total = timeline(); B.mkdir(parents=True, exist_ok=True); resolved = {}
    print({n: (round(s["start"], 1), round(s["dur"], 1)) for n, s in tl.items()}, round(total, 1), flush=True)
    if total > 120: raise SystemExit("longer than 2:00")
    with sync_playwright() as p:
        br = p.chromium.launch()
        card(br, "title", TITLE, tl["title"]["dur"], True); anim_scene(br, tl["intro"]); viz_scene(br, tl, resolved)
        for name in ("fixterm", "diff", "run"): term_scene(br, name, SHOTS[name][1], tl[name], resolved)
        for name in ("mcpA", "mcpB", "mcpC"): _, sc, a, b = SHOTS[name]; cut(ROOT / "build" / "v10" / "scenes" / f"{sc}.mp4", a, b, tl[name]["dur"], B / f"{name}.mp4")
        card(br, "close", CLOSE, tl["close"]["dur"], False)
        assemble(br, tl, total, resolved); br.close()


if __name__ == "__main__":
    main()
