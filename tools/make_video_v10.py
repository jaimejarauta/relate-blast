#!/usr/bin/env python3
"""Build docs/video/blast-demo-v10.mp4 (+ .srt, narration-v10.txt). Every picture is the real tool, nothing is drawn:
 - terminal scenes: the output of the real `blast` commands, run at build time and laid out in a large-font terminal page,
   with the lines being spoken about highlighted and the camera zoomed on them;
 - viz (first): the real `blast viz` page, driven with real clicks: it opens on lodash (projects reached, fix tile), a click on braces
   shows its chain as boxes, a click on the project lights the chain up, then the Incident drill tab;
 - mcp: the real MCP Inspector (npx @modelcontextprotocol/inspector, Node 24) connected to `blast mcp --read-only`, driving a real tool call.
Voice: Kokoro (tools/tts_kokoro.py v10, cached in build/cache/tts). Music: "Where Dreams Drift" by Ketsa, CC BY 4.0, quiet and ducked under the voice (docs/video/music).
From the repo root (needs .venv from `uv sync --frozen`, ffmpeg, node@24, the voice already synthesised):
  uv run --with playwright playwright install chromium                    # once: the browser the scenes are filmed in
  uv run --with playwright python tools/make_video_v10.py [scene ...]      # scenes named on the command line are re-rendered
A cached scene is reused only if its command, narration timing, graph store and this script are unchanged (build/v10/scenes/*.key);
for the release, delete build/v10 and render everything. A terminal command that exits with an unexpected status stops the build."""
import hashlib, json, os, re, shutil, subprocess, sys, time, wave
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent; os.chdir(ROOT)
NODE = "/opt/homebrew/opt/node@24/bin"
os.environ["PATH"] = f"{ROOT / '.venv/bin'}:{NODE}:{os.environ['PATH']}"; sys.path.insert(0, str(ROOT / "tools"))
import narration_v10 as N
from playwright.sync_api import sync_playwright

B = ROOT / "build" / "v10"; SC = B / "scenes"; CACHE = ROOT / "build" / "cache"; OUT = ROOT / "docs" / "video"; MUSIC = OUT / "music" / "where-dreams-drift.mp3"
W, H, FPS = 1920, 1080, 30
LEAD, GAP, TAIL = N.PAUSES; EXTRA = {"viz": 2.5, "mcp": 2.5, "end": 1.5}  # seconds of picture after the last sentence
TERM = {  # scene -> (command shown and run, focus phases per sentence; a phase is a list of output line numbers, -1 = the command, -2 = the closing comment, "all")
    "diff": ("blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json --fail-on-new", [[[0, 1], [3, 4, 5, 6, 7]], [[-1]]]),
    "end": ("blast query \"MATCH (p:Project)-[:DIRECT]->(:Package {name: 'lodash'}) RETURN p.name\"", [[["all"]], [[-2]]]),
}
SHOW = {"diff": 8}  # the command runs in full (its real exit status is checked); the page shows only its first lines
EXPECT = {"diff": 1}  # exit status each command must have; the default is 0. `diff --fail-on-new` exits 1 on the demo candidate, as it would in CI
TAILTXT = "# git clone https://github.com/jaimejarauta/relate-blast\n# then follow the quick start in the README"


def digest(*parts): return hashlib.sha1(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:16]
def scene_key(name, tl):  # what a scene's picture depends on: its command, its beats and timing, the store it reads, the code that draws it
    src = hashlib.sha1(b"".join(p.read_bytes() for p in [Path(__file__), *sorted((ROOT / "src" / "relate_blast").glob("*.py"))])).hexdigest()
    store = ROOT / "data" / "blast.rl"; sc = tl[name]
    beats = [(b["t0"], b["t1"], b["cap"], b["wav"].name) for b in sc["beats"]]
    inputs = [hashlib.sha1(p.read_bytes()).hexdigest() for p in sorted((ROOT / "examples").rglob("package-lock.json"))] if name == "diff" else []  # the CI scene reads both lockfiles
    return digest(name, TERM.get(name), round(sc["dur"], 3), beats, src, inputs, hashlib.sha1(store.read_bytes()).hexdigest() if store.is_file() else "")


def clip(s): return CACHE / "tts" / f"{digest(s, N.VOICE, N.SPEED, N.TRIM)}.wav"
def wavlen(p):
    with wave.open(str(p)) as w: return w.getnframes() / w.getframerate()
def ease(x): x = min(max(x, 0), 1); return x * x * (3 - 2 * x)
def lerp(a, b, e): return a + (b - a) * e


def timeline():
    tl, t = {}, 0.0
    for name, beats in N.NARR.items():
        rel, t0 = [], LEAD
        for spoken, cap in beats:
            d = wavlen(clip(spoken)); rel.append(dict(t0=t0, t1=t0 + d, cap=cap, wav=clip(spoken))); t0 += d + GAP
        dur = rel[-1]["t1"] + TAIL + EXTRA.get(name, 0); tl[name] = dict(start=t, dur=dur, beats=rel); t += dur
    return tl, t


def finish(enc, what):
    enc.stdin.close()
    if enc.wait(): raise SystemExit(f"ffmpeg failed while encoding {what}")


def encoder(path):
    return subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "image2pipe", "-framerate", str(FPS), "-c:v", "mjpeg", "-i", "-",
                             "-vf", f"scale={W}:{H}:flags=lanczos", "-c:v", "libx264", "-preset", "medium", "-crf", "17", "-pix_fmt", "yuv420p", str(path)], stdin=subprocess.PIPE)


def shot(pg, cam):
    x, y, w = cam; return pg.screenshot(type="jpeg", quality=95, clip={"x": x, "y": y, "width": w, "height": w * 9 / 16})


def cam_at(keys, t, tr=0.8):  # keys: [(time, (x, y, w))]; each change eases over tr seconds from its key time (keys at least tr apart)
    cur = keys[0][1]
    for ta, c in keys[1:]:
        if t >= ta + tr: cur = c
        elif t >= ta: cur = tuple(lerp(p, q, ease((t - ta) / tr)) for p, q in zip(cur, c)); break
        else: break
    return cur


# ---------- terminal scenes ----------
TERM_HTML = r'''<html><body style="margin:0;background:#0d1117"><div id=t style="padding:70px 80px;font:30px/1.45 Menlo,monospace;color:#d4dbe4;white-space:pre-wrap;overflow-wrap:anywhere;width:1760px"></div>
<style>.d{opacity:.28}.p{color:#56d364}.c{color:#fff}.k{display:inline-block;width:14px;height:32px;background:#d4dbe4;vertical-align:-5px}.ln{min-height:43px}</style>
<script>
const esc=s=>s.replace(/&/g,'&amp;').replace(/</g,'&lt;');
function setTerm(cmd,nc,out,showOut,focus,tail,nt){const f=focus?new Set(focus):null,cl=i=>f&&!f.has(i)?' d':'';
 let h=`<div class="ln${cl(-1)}" id=l-1><span class=p>relate-blast $ </span><span class=c>${esc(cmd.slice(0,nc))}</span>${showOut||nc>=cmd.length?'':'<span class=k></span>'}</div>`;
 if(showOut)out.forEach((l,i)=>h+=`<div class="ln${cl(i)}" id=l${i}>${l?esc(l):'&nbsp;'}</div>`);
 if(showOut)h+=`<div class="ln${cl(-2)}" id=l-2><span class=p>relate-blast $ </span><span style="color:#8b949e">${esc(tail.slice(0,nt))}</span>${nt<tail.length?'<span class=k></span>':''}${nt==0?'<span class=k></span>':''}</div>`;
 document.getElementById('t').innerHTML=h}
function rect(i){const e=document.getElementById('l'+i);if(!e)return null;const r=document.createRange();r.selectNodeContents(e);const b=r.getBoundingClientRect();return [b.left,b.top,b.right,b.bottom]}
</script></body></html>'''


def cam_for(idx, rects, nout):
    ids = list(range(nout)) + [-1] if "all" in idx else idx
    rs = [rects[i] for i in ids if rects.get(i)]
    x0, y0 = min(r[0] for r in rs) - 20, min(r[1] for r in rs) - 10; x1, y1 = max(r[2] for r in rs) + 20, max(r[3] for r in rs) + 10
    w = max(x1 - x0 + 220, 1000, ((y1 - y0) + 200) / 0.75 * 16 / 9); w = min(w, W); h = w * 9 / 16
    return (min(max((x0 + x1) / 2 - w / 2, 0), W - w), min(max((y0 + y1) / 2 - h * 0.42, 0), H - h), w)


def term_scene(br, name, tl):
    cmd, plan = TERM[name]; run = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if run.returncode != EXPECT.get(name, 0): raise SystemExit(f"{name}: `{cmd}` exited {run.returncode}, expected {EXPECT.get(name, 0)}\n{run.stderr}")
    out = run.stdout.rstrip("\n").split("\n")[:SHOW.get(name)]
    tail = TAILTXT if name == "end" else ""
    pg = br.new_page(viewport={"width": W, "height": H}, device_scale_factor=2); pg.set_content(TERM_HTML)
    pg.evaluate("a => setTerm(...a)", [cmd, len(cmd), out, True, None, tail, len(tail)])
    rects = {i: pg.evaluate("i => rect(i)", i) for i in list(range(len(out))) + [-1, -2] if pg.evaluate("i => !!document.getElementById('l'+i)", i)}
    sc = tl[name]; td = min(0.7, 0.03 * len(cmd)); phases = []  # (start time, lines, cam)
    for beat, ph in zip(sc["beats"], plan):
        for k, lines in enumerate(ph): phases.append((beat["t0"] + (beat["t1"] - beat["t0"]) * k / len(ph), lines, cam_for(lines, rects, len(out))))
    keys = [(0.0, phases[0][2])] + [(t, c) for t, _, c in phases]
    enc = encoder(SC / f"{name}.part.mp4"); last = (None, None); data = b""
    for f in range(round(sc["dur"] * FPS)):
        t = f / FPS; nc = round(len(cmd) * min(max((t - 0.15) / td, 0), 1)); show = t >= td + 0.3
        cur = [p for p in phases if t >= p[0]]; lines = cur[-1][1] if cur else None
        focus = None if not lines or "all" in lines else lines
        nt = round(len(tail) * min(max((t - phases[-1][0] - 0.8) / 1.8, 0), 1)) if tail else 0
        cam = cam_at(keys, t); key = ((nc, show, tuple(focus or ()), nt), tuple(round(v, 1) for v in cam))
        if key != last:
            pg.evaluate("a => setTerm(...a)", [cmd, nc, out, show, focus, tail, nt]); data = shot(pg, cam); last = key
        enc.stdin.write(data)
    finish(enc, name); pg.close(); (SC / f"{name}.part.mp4").rename(SC / f"{name}.mp4")


# ---------- browser scenes (viewer, inspector) ----------
CURSOR = '''(() => {const c = document.createElement('div'); c.id = '__cur'; c.style.cssText = 'position:fixed;left:0;top:0;z-index:2147483647;pointer-events:none';
 c.innerHTML = '<svg style="width:34px;height:34px;max-width:none;min-width:0;margin:0;display:block" viewBox="0 0 24 24"><path d="M3 2l15 9-7 1.5L8 20z" fill="#fff" stroke="#000" stroke-width="1.4" stroke-linejoin="round"/></svg>'; document.body.appendChild(c);
 c.style.transformOrigin = '0 0'; window.__mv = (x, y, k) => { c.style.transform = `translate(${x}px,${y}px) scale(${k})`; }; window.__mv(1500, 700, 1)})()'''


def mouse_scene(pg, name, dur, cams, moves, actions, start=(1500, 700)):
    """cams [(t, cam)]; moves [(t0, t1, (x, y))] glide the cursor; actions [(t, fn)] run once (clicks, typing), then the loop goes on."""
    enc = encoder(SC / f"{name}.part.mp4"); pos = start; actions = sorted(actions, key=lambda a: a[0]); pg.evaluate(CURSOR)
    for f in range(round(dur * FPS)):
        t = f / FPS
        while actions and t >= actions[0][0]: actions.pop(0)[1]()
        cur, base = pos, pos
        for t0, t1, p in moves:  # position = last finished move, easing into the running one
            if t >= t1: base = p
            elif t >= t0: cur = (lerp(base[0], p[0], ease((t - t0) / (t1 - t0))), lerp(base[1], p[1], ease((t - t0) / (t1 - t0)))); break
        else: cur = base
        pg.mouse.move(*cur); cam = cam_at(cams, t); pg.evaluate("p => window.__mv(p[0], p[1], p[2])", [*cur, cam[2] / W])
        enc.stdin.write(shot(pg, cam))
    finish(enc, name); (SC / f"{name}.part.mp4").rename(SC / f"{name}.mp4")


def mid(b): return (b["x"] + b["width"] / 2, b["y"] + b["height"] / 2)


def viz_scene(br, tl):
    html = B / "viz.html"; subprocess.run(["blast", "viz", "-o", str(html)], check=True, capture_output=True)
    pg = br.new_page(viewport={"width": W, "height": 1300}, device_scale_factor=2); pg.goto(html.as_uri()); pg.wait_for_timeout(900)
    chip = lambda s: pg.locator("#chips .chip", has_text=s); box = lambda l: mid(l.bounding_box())
    txt = lambda sel: pg.locator(sel).inner_text().replace("\n", " ")
    # the page must open on what the narration says: lodash, 3 of 5 projects, a fix tile; braces then reaches legacy-build; the drill opens on braces
    assert chip("lodash@4.17.15").get_attribute("aria-pressed") == "true" and "3 of 5" in txt("#a1") and "fix: upgrade lodash" in txt("#a1"), "viewer no longer opens on lodash, 3 of 5, fix"
    c_fix, c_br = box(pg.locator("#a1 .tile.fix")), box(chip("braces@2.3.2"))
    chip("braces@2.3.2").click(); pg.wait_for_timeout(300); c_leg = box(pg.locator("#g g.node", has_text="legacy-build").locator("rect"))
    assert pg.locator("#detail .chain").count() and "legacy-build" in txt("#detail"), "braces no longer shows a chain from legacy-build"
    c_t3 = box(pg.locator("#t3")); pg.locator("#t3").click(); c_rep = box(pg.locator("#replay")); pg.goto("about:blank"); pg.goto(html.as_uri()); pg.wait_for_timeout(900)
    sc = tl["viz"]; bt = [b["t0"] for b in sc["beats"]]
    Top, Tiles, Side, Graph, Drill = (300, 0, 1340), (330, 110, 900), (780, 120, 840), (330, 470, 1300), (330, 220, 1300)
    def drill():
        pg.mouse.click(*c_t3); pg.wait_for_timeout(200)
        assert "braces" in txt("#a3") and "3 of 5" in txt("#a3"), "the drill no longer opens on braces"
    click = lambda p: lambda: (pg.mouse.click(*p), pg.wait_for_timeout(300))
    cams = [(0, Top), (bt[1], Tiles), (bt[2], Side), (bt[3], Graph), (bt[4] - 0.9, Top), (bt[4] + 0.6, Drill)]
    moves = [(bt[1] + 1.5, bt[1] + 2.5, c_fix), (bt[2] - 0.6, bt[2] + 0.4, c_br), (bt[3] - 0.6, bt[3] + 0.4, c_leg), (bt[4] - 0.8, bt[4] + 0.2, c_t3), (bt[4] + 1.6, bt[4] + 2.6, c_rep)]
    acts = [(bt[2] + 0.5, click(c_br)), (bt[3] + 0.5, click(c_leg)), (bt[4] + 0.3, drill), (bt[4] + 2.8, click(c_rep))]  # replay the spread once the camera has settled on the drill
    mouse_scene(pg, "viz", sc["dur"], cams, moves, acts, start=(1500, 700)); pg.close()


def inspector_scene(br, tl):
    log = open(B / "inspector.log", "w"); env = dict(os.environ, MCP_AUTO_OPEN_ENABLED="false")
    proc = subprocess.Popen(["npx", "-y", "@modelcontextprotocol/inspector@2.18.0", "--web", "blast", "--db", "data/blast.rl", "mcp", "--read-only"], stdout=log, stderr=subprocess.STDOUT, env=env)
    try:
        for _ in range(120):
            m = re.search(r"(http://127\.0\.0\.1:\d+\?MCP_INSPECTOR_API_TOKEN=\w+)", (B / "inspector.log").read_text())
            if m: break
            time.sleep(1)
        else: raise SystemExit("inspector did not start")
        pg = br.new_page(viewport={"width": W, "height": H}, device_scale_factor=2); pg.goto(m[1]); pg.wait_for_timeout(2500)
        sc = tl["mcp"]; b0, b1 = sc["beats"][0]["t0"], sc["beats"][1]["t0"]
        Cd, Ct, Cf, Rt, Rb = (0, 200, 900), (0, 70, 1300), (400, 90, 1100), (940, 190, 560), (940, 640, 560)
        def connect():
            pg.mouse.click(590, 300); pg.get_by_text("Connected").first.wait_for(timeout=30000); pg.wait_for_timeout(500)
        def typing():
            for ch in "lodash@4.17.15": pg.keyboard.type(ch); pg.wait_for_timeout(45)
        def run():
            pg.get_by_text("Execute Tool").click(); pg.get_by_text("verdict").first.wait_for(timeout=30000); pg.wait_for_timeout(500)
        def scroll():
            for _ in range(10): pg.mouse.wheel(0, 70); pg.wait_for_timeout(30)
        pg.evaluate("1")  # warm up the first screenshot
        tools = lambda: pg.get_by_text("Tools", exact=True).first.click()
        cams = [(0, Cd), (b0 + 5.2, Ct), (b1 + 0.3, Cf), (b1 + 4.3, Rt), (b1 + 5.2, Rb)]
        moves = [(b0 + 3.0, b0 + 4.0, (590, 300)), (b0 + 5.0, b0 + 5.4, (910, 30)), (b1 - 0.5, b1 + 0.4, (140, 256)), (b1 + 0.7, b1 + 1.2, (900, 306)), (b1 + 3.0, b1 + 3.8, (498, 455)), (b1 + 4.4, b1 + 5.0, (1200, 600))]
        acts = [(b0 + 4.2, connect), (b0 + 5.4, tools), (b1 + 0.4, lambda: pg.get_by_text("check_blast_radius").first.click()),
                (b1 + 1.2, lambda: pg.mouse.click(900, 306)), (b1 + 1.4, typing), (b1 + 4.0, run), (b1 + 5.0, scroll)]
        mouse_scene(pg, "mcp", sc["dur"], cams, moves, acts, start=(1000, 700)); pg.close()
    finally: proc.terminate(); proc.wait()


# ---------- assembly ----------
def captions(br, tl):
    (B / "caps").mkdir(exist_ok=True); pg = br.new_page(viewport={"width": W, "height": H}); caps = []
    for name, sc in tl.items():
        for b in sc["beats"]: caps.append((sc["start"] + b["t0"], sc["start"] + b["t1"], b["cap"], b["wav"]))
    for i, (_, _, c, _) in enumerate(caps):
        pg.set_content(f'<body style="margin:0;background:transparent"><div style="position:absolute;left:0;right:0;bottom:46px;display:flex;justify-content:center"><div style="max-width:1380px;box-sizing:border-box;background:rgba(8,10,14,.82);color:#fff;font:500 29px/1.35 -apple-system,Helvetica,Arial,sans-serif;text-align:center;padding:9px 20px;border-radius:7px">{c.replace("<", "&lt;")}</div></div>')
        pg.screenshot(path=B / "caps" / f"{i}.png", omit_background=True)
    pg.close(); return caps


def ts(s): return f"{int(s // 3600):02d}:{int(s % 3600 // 60):02d}:{int(s % 60):02d},{int(s % 1 * 1000):03d}"


def assemble(br, tl, total):
    caps = captions(br, tl)
    (B / "scenes.txt").write_text("".join(f"file '{SC / (n + '.mp4')}'\n" for n in tl))
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", B / "scenes.txt", "-c", "copy", B / "silent.mp4"], check=True)
    ins = sum([["-i", c[3]] for c in caps], []); f = ";".join(f"[{i}:a]adelay={int(c[0] * 1000)}|{int(c[0] * 1000)}[a{i}]" for i, c in enumerate(caps))
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *ins, "-filter_complex", f + ";" + "".join(f"[a{i}]" for i in range(len(caps))) + f"amix=inputs={len(caps)}:normalize=0,apad=whole_dur={total:.2f}",
                    "-t", f"{total:.2f}", "-ar", "48000", B / "voice.wav"], check=True)
    music = ("[0:a]aformat=sample_rates=48000:channel_layouts=stereo,asplit[v][sc];"  # quiet bed, ducked further while someone speaks
             "[1:a]aformat=sample_rates=48000:channel_layouts=stereo,volume=-21dB,afade=t=in:d=2,afade=t=out:st=%.2f:d=3[m];"
             "[m][sc]sidechaincompress=threshold=0.02:ratio=6:attack=20:release=500[d];[v][d]amix=inputs=2:duration=longest:normalize=0,loudnorm=I=-16:TP=-1.5:LRA=9[a]" % (total - 3))
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", B / "voice.wav", "-stream_loop", "-1", "-i", MUSIC, "-filter_complex", music, "-map", "[a]", "-t", f"{total:.2f}", "-ar", "48000", B / "mix.wav"], check=True)
    ci = sum([["-i", B / "caps" / f"{i}.png"] for i in range(len(caps))], []); chain, last = [], "0:v"
    for i, (a, b, _, _) in enumerate(caps): chain.append(f"[{last}][{i + 2}:v]overlay=enable='between(t,{a - 0.05:.3f},{b + 0.15:.3f})'[v{i}]"); last = f"v{i}"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", B / "silent.mp4", "-i", B / "mix.wav", *ci, "-filter_complex", ";".join(chain), "-map", f"[{last}]", "-map", "1:a",
                    "-c:v", "libx264", "-preset", "medium", "-crf", "18", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", "-shortest", OUT / "blast-demo-v10.mp4"], check=True)
    (OUT / "blast-demo-v10.srt").write_text("\n".join(f"{i + 1}\n{ts(a)} --> {ts(b)}\n{c}\n" for i, (a, b, c, _) in enumerate(caps)))
    (OUT / "narration-v10.txt").write_text(re.sub(r"\[(.+?)\]\(/.+?/\)", r"\1", "\n\n".join(" ".join(s for s, _ in beats) for beats in N.NARR.values())) + "\n")


def main():
    tl, total = timeline(); SC.mkdir(parents=True, exist_ok=True); B.mkdir(exist_ok=True)
    for n in sys.argv[1:]: (SC / f"{n}.mp4").unlink(missing_ok=True)
    for n in tl:
        key = SC / f"{n}.key"  # a scene with no recorded key (older build) is redrawn too
        if (SC / f"{n}.mp4").exists() and (not key.exists() or key.read_text() != scene_key(n, tl)):
            print("stale scene, redrawing", n, flush=True); (SC / f"{n}.mp4").unlink()
    print({n: (round(s["start"], 1), round(s["dur"], 1)) for n, s in tl.items()}, round(total, 1), flush=True)
    with sync_playwright() as p:
        br = p.chromium.launch()
        for name in tl:
            if (SC / f"{name}.mp4").exists(): continue
            print("render", name, flush=True)
            {"viz": lambda: viz_scene(br, tl), "mcp": lambda: inspector_scene(br, tl)}.get(name, lambda: term_scene(br, name, tl))()
            (SC / f"{name}.key").write_text(scene_key(name, tl))
        assemble(br, tl, total); br.close()


main()
