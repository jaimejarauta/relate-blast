#!/usr/bin/env python3
"""Build docs/video/blast-demo-<ver>.mp4 (+ .srt, narration-<ver>.txt) for ver = v3 (default) to v6: animated diagrams
drawn in tools/video_<ver>.html (v6 reuses the v5 stage), filled with numbers parsed from live `blast` output, plus the real viewer driven with a
visible cursor. The script and its timing knobs live in tools/narration_<ver>.py.

From the repo root:
 1. voice (Kokoro-82M, local): see tools/tts_kokoro.py, argument <ver>  -> one wav per sentence in build/cache/tts
 2. uv run --with playwright python tools/make_video_v3.py [v4|v5|v6] (add --stills for one PNG per beat in build/<ver>/stills)
The build is incremental: sentences and rendered scenes are cached under build/cache by content hash, so a rerun only
synthesises the sentences and renders the scenes that changed, then joins the scene files without re-encoding.
Everything on screen is original: HTML/SVG rendered by Chromium frame by frame (CSS animations seeked to the frame time,
so the result is deterministic), no logos, no third-party media, voice only (no music or background tone).
"""
import hashlib, importlib, json, os, re, shutil, subprocess, sys, wave
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent; os.chdir(ROOT)
os.environ["PATH"] = f"{ROOT / '.venv/bin'}:{os.environ['PATH']}"; sys.path.insert(0, str(ROOT / "tools"))
VER = next((a for a in sys.argv[1:] if not a.startswith("-")), "v3"); N = importlib.import_module(f"narration_{VER}"); NARR = N.NARR

STAGE = getattr(N, "STAGE", VER)  # which tools/video_<stage>.html draws the scenes; a version that only changes the voice shares one
B = ROOT / "build" / VER; CACHE = ROOT / "build" / "cache"; OUT = ROOT / "docs" / "video"; FFMPEG = shutil.which("ffmpeg")
W, H, FPS, SR = 1920, 1080, 30, 24000
LEAD, GAP, TAIL = getattr(N, "PAUSES", (0.5, 0.35, 0.7))  # silence before the first beat, between beats, after the last one
EXTRA = getattr(N, "EXTRA", {"hook": 1.4, "graph": 0.8, "viz": 1.6, "end": 3.0})  # extra hold per scene (the end card stays 3 s)
CLICKS = getattr(N, "VIZ_CLICKS", (0.9, 2.7))  # seconds into the viewer's last beat when the cursor clicks
PRE = getattr(N, "VIZ_PRESELECT", False)       # v5: the package is picked off camera, the only click shown is a project
ORDER = ["webshop", "admin-portal", "legacy-build", "ml-api", "cli-tool"]
DIFF = "blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json --fail-on-new"
PY_CULPRIT = r'''
from relate_blast import advisories, ingest, analysis
from relate_blast.store import Store
from relate_blast.parsers import parse_lockfile
mem = Store(":memory:")
ingest.ingest(mem, [parse_lockfile("examples/webshop/package-lock.json", "before"), parse_lockfile("examples/candidates/webshop-next/package-lock.json", "after")])
advisories.load_records(mem, advisories.export_records(Store("data/blast.rl")))
rows = analysis.summarize(analysis.exposure(mem)); key = lambda r: (r["advisory"], r["package"].rsplit("@", 1)[0])
before = {key(r) for r in rows if r["project"] == "before"}
print(sum(r["package"] == "npm:axios@1.6.0" for r in rows if r["project"] == "after" and key(r) not in before))
'''
PY_MCP = r'''
import asyncio, json
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
async def main():
    p = StdioServerParameters(command=".venv/bin/blast", args=["--db", "data/blast.rl", "mcp"])
    async with stdio_client(p) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            tools = [t.name for t in (await s.list_tools()).tools]
            res = await s.call_tool("check_blast_radius", {"package": "lodash@4.17.15"})
            print(json.dumps({"tools": tools, "res": json.loads(res.content[0].text)}))
asyncio.run(main())
'''


def digest(*parts): return hashlib.sha1(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:16]


def clip(spoken):  # the same key tools/tts_kokoro.py writes: text (with its phoneme overrides), voice, speed, trim, pitch shift if any
    pitch = getattr(N, "PITCH", {}); return CACHE / "tts" / f"{digest(spoken, N.VOICE, N.SPEED, getattr(N, 'TRIM', False), *([pitch[spoken]] if spoken in pitch else []))}.wav"


def sh(cmd):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True); return r.stdout.rstrip("\n"), r.returncode


def py(code): return subprocess.run([".venv/bin/python", "-c", code], capture_output=True, text=True, check=True).stdout


def collect():
    """Run the real CLI and MCP server, parse what the video shows, and fail if a spoken number moved."""
    stats = {k: int(v) for k, v in (l.split() for l in sh("blast stats")[0].splitlines())}
    fix = sh("blast fix --limit 4")[0]; head = fix.splitlines()[0]
    rows = [{"name": m[1], "from": m[2], "to": m[3], "covers": int(m[4]), "projects": m[5].split(", "), "cum": int(m[6]), "total": int(m[7])}
            for m in re.finditer(r"^\s*\d+\. (\S+)@(\S+) -> (\S+)  .*?potentially covers (\d+) .*?\) in (.+?)\s+\| cumulative (\d+)/(\d+)", fix, re.M)]
    by = {r["name"]: r for r in rows}; cum, total = rows[-1]["cum"], rows[-1]["total"]
    chain = sh("blast why decode-uri-component")[0].split(": ", 1)[1].split(" -> ")
    check = sh("blast check lodash")[0].splitlines()
    c0 = re.match(r"npm:lodash@(\S+)\s+(EXPOSED)\s+\|\s+((\d+) transitive dependents in (.+))", check[0])
    a0 = re.match(r"\s+(\w+)\s+(GHSA-\S+)\s+(.+?)\s+\[fixed in (\S+)\]", check[1]); cand = re.match(r"\s+candidate version (\S+)", check[-1])[1]
    dout, dexit = sh(DIFF); dline = dout.splitlines()[1].strip(); intro, resolved, _ = map(int, re.findall(r"\d+", dline))
    culprit = int(py(PY_CULPRIT)); mcp = json.loads(py(PY_MCP)); r0 = mcp["res"]["results"][0]
    deps = json.loads(sh('blast query "MATCH (p:Project)-[:DIRECT]->(k:Package) RETURN p.name AS p, k.name AS k, k.ecosystem AS eco ORDER BY p, k"')[0])
    size = (ROOT / "data/blast.rl").stat().st_size
    cve = next(a for a in json.loads((ROOT / "data/osv-snapshot.json").read_text())["advisories"] if a["id"] == a0[2])["aliases"][0]
    via = json.loads(sh("blast query \"MATCH (p:Project {name:'webshop'})-[:DIRECT]->(a:Package)-[r1:DEPENDS_ON]->(b:Package)-[r2:DEPENDS_ON]->(c:Package {name:'lodash'}) "
                        "WHERE a.name = 'mocha' AND r1.project = p.name AND r2.project = p.name RETURN a.name AS a, b.name AS b, c.name AS c\"")[0])
    installed = len(json.loads((ROOT / "examples/webshop/package-lock.json").read_text())["packages"]) - 1  # minus the root entry
    why_q = "MATCH path = (v:Package)<-[:DEPENDS_ON*0..64]-(d:Package)<-[:DIRECT]-(pr:Project)"

    assert (stats["Project"], stats["Package"], stats["Advisory"]) == (5, 765, 226), stats
    assert head.startswith("208 exposures") and total == 208 and cum == 142 and len(rows) == 4, head
    assert by["express"]["covers"] == 26 and len(by["express"]["projects"]) == 2 and by["lodash"]["covers"] == 15 and len(by["lodash"]["projects"]) == 3
    assert len(chain) == 7 and chain[0] == "legacy-build" and chain[1].startswith("webpack-dev-server@") and chain[-1] == "decode-uri-component@0.2.2", chain
    assert c0 and len(c0[5].split(", ")) == 3 and cand == "4.18.0" and a0[4] == "4.18.0" and "Code Injection via `_.template`" in a0[3], check[:2]
    assert (intro, resolved, dexit) == (28, 15, 1) and culprit >= 0.9 * intro, (dline, dexit, culprit)
    assert r0["verdict"] == "EXPOSED" and r0["fix_to"] == "4.18.0" and len(r0["projects_affected"]) == 3 and len(mcp["tools"]) == 8, r0
    assert cve.startswith("CVE-") and len(via) == 1 and installed > 200, (cve, via, installed)
    assert {d["p"] for d in deps} == set(ORDER) and 740_000 < size < 760_000 and why_q in sh("blast cypher")[0]
    said = set(re.findall(r"(?<![\w.])\d+(?:\.\d+)?", " ".join(cap for beats in NARR.values() for _, cap in beats)))
    shown = {str(x) for x in (stats["Project"], 3, by["express"]["covers"], by["lodash"]["covers"], cum, total, resolved, intro)} | {"1.6", cand[:4]}
    assert said <= shown, said - shown  # every number in the captions comes from the live output above

    return {
        "projects": [{"name": p, "eco": next(d["eco"] for d in deps if d["p"] == p), "deps": [d["k"] for d in deps if d["p"] == p]} for p in ORDER],
        "adv": {"id": a0[2], "severity": a0[1], "fixed": a0[4], "short": "code injection via _.template", "cve": cve},
        "intro": {"chain": ["webshop", *via[0].values()], "direct": sum(d["p"] == "webshop" for d in deps), "installed": installed},
        "check": {"l1": f"npm:lodash@{c0[1]}  {c0[2]}", "l2": c0[3], "l3": check[-1].strip()},
        "lodash": {"nproj": 3, "fix": cand},
        "stats": {"projects": stats["Project"], "packages": stats["Package"], "advisories": stats["Advisory"], "exposures": total, "size": f"{round(size / 1000)} kB"},
        "plan": {"rows": rows, "cum": cum, "total": total, "pct": round(100 * cum / total), "head": head},
        "chain": chain, "why": {"leaf": chain[-1]},
        "diff": {"introduced": intro, "resolved": resolved, "culprit": culprit, "line": dline, "exit": dexit, "cmd": DIFF},
        "mcp": {"query": mcp["res"]["query"], "verdict": r0["verdict"], "fix_to": r0["fix_to"], "projects": ", ".join(r0["projects_affected"]),
                "nadv": len(r0["advisories"]), "tools": mcp["tools"], "ntools": len(mcp["tools"])},
    }


def timeline():
    """scene -> start, dur and beats (t0, t1 inside the scene, caption), from the length of each spoken sentence."""
    tl, start = {}, 0.0
    for name, beats in NARR.items():
        t, bs = LEAD, []
        for spoken, cap in beats:
            if not clip(spoken).exists(): sys.exit(f"no voice clip for {spoken!r}: run tools/tts_kokoro.py {VER} first")
            with wave.open(str(clip(spoken))) as w: d = w.getnframes() / SR
            bs.append({"t0": round(t, 3), "t1": round(t + d, 3), "cap": cap}); t += d + GAP
        d = round((t - GAP + TAIL + EXTRA.get(name, 0)) * FPS) / FPS
        tl[name] = {"start": start, "dur": d, "beats": bs}; start += d
    return tl, start


def voice(tl, total):
    """Place every sentence at its time on a silent track: voice only, digital silence in between."""
    pcm = bytearray(round(total * SR) * 2)
    for name, sc in tl.items():
        for (spoken, _), b in zip(NARR[name], sc["beats"]):
            with wave.open(str(clip(spoken))) as w:
                assert (w.getframerate(), w.getsampwidth(), w.getnchannels()) == (SR, 2, 1); data = w.readframes(w.getnframes())
            o = round((sc["start"] + b["t0"]) * SR) * 2; pcm[o:o + len(data)] = data
    with wave.open(str(B / "voice.wav"), "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(SR); w.writeframes(bytes(pcm[:round(total * SR) * 2]))


ease = lambda x: (lambda c: c * c * (3 - 2 * c))(min(max(x, 0.0), 1.0))


def render(D, tl, stills):
    """Render the scenes whose cached file is missing and return scene -> video file. A scene's key covers what can change
    its pixels: its own <section>, the shared CSS/JS, the data, its timings and captions, and for the viewer the store and
    the code that draws it (`blast viz` orders some lists differently on each run, so its output cannot be the key)."""
    page = (ROOT / f"tools/video_{STAGE}.html").read_text(); block = r'<section class="scene" id="(\w+)">.*?</section>'
    shared = re.sub(block, "", page, flags=re.S); sect = {m[1]: m[0] for m in re.finditer(block, page, re.S)}
    viewer = [hashlib.sha1((ROOT / f).read_bytes()).hexdigest() for f in ("data/blast.rl", "src/relate_blast/viz.py")] + [CLICKS] + ([PRE, getattr(N, "VIZ_START", 0)] if PRE else [])
    seg = {n: CACHE / "scenes" / f"{STAGE}-{n}-{digest(shared, sect[n], D, sc['dur'], sc['beats'], W, H, FPS, viewer if n == 'viz' else 0)}.mp4" for n, sc in tl.items()}
    todo = [n for n in tl if stills or not seg[n].exists()]
    print("render:", ", ".join(todo) or "nothing, every scene is cached", flush=True)
    if not todo: return seg
    from playwright.sync_api import sync_playwright
    (B / "stills").mkdir(exist_ok=True); (CACHE / "scenes").mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        br = p.chromium.launch(); pg = br.new_page(viewport={"width": W, "height": H})
        pg.goto((ROOT / f"tools/video_{STAGE}.html").as_uri()); pg.evaluate("([d, t]) => init(d, t)", [D, tl])
        fr = pg.frame_locator("#viewer"); mid = lambda b: (b["x"] + b["width"] / 2, b["y"] + b["height"] / 2)

        def load():
            pg.evaluate("u => new Promise(r => { const f = document.querySelector('#viewer'); f.onload = r; f.src = u; })", viz.as_uri() + f"?{load.n}"); load.n += 1
        load.n = 0; clicks, cursor = [], lambda t: None
        chip = lambda: fr.locator(".chip", has_text="lodash@4.17.15")
        pick = lambda c: chip().evaluate("e => e.click()") if PRE else pg.mouse.click(*c)
        viz = B / "viz.html"
        if "viz" in todo:  # dry run of the viewer clicks: find the targets (the second exists only after the first click) and prove the path works
            sh(f"blast viz -o {viz}"); pg.evaluate("render('viz', 0)"); load()
            c1 = mid(chip().bounding_box()); pick(c1)
            c2 = mid(fr.locator("#g g.node", has_text="admin-portal").locator("rect").bounding_box()); pg.mouse.click(*c2)
            fixb = fr.locator(".step.fix").bounding_box(); c3 = (fixb["x"] - 34, fixb["y"] + fixb["height"] / 2)  # rest beside the candidate fix, covering nothing
            if PRE: c3 = (c2[0] - 170, c2[1] + 110)  # zoomed in on the graph: step off the node so the lit path stays visible
            assert "upgrade lodash to 4.18.0" in fr.locator("#detail").inner_text().replace("\n", " "), "viewer click path changed"
            t0 = tl["viz"]["beats"][-1]["t0"]; p0 = getattr(N, "VIZ_START", (1500.0, 840.0)); clicks = [(t0 + dt, c) for dt, c in zip(CLICKS, [c2] if PRE else [c1, c2])]
            keys = [(0, p0), (clicks[0][0] - 1.4, p0)] + [k for t, c in clicks for k in ((t, c), (t + (0.5 if c is c1 else 0.7), c))] + [(clicks[-1][0] + 1.9, c3), (99, c3)]

            def cursor(t):
                (ta, a), (tb, b) = next((k0, k1) for k0, k1 in zip(keys, keys[1:]) if t < k1[0]); e = ease((t - ta) / (tb - ta))
                tc, c = next(((tc, c) for tc, c in reversed(clicks) if t >= tc), (99, (0, 0)))
                return {"x": a[0] + (b[0] - a[0]) * e, "y": a[1] + (b[1] - a[1]) * e, "click": tc, "cx": c[0], "cy": c[1]}
        for name in todo:
            sc = tl[name]; n = round(sc["dur"] * FPS); due = list(clicks) if name == "viz" else []; part = seg[name].with_suffix(".part")
            frames = sorted({min(n - 1, round((b["t1"] + 0.1) * FPS)) for b in sc["beats"]} | {n - 1}) if stills else range(n)
            enc = None if stills else subprocess.Popen([FFMPEG, "-y", "-loglevel", "error", "-f", "image2pipe", "-framerate", str(FPS), "-c:v", "png", "-i", "-",
                                                        "-c:v", "libx264", "-preset", "medium", "-crf", "18", "-pix_fmt", "yuv420p", "-f", "mp4", str(part)], stdin=subprocess.PIPE)
            if name == "viz":
                pg.evaluate("render('viz', 0)"); load()  # show the scene first: the viewer measures its labels when it draws
                if PRE: pick(None)
            for k in frames:
                t = k / FPS
                while due and t >= due[0][0]: pg.mouse.click(*due.pop(0)[1])
                pg.evaluate("([s, t, c]) => render(s, t, c)", [name, t, cursor(t) if name == "viz" else None])
                png = pg.screenshot(type="png")
                if stills: (B / "stills" / f"{name}_{k:04d}.png").write_bytes(png)
                else: enc.stdin.write(png)
            if enc: enc.stdin.close(); assert enc.wait() == 0; part.replace(seg[name])  # only a finished scene gets its cache name
            print("scene", name, f"{sc['start']:.1f}s +{sc['dur']:.1f}s", flush=True)
        br.close()
    return seg


def main():
    stills = "--stills" in sys.argv; B.mkdir(parents=True, exist_ok=True); D = collect(); tl, total = timeline()
    print(f"total {total:.1f}s", flush=True); assert total <= 118, total  # the rules cap the video at 2:00
    seg = render(D, tl, stills)
    if stills: return
    voice(tl, total); (B / "scenes.txt").write_text("".join(f"file '{seg[n]}'\n" for n in tl))
    subprocess.run([FFMPEG, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(B / "scenes.txt"), "-i", str(B / "voice.wav"), "-map", "0:v", "-map", "1:a",
                    "-c:v", "copy", "-af", "loudnorm=I=-16:TP=-1.5:LRA=7", "-c:a", "aac", "-b:a", "160k", "-ar", "48000", "-t", f"{total:.3f}",
                    "-movflags", "+faststart", str(OUT / f"blast-demo-{VER}.mp4")], check=True)  # scenes are joined as they are; only the audio is encoded
    ts = lambda x: f"{int(x // 3600):02d}:{int(x % 3600 // 60):02d}:{int(x % 60):02d},{int(x % 1 * 1000):03d}"
    caps = [(sc["start"] + b["t0"], sc["start"] + b["t1"], b["cap"]) for sc in tl.values() for b in sc["beats"]]
    (OUT / f"blast-demo-{VER}.srt").write_text("\n".join(f"{i + 1}\n{ts(a)} --> {ts(b)}\n{c}\n" for i, (a, b, c) in enumerate(caps)))
    (OUT / f"narration-{VER}.txt").write_text(re.sub(r"\[(.+?)\]\(/.+?/\)", r"\1", "\n\n".join(" ".join(s for s, _ in beats) for beats in NARR.values())) + "\n")  # drop phoneme overrides
    print("done", OUT / f"blast-demo-{VER}.mp4")


if __name__ == "__main__":
    main()
