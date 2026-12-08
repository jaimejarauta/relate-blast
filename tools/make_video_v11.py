#!/usr/bin/env python3
"""Build docs/video/blast-demo-v11.mp4 (+ .srt, narration-v11.txt): the v10 footage re-cut into a plain story, with notes that say
what each command does and boxes that point at the line to look at.
 - viewer and MCP shots are cut from the v10 scene renders (build/v10/scenes/viz.mp4, mcp.mp4, made by tools/make_video_v10.py),
   reordered, and held on their last frame while the narration finishes;
 - terminal shots run the real `blast` commands at build time and lay their output out in a large-font terminal page;
 - the close is a plain end card with the repository and the music credit.
Voice: Kokoro (tools/tts_kokoro.py v11, cached in build/cache/tts). Music: "Where Dreams Drift" by Ketsa, CC BY 4.0, quiet and ducked.
From the repo root (needs .venv, ffmpeg, the v10 scenes and the voice already synthesised):
  uv run --with playwright python tools/make_video_v11.py
A caption stays up for at least one second per three words, and a shot with a note waits until caption and note can both be read."""
import hashlib, json, os, re, subprocess, sys, wave
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent; os.chdir(ROOT)
os.environ["PATH"] = f"{ROOT / '.venv/bin'}:{os.environ['PATH']}"; sys.path.insert(0, str(ROOT / "tools"))
import narration_v11 as N
from playwright.sync_api import sync_playwright

B = ROOT / "build" / "v11"; V10 = ROOT / "build" / "v10" / "scenes"; OUT = ROOT / "docs" / "video"; MUSIC = OUT / "music" / "where-dreams-drift.mp3"
W, H, FPS = 1920, 1080, 30
LEAD, GAP, TAIL = N.PAUSES; WPS = 3.0
DIFF = "blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json --fail-on-new"
RUN = [("# download Blast", "git clone https://github.com/jaimejarauta/relate-blast && cd relate-blast"),
       ("# install it", "uv sync --frozen && . .venv/bin/activate"),
       ("# open the page from this video", "blast viz -o blast.html && open blast.html"),
       ("# rank the upgrades for all projects", "blast fix"),
       ("# check a change before merging", "blast diff old/package-lock.json new/package-lock.json --fail-on-new")]

# shot -> footage. ("clip", v10 scene, from s, to s) or ("term", name) or ("card",). Clips are held on their last frame as needed.
SHOTS = {"intro": ("clip", "viz", 0.0, 4.0), "who": ("clip", "viz", 4.0, 10.0), "chain": ("clip", "viz", 16.3, 23.8),
         "project": ("clip", "viz", 23.8, 26.3), "fixtile": ("clip", "viz", 10.0, 16.3),
         "fixterm": ("term", "fix"), "diff": ("term", "diff"), "run": ("term", "run"), "mcp": ("clip", "mcp", 2.5, 15.0), "close": ("card",)}
ANCHOR = {("mcp", 1): 5.7}  # earliest start of a caption within its shot: the tool call starts 6 s into the MCP shot
# per caption: (boxes to draw, note). Viewer boxes are pixel rectangles on the v10 frames; terminal boxes are line ids of the page below.
MARK = {
    ("who", 1): ([(563, 400, 751, 439)], None),
    ("who", 2): ([(90, 229, 373, 339)], None),
    ("fixtile", 1): ([(807, 107, 1162, 269)], None),
    ("fixtile", 2): ([(807, 107, 1162, 269)], "The demo's saved data says 4.18.0. Use 4.18.1."),
    ("fixterm", 0): (["c0"], "blast fix: ranks the upgrades across all projects"),
    ("fixterm", 1): (["s1"], "Upgrade 1 could fix the most: 55 problems, in one project"),
    ("fixterm", 2): (["s3", "s4"], "These two each help several projects. For lodash, use 4.18.1, the safe version."),
    ("diff", 1): (["c0", "o1"], "blast diff compares the old package list with the new one: 36 new problems, 23 fixed"),
    ("diff", 2): (["o4", "o5", "o6", "o7"], "Most new problems come from one package, axios"),
    ("diff", 3): (["c1", "e1"], "Exit code 1 means the check failed, so the merge can be blocked"),
    ("mcp", 1): ([], "Blast answers with the security holes and the versions that fix them. For lodash, use 4.18.1."),
    ("run", 1): (["m0", "r0", "m1", "r1"], None), ("run", 2): (["m2", "r2"], None), ("run", 3): (["m3", "r3", "m4", "r4"], None),
}
SHOWN = {"fixterm": [1, 1, 1], "diff": [0, 1, 1, 2], "run": [0, 2, 3, 5]}  # terminal commands on screen during each caption


def digest(*parts): return hashlib.sha1(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:16]
def clip(s): return ROOT / "build" / "cache" / "tts" / f"{digest(s, N.VOICE, N.SPEED, N.TRIM)}.wav"  # same voice cache as tools/tts_kokoro.py
def wavlen(p):
    with wave.open(str(p)) as w: return w.getnframes() / w.getframerate()
def ts(s): return f"{int(s // 3600):02d}:{int(s % 3600 // 60):02d}:{int(s % 60):02d},{int(s % 1 * 1000):03d}"


def finish(enc, what):
    enc.stdin.close()
    if enc.wait(): raise SystemExit(f"ffmpeg failed while encoding {what}")


def encoder(path):
    return subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "image2pipe", "-framerate", str(FPS), "-c:v", "mjpeg", "-i", "-",
                             "-vf", f"scale={W}:{H}:flags=lanczos", "-c:v", "libx264", "-preset", "medium", "-crf", "17", "-pix_fmt", "yuv420p", str(path)], stdin=subprocess.PIPE)


def words(s): return len(s.split())


def timeline():
    tl, t = {}, 0.0
    for name, beats in N.NARR.items():
        rel, t0 = [], LEAD
        for k, (spoken, cap) in enumerate(beats):
            t0 = max(t0, ANCHOR.get((name, k), 0)); d = max(wavlen(clip(spoken)), words(cap) / WPS)
            note = (MARK.get((name, k)) or ([], None))[1]
            rel.append(dict(t0=t0, t1=t0 + d, cap=cap, wav=clip(spoken)))
            t0 = t0 + max(d, words(note or "") / WPS) + GAP  # the caption is also spoken, so the note sets the pace when it is longer
        src = SHOTS[name]; foot = src[3] - src[2] if src[0] == "clip" else 0
        dur = max(rel[-1]["t1"] + TAIL, foot, t0 - GAP + TAIL) + (1.5 if name == "close" else 0)
        tl[name] = dict(start=t, dur=dur, beats=rel); t += dur
    return tl, t


def cut(name, scene, a, b, dur):
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", V10 / f"{scene}.mp4",
                    "-vf", f"trim=start={a:.3f}:end={b:.3f},setpts=PTS-STARTPTS,tpad=stop_mode=clone:stop_duration={dur:.3f},trim=duration={dur:.3f},fps={FPS}", "-an",
                    "-c:v", "libx264", "-preset", "medium", "-crf", "17", "-pix_fmt", "yuv420p", B / f"{name}.mp4"], check=True)


# ---------- terminal shots ----------
TERM_HTML = r'''<html><body style="margin:0;background:#0d1117"><div id=t style="padding:64px 80px;font:30px/1.45 Menlo,monospace;color:#d4dbe4;white-space:pre-wrap;overflow-wrap:anywhere;width:1760px"></div>
<style>.ln{min-height:43px;margin:0 -20px;padding:0 20px}.d{opacity:.3}.hl{background:rgba(240,160,48,.16);box-shadow:inset 6px 0 0 #f0a030}
.p{color:#56d364}.c{color:#fff}.m{color:#8b949e}.k{display:inline-block;width:14px;height:32px;background:#d4dbe4;vertical-align:-5px}</style>
<script>
const esc=s=>s.replace(/&/g,'&amp;').replace(/</g,'&lt;');
function draw(lines,hl){const f=new Set(hl);document.getElementById('t').innerHTML=lines.map(([id,cls,html])=>
 `<div class="ln ${cls}${f.size&&!f.has(id)?' d':''}${f.has(id)?' hl':''}">${html||'&nbsp;'}</div>`).join('')}
</script></body></html>'''


def term_blocks(name):
    """[(comment lines, (command id, command), output lines)] in screen order; lines are (id, text). Runs the real command."""
    if name == "fix":
        r = subprocess.run("blast fix --limit 4", shell=True, capture_output=True, text=True)
        if r.returncode: raise SystemExit(f"blast fix exited {r.returncode}\n{r.stderr}")
        steps = [l.strip() for l in r.stdout.splitlines() if re.match(r"\s*\d\. ", l)]
        assert len(steps) == 4 and "pillow" in steps[0] and "lodash@4.17.15 -> 4.18.0" in steps[3], "blast fix output changed: re-check the notes"
        return [([], ("c0", "blast fix --limit 4"), [(f"s{i + 1}", l) for i, l in enumerate(steps)])]
    if name == "diff":
        r = subprocess.run(DIFF, shell=True, capture_output=True, text=True)
        if r.returncode != 1: raise SystemExit(f"blast diff exited {r.returncode}, expected 1\n{r.stderr}")
        out = r.stdout.rstrip("\n").split("\n")[:8]
        assert "introduced: 36" in out[1] and "resolved: 23" in out[1] and all("axios" in l for l in out[4:8]), "blast diff output changed: re-check the notes"
        return [([], ("c0", DIFF), [(f"o{i}", l) for i, l in enumerate(out)]), ([], ("c1", "echo $?"), [("e1", str(r.returncode))])]
    return [([(f"m{i}", c)], (f"r{i}", cmd), []) for i, (c, cmd) in enumerate(RUN)]


PROMPT = '<span class=p>relate-blast $ </span>'


def term_scene(br, shot, name, sc):
    blocks = term_blocks(name); beats = sc["beats"]; shown = SHOWN[shot]
    pg = br.new_page(viewport={"width": W, "height": H}, device_scale_factor=2); pg.set_content(TERM_HTML)
    enc = encoder(B / f"{shot}.part.mp4"); last, data = None, b""
    for f in range(round(sc["dur"] * FPS)):
        t = f / FPS; k = max([i for i, b in enumerate(beats) if t >= b["t0"] - 0.05] or [0]); since = t - beats[k]["t0"]
        before = shown[k - 1] if k else 0; html, done = [], True
        for j, (pre, (cid, cmd), out) in enumerate(blocks[:shown[k]]):
            s = 99 if j < before else since - (j - before) * 1.2  # commands new in this caption are typed one after another
            if s < 0: done = False; break
            n = round(len(cmd) * min(s / 0.8, 1))
            html += [[i, "", f"<span class=m>{esc(c)}</span>"] for i, c in pre]
            html.append([cid, "", PROMPT + f"<span class=c>{esc(cmd[:n])}</span>" + ("<span class=k></span>" if n < len(cmd) else "")])
            if s < 1.1: done = False; break
            html += [[i, "", esc(l)] for i, l in out]
        if done: html.append(["pr", "", PROMPT + "<span class=k></span>"])
        hl = (MARK.get((shot, k)) or ([], None))[0] if t >= beats[0]["t0"] - 0.05 else []
        key = (str(html), tuple(hl))
        if key != last:
            pg.evaluate("a => draw(a[0], a[1])", [html, list(hl)]); data = pg.screenshot(type="jpeg", quality=95); last = key
        enc.stdin.write(data)
    finish(enc, shot); pg.close(); (B / f"{shot}.part.mp4").rename(B / f"{shot}.mp4")


def esc(s): return s.replace("&", "&amp;").replace("<", "&lt;")


def card(br, shot, dur):
    pg = br.new_page(viewport={"width": W, "height": H}, device_scale_factor=2)
    pg.set_content('''<body style="margin:0;background:#0d1117;color:#d4dbe4;font-family:-apple-system,Helvetica,Arial,sans-serif;height:1080px;display:flex;flex-direction:column;justify-content:center;align-items:center">
      <div style="font:700 120px/1 -apple-system,Helvetica,Arial,sans-serif;color:#fff">Blast</div>
      <div style="margin-top:28px;font:36px/1.4 -apple-system,Helvetica,Arial,sans-serif">See which of your projects a risky package reaches.</div>
      <div style="margin-top:44px;font:34px Menlo,monospace;color:#56d364">github.com/jaimejarauta/relate-blast</div>
      <div style="margin-top:22px;font:26px -apple-system,Helvetica,Arial,sans-serif;color:#8b949e">Free and open source. Built on Relate.</div>
      <div style="position:absolute;top:60px;font:22px -apple-system,Helvetica,Arial,sans-serif;color:#6e7681">Music: "Where Dreams Drift" by Ketsa, CC BY 4.0</div></body>''')
    pg.screenshot(path=B / "card.png"); pg.close()
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-loop", "1", "-framerate", str(FPS), "-i", B / "card.png", "-t", f"{dur:.3f}", "-vf", f"scale={W}:{H}",
                    "-c:v", "libx264", "-preset", "medium", "-crf", "17", "-pix_fmt", "yuv420p", B / f"{shot}.mp4"], check=True)


# ---------- overlays: captions, viewer boxes, notes ----------
CAP = ('<div style="position:absolute;left:0;right:0;bottom:46px;display:flex;justify-content:center"><div style="max-width:1380px;box-sizing:border-box;'
       'background:rgba(8,10,14,.82);color:#fff;font:500 29px/1.35 -apple-system,Helvetica,Arial,sans-serif;text-align:center;padding:9px 20px;border-radius:7px">{}</div></div>')
NOTE = ('<div style="position:absolute;left:0;right:0;bottom:122px;display:flex;justify-content:center"><div style="max-width:1500px;box-sizing:border-box;'
        'background:#1a1408;color:#ffd58a;border:2px solid #f0a030;font:600 30px/1.35 -apple-system,Helvetica,Arial,sans-serif;padding:10px 22px;border-radius:8px">{}</div></div>')
BOX = '<div style="position:absolute;left:{}px;top:{}px;width:{}px;height:{}px;border:5px solid #f0a030;border-radius:10px;box-sizing:border-box"></div>'


def overlays(br, tl):
    """[(t_from, t_to, png)] and the caption list for the SRT."""
    (B / "ov").mkdir(exist_ok=True); pg = br.new_page(viewport={"width": W, "height": H}); ovs, caps = [], []
    def png(html, tag):
        p = B / "ov" / f"{tag}.png"; pg.set_content(f'<body style="margin:0;background:transparent">{html}</body>'); pg.screenshot(path=p, omit_background=True); return p
    for name, sc in tl.items():
        for k, b in enumerate(sc["beats"]):
            a, z = sc["start"] + b["t0"], sc["start"] + b["t1"]; caps.append((a, z, b["cap"], b["wav"]))
            ovs.append((a - 0.05, z + 0.15, png(CAP.format(esc(b["cap"])), f"{name}{k}c")))
            boxes, note = MARK.get((name, k)) or ([], None)
            if not boxes and not note: continue
            end = sc["start"] + (sc["beats"][k + 1]["t0"] - 0.1 if k + 1 < len(sc["beats"]) else sc["dur"] - 0.1)
            html = (NOTE.format(esc(note)) if note else "") + ("".join(BOX.format(x0, y0, x1 - x0, y1 - y0) for x0, y0, x1, y1 in boxes)
                                                              if SHOTS[name][0] == "clip" else "")
            ovs.append((a - 0.05, end, png(html, f"{name}{k}n")))
    pg.close(); return ovs, caps


def assemble(br, tl, total):
    ovs, caps = overlays(br, tl)
    (B / "shots.txt").write_text("".join(f"file '{B / (n + '.mp4')}'\n" for n in tl))
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", B / "shots.txt", "-c", "copy", B / "silent.mp4"], check=True)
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
                    "-c:v", "libx264", "-preset", "medium", "-crf", "20", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", "-shortest", OUT / "blast-demo-v11.mp4"], check=True)
    (OUT / "blast-demo-v11.srt").write_text("\n".join(f"{i + 1}\n{ts(a)} --> {ts(b)}\n{c}\n" for i, (a, b, c, _) in enumerate(caps)))
    (OUT / "narration-v11.txt").write_text("\n\n".join(" ".join(c for _, c in beats) for beats in N.NARR.values()) + "\n")


def main():
    tl, total = timeline(); B.mkdir(parents=True, exist_ok=True)
    print({n: (round(s["start"], 1), round(s["dur"], 1)) for n, s in tl.items()}, round(total, 1), flush=True)
    if total > 120: raise SystemExit("longer than 2:00")
    with sync_playwright() as p:
        br = p.chromium.launch()
        for name, sc in tl.items():
            src = SHOTS[name]; print("render", name, flush=True)
            if src[0] == "clip": cut(name, src[1], src[2], src[3], sc["dur"])
            elif src[0] == "term": term_scene(br, name, src[1], sc)
            else: card(br, name, sc["dur"])
        assemble(br, tl, total); br.close()


main()
