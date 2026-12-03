#!/usr/bin/env python3
"""Build docs/video/blast-demo.mp4 from real CLI output, viewer screenshots and macOS `say`.

Run from anywhere with the project .venv on PATH (for `blast`) and a Python that has
Pillow + playwright (uv venv; uv pip install pillow playwright):
    PATH=.venv/bin:$PATH python tools/make_video.py
No music, no third-party images. Terminal frames are rendered from captured command output.
"""
import json, math, os, re, subprocess, textwrap
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
os.chdir(ROOT)
B = ROOT / "build"; OUT = ROOT / "docs" / "video"
FR = B / "frames"; FR.mkdir(parents=True, exist_ok=True); OUT.mkdir(parents=True, exist_ok=True)
FFMPEG = "/opt/homebrew/bin/ffmpeg"; VOICE = os.environ.get("VOICE", "Samantha"); RATE = 160
W, H = 1920, 1080
MONO = "/System/Library/Fonts/Menlo.ttc"; SANS = "/System/Library/Fonts/Helvetica.ttc"
F = ImageFont.truetype(MONO, 24); FB = ImageFont.truetype(MONO, 24, index=1)
FL = ImageFont.truetype(SANS, 26); FC = ImageFont.truetype(SANS, 36); FT = ImageFont.truetype(SANS, 120, index=1)
CW = F.getlength("M"); LH = 32; COLS = int(1800 / CW)
BG, FG, DIM, GREEN, HL = "#0d1117", "#d0d7de", "#8b949e", "#3fb950", "#25324a"
SEV = {"CRITICAL": "#ff5c5c", "HIGH": "#ff9640", "MODERATE": "#e8c547", "LOW": "#4fb3d9", "EXPOSED": "#ff5c5c"}


def sh(cmd):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, cwd=ROOT)
    return (r.stdout + r.stderr).rstrip("\n")


# ---------- narration (numbers re-checked against live output below) ----------
NARR = {
    "shared": "One decision, several repos. Webshop and admin-portal are separate projects, but they pin the same express and lodash. A per-repo scanner reports each one twice. Blast loads every lockfile into Relate, Neo4j's embedded graph database, so each is one node with both projects behind it.",
    "fix": "Here is a greedy upgrade plan. Steps three and four: express and lodash each sit in several projects. Two bumps could address forty-one exposures across three repos, if the new express drops its old children.",
    "stats": "Five projects, three ecosystems, seven hundred sixty-five package versions, two hundred twenty-six advisory records, all in one seven hundred fifty kilobyte Relate file. No server.",
    "why": "And why am I exposed? This advisory is five hops below webpack-dev-server in legacy-build. That is a variable-length path query in Cypher, walked backwards from the advisory.",
    "diff": "Before you merge: this batch upgrade resolves fifteen advisories but introduces twenty-eight more, per the loaded advisory feed. Axios one point six accounts for most of them. The same command can gate CI.",
    "mcp": "It also ships as an MCP server, so your coding agent checks the blast radius before it edits a lockfile. Read-only Cypher is enforced by Relate.",
    "viz": "And the blast radius itself: the vulnerable package in the centre, severity by colour. Pick lodash, then click admin-portal to see its chain and a candidate upgrade. Offline, no keys.",
    "readme": "Clone, pip install, blast shared. Thanks!",
}

# ---------- capture real output ----------
CMDS = {
    "shared": "blast shared",
    "fix": "blast fix --limit 4",
    "stats": "blast stats && ls -la data/blast.rl",
    "why": "blast why decode-uri-component",
    "diff": "blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json",
}
OUTS = {k: sh(c) for k, c in CMDS.items()}
(B / "captured.json").write_text(json.dumps(OUTS, indent=1))
o = "\n".join(OUTS.values())
for needle in ["208 exposures", "express@4.17.1 -> 4.20.0", "potentially covers 26 ", "potentially covers 15 ", "introduced: 28", "resolved: 15",
               "Package    765", "Advisory   226", "decode-uri-component@0.2.2"]:
    assert needle in o, f"narration number changed: {needle}"
size = int(re.search(r"staff\s+(\d+)", OUTS["stats"]).group(1)); assert 740_000 < size < 760_000, size
assert OUTS["why"].count("->") == 6  # five hops below webpack-dev-server

# MCP: real call over stdio
MCP_SCRIPT = r'''
import asyncio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
async def main():
    p = StdioServerParameters(command=".venv/bin/blast", args=["--db", "data/blast.rl", "mcp"])
    async with stdio_client(p) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            res = await s.call_tool("check_blast_radius", {"package": "lodash@4.17.15"})
            print(res.content[0].text)
asyncio.run(main())
'''
raw = subprocess.run([str(ROOT / ".venv/bin/python"), "-c", MCP_SCRIPT], capture_output=True, text=True, cwd=ROOT).stdout
mcp = json.loads(raw); r0 = mcp["results"][0]
assert r0["verdict"] == "EXPOSED" and r0["fix_to"] == "4.18.0" and len(r0["projects_affected"]) == 3
mcp_lines = ["{", f'  "query": "{mcp["query"]}", "found": true,', '  "results": [{',
             f'    "package": "{r0["package"]}", "verdict": "{r0["verdict"]}", "fix_to": "{r0["fix_to"]}",',
             f'    "transitive_dependents": {r0["transitive_dependents"]}, "projects_affected": {json.dumps(r0["projects_affected"])},',
             '    "advisories": [']
for a in r0["advisories"]:
    mcp_lines.append(f'      {{"id": "{a["id"]}", "severity": "{a["severity"]}", "fixed": "{a["fixed"]}", "summary": "{a["summary"][:30]}..."}},')
mcp_lines += ["    ]", "  }]", "}"]


# ---------- viewer screenshots ----------
def shoot():
    from playwright.sync_api import sync_playwright
    html = B / "viz.html"; sh(f"blast viz -o {html}")
    with sync_playwright() as p:
        b = p.chromium.launch(); pg = b.new_page(viewport={"width": W, "height": H})
        pg.goto(f"file://{html}"); pg.wait_for_timeout(800); pg.screenshot(path=str(B / "viz0.png"))
        pg.locator(".chip", has_text="lodash@4.17.15").click(); pg.wait_for_timeout(600); pg.screenshot(path=str(B / "viz1.png"))
        pg.locator("#g g", has_text="admin-portal").first.click(); pg.wait_for_timeout(800); pg.screenshot(path=str(B / "viz2.png"))
        b.close()


shoot()


# ---------- frame rendering ----------
def tokens(line):
    parts = re.split(r"(CRITICAL|HIGH|MODERATE|LOW|EXPOSED)", line)
    return [(p, SEV.get(p, FG)) for p in parts if p]


def wrap(text):
    out = []
    for ln in text.split("\n"):
        out += textwrap.wrap(ln, COLS, subsequent_indent="      ", drop_whitespace=False, replace_whitespace=False) or [""]
    return out


def overlay(im, caption):
    if caption:
        d = ImageDraw.Draw(im, "RGBA")
        lines = textwrap.wrap(caption, 78)
        bh = 24 + 48 * len(lines); y0 = H - 24 - bh
        d.rounded_rectangle([160, y0, W - 160, H - 24], 14, fill=(0, 0, 0, 225))
        for i, l in enumerate(lines): d.text((W / 2, y0 + 12 + 48 * i + 24), l, font=FC, fill="#ffffff", anchor="mm")
    return im


def terminal(label, shown, caption, hl_rows=()):
    """shown: list of (text, kind), kind in cmd/out/dim."""
    im = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 64], fill="#161b22")
    for i, c in enumerate(["#ff5f56", "#ffbd2e", "#27c93f"]): d.ellipse([24 + i * 34, 22, 42 + i * 34, 40], fill=c)
    d.text((W / 2, 32), label, font=FL, fill=DIM, anchor="mm")
    y = 90
    for i, (t, kind) in enumerate(shown):
        if i in hl_rows: d.rectangle([40, y - 3, W - 40, y + LH - 5], fill=HL)
        x = 60
        if kind == "cmd":
            d.text((x, y), "$ ", font=FB, fill=GREEN); x += CW * 2
            d.text((x, y), t, font=FB, fill="#ffffff")
        elif kind == "dim":
            d.text((x, y), t, font=F, fill=DIM)
        else:
            for s, col in tokens(t):
                d.text((x, y), s, font=F, fill=col); x += CW * len(s)
        y += LH
    return overlay(im, caption)


def title_card():
    im = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(im)
    d.text((W / 2, 440), "Blast, built on Relate", font=FT, fill="#ffffff", anchor="mm")
    d.text((W / 2, 580), "one dependency graph for all your projects: who is exposed, through what chain, and what to upgrade", font=ImageFont.truetype(SANS, 34), fill=DIM, anchor="mm")
    d.text((W / 2, 680), "Relate Neo4j hackathon  |  no LLM, no keys, no server", font=FL, fill="#58a6ff", anchor="mm")
    return im


def chunks(text, limit=95):
    out = []
    for s in re.findall(r"[^.?!:]+[.?!:]?\s*", text):
        s = s.strip()
        n = math.ceil(len(s) / limit); ws = s.split(); k = math.ceil(len(ws) / n)
        out += [" ".join(ws[i:i + k]) for i in range(0, len(ws), k)]
    return out


cache = {}


def save(im, key):
    if key not in cache:
        p = FR / f"f{len(cache):05d}.png"; im.save(p); cache[key] = p
    return cache[key]


def cap_at(cs, t, a0, a1):
    if t < a0 or t >= a1: return None
    tot = sum(len(c) for c in cs); acc = 0
    for c in cs:
        acc += len(c)
        if t < a0 + (a1 - a0) * acc / tot: return c
    return cs[-1]


LEAD, TAIL = 0.6, 0.8


def audio_for(name, text):
    a = B / f"{name}.aiff"; subprocess.run(["say", "-v", VOICE, "-r", str(RATE), "-o", str(a), text], check=True)
    r = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(a)], capture_output=True, text=True)
    return a, float(r.stdout)


def start(name):
    text = NARR[name]; a, ad = audio_for(name, text)
    return text, a, ad, LEAD + ad + TAIL, chunks(text)


def term_plan(name, label, cmd, out_lines, hl=()):
    text, a, ad, dur, cs = start(name)
    frames = []; t = 0.0
    typing = min(0.04 * len(cmd), 1.6); steps = max(int(typing / 0.1), 1)
    cap = lambda tt: cap_at(cs, tt, LEAD, LEAD + ad)
    while t < 0.2:
        frames.append((lambda c=cap(t): terminal(label, [("", "cmd")], c), 0.1, f"{name}-p-{cap(t)}")); t += 0.1
    for i in range(1, steps + 1):
        c = cmd[: math.ceil(len(cmd) * i / steps)]
        frames.append((lambda c=c, cc=cap(t): terminal(label, [(c, "cmd")], cc), 0.1, f"{name}-t{i}-{cap(t)}")); t += 0.1
    t += 0.2
    per = math.ceil(len(out_lines) / 4)
    for k in range(1, 5):
        frames.append((lambda k=k, cc=cap(t): terminal(label, [(cmd, "cmd")] + out_lines[: k * per], cc, hl), 0.15, f"{name}-o{k}-{cap(t)}")); t += 0.15
    while t < dur:
        frames.append((lambda cc=cap(t): terminal(label, [(cmd, "cmd")] + out_lines, cc, hl), 0.1, f"{name}-hold-{cap(t)}")); t += 0.1
    return dict(name=name, dur=dur, audio=a, ad=ad, frames=frames, text=text, cs=cs)


def kinded(text):
    return [(l, "out") for l in wrap(text)]


scenes = [dict(name="title", dur=3.0, audio=None, ad=0, text="", cs=[], frames=[(title_card, 3.0, "title")])]
T = "blast  |  terminal"
sh_out = kinded(OUTS["shared"])
scenes.append(term_plan("shared", T, CMDS["shared"], sh_out, [i + 1 for i, (l, _) in enumerate(sh_out) if l.startswith(("lodash", "express"))]))
fx = kinded(OUTS["fix"]); rows, on = [], False
for i, (l, _) in enumerate(fx):
    if l.startswith((" 3.", " 4.")): on = True
    elif l.startswith((" 1.", " 2.")) or l.strip() == "": on = False
    if on: rows.append(i + 1)
scenes.append(term_plan("fix", T, CMDS["fix"], fx, rows))
scenes.append(term_plan("stats", T, CMDS["stats"], kinded(OUTS["stats"])))
scenes.append(term_plan("why", T, CMDS["why"], kinded(OUTS["why"])))
dl = OUTS["diff"].split("\n"); dshow = dl[:8] + [f"  ... ({len(dl) - 8} more lines, elided for the video)"]
scenes.append(term_plan("diff", T, CMDS["diff"], [(l, "dim" if l.startswith("  ...") else "out") for l in dshow], [2]))


def mcp_plan():
    name = "mcp"; text, a, ad, dur, cs = start(name)
    label = "Claude Code -> Blast MCP"; frames = []; t = 0.0
    ask = "Before you bump lodash, check its blast radius."
    call = '> blast - check_blast_radius (MCP)(package: "lodash@4.17.15")'
    cap = lambda tt: cap_at(cs, tt, LEAD, LEAD + ad)
    note = [("", "out"), ("(real response from the stdio MCP server; advisories shown one per line)", "dim")]

    def mk(na, nc, no):
        L = [("> " + ask[:na], "out")]
        if nc: L += [("", "out"), (call[:nc], "dim")]
        if no: L += [("", "out")] + [(l, "out") for l in mcp_lines[:no]] + (note if no == len(mcp_lines) else [])
        return L
    for i in range(0, len(ask) + 4, 4):
        frames.append((lambda i=i, c=cap(t): terminal(label, mk(i, 0, 0), c), 0.1, f"mcp-a{i}-{cap(t)}")); t += 0.1
    t += 0.4
    frames.append((lambda c=cap(t): terminal(label, mk(len(ask), len(call), 0), c), 0.5, f"mcp-c-{cap(t)}")); t += 0.5
    n = len(mcp_lines)
    for k in list(range(6, n, 4)) + [n]:
        frames.append((lambda k=k, c=cap(t): terminal(label, mk(len(ask), len(call), k), c), 0.15, f"mcp-o{k}-{cap(t)}")); t += 0.15
    while t < dur:
        frames.append((lambda c=cap(t): terminal(label, mk(len(ask), len(call), n), c), 0.1, f"mcp-h-{cap(t)}")); t += 0.1
    return dict(name=name, dur=dur, audio=a, ad=ad, frames=frames, text=text, cs=cs)


scenes.append(mcp_plan())


def viz_plan():
    name = "viz"; text, a, ad, dur, cs = start(name); frames = []; t = 0.0
    shots = [Image.open(B / f"viz{i}.png").convert("RGB") for i in range(3)]
    while t < dur:
        i = 0 if t < LEAD + ad * 0.30 else 1 if t < LEAD + ad * 0.60 else 2
        c = cap_at(cs, t, LEAD, LEAD + ad)
        frames.append((lambda i=i, c=c: overlay(shots[i].copy(), c), 0.2, f"viz{i}-{c}")); t += 0.2
    return dict(name=name, dur=dur, audio=a, ad=ad, frames=frames, text=text, cs=cs)


scenes.append(viz_plan())


def readme_plan():
    name = "readme"; text, a, ad, dur, cs = start(name); dur += 1.5
    rd = (ROOT / "README.md").read_text().split("\n")
    i0 = next(i for i, l in enumerate(rd) if l.startswith("## Quickstart")); j = i0
    while not rd[j].startswith("```bash"): j += 1
    j += 1; blk = []
    while not rd[j].startswith("```"): blk.append(rd[j]); j += 1
    lines = [("README.md", "dim"), ("", "out"), (rd[i0], "dim"), ("", "out")] + [(re.split(r"\s+#", l)[0], "cmd") for l in blk[:4]] \
        + [("", "out"), ("Needs Python 3.11+ only. The Relate store (data/blast.rl) is committed: no setup, no keys.", "dim")]
    frames = []; t = 0.0
    while t < dur:
        c = cap_at(cs, t, LEAD, LEAD + ad); frames.append((lambda c=c: terminal("Blast  |  README quickstart", lines, c), 0.1, f"rd-{c}")); t += 0.1
    return dict(name=name, dur=dur, audio=a, ad=ad, frames=frames, text=text, cs=cs)


scenes.append(readme_plan())

# ---------- assemble ----------
total = sum(s["dur"] for s in scenes); print(f"total {total:.1f}s")
assert total <= 114, total
lst = []; srt = []; t0 = 0.0; wavs = []
for s in scenes:
    ftotal = 0.0
    for mk, d, key in s["frames"]:
        if key not in cache:
            p = FR / f"f{len(cache):05d}.png"; mk().save(p); cache[key] = p
        lst.append(f"file '{cache[key]}'\nduration {d}"); ftotal += d
    w = B / f"{s['name']}.wav"
    if s["audio"]:
        subprocess.run([FFMPEG, "-y", "-loglevel", "error", "-i", str(s["audio"]), "-af", f"adelay={int(LEAD*1000)}:all=1,apad", "-t", f"{ftotal:.3f}", "-ar", "44100", "-ac", "1", str(w)], check=True)
    else:
        subprocess.run([FFMPEG, "-y", "-loglevel", "error", "-f", "lavfi", "-i", "anullsrc=r=44100:cl=mono", "-t", f"{ftotal:.3f}", str(w)], check=True)
    wavs.append(w)
    tot = sum(len(c) for c in s["cs"]) or 1; acc = 0
    for c in s["cs"]:
        a0 = t0 + LEAD + s["ad"] * acc / tot; acc += len(c); a1 = t0 + LEAD + s["ad"] * acc / tot
        srt.append((a0, a1, c))
    t0 += ftotal
lst.append(lst[-1].split("\n")[0])
(B / "frames.txt").write_text("\n".join(lst) + "\n")
(B / "audio.txt").write_text("".join(f"file '{w}'\n" for w in wavs))


def ts(x): return f"{int(x//3600):02d}:{int(x%3600//60):02d}:{int(x%60):02d},{int(x%1*1000):03d}"


(OUT / "blast-demo.srt").write_text("\n".join(f"{i+1}\n{ts(a)} --> {ts(b)}\n{c}\n" for i, (a, b, c) in enumerate(srt)))
(OUT / "narration.txt").write_text("\n\n".join(s["text"] for s in scenes if s["text"]) + "\n")
subprocess.run([FFMPEG, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(B / "audio.txt"), "-c", "copy", str(B / "all.wav")], check=True)
subprocess.run([FFMPEG, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(B / "frames.txt"), "-i", str(B / "all.wav"),
                "-vf", "fps=30,format=yuv420p", "-c:v", "libx264", "-preset", "medium", "-crf", "20", "-c:a", "aac", "-b:a", "160k", "-shortest",
                "-movflags", "+faststart", str(OUT / "blast-demo.mp4")], check=True)
print("done")
