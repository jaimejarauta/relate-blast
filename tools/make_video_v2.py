#!/usr/bin/env python3
"""Build docs/video/blast-demo-v2.mp4 (+ .srt) from real CLI output, a recorded viewer session and Kokoro narration.

Steps (from the repo root):
 1. TTS (neural, local):  see tools/tts_kokoro.py  -> build/v2/<scene>.wav + durations.json
 2. PATH=.venv/bin:$PATH uv run --with pillow --with playwright --with numpy python tools/make_video_v2.py
Everything is original: Pillow-rendered cards/terminal, a Playwright screen recording of the viewer,
Kokoro-82M voice (Apache-2.0) and a quiet self-generated sine pad (ffmpeg). No logos, no third-party media.
"""
import json, math, os, re, subprocess, sys, textwrap, time
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent; os.chdir(ROOT); sys.path.insert(0, str(ROOT / "tools"))
from narration_v2 import NARR  # noqa: E402

B = ROOT / "build" / "v2"; OUT = ROOT / "docs" / "video"; B.mkdir(parents=True, exist_ok=True)
FFMPEG = "/opt/homebrew/bin/ffmpeg"; W, H, FPS = 1920, 1080, 30
DUR = json.loads((B / "durations.json").read_text())
MONO = "/System/Library/Fonts/Menlo.ttc"; SANS = "/System/Library/Fonts/Helvetica.ttc"
sans = lambda s, bold=False: ImageFont.truetype(SANS, s, index=1 if bold else 0)
F = ImageFont.truetype(MONO, 24); FB = ImageFont.truetype(MONO, 24, index=1)
CW = F.getlength("M"); LH = 32; COLS = int(1640 / CW)
BG, TBG, FG, DIM, GREEN = "#0b0f17", "#0d1117", "#d0d7de", "#8b949e", "#3fb950"
ACC = (255, 122, 61); ACCH = "#ff7a3d"
SEV = {"CRITICAL": "#ff5c5c", "HIGH": "#ff9640", "MODERATE": "#e8c547", "LOW": "#4fb3d9", "EXPOSED": "#ff5c5c"}
LEAD, TAIL = 0.4, 0.7


def sh(cmd):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, cwd=ROOT); return (r.stdout + r.stderr).rstrip("\n")


ease = lambda x: (lambda c: c * c * (3 - 2 * c))(min(max(x, 0.0), 1.0))

# ---------- capture real output and re-check every spoken number ----------
CMDS = {"shared": "blast shared", "fix": "blast fix --limit 4", "stats": "blast stats && ls -la data/blast.rl",
        "why": "blast why decode-uri-component",
        "diff": "blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json"}
OUTS = {k: sh(c) for k, c in CMDS.items()}
o = "\n".join(OUTS.values())
for needle in ["208 exposures", "express@4.17.1 -> 4.20.0", "potentially covers 26 ", "potentially covers 15 ", "introduced: 28", "resolved: 15",
               "Package    765", "Advisory   226", "decode-uri-component@0.2.2"]:
    assert needle in o, f"narration number changed: {needle}"
size = int(re.search(r"staff\s+(\d+)", OUTS["stats"]).group(1)); assert 740_000 < size < 760_000, size
assert OUTS["why"].count("->") == 6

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
    mcp_lines.append(f'      {{"id": "{a["id"]}", "severity": "{a["severity"]}", "fixed": "{a["fixed"]}", "summary": "{a["summary"][:20]}..."}},')
mcp_lines += ["    ]", "  }]", "}"]


# ---------- viewer: real screen recording with a visible cursor ----------
CURSOR_JS = """
(() => {
  const mk = () => {
    const d = document.createElement('div'); d.id = '__cur';
    d.style.cssText = 'position:fixed;left:-60px;top:-60px;width:26px;height:26px;margin:-13px 0 0 -13px;border-radius:50%;' +
      'background:#fff;border:4px solid #ff7a3d;box-shadow:0 2px 10px rgba(0,0,0,.45);z-index:2147483647;pointer-events:none';
    const st = document.createElement('style');
    st.textContent = '@keyframes __rip{from{transform:scale(.6);opacity:.9}to{transform:scale(3.2);opacity:0}}' +
      '.__rip{position:fixed;width:26px;height:26px;margin:-13px 0 0 -13px;border-radius:50%;border:3px solid #ff7a3d;z-index:2147483646;pointer-events:none;animation:__rip .6s ease-out forwards}';
    document.documentElement.append(st, d);
    addEventListener('mousemove', e => { d.style.left = e.clientX + 'px'; d.style.top = e.clientY + 'px'; }, true);
    addEventListener('mousedown', e => { const r = document.createElement('div'); r.className = '__rip';
      r.style.left = e.clientX + 'px'; r.style.top = e.clientY + 'px'; document.documentElement.append(r); setTimeout(() => r.remove(), 700); }, true);
  };
  if (document.documentElement) mk(); else addEventListener('DOMContentLoaded', mk);
})();
"""


def at(text, phrase):  # seconds into the viz scene when the narration reaches `phrase`
    return LEAD + DUR["viz"] * text.index(phrase) / len(text)


def record_viewer(dur):
    from playwright.sync_api import sync_playwright
    html = B / "viz.html"; sh(f"blast viz -o {html}")
    for f in (B / "rec").glob("*.webm") if (B / "rec").exists() else []: f.unlink()
    T = NARR["viz"]; t_lodash = at(T, "lodash") + 0.4; t_admin = at(T, "admin-portal") + 0.5
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={"width": W, "height": H}, record_video_dir=str(B / "rec"), record_video_size={"width": W, "height": H})
        ctx.add_init_script(CURSOR_JS); pg = ctx.new_page(); t_page = time.time()
        pg.goto(f"file://{html}"); pg.wait_for_timeout(700)
        pg.mouse.move(1750, 980); pg.wait_for_timeout(200)
        chip = pg.locator(".chip", has_text="lodash@4.17.15"); gb = pg.locator("#g").bounding_box()
        chip_b = chip.bounding_box(); cx, cy = gb["x"] + gb["width"] / 2, gb["y"] + gb["height"] / 2
        t_ref = time.time(); offset = t_ref - t_page; cur = [1750.0, 980.0]

        def now(): return time.time() - t_ref

        def move(x, y, t_end):  # eased cursor path ending at scene time t_end
            t0 = now(); x0, y0 = cur
            while True:
                k = (now() - t0) / max(t_end - t0, 0.05)
                if k >= 1: break
                e = ease(k); pg.mouse.move(x0 + (x - x0) * e, y0 + (y - y0) * e); pg.wait_for_timeout(12)
            pg.mouse.move(x, y); cur[:] = [x, y]

        def wait(t_end):
            while now() < t_end: pg.wait_for_timeout(20)
        move(cx, cy + 40, t_lodash - 2.0); wait(t_lodash - 1.6)  # hover the centre
        move(chip_b["x"] + chip_b["width"] / 2, chip_b["y"] + chip_b["height"] / 2, t_lodash - 0.1); chip.click(); wait(t_lodash + 0.6)
        pg.wait_for_timeout(500)
        node = pg.locator("#g g", has_text="admin-portal").first; nb = node.bounding_box()
        move(nb["x"] + nb["width"] / 2, nb["y"] + nb["height"] / 2, t_admin - 0.1); node.click(); wait(t_admin + 0.5)
        move(cur[0] + 60, cur[1] + 30, dur - 0.2); wait(dur + 0.4)
        ctx.close(); b.close()
    webm = max((B / "rec").glob("*.webm"), key=lambda f: f.stat().st_mtime)
    return webm, offset


# ---------- drawing helpers ----------
def tokens(line):
    return [(p, SEV.get(p, FG)) for p in re.split(r"(CRITICAL|HIGH|MODERATE|LOW|EXPOSED)", line) if p]


def wrap(text):
    out = []
    for ln in text.split("\n"):
        out += textwrap.wrap(ln, COLS, subsequent_indent="      ", drop_whitespace=False, replace_whitespace=False) or [""]
    return out


def terminal_base(label, shown, cursor=False):
    im = Image.new("RGB", (W, H), TBG); d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 64], fill="#161b22")
    for i, c in enumerate(["#ff5f56", "#ffbd2e", "#27c93f"]): d.ellipse([24 + i * 34, 22, 42 + i * 34, 40], fill=c)
    d.text((W / 2, 32), label, font=sans(26), fill=DIM, anchor="mm")
    y = 90; x = 60
    for t, kind in shown:
        x = 60
        if kind == "cmd":
            d.text((x, y), "$ ", font=FB, fill=GREEN); x += CW * 2; d.text((x, y), t, font=FB, fill="#ffffff"); x += CW * len(t)
        elif kind == "dim": d.text((x, y), t, font=F, fill=DIM); x += CW * len(t)
        else:
            for s, col in tokens(t): d.text((x, y), s, font=F, fill=col); x += CW * len(s)
        y += LH
    if cursor: d.rectangle([x + 2, y - LH + 2, x + CW, y - 6], fill=GREEN)
    return im


def draw_boxes(im, boxes, alpha):
    """boxes: [(x0,y0,x1,y1)], accent outline + faint fill, fading in with alpha 0..1."""
    if alpha <= 0 or not boxes: return im
    ov = Image.new("RGBA", (W, H), (0, 0, 0, 0)); d = ImageDraw.Draw(ov)
    for b in boxes: d.rounded_rectangle(b, 8, fill=ACC + (int(46 * alpha),), outline=ACC + (int(255 * alpha),), width=3)
    out = im.convert("RGBA"); out.alpha_composite(ov); return out.convert("RGB")


def zoom(im, z, ax, ay, left=False):
    if z <= 1.0005: return im
    cw, ch = W / z, H / z; x0 = min(max(ax - cw / 2, 0), W - cw); y0 = min(max(ay - ch / 2, 0), H - ch)
    if left: x0, y0 = min(x0, 20), min(y0, 30)  # terminal text is left-aligned: never crop its left edge
    return im.resize((W, H), Image.BICUBIC, box=(x0, y0, x0 + cw, y0 + ch))


def find_box(lines, sub, first_row=1):
    """pixel box of `sub` (None = whole row) in wrapped output lines; shown index = line index + first_row"""
    for i, l in enumerate(lines):
        if sub is None:
            if l.strip(): yield (i, 0, len(l))
        elif sub in l: yield (i, l.index(sub), len(sub)); return


def px(row, col, n, off=0):
    y = 90 + row * LH; x = 60 + CW * (col + off); return (x - 8, y - 4, x + CW * n + 8, y + LH - 4)


def overlay_caption(im, caption):
    if not caption: return im
    d = ImageDraw.Draw(im, "RGBA"); FC = sans(38); lines = textwrap.wrap(caption, 72)
    bh = 28 + 52 * len(lines); y0 = H - 28 - bh
    d.rounded_rectangle([200, y0, W - 200, H - 28], 18, fill=(6, 8, 14, 225))
    for i, l in enumerate(lines): d.text((W / 2, y0 + 14 + 52 * i + 26), l, font=FC, fill="#ffffff", anchor="mm")
    return im


def chunks(text, limit=70):
    out = []
    for s in re.findall(r"[^.?!:]+[.?!:]?\s*", text):
        s = s.strip(); n = math.ceil(len(s) / limit); ws = s.split(); k = math.ceil(len(ws) / n)
        out += [" ".join(ws[i:i + k]) for i in range(0, len(ws), k)]
    return out


# ---------- scenes: dict(name, dur, frame(t)->Image) ----------
def scene_dur(name, extra=0.0): return round((LEAD + DUR[name] + TAIL + extra) * FPS) / FPS


def card_layer(draw_fn):
    """RGBA full-frame layer drawn at 2x and downsampled (anti-aliased)."""
    big = Image.new("RGBA", (W * 2, H * 2), (0, 0, 0, 0)); draw_fn(ImageDraw.Draw(big), 2)
    return big.resize((W, H), Image.LANCZOS)


def with_alpha(layer, a):
    l = layer.copy(); l.putalpha(layer.getchannel("A").point(lambda v: int(v * a))); return l


def hook_scene():
    name = "hook"; dur = scene_dur(name, 0.3)
    f1, f2 = sans(112 * 2, True), sans(60 * 2, True); fs = sans(34 * 2); fb = sans(30 * 2, True)

    def eyebrow(d, sc):
        d.text((120 * sc, 110 * sc), "BLAST", font=fb, fill=ACC + (255,), anchor="lm")
        d.rectangle([120 * sc, 150 * sc, 200 * sc, 154 * sc], fill=ACC + (255,))

    def l1(d, sc):
        d.text((960 * sc, 400 * sc), "Your scanner says", font=f2, fill=(230, 235, 242, 255), anchor="mm")
        d.text((960 * sc, 520 * sc), "208 vulnerabilities.", font=f1, fill=(255, 255, 255, 255), anchor="mm")

    def l2(d, sc):
        d.text((960 * sc, 700 * sc), "Which one upgrade fixes the most,", font=f2, fill=ACC + (255,), anchor="mm")
        d.text((960 * sc, 790 * sc), "across every repo?", font=f2, fill=ACC + (255,), anchor="mm")

    def brand(d, sc): d.text((960 * sc, 930 * sc), "Built on Relate (Neo4j)  |  no LLM, no keys, no server", font=fs, fill=(139, 148, 158, 255), anchor="mm")
    L = [(0.2, card_layer(eyebrow)), (0.3, card_layer(l1)), (LEAD + DUR[name] * 0.52, card_layer(l2)), (0.9, card_layer(brand))]
    base = Image.new("RGB", (W, H), BG)

    def frame(t):
        im = base.copy().convert("RGBA")
        for t0, ly in L:
            a = ease((t - t0) / 0.45)
            if a > 0: im.alpha_composite(with_alpha(ly, a))
        return zoom(im.convert("RGB"), 1 + 0.03 * ease(t / dur), W / 2, H / 2)
    return dict(name=name, dur=dur, frame=frame)


def arch_scene():
    name = "arch"; dur = scene_dur(name, 0.5); T = NARR[name]
    fh, ft, fs, fm = sans(30 * 2, True), sans(40 * 2, True), sans(27 * 2), ImageFont.truetype(MONO, 27 * 2)
    WHITE = (240, 244, 250, 255); PANEL = (22, 29, 42, 255); LINE = (60, 72, 94, 255); DIMc = (139, 148, 158, 255)

    def box(d, sc, x0, y0, x1, y1, title, sub=None, outline=LINE, tf=ft):
        d.rounded_rectangle([x0 * sc, y0 * sc, x1 * sc, y1 * sc], 22 * sc // 2 * 2 // 2, fill=PANEL, outline=outline, width=3 * sc // 2 * 1)
        cy = (y0 + y1) / 2 - (22 if sub else 0)
        d.text(((x0 + x1) / 2 * sc, cy * sc), title, font=tf, fill=WHITE, anchor="mm")
        if sub: d.text(((x0 + x1) / 2 * sc, (cy + 52) * sc), sub, font=fs, fill=DIMc, anchor="mm")

    def arrow(d, sc, x0, x1, y, col=ACC + (255,)):
        d.line([x0 * sc, y * sc, (x1 - 6) * sc, y * sc], fill=col, width=5 * sc // 2)
        d.polygon([(x1 * sc, y * sc), ((x1 - 28) * sc, (y - 15) * sc), ((x1 - 28) * sc, (y + 15) * sc)], fill=col)

    def title(d, sc):
        d.text((120 * sc, 110 * sc), "HOW IT WORKS", font=fh, fill=ACC + (255,), anchor="lm"); d.rectangle([120 * sc, 150 * sc, 200 * sc, 154 * sc], fill=ACC + (255,))

    def src(d, sc):
        box(d, sc, 90, 330, 520, 500, "Lockfiles", "every project, every repo"); box(d, sc, 90, 560, 520, 730, "OSV advisories", "public vulnerability feed")
        arrow(d, sc, 540, 650, 530)

    def graph(d, sc):
        box(d, sc, 660, 300, 1260, 760, "", None, outline=ACC + (255,))
        d.text((960 * sc, 360 * sc), "Relate graph", font=ft, fill=WHITE, anchor="mm"); d.text((960 * sc, 410 * sc), "embedded, one file, no server", font=fs, fill=DIMc, anchor="mm")
        xs = [770, 960, 1150]
        for i, (nm, col) in enumerate([("Project", (88, 166, 255, 255)), ("Package", (190, 196, 206, 255)), ("Advisory", (255, 92, 92, 255))]):
            cx = xs[i]; d.ellipse([(cx - 46) * sc, (560 - 46) * sc, (cx + 46) * sc, (560 + 46) * sc], fill=col)
            d.text((cx * sc, 650 * sc), nm, font=fs, fill=WHITE, anchor="mm")
        arrow(d, sc, 822, 904, 560, DIMc); arrow(d, sc, 1012, 1094, 560, DIMc)
        arrow(d, sc, 1280, 1390, 530)

    def out(d, sc):
        for i, (nm, sb) in enumerate([("CLI", "blast shared, fix, why, diff"), ("MCP server", "for coding agents"), ("Viewer", "interactive blast radius")]):
            box(d, sc, 1400, 270 + i * 170, 1840, 410 + i * 170, nm, sb, tf=sans(36 * 2, True))
    L = [(0.1, card_layer(title)), (0.35, card_layer(src)), (LEAD + DUR[name] * 0.12, card_layer(graph)), (LEAD + DUR[name] * 0.52, card_layer(out))]
    base = Image.new("RGB", (W, H), BG)

    def frame(t):
        im = base.copy().convert("RGBA")
        for t0, ly in L:
            a = ease((t - t0) / 0.45)
            if a > 0: im.alpha_composite(with_alpha(ly, a))
        return zoom(im.convert("RGB"), 1 + 0.025 * ease(t / dur), W / 2, H / 2)
    return dict(name=name, dur=dur, frame=frame)


def end_scene():
    name = "end"; dur = round((LEAD + DUR[name] + 3.2) * FPS) / FPS
    f1, fu, fm, fs = sans(120 * 2, True), sans(54 * 2, True), ImageFont.truetype(MONO, 44 * 2, index=1), sans(32 * 2)

    def a(d, sc):
        d.text((960 * sc, 300 * sc), "Blast", font=f1, fill=(255, 255, 255, 255), anchor="mm")
        d.rectangle([900 * sc, 390 * sc, 1020 * sc, 395 * sc], fill=ACC + (255,))

    def b(d, sc):
        d.text((960 * sc, 500 * sc), "github.com/jaimejarauta/relate-blast", font=fu, fill=ACC + (255,), anchor="mm")

    def c(d, sc):
        d.rounded_rectangle([410 * sc, 610 * sc, 1510 * sc, 730 * sc], 20 * sc, fill=(13, 17, 23, 255), outline=(60, 72, 94, 255), width=3 * sc)
        d.text((960 * sc, 670 * sc), "$ pip install -e . && blast shared", font=fm, fill=(255, 255, 255, 255), anchor="mm")
        d.text((960 * sc, 830 * sc), "Built on Relate (Neo4j)  |  open source  |  offline", font=fs, fill=(139, 148, 158, 255), anchor="mm")
    L = [(0.1, card_layer(a)), (0.5, card_layer(b)), (LEAD + DUR[name] * 0.45, card_layer(c))]
    base = Image.new("RGB", (W, H), BG)

    def frame(t):
        im = base.copy().convert("RGBA")
        for t0, ly in L:
            k = ease((t - t0) / 0.45)
            if k > 0: im.alpha_composite(with_alpha(ly, k))
        return zoom(im.convert("RGB"), 1 + 0.02 * ease(t / dur), W / 2, H / 2)
    return dict(name=name, dur=dur, frame=frame)


def term_scene(name, label, cmd, out_lines, hls):
    """hls: [(narration phrase, line index in out_lines, substring or None)] -> accent boxes fading in when spoken"""
    dur = scene_dur(name); T = NARR[name]; cache = {}
    t_type = 0.15; type_d = min(0.03 * len(cmd), 1.2); t_out = t_type + type_d + 0.25; t_full = t_out + 0.7
    n = len(out_lines); boxes = []
    for phrase, li, sub in hls:
        th = LEAD + DUR[name] * T.index(phrase) / len(T) - 0.2
        for row, col, ln in find_box([out_lines[li][0]], sub):
            boxes.append((th, px(li + 1, col, ln)))
    allb = [b for _, b in boxes]
    if allb:
        ux0, uy0 = min(b[0] for b in allb), min(b[1] for b in allb); ux1, uy1 = max(b[2] for b in allb), max(b[3] for b in allb)
        ax, ay = (ux0 + ux1) / 2, (uy0 + uy1) / 2; zt = min(1.08, max(1.04, 0.5 * H / max(uy1 - uy0, 1)))
    else: ax, ay, zt = W / 2, H / 3, 1.04
    t_z = min(boxes[0][0] if boxes else t_full, t_full)

    def base(k, m, cur):
        key = (k, m, cur)
        if key not in cache:
            shown = [(cmd[:k], "cmd")] + out_lines[:m]; cache[key] = terminal_base(label, shown, cur)
        return cache[key]

    def frame(t):
        if t < t_out:
            k = len(cmd) if t >= t_type + type_d else min(len(cmd), max(0, math.ceil(len(cmd) * (t - t_type) / type_d))) if t > t_type else 0
            im = base(k, 0, int(t * 2.5) % 2 == 0)
        else:
            m = min(n, math.ceil(n * (t - t_out) / 0.7)); im = base(len(cmd), m, False)
        for th, b in boxes:
            if t >= th: im = draw_boxes(im, [b], ease((t - th) / 0.35))
        return zoom(im, 1 + (zt - 1) * ease((t - t_z) / (dur - t_z)), ax, ay, True)
    return dict(name=name, dur=dur, frame=frame)


def mcp_scene():
    name = "mcp"; dur = scene_dur(name); T = NARR[name]; label = "Claude Code -> Blast MCP"; cache = {}
    ask = "Before you bump lodash, check its blast radius."; call = '> blast - check_blast_radius (MCP)(package: "lodash@4.17.15")'
    note = [("", "out"), ("(real response from the stdio MCP server; advisories shown one per line)", "dim")]
    t_a = 0.15; ta_d = 1.0; t_c = t_a + ta_d + 0.3; t_o = t_c + 0.5; n = len(mcp_lines); to_d = 1.2
    vrow = next(i for i, l in enumerate(mcp_lines) if '"verdict"' in l); vcol = mcp_lines[vrow].index('"verdict": "EXPOSED"')
    # shown rows: ask(0) blank(1) call(2) blank(3) then json lines from row 4 (cmd row not present in this scene)
    vbox = (60 + CW * vcol - 8, 90 + (4 + vrow) * LH - 4, 60 + CW * (vcol + len('"verdict": "EXPOSED"')) + 8, 90 + (4 + vrow) * LH + LH - 4)
    th = LEAD + DUR[name] * T.index("checks the blast radius") / len(T) - 0.3

    def mk(na, nc, no):
        L = [("> " + ask[:na], "out")]
        if nc: L += [("", "out"), (call[:nc], "dim")]
        if no: L += [("", "out")] + [(l, "out") for l in mcp_lines[:no]] + (note if no == n else [])
        return L

    def base(na, nc, no):
        key = (na, nc, no)
        if key not in cache: cache[key] = terminal_base(label, mk(na, nc, no))
        return cache[key]

    def frame(t):
        na = min(len(ask), int(len(ask) * max(t - t_a, 0) / ta_d)); nc = len(call) if t >= t_c else 0
        no = min(n, math.ceil(n * (t - t_o) / to_d)) if t >= t_o else 0
        im = base(na, nc, no)
        if t >= th: im = draw_boxes(im, [vbox], ease((t - th) / 0.35))
        return zoom(im, 1 + 0.05 * ease((t - th) / (dur - th)), vbox[0] + 330, vbox[1], True)
    return dict(name=name, dur=dur, frame=frame)


def viz_scene(webm, offset):
    name = "viz"; dur = scene_dur(name, 0.3)
    p = subprocess.Popen([FFMPEG, "-loglevel", "error", "-ss", f"{offset:.3f}", "-i", str(webm), "-t", f"{dur:.3f}", "-vf", f"fps={FPS},scale={W}:{H}",
                          "-f", "rawvideo", "-pix_fmt", "rgb24", "-"], stdout=subprocess.PIPE)
    state = {"i": -1, "im": None}

    def frame(t):
        k = round(t * FPS)
        while state["i"] < k:
            buf = p.stdout.read(W * H * 3)
            if len(buf) < W * H * 3: break
            state["im"] = Image.frombytes("RGB", (W, H), buf); state["i"] += 1
        return state["im"].copy()
    return dict(name=name, dur=dur, frame=frame)


# ---------- assemble ----------
def build():
    webm, off = record_viewer(scene_dur("viz", 0.3) - LEAD * 0)
    fx = [(l, "out") for l in wrap(OUTS["fix"])]; sh_ = [(l, "out") for l in wrap(OUTS["shared"])]
    st = [(l, "out") for l in wrap(OUTS["stats"])]; wy = [(l, "out") for l in wrap(OUTS["why"])]
    dl = OUTS["diff"].split("\n"); dshow = dl[:8] + [f"  ... ({len(dl) - 8} more lines, elided for the video)"]
    df = [(l, "dim" if l.startswith("  ...") else "out") for l in dshow]
    T = "blast  |  terminal"
    idx = lambda ls, pre: next(i for i, (l, _) in enumerate(ls) if l.startswith(pre))
    scenes = [
        hook_scene(),
        term_scene("shared", T, CMDS["shared"], sh_, [("pin the same express", idx(sh_, "lodash"), None), ("pin the same express", idx(sh_, "express"), None)]),
        term_scene("fix", T, CMDS["fix"], fx, [("Express covers", idx(fx, " 3."), "potentially covers 26"), ("lodash fifteen", idx(fx, " 4."), "potentially covers 15")]),
        arch_scene(),
        term_scene("stats", T, CMDS["stats"], st, [("seven hundred sixty-five", idx(st, "Package"), None), ("two hundred twenty-six", idx(st, "Advisory"), None), ("kilobyte", len(st) - 1, "data/blast.rl")]),
        term_scene("why", T, CMDS["why"], wy, [("five hops", 0, None)]),
        term_scene("diff", T, CMDS["diff"], df, [("resolves fifteen", 1, "introduced: 28   resolved: 15")]),
        mcp_scene(), viz_scene(webm, off), end_scene()]
    total = sum(s["dur"] for s in scenes); print(f"total {total:.1f}s"); assert 100 <= total <= 114, total
    # audio: per-scene wav delayed by LEAD, padded to scene length, concatenated
    wavs, starts, t0 = [], [], 0.0
    for s in scenes:
        w = B / f"{s['name']}_pad.wav"
        subprocess.run([FFMPEG, "-y", "-loglevel", "error", "-i", str(B / f"{s['name']}.wav"), "-af", f"adelay={int(LEAD*1000)}:all=1,apad", "-t", f"{s['dur']:.4f}",
                        "-ar", "44100", "-ac", "1", str(w)], check=True)
        wavs.append(w); starts.append(t0); t0 += s["dur"]
    (B / "audio.txt").write_text("".join(f"file '{w}'\n" for w in wavs))
    subprocess.run([FFMPEG, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(B / "audio.txt"), "-c", "copy", str(B / "voice.wav")], check=True)
    mix = (f"[1:a][2:a][3:a][4:a]amix=inputs=4:normalize=0,lowpass=f=600,tremolo=f=0.15:d=0.4,volume=0.045,afade=t=in:d=3,afade=t=out:st={total-3:.2f}:d=3[m];"
           f"[0:a]loudnorm=I=-16:TP=-1.5:LRA=7[v];[v][m]amix=inputs=2:normalize=0:duration=first[a]")
    subprocess.run([FFMPEG, "-y", "-loglevel", "error", "-i", str(B / "voice.wav")] + sum([["-f", "lavfi", "-t", f"{total+1:.1f}", "-i", f"sine=f={f}:r=44100"] for f in (110, 164.81, 220, 277.18)], [])
                   + ["-filter_complex", mix, "-map", "[a]", "-ar", "44100", str(B / "final.wav")], check=True)
    # video: pipe raw frames
    mp4 = OUT / "blast-demo-v2.mp4"
    enc = subprocess.Popen([FFMPEG, "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-", "-i", str(B / "final.wav"),
                            "-c:v", "libx264", "-preset", "medium", "-crf", "21", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k", "-shortest", "-movflags", "+faststart", str(mp4)],
                           stdin=subprocess.PIPE)
    srt = []; prev = None
    for s, s0 in zip(scenes, starts):
        cs = chunks(NARR[s["name"]]); tot = sum(len(c) for c in cs); acc = 0; spans = []
        for c in cs:
            a0 = s0 + LEAD + DUR[s["name"]] * acc / tot; acc += len(c); spans.append((a0, s0 + LEAD + DUR[s["name"]] * acc / tot, c)); srt.append(spans[-1])
        nf = round(s["dur"] * FPS)
        for k in range(nf):
            t = k / FPS; im = s["frame"](t)
            if prev is not None and t < 0.2: im = Image.blend(prev, im, ease(t / 0.2))
            cap = next((c for a0, a1, c in spans if a0 - s0 <= t < a1 - s0), None)
            enc.stdin.write(overlay_caption(im.copy(), cap).tobytes())
        prev = im.copy()
        print("scene", s["name"], f"{s['dur']:.1f}s", flush=True)
    enc.stdin.close(); enc.wait()
    ts = lambda x: f"{int(x//3600):02d}:{int(x%3600//60):02d}:{int(x%60):02d},{int(x%1*1000):03d}"
    (OUT / "blast-demo-v2.srt").write_text("\n".join(f"{i+1}\n{ts(a)} --> {ts(b)}\n{c}\n" for i, (a, b, c) in enumerate(srt)))
    (OUT / "narration-v2.txt").write_text("\n\n".join(NARR[s["name"]] for s in scenes) + "\n")
    print("done", mp4)


if __name__ == "__main__":
    build()
