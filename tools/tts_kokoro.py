#!/usr/bin/env python3
"""Kokoro-82M narration for the demo videos (ver = v2 default, v3 or v4).
v2: one wav per scene in build/v2 plus durations.json, for make_video_v2.py.
v3 and later: one wav per sentence in build/cache/tts, named by a hash of (text with its phoneme overrides, voice, speed,
trim), which is where make_video_v3.py looks for it. Sentences already in the cache are skipped, and the model is not even
loaded when nothing is missing. A narration module with TRIM = True gets Kokoro's silent padding cut from each sentence,
so the builder alone sets the pauses.
Run (model cache on SSD, Mac-shared lock):
  HF_HUB_CACHE=/Volumes/Samsung_SSD/Kaggle-data/hf/hub /usr/bin/lockf -k /tmp/mac-model.lock \
    uv run --python 3.12 --with kokoro --with soundfile --with "misaki[en]" python tools/tts_kokoro.py [v4 [voice]]
"""
import hashlib, importlib, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent)); BUILD = Path(__file__).resolve().parent.parent / "build"
VER = sys.argv[1] if len(sys.argv) > 1 else "v2"; N = importlib.import_module(f"narration_{VER}")
VOICE = sys.argv[2] if len(sys.argv) > 2 else getattr(N, "VOICE", "af_heart"); SPEED = getattr(N, "SPEED", 1.12); TRIM = getattr(N, "TRIM", False)
pipe = None


def say(text, path):
    global pipe
    import numpy as np, soundfile as sf
    if pipe is None:
        from kokoro import KPipeline
        pipe = KPipeline(lang_code="a", repo_id="hexgrad/Kokoro-82M")
    a = np.concatenate([x[2] for x in pipe(text, voice=VOICE, speed=SPEED, split_pattern=r"\n+")])
    if TRIM:  # keep 20 ms before the first and 40 ms after the last audible sample
        loud = np.flatnonzero(np.abs(a) > 0.01); a = a[max(loud[0] - 480, 0):loud[-1] + 960]
    path.parent.mkdir(parents=True, exist_ok=True); sf.write(path, a, 24000); return len(a) / 24000


if VER == "v2":
    dur = {k: say(text, BUILD / "v2" / f"{k}.wav") for k, text in N.NARR.items()}
    (BUILD / "v2" / "durations.json").write_text(json.dumps(dur, indent=1)); print("total speech", round(sum(dur.values()), 1))
else:
    new = 0
    for spoken in (s for beats in N.NARR.values() for s, _ in beats):
        key = hashlib.sha1(json.dumps([spoken, VOICE, SPEED, TRIM], sort_keys=True).encode()).hexdigest()[:16]  # same as make_video_v3.clip()
        if not (BUILD / "cache" / "tts" / f"{key}.wav").exists():
            print(f"{say(spoken, BUILD / 'cache' / 'tts' / f'{key}.wav'):5.1f}s  {spoken}", flush=True); new += 1
    print(f"{new} new sentence(s), the rest cached")
