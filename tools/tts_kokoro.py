#!/usr/bin/env python3
"""Kokoro-82M narration -> build/<ver>/*.wav + durations.json, for make_video_<ver>.py (ver = v2 default, or v3).
v2: one wav per scene. v3: one wav per beat (<scene>_<i>.wav), so captions and animation cues get exact timings.
Run (model cache on SSD, Mac-shared lock):
  HF_HUB_CACHE=/Volumes/Samsung_SSD/Kaggle-data/hf/hub /usr/bin/lockf -k /tmp/mac-model.lock \
    uv run --python 3.12 --with kokoro --with soundfile --with "misaki[en]" python tools/tts_kokoro.py [v3 [voice]]
"""
import importlib, json, sys
from pathlib import Path
import numpy as np, soundfile as sf
from kokoro import KPipeline

sys.path.insert(0, str(Path(__file__).parent))
VER = sys.argv[1] if len(sys.argv) > 1 else "v2"
N = importlib.import_module(f"narration_{VER}")
VOICE = sys.argv[2] if len(sys.argv) > 2 else getattr(N, "VOICE", "af_heart"); SPEED = getattr(N, "SPEED", 1.12)
OUT = Path(__file__).resolve().parent.parent / "build" / VER / (f"voice_{VOICE}" if len(sys.argv) > 2 else ""); OUT.mkdir(parents=True, exist_ok=True)
pipe = KPipeline(lang_code="a", repo_id="hexgrad/Kokoro-82M"); dur = {}


def say(text, name):
    a = np.concatenate([x[2] for x in pipe(text, voice=VOICE, speed=SPEED, split_pattern=r"\n+")])
    sf.write(OUT / f"{name}.wav", a, 24000); return len(a) / 24000


for k, v in N.NARR.items():
    dur[k] = say(v, k) if isinstance(v, str) else [say(spoken, f"{k}_{i}") for i, (spoken, _) in enumerate(v)]
    print(k, np.round(dur[k], 1))
(OUT / "durations.json").write_text(json.dumps(dur, indent=1)); print("total speech", round(float(np.sum(sum(dur.values(), []) if VER != "v2" else list(dur.values()))), 1))
