#!/usr/bin/env python3
"""Per-scene Kokoro-82M narration for make_video_v2.py -> build/v2/<scene>.wav + durations.json.
Run (model cache on SSD, Mac-shared lock):
  HF_HUB_CACHE=/Volumes/Samsung_SSD/Kaggle-data/hf/hub /usr/bin/lockf -k /tmp/mac-model.lock \
    uv run --python 3.12 --with kokoro --with soundfile --with "misaki[en]" python tools/tts_kokoro.py
"""
import json, sys
from pathlib import Path
import numpy as np, soundfile as sf
from kokoro import KPipeline

sys.path.insert(0, str(Path(__file__).parent))
from narration_v2 import NARR  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "build" / "v2"; OUT.mkdir(parents=True, exist_ok=True)
VOICE, SPEED = "af_heart", 1.12
pipe = KPipeline(lang_code="a", repo_id="hexgrad/Kokoro-82M"); dur = {}
for k, text in NARR.items():
    a = np.concatenate([x[2] for x in pipe(text, voice=VOICE, speed=SPEED, split_pattern=r"\n+")])
    sf.write(OUT / f"{k}.wav", a, 24000); dur[k] = len(a) / 24000; print(k, round(dur[k], 1))
(OUT / "durations.json").write_text(json.dumps(dur, indent=1)); print("total speech", round(sum(dur.values()), 1))
