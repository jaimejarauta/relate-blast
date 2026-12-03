#!/usr/bin/env python3
"""Kokoro-82M narration for the demo videos (ver = v2 default, v3 and later).
v2: one wav per scene in build/v2 plus durations.json, for make_video_v2.py.
v3 and later: one wav per sentence in build/cache/tts, named by a hash of (text with its phoneme overrides, voice, speed,
trim, pitch shift), which is where make_video_v3.py looks for it. Sentences already in the cache are skipped, and the model is not even
loaded when nothing is missing. A narration module with TRIM = True gets Kokoro's silent padding cut from each sentence,
so the builder alone sets the pauses. PITCH = {sentence: semitones} shifts the first phrase of a sentence, keeping its length.
Run (model cache on SSD, Mac-shared lock):
  HF_HUB_CACHE=/Volumes/Samsung_SSD/Kaggle-data/hf/hub /usr/bin/lockf -k /tmp/mac-model.lock \
    uv run --python 3.12 --with kokoro --with soundfile --with "misaki[en]" python tools/tts_kokoro.py [v4 [voice]]
"""
import hashlib, importlib, json, subprocess, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent)); BUILD = Path(__file__).resolve().parent.parent / "build"
VER = sys.argv[1] if len(sys.argv) > 1 else "v2"; N = importlib.import_module(f"narration_{VER}")
VOICE = sys.argv[2] if len(sys.argv) > 2 else getattr(N, "VOICE", "af_heart"); SPEED = getattr(N, "SPEED", 1.12); TRIM = getattr(N, "TRIM", False); PITCH = getattr(N, "PITCH", {})
pipe = None


def say(text, path, st=0):
    global pipe
    import numpy as np, soundfile as sf
    if pipe is None:
        from kokoro import KPipeline
        pipe = KPipeline(lang_code="a", repo_id="hexgrad/Kokoro-82M")
    a = np.concatenate([x[2] for x in pipe(text, voice=VOICE, speed=SPEED, split_pattern=r"\n+")])
    if TRIM:  # keep 20 ms before the first and 40 ms after the last audible sample
        loud = np.flatnonzero(np.abs(a) > 0.01); a = a[max(loud[0] - 480, 0):loud[-1] + 960]
    path.parent.mkdir(parents=True, exist_ok=True)
    if st:  # shift only the first phrase: cut in the middle of the sentence's longest pause, where the join is silent
        loud = np.flatnonzero(np.abs(a) > 0.01); i = np.argmax(np.diff(loud)); cut = (loud[i] + loud[i + 1]) // 2; r = 2 ** (st / 12)
        sf.write(path, a[:cut], 24000)  # resampling changes pitch and length together; atempo then restores the length
        head = subprocess.run(["ffmpeg", "-loglevel", "error", "-i", str(path), "-af", f"asetrate={24000 * r:.0f},aresample=24000,atempo={1 / r:.5f}",
                               "-ac", "1", "-f", "f32le", "-"], capture_output=True, check=True).stdout
        a = np.concatenate([np.frombuffer(head, np.float32), a[cut:]]); print(f"  first {cut / 24000:.2f}s shifted {st:+} semitones")
    sf.write(path, a, 24000); return len(a) / 24000


if VER == "v2":
    dur = {k: say(text, BUILD / "v2" / f"{k}.wav") for k, text in N.NARR.items()}
    (BUILD / "v2" / "durations.json").write_text(json.dumps(dur, indent=1)); print("total speech", round(sum(dur.values()), 1))
else:
    new = 0
    for spoken in (s for beats in N.NARR.values() for s, _ in beats):
        key = hashlib.sha1(json.dumps([spoken, VOICE, SPEED, TRIM] + ([PITCH[spoken]] if spoken in PITCH else []), sort_keys=True).encode()).hexdigest()[:16]  # same as make_video_v3.clip()
        if not (BUILD / "cache" / "tts" / f"{key}.wav").exists():
            print(f"{say(spoken, BUILD / 'cache' / 'tts' / f'{key}.wav', PITCH.get(spoken, 0)):5.1f}s  {spoken}", flush=True); new += 1
    print(f"{new} new sentence(s), the rest cached")
