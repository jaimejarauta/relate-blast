"""Narration for the v6 demo video: v5 with two voice fixes from the owner's listening notes. The pictures are the v5
stage (tools/video_v5.html), so only the two scenes whose sentence lengths changed are rendered again.
 1. After "which", Kokoro reads "projects" as the verb (pro-JECTS); a phoneme override pins the noun, the same phonemes
    Kokoro already uses for "projects" in the other sentences.
 2. The closing sentence starts 0.8 of a semitone lower: tools/tts_kokoro.py shifts its first phrase, up to the comma."""
from narration_v5 import *  # noqa: F401,F403
STAGE = "v5"
PR = "[projects](/pɹˈɑʤˌɛkts/)"
NARR = {scene: [(s.replace("which projects", f"which {PR}"), cap) for s, cap in beats] for scene, beats in NARR.items()}
PITCH = {NARR["end"][0][0]: -0.8}  # sentence -> semitones for its first phrase
assert sum(PR in s for beats in NARR.values() for s, _ in beats) == 2
