"""Narration for the v7 demo video: v6 with the claims narrowed to what Blast establishes. A fix is a candidate checked
against the loaded advisories, the diff compares a candidate lockfile, and the AI scene says it is an illustration.
The stage is tools/video_v7.html (v5's stage with the matching on-screen text)."""
from narration_v6 import *  # noqa: F401,F403
STAGE = "v7"
SAY = {
    "Blast tells you in seconds which of your projects are affected, and the one upgrade that fixes them.":
        "Blast tells you in seconds which of your projects are affected, and a candidate upgrade to check.",
    "And one upgrade, to its fixed version, repairs all three.":
        "And one candidate upgrade, to its fixed version, could clear all three, checked against the loaded advisories.",
    "It can check any upgrade before you make it, and warn you if it would bring in new flaws.":
        "It can also compare a candidate lockfile against the loaded advisories, and warn you if it would bring in new flaws.",
    "AI assistants can ask Blast too, before they change your code.":
        "AI assistants can ask Blast too, before they change your code. This exchange is an illustration.",
}
_old_end = "Blast: know which [projects](/pɹˈɑʤˌɛkts/) a security flaw affects, and the one upgrade that fixes them."
_new_end = "Blast: see which [projects](/pɹˈɑʤˌɛkts/) a security flaw affects, and a candidate upgrade to check."
SAY[_old_end] = _new_end
SAY["Blast: know which projects a security flaw affects, and the one upgrade that fixes them."] = "Blast: see which projects a security flaw affects, and a candidate upgrade to check."
SAY["Blast also shows why a project is affected: the exact path to the flaw, even when it is buried deep inside other packages."] = \
    "Blast also shows why a project is affected: the shortest path to the flaw, even when it is buried deep inside other packages."
NARR = {scene: [(SAY.get(s, s), SAY.get(c, c)) for s, c in beats] for scene, beats in NARR.items()}
assert sum(len(b) for b in NARR.values()) == 15 and any(s == _new_end for b in NARR.values() for s, _ in b)
PITCH = {_new_end: -0.8}
