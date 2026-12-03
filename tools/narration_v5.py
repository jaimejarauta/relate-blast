"""Narration for the v5 demo video: scene -> beats of (spoken text, on-screen caption). v5 tells one story for a viewer
who has never seen the project: a security flaw in one package, which of your projects it affects, the one upgrade that
fixes them. Three numbers (3 of 5 projects, 1 upgrade), three terms (package, upgrade, graph), each explained on the spot.
One beat is one caption and one animation cue. Run tools/make_video_v3.py with the argument v5.
Kokoro reads "lodash" as "LAH-dash", so the spoken text pins it with a phoneme override."""
VOICE, SPEED, TRIM = "af_heart", 1.0, True
PAUSES = (0.35, 0.4, 0.4)  # seconds of silence before a scene's first sentence, between sentences, after its last one
EXTRA = {"end": 3.0}       # the end card holds; no other scene adds dead air
VIZ_PRESELECT = True       # the flawed package is already picked when the viewer appears; the one click on camera is a project
VIZ_CLICKS = (3.6,)        # seconds into the viewer sentence: lands on "click a project"
VIZ_START = (1560.0, 300.0)
LO = "[lodash](/lˈOdæʃ/)"
same = lambda s: (s, s)
NARR = {
    "problem": [
        same("Every software team builds on ready-made building blocks, called packages."),
        same("When a security flaw is found in one of them, every project that uses it is at risk."),
        same("But which projects? Finding out by hand is slow, and easy to get wrong."),
    ],
    "answer": [
        same("Blast tells you in seconds which of your projects are affected, and the one upgrade that fixes them."),
        (f"Here, a flaw is found in a popular package called {LO}. Three of your five projects use it.",
         "Here, a flaw is found in a popular package called lodash. 3 of your 5 projects use it."),
        same("And one upgrade, to its fixed version, repairs all three."),
    ],
    "how": [
        same("How does it work? Blast reads what each project is built from, and connects it all in one graph: a map of what uses what."),
        same("So one question finds every project a flaw can reach."),
        same("It is built on Relate, Neo4j's graph database, and runs on your own computer."),
    ],
    "why": [same("Blast also shows why a project is affected: the exact path to the flaw, even when it is buried deep inside other packages.")],
    "check": [same("It can check any upgrade before you make it, and warn you if it would bring in new flaws.")],
    "viz": [same("And you can explore it yourself. In the real tool, click a project, and its path to the flaw lights up.")],
    "ai": [same("AI assistants can ask Blast too, before they change your code.")],
    "end": [
        same("Blast: know which projects a security flaw affects, and the one upgrade that fixes them."),
        same("It is free and open source. Try it."),
    ],
}
