"""Narration for the v4 demo video: scene -> beats of (spoken text, on-screen caption). v4 is v3 plus a plain-language
intro, each term explained where it first appears, and short pauses. One beat is one caption and one animation cue.
Every number is re-checked against live `blast` output in make_video_v3.py (run it with the argument v4).
Kokoro reads "lodash" as "LAH-dash", so the spoken text pins it with a phoneme override."""
VOICE, SPEED, TRIM = "af_heart", 1.0, True
PAUSES = (0.35, 0.4, 0.4)  # seconds of silence before a scene's first sentence, between sentences, after its last one
EXTRA = {"end": 3.0}       # the end card holds; no other scene adds dead air
VIZ_CLICKS = (0.7, 2.1)
LO = "[lodash](/lˈOdæʃ/)"
NARR = {
    "intro": [
        ("This is Blast. It shows which of your projects a security flaw can reach, and what to upgrade.",
         "This is Blast. It shows which of your projects a security flaw can reach, and what to upgrade."),
        ("Every app is built from open-source packages, called dependencies.", "Every app is built from open-source packages, called dependencies."),
        ("Each one brings in more packages you never chose: indirect dependencies.", "Each one brings in more packages you never chose: indirect dependencies."),
    ],
    "hook": [
        ("[Lodash](/lˈOdæʃ/) is a JavaScript helper library, used in millions of projects.", "lodash is a JavaScript helper library, used in millions of projects."),
        (f"Monday morning, a security warning, called an advisory, lands on {LO}.", "Monday morning, a security warning, called an advisory, lands on lodash."),
        ("You own five projects. Which ones are exposed, and what do you upgrade?", "You own 5 projects. Which ones are exposed, and what do you upgrade?"),
        ("Blast answers in one command: three projects, one upgrade.", "Blast answers in one command: 3 projects, one upgrade."),
    ],
    "graph": [
        ("A scanner gives you one list per project.", "A scanner gives you one list per project."),
        ("Blast loads them all into one graph.", "Blast loads them all into one graph."),
        (f"Now {LO} is a single node, with three projects behind it.", "Now lodash is a single node, with 3 projects behind it."),
        ("It runs on Relate, Neo4j's embedded graph database. One file, no server.", "It runs on Relate, Neo4j's embedded graph database. One file, no server."),
    ],
    "fix": [
        ("First: fix the most with the fewest upgrades.", "First: fix the most with the fewest upgrades."),
        (f"Upgrading express could clear twenty-six exposures, and {LO}, fifteen more.", "Upgrading express could clear 26 exposures, and lodash 15 more."),
        ("Four upgrades could cover one hundred and forty-two of two hundred and eight.", "Four upgrades could cover 142 of 208."),
    ],
    "why": [
        ("Second: why am I exposed?", "Second: why am I exposed?"),
        ("A scanner names one package. Blast shows the whole chain.", "A scanner names one package. Blast shows the whole chain."),
        ("An indirect dependency, five levels down. Found with one Cypher query.", "An indirect dependency, 5 levels down. Found with one Cypher query."),
    ],
    "diff": [
        ("Third: check an upgrade before you merge it.", "Third: check an upgrade before you merge it."),
        ("This one resolves fifteen advisories, but introduces twenty-eight.", "This one resolves 15 advisories, but introduces 28."),
        ("Almost all come from axios one point six. The same check can block the merge.", "Almost all come from axios 1.6. The same check can block the merge."),
    ],
    "mcp": [
        ("AI coding agents can ask too. Blast plugs into them through M C P.", "AI coding agents can ask too. Blast plugs into them through MCP."),
        ("Before changing a dependency, the agent asks for the blast radius.", "Before changing a dependency, the agent asks for the blast radius."),
        ("The graph answers: exposed in three projects, fixed in four point eighteen.", "The graph answers: exposed in 3 projects, fixed in 4.18."),
    ],
    "viz": [
        ("And this is the real viewer.", "And this is the real viewer."),
        (f"Pick {LO}, click a project, and see its chain and the upgrade that fixes it.", "Pick lodash, click a project, and see its chain and the upgrade that fixes it."),
    ],
    "end": [
        ("Blast. See the blast radius before you upgrade.", "Blast. See the blast radius before you upgrade."),
        ("Clone it, and run blast shared.", "Clone it, and run blast shared."),
    ],
}
