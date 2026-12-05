"""Narration for the v9 demo video: every scene is real Blast output (terminal, viewer, MCP inspector), no slides.
NARR = {scene: [(spoken text with phoneme overrides for the TTS, caption)]}. Read by tools/tts_kokoro.py and tools/make_video_v9.py."""
VOICE, SPEED, TRIM = "af_heart", 0.96, True
PAUSES = (1.0, 0.45, 0.8)  # silence before a scene's first sentence (the command is typed), between sentences, after the last one
B = "[Blast](/blˈæst/)"; L = "[lodash](/lˈOdæʃ/)"
NARR = {
    "shared": [
        (f"Three of these five projects pin the very same {L}, and a handful of other packages are shared too.",
         "Three of these five projects pin the very same lodash, and a handful of other packages are shared too."),
        (f"{B} loads every lockfile into one Relate graph, so each package is a single node, with every project behind it.",
         "Blast loads every lockfile into one Relate graph, so each package is a single node, with every project behind it."),
    ],
    "drill": [
        ("Say braces is compromised tomorrow. The graph names every project that reaches it, and the exact chain it takes.",
         "Say braces is compromised tomorrow. The graph names every project that reaches it, and the exact chain it takes."),
    ],
    "fix": [
        ("For the way out, it ranks candidate upgrades by how much exposure each one could clear.",
         "For the way out, it ranks candidate upgrades by how much exposure each one could clear."),
    ],
    "why": [
        ("And for any single package, it says why it is there, even when it is buried deep behind a dev server.",
         "And for any single package, it says why it is there, even when it is buried deep behind a dev server."),
    ],
    "diff": [
        ("Before you merge, compare the new lockfile with the old one. This candidate clears some flaws, but brings in more, almost all through axios.",
         "Before you merge, compare the new lockfile with the old one. This candidate clears some flaws, but brings in more, almost all through axios."),
        ("The same command can fail a CI run.", "The same command can fail a CI run."),
    ],
    "viz": [
        ("The same graph, as one offline page. Pick a package and it sits in the middle, with the projects it reaches around the edge.",
         "The same graph, as one offline page. Pick a package and it sits in the middle, with the projects it reaches around the edge."),
        ("Click a project, and its chain lights up, with the upgrade to try on the right.",
         "Click a project, and its chain lights up, with the upgrade to try on the right."),
    ],
    "mcp": [
        ("It also runs as an [M C P](/ˌɛmsˌisˈi/) server. Started read-only, the tool that ingests lockfiles is not even offered.",
         "It also runs as an MCP server. Started read-only, the tool that ingests lockfiles is not even offered."),
        ("This is the call an agent makes before it touches a dependency, here from a plain inspector, on lodash.",
         "This is the call an agent makes before it touches a dependency, here from a plain inspector, on lodash."),
    ],
    "end": [
        (f"{B} is free and open source, and built on Relate. Clone it, run blast shared, and you are looking at what you saw first.",
         "Blast is free and open source, and built on Relate. Clone it, run blast shared, and you are looking at what you saw first."),
    ],
}
