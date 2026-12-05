"""Narration for the v9 demo video: every scene is real Blast output (terminal, viewer, MCP inspector), no slides.
NARR = {scene: [(spoken text with phoneme overrides for the TTS, caption)]}. Read by tools/tts_kokoro.py and tools/make_video_v9.py."""
VOICE, SPEED, TRIM = "af_heart", 0.96, True
PAUSES = (1.0, 0.45, 0.8)  # silence before a scene's first sentence (the command is typed), between sentences, after the last one
B = "[Blast](/blˈæst/)"; L = "[lodash](/lˈOdæʃ/)"
NARR = {
    "shared": [
        (f"When one package turns out to be vulnerable, which of your projects does it reach? Here, three of these five pin the very same {L}.",
         "When one package turns out to be vulnerable, which of your projects does it reach? Here, three of these five pin the very same lodash."),
        (f"{B} reads their lockfiles into one Relate graph, so a package version that several projects share is a single node.",
         "Blast reads their lockfiles into one Relate graph, so a package version that several projects share is a single node."),
    ],
    "drill": [
        ("Say braces is compromised tomorrow. The graph names every project that reaches it, with the shortest chain for each.",
         "Say braces is compromised tomorrow. The graph names every project that reaches it, with the shortest chain for each."),
    ],
    "fix": [
        ("For the way out, it suggests which upgrades to try first, ranked by severity-weighted exposure.",
         "For the way out, it suggests which upgrades to try first, ranked by severity-weighted exposure."),
    ],
    "why": [
        ("And for any single package, it says why it is there, even when it is buried deep behind a dev server.",
         "And for any single package, it says why it is there, even when it is buried deep behind a dev server."),
    ],
    "diff": [
        ("Before you merge, compare the new lockfile with the old one. This candidate removes some findings, but brings in more, most of them through axios.",
         "Before you merge, compare the new lockfile with the old one. This candidate removes some findings, but brings in more, most of them through axios."),
        ("With the fail flag, that same command stops a CI run.", "With the fail flag, that same command stops a CI run."),
    ],
    "viz": [
        ("The same graph, as one offline page. Pick a package and it sits in the middle, with the projects it reaches around the edge.",
         "The same graph, as one offline page. Pick a package and it sits in the middle, with the projects it reaches around the edge."),
        ("Click a project, and its chain lights up, with the upgrade to try on the right.",
         "Click a project, and its chain lights up, with the upgrade to try on the right."),
    ],
    "mcp": [
        ("It also runs as an [MCP](/ˌɛmsˌipˈi/) server. Started read-only, the tool that ingests lockfiles is not even offered.",
         "It also runs as an MCP server. Started read-only, the tool that ingests lockfiles is not even offered."),
        ("This is the call an agent makes before it touches a dependency, here from a plain inspector, on lodash.",
         "This is the call an agent makes before it touches a dependency, here from a plain inspector, on lodash."),
    ],
    "end": [
        ("Under all of it is one plain Relate file, and any question you have is a Cypher query away.",
         "Under all of it is one plain Relate file, and any question you have is a Cypher query away."),
        (f"{B} is free and open source, and built on Relate. Clone it, and follow the quick start in the readme to run it on your own lockfiles.",
         "Blast is free and open source, and built on Relate. Clone it, and follow the quick start in the README to run it on your own lockfiles."),
    ],
}
