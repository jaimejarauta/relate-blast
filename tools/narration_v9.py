"""Narration for the v9 demo video: every scene is real Blast output (terminal, viewer, MCP inspector), no slides.
NARR = {scene: [(spoken text with phoneme overrides for the TTS, caption)]}. Read by tools/tts_kokoro.py and tools/make_video_v9.py."""
VOICE, SPEED, TRIM = "af_heart", 0.96, True
PAUSES = (1.0, 0.45, 0.8)  # silence before a scene's first sentence (the command is typed), between sentences, after the last one
B = "[Blast](/blˈæst/)"; L = "[lodash](/lˈOdæʃ/)"
NARR = {
    "shared": [
        (f"When one package is vulnerable, which of your projects does it reach? Here, three of these five pin the same {L}.",
         "When one package is vulnerable, which of your projects does it reach? Here, three of these five pin the same lodash."),
        (f"{B} reads their lockfiles into one Relate graph, where this {L} version is one node in the graph.",
         "Blast reads their lockfiles into one Relate graph, where this lodash version is one node in the graph."),
    ],
    "drill": [
        ("Say braces is compromised. The graph names every project that reaches it, with the shortest chain for each.",
         "Say braces is compromised. The graph names every project that reaches it, with the shortest chain for each."),
    ],
    "fix": [
        ("Then it suggests upgrades that could fix the most serious problems first.",
         "Then it suggests upgrades that could fix the most serious problems first."),
    ],
    "why": [
        ("And for any package, it says why it is there, even buried behind a dev server.",
         "And for any package, it says why it is there, even buried behind a dev server."),
    ],
    "diff": [
        ("Before you merge, compare the new lockfile with the old. This one removes some findings, but brings in more, mostly on axios.",
         "Before you merge, compare the new lockfile with the old. This one removes some findings, but brings in more, mostly on axios."),
        ("With the fail flag, that same command returns an error CI can use to block the merge.", "With the fail flag, that same command returns an error CI can use to block the merge."),
    ],
    "viz": [
        ("The same graph, as one offline page. Pick a package, and the projects it reaches sit around it.",
         "The same graph, as one offline page. Pick a package, and the projects it reaches sit around it."),
        ("Click a project, and its chain lights up, with the upgrade to try.",
         "Click a project, and its chain lights up, with the upgrade to try."),
    ],
    "mcp": [
        ("It also runs as an [MCP](/ˌɛmsˌipˈi/) server. Started read-only, the tool that ingests lockfiles is not even offered.",
         "It also runs as an MCP server. Started read-only, the tool that ingests lockfiles is not even offered."),
        (f"This is the call an agent makes before it touches a dependency, here from a plain inspector, on {L}.",
         "This is the call an agent makes before it touches a dependency, here from a plain inspector, on lodash."),
    ],
    "end": [
        ("Under it all is one plain Relate file. Query the stored graph with Cypher.",
         "Under it all is one plain Relate file. Query the stored graph with Cypher."),
        (f"{B} is free, open source, and built on Relate. Clone it, and follow the quick start in the readme.",
         "Blast is free, open source, and built on Relate. Clone it, and follow the quick start in the README."),
    ],
}
