"""Narration for the v10 demo video: the redesigned viewer first (blast radius, chain boxes, incident drill), then the CI gate, MCP and the store; every scene is real Blast output, no slides.
NARR = {scene: [(spoken text with phoneme overrides for the TTS, caption)]}. Read by tools/tts_kokoro.py and tools/make_video_v10.py."""
VOICE, SPEED, TRIM = "af_heart", 0.96, True
PAUSES = (1.0, 0.45, 0.8)  # silence before a scene's first sentence (the command is typed), between sentences, after the last one
B = "[Blast](/blˈæst/)"; L = "[lodash](/lˈOdæʃ/)"
NARR = {
    "viz": [
        (f"When one package is vulnerable, which of your projects does it reach? {B} reads all your lockfiles into one Relate graph, and answers on one page.",
         "When one package is vulnerable, which of your projects does it reach? Blast reads all your lockfiles into one Relate graph, and answers on one page."),
        (f"Here, {L} reaches three of these five projects, and the fix sits right beside it: the upgrade to make.",
         "Here, lodash reaches three of these five projects, and the fix sits right beside it: the upgrade to make."),
        ("Click braces, and the chain that pulls it in appears, box by box, from the project down to the flawed package.",
         "Click braces, and the chain that pulls it in appears, box by box, from the project down to the flawed package."),
        ("Click the project, and its chains light up in the graph.",
         "Click the project, and its chains light up in the graph."),
        ("Even with no known flaw: if braces were compromised tomorrow, the incident drill names every project it would reach, with the shortest chain to each.",
         "Even with no known flaw: if braces were compromised tomorrow, the incident drill names every project it would reach, with the shortest chain to each."),
    ],
    "diff": [
        ('Before you merge, compare the new lockfile with the old. This one removes some findings, but brings in more, mostly on axios.',
         'Before you merge, compare the new lockfile with the old. This one removes some findings, but brings in more, mostly on axios.'),
        ('With the fail flag, that same command returns an error CI can use to block the merge.',
         'With the fail flag, that same command returns an error CI can use to block the merge.'),
    ],
    "mcp": [
        ('It also runs as an [MCP](/ˌɛmsˌipˈi/) server. Started read-only, the tool that ingests lockfiles is not even offered.',
         'It also runs as an MCP server. Started read-only, the tool that ingests lockfiles is not even offered.'),
        (f'This is the call an agent makes before it touches a dependency, here from a plain inspector, on {L}.',
         'This is the call an agent makes before it touches a dependency, here from a plain inspector, on lodash.'),
    ],
    "end": [
        ('Under it all is one plain Relate file. Query the stored graph with Cypher.',
         'Under it all is one plain Relate file. Query the stored graph with Cypher.'),
        (f'{B} is free, open source, and built on Relate. Clone it, and follow the quick start in the readme.',
         'Blast is free, open source, and built on Relate. Clone it, and follow the quick start in the README.'),
    ],
}
