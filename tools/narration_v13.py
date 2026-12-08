"""Narration for the v13 demo video (v12 plus the All chains tab): an animated opening, the viewer recorded live, the terminal shots with callouts,
a plain MCP explanation, and title and end cards.
NARR = {shot: [(spoken text with phoneme overrides for the TTS, caption)]}, in screen order. Read by tools/tts_kokoro.py and
tools/make_video_v13.py. One idea per caption, at most about three words a second on screen."""
VOICE, SPEED, TRIM = "af_heart", 0.96, True
PAUSES = (0.5, 0.3, 0.4)  # silence before a shot's first sentence, between sentences, after the last one
B = "[Blast](/blˈæst/)"; L = "[lodash](/lˈOdæʃ/)"; M = "[MCP](/ˌɛmsˌipˈi/)"
NARR = {
    "intro": [
        ("One package with a known security problem can hide in many projects.",
         "One package with a known security problem can hide in many projects."),
        ("Known security problems come from O S V dot dev, a free, open database run by Google.",
         "Known security problems come from OSV.dev, a free, open database run by Google."),
        (f"{B} reads all your projects at once and shows where it is.",
         "Blast reads all your projects at once and shows where it is."),
    ],
    "who": [
        ("Here we can see which projects use a package with a known security problem.",
         "Here we can see which projects use a package with a known security problem."),
        (f"This one is {L}, a widely used JavaScript library.",
         "This one is lodash, a widely used JavaScript library."),
        ("Three of our five projects use it.",
         "Three of our five projects use it."),
    ],
    "other": [
        ("Pick another package, and the picture changes: pillow reaches one project.",
         "Pick another package, and the picture changes: pillow reaches one project."),
    ],
    "chain": [
        ("Some packages come in through other packages.",
         "Some packages come in through other packages."),
        (f"{B} shows the chain that brings it in, step by step.",
         "Blast shows the chain that brings it in, step by step."),
    ],
    "allchains": [
        ("This tab shows every project's chains to a risky package, all at once.",
         "This tab shows every project's chains to a risky package, all at once."),
    ],
    "fixtile": [
        ("Now let's see which upgrade fixes the most.",
         "Now let's see which upgrade fixes the most."),
        (f"For {L}, this box shows the version to upgrade to.",
         "For lodash, this box shows the version to upgrade to."),
    ],
    "fixterm": [
        ("One command ranks the upgrades for all projects.",
         "One command ranks the upgrades for all projects."),
        ("Some upgrades help several projects at once.",
         "Some upgrades help several projects at once."),
    ],
    "diff": [
        ("Now let's check a code change before merging.",
         "Now let's check a code change before merging."),
        ("It fixes some problems, but it adds more new ones.",
         "It fixes some problems, but it adds more new ones."),
        ("Most of the new ones come from a single package.",
         "Most of the new ones come from a single package."),
        ("So the command fails, and the merge can be blocked.",
         "So the command fails, and the merge can be blocked."),
    ],
    "run": [
        ("Now let's see how to run it.",
         "Now let's see how to run it."),
        (f"Download {B} and install it with these two commands.",
         "Download Blast and install it with these two commands."),
        ("Then open the page, rank the upgrades, or check a change.",
         "Then open the page, rank the upgrades, or check a change."),
    ],
    "mcpA": [
        (f"We also built an {M} server.",
         "We also built an MCP server."),
        (f"{M} is an open standard that AI assistants, like Claude Code or Cursor, use to call tools.",
         "MCP is an open standard that AI assistants, like Claude Code or Cursor, use to call tools."),
    ],
    "mcpB": [
        (f"So an assistant can ask {B} before it changes a package.",
         "So an assistant can ask Blast before it changes a package."),
    ],
    "mcpC": [
        (f"Here a test tool asks about {L}, the way an assistant would.",
         "Here a test tool asks about lodash, the way an assistant would."),
    ],
    "close": [
        (f"{B} tells you which of your projects use a package with a known security problem.",
         "Blast tells you which of your projects use a package with a known security problem."),
        ("It is built on Relate, Neo four J's database in a single file.",
         "It is built on Relate, Neo4j's database in a single file."),
    ],
}
