"""Narration for the v11 demo video: the v10 footage re-cut into a plain story (the problem, what Blast does, which projects use
the package with the security hole, which upgrade fixes the most, checking a change before merging, how to run it, close).
NARR = {shot: [(spoken text with phoneme overrides for the TTS, caption)]}, in screen order. Read by tools/tts_kokoro.py and
tools/make_video_v11.py. One idea per caption, at most about three words a second on screen."""
VOICE, SPEED, TRIM = "af_heart", 0.96, True
PAUSES = (0.6, 0.5, 0.7)  # silence before a shot's first sentence, between sentences, after the last one
B = "[Blast](/blˈæst/)"; L = "[lodash](/lˈOdæʃ/)"
NARR = {
    "intro": [
        ("One package with a security hole can hide in many of your projects.",
         "One package with a security hole can hide in many of your projects."),
        (f"{B} reads all your projects at once and shows where it is.",
         "Blast reads all your projects at once and shows where it is."),
    ],
    "who": [
        ("Here we can see which projects use a package with a security hole.",
         "Here we can see which projects use a package with a security hole."),
        (f"This one is {L}, a widely used JavaScript library.",
         "This one is lodash, a widely used JavaScript library."),
        ("Three of our five projects use it.",
         "Three of our five projects use it."),
    ],
    "chain": [
        ("Some packages come in through other packages, not directly.",
         "Some packages come in through other packages, not directly."),
        (f"Click one, and {B} shows the chain that brings it in.",
         "Click one, and Blast shows the chain that brings it in."),
    ],
    "project": [
        ("Click a project, and its chains light up.",
         "Click a project, and its chains light up."),
    ],
    "fixtile": [
        ("Now let's see which upgrade fixes the most.",
         "Now let's see which upgrade fixes the most."),
        (f"For {L}, this box shows the version to upgrade to.",
         "For lodash, this box shows the version to upgrade to."),
        ("The safe version today is four eighteen one, not four eighteen zero.",
         "The safe version today is 4.18.1, not 4.18.0."),
    ],
    "fixterm": [
        ("For all projects at once, one command ranks the upgrades.",
         "For all projects at once, one command ranks the upgrades."),
        ("The first upgrade on the list could fix the most problems.",
         "The first upgrade on the list could fix the most problems."),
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
        ("So the command fails, and an automatic check can block the merge.",
         "So the command fails, and an automatic check can block the merge."),
    ],
    "run": [
        ("Now let's see how to run it.",
         "Now let's see how to run it."),
        (f"Download {B} and install it with these two commands.",
         "Download Blast and install it with these two commands."),
        ("This one opens the page we just used.",
         "This one opens the page we just used."),
        ("These two rank the upgrades and check a change.",
         "These two rank the upgrades and check a change."),
    ],
    "mcp": [
        (f"AI coding assistants can ask {B} too, before they change a package.",
         "AI coding assistants can ask Blast too, before they change a package."),
        (f"Here a test tool asks about {L}, the way an assistant would.",
         "Here a test tool asks about lodash, the way an assistant would."),
    ],
    "close": [
        (f"{B} is built on Relate, a database from Neo four J that keeps everything in one file.",
         "Blast is built on Relate, a database from Neo4j that keeps everything in one file."),
        ("It is free and open source.",
         "It is free and open source."),
    ],
}
