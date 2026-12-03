"""Narration for the v3 demo video: scene -> beats of (spoken text, on-screen caption).
One beat is one short sentence, one caption and one animation cue. Numbers are spelled the way they are
said; the captions carry the digits. Every number is re-checked against live `blast` output in make_video_v3.py.
Kokoro reads "lodash" as "LAH-dash", so the spoken text pins it with a phoneme override, and says "lock file" in two words."""
VOICE, SPEED = "af_heart", 1.0
NARR = {
    "hook": [
        ("Monday morning. A new advisory hits [lodash](/lˈOdæʃ/).", "Monday morning. A new advisory hits lodash."),
        ("You own five repos. Which ones are exposed?", "You own 5 repos. Which ones are exposed?"),
        ("And which one upgrade fixes the most?", "And which one upgrade fixes the most?"),
        ("Blast answers in one command.", "Blast answers in one command."),
    ],
    "graph": [
        ("A scanner gives you one list per repo.", "A scanner gives you one list per repo."),
        ("Blast loads every lock file into one graph.", "Blast loads every lockfile into one graph."),
        ("Now [lodash](/lˈOdæʃ/) is a single node, with three repos behind it.", "Now lodash is a single node, with 3 repos behind it."),
        ("It runs on Relate, Neo4j's embedded graph database. One file, no server.",
         "It runs on Relate, Neo4j's embedded graph database. One file, no server."),
    ],
    "fix": [
        ("First: fix the most with the fewest upgrades.", "First: fix the most with the fewest upgrades."),
        ("Express could clear twenty-six exposures, and [lodash](/lˈOdæʃ/) fifteen.", "Express could clear 26 exposures, and lodash 15."),
        ("Four upgrades could cover one hundred and forty-two of two hundred and eight.", "Four upgrades could cover 142 of 208."),
    ],
    "why": [
        ("Second: why am I exposed?", "Second: why am I exposed?"),
        ("A scanner names one package. Blast shows the whole chain.", "A scanner names one package. Blast shows the whole chain."),
        ("Five levels below webpack dev server. One Cypher path query.", "Five levels below webpack-dev-server. One Cypher path query."),
    ],
    "diff": [
        ("Third: check an upgrade before you merge.", "Third: check an upgrade before you merge."),
        ("This one resolves fifteen advisories, but introduces twenty-eight.", "This one resolves 15 advisories, but introduces 28."),
        ("Almost all come from axios one point six. The same check can fail your C I.",
         "Almost all come from axios 1.6. The same check can fail your CI."),
    ],
    "mcp": [
        ("Blast is also an M C P server for coding agents.", "Blast is also an MCP server for coding agents."),
        ("Before editing a lock file, the agent asks for the blast radius.", "Before editing a lockfile, the agent asks for the blast radius."),
        ("The graph answers: exposed in three repos, fixed in four point eighteen.", "The graph answers: exposed in 3 repos, fixed in 4.18."),
    ],
    "viz": [
        ("And this is the real viewer.", "And this is the real viewer."),
        ("Pick [lodash](/lˈOdæʃ/). Click a repo to see its chain, and the upgrade.", "Pick lodash. Click a repo to see its chain, and the upgrade."),
    ],
    "end": [
        ("Blast. See the blast radius before you upgrade.", "Blast. See the blast radius before you upgrade."),
        ("Clone it, and run blast shared.", "Clone it, and run blast shared."),
    ],
}
