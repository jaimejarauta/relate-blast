"""Spoken text for the v2 demo video (numbers match live `blast` output; checked in make_video_v2.py)."""
NARR = {
    "hook": "Your scanner says two hundred eight vulnerabilities. Which one upgrade fixes the most, across every repo?",
    "shared": "Webshop and admin-portal pin the same express and lodash. Blast loads every lockfile into Relate, Neo4j's embedded graph database, so each package is one node with both projects behind it.",
    "fix": "Here is a greedy upgrade plan. Express covers twenty-six exposures, lodash fifteen. Two bumps could address forty-one across three repos, if the new express drops its old children.",
    "arch": "Lockfiles and advisories become one Relate graph. Query it from the command line, MCP, or a viewer.",
    "stats": "Five projects, three ecosystems, seven hundred sixty-five package versions, two hundred twenty-six advisories, in one seven hundred fifty kilobyte Relate file. No server.",
    "why": "Why am I exposed? This advisory is five hops below webpack-dev-server in legacy-build: a variable-length Cypher path query, walked backwards.",
    "diff": "Before you merge: this batch upgrade resolves fifteen advisories but introduces twenty-eight more, per the loaded feed. Axios one point six accounts for most of them. The same command can gate CI.",
    "mcp": "It also ships as an MCP server, so your coding agent checks the blast radius before editing a lockfile. Read-only Cypher is enforced by Relate.",
    "viz": "And the blast radius itself, severity by colour. Pick lodash, then click admin-portal to see its chain and a candidate upgrade. Offline, no keys.",
    "end": "Clone it, run pip install, then blast shared. Thanks!",
}
