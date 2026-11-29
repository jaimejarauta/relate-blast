# Demo video script (target 1:40, hard limit 2:00)

Record a terminal (large font, dark theme) plus one browser tab. Screen share is allowed; narrate yourself (own voice, no music needed; if you add music it must be licensed). Upload to YouTube/Vimeo as public or unlisted, no login required. Rehearse once, speak about 140 words per minute (script below is about 250 words).

| Time | On screen | Say |
|---|---|---|
| 0:00-0:10 | Title card: "Blast, built on Relate". Repo README top. | "Your lockfiles are a graph. Blast loads them into Relate, Neo4j's embedded graph database, and answers questions a flat scanner can't." |
| 0:10-0:25 | `blast stats` then `ls -la data/blast.rl` | "Five real projects, three ecosystems, 719 packages, 205 advisories. All of it is this one 700 kilobyte Relate file. No server." |
| 0:25-0:45 | `blast exposure --min-severity HIGH --limit 8` | "Here is what's exposed and through which chain. This decode-uri-component advisory is six hops below webpack-dev-server. That's a path query in Cypher, walked backwards from the advisory." |
| 0:45-1:05 | `blast fix --limit 4` | "Which upgrades matter? A greedy set cover over the graph: a package only counts if it sits on every path. Four bumps clear seventy percent of everything across all projects. Bumping webpack-dev-server alone clears forty-six." |
| 1:05-1:20 | `blast diff ...webshop... ...webshop-next...` | "And before you merge: this batch upgrade resolves fifteen advisories but introduces twenty-eight. Axios 1.6 is the culprit. The same command can gate CI." |
| 1:20-1:35 | Claude Code: ask "Before you bump qs, check its blast radius." The `check_blast_radius` tool call and answer. | "It also ships as an MCP server, so your coding agent checks the blast radius before it edits a lockfile. Read-only Cypher is enforced by Relate." |
| 1:35-1:45 | `blast viz`, open HTML: vulnerable package in the centre, chains fanning out. Click `legacy-build` to light up the chain and show the upgrade path. Optionally `blast shared` before it. | "And the blast radius itself: the vulnerable package in the centre, severity by colour, click a project to see the chain and the upgrade that clears it. Offline, no keys." |
| 1:45-1:50 | README quickstart on screen. | "Clone, pip install, blast exposure. Thanks!" |

Pre-flight: `rm data/blast.rl && blast demo` must reproduce the numbers above (check them against the live output before recording and fix the narration if a count differs).
