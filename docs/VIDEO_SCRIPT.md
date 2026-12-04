# Demo video script (target 1:40, hard limit 2:00)

Record a terminal (large font, dark theme) plus one browser tab. Screen share is allowed; narrate yourself (own voice, no music needed; if you add music it must be licensed). Upload to YouTube/Vimeo as public or unlisted, no login required. Rehearse once, speak about 140 words per minute (script below is about 280 words, trim if it runs over 2:00).

| Time | On screen | Say |
|---|---|---|
| 0:00-0:12 | `blast shared` (webshop and admin-portal rows). Title card "Blast, built on Relate" over it. | "One decision, several repos. webshop and admin-portal are separate projects, but they pin the same express and lodash. A per-repo scanner reports each once per repo. Blast loads every lockfile into Relate, Neo4j's embedded graph database, so it is one node with both projects behind it." |
| 0:12-0:30 | `blast fix --limit 4`, point at steps 3 and 4 | "Here is a greedy upgrade plan. Express and lodash each sit in several projects: two candidate bumps could address forty-one exposures across three repos, if the new express drops its old children." |
| 0:30-0:45 | `blast stats` then `ls -la data/blast.rl` | "Five projects, three ecosystems, 765 package versions, 226 advisory records, all in this one 750 kilobyte Relate file. No server." |
| 0:45-1:05 | `blast why decode-uri-component` | "And why am I exposed? This advisory is five hops below webpack-dev-server in legacy-build. That is a variable-length path query in Cypher, walked backwards from the advisory." |
| 1:05-1:20 | `blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json` | "Before you merge: this batch upgrade resolves fifteen advisories but introduces twenty-eight more, per the loaded advisory feed. Axios 1.6 accounts for almost all of them. The same command can gate CI." |
| 1:20-1:35 | Claude Code: ask "Before you bump qs, check its blast radius." The `check_blast_radius` tool call and answer. | "It also ships as an MCP server, so your coding agent checks the blast radius before it edits a lockfile. Read-only Cypher is enforced by Relate." |
| 1:35-1:48 | `blast viz`, open HTML: vulnerable package in the centre, chains fanning out. Pick the `lodash@4.17.15` chip, then click `admin-portal` to light up its chain and show the candidate upgrade. | "And the blast radius itself: the vulnerable package in the centre, severity by colour, click a project to see the chain and a candidate upgrade. Offline, no keys." |
| 1:48-1:55 | README quickstart on screen. | "Clone, pip install, blast shared. Thanks!" |

Pre-flight: `blast --db demo-rebuild.rl demo` must reproduce the numbers above (208 exposures, steps 3 and 4 of `blast fix --limit 4` = express 26 and lodash 15, diff 36 introduced / 23 removed (affected-version findings), 765 packages, 226 advisories) (check them against the live output before recording and fix the narration if a count differs).
