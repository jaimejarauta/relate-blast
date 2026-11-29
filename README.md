# Blast: the dependency blast-radius graph

> Your lockfiles are a graph. Blast loads them into [Relate](https://relatedb.ai) (Neo4j's embedded graph database), joins them with public advisories, and answers the questions a flat scanner cannot: *through which chain am I exposed, what is the smallest set of upgrades that clears the most across all my projects, and does this change make things worse?* A CLI, an interactive HTML blast-radius view and an MCP server let you, and your coding agent, ask before touching a dependency.

![Blast radius view: vulnerable package in the centre, dependent chains fanning out to the project](docs/shots/02-upgrade-path.png)

## Judge quickstart (30 seconds, no keys; offline after `pip install`)

Needs Python 3.11+ only. The committed Relate store (`data/blast.rl`, 5 projects, 719 packages, 205 advisories) is already built.

```bash
git clone https://github.com/jaimejarauta/relate-blast && cd relate-blast
python3 -m venv .venv && . .venv/bin/activate && pip install -e .
blast fix --limit 4                    # 1. smallest set of upgrades that clears the most
blast shared                           # 2. one vulnerable package, several projects
blast why decode-uri-component         # 3. the 6-hop chain a scanner reports as one line
blast diff examples/webshop/package-lock.json examples/webshop-next/package-lock.json   # 4. what-if
blast viz -o blast.html && open blast.html     # 5. the interactive blast-radius graph (use xdg-open on Linux)
blast cypher                           # every Cypher query Blast runs in Relate
```

In the viewer: pick a vulnerable package in the chips (top), click a project to light up its chain and get the upgrade path. `docs/blast-demo.html` is a prebuilt copy, open it directly. Rebuild the store from the bundled lockfiles and advisory snapshot any time with `rm data/blast.rl && blast demo`.

## What Blast does that a scanner cannot

`npm audit`, `pip-audit` and Dependabot are good at detection: they tell you a version is vulnerable, per project or per repo. Blast does not try to out-detect them (it uses the same public OSV/GHSA data). It keeps the whole dependency graph of **all** your projects in one Relate store, so the follow-up questions become graph queries.

| Question | Typical scanner | Blast (Relate graph query) |
|---|---|---|
| Why am I exposed? | one line: package, version | the full chain per project, e.g. `legacy-build -> webpack-dev-server -> http-proxy-middleware -> micromatch -> snapdragon -> source-map-resolve -> decode-uri-component` (`blast why`) |
| What is the smallest upgrade set? | one fix or one PR per advisory | a greedy set cover where a package only counts if it is on **every** path: bumping `webpack-dev-server` to 5.2.6 clears 46 exposures at once (`blast fix`) |
| Is it shared across projects? | each project reported alone | `lodash@4.17.15` is one node reached by `legacy-build` and `webshop`: one upgrade, two projects (`blast shared`) |
| Will this change make things worse? | nothing until after you merge | load a hypothetical lockfile and diff: the webshop batch upgrade resolves 15 advisories and introduces 28 (`blast diff`, `--fail-on-new` for CI) |
| Can my coding agent ask first? | no | 8-tool MCP server, read-only Cypher enforced by Relate (`check_blast_radius`, `fix_plan`, `shared_exposure`, ...) |
| Can I ask something new? | no | `blast query "MATCH ..."` on a plain `.rl` file |

### The Cypher Blast runs (`blast cypher` prints all of them)

Exposure, fix plan and viewer: walk **backwards** from each advisory so the traversal starts selective, never from the whole DAG. Edges carry their project, so npm's per-project `node_modules` trees do not leak into each other.

```cypher
MATCH path = (a:Advisory)-[x:AFFECTS]->(v:Package)<-[:DEPENDS_ON*0..64]-(d:Package)<-[dr:DIRECT]-(pr:Project)
WHERE ($project IS NULL OR pr.name = $project)
  AND all(r IN relationships(path) WHERE type(r) <> 'DEPENDS_ON' OR r.project = pr.name)
RETURN pr.name AS project, a.id AS advisory, a.severity AS severity, a.summary AS summary,
       x.fixed AS fixed, v.id AS package, dr.dev AS dev,
       [n IN nodes(path) | coalesce(n.id, n.name)] AS rev_chain
```

Cross-project shared exposure (`blast shared`, MCP `shared_exposure`):

```cypher
MATCH path = (a:Advisory)-[x:AFFECTS]->(v:Package)<-[:DEPENDS_ON*0..64]-(d:Package)<-[:DIRECT]-(pr:Project)
WHERE all(r IN relationships(path) WHERE type(r) <> 'DEPENDS_ON' OR r.project = pr.name)
RETURN v.id AS package, collect(DISTINCT pr.name) AS projects, collect(DISTINCT a.id) AS advisories
```

Path explanation (`blast why`) is the same walk from a package instead of an advisory; `blast check` adds `OPTIONAL MATCH (a:Advisory)-[x:AFFECTS]->(v)` with `collect(...)` and a `count(DISTINCT u)` over `[:DEPENDS_ON*1..64]`. The what-if `blast diff OLD NEW` parses two lockfiles into a throw-away `:memory:` Relate graph and runs the exposure query on it, so the answer is the same graph reasoning, applied to a change that has not happened yet. The minimal upgrade set is a greedy set cover run over the rows of the exposure query (a node covers an exposure only if it lies on every returned path).

Built for the Relate by Neo4j Hackathon. No LLM, no API key, no server. Real lockfiles (npm, uv, Cargo) and real OSV advisories are bundled so everything works offline.

## Use case

Intended user: a developer (or a coding agent acting for one) who owns several projects across ecosystems. A scanner tells you "lodash 4.17.15 is vulnerable". It does not tell you that the same node is reached by two of your projects, that `decode-uri-component` hides six hops below `webpack-dev-server`, that the batch upgrade you were about to merge (axios 0.21 to 1.6, express, jsonwebtoken, lodash) introduces nearly twice as many new advisories as it resolves, or which four bumps clear 70 percent of everything. Those are graph questions: shared nodes, diamonds, variable-length paths.

What connects to what:

```
(Project)-[:DIRECT {dev}]->(Package)-[:DEPENDS_ON {project}]->(Package)<-[:AFFECTS {fixed}]-(Advisory)
```

## How it uses Relate

- **Mode: single file** (`data/blast.rl`, committed, 0.7 MB). Why: one store per workspace that you can copy, commit, diff in CI and hand to an agent; no server to run. Relate holds an exclusive lock while a store is open, so Blast opens it per call (about 4 ms) and retries briefly, which lets several agents and CLIs share the file safely (tested with 4 concurrent processes).
- **What the graph models:** 5 projects, 719 package versions, 2019 project-scoped dependency edges, 205 advisories, 192 advisory-to-package matches in the demo store.
- **Cypher 25 features used:** variable-length paths `[:DEPENDS_ON*0..64]` walked backwards from a selective advisory node, `nodes(path)`, parameterised `UNWIND ... MERGE` batch loads, range indexes, list comprehensions, `OPTIONAL MATCH` with `collect`.
- **Python binding** (`pip install relate-db`), `read_only=True` opens for the MCP query tool (Relate itself rejects writes), single `.rl` store.
- Inspect the store yourself: the exact exposure query is printed in the viewer, `blast query "MATCH ..."` runs raw Cypher, or open `data/blast.rl` with the `relate` CLI.

## More commands

```bash
blast stats                       # what is in data/blast.rl
blast exposure --min-severity HIGH --limit 12
blast why lodash                  # why is it in my projects?
blast check qs                    # before you change a dependency
```

Rebuild the store from scratch, fully offline (lockfiles in `examples/`, advisories in `data/osv-snapshot.json`):

```bash
rm data/blast.rl && blast demo
```

Point it at your own projects (reads `package-lock.json`, `uv.lock`, `poetry.lock`, `Cargo.lock`, pinned `requirements.txt`; directories are scanned recursively):

```bash
blast --db my.rl scan ~/code/app1 ~/code/app2
blast --db my.rl advisories sync          # free osv.dev API, only network call in the project
blast --db my.rl exposure
```

### Sample output

```
$ blast fix --limit 4
202 exposures over 344 dependency paths. Greedy plan:
 1. pillow@9.5.0 -> >= 13.0.0  [vulnerable package]  clears 55 [55 own, 0 downstream] (CRITICAL) in ml-api  | cumulative 55/202
 2. webpack-dev-server@3.11.0 -> >= 5.2.6  [vulnerable package]  clears 46 [6 own, 40 downstream] (CRITICAL) in legacy-build  | cumulative 101/202
 3. axios@1.6.0 -> >= 1.20.0  [vulnerable package]  clears 27 [27 own, 0 downstream] (HIGH) in webshop-next  | cumulative 128/202
 4. requests@2.25.1 -> >= 2.33.0  [vulnerable package]  clears 13 [4 own, 9 downstream] (HIGH) in ml-api  | cumulative 141/202

$ blast why decode-uri-component
legacy-build: legacy-build -> webpack-dev-server@3.11.0 -> http-proxy-middleware@0.19.1 -> micromatch@3.1.10 -> snapdragon@0.8.2 -> source-map-resolve@0.5.3 -> decode-uri-component@0.2.2

$ blast shared
lodash@4.17.15                 5 advisories  shared by legacy-build, webshop

$ blast diff examples/webshop/package-lock.json examples/webshop-next/package-lock.json
  introduced: 28   resolved: 15   unchanged: 13        # batch upgrade (axios 0.21 -> 1.6 dominates) trades old advisories for newer ones
```

(Advisory data is a live OSV snapshot taken 2026-11-29; counts in your run match the committed snapshot. A newer `blast advisories sync` will show more.)

## Commands

| Command | Question it answers |
|---|---|
| `blast scan PATH...` | ingest lockfiles into the graph (replaces a project, prunes unreachable packages) |
| `blast advisories load/sync` | load the bundled snapshot or refresh from osv.dev |
| `blast exposure` | which advisories reach which project, via which dependency chain |
| `blast fix` | greedy set cover: fewest upgrades that clear the most exposure. A package only counts if it sits on **every** path to the vulnerable version |
| `blast shared` | vulnerable package versions reached by several projects at once |
| `blast cypher` | print every Cypher query Blast runs in Relate |
| `blast why PKG[@VER]` | shortest chain from each project to a package |
| `blast check PKG[@VER]` | pre-change blast radius: advisories, who depends on it, version to move to |
| `blast diff OLD NEW` | exposure introduced / resolved between two lockfiles (`--fail-on-new` for CI) |
| `blast viz` | self-contained HTML blast-radius graph (vulnerable node in the centre, chains fanning out, severity colours, click for the upgrade path) plus an all-chains view and the fix plan |
| `blast query CYPHER` | raw Cypher |

## MCP server for coding agents

```bash
claude mcp add blast -- /ABS/PATH/relate-blast/.venv/bin/blast --db /ABS/PATH/relate-blast/data/blast.rl mcp
```

Codex / Gemini CLI / any MCP client: command `/ABS/PATH/.venv/bin/blast`, args `["--db", "/ABS/PATH/data/blast.rl", "mcp"]` (stdio). Tools (8): `list_projects`, `exposure_report`, `fix_plan`, `shared_exposure`, `check_blast_radius`, `why_package`, `scan_lockfile`, `run_cypher` (read-only, enforced by Relate's read-only open). Answers are JSON with row caps and hints, so agents do not drown in output. Try: "Before you bump lodash, check its blast radius." The agent calls `check_blast_radius` and gets (trimmed):

```json
{"query": "lodash@4.17.15", "found": true, "results": [{
  "package": "npm:lodash@4.17.15", "verdict": "EXPOSED", "fix_to": "4.18.0",
  "transitive_dependents": 4, "projects_affected": ["legacy-build", "webshop"],
  "advisories": [{"id": "GHSA-r5fr-rjxr-66jc", "severity": "HIGH", "fixed": "4.18.0", "summary": "lodash vulnerable to Code Injection via `_.template` ..."}, "..."]}]}
```

So the agent knows, before it edits `package-lock.json`, that the bump touches two projects and which version clears everything.

## Where the data lives

- `data/blast.rl`: the persistent Relate store (committed). 
- `data/osv-snapshot.json`: advisory feed used to build it (OSV.dev records for the packages in `examples/`; GHSA data is CC-BY-4.0, RUSTSEC CC0, PYSEC under OSV terms).
- `examples/`: real lockfiles generated with `npm`, `uv`, `cargo` from deliberately old dependency pins (webshop, webshop-next, legacy-build, ml-api, cli-tool).
- `docs/shots/`: viewer screenshots; `docs/blast-demo.html`: prebuilt viewer.

## Tests

```bash
pip install -e '.[dev]' && pytest -q      # 26 tests: parsers on real lockfiles, version ranges, path/diamond logic, fix plan, diff, shared exposure, viewer data and offline check, MCP read-only guard, 4 concurrent processes on one store
```

## Limits (honest list)

- Version comparison is a compact comparator, not a full semver/PEP 440 implementation (pre-release edge cases may differ). Peer dependencies and npm workspaces are ignored; `package-lock.json` v1 is unsupported.
- Poetry edges link to every locked version of a dependency name (constraints are not evaluated); Cargo identity ignores the registry/git source. Chains deeper than 64 edges are not followed. Writes are not wrapped in one explicit transaction (one write session per command).
- Advisories are matched by package version only, not by reachability of the vulnerable function, so "exposed" means "a vulnerable version is in the dependency graph".
- The fix plan is a heuristic (steps report `own` exposures, fixed by a known OSV version, and `downstream` ones, which depend on the new release actually dropping the vulnerable child): bumping a transitive parent clears the exposure only if its new release stops pulling the vulnerable version; the report says which role each step has.
- Relate is a single-process engine; Blast shares the file by open-per-call locking, which suits agent tool calls but not high-write workloads.

## AI and third-party disclosure

Written with Claude Code (Claude) during the contest period; idea selection reviewed with Gemini. Third-party: `relate-db` (Relate, Apache-2.0), `mcp` Python SDK (MIT), OSV.dev advisory data. The project was started on 2026-11-29; no earlier code is reused. Relate name is used only to identify the product.

MIT licensed, see `LICENSE`.
