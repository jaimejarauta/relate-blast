# Blast

Blast loads the lockfiles of all your projects into one [Relate](https://relatedb.ai) graph (Neo4j's embedded graph database), joins them with public OSV advisories, and answers three questions per vulnerable package: through which chain are we exposed, which few upgrades cover the most exposure across projects, and does a proposed lockfile change make things worse. It ships as a CLI, a self-contained HTML viewer and an MCP server (read-only Cypher plus a scan tool) so a coding agent can ask before it edits a lockfile.

Demo video (88 s): https://youtu.be/efcIhFDaz5E

![Blast radius view: vulnerable package in the centre, dependent chains fanning out to the project](docs/shots/02-upgrade-path.png)

## Quickstart (no keys, offline after the install)

Needs Python 3.11+ only. Tested with Python 3.12, `relate-db` 1.5.0 and `mcp` 1.30.0 (`pyproject.toml` requires `relate-db>=1.5.0,<2` and `mcp>=1.30,<2`; `uv.lock` pins the tested set, `uv sync --frozen` recreates it). The committed Relate store (`data/blast.rl`: 5 projects, 765 package versions, 226 advisory records of which 177 match a package version in the graph) is already built.

```bash
git clone https://github.com/jaimejarauta/relate-blast && cd relate-blast   # run everything below from this directory
uv sync --frozen && . .venv/bin/activate    # the locked, tested install; activation line is for macOS/Linux
# without uv: python3 -m venv .venv && . .venv/bin/activate && pip install -e .
blast shared                           # 1. 12 vulnerable package versions are shared across the demo workspace; express and lodash are the named examples
blast fix --limit 4                    # 2. greedy upgrade plan; steps 3 and 4 (express, lodash) each cover several projects at once
blast why decode-uri-component         # 3. the five-hop chain a scanner reports as one line
blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json   # 4. what-if
blast viz -o blast.html && open blast.html     # 5. the interactive blast-radius graph (use xdg-open on Linux)
blast cypher                           # the built-in analysis queries
blast query "MATCH path = (v:Package {id: 'npm:lodash@4.17.15'})<-[:DEPENDS_ON*0..64]-(d:Package)<-[:DIRECT]-(pr:Project) WHERE all(r IN relationships(path) WHERE type(r) <> 'DEPENDS_ON' OR r.project = pr.name) RETURN DISTINCT pr.name AS project ORDER BY project"   # 6. the one lodash node and the three projects that reach it
```

In the viewer: pick a vulnerable package in the chips (top), click a project to light up its chain and get the upgrade path. `docs/blast-demo.html` is a prebuilt copy, open it directly. Rebuild the store from the bundled lockfiles and advisory snapshot into a fresh file any time with `blast --db demo-rebuild.rl demo` (it reproduces the graph and the results; the file differs byte for byte because it embeds scan timestamps).

## How it differs from a scanner

`npm audit`, `pip-audit` and Dependabot detect vulnerable versions per project. Blast does not try to detect better: it reads public advisory data (OSV/GHSA) that overlaps with what those tools use. What it adds is one store holding the dependency graph of every project, so cross-project questions become graph queries. Scanners already show some of this (`npm audit` prints dependency paths and suggests fixes per project).

| Question | Typical scanner | Blast (Relate graph query) |
|---|---|---|
| Why am I exposed? | a per-project report | the shortest chain per project and package version, e.g. `legacy-build -> webpack-dev-server -> http-proxy-middleware -> micromatch -> snapdragon -> source-map-resolve -> decode-uri-component` (`blast why`) |
| Which upgrades matter most? | a fix or PR per project and advisory | a greedy plan (a heuristic, not a proven minimum) where a package only counts if it is on **every returned path**: bumping `webpack-dev-server` to 5.2.6 would potentially cover 46 exposures at once, 6 directly and 40 further down the chain, if the new release drops the old children (`blast fix`) |
| Is it shared across projects? | each project reported on its own | `lodash@4.17.15` is one node reached by `legacy-build`, `webshop` and `admin-portal`; `express@4.17.1` by `webshop` and `admin-portal`. One upgrade decision, several repos (`blast shared`) |
| Will this change make things worse? | audit the new lockfile once you have it | load a candidate lockfile and diff it against the current one: the webshop batch upgrade (several packages at once, including axios, express and lodash at versions other than the plan's) removes 23 affected-version findings (8 of those advisory and package pairs remain at other versions) and introduces 36 more in the loaded feed (counted per advisory, package and version; 27 of the 36 are axios), which includes the candidate's versions (`blast diff`, `--fail-on-new` for CI) |
| Can my coding agent ask first? | per-repo output | 8-tool MCP server, read-only Cypher enforced by Relate (`check_blast_radius`, `fix_plan`, `shared_exposure`, ...) |
| Can I ask something new? | JSON you post-process yourself | `blast query "MATCH ..."` on a plain `.rl` file |

### The main Cypher Blast runs (`blast cypher` prints the five traversal and lookup queries)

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
RETURN v.ecosystem + ':' + v.name + '@' + v.version AS package, collect(DISTINCT pr.name) AS projects, collect(DISTINCT a.id) AS advisories
```

Path explanation (`blast why`) is the same walk from a package instead of an advisory; `blast check` adds `OPTIONAL MATCH (a:Advisory)-[x:AFFECTS]->(v)` with `collect(...)` and a `count(DISTINCT u)` over `[:DEPENDS_ON*1..64]`. The what-if `blast diff OLD NEW` parses two lockfiles into a throw-away `:memory:` Relate graph and runs the exposure query on it, so the answer is the same graph reasoning, applied to a change that has not happened yet. The upgrade plan is a greedy set cover (a heuristic, not an optimal or minimal one) run over the rows of the exposure query: a node covers an exposure only if it lies on every returned path. The target version (an exact advisory-reported release, not a range) is then re-checked against every advisory for that package, so a version another advisory in the loaded feed reopens is skipped (or flagged when no known version is safe). It checks the named version only, not every later release.

Built for the Relate by Neo4j hackathon. No LLM, no API key, no server. The demo uses real lockfiles (npm, uv, Cargo) and a bundled OSV snapshot, so it runs offline.

## Use case

Intended user: a developer (or a coding agent acting for one) who owns several projects across ecosystems. A per-project scanner tells you "lodash 4.17.15 is vulnerable" in each repo. Blast adds that the same node is reached by three of your projects, that `decode-uri-component` sits five hops below `webpack-dev-server`, that the batch upgrade you were about to merge (axios 0.21 to 1.6, express, jsonwebtoken, lodash) introduces more advisories than it resolves in the loaded feed, and that two bumps (`express`, `lodash`) would potentially cover 41 exposures across three repos. Those are graph questions: shared nodes, diamonds, variable-length paths.

What connects to what:

```
(Project)-[:DIRECT {dev}]->(Package)-[:DEPENDS_ON {project}]->(Package)<-[:AFFECTS {fixed}]-(Advisory)
```

## How it uses Relate

- **Mode: single file** (`data/blast.rl`, committed, 0.7 MB). Why: one store per workspace that you can copy, commit, diff in CI and hand to an agent; no server to run. Blast keeps connections short-lived (open, work, close) and retries for up to 10 s when another process holds the file, so several agents and CLIs can share it (tested with 4 concurrent processes; concurrent read-only opens succeeded while another connection was held). An open-plus-close takes about 4 ms on the author's Apple-silicon Mac (median of 50); expect other numbers elsewhere.
- **What the graph models:** 5 projects, 765 package versions, 2145 project-scoped dependency edges, 226 advisory records, 177 advisory-to-package matches in the demo store.
- **Cypher features used (on Relate's Cypher 25 engine; none of them is Cypher 25 specific):** variable-length paths `[:DEPENDS_ON*0..64]` walked backwards from a selective advisory node, `nodes(path)`, parameterised `UNWIND ... MERGE` batch loads, range indexes, list comprehensions, `OPTIONAL MATCH` with `collect`.
- **Python binding** (`pip install relate-db`), `read_only=True` opens for the MCP query tool (Relate itself rejects writes), single `.rl` store.
- Inspect the store yourself: the exact exposure query is printed in the viewer, `blast query "MATCH ..."` runs raw Cypher, or open `data/blast.rl` with the `relate` CLI.

## More commands

```bash
blast stats                       # what is in data/blast.rl
blast exposure --min-severity HIGH --limit 12
blast why lodash                  # why is it in my projects?
blast check qs                    # before you change a dependency
```

Rebuild the store from scratch, fully offline (lockfiles in `examples/`, advisories in `data/osv-snapshot.json`; `examples/candidates/` holds hypothetical lockfiles used only by `blast diff` and is not scanned):

```bash
blast --db demo-rebuild.rl demo   # a fresh file; do not delete data/blast.rl, it is the committed store
```

Point it at your own projects (reads `package-lock.json`, `uv.lock`, `poetry.lock`, `Cargo.lock`, pinned `requirements.txt`; directories are scanned recursively):

```bash
blast --db my.rl scan ~/code/app1 ~/code/app2
blast --db my.rl advisories sync          # free osv.dev API, the only network call; it sends the ecosystem, name and version of every package in the store to osv.dev, so skip it for private dependency lists
blast --db my.rl exposure
```

### Sample output

```
$ blast shared
lodash@4.17.15                 5 advisories  shared by admin-portal, legacy-build, webshop
qs@6.7.0                       4 advisories  shared by admin-portal, webshop
jsonwebtoken@8.5.1             3 advisories  shared by admin-portal, webshop
serialize-javascript@3.0.0     3 advisories  shared by admin-portal, webshop
...                                                (12 vulnerable versions shared across the workspace)

$ blast fix --limit 4
208 exposures over 351 dependency paths. Greedy plan (heuristic, this snapshot):

 1. pillow@9.5.0 -> 13.0.0  [vulnerable package]  potentially covers 55 [55 own, 0 downstream (unverified)] (CRITICAL) in ml-api  | cumulative 55/208
 2. webpack-dev-server@3.11.0 -> 5.2.6  [vulnerable package]  potentially covers 46 [6 own, 40 downstream (unverified)] (CRITICAL) in legacy-build  | cumulative 101/208
 3. express@4.17.1 -> 4.20.0  [vulnerable package]  potentially covers 26 [4 own, 22 downstream (unverified)] (HIGH) in admin-portal, webshop  | cumulative 127/208
 4. lodash@4.17.15 -> 4.18.0  [vulnerable package]  potentially covers 15 [15 own, 0 downstream (unverified)] (HIGH) in admin-portal, legacy-build, webshop  | cumulative 142/208

3 exposures have no released fix in this snapshot; upgrading that package cannot resolve them (a parent that drops it might).

$ blast why decode-uri-component
legacy-build: legacy-build -> webpack-dev-server@3.11.0 -> http-proxy-middleware@0.19.1 -> micromatch@3.1.10 -> snapdragon@0.8.2 -> source-map-resolve@0.5.3 -> decode-uri-component@0.2.2

$ blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json
  introduced: 36   resolved: 23   unchanged: 5         # per advisory, package and version; a version swap counts on both sides. axios 0.21 -> 1.6 is 27 of the 36
```

The two-repo decision: `webshop` and `admin-portal` are separate projects that both pin `express@4.17.1` and `lodash@4.17.15`. A per-repo scanner reports each twice; Blast shows each as one graph node with several projects behind it, so steps 3 and 4 above are two candidate upgrades (express 26, lodash 15) that could together address 41 exposures across three repos, conditional on the new express release dropping the vulnerable children. In the Relate graph this is the `blast shared` query; nothing else is needed.

(Advisory data is an OSV snapshot taken 2026-11-29; counts in your run match the committed snapshot. A later `blast advisories sync` can show more, and advisories can be edited or reopened over time: every number here is true for this snapshot only.)

## Commands

| Command | Question it answers |
|---|---|
| `blast scan PATH...` | ingest lockfiles into the graph (replaces a project, prunes unreachable packages) |
| `blast advisories load/sync` | load the bundled snapshot or refresh from osv.dev |
| `blast exposure` | which advisories reach which project in the loaded graph, via which dependency chain |
| `blast fix` | greedy plan (heuristic, not proven minimal) of upgrades ranked by potential exposure covered. A package only counts if it sits on **every returned path** to the vulnerable version. Reports `own`, `downstream` (needs the new release to drop the child) and `no fix available` separately; target versions that a known advisory reopens are skipped or flagged |
| `blast shared` | vulnerable package versions reached by several projects at once |
| `blast cypher` | print the five main traversal and lookup queries (the advisory read behind `fix` and the writes in ingest.py/advisories.py are not listed) |
| `blast why PKG[@VER]` | one shortest chain per project and package version (chains deeper than 64 edges are not followed); `blast exposure` shows one row per project, advisory and package |
| `blast check PKG[@VER]` | pre-change blast radius: advisories, who depends on it, a candidate version to move to |
| `blast diff OLD NEW` | exposure introduced / resolved between two lockfiles, using the loaded advisory feed (`--fail-on-new` for CI; a version the feed was never queried for can hide advisories) |
| `blast viz` | self-contained HTML blast-radius graph (vulnerable node in the centre, chains fanning out, severity colours, click for the upgrade path) plus an all-chains view and the fix plan |
| `blast query CYPHER` | raw Cypher |

## MCP server for coding agents

```bash
claude mcp add blast -- /ABS/PATH/relate-blast/.venv/bin/blast --db /ABS/PATH/relate-blast/data/blast.rl mcp --read-only
```

Codex / Gemini CLI / any MCP client: command `/ABS/PATH/.venv/bin/blast`, args `["--db", "/ABS/PATH/data/blast.rl", "mcp", "--read-only"]` (stdio). `--read-only` leaves out `scan_lockfile`, the one tool that changes the store, so an agent cannot alter the committed demo; use it on `data/blast.rl`. Without it there are 8 tools, with it 7: `list_projects`, `exposure_report`, `fix_plan`, `shared_exposure`, `check_blast_radius`, `why_package`, `run_cypher` (read-only, enforced by Relate's read-only open), plus `scan_lockfile` when writable. `exposure_report`, `shared_exposure` and `why_package` return at most 50 rows and `run_cypher` 25 (200 at most) with a hint; `run_cypher` cuts the rows after the engine returns them. `fix_plan` and `check_blast_radius` return their full result. Try: "Before you bump lodash, check its blast radius." The agent calls `check_blast_radius` and gets (trimmed):

```json
{"query": "lodash@4.17.15", "found": true, "results": [{
  "package": "npm:lodash@4.17.15", "verdict": "EXPOSED", "fix_to": "4.18.0",
  "transitive_dependents": 4, "projects_affected": ["admin-portal", "legacy-build", "webshop"],
  "advisories": [{"id": "GHSA-r5fr-rjxr-66jc", "severity": "HIGH", "fixed": "4.18.0", "summary": "lodash vulnerable to Code Injection via `_.template` ..."}, "..."]}]}
```

So the agent knows, before it edits `package-lock.json`, that the bump touches three projects and which is the lowest advisory-reported fixed version that no other advisory in the loaded feed covers (Blast does not know every published version).

## Where the data lives

- `data/blast.rl`: the persistent Relate store (committed). 
- `data/osv-snapshot.json`: advisory feed used to build it (OSV.dev records for the packages in `examples/`: 224 GHSA, 1 PYSEC, 1 RUSTSEC). Licences, links and the changes Blast makes to the records are in [`data/NOTICE.md`](data/NOTICE.md): GHSA and PYSEC are CC-BY-4.0, RUSTSEC is CC0.
- `examples/`: real lockfiles generated with `npm`, `uv`, `cargo` from deliberately old dependency pins (webshop, admin-portal, legacy-build, ml-api, cli-tool); lockfiles only, no application logic (the Cargo fixture has an empty `main`). `examples/candidates/webshop-next` is the hypothetical upgraded webshop used by `blast diff`.
- Stores you build yourself: `blast scan` keeps lockfiles outside this checkout as absolute paths (needed to tell two `api/` repos apart), and `run_cypher` returns stored properties, so a shared `.rl` file or an MCP session on it can reveal your directory layout. `list_projects` shows file names only. The bundled store holds relative paths only (checked by a test).
- `docs/shots/`: viewer screenshots; `docs/blast-demo.html`: prebuilt viewer.

## Tests

```bash
pip install -e '.[dev]' && pytest -q      # tests: parsers on real lockfiles, version ranges, path/diamond logic, fix plan, diff, shared exposure, viewer data and offline check, reopened-advisory target versions, no-fix reporting, MCP read-only guard, 4 concurrent processes on one store
```

## Limits (honest list)

- `uv.lock` environment markers are ignored: Blast combines every locked branch, so a package installed on one platform only still counts. Chains deeper than 64 edges are not followed, so "reaches" means reachable within that depth in the loaded graph. The viewer's radial view offers 14 vulnerable packages, ranked by severity weighted by how many projects and chains reach them (so a critical package with narrow reach can be left out), and draws up to 40 chains each (its subtitle says so); the tables and CLI are complete.
- Version comparison is a compact comparator, not a full semver/PEP 440 implementation (pre-release edge cases may differ). npm workspaces are ignored (peer dependencies are followed); `package-lock.json` v1 is unsupported.
- Poetry edges link to every locked version of a dependency name (constraints are not evaluated); Cargo identity ignores the registry/git source. Chains deeper than 64 edges are not followed. Writes are not wrapped in one explicit transaction (one write session per command).
- Advisories are matched by package version only, not by reachability of the vulnerable function, so "exposed" means "a vulnerable version is in the dependency graph".
- The fix plan is a greedy heuristic, not an optimal or minimal set. Steps report `own` exposures (a released fix exists), `downstream` ones (they depend on the new release actually dropping the vulnerable child, which Blast does not verify) and `no fix available` ones (no released fix: upgrading that package cannot resolve them). Target versions are checked against every known advisory of the package, but only against advisories in the loaded feed; a newer advisory can reopen a version later.
- A diff sees only the loaded feed, and `blast diff` compares two lockfiles, not one upgrade: the sample candidate changes several packages at once, so it is not the plan's single bump. `blast why` returns one shortest chain per project and package, not every chain. `blast diff` uses the loaded advisory feed; a version that was never queried against OSV can hide advisories, and the command says so.
- Relate is a single-process engine; Blast shares the file by open-per-call locking, which suits agent tool calls but not high-write workloads.

## AI and third-party disclosure

Written with AI coding assistants during the contest period. Third-party: `relate-db` (Relate, Apache-2.0), `mcp` Python SDK (MIT), advisory data from OSV.dev (GHSA, PYSEC, RUSTSEC; see `data/NOTICE.md`). The demo video's narration is synthesized with Kokoro-82M (Apache-2.0), run locally; the video is not part of the runtime. The project was started on 2026-11-29; no earlier code is reused. Relate name is used only to identify the product.

The MIT licence (`LICENSE`) covers Blast's own code. The advisory data keeps its upstream licences (`data/NOTICE.md`).
