# Blast

Blast tells you which of your projects use a package with a known security problem.
It is for a developer, or a coding agent working for one, who maintains several projects.

- Demo video (1:27): https://youtu.be/iGBpko4YfHo. The video shows lodash 4.18.0, the target from the bundled snapshot; the safe version is 4.18.1.
- Live viewer, no install: https://jaimejarauta.github.io/relate-blast/blast-demo.html
- Repository: https://github.com/jaimejarauta/relate-blast

Built for the Relate by Neo4j hackathon. No language model, API key or server is involved.

```mermaid
flowchart LR
    A[Your projects' lockfiles] --> G[(Relate graph)]
    B[Security advisories] --> G
    G --> Q1[Which projects are affected?]
    G --> Q2[Which upgrade fixes the most?]
    G --> Q3[Does this change add new risks?]
```

![Blast radius view: the vulnerable package in the centre, dependency chains running out to the project](docs/shots/02-upgrade-path.png)

## What it answers

Blast reads lockfiles into one graph. A lockfile is the file that pins every package version a project installs, such as `package-lock.json` or `uv.lock`. It then joins the graph with advisories from [OSV.dev](https://osv.dev). An advisory is a public record of which versions of a package have a known flaw. An exposure is one advisory that reaches one project through one package version, directly or through other packages.

The demo uses five projects built from real npm, uv and Cargo lockfiles, and a snapshot of 226 advisories taken on 2026-11-29.

1. **If this package were compromised tomorrow, which projects would it reach?**
   `blast drill npm:braces`: 3 of 5 projects reach `braces`, none directly. Each is two hops below a direct dependency, for example `webshop -> mocha@8.0.1 -> chokidar@3.3.1 -> braces@3.0.3`. No advisory is needed.
2. **Which upgrades help most?**
   `blast fix`: four upgrades could clear 142 of the 208 exposures. Two of them, `express` and `lodash`, each help several projects, because `webshop` and `admin-portal` share one `express@4.17.1` node and three projects share one `lodash@4.17.15` node.
3. **Will this lockfile change make things worse?**
   `blast diff`: the candidate lockfile for `webshop` removes 23 findings and adds 36, 27 of them on `axios`. A finding is one advisory on one package version. With `--fail-on-new` the command exits 1, so CI (the checks that run on each change) can block it.

Per-project scanners such as `npm audit` and Dependabot answer these one repository at a time. Blast does not find more flaws than they do. It uses overlapping public data and matches by package version. What it adds is one graph for all your projects. [docs/REFERENCE.md](docs/REFERENCE.md) compares the two in a table.

## How it uses Relate

[Relate](https://relatedb.ai) is Neo4j's embedded graph database: it runs inside the program and keeps the graph in one file.

- **The store.** `data/blast.rl` is the persistent Relate store, committed to the repository (0.7 MB). It needs no server, and you can copy it, commit it or hand it to an agent.
- **The graph.** 5 projects, 765 package versions, 2,145 dependency edges, 226 advisories and 177 advisory-to-package links, in this shape:

  ```
  (Project)-[:DIRECT {dev}]->(Package)-[:DEPENDS_ON {project}]->(Package)<-[:AFFECTS {fixed}]-(Advisory)
  ```

- **Project-scoped edges.** Each dependency edge carries its project name, so one project's dependency tree cannot leak into another's.
- **Queries.** Cypher is the Neo4j query language. Blast uses:
  - variable-length paths, `[:DEPENDS_ON*0..63 {project: ...}]`, walked backwards from each advisory, so the search starts at a few nodes rather than the whole graph;
  - `UNION ALL` and `CALL` subqueries, `nodes(path)`, list comprehensions, and `OPTIONAL MATCH` with `collect`;
  - a Cypher 25 `SHORTEST 1` quantified path pattern with a per-hop `WHERE` for the drill, so Relate returns one shortest chain per project;
  - batched `UNWIND ... MERGE` loads and range indexes.
- **Python binding.** `pip install relate-db`. The MCP query tool opens the store with `read_only=True`, and Relate itself rejects writes.
- **Sharing the file.** Blast opens the file for each call and closes it. It retries for up to 10 seconds if another process holds it. Four concurrent processes worked in our tests. An open and close takes about 4 ms on the author's Apple-silicon Mac (median of 50); other machines will differ.
- **See the queries.** [docs/CYPHER.md](docs/CYPHER.md) lists them, `blast cypher` prints them, and `blast query "MATCH ..."` runs read-only Cypher. You can also open `data/blast.rl` with the `relate` command line tool.

## Quickstart

You need Python 3.11 or newer. We tested with Python 3.12, `relate-db` 1.5.0 and `mcp` 1.30.0; `uv.lock` pins that set. No keys are needed, and everything runs offline after the install. The store is already built.

```bash
git clone https://github.com/jaimejarauta/relate-blast && cd relate-blast   # run everything below from this directory
uv sync --frozen && . .venv/bin/activate    # locked install; the activation line is for macOS/Linux
# without uv: python3 -m venv .venv && . .venv/bin/activate && pip install -e .
blast drill npm:braces                 # 1. 3 of 5 projects reach braces, none directly
blast fix --limit 4                    # 2. the first four upgrade steps; express and lodash each help several projects
blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json   # 3. introduced: 36, resolved: 23
blast viz -o blast.html && open blast.html     # the interactive graph (xdg-open on Linux)
```

The viewer has three tabs: Blast radius, All chains and Incident drill. Each has a sentence with the answer next to the picture. Pick a package, then click a project to see its chain and the upgrade path. On large graphs the All chains tab can leave chains out. `docs/blast-demo.html` is a prebuilt copy.

To rebuild the store from the bundled lockfiles and advisories, write to a fresh file: `blast --db demo-rebuild.rl demo`. The graph and the results come out the same. The file itself differs because it records scan times.

To run the tests: `pip install -e '.[dev]' && pytest -q`.

## Commands

| Command | What it does |
|---|---|
| `blast drill PKG` | Treats a package as compromised and lists every project that reaches it. |
| `blast fix` | Prints an upgrade plan, the steps that clear the most serious exposures first. |
| `blast diff OLD NEW` | Compares two lockfiles. With `--fail-on-new`, a confirmed new finding exits 1, and otherwise an incomplete check exits 2. Without it, both exit 0. |
| `blast exposure` | Lists each exposure with its chain. `--prod-only` leaves out what only dev tools pull in. |
| `blast shared` | Lists vulnerable versions that several projects share. |
| `blast why PKG` | Prints the shortest chain from each project to a package. |
| `blast check PKG` | Shows advisories, dependents and a fixed version before you change a package. |
| `blast spof` | Ranks packages by how widely and how closely projects reach them. |
| `blast scan PATH...` | Loads lockfiles into the store. |
| `blast advisories load/sync` | Loads the bundled snapshot, or fetches advisories from osv.dev. |
| `blast viz`, `blast cypher`, `blast query`, `blast stats` | The viewer, the main queries, read-only Cypher, node and edge counts. |

This is a summary. Run `blast COMMAND --help` for every option. Exit codes are in [docs/REFERENCE.md](docs/REFERENCE.md#commands-in-full).

To scan your own projects, use your own store file, not the committed one. Blast reads `package-lock.json`, `uv.lock`, `poetry.lock`, `Cargo.lock` and pinned `requirements.txt`, and scans directories recursively.

```bash
blast --db my.rl scan ~/code/app1 ~/code/app2
blast --db my.rl advisories sync          # a network call; see below
blast --db my.rl exposure
```

- `advisories sync` queries the free osv.dev API. It sends the ecosystem, name and version of every package in the store, so skip it for private dependency lists.
- `blast diff OLD NEW --sync` also sends the candidate versions the feed has not checked yet.
- Lockfiles outside the checkout are stored as absolute paths, and `run_cypher` can return them. Do not share a store you build.

## MCP tools

MCP (Model Context Protocol) lets a coding agent call tools. Blast's MCP server lets an agent ask before it edits a lockfile.

```bash
claude mcp add blast -- /ABS/PATH/relate-blast/.venv/bin/blast --db /ABS/PATH/relate-blast/data/blast.rl mcp --read-only
```

Use `--read-only` on the committed store. It leaves out `scan_lockfile`, the one tool that changes the store, so an agent cannot alter the demo. With it there are 9 tools, and without it 10:

- `list_projects`, `exposure_report`, `fix_plan`, `shared_exposure`, `check_blast_radius` and `why_package` (`exposure_report` and `fix_plan` take `prod_only`)
- `incident_drill`: which projects a compromised package would reach
- `check_lockfile_change`: a pass, fail or inconclusive verdict with a plain reason, for a candidate lockfile or a single `name@version` bump
- `run_cypher`, which is read-only because Relate opens a file-backed store read-only (it is disabled for in-memory stores)
- `scan_lockfile`, only when the server is writable

Example: on the demo candidate lockfile, `check_lockfile_change` answers "fail", with 36 new findings, the worst HIGH. Setup for other MCP clients, row limits and more examples are in [docs/REFERENCE.md](docs/REFERENCE.md#mcp-server-details).

## How it works

1. **Parse.** Each lockfile becomes a `Project` node, `Package` nodes and dependency edges tagged with the project name.
2. **Link advisories.** Each advisory gets an `AFFECTS` edge to every stored package version it covers.
3. **Walk.** Exposure, sharing and the fix plan walk backwards from each advisory to the projects. `blast why` starts from the named package, and the drill asks for one shortest path per project.
4. **Plan.** `blast fix` is a greedy set cover. It repeatedly picks the upgrade that clears the most remaining exposures, weighted by severity. Each target is re-checked against every loaded advisory for that package.
5. **Compare.** `blast diff` loads both lockfiles into a throw-away in-memory Relate graph and runs the same exposure query on each.

[docs/CYPHER.md](docs/CYPHER.md) has the queries and the reasoning behind them.

## Limits

- **Version matching only.** "Exposed" means a vulnerable version is in the dependency graph. Blast does not check whether your code calls the vulnerable function.
- **Loaded advisories only.** Blast sees only the advisories in its store. A version that was never queried against OSV can hide an advisory. The counts above are true for the 2026-11-29 snapshot.
- **Plan targets.** Plan targets are checked against the snapshot only. The snapshot holds advisories for the versions the projects use, so an advisory that starts at the target itself is missed. GHSA-f23m-r3pf-42rh, newer than the snapshot, also covers lodash 4.18.0, and its fix is 4.18.1: upgrade lodash to 4.18.1, not 4.18.0. The viewer says so next to the target. Before you merge, run `blast diff OLD NEW --sync --fail-on-new` with your old and upgraded lockfiles. It checks only versions the store has no coverage for, so it is a check, not a proof.
- **The plan is a heuristic.** It is not a minimal set. "Downstream" counts assume a new release drops the vulnerable dependency, which Blast does not verify. It also does not check that a project can install the target.
- **Depth.** Chains are followed for up to 64 hops, counted from a direct dependency.
- **Inconclusive diffs.** `blast diff` says "inconclusive" instead of passing when it cannot check everything, for example versions the feed never covered or lines without an exact pin.
- **Lockfile formats.** npm workspaces and `package-lock.json` version 1 are not supported. `uv.lock` markers are ignored. Poetry constraints are not evaluated.
- **Concurrency.** Relate is a single-process engine. Opening the file per call suits agent tool calls, not heavy writing.

The full list, per format and per command, is in [docs/REFERENCE.md](docs/REFERENCE.md#limits-in-full).

## Data and credits

- `data/blast.rl` is the persistent Relate store, committed to the repository.
- `data/osv-snapshot.json` is the advisory feed used to build it: OSV.dev records for the packages in `examples/` (224 GHSA, 1 PYSEC, 1 RUSTSEC). Licences, links and the changes Blast makes to the records are in [`data/NOTICE.md`](data/NOTICE.md). GHSA and PYSEC are CC-BY-4.0, and RUSTSEC is CC0.
- `examples/` holds real lockfiles generated with `npm`, `uv` and `cargo` from deliberately old dependency pins: webshop, admin-portal, legacy-build, ml-api and cli-tool. They contain manifests and lockfiles, with no application logic (the Cargo fixture has an empty `main`). `examples/candidates/webshop-next` is the hypothetical upgraded webshop that `blast diff` uses.
- `docs/shots/` holds viewer screenshots, and `docs/blast-demo.html` is the prebuilt viewer.

### AI and third-party disclosure

This project was written with AI coding assistants during the contest period. Third-party code and data:

- `relate-db` (Relate, Apache-2.0), the `mcp` Python SDK (MIT) and `packaging` (Apache-2.0 or BSD)
- advisory data from OSV.dev (GHSA, PYSEC, RUSTSEC; see `data/NOTICE.md`)
- Kokoro-82M (Apache-2.0), which voices the demo video locally and is not part of the runtime
- music in the demo video: "Where Dreams Drift" by Ketsa (Free Music Archive), licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/); full credit and edits in [docs/video/music/CREDITS.txt](docs/video/music/CREDITS.txt)

The project was started on 2026-11-29, and no earlier code is reused. The Relate name is used only to identify the product.

### Licence

The MIT licence (`LICENSE`) covers Blast's own code. The advisory data keeps its upstream licences (`data/NOTICE.md`).
