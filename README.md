# Blast

Blast loads the lockfiles you have into one local graph, so you can see which projects a bad package reaches before you change anything. A lockfile is the file that pins every package version a project installs. The graph is a single [Relate](https://relatedb.ai) file (Neo4j's embedded graph database), and Blast joins it with public advisories from OSV. It ships as a command line tool, an offline HTML viewer and an MCP server, so a coding agent can ask before it edits a lockfile.

Demo video (1:39): https://youtu.be/J4Dto4BSFwg

![Blast radius view: the vulnerable package in the centre, dependency chains running out to the project](docs/shots/02-upgrade-path.png)

## Quickstart

No keys are needed, and everything runs offline after the install. Python 3.11 or newer is required. We tested with Python 3.12, `relate-db` 1.5.0 and `mcp` 1.30.0. `uv.lock` pins that set, and `uv sync --frozen` installs it.

The repository already contains a built Relate store, `data/blast.rl`. It holds 5 demo projects and a snapshot of 226 advisories.

```bash
git clone https://github.com/jaimejarauta/relate-blast && cd relate-blast   # run everything below from this directory
uv sync --frozen && . .venv/bin/activate    # locked install; the activation line is for macOS/Linux
# without uv: python3 -m venv .venv && . .venv/bin/activate && pip install -e .
blast drill npm:braces                 # 1. what if braces were compromised? the three JavaScript projects reach it, none directly
blast fix --limit 4                    # 2. upgrade plan; steps 3 and 4 (express, lodash) each help several projects
blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json   # 3. compare a candidate lockfile
blast viz -o blast.html && open blast.html     # 4. the interactive graph (xdg-open on Linux)
blast cypher                           # the main queries Blast runs
```

The viewer opens with one question per tab and the answer in a sentence next to the picture, for example "reaches 3 of 5 projects, all through other packages". Pick a package from the list, then click a project to see its chain and the upgrade path. The Incident drill tab does the same for `blast drill`: pick one of the most widely reached packages (`blast drill` covers any other) and a ripple spreads out hop by hop to every project that reaches it, with the "3 of 5" count and the shortest chains. `docs/blast-demo.html` is a prebuilt copy that you can open directly.

To rebuild the store from the bundled lockfiles and advisories, write to a fresh file: `blast --db demo-rebuild.rl demo`. The graph and the results come out the same. The file itself differs because it records scan times.

## How it differs

Scanners such as `npm audit`, `pip-audit` and Dependabot work on one project at a time. Servers such as GUAC and Dependency-Track look across projects, but they need SBOMs and a running service. Blast needs neither. It reads the lockfiles you already have into one local file, and it can answer "what if this package were compromised tomorrow?" before any advisory exists (`blast drill`).

Blast does not find more flaws than those tools. It reads public advisory data that overlaps with theirs, and it matches advisories by package version only.

What Blast adds is one store for every project's dependency graph, so questions that span projects become graph queries. Scanners already cover part of this: `npm audit` prints dependency paths and suggests fixes for a single project.

| Question | A scanner | Blast |
|---|---|---|
| What if this package were compromised? | Nothing until an advisory exists. | Every project that reaches it, before any advisory (`blast drill`). |
| Why am I exposed? | A report per project. | The shortest chain per project and package version (`blast why`). |
| Which upgrades matter most? | A fix or pull request per project and advisory. | A plan that suggests upgrades that could fix the most serious problems first. `webpack-dev-server` 5.2.6 could clear 46, if its new release drops the old dependencies (`blast fix`). |
| Is a vulnerable package shared? | Each project is reported on its own. | `lodash@4.17.15` is one node reached by `legacy-build`, `webshop` and `admin-portal`. `express@4.17.1` is reached by two of them. One upgrade decision covers several repositories (`blast shared`). |
| Will this change make things worse? | You audit the new lockfile after you have it. | Blast compares a candidate lockfile with the current one (`blast diff`). `--fail-on-new` makes it fail in CI. |
| Can my coding agent ask first? | Per-repository output. | An MCP server that answers pass, fail or inconclusive on a candidate lockfile. |

For the demo candidate, the diff removes 23 findings and adds 36. A finding is one advisory on one package version. Most of the new ones, 27, are on `axios`. In eight of the 23 removals, the same advisory still affects the package at another version.

### The main Cypher Blast runs

`blast cypher` prints the seven main traversal and lookup queries. Exposure, the fix plan and the viewer walk backwards from each advisory, so the search starts at a few nodes rather than the whole graph. Each dependency edge carries its project, so one project's `node_modules` tree cannot leak into another.

```cypher
MATCH (a:Advisory)-[x:AFFECTS]->(v:Package)<-[dr:DIRECT]-(pr:Project)
WHERE $project IS NULL OR pr.name = $project
RETURN pr.name AS project, a.id AS advisory, a.severity AS severity, a.summary AS summary,
       x.fixed AS fixed, v.id AS package, dr.dev AS dev, [pr.name, v.id, a.id] AS chain
UNION ALL
MATCH (a:Advisory)-[x:AFFECTS]->(v:Package)<-[e:DEPENDS_ON]-(w:Package)
MATCH path = (w)<-[:DEPENDS_ON*0..63 {project: e.project}]-(d:Package)<-[dr:DIRECT]-(pr:Project {name: e.project})
WHERE $project IS NULL OR pr.name = $project
RETURN pr.name AS project, a.id AS advisory, a.severity AS severity, a.summary AS summary,
       x.fixed AS fixed, v.id AS package, dr.dev AS dev,
       [n IN reverse(nodes(path)) | coalesce(n.id, n.name)] + [v.id, a.id] AS chain
```

The first hop below the vulnerable package fixes the project. Every further hop must carry that project's name, so a chain that several projects share is walked once per project and not once per combination of projects.

Shared exposure (`blast shared`, MCP `shared_exposure`) uses the same two-part walk, then groups by package version:

```cypher
CALL {
  MATCH (a:Advisory)-[:AFFECTS]->(v:Package)<-[:DIRECT]-(pr:Project)
  RETURN v, pr, a
  UNION ALL
  MATCH (a:Advisory)-[:AFFECTS]->(v:Package)<-[e:DEPENDS_ON]-(w:Package)
  MATCH (w)<-[:DEPENDS_ON*0..63 {project: e.project}]-(d:Package)<-[:DIRECT]-(pr:Project {name: e.project})
  RETURN v, pr, a
}
RETURN v.ecosystem + ':' + v.name + '@' + v.version AS package, collect(DISTINCT pr.name) AS projects, collect(DISTINCT a.id) AS advisories
```

The incident drill asks Relate for one shortest chain per project with a Cypher 25 `SHORTEST` path pattern, so it never lists the many parallel paths through shared packages:

```cypher
MATCH (v:Package) WHERE v.id IN $ids
MATCH (pr:Project)
MATCH path = SHORTEST 1 (v)(()<-[e:DEPENDS_ON WHERE e.project = pr.name]-()){0,64}(:Package)<-[:DIRECT]-(pr)
RETURN pr.name AS project, v.id AS package, [n IN reverse(nodes(path)) WHERE n:Package | n.id] AS chain
```

`blast why` runs the exposure walk from a package instead of an advisory. `blast check` adds an `OPTIONAL MATCH` on the advisory and counts dependents with the same per-project walk.

`blast diff OLD NEW` parses two lockfiles into a throw-away in-memory Relate graph and runs the exposure query on it. It applies the same graph reasoning to a change that has not happened yet.

The upgrade plan is a greedy set cover: it repeatedly picks the package that clears the most remaining exposures, with severity as the weight. This is a heuristic, not a proven minimum. Whether a project can install a suggested version is not checked: in the demo, `pillow` 13.0.0 clears the loaded advisories, but `ml-api` pins an older Python, so it needs its own compatible update. A package counts for an exposure only if it sits on every returned path to it. Each target version is an exact release reported by an advisory. Blast re-checks it against every loaded advisory for that package, and skips or flags a version that another advisory reopens. It checks the named version only, not every later release.

Built for the Relate by Neo4j hackathon. No language model, API key or server is involved. The demo uses real lockfiles (npm, uv, Cargo) and a bundled advisory snapshot.

## Use case

Blast is for a developer, or a coding agent working for one, who owns several projects. A per-project scanner says "lodash 4.17.15 is vulnerable" in each repository. Blast adds three things. Three of your projects reach the same lodash node. `decode-uri-component` sits five dependencies below `webpack-dev-server`. Two upgrades, `express` and `lodash`, could clear about a fifth of all exposures across three repositories. It also warns when a batch upgrade adds more findings than it removes. These are graph questions: shared nodes, diamonds and variable-length paths.

The graph has this shape:

```
(Project)-[:DIRECT {dev}]->(Package)-[:DEPENDS_ON {project}]->(Package)<-[:AFFECTS {fixed}]-(Advisory)
```

## How it uses Relate

- **Single-file mode.** The store is `data/blast.rl`, committed to the repository (0.7 MB). One file per workspace is easy to copy, commit, diff in CI and hand to an agent, and it needs no server.

- **Sharing the file.** Blast keeps each connection short: it opens the file, works and closes it. It retries for up to 10 seconds if another process holds the file. Four concurrent processes worked in our tests.
  An open and close takes about 4 ms on the author's Apple-silicon Mac (median of 50). Other machines will differ.

- **The model.** The demo store holds 5 projects, 765 package versions, 2,145 dependency edges scoped to a project, 226 advisory records, and 177 advisory-to-package matches.

- **Cypher features.** Variable-length paths `[:DEPENDS_ON*0..63 {project: ...}]` walked backwards from an advisory, `UNION ALL` and `CALL` subqueries, `nodes(path)`, batched `UNWIND ... MERGE` loads, range indexes, list comprehensions, and `OPTIONAL MATCH` with `collect`. The drill uses a Cypher 25 quantified path pattern with `SHORTEST 1` and a per-hop `WHERE`.

- **Python binding.** `pip install relate-db`. The MCP query tool opens the store with `read_only=True`, and Relate itself rejects writes.

- **Inspect the store yourself.** The viewer prints the exposure query. `blast query "MATCH ..."` runs any Cypher. You can also open `data/blast.rl` with the `relate` command line tool.

## More commands

```bash
blast stats                       # what is in data/blast.rl
blast spof --limit 5              # packages ranked by how widely and how closely projects reach them
blast shared                      # 12 vulnerable versions are shared by two or more projects
blast why decode-uri-component    # the chain, five dependencies deep, that a scanner shows as one line
blast query "MATCH path = (v:Package {id: 'npm:lodash@4.17.15'})<-[:DEPENDS_ON*0..64]-(d:Package)<-[:DIRECT]-(pr:Project) WHERE all(r IN relationships(path) WHERE type(r) <> 'DEPENDS_ON' OR r.project = pr.name) RETURN DISTINCT pr.name AS project ORDER BY project"   # the three projects that reach one lodash node
blast exposure --min-severity HIGH --limit 12
blast exposure --prod-only        # leave out what only dev tools pull in
blast why lodash                  # why is it in my projects?
blast check qs                    # before you change a dependency
```

To scan your own projects, use your own store file. Blast reads `package-lock.json`, `uv.lock`, `poetry.lock`, `Cargo.lock` and pinned `requirements.txt`, and scans directories recursively.

```bash
blast --db my.rl scan ~/code/app1 ~/code/app2
blast --db my.rl advisories sync          # a network call; see below
blast --db my.rl exposure
```

`advisories sync` queries the free osv.dev API. It sends the ecosystem, name and version of every package in the store, so skip it for private dependency lists.

It only asks about versions the store holds. A candidate lockfile can contain versions the feed never covered, so `blast diff` and the MCP gate say "inconclusive" for them, and `--fail-on-new` exits with 2 instead of passing. Run `blast diff OLD NEW --sync` to ask osv.dev about those versions too. That sends their names and versions, and it records the answers in the store you chose. A later full `blast advisories sync` replaces the whole feed with answers for the versions the store holds, so run `diff --sync` again afterwards.

### Sample output

```
$ blast shared
lodash@4.17.15                 5 advisories  shared by admin-portal, legacy-build, webshop
qs@6.7.0                       4 advisories  shared by admin-portal, webshop
jsonwebtoken@8.5.1             3 advisories  shared by admin-portal, webshop
serialize-javascript@3.0.0     3 advisories  shared by admin-portal, webshop
...                                                (12 vulnerable versions shared across the workspace)

$ blast fix --limit 4
208 exposures over 351 advisory-path matches (126 distinct chains). Greedy plan (heuristic, this snapshot). Targets clear the loaded advisories only; whether a project can install them is not checked.

 1. pillow@9.5.0 -> 13.0.0  [vulnerable package]  potentially covers 55 [55 own, 0 downstream (unverified)] (CRITICAL) in ml-api  | cumulative 55/208
 2. webpack-dev-server@3.11.0 -> 5.2.6  [vulnerable package]  potentially covers 46 [6 own, 40 downstream (unverified)] (CRITICAL) in legacy-build  | cumulative 101/208
 3. express@4.17.1 -> 4.20.0  [vulnerable package]  potentially covers 26 [4 own, 22 downstream (unverified)] (HIGH) in admin-portal, webshop  | cumulative 127/208
      seen clean in legacy-build: express@4.22.3 and the 67 packages under it there have no loaded advisory (evidence, not proof: admin-portal, webshop may resolve them differently)
 4. lodash@4.17.15 -> 4.18.0  [vulnerable package]  potentially covers 15 [15 own, 0 downstream (unverified)] (HIGH) in admin-portal, legacy-build, webshop  | cumulative 142/208

3 exposures have no released fix in this snapshot; upgrading that package cannot resolve them (a parent that drops it might).

$ blast why decode-uri-component
legacy-build: legacy-build -> webpack-dev-server@3.11.0 -> http-proxy-middleware@0.19.1 -> micromatch@3.1.10 -> snapdragon@0.8.2 -> source-map-resolve@0.5.3 -> decode-uri-component@0.2.2

$ blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json
  introduced: 36   resolved: 23   unchanged: 5         # per advisory, package and version; a version swap counts on both sides
```

In `blast fix`, "own" means the exposure is on that package and a released fix exists. "Downstream" means it sits further down the chain and is cleared only if the new release drops the vulnerable dependency, which Blast does not verify. When another project in the store already runs the target version or a newer one, and nothing under it there has a loaded advisory, the plan says so under the step. Above, `legacy-build` already runs a newer express with a clean tree. That is a hint that the upgrade can come out clean, not a proof.

`--prod-only` on `blast exposure` and `blast fix` keeps only findings that a production dependency pulls in. A finding stays if any one path to it starts at a production dependency. In the demo, most of `legacy-build`'s findings come only through dev tools such as `webpack-dev-server`, so they drop out. Without the flag, `blast exposure` tags those rows "(dev only)".

The demo has two repositories, `webshop` and `admin-portal`, that both pin `express@4.17.1` and `lodash@4.17.15`. A per-repository scanner reports each twice. Blast shows each as one node with several projects behind it. Steps 3 and 4 above are therefore two candidate upgrades, express (26) and lodash (15), that could together clear 41 exposures across three repositories. That holds only if the new express release drops the vulnerable dependencies. In the graph this is the `blast shared` query, and nothing more is needed.

The advisory data is an OSV snapshot taken on 2026-11-29, and the counts above are true for that snapshot. Advisories change over time, so a later `blast advisories sync` can give different numbers.

## Commands

| Command | What it does |
|---|---|
| `blast scan PATH...` | Loads lockfiles into the graph. It replaces a project and removes packages nothing reaches. It refuses a `--name` that would drop part of a multi-directory project or claim a lockfile another project owns, and it skips a directory that belongs to a multi-directory project. `--python` and `--platform` set the target for `requirements.txt` markers. A rescan of one lockfile re-reads the project's other lockfiles, and is refused if one has gone. |
| `blast advisories load/sync` | Loads the bundled snapshot, or refreshes from osv.dev. |
| `blast exposure` | Lists which advisories reach which project in the loaded graph, and through which chain. `--prod-only` leaves out what only dev dependencies pull in. |
| `blast fix` | Prints the greedy upgrade plan. It reports `own`, `downstream` and `no fix available` separately, and names a project that already runs a clean newer version. `--prod-only` plans for production paths only. |
| `blast drill [ECO:]PKG[@VER]` | The incident drill. Treats a package as compromised, with no advisory needed, and lists every project that reaches it, with the shortest chain and the number of hops. |
| `blast spof` | Ranks packages by a score. Each project adds 1 / (1 + hops to its nearest copy), so a package that projects use directly or close by can rank above one that more projects reach deep down. It counts concentration only, not maintainers. |
| `blast shared` | Lists vulnerable package versions that several projects reach. |
| `blast cypher` | Prints the seven main traversal and lookup queries. It does not list the advisory read behind `fix` or the writes in `ingest.py` and `advisories.py`. |
| `blast why PKG[@VER]` | Prints one shortest chain per project and package version. Chains deeper than 64 edges are not followed. `blast exposure` shows one row per project, advisory and package. |
| `blast check PKG[@VER]` | Shows the blast radius before a change: advisories, dependents, and a candidate version to move to. |
| `blast diff OLD NEW` | Compares two lockfiles against the loaded advisories. `--fail-on-new` exits 1 when a new affected version appears. It exits 2 when the check is incomplete: no advisory feed is loaded, requirement lines without an exact pin, a candidate version the feed never covered, a target marker Blast cannot place, an npm workspace lockfile, or no network for `--sync`. `--sync` also writes the answers back into the chosen store. `--python` and `--platform` set the target for `requirements.txt` markers. |
| `blast viz` | Writes a self-contained HTML graph, an all-chains view and the fix plan. |
| `blast query CYPHER` | Runs raw Cypher. |

## MCP server for coding agents

```bash
claude mcp add blast -- /ABS/PATH/relate-blast/.venv/bin/blast --db /ABS/PATH/relate-blast/data/blast.rl mcp --read-only
```

For Codex, Gemini CLI or any other MCP client, use the command `/ABS/PATH/.venv/bin/blast` with the arguments `["--db", "/ABS/PATH/data/blast.rl", "mcp", "--read-only"]` over stdio.

Use `--read-only` on the committed store. It leaves out `scan_lockfile`, the one tool that changes the store, so an agent cannot alter the demo. With it there are 9 tools, and without it 10:

- `list_projects`, `exposure_report`, `fix_plan`, `shared_exposure`, `check_blast_radius` and `why_package` (`exposure_report` and `fix_plan` take `prod_only`)
- `incident_drill`: which projects a compromised package would reach
- `check_lockfile_change`: a pass, fail or inconclusive verdict with a plain reason, for a candidate lockfile or a single `name@version` bump. It reads only, because it compares in an in-memory graph.
- `run_cypher`, which is read-only because Relate opens the store read-only
- `scan_lockfile`, only when the server is writable

`exposure_report`, `shared_exposure` and `why_package` return at most 50 rows. `run_cypher` returns 25 by default and 200 at most, and it trims rows after the engine has returned them. `fix_plan` and `check_blast_radius` return their full result.

Try asking: "Before you bump lodash, check its blast radius." The agent calls `check_blast_radius` and gets this (trimmed):

```json
{"query": "lodash@4.17.15", "found": true, "results": [{
  "package": "npm:lodash@4.17.15", "verdict": "EXPOSED", "fix_to": "4.18.0",
  "transitive_dependents": 4, "projects_affected": ["admin-portal", "legacy-build", "webshop"],
  "advisories": [{"id": "GHSA-r5fr-rjxr-66jc", "severity": "HIGH", "fixed": "4.18.0", "summary": "lodash vulnerable to Code Injection via `_.template` ..."}, "..."]}]}
```

Before it edits `package-lock.json`, the agent now knows that three demo projects reach this version. Each of them needs its own compatible update. It also knows the lowest fixed version that no other loaded advisory covers. Blast does not know every published version.

What the read-only server returns for the demo candidate, and for a drill:

```
check_lockfile_change(project "webshop", the candidate package-lock.json)
  fail. "Fail: the change adds 36 new finding(s), the worst HIGH, for example GHSA-35jp-ww65-95wh on axios@1.6.0.
         It removes 23. Checked against the 226 advisories loaded in this graph only."

incident_drill("npm:braces")
  3 of 5 projects reach it, all two hops down: admin-portal and webshop through mocha and chokidar,
  legacy-build through webpack-dev-server and chokidar. No project depends on it directly.
```

## Where the data lives

- `data/blast.rl` is the persistent Relate store, committed to the repository.
- `data/osv-snapshot.json` is the advisory feed used to build it: OSV.dev records for the packages in `examples/` (224 GHSA, 1 PYSEC, 1 RUSTSEC). Licences, links and the changes Blast makes to the records are in [`data/NOTICE.md`](data/NOTICE.md). GHSA and PYSEC are CC-BY-4.0, and RUSTSEC is CC0.
- `examples/` holds real lockfiles generated with `npm`, `uv` and `cargo` from deliberately old dependency pins: webshop, admin-portal, legacy-build, ml-api and cli-tool. They contain lockfiles only, with no application logic (the Cargo fixture has an empty `main`). `examples/candidates/webshop-next` is the hypothetical upgraded webshop that `blast diff` uses.
- `docs/shots/` holds viewer screenshots, and `docs/blast-demo.html` is the prebuilt viewer.

Stores you build yourself behave differently from the bundled one. `blast scan` keeps lockfiles outside this checkout as absolute paths, which it needs to tell two `api/` repositories apart. `run_cypher` returns stored properties, so a shared `.rl` file, or an MCP session on it, can reveal your directory layout. `list_projects` shows file names only. The bundled store holds relative paths only, and a test checks that.

## Tests

```bash
pip install -e '.[dev]' && pytest -q
```

The tests cover the parsers on real lockfiles, version ranges, path and diamond logic, the fix plan, the diff, shared exposure, the viewer, reopened-advisory targets, no-fix reporting, the MCP read-only guard, the gate's inconclusive cases (workspaces, platform branches, host markers, uncovered versions), PEP 440 ordering, feed-to-viewer escaping, path-query speed on shared chains, and four concurrent processes on one store.

## Limits

- **Matching.** Blast matches advisories by package version. It does not check whether your code reaches the vulnerable function, so "exposed" means a vulnerable version is in the dependency graph. It sees only the advisories that are loaded. A version that was never queried against OSV can hide an advisory.
- **Depth.** Chains deeper than 64 edges are not followed, so "reaches" means reachable within that depth.
- **Fix plan.** The plan is a heuristic, not a minimal set. "Downstream" counts depend on a new release dropping the vulnerable dependency, which Blast does not verify. A newer advisory can reopen a recommended version later. A "seen clean in" note means one project resolved that version without a loaded advisory; another project may resolve different versions under it.
- **Dev and production.** Only npm `devDependencies` and uv dev groups count as dev. Poetry groups, `requirements.txt` and Cargo dependencies always count as production, so `--prod-only` can keep more than it needs to, but it does not hide production findings.
- **Diff.** `blast diff` compares two lockfiles, not a single upgrade. It checks each OS and Python minor version on its own. It is also inconclusive when the platform of a package may have changed in a way it cannot see (an npm `os` or `cpu` field, a Poetry marker, a uv `requires-python` change, a pin for an older Python only), when a dependency already in both files moves to another install group or asks for other extras (from dev to production, say), when a dependency chain is 64 steps deep or more, or when either file has lines without an exact pin. A missing input file exits 2, not 1. If a `requirements.txt` marker that depends on the CPU or the Python patch version changes, the diff is inconclusive, because it cannot tell those targets apart. Pass the full version, like `--python 3.12.4`, to settle the patch version. The MCP gate also needs a trusted baseline: it compares against the lockfile as it was scanned, and says "inconclusive" if that file has changed since. The sample candidate changes several packages at once, so it is not the plan's single bump.
- **Chains.** `blast why` returns one shortest chain per project and package, not every chain.
- **Lockfile formats.** In `requirements.txt`, a pin whose marker is false is treated as not installed. Markers are evaluated for the target you give with `--python` (3.12 or 3.12.4) and `--platform` (linux, darwin or win32). Anything you leave out counts as possible, so the gate fails closed: a pin that could apply on some target is kept. `uv.lock` environment markers are ignored, so Blast combines every locked branch and a package installed on one platform only still counts. Poetry edges link to every locked version of a dependency name, because constraints are not evaluated. Cargo identity ignores the registry or git source. npm workspaces are ignored, though peer dependencies are followed. uv workspace members are read as roots of the project, so their dependencies show as direct. Extras on a `requirements.txt` line (`foo[security]==1`) are not read, so give Blast the full resolved set, such as pip-compile output. A Poetry lockfile needs its own `pyproject.toml` beside it, in every directory you compare; without one, Blast guesses the roots. `package-lock.json` version 1 is unsupported. A scan that cannot read everything (an npm workspace, local Cargo crates that depend on each other) is saved with a note, and later reports, the viewer and the agent tools repeat it.
- **Versions.** PyPI versions are compared with the `packaging` library (PEP 440), and PyPI names are matched after normalisation. npm and Cargo use a compact comparator, not a full semver implementation, so pre-release edge cases may differ.
- **Viewer.** The radial view offers 14 vulnerable packages, ranked by severity weighted by how many projects and chains reach them, so a critical package with narrow reach can be left out. It draws up to 40 chains for each. A note at the bottom of the page says so. The tables list up to eight upgrade steps; the command line shows the full plan.
- **Writes.** Replacing the advisory feed is one transaction. A scan is one too: replacing the project, removing unreachable packages and relinking advisories commit together or not at all.
- **Concurrency.** Relate is a single-process engine. Blast shares the file by opening it per call, which suits agent tool calls but not heavy writing.

## AI and third-party disclosure

This project was written with AI coding assistants during the contest period. Third-party code and data:

- `relate-db` (Relate, Apache-2.0), the `mcp` Python SDK (MIT) and `packaging` (Apache-2.0 or BSD)
- advisory data from OSV.dev (GHSA, PYSEC, RUSTSEC; see `data/NOTICE.md`)
- Kokoro-82M (Apache-2.0), which voices the demo video locally and is not part of the runtime
- music in the demo video: "Where Dreams Drift" by Ketsa (Free Music Archive), licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)

The project was started on 2026-11-29, and no earlier code is reused. The Relate name is used only to identify the product.

The MIT licence (`LICENSE`) covers Blast's own code. The advisory data keeps its upstream licences (`data/NOTICE.md`).
