# Blast reference

Detail that the README leaves out: how Blast compares with scanners, sample output, a summary of each command (run `blast COMMAND --help` for every option), the MCP server's limits, and the full list of limits. The Cypher is in [CYPHER.md](CYPHER.md).

## How Blast differs from scanners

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

## Sample output

The advisory data is an OSV snapshot taken on 2026-11-29, and the counts below are true for that snapshot. Advisories change over time, so a later `blast advisories sync` can give different numbers.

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

Step 4 suggests lodash 4.18.0. Use 4.18.1, which fixes GHSA-f23m-r3pf-42rh; the README's Limits section explains why. To verify an upgrade, run `blast advisories sync` on your own store first for current data, then `blast diff OLD NEW --sync --fail-on-new` with the old and upgraded lockfiles. `--sync` only asks osv.dev about versions the store has no coverage for, so it cannot vouch for versions the store already holds.

In `blast fix`, "own" means the exposure is on that package and a released fix exists. "Downstream" means it sits further down the chain and is cleared only if the new release drops the vulnerable dependency, which Blast does not verify. When another project in the store already runs the target version or a newer one, and nothing under it there has a loaded advisory, the plan says so under the step. Above, `legacy-build` already runs a newer express with a clean tree. That is a hint that the upgrade can come out clean, not a proof.

The demo has two repositories, `webshop` and `admin-portal`, that both pin `express@4.17.1` and `lodash@4.17.15`. A per-repository scanner reports each twice. Blast shows each as one node with several projects behind it. Steps 3 and 4 above are therefore two candidate upgrades, express (26) and lodash (15), that could together clear 41 exposures across three repositories. That holds only if the new express release drops the vulnerable dependencies. In the graph this is the `blast shared` query, and nothing more is needed.

For the demo candidate, the diff removes 23 findings and adds 36. A finding is one advisory on one package version. Most of the new ones, 27, are on `axios`. In eight of the 23 removals, the same advisory still affects the package at another version.

`--prod-only` on `blast exposure` and `blast fix` keeps only findings that a production dependency pulls in. A finding stays if any one path to it starts at a production dependency. In the demo, most of `legacy-build`'s findings come only through dev tools such as `webpack-dev-server`, so they drop out. Without the flag, `blast exposure` tags those rows "(dev only)".

## Commands in full

This is a summary, not every option. Run `blast COMMAND --help` for the rest.

| Command | What it does |
|---|---|
| `blast scan PATH...` | Loads lockfiles into the graph. It replaces a project and removes packages nothing reaches. It refuses a `--name` that would drop part of a multi-directory project or claim a lockfile another project owns, and it skips a directory that belongs to a multi-directory project. `--python` and `--platform` set the target for `requirements.txt` markers. A rescan of one lockfile re-reads the project's other lockfiles, and is refused if one has gone. |
| `blast advisories load/sync` | Loads the bundled snapshot, or refreshes from osv.dev. |
| `blast exposure` | Lists which advisories reach which project in the loaded graph, and through which chain. `--prod-only` leaves out what only dev dependencies pull in. |
| `blast fix` | Prints the greedy upgrade plan. Text mode shows 40 steps by default (`--limit`); `blast fix --json` returns the full plan. It reports `own`, `downstream` and `no fix available` separately, and names a project that already runs a clean newer version. `--prod-only` plans for production paths only. |
| `blast drill [ECO:]PKG[@VER]` | The incident drill. Treats a package as compromised, with no advisory needed, and lists every project that reaches it, with the shortest chain and the number of hops. |
| `blast spof` | Ranks packages by a score. Each project adds 1 / (1 + hops to its nearest copy), so a package that projects use directly or close by can rank above one that more projects reach deep down. It counts concentration only, not maintainers. |
| `blast shared` | Lists vulnerable package versions that several projects reach. |
| `blast cypher` | Prints the seven main traversal and lookup queries. It does not list the advisory read behind `fix` or the writes in `ingest.py` and `advisories.py`. |
| `blast why PKG[@VER]` | Prints one shortest chain per project and package version. Chains are followed for up to 64 hops from a direct dependency. `blast exposure` shows one row per project, advisory and package. |
| `blast check PKG[@VER]` | Shows the blast radius before a change: advisories, dependents, and a candidate version to move to. |
| `blast diff OLD NEW` | Compares two lockfiles against the loaded advisories. Without `--fail-on-new` a finished comparison exits 0, even if the check is incomplete. With `--fail-on-new`, a confirmed new finding exits 1 and takes precedence. Otherwise it exits 2 when the check is incomplete: requirement lines without an exact pin, a candidate version the feed never covered, a target marker Blast cannot place, or an npm workspace lockfile. With or without the flag, it exits 2 when no advisory feed is loaded, an input is missing or invalid, or `--sync` cannot reach osv.dev. `--sync` also writes the answers back into the chosen store. `--python` and `--platform` set the target for `requirements.txt` markers. |
| `blast viz` | Writes a self-contained HTML page with three tabs: Blast radius, All chains and Incident drill. Incident drill offers the 12 packages ranked highest by `blast spof`, plus the `braces` example when it is not among them. The fix plan is in the page. |
| `blast query CYPHER` | Runs read-only Cypher on a file-backed store. |
| `blast mcp` | Starts the MCP server over stdio. `--read-only` leaves out `scan_lockfile`. |

## Advisory coverage and `diff --sync`

`advisories sync` only asks about versions the store holds. A candidate lockfile can contain versions the feed never covered, so `blast diff` and the MCP gate say "inconclusive" for them, and `--fail-on-new` exits with 2 instead of passing. A confirmed new finding still exits with 1: exit 2 applies when the comparison is incomplete and no new finding can be confirmed. Run `blast diff OLD NEW --sync` to ask osv.dev about those versions too. That sends their names and versions, and it records the answers in the store you chose. A later full `blast advisories sync` replaces the whole feed with answers for the versions the store holds, so run `diff --sync` again afterwards.

## Stores you build yourself

Stores you build yourself behave differently from the bundled one. `blast scan` keeps lockfiles outside this checkout as absolute paths, which it needs to tell two `api/` repositories apart. `run_cypher` returns stored properties, so a shared `.rl` file, or an MCP session on it, can reveal your directory layout. `list_projects` strips the directories from absolute paths and shows file names only; relative paths, such as the bundled fixtures, are shown as stored. The bundled store holds relative paths only, and a test checks that.

## MCP server details

For Codex, Gemini CLI or any other MCP client, use the command `/ABS/PATH/relate-blast/.venv/bin/blast` with the arguments `["--db", "/ABS/PATH/relate-blast/data/blast.rl", "mcp", "--read-only"]` over stdio.

`exposure_report`, `shared_exposure` and `why_package` return at most 50 rows. `run_cypher` returns 25 by default and 200 at most, and is disabled for in-memory stores, and it trims rows after the engine has returned them. `fix_plan` and `check_blast_radius` return their full result. `check_lockfile_change` reads only, because it compares in an in-memory graph.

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
  3 of 5 projects reach it, all two hops below a direct dependency: admin-portal and webshop through mocha and chokidar,
  legacy-build through webpack-dev-server and chokidar. No project depends on it directly.
```

## Limits in full

- **Matching.** Blast matches advisories by package version. It does not check whether your code reaches the vulnerable function, so "exposed" means a vulnerable version is in the dependency graph. It sees only the advisories that are loaded. A version that was never queried against OSV can hide an advisory.
- **Depth.** Chains are followed for up to 64 hops, counted from a direct dependency, so "reaches" means reachable within that depth.
- **Fix plan.** The plan is a heuristic, not a minimal set. "Downstream" counts depend on a new release dropping the vulnerable dependency, which Blast does not verify. A newer advisory can reopen a recommended version later. A "seen clean in" note means one project resolved that version without a loaded advisory; another project may resolve different versions under it.
- **Dev and production.** Only npm `devDependencies` and uv dev groups count as dev. Poetry groups, `requirements.txt` and Cargo dependencies always count as production, so `--prod-only` can keep more than it needs to, but it does not hide production findings.
- **Diff.** `blast diff` compares two lockfiles, not a single upgrade. It checks each OS and Python minor version on its own. It is also inconclusive when the platform of a package may have changed in a way it cannot see (an npm `os` or `cpu` field, a Poetry marker, a uv `requires-python` change, a pin for an older Python only), when a dependency already in both files moves to another install group or asks for other extras (from dev to production, say), when a dependency chain is 64 steps deep or more, or when either file has lines without an exact pin. A missing input file exits 2, not 1. If a `requirements.txt` marker that depends on the CPU or the Python patch version changes, the diff is inconclusive, because it cannot tell those targets apart. Pass the full version, like `--python 3.12.4`, to settle the patch version. The MCP gate also needs a trusted baseline: it compares against the lockfile as it was scanned, and says "inconclusive" if that file has changed since. The sample candidate changes several packages at once, so it is not the plan's single bump.
- **Chains.** `blast why` returns one shortest chain per project and package, not every chain.
- **Lockfile formats.** In `requirements.txt`, a pin whose marker is false is treated as not installed. Markers are evaluated for the target you give with `--python` (3.12 or 3.12.4) and `--platform` (linux, darwin or win32). Anything you leave out counts as possible, so the gate fails closed: a pin that could apply on some target is kept. `uv.lock` environment markers are ignored, so Blast combines every locked branch and a package installed on one platform only still counts. Poetry edges link to every locked version of a dependency name, because constraints are not evaluated. Cargo identity ignores the registry or git source. npm workspaces are ignored, though peer dependencies are followed. uv workspace members are read as roots of the project, so their dependencies show as direct. Extras on a `requirements.txt` line (`foo[security]==1`) are not read, so give Blast the full resolved set, such as pip-compile output. A Poetry lockfile needs its own `pyproject.toml` beside it, in every directory you compare; without one, Blast guesses the roots. `package-lock.json` version 1 is unsupported. A scan that cannot read everything (an npm workspace, local Cargo crates that depend on each other) is saved with a note, and later reports, the viewer and the agent tools repeat it.
- **Versions.** PyPI versions are compared with the `packaging` library (PEP 440), and PyPI names are matched after normalisation. npm and Cargo use a compact comparator, not a full semver implementation, so pre-release edge cases may differ.
- **Viewer.** The radial view offers 14 vulnerable packages, ranked by severity weighted by how many projects and chains reach them, so a critical package with narrow reach can be left out. It draws up to 40 chains for each. The All chains tab has a budget of 120 nodes, so on larger graphs it can omit chains. A note at the bottom of the page says so. The tables list up to eight upgrade steps; the command line shows the full plan.
- **Writes.** Replacing the advisory feed is one transaction. A scan is one too: replacing the project, removing unreachable packages and relinking advisories commit together or not at all.
- **Concurrency.** Relate is a single-process engine. Blast shares the file by opening it per call, which suits agent tool calls but not heavy writing.

## What the tests cover

The tests cover the parsers on real lockfiles, version ranges, path and diamond logic, the fix plan, the diff, shared exposure, the viewer, reopened-advisory targets, no-fix reporting, the MCP read-only guard, the gate's inconclusive cases (workspaces, platform branches, host markers, uncovered versions), PEP 440 ordering, feed-to-viewer escaping, path-query speed on shared chains, and four concurrent processes on one store.

## Relate features used, in detail

The README gives the short version. This is the full list.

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

