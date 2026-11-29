# Blast: the dependency blast-radius graph

> Your lockfiles are a graph. Blast loads them into [Relate](https://relatedb.ai) (Neo4j's embedded graph database), joins them with public advisories, and answers the questions a flat scanner cannot: *through which chain am I exposed, what is the smallest set of upgrades that clears the most, and does this change make things worse?* A CLI, an HTML viewer and an MCP server let you, and your coding agent, ask before touching a dependency.

![Exposure graph](docs/viewer.png)

Built for the Relate by Neo4j Hackathon. No LLM, no API key, no server: `pip install`, run, done. Real lockfiles (npm, uv, Cargo) and real OSV advisories are bundled so everything below works offline.

## Use case

Intended user: a developer (or a coding agent acting for one) who owns several projects across ecosystems. A scanner tells you "lodash 4.17.15 is vulnerable". It does not tell you that the same package reaches `webshop` twice (directly and through `mocha > yargs-unparser`), that the batch upgrade you were about to merge (axios 0.21 to 1.6, express, jsonwebtoken, lodash) introduces nearly twice as many new advisories as it resolves, or which three bumps clear 65 percent of everything. Those are graph questions: shared nodes, diamonds, variable-length paths.

What connects to what:

```
(Project)-[:DIRECT {dev}]->(Package)-[:DEPENDS_ON]->(Package)<-[:AFFECTS {fixed}]-(Advisory)
```

## How it uses Relate

- **Mode: single file** (`data/blast.rl`, committed, 0.4 MB). Why: one store per workspace that you can copy, commit, diff in CI and hand to an agent; no server to run. Relate holds an exclusive lock while a store is open, so Blast opens it per call (about 4 ms) and retries briefly, which lets several agents and CLIs share the file safely (tested with 4 concurrent processes).
- **What the graph models:** 4 projects, 314 package versions, 1130 project-scoped dependency edges, 152 advisories, 142 advisory-to-package matches in the demo store.
- **Cypher 25 features used:** variable-length paths `[:DEPENDS_ON*0..20]` walked backwards from a selective advisory node, `nodes(path)`, parameterised `UNWIND ... MERGE` batch loads, range indexes, list comprehensions, `OPTIONAL MATCH` with `collect`.
- **Python binding** (`pip install relate-db`), `read_only=True` opens for the MCP query tool (Relate itself rejects writes), single `.rl` store.
- Inspect the store yourself: the exact exposure query is printed in the viewer, `blast query "MATCH ..."` runs raw Cypher, or open `data/blast.rl` with the `relate` CLI.

## Quickstart (clean machine: Python 3.11+, no other dependencies)

```bash
git clone https://github.com/jaimejarauta/relate-blast && cd relate-blast
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

blast stats                       # what is in data/blast.rl
blast exposure --min-severity HIGH --limit 12
blast fix --limit 6               # smallest set of upgrades that clears the most
blast why lodash                  # why is it in my projects?
blast check qs                    # before you change a dependency
blast diff examples/webshop/package-lock.json examples/webshop-next/package-lock.json
blast viz -o blast.html && open blast.html     # interactive graph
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
147 exposures over 168 dependency paths. Greedy plan:
 1. pillow@9.5.0 -> >= 13.0.0  [vulnerable package]  clears 55 (CRITICAL) in ml-api  | cumulative 55/147
 2. axios@1.6.0 -> >= 1.20.0  [vulnerable package]  clears 27 (HIGH) in webshop-next  | cumulative 82/147
 3. requests@2.25.1 -> >= 2.33.0  [vulnerable package]  clears 13 (HIGH) in ml-api  | cumulative 95/147
 4. express@4.17.1 -> >= 4.20.0  [vulnerable package]  clears 13 (HIGH) in webshop  | cumulative 108/147

$ blast diff examples/webshop/package-lock.json examples/webshop-next/package-lock.json
  introduced: 28   resolved: 15   unchanged: 13        # batch upgrade (axios 0.21 -> 1.6 dominates) trades old advisories for newer ones
```

(Advisory data is a live OSV snapshot taken 2026-11-29; counts in your run match the committed snapshot.)

## Commands

| Command | Question it answers |
|---|---|
| `blast scan PATH...` | ingest lockfiles into the graph (replaces a project, prunes unreachable packages) |
| `blast advisories load/sync` | load the bundled snapshot or refresh from osv.dev |
| `blast exposure` | which advisories reach which project, via which dependency chain |
| `blast fix` | greedy set cover: fewest upgrades that clear the most exposure. A package only counts if it sits on **every** path to the vulnerable version |
| `blast why PKG[@VER]` | shortest chain from each project to a package |
| `blast check PKG[@VER]` | pre-change blast radius: advisories, who depends on it, version to move to |
| `blast diff OLD NEW` | exposure introduced / resolved between two lockfiles (`--fail-on-new` for CI) |
| `blast viz` | self-contained HTML graph with click-to-trace paths and the fix plan |
| `blast query CYPHER` | raw Cypher |

## MCP server for coding agents

```bash
claude mcp add blast -- /ABS/PATH/relate-blast/.venv/bin/blast --db /ABS/PATH/relate-blast/data/blast.rl mcp
```

Codex / Gemini CLI / any MCP client: command `/ABS/PATH/.venv/bin/blast`, args `["--db", "/ABS/PATH/data/blast.rl", "mcp"]` (stdio). Tools: `list_projects`, `exposure_report`, `fix_plan`, `check_blast_radius`, `why_package`, `scan_lockfile`, `run_cypher` (read-only, enforced by Relate's read-only open). Answers are JSON with row caps and hints, so agents do not drown in output. Try: "Before you bump qs, check its blast radius."

## Where the data lives

- `data/blast.rl`: the persistent Relate store (committed). 
- `data/osv-snapshot.json`: advisory feed used to build it (OSV.dev records for the packages in `examples/`; GHSA data is CC-BY-4.0, RUSTSEC CC0, PYSEC under OSV terms).
- `examples/`: real lockfiles generated with `npm`, `uv`, `cargo` from deliberately old dependency pins.

## Tests

```bash
pip install -e '.[dev]' && pytest -q      # 20 tests: parsers on real lockfiles, version ranges, path/diamond logic, fix plan, diff, MCP read-only guard, 4 concurrent processes on one store
```

## Limits (honest list)

- Version comparison is a compact comparator, not a full semver/PEP 440 implementation (pre-release edge cases may differ). Peer dependencies and npm workspaces are ignored; `package-lock.json` v1 is unsupported.
- Poetry edges link to every locked version of a dependency name (constraints are not evaluated); Cargo identity ignores the registry/git source. Chains deeper than 64 edges are not followed. Writes are not wrapped in one explicit transaction (one write session per command).
- Advisories are matched by package version only, not by reachability of the vulnerable function, so "exposed" means "a vulnerable version is in the dependency graph".
- The fix plan is a heuristic: bumping a transitive parent clears the exposure only if its new release stops pulling the vulnerable version; the report says which role each step has.
- Relate is a single-process engine; Blast shares the file by open-per-call locking, which suits agent tool calls but not high-write workloads.

## AI and third-party disclosure

Written with Claude Code (Claude) during the contest period; idea selection reviewed with Gemini. Third-party: `relate-db` (Relate, Apache-2.0), `mcp` Python SDK (MIT), OSV.dev advisory data. The project was started on 2026-11-29; no earlier code is reused. Relate name is used only to identify the product.

MIT licensed, see `LICENSE`.
