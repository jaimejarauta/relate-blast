# Devpost submission fields (copy/paste)

**Project title:** Blast

**Tagline (short):** Trace vulnerable dependencies across all your projects and compare advisory exposure before merging a lockfile change.

**Challenge / category:** none (open-ended; "Context, connected")

**Built with (tags):** relate, neo4j, cypher, python, mcp, osv, claude-code

**Try it out links:** GitHub repo (public, topic `relate`): https://github.com/jaimejarauta/relate-blast . Demo video: https://youtu.be/bHxlvTSl5RU.

## Project description (paste)

### Inspiration
Scanners such as `npm audit` work one project at a time. But dependency risk across a workspace is a graph problem: the same package version sits behind several direct dependencies in several projects, and an upgrade can fix one chain while opening another. Relate, an embedded graph database that lives inside the app, is the right tool to ask those questions locally, with no server and no signup.

### What it does
Blast parses real lockfiles (npm, uv, poetry, Cargo, pinned requirements) into a Relate graph, `(Project)-[:DIRECT]->(Package)-[:DEPENDS_ON]->(Package)<-[:AFFECTS]-(Advisory)`, and joins them with public OSV advisories. It does not try to out-detect `npm audit`, `pip-audit` or Dependabot (it uses overlapping public data; `npm audit` already prints dependency paths for one project). It keeps every project's graph in one Relate file, so the cross-project questions become Cypher queries:
- **cross-project shared exposure (`shared`)**: two demo repos, `webshop` and `admin-portal`, both pin `express@4.17.1` and `lodash@4.17.15` (with `legacy-build` also on lodash). Each is one graph node reached from several projects, so two candidate upgrades (express 26, lodash 15) could address 41 exposures across three repos, conditional on the new express release dropping the vulnerable children. 12 vulnerable package versions are shared across the demo workspace;
- **shortest dependency chain (`why`, `exposure`)**: `why` gives one shortest chain per project and package version; `exposure` lists one row per project, advisory and package, e.g. `legacy-build -> webpack-dev-server -> http-proxy-middleware -> micromatch -> snapdragon -> source-map-resolve -> decode-uri-component`, from variable-length Cypher paths walked backwards from the advisory;
- **greedy upgrade plan (`fix`)**: a heuristic set cover (not a proven minimum) over those paths where a package only counts if it sits on every returned path to the vulnerable version. In this snapshot the plan's first four steps potentially cover 142 of 208 exposures (68 percent), e.g. `webpack-dev-server` to 5.2.6 covers 46 if the new release drops its old children. Exposures with no released fix are reported separately ("no fix available"), and a target version that another advisory reopens is skipped or flagged;
- **candidate-lockfile diff (`diff`)**: load a candidate lockfile into a throw-away in-memory Relate graph and compare it with the current one before merging. Our demo candidate changes several packages at once (including axios, express and lodash at versions other than the plan's): it removes 23 affected-version findings (8 of those advisory and package pairs remain at other versions) and introduces 36 more in the loaded feed (per advisory, package and version; 27 of the 36 are axios), which includes the candidate's versions. A swap to another affected version counts as introduced plus resolved, so the CI exit code (`--fail-on-new`) fails on any new affected version; it sees only the loaded feed;
- **interactive blast-radius view (`viz`)**: a self-contained offline HTML page with the vulnerable package in the centre, dependent chains fanning out ring by ring to the projects, a severity colour scale and click-to-show upgrade path;
- **MCP server**: eight tools (seven with `blast mcp --read-only`, which leaves out the one tool that scans lockfiles and is what we point judges at) so Claude Code, Codex or Gemini CLI check blast radius before editing dependencies, with read-only Cypher enforced by Relate's read-only open.
`blast cypher` prints the five main traversal and lookup queries, and the README shows them.

### How we built it with Relate
Single-file mode (`data/blast.rl`, committed and inspectable). Blast keeps connections short-lived (open, work, close) and retries on lock contention, so several agent processes share one graph (tested with 4 concurrent processes); an open-plus-close takes about 4 ms on the author's Apple-silicon Mac. Cypher 25 features: variable-length paths, `nodes(path)`, `UNWIND ... MERGE` batch loads, range indexes, `OPTIONAL MATCH` with `collect`. Python binding `relate-db`, MCP Python SDK. No LLM and no API key are needed, so judges can run everything offline.

### Challenges
Relate's single-process model (solved with open-per-call locking); resolving npm's nested `node_modules` and uv's multi-version packages into correct dependency edges; making the fix plan honest (a node covers an exposure only if it is on every path; advisories with no released fix are reported separately; a recommended version is rechecked because an advisory can reopen it).

### Accomplishments
Real lockfiles (no application logic) generated with npm/uv/cargo for five demo projects, a real OSV snapshot, passing tests, a rebuild-from-scratch command that reproduces the committed store, and an agent-ready MCP surface.

### What we learned
An embedded graph removes the usual friction: the whole analysis is one file that can be committed, diffed in CI and handed to an agent.

### What's next
npm workspaces, reachability-aware matching, SBOM (CycloneDX) import, a GitHub Action around `blast diff --fail-on-new`.

## Relate capabilities / third-party / AI tools statement (required)
- Relate capabilities: embedded Python binding (`relate-db` 1.5.0, the version tested; `>=1.5.0,<2`), single-file store, Relate's Cypher engine (variable-length paths, UNWIND/MERGE, indexes), read-only open. Relate's own MCP server is not used; Blast ships its own domain-specific MCP server on top.
- Third party: `mcp` Python SDK (MIT); npm/uv/cargo used only to generate the example lockfiles; Kokoro-82M (Apache-2.0, https://huggingface.co/hexgrad/Kokoro-82M) synthesizes the demo video's narration, locally, and is not part of the runtime.
- Advisory data notice: advisories come from OSV.dev, snapshot 2026-11-29: 224 GitHub Advisory Database records (CC-BY-4.0, https://github.com/github/advisory-database), 1 PyPA record, PYSEC-2023-175 (CC-BY-4.0, https://github.com/pypa/advisory-database), 1 RustSec record, RUSTSEC-2020-0159 (CC0, https://github.com/rustsec/advisory-db). Blast flattens each record to one per affected package (id, aliases, severity, summary, version ranges), skips informational RustSec notices, and merges records that share an id or alias (a GHSA and its PYSEC or CVE twin) under one id, keeping the others as aliases. Details and links to each licence: `data/NOTICE.md`. The MIT licence covers Blast's own code only; the data keeps its upstream licences.
- AI tools: Claude Code (Claude) wrote most of the code and docs under the owner's direction; Gemini was consulted to compare ideas; Kokoro-82M (a text-to-speech model) voices the demo video. No LLM is used at runtime. No API keys are needed or committed.
- Project started 2026-11-29 (inside the contest period). No pre-existing code reused.

## Try it (paste into the description)
```bash
git clone https://github.com/jaimejarauta/relate-blast && cd relate-blast
uv sync --frozen && . .venv/bin/activate   # locked install (macOS/Linux); tested: Python 3.12, relate-db 1.5.0, mcp 1.30.0. Without uv: python3 -m venv .venv && . .venv/bin/activate && pip install -e .
# run from the repo root
blast shared                    # first command: vulnerable versions shared across the demo workspace
blast query "MATCH path = (v:Package {id: 'npm:lodash@4.17.15'})<-[:DEPENDS_ON*0..64]-(d:Package)<-[:DIRECT]-(pr:Project) WHERE all(r IN relationships(path) WHERE type(r) <> 'DEPENDS_ON' OR r.project = pr.name) RETURN DISTINCT pr.name AS project ORDER BY project"   # the three projects that reach the one lodash node
blast fix --limit 4             # upgrade plan
blast --db demo-rebuild.rl demo # rebuild the graph from the bundled lockfiles into a fresh file
```
The committed store (`data/blast.rl`) is built and offline. Scan your own projects into your own file (`blast --db my.rl scan DIR`), not into the committed one. The only network call is `blast advisories sync`, which sends the ecosystem, name and version of each stored package to osv.dev; a store built from your scans holds absolute paths of those lockfiles, which `run_cypher` can return, so do not share it.

## Screenshots to upload
`docs/shots/01-blast-radius.png`, `docs/shots/02-upgrade-path.png`, `docs/shots/03-shared-lodash.png`, terminal capture of `blast fix`, and the MCP `check_blast_radius` call in Claude Code.
