# Devpost submission fields (copy/paste)

**Project title:** Blast: the dependency blast-radius graph

**Tagline (short):** Your lockfiles are a graph. See the chains you are exposed through across all your repos, get a greedy upgrade plan that shows which few bumps would cover the most exposure, and let your coding agent check before it changes a dependency.

**Challenge / category:** none (open-ended; "Context, connected")

**Built with (tags):** relate, neo4j, cypher, python, mcp, osv, claude-code

**Try it out links:** GitHub repo (public, topic `relate`): https://github.com/jaimejarauta/relate-blast . Demo video: <YouTube/Vimeo URL>.

## Project description (paste)

### Inspiration
Vulnerability scanners print flat lists. But dependency risk is a graph problem: the same package sits behind several of your direct dependencies, across several projects, and an upgrade can fix one chain while opening another. Relate, an embedded graph database that lives inside the app, is the right tool to ask those questions locally, with no server and no signup.

### What it does
Blast parses real lockfiles (npm, uv, poetry, Cargo, pinned requirements) into a Relate graph, `(Project)-[:DIRECT]->(Package)-[:DEPENDS_ON]->(Package)<-[:AFFECTS]-(Advisory)`, and joins them with public OSV advisories. It does not try to out-detect `npm audit`, `pip-audit` or Dependabot (it uses the same public data). It keeps every project's graph in one Relate file, so the questions those tools cannot answer become Cypher queries:
- **path explanation (`why`, `exposure`)**: the full chain per project, e.g. `legacy-build -> webpack-dev-server -> http-proxy-middleware -> micromatch -> snapdragon -> source-map-resolve -> decode-uri-component`, from variable-length Cypher paths walked backwards from the advisory;
- **greedy upgrade plan (`fix`)**: a heuristic set cover (not a proven minimum) over those paths where a package only counts if it sits on every returned path to the vulnerable version. In this snapshot the plan's first four steps potentially cover 142 of 208 exposures (68 percent), e.g. `webpack-dev-server` to 5.2.6 covers 46 if the new release drops its old children. Exposures with no released fix are reported separately ("no fix available"), and a target version that another advisory reopens is skipped or flagged;
- **cross-project shared exposure (`shared`)**: two demo repos, `webshop` and `admin-portal`, both pin `express@4.17.1` and `lodash@4.17.15` (with `legacy-build` also on lodash). Each is one graph node reached from several projects, so two candidate upgrades (express 26, lodash 15) could address 41 exposures across three repos, conditional on the new express release dropping the vulnerable children (a per-project scanner reports them once per repo); 12 vulnerable package versions are shared in total;
- **what-if diff (`diff`)**: load a hypothetical lockfile into a throw-away in-memory Relate graph and compare exposure before merging; our demo batch upgrade resolves 15 advisories and introduces 28 more advisories, per the loaded feed (which includes the candidate lockfile's versions), with a CI exit code;
- **interactive blast-radius view (`viz`)**: a self-contained offline HTML page with the vulnerable package in the centre, dependent chains fanning out ring by ring to the projects, a severity colour scale and click-to-show upgrade path;
- **MCP server**: eight tools so Claude Code, Codex or Gemini CLI check blast radius before editing dependencies, with read-only Cypher enforced by Relate's read-only open.
`blast cypher` prints the analysis queries Blast runs (the graph reads), and the README shows them.

### How we built it with Relate
Single-file mode (`data/blast.rl`, committed and inspectable). Relate holds an exclusive lock per open store, so Blast opens the file per call (about 4 ms) with a short retry; several agent processes share one graph safely (tested with 4 concurrent processes). Cypher 25 features: variable-length paths, `nodes(path)`, `UNWIND ... MERGE` batch loads, range indexes, `OPTIONAL MATCH` with `collect`. Python binding `relate-db`, MCP Python SDK. No LLM and no API key are needed, so judges can run everything offline.

### Challenges
Relate's single-process model (solved with open-per-call locking); resolving npm's nested `node_modules` and uv's multi-version packages into correct dependency edges; making the fix plan honest (a node covers an exposure only if it is on every path; advisories with no released fix are reported separately; a recommended version is rechecked because an advisory can reopen it).

### Accomplishments
Real lockfiles (no application code) generated with npm/uv/cargo for five demo projects, a real OSV snapshot, 34 passing tests, a rebuild-from-scratch command that reproduces the committed store, and an agent-ready MCP surface.

### What we learned
An embedded graph removes the usual friction: the whole analysis is one file that can be committed, diffed in CI and handed to an agent.

### What's next
npm workspaces and peer deps, reachability-aware matching, SBOM (CycloneDX) import, a GitHub Action around `blast diff --fail-on-new`.

## Relate capabilities / third-party / AI tools statement (required)
- Relate capabilities: embedded Python binding (`relate-db` 1.4.0), single-file store, Relate's Cypher engine (variable-length paths, UNWIND/MERGE, indexes), read-only open. Relate's own MCP server is not used; Blast ships its own domain-specific MCP server on top.
- Third party: `mcp` Python SDK (MIT), OSV.dev advisory data (GHSA CC-BY-4.0, RUSTSEC CC0), npm/uv/cargo used only to generate the example lockfiles.
- AI tools: Claude Code (Claude) wrote most of the code and docs under the owner's direction; Gemini was consulted to compare ideas. No LLM is used at runtime. No API keys are needed or committed.
- Project started 2026-11-29 (inside the contest period). No pre-existing code reused.

## Screenshots to upload
`docs/shots/01-blast-radius.png`, `docs/shots/02-upgrade-path.png`, `docs/shots/03-shared-lodash.png`, terminal capture of `blast fix`, and the MCP `check_blast_radius` call in Claude Code.
