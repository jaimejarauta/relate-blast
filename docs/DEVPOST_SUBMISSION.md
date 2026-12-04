# Devpost submission fields (copy/paste)

**Project title:** Blast

**Tagline (short):** See which of your projects a bad package reaches, before you change anything.

**Challenge / category:** none (open-ended; "Context, connected")

**Built with (tags):** relate, neo4j, cypher, python, mcp, osv

**Try it out links:** GitHub repo (public, topic `relate`): https://github.com/jaimejarauta/relate-blast . Demo video: https://youtu.be/efcIhFDaz5E.

## Project description (paste)

### Inspiration
Vulnerability scanners such as `npm audit` look at one project at a time. If you keep several projects, the useful questions cover all of them. Which of my projects does this flaw reach? Which upgrade would help most? Will this lockfile change make things worse? These are questions about connections, so a graph database fits. Relate runs inside the application as a single file, with no server and no signup.

### What it does
Blast loads every lockfile you own into one local graph, so you can see which projects a bad package reaches before you change anything. A lockfile is the file that pins every package version a project installs. The graph is one Relate file, joined with public advisory data from OSV. Projects depend on packages, packages depend on other packages, and advisories affect package versions. We call a vulnerable version that sits anywhere in a project's dependency graph an exposure.

Scanners such as `npm audit`, `pip-audit` and Dependabot work one project at a time. Servers such as GUAC and Dependency-Track look across projects, but they need SBOMs and a running service. Blast needs neither, and it can answer "what if this package were compromised tomorrow?" before any advisory exists. It does not find more flaws than those tools: its advisory data overlaps with theirs, and it matches by package version.

It answers the questions that need every project in one place.

- **What if this package were compromised?** `blast drill npm:braces` lists every project that reaches `braces`, direct or transitive, with the shortest chain. In the demo, three of the five projects reach it, all two levels down, and none depends on it directly. No advisory is needed, so you can run it the day a package is reported hijacked. (`blast drill`)
- **Which projects share a vulnerable package?** In the demo, one `lodash` version is reached by three of the five projects, and one `express` version by two. Twelve vulnerable versions are shared in total. (`blast shared`)
- **Why is a project exposed?** Blast prints the shortest chain, for example `legacy-build -> webpack-dev-server -> ... -> decode-uri-component`, five dependencies deep. (`blast why`)
- **Which upgrades matter most?** A greedy plan ranks upgrades by how many exposures they could clear. In the demo, the first four steps could clear about two thirds of all exposures. A parent package only clears what sits below it if its new release drops the vulnerable dependency, and Blast cannot check that. (`blast fix`)
- **Does a lockfile change make things worse?** Blast compares a candidate lockfile with the current one. The demo candidate removes 23 findings and adds 36, mostly in `axios`. A finding is one advisory on one package version. In eight of the 23 removals, the same advisory still affects the package at another version. With `--fail-on-new` the command exits with an error when any new affected version appears, so CI can block the change.
- **Can a coding agent ask first?** An MCP server lets an agent run the drill, check a package, or ask for a pass or fail on a candidate lockfile before it commits. We point judges at its read-only mode, which cannot change the store.
- **What is concentrated?** `blast spof` ranks the packages that the most projects reach, nearest first. It counts package concentration only, not maintainers.
- **What does it look like?** `blast viz` writes an offline page with the vulnerable package in the middle and the chains to your projects around it. Its Incident drill tab ripples out from any package you pick, hop by hop, to the projects that reach it.

Blast knows only the advisories it has loaded, and it matches by version, not by whether your code calls the vulnerable function. Its upgrade targets are advisory-reported versions, re-checked against every loaded advisory for that package.

### How we built it with Relate
Everything lives in one Relate file, `data/blast.rl`, committed to the repository. Exposure, chains, sharing and the upgrade plan start from Cypher paths that walk backwards from an advisory, so the search begins at a few nodes rather than the whole graph. Each dependency edge records its project, so one project's `node_modules` tree cannot leak into another. Blast keeps each connection short, opening the file, working and closing it, and retries if another process holds the file. Four processes shared one file in our tests. No language model, API key or server is needed, so judges can run everything offline.

### Challenges
Turning npm's nested `node_modules` and uv's multi-version packages into correct dependency edges. Keeping the upgrade plan honest: a package counts only if it sits on every path to the vulnerable version, exposures with no released fix are listed separately, and a suggested version is re-checked because another advisory can reopen it.

### Accomplishments
Five demo projects built from real lockfiles, a real advisory snapshot, a test suite, a command that rebuilds the committed store, and an MCP server ready for agents.

### What we learned
An embedded graph removes the usual friction. The whole analysis is one file that you can commit, diff in CI and hand to an agent.

### What's next
npm workspaces, matching by reachability, SBOM (CycloneDX) import, and a GitHub Action around `blast diff --fail-on-new`.

## Relate capabilities / third-party / AI tools statement (required)
- Relate capabilities: the embedded Python binding (`relate-db` 1.5.0, the version we tested; `>=1.5.0,<2`), a single-file store, Relate's Cypher engine (variable-length paths, `UNWIND`/`MERGE`, indexes) and its read-only open. Blast does not use Relate's own MCP server. It ships its own, built for dependency questions.
- Third party: the `mcp` Python SDK (MIT). npm, uv and cargo were used only to generate the example lockfiles. Kokoro-82M (Apache-2.0, https://huggingface.co/hexgrad/Kokoro-82M) voices the demo video locally and is not part of the runtime.
- Advisory data notice: advisories come from OSV.dev, snapshot 2026-11-29. The snapshot holds 224 GitHub Advisory Database records (CC-BY-4.0, https://github.com/github/advisory-database), one PyPA record, PYSEC-2023-175 (CC-BY-4.0, https://github.com/pypa/advisory-database), and one RustSec record, RUSTSEC-2020-0159 (CC0, https://github.com/rustsec/advisory-db). Blast keeps one record per affected package (id, aliases, severity, summary, version ranges), skips informational RustSec notices, and merges records that share an id or alias, such as a GHSA and its PYSEC or CVE twin, under one id. Licences and links are in `data/NOTICE.md`. The MIT licence covers Blast's own code only. The data keeps its upstream licences.
- AI tools: AI coding assistants helped write the code and docs and compare ideas, under the author's direction; Kokoro-82M (a text-to-speech model) voices the demo video. No LLM is used at runtime. No API keys are needed or committed.
- Project started 2026-11-29, inside the contest period. No earlier code is reused.

## Try it (paste into the description)
Run these from a fresh clone. The comments show what you should see.

```bash
git clone https://github.com/jaimejarauta/relate-blast && cd relate-blast
uv sync --frozen && . .venv/bin/activate   # locked install for macOS/Linux; tested with Python 3.12, relate-db 1.5.0, mcp 1.30.0
# without uv: python3 -m venv .venv && . .venv/bin/activate && pip install -e .
blast drill npm:braces          # 3 of 5 projects reach it, two hops down, none directly
blast shared                    # 12 vulnerable versions shared by two or more projects; lodash@4.17.15 reaches three of the five
blast fix --limit 4             # 208 exposures; the four steps shown could clear 142 of them, if the new releases drop the vulnerable dependencies
blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json   # 36 introduced, 23 resolved, 5 unchanged
blast query "MATCH path = (v:Package {id: 'npm:lodash@4.17.15'})<-[:DEPENDS_ON*0..64]-(d:Package)<-[:DIRECT]-(pr:Project) WHERE all(r IN relationships(path) WHERE type(r) <> 'DEPENDS_ON' OR r.project = pr.name) RETURN DISTINCT pr.name AS project ORDER BY project"   # admin-portal, legacy-build, webshop
blast --db demo-rebuild.rl demo # rebuild the graph from the bundled lockfiles into a fresh file
```

The committed store, `data/blast.rl`, is already built and works offline. Scan your own projects into your own file with `blast --db my.rl scan DIR`, not into the committed one. The only network call is `blast advisories sync`, which sends the ecosystem, name and version of each stored package to osv.dev. A store built from your own scans holds the absolute paths of your lockfiles, and `run_cypher` can return them, so do not share it.

## Screenshots to upload
`docs/shots/01-blast-radius.png`, `docs/shots/02-upgrade-path.png`, `docs/shots/03-shared-lodash.png`, a terminal capture of `blast fix`, and the MCP `check_blast_radius` call in an MCP client.
