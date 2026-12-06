# Devpost submission fields (copy/paste)

**Project title:** Blast

**Tagline (short):** See which of your projects a bad package reaches, before you change anything.

**Challenge / category:** none (open-ended; "Context, connected")

**Built with (tags):** relate, neo4j, cypher, python, mcp, osv

**Try it out links:** GitHub repo (public, topic `relate`): https://github.com/jaimejarauta/relate-blast. Demo video: https://youtu.be/efcIhFDaz5E.

## Project description (paste)

Say `braces` is compromised tomorrow. Which of your projects does it reach, and through what? `blast drill npm:braces` answers in one command, before any advisory exists.

### Inspiration
If you keep several projects, the useful security questions cover all of them. Which of my projects does this flaw reach? Which upgrade would help most? Will this lockfile change make things worse? These are questions about connections, so a graph database fits. Relate runs inside the application as a single file, with no server and no signup.

### What it does
In the demo, with `blast drill npm:braces`, three of the five projects reach it, all two levels down, and Blast prints the shortest chain for each.

To do that, Blast loads the lockfiles you have (npm, uv, Poetry, pinned `requirements.txt` and Cargo) into one local graph. A lockfile is the file that pins every package version a project installs. The graph is one Relate file, joined with public advisory data from OSV. Projects depend on packages, packages depend on other packages, and advisories affect package versions. We call a vulnerable version that sits anywhere in a project's dependency graph an exposure. The upgrade plan counts the same advisory on the same package version once for each project it affects, so "two thirds of all exposures" below means two thirds of those per-project counts.

Scanners such as `npm audit`, `pip-audit` and Dependabot work one project at a time, and servers such as GUAC and Dependency-Track need SBOMs and a running service. Blast needs neither. It does not find more flaws than those tools, because its advisory data overlaps with theirs and it matches by package version.

- **Which upgrades matter most?** The plan suggests upgrades that could fix the most serious problems first. In the demo, the first four steps could clear about two thirds of all exposures. A parent package only clears what sits below it if its new release drops the vulnerable dependency, and Blast cannot check that, or whether a project can install the suggested version. (`blast fix`)
- **Does a lockfile change make things worse?** Blast compares a candidate lockfile with the current one. The demo candidate removes some findings and adds more, most of them in `axios`. With `--fail-on-new` the command exits with an error when a new affected version appears, so CI can block the change. It says "inconclusive" when it cannot check everything, for example when the candidate holds versions the advisory feed never covered or an npm workspace it cannot read. `--sync` asks osv.dev about those versions and saves the answers in the store you chose.
- **Can a coding agent ask first?** An MCP server lets an agent run the drill, check a package, or ask for a pass or fail on a candidate lockfile before it commits. We point judges at its read-only mode, which cannot change the store.

The command line also answers which projects share a vulnerable package (`blast shared`), why a project is exposed (`blast why`), and which packages are most concentrated (`blast spof`). `blast viz` writes an offline page that shows the answers as a picture.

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
- Third party: the `mcp` Python SDK (MIT) and `packaging` (Apache-2.0 or BSD). npm, uv and cargo were used only to generate the example lockfiles. Kokoro-82M (Apache-2.0, https://huggingface.co/hexgrad/Kokoro-82M) voices the demo video locally and is not part of the runtime. Music in the demo video: "Blip Stream" by Kevin MacLeod (incompetech.com), licensed under CC BY 4.0 (http://creativecommons.org/licenses/by/4.0/).
- Advisory data notice: advisories come from OSV.dev (snapshot 2026-11-29): GitHub Advisory Database records (CC-BY-4.0), one PyPA record (CC-BY-4.0) and one RustSec record (CC0). The record counts, links and what Blast changes are in `data/NOTICE.md` (https://github.com/jaimejarauta/relate-blast/blob/main/data/NOTICE.md). The MIT licence covers Blast's own code only. The data keeps its upstream licences.
- AI tools: AI coding assistants helped write the code and docs and compare ideas, under the author's direction; Kokoro-82M (a text-to-speech model) voices the demo video. No LLM is used at runtime. No API keys are needed or committed.
- Project started 2026-11-29, inside the contest period. No earlier code is reused.

## Try it (paste into the description)
Run these from a fresh clone. The comments show what you should see.

```bash
git clone https://github.com/jaimejarauta/relate-blast && cd relate-blast
uv sync --frozen && . .venv/bin/activate   # locked install for macOS/Linux; tested with Python 3.12, relate-db 1.5.0, mcp 1.30.0
# without uv: python3 -m venv .venv && . .venv/bin/activate && pip install -e .
blast drill npm:braces          # three of the five projects reach it, none directly
blast shared                    # the vulnerable versions that several projects share
blast fix --limit 4             # the first upgrade steps; they could clear most exposures if the new releases drop the vulnerable dependencies
blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json   # what the candidate lockfile adds and removes
blast --db demo-rebuild.rl demo # rebuild the graph from the bundled lockfiles into a fresh file
```

The committed store, `data/blast.rl`, is already built and works offline. Scan your own projects into your own file with `blast --db my.rl scan DIR`, not into the committed one. The only network calls are `blast advisories sync`, which sends the ecosystem, name and version of each stored package to osv.dev, and `blast diff --sync`, which sends the candidate versions the feed has not checked yet. A store built from your own scans holds the absolute paths of your lockfiles, and `run_cypher` can return them, so do not share it.

## Screenshots to upload
`docs/shots/01-blast-radius.png`, `docs/shots/02-upgrade-path.png`, `docs/shots/03-shared-lodash.png`, `docs/shots/04-incident-drill.png`, a terminal capture of `blast fix`, and the MCP `check_blast_radius` call in an MCP client.
