# Devpost submission fields (copy/paste)

**Project title:** Blast

**Tagline (short):** See which of your projects a bad package reaches, before you change anything.

**Challenge / category:** none (open-ended; "Context, connected")

**Built with (tags):** relate, neo4j, cypher, python, mcp, osv

**Try it out links:** GitHub repo (public, topic `relate`): https://github.com/jaimejarauta/relate-blast. Demo video: https://youtu.be/iGBpko4YfHo. Live viewer (no install): https://jaimejarauta.github.io/relate-blast/blast-demo.html.

## Project description (paste)

Say `braces` is compromised tomorrow. Which of your projects does it reach, and through what? `blast drill npm:braces` answers in one command, before any advisory exists.

The demo video shows lodash 4.18.0, the target from the bundled snapshot. Use 4.18.1, which fixes GHSA-f23m-r3pf-42rh. To check an upgrade, run `blast diff OLD NEW --sync --fail-on-new` with the old and upgraded lockfiles; `--sync` only checks versions the store has no coverage for.

### Inspiration
If you keep several projects, the useful security questions cover all of them. Which of my projects does this flaw reach? Which upgrade would help most? Will this lockfile change make things worse? These are questions about connections, so a graph database fits. Relate runs inside the application as a single file, with no server and no signup.

### What it does
In the demo, with `blast drill npm:braces`, three of the five projects reach it, all two hops below a direct dependency, and Blast prints the shortest chain for each.

To do that, Blast loads the lockfiles you have (npm, uv, Poetry, pinned `requirements.txt` and Cargo) into one local graph, joined with public advisory data from OSV. A lockfile pins every package version a project installs. We call one advisory that reaches one project through one package version an exposure.

Blast needs no SBOMs and no server, and it answers questions across all your projects at once. Scanners such as `npm audit`, `pip-audit` and Dependabot work one project at a time. Blast does not find more flaws than they do: its advisory data overlaps with theirs and it matches by package version.

- **Which upgrades matter most?** `blast fix` suggests the upgrades that could clear the most serious problems first. In the demo, four steps could clear about two thirds of all exposures. It also uses the other projects as evidence: `legacy-build` already runs `express@4.22.3` with no advisory matches under it in the loaded snapshot, so the plan says so next to the express step. `--prod-only` leaves out what only dev tools pull in. Blast cannot check that a new release drops a vulnerable dependency, or that a project can install it, and says so.
- **Does a lockfile change make things worse?** `blast diff` compares a candidate lockfile with the current one. The demo candidate removes 23 findings and adds 36, most of them in `axios`. With `--fail-on-new` a confirmed new finding exits 1 and an incomplete check exits 2, with the new finding taking precedence, so CI can block the change. Without the flag it exits 0. When it cannot check everything, such as versions the advisory feed never covered, it says "inconclusive" instead of passing.
- **Can a coding agent ask first?** An MCP server lets an agent run the drill, check a package, or ask about a candidate lockfile before it commits. The answer is pass, fail or inconclusive. We point judges at its read-only mode, which cannot change the store.

The command line also answers which projects share a vulnerable package (`blast shared`), why a project is exposed (`blast why`), and which packages are most concentrated (`blast spof`). `blast viz` writes an offline page that shows the answers as a picture.

Blast knows only the advisories it has loaded, and it matches by version, not by whether your code calls the vulnerable function. Its upgrade targets are advisory-reported versions, re-checked against every loaded advisory for that package.

### How we built it with Relate
The graph lives in one Relate file, `data/blast.rl`, committed to the repository. Exposure, sharing and the upgrade plan start from Cypher paths that walk backwards from an advisory, so the search begins at a few nodes rather than the whole graph. `blast why` starts from the named package. The drill uses Cypher 25's `SHORTEST 1` path pattern, so Relate returns one shortest chain per project without listing every parallel path. Each dependency edge records its project, so one project's `node_modules` tree cannot leak into another. No language model, API key or server is needed, so judges can run everything offline.

### Challenges
Turning npm's nested `node_modules` and uv's multi-version packages into correct dependency edges. Keeping the upgrade plan honest: a package counts only if it sits on every path to the vulnerable version, exposures with no released fix are listed separately, and a suggested version is re-checked because another advisory can reopen it.

### Accomplishments
Five demo projects built from real lockfiles, a real advisory snapshot, a test suite, a command that rebuilds the committed store, and an MCP server ready for agents.

### What we learned
An embedded graph removes the usual friction. The whole analysis is one file that you can commit, diff in CI and hand to an agent.

### What's next
npm workspaces, matching by reachability, SBOM (CycloneDX) import, and a GitHub Action around `blast diff --fail-on-new`.

## Relate capabilities / third-party / AI tools statement (required)
- Relate (Apache-2.0) capabilities: the embedded Python binding (`relate-db` 1.5.0, the version we tested; `>=1.5.0,<2`), a single-file store, Relate's Cypher engine (variable-length paths, a Cypher 25 `SHORTEST` quantified path pattern, `UNWIND`/`MERGE`, indexes) and its read-only open. Blast does not use Relate's own MCP server. It ships its own, built for dependency questions.
- Third party: the `mcp` Python SDK (MIT) and `packaging` (Apache-2.0 or BSD). npm, uv and cargo were used only to generate the example lockfiles. Kokoro-82M (Apache-2.0, https://huggingface.co/hexgrad/Kokoro-82M) voices the demo video locally and is not part of the runtime. Music in the demo video: "Where Dreams Drift" by Ketsa (Free Music Archive), licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/); full credit and edits: https://github.com/jaimejarauta/relate-blast/blob/main/docs/video/music/CREDITS.txt.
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

The committed store, `data/blast.rl`, is already built and works offline. Scan your own projects into your own file with `blast --db my.rl scan DIR`, not into the committed one. The only network calls are `blast advisories sync`, which sends the ecosystem, name and version of each stored package to osv.dev, and `blast diff --sync`, which sends the candidate versions the feed has not checked yet. Lockfiles outside the checkout are stored as absolute paths in a store you build, and `run_cypher` can return them, so do not share it.

## Screenshots to upload
`docs/shots/01-blast-radius.png`, `docs/shots/02-upgrade-path.png`, `docs/shots/03-shared-lodash.png`, and `docs/shots/04-incident-drill.png`.
