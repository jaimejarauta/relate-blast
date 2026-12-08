# Devpost submission fields (copy/paste)

**Project title:** Blast

**Tagline (short):** See which of your projects use a package with a known security problem, mapped as one Neo4j graph with Relate.

**Challenge / category:** none (open-ended; "Context, connected")

**Built with (tags):** relate, neo4j, cypher, python, mcp, osv

**Try it out links:** GitHub repo (public, topic `relate`): https://github.com/jaimejarauta/relate-blast. Demo video: https://youtu.be/iGBpko4YfHo. Live viewer (no install): https://jaimejarauta.github.io/relate-blast/blast-demo.html.

## Project description (paste into "About the project"; the ### headings are Devpost's suggested template, not separate fields)

Say a library like `debug` is compromised tomorrow. (It happened in September 2025: attackers published malicious versions of `debug`, one of the most downloaded JavaScript libraries.) Which of your projects use it, even if none installs it directly? `blast drill npm:debug` answers in one command, before any advisory exists.

### Inspiration
If you keep several projects, the useful security questions cover all of them. Which of my projects does this flaw reach? Which upgrade would help most? Will this lockfile change make things worse? These are questions about connections, so a graph database fits. Relate runs inside the application as a single file, with no server and no signup.

### What it does
In the demo, `blast drill npm:debug` shows that three of the five projects use it, none directly. Blast prints the chain for each, for example `webshop -> express -> debug`.

To do that, Blast loads the lockfiles you have (npm, uv, Poetry, pinned `requirements.txt` and Cargo) into one local graph, joined with public advisory data from OSV. A lockfile pins every package version a project installs. We call one advisory that reaches one project through one package version an exposure.

Tools such as `npm audit`, `pip-audit` and Dependabot check one project at a time. Blast uses the same kind of public data, but looks at all your projects together. That is what lets it show which problems your projects share, and which single upgrade helps several of them at once. It needs no server and no extra setup.

- **Which upgrades matter most?** `blast fix` suggests the upgrades that could clear the most serious problems first. In the demo, four steps could clear about two thirds of all exposures. It also uses the other projects as evidence: `legacy-build` already runs `express@4.22.3` with no advisory matches under it in the loaded snapshot, so the plan says so next to the express step. `--prod-only` leaves out what only dev tools pull in. Blast cannot check that a new release drops a vulnerable dependency, or that a project can install it, and says so.
- **Does a lockfile change make things worse?** `blast diff` compares a candidate lockfile with the current one. The demo candidate removes 23 findings and adds 36, most of them in `axios`. With `--fail-on-new` a confirmed new finding exits 1 and an incomplete check exits 2, with the new finding taking precedence, so CI can block the change. Without the flag it exits 0. When it cannot check everything, such as versions the advisory feed never covered, it says "inconclusive" instead of passing.
- **Can a coding agent ask first?** An MCP server lets an agent run the drill, check a package, or ask about a candidate lockfile before it commits. The answer is pass, fail or inconclusive. We point judges at its read-only mode, which cannot change the store.

The command line also answers which projects share a vulnerable package (`blast shared`), why a project is exposed (`blast why`), and which packages are most concentrated (`blast spof`). `blast viz` writes an offline page that shows the answers as a picture.

Blast knows only the advisories it has loaded, and it matches by version, not by whether your code calls the vulnerable function. Its upgrade targets are advisory-reported versions, re-checked against every loaded advisory for that package.

### How we built it with Relate
- **One file.** The whole graph lives in one Relate file, `data/blast.rl`, committed to the repo. Judges can run everything offline, with no server, no API key and no language model.
- **A graph of who depends on whom.** Projects point to the packages they use, packages point to the packages they need, and each advisory points to the versions it affects.
- **Projects stay separate.** Every "depends on" link records which project it belongs to, so one project's packages never mix with another's.
- **Questions as graph paths.** Blast asks Relate in Cypher, Neo4j's query language. To find who is affected, it starts at the advisory and follows the links back to the projects. This starts from a few nodes instead of searching the whole graph.
- **Shortest chain per project.** The drill uses Cypher 25's `SHORTEST 1` pattern, so Relate returns one short chain per project instead of every possible path.

### Challenges
- **Getting the links right.** npm nests packages inside packages, and uv can install several versions of the same package. Both had to become correct "depends on" links.
- **Keeping the upgrade plan honest.** An upgrade only counts if it is on every path to the unsafe version. Problems with no released fix are listed separately. Each suggested version is checked again, because a different advisory can make it unsafe too.

### What we are proud of, what we learned, and what's next
- **Proud of:** it runs on real data. Five demo projects built from real lockfiles, a real advisory snapshot, a test suite, one command that rebuilds the stored graph, and an MCP server that AI assistants can call.
- **Learned:** a graph database that lives in one file removes most of the usual setup. The whole analysis is a file you can commit, compare in your automatic checks, and hand to an AI assistant.
- **Next:** support for npm workspaces, checking whether your code actually calls the unsafe function, importing SBOM files (standard lists of a project's components), and a ready-made GitHub check around `blast diff --fail-on-new`.

## Relate capabilities / third-party / AI tools statement (required)

**What we use from Relate** (Apache-2.0)
- The Python package `relate-db` (tested with 1.5.0; we accept any 1.x from 1.5.0).
- A single-file store: the whole graph is one file in the repo.
- Relate's Cypher engine: paths of any length, Cypher 25's `SHORTEST` pattern for the shortest chain, batched loading (`UNWIND`/`MERGE`) and indexes.
- Opening the file read-only, so the AI-assistant tools cannot change it.
- Blast ships its own MCP server, built for dependency questions. It does not use Relate's MCP server.

**Other tools and data**
- `mcp` Python SDK (MIT) and `packaging` (Apache-2.0 or BSD).
- npm, uv and cargo, used only to create the example lockfiles.
- Security data from OSV.dev, saved on 2026-11-29: GitHub advisories (CC-BY-4.0), one Python advisory (CC-BY-4.0) and one Rust advisory (CC0). Counts, links and what Blast changes are in `data/NOTICE.md` (https://github.com/jaimejarauta/relate-blast/blob/main/data/NOTICE.md). The MIT licence covers only Blast's own code; the data keeps its own licences.
- Video music: "Where Dreams Drift" by Ketsa (Free Music Archive), CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Full credit and edits: https://github.com/jaimejarauta/relate-blast/blob/main/docs/video/music/CREDITS.txt.

**AI tools**
- AI coding assistants helped write the code and docs and compare ideas, under the author's direction.
- Kokoro-82M (Apache-2.0, https://huggingface.co/hexgrad/Kokoro-82M), a text-to-speech model, voices the demo video on the author's computer. It is not part of Blast.
- Blast itself uses no AI model when it runs, and needs no API keys.

**Timing:** the project was started on 2026-11-29, inside the contest period. No earlier code is reused.

## Try it (paste into the description)
Run these from a fresh clone. The comments show what you should see.

```bash
git clone https://github.com/jaimejarauta/relate-blast && cd relate-blast
uv sync --frozen && . .venv/bin/activate   # locked install for macOS/Linux; tested with Python 3.12, relate-db 1.5.0, mcp 1.30.0
# without uv: python3 -m venv .venv && . .venv/bin/activate && pip install -e .
blast drill npm:debug           # three of the five projects use it, none directly
blast shared                    # the vulnerable versions that several projects share
blast fix --limit 4             # the first upgrade steps; they could clear most exposures if the new releases drop the vulnerable dependencies
blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json   # what the candidate lockfile adds and removes
blast --db demo-rebuild.rl demo # rebuild the graph from the bundled lockfiles into a fresh file
```

The committed store, `data/blast.rl`, is already built and works offline. Scan your own projects into your own file with `blast --db my.rl scan DIR`, not into the committed one. The only network calls are `blast advisories sync`, which sends the ecosystem, name and version of each stored package to osv.dev, and `blast diff --sync`, which sends the candidate versions the feed has not checked yet. Lockfiles outside the checkout are stored as absolute paths in a store you build, and `run_cypher` can return them, so do not share it.

## Screenshots to upload
`docs/shots/01-blast-radius.png`, `docs/shots/02-upgrade-path.png`, `docs/shots/03-shared-lodash.png`, and `docs/shots/04-incident-drill.png`.
