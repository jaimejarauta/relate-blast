# Blast

Blast tells you which of your projects use a package with a known security problem.
It is built for developers, or the AI coding assistants working with them, who look after several projects and have to manage many different libraries.

- Demo video (1:59): https://youtu.be/_KisyIYj3e4. It shows the three questions below on five demo projects, then how to run Blast.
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

Three words first:
- **Lockfile:** the file that lists every package version a project installs, such as `package-lock.json` or `uv.lock`.
- **Advisory:** a public notice that some versions of a package have a security problem.
- **Exposure:** one advisory that reaches one of your projects through one package version, directly or through other packages.

**Where the security data comes from:** [OSV.dev](https://osv.dev), a free, open database of security advisories for open-source packages, run by Google. It gathers advisories from GitHub (GHSA), the Python packaging community (PYSEC) and the Rust community (RustSec). Blast uses a saved copy, and `blast advisories sync` fetches the latest.

Blast puts the lockfiles of all your projects into one graph and links it to the advisories. The demo uses five projects built from real lockfiles.

1. **A package turns out to be unsafe. Which of my projects use it?**
   - Command: `blast drill npm:debug`, for a library like `debug`. In September 2025 attackers published a malicious release, `debug@4.4.2`.
   - The demo does not hold that version, so it imagines that every version of `debug` is compromised.
   - Demo answer: 3 of 5 projects use `debug`, none of them directly.
   - It also shows the chain, for example `webshop -> express -> debug`.
   - With this, you see at once every project an unsafe package reaches, even when no project installs it directly.
2. **Which upgrades remove the most security problems?**
   - Command: `blast fix`
   - Demo answer: four upgrades could clear 142 of the 208 exposures.
   - Two of them (`express`, `lodash`) help several projects at once, because those projects share the same package version.
   - With this, you know which upgrades to do first.
3. **Will this change make things worse?**
   - Command: `blast diff OLD NEW`
   - Demo answer: a proposed update for `webshop` removes 23 findings and adds 36. A finding is one advisory on one package version.
   - With `--fail-on-new`, the command fails, so your automatic checks can block the change.
   - With this, you can check a dependency update before you merge it.

Tools like `npm audit` and Dependabot answer these questions one project at a time. Blast does not find more problems than they do. What it adds is one view across all your projects. [docs/REFERENCE.md](docs/REFERENCE.md) compares them.

## How it uses Relate

[Relate](https://relatedb.ai) is Neo4j's embedded graph database. It runs inside the program and keeps the whole graph in one file.

- **One file.** `data/blast.rl` holds the graph (0.7 MB) and is committed to the repo. No server needed: you can copy it, commit it or give it to an AI assistant.
- **What is in it.** 5 projects, 765 package versions, 2,145 "depends on" links and 226 advisories.
- **How it is connected.** A project points to the packages it uses. Each package points to the packages it needs. Each advisory points to the package versions it affects.

  ```
  (Project)-[:DIRECT]->(Package)-[:DEPENDS_ON]->(Package)<-[:AFFECTS]-(Advisory)
  ```

- **Projects stay separate.** Every "depends on" link records which project it belongs to, so one project's packages never mix with another's.
- **Queries.** Blast asks the graph questions in Cypher, Neo4j's query language. The main ones:
  - follow chains of up to 64 steps from an advisory back to the projects it reaches;
  - find the shortest chain to each project, for the "which projects use it" answer;
  - load all lockfiles in batches.
- **Safe to share.** Several programs can read the file at once; the AI-assistant tool opens it read-only.
- **See for yourself.** [docs/CYPHER.md](docs/CYPHER.md) lists the main queries, `blast cypher` prints them, and `blast query "MATCH ..."` runs your own read-only query.

## Quickstart

You need Python 3.11 or newer. We tested with Python 3.12, `relate-db` 1.5.0 and `mcp` 1.30.0; `uv.lock` pins that set. No keys are needed, and everything runs offline after the install. The store is already built.

```bash
git clone https://github.com/jaimejarauta/relate-blast && cd relate-blast   # run everything below from this directory
uv sync --frozen && . .venv/bin/activate    # locked install; the activation line is for macOS/Linux
# without uv: python3 -m venv .venv && . .venv/bin/activate && pip install -e .
blast drill npm:debug                  # 1. 3 of 5 projects use debug, none directly
blast fix --limit 4                    # 2. the first four upgrade steps; express and lodash each help several projects
blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json   # 3. introduced: 36, resolved: 23
blast viz -o blast.html && open blast.html     # the interactive graph (xdg-open on Linux)
```

The viewer is an interactive picture of the graph:
- It has three tabs: Blast radius, All chains and Incident drill. Blast radius and Incident drill give the answer in one sentence next to the picture. All chains has a short guide on how to read it.
- Incident drill offers ranked example packages. `blast drill` covers any other.
- Pick a package, then click a project to see how the package reaches it and what to upgrade.
- On big graphs, the All chains tab may not draw every chain.
- A ready-made copy is in `docs/blast-demo.html`.

To rebuild the store from the bundled lockfiles and advisories, write to a fresh file: `blast --db demo-rebuild.rl demo`. The graph and the results come out the same. The file itself differs because it records scan times.

To run the tests: `pip install -e '.[dev]' && pytest -q`.

## Commands

| Command | What it does |
|---|---|
| `blast drill PKG` | Treats a package as compromised and lists every project that reaches it. |
| `blast fix` | Prints an upgrade plan, the steps that clear the most serious exposures first. |
| `blast diff OLD NEW` | Compares two lockfiles. With `--fail-on-new`, a confirmed new finding exits 1, and otherwise an incomplete check exits 2. Without it, a finished comparison exits 0. A missing advisory feed, a bad input or a failed sync always exits 2. |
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

1. **Read.** Each lockfile becomes a project and its packages in the graph. Every "depends on" link records which project it belongs to.
2. **Link.** Each advisory is linked to every package version it affects.
3. **Follow the chains.** To find who is affected, Blast starts at each advisory and follows the links back to the projects. `blast drill` finds the shortest chain to each project.
4. **Plan.** `blast fix` keeps picking the upgrade that removes the most remaining problems, giving more weight to serious ones. It checks each suggested version against all loaded advisories.
5. **Compare.** `blast diff` loads both lockfiles into a temporary graph in memory and asks the same question of each.

[docs/CYPHER.md](docs/CYPHER.md) has the queries and the reasoning behind them.

## Limits

- **It checks versions, not code.** "Affected" means an unsafe version is installed. Blast does not check whether your code uses the unsafe part.
- **It only knows the advisories it has loaded.** The numbers above use the advisories saved on 2026-11-29. Newer problems are missed until you run `blast advisories sync`.
- **Suggested upgrades are checked against those saved advisories only.** For example, a problem found later also affects lodash 4.18.0, the version the demo suggests, so upgrade to 4.18.1. Before you merge, run `blast diff OLD NEW --sync --fail-on-new` on your old and new lockfiles. For current data, run `blast advisories sync` on your own store first. It is a check, not a proof.
- **The upgrade plan is a good guess, not the best possible one.** It assumes a new release drops the unsafe package, and it does not check that your project can install it.
- **Chain length.** Blast follows chains of up to 64 steps, counted from a direct dependency.
- **Unclear results are reported.** When `blast diff` cannot check everything, for example a version without an exact pin, it says "inconclusive" instead of passing.
- **Some lockfile features are not supported:** npm workspaces and the old `package-lock.json` version 1. Some details in `uv.lock` and Poetry files are ignored.
- **One writer at a time.** Blast opens the file for each call. This suits an AI assistant's tool calls, not heavy writing.

The full list is in [docs/REFERENCE.md](docs/REFERENCE.md#limits-in-full).

## Data and credits

- `data/blast.rl`: the graph file Blast uses, committed to the repo.
- `data/osv-snapshot.json`: the 226 advisories used to build it, saved from OSV.dev (224 GHSA, 1 PYSEC, 1 RUSTSEC). GHSA and PYSEC are CC-BY-4.0, and RUSTSEC is CC0. Licences, links and the changes Blast makes are in [`data/NOTICE.md`](data/NOTICE.md).
- `examples/`: the five demo projects (webshop, admin-portal, legacy-build, ml-api, cli-tool). Their lockfiles are real, made with `npm`, `uv` and `cargo` from deliberately old versions. They hold manifests and lockfiles only, no app code (the Cargo one has an empty `main`). `examples/candidates/webshop-next` is the proposed webshop update that `blast diff` checks.
- `docs/shots/`: screenshots. `docs/blast-demo.html`: the ready-made viewer.

### AI and third-party disclosure

This project was written with AI coding assistants during the contest period. Third-party code and data:

- `relate-db` (Relate, Apache-2.0), the `mcp` Python SDK (MIT) and `packaging` (Apache-2.0 or BSD)
- advisory data from OSV.dev (GHSA, PYSEC, RUSTSEC; see `data/NOTICE.md`)
- Kokoro-82M (Apache-2.0), which voices the demo video locally and is not part of the runtime
- music in the demo video: "Where Dreams Drift" by Ketsa (Free Music Archive), licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/); full credit and edits in [docs/video/music/CREDITS.txt](docs/video/music/CREDITS.txt)

The project was started on 2026-11-29, and no earlier code is reused. The Relate name is used only to identify the product.

### Licence

The MIT licence (`LICENSE`) covers Blast's own code. The advisory data keeps its upstream licences (`data/NOTICE.md`).
