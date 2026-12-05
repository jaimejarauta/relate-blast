# Relate by Neo4j Hackathon: rules digest and idea choice (read 2026-11-29)

Sources: https://relate.devpost.com/ , https://relate.devpost.com/rules (rules updated Nov 27, 2026; re-check before submitting).
Relate: https://relatedb.ai , docs https://relatedb.ai/docs/get-started/install , code https://github.com/relatedb/relate (Apache-2.0, v1.4.0 on 2026-11-27), ideas https://github.com/jexp/relate-ideas

## Eligibility verdict: a Spain-based individual IS eligible
- 18+ (or age of majority). Anyone not in a US-embargoed/sanctioned country or on a US restricted-party list. Spain is fine.
- Excluded: Neo4j staff and families, government employees, anyone who helped plan/judge/administer.
- One identity per person; teams of 1-4 allowed, individuals fine. One prize per winning entry.
- Prizes ship at Neo4j's cost to a country where lawful; winner pays taxes/duties, may sign affidavit + publicity release, must answer within 7 days.

## Dates
- Contest period: Nov 11 2026 6pm PST -> Dec 11 2026 6pm PST (Dec 12 03:00 Madrid). Judging Dec 12-16, winners Dec 17.
- Entries must be STARTED within the period. Pre-existing projects not accepted (own earlier code / OSS may be reused only if disclosed; only work done in-period is judged). Overview page says "new or extend something", the binding Official Rules say new only: treat as new.

## Prizes (non-cash)
1st Mac Studio M5 Max 64GB/1TB ($3,799); 2nd Mac mini M6 32GB/512GB ($1,499); 3rd Mac mini M6 16GB/256GB ($899).

## Judging (100 pts, Neo4j panel: Hunger, Kollegger, Lyon, Hane, Lin, Smith, Reif, Chin)
- Relate and connected context: 30 (graph relationships support the main use case; judges can follow instructions, run, explore; Relate works as described)
- Functionality and completeness: 25
- Usefulness: 20 (real problem, intended user, shown clearly)
- Documentation and reproducibility: 15 (README clarity, how to try it)
- Creativity: 10
No sponsor tracks. No category: "Your idea doesn't have to fit a category".

## Required deliverables
- Devpost submission: title, description (use case, what connects to what), setup instructions, statement of Relate capabilities / third-party tools / AI tools used (significant AI use must be described).
- PUBLIC GitHub repo, must carry GitHub topic `relate` (required; also recommended `relate-neo4j-hackathon`), public through judging end and winner announcement. Open-source licence encouraged (MIT/Apache-2.0).
- README answering: how are you using Relate and why; mode (in memory | directory | single file) and why; what the graph models; setup and run; where the data lives (README template on the Devpost page).
- Persistent Relate store (directory or single file) in the repo or shown in demo; in-memory-only is not inspectable.
- Working code with Relate actually running. Prompt-only / AI-text-only entries are not considered.
- Demo video up to 2 minutes (screen share OK), own work, music/images with permission, viewable without login/payment. Or a working demo link. Screenshots optional.
- If an LLM/paid service is used, judges supply their own keys: README must name provider+model and where to enter the key; never commit keys. (Our design needs NO LLM: avoids this.)
- Branding: use Relate name/logo/mascot only to identify the product, do not modify logo/mascot, do not imply Neo4j endorsement.
- Content: no harmful/offensive content; do not collect personal data without consent; do not use sensitive/production data.

## Relate facts relevant to us
- Embedded Rust engine, Cypher 25, single `.rl` file or directory with WAL + Parquet checkpoints, `:memory:`. Also markdown-vault store format.
- `pip install relate-db`; `relate.connect(path)`; `db.execute(cypher, params)` returns rows as dicts. Thread-affine. One graph per store, single agent per process (docs/limitations.md).
- `relate serve --mcp 7475` already exposes a generic Cypher MCP; `relate skill install` teaches agents the CLI. A generic Cypher MCP is therefore NOT original: our value must be domain model + tools on top.
- relate-ideas repo already lists graph-native-agent-memory, decision-journal, code-graph: the "agent memory" space will be crowded; differentiate.

## Idea selection

Judging rubric (see above): Relate and connected context 30, Functionality 25, Usefulness 20, Documentation 15, Creativity 10. No paid keys for judges, project must be new, Relate must visibly run.

## Candidates
1. **Tether**: Relate-backed MCP memory graph for coding agents (decisions, files, symbols, commits, staleness from git).
2. **Blackboard**: multi-agent task coordination graph (claims, findings, blockers) using Relate transactions.
3. **Blast**: dependency blast-radius graph. Parse real lockfiles (npm, uv/poetry/pip, Cargo) into a Relate graph, match public advisories (OSV), answer "what is exposed, through which chain, and which upgrades are worth trying first", with an MCP server so agents check before they change a dependency.

## Gemini judging (`agy --mode plan`, rules + ideas inlined, no tools)
| Idea | Score /100 | Similar entrants | Biggest risk |
|---|---|---|---|
| Tether | 78 | ~250-350 (agent memory is the most listed theme in relate-ideas: graph-native-agent-memory, decision-journal, code-graph) | Relate is single-process/exclusive-lock; shared agent access is fragile; too much scope for 12 solo days |
| Blackboard | 65 | ~60-100 | Core pitch (transactions for concurrent agents) collides with Relate's one-agent-per-process limit |
| Blast | 86 | ~25-50 | Could read as a textbook dependency graph or flat lockfile scanner |

Gemini's three upgrades for Blast, all adopted: (1) show the graph advantage: a heuristic fix plan across projects and a lockfile diff of exposure paths; (2) real multi-ecosystem data, real advisories, a committed inspectable `.rl`; (3) an agent-facing pre-change MCP tool (`check_blast_radius`).

## Decision: Blast
- Relate fit (30 pts): the whole product is variable-length path matching, shared-node diamonds, and reverse traversal from an advisory, in an embedded single-file store. The graph advantage is tracing and ranking changes across projects: which projects a package reaches, which upgrade could clear the most exposures (a heuristic plan, judged only against the loaded advisories), and what a candidate lockfile adds. These counts were planning notes from 2026-11-29; the shipped numbers are in the README.
- Fewer look-alikes than agent memory, no LLM and no key (judges run it offline), real lockfiles and the real OSV feed (snapshot committed, reproducible), ~3000 lines of Python we can fully test.
- Agent angle kept: MCP server with read-only Cypher enforced by Relate's `read_only` open.
- Honest weakness: security tooling exists (npm audit, osv-scanner). Our pitch is not detection, it is the cross-project graph reasoning and agent-ready answers.
