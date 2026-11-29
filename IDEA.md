# Idea selection

Judging rubric (from RULES.md): Relate and connected context 30, Functionality 25, Usefulness 20, Documentation 15, Creativity 10. No paid keys for judges, project must be new, Relate must visibly run.

## Candidates
1. **Tether**: Relate-backed MCP memory graph for coding agents (decisions, files, symbols, commits, staleness from git).
2. **Blackboard**: multi-agent task coordination graph (claims, findings, blockers) using Relate transactions.
3. **Blast**: dependency blast-radius graph. Parse real lockfiles (npm, uv/poetry/pip, Cargo) into a Relate graph, match public advisories (OSV), answer "what is exposed, through which chain, and what is the smallest set of upgrades that clears it", with an MCP server so agents check before they change a dependency.

## Gemini judging (`agy --mode plan`, rules + ideas inlined, no tools)
| Idea | Score /100 | Similar entrants | Biggest risk |
|---|---|---|---|
| Tether | 78 | ~250-350 (agent memory is the most listed theme in relate-ideas: graph-native-agent-memory, decision-journal, code-graph) | Relate is single-process/exclusive-lock; shared agent access is fragile; too much scope for 12 solo days |
| Blackboard | 65 | ~60-100 | Core pitch (transactions for concurrent agents) collides with Relate's one-agent-per-process limit |
| Blast | 86 | ~25-50 | Could read as a textbook dependency graph or flat lockfile scanner |

Gemini's three upgrades for Blast, all adopted: (1) prove why a graph beats a flat scanner: greedy fix plan across projects and lockfile diff of exposure paths; (2) real multi-ecosystem data, real advisories, a committed inspectable `.rl`; (3) an agent-facing pre-change MCP tool (`check_blast_radius`).

## Decision: Blast
- Relate fit (30 pts): the whole product is variable-length path matching, shared-node diamonds, and reverse traversal from an advisory, in an embedded single-file store. A flat scanner cannot say "this one upgrade clears 17 exposures across 2 projects" or "bumping axios introduces 13 new advisories".
- Fewer look-alikes than agent memory, no LLM and no key (judges run it offline), real lockfiles and the real OSV feed (snapshot committed, reproducible), ~3000 lines of Python we can fully test.
- Agent angle kept: MCP server with read-only Cypher enforced by Relate's `read_only` open.
- Honest weakness: security tooling exists (npm audit, osv-scanner). Our pitch is not detection, it is the cross-project graph reasoning and agent-ready answers.
