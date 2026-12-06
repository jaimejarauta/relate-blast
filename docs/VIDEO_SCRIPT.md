# Demo video script (v9, 1:39)

Every scene is the real tool, nothing is mocked: real `blast` output in a large-font terminal page (highlight and zoom on the lines being spoken), the real `blast viz` page driven with real clicks, and the real MCP Inspector (`npx @modelcontextprotocol/inspector@2.18.0`) connected to `blast mcp --read-only`. Voice: Kokoro af_heart (`tools/narration_v9.py`). Music: "Blip Stream" by Kevin MacLeod, CC BY 4.0 (`docs/video/music/CREDITS.txt`; credit it in the video description), ducked under the voice. Captions in a tight box. Loudness -16 LUFS.

Rebuild: `uv run --with playwright playwright install chromium` once, then `uv run --with playwright python tools/make_video_v9.py [scene ...]` (voice first with `tools/tts_kokoro.py v9`; see the docstrings). Output `docs/video/blast-demo-v9.mp4`, `.srt`, `narration-v9.txt`.

| Time | On screen (real) | Say |
|---|---|---|
| 0:00-0:15 | `blast shared`: lodash row, then all rows | When one package is vulnerable, which of your projects does it reach? Three of these five pin the same lodash; one Relate graph. |
| 0:15-0:23 | `blast drill npm:braces` | Say braces is compromised; the graph names every project and the shortest chain for each. |
| 0:23-0:29 | `blast fix --limit 4` | Upgrades that could fix the most serious problems first. |
| 0:29-0:36 | `blast why decode-uri-component` | Why a package is there, buried behind a dev server. |
| 0:36-0:49 | `blast diff ... --fail-on-new` (the command runs in full and exits 1, as in CI; the page shows its first 8 lines) | New lockfile vs old: removes some findings, brings in more, mostly on axios; with the fail flag it returns an error CI can use to block the merge. |
| 0:49-1:05 | `blast viz` full screen, zoomed: pick lodash, click admin-portal (chain and upgrade), then another package and project | Same graph as one offline page. |
| 1:05-1:23 | MCP Inspector (pinned version) on `blast --db data/blast.rl mcp --read-only`: connect, 9 tools (no scan_lockfile), `check_blast_radius` on `lodash@4.17.15` | Read-only MCP server; the call an agent makes before touching a dependency. |
| 1:23-1:39 | `blast query "MATCH ... {name: 'lodash'} ..."` on the plain `.rl` file, then the clone line and a pointer to the README quick start | Everything is one Relate file you can query with Cypher; free, open source, built on Relate. |

Footage is produced at build time from the real commands. The builder reuses a cached scene only if its command, narration timing, the store, the code and (for the CI scene) both lockfiles are unchanged, and it stops if a command exits with an unexpected status; for the release, delete `build/v9` and render everything. The narration avoids spoken numbers except "three of these five"; re-read it if the demo store changes.
