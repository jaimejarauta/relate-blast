# Demo video script (v9, 1:49)

Every scene is the real tool, nothing is mocked: real `blast` output in a large-font terminal page (highlight and zoom on the lines being spoken), the real `blast viz` page driven with real clicks, and the real MCP Inspector (`npx @modelcontextprotocol/inspector@2.18.0`) connected to `blast mcp --read-only`. Voice: Kokoro af_heart (`tools/narration_v9.py`). Music: "Blip Stream" by Kevin MacLeod, CC BY 4.0 (`docs/video/music/CREDITS.txt`; credit it in the video description), ducked under the voice. Captions in a tight box. Loudness -16 LUFS.

Rebuild: `uv run --with playwright playwright install chromium` once, then `uv run --with playwright python tools/make_video_v9.py [scene ...]` (voice first with `tools/tts_kokoro.py v9`; see the docstrings). Output `docs/video/blast-demo-v9.mp4`, `.srt`, `narration-v9.txt`.

| Time | On screen (real) | Say |
|---|---|---|
| 0:00-0:17 | `blast shared`: lodash row, then all rows | The question first: when one package is vulnerable, which of your projects does it reach? Three of these five pin the same lodash, in one Relate graph. |
| 0:17-0:26 | `blast drill npm:braces` | Say braces is compromised tomorrow; the graph names every project and the shortest chain for each. |
| 0:26-0:33 | `blast fix --limit 4` | Upgrades to try first, ranked by severity-weighted exposure. |
| 0:33-0:41 | `blast why decode-uri-component` | Why a package is there, buried behind a dev server. |
| 0:41-0:55 | `blast diff ... --fail-on-new` (the command runs in full and exits 1, as in CI; the page shows its first 8 lines) | New lockfile vs old: removes some findings, brings in more, most through axios; with the fail flag it stops a CI run. |
| 0:55-1:14 | `blast viz` full screen, zoomed: pick lodash, click admin-portal (chain and upgrade), then another package and project | Same graph as one offline page. |
| 1:14-1:32 | MCP Inspector (pinned version) on `blast --db data/blast.rl mcp --read-only`: connect, 9 tools (no scan_lockfile), `check_blast_radius` on `lodash@4.17.15` | Read-only MCP server; the call an agent makes before touching a dependency. |
| 1:32-1:49 | `blast query "MATCH ... {name: 'lodash'} ..."` on the plain `.rl` file, then the clone line and a pointer to the README quick start | Everything is one Relate file and any question is a Cypher query; free, open source, built on Relate. |

Footage is produced at build time from the real commands. The builder reuses a cached scene only if its command, narration timing, the store and the code are unchanged, and it stops if a command exits with an unexpected status; for the release, delete `build/v9` and render everything. The narration avoids spoken numbers except "three of these five"; re-read it if the demo store changes.
