# Demo video script (v10, 1:26)

Every scene is the real tool, nothing is mocked: the real `blast viz` page (the redesigned viewer, same as `docs/blast-demo.html`) driven with real clicks, real `blast` output in a large-font terminal page (highlight and zoom on the lines being spoken), and the real MCP Inspector (`npx @modelcontextprotocol/inspector@2.18.0`) connected to `blast mcp --read-only`. Voice: Kokoro af_heart (`tools/narration_v10.py`). Music: "Where Dreams Drift" by Ketsa, CC BY 4.0 (`docs/video/music/CREDITS.txt`; credit it in the video description), kept low and ducked under the voice. Captions in a tight box. Loudness -16 LUFS.

Rebuild: `uv run --with playwright playwright install chromium` once, then `uv run --with playwright python tools/make_video_v10.py [scene ...]` (voice first with `tools/tts_kokoro.py v10`; see the docstrings). Output `docs/video/blast-demo-v10.mp4`, `.srt`, `narration-v10.txt`.

| Time | On screen (real) | Say |
|---|---|---|
| 0:00-0:17 | `blast viz`, Blast radius screen as it opens: lodash selected, "3 of 5 projects reached", the fix tile (upgrade lodash) | When one package is vulnerable, which of your projects does it reach? One Relate graph, one page. Lodash reaches three of these five; the fix sits beside it. |
| 0:17-0:27 | click braces: the side panel shows its chain as boxes (legacy-build, webpack-dev-server, chokidar, braces); click legacy-build: its chains light up in the graph | The chain that pulls it in, box by box; click the project and its chains light up. |
| 0:27-0:39 | Incident drill tab: braces assumed compromised, the projects it reaches with the shortest chain for each; Replay the spread | Even with no known flaw, the drill names every project it would reach. |
| 0:39-0:55 | `blast diff ... --fail-on-new` (the command runs in full and exits 1, as in CI; the page shows its first 8 lines) | New lockfile vs old: removes some findings, brings in more, mostly on axios; with the fail flag it returns an error CI can use to block the merge. |
| 0:55-1:13 | MCP Inspector (pinned version) on `blast --db data/blast.rl mcp --read-only`: connect, tools (no scan_lockfile), `check_blast_radius` on `lodash@4.17.15` | Read-only MCP server; the call an agent makes before touching a dependency. |
| 1:13-1:26 | `blast query "MATCH ... {name: 'lodash'} ..."` on the plain `.rl` file, then the clone line and a pointer to the README quick start | Everything is one Relate file you can query with Cypher; free, open source, built on Relate. |

Footage is produced at build time from the real commands and the real page. The viewer scene checks before filming that the page still opens on lodash with "3 of 5" and a fix tile, that braces shows a chain from legacy-build, and that the drill opens on braces; it stops otherwise. The builder reuses a cached scene only if its command, narration timing, the store, the code and (for the CI scene) both lockfiles are unchanged, and it stops if a command exits with an unexpected status; for the release, delete `build/v10` and render everything. The narration avoids spoken numbers except "three of these five"; re-read it if the demo store changes.
