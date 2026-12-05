# Demo video script (v9, 1:38)

Every scene is the real tool, nothing is mocked: real `blast` output in a large-font terminal page (highlight and zoom on the lines being spoken), the real `blast viz` page driven with real clicks, and the real MCP Inspector (`npx @modelcontextprotocol/inspector`) connected to `blast mcp --read-only`. Voice: Kokoro af_heart (`tools/narration_v9.py`). Music: "Blip Stream" by Kevin MacLeod, CC BY 4.0 (`docs/video/music/CREDITS.txt`; credit it in the video description), ducked under the voice. Captions in a tight box. Loudness -16 LUFS.

Rebuild: `uv run --with playwright python tools/make_video_v9.py [scene ...]` (voice first with `tools/tts_kokoro.py v9`; see the docstrings). Output `docs/video/blast-demo-v9.mp4`, `.srt`, `narration-v9.txt`.

| Time | On screen (real) | Say |
|---|---|---|
| 0:00-0:15 | `blast shared`: lodash row, then all rows | Three of these five projects pin the same lodash; one Relate graph, each package a single node. |
| 0:15-0:24 | `blast drill npm:braces` | Say braces is compromised tomorrow; the graph names every project and the exact chain. |
| 0:24-0:31 | `blast fix --limit 4` | Candidate upgrades ranked by exposure they could clear. |
| 0:31-0:39 | `blast why decode-uri-component` | Why a package is there, buried behind a dev server. |
| 0:39-0:51 | `blast diff ... --fail-on-new, first 8 lines` | New lockfile vs old: clears some flaws, brings in more, almost all axios; can fail CI. |
| 0:51-1:10 | `blast viz` full screen, zoomed: pick lodash, click admin-portal (chain and upgrade), then another package and project | Same graph as one offline page. |
| 1:10-1:28 | MCP Inspector on `blast --db data/blast.rl mcp --read-only`: connect, 9 tools (no scan_lockfile), `check_blast_radius` on `lodash@4.17.15` | Read-only MCP server; the call an agent makes before touching a dependency. |
| 1:28-1:38 | `blast shared` again plus the clone line | Free, open source, built on Relate. |

Footage is produced at build time from the real commands, so it always matches the code. The narration avoids spoken numbers except "three of these five"; re-read it if the demo store changes.
