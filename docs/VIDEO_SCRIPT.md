# Demo video script (v11, 1:57)

v11 keeps the v10 footage and music and rewrites the words: plain captions, one idea each, and a simple story. The viewer and MCP shots are cut from the v10 scene renders and held on their last frame while the narration finishes. The terminal shots run the real `blast` commands at build time. An amber note above the caption says what a command does, and an amber bar marks the line to look at. Voice: Kokoro af_heart (`tools/narration_v11.py`). Music: "Where Dreams Drift" by Ketsa, CC BY 4.0 (`docs/video/music/CREDITS.txt`), credited on the end card and in the video description. Captions stay up for at least one second per three words.

Rebuild: render the v10 scenes first (`tools/make_video_v10.py`, which leaves them in `build/v10/scenes`), synthesise the voice with `tools/tts_kokoro.py v11`, then run `uv run --with playwright python tools/make_video_v11.py`. Output `docs/video/blast-demo-v11.mp4`, `.srt`, `narration-v11.txt`.

| Time | On screen | Caption | Note on screen |
|---|---|---|---|
| 0:00 | Viewer opening on lodash | One package with a security hole can hide in many of your projects. Blast reads all your projects at once and shows where it is. | |
| 0:10 | Same view | Here we can see which projects use a package with a security hole. This one is lodash, a widely used JavaScript library. Three of our five projects use it. | Boxes on the lodash chip, then on "3 of 5" |
| 0:22 | Click braces: its chain as boxes | Some packages come in through other packages, not directly. Click one, and Blast shows the chain that brings it in. | |
| 0:31 | Click legacy-build: its chains light up | Click a project, and its chains light up. | |
| 0:35 | Zoom on the fix tile (4.18.0) | Now let's see which upgrade fixes the most. For lodash, this box shows the version to upgrade to. The safe version today is 4.18.1, not 4.18.0. | The demo's saved data says 4.18.0. Use 4.18.1. |
| 0:47 | `blast fix --limit 4` | For all projects at once, one command ranks the upgrades. The first upgrade on the list could fix the most problems. Some upgrades help several projects at once. | What the command does; step 1 (55 problems, one project); express and lodash help several projects, use lodash 4.18.1 |
| 1:01 | `blast diff old new --fail-on-new`, then `echo $?` | Now let's check a code change before merging. It fixes some problems, but it adds more new ones. Most of the new ones come from a single package. So the command fails, and an automatic check can block the merge. | Old vs new package list, 36 new and 23 fixed; most from axios; exit code 1 means the check failed |
| 1:20 | The install and run commands, each with a comment | Now let's see how to run it. Download Blast and install it with these two commands. This one opens the page we just used. These two rank the upgrades and check a change. | |
| 1:33 | MCP Inspector on `blast mcp --read-only`, `check_blast_radius` on lodash | AI coding assistants can ask Blast too, before they change a package. Here a test tool asks about lodash, the way an assistant would. | The answer lists the security holes and their fixed versions; for lodash, use 4.18.1 |
| 1:46 | End card: repository link, music credit | Blast is built on Relate, a database from Neo4j that keeps everything in one file. It is free and open source. | |

v10 shots that v11 leaves out: the incident drill and the Cypher query. The builder stops if `blast fix` or `blast diff` no longer print the lines the notes describe, and if the cut runs past 2:00.
