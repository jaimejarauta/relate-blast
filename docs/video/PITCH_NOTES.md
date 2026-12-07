# Pitch notes for the demo video (history v3 to v7)

The current cut is `blast-demo-v10.mp4`, script `tools/narration_v10.py`: v9 re-cut to open on the redesigned viewer, with new music (v8 was removed after the owner's review found it too slide-based and AI-made). The sections below record how v3 to v7 were reasoned.

Why v3 exists: the owner found v2 hard to follow (terminal walls, large subtitles over the content, a background tone).
These notes record what was looked up, the techniques chosen and the storyboard that `tools/make_video_v3.py` builds.

## What the judges score

From `RULES.md` (digest of relate.devpost.com read on 2026-11-29; the live page refused an automated re-read on
2026-12-03, so re-check it by hand before submitting). Theme: "Context, connected".

| Criterion | Points | Where the video answers it |
|---|---|---|
| Relate and connected context | 30 | the list-to-graph scene, the graph pattern, the Cypher path pattern, "Built on Relate" |
| Functionality and completeness | 25 | real CLI output in every payoff scene, the real MCP response, the real viewer |
| Usefulness | 20 | the Monday-morning story: one advisory, five repos, which upgrade |
| Documentation and reproducibility | 15 | end card: repo URL and the one command to try |
| Creativity | 10 | the what-if diff and the agent asking before it edits |

Video rule: at most 2:00, own work, music and images only with permission, viewable without login.

## What good demo videos do

Devpost's own advice ("6 tips for making a winning hackathon demo video", info.devpost.com, read 2026-12-03):
say the problem and who it is for within the first 30 seconds; get the product on screen within about 10 seconds;
show it working with realistic data; cover every judging criterion; use zooms and highlights to guide the eye;
do not speed up the audio to fit; keep cuts simple; text must be readable.

General pitch practice applied on top of that: problem, stakes, solution, proof, payoff; one idea per scene;
a concrete story instead of a feature list; a big number on screen; before and after; end on the one-line value.

## Techniques applied in v3

1. **Story hook with a persona.** "Monday morning. A new advisory hits lodash. You own five repos." The problem
   and the answer (3 repos exposed, 1 upgrade) are both on screen inside the first 15 seconds.
2. **Product on screen early.** Real `blast check lodash` output appears at about 11 seconds, as a small inset.
3. **One idea per scene, numbered.** Three payoffs carry a 1, 2, 3 marker and one headline each.
4. **Show, don't tell.** The repo lists collapse into one graph; the dependency chain is built hop by hop;
   the upgrade plan is a bar chart. Terminal output is only ever a short inset labelled "real output".
5. **A big number per payoff.** 142 of 208, 5 levels, -15 against +28.
6. **Before and after.** Scanner lists against one graph; a scanner's single line against the whole chain;
   the lockfile before and after the upgrade.
7. **Captions as a slim lower third.** 28 px, in a 72 px band below the picture that no scene draws into.
   One short sentence per caption, digits instead of spelled-out numbers.
8. **Slow, short narration.** About 220 words in 1:52 (under 2 words per second overall), one sentence per beat,
   a pause between beats, no music or background tone. Each animation is cued by the measured start of its sentence.
9. **Sponsor technology made visible.** The Relate graph pattern, the file `data/blast.rl`, the Cypher path
   pattern from `blast cypher`, and "read-only, enforced by Relate" in the agent scene.
10. **End on the value and the next step.** "See the blast radius before you upgrade", the repo URL and the
    command, held for 3 seconds.

## Storyboard (times from the build, total 1:52)

| Time | Scene | On screen | Narration |
|---|---|---|---|
| 0:00-0:16 | Hook | advisory card, five repo cards with their direct dependencies, two questions, then the answer with real `blast check lodash` output | Monday morning. A new advisory hits lodash. You own five repos. Which ones are exposed? And which one upgrade fixes the most? Blast answers in one command. |
| 0:16-0:35 | One graph | the same five lists collapse into a graph, lodash becomes one node with three repos; then 5 / 765 / 226 / 208, the graph pattern and "Built on Relate" | A scanner gives you one list per repo. Blast loads every lockfile into one graph. Now lodash is a single node, with three repos behind it. It runs on Relate, Neo4j's embedded graph database. One file, no server. |
| 0:35-0:49 | 1. Fix plan | bar chart of the greedy plan (55, 46, 26, 15), express and lodash marked as shared, hero number 142 of 208 | First: fix the most with the fewest upgrades. Express could clear 26 exposures, and lodash 15. Four upgrades could cover 142 of 208. |
| 0:49-1:02 | 2. Why | a scanner's one line, then the chain built hop by hop down to decode-uri-component, the Cypher path pattern | Second: why am I exposed? A scanner names one package. Blast shows the whole chain. Five levels below webpack-dev-server. One Cypher path query. |
| 1:02-1:16 | 3. What-if | -15 resolved against +28 introduced, 27 of 28 from axios 1.6.0, real `blast diff --fail-on-new` line and exit 1 | Third: check an upgrade before you merge. This one resolves 15 advisories, but introduces 28. Almost all come from axios 1.6. The same check can fail your CI. |
| 1:16-1:32 | Agent | chat mock around the real `check_blast_radius` call and response (EXPOSED, 3 repos, fix 4.18.0), list of the 8 MCP tools | Blast is also an MCP server for coding agents. Before editing a lockfile, the agent asks for the blast radius. The graph answers: exposed in three repos, fixed in 4.18. |
| 1:32-1:41 | Viewer | the real `blast viz` page driven with a visible cursor: pick lodash, click admin-portal | And this is the real viewer. Pick lodash. Click a repo to see its chain, and the upgrade. |
| 1:41-1:52 | End card | Blast, the one-line value, repo URL, `pip install -e . && blast shared`, "Built on Relate (Neo4j's embedded graph DB)" | Blast. See the blast radius before you upgrade. Clone it, and run blast shared. |

## Honesty rules kept from v2

- Every number shown or spoken is parsed from live `blast` output at build time; the build fails if one moves.
- The plan is a greedy heuristic, so the narration says "could" and the chart carries the caveat about
  downstream exposures.
- The agent chat is an illustration and is labelled as one; the tool call and its answer are real.
- No Neo4j or Relate logo, no external image, no music. Voice is Kokoro-82M (`af_heart`, Apache-2.0), generated locally.
  Kokoro reads "lodash" as "LAH-dash"; the spoken text pins it to "LOH-dash" with a phoneme override, checked by
  transcribing every sentence with Whisper.

## v4: an introduction, plain terms, shorter pauses

Owner feedback on v3: no introduction, so a viewer who does not know what lodash or a dependency is gets lost; and
some pauses were too long. v4 keeps the v3 scenes and changes three things. The rules cap the video at 2:00; v4 is 1:53.

1. **A 15 second intro before the hook.** What Blast is in one line, then one real chain from the graph
   (`webshop → mocha → yargs-unparser → lodash`) to show a dependency and an indirect dependency, with the real
   count for that project: 5 packages added, 258 installed.
2. **Each term explained where it first appears**, in the voice or as one grey line under the scene headline:
   dependency, indirect (transitive) dependency, blast radius, advisory and CVE, scanner, upgrade, exposure,
   Cypher, lockfile, MCP. "Repos" became "projects", "bump" became "upgrade", "fail your CI" became "block the merge".
3. **Short pauses.** Kokoro pads every sentence with about 0.35 s of silence on each side; v4 cuts that padding and
   sets the pauses itself: 0.4 s between sentences, 0.75 s at a scene change. Measured on the final file with
   `silencedetect`: sentence gaps 0.42 to 0.45 s, longest gap 0.80 s, then the 3.4 s hold on the end card.
   The time saved pays for the intro: about 280 words in 1:53.

| Time | Scene | What is new against v3 |
|---|---|---|
| 0:00-0:15 | Intro | new: "Which of your projects can a security flaw reach, and what should you upgrade?", then the dependency chain |
| 0:15-0:34 | Hook | lodash introduced first ("a JavaScript helper library, used in millions of projects"); the advisory card carries its CVE number and a one-line definition; one question instead of two |
| 0:34-0:48 | One graph | "scanner" defined; otherwise as v3 |
| 0:48-1:01 | 1. Fix plan | "upgrade" and "exposure" defined |
| 1:01-1:12 | 2. Why | "indirect dependency" defined; Cypher named as the query language of graph databases |
| 1:12-1:24 | 3. What-if | "lockfile" defined; "exit 1, merge blocked" |
| 1:24-1:38 | Agent | "AI coding agents can ask too"; MCP spelled out and defined |
| 1:38-1:45 | Viewer | as v3, shorter |
| 1:45-1:53 | End card | as v3 |

Build: `tools/tts_kokoro.py v4`, then `tools/make_video_v3.py v4` (script in `tools/narration_v4.py`, stage in
`tools/video_v4.html`). The build is incremental: every sentence and every rendered scene is cached under
`build/cache` by a hash of its inputs, and the scenes are joined without re-encoding. Measured on this machine:
full build 165 s, rebuild after changing one sentence 21 s, rebuild with no change 3 s.

## v5: one story, three numbers, three terms

Owner feedback on v4: still too technical, with numbers and terms that appear out of nowhere. The judges know
nothing about the project and watch once, so every scene was tested against "would a first-time viewer get this in
one watch?". v5 is a new, shorter video (1:21, 234 words); v3 and v4 stay as they are.

- **One message**, said in the second scene and again on the end card: a security flaw in one package, which of
  your projects it affects, the one upgrade that fixes them.
- **Order**: who has the problem and why it hurts (no product name), then the product and its one-line value,
  then how, then three things it also does, then the value again.
- **Three numbers**: 3 of your 5 projects, 1 upgrade. Gone: package, advisory and exposure counts, the fix-plan
  figures, version numbers, the CVE number, the tool count.
- **Three terms**, each explained as it appears: package ("ready-made building blocks"), upgrade ("switch the
  package to its fixed version"), graph ("a map of what uses what"). Relate is named once in the voice ("built on
  Relate, Neo4j's graph database") and once on the end card. No Cypher, lockfile, transitive, scanner or MCP.
- **Pictures instead of terminals**: five project tiles made of package blocks; the same blocks fly apart into the
  graph; a path of unnamed circles; two clusters of dots. The only real-product footage is six seconds of the
  viewer, zoomed in on its graph and labelled "the real tool".
- **No inside references**: project names appear only inside the real viewer; "lodash" is introduced as "a popular
  package" and is the only package named.

| Time | Scene | Voice | On screen |
|---|---|---|---|
| 0:00-0:14 | Problem | Teams build on packages; a flaw in one puts every project that uses it at risk; which ones? | five project tiles of package blocks, a "security flaw found" card, a question mark on every tile |
| 0:14-0:30 | Answer | Blast tells you which projects are affected and the one upgrade that fixes them; here, lodash | the three tiles that use lodash turn red, "3 of your 5 projects use it", then "1 upgrade fixes all three" and the blocks turn blue |
| 0:30-0:46 | How | It connects what every project is built from into one graph; one question finds every project a flaw can reach; built on Relate | the tiles' blocks move into a graph, red lines run from the flawed package to its three projects, then the Relate line |
| 0:46-0:54 | Why | It shows the exact path to the flaw, even when buried inside other packages | your project, five unnamed packages, the package with a flaw |
| 0:54-0:59 | Check | It can check any upgrade before you make it | blue dots (flaws it fixes) against more red dots (new flaws it brings in) |
| 0:59-1:06 | The real tool | Click a project and its path to the flaw lights up | the real viewer, one click |
| 1:06-1:10 | AI | AI assistants can ask Blast too | a question bubble and Blast's answer |
| 1:10-1:21 | End card | The value again; free and open source | name, value line, repository URL, "Built on Relate" |

What is real: the tiles are the five example projects with their direct packages from the graph; "3 of 5" and the
fixed version come from `blast check lodash` and `blast fix`; the path has the length of the real
`blast why decode-uri-component` chain; the dots are the 15 resolved and 28 introduced advisories of the real
`blast diff`; the AI answer restates the real `check_blast_radius` result (exposed, 3 projects, a fixed version).
`collect()` in the build script still asserts each of these against live output.

Pauses, measured with `silencedetect`: 0.42 to 0.45 s between sentences, 0.76 to 0.81 s at scene changes (longest
gap 0.81 s), then the 3.4 s hold on the end card.

Build: `tools/tts_kokoro.py v5`, then `tools/make_video_v3.py v5` (script in `tools/narration_v5.py`, stage in
`tools/video_v5.html`). Same incremental cache as v4: full build 110 s, no-change rebuild 3 s.

## v6: two voice fixes

v6 is v5 with the same pictures and the same words; only two sentences of the voice changed (owner listening notes).

1. **"which projects"** (0:10 and 1:12). After "which", Kokoro's text front end tags "projects" as the verb and says
   pro-JECTS (`pɹəʤˈɛkts`). In the sentences that sounded right it uses the noun, PRO-jects (`pɹˈɑʤˌɛkts`). v6 pins
   those noun phonemes in both sentences with an override, the same way "lodash" is pinned.
2. **Closing sentence** (1:10). Its first phrase, up to the comma, is 0.8 of a semitone lower: resampled down, then
   `atempo` restores the length (measured on the clip: -0.7 semitones, 3.04 s before and 3.03 s after). The cut sits
   in the middle of the comma pause, so the join is silent.

Build: `tools/tts_kokoro.py v6`, then `tools/make_video_v3.py v6`. `tools/narration_v6.py` imports the v5 script,
swaps the two sentences and sets `STAGE = "v5"`, so the build reuses the v5 stage and its cached scenes: 2 sentences
synthesised, 2 of 8 scenes rendered, 31 s.

## v7 (claims narrowed after the second audit)

v6 said "the one upgrade that fixes them" and "check any upgrade". The tool recommends a candidate version checked against
the loaded advisories, and `blast diff` compares two lockfiles. v7 changes only those lines (answer, check, AI and end
scenes, and "exact path" to "shortest path"), and the AI scene says on screen and in the voice that the exchange is an
illustration. Stage `tools/video_v7.html`, script `tools/narration_v7.py` (imports v6). 88.1 s.
Build: `tools/tts_kokoro.py v7`, then `tools/make_video_v3.py v7`.
