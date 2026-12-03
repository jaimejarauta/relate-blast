# Owner steps (nothing here was done for you: no sign-ups, no logins, no remote, no pushes)

Deadline: Friday 2026-12-11 18:00 PST = Saturday 2026-12-12 03:00 Madrid. Aim to submit by Dec 9.

1. Register on Devpost for the hackathon: open https://relate.devpost.com/ , click **Join hackathon** (green button, top right), log in or **Sign up** with your Devpost account, accept the rules there yourself.
2. Read the live rules once more: https://relate.devpost.com/rules (they were edited on Nov 13, 24 and 27). Re-check "AI-assisted development" (you must describe AI use: already done in `docs/DEVPOST_SUBMISSION.md`).
3. Check the numbers in the narration against your machine: in the repo run `rm data/blast.rl && blast demo && blast fix --limit 4 && blast diff examples/webshop/package-lock.json examples/candidates/webshop-next/package-lock.json`. If counts differ from `docs/VIDEO_SCRIPT.md`, edit the script.
4. Create the public GitHub repo and push (from this folder, with `gh auth status` logged in as you):
   `gh repo create relate-blast --public --source /Users/jaimejarauta/Desktop/Others/Kaggle/relate-hackathon.nosync --push`
   (add `--remote origin` if gh asks). If the name `relate-blast` is taken, use `relate-<other-name>` and update the clone URL in `README.md` and `docs/DEVPOST_SUBMISSION.md` (`jaimejarauta`).
5. Replace the `jaimejarauta` placeholder in `README.md` (clone URL) with your GitHub username, commit and push.
6. Add the required topic tag: open https://github.com/<your-user>/relate-blast , click the gear icon next to **About**, under **Topics** type `relate` and press Enter, also add `relate-neo4j-hackathon`, click **Save changes**. The repo must stay public and tagged until Dec 17.
7. Record the video (max 2:00) following `docs/VIDEO_SCRIPT.md`: QuickTime Player > File > **New Screen Recording**, narrate with your own voice. Upload to YouTube as **Public** or **Unlisted** (https://studio.youtube.com , **Create** > **Upload videos**), no login needed to view.
8. Verify on a clean clone: `git clone https://github.com/<your-user>/relate-blast /tmp/rb && cd /tmp/rb && python3 -m venv .venv && . .venv/bin/activate && pip install -e . && blast exposure --limit 5`.
9. Submit: open https://relate.devpost.com/ , click **My projects** (or **Join hackathon** > **Start a project**), **Create project**, paste the fields from `docs/DEVPOST_SUBMISSION.md`, add the GitHub URL, video URL and the PNGs in `docs/shots/`, click **Submit project**. Before the deadline you may edit it.
10. After submitting, confirm the entry shows under **Project gallery** at https://relate.devpost.com/project-gallery and that the repo is visible when logged out.
11. Optional, helps visibility: say hello in the Neo4j Community Discord channel linked from the contest page; star https://github.com/relatedb/relate.
12. Optional, +usability: enable GitHub Pages (repo Settings > Pages > Deploy from branch `main`, folder `/docs`) so judges can open https://jaimejarauta.github.io/relate-blast/blast-demo.html without cloning; if it works, add that link to the README top and the Devpost "Try it out" links.
13. Record the video with the new flow (`blast fix`, `blast shared`, `blast viz` click legacy-build, `blast diff`, MCP check); numbers in `docs/VIDEO_SCRIPT.md` were updated to the 5-project store (765 packages, 226 advisories, top-4 plan 142/208).
14. Ready-made video, instead of recording one (steps 7 and 13): `docs/video/blast-demo-v6.mp4` (1:21, plain-language version: one story, three numbers; generated voice, no music, captions burned in; `.srt` next to it; v5 is the same video before two voice fixes, v4 (1:53) and v3 are the longer, more technical cuts). Watch it once with sound, then upload it to YouTube as **Public** or **Unlisted** and paste the URL into Devpost. Storyboard and build notes: `docs/video/PITCH_NOTES.md`; rebuild with `tools/make_video_v3.py v6`.
