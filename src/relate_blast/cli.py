"""blast: command line front-end."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error

from . import __version__, advisories, analysis, gate, ingest, reach, viz
from .parsers import parse_lockfile
from .store import DEFAULT_DB, Store

ROOT = ingest.ROOT
SNAPSHOT = os.path.join(ROOT, "data", "osv-snapshot.json")
EXAMPLES = os.path.join(ROOT, "examples")
COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
SEV_COLOR = {"CRITICAL": "1;31", "HIGH": "31", "MODERATE": "33", "MEDIUM": "33", "LOW": "36"}


_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean(s) -> str:
    """Untrusted text (advisory summaries, ids, project names) must not carry terminal control codes."""
    return _CTRL.sub("?", str(s))


def c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def sev(s: str) -> str:
    return c(f"{s:<8}", SEV_COLOR.get(s, "2"))


def short(pid: str) -> str:
    return clean(pid.split(":", 1)[-1])


def cmd_scan(a, store):
    r = ingest.scan_paths(store, a.paths, a.name, a.python, a.platform)
    for msg in r["skipped"]:
        print(f"skipped: {clean(msg)}", file=sys.stderr)
    for msg in r["incomplete"]:
        print(f"warning: incomplete graph, so a clean exposure report is not proof. {clean(msg)}", file=sys.stderr)
    if r["unpinned"]:
        print(f"warning: {len(r['unpinned'])} requirement line(s) have no exact pin and are not in the graph, e.g. {clean(r['unpinned'][0])!r}", file=sys.stderr)
    if r["projects"]:
        print(f"scanned {clean(', '.join(r['projects']))}: {r['packages']} packages, {r['edges']} dependency edges, {r['affects']} advisory matches")


def cmd_advisories(a, store):
    if a.action == "load":
        n = advisories.load_file(store, a.file or SNAPSHOT)
        print(f"loaded advisories; {n} package matches")
    else:
        recs, n = advisories.sync_osv(store, a.snapshot)
        print(f"fetched {recs} advisories from osv.dev; {n} package matches" + (f"; snapshot -> {a.snapshot}" if a.snapshot else ""))


def cmd_exposure(a, store):
    if not advisories.has_feed(store):  # without advisory data "no exposure" would read as a clean result
        print("blast: no advisory feed loaded: run `blast advisories load` or `blast advisories sync`; there is nothing to report yet", file=sys.stderr)
        sys.exit(2)
    rows = analysis.summarize(analysis.exposure(store, a.project, a.min_severity, a.prod_only))
    if a.json:
        print(json.dumps(rows, indent=1))
        return
    if not rows:
        if a.project and a.project not in {p["n"] for p in store.run("MATCH (p:Project) RETURN p.name AS n")}:
            print(f"unknown project {clean(a.project)!r}: run `blast stats` or `blast scan` first")
        else:
            print("no known exposure")
        return
    for r in rows[: a.limit]:
        fix = f"fixed in {r['fixed']} (check later versions)" if r["fixed"] else "no fix released"
        via = " > ".join(short(x) for x in min(r["chains"], key=len))
        extra = f" (+{r['paths'] - 1} more path{'s' if r['paths'] > 2 else ''})" if r["paths"] > 1 else ""
        print(f"{sev(r['severity'])} {clean(r['project']):<10} {clean(r['advisory']):<22} {via}{extra}  [{fix}]" + ("  (dev only)" if r["dev"] else ""))
    if len(rows) > a.limit:
        print(f"... {len(rows) - a.limit} more (use --limit N, --min-severity HIGH or --project NAME)")
    by = {}
    for r in rows:
        by[r["project"]] = by.get(r["project"], 0) + 1
    print("\n" + ", ".join(f"{clean(p)}: {n}" for p, n in sorted(by.items())) + f"  | {len(rows)} exposures")


def cmd_fix(a, store):
    if not advisories.has_feed(store):  # without advisory data "0 exposures" would read as a clean result
        print("blast: no advisory feed loaded: run `blast advisories load` or `blast advisories sync`; there is nothing to plan yet", file=sys.stderr)
        sys.exit(2)
    plan = analysis.fix_plan(store, a.project, a.min_severity, a.prod_only)
    if a.json:
        print(json.dumps(plan, indent=1))
        return
    print(f"{plan['exposed_items']} exposures over {plan['paths']} advisory-path matches ({plan['chains']} distinct chains). Greedy plan (heuristic, this snapshot). Targets clear the loaded advisories only; whether a project can install them is not checked.\n")
    done = 0
    for i, s in enumerate(plan["steps"][: a.limit], 1):
        done += s["own"] + s["downstream"]
        if s["upgrade_to"]:
            to = f" -> {s['upgrade_to']}"
        elif s["role"] == "vulnerable package":
            to = " -> (no known safe version)"
        else:
            to = " -> (no target known: look for a release that drops it)"
        parts = [f"{s['own']} own", f"{s['downstream']} downstream (unverified)"]
        if s["no_fix"]:
            parts.append(f"{s['no_fix']} no fix available")
        print(f"{i:>2}. {short(s['package'])}{to}  [{s['role']}]  potentially covers {s['own'] + s['downstream']} [{', '.join(parts)}] ({s['worst']}) in {clean(', '.join(s['projects']))}  | cumulative {done}/{plan['exposed_items']}")
        if s["witness"]:
            w = s["witness"]
            print(f"      seen clean in {clean(w['project'])}: {short(w['package'])} and the {w['dependencies']} {'package' if w['dependencies'] == 1 else 'packages'} under it there have no loaded advisory (evidence, not proof: {clean(', '.join(s['projects']))} may resolve them differently)")
        if s["reopened_by"]:
            print(f"      note: {clean(', '.join(s['reopened_by']))} also affect(s) lower versions; target raised to the first version no known advisory covers" if s["upgrade_to"] else f"      note: {clean(', '.join(s['reopened_by']))} affect every candidate; no safe version known")
    if plan["uncovered"]:
        print(f"\n{plan['uncovered']} exposures are NOT covered by any step (the plan found no safe version and no parent upgrade that covers them; it does not check what a parent's new release pulls in).")
    if plan["no_fix_items"]:
        n = plan['no_fix_items']
        print(f"\n{n} exposure{'s have' if n != 1 else ' has'} no released fix in this snapshot; upgrading that package cannot resolve {'them' if n != 1 else 'it'} (a parent that drops it might).")
    if plan["steps"] and plan["steps"][0]["role"] != "vulnerable package":
        print("\nnote: transitive/direct parents resolve the exposure only if their new release stops pulling the vulnerable version.")
    print("\nnote: 'own' = on that package with a released fix; 'downstream' counts depend on the new release dropping the vulnerable child.")


def cmd_shared(a, store):
    rows = analysis.shared_exposure(store)
    if a.json:
        print(json.dumps(rows, indent=1))
        return
    if not rows:
        print("no vulnerable package is shared by several projects")
    for r in rows[: a.limit]:
        print(f"{short(r['package']):<28} {r['advisory_count']:>3} advisor{'ies' if r['advisory_count'] != 1 else 'y  '}  shared by {clean(', '.join(r['projects']))}")


def cmd_cypher(a, store):
    for name, q in analysis.QUERIES.items():
        print(f"// {name}\n{q.strip()}\n")
    print("// diff: loads both lockfiles into an in-memory Relate graph and runs the exposure query on it")


def cmd_why(a, store):
    rows = analysis.why(store, a.package, a.project)
    if not rows:
        print(f"{clean(a.package)}: not in the graph")
    for r in rows:
        print(f"{clean(r['project'])}: " + " -> ".join(short(x) if i else x for i, x in enumerate(r["chain"])))


def cmd_check(a, store):
    r = analysis.blast_radius(store, a.package, a.ecosystem)
    if a.json:
        print(json.dumps(r, indent=1))
        return
    if not r["found"]:
        print(f"{clean(a.package)}: not in the graph (scan a project that uses it first)")
        return
    for p in r["results"]:
        print(f"{clean(p['package'])}  {p['verdict']}  | {p['transitive_dependents']} transitive dependents in {clean(', '.join(p['projects_affected'])) or '-'}")
        for adv in p["advisories"][:8]:
            print(f"   {sev(adv['severity'])} {clean(adv['id'])}  {clean(adv['summary'][:70])}  [{('fixed in ' + adv['fixed']) if adv['fixed'] else 'no fix released'}]")
        if len(p["advisories"]) > 8:
            print(f"   ... {len(p['advisories']) - 8} more")
        if p["fix_to"]:
            print(f"   candidate version {p['fix_to']} (checked against the loaded feed only)")


def cmd_diff(a, store):
    with store.snapshot():  # records, feed flag and coverage from one view
        recs, feed, asked = advisories.export_records(store), advisories.has_feed(store), advisories.queried(store)
    if not feed:
        print("error: no advisory feed is loaded (run `blast advisories load` or `blast advisories sync` first); refusing to report a clean diff", file=sys.stderr)
        sys.exit(2)
    old, new_lock, new, gone, steady = gate.compare(recs, a.old, a.new, a.python, a.platform)
    gap = gate.uncovered(store, new_lock, asked)
    if gap and a.sync:  # ask osv.dev about the candidate's versions too, then compare again
        triples = [(new_lock.ecosystem, *new_lock.packages[i]) for i in gap]
        fetched = advisories.fetch_osv(triples)
        # keep the answer (the agent gate reads the same store) and judge against the merged feed as written,
        # so a concurrent refresh neither gets overwritten nor leaves the verdict on stale records
        recs, asked = advisories.merge_records(store, fetched, [advisories.queried_id(*t) for t in triples])
        old, new_lock, new, gone, steady = gate.compare(recs, a.old, a.new, a.python, a.platform)
        gap = gate.uncovered(store, new_lock, asked)
    axis = gate.open_axis_change(old, new_lock)
    partial = bool(axis or gap or old.skipped or new_lock.skipped or gate.baseline_gap(old))  # something was not read: no removal is confirmed
    print(f"{a.old} -> {a.new}")
    if partial:  # a "resolved" or "unchanged" count, and a "new" finding, would mislead
        print(f"  introduced: {len(new)}{' (not all confirmed new)' if old.skipped or gate.baseline_gap(old) else ''}   resolved and unchanged: not reliable, see below")
    else:
        print(f"  introduced: {len(new)}   resolved: {len(gone)}   unchanged: {steady}")
    if len(new) > 20:
        print(f"  showing 20 of {len(new)} introduced exposures")
    if len(gone) > 20 and not partial:
        print(f"  showing 20 of {len(gone)} resolved exposures")
    for r in sorted(new, key=lambda r: -advisories.sev_rank(r["severity"]))[:20]:
        print(c("  + ", "31") + f"{clean(r['severity']):<8} {clean(r['advisory'])}  via {' > '.join(short(x) for x in min(r['chains'], key=len))}")
    for r in ([] if partial else sorted(gone, key=lambda r: -advisories.sev_rank(r["severity"]))[:20]):  # with open targets a "resolved" row is not confirmed
        print(c("  - ", "32") + f"{clean(r['severity']):<8} {clean(r['advisory'])}  was via {' > '.join(short(x) for x in min(r['chains'], key=len))}")
    print("  coverage: advisories come from the loaded feed (data/osv-snapshot.json or the last sync); a version it was never queried for can hide an advisory.")
    for lk, path in ((old, a.old), (new_lock, a.new)):
        if lk.skipped:
            print(f"  warning: {path}: {len(lk.skipped)} requirement line(s) without an exact pin were not checked, e.g. {clean(lk.skipped[0])!r}", file=sys.stderr)
    if axis:
        print(f"  inconclusive: {axis}", file=sys.stderr)
    if gap:
        print(f"  inconclusive: {len(gap)} version(s) in the candidate were never checked against the feed, e.g. {clean(gap[0].split(':', 1)[-1])}. Run again with --sync to query osv.dev for them.", file=sys.stderr)
    if a.fail_on_new and new and not old.skipped and not gate.baseline_gap(old):  # an unread baseline cannot confirm a finding is new
        sys.exit(1)
    if a.fail_on_new and (new_lock.skipped or old.skipped or axis or gap):
        sys.exit(2)  # the diff could not see everything: no clean verdict


def cmd_drill(a, store):
    d = reach.drill(store, a.package)
    if a.json:
        print(json.dumps(d, indent=1))
        return
    if not d["found"]:
        print(f"{clean(a.package)}: not in the graph (scan a project that uses it first)")
        return
    vers = ", ".join(d["versions_in_graph"])
    print(f"If {clean(a.package)} were compromised: {d['total_projects']} of {d['of']} projects reach it (versions in the graph: {clean(vers)})")
    for p in d["projects"]:
        print(f"  {clean(p['project']):<14} {' -> '.join(short(x) for x in p['chain'])}  [{p['hops']} hop{'s' if p['hops'] != 1 else ''} from a direct dependency]")


def cmd_spof(a, store):
    rows = reach.spof(store, a.limit)
    if a.json:
        print(json.dumps(rows, indent=1))
        return
    print("Packages ranked by score = sum over projects of 1 / (1 + hops to the nearest copy): closer and wider rank higher.")
    for r in rows:
        print(f"{clean(r['package']):<34} {r['count']} projects  nearest {r['nearest']} hop(s)  score {r['score']:<5} {clean(', '.join(r['projects']))}")


def cmd_viz(a, store):
    html = viz.build(store, a.project, a.min_severity)
    with open(a.output, "w") as f:
        f.write(html)
    print(f"wrote {a.output} ({len(html) // 1024} KB, open it in a browser)")


def cmd_query(a, store):
    rows = store.run(a.cypher)
    print(json.dumps(rows[: a.limit], indent=1, default=str))


def cmd_stats(a, store):
    for k, v in store.counts().items():
        print(f"{k:<11}{v}")


def cmd_demo(a, store):
    """Rebuild the committed demo store from the bundled example lockfiles + OSV snapshot (offline)."""
    r = ingest.scan_paths(store, [EXAMPLES])  # examples/candidates/ is skipped (diff-only lockfiles)
    n = advisories.load_file(store, SNAPSHOT)
    print(f"demo store at {store.path}: {clean(', '.join(r['projects']))}; {n} advisory matches")
    cmd_stats(a, store)


def cmd_mcp(a, store):
    from .mcp_server import serve

    serve(a.db, a.read_only)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="blast", description="Dependency blast radius on a Relate graph.")
    p.add_argument("--db", default=DEFAULT_DB, help="Relate store file (default: data/blast.rl or $BLAST_DB)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help, **kw):
        sp = sub.add_parser(name, help=help, **kw)
        sp.set_defaults(fn=fn)
        return sp

    sp = add("scan", cmd_scan, "ingest lockfiles (file or directory, recursive)")
    sp.add_argument("paths", nargs="+")
    sp.add_argument("--name", help="project name (default: directory name)")
    sp.add_argument("--python", help="target Python for requirements.txt markers, like 3.12 or 3.12.4 (left out: every version counts as possible)")
    sp.add_argument("--platform", choices=["linux", "darwin", "win32"], help="target OS for requirements.txt markers (left out: every OS counts as possible)")
    sp = add("advisories", cmd_advisories, "load the bundled snapshot or sync from osv.dev")
    sp.add_argument("action", choices=["load", "sync"])
    sp.add_argument("--file")
    sp.add_argument("--snapshot", help="with sync: also write the fetched feed to this JSON file")
    for name, fn, h in (("exposure", cmd_exposure, "vulnerabilities reachable from projects"), ("fix", cmd_fix, "greedy upgrade plan covering the most exposure")):
        sp = add(name, fn, h)
        sp.add_argument("--project")
        sp.add_argument("--min-severity", choices=["LOW", "MODERATE", "HIGH", "CRITICAL"])
        sp.add_argument("--limit", type=int, default=40)
        sp.add_argument("--json", action="store_true")
        sp.add_argument("--prod-only", action="store_true", help="leave out exposure reached only through dev dependencies (npm devDependencies, uv dev groups; other lockfiles count everything as production)")
    sp = add("shared", cmd_shared, "vulnerable packages shared by several projects (the same package version is in several projects)")
    sp.add_argument("--limit", type=int, default=40)
    sp.add_argument("--json", action="store_true")
    add("cypher", cmd_cypher, "print the seven main Cypher queries Blast runs in Relate")
    sp = add("why", cmd_why, "why is this package in my project?")
    sp.add_argument("package", help="name or name@version")
    sp.add_argument("--project")
    sp = add("check", cmd_check, "blast radius of a package before you change it")
    sp.add_argument("package", help="name or name@version")
    sp.add_argument("--ecosystem", choices=["npm", "PyPI", "crates.io"])
    sp.add_argument("--json", action="store_true")
    sp = add("diff", cmd_diff, "exposure introduced/resolved between two lockfiles")
    sp.add_argument("old")
    sp.add_argument("new")
    sp.add_argument("--python", help="target Python for requirements.txt markers, like 3.12 or 3.12.4 (left out: every version counts as possible)")
    sp.add_argument("--platform", choices=["linux", "darwin", "win32"], help="target OS for requirements.txt markers (left out: every OS counts as possible)")
    sp.add_argument("--fail-on-new", action="store_true", help="exit 1 if the change introduces exposure, 2 if it cannot be fully checked (CI gate)")
    sp.add_argument("--sync", action="store_true", help="also ask osv.dev about candidate versions the feed never covered, and remember the answer in the store (network)")
    sp = add("drill", cmd_drill, "incident drill: treat a package as compromised and list every project that reaches it")
    sp.add_argument("package", help="[ecosystem:]name[@version], like npm:braces or npm:lodash@4.17.15")
    sp.add_argument("--json", action="store_true")
    sp = add("spof", cmd_spof, "single points of failure: packages ranked by how widely and how closely projects reach them")
    sp.add_argument("--limit", type=int, default=15)
    sp.add_argument("--json", action="store_true")
    sp = add("viz", cmd_viz, "write a self-contained HTML graph of the exposure")
    sp.add_argument("-o", "--output", default="blast.html")
    sp.add_argument("--project")
    sp.add_argument("--min-severity", choices=["LOW", "MODERATE", "HIGH", "CRITICAL"])
    sp = add("query", cmd_query, "run raw Cypher")
    sp.add_argument("cypher")
    sp.add_argument("--limit", type=int, default=50)
    add("stats", cmd_stats, "node and relationship counts")
    add("demo", cmd_demo, "rebuild the demo store from bundled examples (offline)")
    sp = add("mcp", cmd_mcp, "serve the MCP server on stdio")
    sp.add_argument("--read-only", action="store_true", help="leave out scan_lockfile, so the store cannot be changed (use this on the bundled demo store)")
    return p


def main(argv: list[str] | None = None) -> None:
    a = build_parser().parse_args(argv)
    reads = a.cmd in ("exposure", "fix", "shared", "why", "check", "drill", "spof", "viz", "query", "stats") or (a.cmd == "diff" and not a.sync)
    if reads and a.db != ":memory:" and not os.path.exists(a.db):  # a typo in --db must not create an empty store that then looks clean
        print(f"blast: store {a.db} does not exist; scan a project first or point --db at the bundled data/blast.rl", file=sys.stderr)
        sys.exit(2)
    store = None if a.cmd in ("mcp", "cypher") else Store(a.db)
    try:
        a.fn(a, store)
        if a.cmd in ("exposure", "fix", "shared", "why", "check", "drill", "spof", "viz"):
            for msg in ingest.incomplete(store):  # saved at scan time: a later report must not look complete
                print(f"warning: incomplete graph, so an empty or clean answer is not proof. {clean(msg)}", file=sys.stderr)
    except (urllib.error.URLError, TimeoutError) as e:  # a timeout while reading the answer is a TimeoutError, not a URLError
        print(f"blast: cannot reach osv.dev ({getattr(e, 'reason', e) or 'timed out'}); try again online", file=sys.stderr)
        sys.exit(2)  # incomplete check, same code as the other "could not fully check" exits
    except (OSError, ValueError) as e:  # any other parse or IO error (both network errors above are OSErrors too)
        print(f"blast: {e}", file=sys.stderr)
        sys.exit(2)  # exit 1 is kept for "a confirmed new finding"


if __name__ == "__main__":
    main()
