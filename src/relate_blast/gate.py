"""Compare a candidate lockfile with the current one, and say in plain words whether the change is safe to merge."""

from __future__ import annotations

import os
import re

from . import advisories, analysis, ingest
from .parsers import _MINORS, _PLATFORMS, Lock, parse_lockfile
from .reach import reach_index, split_package
from .store import Store
from .versions import in_ranges


def compare(recs: list[dict], old_path: str, new_path: str, python: str | None = None, platform: str | None = None) -> tuple[Lock, Lock, list, list, int]:
    """Load both lockfiles into a throw-away in-memory graph under the given advisories.

    Returns (old lock, new lock, introduced rows, resolved rows, unchanged count). A target left open (no
    ``python`` or ``platform``) that a marker depends on is compared once per possible target, so a pin whose
    marker moves from one platform to another still shows up as introduced.
    """
    old, new = parse_lockfile(old_path, "before", python, platform), parse_lockfile(new_path, "after", python, platform)
    text = old.markers + " " + new.markers
    pys = [python] if python or not re.search(r"python_|implementation_version", text) else _MINORS
    pfs = [platform] if platform or not re.search(r"sys_platform|platform_system|os_name", text) else list(_PLATFORMS)
    if len(pys) * len(pfs) == 1:
        return _compare_once(recs, old, new)
    runs = [_run(recs, *(parse_lockfile(p, n, py, pf) for p, n in ((old_path, "before"), (new_path, "after"))))
            for py in pys for pf in pfs]
    key = analysis.finding_key
    introduced = {key(r): r for run in runs for r in run[2]}
    # resolved only if no target still has it after the change: a pin made Linux-only is not resolved for Linux
    still = {k for run in runs for k in run[5]}
    resolved = {key(r): r for run in runs for r in run[3] if key(r) not in introduced and key(r) not in still}
    unchanged = {k for run in runs for k in run[4]} - introduced.keys()
    return old, new, list(introduced.values()), list(resolved.values()), len(unchanged)


def _depth(lock: Lock) -> int:
    """Longest shortest-path from a direct dependency to any package (the graph walk stops at MAX_DEPTH)."""
    kids: dict[str, list[str]] = {}
    for a, b in lock.edges:
        kids.setdefault(a, []).append(b)
    seen, level, d = set(lock.direct), list(lock.direct), 0
    while level:
        level = [k for i in level for k in kids.get(i, ()) if k not in seen and not seen.add(k)]
        d += bool(level)
    return d


def open_axis_change(old: Lock, new: Lock) -> str | None:
    """Pins whose marker depends on the CPU or the Python patch version are not told apart by the per-target diff.

    If those markers differ between the two files, a pin may have moved to a target the diff did not look at.
    """
    if old.packages and not new.packages and not new.markers.strip():  # valid for a project with no dependencies (pins off by marker excepted), but also what a truncated file looks like
        return f"the candidate lists no dependencies at all while the current file has {len(old.packages)}, so it may be truncated. Check it was generated correctly."
    if old.unsupported or new.unsupported:
        return f"{old.unsupported or new.unsupported}, so the diff cannot see every dependency."
    deep = next((lk for lk in (old, new) if _depth(lk) >= analysis.MAX_DEPTH), None)
    if deep:
        return f"a dependency chain is {analysis.MAX_DEPTH} steps deep or more, and the graph does not follow chains that long."
    moved = sorted(n for n in old.root_groups.keys() & new.root_groups.keys() if old.root_groups[n] != new.root_groups[n])
    if moved:  # a new or removed dependency is an ordinary change; only a change of install group or extras is unmodelled
        return (f"{moved[0]} moved to another install group or asks for other extras (for example from dev to production), "
                "and the diff does not tell install groups apart. Check that change by hand.")
    if old.axis_markers == new.axis_markers:
        return None
    return ("a marker that depends on the CPU, the Python patch version, the Python implementation or a platform-specific branch changed, "
            "and the diff cannot tell those targets apart. Check the change by hand for those targets.")


def baseline_gap(old: Lock) -> str | None:
    """Why the old file was not fully read, so a finding that looks new may already be there. Marker changes do not count: a new pin is a real finding."""
    if old.unsupported:
        return f"{old.unsupported}, so the diff cannot see every dependency."
    if _depth(old) >= analysis.MAX_DEPTH:
        return f"a dependency chain is {analysis.MAX_DEPTH} steps deep or more, and the graph does not follow chains that long."
    return None


def uncovered(store: Store, lock: Lock, asked: set | None = None) -> list[str]:
    """Candidate package versions OSV was never queried for (not merely absent from the graph)."""
    asked = advisories.queried(store) if asked is None else asked
    return sorted(i for i, (n, v) in lock.packages.items() if advisories.queried_id(lock.ecosystem, n, v) not in asked)


def _compare_once(recs: list[dict], old: Lock, new: Lock) -> tuple[Lock, Lock, list, list, int]:
    o, n, introduced, resolved, steady, _ = _run(recs, old, new)
    return o, n, introduced, resolved, len(steady)


def _run(recs: list[dict], old: Lock, new: Lock) -> tuple[Lock, Lock, list, list, set, set]:
    """One target: (old, new, introduced rows, resolved rows, keys in both, keys after)."""
    mem = Store(":memory:")
    ingest.ingest(mem, [old, new])
    advisories.load_records(mem, recs)
    rows = analysis.summarize(analysis.exposure(mem))
    before, after = ([r for r in rows if r["project"] == p] for p in ("before", "after"))
    introduced, resolved, _ = analysis.diff_rows(before, after)
    k = lambda rs: {analysis.finding_key(r) for r in rs}
    return old, new, introduced, resolved, k(before) & k(after), k(after)


def _worst(rows: list[dict]) -> str:
    return max((r["severity"] for r in rows), key=advisories.sev_rank)


def lockfile_verdict(store: Store, project: str, candidate: str, python: str | None = None, platform: str | None = None) -> dict:
    """Gate for an agent: does the candidate lockfile add affected versions to what ``project`` has now?"""
    with store.snapshot():  # records and coverage from one view: a refresh in between must not lend new coverage to old records
        return _lockfile_verdict(store, project, candidate, python, platform)


def _lockfile_verdict(store: Store, project: str, candidate: str, python: str | None, platform: str | None) -> dict:
    if not advisories.has_feed(store):
        return {"verdict": "inconclusive", "reason": "No advisory feed is loaded, so nothing can be checked. Load one first."}
    recs = advisories.export_records(store)
    rows = store.run("MATCH (p:Project {name: $n}) RETURN p.lockfiles AS l", {"n": project})
    if not rows:
        return {"verdict": "inconclusive", "reason": f"Unknown project {project!r}. Use list_projects to see the names."}
    base = os.path.basename(candidate)
    stored = [f for f in rows[0]["l"] or [] if os.path.basename(f) == base]
    if len(stored) != 1:
        return {"verdict": "inconclusive", "reason": f"Project {project!r} has no single stored {base}, so there is nothing to compare against."}
    hashes = store.run("MATCH (p:Project {name: $n}) RETURN p.hashes AS h", {"n": project})[0]["h"] or []
    want = dict(zip(rows[0]["l"] or [], hashes)).get(stored[0])
    current = stored[0] if os.path.isabs(stored[0]) else os.path.join(ingest.ROOT, stored[0])
    try:  # every read and hash of either file: an unreadable baseline or candidate is never a pass or a crash
        if not os.path.isfile(current) or not os.path.isfile(candidate):
            return {"verdict": "inconclusive", "reason": "The current or the candidate lockfile is not on disk."}
        if os.path.samefile(current, candidate):
            return {"verdict": "inconclusive", "reason": f"The candidate is the same file the graph was scanned from ({base}), so an in-place edit has no baseline. "
                    "Edit a copy instead, and keep the scanned file as it was."}
        if not want or ingest._sha(current) != want:
            return {"verdict": "inconclusive", "reason": f"The {base} on disk is not the one the graph was scanned from, so it is not a trusted baseline. "
                    "Restore the old version (for example git show HEAD:<path>), rescan the project, then pass the edited file as a copy. "
                    "Or compare two files directly with `blast diff OLD NEW`."}
        old, new, introduced, resolved, _ = compare(recs, current, candidate, python, platform)
    except Exception as e:  # unreadable, undecodable, missing or malformed lockfile (an -r include too)
        return {"verdict": "inconclusive", "reason": f"Inconclusive: the current or the candidate lockfile could not be read ({e})"}
    out = {"project": project, "introduced": len(introduced), "resolved": len(resolved), "unchecked_lines": len(new.skipped),
           "new_findings": [{"advisory": r["advisory"], "severity": r["severity"], "package": r["package"].split(":", 1)[-1]}
                            for r in sorted(introduced, key=lambda r: -advisories.sev_rank(r["severity"]))[:10]]}
    scope = f"Checked against the {len({r['id'] for r in recs})} advisories loaded in this graph only."
    axis = open_axis_change(old, new)
    if introduced and old.skipped:  # the old file has lines Blast could not read, so "new" may be old
        out.update(verdict="inconclusive", reason=f"Inconclusive: {len(introduced)} finding(s) look new, but {len(old.skipped)} requirement line(s) in the current file have no exact pin and were not read, so they may not be new. {scope}")
    elif introduced and (gap := baseline_gap(old)):  # the old side was not fully read, so "new" may be old
        out.update(verdict="inconclusive", reason=f"Inconclusive: {len(introduced)} finding(s) look new, but {gap} {scope}")
    elif introduced:
        top = out["new_findings"][0]
        out.update(verdict="fail", reason=f"Fail: the change adds {len(introduced)} new finding(s), the worst {_worst(introduced)}, "
                   f"for example {top['advisory']} on {top['package']}."
                   + ("" if axis or new.skipped else f" It removes {len(resolved)}.") + f" {scope}")
    elif axis:
        out.update(verdict="inconclusive", reason=f"Inconclusive: {axis} {scope}")
    elif (gap := uncovered(store, new)):
        out.update(verdict="inconclusive", reason=f"Inconclusive: {len(gap)} version(s) in the candidate were never checked against the feed (for example {gap[0].split(':', 1)[-1]}). "
                   f"Run `blast diff OLD NEW --sync` to query osv.dev for them. {scope}")
    elif new.skipped or old.skipped:
        out.update(verdict="inconclusive", reason=f"Inconclusive: {len(new.skipped) + len(old.skipped)} requirement line(s) in the current or the candidate file have no exact pin and were not checked. {scope}")
    else:
        out.update(verdict="pass", reason=f"Pass: the change adds no new finding and removes {len(resolved)}. {scope}")
    if out["verdict"] == "inconclusive":  # an incomplete comparison confirms neither a removal nor a new finding
        out.pop("resolved")
        out["possibly_introduced"], out["possibly_new_findings"] = out.pop("introduced"), out.pop("new_findings")
    elif axis or new.skipped:
        out.pop("resolved")  # a failure is confirmed by the new findings; the removal count came from a partial comparison
    return out


def bump_verdict(store: Store, project: str, spec: str) -> dict:
    """Gate for a single ``name@version`` bump: is that exact version covered by a loaded advisory?

    Only the named version is checked. What the new version pulls in needs a candidate lockfile.
    """
    with store.snapshot():  # records and coverage from one view, as in lockfile_verdict
        return _bump_verdict(store, project, spec)


def _bump_verdict(store: Store, project: str, spec: str) -> dict:
    eco, name, ver = split_package(spec)
    if not ver:
        return {"verdict": "inconclusive", "reason": "Give the bump as name@version."}
    if not advisories.has_feed(store):
        return {"verdict": "inconclusive", "reason": "No advisory feed is loaded, so nothing can be checked. Load one first."}
    index, nodes = reach_index(store)
    if project not in index:
        return {"verdict": "inconclusive", "reason": f"Unknown project {project!r}. Use list_projects to see the names."}
    ecos = {nodes[i]["eco"] for i in index[project] if analysis.same_name(nodes[i]["eco"], nodes[i]["name"], name) and eco in (None, nodes[i]["eco"])}
    if len(ecos) != 1:
        return {"verdict": "inconclusive", "reason": f"{name} is not a dependency of {project}, or it is ambiguous; add the ecosystem, like npm:{name}@{ver}."}
    eco = ecos.pop()
    hits = [r for r in advisories.export_records(store) if r["ecosystem"] == eco and analysis._canon(eco, r["package"]) == analysis._canon(eco, name)
            and in_ranges(ver, r["ranges"], r["versions"], eco) is not None]
    if hits:
        worst = max(hits, key=lambda r: advisories.sev_rank(r["severity"]))
        return {"verdict": "fail", "project": project, "advisories": [r["id"] for r in hits][:10],
                "reason": f"Fail: {name}@{ver} is covered by {len(hits)} loaded {'advisory' if len(hits) == 1 else 'advisories'}, the worst {worst['severity']} ({worst['id']})."}
    if advisories.queried_id(eco, name, ver) not in advisories.queried(store):
        return {"verdict": "inconclusive", "project": project, "advisories": [],
                "reason": f"Inconclusive: the feed was never queried for {name}@{ver}, so an empty result proves nothing. "
                          "Run `blast diff OLD NEW --sync` on a candidate lockfile that holds it."}
    return {"verdict": "pass", "project": project, "advisories": [],
            "reason": f"Pass: no loaded advisory covers {name}@{ver}. This checks that version only, not what it pulls in; use a candidate lockfile for that."}
