"""Compare a candidate lockfile with the current one, and say in plain words whether the change is safe to merge."""

from __future__ import annotations

import os

from . import advisories, analysis, ingest
from .parsers import Lock, parse_lockfile
from .reach import reach_index, split_package
from .store import Store
from .versions import in_ranges


def compare(recs: list[dict], old_path: str, new_path: str, python: str | None = None, platform: str | None = None) -> tuple[Lock, Lock, list, list, int]:
    """Load both lockfiles into a throw-away in-memory graph under the given advisories.

    Returns (old lock, new lock, introduced rows, resolved rows, unchanged count).
    """
    mem = Store(":memory:")
    old, new = parse_lockfile(old_path, "before", python, platform), parse_lockfile(new_path, "after", python, platform)
    ingest.ingest(mem, [old, new])
    advisories.load_records(mem, recs)
    rows = analysis.summarize(analysis.exposure(mem))
    introduced, resolved, steady = analysis.diff_rows(
        [r for r in rows if r["project"] == "before"], [r for r in rows if r["project"] == "after"]
    )
    return old, new, introduced, resolved, steady


def _worst(rows: list[dict]) -> str:
    return max((r["severity"] for r in rows), key=advisories.sev_rank)


def lockfile_verdict(store: Store, project: str, candidate: str, python: str | None = None) -> dict:
    """Gate for an agent: does the candidate lockfile add affected versions to what ``project`` has now?"""
    recs = advisories.export_records(store)
    if not recs:
        return {"verdict": "inconclusive", "reason": "No advisory feed is loaded, so nothing can be checked. Load one first."}
    rows = store.run("MATCH (p:Project {name: $n}) RETURN p.lockfiles AS l", {"n": project})
    if not rows:
        return {"verdict": "inconclusive", "reason": f"Unknown project {project!r}. Use list_projects to see the names."}
    base = os.path.basename(candidate)
    stored = [f for f in rows[0]["l"] or [] if os.path.basename(f) == base]
    if len(stored) != 1:
        return {"verdict": "inconclusive", "reason": f"Project {project!r} has no single stored {base}, so there is nothing to compare against."}
    current = stored[0] if os.path.isabs(stored[0]) else os.path.join(ingest.ROOT, stored[0])
    if not os.path.isfile(current) or not os.path.isfile(candidate):
        return {"verdict": "inconclusive", "reason": "The current or the candidate lockfile is not on disk."}
    old, new, introduced, resolved, _ = compare(recs, current, candidate, python)
    out = {"project": project, "introduced": len(introduced), "resolved": len(resolved), "unchecked_lines": len(new.skipped),
           "new_findings": [{"advisory": r["advisory"], "severity": r["severity"], "package": r["package"].split(":", 1)[-1]}
                            for r in sorted(introduced, key=lambda r: -advisories.sev_rank(r["severity"]))[:10]]}
    scope = f"Checked against the {len({r['id'] for r in recs})} advisories loaded in this graph only."
    if introduced:
        top = out["new_findings"][0]
        out.update(verdict="fail", reason=f"Fail: the change adds {len(introduced)} new finding(s), the worst {_worst(introduced)}, "
                   f"for example {top['advisory']} on {top['package']}. It removes {len(resolved)}. {scope}")
    elif new.skipped:
        out.update(verdict="inconclusive", reason=f"Inconclusive: {len(new.skipped)} requirement line(s) in the candidate have no exact pin and were not checked. {scope}")
    else:
        out.update(verdict="pass", reason=f"Pass: the change adds no new finding and removes {len(resolved)}. {scope}")
    return out


def bump_verdict(store: Store, project: str, spec: str) -> dict:
    """Gate for a single ``name@version`` bump: is that exact version covered by a loaded advisory?

    Only the named version is checked. What the new version pulls in needs a candidate lockfile.
    """
    eco, name, ver = split_package(spec)
    if not ver:
        return {"verdict": "inconclusive", "reason": "Give the bump as name@version."}
    index, nodes = reach_index(store)
    if project not in index:
        return {"verdict": "inconclusive", "reason": f"Unknown project {project!r}. Use list_projects to see the names."}
    ecos = {nodes[i]["eco"] for i in index[project] if nodes[i]["name"] == name and eco in (None, nodes[i]["eco"])}
    if len(ecos) != 1:
        return {"verdict": "inconclusive", "reason": f"{name} is not a dependency of {project}, or it is ambiguous; add the ecosystem, like npm:{name}@{ver}."}
    eco = ecos.pop()
    hits = [r for r in advisories.export_records(store) if r["ecosystem"] == eco and analysis._canon(eco, r["package"]) == analysis._canon(eco, name)
            and in_ranges(ver, r["ranges"], r["versions"]) is not None]
    if hits:
        worst = max(hits, key=lambda r: advisories.sev_rank(r["severity"]))
        return {"verdict": "fail", "project": project, "advisories": [r["id"] for r in hits][:10],
                "reason": f"Fail: {name}@{ver} is covered by {len(hits)} loaded advisory(ies), the worst {worst['severity']} ({worst['id']})."}
    return {"verdict": "pass", "project": project, "advisories": [],
            "reason": f"Pass: no loaded advisory covers {name}@{ver}. This checks that version only, not what it pulls in; use a candidate lockfile for that."}
