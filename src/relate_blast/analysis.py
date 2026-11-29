"""Graph questions. The heavy lifting is Cypher variable-length path matching in Relate."""

from __future__ import annotations

from collections import defaultdict

from .advisories import sev_rank
from .store import Store
from .versions import vkey

MAX_DEPTH = 64  # dependency chains deeper than this are not followed

# Walk from the advisory outwards: selective start, so no blind expansion of the whole DAG.
EXPOSURE_CYPHER = f"""
MATCH path = (a:Advisory)-[x:AFFECTS]->(v:Package)<-[:DEPENDS_ON*0..{MAX_DEPTH}]-(d:Package)<-[dr:DIRECT]-(pr:Project)
WHERE ($project IS NULL OR pr.name = $project)
  AND all(r IN relationships(path) WHERE type(r) <> 'DEPENDS_ON' OR r.project = pr.name)
RETURN pr.name AS project, a.id AS advisory, a.severity AS severity, a.summary AS summary,
       x.fixed AS fixed, v.id AS package, dr.dev AS dev,
       [n IN nodes(path) | coalesce(n.id, n.name)] AS rev_chain
"""


WHY_CYPHER = f"""
MATCH path = (v:Package)<-[:DEPENDS_ON*0..{MAX_DEPTH}]-(d:Package)<-[:DIRECT]-(pr:Project)
WHERE v.name = $name AND ($ver = '' OR v.version = $ver) AND ($project IS NULL OR pr.name = $project)
  AND all(r IN relationships(path) WHERE type(r) <> 'DEPENDS_ON' OR r.project = pr.name)
RETURN pr.name AS project, v.id AS package, [n IN nodes(path) | coalesce(n.id, n.name)] AS rev
"""

CHECK_CYPHER = """
MATCH (v:Package) WHERE v.name = $name AND ($ver = '' OR v.version = $ver) AND ($eco IS NULL OR v.ecosystem = $eco)
OPTIONAL MATCH (a:Advisory)-[x:AFFECTS]->(v)
RETURN v.id AS id, v.ecosystem AS ecosystem, v.version AS version,
       collect(CASE WHEN a IS NULL THEN NULL ELSE {id: a.id, severity: a.severity, summary: a.summary, fixed: x.fixed} END) AS advisories
ORDER BY id
"""

DEPENDENTS_CYPHER = f"""
MATCH path = (v:Package {{id: $id}})<-[:DEPENDS_ON*1..{MAX_DEPTH}]-(u:Package)
WHERE all(r IN relationships(path) WHERE r.project = relationships(path)[0].project)
RETURN count(DISTINCT u) AS n
"""


def split_spec(spec: str) -> tuple[str, str]:
    """'name', 'name@1.2', '@scope/name', '@scope/name@1.2' -> (name, version or '')."""
    i = spec.rfind("@")
    return (spec, "") if i <= 0 else (spec[:i], spec[i + 1 :])


def exposure(store: Store, project: str | None = None, min_severity: str | None = None) -> list[dict]:
    rows = store.run(EXPOSURE_CYPHER, {"project": project})
    out = []
    floor = sev_rank(min_severity) if min_severity else 0
    for r in rows:
        if sev_rank(r["severity"]) < floor:
            continue
        chain = list(reversed(r["rev_chain"]))  # [project, direct, ..., vulnerable package, advisory]
        out.append(
            {
                "project": r["project"],
                "advisory": r["advisory"],
                "severity": r["severity"],
                "summary": r["summary"],
                "fixed": r["fixed"],
                "package": r["package"],
                "dev": bool(r["dev"]),
                "direct": chain[1],
                "depth": len(chain) - 3,  # 0 = vulnerable package is itself a direct dependency
                "chain": chain[1:-1],
            }
        )
    out.sort(key=lambda e: (-sev_rank(e["severity"]), e["project"], e["package"], e["advisory"], e["depth"]))
    return out


def summarize(rows: list[dict]) -> list[dict]:
    """One line per (project, advisory, package): collapse parallel paths."""
    g: dict[tuple, dict] = {}
    for r in rows:
        k = (r["project"], r["advisory"], r["package"])
        if k not in g:
            g[k] = {**r, "paths": 0, "chains": []}
        g[k]["paths"] += 1
        g[k]["chains"].append(r["chain"])
        g[k]["depth"] = min(g[k]["depth"], r["depth"])
    return sorted(g.values(), key=lambda e: (-sev_rank(e["severity"]), e["project"], e["package"], e["advisory"]))


def fix_plan(store: Store, project: str | None = None, min_severity: str | None = None) -> dict:
    """Greedy set cover over exposed (project, advisory, package) items.

    A package covers an item only if it sits on *every* path to the vulnerable package,
    so replacing it really removes the exposure (assuming its replacement stops pulling
    the vulnerable version in; for transitive nodes that is the thing to verify).
    """
    rows = exposure(store, project, min_severity)
    chains: dict[tuple, list[list[str]]] = defaultdict(list)
    meta: dict[tuple, dict] = {}
    for r in rows:
        k = (r["project"], r["advisory"], r["package"])
        chains[k].append(r["chain"])
        meta[k] = r
    covers: dict[str, set] = defaultdict(set)
    for k, cs in chains.items():
        common = set(cs[0]).intersection(*cs[1:])
        for node in common:
            covers[node].add(k)
    leaf_fix = _leaf_fixes(rows)
    direct_ids = {r["direct"] for r in rows}
    remaining = set(chains)
    steps = []
    while remaining:
        def score(node):
            got = covers[node] & remaining
            w = sum(1 + sev_rank(meta[k]["severity"]) for k in got)
            return (w, len(got), node in leaf_fix, node in direct_ids, node)
        best = max(covers, key=score)
        got = covers[best] & remaining
        if not got:
            break
        remaining -= got
        steps.append(
            {
                "package": best,
                "role": "vulnerable package" if best in leaf_fix else ("direct dependency" if best in direct_ids else "transitive parent"),
                "upgrade_to": leaf_fix.get(best),
                "clears": len(got),
                "own": sum(1 for k in got if k[2] == best),  # exposures on this very package (OSV-fixed version known)
                "downstream": sum(1 for k in got if k[2] != best),  # exposures further down the chain (verify the new release)
                "projects": sorted({k[0] for k in got}),
                "advisory_count": len({k[1] for k in got}),
                "advisories": sorted({k[1] for k in got}, key=lambda a: -sev_rank(_sev_of(meta, got, a)))[:10],
                "worst": max((meta[k]["severity"] for k in got), key=sev_rank),
            }
        )
    return {"exposed_items": len(chains), "paths": len(rows), "steps": steps, "uncovered": len(remaining)}


def _sev_of(meta: dict, items: set, adv: str) -> str:
    return next(meta[k]["severity"] for k in items if k[1] == adv)


def _leaf_fixes(rows: list[dict]) -> dict[str, str | None]:
    """Version that clears every advisory on a package; None if any advisory has no fix yet."""
    out: dict[str, str | None] = {}
    unfixed: set[str] = set()
    for r in rows:
        pkg, f = r["package"], r["fixed"]
        if not f:
            unfixed.add(pkg)
        if pkg not in out or (f and (out[pkg] is None or vkey(f) > vkey(out[pkg]))):
            out[pkg] = f or out.get(pkg)
    return {k: (None if k in unfixed else v) for k, v in out.items()}


def why(store: Store, package: str, project: str | None = None) -> list[dict]:
    """Shortest dependency chain from every project to every package matching ``package``."""
    name, ver = split_spec(package)
    rows = _why_reverse(store, name, ver, project)
    best: dict[tuple, list[str]] = {}
    for r in rows:
        k = (r["project"], r["package"])
        if k not in best or len(r["chain"]) < len(best[k]):
            best[k] = r["chain"]
    return [{"project": k[0], "package": k[1], "chain": c} for k, c in sorted(best.items())]


def _why_reverse(store: Store, name: str, ver: str, project: str | None) -> list[dict]:
    rows = store.run(WHY_CYPHER, {"name": name, "ver": ver, "project": project})
    return [{"project": r["project"], "package": r["package"], "chain": list(reversed(r["rev"]))} for r in rows]


def blast_radius(store: Store, package: str, ecosystem: str | None = None) -> dict:
    """Pre-change check: what does ``name[@version]`` expose, and who depends on it?"""
    name, ver = split_spec(package)
    pk = store.run(CHECK_CYPHER, {"name": name, "ver": ver, "eco": ecosystem})
    results = []
    for p in pk:
        dependents = store.run(DEPENDENTS_CYPHER, {"id": p["id"]})[0]["n"]
        projects = sorted({w["project"] for w in _why_reverse(store, name, p["version"], None) if w["package"] == p["id"]})
        advs = [a for a in p["advisories"] if a]
        advs.sort(key=lambda a: -sev_rank(a["severity"]))
        results.append(
            {
                "package": p["id"],
                "advisories": advs,
                "transitive_dependents": dependents,
                "projects_affected": projects,
                "verdict": "EXPOSED" if advs else "clean in feed",
                "fix_to": max((a["fixed"] for a in advs if a["fixed"]), key=vkey, default=None),
            }
        )
    return {"query": package, "found": bool(results), "results": results}



# One Relate aggregation: which vulnerable package versions are shared by several projects?
SHARED_CYPHER = f"""
MATCH path = (a:Advisory)-[x:AFFECTS]->(v:Package)<-[:DEPENDS_ON*0..{MAX_DEPTH}]-(d:Package)<-[:DIRECT]-(pr:Project)
WHERE all(r IN relationships(path) WHERE type(r) <> 'DEPENDS_ON' OR r.project = pr.name)
RETURN v.id AS package, collect(DISTINCT pr.name) AS projects, collect(DISTINCT a.id) AS advisories
"""


def shared_exposure(store: Store, min_projects: int = 2) -> list[dict]:
    """Vulnerable package versions that sit in the graph of several projects at once (one upgrade, many fixes)."""
    rows = store.run(SHARED_CYPHER)
    out = [
        {"package": r["package"], "projects": sorted(r["projects"]), "advisory_count": len(r["advisories"])}
        for r in rows
        if len(set(r["projects"])) >= min_projects
    ]
    out.sort(key=lambda e: (-len(e["projects"]), -e["advisory_count"], e["package"]))
    return out


QUERIES = {
    "exposure / fix / viz (reverse path walk from each advisory)": EXPOSURE_CYPHER,
    "shared (cross-project exposure)": SHARED_CYPHER,
    "why (every chain to a package)": WHY_CYPHER,
    "check (advisories on a package)": CHECK_CYPHER,
    "check (transitive dependents)": DEPENDENTS_CYPHER,
}
