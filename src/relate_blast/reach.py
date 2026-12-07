"""Who reaches a package: the incident drill and the single-point-of-failure ranking.

The drill asks Relate for one shortest path per project (Cypher 25 `SHORTEST 1`), so the parallel paths through
diamonds are never enumerated. The ranking scores every package at once, so it reads the project-scoped edges
once and walks outwards from each project's direct dependencies, breadth first.
"""

from __future__ import annotations

from collections import defaultdict, deque

from .analysis import DRILL_CYPHER, EDGES_CYPHER, MAX_DEPTH, same_name, same_version, split_spec
from .store import Store

_DIRECT = "MATCH (pr:Project)-[:DIRECT]->(d:Package) RETURN pr.name AS project, d.id AS id"
_PROJECTS = "MATCH (p:Project) RETURN p.name AS name"
_NODES = "MATCH (p:Package) RETURN p.id AS id, p.ecosystem AS eco, p.name AS name, p.version AS version"
ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI", "crates.io": "crates.io", "cargo": "crates.io"}


def reach_index(store: Store) -> tuple[dict[str, dict[str, tuple[int, str | None]]], dict[str, dict]]:
    """({project: {package id: (hops from a direct dependency, parent id)}}, {package id: node properties})."""
    with store.snapshot():
        direct, edges, nodes, projects = store.run(_DIRECT), store.run(EDGES_CYPHER), store.run(_NODES), store.run(_PROJECTS)
    kids: dict[tuple, list[str]] = defaultdict(list)
    for e in edges:
        kids[(e["project"], e["a"])].append(e["b"])
    roots: dict[str, list[str]] = defaultdict(list)
    for d in direct:
        roots[d["project"]].append(d["id"])
    out: dict[str, dict[str, tuple[int, str | None]]] = {p["name"]: {} for p in projects}  # a project with no direct dependency still counts as scanned
    for project, ids in roots.items():
        seen: dict[str, tuple[int, str | None]] = {i: (0, None) for i in ids}
        todo = deque(ids)
        while todo:
            cur = todo.popleft()
            depth = seen[cur][0]
            if depth >= MAX_DEPTH:
                continue
            for k in kids.get((project, cur), ()):
                if k not in seen:
                    seen[k] = (depth + 1, cur)
                    todo.append(k)
        out[project] = seen
    return out, {n["id"]: n for n in nodes}


def split_package(spec: str) -> tuple[str | None, str, str]:
    """'npm:lodash@4.17.15' -> ('npm', 'lodash', '4.17.15'); the ecosystem and version are optional."""
    eco = None
    head, _, rest = spec.partition(":")
    if rest and head.lower() in ECOSYSTEMS:
        eco, spec = ECOSYSTEMS[head.lower()], rest
    name, ver = split_spec(spec)
    return eco, name, ver


def drill(store: Store, spec: str) -> dict:
    """Treat a package as compromised: every project that reaches it, with its shortest chain. No advisory needed."""
    eco, name, ver = split_package(spec)
    ver = ver.split("#")[0]
    with store.snapshot():
        nodes, projects = store.run(_NODES), store.run(_PROJECTS)
        hit = {n["id"]: n["version"] for n in nodes if same_name(n["eco"], n["name"], name) and (eco is None or n["eco"] == eco) and (not ver or same_version(n["eco"], n["version"], ver))}
        rows = store.run(DRILL_CYPHER, {"ids": sorted(hit)}) if hit else []
    best: dict[str, dict] = {}
    versions: dict[str, set] = {}
    for r in rows:
        versions.setdefault(r["project"], set()).add(hit[r["package"]])
        p = best.get(r["project"])
        if p is None or (len(r["chain"]) - 1, r["package"]) < (p["hops"], p["package"]):
            best[r["project"]] = {"project": r["project"], "package": r["package"], "hops": len(r["chain"]) - 1, "chain": r["chain"]}
    out = [{**p, "versions": sorted(versions[name])} for name, p in sorted(best.items())]
    return {"query": spec, "found": bool(hit), "projects": out, "total_projects": len(out), "of": len(projects),
            "versions_in_graph": sorted(set(hit.values()))}


def spof(store: Store, limit: int = 20) -> list[dict]:
    """Packages ranked by how many projects reach them; a project's weight is 1 / (1 + hops to its nearest copy)."""
    index, nodes = reach_index(store)
    best: dict[tuple, dict[str, int]] = defaultdict(dict)
    for project, seen in index.items():
        for pid, (depth, _) in seen.items():
            key = (nodes[pid]["eco"], nodes[pid]["name"])
            if depth < best[key].get(project, 1 << 30):
                best[key][project] = depth
    rows = [{"package": f"{eco}:{name}", "projects": sorted(ps), "count": len(ps), "nearest": min(ps.values()),
             "score": round(sum(1 / (1 + d) for d in ps.values()), 2)} for (eco, name), ps in best.items()]
    rows.sort(key=lambda r: (-r["score"], -r["count"], r["package"]))
    return rows[:limit]
