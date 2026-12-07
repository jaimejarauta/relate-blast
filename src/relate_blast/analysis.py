"""Graph questions. The heavy lifting is Cypher variable-length path matching in Relate."""

from __future__ import annotations

from collections import defaultdict

from packaging.version import InvalidVersion, Version

from .advisories import _canon, export_records, queried, queried_id, sev_rank
from .store import Store
from .versions import cmp, in_ranges, vkey

MAX_DEPTH = 64  # dependency chains deeper than this are not followed

# Walk from the advisory outwards: selective start, so no blind expansion of the whole DAG. The first hop below the
# vulnerable package fixes the project, and every further hop must carry that project's name, so a chain shared by
# several projects is walked once per project and not once per combination of projects.
EXPOSURE_CYPHER = f"""
MATCH (a:Advisory)-[x:AFFECTS]->(v:Package)<-[dr:DIRECT]-(pr:Project)
WHERE $project IS NULL OR pr.name = $project
RETURN pr.name AS project, a.id AS advisory, a.severity AS severity, a.summary AS summary,
       x.fixed AS fixed, v.id AS package, dr.dev AS dev, [pr.name, v.id, a.id] AS chain
UNION ALL
MATCH (a:Advisory)-[x:AFFECTS]->(v:Package)<-[e:DEPENDS_ON]-(w:Package)
MATCH path = (w)<-[:DEPENDS_ON*0..{MAX_DEPTH - 1} {{project: e.project}}]-(d:Package)<-[dr:DIRECT]-(pr:Project {{name: e.project}})
WHERE $project IS NULL OR pr.name = $project
RETURN pr.name AS project, a.id AS advisory, a.severity AS severity, a.summary AS summary,
       x.fixed AS fixed, v.id AS package, dr.dev AS dev,
       [n IN reverse(nodes(path)) | coalesce(n.id, n.name)] + [v.id, a.id] AS chain
"""


WHY_CYPHER = f"""
MATCH (v:Package)<-[dr:DIRECT]-(pr:Project)
WHERE v.name IN $names AND ($ver = '' OR v.version IN $vers) AND ($project IS NULL OR pr.name = $project)
RETURN pr.name AS project, v.id AS package, [pr.name, v.id] AS chain
UNION ALL
MATCH (v:Package)<-[e:DEPENDS_ON]-(w:Package)
WHERE v.name IN $names AND ($ver = '' OR v.version IN $vers)
MATCH path = (w)<-[:DEPENDS_ON*0..{MAX_DEPTH - 1} {{project: e.project}}]-(d:Package)<-[:DIRECT]-(pr:Project {{name: e.project}})
WHERE $project IS NULL OR pr.name = $project
RETURN pr.name AS project, v.id AS package, [n IN reverse(nodes(path)) | coalesce(n.id, n.name)] + [v.id] AS chain
"""

CHECK_CYPHER = """
MATCH (v:Package) WHERE v.name IN $names AND ($ver = '' OR v.version IN $vers) AND ($eco IS NULL OR v.ecosystem = $eco)
OPTIONAL MATCH (a:Advisory)-[x:AFFECTS]->(v)
RETURN v.id AS id, v.ecosystem AS ecosystem, v.version AS version,
       collect(CASE WHEN a IS NULL THEN NULL ELSE {id: a.id, severity: a.severity, summary: a.summary, fixed: x.fixed} END) AS advisories
ORDER BY id
"""

DEPENDENTS_CYPHER = f"""
MATCH (v:Package {{id: $id}})<-[e:DEPENDS_ON]-(w:Package)
MATCH (w)<-[:DEPENDS_ON*0..{MAX_DEPTH - 1} {{project: e.project}}]-(u:Package)
RETURN count(DISTINCT u) AS n
"""


def same_name(eco: str, stored: str, asked: str) -> bool:
    """A lookup name matches a stored one exactly, or (PyPI only) after PEP 503 normalisation: PyYAML finds pyyaml."""
    return stored == asked or (eco == "PyPI" and _canon(eco, stored) == _canon(eco, asked))


def same_version(eco: str, stored: str, asked: str) -> bool:
    """PyPI versions compare by PEP 440: 5.3 and 5.3.0 are one release."""
    if stored == asked:
        return True
    try:
        return eco == "PyPI" and Version(stored) == Version(asked)
    except InvalidVersion:
        return False


def stored_versions(store: Store, names: list[str], ver: str) -> list[str]:
    """Stored version strings that mean the asked version, so a lookup for 5.3 also finds 5.3.0."""
    rows = store.run("MATCH (v:Package) WHERE v.name IN $names RETURN DISTINCT v.ecosystem AS e, v.version AS v", {"names": names})
    return sorted({r["v"] for r in rows if same_version(r["e"], r["v"], ver)} | {ver})


def stored_names(store: Store, name: str) -> list[str]:
    rows = store.run("MATCH (v:Package) RETURN DISTINCT v.ecosystem AS e, v.name AS n")
    return sorted({r["n"] for r in rows if same_name(r["e"], r["n"], name)}) or [name]


def split_spec(spec: str) -> tuple[str, str]:
    """'name', 'name@1.2', '@scope/name', '@scope/name@1.2' -> (name, version or '')."""
    i = spec.rfind("@")
    return (spec, "") if i <= 0 else (spec[:i], spec[i + 1 :])


def exposure(store: Store, project: str | None = None, min_severity: str | None = None, prod_only: bool = False) -> list[dict]:
    """One row per advisory on each path. ``prod_only`` keeps only paths that start at a production (non-dev) root."""
    rows = store.run(EXPOSURE_CYPHER, {"project": project})
    out = []
    floor = sev_rank(min_severity) if min_severity else 0
    for r in rows:
        if sev_rank(r["severity"]) < floor or (prod_only and r["dev"]):
            continue
        chain = r["chain"]  # [project, direct, ..., vulnerable package, advisory]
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
        k = (r["project"], *finding_key(r), r["package"].partition("#")[2])  # PyPI 5.3 and 5.3.0 are one finding, as in the plan
        if k not in g:
            g[k] = {**r, "paths": 0, "chains": []}
        g[k]["paths"] += 1
        g[k]["dev"] = g[k]["dev"] and r["dev"]  # dev-only when every path starts at a dev dependency
        g[k]["chains"].append(r["chain"])
        g[k]["depth"] = min(g[k]["depth"], r["depth"])
    return sorted(g.values(), key=lambda e: (-sev_rank(e["severity"]), e["project"], e["package"], e["advisory"]))


def finding_key(r: dict) -> tuple:
    """(advisory, ecosystem, name, version) with PyPI names and versions in canonical form, so Foo 1.0 equals foo 1.0.0."""
    eco, rest = r["package"].split("#")[0].split(":", 1)
    name, ver = rest.rsplit("@", 1)
    if eco == "PyPI":
        try:
            ver = Version(ver)  # PEP 440 equality: 1.0 == 1.0.0
        except InvalidVersion:
            pass
    return (r["advisory"], eco, _canon(eco, name), ver)


def same_ids(store: Store) -> dict[str, str]:
    """Package id -> one representative id, so PyYAML 5.3 and pyyaml 5.3.0 (one PyPI release) are one node for grouping."""
    rep: dict[tuple, str] = {}
    out: dict[str, str] = {}
    for r in sorted(store.run("MATCH (p:Package) RETURN p.id AS id"), key=lambda r: r["id"]):
        k = finding_key({"advisory": "", "package": r["id"]})[1:]
        out[r["id"]] = rep.setdefault(k + (r["id"].partition("#")[2],), r["id"])
    return out


def diff_rows(before: list[dict], after: list[dict]) -> tuple[list[dict], list[dict], int]:
    """Introduced, resolved and unchanged exposure between two summarized row sets.

    The unit is (advisory, ecosystem, package, version); npm's ``#n`` suffix for a second copy of the same
    version is dropped. A one-for-one swap of affected versions is one resolved plus one introduced,
    so any new affected version fails a CI gate even when the count stays flat.
    """
    def keyed(rows):
        return {finding_key(r): r for r in rows}

    b, a = keyed(before), keyed(after)
    return [a[k] for k in a if k not in b], [b[k] for k in b if k not in a], len(a.keys() & b.keys())


def safe_version(index: dict, pkg_id: str, start: str) -> tuple[str | None, list[str]]:
    """Lowest version >= ``start`` that no *known* advisory for this package covers.

    OSV ranges can reopen (an advisory fixed in 1.2 may list 1.5 as affected again), so the
    nominal "fixed" version is re-checked against every advisory of the package. Returns
    ``(version, reopened_by)``: ``reopened_by`` lists advisories that forced a higher version;
    ``version`` is None when a known advisory affects the candidate and has no released fix.
    """
    eco, rest = pkg_id.split(":", 1)
    name = rest.rsplit("@", 1)[0]
    advs = index.get((eco, _canon(eco, name)), [])
    # candidates: the start version, then every advisory-reported fixed version above it, ascending
    cands = sorted({start, *(r["fixed"] for a in advs for r in a["ranges"] if r.get("fixed") and cmp(r["fixed"], start, eco) > 0)}, key=lambda v: vkey(v, eco))
    reopened: set[str] = set()
    for cand in cands:
        hit = [a["id"] for a in advs if in_ranges(cand, a["ranges"], a["versions"], eco) is not None]
        if not hit:
            return cand, sorted(reopened)
        reopened.update(hit)
    return None, sorted(reopened)


def advisory_index(store: Store) -> dict:
    idx: dict[tuple, list[dict]] = defaultdict(list)
    for r in export_records(store):
        idx[(r["ecosystem"], _canon(r["ecosystem"], r["package"]))].append(r)
    return idx


def fix_plan(store: Store, project: str | None = None, min_severity: str | None = None, prod_only: bool = False) -> dict:
    """Greedy (heuristic, not optimal) set cover over exposed (project, advisory, package) items.

    A package covers an item only if it sits on *every* path to the vulnerable package,
    so replacing it really removes the exposure (assuming its replacement stops pulling
    the vulnerable version in; for transitive nodes that is the thing to verify).
    """
    with store.snapshot():  # exposure rows and advisory index from one consistent view
        all_rows = exposure(store, project)
        index = advisory_index(store)
        same = same_ids(store)
        graph = _witness_graph(store)
    all_rows = [{**r, "package": same.get(r["package"], r["package"]), "direct": same.get(r["direct"], r["direct"]),
                 "chain": [same.get(c, c) for c in r["chain"]]} for r in all_rows]  # equivalent PyPI pins share one step
    floor = sev_rank(min_severity) if min_severity else 0
    rows = [r for r in all_rows if sev_rank(r["severity"]) >= floor and not (prod_only and r["dev"])]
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
    leaf_fix = _leaf_fixes(all_rows)  # targets come from every loaded advisory: the filter only picks what to cover
    reopen: dict[str, list[str]] = {}
    for pkg, f in list(leaf_fix.items()):
        if f:
            safe, why_ = safe_version(index, pkg, f)
            leaf_fix[pkg] = safe
            if why_:
                reopen[pkg] = why_
    # A node whose own vulnerable version has no known-safe release offers no upgrade, so it covers nothing;
    # its exposures stay "uncovered" unless a parent drops it.
    covers = {n: s for n, s in covers.items() if s and leaf_fix.get(n, "ok") is not None}
    direct_ids = {r["direct"] for r in rows}
    remaining = set(chains)
    steps = []
    while remaining:
        def score(node):
            got = covers[node] & remaining
            w = sum(1 + sev_rank(meta[k]["severity"]) for k in got)
            return (w, len(got), node in leaf_fix, node in direct_ids, node)
        if not covers:
            break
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
                "covers": len(got),
                "own": sum(1 for k in got if k[2] == best and meta[k]["fixed"]),  # on this very package, a released fix exists
                "no_fix": sum(1 for k in got if k[2] == best and not meta[k]["fixed"]),  # on this package, no released fix: not resolved by upgrading
                "downstream": sum(1 for k in got if k[2] != best),  # further down the chain (verify the new release)
                "reopened_by": reopen.get(best, []),  # advisories that raised the target above the nominal fixed version
                "projects": sorted({k[0] for k in got}),
                "advisory_count": len({k[1] for k in got}),
                "advisories": sorted({k[1] for k in got}, key=lambda a: (-sev_rank(_sev_of(meta, got, a)), a))[:10],
                "worst": max((meta[k]["severity"] for k in got), key=sev_rank),
            }
        )
    for s in steps:
        s["witness"] = _witness(graph, s["package"], s["upgrade_to"]) if s["role"] == "vulnerable package" and s["upgrade_to"] else None
    no_fix_items = sum(1 for k in chains if not meta[k]["fixed"])
    return {
        "exposed_items": len(chains),
        "paths": len(rows),  # advisory-path matches: one per advisory on each path
        "chains": len({(r["project"], tuple(r["chain"])) for r in rows}),  # distinct project-and-package chains
        "steps": steps,
        "uncovered": len(remaining),
        "no_fix_items": no_fix_items,  # exposures with no released fix at all in this snapshot
    }


def _witness_graph(store: Store) -> tuple:
    kids: dict[tuple, list[str]] = defaultdict(list)
    holders: dict[str, set[str]] = defaultdict(set)  # package id -> projects whose graph holds it
    for e in store.run(EDGES_CYPHER):
        kids[(e["project"], e["a"])].append(e["b"])
        holders[e["b"]].add(e["project"])
    for d in store.run("MATCH (pr:Project)-[:DIRECT]->(d:Package) RETURN pr.name AS project, d.id AS id"):
        holders[d["id"]].add(d["project"])
    nodes = {r["id"]: r for r in store.run("MATCH (p:Package) RETURN p.id AS id, p.ecosystem AS eco, p.name AS name, p.version AS version")}
    bad = {r["id"] for r in store.run("MATCH (:Advisory)-[:AFFECTS]->(p:Package) RETURN DISTINCT p.id AS id")}
    return kids, holders, nodes, bad, queried(store)


def _witness(graph: tuple, pkg: str, target: str) -> dict | None:
    """Evidence, not proof: a project in this store already resolves ``pkg`` at ``target`` or newer, and that version and
    every package under it there were checked against the feed and carry no loaded advisory. Another project may resolve
    the children differently."""
    kids, holders, nodes, bad, asked = graph
    eco, name = nodes[pkg]["eco"], nodes[pkg]["name"]
    cands = [i for i, n in nodes.items() if n["eco"] == eco and same_name(eco, n["name"], name) and cmp(n["version"], target, eco) >= 0]
    for i in sorted(cands, key=lambda i: (vkey(nodes[i]["version"], eco), i)):
        for project in sorted(holders[i]):
            seen, todo = {i}, [i]
            while todo:
                for k in kids.get((project, todo.pop()), ()):
                    if k not in seen:
                        seen.add(k)
                        todo.append(k)
            if not seen & bad and all(queried_id(eco, nodes[x]["name"], nodes[x]["version"]) in asked for x in seen):
                return {"project": project, "package": i, "dependencies": len(seen) - 1}
    return None


def _sev_of(meta: dict, items: set, adv: str) -> str:
    return next(meta[k]["severity"] for k in items if k[1] == adv)


def _leaf_fixes(rows: list[dict]) -> dict[str, str | None]:
    """Highest advisory-reported fixed version per package (None if no advisory has one); safe_version vets it."""
    out: dict[str, str | None] = {}
    for r in rows:
        pkg, f = r["package"], r["fixed"]
        if pkg not in out or (f and (out[pkg] is None or vkey(f, pkg.split(":", 1)[0]) > vkey(out[pkg], pkg.split(":", 1)[0]))):
            out[pkg] = f or out.get(pkg)
    return out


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
    names = stored_names(store, name)
    rows = store.run(WHY_CYPHER, {"names": names, "ver": ver.split("#")[0], "vers": stored_versions(store, names, ver.split("#")[0]), "project": project})
    if "#" in ver:  # a disambiguated npm copy: name@1.0.0#1
        rows = [r for r in rows if r["package"].endswith("@" + ver)]
    return [{"project": r["project"], "package": r["package"], "chain": r["chain"]} for r in rows]


def blast_radius(store: Store, package: str, ecosystem: str | None = None) -> dict:
    """Pre-change check: what does ``name[@version]`` expose, and who depends on it?"""
    name, ver = split_spec(package)
    with store.snapshot():
        names = stored_names(store, name)
        pk = store.run(CHECK_CYPHER, {"names": names, "ver": ver.split("#")[0], "vers": stored_versions(store, names, ver.split("#")[0]), "eco": ecosystem})
        if "#" in ver:
            pk = [p for p in pk if p["id"].endswith("@" + ver)]
        index = advisory_index(store)
    results = []
    for p in pk:
        dependents = store.run(DEPENDENTS_CYPHER, {"id": p["id"]})[0]["n"]
        projects = sorted({w["project"] for w in _why_reverse(store, name, p["version"], None) if w["package"] == p["id"]})
        advs = [a for a in p["advisories"] if a]
        advs.sort(key=lambda a: -sev_rank(a["severity"]))
        fixed_to = max((a["fixed"] for a in advs if a["fixed"]), key=lambda v: vkey(v, p["ecosystem"]), default=None)
        safe, reopened = safe_version(index, p["id"], fixed_to) if fixed_to else (None, [])
        results.append(
            {
                "package": p["id"],
                "no_fix_available": [a["id"] for a in advs if not a["fixed"]],
                "reopened_by": reopened,
                "advisories": advs,
                "transitive_dependents": dependents,
                "projects_affected": projects,
                "verdict": "EXPOSED" if advs else "no known advisory in this feed",
                "fix_to": safe,  # nominal fixed version, raised if a known advisory reopens it; None if none is known safe
            }
        )
    return {"query": package, "found": bool(results), "results": results}



# One Relate aggregation: which vulnerable package versions are shared by several projects?
SHARED_CYPHER = f"""
CALL {{
  MATCH (a:Advisory)-[:AFFECTS]->(v:Package)<-[:DIRECT]-(pr:Project)
  RETURN v, pr, a
  UNION ALL
  MATCH (a:Advisory)-[:AFFECTS]->(v:Package)<-[e:DEPENDS_ON]-(w:Package)
  MATCH (w)<-[:DEPENDS_ON*0..{MAX_DEPTH - 1} {{project: e.project}}]-(d:Package)<-[:DIRECT]-(pr:Project {{name: e.project}})
  RETURN v, pr, a
}}
RETURN v.ecosystem + ':' + v.name + '@' + v.version AS package, collect(DISTINCT pr.name) AS projects, collect(DISTINCT a.id) AS advisories
"""


def shared_exposure(store: Store, min_projects: int = 2) -> list[dict]:
    """Vulnerable package versions that sit in the graph of several projects at once (one upgrade, many fixes)."""
    with store.snapshot():
        rows, same = store.run(SHARED_CYPHER), same_ids(store)
    g: dict[str, dict] = {}  # grouped by ecosystem:name@version, so an npm "#n" copy and an equivalent PyPI pin count as one version
    for r in rows:
        e = g.setdefault(same.get(r["package"], r["package"]).split("#")[0], {"projects": set(), "advisories": set()})
        e["projects"].update(r["projects"])
        e["advisories"].update(r["advisories"])
    out = [{"package": k, "projects": sorted(e["projects"]), "advisory_count": len(e["advisories"])} for k, e in g.items() if len(e["projects"]) >= min_projects]
    out.sort(key=lambda e: (-len(e["projects"]), -e["advisory_count"], e["package"]))
    return out


# The drill: one shortest path per project from the package up to a direct dependency, using a Cypher 25 quantified
# path pattern. Every hop must carry that project's name, as in the exposure walk.
DRILL_CYPHER = f"""
MATCH (v:Package) WHERE v.id IN $ids
MATCH (pr:Project)
MATCH path = SHORTEST 1 (v)(()<-[e:DEPENDS_ON WHERE e.project = pr.name]-()){{0,{MAX_DEPTH}}}(:Package)<-[:DIRECT]-(pr)
RETURN pr.name AS project, v.id AS package, [n IN reverse(nodes(path)) WHERE n:Package | n.id] AS chain
"""

# `blast spof` scores every package at once, so it reads the project-scoped edges and walks them in Python.
EDGES_CYPHER = "MATCH (a:Package)-[e:DEPENDS_ON]->(b:Package) RETURN a.id AS a, b.id AS b, e.project AS project"

QUERIES = {
    "drill (shortest path per project, Cypher 25)": DRILL_CYPHER,
    "spof (project-scoped dependency edges)": EDGES_CYPHER,
    "exposure / fix / viz (reverse path walk from each advisory)": EXPOSURE_CYPHER,
    "shared (cross-project exposure)": SHARED_CYPHER,
    "why (every chain to a package)": WHY_CYPHER,
    "check (advisories on a package)": CHECK_CYPHER,
    "check (transitive dependents)": DEPENDENTS_CYPHER,
}
