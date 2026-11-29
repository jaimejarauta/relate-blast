"""Write parsed lockfiles into the graph."""

from __future__ import annotations

import time

from . import advisories
from .parsers import Lock, find_lockfiles, parse_lockfile
from .store import Store

BATCH = 400


def _chunks(rows: list, n: int = BATCH):
    for i in range(0, len(rows), n):
        yield rows[i : i + n]


def ingest(store: Store, locks: list[Lock]) -> dict:
    """Replace each named project with the given lockfile(s), then relink advisories."""
    with store.session(write=True) as db:
        for name in {lk.project for lk in locks}:
            db.execute(
                "MATCH (p:Project {name: $n}) OPTIONAL MATCH (p)-[r:DIRECT]->() DELETE r", {"n": name}
            )
            db.execute(
                "MERGE (p:Project {name: $n}) SET p.scanned_at = $t, p.lockfiles = []",
                {"n": name, "t": int(time.time())},
            )
        for lk in locks:
            db.execute(
                "MATCH (p:Project {name: $n}) SET p.lockfiles = p.lockfiles + [$f]",
                {"n": lk.project, "f": lk.lockfile},
            )
            pk = [
                {"id": i, "name": n, "version": v, "eco": lk.ecosystem} for i, (n, v) in lk.packages.items()
            ]
            for ch in _chunks(pk):
                db.execute(
                    "UNWIND $rows AS r MERGE (p:Package {id: r.id}) "
                    "SET p.name = r.name, p.version = r.version, p.ecosystem = r.eco",
                    {"rows": ch},
                )
            for ch in _chunks([{"a": a, "b": b} for a, b in sorted(lk.edges)]):
                db.execute(
                    "UNWIND $rows AS e MATCH (a:Package {id: e.a}), (b:Package {id: e.b}) "
                    "MERGE (a)-[:DEPENDS_ON]->(b)",
                    {"rows": ch},
                )
            if lk.direct:
                db.execute(
                    "UNWIND $rows AS d MATCH (p:Project {name: $n}), (k:Package {id: d.id}) "
                    "MERGE (p)-[r:DIRECT]->(k) SET r.dev = d.dev",
                    {"n": lk.project, "rows": [{"id": i, "dev": dev} for i, dev in lk.direct.items()]},
                )
        _prune(db)
    n_aff = advisories.link(store)
    return {
        "projects": sorted({lk.project for lk in locks}),
        "packages": sum(len(lk.packages) for lk in locks),
        "edges": sum(len(lk.edges) for lk in locks),
        "affects": n_aff,
    }


def _prune(db) -> None:
    """Drop packages no project can reach any more (after a project was re-scanned)."""
    rows = list(db.execute("MATCH (a:Package)-[:DEPENDS_ON]->(b:Package) RETURN a.id AS a, b.id AS b"))
    kids: dict[str, list[str]] = {}
    for r in rows:
        kids.setdefault(r["a"], []).append(r["b"])
    seen = {r["id"] for r in db.execute("MATCH (:Project)-[:DIRECT]->(p:Package) RETURN p.id AS id")}
    todo = list(seen)
    while todo:
        for k in kids.get(todo.pop(), []):
            if k not in seen:
                seen.add(k)
                todo.append(k)
    dead = [r["id"] for r in db.execute("MATCH (p:Package) RETURN p.id AS id") if r["id"] not in seen]
    for ch in _chunks(dead):
        db.execute("UNWIND $ids AS i MATCH (p:Package {id: i}) DETACH DELETE p", {"ids": ch})


def scan_paths(store: Store, paths: list[str], project: str | None = None) -> dict:
    files = [f for p in paths for f in find_lockfiles(p)]
    if not files:
        raise FileNotFoundError("no supported lockfile found in: " + ", ".join(paths))
    return ingest(store, [parse_lockfile(f, project) for f in files])
