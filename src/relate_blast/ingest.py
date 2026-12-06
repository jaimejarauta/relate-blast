"""Write parsed lockfiles into the graph."""

from __future__ import annotations

import hashlib
import os
import time

from . import advisories
from .parsers import Lock, find_lockfiles, parse_lockfile, requirement_files
from .store import Store, transaction

BATCH = 400
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))  # the checkout, when run from one


def _norm(p: str) -> str:
    """An absolute path inside the checkout becomes relative to it; stored keys and other paths pass through."""
    if not os.path.isabs(p):
        return p.replace("\\", "/")  # a Windows-written key means the same directory
    try:
        rel = os.path.relpath(p, ROOT)
    except ValueError:  # Windows: another drive has no relative path
        return p
    rel = rel.replace("\\", "/")  # keys are portable: always "/"
    return p if rel == ".." or rel.startswith("../") else rel


def _key(path: str) -> str:
    """Identity of a lockfile or directory: relative to the checkout when inside it (the bundled
    examples), so a committed store means the same thing in every clone; absolute elsewhere."""
    return _norm(os.path.realpath(path))


def _chunks(rows: list, n: int = BATCH):
    for i in range(0, len(rows), n):
        yield rows[i : i + n]


def _disambiguate(db, locks: list[Lock]) -> list[str]:
    """Directory-derived project names must not merge different directories (two ``api/`` repos).

    A directory a stored project already owns keeps that project's name, whatever it was scanned with. Otherwise
    a colliding name gets a short hash of its directory appended; explicit --name is never changed.
    An explicit --name is refused when it would drop part of a stored project or claim a directory another project owns.
    A lockfile in a directory of a stored multi-directory project is left out of the batch (returned as a
    message): replacing that project from one directory would drop the others, and a second project for
    the same lockfile would double its exposure. Rescan all its directories with the project's --name.
    """
    dirs_of = lambda lk: os.path.dirname(_key(lk.lockfile))
    stored = {}
    for r in db.execute("MATCH (p:Project) RETURN p.name AS n, p.dirs AS d, p.lockfiles AS l"):
        # projects from before `dirs` existed: fall back to their lockfile directories
        stored[r["n"]] = {_norm(d) for d in (r["d"] or [os.path.dirname(f) for f in (r["l"] or [])])} or {"?"}
    given: dict[str, set[str]] = {}
    for lk in locks:
        if not lk.auto_name:
            given.setdefault(lk.project, set()).add(dirs_of(lk))
    for name, ds in given.items():  # an explicit --name must not shrink a project or double-count a lockfile
        if name in stored and ds < stored[name]:
            raise ValueError(f"{name} spans {', '.join(sorted(stored[name]))}; pass all of them or use another name")
        for d in sorted(ds):
            for other, other_dirs in stored.items():
                if other != name and d in other_dirs:
                    raise ValueError(f"{d} already belongs to project {other}; scan it under that name instead")
    owner: dict[str, str] = {}
    for name, ds in stored.items():
        if len(ds) == 1:  # a project spanning several directories (scanned with --name) is not renamed or replaced by one of them
            owner.setdefault(next(iter(ds)), name)
    by_name: dict[str, set[str]] = {}
    for lk in locks:
        if lk.auto_name and dirs_of(lk) not in owner:
            by_name.setdefault(lk.project, set()).add(dirs_of(lk))
    multi = {d: n for n, ds in stored.items() if len(ds) > 1 for d in ds}
    skipped = [f"{d} is part of project {multi[d]!r}, which spans several directories: rescan them all with --name {multi[d]}"
               for d in dict.fromkeys(dirs_of(lk) for lk in locks if lk.auto_name) if d in multi]
    locks[:] = [lk for lk in locks if not (lk.auto_name and dirs_of(lk) in multi)]
    for lk in locks:
        if not lk.auto_name:
            continue
        d = dirs_of(lk)
        if stored.get(lk.project) == {d}:
            continue  # rescan of the one directory that owns this name
        if d in owner:
            lk.project = owner[d]  # ... or owns it under another name (disambiguated earlier)
            continue
        clash = len(by_name[lk.project]) > 1 or lk.project in stored  # a stored project spanning other directories is never replaced here
        if clash:
            lk.project = f"{lk.project}-{hashlib.sha1(d.encode()).hexdigest()[:6]}"
    return skipped


def ingest(store: Store, locks: list[Lock]) -> dict:
    """Replace each named project with the given lockfile(s), then relink advisories."""
    with store.session(write=True) as db:
        skipped = _disambiguate(db, locks)
        if not locks:  # everything was skipped: nothing to write, prune or relink
            return {"projects": [], "packages": 0, "edges": 0, "affects": 0, "skipped": skipped, "unpinned": [], "incomplete": []}
        _keep_other_lockfiles(db, locks)
        _split_colliding(locks)
        with transaction(db):  # a failure part-way leaves the graph as it was
            n_aff = _write(db, locks)
    return {
        "projects": sorted({lk.project for lk in locks}),
        "packages": sum(len(lk.packages) for lk in locks),
        "edges": sum(len(lk.edges) for lk in locks),
        "affects": n_aff,
        "skipped": skipped,
        "incomplete": [f"{_key(lk.lockfile)}: {lk.unsupported}" for lk in locks if lk.unsupported],  # graph known to omit packages: a clean report is not proof
        "unpinned": [f"{_key(lk.lockfile)}: {line}" for lk in locks for line in lk.skipped],  # requirement lines with no exact pin: in no graph
    }


def _keep_other_lockfiles(db, locks: list[Lock]) -> None:
    """A project is replaced as a whole, so a rescan of one of its lockfiles must read the others again.

    Their stored paths are parsed from disk and added to the batch; if one is gone the rescan is refused
    rather than silently dropping its packages.
    """
    names = sorted({lk.project for lk in locks})
    kept = {r["n"]: (r["py"] or None, r["pf"] or None) for r in db.execute("MATCH (p:Project) RETURN p.name AS n, p.python AS py, p.platform AS pf")}
    for i, lk in enumerate(locks):  # no target given: reuse the one the project was last scanned for
        if lk.target == (None, None) and kept.get(lk.project, (None, None)) != (None, None):
            locks[i] = parse_lockfile(lk.lockfile, lk.project, *kept[lk.project])
    have = {_key(lk.lockfile) for lk in locks}
    for name in names:
        target = next((lk.target for lk in locks if lk.project == name and lk.target != (None, None)), (None, None))  # siblings are read for their own project's target
        for r in db.execute("MATCH (p:Project {name: $n}) RETURN p.lockfiles AS l", {"n": name}):
            for stored in r["l"] or []:
                if _norm(stored) in have:
                    continue
                path = stored if os.path.isabs(stored) else os.path.join(ROOT, stored)
                if not os.path.isfile(path):
                    raise ValueError(f"project {name} also holds {os.path.basename(stored)} in {os.path.dirname(stored) or '.'}, which is no longer on disk; rescan the whole project or scan it under another name")
                locks.append(parse_lockfile(path, name, *(target if target != (None, None) else kept.get(name, target))))
                have.add(_norm(stored))


def _split_colliding(locks: list[Lock]) -> None:
    """Two lockfiles of one project can hold the same name@version with different dependencies.

    Edges are scoped per project, so both copies would share a node and a chain could run through one file's
    parent and the other file's child. The later copy gets its own node (``#L<n>``, like npm's repeated copies).
    """
    first: dict[tuple, frozenset] = {}
    for n, lk in enumerate(locks):
        kids: dict[str, set] = {}
        for a, b in lk.edges:
            kids.setdefault(a, set()).add(b)
        ren: dict[str, str] = {}
        r = lambda i: ren.get(i, i)
        while True:  # a parent whose child was split is itself a different node: repeat until nothing new splits
            more = {i: f"{i}#L{n}" for i in lk.packages if i not in ren and (lk.project, i) in first
                    and first[(lk.project, i)] != frozenset(r(k) for k in kids.get(i, ()))}
            if not more:
                break
            ren.update(more)
        for i in lk.packages:
            first.setdefault((lk.project, i), frozenset(r(k) for k in kids.get(i, ())))
        if ren:
            lk.packages = {r(i): v for i, v in lk.packages.items()}
            lk.edges = {(r(a), r(b)) for a, b in lk.edges}
            lk.direct = {r(i): d for i, d in lk.direct.items()}


def _sha(path: str) -> str:
    """Hash of the lockfile and of every other file its parser reads: -r and -c files, or the pyproject.toml beside poetry.lock."""
    base = os.path.basename(path)
    files = requirement_files(path) if base == "requirements.txt" else [path]
    if base == "poetry.lock":
        pyproj = os.path.join(os.path.dirname(path), "pyproject.toml")
        files += [pyproj] if os.path.exists(pyproj) else []
    h = hashlib.sha256()
    try:
        for i, f in enumerate(files):
            if i:
                h.update(b"\0")
            with open(f, "rb") as fh:
                h.update(fh.read())
    except OSError:  # a lockfile that is not on disk has no baseline to compare
        return ""
    return h.hexdigest()


def _write(db, locks: list[Lock]) -> int:
    """Replace the named projects with these lockfiles, drop unreachable packages, relink advisories."""
    for name in {lk.project for lk in locks}:
        tgt = next((lk.target for lk in locks if lk.project == name and lk.target != (None, None)), (None, None))
        db.execute(
            "MATCH (p:Project {name: $n}) OPTIONAL MATCH (p)-[r:DIRECT]->() DELETE r", {"n": name}
        )
        db.execute("MATCH ()-[r:DEPENDS_ON {project: $n}]->() DELETE r", {"n": name})
        db.execute(
            "MERGE (p:Project {name: $n}) SET p.scanned_at = $t, p.lockfiles = [], p.dirs = [], p.hashes = [], p.incomplete = [], p.python = $py, p.platform = $pf",
            {"n": name, "t": int(time.time()), "py": tgt[0] or "", "pf": tgt[1] or ""},
        )
    for lk in locks:
        db.execute(
            "MATCH (p:Project {name: $n}) SET p.lockfiles = p.lockfiles + [$f], p.dirs = p.dirs + [$d], p.hashes = p.hashes + [$h], p.incomplete = p.incomplete + $w",
            {"n": lk.project, "f": _key(lk.lockfile), "d": os.path.dirname(_key(lk.lockfile)), "h": _sha(lk.lockfile),
             "w": [f"{_key(lk.lockfile)}: {lk.unsupported}"] if lk.unsupported else []},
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
                "MERGE (a)-[:DEPENDS_ON {project: $n}]->(b)",
                {"rows": ch, "n": lk.project},
            )
        if lk.direct:
            db.execute(
                "UNWIND $rows AS d MATCH (p:Project {name: $n}), (k:Package {id: d.id}) "
                "MERGE (p)-[r:DIRECT]->(k) SET r.dev = d.dev",
                {"n": lk.project, "rows": [{"id": i, "dev": dev} for i, dev in lk.direct.items()]},
            )
    _prune(db)
    return advisories.link_db(db)  # same transaction: readers never see packages without their advisories


def _prune(db) -> None:
    """Drop packages no project can reach any more (edges are scoped per project)."""
    kids: dict[tuple, list[str]] = {}
    for r in db.execute("MATCH (a:Package)-[e:DEPENDS_ON]->(b:Package) RETURN a.id AS a, b.id AS b, e.project AS p"):
        kids.setdefault((r["p"], r["a"]), []).append(r["b"])
    seen: set[str] = set()  # packages reachable by at least one project
    seen_p: set[tuple] = set()  # (project, package) already walked: edges are project-scoped
    for r in db.execute("MATCH (pr:Project)-[:DIRECT]->(p:Package) RETURN pr.name AS p, p.id AS id"):
        todo = [r["id"]]
        seen.add(r["id"])
        seen_p.add((r["p"], r["id"]))
        while todo:
            for k in kids.get((r["p"], todo.pop()), []):
                seen.add(k)
                if (r["p"], k) not in seen_p:
                    seen_p.add((r["p"], k))
                    todo.append(k)
    dead = [r["id"] for r in db.execute("MATCH (p:Package) RETURN p.id AS id") if r["id"] not in seen]
    for ch in _chunks(dead):
        db.execute("UNWIND $ids AS i MATCH (p:Package {id: i}) DETACH DELETE p", {"ids": ch})


def incomplete(store: Store) -> list[str]:
    """Why stored graphs are known to omit packages (saved at scan time), so a later clean report is not read as proof."""
    return [f"{r['n']}: {w}" for r in store.run("MATCH (p:Project) RETURN p.name AS n, p.incomplete AS w ORDER BY n") for w in r["w"] or []]


def scan_paths(store: Store, paths: list[str], project: str | None = None, python: str | None = None, platform: str | None = None) -> dict:
    missing = [p for p in paths if not os.path.exists(p)]
    if missing:  # another path finding a lockfile must not hide a typo
        raise FileNotFoundError("no such path: " + ", ".join(missing))
    files = list({os.path.realpath(f): f for p in paths for f in find_lockfiles(p)}.values())  # one file named twice is one lockfile
    if not files:
        raise FileNotFoundError("no supported lockfile found in: " + ", ".join(paths))
    return ingest(store, [parse_lockfile(f, project, python, platform) for f in files])
