"""Lockfile parsers. Each returns a ``Lock``: packages, dependency edges, direct deps."""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass, field

from packaging.markers import InvalidMarker, Marker

LOCKFILES = {
    "package-lock.json": "npm",
    "uv.lock": "PyPI",
    "poetry.lock": "PyPI",
    "Cargo.lock": "crates.io",
    "requirements.txt": "PyPI",
}
# "candidates" holds hypothetical lockfiles used only for `blast diff`; they are not part of the scanned workspace.
SKIP_DIRS = {"node_modules", ".venv", "venv", "target", ".git", "__pycache__", ".tox"}


@dataclass
class Lock:
    project: str
    ecosystem: str
    lockfile: str
    packages: dict[str, tuple[str, str]] = field(default_factory=dict)  # id -> (name, version)
    edges: set[tuple[str, str]] = field(default_factory=set)
    direct: dict[str, bool] = field(default_factory=dict)  # id -> is_dev
    skipped: list[str] = field(default_factory=list)  # requirement lines that carry no exact pin (the diff gate cannot vouch for them)
    auto_name: bool = False  # project name derived from the directory (may collide: ingest disambiguates)


def pid(eco: str, name: str, version: str) -> str:
    return f"{eco}:{name}@{version}"


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _add(lock: Lock, name: str, version: str) -> str:
    i = pid(lock.ecosystem, name, version)
    lock.packages[i] = (name, version)
    return i


def parse_npm(path: str, project: str) -> Lock:
    data = json.load(open(path))
    pk = data.get("packages")
    if pk is None:
        raise ValueError(f"{path}: lockfileVersion 1 is not supported (use npm >= 7)")
    lock = Lock(project, "npm", path)
    ids: dict[str, str] = {}
    nv: dict[str, tuple[str, str]] = {}
    for key, meta in pk.items():
        if key == "" or meta.get("link") or "version" not in meta:
            continue
        nv[key] = (meta.get("name") or key.rsplit("node_modules/", 1)[-1], meta["version"])

    def resolve_key(frm: str, dep: str) -> str | None:
        base = frm
        while True:
            cand = f"{base}/node_modules/{dep}" if base else f"node_modules/{dep}"
            if cand in nv:
                return cand
            if not base:
                return None
            idx = base.rfind("/node_modules/")
            base = base[:idx] if idx >= 0 else ""

    def children(key: str) -> list[str]:
        meta = pk[key]
        return [t for d in {**meta.get("dependencies", {}), **meta.get("optionalDependencies", {}), **meta.get("peerDependencies", {})} if (t := resolve_key(key, d))]

    # Copies of one name@version that resolve different subtrees must stay distinct nodes,
    # otherwise a parent would be blamed for a child it never resolved (partition refinement).
    cls = {k: nv[k] for k in nv}
    n_cls = len(set(cls.values()))
    while True:
        sig = {k: (cls[k], frozenset(cls[c] for c in children(k))) for k in nv}
        names = {s: i for i, s in enumerate(sorted(set(sig.values()), key=repr))}
        cls = {k: names[sig[k]] for k in nv}
        if len(names) == n_cls:
            break
        n_cls = len(names)
    groups: dict[tuple, dict[int, str]] = {}
    for k in sorted(nv):
        groups.setdefault(nv[k], {}).setdefault(cls[k], k)
    for k in nv:
        name, ver = nv[k]
        variants = sorted(groups[nv[k]])  # class ids for this name@version
        i = _add(lock, name, ver)
        if len(variants) > 1 and variants.index(cls[k]) > 0:
            i = f"{i}#{variants.index(cls[k])}"
            lock.packages[i] = (name, ver)
        ids[k] = i

    def resolve(frm: str, dep: str) -> str | None:
        k = resolve_key(frm, dep)
        return ids[k] if k else None

    for key, meta in pk.items():
        if key not in ids and key != "":
            continue
        deps = {**meta.get("dependencies", {}), **meta.get("optionalDependencies", {}), **meta.get("peerDependencies", {})}
        devs = meta.get("devDependencies", {}) if key == "" else {}
        for d in list(deps) + list(devs):
            tgt = resolve(key, d)
            if not tgt:
                continue
            if key == "":
                lock.direct[tgt] = d in devs and d not in deps
            else:
                lock.edges.add((ids[key], tgt))
    return lock


def _versions_by_name(lock: Lock) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for i, (n, v) in lock.packages.items():
        out.setdefault(_norm(n), []).append(i)
    return out


def parse_uv(path: str, project: str) -> Lock:
    data = tomllib.load(open(path, "rb"))
    lock = Lock(project, "PyPI", path)
    roots = []
    for p in data.get("package", []):
        src = p.get("source", {})
        if src.get("virtual") or src.get("editable") == ".":
            roots.append(p)
            continue
        if "version" in p:
            _add(lock, p["name"], p["version"])
    by = _versions_by_name(lock)

    def targets(dep: dict) -> list[str]:
        cands = by.get(_norm(dep["name"]), [])
        if "version" in dep:
            cands = [c for c in cands if lock.packages[c][1] == dep["version"]] or cands
        return cands

    for p in data.get("package", []):
        if p in roots or "version" not in p:
            continue
        me = pid("PyPI", p["name"], p["version"])
        groups = [p.get("dependencies", [])] + list(p.get("optional-dependencies", {}).values())
        for g in groups:
            for d in g:
                for t in targets(d):
                    lock.edges.add((me, t))
    for r in roots:
        for d in r.get("dependencies", []):
            for t in targets(d):
                lock.direct[t] = False
        for grp in list(r.get("dev-dependencies", {}).values()) + list(r.get("optional-dependencies", {}).values()):
            for d in grp:
                for t in targets(d):
                    lock.direct.setdefault(t, True)
    if not roots:
        _roots_heuristic(lock)
    return lock


def _roots_heuristic(lock: Lock) -> None:
    has_parent = {b for _, b in lock.edges}
    for i in lock.packages:
        if i not in has_parent:
            lock.direct[i] = False


def parse_poetry(path: str, project: str) -> Lock:
    data = tomllib.load(open(path, "rb"))
    lock = Lock(project, "PyPI", path)
    for p in data.get("package", []):
        _add(lock, p["name"], p["version"])
    by = _versions_by_name(lock)
    for p in data.get("package", []):
        me = pid("PyPI", p["name"], p["version"])
        for d in p.get("dependencies", {}):
            for t in by.get(_norm(d), []):
                lock.edges.add((me, t))
    pyproj = os.path.join(os.path.dirname(path), "pyproject.toml")
    names: set[str] = set()
    if os.path.exists(pyproj):
        py = tomllib.load(open(pyproj, "rb"))
        for d in py.get("project", {}).get("dependencies", []):
            names.add(_norm(re.split(r"[ <>=!~;\[(]", d, 1)[0]))
        poet = py.get("tool", {}).get("poetry", {})
        names |= {_norm(n) for n in poet.get("dependencies", {}) if n.lower() != "python"}
        for g in poet.get("group", {}).values():
            names |= {_norm(n) for n in g.get("dependencies", {})}
    for n in names:
        for t in by.get(n, []):
            lock.direct[t] = False
    if not lock.direct:
        _roots_heuristic(lock)
    return lock


def parse_cargo(path: str, project: str) -> Lock:
    data = tomllib.load(open(path, "rb"))
    lock = Lock(project, "crates.io", path)
    local = []
    for p in data.get("package", []):
        if "source" not in p:
            local.append(p)
        else:
            _add(lock, p["name"], p["version"])
    by: dict[str, list[str]] = {}
    for i, (n, _v) in lock.packages.items():
        by.setdefault(n, []).append(i)

    def resolve(spec: str) -> str | None:
        parts = spec.split(" ")
        cands = by.get(parts[0], [])
        if len(parts) > 1:
            cands = [c for c in cands if lock.packages[c][1] == parts[1]] or cands
        return cands[0] if cands else None

    for p in data.get("package", []):
        if "source" not in p:
            for d in p.get("dependencies", []):
                t = resolve(d)
                if t:
                    lock.direct[t] = False
            continue
        me = pid("crates.io", p["name"], p["version"])
        for d in p.get("dependencies", []):
            t = resolve(d)
            if t:
                lock.edges.add((me, t))
    return lock


_PIN = re.compile(r"^([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*==\s*([0-9][A-Za-z0-9_.+!\-]*)\s*(?:;\s*(.*))?$")
_INCLUDE = re.compile(r"^(?:-r|--requirement)(?:=|\s*)(\S.*)$")


def _requirement_lines(path: str, seen: set[str]):
    """Logical lines of a requirements file, following ``-r`` includes (relative to the including file).

    pip-compile --generate-hashes puts each pin on a backslash-continued line followed by --hash options;
    like pip, a full-line comment ends a logical line even if it ends in a backslash.
    A ``-c`` constraints file only limits versions, so it is not followed.
    """
    real = os.path.realpath(path)
    if real in seen:
        return  # include cycle
    seen.add(real)
    logical, buf = [], ""
    for raw in open(path).read().splitlines():
        if raw.endswith("\\") and not raw.lstrip().startswith("#"):
            buf += raw[:-1] + " "
        else:
            logical.append(buf + raw)
            buf = ""
    logical.append(buf)
    for line in logical:
        line = re.sub(r"\s--hash(?:=|\s+)\S+", "", line.split("#", 1)[0]).strip()
        m = _INCLUDE.match(line)
        if m:
            yield from _requirement_lines(os.path.join(os.path.dirname(path), m.group(1).strip()), seen)
        elif line:
            yield line


def _marker_active(marker: str, python: str | None) -> bool:
    """Evaluate a PEP 508 marker for this machine, or for Python ``python`` ("3.10") when given."""
    env = {"python_version": python, "python_full_version": python + ".0"} if python else None
    return Marker(marker).evaluate(env)


def parse_requirements(path: str, project: str, python: str | None = None) -> Lock:
    lock = Lock(project, "PyPI", path)
    for line in _requirement_lines(path, set()):
        m = _PIN.match(line)
        if m:
            try:
                active = _marker_active(m.group(3), python) if m.group(3) else True
            except InvalidMarker:
                lock.skipped.append(line)
                continue
            if active:  # a pin whose marker is false is not installed here, so it is not in the graph
                lock.direct[_add(lock, m.group(1), m.group(2))] = False
        elif not line.startswith("-") or line.startswith(("-e", "--editable")):
            lock.skipped.append(line)  # unpinned, ranged, URL or editable: not a version Blast can match
    return lock


PARSERS = {
    "package-lock.json": parse_npm,
    "uv.lock": parse_uv,
    "poetry.lock": parse_poetry,
    "Cargo.lock": parse_cargo,
    "requirements.txt": parse_requirements,
}


def find_lockfiles(path: str) -> list[str]:
    if os.path.isfile(path):
        return [path]
    found = []
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (d == "candidates" and os.path.basename(root) == "examples"))
        for f in sorted(files):
            if f in PARSERS:
                found.append(os.path.join(root, f))
    return found


def parse_lockfile(path: str, project: str | None = None, python: str | None = None) -> Lock:
    base = os.path.basename(path)
    if base not in PARSERS:
        raise ValueError(f"unsupported lockfile {base!r}; supported: {', '.join(PARSERS)}")
    proj = project or os.path.basename(os.path.dirname(os.path.abspath(path))) or "project"
    if python is not None and not re.fullmatch(r"\d+\.\d+", python):
        raise ValueError(f"--python expects a version like 3.12, got {python!r}")
    lock = PARSERS[base](path, proj, python) if base == "requirements.txt" else PARSERS[base](path, proj)
    lock.auto_name = project is None
    return lock
