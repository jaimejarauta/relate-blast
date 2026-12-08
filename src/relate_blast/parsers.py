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
    markers: str = ""  # every PEP 508 marker seen in a requirements file, so a gate knows which targets matter
    axis_markers: set = field(default_factory=set)  # (name, marker, version) of lines whose marker depends on the CPU or the Python patch version
    target: tuple = (None, None)  # (python, platform) the file was read for
    unsupported: str = ""  # why the graph is known to be incomplete (npm workspaces), so a gate cannot call a clean diff safe
    root_groups: dict = field(default_factory=dict)  # normalised name -> install groups a project's own dependency sits in (with requested extras)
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
    if not isinstance(pk, dict) or not isinstance(pk.get(""), dict) or not all(isinstance(m, dict) for m in pk.values()):
        raise ValueError(f"{path}: not a valid package-lock.json (\"packages\" has no root \"\" entry)")  # npm always writes the root entry
    lock = Lock(project, "npm", path)
    if pk.get("", {}).get("workspaces") or any(m.get("link") for m in pk.values()):
        lock.unsupported = "this npm lockfile uses workspaces or linked packages, and Blast does not read the member packages' dependencies"
    ids: dict[str, str] = {}
    nv: dict[str, tuple[str, str]] = {}
    for key, meta in pk.items():
        if key == "" or meta.get("link") or "version" not in meta:
            continue
        nv[key] = (meta.get("name") or key.rsplit("node_modules/", 1)[-1], meta["version"])
        if meta.get("os") or meta.get("cpu") or meta.get("libc"):  # an optional package for one platform: moving it is a change the graph cannot show
            lock.axis_markers.add((key, json.dumps({k: meta.get(k) for k in ("os", "cpu", "libc")}, sort_keys=True), meta["version"]))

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
                for role in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies"):
                    if d in meta.get(role, {}):
                        _root_group(lock, d, role)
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
    if data.get("requires-python"):  # widening it can add installs the per-target diff never looks at
        lock.axis_markers.add(("requires-python", data["requires-python"], ""))
    if data.get("resolution-markers") or data.get("supported-markers") or data.get("required-markers"):  # the targets uv resolved for
        lock.axis_markers.add(("resolution", json.dumps([data.get(k) for k in ("resolution-markers", "supported-markers", "required-markers")]), ""))
    roots = []
    for p in data.get("package", []):
        src = p.get("source", {})
        if src.get("virtual") or src.get("editable"):  # the project and its workspace members are all roots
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
                if d.get("marker"):  # a branch for one platform or Python; the graph below merges all branches
                    lock.axis_markers.add((me, d["name"], " ".join(d["marker"].split()), d.get("version", "")))
                for t in targets(d):
                    lock.edges.add((me, t))
    for r in roots:
        for d in r.get("dependencies", []):
            _root_marker(lock, d)
            _root_group(lock, d["name"], "default" + _extras(d))
            for t in targets(d):
                lock.direct[t] = False
        for kind in ("dev-dependencies", "optional-dependencies"):
            for gname, grp in r.get(kind, {}).items():
                for d in grp:
                    _root_marker(lock, d)
                    _root_group(lock, d["name"], f"{kind}:{gname}" + _extras(d))
                    for t in targets(d):
                        if kind == "dev-dependencies":
                            lock.direct.setdefault(t, True)
                        else:  # an extra installs in production
                            lock.direct[t] = False
    if not roots:
        _roots_heuristic(lock)
    return lock


def _extras(d: dict) -> str:
    return f"[{','.join(sorted(d['extra']))}]" if d.get("extra") else ""


def _root_group(lock: Lock, name: str, group: str) -> None:
    """Which install group a root dependency sits in: moving an affected pin from dev into production is not a clean diff."""
    lock.root_groups.setdefault(_norm(name), set()).add(group)


def _root_marker(lock: Lock, d: dict) -> None:
    """A project's own dependency with a marker: moving it to another platform must not read as a clean diff."""
    if d.get("marker"):
        lock.axis_markers.add(("root", d["name"], " ".join(d["marker"].split()), d.get("version", "")))


def _roots_heuristic(lock: Lock) -> None:
    has_parent = {b for _, b in lock.edges}
    for i in lock.packages:
        if i not in has_parent:
            lock.direct[i] = False


def _poetry_marker(lock: Lock, where: str, spec) -> None:
    """Poetry constraints are not evaluated, so any marker, platform or Python condition is kept to flag a change as unmodelled."""
    for s in spec if isinstance(spec, list) else [spec]:
        if isinstance(s, dict):
            cond = {k: s[k] for k in ("markers", "platform", "python") if k in s}
            if cond:
                lock.axis_markers.add((where, json.dumps(cond, sort_keys=True), ""))
        elif isinstance(s, str) and ";" in s:  # PEP 508 text
            lock.axis_markers.add((where, " ".join(s.split(";", 1)[1].split()), ""))


def parse_poetry(path: str, project: str) -> Lock:
    data = tomllib.load(open(path, "rb"))
    lock = Lock(project, "PyPI", path)
    for p in data.get("package", []):
        _add(lock, p["name"], p["version"])
    by = _versions_by_name(lock)
    for p in data.get("package", []):
        me = pid("PyPI", p["name"], p["version"])
        if p.get("markers"):  # a package-level marker says where this package installs
            lock.axis_markers.add((f"package {me}", json.dumps(p["markers"], sort_keys=True), ""))
        for d, spec in p.get("dependencies", {}).items():
            _poetry_marker(lock, f"{p['name']} -> {d}", spec)
            for t in by.get(_norm(d), []):
                lock.edges.add((me, t))
    pyproj = os.path.join(os.path.dirname(path), "pyproject.toml")
    names: set[str] = set()
    if os.path.exists(pyproj):
        py = tomllib.load(open(pyproj, "rb"))
        proj_t = py.get("project", {})
        if proj_t.get("requires-python"):  # widening it can add installs the per-target diff never looks at
            lock.axis_markers.add(("requires-python", proj_t["requires-python"], ""))
        extras = [d for g in proj_t.get("optional-dependencies", {}).values() for d in g]
        extras += [d for g in py.get("dependency-groups", {}).values() for d in g if isinstance(d, str)]  # extras and PEP 735 groups are roots too
        grouped = [("default", d) for d in proj_t.get("dependencies", [])]
        grouped += [(f"extra:{k}", d) for k, g in proj_t.get("optional-dependencies", {}).items() for d in g]
        grouped += [(f"group:{k}", d) for k, g in py.get("dependency-groups", {}).items() for d in g if isinstance(d, str)]
        for grp, d in grouped:
            names.add(_norm(re.split(r"[ <>=!~;\[(]", d, 1)[0]))
            ex = re.match(r"[^\[;]*\[([^\]]*)\]", d)  # requested extras pull in more packages
            _root_group(lock, re.split(r"[ <>=!~;\[(]", d, 1)[0], grp + (f"[{','.join(sorted(x.strip() for x in ex.group(1).split(',')))}]" if ex else ""))
            if ";" in d:
                _poetry_marker(lock, "root -> " + _norm(re.split(r"[ <>=!~;\[(]", d, 1)[0]), d)
        poet = py.get("tool", {}).get("poetry", {})
        names |= {_norm(n) for n in poet.get("dependencies", {}) if n.lower() != "python"}
        for n, spec in poet.get("dependencies", {}).items():
            _poetry_marker(lock, f"root -> {n}", spec)
        if "python" in poet.get("dependencies", {}):
            lock.axis_markers.add(("python", json.dumps(poet["dependencies"]["python"], sort_keys=True), ""))
        groups = {k: g.get("dependencies", {}) for k, g in poet.get("group", {}).items()}
        if poet.get("dev-dependencies"):  # legacy dev table, before Poetry 1.2 groups
            groups["dev (legacy)"] = poet["dev-dependencies"]
        for k, deps in groups.items():
            names |= {_norm(n) for n in deps}
            for n, spec in deps.items():
                _poetry_marker(lock, f"root -> {n}", spec)
                _root_group(lock, n, f"poetry:{k}" + _extras({"extra": spec.get("extras")} if isinstance(spec, dict) else {}))
        for n, spec in poet.get("dependencies", {}).items():
            _root_group(lock, n, "poetry:default" + _extras({"extra": spec.get("extras")} if isinstance(spec, dict) else {}))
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
            if any(d.split(" ")[0] in {q["name"] for q in local} for d in p.get("dependencies", [])):
                lock.unsupported = "this Cargo.lock has local crates that depend on each other, and Blast shows what they pull in as direct dependencies without the local hop"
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


_CONSTRAINT = re.compile(r"^(?:-c|--constraint)(?:=|\s*)(\S.*)$")


def _logical_lines(path: str) -> list[str]:
    """Logical lines of one requirements file, comments and ``--hash`` options removed.

    pip-compile --generate-hashes puts each pin on a backslash-continued line followed by --hash options;
    like pip, a full-line comment ends a logical line even if it ends in a backslash.
    """
    logical, buf = [], ""
    for raw in open(path).read().splitlines():
        if raw.endswith("\\") and not raw.lstrip().startswith("#"):
            buf += raw[:-1] + " "
        else:
            logical.append(buf + raw)
            buf = ""
    logical.append(buf)
    cleaned = (re.sub(r"\s--hash(?:=|\s+)\S+", "", line.split("#", 1)[0]).strip() for line in logical)
    return [line for line in cleaned if line]


def _requirement_lines(path: str, seen: set[str]):
    """Logical lines of a requirements file, following ``-r`` includes (relative to the including file).

    A ``-c`` constraints file only limits versions, so it is not followed (``requirement_files`` still lists it).
    """
    real = os.path.realpath(path)
    if real in seen:
        return  # include cycle
    seen.add(real)
    for line in _logical_lines(path):
        m = _INCLUDE.match(line)
        if m:
            yield from _requirement_lines(os.path.join(os.path.dirname(path), m.group(1).strip()), seen)
        else:
            yield line


def requirement_files(path: str, seen: set[str] | None = None) -> list[str]:
    """Every file a requirements file reads, itself first: ``-r`` includes and ``-c`` constraints, recursively."""
    seen = set() if seen is None else seen
    real = os.path.realpath(path)
    if real in seen:
        return []
    seen.add(real)
    out = [path]
    if os.path.isfile(path):
        for line in _logical_lines(path):
            m = _INCLUDE.match(line) or _CONSTRAINT.match(line)
            if m:
                out += requirement_files(os.path.join(os.path.dirname(path), m.group(1).strip()), seen)
    return out


_PLATFORMS = {
    "linux": {"sys_platform": "linux", "platform_system": "Linux", "os_name": "posix"},
    "darwin": {"sys_platform": "darwin", "platform_system": "Darwin", "os_name": "posix"},
    "win32": {"sys_platform": "win32", "platform_system": "Windows", "os_name": "nt"},
}
_HOST_MARKER = re.compile(r"implementation_name|implementation_version|platform_python_implementation|platform_release|platform_version|\bextra\b")
_MINORS = [f"3.{m}" for m in range(8, 15)]  # Python versions tried when the target is not given


def _marker_active(marker: str, python: str | None, platform: str | None) -> bool:
    """Could this PEP 508 marker be true on the target? Whatever the target leaves open is tried in every way.

    ``python`` is "3.12" or "3.12.4"; without a patch number every patch is tried. ``platform`` is linux, darwin or
    win32. With neither given the pin counts if any listed Python or platform makes the marker true, so a
    CI gate fails closed.
    """
    m = Marker(marker)
    full = "python_full_version" in marker or "implementation_version" in marker
    pythons = [python] if python else _MINORS if "python_version" in marker or full else [None]
    plats = [platform] if platform else list(_PLATFORMS) if re.search(r"sys_platform|platform_system|os_name", marker) else [None]
    machines = ["x86_64", "arm64", "aarch64", "AMD64"] if "platform_machine" in marker else [None]  # the CPU is never a target option
    for py, pf, mc in ((a, b, c) for a in pythons for b in plats for c in machines):
        patches = ([py] if py and py.count(".") == 2 else [f"{py}.{p}" for p in range(31)]) if py and full else [None]
        for patch in patches:
            env = dict(_PLATFORMS[pf]) if pf else {}
            if mc:
                env["platform_machine"] = mc
            if py:
                env["python_version"] = ".".join(py.split(".")[:2])
                if patch:
                    env["python_full_version"] = patch
            if m.evaluate(env or None):
                return True
    return False


_OTHER_PLATFORMS = [{"sys_platform": s, "platform_system": ps, "os_name": o} for s, ps, o in
                    (("android", "Android", "posix"), ("ios", "iOS", "posix"), ("emscripten", "Emscripten", "posix"), ("wasi", "WASI", "posix"), ("openbsd7", "OpenBSD", "posix"), ("netbsd9", "NetBSD", "posix"),
                     ("freebsd", "FreeBSD", "posix"), ("freebsd13", "FreeBSD", "posix"), ("cygwin", "CYGWIN_NT-10.0", "posix"), ("aix", "AIX", "posix"), ("sunos5", "SunOS", "posix"))]


_OLDER = ["2.7", "3.5", "3.6", "3.7"]  # Pythons below the ones tried: a marker branch that is only true there never shows in the diff


def _older_python(marker: str) -> bool:
    m = Marker(marker)
    return any(m.evaluate({**e, "python_version": py, "python_full_version": f"{py}.0"}) for py in _OLDER for e in _PLATFORMS.values())


def _other_platform(marker: str, active: bool, python: str | None = None) -> bool:
    """Does a platform marker depend on a system Blast does not model (FreeBSD and the like)? Then a move to or from it is invisible."""
    if not re.search(r"sys_platform|platform_system|os_name", marker):
        return False
    m = Marker(marker)
    if not active:  # false on Linux, macOS and Windows: it only applies somewhere else
        return True
    pys = [".".join(python.split(".")[:2])] if python else _MINORS
    return any(m.evaluate({**e, "python_version": py, "python_full_version": f"{py}.{patch}", "platform_machine": "x86_64"})
               for e in _OTHER_PLATFORMS for py in pys for patch in (0, 30))


def parse_requirements(path: str, project: str, python: str | None = None, platform: str | None = None) -> Lock:
    lock = Lock(project, "PyPI", path)
    for line in _requirement_lines(path, set()):
        m = _PIN.match(line)
        if m:
            lock.markers += " " + (m.group(3) or "")
            if m.group(3) and _HOST_MARKER.search(m.group(3)):  # Blast cannot set these, so the pin counts and a change is not told apart
                try:
                    Marker(m.group(3))
                except InvalidMarker:
                    lock.skipped.append(line)
                    continue
                lock.axis_markers.add((_norm(m.group(1)), " ".join(m.group(3).split()), m.group(2)))
                lock.direct[_add(lock, m.group(1), m.group(2))] = False
                continue
            if m.group(3) and (re.search(r"platform_machine", m.group(3)) or (not (python or "").count(".") == 2 and re.search(r"python_full_version|implementation_version", m.group(3)))):
                lock.axis_markers.add((_norm(m.group(1)), " ".join(m.group(3).split()), m.group(2)))
            try:
                active = _marker_active(m.group(3), python, platform) if m.group(3) else True
                if m.group(3) and not platform and _other_platform(m.group(3), active, python):
                    lock.axis_markers.add((_norm(m.group(1)), " ".join(m.group(3).split()), m.group(2)))
                if m.group(3) and not python and "python_" in m.group(3) and (not active or _older_python(m.group(3))):  # a branch for a Python outside the ones tried is invisible
                    lock.axis_markers.add((_norm(m.group(1)), " ".join(m.group(3).split()), m.group(2)))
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


def _check_shape(path: str) -> None:
    """The top-level structure each parser relies on, so a malformed file is refused instead of read as empty."""
    base = os.path.basename(path)
    if base == "package-lock.json":
        if not isinstance(json.load(open(path)), dict):
            raise ValueError(f"{path}: not a valid package-lock.json (the top level is not an object)")
        return
    data = tomllib.load(open(path, "rb"))
    pkgs = data.get("package", [])
    if not isinstance(pkgs, list) or not all(isinstance(p, dict) and isinstance(p.get("name"), str) for p in pkgs):
        raise ValueError(f"{path}: not a valid {base} (every [[package]] needs a name)")
    if base in ("uv.lock", "Cargo.lock") and not pkgs:  # both always list the project itself
        raise ValueError(f"{path}: not a valid {base} (no [[package]] entries, not even the project itself)")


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


def parse_lockfile(path: str, project: str | None = None, python: str | None = None, platform: str | None = None) -> Lock:
    base = os.path.basename(path)
    if base not in PARSERS:
        raise ValueError(f"unsupported lockfile {base!r}; supported: {', '.join(PARSERS)}")
    proj = project or os.path.basename(os.path.dirname(os.path.abspath(path))) or "project"
    if python is not None and not re.fullmatch(r"\d+\.\d+(\.\d+)?", python):
        raise ValueError(f"--python expects a version like 3.12 or 3.12.4, got {python!r}")
    if platform is not None and platform not in _PLATFORMS:
        raise ValueError(f"--platform expects one of {', '.join(_PLATFORMS)}, got {platform!r}")
    try:
        if base != "requirements.txt":
            _check_shape(path)
        lock = PARSERS[base](path, proj, python, platform) if base == "requirements.txt" else PARSERS[base](path, proj)
    except ValueError as e:  # bad JSON or TOML, bad UTF-8, or a check above
        raise ValueError(str(e) if str(e).startswith(path) else f"{path}: not a valid {base} ({e})") from None
    except (AttributeError, KeyError, TypeError) as e:  # right syntax, wrong structure
        raise ValueError(f"{path}: not a valid {base} (unexpected structure: {type(e).__name__} {e})") from None
    lock.auto_name = project is None
    lock.target = (python, platform)
    return lock
