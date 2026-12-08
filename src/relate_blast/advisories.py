"""Advisory feed: load OSV-shaped JSON, match to packages, optional live OSV sync."""

from __future__ import annotations

import json
import re
import urllib.request

from packaging.version import InvalidVersion, Version

from .store import Store, transaction
from .versions import in_ranges

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
ID_PRIORITY = ("GHSA-", "RUSTSEC-", "PYSEC-", "CVE-")
OSV = "https://api.osv.dev/v1"


def sev_rank(s: str | None) -> int:
    return SEV_RANK.get((s or "UNKNOWN").upper(), 0)


def norm_sev(s: str) -> str:
    """A severity label from a feed becomes one of the fixed names (anything else is UNKNOWN); it ends up in HTML."""
    s = s.strip().upper()
    return "MODERATE" if s == "MEDIUM" else s if s in SEV_RANK else "UNKNOWN"


def normalize(vuln: dict) -> list[dict]:
    """OSV vulnerability -> flat records, one per affected package."""
    if (vuln.get("database_specific") or {}).get("informational"):
        return []  # RustSec notices (unmaintained, ...) are not vulnerabilities
    sev = (vuln.get("database_specific") or {}).get("severity", "UNKNOWN")
    out = []
    for aff in vuln.get("affected", []):
        pkg = aff.get("package") or {}
        if not pkg.get("name"):
            continue
        if (aff.get("database_specific") or {}).get("informational"):
            continue  # RustSec can flag the notice per package instead of at the top
        ranges = []
        for r in aff.get("ranges", []):
            if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            cur: dict = {}
            for ev in r.get("events", []):
                if "introduced" in ev:
                    if cur:
                        ranges.append(cur)
                    cur = {"introduced": ev["introduced"]}
                else:
                    cur.update({k: v for k, v in ev.items() if k in ("fixed", "last_affected", "limit")})
                    ranges.append(cur)
                    cur = {}
            if cur:
                ranges.append(cur)
        out.append(
            {
                "id": vuln["id"],
                "aliases": vuln.get("aliases", []),
                "ecosystem": pkg["ecosystem"],
                "package": pkg["name"],
                "severity": str(sev).upper(),
                "summary": vuln.get("summary") or (vuln.get("details", "")[:140]),
                "ranges": ranges,
                "versions": aff.get("versions", []),
            }
        )
    return out


def dedupe(records: list[dict]) -> list[dict]:
    """Collapse GHSA/PYSEC/CVE twins of one issue into the best-known id."""
    keep: dict[tuple, dict] = {}
    for r in sorted(records, key=lambda r: _prio(r["id"])):
        group = {r["id"], *r["aliases"]}
        dup = False
        for (eco, pkg, _), kept in keep.items():
            if eco == r["ecosystem"] and pkg == r["package"] and group & ({kept["id"]} | set(kept["aliases"])):
                kept["aliases"] = sorted(set(kept["aliases"]) | group - {kept["id"]})
                kept["ranges"] = kept["ranges"] + [x for x in r["ranges"] if x not in kept["ranges"]]  # union: an affected entry must not be lost
                kept["versions"] = sorted(set(kept.get("versions", [])) | set(r.get("versions", [])))
                dup = True
                break
        if not dup:
            keep[(r["ecosystem"], r["package"], r["id"])] = dict(r)
    return list(keep.values())


def _prio(i: str) -> int:
    for n, p in enumerate(ID_PRIORITY):
        if i.startswith(p):
            return n
    return len(ID_PRIORITY)


def _canon(eco: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name.lower()


def _check(r: dict) -> None:
    """Raise ValueError unless every field has the type the graph and the version comparison need."""
    ok = all(isinstance(r.get(k), str) and r[k] for k in ("id", "ecosystem", "package", "severity"))
    ok = ok and isinstance(r.get("summary") or "", str)
    ok = ok and all(isinstance(r.get(k) or [], list) and all(isinstance(x, str) for x in r.get(k) or []) for k in ("aliases", "versions"))
    ok = ok and isinstance(r.get("ranges"), list) and all(
        isinstance(x, dict) and all(isinstance(v, str) for v in x.values()) for x in r["ranges"])
    if not ok:
        raise ValueError(f"invalid advisory record, feed left unchanged: {str(r)[:120]}")


def queried_id(eco: str, name: str, version: str) -> str:
    if eco == "PyPI":  # 1.0 and 1.0.0 are one PyPI version
        try:
            v = Version(version)
            rel = list(v.release)
            while len(rel) > 1 and rel[-1] == 0:
                rel.pop()
            version = str(v).replace(".".join(map(str, v.release)), ".".join(map(str, rel)), 1)
        except InvalidVersion:
            pass
    return f"{eco}:{_canon(eco, name)}@{version}"


def queried(store: Store) -> set[str]:
    """Versions OSV was asked about when the loaded feed was built (see ``queried_id``)."""
    with store.session() as db:
        return _queried(db)


def _queried(db) -> set[str]:
    rows = list(db.execute("MATCH (f:Feed) RETURN f.queried AS q"))
    return {queried_id(e, *rest.rsplit("@", 1)) for e, rest in (q.split(":", 1) for q in rows[0]["q"] or [])} if rows else set()


def has_feed(store: Store) -> bool:
    """A feed was loaded or synced, even one with zero advisories."""
    return bool(store.run("MATCH (f:Feed) RETURN f.queried AS q"))


def load_records(store: Store, records: list[dict], queried: list[str] | None = None) -> int:
    """Swap in the advisories, recompute AFFECTS edges and record which versions the feed was queried for.

    One write session. Returns the number of AFFECTS edges. A feed that does not say what it was queried for
    covers no version: the gate then calls every candidate version unchecked.
    """
    with store.session(write=True) as db:
        return _swap(db, records, queried)


def merge_records(store: Store, records: list[dict], queried: list[str]) -> tuple[list[dict], set[str]]:
    """Add records and queried versions to the feed as stored now, under one write lock, and return the merged feed.

    A concurrent refresh cannot leave a version marked checked without its advisories, and the caller's verdict
    reads exactly the records and coverage that were written.
    """
    with store.session(write=True) as db:
        records = dedupe(_export(db) + list(records))
        asked = _queried(db) | set(queried)
        _swap(db, records, sorted(asked))
        return records, asked


def _swap(db, records: list[dict], queried: list[str] | None) -> int:
    merged: dict[str, dict] = {}
    for r in records:  # validate and normalise BEFORE touching the existing feed (writes autocommit)
        _check(r)
        key = f'{r["id"]}|{r["ecosystem"]}:{r["package"]}'
        r = {**r, "severity": norm_sev(r["severity"])}
        m = merged.setdefault(key, {"id": r["id"], "key": key, "severity": r["severity"], "summary": r.get("summary") or "",
                                    "aliases": set(), "ranges": [], "versions": set(), "eco": r["ecosystem"], "pkg": r["package"]})
        # two rows with one key are one advisory on one package: union them, so stored ranges and AFFECTS edges agree
        m["aliases"].update(r.get("aliases") or [])
        m["versions"].update(r.get("versions") or [])
        m["ranges"] += [x for x in r["ranges"] if x not in m["ranges"]]
        if sev_rank(r["severity"]) > sev_rank(m["severity"]):
            m["severity"] = r["severity"]
    rows = [{**m, "aliases": sorted(m["aliases"]), "versions": json.dumps(sorted(m["versions"])), "ranges": json.dumps(m["ranges"])}
            for m in merged.values()]
    # every version comparison runs here, before the first write: a record that cannot be compared raises with the old feed intact
    edges = _edges(rows, list(db.execute(_PKGS)))
    with transaction(db):  # the swap is one transaction: a failed write rolls back to the old feed
        db.execute("MATCH (a:Advisory) DETACH DELETE a")
        db.execute("MATCH (f:Feed) DETACH DELETE f")
        db.execute("CREATE (f:Feed {queried: $q})", {"q": sorted(set(queried or []))})
        for i in range(0, len(rows), 200):
            db.execute(
                "UNWIND $rows AS r MERGE (a:Advisory {key: r.key}) "
                "SET a.id = r.id, a.severity = r.severity, a.summary = r.summary, a.aliases = r.aliases, "
                "a.ecosystem = r.eco, a.package = r.pkg, a.ranges = r.ranges, a.versions = r.versions",
                {"rows": rows[i : i + 200]},
            )
        return _write_edges(db, edges)


def link(store: Store) -> int:
    with store.session(write=True) as db:
        return link_db(db)


_PKGS = "MATCH (p:Package) RETURN p.id AS id, p.ecosystem AS eco, p.name AS name, p.version AS version"


def _edges(advs: list[dict], pkgs: list[dict]) -> list[dict]:
    """AFFECTS edges for advisories {key, eco, pkg, ranges, versions} (ranges and versions as JSON text)."""
    by_key: dict[tuple, list[dict]] = {}
    for p in pkgs:
        by_key.setdefault((p["eco"], _canon(p["eco"], p["name"])), []).append(p)
    edges = []
    for a in advs:
        for p in by_key.get((a["eco"], _canon(a["eco"], a["pkg"])), []):
            fixed = in_ranges(p["version"], json.loads(a["ranges"]), json.loads(a["versions"]), a["eco"])
            if fixed is not None:
                edges.append({"a": a["key"], "p": p["id"], "fixed": fixed})
    return edges


def _write_edges(db, edges: list[dict]) -> int:
    db.execute("MATCH ()-[r:AFFECTS]->() DELETE r")
    for i in range(0, len(edges), 300):
        db.execute(
            "UNWIND $e AS e MATCH (a:Advisory {key: e.a}), (p:Package {id: e.p}) "
            "MERGE (a)-[r:AFFECTS]->(p) SET r.fixed = e.fixed",
            {"e": edges[i : i + 300]},
        )
    return len(edges)


def link_db(db) -> int:
    """(Re)compute (:Advisory)-[:AFFECTS {fixed}]->(:Package) from stored ranges."""
    advs = [{"key": a["id"], **a} for a in db.execute("MATCH (a:Advisory) RETURN a.key AS id, a.ecosystem AS eco, a.package AS pkg, a.ranges AS ranges, a.versions AS versions")]
    return _write_edges(db, _edges(advs, list(db.execute(_PKGS))))


def load_file(store: Store, path: str) -> int:
    data = json.load(open(path))
    if isinstance(data, dict):
        return load_records(store, data["advisories"], data.get("queried"))
    return load_records(store, data)


def export_records(store: Store) -> list[dict]:
    with store.session() as db:
        return _export(db)


def _export(db) -> list[dict]:
    rows = list(db.execute(
        "MATCH (a:Advisory) RETURN a.id AS id, a.aliases AS aliases, a.ecosystem AS ecosystem, "
        "a.package AS package, a.severity AS severity, a.summary AS summary, a.ranges AS ranges, a.versions AS versions ORDER BY id"
    ))
    for r in rows:
        r["ranges"] = json.loads(r["ranges"])
        r["versions"] = json.loads(r["versions"])
    return rows


def _post(url: str, body: dict) -> dict:
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def _get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)


def fetch_osv(packages: list[tuple[str, str, str]]) -> list[dict]:
    """Query the free OSV.dev API for (ecosystem, name, version) triples."""
    ids: dict[str, set[tuple]] = {}  # advisory id -> the (ecosystem, name, version) queries it answered
    for i in range(0, len(packages), 500):
        chunk = packages[i : i + 500]
        queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]
        while queries:  # follow next_page_token until every query is exhausted
            res = _post(f"{OSV}/querybatch", {"queries": queries})
            got = res.get("results")
            if not isinstance(got, list) or len(got) != len(queries):  # zip() would silently drop queries and mark them checked
                raise ValueError(f"osv.dev answered {len(got) if isinstance(got, list) else 'no'} results for {len(queries)} queries; try again")
            nxt = []
            for q, r in zip(queries, got):
                for v in r.get("vulns", []):
                    ids.setdefault(v["id"], set()).add((q["package"]["ecosystem"], _canon(q["package"]["ecosystem"], q["package"]["name"]), q["version"]))
                if r.get("next_page_token"):
                    nxt.append({**q, "page_token": r["next_page_token"]})
            queries = nxt
    records: list[dict] = []
    for vid in sorted(ids):
        for rec in normalize(_get(f"{OSV}/vulns/{vid}")):
            # osv.dev matched these exact versions; keep each one our normalised ranges and list cannot represent (a GIT range, say)
            miss = {v for e, n, v in ids[vid] if (e, n) == (rec["ecosystem"], _canon(rec["ecosystem"], rec["package"]))
                    and in_ranges(v, rec["ranges"], rec["versions"], e) is None}
            rec["versions"] = sorted({*rec["versions"], *miss})
            records.append(rec)
    asked = {(e, _canon(e, n)) for e, n, _ in packages}
    return dedupe([r for r in records if (r["ecosystem"], _canon(r["ecosystem"], r["package"])) in asked])


def sync_osv(store: Store, snapshot: str | None = None) -> tuple[int, int]:
    pk = store.run("MATCH (p:Package) RETURN DISTINCT p.ecosystem AS e, p.name AS n, p.version AS v")
    records = fetch_osv([(r["e"], r["n"], r["v"]) for r in pk])
    asked = sorted({queried_id(r["e"], r["n"], r["v"]) for r in pk})
    if snapshot:
        with open(snapshot, "w") as f:
            json.dump({"source": "osv.dev", "queried": asked, "advisories": records}, f, indent=1, sort_keys=True)
    return len(records), load_records(store, records, asked)
