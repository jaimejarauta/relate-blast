"""MCP server (stdio): lets a coding agent ask about blast radius before touching dependencies."""

from __future__ import annotations

import os

from mcp.server.fastmcp import FastMCP

from . import advisories, analysis, gate, ingest, reach
from .store import DEFAULT_DB, Store

ROW_LIMIT = 50


def _cap(rows: list, limit: int = ROW_LIMIT, narrow: str = "narrow with project= or min_severity=") -> dict:
    return {"rows": rows[:limit], "total": len(rows), "truncated": len(rows) > limit,
            **({"hint": f"showing {limit} of {len(rows)}; {narrow}"} if len(rows) > limit else {})}


def _plain(v):
    """Make engine values (nodes, relationships, paths) JSON-friendly."""
    if hasattr(v, "to_dict"):
        return v.to_dict()
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    if isinstance(v, dict):
        return {k: _plain(x) for k, x in v.items()}
    return v


def make_server(db_path: str = DEFAULT_DB, read_only: bool = False) -> FastMCP:
    """``read_only`` leaves out scan_lockfile, the one tool that changes the store."""
    if read_only and db_path != ":memory:" and not os.path.exists(db_path):
        raise FileNotFoundError(f"read-only store {db_path} does not exist; scan a project first or point --db at the bundled data/blast.rl")
    store = Store(db_path)
    mcp = FastMCP("relate-blast")

    def _note(out: dict, feed: bool = False) -> dict:
        """Say when the answer may be incomplete: a graph known to omit packages, or (for advisory reports) no feed loaded."""
        if gaps := ingest.incomplete(store):
            out["incomplete"] = gaps
        if feed and not advisories.has_feed(store):
            out["warning"] = "No advisory feed is loaded, so an empty result proves nothing. Load one first."
        return out

    @mcp.tool()
    def list_projects() -> dict:
        """List scanned projects with package counts and how many advisories reach them."""
        rows = store.run(
            "MATCH (p:Project) OPTIONAL MATCH (p)-[:DIRECT]->(d:Package) "
            "RETURN p.name AS project, p.lockfiles AS lockfiles, count(d) AS direct_dependencies ORDER BY project"
        )
        exp = analysis.summarize(analysis.exposure(store))
        for r in rows:
            # scans outside the checkout are stored with absolute paths; agents only get the file name
            r["lockfiles"] = [f if not os.path.isabs(f) else os.path.basename(f) for f in r["lockfiles"] or []]
            r["exposures"] = sum(1 for e in exp if e["project"] == r["project"])
        return _note({"projects": rows, "graph": store.counts()})

    @mcp.tool()
    def exposure_report(project: str | None = None, min_severity: str | None = None, prod_only: bool = False) -> dict:
        """Known vulnerabilities reachable from a project (or all), each with its dependency chain.

        min_severity: LOW | MODERATE | HIGH | CRITICAL. Parallel paths are collapsed (paths = count).
        dev = true when every path starts at a dev dependency; prod_only = true leaves those out.
        """
        rows = analysis.summarize(analysis.exposure(store, project, min_severity, prod_only))
        slim = [
            {k: r[k] for k in ("project", "severity", "advisory", "package", "fixed", "paths", "dev", "summary")}
            | {"shortest_chain": min(r["chains"], key=len)}
            for r in rows
        ]
        return _note(_cap(slim), feed=True)

    @mcp.tool()
    def fix_plan(project: str | None = None, min_severity: str | None = None, prod_only: bool = False) -> dict:
        """Greedy (heuristic) plan: upgrades ranked by potential exposure covered in this snapshot. `no_fix` counts exposures with no released fix.
        prod_only = true plans for paths from production dependencies only."""
        return _note(analysis.fix_plan(store, project, min_severity, prod_only), feed=True)

    @mcp.tool()
    def shared_exposure() -> dict:
        """Vulnerable package versions present in several projects at once: the same package version is in each of those projects."""
        return _note(_cap(analysis.shared_exposure(store), narrow="the command line lists them all"), feed=True)

    @mcp.tool()
    def check_blast_radius(package: str, ecosystem: str | None = None) -> dict:
        """Before editing a dependency: advisories on `name` or `name@version`, who depends on it, and the version to move to.

        ecosystem: npm | PyPI | crates.io (optional).
        """
        return _note(analysis.blast_radius(store, package, ecosystem), feed=True)

    @mcp.tool()
    def incident_drill(package: str) -> dict:
        """What if this package were compromised? Every project that reaches `[ecosystem:]name[@version]`, direct or transitive, with its shortest chain. Needs no advisory."""
        return _note(reach.drill(store, package))

    @mcp.tool()
    def check_lockfile_change(project: str, candidate_lockfile: str | None = None, bump: str | None = None, python: str | None = None, platform: str | None = None) -> dict:
        """Pre-commit gate. Give a project and either a candidate lockfile path or a single `name@version` bump.

        Returns verdict pass, fail or inconclusive with a plain-language reason. A lockfile is compared with the project's
        current one (new findings fail it); a bump checks that exact version against the loaded advisories only. `python` (like 3.12) and `platform`
        (linux, darwin or win32) set the target for requirements.txt markers; left out, every target counts as possible.
        The baseline is the lockfile as it was scanned. If that file changed on disk since, or the candidate is that same file,
        the verdict is inconclusive: restore the old file (git show HEAD:<path>), rescan, and pass the edited file as a copy.
        Versions the feed was never queried for also make it inconclusive; `blast diff OLD NEW --sync` covers them.
        """
        if candidate_lockfile:
            return gate.lockfile_verdict(store, project, candidate_lockfile, python, platform)
        if bump:
            return gate.bump_verdict(store, project, bump)
        return {"verdict": "inconclusive", "reason": "Give candidate_lockfile or bump."}

    @mcp.tool()
    def why_package(package: str, project: str | None = None) -> dict:
        """Shortest dependency chain(s) explaining why `name` or `name@version` is in a project."""
        return _note(_cap(analysis.why(store, package, project), narrow="narrow with project="))

    if not read_only:
        @mcp.tool()
        def scan_lockfile(path: str, project: str | None = None) -> dict:
            """Add or refresh a project from a lockfile or directory (package-lock.json, uv.lock, poetry.lock, Cargo.lock, requirements.txt)."""
            return ingest.scan_paths(store, [path], project)

    @mcp.tool()
    def run_cypher(query: str, limit: int = 25) -> dict:
        """Read-only Cypher against the graph. Schema: (Project)-[:DIRECT]->(Package)-[:DEPENDS_ON]->(Package)<-[:AFFECTS {fixed}]-(Advisory)."""
        limit = max(1, min(limit, 200))
        if not store.enforces_read_only:
            return {"error": "run_cypher is disabled for in-memory stores (read-only cannot be enforced); use a file-backed --db"}
        try:
            with store.session(write=False) as db:
                res = db.execute(query)
                rows = [_plain(dict(r)) for r in res]  # all of them, so `total` is the real count; _cap trims
        except Exception as e:  # engine errors explain themselves; hand them to the agent
            return {"error": str(e), "schema": "(Project {name})-[:DIRECT]->(Package {id,name,version,ecosystem})-[:DEPENDS_ON]->(Package)<-[:AFFECTS {fixed}]-(Advisory {id,severity,summary})"}
        return _cap(rows, limit)

    return mcp


def serve(db_path: str = DEFAULT_DB, read_only: bool = False) -> None:
    make_server(db_path, read_only).run()
