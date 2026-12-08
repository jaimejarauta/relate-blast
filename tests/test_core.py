import json
import os
import shutil

import pytest

from relate_blast import viz, advisories, analysis, ingest, reach, versions
from relate_blast.parsers import parse_lockfile
from relate_blast.store import Store


def test_version_order():
    assert versions.cmp("1.10.0", "1.9.9") == 1
    assert versions.cmp("1.0.0-rc.1", "1.0.0") == -1
    assert versions.cmp("2.0rc1", "2.0") == -1
    assert versions.cmp("1.0.post1", "1.0") == 1
    assert versions.cmp("1.0", "1.0.0") == 0


def test_ranges():
    r = [{"introduced": "0", "fixed": "4.17.21"}]
    assert versions.in_ranges("4.17.15", r) == "4.17.21"
    assert versions.in_ranges("4.17.21", r) is None
    r2 = [{"introduced": "2.0.0", "last_affected": "2.5.0"}]
    assert versions.in_ranges("1.9.0", r2) is None
    assert versions.in_ranges("2.5.0", r2) == ""
    assert versions.in_ranges("2.6.0", r2) is None
    assert versions.in_ranges("9.9", [], ["9.9"]) == ""


def test_parsers_on_real_lockfiles(demo_store):
    npm = parse_lockfile("examples/webshop/package-lock.json")
    assert "npm:express@4.17.1" in npm.direct and npm.direct["npm:mocha@8.0.1"] is True
    assert ("npm:express@4.17.1", "npm:qs@6.7.0") in npm.edges
    uv = parse_lockfile("examples/ml-api/uv.lock")
    assert "PyPI:requests@2.25.1" in uv.direct and ("PyPI:requests@2.25.1", "PyPI:urllib3@1.26.20") in uv.edges
    cargo = parse_lockfile("examples/cli-tool/Cargo.lock")
    assert set(cargo.direct) == {"crates.io:chrono@0.4.19", "crates.io:regex@1.5.4", "crates.io:smallvec@1.6.0"}


def test_requirements_and_poetry(tmp_path):
    (tmp_path / "requirements.txt").write_text("# c\nflask==2.0.1\nrequests[socks]==2.0 ; python_version>'3'\nunpinned>=1\n")
    lk = parse_lockfile(str(tmp_path / "requirements.txt"), "r")
    assert set(lk.direct) == {"PyPI:flask@2.0.1", "PyPI:requests@2.0"}
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "app-dep"\nversion = "1.0"\n[package.dependencies]\nleaf = ">=1"\n'
        '[[package]]\nname = "leaf"\nversion = "2.0"\n' + _POETRY_META
    )
    pl = parse_lockfile(str(tmp_path / "poetry.lock"), "p")
    assert pl.direct == {"PyPI:app-dep@1.0": False} and ("PyPI:app-dep@1.0", "PyPI:leaf@2.0") in pl.edges


def test_exposure_chains_and_diamond(tiny):
    rows = analysis.exposure(tiny)
    assert {r["project"] for r in rows} == {"app"}
    chains = sorted(" > ".join(x.split(":")[1] for x in r["chain"]) for r in rows)
    assert chains == ["a@1.0.0 > b@1.0.0 > c@1.1.0", "d@2.0.0 > c@1.1.0"]
    assert analysis.summarize(rows)[0]["paths"] == 2


def test_fix_plan_requires_covering_every_path(tiny):
    plan = analysis.fix_plan(tiny)
    first = plan["steps"][0]
    # c sits on both paths, a only on one: only c clears the exposure
    assert first["package"].endswith("c@1.1.0") and first["upgrade_to"] == "1.2.0"
    assert plan["uncovered"] == 0 and len(plan["steps"]) == 1


def test_check_and_why(tiny):
    r = analysis.blast_radius(tiny, "c")["results"][0]
    assert r["verdict"] == "EXPOSED" and r["fix_to"] == "1.2.0" and r["projects_affected"] == ["app"]
    assert r["transitive_dependents"] == 3
    assert analysis.blast_radius(tiny, "e")["results"][0]["verdict"] == "no known advisory in this feed"
    assert not analysis.blast_radius(tiny, "nope")["found"]
    w = analysis.why(tiny, "c")
    assert len(w[0]["chain"]) == 3  # shortest: app > d > c


def test_rescan_replaces_and_prunes(tiny):
    from relate_blast.parsers import Lock
    lk = Lock("app", "npm", "x/package-lock.json")
    lk.packages["npm:c@1.3.0"] = ("c", "1.3.0")
    lk.direct = {"npm:c@1.3.0": False}
    ingest.ingest(tiny, [lk])
    assert analysis.exposure(tiny) == []  # 1.3.0 is fixed
    ids = {r["id"] for r in tiny.run("MATCH (p:Package) RETURN p.id AS id")}
    assert ids == {"npm:c@1.3.0", "npm:e@1.0.0"}  # old a/b/c/d pruned


def test_osv_normalize_and_dedupe():
    vuln = {"id": "GHSA-x", "aliases": ["CVE-1"], "summary": "s", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "npm", "name": "p"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}, {"introduced": "2.0.0"}, {"fixed": "2.0.3"}]}]}]}
    twin = {**vuln, "id": "CVE-1", "aliases": ["GHSA-x"]}
    recs = advisories.dedupe(advisories.normalize(twin) + advisories.normalize(vuln))
    assert len(recs) == 1 and recs[0]["id"] == "GHSA-x" and "CVE-1" in recs[0]["aliases"]
    assert recs[0]["ranges"] == [{"introduced": "0", "fixed": "1.0.1"}, {"introduced": "2.0.0", "fixed": "2.0.3"}]


def test_snapshot_matches_real_known_cases(demo_store):
    rows = {(r["package"], r["advisory"]) for r in analysis.exposure(demo_store)}
    pk = {p for p, _ in rows}
    # lodash 4.17.15 is the textbook vulnerable version: reached directly and through mocha
    assert "npm:lodash@4.17.15" in pk and "PyPI:requests@2.25.1" in pk
    assert any("lodash" in " ".join(r["chain"]) and r["depth"] == 2 for r in analysis.exposure(demo_store, "webshop"))


def test_committed_store_matches_rebuild(demo_store):
    from relate_blast import gate
    store = Store("data/blast.rl")
    assert store.counts() == demo_store.counts()
    chains = lambda st: sorted((r["project"], r["advisory"], r["package"], tuple(r["chain"])) for r in analysis.exposure(st))
    assert chains(store) == chains(demo_store)  # the same chains, not only the same counts
    assert analysis.shared_exposure(store) == analysis.shared_exposure(demo_store)
    v = gate.lockfile_verdict(store, "webshop", "examples/candidates/webshop-next/package-lock.json")
    assert (v["verdict"], v["introduced"], v["resolved"]) == ("fail", 36, 23)


def test_query_tool_is_read_only(tmp_path):
    s = Store(str(tmp_path / "t.rl"))
    ingest.scan_paths(s, ["examples/cli-tool"])
    from relate_blast.mcp_server import make_server
    import asyncio
    srv = make_server(str(tmp_path / "t.rl"))
    out = asyncio.run(srv.call_tool("run_cypher", {"query": "MATCH (n:Package) DETACH DELETE n"}))
    assert "error" in json.dumps(out, default=str).lower()
    assert s.counts()["Package"] == 15


def test_four_processes_share_one_store(tmp_path):
    """Several agents/CLIs append to the same .rl file: open-per-call + lock retry."""
    import subprocess, sys
    db = str(tmp_path / "shared.rl")
    Store(db)
    procs = [
        subprocess.Popen([sys.executable, "-m", "relate_blast.cli", "--db", db, "scan", f"examples/{n}", "--name", f"p-{n}"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for n in ("webshop", "admin-portal", "ml-api", "cli-tool")
    ]
    for p in procs:
        out, err = p.communicate(timeout=60)
        assert p.returncode == 0, err.decode()
    names = {r["n"] for r in Store(db).run("MATCH (p:Project) RETURN p.name AS n")}
    assert names == {"p-webshop", "p-admin-portal", "p-ml-api", "p-cli-tool"}


def test_cypher_tool_returns_plain_rows(tmp_path):
    import asyncio
    from relate_blast.mcp_server import make_server
    s = Store(str(tmp_path / "t.rl"))
    ingest.scan_paths(s, ["examples/cli-tool"])
    srv = make_server(str(tmp_path / "t.rl"))
    out = asyncio.run(srv.call_tool("run_cypher", {"query": "MATCH (n:Package {name:'regex'}) RETURN n"}))
    text = json.dumps(out, default=str)
    assert "regex" in text and "Node(" not in text


# ---- regressions from the Codex review
def test_edges_are_scoped_per_project():
    from relate_blast.parsers import Lock
    s = Store(":memory:")
    def lock(proj, child):
        lk = Lock(proj, "npm", f"{proj}/package-lock.json")
        for n, v in [("parent", "1.0.0"), (child[0], child[1])]:
            lk.packages[f"npm:{n}@{v}"] = (n, v)
        lk.edges.add(("npm:parent@1.0.0", f"npm:{child[0]}@{child[1]}"))
        lk.direct = {"npm:parent@1.0.0": False}
        return lk
    ingest.ingest(s, [lock("old", ("child", "1.0.0")), lock("new", ("child", "2.0.0"))])
    advisories.load_records(s, [{"id": "X-1", "aliases": [], "ecosystem": "npm", "package": "child", "severity": "HIGH",
                                 "summary": "", "ranges": [{"introduced": "0", "fixed": "2.0.0"}], "versions": []}])
    assert {r["project"] for r in analysis.exposure(s)} == {"old"}  # 'new' must not inherit old's child
    ingest.ingest(s, [lock("old", ("child", "2.0.0"))])  # rescan replaces its edges
    assert analysis.exposure(s) == []
    assert "npm:child@1.0.0" not in {r["id"] for r in s.run("MATCH (p:Package) RETURN p.id AS id")}


def test_fix_plan_no_target_when_an_advisory_is_unfixed(tiny):
    advisories.load_records(tiny, [
        {"id": "A", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "", "ranges": [{"introduced": "0", "fixed": "2.0.0"}], "versions": []},
        {"id": "B", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "", "ranges": [{"introduced": "0"}], "versions": []},
    ])
    assert analysis.fix_plan(tiny)["uncovered"] == 2 and analysis.blast_radius(tiny, "c")["results"][0]["fix_to"] is None


def test_version_edge_cases():
    assert versions.cmp("1.0.0-rc.10", "1.0.0-rc.2") == 1
    assert versions.cmp("1!1.0", "2.0") == 1
    assert versions.in_ranges("1.5", [{"introduced": "1.0", "limit": "1.4"}]) is None
    assert versions.in_ranges("2.0.1", [{"introduced": "0", "fixed": "1.0.1"}, {"introduced": "2.0.0", "fixed": "2.0.3"}], ["2.0.1"]) == "2.0.3"


def test_scoped_names_and_pypi_normalisation(tiny):
    assert analysis.split_spec("@scope/pkg@1.2.3") == ("@scope/pkg", "1.2.3")
    assert analysis.split_spec("@scope/pkg") == ("@scope/pkg", "")
    assert analysis.split_spec("lodash") == ("lodash", "")


def test_requirements_only_exact_pins(tmp_path):
    (tmp_path / "requirements.txt").write_text("a==1.*\nb==1!2.0\nc==3.0 ; python_version>'3'\n")
    lk = parse_lockfile(str(tmp_path / "requirements.txt"), "r")
    assert set(lk.direct) == {"PyPI:b@1!2.0", "PyPI:c@3.0"}


def test_cypher_tool_disabled_without_file_store():
    import asyncio
    from relate_blast.mcp_server import make_server
    out = asyncio.run(make_server(":memory:").call_tool("run_cypher", {"query": "RETURN 1"}))
    assert "disabled" in json.dumps(out, default=str)


def test_shared_exposure_across_projects(tiny):
    from relate_blast import analysis, ingest
    from relate_blast.parsers import Lock, pid

    assert analysis.shared_exposure(tiny) == []  # only "app" reaches c
    lk = Lock("app2", "npm", "z/package-lock.json")
    lk.packages[pid("npm", "c", "1.1.0")] = ("c", "1.1.0")
    lk.direct = {pid("npm", "c", "1.1.0"): False}
    ingest.ingest(tiny, [lk])
    rows = analysis.shared_exposure(tiny)
    assert rows == [{"package": "npm:c@1.1.0", "projects": ["app", "app2"], "advisory_count": 1}]


def test_focus_data_rings_and_gates(tiny):
    from relate_blast import analysis, viz

    (f,) = viz.focus_data(analysis.exposure(tiny))
    ring = {n["id"]: n["ring"] for n in f["nodes"]}
    assert ring["npm:c@1.1.0"] == 0
    assert ring["npm:b@1.0.0"] == 1 and ring["npm:d@2.0.0"] == 1 and ring["npm:a@1.0.0"] == 2
    assert ring["app"] == 3  # projects sit on the outermost ring
    assert f["fix_to"] == "1.2.0" and f["worst"] == "HIGH" and f["projects"] == ["app"]
    # two chains (via a>b and via d): only the vulnerable package is on both
    assert f["gates"]["app"] == ["npm:c@1.1.0"]
    assert ("npm:b@1.0.0", "npm:c@1.1.0") in [tuple(e) for e in f["edges"]]
    assert f["shortest"] == {"app": ["app", "npm:d@2.0.0", "npm:c@1.1.0"]}  # the side panel's chain and hop count


def test_viewer_is_offline_and_embeds_data(tiny):
    import re

    from relate_blast import viz

    html = viz.build(tiny)
    assert not re.search(r"<script[^>]+src=|<link[^>]+href=|https?://(?!www\.w3\.org|osv\.dev/vulnerability/)", html)  # advisory IDs link out; nothing is loaded
    assert "Blast radius" in html and "GHSA-test-0001" in html and "MATCH path" in html


def test_cypher_catalogue_runs_in_relate(tiny):
    from relate_blast import analysis

    assert len(analysis.QUERIES) == 7
    assert all("MATCH" in q for q in analysis.QUERIES.values())
    assert tiny.run(analysis.SHARED_CYPHER)[0]["package"] == "npm:c@1.1.0"


def test_viewer_escapes_project_name(tiny):
    from relate_blast import viz

    html = viz.build(tiny, project="<img src=x onerror=alert(1)>")
    assert "<img src=x" not in html.split("<script>")[0]


def test_check_dependents_stay_inside_one_project(tiny):
    from relate_blast import analysis, ingest
    from relate_blast.parsers import Lock, pid

    lk = Lock("other2", "npm", "q/package-lock.json")  # has z -> b, but never reaches c
    lk.packages[pid("npm", "z", "1.0.0")] = ("z", "1.0.0")
    lk.packages[pid("npm", "b", "1.0.0")] = ("b", "1.0.0")
    lk.edges.add((pid("npm", "z", "1.0.0"), pid("npm", "b", "1.0.0")))
    lk.direct = {pid("npm", "z", "1.0.0"): False}
    ingest.ingest(tiny, [lk])
    assert analysis.blast_radius(tiny, "c")["results"][0]["transitive_dependents"] == 3  # a, b, d; not z (z->b lives in another project)


def test_fix_target_skips_versions_an_advisory_reopens(tiny):
    """A fixed-in-1.2.0 advisory plus a second one that is fixed in 3.0.0 but also lists 1.2.0..2.0.0 as affected."""
    advisories.load_records(tiny, [
        {"id": "A", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "", "ranges": [{"introduced": "0", "fixed": "1.2.0"}], "versions": []},
        {"id": "B", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "", "ranges": [{"introduced": "1.2.0", "fixed": "3.0.0"}], "versions": []},
    ])
    plan = analysis.fix_plan(tiny)
    step = plan["steps"][0]
    assert step["upgrade_to"] == "3.0.0"  # 1.2.0 is nominally "fixed" for A but B reopens it
    assert step["reopened_by"] == ["B"] or "B" in step["reopened_by"]
    assert analysis.blast_radius(tiny, "c")["results"][0]["fix_to"] == "3.0.0"
    # nothing reopens: the plain fixed version is kept
    advisories.load_records(tiny, [
        {"id": "A", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "", "ranges": [{"introduced": "0", "fixed": "1.2.0"}], "versions": []},
    ])
    assert analysis.fix_plan(tiny)["steps"][0]["upgrade_to"] == "1.2.0"


def test_fix_target_flagged_when_every_version_is_reopened(tiny):
    advisories.load_records(tiny, [
        {"id": "A", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "", "ranges": [{"introduced": "0", "fixed": "1.2.0"}], "versions": []},
        {"id": "B", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "", "ranges": [{"introduced": "1.2.0"}], "versions": []},
    ])
    plan = analysis.fix_plan(tiny)
    assert plan["steps"] == [] and plan["uncovered"] == 1  # nothing is known safe: not counted as covered


def test_no_fix_available_is_reported_separately_from_own(tiny):
    advisories.load_records(tiny, [
        {"id": "A", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "", "ranges": [{"introduced": "0", "fixed": "2.0.0"}], "versions": []},
        {"id": "B", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "", "ranges": [{"introduced": "0"}], "versions": []},
    ])
    plan = analysis.fix_plan(tiny)
    assert plan["steps"] == [] and plan["uncovered"] == 2  # no safe target: neither item is covered
    assert plan["no_fix_items"] == 1


def test_candidate_lockfiles_are_not_scanned_into_the_workspace(demo_store):
    names = {r["n"] for r in demo_store.run("MATCH (p:Project) RETURN p.name AS n")}
    assert "webshop-next" not in names and {"webshop", "admin-portal", "legacy-build"} <= names


def test_two_repo_shared_exposure_in_demo(demo_store):
    rows = analysis.shared_exposure(demo_store)
    pairs = [r for r in rows if {"webshop", "admin-portal"} <= set(r["projects"])]
    assert len(pairs) >= 5
    assert any("lodash@4.17.15" in r["package"] and len(r["projects"]) == 3 for r in rows)


def test_safe_version_walks_past_several_reopened_intervals_and_last_affected():
    idx = {("npm", "c"): [
        {"id": "A", "ranges": [{"introduced": "0", "fixed": "1.0.0"}, {"introduced": "1.1.0", "fixed": "2.0.0"}, {"introduced": "2.1.0", "fixed": "3.0.0"}], "versions": []},
        {"id": "B", "ranges": [{"introduced": "0", "last_affected": "1.0.0"}], "versions": []},
    ]}
    assert analysis.safe_version(idx, "npm:c@0.5.0", "1.0.0") == ("2.0.0", ["B"])  # B is affected through 1.0.0
    idx[("npm", "c")].append({"id": "C", "ranges": [{"introduced": "2.0.0"}], "versions": []})
    assert analysis.safe_version(idx, "npm:c@0.5.0", "1.0.0")[0] is None  # C has no fix and covers 2.0.0 and later: nothing known is safe
    idx[("npm", "c")][-1]["ranges"] = [{"introduced": "1.5.0", "last_affected": "2.5.0"}]
    assert analysis.safe_version(idx, "npm:c@0.5.0", "1.0.0")[0] == "3.0.0"


def test_candidates_dir_is_skipped_only_under_examples(tmp_path):
    from relate_blast.parsers import find_lockfiles
    for d in ("examples/candidates/x", "services/candidates"):
        (tmp_path / d).mkdir(parents=True)
        (tmp_path / d / "requirements.txt").write_text("a==1.0\n")
    found = [f.replace(str(tmp_path), "") for f in find_lockfiles(str(tmp_path))]
    assert found == ["/services/candidates/requirements.txt"]


def test_viewer_name_field_handles_scoped_packages(tiny):
    rows = [{"project": "p", "advisory": "A", "severity": "HIGH", "summary": "", "fixed": "2.0.0", "package": "npm:@s/n@1.0.0", "chain": ["npm:@s/n@1.0.0"], "direct": "x", "depth": 0, "dev": False}]
    assert viz.focus_data(rows)[0]["name"] == "@s/n"


def test_unfixable_leaf_does_not_hide_parent_upgrade():
    from relate_blast.parsers import Lock, pid

    s = Store(":memory:")
    lk = Lock("app", "npm", "x/package-lock.json")
    for n, v in [("p", "1.0.0"), ("c", "1.0.0")]:
        lk.packages[pid("npm", n, v)] = (n, v)
    P = lambda n: next(i for i in lk.packages if f":{n}@" in i)
    lk.edges |= {(P("p"), P("c"))}
    lk.direct = {P("p"): False}
    ingest.ingest(s, [lk])
    advisories.load_records(s, [{"id": "NOFIX", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "CRITICAL", "summary": "", "ranges": [{"introduced": "0"}], "versions": []}])
    steps = analysis.fix_plan(s)["steps"]
    assert steps[0]["package"].startswith("npm:p@")  # the parent option is offered, not hidden behind the unfixable leaf


def test_snapshot_shares_one_connection(tmp_path):
    s = Store(str(tmp_path / "s.rl"))
    with s.snapshot():
        assert s._shared is not None
        with s.session() as db:
            assert db is s._shared
    assert s._shared is None


def test_prune_keeps_other_projects_children():
    from relate_blast.parsers import Lock, pid

    def lock(project, child):
        lk = Lock(project, "npm", f"{project}/package-lock.json")
        for n, v in [("shared", "1.0.0"), (child, "1.0.0")]:
            lk.packages[pid("npm", n, v)] = (n, v)
        P = lambda n: next(i for i in lk.packages if f":{n}@" in i)
        lk.edges = {(P("shared"), P(child))}
        lk.direct = {P("shared"): False}
        return lk

    s = Store(":memory:")
    ingest.ingest(s, [lock("p1", "k1"), lock("p2", "k2")])
    ids = {r["id"] for r in s.run("MATCH (p:Package) RETURN p.id AS id")}
    assert {"npm:k1@1.0.0", "npm:k2@1.0.0"} <= ids


def test_bad_advisory_record_leaves_feed_unchanged(tiny):
    before = len(advisories.export_records(tiny))
    with pytest.raises(ValueError):
        advisories.load_records(tiny, [{"id": "X", "aliases": [], "ecosystem": "npm", "package": None, "severity": "HIGH", "summary": "", "ranges": [], "versions": []}])
    assert len(advisories.export_records(tiny)) == before


def test_dedupe_unions_ranges():
    a = {"id": "GHSA-1", "aliases": ["CVE-1"], "ecosystem": "npm", "package": "x", "severity": "HIGH", "summary": "", "ranges": [{"introduced": "0", "fixed": "1.0.0"}], "versions": []}
    b = {**a, "id": "CVE-1", "aliases": [], "ranges": [{"introduced": "2.0.0", "fixed": "2.1.0"}]}
    (m,) = advisories.dedupe([a, b])
    assert len(m["ranges"]) == 2


def test_cli_escapes_terminal_control_codes():
    from relate_blast.cli import clean

    assert "\x1b" not in clean("evil\x1b[2Jtext\x07") and clean("ok text") == "ok text"


def test_rustsec_informational_is_skipped():
    v = {"id": "RUSTSEC-1", "database_specific": {"informational": "unmaintained"}, "affected": [{"package": {"ecosystem": "crates.io", "name": "x"}, "ranges": []}]}
    assert advisories.normalize(v) == []


def test_same_dir_name_projects_stay_separate(tmp_path):
    import shutil

    for d in ("a/api", "b/api"):
        (tmp_path / d).mkdir(parents=True)
    shutil.copy("examples/cli-tool/Cargo.lock", tmp_path / "a/api/Cargo.lock")
    shutil.copy("examples/cli-tool/Cargo.lock", tmp_path / "b/api/Cargo.lock")
    s = Store(":memory:")
    ingest.scan_paths(s, [str(tmp_path / "a/api")])
    ingest.scan_paths(s, [str(tmp_path / "b/api")])
    names = {r["n"] for r in s.run("MATCH (p:Project) RETURN p.name AS n")}
    assert len(names) == 2 and all(n.startswith("api-") or n == "api" for n in names)
    ingest.scan_paths(s, [str(tmp_path / "b/api")])  # rescanning replaces, does not add a third
    assert len({r["n"] for r in s.run("MATCH (p:Project) RETURN p.name AS n")}) == 2


def test_npm_duplicate_copies_do_not_blame_wrong_parent(tmp_path):
    lock = {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1", "b": "1"}},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"shared": "1"}},
        "node_modules/a/node_modules/shared": {"version": "1.0.0", "dependencies": {"leaf": "1"}},
        "node_modules/a/node_modules/leaf": {"version": "1.0.0"},
        "node_modules/b": {"version": "1.0.0", "dependencies": {"shared": "1"}},
        "node_modules/b/node_modules/shared": {"version": "1.0.0", "dependencies": {"leaf": "1"}},
        "node_modules/b/node_modules/leaf": {"version": "2.0.0"},
    }}
    d = tmp_path / "proj"
    d.mkdir()
    (d / "package-lock.json").write_text(json.dumps(lock))
    s = Store(":memory:")
    ingest.scan_paths(s, [str(d)])
    advisories.load_records(s, [{"id": "L", "aliases": [], "ecosystem": "npm", "package": "leaf", "severity": "HIGH", "summary": "", "ranges": [{"introduced": "0", "fixed": "2.0.0"}], "versions": []}])
    rows = analysis.exposure(s)
    assert rows and all("npm:a@1.0.0" in r["chain"] for r in rows)  # only a's copy reaches leaf 1.0.0, b resolves the clean 2.0.0


def test_npm_peer_dependencies_are_edges(tmp_path):
    lock = {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1"}},
        "node_modules/a": {"version": "1.0.0", "peerDependencies": {"p": "1"}},
        "node_modules/p": {"version": "1.0.0"},
    }}
    d = tmp_path / "proj"
    d.mkdir()
    (d / "package-lock.json").write_text(json.dumps(lock))
    s = Store(":memory:")
    ingest.scan_paths(s, [str(d)])
    assert {w["package"] for w in analysis.why(s, "p")} == {"npm:p@1.0.0"}


def test_rescan_with_colliding_dir_does_not_duplicate(tmp_path):
    import shutil

    for d in ("a/api", "b/api"):
        (tmp_path / d).mkdir(parents=True)
        shutil.copy("examples/cli-tool/Cargo.lock", tmp_path / d / "Cargo.lock")
    s = Store(":memory:")
    ingest.scan_paths(s, [str(tmp_path / "a/api")])
    ingest.scan_paths(s, [str(tmp_path / "a"), str(tmp_path / "b")])
    names = {r["n"] for r in s.run("MATCH (p:Project) RETURN p.name AS n")}
    assert len(names) == 2


def test_why_accepts_disambiguated_copy_label(tmp_path):
    lock = {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1", "b": "1"}},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"s": "1"}},
        "node_modules/a/node_modules/s": {"version": "1.0.0", "dependencies": {"l": "1"}},
        "node_modules/a/node_modules/l": {"version": "1.0.0"},
        "node_modules/b": {"version": "1.0.0", "dependencies": {"s": "1"}},
        "node_modules/b/node_modules/s": {"version": "1.0.0", "dependencies": {"l": "1"}},
        "node_modules/b/node_modules/l": {"version": "2.0.0"},
    }}
    d = tmp_path / "proj"
    d.mkdir()
    (d / "package-lock.json").write_text(json.dumps(lock))
    s = Store(":memory:")
    ingest.scan_paths(s, [str(d)])
    ids = sorted({w["package"] for w in analysis.why(s, "s")})
    assert len(ids) == 2
    assert [w["package"] for w in analysis.why(s, ids[1].split(":", 1)[1])] == [ids[1]]


def test_severity_filter_keeps_upgrade_targets(demo_store):
    """--min-severity only narrows what a step covers; targets still come from every loaded advisory."""
    full = {s["package"]: s["upgrade_to"] for s in analysis.fix_plan(demo_store)["steps"]}
    high = analysis.fix_plan(demo_store, min_severity="HIGH")["steps"]
    assert high and all(s["upgrade_to"] == full[s["package"]] for s in high if s["package"] in full)
    wds = analysis.fix_plan(demo_store, min_severity="HIGH")
    targets = {s["package"]: s["upgrade_to"] for s in wds["steps"]}
    assert targets["npm:webpack-dev-server@3.11.0"] == "5.2.6"
    assert analysis.fix_plan(demo_store, min_severity="HIGH")["exposed_items"] < analysis.fix_plan(demo_store)["exposed_items"]


def test_bundled_projects_have_portable_identity(tmp_path):
    """No absolute path in the committed store, and a rescan from any clone replaces, not duplicates."""
    paths = [x for r in Store("data/blast.rl").run("MATCH (p:Project) RETURN p.lockfiles AS l, p.dirs AS d") for x in r["l"] + r["d"]]
    assert paths and not any(os.path.isabs(x) for x in paths)
    db = str(tmp_path / "copy.rl")
    shutil.copy("data/blast.rl", db)
    s = Store(db)
    ingest.scan_paths(s, ["examples/webshop"])
    names = sorted(r["n"] for r in s.run("MATCH (p:Project) RETURN p.name AS n"))
    assert names == ["admin-portal", "cli-tool", "legacy-build", "ml-api", "webshop"]


def test_mcp_list_projects_has_no_absolute_paths(tmp_path):
    import asyncio
    from relate_blast.mcp_server import make_server
    shutil.copytree("examples/cli-tool", tmp_path / "outside")  # a scan outside the checkout is stored absolute
    db = str(tmp_path / "t.rl")
    ingest.scan_paths(Store(db), [str(tmp_path / "outside"), "examples/ml-api"])
    out = json.dumps(asyncio.run(make_server(db).call_tool("list_projects", {})), default=str)
    assert str(tmp_path) not in out and "Cargo.lock" in out and "examples/ml-api/uv.lock" in out


def _npm_lock(d, deps: dict[str, str], nested: dict[str, tuple[str, str]] | None = None) -> str:
    """Minimal npm v3 lockfile in directory ``d``: root ``deps``, plus ``nested`` {parent: (child, version)} copies."""
    nested = nested or {}
    pk = {"": {"dependencies": deps}}
    for n, v in deps.items():
        pk[f"node_modules/{n}"] = {"version": v}
        if n in nested:
            c, cv = nested[n]
            pk[f"node_modules/{n}"]["dependencies"] = {c: cv}
            pk[f"node_modules/{n}/node_modules/{c}"] = {"version": cv}
    d.mkdir()
    (d / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": pk}))
    return str(d / "package-lock.json")


def test_diff_counts_an_extra_affected_version_of_a_known_advisory(tmp_path, capsys):
    """Keeping lodash 4.17.15 and adding 4.17.21 (same advisory) must trip --fail-on-new."""
    from relate_blast import cli
    db = str(tmp_path / "feed.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-test-lodash", "aliases": [], "ecosystem": "npm", "package": "lodash",
                                         "severity": "HIGH", "summary": "bad", "ranges": [{"introduced": "0", "fixed": "4.18.0"}], "versions": []}],
                             ["npm:lodash@4.17.15", "npm:lodash@4.17.21"])
    old = _npm_lock(tmp_path / "old", {"lodash": "4.17.15"})
    new = _npm_lock(tmp_path / "new", {"lodash": "4.17.15", "wrapper": "1.0.0"}, {"wrapper": ("lodash", "4.17.21")})
    ingest.scan_paths(Store(db), [str(tmp_path / "old")])
    cli.main(["--db", db, "diff", old, old, "--fail-on-new"])  # identical lockfiles pass
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new"])
    out = capsys.readouterr().out
    assert e.value.code == 1 and "introduced: 1 " in out


def test_diff_rows_uses_one_unit():
    row = lambda v, adv="A": {"advisory": adv, "package": f"npm:lodash@{v}"}
    ids = lambda rs: sorted(r["package"] for r in rs)
    new, gone, same = analysis.diff_rows([row("1")], [row("1"), row("2")])
    assert ids(new) == ["npm:lodash@2"] and gone == [] and same == 1
    new, gone, same = analysis.diff_rows([row("1")], [row("2")])  # a swap is one resolved and one introduced
    assert ids(new) == ["npm:lodash@2"] and ids(gone) == ["npm:lodash@1"] and same == 0
    new, gone, same = analysis.diff_rows([row("1"), row("2")], [row("3"), row("4"), row("5")])
    assert (len(new), len(gone), same) == (3, 2, 0)
    new, gone, same = analysis.diff_rows([row("1"), row("2")], [row("1"), row("2")])
    assert (new, gone, same) == ([], [], 2)
    new, gone, same = analysis.diff_rows([row("1")], [row("1#1"), row("1")])  # npm copies of one version collapse
    assert (new, gone, same) == ([], [], 1)


def test_diff_gate_fails_on_a_disjoint_swap(tmp_path):
    from relate_blast import cli
    db = str(tmp_path / "feed.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-test-lodash", "aliases": [], "ecosystem": "npm", "package": "lodash",
                                         "severity": "HIGH", "summary": "bad", "ranges": [{"introduced": "0", "fixed": "4.18.0"}], "versions": []}],
                             ["npm:lodash@4.17.15", "npm:lodash@4.17.21"])
    old = _npm_lock(tmp_path / "old", {"lodash": "4.17.15"})
    new = _npm_lock(tmp_path / "new", {"lodash": "4.17.20"})
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new"])
    assert e.value.code == 1



def test_rescan_of_legacy_absolute_identity_does_not_duplicate(tmp_path):
    """Stores built before identities were relative hold absolute in-checkout paths for the bundled projects."""
    s = Store(str(tmp_path / "old.rl"))
    ingest.scan_paths(s, ["examples/webshop"])
    abs_dir = os.path.realpath("examples/webshop")
    s.run("MATCH (p:Project {name: 'webshop'}) SET p.dirs = [$d], p.lockfiles = [$f]",
          {"d": abs_dir, "f": abs_dir + "/package-lock.json"}, write=True)
    ingest.scan_paths(s, ["examples/webshop"])
    assert [r["n"] for r in s.run("MATCH (p:Project) RETURN p.name AS n")] == ["webshop"]


def test_cross_drive_path_falls_back_to_absolute(monkeypatch):
    def other_drive(*a):
        raise ValueError("path is on mount 'C:', start on mount 'D:'")
    monkeypatch.setattr(ingest.os.path, "relpath", other_drive)
    assert ingest._key("examples/webshop") == os.path.realpath("examples/webshop")


def test_batch_then_single_rescan_reuses_the_disambiguated_project(tmp_path):
    for d in ("x", "y"):
        shutil.copytree("examples/cli-tool", tmp_path / d / "same")
    s = Store(":memory:")
    ingest.scan_paths(s, [str(tmp_path / "x" / "same"), str(tmp_path / "y" / "same")])
    before = sorted(r["n"] for r in s.run("MATCH (p:Project) RETURN p.name AS n"))
    ingest.scan_paths(s, [str(tmp_path / "x" / "same")])
    assert sorted(r["n"] for r in s.run("MATCH (p:Project) RETURN p.name AS n")) == before and len(before) == 2


def test_windows_style_keys_match_the_bundled_store(tmp_path, monkeypatch):
    assert ingest._norm("examples\\webshop") == "examples/webshop"
    monkeypatch.setattr(ingest.os.path, "relpath", lambda p, r: "examples\\webshop")  # what Windows computes
    assert ingest._key("examples/webshop") == "examples/webshop"
    monkeypatch.undo()
    db = str(tmp_path / "w.rl")
    shutil.copy("data/blast.rl", db)
    s = Store(db)
    s.run("MATCH (p:Project {name: 'webshop'}) SET p.dirs = ['examples\\webshop']", write=True)
    ingest.scan_paths(s, ["examples/webshop"])
    assert len(s.run("MATCH (p:Project) RETURN p")) == 5


def test_read_only_mcp_server_has_no_scan_tool():
    import asyncio
    from relate_blast.mcp_server import make_server
    names = lambda srv: {t.name for t in asyncio.run(srv.list_tools())}
    assert "scan_lockfile" in names(make_server("data/blast.rl"))
    ro = names(make_server("data/blast.rl", read_only=True))
    assert "scan_lockfile" not in ro and len(ro) == 9 and {"incident_drill", "check_lockfile_change"} <= ro


def test_hash_pinned_requirements_are_parsed_and_gate_the_diff(tmp_path):
    from relate_blast import cli
    for d, body in (("old", "fixture==2.0.0\n"),
                    ("new", "fixture==1.0.0 \\\n    --hash=sha256:aaa \\\n    --hash=sha256:bbb\nother==3.1 --hash=sha256:ccc\n")):
        (tmp_path / d).mkdir()
        (tmp_path / d / "requirements.txt").write_text(body)
    lk = parse_lockfile(str(tmp_path / "new" / "requirements.txt"), "n")
    assert sorted(lk.packages) == ["PyPI:fixture@1.0.0", "PyPI:other@3.1"]
    db = str(tmp_path / "feed.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-test-fixture", "aliases": [], "ecosystem": "PyPI", "package": "fixture", "severity": "HIGH",
                                         "summary": "bad", "ranges": [{"introduced": "0", "fixed": "1.5"}], "versions": []}])
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", str(tmp_path / "old" / "requirements.txt"), str(tmp_path / "new" / "requirements.txt"), "--fail-on-new"])
    assert e.value.code == 1


def test_rescan_of_one_dir_leaves_a_multi_dir_named_project_alone():
    s = Store(":memory:")
    ingest.scan_paths(s, ["examples/webshop", "examples/ml-api"], "platform")
    full = s.counts()
    r = ingest.scan_paths(s, ["examples/webshop"])
    assert r["projects"] == [] and "platform" in r["skipped"][0]
    assert s.counts() == full


def test_shared_collapses_npm_copy_suffix():
    from relate_blast.parsers import Lock, pid
    s = Store(":memory:")
    locks = []
    for name, suffix in (("a", ""), ("b", "#1")):
        lk = Lock(name, "npm", f"{name}/package-lock.json")
        i = pid("npm", "c", "1.1.0") + suffix
        lk.packages[i] = ("c", "1.1.0")
        lk.direct = {i: False}
        locks.append(lk)
    ingest.ingest(s, locks)
    advisories.load_records(s, [{"id": "GHSA-test-0002", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH",
                                 "summary": "x", "ranges": [{"introduced": "0", "fixed": "1.2.0"}], "versions": []}])
    assert analysis.shared_exposure(s) == [{"package": "npm:c@1.1.0", "projects": ["a", "b"], "advisory_count": 1}]


def test_failed_feed_load_keeps_the_old_feed(tiny):
    n = len(analysis.exposure(tiny))
    assert n > 0
    bad = {"id": "GHSA-bad", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "x",
           "ranges": [{"introduced": 0, "fixed": "1.2.0"}], "versions": []}
    with pytest.raises(Exception):
        advisories.load_records(tiny, [bad])
    assert len(analysis.exposure(tiny)) == n


def test_requirements_hash_with_space_and_comment_ending_in_backslash(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "fixture==1.0 \\\n    --hash sha256:aaa \\\n    --hash sha256:bbb\n"
        "# a full-line comment ending in a backslash \\\n"
        "next==2.0\n")
    lk = parse_lockfile(str(tmp_path / "requirements.txt"), "r")
    assert sorted(lk.packages) == ["PyPI:fixture@1.0", "PyPI:next@2.0"]


def test_rescan_never_erases_a_multi_dir_project_named_like_one_dir():
    s = Store(":memory:")
    ingest.scan_paths(s, ["examples/webshop", "examples/ml-api"], "webshop")
    pkgs = s.counts()["Package"]
    ingest.scan_paths(s, ["examples/webshop"])
    assert s.counts()["Package"] >= pkgs
    assert s.run("MATCH (p:Project {name: 'webshop'})-[:DIRECT]->(k:Package {ecosystem: 'PyPI'}) RETURN count(k) AS c")[0]["c"] > 0


def test_feed_load_with_a_non_text_summary_keeps_the_old_feed(tiny):
    n = len(analysis.exposure(tiny))
    bad = {"id": "GHSA-bad", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": {"x": 1},
           "ranges": [{"introduced": "0", "fixed": "1.2.0"}], "versions": []}
    with pytest.raises(ValueError):
        advisories.load_records(tiny, [bad])
    assert n > 0 and len(analysis.exposure(tiny)) == n


def test_duplicate_advisory_rows_are_merged_and_stay_consistent(tiny):
    rec = lambda lo, hi: {"id": "GHSA-dup", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "x",
                          "ranges": [{"introduced": lo, "fixed": hi}], "versions": []}
    advisories.load_records(tiny, [rec("1.0.0", "1.2.0"), rec("2.0.0", "3.0.0")])  # c@1.1.0 is in the first range only
    first = analysis.exposure(tiny)
    assert first and {r["advisory"] for r in first} == {"GHSA-dup"}
    advisories.link(tiny)  # relinking from the stored ranges gives the same answer
    assert analysis.exposure(tiny) == first
    assert len(tiny.run("MATCH (a:Advisory {id: 'GHSA-dup'}) RETURN a")) == 1


def test_shared_cypher_groups_by_package_version():
    from relate_blast.parsers import Lock, pid
    s = Store(":memory:")
    locks = []
    for name, suffix in (("a", ""), ("b", "#1")):
        lk = Lock(name, "npm", f"{name}/package-lock.json")
        i = pid("npm", "c", "1.1.0") + suffix
        lk.packages[i] = ("c", "1.1.0")
        lk.direct = {i: False}
        locks.append(lk)
    ingest.ingest(s, locks)
    advisories.load_records(s, [{"id": "GHSA-test-0003", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH",
                                 "summary": "x", "ranges": [{"introduced": "0", "fixed": "1.2.0"}], "versions": []}])
    rows = s.run(analysis.SHARED_CYPHER)  # the query as printed, not the Python wrapper
    assert len(rows) == 1 and sorted(rows[0]["projects"]) == ["a", "b"]


def test_rescan_keeps_exposure_and_shared_counts_for_a_multi_dir_project():
    s = Store(":memory:")
    advisories.load_file(s, "data/osv-snapshot.json")
    ingest.scan_paths(s, ["examples/webshop", "examples/ml-api"], "webshop")
    advisories.load_file(s, "data/osv-snapshot.json")
    before = (len(analysis.summarize(analysis.exposure(s))), len(analysis.shared_exposure(s)))
    ingest.scan_paths(s, ["examples/webshop"])
    assert (len(analysis.summarize(analysis.exposure(s))), len(analysis.shared_exposure(s))) == before == (102, 0)
    assert [r["n"] for r in s.run("MATCH (p:Project) RETURN p.name AS n")] == ["webshop"]


def test_requirements_follow_includes_but_not_constraints(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "requirements.txt").write_text("-r sub/base.txt\n--requirement=more.txt\n-c constraints.txt\npkg [extra]==1.0\nunpinned>=2\n")
    (tmp_path / "sub" / "base.txt").write_text("base==1.1\n-r ../requirements.txt\n")  # cycle back to the top file
    (tmp_path / "more.txt").write_text("more==3.0\n")
    (tmp_path / "constraints.txt").write_text("limited==9.9\n")
    lk = parse_lockfile(str(tmp_path / "requirements.txt"), "r")
    assert sorted(lk.packages) == ["PyPI:base@1.1", "PyPI:more@3.0", "PyPI:pkg@1.0"]
    assert lk.skipped == ["unpinned>=2"]


def test_diff_gate_refuses_a_candidate_with_unchecked_requirement_lines(tmp_path, capsys):
    from relate_blast import cli
    db = str(tmp_path / "feed.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-test-fixture", "aliases": [], "ecosystem": "PyPI", "package": "fixture", "severity": "HIGH",
                                         "summary": "bad", "ranges": [{"introduced": "0", "fixed": "1.5"}], "versions": []}])
    for d, body in (("old", "fixture==2.0\n"), ("new", "fixture==2.0\nfixture-url @ https://example.com/x.whl\n")):
        (tmp_path / d).mkdir()
        (tmp_path / d / "requirements.txt").write_text(body)
    args = ["--db", db, "diff", str(tmp_path / "old" / "requirements.txt"), str(tmp_path / "new" / "requirements.txt"), "--fail-on-new"]
    with pytest.raises(SystemExit) as e:
        cli.main(args)
    assert e.value.code == 2 and "not checked" in capsys.readouterr().err


def test_failed_feed_swap_rolls_back(tmp_path, monkeypatch):
    db = str(tmp_path / "t.rl")
    shutil.copy("data/blast.rl", db)
    s = Store(db)
    counts = lambda: (s.counts()["Advisory"], s.counts()["AFFECTS"])
    assert counts() == (226, 177)
    records = advisories.export_records(s)
    real = advisories._write_edges

    def boom(*a):
        raise RuntimeError("injected failure after the delete and the inserts")
    monkeypatch.setattr(advisories, "_write_edges", boom)
    with pytest.raises(RuntimeError):
        advisories.load_records(s, records)
    assert counts() == (226, 177)
    monkeypatch.setattr(advisories, "_write_edges", real)
    assert advisories.load_records(s, records) == 177 and counts() == (226, 177)


def test_run_cypher_total_is_the_real_row_count(tmp_path):
    import asyncio
    from relate_blast.mcp_server import make_server
    shutil.copy("data/blast.rl", tmp_path / "t.rl")
    out = asyncio.run(make_server(str(tmp_path / "t.rl")).call_tool("run_cypher", {"query": "MATCH (p:Package) RETURN p.id AS id"}))
    body = json.dumps(out, default=str)
    assert '\\"total\\": 765' in body or '"total": 765' in body


def _pillow_feed(tmp_path):
    db = str(tmp_path / "feed.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-test-pillow", "aliases": [], "ecosystem": "PyPI", "package": "pillow", "severity": "HIGH",
                                         "summary": "bad", "ranges": [{"introduced": "0", "fixed": "10"}], "versions": []}])
    return db


def test_requirement_markers_decide_which_pins_are_active(tmp_path):
    (tmp_path / "requirements.txt").write_text('a==1.0 ; python_version >= "3.10"\nb==2.0 ; python_version < "3.10"\nc==3.0\nd==4.0 ; not a marker (\n')
    path = str(tmp_path / "requirements.txt")
    assert sorted(parse_lockfile(path, "r", "3.12").packages) == ["PyPI:a@1.0", "PyPI:c@3.0"]
    assert sorted(parse_lockfile(path, "r", "3.9").packages) == ["PyPI:b@2.0", "PyPI:c@3.0"]
    assert parse_lockfile(path, "r", "3.12").skipped == ["d==4.0 ; not a marker ("]
    with pytest.raises(ValueError):
        parse_lockfile(path, "r", "three")


def test_diff_counts_a_pin_whose_marker_turns_on(tmp_path):
    from relate_blast import cli
    db = _pillow_feed(tmp_path)
    for d, marker in (("old", "<"), ("new", ">=")):
        (tmp_path / d).mkdir()
        (tmp_path / d / "requirements.txt").write_text(f'pillow==9.5.0 ; python_version {marker} "3.10"\n')
    old, new = str(tmp_path / "old" / "requirements.txt"), str(tmp_path / "new" / "requirements.txt")
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", old, new, "--python", "3.12", "--fail-on-new"])
    assert e.value.code == 1
    cli.main(["--db", db, "diff", old, new, "--python", "3.9", "--fail-on-new"])  # on 3.9 the pin goes away: resolved, not introduced


def test_explicit_name_cannot_shrink_a_project_or_claim_a_owned_lockfile():
    s = Store(":memory:")
    ingest.scan_paths(s, ["examples/webshop", "examples/ml-api"], "platform")
    full = s.counts()
    with pytest.raises(ValueError, match="platform spans .* pass all of them or use another name"):
        ingest.scan_paths(s, ["examples/webshop"], "platform")
    with pytest.raises(ValueError, match="already belongs to project platform"):
        ingest.scan_paths(s, ["examples/webshop"], "other")
    assert s.counts() == full
    ingest.scan_paths(s, ["examples/webshop", "examples/ml-api"], "platform")  # all of them is fine
    assert s.counts() == full


def test_skipped_scan_writes_nothing_and_a_failed_scan_rolls_back(monkeypatch):
    s = Store(":memory:")
    advisories.load_file(s, "data/osv-snapshot.json")
    ingest.scan_paths(s, ["examples/webshop", "examples/ml-api"], "platform")
    advisories.load_file(s, "data/osv-snapshot.json")
    full = s.counts()
    real = advisories.link_db
    monkeypatch.setattr(advisories, "link_db", lambda db: (_ for _ in ()).throw(AssertionError("relinked")))
    assert ingest.scan_paths(s, ["examples/webshop"])["skipped"]  # every directory skipped: nothing to relink
    assert s.counts() == full
    monkeypatch.setattr(advisories, "link_db", lambda db: (real(db), (_ for _ in ()).throw(RuntimeError("injected")))[1])
    with pytest.raises(RuntimeError):
        ingest.scan_paths(s, ["examples/webshop", "examples/ml-api"], "platform")
    assert s.counts() == full


def test_fix_plan_counts_distinct_chains(demo_store):
    plan = analysis.fix_plan(demo_store)
    assert plan["paths"] == 351 and plan["chains"] == 126


def test_drill_lists_every_project_that_reaches_a_package(demo_store):
    from relate_blast import reach
    d = reach.drill(demo_store, "npm:braces")  # nobody depends on it directly; the three JavaScript projects reach it two levels down
    assert (d["total_projects"], d["of"]) == (3, 5)
    assert [(p["project"], p["hops"]) for p in d["projects"]] == [("admin-portal", 2), ("legacy-build", 2), ("webshop", 2)]
    assert d["projects"][1]["chain"] == ["npm:webpack-dev-server@3.11.0", "npm:chokidar@2.1.8", "npm:braces@2.3.2"]
    assert [p["project"] for p in reach.drill(demo_store, "npm:braces@2.3.2")["projects"]] == ["legacy-build"]
    assert reach.drill(demo_store, "PyPI:braces")["found"] is False
    assert reach.drill(demo_store, "npm:nothere")["total_projects"] == 0
    assert [p["project"] for p in reach.drill(demo_store, "PyPI:requests")["projects"]] == ["ml-api"]


def test_spof_ranks_shared_and_near_packages_first(demo_store):
    from relate_blast import reach
    rows = reach.spof(demo_store, 3)
    assert [r["package"] for r in rows] == ["npm:lodash", "npm:express", "npm:jsonwebtoken"]
    assert rows[0]["count"] == 3 and rows[0]["nearest"] == 0 and rows[0]["score"] == 3.0
    assert all(rows[i]["score"] >= rows[i + 1]["score"] for i in range(len(rows) - 1))


def test_lockfile_gate_and_bump_verdicts(tmp_path):
    import shutil

    from relate_blast import gate
    s = Store("data/blast.rl")
    bad = gate.lockfile_verdict(s, "webshop", "examples/candidates/webshop-next/package-lock.json")
    assert bad["verdict"] == "fail" and bad["introduced"] == 36 and "Fail:" in bad["reason"] and "axios" in bad["reason"]
    copy = tmp_path / "package-lock.json"
    shutil.copy("examples/webshop/package-lock.json", copy)
    same = gate.lockfile_verdict(s, "webshop", str(copy))
    assert same["verdict"] == "pass" and same["introduced"] == 0
    # the file the graph was scanned from has no separate baseline: an in-place edit must not "pass"
    assert gate.lockfile_verdict(s, "webshop", "examples/webshop/package-lock.json")["verdict"] == "inconclusive"
    assert gate.lockfile_verdict(s, "nope", "examples/webshop/package-lock.json")["verdict"] == "inconclusive"
    assert gate.bump_verdict(s, "webshop", "npm:lodash@4.17.21")["verdict"] == "fail"
    assert gate.bump_verdict(s, "webshop", "npm:lodash@4.18.0")["verdict"] == "inconclusive"  # the feed was never queried for it
    assert gate.bump_verdict(s, "webshop", "nothere@1.0")["verdict"] == "inconclusive"
    assert str(os.path.realpath("examples")) not in json.dumps(bad)  # no absolute paths in the answer


def test_read_only_mcp_serves_the_drill_and_the_gate():
    import asyncio
    from relate_blast.mcp_server import make_server
    srv = make_server("data/blast.rl", read_only=True)
    drill = asyncio.run(srv.call_tool("incident_drill", {"package": "npm:braces"}))
    assert "admin-portal" in json.dumps(drill, default=str)
    gate_out = asyncio.run(srv.call_tool("check_lockfile_change", {"project": "webshop", "bump": "npm:lodash@4.17.21"}))
    assert "Fail" in json.dumps(gate_out, default=str)


def test_file_only_rescan_keeps_the_other_lockfiles_of_a_project(tmp_path):
    mix = tmp_path / "mix"
    mix.mkdir()
    shutil.copy("examples/webshop/package-lock.json", mix / "package-lock.json")
    shutil.copy("examples/ml-api/uv.lock", mix / "uv.lock")
    s = Store(":memory:")
    ingest.scan_paths(s, [str(mix)])
    advisories.load_file(s, "data/osv-snapshot.json")
    full = (s.counts()["Package"], len(analysis.exposure(s)))
    ingest.scan_paths(s, [str(mix / "package-lock.json")])  # the normal MCP path: one file
    assert (s.counts()["Package"], len(analysis.exposure(s))) == full
    assert len(s.run("MATCH (p:Project) RETURN p")) == 1
    (mix / "uv.lock").unlink()
    with pytest.raises(ValueError, match="no longer on disk"):
        ingest.scan_paths(s, [str(mix / "package-lock.json")])
    assert (s.counts()["Package"], len(analysis.exposure(s))) == full


def test_markers_that_depend_on_an_unknown_target_could_apply(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        'full==1.0 ; python_full_version >= "3.12.1"\nlin==2.0 ; sys_platform == "linux"\nboth==3.0 ; sys_platform == "win32" and python_version < "3.10"\n')
    path = str(tmp_path / "requirements.txt")
    names = lambda *a: sorted(i.split(":")[1].split("@")[0] for i in parse_lockfile(path, "r", *a).packages)
    assert names() == ["both", "full", "lin"]                 # nothing given: each could apply somewhere
    assert names("3.12") == ["full", "lin"]                   # no patch number: 3.12.1 and later are possible
    assert names("3.12.0") == ["lin"]                         # a full version is exact
    assert names("3.12.4", "darwin") == ["full"]
    assert names("3.9", "win32") == ["both"]
    with pytest.raises(ValueError):
        parse_lockfile(path, "r", None, "plan9")


def test_gate_fails_closed_on_the_audits_pillow_pin(tmp_path):
    from relate_blast import cli
    db = _pillow_feed(tmp_path)
    for d, line in (("old", "pillow==11.0\n"), ("new", 'pillow==9.5.0 ; python_full_version >= "3.12.1" and sys_platform == "linux"\n')):
        (tmp_path / d).mkdir()
        (tmp_path / d / "requirements.txt").write_text(line)
    old, new = str(tmp_path / "old" / "requirements.txt"), str(tmp_path / "new" / "requirements.txt")
    for extra in ([], ["--python", "3.12"], ["--python", "3.12", "--platform", "linux"]):
        with pytest.raises(SystemExit) as e:
            cli.main(["--db", db, "diff", old, new, "--fail-on-new", *extra])
        assert e.value.code == 1
    cli.main(["--db", db, "diff", old, new, "--fail-on-new", "--python", "3.12.0", "--platform", "darwin"])  # a stated target that excludes it


def test_viewer_embeds_the_incident_drill(demo_store):
    import json
    import re

    from relate_blast import reach, viz

    html = viz.build(demo_store)
    data = json.loads(re.search(r"const D=(\{.*?\}),NS=", html, re.S).group(1).replace("\\u003c", "<"))
    d = next(x for x in data["drills"] if x["id"] == "npm:braces")
    assert d["of"] == 5 and len(d["projects"]) == 3
    assert [p["project"] for p in d["projects"]] == [p["project"] for p in reach.drill(demo_store, "npm:braces")["projects"]]
    assert all(p["chain"][0] == p["project"] and p["hops"] == len(p["chain"]) - 2 for p in d["projects"])
    assert "Incident drill" in html


def test_gate_catches_a_pin_whose_marker_moves_to_another_platform(tmp_path):
    from relate_blast import cli
    db = _pillow_feed(tmp_path)
    for d, plat in (("old", "win32"), ("new", "linux")):
        (tmp_path / d).mkdir()
        (tmp_path / d / "requirements.txt").write_text(f'pillow==9.5.0 ; sys_platform == "{plat}"\n')
    old, new = str(tmp_path / "old" / "requirements.txt"), str(tmp_path / "new" / "requirements.txt")
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new"])  # no target given: every platform is checked on its own
    assert e.value.code == 1
    cli.main(["--db", db, "diff", old, new, "--fail-on-new", "--platform", "darwin"])  # neither side installs it there


def test_the_gate_tool_takes_a_target_and_the_bump_check_needs_a_feed(tmp_path):
    from relate_blast import gate
    bare = Store(":memory:")
    ingest.scan_paths(bare, ["examples/webshop"])
    assert gate.bump_verdict(bare, "webshop", "npm:lodash@4.17.15")["verdict"] == "inconclusive"
    db = _pillow_feed(tmp_path)
    s = Store(db)
    for d, plat in (("old", "win32"), ("new", "linux")):
        (tmp_path / d).mkdir()
        (tmp_path / d / "requirements.txt").write_text(f'pillow==9.5.0 ; sys_platform == "{plat}"\n')
    ingest.scan_paths(s, [str(tmp_path / "old")], project="app")
    new = str(tmp_path / "new" / "requirements.txt")
    assert gate.lockfile_verdict(s, "app", new)["verdict"] == "fail"
    assert gate.lockfile_verdict(s, "app", new, None, "darwin")["verdict"] == "pass"


def test_rescan_reads_the_sibling_lockfile_for_the_same_target(tmp_path):
    import shutil
    shutil.copy("examples/webshop/package-lock.json", tmp_path / "package-lock.json")
    (tmp_path / "requirements.txt").write_text('pillow==9.5.0 ; sys_platform == "win32"\n')
    s = Store(":memory:")
    count = lambda: s.run("MATCH (p:Package {name: 'pillow'}) RETURN count(p) AS n")[0]["n"]
    ingest.scan_paths(s, [str(tmp_path)], project="app", platform="linux")
    assert count() == 0
    ingest.scan_paths(s, [str(tmp_path / "package-lock.json")], project="app", platform="linux")
    assert count() == 0


def test_gate_refuses_a_baseline_that_was_edited_after_the_scan(tmp_path):
    """Copying an already-edited lockfile must not compare it with itself."""
    import shutil
    from relate_blast import gate
    db = _pillow_feed(tmp_path)
    s = Store(db)
    (tmp_path / "app").mkdir()
    lock = tmp_path / "app" / "requirements.txt"
    lock.write_text("pillow==10.0.0\n")
    ingest.scan_paths(s, [str(tmp_path / "app")], project="app")
    lock.write_text("pillow==9.5.0\n")  # edited in place after the scan
    (tmp_path / "copy").mkdir()
    shutil.copy(lock, tmp_path / "copy" / "requirements.txt")
    v = gate.lockfile_verdict(s, "app", str(tmp_path / "copy" / "requirements.txt"))
    assert v["verdict"] == "inconclusive" and "not the one the graph was scanned from" in v["reason"]


def test_diff_is_inconclusive_when_a_pin_moves_between_cpus(tmp_path):
    from relate_blast import cli
    db = _pillow_feed(tmp_path)
    for d, cpu in (("old", "x86_64"), ("new", "arm64")):
        (tmp_path / d).mkdir()
        (tmp_path / d / "requirements.txt").write_text(f'pillow==9.5.0 ; platform_machine == "{cpu}"\n')
    ingest.scan_paths(Store(db), [str(tmp_path / "new")], platform="linux", python="3.12")  # so the versions are covered
    old, new = str(tmp_path / "old" / "requirements.txt"), str(tmp_path / "new" / "requirements.txt")
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new", "--platform", "linux", "--python", "3.12"])
    assert e.value.code == 2


def test_diff_is_inconclusive_for_versions_the_feed_never_covered(tmp_path, monkeypatch):
    from relate_blast import cli
    db = _pillow_feed(tmp_path)
    for d, v in (("old", "10.0.0"), ("new", "10.1.0")):
        (tmp_path / d).mkdir()
        (tmp_path / d / "requirements.txt").write_text(f"pillow=={v}\n")
    ingest.scan_paths(Store(db), [str(tmp_path / "old")])
    old, new = str(tmp_path / "old" / "requirements.txt"), str(tmp_path / "new" / "requirements.txt")
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new"])
    assert e.value.code == 2
    seen = []
    monkeypatch.setattr(advisories, "fetch_osv", lambda t: seen.append(t) or [])
    cli.main(["--db", db, "diff", old, new, "--fail-on-new", "--sync"])  # asked osv.dev, nothing found
    assert seen == [[("PyPI", "pillow", "10.1.0")]]


def _asked_feed(tmp_path, asked):
    db = str(tmp_path / "feed.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-test-pillow", "aliases": [], "ecosystem": "PyPI", "package": "pillow", "severity": "HIGH",
                                         "summary": "bad", "ranges": [{"introduced": "0", "fixed": "10"}], "versions": []}], asked)
    return db


def _reqs(tmp_path, name, text, extra=None):
    (tmp_path / name).mkdir()
    for f, t in {"requirements.txt": text, **(extra or {})}.items():
        (tmp_path / name / f).write_text(t)
    return str(tmp_path / name / "requirements.txt")


def test_coverage_means_osv_was_asked_not_that_the_graph_holds_the_version(tmp_path):
    """Another project brings pillow 10.1.0 into the graph; the feed was never queried for it."""
    from relate_blast import cli, gate
    db = _asked_feed(tmp_path, ["PyPI:pillow@10.0.0"])
    s = Store(db)
    ingest.scan_paths(s, [_reqs(tmp_path, "a", "pillow==10.0.0\n")], project="app")
    ingest.scan_paths(s, [_reqs(tmp_path, "b", "pillow==10.1.0\n")], project="other")
    cand = _reqs(tmp_path, "c", "pillow==10.1.0\n")
    v = gate.lockfile_verdict(s, "app", cand)
    assert v["verdict"] == "inconclusive" and "never checked" in v["reason"]
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", str(tmp_path / "a" / "requirements.txt"), cand, "--fail-on-new"])
    assert e.value.code == 2
    assert gate.lockfile_verdict(s, "app", _reqs(tmp_path, "d", "pillow==10.0.0\n"))["verdict"] == "pass"


def test_the_bundled_demo_feed_covers_the_candidate_versions(demo_store):
    from relate_blast import gate
    lk = parse_lockfile("examples/candidates/webshop-next/package-lock.json", "c")
    assert gate.uncovered(demo_store, lk) == []


def test_swapping_pins_between_cpu_branches_is_inconclusive(tmp_path):
    from relate_blast import cli
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0", "PyPI:pillow@10.0.0"])
    line = 'pillow=={} ; platform_machine == "{}"\n'
    old = _reqs(tmp_path, "old", line.format("9.5.0", "x86_64") + line.format("10.0.0", "arm64"))
    new = _reqs(tmp_path, "new", line.format("10.0.0", "x86_64") + line.format("9.5.0", "arm64"))
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new", "--platform", "linux", "--python", "3.12"])
    assert e.value.code == 2


def test_baseline_hash_covers_included_requirement_files(tmp_path):
    from relate_blast import gate
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0", "PyPI:pillow@10.0.0"])
    s = Store(db)
    top = _reqs(tmp_path, "app", "-r pins.txt\n", {"pins.txt": "pillow==10.0.0\n", "limits.txt": "pillow<11\n"})
    (tmp_path / "app" / "requirements.txt").write_text("-r pins.txt\n-c limits.txt\n")
    ingest.scan_paths(s, [top], project="app")
    (tmp_path / "app" / "pins.txt").write_text("pillow==9.5.0\n")  # only the included file is edited after the scan
    cand = _reqs(tmp_path, "copy", "-r pins.txt\n", {"pins.txt": "pillow==9.5.0\n"})
    v = gate.lockfile_verdict(s, "app", cand)
    assert v["verdict"] == "inconclusive" and "not the one the graph was scanned from" in v["reason"]
    (tmp_path / "app" / "pins.txt").write_text("pillow==10.0.0\n")
    (tmp_path / "app" / "limits.txt").write_text("pillow<12\n")  # a -c file counts as well
    assert gate.lockfile_verdict(s, "app", cand)["verdict"] == "inconclusive"


def test_bump_needs_the_version_to_have_been_queried(tmp_path):
    from relate_blast import gate
    db = _asked_feed(tmp_path, ["PyPI:pillow@10.0.0"])
    s = Store(db)
    ingest.scan_paths(s, [_reqs(tmp_path, "a", "pillow==10.0.0\n")], project="app")
    assert gate.bump_verdict(s, "app", "pillow@10.1.0")["verdict"] == "inconclusive"
    advisories.load_records(s, advisories.export_records(s), ["PyPI:pillow@10.0.0", "PyPI:pillow@10.1.0"])
    assert gate.bump_verdict(s, "app", "pillow@10.1.0")["verdict"] == "pass"


def test_a_sync_with_zero_findings_is_a_loaded_feed_and_diff_sync_is_remembered(tmp_path, monkeypatch):
    from relate_blast import cli, gate
    db = str(tmp_path / "clean.rl")
    old, new = _reqs(tmp_path, "old", "pillow==10.0.0\n"), _reqs(tmp_path, "new", "pillow==10.1.0\n")
    s = Store(db)
    ingest.scan_paths(s, [old], project="app")
    monkeypatch.setattr(advisories, "fetch_osv", lambda t: [])
    advisories.sync_osv(s)  # valid response, no advisories at all
    assert advisories.has_feed(s) and advisories.export_records(s) == []
    cli.main(["--db", db, "diff", old, new, "--fail-on-new", "--sync"])  # not rejected as a missing feed
    v = gate.lockfile_verdict(Store(db), "app", new)  # the CLI sync is visible to the agent gate
    assert "No advisory feed" not in v["reason"] and "never checked" not in v["reason"]


def test_diff_sync_judges_the_feed_it_wrote_not_the_one_it_read(tmp_path, monkeypatch):
    """A refresh landing while diff --sync asks osv.dev must count: its new finding fails the gate."""
    from relate_blast import cli
    db = str(tmp_path / "race.rl")
    old, new = _reqs(tmp_path, "old", "pillow==10.0.0\n"), _reqs(tmp_path, "new", "pillow==10.1.0\n")
    ingest.scan_paths(Store(db), [old], project="app")
    monkeypatch.setattr(advisories, "fetch_osv", lambda t: [])
    advisories.sync_osv(Store(db))  # clean feed, 10.1.0 never asked about
    bad = {"id": "REFRESHED", "aliases": [], "ecosystem": "PyPI", "package": "pillow", "severity": "HIGH", "summary": "",
           "ranges": [{"introduced": "10.1.0", "fixed": "10.2.0"}], "versions": []}
    def refresh_meanwhile(t):  # another process refreshes the feed while diff waits on osv.dev
        advisories.load_records(Store(db), [bad], ["PyPI:pillow@10.0.0"])
        return []
    monkeypatch.setattr(advisories, "fetch_osv", refresh_meanwhile)
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new", "--sync"])
    assert e.value.code == 1


def test_offline_sync_is_one_line(tmp_path, monkeypatch, capsys):
    import urllib.error
    from relate_blast import cli
    def boom(t):
        raise urllib.error.URLError("no route")
    monkeypatch.setattr(advisories, "fetch_osv", boom)
    db = str(tmp_path / "x.rl")
    ingest.scan_paths(Store(db), [_reqs(tmp_path, "a", "pillow==10.0.0\n")], project="app")
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "advisories", "sync"])
    assert e.value.code == 2 and "cannot reach osv.dev" in capsys.readouterr().err


def test_offline_diff_sync_exits_2(tmp_path, monkeypatch):
    import urllib.error
    from relate_blast import cli
    def boom(t):
        raise urllib.error.URLError("no route")
    db = str(tmp_path / "x.rl")
    old, new = _reqs(tmp_path, "old", "pillow==10.0.0\n"), _reqs(tmp_path, "new", "pillow==10.1.0\n")
    ingest.scan_paths(Store(db), [old], project="app")
    monkeypatch.setattr(advisories, "fetch_osv", lambda t: [])
    advisories.sync_osv(Store(db))
    monkeypatch.setattr(advisories, "fetch_osv", boom)
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new", "--sync"])
    assert e.value.code == 2


def test_pypi_versions_use_pep440_order():
    assert versions.cmp("1.0.dev1", "1.0a1", "PyPI") < 0
    assert versions.cmp("1.0-1", "1.0", "PyPI") > 0  # post-release
    rng = [{"introduced": "0", "fixed": "1.0"}]
    assert versions.in_ranges("1.0-1", rng, [], "PyPI") is None  # the post-release is already past the fix
    assert versions.in_ranges("1.0.dev1", rng, [], "PyPI") == "1.0"
    assert versions.cmp("1.0.0-1", "1.0.0", "npm") < 0  # semver: a numeric tail is a pre-release


def test_shared_deep_chains_stay_fast_across_many_projects():
    """Several projects sharing one diamond-rich chain must not blow up the path queries (5 projects took seconds)."""
    import time
    from relate_blast.parsers import Lock, pid
    s = Store(":memory:")
    locks = []
    for k in range(6):
        lk = Lock(f"p{k}", "npm", f"x{k}/package-lock.json")
        ids = [pid("npm", f"n{i}", "1.0.0") for i in range(8)]
        lk.packages.update({i: (i.split(":")[1].split("@")[0], "1.0.0") for i in ids})
        for i in range(7):
            lk.edges.add((ids[i], ids[i + 1]))
            if i + 2 < 8:
                lk.edges.add((ids[i], ids[i + 2]))
        lk.direct = {ids[0]: False}
        locks.append(lk)
    ingest.ingest(s, locks)
    advisories.load_records(s, [{"id": "A", "aliases": [], "ecosystem": "npm", "package": "n7", "severity": "HIGH", "summary": "x",
                                 "ranges": [{"introduced": "0", "fixed": "2"}], "versions": []}])
    t = time.time()
    assert len(analysis.summarize(analysis.exposure(s))) == 6
    assert len(analysis.why(s, "n7")) == 6
    assert analysis.shared_exposure(s)[0]["projects"] == [f"p{k}" for k in range(6)]
    assert analysis.blast_radius(s, "n7@1.0.0")["results"][0]["transitive_dependents"] == 7
    d = reach.drill(s, "n7")
    assert d["total_projects"] == 6 and {p["hops"] for p in d["projects"]} == {4}  # n0 -> n2 -> n4 -> n6 -> n7, the skip edges
    assert time.time() - t < 2


def test_npm_workspace_lockfile_is_inconclusive_not_clean(tmp_path):
    from relate_blast import cli
    db = str(tmp_path / "feed.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-test-lodash", "aliases": [], "ecosystem": "npm", "package": "lodash", "severity": "HIGH",
                                         "summary": "bad", "ranges": [{"introduced": "0", "fixed": "5"}], "versions": []}],
                            ["npm:lodash@4.17.15", "npm:lodash@4.17.0"])
    ws = {"lockfileVersion": 3, "packages": {
        "": {"name": "root", "workspaces": ["packages/*"]},
        "node_modules/app": {"resolved": "packages/app", "link": True},
        "packages/app": {"name": "app", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
        "node_modules/lodash": {"version": "4.17.15"}}}
    paths = []
    for d in ("old", "new"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "package-lock.json").write_text(json.dumps(ws))
        paths.append(str(tmp_path / d / "package-lock.json"))
    assert parse_lockfile(paths[0]).unsupported
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", *paths, "--fail-on-new"])
    assert e.value.code == 2


def test_diff_is_inconclusive_when_the_marker_depends_on_the_host_python(tmp_path):
    from relate_blast import cli
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0"])
    old = _reqs(tmp_path, "old", 'pillow==9.5.0 ; implementation_name == "cpython"\n')
    new = _reqs(tmp_path, "new", 'pillow==9.5.0 ; implementation_name == "pypy"\n')
    assert parse_lockfile(new, "n", "3.12", "linux").packages  # counted as possible, whatever this machine runs
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new", "--platform", "linux", "--python", "3.12"])
    assert e.value.code == 2


def test_uv_pin_moved_to_another_platform_branch_is_inconclusive(tmp_path):
    from relate_blast import cli
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0", "PyPI:lib@1.0"])
    lock = ('version = 1\n[[package]]\nname = "app"\nversion = "0.1"\nsource = {{ virtual = "." }}\ndependencies = [{{ name = "lib" }}]\n'
            '[[package]]\nname = "lib"\nversion = "1.0"\nsource = {{ registry = "x" }}\ndependencies = [{{ name = "pillow", marker = "{}" }}]\n'
            '[[package]]\nname = "pillow"\nversion = "9.5.0"\nsource = {{ registry = "x" }}\n')
    paths = []
    for d, mk in (("old", "sys_platform == 'win32'"), ("new", "sys_platform == 'linux'")):
        (tmp_path / d).mkdir()
        (tmp_path / d / "uv.lock").write_text(lock.format(mk))
        paths.append(str(tmp_path / d / "uv.lock"))
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", *paths, "--fail-on-new"])
    assert e.value.code == 2


def test_pin_made_linux_only_is_not_both_resolved_and_unchanged(tmp_path):
    from relate_blast import gate
    s = Store(_asked_feed(tmp_path, ["PyPI:pillow@9.5.0"]))
    recs = advisories.export_records(s)
    old = _reqs(tmp_path, "old", "pillow==9.5.0\n")
    new = _reqs(tmp_path, "new", 'pillow==9.5.0 ; sys_platform == "linux"\n')
    _, _, introduced, resolved, steady = gate.compare(recs, old, new)
    assert (len(introduced), len(resolved), steady) == (0, 0, 1)  # Linux still has it
    _, _, introduced, resolved, steady = gate.compare(recs, old, new, platform="darwin")
    assert (len(introduced), len(resolved), steady) == (0, 1, 0)  # a single target really loses it


def test_baseline_hash_covers_the_pyproject_beside_poetry_lock(tmp_path):
    from relate_blast import gate
    s = Store(_asked_feed(tmp_path, ["PyPI:pillow@10.0.0"]))
    lock = '[[package]]\nname = "pillow"\nversion = "10.0.0"\n'
    for d in ("app", "copy"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "poetry.lock").write_text(lock + _POETRY_META)
        (tmp_path / d / "pyproject.toml").write_text('[project]\nname = "x"\ndependencies = ["pillow"]\n')
    ingest.scan_paths(s, [str(tmp_path / "app" / "poetry.lock")], project="app")
    assert gate.lockfile_verdict(s, "app", str(tmp_path / "copy" / "poetry.lock"))["verdict"] == "pass"
    (tmp_path / "app" / "pyproject.toml").write_text('[project]\nname = "x"\ndependencies = []\n')  # only the manifest changes
    v = gate.lockfile_verdict(s, "app", str(tmp_path / "copy" / "poetry.lock"))
    assert v["verdict"] == "inconclusive" and "not the one the graph was scanned from" in v["reason"]


def test_feed_severity_cannot_inject_markup_into_the_viewer(tiny):
    from relate_blast import viz
    bad = "<img src=x onerror=alert(1)>"
    recs = advisories.export_records(tiny)
    recs[0]["severity"] = bad
    advisories.load_records(tiny, recs, ["npm:c@1.1.0"])
    assert advisories.export_records(tiny)[0]["severity"] == "UNKNOWN"
    assert bad not in viz.build(tiny)
    recs[0]["severity"] = "medium"
    advisories.load_records(tiny, recs)
    assert advisories.export_records(tiny)[0]["severity"] == "MODERATE"


def test_viewer_totals_count_every_chain_not_only_the_drawn_ones():
    from relate_blast import viz
    mk = lambda proj, chain: {"project": proj, "advisory": "A", "severity": "HIGH", "summary": "s", "fixed": "2", "package": "npm:v@1", "chain": chain}
    rows = [mk("a", [f"npm:m{i}@1", "npm:v@1"]) for i in range(viz.MAX_FOCUS_PATHS + 5)]  # many short chains from one project
    rows.append(mk("a", ["npm:v@1"]))  # a is also a direct user of v
    rows.append(mk("z", ["npm:x@1", "npm:y@1", "npm:z@1", "npm:v@1"]))  # one long chain from another, past the drawing cap
    f = viz.focus_data(rows)[0]
    assert len(f["paths"]) == viz.MAX_FOCUS_PATHS and f["total_paths"] == viz.MAX_FOCUS_PATHS + 7
    assert (f["n_projects"], f["n_direct"]) == (2, 1)


def test_osv_timeout_while_reading_is_the_same_offline_exit(tmp_path, monkeypatch, capsys):
    from relate_blast import cli
    monkeypatch.setattr(advisories, "fetch_osv", lambda t: (_ for _ in ()).throw(TimeoutError("timed out")))
    db = str(tmp_path / "x.rl")
    ingest.scan_paths(Store(db), [_reqs(tmp_path, "a", "pillow==10.0.0\n")], project="app")
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "advisories", "sync"])
    assert e.value.code == 2 and "cannot reach osv.dev" in capsys.readouterr().err


def test_short_osv_batch_answer_is_refused(monkeypatch):
    monkeypatch.setattr(advisories, "_post", lambda url, body: {"results": [{}]})
    with pytest.raises(ValueError, match="1 results for 2 queries"):
        advisories.fetch_osv([("PyPI", "a", "1.0"), ("PyPI", "b", "1.0")])
    monkeypatch.setattr(advisories, "_post", lambda url, body: {})
    with pytest.raises(ValueError):
        advisories.fetch_osv([("PyPI", "a", "1.0")])


def test_pypi_lookups_ignore_case_and_separators(tmp_path):
    from relate_blast import reach
    s = Store(":memory:")
    ingest.scan_paths(s, [_reqs(tmp_path, "a", "PyYAML==5.3\n")], project="app")
    assert analysis.why(s, "pyyaml")[0]["package"] == "PyPI:PyYAML@5.3"
    assert analysis.why(s, "PyYAML")[0]["project"] == "app"
    assert reach.drill(s, "pyyaml")["found"]
    assert analysis.blast_radius(s, "py-yaml")["found"] is False  # a different name stays different
    assert analysis.blast_radius(s, "PYYAML@5.3")["found"]


def test_scan_refuses_a_missing_path_and_reports_unpinned_lines(tmp_path, capsys):
    from relate_blast import cli
    db = str(tmp_path / "x.rl")
    req = _reqs(tmp_path, "a", "pillow==10.0.0\nrequests>=2\n")
    with pytest.raises(FileNotFoundError, match="no such path"):
        ingest.scan_paths(Store(db), [req, str(tmp_path / "typo")])
    cli.main(["--db", db, "scan", req, "--name", "app"])
    assert "no exact pin" in capsys.readouterr().err


def test_read_only_mcp_does_not_create_a_missing_store(tmp_path):
    from relate_blast import mcp_server
    path = str(tmp_path / "nope" / "x.rl")
    with pytest.raises(FileNotFoundError):
        mcp_server.make_server(path, read_only=True)
    assert not os.path.exists(path)


def _diff_code(db, old, new):
    from relate_blast import cli
    try:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new"])
    except SystemExit as e:
        return e.code
    return 0


def _uv(tmp_path, name, root_marker, extra=""):
    (tmp_path / name).mkdir()
    (tmp_path / name / "uv.lock").write_text(
        'version = 1\n[[package]]\nname = "app"\nversion = "0.1"\nsource = {{ virtual = "." }}\n'
        'dependencies = [{{ name = "pillow", marker = "{}" }}]\n{}'
        '[[package]]\nname = "pillow"\nversion = "9.5.0"\nsource = {{ registry = "x" }}\n'.format(root_marker, extra))
    return str(tmp_path / name / "uv.lock")


def test_uv_root_dependency_moved_to_another_platform_is_inconclusive(tmp_path):
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0"])
    old, new = _uv(tmp_path, "o", "sys_platform == 'linux'"), _uv(tmp_path, "n", "sys_platform == 'darwin'")
    assert _diff_code(db, old, new) == 2
    assert _diff_code(db, old, old) == 0


def test_poetry_marker_change_in_pyproject_is_inconclusive(tmp_path):
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0"])
    lock = '[[package]]\nname = "pillow"\nversion = "9.5.0"\n'
    paths = []
    for d, mk in (("o", "linux"), ("n", "darwin")):
        (tmp_path / d).mkdir()
        (tmp_path / d / "poetry.lock").write_text(lock + _POETRY_META)
        (tmp_path / d / "pyproject.toml").write_text(f'[project]\nname = "x"\ndependencies = ["pillow ; sys_platform == \'{mk}\'"]\n')
        paths.append(str(tmp_path / d / "poetry.lock"))
    assert _diff_code(db, *paths) == 2
    assert _diff_code(db, paths[0], paths[0]) == 0


def test_requirements_pin_moved_to_an_unmodelled_platform_is_inconclusive(tmp_path):
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0"])
    old = _reqs(tmp_path, "o", 'pillow==9.5.0 ; sys_platform == "linux"\n')
    new = _reqs(tmp_path, "n", 'pillow==9.5.0 ; sys_platform == "freebsd"\n')
    assert _diff_code(db, old, new) == 2


def test_equivalent_pypi_spellings_are_one_finding(tmp_path):
    from relate_blast import gate
    from relate_blast.versions import in_ranges
    assert in_ranges("1.0.0", [], ["1.0"], "PyPI") == ""  # an explicit affected list uses PEP 440 equality
    recs = [{"id": "GHSA-t", "aliases": [], "ecosystem": "PyPI", "package": "foo", "severity": "HIGH", "summary": "x",
             "ranges": [{"introduced": "0", "fixed": "2"}], "versions": []}]
    old = _reqs(tmp_path, "o", "foo==1.0\n")
    new = _reqs(tmp_path, "n", "Foo==1.0.0\n")
    _, _, introduced, resolved, steady = gate.compare(recs, old, new)
    assert (len(introduced), len(resolved), steady) == (0, 0, 1)


def test_bump_check_ignores_pypi_name_case(tmp_path):
    from relate_blast import gate
    s = Store(_asked_feed(tmp_path, ["PyPI:pillow@9.5.0"]))
    ingest.scan_paths(s, [_reqs(tmp_path, "a", "Pillow==9.5.0\n")], project="app")
    assert gate.bump_verdict(s, "app", "pillow@9.5.0")["verdict"] == gate.bump_verdict(s, "app", "Pillow@9.5.0")["verdict"] == "fail"


def test_incomplete_baseline_cannot_fail_ci(tmp_path):
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0"])
    old = _reqs(tmp_path, "o", "pillow>=9,<10\n")  # Blast cannot read this line
    new = _reqs(tmp_path, "n", "pillow==9.5.0\n")
    assert _diff_code(db, old, new) == 2


def test_fix_plan_advisory_order_is_stable_for_equal_severity(tiny):
    advisories.load_records(tiny, advisories.export_records(tiny) + [
        {"id": f"GHSA-test-{i}", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "c", "ranges": [{"introduced": "0", "fixed": "1.2.0"}], "versions": []}
        for i in range(2, 6)])
    ids = analysis.fix_plan(tiny)["steps"][0]["advisories"]
    assert ids == sorted(ids)


# ---- codex16 fixes ----

def _feed(tmp_path, asked, pkgs=("pillow",)):
    db = str(tmp_path / "feed.rl")
    recs = [{"id": f"GHSA-test-{p}", "aliases": [], "ecosystem": "PyPI", "package": p, "severity": "HIGH", "summary": "bad",
             "ranges": [{"introduced": "0", "fixed": "10"}], "versions": []} for p in pkgs]
    advisories.load_records(Store(db), recs, asked)
    return db


_POETRY_META = '[metadata]\nlock-version = "2.0"\n'


def _poetry(tmp_path, name, deps, lock=""):
    (tmp_path / name).mkdir()
    (tmp_path / name / "poetry.lock").write_text((lock or '[[package]]\nname = "pillow"\nversion = "9.5.0"\n[[package]]\nname = "six"\nversion = "1.0"\n') + _POETRY_META)
    (tmp_path / name / "pyproject.toml").write_text(f'[project]\nname = "x"\ndependencies = {json.dumps(deps)}\n')
    return str(tmp_path / name / "poetry.lock")


def test_poetry_markers_swapped_between_two_dependencies_is_inconclusive(tmp_path):
    db = _feed(tmp_path, ["PyPI:pillow@9.5.0", "PyPI:six@1.0"])
    a = _poetry(tmp_path, "o", ["pillow ; sys_platform == 'linux'", "six ; sys_platform == 'darwin'"])
    b = _poetry(tmp_path, "n", ["pillow ; sys_platform == 'darwin'", "six ; sys_platform == 'linux'"])
    assert _diff_code(db, a, b) == 2


def test_poetry_package_level_marker_edit_is_inconclusive(tmp_path):
    db = _feed(tmp_path, ["PyPI:pillow@9.5.0"])
    mk = lambda m: f'[[package]]\nname = "pillow"\nversion = "9.5.0"\nmarkers = "{m}"\n'
    a = _poetry(tmp_path, "o", ["pillow"], mk("sys_platform == 'linux'"))
    b = _poetry(tmp_path, "n", ["pillow"], mk("sys_platform == 'darwin'"))
    assert _diff_code(db, a, b) == 2


def test_requirements_pin_for_an_old_python_only_is_inconclusive(tmp_path):
    db = _feed(tmp_path, ["PyPI:pillow@9.5.0", "PyPI:pillow@9.0.0"])
    old = _reqs(tmp_path, "o", "pillow==9.5.0\n")
    new = _reqs(tmp_path, "n", 'pillow==9.5.0\npillow==9.0.0 ; python_version < "3.8"\n')
    assert _diff_code(db, old, new) == 2


def test_freebsd_branch_with_a_python_condition_is_inconclusive(tmp_path):
    db = _feed(tmp_path, ["PyPI:pillow@9.5.0"])
    old = _reqs(tmp_path, "o", 'pillow==9.5.0 ; sys_platform == "linux"\n')
    new = _reqs(tmp_path, "n", 'pillow==9.5.0 ; sys_platform == "linux" or (sys_platform == "freebsd" and python_version == "3.11")\n')
    assert _diff_code(db, old, new) == 2


def test_uv_requires_python_widening_is_inconclusive(tmp_path):
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0"])
    mk = lambda n, rp: _uv(tmp_path, n, "sys_platform == 'linux'", f'requires-python = "{rp}"\n') if False else None
    paths = []
    for n, rp in (("o", ">=3.12"), ("n", ">=3.11")):
        p = _uv(tmp_path, n, "sys_platform == 'linux'")
        text = open(p).read().replace("version = 1\n", f'version = 1\nrequires-python = "{rp}"\n', 1)
        open(p, "w").write(text)
        paths.append(p)
    assert _diff_code(db, *paths) == 2


def test_npm_optional_package_moved_to_another_os_is_inconclusive(tmp_path):
    db = str(tmp_path / "n.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-t", "aliases": [], "ecosystem": "npm", "package": "foo", "severity": "HIGH", "summary": "x",
                                         "ranges": [{"introduced": "0", "fixed": "9"}], "versions": []}], ["npm:foo@1.0.0"])
    paths = []
    for n, os_ in (("o", "linux"), ("n", "darwin")):
        (tmp_path / n).mkdir()
        (tmp_path / n / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"foo": "1.0.0"}}, "node_modules/foo": {"version": "1.0.0", "optional": True, "os": [os_]}}}))
        paths.append(str(tmp_path / n / "package-lock.json"))
    assert _diff_code(db, *paths) == 2


def test_agent_gate_does_not_pass_an_incomplete_baseline(tmp_path):
    from relate_blast import gate
    db = _asked_feed(tmp_path, ["PyPI:foo@2.0"])
    s = Store(db)
    old = _reqs(tmp_path, "o", "foo>=1,<2\n")
    ingest.scan_paths(s, [old], project="app")
    cand = tmp_path / "c"
    cand.mkdir()
    (cand / "requirements.txt").write_text("foo==2.0\n")
    out = gate.lockfile_verdict(s, "app", str(cand / "requirements.txt"))
    assert out["verdict"] == "inconclusive"


def test_exact_version_match_without_a_usable_range_is_kept(monkeypatch):
    vuln = {"id": "GHSA-git", "affected": [{"package": {"ecosystem": "PyPI", "name": "foo"}, "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}],
            "database_specific": {"severity": "HIGH"}}
    monkeypatch.setattr(advisories, "_post", lambda url, body: {"results": [{"vulns": [{"id": "GHSA-git"}]}]})
    monkeypatch.setattr(advisories, "_get", lambda url: vuln)
    recs = advisories.fetch_osv([("PyPI", "foo", "1.0")])
    assert recs and versions.in_ranges("1.0", recs[0]["ranges"], recs[0]["versions"], "PyPI") == ""


def _chain_lock(tmp_path, name, n):
    pk = {"": {"dependencies": {"p0": "1.0.0"}}}
    for i in range(n):
        pk[f"node_modules/p{i}"] = {"version": "1.0.0", **({"dependencies": {f"p{i + 1}": "1.0.0"}} if i < n - 1 else {})}
    (tmp_path / name).mkdir()
    (tmp_path / name / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": pk}))
    return str(tmp_path / name / "package-lock.json")


def test_chain_deeper_than_the_walk_limit_is_inconclusive(tmp_path):
    db = str(tmp_path / "d.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-t", "aliases": [], "ecosystem": "npm", "package": "p69", "severity": "HIGH", "summary": "x",
                                         "ranges": [{"introduced": "0", "fixed": "9"}], "versions": []}], [f"npm:p{i}@1.0.0" for i in range(70)])
    a, b = _chain_lock(tmp_path, "o", 70), _chain_lock(tmp_path, "n", 70)
    assert _diff_code(db, a, b) == 2
    short = _chain_lock(tmp_path, "s", 10)
    assert _diff_code(db, short, short) == 0


def test_two_npm_trees_in_one_project_keep_their_own_chains(tmp_path):
    def lock(n, pk):
        (tmp_path / n).mkdir()
        (tmp_path / n / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": pk}))
        return str(tmp_path / n)
    one = lock("a", {"": {"dependencies": {"parent": "1"}}, "node_modules/parent": {"version": "1.0.0", "dependencies": {"middle": "1"}}, "node_modules/middle": {"version": "1.0.0"}})
    two = lock("b", {"": {"dependencies": {"middle": "1"}}, "node_modules/middle": {"version": "1.0.0", "dependencies": {"foo": "1"}}, "node_modules/foo": {"version": "1.0.0"}})
    s = Store(":memory:")
    ingest.scan_paths(s, [one, two], project="app")
    advisories.load_records(s, [{"id": "GHSA-t", "aliases": [], "ecosystem": "npm", "package": "foo", "severity": "HIGH", "summary": "x",
                                 "ranges": [{"introduced": "0", "fixed": "9"}], "versions": []}], ["npm:foo@1.0.0"])
    chains = [r["chain"] for r in analysis.exposure(s)]
    assert chains and not any("parent" in " ".join(c) for c in chains)


def test_coverage_uses_pep440_equality_for_stored_ids(tmp_path):
    from relate_blast import gate
    s = Store(_asked_feed(tmp_path, ["PyPI:foo@1.0"]))
    lk = parse_lockfile(_reqs(tmp_path, "n", "Foo==1.0.0\n"), "n")
    assert gate.uncovered(s, lk) == []


def test_same_lockfile_scanned_twice_is_one_lockfile(tmp_path):
    p = _reqs(tmp_path, "a", "pillow==9.5.0\n")
    s = Store(":memory:")
    ingest.scan_paths(s, [p, p], project="app")
    assert len(s.run("MATCH (p:Project {name: 'app'}) RETURN p.lockfiles AS l")[0]["l"]) == 1


def test_missing_input_exits_2_and_inconclusive_diff_hides_resolved_count(tmp_path, capsys):
    from relate_blast import cli
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0"])
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", str(tmp_path / "no.txt"), str(tmp_path / "no2.txt")])
    assert e.value.code == 2
    old = _reqs(tmp_path, "o", 'pillow==9.5.0 ; sys_platform == "linux"\n')
    new = _reqs(tmp_path, "n", 'pillow==9.5.0 ; sys_platform == "freebsd"\n')
    _diff_code(db, old, new)
    assert "resolved: 1" not in capsys.readouterr().out


def test_drill_counts_projects_without_direct_dependencies(tmp_path):
    from relate_blast import reach
    s = Store(":memory:")
    ingest.scan_paths(s, [_reqs(tmp_path, "a", "pillow==9.5.0\n")], project="one")
    ingest.scan_paths(s, [_reqs(tmp_path, "b", "foo>=1\n")], project="two")
    d = reach.drill(s, "pillow")
    assert (d["total_projects"], d["of"]) == (1, 2)


# ---- codex17 fixes ----

def _write_json(tmp_path, name, fname, obj):
    (tmp_path / name).mkdir(exist_ok=True)
    (tmp_path / name / fname).write_text(json.dumps(obj))
    return str(tmp_path / name / fname)


def test_npm_libc_change_is_inconclusive(tmp_path):
    db = str(tmp_path / "n.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-t", "aliases": [], "ecosystem": "npm", "package": "foo", "severity": "HIGH", "summary": "x",
                                         "ranges": [{"introduced": "0", "fixed": "9"}], "versions": []}], ["npm:foo@1.0.0"])
    mk = lambda n, libc: _write_json(tmp_path, n, "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"foo": "1.0.0"}}, "node_modules/foo": {"version": "1.0.0", "optional": True, "os": ["linux"], "libc": [libc]}}})
    a, b = mk("o", "glibc"), mk("n", "musl")
    assert _diff_code(db, a, b) == 2
    assert _diff_code(db, a, a) == 0


def test_uv_resolution_markers_change_is_inconclusive(tmp_path):
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0"])
    paths = []
    for n, mk in (("o", "sys_platform == 'linux'"), ("n", "sys_platform == 'darwin'")):
        p = _uv(tmp_path, n, "python_version >= '3.8'")
        text = open(p).read().replace("version = 1\n", f'version = 1\nresolution-markers = ["{mk}"]\n', 1)
        open(p, "w").write(text)
        paths.append(p)
    assert _diff_code(db, *paths) == 2
    assert _diff_code(db, paths[0], paths[0]) == 0


def test_requirements_marker_adding_android_is_inconclusive(tmp_path):
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0"])
    old = _reqs(tmp_path, "o", 'pillow==9.5.0 ; sys_platform == "linux"\n')
    new = _reqs(tmp_path, "n", 'pillow==9.5.0 ; sys_platform == "linux" or sys_platform == "android"\n')
    assert _diff_code(db, old, new) == 2


def test_poetry_requires_python_widening_is_inconclusive(tmp_path):
    db = _feed(tmp_path, ["PyPI:pillow@9.5.0"])
    paths = []
    for n, rp in (("o", ">=3.12"), ("n", ">=3.11")):
        p = _poetry(tmp_path, n, ["pillow"], '[[package]]\nname = "pillow"\nversion = "9.5.0"\n')
        open(p.replace("poetry.lock", "pyproject.toml"), "a").write(f'requires-python = "{rp}"\n')
        paths.append(p)
    assert _diff_code(db, *paths) == 2
    assert _diff_code(db, paths[0], paths[0]) == 0


def test_poetry_extra_dependency_is_reachable(tmp_path):
    db = _feed(tmp_path, ["PyPI:pillow@9.5.0"])
    lock = '[[package]]\nname = "pillow"\nversion = "9.5.0"\n[[package]]\nname = "six"\nversion = "1.0"\n'
    old = _poetry(tmp_path, "o", ["six"], lock)
    new = _poetry(tmp_path, "n", ["six"], lock)
    open(new.replace("poetry.lock", "pyproject.toml"), "a").write('[project.optional-dependencies]\nfast = ["pillow"]\n')
    assert _diff_code(db, old, new) == 1


def test_nested_npm_collision_does_not_blame_a_shared_parent(tmp_path):
    one = _write_json(tmp_path, "a", "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"parent": "1"}}, "node_modules/parent": {"version": "1.0.0", "dependencies": {"middle": "1"}},
        "node_modules/middle": {"version": "1.0.0", "dependencies": {"leaf": "1"}}, "node_modules/leaf": {"version": "1.0.0"}}})
    two = _write_json(tmp_path, "b", "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"other": "1"}}, "node_modules/other": {"version": "1.0.0", "dependencies": {"parent": "1"}},
        "node_modules/parent": {"version": "1.0.0", "dependencies": {"middle": "1"}},
        "node_modules/middle": {"version": "1.0.0", "dependencies": {"foo": "1"}}, "node_modules/foo": {"version": "1.0.0"}}})
    s = Store(":memory:")
    ingest.scan_paths(s, [os.path.dirname(one), os.path.dirname(two)], project="app")
    advisories.load_records(s, [{"id": "GHSA-t", "aliases": [], "ecosystem": "npm", "package": "foo", "severity": "HIGH", "summary": "x",
                                 "ranges": [{"introduced": "0", "fixed": "9"}], "versions": []}], ["npm:foo@1.0.0"])
    chains = [r["chain"] for r in analysis.exposure(s)]
    assert chains and all(c[0] == "npm:other@1.0.0" for c in chains), chains


def test_exact_hit_is_kept_when_the_record_lists_other_versions(monkeypatch):
    vuln = {"id": "GHSA-git", "affected": [{"package": {"ecosystem": "PyPI", "name": "foo"}, "versions": ["2.0"],
                                            "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}], "database_specific": {"severity": "HIGH"}}
    monkeypatch.setattr(advisories, "_post", lambda url, body: {"results": [{"vulns": [{"id": "GHSA-git"}]}]})
    monkeypatch.setattr(advisories, "_get", lambda url: vuln)
    recs = advisories.fetch_osv([("PyPI", "foo", "1.0")])
    assert recs and versions.in_ranges("1.0", recs[0]["ranges"], recs[0]["versions"], "PyPI") is not None


def test_inconclusive_agent_verdict_has_no_resolved_count(tmp_path):
    from relate_blast import gate
    s = Store(_asked_feed(tmp_path, ["PyPI:foo@2.0"]))
    ingest.scan_paths(s, [_reqs(tmp_path, "o", "foo>=1,<2\n")], project="app")
    cand = tmp_path / "c"
    cand.mkdir()
    (cand / "requirements.txt").write_text("foo==2.0\n")
    out = gate.lockfile_verdict(s, "app", str(cand / "requirements.txt"))
    assert out["verdict"] == "inconclusive" and "resolved" not in out


def test_new_finding_with_an_unreadable_baseline_is_inconclusive_not_fail(tmp_path):
    from relate_blast import cli, gate
    db = str(tmp_path / "feed.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-test-lodash", "aliases": [], "ecosystem": "npm", "package": "lodash", "severity": "HIGH",
                                         "summary": "bad", "ranges": [{"introduced": "0", "fixed": "5"}], "versions": []}],
                            ["npm:lodash@4.17.15"])
    def lock(root_deps):
        return {"lockfileVersion": 3, "packages": {
            "": {"name": "root", "workspaces": ["packages/*"], "dependencies": root_deps},
            "node_modules/app": {"resolved": "packages/app", "link": True},
            "packages/app": {"name": "app", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.15"}}}
    paths = []
    for d, deps in (("old", {}), ("new", {"lodash": "4.17.15"})):
        (tmp_path / d).mkdir()
        (tmp_path / d / "package-lock.json").write_text(json.dumps(lock(deps)))
        paths.append(str(tmp_path / d / "package-lock.json"))
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", *paths, "--fail-on-new"])
    assert e.value.code == 2
    s = Store(db)
    ingest.scan_paths(s, [str(tmp_path / "old")], project="app")
    v = gate.lockfile_verdict(s, "app", paths[1])
    assert v["verdict"] == "inconclusive" and "resolved" not in v


def _viewer_data(html):
    import re
    return json.loads(re.search(r"const D=(\{.*?\}),NS=", html, re.S).group(1).replace("\\u003c", "<"))


def test_one_project_viewer_counts_that_project_and_an_empty_one_has_a_guard(demo_store):
    from relate_blast import viz
    assert _viewer_data(viz.build(demo_store, project="webshop"))["nproj"] == 1
    assert _viewer_data(viz.build(demo_store))["nproj"] == 5
    empty = viz.build(demo_store, project="cli-tool", min_severity="CRITICAL")
    assert _viewer_data(empty)["nodes"] == [] and "No chains to draw" in empty


def test_read_commands_do_not_create_a_store_on_a_wrong_path(tmp_path):
    from relate_blast import cli
    db = str(tmp_path / "typo" / "blast.rl")
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "drill", "npm:braces"])
    assert e.value.code == 2 and not os.path.exists(os.path.dirname(db))


def test_rescan_reads_siblings_for_their_own_projects_target(tmp_path):
    s = Store(":memory:")
    npm = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "r"}}})
    paths, reqs = {}, {}
    for k in ("X", "Y"):
        reqs[k] = _reqs(tmp_path, k, 'pillow==9.5.0 ; sys_platform == "win32"\n', {"package-lock.json": npm})
        paths[k] = os.path.join(os.path.dirname(reqs[k]), "package-lock.json")
    ingest.ingest(s, [parse_lockfile(reqs["X"], "X", None, "linux"), parse_lockfile(paths["X"], "X", None, "linux"),
                      parse_lockfile(reqs["Y"], "Y"), parse_lockfile(paths["Y"], "Y")])
    ingest.ingest(s, [parse_lockfile(paths["X"], "X", None, "linux"), parse_lockfile(paths["Y"], "Y")])  # rescan both in one call
    n = lambda p: s.run("MATCH (:Project {name: $p})-[:DIRECT]->(k:Package {name: 'pillow'}) RETURN count(k) AS n", {"p": p})[0]["n"]
    assert n("X") == 0 and n("Y") == 1  # Y has no target, so its sibling must not inherit X's linux


def test_truncation_hint_names_only_arguments_the_tool_takes():
    from relate_blast import mcp_server
    rows = list(range(500))
    assert "min_severity" in mcp_server._cap(rows)["hint"]
    assert "min_severity" not in mcp_server._cap(rows, narrow="the command line lists them all")["hint"]


def test_equivalent_pypi_pins_are_one_shared_package_and_one_fix_step(tmp_path):
    s = Store(":memory:")
    ingest.scan_paths(s, [_reqs(tmp_path, "a", "PyYAML==5.3\n")], project="a")
    ingest.scan_paths(s, [_reqs(tmp_path, "b", "pyyaml==5.3.0\n")], project="b")
    advisories.load_records(s, [{"id": "GHSA-yaml", "aliases": [], "ecosystem": "PyPI", "package": "pyyaml", "severity": "HIGH",
                                 "summary": "bad", "ranges": [{"introduced": "0", "fixed": "5.4"}], "versions": []}], [])
    sh = analysis.shared_exposure(s)
    assert len(sh) == 1 and sh[0]["projects"] == ["a", "b"]
    steps = analysis.fix_plan(s)["steps"]
    assert len(steps) == 1 and steps[0]["projects"] == ["a", "b"]


def test_poetry_legacy_dev_dependencies_are_roots(tmp_path):
    db = _feed(tmp_path, ["PyPI:pillow@9.5.0"])
    lock = '[[package]]\nname = "pillow"\nversion = "9.5.0"\n[[package]]\nname = "six"\nversion = "1.0"\n'
    old = _poetry(tmp_path, "o", ["six"], lock)
    new = _poetry(tmp_path, "n", ["six"], lock)
    open(new.replace("poetry.lock", "pyproject.toml"), "a").write('[tool.poetry.dev-dependencies]\npillow = "9.5.0"\n')
    assert _diff_code(db, old, new) == 1


def test_uv_root_dependency_moved_from_extra_to_default_is_inconclusive(tmp_path):
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0"])
    pil = '[[package]]\nname = "pillow"\nversion = "9.5.0"\nsource = { registry = "x" }\n'
    head = 'version = 1\n[[package]]\nname = "app"\nversion = "0.1"\nsource = { virtual = "." }\n'
    paths = []
    for n, root in (("o", '[package.optional-dependencies]\nfast = [{ name = "pillow" }]\n'), ("n", 'dependencies = [{ name = "pillow" }]\n')):
        (tmp_path / n).mkdir()
        (tmp_path / n / "uv.lock").write_text(head + root + pil)
        paths.append(str(tmp_path / n / "uv.lock"))
    assert _diff_code(db, *paths) == 2
    assert _diff_code(db, paths[0], paths[0]) == 0


def test_scan_of_an_npm_workspace_warns_that_the_graph_is_incomplete(tmp_path, capsys):
    from relate_blast import cli
    p = _write_json(tmp_path, "ws", "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["pkgs/*"]}, "node_modules/m": {"resolved": "pkgs/m", "link": True}, "pkgs/m": {"version": "1.0.0"}}})
    r = ingest.scan_paths(Store(":memory:"), [os.path.dirname(p)])
    assert r["incomplete"] and "workspaces" in r["incomplete"][0]
    cli.main(["--db", str(tmp_path / "s.rl"), "scan", os.path.dirname(p)])
    assert "incomplete graph" in capsys.readouterr().err


def test_unreadable_new_line_confirms_no_removal(tmp_path, capsys):
    db = _feed(tmp_path, ["PyPI:foo@1"], pkgs=("foo",))
    old = _reqs(tmp_path, "o", "foo==1\n")
    new = _reqs(tmp_path, "n", "foo>=1\n")
    assert _diff_code(db, old, new) == 2
    out = capsys.readouterr().out
    assert "  - " not in out and "not reliable" in out


def test_requirements_marker_widened_to_an_older_python_is_inconclusive(tmp_path):
    db = _feed(tmp_path, ["PyPI:foo@1"], pkgs=("foo",))
    old = _reqs(tmp_path, "o", "foo==1 ; python_version == '3.12'\n")
    new = _reqs(tmp_path, "n", "foo==1 ; python_version == '3.12' or python_version == '3.7'\n")
    assert _diff_code(db, old, new) == 2
    assert _diff_code(db, old, old) == 0


def test_cargo_local_crate_chain_is_disclosed(tmp_path):
    (tmp_path / "Cargo.lock").write_text('version = 3\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["helper"]\n'
        '[[package]]\nname = "helper"\nversion = "0.1.0"\ndependencies = ["serde 1.0.0"]\n'
        '[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+x"\n')
    assert "local crates" in parse_lockfile(str(tmp_path / "Cargo.lock")).unsupported


def test_exposure_and_fix_refuse_a_missing_store_and_a_missing_feed(tmp_path, capsys):
    from relate_blast import cli
    for cmd in ("exposure", "fix"):
        db = str(tmp_path / f"{cmd}.rl")
        with pytest.raises(SystemExit) as e:
            cli.main(["--db", db, cmd])
        assert e.value.code == 2 and not os.path.exists(db)
    ingest.scan_paths(Store(str(tmp_path / "nofeed.rl")), [_reqs(tmp_path, "a", "foo==1\n")])
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", str(tmp_path / "nofeed.rl"), "fix"])
    assert e.value.code == 2 and "no advisory feed" in capsys.readouterr().err


def test_gate_reads_records_and_coverage_in_one_snapshot(tmp_path, monkeypatch):
    from relate_blast import cli
    db = _feed(tmp_path, ["PyPI:foo@1"], pkgs=("foo",))
    old, new = _reqs(tmp_path, "o", "foo==1\n"), _reqs(tmp_path, "n", "foo==1\n")
    inside, seen = [0], []
    snap = Store.snapshot
    from contextlib import contextmanager

    @contextmanager
    def counting(self):
        inside[0] += 1
        with snap(self):
            yield
        inside[0] -= 1
    monkeypatch.setattr(Store, "snapshot", counting)
    for name in ("export_records", "queried"):
        orig = getattr(advisories, name)
        monkeypatch.setattr(advisories, name, lambda s, _o=orig, _n=name: (seen.append((_n, inside[0])), _o(s))[1])
    try:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new"])
    except SystemExit:
        pass
    assert ("export_records", 1) in seen and ("queried", 1) in seen


def test_viewer_says_the_drill_ignores_the_project_filter(tiny):
    assert "not only app" in viz.build(tiny, project="app")
    assert "not only" not in viz.build(tiny)


def _npm_feed(tmp_path):
    db = str(tmp_path / "npm.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-t", "aliases": [], "ecosystem": "npm", "package": "foo", "severity": "HIGH", "summary": "x",
                                         "ranges": [{"introduced": "0", "fixed": "9"}], "versions": []}], ["npm:foo@1.0.0", "npm:bar@1.0.0"])
    return db


def test_npm_affected_pin_moved_from_dev_to_production_is_inconclusive(tmp_path):
    db = _npm_feed(tmp_path)
    mk = lambda n, role: _write_json(tmp_path, n, "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": {role: {"foo": "1.0.0"}}, "node_modules/foo": {"version": "1.0.0"}}})
    assert _diff_code(db, mk("o", "devDependencies"), mk("n", "dependencies")) == 2


def test_npm_new_clean_dependency_passes(tmp_path):
    db = _npm_feed(tmp_path)
    old = _write_json(tmp_path, "o", "package-lock.json", {"lockfileVersion": 3, "packages": {"": {"devDependencies": {"foo": "1.0.0"}}, "node_modules/foo": {"version": "1.0.0"}}})
    new = _write_json(tmp_path, "n", "package-lock.json", {"lockfileVersion": 3, "packages": {"": {"devDependencies": {"foo": "1.0.0"}, "dependencies": {"bar": "1.0.0"}},
                      "node_modules/foo": {"version": "1.0.0"}, "node_modules/bar": {"version": "1.0.0"}}})
    assert _diff_code(db, old, new) == 0


def _uv_lock(tmp_path, n, root, rest=""):
    (tmp_path / n).mkdir()
    (tmp_path / n / "uv.lock").write_text('version = 1\n[[package]]\nname = "app"\nversion = "0.1"\nsource = { virtual = "." }\n' + root + rest)
    return str(tmp_path / n / "uv.lock")


_SIX = '[[package]]\nname = "six"\nversion = "1.0"\nsource = { registry = "x" }\n'
_PIL = '[[package]]\nname = "pillow"\nversion = "9.5.0"\nsource = { registry = "x" }\n'


def test_uv_extra_that_pulls_an_affected_package_into_production_is_inconclusive(tmp_path):
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0", "PyPI:six@1.0"])
    six = '[[package]]\nname = "six"\nversion = "1.0"\nsource = { registry = "x" }\n[package.optional-dependencies]\nimg = [{ name = "pillow" }]\n'
    dev = '[package.dev-dependencies]\ndev = [{ name = "pillow" }]\n'
    old = _uv_lock(tmp_path, "o", 'dependencies = [{ name = "six" }]\n' + dev, six + _PIL)
    new = _uv_lock(tmp_path, "n", 'dependencies = [{ name = "six", extra = ["img"] }]\n' + dev, six + _PIL)
    assert _diff_code(db, old, new) == 2


def test_uv_workspace_member_dependencies_are_in_the_graph(tmp_path):
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0", "PyPI:six@1.0"])
    member = '[[package]]\nname = "m"\nversion = "0.1"\nsource = {{ editable = "packages/m" }}\ndependencies = [{}]\n'
    old = _uv_lock(tmp_path, "o", 'dependencies = [{ name = "six" }]\n', _SIX + member.format('{ name = "six" }'))
    new = _uv_lock(tmp_path, "n", 'dependencies = [{ name = "six" }]\n', _SIX + _PIL + member.format('{ name = "pillow" }'))
    assert _diff_code(db, old, new) == 1


def test_uv_and_poetry_new_clean_root_dependency_passes(tmp_path):
    db = _asked_feed(tmp_path, ["PyPI:pillow@9.5.0", "PyPI:six@1.0"])
    old = _uv_lock(tmp_path, "o", 'dependencies = [{ name = "pillow" }]\n', _PIL)
    new = _uv_lock(tmp_path, "n", 'dependencies = [{ name = "pillow" }, { name = "six" }]\n', _PIL + _SIX)
    assert _diff_code(db, old, new) == 0
    assert _diff_code(db, _poetry(tmp_path, "po", ["pillow"]), _poetry(tmp_path, "pn", ["pillow", "six"])) == 0


def test_incomplete_scan_is_reported_by_later_reads(tmp_path, capsys):
    import asyncio
    from relate_blast import cli
    from relate_blast.mcp_server import make_server
    p = _write_json(tmp_path, "ws", "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["pkgs/*"], "dependencies": {"foo": "1.0.0"}}, "node_modules/foo": {"version": "1.0.0"},
        "node_modules/m": {"resolved": "pkgs/m", "link": True}, "pkgs/m": {"version": "1.0.0"}}})
    db = str(tmp_path / "s.rl")
    cli.main(["--db", db, "scan", os.path.dirname(p)])
    capsys.readouterr()
    cli.main(["--db", db, "drill", "npm:foo"])
    assert "incomplete" in capsys.readouterr().err
    out = json.dumps(asyncio.run(make_server(db, read_only=True).call_tool("incident_drill", {"package": "npm:foo"})), default=str)
    assert "workspaces" in out


def test_equivalent_pypi_versions_are_one_version_in_drill_exposure_and_plan(tmp_path):
    from relate_blast import reach
    s = Store(":memory:")
    ingest.scan_paths(s, [_reqs(tmp_path, "a", "PyYAML==5.3\n")], project="a")
    ingest.scan_paths(s, [_reqs(tmp_path, "b", "pyyaml==5.3.0\n")], project="b")
    assert reach.drill(s, "pyyaml@5.3")["total_projects"] == 2
    assert {w["project"] for w in analysis.why(s, "pyyaml@5.3")} == {"a", "b"}
    ingest.scan_paths(s, [_reqs(tmp_path, "c1", "PyYAML==5.3\n"), _reqs(tmp_path, "c2", "pyyaml==5.3.0\n")], project="c")
    advisories.load_records(s, [{"id": "GHSA-yaml", "aliases": [], "ecosystem": "PyPI", "package": "pyyaml", "severity": "HIGH",
                                 "summary": "bad", "ranges": [{"introduced": "0", "fixed": "5.4"}], "versions": []}], [])
    rows = analysis.summarize(analysis.exposure(s, "c"))
    assert len(rows) == analysis.fix_plan(s, "c")["exposed_items"] == 1


def test_exposure_refuses_a_store_with_no_feed(tmp_path):
    from relate_blast import cli
    ingest.scan_paths(Store(str(tmp_path / "nofeed.rl")), [_reqs(tmp_path, "a", "foo==1\n")])
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", str(tmp_path / "nofeed.rl"), "exposure", "--json"])
    assert e.value.code == 2


def test_bump_verdict_reads_records_and_coverage_in_one_snapshot(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from relate_blast import gate
    db = _feed(tmp_path, ["PyPI:foo@20"], pkgs=("foo",))
    ingest.scan_paths(Store(db), [_reqs(tmp_path, "a", "foo==1\n")], project="a")
    inside, seen, snap = [0], [], Store.snapshot

    @contextmanager
    def counting(self):
        inside[0] += 1
        with snap(self):
            yield
        inside[0] -= 1
    monkeypatch.setattr(Store, "snapshot", counting)
    for name in ("export_records", "queried"):
        orig = getattr(advisories, name)
        monkeypatch.setattr(advisories, name, lambda s, _o=orig, _n=name: (seen.append((_n, inside[0] > 0)), _o(s))[1])
    assert gate.bump_verdict(Store(db), "a", "foo@20")["verdict"] == "pass"
    assert seen and all(ok for _, ok in seen)


def test_prod_only_keeps_a_finding_with_any_production_path_and_drops_dev_only_ones():
    from relate_blast.parsers import Lock, pid
    s = Store(":memory:")
    lk = Lock("app", "npm", "x/package-lock.json")
    for n in ("tool", "lib", "c", "d"):
        lk.packages[pid("npm", n, "1.0.0")] = (n, "1.0.0")
    P = lambda n: pid("npm", n, "1.0.0")
    lk.edges |= {(P("tool"), P("c")), (P("lib"), P("c")), (P("tool"), P("d"))}
    lk.direct = {P("tool"): True, P("lib"): False}  # c: dev and production paths; d: dev only
    ingest.ingest(s, [lk])
    advisories.load_records(s, [{"id": f"GHSA-{n}", "aliases": [], "ecosystem": "npm", "package": n, "severity": "HIGH", "summary": n,
                                 "ranges": [{"introduced": "0", "fixed": "2.0.0"}], "versions": []} for n in ("c", "d")])
    every = {r["advisory"]: r for r in analysis.summarize(analysis.exposure(s))}
    assert not every["GHSA-c"]["dev"] and every["GHSA-d"]["dev"]
    prod = analysis.summarize(analysis.exposure(s, prod_only=True))
    assert [(r["advisory"], r["paths"], r["chains"]) for r in prod] == [("GHSA-c", 1, [[P("lib"), P("c")]])]
    plan = analysis.fix_plan(s, prod_only=True)
    assert plan["exposed_items"] == 1 and [st["package"] for st in plan["steps"]] == [P("c")]


def test_prod_only_on_the_demo_store(demo_store):
    every = analysis.summarize(analysis.exposure(demo_store))
    prod = analysis.summarize(analysis.exposure(demo_store, prod_only=True))
    assert len(prod) == sum(1 for r in every if not r["dev"]) < len(every)
    assert {r["project"] for r in prod if r["package"] == "npm:lodash@4.17.15"} == {"admin-portal", "legacy-build", "webshop"}
    assert not any(st["package"].startswith("npm:webpack-dev-server@") for st in analysis.fix_plan(demo_store, prod_only=True)["steps"])


def test_uv_extra_is_production_and_dev_group_is_dev(tmp_path):
    lock = parse_lockfile(_uv_lock(tmp_path, "u", '[package.optional-dependencies]\nimg = [{ name = "pillow" }]\n[package.dev-dependencies]\ndev = [{ name = "six" }]\n', _SIX + _PIL))
    assert lock.direct == {"PyPI:pillow@9.5.0": False, "PyPI:six@1.0": True}


def _witness_store(child_bad=False, asked_all=True):
    from relate_blast.parsers import Lock, pid
    s = Store(":memory:")
    app, sib = Lock("app", "npm", "a/package-lock.json"), Lock("sib", "npm", "b/package-lock.json")
    app.packages[pid("npm", "c", "1.1.0")] = ("c", "1.1.0")
    app.direct = {pid("npm", "c", "1.1.0"): False}
    for n, v in (("c", "1.3.0"), ("e", "1.0.0")):
        sib.packages[pid("npm", n, v)] = (n, v)
    sib.edges.add((pid("npm", "c", "1.3.0"), pid("npm", "e", "1.0.0")))
    sib.direct = {pid("npm", "c", "1.3.0"): False}
    ingest.ingest(s, [app, sib])
    recs = [{"id": "GHSA-c", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH", "summary": "c",
             "ranges": [{"introduced": "0", "fixed": "1.2.0"}], "versions": []}]
    if child_bad:
        recs.append({**recs[0], "id": "GHSA-e", "package": "e", "ranges": [{"introduced": "0", "fixed": "2.0.0"}]})
    asked = ["npm:c@1.1.0", "npm:c@1.3.0"] + (["npm:e@1.0.0"] if asked_all else [])
    advisories.load_records(s, recs, asked)
    return s


def test_fix_step_names_a_sibling_that_already_resolves_a_clean_newer_version():
    step = analysis.fix_plan(_witness_store(), project="app")["steps"][0]
    assert step["package"] == "npm:c@1.1.0" and step["upgrade_to"] == "1.2.0"
    assert step["witness"] == {"project": "sib", "package": "npm:c@1.3.0", "dependencies": 1}
    # no witness when a package under the newer version is affected, or was never checked against the feed
    assert analysis.fix_plan(_witness_store(child_bad=True), project="app")["steps"][0]["witness"] is None
    assert analysis.fix_plan(_witness_store(asked_all=False), project="app")["steps"][0]["witness"] is None


def test_normalize_skips_per_package_rustsec_notice():
    from relate_blast.advisories import normalize
    v = {"id": "RUSTSEC-X", "affected": [{"package": {"ecosystem": "crates.io", "name": "chrono"},
         "database_specific": {"informational": "unmaintained"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}
    assert normalize(v) == []


def test_sync_add_merges_into_the_feed_stored_at_write_time(tiny):
    """diff --sync must not drop advisories a concurrent refresh loaded after diff read the feed."""
    adv = lambda i, pkg: {"id": i, "aliases": [], "ecosystem": "npm", "package": pkg, "severity": "HIGH", "summary": "",
                          "ranges": [{"introduced": "0", "fixed": "9.0.0"}], "versions": []}
    advisories.load_records(tiny, [], [])
    stale = advisories.export_records(tiny)  # what diff read before the refresh
    advisories.load_records(tiny, [adv("REFRESHED", "c")], ["npm:c@1.1.0"])  # the concurrent refresh
    advisories.merge_records(tiny, stale + [adv("SYNCED", "e")], ["npm:e@1.0.0"])
    assert {r["id"] for r in advisories.export_records(tiny)} == {"REFRESHED", "SYNCED"}
    assert {"npm:c@1.1.0", "npm:e@1.0.0"} <= advisories.queried(tiny)


@pytest.mark.parametrize("body", ['{"lockfileVersion": 3, "packages": {}}', "[]", "not json {"])
def test_diff_and_gate_refuse_a_malformed_npm_candidate(tmp_path, capsys, body):
    """An empty packages map, a non-object, or non-JSON is bad input: exit 2 with one line, never a pass or a traceback."""
    from relate_blast import cli, gate
    db = str(tmp_path / "feed.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-test-lodash", "aliases": [], "ecosystem": "npm", "package": "lodash",
                                         "severity": "HIGH", "summary": "bad", "ranges": [{"introduced": "0", "fixed": "4.18.0"}], "versions": []}],
                             ["npm:lodash@4.17.15"])
    old = _npm_lock(tmp_path / "old", {"lodash": "4.17.15"})
    (tmp_path / "new").mkdir()
    (tmp_path / "new" / "package-lock.json").write_text(body)
    new = str(tmp_path / "new" / "package-lock.json")
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new"])
    err = capsys.readouterr().err
    assert e.value.code == 2 and "not a valid package-lock.json" in err and "Traceback" not in err and len(err.strip().splitlines()) == 1
    s = Store(db)
    ingest.scan_paths(s, [str(tmp_path / "old")], project="app")
    v = gate.lockfile_verdict(s, "app", new)
    assert v["verdict"] == "inconclusive" and "not a valid package-lock.json" in v["reason"]


@pytest.mark.parametrize("fname,body", [("uv.lock", "version = 1\n"), ("Cargo.lock", "version = 4\n"), ("poetry.lock", "package = 3\n"),
                                        ("Cargo.lock", "[[package]]\nversion = \"1\"\n"), ("uv.lock", "not = toml = ["), ("requirements.txt", b"\xff\xfe\x00")])
def test_parser_refuses_malformed_lockfiles(tmp_path, fname, body):
    p = tmp_path / fname
    p.write_bytes(body) if isinstance(body, bytes) else p.write_text(body)
    with pytest.raises(ValueError, match=f"not a valid {fname}"):
        parse_lockfile(str(p))


def test_diff_with_a_valid_but_empty_candidate_is_inconclusive(tmp_path):
    """A lockfile with only the root entry is legitimate, but dropping every dependency is not a clean pass."""
    from relate_blast import cli
    db = str(tmp_path / "feed.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-test-lodash", "aliases": [], "ecosystem": "npm", "package": "lodash",
                                         "severity": "HIGH", "summary": "bad", "ranges": [{"introduced": "0", "fixed": "4.18.0"}], "versions": []}],
                             ["npm:lodash@4.17.15"])
    old = _npm_lock(tmp_path / "old", {"lodash": "4.17.15"})
    new = _write_json(tmp_path, "new", "package-lock.json", {"lockfileVersion": 3, "packages": {"": {"name": "x"}}})
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", old, new, "--fail-on-new"])
    assert e.value.code == 2


_CARGO_OK = '[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["smallvec"]\n[[package]]\nname = "smallvec"\nversion = "1.0.0"\nsource = "registry+x"\n'
_NPM_OK = json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {"lodash": "4.17.15"}}, "node_modules/lodash": {"version": "4.17.15"}}})
_UV_HEAD = 'version = 1\n[[package]]\nname = "app"\nversion = "0.1"\nsource = { virtual = "." }\ndependencies = [{ name = "pillow" }]\n'


@pytest.mark.parametrize("fname,old,new,says", [
    ("package-lock.json", _NPM_OK, json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {"lodash": "4.17.15"}}, "node_modules/lodash": {}}}), "not a valid package-lock.json"),
    ("package-lock.json", _NPM_OK, json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": ["lodash"]}, "node_modules/lodash": {"version": "4.17.15"}}}), "not a valid package-lock.json"),
    ("uv.lock", _UV_HEAD + _PIL, _UV_HEAD + '[[package]]\nname = "pillow"\nsource = { registry = "x" }\n', "not a valid uv.lock"),
    ("uv.lock", _UV_HEAD + _PIL, _UV_HEAD + '[[package]]\nname = "pillow"\nversion = 9\nsource = { registry = "x" }\n', "not a valid uv.lock"),
    ("Cargo.lock", _CARGO_OK, _CARGO_OK.replace('dependencies = ["smallvec"]', 'dependencies = "smallvec"'), "not a valid Cargo.lock"),
    ("Cargo.lock", _CARGO_OK, _CARGO_OK.replace('version = "1.0.0"\n', ''), "not a valid Cargo.lock"),
    ("poetry.lock", '[[package]]\nname = "pillow"\nversion = "9.5.0"\n' + _POETRY_META, '[[package]]\nname = "six"\nversion = "1.0"\n', "not a valid poetry.lock"),
    ("package-lock.json", _NPM_OK, json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {"lodash": "4.17.15"}}}}), "incomplete lockfile"),
    ("package-lock.json", _NPM_OK, json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "1"}}, "node_modules/a": {"version": "1.0.0", "dependencies": {"lodash": "4"}}}}), "incomplete lockfile"),
    ("uv.lock", _UV_HEAD + _PIL, _UV_HEAD, "incomplete lockfile"),
    ("Cargo.lock", _CARGO_OK, _CARGO_OK.split("[[package]]\nname = \"smallvec\"")[0], "incomplete lockfile"),
    ("poetry.lock", '[[package]]\nname = "pillow"\nversion = "9.5.0"\n' + _POETRY_META,
     '[[package]]\nname = "six"\nversion = "1.0"\n[package.dependencies]\npillow = "*"\n' + _POETRY_META, "incomplete lockfile"),
    ("requirements.txt", "pillow==9.5.0\n", "six==1.0\n--frobnicate\n", "not checked"),
    ("requirements.txt", "pillow==9.5.0\n", "six==1.0\npillow>=10\n", "not checked"),
    ("requirements.txt", "pillow==9.5.0\n", "six==1.0\n-r missing.txt\n", "cannot read"),
])
def test_malformed_or_incomplete_candidate_never_reads_as_resolved(tmp_path, capsys, fname, old, new, says):
    """A candidate Blast cannot fully read: diff exits 2 and the gate says inconclusive, never a pass, a resolved count or a crash."""
    from relate_blast import cli, gate
    db = str(tmp_path / "feed.rl")
    adv = lambda eco, pkg, fixed: {"id": f"GHSA-{pkg}", "aliases": [], "ecosystem": eco, "package": pkg, "severity": "HIGH",
                                   "summary": "bad", "ranges": [{"introduced": "0", "fixed": fixed}], "versions": []}
    advisories.load_records(Store(db), [adv("npm", "lodash", "4.18.0"), adv("PyPI", "pillow", "10"), adv("crates.io", "smallvec", "9.0.0")],
                            ["npm:lodash@4.17.15", "PyPI:pillow@9.5.0", "PyPI:six@1.0", "crates.io:smallvec@1.0.0"])
    for d, body in (("old", old), ("new", new)):
        (tmp_path / d).mkdir()
        (tmp_path / d / fname).write_text(body)
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "diff", str(tmp_path / "old" / fname), str(tmp_path / "new" / fname), "--fail-on-new"])
    out, err = capsys.readouterr()
    assert e.value.code == 2 and says in err and "Traceback" not in err and "resolved: 1" not in out
    s = Store(db)
    ingest.scan_paths(s, [str(tmp_path / "old")], project="app")
    v = gate.lockfile_verdict(s, "app", str(tmp_path / "new" / fname))
    assert v["verdict"] == "inconclusive" and "resolved" not in v and says in v["reason"]


def test_requirements_options_that_only_pick_an_index_are_read(tmp_path):
    p = tmp_path / "requirements.txt"
    p.write_text("--index-url https://x/simple\n--extra-index-url=https://y\n--pre\n-c c.txt\nsix==1.0\n--frobnicate\n-e ./local\n")
    (tmp_path / "c.txt").write_text("")
    assert parse_lockfile(str(p)).skipped == ["--frobnicate", "-e ./local"]


def test_optional_dependencies_may_be_missing_from_a_lockfile(tmp_path):
    """npm leaves out optional deps for other platforms and peers under --legacy-peer-deps; Poetry leaves out extras-only deps."""
    npm = _write_json(tmp_path, "npm", "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1"}, "optionalDependencies": {"fsevents": "2"}},
        "node_modules/a": {"version": "1.0.0", "peerDependencies": {"react": "18"}, "optionalDependencies": {"esbuild-win32": "1"}}}})
    assert set(parse_lockfile(npm).packages) == {"npm:a@1.0.0"}
    (tmp_path / "poetry.lock").write_text('[[package]]\nname = "six"\nversion = "1.0"\n[package.dependencies]\n'
                                          'pillow = {version = "*", optional = true}\nfoo = {version = "*", markers = "python_version < \'3\'"}\n' + _POETRY_META)
    assert set(parse_lockfile(str(tmp_path / "poetry.lock")).packages) == {"PyPI:six@1.0"}


def test_gate_is_inconclusive_when_the_baseline_cannot_be_decoded(tmp_path):
    """Hashing the baseline reads its -c file as text: an undecodable one is inconclusive, not a crash."""
    from relate_blast import gate
    db = str(tmp_path / "feed.rl")
    advisories.load_records(Store(db), [{"id": "GHSA-pil", "aliases": [], "ecosystem": "PyPI", "package": "pillow", "severity": "HIGH",
                                         "summary": "bad", "ranges": [{"introduced": "0", "fixed": "10"}], "versions": []}], ["PyPI:pillow@9.5.0"])
    (tmp_path / "old").mkdir()
    (tmp_path / "old" / "requirements.txt").write_text("-c c.txt\npillow==9.5.0\n")
    (tmp_path / "old" / "c.txt").write_text("")
    (tmp_path / "new").mkdir()
    (tmp_path / "new" / "requirements.txt").write_text("pillow==10.0.0\n")
    s = Store(db)
    ingest.scan_paths(s, [str(tmp_path / "old")], project="app")
    (tmp_path / "old" / "c.txt").write_bytes(b"\xff\xfe\x00")
    v = gate.lockfile_verdict(s, "app", str(tmp_path / "new" / "requirements.txt"))
    assert v["verdict"] == "inconclusive" and "could not be read" in v["reason"]
