import os

import pytest

from relate_blast import advisories, ingest
from relate_blast.store import Store

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(ROOT, "examples")
SNAPSHOT = os.path.join(ROOT, "data", "osv-snapshot.json")


@pytest.fixture(scope="session")
def demo_store():
    s = Store(":memory:")
    ingest.scan_paths(s, [EXAMPLES])
    advisories.load_file(s, SNAPSHOT)
    return s


@pytest.fixture()
def tiny():
    """app -> a -> b -> c(vulnerable <1.2.0);  app -> d -> c;  other -> e (clean)."""
    from relate_blast.parsers import Lock, pid

    s = Store(":memory:")
    lk = Lock("app", "npm", "x/package-lock.json")
    for n, v in [("a", "1.0.0"), ("b", "1.0.0"), ("c", "1.1.0"), ("d", "2.0.0")]:
        lk.packages[pid("npm", n, v)] = (n, v)
    P = lambda n: next(i for i in lk.packages if f":{n}@" in i)
    lk.edges |= {(P("a"), P("b")), (P("b"), P("c")), (P("d"), P("c"))}
    lk.direct = {P("a"): False, P("d"): False}
    lk2 = Lock("other", "npm", "y/package-lock.json")
    lk2.packages[pid("npm", "e", "1.0.0")] = ("e", "1.0.0")
    lk2.direct = {pid("npm", "e", "1.0.0"): False}
    ingest.ingest(s, [lk, lk2])
    advisories.load_records(
        s,
        [{"id": "GHSA-test-0001", "aliases": [], "ecosystem": "npm", "package": "c", "severity": "HIGH",
          "summary": "c is bad", "ranges": [{"introduced": "0", "fixed": "1.2.0"}], "versions": []}],
    )
    return s
