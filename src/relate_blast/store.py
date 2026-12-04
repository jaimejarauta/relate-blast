"""Relate-backed store. Every operation opens the single-file graph, works, closes.

Relate holds an exclusive lock on a store while it is open (one agent per process),
so several agents/CLIs share one ``.rl`` file by opening it only for the duration of
a call and retrying briefly when another process holds it.
"""

from __future__ import annotations

import os
import time
from contextlib import contextmanager

import relate

DEFAULT_DB = os.environ.get("BLAST_DB", "data/blast.rl")
LOCK_WAIT_S = 10.0

SCHEMA = [
    "CREATE INDEX FOR (n:Project) ON (n.name)",
    "CREATE INDEX FOR (n:Package) ON (n.id)",
    "CREATE INDEX FOR (n:Package) ON (n.name)",
    "CREATE INDEX FOR (n:Advisory) ON (n.key)",
    "CREATE INDEX FOR (n:Advisory) ON (n.id)",
]


@contextmanager
def transaction(db):
    """All statements inside commit together or not at all (Relate connections autocommit by default)."""
    db.autocommit = False
    try:
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.autocommit = True


class Store:
    def __init__(self, path: str = DEFAULT_DB):
        self.path = path
        self._shared = None
        self._mem = relate.connect(":memory:") if path == ":memory:" else None
        if self._mem is not None:
            self._init(self._mem)
        elif not os.path.exists(path):
            parent = os.path.dirname(os.path.abspath(path))
            os.makedirs(parent, exist_ok=True)
            with self.session(write=True):
                pass

    @staticmethod
    def _init(db) -> None:
        for stmt in SCHEMA:
            try:
                db.execute(stmt)
            except relate.RelateError:
                pass  # index already exists

    @contextmanager
    def session(self, write: bool = False):
        if self._mem is not None:
            yield self._mem
            return
        if self._shared is not None and not write:
            yield self._shared  # inside snapshot(): every read sees the same connection
            return
        deadline = time.monotonic() + LOCK_WAIT_S
        while True:
            try:
                db = relate.connect(self.path, read_only=not write)
                break
            except relate.OperationalError as e:
                if "locked" not in str(e) or time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        try:
            if write:
                self._init(db)
            yield db
        finally:
            db.close()

    @contextmanager
    def snapshot(self):
        """Run several reads on ONE connection so a concurrent feed refresh cannot mix snapshots."""
        if self._mem is not None or self._shared is not None:
            yield
            return
        with self.session() as db:
            self._shared = db
            try:
                yield
            finally:
                self._shared = None

    @property
    def enforces_read_only(self) -> bool:
        return self._mem is None

    def run(self, cypher: str, params: dict | None = None, write: bool = False) -> list[dict]:
        with self.session(write=write) as db:
            return list(db.execute(cypher, params or {}))

    def counts(self) -> dict:
        with self.session() as db:
            out = {}
            for label in ("Project", "Package", "Advisory"):
                out[label] = list(db.execute(f"MATCH (n:{label}) RETURN count(n) AS c"))[0]["c"]
            for rel in ("DIRECT", "DEPENDS_ON", "AFFECTS"):
                out[rel] = list(db.execute(f"MATCH ()-[r:{rel}]->() RETURN count(r) AS c"))[0]["c"]
            return out

