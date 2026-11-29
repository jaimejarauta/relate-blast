"""Tiny version comparator good enough for npm semver, PEP 440 and Cargo semver.

It is deliberately not a full implementation of any of them: numeric release
segments compare numerically, pre-releases (``-rc.1``, ``rc1``, ``b2``) sort
before the release, ``.postN`` sorts after it, build metadata (``+x``) is ignored.
"""

from __future__ import annotations

import re

_REL = re.compile(r"^[vV=]?\s*(\d+(?:\.\d+)*)(.*)$")


def vkey(version: str):
    m = _REL.match(version.strip())
    if not m:
        return ((0,), (0, version))
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    rest = m.group(2).split("+", 1)[0].lstrip("-._ ")
    if not rest:
        phase = (1, "")
    elif rest.lower().startswith("post"):
        phase = (2, rest.lower())
    else:
        phase = (0, rest.lower())
    return (tuple(nums), phase)


def cmp(a: str, b: str) -> int:
    ka, kb = vkey(a), vkey(b)
    return (ka > kb) - (ka < kb)


def in_ranges(version: str, ranges: list[dict], versions: list[str] | None = None) -> str | None:
    """OSV-style range check.

    ``ranges`` is a list of ``{"introduced": v, "fixed": v | "last_affected": v}``
    dicts (one per interval). Returns ``""`` if affected and no fix is known,
    the fixed version if affected, or ``None`` if not affected.
    """
    if versions and version in versions:
        fixes = [r["fixed"] for r in ranges if r.get("fixed")]
        return min(fixes, key=vkey) if fixes else ""
    for r in ranges:
        intro = r.get("introduced", "0")
        if intro not in ("0", "") and cmp(version, intro) < 0:
            continue
        if r.get("fixed"):
            if cmp(version, r["fixed"]) < 0:
                return r["fixed"]
        elif r.get("last_affected"):
            if cmp(version, r["last_affected"]) <= 0:
                return ""
        else:
            return ""
    return None
