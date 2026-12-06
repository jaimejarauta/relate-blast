"""Tiny version comparator good enough for npm semver, PEP 440 and Cargo semver.

It is deliberately not a full implementation of any of them: numeric release
segments compare numerically, pre-releases (``-rc.1``, ``rc1``, ``b2``) sort
before the release, ``.postN`` sorts after it, build metadata (``+x``) is ignored.
"""

from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

_REL = re.compile(r"^[vV=]?\s*(?:(\d+)!)?(\d+(?:\.\d+)*)(.*)$")


def _tokens(rest: str):
    """Pre-release tail -> comparable tokens: numbers compare numerically, below text."""
    return tuple((0, int(t), "") if t.isdigit() else (1, 0, t.lower()) for t in re.findall(r"\d+|[A-Za-z]+", rest))


def vkey(version: str, eco: str | None = None):
    """Sort key. PyPI versions go through ``packaging`` (real PEP 440 order); the rest use the simple semver-like key."""
    if eco == "PyPI":
        try:
            return (1, Version(version.strip()))
        except InvalidVersion:
            return (0, _vkey(version))
    return _vkey(version)


def _vkey(version: str):
    m = _REL.match(version.strip())
    if not m:
        return (0, (0,), (0, ()))
    epoch = int(m.group(1) or 0)
    nums = [int(x) for x in m.group(2).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    rest = m.group(3).split("+", 1)[0].lstrip("-._ ")
    if not rest:
        phase = (1, ())
    elif rest.lower().startswith("post"):
        phase = (2, _tokens(rest))
    else:
        phase = (0, _tokens(rest))
    return (epoch, tuple(nums), phase)


def cmp(a: str, b: str, eco: str | None = None) -> int:
    ka, kb = vkey(a, eco), vkey(b, eco)
    return (ka > kb) - (ka < kb)


def in_ranges(version: str, ranges: list[dict], versions: list[str] | None = None, eco: str | None = None) -> str | None:
    """OSV-style range check.

    ``ranges`` is a list of intervals ``{"introduced": v, "fixed": v | "last_affected": v | "limit": v}``.
    Returns ``""`` if affected and no fix is known, the fixed version of the matching
    interval if affected, or ``None`` if not affected.
    """
    if versions and (version in versions or (eco == "PyPI" and any(cmp(version, v, eco) == 0 for v in versions))):
        later = [r["fixed"] for r in ranges if r.get("fixed") and cmp(r["fixed"], version, eco) > 0]
        return min(later, key=lambda v: vkey(v, eco)) if later else ""
    for r in ranges:
        intro = r.get("introduced", "0")
        if intro not in ("0", "") and cmp(version, intro, eco) < 0:
            continue
        if r.get("limit") and cmp(version, r["limit"], eco) >= 0:
            continue
        if r.get("fixed"):
            if cmp(version, r["fixed"], eco) < 0:
                return r["fixed"]
        elif r.get("last_affected"):
            if cmp(version, r["last_affected"], eco) <= 0:
                return ""
        else:
            return ""
    return None
