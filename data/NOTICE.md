# Advisory data notice

`osv-snapshot.json` and the advisory nodes in `blast.rl` are derived from advisories published through [OSV.dev](https://osv.dev), snapshot 2026-11-29. The MIT licence in `LICENSE` covers Blast's own code only, not this data.

| Source | Records in the snapshot | Licence |
|---|---|---|
| [GitHub Advisory Database](https://github.com/github/advisory-database) (GHSA) | 224 | [CC-BY-4.0](https://github.com/github/advisory-database/blob/main/LICENSE.md) |
| [PyPA Advisory Database](https://github.com/pypa/advisory-database) (PYSEC) | 1 (PYSEC-2023-175, pillow) | [CC-BY-4.0](https://github.com/pypa/advisory-database/blob/main/LICENSE) (the repository's LICENSE file) |
| [RustSec Advisory Database](https://github.com/rustsec/advisory-db) (RUSTSEC) | 1 (RUSTSEC-2020-0159, chrono) | [CC0-1.0](https://github.com/rustsec/advisory-db/blob/main/LICENSES/CC0-1.0.txt) (repository default; this advisory sets no other licence) |

Changes made to the records (`src/relate_blast/advisories.py`):

- Each OSV record is flattened to one record per affected package, keeping its id, aliases, severity, summary, version ranges (`introduced`, `fixed`, `last_affected`, `limit`) and explicit version lists. Other fields (details, references, credits) are dropped.
- RustSec records marked informational (unmaintained crates and similar notices) are skipped.
- Records for the same package that share an id or alias (a GHSA and its PYSEC or CVE twin) are merged into one record under the best-known id; their ranges and version lists are unioned, and the other ids are kept as aliases.
- Records were queried for the package versions in two sets of lockfiles: the five demo projects in `examples/` and the hypothetical candidate lockfiles in `examples/candidates/` (used by `blast diff`). The snapshot covers those packages only.

Attribution (CC-BY-4.0, [terms](https://creativecommons.org/licenses/by/4.0/)): each record keeps its upstream id, and the original, with its author credits, is at `https://github.com/advisories/<GHSA id>`, `https://osv.dev/vulnerability/PYSEC-2023-175` or `https://osv.dev/vulnerability/RUSTSEC-2020-0159`; the OSV API serves any of them at `https://api.osv.dev/v1/vulns/<id>`. Blast changed the records as listed above.
