# Advisory data notice

`osv-snapshot.json` and the advisory nodes in `blast.rl` are derived from advisories published through [OSV.dev](https://osv.dev), snapshot 2026-11-29. The MIT licence in `LICENSE` covers Blast's own code only, not this data.

| Source | Records in the snapshot | Licence |
|---|---|---|
| [GitHub Advisory Database](https://github.com/github/advisory-database) (GHSA) | 224 | CC-BY-4.0 |
| [PyPA Advisory Database](https://github.com/pypa/advisory-database) (PYSEC) | 1 (PYSEC-2023-175, pillow) | CC-BY-4.0 (the repository's LICENSE file) |
| [RustSec Advisory Database](https://github.com/rustsec/advisory-db) (RUSTSEC) | 1 (RUSTSEC-2020-0159, chrono) | CC0-1.0 (repository default; this advisory sets no other licence) |

Changes made to the records (`src/relate_blast/advisories.py`):

- Each OSV record is flattened to one record per affected package, keeping its id, aliases, severity, summary, version ranges (`introduced`, `fixed`, `last_affected`, `limit`) and explicit version lists. Other fields (details, references, credits) are dropped.
- RustSec records marked informational (unmaintained crates and similar notices) are skipped.
- Records for the same package that share an id or alias (a GHSA and its PYSEC or CVE twin) are merged into one record under the best-known id; their ranges and version lists are unioned, and the other ids are kept as aliases.
- Records are matched to the package versions found in the example lockfiles, so the snapshot covers those packages only.

For the original records and their full text, follow the links above or `https://api.osv.dev/v1/vulns/<id>`.
