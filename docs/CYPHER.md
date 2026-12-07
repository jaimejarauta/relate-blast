# The main Cypher Blast runs

`blast cypher` prints the seven main traversal and lookup queries. Exposure, the fix plan and the viewer walk backwards from each advisory, so the search starts at a few nodes rather than the whole graph. Each dependency edge carries its project, so one project's `node_modules` tree cannot leak into another.

```cypher
MATCH (a:Advisory)-[x:AFFECTS]->(v:Package)<-[dr:DIRECT]-(pr:Project)
WHERE $project IS NULL OR pr.name = $project
RETURN pr.name AS project, a.id AS advisory, a.severity AS severity, a.summary AS summary,
       x.fixed AS fixed, v.id AS package, dr.dev AS dev, [pr.name, v.id, a.id] AS chain
UNION ALL
MATCH (a:Advisory)-[x:AFFECTS]->(v:Package)<-[e:DEPENDS_ON]-(w:Package)
MATCH path = (w)<-[:DEPENDS_ON*0..63 {project: e.project}]-(d:Package)<-[dr:DIRECT]-(pr:Project {name: e.project})
WHERE $project IS NULL OR pr.name = $project
RETURN pr.name AS project, a.id AS advisory, a.severity AS severity, a.summary AS summary,
       x.fixed AS fixed, v.id AS package, dr.dev AS dev,
       [n IN reverse(nodes(path)) | coalesce(n.id, n.name)] + [v.id, a.id] AS chain
```

The first hop below the vulnerable package fixes the project. Every further hop must carry that project's name, so a chain that several projects share is walked once per project and not once per combination of projects.

Shared exposure (`blast shared`, MCP `shared_exposure`) uses the same two-part walk, then groups by package version:

```cypher
CALL {
  MATCH (a:Advisory)-[:AFFECTS]->(v:Package)<-[:DIRECT]-(pr:Project)
  RETURN v, pr, a
  UNION ALL
  MATCH (a:Advisory)-[:AFFECTS]->(v:Package)<-[e:DEPENDS_ON]-(w:Package)
  MATCH (w)<-[:DEPENDS_ON*0..63 {project: e.project}]-(d:Package)<-[:DIRECT]-(pr:Project {name: e.project})
  RETURN v, pr, a
}
RETURN v.ecosystem + ':' + v.name + '@' + v.version AS package, collect(DISTINCT pr.name) AS projects, collect(DISTINCT a.id) AS advisories
```

The incident drill asks Relate for one shortest chain per project with a Cypher 25 `SHORTEST` path pattern, so it never lists the many parallel paths through shared packages:

```cypher
MATCH (v:Package) WHERE v.id IN $ids
MATCH (pr:Project)
MATCH path = SHORTEST 1 (v)(()<-[e:DEPENDS_ON WHERE e.project = pr.name]-()){0,64}(:Package)<-[:DIRECT]-(pr)
RETURN pr.name AS project, v.id AS package, [n IN reverse(nodes(path)) WHERE n:Package | n.id] AS chain
```

`blast why` runs the exposure walk from a package instead of an advisory. `blast check` adds an `OPTIONAL MATCH` on the advisory and counts dependents with the same per-project walk.

`blast diff OLD NEW` parses two lockfiles into a throw-away in-memory Relate graph and runs the exposure query on it. It applies the same graph reasoning to a change that has not happened yet.

The upgrade plan is a greedy set cover: it repeatedly picks the package that clears the most remaining exposures, with severity as the weight. This is a heuristic, not a proven minimum. Whether a project can install a suggested version is not checked: in the demo, `pillow` 13.0.0 clears the loaded advisories, but `ml-api` pins an older Python, so it needs its own compatible update. A package counts for an exposure only if it sits on every returned path to it. Each target version is an exact release reported by an advisory. Blast re-checks it against every loaded advisory for that package, and skips or flags a version that another advisory reopens. It checks the named version only, not every later release.
