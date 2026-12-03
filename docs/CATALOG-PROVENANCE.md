# Catalog source provenance

The checked-in catalog is a versioned snapshot, not a live view of upstream
documentation or of whatever WaterWall binary happens to be installed.

## Immutable source snapshots

The authoritative source registry is [catalog/source-pins.json](../catalog/source-pins.json).
It records one provenance entry for each of the 96 node schemas and pins these
upstream revisions:

| Source purpose | Repository | Commit | Snapshot detail |
|---|---|---|---|
| Node references, all-nodes inventory and Core Settings docs | `radkesvat/WaterWall-Docs` | `1ce8d08171ffc73bb22db2988fb151a757b80e53` | All Nodes documentation version 157; Core Settings documentation version 165 |
| Node implementation source baseline | `radkesvat/WaterWall` | `9ed31cd11554fdef73b4198413da3baebc951a83` | Implementation snapshot used for the node schema set |
| Core Settings implementation baseline | `radkesvat/WaterWall` | `560377f5f07d4617e86f84649c04755edcd9f031` | WaterWall core 1.6.1 |

Each schema entry records its local schema path, official node-reference path,
the current inventory documentation version when available, documentation
commit, implementation repository and implementation commit. The inventory
also stores a commit-pinned documentation URL per node. The Core Settings
schema records its documentation path/version/commit separately from the
WaterWall core implementation version and commit.

Documentation version fields deliberately retain two meanings. The
`inventory_documentation_version` in the manifest is the current per-node
version in the pinned All Nodes inventory. The existing
`x-waterwall.documentation_version` in a schema records the version used when
that schema metadata was last extracted. They are not forcibly synchronized:
a difference is reported by the offline checker as schema extraction lag, not
treated as a broken pin or silently rewritten. There are currently 15 such
version differences in the 96-node snapshot.

Some historical `x-waterwall.source_url` and `x-waterwall.source_files`
annotations in individual schema files use a `/blob/main/` path. These are
source-path annotations, not the snapshot selector: the manifest's repository
pin is authoritative and resolves those paths against the corresponding
immutable commit. The manager does not fetch upstream sources at runtime.

## Checks and drift reporting

Run the deterministic, offline integrity check from the repository root:

```bash
python scripts/check_catalog_provenance.py
```

It verifies all 96 inventory/schema mappings, node-type metadata, documentation
versions when present, immutable inventory source URLs, Core Settings source
metadata, and the pinned commits. The regular CI workflow runs this check on
pull requests and pushes.

The separate **Catalog provenance drift** workflow runs every Monday at
06:43 UTC and can also be started manually. It compares each pinned snapshot
with the upstream repository's current `main`, then reports changed paths that
overlap the tracked node-reference, inventory, Core Settings or implementation
source paths in the GitHub Actions job summary. An upstream commit advance by
itself is not proof that a schema changed; the report is a review signal, not
an automatic schema update. A truncated GitHub compare response is reported
for manual review.

The drift workflow is informational and does not modify catalog files, open
pull requests, or block the normal CI solely because upstream has advanced.
Update the catalog only after reviewing the changed source files, refreshing
the affected schema/tests and deliberately updating the corresponding pins.

## Runtime-support boundary

A pinned schema is a documentation/source snapshot. It does **not** prove that
a node is compiled into, accepted by, or supported by an installed WaterWall
binary. The catalog continues to label runtime support as requiring an
installed-build capability check. This provenance workflow does not execute
WaterWall, deploy configurations, or run runtime/integration tests on nodes.
