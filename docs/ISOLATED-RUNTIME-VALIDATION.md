# Isolated WaterWall runtime validation — archived

<badge not supported> 

**Status: DEFERRED / DORMANT. DO NOT RUN.**

This was a historical Bubblewrap-based runtime-validation design. The project owner has frozen the runtime sandbox / isolated-validation direction. The former API has been disabled and returns HTTP 410 without starting a Core process or sandbox.

This page is retained only as a stable pointer for older references. It is not a current setup guide, test procedure, feature prerequisite, release gate, or deployment requirement.

The original historical procedure is preserved at [archive/deferred-runtime-validation/ISOLATED-RUNTIME-VALIDATION.md](../archive/deferred-runtime-validation/ISOLATED-RUNTIME-VALIDATION.md).

Current development must use source inspection, official documentation-derived schemas, graph/pair validation, exact installed-build capability profiles, ordinary CI, and separately authorized non-production operational acceptance that does not revive runtime sandboxing.

Do not install Bubblewrap, enable namespaces, run a disposable WaterWall Core for validation, or reintroduce calls to the retired API.
