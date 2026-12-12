# Staging WaterWall runtime acceptance — archived

**Status: DEFERRED / DORMANT. DO NOT RUN.**

This was a historical staging procedure built around Bubblewrap-based isolated Core startup. The project owner has frozen the runtime sandbox / isolated-validation direction. The former procedure is not a current staging workflow, feature prerequisite, release gate, or production-readiness requirement.

The original historical procedure is preserved at [archive/deferred-runtime-validation/STAGING-RUNTIME-ACCEPTANCE.md](../archive/deferred-runtime-validation/STAGING-RUNTIME-ACCEPTANCE.md).

Current operational acceptance remains a separate release stage. It must use disposable, non-production hosts when needed, but must not revive Bubblewrap, namespace-isolated Core startup, or disposable Core processes as a validation shortcut. Passing CI or source/schema/graph validation is not production acceptance.
