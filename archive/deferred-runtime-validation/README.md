# Deferred runtime validation archive

This directory preserves historical Bubblewrap-based runtime-validation material for traceability only:

- the former validator implementation and its tests as non-executable `.txt` archives;
- the former isolated-validation and staging-acceptance procedures as historical Markdown.

The code and tests are intentionally stored outside the active Python package and pytest test discovery. They are not imported, executed, required by feature development, CI acceptance, staging, or deployment.

The project-owner policy freezes runtime sandbox / isolated-validation direction. Do not restore these files to the active package or test suite, add Bubblewrap/namespace startup requirements, or use disposable Core startup as a substitute for source/schema/graph validation.

A future, fundamentally different operational acceptance design would require separate explicit project-owner approval. This archive is not a feature proposal, validation procedure, or prerequisite.
