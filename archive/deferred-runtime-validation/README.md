# Deferred runtime validation archive

This directory preserves the historical runtime-validator implementation and its tests for traceability only.

They are intentionally stored as text archives outside the active Python package and pytest test discovery. They are not imported, executed, required by feature development, CI acceptance, staging, or deployment.

The project-owner policy freezes runtime sandbox / isolated-validation direction. Do not restore these files to the active package or test suite, add Bubblewrap/namespace startup requirements, or use disposable Core startup as a substitute for source/schema/graph validation.

A future, fundamentally different operational acceptance design would require separate explicit project-owner approval. This archive is not a feature proposal or a prerequisite.
