# Deferred runtime-validation archive

This archive keeps the isolated runtime-validation and staging-acceptance procedures together for later engineering use.

## Contents

- [Isolated runtime validation procedure](ISOLATED-RUNTIME-VALIDATION.md)
- [Staging runtime acceptance procedure](STAGING-RUNTIME-ACCEPTANCE.md)

These are preserved copies of the original documents under `docs/`. The original documents, runtime-validator implementation, API routes and regression tests remain in the main project. No runtime-validation code or test was deleted or disabled by creating this archive.

The beginner connection path does not require the operator to open these procedures. Engineering can refer to this archive when an isolated/runtime acceptance review is deliberately scheduled.

## Related implementation retained in the main project

- [Runtime validator implementation](../../backend/waterwall_manager/runtime_validator.py)
- [Runtime validator regression tests](../../backend/tests/test_runtime_validator.py)
- [Runtime evidence API implementation](../../backend/waterwall_manager/runtime_evidence_store.py)

The runtime-validation API routes remain in the main FastAPI application.
