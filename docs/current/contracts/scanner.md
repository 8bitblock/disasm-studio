# Scanner ownership and signature library

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Scanner module ownership

- Scanner reads, worker results, health/function observations and actions retain document/image/full
  decoder/request and exact target/module base/size/load generation. Unknown extents use an explicit
  bounded prefix rather than fabricated containment. Validation allocation failure retires evidence
  and action authority; a failed row action ends its table traversal before any cleared row reference
  is reused. Same-base reloads cannot inherit results.
- `SignatureScanService` owns scan, health and function jobs. Replacement retires publication without
  joining, with one active job and one fully prepared latest replacement. Cancellation does not
  create another worker; close joins before borrowed native readers are destroyed. Admission,
  launch/allocation failure, partial coverage and overload remain explicit. UI adoption and row
  actions revalidate the exact source owner; stop requests alone never prove current results.

## Signature library

- Added a persistent signature library with atomic JSON saves, backup recovery, native import/export, collision-safe merge and retryable errors. Target-specific match health remains ephemeral.
