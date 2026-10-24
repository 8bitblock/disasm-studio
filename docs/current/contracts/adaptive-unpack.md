# Adaptive unpack capture and reconstruction

Read only the affected contract. [Task routes](../SOURCE_MAP.md) identify owners and tests.

## Captured source and worker lifetime

- `AdaptiveUnpackService` owns immutable FILE metadata and exact document/image/revision/full-
  decoder/request plus native target/module base/size/load generation. Worker callbacks own
  captures; borrowed native adapters outlive joined close. Retirement cancels publication without
  joining. Rebuild also requires the captured current pause; Starting/Stopping grant no authority.
- Query, physical/masked reads and bounded execution samples retain typed target/address ownership.
  Sparse observations preserve interval validity and unknown bytes. Partial reads are not zero;
  same-base module replacement, owner churn or unavailable validation retires adoption/actions.
- Enforce `UnpackLimits` before work/allocation: probe/capture bytes, metadata and pinned image
  storage, reconstruction workspace, regions/modules/read attempts and export/import scans.
  Externally retained results remain charged. Refusal, cancellation, partial coverage and failure
  remain explicit; a candidate entry point is evidence with its recorded confidence.

## Reconstruction and retained output

- Rebuild from the owned sparse capture and exact FILE mapping metadata. Preserve pristine bytes,
  mapped sections, relocation/import bounds, ordinal exports and unresolved import evidence.
  Preserve original observed provenance through reconstruction; later target changes cannot
  refresh stale evidence into a replacement owner. Prepared output is adopted only for its
  captured source and is saved through checked artifact persistence.
- `adaptive_unpack_test` and `pe_unpack_test` cover native-independent policies; actual capture,
  decoder/module retirement and retained-source save are exercised in `feature_tabs_ui_test`.
  [Execution sampling](native-execution.md#bounded-execution-sampling) owns suspension repair.
