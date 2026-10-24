# Checked native memory writes and recovery

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Checked memory mutations and recovery

- **Checked memory writes** use the canonical `DebugMemoryWriteRequest` through
  `submit/observe/cancel` on the sole serialized debug-event owner. Typed runtime-span scalar and batch
  callers retain exact session/control epoch or pause and optional module-incarnation
  witnesses; same-RIP newer stops and unknown contexts are refused. Requests allow
  at most 64 rows, 16 MiB per span and 32 MiB retained payload, including capacity and
  expected originals. Immediate rows settle independently in order. Provisional
  FILE/native patches prepare all rows, reserve the pause, verify native bytes and
  recheck real context/modules before the inline document-publication decision.
  Physical traps and logical breakpoint shadows remain coherent. Reverse rollback
  retains overlap dependencies and repair against the original process handle;
  partial/unknown reads are not fabricated originals. The shared journal follows
  [execution receipts](native-execution.md#execution-receipts-and-thread-control). Cancellation/timeout never
  implies restoration; unknown effects retain repair, and original-process exit is
  distinct from verified restoration. Starting/Stopping and cleanup-only state grant
  no mutation authority. Old count-returning session/pause/batch writers are removed.
- The native mutation ledger retains complete originals, protection/cache obligations and a duplicated exact-process handle through partial failure or caller timeout. Execution, detach and mapping changes cannot discard unresolved repair. Commit requires complete verified bytes, restored protections/cache and cancellation linearization; a later unknown read cannot erase verified commit evidence. A prior repair blocking a new request reports CleanupOnly, distinct from that request's own RollbackFailed. Prepare a batch's whole queue before publication, retain the owned provisional decision, and never infer unchanged target state from zero bytes alone.

Register writes use [full register verification](native-execution.md#register-verification) and its original-handle/allocation obligations.

## Native analyst memory edits

Use the [checked mutation protocol](#checked-memory-mutations-and-recovery) for request ownership, pending admission, provisional FILE publication and reverse repair; timeout or partial effects never acquire a separate UI success meaning.

- Memory Tools viewer/table/freeze and stack drafts retain request IDs. Postcommit UI allocation failure cannot undo acceptance or lose pristine maps: retire stale display/action authority, retain a bounded exact-image refresh, and assign terminal byte counts once. Keep unknown/partial effects explicit.

