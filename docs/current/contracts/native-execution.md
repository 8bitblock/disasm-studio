# Native execution and register authority

Read needed sections. [Task routes](../SOURCE_MAP.md) list source owners and tests.

## Native pause and register authority

### Current pause identity

- **Native pause authority** binds PID/session, control epoch, stop generation, selected TID and RIP to captured context. `DbgSnapshot::registersValid` separates current capture from retained display; `pauseIdentity()` also requires Paused state without cleanup restriction. Failed reads revoke Follow, execution/register drafts, definite branch proofs and current stack/register actions; they never imply RIP zero, though captured zero is valid. New stops and displayed-thread switches retire tokens even at the same RIP. Explicit paused-thread reselection recaptures ordinary read failures without resuming; unavailable final context after failed register mutation requires cleanup. Recording and register/execution commands reject stale admission and revalidate lifecycle/pause ownership at event-owner consumption. RunTo publishes `hitPause` only after capturing its hit context; adoption follows the [UI rules](#registers-and-execution-commands).
### Captured native memory reads

- Native register mutation and observation use the exact-pause APIs. Unused ambient/session
  setters, the session-only register reader and borrowed process-handle getter are removed;
  owned handle duplication remains. Public byte reads require captured `DebugTargetIdentity`,
  `RuntimeVA` and an output span through `readMemory` / `readMemoryMasked`; public ambient and
  PID/session raw-byte overloads are removed. Invalid/overflowing spans fail before selecting
  a handle, native I/O or output changes. Physical bytes and breakpoint masking share the exact
  captured session. Genuine zero remains valid; short/retired reads remain incomplete.
  Private ambient delegates serve only the serialized event owner and share the physical read
  implementation. They capture handle identity without reacquiring the caller's state lock.
  Public breakpoint/module/region queries require captured target identity; breakpoint
  addresses use `RuntimeVA`. Compatibility overloads are removed. `queryRegions` reports
  target/completeness. Stack refresh validates the captured held-stop identity (control,
  stop and selected thread incarnation) at admission and dispatch, without recapture.

### Register mutation and allocation ownership

- Scalar, text-buffer and checked-accumulator register mutations use [execution receipts](#execution-receipts-and-thread-control) with exact pause, thread incarnation, bitness and optional module witness. The serialized event owner rereads real context and applies [full register verification](#register-verification); repair remains on original process/thread handles, and exact exit discharges impossible repair without claiming restoration. Old direct pause-register setters are removed.
- Prepare remote-allocation ledger capacity and target-buffer nodes before native allocation. Text payload capacity is at most 64 KiB with at most 256 transferred buffers. Publish allocation ownership before a possible register-pointer write; a possibly installed pointer keeps its backing storage until verified restoration. Failed release/free retains original-process cleanup debt. Unused raw allocation/free methods remain private, with named test-only fixture access.

## Registers and execution commands

These UI rules supplement [pause authority](#native-pause-and-register-authority) and [receipts](#execution-receipts-and-thread-control).

- Register drafts retain that exact pause plus target bitness, including text-register drafts, and immutable terminal receipts. Resume/context changes retire drafts; register deltas retain the exact stop token. The evidence inspector revalidates paused registers and masked instruction bytes after earlier frame controls/writes before claiming a definite branch outcome. Dirty FILE authorization results stay hidden until refreshed. See [RELEASE_UI_IMPLEMENTATION.md](../../RELEASE_UI_IMPLEMENTATION.md) and the production-object `release_workbench_fixture.inc` regression.
- Display-only before/after observations use a register capture serial published by the same exact-pause owner. New native stops and verified register edits advance it; unchanged revalidation, repainting, stack refresh and memory-only revisions do not. Failed capture publishes no valid serial. Comparisons retain target, control epoch, thread incarnation and bitness, ignore debugger TF/RF, and never grant mutation authority or prove single-instruction execution. Recorded adjacency requires event-owner-confirmed single-step provenance; a terminal observation alone supplies no such proof.
- `RegisterInspectionController` owns draft attempts, captured-stop deltas and shared register descriptors. Each prepare retires its previous attempt; completion is consumed once and must still match the exact draft input. Historical rail values require a real capture with the same target, control epoch, thread incarnation and bitness; unknown/default values show unavailable. Retained captures grant no current action or branch-proof authority. UI adapters preserve layout/focus and preallocate receipt ownership before admission. Adoption requires the same attempt/document/image/decoder/thread and confirmed receipt context; preparation failure retains the terminal receipt for retry.
- Authorization Experiment adopts a checked RunTo hit only when its exact terminal stop still matches the current pause and its request/correlation matches the experiment. Original observations and Force/Restore plans retain that token; a missed resume/re-stop cannot adopt or restore a coincidental thread/RIP. Accumulator writes also compare the expected value. Recording retains its existing bounded history and reports completion separately; both use the native verification and ownership rules above.

## Attach and detach lifecycle

- UI Attach/Detach use the bounded lifecycle worker. Consume completion before the confirming debugger snapshot and validate exact target ownership. Starting/Stopping grant no authority. Network file writes are bounded, with visible queue drops/errors. Synchronous launches fail fast during queued lifecycle work.

## Owned launch lifecycle

- Moved EXE, DLL, Authorization Watch and Adaptive Unpack launches onto the cancellable debugger lifecycle worker, preserving owned launch options and checking source-document ownership before completion navigation.

## Execution receipts and thread control

- `HeldDebugEvent` owns the session, native event, sequence and release-attempt ticket.
  Failed continuation retains disposition and cleanup debt. Debug-object release and
  original-process exit are distinct retirement evidence. Queue service cannot release it.
- Native Continue/step/record/RunTo use `Debugger::submit(DebugCommand)` with an exact pause; admission returns an ID, not completion. `observe(id)` reads a 128-entry, session-monotone journal: active entries cannot be evicted; terminal results are immutable. Continue succeeds after checked native continuation; step/record/RunTo distinguish owned stops from interruption. Preparation failure stays Recovering until owner cleanup establishes the final effect and repair obligations. Cancellation is queued-only; after dispatch, Pause/Detach remain serialized owner actions. RunTo rechecks trap sharing at arming: ordinary UI requests may share supported traps; Authorization Experiment requires exclusivity. See hardware [cause/repair rules](native-breakpoints.md#native-hardware-requests-and-held-causes) and the [remaining migrations](../../ARCHITECTURE_REFACTOR.md#remaining-migrations).
- Select/Freeze/Thaw use `DebugThreadRequest`, the same bounded receipt journal and event-owner
  consumption. Requests bind target/control epoch and a CREATE-event thread incarnation; TID reuse
  cannot inherit authority. Select alone accepts an exact held-stop token after failed register capture;
  that token cannot authorize writes or execution. Follow adopts only the completed current pause and
  optional runtime instruction, including zero. Freeze owns one increment and a monotone lease;
  duplicate Freeze grants no second lease, and Thaw must name the exact one. Failed release retains
  debt on the original handle. Cleanup/EXIT retire queued mutations before native repair. Unknown
  incarnation permits current register display but no retained history or same-thread delta.

## Register verification

- **Register verification** compares every modeled GPR and mutable flag after writes/restoration. Native/WOW64 reads and intended context canonicalize only fixed EFLAGS bit 1 to one. Intel's [EFLAGS figure](https://www.intel.com/content/dam/support/us/en/documents/processors/pentium4/sb/25366521.pdf#page=75) defines the bit; Microsoft's [SetThreadContext contract](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setthreadcontext) documents general OS sanitization. The observed omission is native-test evidence, not a Microsoft promise. CF/ZF/TF mismatches fail verification and require verified rollback (`debugger_command_test`). Unavailable final context revokes authority and requires cleanup-only state; unverified restoration cannot free a potentially installed buffer pointer.

## Bounded execution sampling

- `Debugger::sampleExecutionContexts` requires a captured target and returns at most 32 exact
  thread-incarnation observations with explicit validity, partial/limited status and errors.
  Samples never grant execution, register-write or historical rollback authority.
- Capture original process/thread handles and install fixed repair ownership before the first
  suspension. Perform no allocation after suspending; resume only the acquired suspension.
  Failed resume invalidates the sample and retains that exact obligation, blocks further
  sampling/mutation as required, and stops suspending additional threads behind the repair.
  Retire only after verified original-handle recovery or original-thread exit; a reused TID
  cannot inherit it. Revalidate target/control/stop/thread identity before publication.
