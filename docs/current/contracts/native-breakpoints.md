# Native breakpoint, wake and allocation ownership

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Breakpoints, wakes and allocation recovery

Use [native software breakpoint requests](#native-software-breakpoint-requests) for event-owner implementation and [saved breakpoint intent](breakpoint-watch-intent.md#breakpoint-and-watch-intent) for FILE preparation, terminal-receipt/snapshot acknowledgement and undo behavior. The latter requires exact record/configuration identities; the native contract owns condition diagnostics and repair.

- DLL UNLOAD retires exact base/size/load-generation software trap and borrowed-temporary
  ownership before removing the module. Retirement performs no byte I/O; subsequent
  masking, rearm and detach must not restore into a same-base replacement mapping.
- Internal debugger wakes and explicit Pause consume only an event-minted helper incarnation at
  verified current system exports, with exact request/session/control/module ownership and a
  complete physical INT3 read. Pending intent cannot swallow a program breakpoint: keep its
  actual event thread and NOT_HANDLED delivery visible. Ordinary no-intent INT3 pass-through
  remains unchanged. Lost helper/module proof retires the request and holds the retirement
  event; its bounded visibility marker grants no consumption authority. Cleanup injection
  retains its original owner and does not depend on Running admission.
- **Protector concealment, wakes, privileges and cross-page reads.** `EnableCurrentProcessDebugPrivilege`
  enables `SeDebugPrivilege` (`SE_DEBUG_NAME`) when present on the process token before live inspection,
  passive dump, or debugger attach; non-elevated access-denied or `ERROR_ELEVATION_REQUIRED` (`740`) errors
  offer explicit UAC relaunch (`RelaunchDisasmStudioElevated`) or `runAsInvoker` (`__COMPAT_LAYER=RunAsInvoker`).
  Multi-page `ReadProcessMemory` failures at an uncommitted or `PAGE_NOACCESS` boundary fall back to
  page-aligned contiguous prefix reads. Protector-compatible `AntiDebugPolicy` options remain opt-in:
  `RecommendedAntiDebugPolicy()` enables `preserveCodeIntegrity` (suppressing `0xCC` hooks in `ntdll.dll` and
  forbidding software entry-BP fallback for CRC-protected targets, while `ApiHookAntiDebugPolicy()` opts into
  `ntdll.dll` `INT3` hooks) together with `interceptDirectSyscalls` (byte-clean x64 direct-syscall `0F 05`
  interception via NX-only `PAGE_READONLY`/`PAGE_READWRITE`/`PAGE_WRITECOPY` page demotion with zero
  data-read faults, dynamically resolved `ntdll` SSNs, `DR0`–`DR3` promotion via `internalSyscallOwner`,
  hot-page speculative DR offloading/pruning, and conditional protection restoration on detach);
  `hideBeingDebugged` clears `PEB.BeingDebugged` (`+ WOW64 PEB32`) before TLS callbacks on Launch and at
  initial break on Attach while redirecting x64 `DbgUiRemoteBreakin` wakes straight to `DbgBreakPoint`
  (retaining temporary `1` only for WOW64/fallback) and skipping `DR7` on `ThreadHideFromDebugger` threads; `hardwareEntryBreakpoint` arms an internal `DR0`–`DR3` execute
  trap (`internalEntryOwner`); and `neutralizeInvalidHandleClose` continues first-chance `0xC0000008`
  (`STATUS_INVALID_HANDLE`) probes with `DBG_CONTINUE`. User-mode concealment never claims kernel-driver
  anti-cheat bypass.

Remote-allocation preparation, publication, pointer lifetime and failed-free obligations are defined once under [native register mutation authority](native-execution.md#native-pause-and-register-authority).

## Native software breakpoint requests

- Native `DebugSoftwareBreakpointRequest` rows are consumed in FIFO order by the serialized debug-event
  owner. Create mints a command/row identity; Remove, Enabled, Condition and EveryN name that exact
  record, not its address. Requests bind session/control epoch and, where captured, the held-stop token;
  module-backed sites retain exact base/size/load generation through consumption and retirement.
  Explicit process-address intent is distinct and cannot identify external private-allocation reuse.
  Prepare record nodes/originals and rollback storage before native effects; FILE history is prepared
  separately before admission. Admission is pending;
  immutable terminal receipts distinguish unchanged/applied/verified-restored/recovery/mapping-retired
  outcomes. Retain original-handle repair obligations and actual row effects on partial batch failure.
  Bounds are 64 rows/request, 1,024 queued rows, 4,096 condition bytes, 512 KiB/request, 4 MiB queued
  capacity and 65,536 records. Cancellation does not imply byte restoration. Conditional dereferences
  require the full target-pointer width. Incomplete/unreadable memory refuses the match (`memoryKnown &&
  matched`) and retains a visible row diagnostic; it cannot become a known zero. Unavailable thread
  context instead preserves the visible stop and reports a diagnostic, without claiming condition success.

- Preserve temporarily parked/shared traps and checked rollback. Servicing a command queue must not advance the held debug event.
- `BreakpointStepOff` retains exact thread incarnation, rearm owner and continuation
  across the exposed instruction. Presence is explicit, so address zero is valid.
  Failed rearm retains recovery ownership; thread exit cannot redirect context repair
  to a reused TID. Physical breakpoint records continue owning original-byte repair.
- A peer INT3 already queued before exclusive suspension is replayed only with exact
  current owner/peer incarnations, a retained peer suspension, current breakpoint
  ownership and matching RIP/physical byte. Rewind before capture/disarm; keep the
  original step plan and suspension until its rearm. Unknown or conflicting evidence
  remains a visible stop, never authority to replace the pending owner.
- Parked and temporary breakpoint owners retain exact thread/provenance plans. Temporary
  installation adopts a prepared plan only after checked native installation; failed
  foreign-thread rearm retains the original byte. Deferred rearm has independent presence
  and recovery state. DLL retirement cannot write to a replacement mapping; failed TF
  cleanup remains in the separate exact-handle control-flag repair ledger.
- Step execution distinguishes a single instruction, frame-exit search and return waits.
  StepOut requires a captured stack pointer and keeps its iteration cap. Peer exclusion
  owns bounded, duplicated original-thread handles and independent suspension increments;
  failed release retains those leases until verified release or original-object exit.

## Native hardware requests and held causes

- Hardware edits use captured `DebugHardwareRequest` ownership, bounded command admission and
  immutable terminal receipts. Queue capacity is 32 commands; a mutation captures at most 4,096
  exact thread incarnations. Prepare slot configuration, original handles and rollback storage
  before native writes; verify every captured thread and retain original-handle repair on failure.
  A prepared memory-write reservation may refuse admission as CleanupOnly before queued Busy.
- Retain hardware causes with exact slot/configuration/action generation and module provenance.
  A held event's DR6 clear owns session/control/event/stop/thread incarnation and duplicated
  original handles. Capture the cause once, verify the clear and retain failed read/clear work
  as a barrier to mutation, execution, breakpoint service and cleanup. Retry the captured cause,
  never recapture a later event as the original cause. Verified original-thread exit can retire it.
  Late unmatched causes remain visible stops and cannot redispatch an old action.
- Hardware command/owner Core tests, full x64/WOW64/Authorization and actual FILE UI evidence are
  distinct checks. Report whether a native run actually captured/drained a positive cause; a
  zero-cause run cannot establish that branch. Remaining command migrations are tracked in the [architecture ledger](../../ARCHITECTURE_REFACTOR.md#remaining-migrations).
