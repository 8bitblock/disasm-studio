# DisasmStudio Review and Prioritized Backlog

Reviewed 13 October 2026 against commit `3dc8862` in the current worktree. This is a repository-wide subsystem review, with focused source inspection and executable verification, rather than a claim that every line or every possible target was tested. Production code was not changed.

The first work should address target cleanup, project data loss, and incorrect evidence promoted to exact analysis. Then repair debugger state handling, analysis uncertainty, and profiling accuracy. Several entries in the previous missing-features document are already implemented and should not be rebuilt.

## Priority and evidence

- **P1 — High:** fix before the next release; target integrity, silent data loss, or false authoritative evidence.
- **P2 — Medium:** address in the next development milestone; incorrect results, broken workflows, responsiveness, or verification gaps.
- **P3 — Lower:** follow after correctness work; presentation, documentation, or broader capability.
- No P0 emergency was established. Items are ordered within each priority by recommended execution order.
- **Reproduced** means a listed executable probe or regression demonstrated the behavior. **Source-confirmed** means the triggering path is present in production source, but the failure was not exercised against a real target. Synthetic event and loopback tests are identified explicitly.

## Required fixes and changes from highest to lowest priority

### F01 P1 Retain Server Watch breakpoint ownership until cleanup succeeds

**Source-confirmed conditional failure.** A new return INT3 is installed before pending-call admission. When the queue refuses the call, both ownership records are erased before restoration, and the restoration result is ignored. If restoration fails too, target code can retain an untracked INT3 that Stop/detach cannot retry, potentially causing an unexpected breakpoint or target failure. Queue refusal is reachable at 512 pending calls or 16 nested calls per thread; actual target corruption was not live reproduced.

Reserve admission before installing the trap, or retain the byte owner and a visible cleanup failure until restoration is verified. Add a fault-injected queue-full/restore-failure regression proving that ownership remains recoverable.

Evidence: `src/Core/DebuggerObservers.cpp:997`, `:1052`, `:1059`; `src/Core/NetworkObservation.h:656`.

### F02 P1 Detect conflicting project saves across application instances

**Reproduced through the production persistence API.** Two snapshots read the same project. Snapshot A adds an annotation and saves; older snapshot B adds another annotation and saves. Both saves report success, but A's annotation disappears. The mutexes serialize threads inside one process; they provide neither a durable revision check nor cross-process ownership. Multiple app instances can therefore silently replace each other's work. The probe emulates their stale snapshots; it does not launch two GUI instances.

Introduce a persisted revision/content token checked under a cross-process transaction lock, with a visible conflict/reload/merge choice, or enforce one writable owner per project. A lock alone does not solve sequential stale-snapshot replacement. Apply compatible protection to shared recents/preferences/library stores where appropriate.

Acceptance: the second stale save must preserve the newer work or fail visibly; neither writer may receive false success. Evidence: `src/Core/Project.cpp:27`, `:1147`, `:1360`, `:1384`; `src/Core/AtomicFile.cpp:26`. Probe: `build/review-2026-10-13/persistence-probe.log`.

### F03 P1 Stop treating clobbered API arguments as exact persistent-state evidence

**Reproduced with production annotation code.** Register argument recovery skips unsupported intervening writes. `mov rcx,0x7000; inc rcx; call CreateFileW` still reports the complete string at `0x7000` as a valid argument address. Stack-argument recovery also treats arbitrary two-operand producers as assignments: `mov eax,5; add eax,1; mov [rsp+0x20],rax` reports argument five as `1` instead of `6`. The downstream authorization adapter promotes an untruncated recovered string into an exact persistent-state identity.

Use decoder-authoritative register writes, alias widths, stack-pointer movement and modeled producers. Unsupported definitions must retire the value. Propagate explicit argument exactness into authorization identity construction; a readable string is insufficient proof of the argument passed to the API.

Acceptance: both examples remain unknown or resolve correctly, and cannot support an exact path/key identity. Evidence: `src/Core/FuncAnnotate.cpp:1203`, `:1254`; `src/Core/AnalysisService.cpp:3970`.

### F04 P2 Order JDWP execution state and stop events on one owner

**Reproduced against the production JDWP client with a loopback mock VM.** Resume completion wakes the caller, then the connection owner handles a stop. The caller can subsequently overwrite Suspended with Running and erase the captured stop. All 20 probe iterations combining a Resume acknowledgement and immediate breakpoint event ended incorrectly Running after the stop was handled. Step uses the same ordering pattern.

Commit execution-state transitions on the connection owner before later events, with generation/order checks. Acceptance: immediate breakpoint and step events always win over the earlier resume completion, preserving thread/location and controls.

Evidence: `src/Core/JdwpClient.cpp:631`, `:780`, `:958`, `:996`.

### F05 P2 Apply architectural widths to accepted breakpoint registers

**Reproduced with the exact production register callback and condition evaluator.** Accepted names such as `eax` read the full 64-bit register. With RAX=`0x100000001`, `eax == 1` incorrectly fails and `eax > 0xffffffff` incorrectly succeeds.

Resolve each accepted name to its actual slice/width. Add native x64 and WOW64 condition tests with nonzero upper bits. Adding currently unsupported AL/AX/R8D syntax is separate work.

Evidence: `src/Core/DebuggerBreakpoints.cpp:435`.

### F06 P2 Preserve validity when breakpoint conditions read memory

**Reproduced with the production callback/evaluator and an unreadable-memory mock.** The callback zero-initializes its value and ignores the number of bytes read. A failed read satisfies `[address] == 0`; partial reads also become invented numeric values. The evaluator cannot distinguish an unavailable operand from a real value.

Return a validity-bearing operand, require the complete requested width, and show evaluation failure distinctly. Acceptance: unreadable and partial reads never satisfy a value comparison as though the bytes were known.

Evidence: `src/Core/DebuggerBreakpoints.cpp:449`; `src/Core/Cond.h:31`; `src/Core/Cond.cpp:81`.

### F07 P2 Keep failed JDWP breakpoint removals visible

**Reproduced against the production JDWP client.** When the VM returns error 99 to EventRequest.Clear, the client still deletes the breakpoint row. A timeout has the same unchecked outcome. The remote breakpoint can remain active without a visible retry action.

Retain its row and error until removal is acknowledged or the session ends. Acceptance: error, timeout and success have distinct tested outcomes.

Evidence: `src/Core/JdwpClient.cpp:1035`.

### F08 P2 Support long paths throughout atomic persistence

**Reproduced in this worktree.** The initial production UI suite failed three Types/document-transition assertions because its projects directory was 215 characters and the final sidecar path 237 characters. Appending the atomic temporary filename pushes the path beyond the traditional Windows limit. The same persistence probe fails at its initial save under that directory and succeeds under a short directory. The unchanged UI executable then passes with zero failures under the short directory.

Normalize Windows paths consistently for create, replace, backup, read and cleanup; use bounded sibling names and preserve detailed OS errors. Keep test output paths short independently. Do not remove the failed-save transition protection or classify these as three separate Types bugs.

Acceptance: initial save, replacement and backup recovery succeed across the long-path boundary. Evidence: `src/Core/AtomicFile.cpp:28`, `:46`, `:84`; `build/review-2026-10-13/long-path-probe.log` and `ui-short-path-rerun.log`.

### F09 P2 Resolve LIVE jump tables from the live owner

**Source-confirmed.** LIVE pseudocode passes runtime instructions to a resolver that reads the active FILE binary, decoder and architecture. ASLR can hide legitimate tables; an unrelated file with overlapping addresses can supply false destinations.

Use a session-owned captured-memory resolver with the target decoder, or leave indirect flow unresolved unless exact mapping and current bytes are proved. Test ASLR, an unrelated overlapping FILE image, and changed runtime table bytes.

Evidence: `src/Tabs/BinaryViewTab.cpp:14260`, `:19358`.

### F10 P2 Retire stale LIVE pseudocode and move its computation off rendering

**Source-confirmed.** Reuse checks only the function-start address and nonempty text. Self-modifying code or module replacement at the same address can leave old pseudocode visible until manual Refresh. Memory reading, CFG building and decompilation also execute synchronously in the render path; the latency impact was not benchmarked.

Key captured results by session, module lifetime, byte identity and relevant stop/write generations; label stale results and compute on a bounded snapshot-owning worker. Acceptance: repeated pauses at the same address after code changes produce fresh output, and document/target replacement cannot adopt old work.

Evidence: `src/Tabs/BinaryViewTab.cpp:14247`, `:14250`, `:14276`, `:24948`.

### F11 P2 Reject unproved Thumb table bases

**Reproduced.** An authoritative typed `tbb [r3,r0]` operand with unknown R3 falls through to text parsing and is interpreted as PC-relative. The probe returns a valid table at `0x100184` with two targets despite not knowing the real base.

Typed operands must be authoritative. Support a PC base explicitly; require bounded dataflow proof for other bases. Acceptance: unsupported register bases remain unresolved regardless of plausible bytes beside the instruction.

Evidence: `src/Core/JumpTableResolver.cpp:512`, `:593`.

### F12 P2 Prove a guarding branch before claiming a complete Thumb table

**Reproduced.** A nearby `cmp r0,#1` without any range-rejecting branch is accepted as a two-entry bound and returned with `truncated=false`. Index clobbers and the controlling branch are not proved. Consumers can inherit an incomplete or fabricated case set as complete.

Validate compare width, guarding edge, dispatch reachability and intervening writes. Otherwise expose an incomplete candidate set or remain unresolved. Add no-guard, wrong-arm and changed-index tests.

Evidence: `src/Core/JumpTableResolver.cpp:554`.

### F13 P2 Preserve unknown flow and truncation in Path Explorer

**Source-confirmed.** Successor-free blocks, including unresolved transfers, become returns. CFG completeness diagnostics from the 2,000-instruction decode are dropped. All present blocks count as reached/in-function and can receive the green Safe label. The pre-results structural-only caveat does not remain beside the resulting tree.

Carry CFG diagnostics into the path result, distinguish unknown termination from return, and label structural paths unassessed rather than Safe. Acceptance: unresolved register jumps and decode-capped functions remain visibly incomplete and cannot imply safety or full exploration.

Evidence: `src/Core/PathExploreJob.cpp:42`, `:58`, `:76`; `src/Core/PathExplore.cpp:43`; `src/Tabs/BinaryViewTab.cpp:21327`, `:21341`.

### F14 P2 Use sampled event time in Prism

**Reproduced through the production callback using synthetic ETW records.** Two profile events whose header timestamps differ by 10,000 ms receive a recorded difference of 0 ms because the callback uses `GetTickCount64()`. With one-second buffering, delivery time can create artificial activity bursts.

Convert source event timestamps into a consistent timeline clock. The configured ProcessTrace mode does not request raw timestamps; the comment assuming raw QPC needs correction. Acceptance: delayed/batched delivery preserves sample spacing and ordering. See [Microsoft EVENT_TRACE_LOGFILE documentation](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_logfilew).

Evidence: `src/Core/PrismSampler.cpp:113`, `:556`, `:705`.

### F15 P2 Correlate classic ETW StackWalk records

**Reproduced through the production callback using synthetic ETW records.** Stack tracing is requested, but only extended stack data attached to profile events is consumed. A matching classic StackWalk event containing three frames leaves the recorded sample at one frame.

Add bounded timestamp/TID correlation for classic StackWalk records and explicit unmatched/drop accounting. Acceptance: both supported stack delivery forms retain caller frames, and missing stacks remain visibly incomplete. Microsoft documents the matching timestamp in its [StackWalk event reference](https://learn.microsoft.com/en-us/windows/win32/etw/stackwalk-event).

Evidence: `src/Core/PrismSampler.cpp:540`, `:719`. This was not a fresh live ETW capture.

### F16 P2 Bound ordinary PE import parsing by attempted work

**Source-confirmed; not stress-executed.** The ordinary import parser ignores the declared import-directory size and can attempt approximately 3,277 descriptors times 50,000 thunks. A global output cap counts successfully retained names, so repeated readable descriptors with unresolved names can force roughly 164 million iterations without filling that cap. RVA lookups add section-search work.

Respect the directory extent, impose aggregate attempted-entry/name-byte budgets, check cancellation, and expose incomplete metadata. Acceptance: malformed repeated descriptors stop within a small explicit work budget even when no import name is accepted.

Evidence: `src/Core/BinaryFile.cpp:1162` through the ordinary-import loops at `:1196`.

### F17 P2 Make JDWP GUI operations asynchronous

**Source-confirmed.** Connect, refresh, class selection and bytecode/constant-pool loads invoke synchronous waits from rendering. Attach can wait 15 seconds, class refresh five seconds and ordinary RPCs 1.5 seconds. Socket-thread ownership does not prevent the GUI caller from blocking; synchronous name resolution is another cancellation gap.

Expose pending/completed/failed request state, cancel work on target changes, and use bounded asynchronous resolution. Acceptance: an unresponsive host/VM cannot freeze unrelated tabs or application controls.

Evidence: `src/Tabs/CommunicationsTab.cpp:596`, `:610`, `:786`, `:820`, `:901`; `src/Core/JdwpClient.cpp:53`, `:217`, `:347`.

### F18 P2 Retain sampled module identity for historical Prism navigation

**Source-confirmed; address reuse was not live reproduced.** Samples retain symbols and addresses, but not module lifetime identity. Navigation checks process creation time and resolves against the current mapping. A DLL unloaded and replaced at the same address can make an old sample open unrelated code.

Capture module identity/load generation with samples and refuse or clearly label historical locations that cannot be reconciled. Acceptance: unloading and reusing a VA cannot silently reattribute a historical frame.

Evidence: `src/Core/Prism.h:81`; `src/Core/PrismSampler.cpp:745`; `src/Tabs/PrismTab.cpp:65`.

### F19 P2 Repair optional symbolic execution before enabling it

**Source-confirmed, optional build only.** Both symbolic and concrete execution advance by instruction size instead of reading the executed architectural instruction pointer. Allowed forward branches therefore do not skip code. Since both the synthesis and its sample checker share the mistake, their agreement can appear to validate incorrect output. Missing code and concrete step-limit exhaustion can also reach success paths.

Follow actual EIP/RIP and require an explicit valid terminal condition. Test taken/untaken branches, unmapped exits and step exhaustion against an independent oracle. `DsEngines` defaults false, so this is not a demonstrated default-release failure.

Evidence: `src/Core/SymEngine.cpp:245`, `:287`; `src/Core/Synthesis.cpp:85`; `DisasmStudio.vcxproj:44`.

### F20 P2 Close release verification gaps

**Source-confirmed process gap.** The workflow intentionally allows live-debugger failures without blocking packaging. That is understandable on constrained shared runners, but a successful release artifact is therefore not proof that live debugger checks passed. The workflow also lacks enabled-engine/inline-C build coverage, a sanitizer/parser-fuzz job, and required `DS_LIVE_SCROLL_TEST` coverage.

Keep useful diagnostics on shared CI, but require a passing supported-environment live run before marking a release validated. Add relevant build matrices and bounded parser fuzz/ASan coverage, using the regressions in this review as concrete first cases. Preserve the existing 149-entry manifest checks and production-object tests.

Evidence: `.github/workflows/build.yml:88` and its single Release build; `DisasmStudio.vcxproj:44`, `:59`; `tests/live_scroll_fixture.inc:20`. This review's live suite passed; no current CI service outcome is asserted.

### F21 P3 Respect resource language when exporting grouped icons

**Source-confirmed.** Group-icon reconstruction chooses the first RT_ICON matching the numeric ID and ignores the selected group's language. A multilingual PE can export the wrong image payload.

Prefer exact language, then apply an explicit documented fallback. Acceptance: duplicate numeric IDs with different language payloads reconstruct the selected group correctly.

Evidence: `src/Tabs/BinaryViewTab.cpp:21682`.

### F22 P3 Compare registers using stop and thread identity

**Source-confirmed.** The previous-stop baseline advances only when RIP changes. Repeated hits at the same breakpoint or a thread change at the same RIP can suppress changed-register highlighting or compare against the wrong stop.

Advance baselines on real stop/context identity, with explicit thread ownership. Acceptance: changed registers highlight on repeated same-address hits without mixing threads.

Evidence: `src/Tabs/BinaryViewTab.cpp:25034`; consumers at `:14035`, `:23439`, `:24690`.

### F23 P3 Reconcile the maintained feature inventory

**Verified documentation drift.** The older missing-features audit describes several implemented capabilities as absent, and older workflow notes call signatures session-only despite a durable signature library. This can cause duplicate implementation and misdirect priority decisions.

Update the living capability matrix with implemented/partial/optional/unsupported status and source/test references; retain dated historical reports as historical. The correction table below identifies concrete entries. This new review records the current backlog without rewriting historical reports.

Evidence: `MISSING_REQUESTED_FEATURES.md`; `docs/WORKFLOW_REVIEW.md`; `src/Core/SignatureLibrary.h`; `src/Tabs/SigScannerTab.cpp:1388`.

## Additions and incomplete capabilities from highest to lowest priority

These are new implementation work, separate from correcting existing behavior. P2 items provide the next practical workflow improvements. P3 support expansions are choices for broader product scope, not prerequisites for using the currently supported features.

| Order | Priority | Addition | Current gap and completion criteria |
| --- | --- | --- | --- |
| A01 | P2 | Find instructions that access or write a scanned value | Memory Tools currently navigates to storage bytes, not the responsible instruction. Add bounded hardware-watchpoint capture with thread, instruction, address/width, hit count and exact session ownership. Preserve the four-slot hardware limit and explicit arming. Evidence: `src/Tabs/MemoryToolsTab.cpp:1451`, `:3178`; `docs/LIVE_ADDRESS_NAVIGATION.md`. |
| A02 | P2 | Transactional patch undo and redo | Revert and named patch sets exist; stepwise edit history does not. Group Hex typing and multi-row edits coherently, retain overlap order, and revalidate LIVE rollback bytes/session before undo. Prove failed undo cannot partially alter the project or target. |
| A03 | P2 | Portable user-chosen projects | Add Save/Open `.dsproj`, binary reference/hash, raw load settings, relocatable paths and workspace state. Automatic sidecars already work; portability is the missing capability. Incorporate F02 conflict handling. Evidence: `src/Core/Project.cpp:1147`; `src/Tabs/ProjectsTab.cpp:328`. |
| A04 | P2 | Apply authored Types to functions and expressions | Types definitions and backed FILE globals exist. Add function signature assignment, parameters/locals and conservative nested-field use in decompiler/graph views. Reuse the existing API prototype/constant database after F03; do not rebuild it. Evidence: `src/Tabs/BinaryViewTypes.cpp:271`, `:296`; `src/Core/Decompiler.h:68`. |
| A05 | P2 | Complete Hex address-space and file-offset operations | Add mapped-VA display of BSS/virtual-only ranges and holes, distinguishing zero-filled, unavailable and file-backed bytes. Separately support explicit file-offset patches for overlays/unmapped file bytes. Current Hex iterates file bytes and refuses editing unbacked VAs. Evidence: `src/Tabs/BinaryViewTab.cpp:18698`, `:18708`. |
| A06 | P2 | Complete breakpoint policies and condition language | Add hardware conditions/hit policies, exact-N/at-or-after-N modes, arithmetic/logical expressions, typed dereferences and full subregister/flag operands. Fix F05/F06 first. Software enable/disable and every-N already exist. Evidence: `src/Core/Cond.h:5`; `src/Core/Debugger.h:175`, `:1101`. |
| A07 | P2 if retained in scope | Finish the optional symbolic and inline-C product paths | Engine-backed Path Explorer is not wired: analysis always calls the structural job, and `MakeSolver()` returns the default solver. Inline C needs a separately supplied libtcc dependency. Either deliver and test supported build variants or describe these consistently as unavailable optional capabilities. Evidence: `src/Core/AnalysisService.cpp:10548`; `src/Core/SymEngine.cpp:351`; `DisasmStudio.vcxproj:59`. |
| A08 | P3 | Separate IL levels and a typed decompiler representation | Low/Medium/High IL artifacts and selectors remain absent. Typed machine effects exist, but a complete expression/statement AST and independent Python emitter remain larger architecture work. Add explicit callee-following from pseudocode call lines; current source navigation opens the call instruction. Preserve exact instruction origins and existing pseudo-C/Python behavior. Evidence: `src/Core/Decompiler.h`; `src/Tabs/BinaryViewTab.cpp:18123`; `docs/WORKBENCH_PROGRESS.md`. |
| A09 | P3 | More proved switch patterns | Add guarded x86 counts and A32/A64 dispatch forms. Relative/RVA x86 load/add/jump forms and Notes-based case-count annotations already exist. Require explicit incomplete results for unsupported forms. Evidence: `src/Core/JumpTableResolver.cpp:465`, `:658`; `src/Core/FuncAnnotate.cpp:1124`. |
| A10 | P3 | Modern cross-format debug and linkage metadata | Add DWARF-backed source/type information and Mach-O chained-fixup imports if wider ELF/Mach-O analysis is a priority. Current PDB/DbgHelp and classic Mach-O bindings remain real supported functionality. Evidence: `src/Core/SymbolResolver.cpp`, `src/Core/SymbolService.cpp`, `src/Core/BinaryFile.cpp`. |
| A11 | P3 | Broader GameMaker runtime support | Current live adapter is tied to one exact verified x64 VM profile. Add separately verified runner profiles and explicit capabilities before claiming broader compatibility; operand-stack values and complex edits remain outside its capability mask. Never weaken the executable/archive/runtime checks. Evidence: `src/Core/GameMakerRunner.cpp:7`, `:45`; `src/Core/GameMakerRunner.h:25`. |
| A12 | P3 | Immutable images and local analysis invalidation | Introduce versioned immutable images/overlays and dependency-local decode/index refresh if patch responsiveness warrants it. Current mutation barriers are necessary and must remain until all readers own immutable versions. Split large UI/debug/analysis responsibilities incrementally with contract tests rather than attempting an unbounded rewrite. Evidence: `src/Core/DocumentContext.cpp:139`; `docs/WORKBENCH_PROGRESS.md`. |
| A13 | P3 | Better process identification and configurable debugger controls | Add executable path/window title to process pickers, optional F7/F8 bindings, explicit target termination, and an optional bottom Memory Dump destination. Parent PID, Step Out and separate Memory Tools already exist. Preserve approved step-button appearance. Evidence: `src/Core/ProcessManager.h:13`; `src/Core/Debugger.h:669`. |
| A14 | P3 | In-panel resource image previews | Decode supported bitmap/icon payloads into bounded DX11 texture previews with image/revision-owned lifetime and failure states. Metadata and BMP/ICO export already exist. Evidence: `src/Tabs/BinaryViewTab.cpp:21652`. |
| A15 | P3 | Binary Tech analysis of captured live-image documents | The current scan workflow reloads file-backed input and directs captured images toward a reconstructed dump. Add a worker-owned captured-image input with correct image revision/provenance instead of pretending the on-disk file equals memory. Evidence: `src/Tabs/BinaryTechTab.cpp`; `docs/WORKFLOW_REVIEW.md`. |
| A16 | P3 | Wider observation coverage where justified | Add correlated asynchronous network completions and further supported transport contracts as distinct capabilities, with bounded storage and drop counters. Custom TLS, direct syscalls, dynamic endpoints and incomplete call chains remain explicit limits; general network containment or complete behavioral proof is not currently provided. Evidence: `src/Core/NetworkObservation.h`; `src/Core/CrackmeTriage.h`. |

## Old backlog claims that are already implemented

| Old claim | Current source evidence and remaining distinction |
| --- | --- |
| No API prototype database, named arguments, symbolic flags or x64 stack arguments | `src/Core/ApiDatabase.h:535`; `src/Core/FuncAnnotate.cpp:1161`. These exist. F03 repairs recovery correctness; A04 extends their use. |
| Deep pseudocode only has block-level source mapping | `src/Core/Decompiler.h:81`; `src/Core/Decompiler.cpp:512`. Authoritative per-instruction origins, including VA zero, now propagate through transforms. Separate IL views and call-callee following remain additions. |
| Relative/RVA load-add-jump table forms are missing | `src/Core/JumpTableResolver.cpp:383`; `tests/jump_table_resolver_test.cpp`. Shared implementations exist. F11/F12 and A09 describe actual remaining work. |
| Longer assembly patches can overwrite selected instructions after only a warning | `src/Tabs/BinaryViewTab.cpp:14941` hard-blocks selected-span overflow. Undo/redo remains absent. |
| Software breakpoint enable/disable is missing | `src/Core/DebuggerBreakpoints.cpp:109`; `src/Tabs/BinaryViewTab.cpp:23032`. Enabled state and retained policies are implemented. |
| Signature storage is session-only | `src/Core/SignatureLibrary.h`; `src/Tabs/SigScannerTab.cpp:1388`. A durable validated library with import/save exists. |
| Process parent identity is absent | `src/Core/ProcessManager.h:13` includes parent PID. Window title and full image path remain picker improvements. |
| Graph interaction or modern compact layout needs implementing again | Current graph zoom/pan/picking, permanent Functions/Strings, shared tables and compact mockup shell are implemented. Preserve the approved layout, all feature destinations and step controls. |

## Verification and coverage

### Executed verification

- Release x64 build passed with MSVC v143 14.44.35207, reusing the existing dependency tree while compiling this worktree's production sources. Embedded GameMaker helper freshness verification passed.
- All 143 Core test programs passed, with zero failures or unrun programs. The six live/integration programs excluded by that selection were run separately. Results are recorded in `build/review-2026-10-13/core-suite.log` and its machine-readable summary.
- All three required live test programs passed: native x64, WOW64 and authorization watch. They exercised their own contained targets and loopback traffic, including native backtrace and execution-history checks.
- Initial production-object integration run: two programs passed; `static_listing_actions_test` failed three assertions due to F08. The unchanged executable passed all checks after relocating its test data to a shorter path. LIVE scrolling and LIVE patch restoration passed in both relevant runs. Each integration harness used 129 production objects.
- Isolated startup smoke passed: the hidden application remained alive for five seconds, then the smoke runner stopped its own process.
- Targeted probes reproduced stale-snapshot replacement, long-path save failure, argument recovery errors, Thumb table errors, JDWP state/removal errors, condition width/read errors and synthetic ETW timestamp/stack handling errors. The existing passing tests do not cover those cases sufficiently.

Logs and available probe sources are under `build/review-2026-10-13/`. Build artifacts are ignored by Git; the report and additions log are the durable repository deliverables.

Probe reruns require the current repository include path. Retained annotation/Thumb scripts capture the original absolute worktree/temp paths and original source filenames; adjust them to the retained filenames before rerunning. The Prism probe includes `PrismSampler.cpp` directly, so it must not also be compiled as a separate translation unit.

### Review boundaries

The review covered document/persistence and atomic output paths; loader/parser and decoder interfaces; CFG, annotation, decompiler and analysis scheduling paths; triage/authorization evidence; native debugger and memory ownership; JDWP; Server Watch; Prism; Binary View, patch/Hex/Types/resources and feature-tab handoffs; build/test/release configuration; and optional-engine integration. GameMaker adapter capability boundaries were checked, but no live GameMaker target was exercised. Specialist standalone game experiments were not treated as core workbench features.

This was not exhaustive opcode validation, a hostile-file fuzz campaign, an enabled-Triton/libtcc build, a fresh live ETW capture, or a full native visual/accessibility/multi-monitor DPI review. Headless ImGui tests and startup smoke do not establish those outcomes. No unsupported hypothesis is presented as a reproduced target failure.

Keep the fixed single-window design, hardware D3D11 rendering, bounded workers, exact FILE/LIVE identities, and explicit uncertainty. Do not add a scripting/plugin API. Recorded Step Back is historical inspection, not target rollback; static triage remains offline and does not prove server acceptance or recover server-issued secrets.

## Recommended implementation sequence

1. Repair F01–F03 and add their failure-focused regression cases.
2. Repair JDWP/condition/persistence issues F04–F08, then LIVE/CFG correctness F09–F13.
3. Repair profiler/parser/responsiveness issues F14–F18; resolve optional-engine promises and release validation F19–F20.
4. Complete F21–F23, then implement A01–A06 in usefulness order.
5. Choose broader support investments A07–A16 explicitly, based on the intended next release. They should not delay the correctness repairs.
