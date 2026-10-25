# Main branch additions and fixes — 25 October 2026

The active DisasmStudio work is consolidated in local `main` at
`C:\Users\Oliver\source\repos\disasm-studio\disasm-studio-main`.
This is a grouped inventory of implemented changes relative to the original
shared base `3dc88629da6712969edc4a96d38c9b8c15abb554`. Repeated integration and
test checkpoints are combined; the complete chronological entries remain in
[additions.md](../additions.md), beginning with the 18 September decompiler entry.
Review proposals and archived experiments are not counted as implemented features.

The 25 October audit found no later source changes to merge: `main` and the
integration checkout were clean at `45270df99752b15f193c4237d9df970d9ad13546`,
and all 1,234 recorded paths across the six remaining original feature worktrees
were unchanged. The removed `1e18` checkout has an identical archived tree and
its work was already integrated. Nine recovery refs and all 25 previous archive
refs remain intact; the additional `1e18` archive brings the archive count to 26.
That initial follow-up added the inventory and audit record, not application code.
The subsequent GitHub synchronization adds the state-naming feature described at
the end of this document.

The source/build/test changes passed the complete controlled gate at
`b0e566df244251b9ee46a7dcfe0c163acfb7da6a`: **239/239 tests** (228 Core,
4 Live, 7 production-object UI), clean Release x64, embedded-resource checks,
library boundaries, startup and input/artifact integrity checks. The initial
consolidation documentation commits only recorded those results. The gate was completed on 24 October at 23:20 Sydney
time; it was not rerun for the initial documentation-only follow-up and does not
cover the later GitHub state-naming merge. See the
[consolidation and validation record](LOCAL_CONSOLIDATION_2026_10_24.md).

## Where the workflows came together

| Workflow source | Included work |
| --- | --- |
| Primary checkout | Document/analysis ownership, debugger commands, transactions, component builds, UI and validation fixes |
| `5b06` integration | The earlier primary-plus-eleven-worktree consolidation and embedded .NET debugging |
| `5be6` | JavaScript/Electron Sources and readable/beautified code |
| `38b3` | Function-name evidence and Python presentation |
| `41e8` | Behavior discovery/search, typed fields, memory-access capture and API-role names |
| `527c` | Persistent function, variable and shared type annotations |
| `4a3f` | Library-code identification and patched-version comparison |
| `1e18` | Clue-to-behavior investigation, AOB and checked debugger handoffs |
| `e87a` | Observed return context and call-tree navigation |
| `de84` | Disassembly accuracy, stepping, live refresh and navigation fixes |
| `a3f2` / `c4a4` | Live capture, recovery, startup, exit and reconstruction fixes |
| `a763` | Investigation goals, instruction/value explanations, notebook and practice samples |
| `4b4b` | Review findings retained as a backlog; inclusion does not implement every finding |

The [20 October source manifest](CONSOLIDATION_2026_10_20.json) and
[24 October recovery manifest summary](LOCAL_CONSOLIDATION_2026_10_24.md)
record source provenance. Archived remote-debugging, WebAssembly, Intel PT,
fuzzing and other experiments remain preserved outside this active integration.

## Beginner guidance and investigation learning

- Added Overview investigation goals for a message, selected function, changing value and network behavior, with direct handoffs into existing tools.
- Added contextual F1/Hotkeys explanations of VA/RVA/file offsets, references, blocks, stack frames, calling conventions, flags and evidence; unavailable actions explain their prerequisites.
- Added two embedded x64 practice programs, unoptimized and optimized, with their source and a reproducible build wrapper. Five progressive lessons cover messages, calls, branches, loops and optimization.
- Practice materialization creates files atomically without replacing analyst-edited or competing files, uses the asynchronous loader and keeps running the sample an explicit debugger action.
- Added a persistent investigation notebook with questions, hypotheses, verification methods/results, analyst verdicts and bookmark handoffs. Evidence records exact FILE addresses, the owning hash and captured bytes, with changed-byte warnings.
- Notebook edits use prepared document transactions and bounded Undo/Redo. Invalid, oversized, foreign and hidden-NUL inputs are rejected without losing existing records or rejected drafts.
- Added a detailed selected-instruction explanation that remains available when compact inline explanations are hidden by comments, strings or notes. It distinguishes widths, register aliases, extensions, shifts, arithmetic and flag effects, with explicit unsupported cases.
- Added branch explanations with both decoded destinations and bounded local flag-producer evidence. Static dependency candidates remain distinct from currently validated paused outcomes.
- Added scoped instruction/function/binary Cortex questions with current document/image/decoder identity, clickable evidence and next actions. Fixed keyword substring collisions, topic ordering and stale or missing contexts expanding into unrelated binary-wide answers.
- Replaced misleading heuristic percentages with qualitative evidence strength and separate coverage. Packer, anti-debug and Java capability leads remain qualified observations.
- Fixed queued activation of disabled Overview actions and unresolved-import References by rechecking prerequisites when executing the action; this removes the discovered null-function crash and unknown-address dispatch.

Evidence and usage: [Investigation learning](INVESTIGATION_LEARNING.md),
[Notebook and practice](INVESTIGATION_NOTEBOOK_AND_PRACTICE.md).

## Behavior discovery and finding code that changes values

- Added Find behavior and Ctrl+Shift+B guidance, searchable saved field bindings, direct Open Python, and links to Fields/Types, Strings, References, Memory Tools and Cortex.
- Added bounded text-to-operation search with automatic query refresh, Enter-to-open and Adds/Subtracts/Sets/Checks filters. FILE Strings can directly find code that changes the selected subject.
- Search follows verified string references and decoded branches into shared tails, ranking actual changes ahead of checks and displaying the matching text and operation rather than relying on a guessed function title.
- Added independent query cancellation, immutable worker inputs, exact completion/failure identities and visible partial coverage when string/function/instruction limits are reached; unrelated analysis remains intact.
- Added field behavior facts for reads, assignments, same-value increments/decrements, signed adjustments, comparisons and bit operations, retaining object origin, width and affine index identity.
- Added inspectable function-naming proposals, alternatives, evidence and explicit acceptance through analyst renames. Existing authoritative names win; an inferred name cannot manufacture new behavioral evidence.
- Added five-second baseline and fifteen-second action sampling through Prism, repeat comparisons and Memory Tools handoffs. Sampling is labeled correlation, with duration and coverage limitations.
- Added focused debugger capture for function entries, selected calls/returns, exact scalar-write stepping and hardware write observations, with bounded results and current session/module ownership.
- Added general clue-to-behavior investigation from strings or instructions: calls/conditions, value changes, callers, destinations, follow-up traces, checked FILE breakpoints and matching LIVE handoffs.
- Added bounded decoder-derived AOB generation, Sig Scanner handoff and an exact selected-instruction patch draft. Pattern uniqueness, patch offset, actual behavior and reversible target edits remain separate decisions.
- Added bounded Windows x64 helper tracing to exact registry value-write APIs. Distinct setting names survive a shared writer; read APIs and key creation cannot become setting-write claims.
- Added readable explanations for named registry writes and opaque arithmetic stores, including data pointers, widths, size, status and input dependencies. Fixed negative ADD/SUB direction and excluded zero-change arithmetic.
- Added an explicit metadata-only field-recognition workflow for the supported Peggle profile, requiring agreeing unique signatures, decoded operands and complete scope. It distinguishes available charges from active-ball state; generic behavior search has no hardcoded game addresses.
- Added searchable process title/path/parent information to Communications and Memory Tools, with identity revalidation before attach/open, to distinguish launchers from the actual process.
- Fixed stale investigation dispatch, ephemeral-document type invalidation, unknown raw register values becoming apparent zeroes, and misleading names derived from competing display strings.

Evidence and usage: [Behavior discovery](BEHAVIOR_DISCOVERY.md),
[Beginner behavior workflow](BEGINNER_BEHAVIOR_WORKFLOW.md),
[Clue-to-behavior investigation](BEHAVIOR_INVESTIGATION.md),
[Memory-access capture](MEMORY_ACCESS_CAPTURE.md).

## Decompiler semantics and source fidelity

- Replaced whole-register propagation with exact x86/x64 register slices, including high-byte registers, retained partial-write bits and EAX zero extension.
- Corrected CMOV false-arm liveness and dword zero extension on both paths; corrected one-operand MUL/IMUL accumulator pairs, high halves and partial-register effects.
- Reworked stack identities around RSP/RBP roots, deltas, memory generations and byte ranges. Overlapping writes, pivots and unknown effects retire uncertain facts; disjoint proven ranges survive.
- Corrected PUSH/POP widths, sign extension, partial registers and post-increment destinations; recovered proven outgoing Win64/SysV stack arguments and x86 entry-stack parameters without inventing aliases across uncertainty.
- Added path-sensitive input/argument analysis, convergence-aware propagation and explicit incomplete diagnostics, replacing silent fixed-pass assumptions.
- Preserved independently enterable CFG roots, disconnected owned chunks, lower-address cold chunks, external fallthrough targets and deterministic overlap ownership.
- Added executable, file-backed PE TLS callbacks and their callees as discovery roots, with malformed/non-executable/duplicate checks. Real call chains are prioritized before heuristic roots consume limits, and the function-count limit is visible.
- Preserved switch fallthrough, shared labels, sparse cases and external targets; Python uses explicit dispatch/goto placeholders when structured match syntax would change behavior.
- Added structural prototypes, normalized typed IR and eligible shared C/Python output for scalar, conditional, loop and broader supported forms. Unsupported/legacy paths retain explicit compatibility fallbacks; a complete typed migration is not claimed.
- Added proven short-circuit conditions, nested else-if and do/while handling while preserving evaluation order and every contributing branch origin.
- Preserved full per-line/token multi-origin maps, direct-callee links, exact function chunks and supporting source locations through worker results, caches, warning insertion and Python transforms, including valid address zero.
- Fixed direct-call links after width helpers and merged lines, lexical matching of qualified names, and source/assembly synchronization for block-level and distant owned chunks.
- Improved C/C++-to-Python presentation for templates, references, declarations, initialization, multiple locals and typed function signatures. Literal/comment bytes, constructor distinctions and embedded-NUL lengths remain preserved.
- Fixed counter renaming, temporary folding and comment parsing so quoted strings, escapes, comments and unrelated identifier lifetimes remain unchanged.
- Added exact imported API contracts for supported Windows x64 registry/file roles, argument widths, pointer versus scalar data, direction and conditional pointed-value names. Ordinary pseudocode and source export use the same contracts, including stack arguments and explicit unknowns.
- Added evidence-based parameter/local names through exact copy/dereference and value-definition identities. Conflicting imports, widths, calling conventions, dynamic addresses or object identities retain unresolved names.
- Added generation-owned refresh with cache bypass, identity-checked live decompilation, background report/export preparation and atomic final output commit; partial/cancelled/stale work is reported explicitly.

Evidence and limits: [Decompiler overview](overview/05_decompiler.md),
[Decompiler semantic contract](current/contracts/decompiler-semantics.md),
[Presentation contract](current/contracts/decompiler-presentation.md),
[Real C++ recovery comparison](PYTHON_REAL_CPP_TEST.md).

## Guided pseudocode, naming and value evidence

- Added remembered Guided mode, token coloring, mouse/keyboard value and condition selection, naming evidence, definition/use navigation, explained copying and multi-instruction highlighting.
- Added exact value-lifetime aliases, symbol-local scope/storage evidence and inactive labels when a saved binding no longer matches. Prototype parameters bind to entry values rather than every later reuse of a register.
- Added per-line inferred declarations, source attribution as instruction/block/scaffolding, and records of actual presentation transformations such as folding, loop reconstruction and Python conversion.
- Added source-to-consumer value-origin edges with precise contributing/cleared bit masks, alternative reaching definitions and explicit call/memory/incoming-value boundaries.
- Added actual constant/copy/expression substitution records with before/replacement text, widths, definition/use locations and selectable dependency chains, including eliminated assignments and temporary folding.
- Preserved substitution evidence for returns, call arguments, addresses, flags, equal-value joins and compatible Python rewrites. Cycles, budget limits and missing reports remain explicit; typed output without a legacy report does not imply no transformations occurred.
- Fixed narrowed constant/copy reads, high-byte extraction, widened/overlapping stack slots, pushed-argument attribution and split Python conditional-move evidence.
- Added bounded scrolling evidence panels and clipped tables so compact layouts retain usable code panes; stale hover, selection and cached evidence retire with replacement output.
- Counted nested value origins, source maps, shared substitution reports and retained display metadata in analysis/cache memory budgets.
- Added safe snake-case search aliases, conservative predicate-name prose and bounded exact-name candidates. Authoritative names and analyst renames retain priority over inferred behavior.
- Added conservative evidence-based numeric-parser naming, optimized import-tail-wrapper naming and explicit guessed-name reasons; unrelated calls, incomplete bodies and ambiguous string labels suppress overconfident names.

Evidence and usage: [Guided decompiler](GUIDED_DECOMPILER.md),
[Naming/Python evidence](EVIDENCE_NAMING_AND_PYTHON.md),
[Investigation learning](INVESTIGATION_LEARNING.md).

## Navigation, editing and presentation fixes

- Corrected RISC-V PC-relative destinations, linked/unlinked transfers and x1/x5 return patterns, including compressed encodings; unresolved JALR stays unresolved and overflow refuses. Preserved conditional ARM BX/BXJ continuation and classified linked PowerPC LR/CTR transfers as indirect calls in either byte order; CFG and code/data analysis honor the authoritative flow model.
- Added Follow RIP/EIP and a command-palette route with exact stop ownership; recentering clears browsing anchors while retaining FILE/LIVE navigation history.
- Unified FILE Enter, double-click, context Follow and branch links around decoded destinations or a proven mapped memory operand. Unresolved/provisional/changed targets are refused with feedback; popup Enter cannot dispatch twice.
- Fixed exact function status for long/cold chunks, Ctrl+G exact/prefix/substring ranking and keyboard choice, repeated Hex-follow visibility, held-Alt navigation and stale representation IDs.
- Preserved the visible listing address through zoom, DPI, font and density changes; explicit navigation still wins. Python/paired Assembly follows a new selection once while preserving subsequent manual scrolling.
- Added default-on Beautify and shared syntax colors for native full/split/live pseudocode and Sources, with bounded worker/cached formatting, exact originals, source maps and explicit formatting refusals.
- Fixed Hex undo/redo draft handling: accepted edits retire a staged high nibble; refused edits preserve it. Alt-arrow history no longer leaks into repeating Hex cursor movement.
- Added bounded sequential startup/drop opening, Recent Files and supported-format filters, retaining dirty-save barriers and document limits.
- Hardened Save Binary As recovery preflight and source-overwrite warnings; added optional mapping-checked annotation carryover into a new hash-bound output project without replacing existing destination annotations or replaying patches on the saved baseline.
- Preserved the approved compact layout, all feature pages and existing Step Into/Over/Out controls while integrating the new routes and evidence panels.

Evidence: [Workflow fixes](WORKFLOW_FIX_REVIEW.md),
[Disassembly/navigation review](DISASSEMBLY_ACCURACY_REVIEW.md),
[Code formatting](CODE_BEAUTIFICATION.md).

## Native launch, attach, pause and stepping

- Added **Launch at System Breakpoint** to Debug, toolbar More and Ctrl+K; ordinary Launch & Debug retains its PE-entry stop. Shares existing source eligibility and lifecycle ownership. Evidence: additions 1261–1267.
- Fixed entry-breakpoint arming failures running past the requested stop: retain the held event and captured registers, report the error, and await an explicit command. Added actionable elevation-error 740 diagnostics. Evidence: additions 1077, 1262–1265.
- Fixed early Pause and internal mutation wakes racing the startup loader event and losing the entry stop; preserve Pause priority, arm the entry before releasing the verified loader event, and retain the separate helper obligation. Evidence: additions 1281, 1374–1378, 1390–1394.
- Fixed saved FILE breakpoints being skipped when byte validation completed before matching-file identity arrived; matching identity now reopens reconciliation and is supplied before checked address translation. Evidence: additions 1397–1406, 1469.
- Fixed Step Over/Out deadlocks when a callee needed a suspended peer. Peers are suspended only during software-breakpoint byte exposure; the source CALL trap is rearmed before peers run while the thread-bound return trap waits. Evidence: additions 1275–1284.
- Fixed exclusive stepping when a peer is genuinely terminating: only exact `STATUS_THREAD_IS_TERMINATING` permits omission without a suspend count; live access denial, invalid handles and other errors still refuse safely. Evidence: `docs/NATIVE_PEER_STEPPING.md`; additions 482–483, 1300–1302.
- Fixed Pause choosing the injected break helper after the initial application thread exited. Prefer a usable retained selected thread, then initial thread, then usable peer with checked real context. Evidence: additions 1334–1339.
- Made Pause failures publish the immediate Windows error for the current session; coalesced pending requests and added one visible toast per new mutation-error revision. Attach failures retain useful Windows details. Evidence: additions 1279–1280.
- Moved EXE, DLL, Authorization Watch and Adaptive Unpack launches to the cancellable lifecycle worker; captured source ownership gates completion navigation. Evidence: `docs/current/contracts/native-execution.md#owned-launch-lifecycle`, `src/Core/Debugger.cpp` and App launch owners.
- Removed the synchronous OS heap-inventory stall from attach: bounded cancellable 250-ms pre-attach wait, one process-wide query, exact process-instance evidence and explicit unavailable/partial state. Evidence: additions 1290, 1296.
- Preserved `PEB.BeingDebugged` so initial Windows stops, Pause and running Detach remain usable; the existing policy can still normalize `NtGlobalFlag`, and UI coverage states the retained limitation. Evidence: additions 1297–1298.
- Fixed process/thread handle lifetime by owning duplicates before publication and closing only owned handles; retained exact original-object cleanup through thread exit and numeric handle reuse. Evidence: additions 1314–1317.
- Added retained exit metadata with validity-bearing code, PID/session, event thread and provenance. Missing event delivery now uses a signaled owned process handle to report Terminated; zero and 259 remain legitimate observed codes, and detach preserves the observation. Evidence: additions 1271–1273, 1315–1324.

## Checked commands, breakpoints and target writes

- Replaced ambient execution/Record/RunTo queues with exact-pause requests and a bounded immutable receipt journal distinguishing admitted, dispatched, stopped, interrupted, recovering and retired outcomes. Same-RIP later stops cannot inherit a command. Evidence: additions 476, 509, 526; `docs/current/contracts/native-execution.md`.
- Added explicit register-capture validity and recovery by checked paused-thread reselection. Failed capture retains historical display without granting current execution, write, Follow or branch-proof authority. Evidence: additions 509; `src/Core/RegisterInspectionController.*` and native-execution contract.
- Unified scalar, text-buffer and checked accumulator edits around exact pause/thread/module ownership, full modeled-context verification and verified rollback. Pointer storage and original-handle repair remain owned if restoration is uncertain. Evidence: additions 536, 676; native-execution contract.
- Migrated Select/Freeze/Thaw to checked requests using thread incarnations and monotone freeze leases. Duplicate Freeze acquires no second count; Thaw releases only its exact owned increment. Evidence: additions 613–614; `src/Core/DebuggerThreads.cpp`, native-execution contract.
- Migrated software-breakpoint create/remove/enable/condition/every-N operations to bounded FIFO requests, exact record/configuration identities and per-row receipts. Stale same-address replacement rows cannot receive old results. Evidence: additions 568, 660; `docs/current/contracts/native-breakpoints.md`.
- Made FILE breakpoint changes transactional across address/enabled/condition/every-N state and undo history before native admission. Removal and undo preserve the complete intent; native failure leaves saved intent visible; undo does not silently issue native mutations. Evidence: additions 568, 660; `docs/current/contracts/breakpoint-watch-intent.md`.
- Fixed conditional-breakpoint pointer-width reads and unknown handling: partial/unreadable memory cannot masquerade as zero or satisfy a condition; unavailable thread context preserves a visible stop with diagnostics. Evidence: additions 660; `src/Core/DebuggerBreakpoints.cpp`.
- Hardened internal wake/Pause attribution with exact request, system-export, module and helper-thread witnesses so unrelated program INT3 events cannot be swallowed. Evidence: additions 622; native-breakpoints contract.
- Fixed parked/temporary/deferred-rearm ownership, including failed Step Over preparation restoring the original exposed-byte obligation; failed rearm/TF cleanup remains repair work, never permission to resume. Evidence: additions 752–760; `DebuggerHeldEvent.h`, `DebuggerStepOff.h`, `DebuggerParkedBreakpoint.h`, `DebuggerTemporaryBreakpoint.h`.
- Fixed a queued peer INT3 arriving during another thread's step-off: replay only after proving exact peer/owner incarnations, suspension, current trap ownership, byte and RIP; retain the original step plan. Evidence: additions 771–772.
- Retire software and borrowed temporary breakpoint ownership on exact DLL unload without restoring into a same-base replacement. Temporary capture masking now also validates its optional DLL incarnation. Evidence: additions 692, 1477.
- Fixed masked reads omitting entry/RunTo/Step Over/Step Out temporary traps; retain exact original byte plus owner revision, retry reads across ownership transitions, and never mask an unowned INT3. Evidence: additions 1362–1366.
- Migrated hardware-breakpoint edits to bounded receipts and exact captured threads, preserving original-handle rollback; retained DR6 causes through verified clear with event/stop/configuration identity, including late causes after slot removal. Evidence: additions 702–713; native-breakpoints contract.
- Unified native memory writes into checked asynchronous scalar/batch requests with expected originals, ordered outcomes, complete readback/protection/cache verification and reverse rollback. FILE/LIVE provisional patches preserve atomic FILE decisions and native repair obligations. Evidence: additions 532, 597–598; `docs/current/contracts/native-memory.md`.
- Prevented same-process passive memory writes bypassing debugger ownership; PID/creation-time leases survive failed detach while passive reads remain available. Evidence: additions 555, 560; `ProcessMemoryOwnership.h`.
- Routed trace, Server Watch, Authorization Watch and GML numeric mutations through the shared command journal; preparation failure preserves previous policy, partial writes preserve repair, and observer shutdown/exit clears published request state. Evidence: additions 744, 752–753; `DebuggerObservers.cpp`.

## Live inspection, memory access and execution history

- Added richer asynchronous process selection: visible window title, full path, parent, truthful architecture/query status, multi-term filtering and PID/creation-time revalidation to distinguish a launcher from its actual child. Evidence: new `ProcessCatalog` and `MatchProcessFilter`/`ValidateProcessSelection` in `src/Core/ProcessManager.cpp`; `docs/MEMORY_ACCESS_CAPTURE.md`.
- Added **Find what writes/accesses this value** from Memory Tools results, address-table rows and viewer spans, using aligned native hardware watches with explicit Continue/Pause/Step controls. Supports 1/2/4 bytes and 8 bytes on x64. Evidence: `src/Core/DebuggerMemoryAccess.cpp`, `src/Tabs/MemoryToolsTab.cpp:2524`; `docs/MEMORY_ACCESS_CAPTURE.md`.
- Added bounded access records with actual hit thread, code/module identity, bytes, caller continuation, counts and drops. Distinguishes the post-access trap PC, conservative backward writer candidates and event-owner-proved single-step origin; Run to candidate + Step Into provides explicit verification. Capture owns its slot, preserves analyst slots and retains failed removal visibly. Evidence: `MemoryAccessCapture.h`, `DebuggerMemoryAccess.cpp`; memory-access guide.
- Added explicit focused action tracing for selected function entry/call/return/write sites and value watches, retaining before/after validity and exact process/module/code provenance. Bounds: 16 functions, 64 software sites, 4,096 events and 30 seconds. This complements the behavior-discovery workflow. Evidence: `ActionCapture.h`, `DebuggerActionCapture.cpp`; `docs/BEHAVIOR_DISCOVERY.md:54`.
- Added bounded exact-owner caches for live pointer/string hints and RIP-row register strings. Same-frame memory/register edits, module changes and helper mutations retire stale captures; symbol enrichment is asynchronous and can retry contention without repeating native reads. Evidence: additions 560, 572, 669, 732–737; `docs/current/contracts/live-inspection.md`.
- Improved Watch with ordered transactional persistence/history, duplicate and parse-error retention, exact displayed-row removal and an independent clipped observation cache. GPR aliases respect AH/EAX widths and signed display; partial values, deferred work and known zero remain distinct. Also fixed displacement arithmetic including `INT64_MIN`. Evidence: additions 552, 579; Watch contract.
- Unified main and compact stack panels around a fixed 128-row exact-owner observation cache with shared read/check budgets. Follow/edit reread the displayed original, Copy keeps the popup's opening value, stale owners refuse, and pending write repair survives display retirement. Fixed clipped editor focus and full-width hex input at zoom. Evidence: additions 627–628, 659–670; `NativeStackObservation.*`, `BinaryViewStack.cpp`.
- Hardened Memory Tools handoffs, native byte reads and text searches with typed runtime addresses and captured process/session/document/decoder ownership; invalid/overflowing requests refuse before I/O, and region/xref coverage retains partial/read/error state. Evidence: additions 505, 636, 661; native-execution and memory-tools contracts.
- Added automatic observed near-RET/RET-imm16 context during stepping, Step Out and Record, retaining the newest 128 real source/destination/stack-pointer transitions and a Returns shortcut. Evidence: additions 999–1005; `ReturnHistory.h`, `docs/EXECUTION_HISTORY.md`.
- Added per-invocation direct/indirect CALL IDs, parent/depth, exact return-slot matching, recursive instances and Open/Returned/Interrupted states. Gaps, skipped calls, edits and eviction retire active ancestry rather than inventing a caller. Evidence: additions 1007–1013.
- Added the default expandable named call tree, flat Calls/Returns alternatives, explicit unknown/gap labels and checked links; **Follow current call** expands/scrolls exact invocation ancestors only at new stops and preserves manual browsing when disabled. Evidence: additions 1015–1026.
- Improved existing Execution History with captured register before/after differences and verified debugger-step provenance. Ignore TF/RF; interrupted intervals and final unexecuted observations remain unknown, with REP/SS caveats. Browsing remains read-only, never process rewind. Evidence: `docs/INVESTIGATION_LEARNING.md:95`, `ExecutionChanges.h`, `DebuggerExecution.cpp`.

## Modern .NET / C# managed debugging

- Added **Communications → .NET / C#**, with CoreCLR launch/attach, verified source breakpoints, pause/continue/step into/over/out, source preview, thread/frame/scope selection, typed variables and output. Evidence: `docs/DOTNET_DEBUGGING.md`; additions 1456, 1486.
- Embedded a pinned hash-verified NetCoreDbg adapter and fixed required resource inventory with licenses, private extraction and normal shutdown cleanup; explicit adapter override remains available and no debugging-time download occurs. Evidence: `ManagedDebuggerPackage.*`, `tools/prepare_managed_debugger.ps1`, managed guide.
- Added bounded asynchronous DAP framing/queues/pipe I/O, stalled-write cancellation, handle whitelisting, immutable snapshots, exact session/stop reply rejection and diagnostics. Immediate Starting publication closes native/managed competing-admission races. Evidence: additions 1457, 1488.
- Added managed-thread fallback when a paused native worker has no managed stack; fixed nested Variables Back navigation by retaining bounded child references for the selected frame; normalized source separators consistently for breakpoint creation/removal and frame/source keys. Evidence: additions 1457, 1465, 1487.
- Made launched-versus-attached ownership explicit: attached Disconnect leaves the process running; **End launched target** terminates an adapter-launched process, also on app shutdown. Modern compatible runtime/PDB/source required; classic .NET Framework, managed assembly decompilation and mixed native/managed stepping are not implemented. Evidence: additions 1458; managed guide.

## JavaScript / Electron source inspection

- Added a Sources workspace and File/Ctrl+K **Open JavaScript / Electron** workflow for JS/MJS/CJS/JSX, ASAR, package.json and adjacent Electron app packages, plus Binary View's **Open app sources** handoff. TypeScript/JSON/HTML/CSS are inspectable original text. Native document/debugger state stays independent. Evidence: `SourcesTab.*`, `JavaScriptPackage.*`; `docs/JAVASCRIPT_ELECTRON_SOURCES.md:1`.
- Added package-relative filtering, declared entry navigation, clipped function selection, text/line search, Original/Python/side-by-side views and exact generated-to-original byte navigation, including multiple functions on one minified line. Long lines and large inventories page without the former 200,000-row display truncation. Evidence: source guide 39–58, 109–118.
- Added pinned Tree-sitter AST translation for bundled JavaScript functions, arrows, classes, destructuring/spreads, templates/regex, optional/nullish/logical expressions, switch/exception/loop control, generators, async and module declarations. Exact lexical binding identities preserve shadowing and expose checked const/import writes. Evidence: `JavaScriptAst.cpp`, `JavaScriptBindings.cpp`; source guide 59–88.
- Added cached Readable and Detailed Python, default beautification, syntax colors, complete original copying and displayed-source copying with preserved byte maps. Unknown syntax/limits explicitly mark incomplete output; ordinary-looking Python remains explanatory pseudocode, not a runnable JS port. Evidence: `JavaScriptBeautifier.cpp`, `JavaScriptSyntax.cpp`; source guide 24–58.
- Added cancellable worker-owned package reads/translation/render rows, stable file identity and checked archive ranges, path/junction refusal and explicit source/header/node/output limits. No source is executed/extracted. No V8-cache recovery, source-map application, package editing/debugging or encrypted/native-addon recovery; ASAR hashes are not authenticity-verified. Evidence: source guide 90–120.

## GameMaker integration improvements

- Replaced build-specific reader constants with explicit validated layout/profile data shared by host, helper and dispatch gate; compiled profiles and POD runner bindings carry capabilities and unwind proof. Forged pinned bindings and malformed offsets refuse. Evidence: `GameMakerRunnerLayout.h`, `GameMakerRunner.cpp`; `docs/GAMEMAKER_RUNNER.md:97`, 272 onward.
- Added bounded executable-section signature discovery with unique-match, hook-byte, RIP-target and cross-capture agreement checks. Explicit **Authorize unverified adapter** permits an experimental discovered runner to hook/read/step; numeric editing remains disabled, and unverified status stays visible. Evidence: `GameMakerRunnerDiscovery.*`, `CommunicationsTab.cpp:1232`, runner guide.
- Removed the executable-name pin in favor of main-image identity/profile selection; exact verified adapters retain full authority. Unverified discovery has not been validated on a second build, assumed layout fields and relay exception unwinding remain limitations. Evidence: runner guide 304–334; `DebuggerGameMaker.cpp`.
- Integrated saved GML breakpoint/watch intent into prepared document transactions and shared history, plus checked numeric mutation receipts and original-process slot repair. Helper mutations retire native observation caches. Existing GML source reconstruction, YYC debugging, packed operand-stack values and complex edits remain unavailable. Evidence: `DocumentGameMaker.*`, additions 613–614, 744; `GAMEMAKER_DEBUGGING.md`.

## Live loading, static recovery and PE reconstruction

- Moved automatic matching-file validation and live-module reading/parsing/hashing off the UI to cancellable exact-source/session/module workers; show phase/cancellation, reject stale commits, preserve failed recovery results and retryable save failures. Evidence: additions 1291–1294, 1469.
- Fixed automatic AttachMain/HostedDll activation losing Live Assembly and stale same-RIP instructions after an unseen resume/stop; reissue exact-owner handoff after document retirement and key refresh to stop/thread identity while preserving viewport and failed-read retries. Evidence: additions 1341–1346.
- Prevented cancelled/superseded automatic captures restarting after unrelated saves for the same module incarnation; manual capture and genuine failed-save retry remain available. Evidence: additions 1358–1359, 1469.
- Hardened the existing adaptive recovery path with immutable source metadata, sparse validity-bearing observations, exact module/pause reconstruction ownership, bounded sampling on original thread handles, retained storage accounting and explicit partial/overload/cancel states. Evidence: additions 713; `AdaptiveUnpack*.cpp`, `docs/current/contracts/adaptive-unpack.md`.
- Added **Auto Unpack** as an immediate static-recovery command with progress/evidence, stale manual-OEP reset, patch-state refusal and source-checked handoff to adaptive review without auto-running a target. Evidence: additions 1061–1064.
- Fixed compressed section raw tails, exact-limit LZMA terminal markers and nonzero recovered padding; added bounded candidate retries in renamed sections/overlays, exact output lengths and complete-PE requirements for destinationless candidates. Evidence: additions 1062–1064.
- Added bounded cancellable x64 CRT entry-candidate recognition using exact wrappers, cookie references and active runtime-function records, with explicit source-bound **Use candidate OEP**. Ambiguous/incomplete results cannot silently select an entry; non-executable manual entries refuse. Evidence: additions 1072–1074.
- Corrected Adaptive/Passive/save/report wording to distinguish validated entry and analysis reconstruction from verified application startup. Recovered save extension now follows the recovered PE's own EXE/DLL header; malformed/unidentified bytes use `.bin`. Evidence: additions 1085, 1416.
- Fixed import reconstruction's overly broad IAT directory changing writable/executable page protections; retain safe narrow ranges and transactionally refuse unsafe mixed/page-overlapping layouts. Evidence: additions 1096–1099.
- Preserved direct-export aliases/named-versus-ordinal identities and original valid ILT names instead of arbitrary same-address import selection; reject ambiguous/incomplete/conflicting uncovered slots and oversized evidence, with visible unresolved counts. Evidence: additions 1117–1120; `AdaptiveUnpackImports.cpp`, `PassiveDump.cpp`, `PeUnpack.cpp`.
- Fixed trimmed zero tails losing original mapped extents/SizeOfImage/TLS storage, low-alignment PE file-offset/RVA layout and gap/trailing bytes, and load-config pointers rebased twice in overlapping ranges. Relocation failures roll back to explicit runtime-base fallback; bounded retained-TLS diagnostics remain warnings, not restart proof. Evidence: additions 1126–1141.
- Fixed recovered-save completion opening stale results after a newer recovery/dialog/source replaced them; save completion remains valid but automatic loading retires, and an older load cannot clear a newer report/error. Evidence: additions 1424–1425.
- Added early lazy FILE listing publication while discovery/string analysis runs, plus exact UTF-8/UTF-16 byte searches independent of inventory/preview limits. Fixed Unicode surrogate encoding, overlay/file-only results with valid-zero offsets, Hex handoff and Ctrl+K offset indexing. Evidence: additions 1413–1414, 1422–1423, 1450; `docs/RECOVERED_FILE_WORKFLOW.md`.
- Fixed LIVE string scanning to continue beyond unreadable pages with bounded fallback and cross-chunk encoding/run preservation; report requested/attempted/read bytes and partial scope instead of claiming exhaustive coverage. Evidence: additions 1415; recovered-file guide.
- Recovery limitation: recovered CheatGear sections/entry candidates are analysis artifacts; no fully runnable/deprotected reconstruction or explanation of its `0xDEADC0DE` exit is established. Experimental bootstraps/emulator/import-cell diagnostics were not integrated into the product. Evidence: additions 1112–1113, 1122, 1418, 1426.

## Symbols, library identification, ABI bindings and Binary Diff

- Added bounded worker-owned static PDB typed/public-function catalogs with sanitization, address deduplication, typed-over-public precedence, cancellation and generation retirement. Binary View adopts authoritative names, keeps PDB-only rows navigable without inventing CFG ownership, and preserves analyst Undefine/rename. Evidence: additions 348–360; `SymbolService.*`, `SymbolResolver.*`.
- Added conservative snake-case aliases and exact lookup candidates for resolved/user/guessed C++ names, exact-before-fuzzy navigation, and name-derived predicate/API purpose hints with provenance and malformed/generated-name refusal. Evidence: additions 341–360.
- Extended provider-backed symbol locals with storage, width and query scope; unified immutable function/argument/stack/signature bindings with persistent Types metadata and explicit signature precedence. Evidence: additions 407, 1449–1451, 1470.
- Added asynchronous live-export parsing/lookup keyed to exact document/decoder/module/memory ownership and bounded retained catalogs; unknown/partial bytes never fabricate exports and failed/budget results require explicit retry. Evidence: additions 692; `LiveExportCatalog.*`, `docs/current/contracts/live-exports.md`.
- Improved signature scans with one active/latest-pending bounded worker, nonjoining replacement/cancel, exact FILE/native ownership and explicit admission/coverage/failure states; stale same-base module results cannot authorize actions. Existing ordinary persistent pattern library was not newly added. Evidence: additions 713; `SignatureScanService.*`, scanner contract.
- Added automatic complete-body x86/x64 **Library Code** matching independent of Guess, with 21 shipped signatures (18 authored bodies for six C routines across three ABIs, plus 3 exact MSVC/UCRT bodies), byte/architecture/bounds/return validation, ambiguity refusal and comparison budgets. Names preserve analyst/export precedence and disclose compatible-body provenance rather than compiler/vendor proof. Evidence: additions 966; `LibraryCode.*`, `LibraryCodeMsvcCatalog.inc`, `docs/LIBRARY_CODE_SIGNATURES.md`.
- Added **Sig Scanner → Library Code** learn/import/export workflow and durable custom corpus with atomic backup/retry, strict JSON, never-reused IDs, deduplication/conflict handling and digest-keyed analysis caching. Learning reloads exact FILE/patch/decoder ownership and refuses unsupported/incomplete/LIVE bodies; authored names are analyst assertions. Evidence: additions 967; `LibraryCodeDatabase.*`, `docs/LIBRARY_CODE_DATABASE.md`.
- Added LIB filtering and signature provenance; FILE patches/revert and catalog changes retire names and dependent decompiler caches immediately. Split-body matching allows only owned code plus justified internal padding. Evidence: additions 968, 1470; library-signature guide.
- Fixed section-aware Binary Diff pairing to use each candidate once, ordered unique name/address then name then address matches, leaving ambiguous duplicates unmatched. Added/removed sections contribute actual backed bytes and remain selectable. Evidence: additions 969; `SectionDiff.h`, `BinaryDiffTab.cpp`, `docs/PATCHED_VERSION_DIFF.md`.
- Fixed aligned section hex/ASCII and disassembly navigation to use each side's own raw offset, with section-relative Prev/Next/F3, explicit missing bytes, whole-file restoration and exact counts despite capped navigation regions. Added bounded cancellation during indexing/comparison. Evidence: patched-version guide.


## Image ownership, component boundaries and asynchronous work

- Added distinct `ImageVA`, `FileOffset` and `RuntimeVA` types and a dependency-light document navigation owner. Navigation/history and patch requests now retain their address space, with captured target ownership for LIVE actions and valid address zero. (`src/Core/AddressTypes.h:1`, `src/Core/DocumentNavigation.h:1`; new files relative to base; `additions.md:467`.)
- Analysis/export jobs now own immutable `BinaryFile` snapshots, including exact bytes, decoder inputs, raw mappings, entry points and landmarks. Byte storage is copy-on-write, unchanged revisions reuse a weak snapshot, and direct mutation cannot change an already submitted job's image. (`src/Core/BinaryFile.cpp:474`, `src/Core/OwnedImage.h:10`, `docs/current/OWNERSHIP.md:3`.)
- Image writes, replacement, decoder changes and patch commits retire queued work/results without waiting for an old decoder; epochs/publication generations prevent stale adoption. Closing still joins worker lifetimes. (`src/Core/DocumentContext.cpp:126`, `docs/current/OWNERSHIP.md:26`.)
- Split PE, ELF, Mach-O, JVM and GML parsing into independent format parsers with shared checked mapping and immutable loader metadata. Parsing publishes metadata only on success; raw metadata edits prepare replacement records before publication, preserving the previous revision on allocation refusal. (`DisasmStudio.sources.props:11`, `src/Core/BinaryImageMetadata.h:1`, `src/Core/BinaryFormatBuilder.h:1`, `src/Core/BinaryFile.cpp:386`.)
- Replaced nine `std::async` launch sites in binary/raw opening, artifact writes, activity comparisons, GML preparation and signature-library I/O with explicit `OwnedTask` lifetimes. Preparation precedes publication; ready-but-unconsumed work cannot be overwritten; completion follows captured-input cleanup; close/exceptional consumption join. (`src/Core/OwnedTask.h:24`, `docs/current/OWNERSHIP.md:50`, `additions.md:629`.)
- Fixed cancelled ready loads still staging a binary, GML preparation cleanup under debugger locks, failed adoption leaving a preparation nonterminal, and durable signature results being lost or repeated when optional UI refresh failed. (`docs/current/OWNERSHIP.md:54`, `additions.md:630`; corresponding authored owned-task/artifact/GML/UI regressions are in the current manifest.)
- Live module opening now reads and parses in the bounded App load task with exact source document/image/decoder/target/module/load-event witnesses; it rechecks ownership around staging and final-save publication. Partial/unknown reads stay explicit, and an optional refresh allocation failure cannot undo a successful load. (`docs/current/OWNERSHIP.md:61`, `additions.md:677`.)
- Reusable document clear/close and multi-document close prepare replacement state and final-save owners before publication. A later save failure retains collection membership/active document; terminal destruction attempts final saves and joins/destroys members without allocating reusable reset state. (`src/Core/DocumentContext.cpp:884`, `docs/current/OWNERSHIP.md:34`, `additions.md:679`, `additions.md:692`.)

## Document transactions, history and safe saves

- Removed public mutable project access and separate dirty-marking compatibility paths. Names, comments and bookmarks use exact document/image/byte/project/history tickets, prepared allocation-free publication and one document-owned undo/redo stream, capped at 128 entries/8 MiB. Refused/no-op edits preserve redo and accepted edits advance the project revision once. (`src/Core/DocumentEdit.h:18`, `src/Core/DocumentContext.cpp:199`, `docs/current/contracts/document-save.md:7`, `additions.md:619`.)
- Replaced whole-collection copies for ordinary annotation edits with prepared map nodes/string/bookmark-row deltas and matching incremental UI mirrors. Missed generations trigger refresh, and stale mirrors cannot overwrite authoritative project state during saves. (`src/Core/DocumentEdit.h:112`, `docs/current/contracts/document-save.md:14`, `additions.md:493`.)
- Migrated FILE patch creation/removal, sets, ordered batches and hot-patch source/history into document transactions. Preparation captures pristine physical bytes and history before worker retirement, preserving patch order and no-op/refusal behavior. Saved-patch recovery/explicit forget now require original installation authority and cannot silently rebase after byte edits. (`src/Core/DocumentPatch.cpp:107`, `src/Core/DocumentPatch.cpp:315`, `src/Core/DocumentPatch.cpp:399`.)
- Migrated function/data override edits into combined transactions with sparse history, bounded batch planning and explicit history barriers for oversized supported changes. The modal retains its opening witness and cannot clear an unseen containing data span. (`src/Core/DocumentOverride.cpp:79`, `docs/current/contracts/document-overrides.md:7`.)
- Semantic metadata transfer now owns immutable comparison values and an explicit active FILE-side image/decoder witness. Names/comments/bookmarks/prototypes are prepared as one history entry; stale comparison authority rejects the batch, while current accepted subsets retain row diagnostics. Equal pristine hashes cannot accidentally substitute both comparison sides. (`src/Core/DocumentSemanticTransfer.cpp:95`, `src/Core/DocumentSemanticTransfer.cpp:245`, `docs/current/contracts/document-overrides.md:13`.)
- Notes and algorithm labels now use exact-ticket transactions. Consecutive Notes edits coalesce only in a document-minted session; unrelated edits/history replay break coalescing, and returning to the original text removes an empty group. Long UTF-8 notes are preserved or explicitly refused rather than truncated; widget copyback keeps the original buffer alive and optional refresh failure cannot revoke a committed edit. (`src/Core/DocumentAnalystMetadata.cpp:214`, `src/Core/DocumentAnalystMetadata.cpp:364`, `docs/current/contracts/analyst-metadata.md:19`, `docs/current/contracts/analyst-metadata.md:51`.)
- Native Watch saved-expression append/remove now uses ordered transactions with duplicate/invalid-expression preservation and atomic compiled mirrors. Stale image/row ownership cannot remove a newer row, and save no longer writes stale whole Watch vectors. (`src/Core/DocumentAnalystMetadata.cpp:119`, `src/Core/DocumentAnalystMetadata.h:35`, `docs/current/contracts/analyst-metadata.md:52`.)
- FILE breakpoint address/enabled/condition/every-N intent now shares document transactions/history and prepared mirrors; all fields survive removal/undo consistently. Oversized every-N values refuse instead of accepting values that cannot persist exactly. Native arming remains a separate checked effect. (`src/Core/DocumentBreakpoint.cpp:176`, `src/Core/DocumentBreakpoint.cpp:253`, `additions.md:568`.)
- Saved GML breakpoint/watch intent and Connections timeline append/clear now have dedicated transaction owners and shared sparse history. They preserve ordered duplicates, validate exact identities and persistence budgets, bound timeline growth, and distinguish saved intent from native/helper authority. (`src/Core/DocumentGameMaker.cpp:104`, `src/Core/DocumentConnections.cpp:138`, `docs/current/contracts/analyst-metadata.md:7`.)
- Accepted synthesis and scoped value-name metadata now require the producing image/decoder/analysis/request witness; a fresh metadata ticket cannot authorize an obsolete worker result. Evidence/history preparation precedes publication. (`src/Core/DocumentAnalystMetadata.h:8`, `src/Core/DocumentAnalystMetadata.h:37`, `src/Core/DocumentAnalystMetadata.cpp:263`, `docs/current/contracts/analyst-metadata.md:33`.)
- Listing layout/cursor persistence now uses checked view checkpoints outside analyst undo. Pending layout changes block save/close/replacement until resolved; cursor-only movement neither causes autosave nor discards pending layout intent. (`src/Core/DocumentContext.cpp:484`, `src/Core/DocumentContext.cpp:490`, `docs/current/contracts/analyst-metadata.md:25`.)
- Save snapshots and receipts are minted together. Background saves use an owned packaged task/thread, publish in-flight state only after launch, and cannot mark later edits saved. Synchronous flush/durable Types save claim publication before storage so callbacks cannot reenter mutation; failed preparation/storage preserves dirty state and drafts. (`src/Core/DocumentContext.cpp:458`, `src/Core/DocumentContext.cpp:562`, `src/Core/DocumentContext.cpp:638`, `src/App.cpp:1664`.)
- Clearing history now retires prepared replay and Notes coalescing through a separate history generation, without dirtying the project or invalidating a valid save receipt. (`src/Core/DocumentEdit.h:23`, `src/Core/DocumentContext.cpp:206`.)

## Persistent Types, aliases and notebook integration

- Added native function-signature applications and function-scoped argument/register/stack bindings to the existing stable-ID Types registry. Nested schema 2 reads schema 1; full-width addresses/IDs and signed offsets are serialized losslessly. Validation rejects missing references, incompatible register widths, overlapping variables, duplicate identities and invalid layouts. (`src/Core/TypeSystem.h:38`, `src/Core/TypeSystem.h:52`, `src/Core/TypeSystem.h:66`, `src/Core/ProjectAnnotationCodec.cpp:52`, `docs/PERSISTENT_TYPE_ANNOTATIONS.md:60`.)
- Added immutable type snapshots and bounded x86/x64 propagation into pseudocode: explicit ABI entry arguments, tracked pointer copies, exact-width field reads/stores, constant nested/array offsets, typed globals and explicit callee returns. Shared definition edits invalidate consuming local/worker output; names also reach FILE symbols/readable exports with analyst rename precedence. Clobbers, conflicting paths and uncertain widths stop propagation. (`docs/PERSISTENT_TYPE_ANNOTATIONS.md:28`, `src/Core/DataFlowTyped.cpp:1`, `tests/type_propagation_test.cpp:1`.)
- Types definition/preset/application/removal and metadata changes now use prepared transactions and history. Dirty definitions survive document switches/replacement/exit; Save/Discard/Cancel binds the owning image, and durable Save refuses ephemeral LIVE-only images while retaining the draft on validation/store failure. (`src/Core/DocumentTypes.cpp:185`, `src/Core/DocumentTypes.cpp:275`, `docs/current/contracts/analyst-metadata.md:45`, `docs/current/contracts/analyst-metadata.md:54`.)
- Added exact value-lifetime aliases, immutable binding snapshots and alias-aware analysis cache identity. A label binds the specific value definition/parameter and matching image/decoder evidence rather than every later use of a register; unmatched labels remain inactive, and saved-name rendering refusal preserves the existing metadata. (`src/Core/ValueAnnotation.h:1`, `src/Core/ProjectAnnotationCodec.cpp:251`, `src/Core/DocumentAnalystMetadata.cpp:263`, `additions.md:407`, `additions.md:779`.)
- Resolved the independent schema-6 value-alias and investigation-notebook developments with an explicit schema-7 writer and readers preserving both additive fields. Versions 1–5 remain readable; notebook records validate stable IDs, owning content hash, full addresses/bytes, bounded text and explicit verdicts before replacing project state. (`src/Core/ProjectCodec.h:13`, `src/Core/ProjectSchema.cpp:99`, `src/Core/ProjectAnnotationCodec.cpp:730`, `docs/INVESTIGATION_NOTEBOOK_AND_PRACTICE.md:7`.)
- Notebook edits now use checked transactions and bounded undo/redo, verify new evidence against current FILE bytes, retain stale existing evidence for annotation, and preserve rejected UI drafts with Retry/Discard. Practice sample materialization uses atomic create-without-replace so a modified or concurrently created file is never overwritten; ordinary asynchronous document opening follows. (`src/Core/DocumentAnalystMetadata.cpp:80`, `src/Core/DocumentAnalystMetadata.h:44`, `src/Core/AtomicFile.cpp:229`, `docs/INVESTIGATION_NOTEBOOK_AND_PRACTICE.md:8`.)
- Split monolithic project persistence into identity/schema migration, annotation, session and patch codecs while preserving patch ordering, validated sidecar replacement and older-version migration behavior. (`src/Core/Project.cpp:29`, `src/Core/ProjectCodec.h:19`, `src/Core/ProjectSchema.cpp:6`, new `ProjectAnnotationCodec.cpp`, `ProjectSessionCodec.cpp`, `ProjectPatchCodec.cpp`; `additions.md:474`.)

## Analysis execution, caching and evidence owners

- Separated scheduling/publication (`AnalysisService`), execution/cache reuse (`AnalysisExecutor`) and triage computation (`AnalysisTriagePass`). Added named image/decompile requests, variant target payloads, declared pass input/dependency policies and single typed result/failure deliveries. Incompatible or missing request payloads fail with caller identity; old positional bulk adapters are removed. (`src/Core/AnalysisRequests.h:18`, `src/Core/AnalysisPass.h:43`, `src/Core/AnalysisOutputs.h:63`, `src/Core/AnalysisService.cpp:184`.)
- Immutable prerequisite owners prevent a moved delivery or cache eviction from draining another pass's dependencies. String and listing-layout passes avoid creating decoders; both success and failure recheck epoch/retirement while publishing under the queue mutex. (`src/Core/AnalysisDependencies.h:10`, `docs/current/contracts/analysis.md:59`.)
- Fixed stale analysis reuse after direct byte writes by adding a cancellable current-byte digest keyed by weak storage ownership and image revision. Mapping/patch/order/schema and pass-specific type/alias/authority inputs participate in cache identity; unrelated inputs are projected out of passes that do not consume them. (`src/Core/AnalysisDigest.h:1`, `src/Core/AnalysisExecutor.cpp:196`, `docs/current/contracts/analysis.md:49`, `additions.md:478`.)
- Extracted immutable triage image/function/instruction/local/lineage/scalar/reply/predicate/path/trail/ranking/advice owners with producer/row identities, bounded cancellation checkpoints, retained-output budgets and rejection of cross-invocation joins even at the same address. (`src/Core/TriageImageEvidence.h:1`, `src/Core/TriageFunctionEvidence.h:1`, `src/Core/TriageInstructionFacts.h:1`, `src/Core/TriageEvidenceBudget.h:1`, `docs/current/contracts/analysis.md:71`.)
- Corrected retained-memory accounting for nested triage strings/vectors, typed output models and unannotated baselines. Saturating arithmetic prevents overflow from making oversized results cache-eligible or displacing valid entries. (`src/Core/AnalysisRetainedSize.h:9`, `src/Core/AnalysisOutputs.cpp:1`, `docs/current/contracts/analysis.md:67`, `additions.md:731`, `additions.md:764`.)
- Extracted retained selected-instruction authority and listing topology/page caches into controllers with complete owner/revision keys. Preparation failures cannot leave stale authority; provisional-prefix reconciliation retires stale rows; JVM lookahead and prefix-cache identity stop at data islands. (`DisasmStudio.sources.props:18`, `docs/current/contracts/analysis.md:17`, `docs/current/contracts/analysis.md:35`.)

## Builds, test infrastructure, CI and documentation

- Added canonical production source ownership and Foundation/WindowsServices/UI component libraries plus the shared Runtime archive used by app and UI tests. Current inventory is 227 production translation units: 115 Foundation, 81 WindowsServices and 31 UI. Source checks reject unregistered/duplicate objects and forbidden transitive native/UI dependencies; whole-archive checks verify exact inventories and lower-layer links. (`DisasmStudio.sources.props:1`, `tools/validate_build_sources.ps1:1`, `tests/check_build_boundaries.ps1:1`.)
- Centralized VS2022/v143 selection across app, tests and practice builds, selected the x64 host librarian/linker for the large combined archive, separated component intermediate/PDB paths, and fixed archive debug-symbol ownership with embedded `/Z7` data and full application `/LTCG`. App output is `build/Release`; tests/evidence live under `build/Tests`. (`tools/BuildToolchain.ps1:1`, `build.ps1:1`, `docs/BUILD_AND_TEST_TARGETS.md:1`, `additions.md:444`, `additions.md:480`.)
- Added one manifest for test inventory, reusable nonrecursive dependency sets, Core/Live/Integration classification and generated-program phases; the batch runner is now a compatibility wrapper. Per-invocation summaries update atomically and retain incomplete/running state and failure logs. (`tests/tests.manifest:1`, `tests/run_core_tests.ps1:1`, `tests/run_core_tests.bat:1`.)
- Added incremental object caching based on compiler bytes/path, flags, include environment, working directory, source and transitive-header hashes. Immutable object generations and mutex-protected publication fix linker/cache races; locked metadata publication can fall back to the already verified fresh object. Relative output/dependency/interpreter/cache paths now resolve in the caller's provider location. (`tests/TestObjectCache.ps1:3`, `tests/TestObjectCache.ps1:22`, `tests/TestObjectCache.ps1:65`, `additions.md:575`.)
- Added bounded child-process execution: tests start suspended in private kill-on-close Windows jobs, and execution plus output draining share a deadline. Parent-exit/descendant-pipe escapes are closed; exact owned child cleanup and timeout diagnostics are retained. (`docs/BUILD_AND_TEST_TARGETS.md:21`, `tests/TestProcess.ps1:1`; new test-process helper and runner contract tests relative to base.)
- Generated C11/C++20/Python programs are now mandatory declared test phases with emitter/compile/run failure propagation and artifact hashes, not merely text snapshots. Python assertions must be enabled. (`tests/GeneratedPrograms.ps1:1`, `tests/tests.manifest:1`, `docs/BUILD_AND_TEST_TARGETS.md:22`.)
- Added a controlled local release gate requiring a clean Release rebuild, exact source/archive ownership, isolated startup, all declared tests, full native/UI coverage and unchanged source/dependency/artifact fingerprints. It rejects inherited focus/skip/assertion overrides and unrelated tested archives; explicit output/cache roots allow short evidence paths without changing source authority. (`tests/run_release_gate.ps1:95`, `tests/run_release_gate.ps1:163`, `tests/ReleaseGate.ps1:76`.)
- Added opt-in fresh-gate-only packaging with committed effective-source checks, verified binary/symbol/SPDX/evidence copies, archive revalidation and atomic completion receipts. Hosted CI output is explicitly diagnostic and records its live-suite outcome. (`tools/ReleasePackage.ps1:43`, `tools/ReleasePackage.ps1:102`, `tools/ReleasePackage.ps1:160`, `.github/workflows/build.yml:208`.)
- CI now checks documentation budgets/freshness, source ownership, runner/gate/package contracts and whole-archive boundaries; runs all seven Integration and four Live declarations; prepares .NET8 for managed fixtures; caches vcpkg binaries with exact toolchain/ref/manifest/triplet keys; cancels superseded PR runs; and uses a 240-minute job timeout. (`.github/workflows/build.yml:12`, `.github/workflows/build.yml:25`, `.github/workflows/build.yml:47`, `.github/workflows/build.yml:69`.)
- Added reproducible practice builds using the shared toolchain, explicit regeneration of embedded samples and build/managed-resource preparation/verification for the embedded managed adapter. (`tools/practice/build.ps1:1`, `tools/prepare_managed_debugger.ps1:1`, `tests/verify_managed_debugger_resource.ps1:1`.)
- Replaced expanded root/README guidance with short canonical entrypoints, task-specific current semantic contracts/source/test routes and a CLAUDE pointer; preserved historical guidance and generated the aggregate overview deterministically. Validation checks local links/anchors, byte budgets, original snapshot hashes, declared tests and named source methods. (`AGENTS.md:1`, `CLAUDE.md:1`, `tools/maintain_docs.ps1:1`, `docs/current/SOURCE_MAP.md:1`.)
- Added bounded task-context retrieval, optional checked source excerpts, exact-hash omission of already loaded root instructions, unique-range dependency measurements and real-task telemetry distinct from token-savings claims. Ripgrep discovery excludes generated/history/graph/additions noise; regenerable graph-cache tracking was removed with preserved snapshots. (`tools/ContextRoutes.ps1:5`, `tools/get_task_context.ps1:31`, `tools/measure_context_routes.ps1:1`, `tools/measure_task_usage.py:1`, `.rgignore:1`.)
- Consolidated the earlier main/eleven-worktree integration plus later active primary/learning changes onto canonical local main while preserving snapshot branches, archive refs, original changes and a recovery bundle. The current executable and runtime derive from the same merged source inventory. (`docs/CONSOLIDATED_BUILD.md:3`, `docs/LOCAL_CONSOLIDATION_2026_10_24.md:1`.)

## Final integration fixes and verification scope

- Adapted learning, notebook, Cortex, navigation and pseudocode evidence to the consolidated immutable image/publication and checked document-command architecture, preserving both feature sets instead of restoring older mutable owners.
- Resolved the two independent version-6 project extensions with version 7, retaining both value aliases and notebooks and preserving older sidecars.
- Fixed register-change highlighting to follow authoritative capture revisions and exact session/thread/bitness rather than RIP changes; added before/after tooltips in the register box, drawer and evidence rail, with unknown-interval and WOW64/TF/RF handling. Failed captures retire current authority, and display comparisons never authorize writes.
- Preserved compound/token/block source origins and bounded substitution metadata across current decompiler output and cache accounting. General typed output can have exact origins without a legacy substitution report; missing reports are not presented as proof that no transformation occurred.
- Updated production UI fixtures to publish through current type/name generations and trusted listing roots while retaining their original assertions. Fixed stale hover retirement and compound/block source scrolling found during the combined checks.
- Replaced the guided value-name fixture's stale 8,192-allocation ceiling with a measured exhaustive preparation sweep (11,599 allocations on the pinned compiler), preserving rollback and allocation-free commit checks.
- Corrected the stack UI fixture to assert revoked register authority after deliberate handle removal, recapture through checked thread selection, and refresh its stop snapshot. Production debugger checks were not weakened; the full final gate includes the corrected fixture.
- Preserved historical documentation snapshots with exact-byte attributes, normalized current-document line-ending budgets and restored exact archived manifest bytes after the checkout audit.
- Reverified all 1,058 recorded source/configuration inputs, 99 dependencies and seven artifacts on 25 October before GitHub synchronization with no hash differences. The 239-test result covers that pre-synchronization source; the later state-naming merge has separate validation.
- Preserved earlier failed attempts and their diagnostics. The supported short gate output root avoids this machine's generated compiler-path limit; no long-path compiler fix is claimed.

The recorded gate used the default configuration with optional engines and
inline-C disabled and did not create a distribution package. Hosted CI remains
diagnostic; its configuration is not proof of a hosted run. Existing native
debugging, Record/Step Back, basic GameMaker debugging, Adaptive Unpack, ordinary
signature persistence, semantic diff and Memory Tools scanning/freezing predate
this comparison; their additions and fixes are listed above. Unchanged JDWP
review findings, scratch recovery bootstraps, REA installations and archived
experiments are not claimed as shipped fixes. The full typed-decompiler migration,
general executable Python equivalence and fully runnable recovery of protected
applications remain outside the completed claims.

## Subsequent GitHub state-naming integration

- Reconciled GitHub commit `2c997bc` with local main, retaining both histories and the newer immutable ownership, structured naming evidence and exact comparison contracts.
- Added bounded complete scalar-leaf names for getters, zero/one stores and exact zero/nonzero/one/not-one predicates. Higher-priority grounded names remain authoritative, and a field offset does not establish a shared object type or game-specific meaning.
- Added source-valid State annotations for exact comparisons, bit masks and constant stores, with bounded same-block load provenance, branch alternatives and wording that identifies an earlier comparison after its inputs change.
- Preserved current per-flag and exact API-result reasoning, unresolved branch explanations, and side-effect-aware zero-return classification while integrating the older feature.
- Advanced the derived-analysis cache to schema 11 and registered the dual-decoder x86/x64 state-semantics test in the current manifest, bringing its inventory to 240 tests. Focused merge verification is recorded in [state names and comments](STATE_NAMES_AND_COMMENTS.md) and the appended additions log; the earlier 239-test gate is historical for this new source.
