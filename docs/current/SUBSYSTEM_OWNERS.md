# Detailed subsystem owners

Start with the compact [source map](SOURCE_MAP.md). This is a detailed discovery
reference, not a complete file inventory. Search the named subsystem
for its current split translation units. Incremental refactor status and remaining
adoption work live in the [refactor ledger](../ARCHITECTURE_REFACTOR.md).

Recent boundary helpers:

- `src/Core/AddressTypes.h`: distinct FILE offset, image VA and runtime VA types with checked arithmetic rebasing; a mapping is not target authority.
- `src/Core/DocumentNavigation.h`: typed locations, owned LIVE requests and bounded history; `DocumentEdit.h` defines revision-bound annotation commands and history deltas. `DocumentPatch.{h,cpp}` owns prepared FILE patch transactions; `DocumentOverride.{h,cpp}` owns combined function/data decisions and sparse history.
- `src/Core/DocumentResultIdentity.h`: document/image generation, hash and revision identity for retained static results.
- `src/Core/ListingInstructionController.{h,cpp}`: scoped retained instruction selections, cursor and analyst authority, checked action/selection validation and bounded metadata storage. `ListingInstruction.h` owns the immutable row snapshots.
- `src/Core/ListingTopologyController.{h,cpp}`: descriptor/index publication, bounded page LRU, exact/provisional prefix tickets, regions, target labels and viewport anchors. `ListingPage.{h,cpp}` owns the shared bounded decoding helpers.
- `src/Core/RegisterInspectionController.{h,cpp}`: exact captured register observations, retained-value ownership, stop deltas and bounded drafts; `RegisterState.h` is the pure register value record.
- `src/Core/DocumentSemanticTransfer.{h,cpp}`: immutable comparison/image witnesses and prepared multi-domain metadata transfer with shared history; `DocumentEditPreparation.h` contains private sparse row preparation.
- `src/Core/DocumentBreakpoint.{h,cpp}`: prepared FILE breakpoint intent and sparse history, with atomic address/enabled/condition/every-N mirrors. Native consumption remains separately owned.
- `src/Core/DocumentGameMaker.{h,cpp}` and `DocumentConnections.{h,cpp}`: prepared saved symbolic GML intent and ordered timeline transactions with shared history. `DocumentContext` prepares immutable save snapshots and owns publication claims.
- `src/Core/DocumentTypes.{h,cpp}`: prepared type definition/preset/application edits, sparse history, exact draft witnesses and guarded durable publication.
- `src/Core/DocumentAnalystMetadata.{h,cpp}`: checked algorithm-label, Notes, ordered Watch-expression, scoped value-name and synthesis-acceptance transactions with prepared sparse history, owned Notes typing sessions and exact synthesis provenance. `src/Ui/NotesEditor.h` preserves the caller buffer until document acceptance and ImGui copyback finish.
- `src/Core/LiveTextInspection.{h,cpp}`: bounded pointer/string and RIP register-string display observations with exact document/native pause/register/thread-incarnation/module ownership and one shared per-frame capture budget. `BinaryViewTab::registerHints` preserves numeric formatting and direct 64-byte/24-character string limits. `ProcessMemoryOwnership.h` coordinates native versus passive same-process writes by PID plus creation time.
- `src/Core/NativeWatchObservation.{h,cpp}`: bounded native Watch operand bindings and visible-row observations; exact document intent, pause/register and memory revisions, width-aware aliases and complete-read validity.
- `src/Core/NativeStackObservation.{h,cpp}` / `src/Tabs/BinaryViewStack.cpp`: bounded exact-owner stack slots shared by clipped inline/table rendering and the compact 12-slot register panel; opening popup values retain their owner, actions reread originals and preserve asynchronous write receipts. Stack and inspection thread incarnations must agree.
- `src/Core/OwnedTask.h`: one explicit task/thread with strong launch publication, captured-input cleanup before readiness and joined close; callers own cancellation and adoption.
- `src/Core/DebugTargetIdentity.h`: exact PID/session matching for debugger targets.
- `src/Core/DebuggerThreadCommands.h` / `DebuggerThreads.cpp`: exact native Select/Freeze/Thaw requests, event-minted incarnations and balanced suspension leases; cleanup retires queued authority.
- `src/Core/DebuggerWakePolicy.h`: exact helper-thread, native/WOW64 export, module and request proof for internal wakes and Pause. Pending intent alone never consumes an exception.
- `src/Core/DebuggerCommands.h` / `DebuggerMemoryCommands.h`: identity-bound execution/record/RunTo and asynchronous scalar/batch memory requests, with bounded owner-published receipts. `DebuggerMemory.cpp` owns native memory consumption and original-process repair; remaining families are tracked separately.
- `src/Core/DebuggerSoftwareBreakpointCommands.h` / `DebuggerBreakpoints.cpp`: exact created-record IDs, bounded FIFO requests, module/held-stop consumption, row receipts and retained native trap repair. FILE intent remains in `DocumentBreakpoint`; Binary View reconciles terminal native results against exact installed IDs.
- `src/Core/Debugger.cpp`: mandatory captured-target typed public byte reads/masked reads; ambient byte-read delegates are private to the event owner. Region/module compatibility APIs remain separate. `BinaryViewTab` retains exact text-search document/image/decoder/request/native ownership and a bounded returned-byte consumer.
- `src/Core/LivePseudocodeController.*`, `LiveCodeObservation.h`, `LiveDecompileStorage.h`: exact held-stop/document/module/memory request ownership and charged immutable LIVE results; `LiveScanService` owns capture, decoding and prepared lines. Busy validation defers; it does not establish freshness or retirement.
- `src/Core/DataFlowTyped.*`: shadow scalar/pair/memory/call/per-flag producer records, captured argument/stack witnesses and independent generated oracles; general product writer adoption remains pending.
- `src/Core/LivePatchWorkflow.{h,cpp}`: prepared FILE/native patch decision, cancellation and exact document publication. UI adoption retains bounded refresh retries without reapplying accepted edits.
- `src/Core/DecompilePresentation.{h,cpp}`: immutable Low scalar/address/select and bounded acyclic Mid region models with direct C/Python emitters, exact values/edges/Phi copies and source origins. Eight decisions/depth four/128 blocks/8,192 operations bound admission. Linear continuations use a work loop; common joins emit once. Unsupported High/control/memory/call forms remain in `Decompiler` fallback.
- `DisasmStudio.sources.props`: canonical source/component inventory; `tests/tests.manifest` owns test declarations. `tests/run_release_gate.ps1` owns complete controlled release verification.
- `src/Core/ArtifactWrite.{h,cpp}`: checked temporary-file output and atomic installation for artifact producers.
- `src/Core/Debugger*.cpp`: debugger implementation split by responsibility; preserve the existing single event owner and locking contracts.

## Architecture / key files

```
src/App.{h,cpp}         Shell: menu, debug toolbar, tabs; AppContext (shared state: binary,
                        debug, disasm, project, typed requestedGoto, gotoAddress()).
src/main.cpp            Win32 + DX11 host (hardware device), render loop.
src/Core/
  BinaryFile.*          Loader: PE/ELF/Mach-O/raw; VA<->file both ways; explicit raw entry + named analysis
                        landmarks; contentHash; imports/relocs; machine(); exports/resources; bounded PE
                        TLS/delay-import/CodeView/load-config/x64-unwind metadata models.
  FirmwareSniffer.*     Pure bounded BIOS/UEFI/PCI-ROM/Intel-descriptor detector; evidence/confidence,
                        mapping/CPU hints, reset/boot-jump recovery, and code-vs-structural landmarks.
  ResourceDecode.*      Pure PE resource-payload decoders (no ImGui/Win32/BinaryFile dep): RT_* type names,
                        UTF-16->UTF-8, VS_VERSIONINFO, RT_STRING tables, DIB describe, .bmp/.ico reconstruct.
  RegisterEdit.h        Pure bounded hex/text register-input parser and UTF-8/UTF-16LE target-buffer encoder.
  Debugger.*            Real Win32 debugger (own thread, lock-guarded snapshot); StackWalk64 call-stack unwind.
  TraceCoverage.*       Thread-safe generational trace state: bounded one-shot site lifecycle, hit counters,
                        progress/cancel/clear snapshots; debugger owns the actual invisible int3 breakpoints.
  DllDebugPlan.*        Pure PE-DLL inspection, callable-export selection, bitness/host and Windows argv
                        planning, breakpoint RVA plan, and LOAD_DLL/ASLR retargeting.
  UnpackEngine.*        Pure bounded/thread-safe unpack telemetry, OEP evidence scoring, entropy settling,
                        and heuristic VM hot-RIP/handler/back-edge reporting.
  PeUnpack.*            Pure mapped-PE32/PE32+ to disk-image reconstruction, imports/sections/OEP/reloc/
                        load-config repair, conservative fallbacks, and retained failure artifacts.
  StaticUnpack.*        Pure bounded PACKER_INFO/LZMA1 recovery plus an owned-input cancellable worker;
                        mapped/disk/raw artifacts and evidence-rich reports feed through PeUnpack.
  PassiveDump.*         Pure page fingerprint/entropy-settle policy plus a Win32 read-only snapshot,
                        exact-export IAT observation, contained launch-watch, and PE rebuild service.
  Prism.* / PrismSampler.*  Pure bounded profile aggregation/quality/flame layout plus ETW-preferred,
                        WOW64-capable background collection and off-render report publication.
  AntiDebug.*           Pure concealment policy/pristine-state/clock model; Debugger owns reversible PEB/heap
                        writes and target-local ntdll/RDTSC entry traps with explicitly disclaimed user-mode limits.
  CFG.*                 Basic blocks + edges.
  Decompiler.* / DataFlow.*  Structuring pass -> pseudo-C + data-flow pre-pass (inter-block const/copy prop,
                        x86 cdecl/stdcall + Win64 arg detection -> emitted function header, x86-gated via
                        DecompileOptions::x86). Testable, no UI deps.
  CodeExport.*          Pure streaming ASM/C generator + independent one-job background export service;
                        whole-program/current-function scopes and readable/self-contained compilable C modes.
  CodeDataClassifier.*  Pure bounded global executable-byte classifier; indirect function-seed feedback,
                        typed data spans, confidence/evidence, complete partitions, and cancellation.
  AnalysisCache.*       Bounded thread-safe LRU for immutable derived pass results; complete analysis-identity keys.
  AnalysisService.*     Document-owned worker admission, cancellation, priority and identity-checked publication.
  AnalysisExecutor.* / AnalysisPass.h  Pass execution, declared dependencies, typed retained prerequisites and cache reuse.
  AnalysisOutputs.*    Discriminated pass completion/failure payloads and retained-size accounting.
  AnalysisTriagePass.*  Owned-input triage computation, separate from scheduling and publication.
  TriageImageEvidence.* / TriageFunctionEvidence.*  Per-invocation immutable facts, exact source owners and stable call IDs.
  AnalysisJobs.*        Image scans, named function discovery/classification and lazy listing layout generation.
  DocumentContext.*     Static-document lifetime owner + eight-document manager: binary/project/decoder/workers,
                        FILE/LIVE navigation, staged replacement, save-failure transition barriers, and joined close.
  Tabs/BinaryViewHostTab.*  Per-DocumentId retained Binary View owner; image-generation-scoped UI state,
                        active-only rendering, safe transition mirroring, and host-monotone investigation snapshots.
  AtomicFile.* / Preferences.*  Shared flushed atomic small-file store plus strict bounded prefs codec/recovery.
  SemanticDiff* / SemanticTransfer.*  Pure bounded semantic matching + BinaryFile adapter and identity-checked,
                        explicit-only analyst-metadata transfer. BinaryDiffTab owns path loading and orchestration.
  SigMatch.*            Masked Boyer-Moore-Horspool byte-pattern search (?? wildcards); used by Sig Scanner + TechScan.
  JvmClass.*            Java .class parser: constant pool (describeCp), methods + Code attrs (FILE offsets),
                        LineNumberTable, descriptor pretty-printer. Pure, bounded, unit-tested.
  Jdwp.* / JdwpClient.* JDWP wire protocol (pure encode/decode, unit-tested) + the Winsock client thread
                        (reader pump, parked replies, event handling). ctx.jdwp in AppContext.
  MemCompare.h          Signed/unsigned numeric compare for the memory scanner (header-only, testable).
  MemoryScan.*          Pure typed value codecs/predicates plus chunk snapshots, candidate bitmaps, and paging.
  MemoryPointer.*       Pure bounded 32/64-bit pointer-chain discovery and identity-reader resolution.
  MemoryTable.*         Pure module-relative address/freeze policies and strict bounded JSON table codec.
  ProcessMemorySession.*  Passive PID+creation-time+generation-bound reads/regions and verified writes;
                        writable non-executable data is the default authority, protection/code writes are explicit.
  DbgHelpLock.h         Process-global lock serializing the independent SymbolService and debugger DbgHelp sessions.
  SymbolResolver.* / SymbolService.*  Bounded DbgHelp adapter plus sole joined async UI-symbol owner; optional
                        cache-backed symbol-server access is off by default; rich source/type/local records are bounded.
  InvestigationIndex.* / InvestigationService.*  Pure typed FILE/LIVE omnibox index plus one-worker, latest-wins,
                        generation-safe build/search orchestration with structured failures and overload counters.
  AddressInspector.*   Pure validity-bearing FILE/LIVE address projection over immutable analysis/debug snapshots.
  Demangle.*            Bounded cached MSVC/Itanium/C symbol demangling; raw linker spellings remain authoritative.
  NetworkEndpoint.*     Canonical IPv4/IPv6 endpoint formatting with RFC5952 compression and numeric scope IDs.
  NetworkApiCatalog.*   Exact DLL-aware Winsock/DNS/WinHTTP/WinINet/URLMon classification; no substring fallback.
  CrackmeTriage.*       Pure bounded offline endpoint/artifact/API/call-graph correlation into five-stage trails.
  PersistentStateCatalog.*  Exact DLL-aware registry/file/INI/Credential/DPAPI contracts, identity normalization,
                        and extension-only persistent-file format hints.
  AuthorizationAnalysis.* / AuthorizationWatch.*  Pure bounded allow/deny and durable write→startup read→gate
                        correlation plus explicit debugger-watch plans/events; API success alone is never acceptance.
  AuthorizationTrail.* / AuthorizationFieldAlias.*  Pure bounded predicate fan-out/secondary-gate assembly and
                        exact object-root + displacement + width lineage across proved direct-call bindings.
  VerificationApiCatalog.*  Exact DLL/symbol verifier contracts; presence is capability, not a verified entitlement.
  AuthorizationPatchAdvisor.*  Inert, fail-closed x86/x64 centralized-boolean patch plans and refusal evidence.
  AuthorizationExperiment.*  Session/module/thread/RIP-bound register-only force/restore state machine.
  NetworkObservation.h Pure bounded live-observation event, coverage, payload, ABI, and handle-lineage contracts.
  FunctionNamer.*       Heuristic naming of anonymous sub_ functions (testable, no UI deps).
  FuncAnnotate.*        Per-function annotation engine (testable, no UI deps): prologue/epilogue, calling
                        convention + args, stack frame/locals, register lifetimes, return-value-checked,
                        plain-language branch meaning, loops + XOR-decode/checksum/byte-compare patterns,
                        switch/indirect/virtual-call + vtable/this-ptr hints, call-arg sniffing, API-set
                        patterns. Every FnNote carries confidence + evidence + analyzer name.
  ApiInfo.h             ApiPurpose(): one-line API behavior map (header-only), shared by the listing's
                        inline comments and FuncAnnotate.
  ApiDatabase.h         Bounded Windows API prototypes/parameter names plus symbolic access, allocation,
                        page-protection, file/registry/socket/message constants used by call annotations.
  JvmAnnotate.*         Java bytecode annotation engine (testable, no UI deps): per-opcode stack-effect
                        gloss + slot delta, operand-stack depth via abstract interpretation over the
                        bytecode CFG, branch meaning, call/field/string extraction, API-category findings
                        (System.exit/input/file/network/reflection/class-load/native-JNI/crypto/exec),
                        and a password/serial/license check-method verdict. Confidence + evidence per finding.
  Project.* / Project*Codec.* / ProjectSchema.*  Per-binary sidecar domain codecs and explicit schema migration.
  PatchSet.h / PatchedImage.h  Ordered named patch-set planning/composition/comparison and pristine reconstruction.
  Json.*                Bounded JSON parser and writer used by the persistence codecs.
  TechScan.*            Capability detection from imports/sections/byte-patterns (multi-hit; testable).
  FunctionAnalyzer.* / SymbolResolver.* / Cond.* / ProcessManager.* / StepLogic.h
src/Disasm/             IDisassembler + Zydis/Capstone/JVM backends (incl. x86-16 real mode), factory,
                        Keystone assembler.
src/Tabs/               Feature pages; BinaryViewTab is split across BinaryView*.cpp by view and workflow.
```
