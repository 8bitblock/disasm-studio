# Task routes — source, contract and first check

Use `./tools/get_task_context.ps1 -Task <id>` (`-List` for caption-derived IDs).
Choose one row: defaults are links/tests; `-SourceExcerpts` adds capped locations;
`-IncludeContracts` adds complete selected sections. Ambiguous/broken/oversize
routes refuse. Exact cpp/method pairs receive bounded textual checks, not parsing.
Paths are relative; [tests.manifest](../../tests/tests.manifest) owns test inventory.
Read [prerequisites](VALIDATION.md#before-running-checks) and linked Checks. Add
`-Ownership` for [image/job/publication boundaries](OWNERSHIP.md). Other links are
conditional further reads, not an automatic transitive dependency graph.

## Core and document

| Task | Source / entry to locate | Contract | Starting tests |
|---|---|---|---|
| Loaders, raw mappings, metadata | `src/Core/BinaryFile.cpp`: `BinaryFile::load`, `BinaryFile::loadRaw`; `*FormatParser.cpp`, `BinaryImageMapping.*`, `FirmwareSniffer.*`, `ResourceDecode.*` | [Image loading](contracts/image-loading.md) | `binary_format_parser_test`, `binary_metadata_snapshot_test`, `binaryfile_pe_va_test`, `binaryfile_pe_metadata_test`, `binaryfile_elf_metadata_test`, `binaryfile_macho_metadata_test`, `binaryfile_resources_test` |
| Decoder effects and assembly | `src/Disasm/IDisassembler.h`, relevant backend; `src/Core/InstructionSemantics.h` | [Loading/assembly](contracts/image-loading.md), [Machine semantics](contracts/decompiler-semantics.md) | `decompiler_ir_test`, `dataflow_decomp_test` |
| Owned saves and image transitions | `src/Core/DocumentContext.cpp`: `DocumentContext::prepareSaveSnapshot`, `DocumentContext::retireWorkers`, `DocumentContext::quiesceWorkers`; `Project*Codec.*`, `ProjectSchema.cpp` | [Save publication](contracts/document-save.md), [Checks](validation/DOMAIN_CHECKS.md#document-lifecycle) | `document_save_snapshot_test`, `project_roundtrip_test`, `document_connections_test`, `document_synthesis_test`, `document_context_test`, `document_result_identity_test`, `document_view_checkpoint_test` |
| Notes, Watch intent, Types and labels | Matching `src/Core/Document*.cpp` transaction; `src/Ui/NotesEditor.h`, `src/Tabs/BinaryViewTypes.cpp` | [Analyst metadata](contracts/analyst-metadata.md), [Watch intent](contracts/breakpoint-watch-intent.md) | `document_analyst_metadata_test`, `document_watch_test`, `document_types_test` |
| Overrides and semantic transfer | `src/Core/DocumentOverride.cpp`, `DocumentSemanticTransfer.cpp` | [Transfer](contracts/document-overrides.md) | `document_override_test`, `document_semantic_transfer_test` |
| FILE/native patches and revert UI | `src/Core/DocumentPatch.cpp`: `DocumentContext::preparePatchEdit`, `DocumentContext::commitPatchEdit`; `LivePatchWorkflow.*` | [Patches](contracts/patches.md) | `document_patch_test`, `patch_pristine_test`, `patch_recovery_test`, `patch_set_test` |

## Analysis and listing

| Task | Source / entry to locate | Contract | Starting tests |
|---|---|---|---|
| Job admission, caches, exports | `src/Core/AnalysisService.cpp`: `AnalysisService::submit`, `AnalysisService::requestAnalysis`; `AnalysisExecutor.*`, `ArtifactWrite.*`, `CodeExport.*` | [Passes](contracts/analysis.md#pass-inputs-and-publication), [Lifetime](contracts/analysis.md#image-and-decoder-lifetime), [Scheduling](contracts/analysis.md#scheduling-and-graph-inputs), [Export](contracts/analysis.md#code-export-ownership), [Arbiter](contracts/analysis.md#workbench-analysis-lifecycle) | `analysis_service_test`, `code_export_test`, `owned_task_test`, `artifact_write_test` |
| Listing topology, rows and selection | `src/Core/ListingTopologyController.*`, `ListingInstructionController.*`, `ListingPage.*` | [Lazy rows](contracts/analysis.md#bounded-lazy-listing), [Selection](contracts/analysis.md#selected-instruction-ownership), [Topology](contracts/analysis.md#listing-topology-ownership), [Boundaries](contracts/analysis.md#code-and-data-boundaries), [Checks](validation/DOMAIN_CHECKS.md#production-fixture-ownership) | `listing_topology_controller_test`, `listing_instruction_controller_test`, `listing_prefix_owner_test`, `listing_layout_test`, `listing_virtual_index_test`, `static_listing_actions_test` |
| LIVE listing ownership | `src/Core/LiveListingController.*`, `LiveListingBuild.*`, `LiveScanListing.cpp`; `src/Tabs/BinaryViewLiveListing.cpp` | [Listing owner](contracts/decompiler-presentation.md#live-listing-ownership), [Checks](validation/DOMAIN_CHECKS.md#production-ui) | `live_listing_owner_test`, `live_listing_service_test`, `live_listing_decode_test`, `static_listing_actions_test` |
| FILE/LIVE navigation and browsing | `src/Core/DocumentNavigation.h`, `AddressTypes.h`; `src/Tabs/BinaryViewWorkflow.cpp`: `BinaryViewTab::selectRepresentation`, `BinaryViewTab::applyWorkflow` | [Navigation](contracts/navigation.md) | `document_navigation_test`, `address_span_test`, `static_listing_actions_test` |
| Decompiler IR, C/Python and source maps | `src/Core/Decompiler.cpp`, `DataFlow.cpp`; choose the producer row below for semantic changes | [Origins](contracts/decompiler-semantics.md#source-identity), [Effects](contracts/decompiler-semantics.md#workbench-machine-effects), [Language](contracts/decompiler-presentation.md#pseudocode-rendering-and-language-switching) | `decompiler_ir_test`, `decompiler_linemap_test`, `decompiler_python_test`, `decompiler_folder_test`, `decompiler_tempname_test` |
| Strict typed presentation and writers | `src/Core/DecompilePresentation.cpp`; `src/Core/DecompileOutputWriter.cpp`: `DecompileOutputWriter::line`; `DecompileOutput.*` | [Strict](contracts/decompiler-semantics.md#strict-typed-presentation), [Checks](validation/DOMAIN_CHECKS.md#typed-output) | `decompiler_presentation_test`, `decompiler_output_test` |
| General typed producers | `src/Core/DataFlowTyped.cpp`: `DataFlowTypedBuilder::call`; `DataFlow.cpp`, `DataFlowTyped.*`, `DataFlowPresentation.*` | [Typed semantics](contracts/decompiler-semantics.md#general-typed-producer-migration), [Effects](contracts/decompiler-semantics.md#workbench-machine-effects), [Checks](validation/DOMAIN_CHECKS.md#typed-output) | `dataflow_typed_test`, `dataflow_memory_test`, `dataflow_call_predicate_test`, `dataflow_control_test`, `dataflow_general_test` |
| Static decompile requests and display | `src/Core/StaticDecompileController.cpp`: `StaticDecompileController::request`, `StaticDecompileController::accept`; `src/Tabs/BinaryViewTab.cpp`: `BinaryViewTab::prepareStaticDecompileView` | [Static owner](contracts/decompiler-presentation.md#static-request-and-display-ownership), [Checks](validation/DOMAIN_CHECKS.md#production-ui) | `static_decompile_controller_test`, `static_listing_actions_test` |
| LIVE pseudocode requests and display | `src/Core/LivePseudocodeController.cpp`: `LivePseudocodeController::request`, `LivePseudocodeController::accept`; `LiveScanService.*`, `LiveCodeObservation.h`, `LiveDecompileStorage.h` | [LIVE owner](contracts/decompiler-presentation.md#live-request-and-display-ownership), [Reads](contracts/native-execution.md#captured-native-memory-reads), [Checks](validation/DOMAIN_CHECKS.md#production-ui) | `live_pseudocode_controller_test`, `live_pseudocode_service_test`, `static_listing_actions_test`, `release_workbench_test` |
| Guided value names and register origins | `src/Tabs/BinaryViewDecompile.cpp`; `src/Core/AnalysisService.cpp`: `AnalysisService::requestValueOrigin` | [Guided decompiler](contracts/guided-decompiler.md), [Origins](contracts/value-origins.md), [Checks](validation/DOMAIN_CHECKS.md#production-ui) | `value_origin_test`, `decompiler_linemap_test`, `static_listing_actions_test` |
| String trails, names and triage | `src/Core/StringActionTrace.*`, `FunctionNamer.*`, `AnalysisTriagePass.*`, `CrackmeTriage.*` | [String evidence](contracts/string-trails.md), [Names/backtrace](contracts/backtrace.md), [Checks](validation/DOMAIN_CHECKS.md#production-ui) | `string_action_trace_test`, `function_namer_test`, `feature_tabs_ui_test` |
| Triage image and function evidence | `src/Core/TriageImageEvidence.*`, `TriageFunctionEvidence.*`, `TriageAuthorizationEvidence.*`, `AnalysisTriagePass.*` | [Facts](contracts/analysis.md#triage-evidence-owners), [Publication](contracts/analysis.md#pass-inputs-and-publication) | `triage_fact_owner_test`, `triage_reducer_owner_test`, `analysis_service_test`, `crackme_triage_test`, `persistent_file_triage_test` |

## Native debugging and memory

| Task | Source / entry to locate | Contract | Starting tests |
|---|---|---|---|
| Execution, registers, thread control | `src/Core/Debugger.cpp`: `Debugger::threadMain`, `Debugger::submit`; `DebuggerExecution.cpp`, `DebuggerRegisters.cpp`, `DebuggerThreads.cpp` | [Pause](contracts/native-execution.md#current-pause-identity), [Mutations](contracts/native-execution.md#register-mutation-and-allocation-ownership), [UI](contracts/native-execution.md#registers-and-execution-commands), [Receipts](contracts/native-execution.md#execution-receipts-and-thread-control), [Verification](contracts/native-execution.md#register-verification), [Checks](validation/DOMAIN_CHECKS.md#native-inspection-and-debugger-changes) | `debugger_command_test`, `debugger_register_mutation_test`, `debugger_thread_command_test`, `debugger_register_owner_test`, `memcompare_test`, `step_logic_test` |
| Breakpoint commands and intent | `src/Core/DebuggerHardware.cpp`, `DebuggerBreakpoints.cpp`, `DebuggerWakePolicy.h`, `DocumentBreakpoint.cpp` | [Native breakpoints](contracts/native-breakpoints.md), [Saved intent](contracts/breakpoint-watch-intent.md), [Checks](validation/DOMAIN_CHECKS.md#native-inspection-and-debugger-changes) | `debugger_breakpoint_owner_test`, `debugger_hardware_owner_test`, `debugger_wake_policy_test`, `document_breakpoint_test`, `debugger_hardware_command_test`, `debugger_breakpoint_command_policy_test` |
| Native writes and repair | `src/Core/DebuggerMemory.cpp`, `DebuggerMemoryCommands.h`, `LivePatchWorkflow.*` | [Memory mutations](contracts/native-memory.md), [Checks](validation/DOMAIN_CHECKS.md#native-inspection-and-debugger-changes) | `debugger_memory_command_policy_test`, `debugger_memory_mutation_test` |
| Registers, strings, Watch and stack display | `src/Core/RegisterInspectionController.cpp`: `RegisterInspectionController::observe`; `LiveTextInspection.*`, `NativeWatchObservation.*`, `NativeStackObservation.*`; `src/Tabs/BinaryViewStack.cpp` | [Inspection](contracts/live-inspection.md), [Watch](contracts/breakpoint-watch-intent.md), [Checks](validation/DOMAIN_CHECKS.md#native-inspection-and-debugger-changes) | `live_text_inspection_ui_test`, `native_stack_observation_ui_test`, `native_watch_observation_ui_test`, `native_stack_observation_test`, `native_watch_observation_test`, `live_text_inspection_test`, `live_text_symbol_retry_test`, `symbol_service_test`, `register_inspection_controller_test` |
| Passive scans and memory tables | `src/Core/ProcessMemorySession.cpp`: `ProcessMemorySession::read`, `ProcessMemorySession::committedRegions`; `LiveScanService.*`, `MemoryScan.*`, `MemoryTable.*` | [Memory Tools](contracts/memory-tools.md) | `process_memory_session_test`, `memory_scan_test`, `memory_table_test`, `memory_pointer_test` |
| Text search and captured native reads | `src/Core/Debugger.cpp`: `Debugger::readMemory`, `Debugger::readMemoryMasked`; search methods in `src/Tabs/BinaryViewTab.cpp` | [Code search](contracts/code-search.md), [Read ownership](contracts/native-execution.md#captured-native-memory-reads), [Checks](validation/DOMAIN_CHECKS.md#native-inspection-and-debugger-changes) | `native_text_search_ui_test`, `debugger_lifecycle_test` |
| Scanner and live exports | `src/Core/SignatureScanService.cpp`: `SignatureScanService::submit`; `src/Core/LiveExportCatalog.cpp`: `LiveExportService::request`; `OwnedModuleRead.h` | [Scanner](contracts/scanner.md), [Exports](contracts/live-exports.md) | `signature_scan_service_test`, `owned_module_read_test`, `live_export_catalog_test` |
| Adaptive unpack and execution samples | `src/Core/AdaptiveUnpackService.cpp`: `AdaptiveUnpackService::begin`; `src/Core/Debugger.cpp`: `Debugger::sampleExecutionContexts` | [Unpack](contracts/adaptive-unpack.md), [Sampling](contracts/native-execution.md#bounded-execution-sampling) | `adaptive_unpack_test`, `pe_unpack_test`, `debugger_lifecycle_test`, `feature_tabs_ui_test` |
| Trace, recorded history and backtrace | `src/Core/TraceCoverage.*`; trace/record/stack methods in `Debugger.cpp`; `src/Core/SymbolService.cpp`: `SymbolService::lookupAddress` | [Tracing](contracts/tracing.md), [Recording](contracts/execution-history.md), [Backtrace](contracts/backtrace.md) | `trace_coverage_test`, `trace_plan_test`, `backtrace_test`, `debugger_command_test` |

## Workbench and language integrations

| Task | Source / entry to locate | Contract | Starting tests |
|---|---|---|---|
| Shell, themes, density, zoom and DPI | `src/App.{h,cpp}`, `src/main.cpp`, `src/Ui/`; locate the rendering method in `src/Tabs/BinaryView*.cpp` | [Layout/theme](contracts/layout-theme.md), [Checks](validation/DOMAIN_CHECKS.md#production-ui) | `ui_widgets_test`, `release_workbench_test` |
| GameMaker, JVM and profiling | Relevant `src/Core/GameMaker*`, `Gml*`, `Jdwp*`, `Prism*` owner | [GML display](contracts/gamemaker.md), [JVM](contracts/jvm.md) | `gamemaker_debug_test`, `gml_disasm_test`, `jvmdisasm_test`, `jdwp_client_mock_test`, `document_gamemaker_test`, `gamemaker_connection_owner_test`, `gamemaker_archive_test`, `gamemaker_project_test` |

Use [detailed owners](SUBSYSTEM_OWNERS.md) when needed. `DisasmStudio.sources.props`
owns build registration; [build workflow](contracts/build-workflows.md) and
[validation](VALIDATION.md) own fixture/release requirements. [Experiments](contracts/standalone-tools.md)
remain separate; [status](../ARCHITECTURE_REFACTOR.md) separates implemented work from proposals.

## Scoped discovery

Use `rg -n "Class::method" src/Core/Owner.cpp` for a known owner. For discovery:

```powershell
rg --files src tests docs tools
```

`tools/check_context_discovery.ps1` checks this literal command. `.rgignore` excludes
history, graphs, additions and the generated overview. Use `rg --no-ignore pattern
docs/history` deliberately. Search exclusions do not change tracking or instruction loading.
