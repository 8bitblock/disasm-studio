# Build and test targets

- `DisasmStudio.sources.props` is the canonical production source inventory. Add a runtime `.cpp` once as a `DsRuntimeSource` item with its `Component`; existing per-file compiler metadata belongs on that item.
- `DisasmStudioFoundation.vcxproj` compiles platform-independent formats, decoders, analysis algorithms and models. Its own source/header graph cannot include native Windows or renderer headers. `DisasmStudioWindowsServices.vcxproj` compiles the native debugger, process/symbol/storage services and their orchestration. Neither library may depend on application/UI sources. `DisasmStudioUi.vcxproj` owns the application shell, tabs and renderer.
- The libraries form a dependency order: Foundation, then WindowsServices, then Ui. Components contain only their own objects. `DisasmStudioRuntime.vcxproj` combines all three archives into `build/<configuration>/DisasmStudioRuntime.lib`, preserving one app/integration link input without compiling those sources again. Every target imports the same compiler settings, features, exact v143 identity and vcpkg policy. Intermediates live in `build/int/<component>/x64/<configuration>`.
- Release runtime objects embed their debug information (`/Z7`), so archived test snapshots do not depend on a mutable compiler PDB. Compiler PDBs use a separate intermediate path, and the application performs full link-time code generation.
- `DisasmStudio.vcxproj` compiles the Win32 entry point and resources, then links the runtime archive. The private helper remains a separately built, freshness-checked embedded resource.
- Integration fixtures link that same runtime archive and explicit dependency libraries. They copy the named archive to their run directory before linking. The legacy `-ObjectRoot` override selects only objects named by the canonical source inventory and packages them into a run-local archive; stale loose objects are ignored.
- `tools/BuildToolchain.ps1` owns VS2022/v143 discovery for the build wrapper and test entry points.
- `tools/validate_build_sources.ps1` checks source registration, unique object names and transitive include ownership before Foundation builds. `tests/check_build_boundaries.ps1` then links every object from Foundation alone and WindowsServices with Foundation, using `/WHOLEARCHIVE` and disabling dead-code elimination so an unused illegal dependency cannot hide. These checks are required in CI; source and link checks do not by themselves establish cross-platform support or application behavior.

For disk usage, generated-output retention and regeneration, see the
[repository storage audit and cleanup guide](STORAGE_CLEANUP.md).

## Focused verification

```powershell
./tests/run_core_tests.ps1 address_span_test
./tests/run_core_tests.ps1 -Suite Core
./tests/run_core_tests.ps1 -Suite Integration
./tests/run_core_tests.ps1 -Suite Live
./tests/test_runner_contract_test.ps1
./tests/build_sources_contract_test.ps1
./tests/check_build_boundaries.ps1
./tests/release_gate_contract_test.ps1
./tests/release_package_contract_test.ps1
```

- `tests/tests.manifest` declares `KIND|name|dependencies|optional timeout seconds`. `SET|name|tokens` defines a reusable dependency sequence; `@name` expands it. Sets are nonrecursive and preserve the previous dependency/flag ordering. The `.bat` entry point remains a compatibility wrapper.
- Core source objects are reused in `build/Tests/object-cache`. Cache identity includes exact compiler bytes/path, source path, include environment, implicit `CL`/`_CL_` flags and explicit compile flags. MSVC dependency reports record source and transitive-header hashes; changed headers invalidate their dependent objects. An interprocess mutex guards atomic metadata publication. Object generations remain immutable for active linkers, and metadata verifies their hashes. `-NoObjectCache` retains an uncached comparison path.
- Core/Live/Integration runtime defaults are 120/300/900 seconds. `-TestTimeoutSeconds` overrides these; `-BuildTimeoutSeconds` controls individual compiler calls (default 600 seconds). A child starts suspended and joins a private Win32 kill-on-close job before resuming. The deadline covers execution and output draining, including a parent that exits while descendants retain its pipes. Cleanup pins exact job-member handles before termination, waits within its bounded cleanup deadline and reports refusal; drained pipes alone do not prove descendant exit. Timeouts stop only the owned job and remain failures.
- `GENERATED|test|phase|C11, Cpp20 or Python3|emitter flag` records attach required generated programs to a Core test. The runner executes every declared emitter, compiles native programs in the declared finite mode and executes each native/Python program. Presentation, scalar, pair, byte-memory, address-boundary and call/predicate corpora declare twelve phases. Python 3 with assertions enabled is required (`-PythonExecutable` or `DS_TEST_PYTHON` selects it); missing runtimes, empty output, compiler/runtime failures and timeouts fail the owning test. Per-phase status and generated/log/executable hashes survive failures. The release gate and package verifier require exact declared phase identity, successful completion and unchanged artifact bytes. `generated_program_contract_test.ps1` covers validation and failure propagation; its process primitive is simulated, so real generated programs are separately required in the suite.
- `summary.json` is atomically updated before and after each test. An interrupted run retains a `running` entry and `complete: false`; normal completion records the final result. Logs remain under the unique run directory.
- `tests/run_release_gate.ps1` is the required local release verification entrypoint. It rebuilds Release x64, requires all declared native and UI coverage, rejects inherited focus/child/assertion overrides, validates exact test identities and tested archive copies, and checks source/configuration/dependency/artifact fingerprints across the run. It has no focused-suite, skip-build, candidate-library or prior-evidence option. Its owned output and application profile live under `build/Tests/release-gate`; failure is nonzero and preserves the phase report and logs.

## Scope still requiring architectural work

- The three component libraries separate portable algorithms/models, native services and the renderer. Finer independent format/analysis/debugger targets still require untangling cycles within those components; these boundaries do not claim each algorithm is already a standalone library.
- Stack, Watch, text, feature and static/workbench integration fixtures use named scenario access with normal production symbols; the shared runner has no access-control symbol aliases. Named white-box access is an explicit test seam, not completion of the separate UI/component extraction work. Rebuild the exact runtime whenever shared product declarations/layout change.
- Hosted CI retains visible, nonblocking live diagnostics and labels its package/symbol artifacts and metadata diagnostic. The supported verified package entrypoint is `run_release_gate.ps1 -CreateReleasePackage`: fresh complete verification, committed effective inputs, checked archive bytes and atomic completion receipt; it does not upload or publish. See [validation](current/VALIDATION.md) for the contract. Actual controlled runner qualification, complete product gate/package validation, approval policy and distribution remain unfinished; no dedicated release runner is configured by these scripts.
