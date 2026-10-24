# Validation by change

Start with the universal prerequisites below, then your [task route](SOURCE_MAP.md).
Its starting tests and linked [domain requirements](validation/DOMAIN_CHECKS.md) are
the canonical change-area routing; do not infer a full-suite claim from a focused pass.

[Context measurements](CONTEXT_MEASUREMENTS.md) distinguish bounded document
retrieval from observed whole-response token usage and list the telemetry checks.

## Before running checks

Use the smallest relevant checks first, then the declared integration/live suites
when the change crosses those boundaries. A previous pass recorded in a document
does not establish the result for the current sources.

The current executable inventory is [tests.manifest](../../tests/tests.manifest),
validated by [validate_test_manifest.ps1](../../tests/validate_test_manifest.ps1).
The runner is [run_core_tests.ps1](../../tests/run_core_tests.ps1); consult its help
for newly added options rather than maintaining a second command specification.

```powershell
./build.ps1 -Configuration Release
./tests/run_core_tests.ps1 -Suite Core -ListOnly
./tests/run_core_tests.ps1 project_roundtrip_test
./tests/run_core_tests.ps1 -Suite Core
./tests/run_core_tests.ps1 -Suite Integration
```
Build the current Release runtime archive before Integration. The Live and All suites
include debugger/environment-dependent work: use their declared environment and explicit
target scope. The default Core suite excludes those categories and is not a full-suite claim.
Test logs and machine-readable summaries belong in `build/Tests/results`; preserve failures,
exclusions and setup errors. UI changes require the affected production-object fixture and
visual review at the affected density, zoom and theme. Header/layout changes require a rebuilt
exact runtime archive. Read the selected route's domain requirements before running tests.

## Build boundaries

Build the current Release runtime archive before Integration. Shared target and
cache details are in [Build and test targets](../BUILD_AND_TEST_TARGETS.md).
Application intermediates use `build/int/x64/<Config>`; component intermediates use
`build/int/<Foundation|WindowsServices|Ui>/x64/<Config>`; the combined archive uses
`build/int/Runtime/x64/<Config>`. Build changes also require
`./tests/build_sources_contract_test.ps1` and `./tests/check_build_boundaries.ps1`.

## Controlled release verification

For a release or package decision, read the complete [controlled gate and package
requirements](validation/DOMAIN_CHECKS.md#controlled-release-verification). A focused
or ordinary Core pass cannot substitute for that gate.

## Documentation checks

Documentation-only changes use:

```powershell
./tools/maintain_docs.ps1
./tools/maintain_docs.ps1 -Check
```

The first command regenerates [PROJECT_OVERVIEW.md](../PROJECT_OVERVIEW.md) from ordered chapter files.
The check command verifies exact generated content, local Markdown file links in
the maintained entrypoints and semantic leaves (including local heading anchors),
entrypoint/leaf byte budgets, literal discovery exclusions, original snapshot hashes
and test names in the task routes and domain requirements. Explicit source/method pairs are
checked textually in their claimed translation units, without parsing C++. It does not establish semantic correctness of the
architecture tours or run application tests.


Task lookup: `./tools/get_task_context.ps1 -Task loaders-raw-mappings-metadata`.
Add `-SourceExcerpts` for capped source excerpts, or `-IncludeContracts` for the complete
declared section union. Neither option follows every hyperlink transitively; read further
requirements when the change crosses their stated boundary. Source excerpts are location
aids, never complete method bodies or substitutes for contracts.
`./tools/measure_context_routes.ps1` checks summed unique dependency budgets for every route
and reports normalized UTF-8 bytes and lines, not tokens. `-Task` selects reproducible
representative scenarios. `./tests/context_routes_contract_test.ps1` exercises lookup,
section selection, bounds and refusal behavior without building or launching the app.
If the exact root instructions have already been loaded, pass their raw-file SHA256
as `-LoadedRootSha256 <hash>` to omit that duplicate text. A missing, malformed or
stale hash refuses; all other contracts remain complete. The full dependency budget
still includes the root instructions, and output records delivered bytes separately.
