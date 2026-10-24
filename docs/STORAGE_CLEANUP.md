# Repository storage audit — 2026-09-30

The checkout contained **293.965 GB (273.776 GiB)** in 132,631 regular files.
These are logical file sizes, not a measurement of allocated disk blocks. The
scan included hidden files, skipped all 18 directory junctions, and reported no
read errors. Junction targets outside this checkout were not measured or changed.

## What occupies the space

| Location | Initial size | Purpose and treatment |
|---|---:|---|
| `build/Tests` | 267.97 GiB | Accumulated test runs, copied runtime archives, object cache, temporary builds, logs, generated programs and screenshots. Remove reviewed compiled artifacts; retain sources and evidence. |
| `build/Release` | 2.65 GiB | Current application, helper, component/runtime libraries and debug symbols. Retained. |
| `build/int` | 2.56 GiB | Compiler, resource and linker intermediates. Compiled artifacts can be regenerated. |
| `vcpkg_installed` | 0.30 GiB | Installed dependency headers and libraries needed for building and testing. Retained. |
| `graphify-out` | 0.10 GiB | Navigation graph/report data, including existing working-tree changes. Retained. |
| `.vs` | 0.07 GiB | IDE indexes mixed with user layout/state. Retained. |
| `.git` | 0.05 GiB | Repository history and index. Retained. |
| `tests` | 7.77 MiB | Test source code, fixtures, runner and manifest. Retained in full. |

The dominant files are repeated static libraries and compiler objects. Integration
fixtures deliberately copy the runtime archive into their own run directories so
their inputs remain stable. The current runtime archive is about 1.34 GB, making
many historical copies expensive. The test object cache also retains immutable
object generations. See [build and test targets](BUILD_AND_TEST_TARGETS.md).

## What the tests and their output do

[tests.manifest](../tests/tests.manifest) remains the authoritative inventory:
204 Core tests, three Live tests, seven Integration tests, and 18 declared generated
program phases at audit time. Removing their source would save almost no space and
would remove executable regression coverage.

- **Core tests** exercise formats, mappings, decoding, analysis, document state,
  persistence and other bounded contracts. The runner compiles their source and
  dependencies, reusing validated objects from `build/Tests/object-cache`.
- **Live tests** exercise native debugger/process behavior under their declared
  environment and target scope. Keep their diagnostics, including failures and
  incomplete or excluded runs.
- **Integration/UI tests** link production runtime archive snapshots and exercise
  production controllers and UI scenarios. Screenshots and logs record observations;
  the copied libraries and executables are bulky compiled inputs/outputs.
- **Generated program phases** emit C, C++ or Python programs, compile native output,
  and execute the resulting programs to check generated-code behavior. Keep the
  emitted source, phase reports, logs and hashes.
- **Release-gate runs** bind a fresh build and complete verification to exact input
  and artifact hashes. Their retained reports are historical records once any
  referenced binaries are removed; they cannot be reused as intact verification.
- **Ad hoc run directories** also contain source snapshots, patches, scripts,
  fixture inputs and screenshots. These are retained, even under ignored `build/`.

## Cleanup boundary

Only reviewed compiler/linker artifacts under the real `build/Tests` and
`build/int` directories are eligible. Each path must remain under this checkout,
have no reparse-point ancestor, be absent from the main Git index, and retain its
audited size and modification time at deletion. Delete individual files using
literal paths; do not recursively remove `build/` or follow junctions.

The reviewed plan contains **32,870 files totaling 279,342,463,737 bytes**:

- 28,527 compiler/linker outputs (`.obj`, `.lib`, `.pdb`, `.ilk`, `.exp`, `.iobj`,
  `.ipdb`, `.pch`, `.idb`, `.res`): 267,294,050,553 bytes.
- 4,269 executables whose exact filenames match declared tests: 10,455,885,824 bytes.
- 74 `Foundation.exe` / `WindowsServices.exe` probes under `library-boundaries`
  output trees: 1,592,527,360 bytes. These expose forbidden component dependencies
  through whole-archive linking; rebuild Release and run
  `./tests/check_build_boundaries.ps1` to recreate them.

Unmatched executables, including bespoke probes and native generated-program
executables, remain. The planned per-file inventory is saved under
`build/Tests/results/storage-cleanup-20260930/planned-files.csv`.

Keep logs, JSON reports, hashes, generated source, fixture data, screenshots,
patches, scripts, source snapshots, complete nested Git repositories, application configuration,
the current Release output and installed dependencies. Existing staged, unstaged
and untracked project work must survive unchanged. Do not clean during builds or
test runs. Historical report status is preserved verbatim, not rewritten to claim
a new pass.

## Rebuilding and controlling future growth

```powershell
# Discover and run only the relevant tests; the runner recompiles missing objects.
./tests/run_core_tests.ps1 -Suite Core -ListOnly
./tests/run_core_tests.ps1 project_roundtrip_test

# Rebuild current product inputs before Integration after source/layout changes.
./build.ps1 -Configuration Release
./tests/run_core_tests.ps1 -Suite Integration

# A release decision needs a new complete gate, not a pruned historical run.
./tests/run_release_gate.ps1
```

Live work still requires the environment and explicit target scope documented in
[validation](current/VALIDATION.md). Cleanup does not constitute a product test run.
Use the runner's `-OutputRoot` and `-ObjectCacheRoot` options to put future bulk
output on a chosen scratch volume. This relocates storage; it does not limit growth.
Review old compiled outputs periodically while tools are idle, preserving the
reports and any unique inputs first. Do not weaken immutable archive snapshots or
delete test source to reduce disk usage.

## Execution result

Completed on 2026-09-30:

- Deleted all **32,870** reviewed artifacts: **279,342,463,737 bytes**
  (**279.342 GB / 260.158 GiB**), with **zero deletion failures**.
- After the cleanup, audit records and focused rebuild, the checkout measured
  **14.624 GB / 13.620 GiB** in 97,506 regular files: approximately **95% smaller**.
  The 18 external junctions remain excluded from these totals and untouched.
- Free space on C: increased by **279.171 GB during deletion**. This is a
  volume-wide observation; allocation and concurrent activity can differ from
  logical file totals.
- Compared 97,407 retained original files outside `.git` with the initial inventory:
  no unexpected size/timestamp changes or missing files. Independently checked
  SHA256 hashes of 1,071 existing project files, excluding the three intended
  documentation/log edits: all unchanged. All 18 junction paths remained present.
- The initial verification detected concurrent changes in Git's internal storage
  consistent with repacking/fetch activity. No cleanup path entered `.git`; all
  2,303 original loose object IDs still resolved with `git cat-file --batch-check`.
  The working-tree status delta was only the new storage guide; prior staged,
  modified and untracked entries remained intact. Original verification findings
  were retained alongside their resolution.
- `tests/validate_test_manifest.ps1` and `tools/maintain_docs.ps1 -Check` passed.
  After deletion, `tests/run_core_tests.ps1 project_roundtrip_test` rebuilt its
  missing outputs and passed: one test passed, zero failed, 213 excluded by the
  focused selection. No complete Core, Integration, Live or release gate was run.
- Test sources and fixtures, historical logs/reports, source snapshots, patches,
  screenshots, unmatched diagnostic executables, nested repositories, dependencies
  and the current Release application remain. Remaining space is principally
  retained evidence and the current build.

The detailed local audit is under `build/Tests/results/storage-cleanup-20260930`:
`planned-files.csv`, `removed-files.csv`, `result.json`, `verification-initial.json`,
`verification-summary.json`, `git-object-verification.json`, `final-size.json` and
supporting source hashes/status records. `cleanup.ps1` there records this one-off
operation; it is not a general-purpose cleanup command. The focused test report is
`build/Tests/results/20260930T065301226Z-a08d380bd7824d2e8bc3911f1ca2c0c4/summary.json`.

Historical runs with deleted archives/executables are no longer byte-complete
verification bundles. Their original results and failures remain readable, but a
new build/test run is required to reproduce them. Junction-hosted validation runs
were not pruned. Future builds/tests will consume space again; no automatic
retention policy was installed.
