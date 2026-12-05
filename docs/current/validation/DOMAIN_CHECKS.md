# Domain verification requirements

Read the section linked by your [task route](../SOURCE_MAP.md), after the universal
[prerequisites](../VALIDATION.md#before-running-checks). Starting tests live only in
the task routes; the executable manifest remains the inventory authority. These
requirements add affected-case coverage; they are not current pass claims.

## Production fixture ownership

Feature and static/workbench scenarios use domain-named test access declared in
`tests/fixtures/feature_ui_access.h` and `tests/fixtures/static_listing_ui_access.h`;
product headers retain their normal access and symbol names. Watch, text and stack
fixtures likewise use named access. The shared runner uses ordinary product symbols
without private-access macros or linker aliases. These are explicit white-box
behavior seams, not proof of full component extraction. Historical assertion-preservation
counts belong to the [architecture evidence](../../ARCHITECTURE_REFACTOR.md#previous-full-checkpoint).

## Native inspection and debugger changes

RIP string-hint changes require `live_text_inspection_test` and the actual
`live_text_inspection_ui_test`; shared owner changes also require stack Core/UI
coverage. Validate a header/layout change against a rebuilt exact runtime archive.

`native_text_search_ui_test` links the exact current runtime and uses only its own process/pages,
with no external target, attach loop or optional engine prerequisite. It tests real enumeration/read
failure separately from deterministic nonzero-prefix consumption; platform zero-prefix behavior must
not be reported as a native partial-read positive. `native_stack_observation_ui_test` also covers the
compact 12-slot panel and retained popup actions at 100%/125%. Software-breakpoint owner/policy checks
cover exact record/receipt ownership; full x64/WOW64/Authorization and actual FILE UI checks remain
necessary when changing the native family.
Hardware cause-clear tests must distinguish an observed positive native cause from
zero-cause and deterministic coverage.

Adaptive/passive unpack reconstruction changes also run `upx_live_unpack_test` with
`-RequireLiveDebugTests`: it executes only the repository's own UPX ground-truth fixtures, and
the rebuilt dump must run to a normal exit.

## Typed output

The typed presentation corpus tests inclusive 128-block/8,192-operation bounds, eight regions/depth
four, and adjacent refusal cases. Preserve explicit source/Phi-origin and scalar output-kind/shape
negatives, executable C/Python oracle equality and prior corpus/AST preservation; one passing
single-region example does not establish full bounded traversal behavior. Natural-loop and High
predicate changes also require exact entry/latch/exit and lazy-evaluation order negatives, native
owned-code controls, and preservation of the prior C functions/Python ASTs/oracles.
General typed producer changes additionally execute the generated C/Python scalar, pair/trap,
memory access-order, complete address-span and call/per-flag predicate oracles. Keep the strict presentation corpus;
shadow producers do not establish general typed product adoption.
Manifest `GENERATED` phases must actually emit, compile when native and execute; require exact
phase completion and unchanged source/log/executable hashes. Missing Python, disabled assertions,
empty output, timeout or generated-code failure fails the owning test and release evidence.

## Document lifecycle

Terminal document teardown changes require persistent allocation refusal and held-worker lifetime
checks in `document_save_snapshot_test`, plus document/export compatibility tests. Public reusable
close/clear must exercise prepared empty state, all-child save/claim refusal and reentrancy,
plus nonjoining clear and joined close with an actual gated decoder. A destructor pass alone
does not establish reusable transition correctness. Full x64 includes an owned tiny DLL fixture
and same-base unload/reload checks; missing DLL prerequisites fail rather than skip.

## Production UI

Production-object fixtures are selected by their owning integration test; for example
guided decompiler and memory-value fixtures live under `static_listing_actions_test`.
Read that runner's current options before enabling live fixture modes. A release
startup check is available in [smoke_run.ps1](../../../tests/smoke_run.ps1); it launches
the application briefly and stops its own process. UI changes also need visual
review at the affected density, zoom and theme.
Static controller changes require both static-listing and release-workbench UI runs with a
matching runtime; seed canonical controller state in layout fixtures before projecting displays.
LIVE pseudocode changes require controller/service ownership checks and the affected actual UI
fixtures with the exact rebuilt runtime. Busy ownership is unknown: fixtures must establish
readiness explicitly and separately verify deferred validation, retirement and displayed actions.

## Controlled release verification

For a release decision on a machine with the declared native debugger prerequisites,
run [run_release_gate.ps1](../../../tests/run_release_gate.ps1). It performs a clean
Release rebuild, archive boundary checks, isolated startup smoke and every manifest
test, requiring live scrolling and patch restoration. It rejects inherited test
selectors and assertion-disabling settings, checks exact completion and tested
archive hashes, and retains source/configuration/artifact fingerprints in
`build/Tests/release-gate`. Explicit `-OutputRoot` relocates evidence, contract fixtures and the
owned test-object cache while retaining repository/build authority. The ordinary test runner also
accepts `-ObjectCacheRoot`; an explicit output root derives its cache there unless overridden.
Optional cache metadata publication failure may use the newly verified immutable object; compiler,
source/dependency and object verification failures remain fatal. Do not substitute a focused or ordinary Core pass.
The gate's refusal/evidence and package checks have separate
[gate](../../../tests/release_gate_contract_test.ps1) and
[package](../../../tests/release_package_contract_test.ps1) contracts, required in hosted CI.

`./tests/run_release_gate.ps1 -CreateReleasePackage` runs a fresh complete gate and
then creates a verified archive with an atomic `package.complete.json` receipt.
Package mode additionally requires effective source/configuration inputs to match
the committed checkout, including hidden/ignored/untracked files and index-hidden
changes. Ordinary verification still accepts dirty worktrees. No prior report can
authorize packaging. The gate retains checkout ownership through checked copying,
archive verification and completion publication; package failure preserves finalized
gate evidence, returns nonzero and never installs a complete receipt. Exact binary,
paired symbols, manifest, dependency SPDX and source/evidence hashes travel together.
Hosted artifacts are explicitly diagnostic. Actual runner qualification, a complete
product gate/package run and distribution remain separate requirements; receipt
integrity alone does not establish trust in an arbitrary producer.

