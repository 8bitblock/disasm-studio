# Architecture and context improvements — 2026-09-25

The user authorized all 17 recommendations from the project review. This ledger
preserves that scope across implementation sessions. A foundation or compatibility
adapter is progress, not completion of the associated migration. Existing dirty
work is part of the baseline and must be preserved.

## Requirements and completion evidence

| # | Requirement | Status | Evidence required before completion |
|---|---|---|---|
| 1 | Small root instructions | Verified | Root 6,123 bytes; maintain_docs checks <=8 KiB and contract links |
| 2 | Canonical agent guidance | Verified | CLAUDE is a 247-byte canonical pointer; exact original copies retained |
| 3 | Current contracts separate from history | Verified | docs/current contracts, explicit historical archive and SHA256 validation |
| 4 | Generated combined overview | Verified | 13 maintained chapters; deterministic generation/freshness check passes |
| 5 | Bounded ordinary search | Verified | Default rg inventory has zero graph files; explicit graph path still lists 1,109 files |
| 6 | Task-specific verification guidance | Verified | Source/task/test routing; local links and declared test names checked |
| 7 | Components own separate responsibilities and state | In progress | Independent typed navigation controller extracted; listing/patch/inspection controllers still require migration |
| 8 | Distinct address-space types | In progress | Typed Binary View and cross-tab navigation plus patch targets; exact owner refusal and checked conversions. New navigation integration validation pending; remaining raw service/address boundaries require audit |
| 9 | Immutable analysis/export inputs | Verified | Jobs own bytes and metadata; mutation/replacement/destruction/retirement races tested; publication remains owner-checked; current bytes participate in cache identity |
| 10 | Typed analysis passes and dependencies | In progress | Named image/decompile requests, isolated target inputs and cache/dependency policies verified; shared result envelope, legacy adapters and monolithic execution remain |
| 11 | Typed IR drives C/Python output | In progress | Shared typed model and direct C/Python emitters for admitted Low scalar functions; executable corpus added. Broader operations, levels, bindings and controls remain on legacy fallback |
| 12 | Uniform identity-bound debugger commands | In progress | Mutation/execution commands carry session/pause preconditions and explicit results; deterministic and real debugger tests |
| 13 | Transactional document edits | In progress | Document-owned comment/name/bookmark commands and shared history; ticket/no-op/schema/replay Core tests pass. UI verification, remaining metadata and atomic patch byte/record transactions remain |
| 14 | Reusable production/test libraries | In progress | Named targets shared by app/tests; repeated compilation removed; focused and clean full builds pass |
| 15 | Explicit behavior test seams | In progress | Navigation tests use the independent controller; broader UI private/public and symbol-alias workarounds remain |
| 16 | Deterministic, bounded debugger verification | In progress | Event/state tests independent of runner timing; per-test timeouts/incremental results; controlled native release gate |
| 17 | Domain persistence codecs and migrations | Verified | Separate annotation, session and patch codecs; explicit v1–v6 migration; five focused suites and differential pre-extraction comparison pass |

## Preserved requirements

- Native C++20, Dear ImGui/D3D11, fixed feature-page shell, all current features,
  user-selected theme/density/zoom and explicitly preserved stepping controls.
- No scripting or public plugin API.
- Lazy decoding, bounded queues/workers/caches, cancellation, explicit uncertainty,
  complete source provenance, and valid addresses at zero.
- Exact FILE/LIVE/document/session/module ownership, checked writes and rollback,
  ordered patches/pristine originals, dirty-state protection and atomic saves.
- Append actual additions and fixes as bullets to `additions.md`.

## Verification log

- Initial review is read-only evidence; it is not implementation verification.
- Implementation and command results will be recorded here as they complete.
- `tools/maintain_docs.ps1 -Check` passed under Windows PowerShell and pwsh:
  13 chapters, 96 local links, three unchanged archived SHA256 records and valid
  focused-test references (157 test declarations at this checkpoint).
- `address_span_test` passed compile-time address separation plus VA-zero,
  overflow/range rebasing and patch-session rejection checks.
- `document_navigation_test` passed without application/decoder dependencies:
  typed spaces, invalid-session rejection, history bounds and session retirement.
- `analysis_service_test` passed gated image mutation/remap/clear/destruction
  snapshot tests (`build/Tests/results/20260925T061529587Z-32a7a53ff5314394895df3ca24c2469c`).
- `code_export_test` passed retained source ownership and nonblocking publication
  retirement (`build/Tests/results/20260925T061658150Z-86658a3cf8eb472195336ee14e3dfd12`).
- `document_context_test` passed nonblocking edit with a blocked decoder,
  unchanged retained bytes and joined close
  (`build/Tests/results/20260925T061924905Z-df37db415020415c90ca6adc3c895e5c`).
  An initial assertion compared a replacement image revision with the previous
  image's local sequence; corrected the test to compare the same image before
  and after its write.
- Initial native Release build compiled all 137 runtime translation units,
  linked the application and passed startup smoke and the production UI integration
  suite with zero failures. Live patch restoration ran; live scrolling was excluded
  in that initial run and must be explicitly enabled in the final combined run.
- Independent typed patch/navigation/retirement review found no actionable
  regression. Independent cache review found and corrected a non-atomic
  object/metadata publication window; immutable object generations plus atomic
  metadata publication now have a regression test.
- Domain persistence extraction passed `project_roundtrip_test`,
  `gamemaker_project_test`, `raw_project_reopen_test`, `project_synth_test` and
  `patch_set_test`, including new v1–v6 migration, idempotence and rejection tests.
  An independent differential run compared every direct serializer/reader call in
  `project_roundtrip_test` against the exact pre-extraction implementation:
  accepted serialized bytes and resulting state matched, as did rejection and
  unchanged output on failure (`build/Tests/codec-differential/run.log`). The
  filesystem/storage code remains unchanged apart from the moved helper name;
  atomic replace, backup and recent-project behavior are preserved.
- Independent timeout review found an exited parent could leave a child holding
  output pipes open beyond the deadline. The runner now creates its child
  suspended, assigns a private kill-on-close Windows job, then resumes it.
  Execution and pipe draining share a deadline. Regression tests under Windows
  PowerShell 5 and PowerShell 7 passed both running-parent and early-exit-parent
  cases, with no surviving child process.
- `debugger_command_test` passed pure pause-identity and register verification/
  rollback policy tests, including failed final observation
  (`build/Tests/results/20260925T063407954Z-b19cfe01c16046f6bde0ae5bec027e00`).
  Native consumption review then found and corrected the distinction between
  public Paused admission and an event owner's reserved Running dispatch;
  native lifecycle, live and UI validation remain required for this slice.
- The stable `debugger_lifecycle_test` passed public admission, queue ownership,
  reserved dispatch and stale-authority refusal through the native owner's
  explicit test seam, without launching or attaching to a target
  (`build/Tests/build-architecture-focused/20260925T064230159Z-6fe616aee9804fbcbe129c6b60716625/debugger_lifecycle_test/run.log`).
- The final focused `analysis_service_test` passed
  (`build/Tests/results/20260925T064355720Z-08aef284767f4db98b41ae01e11df150`):
  direct writes with unchanged pristine hash/default patch digest miss old cache
  entries, restored identical bytes reuse results, unrelated decoder/name/authority
  changes reuse Strings, dependency publication stays explicit and incompatible
  or missing target payloads fail with retained caller identity. Independent review
  checked allocation reuse, in-place mutation, hash cancellation, zero digests and
  cache/coalescing isolation. Byte-digest memoization is bounded to eight weak-owner
  and image-revision records; full byte scans run cancellably on workers.
- Shared-library Release validation exposed debug-symbol ownership problems.
  Embedding runtime debug data with `/Z7`, separating compiler/linker PDB paths
  and using full `/LTCG` produced a successful 141-unit Release checkpoint
  (`build/build-architecture-release-linkfix.log`). The later thread-exit fix
  requires the final incremental native build before combined test results count.
- The HTTP fixture now uses cancellable nonblocking socket polling and joins its
  worker before destroying stack-owned state. Explicit controller/target release
  replaces a 750 ms coverage-inspection lifetime assumption. New cancellation
  cases exercise waiting for accept and a connected peer that sends nothing;
  complete native validation remains pending.
- `debugger_lifecycle_test` passed a real Windows constrained-handle regression
  (`build/Tests/results/20260925T065332004Z-91f366bd49b1486ab5df540448ac44be`).
  Debug-event handles may lack exit-query/synchronize rights; a read-only reopened
  handle is used only after exact kernel-object equality is proved. Live, mismatched
  and unprovable threads still refuse unsafe execution. This fixes a demonstrated
  rights gap; whether it resolves the observed full x64 failure awaits that rerun.
- Final runner-contract tests passed under PowerShell 7, including compiled-object
  caching (`build/build-architecture-contract-final.log`); process ownership and
  timeout cases also passed under Windows PowerShell 5. A second dependency timestamp
  check closes the edit-between-stat-and-hash metadata window.
- Coherent Release build and startup smoke passed after the constrained-handle
  change (`build/build-architecture-release-native-final.log`,
  `build/build-architecture-smoke-final.log`). The combined run is recorded at
  `build/Tests/build-architecture-final/20260925T065559262Z-75eb983107f04cdfb8a23f0880900136`.
  All three production UI suites passed; the main suite explicitly exercised
  live patch restoration and live scrolling (26 stable refills). WOW64 and
  authorization-watch live suites passed. The x64 live suite still failed on
  a peer-thread suspension error with cascading network assertions; this remains
  unresolved and must not be treated as a passed release gate.
- A controlled held-`EXIT_THREAD` regression reproduced the remaining x64 cause:
  ordinary wait/exit-code queries can still report active while a thread is
  terminating. Exclusive peer suspension now distinguishes the exact native
  `STATUS_THREAD_IS_TERMINATING` result from successful suspension and all other
  failures. Only that result omits the peer without acquiring a suspension count;
  access denial and unknown failures still refuse execution. General cleanup and
  exit detection are unchanged. The strict job-owned x64 suite, including the
  held-event regression, passed (`build/build-architecture-x64-native-fix.log`).
- Release and startup smoke passed with the native suspension fix
  (`build/build-architecture-release-verified.log`,
  `build/build-architecture-smoke-verified.log`). A coherent all-suite rerun is
  required before superseding the preceding 157-pass/one-failure checkpoint.
- The coherent rerun passed **158/158**, with zero failures, not-run tests or
  exclusions (`build/Tests/build-architecture-verified/20260925T071140948Z-71b4f2c8b7e04f2cb07085a9b3b9c096/summary.json`,
  outer log `build/build-architecture-all-verified.log`). This supersedes the
  preceding failed checkpoint for the completed batch. All three native suites
  and all three production UI suites passed; live patch restoration and live
  scrolling (26 stable refills) were enabled. The exact held-exit regression
  passed again under the private-job runner. Subsequent migration slices require
  their own current-source validation.
- The next component Release build and startup smoke passed. Exact archive
  inventories contain 87 Foundation, 30 WindowsServices and 25 Ui objects;
  the combined Runtime contains all 142 once. Whole-archive lower-layer links
  passed (`build/Tests/library-boundaries/6b14aca1419c4a15b0c15b3e9f2cd455`).
  Its combined test checkpoint passed **157/159**, with two UI fixture compile
  failures from old document/navigation calls; all 153 Core and three native
  suites passed, as did feature-tabs integration. Evidence is retained at
  `build/Tests/component-verified/20260925T143040148Z-b4eeb123a0f64124b309fbe855454731`.
  Both affected harnesses compile after correction. This is not a full passed
  checkpoint: the following clean controlled gate must verify the corrected sources.

## Remaining migration boundaries

- The document metadata transaction slice passed `document_context_test`
  (`build/Tests/results/20260925T143713993Z-9c36ca8c02714097a06100ed8cda6c8b`).
  Tickets bind document, image generation, byte revision and project revision.
  One shared history preserves annotation/patch/override chronology; applied
  metadata advances the project once, while stale, oversized and no-op requests
  preserve redo. Prepared nodes/rows and directional view deltas avoid copying
  unrelated annotations; retained-capacity limits are checked before commitment.
  Bookmark batches stop preparation at the history budget instead of cloning
  the complete oversized selection before refusal.
  Production UI verification is still underway. Other metadata and atomic patch bytes/records
  remain outside this completed Core-test scope.

- The next navigation slice removes raw UI navigation overloads and independent
  cross-tab address/space/validity fields. Requests retain typed locations; LIVE
  requests require a captured owner and FILE offsets keep their own route.
  Production regressions now cover zero in all three spaces, stale session
  refusal, retired retained cursors, invalid offsets and a known stopped RIP at
  zero. Current-source application/integration validation is pending for this slice.

- Immutable snapshots use whole-buffer copy-on-write; sparse patch overlays are
  still a possible optimization, not a claim of this implementation.
- Analysis still uses a shared result envelope, legacy `requestBulk` adapters and
  callers, and a monolithic executor. Full pass-specific scheduling/publication
  and in-flight invalidation are unfinished.
- Typed native execution results report admission (`Queued`), with later failures
  on the existing mutation-error channel. Recording, checked authorization RunTo,
  accumulator experiments, memory/allocation/thread control, and software/hardware
  breakpoint families retain their existing APIs. Text-register drafts carry the
  exact pause token but retain their bool/string result API.
- The typed Low emitter passed 42 semantic functions and 67,200 executable cases
  per language, plus real Zydis/native shift-count and upper-register checks
  (`build/Tests/results/20260925T142453896Z-39b7e7327b3a4718a7c8580259a3e72c`).
  Admission rejects unknown effects, nonvolatile/stack changes, incomplete coverage
  and relevant metadata. Mid/High, memory, calls, loops, switches, partial registers
  and shared typed alias binding remain on compatibility paths.
- Separate listing/patch/inspection ownership, broader typed C/Python emission,
  remaining transactional document edits, narrower runtime libraries, remaining internal
  test seams and a controlled required live release gate are unfinished.

## Next implementation boundaries (not completed)

- FILE patch transactions must prepare pristine mapped-byte capture, ordered records,
  stable sets, owned replacement bytes and history before publication. Commit must
  recheck the document/image/byte/project ticket and install bytes, records, revision
  and history without allocation. Large supported patches need an explicit prepared
  history barrier when they exceed the 8 MiB undo budget, rather than a new patch-size
  restriction. Multi-span hot patches need one FILE transaction while retaining the
  separate native write order, persisted SITE/CAVE order and live rollback outcomes.
- Authorization Experiment commands still lack complete pause ownership. Checked
  RunTo completion, coherent register observations, force/restore plans and original
  values must retain the actual control epoch and stop generation. A resume/re-stop at
  the same thread/RIP between UI frames must expire old authority. Accumulator writes
  need full-context readback and verified rollback; an unavailable final observation
  must revoke mutation authority. Snapshot context validity must also be explicit:
  `captureContext` currently retains old/default registers when reading fails, so
  Paused/thread state alone cannot prove a known RIP at zero or a fresh pause token.
  Other legacy command families remain separate work.
- Analysis results need immutable per-pass payloads and a discriminated completion/
  failure event. Computation-only dependencies must stay private while explicitly
  published dependencies retain their current UI contract. Extract triage behind an
  owned image/decoder/dependency/cancellation interface; it must not access scheduler,
  cache or UI publication. Migrate production consumers and positional callers so the
  new boundary replaces the shared optional-field envelope rather than adding another
  permanent adapter. Queue bounds, preemption, cache domains and identity checks remain
  requirements of that migration.
