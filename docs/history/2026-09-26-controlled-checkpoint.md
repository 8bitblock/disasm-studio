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
| 8 | Distinct address-space types | In progress | Typed Binary View and cross-tab navigation plus patch targets; exact owner refusal and checked conversions. Navigation integration passed; explicit native context-validity has focused/native evidence. Remaining raw service/address boundaries require work |
| 9 | Immutable analysis/export inputs | Verified | Jobs own bytes and metadata; mutation/replacement/destruction/retirement races tested; publication remains owner-checked; current bytes participate in cache identity |
| 10 | Typed analysis passes and dependencies | Verified | Discriminated pass deliveries, immutable typed dependencies, separate executor/triage, lazy decoder and named production callers; clean Release and controlled 160/160 gate passed |
| 11 | Typed IR drives C/Python output | In progress | Shared typed model and direct C/Python emitters for admitted Low scalar functions; executable corpus added. Broader operations, levels, bindings and controls remain on legacy fallback |
| 12 | Uniform identity-bound debugger commands | In progress | Mutation/execution commands carry session/pause preconditions and explicit results; deterministic and real debugger tests |
| 13 | Transactional document edits | In progress | Document-owned annotations and prepared atomic FILE patch bytes/records/source/delta history pass focused Core tests. Production patch/history/native recovery workflows pass except a corrected row-diagnostic regression awaiting full integration; saved-record recovery and other metadata remain |
| 14 | Reusable production/test libraries | Verified | Foundation/WindowsServices/Ui targets shared by app and production UI tests; exact 87/34/25 inventories, Runtime146, clean build and lower-layer whole-archive checks pass |
| 15 | Explicit behavior test seams | In progress | Navigation tests use the independent controller; broader UI private/public and symbol-alias workarounds remain |
| 16 | Deterministic, bounded debugger verification | Verified | Deterministic event/state/ownership checks, per-test timeouts/incremental results and controlled clean Release gate passed all 160 declared tests with required native/UI evidence and no exclusions |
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

## Current verification evidence

Earlier detailed results and failed checkpoints are preserved in the
[architecture checkpoint archive](2026-09-26-architecture-checkpoints.md).
Read that history only when its specific evidence is needed.

- The current complete controlled checkpoint passed **160/160**, with no failures,
  omissions or exclusions (`build/Tests/release-gate/13066b5fe915/gate.json`). It
  finished with exit 0 after a clean Release rebuild, exact 146-object inventory,
  lower-layer whole-archive links, isolated startup smoke, native x64/WOW64 and
  authorization-watch runs, all production UI suites, live restoration/scrolling
  and generated C/Python execution. Input/artifact hashes stayed unchanged through
  verification. Later staged refactor drafts are not included in this evidence.

- The previous complete architecture checkpoint passed 158/158 with no exclusions
  (`build/Tests/build-architecture-verified/20260925T071140948Z-71b4f2c8b7e04f2cb07085a9b3b9c096`).
- The newer component checkpoint passed 157/159. All Core/native tests and feature
  tabs passed; two UI harnesses failed compilation and now compile after correction
  (`build/Tests/component-verified/20260925T143040148Z-b4eeb123a0f64124b309fbe855454731`).
- Controlled release verification now requires a clean build, complete declared
  coverage, positive native/UI completion evidence and stable input/artifact hashes.
  Its 69 contract checks passed on PowerShell 5.1 and 7.6.
- The first complete-gate attempt stopped after 94 completed tests; no verification
  process remained. Its incomplete evidence and interruption observation are retained
  under `build/Tests/release-gate/8b9bdc365b28`. The fresh run at
  `build/Tests/release-gate/60cd171b9646` completed with 158/159 passing. Its only failure was two obsolete bookmark-mirroring assertions; the corrected focused UI suite passed, including live restoration and 26 scrolling refills. Rebuilt artifacts were unchanged and its copied runtime hash matched. Supplemental evidence is `build/Tests/bookmark-transaction-ui/supplemental-verification.json`; this does not relabel the failed full gate as passed.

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
  Production annotation UI verification passed after correcting the obsolete
  save-mirroring assertion. Atomic FILE patch transactions have since been
  implemented with the separate evidence below; other metadata remains outside
  this completed annotation scope.

- The next navigation slice removes raw UI navigation overloads and independent
  cross-tab address/space/validity fields. Requests retain typed locations; LIVE
  requests require a captured owner and FILE offsets keep their own route.
  Production regressions now cover zero in all three spaces, stale session
  refusal, retired retained cursors, invalid offsets and a known stopped RIP at
  zero. Application/integration checks passed for that slice. Native context validity is now explicit and focused debugger tests pass; the current production/UI checkpoint is still pending.

- Immutable snapshots use whole-buffer copy-on-write; sparse patch overlays are
  still a possible optimization, not a claim of this implementation.
- Analysis now uses named requests and discriminated pass/failure deliveries.
  The scheduler, executor and owned-input triage computation are separate; caches
  and dependencies retain immutable typed outputs. Decoder creation is lazy, and
  locked publication rejects retired epochs. The analysis service, triage,
  persistent-file triage and module registry focused suites pass. The clean Release
  build and all production UI suites also passed in the controlled checkpoint.
- Typed native execution results report admission (`Queued`), with later failures
  on the existing mutation-error channel. Recording, checked authorization RunTo,
  coherent register observations and accumulator experiments now carry exact pause
  identity. Checked RunTo separately publishes its captured hit/completion identity.
  The new pause-bound memory writer carries the token through serialized consumption
  and returns an optional explicit error; legacy session/batch memory writers,
  allocation/thread control and software/hardware breakpoint APIs remain. General
  execution completion IDs/results are not yet uniform. Text-register drafts carry
  the exact pause token but retain their bool/string result API.
- The typed Low emitter passed 42 semantic functions and 67,200 executable cases
  per language, plus real Zydis/native shift-count and upper-register checks
  (`build/Tests/results/20260925T142453896Z-39b7e7327b3a4718a7c8580259a3e72c`).
  Admission rejects unknown effects, nonvolatile/stack changes, incomplete coverage
  and relevant metadata. Mid/High, memory, calls, loops, switches, partial registers
  and shared typed alias binding remain on compatibility paths.
- Separate listing/patch/inspection ownership, broader typed C/Python emission,
  remaining transactional document edits and remaining internal test seams are
  unfinished. The controlled required live release gate passed this checkpoint;
  later production changes still require their own current verification.

## Current migration checkpoints and next boundaries

- FILE patch commands now prepare pristine mapped-byte capture, ordered records,
  stable sets, owned replacement bytes and delta history before ticket-checked
  allocation-free publication. The focused document patch regression passed alias
  VAs, one-revision batch/source history, persistence bounds, large supported patch
  history barriers, 38 injected allocation failures and a commit with allocations
  disabled (`20260926T050056610Z-24b4f2c3552a4be3a9fc74c086d30f5c`). Document-context,
  patch-set, patched-image and saved-recovery Core suites also passed. Production
  patch/history/hot-patch and native retry workflows passed in the current
  integration run except two assertions for the same malformed-record diagnostic:
  removing an earlier row incorrectly reported the desired row number. The Core
  correction preserves the original visible row number and has a passing focused
  regression; the complete integration gate remains pending. Loader recovery of
  unapplied saved records, other metadata and broader semantic transfers still
  need typed document ownership; this does not complete requirement 13.
- Authorization Experiment now retains exact pause ownership from checked RunTo's
  captured hit through original observation and Force/Restore. Same-thread/RIP later
  stops and forged plans expire authority. Full modeled register writes verify both
  application and rollback; unavailable final context requires cleanup. Snapshot
  `registersValid` distinguishes retained/default values from current captures,
  preserving actual RIP zero. Ordinary capture failure visibly permits explicit
  paused-thread reselection to recover. Focused command, experiment, lifecycle and
  backtrace tests pass; lifecycle evidence includes actual queued memory-write stop
  replacement, unknown context, native RIP mismatch and a valid native commit
  (`20260926T045505833Z-921d8334d6834242a43ffd59e1304832`). Full x64 passed after that
  memory extension (`20260926T045600003Z-bf8ec5a8b51f4abd8298d985e0e30f1c`), as did full
  WOW64 (`20260926T045759334Z-c635586e4ddd4a96b2ef71db07041a36`). The current production/UI
  checkpoint is pending. Earlier full x64 failure and
  focused diagnostics (`20260926T044233206Z-9575a7c5834f44b782d3cad4456ee318`,
  `20260926T044445411Z-4fac2c6d289941e9bce1ed3d44dbe381`) retain the EFLAGS fixed-bit
  normalization evidence; the focused corrected history run passed
  (`20260926T044652695Z-9dec43e8cb034018868773d0c011738f`). Only architectural fixed bit 1
  is canonicalized; mutable flags and GPRs remain strict. This advances requirement
  12 without completing the remaining legacy command families.
- The typed analysis migration now needs current production integration verification.
  Focused results are under `build/Tests/results`: analysis service
  `20260926T044410616Z-943699f233d248b6b7d4bffab838fab6`, triage
  `20260926T044420978Z-b42290130c4f404eb05fea6488f6be17`, persistent-file triage
  `20260926T044438885Z-4782f3d72db2488e8c8d117b69d2bc04`, and module registry
  `20260926T044439083Z-1243fbdfc03342d5afdffc96b6daec02`.

## Remaining document-edit owners (requirement 13)

- Saved-patch recovery is still orchestrated by `BinaryViewTab::restoreSavedPatches`
  and `forgetUnrestoredPatch`, using mutable `PatchRecovery.h` helpers. Recovery
  flags and byte publication are separate, and forgetting a saved unapplied row
  clears history before retrying. A Core recovery command must retain the exact
  pristine image/document ticket, prepare owned bytes before worker retirement,
  preserve every rejected row, and distinguish recovery from ordinary patch undo.
- Function/data overrides still mutate in listing actions, the override editor
  and function-list actions, with whole-table legacy history replay. Typed
  set/remove/range-replacement commands should own validation, delta history and
  derived-analysis invalidation together; the function-list Undefine action
  currently bypasses even the legacy history capture.
- Algorithm labels, notes, watches, breakpoint intent and listing layout still
  use Binary View mirrors and save-time mutation. Synthesis acceptance appends
  directly and shares the legacy dirty flag. Analyst edits need bounded typed
  commands; cursor/layout checkpoints and native breakpoint arming need distinct
  policies rather than automatically joining analyst undo history.
- Type definitions/applications and accepted decompiler value annotations still
  commit through `AppContext::commitTypeDefinition`, `BinaryViewTypes.cpp` and
  `BinaryViewDecompile.cpp`. Preserve stable type IDs, application span validation,
  exact annotation anchors, draft close/save barriers and persistence failures
  when introducing ticket-bound commands and history.
- Semantic transfers in `BinaryDiffTab` call `ApplySemanticTransferProposal`
  directly for names/comments/bookmarks/prototypes, then signal an external
  annotation refresh. These writes still bypass typed transaction budgets/history;
  a prepared selected-proposal batch must retain each proposal's checked mapping
  and explicit applied/unchanged/rejected outcome.
- Persisted GML breakpoint/watch intent and the Connections event timeline still
  have their own direct mutation paths. Their domain identities and bounded
  persistence must survive migration; native/helper actions remain separately owned.

The smallest metadata follow-up is a typed algorithm-label command using the
existing address/text-delta shape, with the synthesis dirty flag separated. The
next patch-specific follow-up is Core-owned saved recovery and explicit forget,
tested for allocation failure, stale document/image tickets, malformed disabled
records, unchanged retry, exact original row diagnostics and save failure. Neither
follow-up is implemented by this checkpoint.
