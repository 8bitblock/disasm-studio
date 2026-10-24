# Architecture and context improvements — current status

The user authorized all 17 recommendations from the project review. Preserve that
scope and existing uncommitted work. A foundation or compatibility adapter is
progress, not completion of its associated migration.

## Requirements

| # | Requirement | Status | Current boundary |
|---|---|---|---|
| 1 | Small root instructions | Verified | 6,123 bytes; <=8 KiB budget enforced |
| 2 | Canonical agent guidance | Verified | CLAUDE is a 247-byte pointer; originals preserved |
| 3 | Current contracts separate from history | Verified | Explicit topic routing and historical archive |
| 4 | Generated combined overview | Verified | 13 chapters; deterministic freshness check |
| 5 | Bounded ordinary search | Verified | Generated graph, historical context and combined overview excluded by default |
| 6 | Task-specific verification guidance | Verified | Source/task/test routing and checked declared names |
| 7 | Components own separate responsibilities and state | In progress | Navigation, listing-instruction/topology and register controllers extracted; bounded pointer/string owner promoted; patch workflow and broader inspection remain |
| 8 | Distinct address-space types | In progress | Typed navigation, Memory Tools handoffs and patch targets; remaining raw service/address boundaries |
| 9 | Immutable analysis/export inputs | Verified | Owned snapshots, copy-on-write bytes, mutation/replacement/destruction and publication races tested |
| 10 | Typed analysis passes and dependencies | Verified | Named requests, discriminated results, immutable typed dependencies, separate executor/triage and lazy decoder; controlled gate passed |
| 11 | Typed IR drives C/Python output | In progress | Direct Low scalar emission, Definition aliases and exact x64 parameter bindings; current Core/generated-code/build/UI checks pass; broader semantic forms remain |
| 12 | Uniform identity-bound debugger commands | In progress | Execution/record/RunTo receipt migration passed the controlled gate; other command families remain |
| 13 | Transactional document edits | In progress | Annotations, FILE patches, saved recovery/forget, function/data and semantic transfer verified; Notes/labels pass controlled gate; Watch intent passes Core/build/UI; other metadata remains |
| 14 | Reusable production/test libraries | Verified | Prior Release: 91/37/25 objects, Runtime153 verified; new Foundation source registered, rebuild pending |
| 15 | Explicit behavior test seams | In progress | Independent navigation, listing-instruction/topology, prefix-worker and register tests; broader private/public and symbol-alias fixtures remain |
| 16 | Deterministic, bounded debugger verification | Verified | Deterministic ownership/state checks, bounded runner and controlled 167/167 required native/UI release gate |
| 17 | Domain persistence codecs and migrations | Verified | Annotation/session/patch codecs, explicit v1–v6 migration and differential tests |

## Preserved requirements

- Native C++20, Dear ImGui/D3D11, fixed feature pages, all actions and commands,
  user theme/density/zoom, approved compact layout and original stepping controls.
- No scripting or public plugin API.
- Bounded queues, workers, caches and visible work; cancellation and explicit
  failure, uncertainty and incomplete coverage; valid addresses at zero.
- Exact FILE/LIVE/document/session/module ownership, checked native writes and
  rollback, ordered patches/pristine originals, dirty-state protection and atomic saves.
- Append actual additions, fixes, validation and limitations to `additions.md`.

## Verified checkpoint

The controlled gate at `build/Tests/release-gate/9480e9dcd82a/gate.json` passed
**167/167 with no exclusions**, terminal exit 0. It includes a clean Release
rebuild, exact component inventories, lower-layer whole-archive links, isolated
startup, x64/WOW64/authorization-watch native tests, all three production UI suites,
required live restoration/scrolling and generated C/Python execution. Source,
configuration, dependency and artifact hashes stayed unchanged during the run.
This checkpoint includes the previous controllers, typed parameters/aliases,
document transactions and native execution receipts, plus Notes/algorithm-label
transactions and partial-register scalar emission. Exact inventories are 91
Foundation, 37 WindowsServices and 25 UI objects, Runtime153. Runtime SHA256
`D416BC8858F956B2307DD525B3439BA23CA4C409A6E13887A1EC13BECEBD92D3`;
application `5355F005888C974D72061A7C539FBE712E662700B9421767F68EC3036A006289`.
Later promotions need their own verification. Earlier controlled gates remain
preserved at `build/Tests/release-gate/3508e3a65edd/gate.json` (166 tests),
`build/Tests/release-gate/01a8c7aae0a2/gate.json` (162 tests) and
`build/Tests/release-gate/3270f3d63e05/gate.json` (161 tests).

Detailed evidence, earlier failures and the complete pre-compression ledger are
preserved in the [controlled checkpoint archive](2026-09-26-controlled-checkpoint.md)
and [earlier architecture checkpoints](2026-09-26-architecture-checkpoints.md).

## Subsequent implementation and remaining scope

- **Controllers / test seams (#7/#15):** the promoted `ListingInstructionController`
  moves retained selections, cursor snapshots, analyst boundary authority,
  byte revalidation, retirement and checked-selection caching into Core. Its
  isolated and production Core tests pass, including nested metadata limits,
  allocation-failure preservation, exact scope/cache ownership and contradictory
  observation refusals. The UI adapter refuses classified-data batch actions and
  caps context-menu selection growth. Production build and archive boundaries pass.
  All three current-runtime UI suites pass after correcting FILE fixture persistence,
  save-mirror synchronization and a forced-activation test helper that bypassed disabled
  ImGui items. Normal mouse input now verifies classified-data action refusal.
  Static+required-live evidence: `build/Tests/listing-classification-mouse-live/app-objects`;
  workbench: `20260926T055216127Z-325fe80157314a279a7bb5416c8854e3`; Feature UI passed in
  `build/Tests/controller-alias-recovery-integration/20260926T054611927Z-46d198c5439d48568366330424ffcc3f`.
  Initial failures remain preserved. The subsequent 162-test controlled gate
  also passes these production integrations together.
  Handoff evidence remains under `build/Tests/next-listing-controller`; production
  Core results: `20260926T054322255Z-7e927a94707549cda78e766b2f7f1d07`.
  The subsequent register controller promotion from `build/Tests/next-register-inspector`
  owns exact captures, stop deltas, retained-value scope, canonical descriptors and bounded
  draft attempts. Independent review and private UI compilation passed. Production Core
  passed `20260926T065914324Z-0d771232174f4f40bdffdca13dd19ee9` after fixing a test include
  path; the original compile failure is retained. Current Release and exact archive checks
  pass. All three production UI suites pass at the register/semantic checkpoint below.
  Listing topology was subsequently promoted from `build/Tests/next-listing-topology`:
  descriptor/index publication, bounded page retention, scoped prefix/read-domain tickets,
  roots, targets and viewport anchors now have an independent owner. Allocation failure
  retires decoded authority; prefix reconciliation invalidates provisional pages and
  async lookahead respects data islands. Four production Core suites (controller, prefix
  worker, analysis service, listing layout), Release and exact 91/36/25 archive boundaries
  passed. All three UI suites passed `build/Tests/topology-integration/20260926T071454740Z-1d3606950c9f4408821ce3fe9d104cf5`,
  including required live patch/scroll behavior. New test fixture bytes stay beside the
  executable under build/Tests. These promotions also pass the subsequent controlled
  166-test gate above. Patch workflow, stack observations and broader instruction inspection still need
  independent owners. The bounded pointer/string owner is subsequently promoted
  from `build/Tests/next-live-inspection`, with exact memory revisions, native pause/
  register validation, exact module/symbol ownership and capture/storage budgets.
  Private Core/runtime/native UI evidence passes; production verification is pending.
- **Address ownership (#8):** typed navigation and Memory Tools requests reject
  missing/retired owners and preserve valid zero. Native snapshots distinguish
  captured registers from retained/default values. Remaining raw debugger,
  memory/allocation and other service edges need explicit address types and owners.
- **Decompiler (#11):** the promoted Low scalar extension emits exact IR-bound
  value tokens and shares immutable Definition-alias overlays across C/Python.
  Alias/reset preserves output language and cached copies. Its isolated corpus
  passed 87 semantic functions and 139,200 executable cases per language plus
  existing IR/Python tests (`build/Tests/next-typed-presentation/evidence.json`).
  The promoted presentation suite also passed (`20260926T052425548Z-362d1fb1089f448f8fc2ad01b6cfbc9a`).
  Production Release and UI checks pass at the controller checkpoint above. Mid/High, memory, calls, loops, switches,
  unknown preserved register bits, PDB/type aliases and unresolved merges
  remain explicit fallback boundaries.
  Exact x64 Win64/SysV64 parameter bindings are subsequently promoted from
  `build/Tests/next-typed-parameters`: external IR IDs, ordered ABI/type identity,
  signature/prologue tokens and full-storage aliases preserve declared-width limits.
  Independent review and 104 functions/166,400 executable cases per language pass;
  production focused suite `20260926T061828516Z-c29564807e604b6b8922c0558e38deb0`
  and the combined Release/UI checkpoint below pass. Equivalent literal-oracle test tables
  reduce generated C source and compiler memory without dropping cases.
  Partial-register scalar lowering is subsequently promoted from
  `build/Tests/next-typed-ir-extension`: exact byte/word/high-byte slices, known
  preserved storage and register MOVZX/MOVSX share direct C/Python emission.
  Independent reviews and staged checks pass 228 functions and 525,312 executable
  cases per language, with native x64 samples and unchanged prior expected cases.
  Production presentation checks passed `20260926T073448249Z-14846e9733ac49868616e1db3f9d0ded`
  with those counts; existing IR/Python regressions and Release rebuilt successfully.
  Production static/UI integration passed under `build/Tests/typed-ir-extension-ui`,
  including required live patch restoration and 26 stable scrolling refills. This
  change also passes the subsequent controlled 167-test checkpoint. Unsupported preserved
  bits remain fallback.
- **Debugger commands (#12):** the verified checkpoint includes capture validity,
  exact-pause checked RunTo/recording/experiments, full modeled register readback
  and rollback, pause-bound memory writes, and lifecycle-locked thread freeze/thaw.
  Fixed EFLAGS bit 1 alone is canonicalized. A uniform bounded receipt journal and
  execution/record/RunTo completion migration is promoted from
  `build/Tests/next-debug-commands` with a hashed contextual patch. Independent review,
  pure/lifecycle, full x64/WOW64, Authorization Watch live and affected UI compilation
  pass; production policy/lifecycle tests and the 161-test controlled gate pass. Rare event-local cleanup fault
  combinations remain inspection-only coverage. Ordinary RunTo preserves supported
  trap sharing; strict experiments recheck exclusive ownership at execution.
  A later native memory-observation prerequisite is promoted from
  `build/Tests/next-memory-observation`: nonblocking exact-pause revisions/pending,
  coordinated passive/native process leases and mutation-only GameMaker hooks.
  Private lifecycle, passive-memory, pure GameMaker and full x64 checks pass. The
  x64 success fixture now suspends its second hot worker before arming RunTo; the
  original unrelated-thread interruption failure remains preserved. External live
  GameMaker validation is not claimed. Production verification is pending.
  Session/batch memory, allocation/thread/breakpoint families and uniform mutation
  effect reporting remain; queued admission must never imply completed execution.
  The subsequently promoted memory-repair prerequisite (`build/Tests/next-debug-memory`)
  retains analyst originals/protection/cache obligations in the existing native ledger,
  gates mapping changes during repair and prepares batch queue publication atomically.
  Independent review, injected adapter/owner failures and native x64/WOW64 pass;
  production controlled verification passes at the 162-test checkpoint. It does not migrate public memory
  receipts or asynchronous FILE/LIVE workflows. A later native run exposed a history
  fixture interruption from another thread; its original event subtype was not logged.
  Verified fixture peer-suspension preconditions and precise runtime event diagnostics
  now pass targeted and full x64 checks without weakening recording interruption behavior.
- **Document edits (#13):** FILE patch preparation/commit and shared history passed
  the controlled checkpoint, including allocation-disabled publication. The promoted
  saved-recovery/forget commands bind pristine authority at document installation,
  prepare replacement storage before retirement and keep invalid remaining intent.
  Isolated recovery tests passed 43 injected allocation failures, plus 38 ordinary
  patch failures, and document-context tests. The promoted patch suite also passed
  (`20260926T052425383Z-185b55cb87b74cccb10205e35c338769`); production UI integration,
  including saved/live patch restoration, passes at the current controller checkpoint.
  Handoff: `build/Tests/next-document-edits/STAGING.md`. Function/data transactions
  subsequently promoted from `build/Tests/next-document-overrides` pass production
  override, document-context and patch/recovery Core tests. Combined modal/quick/navigator
  commands use exact tickets, bounded planning and prepared sparse history. Combined
  Release, exact 88/35/25 inventories/whole-archive boundaries and all three production
  UI suites pass (`build/Tests/overrides-parameters-integration/20260926T062057376Z-fa36cb849b814c358adf9db934404a9b`),
  including required live restoration/scrolling and modal/history behavior, terminal exit 0.
  These changes also pass the subsequent 162-test controlled gate above.
  Semantic transfers subsequently migrated from `build/Tests/next-semantic-transfer`:
  exact immutable comparison/image/decoder witnesses, explicit active FILE target side,
  prepared multi-domain publication and sparse shared history. Production Core passed
  `20260926T065849610Z-c784856132734919926c8c0d7021e52e` (96 preparation/27 replay faults);
  shared override regression passed `20260926T070116097Z-2fe8b3b57f7d4f7fb5282cb80295d25a`.
  Combined register/semantic Release and whole-archive checks passed with 89/36/25 objects,
  Runtime150 (`build/Tests/library-boundaries/10797ec0bbf5476492f9312df9155ff2`). Static and
  workbench UI passed under `build/Tests/inspection-semantic-integration`; the initial feature
  fixture link failure was fixed by independent native file-identity setup. Feature UI then
  passed `build/Tests/inspection-semantic-feature-fixed/20260926T070644038Z-2e2c8212473b4fd8a3c2cc72861b6321`.
  Required live restoration and 26 stable scrolling refills passed; current authored captures
  under `build/Tests/inspection-semantic-visual` retain compact layout and original step controls.
  The first build's archive lock failure is preserved; its
  overlapping staged link finished before the successful retry. The subsequent controlled
  166-test gate above now verifies these promotions together with listing topology.
  Notes and algorithm-label transactions are subsequently promoted from
  `build/Tests/next-metadata-edits`: exact tickets, prepared sparse history, owned
  typing-session coalescing, exact finding witnesses and no stale save writeback.
  Root review fixed candidate-buffer lifetime on rejected growth and kept accepted
  publication separate from optional display-refresh failure. Five private Core
  suites, a complete private Release runtime and ordinary UI checks pass, including
  allocation faults, empty text, undo/redo, Escape and stale-session rejection.
  Private live cases were explicitly excluded. Production metadata and shared
  semantic-transfer Core tests pass (`20260926T074718649Z-c31da6628ffd4a28aa5e6ed8c5313a68`
  and `20260926T074718845Z-51afec96e66543258201ab51a1179056`). Release, exact
  91/37/25 archive inventories and both lower-layer whole-archive links pass.
  All three production UI suites pass at `build/Tests/metadata-ir-integration/20260926T074922988Z-1360b76ebe3a4fb98d23b3fde062b008`,
  including required live patch restoration/scrolling and the actual metadata
  fault/copyback cases, terminal exit 0. This promotion also passes
  the subsequent controlled 167-test checkpoint.
  Ordered Watch intent was subsequently promoted from `build/Tests/next-document-watches`:
  prepared append/remove, exact displayed-row identity, sparse shared undo/redo,
  atomic compiler/status mirrors and no stale save writeback. Independent review,
  six private Core suites and a complete private runtime/UI fixture pass, including
  same-document image replacement, allocation failure and retry. Production
  Core passed `20260926T081836664Z-a81ce790253249ba8fe6ef4e55d6a28c`
  (21 preparation/8 replay allocation faults), terminal exit 0. Release, exact
  91/37/25 inventories and lower-layer whole-archive links pass. All three UI suites
  pass `build/Tests/watch-intent-integration/20260926T082037533Z-1bc9e0ef1c6c446993842db62775c439`,
  including actual Watch intent regressions, required live restoration and 26 stable
  scrolling refills. Documentation and the 168-test manifest validate. This later
  promotion is outside the controlled 167-test checkpoint; native evaluation remains.
  Remaining owners include breakpoint intent, listing checkpoints,
  synthesis acceptance, types/value annotations, GML intent
  and Connections timeline persistence. Preserve their domain identities, drafts,
  explicit save barriers and distinctions between analyst undo and session state.

Immutable snapshots currently use whole-buffer copy-on-write. Sparse overlays and
a repository-wide portable-core rewrite are possible later optimizations, not
claims of this implementation. Current contracts in `docs/current` remain canonical.
