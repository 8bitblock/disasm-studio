# Architecture and context improvements — current status

The user authorized all 17 recommendations from the project review. Preserve that
scope and existing uncommitted work. A foundation or compatibility adapter is
progress, not completion of its associated migration.

## Requirements

| # | Requirement | Status | Current boundary |
|---|---|---|---|
| 1 | Small root instructions | Verified | 6,142 bytes; <=8 KiB budget enforced |
| 2 | Canonical agent guidance | Verified | CLAUDE is a 247-byte pointer; originals preserved |
| 3 | Current contracts separate from history | Verified | Explicit topic routing and historical archive |
| 4 | Generated combined overview | Verified | 13 chapters; deterministic freshness check |
| 5 | Bounded ordinary search | Verified | Generated graph, historical context, append-only additions and combined overview excluded by default |
| 6 | Task-specific verification guidance | Verified | Source/task/test routing and checked declared names |
| 7 | Components own separate responsibilities and state | In progress | Navigation, listing-instruction/topology, registers, pointer/string, Watch and prepared patch workflow owners verified; broader inspection remains |
| 8 | Distinct address-space types | In progress | Typed navigation, Memory Tools handoffs and patch targets; remaining raw service/address boundaries |
| 9 | Immutable analysis/export inputs | Verified | Owned snapshots, copy-on-write bytes, mutation/replacement/destruction and publication races tested |
| 10 | Typed analysis passes and dependencies | Verified | Named requests, discriminated results, immutable typed dependencies, separate executor/triage and lazy decoder; controlled gate passed |
| 11 | Typed IR drives C/Python output | In progress | Direct Low scalar/address/IMUL emission, exact value aliases and x64 bindings; combined generated-code/UI checks pass; broader semantic forms remain |
| 12 | Uniform identity-bound debugger commands | In progress | Execution/record/RunTo, memory writes and Select/Freeze/Thaw have owned requests/receipts; broader register, breakpoint and service boundaries remain |
| 13 | Transactional document edits | In progress | Saved metadata families and immutable save snapshots have prepared owners/shared history; public mutable compatibility closure remains; current182-test gate passes |
| 14 | Reusable production/test libraries | Verified | Controlled Release162: exact93/44/25 boundaries and all five UI suites pass |
| 15 | Explicit behavior test seams | In progress | Independent navigation, listing-instruction/topology, prefix-worker and register tests; broader private/public and symbol-alias fixtures remain |
| 16 | Deterministic, bounded debugger verification | Verified | Deterministic ownership/state checks, bounded runner and controlled 182/182 required native/UI release gate |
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

## Verification checkpoints

The current controlled release gate is
`build/Tests/overflow-20260927/rg/f891fef1eded/gate.json`:
**182/182 passed, zero failures, not-run tests or exclusions, terminal exit 0**.
It includes clean Release162, exact 93/44/25 component inventories, both whole-archive
links, isolated startup, x64/WOW64/authorization, all five UI suites, required live
restoration/scrolling and 907,776 generated C/Python cases per language. Source,
configuration, dependency and artifact fingerprints remained unchanged.

Current registration is **162 sources (93 Foundation / 44 WindowsServices / 25 UI)**
and **182 tests (174 Core / 3 Live / 5 Integration)**. This gate covers saved
GML/Connections transactions, prepared immutable saves, history retirement,
Select/Freeze/Thaw and register incarnation continuity, typed IMUL, and cache/output
verification fixes. The separate public mutable API closure, allocation-retention
repair, CMOV extension and software-breakpoint family work remain private.

Earlier complete 174-, 170- and 167-test gates remain preserved at `89a9a40133da`,
`e22f2b1a9525` and `9480e9dcd82a` respectively.

The preserved `a1690f21c53c` attempt completed 176/177 tests, with no not-run tests
or exclusions. Optional cache metadata publication failed during module_registry_test
preparation; native/UI suites passed. It remains a failed gate. The narrow verified-
object fallback and output routing now have dedicated passing contract evidence.
The [previous current checkpoint](history/2026-09-27-pre-thread-checkpoint.md)
retains the preceding inventory and production evidence.
Exact hashes, all prior failures, detailed validation and earlier inventories are
preserved in the [inspection checkpoint archive](history/2026-09-27-inspection-checkpoint.md),
[controlled checkpoint archive](history/2026-09-26-controlled-checkpoint.md),
[earlier architecture checkpoints](history/2026-09-26-architecture-checkpoints.md)
and the append-only [additions log](../additions.md).

## Remaining requirements and their owners

- **Components and test seams (#7/#15):** document navigation, listing instruction/
  topology, registers, and bounded pointer/string inspection have independent Core
  owners. The new cache binds exact document/image/decoder, pause/register, memory
  revision, mapping, and ordered module ownership. It retains at most 512 entries/
  2 MiB and admits at most 32 captures per frame. Unknown reads remain unknown;
  an unavailable SymbolService identity stamp cannot grant rich hints. Patch
  workflow now has a prepared FILE/native owner with bounded receipts and refresh
  retry; production Core/native/UI verification passes. Stack observations, broader inspection and
  remaining private-member integration seams still need migration. The canonical
  register mutation scope now advances the cheap observation revision; the reproduced
  same-frame cache gap has a production-passing native regression.
  `NativeWatchObservation` now owns immutable operand bindings and exact native
  observations with 64 evaluations/32 reads per frame, complete-read validity and
  canonical register aliases. Production Core and actual native UI verification pass.
- **Address ownership (#8):** navigation, selected instructions, Memory Tools
  handoffs and patch targets use distinct FILE offset, image VA and runtime VA
  types. Canonical memory writes now carry typed runtime spans and exact captured
  owners through serialized consumption; production Core/native/UI verification passes.
  Remaining debugger read/allocation/breakpoint boundaries need
  typed addresses and exact captured owners, including module incarnations at
  consumption. A validated display observation is not mutation authority.
- **Typed decompiler presentation (#11):** direct Low C/Python emitters share an
  immutable scalar model, exact IR value aliases, x64 Win64/SysV parameter bindings,
  and partial-register/MOVZX/MOVSX semantics. LEA now retains decoder-proven address
  width and exact incoming value identities. Explicit-result IMUL now preserves exact incoming values, flag retirement and
  partial-register effects. The combined private corpus covers 394 functions and
  907,776 executable cases per language, with 1,859 native IMUL calls and all
  previous 755,712 expected results unchanged. Mid/High, memory loads/stores, calls, loops, switches, unknown
  preserved bits, type/PDB aliases and unresolved merges still use explicit
  fallback boundaries. Broader forms must preserve machine effects and source maps.
- **Debugger commands (#12):** execution, recording and RunTo use exact-pause
  requests and bounded owner-published receipts. The promoted memory-observation
  prerequisite tracks mutation/repair revisions without blocking inspection; a
  bounded original-handle PID/creation-time registry prevents passive writes
  bypassing the native owner and retains exclusion after failed detach. Mutation-only
  GameMaker paths advance observations; external live GameMaker validation is not
  claimed. Canonical scalar/batch memory writes and Memory Tools/stack/FILE patch
  callers are promoted: exact pause/session/module ownership, immutable receipts,
  prepared provisional FILE decision, reverse rollback and original-process repair.
  Old count-returning writers were removed. Production Core/native/UI checks pass.
  Select/Freeze/Thaw now use exact native incarnations, held-stop selection,
  balanced suspension leases and owner-published receipts; register history also
  validates incarnation. Private native/Core/combined UI checks pass. Read,
  allocation, register and breakpoint families still need uniform ownership/receipts
  and caller migration; a separate allocation-retention repair is being validated.
- **Document transactions (#13):** annotations, FILE patches and saved recovery,
  function/data overrides, semantic transfers, Notes/algorithm labels and ordered
  Watch intent use exact tickets, prepared changes, shared history and checked save
  barriers. Compiled Watch mirrors bind document/image/generation; save cannot
  write stale collections back. FILE breakpoint intent is now promoted from
  `build/Tests/next-document-breakpoints`, with prepared four-field history/mirrors,
  exact delayed acknowledgement ownership and explicit refusal of delayed native
  mutation. Current-cache private Core/build/actual UI including required live
  restoration/scrolling pass, followed by production Core, shared-history, Release155,
  boundary and four-suite UI checks. Types definitions/presets/applications now use
  prepared history and guarded durable publication, with exact draft review/retry.
  Private and production Core/build/boundary/shared-history/UI checks pass.
  Scoped value annotations now use sparse shared history with exact document,
  byte-revision and decoder witnesses and allocation-free stale-output retirement;
  private and production Core/build/boundary/actual UI checks pass.
  Listing checkpoints now prepare saved layout/cursor rows atomically, retain pending
  save/close barriers and separate history from analyst edits. Private Core/UI checks
  passed, including combined production execution of the checkpoint-before-native-
  retirement regression. Synthesis acceptance now checks a
  document-minted image/decoder/epoch/request witness, preserves ordered evidence
  through sparse history and serialization, and removes the legacy dirty mirror.
  Private and combined production Core/worker/UI checks passed.
  Saved GML intent and Connections now use prepared sparse shared history.
  Clear-history retires prepared edits without changing persisted revision. Saves
  own immutable snapshots and exact receipts; synchronous publication preserves
  unrelated analyst storage. Private Core/build/actual UI checks pass. Closing the
  unused public mutable compatibility APIs remains in progress. Keep analyst undo
  separate from live target/session state.

Promoted checkpoints are retained under `build/Tests/next-debug-memory-async`,
`next-document-view-checkpoint` and `next-document-synthesis-composed` (the original
synthesis evidence is under `next-document-synthesis`). The newer combined promotion and private evidence are retained under
`build/Tests/overflow-20260927/final-composition`.
Preserve contextual
composition, current uncommitted changes and independent production verification
when adopting them.

Immutable images currently use whole-buffer copy-on-write. Sparse overlays and
a repository-wide portable-core rewrite are possible later optimizations, not
claims of this implementation. Current contracts in `docs/current` remain canonical.
