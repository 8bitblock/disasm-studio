# Architecture and context improvements — current status

The user authorized all 17 recommendations from the project review. Preserve that
scope and existing uncommitted work. A foundation or compatibility adapter is
progress, not completion of its associated migration.

## Requirements

| # | Requirement | Status | Current boundary |
|---|---|---|---|
| 1 | Small root instructions | Verified | 6,142 bytes; <=8 KiB enforced |
| 2 | Canonical agent guidance | Verified | CLAUDE is a 247-byte pointer; originals preserved |
| 3 | Current contracts separate from history | Verified | Explicit topic routing and historical archive |
| 4 | Generated combined overview | Verified | 13 chapters; deterministic freshness check |
| 5 | Bounded ordinary search | Verified | Generated graph, historical context, additions and combined overview excluded by default |
| 6 | Task-specific verification guidance | Verified | Source/task/test routing and checked declared names |
| 7 | Components own separate responsibilities and state | In progress | Navigation, listing, register, Watch/stack, patch and worker owners; broader UI separation remains |
| 8 | Distinct address-space types | In progress | Typed navigation, memory/patch/software-breakpoint commands and canonical reads; remaining reader/allocation adoption |
| 9 | Immutable analysis/export inputs | Verified | Owned snapshots, copy-on-write bytes and mutation/publication races tested |
| 10 | Typed analysis passes and dependencies | Verified | Named requests, discriminated results, immutable dependencies, separate executor/triage and lazy decoder |
| 11 | Typed IR drives C/Python output | In progress | Direct Low, bounded Mid regions/loops and exact High predicates; general producers remain text-dependent |
| 12 | Uniform identity-bound debugger commands | In progress | Execution, memory, software breakpoints, thread and register commands; other mutation families remain |
| 13 | Transactional document edits | Verified | Prepared saved metadata/history/save owners; public mutable project and separate dirty-marking APIs removed |
| 14 | Reusable production/test libraries | Verified | Exact 94 Foundation / 45 WindowsServices / 26 UI boundaries; matched archive/UI validation remains required for every layout-changing checkpoint |
| 15 | Explicit behavior test seams | Verified | Named scenario access and ordinary product symbols; preserved bodies/assertions and exact-runtime UI checks |
| 16 | Deterministic, bounded debugger verification | Verified | Bounded runner, controlled 182/182 gate and subsequent full native/UI checkpoint |
| 17 | Domain persistence codecs and migrations | Verified | Annotation/session/patch codecs, explicit v1–v6 migration and differential tests |

## Preserved requirements

- Native C++20, Dear ImGui/D3D11, fixed feature pages and actions, all themes,
  user density/zoom, approved compact layout and original stepping controls.
- No scripting or public plugin API. Bound queues, workers, caches and visible
  work; keep cancellation, failure, uncertainty and partial coverage explicit.
- Exact FILE/LIVE/document/session/thread/module ownership; VA zero is valid.
  Preserve checked writes/rollback, ordered patches/pristine originals,
  immutable snapshots, nonjoining retirement, joined close and atomic saves.
- Append actual additions, fixes, validation and limitations to `additions.md`.

## Current checkpoint

Production has **165 sources (94 Foundation / 45 WindowsServices / 26 UI)** and
**192 tests (182 Core / 3 Live / 7 Integration)**. This checkpoint composes
50 source/test/build changes after 740 raw guards. Patch SHA256:
`77ab0cd3c01ec2a723986f060703dadd57df40468227be25d251c0dad04f67da`.
Promotion receipt: **promotion-20260927T114523398720Z/promotion.json**.

Scalar, text-buffer and checked-accumulator register mutations now use exact
pause/thread/module commands and immutable terminal receipts. Native repair
retains original process/thread ownership. Register and Authorization adapters
prepare their UI state before admission and adopt the same exact receipt once.

Live module capture uses the existing owned App worker for bounded typed reads
and parsing. Source document/image/decoder, debugger session and selected module
incarnation are checked at admission, completion and publication. Automatic DLL
handoff retains its matching LOAD event witness. Scanner reads/results/actions
retain equivalent owners; failed validation safely ends the current table traversal.

The shared typed C/Python model adds bounded natural while/do loops and exact
two-leaf High AND/OR predicates. The combined corpus passes **1,956 functions /
4,506,624 cases per language**, including 6,912 lazy-order cases and 3,374 skipped
second leaves. This does not complete general typed producer migration.

Terminal document destruction attempts eligible final saves and joins services
without constructing allocating empty-state replacements. Persistent allocation
refusal, failed saves, continued child cleanup and decoder lifetime are tested.
Reusable public close/clear remains separate follow-on work.

Combined verification: **Release runtime build**, **21 selected Core tests**,
**all three full native tests**, **all seven actual UI suites** with required
patch restoration and 26 stable live refills, **exact archive inventories and
both whole-archive links**, and **clean production Release rebuild plus isolated
five-second startup** passed. Each selected Core/native run reports one of 192
tests and 191 exclusions. Source/configuration and runtime fingerprints remained
unchanged during their corresponding checks. Documentation validation is recorded
separately. Evidence is under `build/Tests/overflow-20260927/live-ownership-presentation-combined`.

The [previous checkpoint](history/2026-09-27-pre-live-ownership-presentation.md)
preserves the 53-file static-fixture migration and its exact evidence. This is
**not a complete 192-test gate**. The latest complete controlled gate remains
`build/Tests/overflow-20260927/rg/f891fef1eded/gate.json`: 182/182 passed for its
exact older sources. Private DLL-unload, export and output-writer work is not
included in this production checkpoint.

## Context routing shipped separately

README was reduced from **40,669 to 3,844 bytes** and the source-map entrypoint
from **16,227 to 3,346 bytes**. Detailed subsystem discovery moved behind explicit
links, existing technical material was preserved, and relevant contract sections
now have semantic headings for narrow reads. `/graphify-out/cache/` is ignored as
reproducible generated output. These navigation/search reductions are already in
production; byte counts are not measured token savings and do not establish any
product implementation or test result.

## Remaining migrations

- **Components (#7):** finish the existing decompile scheduling/cache/adoption,
  LIVE listing/pseudocode observations, unpack capture and scanner task retirement
  owners. Keep painting and focus local; file length alone is not a completion
  criterion. Scanner worker replacement can still join. The named test seams
  remain explicit white-box access, not proof that these owners are extracted.
- **Address ownership (#8):** module capture and scanner readers are now owned.
  Exports, unpack sparse capture/import recovery and remaining product cross-owner
  compatibility reads/actions still need typed captured identities. Event-owner
  internal reads may remain private. Unused allocation APIs should be removed or
  privatized with their tests preserved, not turned into new product features.
- **Typed output (#11):** both production language writers and names must ultimately
  consume one immutable typed representation. General DataFlow/Structurer output
  still creates C fragments; Python conversion and some ownership inference still
  consume text. Preserve all currently supported memory, call, pair arithmetic,
  switch and loop forms while moving their producers. Unsupported machine effects
  remain explicit; adding more isolated recognizers does not close this boundary.
- **Debugger commands (#12):** hardware breakpoints, trace/observer controls and
  existing GML numeric edits need bounded captured-owner admission/completion,
  cancellation and retained repair. Register/text-buffer commands are migrated.
  Pure preferences/log clearing are outside this mutation requirement.
- **Follow-on correctness:** DLL UNLOAD trap/borrowed-temporary lifetime retirement
  and reusable document close/clear allocation preparation are under separate
  review. The terminal destructor correction does not claim these are fixed.

## Closed document transaction boundary

All saved metadata families use prepared domain changes, exact tickets and
shared history: annotations, patches/recovery, overrides/transfers, Notes/labels,
Watch/scoped values/synthesis, FILE breakpoints, Types, GML and Connections.
View checkpoints remain separate from analyst undo. Immutable save snapshots
and exact receipts preserve dirty/final-save barriers, and synchronous durable
publication retains unrelated analyst storage. Project reads are const; no
public `editProject`, mirror-back getter or standalone dirty-marking bypass
remains. Fixtures use typed commands or normal detached-image installation,
with explicit durable-save isolation and malformed saved-intent refusal checks.
Undo never gains automatic native target authority.

Detailed earlier boundaries and evidence remain in the archived checkpoint and
append-only log. Whole-buffer copy-on-write is current; sparse overlays and a
repository-wide portable-core rewrite are future options, not implemented claims.
Current contracts in `docs/current` remain canonical.
