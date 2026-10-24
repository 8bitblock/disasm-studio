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
| 11 | Typed IR drives C/Python output | In progress | Direct Low and bounded acyclic Mid regions; broader forms retain explicit fallback |
| 12 | Uniform identity-bound debugger commands | In progress | Execution, memory, software breakpoints and thread commands; other mutation families remain |
| 13 | Transactional document edits | Verified | Prepared saved metadata/history/save owners; public mutable project and separate dirty-marking APIs removed |
| 14 | Reusable production/test libraries | Verified | Exact 94 Foundation / 44 WindowsServices / 26 UI boundaries; matched archive/UI validation remains required for every layout-changing checkpoint |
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

Production has **164 sources (94 Foundation / 44 WindowsServices /
26 UI)** and **189 tests (179 Core / 3 Live / 7 Integration)**, unchanged inventory.
It composes 53 source/test changes after 731 raw guards. Patch SHA256:
`604b28c6da2e39170ef8f26972750780a74096905e757544d2e7afd8d02edc5e`.
Promotion receipt: **promotion-20260927T102126975335Z/promotion.json**.

Static listing, workbench and shared feature fixtures now use domain-named
scenario access and ordinary product declarations. The shared runner no longer
creates MSVC access-control symbol aliases. Source reconstruction preserves all
103 migrated method bodies, 2,640 total CHECK occurrences and seven navigation
signature assertions. The static-fixture migration changes four product headers only to add named friendship; the combined Binary View header also retains the register-hint declarations. A scoped
search of source, tests and tools finds no private/protected-public macro or
ALTERNATENAME shim. These remain explicit white-box behavior fixtures; this does
not mean the large UI owners have finished component extraction under #7.

RIP-row register strings share the existing LiveTextInspection owner/cache and
32-capture frame budget. Captured-target typed physical reads retain the direct
64-byte read and 24-character display limits, numeric order, aliases and toggle.
Thread incarnation is checked against the native exact-pause capture. Stack and
inspection incarnation fields must agree; contradictory ownership refuses values
and actions, while coordinated rollover remains valid. A changed document or later
operand retires string authority for the whole line; retained numeric hints remain.

Combined verification: **combined Release runtime build passed**, **three affected Core tests passed (each selected1, excluded188)**, **all seven actual UI suites passed with required patch restoration and 26 stable live refills**,
**exact94/44/26/164 archive inventories and both whole-archive links passed**, **clean production Release rebuild and isolated five-second startup passed with unchanged source/configuration fingerprints** and
**documentation validation recorded separately in the additions log**. Root records exact archives, source fingerprints,
terminal outcomes and exclusions under
`build/Tests/overflow-20260927/static-fixture-closure` in `evidence.json`, `production-evidence.json` and the promotion receipt above.
Private precursor evidence is retained separately: static/workbench/feature UI,
hint/stack UI and focused pure owner tests passed for their exact respective
sources. The contradiction probe failed before its one-line consistency fix;
an earlier probe fixture first omitted its required displayed-value capture.
Both failures and the corrected pass remain preserved.

The [previous production checkpoint](history/2026-09-27-pre-static-fixture-closure.md)
retains the 36-file control/stack/search/Mid change and its sixteen Core, three
native and seven UI passes. This checkpoint is **not a complete 189-test gate**.
The latest complete controlled gate remains
`build/Tests/overflow-20260927/rg/f891fef1eded/gate.json`: **182/182 passed** for
its exact older sources, with zero failures/not-run/exclusions.

## Context routing shipped separately

README was reduced from **40,669 to 3,844 bytes** and the source-map entrypoint
from **16,227 to 3,346 bytes**. Detailed subsystem discovery moved behind explicit
links, existing technical material was preserved, and relevant contract sections
now have semantic headings for narrow reads. `/graphify-out/cache/` is ignored as
reproducible generated output. These navigation/search reductions are already in
production; byte counts are not measured token savings and do not establish any
product implementation or test result.

## Remaining migrations

- **Components (#7):** navigation, listing selection/topology, registers,
  pointer/string inspection, native Watch, stack and prepared patch workflows have
  bounded owners. Compact stack slots and RIP-row strings reuse the existing
  observation owners and budgets. Nine former `std::async` sites use explicit
  tasks with strong launch publication, nonjoining retirement and joined close.
  Named scenario access replaces test access macros/linker aliases under #15,
  verified by the combined checkpoint above. Large Binary View/App
  responsibilities and further independent behavior extraction remain unfinished.
- **Address ownership (#8):** typed navigation, selected instructions, Memory
  Tools handoffs, memory/patch/software-breakpoint requests and canonical
  captured-target read/map APIs separate FILE offsets, image VAs and runtime
  VAs. Text-search start, pump, display and navigation retain exact document,
  image, decoder, request and native session. Partial/unread bytes stay unknown;
  VA zero remains valid. RIP-row register strings now retain exact inspection
  ownership. Loader/export, unpack and scanner callers still need their own
  retained owner migration; strict compatibility readers elsewhere remain transitional.
  Ambient allocation APIs still need owned commands; their prepared ledger and
  original-process cleanup repair are not a substitute for command receipts.
- **Typed presentation (#11):** Low scalar/address/select and admitted Mid use one
  immutable C/Python model with exact values and source bindings. Closed acyclic
  sequential/nested regions prove exact edges, incoming Phi values, disjoint arms
  and nearest joins; fresh parallel copies prevent alias overwrite, and common
  continuations emit once. Bounds are **8 decisions / depth 4 / 128 blocks /
  8,192 operations**. Scalar definitions require the exact kind, width and real
  instruction origin; synthetic Phi nodes cannot claim instruction origins.
  The combined corpus passed **1,040 functions / 2,396,160 cases per
  language** and preserves prior 822 C functions/Python ASTs/oracles. Loops, irreducible/crossing/open regions, joins
  with more than two incoming edges, High restructuring, memory, calls, switches,
  unknown preserved bits and broader type/PDB aliases still require fallback.
- **Debugger commands (#12):** execution/record/RunTo, memory writes, native
  Select/Freeze/Thaw and software breakpoints use bounded identity-bound requests
  and receipts. Software Create mints an exact row ID; repeated-ID edits retain
  FIFO order, module-bound consumption rechecks the incarnation, and same-address
  replacements cannot inherit a Remove/Edit completion. Native condition reads
  require complete target-width data: incomplete memory refuses the match and
  retains a visible row diagnostic; unavailable thread context preserves the
  visible stop with a diagnostic, without claiming a match. Neither fabricates
  zero. FILE intent/history remains
  separate; admission is not installation and undo does not dispatch native work.
  Hardware breakpoints, trace/observer service controls, register/text-buffer
  and allocation families still need uniform receipts. Internal wakes retain
  exact event-minted helper/export/module/request proof. Process-address breakpoint
  intent cannot establish the identity of an externally replaced private allocation.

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
