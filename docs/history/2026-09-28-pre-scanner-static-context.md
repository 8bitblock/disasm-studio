<!-- Preserved prior checkpoint; relative Markdown links rebased from docs/. -->

# Architecture and context improvements — current status

The user authorized all 17 recommendations from the project review. Preserve that
scope and existing uncommitted work. A foundation or compatibility adapter is
progress, not completion of its associated migration.

The subsequent review adds the concrete [review follow-ups](../REVIEW_FOLLOWUPS.md).
Those acceptance requirements remain in scope alongside the original 17 items;
an older Verified row does not establish completion of a newly identified gap.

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
| 8 | Distinct address-space types | In progress | Typed navigation, memory/patch/software-breakpoint commands and canonical reads; remaining reader adoption; unused allocation methods are private |
| 9 | Immutable analysis/export inputs | Verified | Owned snapshots, copy-on-write bytes and mutation/publication races tested |
| 10 | Typed analysis passes and dependencies | Verified | Named requests, discriminated results, immutable dependencies, separate executor/triage and lazy decoder |
| 11 | Typed IR drives C/Python output | In progress | Shared typed model/writers for Low, bounded Mid/High; general producers remain text-dependent |
| 12 | Uniform identity-bound debugger commands | In progress | Execution, memory, software breakpoints, thread and register commands; other mutation families remain |
| 13 | Transactional document edits | Verified | Prepared saved metadata/history/save owners; public mutable project and separate dirty-marking APIs removed |
| 14 | Reusable production/test libraries | Verified | Exact 96 Foundation / 46 WindowsServices / 27 UI boundaries; matched archive/UI validation remains required for every layout-changing checkpoint |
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

Production has **169 sources (96 Foundation / 46 WindowsServices / 27 UI)** and
**194 tests (184 Core / 3 Live / 7 Integration)**. This checkpoint composes
44 source/test/build changes after 753 raw guards. Patch SHA256:
`7d2d2d9d7058fae0b43d1c18a1ab8a90c7cc609c62420188fbb2d8cf4ff18a38`.
Promotion receipt: **promotion-20260927T125727682033Z/promotion.json**.

Live export lookup now uses a bounded asynchronous catalogue with exact source
document/image/full-decoder, target, module-incarnation and memory-revision owners.
Binary View dividers, symbols, Go and backtrace labels share it. Partial reads,
capacity refusal and terminal failure remain explicit; retained handles count
against cache storage. Unpack's ordinal-aware resolver remains separate.

DLL UNLOAD retires software traps and borrowed temporary ownership before the
module record disappears, without reading or restoring the unmapped address.
A later mapping at the same base cannot inherit masking or repair. Unused remote
allocation/free entrypoints are private; named fixtures retain the existing tests.

Reusable document clear/close prepares empty replacements, decoders and final-save
snapshots before publication. Manager close claims all children before stores and
verifies them before retiring any. A later failure keeps documents open; successful
earlier stores retain their saved watermark. Clear retires without joining; close
joins before releasing old decoder storage. This is not cross-file storage rollback.

The strict presentation builder and both language writers share `DecompileOutput`.
Writers carry exact origin, value, callee and temporary IDs directly; owned output
does not recover identities from rendered C. Model/input/output/work limits and
allocation/cancellation refusal preserve the prior result. The existing **1,956
functions / 4,506,624 cases per language** corpus remains passing. General
DataFlow/Structurer producers and their compatibility text path are still pending.

Combined verification passed: **Release runtime**, **20 selected Core tests**,
**all three full native tests**, **all seven actual UI suites** with required
restoration and live scrolling, **exact archive inventories and both whole-archive
links**, and **clean production Release plus isolated five-second startup**.
Each selected Core/native run declares 194 tests and excludes 193. Exact input,
artifact and failure evidence is retained under
`build/Tests/overflow-20260927/module-export-output-boundaries`.

The [previous checkpoint](../history/2026-09-27-pre-module-export-output.md) preserves
the register, module-capture, loop and terminal-destructor changes and their evidence.
This is **not a complete 194-test gate**. The latest complete controlled gate remains
`build/Tests/overflow-20260927/rg/f891fef1eded/gate.json`: 182/182 for its exact older
sources. Separate sampler, adaptive-unpack and general-producer work is not included.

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
  Live export lookups now retain exact owners. Unpack sparse capture/import recovery
  and remaining product compatibility reads/actions still need typed captured identities.
  Event-owner internal reads may remain private; unused allocation methods are private
  with preserved named fixture access.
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
- **Validation limits:** DLL borrowed StepOver/Out retirement has deterministic tests;
  the native same-base unload/reload test covers ordinary DLL traps. Public close
  allocation failures and held-worker lifetime are tested; injected OS storage faults
  and arbitrary external private-allocation reuse are not established by those tests.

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
