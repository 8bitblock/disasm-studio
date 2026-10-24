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
| 7 | Components own separate responsibilities and state | In progress | Navigation, listing, register, pointer/string, Watch, stack, patch and worker owners; broader UI separation remains |
| 8 | Distinct address-space types | In progress | Typed navigation, memory writes and patch targets; remaining read/allocation/breakpoint boundaries |
| 9 | Immutable analysis/export inputs | Verified | Owned snapshots, copy-on-write bytes and mutation/publication races tested |
| 10 | Typed analysis passes and dependencies | Verified | Named requests, discriminated results, immutable dependencies, separate executor/triage and lazy decoder |
| 11 | Typed IR drives C/Python output | In progress | Direct Low scalar/address/IMUL/CMOV model and exact aliases; broader forms retain fallback |
| 12 | Uniform identity-bound debugger commands | In progress | Execution/record/RunTo, memory writes and Select/Freeze/Thaw; exact native wake proof; other mutation families remain |
| 13 | Transactional document edits | Verified | Prepared saved metadata/history/save owners; public mutable project and separate dirty-marking APIs removed |
| 14 | Reusable production/test libraries | Verified | Exact 94 Foundation / 44 WindowsServices / 26 UI boundaries; both whole-archive links and all six UI suites pass |
| 15 | Explicit behavior test seams | In progress | Independent owners and named stack/Watch/text fixtures; two large private-member and symbol-alias fixtures remain |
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

Production registration remains **164 sources (94 Foundation / 44 WindowsServices /
26 UI)** and **186 tests (177 Core / 3 Live / 6 Integration)**. The register/inspection
checkpoint applied 14 contextual changes after 722 raw input guards and exact
preimage backups. Patch SHA256:
`dd0040d427165e7df7e795edcc09babebc95bc010e54ba0c2c79b7bff99361a8`.

Unused ambient/session register setters, the session-only register reader and the
borrowed process-handle getter are removed. Tests use exact-pause APIs and retain
full-context verification and rollback. Invalid masked-read owners refuse before
I/O or output changes; the remaining ambient wrapper captures one session once.
Watch and text UI fixtures use named access and ordinary production symbols,
preserving their complete exercise bodies and all 141 assertions.

Three focused Core and all three native suites passed on the frozen debugger
component. Comparison of all 723 component inputs verifies equivalent source
content after newline normalization; the combined candidate adds only the six
reviewed fixture-access files. The combined private runtime passed all six actual
UI suites, required live patch restoration and **26 stable scroll refills**, with
one verified runtime hash, exact archive inventories and both whole-archive links.
A clean production Release rebuild, archive checks and isolated five-second
startup passed; source/configuration fingerprints stayed unchanged. Evidence,
raw hashes, captures and backups are under
`build/Tests/overflow-20260927/register-inspection-combined`.

This is not a complete 186-test release gate. The latest complete controlled gate
remains `build/Tests/overflow-20260927/rg/f891fef1eded/gate.json`: **182/182 passed**,
zero failures/not-run/exclusions, with its exact older sources. The
[preceding checkpoint](history/2026-09-27-pre-register-inspection-checkpoint.md)
preserves stack/worker verification and earlier evidence links. Private candidates
do not establish production adoption.

## Remaining migrations

- **Components and test seams (#7/#15):** document navigation, listing selection/
  topology, registers, pointer/string inspection, native Watch and prepared patch
  workflows have independent bounded owners. Native observation caches validate
  exact document/image/decoder, pause/register/memory and mapping/module ownership.
  Stack now has a fixed 128-row owner and shared clipped renderer with exact
  thread incarnation and fresh action reads. All nine `std::async` launch sites
  use explicit owned tasks: prepare before launch publication, retire without
  UI joins, consume after captured-input cleanup and join on close. Native stack
  fixtures use narrow named access. Watch/text fixture macros and symbol aliases
  are also removed, with all existing bodies/assertions retained. Static listing
  and feature integration fixtures still use broad private access. A caller audit
  also found the compact register panel's separate 12-slot stack loop still uses
  ambient reads; its migration and actual-surface verification remain incomplete.
- **Address ownership (#8):** navigation, selected instructions, Memory Tools
  handoffs, memory writes and patch targets use distinct FILE offset, image VA
  and runtime VA types. Read/allocation/breakpoint APIs still need complete
  migration. The promoted allocation repair prepares ledger capacity before
  native effects and retains failed-free obligations on the original process;
  it does not turn ambient allocation APIs into owned command receipts.
- **Typed presentation (#11):** admitted Low C/Python output shares one immutable
  scalar/address/select model, exact IR values and Win64/SysV bindings. Register
  CMOV uses exact local CMP/TEST flags and both incoming values; partial writes,
  x64 false-arm zero-extension and comparison/select source maps are preserved.
  Real multi-byte NOP address operands are not memory reads; contradictory
  effects refuse admission. The frozen corpus passes **670 functions and
  1,543,680 executable cases per language**, including **6,591 native CMOV** and
  **1,859 native IMUL** calls. All prior 394 functions/907,776 expectations and
  Python ASTs remain unchanged. Mid/High, memory, calls, loops, switches, unknown
  preserved bits, type/PDB aliases and unresolved joins still require migration;
  explicit fallback preserves their machine semantics and uncertainty.
- **Debugger commands (#12):** execution/record/RunTo, memory writes and native
  Select/Freeze/Thaw use exact owners and bounded retained receipts. Register
  history validates thread incarnation. Internal wakes/Pause now require exact
  event-minted helper/export/module/request proof; unrelated pending-intent INT3
  remains visible with its actual thread and NOT_HANDLED delivery. Ordinary
  no-intent exception behavior is preserved. Software-breakpoint FIFO specs,
  exact record IDs, module retirement and caller migration remain private.
  Public unused `setRegister`, `setRegisterForSession`, `setRegisters`,
  `readPausedRegistersForSession` and borrowed `processHandle` are removed;
  current register APIs require exact pauses. Invalid masked-read owners cannot
  fall back to an ambient target. Register/text-buffer, allocation and other
  service boundaries still need uniform ownership/receipts; remaining ambient
  reader callers still need captured ownership and typed addresses.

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
