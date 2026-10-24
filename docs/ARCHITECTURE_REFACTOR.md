# Architecture and context improvements — current status

The staged-work stabilization milestone is accepted at its recorded source checkpoint.
The selected default typed decompiler adoption milestone now passes focused validation:
22 Core suites, two actual UI suites and all 18 generated phases. Preserve existing uncommitted
work and the broader 17-item backlog. A foundation or compatibility adapter does not complete
its migration. Other Verified rows refer to the accepted staged-work checkpoint; this milestone
is not a new full native/release gate.

The subsequent review adds the concrete [review follow-ups](REVIEW_FOLLOWUPS.md).
Those acceptance requirements remain recorded alongside the original 17 items;
an older Verified row does not establish completion of a newly identified gap.

## Requirements

| # | Requirement | Status | Current boundary |
|---|---|---|---|
| 1 | Small root instructions | Verified | 6,448 bytes; <=8 KiB enforced |
| 2 | Canonical agent guidance | Verified | CLAUDE is a 247-byte pointer; originals preserved |
| 3 | Current contracts separate from history | Verified | 30 semantic contract leaves, canonical rules and historical archive |
| 4 | Generated combined overview | Verified | 13 chapters; deterministic freshness check |
| 5 | Bounded ordinary search | Verified | Literal single/multi-root discovery excludes history, graphs, additions and aggregate; refusal regression checked |
| 6 | Task-specific verification guidance | Verified | Source/contract/test rows, 31 checked method definitions, recursive links/anchors, leaf budgets and measured retrieval scenarios |
| 7 | Components own separate responsibilities and state | In progress | Static/LIVE pseudocode, listing, parser, scanner, unpack and triage owners integrated and accepted by the full gate; broader bulk adoption and revisioned collections remain |
| 8 | Distinct address-space types | In progress | Public byte/breakpoint/module/region reads require captured targets; byte/breakpoint addresses use RuntimeVA; exact held-stop stack refresh; broader address boundaries remain |
| 9 | Immutable analysis/export inputs | Verified | Owned snapshots, copy-on-write bytes and mutation/publication races tested |
| 10 | Typed analysis passes and dependencies | Verified | Named requests, discriminated results, immutable dependencies, separate executor/triage and lazy decoder |
| 11 | Typed IR drives C/Python output | In progress | Strict first, then eligible general explicit Mid/High in FILE/export/LIVE; focused default adoption passes 22 Core/two UI suites and 18 generated phases; unsupported bindings and broader lexical removal remain |
| 12 | Uniform identity-bound debugger commands | Verified for integrated families | Command families and explicit held-event/step/parked/temporary/rearm owners pass the complete native/UI gate, including queued-peer replay without replacing pending ownership |
| 13 | Transactional document edits | Verified | Prepared saved metadata/history/save owners; public mutable project and separate dirty-marking APIs removed |
| 14 | Reusable production/test libraries | Verified | Declared 109 Foundation / 68 WindowsServices / 28 UI boundaries; current matching archive inventories and both whole-archive links pass |
| 15 | Explicit behavior test seams | Verified | Named scenario access and ordinary product symbols; preserved bodies/assertions and exact-runtime UI checks |
| 16 | Deterministic, bounded debugger verification | Verified | Accepted staged-work gate passed 214/214 tests and 18 generated phases; focused adoption passes 22 Core/two UI suites and 18 generated phases; original failures remain preserved |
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

Default typed adoption now composes strict-first dispatch followed by eligible general
explicit Mid/High output in FILE, readable/report export and LIVE. Both languages retain immutable models,
direct bindings, warnings and aliases; unsupported local/type/prototype forms retain explicit
compatibility. LegacyOptions and Low stay compatible; compilable C export keeps its
compatibility lowering. Resource/cancellation bounds, opaque special-register transport,
warning preservation and captured display comments are implemented. Typed value-name rendering
refusals preserve saved metadata. Release build, 22 affected Core suites, both relevant actual UI
suites and all 18 generated phases pass. All 18 generated sources remain byte-identical to the
staged baseline; an independent default-route Python oracle passes 1,034 cases. Guided captures
cover C/Python, Light/Midnight and wide/compact layouts. Evidence is recorded under
`build/Tests/typed-default-20260929/acceptance.json`. The older full gate does not cover these
changed sources, and no new full native/release gate or package is claimed.
The wider lexical/display migration and revisioned debugger/UI backlog remain outside this milestone.

The accepted 2026-09-29 staged-work composition integrated held-event,
step/parked/temporary/rearm ownership, captured query/stack identities, observer receipt
corrections, remaining triage producers and explicit general typed presentation.
Its inventory was **205 sources (109 Foundation / 68 WindowsServices / 28 UI)** and
**214 tests (204 Core / 3 Live / 7 Integration)** with **18 generated phases**.
The staged-work milestone was accepted in the working tree. Its controlled gate
at `build/Tests/staged-gate-20260929/7a14ea22692c/gate.json` passed **214/214 tests**:
**204 Core, all three full native and all seven actual UI suites**, plus **18 generated
phases**, with no failures, not-run tests or exclusions. Clean Release rebuild, exact
109/68/28 archive inventories, both whole-archive links and isolated startup pass.
The gate binds 887 source/configuration inputs, 99 dependencies and seven product artifacts.
That x64 run captured and drained one actual hardware cause. Fresh compact stack/editor
captures were reviewed at 100%/125%; context contracts pass 126 checks on both shells.
Checkpoint triage preserved all 19 service/one persisted reports. All ten typed payload
files, all 14 earlier generated sources and the then-default product route were exact.

The original 212/214 failure is preserved at `build/Tests/staged-gate-20260929/22cc5a12d695`.
Its LIVE symbol fixture raced an asynchronous reset; the corrected fixture controls that
reset while retaining allocation and contention assertions. WOW64 diagnostics proved an
already queued peer INT3 colliding with another thread's pending step-off. Exact
owner/suspension/byte/context proof now permits replay before any second capture or disarm,
preserving the original plan. A real native context/byte regression covers replay and refusal.
Only six source/test inputs changed between gates; the other 881 are exact. Integration
receipts are in `build/Tests/debugger-compose-20260929` and
`build/Tests/triage-reducers-20260928`. This is dirty-working-tree verification, not a
package, commit, distribution or completion of the broader backlog.
The earlier checkpoint results below are retained as historical evidence.

The preceding composition combined LIVE listing, trace/observer/GML command receipts
and general typed control shadow writers with the independent parsers:
**192 sources (107 Foundation / 57 WindowsServices / 28 UI)** and **212 tests
(202 Core / 3 Live / 7 Integration)**, with **14 generated phases**. Guarded payloads and
contextual overlap receipts are under `build/Tests/architecture-compose-20260928`,
`build/Tests/observer-commands-20260928/integration` and
`build/Tests/context-observed-20260928/typed-control-integration`.
That composition's Release, exact archive boundaries, startup, nine focused Core checks and all
seven actual UI suites pass across the corrected runs in that directory. The original
UI failures remain recorded: resolved fixture paths fix junction-based FILE/LIVE
identity, and LIVE text waits for an actual current asynchronous listing result.
Its native run failed 37 x64 and 28 WOW64 assertions while Authorization passed;
the later observer receipts, exit status and DLL fixture corrections resolve these.
`checkpoint-evidence.json` preserves the original failures. Private listing tests
cover actual Zydis decoding, bounded service lifetime and transactional metadata refusal;
typed control executes 131,655 cases per language and retains the entire strict/general
prior corpus. Neither private evidence nor a shadow writer establishes product adoption.

The immediately preceding parser checkpoint had **186 sources** and **208 tests**.
Twenty-two focused
loader/analysis/export/document suites passed, followed by final parser/snapshot/GML
refinement checks; exact guarded changes are in `build/Tests/format-parsers-20260928/integration`.
That checkpoint's Release build, exact archive inventories, both whole-archive links and
isolated five-second startup pass; source/artifact hashes are frozen beside that receipt.
At that parser checkpoint, combined Core/native/UI/generated acceptance was pending.
The current gate above now includes it; the checkpoint below remains historical evidence.
Default general product adoption is the current unvalidated milestone; revisioned snapshot
and wider bulk adoption remain backlog. Historical checkpoints above retain their original scope.

Context lookup can omit an already loaded, hash-matched AGENTS file while enforcing
the full dependency budget (121 checks on both PowerShell versions). The 403 tracked
graph-cache entries were removed from the index; all 1,077 local cache files and unrelated
index entries remain exact. A verified archive, hashes and original index inventory are
under `build/Tests/graph-cache-migration-20260928`. No graph report was removed.
Narrow strict/general decompiler routes and a LIVE listing route bring the current
registry to 29 tasks. Context checks pass 126 cases on both PowerShell versions;
15 telemetry tests pass. [Real task observations](current/CONTEXT_MEASUREMENTS.md)
record three batched reads and following whole-response token counts without a
counterfactual savings claim.

An earlier stabilization checkpoint was accepted in the working tree: **180 sources
(97 Foundation / 56 WindowsServices / 27 UI)** and **206 tests
(196 Core / 3 Live / 7 Integration)**, with **12 required generated-program phases**.
Combined acceptance passed **196/196 Core, 3/3 full native and 7/7 actual UI tests**,
plus all **12 generated C/C++/Python phases**. Release build, exact archive inventories,
both whole-archive links and isolated five-second startup passed. The receipt at
`build/Tests/stabilization-20260928/combined-acceptance.json` verifies source/artifact
hashes and all seven UI runtime copies. These are three complete suite runs, not one
controlled release gate or package. The broader backlog below remains open.
That milestone's source routing had 26 task IDs, including dedicated LIVE pseudocode and triage
evidence rows; 29 named method definitions and all 52 ownership variants pass doc checks.
The context-route contract passes 108 checks on both PowerShell versions; logs are in
`build/Tests/stabilization-20260928/docs-context-results.json`.

- LIVE pseudocode now has exact controller/service ownership, prepared immutable worker
  results, charged pinned storage and separate Busy/Retired validation states. The public
  debugger byte-read boundary requires a captured typed target and runtime address;
  event-owner ambient delegates are private. Bounded cancellable retries prevent lock
  contention becoming false retirement; UI ownership checks precede symbol enrichment
  and Copy/navigation. Actual contention, revalidation and 26 stable scroll refills pass.
  LIVE listing extraction remains open.
- Symbol admission rolls back pending identity on queue failure. Bounded pending text
  enrichment retries without repeating captured native reads and preserves exact ownership.
- General typed shadow capture includes calls, recovered argument/stack witnesses and
  per-flag predicates; lightweight calls use authoritative decoder targets, including zero.
  Nested spare-capacity charges are corrected. General writer/control/display adoption remains open.
- Initial triage image/function evidence owners retain exact immutable invocation identity
  and stable function/call references. Deeper reducers, cancellation and storage bounds remain open.
- Generated-program phases are manifest-required for ordinary owning tests and release
  evidence. Runner cleanup pins exact job-member handles before termination and waits for
  signaled exit; both PowerShell versions passed private runner/gate/package contracts.
  All twelve phases also executed in the combined Core run with artifact verification.
  The call/predicate C and Python programs each passed 13,166,592 predicate checks.

The final UI-only preflight adjustment is recorded in `ui-preflight-refinement.json`;
Core/native inputs stayed exact and the final runtime was rebuilt before UI acceptance.
Compact stack captures were reviewed at 100%/125%. Native hardware cause-drain and
cross-page prefix counts were zero; deterministic positive coverage remains separate.

## Previous full checkpoint

The previous production checkpoint had **177 sources (97 Foundation / 53 WindowsServices / 27 UI)** and
**201 tests (191 Core / 3 Live / 7 Integration)**. That checkpoint contains
79 changed files, 753 checked production preimages and 785 exact postimage guards.
Patch SHA256: `50fffddbaf0b46c04507cd946c3cf3d4c5d491ece4280410ec846c89b3197acb`.
Evidence root: `build/Tests/overflow-20260927/scanner-unpack-hardware-producers`;
promotion: `promotion-20260928T014354712131Z/promotion.json`.

- `SignatureScanService` owns bounded nonjoining scan/health/function replacement;
  close still joins. Adaptive unpack owns immutable FILE metadata, sparse native
  observations and reconstruction with exact source ownership and retained-byte bounds.
- Execution sampling captures exact thread incarnations and original handles before
  suspension, retains failed-resume obligations and publishes observations only.
- Hardware edits use bounded identity-bound commands, terminal receipts, checked native
  writes/rollback and original-handle repair. Held DR6 cause-clear failures block further
  authority until verified recovery; an old cause cannot be recaptured or redispatched.
- `StaticDecompileController` owns exact scope/metadata/request identity and bounded
  canonical results including pinned retired handles. Both static panes prepare complete
  display replacements; optional cache refusal cannot discard the accepted result.
- General scalar/pair/memory/address producers now have bounded typed shadow records and
  independent C/Python execution oracles. Product general output still uses compatibility
  text until calls/predicates/control/display transformations and adoption are complete.

Verification passed: **191/191 Core**, **26 focused Core**, **all three full native**,
**all seven actual UI suites**, generated scalar/pair/trap/memory/address oracles,
archive inventories and both whole-archive links. The final fixture-only correction
seeds canonical decompiler state before layout rendering: all other 784 inputs and
runtime bytes match the prior runs, and both affected UI suites passed with it.
Prior failures and exact-source relationships are retained in `evidence.json`.

Clean production Release, archive checks and isolated five-second startup passed with
787 unchanged source/configuration inputs in `production-check-20260928T014401337Z`.
This is **not a single complete 201-test controlled gate**. The latest complete gate
remains the older 182/182 `build/Tests/overflow-20260927/rg/f891fef1eded/gate.json`.
That native cause-clear run observed zero causes; earlier positive same-implementation
coverage is separate. Native text search returned zero partial prefix on this platform;
deterministic nonzero-prefix coverage is not a native positive claim.

The [previous checkpoint](history/2026-09-28-pre-scanner-static-context.md) preserves
the module-export/output-boundary state and its limitations.

## Context routing and measured scope

A separate 41-file documentation/tool migration preserves legacy anchors and current
rules in **30 semantic leaves**, with 13 repeated sections consolidated under canonical
owners. Task rows combine source entrypoints, direct contracts and declared starting tests.
Checks cover 27 actual method definitions, 42 byte budgets, recursive links/anchors,
and literal single/multi-root discovery. The latter now excludes all 19 previously
leaked historical/generated paths. Original snapshot hashes remain checked.

Integration evidence: `build/Tests/overflow-20260927/context-integration-20260928`;
`promotion-20260928T015416312320Z/receipt.json`. Positive/refusal checks passed against
177 sources and 201 declared tests. The helper rejects broken/new method routes, local
anchors, undeclared tests, leaf growth, search leakage and measurement-input drift.

Representative loader/register/static-decompile whole-selected-file reads changed from
67,619/94,180/86,586 to 35,015/48,969/39,722 normalized UTF-8 bytes. Section-aware reads
changed from 19,941/29,986/22,793 to 20,223/29,731/22,956 bytes. These are reproducible
**declared document retrieval scenarios**, not observed agent sessions, minimum required
context or measured token/billing savings. Exact selectors/hashes and the checker remain
in that evidence directory. More precise routing bounds accidental whole-file reads;
section-aware savings are small and mixed.

The next 13-file context refinement is integrated at
`build/Tests/overflow-20260927/ctx5-20260928/promotion-20260928T022923359106Z/receipt.json`.
At that checkpoint `tools/get_task_context.ps1` derived 24 task IDs from SOURCE_MAP, returned focused links/tests,
and provided explicitly requested bounded source excerpts or complete selected contracts.
`tools/measure_context_routes.ps1` measures exact unique document ranges with input hashes;
48 task/ownership variants fit the 32 KiB budget (largest 23,801 bytes at this checkpoint).
That checkpoint's root contract checks passed 106 cases on both PowerShell versions. Production documentation
checks passed 43 file budgets, 27 method definitions, 317 links and 111 anchors.
SOURCE_MAP now owns the formerly repeated test routing (12,415 bytes, 14 KiB cap);
universal validation is 4,008 bytes and domain requirements 6,372. These current route
selections differ from the prior v3 comparison above and do not measure model tokens.
Historical static fixture preservation counted 103 bodies, 2,640 CHECK occurrences and
seven signature assertions; these are historical source proofs, not today's test totals.

## Remaining migrations

The later four-file retained-storage correction is integrated separately at
`build/Tests/overflow-20260927/triage-retained-accounting-20260928/promotion-20260928T025844875097Z/receipt.json`.
It charges all nested triage/advice capacities and saturates result-envelope arithmetic.
Two focused Core suites pass, including 199 field probes and cache admission/eviction;
the original failure and 932 unchanged input guards are preserved. Source/test counts
at that correction remained 177/201. The correction is included in the accepted combined
checkpoint above; its original focused evidence remains preserved separately. Retained
payload accounting does not measure peak worker memory.

- **Components (#7):** finish bounded bulk result adoption and revisioned debugger
  snapshot domains. LIVE listing, independent format parsers and triage producers are integrated;
  the current full gate establishes their combined acceptance.
  Keep painting/focus local and preserve every action, layout and uncertainty boundary.
- **Address ownership (#8):** public byte-read closure is integrated; preserve mandatory
  captured target/runtime-address ownership and the private serialized event-owner boundary.
- **Typed output (#11):** validate the composed default Mid/High general adoption, including
  FILE/export/LIVE, aliases, warnings and actual UI. Unsupported semantic bindings still use
  compatibility; broader display parity and complete lexical removal remain. Preserve the full
  strict 1,956-function/4,506,624-case-per-language corpus plus all general forms/oracles.
- **Debugger (#12):** integrated trace/observer/GML receipts and held-event/step/rearm/cleanup
  owners pass combined native/UI acceptance. Preserve one native event owner in later migrations.
- **Release:** fresh-gate-only verified packaging and diagnostic hosted labels are integrated.
  The complete local product gate passes; package validation, runner qualification,
  approval and distribution remain separate unfinished acceptance requirements.

The six-file release enforcement checkpoint is recorded in
`build/Tests/overflow-20260927/re16/promotion-20260928T021811441754Z/receipt.json`.
Root verification passed 96 gate and 71 package contracts on both PowerShell 7 and
Windows PowerShell 5.1; the latter used native module discovery after preserving an
initial inherited-module-path prerequisite failure. Sources/test inventories at that checkpoint were
177/201. Inert packaging fixtures do not establish a complete actual product gate.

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
