# Decompiler rendering and languages

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Pseudocode rendering and language switching

- **Pseudocode language selector**: workers and caches retain pseudo-C plus an immutable
  typed presentation. `DecompileWithMap` prefers the strict Low/bounded Mid/High builder;
  eligible explicit Mid/High x86/x64 functions then use general typed presentation.
  FILE, readable/Python export and LIVE request High. LegacyOptions preserves compatibility
  switches; Low preserves the strict scalar/raw architectural-lift boundary.
  Compilable C export explicitly keeps compatibility input for its lexical lowering;
  readable C/Python and report output use the typed path.
- C and Python emit directly from the same model with machine widths and exact source,
  value, callee and temporary spans. Lexing supplies syntax, never replacement ownership.
  Definition/entry aliases use immutable overlays over exact IR IDs; alias/reset and language
  switching preserve warnings, diagnostics and span offsets. Static retirement releases both
  model kinds and warning state without allocating. `DecompileToPython` uses the retained
  model when available and the source-map-preserving compatibility transform otherwise.
- Exact x64 Win64/SysV64 register parameters bind external entry values under ordered
  ABI/type ownership; undeclared upper bits remain unknown. PDB locals, nonempty TypeRegistry
  bindings and unsupported ABI/type/stack prototype forms require whole-function compatibility
  with a retained reason. Cancellation and resource refusals are terminal, not fallback licenses.
- Strict byte/word/high-byte writes require a known full-storage preserved input; MOVZX/MOVSX
  use exact slices. Strict LEA admits explicit decoder address width and exact incoming IR values
  with unsigned modular arithmetic. Unknown/overridden widths, RIP/EIP-relative forms, unresolved
  inputs and contradictory effects refuse that strict domain; the general route retains its own
  address/effect evidence. An address expression never implies a memory read.
- General output covers typed memory/call/predicate/control producers. Captured call names and
  data-reference displays remain direct operation comments; numeric address and helper semantics
  stay authoritative. Broader display parity and removal of all lexical compatibility remain open.
- Scoped value Set/Reset uses prepared document transactions and sparse shared history. The
  producer checks exact child/document, byte revision and full decoder before refreshing bindings
  or capturing a ticket; renderer applicability remains required. Accepted publication/history
  replay retires stale pseudocode in place. Typed rendering/resource refusal leaves saved names
  unchanged and reports failure. Unmatched saved anchors remain inactive and removable.
  `publishStaticDecompileDisplay` projects the canonical result without re-running analysis.
  Strict/general output, compatibility Python, source-map, export and actual UI checks all remain
  required; the refactor ledger records which source checkpoint has been validated.

## Static request and display ownership

- `StaticDecompileController` owns exact document/image-object/revision/full-decoder/epoch and
  function scope, metadata, bounded-range permission, request identity and retained results.
  Validate the source before metadata/cache access or ticket capture. Compare annotation/type/
  symbol-local/prototype inputs exactly; a digest alone cannot grant applicability. Ordinary
  A-to-B-to-A navigation may reuse unchanged results. Failure is terminal until explicit Retry.
- `AnalysisService` remains the worker/snapshot owner. Controller retirement does not join.
  Successful and failed completions carry process-monotone request identities and are adopted
  only by the exact current scope. The default canonical-result ledger bounds 16 entries and
  32 MiB including externally pinned retired handles; metadata retains at most 32 function
  records within its separate 32 MiB budget. These bounds do not include executor/UI copies.
- Prepare language output, lines, tokens, value indices and explanations before swapping a whole
  display. Allocation refusal retains the previous coherent display or an explicit retry state;
  optional LRU insertion cannot discard an accepted canonical result. Both static panes share
  this owner. General bulk-result frame budgeting remains a separate migration.

## LIVE request and display ownership

- `LivePseudocodeController` owns UI request/refresh/retirement state; `LiveScanService`
  owns native capture, decoder work, decompilation and immutable prepared lines. Adoption
  requires the exact ticket, token, service epoch, document/image/decoder/metadata scope,
  held stop/thread incarnation, memory revision and ordered relevant module incarnations.
  A held stop permits byte observation after failed register capture, never mutation.
- Nonblocking ownership checks distinguish Current, Busy and Retired. Busy defers validation;
  it cannot renew freshness or establish retirement. Unknown/partial bytes remain explicit.
  Reuse requires exact owner, metadata, read validity and byte equality; a digest alone cannot
  prove unchanged code. Unknown extents retain the incomplete 4 KiB fallback; reads cap at 16 KiB.
- Admission limits 16 retained jobs, 512 MiB combined admitted storage, 256 MiB per result and
  32 MiB/100,000 metadata rows. Leases charge externally pinned retired captures/results until
  final release; these limits are not worker peak memory or process RSS. Retirement cancels
  without joining, while service close joins. Failed/overloaded/cancelled states stay explicit.
  A general bulk-result frame budget remains a separate migration.

## LIVE listing ownership

- `LiveListingController` owns exact request/result identity and row storage;
  `LiveScanService` captures and decodes immutable windows. Running observations
  carry explicit execution state and cannot grant pause or mutation authority.
  Validate session/control/stop/thread or explicit absence, memory revision,
  decoder, document/image/function publication and relevant module incarnations.
  Busy defers validation; it is distinct from retirement.
- Capture uses at most 13 page-piece reads/8 KiB and 65,536 decoder calls; windows
  retain at most 256 rows. Admission charges up to 16 jobs and 64 MiB, including
  pinned retired leases, with 4 MiB/window and reserved job/projection overhead.
  These are retained bounds, not peak process memory. Metadata scans consume at
  most 512 function/chunk units per frame; row/target projections stay bounded.
- A predecessor supplies only geometry during refresh, never renewed bytes or
  action authority. Copy/Patch/NOP/signature and derived navigation retain the
  exact displayed row. Revalidate its bytes and ownership before live actions;
  no fallback decode may silently replace a selected displayed boundary.
  Preserve earlier-prefix alignment, overlap, focus and scroll correction.
