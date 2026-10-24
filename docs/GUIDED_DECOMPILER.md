# Guided decompiler

The x86/x64 decompiler has an optional **Guided** control beside its language and
representation controls. It starts off and is remembered in Preferences. Turning
it on changes the presentation without requesting another analysis.

- Select a value in pseudocode to highlight its proved definitions and uses in
  both panes. The existing evidence inspector shows Meaning, Origin, Changes,
  Uses and Naming evidence. Source links retain every contributing instruction,
  including instructions folded into another statement and valid address zero.
- Copies keep separate value identities with explicit input links. Use
  **Inspect input** to follow their origins without sharing a label across
  unrelated storage or an ambiguous branch merge.
- Select a condition to inspect its flag producer and both branch destinations.
  These are static alternatives, not a claim that a particular path ran.
- Use **Name this value**, **Save name**, **Reset name**, or **Use suggested name**
  to manage an exact value lifetime. The original register and width remain
  visible. Reusing EAX later does not make that later value inherit the name.
- **Known name** comes from applicable prototype/symbol/type evidence;
  **Suggested name** is an unaccepted inference; **Your label** records a manual
  choice. Constants such as 100 and 1000 do not identify health or gold.
- **Copy** copies the pseudocode. **Copy explained** includes additional
  explanation and naming evidence. User comments remain ahead of generated
  prose in the assembly comments column.

For an analyst-confirmed health field, a load, register addition, and store can
be followed as three separate operations. A register addition alone is a
temporary calculation; it does not prove that persistent health changed.

## Analysis and identity

- The existing normalized IR supplies register slices, reaching values,
  memory/flag versions and merge inputs. Tokens carry semantic read/write/value
  bindings separately from their source-origin sets. Ambiguous bindings remain
  unresolved and cannot authorize a rename.
- Branch annotations and condition explanations share per-flag provenance.
  Partial flag writes and zero-count shifts preserve the correct dependencies;
  unknown effects retain explicit flag wording. Comparator wording uses exact
  contracts and the actual constant being tested.
- Typed instruction explanations distinguish loads/stores, address computation,
  zero/sign extension, logical/arithmetic shifts and multiply operand forms.
- Short-circuit combinations retain evaluation order and contributing branch
  locations. Intermediate side effects prevent decision folding. Unresolved
  flow remains separate checks or explicit fallback control flow.
- Prototype parameters bind only under a supported calling convention. Symbol
  locals carry provider storage, width and scope metadata; a DbgHelp query-point
  scope must never be promoted to a whole-function register lifetime.
- Simple x86 cdecl/stdcall stack parameters use proved entry-ESP offsets and
  exact widths, including established EBP frames and adjusted ESP. Unknown
  pivots, conflicting stack states and overwritten slots stay neutral. These
  names do not establish persistent stack-variable alias identities. Pointer
  parameters retain explicit address casts where needed for byte arithmetic.
- Direct integer/enum type applications can name exact-width memory accesses.
  Complex PDB locations, aggregates, unions and nested/local fields remain
  unresolved; floating and pointer memory are not relabeled as integer values.
- Accepted aliases are version-6 project annotations with exact function,
  definition/storage, width and fingerprint anchors. The new reader accepts
  versions 1–5. Older applications cannot read a version-6 sidecar. Unmatched
  aliases stay saved and appear inactive, rather than moving to a new value.
- Value-name Save/Reset uses the document's prepared transaction and shared undo/redo
  history. The retained view must still own the exact document, byte revision and
  decoder before it may save; matching numeric counters in another document do not
  suffice. Publication retires stale pseudocode without allocating. A failed
  preparation leaves saved names and history unchanged.
- Workers receive immutable name/type/symbol snapshots. Content digests and
  caller generations prevent stale publications after rename, reset, retype,
  patching, ownership changes or document replacement.
- Function navigation retains valid cached results. Incomplete function
  ownership disables value renaming even when its decoded entry chunk ends
  cleanly.
- The displayed result retains complete token, multi-origin, callee and value
  data in both C and Python. Paired assembly uses the decoded instruction
  snapshot from that result and clips visible rows; scrolling never decodes a
  whole function. The view LRU is limited to 16 results and 32 MiB.
- Cancellation and work budgets apply to the new analysis. Existing 16 KiB /
  2,000-instruction static input limits remain unchanged. Unsupported native
  architectures retain their existing views and conservative fallback output.

## Regression coverage

- Core fixtures cover register reuse, partial writes, aliases and reset,
  prototype/body names, exact token identities, C/Python source maps and branch
  predicates. Instruction/comment fixtures cover comparison API contracts and
  distinguish temporary updates from memory stores.
- Persistence fixtures cover exact 64-bit anchors, malformed/duplicate aliases,
  migration, and the Guided preference. Symbol fixtures cover typed provider
  metadata without widening scope.
- Worker fixtures cover full-result transport, alias-sensitive cache keys,
  repeated-request cache hits and current caller generations.
- `decompiler_guided_fixture.inc` exercises the production controls, selection,
  naming, reset, narrow scrolling and retained decoded snapshots. Optional
  `DS_GUIDED_CAPTURE_DIR` captures the actual native rendering for visual review.

## Verified 2026-09-23

- Release x64 build and five-second startup smoke passed. Full-tree
  `git diff --check` is clean.
- All 15 relevant core targets passed: `decompiler_ir_test`,
  `dataflow_decomp_test`, `decompiler_fixes_test`, `decompiler_folder_test`,
  `decompiler_switch_test`, `decompiler_tempname_test`, `funcannotate_test`,
  `decompiler_python_test`, `decompiler_linemap_test`, `function_prototype_test`,
  `code_export_test`, `analysis_service_test`, `project_roundtrip_test`,
  `preferences_test` and `symbol_service_test`. This was a focused regression
  selection, not a rerun of all 147 eligible Core tests.
- The full `static_listing_actions_test` production suite passed with zero
  failures, linking 131 Release objects, with live scrolling and live patch
  restoration enabled. It includes actual-decoder C/Python return aliases,
  keyboard selection, late metadata invalidation, unchanged navigation cache
  reuse, narrow layouts, and the 32 MiB cache limit/oversized-result refusal.
- Eight native Light/Midnight C/Python wide/compact captures are retained in
  `build/decompiler-guided-native-captures`. Visual review corrected the name
  field, Changes scrollbar allowance and capture font fidelity.
- Final logs: `build/decompiler-guided-release-final.log`,
  `build/decompiler-guided-startup-release.log`,
  `build/decompiler-guided-ui-release/app-objects/run.log`,
  `build/decompiler-guided-service-final-pass.log`,
  `build/decompiler-guided-final-core3`, and dated `build/test-results` runs.
