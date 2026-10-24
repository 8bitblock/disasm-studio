# Persistent type annotations

The Types drawer stores reusable definitions and applies them to FILE globals,
function signatures, and function-scoped variables. References use stable type
IDs, so editing a structure or field updates every annotation that uses it.
Function renames continue to use the project's shared symbol names.

## Workflow

1. Open Binary View's **Types** drawer and add scalar types as needed.
2. Define a **Structure**, its byte size, and its fields with exact offsets and
   scalar or pointer types. Save the definition.
3. Define a **Pointer** to that structure, using the target's pointer width.
4. Select a FILE instruction and choose **Use selected FILE function**. Either
   apply a Function definition with named, typed parameters and a return type,
   or add a named variable at an entry register or stack location.
5. Open Pseudocode. For example, a `Player*` argument named `player`, with a
   four-byte field `health` at offset `0x18`, allows an exact four-byte access
   through a tracked copy of that argument to display as `player->health`.
6. Change the shared field name and save the definition to update its consumers.
   Applications and definitions are saved by the normal project autosave and
   close/switch barriers and restored when the binary is reopened.

The function target is pinned explicitly so browsing does not accidentally apply
an annotation to another function. Saved variables can be selected to edit their
location/name/type or removed from their context menu. Type definition drafts
retain the existing Save/Discard/Cancel handling.

## Propagation and ownership

- Native x86/x64 pseudocode consumes an immutable snapshot of the registry. The
  worker never borrows mutable UI metadata. FILE function signature calling
  conventions determine argument locations for Win64, SysV64 and the supported
  x86 cdecl/stdcall stack patterns. Floating-point and aggregate ABI allocation
  remain unresolved.
- Entry register annotations describe the value at function entry, not every
  later value occupying that register. Frame annotations require an established
  frame; entry stack offsets refer to the original stack pointer. Unknown writes,
  incompatible widths, and conflicting control-flow evidence stop propagation.
- Structure fields require exact offset and access width. Ambiguous union
  members and dynamic array indexes remain unresolved. Constant array offsets
  and nested structures can resolve exact fields. Merely defining a structure never assigns it to
  every matching offset in the program or changes code/data classification.
- Typed globals and explicit callee return types supply reusable identities
  wherever they are consumed. There is no unconstrained whole-program inference
  that silently converts uncertain callers into authoritative callee annotations.
- Shared type edits invalidate the local pseudocode cache and enter the worker's
  content cache key. Publication generations reject in-flight output produced
  before an edit. Unchanged metadata snapshots are reused during navigation.
- Global names also reach the shared FILE symbol resolver, with explicit symbol
  renames retaining precedence. Readable source exports snapshot the registry;
  normalized compilable C export retains its existing machine-model semantics.
- Analyst names that resemble generated temporaries are preserved. Language
  keywords in legacy metadata receive an unambiguous escaped display identifier;
  the stored name and stable identity remain unchanged. Explicit signature
  parameters take precedence over redundant entry-register annotations.
- LIVE register values and ephemeral process ownership do not become persistent
  native addresses. This workflow annotates the selected FILE database.

## Persistence

The nested type registry schema is version 2. Version 1 definitions and global
applications remain readable. Version 2 adds function applications and scoped
variables, with addresses/type IDs stored as hexadecimal strings and signed
stack offsets as decimal strings to avoid JSON floating-point rounding.
Validation rejects missing references, incompatible register widths, overlapping
variables, duplicate identities, invalid layouts, and oversized registries before
publication. A failed save retains the existing project and dirty editor state.

## Regression coverage

- `type_system_test` covers registry validation and metadata digests.
- `project_roundtrip_test` covers migration, exact values and malformed saved
  annotations, plus atomic disk saves, reopen and corrupted-primary backup
  recovery of complete annotation snapshots.
- `type_propagation_test` covers shared edits across 256 functions, actual reads
  and stores, pointer returns, globals, nested fields, scoped variables,
  incompatible widths, clobbers, conflicting paths, entry backedges, incomplete
  graphs, name collisions and Python source-map preservation.
- `type_annotation_service_fixture.inc` exercises the real analysis worker and
  cache: an annotated pointer is copied through registers, one field edit updates
  two functions, function renames coexist with types, and clearing annotations
  cannot reuse stale typed output.
- `code_export_test` checks that readable export retains an explicit typed
  signature and named parameter.
- `type_annotations_fixture.inc` drives native annotation controls and checks
  exact FILE ownership, stale edits, cache refresh and compact/desktop layouts.
  `seven_improvements_fixture.inc` verifies inactive-document save ownership.
- `type_native_fixture.inc` uses real Zydis operands and control flow, saves and
  reopens an actual sidecar, and checks shared field updates and function/global
  renames through both direct analysis and Binary View's asynchronous worker.

Build and test results for this change are recorded in `additions.md`.

## Verified 2026-10-14

- Release x64 and helper-resource verification passed, followed by isolated
  startup smoke. All 129 production objects in the UI harness match the final
  build by SHA-256.
- All 13 focused suites passed: type system, project roundtrip, type propagation,
  data-flow decompilation, Python, line maps, switches, decompiler fixes, temporary
  names, folding, analysis service, source export and document context.
- The full production-object integration run passed with zero failures,
  including real Zydis decoding, durable annotations, Binary View worker output,
  stale controls and removal popups. Optional live scrolling and live patch
  restoration were not enabled.
- Compact/wide Types captures in Midnight and Light were visually reviewed.
  Final logs and captures are under `build/type-annotations-review/`,
  `build/type-annotations-ui.log` and `build/type-annotations-final-build.log`.
