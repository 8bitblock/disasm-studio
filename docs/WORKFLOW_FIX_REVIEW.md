# Workflow fix review — September 2026

The supplied review contained repeated paragraphs. This record tracks its 19
distinct proposals against the existing working tree, including changes that
were already present before this review. All proposals were valid with the
qualifications below; implementation and final verification are complete.

## Findings

- Fix 1 is valid: the status bar adds a 16 KiB distance check after the exact
  function-ownership lookup. Its additional start-address check also excludes
  owned cold chunks located below their logical function entry.
- Fixes 2–3 are valid: cursor movement participates in the edit comparison, and
  bookmarks, breakpoint settings and watches are rebuilt on every state mirror.
  Cursor persistence still needs to happen on an actual save, close or switch.
- Fix 4 is valid: selection NOP actions commit each instruction separately, and
  the LIVE loop does not report individual failures. FILE changes can be one
  transaction; separate debugger writes require checked outcomes and retained
  restoration state, without claiming physical atomicity they do not have.
- Fix 5 is valid with a qualification: compare/count work can be combined and
  unaffected listing pages retained. Variable-length decoding dependencies and
  global semantic analysis still need correct invalidation after changed bytes.
- Fix 6 is valid: recovery checks belong before the save dialog, and overwriting
  the source needs an explicit warning. Output annotations need a new hash-bound
  project; patch records cannot be replayed on an already patched baseline.
- Fix 7 is valid: following an instruction with no resolved target currently
  provides no feedback.
- Fix 8 is valid: CLAUDE.md describes obsolete representation IDs.
- Addition 1 is valid: analyst metadata and patch edits lack a bounded undo/redo
  history. Text input must retain its native undo, failed operations must preserve
  history, and FILE undo must not silently claim to undo LIVE writes.
- Addition 2 is valid: startup reads only one argument and the window has no
  file-drop path. Open requests must retain the existing document limit and
  asynchronous load/save transition barriers.
- Addition 3 is valid with a qualification: ordinary instruction patches preserve
  addresses, but header patches can change mappings. Copy annotations only after
  checking the output mapping, and preserve existing destination annotations.
- Addition 4 is valid: Cortex reloads disk bytes and repeats string/function
  analysis. Reuse must retain exact image, decoder, override, classification and
  document identities, and own immutable bytes for worker lifetime safety.
- Additions 5–6 are valid: shortcuts are absent from useful representations.
  Synthetic pseudocode rows and raw Hex offsets must not gain instruction
  authority; code/data/function shortcuts should open the checked override draft.
- Addition 7 is valid: Ctrl+G rows use unranked substring order while Enter can
  choose a different exact match. Ranking and keyboard selection must agree while
  preserving strict address parsing and asynchronous symbol resolution.
- Additions 8–9 are valid: the File menu lacks recents and the opening filter
  omits supported binary formats.
- Both smaller items are valid: nested controls repeat the Workspace label, and
  Alt+Left/Right currently repeat while held.

## Implementation

- Removed the status bar's arbitrary function-distance/start cutoff and retained
  exact ownership for long functions and distant cold chunks.
- Cursor-only movement now mirrors navigation without marking analyst edits
  dirty. Explicit save, document switches and close checkpoint the cursor;
  revision-aware save completion preserves newer navigation. Bookmark,
  breakpoint/condition and watch collections mirror only after mutation.
- Added bounded, document-owned undo/redo for names, comments, bookmarks,
  code/data/function overrides and FILE patches. Text fields retain native undo;
  failed patch transitions preserve history, and retained LIVE restoration state
  blocks incompatible FILE undo. Successful undo/redo retires partial Hex-byte
  entry; a refused undo preserves that draft. History has 128-entry and 8 MiB bounds.
- Selection NOP actions validate every row before one FILE transaction. LIVE
  writes retain exact session ownership, verify each span and keep originals for
  recovery; separate writes can partially succeed and report that explicitly.
- Patch transitions reconstruct pristine bytes once, compose the desired image,
  and count/collect changes in one comparison. Unrelated listing pages survive;
  variable-length decoding dependents and semantic analysis retire conservatively.
- Save Binary As checks recovery state before opening a dialog, warns for source
  overwrite, and offers annotation carryover. The worker validates output bytes
  and mapping before installing a new hash-bound sidecar without replacing an
  existing destination project. Saved patches become the output's pristine
  baseline, so patch/recovery records are cleared in the copied project.
- Startup arguments and file drops use an eight-request sequential queue through
  existing loading/save barriers. Added Recent Files and supported-format filters.
- Cortex owns a COW snapshot of current document bytes and parser metadata, so
  changed/deleted disk files do not replace its input. It reuses immutable strings,
  functions, classification, xrefs and triage only with matching image/epoch and
  applicable decoder, override and classification provenance.
- Added annotation/navigation shortcuts across useful representations. Derived
  breakpoints require real decoded instruction authority; synthetic pseudocode
  rows cannot supply it. Hex ASCII input and byte-entry keys remain available.
  C/D/F/U open the existing checked override draft in FILE code views.
- Ctrl+G ranks exact matches, then prefixes, then substrings before its display
  limit, and Up/Down/Enter act on the selected result. Strict address and module
  parsing remain authoritative. Enter now explains unresolved follow targets;
  Alt+Left/Right no longer repeat while held, and the Hex editor no longer consumes
  those keys as byte-cursor movement.
- Renamed the nested Workspace action to Destinations and corrected obsolete
  representation IDs in CLAUDE.md and source comments.

## Verification

- Three subagents implemented separate areas. The parent reviewed their changes;
  independent cross-reviews covered patch transactions, file output, history,
  navigation and Cortex cache ownership. Those reviews also caught the Hex
  partial-entry and Alt-arrow interactions, both fixed before final validation.
- Release x64 and embedded-helper verification passed
  (`build/Tests/workflow-release-final.log`); five-second startup smoke passed
  (`build/Tests/workflow-startup-final.log`).
- All 147 Core tests passed with zero failures
  (`build/Tests/test-results/20260924T012956751Z-d3d9cf5ce56042b68a4dd09a303b245b`).
- Fresh/cached analysis provenance and asynchronous cursor-save completion also
  passed focused tests under `build/Tests/workflow-cortex-tests` and
  `build/Tests/test-results/20260924T013440357Z-ca036e9f999849679255eb50e1e994d0`.
- All three live suites passed: native x64 debugging, WOW64 debugging and
  authorization watch
  (`build/Tests/test-results/20260924T013934893Z-a0593821e23042d5806f5a25bb19d522`).
- All three final production-object suites passed with zero failures: full
  static/listing workflows, release workbench and feature tabs
  (`build/Tests/workflow-final-tests/20260924T014704499Z-4f15f0e84fc94502bc3093b8c91b948d`).
  Live scrolling and patch restoration were enabled, including disjoint LIVE
  selection NOPs, stale-byte/session refusals and restoration to original bytes.
  The new history, navigation, file queue, output mapping and Cortex tests passed.
- Every suite's 131 snapshotted production objects exactly matches the final
  Release build (`build/Tests/workflow-final-object-validation.json`).
- Initial native runs exposed fixture errors: invalid synthetic region setup,
  missing instruction authority, hash-zero persistence assumptions and an
  out-of-frame ImGui popup query. These were corrected while retaining behavioral
  assertions; the final complete runs above supersede those failed attempts.
- Failed/unreadable post-write LIVE recovery retention was independently reviewed;
  an injected failure between individual native writes was not separately tested.
  Separate LIVE writes remain explicitly non-atomic, with visible partial status.
- `graphify update .` completed (`build/Tests/workflow-graphify-final.log`), and the
  full-tree `git diff --check` passed. Changes remain local; no commit or push
  was performed, and pre-existing working-tree changes were preserved.
