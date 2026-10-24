# Beginner behavior and Python fidelity implementation

The requested scope is all six improvements from the October 13 review. Completion
requires working UI and checked analysis, not only helper APIs or renamed output.

- Connect durable analyst object, argument, local, field, array and enum metadata
  to decompilation, evidence, references and Cortex with correct invalidation.
- Publish structured read, write, arithmetic and check facts with field identity,
  instruction provenance and honest meaning/confidence. Keep charge availability,
  ability selection and active-ball state distinct.
- Improve native C++ method/argument recovery and register-value lifetimes while
  preserving fixed-width semantics, source maps and instantaneous C/Python changes.
- Provide Memory Tools scan/viewer/table access capture with checked ownership,
  bounded results, actual writer provenance and navigation.
- Show searchable process window title, path and parent/child context in both
  process pickers, using bounded background enumeration.
- Answer behavior questions in Cortex from current shared facts with clickable
  evidence and explicit analysis coverage.

The Peggle example must be tied to matching executable evidence. A name such as
`popcapgame1.exe`, a nearby string, or a field displacement alone is insufficient
to establish object identity. The existing one-shot helper proves a supported
counter layout and a checked grant operation; it does not by itself establish all
native reward/shot behavior.

## Verification requirements

- Focused regressions for metadata persistence/validation, typed aliases and
  conflicting roots, call conventions, register reuse, machine semantics, source
  origins, behavior questions, process filtering and capture lifecycle.
- A Release x64 build with verified embedded helper resources.
- Production-object UI tests for the new handoffs and existing workbench behavior.
- Native controlled-target write capture; no automatic interaction with a user game.
- Visual review of the changed UI at compact and desktop sizes.

Implementation and verification are recorded below.

## Using the workflow

- In Communications or Memory Tools, search for the game window title, executable
  path or parent name. Inspect the actual child process before attaching; the
  launcher and `popcapgame1.exe` may be different processes.
- Open the matching FILE image. In Binary View's Types drawer, expand **Recognize
  game fields**, scan, review the evidence and apply the supported Peggle layout.
  The handoff opens its consumer in Python. A nonmatching build keeps unknown fields.
- Expand **What this function does** to see exact field operations. Select an
  operation to follow its source, or filter references to that field within the
  function. Assembly's context menu offers **Explain field behavior in Python**.
- For other objects, create a structure/pointer and bind it to an ABI argument,
  stack local or incoming register at a specific instruction in Types. Signatures
  can declare x86 method conventions. Bindings describe analyst knowledge; they do
  not prove a game's original class names or active object instances.
- Use Cortex's named-field question workflow for operations such as checks of Zen
  charges. Evidence and coverage come from the same typed analysis. A charge count
  alone does not prove that a Zen shot fired or identify every reward path.
- To discover an unknown field, use Memory Tools to locate the changing value and
  choose **Find what writes this** or **Find what accesses this**. Explicitly resume
  and perform the game action. Review the observed continuation and candidate
  instruction; **Run to candidate**, followed by **Step into**, can establish the
  exact executed writer. The app never treats the post-access RIP as the writer.

## Direct route without long menus

- Open **Find behavior** on Binary View's representation rail, or press
  **Ctrl+Shift+B**. This opens a numbered center panel while retaining the selected
  representation and navigation history. **Back to code** or Escape returns to it.
- Enter a label or message such as **Zen Ball**, **Extra Life** or **Score**. Search
  ignores case, spaces and identifier separators, so `Zen Ball` matches the real
  `ZenBall` string without an application-specific alias. Typing starts a bounded
  worker search after a short pause; **Enter** opens its highest-ranked operation.
- Actual stored-value changes rank ahead of checks. The visible **Adds**,
  **Subtracts**, **Sets** and **Checks** filters avoid nested navigation menus.
  Choose **Open Python** for an exact instruction, with a short explanation and
  **Why this result?** path back to the matching text. The operation and matched
  text lead the contextual title rather than a guessed function label.
- The permanent FILE Strings filter also has **Find code that changes this**,
  which searches the entered label and opens the strongest result directly.
- The Python explanation names roles such as `target_address`, `stored_value`
  and `amount_to_add`, retaining widths and the native calculation. The full
  decompiler also uses `write_address` and `amount_to_add` for opaque arithmetic
  stores. These are generated explanatory roles, not recovered original variables.
- Saved field bindings remain separately visible as definitions. Opening the
  `logic (esi)` binding still reaches the known availability check; it is not
  ranked or advertised as an award write. Authored Types names retain authority.
- **Jump to selected code** restores source alignment after manual scrolling.
  Ordinary manual scrolling does not keep snapping back to the selection.
- The guide exposes **Fields / Types**, **Strings**, **References**, **Memory Tools**
  and **Cortex** directly. A project without named fields can run the existing
  guarded game recognition in the same panel, or follow text references and value
  capture using the displayed routes.
- Behavior search is general x86/x64 static analysis: normalized string matches,
  decoder-verified references, bounded control-flow paths including direct jumps
  into shared tails, and typed non-stack memory operations. Calls are opaque.
  Nearby preceding straight-line changes are considered separately. A decoded
  write proves a machine operation, while its connection to the searched concept
  remains candidate evidence until object/field or runtime evidence confirms it.
- Image revision, epoch, decoder, functions, xref publication, definitions and
  query identity gate all result actions. Address zero remains valid. Truncated
  inventories and exhausted work bounds are disclosed; no matches does not prove
  that an application lacks the behavior. No target runs as part of searching.
- Plain TitleCase labels and conflicting embedded identifiers no longer supply
  string-only function names. Authoritative symbols, analyst names and stronger
  API evidence are preserved.
- The final Release/helper build and full production UI regression suite passed
  with zero failures, including source scrolling, saved field search, stale source
  actions, live scrolling and patch restoration. Recognition evidence wraps at
  compact widths. Logs: `build/behavior-guide-build.log` and
  `build/behavior-guide-verified-test.log`; captures:
  `build/behavior-guide-verified/captures/`.
- Native verification reopened the recovered project, used Ctrl+Shift+B and the
  Zen Ball search, and followed Open Python to line 158 (`current_player`) and
  line 160 (the `zen_charges[v8]` check). The explanation click follows the exact
  comparison instruction at `0x46D89D`.

## Implementation boundaries

- Metadata is persisted with stable IDs and included in analysis cache identity.
  Type/binding drafts validate together before committing, including close/save of
  inactive documents. Conflicting storage aliases and stale results are rejected.
- Field facts are bounded per function and per Cortex report. They are available
  only where decoded widths, pointer identity and field layout agree. Union member
  selection, unknown aliases and missing interprocedural evidence stay unresolved.
- Register lifetime splitting is local to a straight-line block and preserves the
  final storage value used by outgoing CFG edges; it does not invent phi values at
  joins. Existing fixed-width helpers remain visible where ordinary Python would
  change machine semantics.
- Supported Peggle recognition scans at most 64 MiB of executable bytes. It rejects
  missing/ambiguous matches, incomplete backing, interior instruction matches and
  ambiguous/truncated ownership. The profile describes the inspected layout rather
  than every PopCap game or a full-build hash identity.
- Live capture has finite hardware slots and supported aligned widths. Free-run
  hardware traps give post-access state; backward decoding gives candidates only.
  Captured values retain per-byte validity and caller frames retain unwind evidence.

## Real Peggle sample validation

- A read-only harness ran string scanning and ordinary function discovery against
  the existing recovered analysis image (3,088,384 bytes; SHA256
  `01e80ac2e216ab778dedd3e61795f817a5107f343659aa571b698c670ed18764`).
  It discovered 18,874 strings and 10,302 functions without artificial function seeds.
- Recognition succeeded with complete scan scope: consumer `0x46D891`, owned by
  function `0x46D630`. C and Python decompilation both completed and retained named
  reads/checks. Unknown neighboring fields kept their explicit offsets:

  ```python
  v8 = logic.current_player
  mem[logic + 0xA9] = v3
  if s32(logic.zen_charges[v8]) <= s32(0):
  ```

- The shared report identifies `0x46D891` as reading `logic.current_player` and
  `0x46D89D` as comparing `logic.zen_charges[v8]` with zero. This validates a charge
  check; it does not claim to have found every charge grant or observed a fired shot.
- The harness, log and complete C/Python text are under
  `build/beginner-real-profile/`. No game process was executed or changed.

## Finding the native Zen award writer — 2026-10-13

- Verified against the recovered image hash recorded above, using a read-only
  Zydis/decompiler probe and the native app. This is a static instruction trace;
  no game process was run or changed for this investigation.
- In Binary View, enter `ZenBall` (without a space) in the permanent Strings
  search. Right-click the result and choose **Find references (where used)**.
  The Xrefs drawer lists `0x4483D7` and `0x46F0FA`. Choose `0x46F0FA`.
- This reaches the Zen-specific arm at `0x46F0EB`. Its first three instructions
  load `[ebp-0x54]`, add one, and store the award amount in `[ebp-0x38]`.
  Earlier code at `0x46EF35`–`0x46EF56` establishes that `[ebp-0x54]` is
  `old_counter == 0`. Consequently this arm adds two to an empty stored counter,
  otherwise one. This statement describes the stored increment, not a verified
  count of shots available after all subsequent game logic.
- The follow-up static trace shows a turn-setup call at `0x46EA6B` to
  `0x461560`, whose `0x4615A1` instruction decrements positive power counters.
  The caller then checks Zen at `0x46EAA7`. This supports the turn-bookkeeping
  explanation for an initial stored value of two; it is not a gameplay test.
  Evidence is in `build/zen-writer-audit/activation/activation.asm.txt` and
  `build/zen-writer-audit/begin_turn/begin_turn.asm.txt`.
- The arm jumps at `0x46F138` to the common tail at `0x46F2C0`. Follow the tail
  to the final counter update, or enter `0x46F407` in the top address box and
  press Enter. The decisive instruction is `01 10` / `add [eax], edx`: it writes
  the previous 32-bit counter plus the calculated amount back to memory.
- The immediately preceding instructions explain which counter is changed:
  `[ebp-0x40]` holds the resolved power type, `[edi+0x128]` the current player,
  and the address is `edi + 0x1D4 + 8 * power_type + 4 * player`. The power-name
  table at `0x6496A8` maps index 7 to the `ZenBall` string at `0x5D25C4`, and
  switch index 6 (type minus one) targets `0x46F0EB`. Thus Zen's counter is at
  `edi + 0x20C + 4 * player`, matching the earlier availability check.
- Pseudocode > Python follows the selected writer and its adjacent Assembly.
  Before the general search update, the corresponding line was `mem[v2] += local_0`.
  The clearer interpretation is `zen_charges[player] += 1 + int(old == 0)`;
  those semantic names are an explanation, not automatically recovered locals.
- Classifier ownership splits this region into heuristic functions:
  the previous app called the Zen arm `ZenBall_1` and could call the shared writer `Pyramid`.
  Both are explicitly guessed labels. The ordinary-discovery probe instead
  covers the complete routine from `0x46EDF0` to `0x46F443`. Use the decoded
  jumps and counter calculation as evidence, not a guessed function title.
- Looking only for literal `+0x20C` misses this shared writer because it computes
  the offset from the power type. A `cmp` such as `0x46D89D` only checks the
  value; the memory-destination `add` at `0x46F407` actually increases it.
- Local evidence is in `build/zen-writer-trace/award.asm.txt`,
  `function.c.txt` and `function.python.txt`. The probe's build/run files are
  retained in the same directory for reproduction.

## Verification — 2026-10-13

- Release x64 and embedded helper verification passed. Candidate:
  `build/x64/Release/DisasmStudio.exe`, SHA256
  `895AD8D762A16BE7407F2D293626FE66D0DD5F0C23716E75794F36B065F4987A`.
  Build log: `build/beginner-final-candidate-build.log`.
- Focused suites passed: `dataflow_decomp_test`, `decompiler_python_test`,
  `decompiler_linemap_test`, `decompiler_switch_test`, `decompiler_fixes_test`,
  `decompiler_tempname_test`, `decompiler_folder_test`, `analysis_cache_test`,
  `analysis_service_test`, `project_roundtrip_test`, `game_knowledge_test`,
  `cortex_test`, `process_picker_test` and `memory_access_capture_test`.
  The final DataFlow regression includes enum arithmetic, reserved names, generated
  name collisions, unknown/unsupported ABI bindings and non-flat/address-width
  mismatches. Logs are under `build/test-results/`, `build/beginner-final-core/`,
  `build/beginner-cortex-tests/`, `build/beginner-process-tests/` and
  `build/memory-access-tests/`.
- Native x64/WOW64 debugger tests and queued lifecycle identity checks passed.
  WOW64 executes the indexed `add [esi+eax*4+0x17c], ecx` fixture; an observed step
  proves the writer and 5-to-7 change, while free-run evidence stays a candidate.
  x64 tests cover paused/running arming and cleanup. The lifecycle test rejects
  changed creation identity without detaching the previous session.
- Startup smoke passed in isolated APPDATA:
  `build/beginner-smoke/startup.log`.
- Compact/desktop DX11 captures cover behavior summaries, Types bindings and
  Light/Midnight capture controls. Review fixed a narrow-editor help-text overflow.
  Images are in `build/beginner-review/captures/`.
- Initial production verification exposed a missing metadata refresh for ephemeral
  documents. The fix checks their registry independently of durable save revisions;
  the subsequent complete workbench suite passed with zero failures, including
  live scrolling and live patch restoration. Final candidate test logs and matching
  object snapshots are recorded below.
- Final candidate production verification passed with zero failures in both
  `build/beginner-candidate-production-test.log` and
  `build/beginner-candidate-feature-test.log`. Each suite's 131 snapshotted production
  objects matches the final Release objects byte-for-byte. All eight refreshed DX11
  captures were visually reviewed. `git diff --check` is clean.

## General behavior search verification — 2026-10-14

- Release x64 and embedded helper verification passed in
  `build/behavior-search-final-build.log`. Final application SHA256:
  `4E7E553D184A67B1A5BFD5DC4F067916AA94F91D817097F5403C124821D36C48`.
- Focused `behavior_search_test`, `analysis_service_test`, `function_namer_test`,
  `dataflow_decomp_test`, `decompiler_python_test` and `decompiler_linemap_test`
  passed. Generic synthetic x86/x64 fixtures cover unseen labels, shared tails,
  signed changes, expression snapshots, exact source origins, cancellation and
  incomplete evidence. No Zen-specific address or string is used by the analyzer.
- The full production UI regression passed with zero failures, including live
  scrolling and live patch restoration, in `build/behavior-search-ui-test.log`.
  All 133 production-object snapshots match the final build. Compact/desktop
  search captures under `build/behavior-search-ui/captures/` were visually reviewed.
- The classifier-backed recovered-image probe in
  `build/behavior-search-core/real_result.txt` found two matching strings and two
  verified references. It ranked `0x46F407` first in approximately 4 ms after
  analysis was ready. Its partial classification and shared ownership remain
  visible; this timing excludes the initial whole-file analysis.
- In the rebuilt native app, Ctrl+Shift+B, `Zen Ball`, Enter opened the actual
  `add [eax], edx` instruction and aligned its Python line. The result is titled
  **Adds to a stored value: ZenBall**; the full function has a neutral `sub_46F248`
  fallback rather than the earlier Pyramid guess. The explanation names
  `target_address`, `stored_value` and `amount_to_add`; the full decompiler uses
  `write_address` and `amount_to_add`. These remain generated roles.
- **Why this result?** displayed the decoded reference and branch path to the
  writer, plus search limitations. A partial-search indicator also stays visible
  in the opened explanation. The game was not launched or modified during this
  verification. The app is left open on this Python result.
- Test manifest validation passes all 153 declarations; `git diff --check` is clean.

## Previously untested application: 7-Zip 25.01

- Tested the installed `C:/Program Files/7-Zip/7zFM.exe`, SHA256
  `5CBDF46A4EF4B462E63E53DC385C44C85AF079F1AA23572D4420A653492B59F3`.
  The project documentation, test sources and recent-target inventory had no
  prior 7-Zip test. The executable was opened as data, without running 7-Zip or
  accessing its saved registry settings.
- Before this update, **Single Click**, **Show Dots**, **Show System Menu** and
  **Show Real File Icons** found text references but no writer. The existing
  search stopped at helper calls. Baseline evidence and a reusable multi-query
  probe are retained under `build/unseen-behavior-test/`.
- Independent ground truth comes from the installed instructions and official
  [25.01 SettingsPage.cpp](https://github.com/ip7z/7zip/blob/25.01/CPP/7zip/UI/FileManager/SettingsPage.cpp#L272),
  [RegistryUtils.cpp](https://github.com/ip7z/7zip/blob/25.01/CPP/7zip/UI/FileManager/RegistryUtils.cpp#L121)
  and [Windows/Registry.cpp](https://github.com/ip7z/7zip/blob/25.01/CPP/Windows/Registry.cpp#L148).
  Applying the options collects checkbox values, calls `CFmSettings::Save`,
  then `SaveOption` and `CKey::SetValue`. The actual write API is
  `ADVAPI32!RegSetValueExW` at `0x40C590`. Loading settings instead calls
  `RegQueryValueExW` at `0x40C652`; a later store of its read result is not a
  request to save the setting.
- General behavior search now follows bounded Windows x64 register/stack
  argument lineage through direct helpers and tail jumps. A **Writes a saved
  setting** result requires the matched name to reach the value-name argument
  of the exact imported `ADVAPI32!RegSetValueExA/W` contract. Source symbols,
  filenames and these sample addresses are not recognition rules.
- The Python explanation identifies `setting_name`, `registry_key`,
  `value_type`, `value_data_address`, `value_size` and, when a four-byte DWORD
  input is established, `new_value`. A zero returned status confirms success;
  static analysis does not observe that return or prove when the app applies
  the saved value. The full registry path remains unknown unless separately
  established. Generated names are explanatory roles.
- Each shared API call retains separate results for different matched setting
  names. Named write bindings rank above operations associated only by a text
  path. Exact source navigation, original caller paths, cancellation and partial
  coverage remain available.
- This additional API tracing currently covers Windows x64 PE files and exact
  registry value-write imports. Existing x86/x64 memory-write search remains
  available. Custom persistence APIs, unsupported calling conventions, unresolved
  indirect calls and exhausted trace budgets remain outside the proved scope.
- REA identified the binary, but its deep native provider was not configured.
  Verification therefore used the local decoder and official source; no provider
  installation or configuration change was needed.
- Final real-binary verification passed all 44 assertions in
  `build/unseen-behavior-test/validation.txt`. Each of the four exact feature
  queries ranks the named write at `0x40C590` first. Each Python explanation
  retains only its relevant `input_value_1`, with an instruction-origin comment,
  followed by the setting name, new value and actual API call. The broad `Show`
  query retains separate settings at the shared writer; registry reads are
  excluded. PopCap's Zen Ball addition remains first at `0x46F407`.
- Release x64 and embedded-helper verification passed in
  `build/unseen-behavior-build.log`. Final application SHA256:
  `F64630B68858CDADECB2D8C8F5C8D84B534A8877A595DEEC15114851DBBD02A9`.
  Focused behavior-search, named-write and analysis-worker tests pass. The full
  production UI regression passed with zero failures, including live scrolling
  and live patch restoration, in `build/unseen-behavior-ui-test.log`. All 133
  production-object snapshots match the final build. Compact/desktop named-write
  captures were visually reviewed; the test manifest validates 154 declarations.
- Verified the final native app route: open `7zFM.exe`, press Ctrl+Shift+B,
  type **Single Click**, then press Enter. It opens **Writes a saved setting:
  SingleClick**, shows the focused Python explanation, and selects the exact
  `0x40C590` API call in Python and Assembly. **Why this result?** exposes the
  name-carrying helper path and remaining ownership/coverage limits. The app is
  left open on this result. This is static evidence of the write operation;
  execution and successful persistence were not observed.

## Readable names in the actual pseudocode

- The ordinary decompiler receives documented call contracts from the binary's
  exact DLL-qualified imports. Initial Windows x64 coverage includes
  `ADVAPI32!RegSetValueExA/W`, `ADVAPI32!RegQueryValueExA/W`,
  `KERNEL32!ReadFile` and `KERNEL32!WriteFile`. Display names, analyst function
  renames and matching text alone do not establish a contract.
- Parameter roles and widths follow the documented
  [registry write](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regsetvalueexw),
  [registry read](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryvalueexw),
  [file read](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-readfile)
  and [file write](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-writefile)
  interfaces. The result is ordinary source-mapped C/Python, including complete
  call arity, meaningful argument/result names and explicit unavailable inputs.
- Shared function bodies stay independent of the feature search. The setting
  name passed into a generic save function is a parameter; a selected caller's
  `SingleClick` literal stays in the separate behavior explanation. No feature
  name or binary address is hardcoded into ordinary pseudocode generation.
- Names now appear in the actual assignments, calls and returns. Known API roles
  include `registry_key`, `setting_name`, `value_data_address`, `value_size` and
  `status`. Unknown inputs retain an explicit `unknown_argument(...)`; other
  generated storage uses `argument_rcx`, `stack_pointer` and `value_N` where a
  semantic role is not proved. Authored Types names take precedence.
- In functions with supported contracts, escaped stack buffers retain sized
  `write_uN` operations, and reads after a call reload the current bytes with
  `read_uN`. Narrow values retain their masks; unsupported stack updates remain
  explicit assembly. These helpers describe memory operations in pseudocode and
  are not a standalone Python runtime.
- Unsupported imports, architectures and unresolved indirect calls keep their
  normal decompiler fallback. Generated roles are explanatory names, rather than
  recovered original source names, and do not imply observed execution or success.

### Verification of actual Python names — 2026-10-14

- The frozen-source probe passed 121 assertions against the installed 7-Zip
  image. Both discovered save-helper scopes show all six named API arguments and
  `status`, with no generated `aN`/`vN` tokens. Stub execution of the true helper
  verified the handle, all arguments, returned status and exact DWORD payload
  bytes, including truncation. The interior entry leaves its missing input store
  unknown. Empty Types and null Types produce equivalent output.
- Real `ReadFile` and `WriteFile` wrappers show all five named parameters and
  reload API-written count buffers before copying them out. Their native call
  origins are `0x408B96` and `0x408D12`; the setting writer remains `0x40C590`.
  These file-wrapper checks validate emitted structure and origins, not complete
  runtime execution of the wrappers. Probe sources, outputs, maps, hashes and
  validation are in `build/unseen-behavior-test/decompiler-final/`.
- Release x64 and the embedded helper verification pass. Focused import-contract,
  cache, DataFlow, Python, line-map, temporary-name and worker suites pass. The
  final production UI suite reports zero failures with live scrolling and patch
  restoration enabled, and all 133 object snapshots match the final application.
  The manifest validates 155 declarations. Logs are `build/python-role-build-final.log`
  and `build/python-role-ui-final-test.log`; the final object/hash summary is
  `build/python-role-final-verification.json`.
- Native walkthrough verified **Ctrl+Shift+B → Single Click → Enter**, followed
  by clicking the actual Python `RegSetValueExW(...)` line. Its six argument roles
  and `return status` are visible beside the selected `0x40C590` instruction.
  The Python pane was widened to show the whole call. The updated app is left
  open there. Final executable SHA-256:
  `0C070ACF118819BD80DDBCE6F140DBB9481983F3FCC323E3442F7405E6380D7B`.

## Evidence-based function parameters and locals

- The naming pass now follows immutable incoming values and individual
  definitions through exact copies, loads and checked stack addresses. A pointer
  to a registry handle becomes `registry_key_address`; the loaded handle gets
  `registry_key`. A directly forwarded parameter can become `setting_name`, and
  argument-marshalling locals can become `value_size` or `value_data_address`.
- Pointed scalar names require documented API metadata and matching code
  evidence. For a registry DWORD write, both the type and four-byte size must be
  known before a stored input receives `value_to_write`. File output counts use
  `bytes_read` or `bytes_written`; their caller-provided destination addresses
  have distinct names. A name describes the value's role, not observed success.
- In the complete 7-Zip helper at `0x40C56C`, the header can name
  `registry_key_address`, `setting_name`, and `value_to_write`. The heuristic
  interior entry at `0x40C571` omits the payload store, so it names only the first
  two inputs. Full-width zeroing no longer invents an input argument.
- Generated input captures keep parameters separate from reused machine
  registers. Distinct values sharing a role get stable suffixes, and authored
  Types names keep priority. Ordinary 64-bit register pushes/pops and checked
  stack adjustments preserve frame evidence; unknown changes, overlaps, partial
  pointers, conflicting roles and unsupported effects retire it.
- Initial promotion is bounded to complete, acyclic, single-block Win64
  functions with supported API contracts or authored field evidence. Other
  functions keep existing conservative names. No application filename, feature
  query, target address or game profile participates in this pass. C and Python
  retain the same names, widths and instruction origins; synthetic input
  captures deliberately have no native instruction origin.
