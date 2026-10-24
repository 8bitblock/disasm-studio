# Investigation learning workflows

DisasmStudio now connects its existing analysis and debugger tools around a
question, supporting evidence and an explicit verification step.

## Getting started

- Binary View **Overview > Choose an investigation goal** offers paths for a
  message, the selected function, a changing value and network behavior. Each
  explains what to do in the existing destination and what its evidence means.
- **Try a built-in practice investigation** in the empty workspace, **Practice
  investigations** in Overview, and **Notes > Practice** open two bundled native
  x64 programs built from `tools/practice/investigation.c` with `/Od` and `/O2`.
  Opening a sample only loads it for static analysis. Running it remains an
  explicit debugger action. Five lessons progressively reveal hints for finding
  a message, following a call, predicting a branch, inspecting a loop and comparing
  optimization. Source and a reproducible build wrapper are included.
- **F1** and Binary View's **Hotkeys** drawer define VA/RVA/file offset, xrefs,
  blocks, stack frames, calling conventions, flags, and evidence terminology.
  A selected FILE address supplies the concrete VA/RVA/file-offset example.
  Prerequisites explain how to recover when a relevant action is unavailable.

## Instruction and decision explanations

- `Core/InstructionExplanation.h` uses the existing typed machine-effect lifter
  for the supported x86/x64 instructions. Copy, zero/sign extension, logical and
  arithmetic shifts, operand widths, register aliases and flag effects are
  distinguished. Unsupported effects and unknown widths stay explicit.
- Compact listing Explain retains its existing non-x86 and GameMaker paths.
  The selected-instruction inspector always exposes the full explanation even
  when Explain is off or strings, comments and notes occupy the listing row.
- A conditional branch exposes its condition and both decoded destinations. A
  bounded search of the current exact predecessor sequence can identify a local
  flag producer. Gaps, calls, control transfers, unknown effects and incomplete
  flag provenance stop the search. This is a local dependency candidate, not
  proof that every incoming path executes that producer.
- Current runtime outcomes still require the existing exact paused-session,
  thread, register and masked-byte validation. FILE bytes alone cannot predict
  the current outcome. Historical observations remain separate.

## Cortex questions and uncertainty

- Instruction, function and binary contexts are explicit. Inspector and Overview
  handoffs capture the current document/image and full decoder identity. Stale
  contexts are refused rather than rebound to a replacement image.
- Specific topics and named functions take precedence over broad `explain`
  wording. Answers include bounded clickable FILE evidence and relevant next
  actions. FILE VA zero remains a valid destination.
- Behavior findings show evidence strength and the basis for that label instead
  of heuristic accuracy percentages. Bounded analysis coverage is shown
  separately. Static interpretations explicitly say execution was not observed.

## Value origins, pseudocode and recorded changes

- Value origins retain bounded source-to-consumer edges, including register
  bit ranges, explicit zero-extension bits and separate alternatives through joins. The dependency table is not
  execution order. Memory, call, incoming-value and control-flow boundaries
  provide relevant recovery actions and explain what is still unknown.
- Selecting pseudocode shows whether its source is one surviving instruction,
  an entire basic block, or generated scaffolding. Typed instruction details
  supply machine widths. The selected line shows the actual inferred declarations
  it uses and records temporary folding, loop reconstruction, counter renaming,
  condition comments and Python display conversion when those passes change it.
  Presentation merges retain up to eight additional source locations, including
  VA zero. These are decompiler evidence, not recovered source declarations.
  The explanation scrolls independently so compact windows retain usable code panes.
- **How values were substituted** records the actual constant, copy and expression
  replacements applied to the selected line, including substitutions performed
  during temporary folding. Each record shows the original expression, replacement,
  known machine width, available defining and consuming FILE locations, and selectable
  input records. Definitions survive eliminated assignments; return values, call
  arguments, address expressions and flag-derived conditions retain their chains.
- A substitution report is available only when the emitting analysis or
  presentation pass retained those records. The general typed representations
  currently can provide exact line/value origins without the legacy substitution
  DAG; absence of that report is not evidence that no transformations occurred.
  Width-correct replacements can remain explicit expressions such as
  `(uint32_t)(0x100000001)` instead of an evaluated literal.
- Equal-value joins preserve alternative reaching definitions without choosing an
  executed predecessor. Loop-carried cycles are displayed once per static record.
  Python lines retain the corresponding expression evidence, including separately
  lowered loop conditions and steps. These are decompiler transformations, not
  runtime values or a claim that every source-language expression was recovered.
- Each function shares an immutable report bounded to 32,768 records, 128 parents
  per record, 4,096 bytes per text field, 4 MiB total text and 262,144 parent links.
  Storage or convergence limits produce explicit partial-evidence labels. Analysis
  result budgets count retained payloads and shared reports; the UI traverses the
  dependency graph once per selection and clips the table's visible rows.
- Propagated operands respect register slices, high-byte offsets and 32-bit
  zero extension. Stack slots with mixed write/read widths or overlapping writes
  remain conservative unknown memory values or width-specific locals when their
  full value cannot be proved.
- The worker attaches checked contiguous extents to basic-block source maps.
  Python display conversion preserves these extents. Side-by-side Assembly
  highlights the mapped block rather than claiming an individual instruction
  when attribution only supports a block. Previews remain bounded.
- Execution History shows captured register values before and after the next
  observation. Only event-owner-verified trap completion, consecutive sequence
  identities and a valid recording owner qualify as a verified debugger step.
  Interrupted intervals are labeled unknown. REP can trap per iteration and
  loading SS can defer a trap through the following instruction; a debugger
  step is not always exactly one completed machine instruction.
- Debugger TF/RF changes are excluded from register differences. No historical
  memory is invented, and the final observation does not prove its instruction
  executed. Browsing history never changes the live target.

## Investigation notebook

- **Notes > Investigations** saves a question, hypothesis, verification method
  and result, analyst verdict, and supporting FILE addresses. Existing freeform
  notes remain available. Existing bookmarks can supply evidence; evidence can
  become a bookmark or navigate to FILE Assembly.
- Records use stable IDs. Evidence retains the owning binary hash, exact 64-bit
  address and up to 16 FILE bytes. Changed bytes are visibly marked for recheck.
  An analyst verdict is never promoted into automatic analysis evidence.
- Version 7 project sidecars read both earlier version-6 additions (notebooks and scoped value aliases), preserve older versions and the existing atomic
  save/recovery workflow. Bounds are 128 records, 32 evidence addresses each,
  1,024 bytes per question and 8,192 bytes per hypothesis/verification field.
  Invalid, oversized or foreign evidence is rejected without silently truncating
  the old contents. Session-only mapped images cannot save durable notebook data.

## Verification

The verification sections below record the original `a763` feature implementation. Their test counts and build paths are historical. Current merged-source validation and installation are recorded in [the local consolidation record](LOCAL_CONSOLIDATION_2026_10_24.md).

- Focused Core regressions cover typed instruction explanations, decision
  boundaries, Cortex routing/ownership/evidence, value dependency edges,
  pseudocode map extents and Python preservation, execution interval provenance,
  notebook persistence/hostile bounds and both bundled PE samples.
- Production-object ImGui regressions cover selected-instruction explanations,
  stale evidence retirement, Cortex context handoffs, notebook/practice controls,
  pseudocode source display and execution-history interval labels.
- Build and run results are recorded in the appended `additions.md` entry. Logs
  for this work are under `build/learning-*`; screenshots use the optional
  `DS_LEARNING_CAPTURE_DIR` regression setting.
- Release x64, all 146 Core tests, the production-object static UI suite,
  feature-page UI suite, focused native execution-history recording and isolated
  startup smoke passed. The notebook persistence test also passed after the final
  embedded-NUL rejection change. Eighteen native DX11 captures were reviewed.
  Optional live scrolling and patch-restoration cases were not enabled for this
  static UI run.

## Independent goal audit

- Three subagents reviewed instruction/decision/history logic, Cortex/help/goal
  paths, and notebook/practice workflows against the original objective. The
  parent reviewed value-origin dependencies and pseudocode evidence, with a
  second subagent review of the new pseudocode metadata and queue accounting.
- Confirmed defects were corrected: accidental Cortex keyword substrings,
  selected-instruction questions expanding to binary scope, hidden-NUL bookmark
  imports creating unsaveable notebooks, and ambiguous zero-count shift wording.
  Existing readable explanations remain available when typed effects are partial.
- The audit added line-specific pseudocode evidence and bounded result-memory
  accounting for its new payloads and value-origin dependencies. These are
  static interpretations; runtime claims still require the checked session or
  recorded event provenance described above.
- Counter renaming and temporary folding now operate only on code identifiers,
  preserving strings, escaped quotes and comments. Value-origin edges retain
  and merge the precise contributing register-bit masks instead of displaying
  a whole register for a partial write or sign-bit dependency.
- Practice source and both compiler variants were rebuilt and checked against
  the embedded bytes. The branch lesson now directs the analyst to set a
  breakpoint before running the short-lived program.
- Final audit verification: Release x64/helper, all 146 Core tests, all three
  production-object UI suites, focused native execution-history recording and
  startup smoke passed with zero failures. The workbench suite explicitly
  covers the compact pseudocode panel and distant/block source mapping. Logs
  are under `build/learning-audit-*` and `build/audit-history-native-tests.log`;
  the updated history and pseudocode screenshots were visually checked.

## Substitution follow-up verification

- Three subagents implemented and independently audited the engine, source-map
  transport and presentation. Review found and fixed temporary-fold omissions,
  pushed-call consumer attribution, split Python conditional-move evidence,
  division snapshot attribution and read-width/stack-alias errors. For example,
  reading EAX from RAX = 0x100000001 now substitutes 1, not the full 64-bit value.
- Final Release x64/helper build, all 146 Core tests (zero failures), all three
  production-object UI suites and isolated startup smoke passed. Each UI suite
  linked 129 fresh application objects. Executable generated Python passed 28
  assertions across eight constant/copy functions; independent review checked
  24 adversarial cases and executed ten numerical probes.
- The production workbench fixture covers decoder-to-UI chains, parent selection,
  definition/use navigation, narrowed values, Python preservation, cache retirement
  and bounded cyclic/missing evidence. Eight captures cover C/Python, Light/Midnight
  and compact/desktop layouts; selected captures were visually checked, including
  frozen table headers and usable side-by-side code panes.
- Final logs are `build/substitution-release.log`, `build/substitution-core-tests.log`,
  `build/substitution-static-ui.log`, `build/substitution-feature-ui.log`,
  `build/substitution-workbench-ui.log`, `build/substitution-smoke.log` and
  `build/substitution-width-values-final.log`. Captures are in
  `build/substitution-captures/`; independent probes are in
  `build/review_substitution_output.log` and `build/review_substitution_eval.py`.

## Final original-goal review

- Three subagents reviewed the original objective, with additional independent
  checks of value origins, pseudocode and register observation ownership.
- Cortex now requests missing function context for explicit local questions.
  Packer, anti-debug and Java capability findings remain qualified static leads.
  Overview's function action preserves the Pseudocode destination in history.
- The new Overview regression exposed a null dereference when an activation
  reached the disabled function action. The handler now rechecks the actual
  prerequisite before navigation; the regression retains that unavailable case.
- Register comparisons use authoritative capture revisions, exact target/session/
  thread/bitness ownership and capture validity. A new capture can advance at the
  same RIP; ordinary snapshot and stack reads cannot advance it. Failed captures
  or unverified write readbacks withdraw comparison authority. Refused Run To
  actions preserve the displayed thread owner.
- All register surfaces show before/after values with unknown-interval wording;
  Execution History alone supplies verified recorded-step provenance. Tooltips
  wrap within narrow views. WOW64 widths and TF/RF filtering remain explicit.
- Reverse pseudocode synchronization now includes instructions inside block-level
  mappings. Replacing decompilation content clears stale hover locations and
  evidence as well as substitution caches.

| Original objective | Review and regression evidence |
| --- | --- |
| Accurate, always-accessible Explain and entire decisions | Typed explanation tests and production selected-instruction/decision fixtures; runtime claims retain checked ownership. |
| Specific Cortex questions, context and uncertainty | Core routing tests and production composer tests cover missing local context, FILE VA zero, qualified leads and clickable evidence. |
| Four starting paths and contextual recovery | Production Overview button and glossary fixtures exercise each path, the Pseudocode/history handoff and disabled prerequisites. |
| Readable value origins | Independent review and fresh value-origin tests cover alternative dependencies, register-bit masks and explicit call/memory boundaries. |
| Register changes and Execution History | Pure observation tests, native same-RIP/write/capture-failure tests and real register hover controls cover before/after values and interval authority. |
| Pseudocode assembly/types/transformation evidence | Source-map and substitution tests plus production rendering cover per-expression records, block highlighting, Python preservation and stale-state retirement. |
| Built-in source-backed practice | Both compiler variants were rebuilt, matched byte-for-byte to embedded samples and executed; displayed source matches the source file. |
| Evidence-backed notebook | Independent persistence/ownership review and fresh notebook tests cover records, FILE evidence, hints and hostile bounds. |

- Final verification passed: Release x64/helper, all 146 Core tests (zero failures
  or unrun selected tests), all three production-object UI suites, focused native
  execution-history/observation tests and isolated startup smoke. Each UI suite
  linked 129 fresh production objects. The static suite passed both unavailable
  Overview activation regressions after the crash fix.
- Native captures were reviewed for narrow register tooltips, compact and desktop
  pseudocode evidence, decision uncertainty, notebook and practice layouts. The
  optional live-scroll/patch-restoration scenarios and unrelated live suites were
  not enabled; native history and checked register observations were exercised.
- Final logs: `build/final-goal-release-complete.log`,
  `build/final-goal-core-tests.log`, `build/final-goal-static-complete.log`,
  `build/final-goal-feature-complete.log`, `build/final-goal-workbench-complete.log`,
  `build/final-goal-review/history-native-validity.log` and
  `build/final-goal-smoke-complete.log`. Captures are in
  `build/final-goal-captures/`. No further confirmed original-goal gaps remain
  within the bounded analysis and explicitly qualified runtime scope above.
