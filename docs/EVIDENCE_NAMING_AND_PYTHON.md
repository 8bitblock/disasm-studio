# Evidence-based naming and Python pseudocode

## Using it

- Open Binary View, select a function, and choose Pseudocode (or Decompiler).
- Select Python and keep Evidence checked to explain modeled memory accesses, fixed-width conversions, unresolved native instructions, and branch placeholders alongside the pseudocode.
- Expand Behavior evidence to see the inferred role, its confidence and reasoning, the number of decoded instructions, and the observed calls, strings, return uses and stored operations. Select a source address to open the supporting instruction in FILE Assembly; Back returns to the prior representation.
- Guess collects naming evidence during analysis of anonymous functions. Observations remain available when no useful name can be inferred. Exported/symbol names and analyst renames retain priority.

## Evidence contract

- Confidence is a qualitative inference label, not a measured probability or proof that the behavior executed. A static call or string reference does not establish the program's intent, an accepted value, or an object field's meaning.
- Each observation carries an explicit-validity instruction address and optional related address (call target, string, or producing call). Address zero remains a valid source. Pure evidence inputs without source addresses never invent them.
- Reports retain at most 32 observations with bounded 192-byte display text, escaping control characters. Both partial body coverage and omitted observations are visible. Scattered or truncated function ownership suppresses claims requiring a complete body.
- Evidence is ephemeral analysis state. Function publication, image changes, reanalysis and overrides retire or replace it; it is never saved as an analyst rename. Cache schema 8 and resident-capacity accounting include the report.
- Evidence in Python is generated only for recognized emitted constructs, excluding quoted strings and comments. It describes memory access, integer conversion or unresolved flow without inventing argument roles or business meanings. Analyst comments and source origins survive.
- The worker and LRU retain pseudo-C. Evidence and language switches re-render the cached result; pseudo-C emission remains unchanged. Python is readable pseudocode: `mem`, `sN`/`uN`, `asm`, `goto_label` and `indirect_jump` still require their modeled semantics.

## Changes and verification

- Added structured naming provenance through FunctionNamer, AnalysisJobs, AnalysisService and Binary View.
- Added the shared Evidence control and compact expandable behavior table to both static pseudocode presentations.
- Fixed Python trailing-comment parsing so comment delimiters inside string literals cannot be mistaken for comments; consecutive trailing comments retain their text.
- Added naming/pipeline, Python, cache-capacity and production UI regressions, including address zero, uncertainty, bounded observations, authoritative names, stale analysis, instant presentation switches and source-map preservation.
- Verification logs and native UI captures are retained under `build/evidence-naming/`. Final results are recorded in `additions.md`.

## Final verification (2026-10-13)

- Release x64 and embedded-helper resource verification: passed (`build/evidence-naming/build-final.log`).
- Core: `function_namer_test`, `function_namer_pipeline_test`, `decompiler_python_test`, `decompiler_linemap_test`, and `analysis_service_test` passed.
- Generated Python parsed and executed against synthetic memory/operation fixtures. Evidence enabled/disabled produced identical ASTs (`build/evidence-naming/python-evidence-check.log`; repeat using `tests/decompiler_python_evidence_check.py <compiled-decompiler_python_test.exe>`).
- Production static-listing/UI suite: zero failures (`build/evidence-naming/ui-final.log`); all 129 snapshotted production objects match the final build. Optional live scrolling and live patch-restoration cases were not enabled.
- Isolated startup smoke passed (`build/evidence-naming/smoke-final.log`). Four native Light/Midnight compact/desktop evidence captures were visually reviewed (`build/evidence-naming/captures-final/`).
