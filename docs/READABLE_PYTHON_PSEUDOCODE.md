# Readable Python pseudocode

Sources defaults to **Readable Python**. Use its selector to switch to
**Detailed Python**, which retains the existing explicit JavaScript helper
operations. Beautify remains an independent spacing/indentation control for
either style. Copy Python, searches, displayed line jumps and function selection
operate on the selected style.

Readable translation works from the native JavaScript syntax tree, rather than
renaming helpers or editing string contents. Function definitions have readable,
unique names. Common arithmetic/comparison/logical expressions use Python
operators, ordinary property/index/call expressions use familiar notation, and
simple list/dictionary values use Python container syntax. Synthetic default
arguments and trailing returns are reduced. Complicated reference operations
retain explicit helpers.

Simple counted `let` loops use `range` when the counter changes by one, the bound
is a literal or stable parameter, and the body has no conflicting writes or
control flow. Other simple loops use `while` without first-iteration temporaries.
Loops with `continue`, labels, nested functions or `try` retain explicit control
handling. Literal switches whose cases terminate use Python 3.10+ `match`/`case`; fallthrough
and computed cases retain the detailed control structure. Nested functions keep
their explicit environment binding, with readable body names.

This is Python-style pseudocode for understanding the source. The arithmetic,
truthiness, equality, property and function-call notation approximates
JavaScript behavior; it does not implement JavaScript's runtime, automatic
coercions, missing arguments or closure activation. Original method names remain
when replacing them with a Python method could mislead (for example, JavaScript
`indexOf` returns -1 where Python `index` raises). Detailed Python retains the
[explicit runtime contract](JAVASCRIPT_PSEUDOCODE_CONTRACT.md).

Both modes keep the original file authoritative and retain each function's
source bytes and Python definition range. The worker builds independent raw and
beautified row/source maps and syntax spans for both styles. Style switches
preserve the selected JavaScript byte, including separate functions on one
minified line. Package replacement and cancellation retire both cached views.
No translation or whole-file formatting occurs during a style switch.

The Core API's `JavaScriptSourceOptions.pythonStyle` defaults to `Detailed` for
existing callers. Sources chooses `Readable` explicitly. The demo exports both
styles: existing `python/` and report fields remain detailed, with
`readable/python/`, `formatted/readable/` and `readable*` fields added. Each result
records its style and presentation notes separately from unsupported-syntax
diagnostics and completeness. Completeness means syntax coverage in both modes,
not runtime equivalence.

The output keeps some `js_` helpers intentionally: nullish/optional operations,
loose equality, templates, complex references and updates, spreads that require
runtime behavior, and function environments. Renaming these helpers alone would
hide rather than simplify the operation. Temporary values remain when switch
fallthrough or loop control needs them.

## Reproducing checks

```powershell
tests/run_core_tests.ps1 javascript_readable_test
tests/run_javascript_demo.ps1 -OutputRoot build/readable-demo
build/readable-demo/javascript_demo.exe <app.asar> build/discord-python-readable/generated
```

`tests/javascript_readable_execution_test.py` verifies generated syntax, maps,
function ranges, helper/temporary counts and scoped behavior cases. It never
executes a complete application module. Existing detailed-mode tests continue
to cover the explicit-helper contract.

## Verified Discord result — 2026-10-12

The installed Discord 1.0.9261 ASAR was re-exported in both modes. Both original
file hashes and raw Detailed hashes match the preceding full-bundle verification.
All 10,259 function byte ranges match the independent Babel inventory, with zero
unsupported nodes or translation notices. Raw and formatted Readable outputs
parse and compile; formatting preserves the Python AST and function navigation.

| File | Functions | Helper calls: Detailed → Readable | Generated temporaries: Detailed → Readable |
| --- | ---: | ---: | ---: |
| `bundle.js` | 10,223 | 189,368 → 77,868 | 921 → 496 |
| `splashScreenPreload.js` | 36 | 492 → 217 | 5 → 3 |

Combined, helper calls fell about 59% and generated temporaries about 46%.
Counts come from Python AST call/name nodes, excluding literals, comments and
user-bound `js_` identifiers. No rename-only helper reduction is counted.

The readable regression harness passes 138 authored ordinary-input cases and
35 order/lazy/receiver/recursion probes. It deliberately records three differences
for empty container truthiness and boolean/number equality. The exact generated
Discord `buildSentryDSN` and `repeatChar` bodies also pass 50 bounded string/integer
cases against their hash-pinned JavaScript sources. These tests neither run module
initialization nor imply general JavaScript equivalence.

`build/discord-python-readable/verification.json` records the combined checks;
`comparison-provenance.json` records seven displayed source/output ranges. Run the
full checker with `--generated build/discord-python-readable/generated
--inventory build/discord-python-full/full-syntax-inventory.json --execute-reviewed`.
The reviewed-execution option accepts only the two fixed, hash-pinned pure
functions, not arbitrary application source.

The final Release x64 build/resource verification and production Sources suite
pass with zero failures (`build/readable-python-release-final.log` and
`build/source-readable-ui-release-final/app-objects/run.log`). Both styles retain
navigation/copy behavior above 220,000 rows; four Light/Midnight desktop/compact
captures and the comparison's desktop/mobile layouts were reviewed.
