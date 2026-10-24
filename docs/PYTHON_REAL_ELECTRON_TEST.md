# Real Electron app: Discord to Python pseudocode

Tested the user-selected, installed **Discord 1.0.9261 stable x64** package on
2026-10-12 using the production `LoadSourcePackage`, `ReadSourceEntry`, and
`TranslateJavaScriptToPython` pipeline. Discord was not launched and no account
profile data was read. The first run exposed size/syntax limitations; the follow-up
implemented native bundled-source translation and tested the same package again.

The latest [Readable Python view](READABLE_PYTHON_PSEUDOCODE.md) uses normal Python
operators, direct calls, simpler loops and readable function names. It translates
both complete shipped files before selecting comparison ranges. Its approximated
JavaScript semantics are labelled in Sources and in the comparison; Detailed
remains selectable. New output and evidence are under
`build/discord-python-readable/`.

## Target identity

The later [beautification retest](CODE_BEAUTIFICATION.md) also formats both full
files into readable JavaScript and Python without changing either language's
parsed structure. Formatted comparisons and exact function ranges are under
`build/discord-python-beautified/`; raw outputs below remain unchanged.

- ASAR: `C:/Users/Oliver/AppData/Local/Discord/app-1.0.9261/resources/app.asar`
- ASAR SHA256: `535bcb3de917fa65289519e399ea82ab93d9e4df35f7b437ae8433e5ca9d39ca`
- Shipped `build_info.json`: version `1.0.9261`, release channel `stable`.
- Package name: `discord`; entry point: `bundle.js`.
- Static REA evidence: `ev_7b2cbf140324c86825c1224b8dfd411004d7aab00c6c139f848c65f4b81ae9c5`.

## Full-bundle retest after the fixes

The same production package reader and translator now accept both complete
JavaScript members using default limits. The native Tree-sitter path translates
the full file, including bundler wrappers, arrows, class/object methods and
module initialization. No function was selected or removed before translation.

| Entry | Original bytes | Indexed functions | Notices | Result |
| --- | ---: | ---: | ---: | --- |
| `bundle.js` | 3,064,091 | 10,223 | 0 | Complete syntactic translation; Python parses and compiles. |
| `splashScreenPreload.js` | 9,289 | 36 | 0 | Complete syntactic translation; Python parses and compiles. |

The final main output contains 84,101 lines / 9,143,489 UTF-8 bytes; the preload
contains 291 lines / 26,961 bytes. Output hashes and exact source maps are stored
in `verification.json` and the full export report.

The independent Babel inventory agrees with **every exact function byte range**,
including 3,530 arrows, 2,763 function expressions, 1,330 function declarations,
1,392 public class methods, 16 private class methods and 1,192 object methods in
the main bundle. Originals match ASAR bytes and stored SHA256 metadata. All
generated line/byte maps and function navigation ranges validate; no unsupported
node or opaque raw-JavaScript fallback remains in these outputs.

The comparison now displays exact source slices beside the corresponding
unchanged ranges from this **full-file generated output**, rather than translating
isolated excerpts separately. It includes the earlier five examples, which now
all appear without translation notices. Minified names remain as shipped.

This is full **syntax coverage**, not a runnable Python port of Discord.
JavaScript runtime operations are explicit `js_*` pseudocode; their execution
model is not bundled. Native addons, remotely loaded code and other installation
files remain outside the two-file test. See the
[helper contract and runtime limits](JAVASCRIPT_PSEUDOCODE_CONTRACT.md).

Retest artifacts are under `build/discord-python-full/`:

- `generated/report.json`, `generated/original/`, `generated/python/`: full
  original and generated files, exact function indexes and source maps.
- `verification.json`: independent hashes, function inventory, Python
  parse/compile and source-map results.
- `full-function-behavior.json`: 110 passing Node/Python cases using the exact
  generated `buildSentryDSN` and `repeatChar` bodies from the full output, with
  hash-pinned original slices and narrow primitive helpers. No module
  initialization runs and no function body is rewritten for this check.
- `comparison-provenance.json`: the nine displayed original/output ranges.
- `startup-smoke.json`: isolated-profile DisasmStudio startup with this ASAR.
- The independent inventory is retained at
  `build/discord-python-demo/full-syntax-inventory.json`.

Reproduce the full-file check after `tests/run_javascript_demo.ps1`:

```powershell
build/javascript-demo/javascript_demo.exe `
  'C:/Users/Oliver/AppData/Local/Discord/app-1.0.9261/resources/app.asar' `
  'build/discord-python-full/generated'

py -3 tests/js_full_bundle_coverage.py build/discord-python-full/generated `
  --source 'C:/Users/Oliver/AppData/Local/Discord/app-1.0.9261/resources/app.asar' `
  --inventory build/discord-python-demo/full-syntax-inventory.json `
  --output build/discord-python-full/verification.json

py -3 tests/execute_full_discord_functions.py build/discord-python-full `
  --output build/discord-python-full/full-function-behavior.json
```

`tests/js_full_bundle_inventory.cjs` creates an independent inventory with an
explicit local `@babel/parser` module, output path, original-source directory and
entry names. It parses source inertly and never starts the app. The check uses
the exact archived build above; a Discord update requires a new inventory.

Additional checks passed: four focused Core suites (package, source, parser and
bindings), 65 independently inventoried authored functions, 27 native binding
output assertions, the compact translator's existing behavior harness, and
104 Node/Python cases across 19 authored native-AST functions. The Release x64
build and resource verification pass. The production Sources UI test passes
with a source over 2 MiB and over 220,000 generated rows, full clipboard copying,
exact same-line function navigation, far-tail rendering and request cancellation.
These behavioral checks have explicit, limited helper domains; they do not
establish whole-application equivalence.

## Initial whole-file results (before the fixes)

All readable JavaScript entries in this archive were submitted to the production
translator, using its default limits. These are genuine shipped bundles, not the
authored Electron fixture from the earlier implementation test.

| Entry | Original bytes | Actual result |
| --- | ---: | --- |
| `bundle.js` | 3,064,091 | Refused before translation: exceeds the 2 MiB source limit. |
| `splashScreenPreload.js` | 9,289 | Incomplete: bundled arrow/function wrappers unsupported; four notices. |

Both original exports independently match their ASAR members byte for byte and
match the archive's stored member SHA256 metadata. Generated output parses as
Python and its source maps and diagnostics are internally consistent. This is
**not successful whole-file translation**: comments describing unsupported input
also parse as Python. Native modules, remotely loaded code and the rest of the
Discord installation are outside this test's scope.

## Initial isolated function excerpts (before the fixes)

Five named function declarations were selected using inert Babel AST parsing.
Each excerpt preserves every original byte, including the shipped minified
format. The production translator was then run separately on each excerpt.
Their surrounding module bindings and bundler bootstrap are excluded.

| Function | Original bytes | Translation notices | Result |
| --- | ---: | ---: | --- |
| `buildSentryDSN` | 90 | 0 | String concatenation translated with `js_add`. |
| `repeatChar` | 85 | 0 | String assignment and counted loop translated. Bundled dependency attribution is unverified. |
| `extractUrlFromArgs` | 443 | 1 | Conditions and loop retained; template declaration unsupported, leaving `protocolPrefix` unresolved. |
| `getUpdaterPlatformName` | 133 | 1 | `switch` unsupported; body remains comments. |
| `versionNewer` | 145 | 2 | Comma/postincrement and `void` conditions unsupported; output is incomplete and must not be executed. |

The side-by-side comparison uses these exact originals and untouched generated
Python, plus clearly labelled 480-character original previews for the whole-file
tests. Full originals remain in the local generated directory. Five excerpts are
examples, not a random sample or a percentage estimate of application coverage.

`buildSentryDSN` and `repeatChar` also passed **110 JavaScript/Python comparisons**
(14 and 96 respectively). Their reviewed, hash-pinned originals ran in Node;
the generated Python ran with three narrow test helpers for string concatenation,
numeric comparison and increment. Inputs cover strings, Unicode, selected
primitive coercions and small loop bounds. This validates only those inputs and
those two isolated functions. The helpers are not a shipped JavaScript runtime.
The three incomplete excerpts were not executed.

## Baseline evidence and reproduction

Local results are under `build/discord-python-demo/`:

- `generated/report.json`, `generated/original/`, `generated/python/`: complete
  whole-file inputs, generated outputs, function indexes, diagnostics and maps.
- `verification.json`: independent whole-file byte/hash, Python syntax and
  source-map checks.
- `excerpts/provenance.json`: exact function byte ranges, UTF-16 ranges,
  absolute ASAR offsets, original source lines and SHA256 hashes.
- `excerpt-results/<function>/`: unchanged per-function input/output and report.
- `excerpt-verification.json`: independent exact ASAR slice/offset/line checks
  and per-excerpt output validation.
- `behavior-comparison.json`: the 110 bounded differential test results.
- `rea-evidence.json`: canonical static application evidence; no runtime claims.

Build the production demo using `tests/run_javascript_demo.ps1`, then run:

```powershell
build/javascript-demo/javascript_demo.exe `
  'C:/Users/Oliver/AppData/Local/Discord/app-1.0.9261/resources/app.asar' `
  'build/discord-python-demo/generated'

py -3 tests/inspect_real_electron_demo.py `
  build/discord-python-demo/generated `
  --source 'C:/Users/Oliver/AppData/Local/Discord/app-1.0.9261/resources/app.asar' `
  --output build/discord-python-demo/verification.json

py -3 tests/inspect_real_electron_demo.py `
  build/discord-python-demo/excerpt-results `
  --source 'C:/Users/Oliver/AppData/Local/Discord/app-1.0.9261/resources/app.asar' `
  --provenance build/discord-python-demo/excerpts/provenance.json `
  --output build/discord-python-demo/excerpt-verification.json

py -3 tests/execute_real_electron_excerpts.py build/discord-python-demo
```

The verifier requires an explicitly selected source; it never follows an
untrusted report's source path automatically. It rejects changed originals,
invalid Python, invalid maps, inconsistent completeness, invalid function
indexes and escaping export paths. It can also check loose JavaScript files and
unpacked source directories. Discord updates can change every byte and offset;
the hashes above identify this particular tested build.
