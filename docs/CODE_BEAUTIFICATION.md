# Code and pseudocode beautification

Beautify is enabled by default in Sources and the native full, split and live
pseudocode views. JavaScript, Python and pseudo-C have language-aware spacing,
indentation and syntax colors. The checkbox selects the original layout without
retranslating or decompiling. Native full/split/live views share their setting;
Sources has its own setting.

Sources also has independent **Readable Python / Detailed Python** translation
styles. Readable defaults to familiar Python notation with fewer helpers and
temporary variables; Detailed retains the explicit JavaScript model.
[Translation simplification](READABLE_PYTHON_PSEUDOCODE.md) happens before this
whitespace-only formatting layer.

- JavaScript uses the pinned native Tree-sitter syntax tree to separate blocks,
  declarations, class members, switch cases and long argument/container lists.
  Original line breaks that may affect automatic semicolon insertion remain.
  Strings, comments, regexes, templates and JSX contents retain their bytes.
- Python uses four-space block indentation, normal operator/comma spacing,
  compact keyword/default arguments, blank lines between function definitions
  and hanging indentation for long parenthesized expressions. Existing logical
  indentation, literals, comments and continuation rules remain authoritative.
- Pseudo-C receives brace indentation, statement separation, operator spacing
  and expression wrapping. It remains pseudocode; formatting does not resolve
  unknown memory operations or change the decompiler's control flow.
- Keywords, strings, numbers, comments, operators and function calls use shared
  theme colors. A bounded scanner records byte spans once per published text;
  rendering looks up only visible rows.

The target width is 100 columns. Literal contents and comments are not reflowed,
so some lines remain longer. Generated `js_*` operations retain their meaning
and names. Formatting cannot turn the JavaScript runtime model into standalone
Python or recover names removed by minification.

## Source ownership and performance

The formatters change only whitespace between copied spans. Both coordinate
directions, plus the original line/byte for every formatted row, are retained.
Sources keeps its original text and translator result intact. Function jumps,
searches, clicked rows and the formatted/raw switch resolve through those maps.
Copy original returns exact stored bytes; Copy source/Python and row copying
return the active display text.

Native pseudocode keeps the original pseudo-C cache intact, transforms a display
copy and maps every displayed row through the original `SourceOrigin`. A valid
instruction origin at VA zero stays valid, inserted blank rows are synthetic,
and decompiler completeness/diagnostics remain unchanged. Language/layout
changes reformat retained text; scrolling does not rerun formatting or scanning.

Sources performs translation, formatting, indexing and scanning on its joined,
cancellable worker. Formatters default to 64 MiB input, 96 MiB output and two
million output rows. The JavaScript formatter also caps syntax nodes at four
million and nesting at 1,024. The package reader and translator retain their
separate lower admission limits. Limit/cancellation failures discard partial
formatting. A formatting failure displays raw text with its reason. The color
scanner accepts 96 MiB and four million spans; any unscanned suffix stays plain.

No target code is executed, and no scripting API is introduced.

## Verification

Focused tests cover spacing, indentation, multiline literals, escaped strings,
UTF-8/CRLF/CR/JavaScript Unicode separators, syntax coloring, exact source spans,
idempotence, cancellation and bounds. Independent parsing checks verify that
formatted code has the same structure as its input.

The installed Discord 1.0.9261 ASAR was retested through the production demo:

| File | Formatted JavaScript lines | Formatted Python lines | Indexed functions |
| --- | ---: | ---: | ---: |
| `bundle.js` | 88,589 | 426,142 | 10,223 |
| `splashScreenPreload.js` | 289 | 1,266 | 36 |

All 657,077 JavaScript tokens, including comments and literal bytes, match an
independent Babel parse before and after formatting. Both JavaScript ASTs are
unchanged; 651,581 exact copied spans and line maps verify. Both complete Python
ASTs are unchanged and compile, and all 10,259 formatted definition ranges
resolve correctly. Five authored syntax fixtures also pass JavaScript AST/token
equality and repeated-format idempotence. These are presentation checks, not a
claim that the generated helpers implement the entire Discord runtime.

Reproduce with:

```powershell
tests/run_core_tests.ps1 code_beautifier_test
tests/run_core_tests.ps1 javascript_beautifier_test
tests/run_core_tests.ps1 code_syntax_highlight_test
tests/run_javascript_demo.ps1 -OutputRoot build/beautify-demo
build/beautify-demo/javascript_demo.exe <app.asar> build/discord-python-beautified/generated
py -3 tests/inspect_beautified_python.py build/discord-python-beautified/generated
node tests/inspect_javascript_beautifier.cjs <babel-parser-module> <original.js> <formatted.js> <report.json>
```

The JavaScript unit-test executable can export a `.map.json` beside a formatted
file for independent span verification. Demo reports include formatted file paths
and exact definition ranges alongside the untouched originals and raw outputs.
Local Discord evidence is under `build/discord-python-beautified/` and
`build/javascript-beautified-verification/`.

The final Release x64 build and embedded helper verification passed. The
production Sources/feature suite passed with all 140 final objects and zero
failures, including toggle/copy/navigation checks beyond 220,000 rows. Four
Light/Midnight desktop/compact captures were reviewed. A targeted production
native fixture passed wrapped VA-zero mappings, unchanged caches/diagnostics,
LIVE presentation reuse and stale-context retirement. Logs are
`build/beautify-release-final.log`, `build/source-beautify-ui-final/app-objects/`
and `build/beautify-native-ui/app-objects/`.
