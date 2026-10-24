# JavaScript and Electron sources

The **Sources** workspace opens application source independently of the native
binary documents. Use **File > Open JavaScript / Electron...** or search for that
command with **Ctrl+K**. Ordinary **Open Binary** and command-line opening also
route supported source extensions to Sources.

Open any of the following:

- `.js`, `.mjs`, `.cjs` or `.jsx`: inspect the original and Python-style pseudocode.
- `app.asar`: browse the Electron archive and its declared `package.json` entry.
- `package.json`: inspect the surrounding unpacked application directory.
- An Electron `.exe` through the Sources command: look beside it for
  `resources/app.asar`, `resources/app/package.json`, or `app.asar`.
- TypeScript, JSON, HTML and CSS: inspect the stored source. These formats do not
  receive JavaScript-to-Python translation.

When an Electron wrapper is detected in Binary View, **Open app sources** makes
the same handoff. The Sources page also offers that action for the active on-disk
binary. Missing packages produce an explicit error. Opening a source package
does not change the native document, its dirty metadata, decoder, navigation or
debugger ownership.

## Reading the code

**Readable Python** is the default Python view. It uses familiar function names,
operators, calls, containers and simpler control flow with fewer generated
temporary variables. **Detailed Python** retains the explicit JavaScript
operations used by the original translator. Both views are generated from the
same stored source, keep exact function/source navigation and are cached on the
worker so switching is immediate. Copy Python copies the active view.

Readable Python is an approximation for reading. Python and JavaScript differ
in coercion, truthiness, equality, number behavior and their object/runtime
models; ordinary-looking Python does not make the application a runnable Python
port. Operations requiring more explanation, including optional chains,
nullish selection and complex control flow, remain explicit. See
[readable Python](READABLE_PYTHON_PSEUDOCODE.md) for scope and verification.

The file navigator filters package-relative names. The package's entry can be
opened directly; the function selector, text search and line control navigate
the selected file. Choose Original, Python, or Side by side. Clicking generated
code follows its exact original byte position, including multiple functions on
one minified line. The function selector is filtered and clipped; searches and
line jumps work in both representations. Long source lines are visually divided
into bounded rows, marked `+`, while preserving their original line number.
**Beautify** is enabled by default. JavaScript receives block indentation and
readable spacing; Python receives four-space indentation, expression wrapping
and spacing between functions. Both panes use theme-aware syntax colors. Switch
Beautify off to see the unformatted text without losing the selected source
location. Search, displayed line jumps and copying use the selected layout.
Copy original always returns the complete stored UTF-8 source, including its
exact newlines. Copy source and Copy Python return their displayed text.
Formatting preserves tokens and maps inserted/wrapped lines back to original
bytes. See [code beautification](CODE_BEAUTIFICATION.md) for bounds and checks.

Small inputs retain the compact source-subset translator when it can complete
the file. Larger or more complex inputs use a pinned native Tree-sitter parser
and AST translator. This path covers bundled functions and callbacks, arrows,
classes and private members, destructuring, object/array spreads, template
interpolation and tagged templates, regex literals, optional chains, nullish and
logical expressions, switch fallthrough, exceptions, labeled loop control,
generators, async operations and module declarations. The direct assignment
requested by the user is retained:

```javascript
const stringsss = "this is some text";
```

```python
stringsss = "this is some text"
```

JavaScript has different coercion, property-access, truthiness, numeric and
runtime rules from Python. Generated `js_*` operations describe these semantics;
they are pseudocode helpers, not an installed runtime or scripting API. A
complete syntactic translation does not mean standalone executable Python.
The native path indexes every function body separately and emits a function
creation operation at its source site. Stable lexical identities distinguish
shadowed bindings; repeated uninitialized `var` declarations retain prior values,
and const/import writes remain explicit checked-reference operations. The
`js_*` contract includes coercion, lazy operands, reference identity, method
receivers, closure environments, classes, promises and exception completion.
These operations are descriptions, not executable implementations. Hoisting,
temporal dead zones, per-iteration environments and closure activation still
require a JavaScript execution model; plain Python variable assignments do not
implement that model. See [the helper contract](JAVASCRIPT_PSEUDOCODE_CONTRACT.md).
Unknown AST nodes receive explicit diagnostics and make the result incomplete.
Malformed syntax, cancellation or exhausted budgets retire partial output.
The original source is always authoritative.

This feature does not recover lost source from V8 cached bytecode, native Node
addons, encrypted packages or arbitrary compiled languages. It does not recover
original identifiers from minified/obfuscated JavaScript or apply source maps.
Electron ASAR links and external `.asar.unpacked` entries remain visible with
their limitations. JavaScript source debugging, package editing and execution
are outside this static inspector.

## Ownership and bounds

One joined worker owns the current source request. Package loading, range reads,
translation, formatting, syntax-color scanning and display-row construction run
off the render thread. New
requests cancel older generations and only the current result is published.
The reader holds stable read handles, checks file identity/size/time before
reading entries, checks 64-bit archive ranges, and refuses escaping paths and
directory junctions. No source is evaluated or extracted by the application.

Limits are explicit: 8 MiB ASAR header, 50,000 inventory entries/nodes, 64
directory levels and 16 MiB per readable UTF-8 source. The translator now admits
16 MiB of source, 4,000,000 syntax nodes, 1,000,000 output lines, 64 MiB of output
and 512 nesting levels. Parsing has a 30-second deadline and cancellation;
the syntax-node cap is checked after parsing and is not a peak-memory bound.
The worker indexes every accepted source/output row, and the viewer pages those
rows in groups of 65,536 to avoid float scroll precision loss. The old 200,000-row
display truncation is removed. Limit hits are reported; source copy retains the
complete successfully read file even when translation is bounded.
ASAR integrity hashes are not verified and are not treated as an authenticity
claim.

## Reproducing the checks

```powershell
tests/run_core_tests.ps1 javascript_package_test
tests/run_core_tests.ps1 javascript_source_test
tests/run_core_tests.ps1 javascript_syntax_test
tests/run_core_tests.ps1 javascript_bindings_test
tests/run_core_tests.ps1 javascript_readable_test
tests/run_core_tests.ps1 javascript_beautifier_test
tests/run_core_tests.ps1 code_beautifier_test
tests/run_core_tests.ps1 code_syntax_highlight_test
tests/run_javascript_demo.ps1
py -3 tests/js_bundled_behavior_execution_test.py build/javascript-demo/javascript_demo.exe
```

The demo builds the authored nine-file Electron fixture into a real ASAR and
runs the production reader and translator. It writes six JavaScript originals,
their generated Python, formatted source/Python, diagnostics and line maps under
`build/javascript-demo/generated`. The checker compares every original byte,
parses generated Python syntax, checks unchanged formatted Python ASTs and
validates source maps. It does not claim
behavioral equivalence for unsupported code.

`tests/javascript_source_execution_test.py <javascript_source_test.exe>` also
executes the fixed generated fixture with explicitly scoped test helper stubs.
It checks strings, equality/truthiness, short-circuit evaluation, loop steps,
shadowed variables, undefined values, exported bindings and getter/argument/RHS
order. These helpers are test oracles, not a JavaScript runtime shipped in the app.

The archive was also independently listed/extracted with the official
`@electron/asar` reader, with all nine files matching. See
[`tests/fixtures/JAVASCRIPT_APP.md`](../tests/fixtures/JAVASCRIPT_APP.md).
The production-object feature test covers the Sources worker and UI, copying,
file/package switching, cancellation, errors, compact/desktop layouts,
Light/Midnight themes, and unchanged native/debugger ownership.

Implementation: `Core/JavaScriptPackage`, `Core/JavaScriptSource`,
`Core/JavaScriptAst`, `Core/JavaScriptSyntax`, `Core/JavaScriptBindings`,
`Tabs/SourcesTab`, and the App source-opening routes. Existing native decompiler
and Python source maps continue through their original pipeline.

The [real Discord test](PYTHON_REAL_ELECTRON_TEST.md) records the initial failures
and the subsequent successful full-file syntax translation: every one of the
10,223 main-bundle functions and 36 preload functions is retained, with exact
independent source ranges, valid Python syntax and zero translation notices.

- Final Release x64 build and embedded helper verification passed.
- Both Core suites and the fixed Python AST/behavior harness passed.
- Six archived JavaScript comparisons passed byte, syntax and source-map checks,
  including sixteen indexed functions and complete translations.
- Production feature and release-workbench UI suites passed with zero failures;
  four Light/Midnight desktop/compact captures were visually reviewed.
- The release application passed an isolated-profile startup with `app.asar` as
  its command-line target. Electron itself was not launched.
