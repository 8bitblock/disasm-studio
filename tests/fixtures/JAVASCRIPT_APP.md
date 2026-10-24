# Authored JavaScript / Electron fixture

`javascript_app/` is a small, authored Electron application source tree for static
inspection. It contains package metadata, a main process, an isolated preload
bridge, a renderer, CJS and ESM modules, a minified chunk, and Unicode JSON. The
CJS module includes the requested `stringsss = "this is some text"` example,
named functions, branches, numeric and iterable loops, and string punctuation.
The ESM module also contains async/optional-chain examples to exercise honest
partial-translation reporting.

Generate an archive without installing or running Electron:

```powershell
py tools/build_javascript_fixture.py
```

The deterministic output is `build/javascript-demo/app.asar`. The builder uses
the [official Electron ASAR layout](https://github.com/electron/asar#format) and
[Pickle encoding](https://github.com/electron/asar/blob/main/src/pickle.ts), then
checks the encoded lengths, per-file bytes, and SHA-256 hashes. It uses the Python
standard library only. Native binaries, V8 bytecode and source maps are not part
of this fixture.

Optional independent compatibility verification uses the official package:

```powershell
npm exec --yes --package=@electron/asar@4.3.1 -- asar list build/javascript-demo/app.asar
npm exec --yes --package=@electron/asar@4.3.1 -- asar extract build/javascript-demo/app.asar build/javascript-demo/official-extracted
```

The verification run listed and extracted every fixture entry with
`@electron/asar` 4.3.1 and compared all nine extracted files byte for byte with
the authored source files. Electron itself was not installed or launched.

- Added the nine-file offline Electron source fixture and deterministic ASAR generator.
- Verified the archive using the official Electron ASAR reader and extractor.
- Checked JavaScript syntax and five pure CJS behavior cases with Node.js.
- Added production-object Sources UI coverage for opening files and packages,
  source copying, cancellation, errors, theme/viewport layouts, and preservation
  of the active native document and debugger ownership.
