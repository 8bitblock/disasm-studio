# Native JavaScript syntax parser

DisasmStudio vendors the MIT-licensed native Tree-sitter C runtime and generated
JavaScript grammar. They parse inert UTF-8 source into a concrete syntax tree.
They do not evaluate JavaScript, load plugins, start Node/Electron, or add a
scripting API. No external runtime or network access is needed by the app.

Pinned upstreams:

- [tree-sitter v0.25.10](https://github.com/tree-sitter/tree-sitter/tree/v0.25.10),
  commit `da6fe9beb4f7f67beb75914ca8e0d48ae48d6406`.
- [tree-sitter-javascript v0.25.0](https://github.com/tree-sitter/tree-sitter-javascript/tree/v0.25.0),
  commit `44c892e0be055ac465d5eeddae6d3e194424e7de`.

The grammar uses ABI 15, supported by this runtime. Both upstream licenses are
retained in their respective directories. `tree-sitter-versions.json` records
source archive URLs and SHA256 hashes. Runtime `lib/include` and `lib/src`, and
grammar `src`, are copied verbatim from those archives. The generated parser is
checked in; consumers do not run an upstream grammar generator.

The three `src/Core/TreeSitter*.c` integration units compile as C11. The runtime
unit includes upstream `lib.c`, which combines the runtime implementation. The
JavaScript grammar and external scanner remain distinct translation units.
Only the runtime include directory and grammar source directory are required as
additional include roots. WebAssembly support remains disabled.
