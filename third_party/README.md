# Third-party vendored sources

- `tree-sitter` (`v0.25.10`, MIT): C11 runtime amalgamation compiled by `src/Core/TreeSitterRuntime.c`.
- `tree-sitter-javascript` (`v0.25.0`, MIT): generated JavaScript grammar and lexical scanner compiled by `src/Core/TreeSitterJavaScript.c` and `src/Core/TreeSitterJavaScriptScanner.c`.
- Optional `tcc` (`DsInlineC=true`): place `libtcc.h` and `libtcc.lib` under `third_party/tcc` when enabling the opt-in inline C compiler tier.
