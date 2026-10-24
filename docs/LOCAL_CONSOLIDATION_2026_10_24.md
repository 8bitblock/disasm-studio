# Local consolidation — 24 October 2026

This consolidation covers the active local DisasmStudio worktrees, as selected by the user. Archived experiments remain preserved and are not being reintroduced. The canonical checkout is `C:\Users\Oliver\source\repos\disasm-studio\disasm-studio-main`, on `main`. Integration was prepared in `C:\Users\Oliver\.codex\worktrees\8840\disasm-studio-main`, on `codex/consolidate-local-2026-10-24`, and fast-forwarded into the canonical checkout after verifying its preserved working state.

Final merged-build verification and installation completed as recorded below. Historical results remain separately identified.

## Sources and preservation

The shared repository inventory is retained at `.git/local-consolidation/2026-10-24/inventory.json` in the canonical checkout. It records each source path, original HEAD, exact snapshot tree and commit, preservation ref, and file hashes. Every audited active checkout originally shared base commit `3dc88629da6712969edc4a96d38c9b8c15abb554`; their feature work was largely uncommitted, so comparing branch tips alone would have missed it.

| Source | Preservation branch | Snapshot commit |
| --- | --- | --- |
| Primary `main` checkout | `codex/preserve-main-2026-10-24` | `61012da39a2fe05e312c4d72b2347c976ac5ebbd` |
| `1e18` | `codex/preserve-1e18-2026-10-24` | `f4adc24e70c4a6d4bbe20ea1c2ed65dffe38f755` |
| `5b06` | `codex/preserve-5b06-2026-10-24` | `ebaad71427374df621e83e93797dd1d8e5f28508` |
| `8840` before integration | `codex/preserve-8840-2026-10-24` | `54b82331fac792a5930e8fb7ded5759018f6126d` |
| `a3f2` | `codex/preserve-a3f2-2026-10-24` | `fa5e9bddbcb65ce739807cd757181fc3b418631a` |
| `a763` | `codex/preserve-a763-2026-10-24` | `2eaca9d38d04dad9ace1ad7d3538ec7a6e8711c0` |
| `c4a4` | `codex/preserve-c4a4-2026-10-24` | `c87d1947dcdb5f02d96e453686b1abce108ef46f` |
| `de84` | `codex/preserve-de84-2026-10-24` | `c9472e7ee1c25c869a97873b3a489d992884e6b3` |
| `e87a` | `codex/preserve-e87a-2026-10-24` | `c7afffe7abd2fb96a997c81790f2d104d851c140` |

These refs are recovery snapshots, not alternate release branches. Original source checkouts and ignored build/dependency artifacts were left in place during integration. Archived refs remain preserved. No archived worktree was restored merely to replay an older implementation.

## Audit and integration decisions

The `5b06` tree already contained the 20 October consolidation of the primary checkout and eleven feature worktrees, including embedded managed debugging. Its [original source manifest](CONSOLIDATION_2026_10_20.json) and [historical build record](CONSOLIDATED_BUILD.md) distinguish that integration from the current one.

- The primary checkout matched all 646 recorded source hashes. The three additional 512-byte `metadata.bin`, `transfer.bin`, and `watch.bin` files were generated test inputs, not application sources.
- `1e18` matched all 12 recorded source hashes, `a3f2` all 73, and `c4a4` all 27. Reapplying those trees over the already integrated architecture would duplicate or regress existing work.
- `de84` matched all 34 recorded source hashes and `e87a` all 14. Their active work was already present in the combined tree.
- The `a763` learning worktree was absent from the October manifest. Its initial audit found 44 modified tracked files and 21 new files. Its final review completed before the preservation snapshot was taken.
- The current integration starts from the complete `5b06` source snapshot, preserves the primary checkout's ownership/build architecture, and reconciles the additional `a763` workflows. It does not replace the consolidated App or extracted project codecs with the older mutable versions from the feature tree.
- Review documents are retained as evidence and backlog. Their inclusion does not mean every recommendation or unresolved issue has been implemented.

## Notebook and practice reconciliation

The feature tree and existing consolidated tree had independently used project schema version 6 for different additions. The combined writer uses version 7 and explicitly accepts both legacy version-6 domains: investigation notebooks and scoped value aliases. Versions 1–5 keep their earlier field-availability restrictions.

Notebook editing now submits checked, prepared document commands through the existing bounded Undo/Redo history. Unchanged rows move during commit; history retains only the changed row. New evidence must match current FILE bytes and the owning content hash. An existing stale snapshot can still be annotated without being misrepresented as a fresh capture. The UI retains rejected drafts and follows document/image ownership changes. Existing free notes stay separate.

Practice samples preserve the embedded executables, progressive hints, source, and ordinary analysis workflows. Materialization uses atomic creation without replacing a competing or analyst-edited file; sample loading uses the asynchronous document loader. Opening a sample does not execute it.

## Verification and installation status

The canonical checkout is on `main`, with the active source consolidation and the checked stack-fixture recovery installed. The tested source commit is `b0e566df244251b9ee46a7dcfe0c163acfb7da6a`. The final documentation commit only records these results.

- A clean Release x64 rebuild, embedded managed/GameMaker resource verification, production-library boundaries and isolated startup smoke passed.
- The final controlled gate passed **239 of 239 tests**: 228 Core, 4 Live and 7 production-object UI tests. There were no failed, unrun or excluded tests in that All invocation. Required live scrolling and patch restoration were enabled.
- Compiler-object cache entries copied from the preceding run were revalidated against compiler, source, dependency and object hashes by the ordinary runner. Every test executed again; the application/runtime were cleanly rebuilt.
- Native learning captures were reviewed across compact/desktop, Light/Midnight, C/Python and narrow register-tooltip layouts. Existing theme/density/zoom and native stack UI regression checks passed.
- The gate receipt and complete logs are at `B:\DisasmStudio-validation\2026-10-24-final\2e819ad4297d\gate.json`; the All-suite summary is at `B:\DisasmStudio-validation\2026-10-24-final\2e819ad4297d\suite\20261024T115602750Z-660e0256c53f415099220f731f7a6509\summary.json`. Finished UTC: `2026-10-24T12:20:51.3800837Z`.
- The canonical application is `build/Release/DisasmStudio.exe`; its SHA-256 is `7a00fa8f9856aa930ba183249f52911034139ea983fdcdb0a540a623f512539e`. This task did not create a distribution package or push remote changes.

The first attempt under the long primary checkout path failed a generated compiler-cache path limit before application validation. The supported shorter output root resolved it. A subsequent complete run passed 238 tests and found a stack-test recovery omission after deliberate thread-handle removal. The corrected fixture now asserts revoked register authority and recaptures through checked thread selection; the final gate above passed without relaxing production behavior or existing assertions. Earlier failure logs remain preserved.

For repeat verification on this machine, use `run_release_gate.ps1` with an explicit Python executable and a short `-OutputRoot`, for example `B:\DisasmStudio-validation\<run-name>`. The default long checkout output path can exceed Windows compiler path limits.

The preservation audit verified nine recovery refs, all seven untouched feature-worktree statuses and 1,246 recorded changed paths, and all 25 archived snapshot refs. Original snapshots, indices, changed-file copies and verified Git bundles remain under `.git/local-consolidation/2026-10-24`. The archived experiments were preserved without integration. Original source worktrees remain available as recovery copies; `main` is the authoritative codebase for continuing work.
