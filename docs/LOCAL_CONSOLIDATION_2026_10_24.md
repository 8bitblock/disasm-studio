# Local consolidation — 24 October 2026

This consolidation covers the active local DisasmStudio worktrees, as selected by the user. Archived experiments remain preserved and are not being reintroduced. The intended canonical checkout is `C:\Users\Oliver\source\repos\disasm-studio\disasm-studio-main`, on `main`. Integration is prepared in `C:\Users\Oliver\.codex\worktrees\8840\disasm-studio-main`, on `codex/consolidate-local-2026-10-24`, before installation into that checkout.

The preparation state described below is not a claim that the final merged build has passed validation or that installation has finished. Final verification and installation status are recorded separately at the end of this document.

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
- The `a763` learning worktree was absent from the October manifest. Its initial audit found 44 modified tracked files and 21 new files. Its final review completed before the preservation snapshot was taken.
- The current integration starts from the complete `5b06` source snapshot, preserves the primary checkout's ownership/build architecture, and reconciles the additional `a763` workflows. It does not replace the consolidated App or extracted project codecs with the older mutable versions from the feature tree.
- Review documents are retained as evidence and backlog. Their inclusion does not mean every recommendation or unresolved issue has been implemented.

## Notebook and practice reconciliation

The feature tree and existing consolidated tree had independently used project schema version 6 for different additions. The combined writer uses version 7 and explicitly accepts both legacy version-6 domains: investigation notebooks and scoped value aliases. Versions 1–5 keep their earlier field-availability restrictions.

Notebook editing now submits checked, prepared document commands through the existing bounded Undo/Redo history. Unchanged rows move during commit; history retains only the changed row. New evidence must match current FILE bytes and the owning content hash. An existing stale snapshot can still be annotated without being misrepresented as a fresh capture. The UI retains rejected drafts and follows document/image ownership changes. Existing free notes stay separate.

Practice samples preserve the embedded executables, progressive hints, source, and ordinary analysis workflows. Materialization uses atomic creation without replacing a competing or analyst-edited file; sample loading uses the asynchronous document loader. Opening a sample does not execute it.

## Verification and installation status

The integrated Release x64 build and embedded-resource checks pass. The production static-listing and release-workbench suites pass with zero failures; native compact/desktop learning captures were reviewed. Focused semantic, persistence, document-command and debugger-controller tests pass, as do documentation/build/runner/release-package contracts. The final clean all-suite gate and canonical-checkout installation are pending. The older 20 October build results remain historical evidence only.
