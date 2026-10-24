# DisasmStudio — coding instructions

DisasmStudio is a C++20 reverse-engineering workbench for Windows, built with Dear ImGui and hardware Direct3D 11. Static analysis and a real debugger share a fixed single-window, tabbed UI. This file is the canonical instruction entrypoint; CLAUDE.md points here.

## Working agreement

- Preserve existing uncommitted work. Keep changes focused and verify affected behavior.
- After any project/session coding, append implemented additions and fixes as dot-point bullets in [additions.md](additions.md). Include validation and remaining limitations; do not record planned work as complete.
- No scripting/plugin API. Preserve all feature pages, commands and right-click actions. Do not turn bounded, evidence-bearing analysis into speculative claims.
- Keep the renderer responsive: bounded visible work, clipper-rendered lists, background heavy analysis/I/O, cancellation and explicit overload/failure reporting.
- Keep these instructions short (at most 8 KiB). Read only the relevant topic references below; do not load the feature catalogue, whole overview or history by default. Topic references are explicit reads, not assumed automatic directory instructions.

## Correctness constraints

- FILE addresses, file offsets and LIVE addresses have distinct ownership. Validate document/image revision, decoder and process/session/thread/module identity before adopting asynchronous results or applying live actions. VA zero may be valid; unknown and partial reads are not zero.
- Analysis/export jobs own immutable BinaryFile snapshots and their decoders. Image edits retire work/publication without joining; closing still joins service threads. Capture snapshots on the image owner, preserve copy-on-write bytes and exact mapping metadata, and keep identity/epoch checks. See the ownership contract before changing these boundaries.
- Debug-event ownership, breakpoint service and checked target writes stay serialized. Starting/Stopping never grant target authority. Register drafts, memory writes and historical observations require exact current ownership.
- Preserve patch order (later wins), pristine original bytes and stable patch-set IDs. Saves use checked atomic persistence; a dirty/failed final save blocks target replacement.
- Keep machine semantics and confidence authoritative. Decoder targets/bytes, validity, source maps, unknown effects and incomplete coverage survive analysis and display transforms. A heuristic is never silently promoted to proof.
- Provisional listing rows cannot seed trace/derived analysis. Explicit Breakpoint/Patch accepts only the selected displayed start as analyst authority, never the whole page. Preserve bounded lazy decoding.
- Use semantic palette colors and shared UI controls across all themes. Preserve user density, zoom/DPI, fonts, layout choices and actual target/thread state. The approved compact mockup layout and original Step Into/Over/Out button design remain required.

## Read by task

| Task | Read before changing the area |
|---|---|
| Find source, method, contract and starting tests | `./tools/get_task_context.ps1 -Task <id>` (`-List` for IDs); [routes](docs/current/SOURCE_MAP.md) remain canonical |
| Loaders, addresses, decoding, async analysis, patching, persistence, symbols | The matching [core/analysis route](docs/current/SOURCE_MAP.md#core-and-document); read [ownership](docs/current/OWNERSHIP.md) for image/job/publication boundaries |
| Binary View, layout, theme, zoom, registers, navigation | The matching [task route](docs/current/SOURCE_MAP.md); [layout/theme](docs/current/contracts/layout-theme.md) only for shell/rendering changes |
| Tracing, memory values, execution history, function names, guided decompiler, GameMaker | The matching semantic contract in the [topic index](docs/current/INDEX.md); follow its feature guide only for deeper detail |
| Build/test selection | [Verification prerequisites](docs/current/VALIDATION.md#before-running-checks), then linked route checks; manifest owns inventory |
| Product capability question | Relevant part of [Feature catalogue](docs/current/FEATURES.md) |
| Deep technical explanation | The relevant chapter in [overview/README.md](docs/overview/README.md) |
| Rewrite/refactor status | [Architecture refactor ledger](docs/ARCHITECTURE_REFACTOR.md); a proposal is not an implemented feature |

Root instructions and current topic contracts take precedence over older descriptive tours. If they disagree with code or current user instructions, investigate the specific discrepancy and update the relevant current document. Preserve historical evidence separately; do not restore an obsolete policy because an old document describes it.

## Commands and evidence

- Build: `./build.ps1 -Configuration Release` (VS 2022/v143, x64, static dependencies). App output: `build/Release`; app/runtime intermediate paths and shared targets are documented in the validation map.
- Discover tests: `./tests/run_core_tests.ps1 -Suite Core -ListOnly`; focused run: `./tests/run_core_tests.ps1 <test_name>`. Build the current Release runtime archive before Integration tests. Live tests require their declared environment and explicit target scope. See the validation map for categories.
- Keep test output under `build/Tests` (manifest results: `build/Tests/results`). Report actual outcomes, exclusions and missing prerequisites; historic pass claims are not today's evidence.
- Documentation: `./tools/maintain_docs.ps1` regenerates the full overview; `./tools/maintain_docs.ps1 -Check` validates generated content, links/anchors, entrypoint/leaf budgets, discovery exclusions, preserved snapshots, named source methods and routed test names.
- Prefer scoped `rg` searches. `.rgignore` uses root-independent names to exclude graph output, archived context, the additions log and the generated overview; the literal `rg --files src tests docs tools` command is regression-checked. Explicitly use `rg --no-ignore <pattern> <path>` when that material is needed. This does not change Git tracking or automatic instruction loading.

## Historical context

[Snapshot index](docs/history/2026-09-25-context/README.md) retains complete pre-consolidation AGENTS, CLAUDE and overview files, including existing working-tree changes. These are historical records, not active instructions. Additions remain an append-only bullet log; do not copy each change back into every reference file.
