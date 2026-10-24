# DisasmStudio

A Windows reverse-engineering workbench built with C++20, Dear ImGui and hardware
Direct3D 11. It combines multi-format static analysis, a native debugger, memory
inspection, patching and persistent analysis in one tabbed window.

This workspace combines the main checkout and feature worktrees into one build.
See the [consolidation inventory and build guide](docs/CONSOLIDATED_BUILD.md).

## Build

Requirements: Visual Studio 2022 with the **Desktop development with C++** workload,
MSVC v143, a Windows 10/11 SDK and vcpkg. The
[build chapter](docs/overview/12_build.md) documents dependency setup.

Build from the repository root:

```powershell
.\build.ps1 -Configuration Release
```

The wrapper selects a complete VS 2022 installation and binds MSBuild and vcpkg
to the same toolset. Manifest mode builds the declared static dependencies. Use
`-VisualStudioPath` to select a particular installation. Visual Studio users can
open `DisasmStudio.sln` and build **x64 / Release** or **x64 / Debug**.

The application is written to `build/Release/DisasmStudio.exe` (or `build/Debug`).
The CRT and decoder/assembler dependencies are linked statically; the GameMaker
helper is embedded. See [build targets](docs/BUILD_AND_TEST_TARGETS.md) for library
boundaries and [output layout](docs/BUILD_OUTPUT_LAYOUT.md) for intermediate,
packaging and test-artifact paths.

## First use

- Open a target with **File > Open Binary**, or run `DisasmStudio.exe <path>`;
  quote paths containing spaces. Use **Open as Raw** for an explicit mapping and
  decoder selection.
- Start in **Binary View > Overview**, then follow evidence into Assembly,
  Pseudocode, Hex, Graph, Functions, Strings or references.
- Use **Communications** to select and attach a process for native debugging.
  FILE and LIVE views retain separate ownership; attaching does not change a
  file analysis into a live-memory analysis.
- Use **Communications > .NET / C#** to launch or attach to a modern CoreCLR
  application with source breakpoints, stepping and variable inspection.
  The adapter is embedded; see the [.NET debugging guide](docs/DOTNET_DEBUGGING.md).
- Press **F1** for the full grouped command and keyboard reference.
- For supported GameMaker/Nubby debugging, open `data.win`, attach the game,
  then start **GameMaker / GML** debugging. Follow the
  [GameMaker usage guide](docs/GAMEMAKER_DEBUGGING.md) and its
  [implementation evidence](docs/GAMEMAKER_IMPLEMENTATION.md).

The [feature catalogue](docs/current/FEATURES.md) describes the feature pages,
commands, evidence and limitations. The [technical overview chapters](docs/overview/README.md)
provide subsystem detail without requiring the full generated overview.

## Verification

Choose the smallest relevant test from the executable manifest:

```powershell
.\tests\run_core_tests.ps1 -Suite Core -ListOnly
.\tests\run_core_tests.ps1 project_roundtrip_test
```

Build the current Release runtime before Integration tests. Live tests need their
declared debugger and target prerequisites. For a release decision, run the
controlled gate:

```powershell
.\tests\run_release_gate.ps1
```

The gate rebuilds Release, checks library boundaries and startup, and requires
every declared test with its native/UI coverage. Focused tests or an ordinary
Core run do not establish full release verification. Logs and result summaries
are retained under `build/Tests`. See the [validation map](docs/current/VALIDATION.md)
for affected-test selection, prerequisites and evidence requirements.

## Working on the project

| Need | Start here |
|---|---|
| Coding rules and task routing | [AGENTS.md](AGENTS.md) |
| Find the owning source files | [Source map](docs/current/SOURCE_MAP.md) |
| Current correctness and UI contracts | [Topic index](docs/current/INDEX.md) |
| Refactor progress and remaining work | [Architecture ledger](docs/ARCHITECTURE_REFACTOR.md) |
| Session additions, fixes and validation | [Append-only additions](additions.md) |

Documentation checks: `./tools/maintain_docs.ps1 -Check`. The previous expanded
README is preserved as a [historical snapshot](docs/history/2026-09-27-readme-before-routing.md);
current contracts and executable inventories remain authoritative.
