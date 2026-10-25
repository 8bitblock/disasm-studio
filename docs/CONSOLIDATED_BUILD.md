# Consolidated DisasmStudio build

The canonical checkout is
`C:\Users\Oliver\source\repos\disasm-studio\disasm-studio-main`, on `main`.
The 24 October active-work integration is installed there. It was prepared in
`8840/disasm-studio-main` on `codex/consolidate-local-2026-10-24`; see the
[current consolidation record](LOCAL_CONSOLIDATION_2026_10_24.md) for its source
snapshots, final verification and installation status. Application output is
`build/Release/DisasmStudio.exe`. Executables left in older worktrees do not update
automatically.

The [complete grouped additions and fixes](MAIN_BRANCH_ADDITIONS_2026_10_25.md)
lists the implemented changes from all consolidated workflows and the 25 October
check for later edits.
The later [GitHub state-naming integration](STATE_NAMES_AND_COMMENTS.md) records
the remote feature reconciliation and its separate validation.

## Historical 20 October source integration

The earlier integration workspace was `5b06/disasm-studio-main`, on
`codex/consolidated-managed-debugging`. The following source and verification
details describe that historical build.

The source snapshot includes the main checkout and eleven feature worktrees at
the shared base commit `3dc88629da6712969edc4a96d38c9b8c15abb554`. Original checkouts
and their local changes were preserved. File hashes and source paths are recorded
in [the source inventory](CONSOLIDATION_2026_10_20.json). Full local snapshots,
conflict inputs and build logs are retained under
`C:\Users\Oliver\.codex\worktrees\5b06\disasm-studio-main\build\consolidation`.

## Combined work

- Main checkout: document ownership, immutable analysis inputs, checked debugger
  commands, bounded workers, component build libraries and the compact workbench.
- `5be6`: JavaScript/Electron source views, code coloring and formatting.
- `38b3`: function-name evidence and Python presentation.
- `41e8`: behavior search, memory-access capture, API argument naming and type bindings.
- `527c`: persistent function and variable type metadata.
- `4a3f`: MSVC library identification and comparison of patched versions.
- `1e18`: behavior investigation and evidence navigation.
- `e87a`: observed returns and call-tree navigation.
- `de84`: stepping, live-follow, instruction accuracy and zoom corrections.
- `a3f2` and `c4a4`: live-image loading, unpacking, startup, exit and recovery fixes.
  Overlapping work uses the later fixes while retaining current ownership checks.
- `4b4b`: repository review and its documented outstanding findings.
- 20 October integration: [embedded .NET / C# debugging](DOTNET_DEBUGGING.md).

The 64 overlapping files required semantic reconciliation. Older mutable
document writes, raw-address navigation and unowned result publication were
adapted to the main checkout's transactions, typed addresses and observation
checks. Their old implementations were not copied over those checks.

The review documents contain recommendations and unresolved findings as well as
implemented changes. Including those documents does not implement every item
on their backlog.

## Rebuilding

Run `build.ps1 -Configuration Release` from this workspace. Where dependencies
are shared with another checkout, pass its `vcpkg_installed` directory using
`-VcpkgInstalledDir`. The pinned managed debugger package is prepared and
embedded during the build; the running app does not download it.

The verified local build uses Visual Studio 2022 Professional with v143
14.44.35207 and the existing shared dependency tree:

```powershell
$env:DS_VCPKG_PLATFORM_TOOLSET_VERSION = '14.44.35207'
.\build.ps1 -Configuration Release `
  -VisualStudioPath 'C:\Program Files\Microsoft Visual Studio\2022\Professional' `
  -VcpkgInstalledDir 'C:\Users\Oliver\source\repos\disasm-studio\disasm-studio-main\vcpkg_installed'
```

Distribute `build/Release/DisasmStudio.exe`; the managed adapter and the private
GameMaker helper are embedded. A target's compatible .NET runtime must already
be installed when using managed debugging.

The runtime test archive and application are built from the same component
source inventory. Build and test results for this integration are appended to
`additions.md`; do not treat older worktree test results as verification of this
combined executable.

## Historical verification — 20 October integration

That Release x64 build passed embedded-resource verification and isolated
startup smoke. Its full production-object listing suite passed with zero failures,
including live scrolling, live patch restoration, debugger ownership checks and
the theme/density/zoom/DPI matrix.

All 225 Core tests and four live-debugger suites had passing results. Core
verification combines the initial sweep with the documented repaired reruns.
The other six UI integration suites passed on the preceding combined runtime;
the final runtime changes only the LIVE Assembly/Pseudocode entry checks, which
the final full listing suite exercises. These snapshots are distinguished in
`C:\Users\Oliver\.codex\worktrees\5b06\disasm-studio-main\build\consolidation\verification-12.json`, with executable/runtime hashes and
individual logs. All 1,117 recorded original source files were unchanged at that
checkpoint. These results do not verify the 24 October merged executable.
