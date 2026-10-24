# Workbench layout, theme and rendering

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Theme and listing signals

- **Theming**: never hardcode RGBA for semantic UI colors — route through `theme::col::*`
  (`accent/good/warn/bad/muted/call/branch/jump/selection/menubar/windowBg`) so all palettes
  (incl. Light) stay correct. Guessed function names render in `theme::col::warn()` (amber).
- **Listing row signals are steady across every palette.** Execution uses the palette accent; trace coverage uses the success color. Preserve distinct cursor/branch-target/navigation signals, table-body clipping, draw-channel order, and visibility below menus/tooltips. Semantic colors come from  `theme::col`; do not reintroduce pulsing signals or theme gates. See [Axiom UI](../../AXIOM_UI.md).

## DPI and rendering resources

- **HiDPI**: `main.cpp` handles `WM_DPICHANGED`, applies Windows' suggested rectangle immediately, and queues
  only the latest DPI for a safe between-frame rebuild: invalidate DX11 font objects → clear/reload the atlas
  at `size*dpi` → `SetUiScale` + absolute `ApplyTheme` metrics (preserving palette/density) → recreate the DX11
  font texture. A creation failure remains queued, suppresses invalid rendering, and retries at a bounded rate.
  Rasterized border/separator widths are rounded to whole physical pixels. New fixed layout sizes should use
  `theme::UiScale()`; never scale the previous ImGui style cumulatively or touch ImGui/DX resources in WndProc.

## September 2026 — closer mockup layout

- The user's revised direction prioritizes the supplied `../Disassembler UI mockup/DisasmStudio Binary View.dc.html` layout over older presentation constraints. All top-level feature pages (including Cortex), commands and right-click actions remain accessible. Step Into, Step Over and Step Out retain their existing button design by explicit user confirmation.
- The compact shell merges document selection into the header, retains the full feature-page strip and uses one primary execution row with secondary actions in More. Binary View uses flat representation tabs, one function/context row, permanent Functions/Strings lists, a central detail drawer and a register-first right rail. Workspace, Go, navigator tools and longer evidence remain available on demand; do not restore the old stacked command band or permanent analysis-queue panel by treating earlier layout notes as blockers.
- Smaller scoped Binary View typography and the mockup's pane proportions are intentional; shell execution-button font/metrics and zoom/DPI application remain independent. Real FILE/LIVE ownership, input/navigation semantics and register/branch validation still apply. See [MOCKUP_FIDELITY_V2.md](../../MOCKUP_FIDELITY_V2.md) for this revision's verification.

## September 2026 — shared Axiom components

- Axiom component geometry now applies to every theme: compact breakpoint tables/count tabs, arming rings, row actions, function/section navigator, steady execution markers, checked shell thread selector, status capsules and rounded shared controls. Palettes retain their own colors and saved IDs; do not reintroduce theme gates for these components.
- Detached/Running/Paused and background Idle use consistent capsules. Preserve actual state meaning, checked target/thread ownership, saved table choices, density, zoom and font baselines. Execution uses the palette accent; trace coverage remains the success color. See [AXIOM_UI.md](../../AXIOM_UI.md) and the all-theme entries in `additions.md`.
- All feature pages and Binary View data drawers share `ui::BeginDataTable` / `BeginDataTableEx` with matched `EndDataTable`, quiet headers/rows and horizontal separators. Keep specialized code/hex/graph/layout tables distinct. `BeginCountTabItem` must retain the original native label/ID and native text rendering so overflow menus and arrows remain visible; counts are real inventory, with clipping and hover details. See [ALL_TABS_UI.md](../../ALL_TABS_UI.md) for page scope and compact-layout verification.

## UI zoom

- UI zoom is independent of Windows DPI: `ui_zoom` in Preferences defaults to 90%, accepts 75–150%, and is controlled through View > UI Zoom or Ctrl+- / Ctrl++ / Ctrl+0. `theme::UiZoomPercent()` is the requested zoom; `theme::UiScale()` remains the applied DPI * zoom until `main.cpp` rebuilds the atlas and metrics between frames. Preserve Compact density and user-selected scales. The evidence inspector collapses its presentation when its retained width would leave less than 760 logical pixels for the center, without changing manual pane state.
