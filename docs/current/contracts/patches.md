# Patch transactions, restoration and controls

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Patch transactions and stable set identities

- **Patch application order is load-bearing.** Document-owned `DocumentPatchCommand` operations
  capture pristine originals by validated physical file offset (including aliased VAs), compose later-wins
  records and prepare owned bytes plus a history node before a ticket-checked allocation-free commit.
  Disabled-set and other metadata-only changes preserve the byte revision and worker epoch; no-ops preserve
  redo. Large supported patches explicitly clear history when their prepared delta exceeds its 8 MiB cap.
  Hot-patch source and SITE-then-CAVE records join one FILE transaction; native writes use CAVE then SITE
  and reverse rollback separately. Saved-record recovery and explicit forget use
  separate document-owned commands: installation binds pristine revision authority,
  preparation owns replacement bytes before retirement, retry preserves project
  history/revision, and explicit forget reports its history barrier. A tab reload
  cannot grant a changed image new pristine authority. Never re-sort the patch list.
- **Patch-set ids are stable project-local identities, not vector indices.** Set toggles must go through
  the checked `PatchSet`/`PatchedImage` plan and pristine reconstruction; never apply only the apparent
  delta or reorder surviving patch records. Set zero is the implicit backward-compatible Ungrouped set.

## patch byte restoration

- Live patch originals and rollback buffers contain breakpoint-masked logical bytes, matching the checked debugger writer; never retain physical debugger INT3 overlays as original code.
- Live revert composes only the removed span using PlanLivePatchRestoration. Whole-survivor replay can corrupt a third patch outside that span. Require exact session and patch-set ownership; FILE set toggles do not undo live writes.
- See [PATCH_BYTE_RESTORATION.md](../../PATCH_BYTE_RESTORATION.md), live_patch_original_test and the opt-in production-object patch_restoration_fixture.inc for regression coverage.

## patch revert controls and visibility

- Keep Patches as a fixed tab in both lower drawer groups and their collapsed rails, even with zero records. Ordinary tab scrolling and workflow presets must not hide patch recovery.
- Keep patch records/actions before set-management details, with Revert outside any spanning row-selection hitbox and reachable in narrow drawers. Preserve exact-row/set/session restoration authority and display the actual refusal reason.
- See [PATCH_BYTE_RESTORATION.md](../../PATCH_BYTE_RESTORATION.md) and the production patch restoration, panel and tab-visibility fixtures.
