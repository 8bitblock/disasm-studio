# Saved analyst metadata and Types

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Saved intent and analyst metadata

- `DocumentGameMaker` owns ordered saved breakpoint/watch intent and sparse shared history. New
  breakpoint locations require exact archive instruction and code identity, including code ID zero;
  unresolved saved rows remain removable/replayable. Preserve duplicates and explicit capacity results.
  Native binding separately checks target, helper connection generation and archive hash. Transient
  instance/frame watches remain session-owned, and generic image patching cannot rewrite GML archives.
- `DocumentConnections` owns timeline append/clear and sparse shared history. Drafts bind the document,
  image and timeline generation; explicit retry may accept only unrelated metadata changes. Append
  keeps the newest 512 rows while loaded history retains its 8,192-row compatibility limit. Preflight
  decoded/escaped JSON and full store budgets before publication; preserve order, duplicates and redo
  on no-op/refusal. Large changes use the explicit history barrier. Clip rows and bound previews;
  Copy retains the complete accepted payload. Connection configuration remains inert.
- `DocumentAnalystMetadata` prepares bounded label nodes or complete Notes strings before exact-ticket
  publication. Consecutive Notes changes coalesce only within a document-minted image session and exact
  prior project revision; history replay or other edits break the group. Returning to the initial text
  removes a net-empty group. Preserve the existing escaped-JSON Notes limit, no-op redo and checked save
  barriers. The UI prepares its candidate mirror before acceptance and cannot turn a committed edit into
  refusal because a later view refresh fails. See the Notes editor contract in [Feature contracts](../FEATURE_CONTRACTS.md).
- Listing layout/cursor checkpoints belong to `DocumentContext::checkpointView`,
  outside analyst undo/redo. Prepare all section rows and validate the exact ticket,
  4,096-row/256-byte-name limits and unique section identities before publication.
  Pending layout intent blocks save, close and replacement, including the durable
  Types store boundary. Cursor-only updates do not trigger autosave or clear pending
  layout intent. UI drafts retain document/image and saved-layout generation; only
  unchanged layout ownership permits rebasing across unrelated metadata/byte edits.
  Refusal precedes native workflow retirement. Explicit saved-layout reload prepares
  its replacement first; failed image refresh cannot adopt checkpoint authority.
- Saved synthesis acceptance requires a document-minted witness binding the fully
  backed FILE region, image generation/revision, full decoder, analysis epoch and
  monotone request ID. Worker success and failure carry that ID; adoption and final
  commit recheck it. A fresh metadata ticket cannot authorize an older result.
  Prepare the appended evidence and sparse history before publication; preserve
  acceptance order and duplicate addresses in memory, replay and serialization.
  Limits are 4,096 rows and the persisted decoded/escaped text budgets. Sample
  counts and solver flags remain recorded evidence, not proof supplied by ownership.
  Unavailable optional engines keep generation disabled; saved metadata needs no
  legacy Binary View dirty mirror.

## Types workbench

- `Tabs/BinaryViewTypes.cpp` and `Core/TypeSystem.h` provide the structured Types workbench and `ProjectState.typeRegistry`. IDs, not names, bind types/fields/globals. Save prospective registries only after checked dependent-array sizing, full validation and FILE backing checks. Preserve dirty drafts. Types are analyst metadata: do not silently classify code as data or invent union/nested/local/argument field identities.
- `Core/DocumentTypes` prepares definition/preset/application commands and sparse shared history. Definition saves validate all application extents; presets/removal/replay preserve otherwise valid saved unbacked intent. Drafts retain the original definition and exact image witness; explicit Review and retry Save may accept unrelated project revisions only when those still match. Durable close-save joins older saves, claims publication before checked storage and publishes preallocated state only after success. Storage failure keeps the draft/history/project intact; optional refresh failure cannot revoke acceptance.

## Notes, Watch intent and dirty Types

- Fixed long project notes being truncated by the editor; dynamic UTF-8 text retains complete contents, with lossless rejection above the existing 1 MiB JSON token budget (including escapes) and explicit dirty tracking. The editor uses the shared project budget rather than the looser per-field notes bound.
- Native Watch Add/Remove publishes saved expression intent through document transactions. Ordered duplicates and invalid expressions remain visible; compiler/status mirrors refresh together and cannot overwrite authoritative values during save. Failed refresh refuses stale removal and retries without changing accepted edit outcomes. Value evaluation remains a separate debugger observation path.
- Notes and algorithm labels publish through exact document/image/project tickets. Notes prepare their UI mirror before document acceptance and retain the original ImGui caller buffer until copyback returns; rejection restores complete text. Only consecutive edits in one document-minted Notes session coalesce, and external edits or history replay break the group. A successful transaction stays accepted when a later mirror refresh fails. Algorithm confirmation requires the adopted result's exact image and decoder; clear remains an explicit analyst edit. Save paths never write stale Notes/label mirrors over the document.
- Preserved dirty Types definitions across document switches and close/exit/replacement attempts; Save/Discard/Cancel addresses the exact owning image, keeps drafts on validation/storage failure, and refuses a durable Save for session-only live images.
