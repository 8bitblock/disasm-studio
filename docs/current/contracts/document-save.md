# Document edits and save publication

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Document edits and save publication

- Project state is read-only outside `DocumentContext`. Public mutable project getters and the
  separate dirty-marking compatibility path are removed; use prepared domain commands, normal
  detached-image installation or view checkpoints. Read mirrors never grant publication authority.
- Comments, names and bookmarks are document-owned `DocumentEditCommand` transactions. Tickets bind the
  document, image generation, byte revision, project revision and history generation; prepare all allocations before publishing
  values/history, advance the project revision once, and preserve redo on rejection or no-op. Bookmark
  duplicates and order remain meaningful. `BinaryViewTab` holds generation-checked read mirrors and never
  writes these collections back during save. One document-owned 128-entry/8 MiB history includes guarded
  typed patch, override, semantic-transfer, Notes/labels/Watch/scoped-value/synthesis, FILE breakpoint,
  Types, saved GML and Connections deltas. Clearing history retires prepared edits and coalescing
  without dirtying the project or revoking a valid save receipt. App save scheduling observes the authoritative
  document revision, debounces atomic background saves, and verifies the final commit before close/switch.
  Ordinary edits prepare only changed map nodes/strings and bookmark rows; reserve capacity before the
  history commit, then transfer/swap without allocation. Current view mirrors apply the same row deltas;
  missed generations use a full refresh. History accounting includes retained string/vector capacity.
- `prepareSaveSnapshot` mints one immutable project snapshot and its exact save receipt together.
  Snapshot allocation and save-worker launch failure preserve dirty state. App owns a packaged task
  and thread, publishes in-flight state only after launch, and joins before another writer or transition.
  Synchronous flush and durable Types claim the document before checked storage; callbacks cannot
  reenter edits, clear history or replace the image. After success, publish only prepared Types rows,
  derived identity/decoder/raw fields and the captured saved watermark. Retain unrelated annotation,
  Notes and Watch storage. An older asynchronous receipt cannot mark later edits saved.
