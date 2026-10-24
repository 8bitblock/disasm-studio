# Image ownership and result publication

`BinaryFile::snapshot()` captures a `shared_ptr<const BinaryFile>` on the submitting
image owner's thread. It retains the current bytes and shares immutable loader/mapping
metadata. Independent PE, ELF, Mach-O, JVM and GML parsers prepare private metadata;
only a successful parse publishes a const record. Parsers and image readers use the
same checked mapping view. Raw entry/landmark/remap edits prepare a replacement
metadata record before publication; failed allocation preserves the prior revision.
Unchanged revisions reuse a weakly cached snapshot. The content hash is
frozen before concurrent readers use it. Treat snapshot creation and image mutation
as owner-thread operations; the mutable BinaryFile is not a general concurrent container.

`OwnedImage` shares immutable byte allocations across snapshots. A write detaches
shared bytes first; full-image replacement publishes a new allocation. Existing
snapshots retain their exact old bytes, raw mappings, entry points and landmarks.
Preserve allocation-failure behavior: failed mutation must leave current bytes intact.
This is copy-on-write ownership; a first patch can still copy the complete byte buffer.
Sparse patch overlays and a repository-wide portable-core rewrite remain separate work.

`AnalysisService` captures snapshots for bulk/listing, value-origin, string-action and
behavior requests. Its jobs own decoders and immutable inputs. `CodeExportService`
retains a snapshot at request admission; its internal raw request pointer refers to
that retained image, not the UI's mutable image. The synchronous `GenerateCodeExport`
API still requires its caller to keep its supplied image alive for the call.

`DocumentContext::retireWorkers()` uses analysis/export `cancelPending()` on image
replacement, writes, patch commits, clear and decoder changes. This retires queued
work and results without waiting for an old decoder. Analysis epochs and export
publication generations prevent old work from owning the new UI state. Retained
bytes protect lifetime, but never grant a stale result authority over the current
document, image, decoder or target.

Close and destruction still join the services before destroying their owners.
Terminal destruction attempts each eligible final save and destroys members in place;
it does not route through allocating reusable clear/reset paths. Save failure cannot
skip later child destruction. Reusable clear/close prepares empty image/project/decoder
state and final-save snapshots before publishing. Manager close prepares every child,
claims collection and child publication through checked storage, and verifies all saved
owners before any Closing transition. Later failure preserves membership/active document;
earlier successful stores retain their watermark. Clear remains nonjoining, close joins.
Any other operation that borrows mutable storage needs its own proven lifetime barrier.
Keep debugger/session authority independent from static snapshot ownership.

Export's final atomic installation is a deliberately non-cancellable commit boundary.
Retirement before that boundary preserves the existing destination; after entry the
already-authorized old snapshot may finish installation. A retired publication must
never relabel a later document's export state. Cancellation and commit outcomes remain
explicit in the originating service contract.

`detail::OwnedTask` owns one explicit task/thread, including a ready but unconsumed
result. All fallible input/task/thread preparation precedes owner-state publication.
Readiness follows captured-input destruction; consumption joins before retrieving an
exceptional result, and close joins. App binary/raw loading, artifact writes, activity
comparison, GameMaker preparation and signature library I/O use this mechanism.
Cancellation/publication remain owner-specific: late load cancellation rejects staging;
retired comparisons cannot adopt; GML retains at most one retiring preparation and
joins outside both debugger locks; accepted durable library results survive failed
view refresh without rerunning I/O. This is an internal owner-thread utility, not a
new plugin API, shared executor or target-authority mechanism.

Live module opening shares the existing owned App load task. Capture exact source
document/image revision, full decoder, target and module base/size/load generation;
recheck before staging and around final save/publication callbacks. Automatic DLL
handoff additionally requires the matching LOAD event generation. Typed masked
reads run off the UI thread in 1 MiB chunks, capped at 256 MiB; unknown module size
permits only an explicit 64 KiB base prefix. Unknown or unread bytes are not zero,
and a running target is an observation rather than an atomic memory snapshot.
Successful publication survives optional refresh allocation failure with an explicit
incomplete-refresh outcome. Retiring an old attempt cannot consume a newer one.

Regression entrypoints:

- `owned_task_test`, `artifact_write_test`, `gamemaker_connection_owner_test`, plus actual static/feature UI fixtures: launch refusal, retained inputs, cancellation/adoption, exceptional completion and joined close.
- `analysis_service_test`: metadata revisions, copy-on-write bytes, remap and source destruction while decoding is gated.
- `code_export_test`: exact retained output after source destruction, nonblocking retirement, destination preservation and later-generation reuse.
- `document_context_test`: image mutation returns while old decoding is blocked; old bytes remain stable; close still waits for that decoder.
- `address_span_test`, `document_navigation_test`, `document_result_identity_test`: address-space distinction, VA-zero validity, session retirement and retained-result identity.

See [validation](VALIDATION.md) for the runner and [refactor ledger](../ARCHITECTURE_REFACTOR.md)
for implementation scope and remaining work. These tests and contracts do not imply
that every repository subsystem has migrated to these boundaries.
