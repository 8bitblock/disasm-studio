# Analysis execution and exports

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Background analysis and export

### Bounded lazy listing

- **Background analysis** (`AppContext::analysis`): heavy load-time passes (function discovery + naming, string
  scan) run on a worker thread, not the render thread. `K_Listing` is intentionally decoder-free: it emits
  immutable layout rows plus 4 KiB code-page descriptors, while the GUI materializes visible pages into a
  bounded LRU and indexes their estimated/exact row weights with `ListingVirtualIndex`. Far variable-width pages
  must not be decoded linearly from the section front: exact prefix work is capped at 64 KiB. Farther x86 pages use
  a <=15-byte/<=120-call local estimate, Thumb and compressed RISC-V use aligned <=4-byte candidates, and JVM uses
  a provisional page-front decode. These rows cannot seed trace sites or derived analysis automatically; an
  explicit Breakpoint/Patch action accepts only its displayed instruction start as analyst authority (`!`), never
  its page or trace sites. Rows may remain provisional when no trusted checkpoint is within the cap and reconcile
  if one arrives. Full-program and windowed assembly use the same authority policy.
### Selected instruction ownership

  Explicit instruction actions retain bounded document/image/decoder-scoped instruction snapshots with exact
  bytes, so selected rows and open patch drafts survive display-cache eviction. Patch/B/software and hardware
  execution-breakpoint actions accept the selected start immediately. Byte changes retire overlapping or
  byte-mismatched authority while unrelated accepted starts survive; saved breakpoint intent is validated only
  after saved patches are restored. Pending arming is bounded and session/module-aware, and the UI distinguishes
  saved, queued, armed, temporarily disarmed, and failed states. Native software-breakpoint requests preserve
  FIFO row order and exact record IDs; address-based last-wins queue coalescing is removed. Initial installation failures are diagnostic snapshot
  records only and never own, mask, or restore target bytes. The production-object headless ImGui regression is
  `tests\run_core_tests.bat static_listing_actions_test` after a current Release build.
  `ListingInstructionController` owns selected/cursor snapshots, accepted starts and checked-selection caches.
  Cache identity includes exact scope, image/classification/topology generations and the complete address sequence;
  validation must not rebind an old displayed row to a new owner. Current data classification overrides retained
  acceptance for both single and batch actions. Storage charges nested instruction capacities as well as raw bytes:
  64 KiB raw and 2 MiB storage per snapshot, 65,536 records, 16 MiB raw and 64 MiB storage per retained domain.
  Refused keys are not copied; explicit selection failures are visible. Preparation can temporarily own old and new
  bounded records; these limits do not measure decoder allocations or process working set.
### Listing topology ownership

  `ListingTopologyController` separately owns descriptor/index publication, page retention, prefix/root
  authority, regions, targets and viewport anchors. UI adapters expose current facts through bounded
  callbacks and const views. Replacement prepares its index/roots before publication. Retained limits
  are 2,097,152 descriptors, 262,144 checkpoints, 262,144 targets, 512 MiB topology, 96 decoded pages,
  16 MiB per page and 64 MiB decoded cache, charging nested capacities and node allowances.
  Prefix requests carry exact owner, request ID, layout/topology generation and code-only read span;
  success/failure cannot retire another request. Read spans participate in worker cache identity and
  clamp all lookahead at data islands, including long JVM instructions. Allocation failure during
  patch/page invalidation retires decoded authority; prefix reconciliation invalidates provisional
  cache rows. Storage/ownership refusals are explicit and preserve the existing bounded lazy workflow.
### Pass inputs and publication

  Deterministic pass results are retained in a bounded, thread-safe in-memory LRU. Cache keys include the
  pristine content hash, current-byte digest, order-sensitive patch digest, mapping metadata, analysis schema,
  and pass-specific immutable inputs. `AnalysisPass.h` declares computation/publication dependencies and
  projects decoder, name-guess and analyst-authority inputs only into passes that consume them; Strings
  therefore survives unrelated changes to those inputs. The current-byte digest is computed cancellably on
  workers and memoized by weak byte ownership plus image revision (at most eight records), so direct image writes cannot
  reuse pristine results even with an omitted patch digest. Pass-input hashing, lookup, result cloning and
  eviction run on workers; cancellation and epoch checks gate every published cache hit. Snapshot admission
  freezes the pristine `contentHash()` on the owner thread (normally already cached by load/project setup).
  Named image/decompile requests separate whole-image listing facts from a variant of selected-view inputs;
  incompatible target families and unknown pass bits fail admission with the caller's ownership stamp.
  `AnalysisService` owns scheduling/publication; `AnalysisExecutor` owns computation and cache reuse;
  `AnalysisTriagePass` consumes an owned image, typed immutable prerequisites and cancellation.
  Each delivery carries exactly one typed pass payload or failure, with full request/image provenance.
  Cached/dependency payloads are immutable; each delivery owns its mutable values and shares only immutable
  children. Strings and listing layout do not create a decoder. Both success and failure publication recheck
  epoch/retirement while holding the queue mutex. Positional bulk/listing adapters have been removed.
  Retained triage estimates include every nested trail/advice string and vector capacity.
  Arithmetic, including the delivery envelope, saturates on overflow; saturated or oversized
  results cannot displace a valid cache entry. This does not bound temporary worker storage or RSS.
### Triage evidence owners

  See [HTTP/JSON evidence](http-json-triage.md) for payload and transport safeguards.

  `TriageImageEvidence` owns image candidates; `TriageFunctionEvidence` owns graphs,
  annotations and calls. Immutable source/producer/row identities pin prerequisites and
  reject cross-invocation joins even at equal addresses. Local, lineage, scalar/reply,
  report, predicate, trail, ranking and advice producers own their results. Shared helpers
  preserve instruction/ABI/path semantics, ordering and uncertainty. Scheduling/publication
  remains with `AnalysisExecutor`/`AnalysisTriagePass`. Extracted loops and nested storage
  poll cancellation; delegated reducers retain their bounded callbacks. Each producer
  defaults to 1,048,576 checkpoints and 64 MiB retained output; queue/alias caps bound
  search cardinality. Saturating accounting covers nested strings/vectors/hash storage;
  shared prerequisites are charged separately. This is not a whole-worker scratch/RSS cap.
  `triage_reducer_owner_test` checks identities, cancellation, allocation refusal, exact
  limits and small-fixture allocation peaks. All 19 service/one persisted baselines stay exact.
### Image and decoder lifetime

  Invariants: passes that
  decode build their **own** decoder (never
  `ctx.disasm`); each image change retires the old epoch and submits named analysis requests; `render()` applies a result
  only if `epoch` still matches (stale dropped). AnalysisService captures an owned BinaryFile snapshot at
  submission; DocumentContext retires work through `cancelPending()` for image edits and joins on close.
  See [ownership](../OWNERSHIP.md). Listing/xref/decompile stay
  on their existing service/lazy paths. Raw images use this same pipeline through their synthetic executable
  section; do not special-case them back to a reduced windowed-disassembly path.
### Code and data boundaries

- **Code/data map lifetime and listing boundaries are load-bearing.** Production maps are stamped with
  `BinaryFile::imageRevision()` and must be rejected for a different revision. Code/unknown spans retain lazy
  `CodePage` behavior; positively classified data spans split `codeRegion`, so exact/provisional variable-width
  checkpoints and decode lookahead never cross a data island. Preserve `Unknown` when evidence is insufficient.
### Code export ownership

- **Background code export** (`AppContext::codeExport`) is a separate one-job service, not an
  `AnalysisService` task. It retains an immutable BinaryFile snapshot and owns its decoder. Image edits call
  `codeExport.cancelPending()` to retire results without waiting for old decoding; service destruction/close
  still joins. The image revision and publication generation guard authority; retained snapshots protect lifetime.
  See [ownership](../OWNERSHIP.md), including the final atomic-installation boundary.

## Workbench analysis lifecycle

- Analysis execution is admitted through one process-wide 1–8-job bound. Requested functions/views precede active-document bulk and background work; DocumentManager refreshes service priority after committed activation. Cooperative yielding reuses completed pass caches. Analysis/export jobs now retain owned image snapshots; edits retire work without joining, while close/destruction still joins. Byte storage uses copy-on-write, not sparse patch overlays. See [ownership](../OWNERSHIP.md).

## Scheduling and graph inputs

- Shared analysis scheduling publishes only runnable local capacity to the global arbiter; preserve same-owner interactive yielding, owner admission accounting, owned snapshot lifetime and generation-checked publication. See [ownership](../OWNERSHIP.md).
- Inferred non-returning target sets are canonical cache inputs for graph/triage/decompiler work. Coalescing unrelated passes must preserve pending CFG inputs; an explicit newer consuming request can clear them.
