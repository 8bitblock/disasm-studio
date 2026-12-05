# Adaptive unpack capture and reconstruction

Read only the affected contract. [Task routes](../SOURCE_MAP.md) identify owners and tests.

## Captured source and worker lifetime

- `AdaptiveUnpackService` owns immutable FILE metadata and exact document/image/revision/full-
  decoder/request plus native target/module base/size/load generation. Worker callbacks own
  captures; borrowed native adapters outlive joined close. Retirement cancels publication without
  joining. Rebuild also requires the captured current pause; Starting/Stopping grant no authority.
- Query, physical/masked reads and bounded execution samples retain typed target/address ownership.
  Sparse observations preserve interval validity and unknown bytes. Partial reads are not zero;
  same-base module replacement, owner churn or unavailable validation retires adoption/actions.
- Enforce `UnpackLimits` before work/allocation: probe/capture bytes, metadata and pinned image
  storage, reconstruction workspace, regions/modules/read attempts and export/import scans.
  Externally retained results remain charged. Refusal, cancellation, partial coverage and failure
  remain explicit; a candidate entry point is evidence with its recorded confidence.

## Reconstruction and retained output

- Rebuild from the owned sparse capture and exact FILE mapping metadata. Preserve pristine bytes,
  mapped sections, relocation/import bounds, ordinal exports and unresolved import evidence.
  Preserve original observed provenance through reconstruction; later target changes cannot
  refresh stale evidence into a replacement owner. Prepared output is adopted only for its
  captured source and is saved through checked artifact persistence.
- `adaptive_unpack_test` and `pe_unpack_test` cover native-independent policies; actual capture,
  decoder/module retirement and retained-source save are exercised in `feature_tabs_ui_test`.
  [Execution sampling](native-execution.md#bounded-execution-sampling) owns suspension repair.

## Stub-rewritten headers and loader-only relocations

- Stubs rewrite their own mapped headers (UPX clears `IMAGE_SCN_MEM_WRITE` after unpacking), and
  the Windows loader rewrites the mapped `ImageBase`. For original-layout dumps the adaptive and
  passive services pass the FILE section table. `RebuildMappedPe` restores only a write bit the
  FILE declared and the runtime cleared, and only when count, RVAs and sizes match; each restore
  is reported. Passive dumps use the on-disk table only when PE identity and geometry match.
- When the approved OEP lies in a FILE section without raw bytes, its absolute pointers were
  relocated by the stub. If the relocation directory has no target in that section, it describes
  only the stub. The dump then keeps the runtime base with relocations stripped and DYNAMICBASE
  cleared instead of letting the loader half-rebase it.
- `upx_live_unpack_test` (LIVE) runs our own UPX fixtures to the static tail-jump OEP under the
  real debugger, rebuilds through `AdaptiveUnpackService`, compares imports and `.text` with the
  static restore, and requires the dump to run to a normal exit (x64 and WOW64).

## Import evidence: forwarders and redirection stubs

- `RecoverUnpackImports` resolves forwarded EAT entries (including chains of at most four hops)
  to their final direct export address. An IAT slot holding that address keeps its direct
  identity and gains the forwarding identity as an alias. Runs group by DLLs common to every
  slot; a run that is entirely forwarded prefers the forwarding module, then load order. An
  API-set target resolves only through a unique direct export of that name among the captured
  modules; ambiguity or an unloaded target stays unresolved and is counted, not guessed.
- A slot pointing into readable executable non-image memory outside every module may follow a
  recognized `jmp rel`, `jmp [ptr]` (including `REX.W jmp [rip+disp32]`), `push/ret` or
  `mov reg, imm; jmp/push+ret` stub across non-stack GPRs (`eax..edi`, `rax..r15`) after optional
  bounded `nop`/CET `endbr` prologues to an exact export.
  Stub reads are bounded (`UnpackLimits::stubReads`), use the queried map and current pause, and
  never read non-executable values as code. In-image stubs and obfuscated or virtualized stubs
  remain unresolved. Alias/stub counts and budget/map state appear in the artifact report.

## Static UPX restoration

- `UpxUnpackPe` restores UPX win32/win64 PE images (pack-header versions 12-14, including
  `--exact`) without execution. It accepts only a checksummed pack header and matching Adler-32
  checksums, decodes NRV2B/NRV2D/NRV2E or LZMA to exactly the declared size, reverses the x86
  call/jump filters, and rebuilds imports, relocations, moved exports and uncompressed resources
  as `upx -d` does. Every read/write is bounds-checked and output is capped. Corruption, an
  unsupported variant, a limit or cancellation publishes no image.
- In Automatic mode ("Auto Unpack"), `autoApplyRecoveredOep` applies a uniquely recovered,
  unambiguous CRT entry that lands in an executable decoded section as the OEP in the same pass,
  so the result is a complete entry-validated image rather than an analysis-only dump needing a
  second "use candidate OEP" step. For a VMProtect target the header entry is the VM stub and
  this is the real OEP; runtime startup is still not verified and virtualized code is not devirtualized.
- Static Packed-PE Recovery tries UPX first in Automatic mode; a restored image's entry comes from
  the original header, so it is trusted. `upx_unpack_test` compares committed UPX 5.3.0 fixtures
  byte-for-byte with `upx -d` output; regeneration is described in `tests/fixtures/upx`.
- Packer triage routes UPX to static recovery only when the pack header validates; a stub
  without one (scrambled or modified UPX) keeps the Adaptive Unpack route and says why.

## Static packer triage and payload discovery

- `DetectPacker` runs on the load worker over the pristine PE and in Binary Tech. Families come
  from entry-stub signatures, case-insensitive section names and explicit header markers; generic
  evidence (virtual-only or W+X code, entry placement, per-section entropy, loader-only or
  one-import-per-DLL tables, TLS callbacks) forms a noisy-or score. Installer markers count only
  in the overlay; managed markers must be exact NUL-delimited identifiers; managed-image `.text`
  entropy is weak evidence. Verdicts, routes, suggested strategies and tail-jump OEP hints are
  scored hypotheses with retained evidence and never select an OEP or start a workflow.
- A structural "pack the output" detector names VMProtect/Themida/Enigma/Oreans images whose
  original sections are stripped to virtual-only with a renamed raw-backed payload section, even
  when the section names are randomized (UPX never matches, because it renames every section).
  Such images route to Static Packed-PE Recovery, which strips only the outer compression layer
  and also surfaces follow-on `main` / `rust_main` / `rust_lang_start` RVAs when UCRT `invoke_main`
  and Rust `lang_start` shims are present; virtualized functions are not devirtualized. Once static
  recovery restores raw-backed `.text` and OEP while retaining high-entropy protector stub sections
  and 1-import-per-DLL tables, `DetectPacker` classifies the artifact as `Suspicious`
  (`residual-protector-sections`, `VMProtect-class protector`) and routes to Passive Process Dump.
- A passive process dump runs the static CRT entry recognizer (`RecoverPeEntryCandidates`) on its
  capture and surfaces a unique candidate (`PassiveDumpResult::recoveredEntry`) with whether it
  validates against the capture. For a packed target the header entry is the stub, so this is the
  real OEP. It is surfaced, never auto-adopted: the analyst can either rebuild directly from the
  existing capture (`RebuildPassiveDumpFromCapture` / `rebuildFromCapture`) or re-dump with it as
  the manual OEP to produce a validated artifact.
- A tail-jump hint is a FILE VA from a recognized stack-restore/jump shape into an executable
  section with no file bytes. The Adaptive Unpacker rebases only its RVA onto the observed
  module base, and only after observation reports that base.
- `ScanEmbeddedPayloads` finds embedded PE images that are plain, XOR-encoded (1-16 byte keys
  recovered from the standard DOS-stub plaintext), base64/UTF-16 base64, hex text, zlib/gzip or
  aPLib. Every hit is decoded and structurally validated; truncated images stay marked
  incomplete. Scans, decodes, probes and result counts are bounded and cancellable. Binary Tech
  re-decodes a selected payload from the document's immutable bytes on the artifact worker.
- `packer_detect_test` and `payload_carve_test` use synthetic images that pass the real PE
  parser; forwarder and stub recovery are in `adaptive_unpack_test`.
