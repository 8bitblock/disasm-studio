# Image loading and assembly

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Image loading and assembly

- `BinaryFile` owns bytes, revisions, checked edits and load errors. Independent
  `PeFormatParser`, `ElfFormatParser`, `MachOFormatParser`, `JvmFormatParser` and
  `GmlFormatParser` builders publish `shared_ptr<const BinaryImageMetadata>` only
  after successful parsing; failure exposes no partial builder. Optional invalid
  tables retain their existing validity/truncation fields. `BinaryMappingView`
  supplies the same checked RVA/VA/file mapping to parsers and image consumers.
  Snapshots share immutable metadata; Raw metadata edits prepare a private replacement.
  Allocation exceptions reach the existing checked image load path. GML cancellation
  remains distinct from malformed input, including a one-shot cancellation predicate.
- **Shared-file fallback and shortcut/reparse discovery.** `BinaryLoadOptions::sharedFileFallback`
  lets callers supply a Win32-free byte reader (such as `ReadWindowsFileShared` with
  `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`) when `std::ifstream` cannot open a
  running or self-updating executable. `ResolveOpenBinaryPath` resolves Windows `.lnk` Shell Link
  files (`[MS-SHLLINK]` binary parser plus COM `IShellLinkW` fallback) and `IO_REPARSE_TAG_APPEXECLINK`
  (`0x8000001B`) execution-alias reparse stubs before image opening. `InstalledAppCatalog` enumerates
  running processes, Start Menu/Desktop shortcuts, `%LOCALAPPDATA%` app roots, and `Uninstall`
  registry entries on a background thread without blocking UI frames.
- **ELF/Mach-O** keep `imageBase_ = 0` and store the absolute VM address in `Section::virtualAddress`,
  so the shared `ptrFromVA`/`vaToOffset` (rva = va - imageBase) math works uniformly with PE.
- **ELF `ET_REL` is the exception to literal section addresses.** Multiple `SHF_ALLOC` sections commonly have
  `sh_addr == 0`; `ElfFormatParser::parse` assigns them checked, alignment-aware, non-overlapping synthetic analysis VAs and
  resolves defined symbols against those same bases. `SHT_NOBITS` has a virtual range but no backing bytes.
- **Raw layout is a real analysis image, not a sectionless fallback.** `initializeRawLayout` creates one
  executable/readable `.raw` section spanning every byte and initially leaves `entryRVA_ = 0` with
  `rawEntryExplicit_ = false` (no fabricated header EP). The Open-as-Raw staging path then validates the
  editable entry with `setRawEntryPointVA` and the detector/user roots with `setAnalysisLandmarks` before
  replacing the current image. Use `hasEntryPoint()` + `entryPointVA()` when consuming entries: an explicitly
  selected RVA/VA 0 is valid. `FunctionAnalyzer` seeds that entry plus every bounded named landmark; only a
  legacy raw image with no explicit entry falls back to the mapped base. The exact selected `Arch` must reach
  the worker: `Arch::X86_16` is a real-mode decoder but receives no x86-32/x64 prologue/ABI assumptions, and
  `Arch::THUMB` remains a distinct fixed decoder mode from A32. Raw
  loads use the normal listing, xrefs, call graph, and background jobs. Reject a mapping when its final VA
  would overflow `uint64_t`; invalid entry/landmark replacement is atomic and must not disturb current state.
- **Firmware detection is evidence, not certainty.** `SniffFirmware` validates declared extents/checksums/
  metadata, caps records and signature work, and marks partial findings with confidence plus explanatory
  evidence. The interactive probe skips files over 512 MiB; the Core scanner otherwise uses bounded head/tail
  windows while fixed reset/descriptor checks still run. Never promote a structural landmark (`code == false`)
  to a function root, treat ARM-mode motif detection as a conservative hint rather than proof, and keep the
  base/entry/architecture controls editable after applying detected defaults.
- **Keystone** (the patch assembler) supports only x86/x64/A32/Thumb/A64 — it returns a clear
  "unsupported" for other arches (disasm via Capstone is broader than assembly support).
- **Resource-directory offsets are relative to the resource base RVA, NOT RVAs** — every
  `IMAGE_RESOURCE_DIRECTORY`/string/subdirectory offset in `PeFormatParser::parseResources` is added to `resourceRVA_`
  before `ptrFromRVA`; only the leaf `IMAGE_RESOURCE_DATA_ENTRY.OffsetToData` is a real RVA. The walk is
  bounded by a visited-entry cap + a depth cap so a self-referential subdirectory can't spin. Each
  `Resource` carries `va = imageBase_ + dataRVA` (for Hex navigation) and a `fileOffset` (for reading
  bytes). The `Core/ResourceDecode` decoders take a raw (bytes, size) span and stay ImGui/Win32-free.
