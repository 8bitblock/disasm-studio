# Recovered-file analysis and string-search coverage

The workbench should let recovered bytes use the normal FILE/Hex/Assembly,
navigation and search workflows. A saved reconstruction is not proof that its
entry point, imports, TLS, initialization or later runtime behavior are correct.
Existing unpacker entry/runtime-unverified and analysis-only labels remain.

## Browsing while analysis runs

- A newly loaded FILE document receives its lazy listing before string scanning
  and function discovery finish. Assembly can display and navigate file-backed
  bytes while the background passes continue.
- This initial layout has no discovered functions or inferred code/data
  classification. It honors explicit analyst data overrides and the requested
  section visibility/folding. Existing exact/provisional instruction-boundary
  rules still apply.
- The initial layout is uncached, carries the same image epoch and layout
  revision, and only fills an empty view. A refresh retains richer existing rows
  until the final classified replacement arrives. Module analysis retains its
  existing final-only publication contract.

## Searching known text

- The Strings list is a bounded inventory: 100,000 entries, printable runs of at
  least four characters and 512-byte stored previews. Filtering that inventory
  cannot establish that text is absent from the underlying bytes.
- Enter known text in the Strings filter, then choose **Search bytes...** and
  **Search UTF-8 bytes** or **Search UTF-16 bytes**. This hands an exact,
  case-sensitive literal to the existing background Signature Scanner, without
  adding a terminator. Whitespace is preserved. UTF-16 conversion accepts valid
  UTF-8 input, including supplementary characters; invalid input is refused.
- FILE search includes file-only bytes and appended overlays. Mapped results
  retain their virtual addresses; file-only results retain explicit offsets and
  open in Hex. Offset zero is valid. Delayed navigation validates the owning
  document, image generation, content hash, revision and offset bounds.
- Binary View's **Search** navigator and **Results** drawer also retain overlay
  byte-pattern matches. File-only rows say **File +0x...**, open in Hex, and offer
  **Copy file offset**. Their 1,024-result limit includes both mapped and file-only
  matches. These results retain their offsets in Ctrl+K searches as well.
- LIVE direct search uses the existing exact debugger-session ownership and
  readable-memory region scan. It can search heap and stack regions as well as
  modules. Its own result limits and partial-read reporting still apply.
- LIVE string inventory remains a module snapshot. Use **Strings > ... > Scan**
  after execution to refresh it. The UI reports the module scope and coverage.
  No automatic decryption or runtime string construction is implied.

## Live inventory reads

- Strings are read in bounded chunks, with page-segment retries after a failed
  or short bulk read. A hole no longer discards all later readable module bytes.
- Streaming discovery retains runs across contiguous read boundaries, including
  UTF-8 units and UTF-16 pairs. Unreadable gaps and distinct supplied ranges break
  continuity. Preview limits do not split a long run into invented strings.
- Results distinguish requested, attempted and read bytes, supplied/completed
  ranges, reader attempts, result/byte caps and failed jobs. Recovered bulk-read
  failures can have complete supplied-range coverage; unreadable gaps cannot.
  Module enumeration itself is not a proof of complete process-memory coverage.

## Recovered file type

- Static unpack saving determines `.exe` versus `.dll` from the recovered PE's
  own validated header, including when a nested payload differs from its outer
  container. The outer file's extension no longer chooses the payload type.
- Unidentifiable or malformed headers use `.bin` and skip automatic PE loading.
  Header identification is separate from execution readiness.

## Saving while continuing analysis

- A static-recovery save keeps its original bytes and report. Starting another
  recovery or closing/reopening its dialog retires the older save's automatic
  open request; the save itself still completes normally.
- Automatic opening also requires the exact original source document and image.
  A late save cannot take over analysis of a different file.
- If opening was already admitted before a newer recovery began, that document
  load can still finish. Its completion no longer clears the newer result or
  replaces its error message.

## Verification

Verification uses authored binary buffers and PE containers, stub memory readers
and the production-object UI harness. It does not patch or execute CheatGear or
establish a runnable reconstruction of that installed protected build.

- Release x64 and embedded-helper verification passed.
- Focused static-unpack and LIVE-scan tests passed. Authored baselines reproduced
  six LIVE coverage failures and three lost FILE-match/cap failures.
- Both production-object feature UI and full workbench suites passed with zero
  failures. All 130 objects in each test snapshot match the final Release build.
- The evidence index is
  `build/string-workbench-review/final-verification.json`. Release executable
  SHA-256: `286d6e3e9c400ff4580812b2824165c95cd2a0dade05b18ec999f5717a11ab88`.

The follow-up byte-result and save-completion fixes passed the Release x64 build,
focused investigation index/service tests, the full listing/navigation suite and
the separate release-workbench suite, with zero failures. Both UI suites link
130 production objects matching the final build. Authored regressions exercise
overlay/EOF matches, result caps, zero coordinates, stale ownership, actual row
and Ctrl+K navigation into Hex, held save completion, new recovery results,
source changes, close/reopen, and successful/failed document loads.

The follow-up evidence is `build/recovered-workflow-followup/final-verification.json`.
Current Release SHA-256:
`591702ccfd0a7f0704a2e7be99f5aa6cb5e5cab394740e427a5f6813bec18b78`.
