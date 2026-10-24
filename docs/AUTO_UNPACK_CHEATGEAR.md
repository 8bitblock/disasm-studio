# Automatic packed-PE recovery — 15 October 2026

## User workflow

Open a disk-layout PE and choose **Debug > Auto Unpack...**, or **Auto Unpack...**
in Ctrl+K. The command immediately queues automatic static recovery and opens the
existing progress, evidence and artifact-saving dialog. It resets any retained
manual entry point. The configurable **Static Packed-PE Recovery...** command is
still available.

The worker reads the exact path and checks the loaded content hash and size.
Enabled patches require saving and reopening first. The original stays loaded
until the user saves and chooses to analyze a recovered artifact. An unresolved
result offers **Review Adaptive Unpack...** for the same original source; that
button opens the live workflow without executing anything.

## Current example and evidence

The inspected file was `C:\Users\Oliver\AppData\Local\CheatGear\cheatgear.exe`,
35,962,368 bytes, SHA-256
`acc708e1fae25f41d1828c133b80f4fe0a72e8fabbb7286f2dba0d26a67b5da7`.
REA `inspect_managed_artifact` independently identifies a native x64 PE with
nine sections and no CLI metadata. Its evidence ID is
`ev_2cd71b362fe4b577dc3c238400d72a771526e01fb584c34fa856cafa324d385e`.
Native REA decompilation was unavailable because no IDA/Ghidra provider was
configured. No provider configuration was changed. The old IDA sidecars were
excluded: the existing startup investigation identifies them as an older build.

Direct byte parsing and the production unpacker found a six-block
VMProtect-style PACKER_INFO table at file offset `0x3356BA`, including its
properties descriptor. The LZMA properties at `0x2227` are `5D 00 00 00 01`
(16 MiB dictionary). The table matches all six virtual-only initialized
destinations despite renamed protector sections. This is evidence for the
container layout; it does not establish every protection used by the program.

The baseline probe recognized the table but decoding failed on its first block.
The compressed stream includes raw section padding beyond `VirtualSize`:

| Section | Destination RVA | VirtualSize | Decoded bytes | Extra file padding |
| --- | --- | ---: | ---: | ---: |
| `.text` | `0x1000` | 23,955,814 | 23,955,968 | 154 |
| `.rdata` | `0x16DA000` | 6,198,616 | 6,198,784 | 168 |
| `.data` | `0x1CC4000` | 305,192 | 287,744 | 0; remaining virtual bytes are zero-filled |
| `.pdata` | `0x1D0F000` | 306,360 | 306,688 | 328 |
| `.tls` | `0x1D5A000` | 1,017 | 1,024 | 7 |
| `.,]m` | `0x1D5B000` | 16,111,550 | 16,111,616 | 66 |

Independent Python liblzma decompression reached a real end marker for each
stream. Five outputs equal `alignUp(VirtualSize, FileAlignment)` with
FileAlignment 512. The recovered `.text` tail contains `0xCC` bytes, so discarding
or zeroing alignment bytes would lose observed data.

## Implementation

- Validated PACKER_INFO LZMA blocks admit file-alignment padding only within
  SizeOfImage and before the next occupied section. Stored and manual plans
  retain their stricter explicit bounds.
- The raw LZMA decoder may parse an end marker exactly at its output bound.
  Literal, short-repetition and match emissions still reject an overrun before
  writing. Reaching the bound without a terminator is not successful recovery.
- Recovered tails are represented in the mapped header's raw size for PE
  reconstruction; the original VirtualSize and source bytes remain unchanged.
- Cancellation checks use crossed intervals, including match emissions that
  skip exact 4 KiB multiples.
- Embedded LZMA discovery also scans renamed sections and the file overlay.
  Generic candidates must decode to a complete structurally validated disk PE;
  an arbitrary compressed resource is not mapped into an omitted code section.
- A bounded list of candidate headers is tried in ranked order. Invalid early
  streams no longer hide later valid payloads. Exact declared output lengths,
  cancellation and the existing memory/input/output budgets remain enforced.
  Candidate-cap and untried-candidate reporting preserve the search limits.

## Real-target result and limits

The production automatic path recovered all six blocks and reconstructed an
82,823,680-byte disk PE in approximately 1.14 seconds on the inspection host.
All six reconstructed disk sections and mapped sections exactly matched the
independent decoder's SHA-256 values, including nonzero padding. The installed
source SHA-256 was unchanged. CheatGear and its plugins were never executed.

The recovered disk artifact SHA-256 is
`8820009eef322669c02b454877b9f804fd33d8ca1e5c916e59429f7bcab5cc7c`.
The retained mapping is 82,862,080 bytes, SHA-256
`bd7bd78efe1ef8b844272eae922f7ef522f7aca7193e8af2eac70cac92eacf58`.

This is an **analysis artifact, not a verified runnable or fully deprotected
program**. Entry RVA `0x36C8992` remains in the protected loader and is correctly
untrusted. The recovered section named `.pdata` is not the active exception
directory. Follow-up analysis found that the PE header points to a separate,
valid runtime-function table in a retained protector section. Section names
alone must not drive exception-table repair. Further runtime transformations,
virtualized logic and import/OEP recovery are outside the initial demonstrated
result. Decompression success does not establish their removal.

Local evidence and reproducible verification are retained under
`build/cheatgear-unpack/`: `rea-evidence.json`, `current-layout.json`,
`current-lzma-decode.json`, `baseline-report.txt`, `fixed-report.txt`,
`fixed-verification.json`, `run_verification.ps1` and `verify_output.py`.
`CheatGear.analysis.exe` is the separately saved reconstructed artifact. No
third-party executable bytes are included in the repository's test fixtures.

## Regression coverage

- Synthetic PE32/PE32+ packed sections cover renamed containers, alignment
  padding, exact-limit end markers, preserved disk bytes/VirtualSize, short
  initialized streams, truncated terminators and overrun/overlap refusal.
- Candidate regressions cover decoys before valid streams, renamed sections,
  overlays, invalid generic outputs, explicit output lengths and bounded retry.
- The production App fixture covers immediate automatic enqueue, retained
  manual-OEP reset, patched-source refusal, checked input identity, on-disk file
  replacement rejection and a detached debugger throughout.

Final verification passed:

- Release x64 build and embedded GameMaker helper verification:
  `build/cheatgear-unpack/release-final-build.log`.
- `static_unpack_test`, including all new padding/candidate cases:
  `build/test-results/20261015T093935504Z-d7c9ac4891e5495b9b9bc32019c14e78/`.
- `pe_unpack_test` and `unpack_engine_test`: passing runs under
  `build/test-results/20261015T093507848Z-8847faca7884404f901e4ec04a2c5353/`
  and `build/test-results/20261015T093507858Z-8eae00d9c863419191ab80f2c464d18b/`.
- Production `release_workbench_test` linked against 129 current object
  snapshots: zero failures, including the new Auto Unpack worker/source tests.
  Log: `build/cheatgear-unpack/ui-final.log`. Desktop/compact popup captures in
  `build/cheatgear-unpack/captures/` were visually inspected; source wrapping,
  diagnostics, save and adaptive-review controls fit.
- The final-source target recheck reproduced the same recovered disk/mapped
  hashes and six independent section matches. Decode plus rebuild took 2.34 s
  during concurrent UI verification; timings are observations, not a guarantee.
  See `final-run.log` and `final-verification.json` in the evidence directory.
- The normal production `BinaryFile::load` also opened the recovered artifact
  as x64 PE32+ with nine sections and 23,955,968 file-backed executable `.text`
  bytes. This took 0.045 s and did not execute the target. Evidence:
  `build/cheatgear-unpack/load-analysis-run.log`.

Built DisasmStudio SHA-256:
`48F7B688AEC33AA3E97D0950995FC14AD610A187DF884A1614ABAECC8CC470EE`.

## Follow-up: recovering the entry candidate

The current recovered image contains one strongly supported MSVC x64 CRT entry
candidate at RVA `0x1636200` (preferred VA `0x141636200`). Its exact 18-byte
wrapper calls cookie initialization at RVA `0x1636214`, then tail-branches to
CRT startup at `0x1636084`. The cookie initialization reads the same cookie
address named by the active load-config directory, RVA `0x1D0A200`, and compares
it to the MSVC initial cookie constant. The active exception table contains an
exact function record for the wrapper at RVA `0x4EFDF84`.

Focused decoding also finds a call from CRT startup to the application wrapper
at RVA `0x235F80`. These are static observations. They do not establish that the
protected loader has transferred control there, or that its import/TLS
initialization has finished.

The active exception directory is RVA `0x4EB74F0`, size `0x4D5D4`, with 26,407
sorted in-image runtime-function records. Its first 25,530 records describe
original `.text` functions. The reconstructed section named `.pdata` is not
this table and must not replace it. The recovered TLS callback list includes
protected initialization at RVA `0x2D82091` followed by RVA `0x15F0B20`.
Protected import-call stubs remain reachable. The absence of a relocation table
matches the fixed preferred-base image flags; it is not proof of a missing
relocation repair.

The metadata interpretation follows the active directory pointers in
[Microsoft's PE format specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format),
including the VA-based security-cookie and TLS callback fields. It does not use
section names to assign loader semantics.

### Unpacker changes

- `Core/PeEntryRecovery` recognizes a narrow, supported x64 CRT shape in a
  complete mapped image. It combines instruction-aligned wrapper/cookie/CRT
  evidence with the active runtime-function and load-config directories.
- The scan is bounded and cancellable. Malformed or overlapping sections,
  incomplete tables, exhausted limits, cancellation and multiple qualifying
  wrappers publish no unique candidate. Unsupported entry shapes remain unknown.
- Automatic static recovery runs this scan after complete section recovery.
  Discovery does not rewrite the entry. The result and report retain exact
  supporting RVAs and distinguish static evidence from execution observations.
- The popup offers **Use candidate OEP for reconstruction** for an explicit,
  source-checked reconstruction. Changed path/hash/revision or enabled patches
  retire/refuse the action. Candidate-derived OEP drafts cannot carry into a
  different source.
- A manual static OEP must belong to an originally executable section; static
  recovery cannot manufacture executable permission for a data address. Live
  reconstruction retains its existing separately observed-permission behavior.
- Reports and save controls distinguish entry validation from runtime
  verification. A structurally valid PE or chosen OEP never implies a verified
  runnable application.
- Debugger launch errors now identify Windows elevation error 740 directly,
  with the required restart-and-retry action.

### Runtime evidence boundary

The prepared diagnostic uses the production debugger with a fresh contained
launch, checked process/session/module identity, hardware execution breakpoints
and validity-bearing memory captures. It limits the owned target to 30 seconds
and terminates only that target. It does not attach to an unrelated process,
change code bytes or alter anti-debug settings.

The first normal launch failed with Windows error 740, and the first UAC prompt
was canceled. After the user approved retrying the bounded elevated run, three
contained debugger launches succeeded with `TokenElevation=1`. Every owned
target was terminated and detached during cleanup; the original executable
remains unchanged.

The second and third runs reached the first protected TLS callback at RVA
`0x2D82091` with `DLL_PROCESS_ATTACH`. They did not reach the application TLS
callback, protected header entry, or CRT candidate. All six compressed
destination sections were still zero. Only six loader API-pointer slots changed
between that callback and the final pause. The final main-thread context was
inside the exact installed ntdll's `NtRaiseHardError`, before decompression.

The third diagnostic verified the target/local ntdll file identity, export RVA,
syscall stub bytes, pending service register, paused context, and declared
parameter count before reading the notification's Unicode parameters. It
reported: "A debugger has been found running in your system. Please, unload it
from memory and restart your program." This directly establishes the startup
obstacle for these debugger-attached runs; it does not identify the individual
detection check. The diagnostic did not change anti-debug policy or target code.
Existing stack-frame symbol names are export-nearest guesses, so only their
module offsets are used as evidence.

A normal launch without a debugger, a confirmed initialized image, and restart
of the exact reconstructed output are still needed before calling it runnable.

#### Passive restart comparison

Subsequent diagnostics use the production passive capture service: normal
`CreateProcess` without debug flags, a one-process kill-on-close job, exact
source SHA-256/file identity, a capture requested at five seconds, cooperative
cleanup at 25 seconds and a 30-second helper deadline. A short final process
suspension provides a coherent image; cleanup confirms the owned process exited.
No input is sent to the application's UI.

| Exact input | Observed startup | Evidence directory |
| --- | --- | --- |
| Installed original, SHA-256 `acc708...5da7` | Visible `CheatGear` window; all 20,230 pages captured | `runtime-passive-original/` |
| Byte-identical original copied to the output directory | Same visible window; code/import bytes match the installed original capture | `runtime-passive-control/` |
| Static reconstruction with CRT candidate entry, SHA-256 `60f4a6...4b55` | Exited with `0xDEADC0DE` before the capture point | `runtime-passive-candidate/` |
| Static reconstruction preserving protected entry, SHA-256 `882000...cc7c` | Alive at five seconds, no target-owned window; loader initialization incomplete | `runtime-passive-analysis/` |

The original/control comparison rules out output-directory location or renamed
executable alone as the candidate's startup failure. It does not prove the
cause of that failure. The initialized original has 36 additional resolved API
slots in `.rdata`, three changed inline eight-byte cells in `.text`, and many
encoded inline cells in the recovered protection code. These cells are not
plain IAT addresses. Writable `.data` and protection state contain process-
specific pointers and are not reusable as a fresh process image. The active
exception, load-config and TLS directories remain unchanged. Copying the whole
live image or removing protected TLS is therefore not a justified repair.

The PEB-only debugger experiment also exposed a missing initial-stop case:
clearing `BeingDebugged` at process creation can suppress the loader's optional
debug breakpoint. Its 30-second watchdog terminated the owned process; it did
not establish a real-entry observation. This is separate from the passive
artifact failures above.

The later passive main-thread diagnostic decoded the preserved-entry image's
actual notification: the protector reports that the file was corrupted or
manipulated. The read used the authoritative `CreateProcess` initial-thread
handle, a balanced short suspension, an unchanged context, exact installed
ntdll/export/stub matching, and only declared bounded Unicode parameters.
Evidence: `runtime-passive-analysis-v2/main-thread-hard-error.txt`.

Experimental reconstructions retained the original packed raw layout and
appended the decoded sections. One exited with `0xDEADC0DE`; a variant with
zero-filled page gaps reported the same file-integrity notification. An early
capture contained a `.rdata` prefix in `.text`'s virtual tail, but subsequent
`SEC_IMAGE_NO_EXECUTE` tests mapped that tail as zero for the original, every
reconstructed variant, and an authored short-section fixture. The extra bytes
therefore appeared after startup began; attributing them to Windows file-page
mapping was unsupported. No production layout change was made on that basis.
See `map-slack-probe.log` and `runtime-passive-layout-early/`.

A further contained passive run reached the visible CheatGear window and
captured eight main-thread frames using exact process/thread handles and the
runtime exception tables, without symbol or PDB lookup. The chain includes
the runtime continuation `0xDE8C90` and application wrapper continuation
`0x235FAC`. The active exception table has no record for that non-leaf wrapper
(`sub rsp, 0x38; ... call; add rsp, 0x38; ret`), so the unwind stopped before
the expected CRT caller. This corroborates the application path, but does not
prove the entry transfer or the missing caller. The thread resumed within the
500 ms bound and the owned process was terminated. Evidence:
`runtime-passive-stack/` and `app-wrapper-unwind-inspection.txt`.

The follow-up `runtime-passive-stack-v2/` retained exact 128-byte stack blocks
while that same thread was suspended. The wrapper frame has PC `0x140235FAC`
and SP `0xBAFEE0`; its verified `0x38`-byte allocation places the saved caller
at `0xBAFF18`. That slot contains `0x141636190`, exactly the continuation after
CRT startup's call at RVA `0x163618B` to the wrapper. This is runtime
corroboration of the recovered CRT/application path and supports entry candidate
RVA `0x1636200`; it is not a trace of the first instruction of the entry wrapper.
The frame block SHA-256 is
`8959deb379ea27c8ea6e273b8e56092c7de1e7b0b4b8b13133eaf66cad69ab73`.

An experimental TLS bootstrap restores the exact original 1 KiB header before
calling the preserved original TLS callbacks, while retaining decoded sections
on disk. The reviewed v2 keeps the original IAT directory and adds a descriptor
for `VirtualProtect`; its non-executing mapping checks passed. Its first passive
startup exited with `0xC0000005` before capture. It remains a failed diagnostic
artifact, is not included in the automatic unpacker, and does not establish a
valid general header-restoration repair. See `header-compat-v2-verification.json`
and `runtime-header-compat-v2/`.

A separate authored loader fixture isolated an import-layout defect in that
experiment: with the original IAT directory unchanged, an added descriptor's
FirstThunk on an RX page exited with `0xC0000005` twice; identical metadata on
an RW page reached the authored entry and exited with its expected `0x35`
twice. The unchanged authored control also passed twice. These runs required
no elevation and executed no CheatGear code. This supports separating the
experimental bootstrap's executable code from writable import metadata; it
does not prove that CheatGear's subsequent initialization will succeed.
Evidence: `iat-loader-fixture-results.json`.

The v3 artifact separates RX code and RW metadata. Its passive run successfully
resolved the appended thunk, kept those pages RX/RW, and restored all 1,024
original header bytes exactly. Nevertheless, it reached the same verified
file-corruption notification with no application window. Header restoration
alone is therefore insufficient. The v3 SHA-256 is
`deb445b75473b20a7f7254c7a9f7d2af0b0efcb378e14f439115af557d3c4561`;
evidence is under `runtime-header-compat-v3/`. No header bootstrap is shipped
in the automatic unpacker.

### Runtime workflow fixes and verification

- Observed-import rebuilding no longer publishes a minimum-to-maximum IAT
  range across unrelated sections. An authored Windows fixture proved that
  this made intervening writable data and executable code read-only. The
  rebuild now preserves a safe narrow original range, excludes thunk runs
  already on uniquely owned writable pages, and derives a new range only
  inside one bounded read-only, non-executable owner. Ambiguous backing,
  terminators or rounded-page ownership reject the rewrite transactionally
  with an explicit warning and unchanged reconstruction counters. Focused
  regressions pass; the fixed authored file retains write/execute permissions
  and reaches its expected exit twice. Baseline and fixed evidence:
  `iat-span-fixture-results.json`, `iat-span-baseline/`, and
  `iat-span-fixed-results.json`.
- Final validation after the IAT fix passed Release x64/helper verification,
  `pe_unpack_test`, `static_unpack_test`, `unpack_engine_test`,
  `passive_dump_test`, and the production ReleaseWorkbenchOnly UI suite with
  zero failures. All 130 linked production objects match before and after the
  UI run. Current executable SHA-256:
  `f8662da94b88a49cdee7767cf9c268ff510f44582fe7bfc04bf5df77a91da192`.
  See `final-iat-build-verification.json` and the `final-iat-*.log` files.
- Ordinary EXE launches requesting an initial stop with PEB normalization now
  hold the real `CREATE_PROCESS_DEBUG_EVENT` before TLS. The actual primary
  thread context is published; no entry RIP is fabricated and no breakpoint is
  planted into still-empty code. Later loader breaks retain their own handling,
  and owned software breakpoints keep priority over a raced Pause request.
- A contained authored child regression verifies a zero TLS counter at that
  stop, a checked hardware breakpoint at the TLS callback, and subsequent
  execution. Lifecycle and existing breakpoint/pause regressions also pass.
  The exact CheatGear run in `runtime-pre-tls-v6/` independently confirms the
  pre-TLS stop and first TLS hardware hit.
- PEB-only and process-query concealment experiments still reached the
  debugger-detection notification. A broader profile using existing controls
  stopped at an access violation before entry; no automatic continuation or
  successful bypass is claimed. Clock synthesis and RDTSC interception stayed
  off. Explicit Windows Pause can produce no event while `BeingDebugged` is
  cleared; entry-directed and hosted launches remain separate existing paths.
- Adaptive reconstruction now binds the retained source document, image
  generation, path, hash and revision to the exact target session and main
  module path/base/size/load generation. Admission, capture and publication
  revalidate ownership, memory reads use checked session APIs, and stale reviews
  retire their addresses/OEP/baseline. Rebuild/resume controls use the same guard.
- Static, Adaptive and Passive save/report wording distinguishes entry
  validation from a tested fresh startup. A selected executable OEP cannot
  promote a reconstruction to runnable by itself.
- The final ordering-corrected Release build and production UI suite passed
  with zero failures. All 130 linked production objects match the final build;
  desktop/compact captures were reviewed. Evidence is under
  `build/cheatgear-oep/final-runtime-ordering-*`. That earlier revision's SHA-256:
  `b96ee1291ddd8f53cf4d337dc6a30c9a39b1aa5333367d99e3a7db3ba2ba7263`.

Evidence is retained in `build/cheatgear-oep/`: `offline-evidence.json`,
`crt-detail.log`, `entry-probe-run.log`, `runtime-normal/diagnostic.log`,
`elevated-invocation.txt`, the reviewable `native_capture*.cpp` diagnostics,
`runtime-elevated-approved/`, `runtime-wait-probe/`, and
`runtime-error-text/diagnostic.log`. Each successful run retains raw images and
per-page validity, read-length and protection sidecars. Invocation JSON files
record the exact helper hashes, arguments, PIDs and completion codes.
The independent recognizer scanned all 26,407 records in approximately 0.0003 s
and returned only RVA `0x1636200`; it reported no ambiguity, truncation or
cancellation.

The separate candidate reconstruction is
`build/cheatgear-oep/CheatGear.entry-candidate.exe`, 82,823,680 bytes, SHA-256
`60f4a6637c99b90273d6de884828bebb57d8b2adc4f8210be3f5e7cefa4f4b55`.
Verification against the analysis image shows that only
`IMAGE_OPTIONAL_HEADER64.AddressOfEntryPoint` at file offset `0xA0` changed.
All nine section headers/content hashes and all 16 data-directory entries are
unchanged, including the 39 import descriptors. Automatic recovery still emits
the byte-identical analysis image with its original entry and a separate
candidate. The explicit second reconstruction uses the candidate and retains
the runtime-unverified report. Reproduce with
`build/cheatgear-oep/run_candidate_artifact.ps1` and
`build/cheatgear-oep/verify_candidate_artifact.py`; see
`entry-candidate-verification.json` for the full comparison.

### Follow-up validation

- `pe_entry_recovery_test`, `static_unpack_test`, `pe_unpack_test` and
  `unpack_engine_test` passed. The fixtures cover instruction/cookie/metadata
  mismatches, ambiguous entries, bounds, cancellation, explicit reconstruction
  and refusal of data-section entry points.
- Release x64 and the embedded helper resource verification passed. Log:
  `build/cheatgear-oep/release-build.log`.
- The production `release_workbench_test` passed with zero failures, including
  source-bound candidate actions, patched-source refusal, source-switch OEP
  retirement and honest save labels. Log: `build/cheatgear-oep/ui-verified.log`.
  The initial test used identical content, which the document manager correctly
  reused; its replacement asserts a real path/hash transition while preserving
  the same base and entry range.
- All 130 production object snapshots match the final build. Native compact and
  desktop popup captures were visually reviewed under
  `build/cheatgear-oep/ui-captures-final/`.
- `final-build-verification.json` records the unchanged original SHA-256 and
  final DisasmStudio SHA-256
  `2dd043e82857b3d0fc6e7408c678ab0e7ee6d83d7cf2f9c64c8994d6ddff69c6`.

These checks validate the unpacker implementation and artifact structure. They
do not replace a successful initialized CheatGear capture and output restart.

### Remaining initialization investigation

The retained offline analysis now follows protected import consumers using
fresh emulated registers and stack, without executing external code. The initial
source-bound native-call batches yield 558 accepted call scenarios and 233 unique
eight-byte cells. For each scenario, two register states and two signed cell
perturbations reproduce the corresponding destination change. The manifest
`build/cheatgear-oep/encoded-import-cell-map.json` records DLL/export candidates,
module RVAs, inverse address adjustments, source hashes and unresolved cases.
It must not be interpreted as complete import recovery. The older 616-entry
inventory mechanically split changed byte spans; eight actual reads begin
outside those candidate boundaries, demonstrating why diff boundaries cannot
be treated as authoritative pointer boundaries.

The protector also owns a separate native CRT state island. Its DLL-reason
dispatcher at RVA `0x1D79E90` and wrapper at `0x1D79FCC` expose initialization
of a heap, fourteen locks, per-thread storage, command-line/environment/argv
tables and standard I/O. The exact stack-v2 comparison contains 43 groups /
695 changed bytes. Several apparent pointers are process-encoded callbacks or
encoded null values, and others refer to fresh allocations. None of this
writable snapshot can safely be transplanted into a restart artifact.
`build/cheatgear-oep/protector-initialization-dependencies.md` and its JSON
companion retain exact bytes, references, cookie pairs, template hashes and
the unresolved original startup linkage.

The active application TLS template and callbacks remain unchanged. Its
application callback at RVA `0x15F0B20` has thread-detach work that must be
preserved. The secondary CRT, protected imports and application entry remain
separate reconstruction obligations. No runnable CheatGear output has yet
passed a fresh launch; the production executable and its validation above
remain unchanged by these scratch investigations.

### Fresh secondary CRT initialization probes

The expanded, source-bound offline import manifest now contains 490 verified
cells with zero conflicts and 4,388 fresh perturbation cases. These are measured
additive import-cell formulas, not captured addresses to reuse. Ambiguous export
aliases remain excluded from the scratch reconstruction unless the exact
same-address Nt/Zw alias pair permits an explicit spelling choice.

The v2 initialization-only probe was not launched: Windows canceled its UAC
prompt. A separate v3 diagnostic requests ordinary user privileges in its own
manifest; the installed original remains unchanged. Its loader resolves fresh
imports, the authored repair shim changes only verified cells, and the original
secondary cookie initializer runs before the native CRT dispatcher. The original
application TLS callback remains present. Eight offline authored-bootstrap cases
cover normal execution, other TLS reasons, page restoration and API failures.

The actual v3 process reached the cookie checkpoint with a new nondefault cookie
and exact complement. It then failed at RVA `0x22B8509`, before the CRT completed.
The paused stack and exact source bytes identify an omitted `SetHandleCount`
cell at `0x1D6C3DB`: adding `0x118E5016` to its unchanged static value gives the
observed invalid target `0x18A873059222DC22`. Two independent emulated register
states reproduce the same pre-RET instruction and top two stack words. This
mapping was added for the next diagnostic. The contained v3 process was
terminated, and no successful application restart is claimed.

Evidence is retained in `build/cheatgear-oep/runtime-crt-probe-v3/diagnostic.log`,
`crt-probe-v3-fault-cell-correlation.json`, and the source-bound import manifest.
The probe executable is an initialization-only diagnostic requiring its fixed
debugger parent; it is not a runnable CheatGear deliverable. These scratch
changes do not alter the final tested production executable:
`f8662da94b88a49cdee7767cf9c268ff510f44582fe7bfc04bf5df77a91da192`.

The v4 probe includes that exact missing-cell repair. Its actual ordinary-user
run reached both checkpoints, returned `EAX=1` from the secondary CRT and exited
with the authored success code 53. The parent confirmed process cleanup and an
unchanged installed source. Artifact SHA-256:
`85b2e8e2a07ac72288f7cfcc62c1eb35e053390e45163e1eaaffb4fb3276e2da`.
See `runtime-crt-probe-v4/diagnostic.log` and
`crt-probe-v4-independent-review.json` under the same evidence directory.
This proves the tested fresh secondary CRT initialization sequence, not full
application startup, thread/detach equivalence or completeness of import repair.

The v5 diagnostic restores the loader stack and tail-jumps to primary entry
`0x1636200` after that successful secondary initialization. Actual execution
reaches primary CRT startup, but fails before any observed window: a missing
`ucrtbase!_crt_atexit` cell at `0x21B3E28` produces the exact invalid target
at `RET 8` RVA `0x20A8593`. Exception unwinding then encounters a second missing
cell, `VCRUNTIME140!__C_specific_handler` at `0x21F935F`, causing recursive faults
at `0x1D692E6`. Both identities have source-bound decoded calls, fresh-state
perturbation checks and exact static-value/runtime-target correlations. The
diagnostic process was terminated; the installed original hash is unchanged.
`crt-probe-v5-runtime-summary.json` summarizes the retained log without replaying
its repeated exceptions. Later diagnostic parents stop after eight repeated
faults or 128 exception events as well as retaining their time deadline.

### Latest retained result — 2026-10-16

The completed primary-CRT inventory expanded the manifest to 547 verified cells,
zero conflicts and 4,952 fresh perturbation cases. The v6 diagnostic applies 532
unambiguous or explicitly permitted encoded repairs plus 35 direct import slots.
It progresses past the earlier CRT failures into an application callback, where
alias-skipped cell `0x20CAA37` fails. Its current Windows export address belongs
to both `RegisterClipboardFormatA` and `RegisterWindowMessageA`. The observed
`Winit::SetRetainMaximized` argument and exact zero-result path naming
`RegisterWindowMessageA` support a source-bound, explicit choice for that call
site. The complete alias list and limits remain in
`crt-v6-callback-fault-binding.json`; this is not a global rename or proof of
future DLL equivalence.

The v7 scratch artifact adds that one explicit choice, retains the same fresh
initialization sequence, and passes eight authored-bootstrap plus two entry-ABI
checks. Its actual ordinary-user run gets past registration but fails at native
RVA `0xBB6E14`, with `R14=0xDDAB09BFD39495AE`. The next fault has not been
classified. No visible window was observed. The parent confirmed termination of
its owned process, and the installed original remains unchanged. The artifact
SHA-256 is `8ad53a57ee24cceaedc8e7f94b964971080dab51595bb88f61899cba821c8502`;
evidence is in `crt-probe-v7-runtime-summary.json` and its invocation/completion
records. It still requires its diagnostic parent and is not a runnable output.

Automatic cybersecurity review rejected both the broader remaining-thunk scan
and the follow-up fault-analysis subtask, citing possible cybersecurity risk.
Those rejected diagnostics were not retried through another route. The 717-entry
pre-tail inventory therefore remains candidate-only; no completion or recovery
claim is made for that scan.

The production auto-unpacker changes remain the already tested LZMA, entry
candidate, IAT-layout, capture ownership, debugger lifecycle and honest-status
fixes. The scratch encoded-import repair and secondary-CRT bootstrap have not
been integrated as an automatic runnable reconstruction. The retained design
`encoded-import-production-design.txt` describes the additional strict tracing,
alias provenance and restart-plan work required; it is not an implementation.

### Direct-export identity preservation — 2026-10-16

Both passive and debugger import observation now retain bounded sets of direct
export identities instead of silently picking one name for an address. Name
tables are independent of the function table, so several names referring to one
EAT entry remain visible. Missing, malformed or capped name evidence remains
incomplete; it cannot become an invented ordinal-only import. Forwarders remain
unresolved and are reported as a limitation of the captured direct-export scope.

The PE writer preserves a validated original ILT before considering address
observations. For other slots, only a complete, unique loader identity is
eligible. Ambiguity, incomplete alternatives and conflicting observations leave
the captured slot unchanged. Repeated identical evidence is deduplicated; DLL
names compare without case, while export names remain case-sensitive. The writer
also rejects an oversized observation list rather than selecting a prefix whose
unexamined tail could contain a conflicting identity. Passive results expose
ambiguous and incomplete slot counts, and Adaptive reports capture limitations.

These are generic reconstruction fixes. They do not resolve CheatGear's remaining
encoded-pointer or startup failure, and they do not integrate the scratch
bootstrap as a runnable automatic result. Its latest retained runtime outcome
remains the v7 failure described above.

Verification for this revision passed the PE writer, passive capture, static
unpacker and adaptive engine Core suites, including authored alias/invalid-input
fixtures. The Release x64 build and embedded-helper check passed. The production
release-workbench UI test passed with zero failures, including ambiguous and
incomplete slot counts; all 130 linked production objects match the final build.
The final executable SHA-256 is
`c612a83fc05b786d5fa0961ccb257f49df0fd7e9aadf1b84fe4acd0715aaea0a`.
`build/alias-fix-final-verification.json` records source hashes, object comparison,
the unchanged installed original and the explicitly false runnable-verification
state. Build/UI logs use `build/alias-fix-*`; focused test summaries are retained
under `build/alias-fix-tests` and `build/test-results`.

### Further generic PE initialization repairs — 2026-10-16

A source-only audit found two additional reconstruction defects and reproduced
them with authored PE images. These findings do not classify CheatGear's retained
v7 fault or establish its cause; no rejected diagnostic was retried.

- Zero-tail trimming could reduce a section's mapped extent when its original
  raw size exceeded `VirtualSize`. The writer now preserves that original extent
  as virtual zero-filled storage if the new raw size would shrink it, including
  final-section `SizeOfImage`. The fixture retains TLS template/index references,
  section addresses, and nonzero bytes. Before the fix, 16 assertions failed and
  Windows rejected both trimmed `VirtualSize == 0` fixtures while their untrimmed
  controls mapped. After the fix, both trimmed images map successfully. These
  `SEC_IMAGE` checks execute no entry point or callback and prove mapping only.
- Load-config repair could rebase a pointer twice when the runtime and preferred
  image ranges overlapped. The relocation pass now publishes bounded provenance
  for the four handled pointer fields only after its transaction succeeds.
  Repair validates those fields at the output base and separately repairs fields
  that remain at runtime addresses. Duplicate/partial pointer relocations and
  relocations that alter load-config metadata force transactional fallback.
  Authored PE32 and PE32+ fixtures cover positive and negative base deltas,
  mixed relocated/unrelocated fields, malformed later blocks and metadata changes.

The section relationship is consistent with the documented possibility of raw
size exceeding virtual size in Microsoft's [PE format specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#section-table-section-headers).
The Windows mapping observations above come from the authored regression, not
from inferred application execution. No separate exception-directory defect was
found in this scoped source review. Protected initialization, captured mutable
state and full application startup remain outside what these tests establish.

Final verification passed the PE, Static and Passive focused suites, Release x64
and embedded-helper checks, and the production release-workbench UI suite with
zero failures. All 130 linked objects match the final build, whose SHA-256 is
`13ece25eb392d465c44c941b03dfd4dbc38ccecc2c73446d747a4c03f30ac54c`.
`build/loader-fix-final-verification.json` indexes the exact source hashes and
test summaries and records the unchanged installed source. The earlier baseline
failure is retained under `build/layout-trim-baseline`. No new CheatGear launch
was performed, and its latest verified runtime outcome remains the v7 failure.

### Current unpacker checked against CheatGear — 2026-10-16

The current production `StaticUnpackPe` was compiled into the existing file-only
probe and run against the unchanged installed source. It recovered all six LZMA
blocks; mapped and rebuilt disk bytes match the retained independent liblzma
digests for every block. The mapped output remains byte-identical to the earlier
capture (`bd7bd78efe1ef8b844272eae922f7ef522f7aca7193e8af2eac70cac92eacf58`).
The bounded entry recognizer again found the sole candidate at RVA `0x1636200`;
the default output retains the original entry and marks startup unverified.

The rebuilt disk image is 82,823,680 bytes with SHA-256
`e8b273621ec57b609e89d79b69ee915477695fe418588c1a3e31b44220fb2c06`.
Relative to the prior static disk image, only file bytes `0x278` and `0x279`
changed: section `.[nv` now declares its original `0x800`-byte mapped extent
instead of the trimmed `0x6A0`, preserving 352 zero-filled bytes. No decoded
instruction, entry, import identity or directory entry changed in this comparison.

Windows accepted both old and new disk files through
`PAGE_READONLY | SEC_IMAGE_NO_EXECUTE`. Reads of the entry, candidate wrapper,
active exception/load-config/TLS directory boundaries, TLS template/index/table
storage and corrected zero tail matched the new disk mapping. All nonempty RVA
directory ranges fit within their declared sections. These checks resolve no
imports and execute no entry point or callback; they establish image mapping and
storage preservation, not valid protected initialization or a successful launch.
The old image already mapped, so this test does not tie the layout fix to the
retained v7 failure.

Evidence is retained in `build/cheatgear-latest-checks/structural-verification.json`
and `static-run-identity.json`; the first pass before subsequent generic source
work is also preserved under `first-pass`. The installed source hash remains
`acc708e1fae25f41d1828c133b80f4fe0a72e8fabbb7286f2dba0d26a67b5da7`.
No rejected remaining-thunk scan or fault-analysis task was retried, and no new
CheatGear process was launched. The latest runtime evidence remains the v7
failure at RVA `0xBB6E14`, with no verified runnable reconstruction.

The accompanying source review produced two further generic changes:

- Images with section alignment below a page retain the flat file layout
  required by that format: section raw offsets equal RVAs, complete aligned
  section storage remains file-backed, and captured gap/trailing bytes through
  the original bounded `SizeOfImage` are preserved.
  An authored control mapped successfully while the previous writer's compacted
  output failed with Windows error 193 for both trimming settings. Simply fixing
  offsets was insufficient for an all-zero final section; its raw backing must
  also be retained. Normal page-aligned images keep their existing trimming path.
- Retained TLS metadata now receives bounded diagnostics against the emitted
  bytes and output base, covering directory/template/index/list ranges and
  callback termination within 256 slots. Valid virtual zero storage remains
  supported. Missing relocation coverage can therefore expose stale TLS VAs
  after otherwise successful base normalization. These warnings preserve the
  artifact and metadata; they do not infer pointer repairs or promote runtime
  verification. The API comment for `diskImageReady` now explicitly limits it to
  header/section reconstruction.

These findings use authored fixtures. CheatGear has normal page alignment, and
neither change is evidence that its retained startup fault has been resolved.

Final authored regressions cover both trimming settings, reversed section-header
order, zero-filled final sections, nonzero gaps/trailing bytes, short captures,
the output-size cap, and PE32/PE32+ TLS storage in flat-layout gaps. Windows image
mapping confirms these bytes survive; no fixture entry or callback is executed.
The final PE, Static and Passive focused suites passed, as did Release x64,
embedded-helper verification, and the production release-workbench UI suite
with zero failures. All 130 linked production objects match the final build.

The final DisasmStudio executable SHA-256 is
`8e7263a2cebe9f562f3d89b167b0f23a0b57fe98f00d3071906c193c1d44ae29`.
The final source was rerun against CheatGear and passed the same independent
byte and Windows mapping checks, retaining the disk hash above and emitting no
new TLS-range warnings. `build/cheatgear-latest-checks/final-verification.json`
records exact source hashes, test summaries, object matching and the explicitly
false runtime-verification result. Earlier intermediate builds/tests remain
retained evidence and are superseded by this final record.
