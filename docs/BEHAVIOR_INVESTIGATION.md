# From a clue to behavior

Right-click a string in Binary View and choose **Trace behavior from this string**, or right-click a decoded x86/x64 instruction and choose **Trace behavior from here**. The existing **Trace related value changes** command opens the same investigation. The window retains its **String action trace** title and now shows **From clue to behavior**.

## Use the evidence

1. **Follow the clue.** Calls and conditions show verified string references or the selected instruction, nearby state reads, comparisons/branches, calls, and possible input setup. A load before a register test remains visible, so the original memory operand is not lost. Value changes retains the ranked arithmetic/store results. Select a row to read its evidence. **Show instruction**, **Show function**, **Find callers**, and **Follow destination / Show related call** open the corresponding FILE location. **Trace from destination** starts another bounded investigation there.
2. **Observe when it runs.** **Add breakpoint** saves the selected FILE instruction through the existing checked breakpoint workflow. Its saved/queued/armed state remains visible in Breakpoints. **Open Live Assembly** requires an exactly matching attached module and rechecks the debugger owner when invoked. Continue manually, perform one action, and compare with idle behavior. Inspect Registers and Call Stack at a hit; the investigation itself does not run the process.
3. **Test and reuse the location.** The AOB uses at most eight contiguous decoded instructions and 64 bytes starting at the selected row, without crossing its basic block. **Copy AOB** copies it; **Test in Sig Scanner** prepares a FILE scan with the exact document owner. Run the scan and inspect its match count, then save useful patterns in the existing signature library. **Prepare patch...** opens a draft for exactly the selected instruction, with its current original bytes. The usual preview, Apply, patch-set and Revert controls retain authority.

The generated pattern starts at the selected instruction, so its displayed patch offset is zero **for that selected instruction**. If you use an earlier comparison as signature context but change the following branch, calculate the branch's offset from the match. Context bytes are search evidence, not an instruction to overwrite the entire AOB. A short pattern can have many matches; select an earlier instruction or a wider region in Assembly when more context is needed. Automatic wildcards cover relative branch operands and absolute/IP-relative memory addresses. Immediate constants, including pushed pointers, stay literal; a wildcard pattern is not a guarantee of portability across runs or builds.

## Choosing the actual change

A string and a nearby number do not identify a command. For example, a constant followed by a string pointer may provide a string length to a display function. Inspect the preceding condition and the callee before calling the constant an ID. A read of an indexed field can be a better lead than the text-producing call, but equal field offsets in different objects do not prove shared state.

A unique AOB identifies bytes. It does not prove that those bytes control the intended effect. A code patch affects future executions of that location while enabled; it does not invoke a function or choose a trigger. For a one-time change, first observe the relevant runtime state at the correct pause, then use the existing Registers or Memory Tools editor for an explicit value change. Those tools retain their own target and write checks. This investigation does not invent object pointers, accepted values, calling conventions or automatic action recipes.

The user's ZenBall/Fireball example motivated this distinction, but there are no executable names, strings, offsets, IDs or game-specific signatures in the investigation implementation. The following worked example records actual target evidence; its addresses belong to that observation, not reusable application rules.

## When the behavior is farther away

The reusable path is **string reference → state read → concrete runtime address → instructions accessing that address → observed behavior → unique AOB → reversible experiment**. The trace helps with the first steps; a data breakpoint connects separate functions through the actual memory they access.

1. Start with the string's **Calls and conditions** leads. Inspect the comparison before the string is selected and follow the string-producing call. Decide whether you found reporting code, input parsing or an actual state change from the instructions and observations, rather than the text alone.
2. Put a breakpoint on the state read and perform the action that reaches it. At the pause, use the current registers to calculate the address of the memory operand. For `[base + index*4 + displacement]`, calculate all three terms; do not treat the displacement as an absolute address. Read the value at the operand's decoded width.
3. Use a hardware **Break on read/write** breakpoint on that concrete data address, with the matching data length. Resume and perform the relevant action. A data breakpoint can stop after the accessing instruction, so inspect the immediately preceding instruction as well as the highlighted instruction. Remove or pause the reporting-code breakpoint if it prevents reaching the action you want to observe. Hardware slots are limited; remove the data watch when finished.
4. Compare what accessed the address during idle/reporting and during the action. This runtime observation is stronger than searching for the same numeric field offset, which can appear in many unrelated objects. Trace the newly discovered instruction if its nearby calls, branches and writes need investigation.
5. Generate an AOB with enough context to identify this code. In **Sig Scanner**, select the intended **FILE** or **LIVE** target, run **Scan**, and require the intended unique result before using its address. **Test in Sig Scanner** prepares FILE provenance; a captured or older FILE image is not a substitute for a current LIVE-memory scan. If that FILE source is stale or unavailable, select **LIVE** explicitly and scan the attached process.
6. Keep the AOB's start, the instruction to change, its offset within the match, and the original instruction bytes separate. Inspect both branch destinations before preparing any patch. Apply a reviewed change through the existing patch controls, observe the effect, and use **Patches → Revert** to restore it. Verify the restored bytes. A positive scan count alone is not a successful behavior test.

## Worked example: ZenBall in popcapgame1

This is a record of the 2026-10-14 test using the recovered analysis image `popcapgame1.passive-recovered-analysis.exe` (SHA256 `01E80AC2E216AB778DEDD3E61795F817A5107F343659AA571B698C670ED18764`) and the attached running game. Recalculate runtime object addresses on another run. Even code addresses and signatures require fresh verification on another build.

### Start at the text, then inspect the state

The static image contains `ZenBall` at `0x5D25C4`, referenced at `0x4483D7` and `0x46F0FA`. **Trace behavior from this string** exposes this status path:

```asm
004483C5  mov eax, [esi+0x128]
004483CB  cmp dword ptr [esi+eax*4+0x20C], 0
004483D3  jle 004483E3
004483D5  push 7
004483D7  push 005D25C4           ; "ZenBall"
004483DC  call 0040CEA0
```

The callee uses its second stack argument as a copy count, records that length, and appends a NUL terminator. Here **7 is the length of `ZenBall`**, not the identifier of an ability. Changing the pair at a fast-forward/status path changes the string being constructed; it does not demonstrate activation of the shot behavior.

The useful lead is the indexed state read at `0x4483CB`. The bounded string trace returned 128 navigation leads and 128 mutation candidates with explicit partial-scope warnings; it did **not** find the distant shot consumer automatically. A diagnostic search found 52 uses of displacement `+0x20C`, illustrating why equal offsets alone are insufficient.

During the live test, the relevant object base was `ESI = 0x195FC4D0` and the player index was zero. The four-byte state address was therefore:

```text
0x195FC4D0 + 0*4 + 0x20C = 0x195FC6DC
```

The tested UI route was **Ctrl+G**, enter `LIVE:0x195FC6DC`, then right-click the row at that address and choose **Hardware breakpoint (DR) → data length 4 → Break on read/write**. These are **data bytes displayed in the assembly viewer**, not code to patch or execute. The watch applies to the four-byte data address regardless of the viewer's attempted instruction interpretation.

The hardware watch first stopped **after a different read of the same state**, at `EIP = 0x46D956` in function `0x46D630`:

```asm
0046D94F  cmp [esi+eax*4+0x20C], ebx
0046D956  jnle 0046D845
```

At this stop, `ESI = 0x195FC4D0`, `EAX = 0` and `EBX = 0`, confirming the comparison accessed `0x195FC6DC`. Inspecting the same function's earlier readiness checks and Zen-entry path then exposed the comparison at `0x46D89D` below. A **separate software breakpoint at `0x46D8A4`** verified that earlier path during the shot, with `ESI = 0x195FC4D0`, `EDX = 0`, `EBX = 0`, `ZF = 1`, and a zero charge count while Bjorn was selected:

```asm
0046D891  mov edx, [esi+0x128]
0046D897  mov [esi+0xA9], al
0046D89D  cmp [esi+edx*4+0x20C], ebx
0046D8A4  jle 0046D991
0046D8AA  push 0x0A
0046D8AC  mov ecx, esi
0046D8AE  call 00436FB0
```

The hardware-watch hit at `0x46D94F` and the later register observation at `0x46D89D` establish that both comparisons access the same concrete state address. With equal operands, the original `jle` takes its skip destination. The nearby call, later launcher-field write to `[edi+0x1A2]` and other calls are further evidence to inspect; static proximity alone does not prove their gameplay effect. The actual discovery route was therefore **state watch → `0x46D94F` → inspect function `0x46D630` → earlier gate `0x46D89D` → breakpoint at `0x46D8A4`**.

### Make the location reusable and test it

Select the comparison at `0x46D89D`, then use **Copy AOB** or **Test in Sig Scanner**. The current generic signature helper produces:

```text
39 9C 96 0C 02 00 00 0F 8E ?? ?? ?? ??
```

This pattern matched **exactly once** in the recovered file and **exactly once in the actual LIVE scan**, at runtime address `0x46D89D`. The FILE handoff was not usable as current live evidence in this session; selecting **LIVE** and running the scan was required. Selecting only the branch produces `0F 8E ?? ?? ?? ??`, which has 754 whole-file matches in the recovered image and is unsuitable by itself.

| Item | Observed value |
| --- | --- |
| AOB match / comparison | `0x46D89D` |
| Branch offset from that match | `+7` bytes |
| Branch address | `0x46D8A4` |
| Original branch bytes | `0F 8E E7 00 00 00` |
| Applied experimental replacement | `90 90 90 90 90 90` |
| Verified restored bytes | `0F 8E E7 00 00 00` |

At the paused branch, the tested UI route was right-click **Patch (asm / bytes)... → Hex bytes → NOP fill → Apply**. This successfully applied six NOP bytes to LIVE memory and recorded the patch for the existing Save Binary As workflow; no file was exported. A read-only observer confirmed all six NOPs and a zero charge count before resume.

After **Continue**, the live observer recorded phase `10`, the launcher's Zen flag set to `1`, and the charge count still `0`. The game visibly showed Bjorn with **SUPER GUIDE 0** and the message **DIVINING BEST SHOT...**. The shot completed; the next ball was ready with phase `1`, Zen flag `0` and charge count `0`. This verifies the desired Zen behavior in this actual test, beyond merely changing a label or matching an AOB.

The test then paused the game and used **Patches → Revert**. The patch record disappeared, independent memory readback confirmed the original six bytes `0F 8E E7 00 00 00`, and the original AOB again matched exactly once. No patched executable was exported.

For this verified build, the on-demand operation is: resolve the original unique LIVE AOB, review the branch at **match + 7**, apply the six-byte NOP change before the shot-time check, perform the shot, then pause and **Revert** when finished. Preserve the patch record and original bytes: the original AOB includes the branch opcode, so it will no longer match that site while the NOP patch is applied. This code change stays active until reverted; it does not independently launch a shot or automatically limit itself to one activation. Recalculate runtime addresses and repeat the match/byte checks in each new session.

The restored control also passed: the next shot reached the original branch with a zero charge count and `ZF = 1`; **Step Over** advanced `EIP` to `0x46D991`, taking the original skip path. Both test breakpoints were removed and the debugger was detached through the UI. Final readback confirmed the original six bytes and unique original signature, with a normal shot in flight, charge count `0` and launcher Zen flag `0`.

**Forced-shot behavior, original-byte restoration, the normal-shot control and debugger cleanup all passed.** The method used the existing general debugger, data-watch, signature and patch controls; no game-specific investigation logic was added.

## Scope and ownership

- The existing shared worker owns decoding and cancellation: at most 48 functions, two direct-call hops, 96 instruction edges per anchor, 4,096 instructions per function and 32,768 total instructions. Mutation candidates and navigation leads each have a 128-row bound. Indirect calls, missing ownership, incomplete indexes and exhausted budgets remain explicit.
- Input-setup clues require a contiguous same-block route to a call. Calls, unsupported effects, stack changes and register-family clobbers break that association. The UI does not claim parameter order, callee use, accepted values or causal behavior.
- FILE evidence remains FILE evidence even when started from a matching LIVE location. Image, decoder, function generation, xref publication and originating LIVE-session changes retire the result. Retry preserves the kind of clue and cannot transfer stale evidence to another owner.
- AOB, breakpoint and patch preparation compare retained instruction bytes against current FILE bytes and revalidate complete decoding, executable backing and classification. Selecting an investigation row for a patch clears an unrelated multi-row selection. Preparing a patch does not apply it.

## Verification

- `string_action_trace_test` covers string and instruction seeds, preceding comparisons/branches, scalar setup and calls, control-flow exclusions, clobbers and unknown effects, direct address zero, indirect targets, cancellation, bounded context and the real worker path.
- `string_trace_ui_fixture.inc` covers production context actions, FILE/LIVE provenance, address-zero navigation and signatures, stale bytes/index/image/classification refusal, retry mode, and inert single-instruction patch preparation.
- Final build and runtime verification results are recorded in `additions.md`.
- The actual-target static harness and logs are under `build/popcap-workflow-test/trace/`: `run.ps1` compiles the current production trace, function analyzer, xref index and Zydis sources; `run.log`, `callee.log`, `signature_counts.txt` and `EVIDENCE.md` retain the observations. The harness uses a raw executable-section xref sweep without the UI's full classifier publication, so its function inventory is not claimed to be identical to the UI's. It neither modifies the target file nor performs live writes.
- Actual live observations are under `build/popcap-workflow-test/`: `live-observe-patched-paused.log`, `live-observe-after-resume.log`, `live-observe-zen-active.log`, `live-observe-shot-complete.log` and `live-observe-restored.log` record patch readback, activation, the completed shot and original-byte restoration. The game UI also visibly displayed **DIVINING BEST SHOT...** with Bjorn selected and zero Zen charges.
- `live-observe-detached-control.log` records the final restored, detached normal-shot control: original gate bytes, one original-signature match, phase `2`, `gunZenFlag=0`, `zenCharges=0` and no ball held in the launcher. The intermediate `live-observe-control-branch.log` was captured while a software breakpoint was installed, so its leading `CC` is the debugger's breakpoint trap rather than a failed patch restoration; the final detached log confirms its removal.
