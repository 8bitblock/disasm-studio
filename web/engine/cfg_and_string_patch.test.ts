import assert from 'node:assert/strict';
import test from 'node:test';
import { recomputeCfgEdgesAndBounds } from './cfgLayout';
import {
  matchAndRebasePatchSpanForLiveBase,
  runExportedPatchBundleOnTargetFolder,
} from './patchCmdExport';
import { createSessionPortalPe64, createUpxPackedSample } from './sampleBinaries';
import {
  assembleQuickX86Patch,
  buildSemanticCodePreset,
  mergeWildcardHexBytes,
} from './stringPatchPlanner';
import { BinaryAnalysisSession } from './workerEngineCore';

test('Crash-proof string literal patching ("OMG YOU FOUND ME" -> "OOOOOOOO") zero-fills with 0x00 and refreshes strings live', () => {
  const session = new BinaryAnalysisSession();
  const meta = session.loadBinary(createSessionPortalPe64(), 'session_portal_x64.exe');

  const secretStr = meta.strings.find((s) => s.value === 'OMG YOU FOUND ME');
  assert.ok(secretStr, 'Expected "OMG YOU FOUND ME" landmark string in .rdata');

  // Inspect from interior byte (+4) -> must align back to secretStr.va
  const inspection = session.inspectPatchTarget(secretStr.va + 4);
  assert.ok(inspection);
  assert.equal(inspection.isStringSlot, true);
  assert.equal(inspection.slotStartVa, secretStr.va);
  assert.equal(inspection.currentText, 'OMG YOU FOUND ME');
  assert.equal(inspection.executableSection, false);

  // Over-capacity string without allowOverflow must throw cleanly without mutating image
  let overflowErr = '';
  try {
    session.applyStringPatch({
      va: secretStr.va,
      text: 'Z'.repeat(inspection.slotCapacityBytes + 16),
      encoding: 'utf8',
      zeroFillPolicy: 'null_and_zero_fill',
      interpretEscapes: true,
      allowOverflow: false,
    });
  } catch (e) {
    overflowErr = e instanceof Error ? e.message : String(e);
  }
  assert.match(overflowErr, /exceeding|slot/i);

  // Apply "OMG YOU FOUND ME" -> "OOOOOOOO"
  const patched = session.applyStringPatch({
    va: secretStr.va,
    text: 'OOOOOOOO',
    encoding: 'utf8',
    zeroFillPolicy: 'null_and_zero_fill',
    interpretEscapes: true,
    allowOverflow: false,
  });
  assert.ok(patched);
  assert.equal(patched.patches.length, 1);

  const rec = patched.patches[0];
  assert.equal(rec.va, secretStr.va);
  // First 8 bytes must be 'O' (0x4f), remaining bytes MUST be 0x00 (NEVER 0x90 x86 NOPs!)
  assert.deepEqual(rec.patchedBytes.slice(0, 8), new Array(8).fill(0x4f));
  assert.ok(
    rec.patchedBytes.slice(8).every((b) => b === 0x00),
    'Remaining string slot tail bytes must be 0x00 zero-filled'
  );
  assert.equal(
    rec.patchedBytes.includes(0x90),
    false,
    'String literal patch must never emit 0x90 NOP bytes'
  );

  // Live string table must immediately show "OOOOOOOO" at the same VA
  const updatedStr = patched.meta.strings.find((s) => s.va === secretStr.va);
  assert.ok(updatedStr);
  assert.equal(updatedStr.value, 'OOOOOOOO');

  // Decoding pages across executable & data sections must succeed without throwing
  const pageRes = session.decodePages([0, 1]);
  assert.ok(pageRes.length >= 1);
});

test('Atomic patch consolidation, per-patch enable/disable toggle, wildcard hex, quick x86 assembly, and 0F 8x force_jmp', () => {
  const session = new BinaryAnalysisSession();
  const meta = session.loadBinary(createSessionPortalPe64(), 'session_portal_x64.exe');
  const secretStr = meta.strings.find((s) => s.value === 'OMG YOU FOUND ME')!;

  // Simulate 4 single-byte hex writes at secretStr.va .. secretStr.va + 3
  for (let i = 0; i < 4; i++) {
    session.applyPatch(secretStr.va + i, [0x58], `Byte ${i}`);
  }

  // Applying a wider overlapping string patch consolidates all 4 single-byte records into 1 pristine-backed record!
  const consolidated = session.applyStringPatch({
    va: secretStr.va,
    text: 'OOOOOOOO',
    encoding: 'utf8',
    zeroFillPolicy: 'null_and_zero_fill',
    interpretEscapes: true,
    allowOverflow: false,
  });
  assert.ok(consolidated);
  assert.equal(consolidated.patches.length, 1);
  // Pristine originalBytes must still start with "OMG " (0x4f, 0x4d, 0x47, 0x20), NOT "XXXX"!
  assert.deepEqual(consolidated.patches[0].originalBytes.slice(0, 4), [0x4f, 0x4d, 0x47, 0x20]);

  // Toggle patch disabled -> original string returns while patch record remains tracked
  const disabled = session.togglePatchEnabled(secretStr.va, false);
  assert.ok(disabled);
  assert.equal(disabled.patches.length, 1);
  assert.equal(disabled.patches[0].enabled, false);
  assert.equal(
    disabled.meta.strings.find((s) => s.va === secretStr.va)?.value,
    'OMG YOU FOUND ME'
  );

  // Re-enable patch -> "OOOOOOOO" is active again
  const reenabled = session.togglePatchEnabled(secretStr.va, true);
  assert.ok(reenabled);
  assert.equal(reenabled.patches[0].enabled, true);
  assert.equal(reenabled.meta.strings.find((s) => s.va === secretStr.va)?.value, 'OOOOOOOO');

  // Revert All clears patches cleanly
  const cleared = session.revertAllPatches();
  assert.ok(cleared);
  assert.equal(cleared.patches.length, 0);

  // Verify wildcard hex byte & nibble merging
  const wild = mergeWildcardHexBytes('48 ?? 4? ?F', [0x11, 0x22, 0x3a, 0xb4]);
  assert.equal(wild.ok, true);
  assert.deepEqual(wild.bytes, [0x48, 0x22, 0x4a, 0xbf]);

  // Verify quick x86 assembler
  const asmRet1 = assembleQuickX86Patch('mov eax, 1; ret', 0x140001080, 7);
  assert.equal(asmRet1.ok, true);
  assert.deepEqual(asmRet1.bytes, [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x90]);

  // Verify 6-byte near Jcc `0F 84 disp32` -> `E9 (disp32 + 1) 90` preserves exact branch target!
  // At VA 0x1000, `0F 84 20 00 00 00` jumps to 0x1000 + 6 + 0x20 = 0x1026.
  // Replacement `E9 disp32 90` has 5-byte jmp nextIP = 0x1005, so disp32 MUST be 0x21!
  const nearJcc = [0x0f, 0x84, 0x20, 0x00, 0x00, 0x00];
  const forcedJmp = buildSemanticCodePreset('force_jmp', nearJcc);
  assert.equal(forcedJmp.ok, true);
  assert.deepEqual(forcedJmp.bytes, [0xe9, 0x21, 0x00, 0x00, 0x00, 0x90]);
});

test('Interactive Visual CFG builds Sugiyama layout across Assembly, SSA IR, and Python modes and overlays emulated path', () => {
  const session = new BinaryAnalysisSession();
  session.loadBinary(createSessionPortalPe64(), 'session_portal_x64.exe');

  // Run snippet emulation on entry function @ 0x140001000 so lastEmulation is recorded
  const emu = session.emulateSnippet({
    startVa: 0x140001000,
    maxSteps: 96,
    followInternalCalls: true,
    stubExternalCalls: true,
    defaultStubReturn: 1,
  });
  assert.ok(emu);

  const cfgAsm = session.buildFunctionCfg(0x140001000, {
    displayMode: 'assembly',
    overlayEmulation: true,
    searchQuery: 'MessageBoxA',
  });
  assert.ok(cfgAsm);
  assert.ok(cfgAsm.nodes.length >= 3, 'Expected multi-block Sugiyama CFG for entry');
  assert.ok(cfgAsm.edges.length >= 3, 'Expected true/false/unconditional CFG edges');
  assert.ok(
    cfgAsm.edges.some((e) => e.polarity === 'true') &&
      cfgAsm.edges.some((e) => e.polarity === 'false'),
    'Expected classified True and False conditional edges'
  );
  assert.ok(
    cfgAsm.nodes.some((n) => n.emulatedVisits > 0),
    'Expected SnippetEmulator visited blocks highlighted in CFG'
  );
  assert.ok(
    cfgAsm.matchedBlockCount >= 1,
    'Expected inline basic-block search to match MessageBoxA block'
  );

  for (const node of cfgAsm.nodes) {
    assert.ok(node.assemblyLines.length >= 1);
    assert.ok(node.ssaIrLines.length >= 1);
    assert.ok(node.pythonLines.length >= 1);
  }

  // Switching mode to SSA IR and Python adjusts card dimensions cleanly
  const cfgIr = session.buildFunctionCfg(0x140001000, { displayMode: 'ssa_ir' });
  const cfgPy = session.buildFunctionCfg(0x140001000, { displayMode: 'python' });
  assert.ok(cfgIr && cfgPy);
  assert.equal(cfgIr.nodes.length, cfgAsm.nodes.length);
  assert.equal(cfgPy.nodes.length, cfgAsm.nodes.length);

  // Dragging a block and recomputing edges updates waypoints without losing nodes
  const draggedNodes = cfgAsm.nodes.map((n, idx) =>
    idx === 0 ? { ...n, x: n.x + 140, y: n.y + 30 } : n
  );
  const recomputed = recomputeCfgEdgesAndBounds({ ...cfgAsm, nodes: draggedNodes });
  assert.equal(recomputed.nodes[0].x, cfgAsm.nodes[0].x + 140);
  assert.ok(recomputed.canvasWidth > 0 && recomputed.canvasHeight > 0);
});

test('Boyer-Moore-Horspool nibble-wildcard scanner and ASLR-relocated unpacked patch.cmd execution', () => {
  const session = new BinaryAnalysisSession();
  session.loadBinary(createUpxPackedSample(), 'upx_packed_client.exe');
  const unpacked = session.staticUnpack();
  assert.ok(unpacked);

  // Nibble-wildcard scan (`48 8? EC ??`) finds x64 stack allocations
  const sigHits = session.scanSignature('48 8? EC ??');
  assert.ok(sigHits.length >= 2, 'Expected nibble-wildcard BMH signature matches in .text');

  // Patch string literal on unpacked image
  const secretStr = unpacked.strings.find((s) => s.value === 'OMG YOU FOUND ME')!;
  session.applyStringPatch({
    va: secretStr.va,
    text: 'OOOOOOOO',
    encoding: 'utf8',
    zeroFillPolicy: 'null_and_zero_fill',
    interpretEscapes: true,
    allowOverflow: false,
  });

  const exported = session.exportPatchBundle({
    settleDelayMs: 0,
    timeoutMs: 20000,
    selectedPatchVas: [secretStr.va],
  });
  assert.ok(exported);
  assert.equal(exported.bundle.patchCount, 1);

  const manifest = JSON.parse(exported.bundle.manifestJson) as {
    target: {
      settleDelayMs: number;
      timeoutMs: number;
      sizeOfImage: number;
    };
  };
  assert.equal(manifest.target.settleDelayMs, 0);
  assert.equal(manifest.target.timeoutMs, 20000);
  assert.ok(manifest.target.sizeOfImage > 0);

  // Execute exported patch bundle against the real packed exe under simulated Windows ASLR base 0x7FF720000000!
  const aslrRun = session.testUnpackedPatchExecution(false, {
    settleDelayMs: 0,
    timeoutMs: 20000,
    selectedPatchVas: [secretStr.va],
    simulatedLiveModuleBase: 0x7ff720000000,
  });
  assert.ok(aslrRun);
  assert.equal(aslrRun.ok, true);
  assert.equal(aslrRun.resolutionMethod, 'real_normal_exe_runtime');
  assert.equal(aslrRun.appliedPatchCount, 1);
  assert.ok(
    aslrRun.transcript.some((line) => line.includes('ASLR') || line.includes('7ff720000000')),
    'Expected live patcher transcript to verify 64KB-aligned ASLR relocation handling'
  );

  // Also directly verify 64-bit pointer relocation matching & rebasing in matchAndRebasePatchSpanForLiveBase
  const staticBase = 0x140000000;
  const liveBase = 0x7ff720000000;
  const delta = BigInt(liveBase) - BigInt(staticBase);
  const encodePtr64 = (v: bigint): number[] => {
    const arr = new Uint8Array(8);
    new DataView(arr.buffer).setBigUint64(0, v, true);
    return Array.from(arr);
  };
  const origStaticPtr = 0x140002020n;
  const newStaticPtr = 0x140002040n;
  const liveBytes = new Uint8Array(encodePtr64(origStaticPtr + delta));
  const res = matchAndRebasePatchSpanForLiveBase(
    encodePtr64(origStaticPtr),
    encodePtr64(newStaticPtr),
    staticBase,
    0x5000,
    liveBase,
    true,
    liveBytes
  );
  assert.equal(res.matched, true);
  assert.equal(res.pointerFixups, 1);
  assert.deepEqual(res.rebasedReplacement, encodePtr64(newStaticPtr + delta));
});

test('Triage -> Prerequisites explains length & FNV-1a 32-bit hash checks in plain English, diagnoses candidate inputs, and auto-bypasses without needing prerequisites', async () => {
  const { computePrerequisiteHashHex, evaluatePrerequisiteCandidate } = await import(
    './binaryParser'
  );
  const session = new BinaryAnalysisSession();
  const meta = session.loadBinary(createSessionPortalPe64(), 'session_portal_x64.exe');

  const lenReq = meta.prerequisites.find((r) => r.kind === 'input_length');
  const hashReq = meta.prerequisites.find((r) => r.kind === 'hash_checksum');
  assert.ok(lenReq, 'Expected instruction-decoded Input Length Check prerequisite');
  assert.ok(hashReq, 'Expected instruction-decoded FNV-1a 32-bit Hash Check prerequisite');

  // Verify plain-English explanations, rule steps, and pass/fail summaries exist on every prerequisite
  for (const r of meta.prerequisites) {
    assert.ok(r.categoryLabel.length >= 4, `Missing categoryLabel on ${r.id}`);
    assert.ok(r.whatItDoes.length >= 20, `Missing plain-English whatItDoes on ${r.id}`);
    assert.ok(r.ruleSteps.length >= 1, `Missing ruleSteps on ${r.id}`);
    assert.ok(r.onPassSummary.length >= 8, `Missing onPassSummary on ${r.id}`);
    assert.ok(r.onFailSummary.length >= 8, `Missing onFailSummary on ${r.id}`);
  }

  assert.equal(lenReq.minLength, 8);
  assert.equal(hashReq.hashAlgorithm, 'fnv1a32');
  const expectedFnvHex = computePrerequisiteHashHex('fnv1a32', 'DS-2026-PRO-OK');
  assert.equal(hashReq.expectedHashHex, expectedFnvHex);
  assert.equal(hashReq.exampleValid, 'DS-2026-PRO-OK');

  // Candidate diagnostics: too short -> length failure; wrong hash -> FNV-1a mismatch; exact preimage -> passes
  const shortEval = evaluatePrerequisiteCandidate(hashReq, 'ABC');
  assert.equal(shortEval.passed, false);
  assert.match(shortEval.headline, /Too Short|Length/i);

  const wrongHashEval = evaluatePrerequisiteCandidate(hashReq, 'DS-2026-WRONG1');
  assert.equal(wrongHashEval.passed, false);
  assert.match(wrongHashEval.headline, /FNV-1a 32-bit Mismatch/i);
  assert.notEqual(wrongHashEval.computedHashHex, expectedFnvHex);

  const validEval = evaluatePrerequisiteCandidate(hashReq, 'DS-2026-PRO-OK');
  assert.equal(validEval.passed, true);
  assert.equal(validEval.computedHashHex, expectedFnvHex);

  // Real x64 snippet emulation of `verify_token_hash_and_len` @ 0x140001140 confirms hardware behavior
  const emuFail = session.emulateSnippet({
    startVa: 0x140001140,
    maxSteps: 200,
    followInternalCalls: true,
    stubExternalCalls: true,
    defaultStubReturn: 1,
    stringInjections: [{ register: 'rcx', value: 'DS-2026-WRONG1' }],
  });
  assert.ok(emuFail);
  assert.equal(emuFail.finalRegisters.rax, 0);

  const emuPass = session.emulateSnippet({
    startVa: 0x140001140,
    maxSteps: 200,
    followInternalCalls: true,
    stubExternalCalls: true,
    defaultStubReturn: 1,
    stringInjections: [{ register: 'rcx', value: 'DS-2026-PRO-OK' }],
  });
  assert.ok(emuPass);
  assert.equal(emuPass.finalRegisters.rax, 1);

  // Auto-patch with `force_fn_return_1` (`mov eax, 1; ret`) so caller succeeds WITHOUT needing hash or length!
  const bypassed = session.applyPrerequisitePatch(hashReq.id, 'force_fn_return_1');
  assert.ok(bypassed);
  const updatedHashReq = bypassed.meta.prerequisites.find((r) => r.id === hashReq.id)!;
  assert.equal(updatedHashReq.status, 'BypassedByPatch');
  assert.equal(evaluatePrerequisiteCandidate(updatedHashReq, '').passed, true);

  const emuAfterBypass = session.emulateSnippet({
    startVa: 0x140001140,
    maxSteps: 64,
    followInternalCalls: true,
    stubExternalCalls: true,
    defaultStubReturn: 1,
    stringInjections: [{ register: 'rcx', value: 'x' }],
  });
  assert.ok(emuAfterBypass);
  assert.equal(emuAfterBypass.finalRegisters.rax, 1);

  // Also verify polarity-smart `force_gate_pass` on a `jumps_to_accept` gate (`75 07 -> EB 07`)
  const dateReq = bypassed.meta.prerequisites.find((r) => r.id === 'login_date')!;
  assert.equal(dateReq.gatePolarity, 'jumps_to_accept');
  const dateForced = session.applyPrerequisitePatch(dateReq.id, 'force_gate_pass');
  assert.ok(dateForced);
  const datePatch = dateForced.patches.find((p) => p.prerequisiteId === 'login_date')!;
  assert.equal(datePatch.patchedBytes[0], 0xeb, 'Expected unconditional short JMP (0xEB) on jumps-to-accept gate');
  assert.equal(
    dateForced.meta.prerequisites.find((r) => r.id === 'login_date')?.status,
    'BypassedByPatch'
  );
});

