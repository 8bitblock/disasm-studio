import assert from 'node:assert/strict';
import test from 'node:test';
import {
  deriveUnpackedTargetInfo,
  runExportedPatchBundleOnTargetFolder,
  sha256Hex,
} from './patchCmdExport';
import { createSessionPortalPe64, createUpxPackedSample } from './sampleBinaries';
import { BinaryAnalysisSession } from './workerEngineCore';

test('Exported patch.cmd from unpacked app targets the real normal .exe and skips unpacked dumps', () => {
  const packedBytes = createUpxPackedSample();
  const session = new BinaryAnalysisSession();
  const packedMeta = session.loadBinary(packedBytes, 'upx_packed_client.exe');
  assert.equal(packedMeta.packer.verdict, 'Packed');
  assert.equal(packedMeta.packer.canStaticUnpack, true);

  // Static unpack transitions active image to `upx_packed_client.unpacked.exe` while retaining real normal parent
  const unpackedMeta = session.staticUnpack();
  assert.ok(unpackedMeta, 'Expected UPX1 stream static unpack to succeed');
  assert.equal(unpackedMeta.fileName, 'upx_packed_client.unpacked.exe');
  assert.equal(session.hasPackedParentFallback(), true);

  const info = deriveUnpackedTargetInfo(unpackedMeta);
  assert.equal(info.isUnpackedApp, true);
  assert.equal(info.realNormalTargetFileName, 'upx_packed_client.exe');
  assert.equal(info.analysisSourceFileName, 'upx_packed_client.unpacked.exe');
  assert.ok(info.ignoredUnpackedArtifacts.includes('upx_packed_client.unpacked.exe'));
  assert.ok(info.ignoredUnpackedArtifacts.includes('upx_packed_client.static-unpacked.exe'));

  // Apply a prerequisite example patch on the unpacked analysis view
  const exampleReq = unpackedMeta.prerequisites.find((r) =>
    r.patchOptions.some((o) => o.mode === 'apply_example_data')
  );
  assert.ok(exampleReq, 'Expected at least one prerequisite with an example data slot');

  const patchRes = session.applyPrerequisitePatch(
    exampleReq.id,
    'apply_example_data',
    'DS-2026-UNIT'
  );
  assert.ok(patchRes);
  assert.equal(patchRes.patches.length, 1);

  const exported = session.exportPatchBundle();
  assert.ok(exported);
  assert.equal(exported.bundle.isUnpackedApp, true);
  assert.equal(exported.bundle.realNormalTargetFileName, 'upx_packed_client.exe');
  assert.equal(exported.bundle.scriptFileName, 'upx_packed_client_patch.cmd');
  assert.ok(
    !exported.bundle.batchScript.includes('--prefer-unpacked'),
    'Exported patch.cmd must NOT emit --prefer-unpacked'
  );
  assert.ok(
    exported.bundle.batchScript.includes('set "DS_REAL_EXE=upx_packed_client.exe"'),
    'Exported patch.cmd must target the real normal executable upx_packed_client.exe'
  );

  // 1. Folder contains BOTH real normal `upx_packed_client.exe` and `upx_packed_client.unpacked.exe`:
  //    MUST select real normal `upx_packed_client.exe` and ignore the unpacked artifact!
  const realExeRun = session.testUnpackedPatchExecution(false);
  assert.ok(realExeRun);
  assert.equal(realExeRun.ok, true);
  assert.equal(realExeRun.resolutionMethod, 'real_normal_exe_runtime');
  assert.equal(realExeRun.resolvedTargetFileName, 'upx_packed_client.exe');
  assert.equal(realExeRun.realExeUntouchedOnDisk, true);
  assert.equal(realExeRun.afterSha256, exported.bundle.patchedSha256);
  assert.ok(
    realExeRun.transcript.some((line) => line.includes('[SKIP-UNPACKED]')),
    'Expected transcript to log skipping the unpacked artifact'
  );

  // 2. Folder contains ONLY `upx_packed_client.unpacked.exe` (real normal .exe missing):
  //    MUST refuse to silently run patches on the unpacked dump!
  const guardRun = session.testUnpackedPatchExecution(true);
  assert.ok(guardRun);
  assert.equal(guardRun.ok, false);
  assert.equal(guardRun.resolutionMethod, 'refused_unpacked_only');
  assert.equal(guardRun.resolvedTargetFileName, '');

  // 3. Explicit --unpacked opt-in still works only when caller explicitly requests it
  const pristineUnpacked = createSessionPortalPe64();
  const explicitOptInRun = runExportedPatchBundleOnTargetFolder(
    exported.bundle,
    { 'upx_packed_client.static-unpacked.exe': pristineUnpacked },
    { allowUnpackedOptIn: true }
  );
  assert.equal(explicitOptInRun.ok, true);
  assert.equal(explicitOptInRun.resolutionMethod, 'explicit_unpacked_opt_in');
  assert.equal(explicitOptInRun.resolvedTargetFileName, 'upx_packed_client.static-unpacked.exe');
  assert.equal(explicitOptInRun.afterSha256, sha256Hex(exported.patchedBinaryBytes));
});

test('Triage & Startup Prerequisites allow applying valid examples and gate bypasses as exportable patches', () => {
  const session = new BinaryAnalysisSession();
  const meta = session.loadBinary(createSessionPortalPe64(), 'session_portal_x64.exe');
  assert.ok(meta.prerequisites.length >= 2, 'Expected discovered startup prerequisites');

  const dataReq = meta.prerequisites.find((r) =>
    r.patchOptions.some((o) => o.mode === 'apply_example_data')
  );
  assert.ok(dataReq, 'Expected prerequisite with literal data slot');
  const dataOpt = dataReq.patchOptions.find((o) => o.mode === 'apply_example_data')!;

  // Over-capacity candidate must reject cleanly without corrupting binary
  const tooLong = 'X'.repeat(dataOpt.byteCapacity + 8);
  let overCapacityError = '';
  try {
    session.applyPrerequisitePatch(dataReq.id, 'apply_example_data', tooLong);
  } catch (err) {
    overCapacityError = err instanceof Error ? err.message : String(err);
  }
  assert.ok(
    /exceeds fixed binary slot capacity/.test(overCapacityError),
    `Expected capacity rejection error, got: ${overCapacityError}`
  );

  // Apply custom valid example string into the prerequisite slot
  const customExample = 'op_bob_ok';
  const appliedData = session.applyPrerequisitePatch(
    dataReq.id,
    'apply_example_data',
    customExample
  );
  assert.ok(appliedData);
  const updatedReq = appliedData.meta.prerequisites.find((r) => r.id === dataReq.id)!;
  assert.equal(updatedReq.status, 'PatchedWithExample');
  assert.equal(updatedReq.appliedExampleValue, customExample);

  // Extracted string table at targetVa must reflect the new literal immediately
  const syncedString = appliedData.meta.strings.find((s) => s.va === dataOpt.targetVa);
  assert.equal(syncedString?.value, customExample);

  // Apply gate bypass NOP on a second prerequisite
  const gateReq = meta.prerequisites.find(
    (r) => r.id !== dataReq.id && r.patchOptions.some((o) => o.mode === 'bypass_gate_nop')
  );
  assert.ok(gateReq, 'Expected prerequisite with gate NOP bypass option');
  const appliedGate = session.applyPrerequisitePatch(gateReq.id, 'bypass_gate_nop');
  assert.ok(appliedGate);
  const updatedGate = appliedGate.meta.prerequisites.find((r) => r.id === gateReq.id)!;
  assert.equal(updatedGate.status, 'BypassedByPatch');

  // Export patch bundle and verify custom example ASCII bytes are encoded in manifest
  const exported = session.exportPatchBundle();
  assert.ok(exported);
  const manifestObj = JSON.parse(exported.bundle.manifestJson) as {
    patches: Array<{ patchedHex?: string; patchedBytes?: number[]; description: string }>;
  };
  const expectedSpacedHex = Array.from(new TextEncoder().encode(customExample))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(' ');
  const matchingPatch = manifestObj.patches.find(
    (p) =>
      p.description.includes(customExample) ||
      (typeof p.patchedHex === 'string' && p.patchedHex.toLowerCase().startsWith(expectedSpacedHex))
  );
  assert.ok(
    matchingPatch,
    'Expected exported patch manifest JSON to contain custom prerequisite example patch record'
  );

  // Verify patched binary bytes contain the custom example ASCII string at the slot file offset
  const actualSlice = Array.from(
    exported.patchedBinaryBytes.subarray(
      dataOpt.fileOffset,
      dataOpt.fileOffset + customExample.length
    )
  );
  assert.deepEqual(actualSlice, Array.from(new TextEncoder().encode(customExample)));

  // Revert data patch restores Enforced state
  const reverted = session.revertPatch(dataOpt.targetVa);
  assert.ok(reverted);
  const restoredReq = reverted.meta.prerequisites.find((r) => r.id === dataReq.id)!;
  assert.equal(restoredReq.status, 'Enforced');
});

test('SSA Micro-IR Lifter & Structured Python 3 Decompiler recover CFG blocks, typed signature, and folded calls', () => {
  const session = new BinaryAnalysisSession();
  session.loadBinary(createSessionPortalPe64(), 'session_portal_x64.exe');

  // Entry function @ 0x140001000
  const entryDec = session.decompile(0x140001000);
  assert.ok(entryDec);
  assert.ok(entryDec.irLines.length >= 6, 'Expected lifted SSA Micro-IR lines');
  assert.ok(entryDec.irStats.blockCount >= 3, 'Expected multi-block CFG for entry function');
  assert.ok(entryDec.irStats.ssaValueCount >= 2, 'Expected SSA value definitions');
  assert.ok(
    entryDec.irStats.eliminatedBookkeeping >= 2,
    'Expected prologue/epilogue stack bookkeeping ops to be folded'
  );
  assert.ok(
    entryDec.irLines.some((l) => l.kind === 'ir_block'),
    'Expected basic block headers in IR output'
  );

  const pyText = entryDec.pythonLines.map((l) => l.text).join('\n');
  assert.match(pyText, /^def (entry|sub_140001000)\(/m);
  assert.ok(pyText.includes('if '), 'Expected structured Python 3 conditional branch');
  assert.ok(pyText.includes('return '), 'Expected structured return statement');
  assert.ok(!pyText.includes('goto '), 'Expected structured control flow without raw C gotos');
  assert.ok(!pyText.includes('unreachable_island'), 'Expected no trailing int3 padding islands');
  assert.ok(
    pyText.includes('CreateFileA(') && pyText.includes('verify_session_gate('),
    'Expected folded ABI call sites in Python 3 output'
  );
});

test('Sandboxed x86/x64 Snippet Emulator executes binary functions, stubs IAT calls, seeds strings, and honors patches', () => {
  const session = new BinaryAnalysisSession();
  session.loadBinary(createSessionPortalPe64(), 'session_portal_x64.exe');

  // Emulate `entry` (0x140001000) with scratch-heap string injections and default external API stub = 1
  const run1 = session.emulateSnippet({
    startVa: 0x140001000,
    maxSteps: 96,
    followInternalCalls: true,
    stubExternalCalls: true,
    defaultStubReturn: 1,
    stringInjections: [
      { register: 'rcx', value: 'operator_alice' },
      { register: 'rdx', value: 'DS-2026-PRO-OK' },
    ],
  });
  assert.ok(run1);
  assert.equal(run1.stopReason, 'returned');
  assert.ok(run1.stepsExecuted >= 10);
  assert.equal(run1.injectedStrings.length, 2);
  assert.ok(
    run1.injectedStrings[0].address >= 0x20000000,
    'Expected scratch-heap string address at >= 0x20000000'
  );
  assert.ok(
    run1.apiCalls.length >= 1,
    'Expected IAT API call stubbing (CreateFileA / GetLocalTime / MessageBoxA)'
  );
  // Authorized path in `entry` ends with `xor eax, eax` => RAX == 0
  assert.equal(run1.finalRegisters.rax, 0);

  // Now force `verify_session_gate` @ 0x140001080 to return 0 (`xor eax, eax; ret` -> 31 C0 C3)
  const patched = session.applyPatch(0x140001080, [0x31, 0xc0, 0xc3], 'Force gate deny');
  assert.ok(patched);

  const runDenied = session.emulateSnippet({
    startVa: 0x140001000,
    maxSteps: 96,
    followInternalCalls: true,
    stubExternalCalls: true,
    defaultStubReturn: 1,
  });
  assert.ok(runDenied);
  assert.equal(runDenied.stopReason, 'returned');
  // Denied branch in `entry` executes `mov eax, 1` => RAX == 1
  assert.equal(runDenied.finalRegisters.rax, 1);
  assert.ok(
    runDenied.trace.some((step) => step.patched),
    'Expected execution trace to flag patched instruction execution'
  );
});
