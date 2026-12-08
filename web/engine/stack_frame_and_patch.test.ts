import test from 'node:test';
import assert from 'node:assert/strict';
import { buildSessionPortalPe64 } from './sampleBinaries';
import { parseBinaryBuffer } from './binaryParser';
import {
  analyzeFunctionStackFrame,
  formatSignedHexOffset,
  resolveContainingFunction,
} from './stackFrameAnalyzer';
import {
  buildHardenedPatchCmdBundle,
  buildPatchedBinaryWithPeCheckSum,
  computePeCheckSum,
  computeSha256Hex,
  locatePeCheckSumOffset,
} from './patchCmdExport';
import type { SymbolLookupContext } from './x86Decoder';

function buildSymbolContext(raw: Uint8Array, summary: ReturnType<typeof parseBinaryBuffer>): SymbolLookupContext {
  return {
    functionsByVa: new Map(
      summary.functions.map((f) => [f.va, { name: f.name, guessed: f.guessed }])
    ),
    importsByVa: new Map(
      summary.imports.map((imp) => [imp.iatVa, `${imp.library}!${imp.name}`])
    ),
    stringsByVa: new Map(summary.strings.map((s) => [s.va, s.text])),
    patchedOffsets: new Set(),
    rawBytes: raw,
    imageBase: summary.imageBase,
    sections: summary.sections,
  };
}

test('stackFrameAnalyzer extracts RBP-framed local offsets, caller home slots, shadow space, and prologue/epilogue spans', () => {
  const raw = buildSessionPortalPe64();
  const summary = parseBinaryBuffer(raw, 'session_portal_x64.exe', 1);
  const symCtx = buildSymbolContext(raw, summary);

  assert.equal(formatSignedHexOffset(0), '+0x00');
  assert.equal(formatSignedHexOffset(-0x18), '-0x18');
  assert.equal(formatSignedHexOffset(0x10), '+0x10');

  // Resolve inside entry_point (0x140001000 .. 0x14000105F)
  const containing = resolveContainingFunction(summary, 0x140001014);
  assert.ok(containing !== null, 'expected entry_point to contain 0x140001014');
  assert.equal(containing?.fn.va, 0x140001000);

  const frame = analyzeFunctionStackFrame(raw, summary, symCtx, 0x140001014);
  assert.ok(frame !== null, 'expected non-null StackFrameAnalysisResult for entry_point');
  if (!frame) return;

  assert.equal(frame.functionVa, 0x140001000);
  assert.equal(frame.functionName, 'entry_point');
  assert.equal(frame.hasFramePointer, true);
  assert.equal(frame.framePointerReg, 'rbp');
  assert.equal(frame.stackPointerReg, 'rsp');
  assert.equal(frame.savedRegsBytes, 8);
  assert.equal(JSON.stringify(frame.savedRegisters), JSON.stringify(['rbp']));
  assert.equal(frame.localAllocationBytes, 0x40);
  assert.equal(frame.outgoingArgAreaBytes, 0x20);
  assert.equal(frame.totalFrameBytes, 0x48);
  assert.equal(frame.abiAligned16, true, `expected 16B ABI alignment: ${frame.abiAlignmentNote}`);

  // Prologue boundary: endbr64; push rbp; mov rbp, rsp; sub rsp, 0x40
  assert.ok(frame.prologue !== null, 'expected detected prologue boundary');
  assert.equal(frame.prologue?.startVa, 0x140001000);
  assert.equal(frame.prologue?.instructionCount, 4);

  // Epilogue boundary ending in add rsp, 0x40; pop rbp; ret
  assert.ok(frame.epilogues.length >= 1, 'expected at least 1 epilogue boundary');
  const mainEpilogue = frame.epilogues[frame.epilogues.length - 1];
  assert.ok(
    mainEpilogue.summaryText.includes('pop rbp') && mainEpilogue.summaryText.includes('ret'),
    `unexpected epilogue summary: ${mainEpilogue.summaryText}`
  );

  // Verify local variable slots [rbp - 0x08], [rbp - 0x10], [rbp - 0x18], caller home [rbp + 0x10], saved_rbp, return_address, and shadow_space
  const exprs = frame.slots.map((s) => s.primaryExpr);
  assert.ok(exprs.includes('[rbp + 0x10]'), `missing [rbp + 0x10] in ${exprs.join(', ')}`);
  assert.ok(exprs.includes('[rbp + 0x08]'), `missing return_address [rbp + 0x08] in ${exprs.join(', ')}`);
  assert.ok(exprs.includes('[rbp]'), `missing saved_rbp [rbp] in ${exprs.join(', ')}`);
  assert.ok(exprs.includes('[rbp - 0x08]'), `missing local [rbp - 0x08] in ${exprs.join(', ')}`);
  assert.ok(exprs.includes('[rbp - 0x10]'), `missing local [rbp - 0x10] in ${exprs.join(', ')}`);
  assert.ok(exprs.includes('[rbp - 0x18]'), `missing local [rbp - 0x18] in ${exprs.join(', ')}`);
  assert.ok(
    frame.slots.some((s) => s.category === 'shadow_space' && s.sizeBytes === 32),
    'expected 32-byte Win64 outgoing call shadow space slot'
  );

  // Verify slots sort High Address -> Low Address (descending entrySpOffset)
  for (let i = 1; i < frame.slots.length; i++) {
    assert.ok(
      frame.slots[i - 1].entrySpOffset >= frame.slots[i].entrySpOffset,
      'slots must be ordered High Address to Low Address'
    );
  }

  // Verify per-instruction SP delta & phase tracking
  const firstPrologueState = frame.instructionStates[0x140001000];
  const bodyState = Object.values(frame.instructionStates).find(
    (st) => st.phase === 'body' && st.spDelta === -0x48
  );
  const epilogueRetState = frame.instructionStates[mainEpilogue.lastInsnVa];
  assert.equal(firstPrologueState?.phase, 'prologue');
  assert.ok(bodyState !== undefined, 'expected body instruction state at SP delta -0x48');
  assert.equal(epilogueRetState?.phase, 'epilogue');
});

test('stackFrameAnalyzer handles RSP-framed (FPO) functions and multiple exit epilogues', () => {
  const raw = buildSessionPortalPe64();
  const summary = parseBinaryBuffer(raw, 'session_portal_x64.exe', 1);
  const symCtx = buildSymbolContext(raw, summary);

  // VerifyPortalSession at 0x140001060 uses push rbx; sub rsp, 0x20 (no RBP frame pointer) and 2 exit epilogues
  const fpoFrame = analyzeFunctionStackFrame(raw, summary, symCtx, 0x140001060);
  assert.ok(fpoFrame !== null, 'expected StackFrameAnalysisResult for VerifyPortalSession');
  if (!fpoFrame) return;

  assert.equal(fpoFrame.functionName, 'VerifyPortalSession');
  assert.equal(fpoFrame.hasFramePointer, false);
  assert.equal(fpoFrame.framePointerReg, 'rsp');
  assert.equal(JSON.stringify(fpoFrame.savedRegisters), JSON.stringify(['rbx']));
  assert.equal(fpoFrame.localAllocationBytes, 0x20);
  assert.equal(fpoFrame.totalFrameBytes, 0x28);
  assert.equal(fpoFrame.abiAligned16, true);
  assert.equal(
    fpoFrame.epilogues.length,
    2,
    `expected 2 exit epilogues (fast fail + verified return), got ${fpoFrame.epilogues.length}`
  );

  const rspExprs = fpoFrame.slots.map((s) => s.primaryExpr);
  assert.ok(rspExprs.includes('[rsp + 0x30]'), `expected caller home [rsp + 0x30] in ${rspExprs.join(', ')}`);
  assert.ok(rspExprs.includes('[rsp + 0x18]'), `expected FPO local [rsp + 0x18] in ${rspExprs.join(', ')}`);
  assert.ok(rspExprs.includes('[rsp + 0x10]'), `expected FPO local [rsp + 0x10] in ${rspExprs.join(', ')}`);

  // Patch leading endbr64 (file offset 0x1060..0x1063) with 4 NOPs and ensure prologue + FPO frame remain intact
  const nopPatched = new Uint8Array(raw);
  nopPatched.fill(0x90, 0x1060, 0x1064);
  const patchedFpoFrame = analyzeFunctionStackFrame(nopPatched, summary, symCtx, 0x140001060);
  assert.ok(patchedFpoFrame?.prologue !== null, 'NOP-padded entry must still detect prologue');
  assert.equal(patchedFpoFrame?.totalFrameBytes, 0x28);
  assert.ok(patchedFpoFrame?.slots.some((s) => s.primaryExpr === '[rsp + 0x18]'));
});

test('patchCmdExport computes FIPS SHA-256, updates PE OptionalHeader.CheckSum, and emits multi-mode CLI + JSON manifest', () => {
  const abcBytes = new TextEncoder().encode('abc');
  assert.equal(
    computeSha256Hex(abcBytes),
    'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
  );
  assert.equal(
    computeSha256Hex(new Uint8Array(0)),
    'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855'
  );

  const pristine = buildSessionPortalPe64();
  const summary = parseBinaryBuffer(pristine, 'session_portal_x64.exe', 1);
  const working = new Uint8Array(pristine);

  // Patch 2 bytes in .text (file offset 0x1031: je +0x0F -> nop nop)
  const patchOff = 0x1031;
  working[patchOff] = 0x90;
  working[patchOff + 1] = 0x90;

  const checksumOff = locatePeCheckSumOffset(working);
  assert.ok(checksumOff > 0, `expected valid PE OptionalHeader.CheckSum offset, got ${checksumOff}`);

  const expectedChecksum = computePeCheckSum(working, checksumOff);
  assert.ok(expectedChecksum > 0, 'computed PE checksum must be non-zero');

  const repaired = buildPatchedBinaryWithPeCheckSum(working, true);
  assert.equal(repaired.peHeaderRepair.applicable, true);
  assert.equal(repaired.peHeaderRepair.newCheckSum, expectedChecksum);
  assert.equal(repaired.peHeaderRepair.checksumUpdated, true);

  const dv = new DataView(
    repaired.outputBytes.buffer,
    repaired.outputBytes.byteOffset,
    repaired.outputBytes.byteLength
  );
  assert.equal(dv.getUint32(checksumOff, true), expectedChecksum);

  const bundle = buildHardenedPatchCmdBundle({
    epoch: 2,
    fileName: 'session_portal_x64.exe',
    imageBase: summary.imageBase,
    pristineBytes: pristine,
    workingBytes: working,
    patchedOffsets: new Set([patchOff, patchOff + 1]),
    sections: summary.sections,
    options: {
      recalculatePeChecksum: true,
      defaultMode: 'in_place_backup',
    },
    generatedAtIso: '2026-12-08T03:00:00.000Z',
  });

  assert.equal(bundle.peHeaderRepair.applicable, true);
  assert.equal(bundle.peHeaderRepair.newCheckSum, expectedChecksum);
  assert.equal(bundle.baselineSha256Hex, computeSha256Hex(pristine));
  assert.equal(bundle.patchedSha256Hex, computeSha256Hex(bundle.patchedBinaryBytes));
  assert.equal(bundle.options.defaultMode, 'in_place_backup');

  // Verify multi-mode CLI capabilities in generated .cmd script
  assert.ok(bundle.cmdScript.includes('--verify'));
  assert.ok(bundle.cmdScript.includes('--status'));
  assert.ok(bundle.cmdScript.includes('--dry-run'));
  assert.ok(bundle.cmdScript.includes('--in-place'));
  assert.ok(bundle.cmdScript.includes('--copy'));
  assert.ok(bundle.cmdScript.includes('--rollback'));
  assert.ok(bundle.cmdScript.includes('--restore'));
  assert.ok(bundle.cmdScript.includes('--run'));
  assert.ok(bundle.cmdScript.includes('--help'));
  assert.ok(bundle.cmdScript.includes('PE_CHECKSUM'));
  assert.ok(bundle.cmdScript.includes('DS_NEW_CSUM'));

  // Verify portable JSON manifest schema and hashes
  const parsedManifest = JSON.parse(bundle.jsonManifest) as {
    schema: string;
    target: { baselineSha256: string; patchedSha256: string; fileSize: number };
    peCheckSum: { applicable: boolean; updated: boolean };
    spans: Array<{ fileOffset: string; byteLength: number; section: string }>;
  };
  assert.equal(parsedManifest.schema, 'disasmstudio.patch-manifest.v2');
  assert.equal(parsedManifest.target.baselineSha256, bundle.baselineSha256Hex);
  assert.equal(parsedManifest.target.fileSize, pristine.length);
  assert.equal(parsedManifest.target.patchedSha256, bundle.patchedSha256Hex);
  assert.equal(parsedManifest.peCheckSum.applicable, true);
  assert.equal(parsedManifest.peCheckSum.updated, true);
  assert.equal(parsedManifest.spans.length, 1);
  assert.equal(parsedManifest.spans[0].fileOffset, '0x1031');
  assert.equal(parsedManifest.spans[0].section, '.text');
  assert.equal(parsedManifest.spans[0].byteLength, 2);
});
