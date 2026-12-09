import assert from 'node:assert/strict';
import test from 'node:test';
import { computePeFileChecksum, sha256Hex } from './patchCmdExport';
import { createSessionPortalPe64 } from './sampleBinaries';
import { BinaryAnalysisSession } from './workerEngineCore';

test('Stack frame analyzer extracts RBP-framed and RSP-framed (FPO) prologues, multi-exit epilogues, and 16B ABI alignment', () => {
  const bytes = createSessionPortalPe64();
  const session = new BinaryAnalysisSession();
  session.loadBinary(bytes, 'session_portal_x64.exe');

  // 1. Entry @ 0x140001000: RBP-framed (`push rbp; mov rbp, rsp; push rbx; sub rsp, 0x28` => 8+8+8+40 = 64 B => 16B aligned)
  const rbpFrame = session.analyzeStackFrame(0x140001000);
  assert.ok(rbpFrame);
  assert.equal(rbpFrame.usesFramePointer, true);
  assert.equal(rbpFrame.framePointer, 'rbp');
  assert.deepEqual(rbpFrame.savedRegisters, ['rbp', 'rbx']);
  assert.equal(rbpFrame.localAreaBytes, 0x28);
  assert.equal(rbpFrame.abiAligned16, true);
  assert.ok(rbpFrame.prologueSpan);
  assert.equal(rbpFrame.prologueSpan.startVa, 0x140001000);
  assert.ok(rbpFrame.epilogueSpans.length >= 1);
  assert.ok(
    rbpFrame.slotsHighToLow.some((s) => s.displayOffset === '[rbp - 0x18]'),
    'Expected [rbp - 0x18] local slot in stack diagram'
  );

  // 2. Helper @ 0x140001080: RSP-framed FPO (`sub rsp, 0x28` => 8+40 = 48 B => 16B aligned, 2 epilogue exits)
  const fpoFrame = session.analyzeStackFrame(0x140001080);
  assert.ok(fpoFrame);
  assert.equal(fpoFrame.usesFramePointer, false);
  assert.equal(fpoFrame.framePointer, 'rsp');
  assert.equal(fpoFrame.localAreaBytes, 0x28);
  assert.equal(fpoFrame.abiAligned16, true);
  assert.equal(fpoFrame.epilogueSpans.length, 2, 'Expected both early-guard and final epilogues');
  assert.ok(
    fpoFrame.slotsHighToLow.some((s) => s.displayOffset === '[rsp + 0x10]'),
    'Expected [rsp + 0x10] FPO slot in stack diagram'
  );

  // Verify decoded CodePage carries stackRole 'prologue' and 'epilogue' badges
  const pages = session.decodePages([0]);
  const entryInsn = pages[0].instructions.find((i) => i.va === 0x140001000);
  assert.equal(entryInsn?.stackRole, 'prologue');
  assert.ok(pages[0].instructions.some((i) => i.stackRole === 'epilogue'));
});

test('Applying & exporting byte patches repairs PE OptionalHeader.CheckSum and validates disasmstudio.patch-manifest.v2', () => {
  const bytes = createSessionPortalPe64();
  const session = new BinaryAnalysisSession();
  session.loadBinary(bytes, 'session_portal_x64.exe');

  // Apply 2-byte NOP patch at entry conditional gate
  const pages = session.decodePages([0]);
  const jcc = pages[0].instructions.find((i) => i.flow === 'jcc');
  assert.ok(jcc, 'Expected conditional jump in entry page');

  const applied = session.applyPatch(
    jcc.va,
    new Array<number>(jcc.size).fill(0x90),
    'Bypass session gate'
  );
  assert.ok(applied);
  assert.equal(applied.patches.length, 1);

  const exported = session.exportPatchBundle();
  assert.ok(exported);

  const { checksum: recomputed, checksumOffset } = computePeFileChecksum(
    exported.patchedBinaryBytes
  );
  assert.ok(checksumOffset > 0);
  const dv = new DataView(
    exported.patchedBinaryBytes.buffer,
    exported.patchedBinaryBytes.byteOffset,
    exported.patchedBinaryBytes.byteLength
  );
  const stampedChecksum = dv.getUint32(checksumOffset, true);
  assert.equal(stampedChecksum, recomputed);
  assert.equal(exported.bundle.patchedChecksum, recomputed);
  assert.equal(exported.bundle.patchedSha256, sha256Hex(exported.patchedBinaryBytes));

  const manifest = JSON.parse(exported.bundle.manifestJson) as {
    schema: string;
    patches: Array<{ va: string }>;
  };
  assert.equal(manifest.schema, 'disasmstudio.patch-manifest.v2');
  assert.equal(manifest.patches.length, 1);

  // Revert patch restores exact pristine bytes
  const reverted = session.revertPatch(jcc.va);
  assert.ok(reverted);
  assert.equal(reverted.patches.length, 0);
});
