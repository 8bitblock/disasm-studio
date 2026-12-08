import test from 'node:test';
import assert from 'node:assert/strict';
import { buildLargeUnpackedPeStressImage } from './sampleBinaries';
import { parseBinaryBuffer } from './binaryParser';
import { VirtualDisassemblyTopology } from './virtualTopology';
import {
  buildDisassemblyMinimapModel,
  computeMinimapMarkers,
  computeMinimapViewportLens,
  minimapRatioToFirstRow,
  estimateVaAtVirtualRow,
} from './minimapModel';
import {
  buildHardenedPatchCmdBundle,
  collectContiguousPatchSpans,
  computeFnv1a64Hex,
  sanitizeBatchToken,
  sanitizeLogMessage,
} from './patchCmdExport';
import {
  decodeCodePageSlice,
  decompileFunctionPseudoC,
  resolveStringAtVa,
  type SymbolLookupContext,
} from './x86Decoder';
import type { BinarySection, CodePageDescriptor } from '../types';

test('minimapModel builds section bands, 96-bin function density, markers, and 16.7M-row scrub math', () => {
  const big64Mb = buildLargeUnpackedPeStressImage(64);
  const summary64 = parseBinaryBuffer(big64Mb, 'unpacked_64mb.exe', 1);
  const topology64 = new VirtualDisassemblyTopology(summary64.pages, 32);

  assert.ok(topology64.totalRows > 16_000_000, 'expected >16M virtual rows');
  assert.ok(
    summary64.functions.length >= 200,
    `expected distributed function discovery across 64MB binary, got ${summary64.functions.length}`
  );

  const model = buildDisassemblyMinimapModel({
    summary: summary64,
    totalRows: topology64.totalRows,
    binCount: 96,
    locateAddress: (va) => topology64.locateAddress(va),
  });

  assert.equal(model.bins.length, 96);
  assert.ok(model.sectionBands.length >= 1);
  assert.equal(model.totalSectionsCount, 2, 'expected .text + .rdata in totalSectionsCount');
  assert.equal(model.imageSectionSegments.length, 2);
  assert.equal(model.totalRows, topology64.totalRows);
  assert.ok(model.totalFunctionsMapped >= 200);

  // Verify functions populate early, middle, and late density bins across 64MB .text
  const earlyActive = model.bins
    .slice(0, 32)
    .filter((b) => b.functionStartCount > 0).length;
  const midActive = model.bins
    .slice(32, 64)
    .filter((b) => b.functionStartCount > 0).length;
  const lateActive = model.bins
    .slice(64, 96)
    .filter((b) => b.functionStartCount > 0).length;
  assert.ok(earlyActive > 0, 'expected early minimap bins to contain functions');
  assert.ok(midActive > 0, 'expected middle minimap bins to contain functions');
  assert.ok(lateActive > 0, 'expected late minimap bins to contain functions');

  for (const bin of model.bins) {
    assert.ok(
      bin.density >= 0 && bin.density <= 1,
      `density must stay in [0, 1], got ${bin.density}`
    );
  }

  const bpFirst = summary64.functions[5].va;
  const bpDeep = summary64.functions[summary64.functions.length - 3].va;
  const markers = computeMinimapMarkers({
    breakpoints: new Set([bpDeep, bpFirst]),
    selectedVa: bpDeep,
    entryPointVa: summary64.entryPointVa,
    totalRows: topology64.totalRows,
    locateAddress: (va) => topology64.locateAddress(va),
  });

  assert.equal(markers.breakpointMarkers.length, 2);
  assert.ok(
    markers.breakpointMarkers[0].ratio < markers.breakpointMarkers[1].ratio,
    'breakpoint markers should sort ascending by ratio'
  );
  assert.ok(markers.entryMarker !== null, 'entry marker should be present');
  assert.ok(markers.selectedMarker !== null, 'selection marker should be present');

  const lens = computeMinimapViewportLens(0, 45, topology64.totalRows, 0.03);
  assert.equal(lens.topRatio, 0);
  assert.equal(
    lens.heightRatio,
    0.03,
    '16.7M-row viewport lens should enforce minimum thumb height'
  );

  const midRow = minimapRatioToFirstRow(0.5, topology64.totalRows, 45);
  assert.ok(
    Math.abs(midRow - topology64.totalRows * 0.5) < 100,
    '50% minimap click should center near middle virtual row'
  );
  const est = estimateVaAtVirtualRow(summary64.pages, topology64.totalRows, midRow);
  assert.ok(est.va > summary64.imageBase);
});

test('patchCmdExport coalesces contiguous spans, neutralizes batch/log injection, and emits hardened .cmd + audit log', () => {
  const pristine = new Uint8Array([0x55, 0x48, 0x89, 0xe5, 0x74, 0x12, 0x8b, 0x05, 0xaa, 0xbb]);
  const working = new Uint8Array(pristine);
  // Patch 2 contiguous bytes at offset 4..5 (74 12 -> 90 90) and 1 separate byte at offset 9 (bb -> 00)
  working[4] = 0x90;
  working[5] = 0x90;
  working[9] = 0x00;

  const patchedOffsets = new Set<number>([5, 4, 9]);
  const sections: BinarySection[] = [
    {
      index: 0,
      name: '.text',
      virtualAddress: 0x140001000,
      rva: 0x1000,
      virtualSize: 0x100,
      rawOffset: 0,
      rawSize: 0x100,
      executable: true,
      writable: false,
      readable: true,
      entropy: 5.0,
    },
  ];

  const spans = collectContiguousPatchSpans(
    pristine,
    working,
    patchedOffsets,
    sections,
    0x140000000
  );

  assert.equal(spans.length, 2, 'adjacent offsets 4 & 5 must coalesce into one span');
  assert.equal(spans[0].fileOffset, 4);
  assert.equal(JSON.stringify(spans[0].originalBytes), JSON.stringify([0x74, 0x12]));
  assert.equal(JSON.stringify(spans[0].patchedBytes), JSON.stringify([0x90, 0x90]));
  assert.equal(spans[1].fileOffset, 9);
  assert.equal(JSON.stringify(spans[1].originalBytes), JSON.stringify([0xbb]));
  assert.equal(JSON.stringify(spans[1].patchedBytes), JSON.stringify([0x00]));

  const hostileName = 'bad"&calc.exe|echo !SECRET!\r\n^`target.exe';
  const safeToken = sanitizeBatchToken(hostileName);
  assert.ok(!/[&|<>^`!"%\r\n]/.test(safeToken), `unsafe token chars remained: ${safeToken}`);

  const hostileLog = 'line1\r\n2099-01-01T00:00:00.000Z [INFO] forged\x07';
  const safeLog = sanitizeLogMessage(hostileLog);
  assert.ok(!safeLog.includes('\n') && !safeLog.includes('\r') && !safeLog.includes('\x07'));

  const bundle = buildHardenedPatchCmdBundle({
    epoch: 1,
    fileName: hostileName,
    imageBase: 0x140000000,
    pristineBytes: pristine,
    workingBytes: working,
    patchedOffsets,
    sections,
    generatedAtIso: '2026-12-08T02:00:00.000Z',
  });

  assert.equal(bundle.baselineFnv1a64Hex, computeFnv1a64Hex(pristine));
  assert.equal(bundle.spans.length, 2);
  assert.ok(bundle.cmdScript.includes('setlocal EnableExtensions DisableDelayedExpansion'));
  assert.ok(bundle.cmdScript.includes('DS_PATCH_LOG'));
  assert.ok(bundle.cmdScript.includes('%TEMP%'));
  assert.ok(!bundle.cmdScript.includes('&calc.exe'));
  assert.ok(bundle.previewAuditLog.includes('2026-12-08T02:00:00.000Z'));
  assert.ok(bundle.previewAuditLog.includes('[INFO]'));
});

test('x86Decoder resolves multiline, >96-char, indirect pointer, call arg, branch target, and Pseudo-C strings', () => {
  // Synthetic 2-section x64 image buffer:
  // File offsets 0x000..0x1FF -> .text at VA 0x140001000
  // File offsets 0x200..0x5FF -> .rdata at VA 0x140002000
  const raw = new Uint8Array(0x600);
  const enc = new TextEncoder();

  const writeCString = (fileOff: number, s: string) => {
    const bytes = enc.encode(s);
    raw.set(bytes, fileOff);
    raw[fileOff + bytes.length] = 0;
  };

  // String 1 at 0x140002000 (fileOff 0x200): contains \n and \t
  writeCString(0x200, 'Auth check failed:\n\tretry token\n');
  // String 2 at 0x140002040 (fileOff 0x240): 118 chars (>96 old cutoff)
  const longDiag =
    'Diagnostics: session signature handshake validated across primary & secondary telemetry endpoints without CRC drift!';
  assert.ok(longDiag.length > 96);
  writeCString(0x240, longDiag);
  // String 3 at 0x140002100 (fileOff 0x300): branch target error clue
  writeCString(0x300, 'Access denied: license expired');
  // String 4 at 0x140002140 (fileOff 0x340): callee internal clue
  writeCString(0x340, 'Opening encrypted keystore...');
  // Pointer slot at 0x140002180 (fileOff 0x380) -> points to 0x140002040 (longDiag)
  const dv = new DataView(raw.buffer);
  dv.setUint32(0x380, 0x40002040, true);
  dv.setUint32(0x384, 0x00000001, true);

  // Assemble x64 function at 0x140001000 (fileOff 0x000):
  // 0x140001000: 48 8D 0D F9 0F 00 00   lea rcx, [rip + 0xFF9]  -> 0x140002000 (multiline string)
  // 0x140001007: 48 8B 15 72 11 00 00   mov rdx, [rip + 0x1172] -> [0x140002180] -> ptr to longDiag
  // 0x14000100E: E8 2D 00 00 00         call 0x140001040        -> local callee referencing String 4
  // 0x140001013: 85 C0                  test eax, eax
  // 0x140001015: 74 09                  je 0x140001020          -> branch to block with String 3
  // 0x140001017: B8 01 00 00 00         mov eax, 1
  // 0x14000101C: C3                     ret                     -> early return!
  // 0x140001020: 48 8D 0D D9 10 00 00   lea rcx, [rip + 0x10D9] -> 0x140002100 ("Access denied...")
  // 0x140001027: E8 14 00 00 00         call 0x140001040
  // 0x14000102C: 31 C0                  xor eax, eax
  // 0x14000102E: C3                     ret
  // Callee at 0x140001040 (fileOff 0x040):
  // 0x140001040: 48 8D 0D F9 10 00 00   lea rcx, [rip + 0x10F9] -> 0x140002140 ("Opening encrypted keystore...")
  // 0x140001047: C3                     ret
  const code = [
    0x48, 0x8d, 0x0d, 0xf9, 0x0f, 0x00, 0x00,
    0x48, 0x8b, 0x15, 0x72, 0x11, 0x00, 0x00,
    0xe8, 0x2d, 0x00, 0x00, 0x00,
    0x85, 0xc0,
    0x74, 0x09,
    0xb8, 0x01, 0x00, 0x00, 0x00,
    0xc3,
    0x90, 0x90, 0x90,
    0x48, 0x8d, 0x0d, 0xd9, 0x10, 0x00, 0x00,
    0xe8, 0x14, 0x00, 0x00, 0x00,
    0x31, 0xc0,
    0xc3,
  ];
  raw.set(code, 0x000);
  raw.set([0x48, 0x8d, 0x0d, 0xf9, 0x10, 0x00, 0x00, 0xc3], 0x040);

  const sections: BinarySection[] = [
    {
      index: 0,
      name: '.text',
      virtualAddress: 0x140001000,
      rva: 0x1000,
      virtualSize: 0x200,
      rawOffset: 0x000,
      rawSize: 0x200,
      executable: true,
      writable: false,
      readable: true,
      entropy: 5.1,
    },
    {
      index: 1,
      name: '.rdata',
      virtualAddress: 0x140002000,
      rva: 0x2000,
      virtualSize: 0x400,
      rawOffset: 0x200,
      rawSize: 0x400,
      executable: false,
      writable: false,
      readable: true,
      entropy: 4.4,
    },
  ];

  const symCtx: SymbolLookupContext = {
    functionsByVa: new Map([
      [0x140001000, { name: 'verify_session_flow', guessed: false }],
      [0x140001040, { name: 'open_keystore_helper', guessed: false }],
    ]),
    importsByVa: new Map(),
    stringsByVa: new Map(), // Empty map exercises on-demand raw binary string + pointer resolution!
    patchedOffsets: new Set(),
    rawBytes: raw,
    imageBase: 0x140000000,
    sections,
  };

  // 1. Direct multiline + >96-char + pointer-indirection resolution
  const directMultiline = resolveStringAtVa(symCtx, 0x140002000, 'x64', false);
  assert.ok(
    directMultiline?.text.includes('\\n\\tretry token'),
    `got ${directMultiline?.text}`
  );

  const indirectLong = resolveStringAtVa(symCtx, 0x140002180, 'x64', true);
  assert.equal(indirectLong?.viaPointer, true);
  assert.ok(
    indirectLong?.text.includes('without CRC drift!'),
    `got ${indirectLong?.text}`
  );

  // 2. Control-flow string clues in decodeCodePageSlice
  const pageDesc: CodePageDescriptor = {
    pageIndex: 0,
    sectionIndex: 0,
    sectionName: '.text',
    startVa: 0x140001000,
    byteLength: 0x50,
    rawOffset: 0x000,
    estimatedRows: 24,
    cumulativeRowStart: 0,
  };
  const page = decodeCodePageSlice(raw, pageDesc, 0x000, 'x64', 1, symCtx, 0);
  const leaRow = page.rows.find((r) => r.va === 0x140001000);
  const movPtrRow = page.rows.find((r) => r.va === 0x140001007);
  const callRow = page.rows.find((r) => r.va === 0x14000100e);
  const jeRow = page.rows.find((r) => r.va === 0x140001015);

  assert.ok(leaRow?.stringLiteral?.includes('Auth check failed:\\n\\tretry token'));
  assert.ok(
    movPtrRow?.annotation?.includes('ptr ->'),
    `expected ptr -> annotation, got ${movPtrRow?.annotation}`
  );
  assert.ok(
    callRow?.flowStrings && callRow.flowStrings.length >= 2,
    'call should carry call_arg + callee_target clues'
  );
  assert.ok(
    callRow?.annotation?.includes('args:'),
    `expected propagated args on call, got ${callRow?.annotation}`
  );
  assert.ok(
    callRow?.flowStrings?.some(
      (c) =>
        c.role === 'callee_target' &&
        c.text.includes('Opening encrypted keystore')
    ),
    'call should peek callee string literal'
  );
  assert.ok(
    jeRow?.flowStrings?.some(
      (c) =>
        c.role === 'branch_target' &&
        c.text.includes('Access denied: license expired')
    ),
    `je branch should peek target block string, got ${JSON.stringify(jeRow?.flowStrings)}`
  );

  // 3. Pseudo-C decompiler reaches past early ret at 0x14000101C and embeds tracked string arguments
  const pseudo = decompileFunctionPseudoC(
    raw,
    0x140001000,
    'verify_session_flow',
    0x000,
    0x30,
    'x64',
    1,
    symCtx
  );
  const joinedPseudo = pseudo.lines.map((l) => l.text).join('\n');
  assert.ok(
    joinedPseudo.includes('Auth check failed:'),
    `Pseudo-C should substitute string args into call: ${joinedPseudo}`
  );
  assert.ok(
    joinedPseudo.includes('Access denied: license expired'),
    `Pseudo-C should reach branch target block past early ret: ${joinedPseudo}`
  );
});

test('x86Decoder resolves 32-bit x86 push imm32 and SIB [disp32] string references', () => {
  const raw = new Uint8Array(0x200);
  const enc = new TextEncoder();
  raw.set(enc.encode('Win32 push string'), 0x100);
  raw.set(enc.encode('Win32 SIB absolute string'), 0x140);

  // 0x401000: 68 00 20 40 00         push 0x402000
  // 0x401005: 8D 0C 25 40 20 40 00   lea ecx, [0x402040]
  raw.set(
    [0x68, 0x00, 0x20, 0x40, 0x00, 0x8d, 0x0c, 0x25, 0x40, 0x20, 0x40, 0x00],
    0
  );

  const symCtx: SymbolLookupContext = {
    functionsByVa: new Map(),
    importsByVa: new Map(),
    stringsByVa: new Map(),
    patchedOffsets: new Set(),
    rawBytes: raw,
    imageBase: 0x400000,
    sections: [
      {
        index: 0,
        name: '.text',
        virtualAddress: 0x401000,
        rva: 0x1000,
        virtualSize: 0x100,
        rawOffset: 0x000,
        rawSize: 0x100,
        executable: true,
        writable: false,
        readable: true,
        entropy: 4.5,
      },
      {
        index: 1,
        name: '.rdata',
        virtualAddress: 0x402000,
        rva: 0x2000,
        virtualSize: 0x100,
        rawOffset: 0x100,
        rawSize: 0x100,
        executable: false,
        writable: false,
        readable: true,
        entropy: 4.2,
      },
    ],
  };

  const pageDesc: CodePageDescriptor = {
    pageIndex: 0,
    sectionIndex: 0,
    sectionName: '.text',
    startVa: 0x401000,
    byteLength: 12,
    rawOffset: 0,
    estimatedRows: 4,
    cumulativeRowStart: 0,
  };
  const page = decodeCodePageSlice(raw, pageDesc, 0, 'x86', 1, symCtx, 0);
  assert.equal(page.rows[0].stringLiteral, 'Win32 push string');
  assert.equal(page.rows[1].stringLiteral, 'Win32 SIB absolute string');
});
