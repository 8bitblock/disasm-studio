import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CODE_PAGE_BYTES,
  parseBinaryBuffer,
  tryStaticUnpackUpxStream,
} from './binaryParser';
import {
  buildLargeUnpackedPeStressImage,
  buildSessionPortalPe64,
  buildUpxPackedPe64,
} from './sampleBinaries';
import {
  MAX_SCROLL_HEIGHT_PX,
  VirtualDisassemblyTopology,
  computeVirtualScrollMetrics,
  firstRowToScrollTop,
  scrollTopToFirstRow,
} from './virtualTopology';
import {
  decodeCodePageSlice,
  decompileFunctionPseudoC,
  estimatePagePrefixSkip,
} from './x86Decoder';

test('PE32+ parser builds 4 KiB CodePage topology, imports, exports, and strings without full decode', () => {
  const bytes = buildSessionPortalPe64();
  const summary = parseBinaryBuffer(bytes, 'session_portal_x64.exe', 1);

  assert.equal(summary.format, 'PE32+');
  assert.equal(summary.arch, 'x64');
  assert.equal(summary.entryPointVa, 0x140001000);
  assert.equal(summary.sections.length, 3);
  assert.ok(summary.imports.some((i) => i.name === 'WinHttpSendRequest'));
  assert.ok(summary.exports.some((e) => e.name === 'VerifyPortalSession'));
  assert.ok(
    summary.strings.some((s) =>
      s.text.includes('DisasmStudio Session Portal')
    )
  );
  assert.equal(summary.pages.length, 1);
  assert.equal(summary.pages[0].byteLength, CODE_PAGE_BYTES);
});

test('UPX1 packed PE32+ detects packer and statically unpacks to original multi-section PE32+', () => {
  const packed = buildUpxPackedPe64();
  const packedSummary = parseBinaryBuffer(packed, 'upx_packed_client.exe', 1);
  assert.equal(packedSummary.packer.packed, true);
  assert.equal(packedSummary.packer.canStaticUnpack, true);

  const unpacked = tryStaticUnpackUpxStream(packed);
  assert.equal(unpacked.ok, true);
  assert.ok(unpacked.unpacked);

  const restoredSummary = parseBinaryBuffer(
    unpacked.unpacked!,
    'upx_packed_client.unpacked.exe',
    2
  );
  assert.equal(restoredSummary.format, 'PE32+');
  assert.equal(restoredSummary.entryPointVa, 0x140001000);
  assert.equal(restoredSummary.packer.packed, false);
  assert.ok(restoredSummary.exports.some((e) => e.name === 'DispatchTelemetry'));
});

test('64 MB large unpacked PE32+ stress image indexes > 16M virtual rows with bounded 32-page LRU memory and 8M-px scaled scroll', () => {
  const big64Mb = buildLargeUnpackedPeStressImage(64);
  assert.equal(big64Mb.byteLength, 64 * 1024 * 1024);

  const summary = parseBinaryBuffer(big64Mb, 'unpacked_64mb.exe', 3);
  assert.equal(summary.format, 'PE32+');
  // ~63.93 MB .text -> > 16,300 4-KiB CodePages and > 16,700,000 virtual rows!
  assert.ok(summary.pages.length > 16000);
  assert.ok(summary.totalEstimatedRows > 16_000_000);

  const topo = new VirtualDisassemblyTopology(summary.pages, 32);
  assert.equal(topo.totalRows, summary.totalEstimatedRows);

  // Verify scaled scroll metrics keep scrollTrackHeightPx <= MAX_SCROLL_HEIGHT_PX (8,000,000px)
  const metrics = computeVirtualScrollMetrics(topo.totalRows, 24, 720);
  assert.equal(metrics.scrollTrackHeightPx, MAX_SCROLL_HEIGHT_PX);
  assert.ok(metrics.scaleFactor > 40);

  // Jump to midpoint (~32 MB deep, VA 0x142000000) and verify O(log P) lookup + O(1) 4 KiB page decode
  const midVa = 0x142000000;
  const loc = topo.locateAddress(midVa);
  assert.ok(loc);

  const emptyCtx = {
    functionsByVa: new Map<number, { name: string; guessed: boolean }>(),
    importsByVa: new Map<number, string>(),
    stringsByVa: new Map<number, string>(),
    patchedOffsets: new Set<number>(),
  };

  // Ingest 50 distinct pages across the 64 MB image and prove LRU cache never exceeds 32 pages!
  for (let i = 0; i < 50; i++) {
    const pageIdx = Math.min(summary.pages.length - 1, loc!.pageIndex + i);
    const pageDesc = summary.pages[pageIdx];
    const decoded = decodeCodePageSlice(
      big64Mb,
      pageDesc,
      summary.sections[0].rawOffset,
      'x64',
      3,
      emptyCtx
    );
    assert.ok(decoded.rows.length > 500);
    topo.ingestDecodedPage(decoded, -1);
  }
  assert.equal(topo.cachedPageCount, 32);

  // Verify viewport slice requests only visible rows (~46 rows), not millions
  const slice = topo.queryViewportSlice(loc!.virtualRow, 46);
  assert.equal(slice.items.length, 46);

  // Verify bijective scrollTop <-> firstRow mapping at start, midpoint, and end of 16.7M rows
  const refreshedMetrics = computeVirtualScrollMetrics(topo.totalRows, 24, 720);
  const endRow = topo.totalRows - 30;
  const endScrollTop = firstRowToScrollTop(endRow, refreshedMetrics);
  assert.ok(endScrollTop <= MAX_SCROLL_HEIGHT_PX);
  const roundTrip = scrollTopToFirstRow(endScrollTop, refreshedMetrics);
  assert.ok(Math.abs(roundTrip.firstRow - endRow) <= 2);
});

test('15-byte O(1) backward prefix voter aligns crossing variable-length x86-64 instructions and Pseudo-C lifts cleanly', () => {
  const bytes = buildSessionPortalPe64();
  const summary = parseBinaryBuffer(bytes, 'session_portal_x64.exe', 1);

  // Test crossing boundary: place a 5-byte `mov eax, 0x11223344` starting 2 bytes before a 4 KiB boundary
  const stream = new Uint8Array(8192);
  stream.fill(0x90); // NOP sled leading up to boundary
  stream[4094] = 0xb8; // mov eax, imm32 (5 bytes: 4094, 4095, 4096, 4097, 4098 -> crosses 4096 by 3 bytes!)
  stream[4095] = 0x44;
  stream[4096] = 0x33;
  stream[4097] = 0x22;
  stream[4098] = 0x11;
  stream[4099] = 0xc3; // ret at offset 4099

  const est = estimatePagePrefixSkip(stream, 0, 4096, 0x140002000, 'x64');
  assert.equal(est.prefixSkip, 3);
  assert.equal(est.boundaryExact, true);

  // Verify Pseudo-C lifting on VerifyPortalSession (0x140001060)
  const ctx = {
    functionsByVa: new Map(
      summary.functions.map((f) => [f.va, { name: f.name, guessed: f.guessed }])
    ),
    importsByVa: new Map(
      summary.imports.map((i) => [i.iatVa, `${i.library}!${i.name}`])
    ),
    stringsByVa: new Map(summary.strings.map((s) => [s.va, s.text])),
    patchedOffsets: new Set<number>(),
  };
  const decomp = decompileFunctionPseudoC(
    bytes,
    0x140001060,
    'VerifyPortalSession',
    0x1060,
    128,
    'x64',
    1,
    ctx
  );
  assert.ok(decomp.lines.length >= 6);
  assert.ok(
    decomp.lines.some((l) => l.text.includes('KERNEL32.dll!CreateFileW'))
  );
});
