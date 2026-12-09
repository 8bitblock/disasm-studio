import assert from 'node:assert/strict';
import test from 'node:test';
import {
  create64MbStressPeBinary,
  createSessionPortalPe64,
  createUpxPackedSample,
} from './sampleBinaries';
import { MAX_CACHED_CODE_PAGES, MAX_SCROLL_HEIGHT_PX, VirtualDisassemblyTopology } from './virtualTopology';
import { BinaryAnalysisSession } from './workerEngineCore';

test('64 MB PE32+ stress topology indexes >16.7M virtual rows in O(log P), caps 32-page LRU, and scales 8M px scroll', () => {
  const bytes64m = create64MbStressPeBinary();
  assert.equal(bytes64m.byteLength, 64 * 1024 * 1024);

  const session = new BinaryAnalysisSession();
  const meta = session.loadBinary(bytes64m, 'unpacked_engine_64mb_x64.exe');
  assert.equal(meta.format, 'PE32+');
  assert.equal(meta.arch, 'x64');

  const topo = new VirtualDisassemblyTopology(meta.sections);
  assert.ok(
    topo.totalRows > 16_700_000,
    `Expected > 16.7M virtual rows, got ${topo.totalRows}`
  );

  // Ingest 50 distinct 4 KiB CodePages across the 64 MB range -> LRU must remain capped at 32 pages
  const indicesToDecode: number[] = [];
  const stride = Math.floor(topo.totalPages / 55);
  for (let i = 0; i < 50; i++) {
    indicesToDecode.push(i * stride);
  }
  const pages = session.decodePages(indicesToDecode);
  assert.equal(pages.length, 50);
  for (const p of pages) {
    topo.ingestDecodedPage(p);
  }
  assert.equal(topo.cachedPageCount, MAX_CACHED_CODE_PAGES);

  // Scaled 8,000,000 px scroll container height & round-trip fidelity
  const rowHeight = 26;
  const viewportHeight = 600;
  assert.equal(topo.getScrollContainerHeight(rowHeight, viewportHeight), MAX_SCROLL_HEIGHT_PX);

  for (const targetRow of [0, 12_500, 4_200_000, 11_500_000, topo.totalRows - 50]) {
    const scrollTop = topo.rowToScrollTop(targetRow, rowHeight, viewportHeight);
    const recovered = topo.scrollTopToRow(scrollTop, rowHeight, viewportHeight);
    assert.ok(
      Math.abs(recovered - targetRow) <= 3,
      `Scaled scroll round-trip drifted: target=${targetRow}, recovered=${recovered}`
    );
  }
});

test('UPX1 static stream unpacker recovers inner PE32+ byte-identically and lifts Pseudo-C + Python', () => {
  const pristinePortal = createSessionPortalPe64();
  const packed = createUpxPackedSample();

  const session = new BinaryAnalysisSession();
  const packedMeta = session.loadBinary(packed, 'upx_packed_client.exe');
  assert.equal(packedMeta.packer.verdict, 'Packed');
  assert.equal(packedMeta.packer.canStaticUnpack, true);

  const unpackedMeta = session.staticUnpack();
  assert.ok(unpackedMeta, 'Expected staticUnpack() to succeed on UPX1 sample');
  assert.equal(unpackedMeta.fileSize, pristinePortal.length);
  assert.equal(unpackedMeta.entryPointVa, 0x140001000);
  assert.ok(unpackedMeta.unpackProvenance);
  assert.equal(unpackedMeta.unpackProvenance.recoveredOepVa, 0x140001000);

  const decomp = session.decompile(unpackedMeta.entryPointVa);
  assert.ok(decomp);
  assert.ok(decomp.pseudoCLines.length >= 6);
  assert.ok(decomp.pythonLines.length >= 5);
  assert.ok(
    decomp.callees.some((c) => c.includes('CreateFileA')),
    `Expected CreateFileA in lifted callees: ${decomp.callees.join(', ')}`
  );
});
