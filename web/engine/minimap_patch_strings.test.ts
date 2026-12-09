import assert from 'node:assert/strict';
import test from 'node:test';
import { buildMinimapModel, findNextBreakpointVa } from './minimapModel';
import { buildPatchExportBundle, sanitizeBatchLiteral } from './patchCmdExport';
import { createSessionPortalPe64 } from './sampleBinaries';
import { VirtualDisassemblyTopology } from './virtualTopology';
import { BinaryAnalysisSession } from './workerEngineCore';

test('96-bin minimap tracks entry point, patches, breakpoints, and wraps Next BP cycling', () => {
  const bytes = createSessionPortalPe64();
  const session = new BinaryAnalysisSession();
  const meta = session.loadBinary(bytes, 'session_portal_x64.exe');
  const topo = new VirtualDisassemblyTopology(meta.sections);
  for (const p of session.decodePages([0, 1])) {
    topo.ingestDecodedPage(p);
  }

  const bps = [
    { va: 0x140001000, mode: 'software' as const, hits: 0 },
    { va: 0x140001080, mode: 'hardware_dr0' as const, hits: 1 },
    { va: 0x140001100, mode: 'conditional' as const, condition: 'rax == 1', hits: 0 },
  ];
  const patches = [
    {
      va: 0x140001080,
      fileOffset: 0x480,
      originalBytes: [0x48, 0x83, 0xec, 0x28],
      patchedBytes: [0x90, 0x90, 0x90, 0x90],
      description: 'NOP frame alloc',
      enabled: true,
    },
  ];

  const model = buildMinimapModel(meta, topo, bps, patches, 0x140001080, 96);
  assert.equal(model.binCount, 96);
  assert.deepEqual(model.orderedBreakpoints, [0x140001000, 0x140001080, 0x140001100]);
  assert.ok(model.bins.some((b) => b.hasEntryPoint));
  assert.ok(model.bins.some((b) => b.hasSelection));
  assert.ok(model.bins.some((b) => b.patchedCount > 0));

  assert.equal(findNextBreakpointVa(model.orderedBreakpoints, 0x140001000), 0x140001080);
  assert.equal(findNextBreakpointVa(model.orderedBreakpoints, 0x140001080), 0x140001100);
  assert.equal(findNextBreakpointVa(model.orderedBreakpoints, 0x140001100), 0x140001000);
});

test('String resolver escapes control characters, resolves ptr -> "..." indirection, and annotates call args', () => {
  const bytes = createSessionPortalPe64();
  const session = new BinaryAnalysisSession();
  session.loadBinary(bytes, 'session_portal_x64.exe');
  const pages = session.decodePages([0]);
  assert.equal(pages.length, 1);
  const insns = pages[0].instructions;

  // Escaped \t and \n string in entry banner
  assert.ok(
    insns.some((i) => i.stringPreview?.includes('\\t') && i.stringPreview?.includes('\\n')),
    'Expected inline escaped \\t and \\n string preview'
  );

  // Single-level pointer-to-string indirection (`ptr -> "..."`) in verify_session_gate
  assert.ok(
    insns.some((i) => i.stringPreview?.includes('ptr ->') && i.stringPreview?.includes('IndirectVaultPolicy')),
    'Expected single-level pointer-to-string indirection preview'
  );

  // Intra-block call-argument strings (`args: ...`)
  assert.ok(
    insns.some((i) => i.flow === 'call' && i.stringPreview?.startsWith('args:')),
    'Expected intra-block call argument string annotation'
  );
});

test('patch.cmd export neutralizes Windows batch metacharacters and emits structured audit log', () => {
  const bytes = createSessionPortalPe64();
  const session = new BinaryAnalysisSession();
  const meta = session.loadBinary(bytes, 'evil&calc|whoami%PATH%!x!.exe');

  const safe = sanitizeBatchLiteral(meta.fileName);
  assert.ok(!/[%!&|<>^"`]/.test(safe), `Expected sanitized literal without metacharacters: ${safe}`);

  const bundle = buildPatchExportBundle(meta, bytes, [
    {
      va: 0x140001000,
      fileOffset: 0x400,
      originalBytes: [0x55],
      patchedBytes: [0x90],
      description: 'NOP & echo %USERNAME% | calc',
      enabled: true,
    },
  ]);

  assert.ok(bundle.batchScript.includes('--verify'));
  assert.ok(bundle.batchScript.includes('--dry-run'));
  assert.ok(bundle.batchScript.includes('--rollback'));
  assert.ok(!bundle.batchScript.includes('| calc'));
  assert.ok(bundle.sampleAuditLog.includes('schema="disasmstudio.patch-manifest.v2"'));
  assert.ok(bundle.sampleAuditLog.includes(bundle.originalSha256.slice(0, 16)));
  assert.ok(bundle.sampleAuditLog.includes(bundle.patchedSha256.slice(0, 16)));
  assert.ok(bundle.sampleAuditLog.includes('exit_code=0'));
});
