import test from 'node:test';
import assert from 'node:assert/strict';

import { SAMPLE_BINARIES } from './sampleBinaries';
import {
  parseBinaryBuffer,
  tracePrerequisiteStateDependency,
} from './binaryParser';
import { BinaryAnalysisSession } from './workerEngineCore';
import {
  STATIC_DISCOVERY_CACHE_SCHEMA_VERSION,
  getLastActiveWorkspaceSha,
  linkParentToUnpackedWorkspace,
  listSavedWorkspaces,
  loadSavedWorkspaceState,
  loadStaticDiscoveryCacheFromStorage,
  saveStaticDiscoveryCacheToStorage,
  saveWorkspaceState,
  serializeStaticDiscoveryCache,
  setLastActiveWorkspaceSha,
  validateStaticDiscoveryCache,
  type StorageLike,
} from './workspacePersistence';

const buildSessionPortal = () => SAMPLE_BINARIES.find((s) => s.name === 'session_portal_x64.exe')!.build();
const buildUpxPacked = () => SAMPLE_BINARIES.find((s) => s.name === 'upx_packed_client.exe')!.build();

function createMemoryStorage(): StorageLike {
  const map = new Map<string, string>();
  return {
    getItem(key: string): string | null {
      return map.has(key) ? map.get(key)! : null;
    },
    setItem(key: string, value: string): void {
      map.set(key, value);
    },
    removeItem(key: string): void {
      map.delete(key);
    },
  };
}

test('improved heuristic function naming classifies stage producers & checkers on session_portal_x64.exe', () => {
  const bytes = buildSessionPortal();
  const parsed = parseBinaryBuffer(bytes, 'session_portal_x64.exe');
  const names = new Set(parsed.meta.functions.map((f) => f.name));

  assert.ok(names.has('init_username_hasher_stage'), `expected init_username_hasher_stage in ${[...names].join(', ')}`);
  assert.ok(names.has('submit_hash_stage_check'), `expected submit_hash_stage_check in ${[...names].join(', ')}`);
  assert.ok(names.has('verify_token_hash_and_len'), `expected verify_token_hash_and_len in ${[...names].join(', ')}`);
});

test('backward state-gate tracer finds checked flag, upstream writer, and enabler gate by error string and VA', () => {
  const bytes = buildSessionPortal();
  const parsed = parseBinaryBuffer(bytes, 'session_portal_x64.exe');

  // Auto-detected state_gate prerequisite in triage
  const stateGate = parsed.meta.prerequisites.find((p) => p.kind === 'state_gate');
  assert.ok(stateGate, 'expected auto-detected state_gate prerequisite');
  assert.ok(stateGate.dependencyTrace, 'expected dependencyTrace on state_gate prerequisite');
  assert.equal(stateGate.dependencyTrace.checkedVarVa, 0x140002340);
  assert.ok(stateGate.dependencyTrace.writers.length >= 1, 'expected at least 1 upstream state writer');

  const writer = stateGate.dependencyTrace.writers[0];
  assert.equal(writer.functionName, 'init_username_hasher_stage');
  assert.equal(writer.isEnablingWrite, true);
  assert.ok(writer.enablerGateVa !== undefined, 'expected upstream enablerGateVa');

  // Explicit backward trace by substring
  const traceByStr = tracePrerequisiteStateDependency(
    bytes,
    parsed.meta.sections,
    parsed.meta.strings,
    parsed.meta.functions,
    "hasn't started"
  );
  assert.ok(traceByStr, 'expected backward trace result for "hasn\'t started"');
  assert.equal(traceByStr.checkedVarVa, 0x140002340);
  assert.equal(traceByStr.writers[0].functionName, 'init_username_hasher_stage');
  assert.ok(traceByStr.whyNaivePatchFails.toLowerCase().includes('flipping'));

  // Explicit backward trace by flag VA
  const traceByFlag = tracePrerequisiteStateDependency(
    bytes,
    parsed.meta.sections,
    parsed.meta.strings,
    parsed.meta.functions,
    0x140002340
  );
  assert.ok(traceByFlag, 'expected backward trace result directly from flag VA');
  assert.equal(traceByFlag.writers[0].functionName, 'init_username_hasher_stage');
});

test('worker session bypasses upstream enabler gate and exports anti-tamper DR0-DR3 patch.cmd', () => {
  const bytes = buildSessionPortal();
  const session = new BinaryAnalysisSession();
  const meta = session.loadBinary(bytes, 'session_portal_x64.exe');

  const trace = session.traceStateDependency("hasn't started");
  assert.ok(trace && trace.writers.length >= 1 && trace.writers[0].enablerGateVa !== undefined);
  const w = trace.writers[0];

  const mutated = session.bypassEnablerGate(
    w.enablerGateVa!,
    w.enablerGateSize ?? 2,
    w.enablerPolarity === 'jumps_to_accept',
    'Bypass enabler gate in init_username_hasher_stage'
  );
  assert.ok(mutated, 'bypassEnablerGate must succeed');
  assert.equal(mutated.patches.length, 1);

  const exported = session.exportPatchBundle();
  assert.ok(exported, 'exportPatchBundle must succeed');
  // Single executable code patch uses zero-byte hardware DR0-DR3 virtual patching!
  assert.equal(exported.bundle.patchStrategy, 'zero_byte_dr_virtual');
  assert.equal(exported.bundle.codePatchCount, 1);
  assert.equal(exported.bundle.dataPatchCount, 0);
  assert.match(exported.bundle.manifestJson, /zero_byte_dr_virtual/);
  assert.match(exported.bundle.batchScript, /DisasmStudio\.exe/);
  assert.equal(exported.bundle.realNormalTargetFileName, meta.fileName);

  // Verify PE CheckSum on offline patched bytes is non-zero and valid
  assert.ok(exported.bundle.patchedChecksum !== 0);
});

test('hybrid anti-tamper strategy triggers when mixing .text code patches and .rdata string patches', () => {
  const bytes = buildSessionPortal();
  const session = new BinaryAnalysisSession();
  const meta = session.loadBinary(bytes, 'session_portal_x64.exe');

  const trace = session.traceStateDependency("hasn't started");
  assert.ok(trace?.writers[0]?.enablerGateVa);
  const w = trace.writers[0];
  session.bypassEnablerGate(w.enablerGateVa!, w.enablerGateSize ?? 2, false, 'Bypass gate');

  const str = meta.strings.find((s) => s.value.includes('operator_alice'));
  assert.ok(str, 'expected operator_alice string in .rdata');
  const strPatched = session.applyStringPatch({
    va: str.va,
    text: 'operator_bob',
    encoding: 'utf8',
    zeroFillPolicy: 'null_and_zero_fill',
    interpretEscapes: false,
    allowOverflow: false,
  });
  assert.ok(strPatched, 'string patch must succeed');

  const exported = session.exportPatchBundle();
  assert.ok(exported);
  assert.equal(exported.bundle.patchStrategy, 'hybrid_dr_plus_data');
  assert.equal(exported.bundle.codePatchCount, 1);
  assert.equal(exported.bundle.dataPatchCount, 1);
});

test('workspace persistence saves bookmarks, patches, and parent-to-unpacked creation links across reloads', () => {
  const storage = createMemoryStorage();

  const packedBytes = buildUpxPacked();
  const session = new BinaryAnalysisSession();
  const packedMeta = session.loadBinary(packedBytes, 'upx_packed_client.exe');

  saveWorkspaceState(
    {
      sha256: packedMeta.sha256,
      fileName: packedMeta.fileName,
      fileSize: packedMeta.fileSize,
      format: packedMeta.format,
      arch: packedMeta.arch,
      updatedAt: 1000,
      selectedVa: packedMeta.entryPointVa,
      functionRenames: {},
      comments: {},
      bookmarks: [{ va: packedMeta.entryPointVa, label: 'UPX Stub Entry', createdAt: 1000 }],
      patches: [],
      breakpoints: [],
      functionCount: packedMeta.functions.length,
      stringCount: packedMeta.strings.length,
    },
    storage
  );

  const unpackedMeta = session.staticUnpack();
  assert.ok(unpackedMeta, 'static unpack must succeed');

  saveWorkspaceState(
    {
      sha256: unpackedMeta.sha256,
      fileName: unpackedMeta.fileName,
      fileSize: unpackedMeta.fileSize,
      format: unpackedMeta.format,
      arch: unpackedMeta.arch,
      updatedAt: 2000,
      selectedVa: unpackedMeta.entryPointVa,
      functionRenames: {},
      comments: {},
      bookmarks: [{ va: unpackedMeta.entryPointVa, label: 'Recovered OEP', createdAt: 2000 }],
      patches: [],
      breakpoints: [],
      functionCount: unpackedMeta.functions.length,
      stringCount: unpackedMeta.strings.length,
      isUnpackedCreation: true,
      parentSha256: packedMeta.sha256,
      parentFileName: packedMeta.fileName,
    },
    storage
  );

  linkParentToUnpackedWorkspace(
    packedMeta.sha256,
    unpackedMeta.sha256,
    unpackedMeta.fileName,
    storage
  );
  setLastActiveWorkspaceSha(unpackedMeta.sha256, storage);

  assert.equal(getLastActiveWorkspaceSha(storage), unpackedMeta.sha256);

  const reloadedParent = loadSavedWorkspaceState(packedMeta.sha256, storage);
  assert.ok(reloadedParent);
  assert.equal(reloadedParent.linkedUnpackedSha256, unpackedMeta.sha256);
  assert.equal(reloadedParent.linkedUnpackedFileName, unpackedMeta.fileName);
  assert.equal(reloadedParent.bookmarks.length, 1);
  assert.equal(reloadedParent.bookmarks[0].label, 'UPX Stub Entry');

  const workspaces = listSavedWorkspaces(storage);
  assert.equal(workspaces.length, 2);
  assert.equal(workspaces[0].sha256, packedMeta.sha256); // updated most recently by link
});

test('persistent static discovery cache saves guessed function names and discovered signatures and hydrates without reparsing', () => {
  const storage = createMemoryStorage();
  const bytes = buildSessionPortal();
  const session1 = new BinaryAnalysisSession();
  const meta1 = session1.loadBinary(bytes, 'session_portal_x64.exe');
  assert.equal(session1.wasLastLoadFromDiscoveryCache(), false);

  const sigs = session1.scanSignature('48 83 EC ??');
  assert.ok(sigs.length > 0, 'expected prologue signature hits on session_portal_x64.exe');

  const cacheEntry = serializeStaticDiscoveryCache(meta1, sigs);
  assert.equal(cacheEntry.schemaVersion, STATIC_DISCOVERY_CACHE_SCHEMA_VERSION);
  assert.equal(saveStaticDiscoveryCacheToStorage(cacheEntry, storage), true);

  // Round-trip lookup succeeds with exact fnv1a64 + fileSize
  const loaded = loadStaticDiscoveryCacheFromStorage(meta1.fnv1a64, bytes.length, storage);
  assert.ok(loaded, 'expected cached static discovery entry');
  assert.equal(loaded.discoveredSignatures.length, sigs.length);
  assert.ok(loaded.meta.functions.some((f) => f.name === 'init_username_hasher_stage'));
  assert.ok(loaded.meta.prerequisites.some((p) => p.kind === 'state_gate'));

  // Schema version or fingerprint mismatch must cleanly reject cached entry
  assert.equal(
    validateStaticDiscoveryCache({ ...loaded, schemaVersion: 999 }, meta1.fnv1a64, bytes.length),
    null
  );
  assert.equal(
    loadStaticDiscoveryCacheFromStorage('0000000000000000', bytes.length, storage),
    null
  );

  // Hydrating a fresh BinaryAnalysisSession with cached metadata skips full parsing
  const session2 = new BinaryAnalysisSession();
  const meta2 = session2.loadBinary(bytes, 'session_portal_x64.exe', loaded.meta);
  assert.equal(session2.wasLastLoadFromDiscoveryCache(), true);
  assert.equal(meta2.functions.length, meta1.functions.length);
  assert.equal(meta2.sha256, meta1.sha256);

  // Mutating a byte in the binary rejects the stale cached metadata and recomputes cleanly
  const mutated = new Uint8Array(bytes);
  mutated[mutated.length - 1] ^= 0x55;
  const session3 = new BinaryAnalysisSession();
  const meta3 = session3.loadBinary(mutated, 'session_portal_x64.exe', loaded.meta);
  assert.equal(session3.wasLastLoadFromDiscoveryCache(), false);
  assert.notEqual(meta3.fnv1a64, meta1.fnv1a64);
});

