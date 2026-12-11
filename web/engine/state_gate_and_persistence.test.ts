import test from 'node:test';
import assert from 'node:assert/strict';

import { SAMPLE_BINARIES } from './sampleBinaries';
import {
  analyzeFunctionStartLockRisk,
  analyzeFunctionStartReadiness,
  discoverStartupPrerequisites,
  parseBinaryBuffer,
  tracePrerequisiteStateDependency,
} from './binaryParser';
import { detectSelfIntegrityIndicators } from './patchCmdExport';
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

test('worker session bypasses upstream enabler gate and exports zero-debugger default + opt-in DR0-DR3 patch.cmd', () => {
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

  // Default export uses zero-debugger pre-entry live RAM mode so anti-debug checks never detect a debugger
  const exportedDefault = session.exportPatchBundle();
  assert.ok(exportedDefault, 'default exportPatchBundle must succeed');
  assert.equal(exportedDefault.bundle.patchStrategy, 'ram_live_untouched_disk');
  assert.equal(exportedDefault.bundle.codePatchCount, 1);
  assert.equal(exportedDefault.bundle.dataPatchCount, 0);
  assert.match(exportedDefault.bundle.manifestJson, /ram_live_untouched_disk/);
  assert.match(exportedDefault.bundle.batchScript, /--force-ram/);
  assert.match(exportedDefault.bundle.batchScript, /DisasmStudio\.exe/);
  assert.equal(exportedDefault.bundle.realNormalTargetFileName, meta.fileName);
  assert.ok(exportedDefault.bundle.patchedChecksum !== 0);

  // Explicit --dr opt-in still builds zero-byte hardware DR0-DR3 virtual patching
  const exportedDr = session.exportPatchBundle({ preferDrVirtualMode: true });
  assert.ok(exportedDr, 'opt-in DR exportPatchBundle must succeed');
  assert.equal(exportedDr.bundle.patchStrategy, 'zero_byte_dr_virtual');
  assert.equal(exportedDr.bundle.codePatchCount, 1);
  assert.equal(exportedDr.bundle.dataPatchCount, 0);
  assert.match(exportedDr.bundle.manifestJson, /zero_byte_dr_virtual/);
  assert.match(exportedDr.bundle.batchScript, /--dr/);
});

test('hybrid DR strategy triggers on explicit opt-in when mixing .text code patches and .rdata string patches', () => {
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

  const exportedDefault = session.exportPatchBundle();
  assert.ok(exportedDefault);
  assert.equal(exportedDefault.bundle.patchStrategy, 'ram_live_untouched_disk');
  assert.equal(exportedDefault.bundle.codePatchCount, 1);
  assert.equal(exportedDefault.bundle.dataPatchCount, 1);

  const exportedDr = session.exportPatchBundle({ preferDrVirtualMode: true });
  assert.ok(exportedDr);
  assert.equal(exportedDr.bundle.patchStrategy, 'hybrid_dr_plus_data');
  assert.equal(exportedDr.bundle.codePatchCount, 1);
  assert.equal(exportedDr.bundle.dataPatchCount, 1);
});

test('process-lock risk guard blocks blind force_fn_return_1 on stateful functions and traces non-starting functions by name', () => {
  const bytes = buildSessionPortal();
  const session = new BinaryAnalysisSession();
  const meta = session.loadBinary(bytes, 'session_portal_x64.exe');

  const initFn = meta.functions.find((f) => f.name === 'init_username_hasher_stage');
  const pureFn = meta.functions.find((f) => f.name === 'verify_token_hash_and_len');
  assert.ok(initFn, 'expected init_username_hasher_stage');
  assert.ok(pureFn, 'expected verify_token_hash_and_len');

  const initRisk = analyzeFunctionStartLockRisk(bytes, meta.sections, meta.imports, initFn.va, initFn.size);
  assert.equal(initRisk.mayLockProcessIfSkipped, true, 'state writer function must be flagged as lock-risky');
  assert.ok(initRisk.criticalSideEffects.length >= 1, 'expected global state write detection');

  const pureRisk = analyzeFunctionStartLockRisk(bytes, meta.sections, meta.imports, pureFn.va, pureFn.size);
  assert.equal(pureRisk.mayLockProcessIfSkipped, false, 'pure validator should not be flagged as lock-risky');

  // StateGate prerequisite must carry stageOrder, mayLockProcessIfSkipped, and refuse force_fn_return_1
  const stateGate = meta.prerequisites.find((p) => p.kind === 'state_gate');
  assert.ok(stateGate, 'expected state_gate prerequisite');
  assert.equal(stateGate.mayLockProcessIfSkipped, true);
  assert.ok(stateGate.stageOrder !== undefined);
  assert.equal(
    stateGate.patchOptions.some((o) => o.mode === 'force_fn_return_1'),
    false,
    'state_gate must not expose blind force_fn_return_1'
  );
  let refusedErr: unknown = null;
  try {
    session.applyPrerequisitePatch(stateGate.id, 'force_fn_return_1');
  } catch (err) {
    refusedErr = err;
  }
  assert.ok(refusedErr, 'worker session must refuse force_fn_return_1 on lock-risky state_gate');
  assert.match(String(refusedErr), /Refused unsafe Force Return 1/i);

  // Direct Function-Start Trace by function name ("Why won't init_username_hasher_stage start?")
  const fnTrace = session.traceStateDependency('init_username_hasher_stage');
  assert.ok(fnTrace, 'expected function-start trace for init_username_hasher_stage');
  assert.equal(fnTrace.isFunctionStartTrace, true);
  assert.equal(fnTrace.targetFunctionName, 'init_username_hasher_stage');
  assert.ok(fnTrace.lockImpactSummary && fnTrace.lockImpactSummary.length > 0);
  assert.ok(fnTrace.writers.length >= 1, 'expected at least 1 enabler/caller entry');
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

test('self-integrity and packed targets default to post-init settle timing and refuse silent destructive offline fallback', () => {
  const packedBytes = buildUpxPacked();
  const session = new BinaryAnalysisSession();
  session.loadBinary(packedBytes, 'upx_packed_client.exe');
  const unpackedMeta = session.staticUnpack();
  assert.ok(unpackedMeta, 'static unpack must succeed');

  const indicator = detectSelfIntegrityIndicators(unpackedMeta, session.getPristineBytes(), true);
  assert.equal(indicator.hasSelfIntegrityCheck, true);
  assert.ok(indicator.reasons.length >= 1, 'expected self-integrity reason for unpacked target');

  const fn = unpackedMeta.functions[0];
  assert.ok(fn, 'expected at least one function in unpacked target');
  session.applyPatch(fn.va, [0x90], 'Test code patch');

  const exported = session.exportPatchBundle();
  assert.ok(exported, 'exportPatchBundle must succeed');
  assert.equal(exported.bundle.hasSelfIntegrityCheck, true);
  assert.equal(exported.bundle.patchTimingMode, 'post_init_settle');
  assert.equal(exported.bundle.defaultSettleDelayMs, 600);
  assert.equal(exported.bundle.settleDelayMs, 600);
  assert.match(exported.bundle.manifestJson, /"hasSelfIntegrityCheck":\s*true/);
  assert.match(exported.bundle.batchScript, /--post-init/);
  assert.match(exported.bundle.batchScript, /set "DS_HAS_SELF_INTEGRITY=1"/);
  assert.match(exported.bundle.batchScript, /REFUSED: Self-integrity protected target cannot safely fall back/i);
});

test('broadened prerequisites and inter-procedural functionReadiness audit work on generic ELF and stringless global state gates', () => {
  // 1. Non-crackme ELF sample must still surface informative prerequisites & decoded branch evidence
  const elfSample = SAMPLE_BINARIES.find((s) => s.name === 'telemetry_daemon_elf64');
  assert.ok(elfSample, 'expected telemetry_daemon_elf64 sample');
  const elfBytes = elfSample.build();
  const elfParsed = parseBinaryBuffer(elfBytes, 'telemetry_daemon_elf64');
  assert.ok(
    elfParsed.meta.prerequisites.length >= 1,
    `expected broadened prerequisites on telemetry_daemon_elf64, got ${elfParsed.meta.prerequisites.length}`
  );
  assert.ok(
    elfParsed.meta.prerequisites.some(
      (p) => Boolean(p.decodedConditionInsn) || (p.evidenceItems && p.evidenceItems.length > 0)
    ),
    'expected decoded branch instruction or structured technical evidence on broadened prerequisites'
  );

  // 2. Inter-procedural Function Start Readiness & Process-Lock Audit on session_portal_x64.exe
  const portalBytes = buildSessionPortal();
  const portalParsed = parseBinaryBuffer(portalBytes, 'session_portal_x64.exe');
  assert.ok(Array.isArray(portalParsed.meta.functionReadiness));
  assert.ok(portalParsed.meta.functionReadiness.length >= 1);

  const initReadiness = portalParsed.meta.functionReadiness.find(
    (fr) => fr.functionName === 'init_username_hasher_stage'
  );
  assert.ok(initReadiness, 'expected init_username_hasher_stage in functionReadiness audit');
  assert.equal(initReadiness.mayLockProcess, true);
  assert.ok(initReadiness.stateVarsWritten.includes(0x140002340));
  assert.ok(
    initReadiness.downstreamDependents.some((d) => d.functionName === 'submit_hash_stage_check'),
    'expected submit_hash_stage_check listed as downstream dependent of init_username_hasher_stage'
  );

  // 3. Generic global state-flag gate discovery without any "hasn't started" string
  const strippedStrings = portalParsed.meta.strings.filter(
    (s) => !s.value.toLowerCase().includes('started') && !s.value.toLowerCase().includes('hashing')
  );
  const genericPrereqs = discoverStartupPrerequisites(
    portalBytes,
    portalParsed.meta.sections,
    strippedStrings,
    portalParsed.meta.functions,
    portalParsed.meta.imports,
    portalParsed.meta.packer,
    []
  );
  assert.ok(
    genericPrereqs.some((p) => p.kind === 'state_gate' && p.stateVarVa === 0x140002340),
    'expected generic state_gate discovery for 0x140002340 even when "hasn\'t started" strings are stripped'
  );

  // Direct readiness helper sanity check
  const directReadiness = analyzeFunctionStartReadiness(
    portalBytes,
    portalParsed.meta.sections,
    strippedStrings,
    portalParsed.meta.functions,
    portalParsed.meta.imports
  );
  assert.ok(directReadiness.some((fr) => fr.mayLockProcess));
});


