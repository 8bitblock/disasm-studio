import React, { useEffect, useMemo, useState } from 'react';
import {
  ArchMode,
  BinaryDocument,
  FeatureWorkspace,
  LiveSessionState,
} from '../types';
import { SAMPLE_BINARIES } from '../engine/sampleBinaries';
import { parseBinaryDocument, RawLoadOptions } from '../engine/peElfLoader';
import { formatVa } from '../engine/x86Decoder';
import {
  askCortexDeterministic,
  buildFunctionSignaturePattern,
  runAobSignatureScan,
} from '../engine/analysisEngine';
import type { NativeModalId } from './NativeDialogs';

export interface SpecialistWorkspacesProps {
  activeFeature: FeatureWorkspace;
  doc: BinaryDocument;
  live: LiveSessionState;
  initialCortexQuery?: string;
  onSelectFeature: (f: FeatureWorkspace) => void;
  onLoadSample: (sampleId: string) => void;
  onOpenUploadedBytes: (name: string, bytes: Uint8Array, rawOpts?: RawLoadOptions) => void;
  onUnpackDocument: () => void;
  onOpenNativeModal: (modal: NativeModalId) => void;
  onOpenPrerequisitesInBinaryView: () => void;
  onNavigateVaInBinaryView: (va: bigint) => void;
  onToggleServerWatch: () => void;
  onToggleAttachSimulated: () => void;
}

export const SpecialistWorkspaces: React.FC<SpecialistWorkspacesProps> = ({
  activeFeature,
  doc,
  live,
  initialCortexQuery,
  onSelectFeature,
  onLoadSample,
  onOpenUploadedBytes,
  onUnpackDocument,
  onOpenNativeModal,
  onOpenPrerequisitesInBinaryView,
  onNavigateVaInBinaryView,
  onToggleServerWatch,
  onToggleAttachSimulated,
}) => {
  // Projects raw loader state
  const [rawBaseHex, setRawBaseHex] = useState('140000000');
  const [rawEntryHex, setRawEntryHex] = useState('140001000');
  const [rawArch, setRawArch] = useState<ArchMode>(ArchMode.X64);

  // Communications subtab (matches CommunicationsTab.cpp)
  const [commSubTab, setCommSubTab] = useState<
    'Processes & Attach' | 'Hide & Attach' | 'Network Monitor' | 'Java JDWP' | 'GameMaker GML'
  >('Processes & Attach');
  const [jdwpHost, setJdwpHost] = useState('127.0.0.1:5005');

  // Sig Scanner
  const [sigPattern, setSigPattern] = useState('85 C0 75 ?? 48 8D 0D');

  // Memory Tools
  const [memQuery, setMemQuery] = useState('login_date');
  const [memMode, setMemMode] = useState<'utf8' | 'aob' | 'u32'>('utf8');
  const [addressTable, setAddressTable] = useState<{ label: string; va: bigint; type: string }[]>([
    { label: 'Primary String Literal', va: doc.strings[0]?.va ?? doc.imageBase, type: 'ASCII' },
  ]);

  // Binary Diff
  const [diffMode, setDiffMode] = useState<'patched' | 'parentPacked' | 'sample'>('patched');
  const [compareSampleId, setCompareSampleId] = useState('session_portal_app');

  // Cortex deterministic analyst assistant
  const [cortexInput, setCortexInput] = useState('prerequisites');
  const [cortexHistory, setCortexHistory] = useState<{ q: string; a: string }[]>([]);

  useEffect(() => {
    if (initialCortexQuery && initialCortexQuery.trim()) {
      const ans = askCortexDeterministic(doc, initialCortexQuery);
      setCortexInput(initialCortexQuery);
      setCortexHistory((prev) => [{ q: initialCortexQuery, a: ans }, ...prev.slice(0, 12)]);
    }
  }, [initialCortexQuery, doc]);

  // Prism section selection
  const [selectedSecIdx, setSelectedSecIdx] = useState(0);

  // Sources (10th native tab — JS / Electron / ASAR source bridge)
  const [selectedSourceIdx, setSelectedSourceIdx] = useState(0);
  const [sourceFilter, setSourceFilter] = useState('');

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>, forceRaw = false) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const ab = await file.arrayBuffer();
    const bytes = new Uint8Array(ab);
    if (forceRaw) {
      const cleanBase = rawBaseHex.replace(/^0x/i, '');
      const cleanEntry = rawEntryHex.replace(/^0x/i, '');
      const base = /^[0-9a-fA-F]+$/.test(cleanBase) ? BigInt('0x' + cleanBase) : 0x140000000n;
      const entry = /^[0-9a-fA-F]+$/.test(cleanEntry) ? BigInt('0x' + cleanEntry) : base;
      onOpenUploadedBytes(file.name, bytes, {
        forceRaw: true,
        imageBase: base,
        entryPointVa: entry,
        arch: rawArch,
      });
    } else {
      onOpenUploadedBytes(file.name, bytes);
    }
    e.target.value = '';
  };

  const sigResult = useMemo(() => runAobSignatureScan(doc, sigPattern), [doc, sigPattern]);

  const memHits = useMemo(() => {
    const q = memQuery.trim();
    if (!q) return [];
    if (memMode === 'aob') {
      return runAobSignatureScan(doc, q).hits.map((h) => ({
        va: h.va,
        offset: h.fileOffset,
        preview: h.matchedBytesHex,
        section: h.sectionName,
      }));
    }
    const results: { va: bigint; offset: number; preview: string; section: string }[] = [];
    const b = doc.workingBytes;
    if (memMode === 'utf8') {
      const needle = new TextEncoder().encode(q.toLowerCase());
      for (const sec of doc.sections) {
        const end = Math.min(b.length, sec.rawOffset + sec.rawSize) - needle.length;
        for (let i = sec.rawOffset; i <= end; i++) {
          let match = true;
          for (let k = 0; k < needle.length; k++) {
            const ch = b[i + k] >= 0x41 && b[i + k] <= 0x5a ? b[i + k] + 32 : b[i + k];
            if (ch !== needle[k]) {
              match = false;
              break;
            }
          }
          if (match) {
            results.push({
              va: sec.virtualAddress + BigInt(i - sec.rawOffset),
              offset: i,
              preview: `"${new TextDecoder()
                .decode(b.subarray(i, Math.min(b.length, i + 28)))
                .replace(/[^\x20-\x7E]/g, '.')}"`,
              section: sec.name,
            });
            if (results.length >= 100) return results;
          }
        }
      }
    } else {
      const num = Number(q);
      if (!Number.isNaN(num)) {
        const u = num >>> 0;
        for (const sec of doc.sections) {
          const end = Math.min(b.length, sec.rawOffset + sec.rawSize) - 4;
          for (let i = sec.rawOffset; i <= end; i += 4) {
            const v = (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0;
            if (v === u) {
              results.push({
                va: sec.virtualAddress + BigInt(i - sec.rawOffset),
                offset: i,
                preview: `${v} (0x${v.toString(16).toUpperCase()})`,
                section: sec.name,
              });
              if (results.length >= 100) return results;
            }
          }
        }
      }
    }
    return results;
  }, [doc, memQuery, memMode]);

  const parentPackedBytes =
    doc.repackProvenance?.parentPackedBytes ?? doc.unpackProvenance?.parentPackedBytes;

  const diffReport = useMemo(() => {
    let leftBytes = doc.originalBytes;
    let rightBytes = doc.workingBytes;
    let leftName = `${doc.name} (Pristine Baseline)`;
    let rightName = `${doc.name} (Working Image)`;
    let rightDoc: BinaryDocument = doc;

    if (diffMode === 'parentPacked' && parentPackedBytes) {
      const parentName =
        doc.repackProvenance?.parentTemplateName ??
        doc.unpackProvenance?.parentName ??
        'Original Packed Parent';
      leftBytes = parentPackedBytes;
      rightBytes = doc.workingBytes;
      leftName = `${parentName} (Original Packed)`;
      rightName = `${doc.name} (Current Build)`;
    } else if (diffMode === 'sample') {
      const spec = SAMPLE_BINARIES.find((s) => s.id === compareSampleId) ?? SAMPLE_BINARIES[2];
      rightDoc = parseBinaryDocument(spec.name, spec.buildBytes());
      leftBytes = doc.workingBytes;
      rightBytes = rightDoc.workingBytes;
      leftName = doc.name;
      rightName = rightDoc.name;
    }

    const minLen = Math.min(leftBytes.length, rightBytes.length);
    const diffs: { offset: number; left: number; right: number }[] = [];
    let totalDiffBytes = Math.abs(leftBytes.length - rightBytes.length);
    for (let i = 0; i < minLen; i++) {
      if (leftBytes[i] !== rightBytes[i]) {
        totalDiffBytes++;
        if (diffs.length < 80) {
          diffs.push({ offset: i, left: leftBytes[i], right: rightBytes[i] });
        }
      }
    }
    return { leftName, rightName, totalDiffBytes, diffs, rightDoc };
  }, [doc, diffMode, compareSampleId, parentPackedBytes]);

  const sourceArtifacts = useMemo(
    () => [
      {
        path: 'app.asar/main/sessionBootstrap.js',
        runtime: 'Electron Main / Node Bridge',
        linkedVa: doc.startupRequirements[0]?.checkVa ?? doc.entryPointVa,
        lines: [
          `// Extracted JS bridge correlated with native ${doc.name}`,
          'export async function bootstrapPortalSession(env) {',
          '  const loginName = env.DS_LOGIN_NAME ?? "";',
          '  const loginDate = env.DS_LOGIN_DATE ?? ""; // expects YYYY-MM-DD',
          `  const ok = nativeAddon.verify_startup_session(loginName, loginDate); // -> 0x${formatVa(doc.entryPointVa, doc.arch)}`,
          '  if (!ok) {',
          '    throw new Error("Startup denied: login_name and login_date (YYYY-MM-DD) required");',
          '  }',
          '  return loadJsonConfig("config\\\\session.json");',
          '}',
        ],
      },
      {
        path: 'app.asar/renderer/licenseClient.js',
        runtime: 'Renderer IPC / WinHTTP Native Binding',
        linkedVa: doc.strings.find((s) => s.value.startsWith('http'))?.va ?? doc.entryPointVa,
        lines: [
          'export async function checkEntitlementKey(candidateKey) {',
          '  if (typeof candidateKey !== "string" || !candidateKey.startsWith("DS")) {',
          '    return { activated: false, reason: "Prefix DS required by check_key" };',
          '  }',
          '  return ipcRenderer.invoke("native:check_activation", candidateKey);',
          '}',
        ],
      },
    ],
    [doc]
  );

  // =========================================================================
  // 1. PROJECTS TAB
  // =========================================================================
  if (activeFeature === FeatureWorkspace.Projects) {
    return (
      <div className="flex-1 min-h-0 overflow-auto p-4 ds-code-surface text-[12.5px] space-y-4">
        <div className="flex items-center justify-between gap-2 flex-wrap pb-2 border-b border-[var(--ds-line)]">
          <div>
            <div className="font-semibold text-[14px]">Projects & Binary Image Loader</div>
            <div className="text-[12px] text-[var(--ds-secondary)]">
              Open local PE32/PE32+, ELF, Mach-O, or Raw shellcode images, or switch between built-in verification targets.
            </div>
          </div>
          <div className="flex items-center gap-2">
            <label className="ds-btn-accent px-3 py-1.5 text-[12px] font-medium cursor-pointer whitespace-nowrap">
              <span>Open Binary File...</span>
              <input type="file" onChange={(e) => handleFileUpload(e, false)} className="hidden" />
            </label>
            <button
              type="button"
              onClick={() => onOpenNativeModal('openApp')}
              className="ds-btn px-3 py-1.5 text-[12px] whitespace-nowrap"
            >
              Installed / Running Apps...
            </button>
          </div>
        </div>

        {/* Built-in Targets DataTable */}
        <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
          <div className="px-3 py-1.5 ds-table-header border-b font-semibold text-[12px]">
            Verification & Unpack Targets
          </div>
          <table className="w-full text-left border-collapse text-[12px]">
            <thead>
              <tr className="ds-table-header border-b text-[11px] text-[var(--ds-secondary)]">
                <th className="px-3 py-1.5 font-medium">Binary</th>
                <th className="px-3 py-1.5 font-medium">Profile</th>
                <th className="px-3 py-1.5 font-medium">Workflow Coverage</th>
                <th className="px-3 py-1.5 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {SAMPLE_BINARIES.map((spec) => {
                const isCurrent = doc.name === spec.name;
                return (
                  <tr
                    key={spec.id}
                    className={`border-b border-[var(--ds-line-soft)] ${
                      isCurrent ? 'ds-row-selected' : 'hover:bg-[var(--ds-bg1)]'
                    }`}
                  >
                    <td className="px-3 py-2 font-mono-code font-semibold whitespace-nowrap">
                      {spec.name}
                    </td>
                    <td className="px-3 py-2 font-mono-code text-[11.5px] text-[var(--ds-secondary)] whitespace-nowrap">
                      {spec.subtitle}
                    </td>
                    <td className="px-3 py-2 text-[var(--ds-secondary)]">{spec.description}</td>
                    <td className="px-3 py-2 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => {
                          onLoadSample(spec.id);
                          onSelectFeature(FeatureWorkspace.BinaryView);
                        }}
                        className="ds-btn-accent px-2.5 py-1 text-[11.5px] font-medium"
                      >
                        {isCurrent ? 'Inspect in Binary View' : 'Load Image'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Raw Shellcode / Firmware Mapping */}
        <div className="p-3 rounded-[4px] ds-panel border border-[var(--ds-line)] space-y-2.5">
          <div className="font-semibold text-[12.5px]">Open as Raw Binary / Firmware Blob</div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5 items-end">
            <div>
              <label className="block text-[11px] text-[var(--ds-secondary)] mb-1">Architecture</label>
              <select
                value={rawArch}
                onChange={(e) => setRawArch(e.target.value as ArchMode)}
                className="w-full ds-input px-2 py-1 text-[12px]"
              >
                <option value={ArchMode.X64}>x86-64 (64-bit)</option>
                <option value={ArchMode.X86}>x86 (32-bit)</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-[var(--ds-secondary)] mb-1">Base VA (hex)</label>
              <input
                value={rawBaseHex}
                onChange={(e) => setRawBaseHex(e.target.value)}
                className="w-full ds-input px-2 py-1 font-mono-code text-[12px]"
              />
            </div>
            <div>
              <label className="block text-[11px] text-[var(--ds-secondary)] mb-1">Entry VA (hex)</label>
              <input
                value={rawEntryHex}
                onChange={(e) => setRawEntryHex(e.target.value)}
                className="w-full ds-input px-2 py-1 font-mono-code text-[12px]"
              />
            </div>
            <label className="ds-btn px-3 py-1.5 text-center text-[12px] cursor-pointer">
              <span>Select Raw File...</span>
              <input type="file" onChange={(e) => handleFileUpload(e, true)} className="hidden" />
            </label>
          </div>
        </div>
      </div>
    );
  }

  // =========================================================================
  // 2. COMMUNICATIONS TAB (Processes & Attach | Hide & Attach | Network | JDWP | GML)
  // =========================================================================
  if (activeFeature === FeatureWorkspace.Communications) {
    return (
      <div className="flex-1 min-h-0 flex flex-col overflow-hidden ds-code-surface text-[12.5px]">
        <div className="h-[31px] shrink-0 ds-chrome border-b flex items-stretch px-2 gap-1 overflow-x-auto">
          {(
            [
              'Processes & Attach',
              'Hide & Attach',
              'Network Monitor',
              'Java JDWP',
              'GameMaker GML',
            ] as const
          ).map((sub) => (
            <button
              key={sub}
              type="button"
              onClick={() => setCommSubTab(sub)}
              className={`px-3 text-[12px] relative whitespace-nowrap shrink-0 ${
                commSubTab === sub
                  ? 'bg-[var(--ds-panel)] text-[var(--ds-text)] font-medium'
                  : 'text-[var(--ds-secondary)] hover:text-[var(--ds-text)]'
              }`}
            >
              {sub}
              {commSubTab === sub && (
                <span className="absolute bottom-0 left-2 right-2 h-[2px] bg-[var(--ds-accent)]" />
              )}
            </button>
          ))}
        </div>

        <div className="flex-1 min-h-0 overflow-auto p-4 space-y-3">
          {commSubTab === 'Processes & Attach' && (
            <>
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div>
                  <span className="font-semibold">Live Debugger Session: </span>
                  <span className="font-mono-code text-[var(--ds-good)]">
                    {live.attached ? `Attached PID ${live.pid} (session ${live.sessionId})` : 'Detached'}
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={onToggleAttachSimulated}
                    className="ds-btn-accent px-2.5 py-1 text-[12px] font-medium"
                  >
                    {live.attached ? 'Detach Session' : 'Attach to Active Target'}
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenNativeModal('passiveDump')}
                    className="ds-btn px-2.5 py-1 text-[12px]"
                  >
                    Passive Process Dump...
                  </button>
                </div>
              </div>

              <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                <table className="w-full text-left border-collapse text-[12px] font-mono-code">
                  <thead>
                    <tr className="ds-table-header border-b text-[11px] text-[var(--ds-secondary)]">
                      <th className="px-3 py-1.5 font-medium">PID</th>
                      <th className="px-3 py-1.5 font-medium">Process</th>
                      <th className="px-3 py-1.5 font-medium">Arch</th>
                      <th className="px-3 py-1.5 font-medium">Image Base</th>
                      <th className="px-3 py-1.5 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[
                      { pid: 4240, id: 'activation_demo', name: 'activation_demo.exe', base: '0x140000000' },
                      { pid: 6188, id: 'upx_packed_loader', name: 'upx_packed_loader.exe', base: '0x140000000' },
                      { pid: 7304, id: 'session_portal_app', name: 'session_portal_app.exe', base: '0x140000000' },
                      { pid: 8912, id: 'telemetry_agent', name: 'telemetry_agent_v2.exe', base: '0x140000000' },
                    ].map((p) => (
                      <tr key={p.pid} className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)]">
                        <td className="px-3 py-1.5 text-[var(--ds-good)]">{p.pid}</td>
                        <td className="px-3 py-1.5 font-semibold">{p.name}</td>
                        <td className="px-3 py-1.5 text-[var(--ds-secondary)]">x64</td>
                        <td className="px-3 py-1.5 text-[var(--ds-link)]">{p.base}</td>
                        <td className="px-3 py-1.5 text-right">
                          <button
                            type="button"
                            onClick={() => {
                              onLoadSample(p.id);
                              onSelectFeature(FeatureWorkspace.BinaryView);
                            }}
                            className="ds-btn px-2 py-0.5 text-[11px] font-sans"
                          >
                            Attach & Inspect
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {commSubTab === 'Hide & Attach' && (
            <div className="p-3 rounded-[4px] ds-panel border border-[var(--ds-line)] space-y-2.5">
              <div className="flex items-center justify-between">
                <div className="font-semibold">Stealth Attach & Anti-Anti-Debug Configuration</div>
                <button
                  type="button"
                  onClick={() => onOpenNativeModal('hideDebugger')}
                  className="ds-btn-accent px-2.5 py-1 text-[12px] font-medium"
                >
                  Configure Full Policy...
                </button>
              </div>
              <div className="text-[12px] text-[var(--ds-secondary)]">
                Active policy: 0xCC-free code integrity ={' '}
                <span className="font-mono-code text-[var(--ds-text)]">
                  {String(live.antiDebugPolicy.preserveCodeIntegrity)}
                </span>{' '}
                · PEB.BeingDebugged scrub ={' '}
                <span className="font-mono-code text-[var(--ds-text)]">
                  {String(live.antiDebugPolicy.hideBeingDebugged)}
                </span>{' '}
                · Byte-clean ntdll DR0–DR3 ={' '}
                <span className="font-mono-code text-[var(--ds-text)]">
                  {String(live.antiDebugPolicy.byteCleanNtdllDrHooks)}
                </span>
                .
              </div>
            </div>
          )}

          {commSubTab === 'Network Monitor' && (
            <>
              <div className="flex items-center justify-between">
                <span className="font-semibold">Server Watch & API Call Capture</span>
                <button
                  type="button"
                  onClick={onToggleServerWatch}
                  className="ds-btn px-2.5 py-1 text-[11.5px]"
                >
                  Server Watch: {live.serverWatchActive ? 'Active' : 'Paused'}
                </button>
              </div>
              <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                <table className="w-full text-left border-collapse text-[12px] font-mono-code">
                  <thead>
                    <tr className="ds-table-header border-b text-[11px] text-[var(--ds-secondary)]">
                      <th className="px-3 py-1.5 font-medium">API</th>
                      <th className="px-3 py-1.5 font-medium">Endpoint</th>
                      <th className="px-3 py-1.5 font-medium">Direction</th>
                      <th className="px-3 py-1.5 font-medium">Caller VA</th>
                      <th className="px-3 py-1.5 font-medium">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {live.networkEvents.map((ev) => (
                      <tr
                        key={ev.id}
                        onClick={() => onNavigateVaInBinaryView(ev.callerVa)}
                        className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                      >
                        <td className="px-3 py-1.5 text-[var(--ds-call)]">{ev.api}</td>
                        <td className="px-3 py-1.5 text-[var(--ds-string)]">{ev.endpoint}</td>
                        <td className="px-3 py-1.5">{ev.direction}</td>
                        <td className="px-3 py-1.5 text-[var(--ds-link)]">
                          0x{formatVa(ev.callerVa, doc.arch)}
                        </td>
                        <td className="px-3 py-1.5 font-sans text-[var(--ds-secondary)]">{ev.status}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {commSubTab === 'Java JDWP' && (
            <div className="p-3 rounded-[4px] ds-panel border border-[var(--ds-line)] space-y-2">
              <div className="font-semibold">JVM / JDWP Remote Debug Endpoint</div>
              <div className="flex items-center gap-2">
                <input
                  value={jdwpHost}
                  onChange={(e) => setJdwpHost(e.target.value)}
                  className="w-64 ds-input px-2.5 py-1 font-mono-code text-[12px]"
                />
                <span className="text-[12px] text-[var(--ds-secondary)]">
                  Ready for JVM <span className="font-mono-code">.class</span> / JDWP socket handshake.
                </span>
              </div>
            </div>
          )}

          {commSubTab === 'GameMaker GML' && (
            <div className="p-3 rounded-[4px] ds-panel border border-[var(--ds-line)] space-y-1.5">
              <div className="font-semibold">GameMaker Runner / IFF FORM Chunk Inspector</div>
              <div className="text-[12px] text-[var(--ds-secondary)]">
                Detects <span className="font-mono-code">data.win</span> IFF chunks (<span className="font-mono-code">GEN8</span>, <span className="font-mono-code">STRG</span>, <span className="font-mono-code">CODE</span>, <span className="font-mono-code">FUNC</span>) and pairs native runner stepping with VM bytecode frames when a GameMaker target is loaded.
              </div>
            </div>
          )}
        </div>
      </div>
    );
  }

  // =========================================================================
  // 3. SIG SCANNER TAB
  // =========================================================================
  if (activeFeature === FeatureWorkspace.SigScanner) {
    return (
      <div className="flex-1 min-h-0 overflow-auto p-4 ds-code-surface text-[12.5px] space-y-3">
        <div className="flex items-center gap-2 flex-wrap">
          <input
            value={sigPattern}
            onChange={(e) => setSigPattern(e.target.value)}
            placeholder="IDA / x64dbg wildcard AOB pattern (e.g. 85 C0 75 ?? 48 8D 0D)"
            className="flex-1 min-w-[260px] ds-input px-2.5 py-1.5 font-mono-code text-[12px]"
          />
          {doc.functions[0] && (
            <button
              type="button"
              onClick={() => setSigPattern(buildFunctionSignaturePattern(doc, doc.functions[0]))}
              className="ds-btn px-2.5 py-1.5 text-[11.5px] whitespace-nowrap"
            >
              Generate Sig from {doc.functions[0].defaultName}
            </button>
          )}
        </div>

        {sigResult.error && (
          <div className="text-[12px] text-[var(--ds-bad)]">{sigResult.error}</div>
        )}

        <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
          <div className="px-3 py-1.5 ds-table-header border-b text-[11.5px] font-semibold flex justify-between">
            <span>Pattern Matches in {doc.name}</span>
            <span className="font-mono-code text-[var(--ds-link)]">{sigResult.hits.length} hit(s)</span>
          </div>
          <table className="w-full text-left border-collapse text-[12px] font-mono-code">
            <thead>
              <tr className="ds-table-header border-b text-[11px] text-[var(--ds-secondary)]">
                <th className="px-3 py-1.5 font-medium">VA</th>
                <th className="px-3 py-1.5 font-medium">File Offset</th>
                <th className="px-3 py-1.5 font-medium">Section</th>
                <th className="px-3 py-1.5 font-medium">Function</th>
                <th className="px-3 py-1.5 font-medium">Matched Bytes</th>
              </tr>
            </thead>
            <tbody>
              {sigResult.hits.map((h) => (
                <tr
                  key={h.fileOffset}
                  onClick={() => onNavigateVaInBinaryView(h.va)}
                  className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                >
                  <td className="px-3 py-1.5 text-[var(--ds-link)]">0x{formatVa(h.va, doc.arch)}</td>
                  <td className="px-3 py-1.5">+0x{h.fileOffset.toString(16).toUpperCase()}</td>
                  <td className="px-3 py-1.5">{h.sectionName}</td>
                  <td className="px-3 py-1.5 text-[var(--ds-call)]">{h.functionName ?? '—'}</td>
                  <td className="px-3 py-1.5 text-[var(--ds-byte)]">{h.matchedBytesHex}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  // =========================================================================
  // 4. MEMORY TOOLS TAB (Value Scanner + Address Watch Table)
  // =========================================================================
  if (activeFeature === FeatureWorkspace.MemoryTools) {
    return (
      <div className="flex-1 min-h-0 overflow-auto p-4 ds-code-surface text-[12.5px] space-y-3">
        <div className="flex items-center gap-2 flex-wrap">
          <select
            value={memMode}
            onChange={(e) => setMemMode(e.target.value as 'utf8' | 'aob' | 'u32')}
            className="ds-input px-2.5 py-1.5 text-[12px]"
          >
            <option value="utf8">ASCII / UTF-8 String</option>
            <option value="aob">Byte Array (AOB)</option>
            <option value="u32">UInt32 Exact Value</option>
          </select>
          <input
            value={memQuery}
            onChange={(e) => setMemQuery(e.target.value)}
            placeholder="Search mapped sections..."
            className="flex-1 min-w-[220px] ds-input px-2.5 py-1.5 font-mono-code text-[12px]"
          />
          <span className="font-mono-code text-[11.5px] text-[var(--ds-secondary)]">
            {memHits.length} result(s)
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
            <div className="px-3 py-1.5 ds-table-header border-b text-[11.5px] font-semibold">
              Scan Results (Click + to pin to Address Table)
            </div>
            <table className="w-full text-left border-collapse text-[11.5px] font-mono-code">
              <thead>
                <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                  <th className="px-2.5 py-1 font-medium">VA</th>
                  <th className="px-2.5 py-1 font-medium">Section</th>
                  <th className="px-2.5 py-1 font-medium">Value</th>
                  <th className="px-2.5 py-1 font-medium text-right">Pin</th>
                </tr>
              </thead>
              <tbody>
                {memHits.map((m) => (
                  <tr key={m.offset} className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)]">
                    <td
                      onClick={() => onNavigateVaInBinaryView(m.va)}
                      className="px-2.5 py-1 text-[var(--ds-link)] cursor-pointer"
                    >
                      0x{formatVa(m.va, doc.arch)}
                    </td>
                    <td className="px-2.5 py-1">{m.section}</td>
                    <td className="px-2.5 py-1 text-[var(--ds-string)] truncate max-w-[200px]">
                      {m.preview}
                    </td>
                    <td className="px-2.5 py-1 text-right">
                      <button
                        type="button"
                        onClick={() =>
                          setAddressTable((prev) => [
                            ...prev,
                            { label: m.preview, va: m.va, type: memMode.toUpperCase() },
                          ])
                        }
                        className="ds-btn px-1.5 py-0.5 text-[10.5px]"
                      >
                        + Pin
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
            <div className="px-3 py-1.5 ds-table-header border-b text-[11.5px] font-semibold">
              Pinned Address Table
            </div>
            <table className="w-full text-left border-collapse text-[11.5px] font-mono-code">
              <thead>
                <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                  <th className="px-2.5 py-1 font-medium">Description</th>
                  <th className="px-2.5 py-1 font-medium">Address</th>
                  <th className="px-2.5 py-1 font-medium">Type</th>
                </tr>
              </thead>
              <tbody>
                {addressTable.map((row, idx) => (
                  <tr
                    key={idx}
                    onClick={() => onNavigateVaInBinaryView(row.va)}
                    className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                  >
                    <td className="px-2.5 py-1 truncate max-w-[180px]">{row.label}</td>
                    <td className="px-2.5 py-1 text-[var(--ds-link)]">0x{formatVa(row.va, doc.arch)}</td>
                    <td className="px-2.5 py-1 text-[var(--ds-secondary)]">{row.type}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    );
  }

  // =========================================================================
  // 5. BINARY DIFF TAB
  // =========================================================================
  if (activeFeature === FeatureWorkspace.BinaryDiff) {
    return (
      <div className="flex-1 min-h-0 overflow-auto p-4 ds-code-surface text-[12.5px] space-y-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-1.5 flex-wrap">
            <button
              type="button"
              onClick={() => setDiffMode('patched')}
              className={`px-2.5 py-1 text-[12px] rounded-[4px] whitespace-nowrap shrink-0 ${
                diffMode === 'patched' ? 'ds-btn-accent font-medium' : 'ds-btn text-[var(--ds-secondary)]'
              }`}
            >
              Pristine vs Patched Working Image
            </button>
            {parentPackedBytes && (
              <button
                type="button"
                onClick={() => setDiffMode('parentPacked')}
                className={`px-2.5 py-1 text-[12px] rounded-[4px] whitespace-nowrap shrink-0 ${
                  diffMode === 'parentPacked'
                    ? 'ds-btn-accent font-medium'
                    : 'ds-btn text-[var(--ds-secondary)]'
                }`}
              >
                Original Packed Parent vs Current Build
              </button>
            )}
            <button
              type="button"
              onClick={() => setDiffMode('sample')}
              className={`px-2.5 py-1 text-[12px] rounded-[4px] whitespace-nowrap shrink-0 ${
                diffMode === 'sample' ? 'ds-btn-accent font-medium' : 'ds-btn text-[var(--ds-secondary)]'
              }`}
            >
              Compare Against Another Target
            </button>
            {diffMode === 'sample' && (
              <select
                value={compareSampleId}
                onChange={(e) => setCompareSampleId(e.target.value)}
                className="ds-input px-2 py-1 text-[12px]"
              >
                {SAMPLE_BINARIES.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </select>
            )}
          </div>
          <span className="font-mono-code text-[12px] text-[var(--ds-warn)]">
            {diffReport.totalDiffBytes} differing byte(s)
          </span>
        </div>

        <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
          <div className="px-3 py-1.5 ds-table-header border-b text-[11.5px] font-semibold">
            {diffReport.leftName} ↔ {diffReport.rightName}
          </div>
          {diffReport.diffs.length === 0 ? (
            <div className="p-3 text-[12px] text-[var(--ds-secondary)]">
              Zero byte deltas between baseline and working image. Apply a NOP or branch inversion in Binary View to inspect exact byte diffs here.
            </div>
          ) : (
            <table className="w-full text-left border-collapse text-[12px] font-mono-code">
              <thead>
                <tr className="ds-table-header border-b text-[11px] text-[var(--ds-secondary)]">
                  <th className="px-3 py-1.5 font-medium">File Offset</th>
                  <th className="px-3 py-1.5 font-medium">Baseline Byte</th>
                  <th className="px-3 py-1.5 font-medium">Modified Byte</th>
                </tr>
              </thead>
              <tbody>
                {diffReport.diffs.map((d) => (
                  <tr key={d.offset} className="border-b border-[var(--ds-line-soft)]">
                    <td className="px-3 py-1 text-[var(--ds-link)]">
                      +0x{d.offset.toString(16).toUpperCase().padStart(6, '0')}
                    </td>
                    <td className="px-3 py-1">
                      0x{d.left.toString(16).toUpperCase().padStart(2, '0')}
                    </td>
                    <td className="px-3 py-1 text-[var(--ds-bad)] font-semibold">
                      0x{d.right.toString(16).toUpperCase().padStart(2, '0')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    );
  }

  // =========================================================================
  // 6. BINARY TECH TAB (Headers, Packer Entropy, Unpack & Embedded Payloads)
  // =========================================================================
  if (activeFeature === FeatureWorkspace.BinaryTech) {
    return (
      <div className="flex-1 min-h-0 overflow-auto p-4 ds-code-surface text-[12.5px] space-y-3">
        <div className="p-3 rounded-[4px] ds-panel border border-[var(--ds-line)] flex items-center justify-between gap-2 flex-wrap">
          <div>
            <div className="font-semibold text-[13.5px]">
              Packer & Structural Triage: {doc.packer.verdict} — {doc.packer.family}
            </div>
            <div className="text-[12px] text-[var(--ds-secondary)]">{doc.packer.route}</div>
          </div>
          <div className="flex items-center gap-1.5 flex-wrap">
            <button
              type="button"
              onClick={onOpenPrerequisitesInBinaryView}
              className="ds-btn px-2.5 py-1 text-[12px] whitespace-nowrap shrink-0"
            >
              Startup Prerequisites ({doc.startupRequirements.length})
            </button>
            {doc.packer.canStaticUnpack && (
              <button
                type="button"
                onClick={onUnpackDocument}
                className="ds-btn px-3 py-1 text-[12px] text-[var(--ds-warn)] font-semibold whitespace-nowrap shrink-0"
              >
                {doc.repackProvenance ? 'Re-Unpack with Context' : 'Unpack & Recover Context'}
              </button>
            )}
            <button
              type="button"
              onClick={() => onOpenNativeModal('repackBinary')}
              className="ds-btn-accent px-3 py-1 text-[12px] font-semibold whitespace-nowrap shrink-0"
            >
              {doc.packer.verdict === 'Packed'
                ? 'Post-Repack Smoke Test...'
                : `Repack & Continue Testing${doc.patches.length > 0 ? ` (${doc.patches.length})` : ''}...`}
            </button>
          </div>
        </div>

        {doc.repackProvenance && (
          <div className="p-3 rounded-[4px] ds-panel border border-[var(--ds-line)] space-y-1.5">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <span className="font-semibold text-[var(--ds-good)]">
                Repack Provenance: {doc.repackProvenance.sourceUnpackedName} → {doc.name}
              </span>
              <span className="font-mono-code text-[11.5px] text-[var(--ds-secondary)]">
                {doc.repackProvenance.bakedPatchCount} baked patch(es) · Round-Trip:{' '}
                {doc.repackProvenance.roundTripVerified ? 'PASSED (100% identical)' : 'FAILED'}
              </span>
            </div>
            <div className="text-[12px] text-[var(--ds-secondary)]">
              Stub Entry 0x{formatVa(doc.repackProvenance.stubEntryVa, doc.arch)} → Target OEP 0x
              {formatVa(doc.repackProvenance.targetOepVa, doc.arch)} · Sections:{' '}
              {doc.repackProvenance.preservedSections.join(', ')}
            </div>
          </div>
        )}

        <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
          <div className="px-3 py-1.5 ds-table-header border-b text-[12px] font-semibold">
            PE / ELF Section Table & Shannon Entropy
          </div>
          <table className="w-full text-left border-collapse text-[12px] font-mono-code">
            <thead>
              <tr className="ds-table-header border-b text-[11px] text-[var(--ds-secondary)]">
                <th className="px-3 py-1.5 font-medium">Name</th>
                <th className="px-3 py-1.5 font-medium">Virtual Address</th>
                <th className="px-3 py-1.5 font-medium">Virtual Size</th>
                <th className="px-3 py-1.5 font-medium">Raw Offset</th>
                <th className="px-3 py-1.5 font-medium">Permissions</th>
                <th className="px-3 py-1.5 font-medium">Entropy</th>
              </tr>
            </thead>
            <tbody>
              {doc.sections.map((s) => (
                <tr key={s.name} className="border-b border-[var(--ds-line-soft)]">
                  <td className="px-3 py-1.5 font-semibold">{s.name}</td>
                  <td className="px-3 py-1.5 text-[var(--ds-link)]">
                    0x{formatVa(s.virtualAddress, doc.arch)}
                  </td>
                  <td className="px-3 py-1.5">0x{s.virtualSize.toString(16).toUpperCase()}</td>
                  <td className="px-3 py-1.5">+0x{s.rawOffset.toString(16).toUpperCase()}</td>
                  <td className="px-3 py-1.5">
                    {s.readable ? 'R' : '-'}
                    {s.writable ? 'W' : '-'}
                    {s.executable ? 'X' : '-'}
                  </td>
                  <td
                    className={`px-3 py-1.5 ${
                      s.entropy >= 7.0 ? 'text-[var(--ds-bad)] font-semibold' : 'text-[var(--ds-good)]'
                    }`}
                  >
                    {s.entropy.toFixed(2)} bits/B
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  // =========================================================================
  // 7. CORTEX TAB (Deterministic Evidence-Grounded Investigation Queries)
  // =========================================================================
  if (activeFeature === FeatureWorkspace.Cortex) {
    const runCortex = (qText: string) => {
      const answer = askCortexDeterministic(doc, qText);
      setCortexHistory((prev) => [{ q: qText, a: answer }, ...prev]);
    };

    return (
      <div className="flex-1 min-h-0 overflow-auto p-4 ds-code-surface text-[12.5px] space-y-3">
        <div className="p-3 rounded-[4px] ds-panel border border-[var(--ds-line)] space-y-2">
          <div className="font-semibold text-[13.5px]">
            Cortex — Deterministic Evidence-Grounded Query Engine
          </div>
          <div className="text-[12px] text-[var(--ds-secondary)]">
            Answers strictly from decoded instructions, rebuilt imports, unpack provenance, and discovered startup prerequisites — never speculative claims.
          </div>
          <div className="flex items-center gap-1.5 flex-wrap">
            {['verdict', 'prerequisites', 'unpack', 'repack', 'authorization', 'network'].map((presetQ) => (
              <button
                key={presetQ}
                type="button"
                onClick={() => {
                  setCortexInput(presetQ);
                  runCortex(presetQ);
                }}
                className="ds-btn px-2.5 py-0.5 text-[11.5px] font-mono-code whitespace-nowrap shrink-0"
              >
                {presetQ}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-2 pt-1">
            <input
              value={cortexInput}
              onChange={(e) => setCortexInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') runCortex(cortexInput);
              }}
              placeholder="Query verdict, prerequisites, login_name, login_date, unpack, or a function name..."
              className="flex-1 ds-input px-2.5 py-1.5 text-[12px] font-mono-code"
            />
            <button
              type="button"
              onClick={() => runCortex(cortexInput)}
              className="ds-btn-accent px-3 py-1.5 text-[12px] font-semibold"
            >
              Evaluate Evidence
            </button>
          </div>
        </div>

        <div className="space-y-2.5">
          {(cortexHistory.length > 0
            ? cortexHistory
            : [{ q: 'verdict', a: askCortexDeterministic(doc, 'verdict') }]
          ).map((entry, idx) => (
            <div
              key={idx}
              className="p-3 rounded-[4px] ds-panel border border-[var(--ds-line)] space-y-1.5"
            >
              <div className="font-mono-code text-[11.5px] text-[var(--ds-link)] font-semibold">
                Query: {entry.q}
              </div>
              <pre className="whitespace-pre-wrap font-mono-code text-[12px] text-[var(--ds-text)] leading-relaxed m-0">
                {entry.a}
              </pre>
            </div>
          ))}
        </div>
      </div>
    );
  }

  // =========================================================================
  // 8. PRISM TAB (Spatial Byte-Distribution & Entropy Map)
  // =========================================================================
  if (activeFeature === FeatureWorkspace.Prism) {
    const activeSec = doc.sections[Math.min(selectedSecIdx, Math.max(0, doc.sections.length - 1))];
    return (
      <div className="flex-1 min-h-0 overflow-auto p-4 ds-code-surface text-[12.5px] space-y-3">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div>
            <div className="font-semibold text-[13.5px]">Prism — Section Byte Density & Entropy Map</div>
            <div className="text-[12px] text-[var(--ds-secondary)]">
              Inspect byte-class distribution across executable code, read-only literals, and packed sections.
            </div>
          </div>
          <div className="flex items-center gap-1">
            {doc.sections.map((s, idx) => (
              <button
                key={s.name}
                type="button"
                onClick={() => setSelectedSecIdx(idx)}
                className={`px-2.5 py-1 text-[11.5px] font-mono-code rounded-[4px] ${
                  idx === selectedSecIdx ? 'ds-btn-accent font-semibold' : 'ds-btn'
                }`}
              >
                {s.name} ({s.entropy.toFixed(1)})
              </button>
            ))}
          </div>
        </div>

        {activeSec && (
          <div className="p-3 rounded-[4px] ds-panel border border-[var(--ds-line)] space-y-2.5">
            <div className="flex items-center justify-between font-mono-code text-[12px]">
              <span>
                Section <strong className="text-[var(--ds-link)]">{activeSec.name}</strong> · VA 0x
                {formatVa(activeSec.virtualAddress, doc.arch)} · {activeSec.rawSize} bytes
              </span>
              <span>Entropy: {activeSec.entropy.toFixed(2)} bits/byte</span>
            </div>
            <div className="grid grid-cols-16 gap-1 font-mono-code text-[10px]">
              {Array.from({ length: 64 }, (_, cellIdx) => {
                const off =
                  activeSec.rawOffset +
                  Math.floor((cellIdx / 64) * Math.max(1, activeSec.rawSize - 1));
                const bVal = doc.workingBytes[off] ?? 0;
                const tone =
                  bVal === 0x00 || bVal === 0xcc
                    ? 'bg-[var(--ds-bg1)] text-[var(--ds-faint)]'
                    : bVal >= 0x20 && bVal <= 0x7e
                      ? 'bg-[var(--ds-good-soft)] text-[var(--ds-good)]'
                      : 'bg-[var(--ds-accent-soft)] text-[var(--ds-link)]';
                return (
                  <button
                    key={cellIdx}
                    type="button"
                    onClick={() =>
                      onNavigateVaInBinaryView(
                        activeSec.virtualAddress + BigInt(Math.max(0, off - activeSec.rawOffset))
                      )
                    }
                    className={`py-1.5 rounded-[2px] border border-[var(--ds-line-soft)] text-center ${tone}`}
                  >
                    {bVal.toString(16).toUpperCase().padStart(2, '0')}
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>
    );
  }

  // =========================================================================
  // 9. SOURCES TAB (10th Native Top-Level Tab — Electron / JS Source Correlation)
  // =========================================================================
  const currentSource =
    sourceArtifacts[Math.min(selectedSourceIdx, sourceArtifacts.length - 1)];

  return (
    <div className="flex-1 min-h-0 flex overflow-hidden ds-code-surface text-[12.5px]">
      <aside className="w-[260px] shrink-0 ds-panel border-r flex flex-col">
        <div className="h-[28px] px-2.5 ds-table-header border-b flex items-center justify-between font-semibold text-[12px]">
          <span>Bundled Sources</span>
          <span className="font-mono-code text-[11px] text-[var(--ds-link)]">
            {sourceArtifacts.length}
          </span>
        </div>
        <div className="p-1.5 border-b border-[var(--ds-line-soft)]">
          <input
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            placeholder="Filter ASAR / JS modules..."
            className="w-full ds-input px-2 py-1 text-[11.5px]"
          />
        </div>
        <div className="flex-1 overflow-y-auto font-mono-code text-[11.5px]">
          {sourceArtifacts
            .filter((a) => a.path.toLowerCase().includes(sourceFilter.trim().toLowerCase()))
            .map((art, idx) => (
              <button
                key={art.path}
                type="button"
                onClick={() => setSelectedSourceIdx(idx)}
                className={`w-full px-2.5 py-2 text-left border-b border-[var(--ds-line-soft)] ${
                  idx === selectedSourceIdx ? 'ds-row-selected' : 'hover:bg-[var(--ds-bg1)]'
                }`}
              >
                <div className="truncate font-semibold">{art.path}</div>
                <div className="text-[10.5px] text-[var(--ds-secondary)] font-sans mt-0.5">
                  {art.runtime}
                </div>
              </button>
            ))}
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col overflow-hidden">
        <div className="h-[32px] px-3 ds-panel border-b flex items-center justify-between">
          <span className="font-mono-code text-[12px] font-semibold">{currentSource.path}</span>
          <button
            type="button"
            onClick={() => onNavigateVaInBinaryView(currentSource.linkedVa)}
            className="ds-btn-accent px-2.5 py-0.5 text-[11.5px] font-mono-code"
          >
            Jump to Native Binding 0x{formatVa(currentSource.linkedVa, doc.arch)}
          </button>
        </div>
        <div className="flex-1 overflow-auto p-3 font-mono-code text-[12px] space-y-0.5">
          {currentSource.lines.map((ln, idx) => (
            <div key={idx} className="flex gap-3 px-1.5 py-0.5 hover:bg-[var(--ds-bg1)] rounded-[2px]">
              <span className="w-6 text-right text-[var(--ds-faint)] select-none">{idx + 1}</span>
              <span className="whitespace-pre text-[var(--ds-text)]">{ln}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
