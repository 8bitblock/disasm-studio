import React, { useState } from 'react';
import { X } from 'lucide-react';
import {
  AntiDebugPolicyState,
  BinaryDocument,
  DecoderEngine,
  LiveSessionState,
  ThemeName,
} from '../types';
import { SAMPLE_BINARIES } from '../engine/sampleBinaries';
import { parseBinaryDocument } from '../engine/peElfLoader';
import {
  inspectExecutableGateStates,
  RepackOptions,
  simulateApplicationSmokeTest,
  SmokeTestInputs,
} from '../engine/unpackAndRequirements';
import { formatVa } from '../engine/x86Decoder';

export type NativeModalId =
  | 'hideDebugger'
  | 'staticUnpack'
  | 'repackBinary'
  | 'passiveDump'
  | 'openApp'
  | 'symbolSettings'
  | 'shortcuts'
  | 'about'
  | null;

export interface NativeDialogsProps {
  activeModal: NativeModalId;
  onClose: () => void;
  doc: BinaryDocument;
  live: LiveSessionState;
  theme: ThemeName;
  decoder: DecoderEngine;
  onUpdateAntiDebug: (next: AntiDebugPolicyState) => void;
  onUnpackDocument: () => void;
  onRepackDocument: (opts: RepackOptions, afterAction: 'openLive' | 'download') => void;
  onLoadSample: (sampleId: string) => void;
  onBrowseLocalFile: () => void;
  onAttachProcess: (pid: number, sampleId: string) => void;
  onNavigateVa: (va: bigint) => void;
  onExportBinary: () => void;
}

const RECOMMENDED_ANTI_DEBUG: AntiDebugPolicyState = {
  preserveCodeIntegrity: true,
  hideBeingDebugged: true,
  normalizeProcessHeap: true,
  hideProcessDebugQueries: true,
  neutralizeInvalidHandleClose: true,
  maskDebugRegisters: true,
  interceptDirectSyscalls: true,
  byteCleanNtdllDrHooks: true,
  pinnedDirectSyscallRvas: '0x1018, 0x1227',
};

const CLEARED_ANTI_DEBUG: AntiDebugPolicyState = {
  preserveCodeIntegrity: false,
  hideBeingDebugged: false,
  normalizeProcessHeap: false,
  hideProcessDebugQueries: false,
  neutralizeInvalidHandleClose: false,
  maskDebugRegisters: false,
  interceptDirectSyscalls: false,
  byteCleanNtdllDrHooks: false,
  pinnedDirectSyscallRvas: '',
};

export const NativeDialogs: React.FC<NativeDialogsProps> = ({
  activeModal,
  onClose,
  doc,
  live,
  theme,
  decoder,
  onUpdateAntiDebug,
  onUnpackDocument,
  onRepackDocument,
  onLoadSample,
  onBrowseLocalFile,
  onAttachProcess,
  onNavigateVa,
  onExportBinary,
}) => {
  const [dumpTiming, setDumpTiming] = useState<'immediate' | 'plateau' | 'io'>('plateau');
  const [dumpIntervalMs, setDumpIntervalMs] = useState('50');
  const [dumpSuspend, setDumpSuspend] = useState(false);
  const [dumpRebuildIat, setDumpRebuildIat] = useState(true);
  const [dumpNormalizeRelocs, setDumpNormalizeRelocs] = useState(true);
  const [dumpOepHex, setDumpOepHex] = useState(() => `0x${formatVa(doc.entryPointVa, doc.arch)}`);
  const [dumpCaptured, setDumpCaptured] = useState(false);

  const [repackOpts, setRepackOpts] = useState<RepackOptions>({
    includeActivePatches: true,
    preserveParentOverlay: true,
    embedAnalystContext: true,
  });
  const [smokeInputs, setSmokeInputs] = useState<SmokeTestInputs>({
    loginName: 'alice_analyst',
    loginDate: '2026-12-05',
    licenseKey: 'DS-PRO-2026',
    configPath: 'config\\session.json',
  });

  const [appFilter, setAppFilter] = useState('');
  const [appSourceFilter, setAppSourceFilter] = useState<'all' | 'running' | 'installed'>('all');

  const [symbolServerOptIn, setSymbolServerOptIn] = useState(false);
  const [symbolCachePath, setSymbolCachePath] = useState('C:\\Symbols\\DisasmStudioCache');
  const [symbolServerUrl, setSymbolServerUrl] = useState('https://msdl.microsoft.com/download/symbols');

  if (!activeModal) return null;

  const titleMap: Record<Exclude<NativeModalId, null>, string> = {
    hideDebugger: 'Hide Debugger / Anti-Anti-Debug Policy',
    staticUnpack: 'Static Packed-PE Recovery',
    repackBinary: 'Repack & Continue Testing',
    passiveDump: 'Passive Process Dump',
    openApp: 'Open Installed / Running App',
    symbolSettings: 'Symbol Settings',
    shortcuts: 'Keyboard Shortcuts',
    about: 'About DisasmStudio',
  };

  const runningEntries = [
    {
      key: 'pid-4240',
      kind: 'running' as const,
      pid: 4240,
      sampleId: 'activation_demo',
      name: 'activation_demo.exe',
      arch: 'x64',
      detail: 'Running session · Window: Product Activation · Base 0x140000000',
    },
    {
      key: 'pid-6188',
      kind: 'running' as const,
      pid: 6188,
      sampleId: 'upx_packed_loader',
      name: 'upx_packed_loader.exe',
      arch: 'x64',
      detail: 'Packed loader stub · UPX1 high entropy (7.92) · OEP 0x140001000',
    },
    {
      key: 'pid-7304',
      kind: 'running' as const,
      pid: 7304,
      sampleId: 'session_portal_app',
      name: 'session_portal_app.exe',
      arch: 'x64',
      detail: 'Unpacked portal · Enforces login_name + login_date (YYYY-MM-DD)',
    },
    {
      key: 'pid-8912',
      kind: 'running' as const,
      pid: 8912,
      sampleId: 'telemetry_agent',
      name: 'telemetry_agent_v2.exe',
      arch: 'x64',
      detail: 'Background service · WinHTTP + Registry HKCU\\Software\\DisasmStudio',
    },
  ];

  const installedEntries = SAMPLE_BINARIES.map((s) => ({
    key: `inst-${s.id}`,
    kind: 'installed' as const,
    pid: 0,
    sampleId: s.id,
    name: s.name,
    arch: 'x64',
    detail: s.description,
  }));

  const mergedApps = [...runningEntries, ...installedEntries].filter((row) => {
    if (appSourceFilter !== 'all' && row.kind !== appSourceFilter) return false;
    const q = appFilter.trim().toLowerCase();
    if (!q) return true;
    return (
      row.name.toLowerCase().includes(q) ||
      row.detail.toLowerCase().includes(q) ||
      (row.pid > 0 && String(row.pid).includes(q))
    );
  });

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={titleMap[activeModal]}
      onClick={onClose}
      className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="ds-popup rounded-[6px] w-[720px] max-w-full max-h-[86vh] flex flex-col overflow-hidden text-[12.5px] text-[var(--ds-text)]"
      >
        {/* Dear ImGui Window TitleBar */}
        <div className="h-[30px] shrink-0 px-3 ds-chrome border-b flex items-center justify-between">
          <div className="flex items-center gap-2 font-semibold text-[12.5px] whitespace-nowrap">
            <span className="inline-flex items-center justify-center w-4 h-4 rounded-[3px] bg-[var(--ds-accent)] text-white text-[9.5px] font-bold">
              DS
            </span>
            <span>{titleMap[activeModal]}</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close window"
            className="w-5 h-5 rounded-[3px] grid place-items-center text-[var(--ds-secondary)] hover:bg-[var(--ds-bg2)] hover:text-[var(--ds-text)]"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        {/* Body */}
        <div className="p-4 overflow-y-auto space-y-3.5">
          {activeModal === 'hideDebugger' && (
            <>
              <div className="flex items-center justify-between gap-2 flex-wrap pb-2 border-b border-[var(--ds-line)]">
                <div className="text-[12px] text-[var(--ds-secondary)]">
                  Applies Checked-Target-Write & hardware-register masking policies without mutating static{' '}
                  <span className="font-mono-code text-[var(--ds-text)]">FILE</span> bytes.
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => onUpdateAntiDebug(RECOMMENDED_ANTI_DEBUG)}
                    className="ds-btn-accent px-2.5 py-1 text-[11.5px] font-medium whitespace-nowrap"
                  >
                    Recommended Policy
                  </button>
                  <button
                    type="button"
                    onClick={() => onUpdateAntiDebug(CLEARED_ANTI_DEBUG)}
                    className="ds-btn px-2.5 py-1 text-[11.5px] whitespace-nowrap"
                  >
                    Clear All
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {(
                  [
                    [
                      'preserveCodeIntegrity',
                      'Preserve code integrity (0xCC-free)',
                      'Routes software breakpoints to DR0–DR3 / page guards so self-checksumming .text hashes stay intact.',
                    ],
                    [
                      'hideBeingDebugged',
                      'Clear PEB.BeingDebugged & NtGlobalFlag',
                      'Zeroes PEB+0x02 and masks FLG_HEAP_* debug bits at process attach.',
                    ],
                    [
                      'normalizeProcessHeap',
                      'Normalize ProcessHeap Flags / ForceFlags',
                      'Restores HEAP_GROWABLE (0x2) and clears ForceFlags on default process heap.',
                    ],
                    [
                      'hideProcessDebugQueries',
                      'Mask NtQueryInformationProcess debug classes',
                      'Handles ProcessDebugPort (7), ProcessDebugObjectHandle (30), and ProcessDebugFlags (31).',
                    ],
                    [
                      'neutralizeInvalidHandleClose',
                      'Neutralize NtClose(invalid) probes',
                      'Suppresses STATUS_INVALID_HANDLE exceptions raised deliberately by anti-debug checks.',
                    ],
                    [
                      'maskDebugRegisters',
                      'Scrub DR0–DR7 from thread context reads',
                      'Hides hardware watchpoints from GetThreadContext and exception CONTEXT records.',
                    ],
                    [
                      'interceptDirectSyscalls',
                      'NX-only 0F 05 + DR0–DR3 promotion',
                      'Catches in-module direct syscall instructions bypassing user-mode ntdll stubs.',
                    ],
                    [
                      'byteCleanNtdllDrHooks',
                      'Byte-clean ntdll.dll DR0–DR3 syscall traps',
                      'Avoids inline ntdll patches; passes integrity scans over ntdll.dll .text.',
                    ],
                  ] as const
                ).map(([field, label, desc]) => (
                  <label
                    key={field}
                    className="p-2.5 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)] flex items-start gap-2.5 cursor-pointer hover:border-[var(--ds-line)]"
                  >
                    <input
                      type="checkbox"
                      checked={Boolean(live.antiDebugPolicy[field])}
                      onChange={(e) =>
                        onUpdateAntiDebug({
                          ...live.antiDebugPolicy,
                          [field]: e.target.checked,
                        })
                      }
                      className="mt-0.5 accent-[var(--ds-accent)]"
                    />
                    <div className="min-w-0">
                      <div className="font-medium text-[12px] text-[var(--ds-text)]">{label}</div>
                      <div className="text-[11px] text-[var(--ds-secondary)] leading-snug mt-0.5">{desc}</div>
                    </div>
                  </label>
                ))}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-2 items-center pt-1">
                <label className="text-[12px] text-[var(--ds-secondary)]">
                  Pinned direct-syscall RVAs (hex):
                </label>
                <input
                  value={live.antiDebugPolicy.pinnedDirectSyscallRvas}
                  onChange={(e) =>
                    onUpdateAntiDebug({
                      ...live.antiDebugPolicy,
                      pinnedDirectSyscallRvas: e.target.value,
                    })
                  }
                  placeholder="0x1018, 0x1227"
                  className="md:col-span-2 ds-input px-2.5 py-1 text-[12px] font-mono-code"
                />
              </div>

              <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                <div className="px-2.5 py-1.5 ds-table-header border-b text-[11px] font-semibold text-[var(--ds-secondary)] flex items-center justify-between">
                  <span>Recent Direct-Syscall & Anti-Debug Observations</span>
                  <span className="font-mono-code">PID {live.pid}</span>
                </div>
                <table className="w-full text-left border-collapse text-[11.5px] font-mono-code">
                  <thead>
                    <tr className="ds-table-header border-b text-[var(--ds-secondary)]">
                      <th className="px-2.5 py-1 font-medium">Caller VA</th>
                      <th className="px-2.5 py-1 font-medium">Probe / API</th>
                      <th className="px-2.5 py-1 font-medium">Mitigation</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr
                      onClick={() => {
                        onNavigateVa(doc.entryPointVa);
                        onClose();
                      }}
                      className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg2)] cursor-pointer"
                    >
                      <td className="px-2.5 py-1 text-[var(--ds-link)]">
                        0x{formatVa(doc.entryPointVa, doc.arch)}
                      </td>
                      <td className="px-2.5 py-1">PEB+0x02 BeingDebugged read</td>
                      <td className="px-2.5 py-1 text-[var(--ds-good)]">
                        {live.antiDebugPolicy.hideBeingDebugged ? 'Masked (0)' : 'Exposed (1)'}
                      </td>
                    </tr>
                    <tr className="hover:bg-[var(--ds-bg2)]">
                      <td className="px-2.5 py-1 text-[var(--ds-link)]">0x00007FF810240194</td>
                      <td className="px-2.5 py-1">NtQueryInformationProcess(ProcessDebugPort)</td>
                      <td className="px-2.5 py-1 text-[var(--ds-good)]">
                        {live.antiDebugPolicy.hideProcessDebugQueries ? 'Returned Port = 0' : 'Unfiltered'}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </>
          )}

          {activeModal === 'staticUnpack' && (
            <>
              <div className="p-3 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line)] space-y-1.5">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="font-semibold text-[13px]">
                    Active Image: <span className="font-mono-code">{doc.name}</span>
                  </span>
                  <span className="font-mono-code text-[11.5px] text-[var(--ds-warn)]">
                    Verdict: {doc.packer.verdict} · {doc.packer.family} ({doc.packer.confidence})
                  </span>
                </div>
                <div className="text-[12px] text-[var(--ds-secondary)]">{doc.packer.route}</div>
              </div>

              <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                <div className="px-2.5 py-1.5 ds-table-header border-b text-[11px] font-semibold text-[var(--ds-secondary)]">
                  Mapped Section Entropy & Permissions
                </div>
                <table className="w-full text-left border-collapse text-[11.5px] font-mono-code">
                  <thead>
                    <tr className="ds-table-header border-b text-[var(--ds-secondary)]">
                      <th className="px-2.5 py-1 font-medium">Section</th>
                      <th className="px-2.5 py-1 font-medium">Virtual Address</th>
                      <th className="px-2.5 py-1 font-medium">Raw Size</th>
                      <th className="px-2.5 py-1 font-medium">Perms</th>
                      <th className="px-2.5 py-1 font-medium">Entropy</th>
                    </tr>
                  </thead>
                  <tbody>
                    {doc.sections.map((s) => (
                      <tr key={s.name} className="border-b border-[var(--ds-line-soft)]">
                        <td className="px-2.5 py-1 font-semibold">{s.name}</td>
                        <td className="px-2.5 py-1 text-[var(--ds-link)]">
                          0x{formatVa(s.virtualAddress, doc.arch)}
                        </td>
                        <td className="px-2.5 py-1">0x{s.rawSize.toString(16).toUpperCase()}</td>
                        <td className="px-2.5 py-1">
                          {s.readable ? 'R' : '-'}
                          {s.writable ? 'W' : '-'}
                          {s.executable ? 'X' : '-'}
                        </td>
                        <td
                          className={`px-2.5 py-1 ${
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

              <div className="p-3 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)] space-y-1 text-[12px]">
                <div className="font-semibold text-[var(--ds-text)]">
                  Context-Preserving Unpack Pipeline
                </div>
                <div className="text-[var(--ds-secondary)]">
                  1. Decompresses UPX1 / carved PE stream into a new immutable <span className="font-mono-code">BinaryDocument</span> tab without overwriting the packed parent.
                </div>
                <div className="text-[var(--ds-secondary)]">
                  2. Rebuilds Import Address Table thunks (<span className="font-mono-code">KERNEL32!GetLocalTime</span>, <span className="font-mono-code">CreateFileA</span>, <span className="font-mono-code">ucrtbase!puts</span>) and transfers analyst comments, renames, and bookmarks.
                </div>
                <div className="text-[var(--ds-secondary)]">
                  3. Automatically extracts Startup Prerequisites (such as required <span className="font-mono-code">login_name</span> and ISO <span className="font-mono-code">login_date</span>) and arms breakpoints on those gates.
                </div>
              </div>

              <div className="flex items-center justify-end gap-2 pt-1">
                {!doc.packer.canStaticUnpack && (
                  <button
                    type="button"
                    onClick={() => {
                      onLoadSample('upx_packed_loader');
                    }}
                    className="ds-btn px-3 py-1.5 text-[12px] text-[var(--ds-warn)] whitespace-nowrap"
                  >
                    Load Packed Login Target (upx_packed_loader.exe)
                  </button>
                )}
                <button
                  type="button"
                  disabled={!doc.packer.canStaticUnpack}
                  onClick={() => {
                    onUnpackDocument();
                    onClose();
                  }}
                  className="ds-btn-accent px-3 py-1.5 text-[12px] font-semibold disabled:opacity-40 whitespace-nowrap"
                >
                  Apply & Open Unpacked PE
                </button>
              </div>
            </>
          )}

          {activeModal === 'repackBinary' && (() => {
            const enabledSetIds = new Set(doc.patchSets.filter((s) => s.enabled).map((s) => s.id));
            const activePatches = doc.patches.filter((p) => enabledSetIds.has(p.setId));
            const previewDocForSmoke =
              doc.packer.verdict !== 'Packed' && !repackOpts.includeActivePatches
                ? parseBinaryDocument('clean_baseline.exe', doc.originalBytes)
                : doc;
            const gateStates =
              doc.repackProvenance?.gateSummaries ?? inspectExecutableGateStates(previewDocForSmoke);
            const smokeReport = simulateApplicationSmokeTest(
              previewDocForSmoke,
              parseBinaryDocument,
              smokeInputs
            );

            return (
              <>
                {doc.packer.verdict === 'Packed' ? (
                  <div className="p-3 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line)] space-y-2">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <div>
                        <div className="font-semibold text-[13px]">
                          Active Packed Container: <span className="font-mono-code">{doc.name}</span>
                        </div>
                        <div className="text-[12px] text-[var(--ds-secondary)]">
                          {doc.repackProvenance
                            ? `Repacked from ${doc.repackProvenance.sourceUnpackedName} · ${doc.repackProvenance.bakedPatchCount} patch(es) baked · Round-trip byte check ${
                                doc.repackProvenance.roundTripVerified ? 'PASSED' : 'FAILED'
                              }`
                            : `${doc.packer.family} packed image — unpack first to edit instructions, or run a live smoke test below.`}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {doc.packer.canStaticUnpack && (
                          <button
                            type="button"
                            onClick={() => {
                              onUnpackDocument();
                              onClose();
                            }}
                            className="ds-btn-accent px-2.5 py-1 text-[11.5px] font-semibold whitespace-nowrap shrink-0"
                          >
                            {doc.repackProvenance ? 'Re-Unpack with Context' : 'Unpack to Edit Code'}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={onExportBinary}
                          className="ds-btn px-2.5 py-1 text-[11.5px] whitespace-nowrap shrink-0"
                        >
                          Download {doc.name}
                        </button>
                      </div>
                    </div>

                    {doc.repackProvenance && doc.repackProvenance.bakedPatchSummaries.length > 0 && (
                      <div className="pt-1 border-t border-[var(--ds-line-soft)] font-mono-code text-[11px] text-[var(--ds-secondary)] space-y-0.5">
                        {doc.repackProvenance.bakedPatchSummaries.map((s, i) => (
                          <div key={i}>• Baked into UPX1: {s}</div>
                        ))}
                      </div>
                    )}
                  </div>
                ) : (
                  <>
                    <div className="p-3 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line)] space-y-1.5">
                      <div className="flex items-center justify-between gap-2 flex-wrap">
                        <span className="font-semibold text-[13px]">
                          Working Unpacked Image: <span className="font-mono-code">{doc.name}</span>
                        </span>
                        <span className="font-mono-code text-[11.5px] text-[var(--ds-good)]">
                          OEP 0x{formatVa(doc.entryPointVa, doc.arch)} · {activePatches.length} active patch(es)
                        </span>
                      </div>
                      <div className="text-[12px] text-[var(--ds-secondary)]">
                        Rebuilds a runnable PE32+ container (<span className="font-mono-code">UPX0</span> + compressed <span className="font-mono-code">UPX1</span> + <span className="font-mono-code">.rsrc</span>) with decompression stub tail-jumping to OEP, verifies 100% byte-identical round-trip decompression, and opens the repacked build for continued live &amp; smoke testing.
                      </div>
                      {repackOpts.includeActivePatches && activePatches.length === 0 && (
                        <div className="text-[11.5px] text-[var(--ds-warn)] font-medium">
                          Warning: 0 enabled byte patches are active — repacking now wraps unmodified code.
                        </div>
                      )}
                      {doc.sections.some((s) => /^\.(vmp|themida|winlic)/i.test(s.name)) && (
                        <div className="text-[11.5px] text-[var(--ds-bad)] font-medium">
                          Warning: Residual protector sections (.vmp/.themida) detected — uninitialized virtualized imports will still fail at runtime; use native DisasmStudio.exe live post-OEP dump or direct byte save instead.
                        </div>
                      )}
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                      <label className="p-2.5 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)] flex items-start gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={repackOpts.includeActivePatches}
                          onChange={(e) =>
                            setRepackOpts((p) => ({ ...p, includeActivePatches: e.target.checked }))
                          }
                          className="mt-0.5 accent-[var(--ds-accent)]"
                        />
                        <div>
                          <div className="font-medium text-[12px]">Bake Active Patches ({activePatches.length})</div>
                          <div className="text-[11px] text-[var(--ds-secondary)]">
                            Packs modified working bytes into UPX1 stream.
                          </div>
                        </div>
                      </label>

                      <label className="p-2.5 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)] flex items-start gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={repackOpts.preserveParentOverlay}
                          onChange={(e) =>
                            setRepackOpts((p) => ({ ...p, preserveParentOverlay: e.target.checked }))
                          }
                          className="mt-0.5 accent-[var(--ds-accent)]"
                        />
                        <div>
                          <div className="font-medium text-[12px]">Preserve Parent .rsrc</div>
                          <div className="text-[11px] text-[var(--ds-secondary)]">
                            Retains original resource directory bytes when unpacked from a parent PE.
                          </div>
                        </div>
                      </label>

                      <label className="p-2.5 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)] flex items-start gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={repackOpts.embedAnalystContext}
                          onChange={(e) =>
                            setRepackOpts((p) => ({ ...p, embedAnalystContext: e.target.checked }))
                          }
                          className="mt-0.5 accent-[var(--ds-accent)]"
                        />
                        <div>
                          <div className="font-medium text-[12px]">Carry Analyst Context</div>
                          <div className="text-[11px] text-[var(--ds-secondary)]">
                            Preserves renames, comments &amp; bookmarks if re-unpacked later.
                          </div>
                        </div>
                      </label>
                    </div>
                  </>
                )}

                {gateStates.length > 0 && (
                  <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                    <div className="px-2.5 py-1.5 ds-table-header border-b text-[11px] font-semibold text-[var(--ds-secondary)] flex items-center justify-between">
                      <span>Startup &amp; Authorization Gate State in Payload</span>
                      <span className="font-mono-code">{gateStates.length} gate(s)</span>
                    </div>
                    <table className="w-full text-left border-collapse text-[11.5px] font-mono-code">
                      <thead>
                        <tr className="ds-table-header border-b text-[var(--ds-secondary)]">
                          <th className="px-2.5 py-1 font-medium">Gate</th>
                          <th className="px-2.5 py-1 font-medium">Address</th>
                          <th className="px-2.5 py-1 font-medium">State</th>
                          <th className="px-2.5 py-1 font-medium">Behavior</th>
                        </tr>
                      </thead>
                      <tbody>
                        {gateStates.map((g) => (
                          <tr
                            key={g.id}
                            onClick={() => {
                              if (doc.vaToInsnIndex.has(g.va)) {
                                onNavigateVa(g.va);
                                onClose();
                              }
                            }}
                            className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg2)] cursor-pointer"
                          >
                            <td className="px-2.5 py-1 font-sans font-medium">{g.label}</td>
                            <td className="px-2.5 py-1 text-[var(--ds-link)] whitespace-nowrap">
                              0x{formatVa(g.va, doc.arch)}
                            </td>
                            <td
                              className={`px-2.5 py-1 font-semibold whitespace-nowrap ${
                                g.status === 'BypassedByPatch'
                                  ? 'text-[var(--ds-good)]'
                                  : g.status === 'InvertedByPatch'
                                    ? 'text-[var(--ds-warn)]'
                                    : 'text-[var(--ds-link)]'
                              }`}
                            >
                              {g.status}
                            </td>
                            <td className="px-2.5 py-1 font-sans text-[var(--ds-secondary)]">{g.detail}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {/* Interactive Post-Repack Smoke Test Runner */}
                <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                  <div className="px-2.5 py-1.5 ds-table-header border-b flex items-center justify-between gap-2 flex-wrap">
                    <div className="flex items-center gap-2">
                      <span className="text-[11.5px] font-semibold">
                        Post-Repack Smoke Test Runner
                      </span>
                      <span
                        className={`font-mono-code text-[11px] font-semibold ${
                          smokeReport.passed ? 'text-[var(--ds-good)]' : 'text-[var(--ds-bad)]'
                        }`}
                      >
                        · {smokeReport.passed ? 'PASS (EAX = 1)' : 'FAIL (EAX = 0)'}
                      </span>
                    </div>
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        onClick={() =>
                          setSmokeInputs({
                            loginName: 'alice_analyst',
                            loginDate: '2026-12-05',
                            licenseKey: 'DS-PRO-2026',
                            configPath: 'config\\session.json',
                          })
                        }
                        className="ds-btn px-2 py-0.5 text-[10.5px] whitespace-nowrap shrink-0"
                      >
                        Valid Credentials
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setSmokeInputs((p) => ({
                            ...p,
                            loginName: '',
                            licenseKey: 'WRONG-KEY',
                          }))
                        }
                        className="ds-btn px-2 py-0.5 text-[10.5px] whitespace-nowrap shrink-0"
                      >
                        Empty Login / Bad Key
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setSmokeInputs((p) => ({
                            ...p,
                            loginDate: '12/05/2026',
                          }))
                        }
                        className="ds-btn px-2 py-0.5 text-[10.5px] whitespace-nowrap shrink-0"
                      >
                        Bad Date Format
                      </button>
                    </div>
                  </div>

                  <div className="p-2.5 grid grid-cols-2 md:grid-cols-4 gap-2 bg-[var(--ds-bg1)] border-b border-[var(--ds-line-soft)]">
                    <div>
                      <label className="block text-[10.5px] text-[var(--ds-secondary)] mb-0.5">
                        login_name
                      </label>
                      <input
                        value={smokeInputs.loginName}
                        onChange={(e) => setSmokeInputs((p) => ({ ...p, loginName: e.target.value }))}
                        placeholder="alice_analyst"
                        className="w-full ds-input px-2 py-1 font-mono-code text-[11.5px]"
                      />
                    </div>
                    <div>
                      <label className="block text-[10.5px] text-[var(--ds-secondary)] mb-0.5">
                        login_date
                      </label>
                      <input
                        value={smokeInputs.loginDate}
                        onChange={(e) => setSmokeInputs((p) => ({ ...p, loginDate: e.target.value }))}
                        placeholder="2026-12-05"
                        className="w-full ds-input px-2 py-1 font-mono-code text-[11.5px]"
                      />
                    </div>
                    <div>
                      <label className="block text-[10.5px] text-[var(--ds-secondary)] mb-0.5">
                        license_key
                      </label>
                      <input
                        value={smokeInputs.licenseKey}
                        onChange={(e) => setSmokeInputs((p) => ({ ...p, licenseKey: e.target.value }))}
                        placeholder="DS-PRO-2026"
                        className="w-full ds-input px-2 py-1 font-mono-code text-[11.5px]"
                      />
                    </div>
                    <div>
                      <label className="block text-[10.5px] text-[var(--ds-secondary)] mb-0.5">
                        config_file
                      </label>
                      <input
                        value={smokeInputs.configPath}
                        onChange={(e) => setSmokeInputs((p) => ({ ...p, configPath: e.target.value }))}
                        placeholder="config\session.json"
                        className="w-full ds-input px-2 py-1 font-mono-code text-[11.5px]"
                      />
                    </div>
                  </div>

                  <table className="w-full text-left border-collapse text-[11.5px] font-mono-code">
                    <thead>
                      <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                        <th className="px-2.5 py-1 font-medium">Stage</th>
                        <th className="px-2.5 py-1 font-medium">VA</th>
                        <th className="px-2.5 py-1 font-medium">Outcome</th>
                        <th className="px-2.5 py-1 font-medium">Trace Evidence</th>
                      </tr>
                    </thead>
                    <tbody>
                      {smokeReport.steps.map((st, idx) => (
                        <tr key={idx} className="border-b border-[var(--ds-line-soft)]">
                          <td className="px-2.5 py-1 font-sans font-medium">{st.stage}</td>
                          <td className="px-2.5 py-1 text-[var(--ds-link)] whitespace-nowrap">
                            {st.va !== undefined ? `0x${formatVa(st.va, doc.arch)}` : '—'}
                          </td>
                          <td
                            className={`px-2.5 py-1 font-semibold whitespace-nowrap ${
                              st.outcome === 'PASS' || st.outcome === 'BYPASSED'
                                ? 'text-[var(--ds-good)]'
                                : st.outcome === 'FAIL'
                                  ? 'text-[var(--ds-bad)]'
                                  : 'text-[var(--ds-link)]'
                            }`}
                          >
                            {st.outcome}
                          </td>
                          <td className="px-2.5 py-1 font-sans text-[var(--ds-secondary)]">{st.detail}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {doc.packer.verdict !== 'Packed' && (
                  <div className="flex items-center justify-end gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => {
                        onRepackDocument(repackOpts, 'download');
                        onClose();
                      }}
                      className="ds-btn px-3 py-1.5 text-[12px] whitespace-nowrap shrink-0"
                    >
                      Repack &amp; Download .exe
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        onRepackDocument(repackOpts, 'openLive');
                        onClose();
                      }}
                      className="ds-btn-accent px-3 py-1.5 text-[12px] font-semibold whitespace-nowrap shrink-0"
                    >
                      Repack &amp; Open for Live Testing
                    </button>
                  </div>
                )}
              </>
            );
          })()}

          {activeModal === 'passiveDump' && (
            <>
              <div className="text-[12px] text-[var(--ds-secondary)]">
                Captures a coherent memory-mapped PE image from the live process without injecting invasive unpacker threads or software <span className="font-mono-code">0xCC</span> traps.
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11.5px] text-[var(--ds-secondary)] mb-1">
                    Capture timing
                  </label>
                  <select
                    value={dumpTiming}
                    onChange={(e) => setDumpTiming(e.target.value as 'immediate' | 'plateau' | 'io')}
                    className="w-full ds-input px-2.5 py-1.5 text-[12px]"
                  >
                    <option value="immediate">Immediate snapshot</option>
                    <option value="plateau">Wait for executable working-set plateau</option>
                    <option value="io">Capture on first File / WinHTTP I/O call</option>
                  </select>
                </div>

                <div>
                  <label className="block text-[11.5px] text-[var(--ds-secondary)] mb-1">
                    Sample interval (ms)
                  </label>
                  <input
                    value={dumpIntervalMs}
                    onChange={(e) => setDumpIntervalMs(e.target.value)}
                    className="w-full ds-input px-2.5 py-1.5 text-[12px] font-mono-code"
                  />
                </div>
              </div>

              <div className="space-y-2">
                <label className="flex items-center gap-2 text-[12px] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={dumpSuspend}
                    onChange={(e) => setDumpSuspend(e.target.checked)}
                    className="accent-[var(--ds-accent)]"
                  />
                  <span>Briefly suspend target threads during cross-page read</span>
                </label>
                <label className="flex items-center gap-2 text-[12px] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={dumpRebuildIat}
                    onChange={(e) => setDumpRebuildIat(e.target.checked)}
                    className="accent-[var(--ds-accent)]"
                  />
                  <span>Match exact loaded module exports and rebuild IAT directory</span>
                </label>
                <label className="flex items-center gap-2 text-[12px] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={dumpNormalizeRelocs}
                    onChange={(e) => setDumpNormalizeRelocs(e.target.checked)}
                    className="accent-[var(--ds-accent)]"
                  />
                  <span>Normalize relocations to preferred header ImageBase</span>
                </label>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-2 items-center">
                <label className="text-[12px] text-[var(--ds-secondary)]">Optional OEP VA:</label>
                <input
                  value={dumpOepHex}
                  onChange={(e) => setDumpOepHex(e.target.value)}
                  className="md:col-span-2 ds-input px-2.5 py-1 text-[12px] font-mono-code"
                />
              </div>

              {dumpCaptured && (
                <div className="p-2.5 rounded-[4px] bg-[var(--ds-good-soft)] border border-[var(--ds-line)] text-[12px] flex items-center justify-between gap-2 flex-wrap">
                  <span>
                    Coherent snapshot ready (<span className="font-mono-code">{doc.workingBytes.length.toLocaleString()} bytes</span>, OEP{' '}
                    <span className="font-mono-code">{dumpOepHex}</span>, IAT verified).
                  </span>
                  <div className="flex items-center gap-1.5">
                    {doc.packer.canStaticUnpack && (
                      <button
                        type="button"
                        onClick={() => {
                          onUnpackDocument();
                          onClose();
                        }}
                        className="ds-btn-accent px-2.5 py-1 text-[11.5px] font-medium"
                      >
                        Open Rebuilt PE Tab
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => {
                        onExportBinary();
                        onClose();
                      }}
                      className="ds-btn px-2.5 py-1 text-[11.5px]"
                    >
                      Save Dump As...
                    </button>
                  </div>
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setDumpCaptured(true)}
                  className="ds-btn-accent px-3 py-1.5 text-[12px] font-semibold"
                >
                  Start passive capture
                </button>
              </div>
            </>
          )}

          {activeModal === 'openApp' && (
            <>
              <div className="flex items-center gap-2 flex-wrap">
                <input
                  value={appFilter}
                  onChange={(e) => setAppFilter(e.target.value)}
                  placeholder="Filter running processes, PIDs, or installed targets..."
                  className="flex-1 min-w-[220px] ds-input px-2.5 py-1.5 text-[12px]"
                />
                <div className="flex items-center gap-1">
                  {(['all', 'running', 'installed'] as const).map((k) => (
                    <button
                      key={k}
                      type="button"
                      onClick={() => setAppSourceFilter(k)}
                      className={`px-2.5 py-1 text-[11.5px] rounded-[4px] capitalize ${
                        appSourceFilter === k ? 'ds-btn-accent font-medium' : 'ds-btn text-[var(--ds-secondary)]'
                      }`}
                    >
                      {k}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onBrowseLocalFile();
                  }}
                  className="ds-btn px-2.5 py-1 text-[11.5px] whitespace-nowrap"
                >
                  Browse Disk...
                </button>
              </div>

              <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="ds-table-header border-b text-[11px] text-[var(--ds-secondary)]">
                      <th className="px-2.5 py-1.5 font-medium">Source</th>
                      <th className="px-2.5 py-1.5 font-medium">Executable</th>
                      <th className="px-2.5 py-1.5 font-medium">Arch</th>
                      <th className="px-2.5 py-1.5 font-medium">Context</th>
                      <th className="px-2.5 py-1.5 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {mergedApps.map((item) => (
                      <tr
                        key={item.key}
                        className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg2)]"
                      >
                        <td className="px-2.5 py-1.5 font-mono-code text-[11px]">
                          {item.kind === 'running' ? (
                            <span className="text-[var(--ds-good)]">PID {item.pid}</span>
                          ) : (
                            <span className="text-[var(--ds-secondary)]">Fixture</span>
                          )}
                        </td>
                        <td className="px-2.5 py-1.5 font-mono-code font-medium">{item.name}</td>
                        <td className="px-2.5 py-1.5 font-mono-code text-[11px] text-[var(--ds-secondary)]">
                          {item.arch}
                        </td>
                        <td className="px-2.5 py-1.5 text-[11.5px] text-[var(--ds-secondary)]">
                          {item.detail}
                        </td>
                        <td className="px-2.5 py-1.5 text-right whitespace-nowrap">
                          {item.kind === 'running' ? (
                            <button
                              type="button"
                              onClick={() => {
                                onAttachProcess(item.pid, item.sampleId);
                                onClose();
                              }}
                              className="ds-btn-accent px-2.5 py-0.5 text-[11px] font-medium"
                            >
                              Attach
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => {
                                onLoadSample(item.sampleId);
                                onClose();
                              }}
                              className="ds-btn px-2.5 py-0.5 text-[11px]"
                            >
                              Open Static
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {activeModal === 'symbolSettings' && (
            <>
              <div className="text-[12px] text-[var(--ds-secondary)]">
                DisasmStudio uses strict opt-in symbol resolution. External symbol servers are never contacted unless explicitly enabled below; heuristic names are always distinguished in amber from PDB symbols.
              </div>
              <label className="flex items-center gap-2 text-[12px] cursor-pointer">
                <input
                  type="checkbox"
                  checked={symbolServerOptIn}
                  onChange={(e) => setSymbolServerOptIn(e.target.checked)}
                  className="accent-[var(--ds-accent)]"
                />
                <span>Allow opt-in HTTP symbol downloads for unresolved module PDB GUIDs</span>
              </label>
              <div className="space-y-2">
                <div>
                  <label className="block text-[11.5px] text-[var(--ds-secondary)] mb-1">
                    Local PDB & cache directory
                  </label>
                  <input
                    value={symbolCachePath}
                    onChange={(e) => setSymbolCachePath(e.target.value)}
                    className="w-full ds-input px-2.5 py-1.5 text-[12px] font-mono-code"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] text-[var(--ds-secondary)] mb-1">
                    Upstream symbol server URL
                  </label>
                  <input
                    value={symbolServerUrl}
                    disabled={!symbolServerOptIn}
                    onChange={(e) => setSymbolServerUrl(e.target.value)}
                    className="w-full ds-input px-2.5 py-1.5 text-[12px] font-mono-code disabled:opacity-45"
                  />
                </div>
              </div>
              <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                <table className="w-full text-left border-collapse text-[11.5px] font-mono-code">
                  <thead>
                    <tr className="ds-table-header border-b text-[var(--ds-secondary)]">
                      <th className="px-2.5 py-1 font-medium">Module</th>
                      <th className="px-2.5 py-1 font-medium">Base</th>
                      <th className="px-2.5 py-1 font-medium">Symbol Authority</th>
                    </tr>
                  </thead>
                  <tbody>
                    {live.modules.map((m) => (
                      <tr key={m.name} className="border-b border-[var(--ds-line-soft)]">
                        <td className="px-2.5 py-1">{m.name}</td>
                        <td className="px-2.5 py-1 text-[var(--ds-link)]">0x{formatVa(m.base, doc.arch)}</td>
                        <td className="px-2.5 py-1 text-[var(--ds-secondary)]">
                          {m.isMain ? 'Export + Heuristic Evidence (No PDB)' : 'Export Table Only'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {activeModal === 'shortcuts' && (
            <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
              <table className="w-full text-left border-collapse text-[12px]">
                <thead>
                  <tr className="ds-table-header border-b text-[11px] text-[var(--ds-secondary)]">
                    <th className="px-3 py-1.5 font-medium">Shortcut</th>
                    <th className="px-3 py-1.5 font-medium">Action</th>
                    <th className="px-3 py-1.5 font-medium">Scope</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--ds-line-soft)]">
                  {[
                    ['Ctrl + K', 'Search commands, symbols, prerequisites, and addresses', 'Global'],
                    ['Ctrl + Shift + O', 'Open Installed / Running App dialog', 'Global'],
                    ['Ctrl + Shift + R', 'Repack & Continue Testing dialog (bake patches + smoke test)', 'Global'],
                    ['F5', 'Continue / Pause attached target', 'Debug'],
                    ['F11 / F10 / Shift+F11', 'Step Into / Step Over / Step Out', 'Debug'],
                    ['Ctrl + F9', 'Run to selected instruction cursor', 'Debug'],
                    ['F9 or B', 'Toggle software breakpoint on selected instruction', 'Binary View'],
                    ['Alt + Left / Right', 'Navigate VA history Backward / Forward', 'Binary View'],
                    ['Up / Down', 'Move disassembly instruction cursor', 'Binary View'],
                    ['F1', 'Open Keyboard Shortcuts reference', 'Global'],
                  ].map(([k, act, scope]) => (
                    <tr key={k} className="hover:bg-[var(--ds-bg2)]">
                      <td className="px-3 py-1.5 font-mono-code font-semibold text-[var(--ds-link)] whitespace-nowrap">
                        {k}
                      </td>
                      <td className="px-3 py-1.5">{act}</td>
                      <td className="px-3 py-1.5 text-[var(--ds-secondary)] whitespace-nowrap">{scope}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {activeModal === 'about' && (
            <div className="space-y-3 text-[12.5px]">
              <div className="p-3 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line)] space-y-1">
                <div className="font-semibold text-[14px]">DisasmStudio — Reverse-Engineering Workbench</div>
                <div className="text-[12px] text-[var(--ds-secondary)]">
                  Single-window static analysis & live debugger interface faithful to the C++20 Dear ImGui / Direct3D 11 workbench (<span className="font-mono-code">src/App.cpp</span>, <span className="font-mono-code">src/Tabs/BinaryViewTab.cpp</span>, <span className="font-mono-code">src/Ui/Theme.cpp</span>).
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2 font-mono-code text-[11.5px]">
                <div className="p-2.5 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)]">
                  <div className="text-[var(--ds-secondary)]">Active Decoder</div>
                  <div className="font-semibold mt-0.5">{decoder} (x86 / x64)</div>
                </div>
                <div className="p-2.5 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)]">
                  <div className="text-[var(--ds-secondary)]">Active Theme</div>
                  <div className="font-semibold mt-0.5">{theme}</div>
                </div>
                <div className="p-2.5 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)]">
                  <div className="text-[var(--ds-secondary)]">Address Authority</div>
                  <div className="font-semibold mt-0.5">Distinct FILE vs LIVE VAs</div>
                </div>
                <div className="p-2.5 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)]">
                  <div className="text-[var(--ds-secondary)]">Symbol Honesty</div>
                  <div className="font-semibold mt-0.5">Amber Heuristic != PDB Symbol</div>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-3.5 py-2 ds-chrome border-t flex items-center justify-end">
          <button type="button" onClick={onClose} className="ds-btn px-3 py-1 text-[12px]">
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
