import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bookmark,
  CheckCircle2,
  Download,
  FileDiff,
  GitBranch,
  KeyRound,
  PackageOpen,
  Play,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Undo2,
  Wrench,
} from 'lucide-react';
import type {
  BinaryMetadataSnapshot,
  BookmarkRecord,
  BytePatchRecord,
  DecompiledLine,
  DecompileResult,
  PrerequisitePatchMode,
  PrerequisitePatchOption,
  RepresentationTab,
  SignatureMatch,
  StartupDependencyTrace,
  StartupPrerequisite,
  StartupStateWriter,
} from '../types';
import {
  PrerequisiteHashAlgorithmLabel,
  evaluatePrerequisiteCandidate,
} from '../engine/binaryParser';
import type { HexSliceResponse } from '../engine/workerEngineCore';

interface SecondaryWorkspacesProps {
  activeTab: Exclude<RepresentationTab, 'assembly' | 'emulator' | 'cfg'>;
  meta: BinaryMetadataSnapshot;
  selectedVa: number;
  patches: BytePatchRecord[];
  bookmarks?: BookmarkRecord[];
  decompileResult: DecompileResult | null;
  hexSlice: HexSliceResponse | null;
  signatureMatches: SignatureMatch[];
  splitCfgOpen?: boolean;
  savedUnpackedCreation?: { sha256: string; fileName: string } | null;
  onToggleSplitCfg?: () => void;
  onOpenPatchStudio?: (va: number) => void;
  onTogglePatchEnabled?: (va: number, enabled: boolean) => void;
  onRevertAllPatches?: () => void;
  onJumpToVa: (va: number) => void;
  onSelectFunctionForPseudocode: (fnVa: number) => void;
  onRequestHexOffset: (startOffset: number) => void;
  onRunSignatureScan: (pattern: string) => void;
  onStaticUnpack: () => void;
  onApplyPrerequisitePatch: (
    prerequisiteId: string,
    mode: PrerequisitePatchMode,
    candidateValue?: string
  ) => Promise<boolean>;
  onRevertPatch: (va: number) => void;
  onOpenExportModal: () => void;
  onEmulateAtVa: (va: number) => void;
  onToggleBookmark?: (va: number, defaultLabel?: string) => void;
  onTraceStateDependency?: (query: string) => Promise<StartupDependencyTrace | null>;
  onBypassEnablerGate?: (writer: StartupStateWriter) => Promise<boolean>;
  onOpenSavedWorkspace?: (sha256: string) => void;
}

type DecompilerLayoutMode = 'split_ir_py' | 'python' | 'ir' | 'c';

const PREREQ_STATUS_LABELS: Record<StartupPrerequisite['status'], string> = {
  Enforced: 'Enforced',
  PatchedWithExample: 'Patched with Example',
  BypassedByPatch: 'Bypassed by Patch',
  ModifiedByPatch: 'Gate Modified',
};

type PrereqCategoryFilter =
  | 'all'
  | 'state_gate'
  | 'os_api'
  | 'length_format'
  | 'hash'
  | 'file_clock'
  | 'enforced';

export const SecondaryWorkspaces: React.FC<SecondaryWorkspacesProps> = ({
  activeTab,
  meta,
  selectedVa,
  patches,
  bookmarks = [],
  decompileResult,
  hexSlice,
  signatureMatches,
  splitCfgOpen = false,
  savedUnpackedCreation = null,
  onToggleSplitCfg,
  onOpenPatchStudio,
  onTogglePatchEnabled,
  onRevertAllPatches,
  onJumpToVa,
  onSelectFunctionForPseudocode,
  onRequestHexOffset,
  onRunSignatureScan,
  onStaticUnpack,
  onApplyPrerequisitePatch,
  onRevertPatch,
  onOpenExportModal,
  onEmulateAtVa,
  onToggleBookmark,
  onTraceStateDependency,
  onBypassEnablerGate,
  onOpenSavedWorkspace,
}) => {
  const [decompMode, setDecompMode] = useState<DecompilerLayoutMode>('split_ir_py');
  const [hoveredVa, setHoveredVa] = useState<number | null>(null);
  const [sigPattern, setSigPattern] = useState('48 83 EC ??');
  const [hexOffsetInput, setHexOffsetInput] = useState('0x400');
  const [prereqInputs, setPrereqInputs] = useState<Record<string, string>>({});
  const [prereqFeedback, setPrereqFeedback] = useState<Record<string, { ok: boolean; text: string }>>({});
  const [prereqFilter, setPrereqFilter] = useState<PrereqCategoryFilter>('all');
  const [hoveredPatchExplain, setHoveredPatchExplain] = useState<Record<string, string>>({});
  const [traceQuery, setTraceQuery] = useState<string>('');
  const [customTrace, setCustomTrace] = useState<StartupDependencyTrace | null>(null);
  const [traceBusy, setTraceBusy] = useState<boolean>(false);
  const [traceFeedback, setTraceFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  const isBookmarked = (va: number) => bookmarks.some((b) => b.va === va);

  useEffect(() => {
    const defaults: Record<string, string> = {};
    for (const req of meta.prerequisites) {
      defaults[req.id] = req.appliedExampleValue ?? req.exampleValid;
    }
    setPrereqInputs(defaults);
  }, [meta.documentId, meta.prerequisites]);

  useEffect(() => {
    setCustomTrace(null);
    setTraceFeedback(null);
    setTraceQuery('');
  }, [meta.documentId]);

  // 1. OVERVIEW WORKSPACE
  if (activeTab === 'overview') {
    return (
      <div className="h-full overflow-y-auto bg-[var(--ds-code)] p-5 text-xs">
        <div className="mx-auto max-w-6xl space-y-5">
          {meta.packer.canStaticUnpack && (
            <div className="flex flex-wrap items-center justify-between gap-4 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-sm font-semibold text-[var(--ds-warn)]">
                  <PackageOpen className="h-4 w-4 shrink-0" />
                  <span>
                    Packed Container Detected: {meta.packer.family} ({Math.round(meta.packer.confidence * 100)}% confidence)
                  </span>
                </div>

        {/* Inter-Procedural Function Start Readiness & Process-Lock Audit */}
        {functionReadinessList.length > 0 && (
          <div className="space-y-3 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-sm font-semibold text-[var(--ds-text)]">
                  <GitBranch className="h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
                  <span>Function Start Readiness &amp; Process-Lock Audit</span>
                  <span className="font-mono text-xs font-normal text-[var(--ds-muted)] tabular-nums">
                    · {functionReadinessList.length} functions audited
                    {lockRiskFnCount > 0 ? ` · ${lockRiskFnCount} lock-critical` : ''}
                  </span>
                </div>
                <p className="max-w-3xl text-xs text-[var(--ds-muted)]">
                  Shows which upstream gate controls whether each function starts, which global state flags it initializes or reads, and which downstream stages or wait loops lock the process if it never runs.
                </p>
              </div>
            </div>

            <div className="overflow-x-auto rounded border border-[var(--ds-border)] bg-[var(--ds-code)]">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[var(--ds-border)] bg-[var(--ds-header)] text-[11px] font-medium text-[var(--ds-muted)]">
                    <th className="px-3 py-2">Function &amp; Callers</th>
                    <th className="px-3 py-2">Start Condition &amp; Controlling Gate</th>
                    <th className="px-3 py-2">State Flags &amp; Lock Impact If Not Started</th>
                    <th className="px-3 py-2 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--ds-border)]/50">
                  {functionReadinessList.slice(0, 12).map((fr) => (
                    <tr key={fr.functionVa} className="align-top hover:bg-[var(--ds-panel)]/70">
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5 font-mono tabular-nums">
                          <button
                            type="button"
                            onClick={() => onJumpToVa(fr.functionVa)}
                            className="font-semibold text-[var(--ds-call)] hover:underline"
                          >
                            {fr.functionName}
                          </button>
                          <span className="text-[11px] text-[var(--ds-muted)]">
                            0x{fr.functionVa.toString(16)}
                          </span>
                          {fr.mayLockProcess && (
                            <span className="font-mono text-[10px] font-semibold text-[var(--ds-bad)]">
                              LOCK RISK
                            </span>
                          )}
                        </div>
                        <div className="mt-1 font-mono text-[11px] text-[var(--ds-muted)]">
                          {fr.callers.length > 0
                            ? `Callers: ${fr.callers.slice(0, 3).map((c) => c.name).join(', ')}${fr.callers.length > 3 ? ` (+${fr.callers.length - 3})` : ''}`
                            : 'No direct static callers (entry / indirect / callback)'}
                        </div>
                      </td>

                      <td className="px-3 py-2.5">
                        <div className="text-[var(--ds-text)]">{fr.startConditionSummary}</div>
                        {fr.primaryGateVa !== undefined && (
                          <div className="mt-1 flex flex-wrap items-center gap-1.5 font-mono text-[11px] tabular-nums">
                            <button
                              type="button"
                              onClick={() => onJumpToVa(fr.primaryGateVa!)}
                              className="text-[var(--ds-accent)] hover:underline"
                            >
                              Gate 0x{fr.primaryGateVa.toString(16)}
                            </button>
                            {fr.primaryGateInsn && (
                              <span className="text-[var(--ds-muted)]">{fr.primaryGateInsn}</span>
                            )}
                          </div>
                        )}
                      </td>

                      <td className="px-3 py-2.5">
                        <div
                          className={
                            fr.mayLockProcess ? 'text-[var(--ds-warn)]' : 'text-[var(--ds-muted)]'
                          }
                        >
                          {fr.ifNotStartedImpact}
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[11px] text-[var(--ds-muted)] tabular-nums">
                          {fr.stateVarsWritten.length > 0 && (
                            <span>
                              Writes:{' '}
                              {fr.stateVarsWritten
                                .slice(0, 3)
                                .map((va) => `0x${va.toString(16)}`)
                                .join(', ')}
                            </span>
                          )}
                          {fr.stateVarsRead.length > 0 && (
                            <span>
                              Reads:{' '}
                              {fr.stateVarsRead
                                .slice(0, 3)
                                .map((va) => `0x${va.toString(16)}`)
                                .join(', ')}
                            </span>
                          )}
                          {fr.downstreamDependents.length > 0 && (
                            <span className="text-[var(--ds-text)]">
                              Dependents:{' '}
                              {fr.downstreamDependents
                                .slice(0, 3)
                                .map((d) => d.functionName)
                                .join(', ')}
                            </span>
                          )}
                          {fr.blockingPrimitives.length > 0 && (
                            <span className="text-[var(--ds-bad)]">
                              Sync/Wait: {fr.blockingPrimitives.slice(0, 3).join(', ')}
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="px-3 py-2.5 text-right">
                        <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => onJumpToVa(fr.functionVa)}
                            className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-1 text-[11px] font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                          >
                            Jump
                          </button>
                          {onTraceStateDependency && (
                            <button
                              type="button"
                              onClick={() => {
                                setTraceQuery(fr.functionName);
                                void executeBackwardTrace(fr.functionName);
                              }}
                              className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-1 text-[11px] font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                            >
                              Trace Start
                            </button>
                          )}
                          {fr.primaryGateVa !== undefined && onBypassEnablerGate && (
                            <button
                              type="button"
                              onClick={() =>
                                void handleBypassWriterGate({
                                  writeVa: fr.functionVa,
                                  functionVa: fr.functionVa,
                                  functionName: fr.functionName,
                                  instructionText: fr.primaryGateInsn ?? 'conditional gate',
                                  valueWritten: 'enable function start',
                                  isEnablingWrite: true,
                                  enablerGateVa: fr.primaryGateVa,
                                  enablerGateSize: fr.primaryGateSize,
                                  enablerGateInsn: fr.primaryGateInsn,
                                  enablerPolarity: fr.primaryGatePolarity,
                                  enablerGateJumpsToAccept:
                                    fr.primaryGatePolarity === 'jumps_to_accept',
                                })
                              }
                              className="inline-flex items-center gap-1 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-2 py-1 text-[11px] font-semibold whitespace-nowrap text-white hover:opacity-90"
                            >
                              <Wrench className="h-3 w-3" />
                              <span>Bypass Gate</span>
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
                <p className="text-xs text-[var(--ds-muted)]">
                  {meta.packer.notes.join(' · ')}
                </p>
              </div>
              <button
                type="button"
                onClick={onStaticUnpack}
                className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-4 py-2 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90"
              >
                <PackageOpen className="h-3.5 w-3.5" />
                <span>Unpack UPX1 Stream</span>
              </button>
            </div>
          )}

          {savedUnpackedCreation && onOpenSavedWorkspace && (
            <div className="flex flex-wrap items-center justify-between gap-4 rounded border border-[var(--ds-good)]/50 bg-[var(--ds-panel)] p-4">
              <div className="flex items-center gap-2 text-xs text-[var(--ds-good)]">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>
                  Saved Unpacked Creation Available: <strong>{savedUnpackedCreation.fileName}</strong> · Reopen your previously unpacked binary and saved bookmarks/patches without re-unpacking.
                </span>
              </div>
              <button
                type="button"
                onClick={() => onOpenSavedWorkspace(savedUnpackedCreation.sha256)}
                className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-good)] bg-[var(--ds-good)]/15 px-3.5 py-1.5 text-xs font-semibold whitespace-nowrap text-[var(--ds-good)] hover:bg-[var(--ds-good)]/25"
              >
                <PackageOpen className="h-3.5 w-3.5" />
                <span>Open Saved Unpacked Creation</span>
              </button>
            </div>
          )}

          {meta.unpackProvenance && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-4">
              <div className="flex items-center gap-2 text-xs text-[var(--ds-good)]">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>
                  Recovered unpacked image from <strong>{meta.unpackProvenance.parentFileName}</strong> · Stub 0x
                  {meta.unpackProvenance.stubEntryVa.toString(16)} · Reconstructed OEP{' '}
                  <strong>0x{meta.unpackProvenance.recoveredOepVa.toString(16)}</strong> ·{' '}
                  {meta.unpackProvenance.restoredBytes.toLocaleString()} bytes restored
                </span>
              </div>
              <button
                type="button"
                onClick={() => onJumpToVa(meta.unpackProvenance!.recoveredOepVa)}
                className="shrink-0 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3 py-1.5 font-mono text-xs whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
              >
                Inspect Recovered OEP
              </button>
            </div>
          )}

          {/* Image Identity Summary Grid (Single-Elevation, Hairline Dividers) */}
          <div className="grid grid-cols-1 divide-y divide-[var(--ds-border)] rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] md:grid-cols-4 md:divide-x md:divide-y-0">
            <div className="p-4">
              <div className="text-xs font-medium text-[var(--ds-muted)]">Format &amp; Architecture</div>
              <div className="mt-1 font-mono text-sm font-semibold text-[var(--ds-text)]">
                {meta.format} · {meta.arch.toUpperCase()}
              </div>
              <div className="mt-0.5 font-mono text-xs text-[var(--ds-muted)] tabular-nums">
                {meta.fileSize.toLocaleString()} bytes
              </div>
            </div>

            <div className="p-4">
              <div className="text-xs font-medium text-[var(--ds-muted)]">Entry Point &amp; Base</div>
              <div className="mt-1 font-mono text-sm font-semibold text-[var(--ds-accent)] tabular-nums">
                0x{meta.entryPointVa.toString(16)}
              </div>
              <div className="mt-0.5 font-mono text-xs text-[var(--ds-muted)] tabular-nums">
                Base 0x{meta.imageBase.toString(16)}
              </div>
            </div>

            <div className="p-4">
              <div className="text-xs font-medium text-[var(--ds-muted)]">PE CheckSum &amp; Digest</div>
              <div className="mt-1 font-mono text-sm font-semibold text-[var(--ds-text)] tabular-nums">
                0x{meta.checksum.toString(16).padStart(8, '0')}
              </div>
              <div className="mt-0.5 truncate font-mono text-xs text-[var(--ds-muted)] tabular-nums">
                FNV {meta.fnv1a64}
              </div>
            </div>

            <div className="p-4">
              <div className="text-xs font-medium text-[var(--ds-muted)]">Packer &amp; Integrity</div>
              <div
                className={`mt-1 font-mono text-sm font-semibold ${
                  meta.packer.verdict === 'Clean'
                    ? 'text-[var(--ds-good)]'
                    : 'text-[var(--ds-warn)]'
                }`}
              >
                {meta.packer.verdict} · {meta.packer.family}
              </div>
              <div className="mt-0.5 truncate font-mono text-xs text-[var(--ds-muted)]" title={meta.sha256}>
                SHA-256 {meta.sha256.slice(0, 18)}...
              </div>
            </div>
          </div>

          {/* Mapped Sections Table */}
          <div className="overflow-hidden rounded border border-[var(--ds-border)] bg-[var(--ds-panel)]">
            <div className="flex items-center justify-between border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-2.5">
              <span className="text-xs font-semibold text-[var(--ds-text)]">
                Mapped Sections ({meta.sections.length})
              </span>
              <span className="text-xs text-[var(--ds-muted)]">
                Select any virtual address to inspect in Disassembly
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left font-mono text-xs tabular-nums">
                <thead>
                  <tr className="border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] text-[11px] font-medium text-[var(--ds-muted)]">
                    <th className="px-4 py-2">Section</th>
                    <th className="px-4 py-2">Virtual Address</th>
                    <th className="px-4 py-2 text-right">Virtual Size</th>
                    <th className="px-4 py-2 text-right">Raw Offset</th>
                    <th className="px-4 py-2 text-right">Raw Size</th>
                    <th className="px-4 py-2">Access</th>
                    <th className="px-4 py-2 text-right">Entropy</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--ds-border)]/50">
                  {meta.sections.map((sec) => (
                    <tr key={`${sec.name}-${sec.virtualAddress}`} className="hover:bg-[var(--ds-bg2)]">
                      <td className="px-4 py-2 font-semibold text-[var(--ds-text)]">{sec.name}</td>
                      <td className="px-4 py-2">
                        <button
                          type="button"
                          onClick={() => onJumpToVa(sec.virtualAddress)}
                          className="text-[var(--ds-accent)] hover:underline"
                        >
                          0x{sec.virtualAddress.toString(16)}
                        </button>
                      </td>
                      <td className="px-4 py-2 text-right text-[var(--ds-muted)]">
                        0x{sec.virtualSize.toString(16)}
                      </td>
                      <td className="px-4 py-2 text-right text-[var(--ds-muted)]">
                        0x{sec.rawOffset.toString(16)}
                      </td>
                      <td className="px-4 py-2 text-right text-[var(--ds-muted)]">
                        {sec.rawSize.toLocaleString()} B
                      </td>
                      <td className="px-4 py-2 text-[var(--ds-text)]">
                        {sec.readable ? 'R' : '-'}
                        {sec.writable ? 'W' : '-'}
                        {sec.executable ? 'X' : '-'}
                      </td>
                      <td className="px-4 py-2 text-right">
                        <span
                          className={
                            sec.entropy >= 7.1
                              ? 'font-semibold text-[var(--ds-warn)]'
                              : 'text-[var(--ds-good)]'
                          }
                        >
                          {sec.entropy.toFixed(2)} / 8.00
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Imports & Discovered Functions */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="overflow-hidden rounded border border-[var(--ds-border)] bg-[var(--ds-panel)]">
              <div className="border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-2.5 text-xs font-semibold text-[var(--ds-text)]">
                Imported IAT Thunks ({meta.imports.length})
              </div>
              <div className="max-h-60 divide-y divide-[var(--ds-border)]/40 overflow-y-auto font-mono text-xs tabular-nums">
                {meta.imports.length === 0 ? (
                  <div className="p-4 font-sans text-[var(--ds-muted)]">
                    No import thunks exposed yet (packed or statically linked binary).
                  </div>
                ) : (
                  meta.imports.map((imp) => (
                    <div
                      key={`${imp.iatVa}-${imp.name}`}
                      className="flex items-center justify-between px-4 py-2"
                    >
                      <span className="truncate text-[var(--ds-call)]">
                        {imp.module}!<strong>{imp.name}</strong>
                      </span>
                      <span className="text-[var(--ds-muted)]">0x{imp.iatVa.toString(16)}</span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="overflow-hidden rounded border border-[var(--ds-border)] bg-[var(--ds-panel)]">
              <div className="border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-2.5 text-xs font-semibold text-[var(--ds-text)]">
                Discovered Functions ({meta.functions.length.toLocaleString()})
              </div>
              <div className="max-h-60 divide-y divide-[var(--ds-border)]/40 overflow-y-auto font-mono text-xs tabular-nums">
                {meta.functions.slice(0, 40).map((fn) => (
                  <button
                    key={fn.va}
                    type="button"
                    onClick={() => onJumpToVa(fn.va)}
                    className="flex w-full items-center justify-between px-4 py-2 text-left hover:bg-[var(--ds-bg2)]"
                  >
                    <span className="truncate text-[var(--ds-text)]">
                      {fn.name} <span className="text-[var(--ds-muted)]">· {fn.origin}</span>
                    </span>
                    <span className="text-[var(--ds-accent)]">0x{fn.va.toString(16)}</span>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // 2. DECOMPILER & SSA MICRO-IR WORKSPACE
  if (activeTab === 'pseudocode') {
    const renderCodePane = (
      title: string,
      subtitle: string,
      lines: DecompiledLine[],
      prefix: string
    ) => (
      <div className="flex min-h-0 flex-col overflow-auto p-4">
        <div className="mb-3 flex items-center justify-between gap-2 border-b border-[var(--ds-border)] pb-2 text-xs">
          <span className="truncate font-semibold text-[var(--ds-text)]">{title}</span>
          <span className="shrink-0 font-mono text-[11px] whitespace-nowrap text-[var(--ds-muted)] tabular-nums">
            {subtitle}
          </span>
        </div>
        <div className="min-w-max space-y-0.5 font-mono text-xs tabular-nums">
          {lines.map((line) => {
            const active =
              (line.va !== undefined && line.va === selectedVa) ||
              (line.va !== undefined && hoveredVa !== null && line.va === hoveredVa);
            return (
              <div
                key={`${prefix}-${line.lineNumber}`}
                onMouseEnter={() => setHoveredVa(line.va ?? null)}
                onMouseLeave={() => setHoveredVa(null)}
                onClick={() => line.va !== undefined && onJumpToVa(line.va)}
                className={`flex cursor-pointer items-baseline gap-2.5 rounded px-2 py-0.5 transition-colors ${
                  active ? 'bg-[var(--ds-selection)]' : 'hover:bg-[var(--ds-bg1)]'
                }`}
              >
                <span className="w-6 shrink-0 text-right text-[11px] text-[var(--ds-faint)] select-none">
                  {line.lineNumber}
                </span>
                {line.va !== undefined ? (
                  <span className="hidden w-20 shrink-0 text-[10px] text-[var(--ds-faint)] select-none xl:inline">
                    0x{line.va.toString(16)}
                  </span>
                ) : (
                  <span className="hidden w-20 shrink-0 select-none xl:inline" />
                )}
                <span
                  className={`whitespace-pre ${
                    line.kind === 'signature'
                      ? 'font-semibold text-[var(--ds-good)]'
                      : line.kind === 'ir_block'
                        ? 'font-semibold text-[var(--ds-call)]'
                        : line.kind === 'comment'
                          ? 'text-[var(--ds-muted)]'
                          : 'text-[var(--ds-text)]'
                  }`}
                >
                  {line.text}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    );

    const stats = decompileResult?.irStats;

    return (
      <div className="flex h-full min-h-0 flex-col bg-[var(--ds-code)]">
        {/* Decompiler Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-2 text-xs xl:flex-nowrap">
          <div className="flex min-w-0 items-center gap-2">
            <label htmlFor="pseudocode-fn-select" className="shrink-0 font-medium text-[var(--ds-muted)]">
              Function
            </label>
            <select
              id="pseudocode-fn-select"
              value={decompileResult?.functionVa ?? meta.entryPointVa}
              onChange={(e) => onSelectFunctionForPseudocode(Number(e.target.value))}
              className="max-w-[210px] truncate rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-1 font-mono text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
            >
              {meta.functions.slice(0, 300).map((fn) => (
                <option key={fn.va} value={fn.va}>
                  {fn.name} (0x{fn.va.toString(16)})
                </option>
              ))}
            </select>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <div
              className="flex items-center gap-0.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg1)] p-0.5"
              role="group"
              aria-label="Decompiler representation layout"
            >
              {(
                [
                  ['split_ir_py', 'Split (IR + Python 3)'],
                  ['python', 'Python 3'],
                  ['ir', 'SSA Micro-IR'],
                  ['c', 'Guided Pseudo-C'],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setDecompMode(id)}
                  className={`rounded px-2 py-1 text-[11px] font-medium whitespace-nowrap transition-colors ${
                    decompMode === id
                      ? 'bg-[var(--ds-panel)] text-[var(--ds-text)] shadow-xs'
                      : 'text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            {onToggleSplitCfg && (
              <button
                type="button"
                onClick={onToggleSplitCfg}
                aria-pressed={splitCfgOpen}
                className={`inline-flex shrink-0 items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-medium whitespace-nowrap ${
                  splitCfgOpen
                    ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                    : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
                }`}
              >
                <GitBranch className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
                <span>Split CFG</span>
              </button>
            )}

            {onOpenPatchStudio && (
              <button
                type="button"
                onClick={() => onOpenPatchStudio(selectedVa)}
                className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1 text-xs font-medium whitespace-nowrap text-[var(--ds-warn)] hover:border-[var(--ds-warn)]"
              >
                <Wrench className="h-3.5 w-3.5" />
                <span>Patch</span>
              </button>
            )}

            {decompileResult && (
              <button
                type="button"
                onClick={() => onEmulateAtVa(decompileResult.functionVa)}
                className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
              >
                <Play className="h-3.5 w-3.5 text-[var(--ds-call)]" />
                <span>Emulate Function</span>
              </button>
            )}
          </div>
        </div>

        {/* Unboxed IR Metrics Strip on Standard Desktop */}
        {stats && decompileResult && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] px-4 py-1.5 font-mono text-[11px] text-[var(--ds-muted)] tabular-nums 2xl:hidden">
            <div className="flex flex-wrap items-center gap-2">
              <span>{stats.blockCount} CFG blocks</span>
              <span aria-hidden="true">·</span>
              <span>{stats.irOpCount} IR ops</span>
              <span aria-hidden="true">·</span>
              <span>{stats.ssaValueCount} SSA values</span>
              <span aria-hidden="true">·</span>
              <span>{stats.structuredBranches} structured branches</span>
              {stats.structuredLoops > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>{stats.structuredLoops} loops</span>
                </>
              )}
              <span aria-hidden="true">·</span>
              <span>{stats.eliminatedBookkeeping} frame ops folded</span>
            </div>
            <div>
              {decompileResult.referencedStrings.length} strings · {decompileResult.callees.length} callees
            </div>
          </div>
        )}

        {!decompileResult ? (
          <div className="p-6 text-xs text-[var(--ds-muted)]">
            Lifting machine instructions to SSA Micro-IR and structuring Python 3 control flow...
          </div>
        ) : (
          <div
            className={`grid min-h-0 flex-1 overflow-hidden ${
              decompMode === 'split_ir_py'
                ? 'grid-cols-1 divide-y divide-[var(--ds-border)] lg:grid-cols-2 lg:divide-x lg:divide-y-0'
                : 'grid-cols-1'
            }`}
          >
            {(decompMode === 'ir' || decompMode === 'split_ir_py') &&
              renderCodePane(
                'Lifted SSA Micro-IR (CFG Basic Blocks)',
                `${decompileResult.irStats.blockCount} blocks · 0x${decompileResult.functionVa.toString(16)}`,
                decompileResult.irLines,
                'ir'
              )}

            {(decompMode === 'python' || decompMode === 'split_ir_py') &&
              renderCodePane(
                'Structured Python 3 Decompiler',
                `${decompileResult.referencedStrings.length} strings · ${decompileResult.callees.length} callees`,
                decompileResult.pythonLines,
                'py'
              )}

            {decompMode === 'c' &&
              renderCodePane(
                'Guided Pseudo-C (Typed ABI)',
                `0x${decompileResult.functionVa.toString(16)}`,
                decompileResult.pseudoCLines,
                'c'
              )}
          </div>
        )}
      </div>
    );
  }

  // 3. HEX VIEWER WORKSPACE
  if (activeTab === 'hex') {
    const rows: number[] = [];
    const sliceLen = hexSlice ? hexSlice.bytes.length : 0;
    for (let i = 0; i < sliceLen; i += 16) rows.push(i);

    return (
      <div className="flex h-full flex-col bg-[var(--ds-code)]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-2 text-xs">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const cleaned = hexOffsetInput.trim().replace(/^0x/i, '');
              if (/^[0-9a-fA-F]+$/.test(cleaned)) {
                onRequestHexOffset(parseInt(cleaned, 16));
              }
            }}
            className="flex items-center gap-2"
          >
            <label htmlFor="hex-offset-input" className="font-medium text-[var(--ds-muted)]">
              File Offset
            </label>
            <input
              id="hex-offset-input"
              type="text"
              value={hexOffsetInput}
              onChange={(e) => setHexOffsetInput(e.target.value)}
              className="w-32 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2.5 py-1 font-mono text-xs text-[var(--ds-text)] tabular-nums"
            />
            <button
              type="submit"
              className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3 py-1 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
            >
              Read 1 KiB
            </button>
          </form>

          {hexSlice && (
            <div className="flex items-center gap-2 font-mono text-xs tabular-nums">
              <button
                type="button"
                disabled={hexSlice.startOffset === 0}
                onClick={() => onRequestHexOffset(Math.max(0, hexSlice.startOffset - 1024))}
                className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1 whitespace-nowrap text-[var(--ds-text)] disabled:opacity-40"
              >
                Prev 1 KiB
              </button>
              <span className="text-[var(--ds-muted)]">
                0x{hexSlice.startOffset.toString(16)} / 0x{hexSlice.totalSize.toString(16)}
              </span>
              <button
                type="button"
                disabled={hexSlice.startOffset + 1024 >= hexSlice.totalSize}
                onClick={() => onRequestHexOffset(hexSlice.startOffset + 1024)}
                className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1 whitespace-nowrap text-[var(--ds-text)] disabled:opacity-40"
              >
                Next 1 KiB
              </button>
            </div>
          )}
        </div>

        <div className="flex-1 overflow-auto p-4 font-mono text-xs tabular-nums">
          {!hexSlice ? (
            <div className="text-[var(--ds-muted)]">Loading hex slice...</div>
          ) : (
            <table className="w-full max-w-5xl border-collapse text-left">
              <thead>
                <tr className="border-b border-[var(--ds-border)] text-[11px] font-medium text-[var(--ds-muted)]">
                  <th className="py-1.5 pr-4">Offset</th>
                  <th className="py-1.5 pr-4">Virtual Address</th>
                  <th className="py-1.5 pr-4">00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F</th>
                  <th className="py-1.5">ASCII</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--ds-border)]/25">
                {rows.map((rowOff) => {
                  const absOff = hexSlice.startOffset + rowOff;
                  const va = hexSlice.startVa + rowOff;
                  const chunk = hexSlice.bytes.slice(rowOff, rowOff + 16);
                  const orig = hexSlice.pristineBytes.slice(rowOff, rowOff + 16);
                  return (
                    <tr key={absOff} className="hover:bg-[var(--ds-bg1)]">
                      <td className="py-1 pr-4 text-[var(--ds-muted)]">
                        0x{absOff.toString(16).padStart(8, '0')}
                      </td>
                      <td className="py-1 pr-4 text-[var(--ds-accent)]">
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => onJumpToVa(va)}
                            className="hover:underline"
                          >
                            0x{va.toString(16)}
                          </button>
                          {onOpenPatchStudio && (
                            <button
                              type="button"
                              onClick={() => onOpenPatchStudio(va)}
                              className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1.5 py-0 text-[10px] text-[var(--ds-warn)] hover:border-[var(--ds-warn)]"
                            >
                              Patch
                            </button>
                          )}
                        </div>
                      </td>
                      <td className="py-1 pr-4">
                        {chunk.map((b, i) => {
                          const modified = b !== orig[i];
                          return (
                            <span
                              key={i}
                              className={`${i === 8 ? 'ml-2' : ''} mr-1.5 ${
                                modified
                                  ? 'font-bold text-[var(--ds-warn)]'
                                  : b === 0
                                    ? 'text-[var(--ds-faint)]'
                                    : 'text-[var(--ds-text)]'
                              }`}
                            >
                              {b.toString(16).padStart(2, '0')}
                            </span>
                          );
                        })}
                      </td>
                      <td className="py-1 tracking-widest text-[var(--ds-str)]">
                        {chunk
                          .map((b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.'))
                          .join('')}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>
    );
  }

  // 4. AOB SIGNATURES SCANNER WORKSPACE
  if (activeTab === 'signatures') {
    const presets = [
      ['x64 Sub RSP Frame', '48 83 EC ??'],
      ['RBP Prologue', '55 48 89 E5'],
      ['RIP-Relative LEA', '48 8D ?? ?? ?? ?? ??'],
      ['Indirect IAT Call', 'FF 15 ?? ?? ?? ??'],
    ] as const;

    return (
      <div className="flex h-full flex-col bg-[var(--ds-code)] p-5 text-xs">
        <div className="mx-auto flex w-full max-w-5xl flex-1 flex-col space-y-4 overflow-hidden">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              onRunSignatureScan(sigPattern);
            }}
            className="flex flex-wrap items-center gap-2 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-3.5"
          >
            <Search className="h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
            <input
              type="text"
              value={sigPattern}
              onChange={(e) => setSigPattern(e.target.value)}
              aria-label="AOB byte signature pattern with ?? wildcards or str:literal"
              placeholder="AOB hex pattern (for example 48 83 EC ?? or str:operator_alice)"
              className="min-w-64 flex-1 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-3 py-1.5 font-mono text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
            />
            <button
              type="submit"
              className="rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90"
            >
              Scan Image
            </button>
          </form>

          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-[var(--ds-muted)]">Presets:</span>
            {presets.map(([label, pat]) => (
              <button
                key={label}
                type="button"
                onClick={() => {
                  setSigPattern(pat);
                  onRunSignatureScan(pat);
                }}
                className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1 font-mono text-[11px] whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
              >
                {label} ({pat})
              </button>
            ))}
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto rounded border border-[var(--ds-border)] bg-[var(--ds-panel)]">
            <div className="border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-2.5 font-semibold text-[var(--ds-text)]">
              Signature Matches ({signatureMatches.length})
            </div>
            {signatureMatches.length === 0 ? (
              <div className="p-5 text-[var(--ds-muted)]">
                Run a wildcard byte scan (`??`) or `str:` query to list matching virtual addresses and instruction contexts.
              </div>
            ) : (
              <div className="divide-y divide-[var(--ds-border)]/40 font-mono text-xs tabular-nums">
                {signatureMatches.map((hit, idx) => (
                  <button
                    key={`${hit.va}-${idx}`}
                    type="button"
                    onClick={() => onJumpToVa(hit.va)}
                    className="flex w-full items-center justify-between gap-3 px-4 py-2 text-left hover:bg-[var(--ds-bg2)]"
                  >
                    <div className="flex items-center gap-3">
                      <span className="text-[var(--ds-accent)]">0x{hit.va.toString(16)}</span>
                      <span className="text-[var(--ds-muted)]">· {hit.section}</span>
                      <span className="text-[var(--ds-warn)]">{hit.bytesHex}</span>
                    </div>
                    <span className="truncate text-[var(--ds-text)]">{hit.contextInstruction}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  // 5. PATCH DIFF LEDGER WORKSPACE (Pristine vs Patched)
  if (activeTab === 'diff') {
    return (
      <div className="h-full overflow-y-auto bg-[var(--ds-code)] p-5 text-xs">
        <div className="mx-auto max-w-5xl space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-4">
            <div className="flex items-start gap-2.5">
              <FileDiff className="mt-0.5 h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
              <div>
                <div className="text-sm font-semibold text-[var(--ds-text)]">
                  Pristine vs. Patched Byte Ledger ({patches.length} active modification
                  {patches.length === 1 ? '' : 's'})
                </div>
                <div className="mt-0.5 text-xs text-[var(--ds-muted)]">
                  Pristine bytes remain preserved for single-patch rollback and unpacked-aware{' '}
                  <code className="text-[var(--ds-text)]">_patch.cmd</code> export.
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {patches.length > 0 && onRevertAllPatches && (
                <button
                  type="button"
                  onClick={onRevertAllPatches}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3 py-2 text-xs font-medium whitespace-nowrap text-[var(--ds-muted)] hover:text-[var(--ds-bad)]"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>Revert All</span>
                </button>
              )}

              <button
                type="button"
                onClick={onOpenExportModal}
                className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-4 py-2 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Export Patched .cmd</span>
              </button>
            </div>
          </div>

          {patches.length === 0 ? (
            <div className="rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-8 text-center text-[var(--ds-muted)]">
              No byte patches applied yet. Press <strong>P</strong> on any instruction or string literal (such as in <strong>Strings</strong> or <strong>Disassembly</strong>) or apply an example in <strong>Triage</strong>.
            </div>
          ) : (
            <div className="overflow-hidden rounded border border-[var(--ds-border)] bg-[var(--ds-panel)]">
              <table className="w-full border-collapse text-left font-mono text-xs tabular-nums">
                <thead>
                  <tr className="border-b border-[var(--ds-border)] bg-[var(--ds-header)] text-[11px] font-medium text-[var(--ds-muted)]">
                    <th className="px-4 py-2.5">Active</th>
                    <th className="px-4 py-2.5">Virtual Address</th>
                    <th className="px-4 py-2.5">File Offset</th>
                    <th className="px-4 py-2.5">Pristine Bytes</th>
                    <th className="px-4 py-2.5">Patched Bytes</th>
                    <th className="px-4 py-2.5">Description</th>
                    <th className="px-4 py-2.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--ds-border)]/40">
                  {patches.map((p) => (
                    <tr
                      key={p.va}
                      className={`hover:bg-[var(--ds-bg2)] ${p.enabled ? '' : 'opacity-60'}`}
                    >
                      <td className="px-4 py-2.5">
                        {onTogglePatchEnabled ? (
                          <input
                            type="checkbox"
                            checked={p.enabled}
                            onChange={(e) => onTogglePatchEnabled(p.va, e.target.checked)}
                            aria-label={`Toggle patch at 0x${p.va.toString(16)}`}
                            className="rounded border-[var(--ds-border)]"
                          />
                        ) : (
                          <span>{p.enabled ? 'Yes' : 'No'}</span>
                        )}
                      </td>
                      <td className="px-4 py-2.5">
                        <button
                          type="button"
                          onClick={() => onJumpToVa(p.va)}
                          className="text-[var(--ds-accent)] hover:underline"
                        >
                          0x{p.va.toString(16)}
                        </button>
                      </td>
                      <td className="px-4 py-2.5 text-[var(--ds-muted)]">
                        +0x{p.fileOffset.toString(16)}
                      </td>
                      <td className="px-4 py-2.5 text-[var(--ds-bad)]">
                        {p.originalBytes.slice(0, 12).map((b) => b.toString(16).padStart(2, '0')).join(' ')}
                        {p.originalBytes.length > 12 ? ' ...' : ''}
                      </td>
                      <td className="px-4 py-2.5 font-semibold text-[var(--ds-good)]">
                        {p.patchedBytes.slice(0, 12).map((b) => b.toString(16).padStart(2, '0')).join(' ')}
                        {p.patchedBytes.length > 12 ? ' ...' : ''}
                      </td>
                      <td className="px-4 py-2.5 font-sans text-[var(--ds-text)]">{p.description}</td>
                      <td className="px-4 py-2.5 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          {onOpenPatchStudio && (
                            <button
                              type="button"
                              onClick={() => onOpenPatchStudio(p.va)}
                              className="inline-flex items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-1 font-sans text-xs whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                            >
                              <Wrench className="h-3 w-3 text-[var(--ds-accent)]" />
                              <span>Edit</span>
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => onRevertPatch(p.va)}
                            className="inline-flex items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1 font-sans text-xs whitespace-nowrap text-[var(--ds-muted)] hover:text-[var(--ds-bad)]"
                          >
                            <RotateCcw className="h-3 w-3" />
                            <span>Revert</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    );
  }

  // 6. TRIAGE & STARTUP PREREQUISITES WORKSPACE (Plain-English Explanations, Backward State-Gate Tracer & Auto-Patches)
  const enforcedCount = meta.prerequisites.filter((r) => r.status === 'Enforced').length;
  const patchedPrereqCount = meta.prerequisites.length - enforcedCount;
  const stateGateCount = meta.prerequisites.filter(
    (r) =>
      r.kind === 'state_gate' ||
      r.kind === 'process_lock' ||
      r.kind === 'mutex_lock' ||
      r.kind === 'generic_gate' ||
      Boolean(r.dependencyTrace)
  ).length;
  const osApiCount = meta.prerequisites.filter(
    (r) =>
      r.kind === 'api_gate' ||
      r.kind === 'dll_dependency' ||
      r.kind === 'integrity_check' ||
      r.kind === 'privilege_check' ||
      r.kind === 'environment'
  ).length;
  const functionReadinessList = meta.functionReadiness ?? [];
  const lockRiskFnCount = functionReadinessList.filter((fr) => fr.mayLockProcess).length;

  const autoTraces: Array<{ sourceLabel: string; trace: StartupDependencyTrace }> = meta.prerequisites
    .filter((r) => Boolean(r.dependencyTrace))
    .map((r) => ({ sourceLabel: r.label, trace: r.dependencyTrace! }));

  const filteredPrerequisites = meta.prerequisites.filter((r) => {
    if (prereqFilter === 'enforced') return r.status === 'Enforced';
    if (prereqFilter === 'state_gate') {
      return (
        r.kind === 'state_gate' ||
        r.kind === 'process_lock' ||
        r.kind === 'mutex_lock' ||
        r.kind === 'generic_gate' ||
        Boolean(r.dependencyTrace)
      );
    }
    if (prereqFilter === 'os_api') {
      return (
        r.kind === 'api_gate' ||
        r.kind === 'dll_dependency' ||
        r.kind === 'integrity_check' ||
        r.kind === 'privilege_check' ||
        r.kind === 'environment'
      );
    }
    if (prereqFilter === 'hash') return r.kind === 'hash_checksum' || Boolean(r.hashAlgorithm);
    if (prereqFilter === 'length_format') {
      return r.kind === 'input_length' || r.kind === 'login_name' || r.kind === 'license_key';
    }
    if (prereqFilter === 'file_clock') {
      return r.kind === 'config_file' || r.kind === 'login_date';
    }
    return true;
  });

  const executeBackwardTrace = async (rawQuery: string) => {
    if (!onTraceStateDependency) return;
    const q = rawQuery.trim();
    if (!q) {
      setTraceFeedback({
        ok: false,
        text: 'Enter a function name, hex VA (0x14000...), or error string substring (e.g. "hasn\'t started").',
      });
      return;
    }
    setTraceBusy(true);
    setTraceFeedback(null);
    try {
      const result = await onTraceStateDependency(q);
      if (result) {
        setCustomTrace(result);
        setTraceFeedback({
          ok: true,
          text: result.isFunctionStartTrace
            ? `Function-Start Trace (${result.targetFunctionName ?? q}): traced ${result.writers.length} upstream caller/enabler site${result.writers.length === 1 ? '' : 's'}.`
            : `Traced ${result.checkedVarLabel} back to ${result.writers.length} producer write site${result.writers.length === 1 ? '' : 's'}.`,
        });
      } else {
        setCustomTrace(null);
        setTraceFeedback({
          ok: false,
          text: `No global state flag, caller gate, or upstream writer found for "${q}". Try a function name, branch VA, error string, or global flag VA.`,
        });
      }
    } finally {
      setTraceBusy(false);
    }
  };

  const handleRunCustomTrace = async (e: React.FormEvent) => {
    e.preventDefault();
    await executeBackwardTrace(traceQuery);
  };

  const enclosingSelectedFn = meta.functions.find(
    (fn) => selectedVa >= fn.va && selectedVa < fn.va + Math.max(fn.size, 64)
  );

  const handleBypassWriterGate = async (writer: StartupStateWriter) => {
    if (!onBypassEnablerGate) return;
    const ok = await onBypassEnablerGate(writer);
    setTraceFeedback(
      ok
        ? {
            ok: true,
            text: `Auto-bypassed upstream enabler gate at 0x${(writer.enablerGateVa ?? writer.writeVa).toString(16)} so ${writer.functionName} runs and sets the state flag.`,
          }
        : {
            ok: false,
            text: 'Unable to auto-bypass this upstream enabler gate.',
          }
    );
  };

  const renderDependencyTraceCard = (
    title: string,
    trace: StartupDependencyTrace,
    keyPrefix: string
  ) => (
    <div
      key={keyPrefix}
      className="space-y-3 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-[var(--ds-text)]">
            {trace.isFunctionStartTrace
              ? `${title} · Function-Start Trace (${trace.targetFunctionName ?? 'function'})`
              : title}
          </span>
          {trace.isFunctionStartTrace && trace.targetFunctionVa !== undefined && (
            <button
              type="button"
              onClick={() => onJumpToVa(trace.targetFunctionVa!)}
              className="font-mono text-[11px] text-[var(--ds-call)] hover:underline"
            >
              Target Fn 0x{trace.targetFunctionVa.toString(16)}
            </button>
          )}
          {trace.checkedVarVa !== undefined && (
            <button
              type="button"
              onClick={() => onJumpToVa(trace.checkedVarVa!)}
              className="font-mono text-[11px] text-[var(--ds-accent)] hover:underline"
            >
              Checked State Flag: {trace.checkedVarLabel} (0x{trace.checkedVarVa.toString(16)})
            </button>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          {trace.errorCheckVa > 0 && (
            <button
              type="button"
              onClick={() => onJumpToVa(trace.errorCheckVa)}
              className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-0.5 font-mono text-[11px] text-[var(--ds-muted)] hover:border-[var(--ds-accent)] hover:text-[var(--ds-text)]"
            >
              Check 0x{trace.errorCheckVa.toString(16)}
            </button>
          )}
          {trace.checkedVarVa !== undefined && onToggleBookmark && (
            <button
              type="button"
              onClick={() =>
                onToggleBookmark(trace.checkedVarVa!, `State Flag ${trace.checkedVarLabel}`)
              }
              className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] ${
                isBookmarked(trace.checkedVarVa)
                  ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-accent)]'
                  : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
              }`}
            >
              <Bookmark className="h-3 w-3" />
              <span>{isBookmarked(trace.checkedVarVa) ? 'Flag Marked' : 'Bookmark Flag'}</span>
            </button>
          )}
        </div>
      </div>

      {trace.errorString && (
        <div className="font-mono text-[11px] text-[var(--ds-str)]">
          Triggered error text: &quot;{trace.errorString}&quot;
        </div>
      )}

      {trace.lockImpactSummary && (
        <div className="flex items-start gap-2 rounded border border-[var(--ds-bad)]/40 bg-[var(--ds-panel)] p-2.5 text-xs text-[var(--ds-bad)]">
          <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <div className="space-y-1">
            <div className="font-semibold">Process Lock Impact</div>
            <div className="text-[var(--ds-text)]">{trace.lockImpactSummary}</div>
            {trace.blockingPrimitives && trace.blockingPrimitives.length > 0 && (
              <div className="font-mono text-[11px] text-[var(--ds-muted)]">
                Blocking primitives: {trace.blockingPrimitives.join(', ')}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Why flipping the downstream error jump alone is insufficient */}
      <div className="flex items-start gap-2 rounded border border-[var(--ds-warn)]/40 bg-[var(--ds-panel)] p-2.5 text-xs text-[var(--ds-warn)]">
        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
        <span>{trace.whyNaivePatchFails}</span>
      </div>

      {/* Step-by-step guide */}
      {trace.stepByStepGuide.length > 0 && (
        <ol className="space-y-1 text-xs text-[var(--ds-muted)]">
          {trace.stepByStepGuide.map((step, idx) => (
            <li key={idx} className="flex items-baseline gap-2">
              <span className="shrink-0 font-mono text-[11px] text-[var(--ds-accent)] tabular-nums">
                0{idx + 1}.
              </span>
              <span>{step}</span>
            </li>
          ))}
        </ol>
      )}

      {/* Upstream producer writers and enabler gates */}
      {trace.writers.length === 0 ? (
        <div className="text-xs text-[var(--ds-muted)]">
          No direct static RIP-relative writer or caller gate found in decoded code sections; check dynamic pointer writes or emulate from entry.
        </div>
      ) : (
        <div className="space-y-2">
          <div className="text-[11px] font-semibold text-[var(--ds-text)]">
            {trace.isFunctionStartTrace
              ? `Upstream Caller Chain & Enabler Gates (${trace.writers.length})`
              : `Upstream Producer Writes & Enabler Gates (${trace.writers.length})`}
          </div>
          {trace.writers.map((w, idx) => (
            <div
              key={`${w.writeVa}-${idx}`}
              className="flex flex-col gap-2.5 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-3"
            >
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2 font-mono text-xs tabular-nums">
                  <span className="font-semibold text-[var(--ds-call)]">{w.functionName}</span>
                  <span className="text-[var(--ds-accent)]">0x{w.writeVa.toString(16)}</span>
                  <span className="text-[var(--ds-text)]">{w.instructionText}</span>
                  <span
                    className={
                      w.isEnablingWrite ? 'text-[var(--ds-good)]' : 'text-[var(--ds-muted)]'
                    }
                  >
                    ({w.isEnablingWrite ? `enables: ${w.valueWritten}` : `writes ${w.valueWritten}`})
                  </span>
                  {w.hopDepth !== undefined && w.hopDepth > 0 && (
                    <span className="text-[11px] text-[var(--ds-muted)]">
                      · hop {w.hopDepth}
                    </span>
                  )}
                </div>
                {w.callerChain && w.callerChain.length > 1 && (
                  <div className="font-mono text-[11px] text-[var(--ds-muted)]">
                    Call chain: {w.callerChain.join(' -> ')}
                  </div>
                )}
                {w.enablerGateVa !== undefined && (
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-[var(--ds-muted)]">
                    <span className="font-medium text-[var(--ds-warn)]">
                      Upstream Enabler Gate @ 0x{w.enablerGateVa.toString(16)}:
                    </span>
                    <span className="font-mono text-[var(--ds-text)]">{w.enablerGateInsn}</span>
                    {w.enablerSummary && <span>· {w.enablerSummary}</span>}
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5 border-t border-[var(--ds-border)]/60 pt-2">
                <button
                  type="button"
                  onClick={() => onJumpToVa(w.writeVa)}
                  className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1 text-[11px] font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                >
                  Jump to Writer
                </button>
                {onToggleBookmark && (
                  <button
                    type="button"
                    onClick={() =>
                      onToggleBookmark(w.writeVa, `State Writer (${w.functionName})`)
                    }
                    className={`inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] whitespace-nowrap ${
                      isBookmarked(w.writeVa)
                        ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-accent)]'
                        : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
                    }`}
                  >
                    <Bookmark className="h-3 w-3" />
                    <span>{isBookmarked(w.writeVa) ? 'Marked' : 'Bookmark Writer'}</span>
                  </button>
                )}
                {w.enablerGateVa !== undefined && (
                  <>
                    <button
                      type="button"
                      onClick={() => onJumpToVa(w.enablerGateVa!)}
                      className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1 text-[11px] font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                    >
                      Jump to Gate
                    </button>
                    {onToggleBookmark && (
                      <button
                        type="button"
                        onClick={() =>
                          onToggleBookmark(w.enablerGateVa!, `Enabler Gate (${w.functionName})`)
                        }
                        className={`inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] whitespace-nowrap ${
                          isBookmarked(w.enablerGateVa)
                            ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-accent)]'
                            : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
                        }`}
                      >
                        <Bookmark className="h-3 w-3" />
                        <span>{isBookmarked(w.enablerGateVa) ? 'Marked' : 'Bookmark Gate'}</span>
                      </button>
                    )}
                    {onBypassEnablerGate && (
                      <button
                        type="button"
                        onClick={() => void handleBypassWriterGate(w)}
                        className="inline-flex items-center gap-1 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-2.5 py-1 text-[11px] font-semibold whitespace-nowrap text-white hover:opacity-90"
                      >
                        <Wrench className="h-3 w-3" />
                        <span>Auto-Bypass Enabler Gate</span>
                      </button>
                    )}
                  </>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );

  const handleApplyPrereq = async (
    req: StartupPrerequisite,
    option: PrerequisitePatchOption
  ) => {
    const mode = option.mode;
    const candidate = (prereqInputs[req.id] ?? '').trim();
    if (mode === 'apply_example_data') {
      if (!candidate) {
        setPrereqFeedback((prev) => ({
          ...prev,
          [req.id]: { ok: false, text: 'Enter a non-empty example value before patching.' },
        }));
        return;
      }
      const maxWritable =
        req.stringLiteralCapacity !== undefined
          ? Math.max(1, req.stringLiteralCapacity - 1)
          : undefined;
      if (maxWritable !== undefined && candidate.length > maxWritable) {
        setPrereqFeedback((prev) => ({
          ...prev,
          [req.id]: {
            ok: false,
            text: `Example length (${candidate.length}) exceeds in-place string slot capacity (${maxWritable} chars max).`,
          },
        }));
        return;
      }
    }

    const ok = await onApplyPrerequisitePatch(req.id, mode, candidate || req.exampleValid);
    setPrereqFeedback((prev) => ({
      ...prev,
      [req.id]: ok
        ? {
            ok: true,
            text:
              mode === 'apply_example_data'
                ? `Patched binary literal slot with "${candidate || req.exampleValid}" (0x00-padded) — ready to export.`
                : mode === 'bypass_gate_nop'
                  ? `Bypassed conditional gate at 0x${option.targetVa.toString(16)} with instruction-aligned NOPs.`
                  : mode === 'force_fn_return_1'
                    ? `Patched validator function entry 0x${option.targetVa.toString(16)} to always return 1 (mov eax, 1; ret).`
                    : req.gatePolarity === 'jumps_to_accept'
                      ? `Rewrote conditional gate at 0x${option.targetVa.toString(16)} into an unconditional always-pass JMP.`
                      : `Inverted conditional gate branch at 0x${option.targetVa.toString(16)}.`,
          }
        : { ok: false, text: 'Unable to apply prerequisite patch on current section layout.' },
    }));
  };

  return (
    <div className="h-full overflow-y-auto bg-[var(--ds-code)] p-5 text-xs">
      <div className="mx-auto max-w-6xl space-y-4">
        {/* Triage Header, Category Filter & Export Action */}
        <div className="space-y-3 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <KeyRound className="h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
                <h2 className="text-sm font-semibold text-[var(--ds-text)]">
                  Startup Prerequisites, Input Checks &amp; Auto-Bypasses
                </h2>
                <span className="text-xs text-[var(--ds-muted)] tabular-nums">
                  · {meta.prerequisites.length} checks explained · {enforcedCount} active · {patchedPrereqCount} bypassed or patched
                </span>
              </div>
              <p className="max-w-3xl text-xs text-[var(--ds-muted)]">
                Inspect every discovered startup check across arbitrary binaries — global state flags, OS/API gates, self-integrity checks, mutexes, DLL dependencies, input length/hash validators, and why functions may fail to start and lock the process.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => onEmulateAtVa(meta.entryPointVa)}
                className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3 py-2 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
              >
                <Play className="h-3.5 w-3.5 text-[var(--ds-call)]" />
                <span>Emulate Entry Flow</span>
              </button>

              <button
                type="button"
                onClick={onOpenExportModal}
                className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-4 py-2 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90"
              >
                <Download className="h-3.5 w-3.5" />
                <span>
                  Export Patched .cmd{patches.length > 0 ? ` (${patches.length})` : ''}
                </span>
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--ds-border)] pt-3">
            <div
              role="group"
              aria-label="Filter prerequisites by check type"
              className="flex flex-wrap items-center gap-1 rounded bg-[var(--ds-code)] p-1"
            >
              {(
                [
                  { id: 'all', label: `All Checks (${meta.prerequisites.length})` },
                  ...(stateGateCount > 0
                    ? [
                        {
                          id: 'state_gate' as PrereqCategoryFilter,
                          label: `State & Lock Gates (${stateGateCount})`,
                        },
                      ]
                    : []),
                  ...(osApiCount > 0
                    ? [
                        {
                          id: 'os_api' as PrereqCategoryFilter,
                          label: `OS / API / Integrity (${osApiCount})`,
                        },
                      ]
                    : []),
                  { id: 'length_format', label: 'Length & Format' },
                  { id: 'hash', label: 'Hash & Checksum' },
                  { id: 'file_clock', label: 'Files & Clock' },
                  { id: 'enforced', label: `Enforced (${enforcedCount})` },
                ] as Array<{ id: PrereqCategoryFilter; label: string }>
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setPrereqFilter(tab.id)}
                  className={`shrink-0 rounded px-2.5 py-1 text-xs font-medium whitespace-nowrap transition-colors tabular-nums ${
                    prereqFilter === tab.id
                      ? 'bg-[var(--ds-panel)] text-[var(--ds-text)]'
                      : 'text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {patches.length > 0 && onRevertAllPatches && (
              <button
                type="button"
                onClick={onRevertAllPatches}
                className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1 text-xs font-medium whitespace-nowrap text-[var(--ds-muted)] hover:text-[var(--ds-bad)]"
              >
                <RotateCcw className="h-3 w-3" />
                <span>Revert All Patches ({patches.length})</span>
              </button>
            )}
          </div>
        </div>

        {/* Backward State-Gate & Function-Start Tracer */}
        <div className="space-y-3 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-sm font-semibold text-[var(--ds-text)]">
                <Undo2 className="h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
                <span>Backward State-Gate &amp; Function-Start Tracer</span>
              </div>
              <p className="max-w-3xl text-xs text-[var(--ds-muted)]">
                Find why a required stage or function never starts (and locks the process). Trace backward from any function name, hex VA, or error string (&quot;hasn&apos;t started&quot;) across up to 3 caller hops to locate the upstream enabler gate.
              </p>
            </div>
          </div>

          <form onSubmit={(e) => void handleRunCustomTrace(e)} className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={traceQuery}
              onChange={(e) => setTraceQuery(e.target.value)}
              aria-label="Function name, hex VA, or error string to trace backward"
              placeholder={`Enter function name, hex VA (0x${selectedVa.toString(16)}), or error substring ("hasn't started")`}
              className="min-w-64 flex-1 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-3 py-1.5 font-mono text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
            />
            <button
              type="button"
              onClick={() => setTraceQuery(`0x${selectedVa.toString(16)}`)}
              className="shrink-0 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-muted)] hover:border-[var(--ds-accent)] hover:text-[var(--ds-text)]"
            >
              Use Current Cursor
            </button>
            <button
              type="button"
              disabled={traceBusy}
              onClick={() => {
                const target = enclosingSelectedFn
                  ? enclosingSelectedFn.name
                  : `0x${selectedVa.toString(16)}`;
                setTraceQuery(target);
                void executeBackwardTrace(target);
              }}
              className="shrink-0 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)] disabled:opacity-50"
            >
              Trace Selected Function
            </button>
            <button
              type="submit"
              disabled={traceBusy}
              className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-3.5 py-1.5 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90 disabled:opacity-50"
            >
              <Search className="h-3.5 w-3.5" />
              <span>{traceBusy ? 'Tracing...' : 'Trace Backward'}</span>
            </button>
          </form>

          {traceFeedback && (
            <div
              className={`text-xs ${
                traceFeedback.ok ? 'text-[var(--ds-good)]' : 'text-[var(--ds-bad)]'
              }`}
            >
              {traceFeedback.text}
            </div>
          )}

          {customTrace &&
            renderDependencyTraceCard('Custom Backward Trace Result', customTrace, 'custom-trace')}

          {autoTraces.length > 0 && (
            <div className="space-y-3">
              {autoTraces.map((entry, idx) =>
                renderDependencyTraceCard(
                  `Auto-Detected State Gate · ${entry.sourceLabel}`,
                  entry.trace,
                  `auto-trace-${idx}`
                )
              )}
            </div>
          )}
        </div>

        {meta.packer.canStaticUnpack && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-4">
            <div className="text-xs text-[var(--ds-warn)]">
              Inner startup prerequisite checks are compressed inside the UPX1 section. Unpack statically first to expose length checks, hash loops, literal slots, and gate branches.
            </div>
            <button
              type="button"
              onClick={onStaticUnpack}
              className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-3.5 py-1.5 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90"
            >
              <PackageOpen className="h-3.5 w-3.5" />
              <span>Unpack UPX1 to Expose Checks</span>
            </button>
          </div>
        )}

        {filteredPrerequisites.length === 0 ? (
          <div className="rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-6 text-center text-xs text-[var(--ds-muted)]">
            No prerequisites match the selected filter. Switch back to All Checks to inspect every discovered startup condition.
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {filteredPrerequisites.map((req) => {
              const rawCandidate = prereqInputs[req.id] ?? '';
              const evalRes = evaluatePrerequisiteCandidate(req, rawCandidate);

              const linkedPatch = patches.find(
                (p) =>
                  p.prerequisiteId === req.id ||
                  (req.stringLiteralVa !== undefined && p.va === req.stringLiteralVa) ||
                  (req.gateBranchVa !== undefined && p.va === req.gateBranchVa) ||
                  p.va === req.gateVa ||
                  req.patchOptions.some((opt) => p.va === opt.targetVa)
              );
              const owningFn = meta.functions.find((fn) => fn.name === req.functionName);
              const feedback = prereqFeedback[req.id];

              // Recommended primary option: polarity-smart gate bypass or literal example patch
              const primaryBypassOption =
                req.gatePolarity === 'jumps_to_accept'
                  ? req.patchOptions.find((o) => o.mode === 'force_gate_pass') ?? req.patchOptions[0]
                  : req.patchOptions.find((o) => o.mode === 'apply_example_data') ??
                    req.patchOptions.find((o) => o.mode === 'bypass_gate_nop') ??
                    req.patchOptions[0];
              const activeOptionSummary =
                hoveredPatchExplain[req.id] ?? primaryBypassOption?.summary ?? '';

              return (
                <div
                  key={req.id}
                  className="flex flex-col justify-between space-y-3.5 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-5"
                >
                  {/* Section 1: Check Category, Title, Plain-English "What It Does" & Locations */}
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--ds-muted)] tabular-nums">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {req.stageOrder !== undefined && (
                          <>
                            <span className="font-mono font-semibold text-[var(--ds-accent)]">
                              Stage {req.stageOrder}
                            </span>
                            <span aria-hidden="true">·</span>
                          </>
                        )}
                        <span className="font-medium text-[var(--ds-text)]">
                          {req.categoryLabel || 'Startup Check'}
                        </span>
                        <span aria-hidden="true">·</span>
                        <button
                          type="button"
                          onClick={() => onJumpToVa(owningFn?.va ?? req.gateVa)}
                          className="font-mono text-[var(--ds-call)] hover:underline"
                        >
                          {req.functionName}
                        </button>
                        {req.parameterReg && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono">
                              Input {req.parameterReg.toUpperCase()}
                            </span>
                          </>
                        )}
                        {req.mayLockProcessIfSkipped && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono font-semibold text-[var(--ds-warn)]">
                              LOCK GUARD
                            </span>
                          </>
                        )}
                      </div>

                      <div className="flex items-center gap-2 font-mono text-[11px] whitespace-nowrap">
                        {req.confidence !== undefined && (
                          <span
                            className={
                              req.proven ? 'text-[var(--ds-good)]' : 'text-[var(--ds-muted)]'
                            }
                          >
                            {req.proven ? 'Proven' : 'Candidate'} {Math.round(req.confidence * 100)}%
                          </span>
                        )}
                        <span
                          className={`text-xs font-medium ${
                            req.status === 'Enforced'
                              ? 'text-[var(--ds-accent)]'
                              : 'text-[var(--ds-good)]'
                          }`}
                        >
                          {PREREQ_STATUS_LABELS[req.status]}
                        </span>
                      </div>
                    </div>

                    <h3 className="text-sm font-semibold text-[var(--ds-text)]">{req.label}</h3>

                    <p className="text-xs leading-relaxed text-[var(--ds-text)]">
                      {req.whatItDoes || req.ruleSummary}
                    </p>

                    {req.mayLockProcessIfSkipped && (
                      <div className="flex items-start justify-between gap-2.5 rounded border border-[var(--ds-warn)]/40 bg-[var(--ds-code)] p-2.5 text-xs">
                        <div className="flex items-start gap-2">
                          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--ds-warn)]" />
                          <div className="space-y-0.5">
                            <div className="font-semibold text-[var(--ds-warn)]">
                              Process-Lock Guard: Blind Early-Return Disabled
                            </div>
                            <p className="text-[var(--ds-muted)]">
                              {req.lockRiskReason ||
                                'Skipping this function directly can prevent critical state initialization or synchronization signals and lock the process. Patch the upstream enabler branch instead.'}
                            </p>
                            {req.criticalSideEffects && req.criticalSideEffects.length > 0 && (
                              <div className="font-mono text-[11px] text-[var(--ds-text)]">
                                Side effects: {req.criticalSideEffects.join(' · ')}
                              </div>
                            )}
                          </div>
                        </div>
                        {onTraceStateDependency && (
                          <button
                            type="button"
                            onClick={() => {
                              setTraceQuery(req.functionName);
                              void executeBackwardTrace(req.functionName);
                            }}
                            className="shrink-0 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-1 text-[11px] font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                          >
                            Trace Start
                          </button>
                        )}
                      </div>
                    )}

                    {/* Technical Evidence & Control Flow Summary */}
                    {(req.decodedConditionInsn ||
                      req.branchPassVa !== undefined ||
                      req.branchFailVa !== undefined ||
                      (req.callers && req.callers.length > 0) ||
                      (req.referencedApis && req.referencedApis.length > 0) ||
                      req.stateVarVa !== undefined ||
                      req.downstreamImpact ||
                      (req.evidenceItems && req.evidenceItems.length > 0)) && (
                      <div className="space-y-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] p-2.5 font-mono text-[11px] tabular-nums">
                        {req.decodedConditionInsn && (
                          <div className="flex flex-wrap items-baseline gap-1.5">
                            <span className="text-[var(--ds-muted)]">Branch:</span>
                            <span className="text-[var(--ds-text)]">{req.decodedConditionInsn}</span>
                          </div>
                        )}
                        {(req.branchPassVa !== undefined || req.branchFailVa !== undefined) && (
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-[var(--ds-muted)]">Targets:</span>
                            {req.branchPassVa !== undefined && (
                              <button
                                type="button"
                                onClick={() => onJumpToVa(req.branchPassVa!)}
                                className="text-[var(--ds-good)] hover:underline"
                              >
                                PASS → 0x{req.branchPassVa.toString(16)}
                              </button>
                            )}
                            {req.branchFailVa !== undefined && (
                              <button
                                type="button"
                                onClick={() => onJumpToVa(req.branchFailVa!)}
                                className="text-[var(--ds-warn)] hover:underline"
                              >
                                FAIL → 0x{req.branchFailVa.toString(16)}
                              </button>
                            )}
                          </div>
                        )}
                        {req.callers && req.callers.length > 0 && (
                          <div className="flex flex-wrap items-baseline gap-1.5">
                            <span className="text-[var(--ds-muted)]">Called by:</span>
                            <span className="text-[var(--ds-call)]">
                              {req.callers.slice(0, 4).join(', ')}
                            </span>
                          </div>
                        )}
                        {req.referencedApis && req.referencedApis.length > 0 && (
                          <div className="flex flex-wrap items-baseline gap-1.5">
                            <span className="text-[var(--ds-muted)]">OS APIs:</span>
                            <span className="text-[var(--ds-text)]">
                              {req.referencedApis.slice(0, 5).join(', ')}
                            </span>
                          </div>
                        )}
                        {req.stateVarVa !== undefined && (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="text-[var(--ds-muted)]">State Flag:</span>
                            <button
                              type="button"
                              onClick={() => onJumpToVa(req.stateVarVa!)}
                              className="text-[var(--ds-accent)] hover:underline"
                            >
                              0x{req.stateVarVa.toString(16)}
                            </button>
                          </div>
                        )}
                        {req.downstreamImpact && (
                          <div className="font-sans text-[11px] text-[var(--ds-warn)]">
                            Downstream impact: {req.downstreamImpact}
                          </div>
                        )}
                        {req.evidenceItems && req.evidenceItems.length > 0 && (
                          <div className="space-y-0.5 border-t border-[var(--ds-border)]/60 pt-1 text-[11px] text-[var(--ds-muted)]">
                            {req.evidenceItems.slice(0, 4).map((ev, idx) => (
                              <div key={idx} className="truncate" title={ev}>
                                • {ev}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}

                    {/* Step-by-step plain-English conditions */}
                    {req.ruleSteps && req.ruleSteps.length > 0 && (
                      <ol className="space-y-1 pt-0.5 text-xs text-[var(--ds-muted)]">
                        {req.ruleSteps.map((step, idx) => (
                          <li key={idx} className="flex items-baseline gap-2">
                            <span className="shrink-0 font-mono text-[11px] text-[var(--ds-accent)] tabular-nums">
                              0{idx + 1}.
                            </span>
                            <span>{step}</span>
                          </li>
                        ))}
                      </ol>
                    )}

                    {/* Pass vs Fail Outcomes */}
                    {(req.onPassSummary || req.onFailSummary) && (
                      <div className="space-y-1 border-t border-[var(--ds-border)] pt-2.5 text-xs">
                        {req.onPassSummary && (
                          <div className="flex items-baseline gap-2">
                            <span className="shrink-0 font-medium text-[var(--ds-good)]">
                              When valid:
                            </span>
                            <span className="text-[var(--ds-muted)]">{req.onPassSummary}</span>
                          </div>
                        )}
                        {req.onFailSummary && (
                          <div className="flex items-baseline gap-2">
                            <span className="shrink-0 font-medium text-[var(--ds-warn)]">
                              When rejected:
                            </span>
                            <span className="text-[var(--ds-muted)]">{req.onFailSummary}</span>
                          </div>
                        )}
                      </div>
                    )}

                    {/* Unboxed Code / Data Navigation Links */}
                    <div className="flex flex-wrap items-center gap-1.5 pt-0.5 font-mono text-[11px] text-[var(--ds-muted)] tabular-nums">
                      <button
                        type="button"
                        onClick={() => onJumpToVa(req.gateVa)}
                        className="text-[var(--ds-accent)] hover:underline whitespace-nowrap"
                      >
                        Validator 0x{req.gateVa.toString(16)}
                      </button>
                      {req.gateBranchVa !== undefined && (
                        <>
                          <span aria-hidden="true">·</span>
                          <button
                            type="button"
                            onClick={() => onJumpToVa(req.gateBranchVa!)}
                            className="text-[var(--ds-accent)] hover:underline whitespace-nowrap"
                          >
                            Gate Branch 0x{req.gateBranchVa.toString(16)}
                          </button>
                          {req.gatePolarity && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span>
                                {req.gatePolarity === 'jumps_to_accept'
                                  ? 'jumps on pass'
                                  : 'jumps on fail'}
                              </span>
                            </>
                          )}
                        </>
                      )}
                      {req.stringLiteralVa !== undefined && (
                        <>
                          <span aria-hidden="true">·</span>
                          <button
                            type="button"
                            onClick={() => onJumpToVa(req.stringLiteralVa!)}
                            className="text-[var(--ds-str)] hover:underline whitespace-nowrap"
                          >
                            Data Slot 0x{req.stringLiteralVa.toString(16)} (
                            {Math.max(1, (req.stringLiteralCapacity ?? 1) - 1)} chars max)
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  {/* Section 2: Interactive Input Tester (Shown for input/format/hash/file prerequisites) */}
                  {(req.kind === 'login_name' ||
                    req.kind === 'login_date' ||
                    req.kind === 'license_key' ||
                    req.kind === 'input_length' ||
                    req.kind === 'hash_checksum' ||
                    req.kind === 'config_file' ||
                    Boolean(req.hashAlgorithm) ||
                    req.exactLength !== undefined ||
                    req.minLength !== undefined) && (
                    <div className="space-y-2.5 border-t border-[var(--ds-border)] pt-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <label
                          htmlFor={`prereq-input-${req.id}`}
                          className="text-xs font-medium text-[var(--ds-text)]"
                        >
                          Test Candidate Input or Valid Example
                        </label>

                        <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums">
                          <span className="text-[var(--ds-muted)]">
                            {evalRes.charCount} chars
                            {req.exactLength !== undefined
                              ? ` / exact ${req.exactLength}`
                              : req.minLength !== undefined
                                ? ` / min ${req.minLength}`
                                : ''}
                          </span>
                          <span aria-hidden="true" className="text-[var(--ds-muted)]">
                            ·
                          </span>
                          <span
                            className={`inline-flex items-center gap-1 font-medium ${
                              evalRes.passed ? 'text-[var(--ds-good)]' : 'text-[var(--ds-bad)]'
                            }`}
                          >
                            {evalRes.passed ? (
                              <>
                                <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
                                <span>{evalRes.headline}</span>
                              </>
                            ) : (
                              <>
                                <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                                <span>{evalRes.headline}</span>
                              </>
                            )}
                          </span>
                        </div>
                      </div>

                      <div className="flex items-center gap-2">
                        <input
                          id={`prereq-input-${req.id}`}
                          type="text"
                          value={prereqInputs[req.id] ?? ''}
                          placeholder={`Valid example: ${req.exampleValid}`}
                          onChange={(e) =>
                            setPrereqInputs((prev) => ({ ...prev, [req.id]: e.target.value }))
                          }
                          className="min-w-0 flex-1 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2.5 py-1.5 font-mono text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
                        />
                        <button
                          type="button"
                          onClick={() =>
                            setPrereqInputs((prev) => ({ ...prev, [req.id]: req.exampleValid }))
                          }
                          className="shrink-0 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1.5 text-xs whitespace-nowrap text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
                        >
                          Use Valid Example
                        </button>
                      </div>

                      {/* Live Hash Digest Comparison & Specific Diagnostic */}
                      {req.hashAlgorithm && evalRes.computedHashHex && (
                        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[var(--ds-muted)] tabular-nums">
                          <span>{PrerequisiteHashAlgorithmLabel(req.hashAlgorithm)}:</span>
                          <span
                            className={
                              evalRes.computedHashHex.toLowerCase() ===
                              (evalRes.expectedHashHex ?? '').toLowerCase()
                                ? 'text-[var(--ds-good)]'
                                : 'text-[var(--ds-warn)]'
                            }
                          >
                            Input = {evalRes.computedHashHex}
                          </span>
                          {evalRes.expectedHashHex && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="text-[var(--ds-text)]">
                                Expected = {evalRes.expectedHashHex}
                              </span>
                            </>
                          )}
                        </div>
                      )}

                      <p
                        className={`text-xs ${
                          evalRes.passed ? 'text-[var(--ds-muted)]' : 'text-[var(--ds-bad)]'
                        }`}
                      >
                        {evalRes.detail}
                      </p>
                    </div>
                  )}

                  {/* Section 3: Auto-Patches & Ways to Not Need This Prerequisite */}
                  <div className="space-y-2 border-t border-[var(--ds-border)] pt-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-[var(--ds-text)]">
                        Auto-Patches (Skip or Pre-Satisfy Prerequisite)
                      </span>
                      {req.exampleValid && (
                        <span className="font-mono text-[11px] text-[var(--ds-muted)]">
                          Expected: {req.exampleValid}
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      {req.patchOptions.map((opt) => {
                        const isPrimary = primaryBypassOption?.mode === opt.mode;
                        return (
                          <button
                            key={`${opt.mode}-${opt.targetVa}`}
                            type="button"
                            onMouseEnter={() =>
                              setHoveredPatchExplain((prev) => ({
                                ...prev,
                                [req.id]: opt.summary,
                              }))
                            }
                            onFocus={() =>
                              setHoveredPatchExplain((prev) => ({
                                ...prev,
                                [req.id]: opt.summary,
                              }))
                            }
                            onClick={() => void handleApplyPrereq(req, opt)}
                            className={`inline-flex shrink-0 items-center gap-1.5 rounded border px-3 py-1.5 text-xs whitespace-nowrap transition-colors ${
                              isPrimary
                                ? 'border-[var(--ds-accent)] bg-[var(--ds-accent)] font-semibold text-white hover:opacity-90'
                                : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] font-medium text-[var(--ds-text)] hover:border-[var(--ds-accent)]'
                            }`}
                          >
                            <Wrench className="h-3 w-3 shrink-0" />
                            <span>{opt.label}</span>
                          </button>
                        );
                      })}

                      <button
                        type="button"
                        onClick={() => onEmulateAtVa(owningFn?.va ?? req.gateVa)}
                        className="inline-flex shrink-0 items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                      >
                        <Play className="h-3 w-3 shrink-0 text-[var(--ds-call)]" />
                        <span>Emulate</span>
                      </button>

                      {onTraceStateDependency &&
                        (req.stateVarVa !== undefined ||
                          req.kind === 'state_gate' ||
                          req.kind === 'process_lock' ||
                          req.kind === 'generic_gate' ||
                          req.kind === 'mutex_lock') && (
                          <button
                            type="button"
                            onClick={() => {
                              const target =
                                req.stateVarVa !== undefined
                                  ? `0x${req.stateVarVa.toString(16)}`
                                  : req.functionName;
                              setTraceQuery(target);
                              void executeBackwardTrace(target);
                            }}
                            className="inline-flex shrink-0 items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                          >
                            <Undo2 className="h-3 w-3 shrink-0 text-[var(--ds-accent)]" />
                            <span>Trace Gate</span>
                          </button>
                        )}

                      {onToggleBookmark && (
                        <button
                          type="button"
                          onClick={() =>
                            onToggleBookmark(req.gateBranchVa ?? req.gateVa, req.label)
                          }
                          className={`inline-flex shrink-0 items-center gap-1 rounded border px-2.5 py-1.5 text-xs font-medium whitespace-nowrap ${
                            isBookmarked(req.gateBranchVa ?? req.gateVa)
                              ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-accent)]'
                              : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-muted)] hover:border-[var(--ds-accent)] hover:text-[var(--ds-text)]'
                          }`}
                        >
                          <Bookmark className="h-3 w-3 shrink-0" />
                          <span>
                            {isBookmarked(req.gateBranchVa ?? req.gateVa)
                              ? 'Bookmarked'
                              : 'Bookmark'}
                          </span>
                        </button>
                      )}

                      {linkedPatch && (
                        <button
                          type="button"
                          onClick={() => {
                            onRevertPatch(linkedPatch.va);
                            setPrereqFeedback((prev) => ({
                              ...prev,
                              [req.id]: {
                                ok: true,
                                text: 'Reverted prerequisite patch back to pristine bytes.',
                              },
                            }));
                          }}
                          className="inline-flex shrink-0 items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-muted)] hover:text-[var(--ds-bad)]"
                        >
                          <RotateCcw className="h-3 w-3 shrink-0" />
                          <span>Revert</span>
                        </button>
                      )}
                    </div>

                    {activeOptionSummary && (
                      <p className="text-[11px] text-[var(--ds-muted)]">{activeOptionSummary}</p>
                    )}

                    {feedback && (
                      <div
                        className={`text-xs ${
                          feedback.ok ? 'text-[var(--ds-good)]' : 'text-[var(--ds-bad)]'
                        }`}
                      >
                        {feedback.text}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
