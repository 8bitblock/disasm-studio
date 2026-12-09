import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Download,
  FileDiff,
  KeyRound,
  PackageOpen,
  Play,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import type {
  BinaryMetadataSnapshot,
  BytePatchRecord,
  DecompiledLine,
  DecompileResult,
  PrerequisitePatchMode,
  RepresentationTab,
  SignatureMatch,
  StartupPrerequisite,
} from '../types';
import type { HexSliceResponse } from '../engine/workerEngineCore';

interface SecondaryWorkspacesProps {
  activeTab: Exclude<RepresentationTab, 'assembly' | 'emulator'>;
  meta: BinaryMetadataSnapshot;
  selectedVa: number;
  patches: BytePatchRecord[];
  decompileResult: DecompileResult | null;
  hexSlice: HexSliceResponse | null;
  signatureMatches: SignatureMatch[];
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
}

type DecompilerLayoutMode = 'split_ir_py' | 'python' | 'ir' | 'c';

const PREREQ_STATUS_LABELS: Record<StartupPrerequisite['status'], string> = {
  Enforced: 'Enforced',
  PatchedWithExample: 'Patched with Example',
  BypassedByPatch: 'Bypassed (NOP)',
  ModifiedByPatch: 'Gate Modified',
};

export const SecondaryWorkspaces: React.FC<SecondaryWorkspacesProps> = ({
  activeTab,
  meta,
  selectedVa,
  patches,
  decompileResult,
  hexSlice,
  signatureMatches,
  onJumpToVa,
  onSelectFunctionForPseudocode,
  onRequestHexOffset,
  onRunSignatureScan,
  onStaticUnpack,
  onApplyPrerequisitePatch,
  onRevertPatch,
  onOpenExportModal,
  onEmulateAtVa,
}) => {
  const [decompMode, setDecompMode] = useState<DecompilerLayoutMode>('split_ir_py');
  const [hoveredVa, setHoveredVa] = useState<number | null>(null);
  const [sigPattern, setSigPattern] = useState('48 83 EC ??');
  const [hexOffsetInput, setHexOffsetInput] = useState('0x400');
  const [prereqInputs, setPrereqInputs] = useState<Record<string, string>>({});
  const [prereqFeedback, setPrereqFeedback] = useState<Record<string, { ok: boolean; text: string }>>({});

  useEffect(() => {
    const defaults: Record<string, string> = {};
    for (const req of meta.prerequisites) {
      defaults[req.id] = req.appliedExampleValue ?? req.exampleValid;
    }
    setPrereqInputs(defaults);
  }, [meta.documentId, meta.prerequisites]);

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
                        <button
                          type="button"
                          onClick={() => onJumpToVa(va)}
                          className="hover:underline"
                        >
                          0x{va.toString(16)}
                        </button>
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

            <button
              type="button"
              onClick={onOpenExportModal}
              className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-4 py-2 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Export Patched .cmd</span>
            </button>
          </div>

          {patches.length === 0 ? (
            <div className="rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-8 text-center text-[var(--ds-muted)]">
              No byte patches applied yet. Apply a prerequisite example patch in <strong>Triage</strong> or click{' '}
              <strong>NOP</strong> / <strong>Invert</strong> on any branch in <strong>Disassembly</strong>.
            </div>
          ) : (
            <div className="overflow-hidden rounded border border-[var(--ds-border)] bg-[var(--ds-panel)]">
              <table className="w-full border-collapse text-left font-mono text-xs tabular-nums">
                <thead>
                  <tr className="border-b border-[var(--ds-border)] bg-[var(--ds-header)] text-[11px] font-medium text-[var(--ds-muted)]">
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
                    <tr key={p.va} className="hover:bg-[var(--ds-bg2)]">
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
                        <button
                          type="button"
                          onClick={() => onRevertPatch(p.va)}
                          className="inline-flex items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1 font-sans text-xs whitespace-nowrap text-[var(--ds-muted)] hover:text-[var(--ds-bad)]"
                        >
                          <RotateCcw className="h-3 w-3" />
                          <span>Revert</span>
                        </button>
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

  // 6. TRIAGE & STARTUP PREREQUISITES WORKSPACE (Examples as Patches -> Export)
  const enforcedCount = meta.prerequisites.filter((r) => r.status === 'Enforced').length;
  const patchedPrereqCount = meta.prerequisites.length - enforcedCount;

  const handleApplyPrereq = async (req: StartupPrerequisite, mode: PrerequisitePatchMode) => {
    const candidate = (prereqInputs[req.id] ?? '').trim();
    if (mode === 'apply_example_data') {
      if (!candidate) {
        setPrereqFeedback((prev) => ({
          ...prev,
          [req.id]: { ok: false, text: 'Enter a non-empty example value before patching.' },
        }));
        return;
      }
      if (req.stringLiteralCapacity !== undefined && candidate.length > req.stringLiteralCapacity) {
        setPrereqFeedback((prev) => ({
          ...prev,
          [req.id]: {
            ok: false,
            text: `Example length (${candidate.length}) exceeds in-place string slot capacity (${req.stringLiteralCapacity} chars).`,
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
                ? `Patched binary literal with example "${candidate || req.exampleValid}" — ready to export.`
                : mode === 'bypass_gate_nop'
                  ? 'Bypassed conditional gate with instruction-aligned NOPs.'
                  : 'Inverted conditional gate branch to force pass.',
          }
        : { ok: false, text: 'Unable to apply prerequisite patch on current section layout.' },
    }));
  };

  return (
    <div className="h-full overflow-y-auto bg-[var(--ds-code)] p-5 text-xs">
      <div className="mx-auto max-w-5xl space-y-4">
        {/* Triage Header & Export Action */}
        <div className="flex flex-wrap items-center justify-between gap-4 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <KeyRound className="h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
              <h2 className="text-sm font-semibold text-[var(--ds-text)]">
                Triage &amp; Startup Prerequisites
              </h2>
              <span className="text-xs text-[var(--ds-muted)]">
                · {meta.prerequisites.length} discovered · {enforcedCount} enforced · {patchedPrereqCount} patched
              </span>
            </div>
            <p className="text-xs text-[var(--ds-muted)]">
              Apply valid prerequisite examples directly into binary data slots or bypass controlling gate branches, then export and run the verified{' '}
              <code className="text-[var(--ds-text)]">_patch.cmd</code> bundle on the real target executable.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onEmulateAtVa(meta.entryPointVa)}
              className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3 py-2 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
            >
              <Play className="h-3.5 w-3.5 text-[var(--ds-call)]" />
              <span>Emulate Gates</span>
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

        {meta.packer.canStaticUnpack && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-4">
            <div className="text-xs text-[var(--ds-warn)]">
              Inner startup prerequisite checks are compressed inside the UPX1 section. Unpack statically first to expose literal slots and gate branches.
            </div>
            <button
              type="button"
              onClick={onStaticUnpack}
              className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-3.5 py-1.5 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90"
            >
              <PackageOpen className="h-3.5 w-3.5" />
              <span>Unpack UPX1 to Expose Gates</span>
            </button>
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {meta.prerequisites.map((req) => {
            const candidate = (prereqInputs[req.id] ?? '').trim();
            const isPatched = req.status !== 'Enforced';
            const expectedVal = req.appliedExampleValue ?? req.exampleValid;
            const validMatch =
              isPatched ||
              candidate === expectedVal ||
              (req.kind === 'login_date' && /^\d{4}-\d{2}-\d{2}$/.test(candidate));

            const hasLiteralPatchOption = req.patchOptions.some(
              (o) => o.mode === 'apply_example_data'
            );
            const hasBypassOption = req.patchOptions.some((o) => o.mode === 'bypass_gate_nop');
            const hasForceOption = req.patchOptions.some((o) => o.mode === 'force_gate_pass');
            const linkedPatch = patches.find(
              (p) =>
                p.prerequisiteId === req.id ||
                (req.stringLiteralVa !== undefined && p.va === req.stringLiteralVa) ||
                (req.gateBranchVa !== undefined && p.va === req.gateBranchVa) ||
                p.va === req.gateVa
            );
            const owningFn = meta.functions.find((fn) => fn.name === req.functionName);
            const feedback = prereqFeedback[req.id];

            return (
              <div
                key={req.id}
                className="flex flex-col justify-between space-y-3 rounded border border-[var(--ds-border)] bg-[var(--ds-panel)] p-4"
              >
                <div className="space-y-1.5">
                  <div className="flex items-baseline justify-between gap-2">
                    <h3 className="text-sm font-semibold text-[var(--ds-text)]">{req.label}</h3>
                    <span
                      className={`font-mono text-xs font-medium whitespace-nowrap ${
                        req.status === 'Enforced'
                          ? 'text-[var(--ds-accent)]'
                          : 'text-[var(--ds-good)]'
                      }`}
                    >
                      {PREREQ_STATUS_LABELS[req.status]}
                    </span>
                  </div>

                  <p className="text-xs text-[var(--ds-muted)]">{req.ruleSummary}</p>

                  {/* Clean unboxed metadata separated by · */}
                  <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-[var(--ds-muted)] tabular-nums">
                    <span className="text-[var(--ds-call)]">{req.functionName}</span>
                    {req.parameterReg && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>{req.parameterReg.toUpperCase()}</span>
                      </>
                    )}
                    <span aria-hidden="true">·</span>
                    <button
                      type="button"
                      onClick={() => onJumpToVa(req.gateBranchVa ?? req.gateVa)}
                      className="text-[var(--ds-accent)] hover:underline"
                    >
                      Gate 0x{(req.gateBranchVa ?? req.gateVa).toString(16)}
                    </button>
                    {req.stringLiteralVa !== undefined && (
                      <>
                        <span aria-hidden="true">·</span>
                        <button
                          type="button"
                          onClick={() => onJumpToVa(req.stringLiteralVa!)}
                          className="text-[var(--ds-str)] hover:underline"
                        >
                          Slot 0x{req.stringLiteralVa.toString(16)} ({req.stringLiteralCapacity} chars max)
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {/* Example Value Input & Patch Controls */}
                <div className="space-y-2.5 border-t border-[var(--ds-border)] pt-3">
                  <div className="flex items-center justify-between">
                    <label
                      htmlFor={`prereq-input-${req.id}`}
                      className="text-xs font-medium text-[var(--ds-muted)]"
                    >
                      Example / Patch Value
                    </label>
                    <span
                      className={`inline-flex items-center gap-1 font-mono text-xs font-medium ${
                        validMatch ? 'text-[var(--ds-good)]' : 'text-[var(--ds-bad)]'
                      }`}
                    >
                      {validMatch ? (
                        <>
                          <ShieldCheck className="h-3.5 w-3.5" />
                          <span>Valid</span>
                        </>
                      ) : (
                        <>
                          <ShieldAlert className="h-3.5 w-3.5" />
                          <span>Rejected</span>
                        </>
                      )}
                    </span>
                  </div>

                  <div className="flex items-center gap-2">
                    <input
                      id={`prereq-input-${req.id}`}
                      type="text"
                      value={prereqInputs[req.id] ?? ''}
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
                      Reset Example
                    </button>
                  </div>

                  {/* Action Buttons: Patch with Example / Bypass Gate / Force Pass / Emulate / Revert */}
                  <div className="flex flex-wrap items-center gap-2 pt-0.5">
                    {hasLiteralPatchOption && (
                      <button
                        type="button"
                        onClick={() => void handleApplyPrereq(req, 'apply_example_data')}
                        className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-3 py-1.5 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90"
                      >
                        <Wrench className="h-3 w-3" />
                        <span>Patch with Example</span>
                      </button>
                    )}

                    {hasBypassOption && (
                      <button
                        type="button"
                        onClick={() => void handleApplyPrereq(req, 'bypass_gate_nop')}
                        className={`inline-flex shrink-0 items-center gap-1.5 rounded border px-3 py-1.5 text-xs font-medium whitespace-nowrap ${
                          !hasLiteralPatchOption
                            ? 'border-[var(--ds-accent)] bg-[var(--ds-accent)] font-semibold text-white hover:opacity-90'
                            : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-text)] hover:border-[var(--ds-accent)]'
                        }`}
                      >
                        <Wrench className="h-3 w-3" />
                        <span>{hasLiteralPatchOption ? 'Bypass Gate (NOP)' : 'Patch & Bypass Gate'}</span>
                      </button>
                    )}

                    {hasForceOption && (
                      <button
                        type="button"
                        onClick={() => void handleApplyPrereq(req, 'force_gate_pass')}
                        className="inline-flex shrink-0 items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                      >
                        <span>Invert Gate</span>
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => onEmulateAtVa(owningFn?.va ?? req.gateVa)}
                      className="inline-flex shrink-0 items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                    >
                      <Play className="h-3 w-3 text-[var(--ds-call)]" />
                      <span>Emulate</span>
                    </button>

                    {linkedPatch && (
                      <button
                        type="button"
                        onClick={() => {
                          onRevertPatch(linkedPatch.va);
                          setPrereqFeedback((prev) => ({
                            ...prev,
                            [req.id]: { ok: true, text: 'Reverted prerequisite patch to pristine bytes.' },
                          }));
                        }}
                        className="inline-flex shrink-0 items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-muted)] hover:text-[var(--ds-bad)]"
                      >
                        <RotateCcw className="h-3 w-3" />
                        <span>Revert</span>
                      </button>
                    )}
                  </div>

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
      </div>
    </div>
  );
};
