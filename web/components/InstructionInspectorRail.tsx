import React, { useEffect, useState } from 'react';
import { formatSignedHexOffset } from '../engine/stackFrameAnalyzer';
import { formatHexVa } from '../engine/x86Decoder';
import type {
  ControlFlowStringRole,
  DecodedInstructionRow,
  ParsedBinarySummary,
  StackFrameAnalysisResult,
  WorkerTelemetry,
} from '../types';

export interface InstructionInspectorRailProps {
  selectedInstruction: DecodedInstructionRow | null;
  summary: ParsedBinarySummary | null;
  telemetry: WorkerTelemetry;
  stackFrame: StackFrameAnalysisResult | null;
  stackOverlayOpen: boolean;
  onToggleStackOverlay: () => void;
  hasBreakpoint: boolean;
  onToggleBreakpoint: (va: number) => void;
  onJumpToVa: (va: number) => void;
  onDecompileNearby: (va: number) => void;
  onPatchBytes: (va: number, bytes: number[]) => void;
  onRestorePatches: () => void;
  onExportPatchCmd: () => void;
}

function formatStringRoleLabel(
  role: ControlFlowStringRole,
  slotLabel?: string
): string {
  switch (role) {
    case 'direct':
      return 'Direct String Ref';
    case 'pointer_indirection':
      return 'Pointer Slot -> String';
    case 'call_arg':
      return slotLabel ? `Call Arg (${slotLabel})` : 'Propagated Call Arg';
    case 'branch_target':
      return 'Branch Target Preview';
    case 'callee_target':
      return 'Callee Entry Preview';
  }
}

export const InstructionInspectorRail: React.FC<
  InstructionInspectorRailProps
> = ({
  selectedInstruction,
  summary,
  telemetry,
  stackFrame,
  stackOverlayOpen,
  onToggleStackOverlay,
  hasBreakpoint,
  onToggleBreakpoint,
  onJumpToVa,
  onDecompileNearby,
  onPatchBytes,
  onRestorePatches,
  onExportPatchCmd,
}) => {
  const [hexDraft, setHexDraft] = useState('');
  const [patchError, setPatchError] = useState<string | null>(null);

  useEffect(() => {
    if (selectedInstruction) {
      setHexDraft(selectedInstruction.bytesHex.replace(/\s*\.\.$/, ''));
      setPatchError(null);
    }
  }, [selectedInstruction]);

  const handleApplyHexPatch = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedInstruction) return;
    const tokens = hexDraft.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) {
      setPatchError('Enter one or more hex bytes (e.g. 90 90).');
      return;
    }
    const parsed: number[] = [];
    for (const t of tokens) {
      if (!/^[0-9a-fA-F]{2}$/.test(t)) {
        setPatchError(`Invalid hex byte "${t}". Use 2-digit hex tokens.`);
        return;
      }
      parsed.push(Number.parseInt(t, 16));
    }
    setPatchError(null);
    onPatchBytes(selectedInstruction.va, parsed);
  };

  const handleNopInstruction = () => {
    if (!selectedInstruction) return;
    const nops = new Array(selectedInstruction.length).fill(0x90);
    onPatchBytes(selectedInstruction.va, nops);
  };

  const retainedPageKb = Math.round(telemetry.cachedPages * 4);
  const totalMb = (telemetry.workerBytesOwned / (1024 * 1024)).toFixed(2);
  const flowStrings = selectedInstruction?.flowStrings ?? [];
  const activePatchCount = summary?.patchCount ?? 0;

  return (
    <aside
      aria-label="Instruction inspector and memory budget"
      className="hidden xl:flex flex-col h-full min-h-0 w-[312px] shrink-0 bg-slate-50 dark:bg-[#0d121a] border-l border-slate-200 dark:border-slate-800 overflow-y-auto divide-y divide-slate-200 dark:divide-slate-800"
    >
      {/* Selected Instruction Details */}
      <section className="p-4 space-y-3">
        <h2 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
          Selected Instruction
        </h2>

        {!selectedInstruction ? (
          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Click any disassembled row to inspect its encoding, follow control-flow targets, or patch bytes inside the Web Worker.
          </p>
        ) : (
          <div className="space-y-3 text-xs">
            <dl className="grid grid-cols-[88px_1fr] gap-y-1.5 font-mono tabular-nums">
              <dt className="font-sans text-slate-500 dark:text-slate-400">Address</dt>
              <dd className="text-slate-900 dark:text-slate-100 font-medium">
                {formatHexVa(selectedInstruction.va)}
              </dd>

              <dt className="font-sans text-slate-500 dark:text-slate-400">File Offset</dt>
              <dd className="text-slate-700 dark:text-slate-300">
                0x{selectedInstruction.fileOffset.toString(16).toUpperCase()} ({selectedInstruction.length} B)
              </dd>

              <dt className="font-sans text-slate-500 dark:text-slate-400">Encoding</dt>
              <dd className="text-slate-700 dark:text-slate-300 break-all">
                {selectedInstruction.bytesHex}
              </dd>

              <dt className="font-sans text-slate-500 dark:text-slate-400">Decoded</dt>
              <dd className="text-sky-700 dark:text-sky-300 font-medium break-words">
                {selectedInstruction.mnemonic} {selectedInstruction.operands}
              </dd>
            </dl>

            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                onClick={() => onToggleBreakpoint(selectedInstruction.va)}
                className="px-2.5 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131b28] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#1a2436] transition-colors whitespace-nowrap shrink-0"
              >
                {hasBreakpoint ? 'Clear Breakpoint' : 'Set Breakpoint'}
              </button>

              <button
                type="button"
                onClick={() => onDecompileNearby(selectedInstruction.va)}
                className="px-2.5 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131b28] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#1a2436] transition-colors whitespace-nowrap shrink-0"
              >
                Decompile Function
              </button>

              {selectedInstruction.targetVa !== null && (
                <button
                  type="button"
                  onClick={() => onJumpToVa(selectedInstruction.targetVa!)}
                  className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-sky-600 text-white hover:bg-sky-500 transition-colors whitespace-nowrap shrink-0"
                >
                  Jump to {formatHexVa(selectedInstruction.targetVa)}
                </button>
              )}
            </div>
          </div>
        )}
      </section>

      {/* Function Stack Frame & Prologue/Epilogue Summary */}
      <section
        data-testid="inspector-stack-frame"
        className="p-4 space-y-2.5"
      >
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Function Stack Frame
          </h2>
          {stackFrame && (
            <button
              type="button"
              onClick={onToggleStackOverlay}
              aria-expanded={stackOverlayOpen}
              className="text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
            >
              {stackOverlayOpen ? 'Hide Overlay' : 'Open Overlay'}
            </button>
          )}
        </div>

        {!stackFrame ? (
          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Select an instruction inside an executable function to inspect local variable offsets and prologue/epilogue spans.
          </p>
        ) : (
          <div className="space-y-2 text-xs">
            <dl className="grid grid-cols-[96px_1fr] gap-y-1.5 tabular-nums">
              <dt className="text-slate-500 dark:text-slate-400">Function</dt>
              <dd className="font-mono text-slate-900 dark:text-slate-100 truncate">
                {stackFrame.functionName}
              </dd>

              <dt className="text-slate-500 dark:text-slate-400">Frame Mode</dt>
              <dd className="text-slate-700 dark:text-slate-300">
                {stackFrame.hasFramePointer
                  ? `${stackFrame.framePointerReg.toUpperCase()}-framed`
                  : `${stackFrame.stackPointerReg.toUpperCase()}-framed (FPO)`}{' '}
                · 0x{stackFrame.totalFrameBytes.toString(16).toUpperCase()} B
              </dd>

              <dt className="text-slate-500 dark:text-slate-400">Local Slots</dt>
              <dd className="font-mono text-slate-700 dark:text-slate-300">
                {stackFrame.slots.filter((s) => s.category === 'local_var').length} locals ·{' '}
                {stackFrame.savedRegisters.length} saved
              </dd>

              {stackFrame.prologue && (
                <>
                  <dt className="text-slate-500 dark:text-slate-400">Prologue</dt>
                  <dd className="font-mono">
                    <button
                      type="button"
                      onClick={() => onJumpToVa(stackFrame.prologue!.startVa)}
                      className="text-sky-700 dark:text-sky-400 hover:underline"
                    >
                      {formatHexVa(stackFrame.prologue.startVa)}–
                      {formatHexVa(stackFrame.prologue.endVa)}
                    </button>{' '}
                    ({stackFrame.prologue.byteLength} B)
                  </dd>
                </>
              )}

              {stackFrame.epilogues.length > 0 && (
                <>
                  <dt className="text-slate-500 dark:text-slate-400">
                    Epilogue{stackFrame.epilogues.length > 1 ? 's' : ''}
                  </dt>
                  <dd className="font-mono">
                    <button
                      type="button"
                      onClick={() => onJumpToVa(stackFrame.epilogues[0].startVa)}
                      className="text-emerald-700 dark:text-emerald-400 hover:underline"
                    >
                      {formatHexVa(stackFrame.epilogues[0].startVa)}–
                      {formatHexVa(stackFrame.epilogues[0].endVa)}
                    </button>
                    {stackFrame.epilogues.length > 1
                      ? ` (+${stackFrame.epilogues.length - 1})`
                      : ` (${stackFrame.epilogues[0].byteLength} B)`}
                  </dd>
                </>
              )}

              {selectedInstruction &&
                stackFrame.instructionStates[selectedInstruction.va] && (
                  <>
                    <dt className="text-slate-500 dark:text-slate-400">Active SP Δ</dt>
                    <dd className="font-mono text-slate-800 dark:text-slate-200">
                      {stackFrame.stackPointerReg.toUpperCase()}{' '}
                      {formatSignedHexOffset(
                        stackFrame.instructionStates[selectedInstruction.va].spDelta
                      )}{' '}
                      ·{' '}
                      <span className="font-sans capitalize">
                        {stackFrame.instructionStates[selectedInstruction.va].phase}
                      </span>
                    </dd>
                  </>
                )}
            </dl>

            <button
              type="button"
              onClick={onToggleStackOverlay}
              aria-expanded={stackOverlayOpen}
              className="w-full px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131b28] text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-[#1a2436] transition-colors whitespace-nowrap"
            >
              {stackOverlayOpen
                ? 'Hide Stack Frame Overlay'
                : 'Inspect Stack Frame Overlay'}
            </button>
          </div>
        )}
      </section>

      {/* Control-Flow String Context */}
      <section
        data-testid="inspector-flow-strings"
        className="p-4 space-y-2.5"
      >
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Control-Flow String Context
          </h2>
          {flowStrings.length > 0 && (
            <span className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
              {flowStrings.length} resolved
            </span>
          )}
        </div>

        {flowStrings.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Direct literals, pointer slots, propagated call arguments, and branch-target string previews appear here while tracing control flow.
          </p>
        ) : (
          <div className="space-y-2.5">
            {flowStrings.map((clue, idx) => (
              <div
                key={`${clue.role}-${clue.stringVa}-${clue.sourceVa}-${idx}`}
                className="space-y-1 text-xs pb-2 border-b border-slate-200/70 dark:border-slate-800/70 last:border-b-0 last:pb-0"
              >
                <div className="flex items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                  <span className="font-medium text-slate-700 dark:text-slate-300">
                    {formatStringRoleLabel(clue.role, clue.slotLabel)}
                  </span>
                  <span>{clue.encoding.toUpperCase()}</span>
                </div>
                <div className="font-mono text-[11.5px] text-emerald-700 dark:text-emerald-400 break-words leading-snug">
                  &ldquo;{clue.text}&rdquo;
                </div>
                <div className="flex items-center gap-3 text-[11px] tabular-nums pt-0.5">
                  <button
                    type="button"
                    onClick={() => onJumpToVa(clue.stringVa)}
                    className="font-mono text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap"
                  >
                    Data {formatHexVa(clue.stringVa)}
                  </button>
                  {selectedInstruction && clue.sourceVa !== selectedInstruction.va && (
                    <>
                      <span aria-hidden="true" className="text-slate-400">·</span>
                      <button
                        type="button"
                        onClick={() => onJumpToVa(clue.sourceVa)}
                        className="font-mono text-slate-600 dark:text-slate-300 hover:underline whitespace-nowrap"
                      >
                        From {formatHexVa(clue.sourceVa)}
                      </button>
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Off-Thread Copy-on-Write Byte Patching & Hardened patch.cmd Export */}
      <section className="p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Copy-on-Write Patch
          </h2>
          {activePatchCount > 0 && (
            <button
              type="button"
              onClick={onRestorePatches}
              className="text-[11px] font-medium text-amber-700 dark:text-amber-400 hover:underline whitespace-nowrap shrink-0"
            >
              Restore ({activePatchCount} B)
            </button>
          )}
        </div>

        {selectedInstruction ? (
          <form onSubmit={handleApplyHexPatch} className="space-y-2.5">
            <label className="block">
              <span className="sr-only">Hex patch bytes</span>
              <input
                type="text"
                value={hexDraft}
                onChange={(e) => setHexDraft(e.target.value)}
                placeholder="90 90 90"
                className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md bg-white dark:bg-[#090c12] text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 focus:outline-none focus:border-sky-500"
              />
            </label>
            {patchError && (
              <p className="text-[11px] text-rose-600 dark:text-rose-400">
                {patchError}
              </p>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="submit"
                className="px-3 py-1.5 text-xs font-medium rounded-md bg-slate-900 dark:bg-sky-600 text-white hover:bg-slate-800 dark:hover:bg-sky-500 transition-colors whitespace-nowrap shrink-0"
              >
                Apply Bytes
              </button>
              <button
                type="button"
                onClick={handleNopInstruction}
                className="px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131b28] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#1a2436] transition-colors whitespace-nowrap shrink-0"
              >
                Fill NOPs ({selectedInstruction.length} B)
              </button>
            </div>
          </form>
        ) : (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Select an instruction to edit bytes in the worker image without blocking UI frames.
          </p>
        )}

        <div className="pt-1">
          <button
            type="button"
            disabled={activePatchCount === 0}
            onClick={onExportPatchCmd}
            className="w-full px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131b28] text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-[#1a2436] disabled:opacity-45 disabled:cursor-not-allowed transition-colors whitespace-nowrap"
          >
            {activePatchCount > 0
              ? `Export Patch .cmd (${activePatchCount} B)`
              : 'Export Patch .cmd (apply patch first)'}
          </button>
        </div>
      </section>

      {/* Live Virtualization & Worker Budget */}
      <section className="p-4 space-y-2.5">
        <h2 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
          Virtualization &amp; Worker Budget
        </h2>
        <dl className="grid grid-cols-[136px_1fr] gap-y-1.5 text-xs tabular-nums">
          <dt className="text-slate-500 dark:text-slate-400">Virtual Rows</dt>
          <dd className="text-right font-mono text-slate-900 dark:text-slate-100">
            {telemetry.totalVirtualRows.toLocaleString()}
          </dd>

          <dt className="text-slate-500 dark:text-slate-400">Mounted DOM Rows</dt>
          <dd className="text-right font-mono text-emerald-700 dark:text-emerald-400 font-semibold">
            {telemetry.renderedDomRows}
          </dd>

          <dt className="text-slate-500 dark:text-slate-400">LRU Decoded Cache</dt>
          <dd className="text-right font-mono text-slate-800 dark:text-slate-200">
            {telemetry.cachedPages} / {telemetry.maxCachedPages} ({retainedPageKb} KiB)
          </dd>

          <dt className="text-slate-500 dark:text-slate-400">Worker Image Buffer</dt>
          <dd className="text-right font-mono text-slate-800 dark:text-slate-200">
            {totalMb} MB
          </dd>

          <dt className="text-slate-500 dark:text-slate-400">Worker Parse Time</dt>
          <dd className="text-right font-mono text-slate-800 dark:text-slate-200">
            {telemetry.lastParseMs} ms
          </dd>

          <dt className="text-slate-500 dark:text-slate-400">Page Decode Time</dt>
          <dd className="text-right font-mono text-slate-800 dark:text-slate-200">
            {telemetry.lastPageDecodeMs} ms
          </dd>
        </dl>
      </section>
    </aside>
  );
};
