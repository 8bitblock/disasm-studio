import React, { useState } from 'react';
import { ArrowDownUp, CheckCircle2, CornerDownRight, Layers, ShieldAlert, X } from 'lucide-react';
import type { StackFrameAnalysis, StackSlotItem } from '../types';

interface StackFrameOverlayProps {
  analysis: StackFrameAnalysis | null;
  selectedVa: number;
  onJumpToVa: (va: number) => void;
  onClose: () => void;
}

export const StackFrameOverlay: React.FC<StackFrameOverlayProps> = ({
  analysis,
  selectedVa,
  onJumpToVa,
  onClose,
}) => {
  const [refCycleMap, setRefCycleMap] = useState<Record<string, number>>({});

  if (!analysis) {
    return (
      <section
        aria-label="Stack Frame Overlay"
        className="border-b border-[var(--ds-border)] bg-[var(--ds-panel)] px-3 py-2 text-xs text-[var(--ds-muted)]"
      >
        Analyzing function prologue, epilogues, and stack layout...
      </section>
    );
  }

  const handleSlotClick = (slot: StackSlotItem) => {
    if (slot.refVas.length === 0) return;
    const key = `${slot.role}:${slot.displayOffset}`;
    const idx = (refCycleMap[key] ?? 0) % slot.refVas.length;
    onJumpToVa(slot.refVas[idx]);
    setRefCycleMap((prev) => ({ ...prev, [key]: idx + 1 }));
  };

  const roleBadgeClass = (role: StackSlotItem['role']): string => {
    switch (role) {
      case 'return_addr':
        return 'border-[var(--ds-bad)] text-[var(--ds-bad)]';
      case 'saved_reg':
        return 'border-[var(--ds-jump)] text-[var(--ds-jump)]';
      case 'shadow_space':
        return 'border-[var(--ds-warn)] text-[var(--ds-warn)]';
      case 'caller_arg':
        return 'border-[var(--ds-call)] text-[var(--ds-call)]';
      default:
        return 'border-[var(--ds-good)] text-[var(--ds-good)]';
    }
  };

  return (
    <section
      aria-label="Function Stack Frame Analysis"
      className="border-b border-[var(--ds-border)] bg-[var(--ds-panel)] px-3 py-2.5 text-xs"
    >
      {/* Header Row: Function Identity, Frame Pointer, Prologue/Epilogue Jump Actions, 16B ABI Status */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ds-border)] pb-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--ds-text)]">
            <Layers className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
            <span>Stack Frame:</span>
            <span className="font-mono text-[var(--ds-accent)]">{analysis.functionName}</span>
          </span>

          <span className="font-mono text-[11px] text-[var(--ds-muted)] tabular-nums">
            ·{' '}
            {analysis.usesFramePointer
              ? `${analysis.framePointer.toUpperCase()}-framed`
              : `FPO (${analysis.framePointer.toUpperCase()}-relative)`}{' '}
            · 0x{analysis.totalFrameBytes.toString(16)} ({analysis.totalFrameBytes} B)
          </span>

          {analysis.prologueSpan && (
            <button
              type="button"
              onClick={() => onJumpToVa(analysis.prologueSpan!.startVa)}
              className="inline-flex items-center gap-1 rounded-sm border border-[var(--ds-good)] bg-[var(--ds-bg1)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ds-good)] tabular-nums hover:bg-[var(--ds-bg2)]"
              title="Jump to function prologue start"
            >
              <span>PRO</span>
              <span>
                0x{analysis.prologueSpan.startVa.toString(16)}..0x
                {analysis.prologueSpan.endVa.toString(16)}
              </span>
            </button>
          )}

          {analysis.epilogueSpans.map((epi, idx) => (
            <button
              key={epi.startVa}
              type="button"
              onClick={() => onJumpToVa(epi.startVa)}
              className="inline-flex items-center gap-1 rounded-sm border border-[var(--ds-warn)] bg-[var(--ds-bg1)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ds-warn)] tabular-nums hover:bg-[var(--ds-bg2)]"
              title={`Jump to epilogue #${idx + 1}`}
            >
              <span>EPI#{idx + 1}</span>
              <span>0x{epi.startVa.toString(16)}</span>
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <span
            title={analysis.alignmentNote}
            className={`inline-flex items-center gap-1 font-mono text-[11px] font-medium tabular-nums ${
              analysis.abiAligned16 ? 'text-[var(--ds-good)]' : 'text-[var(--ds-bad)]'
            }`}
          >
            {analysis.abiAligned16 ? (
              <CheckCircle2 className="h-3 w-3" />
            ) : (
              <ShieldAlert className="h-3 w-3" />
            )}
            <span>{analysis.abiAligned16 ? '16B ABI Aligned' : 'ABI Misaligned'}</span>
          </span>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close stack frame overlay"
            className="rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] p-1 text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* Two-Column Diagnostic Grid: High->Low Memory Slot Diagram + Per-Instruction SP Delta Trace */}
      <div className="mt-2 grid grid-cols-1 gap-2.5 lg:grid-cols-12">
        {/* High-to-Low Address Stack Layout */}
        <div className="lg:col-span-7">
          <div className="mb-1 flex items-center justify-between text-[11px] text-[var(--ds-muted)]">
            <span className="inline-flex items-center gap-1 font-medium">
              <ArrowDownUp className="h-3 w-3 text-[var(--ds-accent)]" />
              <span>Memory Diagram (High Addr → Low Addr)</span>
            </span>
            <span className="font-mono text-[10px]">Click slot to jump to instruction ref</span>
          </div>

          <div className="max-h-40 overflow-y-auto rounded-sm border border-[var(--ds-border)] bg-[var(--ds-code)] divide-y divide-[var(--ds-border)]">
            {analysis.slotsHighToLow.map((slot, i) => (
              <button
                key={`${slot.displayOffset}-${slot.role}-${i}`}
                type="button"
                disabled={slot.refVas.length === 0}
                onClick={() => handleSlotClick(slot)}
                className="flex w-full items-center justify-between gap-2 px-2 py-1 text-left font-mono text-[11px] tabular-nums hover:bg-[var(--ds-bg2)] disabled:cursor-default disabled:hover:bg-transparent"
              >
                <div className="flex min-w-0 items-center gap-2">
                  <span className="w-36 shrink-0 truncate text-[var(--ds-accent)]">
                    {slot.displayOffset}
                  </span>
                  <span
                    className={`shrink-0 rounded-sm border px-1 py-0 text-[10px] uppercase ${roleBadgeClass(
                      slot.role
                    )}`}
                  >
                    {slot.size}B
                  </span>
                  <span className="truncate font-sans text-[var(--ds-text)]">{slot.label}</span>
                  {slot.hint && (
                    <span className="truncate text-[var(--ds-str)]">{slot.hint}</span>
                  )}
                </div>

                {slot.refVas.length > 0 && (
                  <span className="inline-flex shrink-0 items-center gap-0.5 text-[10px] text-[var(--ds-muted)]">
                    <CornerDownRight className="h-2.5 w-2.5" />
                    0x{slot.refVas[0].toString(16)}
                    {slot.refVas.length > 1 ? ` (+${slot.refVas.length - 1})` : ''}
                  </span>
                )}
              </button>
            ))}
          </div>
        </div>

        {/* Per-Instruction SP Delta Trace */}
        <div className="lg:col-span-5">
          <div className="mb-1 flex items-center justify-between text-[11px] text-[var(--ds-muted)]">
            <span className="font-medium">Per-Instruction SP Δ Trace</span>
            <span className="truncate font-mono text-[10px]">{analysis.alignmentNote}</span>
          </div>

          <div className="max-h-40 overflow-y-auto rounded-sm border border-[var(--ds-border)] bg-[var(--ds-code)] divide-y divide-[var(--ds-border)]">
            {analysis.spTrace.map((row) => {
              const isSelected = row.va === selectedVa;
              return (
                <button
                  key={row.va}
                  type="button"
                  onClick={() => onJumpToVa(row.va)}
                  className={`flex w-full items-center justify-between gap-2 px-2 py-0.5 text-left font-mono text-[11px] tabular-nums hover:bg-[var(--ds-bg2)] ${
                    isSelected ? 'bg-[var(--ds-selection)]' : ''
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span className="text-[var(--ds-muted)]">0x{row.va.toString(16)}</span>
                    {row.phase !== 'body' && (
                      <span
                        className={`rounded-sm border px-1 text-[9px] uppercase ${
                          row.phase === 'prologue'
                            ? 'border-[var(--ds-good)] text-[var(--ds-good)]'
                            : 'border-[var(--ds-warn)] text-[var(--ds-warn)]'
                        }`}
                      >
                        {row.phase === 'prologue' ? 'PRO' : 'EPI'}
                      </span>
                    )}
                    <span className="truncate text-[var(--ds-text)]">{row.text}</span>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <span
                      className={
                        row.spDelta < 0
                          ? 'text-[var(--ds-call)]'
                          : row.spDelta > 0
                            ? 'text-[var(--ds-warn)]'
                            : 'text-[var(--ds-faint)]'
                      }
                    >
                      {row.spDelta === 0
                        ? 'Δ0'
                        : row.spDelta > 0
                          ? `+0x${row.spDelta.toString(16)}`
                          : `-0x${Math.abs(row.spDelta).toString(16)}`}
                    </span>
                    <span className="w-14 text-right text-[var(--ds-muted)]">
                      {row.cumulativeSp >= 0
                        ? `+0x${row.cumulativeSp.toString(16)}`
                        : `-0x${Math.abs(row.cumulativeSp).toString(16)}`}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
};
