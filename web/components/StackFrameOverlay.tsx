import React, { useMemo, useState } from 'react';
import { formatSignedHexOffset } from '../engine/stackFrameAnalyzer';
import { formatHexVa } from '../engine/x86Decoder';
import type {
  FunctionBoundarySpan,
  StackFrameAnalysisResult,
  StackFrameSlot,
  StackSlotCategory,
} from '../types';

export interface StackFrameOverlayProps {
  analysis: StackFrameAnalysisResult | null;
  selectedVa: number | null;
  activeSlotId: string | null;
  activeBoundaryKey: string | null;
  onSelectSlot: (slot: StackFrameSlot | null) => void;
  onSelectBoundary: (boundary: FunctionBoundarySpan | null) => void;
  onNavigateToVa: (targetVa: number) => void;
  onClose: () => void;
}

type SlotFilterMode = 'all' | 'locals' | 'frame';

function categoryLabel(cat: StackSlotCategory): string {
  switch (cat) {
    case 'caller_arg':
      return 'Caller Arg';
    case 'return_addr':
      return 'Return RIP';
    case 'saved_reg':
      return 'Saved Reg';
    case 'local_var':
      return 'Local Var';
    case 'shadow_space':
      return 'Call Homing';
  }
}

function categoryAccentText(cat: StackSlotCategory): string {
  switch (cat) {
    case 'caller_arg':
      return 'text-violet-700 dark:text-violet-300';
    case 'return_addr':
      return 'text-rose-700 dark:text-rose-300';
    case 'saved_reg':
      return 'text-amber-700 dark:text-amber-300';
    case 'local_var':
      return 'text-sky-700 dark:text-sky-300';
    case 'shadow_space':
      return 'text-emerald-700 dark:text-emerald-300';
  }
}

function slotHeightClass(sizeBytes: number): string {
  if (sizeBytes >= 24) return 'py-2.5';
  if (sizeBytes >= 8) return 'py-1.5';
  return 'py-1';
}

export const StackFrameOverlay: React.FC<StackFrameOverlayProps> = ({
  analysis,
  selectedVa,
  activeSlotId,
  activeBoundaryKey,
  onSelectSlot,
  onSelectBoundary,
  onNavigateToVa,
  onClose,
}) => {
  const [filterMode, setFilterMode] = useState<SlotFilterMode>('all');
  const [refCycleMap, setRefCycleMap] = useState<Record<string, number>>({});

  const currentInsnState = useMemo(() => {
    if (!analysis || selectedVa === null) return null;
    return analysis.instructionStates[selectedVa] ?? null;
  }, [analysis, selectedVa]);

  const localSlotsCount = useMemo(() => {
    if (!analysis) return 0;
    return analysis.slots.filter((s) => s.category === 'local_var').length;
  }, [analysis]);

  const filteredSlots = useMemo(() => {
    if (!analysis) return [];
    if (filterMode === 'locals') {
      return analysis.slots.filter((s) => s.category === 'local_var');
    }
    if (filterMode === 'frame') {
      return analysis.slots.filter((s) => s.category !== 'local_var');
    }
    return analysis.slots;
  }, [analysis, filterMode]);

  if (!analysis) {
    return (
      <section
        aria-label="Stack frame visualization overlay"
        data-testid="stack-frame-overlay"
        className="w-full sm:w-[376px] max-h-full flex flex-col rounded-lg border border-slate-200 dark:border-slate-700 bg-white/98 dark:bg-[#0e141f]/98 text-slate-900 dark:text-slate-100 shadow-lg overflow-hidden"
      >
        <div className="flex items-center justify-between gap-3 px-3.5 py-2.5 border-b border-slate-200 dark:border-slate-800">
          <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Stack Frame Visualization
          </span>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close stack frame overlay"
            className="px-2 py-0.5 text-[11px] font-medium rounded border border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            Hide
          </button>
        </div>
        <div className="p-4 text-xs text-slate-500 dark:text-slate-400">
          Select an instruction inside an executable function to inspect its stack frame layout and prologue/epilogue boundaries.
        </div>
      </section>
    );
  }

  const handleSlotClick = (slot: StackFrameSlot) => {
    if (slot.refVas.length === 0) {
      onSelectSlot(activeSlotId === slot.id ? null : slot);
      return;
    }

    const prevIdx = refCycleMap[slot.id] ?? -1;
    const nextIdx =
      activeSlotId === slot.id ? (prevIdx + 1) % slot.refVas.length : 0;
    setRefCycleMap((prev) => ({ ...prev, [slot.id]: nextIdx }));
    onSelectBoundary(null);
    onSelectSlot(slot);
    onNavigateToVa(slot.refVas[nextIdx]);
  };

  const handleBoundaryClick = (boundary: FunctionBoundarySpan) => {
    const key = `${boundary.kind}-${boundary.index}`;
    if (activeBoundaryKey === key) {
      onSelectBoundary(null);
      onNavigateToVa(boundary.startVa);
    } else {
      onSelectSlot(null);
      onSelectBoundary(boundary);
      onNavigateToVa(boundary.startVa);
    }
  };

  return (
    <section
      aria-label={`Stack frame visualization for ${analysis.functionName}`}
      data-testid="stack-frame-overlay"
      className="w-full sm:w-[396px] max-h-full flex flex-col rounded-lg border border-slate-200 dark:border-slate-700 bg-white/98 dark:bg-[#0d131d]/98 text-slate-900 dark:text-slate-100 shadow-lg overflow-hidden"
    >
      {/* Overlay Header */}
      <div className="px-3.5 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/90 dark:bg-[#111826]">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                Stack Frame · {analysis.functionName}
              </h3>
            </div>
            <div className="mt-0.5 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              <span>
                {formatHexVa(analysis.functionVa)}–{formatHexVa(analysis.functionEndVa)}
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-sans">
                {analysis.hasFramePointer
                  ? `${analysis.framePointerReg.toUpperCase()}-framed`
                  : `${analysis.stackPointerReg.toUpperCase()}-framed (FPO)`}
              </span>
              <span aria-hidden="true">·</span>
              <span>Frame 0x{analysis.totalFrameBytes.toString(16).toUpperCase()} B</span>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close stack frame overlay"
            className="px-2 py-1 text-[11px] font-medium rounded border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            Hide
          </button>
        </div>

        {/* Live Selected Instruction SP Delta & ABI Alignment Bar */}
        <div className="mt-2 pt-2 border-t border-slate-200/80 dark:border-slate-800 flex flex-wrap items-center justify-between gap-x-2 gap-y-1 text-[11px] tabular-nums">
          <span
            className={
              analysis.abiAligned16
                ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                : 'text-amber-700 dark:text-amber-300 font-medium'
            }
          >
            {analysis.abiAlignmentNote}
          </span>
          {currentInsnState ? (
            <span className="font-mono text-slate-700 dark:text-slate-200">
              {analysis.stackPointerReg.toUpperCase()}{' '}
              {formatSignedHexOffset(currentInsnState.spDelta)} ·{' '}
              <span className="font-sans capitalize">{currentInsnState.phase}</span>
            </span>
          ) : (
            <span className="text-slate-500 dark:text-slate-400">
              Locals 0x{analysis.localAllocationBytes.toString(16).toUpperCase()} B
            </span>
          )}
        </div>
      </div>

      {/* Scrollable Overlay Body */}
      <div className="flex-1 min-h-0 overflow-y-auto p-3.5 space-y-3.5">
        {/* Prologue & Epilogue Boundary Controls */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
            <span className="font-semibold text-slate-800 dark:text-slate-200">
              Prologue &amp; Epilogue Boundaries
            </span>
            <span className="tabular-nums">
              {analysis.prologue ? 1 : 0} prologue · {analysis.epilogues.length}{' '}
              epilogue{analysis.epilogues.length === 1 ? '' : 's'}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-1.5">
            {analysis.prologue ? (
              <button
                type="button"
                data-testid="stack-prologue-jump"
                onClick={() => handleBoundaryClick(analysis.prologue!)}
                className={`w-full px-2.5 py-2 rounded-md border text-left transition-colors ${
                  activeBoundaryKey === 'prologue-0' ||
                  currentInsnState?.phase === 'prologue'
                    ? 'border-sky-500 bg-sky-500/10 dark:bg-sky-500/15'
                    : 'border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111722] hover:bg-slate-100 dark:hover:bg-[#161f2e]'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-sky-700 dark:text-sky-300">
                    Prologue ({analysis.prologue.instructionCount} insns ·{' '}
                    {analysis.prologue.byteLength} B)
                  </span>
                  <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300 tabular-nums">
                    {formatHexVa(analysis.prologue.startVa)}–
                    {formatHexVa(analysis.prologue.endVa)}
                  </span>
                </div>
                <div className="mt-0.5 text-[11px] font-mono text-slate-600 dark:text-slate-400 truncate">
                  {analysis.prologue.summaryText}
                </div>
              </button>
            ) : (
              <div className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 dark:text-slate-400">
                Frameless leaf entry (no stack-allocating prologue)
              </div>
            )}

            {analysis.epilogues.map((epi) => {
              const key = `epilogue-${epi.index}`;
              const isSelectedInEpi =
                selectedVa !== null && epi.instructionVas.includes(selectedVa);
              return (
                <button
                  key={key}
                  type="button"
                  data-testid={`stack-epilogue-jump-${epi.index}`}
                  onClick={() => handleBoundaryClick(epi)}
                  className={`w-full px-2.5 py-2 rounded-md border text-left transition-colors ${
                    activeBoundaryKey === key || isSelectedInEpi
                      ? 'border-emerald-500 bg-emerald-500/10 dark:bg-emerald-500/15'
                      : 'border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111722] hover:bg-slate-100 dark:hover:bg-[#161f2e]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-emerald-700 dark:text-emerald-300">
                      Epilogue{analysis.epilogues.length > 1 ? ` #${epi.index + 1}` : ''}{' '}
                      ({epi.instructionCount} insns · {epi.byteLength} B)
                    </span>
                    <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300 tabular-nums">
                      {formatHexVa(epi.startVa)}–{formatHexVa(epi.endVa)}
                    </span>
                  </div>
                  <div className="mt-0.5 text-[11px] font-mono text-slate-600 dark:text-slate-400 truncate">
                    {epi.summaryText}
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Stack Memory Diagram Controls & Segmented Filter */}
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-slate-800 dark:text-slate-200 whitespace-nowrap">
              Stack Layout (High → Low)
            </span>

            <div className="flex items-center gap-0.5 p-0.5 rounded bg-slate-100 dark:bg-[#141c2a]">
              <button
                type="button"
                onClick={() => setFilterMode('all')}
                className={`px-2 py-0.5 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
                  filterMode === 'all'
                    ? 'bg-white dark:bg-[#1f2b40] text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                All ({analysis.slots.length})
              </button>
              <button
                type="button"
                onClick={() => setFilterMode('locals')}
                className={`px-2 py-0.5 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
                  filterMode === 'locals'
                    ? 'bg-white dark:bg-[#1f2b40] text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Locals ({localSlotsCount})
              </button>
              <button
                type="button"
                onClick={() => setFilterMode('frame')}
                className={`px-2 py-0.5 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
                  filterMode === 'frame'
                    ? 'bg-white dark:bg-[#1f2b40] text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Frame
              </button>
            </div>
          </div>

          <div className="flex items-center justify-between text-[10.5px] text-slate-400 dark:text-slate-500 font-mono px-1">
            <span>↑ Higher Stack Addresses (Caller Frame)</span>
            <span>Click slot to jump refs</span>
          </div>

          {/* Interactive Memory Stack Diagram */}
          <div
            role="list"
            aria-label="Stack frame memory slots"
            className="rounded-md border border-slate-200 dark:border-slate-800 divide-y divide-slate-200/80 dark:divide-slate-800/90 overflow-hidden"
          >
            {filteredSlots.length === 0 ? (
              <div className="p-3 text-xs text-slate-500 dark:text-slate-400">
                No explicit local variable memory slots detected in this filter view.
              </div>
            ) : (
              filteredSlots.map((slot) => {
                const isSlotSelected = activeSlotId === slot.id;
                const isTouchedBySelectedInsn =
                  currentInsnState?.slotIds.includes(slot.id) ?? false;
                const isRbpAnchor =
                  analysis.hasFramePointer && slot.frameRegOffset === 0;
                const isRspAnchor = slot.stackRegOffset === 0;

                return (
                  <button
                    key={slot.id}
                    type="button"
                    role="listitem"
                    data-testid={`stack-slot-${slot.label}`}
                    onClick={() => handleSlotClick(slot)}
                    className={`w-full px-2.5 ${slotHeightClass(
                      slot.sizeBytes
                    )} text-left transition-colors block ${
                      isSlotSelected
                        ? 'bg-sky-500/15 dark:bg-sky-500/20'
                        : isTouchedBySelectedInsn
                          ? 'bg-amber-500/10 dark:bg-amber-500/15'
                          : 'bg-white dark:bg-[#0f1520] hover:bg-slate-50 dark:hover:bg-[#151e2d]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 font-mono text-[11.5px] tabular-nums">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span
                          className={`font-semibold truncate ${categoryAccentText(
                            slot.category
                          )}`}
                        >
                          {slot.primaryExpr}
                        </span>
                        <span className="text-slate-800 dark:text-slate-100 font-medium truncate">
                          {slot.label}
                        </span>
                      </div>

                      <div className="flex items-center gap-1.5 text-[10.5px] text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
                        <span>{slot.secondaryExpr}</span>
                        <span aria-hidden="true">·</span>
                        <span>{slot.sizeBytes}B</span>
                        {slot.access !== 'implicit' && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-semibold text-slate-700 dark:text-slate-300">
                              {slot.access}
                            </span>
                          </>
                        )}
                      </div>
                    </div>

                    <div className="mt-0.5 flex items-center justify-between gap-2 text-[11px]">
                      <div className="text-slate-500 dark:text-slate-400 truncate">
                        <span>{categoryLabel(slot.category)}</span>
                        {slot.hint && (
                          <>
                            <span aria-hidden="true"> · </span>
                            <span className="text-slate-700 dark:text-slate-300">
                              {slot.hint}
                            </span>
                          </>
                        )}
                      </div>

                      <div className="flex items-center gap-1.5 font-mono text-[10.5px] tabular-nums whitespace-nowrap shrink-0">
                        {isRbpAnchor && (
                          <span className="text-amber-700 dark:text-amber-300 font-semibold">
                            ← {analysis.framePointerReg.toUpperCase()}
                          </span>
                        )}
                        {isRspAnchor && (
                          <span className="text-emerald-700 dark:text-emerald-400 font-semibold">
                            ← {analysis.stackPointerReg.toUpperCase()}
                          </span>
                        )}
                        {slot.refVas.length > 0 && (
                          <span className="text-sky-700 dark:text-sky-400">
                            {slot.refVas.length} ref
                            {slot.refVas.length === 1 ? '' : 's'}
                          </span>
                        )}
                      </div>
                    </div>
                  </button>
                );
              })
            )}
          </div>

          <div className="flex items-center justify-between text-[10.5px] text-slate-400 dark:text-slate-500 font-mono px-1">
            <span>↓ Lower Stack Addresses (Top of Stack / Active {analysis.stackPointerReg.toUpperCase()})</span>
            {(activeSlotId || activeBoundaryKey) && (
              <button
                type="button"
                onClick={() => {
                  onSelectSlot(null);
                  onSelectBoundary(null);
                }}
                className="font-sans text-sky-700 dark:text-sky-400 hover:underline"
              >
                Clear highlight
              </button>
            )}
          </div>
        </div>
      </div>
    </section>
  );
};
