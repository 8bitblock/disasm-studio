import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  computeVirtualScrollMetrics,
  firstRowToScrollTop,
  scrollTopToFirstRow,
  type VisibleDisassemblyItem,
} from '../engine/virtualTopology';
import { formatHexVa } from '../engine/x86Decoder';
import type {
  DecodedInstructionRow,
  FunctionBoundarySpan,
  ParsedBinarySummary,
  RowDensity,
  StackFrameAnalysisResult,
  StackFrameSlot,
} from '../types';
import { DisassemblyMinimapOverlay } from './DisassemblyMinimapOverlay';
import { StackFrameOverlay } from './StackFrameOverlay';

export interface VirtualizedDisassemblyViewProps {
  summary: ParsedBinarySummary | null;
  totalRows: number;
  density: RowDensity;
  firstVirtualRow: number;
  onFirstVirtualRowChange: (nextFirstRow: number) => void;
  querySlice: (
    startRow: number,
    count: number
  ) => {
    items: VisibleDisassemblyItem[];
    missingPages: number[];
  };
  locateAddress: (va: number) => {
    pageIndex: number;
    virtualRow: number;
    exact: boolean;
  } | null;
  getPageStartRow: (pageIndex: number) => number;
  getPageWeight: (pageIndex: number) => number;
  onRequestMissingPages: (pageIndices: number[]) => void;
  selectedVa: number | null;
  onSelectInstruction: (row: DecodedInstructionRow) => void;
  onNavigateToVa: (targetVa: number) => void;
  breakpoints: Set<number>;
  onToggleBreakpoint: (va: number) => void;
  onRenderedRowCountChange?: (count: number) => void;
  topologyVersion: number;
  stackFrame: StackFrameAnalysisResult | null;
  stackOverlayOpen: boolean;
  onToggleStackOverlay: () => void;
  activeStackSlotId: string | null;
  activeBoundaryKey: string | null;
  onSelectStackSlot: (slot: StackFrameSlot | null) => void;
  onSelectBoundary: (boundary: FunctionBoundarySpan | null) => void;
}

const OVERSCAN_ROWS = 8;

export const VirtualizedDisassemblyView: React.FC<
  VirtualizedDisassemblyViewProps
> = ({
  summary,
  totalRows,
  density,
  firstVirtualRow,
  onFirstVirtualRowChange,
  querySlice,
  locateAddress,
  getPageStartRow,
  getPageWeight,
  onRequestMissingPages,
  selectedVa,
  onSelectInstruction,
  onNavigateToVa,
  breakpoints,
  onToggleBreakpoint,
  onRenderedRowCountChange,
  topologyVersion,
  stackFrame,
  stackOverlayOpen,
  onToggleStackOverlay,
  activeStackSlotId,
  activeBoundaryKey,
  onSelectStackSlot,
  onSelectBoundary,
}) => {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const trackRef = useRef<HTMLDivElement | null>(null);
  const windowRef = useRef<HTMLDivElement | null>(null);
  const syncingScrollRef = useRef(false);
  const [viewportHeight, setViewportHeight] = useState(640);
  const [mobileMinimapOpen, setMobileMinimapOpen] = useState(false);

  const rowHeightPx = density === 'compact' ? 24 : 30;
  const rowHeightClass = density === 'compact' ? 'h-6' : 'h-[30px]';

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const updateSize = () => {
      const h = el.clientHeight;
      if (h > 0) setViewportHeight(h);
    };
    updateSize();
    const ro = new ResizeObserver(updateSize);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const metrics = useMemo(
    () => computeVirtualScrollMetrics(totalRows, rowHeightPx, viewportHeight),
    [totalRows, rowHeightPx, viewportHeight]
  );

  // Sync external jumps (Go to VA, Function click, Minimap scrub, Back/Forward) to DOM scrollTop
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const desiredTop = firstRowToScrollTop(firstVirtualRow, metrics);
    if (Math.abs(el.scrollTop - desiredTop) > 1.5) {
      syncingScrollRef.current = true;
      el.scrollTop = desiredTop;
      requestAnimationFrame(() => {
        syncingScrollRef.current = false;
      });
    }
  }, [firstVirtualRow, metrics]);

  const visibleRowsNoOverscan = Math.max(
    1,
    Math.ceil(viewportHeight / rowHeightPx)
  );
  const visibleCount = visibleRowsNoOverscan + OVERSCAN_ROWS * 2;
  const sliceStartRow = Math.max(0, firstVirtualRow - OVERSCAN_ROWS);

  const { items, missingPages } = useMemo(
    () => querySlice(sliceStartRow, visibleCount),
    // topologyVersion forces re-slice when worker pages arrive
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [querySlice, sliceStartRow, visibleCount, topologyVersion]
  );

  useEffect(() => {
    if (missingPages.length > 0) {
      onRequestMissingPages(missingPages);
    }
  }, [missingPages, onRequestMissingPages]);

  useEffect(() => {
    onRenderedRowCountChange?.(items.length);
  }, [items.length, onRenderedRowCountChange]);

  const activeBoundaryVas = useMemo(() => {
    if (!stackFrame || !activeBoundaryKey) return null;
    if (activeBoundaryKey === 'prologue-0' && stackFrame.prologue) {
      return new Set(stackFrame.prologue.instructionVas);
    }
    for (const epi of stackFrame.epilogues) {
      if (`epilogue-${epi.index}` === activeBoundaryKey) {
        return new Set(epi.instructionVas);
      }
    }
    return null;
  }, [stackFrame, activeBoundaryKey]);

  const handleScroll = useCallback(
    (e: React.UIEvent<HTMLDivElement>) => {
      if (syncingScrollRef.current) return;
      const top = e.currentTarget.scrollTop;
      const { firstRow } = scrollTopToFirstRow(top, metrics);
      if (firstRow !== firstVirtualRow) {
        onFirstVirtualRowChange(firstRow);
      }
    },
    [metrics, firstVirtualRow, onFirstVirtualRowChange]
  );

  // When scaleFactor > 1 (e.g. 32 MB / 64 MB unpacked binary with 8M-17M instructions),
  // native pixel wheel delta would jump thousands of rows per notch. Intercept wheel
  // to step smoothly by exact instruction rows while keeping scrollbar thumb 100% draggable!
  const handleWheel = useCallback(
    (e: React.WheelEvent<HTMLDivElement>) => {
      if (metrics.scaleFactor <= 1.05) return;
      e.preventDefault();
      const rowDelta =
        e.deltaMode === 1
          ? Math.round(e.deltaY * 3)
          : Math.round(e.deltaY / rowHeightPx) || (e.deltaY > 0 ? 1 : -1);
      const maxFirst = Math.max(
        0,
        totalRows - Math.floor(viewportHeight / rowHeightPx)
      );
      const next = Math.max(0, Math.min(maxFirst, firstVirtualRow + rowDelta));
      if (next !== firstVirtualRow) {
        onFirstVirtualRowChange(next);
      }
    },
    [
      metrics.scaleFactor,
      rowHeightPx,
      totalRows,
      viewportHeight,
      firstVirtualRow,
      onFirstVirtualRowChange,
    ]
  );

  const handleKeyDown = useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      const pageRows = Math.max(1, Math.floor(viewportHeight / rowHeightPx) - 2);
      const maxFirst = Math.max(0, totalRows - pageRows);

      if (e.key === 'ArrowDown') {
        e.preventDefault();
        onFirstVirtualRowChange(Math.min(maxFirst, firstVirtualRow + 1));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        onFirstVirtualRowChange(Math.max(0, firstVirtualRow - 1));
      } else if (e.key === 'PageDown') {
        e.preventDefault();
        onFirstVirtualRowChange(Math.min(maxFirst, firstVirtualRow + pageRows));
      } else if (e.key === 'PageUp') {
        e.preventDefault();
        onFirstVirtualRowChange(Math.max(0, firstVirtualRow - pageRows));
      } else if (e.key === 'Home') {
        e.preventDefault();
        onFirstVirtualRowChange(0);
      } else if (e.key === 'End') {
        e.preventDefault();
        onFirstVirtualRowChange(maxFirst);
      } else if (e.key === 'F2' && selectedVa !== null) {
        e.preventDefault();
        onToggleBreakpoint(selectedVa);
      } else if (e.key === 'Enter' && selectedVa !== null) {
        const hit = items.find((it) => it.instruction?.va === selectedVa);
        if (hit?.instruction?.targetVa) {
          e.preventDefault();
          onNavigateToVa(hit.instruction.targetVa);
        }
      }
    },
    [
      viewportHeight,
      rowHeightPx,
      totalRows,
      firstVirtualRow,
      onFirstVirtualRowChange,
      selectedVa,
      items,
      onNavigateToVa,
      onToggleBreakpoint,
    ]
  );

  // Position the rendered window inside the virtual scroll track
  const windowOffsetTopPx = useMemo(() => {
    if (metrics.unscaledHeightPx <= metrics.scrollTrackHeightPx) {
      return sliceStartRow * rowHeightPx;
    }
    const baseTop = firstRowToScrollTop(firstVirtualRow, metrics);
    const overscanDeltaPx = (firstVirtualRow - sliceStartRow) * rowHeightPx;
    return Math.max(0, baseTop - overscanDeltaPx);
  }, [metrics, sliceStartRow, rowHeightPx, firstVirtualRow]);

  React.useLayoutEffect(() => {
    if (trackRef.current) {
      trackRef.current.style.height = `${Math.max(viewportHeight, metrics.scrollTrackHeightPx)}px`;
    }
    if (windowRef.current) {
      windowRef.current.style.transform = `translate3d(0, ${windowOffsetTopPx}px, 0)`;
    }
  }, [viewportHeight, metrics.scrollTrackHeightPx, windowOffsetTopPx]);

  const mnemonicColorClass = (row: DecodedInstructionRow): string => {
    switch (row.flow) {
      case 'call':
        return 'text-sky-700 dark:text-sky-400 font-semibold';
      case 'cond_jump':
        return 'text-amber-700 dark:text-amber-300 font-semibold';
      case 'jump':
        return 'text-violet-700 dark:text-violet-400 font-semibold';
      case 'ret':
      case 'trap':
        return 'text-rose-700 dark:text-rose-400 font-semibold';
      case 'syscall':
        return 'text-emerald-700 dark:text-emerald-400 font-semibold';
      default:
        return 'text-slate-900 dark:text-slate-100 font-medium';
    }
  };

  const rowGridCols =
    'grid grid-cols-[44px_118px_66px_minmax(0,1fr)] sm:grid-cols-[50px_128px_128px_72px_minmax(0,1fr)] lg:grid-cols-[48px_126px_126px_70px_minmax(135px,195px)_minmax(0,1fr)]';

  return (
    <div className="flex h-full min-h-0 bg-white dark:bg-[#090c12] relative overflow-hidden">
      {/* Left Main Listing Column */}
      <div className="flex flex-col flex-1 min-w-0 min-h-0 h-full relative overflow-hidden">
        {/* Column Header */}
        <div
          className={`${rowGridCols} gap-x-2 items-center px-3 h-8 text-[11px] font-medium text-slate-500 dark:text-slate-400 bg-slate-100/90 dark:bg-[#0c1017] border-b border-slate-200 dark:border-slate-800 select-none shrink-0`}
          role="row"
        >
          <span>BP</span>
          <span>Address</span>
          <span className="hidden sm:inline">Bytes</span>
          <span>Mnemonic</span>
          <div className="flex items-center justify-between gap-1.5 min-w-0">
            <span>Operands</span>
            <div className="flex items-center gap-1 lg:hidden">
              <button
                type="button"
                onClick={onToggleStackOverlay}
                aria-expanded={stackOverlayOpen}
                className={`px-1.5 py-0.5 rounded text-[10px] font-medium border transition-colors whitespace-nowrap shrink-0 ${
                  stackOverlayOpen
                    ? 'border-sky-500 bg-sky-500/15 text-sky-700 dark:text-sky-300'
                    : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-200/60 dark:hover:bg-slate-800'
                }`}
              >
                {stackOverlayOpen ? 'Hide Frame' : 'Stack Frame'}
              </button>
              <button
                type="button"
                onClick={() => setMobileMinimapOpen((v) => !v)}
                aria-expanded={mobileMinimapOpen}
                className="sm:hidden px-1.5 py-0.5 rounded text-[10px] font-medium border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 whitespace-nowrap shrink-0"
              >
                {mobileMinimapOpen ? 'Hide Map' : 'Minimap'}
              </button>
            </div>
          </div>
          <div className="hidden lg:flex items-center justify-between gap-2 min-w-0">
            <span className="truncate">Control-Flow &amp; Strings</span>
            <button
              type="button"
              data-testid="toggle-stack-frame-overlay"
              onClick={onToggleStackOverlay}
              aria-expanded={stackOverlayOpen}
              aria-label={
                stackOverlayOpen
                  ? 'Hide stack frame visualization overlay'
                  : stackFrame
                    ? `Show stack frame overlay for ${stackFrame.functionName}`
                    : 'Show stack frame visualization overlay'
              }
              title={
                stackFrame
                  ? `Stack frame visualization (${stackFrame.functionName})`
                  : 'Stack frame visualization'
              }
              className={`px-2 py-0.5 rounded text-[11px] font-medium border transition-colors whitespace-nowrap shrink-0 ${
                stackOverlayOpen
                  ? 'border-sky-500 bg-sky-500/15 text-sky-800 dark:text-sky-300'
                  : 'border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131a26] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#192334]'
              }`}
            >
              {stackOverlayOpen ? 'Hide Frame' : 'Stack Frame'}
            </button>
          </div>
        </div>

        {/* Interactive Floating Stack Frame Visualization Overlay */}
        {stackOverlayOpen && (
          <div className="absolute top-9 bottom-3 right-2 sm:right-3 left-2 sm:left-auto z-20 flex justify-end items-start pointer-events-none">
            <div className="pointer-events-auto max-h-full flex">
              <StackFrameOverlay
                analysis={stackFrame}
                selectedVa={selectedVa}
                activeSlotId={activeStackSlotId}
                activeBoundaryKey={activeBoundaryKey}
                onSelectSlot={onSelectStackSlot}
                onSelectBoundary={onSelectBoundary}
                onNavigateToVa={onNavigateToVa}
                onClose={onToggleStackOverlay}
              />
            </div>
          </div>
        )}

        {/* Virtualized Scroll Viewport */}
        <div
          ref={scrollRef}
          tabIndex={0}
          role="grid"
          aria-label="Virtualized disassembly display list"
          aria-rowcount={totalRows}
          data-testid="virtual-disassembly-viewport"
          onScroll={handleScroll}
          onWheel={handleWheel}
          onKeyDown={handleKeyDown}
          className="relative flex-1 min-h-0 overflow-y-auto overflow-x-hidden sm:overflow-x-auto focus:outline-none focus-visible:ring-1 focus-visible:ring-sky-500 font-mono text-[12px] sm:text-[12.5px] tabular-nums"
        >
          {totalRows === 0 ? (
            <div className="flex items-center justify-center h-full text-sm text-slate-500 dark:text-slate-400 p-6">
              No executable instructions mapped in this binary image.
            </div>
          ) : (
            <div
              ref={trackRef}
              className="relative w-full min-w-0 sm:min-w-[600px]"
            >
              <div
                ref={windowRef}
                className="absolute inset-x-0 top-0 will-change-transform"
              >
                {items.map((item) => {
                  const insn = item.instruction;
                  if (!insn) {
                    const approxVa =
                      item.page.startVa + item.rowOffsetInPage * 4;
                    return (
                      <div
                        key={`pending-${item.pageIndex}-${item.rowOffsetInPage}`}
                        role="row"
                        aria-rowindex={item.virtualRowIndex + 1}
                        className={`${rowHeightClass} ${rowGridCols} gap-x-2 items-center px-3 border-b border-slate-100 dark:border-slate-900/70 text-slate-400 dark:text-slate-600`}
                      >
                        <span>·</span>
                        <span className="truncate">{formatHexVa(approxVa)}</span>
                        <span className="hidden sm:inline">.. .. .. ..</span>
                        <span className="truncate">decoding</span>
                        <span className="truncate">worker page #{item.pageIndex}</span>
                        <span className="hidden lg:inline truncate">{item.page.sectionName}</span>
                      </div>
                    );
                  }

                  const isSelected = selectedVa === insn.va;
                  const hasBp = breakpoints.has(insn.va);
                  const frameState = stackFrame?.instructionStates[insn.va] ?? null;
                  const isSlotRefHighlight =
                    activeStackSlotId !== null &&
                    (frameState?.slotIds.includes(activeStackSlotId) ?? false);
                  const isBoundaryHighlight =
                    activeBoundaryVas !== null && activeBoundaryVas.has(insn.va);

                  const flowGlyph =
                    insn.flow === 'call'
                      ? '→'
                      : insn.flow === 'cond_jump' || insn.flow === 'jump'
                        ? insn.targetVa !== null && insn.targetVa < insn.va
                          ? '↑'
                          : '↓'
                        : insn.flow === 'ret'
                          ? '⇤'
                          : '';

                  const boundaryTag =
                    frameState?.phase === 'prologue'
                      ? 'PRO'
                      : frameState?.phase === 'epilogue'
                        ? 'EPI'
                        : null;

                  const annotationDisplay = insn.patched
                    ? `; patched${insn.annotation ? ` · ${insn.annotation}` : ''}`
                    : insn.annotation
                      ? `; ${insn.annotation}`
                      : '';

                  return (
                    <div
                      key={`insn-${insn.va}`}
                      role="row"
                      aria-rowindex={item.virtualRowIndex + 1}
                      aria-selected={isSelected}
                      onClick={() => onSelectInstruction(insn)}
                      onDoubleClick={() => {
                        if (insn.targetVa !== null) {
                          onNavigateToVa(insn.targetVa);
                        }
                      }}
                      className={`${rowHeightClass} ${rowGridCols} gap-x-2 items-center px-3 border-b transition-colors cursor-pointer select-text ${
                        isSelected
                          ? 'bg-sky-500/15 dark:bg-sky-500/20 border-sky-500/30'
                          : isSlotRefHighlight
                            ? 'bg-amber-500/15 dark:bg-amber-500/20 border-amber-500/30'
                            : isBoundaryHighlight
                              ? frameState?.phase === 'prologue'
                                ? 'bg-sky-500/10 dark:bg-sky-500/12 border-sky-500/25'
                                : 'bg-emerald-500/10 dark:bg-emerald-500/12 border-emerald-500/25'
                              : insn.functionHeader
                                ? 'bg-slate-100/75 dark:bg-[#111722] border-slate-200/80 dark:border-slate-800/80 hover:bg-slate-200/60 dark:hover:bg-[#161e2c]'
                                : 'border-slate-100 dark:border-slate-900/60 hover:bg-slate-50 dark:hover:bg-[#0f141e]'
                      }`}
                    >
                      {/* Column 1: Breakpoint toggle + control-flow direction */}
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          aria-label={
                            hasBp
                              ? `Clear breakpoint at ${formatHexVa(insn.va)}`
                              : `Set breakpoint at ${formatHexVa(insn.va)}`
                          }
                          onClick={(ev) => {
                            ev.stopPropagation();
                            onToggleBreakpoint(insn.va);
                          }}
                          className={`w-4 h-4 flex items-center justify-center rounded text-[10px] transition-colors ${
                            hasBp
                              ? 'bg-rose-600 text-white font-bold'
                              : 'text-slate-300 dark:text-slate-700 hover:text-rose-500 dark:hover:text-rose-400'
                          }`}
                        >
                          {hasBp ? 'B' : '·'}
                        </button>
                        <span className="text-[11px] text-slate-400 dark:text-slate-500">
                          {flowGlyph}
                        </span>
                      </div>

                      {/* Column 2: Virtual Address + Prologue/Epilogue Structural Marker */}
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span
                          className={`truncate ${
                            isSelected
                              ? 'text-sky-700 dark:text-sky-300 font-semibold'
                              : 'text-slate-500 dark:text-slate-400'
                          }`}
                        >
                          {formatHexVa(insn.va)}
                        </span>
                        {boundaryTag && (
                          <span
                            className={`text-[9.5px] font-semibold tracking-tight shrink-0 ${
                              boundaryTag === 'PRO'
                                ? 'text-sky-700 dark:text-sky-400'
                                : 'text-emerald-700 dark:text-emerald-400'
                            }`}
                            title={
                              boundaryTag === 'PRO'
                                ? `${stackFrame?.functionName} Prologue`
                                : `${stackFrame?.functionName} Epilogue`
                            }
                          >
                            {boundaryTag}
                          </span>
                        )}
                      </div>

                      {/* Column 3: Encoded Bytes */}
                      <span
                        className={`hidden sm:inline truncate pr-2 ${
                          insn.patched
                            ? 'text-amber-700 dark:text-amber-300 font-semibold'
                            : 'text-slate-400 dark:text-slate-500'
                        }`}
                      >
                        {insn.bytesHex}
                      </span>

                      {/* Column 4: Mnemonic */}
                      <span className={`truncate ${mnemonicColorClass(insn)}`}>
                        {insn.mnemonic}
                      </span>

                      {/* Column 5: Operands + inline clickable target jump (+ compact string clue below lg) */}
                      <div className="flex items-center gap-2 min-w-0 pr-2">
                        {insn.functionHeader && (
                          <span
                            className={`text-[11px] font-semibold shrink-0 ${
                              insn.functionGuessed
                                ? 'text-amber-700 dark:text-amber-400'
                                : 'text-sky-700 dark:text-sky-400'
                            }`}
                          >
                            {insn.functionHeader}:
                          </span>
                        )}
                        {insn.targetVa !== null &&
                        (insn.flow === 'call' ||
                          insn.flow === 'jump' ||
                          insn.flow === 'cond_jump') ? (
                          <button
                            type="button"
                            onClick={(ev) => {
                              ev.stopPropagation();
                              onNavigateToVa(insn.targetVa!);
                            }}
                            className="truncate text-left text-sky-700 dark:text-sky-400 hover:underline focus:outline-none focus-visible:underline"
                            title={`Jump to ${formatHexVa(insn.targetVa)}`}
                          >
                            {insn.operands}
                          </button>
                        ) : (
                          <span className="truncate text-slate-700 dark:text-slate-200">
                            {insn.operands}
                          </span>
                        )}

                        {annotationDisplay && (
                          <span
                            className="lg:hidden truncate text-[11px] text-emerald-700 dark:text-emerald-400/90"
                            title={annotationDisplay}
                          >
                            {annotationDisplay}
                          </span>
                        )}
                      </div>

                      {/* Column 6: Reference / Propagated Control-Flow Strings / Patch Annotation */}
                      <span
                        className="hidden lg:inline truncate text-[11.5px] text-emerald-700 dark:text-emerald-400/95"
                        title={annotationDisplay || undefined}
                      >
                        {annotationDisplay}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Right Docked Minimap Overlay (permanent on sm+, toggleable drawer on mobile < sm) */}
      <div
        className={`${
          mobileMinimapOpen
            ? 'absolute inset-y-0 right-0 z-20 flex shadow-lg'
            : 'hidden sm:flex'
        } h-full shrink-0`}
      >
        <DisassemblyMinimapOverlay
          summary={summary}
          totalRows={totalRows}
          firstVirtualRow={firstVirtualRow}
          visibleRows={visibleRowsNoOverscan}
          selectedVa={selectedVa}
          breakpoints={breakpoints}
          topologyVersion={topologyVersion}
          locateAddress={locateAddress}
          getPageStartRow={getPageStartRow}
          getPageWeight={getPageWeight}
          onScrubToFirstRow={onFirstVirtualRowChange}
          onNavigateToVa={onNavigateToVa}
        />
      </div>
    </div>
  );
};
