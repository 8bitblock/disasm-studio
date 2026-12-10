import React, { useCallback, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  Bookmark,
  Compass,
  CornerLeftDown,
  CornerLeftUp,
  GitBranch,
  Layers,
  Map as MapIcon,
  Play,
  RotateCcw,
  Wrench,
} from 'lucide-react';
import type {
  BinaryMetadataSnapshot,
  BookmarkRecord,
  BreakpointMode,
  BreakpointRecord,
  BytePatchRecord,
  DecodedInstruction,
  MinimapModel,
  RowDensity,
  StackFrameAnalysis,
} from '../types';
import type { VirtualDisassemblyTopology, VirtualRowHit } from '../engine/virtualTopology';
import { DisassemblyMinimapOverlay } from './DisassemblyMinimapOverlay';
import { StackFrameOverlay } from './StackFrameOverlay';

interface VirtualizedDisassemblyViewProps {
  meta: BinaryMetadataSnapshot;
  topology: VirtualDisassemblyTopology;
  topologyVersion: number;
  density: RowDensity;
  selectedVa: number;
  ripVa: number;
  breakpoints: BreakpointRecord[];
  patches: BytePatchRecord[];
  minimapModel: MinimapModel;
  stackFrameOpen: boolean;
  stackFrameAnalysis: StackFrameAnalysis | null;
  onToggleStackFrame: () => void;
  onSelectInstruction: (va: number, insn?: DecodedInstruction) => void;
  onJumpToVa: (va: number) => void;
  onRequestPages: (pageIndices: number[]) => void;
  onToggleBreakpoint: (va: number, mode?: BreakpointMode, condition?: string) => void;
  onApplyNopPatch: (insn: DecodedInstruction) => void;
  onInvertBranchPatch: (insn: DecodedInstruction) => void;
  onRevertPatch: (va: number) => void;
  onEmulateAtVa?: (va: number) => void;
  onOpenPatchStudio?: (va: number) => void;
  bookmarks?: BookmarkRecord[];
  onToggleBookmark?: (va: number) => void;
  splitCfgOpen?: boolean;
  onToggleSplitCfg?: () => void;
  scrollCommand: { row: number; token: number } | null;
}

const ROW_HEIGHT_BY_DENSITY: Record<RowDensity, number> = {
  compact: 22,
  comfortable: 26,
  spacious: 30,
};

export const VirtualizedDisassemblyView: React.FC<VirtualizedDisassemblyViewProps> = ({
  meta,
  topology,
  topologyVersion,
  density,
  selectedVa,
  ripVa,
  breakpoints,
  patches,
  minimapModel,
  stackFrameOpen,
  stackFrameAnalysis,
  onToggleStackFrame,
  onSelectInstruction,
  onJumpToVa,
  onRequestPages,
  onToggleBreakpoint,
  onApplyNopPatch,
  onInvertBranchPatch,
  onRevertPatch,
  onEmulateAtVa,
  onOpenPatchStudio,
  bookmarks = [],
  onToggleBookmark,
  splitCfgOpen = false,
  onToggleSplitCfg,
  scrollCommand,
}) => {
  const rowHeightPx = ROW_HEIGHT_BY_DENSITY[density];
  const [viewportHeightPx, setViewportHeightPx] = useState(540);
  const [firstRow, setFirstRow] = useState(0);
  const [showMinimap, setShowMinimap] = useState(true);
  const [gotoInput, setGotoInput] = useState('');
  const [gotoError, setGotoError] = useState<string | null>(null);
  const [editingBpVa, setEditingBpVa] = useState<number | null>(null);
  const [bpConditionDraft, setBpConditionDraft] = useState('');

  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  const spacerRef = useRef<HTMLDivElement | null>(null);
  const windowRef = useRef<HTMLDivElement | null>(null);
  const programmaticScrollRef = useRef(false);

  const visibleRows = Math.max(8, Math.ceil(viewportHeightPx / rowHeightPx) + 6);
  const totalRows = Math.max(1, topology.totalRows);
  const clampedFirstRow = Math.max(0, Math.min(Math.max(0, totalRows - 1), firstRow));
  const scrollHeightPx = topology.getScrollContainerHeight(rowHeightPx, viewportHeightPx);

  const bpByVa = useMemo(() => {
    const map = new Map<number, BreakpointRecord>();
    for (const bp of breakpoints) map.set(bp.va, bp);
    return map;
  }, [breakpoints]);

  // Measure viewport height
  useLayoutEffect(() => {
    const el = scrollContainerRef.current;
    if (!el) return;
    const measure = () => {
      if (el.clientHeight > 0) setViewportHeightPx(el.clientHeight);
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Apply external jump/scroll commands (`scrollCommand`)
  useLayoutEffect(() => {
    if (!scrollCommand) return;
    const targetRow = Math.max(0, Math.min(Math.max(0, totalRows - 1), scrollCommand.row));
    setFirstRow(targetRow);
    const el = scrollContainerRef.current;
    if (el) {
      programmaticScrollRef.current = true;
      el.scrollTop = topology.rowToScrollTop(targetRow, rowHeightPx, viewportHeightPx);
      requestAnimationFrame(() => {
        programmaticScrollRef.current = false;
      });
    }
  }, [scrollCommand, topology, totalRows, rowHeightPx, viewportHeightPx]);

  // Locate windowed virtual rows and request any uncached 4 KiB CodePages from the worker
  const windowedHits: VirtualRowHit[] = useMemo(() => {
    void topologyVersion;
    const hits: VirtualRowHit[] = [];
    const endRow = Math.min(totalRows, clampedFirstRow + visibleRows);
    for (let r = clampedFirstRow; r < endRow; r++) {
      const hit = topology.locateRow(r);
      if (hit) hits.push(hit);
    }
    return hits;
  }, [topology, topologyVersion, totalRows, clampedFirstRow, visibleRows]);

  useLayoutEffect(() => {
    const needed = new Set<number>();
    for (const hit of windowedHits) {
      if (!hit.instruction) {
        needed.add(hit.pageIndex);
        if (hit.pageIndex + 1 < topology.totalPages && !topology.getCachedPage(hit.pageIndex + 1)) {
          needed.add(hit.pageIndex + 1);
        }
      }
    }
    if (needed.size > 0) {
      onRequestPages(Array.from(needed));
    }
  }, [windowedHits, topology, onRequestPages]);

  // Sync virtual scroll container spacer height & window translateY imperatively (zero inline style attributes in JSX)
  useLayoutEffect(() => {
    if (spacerRef.current) {
      spacerRef.current.style.height = `${scrollHeightPx}px`;
    }
    const el = scrollContainerRef.current;
    if (windowRef.current && el) {
      const naturalHeight = totalRows * rowHeightPx;
      const offsetTop =
        naturalHeight <= scrollHeightPx
          ? clampedFirstRow * rowHeightPx
          : el.scrollTop;
      windowRef.current.style.transform = `translateY(${Math.max(0, offsetTop)}px)`;
    }
  }, [scrollHeightPx, clampedFirstRow, rowHeightPx, totalRows, topologyVersion]);

  const handleScroll = useCallback(
    (e: React.UIEvent<HTMLDivElement>) => {
      const top = e.currentTarget.scrollTop;
      if (windowRef.current) {
        const naturalHeight = totalRows * rowHeightPx;
        if (naturalHeight > scrollHeightPx) {
          windowRef.current.style.transform = `translateY(${Math.max(0, top)}px)`;
        }
      }
      if (programmaticScrollRef.current) return;
      const nextRow = topology.scrollTopToRow(top, rowHeightPx, viewportHeightPx);
      setFirstRow(nextRow);
    },
    [topology, rowHeightPx, viewportHeightPx, totalRows, scrollHeightPx]
  );

  const scrubToRow = useCallback(
    (targetRow: number) => {
      const clamped = Math.max(0, Math.min(Math.max(0, totalRows - 1), targetRow));
      setFirstRow(clamped);
      const el = scrollContainerRef.current;
      if (el) {
        programmaticScrollRef.current = true;
        el.scrollTop = topology.rowToScrollTop(clamped, rowHeightPx, viewportHeightPx);
        requestAnimationFrame(() => {
          programmaticScrollRef.current = false;
        });
      }
    },
    [topology, totalRows, rowHeightPx, viewportHeightPx]
  );

  const handleGotoSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const raw = gotoInput.trim();
    if (!raw) return;

    // Support hex VA (`0x140001000` or `140001000`), `entry`, or symbol name match
    if (raw.toLowerCase() === 'entry' || raw.toLowerCase() === 'oep') {
      setGotoError(null);
      onJumpToVa(meta.entryPointVa);
      return;
    }

    const byName = meta.functions.find(
      (f) => f.name.toLowerCase() === raw.toLowerCase()
    );
    if (byName) {
      setGotoError(null);
      onJumpToVa(byName.va);
      return;
    }

    const cleaned = raw.replace(/^0x/i, '');
    if (/^[0-9a-fA-F]+$/.test(cleaned)) {
      const parsedVa = parseInt(cleaned, 16);
      setGotoError(null);
      onJumpToVa(parsedVa);
      return;
    }

    setGotoError(`Unrecognized VA or symbol "${raw}"`);
  };

  const renderMnemonicColor = (insn: DecodedInstruction): string => {
    switch (insn.flow) {
      case 'call':
        return 'text-[var(--ds-call)] font-semibold';
      case 'jcc':
        return 'text-[var(--ds-branch)] font-semibold';
      case 'jmp':
        return 'text-[var(--ds-jump)] font-semibold';
      case 'ret':
        return 'text-[var(--ds-bad)] font-semibold';
      case 'trap':
        return 'text-[var(--ds-faint)]';
      default:
        return insn.mnemonic === 'nop'
          ? 'text-[var(--ds-muted)]'
          : 'text-[var(--ds-text)] font-medium';
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col bg-[var(--ds-code)]">
      {/* Assembly Action & Go-to-VA Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-3 py-1.5 lg:flex-nowrap">
        <form onSubmit={handleGotoSubmit} className="flex min-w-0 items-center gap-1.5">
          <Compass className="h-3.5 w-3.5 shrink-0 text-[var(--ds-accent)]" />
          <input
            type="text"
            value={gotoInput}
            onChange={(e) => {
              setGotoInput(e.target.value);
              if (gotoError) setGotoError(null);
            }}
            aria-label="Go to virtual address or function symbol"
            placeholder={`Go to VA (0x${meta.entryPointVa.toString(16)}) or symbol`}
            className="w-36 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-0.5 font-mono text-xs text-[var(--ds-text)] placeholder:text-[var(--ds-faint)] focus:border-[var(--ds-accent)] focus:outline-none sm:w-44"
          />
          <button
            type="submit"
            className="inline-flex shrink-0 items-center gap-1 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-0.5 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
          >
            <span>Jump</span>
            <ArrowRight className="h-3 w-3" />
          </button>
          <button
            type="button"
            onClick={() => onJumpToVa(meta.entryPointVa)}
            className="shrink-0 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-0.5 font-mono text-[11px] whitespace-nowrap text-[var(--ds-good)] hover:border-[var(--ds-good)]"
            title="Jump to image Entry Point (OEP)"
          >
            OEP 0x{meta.entryPointVa.toString(16)}
          </button>
          {gotoError && (
            <span className="truncate text-[11px] text-[var(--ds-bad)]">{gotoError}</span>
          )}
        </form>

        <div className="flex shrink-0 items-center gap-1.5">
          <span className="hidden font-mono text-[11px] whitespace-nowrap text-[var(--ds-muted)] tabular-nums 2xl:inline">
            {totalRows.toLocaleString()} rows · {topology.cachedPageCount}/{topology.maxCachedPages} pages
          </span>

          {onToggleBookmark && (
            <button
              type="button"
              onClick={() => onToggleBookmark(selectedVa)}
              aria-pressed={bookmarks.some((bm) => bm.va === selectedVa)}
              title="Bookmark or unbookmark selected address (Shortcut: B)"
              className={`inline-flex shrink-0 items-center gap-1 rounded-sm border px-2 py-0.5 text-xs font-medium whitespace-nowrap ${
                bookmarks.some((bm) => bm.va === selectedVa)
                  ? 'border-[var(--ds-warn)] bg-[var(--ds-selection)] text-[var(--ds-warn)]'
                  : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
              }`}
            >
              <Bookmark className="h-3.5 w-3.5" />
              <span>{bookmarks.some((bm) => bm.va === selectedVa) ? 'Marked' : 'Mark (B)'}</span>
            </button>
          )}

          {onOpenPatchStudio && (
            <button
              type="button"
              onClick={() => onOpenPatchStudio(selectedVa)}
              title="Open Patch Studio for selected instruction or string/data slot (Shortcut: P)"
              className="inline-flex shrink-0 items-center gap-1 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-0.5 text-xs font-medium whitespace-nowrap text-[var(--ds-warn)] hover:border-[var(--ds-warn)]"
            >
              <Wrench className="h-3.5 w-3.5" />
              <span>Patch (P)</span>
            </button>
          )}

          {onToggleSplitCfg && (
            <button
              type="button"
              onClick={onToggleSplitCfg}
              aria-pressed={splitCfgOpen}
              className={`inline-flex shrink-0 items-center gap-1 rounded-sm border px-2 py-0.5 text-xs font-medium whitespace-nowrap ${
                splitCfgOpen
                  ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                  : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
              }`}
            >
              <GitBranch className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
              <span>Split CFG</span>
            </button>
          )}

          <button
            type="button"
            onClick={onToggleStackFrame}
            aria-pressed={stackFrameOpen}
            className={`inline-flex shrink-0 items-center gap-1 rounded-sm border px-2 py-0.5 text-xs font-medium whitespace-nowrap ${
              stackFrameOpen
                ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
            }`}
          >
            <Layers className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
            <span>Stack Frame</span>
          </button>

          <button
            type="button"
            onClick={() => setShowMinimap((v) => !v)}
            aria-pressed={showMinimap}
            className={`inline-flex shrink-0 items-center gap-1 rounded-sm border px-2 py-0.5 text-xs font-medium whitespace-nowrap ${
              showMinimap
                ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
            }`}
          >
            <MapIcon className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
            <span>Minimap</span>
          </button>
        </div>
      </div>

      {/* Collapsible RBP/RSP Stack Frame & Prologue/Epilogue Overlay */}
      {stackFrameOpen && (
        <StackFrameOverlay
          analysis={stackFrameAnalysis}
          selectedVa={selectedVa}
          onJumpToVa={onJumpToVa}
          onClose={onToggleStackFrame}
        />
      )}

      {/* Breakpoint Condition Quick Bar when editing a breakpoint */}
      {editingBpVa !== null && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const cond = bpConditionDraft.trim();
            onToggleBreakpoint(
              editingBpVa,
              cond ? 'conditional' : 'software',
              cond || undefined
            );
            setEditingBpVa(null);
          }}
          className="flex items-center justify-between gap-2 border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] px-3 py-1.5 text-xs"
        >
          <div className="flex flex-1 items-center gap-2">
            <span className="font-mono font-semibold text-[var(--ds-bad)]">
              BP @ 0x{editingBpVa.toString(16)}
            </span>
            <input
              type="text"
              value={bpConditionDraft}
              onChange={(e) => setBpConditionDraft(e.target.value)}
              aria-label="Conditional breakpoint expression"
              placeholder="Optional condition (e.g. rax == 0 || rcx != 0)"
              className="max-w-md flex-1 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-0.5 font-mono text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
            />
            <button
              type="submit"
              className="rounded-sm border border-[var(--ds-accent)] bg-[var(--ds-selection)] px-2 py-0.5 text-xs font-medium text-[var(--ds-text)]"
            >
              Save BP
            </button>
            <button
              type="button"
              onClick={() => {
                onToggleBreakpoint(editingBpVa, 'hardware_dr0');
                setEditingBpVa(null);
              }}
              className="rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-0.5 font-mono text-[11px] text-[var(--ds-warn)]"
            >
              Set HW DR0
            </button>
          </div>
          <button
            type="button"
            onClick={() => setEditingBpVa(null)}
            className="text-xs text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
          >
            Cancel
          </button>
        </form>
      )}

      {/* Main Assembly Canvas + Right-Edge 96-Bin Minimap */}
      <div className="flex min-h-0 flex-1 overflow-hidden">
        <div className="flex min-w-0 flex-1 flex-col">
          {/* Fixed 5-Column Header: FLOW | ADDRESS | BYTES (sm+) | BP | INSTRUCTION */}
          <div className="grid grid-cols-[36px_94px_32px_minmax(0,1fr)] items-center border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] px-2 py-1 font-mono text-[10px] font-semibold tracking-wider text-[var(--ds-muted)] uppercase select-none sm:grid-cols-[50px_114px_146px_42px_minmax(0,1fr)]">
            <span>Flow</span>
            <span>Address</span>
            <span className="hidden sm:inline">Bytes</span>
            <span className="text-center">BP</span>
            <span>Instruction / Evidence</span>
          </div>

          {/* Windowed Virtual Scroll Viewport */}
          <div
            ref={scrollContainerRef}
            onScroll={handleScroll}
            tabIndex={0}
            aria-label="Virtualized x86/x64 disassembly listing"
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                scrubToRow(clampedFirstRow + 1);
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                scrubToRow(clampedFirstRow - 1);
              } else if (e.key === 'PageDown') {
                e.preventDefault();
                scrubToRow(clampedFirstRow + Math.max(1, visibleRows - 6));
              } else if (e.key === 'PageUp') {
                e.preventDefault();
                scrubToRow(clampedFirstRow - 6 < 0 ? 0 : clampedFirstRow - Math.max(1, visibleRows - 6));
              } else if ((e.key === 'p' || e.key === 'P') && !e.ctrlKey && !e.metaKey && onOpenPatchStudio) {
                e.preventDefault();
                onOpenPatchStudio(selectedVa);
              }
            }}
            className="relative min-h-0 flex-1 overflow-y-auto focus:outline-none"
          >
            <div ref={spacerRef} className="relative w-full">
              <div ref={windowRef} className="absolute top-0 right-0 left-0">
                {windowedHits.map((hit) => {
                  const insn = hit.instruction;
                  if (!insn) {
                    const estVa =
                      hit.descriptor.startVa +
                      Math.floor(
                        (hit.rowInPage / Math.max(1, topology.getPageRowCount(hit.pageIndex))) *
                          hit.descriptor.byteLength
                      );
                    return (
                      <div
                        key={`pending-${hit.globalRow}`}
                        className="grid h-[24px] grid-cols-[36px_94px_32px_minmax(0,1fr)] items-center border-b border-[var(--ds-border)]/20 px-2 font-mono text-xs text-[var(--ds-faint)] tabular-nums sm:grid-cols-[50px_114px_146px_42px_minmax(0,1fr)]"
                      >
                        <span>···</span>
                        <span>0x{estVa.toString(16)}</span>
                        <span className="hidden sm:inline">decoding page #{hit.pageIndex}</span>
                        <span />
                        <span>[{hit.descriptor.sectionName}]</span>
                      </div>
                    );
                  }

                  const isSelected = insn.va === selectedVa;
                  const isRip = insn.va === ripVa;
                  const bp = bpByVa.get(insn.va);
                  const rowHeightClass =
                    density === 'compact'
                      ? 'h-[22px]'
                      : density === 'comfortable'
                        ? 'h-[26px]'
                        : 'h-[30px]';

                  const isBackEdge =
                    (insn.flow === 'jcc' || insn.flow === 'jmp') &&
                    insn.targetVa !== undefined &&
                    insn.targetVa < insn.va;
                  const isFwdEdge =
                    (insn.flow === 'jcc' || insn.flow === 'jmp') &&
                    insn.targetVa !== undefined &&
                    insn.targetVa > insn.va;

                  return (
                    <div
                      key={`${hit.pageIndex}-${insn.va}-${hit.rowInPage}`}
                      onClick={() => onSelectInstruction(insn.va, insn)}
                      className={`group grid ${rowHeightClass} cursor-pointer grid-cols-[36px_94px_32px_minmax(0,1fr)] items-center border-b border-[var(--ds-border)]/25 px-2 font-mono text-xs tabular-nums sm:grid-cols-[50px_114px_146px_42px_minmax(0,1fr)] ${
                        isSelected
                          ? 'bg-[var(--ds-selection)]'
                          : isRip
                            ? 'bg-[var(--ds-bg2)]/80'
                            : 'hover:bg-[var(--ds-bg1)]'
                      }`}
                    >
                      {/* Column 1: Control-Flow Gutter + PRO/EPI Stack Boundary Marker */}
                      <div className="flex items-center gap-1">
                        {isRip && (
                          <span
                            title="Current simulated RIP"
                            className="text-[10px] font-bold text-[var(--ds-accent)]"
                          >
                            RIP
                          </span>
                        )}
                        {!isRip && insn.stackRole === 'prologue' && (
                          <span
                            title="Function prologue frame setup"
                            className="text-[10px] font-medium text-[var(--ds-good)]"
                          >
                            PRO
                          </span>
                        )}
                        {!isRip && insn.stackRole === 'epilogue' && (
                          <span
                            title="Function epilogue stack restore"
                            className="text-[10px] font-medium text-[var(--ds-warn)]"
                          >
                            EPI
                          </span>
                        )}
                        {isBackEdge && (
                          <CornerLeftUp
                            className="h-3 w-3 text-[var(--ds-jump)]"
                            aria-label="Backward branch"
                          />
                        )}
                        {isFwdEdge && (
                          <CornerLeftDown
                            className="h-3 w-3 text-[var(--ds-branch)]"
                            aria-label="Forward branch"
                          />
                        )}
                      </div>

                      {/* Column 2: Virtual Address */}
                      <div className="truncate text-[var(--ds-muted)]">
                        <span className={insn.functionHeader ? 'font-semibold text-[var(--ds-accent)]' : ''}>
                          0x{insn.va.toString(16)}
                        </span>
                      </div>

                      {/* Column 3: Instruction Bytes (Amber highlight when patched, hidden on <sm mobile) */}
                      <div
                        className={`hidden truncate pr-2 text-[11px] sm:block ${
                          insn.patched ? 'font-semibold text-[var(--ds-warn)]' : 'text-[var(--ds-faint)]'
                        }`}
                        title={
                          insn.patched && insn.originalBytes
                            ? `Patched (pristine: ${insn.originalBytes
                                .map((b) => b.toString(16).padStart(2, '0'))
                                .join(' ')})`
                            : insn.bytesHex
                        }
                      >
                        {insn.bytesHex}
                      </div>

                      {/* Column 4: Interactive Breakpoint Badge */}
                      <div className="flex items-center justify-center">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onToggleBreakpoint(insn.va);
                          }}
                          onContextMenu={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            setEditingBpVa(insn.va);
                            setBpConditionDraft(bp?.condition ?? '');
                          }}
                          aria-label={
                            bp
                              ? `Remove or edit breakpoint at 0x${insn.va.toString(16)}`
                              : `Set breakpoint at 0x${insn.va.toString(16)}`
                          }
                          title="Click to toggle INT3 breakpoint · Right-click for condition / HW DR0"
                          className={`flex h-4 w-7 items-center justify-center rounded-sm border text-[9px] font-bold ${
                            bp
                              ? 'border-[var(--ds-bad)] bg-[var(--ds-bad)] text-white'
                              : 'border-transparent text-[var(--ds-faint)] opacity-0 group-hover:border-[var(--ds-border)] group-hover:opacity-100'
                          }`}
                        >
                          {bp
                            ? bp.mode === 'hardware_dr0'
                              ? 'DR0'
                              : bp.mode === 'conditional'
                                ? 'IF'
                                : 'BP'
                            : '+'}
                        </button>
                      </div>

                      {/* Column 5: Function Label + Mnemonic + Operands + Inline String/Symbol Comments + Quick Patch */}
                      <div className="flex min-w-0 items-center justify-between gap-2">
                        <div className="flex min-w-0 flex-1 items-center gap-2 overflow-hidden">
                          {insn.functionHeader && (
                            <span className="hidden shrink-0 text-[11px] font-semibold text-[var(--ds-accent)] md:inline">
                              {insn.functionHeader}:
                            </span>
                          )}

                          <span className={`w-11 shrink-0 sm:w-13 ${renderMnemonicColor(insn)}`}>
                            {insn.mnemonic}
                          </span>

                          {insn.targetVa !== undefined &&
                          (insn.flow === 'call' || insn.flow === 'jcc' || insn.flow === 'jmp') ? (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onJumpToVa(insn.targetVa!);
                              }}
                              className="shrink-0 text-left whitespace-nowrap text-[var(--ds-text)] underline decoration-[var(--ds-accent)]/60 underline-offset-2 hover:text-[var(--ds-accent)]"
                              title={`Follow target 0x${insn.targetVa.toString(16)}`}
                            >
                              {insn.operands}
                            </button>
                          ) : (
                            <span className="shrink-0 whitespace-nowrap text-[var(--ds-text)]">
                              {insn.operands}
                            </span>
                          )}

                          {(insn.symbolComment || insn.stringPreview || insn.calleePreview) && (
                            <div className="min-w-0 flex-1 truncate text-[11px]">
                              {insn.symbolComment && !insn.operands.includes(insn.symbolComment) && (
                                <span className="mr-2 text-[var(--ds-call)]">
                                  ; {insn.symbolComment}
                                </span>
                              )}
                              {insn.stringPreview && (
                                <span className="mr-2 text-[var(--ds-str)]">
                                  ; {insn.stringPreview}
                                </span>
                              )}
                              {insn.calleePreview && (
                                <span className="text-[var(--ds-warn)]">
                                  ; {insn.calleePreview}
                                </span>
                              )}
                            </div>
                          )}
                        </div>

                        {/* Inline Quick Patch Hover Actions */}
                        <div className="hidden shrink-0 items-center gap-1 pr-1 group-hover:flex">
                          {onOpenPatchStudio && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onOpenPatchStudio(insn.va);
                              }}
                              className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1.5 py-0 text-[10px] whitespace-nowrap text-[var(--ds-accent)] hover:border-[var(--ds-accent)]"
                            >
                              Patch
                            </button>
                          )}

                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              setEditingBpVa(insn.va);
                              setBpConditionDraft(bp?.condition ?? '');
                            }}
                            className="rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1.5 py-0 text-[10px] text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
                          >
                            Cond
                          </button>

                          {insn.flow === 'jcc' && (insn.size === 2 || insn.size === 6) && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onInvertBranchPatch(insn);
                              }}
                              className="rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1.5 py-0 text-[10px] text-[var(--ds-branch)] hover:border-[var(--ds-branch)]"
                            >
                              Invert
                            </button>
                          )}

                          {hit.descriptor.executable && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onApplyNopPatch(insn);
                              }}
                              className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1.5 py-0 text-[10px] whitespace-nowrap text-[var(--ds-warn)] hover:border-[var(--ds-warn)]"
                            >
                              NOP
                            </button>
                          )}

                          {onEmulateAtVa && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onEmulateAtVa(insn.va);
                              }}
                              title="Emulate snippet starting from this instruction"
                              className="inline-flex items-center gap-0.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1.5 py-0 text-[10px] whitespace-nowrap text-[var(--ds-call)] hover:border-[var(--ds-accent)]"
                            >
                              <Play className="h-2.5 w-2.5" />
                              <span>Emu</span>
                            </button>
                          )}

                          {insn.patched && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onRevertPatch(insn.va);
                              }}
                              title="Revert patch"
                              className="rounded border border-[var(--ds-bad)] bg-[var(--ds-bg2)] px-1 py-0 text-[10px] text-[var(--ds-bad)]"
                            >
                              <RotateCcw className="h-2.5 w-2.5" />
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>

        {/* Right-Edge 96-Bin Disassembly Minimap */}
        {showMinimap && (
          <DisassemblyMinimapOverlay
            model={minimapModel}
            viewportStartRow={clampedFirstRow}
            visibleRowCount={visibleRows}
            selectedVa={selectedVa}
            onScrubToRow={scrubToRow}
            onJumpToVa={onJumpToVa}
          />
        )}
      </div>
    </div>
  );
};
