import React, { useMemo, useState } from 'react';
import { Crosshair, SkipForward } from 'lucide-react';
import type { MinimapBin, MinimapModel } from '../types';
import { findNextBreakpointVa } from '../engine/minimapModel';

interface DisassemblyMinimapOverlayProps {
  model: MinimapModel;
  viewportStartRow: number;
  visibleRowCount: number;
  selectedVa: number;
  onScrubToRow: (targetRow: number) => void;
  onJumpToVa: (va: number) => void;
}

export const DisassemblyMinimapOverlay: React.FC<DisassemblyMinimapOverlayProps> = ({
  model,
  viewportStartRow,
  visibleRowCount,
  selectedVa,
  onScrubToRow,
  onJumpToVa,
}) => {
  const [hoverBinIndex, setHoverBinIndex] = useState<number | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const svgWidth = 76;
  const binHeight = 4;
  const svgHeight = model.binCount * binHeight;

  const viewportLens = useMemo(() => {
    const total = Math.max(1, model.totalRows);
    const yRatio = Math.max(0, Math.min(1, viewportStartRow / total));
    const hRatio = Math.max(0.025, Math.min(1 - yRatio, visibleRowCount / total));
    return {
      y: Math.round(yRatio * svgHeight * 10) / 10,
      height: Math.max(10, Math.round(hRatio * svgHeight * 10) / 10),
    };
  }, [model.totalRows, svgHeight, viewportStartRow, visibleRowCount]);

  const hoveredBin: MinimapBin | null =
    hoverBinIndex !== null && hoverBinIndex >= 0 && hoverBinIndex < model.bins.length
      ? model.bins[hoverBinIndex]
      : null;

  const resolveBinFromPointer = (e: React.PointerEvent<SVGSVGElement>): number => {
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.height <= 0) return 0;
    const relY = Math.max(0, Math.min(rect.height - 1, e.clientY - rect.top));
    return Math.max(0, Math.min(model.binCount - 1, Math.floor((relY / rect.height) * model.binCount)));
  };

  const scrubPointer = (e: React.PointerEvent<SVGSVGElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.height <= 0) return;
    const ratio = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
    const row = Math.floor(ratio * Math.max(0, model.totalRows - 1));
    onScrubToRow(row);
  };

  const handleCycleNextBp = () => {
    const nextVa = findNextBreakpointVa(model.orderedBreakpoints, selectedVa);
    if (nextVa !== null) {
      onJumpToVa(nextVa);
    }
  };

  return (
    <aside
      aria-label="Disassembly Minimap"
      className="flex w-[86px] shrink-0 flex-col border-l border-[var(--ds-border)] bg-[var(--ds-panel)] select-none"
    >
      <div className="flex items-center justify-between border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-1.5 py-1">
        <span className="text-[10px] font-semibold tracking-wider text-[var(--ds-muted)] uppercase">
          Map
        </span>
        <button
          type="button"
          onClick={handleCycleNextBp}
          disabled={model.orderedBreakpoints.length === 0}
          title={
            model.orderedBreakpoints.length > 0
              ? `Cycle next breakpoint (${model.orderedBreakpoints.length} active)`
              : 'No active breakpoints set'
          }
          className="inline-flex items-center gap-0.5 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1 py-0.5 text-[10px] font-medium text-[var(--ds-text)] hover:border-[var(--ds-accent)] disabled:opacity-40"
        >
          <SkipForward className="h-2.5 w-2.5 text-[var(--ds-bad)]" />
          <span>BP</span>
        </button>
      </div>

      <div className="relative flex-1 overflow-hidden p-1">
        <svg
          viewBox={`0 0 ${svgWidth} ${svgHeight}`}
          preserveAspectRatio="none"
          role="slider"
          aria-label="Virtual address minimap scrubber"
          aria-valuemin={0}
          aria-valuemax={Math.max(0, model.totalRows - 1)}
          aria-valuenow={viewportStartRow}
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === 'ArrowDown') {
              e.preventDefault();
              onScrubToRow(Math.min(model.totalRows - 1, viewportStartRow + visibleRowCount));
            } else if (e.key === 'ArrowUp') {
              e.preventDefault();
              onScrubToRow(Math.max(0, viewportStartRow - visibleRowCount));
            }
          }}
          onPointerDown={(e) => {
            e.currentTarget.setPointerCapture(e.pointerId);
            setIsDragging(true);
            setHoverBinIndex(resolveBinFromPointer(e));
            scrubPointer(e);
          }}
          onPointerMove={(e) => {
            setHoverBinIndex(resolveBinFromPointer(e));
            if (isDragging) {
              scrubPointer(e);
            }
          }}
          onPointerUp={(e) => {
            if (isDragging) {
              e.currentTarget.releasePointerCapture(e.pointerId);
              setIsDragging(false);
            }
          }}
          onPointerLeave={() => {
            if (!isDragging) setHoverBinIndex(null);
          }}
          className="h-full w-full cursor-ns-resize rounded-sm border border-[var(--ds-border)] bg-[var(--ds-code)]"
        >
          {model.bins.map((bin) => {
            const y = bin.index * binHeight;
            const densityWidth = Math.max(
              6,
              Math.round((0.22 + 0.78 * Math.max(bin.executableRatio * 0.6, bin.functionDensity)) * 52)
            );
            const barFill =
              bin.executableRatio >= 0.5 ? 'var(--ds-call)' : 'var(--ds-faint)';

            return (
              <g key={bin.index}>
                {/* Section ownership spine (left 5px) */}
                <rect
                  x={2}
                  y={y}
                  width={5}
                  height={binHeight - 0.5}
                  fill={bin.executableRatio >= 0.5 ? 'var(--ds-accent)' : 'var(--ds-bg3)'}
                />
                {/* Code / Function density bar */}
                <rect
                  x={10}
                  y={y + 0.5}
                  width={densityWidth}
                  height={binHeight - 1}
                  fill={barFill}
                  fillOpacity={bin.executableRatio >= 0.5 ? 0.42 : 0.24}
                />
                {/* Entry point green tick */}
                {bin.hasEntryPoint && (
                  <rect x={0} y={y} width={svgWidth} height={2.5} fill="var(--ds-good)" />
                )}
                {/* Patched byte amber tick */}
                {bin.patchedCount > 0 && (
                  <rect x={svgWidth - 14} y={y} width={6} height={3} fill="var(--ds-warn)" />
                )}
                {/* Active breakpoint crimson marker */}
                {bin.breakpointVas.length > 0 && (
                  <rect x={svgWidth - 7} y={y - 0.5} width={7} height={3.5} fill="var(--ds-bad)" />
                )}
                {/* Selected VA highlight line */}
                {bin.hasSelection && (
                  <rect x={8} y={y + 0.5} width={svgWidth - 10} height={2} fill="var(--ds-accent)" />
                )}
              </g>
            );
          })}

          {/* Active Viewport Lens */}
          <rect
            x={1}
            y={viewportLens.y}
            width={svgWidth - 2}
            height={viewportLens.height}
            fill="var(--ds-selection)"
            stroke="var(--ds-accent)"
            strokeWidth={1.25}
          />
        </svg>
      </div>

      {/* Compact telemetry footer for hovered bin or active breakpoint count */}
      <div className="border-t border-[var(--ds-border)] bg-[var(--ds-header)] px-1.5 py-1 font-mono text-[10px] leading-tight text-[var(--ds-muted)] tabular-nums">
        {hoveredBin ? (
          <div>
            <div className="truncate font-semibold text-[var(--ds-text)]">
              {hoveredBin.sectionName}
            </div>
            <div className="truncate text-[var(--ds-accent)]">
              0x{hoveredBin.startVa.toString(16)}
            </div>
          </div>
        ) : (
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-0.5" title="Active breakpoints">
              <Crosshair className="h-2.5 w-2.5 text-[var(--ds-bad)]" />
              {model.orderedBreakpoints.length}
            </span>
            <span>{model.binCount}b</span>
          </div>
        )}
      </div>
    </aside>
  );
};
