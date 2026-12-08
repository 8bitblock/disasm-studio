import React, { useCallback, useMemo, useRef, useState } from 'react';
import {
  buildDisassemblyMinimapModel,
  computeMinimapMarkers,
  computeMinimapViewportLens,
  minimapRatioToFirstRow,
  type MinimapDensityBin,
} from '../engine/minimapModel';
import { formatHexVa } from '../engine/x86Decoder';
import type { ParsedBinarySummary } from '../types';

export interface DisassemblyMinimapOverlayProps {
  summary: ParsedBinarySummary | null;
  totalRows: number;
  firstVirtualRow: number;
  visibleRows: number;
  selectedVa: number | null;
  breakpoints: ReadonlySet<number>;
  topologyVersion: number;
  locateAddress: (va: number) => {
    pageIndex: number;
    virtualRow: number;
    exact: boolean;
  } | null;
  getPageStartRow: (pageIndex: number) => number;
  getPageWeight: (pageIndex: number) => number;
  onScrubToFirstRow: (nextFirstRow: number) => void;
  onNavigateToVa: (va: number) => void;
}

const SVG_W = 84;
const SVG_H = 1000;
const BIN_COUNT = 96;

export const DisassemblyMinimapOverlay: React.FC<
  DisassemblyMinimapOverlayProps
> = ({
  summary,
  totalRows,
  firstVirtualRow,
  visibleRows,
  selectedVa,
  breakpoints,
  topologyVersion,
  locateAddress,
  getPageStartRow,
  getPageWeight,
  onScrubToFirstRow,
  onNavigateToVa,
}) => {
  const [collapsed, setCollapsed] = useState(false);
  const [hoveredBinIdx, setHoveredBinIdx] = useState<number | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const trackRef = useRef<SVGSVGElement | null>(null);

  const model = useMemo(
    () =>
      buildDisassemblyMinimapModel({
        summary,
        totalRows,
        binCount: BIN_COUNT,
        locateAddress,
        getPageStartRow,
        getPageWeight,
      }),
    // topologyVersion reflects refined Fenwick-tree page weights as worker pages stream in
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [
      summary,
      totalRows,
      locateAddress,
      getPageStartRow,
      getPageWeight,
      topologyVersion,
    ]
  );

  const markers = useMemo(
    () =>
      computeMinimapMarkers({
        breakpoints,
        selectedVa,
        entryPointVa: summary?.entryPointVa ?? null,
        totalRows,
        locateAddress,
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [breakpoints, selectedVa, summary?.entryPointVa, totalRows, locateAddress, topologyVersion]
  );

  const lens = useMemo(
    () => computeMinimapViewportLens(firstVirtualRow, visibleRows, totalRows, 0.028),
    [firstVirtualRow, visibleRows, totalRows]
  );

  const ratioFromPointerEvent = useCallback(
    (clientY: number): number => {
      const svg = trackRef.current;
      if (!svg) return 0;
      const rect = svg.getBoundingClientRect();
      if (rect.height <= 0) return 0;
      return Math.max(0, Math.min(1, (clientY - rect.top) / rect.height));
    },
    []
  );

  const scrubToClientY = useCallback(
    (clientY: number) => {
      if (totalRows <= 0) return;
      const ratio = ratioFromPointerEvent(clientY);
      const binIdx = Math.max(
        0,
        Math.min(BIN_COUNT - 1, Math.floor(ratio * BIN_COUNT))
      );
      setHoveredBinIdx(binIdx);
      const targetRow = minimapRatioToFirstRow(ratio, totalRows, visibleRows);
      onScrubToFirstRow(targetRow);
    },
    [totalRows, visibleRows, ratioFromPointerEvent, onScrubToFirstRow]
  );

  const handlePointerDown = useCallback(
    (e: React.PointerEvent<SVGSVGElement>) => {
      if (e.button !== 0 || totalRows <= 0) return;
      e.preventDefault();
      e.currentTarget.setPointerCapture(e.pointerId);
      setIsDragging(true);
      scrubToClientY(e.clientY);
    },
    [totalRows, scrubToClientY]
  );

  const handlePointerMove = useCallback(
    (e: React.PointerEvent<SVGSVGElement>) => {
      if (totalRows <= 0) return;
      const ratio = ratioFromPointerEvent(e.clientY);
      const binIdx = Math.max(
        0,
        Math.min(BIN_COUNT - 1, Math.floor(ratio * BIN_COUNT))
      );
      setHoveredBinIdx(binIdx);
      if (isDragging) {
        const targetRow = minimapRatioToFirstRow(ratio, totalRows, visibleRows);
        onScrubToFirstRow(targetRow);
      }
    },
    [totalRows, visibleRows, isDragging, ratioFromPointerEvent, onScrubToFirstRow]
  );

  const handlePointerUp = useCallback(
    (e: React.PointerEvent<SVGSVGElement>) => {
      if (isDragging) {
        if (e.currentTarget.hasPointerCapture(e.pointerId)) {
          e.currentTarget.releasePointerCapture(e.pointerId);
        }
        setIsDragging(false);
      }
    },
    [isDragging]
  );

  const handlePointerLeave = useCallback(() => {
    if (!isDragging) {
      setHoveredBinIdx(null);
    }
  }, [isDragging]);

  const handleSliderKeyDown = useCallback(
    (e: React.KeyboardEvent<SVGSVGElement>) => {
      if (totalRows <= 0) return;
      const maxFirst = Math.max(0, totalRows - Math.max(1, visibleRows));
      const smallStep = Math.max(1, Math.round(totalRows * 0.02));
      const largeStep = Math.max(1, Math.round(totalRows * 0.1));

      if (e.key === 'ArrowDown') {
        e.preventDefault();
        onScrubToFirstRow(Math.min(maxFirst, firstVirtualRow + smallStep));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        onScrubToFirstRow(Math.max(0, firstVirtualRow - smallStep));
      } else if (e.key === 'PageDown') {
        e.preventDefault();
        onScrubToFirstRow(Math.min(maxFirst, firstVirtualRow + largeStep));
      } else if (e.key === 'PageUp') {
        e.preventDefault();
        onScrubToFirstRow(Math.max(0, firstVirtualRow - largeStep));
      } else if (e.key === 'Home') {
        e.preventDefault();
        onScrubToFirstRow(0);
      } else if (e.key === 'End') {
        e.preventDefault();
        onScrubToFirstRow(maxFirst);
      }
    },
    [totalRows, visibleRows, firstVirtualRow, onScrubToFirstRow]
  );

  const handleCycleBreakpoint = useCallback(() => {
    if (markers.breakpointMarkers.length === 0) return;
    const sorted = markers.breakpointMarkers;
    const nextBp =
      sorted.find((m) => m.virtualRow > firstVirtualRow + 2) ?? sorted[0];
    onNavigateToVa(nextBp.va);
  }, [markers.breakpointMarkers, firstVirtualRow, onNavigateToVa]);

  const hoveredBin: MinimapDensityBin | null =
    hoveredBinIdx !== null && model.bins[hoveredBinIdx]
      ? model.bins[hoveredBinIdx]
      : null;

  const hoveredSectionBand = useMemo(() => {
    if (!hoveredBin) return null;
    return (
      model.sectionBands.find(
        (b) =>
          hoveredBin.startRow >= b.startRow && hoveredBin.startRow < b.endRow
      ) ?? model.sectionBands[0] ?? null
    );
  }, [hoveredBin, model.sectionBands]);

  const hoveredBreakpoints = useMemo(() => {
    if (!hoveredBin) return [];
    return markers.breakpointMarkers.filter(
      (bp) =>
        bp.virtualRow >= hoveredBin.startRow && bp.virtualRow < hoveredBin.endRow
    );
  }, [hoveredBin, markers.breakpointMarkers]);

  const activeBinIdx =
    totalRows > 0
      ? Math.max(
          0,
          Math.min(BIN_COUNT - 1, Math.floor((firstVirtualRow / totalRows) * BIN_COUNT))
        )
      : 0;
  const currentVaLabel = model.bins[activeBinIdx]
    ? `${formatHexVa(model.bins[activeBinIdx].startVa)} (${model.bins[activeBinIdx].sectionName})`
    : '0x0';

  if (collapsed) {
    return (
      <div
        data-testid="disassembly-minimap-collapsed"
        className="flex flex-col items-center justify-between w-7 h-full bg-slate-50 dark:bg-[#0c1017] border-l border-slate-200 dark:border-slate-800 py-2 select-none shrink-0"
      >
        <button
          type="button"
          aria-expanded={false}
          aria-label="Expand disassembly minimap"
          onClick={() => setCollapsed(false)}
          className="w-5 h-6 flex items-center justify-center rounded text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800 transition-colors"
          title="Expand binary minimap"
        >
          «
        </button>
        <span className="text-[10px] font-mono text-slate-400 dark:text-slate-500 [writing-mode:vertical-rl] rotate-180 tracking-wider">
          Minimap ({markers.breakpointMarkers.length} BP)
        </span>
        <span aria-hidden="true" className="h-4" />
      </div>
    );
  }

  const binHeightSvg = SVG_H / BIN_COUNT;
  const lensTopSvg = Math.round(lens.topRatio * SVG_H * 10) / 10;
  const lensHeightSvg = Math.max(24, Math.round(lens.heightRatio * SVG_H * 10) / 10);

  return (
    <div
      data-testid="disassembly-minimap-overlay"
      className="relative flex flex-col w-[92px] h-full bg-slate-50/95 dark:bg-[#0b0f17] border-l border-slate-200 dark:border-slate-800 select-none shrink-0"
    >
      {/* Minimap Header */}
      <div className="flex items-center justify-between px-2 h-8 border-b border-slate-200 dark:border-slate-800 bg-slate-100/90 dark:bg-[#0c1017] shrink-0">
        <span className="text-[11px] font-medium text-slate-700 dark:text-slate-300">
          Minimap
        </span>
        <button
          type="button"
          aria-expanded={true}
          aria-label="Collapse disassembly minimap"
          onClick={() => setCollapsed(true)}
          className="w-5 h-5 flex items-center justify-center rounded text-[11px] text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-200/70 dark:hover:bg-slate-800 transition-colors"
          title="Collapse minimap"
        >
          »
        </button>
      </div>

      {/* Hover Telemetry Card (anchored to left of minimap rail without overlapping minimap bars) */}
      {hoveredBin && (
        <div
          role="status"
          data-testid="minimap-hover-telemetry"
          className="absolute right-full top-9 mr-2 z-20 w-60 pointer-events-none rounded-md border border-slate-200 dark:border-slate-700 bg-white/95 dark:bg-[#0f141e]/95 shadow-md p-2.5 space-y-1 text-[11px] tabular-nums"
        >
          <div className="flex items-center justify-between gap-2 font-mono font-semibold text-slate-900 dark:text-slate-100">
            <span>{formatHexVa(hoveredBin.startVa)}</span>
            <span className="text-slate-500 dark:text-slate-400 font-normal">
              {Math.round(((hoveredBin.binIndex + 0.5) / BIN_COUNT) * 100)}%
            </span>
          </div>
          {hoveredSectionBand && (
            <div className="text-slate-600 dark:text-slate-300 truncate">
              Section {hoveredSectionBand.name} · {hoveredSectionBand.permissions} · H={hoveredSectionBand.entropy.toFixed(2)}
            </div>
          )}
          <div className="text-sky-700 dark:text-sky-300 truncate">
            {hoveredBin.functionStartCount > 0
              ? `${hoveredBin.functionStartCount} fn start${hoveredBin.functionStartCount === 1 ? '' : 's'}${hoveredBin.leadFunctionName ? ` · ${hoveredBin.leadFunctionName}` : ''}`
              : hoveredBin.coveredRows > 0
                ? 'Active function body coverage'
                : 'Linear executable region'}
          </div>
          {hoveredBreakpoints.length > 0 && (
            <div className="text-rose-600 dark:text-rose-400 font-medium truncate">
              {hoveredBreakpoints.length} breakpoint{hoveredBreakpoints.length === 1 ? '' : 's'} ({formatHexVa(hoveredBreakpoints[0].va)})
            </div>
          )}
        </div>
      )}

      {/* Interactive SVG Density & Section Track */}
      <div className="relative flex-1 min-h-0 w-full">
        <svg
          ref={trackRef}
          viewBox={`0 0 ${SVG_W} ${SVG_H}`}
          preserveAspectRatio="none"
          role="slider"
          tabIndex={0}
          aria-label="Binary disassembly minimap navigator"
          aria-valuemin={0}
          aria-valuemax={Math.max(0, totalRows - 1)}
          aria-valuenow={firstVirtualRow}
          aria-valuetext={currentVaLabel}
          data-testid="disassembly-minimap-track"
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerUp}
          onPointerLeave={handlePointerLeave}
          onKeyDown={handleSliderKeyDown}
          className="w-full h-full block cursor-pointer touch-none focus:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-sky-500"
        >
          {/* 1a. Whole-Binary Section Map Spine (x=1..7: visualizes all PE/ELF/Mach-O sections including .rdata, .data, .pdata) */}
          {model.imageSectionSegments.map((seg, idx) => {
            const y = Math.round(seg.startRatio * SVG_H * 10) / 10;
            const h = Math.max(10, Math.round(seg.heightRatio * SVG_H * 10) / 10);
            const segClass = seg.highEntropy
              ? 'fill-amber-500/90 dark:fill-amber-400/90'
              : seg.executable
                ? 'fill-sky-600/85 dark:fill-sky-400/85'
                : seg.writable
                  ? 'fill-violet-500/85 dark:fill-violet-400/85'
                  : 'fill-teal-600/80 dark:fill-teal-400/80';
            return (
              <g key={`img-sec-${seg.sectionIndex}-${idx}`}>
                <rect
                  x={1.5}
                  y={y + 1}
                  width={6.5}
                  height={Math.max(4, h - 2)}
                  rx={1}
                  className={segClass}
                />
                {idx > 0 && (
                  <rect
                    x={0}
                    y={y}
                    width={9.5}
                    height={3}
                    className="fill-white dark:fill-[#0b0f17]"
                  />
                )}
              </g>
            );
          })}

          {/* 1b. Executable Disassembly Background Bands (x=10..84) */}
          {model.sectionBands.map((band, idx) => {
            const y = Math.round(band.startRatio * SVG_H * 10) / 10;
            const h = Math.max(8, Math.round(band.heightRatio * SVG_H * 10) / 10);
            const bgClass =
              idx % 2 === 0
                ? 'fill-slate-200/35 dark:fill-slate-900/35'
                : 'fill-slate-300/30 dark:fill-slate-800/35';

            return (
              <g key={`sec-band-${band.sectionIndex}-${idx}`}>
                <rect x={10} y={y} width={SVG_W - 10} height={h} className={bgClass} />
                {idx > 0 && (
                  <rect
                    x={10}
                    y={y}
                    width={SVG_W - 10}
                    height={2.5}
                    className="fill-slate-300 dark:fill-slate-700"
                  />
                )}
              </g>
            );
          })}

          {/* 2. Function Density Histogram (96 horizontal bins) */}
          {model.bins.map((bin) => {
            const y = bin.binIndex * binHeightSvg;
            const barW = Math.max(5, Math.round(6 + bin.density * 60));
            const isHovered = hoveredBinIdx === bin.binIndex;
            const fillClass = isHovered
              ? 'fill-sky-600 dark:fill-sky-300'
              : bin.density >= 0.62
                ? 'fill-sky-600/85 dark:fill-sky-400/85'
                : bin.density >= 0.28
                  ? 'fill-sky-500/60 dark:fill-sky-500/60'
                  : 'fill-slate-400/40 dark:fill-slate-700/65';

            return (
              <rect
                key={`bin-${bin.binIndex}`}
                x={12}
                y={y + 0.8}
                width={barW}
                height={Math.max(2, binHeightSvg - 1.6)}
                rx={0.8}
                className={fillClass}
              />
            );
          })}

          {/* 3. Entry Point OEP Marker */}
          {markers.entryMarker && (
            <rect
              x={10}
              y={Math.max(0, Math.min(SVG_H - 5, markers.entryMarker.ratio * SVG_H - 2.5))}
              width={SVG_W - 12}
              height={5}
              className="fill-emerald-600 dark:fill-emerald-400"
            />
          )}

          {/* 4. Selected Instruction Marker */}
          {markers.selectedMarker && (
            <rect
              x={10}
              y={Math.max(0, Math.min(SVG_H - 5, markers.selectedMarker.ratio * SVG_H - 2.5))}
              width={SVG_W - 12}
              height={5}
              className="fill-amber-500 dark:fill-amber-300"
            />
          )}

          {/* 5. High-Contrast Breakpoint Markers */}
          {markers.breakpointMarkers.map((bp) => {
            const bpY = Math.max(0, Math.min(SVG_H - 8, bp.ratio * SVG_H - 4));
            return (
              <g key={`bp-mark-${bp.va}`}>
                <rect
                  x={0}
                  y={bpY + 1}
                  width={SVG_W}
                  height={6}
                  className="fill-rose-600/90 dark:fill-rose-500/95"
                />
                <rect
                  x={SVG_W - 10}
                  y={Math.max(0, bpY - 2)}
                  width={10}
                  height={12}
                  rx={1.5}
                  className="fill-rose-600 dark:fill-rose-400"
                />
              </g>
            );
          })}

          {/* 6. Active Viewport Lens */}
          <rect
            x={1.5}
            y={lensTopSvg}
            width={SVG_W - 3}
            height={lensHeightSvg}
            rx={2}
            strokeWidth={2}
            className="fill-sky-500/15 dark:fill-sky-400/15 stroke-sky-600 dark:stroke-sky-400"
          />
        </svg>
      </div>

      {/* Compact Unboxed Minimap Footer Summary & Breakpoint Quick-Cycle */}
      <div className="px-2 py-1.5 border-t border-slate-200 dark:border-slate-800 bg-slate-100/80 dark:bg-[#0c1017] text-[10px] text-slate-500 dark:text-slate-400 tabular-nums space-y-1 shrink-0">
        <div className="flex items-center justify-between">
          <span title={model.imageSectionSegments.map((s) => `${s.name} (${s.permissions})`).join(' · ')}>
            {model.totalSectionsCount} sec
          </span>
          <span>·</span>
          <span>{model.totalFunctionsMapped} fn</span>
        </div>
        {markers.breakpointMarkers.length > 0 ? (
          <button
            type="button"
            onClick={handleCycleBreakpoint}
            className="w-full py-0.5 px-1.5 rounded text-[10px] font-medium bg-rose-600 text-white hover:bg-rose-500 transition-colors truncate"
            title="Jump to next breakpoint"
          >
            Next BP ({markers.breakpointMarkers.length})
          </button>
        ) : (
          <div className="text-slate-400 dark:text-slate-500 truncate">
            0 breakpoints
          </div>
        )}
      </div>
    </div>
  );
};
