import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronsDownUp,
  ChevronsUpDown,
  GitBranch,
  Maximize2,
  Play,
  RotateCcw,
  Search,
  Wrench,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type {
  BinaryFunction,
  CfgBlockDisplayMode,
  CfgVisualEdge,
  CfgVisualModel,
  CfgVisualNode,
} from '../types';
import { recomputeCfgEdgesAndBounds } from '../engine/cfgLayout';

interface ControlFlowGraphViewProps {
  functions: BinaryFunction[];
  activeFunctionVa: number;
  selectedVa: number;
  model: CfgVisualModel | null;
  displayMode: CfgBlockDisplayMode;
  hasEmulationResult: boolean;
  overlayEmulation: boolean;
  embeddedSplit?: boolean;
  onChangeDisplayMode: (mode: CfgBlockDisplayMode) => void;
  onSelectFunction: (fnVa: number) => void;
  onSelectVa: (va: number) => void;
  onOpenPatchStudio?: (va: number) => void;
  onEmulateFunction?: (fnVa: number) => void;
  onToggleOverlayEmulation: () => void;
  onCloseSplit?: () => void;
}

function buildEdgePathD(points: Array<{ x: number; y: number }>): string {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
  let d = `M ${points[0].x} ${points[0].y}`;
  for (let i = 1; i < points.length; i++) {
    d += ` L ${points[i].x} ${points[i].y}`;
  }
  return d;
}

function edgeStrokeColor(edge: CfgVisualEdge): string {
  if (edge.emulatedTraversed) return 'var(--ds-call)';
  if (edge.isBackEdge || edge.polarity === 'loop') return 'var(--ds-warn)';
  if (edge.polarity === 'true') return 'var(--ds-good)';
  if (edge.polarity === 'false') return 'var(--ds-bad)';
  return 'var(--ds-accent)';
}

function edgeMarkerId(edge: CfgVisualEdge): string {
  if (edge.emulatedTraversed) return 'url(#cfg-arrow-emu)';
  if (edge.isBackEdge || edge.polarity === 'loop') return 'url(#cfg-arrow-loop)';
  if (edge.polarity === 'true') return 'url(#cfg-arrow-true)';
  if (edge.polarity === 'false') return 'url(#cfg-arrow-false)';
  return 'url(#cfg-arrow-uncond)';
}

export const ControlFlowGraphView: React.FC<ControlFlowGraphViewProps> = ({
  functions,
  activeFunctionVa,
  selectedVa,
  model,
  displayMode,
  hasEmulationResult,
  overlayEmulation,
  embeddedSplit = false,
  onChangeDisplayMode,
  onSelectFunction,
  onSelectVa,
  onOpenPatchStudio,
  onEmulateFunction,
  onToggleOverlayEmulation,
  onCloseSplit,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const [containerSize, setContainerSize] = useState({ width: 880, height: 600 });
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [searchQuery, setSearchQuery] = useState('');
  const [foldedVas, setFoldedVas] = useState<Set<number>>(new Set());
  const [manualPositions, setManualPositions] = useState<Map<number, { x: number; y: number }>>(
    new Map()
  );

  const [dragState, setDragState] = useState<
    | { kind: 'pan'; startClientX: number; startClientY: number; origPanX: number; origPanY: number }
    | {
        kind: 'node';
        nodeVa: number;
        startClientX: number;
        startClientY: number;
        origNodeX: number;
        origNodeY: number;
      }
    | null
  >(null);

  // Measure SVG viewport container
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const measure = () => {
      const w = Math.max(320, el.clientWidth);
      const h = Math.max(240, el.clientHeight);
      setContainerSize({ width: w, height: h });
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Reset per-function drag overrides & fit graph when switching functions
  useEffect(() => {
    setManualPositions(new Map());
    setFoldedVas(new Set());
  }, [model?.functionVa]);

  // Apply local folding, search matching, and manual node drag positions at 60fps without worker round-trip
  const interactiveModel: CfgVisualModel | null = useMemo(() => {
    if (!model) return null;
    const q = searchQuery.trim().toLowerCase();
    let matchedBlockCount = 0;

    const adjustedNodes: CfgVisualNode[] = model.nodes.map((node) => {
      const manual = manualPositions.get(node.startVa);
      const isFolded = foldedVas.has(node.startVa);
      let matchesSearch = false;
      if (q.length > 0) {
        const hay = [
          node.label,
          `0x${node.startVa.toString(16)}`,
          ...node.assemblyLines.map((l) => `${l.text} ${l.comment ?? ''}`),
          ...node.ssaIrLines.map((l) => l.text),
          ...node.pythonLines.map((l) => l.text),
        ]
          .join(' ')
          .toLowerCase();
        matchesSearch = hay.includes(q);
        if (matchesSearch) matchedBlockCount++;
      }

      return {
        ...node,
        x: manual ? manual.x : node.x,
        y: manual ? manual.y : node.y,
        isFolded,
        matchesSearch,
      };
    });

    return recomputeCfgEdgesAndBounds(
      {
        ...model,
        nodes: adjustedNodes,
        matchedBlockCount,
      },
      displayMode
    );
  }, [model, manualPositions, foldedVas, searchQuery, displayMode]);

  const handleFitGraph = useCallback(() => {
    if (!interactiveModel) return;
    const pad = 32;
    const scaleX = (containerSize.width - pad * 2) / Math.max(1, interactiveModel.canvasWidth);
    const scaleY = (containerSize.height - pad * 2) / Math.max(1, interactiveModel.canvasHeight);
    const nextZoom = Math.max(0.28, Math.min(1.4, Math.min(scaleX, scaleY)));
    const viewW = containerSize.width / nextZoom;
    const viewH = containerSize.height / nextZoom;
    setZoom(nextZoom);
    setPan({
      x: Math.round((interactiveModel.canvasWidth - viewW) / 2),
      y: Math.max(-24, Math.round((interactiveModel.canvasHeight - viewH) / 2)),
    });
  }, [interactiveModel, containerSize]);

  // Fit graph automatically when a new function CFG arrives
  useEffect(() => {
    if (!model) return;
    const pad = 28;
    const scaleX = (containerSize.width - pad * 2) / Math.max(1, model.canvasWidth);
    const scaleY = (containerSize.height - pad * 2) / Math.max(1, model.canvasHeight);
    const nextZoom = Math.max(0.35, Math.min(1.15, Math.min(scaleX, scaleY)));
    const viewW = containerSize.width / nextZoom;
    setZoom(nextZoom);
    setPan({
      x: Math.round((model.canvasWidth - viewW) / 2),
      y: 0,
    });
  }, [model?.functionVa]); // eslint-disable-line react-hooks/exhaustive-deps

  const adjustZoomAroundCenter = (factor: number) => {
    setZoom((prev) => {
      const next = Math.max(0.25, Math.min(2.4, prev * factor));
      const oldW = containerSize.width / prev;
      const oldH = containerSize.height / prev;
      const newW = containerSize.width / next;
      const newH = containerSize.height / next;
      setPan((p) => ({
        x: p.x + (oldW - newW) / 2,
        y: p.y + (oldH - newH) / 2,
      }));
      return next;
    });
  };

  const handleWheel = (e: React.WheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    const rect = e.currentTarget.getBoundingClientRect();
    const relX = (e.clientX - rect.left) / Math.max(1, rect.width);
    const relY = (e.clientY - rect.top) / Math.max(1, rect.height);
    const factor = e.deltaY < 0 ? 1.12 : 1 / 1.12;

    setZoom((prev) => {
      const next = Math.max(0.25, Math.min(2.4, prev * factor));
      const oldW = containerSize.width / prev;
      const oldH = containerSize.height / prev;
      const newW = containerSize.width / next;
      const newH = containerSize.height / next;
      setPan((p) => ({
        x: p.x + (oldW - newW) * relX,
        y: p.y + (oldH - newH) * relY,
      }));
      return next;
    });
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!dragState) return;
    const dxWorld = (e.clientX - dragState.startClientX) / zoom;
    const dyWorld = (e.clientY - dragState.startClientY) / zoom;

    if (dragState.kind === 'pan') {
      setPan({
        x: dragState.origPanX - dxWorld,
        y: dragState.origPanY - dyWorld,
      });
    } else {
      setManualPositions((prev) => {
        const next = new Map(prev);
        next.set(dragState.nodeVa, {
          x: Math.max(12, Math.round(dragState.origNodeX + dxWorld)),
          y: Math.max(12, Math.round(dragState.origNodeY + dyWorld)),
        });
        return next;
      });
    }
  };

  const stopDrag = () => setDragState(null);

  const toggleNodeFold = (nodeVa: number) => {
    setFoldedVas((prev) => {
      const next = new Set(prev);
      if (next.has(nodeVa)) next.delete(nodeVa);
      else next.add(nodeVa);
      return next;
    });
  };

  const handleFoldAll = () => {
    if (!interactiveModel) return;
    setFoldedVas(new Set(interactiveModel.nodes.map((n) => n.startVa)));
  };

  const handleExpandAll = () => {
    setFoldedVas(new Set());
  };

  const handleAutoLayout = () => {
    setManualPositions(new Map());
    handleFitGraph();
  };

  const viewWidth = containerSize.width / zoom;
  const viewHeight = containerSize.height / zoom;
  const viewBoxStr = `${pan.x} ${pan.y} ${viewWidth} ${viewHeight}`;

  const handleMinimapClick = (e: React.MouseEvent<SVGSVGElement>) => {
    if (!interactiveModel) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const rx = (e.clientX - rect.left) / Math.max(1, rect.width);
    const ry = (e.clientY - rect.top) / Math.max(1, rect.height);
    const targetWorldX = rx * interactiveModel.canvasWidth;
    const targetWorldY = ry * interactiveModel.canvasHeight;
    setPan({
      x: targetWorldX - viewWidth / 2,
      y: targetWorldY - viewHeight / 2,
    });
  };

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col bg-[var(--ds-code)] select-none">
      {/* CFG Control Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-3 py-1.5 text-xs">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5 font-semibold text-[var(--ds-text)]">
            <GitBranch className="h-3.5 w-3.5 shrink-0 text-[var(--ds-accent)]" />
            <span className="whitespace-nowrap">CFG</span>
          </div>

          {!embeddedSplit && functions.length > 0 && (
            <select
              aria-label="Select function for Control Flow Graph"
              value={activeFunctionVa}
              onChange={(e) => onSelectFunction(Number(e.target.value))}
              className="max-w-[190px] truncate rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-0.5 font-mono text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
            >
              {functions.slice(0, 300).map((fn) => (
                <option key={fn.va} value={fn.va}>
                  {fn.name} (0x{fn.va.toString(16)})
                </option>
              ))}
            </select>
          )}

          {/* Segmented Representation Switcher: Assembly | SSA IR | Python */}
          <div
            role="group"
            aria-label="Basic block card representation"
            className="flex items-center gap-0.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg1)] p-0.5"
          >
            {(
              [
                ['assembly', 'Assembly'],
                ['ssa_ir', 'SSA IR'],
                ['python', 'Python'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => onChangeDisplayMode(id)}
                className={`rounded px-2 py-0.5 text-[11px] font-medium whitespace-nowrap transition-colors ${
                  displayMode === id
                    ? 'bg-[var(--ds-panel)] text-[var(--ds-text)]'
                    : 'text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {/* Inline Basic-Block Search */}
          <div className="relative flex items-center">
            <Search className="pointer-events-none absolute left-2 h-3 w-3 text-[var(--ds-muted)]" />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              aria-label="Search basic blocks"
              placeholder="Find in blocks..."
              className="w-32 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] py-0.5 pr-2 pl-6 font-mono text-[11px] text-[var(--ds-text)] placeholder:text-[var(--ds-faint)] focus:border-[var(--ds-accent)] focus:outline-none sm:w-40"
            />
            {searchQuery.trim().length > 0 && interactiveModel && (
              <span className="ml-1.5 font-mono text-[10px] whitespace-nowrap text-[var(--ds-accent)] tabular-nums">
                {interactiveModel.matchedBlockCount}/{interactiveModel.nodes.length}
              </span>
            )}
          </div>
        </div>

        {/* Layout, Folding, Zoom & Emulator Overlay Controls */}
        <div className="flex shrink-0 flex-wrap items-center gap-1">
          <button
            type="button"
            onClick={handleFoldAll}
            title="Fold all basic block bodies"
            className="inline-flex items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-0.5 text-[11px] whitespace-nowrap text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
          >
            <ChevronsDownUp className="h-3 w-3" />
            <span className="hidden sm:inline">Fold</span>
          </button>

          <button
            type="button"
            onClick={handleExpandAll}
            title="Expand all basic block bodies"
            className="inline-flex items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-0.5 text-[11px] whitespace-nowrap text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
          >
            <ChevronsUpDown className="h-3 w-3" />
            <span className="hidden sm:inline">Expand</span>
          </button>

          <button
            type="button"
            onClick={handleAutoLayout}
            title="Reset dragged nodes to hierarchical Sugiyama auto-layout"
            className="inline-flex items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-0.5 text-[11px] whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
          >
            <RotateCcw className="h-3 w-3 text-[var(--ds-accent)]" />
            <span>Auto-Layout</span>
          </button>

          <button
            type="button"
            onClick={handleFitGraph}
            title="Fit entire control flow graph in viewport"
            className="inline-flex items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-0.5 text-[11px] whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
          >
            <Maximize2 className="h-3 w-3" />
            <span>Fit</span>
          </button>

          <button
            type="button"
            onClick={() => adjustZoomAroundCenter(1 / 1.2)}
            aria-label="Zoom out CFG"
            className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] p-1 text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
          >
            <ZoomOut className="h-3 w-3" />
          </button>
          <button
            type="button"
            onClick={() => {
              setZoom(1);
              setPan({ x: 0, y: 0 });
            }}
            className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--ds-text)] tabular-nums"
          >
            {Math.round(zoom * 100)}%
          </button>
          <button
            type="button"
            onClick={() => adjustZoomAroundCenter(1.2)}
            aria-label="Zoom in CFG"
            className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] p-1 text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
          >
            <ZoomIn className="h-3 w-3" />
          </button>

          <button
            type="button"
            onClick={onToggleOverlayEmulation}
            aria-pressed={overlayEmulation}
            title="Highlight basic blocks and edges traversed by Snippet Emulator"
            className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] whitespace-nowrap ${
              overlayEmulation && hasEmulationResult
                ? 'border-[var(--ds-call)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
            }`}
          >
            <Play className="h-3 w-3 text-[var(--ds-call)]" />
            <span>Emu Path</span>
          </button>

          {onEmulateFunction && !embeddedSplit && interactiveModel && (
            <button
              type="button"
              onClick={() => onEmulateFunction(interactiveModel.functionVa)}
              className="inline-flex items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-0.5 text-[11px] whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
            >
              <span>Run Emu</span>
            </button>
          )}

          {embeddedSplit && onCloseSplit && (
            <button
              type="button"
              onClick={onCloseSplit}
              aria-label="Close split CFG pane"
              className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] p-1 text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Quiet Edge Legend & Metrics Bar (Zero-Pill Typography) */}
      {interactiveModel && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] px-3 py-1 font-mono text-[11px] text-[var(--ds-muted)] tabular-nums">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-semibold text-[var(--ds-text)]">
              {interactiveModel.functionName}
            </span>
            <span aria-hidden="true">·</span>
            <span>{interactiveModel.nodes.length} blocks</span>
            <span aria-hidden="true">·</span>
            <span>{interactiveModel.edges.length} edges</span>
            {interactiveModel.loopCount > 0 && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-[var(--ds-warn)]">
                  {interactiveModel.loopCount} loop{interactiveModel.loopCount === 1 ? '' : 's'}
                </span>
              </>
            )}
          </div>
          <div className="hidden items-center gap-2 sm:flex">
            <span className="text-[var(--ds-good)]">T: True</span>
            <span aria-hidden="true">·</span>
            <span className="text-[var(--ds-bad)]">F: False</span>
            <span aria-hidden="true">·</span>
            <span className="text-[var(--ds-accent)]">Jump/Fall</span>
            <span aria-hidden="true">·</span>
            <span className="text-[var(--ds-warn)]">Loop Back</span>
            {overlayEmulation && hasEmulationResult && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-[var(--ds-call)]">Emulated Trace</span>
              </>
            )}
          </div>
        </div>
      )}

      {/* Interactive SVG Graph Canvas + Bottom-Right SVG Minimap */}
      <div ref={containerRef} className="relative min-h-0 flex-1 overflow-hidden bg-[var(--ds-code)]">
        {!interactiveModel ? (
          <div className="flex h-full items-center justify-center font-mono text-xs text-[var(--ds-muted)]">
            Recovering basic blocks and Sugiyama control-flow layout...
          </div>
        ) : (
          <>
            <svg
              ref={svgRef}
              viewBox={viewBoxStr}
              onWheel={handleWheel}
              onPointerDown={(e) => {
                if (e.button !== 0) return;
                setDragState({
                  kind: 'pan',
                  startClientX: e.clientX,
                  startClientY: e.clientY,
                  origPanX: pan.x,
                  origPanY: pan.y,
                });
              }}
              onPointerMove={handlePointerMove}
              onPointerUp={stopDrag}
              onPointerLeave={stopDrag}
              role="img"
              aria-label={`Interactive Control Flow Graph for ${interactiveModel.functionName}`}
              className="h-full w-full cursor-grab active:cursor-grabbing"
            >
              <defs>
                <pattern
                  id="cfg-dot-grid"
                  width="24"
                  height="24"
                  patternUnits="userSpaceOnUse"
                >
                  <circle cx="2" cy="2" r="1" fill="var(--ds-border)" opacity="0.55" />
                </pattern>
                <marker
                  id="cfg-arrow-true"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--ds-good)" />
                </marker>
                <marker
                  id="cfg-arrow-false"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--ds-bad)" />
                </marker>
                <marker
                  id="cfg-arrow-uncond"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--ds-accent)" />
                </marker>
                <marker
                  id="cfg-arrow-loop"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--ds-warn)" />
                </marker>
                <marker
                  id="cfg-arrow-emu"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--ds-call)" />
                </marker>
              </defs>

              {/* Background Grid */}
              <rect
                x={pan.x - 2000}
                y={pan.y - 2000}
                width={viewWidth + 4000}
                height={viewHeight + 4000}
                fill="url(#cfg-dot-grid)"
              />

              {/* Control-Flow Edges */}
              {interactiveModel.edges.map((edge) => {
                const showEmu = overlayEmulation && edge.emulatedTraversed;
                const effectiveEdge = showEmu ? edge : { ...edge, emulatedTraversed: false };
                const pathD = buildEdgePathD(edge.points);
                const labelPt =
                  edge.points.length >= 2
                    ? {
                        x: Math.round((edge.points[0].x + edge.points[1].x) / 2) + 6,
                        y: Math.round((edge.points[0].y + edge.points[1].y) / 2) + 12,
                      }
                    : null;

                return (
                  <g key={edge.id}>
                    <path
                      d={pathD}
                      fill="none"
                      stroke={edgeStrokeColor(effectiveEdge)}
                      strokeWidth={showEmu ? 2.6 : edge.isBackEdge ? 2.1 : 1.6}
                      strokeDasharray={
                        edge.polarity === 'switch'
                          ? '5 4'
                          : edge.isBackEdge && !showEmu
                          ? '6 3'
                          : undefined
                      }
                      markerEnd={edgeMarkerId(effectiveEdge)}
                    />
                    {labelPt && (edge.label || (showEmu && edge.emulatedCount > 0)) && (
                      <text
                        x={labelPt.x}
                        y={labelPt.y}
                        fill={edgeStrokeColor(effectiveEdge)}
                        fontSize="10"
                        fontFamily="JetBrains Mono, IBM Plex Mono, monospace"
                        fontWeight="600"
                      >
                        {edge.label ?? ''}
                        {showEmu && edge.emulatedCount > 0 ? ` (${edge.emulatedCount}x)` : ''}
                      </text>
                    )}
                  </g>
                );
              })}

              {/* Basic Block Cards */}
              {interactiveModel.nodes.map((node) => {
                const containsSelectedVa =
                  selectedVa >= node.startVa && selectedVa < node.endVa;
                const lines =
                  displayMode === 'ssa_ir'
                    ? node.ssaIrLines
                    : displayMode === 'python'
                    ? node.pythonLines
                    : node.assemblyLines;
                const visibleLines = lines.slice(0, 28);
                const showEmuVisits = overlayEmulation && node.emulatedVisits > 0;

                const borderStroke = node.matchesSearch
                  ? 'var(--ds-warn)'
                  : containsSelectedVa
                  ? 'var(--ds-accent)'
                  : showEmuVisits
                  ? 'var(--ds-call)'
                  : node.isLoopHeader
                  ? 'var(--ds-warn)'
                  : 'var(--ds-border)';

                return (
                  <g
                    key={node.id}
                    transform={`translate(${node.x}, ${node.y})`}
                  >
                    {/* Block Surface */}
                    <rect
                      x={0}
                      y={0}
                      width={node.width}
                      height={node.height}
                      rx={5}
                      fill="var(--ds-panel)"
                      stroke={borderStroke}
                      strokeWidth={containsSelectedVa || node.matchesSearch || showEmuVisits ? 2 : 1.1}
                    />

                    {/* Draggable Block Header */}
                    <g
                      className="cursor-move"
                      onPointerDown={(e) => {
                        e.stopPropagation();
                        if (e.button !== 0) return;
                        setDragState({
                          kind: 'node',
                          nodeVa: node.startVa,
                          startClientX: e.clientX,
                          startClientY: e.clientY,
                          origNodeX: node.x,
                          origNodeY: node.y,
                        });
                      }}
                    >
                      <rect
                        x={1}
                        y={1}
                        width={node.width - 2}
                        height={30}
                        rx={4}
                        fill="var(--ds-header)"
                      />
                      <line
                        x1={0}
                        y1={31}
                        x2={node.width}
                        y2={31}
                        stroke="var(--ds-border)"
                        strokeWidth={1}
                      />

                      {/* Fold/Expand Button */}
                      <g
                        className="cursor-pointer"
                        onPointerDown={(e) => e.stopPropagation()}
                        onClick={(e) => {
                          e.stopPropagation();
                          toggleNodeFold(node.startVa);
                        }}
                      >
                        <rect
                          x={7}
                          y={6}
                          width={18}
                          height={18}
                          rx={3}
                          fill="var(--ds-bg2)"
                          stroke="var(--ds-border)"
                        />
                        <text
                          x={16}
                          y={19}
                          textAnchor="middle"
                          fill="var(--ds-text)"
                          fontSize="11"
                          fontFamily="JetBrains Mono, monospace"
                          fontWeight="700"
                        >
                          {node.isFolded ? '+' : '−'}
                        </text>
                      </g>

                      {/* Block Title & VA */}
                      <text
                        x={32}
                        y={20}
                        fill={
                          node.isEntry
                            ? 'var(--ds-good)'
                            : node.isLoopHeader
                            ? 'var(--ds-warn)'
                            : 'var(--ds-accent)'
                        }
                        fontSize="11.5"
                        fontFamily="JetBrains Mono, IBM Plex Mono, monospace"
                        fontWeight="600"
                      >
                        {node.label.slice(0, 26)}
                      </text>

                      {/* Right Metadata: Loop / Return / Emulator Visits / Patch Trigger */}
                      <text
                        x={onOpenPatchStudio ? node.width - 32 : node.width - 10}
                        y={20}
                        textAnchor="end"
                        fill={showEmuVisits ? 'var(--ds-call)' : 'var(--ds-muted)'}
                        fontSize="10"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {showEmuVisits
                          ? `emu ${node.emulatedVisits}x · `
                          : node.isLoopHeader
                          ? 'loop · '
                          : node.isReturn
                          ? 'ret · '
                          : ''}
                        0x{node.startVa.toString(16)}
                      </text>

                      {onOpenPatchStudio && (
                        <g
                          className="cursor-pointer"
                          onPointerDown={(e) => e.stopPropagation()}
                          onClick={(e) => {
                            e.stopPropagation();
                            onOpenPatchStudio(node.startVa);
                          }}
                        >
                          <rect
                            x={node.width - 25}
                            y={6}
                            width={18}
                            height={18}
                            rx={3}
                            fill="var(--ds-bg2)"
                            stroke="var(--ds-border)"
                          />
                          <text
                            x={node.width - 16}
                            y={19}
                            textAnchor="middle"
                            fill="var(--ds-warn)"
                            fontSize="10"
                            fontFamily="JetBrains Mono, monospace"
                            fontWeight="700"
                          >
                            P
                          </text>
                        </g>
                      )}
                    </g>

                    {/* Block Body Lines (Click any instruction/IR/Python line to sync cursor VA!) */}
                    {!node.isFolded &&
                      visibleLines.map((line, idx) => {
                        const rowY = 36 + idx * 20;
                        const isActiveLine = line.va === selectedVa;
                        const isEmulatedLine = overlayEmulation && (line.emulatedHits ?? 0) > 0;
                        const displayComment = line.comment
                          ? ` ; ${line.comment}`
                          : '';
                        const fullText = `${line.text}${displayComment}`;
                        const clippedText =
                          fullText.length > 42 ? `${fullText.slice(0, 40)}..` : fullText;

                        return (
                          <g
                            key={`${node.id}-${idx}-${line.va}`}
                            className="cursor-pointer"
                            onPointerDown={(e) => e.stopPropagation()}
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectVa(line.va);
                            }}
                          >
                            <rect
                              x={3}
                              y={rowY - 1}
                              width={node.width - 6}
                              height={19}
                              rx={2}
                              fill={
                                isActiveLine
                                  ? 'var(--ds-selection)'
                                  : isEmulatedLine
                                  ? 'var(--ds-bg2)'
                                  : 'transparent'
                              }
                            />
                            <text
                              x={10}
                              y={rowY + 12}
                              fill="var(--ds-faint)"
                              fontSize="10"
                              fontFamily="JetBrains Mono, IBM Plex Mono, monospace"
                            >
                              {line.va.toString(16).slice(-5)}
                            </text>
                            <text
                              x={54}
                              y={rowY + 12}
                              fill={
                                line.patched
                                  ? 'var(--ds-warn)'
                                  : displayMode === 'python'
                                  ? 'var(--ds-good)'
                                  : displayMode === 'ssa_ir'
                                  ? 'var(--ds-call)'
                                  : 'var(--ds-text)'
                              }
                              fontSize="11"
                              fontFamily="JetBrains Mono, IBM Plex Mono, monospace"
                            >
                              {clippedText}
                            </text>
                          </g>
                        );
                      })}
                  </g>
                );
              })}
            </svg>

            {/* Bottom-Right Interactive Graph Minimap */}
            <div className="absolute right-3 bottom-3 overflow-hidden rounded border border-[var(--ds-border)] bg-[var(--ds-panel)]/95 shadow-lg">
              <div className="flex items-center justify-between border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-2 py-0.5 font-mono text-[9px] text-[var(--ds-muted)]">
                <span>Minimap</span>
                {onOpenPatchStudio && (
                  <button
                    type="button"
                    onClick={() => onOpenPatchStudio(selectedVa)}
                    className="inline-flex items-center gap-0.5 text-[var(--ds-warn)] hover:underline"
                  >
                    <Wrench className="h-2.5 w-2.5" />
                    <span>Patch</span>
                  </button>
                )}
              </div>
              <svg
                viewBox={`0 0 ${Math.max(1, interactiveModel.canvasWidth)} ${Math.max(1, interactiveModel.canvasHeight)}`}
                onClick={handleMinimapClick}
                aria-label="CFG overview minimap"
                className="h-28 w-40 cursor-crosshair bg-[var(--ds-code)]"
              >
                {interactiveModel.edges.map((e) => (
                  <path
                    key={`mm-${e.id}`}
                    d={buildEdgePathD(e.points)}
                    fill="none"
                    stroke={edgeStrokeColor(e)}
                    strokeWidth={8}
                    opacity={0.65}
                  />
                ))}
                {interactiveModel.nodes.map((n) => (
                  <rect
                    key={`mm-${n.id}`}
                    x={n.x}
                    y={n.y}
                    width={n.width}
                    height={n.height}
                    rx={10}
                    fill={
                      selectedVa >= n.startVa && selectedVa < n.endVa
                        ? 'var(--ds-accent)'
                        : n.matchesSearch
                        ? 'var(--ds-warn)'
                        : 'var(--ds-bg2)'
                    }
                    stroke="var(--ds-border)"
                    strokeWidth={6}
                  />
                ))}
                {/* Current Viewport Indicator */}
                <rect
                  x={pan.x}
                  y={pan.y}
                  width={viewWidth}
                  height={viewHeight}
                  fill="none"
                  stroke="var(--ds-accent)"
                  strokeWidth={Math.max(8, interactiveModel.canvasWidth * 0.008)}
                />
              </svg>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
