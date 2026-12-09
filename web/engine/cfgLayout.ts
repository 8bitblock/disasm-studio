import type {
  CfgBlockDisplayMode,
  CfgBlockLine,
  CfgEdgePolarity,
  CfgVisualEdge,
  CfgVisualModel,
  CfgVisualNode,
  DecodedInstruction,
  SnippetEmulationResult,
} from '../types';
import { vaToFileOffset } from './binaryParser';
import { decodeInstructionRange, decompileFunction, type DecoderContext } from './x86Decoder';

export interface BuildCfgOptions {
  displayMode?: CfgBlockDisplayMode;
  foldedBlockVas?: Set<number>;
  searchQuery?: string;
  manualOffsets?: Map<number, { dx: number; dy: number }>;
  emulation?: SnippetEmulationResult | null;
}

const NODE_WIDTH = 368;
const HEADER_HEIGHT = 32;
const LINE_HEIGHT = 20;
const NODE_PAD_Y = 12;
const LAYER_GAP_Y = 76;
const SIBLING_GAP_X = 44;
const CANVAS_MARGIN = 64;

interface RawBlock {
  startVa: number;
  endVa: number;
  instructions: DecodedInstruction[];
  preds: number[];
  succs: Array<{ toVa: number; polarity: CfgEdgePolarity; label?: string }>;
}

function estimateNodeHeight(
  node: Pick<CfgVisualNode, 'isFolded' | 'assemblyLines' | 'ssaIrLines' | 'pythonLines'>,
  mode: CfgBlockDisplayMode
): number {
  if (node.isFolded) {
    return HEADER_HEIGHT + 10;
  }
  const lines =
    mode === 'ssa_ir'
      ? node.ssaIrLines
      : mode === 'python'
      ? node.pythonLines
      : node.assemblyLines;
  const count = Math.max(1, Math.min(28, lines.length));
  return HEADER_HEIGHT + NODE_PAD_Y + count * LINE_HEIGHT;
}

function routeCfgEdgeWaypoints(
  from: CfgVisualNode,
  to: CfgVisualNode,
  polarity: CfgEdgePolarity,
  isBackEdge: boolean
): Array<{ x: number; y: number }> {
  const outOffset =
    polarity === 'true' ? -22 : polarity === 'false' ? 22 : 0;
  const startX = Math.round(from.x + from.width / 2 + outOffset);
  const startY = Math.round(from.y + from.height);
  const endX = Math.round(to.x + to.width / 2);
  const endY = Math.round(to.y);

  if (isBackEdge || endY <= startY + 12) {
    // Route loop back-edges cleanly around the outer corridor of the two blocks
    const corridorX = Math.round(Math.max(from.x + from.width, to.x + to.width) + 34);
    return [
      { x: startX, y: startY },
      { x: startX, y: startY + 20 },
      { x: corridorX, y: startY + 20 },
      { x: corridorX, y: Math.max(16, endY - 22) },
      { x: endX, y: Math.max(16, endY - 22) },
      { x: endX, y: endY },
    ];
  }

  const midY = Math.round(startY + (endY - startY) * 0.5);
  return [
    { x: startX, y: startY },
    { x: startX, y: midY },
    { x: endX, y: midY },
    { x: endX, y: endY },
  ];
}

/**
 * Recompute edge waypoints and canvas bounding box after interactive node dragging or folding.
 */
export function recomputeCfgEdgesAndBounds(
  model: CfgVisualModel,
  displayMode: CfgBlockDisplayMode = 'assembly'
): CfgVisualModel {
  const nodeByVa = new Map<number, CfgVisualNode>();
  let maxRight = 640;
  let maxBottom = 420;

  const updatedNodes = model.nodes.map((n) => {
    const height = estimateNodeHeight(n, displayMode);
    const copy: CfgVisualNode = { ...n, height };
    nodeByVa.set(copy.startVa, copy);
    maxRight = Math.max(maxRight, copy.x + copy.width + CANVAS_MARGIN * 2);
    maxBottom = Math.max(maxBottom, copy.y + copy.height + CANVAS_MARGIN * 2);
    return copy;
  });

  const updatedEdges = model.edges.map((e) => {
    const from = nodeByVa.get(e.fromVa);
    const to = nodeByVa.get(e.toVa);
    if (!from || !to) return e;
    const points = routeCfgEdgeWaypoints(from, to, e.polarity, e.isBackEdge);
    for (const pt of points) {
      maxRight = Math.max(maxRight, pt.x + CANVAS_MARGIN);
      maxBottom = Math.max(maxBottom, pt.y + CANVAS_MARGIN);
    }
    return { ...e, points };
  });

  return {
    ...model,
    nodes: updatedNodes,
    edges: updatedEdges,
    canvasWidth: Math.ceil(maxRight),
    canvasHeight: Math.ceil(maxBottom),
  };
}

/**
 * Recover basic blocks for `functionVa`, project Assembly, SSA Micro-IR, and Python 3
 * representations onto each block card, detect natural loop back-edges, compute a deterministic
 * Sugiyama hierarchical layout with barycenter crossing minimization, and overlay Snippet
 * Emulator execution counts when available.
 */
export function buildCfgVisualModel(
  ctx: DecoderContext,
  functionVa: number,
  options: BuildCfgOptions = {}
): CfgVisualModel | null {
  const fnMeta =
    ctx.meta.functions.find((f) => f.va === functionVa) ??
    ctx.meta.functions.find((f) => functionVa >= f.va && functionVa < f.va + Math.max(f.size, 32));
  const baseVa = fnMeta ? fnMeta.va : functionVa;
  const fnName = fnMeta ? fnMeta.name : `sub_${baseVa.toString(16)}`;
  const startOff = vaToFileOffset(ctx.meta.sections, baseVa);
  if (startOff < 0 || startOff >= ctx.bytes.length) return null;

  const maxSpan = Math.min(Math.max(fnMeta?.size ?? 192, 96), 4096);
  const rawInsns = decodeInstructionRange(ctx, startOff, baseVa, maxSpan, 512);
  if (rawInsns.length === 0) return null;

  // Trim linear instruction stream at function boundary (stop at trailing padding after final reachable branch/ret)
  const insns: DecodedInstruction[] = [];
  let maxTargetWithinFn = baseVa;
  for (const ins of rawInsns) {
    if ((ins.flow === 'jcc' || ins.flow === 'jmp') && ins.targetVa !== undefined) {
      if (ins.targetVa >= baseVa && ins.targetVa < baseVa + maxSpan) {
        maxTargetWithinFn = Math.max(maxTargetWithinFn, ins.targetVa);
      }
    }
    insns.push(ins);
    if ((ins.flow === 'ret' || ins.flow === 'trap') && ins.va >= maxTargetWithinFn) {
      break;
    }
    if (insns.length > 1 && ins.functionHeader && ins.va > maxTargetWithinFn) {
      insns.pop();
      break;
    }
  }
  if (insns.length === 0) return null;

  const fnStart = insns[0].va;
  const fnEnd = insns[insns.length - 1].va + insns[insns.length - 1].size;
  const insnVaSet = new Set(insns.map((i) => i.va));

  // 1. Identify basic block leaders
  const leaders = new Set<number>([fnStart]);
  for (let i = 0; i < insns.length; i++) {
    const ins = insns[i];
    const next = insns[i + 1];
    if (ins.flow === 'jcc' || ins.flow === 'jmp') {
      if (ins.targetVa !== undefined && insnVaSet.has(ins.targetVa)) {
        leaders.add(ins.targetVa);
      }
      if (next) leaders.add(next.va);
    } else if (ins.flow === 'ret' || ins.flow === 'trap') {
      if (next) leaders.add(next.va);
    }
  }

  const orderedLeaders = Array.from(leaders).sort((a, b) => a - b);
  const rawBlocks: RawBlock[] = [];
  const blockByVa = new Map<number, RawBlock>();

  for (let b = 0; b < orderedLeaders.length; b++) {
    const bStart = orderedLeaders[b];
    const bLimit = b + 1 < orderedLeaders.length ? orderedLeaders[b + 1] : fnEnd + 1;
    const slice = insns.filter((ins) => ins.va >= bStart && ins.va < bLimit);
    if (slice.length === 0) continue;
    const last = slice[slice.length - 1];
    const blk: RawBlock = {
      startVa: bStart,
      endVa: last.va + last.size,
      instructions: slice,
      preds: [],
      succs: [],
    };
    rawBlocks.push(blk);
    blockByVa.set(bStart, blk);
  }

  // 2. Wire intra-procedural control-flow edges
  for (let i = 0; i < rawBlocks.length; i++) {
    const blk = rawBlocks[i];
    const last = blk.instructions[blk.instructions.length - 1];
    const fallthroughBlk = rawBlocks[i + 1];

    if (last.flow === 'jcc') {
      if (last.targetVa !== undefined && blockByVa.has(last.targetVa)) {
        blk.succs.push({
          toVa: last.targetVa,
          polarity: 'true',
          label: `T (${last.mnemonic})`,
        });
      }
      if (fallthroughBlk) {
        blk.succs.push({
          toVa: fallthroughBlk.startVa,
          polarity: 'false',
          label: 'F',
        });
      }
    } else if (last.flow === 'jmp') {
      if (last.targetVa !== undefined && blockByVa.has(last.targetVa)) {
        blk.succs.push({
          toVa: last.targetVa,
          polarity: 'unconditional',
        });
      }
    } else if (last.flow !== 'ret' && last.flow !== 'trap') {
      if (fallthroughBlk) {
        blk.succs.push({
          toVa: fallthroughBlk.startVa,
          polarity: 'unconditional',
        });
      }
    }
  }

  for (const blk of rawBlocks) {
    for (const s of blk.succs) {
      const target = blockByVa.get(s.toVa);
      if (target && !target.preds.includes(blk.startVa)) {
        target.preds.push(blk.startVa);
      }
    }
  }

  // 3. DFS natural loop / back-edge detection
  const state = new Map<number, 'visiting' | 'visited'>();
  const backEdgeKeys = new Set<string>();
  const loopHeaders = new Set<number>();

  const dfs = (va: number) => {
    state.set(va, 'visiting');
    const blk = blockByVa.get(va);
    if (blk) {
      for (const s of blk.succs) {
        const st = state.get(s.toVa);
        if (st === 'visiting') {
          backEdgeKeys.add(`${va}->${s.toVa}`);
          loopHeaders.add(s.toVa);
        } else if (!st) {
          dfs(s.toVa);
        }
      }
    }
    state.set(va, 'visited');
  };
  if (rawBlocks.length > 0) {
    dfs(rawBlocks[0].startVa);
    for (const blk of rawBlocks) {
      if (!state.has(blk.startVa)) dfs(blk.startVa);
    }
  }

  // 4. Sugiyama DAG layering (longest path on DAG after ignoring back-edges)
  const layerByVa = new Map<number, number>();
  for (const blk of rawBlocks) layerByVa.set(blk.startVa, 0);

  for (let pass = 0; pass < rawBlocks.length; pass++) {
    let changed = false;
    for (const blk of rawBlocks) {
      const curL = layerByVa.get(blk.startVa) ?? 0;
      for (const s of blk.succs) {
        if (backEdgeKeys.has(`${blk.startVa}->${s.toVa}`)) continue;
        const nextL = curL + 1;
        if (nextL > (layerByVa.get(s.toVa) ?? 0)) {
          layerByVa.set(s.toVa, nextL);
          changed = true;
        }
      }
    }
    if (!changed) break;
  }

  const maxLayer = Math.max(0, ...Array.from(layerByVa.values()));
  const layers: number[][] = Array.from({ length: maxLayer + 1 }, () => []);
  for (const blk of rawBlocks) {
    layers[layerByVa.get(blk.startVa) ?? 0].push(blk.startVa);
  }

  // 5. 4-pass barycenter crossing reduction across layers
  const posInLayer = new Map<number, number>();
  const refreshLayerPos = () => {
    for (const layer of layers) {
      layer.forEach((va, idx) => posInLayer.set(va, idx));
    }
  };
  refreshLayerPos();

  for (let sweep = 0; sweep < 4; sweep++) {
    for (let l = 1; l <= maxLayer; l++) {
      layers[l].sort((a, b) => {
        const predsA = (blockByVa.get(a)?.preds ?? []).filter(
          (p) => !backEdgeKeys.has(`${p}->${a}`)
        );
        const predsB = (blockByVa.get(b)?.preds ?? []).filter(
          (p) => !backEdgeKeys.has(`${p}->${b}`)
        );
        const baryA =
          predsA.length > 0
            ? predsA.reduce((acc, p) => acc + (posInLayer.get(p) ?? 0), 0) / predsA.length
            : posInLayer.get(a) ?? 0;
        const baryB =
          predsB.length > 0
            ? predsB.reduce((acc, p) => acc + (posInLayer.get(p) ?? 0), 0) / predsB.length
            : posInLayer.get(b) ?? 0;
        return baryA !== baryB ? baryA - baryB : a - b;
      });
      refreshLayerPos();
    }
  }

  // 6. Lift function once to project SSA Micro-IR and Structured Python 3 onto basic block cards
  const decomp = decompileFunction(ctx, baseVa);

  // Emulator hit maps (instruction VA -> hit count, block VA -> visit count, edge -> traversal count)
  const insnEmuHits = new Map<number, number>();
  const blockEmuVisits = new Map<number, number>();
  const edgeEmuCounts = new Map<string, number>();

  const findOwningBlockVa = (va: number): number | undefined => {
    for (const blk of rawBlocks) {
      if (va >= blk.startVa && va < blk.endVa) return blk.startVa;
    }
    return undefined;
  };

  if (options.emulation && options.emulation.trace.length > 0) {
    let prevBlockVa: number | undefined;
    for (const step of options.emulation.trace) {
      insnEmuHits.set(step.va, (insnEmuHits.get(step.va) ?? 0) + 1);
      const bVa = findOwningBlockVa(step.va);
      if (bVa !== undefined && bVa !== prevBlockVa) {
        blockEmuVisits.set(bVa, (blockEmuVisits.get(bVa) ?? 0) + 1);
        if (prevBlockVa !== undefined) {
          const eKey = `${prevBlockVa}->${bVa}`;
          edgeEmuCounts.set(eKey, (edgeEmuCounts.get(eKey) ?? 0) + 1);
        }
        prevBlockVa = bVa;
      }
    }
  }

  const displayMode: CfgBlockDisplayMode = options.displayMode ?? 'assembly';
  const foldedSet = options.foldedBlockVas ?? new Set<number>();
  const query = (options.searchQuery ?? '').trim().toLowerCase();

  // 7. Build CfgVisualNode projections
  const preliminaryNodes = new Map<number, CfgVisualNode>();
  let matchedBlockCount = 0;

  rawBlocks.forEach((blk, idx) => {
    const assemblyLines: CfgBlockLine[] = blk.instructions.map((ins) => {
      const comment = ins.stringPreview ?? ins.calleePreview ?? ins.symbolComment;
      return {
        va: ins.va,
        bytesHex: ins.bytesHex,
        mnemonic: ins.mnemonic,
        text: `${ins.mnemonic}${ins.operands ? ` ${ins.operands}` : ''}`,
        comment,
        patched: ins.patched,
        emulatedHits: insnEmuHits.get(ins.va) ?? 0,
      };
    });

    const ssaIrLines: CfgBlockLine[] = decomp.irLines
      .filter(
        (l) =>
          l.kind === 'ir_op' &&
          l.va !== undefined &&
          l.va >= blk.startVa &&
          l.va < blk.endVa
      )
      .map((l) => ({
        va: l.va ?? blk.startVa,
        text: l.text.trim(),
        emulatedHits: l.va !== undefined ? insnEmuHits.get(l.va) ?? 0 : 0,
      }));
    if (ssaIrLines.length === 0) {
      ssaIrLines.push({
        va: blk.startVa,
        text: `; frame/control block @ 0x${blk.startVa.toString(16)}`,
      });
    }

    const pythonLines: CfgBlockLine[] = decomp.pythonLines
      .filter(
        (l) =>
          l.kind !== 'signature' &&
          l.va !== undefined &&
          l.va >= blk.startVa &&
          l.va < blk.endVa &&
          !(idx === 0 && l.text.includes('"""Lifted from'))
      )
      .map((l) => ({
        va: l.va ?? blk.startVa,
        text: l.text.replace(/^ {4}/, ''),
        emulatedHits: l.va !== undefined ? insnEmuHits.get(l.va) ?? 0 : 0,
      }));
    if (pythonLines.length === 0) {
      const lastInsn = blk.instructions[blk.instructions.length - 1];
      pythonLines.push({
        va: lastInsn.va,
        text:
          lastInsn.flow === 'ret'
            ? 'return rax'
            : lastInsn.flow === 'jcc'
            ? `# branch ${lastInsn.mnemonic} ${lastInsn.operands}`
            : '# prologue / fallthrough',
      });
    }

    const isEntry = idx === 0;
    const last = blk.instructions[blk.instructions.length - 1];
    const isReturn = last.flow === 'ret';
    const isLoopHeader = loopHeaders.has(blk.startVa);
    const isFolded = foldedSet.has(blk.startVa);
    const label = isEntry
      ? `${fnName} (entry)`
      : `loc_${blk.startVa.toString(16)}`;

    let matchesSearch = false;
    if (query.length > 0) {
      const hay = [
        label,
        `0x${blk.startVa.toString(16)}`,
        ...assemblyLines.map((l) => `${l.text} ${l.comment ?? ''}`),
        ...ssaIrLines.map((l) => l.text),
        ...pythonLines.map((l) => l.text),
      ]
        .join(' ')
        .toLowerCase();
      matchesSearch = hay.includes(query);
      if (matchesSearch) matchedBlockCount++;
    }

    const node: CfgVisualNode = {
      id: `bb_${blk.startVa.toString(16)}`,
      startVa: blk.startVa,
      endVa: blk.endVa,
      label,
      layer: layerByVa.get(blk.startVa) ?? 0,
      orderInLayer: posInLayer.get(blk.startVa) ?? 0,
      x: 0,
      y: 0,
      width: NODE_WIDTH,
      height: HEADER_HEIGHT + NODE_PAD_Y + LINE_HEIGHT,
      isEntry,
      isReturn,
      isLoopHeader,
      isFolded,
      matchesSearch,
      emulatedVisits: blockEmuVisits.get(blk.startVa) ?? 0,
      preds: [...blk.preds],
      succs: blk.succs.map((s) => s.toVa),
      assemblyLines,
      ssaIrLines,
      pythonLines,
    };
    node.height = estimateNodeHeight(node, displayMode);
    preliminaryNodes.set(blk.startVa, node);
  });

  // 8. Assign X/Y coordinates centered across the widest layer + apply manual drag deltas
  const maxCols = Math.max(1, ...layers.map((l) => l.length));
  const fullInnerWidth = maxCols * NODE_WIDTH + (maxCols - 1) * SIBLING_GAP_X;
  let curY = CANVAS_MARGIN;

  for (let l = 0; l <= maxLayer; l++) {
    const rowVas = layers[l];
    if (rowVas.length === 0) continue;
    const rowWidth = rowVas.length * NODE_WIDTH + (rowVas.length - 1) * SIBLING_GAP_X;
    const rowStartX = CANVAS_MARGIN + Math.round((fullInnerWidth - rowWidth) / 2);
    let maxRowHeight = 0;

    rowVas.forEach((va, colIdx) => {
      const node = preliminaryNodes.get(va);
      if (!node) return;
      const manual = options.manualOffsets?.get(va);
      node.x = Math.max(16, rowStartX + colIdx * (NODE_WIDTH + SIBLING_GAP_X) + (manual?.dx ?? 0));
      node.y = Math.max(16, curY + (manual?.dy ?? 0));
      maxRowHeight = Math.max(maxRowHeight, node.height);
    });

    curY += maxRowHeight + LAYER_GAP_Y;
  }

  // 9. Build edges and compute routed waypoints
  const nodes = Array.from(preliminaryNodes.values());
  const edges: CfgVisualEdge[] = [];
  for (const blk of rawBlocks) {
    for (const s of blk.succs) {
      const eKey = `${blk.startVa}->${s.toVa}`;
      const isBackEdge = backEdgeKeys.has(eKey);
      const emuCount = edgeEmuCounts.get(eKey) ?? 0;
      edges.push({
        id: `edge_${blk.startVa.toString(16)}_${s.toVa.toString(16)}_${s.polarity}`,
        fromVa: blk.startVa,
        toVa: s.toVa,
        polarity: isBackEdge && s.polarity === 'unconditional' ? 'loop' : s.polarity,
        isBackEdge,
        emulatedTraversed: emuCount > 0,
        emulatedCount: emuCount,
        label: isBackEdge ? (s.label ? `${s.label} · loop` : 'loop') : s.label,
        points: [],
      });
    }
  }

  return recomputeCfgEdgesAndBounds(
    {
      functionVa: baseVa,
      functionName: fnName,
      nodes,
      edges,
      canvasWidth: fullInnerWidth + CANVAS_MARGIN * 2,
      canvasHeight: curY + CANVAS_MARGIN,
      loopCount: backEdgeKeys.size,
      matchedBlockCount,
    },
    displayMode
  );
}
