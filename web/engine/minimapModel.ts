import type {
  BinaryMetadataSnapshot,
  BreakpointRecord,
  BytePatchRecord,
  MinimapBin,
  MinimapModel,
} from '../types';
import type { VirtualDisassemblyTopology } from './virtualTopology';

/**
 * Compute an O(P + F + B) 96-bin disassembly minimap model over the entire
 * virtual topology (including 64+ MB / >16.7M-row images) without decoding pages.
 */
export function buildMinimapModel(
  meta: BinaryMetadataSnapshot,
  topology: VirtualDisassemblyTopology,
  breakpoints: BreakpointRecord[],
  patches: BytePatchRecord[],
  selectedVa: number,
  binCount = 96
): MinimapModel {
  const safeBins = Math.max(8, Math.min(256, Math.floor(binCount)));
  const totalRows = Math.max(1, topology.totalRows);
  const rowsPerBin = totalRows / safeBins;

  const bins: MinimapBin[] = [];
  for (let i = 0; i < safeBins; i++) {
    const startRow = Math.floor(i * rowsPerBin);
    const endRow = Math.min(totalRows - 1, Math.max(startRow, Math.floor((i + 1) * rowsPerBin) - 1));
    bins.push({
      index: i,
      startRow,
      endRow,
      startVa: meta.imageBase,
      endVa: meta.imageBase,
      sectionName: meta.sections[0]?.name ?? '.text',
      executableRatio: 0,
      functionDensity: 0,
      hasEntryPoint: false,
      hasSelection: false,
      breakpointVas: [],
      patchedCount: 0,
    });
  }

  // Sweep 4 KiB descriptors once in O(P)
  const binTotalPages = new Float64Array(safeBins);
  const binExecPages = new Float64Array(safeBins);
  const binAssignedRange = new Uint8Array(safeBins);

  let runningRow = 0;
  for (let p = 0; p < topology.totalPages; p++) {
    const desc = topology.descriptors[p];
    const pRows = topology.getPageRowCount(p);
    const midRow = runningRow + pRows * 0.5;
    const binIdx = Math.max(0, Math.min(safeBins - 1, Math.floor(midRow / rowsPerBin)));
    const bin = bins[binIdx];

    if (!binAssignedRange[binIdx]) {
      bin.startVa = desc.startVa;
      bin.endVa = desc.endVa;
      bin.sectionName = desc.sectionName;
      binAssignedRange[binIdx] = 1;
    } else {
      if (desc.startVa < bin.startVa) bin.startVa = desc.startVa;
      if (desc.endVa > bin.endVa) bin.endVa = desc.endVa;
      if (desc.executable) bin.sectionName = desc.sectionName;
    }

    binTotalPages[binIdx] += 1;
    if (desc.executable) binExecPages[binIdx] += 1;
    runningRow += pRows;
  }

  // Fill any empty bins (when totalPages < safeBins on tiny binaries) using locateRow
  for (let i = 0; i < safeBins; i++) {
    const bin = bins[i];
    if (!binAssignedRange[i]) {
      const hitStart = topology.locateRow(bin.startRow);
      const hitEnd = topology.locateRow(bin.endRow);
      if (hitStart) {
        bin.startVa = hitStart.instruction?.va ?? hitStart.descriptor.startVa;
        bin.sectionName = hitStart.descriptor.sectionName;
        bin.executableRatio = hitStart.descriptor.executable ? 1 : 0;
      }
      if (hitEnd) {
        bin.endVa =
          hitEnd.instruction !== undefined
            ? hitEnd.instruction.va + hitEnd.instruction.size
            : hitEnd.descriptor.endVa;
      }
    } else {
      bin.executableRatio =
        binTotalPages[i] > 0 ? Math.round((binExecPages[i] / binTotalPages[i]) * 100) / 100 : 0;
    }
  }

  // Accumulate function density in O(F log P)
  const fnCounts = new Uint32Array(safeBins);
  let maxFnInBin = 1;
  for (const fn of meta.functions) {
    const loc = topology.vaToGlobalRow(fn.va);
    if (!loc) continue;
    const bIdx = Math.max(0, Math.min(safeBins - 1, Math.floor(loc.globalRow / rowsPerBin)));
    fnCounts[bIdx]++;
    if (fnCounts[bIdx] > maxFnInBin) maxFnInBin = fnCounts[bIdx];
  }
  for (let i = 0; i < safeBins; i++) {
    bins[i].functionDensity = Math.round((fnCounts[i] / maxFnInBin) * 100) / 100;
  }

  // Entry point & selected VA markers
  const entryLoc = topology.vaToGlobalRow(meta.entryPointVa);
  if (entryLoc) {
    const bIdx = Math.max(0, Math.min(safeBins - 1, Math.floor(entryLoc.globalRow / rowsPerBin)));
    bins[bIdx].hasEntryPoint = true;
  }

  const selLoc = topology.vaToGlobalRow(selectedVa);
  if (selLoc) {
    const bIdx = Math.max(0, Math.min(safeBins - 1, Math.floor(selLoc.globalRow / rowsPerBin)));
    bins[bIdx].hasSelection = true;
  }

  // Active breakpoints sorted by VA
  const orderedBreakpoints = breakpoints
    .filter((bp) => bp.mode !== 'disabled')
    .map((bp) => bp.va)
    .sort((a, b) => a - b);

  for (const bpVa of orderedBreakpoints) {
    const bpLoc = topology.vaToGlobalRow(bpVa);
    if (!bpLoc) continue;
    const bIdx = Math.max(0, Math.min(safeBins - 1, Math.floor(bpLoc.globalRow / rowsPerBin)));
    if (!bins[bIdx].breakpointVas.includes(bpVa)) {
      bins[bIdx].breakpointVas.push(bpVa);
    }
  }

  // Active patches
  for (const patch of patches) {
    if (!patch.enabled) continue;
    const pLoc = topology.vaToGlobalRow(patch.va);
    if (!pLoc) continue;
    const bIdx = Math.max(0, Math.min(safeBins - 1, Math.floor(pLoc.globalRow / rowsPerBin)));
    bins[bIdx].patchedCount++;
  }

  return {
    binCount: safeBins,
    totalRows,
    bins,
    orderedBreakpoints,
  };
}

/**
 * Cycle forward through ordered active breakpoints, wrapping cleanly to index 0 after the highest VA.
 */
export function findNextBreakpointVa(orderedBreakpoints: number[], currentVa: number): number | null {
  if (orderedBreakpoints.length === 0) return null;
  for (const va of orderedBreakpoints) {
    if (va > currentVa) return va;
  }
  return orderedBreakpoints[0];
}
