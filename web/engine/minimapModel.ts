import type {
  BinarySection,
  CodePageDescriptor,
  FunctionEntry,
  ParsedBinarySummary,
} from '../types';

export interface MinimapSectionBand {
  sectionIndex: number;
  name: string;
  startRow: number;
  endRow: number;
  startRatio: number;
  heightRatio: number;
  startVa: number;
  endVa: number;
  permissions: string;
  entropy: number;
  highEntropy: boolean;
  writable: boolean;
}

export interface MinimapDensityBin {
  binIndex: number;
  startRow: number;
  endRow: number;
  startVa: number;
  endVa: number;
  sectionName: string;
  functionStartCount: number;
  coveredRows: number;
  density: number; // normalized [0, 1]
  leadFunctionName: string | null;
  leadFunctionVa: number | null;
}

export interface MinimapMarker {
  va: number;
  virtualRow: number;
  ratio: number; // [0, 1]
  label?: string;
}

export interface MinimapImageSectionSegment {
  sectionIndex: number;
  name: string;
  startRatio: number;
  heightRatio: number;
  startVa: number;
  byteSpan: number;
  permissions: string;
  executable: boolean;
  writable: boolean;
  highEntropy: boolean;
}

export interface DisassemblyMinimapModel {
  totalRows: number;
  binCount: number;
  maxFunctionsPerBin: number;
  totalFunctionsMapped: number;
  totalSectionsCount: number;
  imageSectionSegments: MinimapImageSectionSegment[];
  sectionBands: MinimapSectionBand[];
  bins: MinimapDensityBin[];
}

export interface MinimapViewportLens {
  topRatio: number;
  heightRatio: number;
}

function formatPermissions(sec: BinarySection | undefined): string {
  if (!sec) return 'R-X';
  return `${sec.readable ? 'R' : '-'}${sec.writable ? 'W' : '-'}${sec.executable ? 'X' : '-'}`;
}

/**
 * Interpolates a virtual row index to an estimated Virtual Address using the sorted
 * 4 KiB CodePage topology in O(log P) time.
 */
export function estimateVaAtVirtualRow(
  pages: CodePageDescriptor[],
  totalRows: number,
  virtualRow: number,
  getPageStartRow?: (pageIndex: number) => number,
  getPageWeight?: (pageIndex: number) => number
): { va: number; sectionName: string } {
  if (pages.length === 0 || totalRows <= 0) {
    return { va: 0, sectionName: '.text' };
  }

  const clampedRow = Math.max(0, Math.min(totalRows - 1, Math.floor(virtualRow)));
  let lo = 0;
  let hi = pages.length - 1;
  let best = 0;

  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const startRow = getPageStartRow
      ? getPageStartRow(mid)
      : pages[mid].cumulativeRowStart;
    const weight = getPageWeight
      ? Math.max(1, getPageWeight(mid))
      : Math.max(1, pages[mid].estimatedRows);
    if (clampedRow < startRow) {
      hi = mid - 1;
    } else if (clampedRow >= startRow + weight) {
      best = mid;
      lo = mid + 1;
    } else {
      best = mid;
      break;
    }
  }

  const p = pages[best];
  const pStart = getPageStartRow
    ? getPageStartRow(best)
    : p.cumulativeRowStart;
  const pWeight = getPageWeight
    ? Math.max(1, getPageWeight(best))
    : Math.max(1, p.estimatedRows);
  const frac = Math.max(0, Math.min(1, (clampedRow - pStart) / pWeight));
  const va = Math.round(p.startVa + frac * p.byteLength);
  return { va, sectionName: p.sectionName };
}

/**
 * Builds an O(P + F + B) aggregated minimap density model across the entire binary's
 * virtualized instruction topology (from 16 KB samples up to 64+ MB / 16.7M-row images).
 */
export function buildDisassemblyMinimapModel(params: {
  summary: ParsedBinarySummary | null;
  totalRows: number;
  binCount?: number;
  locateAddress: (va: number) => {
    pageIndex: number;
    virtualRow: number;
    exact: boolean;
  } | null;
  getPageStartRow?: (pageIndex: number) => number;
  getPageWeight?: (pageIndex: number) => number;
}): DisassemblyMinimapModel {
  const {
    summary,
    totalRows,
    binCount = 96,
    locateAddress,
    getPageStartRow,
    getPageWeight,
  } = params;

  const safeBins = Math.max(16, Math.min(256, Math.floor(binCount)));
  if (!summary || totalRows <= 0 || summary.pages.length === 0) {
    return {
      totalRows: 0,
      binCount: safeBins,
      maxFunctionsPerBin: 0,
      totalFunctionsMapped: 0,
      totalSectionsCount: 0,
      imageSectionSegments: [],
      sectionBands: [],
      bins: [],
    };
  }

  const pages = summary.pages;
  const sectionsByIdx = new Map<number, BinarySection>();
  for (const s of summary.sections) {
    sectionsByIdx.set(s.index, s);
  }

  // 1. Aggregate contiguous page spans by section into MinimapSectionBands
  const sectionBands: MinimapSectionBand[] = [];
  let curSecIdx = pages[0].sectionIndex;
  let bandStartPage = 0;

  const flushBand = (startPageIdx: number, endPageIdxInclusive: number) => {
    const firstP = pages[startPageIdx];
    const lastP = pages[endPageIdxInclusive];
    const startRow = getPageStartRow
      ? getPageStartRow(startPageIdx)
      : firstP.cumulativeRowStart;
    const lastStart = getPageStartRow
      ? getPageStartRow(endPageIdxInclusive)
      : lastP.cumulativeRowStart;
    const lastWeight = getPageWeight
      ? Math.max(1, getPageWeight(endPageIdxInclusive))
      : Math.max(1, lastP.estimatedRows);
    const endRow = Math.min(totalRows, lastStart + lastWeight);
    const sec = sectionsByIdx.get(firstP.sectionIndex);
    const entropy = sec?.entropy ?? 0;

    sectionBands.push({
      sectionIndex: firstP.sectionIndex,
      name: firstP.sectionName,
      startRow,
      endRow,
      startRatio: startRow / totalRows,
      heightRatio: Math.max(0.015, (endRow - startRow) / totalRows),
      startVa: firstP.startVa,
      endVa: lastP.startVa + lastP.byteLength,
      permissions: formatPermissions(sec),
      entropy,
      highEntropy: entropy >= 7.2,
      writable: Boolean(sec?.writable),
    });
  };

  for (let i = 1; i < pages.length; i++) {
    if (pages[i].sectionIndex !== curSecIdx) {
      flushBand(bandStartPage, i - 1);
      curSecIdx = pages[i].sectionIndex;
      bandStartPage = i;
    }
  }
  flushBand(bandStartPage, pages.length - 1);

  // Also include non-executable mapped data sections (.rdata / .pdata) as trailing contextual metadata if desired?
  // Note: virtual rows map executable CodePages, so keeping sectionBands strictly aligned 1:1 with [0, totalRows)
  // ensures clicking any Y-coordinate on the minimap lands at the exact matching section & VA in disassembly!

  // 2. Initialize vertical density buckets across [0, totalRows)
  const rowsPerBin = totalRows / safeBins;
  const bins: MinimapDensityBin[] = new Array(safeBins);

  for (let b = 0; b < safeBins; b++) {
    const startRow = Math.floor(b * rowsPerBin);
    const endRow =
      b === safeBins - 1
        ? totalRows
        : Math.max(startRow + 1, Math.floor((b + 1) * rowsPerBin));
    const startEst = estimateVaAtVirtualRow(
      pages,
      totalRows,
      startRow,
      getPageStartRow,
      getPageWeight
    );
    const endEst = estimateVaAtVirtualRow(
      pages,
      totalRows,
      Math.max(startRow, endRow - 1),
      getPageStartRow,
      getPageWeight
    );

    bins[b] = {
      binIndex: b,
      startRow,
      endRow,
      startVa: startEst.va,
      endVa: Math.max(startEst.va + 4, endEst.va),
      sectionName: startEst.sectionName,
      functionStartCount: 0,
      coveredRows: 0,
      density: 0,
      leadFunctionName: null,
      leadFunctionVa: null,
    };
  }

  // 3. Project discovered FunctionEntry records onto bins in O(F log P)
  const firstPageVa = pages[0].startVa;
  const lastPage = pages[pages.length - 1];
  const lastPageEndVa = lastPage.startVa + lastPage.byteLength;

  let totalFunctionsMapped = 0;
  for (const fn of summary.functions) {
    if (fn.va < firstPageVa || fn.va >= lastPageEndVa) continue;
    const startLoc = locateAddress(fn.va);
    if (!startLoc) continue;

    totalFunctionsMapped++;
    const startBin = Math.max(
      0,
      Math.min(safeBins - 1, Math.floor(startLoc.virtualRow / rowsPerBin))
    );
    const targetBin = bins[startBin];
    targetBin.functionStartCount++;

    // Prefer named (non-guessed) symbols as lead function label for hover tooltip
    if (
      targetBin.leadFunctionName === null ||
      (!fn.guessed && targetBin.leadFunctionName.startsWith('sub_'))
    ) {
      targetBin.leadFunctionName = fn.name;
      targetBin.leadFunctionVa = fn.va;
    }

    const estFnRows = Math.max(1, Math.ceil(Math.max(8, fn.size) / 4));
    const fnEndRow = Math.min(totalRows, startLoc.virtualRow + estFnRows);
    const endBin = Math.max(
      startBin,
      Math.min(safeBins - 1, Math.floor((fnEndRow - 1) / rowsPerBin))
    );

    for (let b = startBin; b <= endBin; b++) {
      const overlapStart = Math.max(bins[b].startRow, startLoc.virtualRow);
      const overlapEnd = Math.min(bins[b].endRow, fnEndRow);
      if (overlapEnd > overlapStart) {
        bins[b].coveredRows += overlapEnd - overlapStart;
      }
    }
  }

  // 4. Normalize combined function start + coverage density to [0, 1]
  let maxStarts = 0;
  for (let b = 0; b < safeBins; b++) {
    if (bins[b].functionStartCount > maxStarts) {
      maxStarts = bins[b].functionStartCount;
    }
  }

  for (let b = 0; b < safeBins; b++) {
    const binSpan = Math.max(1, bins[b].endRow - bins[b].startRow);
    const coverageRatio = Math.min(1, bins[b].coveredRows / binSpan);
    const startRatio =
      maxStarts > 0
        ? Math.log1p(bins[b].functionStartCount) / Math.log1p(maxStarts)
        : 0;

    if (totalFunctionsMapped === 0) {
      // Packed / raw stub with 0 discovered functions: show baseline section activity
      bins[b].density = 0.22;
    } else {
      const blended = startRatio * 0.65 + coverageRatio * 0.35;
      bins[b].density =
        bins[b].functionStartCount > 0 || bins[b].coveredRows > 0
          ? Math.max(0.14, Math.min(1, Math.round(blended * 1000) / 1000))
          : 0.04;
    }
  }

  // 5. Build whole-binary imageSectionSegments across ALL binary sections (.text, .rdata, .data, .pdata, etc.)
  // with a minimum visual floor (4.5%) so tiny sections like .rdata/.pdata in 64 MB binaries remain legible in the left spine
  const rawWeights = summary.sections.map((sec) =>
    Math.max(256, sec.virtualSize, sec.rawSize)
  );
  const weightSum = rawWeights.reduce((acc, w) => acc + w, 0) || 1;
  const minFloor = summary.sections.length > 1 ? Math.min(0.045, 0.45 / summary.sections.length) : 0;
  const floored = rawWeights.map((w) => Math.max(minFloor, w / weightSum));
  const flooredSum = floored.reduce((acc, r) => acc + r, 0) || 1;
  let runningRatio = 0;
  const imageSectionSegments: MinimapImageSectionSegment[] = summary.sections.map(
    (sec, idx) => {
      const hRatio = floored[idx] / flooredSum;
      const seg: MinimapImageSectionSegment = {
        sectionIndex: sec.index,
        name: sec.name,
        startRatio: runningRatio,
        heightRatio: hRatio,
        startVa: sec.virtualAddress,
        byteSpan: Math.max(sec.virtualSize, sec.rawSize),
        permissions: formatPermissions(sec),
        executable: sec.executable,
        writable: sec.writable,
        highEntropy: sec.entropy >= 7.2,
      };
      runningRatio += hRatio;
      return seg;
    }
  );

  return {
    totalRows,
    binCount: safeBins,
    maxFunctionsPerBin: maxStarts,
    totalFunctionsMapped,
    totalSectionsCount: summary.sections.length,
    imageSectionSegments,
    sectionBands,
    bins,
  };
}

export function computeMinimapMarkers(params: {
  breakpoints: ReadonlySet<number>;
  selectedVa: number | null;
  entryPointVa: number | null;
  totalRows: number;
  locateAddress: (va: number) => {
    pageIndex: number;
    virtualRow: number;
    exact: boolean;
  } | null;
}): {
  breakpointMarkers: MinimapMarker[];
  selectedMarker: MinimapMarker | null;
  entryMarker: MinimapMarker | null;
} {
  const {
    breakpoints,
    selectedVa,
    entryPointVa,
    totalRows,
    locateAddress,
  } = params;

  if (totalRows <= 0) {
    return {
      breakpointMarkers: [],
      selectedMarker: null,
      entryMarker: null,
    };
  }

  const denom = Math.max(1, totalRows - 1);
  const toMarker = (va: number, label?: string): MinimapMarker | null => {
    const loc = locateAddress(va);
    if (!loc) return null;
    const clamped = Math.max(0, Math.min(totalRows - 1, loc.virtualRow));
    return {
      va,
      virtualRow: clamped,
      ratio: clamped / denom,
      label,
    };
  };

  const breakpointMarkers: MinimapMarker[] = [];
  const sortedBps = Array.from(breakpoints).sort((a, b) => a - b);
  for (const bpVa of sortedBps) {
    const m = toMarker(bpVa);
    if (m) breakpointMarkers.push(m);
  }

  const selectedMarker =
    selectedVa !== null ? toMarker(selectedVa, 'Selected') : null;
  const entryMarker =
    entryPointVa !== null && entryPointVa > 0
      ? toMarker(entryPointVa, 'Entry Point')
      : null;

  return {
    breakpointMarkers,
    selectedMarker,
    entryMarker,
  };
}

export function computeMinimapViewportLens(
  firstVirtualRow: number,
  visibleRows: number,
  totalRows: number,
  minHeightRatio = 0.025
): MinimapViewportLens {
  if (totalRows <= 0) {
    return { topRatio: 0, heightRatio: 1 };
  }
  const clampedVisible = Math.max(1, Math.min(totalRows, visibleRows));
  const rawHeightRatio = clampedVisible / totalRows;
  const heightRatio = Math.max(
    Math.min(1, minHeightRatio),
    Math.min(1, rawHeightRatio)
  );
  const maxFirstRow = Math.max(1, totalRows - clampedVisible);
  const scrollProgress = Math.max(
    0,
    Math.min(1, firstVirtualRow / maxFirstRow)
  );
  const topRatio = scrollProgress * (1 - heightRatio);

  return {
    topRatio,
    heightRatio,
  };
}

export function minimapRatioToFirstRow(
  pointerRatio: number,
  totalRows: number,
  visibleRows: number
): number {
  if (totalRows <= 0) return 0;
  const clampedRatio = Math.max(0, Math.min(1, pointerRatio));
  const safeVisible = Math.max(1, Math.floor(visibleRows));
  const maxFirst = Math.max(0, totalRows - safeVisible);
  const targetCenterRow = Math.round(clampedRatio * (totalRows - 1));
  const centeredFirst = targetCenterRow - Math.floor(safeVisible / 2);
  return Math.max(0, Math.min(maxFirst, centeredFirst));
}
