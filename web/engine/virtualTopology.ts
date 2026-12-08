import type {
  CodePageDescriptor,
  DecodedCodePage,
  DecodedInstructionRow,
} from '../types';

/**
 * Browser engines (Chromium / Gecko / WebKit) clamp CSS layout heights around
 * 16,777,216px - 33,554,432px. A 64 MB binary (~16,777,216 instructions * 24px
 * = 402,653,184px) overflows native DOM scroll containers if unscaled.
 *
 * Keeping MAX_SCROLL_HEIGHT_PX = 8_000_000 guarantees crisp sub-pixel precision
 * and 100% scrollable reach across arbitrarily large binaries (64 MB - 512+ MB).
 */
export const MAX_SCROLL_HEIGHT_PX = 8_000_000;

export interface VisibleDisassemblyItem {
  virtualRowIndex: number;
  pageIndex: number;
  rowOffsetInPage: number;
  page: CodePageDescriptor;
  instruction: DecodedInstructionRow | null; // null while worker page decode is in-flight
}

/**
 * Fenwick-tree / prefix-sum backed Virtual Topology Index over 4 KiB CodePages.
 * Allows O(log P) virtual-row -> CodePage lookup, O(log P) VA -> virtual-row lookup,
 * dynamic row-count refinement when a 4 KiB page is decoded (replacing its estimated
 * row weight with exact decoded instruction count), and bounded LRU page caching.
 */
export class VirtualDisassemblyTopology {
  private readonly pages: CodePageDescriptor[];
  private readonly weights: Int32Array;
  private readonly bit: Float64Array; // 1-indexed Fenwick tree supporting > 2^31 rows safely
  private totalRowsCount = 0;

  private readonly cache = new Map<number, DecodedCodePage>();
  private readonly maxCachedPages: number;

  constructor(pages: CodePageDescriptor[], maxCachedPages = 32) {
    this.pages = pages;
    this.maxCachedPages = Math.max(8, maxCachedPages);
    this.weights = new Int32Array(pages.length);
    this.bit = new Float64Array(pages.length + 1);

    for (let i = 0; i < pages.length; i++) {
      const w = Math.max(1, pages[i].estimatedRows);
      this.weights[i] = w;
      this.totalRowsCount += w;
      this.bitAdd(i + 1, w);
    }
  }

  get pageCount(): number {
    return this.pages.length;
  }

  get totalRows(): number {
    return this.totalRowsCount;
  }

  get cachedPageCount(): number {
    return this.cache.size;
  }

  get maxCacheLimit(): number {
    return this.maxCachedPages;
  }

  private bitAdd(idx1: number, delta: number): void {
    const n = this.pages.length;
    for (let i = idx1; i <= n; i += i & -i) {
      this.bit[i] += delta;
    }
  }

  private bitPrefixSum(idx1: number): number {
    let sum = 0;
    for (let i = idx1; i > 0; i -= i & -i) {
      sum += this.bit[i];
    }
    return sum;
  }

  getPageStartRow(pageIndex: number): number {
    if (pageIndex <= 0) return 0;
    if (pageIndex >= this.pages.length) return this.totalRowsCount;
    return this.bitPrefixSum(pageIndex);
  }

  getPageWeight(pageIndex: number): number {
    if (pageIndex < 0 || pageIndex >= this.weights.length) return 0;
    return this.weights[pageIndex];
  }

  getPageDescriptor(pageIndex: number): CodePageDescriptor | undefined {
    return this.pages[pageIndex];
  }

  /**
   * Binary-lifting search on Fenwick tree: finds (pageIndex, rowOffsetInPage)
   * for any virtualRow in O(log N) time.
   */
  locateVirtualRow(virtualRow: number): {
    pageIndex: number;
    rowOffsetInPage: number;
  } | null {
    const n = this.pages.length;
    if (n === 0 || this.totalRowsCount <= 0) return null;

    const clamped = Math.max(
      0,
      Math.min(this.totalRowsCount - 1, Math.floor(virtualRow))
    );

    let idx = 0;
    let remaining = clamped;
    let bitMask = 1;
    while (bitMask * 2 <= n) bitMask *= 2;

    for (let step = bitMask; step > 0; step >>= 1) {
      const next = idx + step;
      if (next <= n && this.bit[next] <= remaining) {
        idx = next;
        remaining -= this.bit[next];
      }
    }

    const pageIndex = Math.min(n - 1, idx);
    return {
      pageIndex,
      rowOffsetInPage: Math.max(0, Math.floor(remaining)),
    };
  }

  /**
   * Binary search by VA across sorted CodePages in O(log P).
   * If the page is cached, locates the exact instruction row inside the page;
   * otherwise interpolates proportionally within the 4 KiB page.
   */
  locateAddress(va: number): {
    pageIndex: number;
    virtualRow: number;
    exact: boolean;
  } | null {
    const n = this.pages.length;
    if (n === 0) return null;

    let lo = 0;
    let hi = n - 1;
    let best = -1;

    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const p = this.pages[mid];
      if (va < p.startVa) {
        hi = mid - 1;
      } else if (va >= p.startVa + p.byteLength) {
        best = mid;
        lo = mid + 1;
      } else {
        best = mid;
        break;
      }
    }

    if (best < 0) best = 0;
    const page = this.pages[best];
    const pageStartRow = this.getPageStartRow(best);
    const cached = this.cache.get(best);

    if (cached && cached.rows.length > 0) {
      // Binary search exact decoded instructions
      let rLo = 0;
      let rHi = cached.rows.length - 1;
      let rBest = 0;
      while (rLo <= rHi) {
        const rMid = (rLo + rHi) >>> 1;
        const row = cached.rows[rMid];
        if (va < row.va) {
          rHi = rMid - 1;
        } else if (va >= row.va + row.length) {
          rBest = rMid;
          rLo = rMid + 1;
        } else {
          rBest = rMid;
          break;
        }
      }
      const matched = cached.rows[rBest];
      return {
        pageIndex: best,
        virtualRow: pageStartRow + rBest,
        exact: matched.va === va,
      };
    }

    const clampedDelta = Math.max(
      0,
      Math.min(page.byteLength - 1, va - page.startVa)
    );
    const ratio = page.byteLength > 0 ? clampedDelta / page.byteLength : 0;
    const estOffset = Math.min(
      this.weights[best] - 1,
      Math.floor(ratio * this.weights[best])
    );

    return {
      pageIndex: best,
      virtualRow: pageStartRow + Math.max(0, estOffset),
      exact: false,
    };
  }

  /**
   * Adopts a worker-decoded 4 KiB CodePage into the bounded LRU cache and updates
   * the Fenwick tree weight if the exact decoded row count differs from the estimate.
   * Returns any row delta that occurred strictly BEFORE `anchorPageIndex` so the
   * caller can keep the user's current viewport anchor completely stationary!
   */
  ingestDecodedPage(
    decoded: DecodedCodePage,
    anchorPageIndex = -1
  ): number {
    const idx = decoded.pageIndex;
    if (idx < 0 || idx >= this.pages.length) return 0;

    // Refresh LRU position
    if (this.cache.has(idx)) {
      this.cache.delete(idx);
    }
    this.cache.set(idx, decoded);

    while (this.cache.size > this.maxCachedPages) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey === undefined) break;
      this.cache.delete(oldestKey);
    }

    const actualRows = Math.max(1, decoded.rows.length);
    const prevWeight = this.weights[idx];
    const delta = actualRows - prevWeight;
    if (delta !== 0) {
      this.weights[idx] = actualRows;
      this.totalRowsCount += delta;
      this.bitAdd(idx + 1, delta);
      if (anchorPageIndex > idx) {
        return delta;
      }
    }
    return 0;
  }

  invalidatePage(pageIndex: number): void {
    this.cache.delete(pageIndex);
  }

  getCachedPage(pageIndex: number): DecodedCodePage | undefined {
    const hit = this.cache.get(pageIndex);
    if (hit) {
      // Touch LRU
      this.cache.delete(pageIndex);
      this.cache.set(pageIndex, hit);
    }
    return hit;
  }

  /**
   * Computes the exact slice of visible rows [startRow, startRow + count)
   * and returns the list of missing 4 KiB page indices to request from the Web Worker.
   */
  queryViewportSlice(
    startVirtualRow: number,
    rowCount: number
  ): {
    items: VisibleDisassemblyItem[];
    missingPages: number[];
  } {
    const items: VisibleDisassemblyItem[] = [];
    const missingSet = new Set<number>();

    if (this.pages.length === 0 || this.totalRowsCount <= 0 || rowCount <= 0) {
      return { items, missingPages: [] };
    }

    const firstRow = Math.max(0, Math.floor(startVirtualRow));
    const endRow = Math.min(this.totalRowsCount, firstRow + rowCount);
    if (firstRow >= endRow) return { items, missingPages: [] };

    const loc = this.locateVirtualRow(firstRow);
    if (!loc) return { items, missingPages: [] };

    let pIdx = loc.pageIndex;
    let offsetInPage = loc.rowOffsetInPage;

    for (let r = firstRow; r < endRow && pIdx < this.pages.length; r++) {
      const pageDesc = this.pages[pIdx];
      const pageWeight = this.weights[pIdx];
      const cached = this.cache.get(pIdx);

      let insn: DecodedInstructionRow | null = null;
      if (cached) {
        insn = cached.rows[offsetInPage] ?? null;
      } else {
        missingSet.add(pIdx);
      }

      items.push({
        virtualRowIndex: r,
        pageIndex: pIdx,
        rowOffsetInPage: offsetInPage,
        page: pageDesc,
        instruction: insn,
      });

      offsetInPage++;
      if (offsetInPage >= pageWeight) {
        pIdx++;
        offsetInPage = 0;
      }
    }

    // Also prefetch +/- 1 adjacent page when available for seamless kinetic scrolling
    if (items.length > 0) {
      const firstPage = items[0].pageIndex;
      const lastPage = items[items.length - 1].pageIndex;
      if (firstPage > 0 && !this.cache.has(firstPage - 1)) {
        missingSet.add(firstPage - 1);
      }
      if (lastPage + 1 < this.pages.length && !this.cache.has(lastPage + 1)) {
        missingSet.add(lastPage + 1);
      }
    }

    return {
      items,
      missingPages: Array.from(missingSet),
    };
  }
}

export interface VirtualScrollMetrics {
  totalRows: number;
  rowHeightPx: number;
  viewportHeightPx: number;
  unscaledHeightPx: number;
  scrollTrackHeightPx: number;
  scaleFactor: number;
}

export function computeVirtualScrollMetrics(
  totalRows: number,
  rowHeightPx: number,
  viewportHeightPx: number
): VirtualScrollMetrics {
  const safeRows = Math.max(0, totalRows);
  const unscaledHeightPx = safeRows * rowHeightPx;
  const scrollTrackHeightPx = Math.min(MAX_SCROLL_HEIGHT_PX, unscaledHeightPx);

  const maxScrollableRows = Math.max(
    1,
    safeRows - Math.floor(viewportHeightPx / Math.max(1, rowHeightPx))
  );
  const maxScrollTopPx = Math.max(1, scrollTrackHeightPx - viewportHeightPx);

  const scaleFactor =
    unscaledHeightPx <= MAX_SCROLL_HEIGHT_PX
      ? 1
      : (maxScrollableRows * rowHeightPx) / maxScrollTopPx;

  return {
    totalRows: safeRows,
    rowHeightPx,
    viewportHeightPx,
    unscaledHeightPx,
    scrollTrackHeightPx,
    scaleFactor,
  };
}

export function scrollTopToFirstRow(
  scrollTopPx: number,
  metrics: VirtualScrollMetrics
): { firstRow: number; subRowOffsetPx: number } {
  if (metrics.totalRows <= 0) return { firstRow: 0, subRowOffsetPx: 0 };

  if (metrics.unscaledHeightPx <= MAX_SCROLL_HEIGHT_PX) {
    const firstRow = Math.max(
      0,
      Math.min(
        metrics.totalRows - 1,
        Math.floor(scrollTopPx / metrics.rowHeightPx)
      )
    );
    const subRowOffsetPx = Math.max(
      0,
      scrollTopPx - firstRow * metrics.rowHeightPx
    );
    return { firstRow, subRowOffsetPx };
  }

  const maxScrollTopPx = Math.max(
    1,
    metrics.scrollTrackHeightPx - metrics.viewportHeightPx
  );
  const visibleRows = Math.max(
    1,
    Math.floor(metrics.viewportHeightPx / metrics.rowHeightPx)
  );
  const maxFirstRow = Math.max(0, metrics.totalRows - visibleRows);
  const ratio = Math.max(0, Math.min(1, scrollTopPx / maxScrollTopPx));
  const exactRow = ratio * maxFirstRow;
  const firstRow = Math.min(maxFirstRow, Math.round(exactRow));
  return {
    firstRow,
    subRowOffsetPx: 0,
  };
}

export function firstRowToScrollTop(
  firstRow: number,
  metrics: VirtualScrollMetrics
): number {
  if (metrics.totalRows <= 0) return 0;

  if (metrics.unscaledHeightPx <= MAX_SCROLL_HEIGHT_PX) {
    const clampedRow = Math.max(0, Math.min(metrics.totalRows - 1, firstRow));
    return clampedRow * metrics.rowHeightPx;
  }

  const visibleRows = Math.max(
    1,
    Math.floor(metrics.viewportHeightPx / metrics.rowHeightPx)
  );
  const maxFirstRow = Math.max(1, metrics.totalRows - visibleRows);
  const clampedRow = Math.max(0, Math.min(maxFirstRow, firstRow));
  const maxScrollTopPx = Math.max(
    0,
    metrics.scrollTrackHeightPx - metrics.viewportHeightPx
  );
  return (clampedRow / maxFirstRow) * maxScrollTopPx;
}
