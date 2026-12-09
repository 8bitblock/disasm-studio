import type { BinarySection, DecodedCodePage, DecodedInstruction } from '../types';

export const CODE_PAGE_BYTES = 4096;
export const MAX_CACHED_CODE_PAGES = 32;
export const MAX_SCROLL_HEIGHT_PX = 8_000_000;

export interface PageDescriptor {
  pageIndex: number;
  sectionName: string;
  executable: boolean;
  startVa: number;
  endVa: number;
  rawOffset: number;
  byteLength: number;
}

export interface VirtualRowHit {
  pageIndex: number;
  rowInPage: number;
  globalRow: number;
  descriptor: PageDescriptor;
  instruction?: DecodedInstruction;
}

/**
 * VirtualDisassemblyTopology maintains a Float64Array Fenwick-tree (Binary Indexed Tree)
 * over 4 KiB CodePages so binaries up to 64+ MB (> 16.7M virtual rows) resolve row <-> VA
 * in O(log P) time while capping resident decoded pages to a 32-page LRU cache (< 128 KiB).
 */
export class VirtualDisassemblyTopology {
  readonly descriptors: PageDescriptor[];
  private readonly pageCount: number;
  private readonly rowCounts: Float64Array;
  private readonly bitTree: Float64Array;
  private totalRowsValue = 0;
  private readonly lruPages = new Map<number, DecodedCodePage>();
  readonly maxCachedPages: number;

  constructor(sections: BinarySection[], maxCachedPages = MAX_CACHED_CODE_PAGES) {
    this.maxCachedPages = maxCachedPages;
    const descs: PageDescriptor[] = [];
    const ordered = [...sections]
      .filter((s) => s.rawSize > 0)
      .sort((a, b) => a.virtualAddress - b.virtualAddress);

    for (const sec of ordered) {
      let off = 0;
      while (off < sec.rawSize) {
        const chunk = Math.min(CODE_PAGE_BYTES, sec.rawSize - off);
        const startVa = sec.virtualAddress + off;
        descs.push({
          pageIndex: descs.length,
          sectionName: sec.name,
          executable: sec.executable,
          startVa,
          endVa: startVa + chunk,
          rawOffset: sec.rawOffset + off,
          byteLength: chunk,
        });
        off += chunk;
      }
    }

    this.descriptors = descs;
    this.pageCount = descs.length;
    this.rowCounts = new Float64Array(this.pageCount);
    this.bitTree = new Float64Array(this.pageCount + 1);

    // Initial conservative row estimate (~1 row per 3 bytes on executable pages, 16 bytes/row on data pages)
    for (let i = 0; i < this.pageCount; i++) {
      const d = descs[i];
      const est = d.executable
        ? Math.max(1, Math.ceil(d.byteLength / 3))
        : Math.max(1, Math.ceil(d.byteLength / 16));
      this.rowCounts[i] = est;
      this.totalRowsValue += est;
    }

    // Build Fenwick tree in O(P)
    for (let i = 1; i <= this.pageCount; i++) {
      this.bitTree[i] += this.rowCounts[i - 1];
      const parent = i + (i & -i);
      if (parent <= this.pageCount) {
        this.bitTree[parent] += this.bitTree[i];
      }
    }
  }

  get totalPages(): number {
    return this.pageCount;
  }

  get totalRows(): number {
    return this.totalRowsValue;
  }

  get cachedPageCount(): number {
    return this.lruPages.size;
  }

  private bitAdd(zeroBasedIndex: number, delta: number): void {
    let idx = zeroBasedIndex + 1;
    while (idx <= this.pageCount) {
      this.bitTree[idx] += delta;
      idx += idx & -idx;
    }
  }

  /**
   * Sum of row counts strictly before `pageIndex` in O(log P).
   */
  getPageStartRow(pageIndex: number): number {
    const clamped = Math.max(0, Math.min(this.pageCount, pageIndex));
    let sum = 0;
    let idx = clamped;
    while (idx > 0) {
      sum += this.bitTree[idx];
      idx -= idx & -idx;
    }
    return sum;
  }

  getPageRowCount(pageIndex: number): number {
    if (pageIndex < 0 || pageIndex >= this.pageCount) return 0;
    return this.rowCounts[pageIndex];
  }

  /**
   * Ingest a worker-decoded 4 KiB CodePage, updating the Fenwick tree with exact instruction count
   * and enforcing the 32-page LRU cap.
   */
  ingestDecodedPage(page: DecodedCodePage): void {
    const idx = page.pageIndex;
    if (idx < 0 || idx >= this.pageCount) return;

    const exactCount = Math.max(1, page.instructions.length);
    const delta = exactCount - this.rowCounts[idx];
    if (delta !== 0) {
      this.rowCounts[idx] = exactCount;
      this.totalRowsValue += delta;
      this.bitAdd(idx, delta);
    }

    if (this.lruPages.has(idx)) {
      this.lruPages.delete(idx);
    }
    this.lruPages.set(idx, page);

    while (this.lruPages.size > this.maxCachedPages) {
      const oldestKey = this.lruPages.keys().next().value;
      if (oldestKey === undefined) break;
      this.lruPages.delete(oldestKey);
    }
  }

  getCachedPage(pageIndex: number): DecodedCodePage | undefined {
    const hit = this.lruPages.get(pageIndex);
    if (hit) {
      this.lruPages.delete(pageIndex);
      this.lruPages.set(pageIndex, hit);
    }
    return hit;
  }

  invalidateCache(): void {
    this.lruPages.clear();
  }

  /**
   * O(log P) binary lifting over the Fenwick tree to locate `(pageIndex, rowInPage)` for any global row.
   */
  locateRow(globalRow: number): VirtualRowHit | null {
    if (this.pageCount === 0 || this.totalRowsValue <= 0) return null;
    const target = Math.max(0, Math.min(this.totalRowsValue - 1, Math.floor(globalRow)));

    let idx = 0;
    let acc = 0;
    let bitMask = 1;
    while (bitMask * 2 <= this.pageCount) bitMask *= 2;

    while (bitMask > 0) {
      const next = idx + bitMask;
      if (next <= this.pageCount && acc + this.bitTree[next] <= target) {
        idx = next;
        acc += this.bitTree[next];
      }
      bitMask = Math.floor(bitMask / 2);
    }

    const pageIndex = Math.min(this.pageCount - 1, idx);
    const rowInPage = Math.max(0, target - acc);
    const cached = this.lruPages.get(pageIndex);
    const instruction =
      cached && rowInPage < cached.instructions.length
        ? cached.instructions[rowInPage]
        : undefined;

    return {
      pageIndex,
      rowInPage,
      globalRow: target,
      descriptor: this.descriptors[pageIndex],
      instruction,
    };
  }

  /**
   * O(log P) binary search for the 4 KiB CodePage owning `va`, returning exact global row
   * when cached or proportional intra-page row estimate otherwise.
   */
  vaToGlobalRow(va: number): { pageIndex: number; globalRow: number } | null {
    if (this.pageCount === 0) return null;
    let lo = 0;
    let hi = this.pageCount - 1;
    let matchIdx = 0;

    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const d = this.descriptors[mid];
      if (va < d.startVa) {
        hi = mid - 1;
      } else if (va >= d.endVa) {
        matchIdx = mid;
        lo = mid + 1;
      } else {
        matchIdx = mid;
        break;
      }
    }

    const desc = this.descriptors[matchIdx];
    const pageStartRow = this.getPageStartRow(matchIdx);
    const cached = this.lruPages.get(matchIdx);

    if (cached && cached.instructions.length > 0) {
      let insLo = 0;
      let insHi = cached.instructions.length - 1;
      let insBest = 0;
      while (insLo <= insHi) {
        const mid = (insLo + insHi) >>> 1;
        const insVa = cached.instructions[mid].va;
        if (insVa <= va) {
          insBest = mid;
          insLo = mid + 1;
        } else {
          insHi = mid - 1;
        }
      }
      return { pageIndex: matchIdx, globalRow: pageStartRow + insBest };
    }

    const clampedOffset = Math.max(0, Math.min(desc.byteLength - 1, va - desc.startVa));
    const ratio = desc.byteLength > 1 ? clampedOffset / desc.byteLength : 0;
    const estInPage = Math.min(
      Math.max(0, this.rowCounts[matchIdx] - 1),
      Math.floor(ratio * this.rowCounts[matchIdx])
    );
    return { pageIndex: matchIdx, globalRow: pageStartRow + estInPage };
  }

  /**
   * Bijective scaled scroll height & row <-> scrollTop mapping capped at 8,000,000 CSS px
   * so browsers never clamp scroll container layout heights on 64+ MB binaries.
   */
  getScrollContainerHeight(rowHeightPx: number, viewportHeightPx: number): number {
    const natural = this.totalRowsValue * rowHeightPx;
    if (natural <= MAX_SCROLL_HEIGHT_PX) {
      return Math.max(viewportHeightPx, natural);
    }
    return MAX_SCROLL_HEIGHT_PX;
  }

  rowToScrollTop(row: number, rowHeightPx: number, viewportHeightPx: number): number {
    const visibleRows = Math.max(1, Math.floor(viewportHeightPx / rowHeightPx));
    const maxFirstRow = Math.max(0, this.totalRowsValue - visibleRows);
    const clampedRow = Math.max(0, Math.min(maxFirstRow, row));
    const naturalHeight = this.totalRowsValue * rowHeightPx;
    if (naturalHeight <= MAX_SCROLL_HEIGHT_PX || maxFirstRow === 0) {
      return clampedRow * rowHeightPx;
    }
    const maxScrollTop = Math.max(1, MAX_SCROLL_HEIGHT_PX - viewportHeightPx);
    return (clampedRow / maxFirstRow) * maxScrollTop;
  }

  scrollTopToRow(scrollTop: number, rowHeightPx: number, viewportHeightPx: number): number {
    const visibleRows = Math.max(1, Math.floor(viewportHeightPx / rowHeightPx));
    const maxFirstRow = Math.max(0, this.totalRowsValue - visibleRows);
    const naturalHeight = this.totalRowsValue * rowHeightPx;
    if (naturalHeight <= MAX_SCROLL_HEIGHT_PX || maxFirstRow === 0) {
      return Math.max(0, Math.min(maxFirstRow, Math.floor(scrollTop / rowHeightPx)));
    }
    const maxScrollTop = Math.max(1, MAX_SCROLL_HEIGHT_PX - viewportHeightPx);
    const clampedScroll = Math.max(0, Math.min(maxScrollTop, scrollTop));
    return Math.max(0, Math.min(maxFirstRow, Math.round((clampedScroll / maxScrollTop) * maxFirstRow)));
  }
}
