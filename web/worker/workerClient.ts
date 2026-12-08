import type {
  DecodedCodePage,
  DecompiledFunctionResult,
  ExportedPatchCmdBundle,
  HexSliceResult,
  ParsedBinarySummary,
  PatchCmdExportOptions,
  SamplePresetId,
  SearchMatch,
  StackFrameAnalysisResult,
} from '../types';
import type { WorkerRequest, WorkerResponse } from './binary.worker';

export interface WorkerClientCallbacks {
  onProgress: (stage: string, percent: number) => void;
  onBinaryLoaded: (
    summary: ParsedBinarySummary,
    initialPages: DecodedCodePage[]
  ) => void;
  onPagesDecoded: (pages: DecodedCodePage[]) => void;
  onFunctionDecompiled: (result: DecompiledFunctionResult) => void;
  onStackFrameAnalyzed?: (result: StackFrameAnalysisResult | null) => void;
  onHexSlice: (slice: HexSliceResult) => void;
  onSearchResults: (matches: SearchMatch[]) => void;
  onPatchApplied: (patchCount: number, affectedPages: DecodedCodePage[]) => void;
  onPatchCmdExported?: (bundle: ExportedPatchCmdBundle) => void;
  onError: (message: string) => void;
}

export class BinaryWorkerClient {
  private worker: Worker;
  private currentEpoch = 0;
  private nextRequestId = 1;
  private inflightPages = new Set<number>();
  private callbacks: WorkerClientCallbacks;

  constructor(callbacks: WorkerClientCallbacks) {
    this.callbacks = callbacks;
    this.worker = new Worker(
      new URL('./binary.worker.ts', import.meta.url),
      { type: 'module' }
    );
    this.worker.onmessage = (ev: MessageEvent<WorkerResponse>) =>
      this.handleMessage(ev.data);
    this.worker.onerror = (err) => {
      this.callbacks.onError(err.message || 'Web Worker execution error');
    };
  }

  get epoch(): number {
    return this.currentEpoch;
  }

  private handleMessage(msg: WorkerResponse): void {
    // Strictly drop stale responses from retired epochs (mirrors C++ ownership contract)
    if (msg.epoch !== this.currentEpoch) return;

    switch (msg.type) {
      case 'PROGRESS':
        this.callbacks.onProgress(msg.stage, msg.percent);
        break;
      case 'BINARY_LOADED':
        for (const p of msg.initialPages) {
          this.inflightPages.delete(p.pageIndex);
        }
        this.callbacks.onBinaryLoaded(msg.summary, msg.initialPages);
        break;
      case 'PAGES_DECODED':
        for (const p of msg.pages) {
          this.inflightPages.delete(p.pageIndex);
        }
        this.callbacks.onPagesDecoded(msg.pages);
        break;
      case 'FUNCTION_DECOMPILED':
        this.callbacks.onFunctionDecompiled(msg.result);
        break;
      case 'STACK_FRAME_ANALYZED':
        this.callbacks.onStackFrameAnalyzed?.(msg.result);
        break;
      case 'HEX_SLICE':
        this.callbacks.onHexSlice(msg.slice);
        break;
      case 'SEARCH_RESULTS':
        this.callbacks.onSearchResults(msg.matches);
        break;
      case 'PATCH_APPLIED':
        this.callbacks.onPatchApplied(msg.patchCount, msg.affectedPages);
        break;
      case 'PATCH_CMD_EXPORTED':
        this.callbacks.onPatchCmdExported?.(msg.bundle);
        break;
      case 'WORKER_ERROR':
        this.callbacks.onError(msg.message);
        break;
    }
  }

  loadPreset(preset: SamplePresetId): void {
    this.currentEpoch++;
    this.inflightPages.clear();
    const req: WorkerRequest = {
      type: 'LOAD_PRESET',
      requestId: this.nextRequestId++,
      epoch: this.currentEpoch,
      preset,
    };
    this.worker.postMessage(req);
  }

  loadArrayBuffer(fileName: string, buffer: ArrayBuffer): void {
    this.currentEpoch++;
    this.inflightPages.clear();
    const req: WorkerRequest = {
      type: 'LOAD_BUFFER',
      requestId: this.nextRequestId++,
      epoch: this.currentEpoch,
      fileName,
      buffer,
    };
    this.worker.postMessage(req, [buffer]);
  }

  unpackCurrent(): void {
    this.currentEpoch++;
    this.inflightPages.clear();
    const req: WorkerRequest = {
      type: 'UNPACK_CURRENT',
      requestId: this.nextRequestId++,
      epoch: this.currentEpoch,
    };
    this.worker.postMessage(req);
  }

  requestPages(pageIndices: number[]): void {
    const needed = pageIndices.filter((idx) => !this.inflightPages.has(idx));
    if (needed.length === 0) return;

    for (const idx of needed) {
      this.inflightPages.add(idx);
    }

    const req: WorkerRequest = {
      type: 'DECODE_PAGES',
      requestId: this.nextRequestId++,
      epoch: this.currentEpoch,
      pageIndices: needed,
    };
    this.worker.postMessage(req);
  }

  decompileFunction(functionVa: number): void {
    const req: WorkerRequest = {
      type: 'DECOMPILE_FUNCTION',
      requestId: this.nextRequestId++,
      epoch: this.currentEpoch,
      functionVa,
    };
    this.worker.postMessage(req);
  }

  analyzeStackFrame(targetVa: number): void {
    const req: WorkerRequest = {
      type: 'ANALYZE_STACK_FRAME',
      requestId: this.nextRequestId++,
      epoch: this.currentEpoch,
      targetVa,
    };
    this.worker.postMessage(req);
  }

  requestHexSlice(startOffset: number, byteLength: number): void {
    const req: WorkerRequest = {
      type: 'READ_HEX_SLICE',
      requestId: this.nextRequestId++,
      epoch: this.currentEpoch,
      startOffset,
      byteLength,
    };
    this.worker.postMessage(req);
  }

  searchBinary(query: string): void {
    const req: WorkerRequest = {
      type: 'SEARCH_BINARY',
      requestId: this.nextRequestId++,
      epoch: this.currentEpoch,
      query,
    };
    this.worker.postMessage(req);
  }

  patchBytes(va: number, newBytes: number[]): void {
    const req: WorkerRequest = {
      type: 'PATCH_BYTES',
      requestId: this.nextRequestId++,
      epoch: this.currentEpoch,
      va,
      newBytes,
    };
    this.worker.postMessage(req);
  }

  restoreAllPatches(): void {
    const req: WorkerRequest = {
      type: 'RESTORE_PATCHES',
      requestId: this.nextRequestId++,
      epoch: this.currentEpoch,
    };
    this.worker.postMessage(req);
  }

  exportPatchCmd(options?: Partial<PatchCmdExportOptions>): void {
    const req: WorkerRequest = {
      type: 'EXPORT_PATCH_CMD',
      requestId: this.nextRequestId++,
      epoch: this.currentEpoch,
      options,
    };
    this.worker.postMessage(req);
  }

  dispose(): void {
    this.worker.terminate();
  }
}
