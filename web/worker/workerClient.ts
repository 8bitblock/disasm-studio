import type {
  BinaryMetadataSnapshot,
  BytePatchRecord,
  DecodedCodePage,
  DecompileResult,
  PatchExportBundle,
  PrerequisitePatchMode,
  SignatureMatch,
  SnippetEmulationRequest,
  SnippetEmulationResult,
  StackFrameAnalysis,
  UnpackedPatchRunResult,
} from '../types';
import { BinaryAnalysisSession, type HexSliceResponse } from '../engine/workerEngineCore';
import type { WorkerRequestMessage, WorkerResponseMessage } from './binary.worker';

interface PendingCall {
  epoch: number;
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
}

/**
 * RPC client over `binary.worker.ts` with document-epoch retirement and Transferable ArrayBuffer handoff.
 * Automatically falls back to an in-process `BinaryAnalysisSession` when `Worker` is unavailable (e.g., Node tests).
 */
export class BinaryWorkerClient {
  private worker: Worker | null = null;
  private fallbackSession: BinaryAnalysisSession | null = null;
  private nextRequestId = 1;
  private currentEpoch = 0;
  private disposed = false;
  private readonly pending = new Map<number, PendingCall>();

  constructor() {
    if (typeof Worker !== 'undefined') {
      try {
        this.worker = new Worker(new URL('./binary.worker.ts', import.meta.url), {
          type: 'module',
        });
        this.worker.onmessage = (event: MessageEvent<WorkerResponseMessage>) => {
          const msg = event.data;
          const call = this.pending.get(msg.id);
          if (!call) return;
          this.pending.delete(msg.id);
          if (msg.ok) {
            call.resolve(msg.payload);
          } else {
            call.reject(new Error(msg.error));
          }
        };
        this.worker.onerror = (event: ErrorEvent) => {
          const reason = new Error(event.message || 'Binary analysis worker encountered a runtime error');
          for (const call of this.pending.values()) {
            call.reject(reason);
          }
          this.pending.clear();
        };
      } catch {
        this.worker = null;
        this.fallbackSession = new BinaryAnalysisSession();
      }
    } else {
      this.fallbackSession = new BinaryAnalysisSession();
    }
  }

  get epoch(): number {
    return this.currentEpoch;
  }

  get isDisposed(): boolean {
    return this.disposed;
  }

  dispose(): void {
    this.disposed = true;
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
    const disposedErr = new Error('Worker client disposed');
    for (const call of this.pending.values()) {
      call.reject(disposedErr);
    }
    this.pending.clear();
  }

  private callWorker<T>(
    buildMsg: (id: number, epoch: number) => WorkerRequestMessage,
    transfer?: Transferable[]
  ): Promise<T> {
    if (!this.worker) {
      return Promise.reject(new Error('Worker not initialized'));
    }
    const id = this.nextRequestId++;
    const epoch = this.currentEpoch;
    const msg = buildMsg(id, epoch);
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        epoch,
        resolve: (val) => resolve(val as T),
        reject,
      });
      if (transfer && transfer.length > 0) {
        this.worker!.postMessage(msg, transfer);
      } else {
        this.worker!.postMessage(msg);
      }
    });
  }

  async loadBinary(bytes: Uint8Array, fileName: string): Promise<{ meta: BinaryMetadataSnapshot; epoch: number }> {
    this.currentEpoch++;
    const epoch = this.currentEpoch;
    if (this.fallbackSession) {
      const meta = this.fallbackSession.loadBinary(bytes, fileName);
      return { meta, epoch };
    }
    // Transfer an owned ArrayBuffer to the worker so zero-copy ownership moves off the UI thread
    const ownedBuffer =
      bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength
        ? (bytes.buffer as ArrayBuffer)
        : bytes.slice().buffer;
    const meta = await this.callWorker<BinaryMetadataSnapshot>(
      (id) => ({ id, epoch, type: 'LOAD_BINARY', fileName, buffer: ownedBuffer }),
      [ownedBuffer]
    );
    return { meta, epoch };
  }

  async decodePages(pageIndices: number[], expectedEpoch?: number): Promise<DecodedCodePage[]> {
    if (expectedEpoch !== undefined && expectedEpoch !== this.currentEpoch) {
      return [];
    }
    if (this.fallbackSession) {
      return this.fallbackSession.decodePages(pageIndices);
    }
    const pages = await this.callWorker<DecodedCodePage[]>((id, epoch) => ({
      id,
      epoch,
      type: 'DECODE_PAGES',
      pageIndices,
    }));
    if (expectedEpoch !== undefined && expectedEpoch !== this.currentEpoch) {
      return [];
    }
    return pages;
  }

  async applyPatch(
    va: number,
    patchedBytes: number[],
    description: string
  ): Promise<{ patches: BytePatchRecord[]; meta: BinaryMetadataSnapshot } | null> {
    if (this.fallbackSession) {
      return this.fallbackSession.applyPatch(va, patchedBytes, description);
    }
    return this.callWorker((id, epoch) => ({
      id,
      epoch,
      type: 'APPLY_PATCH',
      va,
      patchedBytes,
      description,
    }));
  }

  async applyPrerequisitePatch(
    prerequisiteId: string,
    mode: PrerequisitePatchMode,
    candidateValue?: string
  ): Promise<{ patches: BytePatchRecord[]; meta: BinaryMetadataSnapshot } | null> {
    if (this.fallbackSession) {
      return this.fallbackSession.applyPrerequisitePatch(prerequisiteId, mode, candidateValue);
    }
    return this.callWorker((id, epoch) => ({
      id,
      epoch,
      type: 'APPLY_PREREQ_PATCH',
      prerequisiteId,
      mode,
      candidateValue,
    }));
  }

  async revertPatch(
    va: number
  ): Promise<{ patches: BytePatchRecord[]; meta: BinaryMetadataSnapshot } | null> {
    if (this.fallbackSession) {
      return this.fallbackSession.revertPatch(va);
    }
    return this.callWorker((id, epoch) => ({
      id,
      epoch,
      type: 'REVERT_PATCH',
      va,
    }));
  }

  async staticUnpack(): Promise<{ meta: BinaryMetadataSnapshot | null; epoch: number }> {
    this.currentEpoch++;
    const epoch = this.currentEpoch;
    if (this.fallbackSession) {
      return { meta: this.fallbackSession.staticUnpack(), epoch };
    }
    const meta = await this.callWorker<BinaryMetadataSnapshot | null>((id) => ({
      id,
      epoch,
      type: 'STATIC_UNPACK',
    }));
    return { meta, epoch };
  }

  async scanSignature(pattern: string): Promise<SignatureMatch[]> {
    if (this.fallbackSession) {
      return this.fallbackSession.scanSignature(pattern);
    }
    return this.callWorker((id, epoch) => ({
      id,
      epoch,
      type: 'SCAN_SIGNATURE',
      pattern,
    }));
  }

  async decompileFunction(functionVa: number): Promise<DecompileResult | null> {
    if (this.fallbackSession) {
      return this.fallbackSession.decompile(functionVa);
    }
    return this.callWorker((id, epoch) => ({
      id,
      epoch,
      type: 'DECOMPILE_FUNCTION',
      functionVa,
    }));
  }

  async emulateSnippet(request: SnippetEmulationRequest): Promise<SnippetEmulationResult | null> {
    if (this.fallbackSession) {
      return this.fallbackSession.emulateSnippet(request);
    }
    return this.callWorker((id, epoch) => ({
      id,
      epoch,
      type: 'EMULATE_SNIPPET',
      request,
    }));
  }

  async analyzeStackFrame(functionVa: number): Promise<StackFrameAnalysis | null> {
    if (this.fallbackSession) {
      return this.fallbackSession.analyzeStackFrame(functionVa);
    }
    return this.callWorker((id, epoch) => ({
      id,
      epoch,
      type: 'ANALYZE_STACK_FRAME',
      functionVa,
    }));
  }

  async readHexSlice(startOffset: number, byteLength: number): Promise<HexSliceResponse | null> {
    if (this.fallbackSession) {
      return this.fallbackSession.readHexSlice(startOffset, byteLength);
    }
    return this.callWorker((id, epoch) => ({
      id,
      epoch,
      type: 'READ_HEX_SLICE',
      startOffset,
      byteLength,
    }));
  }

  async exportPatchBundle(): Promise<{
    bundle: PatchExportBundle;
    patchedBinaryBytes: Uint8Array;
  } | null> {
    if (this.fallbackSession) {
      return this.fallbackSession.exportPatchBundle();
    }
    const res = await this.callWorker<{
      bundle: PatchExportBundle;
      patchedBuffer: ArrayBuffer;
    } | null>((id, epoch) => ({
      id,
      epoch,
      type: 'EXPORT_PATCH_BUNDLE',
    }));
    if (!res) return null;
    return {
      bundle: res.bundle,
      patchedBinaryBytes: new Uint8Array(res.patchedBuffer),
    };
  }

  async testUnpackedPatchExecution(usePackedOnlyFallback = false): Promise<UnpackedPatchRunResult | null> {
    if (this.fallbackSession) {
      return this.fallbackSession.testUnpackedPatchExecution(usePackedOnlyFallback);
    }
    return this.callWorker((id, epoch) => ({
      id,
      epoch,
      type: 'TEST_PATCH_BUNDLE',
      usePackedOnlyFallback,
    }));
  }
}
