/// <reference lib="webworker" />
import type { PrerequisitePatchMode, SnippetEmulationRequest } from '../types';
import { BinaryAnalysisSession } from '../engine/workerEngineCore';

export type WorkerRequestMessage =
  | { id: number; epoch: number; type: 'LOAD_BINARY'; fileName: string; buffer: ArrayBuffer }
  | { id: number; epoch: number; type: 'DECODE_PAGES'; pageIndices: number[] }
  | { id: number; epoch: number; type: 'APPLY_PATCH'; va: number; patchedBytes: number[]; description: string }
  | {
      id: number;
      epoch: number;
      type: 'APPLY_PREREQ_PATCH';
      prerequisiteId: string;
      mode: PrerequisitePatchMode;
      candidateValue?: string;
    }
  | { id: number; epoch: number; type: 'REVERT_PATCH'; va: number }
  | { id: number; epoch: number; type: 'STATIC_UNPACK' }
  | { id: number; epoch: number; type: 'SCAN_SIGNATURE'; pattern: string }
  | { id: number; epoch: number; type: 'DECOMPILE_FUNCTION'; functionVa: number }
  | { id: number; epoch: number; type: 'EMULATE_SNIPPET'; request: SnippetEmulationRequest }
  | { id: number; epoch: number; type: 'ANALYZE_STACK_FRAME'; functionVa: number }
  | { id: number; epoch: number; type: 'READ_HEX_SLICE'; startOffset: number; byteLength: number }
  | { id: number; epoch: number; type: 'EXPORT_PATCH_BUNDLE' }
  | { id: number; epoch: number; type: 'TEST_PATCH_BUNDLE'; usePackedOnlyFallback: boolean };

export interface WorkerSuccessResponse {
  id: number;
  epoch: number;
  ok: true;
  payload: unknown;
}

export interface WorkerErrorResponse {
  id: number;
  epoch: number;
  ok: false;
  error: string;
}

export type WorkerResponseMessage = WorkerSuccessResponse | WorkerErrorResponse;

const session = new BinaryAnalysisSession();
const workerScope = self as unknown as DedicatedWorkerGlobalScope;

workerScope.onmessage = (event: MessageEvent<WorkerRequestMessage>) => {
  const msg = event.data;
  try {
    switch (msg.type) {
      case 'LOAD_BINARY': {
        const meta = session.loadBinary(new Uint8Array(msg.buffer), msg.fileName);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: meta });
        return;
      }
      case 'DECODE_PAGES': {
        const pages = session.decodePages(msg.pageIndices);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: pages });
        return;
      }
      case 'APPLY_PATCH': {
        const res = session.applyPatch(msg.va, msg.patchedBytes, msg.description);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: res });
        return;
      }
      case 'APPLY_PREREQ_PATCH': {
        const res = session.applyPrerequisitePatch(msg.prerequisiteId, msg.mode, msg.candidateValue);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: res });
        return;
      }
      case 'REVERT_PATCH': {
        const res = session.revertPatch(msg.va);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: res });
        return;
      }
      case 'STATIC_UNPACK': {
        const meta = session.staticUnpack();
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: meta });
        return;
      }
      case 'SCAN_SIGNATURE': {
        const matches = session.scanSignature(msg.pattern);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: matches });
        return;
      }
      case 'DECOMPILE_FUNCTION': {
        const decomp = session.decompile(msg.functionVa);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: decomp });
        return;
      }
      case 'EMULATE_SNIPPET': {
        const emu = session.emulateSnippet(msg.request);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: emu });
        return;
      }
      case 'ANALYZE_STACK_FRAME': {
        const frame = session.analyzeStackFrame(msg.functionVa);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: frame });
        return;
      }
      case 'READ_HEX_SLICE': {
        const slice = session.readHexSlice(msg.startOffset, msg.byteLength);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: slice });
        return;
      }
      case 'EXPORT_PATCH_BUNDLE': {
        const exported = session.exportPatchBundle();
        if (!exported) {
          workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: null });
          return;
        }
        const copyBuffer = exported.patchedBinaryBytes.slice().buffer;
        workerScope.postMessage(
          {
            id: msg.id,
            epoch: msg.epoch,
            ok: true,
            payload: {
              bundle: exported.bundle,
              patchedBuffer: copyBuffer,
            },
          },
          [copyBuffer]
        );
        return;
      }
      case 'TEST_PATCH_BUNDLE': {
        const runRes = session.testUnpackedPatchExecution(msg.usePackedOnlyFallback);
        if (runRes?.patchedBytesOut) {
          // Strip raw binary buffer from RPC JSON summary to keep message tiny
          const { patchedBytesOut: _unused, ...cleanRes } = runRes;
          workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: cleanRes });
        } else {
          workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: runRes });
        }
        return;
      }
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    workerScope.postMessage({
      id: msg.id,
      epoch: msg.epoch,
      ok: false,
      error: message,
    });
  }
};
