/// <reference lib="webworker" />
import type {
  BinaryMetadataSnapshot,
  CfgBlockDisplayMode,
  PatchBundleExportOptions,
  PrerequisitePatchMode,
  SnippetEmulationRequest,
  StringPatchRequest,
} from '../types';
import { BinaryAnalysisSession } from '../engine/workerEngineCore';

export type WorkerRequestMessage =
  | {
      id: number;
      epoch: number;
      type: 'LOAD_BINARY';
      fileName: string;
      buffer: ArrayBuffer;
      cachedMeta?: BinaryMetadataSnapshot | null;
    }
  | { id: number; epoch: number; type: 'DECODE_PAGES'; pageIndices: number[] }
  | { id: number; epoch: number; type: 'INSPECT_PATCH_TARGET'; va: number }
  | { id: number; epoch: number; type: 'APPLY_PATCH'; va: number; patchedBytes: number[]; description: string }
  | { id: number; epoch: number; type: 'APPLY_STRING_PATCH'; request: StringPatchRequest }
  | {
      id: number;
      epoch: number;
      type: 'APPLY_PREREQ_PATCH';
      prerequisiteId: string;
      mode: PrerequisitePatchMode;
      candidateValue?: string;
    }
  | { id: number; epoch: number; type: 'TOGGLE_PATCH_ENABLED'; va: number; enabled: boolean }
  | { id: number; epoch: number; type: 'REVERT_PATCH'; va: number }
  | { id: number; epoch: number; type: 'REVERT_ALL_PATCHES' }
  | { id: number; epoch: number; type: 'STATIC_UNPACK' }
  | { id: number; epoch: number; type: 'SCAN_SIGNATURE'; pattern: string }
  | { id: number; epoch: number; type: 'DECOMPILE_FUNCTION'; functionVa: number }
  | {
      id: number;
      epoch: number;
      type: 'BUILD_FUNCTION_CFG';
      functionVa: number;
      displayMode?: CfgBlockDisplayMode;
      foldedBlockVas?: number[];
      searchQuery?: string;
      overlayEmulation?: boolean;
    }
  | { id: number; epoch: number; type: 'EMULATE_SNIPPET'; request: SnippetEmulationRequest }
  | { id: number; epoch: number; type: 'ANALYZE_STACK_FRAME'; functionVa: number }
  | { id: number; epoch: number; type: 'READ_HEX_SLICE'; startOffset: number; byteLength: number }
  | { id: number; epoch: number; type: 'EXPORT_PATCH_BUNDLE'; options?: PatchBundleExportOptions }
  | {
      id: number;
      epoch: number;
      type: 'TEST_PATCH_BUNDLE';
      usePackedOnlyFallback: boolean;
      options?: PatchBundleExportOptions;
    }
  | { id: number; epoch: number; type: 'TRACE_STATE_DEPENDENCY'; query: string | number }
  | {
      id: number;
      epoch: number;
      type: 'BYPASS_ENABLER_GATE';
      gateVa: number;
      gateSize: number;
      jumpsToAccept: boolean;
      label: string;
    }
  | { id: number; epoch: number; type: 'GET_PRISTINE_BYTES' };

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
        const meta = session.loadBinary(
          new Uint8Array(msg.buffer),
          msg.fileName,
          msg.cachedMeta ?? null
        );
        workerScope.postMessage({
          id: msg.id,
          epoch: msg.epoch,
          ok: true,
          payload: { meta, fromDiscoveryCache: session.wasLastLoadFromDiscoveryCache() },
        });
        return;
      }
      case 'DECODE_PAGES': {
        const pages = session.decodePages(msg.pageIndices);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: pages });
        return;
      }
      case 'INSPECT_PATCH_TARGET': {
        const info = session.inspectPatchTarget(msg.va);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: info });
        return;
      }
      case 'APPLY_PATCH': {
        const res = session.applyPatch(msg.va, msg.patchedBytes, msg.description);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: res });
        return;
      }
      case 'APPLY_STRING_PATCH': {
        const res = session.applyStringPatch(msg.request);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: res });
        return;
      }
      case 'APPLY_PREREQ_PATCH': {
        const res = session.applyPrerequisitePatch(
          msg.prerequisiteId,
          msg.mode,
          msg.candidateValue
        );
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: res });
        return;
      }
      case 'TOGGLE_PATCH_ENABLED': {
        const res = session.togglePatchEnabled(msg.va, msg.enabled);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: res });
        return;
      }
      case 'REVERT_PATCH': {
        const res = session.revertPatch(msg.va);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: res });
        return;
      }
      case 'REVERT_ALL_PATCHES': {
        const res = session.revertAllPatches();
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
      case 'BUILD_FUNCTION_CFG': {
        const cfg = session.buildFunctionCfg(msg.functionVa, {
          displayMode: msg.displayMode,
          foldedBlockVas: msg.foldedBlockVas,
          searchQuery: msg.searchQuery,
          overlayEmulation: msg.overlayEmulation,
        });
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: cfg });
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
        const exported = session.exportPatchBundle(msg.options);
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
        const runRes = session.testUnpackedPatchExecution(
          msg.usePackedOnlyFallback,
          msg.options
        );
        if (runRes?.patchedBytesOut) {
          const { patchedBytesOut: _unused, ...cleanRes } = runRes;
          workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: cleanRes });
        } else {
          workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: runRes });
        }
        return;
      }
      case 'TRACE_STATE_DEPENDENCY': {
        const tr = session.traceStateDependency(msg.query);
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: tr });
        return;
      }
      case 'BYPASS_ENABLER_GATE': {
        const res = session.bypassEnablerGate(
          msg.gateVa,
          msg.gateSize,
          msg.jumpsToAccept,
          msg.label
        );
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: res });
        return;
      }
      case 'GET_PRISTINE_BYTES': {
        const raw = session.getPristineBytes();
        if (!raw) {
          workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: null });
          return;
        }
        const buf = raw.slice().buffer;
        workerScope.postMessage({ id: msg.id, epoch: msg.epoch, ok: true, payload: buf }, [buf]);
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
