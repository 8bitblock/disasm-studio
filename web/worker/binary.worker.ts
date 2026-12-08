/// <reference lib="webworker" />
import {
  parseBinaryBuffer,
  tryStaticUnpackUpxStream,
  vaToFileOffset,
} from '../engine/binaryParser';
import {
  buildLargeUnpackedPeStressImage,
  buildSessionPortalPe64,
  buildUpxPackedPe64,
} from '../engine/sampleBinaries';
import { buildHardenedPatchCmdBundle } from '../engine/patchCmdExport';
import { analyzeFunctionStackFrame } from '../engine/stackFrameAnalyzer';
import {
  decodeCodePageSlice,
  decompileFunctionPseudoC,
  formatHexVa,
  type SymbolLookupContext,
} from '../engine/x86Decoder';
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

export type WorkerRequest =
  | {
      type: 'LOAD_PRESET';
      requestId: number;
      epoch: number;
      preset: SamplePresetId;
    }
  | {
      type: 'LOAD_BUFFER';
      requestId: number;
      epoch: number;
      fileName: string;
      buffer: ArrayBuffer;
    }
  | {
      type: 'UNPACK_CURRENT';
      requestId: number;
      epoch: number;
    }
  | {
      type: 'DECODE_PAGES';
      requestId: number;
      epoch: number;
      pageIndices: number[];
    }
  | {
      type: 'DECOMPILE_FUNCTION';
      requestId: number;
      epoch: number;
      functionVa: number;
    }
  | {
      type: 'READ_HEX_SLICE';
      requestId: number;
      epoch: number;
      startOffset: number;
      byteLength: number;
    }
  | {
      type: 'SEARCH_BINARY';
      requestId: number;
      epoch: number;
      query: string;
    }
  | {
      type: 'PATCH_BYTES';
      requestId: number;
      epoch: number;
      va: number;
      newBytes: number[];
    }
  | {
      type: 'RESTORE_PATCHES';
      requestId: number;
      epoch: number;
    }
  | {
      type: 'ANALYZE_STACK_FRAME';
      requestId: number;
      epoch: number;
      targetVa: number;
    }
  | {
      type: 'EXPORT_PATCH_CMD';
      requestId: number;
      epoch: number;
      options?: Partial<PatchCmdExportOptions>;
    };

export type WorkerResponse =
  | {
      type: 'PROGRESS';
      epoch: number;
      stage: string;
      percent: number;
    }
  | {
      type: 'BINARY_LOADED';
      requestId: number;
      epoch: number;
      summary: ParsedBinarySummary;
      initialPages: DecodedCodePage[];
    }
  | {
      type: 'PAGES_DECODED';
      requestId: number;
      epoch: number;
      pages: DecodedCodePage[];
    }
  | {
      type: 'FUNCTION_DECOMPILED';
      requestId: number;
      epoch: number;
      result: DecompiledFunctionResult;
    }
  | {
      type: 'HEX_SLICE';
      requestId: number;
      epoch: number;
      slice: HexSliceResult;
    }
  | {
      type: 'SEARCH_RESULTS';
      requestId: number;
      epoch: number;
      matches: SearchMatch[];
    }
  | {
      type: 'PATCH_APPLIED';
      requestId: number;
      epoch: number;
      patchCount: number;
      affectedPages: DecodedCodePage[];
    }
  | {
      type: 'STACK_FRAME_ANALYZED';
      requestId: number;
      epoch: number;
      result: StackFrameAnalysisResult | null;
    }
  | {
      type: 'PATCH_CMD_EXPORTED';
      requestId: number;
      epoch: number;
      bundle: ExportedPatchCmdBundle;
    }
  | {
      type: 'WORKER_ERROR';
      requestId: number;
      epoch: number;
      message: string;
    };

interface ActiveWorkerDocument {
  epoch: number;
  pristineBytes: Uint8Array;
  workingBytes: Uint8Array;
  patchedOffsets: Set<number>;
  summary: ParsedBinarySummary;
  symbolCtx: SymbolLookupContext;
  prefixContinuation: Map<number, number>; // pageIndex -> exact prefixSkip from predecessor page
}

let activeDoc: ActiveWorkerDocument | null = null;

function buildSymbolLookup(
  summary: ParsedBinarySummary,
  patchedOffsets: Set<number>,
  rawBytes: Uint8Array
): SymbolLookupContext {
  const functionsByVa = new Map<number, { name: string; guessed: boolean }>();
  for (const fn of summary.functions) {
    functionsByVa.set(fn.va, { name: fn.name, guessed: fn.guessed });
  }
  const importsByVa = new Map<number, string>();
  for (const imp of summary.imports) {
    importsByVa.set(imp.iatVa, `${imp.library}!${imp.name}`);
  }
  const stringsByVa = new Map<number, string>();
  for (const s of summary.strings) {
    stringsByVa.set(s.va, s.text);
  }
  return {
    functionsByVa,
    importsByVa,
    stringsByVa,
    patchedOffsets,
    rawBytes,
    sections: summary.sections,
    imageBase: summary.imageBase,
  };
}

function decodePageAtIndex(
  doc: ActiveWorkerDocument,
  pageIndex: number
): DecodedCodePage | null {
  const page = doc.summary.pages[pageIndex];
  if (!page) return null;
  const sec = doc.summary.sections[page.sectionIndex];
  const secRawStart = sec ? sec.rawOffset : page.rawOffset;
  const explicitPrefix = doc.prefixContinuation.get(pageIndex);

  const decoded = decodeCodePageSlice(
    doc.workingBytes,
    page,
    secRawStart,
    doc.summary.arch,
    doc.epoch,
    doc.symbolCtx,
    explicitPrefix
  );

  // Propagate exact continuation boundary to pageIndex + 1 if contiguous in same section
  const nextPage = doc.summary.pages[pageIndex + 1];
  if (
    nextPage &&
    nextPage.sectionIndex === page.sectionIndex &&
    nextPage.rawOffset === page.rawOffset + page.byteLength
  ) {
    doc.prefixContinuation.set(pageIndex + 1, decoded.nextPrefixSkip);
  }

  return decoded;
}

function installBinaryDocument(
  bytes: Uint8Array,
  fileName: string,
  epoch: number,
  requestId: number,
  unpackedFrom?: string
): void {
  const summary = parseBinaryBuffer(bytes, fileName, epoch, (stage, percent) => {
    const msg: WorkerResponse = { type: 'PROGRESS', epoch, stage, percent };
    self.postMessage(msg);
  });
  if (unpackedFrom) {
    summary.unpackedFrom = unpackedFrom;
  }

  // Keep copy-on-write snapshot lazily: share buffer until first byte patch occurs so 64 MB image uses only 64 MB, not 128 MB!
  const patchedOffsets = new Set<number>();
  const symbolCtx = buildSymbolLookup(summary, patchedOffsets, bytes);
  const prefixContinuation = new Map<number, number>();
  if (summary.pages.length > 0) {
    prefixContinuation.set(0, 0);
  }

  activeDoc = {
    epoch,
    pristineBytes: bytes,
    workingBytes: bytes,
    patchedOffsets,
    summary,
    symbolCtx,
    prefixContinuation,
  };

  // Pre-decode ONLY the entry-point page (and next page) so first paint is instant (< 2 ms)!
  const initialPages: DecodedCodePage[] = [];
  let entryPageIdx = 0;
  for (let i = 0; i < summary.pages.length; i++) {
    const p = summary.pages[i];
    if (
      summary.entryPointVa >= p.startVa &&
      summary.entryPointVa < p.startVa + p.byteLength
    ) {
      entryPageIdx = i;
      break;
    }
  }

  for (const idx of [entryPageIdx, entryPageIdx + 1]) {
    if (idx >= 0 && idx < summary.pages.length) {
      const d = decodePageAtIndex(activeDoc, idx);
      if (d) initialPages.push(d);
    }
  }

  const resp: WorkerResponse = {
    type: 'BINARY_LOADED',
    requestId,
    epoch,
    summary,
    initialPages,
  };
  self.postMessage(resp);
}

function runWorkerSearch(doc: ActiveWorkerDocument, rawQuery: string): SearchMatch[] {
  const q = rawQuery.trim();
  if (!q) return [];
  const matches: SearchMatch[] = [];
  const maxMatches = 80;

  // 1. Direct Hex VA or RVA parse (e.g. "0x140001060" or "140001060")
  const hexClean = q.toLowerCase().startsWith('0x') ? q.slice(2) : q;
  if (/^[0-9a-fA-F]{4,16}$/.test(hexClean)) {
    const parsedNum = Number.parseInt(hexClean, 16);
    if (Number.isFinite(parsedNum)) {
      const candidateVas =
        parsedNum < doc.summary.imageBase
          ? [doc.summary.imageBase + parsedNum, parsedNum]
          : [parsedNum];
      for (const va of candidateVas) {
        const off = vaToFileOffset(
          doc.summary.sections,
          doc.summary.imageBase,
          va
        );
        if (off >= 0 && off < doc.workingBytes.length) {
          matches.push({
            va,
            fileOffset: off,
            kind: 'address',
            label: formatHexVa(va),
            detail: `Mapped address (file offset 0x${off.toString(16).toUpperCase()})`,
          });
          break;
        }
      }
    }
  }

  // 2. AOB / Hex byte pattern with `??` wildcards (e.g. "F3 0F 1E FA" or "48 83 EC ??")
  const tokens = q.split(/\s+/);
  if (
    tokens.length >= 2 &&
    tokens.every((t) => t === '??' || t === '?' || /^[0-9a-fA-F]{2}$/.test(t))
  ) {
    const pat = tokens.map((t) =>
      t === '??' || t === '?' ? -1 : Number.parseInt(t, 16)
    );
    const buf = doc.workingBytes;
    for (const sec of doc.summary.sections) {
      if (matches.length >= maxMatches) break;
      const start = Math.max(0, sec.rawOffset);
      const end = Math.min(buf.length - pat.length, start + sec.rawSize);
      for (let i = start; i <= end && matches.length < maxMatches; i++) {
        let ok = true;
        for (let k = 0; k < pat.length; k++) {
          if (pat[k] !== -1 && buf[i + k] !== pat[k]) {
            ok = false;
            break;
          }
        }
        if (ok) {
          const va = sec.virtualAddress + (i - start);
          matches.push({
            va,
            fileOffset: i,
            kind: 'bytes',
            label: `${formatHexVa(va)} (${sec.name})`,
            detail: `Byte pattern match: ${tokens.join(' ').toUpperCase()}`,
          });
        }
      }
    }
  }

  const qLow = q.toLowerCase();

  // 3. Functions
  for (const fn of doc.summary.functions) {
    if (matches.length >= maxMatches) break;
    if (fn.name.toLowerCase().includes(qLow)) {
      const off = vaToFileOffset(
        doc.summary.sections,
        doc.summary.imageBase,
        fn.va
      );
      matches.push({
        va: fn.va,
        fileOffset: Math.max(0, off),
        kind: 'function',
        label: fn.name,
        detail: `${formatHexVa(fn.va)} · ${fn.sectionName}`,
      });
    }
  }

  // 4. Imports
  for (const imp of doc.summary.imports) {
    if (matches.length >= maxMatches) break;
    const full = `${imp.library}!${imp.name}`;
    if (full.toLowerCase().includes(qLow)) {
      matches.push({
        va: imp.iatVa,
        fileOffset: 0,
        kind: 'import',
        label: full,
        detail: `IAT ${formatHexVa(imp.iatVa)}`,
      });
    }
  }

  // 5. Strings
  for (const s of doc.summary.strings) {
    if (matches.length >= maxMatches) break;
    if (s.text.toLowerCase().includes(qLow)) {
      matches.push({
        va: s.va,
        fileOffset: s.fileOffset,
        kind: 'string',
        label: `"${s.text.slice(0, 48)}"`,
        detail: `${formatHexVa(s.va)} · ${s.sectionName}`,
      });
    }
  }

  return matches;
}

self.onmessage = (ev: MessageEvent<WorkerRequest>) => {
  const req = ev.data;
  try {
    switch (req.type) {
      case 'LOAD_PRESET': {
        let bytes: Uint8Array;
        let fileName: string;
        if (req.preset === 'session_portal') {
          bytes = buildSessionPortalPe64();
          fileName = 'session_portal_x64.exe';
        } else if (req.preset === 'upx_packed') {
          bytes = buildUpxPackedPe64();
          fileName = 'upx_packed_client.exe';
        } else if (req.preset === 'unpacked_32mb') {
          bytes = buildLargeUnpackedPeStressImage(32, (stage, percent) => {
            self.postMessage({
              type: 'PROGRESS',
              epoch: req.epoch,
              stage,
              percent,
            } satisfies WorkerResponse);
          });
          fileName = 'unpacked_engine_32mb_x64.exe';
        } else {
          bytes = buildLargeUnpackedPeStressImage(64, (stage, percent) => {
            self.postMessage({
              type: 'PROGRESS',
              epoch: req.epoch,
              stage,
              percent,
            } satisfies WorkerResponse);
          });
          fileName = 'unpacked_engine_64mb_x64.exe';
        }
        installBinaryDocument(bytes, fileName, req.epoch, req.requestId);
        break;
      }

      case 'LOAD_BUFFER': {
        const bytes = new Uint8Array(req.buffer);
        installBinaryDocument(bytes, req.fileName, req.epoch, req.requestId);
        break;
      }

      case 'UNPACK_CURRENT': {
        if (!activeDoc) {
          throw new Error('No binary loaded to unpack.');
        }
        const unpacked = tryStaticUnpackUpxStream(activeDoc.workingBytes);
        if (!unpacked.ok || !unpacked.unpacked) {
          throw new Error(
            'Current image does not carry a statically recoverable UPX1 stream.'
          );
        }
        const baseStem = activeDoc.summary.fileName.replace(/\.exe$/i, '');
        installBinaryDocument(
          unpacked.unpacked,
          `${baseStem}.unpacked.exe`,
          req.epoch,
          req.requestId,
          activeDoc.summary.fileName
        );
        break;
      }

      case 'DECODE_PAGES': {
        if (!activeDoc || activeDoc.epoch !== req.epoch) return;
        const pages: DecodedCodePage[] = [];
        for (const idx of req.pageIndices) {
          const decoded = decodePageAtIndex(activeDoc, idx);
          if (decoded) pages.push(decoded);
        }
        const resp: WorkerResponse = {
          type: 'PAGES_DECODED',
          requestId: req.requestId,
          epoch: req.epoch,
          pages,
        };
        self.postMessage(resp);
        break;
      }

      case 'DECOMPILE_FUNCTION': {
        if (!activeDoc || activeDoc.epoch !== req.epoch) return;
        const fn =
          activeDoc.summary.functions.find((f) => f.va === req.functionVa) ?? {
            va: req.functionVa,
            name: `sub_${req.functionVa.toString(16).toUpperCase()}`,
            size: 256,
          };
        const fileOff = vaToFileOffset(
          activeDoc.summary.sections,
          activeDoc.summary.imageBase,
          fn.va
        );
        if (fileOff < 0 || fileOff >= activeDoc.workingBytes.length) {
          throw new Error(`Address ${formatHexVa(fn.va)} has no raw file backing.`);
        }
        const result = decompileFunctionPseudoC(
          activeDoc.workingBytes,
          fn.va,
          fn.name,
          fileOff,
          Math.max(128, fn.size),
          activeDoc.summary.arch,
          activeDoc.epoch,
          activeDoc.symbolCtx
        );
        const resp: WorkerResponse = {
          type: 'FUNCTION_DECOMPILED',
          requestId: req.requestId,
          epoch: req.epoch,
          result,
        };
        self.postMessage(resp);
        break;
      }

      case 'READ_HEX_SLICE': {
        if (!activeDoc || activeDoc.epoch !== req.epoch) return;
        const start = Math.max(
          0,
          Math.min(activeDoc.workingBytes.length, req.startOffset)
        );
        const end = Math.min(
          activeDoc.workingBytes.length,
          start + Math.max(16, Math.min(16384, req.byteLength))
        );
        const copy = activeDoc.workingBytes.slice(start, end);
        const patchedOffsets: number[] = [];
        for (let i = start; i < end; i++) {
          if (activeDoc.patchedOffsets.has(i)) patchedOffsets.push(i);
        }
        const resp: WorkerResponse = {
          type: 'HEX_SLICE',
          requestId: req.requestId,
          epoch: req.epoch,
          slice: {
            epoch: req.epoch,
            startOffset: start,
            totalFileSize: activeDoc.workingBytes.length,
            bytes: copy,
            patchedOffsets,
          },
        };
        self.postMessage(resp);
        break;
      }

      case 'SEARCH_BINARY': {
        if (!activeDoc || activeDoc.epoch !== req.epoch) return;
        const matches = runWorkerSearch(activeDoc, req.query);
        const resp: WorkerResponse = {
          type: 'SEARCH_RESULTS',
          requestId: req.requestId,
          epoch: req.epoch,
          matches,
        };
        self.postMessage(resp);
        break;
      }

      case 'PATCH_BYTES': {
        if (!activeDoc || activeDoc.epoch !== req.epoch) return;
        const off = vaToFileOffset(
          activeDoc.summary.sections,
          activeDoc.summary.imageBase,
          req.va
        );
        if (
          off < 0 ||
          off + req.newBytes.length > activeDoc.workingBytes.length
        ) {
          throw new Error(
            `Cannot patch ${formatHexVa(req.va)}: target span is outside raw-backed section bytes.`
          );
        }
        // Copy-on-write clone on first edit!
        if (activeDoc.workingBytes === activeDoc.pristineBytes) {
          activeDoc.workingBytes = new Uint8Array(activeDoc.pristineBytes);
          activeDoc.symbolCtx.rawBytes = activeDoc.workingBytes;
        }
        for (let i = 0; i < req.newBytes.length; i++) {
          const b = req.newBytes[i] & 0xff;
          activeDoc.workingBytes[off + i] = b;
          if (b !== activeDoc.pristineBytes[off + i]) {
            activeDoc.patchedOffsets.add(off + i);
          } else {
            activeDoc.patchedOffsets.delete(off + i);
          }
        }
        activeDoc.summary.patchCount = activeDoc.patchedOffsets.size;

        // Re-decode only the affected 4 KiB CodePage(s)
        const affectedPages: DecodedCodePage[] = [];
        for (const p of activeDoc.summary.pages) {
          if (
            off < p.rawOffset + p.byteLength &&
            off + req.newBytes.length > p.rawOffset
          ) {
            const d = decodePageAtIndex(activeDoc, p.pageIndex);
            if (d) affectedPages.push(d);
          }
        }
        const resp: WorkerResponse = {
          type: 'PATCH_APPLIED',
          requestId: req.requestId,
          epoch: req.epoch,
          patchCount: activeDoc.patchedOffsets.size,
          affectedPages,
        };
        self.postMessage(resp);
        break;
      }

      case 'RESTORE_PATCHES': {
        if (!activeDoc || activeDoc.epoch !== req.epoch) return;
        const previouslyPatched = Array.from(activeDoc.patchedOffsets);
        activeDoc.workingBytes = activeDoc.pristineBytes;
        activeDoc.symbolCtx.rawBytes = activeDoc.pristineBytes;
        activeDoc.patchedOffsets.clear();
        activeDoc.summary.patchCount = 0;

        const affectedIndices = new Set<number>();
        for (const off of previouslyPatched) {
          for (const p of activeDoc.summary.pages) {
            if (off >= p.rawOffset && off < p.rawOffset + p.byteLength) {
              affectedIndices.add(p.pageIndex);
            }
          }
        }
        const affectedPages: DecodedCodePage[] = [];
        for (const idx of affectedIndices) {
          const d = decodePageAtIndex(activeDoc, idx);
          if (d) affectedPages.push(d);
        }
        const resp: WorkerResponse = {
          type: 'PATCH_APPLIED',
          requestId: req.requestId,
          epoch: req.epoch,
          patchCount: 0,
          affectedPages,
        };
        self.postMessage(resp);
        break;
      }

      case 'ANALYZE_STACK_FRAME': {
        if (!activeDoc || activeDoc.epoch !== req.epoch) return;
        const result = analyzeFunctionStackFrame(
          activeDoc.workingBytes,
          activeDoc.summary,
          activeDoc.symbolCtx,
          req.targetVa
        );
        const resp: WorkerResponse = {
          type: 'STACK_FRAME_ANALYZED',
          requestId: req.requestId,
          epoch: req.epoch,
          result,
        };
        self.postMessage(resp);
        break;
      }

      case 'EXPORT_PATCH_CMD': {
        if (!activeDoc || activeDoc.epoch !== req.epoch) return;
        const bundle = buildHardenedPatchCmdBundle({
          epoch: activeDoc.epoch,
          fileName: activeDoc.summary.fileName,
          imageBase: activeDoc.summary.imageBase,
          pristineBytes: activeDoc.pristineBytes,
          workingBytes: activeDoc.workingBytes,
          patchedOffsets: activeDoc.patchedOffsets,
          sections: activeDoc.summary.sections,
          options: req.options,
        });
        const resp: WorkerResponse = {
          type: 'PATCH_CMD_EXPORTED',
          requestId: req.requestId,
          epoch: req.epoch,
          bundle,
        };
        self.postMessage(resp);
        break;
      }
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const resp: WorkerResponse = {
      type: 'WORKER_ERROR',
      requestId: req.requestId,
      epoch: req.epoch,
      message,
    };
    self.postMessage(resp);
  }
};
