import type {
  BinaryFunction,
  BinaryMetadataSnapshot,
  BytePatchRecord,
  CfgBlockDisplayMode,
  CfgVisualModel,
  DecodedCodePage,
  DecodedInstruction,
  DecompileResult,
  PatchBundleExportOptions,
  PatchExportBundle,
  PatchTargetInspection,
  PrerequisitePatchMode,
  SignatureMatch,
  SnippetEmulationRequest,
  SnippetEmulationResult,
  StackFrameAnalysis,
  StartupDependencyTrace,
  StringPatchRequest,
  UnpackedPatchRunResult,
} from '../types';
import {
  escapeInlineString,
  fileOffsetToVa,
  parseBinaryBuffer,
  staticUnpackUpxStream,
  tracePrerequisiteStateDependency,
  vaToFileOffset,
  type ParsedBinaryImage,
} from './binaryParser';
import { buildCfgVisualModel } from './cfgLayout';
import {
  buildPatchedBytesWithPeRepair,
  buildPatchExportBundle,
  fnv1a64Hex,
  runExportedPatchBundleOnTargetFolder,
} from './patchCmdExport';
import { emulateBinarySnippet } from './snippetEmulator';
import { analyzeFunctionStackFrame } from './stackFrameAnalyzer';
import { detectStaticStringSlot, planStringLiteralPatch } from './stringPatchPlanner';
import { CODE_PAGE_BYTES, type PageDescriptor } from './virtualTopology';
import {
  alignPageDecodeOffset,
  createDecoderContext,
  decodeInstructionRange,
  decodeSingleInstruction,
  decompileFunction,
  type DecoderContext,
} from './x86Decoder';

export interface HexSliceResponse {
  startOffset: number;
  startVa: number;
  totalSize: number;
  bytes: number[];
  pristineBytes: number[];
}

export interface BinaryDiffEntry {
  va: number;
  fileOffset: number;
  length: number;
  originalHex: string;
  patchedHex: string;
  description: string;
}

/**
 * Core binary session engine shared by the dedicated Web Worker (`binary.worker.ts`)
 * and deterministic Node.js unit tests. Holds the full binary `Uint8Array` off the UI thread.
 */
export class BinaryAnalysisSession {
  private image: ParsedBinaryImage | null = null;
  private packedParentImage: { fileName: string; bytes: Uint8Array } | null = null;
  private ctx: DecoderContext | null = null;
  private descriptors: PageDescriptor[] = [];
  private sortedFunctions: BinaryFunction[] = [];
  private patches: BytePatchRecord[] = [];
  private patchRevision = 0;
  private lastEmulation: SnippetEmulationResult | null = null;

  private readonly stackBoundaryCache = new Map<
    number,
    { prologue: Set<number>; epilogue: Set<number> }
  >();
  private readonly decompileCache = new Map<string, DecompileResult>();
  private readonly cfgCache = new Map<string, CfgVisualModel>();

  private lastLoadUsedDiscoveryCache = false;

  loadBinary(
    bytes: Uint8Array,
    fileName: string,
    cachedMeta?: BinaryMetadataSnapshot | null
  ): BinaryMetadataSnapshot {
    this.packedParentImage = null;
    if (
      cachedMeta &&
      cachedMeta.fileSize === bytes.length &&
      cachedMeta.fnv1a64 &&
      cachedMeta.fnv1a64 === fnv1a64Hex(bytes) &&
      Array.isArray(cachedMeta.sections) &&
      Array.isArray(cachedMeta.functions) &&
      Array.isArray(cachedMeta.functionReadiness)
    ) {
      const workingBytes = new Uint8Array(bytes);
      const pristineBytes = new Uint8Array(bytes);
      const hydratedMeta: BinaryMetadataSnapshot = {
        ...cachedMeta,
        fileName,
      };
      this.lastLoadUsedDiscoveryCache = true;
      this.adoptParsedImage({
        bytes: workingBytes,
        pristineBytes,
        meta: hydratedMeta,
      });
      return hydratedMeta;
    }
    this.lastLoadUsedDiscoveryCache = false;
    const parsed = parseBinaryBuffer(bytes, fileName);
    this.adoptParsedImage(parsed);
    return parsed.meta;
  }

  wasLastLoadFromDiscoveryCache(): boolean {
    return this.lastLoadUsedDiscoveryCache;
  }

  private adoptParsedImage(parsed: ParsedBinaryImage): void {
    this.image = parsed;
    this.patches = [];
    this.patchRevision = 0;
    this.lastEmulation = null;
    this.invalidateCaches();
    this.ctx = createDecoderContext(parsed.bytes, parsed.meta, parsed.pristineBytes);
    this.sortedFunctions = [...parsed.meta.functions].sort((a, b) => a.va - b.va);
    this.descriptors = this.buildPageDescriptors(parsed.meta);
  }

  private invalidateCaches(): void {
    this.stackBoundaryCache.clear();
    this.decompileCache.clear();
    this.cfgCache.clear();
  }

  private buildPageDescriptors(meta: BinaryMetadataSnapshot): PageDescriptor[] {
    const descs: PageDescriptor[] = [];
    const ordered = [...meta.sections]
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
    return descs;
  }

  getMetadata(): BinaryMetadataSnapshot | null {
    return this.image?.meta ?? null;
  }

  getPatches(): BytePatchRecord[] {
    return [...this.patches];
  }

  hasPackedParentFallback(): boolean {
    return this.packedParentImage !== null;
  }

  private getFunctionBoundaries(fnVa: number): { prologue: Set<number>; epilogue: Set<number> } {
    const cached = this.stackBoundaryCache.get(fnVa);
    if (cached) return cached;
    if (!this.ctx) {
      return { prologue: new Set(), epilogue: new Set() };
    }
    const analysis = analyzeFunctionStackFrame(this.ctx, fnVa);
    const prologue = new Set<number>(analysis.prologueSpan?.instructionVas ?? []);
    const epilogue = new Set<number>();
    for (const span of analysis.epilogueSpans) {
      for (const v of span.instructionVas) epilogue.add(v);
    }
    const res = { prologue, epilogue };
    if (this.stackBoundaryCache.size > 512) {
      this.stackBoundaryCache.clear();
    }
    this.stackBoundaryCache.set(fnVa, res);
    return res;
  }

  /**
   * Binary-search the first sorted function whose span can intersect `[pageStart, pageEnd]`.
   */
  private findFirstCandidateFunctionIndex(pageStart: number): number {
    let lo = 0;
    let hi = this.sortedFunctions.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      const fn = this.sortedFunctions[mid];
      const fnEnd = fn.va + Math.max(fn.size, 64);
      if (fnEnd < pageStart) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    return Math.max(0, lo - 1);
  }

  decodePages(pageIndices: number[]): DecodedCodePage[] {
    if (!this.image || !this.ctx) return [];
    const ctx = this.ctx;
    const out: DecodedCodePage[] = [];

    for (const pageIndex of pageIndices) {
      if (pageIndex < 0 || pageIndex >= this.descriptors.length) continue;
      const desc = this.descriptors[pageIndex];

      if (!desc.executable) {
        // Data page: format clean 16-byte `db` rows with live string previews when present
        const instructions: DecodedInstruction[] = [];
        let off = 0;
        while (off < desc.byteLength) {
          const chunk = Math.min(16, desc.byteLength - off);
          const va = desc.startVa + off;
          const fileOff = desc.rawOffset + off;
          const rawBytes: number[] = [];
          const origBytes: number[] = [];
          let patched = false;
          for (let b = 0; b < chunk; b++) {
            const cur = ctx.bytes[fileOff + b] ?? 0;
            const orig = ctx.pristineBytes ? ctx.pristineBytes[fileOff + b] ?? cur : cur;
            rawBytes.push(cur);
            origBytes.push(orig);
            if (cur !== orig) patched = true;
          }
          const hex = rawBytes.map((x) => x.toString(16).padStart(2, '0')).join(' ');
          let strVal = ctx.stringByVa.get(va);
          if (!strVal) {
            // Check if a tracked string starts inside this 16-byte row
            for (let b = 1; b < chunk; b++) {
              const inner = ctx.stringByVa.get(va + b);
              if (inner) {
                strVal = inner;
                break;
              }
            }
          }
          instructions.push({
            va,
            fileOffset: fileOff,
            size: chunk,
            bytesHex: hex,
            rawBytes,
            patched,
            originalBytes: patched ? origBytes : undefined,
            mnemonic: 'db',
            operands: rawBytes.map((x) => `0x${x.toString(16).padStart(2, '0')}`).join(', '),
            flow: 'none',
            stringPreview: strVal ? `"${strVal}"` : undefined,
          });
          off += chunk;
        }
        out.push({
          pageIndex,
          startVa: desc.startVa,
          endVa: desc.endVa,
          sectionName: desc.sectionName,
          executable: false,
          instructions,
        });
        continue;
      }

      const owningSection =
        ctx.meta.sections.find(
          (s) => s.name === desc.sectionName && desc.startVa >= s.virtualAddress
        ) ?? ctx.meta.sections[0];
      const secStartOff = owningSection ? owningSection.rawOffset : 0;

      const { alignedOffset, alignedVa } = alignPageDecodeOffset(
        ctx,
        secStartOff,
        desc.rawOffset,
        desc.startVa
      );
      const decodeLen = Math.max(1, desc.rawOffset + desc.byteLength - alignedOffset);
      const instructions = decodeInstructionRange(ctx, alignedOffset, alignedVa, decodeLen, 4096);

      // O(log F + k) binary-searched prologue/epilogue annotation
      if (this.sortedFunctions.length > 0 && instructions.length > 0) {
        const pageStart = instructions[0].va;
        const pageEnd = instructions[instructions.length - 1].va + 16;
        const startFnIdx = this.findFirstCandidateFunctionIndex(pageStart);
        for (let fIdx = startFnIdx; fIdx < this.sortedFunctions.length; fIdx++) {
          const fn = this.sortedFunctions[fIdx];
          if (fn.va > pageEnd) break;
          const fnEnd = fn.va + Math.max(fn.size, 64);
          if (fnEnd < pageStart) continue;
          const bounds = this.getFunctionBoundaries(fn.va);
          for (const ins of instructions) {
            if (bounds.prologue.has(ins.va)) {
              ins.stackRole = 'prologue';
            } else if (bounds.epilogue.has(ins.va)) {
              ins.stackRole = 'epilogue';
            }
          }
        }
      }

      out.push({
        pageIndex,
        startVa: desc.startVa,
        endVa: desc.endVa,
        sectionName: desc.sectionName,
        executable: true,
        instructions,
      });
    }

    return out;
  }

  private rebuildImageBytesFromPatches(): void {
    if (!this.image) return;
    this.image.bytes.set(this.image.pristineBytes);
    for (const p of this.patches) {
      if (!p.enabled) continue;
      for (let i = 0; i < p.patchedBytes.length; i++) {
        const off = p.fileOffset + i;
        if (off >= 0 && off < this.image.bytes.length) {
          this.image.bytes[off] = p.patchedBytes[i] & 0xff;
        }
      }
    }
  }

  /**
   * Inspect any target VA before opening the Patch Studio modal so the UI knows whether
   * `va` is a static UTF-8 / UTF-16LE string slot or a code instruction.
   */
  inspectPatchTarget(va: number): PatchTargetInspection | null {
    if (!this.image || !this.ctx) return null;
    const fileOffset = vaToFileOffset(this.image.meta.sections, va);
    if (fileOffset < 0 || fileOffset >= this.image.bytes.length) return null;

    const slot = detectStaticStringSlot(this.image.bytes, this.image.meta.sections, va);
    const insn = decodeSingleInstruction(this.ctx, fileOffset, va);

    const spanStartOff = slot.valid ? slot.fileOffset : fileOffset;
    const spanLen = slot.valid
      ? Math.min(slot.totalSlotBytes, 256, this.image.bytes.length - spanStartOff)
      : Math.min(Math.max(insn.size, 8), this.image.bytes.length - spanStartOff);

    const originalBytes = Array.from(
      this.image.pristineBytes.subarray(spanStartOff, spanStartOff + spanLen)
    );
    const activeBytes = Array.from(
      this.image.bytes.subarray(spanStartOff, spanStartOff + spanLen)
    );

    return {
      va,
      fileOffset,
      sectionName: slot.sectionName,
      executableSection: slot.executableSection,
      isStringSlot: slot.valid,
      encoding: slot.encoding,
      slotStartVa: slot.valid ? slot.startVa : va,
      slotFileOffset: spanStartOff,
      payloadBytes: slot.payloadBytes,
      slotCapacityBytes: slot.totalSlotBytes,
      maxWritableChars: slot.maxCharsBeforeNull,
      currentText: slot.decodedPreview,
      escapedDraft: slot.escapedDraft,
      originalBytes,
      activeBytes,
      instructionText: `${insn.mnemonic}${insn.operands ? ` ${insn.operands}` : ''}`,
      instructionLength: insn.size,
    };
  }

  /**
   * Apply a crash-proof static string/data literal patch (`0x00` NUL-terminated & zero-filled,
   * never `0x90` NOP-filled) and synchronize the live string table immediately.
   */
  applyStringPatch(req: StringPatchRequest): {
    patches: BytePatchRecord[];
    meta: BinaryMetadataSnapshot;
  } | null {
    if (!this.image || !this.ctx) return null;
    const plan = planStringLiteralPatch(this.image.bytes, this.image.meta.sections, {
      targetVa: req.va,
      draftText: req.text,
      encoding: req.encoding,
      zeroFillPolicy: req.zeroFillPolicy,
      interpretEscapes: req.interpretEscapes,
      allowOverflow: req.allowOverflow,
    });
    if (!plan.ok) {
      throw new Error(plan.error);
    }
    const label =
      req.description?.trim() ||
      `String literal (${req.encoding.toUpperCase()}, 0x00 fill) = "${req.text.slice(0, 48)}"`;
    return this.applyPatch(plan.startVa, plan.replacementBytes, label);
  }

  /**
   * Atomic span patcher (mirrors C++ `ReplaceSpanDocumentPatch`):
   * Consolidates overlapping/adjacent active patches into a single pristine-backed `BytePatchRecord`
   * (omitting no-op spans if restored back to pristine bytes) so rapid multi-byte or string edits
   * never fragment into dozens of overlapping 1-byte records.
   */
  applyPatch(
    va: number,
    patchedBytes: number[],
    description: string,
    extra?: { prerequisiteId?: string; patchKind?: PrerequisitePatchMode | 'manual' }
  ): {
    patches: BytePatchRecord[];
    meta: BinaryMetadataSnapshot;
  } | null {
    if (!this.image || !this.ctx || patchedBytes.length === 0) return null;
    const fileOffset = vaToFileOffset(this.image.meta.sections, va);
    if (fileOffset < 0 || fileOffset + patchedBytes.length > this.image.bytes.length) {
      return null;
    }

    const newStart = fileOffset;
    const newEnd = fileOffset + patchedBytes.length;

    // Identify overlapping enabled patches in the same contiguous region so we can consolidate cleanly
    let unionStart = newStart;
    let unionEnd = newEnd;
    const overlapping: BytePatchRecord[] = [];
    const nonOverlapping: BytePatchRecord[] = [];

    for (const p of this.patches) {
      const pStart = p.fileOffset;
      const pEnd = p.fileOffset + p.patchedBytes.length;
      const overlapsOrTouches =
        p.enabled &&
        !p.prerequisiteId &&
        !extra?.prerequisiteId &&
        pStart <= unionEnd &&
        pEnd >= unionStart &&
        unionEnd - Math.min(unionStart, pStart) <= 512 &&
        Math.max(unionEnd, pEnd) - Math.min(unionStart, pStart) <= 512;

      if (overlapsOrTouches) {
        unionStart = Math.min(unionStart, pStart);
        unionEnd = Math.max(unionEnd, pEnd);
        overlapping.push(p);
      } else if (p.fileOffset === newStart && p.patchedBytes.length === patchedBytes.length) {
        overlapping.push(p);
      } else {
        nonOverlapping.push(p);
      }
    }

    const unionLen = unionEnd - unionStart;
    const mergedOrig: number[] = [];
    const mergedPatched: number[] = [];
    for (let i = 0; i < unionLen; i++) {
      const prByte = this.image.pristineBytes[unionStart + i];
      mergedOrig.push(prByte);
      mergedPatched.push(prByte);
    }

    // Replay overlapping prior patches in order, then apply the newest span on top (later wins!)
    for (const prior of overlapping) {
      for (let i = 0; i < prior.patchedBytes.length; i++) {
        const rel = prior.fileOffset + i - unionStart;
        if (rel >= 0 && rel < unionLen) {
          mergedPatched[rel] = prior.patchedBytes[i] & 0xff;
        }
      }
    }
    for (let i = 0; i < patchedBytes.length; i++) {
      const rel = newStart + i - unionStart;
      if (rel >= 0 && rel < unionLen) {
        mergedPatched[rel] = patchedBytes[i] & 0xff;
      }
    }

    // Drop completely if 100% identical to pristine bytes; otherwise keep requested span anchor
    const anyByteChanged = mergedPatched.some((b, idx) => b !== mergedOrig[idx]);

    this.patches = nonOverlapping;
    if (anyByteChanged) {
      let trimLeft = 0;
      while (
        trimLeft < unionLen &&
        unionStart + trimLeft < newStart &&
        mergedPatched[trimLeft] === mergedOrig[trimLeft]
      ) {
        trimLeft++;
      }
      let trimRight = unionLen;
      while (
        trimRight > trimLeft &&
        unionStart + trimRight > newEnd &&
        mergedPatched[trimRight - 1] === mergedOrig[trimRight - 1]
      ) {
        trimRight--;
      }

      const finalFileOff = unionStart + trimLeft;
      const finalVa = fileOffsetToVa(
        this.image.meta.sections,
        finalFileOff,
        this.image.meta.imageBase
      );
      const finalRva =
        finalVa >= this.image.meta.imageBase ? finalVa - this.image.meta.imageBase : 0;

      this.patches.push({
        va: finalVa,
        rva: finalRva,
        fileOffset: finalFileOff,
        originalBytes: mergedOrig.slice(trimLeft, trimRight),
        patchedBytes: mergedPatched.slice(trimLeft, trimRight),
        description,
        enabled: true,
        prerequisiteId: extra?.prerequisiteId,
        patchKind: extra?.patchKind ?? 'manual',
      });
    }

    this.rebuildImageBytesFromPatches();
    this.patchRevision++;
    this.refreshDynamicStringsAndPrerequisites();
    this.invalidateCaches();
    return {
      patches: this.getPatches(),
      meta: this.image.meta,
    };
  }

  togglePatchEnabled(
    va: number,
    enabled: boolean
  ): {
    patches: BytePatchRecord[];
    meta: BinaryMetadataSnapshot;
  } | null {
    if (!this.image) return null;
    for (const p of this.patches) {
      if (p.va === va || (va >= p.va && va < p.va + p.patchedBytes.length)) {
        p.enabled = enabled;
      }
    }
    this.rebuildImageBytesFromPatches();
    this.patchRevision++;
    this.refreshDynamicStringsAndPrerequisites();
    this.invalidateCaches();
    return {
      patches: this.getPatches(),
      meta: this.image.meta,
    };
  }

  revertAllPatches(): {
    patches: BytePatchRecord[];
    meta: BinaryMetadataSnapshot;
  } | null {
    if (!this.image) return null;
    this.patches = [];
    this.rebuildImageBytesFromPatches();
    this.patchRevision++;
    this.refreshDynamicStringsAndPrerequisites();
    this.invalidateCaches();
    return {
      patches: [],
      meta: this.image.meta,
    };
  }

  /**
   * Apply a Startup Prerequisite / Triage example or gate neutralization directly as an exportable binary patch.
   */
  applyPrerequisitePatch(
    prerequisiteId: string,
    mode: PrerequisitePatchMode,
    candidateValue?: string
  ): {
    patches: BytePatchRecord[];
    meta: BinaryMetadataSnapshot;
  } | null {
    if (!this.image || !this.ctx) return null;
    const req = this.image.meta.prerequisites.find((r) => r.id === prerequisiteId);
    if (!req) return null;

    const option =
      req.patchOptions.find((o) => o.mode === mode) ??
      req.patchOptions[0];
    if (!option) return null;

    if (mode === 'apply_example_data') {
      const chosen =
        candidateValue !== undefined ? candidateValue.trim() : req.exampleValid.trim();
      if (!chosen) return null;
      const encoded = Array.from(new TextEncoder().encode(chosen));
      const maxChars = Math.max(1, option.byteCapacity - 1);
      if (encoded.length > maxChars) {
        throw new Error(
          `Example "${chosen}" (${encoded.length} bytes) exceeds fixed binary slot capacity of ${maxChars} bytes at 0x${option.targetVa.toString(16)}.`
        );
      }
      const paddedBytes = new Array<number>(option.byteCapacity).fill(0);
      for (let i = 0; i < encoded.length; i++) {
        paddedBytes[i] = encoded[i] & 0xff;
      }
      req.appliedExampleValue = chosen;
      return this.applyPatch(
        option.targetVa,
        paddedBytes,
        `Prerequisite [${req.label}] example literal = "${chosen}"`,
        { prerequisiteId: req.id, patchKind: 'apply_example_data' }
      );
    }

    if (mode === 'bypass_gate_nop') {
      const len = Math.max(1, option.byteCapacity);
      const nopBytes = new Array<number>(len).fill(0x90);
      return this.applyPatch(
        option.targetVa,
        nopBytes,
        `Prerequisite [${req.label}] gate bypassed with ${len}-byte NOP`,
        { prerequisiteId: req.id, patchKind: 'bypass_gate_nop' }
      );
    }

    if (mode === 'force_fn_return_1') {
      if (req.mayLockProcessIfSkipped || req.kind === 'state_gate' || req.kind === 'process_lock') {
        throw new Error(
          `Refused unsafe Force Return 1 on ${req.functionName}: ${
            req.lockRiskReason ||
            'skipping this function prevents required initialization and can lock the process. Use branch-level Auto-Bypass Gate instead.'
          }`
        );
      }
      const off = vaToFileOffset(this.image.meta.sections, option.targetVa);
      if (off < 0 || off + 6 > this.image.pristineBytes.length) return null;
      return this.applyPatch(
        option.targetVa,
        [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3],
        `Prerequisite [${req.label}] forced pure validator return 1 @ 0x${option.targetVa.toString(16)}`,
        { prerequisiteId: req.id, patchKind: 'force_fn_return_1' }
      );
    }

    if (mode === 'force_gate_pass') {
      const off = vaToFileOffset(this.image.meta.sections, option.targetVa);
      if (off < 0) return null;
      const first = this.image.pristineBytes[off];
      const second =
        off + 1 < this.image.pristineBytes.length ? this.image.pristineBytes[off + 1] : 0;
      const jumpsToAccept = req.gatePolarity === 'jumps_to_accept';
      let patchBytes: number[];
      if (first >= 0x70 && first <= 0x7f && option.byteCapacity === 2) {
        // When the conditional branch jumps OVER a rejection block to accept, rewrite into unconditional JMP short (`EB rel8`)!
        patchBytes = jumpsToAccept ? [0xeb, second] : [first ^ 0x01, second];
      } else if (first === 0x0f && second >= 0x80 && second <= 0x8f && option.byteCapacity >= 6) {
        if (jumpsToAccept) {
          const dv = new DataView(
            this.image.pristineBytes.buffer,
            this.image.pristineBytes.byteOffset,
            this.image.pristineBytes.byteLength
          );
          const adjDisp = dv.getInt32(off + 2, true) + 1;
          patchBytes = [
            0xe9,
            adjDisp & 0xff,
            (adjDisp >>> 8) & 0xff,
            (adjDisp >>> 16) & 0xff,
            (adjDisp >>> 24) & 0xff,
            0x90,
          ];
        } else {
          patchBytes = [
            0x0f,
            second ^ 0x01,
            this.image.pristineBytes[off + 2],
            this.image.pristineBytes[off + 3],
            this.image.pristineBytes[off + 4],
            this.image.pristineBytes[off + 5],
          ];
        }
      } else if (option.byteCapacity >= 6) {
        patchBytes = [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
      } else {
        patchBytes = new Array<number>(Math.max(1, option.byteCapacity)).fill(0x90);
      }

      return this.applyPatch(
        option.targetVa,
        patchBytes,
        jumpsToAccept
          ? `Prerequisite [${req.label}] forced always-pass JMP @ 0x${option.targetVa.toString(16)}`
          : `Prerequisite [${req.label}] forced gate pass @ 0x${option.targetVa.toString(16)}`,
        { prerequisiteId: req.id, patchKind: 'force_gate_pass' }
      );
    }

    return null;
  }

  revertPatch(va: number): {
    patches: BytePatchRecord[];
    meta: BinaryMetadataSnapshot;
  } | null {
    if (!this.image) return null;
    this.patches = this.patches.filter(
      (p) => !(p.va === va || (va >= p.va && va < p.va + p.patchedBytes.length))
    );
    this.rebuildImageBytesFromPatches();
    this.patchRevision++;
    this.refreshDynamicStringsAndPrerequisites();
    this.invalidateCaches();
    return {
      patches: this.getPatches(),
      meta: this.image.meta,
    };
  }

  private refreshDynamicStringsAndPrerequisites(): void {
    if (!this.image || !this.ctx) return;
    const bytes = this.image.bytes;

    // 1. Synchronize all tracked ASCII/UTF-8 and UTF-16LE strings with current patched image bytes
    for (const s of this.image.meta.strings) {
      if (s.fileOffset < 0 || s.fileOffset >= bytes.length) continue;
      if (s.encoding === 'ascii') {
        let raw = '';
        let k = s.fileOffset;
        const limit = Math.min(bytes.length, s.fileOffset + 256);
        while (k < limit) {
          const b = bytes[k];
          if (b === 0) break;
          if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) {
            raw += String.fromCharCode(b);
            k++;
          } else {
            break;
          }
        }
        const escaped = escapeInlineString(raw, 160);
        s.value = escaped;
        if (escaped.length > 0) {
          this.ctx.stringByVa.set(s.va, escaped);
        } else {
          this.ctx.stringByVa.delete(s.va);
        }
      } else if (s.encoding === 'utf16le') {
        let raw = '';
        let k = s.fileOffset;
        const limit = Math.min(bytes.length - 1, s.fileOffset + 512);
        while (k < limit) {
          const lo = bytes[k];
          const hi = bytes[k + 1];
          if (lo === 0 && hi === 0) break;
          if (hi === 0 && ((lo >= 0x20 && lo <= 0x7e) || lo === 0x09 || lo === 0x0a || lo === 0x0d)) {
            raw += String.fromCharCode(lo);
            k += 2;
          } else {
            break;
          }
        }
        const escaped = escapeInlineString(raw, 160);
        s.value = escaped;
        if (escaped.length > 0) {
          this.ctx.stringByVa.set(s.va, escaped);
        } else {
          this.ctx.stringByVa.delete(s.va);
        }
      }
    }

    // 2. Also register any newly created string literal at an active patch VA
    for (const p of this.patches) {
      if (!p.enabled) continue;
      const slot = detectStaticStringSlot(bytes, this.image.meta.sections, p.va);
      if (slot.valid && slot.decodedPreview.length > 0) {
        const escaped = escapeInlineString(slot.decodedPreview, 160);
        this.ctx.stringByVa.set(slot.startVa, escaped);
        const existing = this.image.meta.strings.find((s) => s.va === slot.startVa);
        if (existing) {
          existing.value = escaped;
          existing.encoding = slot.encoding === 'utf16le' ? 'utf16le' : 'ascii';
        } else {
          this.image.meta.strings.push({
            va: slot.startVa,
            fileOffset: slot.fileOffset,
            encoding: slot.encoding === 'utf16le' ? 'utf16le' : 'ascii',
            value: escaped,
            section: slot.sectionName,
          });
          this.image.meta.strings.sort((a, b) => a.va - b.va);
        }
      }
    }

    // 3. Refresh Startup Prerequisite triage states
    const patchCovers = (p: BytePatchRecord, targetVa: number | undefined): boolean =>
      targetVa !== undefined &&
      targetVa >= p.va &&
      targetVa < p.va + Math.max(1, p.patchedBytes.length);

    for (const req of this.image.meta.prerequisites) {
      const explicitHit = this.patches.find(
        (p) => p.enabled && p.prerequisiteId === req.id
      );
      const spatialHit =
        explicitHit ??
        this.patches.find(
          (p) =>
            p.enabled &&
            (!p.prerequisiteId || p.prerequisiteId === req.id) &&
            (patchCovers(p, req.gateVa) ||
              patchCovers(p, req.stringLiteralVa) ||
              patchCovers(p, req.gateBranchVa) ||
              req.patchOptions.some((opt) => patchCovers(p, opt.targetVa)))
        );

      if (!spatialHit) {
        req.status = 'Enforced';
        req.appliedExampleValue = undefined;
      } else if (
        spatialHit.patchKind === 'apply_example_data' ||
        (req.stringLiteralVa !== undefined && spatialHit.va === req.stringLiteralVa)
      ) {
        req.status = 'PatchedWithExample';
        const updatedLit = req.stringLiteralVa
          ? this.ctx.stringByVa.get(req.stringLiteralVa)
          : undefined;
        if (updatedLit) req.appliedExampleValue = updatedLit;
      } else if (
        spatialHit.patchKind === 'force_fn_return_1' ||
        spatialHit.patchedBytes.every((b) => b === 0x90) ||
        (req.gatePolarity === 'jumps_to_accept' &&
          (spatialHit.patchedBytes[0] === 0xeb || spatialHit.patchedBytes[0] === 0xe9)) ||
        (spatialHit.patchedBytes.length === 6 &&
          spatialHit.patchedBytes[0] === 0xb8 &&
          spatialHit.patchedBytes[1] === 0x01 &&
          spatialHit.patchedBytes[5] === 0xc3)
      ) {
        req.status = 'BypassedByPatch';
      } else {
        req.status = 'ModifiedByPatch';
      }
    }
  }

  staticUnpack(): BinaryMetadataSnapshot | null {
    if (!this.image) return null;
    const parentSnap = {
      fileName: this.image.meta.fileName,
      bytes: new Uint8Array(this.image.pristineBytes),
    };
    const unpacked = staticUnpackUpxStream(this.image.bytes, this.image.meta.fileName);
    if (!unpacked) return null;
    this.packedParentImage = parentSnap;
    this.adoptParsedImage(unpacked);
    return unpacked.meta;
  }

  /**
   * High-throughput AOB & nibble-wildcard signature scanner using a 256-entry
   * Boyer-Moore-Horspool skip table anchored on the last fixed byte in the pattern.
   */
  scanSignature(patternText: string, maxMatches = 128): SignatureMatch[] {
    if (!this.image || !this.ctx) return [];
    const trimmed = patternText.trim();
    if (!trimmed) return [];

    interface MaskItem {
      mask: number;
      value: number;
    }

    const pattern: MaskItem[] = [];
    if (trimmed.toLowerCase().startsWith('str:')) {
      const literal = trimmed.slice(4);
      for (let i = 0; i < literal.length; i++) {
        pattern.push({ mask: 0xff, value: literal.charCodeAt(i) & 0xff });
      }
    } else {
      const tokens = trimmed.split(/\s+/);
      for (const tok of tokens) {
        if (tok === '?' || tok === '??' || tok === '*') {
          pattern.push({ mask: 0x00, value: 0x00 });
        } else if (/^[0-9a-fA-F?]{2}$/.test(tok)) {
          const hiMask = tok[0] === '?' ? 0x00 : 0xf0;
          const loMask = tok[1] === '?' ? 0x00 : 0x0f;
          const hiVal = tok[0] === '?' ? 0x00 : parseInt(tok[0], 16) << 4;
          const loVal = tok[1] === '?' ? 0x00 : parseInt(tok[1], 16);
          pattern.push({ mask: hiMask | loMask, value: hiVal | loVal });
        } else {
          return [];
        }
      }
    }
    if (pattern.length === 0) return [];

    const bytes = this.image.bytes;
    const mLen = pattern.length;
    if (bytes.length < mLen) return [];

    const matches: SignatureMatch[] = [];
    const limit = bytes.length - mLen;

    // Locate rightmost exact-byte anchor for BMH skip table
    let anchorIdx = -1;
    for (let k = mLen - 1; k >= 0; k--) {
      if (pattern[k].mask === 0xff) {
        anchorIdx = k;
        break;
      }
    }

    if (anchorIdx >= 0) {
      const skip = new Int32Array(256);
      const defaultShift = Math.max(1, anchorIdx + 1);
      skip.fill(defaultShift);
      for (let k = 0; k < anchorIdx; k++) {
        const item = pattern[k];
        if (item.mask === 0xff) {
          skip[item.value] = anchorIdx - k;
        } else if (item.mask === 0x00) {
          // Wildcard before anchor bounds maximum safe shift
          const maxWildcardShift = anchorIdx - k;
          for (let b = 0; b < 256; b++) {
            if (skip[b] > maxWildcardShift) skip[b] = maxWildcardShift;
          }
        } else {
          const maxNibShift = anchorIdx - k;
          for (let b = 0; b < 256; b++) {
            if ((b & item.mask) === item.value && skip[b] > maxNibShift) {
              skip[b] = maxNibShift;
            }
          }
        }
      }

      const anchorByte = pattern[anchorIdx].value;
      let i = 0;
      while (i <= limit && matches.length < maxMatches) {
        const probe = bytes[i + anchorIdx];
        if (probe !== anchorByte) {
          i += skip[probe];
          continue;
        }
        let ok = true;
        for (let k = 0; k < mLen; k++) {
          const p = pattern[k];
          if (p.mask !== 0 && (bytes[i + k] & p.mask) !== p.value) {
            ok = false;
            break;
          }
        }
        if (ok) {
          this.recordSignatureMatch(i, mLen, matches);
          i++;
        } else {
          i += skip[probe];
        }
      }
    } else {
      for (let i = 0; i <= limit && matches.length < maxMatches; i++) {
        let ok = true;
        for (let k = 0; k < mLen; k++) {
          const p = pattern[k];
          if (p.mask !== 0 && (bytes[i + k] & p.mask) !== p.value) {
            ok = false;
            break;
          }
        }
        if (ok) {
          this.recordSignatureMatch(i, mLen, matches);
        }
      }
    }

    return matches;
  }

  private recordSignatureMatch(offset: number, mLen: number, out: SignatureMatch[]): void {
    if (!this.image || !this.ctx) return;
    const va = fileOffsetToVa(
      this.image.meta.sections,
      offset,
      this.image.meta.imageBase
    );
    const sec =
      this.image.meta.sections.find(
        (s) => offset >= s.rawOffset && offset < s.rawOffset + s.rawSize
      )?.name ?? '.raw';
    const slice = Array.from(this.image.bytes.subarray(offset, offset + mLen));
    const insn = decodeSingleInstruction(this.ctx, offset, va);
    out.push({
      va,
      fileOffset: offset,
      section: sec,
      bytesHex: slice.map((b) => b.toString(16).padStart(2, '0')).join(' '),
      contextInstruction: `${insn.mnemonic} ${insn.operands}`.trim(),
    });
  }

  decompile(functionVa: number): DecompileResult | null {
    if (!this.ctx) return null;
    const key = `${functionVa.toString(16)}:${this.patchRevision}`;
    const hit = this.decompileCache.get(key);
    if (hit) return hit;
    const res = decompileFunction(this.ctx, functionVa);
    if (this.decompileCache.size > 128) this.decompileCache.clear();
    this.decompileCache.set(key, res);
    return res;
  }

  buildFunctionCfg(
    functionVa: number,
    options: {
      displayMode?: CfgBlockDisplayMode;
      foldedBlockVas?: number[];
      searchQuery?: string;
      overlayEmulation?: boolean;
    } = {}
  ): CfgVisualModel | null {
    if (!this.ctx) return null;
    const overlayEmu = options.overlayEmulation !== false ? this.lastEmulation : null;
    const hasFoldOrSearch =
      (options.foldedBlockVas && options.foldedBlockVas.length > 0) ||
      Boolean(options.searchQuery?.trim());
    const cacheKey = `${functionVa.toString(16)}:${this.patchRevision}:${options.displayMode ?? 'assembly'}:${overlayEmu ? overlayEmu.stepsExecuted : 'noemu'}`;

    if (!hasFoldOrSearch) {
      const hit = this.cfgCache.get(cacheKey);
      if (hit) return hit;
    }

    const built = buildCfgVisualModel(this.ctx, functionVa, {
      displayMode: options.displayMode,
      foldedBlockVas: options.foldedBlockVas ? new Set(options.foldedBlockVas) : undefined,
      searchQuery: options.searchQuery,
      emulation: overlayEmu,
    });
    if (built && !hasFoldOrSearch) {
      if (this.cfgCache.size > 64) this.cfgCache.clear();
      this.cfgCache.set(cacheKey, built);
    }
    return built;
  }

  emulateSnippet(req: SnippetEmulationRequest): SnippetEmulationResult | null {
    if (!this.ctx) return null;
    const res = emulateBinarySnippet(this.ctx, req);
    this.lastEmulation = res;
    this.cfgCache.clear();
    return res;
  }

  analyzeStackFrame(functionVa: number): StackFrameAnalysis | null {
    if (!this.ctx) return null;
    return analyzeFunctionStackFrame(this.ctx, functionVa);
  }

  readHexSlice(startOffset: number, byteLength: number): HexSliceResponse | null {
    if (!this.image) return null;
    const clampedStart = Math.max(
      0,
      Math.min(this.image.bytes.length, Math.floor(startOffset))
    );
    const clampedLen = Math.max(
      0,
      Math.min(4096, this.image.bytes.length - clampedStart, byteLength)
    );
    const startVa = fileOffsetToVa(
      this.image.meta.sections,
      clampedStart,
      this.image.meta.imageBase
    );
    return {
      startOffset: clampedStart,
      startVa,
      totalSize: this.image.bytes.length,
      bytes: Array.from(this.image.bytes.subarray(clampedStart, clampedStart + clampedLen)),
      pristineBytes: Array.from(
        this.image.pristineBytes.subarray(clampedStart, clampedStart + clampedLen)
      ),
    };
  }

  getBinaryDiffs(): BinaryDiffEntry[] {
    return this.patches
      .filter((p) => p.enabled)
      .map((p) => ({
        va: p.va,
        fileOffset: p.fileOffset,
        length: p.patchedBytes.length,
        originalHex: p.originalBytes.map((b) => b.toString(16).padStart(2, '0')).join(' '),
        patchedHex: p.patchedBytes.map((b) => b.toString(16).padStart(2, '0')).join(' '),
        description: p.description,
      }));
  }

  exportPatchBundle(
    options?: PatchBundleExportOptions
  ): { bundle: PatchExportBundle; patchedBinaryBytes: Uint8Array } | null {
    if (!this.image) return null;
    const bundle = buildPatchExportBundle(
      this.image.meta,
      this.image.pristineBytes,
      this.patches,
      options
    );
    const selectedSet =
      options?.selectedPatchVas && options.selectedPatchVas.length > 0
        ? new Set(options.selectedPatchVas)
        : null;
    const filteredPatches = this.patches.filter(
      (p) => p.enabled && (!selectedSet || selectedSet.has(p.va))
    );
    const { bytes: patchedBinaryBytes } = buildPatchedBytesWithPeRepair(
      this.image.pristineBytes,
      filteredPatches
    );
    return { bundle, patchedBinaryBytes };
  }

  /**
   * Execute the exported `patch.cmd` + `.patch.json` bundle against a folder containing the
   * real normal `.exe` alongside the unpacked analysis copy (proving the launcher selects the
   * real normal `.exe`, ignores the unpacked dump, and handles ASLR live base relocation).
   */
  testUnpackedPatchExecution(
    testUnpackedOnlyGuard = false,
    options?: PatchBundleExportOptions
  ): UnpackedPatchRunResult | null {
    if (!this.image) return null;
    const bundle = buildPatchExportBundle(
      this.image.meta,
      this.image.pristineBytes,
      this.patches,
      options
    );
    const folderFiles: Record<string, Uint8Array> = {};
    if (testUnpackedOnlyGuard) {
      folderFiles[this.image.meta.fileName] = new Uint8Array(this.image.pristineBytes);
    } else {
      folderFiles[this.image.meta.fileName] = new Uint8Array(this.image.pristineBytes);
      if (this.packedParentImage) {
        folderFiles[this.packedParentImage.fileName] = new Uint8Array(
          this.packedParentImage.bytes
        );
      }
    }
    return runExportedPatchBundleOnTargetFolder(bundle, folderFiles, {
      simulatedLiveModuleBase: options?.simulatedLiveModuleBase,
    });
  }

  traceStateDependency(query: string | number): StartupDependencyTrace | null {
    if (!this.image) return null;
    return tracePrerequisiteStateDependency(
      this.image.bytes,
      this.image.meta.sections,
      this.image.meta.strings,
      this.image.meta.functions,
      query,
      this.image.meta.imports
    );
  }

  bypassEnablerGate(
    gateVa: number,
    gateSize: number,
    jumpsToAccept: boolean,
    label: string
  ): { patches: BytePatchRecord[]; meta: BinaryMetadataSnapshot } | null {
    if (!this.image) return null;
    const off = vaToFileOffset(this.image.meta.sections, gateVa);
    if (off < 0 || off + Math.max(2, gateSize) > this.image.pristineBytes.length) return null;
    const b0 = this.image.pristineBytes[off];
    const b1 = this.image.pristineBytes[off + 1];
    let patchBytes: number[];
    if (jumpsToAccept) {
      if (gateSize === 2 && b0 >= 0x70 && b0 <= 0x7f) {
        patchBytes = [0xeb, b1];
      } else if (gateSize >= 6 && b0 === 0x0f && b1 >= 0x80 && b1 <= 0x8f) {
        const dv = new DataView(
          this.image.pristineBytes.buffer,
          this.image.pristineBytes.byteOffset,
          this.image.pristineBytes.byteLength
        );
        const adjDisp = dv.getInt32(off + 2, true) + 1;
        patchBytes = [
          0xe9,
          adjDisp & 0xff,
          (adjDisp >>> 8) & 0xff,
          (adjDisp >>> 16) & 0xff,
          (adjDisp >>> 24) & 0xff,
          0x90,
        ];
      } else {
        patchBytes = new Array<number>(Math.max(2, gateSize)).fill(0x90);
      }
    } else {
      patchBytes = new Array<number>(Math.max(2, gateSize)).fill(0x90);
    }
    return this.applyPatch(gateVa, patchBytes, label, {
      patchKind: jumpsToAccept ? 'force_gate_pass' : 'bypass_gate_nop',
    });
  }

  getPristineBytes(): Uint8Array | null {
    if (!this.image) return null;
    return new Uint8Array(this.image.pristineBytes);
  }
}
