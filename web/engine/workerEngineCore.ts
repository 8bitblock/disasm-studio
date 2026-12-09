import type {
  BinaryMetadataSnapshot,
  BytePatchRecord,
  DecodedCodePage,
  DecodedInstruction,
  DecompileResult,
  PatchExportBundle,
  PrerequisitePatchMode,
  SignatureMatch,
  SnippetEmulationRequest,
  SnippetEmulationResult,
  StackFrameAnalysis,
  UnpackedPatchRunResult,
} from '../types';
import {
  fileOffsetToVa,
  parseBinaryBuffer,
  staticUnpackUpxStream,
  vaToFileOffset,
  type ParsedBinaryImage,
} from './binaryParser';
import {
  buildPatchedBytesWithPeRepair,
  buildPatchExportBundle,
  runExportedPatchBundleOnTargetFolder,
} from './patchCmdExport';
import { emulateBinarySnippet } from './snippetEmulator';
import { analyzeFunctionStackFrame } from './stackFrameAnalyzer';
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
  private patches: BytePatchRecord[] = [];
  private readonly stackBoundaryCache = new Map<
    number,
    { prologue: Set<number>; epilogue: Set<number> }
  >();

  loadBinary(bytes: Uint8Array, fileName: string): BinaryMetadataSnapshot {
    this.packedParentImage = null;
    const parsed = parseBinaryBuffer(bytes, fileName);
    this.adoptParsedImage(parsed);
    return parsed.meta;
  }

  private adoptParsedImage(parsed: ParsedBinaryImage): void {
    this.image = parsed;
    this.patches = [];
    this.stackBoundaryCache.clear();
    this.ctx = createDecoderContext(parsed.bytes, parsed.meta, parsed.pristineBytes);
    this.descriptors = this.buildPageDescriptors(parsed.meta);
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
    if (this.stackBoundaryCache.size > 256) {
      this.stackBoundaryCache.clear();
    }
    this.stackBoundaryCache.set(fnVa, res);
    return res;
  }

  decodePages(pageIndices: number[]): DecodedCodePage[] {
    if (!this.image || !this.ctx) return [];
    const ctx = this.ctx;
    const out: DecodedCodePage[] = [];

    for (const pageIndex of pageIndices) {
      if (pageIndex < 0 || pageIndex >= this.descriptors.length) continue;
      const desc = this.descriptors[pageIndex];

      if (!desc.executable) {
        // Data page: format clean 16-byte `db` rows with string previews when present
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
          const strVal = ctx.stringByVa.get(va);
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

      // Executable page: find owning section start offset for 15-byte backward boundary voting
      const owningSection =
        ctx.meta.sections.find((s) => s.name === desc.sectionName && desc.startVa >= s.virtualAddress) ??
        ctx.meta.sections[0];
      const secStartOff = owningSection ? owningSection.rawOffset : 0;

      const { alignedOffset, alignedVa } = alignPageDecodeOffset(
        ctx,
        secStartOff,
        desc.rawOffset,
        desc.startVa
      );
      const decodeLen = Math.max(1, desc.rawOffset + desc.byteLength - alignedOffset);
      const instructions = decodeInstructionRange(ctx, alignedOffset, alignedVa, decodeLen, 4096);

      // Annotate prologue/epilogue roles for instructions inside known functions (when total functions <= 4096)
      if (ctx.meta.functions.length <= 4096 && instructions.length > 0) {
        const pageStart = instructions[0].va;
        const pageEnd = instructions[instructions.length - 1].va + 16;
        for (const fn of ctx.meta.functions) {
          const fnEnd = fn.va + Math.max(fn.size, 64);
          if (fnEnd < pageStart || fn.va > pageEnd) continue;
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

    const originalBytes: number[] = [];
    for (let i = 0; i < patchedBytes.length; i++) {
      originalBytes.push(this.image.pristineBytes[fileOffset + i]);
      this.image.bytes[fileOffset + i] = patchedBytes[i] & 0xff;
    }

    const rva = va >= this.image.meta.imageBase ? va - this.image.meta.imageBase : 0;

    // Update or append patch record (later wins, preserving pristine originalBytes)
    const existingIdx = this.patches.findIndex(
      (p) => p.va === va && p.patchedBytes.length === patchedBytes.length
    );
    const record: BytePatchRecord = {
      va,
      rva,
      fileOffset,
      originalBytes,
      patchedBytes: patchedBytes.map((b) => b & 0xff),
      description,
      enabled: true,
      prerequisiteId: extra?.prerequisiteId,
      patchKind: extra?.patchKind ?? 'manual',
    };
    if (existingIdx >= 0) {
      this.patches[existingIdx] = record;
    } else {
      this.patches.push(record);
    }

    this.refreshDynamicStringsAndPrerequisites();
    this.stackBoundaryCache.clear();
    return {
      patches: this.getPatches(),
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
      const chosen = (candidateValue !== undefined ? candidateValue.trim() : req.exampleValid.trim());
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

    if (mode === 'force_gate_pass') {
      const off = vaToFileOffset(this.image.meta.sections, option.targetVa);
      if (off < 0) return null;
      const first = this.image.pristineBytes[off];
      const second = off + 1 < this.image.pristineBytes.length ? this.image.pristineBytes[off + 1] : 0;
      let patchBytes: number[];
      if (first >= 0x70 && first <= 0x7f && option.byteCapacity === 2) {
        // Short Jcc: invert condition bit (e.g. JE 0x74 <-> JNE 0x75)
        patchBytes = [first ^ 0x01, second];
      } else if (first === 0x0f && second >= 0x80 && second <= 0x8f && option.byteCapacity >= 6) {
        // Near Jcc: invert condition bit (0F 84 <-> 0F 85) preserving rel32 displacement
        patchBytes = [
          0x0f,
          second ^ 0x01,
          this.image.pristineBytes[off + 2],
          this.image.pristineBytes[off + 3],
          this.image.pristineBytes[off + 4],
          this.image.pristineBytes[off + 5],
        ];
      } else if (option.byteCapacity >= 6) {
        // Function entry force-return 1 (`mov eax, 1; ret`)
        patchBytes = [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
      } else {
        patchBytes = new Array<number>(Math.max(1, option.byteCapacity)).fill(0x90);
      }

      return this.applyPatch(
        option.targetVa,
        patchBytes,
        `Prerequisite [${req.label}] forced gate pass @ 0x${option.targetVa.toString(16)}`,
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
    this.patches = this.patches.filter((p) => p.va !== va);

    // Reconstruct active image bytes from pristineBytes + remaining patches in order (later wins)
    this.image.bytes.set(this.image.pristineBytes);
    for (const p of this.patches) {
      if (!p.enabled) continue;
      for (let i = 0; i < p.patchedBytes.length; i++) {
        this.image.bytes[p.fileOffset + i] = p.patchedBytes[i] & 0xff;
      }
    }

    this.refreshDynamicStringsAndPrerequisites();
    this.stackBoundaryCache.clear();
    return {
      patches: this.getPatches(),
      meta: this.image.meta,
    };
  }

  private refreshDynamicStringsAndPrerequisites(): void {
    if (!this.image || !this.ctx) return;

    // Keep string table & decoder string lookup synchronized with literal data patches
    for (const s of this.image.meta.strings) {
      if (s.encoding === 'ascii' && s.fileOffset >= 0 && s.fileOffset < this.image.bytes.length) {
        let updated = '';
        let k = s.fileOffset;
        while (k < Math.min(this.image.bytes.length, s.fileOffset + 180)) {
          const b = this.image.bytes[k];
          if (b === 0) break;
          if (b >= 0x20 && b <= 0x7e) {
            updated += String.fromCharCode(b);
            k++;
          } else {
            break;
          }
        }
        if (updated.length > 0) {
          s.value = updated;
          this.ctx.stringByVa.set(s.va, updated);
        }
      }
    }

    for (const req of this.image.meta.prerequisites) {
      const explicitHit = this.patches.find(
        (p) => p.enabled && p.prerequisiteId === req.id
      );
      const spatialHit =
        explicitHit ??
        this.patches.find(
          (p) =>
            p.enabled &&
            (Math.abs(p.va - req.gateVa) <= 96 ||
              (req.stringLiteralVa !== undefined && p.va === req.stringLiteralVa) ||
              (req.gateBranchVa !== undefined && p.va === req.gateBranchVa))
        );

      if (!spatialHit) {
        req.status = 'Enforced';
        req.appliedExampleValue = undefined;
      } else if (
        spatialHit.patchKind === 'apply_example_data' ||
        (req.stringLiteralVa !== undefined && spatialHit.va === req.stringLiteralVa)
      ) {
        req.status = 'PatchedWithExample';
        const updatedLit = req.stringLiteralVa ? this.ctx.stringByVa.get(req.stringLiteralVa) : undefined;
        if (updatedLit) req.appliedExampleValue = updatedLit;
      } else if (spatialHit.patchedBytes.every((b) => b === 0x90)) {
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

  scanSignature(patternText: string, maxMatches = 128): SignatureMatch[] {
    if (!this.image || !this.ctx) return [];
    const trimmed = patternText.trim();
    if (!trimmed) return [];

    // Parse AOB hex pattern (e.g. `48 83 EC ?? 48 89` or ASCII literal if prefixed with `str:`)
    const mask: Array<number | null> = [];
    if (trimmed.toLowerCase().startsWith('str:')) {
      const literal = trimmed.slice(4);
      for (let i = 0; i < literal.length; i++) {
        mask.push(literal.charCodeAt(i) & 0xff);
      }
    } else {
      const tokens = trimmed.split(/\s+/);
      for (const tok of tokens) {
        if (tok === '?' || tok === '??' || tok === '*') {
          mask.push(null);
        } else if (/^[0-9a-fA-F]{2}$/.test(tok)) {
          mask.push(parseInt(tok, 16));
        } else {
          return [];
        }
      }
    }
    if (mask.length === 0) return [];

    const bytes = this.image.bytes;
    const matches: SignatureMatch[] = [];
    const limit = bytes.length - mask.length;
    const firstFixedIdx = mask.findIndex((m) => m !== null);
    const firstByte = firstFixedIdx >= 0 ? (mask[firstFixedIdx] as number) : -1;

    for (let i = 0; i <= limit && matches.length < maxMatches; i++) {
      if (firstFixedIdx >= 0 && bytes[i + firstFixedIdx] !== firstByte) {
        continue;
      }
      let ok = true;
      for (let k = 0; k < mask.length; k++) {
        const expected = mask[k];
        if (expected !== null && bytes[i + k] !== expected) {
          ok = false;
          break;
        }
      }
      if (!ok) continue;

      const va = fileOffsetToVa(this.image.meta.sections, i, this.image.meta.imageBase);
      const sec =
        this.image.meta.sections.find(
          (s) => i >= s.rawOffset && i < s.rawOffset + s.rawSize
        )?.name ?? '.raw';
      const slice = Array.from(bytes.subarray(i, i + mask.length));
      const insn = decodeSingleInstruction(this.ctx, i, va);

      matches.push({
        va,
        fileOffset: i,
        section: sec,
        bytesHex: slice.map((b) => b.toString(16).padStart(2, '0')).join(' '),
        contextInstruction: `${insn.mnemonic} ${insn.operands}`.trim(),
      });
    }
    return matches;
  }

  decompile(functionVa: number): DecompileResult | null {
    if (!this.ctx) return null;
    return decompileFunction(this.ctx, functionVa);
  }

  emulateSnippet(req: SnippetEmulationRequest): SnippetEmulationResult | null {
    if (!this.ctx) return null;
    return emulateBinarySnippet(this.ctx, req);
  }

  analyzeStackFrame(functionVa: number): StackFrameAnalysis | null {
    if (!this.ctx) return null;
    return analyzeFunctionStackFrame(this.ctx, functionVa);
  }

  readHexSlice(startOffset: number, byteLength: number): HexSliceResponse | null {
    if (!this.image) return null;
    const clampedStart = Math.max(0, Math.min(this.image.bytes.length, Math.floor(startOffset)));
    const clampedLen = Math.max(0, Math.min(4096, this.image.bytes.length - clampedStart, byteLength));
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

  exportPatchBundle(): { bundle: PatchExportBundle; patchedBinaryBytes: Uint8Array } | null {
    if (!this.image) return null;
    const bundle = buildPatchExportBundle(
      this.image.meta,
      this.image.pristineBytes,
      this.patches
    );
    const { bytes: patchedBinaryBytes } = buildPatchedBytesWithPeRepair(
      this.image.pristineBytes,
      this.patches
    );
    return { bundle, patchedBinaryBytes };
  }

  /**
   * Execute the exported `patch.cmd` + `.patch.json` bundle against a folder containing the
   * real normal `.exe` alongside the unpacked analysis copy (proving the launcher selects the
   * real normal `.exe` and ignores the unpacked dump). When `testUnpackedOnlyGuard` is true,
   * omits the real normal `.exe` to prove the launcher refuses to silently target the unpacked dump.
   */
  testUnpackedPatchExecution(testUnpackedOnlyGuard = false): UnpackedPatchRunResult | null {
    if (!this.image) return null;
    const bundle = buildPatchExportBundle(
      this.image.meta,
      this.image.pristineBytes,
      this.patches
    );
    const folderFiles: Record<string, Uint8Array> = {};
    if (testUnpackedOnlyGuard) {
      // Folder ONLY has the unpacked analysis copy (real normal .exe missing) -> must refuse!
      folderFiles[this.image.meta.fileName] = new Uint8Array(this.image.pristineBytes);
    } else {
      // Folder has BOTH the real normal .exe AND the unpacked copy -> must select real normal .exe!
      folderFiles[this.image.meta.fileName] = new Uint8Array(this.image.pristineBytes);
      if (this.packedParentImage) {
        folderFiles[this.packedParentImage.fileName] = new Uint8Array(this.packedParentImage.bytes);
      }
    }
    return runExportedPatchBundleOnTargetFolder(bundle, folderFiles);
  }
}
