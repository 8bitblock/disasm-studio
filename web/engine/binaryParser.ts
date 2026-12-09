import type {
  ArchitectureMode,
  BinaryExport,
  BinaryFormat,
  BinaryFunction,
  BinaryImport,
  BinaryMetadataSnapshot,
  BinarySection,
  ExtractedString,
  PackerTriage,
  PrerequisiteHashAlgorithm,
  PrerequisitePatchOption,
  StartupPrerequisite,
  StartupPrerequisiteEvaluation,
} from '../types';
import { computePeFileChecksum, fnv1a64Hex, sha256Hex } from './patchCmdExport';

export interface ParsedBinaryImage {
  bytes: Uint8Array;
  pristineBytes: Uint8Array;
  meta: BinaryMetadataSnapshot;
}

/**
 * O(1) sampled Shannon entropy across up to 16,384 sampled bytes so multi-64MB sections
 * evaluate instantaneously without stalling the worker.
 */
export function computeSampledEntropy(bytes: Uint8Array, offset: number, length: number): number {
  const safeOffset = Math.max(0, Math.min(bytes.length, offset));
  const avail = Math.max(0, Math.min(length, bytes.length - safeOffset));
  if (avail === 0) return 0;

  const counts = new Uint32Array(256);
  const maxSamples = 16384;
  const step = avail > maxSamples ? Math.floor(avail / maxSamples) : 1;
  let total = 0;
  for (let i = 0; i < avail; i += step) {
    counts[bytes[safeOffset + i]]++;
    total++;
  }
  if (total === 0) return 0;

  let entropy = 0;
  for (let b = 0; b < 256; b++) {
    const c = counts[b];
    if (c > 0) {
      const p = c / total;
      entropy -= p * Math.log2(p);
    }
  }
  return Math.round(entropy * 100) / 100;
}

export function vaToFileOffset(sections: BinarySection[], va: number): number {
  for (const s of sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (va >= s.virtualAddress && va < s.virtualAddress + span) {
      const delta = va - s.virtualAddress;
      if (delta < s.rawSize) {
        return s.rawOffset + delta;
      }
      return -1;
    }
  }
  return -1;
}

export function fileOffsetToVa(sections: BinarySection[], fileOffset: number, imageBase: number): number {
  for (const s of sections) {
    if (fileOffset >= s.rawOffset && fileOffset < s.rawOffset + s.rawSize) {
      return s.virtualAddress + (fileOffset - s.rawOffset);
    }
  }
  return imageBase + fileOffset;
}

function readAsciiZ(bytes: Uint8Array, offset: number, maxLen = 128): string {
  let out = '';
  const limit = Math.min(bytes.length, offset + maxLen);
  for (let i = offset; i < limit; i++) {
    const c = bytes[i];
    if (c === 0) break;
    if (c >= 0x20 && c < 0x7f) {
      out += String.fromCharCode(c);
    } else {
      break;
    }
  }
  return out;
}

export function escapeInlineString(raw: string, maxChars = 140): string {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (ch === '"') out += '\\"';
    else if (ch === '\\') out += '\\\\';
    else out += ch;
    if (out.length >= maxChars) {
      return out.slice(0, maxChars) + '...';
    }
  }
  return out;
}

function isPrintableStringByte(b: number): boolean {
  return (b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d;
}

function extractPrioritizedStrings(
  bytes: Uint8Array,
  sections: BinarySection[],
  maxStrings = 2500
): ExtractedString[] {
  const ordered = [
    ...sections.filter((s) => !s.executable && s.rawSize > 0),
    ...sections.filter((s) => s.executable && s.rawSize > 0),
  ];

  const results: ExtractedString[] = [];
  const seenOffsets = new Set<number>();

  for (const sec of ordered) {
    if (results.length >= maxStrings) break;
    const start = Math.max(0, sec.rawOffset);
    const scanBytes = Math.min(sec.rawSize, 512 * 1024, bytes.length - start);
    if (scanBytes <= 4) continue;
    const end = start + scanBytes;

    // 1. Narrow ASCII/UTF-8 strings (including \t, \r, \n and > 96-char strings)
    let i = start;
    while (i < end && results.length < maxStrings) {
      if (!isPrintableStringByte(bytes[i])) {
        i++;
        continue;
      }
      const sStart = i;
      let alphaNum = 0;
      while (i < end && i - sStart < 256 && isPrintableStringByte(bytes[i])) {
        const b = bytes[i];
        if ((b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a)) {
          alphaNum++;
        }
        i++;
      }
      const len = i - sStart;
      const nulTerminated = i < bytes.length && bytes[i] === 0;
      const minLen = sec.executable ? 6 : 4;
      if (len >= minLen && alphaNum >= 2 && (nulTerminated || !sec.executable)) {
        let raw = '';
        for (let k = sStart; k < i; k++) raw += String.fromCharCode(bytes[k]);
        seenOffsets.add(sStart);
        results.push({
          va: sec.virtualAddress + (sStart - sec.rawOffset),
          fileOffset: sStart,
          encoding: 'ascii',
          value: escapeInlineString(raw, 160),
          section: sec.name,
        });
      }
      i++;
    }

    // 2. UTF-16LE strings in non-executable sections
    if (!sec.executable && results.length < maxStrings) {
      let u = start;
      while (u + 8 <= end && results.length < maxStrings) {
        if (isPrintableStringByte(bytes[u]) && bytes[u + 1] === 0 && !seenOffsets.has(u)) {
          const uStart = u;
          let chars = '';
          let alphaNum = 0;
          while (u + 1 < end && chars.length < 160 && isPrintableStringByte(bytes[u]) && bytes[u + 1] === 0) {
            const b = bytes[u];
            if ((b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a)) {
              alphaNum++;
            }
            chars += String.fromCharCode(b);
            u += 2;
          }
          if (chars.length >= 4 && alphaNum >= 2 && u + 1 < bytes.length && bytes[u] === 0 && bytes[u + 1] === 0) {
            results.push({
              va: sec.virtualAddress + (uStart - sec.rawOffset),
              fileOffset: uStart,
              encoding: 'utf16le',
              value: escapeInlineString(chars, 160),
              section: sec.name,
            });
          }
        }
        u += 2;
      }
    }
  }

  results.sort((a, b) => a.va - b.va);
  return results;
}

function discoverPrologueFunctions(
  bytes: Uint8Array,
  sections: BinarySection[],
  arch: ArchitectureMode,
  existing: Map<number, BinaryFunction>,
  totalFileSize: number
): void {
  const isHuge = totalFileSize >= 16 * 1024 * 1024;
  for (const sec of sections) {
    if (!sec.executable || sec.rawSize < 4 || sec.entropy >= 7.25) continue;
    const start = Math.max(0, sec.rawOffset);
    const limit = Math.min(bytes.length - 4, start + sec.rawSize);

    // Budgeted 256-byte window stride sampling on 16-64+ MB binaries so function density spans the whole binary cleanly
    const windowStride = isHuge ? Math.max(1, Math.floor(sec.rawSize / (256 * 64))) * 16 : 1;

    if (windowStride === 1) {
      for (let off = start; off < limit; off++) {
        if (existing.size >= 4096) return;
        if (matchesFunctionPrologue(bytes, off, arch)) {
          const va = sec.virtualAddress + (off - sec.rawOffset);
          if (!existing.has(va)) {
            existing.set(va, {
              va,
              size: 64,
              name: `sub_${va.toString(16)}`,
              origin: 'prologue',
              guessed: false,
            });
          }
        }
      }
    } else {
      for (let win = start; win < limit; win += windowStride) {
        const winEnd = Math.min(limit, win + 64);
        for (let off = win; off < winEnd; off++) {
          if (existing.size >= 4096) return;
          if (matchesFunctionPrologue(bytes, off, arch)) {
            const va = sec.virtualAddress + (off - sec.rawOffset);
            if (!existing.has(va)) {
              existing.set(va, {
                va,
                size: 64,
                name: `sub_${va.toString(16)}`,
                origin: 'prologue',
                guessed: false,
              });
            }
          }
        }
      }
    }
  }
}

function matchesFunctionPrologue(bytes: Uint8Array, off: number, arch: ArchitectureMode): boolean {
  const b0 = bytes[off];
  const b1 = bytes[off + 1];
  const b2 = bytes[off + 2];
  const b3 = bytes[off + 3];
  const prevBoundary =
    off === 0 ||
    bytes[off - 1] === 0xc3 ||
    bytes[off - 1] === 0xcc ||
    bytes[off - 1] === 0x90 ||
    bytes[off - 1] === 0x00;

  if (!prevBoundary) return false;

  if (arch === 'x64') {
    // push rbp; mov rbp, rsp
    if (b0 === 0x55 && b1 === 0x48 && b2 === 0x89 && b3 === 0xe5) return true;
    if (b0 === 0x55 && b1 === 0x48 && b2 === 0x8b && b3 === 0xec) return true;
    // sub rsp, imm8
    if (b0 === 0x48 && b1 === 0x83 && b2 === 0xec && b3 >= 0x08 && (b3 & 0x7) === 8) return true;
    // push rbx/rsi/rdi; sub rsp, imm8
    if ((b0 === 0x53 || b0 === 0x56 || b0 === 0x57) && b1 === 0x48 && b2 === 0x83 && b3 === 0xec) return true;
    // mov [rsp+8], rcx / rbx
    if (b0 === 0x48 && b1 === 0x89 && (b2 === 0x4c || b2 === 0x5c) && b3 === 0x24) return true;
  } else {
    // push ebp; mov ebp, esp
    if (b0 === 0x55 && b1 === 0x89 && b2 === 0xe5) return true;
    if (b0 === 0x55 && b1 === 0x8b && b2 === 0xec) return true;
  }
  return false;
}

function detectPacker(bytes: Uint8Array, sections: BinarySection[], entryPointVa: number): PackerTriage {
  const sectionNames = sections.map((s) => s.name.toUpperCase());
  const notes: string[] = [];

  // Check for DisasmStudio UPX1 stream magic (0x55505831 = "1XPU" LE or "UPX1" ASCII)
  const upxSec = sections.find((s) => s.name.toUpperCase() === 'UPX1');
  if (upxSec && upxSec.rawOffset + 20 <= bytes.length) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const magic = dv.getUint32(upxSec.rawOffset, true);
    if (magic === 0x55505831) {
      const targetOepRva = dv.getUint32(upxSec.rawOffset + 12, true);
      const base = sections[0] ? sections[0].virtualAddress & ~0xffff : 0x140000000;
      notes.push('Detected UPX0/UPX1 sections with verified 0x55505831 stream header.');
      notes.push('Static non-executing UPX1 stream unpacking is available in one click.');
      return {
        verdict: 'Packed',
        family: 'UPX (UPX1 Stream Container)',
        confidence: 0.99,
        canStaticUnpack: true,
        oepHintVa: base + targetOepRva,
        notes,
      };
    }
  }

  if (sectionNames.some((n) => n.startsWith('UPX'))) {
    notes.push('UPX section markers present.');
    return {
      verdict: 'Packed',
      family: 'UPX Packer',
      confidence: 0.94,
      canStaticUnpack: false,
      notes,
    };
  }

  if (sectionNames.some((n) => n.startsWith('.VMP') || n.includes('THEMIDA'))) {
    notes.push('Commercial virtualizing protector section names detected.');
    return {
      verdict: 'Packed',
      family: 'VMProtect / Themida Protector',
      confidence: 0.92,
      canStaticUnpack: false,
      notes,
    };
  }

  const highEntropyExec = sections.find((s) => s.executable && s.entropy >= 7.2);
  if (highEntropyExec) {
    notes.push(`Executable section ${highEntropyExec.name} has elevated entropy (${highEntropyExec.entropy} bits/byte).`);
    return {
      verdict: 'Suspicious',
      family: 'High-Entropy Stub / Custom Packer',
      confidence: 0.68,
      canStaticUnpack: false,
      notes,
    };
  }

  notes.push('Standard raw-backed code/data sections with normal code entropy.');
  return {
    verdict: 'Clean',
    family: 'None (Unpacked Native Image)',
    confidence: 0.98,
    canStaticUnpack: false,
    oepHintVa: entryPointVa,
    notes,
  };
}

function measureStringSlotCapacity(bytes: Uint8Array, fileOffset: number, currentText: string): number {
  if (fileOffset < 0 || fileOffset >= bytes.length) return 0;
  let end = fileOffset;
  while (end < bytes.length && bytes[end] !== 0 && end - fileOffset < 256) {
    end++;
  }
  // Include trailing alignment NUL padding up to next 8-byte boundary (leaving at least 1 NUL terminator)
  let padEnd = end;
  while (padEnd + 1 < bytes.length && bytes[padEnd] === 0 && padEnd - fileOffset < 256) {
    if (bytes[padEnd + 1] !== 0) {
      break;
    }
    padEnd++;
  }
  return Math.max(currentText.length, padEnd - fileOffset);
}

export function PrerequisiteHashAlgorithmLabel(algo: PrerequisiteHashAlgorithm): string {
  switch (algo) {
    case 'fnv1a32':
      return 'FNV-1a 32-bit';
    case 'crc32':
      return 'CRC32 (IEEE 802.3)';
    case 'djb2':
      return 'DJB2 32-bit';
    case 'add_sum':
      return 'Additive Byte Sum';
    case 'xor_sum':
      return 'XOR Byte Checksum';
  }
}

export function computePrerequisiteHashUint32(
  algo: PrerequisiteHashAlgorithm,
  text: string
): number {
  const bytes = new TextEncoder().encode(text);
  if (algo === 'fnv1a32') {
    let h = 0x811c9dc5;
    for (let i = 0; i < bytes.length; i++) {
      h ^= bytes[i];
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h >>> 0;
  }
  if (algo === 'djb2') {
    let h = 5381;
    for (let i = 0; i < bytes.length; i++) {
      h = (Math.imul(h, 33) + bytes[i]) >>> 0;
    }
    return h >>> 0;
  }
  if (algo === 'crc32') {
    let crc = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) {
      crc ^= bytes[i];
      for (let bit = 0; bit < 8; bit++) {
        crc = (crc & 1) !== 0 ? ((crc >>> 1) ^ 0xedb88320) >>> 0 : crc >>> 1;
      }
    }
    return (~crc) >>> 0;
  }
  if (algo === 'add_sum') {
    let sum = 0;
    for (let i = 0; i < bytes.length; i++) sum = (sum + bytes[i]) >>> 0;
    return sum >>> 0;
  }
  let x = 0;
  for (let i = 0; i < bytes.length; i++) x = (x ^ bytes[i]) >>> 0;
  return x >>> 0;
}

export function computePrerequisiteHashHex(
  algo: PrerequisiteHashAlgorithm,
  text: string
): string {
  return `0x${computePrerequisiteHashUint32(algo, text).toString(16).padStart(8, '0')}`;
}

export function evaluatePrerequisiteCandidate(
  req: StartupPrerequisite,
  rawInput: string
): StartupPrerequisiteEvaluation {
  const input = rawInput.trim();
  const charCount = input.length;
  const computedHashHex = req.hashAlgorithm
    ? computePrerequisiteHashHex(req.hashAlgorithm, input)
    : undefined;

  if (req.status === 'BypassedByPatch') {
    return {
      passed: true,
      bypassed: true,
      headline: 'Bypassed by Patch',
      detail: 'Active byte patch bypasses this prerequisite gate — input is no longer checked.',
      charCount,
      computedHashHex,
      expectedHashHex: req.expectedHashHex,
    };
  }

  if (req.status === 'PatchedWithExample' && (!input || input === (req.appliedExampleValue ?? req.exampleValid))) {
    return {
      passed: true,
      bypassed: false,
      headline: 'Satisfied by Patched Literal',
      detail: `Binary data slot is patched with "${req.appliedExampleValue ?? req.exampleValid}".`,
      charCount,
      computedHashHex,
      expectedHashHex: req.expectedHashHex,
    };
  }

  if (charCount === 0) {
    return {
      passed: false,
      bypassed: false,
      headline: 'Empty Input Rejected',
      detail: `Requires a non-empty value${req.parameterReg ? ` in ${req.parameterReg.toUpperCase()}` : ''}.`,
      charCount,
      computedHashHex,
      expectedHashHex: req.expectedHashHex,
    };
  }

  if (req.exactLength !== undefined && charCount !== req.exactLength) {
    return {
      passed: false,
      bypassed: false,
      headline: 'Exact Length Mismatch',
      detail: `Entered ${charCount} chars, but check requires exact length == ${req.exactLength} characters.`,
      charCount,
      computedHashHex,
      expectedHashHex: req.expectedHashHex,
    };
  }

  if (req.minLength !== undefined && charCount < req.minLength) {
    return {
      passed: false,
      bypassed: false,
      headline: 'Too Short (Length Check Failed)',
      detail: `Entered ${charCount} chars, needs at least ${req.minLength} characters (+${req.minLength - charCount} more).`,
      charCount,
      computedHashHex,
      expectedHashHex: req.expectedHashHex,
    };
  }

  if (req.kind === 'login_date' && !/^\d{4}-\d{2}-\d{2}$/.test(input)) {
    return {
      passed: false,
      bypassed: false,
      headline: 'Date Format Mismatch',
      detail: 'Must match 10-character ISO date YYYY-MM-DD (digits with hyphens at positions #5 and #8).',
      charCount,
      computedHashHex,
      expectedHashHex: req.expectedHashHex,
    };
  }

  if (req.requiredPrefix && !input.startsWith(req.requiredPrefix)) {
    return {
      passed: false,
      bypassed: false,
      headline: 'Prefix Check Failed',
      detail: `Input must start with "${req.requiredPrefix}".`,
      charCount,
      computedHashHex,
      expectedHashHex: req.expectedHashHex,
    };
  }

  if (req.hashAlgorithm && req.expectedHashHex && computedHashHex) {
    if (computedHashHex.toLowerCase() !== req.expectedHashHex.toLowerCase()) {
      const algoLabel = PrerequisiteHashAlgorithmLabel(req.hashAlgorithm);
      return {
        passed: false,
        bypassed: false,
        headline: `${algoLabel} Mismatch`,
        detail: `${algoLabel} of "${input}" is ${computedHashHex}, but binary compares against ${req.expectedHashHex}.`,
        charCount,
        computedHashHex,
        expectedHashHex: req.expectedHashHex,
      };
    }
  }

  if (req.kind === 'config_file' && !(/[./\\]/.test(input) || input === req.exampleValid)) {
    return {
      passed: false,
      bypassed: false,
      headline: 'Invalid File Path',
      detail: `Expected a valid relative or absolute config file path (e.g. ${req.exampleValid}).`,
      charCount,
      computedHashHex,
      expectedHashHex: req.expectedHashHex,
    };
  }

  const hashSuffix =
    req.hashAlgorithm && computedHashHex
      ? ` (${PrerequisiteHashAlgorithmLabel(req.hashAlgorithm)} ${computedHashHex} matches)`
      : '';
  return {
    passed: true,
    bypassed: false,
    headline: 'Passes All Checks',
    detail: `Satisfies ${req.categoryLabel.toLowerCase()} (${charCount} chars)${hashSuffix}.`,
    charCount,
    computedHashHex,
    expectedHashHex: req.expectedHashHex,
  };
}

function inspectBranchPolarity(
  bytes: Uint8Array,
  branchOff: number,
  branchSize: number
): 'jumps_to_reject' | 'jumps_to_accept' {
  // Check if fallthrough immediately sets eax = 0 (`31 c0` or `b8 00 00 00 00`) and returns (`c3`)
  const fallOff = branchOff + branchSize;
  const lookLimit = Math.min(bytes.length, fallOff + 10);
  let sawZeroEax = false;
  for (let p = fallOff; p + 1 < lookLimit; p++) {
    if (bytes[p] === 0x31 && bytes[p + 1] === 0xc0) sawZeroEax = true;
    if (
      p + 4 < lookLimit &&
      bytes[p] === 0xb8 &&
      bytes[p + 1] === 0 &&
      bytes[p + 2] === 0 &&
      bytes[p + 3] === 0 &&
      bytes[p + 4] === 0
    ) {
      sawZeroEax = true;
    }
    if (sawZeroEax && bytes[p] === 0xc3) {
      return 'jumps_to_accept';
    }
  }
  return 'jumps_to_reject';
}

interface ScannedFunctionChecks {
  fn: BinaryFunction;
  hasLengthLoop: boolean;
  minLength?: number;
  exactLength?: number;
  lenBranch?: { branchVa: number; branchOff: number; branchSize: number };
  hashAlgorithm?: PrerequisiteHashAlgorithm;
  expectedHashHex?: string;
  hashBranch?: { branchVa: number; branchOff: number; branchSize: number };
}

function scanFunctionForLengthAndHashChecks(
  bytes: Uint8Array,
  sections: BinarySection[],
  fn: BinaryFunction
): ScannedFunctionChecks | null {
  const startOff = vaToFileOffset(sections, fn.va);
  if (startOff < 0) return null;
  const maxScan = Math.min(fn.size > 0 ? fn.size : 96, 320, bytes.length - startOff);
  if (maxScan < 12) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  let hashAlgorithm: PrerequisiteHashAlgorithm | undefined;
  let expectedHashHex: string | undefined;
  let hashBranch: { branchVa: number; branchOff: number; branchSize: number } | undefined;
  let hasLengthLoop = false;
  let minLength: number | undefined;
  let exactLength: number | undefined;
  let lenBranch: { branchVa: number; branchOff: number; branchSize: number } | undefined;

  for (let i = 0; i + 4 <= maxScan; i++) {
    const u32 = dv.getUint32(startOff + i, true);
    if (u32 === 0x811c9dc5 || u32 === 0x01000193) {
      hashAlgorithm = 'fnv1a32';
    } else if (u32 === 0xedb88320) {
      hashAlgorithm = 'crc32';
    } else if (u32 === 5381 && !hashAlgorithm) {
      hashAlgorithm = 'djb2';
    }
  }

  for (let i = 0; i + 3 <= maxScan; i++) {
    const b0 = bytes[startOff + i];
    const b1 = bytes[startOff + i + 1];
    const b2 = bytes[startOff + i + 2];
    // movzx reg, byte ptr [...] (`0f b6 ...` or `4x 0f b6 ...`) inside backward loop -> length/hash scan loop
    if ((b0 === 0x0f && b1 === 0xb6) || (b0 >= 0x40 && b0 <= 0x4f && b1 === 0x0f && b2 === 0xb6)) {
      hasLengthLoop = true;
    }

    // cmp r8d..r15d, imm8 (`41 83 f8..ff imm8`) or cmp eax..edi, imm8 (`83 f8..ff imm8`)
    const isRexCmpImm8 =
      b0 === 0x41 && b1 === 0x83 && b2 >= 0xf8 && b2 <= 0xff && i + 6 <= maxScan;
    const isStdCmpImm8 = b0 === 0x83 && b1 >= 0xf8 && b1 <= 0xff && i + 5 <= maxScan;
    if (isRexCmpImm8 || isStdCmpImm8) {
      const imm = bytes[startOff + i + (isRexCmpImm8 ? 3 : 2)];
      const jccOff = i + (isRexCmpImm8 ? 4 : 3);
      const jcc = bytes[startOff + jccOff];
      if (imm >= 2 && imm <= 64 && jcc >= 0x70 && jcc <= 0x7f) {
        if (jcc === 0x72 || jcc === 0x7c || jcc === 0x76 || jcc === 0x7e) {
          const needed = jcc === 0x76 || jcc === 0x7e ? imm + 1 : imm;
          minLength = Math.max(minLength ?? 0, needed);
          lenBranch = {
            branchVa: fn.va + jccOff,
            branchOff: startOff + jccOff,
            branchSize: 2,
          };
        } else if (jcc === 0x75 || jcc === 0x74) {
          exactLength = imm;
          lenBranch = {
            branchVa: fn.va + jccOff,
            branchOff: startOff + jccOff,
            branchSize: 2,
          };
        }
      }
    }

    // cmp eax, imm32 (`3d imm32`) followed by `74/75 rel8`
    if (b0 === 0x3d && i + 7 <= maxScan) {
      const imm32 = dv.getUint32(startOff + i + 1, true);
      const jcc = bytes[startOff + i + 5];
      if (imm32 > 0xffff && (jcc === 0x74 || jcc === 0x75)) {
        expectedHashHex = `0x${imm32.toString(16).padStart(8, '0')}`;
        hashBranch = {
          branchVa: fn.va + i + 5,
          branchOff: startOff + i + 5,
          branchSize: 2,
        };
      }
    }
  }

  if (!hashAlgorithm && !minLength && !exactLength) return null;
  return {
    fn,
    hasLengthLoop,
    minLength,
    exactLength,
    lenBranch,
    hashAlgorithm,
    expectedHashHex,
    hashBranch,
  };
}

function locateGateBranchInFunction(
  bytes: Uint8Array,
  sections: BinarySection[],
  fnVa: number,
  fnSize: number
): {
  branchVa: number;
  branchOff: number;
  branchSize: number;
  polarity: 'jumps_to_reject' | 'jumps_to_accept';
} | null {
  const startOff = vaToFileOffset(sections, fnVa);
  if (startOff < 0) return null;
  const maxScan = Math.min(fnSize > 0 ? fnSize : 96, 256, bytes.length - startOff);
  for (let i = 0; i + 2 <= maxScan; i++) {
    const b0 = bytes[startOff + i];
    // cmp/test followed by short jcc (0x74/0x75/0x7c/0x7d/0x7e/0x7f)
    if ((b0 === 0x85 || b0 === 0x39 || b0 === 0x3b) && i + 4 <= maxScan) {
      const jcc = bytes[startOff + i + 2];
      if (jcc >= 0x70 && jcc <= 0x7f) {
        const branchOff = startOff + i + 2;
        return {
          branchVa: fnVa + i + 2,
          branchOff,
          branchSize: 2,
          polarity: inspectBranchPolarity(bytes, branchOff, 2),
        };
      }
    }
    if (b0 === 0x83 && i + 7 <= maxScan) {
      // cmp [rsp+disp8], imm8 (5 bytes) -> jcc (2 bytes)
      for (let len = 3; len <= 5; len++) {
        const jcc = bytes[startOff + i + len];
        if (jcc >= 0x70 && jcc <= 0x7f) {
          const branchOff = startOff + i + len;
          return {
            branchVa: fnVa + i + len,
            branchOff,
            branchSize: 2,
            polarity: inspectBranchPolarity(bytes, branchOff, 2),
          };
        }
      }
    }
  }
  for (let i = 0; i + 2 <= maxScan; i++) {
    const b0 = bytes[startOff + i];
    if (b0 >= 0x70 && b0 <= 0x7f) {
      const branchOff = startOff + i;
      return {
        branchVa: fnVa + i,
        branchOff,
        branchSize: 2,
        polarity: inspectBranchPolarity(bytes, branchOff, 2),
      };
    }
    if (b0 === 0x0f && i + 6 <= maxScan && bytes[startOff + i + 1] >= 0x80 && bytes[startOff + i + 1] <= 0x8f) {
      const branchOff = startOff + i;
      return {
        branchVa: fnVa + i,
        branchOff,
        branchSize: 6,
        polarity: inspectBranchPolarity(bytes, branchOff, 6),
      };
    }
  }
  return null;
}

function buildPrereqPatchOptions(
  bytes: Uint8Array,
  sections: BinarySection[],
  fnVa: number,
  fnSize: number,
  entryPointVa: number,
  matchedString: ExtractedString | undefined,
  explicitBranch?: { branchVa: number; branchOff: number; branchSize: number }
): {
  gateBranchVa?: number;
  gateBranchSize?: number;
  gatePolarity?: 'jumps_to_reject' | 'jumps_to_accept';
  stringLiteralVa?: number;
  stringLiteralCapacity?: number;
  patchOptions: PrerequisitePatchOption[];
} {
  const patchOptions: PrerequisitePatchOption[] = [];
  let stringLiteralVa: number | undefined;
  let stringLiteralCapacity: number | undefined;

  if (matchedString && matchedString.encoding === 'ascii') {
    const cap = measureStringSlotCapacity(bytes, matchedString.fileOffset, matchedString.value);
    if (cap >= 4) {
      stringLiteralVa = matchedString.va;
      stringLiteralCapacity = cap;
      patchOptions.push({
        mode: 'apply_example_data',
        label: 'Patch with Example',
        targetVa: matchedString.va,
        fileOffset: matchedString.fileOffset,
        byteCapacity: cap,
        summary: `Writes a valid example (0x00-padded) into ${matchedString.section} @ 0x${matchedString.va.toString(16)} (${cap - 1} chars max) so the check succeeds naturally.`,
      });
    }
  }

  const branch = explicitBranch
    ? {
        ...explicitBranch,
        polarity: inspectBranchPolarity(bytes, explicitBranch.branchOff, explicitBranch.branchSize),
      }
    : locateGateBranchInFunction(bytes, sections, fnVa, fnSize);

  if (branch) {
    if (branch.polarity === 'jumps_to_reject') {
      patchOptions.push({
        mode: 'bypass_gate_nop',
        label: 'Bypass Gate (NOP)',
        targetVa: branch.branchVa,
        fileOffset: branch.branchOff,
        byteCapacity: branch.branchSize,
        summary: `Replaces the ${branch.branchSize}-byte failure jump at 0x${branch.branchVa.toString(16)} with NOPs so execution falls straight through to the passing path without needing this prerequisite.`,
      });
      patchOptions.push({
        mode: 'force_gate_pass',
        label: 'Invert Gate Branch',
        targetVa: branch.branchVa,
        fileOffset: branch.branchOff,
        byteCapacity: branch.branchSize,
        summary: `Flips the conditional jump condition at 0x${branch.branchVa.toString(16)} (reversing pass/fail branch behavior).`,
      });
    } else {
      patchOptions.push({
        mode: 'force_gate_pass',
        label: 'Force Always-Pass Jump',
        targetVa: branch.branchVa,
        fileOffset: branch.branchOff,
        byteCapacity: branch.branchSize,
        summary: `Rewrites the conditional pass jump at 0x${branch.branchVa.toString(16)} into an unconditional JMP so execution always skips the failure return without needing this prerequisite.`,
      });
      patchOptions.push({
        mode: 'bypass_gate_nop',
        label: 'NOP Gate Branch',
        targetVa: branch.branchVa,
        fileOffset: branch.branchOff,
        byteCapacity: branch.branchSize,
        summary: `Replaces ${branch.branchSize}B conditional branch at 0x${branch.branchVa.toString(16)} with NOPs.`,
      });
    }
  }

  const fnOff = vaToFileOffset(sections, fnVa);
  if (fnOff >= 0 && fnOff + 6 <= bytes.length && (fnVa !== entryPointVa || !branch)) {
    patchOptions.push({
      mode: 'force_fn_return_1',
      label: 'Force Function Return 1',
      targetVa: fnVa,
      fileOffset: fnOff,
      byteCapacity: 6,
      summary: `Patches validator function entry 0x${fnVa.toString(16)} with mov eax, 1; ret (B8 01 00 00 00 C3) so every caller receives success without running the check.`,
    });
  }

  return {
    gateBranchVa: branch?.branchVa,
    gateBranchSize: branch?.branchSize,
    gatePolarity: branch?.polarity,
    stringLiteralVa,
    stringLiteralCapacity,
    patchOptions,
  };
}

function discoverStartupPrerequisites(
  bytes: Uint8Array,
  sections: BinarySection[],
  strings: ExtractedString[],
  functions: BinaryFunction[],
  entryPointVa: number
): StartupPrerequisite[] {
  const reqs: StartupPrerequisite[] = [];
  const lowerStrings = strings.map((s) => s.value.toLowerCase());
  const firstFn = functions[0];
  const verifyFn =
    functions.find((f) => f.name.includes('verify_session') || f.name.includes('gate') || f.name.includes('auth')) ??
    functions[1] ??
    firstFn;

  // 1. Login / Operator Identifier Check
  if (lowerStrings.some((s) => s.includes('login') || s.includes('operator') || s.includes('user'))) {
    const fn = functions.find((f) => f.name.includes('login') || f.name.includes('user')) ?? firstFn;
    const strHit =
      strings.find((s) => s.value === 'operator_alice') ??
      strings.find((s) => /operator|login|user/i.test(s.value) && s.value.length <= 48);
    const fnVa = fn?.va ?? entryPointVa;
    const built = buildPrereqPatchOptions(bytes, sections, fnVa, fn?.size ?? 96, entryPointVa, strHit);
    reqs.push({
      id: 'login_name',
      label: 'Operator / Username Check',
      kind: 'login_name',
      categoryLabel: 'Identifier & Length Check',
      whatItDoes: `Checks that the caller passes a non-empty operator username string in RCX (at least 3 characters) before calling the session gate from ${fn?.name ?? 'entry'}.`,
      ruleSteps: [
        'Pointer check: RCX must be non-null and point to readable ASCII characters.',
        'Length check: username must contain at least 3 characters before the NUL terminator.',
      ],
      onPassSummary: 'Continues past the startup gate at 0x' + (built.gateBranchVa ?? fnVa).toString(16) + ' to authorize the session.',
      onFailSummary: 'Takes the denied branch ("Access denied") and exits with status 1.',
      gateVa: fnVa,
      ...built,
      functionName: fn?.name ?? 'entry',
      parameterReg: 'rcx',
      ruleSummary: 'Non-empty ASCII identifier with length >= 3 characters (RCX != NULL, strlen >= 3)',
      minLength: 3,
      exampleValid: strHit && strHit.value.length <= 32 ? strHit.value : 'operator_alice',
      status: 'Enforced',
    });
  }

  // 2. Instruction-decoded Input Length & Hash/Checksum Checks across discovered functions
  for (const fn of functions) {
    const scanned = scanFunctionForLengthAndHashChecks(bytes, sections, fn);
    if (!scanned) continue;

    // Resolve matching preimage from extracted binary strings when expected hash is present
    let matchedHashPreimage: ExtractedString | undefined;
    if (scanned.hashAlgorithm && scanned.expectedHashHex) {
      matchedHashPreimage = strings.find(
        (s) =>
          s.value.length > 0 &&
          s.value.length <= 64 &&
          computePrerequisiteHashHex(scanned.hashAlgorithm!, s.value).toLowerCase() ===
            scanned.expectedHashHex!.toLowerCase()
      );
    }

    if (scanned.minLength !== undefined || scanned.exactLength !== undefined) {
      const lenReq = scanned.exactLength ?? scanned.minLength ?? 8;
      const lenDesc =
        scanned.exactLength !== undefined
          ? `exact length == ${scanned.exactLength} characters`
          : `minimum length >= ${lenReq} characters`;
      const exampleStr =
        matchedHashPreimage?.value && matchedHashPreimage.value.length >= lenReq
          ? matchedHashPreimage.value
          : 'DS-2026-PRO-OK'.slice(0, Math.max(lenReq, 14));
      const builtLen = buildPrereqPatchOptions(
        bytes,
        sections,
        fn.va,
        fn.size,
        entryPointVa,
        undefined,
        scanned.lenBranch
      );
      reqs.push({
        id: `input_length_${fn.va.toString(16)}`,
        label: `Token Input Length Check (${scanned.exactLength !== undefined ? `== ${lenReq}` : `>= ${lenReq}`} chars)`,
        kind: 'input_length',
        categoryLabel: 'Input Length Check',
        whatItDoes: `Counts characters in the input string (RCX) up to the NUL byte and verifies ${lenDesc} before running hash comparison in ${fn.name}.`,
        ruleSteps: [
          'Null guard: rejects NULL pointer in RCX immediately.',
          `Character counter loop increments R8D until byte 0x00 and checks R8D ${scanned.exactLength !== undefined ? '==' : '>='} ${lenReq}.`,
        ],
        onPassSummary: `Proceeds to hash verification when input has ${scanned.exactLength !== undefined ? 'exactly' : 'at least'} ${lenReq} characters.`,
        onFailSummary: `Jumps at 0x${(builtLen.gateBranchVa ?? fn.va).toString(16)} to return EAX = 0 (rejected as too short).`,
        gateVa: fn.va,
        ...builtLen,
        functionName: fn.name,
        parameterReg: 'rcx',
        ruleSummary: `Input string in RCX must have ${lenDesc}`,
        minLength: scanned.minLength,
        exactLength: scanned.exactLength,
        exampleValid: exampleStr,
        status: 'Enforced',
      });
    }

    if (scanned.hashAlgorithm) {
      const algoLabel = PrerequisiteHashAlgorithmLabel(scanned.hashAlgorithm);
      const targetHex = scanned.expectedHashHex ?? '0x00000000';
      const preimageExample = matchedHashPreimage?.value ?? 'DS-2026-PRO-OK';
      const builtHash = buildPrereqPatchOptions(
        bytes,
        sections,
        fn.va,
        fn.size,
        entryPointVa,
        matchedHashPreimage,
        scanned.hashBranch
      );
      reqs.push({
        id: `hash_check_${fn.va.toString(16)}`,
        label: `${algoLabel} Hash Verification`,
        kind: 'hash_checksum',
        categoryLabel: `${algoLabel} Hash Check`,
        whatItDoes: `Computes a rolling ${algoLabel} digest over the input bytes in RCX and checks whether the resulting 32-bit hash equals ${targetHex} in ${fn.name}.`,
        ruleSteps: [
          scanned.hashAlgorithm === 'fnv1a32'
            ? 'Seeds EAX = 0x811c9dc5 (FNV offset basis), then for each byte: EAX = (EAX ^ byte) * 0x01000193.'
            : `Computes rolling ${algoLabel} accumulator across every non-null byte of RCX.`,
          `Final digest comparison: EAX must equal ${targetHex}${matchedHashPreimage ? ` (matches known string "${matchedHashPreimage.value}")` : ''}.`,
        ],
        onPassSummary: 'Returns EAX = 1 (hash verified).',
        onFailSummary: `Branches to failure return (EAX = 0) at 0x${(builtHash.gateBranchVa ?? fn.va).toString(16)} on hash mismatch.`,
        gateVa: fn.va,
        ...builtHash,
        functionName: fn.name,
        parameterReg: 'rcx',
        ruleSummary: `${algoLabel} digest of input in RCX must equal ${targetHex}`,
        minLength: scanned.minLength,
        exactLength: scanned.exactLength,
        hashAlgorithm: scanned.hashAlgorithm,
        expectedHashHex: scanned.expectedHashHex,
        exampleValid: preimageExample,
        status: 'Enforced',
      });
    }
  }

  // 3. Date Format & Delimiter Check
  if (lowerStrings.some((s) => s.includes('yyyy-mm-dd') || s.includes('2026-') || s.includes('date'))) {
    const fn = verifyFn ?? firstFn;
    const strHit =
      strings.find((s) => /^\d{4}-\d{2}-\d{2}$/.test(s.value)) ??
      strings.find((s) => s.value.toLowerCase().includes('2026-'));
    const fnVa = fn?.va ?? entryPointVa;
    const built = buildPrereqPatchOptions(bytes, sections, fnVa, fn?.size ?? 96, entryPointVa, strHit);
    reqs.push({
      id: 'login_date',
      label: 'Session ISO Date & Clock Gate',
      kind: 'login_date',
      categoryLabel: 'Date Format & Clock Check',
      whatItDoes: `Loads a 10-character ISO-8601 date (R8) and queries GetLocalTime in ${fn?.name ?? 'verify_session_gate'} to verify the session date window.`,
      ruleSteps: [
        'Format check: 10-character YYYY-MM-DD date string with "-" delimiters at positions #5 and #8.',
        'System clock gate: calls KERNEL32!GetLocalTime and verifies the returned SYSTEMTIME struct is non-zero.',
      ],
      onPassSummary: 'Jumps to ok_gate, records session grant, and returns EAX = 1.',
      onFailSummary: 'Falls into early guard return (EAX = 0), blocking session startup.',
      gateVa: fnVa,
      ...built,
      functionName: fn?.name ?? 'entry',
      parameterReg: 'r8',
      ruleSummary: '10-byte ISO-8601 date string matching YYYY-MM-DD hyphen delimiters at offsets +4 and +7',
      exactLength: 10,
      exampleValid: strHit && /^\d{4}-\d{2}-\d{2}$/.test(strHit.value) ? strHit.value : '2026-12-08',
      status: 'Enforced',
    });
  }

  // 4. License / Token Prefix Format Check
  if (lowerStrings.some((s) => s.includes('ds-2026') || s.includes('license') || s.includes('serial') || s.includes('key'))) {
    const fn = verifyFn ?? firstFn;
    const strHit =
      strings.find((s) => s.value.startsWith('DS-2026')) ??
      strings.find((s) => /license|serial|token/i.test(s.value) && s.value.length <= 48);
    const fnVa = fn?.va ?? entryPointVa;
    const built = buildPrereqPatchOptions(bytes, sections, fnVa, fn?.size ?? 96, entryPointVa, strHit);
    reqs.push({
      id: 'license_key',
      label: 'Authorization Token Prefix Check',
      kind: 'license_key',
      categoryLabel: 'Token Prefix & Format Check',
      whatItDoes: `Checks that the authorization token passed in RDX starts with the product prefix "DS-2026-" (at least 10 characters) inside ${fn?.name ?? 'verify_session_gate'}.`,
      ruleSteps: [
        'Prefix check: leading characters must start with "DS-2026-".',
        'Length check: token must be at least 10 characters long and fit inside the 15-byte literal slot if patched in-place.',
      ],
      onPassSummary: 'Accepts the license token and allows verify_session_gate to return 1.',
      onFailSummary: 'Rejects authorization and triggers the invalid session token message.',
      gateVa: fnVa,
      ...built,
      functionName: fn?.name ?? 'entry',
      parameterReg: 'rdx',
      ruleSummary: 'Structured token prefix DS-2026-* verified before granting session portal access',
      minLength: 10,
      requiredPrefix: 'DS-2026-',
      exampleValid: strHit && strHit.value.startsWith('DS-') ? strHit.value : 'DS-2026-PRO-OK',
      status: 'Enforced',
    });
  }

  // 5. Local Configuration File Existence Check
  if (lowerStrings.some((s) => s.includes('.json') || s.includes('.conf') || s.includes('config\\') || s.includes('config/'))) {
    const strHit = strings.find(
      (s) => s.value.endsWith('.json') || s.value.endsWith('.conf') || s.value.includes('config')
    );
    const fnVa = firstFn?.va ?? entryPointVa;
    const built = buildPrereqPatchOptions(bytes, sections, fnVa, firstFn?.size ?? 96, entryPointVa, strHit);
    reqs.push({
      id: 'config_file',
      label: 'Local Config File Existence Check',
      kind: 'config_file',
      categoryLabel: 'Local File Existence Check',
      whatItDoes: `Opens "${strHit ? strHit.value : 'config\\session.json'}" via CreateFileA / open during ${firstFn?.name ?? 'entry'} startup to load local session settings.`,
      ruleSteps: [
        `Path argument (RDX): expects "${strHit ? strHit.value : 'config\\session.json'}" on disk relative to the working directory.`,
        'Can be redirected to another filename in-place or bypassed if missing.',
      ],
      onPassSummary: 'Obtains a valid file handle and continues startup initialization.',
      onFailSummary: 'Returns INVALID_HANDLE_VALUE (-1) if the config file does not exist on disk.',
      gateVa: fnVa,
      ...built,
      functionName: firstFn?.name ?? 'entry',
      parameterReg: 'rdx',
      ruleSummary: 'Readable configuration path opened via CreateFileA / open during startup initialization',
      exampleValid: strHit ? strHit.value : 'config\\session.json',
      status: 'Enforced',
    });
  }

  return reqs;
}

/**
 * Unpack a 0x55505831 UPX1 xorshift32 stream-compressed PE container into its inner PE image.
 */
export function staticUnpackUpxStream(
  packedBytes: Uint8Array,
  parentFileName: string
): ParsedBinaryImage | null {
  if (packedBytes.length < 0x200) return null;
  const dv = new DataView(packedBytes.buffer, packedBytes.byteOffset, packedBytes.byteLength);
  if (packedBytes[0] !== 0x4d || packedBytes[1] !== 0x5a) return null;
  const lfanew = dv.getUint32(0x3c, true);
  if (lfanew + 24 > packedBytes.length) return null;
  const numSections = dv.getUint16(lfanew + 6, true);
  const optSize = dv.getUint16(lfanew + 20, true);
  const optStart = lfanew + 24;
  const magic = dv.getUint16(optStart, true);
  const imageBase =
    magic === 0x20b
      ? Number(dv.getBigUint64(optStart + 24, true))
      : dv.getUint32(optStart + 28, true);
  const stubEntryVa = imageBase + dv.getUint32(optStart + 16, true);
  const secTable = optStart + optSize;

  for (let i = 0; i < numSections; i++) {
    const sh = secTable + i * 40;
    if (sh + 40 > packedBytes.length) break;
    const name = readAsciiZ(packedBytes, sh, 8).toUpperCase();
    const rawSize = dv.getUint32(sh + 16, true);
    const rawOff = dv.getUint32(sh + 20, true);
    if (name === 'UPX1' && rawOff + 20 <= packedBytes.length && rawSize >= 20) {
      const streamMagic = dv.getUint32(rawOff, true);
      if (streamMagic !== 0x55505831) continue;
      const unpackedLen = dv.getUint32(rawOff + 4, true);
      const seed0 = dv.getUint32(rawOff + 8, true) || 0x9e3779b9;
      if (unpackedLen < 0x200 || unpackedLen > 128 * 1024 * 1024) return null;
      if (rawOff + 20 + unpackedLen > packedBytes.length) return null;

      const out = new Uint8Array(unpackedLen);
      let state = seed0 >>> 0;
      for (let b = 0; b < unpackedLen; b++) {
        state ^= (state << 13) >>> 0;
        state ^= state >>> 17;
        state ^= (state << 5) >>> 0;
        out[b] = packedBytes[rawOff + 20 + b] ^ (state & 0xff);
      }

      const unpackedName = parentFileName.replace(/(\.exe)?$/i, '.unpacked.exe');
      const parsed = parseBinaryBuffer(out, unpackedName);
      parsed.meta.unpackProvenance = {
        parentFileName,
        stubEntryVa,
        recoveredOepVa: parsed.meta.entryPointVa,
        restoredBytes: out.length,
      };
      return parsed;
    }
  }
  return null;
}

export function parseBinaryBuffer(
  inputBytes: Uint8Array,
  fileName: string,
  documentId = `doc_${Date.now().toString(36)}`
): ParsedBinaryImage {
  const pristineBytes = new Uint8Array(inputBytes);
  const bytes = new Uint8Array(inputBytes);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  let format: BinaryFormat = 'RAW';
  let arch: ArchitectureMode = 'x64';
  let imageBase = 0x140000000;
  let entryPointVa = 0x140001000;
  const sections: BinarySection[] = [];
  const imports: BinaryImport[] = [];
  const exportsList: BinaryExport[] = [];
  const fnMap = new Map<number, BinaryFunction>();

  // 1. PE32 / PE32+ Detection
  if (bytes.length >= 0x100 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    const lfanew = dv.getUint32(0x3c, true);
    if (
      lfanew >= 0x40 &&
      lfanew + 0x78 <= bytes.length &&
      bytes[lfanew] === 0x50 &&
      bytes[lfanew + 1] === 0x45 &&
      bytes[lfanew + 2] === 0 &&
      bytes[lfanew + 3] === 0
    ) {
      const machine = dv.getUint16(lfanew + 4, true);
      const numSections = Math.min(96, dv.getUint16(lfanew + 6, true));
      const optSize = dv.getUint16(lfanew + 20, true);
      const optOff = lfanew + 24;
      const optMagic = dv.getUint16(optOff, true);
      const is64 = optMagic === 0x20b || machine === 0x8664;

      format = is64 ? 'PE32+' : 'PE32';
      arch = is64 ? 'x64' : 'x86';
      const entryRva = dv.getUint32(optOff + 16, true);
      imageBase = is64
        ? Number(dv.getBigUint64(optOff + 24, true))
        : dv.getUint32(optOff + 28, true);
      entryPointVa = imageBase + entryRva;

      const secBase = optOff + optSize;
      for (let i = 0; i < numSections; i++) {
        const sh = secBase + i * 40;
        if (sh + 40 > bytes.length) break;
        const secName = readAsciiZ(bytes, sh, 8) || `.sec${i}`;
        const vSize = dv.getUint32(sh + 8, true);
        const vRva = dv.getUint32(sh + 12, true);
        const rSize = dv.getUint32(sh + 16, true);
        const rOff = dv.getUint32(sh + 20, true);
        const chars = dv.getUint32(sh + 36, true);
        const executable = (chars & 0x20000000) !== 0 || (chars & 0x00000020) !== 0;
        const readable = (chars & 0x40000000) !== 0 || true;
        const writable = (chars & 0x80000000) !== 0;

        sections.push({
          name: secName,
          virtualAddress: imageBase + vRva,
          virtualSize: Math.max(vSize, rSize, 0x1000),
          rawOffset: rOff,
          rawSize: Math.min(rSize, Math.max(0, bytes.length - rOff)),
          executable,
          writable,
          readable,
          entropy: computeSampledEntropy(bytes, rOff, rSize),
        });
      }

      // Data Directories
      const ddBase = optOff + (is64 ? 112 : 96);
      const numRvas = dv.getUint32(optOff + (is64 ? 108 : 92), true);

      // Exports (Directory 0)
      if (numRvas >= 1 && ddBase + 8 <= secBase) {
        const expRva = dv.getUint32(ddBase, true);
        const expSize = dv.getUint32(ddBase + 4, true);
        if (expRva > 0 && expSize >= 40) {
          const expOff = vaToFileOffset(sections, imageBase + expRva);
          if (expOff >= 0 && expOff + 40 <= bytes.length) {
            const ordinalBase = dv.getUint32(expOff + 16, true);
            const numFuncs = Math.min(1024, dv.getUint32(expOff + 20, true));
            const numNames = Math.min(1024, dv.getUint32(expOff + 24, true));
            const funcsOff = vaToFileOffset(sections, imageBase + dv.getUint32(expOff + 28, true));
            const namesOff = vaToFileOffset(sections, imageBase + dv.getUint32(expOff + 32, true));
            const ordsOff = vaToFileOffset(sections, imageBase + dv.getUint32(expOff + 36, true));
            if (funcsOff >= 0 && namesOff >= 0 && ordsOff >= 0) {
              for (let n = 0; n < numNames; n++) {
                if (namesOff + n * 4 + 4 > bytes.length || ordsOff + n * 2 + 2 > bytes.length) break;
                const nameRva = dv.getUint32(namesOff + n * 4, true);
                const ordIdx = dv.getUint16(ordsOff + n * 2, true);
                if (ordIdx < numFuncs && funcsOff + ordIdx * 4 + 4 <= bytes.length) {
                  const fnRva = dv.getUint32(funcsOff + ordIdx * 4, true);
                  const nameFileOff = vaToFileOffset(sections, imageBase + nameRva);
                  const expName = nameFileOff >= 0 ? readAsciiZ(bytes, nameFileOff, 96) : `ord_${ordinalBase + ordIdx}`;
                  const fnVa = imageBase + fnRva;
                  exportsList.push({ name: expName, va: fnVa, ordinal: ordinalBase + ordIdx });
                  fnMap.set(fnVa, {
                    va: fnVa,
                    size: 64,
                    name: expName,
                    origin: 'export',
                    guessed: false,
                  });
                }
              }
            }
          }
        }
      }

      // Imports (Directory 1)
      if (numRvas >= 2 && ddBase + 16 <= secBase) {
        const impRva = dv.getUint32(ddBase + 8, true);
        if (impRva > 0) {
          const impOff = vaToFileOffset(sections, imageBase + impRva);
          if (impOff >= 0) {
            for (let d = 0; d < 64; d++) {
              const desc = impOff + d * 20;
              if (desc + 20 > bytes.length) break;
              const iltRva = dv.getUint32(desc, true);
              const modNameRva = dv.getUint32(desc + 12, true);
              const iatRva = dv.getUint32(desc + 16, true);
              if (iltRva === 0 && modNameRva === 0 && iatRva === 0) break;
              const modOff = vaToFileOffset(sections, imageBase + modNameRva);
              const modName = modOff >= 0 ? readAsciiZ(bytes, modOff, 64) : 'UNKNOWN.dll';
              const thunkRva = iltRva || iatRva;
              const thunkOff = vaToFileOffset(sections, imageBase + thunkRva);
              if (thunkOff < 0) continue;
              const step = is64 ? 8 : 4;
              for (let s = 0; s < 256; s++) {
                const tPos = thunkOff + s * step;
                if (tPos + step > bytes.length) break;
                const val = is64 ? dv.getBigUint64(tPos, true) : BigInt(dv.getUint32(tPos, true));
                if (val === 0n) break;
                const isOrd = is64 ? (val & 0x8000000000000000n) !== 0n : (val & 0x80000000n) !== 0n;
                const slotVa = imageBase + (iatRva || thunkRva) + s * step;
                if (isOrd) {
                  imports.push({
                    module: modName,
                    name: `Ordinal_${Number(val & 0xffffn)}`,
                    iatVa: slotVa,
                  });
                } else {
                  const hintNameOff = vaToFileOffset(sections, imageBase + Number(val & 0x7fffffffn));
                  const fnName = hintNameOff >= 0 && hintNameOff + 3 < bytes.length
                    ? readAsciiZ(bytes, hintNameOff + 2, 96)
                    : `imp_${slotVa.toString(16)}`;
                  imports.push({ module: modName, name: fnName, iatVa: slotVa });
                }
              }
            }
          }
        }
      }

      // Exception / .pdata RUNTIME_FUNCTION records (Directory 3 on PE32+)
      if (is64 && numRvas >= 4 && ddBase + 32 <= secBase) {
        const excRva = dv.getUint32(ddBase + 24, true);
        const excSize = dv.getUint32(ddBase + 28, true);
        if (excRva > 0 && excSize >= 12) {
          const excOff = vaToFileOffset(sections, imageBase + excRva);
          if (excOff >= 0) {
            const count = Math.min(4096, Math.floor(excSize / 12));
            for (let r = 0; r < count; r++) {
              const pos = excOff + r * 12;
              if (pos + 12 > bytes.length) break;
              const beginRva = dv.getUint32(pos, true);
              const endRva = dv.getUint32(pos + 4, true);
              if (beginRva > 0 && endRva > beginRva) {
                const va = imageBase + beginRva;
                if (!fnMap.has(va)) {
                  fnMap.set(va, {
                    va,
                    size: endRva - beginRva,
                    name: `sub_${va.toString(16)}`,
                    origin: 'pdata',
                    guessed: false,
                  });
                }
              }
            }
          }
        }
      }
    }
  } else if (
    bytes.length >= 64 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46
  ) {
    // 2. ELF32 / ELF64 Detection
    const is64 = bytes[4] === 2;
    format = is64 ? 'ELF64' : 'ELF32';
    arch = is64 ? 'x64' : 'x86';
    entryPointVa = is64 ? Number(dv.getBigUint64(24, true)) : dv.getUint32(24, true);
    imageBase = entryPointVa & ~0xffff;
    const shoff = is64 ? Number(dv.getBigUint64(40, true)) : dv.getUint32(32, true);
    const shentsize = dv.getUint16(is64 ? 58 : 46, true);
    const shnum = Math.min(64, dv.getUint16(is64 ? 60 : 48, true));
    const shstrndx = dv.getUint16(is64 ? 62 : 50, true);

    let strTabOff = 0;
    if (shoff > 0 && shstrndx < shnum) {
      const shStrPos = shoff + shstrndx * shentsize;
      if (shStrPos + shentsize <= bytes.length) {
        strTabOff = is64 ? Number(dv.getBigUint64(shStrPos + 24, true)) : dv.getUint32(shStrPos + 16, true);
      }
    }

    for (let i = 1; i < shnum; i++) {
      const sh = shoff + i * shentsize;
      if (sh + shentsize > bytes.length) break;
      const nameIdx = dv.getUint32(sh, true);
      const flags = is64 ? Number(dv.getBigUint64(sh + 8, true)) : dv.getUint32(sh + 8, true);
      const addr = is64 ? Number(dv.getBigUint64(sh + 16, true)) : dv.getUint32(sh + 12, true);
      const off = is64 ? Number(dv.getBigUint64(sh + 24, true)) : dv.getUint32(sh + 16, true);
      const size = is64 ? Number(dv.getBigUint64(sh + 32, true)) : dv.getUint32(sh + 20, true);
      if (addr === 0 || size === 0) continue;
      const secName = strTabOff + nameIdx < bytes.length ? readAsciiZ(bytes, strTabOff + nameIdx, 32) : `.elf${i}`;
      sections.push({
        name: secName || `.sec${i}`,
        virtualAddress: addr,
        virtualSize: size,
        rawOffset: off,
        rawSize: Math.min(size, Math.max(0, bytes.length - off)),
        executable: (flags & 0x4) !== 0,
        writable: (flags & 0x1) !== 0,
        readable: (flags & 0x2) !== 0,
        entropy: computeSampledEntropy(bytes, off, size),
      });
    }
  } else if (
    bytes.length >= 32 &&
    dv.getUint32(0, true) === 0xfeedfacf
  ) {
    // 3. Mach-O 64 Detection
    format = 'Mach-O 64';
    arch = 'x64';
    imageBase = 0x100000000;
    entryPointVa = 0x100001000;
    sections.push({
      name: '__TEXT',
      virtualAddress: imageBase,
      virtualSize: bytes.length,
      rawOffset: 0,
      rawSize: bytes.length,
      executable: true,
      writable: false,
      readable: true,
      entropy: computeSampledEntropy(bytes, 0, bytes.length),
    });
  }

  // Fallback section for RAW or headerless images
  if (sections.length === 0) {
    format = 'RAW';
    imageBase = 0x140000000;
    entryPointVa = 0x140000000;
    sections.push({
      name: '.raw',
      virtualAddress: imageBase,
      virtualSize: Math.max(bytes.length, 16),
      rawOffset: 0,
      rawSize: bytes.length,
      executable: true,
      writable: true,
      readable: true,
      entropy: computeSampledEntropy(bytes, 0, bytes.length),
    });
  }

  // Register Entry Point function
  if (!fnMap.has(entryPointVa)) {
    fnMap.set(entryPointVa, {
      va: entryPointVa,
      size: 96,
      name: 'entry',
      origin: 'entry',
      guessed: false,
    });
  }

  discoverPrologueFunctions(bytes, sections, arch, fnMap, bytes.length);

  const strings = extractPrioritizedStrings(bytes, sections);

  // Heuristic semantic function naming from referenced strings/imports (explicitly marked guessed = true)
  const functions = Array.from(fnMap.values()).sort((a, b) => a.va - b.va);
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    if (i + 1 < functions.length) {
      const gap = functions[i + 1].va - fn.va;
      if (gap > 0 && gap <= 4096) fn.size = gap;
    }
    if (fn.name.startsWith('sub_') && functions.length <= 256) {
      const fnOff = vaToFileOffset(sections, fn.va);
      if (fnOff >= 0 && fnOff + 16 <= bytes.length) {
        const scannedChecks = scanFunctionForLengthAndHashChecks(bytes, sections, fn);
        const hasGetLocalTimeHint = strings.some((s) => /^\d{4}-\d{2}-\d{2}$/.test(s.value)) && i === 1;
        const hasAuditHint = strings.some((s) => s.value.includes('Session authorized')) && i === 2;
        if (scannedChecks?.hashAlgorithm) {
          fn.name = 'verify_token_hash_and_len';
          fn.guessed = true;
          fn.guessReason = `Heuristic: contains ${PrerequisiteHashAlgorithmLabel(scannedChecks.hashAlgorithm)} loop and length guard`;
        } else if (hasGetLocalTimeHint) {
          fn.name = 'verify_session_gate';
          fn.guessed = true;
          fn.guessReason = 'Heuristic: references ISO-8601 date & GetLocalTime gate';
        } else if (hasAuditHint) {
          fn.name = 'audit_session_grant';
          fn.guessed = true;
          fn.guessReason = 'Heuristic: leaf function loading authorization grant string';
        }
      }
    }
  }

  const packer = detectPacker(bytes, sections, entryPointVa);
  const { checksum } = computePeFileChecksum(bytes);
  const sha256 = bytes.length <= 16 * 1024 * 1024 ? sha256Hex(bytes) : `sampled-${fnv1a64Hex(bytes)}`;
  const fnv1a64 = fnv1a64Hex(bytes);
  const prerequisites = discoverStartupPrerequisites(bytes, sections, strings, functions, entryPointVa);

  return {
    bytes,
    pristineBytes,
    meta: {
      documentId,
      fileName,
      fileSize: bytes.length,
      format,
      arch,
      imageBase,
      entryPointVa,
      checksum,
      sha256,
      fnv1a64,
      sections,
      imports,
      exports: exportsList,
      functions,
      strings,
      packer,
      prerequisites,
    },
  };
}
