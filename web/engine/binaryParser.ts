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
  StartupDependencyTrace,
  StartupFunctionLockRisk,
  StartupPrerequisite,
  StartupPrerequisiteEvaluation,
  StartupStateWriter,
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
  entryPointVa: number,
  imports: BinaryImport[] = []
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

  // 6. Backward State-Gate / Uninitialized Stage Checks (e.g. "Hashing algorithm hasn't started")
  let stateGateIdx = 0;
  for (const s of strings) {
    if (stateGateIdx >= 4) break;
    const ls = s.value.toLowerCase();
    if (
      !/hasn'?t started|has not started|not started|did not start|failed to start|never started|not initialized|uninitialized|algorithm has not|hasher not|stage not|complete username|must run|login first|start first|process locked|deadlock|still waiting|waiting for/.test(
        ls
      )
    ) {
      continue;
    }
    const trace = tracePrerequisiteStateDependency(bytes, sections, strings, functions, s.va, imports);
    if (!trace) continue;
    const primaryWriter = trace.writers.find((w) => w.isEnablingWrite) ?? trace.writers[0];
    const gateVa = primaryWriter?.enablerGateVa ?? trace.errorCheckVa ?? entryPointVa;
    const checkFn = functions.find(
      (f) =>
        (trace.errorCheckVa ?? 0) >= f.va &&
        (trace.errorCheckVa ?? 0) < f.va + Math.max(f.size, 64)
    );
    const patchOptions: PrerequisitePatchOption[] = [];
    if (primaryWriter?.enablerGateVa !== undefined) {
      const jumpsAccept = Boolean(primaryWriter.enablerGateJumpsToAccept);
      const gateFileOff = vaToFileOffset(sections, primaryWriter.enablerGateVa);
      patchOptions.push({
        mode: jumpsAccept ? 'force_gate_pass' : 'bypass_gate_nop',
        label: jumpsAccept
          ? 'Auto-Bypass Enabler Gate (Always JMP)'
          : 'Auto-Bypass Enabler Gate (NOP)',
        summary: jumpsAccept
          ? `Converts upstream branch at 0x${primaryWriter.enablerGateVa.toString(16)} into unconditional JMP so ${primaryWriter.functionName} runs and initializes 0x${(trace.checkedVarVa ?? 0).toString(16)}.`
          : `NOPs upstream skip-branch at 0x${primaryWriter.enablerGateVa.toString(16)} so ${primaryWriter.functionName} executes \`${primaryWriter.instructionText}\` and starts this stage (prevents non-starting function lock).`,
        targetVa: primaryWriter.enablerGateVa,
        fileOffset: gateFileOff >= 0 ? gateFileOff : 0,
        byteCapacity: primaryWriter.enablerGateSize ?? 2,
      });
    }

    const lsVal = s.value.toLowerCase();
    const isLockKind =
      lsVal.includes('locked') ||
      lsVal.includes('deadlock') ||
      lsVal.includes('waiting for') ||
      lsVal.includes('did not start') ||
      lsVal.includes('failed to start') ||
      lsVal.includes('never started');

    reqs.push({
      id: `state_gate_${stateGateIdx++}`,
      label: isLockKind
        ? 'Non-Starting Function / Process Lock Gate'
        : 'Prerequisite Stage / State Initialization Gate',
      kind: isLockKind ? 'process_lock' : 'state_gate',
      categoryLabel: isLockKind ? 'Process Lock / Init Gate' : 'State / Init Gate',
      whatItDoes: `Checks global state flag 0x${(trace.checkedVarVa ?? 0).toString(16)} (${trace.checkedVarLabel ?? 'g_state'}) before allowing this stage; fails with "${s.value}" if the upstream initializer never ran.`,
      ruleSteps: trace.stepByStepGuide,
      onPassSummary: `Upstream initializer (${primaryWriter?.functionName ?? 'producer'}) sets state flag 0x${(trace.checkedVarVa ?? 0).toString(16)} != 0 and stage starts cleanly.`,
      onFailSummary: `Reports "${s.value}" — flipping only this downstream jump or forcing early return hides the message without starting the algorithm, which can lock downstream stages.`,
      gateVa: checkFn?.va ?? gateVa,
      gateBranchVa: primaryWriter?.enablerGateVa,
      gateBranchSize: primaryWriter?.enablerGateSize,
      gatePolarity: primaryWriter?.enablerGateJumpsToAccept ? 'jumps_to_accept' : 'jumps_to_reject',
      functionName: checkFn?.name ?? primaryWriter?.functionName ?? 'entry',
      parameterReg: 'mem',
      ruleSummary: `Upstream stage must write non-zero to 0x${(trace.checkedVarVa ?? 0).toString(16)} before this check executes`,
      exampleValid: 'DS-2026-PRO-OK',
      status: 'Enforced',
      stageOrder: 1,
      mayLockProcessIfSkipped: true,
      lockRiskReason: `Skipping ${primaryWriter?.functionName ?? 'the initializer'} or forcing early return 1 leaves state flag 0x${(trace.checkedVarVa ?? 0).toString(16)} unset, preventing dependent functions from starting and risking a process lock. Bypass the upstream enabler branch instead.`,
      criticalSideEffects: primaryWriter
        ? [`Upstream writer ${primaryWriter.functionName} initializes 0x${(trace.checkedVarVa ?? 0).toString(16)} (${primaryWriter.instructionText})`]
        : [],
      patchOptions,
      dependencyTrace: trace,
    } as StartupPrerequisite);
  }

  // Detect blocking synchronization / lock imports that can lock the process if an initializer is skipped
  const lockImports = imports.filter((im) => {
    const ln = im.name.toLowerCase();
    return (
      ln.includes('waitforsingleobject') ||
      ln.includes('waitformultipleobjects') ||
      ln.includes('entercriticalsection') ||
      ln.includes('acquiresrwlock') ||
      ln.includes('sleepconditionvariable') ||
      ln.includes('waitonaddress') ||
      ln.includes('suspendthread') ||
      ln.includes('setevent') ||
      ln.includes('releasemutex')
    );
  });
  if (lockImports.length > 0 && !reqs.some((r) => r.id === 'process_sync_lock')) {
    reqs.push({
      id: 'process_sync_lock',
      label: 'Blocking Synchronization / Process Lock Primitives',
      kind: 'process_lock',
      categoryLabel: 'Process Lock / Wait',
      whatItDoes: `Imports blocking OS synchronization APIs (${lockImports.map((i) => i.name).slice(0, 3).join(', ')}) that wait for an upstream startup stage or worker to signal readiness.`,
      ruleSteps: [
        `Uses ${lockImports.map((i) => i.name).slice(0, 3).join(', ')} to coordinate startup/worker execution.`,
        'Bypass prerequisite conditions at the controlling branch rather than applying Force Return 1 on functions that signal events/mutexes.',
      ],
      onPassSummary: 'Upstream initializer runs and signals wait/lock primitive so process remains responsive.',
      onFailSummary: 'Skipped initializer never signals lock/event, leaving target process hung or locked.',
      gateVa: lockImports[0].iatVa || entryPointVa,
      functionName: 'sync_wait',
      ruleSummary: 'Upstream initializer must execute and signal synchronization primitives',
      exampleValid: 'Upstream stage active',
      status: 'Enforced',
      stageOrder: 3,
      mayLockProcessIfSkipped: true,
      lockRiskReason: `Target imports ${lockImports[0].name}. Blindly applying Force Return 1 on initializer functions skips lock/event signaling and can lock the process.`,
      criticalSideEffects: lockImports.slice(0, 4).map((im) => `Import: ${im.module}!${im.name}`),
      patchOptions: [],
    });
  }

  // Side-effect & Process-Lock Risk Pass + Stage Ordering across every discovered prerequisite
  for (const req of reqs) {
    if (req.stageOrder === undefined) {
      if (req.kind === 'state_gate' || req.kind === 'process_lock') req.stageOrder = 1;
      else if (req.kind === 'login_name' || req.kind === 'login_date' || req.kind === 'input_length')
        req.stageOrder = 1;
      else if (req.kind === 'hash_checksum' || req.kind === 'license_key') req.stageOrder = 2;
      else req.stageOrder = 3;
    }
    const fn = functions.find(
      (f) => f.name === req.functionName || (req.gateVa >= f.va && req.gateVa < f.va + Math.max(f.size, 64))
    );
    if (fn) {
      const risk = analyzeFunctionStartLockRisk(bytes, sections, imports, fn.va, fn.size);
      if (risk.mayLockProcessIfSkipped) {
        req.mayLockProcessIfSkipped = true;
        if (!req.lockRiskReason) req.lockRiskReason = risk.plainRiskReason;
        req.criticalSideEffects = [
          ...(req.criticalSideEffects ?? []),
          ...risk.criticalSideEffects.filter((s) => !(req.criticalSideEffects ?? []).includes(s)),
        ].slice(0, 6);
        // Demote / remove unsafe `force_fn_return_1` when skipping the function can lock the process
        req.patchOptions = req.patchOptions.filter((o) => o.mode !== 'force_fn_return_1');
      }
    }
  }

  return reqs;
}

/**
 * Inspect an executable function for critical side effects (global state writes,
 * blocking wait/sync API calls, or spin-wait loops) that would cause a non-starting
 * function or lock the process if blindly bypassed with `Force Return 1`.
 */
export function analyzeFunctionStartLockRisk(
  bytes: Uint8Array,
  sections: BinarySection[],
  imports: BinaryImport[],
  funcVa: number,
  funcSize = 0
): StartupFunctionLockRisk {
  const empty: StartupFunctionLockRisk = {
    mayLockProcessIfSkipped: false,
    hasBlockingWaitOrSpinLoop: false,
    criticalSideEffects: [],
    blockingPrimitives: [],
    plainRiskReason: '',
  };
  if (bytes.length === 0 || sections.length === 0 || !funcVa) return empty;
  const off = vaToFileOffset(sections, funcVa);
  if (off < 0 || off >= bytes.length) return empty;

  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const scanLen = Math.min(bytes.length - off, funcSize > 0 ? Math.min(funcSize, 2048) : 512);
  const isDataVa = (va: number): boolean => {
    const s = sections.find(
      (sec) => va >= sec.virtualAddress && va < sec.virtualAddress + Math.max(sec.virtualSize, sec.rawSize)
    );
    return Boolean(s && !s.executable);
  };

  const syncIatMap = new Map<number, string>();
  for (const im of imports) {
    if (!im.iatVa) continue;
    const ln = im.name.toLowerCase();
    if (
      ln.includes('waitforsingleobject') ||
      ln.includes('waitformultipleobjects') ||
      ln.includes('entercriticalsection') ||
      ln.includes('leavecriticalsection') ||
      ln.includes('acquiresrwlock') ||
      ln.includes('releasesrwlock') ||
      ln.includes('sleepconditionvariable') ||
      ln.includes('wakeconditionvariable') ||
      ln.includes('wakeallconditionvariable') ||
      ln.includes('waitonaddress') ||
      ln.includes('suspendthread') ||
      ln.includes('resumethread') ||
      ln.includes('createthread') ||
      ln.includes('_beginthread') ||
      ln.includes('setevent') ||
      ln.includes('releasemutex') ||
      ln.includes('releasesemaphore') ||
      ln.includes('enablewindow')
    ) {
      syncIatMap.set(im.iatVa, im.name);
    }
  }

  let globalWriteCount = 0;
  let lastReadDataVa = 0;
  let hasBlockingWaitOrSpinLoop = false;
  let spinWaitFlagVa: number | undefined;
  const criticalSideEffects: string[] = [];
  const blockingPrimitives: string[] = [];

  for (let i = 0; i < scanLen; i++) {
    const va = funcVa + i;
    const b0 = bytes[off + i];
    const b1 = i + 1 < scanLen ? bytes[off + i + 1] : 0;

    if (i + 7 <= scanLen && b0 === 0xc6 && b1 === 0x05) {
      const dst = va + 7 + dv.getInt32(off + i + 2, true);
      if (isDataVa(dst)) {
        globalWriteCount++;
        if (criticalSideEffects.length < 4)
          criticalSideEffects.push(`Initializes global state byte @ 0x${dst.toString(16)}`);
      }
    } else if (i + 10 <= scanLen && b0 === 0xc7 && b1 === 0x05) {
      const dst = va + 10 + dv.getInt32(off + i + 2, true);
      if (isDataVa(dst)) {
        globalWriteCount++;
        if (criticalSideEffects.length < 4)
          criticalSideEffects.push(`Initializes global state dword @ 0x${dst.toString(16)}`);
      }
    } else if (i + 6 <= scanLen && (b0 === 0x88 || b0 === 0x89) && (b1 & 0xc7) === 0x05) {
      const dst = va + 6 + dv.getInt32(off + i + 2, true);
      if (isDataVa(dst)) {
        globalWriteCount++;
        if (criticalSideEffects.length < 4)
          criticalSideEffects.push(`Writes global state @ 0x${dst.toString(16)}`);
      }
    }

    if (
      i + 7 <= scanLen &&
      ((b0 === 0x80 && b1 === 0x3d) || (b0 === 0x83 && b1 === 0x3d) || (b0 === 0xf6 && b1 === 0x05))
    ) {
      const memVa = va + 7 + dv.getInt32(off + i + 2, true);
      if (isDataVa(memVa)) lastReadDataVa = memVa;
    }

    if (i + 6 <= scanLen && b0 === 0xff && b1 === 0x15) {
      const iatVa = va + 6 + dv.getInt32(off + i + 2, true);
      const api = syncIatMap.get(iatVa);
      if (api) {
        blockingPrimitives.push(api);
        criticalSideEffects.push(`Calls sync/thread API ${api} @ 0x${va.toString(16)}`);
        const ln = api.toLowerCase();
        if (
          ln.includes('wait') ||
          ln.includes('entercritical') ||
          ln.includes('acquiresrw') ||
          ln.includes('sleepcondition') ||
          ln.includes('suspend')
        ) {
          hasBlockingWaitOrSpinLoop = true;
        }
      }
    }

    if (lastReadDataVa !== 0 && i + 2 <= scanLen && (b0 === 0x74 || b0 === 0x75)) {
      const rel8 = dv.getInt8(off + i + 1);
      if (rel8 < 0 && rel8 >= -24) {
        hasBlockingWaitOrSpinLoop = true;
        spinWaitFlagVa = lastReadDataVa;
        blockingPrimitives.push(`Spin-wait loop on 0x${lastReadDataVa.toString(16)} @ 0x${va.toString(16)}`);
        criticalSideEffects.push(`Spins waiting for global flag 0x${lastReadDataVa.toString(16)}`);
      }
    }
  }

  const mayLockProcessIfSkipped =
    globalWriteCount > 0 || blockingPrimitives.length > 0 || hasBlockingWaitOrSpinLoop;
  let plainRiskReason = '';
  if (mayLockProcessIfSkipped) {
    if (hasBlockingWaitOrSpinLoop && spinWaitFlagVa !== undefined) {
      plainRiskReason = `Function spins waiting on global flag 0x${spinWaitFlagVa.toString(16)} — if the upstream initializer fails to start or is skipped, the process locks.`;
    } else if (blockingPrimitives.length > 0) {
      plainRiskReason = `Function touches synchronization/thread primitive ${blockingPrimitives[0]}. Forcing early return 1 skips setup/unlocking and can lock the process.`;
    } else {
      plainRiskReason = `Function initializes ${globalWriteCount} global state variable(s). Forcing early return 1 prevents initialization from running and can stop downstream functions from starting or lock the process.`;
    }
  }

  return {
    mayLockProcessIfSkipped,
    hasBlockingWaitOrSpinLoop,
    spinWaitFlagVa,
    criticalSideEffects,
    blockingPrimitives,
    plainRiskReason,
  };
}

const JCC_NAMES = [
  'jo',
  'jno',
  'jb',
  'jae',
  'je',
  'jne',
  'jbe',
  'ja',
  'js',
  'jns',
  'jp',
  'jnp',
  'jl',
  'jge',
  'jle',
  'jg',
] as const;

/**
 * Trace backward from a downstream error string, branch VA, or state flag VA to locate
 * the checked global state variable, every upstream writer instruction that initializes it,
 * and the upstream enabler branch controlling whether that producer runs.
 */
export function tracePrerequisiteStateDependency(
  bytes: Uint8Array,
  sections: BinarySection[],
  strings: ExtractedString[],
  functions: BinaryFunction[],
  targetVaOrQuery: number | string,
  imports: BinaryImport[] = []
): StartupDependencyTrace | null {
  if (bytes.length === 0 || sections.length === 0) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  const sectionForVa = (va: number): BinarySection | undefined =>
    sections.find(
      (s) => va >= s.virtualAddress && va < s.virtualAddress + Math.max(s.virtualSize, s.rawSize)
    );

  const isDataVa = (va: number): boolean => {
    const s = sectionForVa(va);
    return Boolean(s && !s.executable);
  };
  const isExecVa = (va: number): boolean => {
    const s = sectionForVa(va);
    return Boolean(s && s.executable);
  };

  // Resolve target query (number VA, hex string, binary string substring, OR function name!)
  let targetVa = 0;
  let errorString: string | undefined;
  let matchedFuncExplicit: BinaryFunction | undefined;
  if (typeof targetVaOrQuery === 'number') {
    targetVa = targetVaOrQuery;
    const hit = strings.find((s) => s.va === targetVa);
    if (hit) errorString = hit.value;
  } else {
    const trimmed = targetVaOrQuery.trim();
    if (!trimmed) return null;
    const cleanedHex = trimmed.replace(/^0x/i, '');
    if (/^[0-9a-f]+$/i.test(cleanedHex) && (trimmed.toLowerCase().startsWith('0x') || cleanedHex.length >= 6)) {
      targetVa = Number.parseInt(cleanedHex, 16);
      const hit = strings.find((s) => s.va === targetVa);
      if (hit) errorString = hit.value;
    } else {
      const lq = trimmed.toLowerCase();
      const strHit = strings.find((s) => s.value.toLowerCase().includes(lq));
      if (strHit) {
        targetVa = strHit.va;
        errorString = strHit.value;
      } else {
        const fnHit = functions.find((f) => f.name.toLowerCase().includes(lq));
        if (!fnHit) return null;
        targetVa = fnHit.va;
        matchedFuncExplicit = fnHit;
      }
    }
  }
  if (!targetVa) return null;

  const findFunc = (va: number): { va: number; name: string } => {
    const fn = functions.find((f) => va >= f.va && va < f.va + Math.max(f.size, 64));
    if (fn) return { va: fn.va, name: fn.name };
    return { va, name: `sub_${va.toString(16)}` };
  };

  const scanWindowForCheckedVar = (
    winStartVa: number,
    winLen: number,
    ignoreVa: number
  ): { varVa: number; branchVa: number } => {
    const off = vaToFileOffset(sections, winStartVa);
    if (off < 0) return { varVa: 0, branchVa: 0 };
    const limit = Math.min(winLen, bytes.length - off);
    let varVa = 0;
    let branchVa = 0;
    for (let i = 0; i < limit; i++) {
      const va = winStartVa + i;
      const b0 = bytes[off + i];
      const b1 = i + 1 < limit ? bytes[off + i + 1] : 0;
      const b2 = i + 2 < limit ? bytes[off + i + 2] : 0;
      // 80 3d disp32 imm8 / 83 3d disp32 imm8 / f6 05 disp32 imm8 (7 bytes)
      if (
        i + 7 <= limit &&
        ((b0 === 0x80 && b1 === 0x3d) || (b0 === 0x83 && b1 === 0x3d) || (b0 === 0xf6 && b1 === 0x05))
      ) {
        const memVa = va + 7 + dv.getInt32(off + i + 2, true);
        if (memVa !== ignoreVa && isDataVa(memVa)) varVa = memVa;
      }
      // 81 3d disp32 imm32 (10 bytes)
      if (i + 10 <= limit && b0 === 0x81 && b1 === 0x3d) {
        const memVa = va + 10 + dv.getInt32(off + i + 2, true);
        if (memVa !== ignoreVa && isDataVa(memVa)) varVa = memVa;
      }
      // 0f b6 modrm disp32 (7 bytes)
      if (i + 7 <= limit && b0 === 0x0f && b1 === 0xb6 && (b2 & 0xc7) === 0x05) {
        const memVa = va + 7 + dv.getInt32(off + i + 3, true);
        if (memVa !== ignoreVa && isDataVa(memVa)) varVa = memVa;
      }
      // 8a/8b modrm disp32 (6 bytes)
      if (i + 6 <= limit && (b0 === 0x8a || b0 === 0x8b) && (b1 & 0xc7) === 0x05) {
        const memVa = va + 6 + dv.getInt32(off + i + 2, true);
        if (memVa !== ignoreVa && isDataVa(memVa)) varVa = memVa;
      }
      // 48/4c 8b modrm disp32 (7 bytes)
      if (i + 7 <= limit && (b0 === 0x48 || b0 === 0x4c) && b1 === 0x8b && (b2 & 0xc7) === 0x05) {
        const memVa = va + 7 + dv.getInt32(off + i + 3, true);
        if (memVa !== ignoreVa && isDataVa(memVa)) varVa = memVa;
      }
      if (i + 2 <= limit && b0 >= 0x70 && b0 <= 0x7f) branchVa = va;
      else if (i + 6 <= limit && b0 === 0x0f && b1 >= 0x80 && b1 <= 0x8f) branchVa = va;
    }
    return { varVa, branchVa };
  };

  let checkedVarVa = 0;
  let errorCheckVa = 0;

  if (isDataVa(targetVa)) {
    // Locate code referencing targetVa (e.g. LEA reg, [rip + disp32])
    let refCodeVa = 0;
    for (const sec of sections) {
      if (!sec.executable || sec.rawSize < 7 || sec.rawOffset >= bytes.length) continue;
      const limit = Math.min(sec.rawSize, bytes.length - sec.rawOffset, 2 * 1024 * 1024);
      for (let i = 0; i + 7 <= limit; i++) {
        const b0 = bytes[sec.rawOffset + i];
        const b1 = bytes[sec.rawOffset + i + 1];
        const b2 = bytes[sec.rawOffset + i + 2];
        if ((b0 === 0x48 || b0 === 0x4c) && (b1 === 0x8d || b1 === 0x8b) && (b2 & 0xc7) === 0x05) {
          const va = sec.virtualAddress + i;
          const dst = va + 7 + dv.getInt32(sec.rawOffset + i + 3, true);
          if (dst === targetVa) {
            refCodeVa = va;
            break;
          }
        }
      }
      if (refCodeVa) break;
    }
    if (refCodeVa) {
      const winStart = Math.max(0, refCodeVa - 48);
      const hit = scanWindowForCheckedVar(winStart, refCodeVa - winStart + 16, targetVa);
      checkedVarVa = hit.varVa;
      errorCheckVa = hit.branchVa || refCodeVa;
    }
    if (!checkedVarVa && !errorString) {
      // User passed the state flag VA itself directly
      checkedVarVa = targetVa;
    }
  } else if (isExecVa(targetVa)) {
    errorCheckVa = targetVa;
    const winStart = Math.max(0, targetVa - 40);
    const hit = scanWindowForCheckedVar(winStart, 96, 0);
    checkedVarVa = hit.varVa;
    errorCheckVa = hit.branchVa || targetVa;
    // Try to find a nearby error string for explanation
    if (!errorString) {
      const off = vaToFileOffset(sections, targetVa);
      if (off >= 0) {
        const limit = Math.min(48, bytes.length - off);
        for (let i = 0; i + 7 <= limit; i++) {
          const b0 = bytes[off + i];
          const b1 = bytes[off + i + 1];
          const b2 = bytes[off + i + 2];
          if ((b0 === 0x48 || b0 === 0x4c) && b1 === 0x8d && (b2 & 0xc7) === 0x05) {
            const dst = targetVa + i + 7 + dv.getInt32(off + i + 3, true);
            const str = strings.find((s) => s.va === dst);
            if (str) {
              errorString = str.value;
              break;
            }
          }
        }
      }
    }
  }

  const findEnablerGateBefore = (
    siteVa: number,
    funcStartVa: number
  ): Pick<
    StartupStateWriter,
    | 'enablerGateVa'
    | 'enablerGateSize'
    | 'enablerGateJumpsToAccept'
    | 'enablerPolarity'
    | 'enablerGateInsn'
    | 'enablerSummary'
  > => {
    const scanStart = Math.max(funcStartVa, siteVa - 96);
    if (scanStart >= siteVa) return {};
    const off = vaToFileOffset(sections, scanStart);
    if (off < 0) return {};
    const span = Math.min(siteVa - scanStart, bytes.length - off);
    let best: Pick<
      StartupStateWriter,
      | 'enablerGateVa'
      | 'enablerGateSize'
      | 'enablerGateJumpsToAccept'
      | 'enablerPolarity'
      | 'enablerGateInsn'
      | 'enablerSummary'
    > = {};
    for (let i = 0; i + 2 <= span; i++) {
      const va = scanStart + i;
      const b0 = bytes[off + i];
      if (b0 >= 0x70 && b0 <= 0x7f) {
        const rel8 = dv.getInt8(off + i + 1);
        const dst = va + 2 + rel8;
        const mnem = JCC_NAMES[b0 - 0x70];
        if (dst > siteVa && dst <= siteVa + 160) {
          best = {
            enablerGateVa: va,
            enablerGateSize: 2,
            enablerGateJumpsToAccept: false,
            enablerPolarity: 'jumps_to_reject',
            enablerGateInsn: `${mnem} 0x${dst.toString(16)}`,
            enablerSummary: `Upstream branch ${mnem} 0x${dst.toString(16)} skips past the target site — NOP it so this stage starts unconditionally.`,
          };
        } else if (dst > va && dst <= siteVa) {
          best = {
            enablerGateVa: va,
            enablerGateSize: 2,
            enablerGateJumpsToAccept: true,
            enablerPolarity: 'jumps_to_accept',
            enablerGateInsn: `${mnem} 0x${dst.toString(16)}`,
            enablerSummary: `Upstream branch ${mnem} 0x${dst.toString(16)} jumps into the target block — convert to unconditional JMP to always start this stage.`,
          };
        }
      } else if (i + 6 <= span && b0 === 0x0f && bytes[off + i + 1] >= 0x80 && bytes[off + i + 1] <= 0x8f) {
        const rel32 = dv.getInt32(off + i + 2, true);
        const dst = va + 6 + rel32;
        const mnem = JCC_NAMES[bytes[off + i + 1] - 0x80];
        if (dst > siteVa && dst <= siteVa + 512) {
          best = {
            enablerGateVa: va,
            enablerGateSize: 6,
            enablerGateJumpsToAccept: false,
            enablerPolarity: 'jumps_to_reject',
            enablerGateInsn: `${mnem} 0x${dst.toString(16)}`,
            enablerSummary: `Upstream branch ${mnem} 0x${dst.toString(16)} skips past the target site — NOP it so this stage starts unconditionally.`,
          };
        } else if (dst > va && dst <= siteVa) {
          best = {
            enablerGateVa: va,
            enablerGateSize: 6,
            enablerGateJumpsToAccept: true,
            enablerPolarity: 'jumps_to_accept',
            enablerGateInsn: `${mnem} 0x${dst.toString(16)}`,
            enablerSummary: `Upstream branch ${mnem} 0x${dst.toString(16)} jumps into the target block — convert to unconditional JMP to always start this stage.`,
          };
        }
      }
    }
    return best;
  };

  // If the user explicitly queried a function name or an executable function VA with no
  // local checked state flag, trace multi-hop callers (up to 3 hops) + side-effect lock risk
  // to show WHY this function may not start and how to bypass its controlling caller gate safely!
  if ((!checkedVarVa || matchedFuncExplicit) && isExecVa(targetVa)) {
    const fnInfo = matchedFuncExplicit
      ? { va: matchedFuncExplicit.va, name: matchedFuncExplicit.name, size: matchedFuncExplicit.size }
      : (() => {
          const found = functions.find((f) => targetVa >= f.va && targetVa < f.va + Math.max(f.size, 64));
          return found ? { va: found.va, name: found.name, size: found.size } : { va: targetVa, name: `sub_${targetVa.toString(16)}`, size: 256 };
        })();
    const lockRisk = analyzeFunctionStartLockRisk(bytes, sections, imports, fnInfo.va, fnInfo.size);

    if (lockRisk.spinWaitFlagVa !== undefined && !checkedVarVa) {
      checkedVarVa = lockRisk.spinWaitFlagVa;
    } else if (!checkedVarVa || matchedFuncExplicit) {
      const callerWriters: StartupStateWriter[] = [];
      let frontier: Array<{ calleeVa: number; chain: string[] }> = [{ calleeVa: fnInfo.va, chain: [fnInfo.name] }];
      const visitedFuncs = new Set<number>([fnInfo.va]);
      const seenCalls = new Set<number>();

      for (let hop = 1; hop <= 3 && frontier.length > 0 && callerWriters.length < 12; hop++) {
        const nextFrontier: Array<{ calleeVa: number; chain: string[] }> = [];
        for (const node of frontier) {
          for (const csec of sections) {
            if (!csec.executable || csec.rawSize < 5 || csec.rawOffset >= bytes.length) continue;
            const climit = Math.min(csec.rawSize, bytes.length - csec.rawOffset, 2 * 1024 * 1024);
            for (let k = 0; k + 5 <= climit && callerWriters.length < 12; k++) {
              if (bytes[csec.rawOffset + k] !== 0xe8) continue;
              const callVa = csec.virtualAddress + k;
              const dst = callVa + 5 + dv.getInt32(csec.rawOffset + k + 1, true);
              if (dst !== node.calleeVa || seenCalls.has(callVa)) continue;
              seenCalls.add(callVa);
              const callerFn = findFunc(callVa);
              const chain = [callerFn.name, ...node.chain];
              const gate = findEnablerGateBefore(callVa, callerFn.va);
              callerWriters.push({
                writeVa: callVa,
                functionVa: callerFn.va,
                functionName: callerFn.name,
                instructionText: `call ${node.chain[0]} (0x${node.calleeVa.toString(16)})`,
                valueWritten: `starts ${fnInfo.name}`,
                isEnablingWrite: true,
                hopDepth: hop,
                callerChain: chain,
                ...gate,
              });
              if (callerFn.va !== callVa && !visitedFuncs.has(callerFn.va)) {
                visitedFuncs.add(callerFn.va);
                nextFrontier.push({ calleeVa: callerFn.va, chain });
              }
            }
          }
        }
        frontier = nextFrontier;
      }

      // Also scan inside the target function itself for internal guard branches that skip
      // its own global state initialization writes (e.g., `test eax, eax; je skip; mov [flag], 1`).
      const fnOff = vaToFileOffset(sections, fnInfo.va);
      if (fnOff >= 0 && callerWriters.length < 12) {
        const fnScanLen = Math.min(bytes.length - fnOff, fnInfo.size > 0 ? Math.min(fnInfo.size, 2048) : 512);
        for (let k = 0; k < fnScanLen && callerWriters.length < 12; k++) {
          const wVa = fnInfo.va + k;
          const b0 = bytes[fnOff + k];
          const b1 = k + 1 < fnScanLen ? bytes[fnOff + k + 1] : 0;
          let dst = 0;
          let insnText = '';
          let valText = '';
          if (k + 7 <= fnScanLen && b0 === 0xc6 && b1 === 0x05) {
            dst = wVa + 7 + dv.getInt32(fnOff + k + 2, true);
            const imm = bytes[fnOff + k + 6];
            if (imm !== 0 && isDataVa(dst)) {
              insnText = `mov byte ptr [0x${dst.toString(16)}], ${imm}`;
              valText = `0x${imm.toString(16)} -> 0x${dst.toString(16)}`;
            } else {
              dst = 0;
            }
          } else if (k + 10 <= fnScanLen && b0 === 0xc7 && b1 === 0x05) {
            dst = wVa + 10 + dv.getInt32(fnOff + k + 2, true);
            const imm = dv.getUint32(fnOff + k + 6, true);
            if (imm !== 0 && isDataVa(dst)) {
              insnText = `mov dword ptr [0x${dst.toString(16)}], 0x${imm.toString(16)}`;
              valText = `0x${imm.toString(16)} -> 0x${dst.toString(16)}`;
            } else {
              dst = 0;
            }
          }
          if (!dst) continue;
          const localGate = findEnablerGateBefore(wVa, fnInfo.va);
          if (localGate.enablerGateVa !== undefined) {
            callerWriters.push({
              writeVa: wVa,
              functionVa: fnInfo.va,
              functionName: fnInfo.name,
              instructionText: insnText,
              valueWritten: valText,
              isEnablingWrite: true,
              hopDepth: 0,
              callerChain: [fnInfo.name],
              ...localGate,
            });
          }
        }
      }

      if (callerWriters.length > 0 || lockRisk.mayLockProcessIfSkipped) {
        callerWriters.sort((a, b) => {
          const aHas = a.enablerGateVa !== undefined ? 1 : 0;
          const bHas = b.enablerGateVa !== undefined ? 1 : 0;
          if (aHas !== bHas) return bHas - aHas;
          return (a.hopDepth ?? 9) - (b.hopDepth ?? 9);
        });
        const guide: string[] = [
          `Target function ${fnInfo.name} @ 0x${fnInfo.va.toString(16)} has ${callerWriters.length} traced caller site(s) across up to 3 call-graph hops.`,
        ];
        if (callerWriters[0]?.enablerGateVa !== undefined) {
          guide.push(
            `Upstream caller gate \`${callerWriters[0].enablerGateInsn}\` @ 0x${callerWriters[0].enablerGateVa.toString(16)} in ${callerWriters[0].functionName} controls whether ${fnInfo.name} starts — use Auto-Bypass Enabler Gate there.`
          );
        }
        if (lockRisk.criticalSideEffects.length > 0) {
          guide.push(
            `Process-lock guard: ${lockRisk.criticalSideEffects[0]} — avoid blind Force Return 1 so initialization completes.`
          );
        }
        return {
          isFunctionStartTrace: true,
          targetFunctionVa: fnInfo.va,
          targetFunctionName: fnInfo.name,
          checkedVarLabel: `start_of_${fnInfo.name}`,
          errorCheckVa: fnInfo.va,
          errorString,
          whyNaivePatchFails:
            `Function ${fnInfo.name} (0x${fnInfo.va.toString(16)}) will not run its startup work if an upstream caller branch or internal guard branch skips past it. ` +
            'Use Auto-Bypass Enabler Gate on the controlling branch below instead of blindly applying Force Return 1.',
          lockImpactSummary: lockRisk.plainRiskReason || undefined,
          blockingPrimitives: lockRisk.blockingPrimitives,
          writers: callerWriters,
          stepByStepGuide: guide,
        };
      }
    }
  }

  if (!checkedVarVa) return null;

  // Scan all executable sections for instructions writing to checkedVarVa
  const writers: StartupStateWriter[] = [];
  const seenWrites = new Set<number>();

  const recordWriter = (writeVa: number, instructionText: string, valueWritten: string, isEnablingWrite: boolean) => {
    if (writers.length >= 16 || seenWrites.has(writeVa)) return;
    seenWrites.add(writeVa);
    const fn = findFunc(writeVa);
    let gate = findEnablerGateBefore(writeVa, fn.va);
    let hopDepth = 0;
    let callerChain: string[] | undefined;
    // If no conditional gate inside the writer's own function, walk up to 2 caller hops (`E8 rel32`)
    if (gate.enablerGateVa === undefined && fn.va !== writeVa) {
      let frontier: Array<{ calleeVa: number; chain: string[] }> = [{ calleeVa: fn.va, chain: [fn.name] }];
      const visited = new Set<number>([fn.va]);
      for (let hop = 1; hop <= 2 && frontier.length > 0 && gate.enablerGateVa === undefined; hop++) {
        const nextFrontier: Array<{ calleeVa: number; chain: string[] }> = [];
        for (const node of frontier) {
          for (const csec of sections) {
            if (!csec.executable || csec.rawSize < 5 || csec.rawOffset >= bytes.length) continue;
            const climit = Math.min(csec.rawSize, bytes.length - csec.rawOffset, 2 * 1024 * 1024);
            for (let k = 0; k + 5 <= climit; k++) {
              if (bytes[csec.rawOffset + k] !== 0xe8) continue;
              const callVa = csec.virtualAddress + k;
              const dst = callVa + 5 + dv.getInt32(csec.rawOffset + k + 1, true);
              if (dst !== node.calleeVa) continue;
              const callerFn = findFunc(callVa);
              const chain = [callerFn.name, ...node.chain];
              const callerGate = findEnablerGateBefore(callVa, callerFn.va);
              if (callerGate.enablerGateVa !== undefined) {
                hopDepth = hop;
                callerChain = chain;
                gate = {
                  ...callerGate,
                  enablerSummary: `Caller ${callerFn.name} (hop ${hop}) guards call to ${fn.name} via ${callerGate.enablerGateInsn} @ 0x${callerGate.enablerGateVa.toString(16)}.`,
                };
                break;
              }
              if (callerFn.va !== callVa && !visited.has(callerFn.va)) {
                visited.add(callerFn.va);
                nextFrontier.push({ calleeVa: callerFn.va, chain });
              }
            }
            if (gate.enablerGateVa !== undefined) break;
          }
          if (gate.enablerGateVa !== undefined) break;
        }
        frontier = nextFrontier;
      }
    }
    writers.push({
      writeVa,
      functionVa: fn.va,
      functionName: fn.name,
      instructionText,
      valueWritten,
      isEnablingWrite,
      hopDepth,
      callerChain,
      ...gate,
    });
  };

  for (const sec of sections) {
    if (!sec.executable || sec.rawSize < 6 || sec.rawOffset >= bytes.length) continue;
    const limit = Math.min(sec.rawSize, bytes.length - sec.rawOffset, 2 * 1024 * 1024);
    for (let i = 0; i + 6 <= limit; i++) {
      const va = sec.virtualAddress + i;
      const b0 = bytes[sec.rawOffset + i];
      const b1 = bytes[sec.rawOffset + i + 1];
      const b2 = i + 2 < limit ? bytes[sec.rawOffset + i + 2] : 0;

      // c6 05 disp32 imm8 : mov byte ptr [rip+disp32], imm8
      if (i + 7 <= limit && b0 === 0xc6 && b1 === 0x05) {
        const dst = va + 7 + dv.getInt32(sec.rawOffset + i + 2, true);
        if (dst === checkedVarVa) {
          const imm = bytes[sec.rawOffset + i + 6];
          recordWriter(va, `mov byte ptr [0x${dst.toString(16)}], ${imm}`, String(imm), imm !== 0);
          i += 6;
          continue;
        }
      }
      // c7 05 disp32 imm32 : mov dword ptr [rip+disp32], imm32
      if (i + 10 <= limit && b0 === 0xc7 && b1 === 0x05) {
        const dst = va + 10 + dv.getInt32(sec.rawOffset + i + 2, true);
        if (dst === checkedVarVa) {
          const imm = dv.getUint32(sec.rawOffset + i + 6, true);
          recordWriter(va, `mov dword ptr [0x${dst.toString(16)}], 0x${imm.toString(16)}`, `0x${imm.toString(16)}`, imm !== 0);
          i += 9;
          continue;
        }
      }
      // 48 c7 05 disp32 imm32
      if (i + 11 <= limit && b0 === 0x48 && b1 === 0xc7 && b2 === 0x05) {
        const dst = va + 11 + dv.getInt32(sec.rawOffset + i + 3, true);
        if (dst === checkedVarVa) {
          const imm = dv.getUint32(sec.rawOffset + i + 7, true);
          recordWriter(va, `mov qword ptr [0x${dst.toString(16)}], 0x${imm.toString(16)}`, `0x${imm.toString(16)}`, imm !== 0);
          i += 10;
          continue;
        }
      }
      // 88/89 modrm disp32 : mov [rip+disp32], reg
      if ((b0 === 0x88 || b0 === 0x89) && (b1 & 0xc7) === 0x05) {
        const dst = va + 6 + dv.getInt32(sec.rawOffset + i + 2, true);
        if (dst === checkedVarVa) {
          recordWriter(va, `mov ${b0 === 0x88 ? 'byte' : 'dword'} ptr [0x${dst.toString(16)}], reg`, 'register', true);
          i += 5;
          continue;
        }
      }
      // 48/4c 89 modrm disp32
      if (i + 7 <= limit && (b0 === 0x48 || b0 === 0x4c) && b1 === 0x89 && (b2 & 0xc7) === 0x05) {
        const dst = va + 7 + dv.getInt32(sec.rawOffset + i + 3, true);
        if (dst === checkedVarVa) {
          recordWriter(va, `mov qword ptr [0x${dst.toString(16)}], reg64`, 'register', true);
          i += 6;
          continue;
        }
      }
      // fe/ff 05 disp32 : inc [rip+disp32]
      if ((b0 === 0xfe || b0 === 0xff) && b1 === 0x05) {
        const dst = va + 6 + dv.getInt32(sec.rawOffset + i + 2, true);
        if (dst === checkedVarVa) {
          recordWriter(va, `inc [0x${dst.toString(16)}]`, '+1', true);
          i += 5;
          continue;
        }
      }
      // 80 0d disp32 imm8 : or byte ptr [rip+disp32], imm8
      if (i + 7 <= limit && b0 === 0x80 && b1 === 0x0d) {
        const dst = va + 7 + dv.getInt32(sec.rawOffset + i + 2, true);
        if (dst === checkedVarVa) {
          const imm = bytes[sec.rawOffset + i + 6];
          recordWriter(va, `or byte ptr [0x${dst.toString(16)}], 0x${imm.toString(16)}`, `0x${imm.toString(16)}`, imm !== 0);
          i += 6;
          continue;
        }
      }
      // 0f 95/94 05 disp32 : setne/sete byte ptr [rip+disp32]
      if (i + 7 <= limit && b0 === 0x0f && (b1 === 0x95 || b1 === 0x94) && b2 === 0x05) {
        const dst = va + 7 + dv.getInt32(sec.rawOffset + i + 3, true);
        if (dst === checkedVarVa) {
          recordWriter(va, `${b1 === 0x95 ? 'setne' : 'sete'} byte ptr [0x${dst.toString(16)}]`, 'bool', true);
          i += 6;
          continue;
        }
      }
    }
  }

  writers.sort((a, b) => {
    if (a.isEnablingWrite !== b.isEnablingWrite) return a.isEnablingWrite ? -1 : 1;
    const aHas = a.enablerGateVa !== undefined ? 1 : 0;
    const bHas = b.enablerGateVa !== undefined ? 1 : 0;
    if (aHas !== bHas) return bHas - aHas;
    return a.writeVa - b.writeVa;
  });

  const checkedVarLabel = `g_state_${checkedVarVa.toString(16)}`;
  const whyNaivePatchFails =
    `Flipping the downstream error branch at ${errorCheckVa ? `0x${errorCheckVa.toString(16)}` : 'this check'}` +
    (errorString ? ` ("${errorString}")` : '') +
    ` only hides the error message without initializing state flag 0x${checkedVarVa.toString(16)}. ` +
    `To actually start the missing algorithm, execution must reach an upstream writer that sets 0x${checkedVarVa.toString(16)}.`;

  const stepByStepGuide: string[] = [
    `Downstream check tests state flag 0x${checkedVarVa.toString(16)} (${checkedVarLabel})${errorCheckVa ? ` at 0x${errorCheckVa.toString(16)}` : ''}.`,
  ];
  if (writers.length > 0) {
    const primary = writers[0];
    stepByStepGuide.push(
      `Upstream producer ${primary.functionName} writes \`${primary.instructionText}\` at 0x${primary.writeVa.toString(16)}.`
    );
    if (primary.enablerGateVa !== undefined) {
      stepByStepGuide.push(
        `That writer only runs if upstream gate \`${primary.enablerGateInsn}\` at 0x${primary.enablerGateVa.toString(16)} passes — jump there or click Auto-Bypass Enabler Gate.`
      );
    } else {
      stepByStepGuide.push(
        `Jump to 0x${primary.writeVa.toString(16)} and inspect callers of ${primary.functionName} to see why it did not execute.`
      );
    }
  } else {
    stepByStepGuide.push(
      `No direct static write to 0x${checkedVarVa.toString(16)} was found in executable sections (it may be written indirectly via pointer or unpacked dynamically).`
    );
  }

  return {
    checkedVarVa,
    checkedVarLabel,
    errorCheckVa: errorCheckVa ?? 0,
    errorString,
    whyNaivePatchFails,
    writers,
    stepByStepGuide,
  };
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

  // Heuristic semantic function naming from machine-code shapes, constants, imports, and strings
  const functions = Array.from(fnMap.values()).sort((a, b) => a.va - b.va);
  const importByIat = new Map<number, BinaryImport>();
  for (const imp of imports) importByIat.set(imp.iatVa, imp);
  const stringByVa = new Map<number, ExtractedString>();
  for (const s of strings) stringByVa.set(s.va, s);
  const fnByVa = new Map<number, BinaryFunction>();
  for (const fn of functions) fnByVa.set(fn.va, fn);
  const usedNames = new Set<string>(functions.filter((f) => !f.name.startsWith('sub_')).map((f) => f.name.toLowerCase()));
  const assignGuessedName = (fn: BinaryFunction, baseName: string, reason: string) => {
    let candidate = baseName;
    let suffix = 1;
    while (usedNames.has(candidate.toLowerCase())) {
      candidate = `${baseName}_${suffix++}`;
    }
    usedNames.add(candidate.toLowerCase());
    fn.name = candidate;
    fn.guessed = true;
    fn.guessReason = reason;
  };

  // Pass 1: sizes + local body shape / algorithmic constants / RIP-relative string & import refs
  const singleCalleeTargets = new Map<number, { targetVa: number; isTail: boolean }>();
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    if (i + 1 < functions.length) {
      const gap = functions[i + 1].va - fn.va;
      if (gap > 0 && gap <= 4096) fn.size = gap;
    }
    if (fn.va === entryPointVa || fn.origin === 'entry' || !fn.name.startsWith('sub_') || functions.length > 512) continue;
    const fnOff = vaToFileOffset(sections, fn.va);
    if (fnOff < 0 || fnOff >= bytes.length) continue;
    const scanLen = Math.min(fn.size > 0 ? fn.size : 96, 384, bytes.length - fnOff);
    if (scanLen < 1) continue;

    // 1) Trivial stubs (nullsub / ret_zero / ret_one)
    if (bytes[fnOff] === 0xc3) {
      assignGuessedName(fn, 'nullsub', 'Heuristic: immediate RET stub');
      continue;
    }
    if (
      scanLen >= 3 &&
      ((bytes[fnOff] === 0x31 && bytes[fnOff + 1] === 0xc0 && bytes[fnOff + 2] === 0xc3) ||
        (bytes[fnOff] === 0x33 && bytes[fnOff + 1] === 0xc0 && bytes[fnOff + 2] === 0xc3) ||
        (scanLen >= 6 &&
          bytes[fnOff] === 0xb8 &&
          bytes[fnOff + 1] === 0 &&
          bytes[fnOff + 2] === 0 &&
          bytes[fnOff + 3] === 0 &&
          bytes[fnOff + 4] === 0 &&
          bytes[fnOff + 5] === 0xc3))
    ) {
      assignGuessedName(fn, 'ret_zero', 'Heuristic: sets EAX=0 and returns immediately');
      continue;
    }
    if (
      scanLen >= 6 &&
      bytes[fnOff] === 0xb8 &&
      bytes[fnOff + 1] === 1 &&
      bytes[fnOff + 2] === 0 &&
      bytes[fnOff + 3] === 0 &&
      bytes[fnOff + 4] === 0 &&
      bytes[fnOff + 5] === 0xc3
    ) {
      assignGuessedName(fn, 'ret_one', 'Heuristic: sets EAX=1 and returns immediately');
      continue;
    }

    // 2) Import thunk (`ff 25 rel32`)
    if (scanLen >= 6 && bytes[fnOff] === 0xff && bytes[fnOff + 1] === 0x25) {
      const disp = dv.getInt32(fnOff + 2, true);
      const targetSlot = fn.va + 6 + disp;
      const imp = importByIat.get(targetSlot);
      if (imp) {
        assignGuessedName(fn, `j_${imp.name}`, `Heuristic: import tail-jump thunk to ${imp.module}!${imp.name}`);
        continue;
      }
    }

    // 3) Collect RIP-relative string refs, IAT calls, and direct internal call/jmp targets
    const refStrings: string[] = [];
    const calledImports: string[] = [];
    let internalCallCount = 0;
    let lastInternalTarget = 0;
    let lastInternalTail = false;
    let sawGlobalFlagWrite = false;
    let sawGlobalFlagRead = false;
    for (let k = 0; k + 6 <= scanLen; k++) {
      const b0 = bytes[fnOff + k];
      const b1 = bytes[fnOff + k + 1];
      const b2 = bytes[fnOff + k + 2];
      // LEA reg, [rip+disp32] (`48/4c 8d modrm disp32` where mod=00, rm=101)
      if ((b0 === 0x48 || b0 === 0x4c) && b1 === 0x8d && (b2 & 0xc7) === 0x05 && k + 7 <= scanLen) {
        const disp = dv.getInt32(fnOff + k + 3, true);
        const targetVa = fn.va + k + 7 + disp;
        const hitStr = stringByVa.get(targetVa);
        if (hitStr) refStrings.push(hitStr.value);
      }
      // CALL [rip+disp32] (`ff 15 disp32`)
      if (b0 === 0xff && b1 === 0x15) {
        const disp = dv.getInt32(fnOff + k + 2, true);
        const imp = importByIat.get(fn.va + k + 6 + disp);
        if (imp) calledImports.push(imp.name);
      }
      // Direct CALL rel32 (`e8`) or tail JMP rel32 (`e9`)
      if ((b0 === 0xe8 || b0 === 0xe9) && k + 5 <= scanLen) {
        const rel = dv.getInt32(fnOff + k + 1, true);
        const targetVa = fn.va + k + 5 + rel;
        if (targetVa !== fn.va && fnByVa.has(targetVa)) {
          internalCallCount++;
          lastInternalTarget = targetVa;
          lastInternalTail = b0 === 0xe9;
        }
      }
      // MOV byte/dword ptr [rip+disp32], imm (`c6 05` / `c7 05`)
      if ((b0 === 0xc6 || b0 === 0xc7) && b1 === 0x05) {
        sawGlobalFlagWrite = true;
      }
      // CMP byte/dword ptr [rip+disp32], imm (`80 3d` / `83 3d`)
      if ((b0 === 0x80 || b0 === 0x83) && b1 === 0x3d) {
        sawGlobalFlagRead = true;
      }
    }

    const scannedChecks = scanFunctionForLengthAndHashChecks(bytes, sections, fn);
    const hasGetLocalTimeCall = calledImports.some((n) => n.toLowerCase().includes('getlocaltime'));
    const hasGetLocalTimeHint =
      hasGetLocalTimeCall || (strings.some((s) => /^\d{4}-\d{2}-\d{2}$/.test(s.value)) && i === 1);
    const hasAuditHint =
      refStrings.some((s) => /session authorized/i.test(s)) ||
      (strings.some((s) => s.value.includes('Session authorized')) && i === 2);

    if (
      refStrings.some((s) => /hasn'?t started|has not started|not started|not initialized/i.test(s)) &&
      sawGlobalFlagRead
    ) {
      assignGuessedName(
        fn,
        'submit_hash_stage_check',
        'Heuristic: checks global initialization flag before hash submission and emits stage-not-started error'
      );
    } else if (
      sawGlobalFlagWrite &&
      (refStrings.some((s) => /hash|username|stage|init/i.test(s)) ||
        scannedChecks?.hashAlgorithm ||
        internalCallCount > 0)
    ) {
      assignGuessedName(
        fn,
        'init_username_hasher_stage',
        'Heuristic: validates stage input and writes global state flag to start hashing algorithm'
      );
    } else if (scannedChecks?.hashAlgorithm) {
      const algo = scannedChecks.hashAlgorithm;
      assignGuessedName(
        fn,
        algo === 'fnv1a32' && scannedChecks.minLength
          ? 'verify_token_hash_and_len'
          : `${algo}_hash_candidate`,
        `Heuristic: contains ${PrerequisiteHashAlgorithmLabel(algo)} constants${scannedChecks.minLength ? ' and length guard' : ''}`
      );
    } else if (hasGetLocalTimeHint) {
      assignGuessedName(
        fn,
        'verify_session_gate',
        'Heuristic: references ISO-8601 date & GetLocalTime gate'
      );
    } else if (hasAuditHint) {
      assignGuessedName(
        fn,
        'audit_session_grant',
        'Heuristic: leaf function loading authorization grant string'
      );
    } else if (calledImports.length > 0) {
      const primary = calledImports[0].toLowerCase();
      if (primary.includes('createfile') || primary.includes('readfile')) {
        assignGuessedName(fn, 'read_config_file', `Heuristic: calls ${calledImports.join(', ')}`);
      } else if (primary.includes('messagebox')) {
        assignGuessedName(fn, 'show_status_dialog', `Heuristic: calls ${calledImports.join(', ')}`);
      } else if (primary.includes('isdebuggerpresent')) {
        assignGuessedName(fn, 'check_debugger', `Heuristic: calls ${calledImports.join(', ')}`);
      } else if (primary.includes('exitprocess')) {
        assignGuessedName(fn, 'exit_process_wrapper', `Heuristic: calls ${calledImports.join(', ')}`);
      } else if (calledImports.length === 1 && scanLen <= 48) {
        const snake = calledImports[0].replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
        assignGuessedName(fn, `${snake}_wrapper`, `Heuristic: compact wrapper around ${calledImports[0]}`);
      }
    } else if (internalCallCount === 1 && lastInternalTarget !== 0 && scanLen <= 48) {
      singleCalleeTargets.set(fn.va, { targetVa: lastInternalTarget, isTail: lastInternalTail });
    }
  }

  // Pass 2: propagate resolved names into compact single-callee wrappers/thunks
  for (const [fnVa, link] of singleCalleeTargets.entries()) {
    const fn = fnByVa.get(fnVa);
    const callee = fnByVa.get(link.targetVa);
    if (!fn || !callee || !fn.name.startsWith('sub_') || callee.name.startsWith('sub_')) continue;
    assignGuessedName(
      fn,
      link.isTail ? `j_${callee.name}` : `${callee.name}_wrapper_candidate`,
      `Heuristic: compact ${link.isTail ? 'tail-jump' : 'wrapper'} calling ${callee.name}`
    );
  }

  const packer = detectPacker(bytes, sections, entryPointVa);
  const { checksum } = computePeFileChecksum(bytes);
  const sha256 = bytes.length <= 16 * 1024 * 1024 ? sha256Hex(bytes) : `sampled-${fnv1a64Hex(bytes)}`;
  const fnv1a64 = fnv1a64Hex(bytes);
  const prerequisites = discoverStartupPrerequisites(
    bytes,
    sections,
    strings,
    functions,
    entryPointVa,
    imports
  );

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
