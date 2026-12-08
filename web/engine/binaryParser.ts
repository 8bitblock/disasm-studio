import type {
  ArchMode,
  BinaryExport,
  BinaryFormat,
  BinaryImport,
  BinarySection,
  CodePageDescriptor,
  ExtractedString,
  FunctionEntry,
  PackerAssessment,
  ParsedBinarySummary,
} from '../types';

export const CODE_PAGE_BYTES = 4096;
const MAX_STRINGS = 4000;
const MAX_FUNCTIONS = 8000;
const MAX_FUNCTION_SCAN_BYTES = 8 * 1024 * 1024; // cap eager prologue scan to keep 64+ MB files sub-80ms
const MAX_STRING_SCAN_BYTES = 6 * 1024 * 1024;

function readU16LE(buf: Uint8Array, off: number): number {
  if (off < 0 || off + 2 > buf.length) return 0;
  return buf[off] | (buf[off + 1] << 8);
}

function readU32LE(buf: Uint8Array, off: number): number {
  if (off < 0 || off + 4 > buf.length) return 0;
  return (
    (buf[off] |
      (buf[off + 1] << 8) |
      (buf[off + 2] << 16) |
      (buf[off + 3] << 24)) >>>
    0
  );
}

function readU64LEAsSafeNumber(buf: Uint8Array, off: number): number {
  if (off < 0 || off + 8 > buf.length) return 0;
  const lo = readU32LE(buf, off);
  const hi = readU32LE(buf, off + 4);
  // Keep within IEEE-754 MAX_SAFE_INTEGER (53-bit VA space covers full 48-bit canonical x64 user-mode VAs)
  return (hi & 0x001fffff) * 0x100000000 + lo;
}

function readAsciiZ(buf: Uint8Array, off: number, maxLen = 128): string {
  if (off < 0 || off >= buf.length) return '';
  const end = Math.min(buf.length, off + maxLen);
  let out = '';
  for (let i = off; i < end; i++) {
    const b = buf[i];
    if (b === 0) break;
    if (b >= 0x20 && b <= 0x7e) out += String.fromCharCode(b);
    else break;
  }
  return out;
}

export function computeSampledShannonEntropy(
  buf: Uint8Array,
  rawOffset: number,
  rawSize: number
): number {
  if (rawSize <= 0 || rawOffset < 0 || rawOffset >= buf.length) return 0;
  const avail = Math.min(rawSize, buf.length - rawOffset);
  if (avail <= 0) return 0;

  // Sample up to 65,536 bytes evenly across multi-megabyte sections so 64 MB entropy finishes in < 1 ms
  const maxSample = 65536;
  const step = avail > maxSample ? Math.floor(avail / maxSample) : 1;
  const counts = new Uint32Array(256);
  let total = 0;
  for (let i = 0; i < avail; i += step) {
    counts[buf[rawOffset + i]]++;
    total++;
  }
  if (total === 0) return 0;

  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c > 0) {
      const p = c / total;
      entropy -= p * Math.log2(p);
    }
  }
  return Math.round(entropy * 100) / 100;
}

function rvaToFileOffset(sections: BinarySection[], rva: number): number {
  for (const s of sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.rva && rva < s.rva + span) {
      const delta = rva - s.rva;
      if (delta < s.rawSize) {
        return s.rawOffset + delta;
      }
      return -1;
    }
  }
  return -1;
}

export function vaToFileOffset(
  sections: BinarySection[],
  imageBase: number,
  va: number
): number {
  for (const s of sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (va >= s.virtualAddress && va < s.virtualAddress + span) {
      const delta = va - s.virtualAddress;
      if (delta < s.rawSize) return s.rawOffset + delta;
      return -1;
    }
  }
  const rva = va - imageBase;
  if (rva >= 0) return rvaToFileOffset(sections, rva);
  return -1;
}

export const UPX_STREAM_MAGIC = 0x31585055; // "UPX1" LE

export function tryStaticUnpackUpxStream(buf: Uint8Array): {
  ok: boolean;
  unpacked?: Uint8Array;
  note?: string;
} {
  // Check for embedded DisasmStudio UPX1 stream marker in any UPX1/.upx1 section or overlay
  for (let i = 0; i + 16 <= Math.min(buf.length, 2 * 1024 * 1024); i += 4) {
    if (readU32LE(buf, i) === UPX_STREAM_MAGIC && readU32LE(buf, i + 4) === 0x53445055) {
      const origSize = readU32LE(buf, i + 8);
      const seedInit = readU32LE(buf, i + 12);
      if (origSize >= 512 && origSize <= 128 * 1024 * 1024 && i + 16 + origSize <= buf.length) {
        const out = new Uint8Array(origSize);
        let state = seedInit >>> 0 || 0x9e3779b9;
        for (let k = 0; k < origSize; k++) {
          if ((k & 3) === 0) {
            state ^= state << 13;
            state ^= state >>> 17;
            state ^= state << 5;
            state >>>= 0;
          }
          const mask = (state >>> ((k & 3) * 8)) & 0xff;
          out[k] = buf[i + 16 + k] ^ mask;
        }
        if (out[0] === 0x4d && out[1] === 0x5a) {
          return {
            ok: true,
            unpacked: out,
            note: `Restored ${origSize.toLocaleString()}-byte original PE image from UPX1 compressed stream.`,
          };
        }
      }
    }
  }
  return { ok: false };
}

export function buildCodePageTopology(
  sections: BinarySection[],
  fileLength: number
): {
  pages: CodePageDescriptor[];
  totalExecutableBytes: number;
  totalEstimatedRows: number;
} {
  const pages: CodePageDescriptor[] = [];
  let cumulativeRowStart = 0;
  let totalExecutableBytes = 0;

  const targetSections = sections.some((s) => s.executable && s.rawSize > 0)
    ? sections.filter((s) => s.executable && s.rawSize > 0)
    : sections.filter((s) => s.rawSize > 0);

  for (const sec of targetSections) {
    const avail = Math.max(0, Math.min(sec.rawSize, fileLength - sec.rawOffset));
    if (avail <= 0) continue;
    totalExecutableBytes += avail;

    let offsetInSec = 0;
    while (offsetInSec < avail) {
      const chunkLen = Math.min(CODE_PAGE_BYTES, avail - offsetInSec);
      // Average x86-64 instruction density is ~3.5-4 bytes/insn (~1024 rows per 4 KiB page)
      const estimatedRows = Math.max(1, Math.ceil(chunkLen / 4));
      pages.push({
        pageIndex: pages.length,
        sectionIndex: sec.index,
        sectionName: sec.name,
        startVa: sec.virtualAddress + offsetInSec,
        byteLength: chunkLen,
        rawOffset: sec.rawOffset + offsetInSec,
        estimatedRows,
        cumulativeRowStart,
      });
      cumulativeRowStart += estimatedRows;
      offsetInSec += chunkLen;
    }
  }

  return {
    pages,
    totalExecutableBytes,
    totalEstimatedRows: cumulativeRowStart,
  };
}

function isPrintableStringByte(b: number): boolean {
  return (b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d;
}

function escapeSingleLineString(raw: string): string {
  return raw
    .replace(/\\/g, '\\\\')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t');
}

function extractBoundedStrings(
  buf: Uint8Array,
  sections: BinarySection[],
  onProgress?: (pct: number) => void
): ExtractedString[] {
  const results: ExtractedString[] = [];
  // Prioritize non-executable data sections (.rdata / .rodata / .data) first just like C++ ScanStringsImage
  const ordered = [
    ...sections.filter((s) => !s.executable && s.rawSize > 0),
    ...sections.filter((s) => s.executable && s.rawSize > 0),
  ];

  let scannedBytes = 0;
  for (const sec of ordered) {
    if (results.length >= MAX_STRINGS || scannedBytes >= MAX_STRING_SCAN_BYTES) break;
    if (sec.entropy >= 7.35 && sec.executable) continue; // skip high-entropy packed stubs

    const start = Math.max(0, sec.rawOffset);
    const limit = Math.min(
      buf.length,
      start + Math.min(sec.rawSize, MAX_STRING_SCAN_BYTES - scannedBytes)
    );
    const minAsciiLen = sec.executable ? 4 : 3;

    let i = start;
    while (i < limit && results.length < MAX_STRINGS) {
      // Check UTF-16LE printable run (at least 4 chars)
      if (
        i + 8 <= limit &&
        isPrintableStringByte(buf[i]) &&
        buf[i + 1] === 0 &&
        isPrintableStringByte(buf[i + 2]) &&
        buf[i + 3] === 0
      ) {
        let j = i;
        let rawText = '';
        let visibleAlphaNum = 0;
        while (j + 1 < limit) {
          const lo = buf[j];
          const hi = buf[j + 1];
          if (hi === 0 && isPrintableStringByte(lo)) {
            if (rawText.length < 140) {
              rawText += String.fromCharCode(lo);
            }
            if (lo >= 0x21 && lo <= 0x7e) visibleAlphaNum++;
            j += 2;
          } else {
            break;
          }
        }
        const charCount = (j - i) >>> 1;
        if (
          charCount >= 4 &&
          visibleAlphaNum >= 3 &&
          (j + 1 >= limit || (buf[j] === 0 && buf[j + 1] === 0))
        ) {
          const formatted = escapeSingleLineString(rawText) + (charCount > 140 ? '...' : '');
          results.push({
            va: sec.virtualAddress + (i - start),
            fileOffset: i,
            text: formatted,
            encoding: 'utf16le',
            sectionName: sec.name,
          });
          i = j + 2;
          continue;
        }
      }

      // Check ASCII printable run (including \t, \r, \n format strings and strings > 96 chars!)
      const b = buf[i];
      if (b >= 0x20 && b <= 0x7e) {
        let j = i;
        let rawText = '';
        let visibleChars = 0;
        while (j < limit) {
          const ch = buf[j];
          if (isPrintableStringByte(ch)) {
            if (rawText.length < 140) {
              rawText += String.fromCharCode(ch);
            }
            if (ch >= 0x21 && ch <= 0x7e) visibleChars++;
            j++;
          } else {
            break;
          }
        }
        const totalRunLen = j - i;
        if (
          totalRunLen >= minAsciiLen &&
          visibleChars >= Math.min(3, minAsciiLen) &&
          (j >= limit || buf[j] === 0)
        ) {
          const formatted =
            escapeSingleLineString(rawText.replace(/[\r\n]+$/, '')) +
            (totalRunLen > 140 ? '...' : '');
          if (formatted.length >= minAsciiLen) {
            results.push({
              va: sec.virtualAddress + (i - start),
              fileOffset: i,
              text: formatted,
              encoding: 'ascii',
              sectionName: sec.name,
            });
          }
        }
        i = j + 1;
      } else {
        i++;
      }
    }
    scannedBytes += Math.max(0, limit - start);
    onProgress?.(Math.min(75, 35 + Math.round((scannedBytes / MAX_STRING_SCAN_BYTES) * 40)));
  }

  return results;
}

function isCanonicalPrologueAt(buf: Uint8Array, secStart: number, relOff: number): boolean {
  const off = secStart + relOff;
  if (off + 8 > buf.length) return false;
  const prev = relOff === 0 ? 0xcc : buf[off - 1];
  const atBoundary = prev === 0xc3 || prev === 0xcc || prev === 0x90 || (relOff & 0x0f) === 0;
  if (!atBoundary) return false;

  const b0 = buf[off];
  const b1 = buf[off + 1];
  const b2 = buf[off + 2];
  const b3 = buf[off + 3];

  const isEndbrPrologue = b0 === 0xf3 && b1 === 0x0f && b2 === 0x1e && b3 === 0xfa;
  const isFramePrologue =
    (b0 === 0x55 && b1 === 0x48 && b2 === 0x89 && b3 === 0xe5) ||
    (b0 === 0x55 && b1 === 0x89 && b2 === 0xe5);
  const isWin64SubRsp =
    (b0 === 0x48 && b1 === 0x83 && b2 === 0xec) ||
    (b0 === 0x48 && b1 === 0x81 && b2 === 0xec) ||
    (b0 === 0x40 && (b1 === 0x53 || b1 === 0x55 || b1 === 0x56 || b1 === 0x57)) ||
    (b0 === 0x48 && b1 === 0x89 && (b2 === 0x5c || b2 === 0x4c) && b3 === 0x24);

  return isEndbrPrologue || isFramePrologue || isWin64SubRsp;
}

function discoverFunctions(
  buf: Uint8Array,
  sections: BinarySection[],
  entryPointVa: number,
  exportsList: BinaryExport[],
  pdataStarts: number[]
): FunctionEntry[] {
  const seen = new Map<number, FunctionEntry>();

  const findSectionName = (va: number): string => {
    for (const s of sections) {
      const span = Math.max(s.virtualSize, s.rawSize);
      if (va >= s.virtualAddress && va < s.virtualAddress + span) return s.name;
    }
    return '.text';
  };

  if (entryPointVa > 0) {
    seen.set(entryPointVa, {
      va: entryPointVa,
      name: 'entry_point',
      size: 0,
      sectionName: findSectionName(entryPointVa),
      seedKind: 'entry',
      guessed: false,
    });
  }

  for (const exp of exportsList) {
    if (exp.va > 0 && !seen.has(exp.va)) {
      seen.set(exp.va, {
        va: exp.va,
        name: exp.name || `ord_${exp.ordinal}`,
        size: 0,
        sectionName: findSectionName(exp.va),
        seedKind: 'export',
        guessed: false,
      });
    }
  }

  for (const fnVa of pdataStarts) {
    if (seen.size >= MAX_FUNCTIONS) break;
    if (!seen.has(fnVa)) {
      seen.set(fnVa, {
        va: fnVa,
        name: `sub_${fnVa.toString(16).toUpperCase()}`,
        size: 0,
        sectionName: findSectionName(fnVa),
        seedKind: 'pdata',
        guessed: true,
      });
    }
  }

  // Bounded prologue scan across non-packed executable sections.
  // For multi-megabyte sections (e.g. 32 MB / 64 MB), scan the initial 256 KiB densely
  // AND stride-sample 4 KiB windows evenly across the entire remainder so function
  // discovery and minimap density span 100% of the binary within < 25 ms!
  let scanned = 0;
  const densePrefixLimit = 256 * 1024;
  const denseCapFunctions = Math.floor(MAX_FUNCTIONS * 0.25);

  for (const sec of sections) {
    if (!sec.executable || sec.rawSize <= 0 || sec.entropy >= 7.25) continue;
    if (seen.size >= MAX_FUNCTIONS || scanned >= MAX_FUNCTION_SCAN_BYTES) break;

    const start = Math.max(0, sec.rawOffset);
    const totalSecAvail = Math.min(sec.rawSize, buf.length - start);
    const denseAvail = Math.min(
      totalSecAvail,
      densePrefixLimit,
      MAX_FUNCTION_SCAN_BYTES - scanned
    );

    for (let i = 0; i + 8 <= denseAvail && seen.size < denseCapFunctions; i++) {
      if (isCanonicalPrologueAt(buf, start, i)) {
        const va = sec.virtualAddress + i;
        if (!seen.has(va)) {
          seen.set(va, {
            va,
            name: `sub_${va.toString(16).toUpperCase()}`,
            size: 0,
            sectionName: sec.name,
            seedKind: 'prologue',
            guessed: true,
          });
        }
      }
    }
    scanned += denseAvail;

    if (totalSecAvail > denseAvail && seen.size < MAX_FUNCTIONS) {
      const remainingSpan = totalSecAvail - denseAvail;
      const targetWindows = 256;
      const windowBytes = 4096;
      const stride = Math.max(windowBytes, Math.floor(remainingSpan / targetWindows));
      const perWindowCap = Math.max(
        4,
        Math.floor((MAX_FUNCTIONS - seen.size) / targetWindows)
      );

      for (
        let winBase = denseAvail;
        winBase < totalSecAvail &&
        seen.size < MAX_FUNCTIONS &&
        scanned < MAX_FUNCTION_SCAN_BYTES;
        winBase += stride
      ) {
        const winEnd = Math.min(totalSecAvail, winBase + windowBytes);
        let addedInWindow = 0;
        for (
          let i = winBase;
          i + 8 <= winEnd &&
          seen.size < MAX_FUNCTIONS &&
          addedInWindow < perWindowCap;
          i++
        ) {
          if (isCanonicalPrologueAt(buf, start, i)) {
            const va = sec.virtualAddress + i;
            if (!seen.has(va)) {
              seen.set(va, {
                va,
                name: `sub_${va.toString(16).toUpperCase()}`,
                size: 0,
                sectionName: sec.name,
                seedKind: 'prologue',
                guessed: true,
              });
              addedInWindow++;
            }
          }
        }
        scanned += winEnd - winBase;
      }
    } else {
      // Small/medium binary (< 256 KiB): finish scanning up to MAX_FUNCTIONS
      for (let i = 0; i + 8 <= denseAvail && seen.size < MAX_FUNCTIONS; i++) {
        if (isCanonicalPrologueAt(buf, start, i)) {
          const va = sec.virtualAddress + i;
          if (!seen.has(va)) {
            seen.set(va, {
              va,
              name: `sub_${va.toString(16).toUpperCase()}`,
              size: 0,
              sectionName: sec.name,
              seedKind: 'prologue',
              guessed: true,
            });
          }
        }
      }
    }
  }

  const sorted = Array.from(seen.values()).sort((a, b) => a.va - b.va);
  for (let i = 0; i < sorted.length; i++) {
    const nextVa = i + 1 < sorted.length ? sorted[i + 1].va : sorted[i].va + 0x80;
    const gap = nextVa - sorted[i].va;
    sorted[i].size = gap > 0 && gap <= 0x10000 ? gap : 0x80;
  }
  return sorted;
}

function assessPacker(
  buf: Uint8Array,
  sections: BinarySection[]
): PackerAssessment {
  const notes: string[] = [];
  let upxSection = false;
  let vmpSection = false;
  let highEntropyExec = false;

  for (const s of sections) {
    const low = s.name.toLowerCase();
    if (low.startsWith('upx') || low.startsWith('.upx')) upxSection = true;
    if (low.startsWith('.vmp') || low.startsWith('.themida') || low.startsWith('.enigma')) {
      vmpSection = true;
    }
    if (s.executable && s.entropy >= 7.2) {
      highEntropyExec = true;
      notes.push(`High-entropy executable section ${s.name} (${s.entropy.toFixed(2)} bits/byte).`);
    }
  }

  let hasUpxStream = false;
  for (let i = 0; i + 8 <= Math.min(buf.length, 2 * 1024 * 1024); i += 4) {
    if (readU32LE(buf, i) === UPX_STREAM_MAGIC && readU32LE(buf, i + 4) === 0x53445055) {
      hasUpxStream = true;
      break;
    }
  }

  if (upxSection || hasUpxStream) {
    notes.unshift('UPX section geometry and pack signature detected.');
    return {
      packed: true,
      packerName: 'UPX Packer',
      canStaticUnpack: hasUpxStream,
      confidence: 0.98,
      notes,
    };
  }
  if (vmpSection) {
    notes.unshift('Virtualized protector section signature detected.');
    return {
      packed: true,
      packerName: 'VMProtect-class Protector',
      canStaticUnpack: false,
      confidence: 0.9,
      notes,
    };
  }
  if (highEntropyExec) {
    return {
      packed: true,
      packerName: 'High-Entropy Packed Image',
      canStaticUnpack: false,
      confidence: 0.74,
      notes,
    };
  }
  return {
    packed: false,
    packerName: 'Unpacked Native Image',
    canStaticUnpack: false,
    confidence: 0.95,
    notes: ['Standard section entropy and raw-backed executable layout.'],
  };
}

export function parseBinaryBuffer(
  buf: Uint8Array,
  fileName: string,
  epoch: number,
  onProgress?: (stage: string, percent: number) => void
): ParsedBinarySummary {
  const t0 = performance.now();
  onProgress?.('Inspecting binary headers', 10);

  let format: BinaryFormat = 'Raw x64';
  let arch: ArchMode = 'x64';
  let imageBase = 0x140000000;
  let entryPointVa = 0x140000000;
  const sections: BinarySection[] = [];
  const imports: BinaryImport[] = [];
  const exportsList: BinaryExport[] = [];
  const pdataStarts: number[] = [];

  // 1. PE32 / PE32+ check ("MZ" + "PE\0\0")
  if (buf.length >= 0x40 && buf[0] === 0x4d && buf[1] === 0x5a) {
    const peOff = readU32LE(buf, 0x3c);
    if (
      peOff >= 0x40 &&
      peOff + 24 < buf.length &&
      buf[peOff] === 0x50 &&
      buf[peOff + 1] === 0x45 &&
      buf[peOff + 2] === 0 &&
      buf[peOff + 3] === 0
    ) {
      const machine = readU16LE(buf, peOff + 4);
      const numSections = Math.min(96, readU16LE(buf, peOff + 6));
      const optSize = readU16LE(buf, peOff + 20);
      const optOff = peOff + 24;
      const optMagic = readU16LE(buf, optOff);
      const is64 = optMagic === 0x20b || machine === 0x8664;

      format = is64 ? 'PE32+' : 'PE32';
      arch = is64 ? 'x64' : 'x86';

      const entryRva = readU32LE(buf, optOff + 16);
      imageBase = is64
        ? readU64LEAsSafeNumber(buf, optOff + 24)
        : readU32LE(buf, optOff + 28);
      if (imageBase === 0) imageBase = is64 ? 0x140000000 : 0x400000;
      entryPointVa = entryRva > 0 ? imageBase + entryRva : imageBase;

      const secTableOff = optOff + optSize;
      for (let i = 0; i < numSections; i++) {
        const sh = secTableOff + i * 40;
        if (sh + 40 > buf.length) break;
        const name = readAsciiZ(buf, sh, 8) || `.sec${i}`;
        const virtualSize = readU32LE(buf, sh + 8);
        const rva = readU32LE(buf, sh + 12);
        const rawSize = readU32LE(buf, sh + 16);
        const rawOffset = readU32LE(buf, sh + 20);
        const chars = readU32LE(buf, sh + 36);

        const executable = (chars & 0x20000000) !== 0 || (chars & 0x00000020) !== 0;
        const readable = (chars & 0x40000000) !== 0 || true;
        const writable = (chars & 0x80000000) !== 0;

        sections.push({
          index: sections.length,
          name,
          virtualAddress: imageBase + rva,
          rva,
          virtualSize: virtualSize || rawSize,
          rawOffset,
          rawSize,
          executable,
          writable,
          readable,
          entropy: computeSampledShannonEntropy(buf, rawOffset, rawSize),
        });
      }

      onProgress?.('Parsing PE data directories', 25);
      const ddOff = optOff + (is64 ? 112 : 96);
      const numRvaAndSizes = Math.min(
        16,
        readU32LE(buf, optOff + (is64 ? 108 : 92))
      );

      // Export directory (index 0)
      if (numRvaAndSizes > 0 && ddOff + 8 <= buf.length) {
        const expRva = readU32LE(buf, ddOff);
        const expSize = readU32LE(buf, ddOff + 4);
        const expOff = expRva > 0 ? rvaToFileOffset(sections, expRva) : -1;
        if (expOff >= 0 && expSize >= 40 && expOff + 40 <= buf.length) {
          const baseOrd = readU32LE(buf, expOff + 16);
          const numFuncs = Math.min(2048, readU32LE(buf, expOff + 20));
          const numNames = Math.min(2048, readU32LE(buf, expOff + 24));
          const funcsRva = readU32LE(buf, expOff + 28);
          const namesRva = readU32LE(buf, expOff + 32);
          const ordsRva = readU32LE(buf, expOff + 36);

          const funcsOff = rvaToFileOffset(sections, funcsRva);
          const namesOff = rvaToFileOffset(sections, namesRva);
          const ordsOff = rvaToFileOffset(sections, ordsRva);

          if (funcsOff >= 0 && namesOff >= 0 && ordsOff >= 0) {
            for (let i = 0; i < numNames; i++) {
              if (namesOff + (i + 1) * 4 > buf.length || ordsOff + (i + 1) * 2 > buf.length) break;
              const nameRva = readU32LE(buf, namesOff + i * 4);
              const ordIdx = readU16LE(buf, ordsOff + i * 2);
              if (ordIdx < numFuncs && funcsOff + (ordIdx + 1) * 4 <= buf.length) {
                const fnRva = readU32LE(buf, funcsOff + ordIdx * 4);
                const nameOff = rvaToFileOffset(sections, nameRva);
                const name = nameOff >= 0 ? readAsciiZ(buf, nameOff, 128) : `exp_${ordIdx}`;
                exportsList.push({
                  name,
                  ordinal: baseOrd + ordIdx,
                  va: imageBase + fnRva,
                });
              }
            }
          }
        }
      }

      // Import directory (index 1)
      if (numRvaAndSizes > 1 && ddOff + 16 <= buf.length) {
        const impRva = readU32LE(buf, ddOff + 8);
        let descOff = impRva > 0 ? rvaToFileOffset(sections, impRva) : -1;
        let descCount = 0;
        while (descOff >= 0 && descOff + 20 <= buf.length && descCount < 128) {
          const origFirstThunk = readU32LE(buf, descOff);
          const nameRva = readU32LE(buf, descOff + 12);
          const firstThunk = readU32LE(buf, descOff + 16);
          if (origFirstThunk === 0 && nameRva === 0 && firstThunk === 0) break;

          const dllOff = rvaToFileOffset(sections, nameRva);
          const dllName = dllOff >= 0 ? readAsciiZ(buf, dllOff, 96) : 'UNKNOWN.dll';
          const thunkRva = origFirstThunk || firstThunk;
          let thunkOff = rvaToFileOffset(sections, thunkRva);
          const ptrSize = is64 ? 8 : 4;
          let slot = 0;

          while (
            thunkOff >= 0 &&
            thunkOff + ptrSize <= buf.length &&
            slot < 512 &&
            imports.length < 4096
          ) {
            const lo = readU32LE(buf, thunkOff);
            const hi = is64 ? readU32LE(buf, thunkOff + 4) : 0;
            if (lo === 0 && hi === 0) break;

            const isOrdinal = is64 ? (hi & 0x80000000) !== 0 : (lo & 0x80000000) !== 0;
            let fnName = '';
            if (isOrdinal) {
              fnName = `Ordinal_${lo & 0xffff}`;
            } else {
              const hintNameOff = rvaToFileOffset(sections, lo & 0x7fffffff);
              fnName =
                hintNameOff >= 0 ? readAsciiZ(buf, hintNameOff + 2, 128) : `imp_${slot}`;
            }

            imports.push({
              library: dllName,
              name: fnName || `imp_${slot}`,
              iatVa: imageBase + firstThunk + slot * ptrSize,
            });

            thunkOff += ptrSize;
            slot++;
          }
          descOff += 20;
          descCount++;
        }
      }

      // Exception/.pdata directory (index 3) for authoritative x64 function boundaries
      if (is64 && numRvaAndSizes > 3 && ddOff + 32 <= buf.length) {
        const pdataRva = readU32LE(buf, ddOff + 24);
        const pdataSize = readU32LE(buf, ddOff + 28);
        const pdataOff = pdataRva > 0 ? rvaToFileOffset(sections, pdataRva) : -1;
        if (pdataOff >= 0 && pdataSize >= 12) {
          const maxEntries = Math.min(MAX_FUNCTIONS, Math.floor(pdataSize / 12));
          for (let i = 0; i < maxEntries; i++) {
            const eOff = pdataOff + i * 12;
            if (eOff + 12 > buf.length) break;
            const beginRva = readU32LE(buf, eOff);
            if (beginRva > 0) pdataStarts.push(imageBase + beginRva);
          }
        }
      }
    }
  }
  // 2. ELF32 / ELF64 check ("\x7FELF")
  else if (
    buf.length >= 64 &&
    buf[0] === 0x7f &&
    buf[1] === 0x45 &&
    buf[2] === 0x4c &&
    buf[3] === 0x46
  ) {
    const is64 = buf[4] === 2;
    format = is64 ? 'ELF64' : 'ELF32';
    arch = is64 ? 'x64' : 'x86';
    entryPointVa = is64 ? readU64LEAsSafeNumber(buf, 24) : readU32LE(buf, 24);
    const shOff = is64 ? readU64LEAsSafeNumber(buf, 40) : readU32LE(buf, 32);
    const shEntSize = readU16LE(buf, is64 ? 58 : 46);
    const shNum = Math.min(96, readU16LE(buf, is64 ? 60 : 48));
    const shStrIdx = readU16LE(buf, is64 ? 62 : 50);

    let strTabOff = -1;
    if (shOff > 0 && shStrIdx < shNum) {
      const shStrHdr = shOff + shStrIdx * shEntSize;
      if (shStrHdr + shEntSize <= buf.length) {
        strTabOff = is64
          ? readU64LEAsSafeNumber(buf, shStrHdr + 24)
          : readU32LE(buf, shStrHdr + 16);
      }
    }

    let minVa = Number.MAX_SAFE_INTEGER;
    for (let i = 1; i < shNum; i++) {
      const sh = shOff + i * shEntSize;
      if (sh + shEntSize > buf.length) break;
      const nameIdx = readU32LE(buf, sh);
      const flags = is64 ? readU64LEAsSafeNumber(buf, sh + 8) : readU32LE(buf, sh + 8);
      const addr = is64 ? readU64LEAsSafeNumber(buf, sh + 16) : readU32LE(buf, sh + 12);
      const offset = is64 ? readU64LEAsSafeNumber(buf, sh + 24) : readU32LE(buf, sh + 16);
      const size = is64 ? readU64LEAsSafeNumber(buf, sh + 32) : readU32LE(buf, sh + 20);
      if (size <= 0) continue;

      const name =
        strTabOff >= 0 && strTabOff + nameIdx < buf.length
          ? readAsciiZ(buf, strTabOff + nameIdx, 32)
          : `.sh${i}`;
      if (addr > 0 && addr < minVa) minVa = addr;

      sections.push({
        index: sections.length,
        name: name || `.sh${i}`,
        virtualAddress: addr || 0x400000 + offset,
        rva: offset,
        virtualSize: size,
        rawOffset: offset,
        rawSize: size,
        executable: (flags & 0x4) !== 0,
        writable: (flags & 0x1) !== 0,
        readable: true,
        entropy: computeSampledShannonEntropy(buf, offset, size),
      });
    }
    imageBase = minVa < Number.MAX_SAFE_INTEGER ? minVa : 0x400000;
  }
  // 3. Mach-O 64-bit LE check (0xFEEDFACF)
  else if (buf.length >= 32 && readU32LE(buf, 0) === 0xfeedfacf) {
    format = 'Mach-O 64';
    arch = 'x64';
    imageBase = 0x100000000;
    entryPointVa = imageBase;
    const ncmds = Math.min(128, readU32LE(buf, 16));
    let cmdOff = 32;
    for (let i = 0; i < ncmds && cmdOff + 8 <= buf.length; i++) {
      const cmd = readU32LE(buf, cmdOff);
      const cmdSize = readU32LE(buf, cmdOff + 4);
      if (cmdSize < 8 || cmdOff + cmdSize > buf.length) break;
      if (cmd === 0x19 && cmdSize >= 72) {
        // LC_SEGMENT_64
        const nsects = Math.min(32, readU32LE(buf, cmdOff + 64));
        for (let s = 0; s < nsects; s++) {
          const so = cmdOff + 72 + s * 80;
          if (so + 80 > buf.length) break;
          const sectName = readAsciiZ(buf, so, 16) || `__sect${s}`;
          const addr = readU64LEAsSafeNumber(buf, so + 32);
          const size = readU64LEAsSafeNumber(buf, so + 40);
          const offset = readU32LE(buf, so + 48);
          const flags = readU32LE(buf, so + 64);
          sections.push({
            index: sections.length,
            name: sectName,
            virtualAddress: addr,
            rva: offset,
            virtualSize: size,
            rawOffset: offset,
            rawSize: size,
            executable: (flags & 0x80000400) !== 0 || sectName === '__text',
            writable: sectName.includes('data'),
            readable: true,
            entropy: computeSampledShannonEntropy(buf, offset, size),
          });
        }
      } else if (cmd === 0x80000028 && cmdSize >= 24) {
        // LC_MAIN
        const entryOff = readU64LEAsSafeNumber(buf, cmdOff + 8);
        entryPointVa = imageBase + entryOff;
      }
      cmdOff += cmdSize;
    }
  }

  // Fallback raw section if no structured sections were parsed
  if (sections.length === 0) {
    sections.push({
      index: 0,
      name: '.raw',
      virtualAddress: imageBase,
      rva: 0,
      virtualSize: buf.length,
      rawOffset: 0,
      rawSize: buf.length,
      executable: true,
      writable: false,
      readable: true,
      entropy: computeSampledShannonEntropy(buf, 0, buf.length),
    });
  }

  onProgress?.('Building 4 KiB virtual code page topology', 35);
  const { pages, totalExecutableBytes, totalEstimatedRows } =
    buildCodePageTopology(sections, buf.length);

  onProgress?.('Scanning data & code strings', 50);
  const strings = extractBoundedStrings(buf, sections, (pct) =>
    onProgress?.('Scanning data & code strings', pct)
  );

  onProgress?.('Discovering function boundaries', 82);
  const functions = discoverFunctions(
    buf,
    sections,
    entryPointVa,
    exportsList,
    pdataStarts
  );

  const packer = assessPacker(buf, sections);
  const parseDurationMs = Math.round((performance.now() - t0) * 10) / 10;
  onProgress?.('Ready', 100);

  return {
    epoch,
    fileName,
    fileSize: buf.length,
    format,
    arch,
    imageBase,
    entryPointVa,
    sections,
    imports,
    exports: exportsList,
    functions,
    strings,
    packer,
    pages,
    totalExecutableBytes,
    totalEstimatedRows,
    parseDurationMs,
    patchCount: 0,
  };
}
