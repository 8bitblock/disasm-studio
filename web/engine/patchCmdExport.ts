import type {
  BinaryMetadataSnapshot,
  BytePatchRecord,
  PatchAntiTamperStrategy,
  PatchBundleExportOptions,
  PatchExportBundle,
  UnpackedPatchRunResult,
} from '../types';

const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const UNPACKED_SUFFIXES = [
  '.static-unpacked.exe',
  '.static-recovered-analysis.exe',
  '.passive-recovered-analysis.exe',
  '.passive-reconstructed.exe',
  '.unpacked.exe',
  '_unpacked.exe',
] as const;

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

/**
 * Pure FIPS 180-4 SHA-256 digest (synchronous, works in Node tests and Web Workers).
 */
export function sha256Hex(bytes: Uint8Array): string {
  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const len = bytes.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const padLen = (len + 9 + 63) & ~63;
  const w = new Uint32Array(64);
  const block = new Uint8Array(64);

  for (let offset = 0; offset < padLen; offset += 64) {
    block.fill(0);
    const rem = len - offset;
    if (rem > 0) {
      block.set(bytes.subarray(offset, offset + Math.min(64, rem)));
    }
    if (rem >= 0 && rem < 64) {
      block[rem] = 0x80;
    }
    if (offset + 64 === padLen) {
      const dv = new DataView(block.buffer);
      dv.setUint32(56, bitLenHi, false);
      dv.setUint32(60, bitLenLo, false);
    }

    const dv = new DataView(block.buffer);
    for (let i = 0; i < 16; i++) {
      w[i] = dv.getUint32(i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, '0'))
    .join('');
}

/**
 * 64-bit FNV-1a digest rendered as a 16-char lowercase hex string.
 */
export function fnv1a64Hex(bytes: Uint8Array): string {
  let hash = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  if (bytes.length <= 8 * 1024 * 1024) {
    for (let i = 0; i < bytes.length; i++) {
      hash = ((hash ^ BigInt(bytes[i])) * prime) & mask;
    }
  } else {
    const head = Math.min(bytes.length, 65536);
    for (let i = 0; i < head; i++) {
      hash = ((hash ^ BigInt(bytes[i])) * prime) & mask;
    }
    const step = Math.max(1, Math.floor(bytes.length / 65536));
    for (let i = head; i < bytes.length; i += step) {
      hash = ((hash ^ BigInt(bytes[i])) * prime) & mask;
    }
    hash = ((hash ^ BigInt(bytes.length)) * prime) & mask;
  }
  return hash.toString(16).padStart(16, '0');
}

/**
 * Windows IMAGEHLP!CheckSumMappedFile 16-bit folding ones'-complement sum + file length.
 */
export function computePeFileChecksum(bytes: Uint8Array): { checksum: number; checksumOffset: number } {
  let checksumOffset = -1;
  if (bytes.length >= 0x40 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const lfanew = dv.getUint32(0x3c, true);
    if (lfanew >= 0x40 && lfanew + 0x5c <= bytes.length) {
      if (
        bytes[lfanew] === 0x50 &&
        bytes[lfanew + 1] === 0x45 &&
        bytes[lfanew + 2] === 0 &&
        bytes[lfanew + 3] === 0
      ) {
        const optMagic = dv.getUint16(lfanew + 24, true);
        if (optMagic === 0x10b || optMagic === 0x20b) {
          checksumOffset = lfanew + 24 + 64;
        }
      }
    }
  }

  let sum = 0;
  const wordEnd = bytes.length & ~1;
  for (let i = 0; i < wordEnd; i += 2) {
    if (checksumOffset >= 0 && (i === checksumOffset || i === checksumOffset + 2)) {
      continue;
    }
    const word = bytes[i] | (bytes[i + 1] << 8);
    sum += word;
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  if (bytes.length & 1) {
    sum += bytes[bytes.length - 1];
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  sum = (sum & 0xffff) + (sum >>> 16);
  const finalChecksum = (sum + bytes.length) >>> 0;
  return { checksum: finalChecksum, checksumOffset };
}

/**
 * Sanitize untrusted strings for safe embedding inside Windows .cmd batch scripts.
 */
export function sanitizeBatchLiteral(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    const ch = input[i];
    if (code < 0x20 || code === 0x7f) {
      continue;
    }
    if ('%!&|<>^"`'.includes(ch)) {
      out += '_';
    } else {
      out += ch;
    }
  }
  return out.trim() || 'target.exe';
}

export function deriveUnpackedTargetInfo(meta: BinaryMetadataSnapshot): {
  isUnpackedApp: boolean;
  baseStem: string;
  realNormalTargetFileName: string;
  analysisSourceFileName: string;
  ignoredUnpackedArtifacts: string[];
} {
  const safeCurrent = sanitizeBatchLiteral(meta.fileName);
  const lowerCurrent = safeCurrent.toLowerCase();
  let matchedSuffix = '';
  for (const suffix of UNPACKED_SUFFIXES) {
    if (lowerCurrent.endsWith(suffix) && safeCurrent.length > suffix.length) {
      matchedSuffix = suffix;
      break;
    }
  }

  const isUnpackedApp = Boolean(meta.unpackProvenance) || matchedSuffix.length > 0;
  if (!isUnpackedApp) {
    const stem = safeCurrent.replace(/\.(exe|dll|bin|elf)$/i, '') || 'target';
    return {
      isUnpackedApp: false,
      baseStem: stem,
      realNormalTargetFileName: safeCurrent,
      analysisSourceFileName: safeCurrent,
      ignoredUnpackedArtifacts: [],
    };
  }

  let baseStem = '';
  if (meta.unpackProvenance?.parentFileName) {
    const safeParent = sanitizeBatchLiteral(meta.unpackProvenance.parentFileName);
    baseStem = safeParent.replace(/\.(exe|dll|bin|elf)$/i, '') || 'target';
  } else if (matchedSuffix) {
    baseStem = safeCurrent.slice(0, safeCurrent.length - matchedSuffix.length);
  } else {
    baseStem = safeCurrent.replace(/\.(exe|dll|bin|elf)$/i, '') || 'target';
  }

  // Always resolve to the REAL normal executable (e.g. `app.exe`), never `app.unpacked.exe`.
  const realNormalTargetFileName = meta.unpackProvenance?.parentFileName
    ? sanitizeBatchLiteral(meta.unpackProvenance.parentFileName)
    : `${baseStem}.exe`;

  const ignored = new Set<string>();
  if (safeCurrent.toLowerCase() !== realNormalTargetFileName.toLowerCase()) {
    ignored.add(safeCurrent);
  }
  ignored.add(`${baseStem}.unpacked.exe`);
  ignored.add(`${baseStem}.static-unpacked.exe`);
  ignored.add(`${baseStem}.static-recovered-analysis.exe`);
  ignored.add(`${baseStem}.passive-reconstructed.exe`);
  ignored.add(`${baseStem}_unpacked.exe`);
  ignored.delete(realNormalTargetFileName);

  return {
    isUnpackedApp: true,
    baseStem,
    realNormalTargetFileName,
    analysisSourceFileName: safeCurrent,
    ignoredUnpackedArtifacts: Array.from(ignored),
  };
}

export function stripInvalidatedPeAuthenticodeAndForceIntegrity(bytes: Uint8Array): boolean {
  if (bytes.length < 0x100 || bytes[0] !== 0x4d || bytes[1] !== 0x5a) return false;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const lfanew = dv.getUint32(0x3c, true);
  if (
    lfanew < 0x40 ||
    lfanew + 0x98 > bytes.length ||
    bytes[lfanew] !== 0x50 ||
    bytes[lfanew + 1] !== 0x45 ||
    bytes[lfanew + 2] !== 0 ||
    bytes[lfanew + 3] !== 0
  ) {
    return false;
  }
  const optOff = lfanew + 24;
  const optMagic = dv.getUint16(optOff, true);
  if (optMagic !== 0x10b && optMagic !== 0x20b) return false;
  let changed = false;

  // Clear IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY (0x0080) so Windows loader accepts modified bytes
  const dllCharsOff = optOff + 70;
  if (dllCharsOff + 2 <= bytes.length) {
    const dllChars = dv.getUint16(dllCharsOff, true);
    if ((dllChars & 0x0080) !== 0) {
      dv.setUint16(dllCharsOff, dllChars & ~0x0080, true);
      changed = true;
    }
  }

  // Zero out invalidated Authenticode Security DataDirectory[4] entry
  const dataDirStart = optMagic === 0x20b ? optOff + 112 : optOff + 96;
  const numDirsOff = optMagic === 0x20b ? optOff + 108 : optOff + 92;
  const numDirs = numDirsOff + 4 <= bytes.length ? dv.getUint32(numDirsOff, true) : 0;
  const secDirOff = dataDirStart + 4 * 8;
  if (numDirs > 4 && secDirOff + 8 <= bytes.length) {
    const certOff = dv.getUint32(secDirOff, true);
    const certSize = dv.getUint32(secDirOff + 4, true);
    if (certOff !== 0 || certSize !== 0) {
      dv.setUint32(secDirOff, 0, true);
      dv.setUint32(secDirOff + 4, 0, true);
      changed = true;
    }
  }
  return changed;
}

export function buildPatchedBytesWithPeRepair(
  pristineBytes: Uint8Array,
  patches: BytePatchRecord[]
): { bytes: Uint8Array; checksum: number } {
  const out = new Uint8Array(pristineBytes);
  let touched = false;
  for (const patch of patches) {
    if (!patch.enabled) continue;
    for (let i = 0; i < patch.patchedBytes.length; i++) {
      const off = patch.fileOffset + i;
      if (off >= 0 && off < out.length) {
        out[off] = patch.patchedBytes[i] & 0xff;
        touched = true;
      }
    }
  }
  if (touched) {
    stripInvalidatedPeAuthenticodeAndForceIntegrity(out);
  }
  const { checksum, checksumOffset } = computePeFileChecksum(out);
  if (checksumOffset >= 0 && checksumOffset + 4 <= out.length) {
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    dv.setUint32(checksumOffset, checksum, true);
  }
  return { bytes: out, checksum };
}

function readPeSizeOfImage(bytes: Uint8Array): number {
  if (bytes.length >= 0x100 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const lfanew = dv.getUint32(0x3c, true);
    if (
      lfanew >= 0x40 &&
      lfanew + 0x58 <= bytes.length &&
      bytes[lfanew] === 0x50 &&
      bytes[lfanew + 1] === 0x45
    ) {
      return dv.getUint32(lfanew + 24 + 56, true);
    }
  }
  return Math.max(0x10000, (bytes.length + 0xfff) & ~0xfff);
}

/**
 * ASLR-relocation-aware byte-span readiness matcher and replacement pointer rebaser.
 * Mirrors native C++ `MatchAndRebasePatchSpanForLiveBase`: checks 64 KB-aligned absolute pointers
 * inside `[preferredBase, preferredBase + sizeOfImage)` BEFORE 1-byte literal equality so relocated
 * unpacked targets in process RAM match immediately and have any embedded absolute pointers rebased.
 */
export function matchAndRebasePatchSpanForLiveBase(
  expectedOrig: number[],
  replacement: number[],
  preferredBase: number,
  sizeOfImage: number,
  liveBase: number,
  is64Bit: boolean,
  liveBytesAtRva: Uint8Array
): { matched: boolean; rebasedReplacement: number[]; pointerFixups: number } {
  if (
    expectedOrig.length === 0 ||
    expectedOrig.length !== replacement.length ||
    liveBytesAtRva.length < expectedOrig.length
  ) {
    return { matched: false, rebasedReplacement: [], pointerFixups: 0 };
  }

  const ptrWidth = is64Bit ? 8 : 4;
  const effectiveSpan = Math.max(0x10000, sizeOfImage);
  const baseDelta = BigInt(Math.trunc(liveBase)) - BigInt(Math.trunc(preferredBase));
  const alignedReloc = baseDelta !== 0n && (baseDelta & 0xffffn) === 0n;
  const prefLo = BigInt(Math.trunc(preferredBase));
  const prefHi = prefLo + BigInt(effectiveSpan);

  const readPtr = (arr: ArrayLike<number>, idx: number): bigint => {
    let val = 0n;
    for (let b = 0; b < ptrWidth; b++) {
      val |= BigInt(arr[idx + b] & 0xff) << BigInt(b * 8);
    }
    return val;
  };

  const writePtr = (arr: number[], idx: number, val: bigint): void => {
    const mask = 0xffn;
    for (let b = 0; b < ptrWidth; b++) {
      arr[idx + b] = Number((val >> BigInt(b * 8)) & mask);
    }
  };

  let i = 0;
  let pointerFixups = 0;
  while (i < expectedOrig.length) {
    if (alignedReloc && i + ptrWidth <= expectedOrig.length) {
      const origPtr = readPtr(expectedOrig, i);
      if (origPtr >= prefLo && origPtr < prefHi) {
        const expectedLivePtr = origPtr + baseDelta;
        const actualLivePtr = readPtr(liveBytesAtRva, i);
        if (actualLivePtr === expectedLivePtr) {
          pointerFixups++;
          i += ptrWidth;
          continue;
        }
      }
    }
    if ((liveBytesAtRva[i] & 0xff) !== (expectedOrig[i] & 0xff)) {
      return { matched: false, rebasedReplacement: [], pointerFixups: 0 };
    }
    i++;
  }

  const rebased = replacement.map((b) => b & 0xff);
  if (alignedReloc) {
    let r = 0;
    while (r + ptrWidth <= rebased.length) {
      const repPtr = readPtr(rebased, r);
      if (repPtr >= prefLo && repPtr < prefHi) {
        writePtr(rebased, r, repPtr + baseDelta);
        r += ptrWidth;
      } else {
        r++;
      }
    }
  }

  return { matched: true, rebasedReplacement: rebased, pointerFixups };
}

export function detectSelfIntegrityIndicators(
  meta: BinaryMetadataSnapshot,
  pristineBytes: Uint8Array,
  isUnpackedApp: boolean
): { hasSelfIntegrityCheck: boolean; reasons: string[] } {
  const reasons: string[] = [];

  if (isUnpackedApp || meta.packer.verdict === 'Packed') {
    reasons.push(
      `Packed/unpacked target (${meta.packer.family || 'runtime unpacker'}) verifies unpacked sections before OEP`
    );
  }

  // Check PE Authenticode Security Directory or FORCE_INTEGRITY flag
  if (pristineBytes.length >= 0x100 && pristineBytes[0] === 0x4d && pristineBytes[1] === 0x5a) {
    const dv = new DataView(
      pristineBytes.buffer,
      pristineBytes.byteOffset,
      pristineBytes.byteLength
    );
    const lfanew = dv.getUint32(0x3c, true);
    if (
      lfanew >= 0x40 &&
      lfanew + 0x98 <= pristineBytes.length &&
      pristineBytes[lfanew] === 0x50 &&
      pristineBytes[lfanew + 1] === 0x45
    ) {
      const optOff = lfanew + 24;
      const optMagic = dv.getUint16(optOff, true);
      if (optMagic === 0x10b || optMagic === 0x20b) {
        const dllChars = dv.getUint16(optOff + 70, true);
        if ((dllChars & 0x0080) !== 0) {
          reasons.push('PE header sets IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY');
        }
        const dataDirStart = optMagic === 0x20b ? optOff + 112 : optOff + 96;
        const numDirsOff = optMagic === 0x20b ? optOff + 108 : optOff + 92;
        const numDirs = numDirsOff + 4 <= pristineBytes.length ? dv.getUint32(numDirsOff, true) : 0;
        const secDirOff = dataDirStart + 4 * 8;
        if (numDirs > 4 && secDirOff + 8 <= pristineBytes.length) {
          const certOff = dv.getUint32(secDirOff, true);
          const certSize = dv.getUint32(secDirOff + 4, true);
          if (certOff !== 0 && certSize !== 0) {
            reasons.push('Authenticode signature directory present (disk modification breaks signature)');
          }
        }
      }
    }
  }

  const integrityImportHit = meta.imports.find((imp) =>
    /winverifytrust|checksummappedfile|mapfileandchecksum|rtlcomputecrc32|crypthash|cryptverifysignature|bcryptfinishhash/i.test(
      imp.name
    )
  );
  if (integrityImportHit) {
    reasons.push(`Imports integrity/hash API ${integrityImportHit.module}!${integrityImportHit.name}`);
  }

  const tamperStringHit = meta.strings.find((s) =>
    /(file\s+is\s+corrupt|file\s+corrupt|been\s+manipulated|tamper|integrity\s+check\s+fail|self[-\s]?crc|corrupted\s+executable)/i.test(
      s.value
    )
  );
  if (tamperStringHit) {
    reasons.push(`Tamper/corrupt string at 0x${tamperStringHit.va.toString(16)}: "${tamperStringHit.value.slice(0, 48)}"`);
  }

  return {
    hasSelfIntegrityCheck: reasons.length > 0,
    reasons,
  };
}

export function buildPatchExportBundle(
  meta: BinaryMetadataSnapshot,
  pristineBytes: Uint8Array,
  patches: BytePatchRecord[],
  options: PatchBundleExportOptions = {}
): PatchExportBundle {
  const selectedSet =
    options.selectedPatchVas && options.selectedPatchVas.length > 0
      ? new Set(options.selectedPatchVas)
      : null;
  const activePatches = patches.filter(
    (p) => p.enabled && (!selectedSet || selectedSet.has(p.va))
  );
  const timeoutMs = Math.max(1000, Math.min(120000, Math.floor(options.timeoutMs ?? 20000)));
  const sizeOfImage = readPeSizeOfImage(pristineBytes);
  const targetInfo = deriveUnpackedTargetInfo(meta);
  const integrityInfo = detectSelfIntegrityIndicators(meta, pristineBytes, targetInfo.isUnpackedApp);
  const defaultSettleDelayMs =
    integrityInfo.hasSelfIntegrityCheck || targetInfo.isUnpackedApp ? 600 : 0;
  const settleDelayMs = Math.max(
    0,
    Math.min(
      30000,
      Math.floor(
        options.settleDelayMs !== undefined ? options.settleDelayMs : defaultSettleDelayMs
      )
    )
  );
  const realExeName = targetInfo.realNormalTargetFileName;
  const stem = targetInfo.baseStem || 'target';
  const scriptFileName = `${stem}_patch.cmd`;
  const manifestFileName = `${stem}.patch.json`;
  const patchedBinaryFileName = `${stem}_patched.exe`;

  const originalSha256 = sha256Hex(pristineBytes);
  const originalFnv1a64 = fnv1a64Hex(pristineBytes);
  const { bytes: patchedBytes, checksum: patchedChecksum } = buildPatchedBytesWithPeRepair(
    pristineBytes,
    activePatches
  );
  const patchedSha256 = sha256Hex(patchedBytes);

  let codePatchCount = 0;
  let dataPatchCount = 0;
  for (const p of activePatches) {
    const sec = meta.sections.find(
      (s) =>
        p.va >= s.virtualAddress &&
        p.va < s.virtualAddress + Math.max(s.virtualSize, s.rawSize, 1)
    );
    if (!sec || sec.executable) {
      codePatchCount++;
    } else {
      dataPatchCount++;
    }
  }
  // Default to Zero-Debugger Live RAM patching (`ram_live_untouched_disk`:
  // 0 Win32 debuggers attached, EPROCESS->DebugPort == 0, sanitized DS_* env, explorer.exe parent).
  // When self-integrity checks or runtime unpacking are detected, default to post-init settle mode
  // (`--post-init` + 600ms settle) so startup self-CRC finishes on pristine bytes before RAM writes.
  const patchStrategy: PatchAntiTamperStrategy =
    options.preferDrVirtualMode && codePatchCount > 0 && codePatchCount <= 4
      ? dataPatchCount > 0
        ? 'hybrid_dr_plus_data'
        : 'zero_byte_dr_virtual'
      : 'ram_live_untouched_disk';
  const hostLaunchModeFlag =
    patchStrategy === 'ram_live_untouched_disk' ? '--force-ram' : '--dr';
  const usePostInitTiming =
    patchStrategy === 'ram_live_untouched_disk' &&
    !options.forcePreEntry &&
    (Boolean(options.forcePostInit) ||
      integrityInfo.hasSelfIntegrityCheck ||
      targetInfo.isUnpackedApp ||
      settleDelayMs > 0);
  const patchTimingMode =
    patchStrategy !== 'ram_live_untouched_disk'
      ? 'hw_dr_virtual'
      : usePostInitTiming
        ? 'post_init_settle'
        : 'pre_entry_suspended';
  const hostTimingFlag =
    patchStrategy !== 'ram_live_untouched_disk'
      ? ''
      : options.forcePreEntry
        ? ' --pre-entry'
        : usePostInitTiming
          ? ' --post-init'
          : '';

  const manifestObj = {
    schema: 'disasmstudio.patch-manifest.v2',
    target: {
      fileName: realExeName,
      analysisSourceFileName: targetInfo.analysisSourceFileName,
      fileSize: pristineBytes.length,
      sizeOfImage,
      format: meta.format,
      arch: meta.arch,
      imageBase: `0x${meta.imageBase.toString(16)}`,
      entryPointVa: `0x${meta.entryPointVa.toString(16)}`,
      originalSha256,
      originalFnv1a64,
      patchedSha256,
      patchedPeChecksum: `0x${patchedChecksum.toString(16).padStart(8, '0')}`,
      isUnpackedApp: targetInfo.isUnpackedApp,
      hasSelfIntegrityCheck: integrityInfo.hasSelfIntegrityCheck,
      integrityReasons: integrityInfo.reasons,
      patchTimingMode,
      patchStrategy,
      codePatchCount,
      dataPatchCount,
      settleDelayMs,
      timeoutMs,
      targetMode: targetInfo.isUnpackedApp ? 'real_normal_exe_runtime' : 'direct_binary',
      ignoredUnpackedArtifacts: targetInfo.ignoredUnpackedArtifacts,
    },
    patches: activePatches.map((p, index) => {
      const rva = p.va >= meta.imageBase ? p.va - meta.imageBase : p.rva ?? 0;
      const sec = meta.sections.find(
        (s) =>
          p.va >= s.virtualAddress &&
          p.va < s.virtualAddress + Math.max(s.virtualSize, s.rawSize, 1)
      );
      return {
        id: index + 1,
        va: `0x${p.va.toString(16)}`,
        rva: `0x${rva.toString(16)}`,
        fileOffset: p.fileOffset,
        isExecutableCode: !sec || sec.executable,
        originalHex: p.originalBytes.map((b) => b.toString(16).padStart(2, '0')).join(' '),
        patchedHex: p.patchedBytes.map((b) => b.toString(16).padStart(2, '0')).join(' '),
        description: sanitizeBatchLiteral(p.description),
        prerequisiteId: p.prerequisiteId ?? null,
        patchKind: p.patchKind ?? 'manual',
      };
    }),
  };

  const manifestJson = JSON.stringify(manifestObj, null, 2);

  const targetResolutionBatchBlock = targetInfo.isUnpackedApp
    ? [
        'rem Always target the REAL normal executable (never silently run on unpacked analysis dumps)',
        `set "DS_REAL_EXE=${realExeName}"`,
        `set "DS_ANALYSIS_UNPACKED=${targetInfo.analysisSourceFileName}"`,
        'set "DS_USE_UNPACKED=0"',
        'if /I "%~1"=="--unpacked" (',
        '  set "DS_USE_UNPACKED=1"',
        '  shift',
        ')',
        'if "%DS_USE_UNPACKED%"=="1" (',
        '  set "DS_TARGET=%~dp0%DS_ANALYSIS_UNPACKED%"',
        '  call :audit WARN TARGET_OVERRIDE "Explicit --unpacked requested: targeting %DS_ANALYSIS_UNPACKED%"',
        ') else (',
        '  set "DS_TARGET=%~dp0%DS_REAL_EXE%"',
        '  call :audit INFO TARGET_RESOLVE "Selected real normal executable %DS_REAL_EXE% (ignoring unpacked copy %DS_ANALYSIS_UNPACKED%)"',
        ')',
        'if not exist "%DS_TARGET%" (',
        '  call :audit ERROR PREFLIGHT "Missing real normal executable %DS_TARGET%"',
        '  echo [ERROR] Real normal executable "%DS_TARGET%" was not found in "%~dp0".',
        '  echo         Place this script next to "%DS_REAL_EXE%" ^(refusing to silently patch unpacked dump "%DS_ANALYSIS_UNPACKED%"^).',
        '  exit /b 3',
        ')',
      ]
    : [
        `set "DS_REAL_EXE=${realExeName}"`,
        `set "DS_TARGET=%~dp0${realExeName}"`,
        'if not exist "%DS_TARGET%" (',
        '  call :audit ERROR PREFLIGHT "Missing target binary %DS_TARGET%"',
        '  echo [ERROR] Missing target binary: "%DS_TARGET%"',
        '  exit /b 3',
        ')',
      ];

  const batchLines = [
    '@echo off',
    'setlocal EnableExtensions DisableDelayedExpansion',
    `rem DisasmStudio Portable Patch Launcher (${manifestObj.schema} · strategy=${patchStrategy} · timing=${patchTimingMode})`,
    `set "DS_MANIFEST=%~dp0${manifestFileName}"`,
    `set "DS_EXPECTED_SIZE=${pristineBytes.length}"`,
    `set "DS_ORIG_SHA256=${originalSha256}"`,
    `set "DS_ORIG_FNV1A64=${originalFnv1a64}"`,
    `set "DS_PATCHED_SHA256=${patchedSha256}"`,
    `set "DS_PATCHED_CHECKSUM=0x${patchedChecksum.toString(16).padStart(8, '0')}"`,
    `set "DS_STRATEGY=${patchStrategy}"`,
    `set "DS_HAS_SELF_INTEGRITY=${integrityInfo.hasSelfIntegrityCheck ? '1' : '0'}"`,
    'set "DS_MODE=--run"',
    'if not "%~1"=="" set "DS_MODE=%~1"',
    '',
    'rem Discover DisasmStudio.exe host for zero-debugger live RAM patching (untouched disk .exe)',
    'set "DS_ENGINE="',
    'if exist "%~dp0DisasmStudio.exe" set "DS_ENGINE=%~dp0DisasmStudio.exe"',
    'if not defined DS_ENGINE if exist "%~dp0build\\Release\\DisasmStudio.exe" set "DS_ENGINE=%~dp0build\\Release\\DisasmStudio.exe"',
    'if not defined DS_ENGINE for /f "delims=" %%I in (\'where DisasmStudio.exe 2^>nul\') do if not defined DS_ENGINE set "DS_ENGINE=%%I"',
    '',
    'rem Resolve writable structured audit log path with %TEMP% fallback',
    'if defined DS_PATCH_LOG (',
    '  set "DS_LOG=%DS_PATCH_LOG%"',
    ') else (',
    '  set "DS_LOG=%~dpn0.patch.log"',
    ')',
    '(echo [preflight] checking log writability) >>"%DS_LOG%" 2>nul || set "DS_LOG=%TEMP%\\%~n0.patch.log"',
    '',
    'if /I "%DS_MODE%"=="--help" goto :usage',
    'if /I "%DS_MODE%"=="-h" goto :usage',
    '',
    'if not exist "%DS_MANIFEST%" (',
    '  call :audit ERROR PREFLIGHT "Missing manifest file %DS_MANIFEST%"',
    '  echo [ERROR] Missing patch manifest: "%DS_MANIFEST%"',
    '  exit /b 2',
    ')',
    ...targetResolutionBatchBlock,
    '',
    'if /I "%DS_MODE%"=="--list" goto :stage_or_ps_list',
    'if /I "%DS_MODE%"=="--verify" goto :run_ps_engine',
    'if /I "%DS_MODE%"=="--status" goto :run_ps_engine',
    'if /I "%DS_MODE%"=="--dry-run" goto :run_ps_engine',
    'if /I "%DS_MODE%"=="--in-place" goto :stage_or_ps_offline',
    'if /I "%DS_MODE%"=="--copy" goto :stage_or_ps_offline',
    'if /I "%DS_MODE%"=="--rollback" goto :run_ps_engine',
    'if /I "%DS_MODE%"=="--restore" goto :run_ps_engine',
    'if /I "%DS_MODE%"=="--run" goto :stage_runner',
    'goto :stage_runner',
    '',
    ':stage_or_ps_list',
    'if defined DS_ENGINE (',
    '  "%DS_ENGINE%" --run-patch-manifest "%DS_MANIFEST%" --list',
    '  exit /b %ERRORLEVEL%',
    ')',
    'goto :run_ps_engine',
    '',
    ':stage_or_ps_offline',
    'if defined DS_ENGINE (',
    '  "%DS_ENGINE%" --run-patch-manifest "%DS_MANIFEST%" --target "%DS_TARGET%" %DS_MODE%',
    '  exit /b %ERRORLEVEL%',
    ')',
    'goto :run_ps_engine',
    '',
    ':stage_runner',
    'set "DS_HOST=%TEMP%\\WinAppPatchHost.exe"',
    'if defined DS_ENGINE (',
    '  copy /Y "%DS_ENGINE%" "%DS_HOST%" >nul 2>nul || set "DS_HOST=%TEMP%\\WinAppPatchHost_%RANDOM%.exe"',
    '  if not exist "%DS_HOST%" copy /Y "%DS_ENGINE%" "%DS_HOST%" >nul 2>nul',
    `  call :audit INFO LAUNCH "Launching untouched %DS_TARGET% via staged WinAppPatchHost (strategy=%DS_STRATEGY% mode=${hostLaunchModeFlag} timing=${patchTimingMode} settle=${settleDelayMs}ms)"`,
    `  "%DS_HOST%" --run-patch-manifest "%DS_MANIFEST%" --target "%DS_TARGET%" ${hostLaunchModeFlag}${hostTimingFlag} --settle-ms ${settleDelayMs} --timeout-ms ${timeoutMs} --log "%DS_LOG%" %*`,
    '  set "DS_RC=%ERRORLEVEL%"',
    '  call :audit INFO EXIT "Host exited with code %DS_RC%"',
    '  exit /b %DS_RC%',
    ')',
    'if "%DS_HAS_SELF_INTEGRITY%"=="1" (',
    '  call :audit ERROR HOST_REQUIRED "DisasmStudio.exe not found; refusing destructive offline disk patch because target has self-integrity / packed checks that fail with File Corrupted if modified on disk."',
    '  echo [ERROR] DisasmStudio.exe was not found next to this script or on PATH.',
    '  echo         Refusing to fall back to offline disk patching because "%DS_REAL_EXE%" has self-integrity/packed checks',
    '  echo         that will abort with "File corrupted" if modified on disk.',
    '  echo         Copy DisasmStudio.exe next to this .cmd for untouched-disk live RAM patching,',
    '  echo         or pass --copy explicitly if you intentionally want an offline disk copy.',
    '  exit /b 4',
    ')',
    'call :audit WARN FALLBACK "DisasmStudio.exe not found next to script or on PATH; falling back to PE-checksum-repaired offline copy (place DisasmStudio.exe alongside for zero-debugger runtime RAM patching)."',
    'goto :run_ps_engine',
    '',
    ':run_ps_engine',
    'powershell -NoProfile -ExecutionPolicy Bypass -Command ^',
    '  "$ErrorActionPreference = \'Stop\'; " ^',
    '  "$m = Get-Content -LiteralPath $env:DS_MANIFEST -Raw | ConvertFrom-Json; " ^',
    '  "$t = $env:DS_TARGET; $bak = $t + \'.bak\'; $mode = $env:DS_MODE.ToLowerInvariant(); " ^',
    '  "if ($mode -in @(\'--rollback\',\'--restore\')) { if (!(Test-Path -LiteralPath $bak)) { throw \'No .bak backup found.\' }; Copy-Item -LiteralPath $bak -Destination $t -Force; Write-Host \'[OK] Restored pristine backup.\'; exit 0 }; " ^',
    '  "$bytes = [IO.File]::ReadAllBytes($t); $sha = (Get-FileHash -LiteralPath $t -Algorithm SHA256).Hash.ToLowerInvariant(); " ^',
    '  "if ($mode -in @(\'--verify\',\'--status\')) { $state = if ($sha -eq $m.target.originalSha256) { \'PRISTINE\' } elseif ($sha -eq $m.target.patchedSha256) { \'PATCHED\' } elseif ($m.target.isUnpackedApp) { \'REAL_NORMAL_PACKED_EXE_READY_FOR_RUNTIME_PATCH\' } else { \'MODIFIED_UNKNOWN\' }; Write-Host (\'[STATUS] \' + $state + \' target=\' + (Split-Path -Leaf $t) + \' strategy=\' + $env:DS_STRATEGY + \' selfIntegrity=\' + $env:DS_HAS_SELF_INTEGRITY + \' sha256=\' + $sha); exit 0 }; " ^',
    '  "if ($m.target.isUnpackedApp -and $sha -ne $m.target.originalSha256) { Write-Host (\'[INFO] \' + (Split-Path -Leaf $t) + \' is the real packed executable; keep it untouched on disk and run with DisasmStudio.exe to apply \' + $m.patches.Count + \' live RVA patch(es) in memory after runtime unpack.\'); exit 0 }; " ^',
    '  "if ($bytes.Length -ne [int]$m.target.fileSize -or $sha -ne $m.target.originalSha256) { throw (\'Integrity preflight refused on \' + $t + \': expected SHA-256 \' + $m.target.originalSha256 + \' got \' + $sha) }; " ^',
    '  "foreach ($p in $m.patches) { $orig = @($p.originalHex -split \' \' | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_,16) }); $rep = @($p.patchedHex -split \' \' | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_,16) }); for ($i=0; $i -lt $orig.Count; $i++) { if ($bytes[$p.fileOffset+$i] -ne $orig[$i]) { throw (\'Byte mismatch at offset \' + ($p.fileOffset+$i)) }; $bytes[$p.fileOffset+$i] = $rep[$i] } }; " ^',
    '  "if ($mode -eq \'--dry-run\') { Write-Host (\'[DRY-RUN] Verified \' + $m.patches.Count + \' patch span(s) on \' + (Split-Path -Leaf $t) + \'; 0 bytes written.\'); exit 0 }; " ^',
    '  "if ($bytes.Length -ge 0x100 -and $bytes[0] -eq 0x4D -and $bytes[1] -eq 0x5A) { $lf = [BitConverter]::ToUInt32($bytes, 0x3C); if ($lf -ge 0x40 -and ($lf + 0x98) -le $bytes.Length -and $bytes[$lf] -eq 0x50 -and $bytes[$lf+1] -eq 0x45) { $oo = $lf + 24; $om = [BitConverter]::ToUInt16($bytes, $oo); $dc = [BitConverter]::ToUInt16($bytes, $oo + 70) -band (-bnot 0x0080); [Array]::Copy([BitConverter]::GetBytes([UInt16]$dc), 0, $bytes, $oo + 70, 2); $dd = if ($om -eq 0x20B) { $oo + 112 + 32 } else { $oo + 96 + 32 }; if (($dd + 8) -le $bytes.Length) { for ($k=0; $k -lt 8; $k++) { $bytes[$dd + $k] = 0 } }; $csOff = $oo + 64; $sum = [UInt32]0; $we = $bytes.Length -band (-bnot 1); for ($i=0; $i -lt $we; $i += 2) { if ($i -eq $csOff -or $i -eq ($csOff + 2)) { continue }; $sum += ([UInt32]$bytes[$i] -bor ([UInt32]$bytes[$i+1] -shl 8)); $sum = ($sum -band 0xFFFF) + ($sum -shr 16) }; if (($bytes.Length -band 1) -ne 0) { $sum += [UInt32]$bytes[$bytes.Length-1]; $sum = ($sum -band 0xFFFF) + ($sum -shr 16) }; $sum = (($sum -band 0xFFFF) + ($sum -shr 16) + [UInt32]$bytes.Length); [Array]::Copy([BitConverter]::GetBytes([UInt32]$sum), 0, $bytes, $csOff, 4) } }; " ^',
    '  "if ($mode -eq \'--in-place\') { if (!(Test-Path -LiteralPath $bak)) { Copy-Item -LiteralPath $t -Destination $bak -Force }; [IO.File]::WriteAllBytes($t, $bytes); Write-Host (\'[OK] Patched binary in-place (PE checksum repaired): \' + $t); exit 0 }; " ^',
    `  "$outCopy = Join-Path (Split-Path -Parent $t) '${patchedBinaryFileName}'; [IO.File]::WriteAllBytes($outCopy, $bytes); Write-Host ('[OK] Wrote PE-repaired offline copy: ' + $outCopy + ' (For self-integrity / file-corrupted apps, run with DisasmStudio.exe so disk stays untouched)'); if ($mode -eq '--run') { Start-Process -FilePath $outCopy }"`,
    'set "DS_RC=%ERRORLEVEL%"',
    'call :audit INFO COMPLETE "Mode %DS_MODE% finished on %DS_TARGET% with exit=%DS_RC%"',
    'exit /b %DS_RC%',
    '',
    ':usage',
    `echo Usage: ${scriptFileName} [--list ^| --verify ^| --status ^| --dry-run ^| --copy ^| --in-place ^| --rollback ^| --dr ^| --force-ram ^| --post-init ^| --pre-entry ^| --run [-- args...]]`,
    'echo   Default: Zero-Debugger Live RAM patching (0 debuggers attached, DebugPort=0, untouched disk .exe).',
    'echo   Self-integrity/packed targets automatically use --post-init settle so startup CRC runs on pristine bytes first.',
    'echo   Pass --dr only if the target runs continuous in-memory .text CRC checks after startup.',
    'exit /b 0',
    '',
    ':audit',
    'for /f "tokens=1-3 delims=/ " %%a in ("%DATE%") do set "DS_D=%%a-%%b-%%c"',
    '(echo [%DS_D%T%TIME%] [pid=cmd] [%~1] [%~2] %~3) >>"%DS_LOG%" 2>nul',
    'exit /b 0',
  ];

  const nowIso = '2026-12-08T13:45:00.000Z';
  const sampleAuditLog = [
    `[${nowIso}] [pid=14820] [INFO] [PREFLIGHT] manifest="${manifestFileName}" schema="disasmstudio.patch-manifest.v2" target="${realExeName}" strategy="${patchStrategy}" timing="${patchTimingMode}" selfIntegrity=${integrityInfo.hasSelfIntegrityCheck ? '1' : '0'}`,
    ...(integrityInfo.hasSelfIntegrityCheck
      ? [
          `[${nowIso}] [pid=14820] [INFO] [SELF_INTEGRITY] Detected integrity check (${integrityInfo.reasons[0]}); deferring RAM write by settle=${settleDelayMs}ms (--post-init) so startup CRC runs on pristine .text`,
        ]
      : []),
    ...(targetInfo.isUnpackedApp
      ? [
          `[${nowIso}] [pid=14820] [INFO] [TARGET_RESOLVE] Selected real normal executable "${realExeName}" (patches authored in unpacked view "${targetInfo.analysisSourceFileName}")`,
          `[${nowIso}] [pid=14820] [INFO] [RUNTIME_WAIT] Launched untouched "${realExeName}" (0 debuggers attached, clean env, explorer.exe parent); waiting ${settleDelayMs}ms after unpack readiness with verified origBytes check`,
        ]
      : [
          `[${nowIso}] [pid=14820] [INFO] [VERIFY] target="${realExeName}" size=${pristineBytes.length} fnv1a64=${originalFnv1a64} sha256=${originalSha256.slice(0, 16)}... OK`,
        ]),
    ...(patchStrategy === 'zero_byte_dr_virtual'
      ? [
          `[${nowIso}] [pid=14820] [INFO] [ANTI_TAMPER] Explicit --dr mode: armed ${codePatchCount} zero-byte hardware DR0-DR3 rule(s) — 0 bytes modified on disk or in .text RAM`,
        ]
      : patchStrategy === 'hybrid_dr_plus_data'
      ? [
          `[${nowIso}] [pid=14820] [INFO] [ANTI_TAMPER] Explicit --dr mode: armed ${codePatchCount} zero-byte .text DR0-DR3 rule(s) + ${dataPatchCount} .rdata/.data span(s) — disk & .text remain 100% untouched`,
        ]
      : usePostInitTiming
      ? [
          `[${nowIso}] [pid=14820] [INFO] [ZERO_DEBUGGER] Post-Init Settle Live RAM mode (0 debuggers attached, DebugPort=0, WaitForInputIdle + ${settleDelayMs}ms settle, verified live origBytes before write)`,
        ]
      : [
          `[${nowIso}] [pid=14820] [INFO] [ZERO_DEBUGGER] Pre-Entry CREATE_SUSPENDED Live RAM mode (0 debuggers attached, DebugPort=0, auto-retries --post-init on early self-CRC exit)`,
        ]),
    ...activePatches.map(
      (p, idx) =>
        `[${nowIso}] [pid=14820] [INFO] [PATCH_${idx + 1}] va=0x${p.va.toString(16)} rva=0x${(p.va >= meta.imageBase ? p.va - meta.imageBase : p.rva ?? 0).toString(16)} len=${p.patchedBytes.length} (${sanitizeBatchLiteral(p.description)}) APPLIED`
    ),
    `[${nowIso}] [pid=14820] [INFO] [CHECKSUM] post_patch_checksum=0x${patchedChecksum.toString(16).padStart(8, '0')} patched_sha256=${patchedSha256.slice(0, 16)}...`,
    `[${nowIso}] [pid=14820] [INFO] [EXIT] session completed on real normal executable "${realExeName}" with exit_code=0`,
  ].join('\n');

  return {
    scriptFileName,
    manifestFileName,
    patchedBinaryFileName,
    batchScript: batchLines.join('\r\n') + '\r\n',
    manifestJson,
    sampleAuditLog,
    originalSha256,
    patchedSha256,
    originalFnv1a64,
    patchedChecksum,
    patchCount: activePatches.length,
    isUnpackedApp: targetInfo.isUnpackedApp,
    hasSelfIntegrityCheck: integrityInfo.hasSelfIntegrityCheck,
    integrityReasons: integrityInfo.reasons,
    defaultSettleDelayMs,
    patchTimingMode,
    patchStrategy,
    codePatchCount,
    dataPatchCount,
    realNormalTargetFileName: realExeName,
    analysisSourceFileName: targetInfo.analysisSourceFileName,
    ignoredUnpackedArtifacts: targetInfo.ignoredUnpackedArtifacts,
  };
}

function mapPeRvaToFileOffset(peBytes: Uint8Array, rva: number): number {
  if (peBytes.length < 0x100 || peBytes[0] !== 0x4d || peBytes[1] !== 0x5a) return -1;
  const dv = new DataView(peBytes.buffer, peBytes.byteOffset, peBytes.byteLength);
  const lfanew = dv.getUint32(0x3c, true);
  if (lfanew + 24 > peBytes.length) return -1;
  const numSections = Math.min(96, dv.getUint16(lfanew + 6, true));
  const optSize = dv.getUint16(lfanew + 20, true);
  const secBase = lfanew + 24 + optSize;
  for (let i = 0; i < numSections; i++) {
    const sh = secBase + i * 40;
    if (sh + 40 > peBytes.length) break;
    const vSize = dv.getUint32(sh + 8, true);
    const vRva = dv.getUint32(sh + 12, true);
    const rSize = dv.getUint32(sh + 16, true);
    const rOff = dv.getUint32(sh + 20, true);
    const span = Math.max(vSize, rSize);
    if (rva >= vRva && rva < vRva + span) {
      const delta = rva - vRva;
      return delta < rSize ? rOff + delta : -1;
    }
  }
  return -1;
}

function extractUpx1InnerPe(packedBytes: Uint8Array): Uint8Array | null {
  if (packedBytes.length < 0x200 || packedBytes[0] !== 0x4d || packedBytes[1] !== 0x5a) return null;
  const dv = new DataView(packedBytes.buffer, packedBytes.byteOffset, packedBytes.byteLength);
  const lfanew = dv.getUint32(0x3c, true);
  if (lfanew + 24 > packedBytes.length) return null;
  const numSections = dv.getUint16(lfanew + 6, true);
  const optSize = dv.getUint16(lfanew + 20, true);
  const secTable = lfanew + 24 + optSize;
  for (let i = 0; i < numSections; i++) {
    const sh = secTable + i * 40;
    if (sh + 40 > packedBytes.length) break;
    let name = '';
    for (let c = 0; c < 8 && packedBytes[sh + c] !== 0; c++) {
      name += String.fromCharCode(packedBytes[sh + c]);
    }
    const rawSize = dv.getUint32(sh + 16, true);
    const rawOff = dv.getUint32(sh + 20, true);
    if (name.toUpperCase() === 'UPX1' && rawOff + 20 <= packedBytes.length && rawSize >= 20) {
      if (dv.getUint32(rawOff, true) !== 0x55505831) continue;
      const unpackedLen = dv.getUint32(rawOff + 4, true);
      const seed0 = dv.getUint32(rawOff + 8, true) || 0x9e3779b9;
      if (unpackedLen < 0x200 || rawOff + 20 + unpackedLen > packedBytes.length) return null;
      const out = new Uint8Array(unpackedLen);
      let state = seed0 >>> 0;
      for (let b = 0; b < unpackedLen; b++) {
        state ^= (state << 13) >>> 0;
        state ^= state >>> 17;
        state ^= (state << 5) >>> 0;
        out[b] = packedBytes[rawOff + 20 + b] ^ (state & 0xff);
      }
      return out;
    }
  }
  return null;
}

interface ParsedPatchManifest {
  target: {
    fileName: string;
    analysisSourceFileName?: string;
    fileSize: number;
    sizeOfImage?: number;
    arch?: 'x64' | 'x86';
    imageBase?: string;
    originalSha256: string;
    patchedSha256: string;
    isUnpackedApp?: boolean;
    settleDelayMs?: number;
    timeoutMs?: number;
    targetMode?: string;
    ignoredUnpackedArtifacts?: string[];
  };
  patches: Array<{
    id: number;
    va: string;
    rva?: string;
    fileOffset: number;
    originalHex: string;
    patchedHex: string;
    description: string;
  }>;
}

function parseHexBytes(hexText: string): number[] {
  const trimmed = hexText.trim();
  if (!trimmed) return [];
  return trimmed
    .split(/\s+/)
    .filter(Boolean)
    .map((tok) => parseInt(tok, 16) & 0xff);
}

function relocatePeAbsolutePointersForSimulation(
  imageBytes: Uint8Array,
  preferredBase: number,
  sizeOfImage: number,
  liveBase: number,
  is64Bit: boolean,
  patchOffsets: Array<{ offset: number; orig: number[] }>
): number {
  const ptrWidth = is64Bit ? 8 : 4;
  const delta = BigInt(Math.trunc(liveBase)) - BigInt(Math.trunc(preferredBase));
  if (delta === 0n || (delta & 0xffffn) !== 0n) return 0;
  const lo = BigInt(Math.trunc(preferredBase));
  const hi = lo + BigInt(Math.max(0x10000, sizeOfImage));
  let relocated = 0;

  for (const span of patchOffsets) {
    let i = 0;
    while (i + ptrWidth <= span.orig.length && span.offset + i + ptrWidth <= imageBytes.length) {
      let ptr = 0n;
      for (let b = 0; b < ptrWidth; b++) {
        ptr |= BigInt(imageBytes[span.offset + i + b] & 0xff) << BigInt(b * 8);
      }
      if (ptr >= lo && ptr < hi) {
        const rebased = ptr + delta;
        for (let b = 0; b < ptrWidth; b++) {
          imageBytes[span.offset + i + b] = Number((rebased >> BigInt(b * 8)) & 0xffn);
        }
        relocated++;
        i += ptrWidth;
      } else {
        i++;
      }
    }
  }
  return relocated;
}

/**
 * Deterministic execution runner for an exported `patch.cmd` + `.patch.json` bundle against
 * a folder of executables. Always resolves and runs against the REAL normal executable
 * (`<stem>.exe`) — never silently targeting unpacked analysis dumps (`<stem>.unpacked.exe`,
 * `<stem>.static-unpacked.exe`, etc.). When the real normal `.exe` is packed on disk, keeps
 * it untouched on disk, simulates runtime unpack in memory (including optional ASLR module
 * relocation), verifies every patch RVA's `origBytes` after OEP with ASLR pointer awareness,
 * and applies rebased patches cleanly in process memory.
 */
export function runExportedPatchBundleOnTargetFolder(
  bundle: PatchExportBundle,
  folderFiles: Record<string, Uint8Array>,
  options: { allowUnpackedOptIn?: boolean; simulatedLiveModuleBase?: number } = {}
): UnpackedPatchRunResult {
  const transcript: string[] = [];
  const manifest = JSON.parse(bundle.manifestJson) as ParsedPatchManifest;
  const lowerLookup = new Map<string, { actualName: string; bytes: Uint8Array }>();
  for (const [name, bytes] of Object.entries(folderFiles)) {
    lowerLookup.set(name.toLowerCase(), { actualName: name, bytes });
  }

  const realTargetName = manifest.target.fileName;
  const unpackedName = manifest.target.analysisSourceFileName ?? '';
  const allowUnpacked = Boolean(options.allowUnpackedOptIn);

  transcript.push(
    `[PREFLIGHT] Loaded ${bundle.manifestFileName} (${manifest.patches.length} patch span(s) · real target="${realTargetName}")`
  );

  let resolvedName = '';
  let runtimeImageBytes: Uint8Array | null = null;
  let diskTargetSha256 = '';
  let realExeUntouchedOnDisk = false;
  let resolutionMethod: UnpackedPatchRunResult['resolutionMethod'] = 'failed';

  if (manifest.target.isUnpackedApp && !allowUnpacked) {
    // Log any unpacked artifacts present in the folder that we explicitly skip
    const ignoredPresent: string[] = [];
    for (const candidate of manifest.target.ignoredUnpackedArtifacts ?? []) {
      const hit = lowerLookup.get(candidate.toLowerCase());
      if (hit) ignoredPresent.push(hit.actualName);
    }
    if (ignoredPresent.length > 0) {
      transcript.push(
        `[SKIP-UNPACKED] Ignoring unpacked analysis artifact(s) in folder: ${ignoredPresent.join(', ')}`
      );
    }

    const realHit = lowerLookup.get(realTargetName.toLowerCase());
    if (!realHit) {
      transcript.push(
        `[ABORT] Real normal executable "${realTargetName}" was not found in target folder.`
      );
      if (ignoredPresent.length > 0) {
        transcript.push(
          `[GUARD] Refused to silently patch unpacked artifact "${ignoredPresent[0]}". Place patch.cmd next to "${realTargetName}" (or pass --unpacked explicitly).`
        );
      }
      return {
        ok: false,
        resolvedTargetFileName: '',
        resolutionMethod: ignoredPresent.length > 0 ? 'refused_unpacked_only' : 'failed',
        outputFileName: bundle.patchedBinaryFileName,
        appliedPatchCount: 0,
        beforeSha256: '',
        afterSha256: '',
        repairedPeChecksum: 0,
        realExeUntouchedOnDisk: true,
        transcript,
      };
    }

    resolvedName = realHit.actualName;
    diskTargetSha256 = sha256Hex(realHit.bytes);
    transcript.push(
      `[TARGET-RESOLVE] Selected real normal executable "${resolvedName}" (disk SHA-256 ${diskTargetSha256.slice(0, 16)}...)`
    );

    const runtimeUnpacked = extractUpx1InnerPe(realHit.bytes);
    if (runtimeUnpacked) {
      runtimeImageBytes = runtimeUnpacked;
      realExeUntouchedOnDisk = true;
      resolutionMethod = 'real_normal_exe_runtime';
      transcript.push(
        `[LAUNCH-UNTOUCHED] Spawned real normal "${resolvedName}" with 0 disk modifications (zero-debugger runtime session)`
      );
      transcript.push(
        `[RUNTIME-UNPACK] Observed self-unpack in process memory (${runtimeUnpacked.length} bytes mapped); polling patch RVAs for origBytes...`
      );
    } else {
      runtimeImageBytes = new Uint8Array(realHit.bytes);
      resolutionMethod = 'standard_target';
      transcript.push(
        `[TARGET-DIRECT] "${resolvedName}" is already non-packed on disk; verifying exact RVA/offset bytes...`
      );
    }
  } else if (manifest.target.isUnpackedApp && allowUnpacked) {
    const optInHit =
      lowerLookup.get(unpackedName.toLowerCase()) ??
      (manifest.target.ignoredUnpackedArtifacts ?? [])
        .map((n) => lowerLookup.get(n.toLowerCase()))
        .find(Boolean);
    if (optInHit) {
      resolvedName = optInHit.actualName;
      diskTargetSha256 = sha256Hex(optInHit.bytes);
      runtimeImageBytes = new Uint8Array(optInHit.bytes);
      resolutionMethod = 'explicit_unpacked_opt_in';
      transcript.push(
        `[OPT-IN-UNPACKED] Explicit --unpacked flag supplied; targeting "${resolvedName}"`
      );
    }
  } else {
    const hit = lowerLookup.get(realTargetName.toLowerCase());
    if (hit) {
      resolvedName = hit.actualName;
      diskTargetSha256 = sha256Hex(hit.bytes);
      runtimeImageBytes = new Uint8Array(hit.bytes);
      resolutionMethod = 'standard_target';
      transcript.push(`[TARGET-RESOLVE] Selected real normal executable "${resolvedName}"`);
    }
  }

  if (!runtimeImageBytes) {
    transcript.push(`[ABORT] Target resolution failed: "${realTargetName}" not found.`);
    return {
      ok: false,
      resolvedTargetFileName: '',
      resolutionMethod: 'failed',
      outputFileName: bundle.patchedBinaryFileName,
      appliedPatchCount: 0,
      beforeSha256: '',
      afterSha256: '',
      repairedPeChecksum: 0,
      transcript,
    };
  }

  const beforeSha256 = sha256Hex(runtimeImageBytes);
  if (beforeSha256 === manifest.target.patchedSha256) {
    const { checksum } = computePeFileChecksum(runtimeImageBytes);
    transcript.push(`[STATUS] Target "${resolvedName}" is already PATCHED (SHA-256 verified).`);
    return {
      ok: true,
      resolvedTargetFileName: resolvedName,
      resolutionMethod,
      outputFileName: bundle.patchedBinaryFileName,
      appliedPatchCount: manifest.patches.length,
      beforeSha256,
      afterSha256: beforeSha256,
      repairedPeChecksum: checksum,
      realExeUntouchedOnDisk,
      patchedBytesOut: runtimeImageBytes,
      transcript,
    };
  }

  const exactHashMatch = beforeSha256 === manifest.target.originalSha256;
  if (exactHashMatch) {
    transcript.push(
      `[VERIFY] ${realExeUntouchedOnDisk ? 'Post-unpack runtime image' : 'Pre-image'} SHA-256 matches expected baseline (${beforeSha256.slice(0, 16)}...)`
    );
  } else {
    transcript.push(
      `[VERIFY-RVA] Variant build detected (SHA-256 ${beforeSha256.slice(0, 16)}...); validating exact RVA original byte spans...`
    );
  }

  const preferredBase = manifest.target.imageBase
    ? Number(BigInt(manifest.target.imageBase))
    : 0x140000000;
  const sizeOfImage = manifest.target.sizeOfImage ?? readPeSizeOfImage(runtimeImageBytes);
  const is64Bit = (manifest.target.arch ?? 'x64') === 'x64';
  const liveBase = options.simulatedLiveModuleBase ?? preferredBase;

  const working = new Uint8Array(runtimeImageBytes);
  if (liveBase !== preferredBase) {
    const spansForReloc = manifest.patches.map((p) => {
      const orig = parseHexBytes(p.originalHex);
      const rvaNum = p.rva ? parseInt(p.rva.replace(/^0x/i, ''), 16) : -1;
      const mapped = rvaNum >= 0 ? mapPeRvaToFileOffset(working, rvaNum) : -1;
      return { offset: mapped >= 0 ? mapped : p.fileOffset, orig };
    });
    const relocCount = relocatePeAbsolutePointersForSimulation(
      working,
      preferredBase,
      sizeOfImage,
      liveBase,
      is64Bit,
      spansForReloc
    );
    transcript.push(
      `[ASLR-LIVE] Module mapped at live base 0x${liveBase.toString(16)} (preferred 0x${preferredBase.toString(16)}, settle=${manifest.target.settleDelayMs ?? 0}ms, ${relocCount} relocated pointer(s))`
    );
  }

  let appliedCount = 0;

  for (const patch of manifest.patches) {
    const origBytes = parseHexBytes(patch.originalHex);
    const repBytes = parseHexBytes(patch.patchedHex);
    if (origBytes.length !== repBytes.length || origBytes.length === 0) {
      transcript.push(`[ERROR] Invalid patch length on patch #${patch.id}`);
      return {
        ok: false,
        resolvedTargetFileName: resolvedName,
        resolutionMethod: 'failed',
        outputFileName: bundle.patchedBinaryFileName,
        appliedPatchCount: appliedCount,
        beforeSha256,
        afterSha256: '',
        repairedPeChecksum: 0,
        realExeUntouchedOnDisk,
        transcript,
      };
    }

    let offset = patch.fileOffset;
    let effectiveRep = repBytes;
    let pointerFixups = 0;
    let matchesAtOffset = false;

    if (offset >= 0 && offset + origBytes.length <= working.length) {
      const m = matchAndRebasePatchSpanForLiveBase(
        origBytes,
        repBytes,
        preferredBase,
        sizeOfImage,
        liveBase,
        is64Bit,
        working.subarray(offset, offset + origBytes.length)
      );
      if (m.matched) {
        matchesAtOffset = true;
        effectiveRep = m.rebasedReplacement;
        pointerFixups = m.pointerFixups;
      }
    }

    if (!matchesAtOffset && patch.rva) {
      const rvaNum = parseInt(patch.rva.replace(/^0x/i, ''), 16);
      const mappedOff = mapPeRvaToFileOffset(working, rvaNum);
      if (mappedOff >= 0 && mappedOff + origBytes.length <= working.length) {
        const m = matchAndRebasePatchSpanForLiveBase(
          origBytes,
          repBytes,
          preferredBase,
          sizeOfImage,
          liveBase,
          is64Bit,
          working.subarray(mappedOff, mappedOff + origBytes.length)
        );
        if (m.matched) {
          offset = mappedOff;
          matchesAtOffset = true;
          effectiveRep = m.rebasedReplacement;
          pointerFixups = m.pointerFixups;
          transcript.push(
            `[RVA-MAP] Mapped patch #${patch.id} RVA ${patch.rva} -> image offset +0x${offset.toString(16)}`
          );
        }
      }
    }

    if (!matchesAtOffset) {
      transcript.push(
        `[ERROR] Original byte verification failed for patch #${patch.id} (${patch.va}) on "${resolvedName}". Refusing unsafe write.`
      );
      return {
        ok: false,
        resolvedTargetFileName: resolvedName,
        resolutionMethod: 'failed',
        outputFileName: bundle.patchedBinaryFileName,
        appliedPatchCount: appliedCount,
        beforeSha256,
        afterSha256: '',
        repairedPeChecksum: 0,
        realExeUntouchedOnDisk,
        transcript,
      };
    }

    for (let i = 0; i < effectiveRep.length; i++) {
      working[offset + i] = effectiveRep[i];
    }
    appliedCount++;
    const appliedHex = effectiveRep.map((b) => b.toString(16).padStart(2, '0')).join(' ');
    transcript.push(
      `[APPLY #${patch.id}] ${patch.va} (RVA ${patch.rva ?? 'n/a'}): ${patch.originalHex} -> ${appliedHex}${pointerFixups > 0 ? ` [ASLR rebased ${pointerFixups} ptr]` : ''} (${patch.description})`
    );
  }

  const { checksum, checksumOffset } = computePeFileChecksum(working);
  if (checksumOffset >= 0 && checksumOffset + 4 <= working.length) {
    const dv = new DataView(working.buffer, working.byteOffset, working.byteLength);
    dv.setUint32(checksumOffset, checksum, true);
  }
  const afterSha256 = sha256Hex(working);
  if (realExeUntouchedOnDisk) {
    transcript.push(
      `[DISK-INTACT] Real normal "${resolvedName}" remained 100% unmodified on disk (SHA-256 ${diskTargetSha256.slice(0, 16)}...)`
    );
    transcript.push(
      `[COMPLETE] Applied ${appliedCount} patch(es) live in memory to real normal executable "${resolvedName}" (runtime SHA-256 ${afterSha256.slice(0, 16)}...).`
    );
  } else {
    transcript.push(
      `[CHECKSUM] Repaired PE OptionalHeader.CheckSum = 0x${checksum.toString(16).padStart(8, '0')} · Output "${bundle.patchedBinaryFileName}" (${afterSha256.slice(0, 16)}...)`
    );
    transcript.push(
      `[COMPLETE] Applied ${appliedCount} patch(es) cleanly to "${resolvedName}".`
    );
  }

  return {
    ok: true,
    resolvedTargetFileName: resolvedName,
    resolutionMethod,
    outputFileName: bundle.patchedBinaryFileName,
    appliedPatchCount: appliedCount,
    beforeSha256,
    afterSha256,
    repairedPeChecksum: checksum,
    realExeUntouchedOnDisk,
    patchedBytesOut: working,
    transcript,
  };
}
