import type {
  BinarySection,
  ExportedPatchCmdBundle,
  PatchCmdExportOptions,
  PatchCmdFlagCapability,
  PatchSpanRecord,
  PeHeaderRepairSummary,
} from '../types';
import { formatHexVa } from './x86Decoder';

const FNV_OFFSET_BASIS_64 = 0xcbf29ce484222325n;
const FNV_PRIME_64 = 0x100000001b3n;
const MASK_64 = 0xffffffffffffffffn;

export const DEFAULT_PATCH_CMD_OPTIONS: PatchCmdExportOptions = {
  recalculatePeChecksum: true,
  defaultMode: 'copy_on_write',
};

export function computeFnv1a64Hex(buf: Uint8Array): string {
  let hash = FNV_OFFSET_BASIS_64;
  for (let i = 0; i < buf.length; i++) {
    hash ^= BigInt(buf[i]);
    hash = (hash * FNV_PRIME_64) & MASK_64;
  }
  return hash.toString(16).toUpperCase().padStart(16, '0');
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr32(v: number, n: number): number {
  return (v >>> n) | (v << (32 - n));
}

/**
 * Pure synchronous FIPS 180-4 SHA-256 implementation for deterministic worker & test verification.
 */
export function computeSha256Hex(buf: Uint8Array): string {
  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const bitLenHi = Math.floor((buf.length * 8) / 0x100000000);
  const bitLenLo = (buf.length * 8) >>> 0;
  const paddedLen = Math.ceil((buf.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(buf);
  padded[buf.length] = 0x80;

  const dv = new DataView(padded.buffer);
  dv.setUint32(paddedLen - 8, bitLenHi, false);
  dv.setUint32(paddedLen - 4, bitLenLo, false);

  const w = new Uint32Array(64);
  for (let chunk = 0; chunk < paddedLen; chunk += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = dv.getUint32(chunk + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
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
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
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
    .map((v) => (v >>> 0).toString(16).toUpperCase().padStart(8, '0'))
    .join('');
}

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

function writeU32LE(buf: Uint8Array, off: number, val: number): void {
  if (off < 0 || off + 4 > buf.length) return;
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

/**
 * Locates the PE OptionalHeader.CheckSum file offset if `buf` is a valid PE32 / PE32+ image.
 */
export function locatePeCheckSumOffset(buf: Uint8Array): number {
  if (buf.length < 0x98 || buf[0] !== 0x4d || buf[1] !== 0x5a) return -1;
  const peOff = readU32LE(buf, 0x3c);
  if (
    peOff < 0x40 ||
    peOff + 24 + 68 > buf.length ||
    buf[peOff] !== 0x50 ||
    buf[peOff + 1] !== 0x45 ||
    buf[peOff + 2] !== 0 ||
    buf[peOff + 3] !== 0
  ) {
    return -1;
  }
  const optOff = peOff + 24;
  const magic = readU16LE(buf, optOff);
  if (magic !== 0x10b && magic !== 0x20b) return -1;
  return optOff + 64;
}

/**
 * Standard 16-bit folding PE OptionalHeader.CheckSum calculation (skipping the 4-byte CheckSum field).
 */
export function computePeCheckSum(
  buf: Uint8Array,
  checksumOffset = locatePeCheckSumOffset(buf)
): number {
  let sum = 0;
  const evenEnd = buf.length & ~1;
  for (let i = 0; i < evenEnd; i += 2) {
    if (checksumOffset >= 0 && (i === checksumOffset || i === checksumOffset + 2)) {
      continue;
    }
    const word = buf[i] | (buf[i + 1] << 8);
    sum += word;
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  if ((buf.length & 1) !== 0) {
    sum += buf[buf.length - 1];
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  sum = (sum & 0xffff) + (sum >>> 16);
  return ((sum & 0xffff) + buf.length) >>> 0;
}

export function buildPatchedBinaryWithPeCheckSum(
  workingBytes: Uint8Array,
  recalculatePeChecksum: boolean
): {
  outputBytes: Uint8Array;
  peHeaderRepair: PeHeaderRepairSummary;
  checksumOffset: number;
} {
  const out = new Uint8Array(workingBytes);
  const checksumOffset = locatePeCheckSumOffset(out);
  if (checksumOffset < 0) {
    return {
      outputBytes: out,
      checksumOffset: -1,
      peHeaderRepair: {
        applicable: false,
        oldCheckSum: 0,
        newCheckSum: 0,
        checksumUpdated: false,
      },
    };
  }

  const oldCheckSum = readU32LE(out, checksumOffset);
  const newCheckSum = computePeCheckSum(out, checksumOffset);
  if (recalculatePeChecksum) {
    writeU32LE(out, checksumOffset, newCheckSum);
  }

  return {
    outputBytes: out,
    checksumOffset,
    peHeaderRepair: {
      applicable: true,
      oldCheckSum,
      newCheckSum: recalculatePeChecksum ? newCheckSum : oldCheckSum,
      checksumUpdated: recalculatePeChecksum && newCheckSum !== oldCheckSum,
    },
  };
}

/**
 * Strips CR/LF/NUL control characters and neutralizes Windows CMD / batch metacharacters
 * so untrusted binary filenames or labels can never inject commands or forge multi-line log entries.
 */
export function sanitizeBatchToken(raw: string, fallback = 'target.exe'): string {
  const cleaned = raw
    .replace(/[\u0000-\u001f\u007f]+/g, '')
    .replace(/[&|<>^%"`!]+/g, '_')
    .trim();
  return cleaned.length > 0 ? cleaned.slice(0, 120) : fallback;
}

export function sanitizeLogMessage(raw: string): string {
  return raw
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, ' ')
    .replace(/[\u0000-\u001f\u007f]+/g, '.');
}

function bytesToSpacedHex(bytes: number[]): string {
  return bytes
    .map((b) => (b & 0xff).toString(16).toUpperCase().padStart(2, '0'))
    .join(' ');
}

function bytesToCompactHex(bytes: number[]): string {
  return bytes
    .map((b) => (b & 0xff).toString(16).toUpperCase().padStart(2, '0'))
    .join('');
}

function resolveOffsetToVaAndSection(
  fileOffset: number,
  sections: BinarySection[],
  imageBase: number
): { va: number; rva: number; sectionName: string } {
  for (const s of sections) {
    if (fileOffset >= s.rawOffset && fileOffset < s.rawOffset + s.rawSize) {
      const delta = fileOffset - s.rawOffset;
      return {
        va: s.virtualAddress + delta,
        rva: s.rva + delta,
        sectionName: s.name,
      };
    }
  }
  return {
    va: imageBase + fileOffset,
    rva: fileOffset,
    sectionName: '.header',
  };
}

/**
 * Coalesces modified byte offsets into deterministic, sorted contiguous PatchSpanRecords
 * while preserving pristine original bytes for preflight baseline verification.
 */
export function collectContiguousPatchSpans(
  pristineBytes: Uint8Array,
  workingBytes: Uint8Array,
  patchedOffsets: ReadonlySet<number>,
  sections: BinarySection[],
  imageBase: number
): PatchSpanRecord[] {
  if (patchedOffsets.size === 0) return [];

  const sortedOffsets = Array.from(patchedOffsets)
    .filter(
      (off) =>
        off >= 0 &&
        off < pristineBytes.length &&
        off < workingBytes.length &&
        pristineBytes[off] !== workingBytes[off]
    )
    .sort((a, b) => a - b);

  if (sortedOffsets.length === 0) return [];

  const spans: PatchSpanRecord[] = [];
  let spanStart = sortedOffsets[0];
  let prevOff = sortedOffsets[0];
  let orig: number[] = [pristineBytes[spanStart]];
  let patched: number[] = [workingBytes[spanStart]];
  let startMeta = resolveOffsetToVaAndSection(spanStart, sections, imageBase);

  const flush = () => {
    spans.push({
      va: startMeta.va,
      rva: startMeta.rva,
      fileOffset: spanStart,
      sectionName: startMeta.sectionName,
      originalBytes: orig,
      patchedBytes: patched,
    });
  };

  for (let i = 1; i < sortedOffsets.length; i++) {
    const off = sortedOffsets[i];
    const meta = resolveOffsetToVaAndSection(off, sections, imageBase);
    if (
      off === prevOff + 1 &&
      meta.sectionName === startMeta.sectionName &&
      orig.length < 64
    ) {
      orig.push(pristineBytes[off]);
      patched.push(workingBytes[off]);
      prevOff = off;
    } else {
      flush();
      spanStart = off;
      prevOff = off;
      startMeta = meta;
      orig = [pristineBytes[off]];
      patched = [workingBytes[off]];
    }
  }
  flush();

  return spans;
}

/**
 * Builds an operational multi-capability Windows `.cmd` patch launcher script, JSON patch manifest,
 * verified output binary buffer, and structured diagnostic audit log preview.
 */
export function buildHardenedPatchCmdBundle(params: {
  epoch: number;
  fileName: string;
  imageBase: number;
  pristineBytes: Uint8Array;
  workingBytes: Uint8Array;
  patchedOffsets: ReadonlySet<number>;
  sections: BinarySection[];
  options?: Partial<PatchCmdExportOptions>;
  generatedAtIso?: string;
}): ExportedPatchCmdBundle {
  const {
    epoch,
    fileName,
    imageBase,
    pristineBytes,
    workingBytes,
    patchedOffsets,
    sections,
    options: rawOptions,
    generatedAtIso = new Date().toISOString(),
  } = params;

  const options: PatchCmdExportOptions = {
    ...DEFAULT_PATCH_CMD_OPTIONS,
    ...rawOptions,
  };

  const safeTarget = sanitizeBatchToken(fileName, 'target.exe');
  const dotIdx = safeTarget.lastIndexOf('.');
  const stem = dotIdx > 0 ? safeTarget.slice(0, dotIdx) : safeTarget;
  const ext = dotIdx > 0 ? safeTarget.slice(dotIdx) : '.exe';

  const scriptFileName = `${stem}_patch.cmd`;
  const manifestFileName = `${stem}.patch.json`;
  const logFileName = `${stem}_patch.patch.log`;
  const outputBinaryName = `${stem}_patched${ext}`;
  const backupBinaryName = `${safeTarget}.bak`;

  const spans = collectContiguousPatchSpans(
    pristineBytes,
    workingBytes,
    patchedOffsets,
    sections,
    imageBase
  );

  const { outputBytes: patchedBinaryBytes, peHeaderRepair, checksumOffset } =
    buildPatchedBinaryWithPeCheckSum(
      workingBytes,
      options.recalculatePeChecksum
    );

  const baselineFnv1a64Hex = computeFnv1a64Hex(pristineBytes);
  const patchedFnv1a64Hex = computeFnv1a64Hex(patchedBinaryBytes);
  const baselineSha256Hex = computeSha256Hex(pristineBytes);
  const patchedSha256Hex = computeSha256Hex(patchedBinaryBytes);

  const totalPatchedBytes = spans.reduce(
    (acc, sp) => acc + sp.patchedBytes.length,
    0
  );

  const serializedSpans = spans
    .map((sp) => {
      const safeSec = sanitizeLogMessage(sp.sectionName).replace(/[;:]/g, '_');
      return [
        sp.fileOffset.toString(10),
        formatHexVa(sp.va),
        safeSec,
        bytesToCompactHex(sp.originalBytes),
        bytesToCompactHex(sp.patchedBytes),
      ].join(':');
    })
    .join(';');

  const defaultAction =
    options.defaultMode === 'in_place_backup' ? 'in_place' : 'apply';
  const peCsumHex = peHeaderRepair.applicable
    ? `0x${peHeaderRepair.newCheckSum.toString(16).toUpperCase().padStart(8, '0')}`
    : 'N/A';
  const origPeCsumHex = peHeaderRepair.applicable
    ? `0x${peHeaderRepair.oldCheckSum.toString(16).toUpperCase().padStart(8, '0')}`
    : 'N/A';

  const supportedFlags: PatchCmdFlagCapability[] = [
    {
      flag: '(default)',
      commandPreview: scriptFileName,
      description:
        options.defaultMode === 'in_place_backup'
          ? `Creates verified ${backupBinaryName} backup and atomically updates ${safeTarget}`
          : `Verifies baseline bytes & SHA-256, updates PE CheckSum, and commits ${outputBinaryName}`,
    },
    {
      flag: '--verify',
      commandPreview: `${scriptFileName} --verify`,
      description:
        'Non-destructive status inspection reporting PRISTINE, ALREADY_PATCHED, or MODIFIED_CONFLICT',
    },
    {
      flag: '--dry-run',
      commandPreview: `${scriptFileName} --dry-run`,
      description:
        'Simulates baseline verification, byte-span diffs, and PE CheckSum calculation without writing disk',
    },
    {
      flag: '--in-place',
      commandPreview: `${scriptFileName} --in-place`,
      description: `Backs up pristine ${safeTarget} to ${backupBinaryName} and atomically swaps in patched binary`,
    },
    {
      flag: '--rollback',
      commandPreview: `${scriptFileName} --rollback`,
      description: `Restores ${safeTarget} to verified baseline from ${backupBinaryName} or reverts patched spans`,
    },
    {
      flag: '--run',
      commandPreview: `${scriptFileName} --run -- --port 8080`,
      description:
        'Applies/verifies target binary, launches it forwarding trailing CLI arguments, and logs exit code',
    },
  ];

  const lines: string[] = [
    '@echo off',
    'setlocal EnableExtensions DisableDelayedExpansion',
    `rem DisasmStudio Hardened Patch Utility (${sanitizeLogMessage(generatedAtIso)})`,
    `rem Target: ${safeTarget} (${pristineBytes.length} bytes, FNV1a64=${baselineFnv1a64Hex}, SHA256=${baselineSha256Hex})`,
    `rem Capabilities: default(${defaultAction}) | --verify | --dry-run | --in-place | --rollback | --run [-- args...] | --help`,
    '',
    'set "DS_SCRIPT_DIR=%~dp0"',
    `set "DS_TARGET=%~dp0${safeTarget}"`,
    `set "DS_OUT=%~dp0${outputBinaryName}"`,
    `set "DS_BAK=%~dp0${backupBinaryName}"`,
    `set "DS_EXPECTED_SIZE=${pristineBytes.length}"`,
    `set "DS_BASELINE_FNV64=${baselineFnv1a64Hex}"`,
    `set "DS_BASELINE_SHA256=${baselineSha256Hex}"`,
    `set "DS_PATCHED_SHA256=${patchedSha256Hex}"`,
    `set "DS_CSUM_OFFSET=${options.recalculatePeChecksum ? checksumOffset : -1}"`,
    `set "DS_ORIG_CSUM=${peHeaderRepair.oldCheckSum >>> 0}"`,
    `set "DS_NEW_CSUM=${peHeaderRepair.newCheckSum >>> 0}"`,
    `set "DS_SPANS=${serializedSpans}"`,
    `set "DS_ACTION=${defaultAction}"`,
    'set "DS_RUN_AFTER=0"',
    'set "DS_FWD_ARGS="',
    '',
    ':ds_parse_args',
    'if "%~1"=="" goto :ds_args_done',
    'if /I "%~1"=="--help" goto :ds_show_help',
    'if /I "%~1"=="/?" goto :ds_show_help',
    'if /I "%~1"=="--verify" ( set "DS_ACTION=verify" & shift & goto :ds_parse_args )',
    'if /I "%~1"=="--status" ( set "DS_ACTION=verify" & shift & goto :ds_parse_args )',
    'if /I "%~1"=="--dry-run" ( set "DS_ACTION=dry_run" & shift & goto :ds_parse_args )',
    'if /I "%~1"=="--in-place" ( set "DS_ACTION=in_place" & shift & goto :ds_parse_args )',
    'if /I "%~1"=="--copy" ( set "DS_ACTION=apply" & shift & goto :ds_parse_args )',
    'if /I "%~1"=="--rollback" ( set "DS_ACTION=rollback" & shift & goto :ds_parse_args )',
    'if /I "%~1"=="--restore" ( set "DS_ACTION=rollback" & shift & goto :ds_parse_args )',
    'if /I "%~1"=="--run" ( set "DS_RUN_AFTER=1" & shift & goto :ds_parse_args )',
    'if "%~1"=="--" ( shift & goto :ds_collect_fwd )',
    ':ds_collect_fwd',
    'if "%~1"=="" goto :ds_args_done',
    'set "DS_FWD_ARGS=%DS_FWD_ARGS% "%~1""',
    'shift',
    'goto :ds_collect_fwd',
    '',
    ':ds_show_help',
    `echo Usage: ${scriptFileName} [--verify ^| --dry-run ^| --copy ^| --in-place ^| --rollback] [--run [-- target_args...]]`,
    'echo Exit codes: 0=Success, 11=MissingTarget, 12=EmptySpans, 13=NoPowerShell, 14=SizeMismatch, 15=OutOfBounds, 16=ByteMismatch, 17=VerifyFail, 18=Exception, 19=RollbackMissing',
    'exit /b 0',
    '',
    ':ds_args_done',
    'rem Negotiate writable UTF-8 audit log path (local directory first, %TEMP% fallback if read-only)',
    'if defined DS_PATCH_LOG (',
    '    set "DS_LOG=%DS_PATCH_LOG%"',
    ') else (',
    `    set "DS_LOG=%~dp0${logFileName}"`,
    ')',
    '(echo.>>"%DS_LOG%") 2>nul',
    'if errorlevel 1 (',
    `    set "DS_LOG=%TEMP%\\${logFileName}"`,
    '    (echo.>>"%DS_LOG%") 2>nul',
    ')',
    '',
    'call :ds_log INFO INIT "Starting DisasmStudio patch session action=%DS_ACTION% target=%DS_TARGET%"',
    'if not exist "%DS_TARGET%" if /I not "%DS_ACTION%"=="rollback" (',
    '    call :ds_log ERROR PREFLIGHT "Target binary not found at %DS_TARGET% (exit=11)"',
    '    echo [ERROR] Target binary not found: "%DS_TARGET%". Audit log: "%DS_LOG%" 1>&2',
    '    exit /b 11',
    ')',
    'if "%DS_SPANS%"=="" (',
    '    call :ds_log ERROR PREFLIGHT "Patch manifest contains zero byte spans (exit=12)"',
    '    echo [ERROR] Patch manifest contains zero byte spans. Audit log: "%DS_LOG%" 1>&2',
    '    exit /b 12',
    ')',
    '',
    'where powershell.exe >nul 2>nul',
    'if errorlevel 1 (',
    '    call :ds_log ERROR PREFLIGHT "powershell.exe unavailable for byte-verified atomic transaction (exit=13)"',
    '    echo [ERROR] powershell.exe is required for verified atomic transactions. Audit log: "%DS_LOG%" 1>&2',
    '    exit /b 13',
    ')',
    '',
    'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ^',
    '  "$ErrorActionPreference = \'Stop\'; " ^',
    '  "$logPath = $env:DS_LOG; $action = $env:DS_ACTION; " ^',
    '  "function Write-Audit([string]$lvl, [string]$stage, [string]$msg) { " ^',
    '  "  $clean = ($msg -replace \'[\\r\\n\\t]+\', \' \'); " ^',
    '  "  $ts = [DateTime]::UtcNow.ToString(\'yyyy-MM-ddTHH:mm:ss.fffZ\'); " ^',
    '  "  $entry = \'[\' + $ts + \'] [\' + $lvl + \'] [pid=\' + $PID + \'] [\' + $stage + \'] \' + $clean; " ^',
    '  "  Add-Content -LiteralPath $logPath -Value $entry -Encoding UTF8; " ^',
    '  "  if ($lvl -eq \'ERROR\' -or $lvl -eq \'WARN\') { [Console]::Error.WriteLine($entry) } else { Write-Output $entry } " ^',
    '  "} " ^',
    '  "function Get-Sha256Hex([byte[]]$buf) { " ^',
    '  "  $sha = [System.Security.Cryptography.SHA256]::Create(); " ^',
    '  "  try { return ([BitConverter]::ToString($sha.ComputeHash($buf))).Replace(\'-\', \'\').ToUpperInvariant() } finally { $sha.Dispose() } " ^',
    '  "} " ^',
    '  "try { " ^',
    '  "  $src = $env:DS_TARGET; $outCopy = $env:DS_OUT; $bak = $env:DS_BAK; " ^',
    '  "  $expLen = [int64]$env:DS_EXPECTED_SIZE; " ^',
    '  "  $csumOff = [int]$env:DS_CSUM_OFFSET; $origCsum = [uint32]$env:DS_ORIG_CSUM; $newCsum = [uint32]$env:DS_NEW_CSUM; " ^',
    '  "  $entries = $env:DS_SPANS.Split(\';\', [System.StringSplitOptions]::RemoveEmptyEntries); " ^',
    '  "  if ($action -eq \'rollback\') { " ^',
    '  "    if (Test-Path -LiteralPath $bak) { " ^',
    '  "      $bakBytes = [System.IO.File]::ReadAllBytes($bak); $bakSha = Get-Sha256Hex $bakBytes; " ^',
    '  "      if ($bakBytes.LongLength -ne $expLen -or $bakSha -ne $env:DS_BASELINE_SHA256) { Write-Audit \'ERROR\' \'ROLLBACK_VERIFY\' (\'Backup SHA256 mismatch: \' + $bakSha); exit 17 } " ^',
    '  "      $tmp = $src + \'.restore.\' + $PID; [System.IO.File]::WriteAllBytes($tmp, $bakBytes); Move-Item -LiteralPath $tmp -Destination $src -Force; " ^',
    '  "      Write-Audit \'INFO\' \'ROLLBACK_OK\' (\'Restored verified pristine baseline from \' + $bak + \' (SHA256=\' + $bakSha + \')\'); exit 0 " ^',
    '  "    } " ^',
    '  "    if (-not (Test-Path -LiteralPath $src)) { Write-Audit \'ERROR\' \'ROLLBACK_MISSING\' \'Neither .bak nor target binary found\'; exit 19 } " ^',
    '  "    $bytes = [System.IO.File]::ReadAllBytes($src); " ^',
    '  "    foreach ($e in $entries) { $p = $e.Split(\':\'); $off = [int]$p[0]; $origHex = $p[3]; $newHex = $p[4]; $len = $origHex.Length / 2; " ^',
    '  "      for ($i = 0; $i -lt $len; $i++) { $bytes[$off + $i] = [Convert]::ToByte($origHex.Substring($i * 2, 2), 16) } " ^',
    '  "    } " ^',
    '  "    if ($csumOff -ge 0 -and ($csumOff + 4) -le $bytes.Length) { [BitConverter]::GetBytes($origCsum).CopyTo($bytes, $csumOff) } " ^',
    '  "    $restSha = Get-Sha256Hex $bytes; if ($restSha -ne $env:DS_BASELINE_SHA256) { Write-Audit \'ERROR\' \'ROLLBACK_VERIFY\' (\'Reverted SHA256 mismatch: \' + $restSha); exit 17 } " ^',
    '  "    $tmp = $src + \'.restore.\' + $PID; [System.IO.File]::WriteAllBytes($tmp, $bytes); Move-Item -LiteralPath $tmp -Destination $src -Force; " ^',
    '  "    Write-Audit \'INFO\' \'ROLLBACK_OK\' (\'Reverted patched spans in-place to baseline SHA256=\' + $restSha); exit 0 " ^',
    '  "  } " ^',
    '  "  $bytes = [System.IO.File]::ReadAllBytes($src); " ^',
    '  "  if ($bytes.LongLength -ne $expLen) { Write-Audit \'ERROR\' \'BASELINE_SIZE\' (\'Size mismatch: expected \' + $expLen + \' B, found \' + $bytes.LongLength + \' B\'); exit 14 } " ^',
    '  "  $curSha = Get-Sha256Hex $bytes; " ^',
    '  "  $allOrig = $true; $allPatched = $true; " ^',
    '  "  foreach ($e in $entries) { " ^',
    '  "    $p = $e.Split(\':\'); $off = [int]$p[0]; $va = $p[1]; $sec = $p[2]; $origHex = $p[3]; $newHex = $p[4]; $len = $origHex.Length / 2; " ^',
    '  "    if ($off -lt 0 -or ($off + $len) -gt $bytes.Length) { Write-Audit \'ERROR\' \'BOUNDS_CHECK\' (\'Span \' + $va + \' out of bounds\'); exit 15 } " ^',
    '  "    $actualHex = \'\'; for ($i = 0; $i -lt $len; $i++) { $actualHex += $bytes[$off + $i].ToString(\'X2\') } " ^',
    '  "    if ($actualHex -ne $origHex) { $allOrig = $false } " ^',
    '  "    if ($actualHex -ne $newHex) { $allPatched = $false } " ^',
    '  "    if ($actualHex -ne $origHex -and $actualHex -ne $newHex) { " ^',
    '  "      Write-Audit \'ERROR\' \'BASELINE_MISMATCH\' (\'Conflict at \' + $va + \' (off=0x\' + $off.ToString(\'X\') + \', sec=\' + $sec + \'): expected=\' + $origHex + \' actual=\' + $actualHex); " ^',
    '  "      if ($action -eq \'verify\') { Write-Audit \'WARN\' \'VERIFY_STATUS\' (\'STATE=MODIFIED_CONFLICT SHA256=\' + $curSha); exit 16 } " ^',
    '  "      exit 16 " ^',
    '  "    } " ^',
    '  "  } " ^',
    '  "  if ($action -eq \'verify\') { " ^',
    '  "    $state = if ($allPatched) { \'ALREADY_PATCHED\' } elseif ($allOrig) { \'PRISTINE\' } else { \'PARTIAL\' }; " ^',
    '  "    Write-Audit \'INFO\' \'VERIFY_STATUS\' (\'STATE=\' + $state + \' size=\' + $expLen + \' SHA256=\' + $curSha + \' spans=\' + $entries.Length); exit 0 " ^',
    '  "  } " ^',
    '  "  Write-Audit \'INFO\' \'BASELINE_VERIFY\' (\'Verified baseline size \' + $expLen + \' B (FNV1a64=\' + $env:DS_BASELINE_FNV64 + \', SHA256=\' + $curSha + \')\'); " ^',
    '  "  foreach ($e in $entries) { " ^',
    '  "    $p = $e.Split(\':\'); $off = [int]$p[0]; $va = $p[1]; $sec = $p[2]; $origHex = $p[3]; $newHex = $p[4]; $len = $origHex.Length / 2; " ^',
    '  "    for ($i = 0; $i -lt $len; $i++) { $bytes[$off + $i] = [Convert]::ToByte($newHex.Substring($i * 2, 2), 16) } " ^',
    '  "    Write-Audit \'INFO\' \'APPLY_SPAN\' (\'Span \' + $va + \' (off=0x\' + $off.ToString(\'X\') + \', sec=\' + $sec + \', \' + $len + \' B): \' + $origHex + \' -> \' + $newHex); " ^',
    '  "  } " ^',
    '  "  if ($csumOff -ge 0 -and ($csumOff + 4) -le $bytes.Length) { " ^',
    '  "    [BitConverter]::GetBytes($newCsum).CopyTo($bytes, $csumOff); " ^',
    '  "    Write-Audit \'INFO\' \'PE_CHECKSUM\' (\'Updated PE OptionalHeader.CheckSum 0x\' + $origCsum.ToString(\'X8\') + \' -> 0x\' + $newCsum.ToString(\'X8\')); " ^',
    '  "  } " ^',
    '  "  $outSha = Get-Sha256Hex $bytes; " ^',
    '  "  if ($outSha -ne $env:DS_PATCHED_SHA256) { Write-Audit \'ERROR\' \'ATOMIC_VERIFY\' (\'Output SHA256 mismatch: expected=\' + $env:DS_PATCHED_SHA256 + \' got=\' + $outSha); exit 17 } " ^',
    '  "  if ($action -eq \'dry_run\') { " ^',
    '  "    Write-Audit \'INFO\' \'DRY_RUN\' (\'Dry-run succeeded: \' + $entries.Length + \' span(s) verified, output SHA256=\' + $outSha + \' (0 bytes written)\'); exit 0 " ^',
    '  "  } " ^',
    '  "  $dst = if ($action -eq \'in_place\') { $src } else { $outCopy }; " ^',
    '  "  if ($action -eq \'in_place\' -and $allOrig -and -not (Test-Path -LiteralPath $bak)) { " ^',
    '  "    [System.IO.File]::Copy($src, $bak, $false); " ^',
    '  "    Write-Audit \'INFO\' \'BACKUP_CREATED\' (\'Saved pristine backup to \' + $bak); " ^',
    '  "  } " ^',
    '  "  $tmp = $dst + \'.tmp.\' + $PID; " ^',
    '  "  [System.IO.File]::WriteAllBytes($tmp, $bytes); " ^',
    '  "  $verify = [System.IO.File]::ReadAllBytes($tmp); " ^',
    '  "  if ($verify.LongLength -ne $expLen) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; Write-Audit \'ERROR\' \'ATOMIC_VERIFY\' \'Staged output size mismatch\'; exit 17 } " ^',
    '  "  Move-Item -LiteralPath $tmp -Destination $dst -Force; " ^',
    '  "  Write-Audit \'INFO\' \'ATOMIC_COMMIT\' (\'Committed verified binary to \' + $dst + \' (SHA256=\' + $outSha + \')\'); " ^',
    '  "  exit 0 " ^',
    '  "} catch { " ^',
    '  "  if ($tmp -and (Test-Path -LiteralPath $tmp)) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } " ^',
    '  "  Write-Audit \'ERROR\' \'EXCEPTION\' $_.Exception.Message; exit 18 " ^',
    '  "}"',
    'set "DS_RC=%ERRORLEVEL%"',
    'if not "%DS_RC%"=="0" (',
    '    call :ds_log ERROR ABORT "Patch transaction aborted with exit code %DS_RC%."',
    '    echo [ERROR] Patch failed with code %DS_RC%. Review hardened audit log: "%DS_LOG%" 1>&2',
    '    exit /b %DS_RC%',
    ')',
    '',
    'if "%DS_RUN_AFTER%"=="1" (',
    '    set "DS_RUN_BIN=%DS_OUT%"',
    '    if /I "%DS_ACTION%"=="in_place" set "DS_RUN_BIN=%DS_TARGET%"',
    '    call :ds_log INFO LAUNCH "Launching %DS_RUN_BIN% args=%DS_FWD_ARGS%"',
    '    start "" "%DS_RUN_BIN%"%DS_FWD_ARGS%',
    '    set "DS_LAUNCH_RC=%ERRORLEVEL%"',
    '    call :ds_log INFO LAUNCH_RESULT "Dispatched %DS_RUN_BIN% (launch_rc=%DS_LAUNCH_RC%)"',
    ')',
    'call :ds_log INFO COMPLETE "Patch session finished cleanly (action=%DS_ACTION% exit=0)"',
    'exit /b 0',
    '',
    ':ds_log',
    'set "DS_LVL=%~1"',
    'set "DS_STG=%~2"',
    'set "DS_MSG=%~3"',
    '>>"%DS_LOG%" echo [%DATE% %TIME%] [%DS_LVL%] [cmd] [%DS_STG%] %DS_MSG%',
    'exit /b 0',
    '',
  ];

  const manifestObject = {
    schema: 'disasmstudio.patch-manifest.v2',
    generatedAt: generatedAtIso,
    target: {
      fileName: safeTarget,
      outputBinaryName,
      backupBinaryName,
      fileSize: pristineBytes.length,
      imageBase: formatHexVa(imageBase),
      baselineFnv1a64: baselineFnv1a64Hex,
      baselineSha256: baselineSha256Hex,
      patchedFnv1a64: patchedFnv1a64Hex,
      patchedSha256: patchedSha256Hex,
    },
    options: {
      defaultMode: options.defaultMode,
      recalculatePeChecksum: options.recalculatePeChecksum,
    },
    peCheckSum: {
      applicable: peHeaderRepair.applicable,
      headerFileOffset: checksumOffset >= 0 ? `0x${checksumOffset.toString(16).toUpperCase()}` : null,
      original: origPeCsumHex,
      recalculated: peCsumHex,
      updated: peHeaderRepair.checksumUpdated,
    },
    capabilities: ['apply', '--verify', '--dry-run', '--in-place', '--rollback', '--run', '--help'],
    spans: spans.map((sp) => ({
      va: formatHexVa(sp.va),
      rva: `0x${sp.rva.toString(16).toUpperCase()}`,
      fileOffset: `0x${sp.fileOffset.toString(16).toUpperCase()}`,
      byteLength: sp.patchedBytes.length,
      section: sp.sectionName,
      originalHex: bytesToCompactHex(sp.originalBytes),
      patchedHex: bytesToCompactHex(sp.patchedBytes),
    })),
  };

  const commitTarget =
    options.defaultMode === 'in_place_backup' ? safeTarget : outputBinaryName;
  const auditLines: string[] = [
    `[${generatedAtIso}] [INFO] [cmd] [INIT] Starting DisasmStudio patch session action=${defaultAction} target=${safeTarget}`,
    `[${generatedAtIso}] [INFO] [pid=4812] [BASELINE_VERIFY] Verified baseline size ${pristineBytes.length} B (FNV1a64=${baselineFnv1a64Hex}, SHA256=${baselineSha256Hex})`,
    ...spans.map(
      (sp) =>
        `[${generatedAtIso}] [INFO] [pid=4812] [APPLY_SPAN] Span ${formatHexVa(sp.va)} (off=0x${sp.fileOffset.toString(16).toUpperCase()}, sec=${sanitizeLogMessage(sp.sectionName)}, ${sp.patchedBytes.length} B): ${bytesToSpacedHex(sp.originalBytes)} -> ${bytesToSpacedHex(sp.patchedBytes)}`
    ),
    ...(peHeaderRepair.applicable && options.recalculatePeChecksum
      ? [
          `[${generatedAtIso}] [INFO] [pid=4812] [PE_CHECKSUM] Updated PE OptionalHeader.CheckSum ${origPeCsumHex} -> ${peCsumHex}`,
        ]
      : []),
    ...(options.defaultMode === 'in_place_backup'
      ? [
          `[${generatedAtIso}] [INFO] [pid=4812] [BACKUP_CREATED] Saved pristine backup to ${backupBinaryName}`,
        ]
      : []),
    `[${generatedAtIso}] [INFO] [pid=4812] [ATOMIC_COMMIT] Committed verified binary to ${commitTarget} (SHA256=${patchedSha256Hex})`,
    `[${generatedAtIso}] [INFO] [cmd] [COMPLETE] Patch session finished cleanly (action=${defaultAction} exit=0)`,
  ];

  return {
    epoch,
    scriptFileName,
    manifestFileName,
    logFileName,
    outputBinaryName,
    backupBinaryName,
    targetFileName: safeTarget,
    fileSize: pristineBytes.length,
    imageBase,
    baselineFnv1a64Hex,
    patchedFnv1a64Hex,
    baselineSha256Hex,
    patchedSha256Hex,
    options,
    peHeaderRepair,
    supportedFlags,
    spans,
    cmdScript: lines.join('\r\n'),
    jsonManifest: JSON.stringify(manifestObject, null, 2),
    previewAuditLog: auditLines.join('\n'),
    patchedBinaryBytes,
  };
}
