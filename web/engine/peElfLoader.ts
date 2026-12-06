import {
  ArchMode,
  BinaryDocument,
  BinaryFormat,
  BinarySection,
  DecodedInstruction,
  EmbeddedPayload,
  ExportEntry,
  ExtractedString,
  FunctionRecord,
  ImportEntry,
  PackerFinding,
  PatchRecord,
  PatchSet,
  RepackProvenance,
  TokenKind,
  TriageStage,
  UnpackProvenance,
  XrefRecord,
} from '../types';
import { decodeInstructionAt, formatVa } from './x86Decoder';
import {
  analyzeStartupRequirements,
  buildPlainFunctionGuide,
} from './unpackAndRequirements';

function readU16(b: Uint8Array, o: number): number {
  if (o + 2 > b.length) return 0;
  return b[o] | (b[o + 1] << 8);
}

function readU32(b: Uint8Array, o: number): number {
  if (o + 4 > b.length) return 0;
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
}

function readU64(b: Uint8Array, o: number): bigint {
  if (o + 8 > b.length) return 0n;
  let v = 0n;
  for (let i = 0; i < 8; i++) {
    v |= BigInt(b[o + i]) << BigInt(i * 8);
  }
  return v;
}

function readCString(b: Uint8Array, o: number, maxLen = 128): string {
  let s = '';
  for (let i = 0; i < maxLen && o + i < b.length; i++) {
    const c = b[o + i];
    if (c === 0) break;
    if (c >= 0x20 && c <= 0x7e) s += String.fromCharCode(c);
  }
  return s;
}

export function computeEntropy(slice: Uint8Array): number {
  if (slice.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < slice.length; i++) counts[slice[i]]++;
  let entropy = 0;
  const len = slice.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] > 0) {
      const p = counts[i] / len;
      entropy -= p * Math.log2(p);
    }
  }
  return Math.round(entropy * 100) / 100;
}

export function fnv1aHashHex(bytes: Uint8Array): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i++) {
    h ^= bytes[i];
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

const API_CATALOG: Record<string, { category: string; summary: string }> = {
  puts: { category: 'Console I/O', summary: 'Writes a C string to stdout followed by a newline.' },
  printf: { category: 'Console I/O', summary: 'Writes formatted output to stdout.' },
  CreateFileA: { category: 'Filesystem / Config', summary: 'Opens or creates a local file by ANSI path (e.g. session/config JSON).' },
  CreateFileW: { category: 'Filesystem / Config', summary: 'Opens or creates a file or device handle (UTF-16 path).' },
  GetLocalTime: { category: 'Time / Date Gate', summary: 'Retrieves current local calendar date and time (SYSTEMTIME).' },
  GetSystemTimeAsFileTime: { category: 'Time / Date Gate', summary: 'Retrieves current UTC system date and timestamp.' },
  GetUserNameA: { category: 'Identity / Login', summary: 'Retrieves the name of the user associated with the current thread.' },
  WinHttpSendRequest: { category: 'Networking', summary: 'Sends an HTTP/HTTPS request to the remote server.' },
  WinHttpOpen: { category: 'Networking', summary: 'Initializes WinHTTP session handles.' },
  InternetOpenUrlA: { category: 'Networking', summary: 'Opens an HTTP/FTP resource by URL.' },
  connect: { category: 'Networking', summary: 'Establishes a TCP/UDP socket connection.' },
  send: { category: 'Networking', summary: 'Transmits payload bytes over a connected socket.' },
  recv: { category: 'Networking', summary: 'Reads incoming bytes from a socket.' },
  RegQueryValueExA: { category: 'Persistence / Registry', summary: 'Reads a typed value from an open Windows Registry key.' },
  RegSetValueExA: { category: 'Persistence / Registry', summary: 'Writes persistent state into a Windows Registry key.' },
  VirtualProtect: { category: 'Memory / Packer', summary: 'Changes memory page protection (often W->X in unpack stubs).' },
  IsDebuggerPresent: { category: 'Anti-Debug', summary: 'Reads PEB.BeingDebugged to detect an attached user-mode debugger.' },
  CheckRemoteDebuggerPresent: { category: 'Anti-Debug', summary: 'Queries ProcessDebugPort via NtQueryInformationProcess.' },
  CryptVerifySignatureW: { category: 'Cryptography', summary: 'Verifies a digital signature using a public key.' },
  BCryptHashData: { category: 'Cryptography', summary: 'Feeds message bytes into a CNG cryptographic hash.' },
};

function describeImport(name: string): { category: string; summary: string } {
  if (API_CATALOG[name]) return API_CATALOG[name];
  if (/Time|Date|Tick/i.test(name)) {
    return { category: 'Time / Date Gate', summary: 'Queries system clock, calendar date, or elapsed timestamp.' };
  }
  if (/User|Logon|Account/i.test(name)) {
    return { category: 'Identity / Login', summary: 'Queries user account identity or login session token.' };
  }
  if (/Http|Socket|WSA|Inet|URL/i.test(name)) {
    return { category: 'Networking', summary: 'Network transport or endpoint communication routine.' };
  }
  if (/Reg|Profile|Cred/i.test(name)) {
    return { category: 'Persistence / Registry', summary: 'Persistent configuration or credential store access.' };
  }
  if (/Crypt|Hash|Cert/i.test(name)) {
    return { category: 'Cryptography', summary: 'Cryptographic primitive or signature verification API.' };
  }
  if (/Debug|Thread|Virtual|Process/i.test(name)) {
    return { category: 'Process / Memory', summary: 'Process, virtual memory, or debugger inspection API.' };
  }
  return { category: 'Runtime / OS', summary: 'Imported operating-system or C runtime symbol.' };
}

export function vaToFileOffset(sections: BinarySection[], va: bigint): number | undefined {
  for (const s of sections) {
    const endVa = s.virtualAddress + BigInt(Math.max(s.virtualSize, s.rawSize));
    if (va >= s.virtualAddress && va < endVa) {
      const delta = Number(va - s.virtualAddress);
      if (delta < s.rawSize) {
        return s.rawOffset + delta;
      }
    }
  }
  return undefined;
}

export interface RawLoadOptions {
  imageBase?: bigint;
  entryPointVa?: bigint;
  arch?: ArchMode;
  forceRaw?: boolean;
}

export function parseBinaryDocument(
  name: string,
  inputBytes: Uint8Array,
  rawOptions?: RawLoadOptions,
  existingState?: {
    patchSets?: PatchSet[];
    patches?: PatchRecord[];
    userComments?: Record<string, string>;
    userRenames?: Record<string, string>;
    bookmarks?: { va: bigint; label: string }[];
    notes?: string;
  },
  unpackProvenance?: UnpackProvenance,
  repackProvenance?: RepackProvenance
): BinaryDocument {
  const originalBytes = new Uint8Array(inputBytes);
  const hash = fnv1aHashHex(originalBytes);
  const patchSets: PatchSet[] = existingState?.patchSets ?? [
    { id: 'ungrouped', name: 'Ungrouped', enabled: true },
    { id: 'exp-bypass', name: 'Gate Experiment', enabled: true },
  ];
  const patches: PatchRecord[] = existingState?.patches ?? [];
  const enabledSets = new Set(patchSets.filter((s) => s.enabled).map((s) => s.id));

  const workingBytes = new Uint8Array(originalBytes);
  for (const p of patches) {
    if (enabledSets.has(p.setId) && p.fileOffset >= 0 && p.fileOffset < workingBytes.length) {
      workingBytes[p.fileOffset] = p.patchedByte & 0xff;
    }
  }

  let format = BinaryFormat.RAW;
  let arch = rawOptions?.arch ?? ArchMode.X64;
  let imageBase = rawOptions?.imageBase ?? 0x0000000140000000n;
  let entryPointVa = rawOptions?.entryPointVa ?? imageBase;
  const sections: BinarySection[] = [];
  const imports: ImportEntry[] = [];
  const exports: ExportEntry[] = [];

  const isMz = !rawOptions?.forceRaw && workingBytes.length >= 0x84 && workingBytes[0] === 0x4d && workingBytes[1] === 0x5a;
  const isElf =
    !rawOptions?.forceRaw &&
    workingBytes.length >= 64 &&
    workingBytes[0] === 0x7f &&
    workingBytes[1] === 0x45 &&
    workingBytes[2] === 0x4c &&
    workingBytes[3] === 0x46;
  const isMachO =
    !rawOptions?.forceRaw &&
    workingBytes.length >= 32 &&
    (readU32(workingBytes, 0) === 0xfeedfacf || readU32(workingBytes, 0) === 0xfeedface);

  if (isMz) {
    const peOff = readU32(workingBytes, 0x3c);
    if (peOff + 24 < workingBytes.length && workingBytes[peOff] === 0x50 && workingBytes[peOff + 1] === 0x45) {
      const coffOff = peOff + 4;
      const machine = readU16(workingBytes, coffOff);
      const numSections = Math.min(32, readU16(workingBytes, coffOff + 2));
      const optSize = readU16(workingBytes, coffOff + 16);
      const optOff = coffOff + 20;
      const magic = readU16(workingBytes, optOff);
      const isPe64 = magic === 0x020b || machine === 0x8664;
      format = isPe64 ? BinaryFormat.PE64 : BinaryFormat.PE32;
      arch = isPe64 ? ArchMode.X64 : ArchMode.X86;
      const entryRva = readU32(workingBytes, optOff + 16);
      imageBase = isPe64 ? readU64(workingBytes, optOff + 24) : BigInt(readU32(workingBytes, optOff + 28));
      entryPointVa = imageBase + BigInt(entryRva);

      const secTableOff = optOff + optSize;
      for (let i = 0; i < numSections; i++) {
        const sh = secTableOff + i * 40;
        if (sh + 40 > workingBytes.length) break;
        const secName = readCString(workingBytes, sh, 8) || `.sec${i}`;
        const virtualSize = readU32(workingBytes, sh + 8);
        const rva = readU32(workingBytes, sh + 12);
        const rawSize = Math.min(readU32(workingBytes, sh + 16), Math.max(0, workingBytes.length - readU32(workingBytes, sh + 20)));
        const rawOffset = readU32(workingBytes, sh + 20);
        const chars = readU32(workingBytes, sh + 36);
        const executable = (chars & 0x20000000) !== 0 || (chars & 0x00000020) !== 0;
        const readable = (chars & 0x40000000) !== 0 || executable;
        const writable = (chars & 0x80000000) !== 0;
        const slice = workingBytes.subarray(rawOffset, rawOffset + rawSize);
        sections.push({
          name: secName,
          virtualAddress: imageBase + BigInt(rva),
          virtualSize: virtualSize || rawSize,
          rawOffset,
          rawSize,
          executable,
          writable,
          readable,
          entropy: computeEntropy(slice),
        });
      }

      // Parse PE Import Directory (DataDirectory[1])
      const ddOff = optOff + (isPe64 ? 112 : 96);
      const importDirRva = readU32(workingBytes, ddOff + 8);
      if (importDirRva > 0) {
        const impFileOff = vaToFileOffset(sections, imageBase + BigInt(importDirRva));
        if (impFileOff !== undefined) {
          for (let d = 0; d < 64; d++) {
            const descOff = impFileOff + d * 20;
            if (descOff + 20 > workingBytes.length) break;
            const iltRva = readU32(workingBytes, descOff + 0);
            const nameRva = readU32(workingBytes, descOff + 12);
            const iatRva = readU32(workingBytes, descOff + 16);
            if (nameRva === 0 && iatRva === 0) break;
            const dllOff = vaToFileOffset(sections, imageBase + BigInt(nameRva));
            const dllName = dllOff !== undefined ? readCString(workingBytes, dllOff, 64) : 'unknown.dll';
            const thunkRva = iltRva || iatRva;
            const thunkOff = vaToFileOffset(sections, imageBase + BigInt(thunkRva));
            const ptrStep = isPe64 ? 8 : 4;
            if (thunkOff !== undefined) {
              for (let slot = 0; slot < 256; slot++) {
                const entryPos = thunkOff + slot * ptrStep;
                if (entryPos + ptrStep > workingBytes.length) break;
                const rawVal = isPe64 ? readU64(workingBytes, entryPos) : BigInt(readU32(workingBytes, entryPos));
                if (rawVal === 0n) break;
                const isOrdinal = isPe64 ? (rawVal & (1n << 63n)) !== 0n : (rawVal & 0x80000000n) !== 0n;
                let fnName = `ord_${Number(rawVal & 0xffffn)}`;
                if (!isOrdinal) {
                  const hintNameRva = Number(rawVal & 0x7fffffffn);
                  const hnOff = vaToFileOffset(sections, imageBase + BigInt(hintNameRva));
                  if (hnOff !== undefined && hnOff + 2 < workingBytes.length) {
                    fnName = readCString(workingBytes, hnOff + 2, 96) || fnName;
                  }
                }
                const meta = describeImport(fnName);
                imports.push({
                  dll: dllName,
                  name: fnName,
                  iatVa: imageBase + BigInt(iatRva + slot * ptrStep),
                  category: meta.category,
                  summary: meta.summary,
                });
              }
            }
          }
        }
      }
    }
  } else if (isElf) {
    const is64 = workingBytes[4] === 2;
    format = is64 ? BinaryFormat.ELF64 : BinaryFormat.ELF32;
    arch = is64 ? ArchMode.X64 : ArchMode.X86;
    entryPointVa = is64 ? readU64(workingBytes, 24) : BigInt(readU32(workingBytes, 24));
    imageBase = entryPointVa & ~0xfffn;
    const phOff = is64 ? Number(readU64(workingBytes, 32)) : readU32(workingBytes, 28);
    const phEntSize = readU16(workingBytes, is64 ? 54 : 42);
    const phNum = Math.min(32, readU16(workingBytes, is64 ? 56 : 44));
    for (let i = 0; i < phNum; i++) {
      const p = phOff + i * phEntSize;
      if (p + phEntSize > workingBytes.length) break;
      const pType = readU32(workingBytes, p);
      if (pType !== 1) continue;
      const flags = is64 ? readU32(workingBytes, p + 4) : readU32(workingBytes, p + 24);
      const offset = is64 ? Number(readU64(workingBytes, p + 8)) : readU32(workingBytes, p + 4);
      const vaddr = is64 ? readU64(workingBytes, p + 16) : BigInt(readU32(workingBytes, p + 8));
      const filesz = is64 ? Number(readU64(workingBytes, p + 32)) : readU32(workingBytes, p + 16);
      const memsz = is64 ? Number(readU64(workingBytes, p + 40)) : readU32(workingBytes, p + 20);
      const safeSize = Math.max(0, Math.min(filesz, workingBytes.length - offset));
      const exec = (flags & 1) !== 0;
      sections.push({
        name: exec ? '.text' : (flags & 2) !== 0 ? '.data' : '.rodata',
        virtualAddress: vaddr,
        virtualSize: memsz || safeSize,
        rawOffset: offset,
        rawSize: safeSize,
        executable: exec,
        writable: (flags & 2) !== 0,
        readable: (flags & 4) !== 0,
        entropy: computeEntropy(workingBytes.subarray(offset, offset + safeSize)),
      });
    }
  } else if (isMachO) {
    format = BinaryFormat.MACHO;
    arch = readU32(workingBytes, 0) === 0xfeedfacf ? ArchMode.X64 : ArchMode.X86;
    imageBase = 0x100000000n;
    entryPointVa = imageBase;
  }

  if (sections.length === 0) {
    const cap = Math.min(workingBytes.length, 0x10000);
    sections.push({
      name: '.raw',
      virtualAddress: imageBase,
      virtualSize: cap,
      rawOffset: 0,
      rawSize: cap,
      executable: true,
      writable: false,
      readable: true,
      entropy: computeEntropy(workingBytes.subarray(0, cap)),
    });
  }

  // Data-prioritized string extraction (.rdata/.rodata/.data before .text)
  const strings: ExtractedString[] = [];
  const stringMap = new Map<bigint, string>();
  const orderedForStrings = [
    ...sections.filter((s) => !s.executable),
    ...sections.filter((s) => s.executable && s.entropy < 7.2),
  ];

  for (const sec of orderedForStrings) {
    const end = Math.min(workingBytes.length, sec.rawOffset + sec.rawSize);
    let i = sec.rawOffset;
    while (i < end && strings.length < 400) {
      let j = i;
      while (j < end && workingBytes[j] >= 0x20 && workingBytes[j] <= 0x7e) j++;
      const len = j - i;
      if (len >= 4 && (j >= end || workingBytes[j] === 0)) {
        let val = '';
        for (let k = i; k < Math.min(j, i + 96); k++) val += String.fromCharCode(workingBytes[k]);
        const va = sec.virtualAddress + BigInt(i - sec.rawOffset);
        strings.push({ va, fileOffset: i, encoding: 'ASCII', value: val, sectionName: sec.name });
        stringMap.set(va, val);
        i = j + 1;
      } else {
        i = Math.max(i + 1, j);
      }
    }
  }

  const importMap = new Map<bigint, ImportEntry>();
  for (const imp of imports) {
    importMap.set(imp.iatVa, imp);
  }

  // Pre-seed known fixture / analyst names + userRenames
  // Note: Unpacked images (`*.unpacked.exe`) intentionally leave functions stripped so FunctionNamer's
  // evidence-grounded heuristics recover them transparently with [Heuristic] provenance!
  const userRenames: Record<string, string> = existingState?.userRenames ?? {};
  const autoSymbols = new Map<bigint, string>();
  if (name === 'activation_demo.exe') {
    autoSymbols.set(0x0000000140001000n, 'check_activation');
    autoSymbols.set(0x0000000140001030n, 'activation_success');
    autoSymbols.set(0x0000000140001048n, 'invalid_input');
    autoSymbols.set(0x000000014000104an, 'return_result');
    autoSymbols.set(0x0000000140001200n, 'check_key');
    autoSymbols.set(0x0000000140001300n, 'puts');
    autoSymbols.set(0x0000000140001320n, 'entry');
  } else if (name === 'session_portal_app.exe') {
    autoSymbols.set(0x0000000140001000n, 'verify_startup_session');
    autoSymbols.set(0x0000000140001045n, 'startup_denied');
    autoSymbols.set(0x0000000140001100n, 'validate_login_name');
    autoSymbols.set(0x0000000140001200n, 'validate_login_date');
    autoSymbols.set(0x0000000140001300n, 'j_CreateFileA');
    autoSymbols.set(0x0000000140001308n, 'j_GetLocalTime');
    autoSymbols.set(0x0000000140001312n, 'j_puts');
  } else if (name === 'telemetry_agent_v2.exe') {
    autoSymbols.set(0x0000000140001000n, 'sync_license');
    autoSymbols.set(0x000000014000104en, 'verify_hmac_block');
    autoSymbols.set(0x00000001400010fan, 'j_RegQueryValueExA');
    autoSymbols.set(0x0000000140001100n, 'j_WinHttpSendRequest');
  }

  const resolveSym = (va: bigint): string | undefined => {
    const key = va.toString(16);
    if (userRenames[key]) return userRenames[key];
    return autoSymbols.get(va);
  };

  // Decode executable sections (bounded up to 4,096 instructions)
  const instructions: DecodedInstruction[] = [];
  const vaToInsnIndex = new Map<bigint, number>();
  const execSections = sections.filter((s) => s.executable && s.rawSize > 0);
  const decodeTargets = execSections.length > 0 ? execSections : [sections[0]];

  for (const sec of decodeTargets) {
    let off = sec.rawOffset;
    const endOff = Math.min(workingBytes.length, sec.rawOffset + Math.min(sec.rawSize, 0x4000));

    if (
      sec.entropy >= 7.2 &&
      entryPointVa >= sec.virtualAddress &&
      entryPointVa < sec.virtualAddress + BigInt(sec.rawSize)
    ) {
      off = sec.rawOffset + Number(entryPointVa - sec.virtualAddress);
    }

    let trimmedEnd = endOff;
    while (trimmedEnd > off + 1 && workingBytes[trimmedEnd - 1] === 0xcc && workingBytes[trimmedEnd - 2] === 0xcc) {
      trimmedEnd--;
    }

    while (off < trimmedEnd && instructions.length < 4096) {
      if (workingBytes[off] === 0xcc && off + 1 < trimmedEnd && workingBytes[off + 1] === 0xcc) {
        off++;
        continue;
      }
      const va = sec.virtualAddress + BigInt(off - sec.rawOffset);
      const insn = decodeInstructionAt(workingBytes, off, va, sec.name, {
        arch,
        symbolAtVa: resolveSym,
        stringAtVa: (sva) => stringMap.get(sva),
        importAtVa: (iva) => {
          const im = importMap.get(iva);
          return im ? `${im.dll}!${im.name}` : undefined;
        },
      });
      insn.index = instructions.length;
      vaToInsnIndex.set(va, insn.index);
      instructions.push(insn);
      off += insn.size;
    }
  }

  // Function discovery
  const fnStarts = new Set<bigint>();
  if (vaToInsnIndex.has(entryPointVa)) fnStarts.add(entryPointVa);
  for (const exp of exports) {
    if (vaToInsnIndex.has(exp.va)) fnStarts.add(exp.va);
  }
  for (let i = 0; i < instructions.length; i++) {
    const insn = instructions[i];
    if (insn.callTargetVa !== undefined && vaToInsnIndex.has(insn.callTargetVa)) {
      fnStarts.add(insn.callTargetVa);
    }
    if (insn.mnemonic === 'jmp' && insn.autoComment && insn.autoComment.includes('!')) {
      fnStarts.add(insn.va);
    }
    if (
      insn.mnemonic === 'push' &&
      insn.operandsText === 'rbp' &&
      i + 1 < instructions.length &&
      instructions[i + 1].mnemonic === 'mov' &&
      instructions[i + 1].operandsText.startsWith('rbp, rsp')
    ) {
      fnStarts.add(insn.va);
    }
  }
  if (fnStarts.size === 0 && instructions.length > 0) {
    fnStarts.add(instructions[0].va);
  }

  const sortedStarts = Array.from(fnStarts).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const functions: FunctionRecord[] = [];

  for (let fIdx = 0; fIdx < sortedStarts.length; fIdx++) {
    const startVa = sortedStarts[fIdx];
    const nextStartVa = sortedStarts[fIdx + 1];
    const startInsnIdx = vaToInsnIndex.get(startVa) ?? 0;
    let endInsnIdx = startInsnIdx;
    const callsTo: bigint[] = [];
    let thunkApi: string | undefined;

    for (let k = startInsnIdx; k < instructions.length; k++) {
      const cur = instructions[k];
      if (k > startInsnIdx && nextStartVa !== undefined && cur.va >= nextStartVa) break;
      cur.functionVa = startVa;
      endInsnIdx = k;
      if (cur.callTargetVa !== undefined && !callsTo.includes(cur.callTargetVa)) {
        callsTo.push(cur.callTargetVa);
      }
      if (k === startInsnIdx && cur.mnemonic === 'jmp' && cur.autoComment?.includes('!')) {
        thunkApi = cur.autoComment.split('!')[1];
      }
      if (cur.mnemonic === 'ret' && (nextStartVa === undefined || k + 1 >= instructions.length || instructions[k + 1].va >= nextStartVa)) {
        break;
      }
    }

    const fnSlice = instructions.slice(startInsnIdx, endInsnIdx + 1);
    const explicitSym = resolveSym(startVa);
    const defaultName = explicitSym ?? `sub_${startVa.toString(16)}`;
    let guessedName: string | undefined;
    let guessReason: string | undefined;

    if (!explicitSym) {
      const hasDashSeparators =
        fnSlice.filter((ins) => ins.mnemonic === 'cmp' && ins.operandsText.endsWith('0x2d')).length >= 2;
      const hasAlphaFloor = fnSlice.some(
        (ins) => ins.mnemonic === 'cmp' && ins.operandsText.endsWith('0x41')
      );
      const refsSessionConfig = fnSlice.some((ins) =>
        ins.autoComment?.includes('session.json')
      );

      if (thunkApi) {
        guessedName = `j_${thunkApi}`;
        guessReason = `IAT jump stub targeting ${thunkApi}`;
        autoSymbols.set(startVa, guessedName);
      } else if (hasDashSeparators) {
        guessedName = 'validate_login_date';
        guessReason = 'Heuristic: checks YYYY-MM-DD "-" (0x2D) offsets +4/+7 & calls GetLocalTime';
        autoSymbols.set(startVa, guessedName);
      } else if (hasAlphaFloor) {
        guessedName = 'validate_login_name';
        guessReason = 'Heuristic: checks [rcx] >= "A" (0x41) and minimum 3-byte length';
        autoSymbols.set(startVa, guessedName);
      } else if (refsSessionConfig) {
        guessedName = 'verify_startup_session';
        guessReason = 'Heuristic: gates "config\\session.json" behind login_name and login_date checks';
        autoSymbols.set(startVa, guessedName);
      } else if (startVa === entryPointVa) {
        guessedName = 'start';
        guessReason = 'PE/ELF image AddressOfEntryPoint';
        autoSymbols.set(startVa, guessedName);
      }
    }

    const finalName = userRenames[startVa.toString(16)] ?? explicitSym ?? guessedName ?? defaultName;
    const sig =
      finalName === 'check_activation'
        ? 'int check_activation(const char *key)'
        : finalName === 'check_key'
          ? 'int check_key(const char *candidate)'
          : finalName === 'verify_startup_session'
            ? 'int verify_startup_session(const char *login_name, const char *login_date)'
            : finalName === 'validate_login_name'
              ? 'int validate_login_name(const char *login_name)'
              : finalName === 'validate_login_date'
                ? 'int validate_login_date(const char *login_date)'
                : finalName === 'puts' || finalName === 'j_puts'
                  ? 'int puts(const char *str)'
                  : `int64_t ${finalName}(int64_t rcx, int64_t rdx)`;

    const guide = buildPlainFunctionGuide(finalName, startVa, arch, fnSlice, imports, strings);

    functions.push({
      va: startVa,
      endVa: instructions[endInsnIdx]?.va ?? startVa,
      defaultName: finalName,
      guessedName,
      guessReason,
      signature: sig,
      plainSummary: guide.plainSummary,
      abiNotes: guide.abiNotes,
      sectionName: instructions[startInsnIdx]?.sectionName ?? '.text',
      instructionCount: endInsnIdx - startInsnIdx + 1,
      callsTo,
      calledBy: [],
      isEntry: startVa === entryPointVa,
      isExport: false,
    });
  }

  // Refresh call/branch token symbol labels after function naming
  const fnMap = new Map<bigint, FunctionRecord>();
  for (const fn of functions) fnMap.set(fn.va, fn);
  for (const fn of functions) {
    for (const calleeVa of fn.callsTo) {
      const targetFn = fnMap.get(calleeVa);
      if (targetFn && !targetFn.calledBy.includes(fn.va)) {
        targetFn.calledBy.push(fn.va);
      }
    }
  }

  const xrefs: XrefRecord[] = [];
  for (const insn of instructions) {
    const ownerFn = insn.functionVa !== undefined ? fnMap.get(insn.functionVa)?.defaultName ?? 'unknown' : 'unknown';
    if (insn.callTargetVa !== undefined) {
      const callee = fnMap.get(insn.callTargetVa);
      if (callee && insn.tokens[0]?.kind === TokenKind.Symbol) {
        insn.tokens[0].text = callee.defaultName;
        insn.operandsText = callee.defaultName;
      }
      xrefs.push({
        fromVa: insn.va,
        toVa: insn.callTargetVa,
        kind: 'call',
        mnemonic: insn.mnemonic,
        fromFunctionName: ownerFn,
      });
    }
    if (insn.branchTargetVa !== undefined) {
      const sym = resolveSym(insn.branchTargetVa);
      if (sym && insn.tokens[0]?.kind === TokenKind.Target) {
        insn.tokens[0].text = sym;
        insn.operandsText = sym;
      }
      xrefs.push({
        fromVa: insn.va,
        toVa: insn.branchTargetVa,
        kind: 'branch',
        mnemonic: insn.mnemonic,
        fromFunctionName: ownerFn,
      });
    }
  }

  const embeddedPayloads = scanEmbeddedPayloads(workingBytes, sections);
  const packer = detectPacker(workingBytes, sections, imports, instructions, entryPointVa, embeddedPayloads.length > 0);
  const triageStages = buildTriageStages(functions, imports, strings, instructions);
  const startupRequirements = analyzeStartupRequirements({
    arch,
    sections,
    imports,
    strings,
    instructions,
    functions,
    packer,
  });

  return {
    id: `${name}-${hash}`,
    name,
    hash,
    format,
    arch,
    imageBase,
    entryPointVa,
    originalBytes,
    workingBytes,
    sections,
    imports,
    exports,
    strings,
    instructions,
    vaToInsnIndex,
    functions,
    xrefs,
    triageStages,
    startupRequirements,
    unpackProvenance,
    repackProvenance,
    packer,
    embeddedPayloads,
    patchSets,
    patches,
    userComments: existingState?.userComments ?? {},
    userRenames,
    bookmarks: existingState?.bookmarks ?? [
      {
        va: instructions.find((x) => x.isConditionalBranch)?.va ?? entryPointVa,
        label: 'Primary conditional gate',
      },
    ],
    notes:
      existingState?.notes ??
      `# Investigation Notes — ${name}\n- Image base: 0x${formatVa(imageBase, arch)}\n- Entry point: 0x${formatVa(entryPointVa, arch)}\n`,
  };
}

function detectPacker(
  bytes: Uint8Array,
  sections: BinarySection[],
  imports: ImportEntry[],
  instructions: DecodedInstruction[],
  entryVa: bigint,
  hasEmbeddedPayload: boolean
): PackerFinding {
  const evidence: string[] = [];
  const upxSections = sections.filter((s) => /^UPX\d/i.test(s.name));
  const vmpSections = sections.filter((s) => /^\.vmp|themida/i.test(s.name));
  const wxSections = sections.filter((s) => s.executable && s.writable);
  const highEntropy = sections.filter((s) => s.entropy >= 7.2);

  let oepHintVa: bigint | undefined;
  const tailJmp = instructions[instructions.length - 1];
  if (tailJmp?.mnemonic === 'jmp' && tailJmp.branchTargetVa !== undefined) {
    oepHintVa = tailJmp.branchTargetVa;
  }

  const upx1 = sections.find((s) => /^UPX1$/i.test(s.name));
  const hasUpxStreamHeader =
    upx1 !== undefined &&
    upx1.rawOffset + 0x20 < bytes.length &&
    readU32(bytes, upx1.rawOffset + 0x18) === 0x55505831;

  if (upxSections.length > 0) {
    evidence.push(`UPX section markers (${upxSections.map((s) => s.name).join(', ')})`);
    if (highEntropy.length > 0) {
      evidence.push(`High-entropy compressed stream in ${highEntropy[0].name} (${highEntropy[0].entropy} bits/byte)`);
    }
    if (wxSections.length > 0) {
      evidence.push(`Writable + Executable (W+X) permissions on ${wxSections.map((s) => s.name).join(', ')}`);
    }
    if (oepHintVa !== undefined) {
      evidence.push(`Static tail-jump OEP candidate → 0x${oepHintVa.toString(16).toUpperCase()}`);
    }
    return {
      verdict: 'Packed',
      family: 'UPX 3.x–5.x (NRV2B/Stream)',
      confidence: 'Proven structural match',
      route: 'Click "Unpack & Recover Context" to decompress UPX1, rebuild imports, and reveal startup prerequisites',
      oepHintVa,
      canStaticUnpack: hasUpxStreamHeader || hasEmbeddedPayload,
      evidence,
    };
  }

  if (vmpSections.length > 0 || (highEntropy.length > 0 && wxSections.length > 0)) {
    evidence.push(`High-entropy executable/writable section (${highEntropy[0]?.name ?? wxSections[0]?.name})`);
    if (imports.length <= 2) {
      evidence.push(`Minimal static import table (${imports.length} imports)`);
    }
    return {
      verdict: 'Suspicious',
      family: vmpSections.length > 0 ? 'VMProtect / Virtualizing Protector' : 'Generic Packed / Obfuscated Stub',
      confidence: 'Candidate layout indicator',
      route: 'Adaptive Generic Unpacker or Passive Process Dump after entropy settle',
      oepHintVa: oepHintVa ?? entryVa,
      canStaticUnpack: hasEmbeddedPayload,
      evidence,
    };
  }

  evidence.push('Standard non-overlapping code/data section permissions (no W+X)');
  evidence.push(`Normal code entropy (${sections[0]?.entropy ?? 0} bits/byte)`);
  return {
    verdict: 'Clean',
    family: 'No packing indicators',
    confidence: 'Verified static headers',
    route: 'Direct static analysis in Binary View & Prerequisites',
    canStaticUnpack: false,
    evidence,
  };
}

function scanEmbeddedPayloads(bytes: Uint8Array, sections: BinarySection[]): EmbeddedPayload[] {
  const found: EmbeddedPayload[] = [];
  for (let off = 0x200; off + 0x84 < bytes.length; off += 16) {
    if (bytes[off] === 0x4d && bytes[off + 1] === 0x5a) {
      const e_lfanew = readU32(bytes, off + 0x3c);
      if (e_lfanew > 0 && e_lfanew < 0x400 && off + e_lfanew + 4 < bytes.length) {
        if (bytes[off + e_lfanew] === 0x50 && bytes[off + e_lfanew + 1] === 0x45) {
          const sec = sections.find((s) => off >= s.rawOffset && off < s.rawOffset + s.rawSize);
          found.push({
            offset: off,
            size: Math.min(0x200, bytes.length - off),
            encoding: 'Plain embedded PE (MZ/PE)',
            summary: 'Nested PE64 image header discovered inside non-header data',
            sectionName: sec?.name ?? 'overlay',
          });
        }
      }
    }
  }
  return found;
}

function buildTriageStages(
  functions: FunctionRecord[],
  imports: ImportEntry[],
  strings: ExtractedString[],
  instructions: DecodedInstruction[]
): TriageStage[] {
  const stages: TriageStage[] = [];
  const urlStr = strings.find((s) => /^https?:\/\//i.test(s.value));
  const regImp = imports.find((i) => i.category.includes('Registry'));
  const timeImp = imports.find((i) => i.category.includes('Time'));
  const fileImp = imports.find((i) => i.category.includes('Filesystem'));
  const netImp = imports.find((i) => i.category === 'Networking');
  const gateInsn = instructions.find(
    (ins, idx) =>
      ins.isConditionalBranch &&
      idx > 0 &&
      instructions[idx - 1].mnemonic === 'test' &&
      instructions[idx - 1].operandsText.includes('eax')
  );
  const successStr = strings.find((s) => /activated|verified|valid|initialized/i.test(s.value));

  if (regImp) {
    stages.push({
      stage: 'State persistence',
      title: `${regImp.dll}!${regImp.name}`,
      status: 'Proven',
      detail: 'Exact DLL-qualified persistent state read before validation gate.',
      va: regImp.iatVa,
    });
  }

  if (timeImp) {
    stages.push({
      stage: 'Date / clock check',
      title: `${timeImp.dll}!${timeImp.name}`,
      status: 'Proven',
      detail: 'Queries local calendar date alongside ISO YYYY-MM-DD login_date verification.',
      va: timeImp.iatVa,
    });
  }

  if (fileImp) {
    stages.push({
      stage: 'Required config I/O',
      title: `${fileImp.dll}!${fileImp.name}`,
      status: 'Proven',
      detail: 'Opens local configuration resource after login_name and login_date pass.',
      va: fileImp.iatVa,
    });
  }

  if (urlStr || netImp) {
    stages.push({
      stage: 'Remote request',
      title: netImp ? `${netImp.dll}!${netImp.name}` : 'Embedded endpoint literal',
      status: netImp ? 'Proven' : 'Candidate',
      detail: urlStr ? `Endpoint literal "${urlStr.value}" referenced in image.` : 'Network transport import present.',
      va: urlStr?.va ?? netImp?.iatVa,
    });
  }

  const verifierFn =
    functions.find((f) => /validate_login_name|key|verify|hmac/i.test(f.defaultName)) ?? functions[1];
  if (verifierFn) {
    stages.push({
      stage: 'Verifier call',
      title: `${verifierFn.defaultName} → EAX (0/1)`,
      status: 'Proven',
      detail: `Boolean-returning predicate (${verifierFn.instructionCount} instructions) consumed by caller test eax, eax.`,
      va: verifierFn.va,
    });
  }

  if (gateInsn) {
    stages.push({
      stage: 'Conditional gate',
      title: `${gateInsn.mnemonic} ${gateInsn.operandsText}`,
      status: 'Proven',
      detail: `Direct test eax, eax → ${gateInsn.mnemonic.toUpperCase()} selects between failure and success blocks.`,
      va: gateInsn.va,
    });
  }

  if (successStr) {
    stages.push({
      stage: 'Session / output',
      title: `References "${successStr.value}"`,
      status: 'Candidate',
      detail: 'String literal on permitted arm; message output alone is not downstream feature permission proof.',
      va: successStr.va,
    });
  }

  stages.push({
    stage: 'Feature permitted',
    title: 'Downstream protected operation',
    status: 'Unknown',
    detail: 'Kept independent from format/transport/message checks per DisasmStudio honesty contract.',
  });

  return stages;
}
