import { vaToFileOffset } from './binaryParser';
import type {
  ArchMode,
  BinarySection,
  CodePageDescriptor,
  ControlFlowStringClue,
  DecodedCodePage,
  DecodedInstructionRow,
  DecompiledFunctionResult,
  FlowCategory,
  PseudocodeLine,
} from '../types';

const REG64 = [
  'rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
  'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15',
];
const REG32 = [
  'eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi',
  'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d',
];
const REG8 = [
  'al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil',
  'r8b', 'r9b', 'r10b', 'r11b', 'r12b', 'r13b', 'r14b', 'r15b',
];

const JCC_NAMES = [
  'jo', 'jno', 'jb', 'jae', 'je', 'jne', 'jbe', 'ja',
  'js', 'jns', 'jp', 'jnp', 'jl', 'jge', 'jle', 'jg',
];

const GRP1_OPS = ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp'];

const CANONICAL_REG_MAP: Record<string, string> = (() => {
  const m: Record<string, string> = {};
  for (let i = 0; i < REG64.length; i++) {
    m[REG64[i]] = REG64[i];
    m[REG32[i]] = REG64[i];
    m[REG8[i]] = REG64[i];
  }
  return m;
})();

function canonicalReg(opText: string): string | null {
  return CANONICAL_REG_MAP[opText.trim().toLowerCase()] ?? null;
}

export interface SymbolLookupContext {
  functionsByVa: Map<number, { name: string; guessed: boolean }>;
  importsByVa: Map<number, string>;
  stringsByVa: Map<number, string>;
  patchedOffsets: Set<number>;
  rawBytes?: Uint8Array;
  sections?: BinarySection[];
  imageBase?: number;
}

export interface ResolvedStringInfo {
  text: string;
  stringVa: number;
  encoding: 'ascii' | 'utf16le';
  viaPointer: boolean;
}

function hexByte(b: number): string {
  return b.toString(16).toUpperCase().padStart(2, '0');
}

export function formatHexVa(va: number): string {
  return '0x' + Math.max(0, Math.trunc(va)).toString(16).toUpperCase();
}

function readI8(buf: Uint8Array, off: number): number {
  const v = buf[off] ?? 0;
  return v >= 0x80 ? v - 0x100 : v;
}

function readI32LE(buf: Uint8Array, off: number): number {
  if (off + 4 > buf.length) return 0;
  return (
    buf[off] |
    (buf[off + 1] << 8) |
    (buf[off + 2] << 16) |
    (buf[off + 3] << 24)
  );
}

function readU32LE(buf: Uint8Array, off: number): number {
  return readI32LE(buf, off) >>> 0;
}

function readU64LESafe(buf: Uint8Array, off: number): number {
  if (off < 0 || off + 8 > buf.length) return 0;
  const lo = readU32LE(buf, off);
  const hi = readU32LE(buf, off + 4);
  if (hi > 0x001fffff) return 0;
  return hi * 0x100000000 + lo;
}

function formatPreviewString(raw: string, maxChars = 64): string {
  const singleLine = raw
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t')
    .replace(/\s+/g, ' ')
    .trim();
  if (singleLine.length <= maxChars) return singleLine;
  return `${singleLine.slice(0, Math.max(12, maxChars - 3))}...`;
}

function findSectionForVa(
  sections: BinarySection[] | undefined,
  va: number
): BinarySection | undefined {
  if (!sections) return undefined;
  for (const s of sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (va >= s.virtualAddress && va < s.virtualAddress + span) {
      return s;
    }
  }
  return undefined;
}

function tryDecodeDirectStringAtOffset(
  buf: Uint8Array,
  off: number,
  minChars: number
): { text: string; encoding: 'ascii' | 'utf16le' } | null {
  if (off < 0 || off >= buf.length) return null;

  // 1. Check UTF-16LE NUL-terminated string first when second byte is 0x00
  if (
    off + minChars * 2 + 2 <= buf.length &&
    buf[off] >= 0x20 &&
    buf[off] <= 0x7e &&
    buf[off + 1] === 0x00
  ) {
    const maxScan = Math.min(buf.length - 1, off + 2048);
    let p = off;
    let charCount = 0;
    let hasMeaningfulChar = false;
    let preview = '';
    while (p + 1 < maxScan) {
      const lo = buf[p];
      const hi = buf[p + 1];
      if (lo === 0 && hi === 0) break;
      if (hi !== 0) {
        charCount = 0;
        break;
      }
      if (lo >= 0x20 && lo <= 0x7e) {
        charCount++;
        if (
          (lo >= 0x30 && lo <= 0x39) ||
          (lo >= 0x41 && lo <= 0x5a) ||
          (lo >= 0x61 && lo <= 0x7a)
        ) {
          hasMeaningfulChar = true;
        }
        if (preview.length < 140) preview += String.fromCharCode(lo);
      } else if (lo === 0x09 || lo === 0x0a || lo === 0x0d) {
        charCount++;
        if (preview.length < 140) {
          preview += lo === 0x0a ? '\\n' : lo === 0x0d ? '\\r' : '\\t';
        }
      } else {
        charCount = 0;
        break;
      }
      p += 2;
    }
    if (
      charCount >= minChars &&
      hasMeaningfulChar &&
      p + 1 < buf.length &&
      buf[p] === 0 &&
      buf[p + 1] === 0
    ) {
      return {
        text: charCount > 140 ? `${preview}...` : preview,
        encoding: 'utf16le',
      };
    }
  }

  // 2. Check ASCII printable + \t/\r/\n NUL-terminated string (handles >96 char strings cleanly)
  const maxAsciiEnd = Math.min(buf.length, off + 2048);
  let j = off;
  let asciiCount = 0;
  let hasMeaningfulAscii = false;
  let asciiPreview = '';
  while (j < maxAsciiEnd) {
    const b = buf[j];
    if (b === 0) break;
    if (b >= 0x20 && b <= 0x7e) {
      asciiCount++;
      if (
        (b >= 0x30 && b <= 0x39) ||
        (b >= 0x41 && b <= 0x5a) ||
        (b >= 0x61 && b <= 0x7a)
      ) {
        hasMeaningfulAscii = true;
      }
      if (asciiPreview.length < 140) asciiPreview += String.fromCharCode(b);
    } else if (b === 0x09 || b === 0x0a || b === 0x0d) {
      asciiCount++;
      if (asciiPreview.length < 140) {
        asciiPreview += b === 0x0a ? '\\n' : b === 0x0d ? '\\r' : '\\t';
      }
    } else {
      asciiCount = 0;
      break;
    }
    j++;
  }

  if (
    asciiCount >= minChars &&
    hasMeaningfulAscii &&
    j < buf.length &&
    buf[j] === 0
  ) {
    return {
      text: asciiCount > 140 ? `${asciiPreview}...` : asciiPreview,
      encoding: 'ascii',
    };
  }

  return null;
}

/**
 * Resolves a Virtual Address to a string literal using:
 * 1. Exact pre-indexed `stringsByVa` lookup,
 * 2. On-demand raw binary decoding (supporting multi-megabyte sections beyond eager scan caps,
 *    strings >96 characters, `\t`/`\r`/`\n` control whitespace, and mid-string slice VAs),
 * 3. Single-level static pointer indirection (`const char*` / string table slots in data sections).
 */
export function resolveStringAtVa(
  ctx: SymbolLookupContext,
  va: number | null,
  arch: ArchMode,
  allowPointerIndirection = true
): ResolvedStringInfo | null {
  if (va === null || !Number.isFinite(va) || va <= 0) return null;

  const indexed = ctx.stringsByVa.get(va);
  if (indexed !== undefined && indexed.length > 0) {
    return {
      text: indexed,
      stringVa: va,
      encoding: 'ascii',
      viaPointer: false,
    };
  }

  const buf = ctx.rawBytes;
  const sections = ctx.sections;
  if (!buf || !sections || sections.length === 0) return null;

  const imageBase = ctx.imageBase ?? 0;
  const off = vaToFileOffset(sections, imageBase, va);
  if (off < 0 || off >= buf.length) return null;

  const sec = findSectionForVa(sections, va);
  // Require at least 5 printable chars if pointing into an executable section to avoid accidental opcode matches,
  // while allowing 3+ chars in non-executable data sections (.rdata / .data / .rodata).
  const minChars = sec && sec.executable ? 5 : 3;
  const direct = tryDecodeDirectStringAtOffset(buf, off, minChars);
  if (direct) {
    // Cache resolved string for O(1) subsequent hits in the same worker session
    ctx.stringsByVa.set(va, direct.text);
    return {
      text: direct.text,
      stringVa: va,
      encoding: direct.encoding,
      viaPointer: false,
    };
  }

  // Single-level static pointer indirection (`mov rcx, [rip + g_szMessagePtr]`)
  if (allowPointerIndirection && (!sec || !sec.executable)) {
    const ptrSize = arch === 'x64' ? 8 : 4;
    if (off + ptrSize <= buf.length) {
      const targetPtrVa =
        arch === 'x64' ? readU64LESafe(buf, off) : readU32LE(buf, off);
      if (targetPtrVa > 0 && targetPtrVa !== va && !ctx.importsByVa.has(va)) {
        const deref = resolveStringAtVa(ctx, targetPtrVa, arch, false);
        if (deref) {
          return {
            text: deref.text,
            stringVa: deref.stringVa,
            encoding: deref.encoding,
            viaPointer: true,
          };
        }
      }
    }
  }

  return null;
}

interface RawDecodedInsn {
  length: number;
  valid: boolean;
  mnemonic: string;
  operands: string;
  flow: FlowCategory;
  targetVa: number | null;
  memRefVa: number | null;
}

function decodeModRmOperand(
  buf: Uint8Array,
  modrmOff: number,
  maxEnd: number,
  arch: ArchMode,
  rexW: boolean,
  rexR: boolean,
  rexX: boolean,
  rexB: boolean,
  byteOp: boolean,
  insnVa: number,
  immAfterBytes = 0
): {
  regName: string;
  rmText: string;
  consumed: number;
  ripDisp: number | null;
  absTargetVa: number | null;
} {
  void insnVa;
  void immAfterBytes;
  if (modrmOff >= maxEnd) {
    return {
      regName: 'rax',
      rmText: '[?]',
      consumed: 1,
      ripDisp: null,
      absTargetVa: null,
    };
  }
  const modrm = buf[modrmOff];
  const mod = (modrm >> 6) & 3;
  const regIdx = ((modrm >> 3) & 7) | (rexR ? 8 : 0);
  const rmRaw = modrm & 7;
  const rmIdx = rmRaw | (rexB ? 8 : 0);

  const table = byteOp ? REG8 : arch === 'x64' && rexW ? REG64 : REG32;
  const addrTable = arch === 'x64' ? REG64 : REG32;
  const regName = table[regIdx] ?? 'eax';

  if (mod === 3) {
    return {
      regName,
      rmText: table[rmIdx] ?? 'eax',
      consumed: 1,
      ripDisp: null,
      absTargetVa: null,
    };
  }

  let cur = modrmOff + 1;
  let baseText = '';

  if (rmRaw === 4) {
    // SIB byte present
    if (cur >= maxEnd) {
      return {
        regName,
        rmText: '[rsp]',
        consumed: 1,
        ripDisp: null,
        absTargetVa: null,
      };
    }
    const sib = buf[cur++];
    const scale = 1 << ((sib >> 6) & 3);
    const idxRaw = (sib >> 3) & 7;
    const baseRaw = sib & 7;
    const idxReg = idxRaw | (rexX ? 8 : 0);
    const baseReg = baseRaw | (rexB ? 8 : 0);

    const parts: string[] = [];
    if (!(mod === 0 && baseRaw === 5)) {
      parts.push(addrTable[baseReg] ?? 'rsp');
    }
    if (idxRaw !== 4) {
      const idxName = addrTable[idxReg] ?? 'rax';
      parts.push(scale > 1 ? `${idxName}*${scale}` : idxName);
    }
    baseText = parts.join(' + ');
    if (mod === 0 && baseRaw === 5) {
      const disp = readI32LE(buf, cur);
      cur += 4;
      const absVa = disp >>> 0;
      const dispHex =
        baseText.length === 0
          ? formatHexVa(absVa)
          : disp >= 0
            ? formatHexVa(disp)
            : '-' + formatHexVa(-disp);
      return {
        regName,
        rmText: baseText ? `[${baseText} + ${dispHex}]` : `[${dispHex}]`,
        consumed: cur - modrmOff,
        ripDisp: null,
        absTargetVa: baseText.length === 0 && absVa >= 0x1000 ? absVa : null,
      };
    }
  } else if (mod === 0 && rmRaw === 5) {
    const disp = readI32LE(buf, cur);
    cur += 4;
    if (arch === 'x64') {
      const sign =
        disp >= 0
          ? `+ 0x${disp.toString(16).toUpperCase()}`
          : `- 0x${(-disp).toString(16).toUpperCase()}`;
      return {
        regName,
        rmText: `[rip ${sign}]`,
        consumed: cur - modrmOff,
        ripDisp: disp,
        absTargetVa: null,
      };
    }
    return {
      regName,
      rmText: `[${formatHexVa(disp >>> 0)}]`,
      consumed: cur - modrmOff,
      ripDisp: null,
      absTargetVa: disp >>> 0,
    };
  } else {
    baseText = addrTable[rmIdx] ?? 'rax';
  }

  if (mod === 1) {
    const disp8 = cur < maxEnd ? readI8(buf, cur) : 0;
    cur += 1;
    const dispStr =
      disp8 === 0
        ? ''
        : disp8 > 0
          ? ` + 0x${disp8.toString(16).toUpperCase()}`
          : ` - 0x${(-disp8).toString(16).toUpperCase()}`;
    return {
      regName,
      rmText: `[${baseText}${dispStr}]`,
      consumed: cur - modrmOff,
      ripDisp: null,
      absTargetVa: null,
    };
  }

  if (mod === 2) {
    const disp32 = cur + 4 <= maxEnd ? readI32LE(buf, cur) : 0;
    cur += 4;
    const dispStr =
      disp32 === 0
        ? ''
        : disp32 > 0
          ? ` + 0x${disp32.toString(16).toUpperCase()}`
          : ` - 0x${(-disp32).toString(16).toUpperCase()}`;
    return {
      regName,
      rmText: `[${baseText}${dispStr}]`,
      consumed: cur - modrmOff,
      ripDisp: null,
      absTargetVa: null,
    };
  }

  return {
    regName,
    rmText: `[${baseText}]`,
    consumed: cur - modrmOff,
    ripDisp: null,
    absTargetVa: null,
  };
}

export function decodeSingleInstruction(
  buf: Uint8Array,
  offset: number,
  va: number,
  arch: ArchMode
): RawDecodedInsn {
  const maxEnd = Math.min(buf.length, offset + 15);
  if (offset >= maxEnd) {
    return {
      length: 1,
      valid: false,
      mnemonic: 'db',
      operands: '0x00',
      flow: 'none',
      targetVa: null,
      memRefVa: null,
    };
  }

  let cur = offset;
  let rexW = false;
  let rexR = false;
  let rexX = false;
  let rexB = false;

  // Legacy prefixes (66, F2, F3)
  let prefF3 = false;
  while (cur < maxEnd) {
    const p = buf[cur];
    if (p === 0x66 || p === 0x2e || p === 0x3e || p === 0x64 || p === 0x65) {
      cur++;
    } else if (p === 0xf3) {
      prefF3 = true;
      cur++;
    } else if (p === 0xf2) {
      cur++;
    } else {
      break;
    }
  }

  // REX prefix in x64
  if (arch === 'x64' && cur < maxEnd && buf[cur] >= 0x40 && buf[cur] <= 0x4f) {
    const rex = buf[cur++];
    rexW = (rex & 0x08) !== 0;
    rexR = (rex & 0x04) !== 0;
    rexX = (rex & 0x02) !== 0;
    rexB = (rex & 0x01) !== 0;
  }

  if (cur >= maxEnd) {
    return {
      length: 1,
      valid: false,
      mnemonic: 'db',
      operands: `0x${hexByte(buf[offset])}`,
      flow: 'none',
      targetVa: null,
      memRefVa: null,
    };
  }

  const op = buf[cur++];
  const gprTable = arch === 'x64' && rexW ? REG64 : REG32;
  const stackTable = arch === 'x64' ? REG64 : REG32;

  const finalizeMemRef = (
    len: number,
    m: { ripDisp: number | null; absTargetVa: number | null }
  ): number | null => {
    if (m.ripDisp !== null) return va + len + m.ripDisp;
    return m.absTargetVa;
  };

  // endbr64: F3 0F 1E FA
  if (
    prefF3 &&
    op === 0x0f &&
    cur + 2 <= maxEnd &&
    buf[cur] === 0x1e &&
    buf[cur + 1] === 0xfa
  ) {
    return {
      length: cur + 2 - offset,
      valid: true,
      mnemonic: 'endbr64',
      operands: '',
      flow: 'none',
      targetVa: null,
      memRefVa: null,
    };
  }

  // Single-byte NOP / INT3 / RET / LEAVE
  if (op === 0x90) {
    return {
      length: cur - offset,
      valid: true,
      mnemonic: prefF3 ? 'pause' : 'nop',
      operands: '',
      flow: 'none',
      targetVa: null,
      memRefVa: null,
    };
  }
  if (op === 0xcc) {
    return {
      length: cur - offset,
      valid: true,
      mnemonic: 'int3',
      operands: '',
      flow: 'trap',
      targetVa: null,
      memRefVa: null,
    };
  }
  if (op === 0xc3) {
    return {
      length: cur - offset,
      valid: true,
      mnemonic: 'ret',
      operands: '',
      flow: 'ret',
      targetVa: null,
      memRefVa: null,
    };
  }
  if (op === 0xc2 && cur + 2 <= maxEnd) {
    const imm16 = buf[cur] | (buf[cur + 1] << 8);
    return {
      length: cur + 2 - offset,
      valid: true,
      mnemonic: 'ret',
      operands: `0x${imm16.toString(16).toUpperCase()}`,
      flow: 'ret',
      targetVa: null,
      memRefVa: null,
    };
  }
  if (op === 0xc9) {
    return {
      length: cur - offset,
      valid: true,
      mnemonic: 'leave',
      operands: '',
      flow: 'none',
      targetVa: null,
      memRefVa: null,
    };
  }

  // PUSH / POP r64/r32 (50..5F)
  if (op >= 0x50 && op <= 0x57) {
    const reg = stackTable[(op - 0x50) | (rexB ? 8 : 0)];
    return {
      length: cur - offset,
      valid: true,
      mnemonic: 'push',
      operands: reg,
      flow: 'none',
      targetVa: null,
      memRefVa: null,
    };
  }
  if (op >= 0x58 && op <= 0x5f) {
    const reg = stackTable[(op - 0x58) | (rexB ? 8 : 0)];
    return {
      length: cur - offset,
      valid: true,
      mnemonic: 'pop',
      operands: reg,
      flow: 'none',
      targetVa: null,
      memRefVa: null,
    };
  }

  // PUSH imm8 / imm32
  if (op === 0x6a && cur + 1 <= maxEnd) {
    const imm = readI8(buf, cur);
    return {
      length: cur + 1 - offset,
      valid: true,
      mnemonic: 'push',
      operands:
        imm >= 0
          ? `0x${imm.toString(16).toUpperCase()}`
          : `-0x${(-imm).toString(16).toUpperCase()}`,
      flow: 'none',
      targetVa: null,
      memRefVa: null,
    };
  }
  if (op === 0x68 && cur + 4 <= maxEnd) {
    const imm = readU32LE(buf, cur);
    return {
      length: cur + 4 - offset,
      valid: true,
      mnemonic: 'push',
      operands: formatHexVa(imm),
      flow: 'none',
      targetVa: null,
      memRefVa: imm >= 0x1000 ? imm : null,
    };
  }

  // MOV reg, imm (B0..BF)
  if (op >= 0xb0 && op <= 0xb7 && cur + 1 <= maxEnd) {
    const reg = REG8[(op - 0xb0) | (rexB ? 8 : 0)];
    const imm = buf[cur];
    return {
      length: cur + 1 - offset,
      valid: true,
      mnemonic: 'mov',
      operands: `${reg}, 0x${hexByte(imm)}`,
      flow: 'none',
      targetVa: null,
      memRefVa: null,
    };
  }
  if (op >= 0xb8 && op <= 0xbf) {
    const regIdx = (op - 0xb8) | (rexB ? 8 : 0);
    if (arch === 'x64' && rexW && cur + 8 <= maxEnd) {
      const lo = readU32LE(buf, cur);
      const hi = readU32LE(buf, cur + 4);
      const val = (hi & 0x001fffff) * 0x100000000 + lo;
      return {
        length: cur + 8 - offset,
        valid: true,
        mnemonic: 'mov',
        operands: `${REG64[regIdx]}, ${formatHexVa(val)}`,
        flow: 'none',
        targetVa: null,
        memRefVa: val >= 0x1000 ? val : null,
      };
    }
    if (cur + 4 <= maxEnd) {
      const val = readU32LE(buf, cur);
      return {
        length: cur + 4 - offset,
        valid: true,
        mnemonic: 'mov',
        operands: `${REG32[regIdx]}, ${formatHexVa(val)}`,
        flow: 'none',
        targetVa: null,
        memRefVa: val >= 0x1000 ? val : null,
      };
    }
  }

  // CALL rel32 (E8) & JMP rel32 (E9) & JMP rel8 (EB)
  if ((op === 0xe8 || op === 0xe9) && cur + 4 <= maxEnd) {
    const disp = readI32LE(buf, cur);
    const len = cur + 4 - offset;
    const target = va + len + disp;
    return {
      length: len,
      valid: true,
      mnemonic: op === 0xe8 ? 'call' : 'jmp',
      operands: formatHexVa(target),
      flow: op === 0xe8 ? 'call' : 'jump',
      targetVa: target,
      memRefVa: null,
    };
  }
  if (op === 0xeb && cur + 1 <= maxEnd) {
    const disp = readI8(buf, cur);
    const len = cur + 1 - offset;
    const target = va + len + disp;
    return {
      length: len,
      valid: true,
      mnemonic: 'jmp',
      operands: formatHexVa(target),
      flow: 'jump',
      targetVa: target,
      memRefVa: null,
    };
  }

  // Jcc rel8 (70..7F)
  if (op >= 0x70 && op <= 0x7f && cur + 1 <= maxEnd) {
    const disp = readI8(buf, cur);
    const len = cur + 1 - offset;
    const target = va + len + disp;
    return {
      length: len,
      valid: true,
      mnemonic: JCC_NAMES[op - 0x70],
      operands: formatHexVa(target),
      flow: 'cond_jump',
      targetVa: target,
      memRefVa: null,
    };
  }

  // Two-byte 0F opcodes
  if (op === 0x0f && cur < maxEnd) {
    const op2 = buf[cur++];
    if (op2 === 0x05) {
      return {
        length: cur - offset,
        valid: true,
        mnemonic: 'syscall',
        operands: '',
        flow: 'syscall',
        targetVa: null,
        memRefVa: null,
      };
    }
    if (op2 === 0x0b) {
      return {
        length: cur - offset,
        valid: true,
        mnemonic: 'ud2',
        operands: '',
        flow: 'trap',
        targetVa: null,
        memRefVa: null,
      };
    }
    if (op2 === 0x1f && cur < maxEnd) {
      const m = decodeModRmOperand(
        buf,
        cur,
        maxEnd,
        arch,
        rexW,
        rexR,
        rexX,
        rexB,
        false,
        va
      );
      return {
        length: cur + m.consumed - offset,
        valid: true,
        mnemonic: 'nop',
        operands: m.rmText,
        flow: 'none',
        targetVa: null,
        memRefVa: null,
      };
    }
    if (op2 >= 0x80 && op2 <= 0x8f && cur + 4 <= maxEnd) {
      const disp = readI32LE(buf, cur);
      const len = cur + 4 - offset;
      const target = va + len + disp;
      return {
        length: len,
        valid: true,
        mnemonic: JCC_NAMES[op2 - 0x80],
        operands: formatHexVa(target),
        flow: 'cond_jump',
        targetVa: target,
        memRefVa: null,
      };
    }
    if (op2 >= 0x90 && op2 <= 0x9f && cur < maxEnd) {
      const m = decodeModRmOperand(
        buf,
        cur,
        maxEnd,
        arch,
        false,
        rexR,
        rexX,
        rexB,
        true,
        va
      );
      const len = cur + m.consumed - offset;
      return {
        length: len,
        valid: true,
        mnemonic: 'set' + JCC_NAMES[op2 - 0x90].slice(1),
        operands: m.rmText,
        flow: 'none',
        targetVa: null,
        memRefVa: finalizeMemRef(len, m),
      };
    }
    if (op2 >= 0x40 && op2 <= 0x4f && cur < maxEnd) {
      const m = decodeModRmOperand(
        buf,
        cur,
        maxEnd,
        arch,
        rexW,
        rexR,
        rexX,
        rexB,
        false,
        va
      );
      const len = cur + m.consumed - offset;
      return {
        length: len,
        valid: true,
        mnemonic: 'cmov' + JCC_NAMES[op2 - 0x40].slice(1),
        operands: `${m.regName}, ${m.rmText}`,
        flow: 'none',
        targetVa: null,
        memRefVa: finalizeMemRef(len, m),
      };
    }
    if (
      (op2 === 0xb6 ||
        op2 === 0xb7 ||
        op2 === 0xbe ||
        op2 === 0xbf ||
        op2 === 0xaf) &&
      cur < maxEnd
    ) {
      const m = decodeModRmOperand(
        buf,
        cur,
        maxEnd,
        arch,
        rexW,
        rexR,
        rexX,
        rexB,
        op2 === 0xb6 || op2 === 0xbe,
        va
      );
      const dstReg =
        (arch === 'x64' && rexW ? REG64 : REG32)[
          ((buf[cur] >> 3) & 7) | (rexR ? 8 : 0)
        ];
      const len = cur + m.consumed - offset;
      const mnem =
        op2 === 0xaf ? 'imul' : op2 === 0xb6 || op2 === 0xb7 ? 'movzx' : 'movsx';
      return {
        length: len,
        valid: true,
        mnemonic: mnem,
        operands: `${dstReg}, ${m.rmText}`,
        flow: 'none',
        targetVa: null,
        memRefVa: finalizeMemRef(len, m),
      };
    }
  }

  // Standard ALU & MOV / LEA / TEST / CMP ModR/M opcodes
  const modRmStandard: Record<
    number,
    { mnem: string; dir: 'rm_reg' | 'reg_rm'; byteOp?: boolean }
  > = {
    0x00: { mnem: 'add', dir: 'rm_reg', byteOp: true },
    0x01: { mnem: 'add', dir: 'rm_reg' },
    0x02: { mnem: 'add', dir: 'reg_rm', byteOp: true },
    0x03: { mnem: 'add', dir: 'reg_rm' },
    0x08: { mnem: 'or', dir: 'rm_reg', byteOp: true },
    0x09: { mnem: 'or', dir: 'rm_reg' },
    0x0a: { mnem: 'or', dir: 'reg_rm', byteOp: true },
    0x0b: { mnem: 'or', dir: 'reg_rm' },
    0x20: { mnem: 'and', dir: 'rm_reg', byteOp: true },
    0x21: { mnem: 'and', dir: 'rm_reg' },
    0x22: { mnem: 'and', dir: 'reg_rm', byteOp: true },
    0x23: { mnem: 'and', dir: 'reg_rm' },
    0x28: { mnem: 'sub', dir: 'rm_reg', byteOp: true },
    0x29: { mnem: 'sub', dir: 'rm_reg' },
    0x2a: { mnem: 'sub', dir: 'reg_rm', byteOp: true },
    0x2b: { mnem: 'sub', dir: 'reg_rm' },
    0x30: { mnem: 'xor', dir: 'rm_reg', byteOp: true },
    0x31: { mnem: 'xor', dir: 'rm_reg' },
    0x32: { mnem: 'xor', dir: 'reg_rm', byteOp: true },
    0x33: { mnem: 'xor', dir: 'reg_rm' },
    0x38: { mnem: 'cmp', dir: 'rm_reg', byteOp: true },
    0x39: { mnem: 'cmp', dir: 'rm_reg' },
    0x3a: { mnem: 'cmp', dir: 'reg_rm', byteOp: true },
    0x3b: { mnem: 'cmp', dir: 'reg_rm' },
    0x63: { mnem: 'movsxd', dir: 'reg_rm' },
    0x84: { mnem: 'test', dir: 'rm_reg', byteOp: true },
    0x85: { mnem: 'test', dir: 'rm_reg' },
    0x88: { mnem: 'mov', dir: 'rm_reg', byteOp: true },
    0x89: { mnem: 'mov', dir: 'rm_reg' },
    0x8a: { mnem: 'mov', dir: 'reg_rm', byteOp: true },
    0x8b: { mnem: 'mov', dir: 'reg_rm' },
    0x8d: { mnem: 'lea', dir: 'reg_rm' },
  };

  if (op in modRmStandard && cur < maxEnd) {
    const spec = modRmStandard[op];
    const m = decodeModRmOperand(
      buf,
      cur,
      maxEnd,
      arch,
      rexW,
      rexR,
      rexX,
      rexB,
      Boolean(spec.byteOp),
      va
    );
    const len = cur + m.consumed - offset;
    const memVa = finalizeMemRef(len, m);
    const rmDisplay =
      m.ripDisp !== null && memVa !== null && arch === 'x64'
        ? `[rip -> ${formatHexVa(memVa)}]`
        : m.rmText;
    return {
      length: len,
      valid: true,
      mnemonic: spec.mnem,
      operands:
        spec.dir === 'rm_reg'
          ? `${rmDisplay}, ${m.regName}`
          : `${m.regName}, ${rmDisplay}`,
      flow: 'none',
      targetVa: null,
      memRefVa: memVa,
    };
  }

  // Group 1 immediate (80, 81, 83)
  if ((op === 0x80 || op === 0x81 || op === 0x83) && cur < maxEnd) {
    const subOp = (buf[cur] >> 3) & 7;
    const immSize = op === 0x81 ? 4 : 1;
    const m = decodeModRmOperand(
      buf,
      cur,
      maxEnd,
      arch,
      rexW,
      rexR,
      rexX,
      rexB,
      op === 0x80,
      va,
      immSize
    );
    if (cur + m.consumed + immSize <= maxEnd) {
      const immPos = cur + m.consumed;
      const immVal =
        immSize === 1
          ? op === 0x80
            ? buf[immPos]
            : readI8(buf, immPos)
          : readI32LE(buf, immPos);
      const len = immPos + immSize - offset;
      const memVa = finalizeMemRef(len, m);
      const immStr =
        immVal >= 0
          ? `0x${immVal.toString(16).toUpperCase()}`
          : `-0x${(-immVal).toString(16).toUpperCase()}`;
      return {
        length: len,
        valid: true,
        mnemonic: GRP1_OPS[subOp],
        operands: `${m.rmText}, ${immStr}`,
        flow: 'none',
        targetVa: null,
        memRefVa: memVa,
      };
    }
  }

  // MOV r/m, imm (C6 /0, C7 /0)
  if ((op === 0xc6 || op === 0xc7) && cur < maxEnd) {
    const immSize = op === 0xc6 ? 1 : 4;
    const m = decodeModRmOperand(
      buf,
      cur,
      maxEnd,
      arch,
      rexW,
      rexR,
      rexX,
      rexB,
      op === 0xc6,
      va,
      immSize
    );
    if (cur + m.consumed + immSize <= maxEnd) {
      const immPos = cur + m.consumed;
      const immVal = immSize === 1 ? buf[immPos] : readU32LE(buf, immPos);
      const len = immPos + immSize - offset;
      const addrMemVa = finalizeMemRef(len, m);
      const memVa =
        addrMemVa !== null
          ? addrMemVa
          : immSize === 4 && immVal >= 0x1000
            ? immVal
            : null;
      return {
        length: len,
        valid: true,
        mnemonic: 'mov',
        operands: `${m.rmText}, 0x${immVal.toString(16).toUpperCase()}`,
        flow: 'none',
        targetVa: null,
        memRefVa: memVa,
      };
    }
  }

  // Shifts C0 / C1 / D1 / D3
  if ((op === 0xc0 || op === 0xc1 || op === 0xd1 || op === 0xd3) && cur < maxEnd) {
    const shiftNames = ['rol', 'ror', 'rcl', 'rcr', 'shl', 'shr', 'sal', 'sar'];
    const subOp = (buf[cur] >> 3) & 7;
    const hasImm = op === 0xc0 || op === 0xc1;
    const m = decodeModRmOperand(
      buf,
      cur,
      maxEnd,
      arch,
      rexW,
      rexR,
      rexX,
      rexB,
      op === 0xc0,
      va,
      hasImm ? 1 : 0
    );
    if (cur + m.consumed + (hasImm ? 1 : 0) <= maxEnd) {
      const cnt = hasImm
        ? `0x${hexByte(buf[cur + m.consumed])}`
        : op === 0xd1
          ? '1'
          : 'cl';
      const len = cur + m.consumed + (hasImm ? 1 : 0) - offset;
      return {
        length: len,
        valid: true,
        mnemonic: shiftNames[subOp],
        operands: `${m.rmText}, ${cnt}`,
        flow: 'none',
        targetVa: null,
        memRefVa: finalizeMemRef(len, m),
      };
    }
  }

  // Group 5 FF (/0 inc, /1 dec, /2 call, /4 jmp, /6 push)
  if (op === 0xff && cur < maxEnd) {
    const subOp = (buf[cur] >> 3) & 7;
    const m = decodeModRmOperand(
      buf,
      cur,
      maxEnd,
      arch,
      true,
      rexR,
      rexX,
      rexB,
      false,
      va
    );
    const len = cur + m.consumed - offset;
    const memVa = finalizeMemRef(len, m);
    const rmDisplay =
      m.ripDisp !== null && memVa !== null && arch === 'x64'
        ? `qword ptr [${formatHexVa(memVa)}]`
        : m.rmText;
    if (subOp === 0 || subOp === 1 || subOp === 2 || subOp === 4 || subOp === 6) {
      const mnem =
        subOp === 0
          ? 'inc'
          : subOp === 1
            ? 'dec'
            : subOp === 2
              ? 'call'
              : subOp === 4
                ? 'jmp'
                : 'push';
      const flow: FlowCategory =
        subOp === 2 ? 'call' : subOp === 4 ? 'jump' : 'none';
      return {
        length: len,
        valid: true,
        mnemonic: mnem,
        operands: rmDisplay,
        flow,
        targetVa: memVa,
        memRefVa: memVa,
      };
    }
  }

  // EAX/RAX immediate forms (05, 0D, 25, 2D, 35, 3D, A9)
  const accImm32: Record<number, string> = {
    0x05: 'add',
    0x0d: 'or',
    0x25: 'and',
    0x2d: 'sub',
    0x35: 'xor',
    0x3d: 'cmp',
    0xa9: 'test',
  };
  if (op in accImm32 && cur + 4 <= maxEnd) {
    const imm = readU32LE(buf, cur);
    return {
      length: cur + 4 - offset,
      valid: true,
      mnemonic: accImm32[op],
      operands: `${gprTable[0]}, ${formatHexVa(imm)}`,
      flow: 'none',
      targetVa: null,
      memRefVa: null,
    };
  }

  return {
    length: 1,
    valid: false,
    mnemonic: 'db',
    operands: `0x${hexByte(buf[offset])}`,
    flow: 'none',
    targetVa: null,
    memRefVa: null,
  };
}

/**
 *Bounded static target-block string peek: inspects up to `maxInsns` instructions at a
 * branch or local call target VA to surface immediate string literals along that control-flow edge.
 * Strictly stops at returns, traps, or unconditional jumps so it never speculatively wanders.
 */
function peekControlFlowTargetStrings(
  buf: Uint8Array,
  ctx: SymbolLookupContext,
  targetVa: number,
  arch: ArchMode,
  maxInsns: number
): Array<{ stringVa: number; sourceVa: number; text: string; encoding: 'ascii' | 'utf16le' }> {
  if (!ctx.sections || ctx.sections.length === 0 || ctx.importsByVa.has(targetVa)) {
    return [];
  }
  const sec = findSectionForVa(ctx.sections, targetVa);
  if (sec && !sec.executable) return [];

  const startOff = vaToFileOffset(ctx.sections, ctx.imageBase ?? 0, targetVa);
  if (startOff < 0 || startOff >= buf.length) return [];

  const found: Array<{
    stringVa: number;
    sourceVa: number;
    text: string;
    encoding: 'ascii' | 'utf16le';
  }> = [];
  const seenVas = new Set<number>();

  let curOff = startOff;
  let curVa = targetVa;
  for (let step = 0; step < maxInsns && curOff < buf.length && found.length < 2; step++) {
    const insn = decodeSingleInstruction(buf, curOff, curVa, arch);
    if (!insn.valid) break;
    if (insn.memRefVa !== null && !ctx.importsByVa.has(insn.memRefVa)) {
      const resolved = resolveStringAtVa(ctx, insn.memRefVa, arch);
      if (resolved && !seenVas.has(resolved.stringVa)) {
        seenVas.add(resolved.stringVa);
        found.push({
          stringVa: resolved.stringVa,
          sourceVa: curVa,
          text: resolved.text,
          encoding: resolved.encoding,
        });
      }
    }
    if (insn.flow === 'ret' || insn.flow === 'trap' || insn.flow === 'jump') {
      break;
    }
    curOff += Math.max(1, insn.length);
    curVa += Math.max(1, insn.length);
  }

  return found;
}

/**
 * Constant-time O(1) 15-byte backward alignment voter (mirrors C++ EstimateListingPagePrefix).
 * Allows jumping 50+ MB into a variable-width x86/x64 stream and decoding the target 4 KiB page
 * immediately without linearly decoding from section start.
 */
export function estimatePagePrefixSkip(
  buf: Uint8Array,
  sectionRawStart: number,
  pageRawOffset: number,
  pageStartVa: number,
  arch: ArchMode
): { prefixSkip: number; boundaryExact: boolean } {
  if (pageRawOffset <= sectionRawStart) {
    return { prefixSkip: 0, boundaryExact: true };
  }
  const lookback = Math.min(15, pageRawOffset - sectionRawStart);
  const votes = new Uint16Array(16);

  for (let back = lookback; back >= 1; back--) {
    let curOff = pageRawOffset - back;
    let curVa = pageStartVa - back;
    let validSteps = 0;
    let invalidSteps = 0;

    while (curOff < pageRawOffset && validSteps + invalidSteps < 24) {
      const insn = decodeSingleInstruction(buf, curOff, curVa, arch);
      if (insn.valid) validSteps++;
      else invalidSteps++;
      curOff += insn.length;
      curVa += insn.length;
    }

    const skip = curOff - pageRawOffset;
    if (skip >= 0 && skip < 15 && invalidSteps === 0) {
      votes[skip] += validSteps + 2;
    }
  }

  let bestSkip = 0;
  let bestScore = votes[0];
  for (let s = 1; s < 15; s++) {
    if (votes[s] > bestScore) {
      bestScore = votes[s];
      bestSkip = s;
    }
  }

  return {
    prefixSkip: bestSkip,
    boundaryExact: bestScore > 0,
  };
}

interface TrackedStringBinding {
  stringVa: number;
  sourceVa: number;
  text: string;
  encoding: 'ascii' | 'utf16le';
  slotLabel: string;
}

const CALL_ARG_REG_ORDER_X64 = ['rcx', 'rdx', 'r8', 'r9', 'rdi', 'rsi'];
const CALL_ARG_REG_ORDER_X86 = ['rcx', 'rdx'];
const VOLATILE_REGS_ON_CALL = ['rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11'];

export function decodeCodePageSlice(
  buf: Uint8Array,
  page: CodePageDescriptor,
  sectionRawStart: number,
  arch: ArchMode,
  epoch: number,
  ctx: SymbolLookupContext,
  explicitPrefixSkip?: number
): DecodedCodePage {
  const t0 = performance.now();
  // Ensure rawBytes fallback is populated even when called directly in unit tests
  const effectiveCtx: SymbolLookupContext =
    ctx.rawBytes !== undefined ? ctx : { ...ctx, rawBytes: buf };

  const est =
    explicitPrefixSkip !== undefined
      ? { prefixSkip: explicitPrefixSkip, boundaryExact: true }
      : estimatePagePrefixSkip(
          buf,
          sectionRawStart,
          page.rawOffset,
          page.startVa,
          arch
        );

  const pageEndOff = Math.min(buf.length, page.rawOffset + page.byteLength);
  let curOff = page.rawOffset + est.prefixSkip;
  let curVa = page.startVa + est.prefixSkip;

  const rows: DecodedInstructionRow[] = [];

  let regStrings = new Map<string, TrackedStringBinding>();
  let stackStrings: TrackedStringBinding[] = [];
  let stackSlotStrings = new Map<string, TrackedStringBinding>();
  const forwardBranchStates = new Map<
    number,
    {
      regs: Map<string, TrackedStringBinding>;
      slots: Map<string, TrackedStringBinding>;
    }
  >();

  while (curOff < pageEndOff) {
    const fnMeta = effectiveCtx.functionsByVa.get(curVa);
    if (fnMeta) {
      regStrings.clear();
      stackStrings = [];
      stackSlotStrings.clear();
      forwardBranchStates.clear();
    } else {
      const savedBranch = forwardBranchStates.get(curVa);
      if (savedBranch && regStrings.size === 0) {
        regStrings = new Map(savedBranch.regs);
        stackSlotStrings = new Map(savedBranch.slots);
      }
    }

    const raw = decodeSingleInstruction(buf, curOff, curVa, arch);
    const len = Math.max(1, raw.length);

    let bytesHex = '';
    let patched = false;
    const shownBytes = Math.min(len, 10);
    for (let i = 0; i < len; i++) {
      if (effectiveCtx.patchedOffsets.has(curOff + i)) patched = true;
      if (i < shownBytes) {
        bytesHex += (i > 0 ? ' ' : '') + hexByte(buf[curOff + i] ?? 0);
      }
    }
    if (len > shownBytes) bytesHex += ' ..';

    let targetLabel: string | null = null;
    let annotation: string | null = null;
    let stringLiteral: string | null = null;
    const flowStrings: ControlFlowStringClue[] = [];

    if (raw.targetVa !== null) {
      const imp = effectiveCtx.importsByVa.get(raw.targetVa);
      const fn = effectiveCtx.functionsByVa.get(raw.targetVa);
      if (imp) {
        targetLabel = imp;
        annotation = `import ${imp}`;
      } else if (fn) {
        targetLabel = fn.name;
      }
    }

    let directResolved: ResolvedStringInfo | null = null;
    if (raw.memRefVa !== null) {
      const imp = effectiveCtx.importsByVa.get(raw.memRefVa);
      if (imp && !annotation) {
        annotation = `IAT -> ${imp}`;
        if (!targetLabel) targetLabel = imp;
      } else if (!imp) {
        directResolved = resolveStringAtVa(effectiveCtx, raw.memRefVa, arch);
        if (directResolved) {
          stringLiteral = directResolved.text;
          const shortStr = formatPreviewString(directResolved.text, 56);
          annotation = directResolved.viaPointer
            ? `ptr -> "${shortStr}"`
            : `"${shortStr}"`;
          flowStrings.push({
            role: directResolved.viaPointer ? 'pointer_indirection' : 'direct',
            stringVa: directResolved.stringVa,
            sourceVa: curVa,
            text: directResolved.text,
            encoding: directResolved.encoding,
          });
        }
      }
    }

    const opParts = raw.operands
      ? raw.operands.split(',').map((s) => s.trim())
      : [];
    const dstCanon = opParts.length >= 1 ? canonicalReg(opParts[0]) : null;
    const srcCanon = opParts.length === 2 ? canonicalReg(opParts[1]) : null;

    // 1. Propagate register / stack string setups across intra-block instructions
    if (directResolved) {
      if (
        (raw.mnemonic === 'lea' ||
          raw.mnemonic === 'mov' ||
          raw.mnemonic.startsWith('cmov')) &&
        dstCanon
      ) {
        regStrings.set(dstCanon, {
          stringVa: directResolved.stringVa,
          sourceVa: curVa,
          text: directResolved.text,
          encoding: directResolved.encoding,
          slotLabel: opParts[0],
        });
      } else if (raw.mnemonic === 'push') {
        stackStrings.push({
          stringVa: directResolved.stringVa,
          sourceVa: curVa,
          text: directResolved.text,
          encoding: directResolved.encoding,
          slotLabel: 'stack',
        });
        if (stackStrings.length > 6) stackStrings.shift();
      } else if (
        raw.mnemonic === 'mov' &&
        opParts.length === 2 &&
        opParts[0].startsWith('[')
      ) {
        stackSlotStrings.set(opParts[0], {
          stringVa: directResolved.stringVa,
          sourceVa: curVa,
          text: directResolved.text,
          encoding: directResolved.encoding,
          slotLabel: opParts[0],
        });
      }
    } else if (raw.mnemonic === 'mov' && dstCanon && srcCanon) {
      const inherited = regStrings.get(srcCanon);
      if (inherited) {
        regStrings.set(dstCanon, {
          ...inherited,
          slotLabel: opParts[0],
        });
      } else {
        regStrings.delete(dstCanon);
      }
    } else if (raw.mnemonic === 'push' && dstCanon) {
      const inherited = regStrings.get(dstCanon);
      if (inherited) {
        stackStrings.push({
          ...inherited,
          slotLabel: `push ${opParts[0]}`,
        });
        if (stackStrings.length > 6) stackStrings.shift();
      }
    } else if (
      dstCanon &&
      (raw.mnemonic === 'lea' ||
        raw.mnemonic === 'mov' ||
        raw.mnemonic === 'xor' ||
        raw.mnemonic === 'sub' ||
        raw.mnemonic === 'add' ||
        raw.mnemonic === 'and' ||
        raw.mnemonic === 'or' ||
        raw.mnemonic === 'pop' ||
        raw.mnemonic === 'movzx' ||
        raw.mnemonic === 'movsx' ||
        raw.mnemonic === 'movsxd')
    ) {
      regStrings.delete(dstCanon);
    }

    // 2. Annotate CALL instructions with propagated string arguments & bounded callee string peek
    if (raw.flow === 'call') {
      const argOrder =
        arch === 'x64' ? CALL_ARG_REG_ORDER_X64 : CALL_ARG_REG_ORDER_X86;
      const seenArgVas = new Set<number>();
      const callArgBindings: TrackedStringBinding[] = [];

      for (const regKey of argOrder) {
        const b = regStrings.get(regKey);
        if (b && !seenArgVas.has(b.stringVa)) {
          seenArgVas.add(b.stringVa);
          callArgBindings.push(b);
        }
      }
      for (const [, slotB] of stackSlotStrings) {
        if (!seenArgVas.has(slotB.stringVa)) {
          seenArgVas.add(slotB.stringVa);
          callArgBindings.push(slotB);
        }
      }
      for (let sIdx = stackStrings.length - 1; sIdx >= 0; sIdx--) {
        const sb = stackStrings[sIdx];
        if (!seenArgVas.has(sb.stringVa)) {
          seenArgVas.add(sb.stringVa);
          callArgBindings.push(sb);
        }
      }

      for (const b of callArgBindings) {
        flowStrings.push({
          role: 'call_arg',
          stringVa: b.stringVa,
          sourceVa: b.sourceVa,
          slotLabel: b.slotLabel,
          text: b.text,
          encoding: b.encoding,
        });
      }

      if (callArgBindings.length > 0) {
        const formattedArgs = callArgBindings
          .slice(0, 2)
          .map((b) => `"${formatPreviewString(b.text, 34)}"`)
          .join(', ');
        annotation = annotation
          ? `${annotation} · args: ${formattedArgs}`
          : `args: ${formattedArgs}`;
      }
      if (raw.targetVa !== null && !effectiveCtx.importsByVa.has(raw.targetVa)) {
        const calleeStrs = peekControlFlowTargetStrings(
          buf,
          effectiveCtx,
          raw.targetVa,
          arch,
          14
        );
        for (const cs of calleeStrs) {
          if (!flowStrings.some((f) => f.stringVa === cs.stringVa)) {
            flowStrings.push({
              role: 'callee_target',
              stringVa: cs.stringVa,
              sourceVa: cs.sourceVa,
              text: cs.text,
              encoding: cs.encoding,
            });
          }
        }
        if (calleeStrs.length > 0 && callArgBindings.length === 0) {
          const preview = `"${formatPreviewString(calleeStrs[0].text, 44)}"`;
          annotation = annotation
            ? `${annotation} · callee -> ${preview}`
            : `callee -> ${preview}`;
        }
      }

      for (const vReg of VOLATILE_REGS_ON_CALL) {
        regStrings.delete(vReg);
      }
      stackStrings = [];
      stackSlotStrings.clear();
    }

    // 3. Annotate conditional & direct JMP control-flow transfers with target basic-block strings
    if (
      (raw.flow === 'cond_jump' || raw.flow === 'jump') &&
      raw.targetVa !== null
    ) {
      if (raw.targetVa > curVa && raw.targetVa < page.startVa + page.byteLength) {
        forwardBranchStates.set(raw.targetVa, {
          regs: new Map(regStrings),
          slots: new Map(stackSlotStrings),
        });
      }
      if (!effectiveCtx.importsByVa.has(raw.targetVa)) {
        const branchStrs = peekControlFlowTargetStrings(
          buf,
          effectiveCtx,
          raw.targetVa,
          arch,
          12
        );
        for (const bs of branchStrs) {
          flowStrings.push({
            role: 'branch_target',
            stringVa: bs.stringVa,
            sourceVa: bs.sourceVa,
            text: bs.text,
            encoding: bs.encoding,
          });
        }
        if (branchStrs.length > 0 && !annotation) {
          annotation = `branch -> "${formatPreviewString(branchStrs[0].text, 46)}"`;
        }
      }
    }

    if (raw.flow === 'ret' || raw.flow === 'trap' || raw.flow === 'jump') {
      regStrings.clear();
      stackStrings = [];
      stackSlotStrings.clear();
    }

    rows.push({
      va: curVa,
      fileOffset: curOff,
      length: len,
      bytesHex,
      mnemonic: raw.mnemonic,
      operands:
        targetLabel && (raw.flow === 'call' || raw.flow === 'jump')
          ? `${targetLabel} (${formatHexVa(raw.targetVa ?? curVa)})`
          : raw.operands,
      flow: raw.flow,
      targetVa: raw.targetVa,
      targetLabel,
      functionHeader: fnMeta ? fnMeta.name : null,
      functionGuessed: fnMeta ? fnMeta.guessed : false,
      annotation,
      patched,
      stringLiteral,
      flowStrings: flowStrings.length > 0 ? flowStrings : undefined,
    });

    curOff += len;
    curVa += len;
  }

  const nextPrefixSkip = Math.max(0, curOff - pageEndOff);
  const decodeDurationMs = Math.round((performance.now() - t0) * 100) / 100;

  return {
    epoch,
    pageIndex: page.pageIndex,
    startVa: page.startVa,
    byteLength: page.byteLength,
    prefixSkip: est.prefixSkip,
    nextPrefixSkip,
    boundaryExact: est.boundaryExact,
    decodeDurationMs,
    rows,
  };
}

export function decompileFunctionPseudoC(
  buf: Uint8Array,
  functionVa: number,
  functionName: string,
  fileOffset: number,
  maxBytes: number,
  arch: ArchMode,
  epoch: number,
  ctx: SymbolLookupContext
): DecompiledFunctionResult {
  const t0 = performance.now();
  const effectiveCtx: SymbolLookupContext =
    ctx.rawBytes !== undefined ? ctx : { ...ctx, rawBytes: buf };

  const lines: PseudocodeLine[] = [];
  let lineNo = 1;

  const push = (
    text: string,
    linkedVa: number | null,
    kind: PseudocodeLine['kind']
  ) => {
    lines.push({ lineNumber: lineNo++, text, linkedVa, kind });
  };

  const abiSig =
    arch === 'x64'
      ? `int64_t __fastcall ${functionName}(int64_t rcx_arg1, int64_t rdx_arg2, int64_t r8_arg3, int64_t r9_arg4)`
      : `int32_t __cdecl ${functionName}(int32_t arg1, int32_t arg2)`;

  push(abiSig, functionVa, 'signature');
  push('{', functionVa, 'signature');

  const maxSpan = Math.min(Math.max(maxBytes, 256), 1024);
  const endOff = Math.min(buf.length, fileOffset + maxSpan);
  const maxFunctionVaBound = functionVa + maxSpan;
  let curOff = fileOffset;
  let curVa = functionVa;
  let insnCount = 0;
  let blockCount = 1;
  const branchTargets = new Set<number>();
  let maxBranchTargetVa = functionVa;

  // Pass 1: collect decoded instructions across all intra-function branch targets (do not truncate at early return blocks)
  const decoded: Array<{ va: number; raw: RawDecodedInsn }> = [];
  while (curOff < endOff && decoded.length < 180) {
    if (
      curVa > functionVa &&
      effectiveCtx.functionsByVa.has(curVa) &&
      curVa > maxBranchTargetVa
    ) {
      break;
    }
    const raw = decodeSingleInstruction(buf, curOff, curVa, arch);
    decoded.push({ va: curVa, raw });
    if (
      raw.targetVa !== null &&
      (raw.flow === 'cond_jump' || raw.flow === 'jump') &&
      raw.targetVa >= functionVa &&
      raw.targetVa < maxFunctionVaBound
    ) {
      branchTargets.add(raw.targetVa);
      if (raw.targetVa > maxBranchTargetVa) {
        maxBranchTargetVa = raw.targetVa;
      }
      blockCount++;
    }
    insnCount++;
    const stepLen = Math.max(1, raw.length);
    curOff += stepLen;
    curVa += stepLen;
    if (raw.flow === 'ret' && curVa > maxBranchTargetVa) break;
  }

  push('    int64_t result = 0;', functionVa, 'declaration');
  let lastCmp = 'flags';

  // Track live string/expression assignments per canonical register & stack pushes for accurate call arguments
  const regExprs = new Map<string, string>();
  if (arch === 'x64') {
    regExprs.set('rcx', 'rcx_arg1');
    regExprs.set('rdx', 'rdx_arg2');
    regExprs.set('r8', 'r8_arg3');
    regExprs.set('r9', 'r9_arg4');
  }
  let pushedArgs: string[] = [];

  const buildCallArgsText = (): string => {
    if (arch === 'x64') {
      const argRegs = ['rcx', 'rdx', 'r8', 'r9'];
      const active: string[] = [];
      let highestExplicitIdx = 1; // default show at least (arg1, arg2)
      for (let i = 0; i < argRegs.length; i++) {
        const val = regExprs.get(argRegs[i]);
        if (val && !val.endsWith(`_arg${i + 1}`)) {
          highestExplicitIdx = Math.max(highestExplicitIdx, i);
        }
      }
      for (let i = 0; i <= highestExplicitIdx; i++) {
        active.push(regExprs.get(argRegs[i]) ?? `${argRegs[i]}_arg${i + 1}`);
      }
      return active.join(', ');
    }
    if (pushedArgs.length > 0) {
      return [...pushedArgs].reverse().join(', ');
    }
    return 'arg1, arg2';
  };

  for (const { va, raw } of decoded) {
    if (branchTargets.has(va)) {
      push(`loc_${va.toString(16).toUpperCase()}:`, va, 'control');
    }

    const mnem = raw.mnemonic;
    const ops = raw.operands;
    const parts = ops ? ops.split(',').map((s) => s.trim()) : [];
    const impSym =
      (raw.targetVa !== null
        ? effectiveCtx.importsByVa.get(raw.targetVa)
        : undefined) ??
      (raw.memRefVa !== null
        ? effectiveCtx.importsByVa.get(raw.memRefVa)
        : undefined);
    const resolvedStr =
      raw.memRefVa !== null && !impSym
        ? resolveStringAtVa(effectiveCtx, raw.memRefVa, arch)
        : null;
    const strLit = resolvedStr?.text;
    const fnSym =
      raw.targetVa !== null
        ? effectiveCtx.functionsByVa.get(raw.targetVa)?.name
        : undefined;

    if (mnem === 'push') {
      if (strLit) {
        pushedArgs.push(`"${formatPreviewString(strLit, 80).replace(/"/g, '\\"')}"`);
      } else if (parts[0]) {
        const cReg = canonicalReg(parts[0]);
        if (cReg && regExprs.has(cReg) && arch === 'x86') {
          pushedArgs.push(regExprs.get(cReg)!);
        }
      }
      continue;
    }

    if (mnem === 'pop' || mnem === 'endbr64' || mnem === 'nop' || mnem === 'leave') {
      continue;
    }
    if ((mnem === 'sub' || mnem === 'add') && parts[0] === 'rsp') {
      push(`    // stack frame adjustment: ${mnem} ${ops}`, va, 'comment');
      continue;
    }
    if (mnem === 'cmp' && parts.length === 2) {
      const lhsCanon = canonicalReg(parts[0]);
      const lhsExpr =
        lhsCanon && regExprs.get(lhsCanon)?.startsWith('"')
          ? `${parts[0]} (${regExprs.get(lhsCanon)})`
          : parts[0];
      lastCmp = `${lhsExpr} vs ${parts[1]}`;
      continue;
    }
    if (mnem === 'test' && parts.length === 2) {
      lastCmp =
        parts[0] === parts[1]
          ? `${parts[0]} == 0`
          : `(${parts[0]} & ${parts[1]}) == 0`;
      continue;
    }
    if (raw.flow === 'cond_jump' && raw.targetVa !== null) {
      const condText =
        mnem === 'je'
          ? `(${lastCmp}) /* equal / zero */`
          : mnem === 'jne'
            ? `!(${lastCmp}) /* not equal */`
            : `${mnem}(${lastCmp})`;
      const targetPeek = peekControlFlowTargetStrings(
        buf,
        effectiveCtx,
        raw.targetVa,
        arch,
        12
      );
      const branchHint =
        targetPeek.length > 0
          ? ` /* -> "${formatPreviewString(targetPeek[0].text, 48)}" */`
          : '';
      push(
        `    if (${condText}) goto loc_${raw.targetVa.toString(16).toUpperCase()};${branchHint}`,
        va,
        'control'
      );
      continue;
    }
    if (raw.flow === 'jump' && raw.targetVa !== null) {
      if (impSym) {
        push(`    return ${impSym}(${buildCallArgsText()});`, va, 'control');
      } else {
        const targetPeek = peekControlFlowTargetStrings(
          buf,
          effectiveCtx,
          raw.targetVa,
          arch,
          12
        );
        const branchHint =
          targetPeek.length > 0
            ? ` /* -> "${formatPreviewString(targetPeek[0].text, 48)}" */`
            : '';
        push(
          `    goto loc_${raw.targetVa.toString(16).toUpperCase()};${branchHint}`,
          va,
          'control'
        );
      }
      continue;
    }
    if (raw.flow === 'call') {
      const callee = impSym ?? fnSym ?? ops;
      const argsText = buildCallArgsText();
      push(`    result = ${callee}(${argsText});`, va, 'statement');
      pushedArgs = [];
      regExprs.delete('rcx');
      regExprs.delete('rdx');
      regExprs.delete('r8');
      regExprs.delete('r9');
      continue;
    }
    if (raw.flow === 'ret') {
      push('    return result;', va, 'control');
      continue;
    }
    if (mnem === 'xor' && parts.length === 2 && parts[0] === parts[1]) {
      const cDst = canonicalReg(parts[0]);
      if (cDst) regExprs.set(cDst, '0');
      push(`    ${parts[0]} = 0;`, va, 'statement');
      if (parts[0] === 'eax' || parts[0] === 'rax') {
        push('    result = 0;', va, 'statement');
      }
      continue;
    }
    if (
      (mnem === 'mov' || mnem === 'lea' || mnem === 'movzx' || mnem === 'movsx') &&
      parts.length === 2
    ) {
      const formattedStr = strLit
        ? `"${formatPreviewString(strLit, 96).replace(/"/g, '\\"')}"`
        : null;
      const rhs = formattedStr ?? parts[1];
      const cDst = canonicalReg(parts[0]);
      const cSrc = canonicalReg(parts[1]);
      if (cDst) {
        if (formattedStr) {
          regExprs.set(cDst, formattedStr);
        } else if (mnem === 'mov' && cSrc && regExprs.has(cSrc)) {
          regExprs.set(cDst, regExprs.get(cSrc)!);
        } else {
          regExprs.set(cDst, mnem === 'lea' ? `&(${rhs})` : rhs);
        }
      }
      push(
        `    ${parts[0]} = ${mnem === 'lea' && !formattedStr ? `&(${rhs})` : rhs};`,
        va,
        'statement'
      );
      if (parts[0] === 'rax' || parts[0] === 'eax') {
        push(`    result = ${parts[0]};`, va, 'statement');
      }
      continue;
    }
    if (
      (mnem === 'add' ||
        mnem === 'sub' ||
        mnem === 'and' ||
        mnem === 'or' ||
        mnem === 'xor' ||
        mnem === 'imul') &&
      parts.length === 2
    ) {
      const cDst = canonicalReg(parts[0]);
      if (cDst) regExprs.set(cDst, parts[0]);
      const opSym =
        mnem === 'add'
          ? '+='
          : mnem === 'sub'
            ? '-='
            : mnem === 'and'
              ? '&='
              : mnem === 'or'
                ? '|='
                : mnem === 'xor'
                  ? '^='
                  : '*=';
      push(`    ${parts[0]} ${opSym} ${parts[1]};`, va, 'statement');
      continue;
    }

    push(`    __asm("${mnem} ${ops}");`, va, 'statement');
  }

  push('}', curVa, 'signature');

  return {
    epoch,
    functionVa,
    functionName,
    instructionCount: insnCount,
    basicBlockCount: blockCount,
    durationMs: Math.round((performance.now() - t0) * 100) / 100,
    lines,
  };
}
