import type {
  ArchitectureMode,
  BinaryMetadataSnapshot,
  DecodedInstruction,
  DecompileResult,
  FlowCategory,
} from '../types';
import { escapeInlineString, vaToFileOffset } from './binaryParser';
import { liftAndDecompileFunction as liftAndDecompileFunctionImpl } from './irDecompiler';

const REG64 = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15'];
const REG32 = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi', 'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d'];
const REG8 = ['al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil', 'r8b', 'r9b', 'r10b', 'r11b', 'r12b', 'r13b', 'r14b', 'r15b'];
const JCC_NAMES = ['jo', 'jno', 'jb', 'jae', 'je', 'jne', 'jbe', 'ja', 'js', 'jns', 'jp', 'jnp', 'jl', 'jge', 'jle', 'jg'];
const SETCC_NAMES = [
  'seto', 'setno', 'setb', 'setae', 'sete', 'setne', 'setbe', 'seta',
  'sets', 'setns', 'setp', 'setnp', 'setl', 'setge', 'setle', 'setg',
];
const ALU_OPS = ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp'];

export interface DecoderContext {
  bytes: Uint8Array;
  pristineBytes?: Uint8Array;
  meta: BinaryMetadataSnapshot;
  importByVa: Map<number, string>;
  functionByVa: Map<number, string>;
  stringByVa: Map<number, string>;
}

export function createDecoderContext(
  bytes: Uint8Array,
  meta: BinaryMetadataSnapshot,
  pristineBytes?: Uint8Array
): DecoderContext {
  const importByVa = new Map<number, string>();
  for (const imp of meta.imports) {
    importByVa.set(imp.iatVa, `${imp.module}!${imp.name}`);
  }
  const functionByVa = new Map<number, string>();
  for (const fn of meta.functions) {
    functionByVa.set(fn.va, fn.name);
  }
  const stringByVa = new Map<number, string>();
  for (const s of meta.strings) {
    stringByVa.set(s.va, s.value);
  }
  return { bytes, pristineBytes, meta, importByVa, functionByVa, stringByVa };
}

function readI8(b: Uint8Array, off: number): number {
  const v = b[off];
  return v & 0x80 ? v - 0x100 : v;
}

function readI32(b: Uint8Array, off: number): number {
  if (off + 4 > b.length) return 0;
  return (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) | 0;
}

function readU32(b: Uint8Array, off: number): number {
  if (off + 4 > b.length) return 0;
  return (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0;
}

function formatHex(va: number): string {
  if (va < 0) return `-0x${(-va).toString(16)}`;
  return `0x${va.toString(16)}`;
}

/**
 * Resolve direct string at VA (accepting \t, \r, \n and > 96-char strings) OR single-level static pointer-to-string indirection (`ptr -> "..."`).
 */
export function resolveStringAtVa(
  ctx: DecoderContext,
  targetVa: number
): { value: string; indirect: boolean } | null {
  const direct = ctx.stringByVa.get(targetVa);
  if (direct) {
    return { value: direct, indirect: false };
  }
  const off = vaToFileOffset(ctx.meta.sections, targetVa);
  if (off < 0 || off >= ctx.bytes.length) return null;

  // Direct raw scan at target VA (covers interior offsets and control-char strings)
  let raw = '';
  let alpha = 0;
  const maxEnd = Math.min(ctx.bytes.length, off + 180);
  let k = off;
  while (k < maxEnd) {
    const c = ctx.bytes[k];
    if (c === 0) break;
    if ((c >= 0x20 && c <= 0x7e) || c === 0x09 || c === 0x0a || c === 0x0d) {
      if ((c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)) {
        alpha++;
      }
      raw += String.fromCharCode(c);
      k++;
    } else {
      raw = '';
      break;
    }
  }
  if (raw.length >= 3 && alpha >= 2 && k < ctx.bytes.length && ctx.bytes[k] === 0) {
    return { value: escapeInlineString(raw, 140), indirect: false };
  }

  // Single-level pointer-to-string indirection (`ptr -> "..."`)
  const ptrSize = ctx.meta.arch === 'x64' ? 8 : 4;
  if (off + ptrSize <= ctx.bytes.length) {
    const dv = new DataView(ctx.bytes.buffer, ctx.bytes.byteOffset, ctx.bytes.byteLength);
    const derefVa =
      ptrSize === 8
        ? Number(dv.getBigUint64(off, true))
        : dv.getUint32(off, true);
    if (derefVa > 0 && derefVa !== targetVa) {
      const pointed = ctx.stringByVa.get(derefVa);
      if (pointed) {
        return { value: pointed, indirect: true };
      }
      const pOff = vaToFileOffset(ctx.meta.sections, derefVa);
      if (pOff >= 0 && pOff + 4 <= ctx.bytes.length) {
        let pRaw = '';
        let pAlpha = 0;
        let p = pOff;
        while (p < Math.min(ctx.bytes.length, pOff + 160)) {
          const c = ctx.bytes[p];
          if (c === 0) break;
          if ((c >= 0x20 && c <= 0x7e) || c === 0x09 || c === 0x0a || c === 0x0d) {
            if ((c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)) pAlpha++;
            pRaw += String.fromCharCode(c);
            p++;
          } else {
            pRaw = '';
            break;
          }
        }
        if (pRaw.length >= 3 && pAlpha >= 2 && p < ctx.bytes.length && ctx.bytes[p] === 0) {
          return { value: escapeInlineString(pRaw, 140), indirect: true };
        }
      }
    }
  }

  return null;
}

interface ModRmResult {
  length: number;
  regIdx: number;
  rmText: string;
  ripTargetVa?: number;
  absMemVa?: number;
}

function decodeModRm(
  bytes: Uint8Array,
  modrmOff: number,
  arch: ArchitectureMode,
  rexW: boolean,
  rexR: number,
  rexX: number,
  rexB: number,
  insnStartVa: number,
  insnPrefixPlusOpcodeLen: number,
  immAfterModRmBytes = 0,
  byteOperand = false
): ModRmResult {
  if (modrmOff >= bytes.length) {
    return { length: 1, regIdx: 0, rmText: '?' };
  }
  const modrm = bytes[modrmOff];
  const mod = (modrm >>> 6) & 3;
  const regIdx = (((modrm >>> 3) & 7) | (rexR << 3)) & 15;
  const rmLow = modrm & 7;
  const rmIdx = (rmLow | (rexB << 3)) & 15;
  const regs = byteOperand ? REG8 : arch === 'x64' && rexW ? REG64 : REG32;
  const addrRegs = arch === 'x64' ? REG64 : REG32;

  if (mod === 3) {
    return { length: 1, regIdx, rmText: regs[rmIdx] };
  }

  let cursor = modrmOff + 1;
  let baseText = '';
  let absMemVa: number | undefined;

  if (rmLow === 4) {
    // SIB byte
    const sib = cursor < bytes.length ? bytes[cursor++] : 0;
    const scale = 1 << ((sib >>> 6) & 3);
    const indexIdx = (((sib >>> 3) & 7) | (rexX << 3)) & 15;
    const baseLow = sib & 7;
    const baseIdx = (baseLow | (rexB << 3)) & 15;

    const indexPart = indexIdx === 4 ? '' : `${addrRegs[indexIdx]}${scale > 1 ? `*${scale}` : ''}`;
    if (mod === 0 && baseLow === 5) {
      const disp32 = readI32(bytes, cursor);
      cursor += 4;
      const uDisp = disp32 >>> 0;
      absMemVa = uDisp;
      baseText = indexPart ? `${indexPart} + ${formatHex(uDisp)}` : formatHex(uDisp);
      return { length: cursor - modrmOff, regIdx, rmText: `[${baseText}]`, absMemVa };
    }
    baseText = indexPart ? `${addrRegs[baseIdx]} + ${indexPart}` : addrRegs[baseIdx];
  } else if (mod === 0 && rmLow === 5) {
    const disp32 = readI32(bytes, cursor);
    cursor += 4;
    if (arch === 'x64') {
      const totalInsnLen = insnPrefixPlusOpcodeLen + (cursor - modrmOff) + immAfterModRmBytes;
      const targetVa = insnStartVa + totalInsnLen + disp32;
      return {
        length: cursor - modrmOff,
        regIdx,
        rmText: `[rip + ${formatHex(disp32)}]`,
        ripTargetVa: targetVa,
      };
    } else {
      const uDisp = disp32 >>> 0;
      return {
        length: cursor - modrmOff,
        regIdx,
        rmText: `[${formatHex(uDisp)}]`,
        absMemVa: uDisp,
      };
    }
  } else {
    baseText = addrRegs[rmIdx];
  }

  if (mod === 1) {
    const disp8 = cursor < bytes.length ? readI8(bytes, cursor++) : 0;
    const dispStr = disp8 >= 0 ? ` + 0x${disp8.toString(16)}` : ` - 0x${(-disp8).toString(16)}`;
    return { length: cursor - modrmOff, regIdx, rmText: `[${baseText}${disp8 === 0 ? '' : dispStr}]` };
  }
  if (mod === 2) {
    const disp32 = readI32(bytes, cursor);
    cursor += 4;
    const dispStr = disp32 >= 0 ? ` + 0x${disp32.toString(16)}` : ` - 0x${(-disp32).toString(16)}`;
    return { length: cursor - modrmOff, regIdx, rmText: `[${baseText}${disp32 === 0 ? '' : dispStr}]` };
  }

  return { length: cursor - modrmOff, regIdx, rmText: `[${baseText}]` };
}

export function decodeSingleInstruction(
  ctx: DecoderContext,
  offset: number,
  va: number
): DecodedInstruction {
  const { bytes, pristineBytes, meta } = ctx;
  const arch = meta.arch;
  if (offset < 0 || offset >= bytes.length) {
    return {
      va,
      fileOffset: offset,
      size: 1,
      bytesHex: '??',
      rawBytes: [0],
      patched: false,
      mnemonic: 'db',
      operands: '0x00',
      flow: 'none',
    };
  }

  let p = offset;
  let rex = 0;
  let has66 = false;
  while (p < bytes.length && p - offset < 4) {
    const b = bytes[p];
    if (b === 0x66) {
      has66 = true;
      p++;
    } else if (arch === 'x64' && b >= 0x40 && b <= 0x4f) {
      rex = b;
      p++;
    } else if (b === 0xf2 || b === 0xf3 || b === 0xf0) {
      p++;
    } else {
      break;
    }
  }

  const rexW = arch === 'x64' ? (rex & 0x08) !== 0 : false;
  const rexR = (rex >>> 2) & 1;
  const rexX = (rex >>> 1) & 1;
  const rexB = rex & 1;
  const gpr = arch === 'x64' && rexW ? REG64 : has66 ? REG32 : REG32;
  const stackGpr = arch === 'x64' ? REG64 : REG32;

  const op = p < bytes.length ? bytes[p++] : 0x90;
  let mnemonic = 'db';
  let operands = formatHex(op);
  let flow: FlowCategory = 'none';
  let targetVa: number | undefined;
  let memRefVa: number | undefined;

  if (op === 0x90) {
    mnemonic = 'nop';
    operands = '';
  } else if (op === 0xcc) {
    mnemonic = 'int3';
    operands = '';
    flow = 'trap';
  } else if (op === 0xc3) {
    mnemonic = 'ret';
    operands = '';
    flow = 'ret';
  } else if (op === 0xc2 && p + 2 <= bytes.length) {
    const imm16 = bytes[p] | (bytes[p + 1] << 8);
    p += 2;
    mnemonic = 'ret';
    operands = formatHex(imm16);
    flow = 'ret';
  } else if (op === 0xc9) {
    mnemonic = 'leave';
    operands = '';
  } else if (op >= 0x50 && op <= 0x57) {
    mnemonic = 'push';
    operands = stackGpr[(op - 0x50) | (rexB << 3)];
  } else if (op >= 0x58 && op <= 0x5f) {
    mnemonic = 'pop';
    operands = stackGpr[(op - 0x58) | (rexB << 3)];
  } else if (op === 0x68 && p + 4 <= bytes.length) {
    const imm32 = arch === 'x64' ? readI32(bytes, p) : readU32(bytes, p);
    p += 4;
    mnemonic = 'push';
    operands = formatHex(imm32);
    if (arch === 'x86') memRefVa = imm32 >>> 0;
  } else if (op === 0x6a && p < bytes.length) {
    const imm8 = readI8(bytes, p++);
    mnemonic = 'push';
    operands = formatHex(imm8);
  } else if (op >= 0xb8 && op <= 0xbf) {
    const reg = ((op - 0xb8) | (rexB << 3)) & 15;
    if (arch === 'x64' && rexW && p + 8 <= bytes.length) {
      const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const imm64 = Number(dv.getBigUint64(p, true));
      p += 8;
      mnemonic = 'mov';
      operands = `${REG64[reg]}, ${formatHex(imm64)}`;
      memRefVa = imm64;
    } else if (p + 4 <= bytes.length) {
      const imm32 = readU32(bytes, p);
      p += 4;
      mnemonic = 'mov';
      operands = `${REG32[reg]}, ${formatHex(imm32)}`;
      memRefVa = imm32;
    }
  } else if (op >= 0xb0 && op <= 0xb7 && p < bytes.length) {
    const reg = ((op - 0xb0) | (rexB << 3)) & 15;
    const imm8 = bytes[p++];
    mnemonic = 'mov';
    operands = `${REG8[reg]}, ${formatHex(imm8)}`;
  } else if (op === 0xe8 && p + 4 <= bytes.length) {
    const rel32 = readI32(bytes, p);
    p += 4;
    targetVa = va + (p - offset) + rel32;
    mnemonic = 'call';
    operands = ctx.functionByVa.get(targetVa) ?? formatHex(targetVa);
    flow = 'call';
  } else if (op === 0xe9 && p + 4 <= bytes.length) {
    const rel32 = readI32(bytes, p);
    p += 4;
    targetVa = va + (p - offset) + rel32;
    mnemonic = 'jmp';
    operands = formatHex(targetVa);
    flow = 'jmp';
  } else if (op === 0xeb && p < bytes.length) {
    const rel8 = readI8(bytes, p++);
    targetVa = va + (p - offset) + rel8;
    mnemonic = 'jmp';
    operands = formatHex(targetVa);
    flow = 'jmp';
  } else if (op >= 0x70 && op <= 0x7f && p < bytes.length) {
    const rel8 = readI8(bytes, p++);
    targetVa = va + (p - offset) + rel8;
    mnemonic = JCC_NAMES[op - 0x70];
    operands = formatHex(targetVa);
    flow = 'jcc';
  } else if (op === 0x8d) {
    const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset);
    p += m.length;
    mnemonic = 'lea';
    operands = `${gpr[m.regIdx]}, ${m.rmText}`;
    memRefVa = m.ripTargetVa ?? m.absMemVa;
  } else if (op === 0x89 || op === 0x8b || op === 0x88 || op === 0x8a) {
    const isByte = op === 0x88 || op === 0x8a;
    const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset, 0, isByte);
    p += m.length;
    const rList = isByte ? REG8 : gpr;
    mnemonic = 'mov';
    operands = op === 0x89 || op === 0x88 ? `${m.rmText}, ${rList[m.regIdx]}` : `${rList[m.regIdx]}, ${m.rmText}`;
    memRefVa = m.ripTargetVa ?? m.absMemVa;
  } else if (op === 0xc7) {
    const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset, 4);
    p += m.length;
    const imm32 = readU32(bytes, p);
    p = Math.min(bytes.length, p + 4);
    mnemonic = 'mov';
    operands = `${m.rmText}, ${formatHex(imm32)}`;
    memRefVa = m.ripTargetVa ?? m.absMemVa;
  } else if (op === 0xc6) {
    const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset, 1, true);
    p += m.length;
    const imm8 = p < bytes.length ? bytes[p++] : 0;
    mnemonic = 'mov';
    operands = `byte ptr ${m.rmText}, ${formatHex(imm8)}`;
    memRefVa = m.ripTargetVa ?? m.absMemVa;
  } else if (op === 0x84 || op === 0x85) {
    const isByte = op === 0x84;
    const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset, 0, isByte);
    p += m.length;
    const rList = isByte ? REG8 : gpr;
    mnemonic = 'test';
    operands = `${m.rmText}, ${rList[m.regIdx]}`;
  } else if ((op & 0xc4) === 0x00 && (op & 7) <= 5) {
    // Standard ALU r/m, r | r, r/m | al/eax, imm
    const alu = ALU_OPS[(op >>> 3) & 7];
    const mode = op & 7;
    mnemonic = alu;
    if (mode === 4 && p < bytes.length) {
      operands = `al, ${formatHex(bytes[p++])}`;
    } else if (mode === 5 && p + 4 <= bytes.length) {
      const imm32 = readU32(bytes, p);
      p += 4;
      operands = `${gpr[0]}, ${formatHex(imm32)}`;
    } else {
      const isByte = (mode & 1) === 0;
      const toReg = (mode & 2) !== 0;
      const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset, 0, isByte);
      p += m.length;
      const rList = isByte ? REG8 : gpr;
      operands = toReg ? `${rList[m.regIdx]}, ${m.rmText}` : `${m.rmText}, ${rList[m.regIdx]}`;
      memRefVa = m.ripTargetVa ?? m.absMemVa;
    }
  } else if (op === 0x80 || op === 0x81 || op === 0x83) {
    const immSize = op === 0x81 ? 4 : 1;
    const isByte = op === 0x80;
    const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset, immSize, isByte);
    const subOp = (bytes[p] >>> 3) & 7;
    p += m.length;
    let immVal = 0;
    if (immSize === 1 && p < bytes.length) {
      immVal = op === 0x83 ? readI8(bytes, p++) : bytes[p++];
    } else if (immSize === 4 && p + 4 <= bytes.length) {
      immVal = readI32(bytes, p);
      p += 4;
    }
    mnemonic = ALU_OPS[subOp];
    operands = `${m.rmText}, ${formatHex(immVal)}`;
    memRefVa = m.ripTargetVa ?? m.absMemVa;
  } else if (op === 0xff && p < bytes.length) {
    const subOp = (bytes[p] >>> 3) & 7;
    const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset);
    p += m.length;
    const ptrVa = m.ripTargetVa ?? m.absMemVa;
    if (subOp === 2) {
      mnemonic = 'call';
      operands = ptrVa && ctx.importByVa.has(ptrVa) ? `[${ctx.importByVa.get(ptrVa)}]` : m.rmText;
      flow = 'call';
      targetVa = ptrVa;
    } else if (subOp === 4) {
      mnemonic = 'jmp';
      operands = ptrVa && ctx.importByVa.has(ptrVa) ? `[${ctx.importByVa.get(ptrVa)}]` : m.rmText;
      flow = 'jmp';
      targetVa = ptrVa;
    } else if (subOp === 6) {
      mnemonic = 'push';
      operands = m.rmText;
      memRefVa = ptrVa;
    } else if (subOp === 0 || subOp === 1) {
      mnemonic = subOp === 0 ? 'inc' : 'dec';
      operands = m.rmText;
    }
  } else if (op === 0x0f && p < bytes.length) {
    const op2 = bytes[p++];
    if (op2 === 0x05) {
      mnemonic = 'syscall';
      operands = '';
      flow = 'syscall';
    } else if (op2 === 0x1f) {
      const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset);
      p += m.length;
      mnemonic = 'nop';
      operands = m.rmText;
    } else if (op2 >= 0x80 && op2 <= 0x8f && p + 4 <= bytes.length) {
      const rel32 = readI32(bytes, p);
      p += 4;
      targetVa = va + (p - offset) + rel32;
      mnemonic = JCC_NAMES[op2 - 0x80];
      operands = formatHex(targetVa);
      flow = 'jcc';
    } else if (op2 >= 0x90 && op2 <= 0x9f) {
      const m = decodeModRm(bytes, p, arch, false, rexR, rexX, rexB, va, p - offset, 0, true);
      p += m.length;
      mnemonic = SETCC_NAMES[op2 - 0x90];
      operands = m.rmText;
    } else if (op2 >= 0x40 && op2 <= 0x4f) {
      const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset);
      p += m.length;
      mnemonic = `cmov${JCC_NAMES[op2 - 0x40].slice(1)}`;
      operands = `${gpr[m.regIdx]}, ${m.rmText}`;
      memRefVa = m.ripTargetVa ?? m.absMemVa;
    } else if (op2 === 0xaf) {
      const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset);
      p += m.length;
      mnemonic = 'imul';
      operands = `${gpr[m.regIdx]}, ${m.rmText}`;
      memRefVa = m.ripTargetVa ?? m.absMemVa;
    } else if (op2 === 0xb6 || op2 === 0xb7) {
      const m = decodeModRm(bytes, p, arch, false, rexR, rexX, rexB, va, p - offset, 0, op2 === 0xb6);
      p += m.length;
      mnemonic = 'movzx';
      operands = `${gpr[m.regIdx]}, ${m.rmText}`;
      memRefVa = m.ripTargetVa ?? m.absMemVa;
    } else if (op2 === 0xbe || op2 === 0xbf) {
      const m = decodeModRm(bytes, p, arch, false, rexR, rexX, rexB, va, p - offset, 0, op2 === 0xbe);
      p += m.length;
      mnemonic = 'movsx';
      operands = `${gpr[m.regIdx]}, ${m.rmText}`;
      memRefVa = m.ripTargetVa ?? m.absMemVa;
    }
  } else if ((op === 0xc0 || op === 0xc1 || op === 0xd0 || op === 0xd1) && p < bytes.length) {
    const isByte = op === 0xc0 || op === 0xd0;
    const hasImm = op === 0xc0 || op === 0xc1;
    const subOp = (bytes[p] >>> 3) & 7;
    const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset, hasImm ? 1 : 0, isByte);
    p += m.length;
    const shiftCount = hasImm && p < bytes.length ? bytes[p++] & 0x3f : 1;
    const shiftNames = ['rol', 'ror', 'rcl', 'rcr', 'shl', 'shr', 'sal', 'sar'];
    mnemonic = shiftNames[subOp];
    operands = `${m.rmText}, ${formatHex(shiftCount)}`;
  } else if ((op === 0xf6 || op === 0xf7) && p < bytes.length) {
    const isByte = op === 0xf6;
    const subOp = (bytes[p] >>> 3) & 7;
    const immLen = subOp === 0 || subOp === 1 ? (isByte ? 1 : 4) : 0;
    const m = decodeModRm(bytes, p, arch, rexW, rexR, rexX, rexB, va, p - offset, immLen, isByte);
    p += m.length;
    if (subOp === 0 || subOp === 1) {
      const immVal = isByte ? (p < bytes.length ? bytes[p++] : 0) : (p + 4 <= bytes.length ? (p += 4, readU32(bytes, p - 4)) : 0);
      mnemonic = 'test';
      operands = `${m.rmText}, ${formatHex(immVal)}`;
    } else if (subOp === 2) {
      mnemonic = 'not';
      operands = m.rmText;
    } else if (subOp === 3) {
      mnemonic = 'neg';
      operands = m.rmText;
    }
  }

  const size = Math.max(1, Math.min(15, p - offset));
  const rawBytes: number[] = [];
  const originalBytes: number[] = [];
  let patched = false;
  for (let i = 0; i < size; i++) {
    const cur = bytes[offset + i];
    rawBytes.push(cur);
    if (pristineBytes && offset + i < pristineBytes.length) {
      const orig = pristineBytes[offset + i];
      originalBytes.push(orig);
      if (orig !== cur) patched = true;
    }
  }

  let symbolComment: string | undefined;
  let stringPreview: string | undefined;

  if (targetVa !== undefined) {
    if (ctx.importByVa.has(targetVa)) {
      symbolComment = ctx.importByVa.get(targetVa);
    } else if (ctx.functionByVa.has(targetVa)) {
      symbolComment = ctx.functionByVa.get(targetVa);
    }
  }
  if (memRefVa !== undefined) {
    if (ctx.importByVa.has(memRefVa)) {
      symbolComment = ctx.importByVa.get(memRefVa);
    }
    const strHit = resolveStringAtVa(ctx, memRefVa);
    if (strHit) {
      stringPreview = strHit.indirect ? `ptr -> "${strHit.value}"` : `"${strHit.value}"`;
    }
  }

  return {
    va,
    fileOffset: offset,
    size,
    bytesHex: rawBytes.map((b) => b.toString(16).padStart(2, '0')).join(' '),
    rawBytes,
    patched,
    originalBytes: patched ? originalBytes : undefined,
    mnemonic,
    operands,
    flow,
    targetVa,
    symbolComment,
    stringPreview,
    functionHeader: ctx.functionByVa.get(va),
  };
}

/**
 * 15-byte O(1) backward instruction-boundary prefix voting so arbitrary 4 KiB page
 * offsets resynchronize cleanly onto crossing multi-byte x86/x64 instructions.
 */
export function alignPageDecodeOffset(
  ctx: DecoderContext,
  sectionStartOffset: number,
  targetOffset: number,
  targetVa: number
): { alignedOffset: number; alignedVa: number } {
  if (targetOffset <= sectionStartOffset) {
    return { alignedOffset: targetOffset, alignedVa: targetVa };
  }
  const lookback = Math.min(15, targetOffset - sectionStartOffset);
  const votes = new Map<number, number>();

  for (let back = lookback; back >= 1; back--) {
    let curOff = targetOffset - back;
    let curVa = targetVa - back;
    let steps = 0;
    let validScore = 0;
    while (curOff < targetOffset && steps < 16) {
      const insn = decodeSingleInstruction(ctx, curOff, curVa);
      if (insn.mnemonic !== 'db') validScore += 2;
      curOff += insn.size;
      curVa += insn.size;
      steps++;
    }
    if (curOff >= targetOffset && curOff <= targetOffset + 14) {
      votes.set(curOff, (votes.get(curOff) ?? 0) + validScore + 1);
    }
  }

  let bestOff = targetOffset;
  let bestScore = -1;
  for (const [candOff, score] of votes.entries()) {
    if (score > bestScore) {
      bestScore = score;
      bestOff = candOff;
    }
  }
  return {
    alignedOffset: bestOff,
    alignedVa: targetVa + (bestOff - targetOffset),
  };
}

function peekTargetBlockStrings(ctx: DecoderContext, targetVa: number): string | undefined {
  const off = vaToFileOffset(ctx.meta.sections, targetVa);
  if (off < 0 || off >= ctx.bytes.length) return undefined;
  const found: string[] = [];
  let curOff = off;
  let curVa = targetVa;
  for (let step = 0; step < 10 && curOff < ctx.bytes.length; step++) {
    const insn = decodeSingleInstruction(ctx, curOff, curVa);
    if (insn.stringPreview && !found.includes(insn.stringPreview)) {
      found.push(insn.stringPreview);
      if (found.length >= 2) break;
    }
    if (insn.flow === 'ret' || insn.flow === 'jmp') break;
    curOff += insn.size;
    curVa += insn.size;
  }
  return found.length > 0 ? found.join(', ') : undefined;
}

/**
 * Decode a linear slice of instructions and annotate intra-block call-argument strings (`args: "..."`)
 * plus bounded callee/branch-target string previews (`callee -> "..."`, `branch -> "..."`).
 */
export function decodeInstructionRange(
  ctx: DecoderContext,
  startOffset: number,
  startVa: number,
  byteLength: number,
  maxInstructions = 2048
): DecodedInstruction[] {
  const list: DecodedInstruction[] = [];
  const endOffset = Math.min(ctx.bytes.length, startOffset + byteLength);
  let curOff = startOffset;
  let curVa = startVa;
  let recentBlockStrings: string[] = [];

  while (curOff < endOffset && list.length < maxInstructions) {
    const insn = decodeSingleInstruction(ctx, curOff, curVa);

    if (insn.functionHeader) {
      recentBlockStrings = [];
    }
    if (insn.stringPreview) {
      if (!recentBlockStrings.includes(insn.stringPreview)) {
        recentBlockStrings.push(insn.stringPreview);
        if (recentBlockStrings.length > 3) recentBlockStrings.shift();
      }
    }

    if (insn.flow === 'call') {
      if (recentBlockStrings.length > 0 && !insn.stringPreview) {
        insn.stringPreview = `args: ${recentBlockStrings.join(', ')}`;
      }
      if (insn.targetVa !== undefined && !ctx.importByVa.has(insn.targetVa)) {
        const calleeStr = peekTargetBlockStrings(ctx, insn.targetVa);
        if (calleeStr) {
          insn.calleePreview = `callee -> ${calleeStr}`;
        }
      }
      recentBlockStrings = [];
    } else if ((insn.flow === 'jcc' || insn.flow === 'jmp') && insn.targetVa !== undefined) {
      const branchStr = peekTargetBlockStrings(ctx, insn.targetVa);
      if (branchStr) {
        insn.calleePreview = `branch -> ${branchStr}`;
      }
    } else if (insn.flow === 'ret') {
      recentBlockStrings = [];
    }

    list.push(insn);
    curOff += insn.size;
    curVa += insn.size;
  }

  return list;
}

/**
 * Lift a function at `functionVa` through the 3-stage SSA Micro-IR Lifter,
 * Data-Flow Optimizer, and Structured Python 3 / Guided Pseudo-C Decompiler.
 */
export function decompileFunction(ctx: DecoderContext, functionVa: number): DecompileResult {
  return liftAndDecompileFunctionImpl(ctx, functionVa);
}

