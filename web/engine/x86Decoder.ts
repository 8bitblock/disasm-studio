import {
  ArchMode,
  DecodedInstruction,
  MnemonicCategory,
  OperandToken,
  TokenKind,
} from '../types';

const GPR64 = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15'];
const GPR32 = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi', 'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d'];
const GPR16 = ['ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di', 'r8w', 'r9w', 'r10w', 'r11w', 'r12w', 'r13w', 'r14w', 'r15w'];
const GPR8 = ['al', 'cl', 'dl', 'bl', 'ah', 'ch', 'dh', 'bh'];
const GPR8_REX = ['al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil', 'r8b', 'r9b', 'r10b', 'r11b', 'r12b', 'r13b', 'r14b', 'r15b'];

const JCC_NAMES = [
  'jo', 'jno', 'jb', 'jae', 'je', 'jne', 'jbe', 'ja',
  'js', 'jns', 'jp', 'jnp', 'jl', 'jge', 'jle', 'jg',
];

function regName(idx: number, size: 8 | 16 | 32 | 64, hasRex: boolean): string {
  const i = idx & 15;
  if (size === 64) return GPR64[i];
  if (size === 32) return GPR32[i];
  if (size === 16) return GPR16[i];
  return hasRex ? GPR8_REX[i] : GPR8[i & 7];
}

function formatHexNum(n: number | bigint): string {
  const v = typeof n === 'bigint' ? n : BigInt(n >>> 0);
  const s = v.toString(16).toUpperCase();
  if (v <= 9n) return v.toString(10);
  return (/^[A-F]/.test(s) ? '0' + s : s) + 'h';
}

export function formatVa(va: bigint, arch: ArchMode = ArchMode.X64): string {
  const width = arch === ArchMode.X64 ? 16 : 8;
  return va.toString(16).toUpperCase().padStart(width, '0');
}

function readI8(bytes: Uint8Array, off: number): number {
  const v = bytes[off] ?? 0;
  return v & 0x80 ? v - 0x100 : v;
}

function readI32(bytes: Uint8Array, off: number): number {
  if (off + 4 > bytes.length) return 0;
  return (
    bytes[off] |
    (bytes[off + 1] << 8) |
    (bytes[off + 2] << 16) |
    (bytes[off + 3] << 24)
  );
}

function readU32(bytes: Uint8Array, off: number): number {
  return readI32(bytes, off) >>> 0;
}

interface ModRmDecoded {
  length: number;
  reg: number;
  tokens: OperandToken[];
  ripTargetVa?: bigint;
}

function decodeModRm(
  bytes: Uint8Array,
  modrmOff: number,
  nextInsnBaseVa: bigint,
  arch: ArchMode,
  rexR: number,
  rexX: number,
  rexB: number,
  hasRex: boolean,
  opSize: 8 | 16 | 32 | 64,
  ptrPrefix?: string
): ModRmDecoded {
  const modrm = bytes[modrmOff] ?? 0;
  const mod = (modrm >>> 6) & 3;
  const reg = ((modrm >>> 3) & 7) | (rexR << 3);
  const rmBase = (modrm & 7) | (rexB << 3);

  if (mod === 3) {
    return {
      length: 1,
      reg,
      tokens: [{ kind: TokenKind.Register, text: regName(rmBase, opSize, hasRex) }],
    };
  }

  const addrRegs = arch === ArchMode.X64 ? GPR64 : GPR32;
  const tokens: OperandToken[] = [];
  if (ptrPrefix) {
    tokens.push({ kind: TokenKind.Pointer, text: `${ptrPrefix} [` });
  } else {
    tokens.push({ kind: TokenKind.Pointer, text: '[' });
  }

  let cursor = modrmOff + 1;
  let ripTargetVa: bigint | undefined;

  if (mod === 0 && (modrm & 7) === 5) {
    const disp32 = readI32(bytes, cursor);
    cursor += 4;
    if (arch === ArchMode.X64) {
      const insnEndGuess = nextInsnBaseVa + BigInt(cursor - modrmOff);
      // Caller adjusts exact ripTargetVa once total instruction length is known; store disp32 via marker
      ripTargetVa = BigInt(disp32);
      tokens.push({ kind: TokenKind.Register, text: 'rip' });
      const sign = disp32 >= 0 ? ' + ' : ' − ';
      tokens.push({ kind: TokenKind.Pointer, text: sign });
      tokens.push({ kind: TokenKind.Immediate, text: formatHexNum(Math.abs(disp32)) });
    } else {
      tokens.push({ kind: TokenKind.Immediate, text: formatHexNum(disp32 >>> 0) });
    }
    tokens.push({ kind: TokenKind.Pointer, text: ']' });
    return { length: cursor - modrmOff, reg, tokens, ripTargetVa };
  }

  if ((modrm & 7) === 4) {
    const sib = bytes[cursor] ?? 0;
    cursor += 1;
    const scale = 1 << ((sib >>> 6) & 3);
    const index = ((sib >>> 3) & 7) | (rexX << 3);
    const base = (sib & 7) | (rexB << 3);

    let hasBase = true;
    if (mod === 0 && (sib & 7) === 5) {
      hasBase = false;
    } else {
      tokens.push({ kind: TokenKind.Register, text: addrRegs[base] });
    }

    if (index !== 4) {
      if (hasBase) tokens.push({ kind: TokenKind.Pointer, text: ' + ' });
      tokens.push({ kind: TokenKind.Register, text: addrRegs[index] });
      if (scale > 1) {
        tokens.push({ kind: TokenKind.Pointer, text: `*${scale}` });
      }
    }

    if (mod === 0 && (sib & 7) === 5) {
      const disp32 = readI32(bytes, cursor);
      cursor += 4;
      if (index !== 4) {
        tokens.push({ kind: TokenKind.Pointer, text: disp32 >= 0 ? ' + ' : ' − ' });
        tokens.push({ kind: TokenKind.Immediate, text: formatHexNum(Math.abs(disp32)) });
      } else {
        tokens.push({ kind: TokenKind.Immediate, text: formatHexNum(disp32 >>> 0) });
      }
    }
  } else {
    tokens.push({ kind: TokenKind.Register, text: addrRegs[rmBase] });
  }

  if (mod === 1) {
    const disp8 = readI8(bytes, cursor);
    cursor += 1;
    if (disp8 !== 0) {
      tokens.push({ kind: TokenKind.Pointer, text: disp8 >= 0 ? ' + ' : ' − ' });
      tokens.push({ kind: TokenKind.Immediate, text: formatHexNum(Math.abs(disp8)) });
    }
  } else if (mod === 2) {
    const disp32 = readI32(bytes, cursor);
    cursor += 4;
    if (disp32 !== 0) {
      tokens.push({ kind: TokenKind.Pointer, text: disp32 >= 0 ? ' + ' : ' − ' });
      tokens.push({ kind: TokenKind.Immediate, text: formatHexNum(Math.abs(disp32)) });
    }
  }

  tokens.push({ kind: TokenKind.Pointer, text: ']' });
  return { length: cursor - modrmOff, reg, tokens };
}

export interface DecodeContext {
  arch: ArchMode;
  symbolAtVa?: (va: bigint) => string | undefined;
  stringAtVa?: (va: bigint) => string | undefined;
  importAtVa?: (va: bigint) => string | undefined;
}

export function decodeInstructionAt(
  bytes: Uint8Array,
  offset: number,
  va: bigint,
  sectionName: string,
  ctx: DecodeContext
): DecodedInstruction {
  const maxAvail = Math.min(15, bytes.length - offset);
  let pos = offset;
  let op66 = false;
  let hasRex = false;
  let rexW = 0;
  let rexR = 0;
  let rexX = 0;
  let rexB = 0;

  let segGs = false;

  while (pos - offset < 4 && pos < bytes.length) {
    const b = bytes[pos];
    if (b === 0x66) {
      op66 = true;
      pos++;
    } else if (b === 0x65) {
      segGs = true;
      pos++;
    } else if (b === 0xf2 || b === 0xf3 || b === 0xf0) {
      pos++;
    } else if (ctx.arch === ArchMode.X64 && b >= 0x40 && b <= 0x4f) {
      hasRex = true;
      rexW = (b >>> 3) & 1;
      rexR = (b >>> 2) & 1;
      rexX = (b >>> 1) & 1;
      rexB = b & 1;
      pos++;
    } else {
      break;
    }
  }

  const defaultOpSize: 16 | 32 | 64 = rexW ? 64 : op66 ? 16 : 32;
  const stackOpSize: 32 | 64 = ctx.arch === ArchMode.X64 ? 64 : 32;

  let mnemonic = 'db';
  let category = MnemonicCategory.Other;
  let tokens: OperandToken[] = [];
  let branchTargetVa: bigint | undefined;
  let callTargetVa: bigint | undefined;
  let isConditionalBranch = false;
  let conditionCode: string | undefined;
  let autoComment: string | undefined;
  let explanation = 'Raw byte directive.';

  const op = bytes[pos] ?? 0;
  pos++;

  const finishRip = (rm: ModRmDecoded, totalEndPos: number): bigint | undefined => {
    if (rm.ripTargetVa === undefined) return undefined;
    const exactVa = va + BigInt(totalEndPos - offset) + rm.ripTargetVa;
    return exactVa;
  };

  if (op === 0x90 && !hasRex) {
    mnemonic = 'nop';
    category = MnemonicCategory.Stack;
    explanation = 'No operation (alignment padding).';
  } else if (op === 0xcc) {
    mnemonic = 'int3';
    category = MnemonicCategory.Return;
    explanation = 'Software breakpoint trap (0xCC).';
  } else if (op === 0xc3) {
    mnemonic = 'ret';
    category = MnemonicCategory.Return;
    explanation = 'Pops return address from RSP and returns to caller.';
  } else if (op === 0xc2 && pos + 2 <= offset + maxAvail) {
    const imm16 = bytes[pos] | (bytes[pos + 1] << 8);
    pos += 2;
    mnemonic = 'ret';
    category = MnemonicCategory.Return;
    tokens = [{ kind: TokenKind.Immediate, text: formatHexNum(imm16) }];
    explanation = `Returns to caller and pops ${imm16} stack bytes.`;
  } else if (op === 0xc9) {
    mnemonic = 'leave';
    category = MnemonicCategory.Stack;
    explanation = 'Restores RSP from RBP and pops saved RBP.';
  } else if (op >= 0x50 && op <= 0x57) {
    const r = (op - 0x50) | (rexB << 3);
    mnemonic = 'push';
    category = MnemonicCategory.Stack;
    const rn = regName(r, stackOpSize, hasRex);
    tokens = [{ kind: TokenKind.Register, text: rn }];
    explanation = `Pushes ${rn.toUpperCase()} onto the stack.`;
  } else if (op >= 0x58 && op <= 0x5f) {
    const r = (op - 0x58) | (rexB << 3);
    mnemonic = 'pop';
    category = MnemonicCategory.Stack;
    const rn = regName(r, stackOpSize, hasRex);
    tokens = [{ kind: TokenKind.Register, text: rn }];
    explanation = `Pops top of stack into ${rn.toUpperCase()}.`;
  } else if (op >= 0xb8 && op <= 0xbf) {
    const r = (op - 0xb8) | (rexB << 3);
    mnemonic = 'mov';
    category = MnemonicCategory.Mov;
    const rn = regName(r, defaultOpSize, hasRex);
    if (rexW && pos + 8 <= offset + maxAvail) {
      let imm64 = 0n;
      for (let k = 0; k < 8; k++) imm64 |= BigInt(bytes[pos + k]) << BigInt(k * 8);
      pos += 8;
      tokens = [
        { kind: TokenKind.Register, text: rn },
        { kind: TokenKind.Plain, text: ', ' },
        { kind: TokenKind.Immediate, text: formatHexNum(imm64) },
      ];
      explanation = `Loads 64-bit constant ${formatHexNum(imm64)} into ${rn.toUpperCase()}.`;
    } else if (pos + 4 <= offset + maxAvail) {
      const imm32 = readU32(bytes, pos);
      pos += 4;
      tokens = [
        { kind: TokenKind.Register, text: rn },
        { kind: TokenKind.Plain, text: ', ' },
        { kind: TokenKind.Immediate, text: formatHexNum(imm32) },
      ];
      explanation = `Loads immediate ${formatHexNum(imm32)} into ${rn.toUpperCase()}.`;
    }
  } else if ((op === 0x89 || op === 0x8b || op === 0x88 || op === 0x8a || op === 0x8d) && pos < offset + maxAvail) {
    const isByte = op === 0x88 || op === 0x8a;
    const sz: 8 | 16 | 32 | 64 = isByte ? 8 : defaultOpSize;
    const rm = decodeModRm(bytes, pos, va, ctx.arch, rexR, rexX, rexB, hasRex, sz, segGs ? 'gs:' : undefined);
    pos += rm.length;
    const rText = regName(rm.reg, sz, hasRex);
    mnemonic = op === 0x8d ? 'lea' : 'mov';
    category = MnemonicCategory.Mov;
    if (op === 0x89 || op === 0x88) {
      tokens = [...rm.tokens, { kind: TokenKind.Plain, text: ', ' }, { kind: TokenKind.Register, text: rText }];
      explanation = `Copies ${rText.toUpperCase()} into destination operand.`;
    } else {
      tokens = [{ kind: TokenKind.Register, text: rText }, { kind: TokenKind.Plain, text: ', ' }, ...rm.tokens];
      const ripVa = finishRip(rm, pos);
      if (segGs && rm.tokens.some((t) => t.text === '60h')) {
        autoComment = 'TEB->ProcessEnvironmentBlock (PEB)';
        explanation = `Reads 64-bit PEB pointer from gs:[60h] into ${rText.toUpperCase()} (often used to inspect PEB.BeingDebugged / NtGlobalFlag).`;
      } else if (ripVa !== undefined) {
        const str = ctx.stringAtVa?.(ripVa);
        const sym = ctx.symbolAtVa?.(ripVa);
        if (str !== undefined) {
          autoComment = `"${str}"`;
          explanation = `Computes address of string "${str}" into ${rText.toUpperCase()}.`;
        } else if (sym) {
          autoComment = sym;
          explanation = `Loads address/value from ${sym} into ${rText.toUpperCase()}.`;
        } else {
          autoComment = `0x${formatVa(ripVa, ctx.arch)}`;
          explanation = `Computes RIP-relative address 0x${formatVa(ripVa, ctx.arch)} into ${rText.toUpperCase()}.`;
        }
      } else {
        explanation = op === 0x8d
          ? `Computes effective address into ${rText.toUpperCase()}.`
          : `Loads source operand into ${rText.toUpperCase()}.`;
      }
    }
  } else if (
    (op === 0x01 || op === 0x03 || op === 0x29 || op === 0x2b || op === 0x31 || op === 0x33 ||
     op === 0x21 || op === 0x23 || op === 0x09 || op === 0x0b || op === 0x39 || op === 0x3b ||
     op === 0x85 || op === 0x84) &&
    pos < offset + maxAvail
  ) {
    const isByte = op === 0x84;
    const sz: 8 | 16 | 32 | 64 = isByte ? 8 : defaultOpSize;
    const rm = decodeModRm(bytes, pos, va, ctx.arch, rexR, rexX, rexB, hasRex, sz);
    pos += rm.length;
    const rText = regName(rm.reg, sz, hasRex);
    const mapMn: Record<number, string> = {
      0x01: 'add', 0x03: 'add', 0x29: 'sub', 0x2b: 'sub',
      0x31: 'xor', 0x33: 'xor', 0x21: 'and', 0x23: 'and',
      0x09: 'or', 0x0b: 'or', 0x39: 'cmp', 0x3b: 'cmp',
      0x85: 'test', 0x84: 'test',
    };
    mnemonic = mapMn[op] || 'alu';
    category = MnemonicCategory.Math;
    const rmFirst = op === 0x01 || op === 0x29 || op === 0x31 || op === 0x21 || op === 0x09 || op === 0x39 || op === 0x85 || op === 0x84;
    if (rmFirst) {
      tokens = [...rm.tokens, { kind: TokenKind.Plain, text: ', ' }, { kind: TokenKind.Register, text: rText }];
    } else {
      tokens = [{ kind: TokenKind.Register, text: rText }, { kind: TokenKind.Plain, text: ', ' }, ...rm.tokens];
    }
    if (mnemonic === 'xor' && rm.tokens.length === 1 && rm.tokens[0].text === rText) {
      explanation = `Zeros ${rText.toUpperCase()} (and upper 32 bits if 32-bit GPR) and sets ZF=1.`;
    } else if (mnemonic === 'test' && rm.tokens.length === 1 && rm.tokens[0].text === rText) {
      explanation = `Tests whether ${rText.toUpperCase()} is zero; sets ZF=1 if zero, ZF=0 otherwise.`;
    } else {
      explanation = `Performs ${mnemonic.toUpperCase()} and updates CPU status flags (ZF/SF/CF/OF).`;
    }
  } else if (op === 0x35 && pos + 4 <= offset + maxAvail) {
    const imm32 = readU32(bytes, pos);
    pos += 4;
    mnemonic = 'xor';
    category = MnemonicCategory.Math;
    const acc = rexW ? 'rax' : 'eax';
    tokens = [
      { kind: TokenKind.Register, text: acc },
      { kind: TokenKind.Plain, text: ', ' },
      { kind: TokenKind.Immediate, text: formatHexNum(imm32) },
    ];
    explanation = `Bitwise XORs ${acc.toUpperCase()} with ${formatHexNum(imm32)}.`;
  } else if ((op === 0x83 || op === 0x81 || op === 0x80 || op === 0xc7 || op === 0xc6) && pos < offset + maxAvail) {
    const isByte = op === 0x80 || op === 0xc6;
    const sz: 8 | 16 | 32 | 64 = isByte ? 8 : defaultOpSize;
    const rm = decodeModRm(bytes, pos, va, ctx.arch, rexR, rexX, rexB, hasRex, sz);
    pos += rm.length;
    const subop = (bytes[pos - rm.length] >>> 3) & 7;
    const grp1 = ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp'];
    mnemonic = op === 0xc7 || op === 0xc6 ? 'mov' : grp1[subop];
    category = mnemonic === 'mov' ? MnemonicCategory.Mov : MnemonicCategory.Math;
    let immText = '0';
    if (op === 0x83 || op === 0x80 || op === 0xc6) {
      const imm8 = op === 0xc6 ? (bytes[pos] ?? 0) : readI8(bytes, pos);
      pos += 1;
      immText = imm8 < 0 ? `-${formatHexNum(Math.abs(imm8))}` : formatHexNum(imm8);
    } else {
      const imm32 = readU32(bytes, pos);
      pos += 4;
      immText = formatHexNum(imm32);
    }
    tokens = [...rm.tokens, { kind: TokenKind.Plain, text: ', ' }, { kind: TokenKind.Immediate, text: immText }];
    explanation = `${mnemonic.toUpperCase()} immediate ${immText} with operand.`;
  } else if (op === 0xe8 && pos + 4 <= offset + maxAvail) {
    const rel32 = readI32(bytes, pos);
    pos += 4;
    const targetVa = va + BigInt(pos - offset) + BigInt(rel32);
    mnemonic = 'call';
    category = MnemonicCategory.Call;
    callTargetVa = targetVa;
    const sym = ctx.symbolAtVa?.(targetVa) ?? `sub_${targetVa.toString(16)}`;
    tokens = [{ kind: TokenKind.Symbol, text: sym, targetVa }];
    explanation = `Pushes return address and calls ${sym} (0x${formatVa(targetVa, ctx.arch)}).`;
  } else if (op === 0xe9 && pos + 4 <= offset + maxAvail) {
    const rel32 = readI32(bytes, pos);
    pos += 4;
    const targetVa = va + BigInt(pos - offset) + BigInt(rel32);
    mnemonic = 'jmp';
    category = MnemonicCategory.Branch;
    branchTargetVa = targetVa;
    const sym = ctx.symbolAtVa?.(targetVa) ?? `loc_${targetVa.toString(16)}`;
    tokens = [{ kind: TokenKind.Target, text: sym, targetVa }];
    explanation = `Unconditional jump to ${sym} (0x${formatVa(targetVa, ctx.arch)}).`;
  } else if (op === 0xeb && pos + 1 <= offset + maxAvail) {
    const rel8 = readI8(bytes, pos);
    pos += 1;
    const targetVa = va + BigInt(pos - offset) + BigInt(rel8);
    mnemonic = 'jmp';
    category = MnemonicCategory.Branch;
    branchTargetVa = targetVa;
    const sym = ctx.symbolAtVa?.(targetVa) ?? `loc_${targetVa.toString(16)}`;
    tokens = [{ kind: TokenKind.Target, text: sym, targetVa }];
    explanation = `Unconditional short jump to ${sym}.`;
  } else if (op >= 0x70 && op <= 0x7f && pos + 1 <= offset + maxAvail) {
    const rel8 = readI8(bytes, pos);
    pos += 1;
    const targetVa = va + BigInt(pos - offset) + BigInt(rel8);
    const cc = op & 0x0f;
    mnemonic = JCC_NAMES[cc];
    category = MnemonicCategory.Branch;
    branchTargetVa = targetVa;
    isConditionalBranch = true;
    conditionCode = mnemonic;
    const sym = ctx.symbolAtVa?.(targetVa) ?? `loc_${targetVa.toString(16)}`;
    tokens = [{ kind: TokenKind.Target, text: sym, targetVa }];
    explanation = `Conditional branch (${mnemonic.toUpperCase()}) to ${sym} if condition holds.`;
  } else if (op === 0xff && pos < offset + maxAvail) {
    const sub = (bytes[pos] >>> 3) & 7;
    const rm = decodeModRm(bytes, pos, va, ctx.arch, rexR, rexX, rexB, hasRex, stackOpSize, 'qword ptr');
    pos += rm.length;
    const ripVa = finishRip(rm, pos);
    if (sub === 2 || sub === 4) {
      mnemonic = sub === 2 ? 'call' : 'jmp';
      category = sub === 2 ? MnemonicCategory.Call : MnemonicCategory.Branch;
      const imp = ripVa !== undefined ? ctx.importAtVa?.(ripVa) : undefined;
      if (imp) {
        autoComment = imp;
        tokens = [{ kind: TokenKind.Symbol, text: `[${imp}]`, targetVa: ripVa }];
        explanation = `${mnemonic.toUpperCase()} imported API ${imp} via IAT slot 0x${formatVa(ripVa!, ctx.arch)}.`;
      } else {
        tokens = rm.tokens;
        explanation = `Indirect ${mnemonic.toUpperCase()} through memory/register operand.`;
      }
    } else if (sub === 6) {
      mnemonic = 'push';
      category = MnemonicCategory.Stack;
      tokens = rm.tokens;
      explanation = 'Pushes memory/register operand onto stack.';
    } else {
      mnemonic = sub === 0 ? 'inc' : sub === 1 ? 'dec' : 'ff_op';
      category = MnemonicCategory.Math;
      tokens = rm.tokens;
      explanation = 'Unary group 5 instruction.';
    }
  } else if (op === 0x0f && pos < offset + maxAvail) {
    const op2 = bytes[pos] ?? 0;
    pos++;
    if (op2 === 0x05) {
      mnemonic = 'syscall';
      category = MnemonicCategory.Call;
      autoComment = 'direct kernel syscall (0F 05)';
      explanation = 'Direct kernel syscall transition (RAX = SSN), bypassing user-mode ntdll.dll hooks.';
    } else if (op2 === 0x31) {
      mnemonic = 'rdtsc';
      category = MnemonicCategory.Math;
      autoComment = 'CPU timestamp counter';
      explanation = 'Reads 64-bit timestamp counter into EDX:EAX (used to detect single-step debugger latency).';
    } else if (op2 === 0x0b) {
      mnemonic = 'ud2';
      category = MnemonicCategory.Return;
      explanation = 'Raises STATUS_ILLEGAL_INSTRUCTION trap (often used as an anti-tamper crash).';
    } else if (op2 === 0x1f && pos < offset + maxAvail) {
      const ptrLabel = op66 ? 'word ptr' : 'dword ptr';
      const rm = decodeModRm(bytes, pos, va, ctx.arch, rexR, rexX, rexB, hasRex, defaultOpSize, ptrLabel);
      pos += rm.length;
      mnemonic = 'nop';
      category = MnemonicCategory.Stack;
      tokens = rm.tokens;
      explanation = 'Multi-byte architectural NOP for loop/target alignment.';
    } else if (op2 >= 0x80 && op2 <= 0x8f && pos + 4 <= offset + maxAvail) {
      const rel32 = readI32(bytes, pos);
      pos += 4;
      const targetVa = va + BigInt(pos - offset) + BigInt(rel32);
      mnemonic = JCC_NAMES[op2 - 0x80];
      category = MnemonicCategory.Branch;
      branchTargetVa = targetVa;
      isConditionalBranch = true;
      conditionCode = mnemonic;
      const sym = ctx.symbolAtVa?.(targetVa) ?? `loc_${targetVa.toString(16)}`;
      tokens = [{ kind: TokenKind.Target, text: sym, targetVa }];
      explanation = `Near conditional branch (${mnemonic.toUpperCase()}) to ${sym}.`;
    } else if ((op2 === 0xb6 || op2 === 0xb7 || op2 === 0xbe || op2 === 0xbf) && pos < offset + maxAvail) {
      const srcSz: 8 | 16 = op2 === 0xb6 || op2 === 0xbe ? 8 : 16;
      const ptrLabel = srcSz === 8 ? 'byte ptr' : 'word ptr';
      const rm = decodeModRm(bytes, pos, va, ctx.arch, rexR, rexX, rexB, hasRex, srcSz, ptrLabel);
      pos += rm.length;
      const dstReg = regName(rm.reg, defaultOpSize, hasRex);
      mnemonic = op2 === 0xb6 || op2 === 0xb7 ? 'movzx' : 'movsx';
      category = MnemonicCategory.Mov;
      tokens = [{ kind: TokenKind.Register, text: dstReg }, { kind: TokenKind.Plain, text: ', ' }, ...rm.tokens];
      explanation = `${mnemonic === 'movzx' ? 'Zero' : 'Sign'}-extends ${srcSz}-bit source into ${dstReg.toUpperCase()}.`;
    } else if (op2 === 0xaf && pos < offset + maxAvail) {
      const rm = decodeModRm(bytes, pos, va, ctx.arch, rexR, rexX, rexB, hasRex, defaultOpSize);
      pos += rm.length;
      const dstReg = regName(rm.reg, defaultOpSize, hasRex);
      mnemonic = 'imul';
      category = MnemonicCategory.Math;
      tokens = [{ kind: TokenKind.Register, text: dstReg }, { kind: TokenKind.Plain, text: ', ' }, ...rm.tokens];
      explanation = `Signed multiply into ${dstReg.toUpperCase()}.`;
    } else {
      tokens = [{ kind: TokenKind.Immediate, text: formatHexNum(op2) }];
    }
  } else {
    // Fallback 1-byte directive
    pos = offset + 1;
    mnemonic = 'db';
    category = MnemonicCategory.Other;
    tokens = [{ kind: TokenKind.Immediate, text: formatHexNum(bytes[offset] ?? 0) }];
  }

  const size = Math.max(1, pos - offset);
  const rawBytes: number[] = [];
  for (let i = 0; i < size; i++) {
    rawBytes.push(bytes[offset + i] ?? 0);
  }
  const bytesHex = rawBytes.map((b) => b.toString(16).toUpperCase().padStart(2, '0')).join(' ');
  const operandsText = tokens.map((t) => t.text).join('');

  return {
    index: 0,
    va,
    fileOffset: offset,
    size,
    bytesHex,
    rawBytes,
    mnemonic,
    category,
    tokens,
    operandsText,
    branchTargetVa,
    callTargetVa,
    isConditionalBranch,
    conditionCode,
    autoComment,
    explanation,
    sectionName,
  };
}
