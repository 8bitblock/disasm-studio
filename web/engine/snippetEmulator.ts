import type {
  SnippetApiCallRecord,
  SnippetEmulationRequest,
  SnippetEmulationResult,
  SnippetRegDelta,
  SnippetRegisterState,
  SnippetStackWord,
  SnippetStepTrace,
} from '../types';
import { vaToFileOffset } from './binaryParser';
import { decodeSingleInstruction, type DecoderContext } from './x86Decoder';

const STACK_INITIAL_RSP = 0x00007ffef000;
const STACK_INITIAL_RBP = 0x00007ffef040;
const SENTINEL_RETURN_VA = 0x00007fff0000;
const SCRATCH_HEAP_BASE = 0x000020000000;

type RegKey = 'rip' | 'rsp' | 'rbp' | 'rax' | 'rbx' | 'rcx' | 'rdx' | 'rsi' | 'rdi' | 'r8' | 'r9';

interface RegBinding {
  key: RegKey;
  widthBits: 8 | 32 | 64;
}

const REG_ALIAS: Record<string, RegBinding> = {
  rip: { key: 'rip', widthBits: 64 },
  eip: { key: 'rip', widthBits: 32 },
  rsp: { key: 'rsp', widthBits: 64 },
  esp: { key: 'rsp', widthBits: 32 },
  spl: { key: 'rsp', widthBits: 8 },
  rbp: { key: 'rbp', widthBits: 64 },
  ebp: { key: 'rbp', widthBits: 32 },
  bpl: { key: 'rbp', widthBits: 8 },
  rax: { key: 'rax', widthBits: 64 },
  eax: { key: 'rax', widthBits: 32 },
  al: { key: 'rax', widthBits: 8 },
  rbx: { key: 'rbx', widthBits: 64 },
  ebx: { key: 'rbx', widthBits: 32 },
  bl: { key: 'rbx', widthBits: 8 },
  rcx: { key: 'rcx', widthBits: 64 },
  ecx: { key: 'rcx', widthBits: 32 },
  cl: { key: 'rcx', widthBits: 8 },
  rdx: { key: 'rdx', widthBits: 64 },
  edx: { key: 'rdx', widthBits: 32 },
  dl: { key: 'rdx', widthBits: 8 },
  rsi: { key: 'rsi', widthBits: 64 },
  esi: { key: 'rsi', widthBits: 32 },
  sil: { key: 'rsi', widthBits: 8 },
  rdi: { key: 'rdi', widthBits: 64 },
  edi: { key: 'rdi', widthBits: 32 },
  dil: { key: 'rdi', widthBits: 8 },
  r8: { key: 'r8', widthBits: 64 },
  r8d: { key: 'r8', widthBits: 32 },
  r8b: { key: 'r8', widthBits: 8 },
  r9: { key: 'r9', widthBits: 64 },
  r9d: { key: 'r9', widthBits: 32 },
  r9b: { key: 'r9', widthBits: 8 },
};

const TRACKED_REGS: RegKey[] = ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'rsp', 'rbp'];

function toHex(val: number): string {
  if (val < 0) {
    return `0x${(BigInt(val) & 0xffffffffffffffffn).toString(16)}`;
  }
  return `0x${Math.trunc(val).toString(16)}`;
}

function splitOperands(operands: string): string[] {
  if (!operands.trim()) return [];
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (let i = 0; i < operands.length; i++) {
    const ch = operands[i];
    if (ch === '[') depth++;
    else if (ch === ']') depth = Math.max(0, depth - 1);
    if (ch === ',' && depth === 0) {
      out.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function parseImmediate(token: string): number | null {
  const clean = token.trim().toLowerCase();
  if (/^-0x[0-9a-f]+$/.test(clean)) {
    return -parseInt(clean.slice(3), 16);
  }
  if (/^0x[0-9a-f]+$/.test(clean)) {
    return parseInt(clean.slice(2), 16);
  }
  if (/^-?\d+$/.test(clean)) {
    return parseInt(clean, 10);
  }
  return null;
}

class SandboxedMemory {
  private readonly cowBytes = new Map<number, number>();
  private nextHeapVa = SCRATCH_HEAP_BASE;

  constructor(private readonly ctx: DecoderContext) {}

  readByte(va: number): number {
    const addr = Math.trunc(va);
    const cow = this.cowBytes.get(addr);
    if (cow !== undefined) return cow;
    const fileOff = vaToFileOffset(this.ctx.meta.sections, addr);
    if (fileOff >= 0 && fileOff < this.ctx.bytes.length) {
      return this.ctx.bytes[fileOff];
    }
    return 0;
  }

  writeByte(va: number, byteVal: number): void {
    this.cowBytes.set(Math.trunc(va), byteVal & 0xff);
  }

  readUint(va: number, byteWidth: 1 | 2 | 4 | 8): number {
    const base = Math.trunc(va);
    if (byteWidth === 1) return this.readByte(base);
    if (byteWidth === 2) {
      return this.readByte(base) | (this.readByte(base + 1) << 8);
    }
    const lo =
      (this.readByte(base) |
        (this.readByte(base + 1) << 8) |
        (this.readByte(base + 2) << 16) |
        (this.readByte(base + 3) << 24)) >>>
      0;
    if (byteWidth === 4) return lo;
    const hi =
      (this.readByte(base + 4) |
        (this.readByte(base + 5) << 8) |
        (this.readByte(base + 6) << 16) |
        (this.readByte(base + 7) << 24)) >>>
      0;
    return hi * 0x100000000 + lo;
  }

  writeUint(va: number, byteWidth: 1 | 2 | 4 | 8, value: number): void {
    const base = Math.trunc(va);
    const big = BigInt(Math.trunc(value)) & 0xffffffffffffffffn;
    for (let i = 0; i < byteWidth; i++) {
      this.writeByte(base + i, Number((big >> BigInt(i * 8)) & 0xffn));
    }
  }

  allocAsciiString(text: string): number {
    const startVa = this.nextHeapVa;
    const encoded = new TextEncoder().encode(text);
    for (let i = 0; i < encoded.length; i++) {
      this.writeByte(startVa + i, encoded[i]);
    }
    this.writeByte(startVa + encoded.length, 0);
    this.nextHeapVa = (startVa + encoded.length + 16) & ~0xf;
    return startVa;
  }

  readCStringPreview(va: number, maxLen = 64): string | null {
    if (va <= 0x1000) return null;
    let out = '';
    for (let i = 0; i < maxLen; i++) {
      const b = this.readByte(va + i);
      if (b === 0) {
        return out.length >= 1 ? out : null;
      }
      if (b >= 0x20 && b <= 0x7e) {
        out += String.fromCharCode(b);
      } else {
        return null;
      }
    }
    return out.length >= 2 ? `${out}...` : null;
  }
}

function evalConditionCode(cc: string, regs: SnippetRegisterState): boolean {
  switch (cc.toLowerCase()) {
    case 'e':
    case 'z':
      return regs.zf;
    case 'ne':
    case 'nz':
      return !regs.zf;
    case 'b':
    case 'c':
    case 'nae':
      return regs.cf;
    case 'ae':
    case 'nb':
    case 'nc':
      return !regs.cf;
    case 'be':
    case 'na':
      return regs.cf || regs.zf;
    case 'a':
    case 'nbe':
      return !regs.cf && !regs.zf;
    case 's':
      return regs.sf;
    case 'ns':
      return !regs.sf;
    case 'l':
    case 'nge':
      return regs.sf !== regs.of;
    case 'ge':
    case 'nl':
      return regs.sf === regs.of;
    case 'le':
    case 'ng':
      return regs.zf || regs.sf !== regs.of;
    case 'g':
    case 'nle':
      return !regs.zf && regs.sf === regs.of;
    case 'o':
      return regs.of;
    case 'no':
      return !regs.of;
    default:
      return !regs.zf;
  }
}

function updateFlagsSub(a: number, b: number, widthBits: 8 | 32 | 64, regs: SnippetRegisterState): number {
  const mask = widthBits === 8 ? 0xff : 0xffffffff;
  if (widthBits <= 32) {
    const ua = (a & mask) >>> 0;
    const ub = (b & mask) >>> 0;
    const ures = ((ua - ub) & mask) >>> 0;
    const signBit = widthBits === 8 ? 0x80 : 0x80000000;
    regs.zf = ures === 0;
    regs.cf = ua < ub;
    regs.sf = (ures & signBit) !== 0;
    const sa = (ua & signBit) !== 0;
    const sb = (ub & signBit) !== 0;
    regs.of = sa !== sb && regs.sf !== sa;
    return ures >>> 0;
  }
  const diff = Math.trunc(a) - Math.trunc(b);
  regs.zf = diff === 0;
  regs.cf = Math.trunc(a) < Math.trunc(b);
  regs.sf = diff < 0;
  regs.of = false;
  return diff;
}

function updateFlagsLogic(val: number, widthBits: 8 | 32 | 64, regs: SnippetRegisterState): void {
  if (widthBits === 8) {
    const v = val & 0xff;
    regs.zf = v === 0;
    regs.sf = (v & 0x80) !== 0;
  } else if (widthBits === 32) {
    const v = val >>> 0;
    regs.zf = v === 0;
    regs.sf = (v & 0x80000000) !== 0;
  } else {
    regs.zf = Math.trunc(val) === 0;
    regs.sf = Math.trunc(val) < 0;
  }
  regs.cf = false;
  regs.of = false;
}

function formatFlags(regs: SnippetRegisterState): string {
  return `ZF=${regs.zf ? 1 : 0} CF=${regs.cf ? 1 : 0} SF=${regs.sf ? 1 : 0} OF=${regs.of ? 1 : 0}`;
}

function cloneRegs(r: SnippetRegisterState): SnippetRegisterState {
  return { ...r };
}

/**
 * Deterministic, bounded x86/x64 sandboxed snippet emulator executing directly against
 * the active binary image (honoring in-memory byte patches, prerequisite literal edits,
 * seeded register values, scratch-heap string arguments, and stubbed IAT calls).
 */
export function emulateBinarySnippet(
  ctx: DecoderContext,
  req: SnippetEmulationRequest
): SnippetEmulationResult {
  const ptrWidth: 4 | 8 = ctx.meta.arch === 'x64' ? 8 : 4;
  const mem = new SandboxedMemory(ctx);
  const maxSteps = Math.min(512, Math.max(1, Math.floor(req.maxSteps || 64)));

  const regs: SnippetRegisterState = {
    rip: req.startVa,
    rsp: STACK_INITIAL_RSP,
    rbp: STACK_INITIAL_RBP,
    rax: 0,
    rbx: 0,
    rcx: 0x00001000,
    rdx: 0x00002000,
    rsi: 0,
    rdi: 0,
    r8: 0,
    r9: 0,
    zf: false,
    cf: false,
    sf: false,
    of: false,
    ...req.initialRegisters,
  };
  regs.rip = req.startVa;

  // Push sentinel return address at initial RSP so top-level `ret` finishes cleanly
  mem.writeUint(regs.rsp, ptrWidth, SENTINEL_RETURN_VA);

  const injectedStrings: Array<{ register: string; address: number; value: string }> = [];
  if (req.stringInjections) {
    for (const inj of req.stringInjections) {
      if (!inj.value || !inj.register) continue;
      const heapVa = mem.allocAsciiString(inj.value);
      regs[inj.register] = heapVa;
      injectedStrings.push({
        register: inj.register.toUpperCase(),
        address: heapVa,
        value: inj.value,
      });
    }
  }

  const initialRegisters = cloneRegs(regs);
  const trace: SnippetStepTrace[] = [];
  const apiCalls: SnippetApiCallRecord[] = [];

  const getRegValue = (binding: RegBinding): number => {
    const raw = regs[binding.key];
    if (binding.widthBits === 8) return raw & 0xff;
    if (binding.widthBits === 32) return raw >>> 0;
    return raw;
  };

  const setRegValue = (binding: RegBinding, val: number): void => {
    if (binding.widthBits === 8) {
      const prev = regs[binding.key];
      regs[binding.key] = (Math.trunc(prev) - (prev & 0xff)) + (val & 0xff);
    } else if (binding.widthBits === 32) {
      // x64 32-bit GPR writes zero-extend to 64 bits
      regs[binding.key] = val >>> 0;
    } else {
      regs[binding.key] = Math.trunc(val);
    }
  };

  const evalEffectiveAddress = (exprText: string, nextRip: number): number | null => {
    const clean = exprText
      .replace(/^(byte|word|dword|qword)\s+ptr\s+/i, '')
      .trim();
    if (!clean.startsWith('[') || !clean.endsWith(']')) return null;
    const inner = clean.slice(1, -1).trim();

    // Tokenize terms like `rip + 0x101c`, `rbp - 0x18`, `rsp + 0x10`, `rcx + rdx*4 + 0x8`
    const normalized = inner.replace(/\s*-\s*/g, ' + -');
    const parts = normalized.split('+').map((p) => p.trim()).filter(Boolean);
    let total = 0;

    for (const part of parts) {
      const imm = parseImmediate(part);
      if (imm !== null) {
        total += imm;
        continue;
      }
      const scaleMatch = /^([a-z0-9]+)\*(\d+)$/i.exec(part);
      if (scaleMatch) {
        const alias = REG_ALIAS[scaleMatch[1].toLowerCase()];
        const scale = parseInt(scaleMatch[2], 10);
        if (alias) {
          const rv = alias.key === 'rip' ? nextRip : getRegValue(alias);
          total += rv * scale;
          continue;
        }
      }
      const alias = REG_ALIAS[part.toLowerCase()];
      if (alias) {
        total += alias.key === 'rip' ? nextRip : getRegValue(alias);
        continue;
      }
      return null;
    }
    return total;
  };

  const inferMemByteWidth = (operandText: string, fallback: 1 | 2 | 4 | 8 = ptrWidth): 1 | 2 | 4 | 8 => {
    const lower = operandText.trim().toLowerCase();
    if (lower.startsWith('byte ptr')) return 1;
    if (lower.startsWith('word ptr')) return 2;
    if (lower.startsWith('dword ptr')) return 4;
    if (lower.startsWith('qword ptr')) return 8;
    return fallback;
  };

  const readOperand = (
    operandText: string,
    nextRip: number,
    defaultByteWidth: 1 | 2 | 4 | 8 = ptrWidth
  ): { value: number; widthBits: 8 | 32 | 64; memNote?: string } => {
    const alias = REG_ALIAS[operandText.trim().toLowerCase()];
    if (alias) {
      return { value: getRegValue(alias), widthBits: alias.widthBits };
    }
    const imm = parseImmediate(operandText);
    if (imm !== null) {
      return { value: imm, widthBits: defaultByteWidth === 1 ? 8 : defaultByteWidth === 4 ? 32 : 64 };
    }
    const ea = evalEffectiveAddress(operandText, nextRip);
    if (ea !== null) {
      const bw = inferMemByteWidth(operandText, defaultByteWidth);
      const val = mem.readUint(ea, bw);
      const strPreview = mem.readCStringPreview(ea, 32);
      const note = strPreview
        ? `read [${toHex(ea)}] = ${toHex(val)} ("${strPreview}")`
        : `read [${toHex(ea)}] = ${toHex(val)}`;
      return {
        value: val,
        widthBits: bw === 1 ? 8 : bw <= 4 ? 32 : 64,
        memNote: note,
      };
    }
    return { value: 0, widthBits: 64 };
  };

  const writeOperand = (
    operandText: string,
    value: number,
    nextRip: number,
    defaultByteWidth: 1 | 2 | 4 | 8 = ptrWidth
  ): string | undefined => {
    const alias = REG_ALIAS[operandText.trim().toLowerCase()];
    if (alias) {
      setRegValue(alias, value);
      return undefined;
    }
    const ea = evalEffectiveAddress(operandText, nextRip);
    if (ea !== null) {
      const bw = inferMemByteWidth(operandText, defaultByteWidth);
      mem.writeUint(ea, bw, value);
      return `write [${toHex(ea)}] <- ${toHex(value)}`;
    }
    return undefined;
  };

  let stopReason: SnippetEmulationResult['stopReason'] = 'step_budget_reached';

  for (let step = 1; step <= maxSteps; step++) {
    const curVa = regs.rip;
    if (curVa === SENTINEL_RETURN_VA) {
      stopReason = 'returned';
      break;
    }
    if (req.stopVa !== undefined && step > 1 && curVa === req.stopVa) {
      stopReason = 'reached_stop_va';
      break;
    }

    const fileOff = vaToFileOffset(ctx.meta.sections, curVa);
    if (fileOff < 0 || fileOff >= ctx.bytes.length) {
      stopReason = 'unmapped_exec';
      break;
    }

    const insn = decodeSingleInstruction(ctx, fileOff, curVa);
    const nextSequentialRip = curVa + insn.size;
    const beforeSnap = cloneRegs(regs);
    let memoryNote: string | undefined;
    let branchOutcome: SnippetStepTrace['branchOutcome'];

    const ops = splitOperands(insn.operands);
    const mnem = insn.mnemonic.toLowerCase();

    if (mnem === 'nop') {
      regs.rip = nextSequentialRip;
    } else if (mnem === 'int3' || mnem === 'db') {
      stopReason = 'trap';
      trace.push({
        step,
        va: curVa,
        bytesHex: insn.bytesHex,
        instructionText: `${insn.mnemonic} ${insn.operands}`.trim(),
        patched: insn.patched,
        regDeltas: [],
        flagsSummary: formatFlags(regs),
        memoryNote: 'Trap / non-executable byte encountered',
      });
      break;
    } else if (mnem === 'push' && ops.length === 1) {
      const src = readOperand(ops[0], nextSequentialRip, ptrWidth);
      regs.rsp -= ptrWidth;
      mem.writeUint(regs.rsp, ptrWidth, src.value);
      memoryNote = `push [${toHex(regs.rsp)}] <- ${toHex(src.value)}`;
      regs.rip = nextSequentialRip;
    } else if (mnem === 'pop' && ops.length === 1) {
      const val = mem.readUint(regs.rsp, ptrWidth);
      const popAddr = regs.rsp;
      regs.rsp += ptrWidth;
      writeOperand(ops[0], val, nextSequentialRip, ptrWidth);
      memoryNote = `pop ${ops[0]} <- [${toHex(popAddr)}] (${toHex(val)})`;
      regs.rip = nextSequentialRip;
    } else if (mnem === 'leave') {
      regs.rsp = regs.rbp;
      const savedRbp = mem.readUint(regs.rsp, ptrWidth);
      regs.rsp += ptrWidth;
      regs.rbp = savedRbp;
      memoryNote = `leave -> RBP=${toHex(regs.rbp)}, RSP=${toHex(regs.rsp)}`;
      regs.rip = nextSequentialRip;
    } else if (mnem === 'ret') {
      const retAddr = mem.readUint(regs.rsp, ptrWidth);
      const immPop = ops.length === 1 ? parseImmediate(ops[0]) ?? 0 : 0;
      regs.rsp += ptrWidth + immPop;
      regs.rip = retAddr;
      branchOutcome = 'ret';
      memoryNote = retAddr === SENTINEL_RETURN_VA ? 'return to caller (completed)' : `ret -> ${toHex(retAddr)}`;
    } else if (mnem === 'lea' && ops.length === 2) {
      const ea = evalEffectiveAddress(ops[1], nextSequentialRip);
      if (ea !== null) {
        writeOperand(ops[0], ea, nextSequentialRip, ptrWidth);
        const strPreview = mem.readCStringPreview(ea, 40);
        if (strPreview) {
          memoryNote = `${ops[0]} -> "${strPreview}" (${toHex(ea)})`;
        }
      }
      regs.rip = nextSequentialRip;
    } else if ((mnem === 'mov' || mnem === 'movzx' || mnem === 'movsx') && ops.length === 2) {
      const dstAlias = REG_ALIAS[ops[0].toLowerCase()];
      const srcDefaultBw: 1 | 2 | 4 | 8 =
        mnem === 'movzx' || mnem === 'movsx'
          ? 1
          : dstAlias
            ? dstAlias.widthBits === 8
              ? 1
              : dstAlias.widthBits === 32
                ? 4
                : 8
            : 4;
      const src = readOperand(ops[1], nextSequentialRip, srcDefaultBw);
      let val = src.value;
      if (mnem === 'movsx' && (val & 0x80) !== 0 && src.widthBits === 8) {
        val = val - 0x100;
      }
      const wNote = writeOperand(ops[0], val, nextSequentialRip, srcDefaultBw);
      memoryNote = wNote ?? src.memNote;
      regs.rip = nextSequentialRip;
    } else if (
      (mnem === 'add' || mnem === 'sub' || mnem === 'xor' || mnem === 'and' || mnem === 'or' || mnem === 'imul') &&
      ops.length === 2
    ) {
      const dstAlias = REG_ALIAS[ops[0].toLowerCase()];
      const bw: 1 | 2 | 4 | 8 = dstAlias
        ? dstAlias.widthBits === 8
          ? 1
          : dstAlias.widthBits === 32
            ? 4
            : 8
        : inferMemByteWidth(ops[0], 4);
      const lhs = readOperand(ops[0], nextSequentialRip, bw);
      const rhs = readOperand(ops[1], nextSequentialRip, bw);
      let res = lhs.value;
      if (mnem === 'add') {
        res = lhs.value + rhs.value;
        updateFlagsLogic(res, lhs.widthBits, regs);
      } else if (mnem === 'sub') {
        res = updateFlagsSub(lhs.value, rhs.value, lhs.widthBits, regs);
      } else if (mnem === 'xor') {
        res = dstAlias && ops[0].toLowerCase() === ops[1].toLowerCase() ? 0 : (lhs.value ^ rhs.value) >>> 0;
        updateFlagsLogic(res, lhs.widthBits, regs);
      } else if (mnem === 'and') {
        res = (lhs.value & rhs.value) >>> 0;
        updateFlagsLogic(res, lhs.widthBits, regs);
      } else if (mnem === 'or') {
        res = (lhs.value | rhs.value) >>> 0;
        updateFlagsLogic(res, lhs.widthBits, regs);
      } else if (mnem === 'imul') {
        res = Math.imul(lhs.value | 0, rhs.value | 0) >>> 0;
        updateFlagsLogic(res, lhs.widthBits, regs);
      }
      const wNote = writeOperand(ops[0], res, nextSequentialRip, bw);
      memoryNote = wNote ?? rhs.memNote ?? lhs.memNote;
      regs.rip = nextSequentialRip;
    } else if (mnem === 'imul' && ops.length === 3) {
      const dstAlias = REG_ALIAS[ops[0].toLowerCase()];
      const bw: 1 | 2 | 4 | 8 = dstAlias && dstAlias.widthBits === 64 ? 8 : 4;
      const src = readOperand(ops[1], nextSequentialRip, bw);
      const imm = readOperand(ops[2], nextSequentialRip, bw);
      const prod = Math.imul(src.value | 0, imm.value | 0) >>> 0;
      updateFlagsLogic(prod, src.widthBits, regs);
      memoryNote = writeOperand(ops[0], prod, nextSequentialRip, bw);
      regs.rip = nextSequentialRip;
    } else if ((mnem === 'inc' || mnem === 'dec' || mnem === 'neg' || mnem === 'not') && ops.length === 1) {
      const cur = readOperand(ops[0], nextSequentialRip, ptrWidth);
      let res = cur.value;
      if (mnem === 'inc') res = cur.value + 1;
      else if (mnem === 'dec') res = cur.value - 1;
      else if (mnem === 'neg') res = -cur.value;
      else if (mnem === 'not') res = ~cur.value;
      updateFlagsLogic(res, cur.widthBits, regs);
      memoryNote = writeOperand(ops[0], res, nextSequentialRip, ptrWidth);
      regs.rip = nextSequentialRip;
    } else if ((mnem === 'shl' || mnem === 'sal' || mnem === 'shr' || mnem === 'sar') && ops.length === 2) {
      const cur = readOperand(ops[0], nextSequentialRip, 4);
      const amt = readOperand(ops[1], nextSequentialRip, 1).value & 31;
      let res = cur.value;
      if (mnem === 'shl' || mnem === 'sal') res = (cur.value << amt) >>> 0;
      else if (mnem === 'shr') res = cur.value >>> amt;
      else res = (cur.value | 0) >> amt;
      updateFlagsLogic(res, cur.widthBits, regs);
      writeOperand(ops[0], res, nextSequentialRip, 4);
      regs.rip = nextSequentialRip;
    } else if (mnem === 'cmp' && ops.length === 2) {
      const dstAlias = REG_ALIAS[ops[0].toLowerCase()];
      const bw: 1 | 2 | 4 | 8 = dstAlias
        ? dstAlias.widthBits === 8
          ? 1
          : dstAlias.widthBits === 32
            ? 4
            : 8
        : inferMemByteWidth(ops[0], 4);
      const lhs = readOperand(ops[0], nextSequentialRip, bw);
      const rhs = readOperand(ops[1], nextSequentialRip, bw);
      updateFlagsSub(lhs.value, rhs.value, lhs.widthBits, regs);
      memoryNote = lhs.memNote ?? rhs.memNote;
      regs.rip = nextSequentialRip;
    } else if (mnem === 'test' && ops.length === 2) {
      const dstAlias = REG_ALIAS[ops[0].toLowerCase()];
      const bw: 1 | 2 | 4 | 8 = dstAlias
        ? dstAlias.widthBits === 8
          ? 1
          : dstAlias.widthBits === 32
            ? 4
            : 8
        : inferMemByteWidth(ops[0], 4);
      const lhs = readOperand(ops[0], nextSequentialRip, bw);
      const rhs = readOperand(ops[1], nextSequentialRip, bw);
      const masked = lhs.widthBits === 64
        ? (lhs.value !== 0 && rhs.value !== 0 && (ops[0] === ops[1] ? true : (lhs.value & rhs.value) !== 0) ? 1 : 0)
        : (lhs.value & rhs.value) >>> 0;
      updateFlagsLogic(masked, lhs.widthBits, regs);
      memoryNote = lhs.memNote ?? rhs.memNote;
      regs.rip = nextSequentialRip;
    } else if (mnem.startsWith('set') && ops.length === 1) {
      const cc = mnem.slice(3);
      const condVal = evalConditionCode(cc, regs) ? 1 : 0;
      writeOperand(ops[0], condVal, nextSequentialRip, 1);
      regs.rip = nextSequentialRip;
    } else if (mnem.startsWith('cmov') && ops.length === 2) {
      const cc = mnem.slice(4);
      if (evalConditionCode(cc, regs)) {
        const src = readOperand(ops[1], nextSequentialRip, ptrWidth);
        writeOperand(ops[0], src.value, nextSequentialRip, ptrWidth);
        branchOutcome = 'taken';
      } else {
        branchOutcome = 'not_taken';
      }
      regs.rip = nextSequentialRip;
    } else if (mnem === 'jmp') {
      const target = insn.targetVa ?? readOperand(ops[0] ?? '0', nextSequentialRip, ptrWidth).value;
      regs.rip = target;
      branchOutcome = 'taken';
    } else if (insn.flow === 'jcc') {
      const cc = mnem.slice(1);
      const taken = evalConditionCode(cc, regs);
      branchOutcome = taken ? 'taken' : 'not_taken';
      regs.rip = taken && insn.targetVa !== undefined ? insn.targetVa : nextSequentialRip;
    } else if (mnem === 'call') {
      const isExternalImport = insn.targetVa !== undefined && ctx.importByVa.has(insn.targetVa);
      const targetFileOff =
        insn.targetVa !== undefined && !isExternalImport
          ? vaToFileOffset(ctx.meta.sections, insn.targetVa)
          : -1;

      if (req.followInternalCalls && targetFileOff >= 0 && insn.targetVa !== undefined) {
        regs.rsp -= ptrWidth;
        mem.writeUint(regs.rsp, ptrWidth, nextSequentialRip);
        regs.rip = insn.targetVa;
        branchOutcome = 'call';
        memoryNote = `call internal ${ctx.functionByVa.get(insn.targetVa) ?? toHex(insn.targetVa)}`;
      } else {
        // Stub external IAT API or skipped call
        const sym =
          (insn.targetVa !== undefined ? ctx.importByVa.get(insn.targetVa) : undefined) ??
          insn.symbolComment ??
          insn.operands;
        const argParts: string[] = [];
        const argRegs: RegKey[] =
          ctx.meta.format === 'ELF64' || ctx.meta.format === 'Mach-O 64'
            ? ['rdi', 'rsi', 'rdx']
            : ['rcx', 'rdx', 'r8'];
        for (const ar of argRegs) {
          const av = regs[ar];
          const sPrev = mem.readCStringPreview(av, 42);
          argParts.push(sPrev ? `${ar.toUpperCase()}="${sPrev}"` : `${ar.toUpperCase()}=${toHex(av)}`);
        }

        let stubRet = req.defaultStubReturn;
        if (/GetLocalTime|GetSystemTime/i.test(sym) && regs.rcx > 0x1000) {
          // Populate realistic SYSTEMTIME fields (`wYear=2026`, `wMonth=12`, `wDay=8`) at `[RCX]`
          mem.writeUint(regs.rcx, 2, 2026);
          mem.writeUint(regs.rcx + 2, 2, 12);
          mem.writeUint(regs.rcx + 6, 2, 8);
          stubRet = 1;
        } else if (/IsDebuggerPresent/i.test(sym)) {
          stubRet = 0;
        }

        regs.rax = stubRet;
        apiCalls.push({
          step,
          callSiteVa: curVa,
          targetSymbol: sym,
          argsSummary: argParts.slice(0, 2).join(', '),
          returnValueHex: toHex(stubRet),
        });
        branchOutcome = 'call';
        memoryNote = `stubbed ${sym} -> RAX=${toHex(stubRet)}`;
        regs.rip = nextSequentialRip;
      }
    } else {
      regs.rip = nextSequentialRip;
    }

    const regDeltas: SnippetRegDelta[] = [];
    for (const rk of TRACKED_REGS) {
      if (beforeSnap[rk] !== regs[rk]) {
        regDeltas.push({
          reg: rk.toUpperCase(),
          beforeHex: toHex(beforeSnap[rk]),
          afterHex: toHex(regs[rk]),
        });
      }
    }

    trace.push({
      step,
      va: curVa,
      bytesHex: insn.bytesHex,
      instructionText: `${insn.mnemonic} ${insn.operands}`.trim(),
      patched: insn.patched,
      regDeltas,
      flagsSummary: formatFlags(regs),
      memoryNote,
      branchOutcome,
    });

    if (regs.rip === SENTINEL_RETURN_VA) {
      stopReason = 'returned';
      break;
    }
    if (req.stopVa !== undefined && regs.rip === req.stopVa) {
      stopReason = 'reached_stop_va';
      break;
    }
  }

  // Build 8-slot virtual stack snapshot around final RSP
  const stackSnapshot: SnippetStackWord[] = [];
  for (let idx = 0; idx < 8; idx++) {
    const offsetFromRsp = idx * ptrWidth;
    const address = regs.rsp + offsetFromRsp;
    const wordVal = mem.readUint(address, ptrWidth);
    let annotation: string | undefined;
    if (wordVal === SENTINEL_RETURN_VA) {
      annotation = 'caller return sentinel';
    } else {
      const fnHit = ctx.functionByVa.get(wordVal);
      const strHit = mem.readCStringPreview(wordVal, 32);
      if (fnHit) annotation = `-> ${fnHit}`;
      else if (strHit) annotation = `-> "${strHit}"`;
      else if (address === regs.rbp) annotation = 'active frame base (RBP)';
    }
    stackSnapshot.push({
      address,
      offsetFromRsp,
      valueHex: toHex(wordVal),
      annotation,
    });
  }

  return {
    startVa: req.startVa,
    finalVa: regs.rip,
    stepsExecuted: trace.length,
    stopReason,
    returnValueHex: toHex(regs.rax),
    initialRegisters,
    finalRegisters: cloneRegs(regs),
    trace,
    apiCalls,
    stackSnapshot,
    injectedStrings,
  };
}
