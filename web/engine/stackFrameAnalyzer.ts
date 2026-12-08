import { vaToFileOffset } from './binaryParser';
import {
  decodeSingleInstruction,
  formatHexVa,
  resolveStringAtVa,
  type SymbolLookupContext,
} from './x86Decoder';
import type {
  ArchMode,
  FlowCategory,
  FunctionBoundarySpan,
  FunctionEntry,
  InstructionFramePhase,
  InstructionFrameState,
  ParsedBinarySummary,
  StackFrameAnalysisResult,
  StackFrameSlot,
  StackSlotCategory,
} from '../types';

interface FunctionDecodedInsn {
  va: number;
  offset: number;
  length: number;
  mnemonic: string;
  operands: string;
  flow: FlowCategory;
  targetVa: number | null;
  memRefVa: number | null;
}

const REG8_SET = new Set([
  'al', 'cl', 'dl', 'bl', 'ah', 'ch', 'dh', 'bh',
  'spl', 'bpl', 'sil', 'dil',
  'r8b', 'r9b', 'r10b', 'r11b', 'r12b', 'r13b', 'r14b', 'r15b',
]);

const REG16_SET = new Set([
  'ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di',
  'r8w', 'r9w', 'r10w', 'r11w', 'r12w', 'r13w', 'r14w', 'r15w',
]);

const REG32_SET = new Set([
  'eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi',
  'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d',
]);

const REG64_SET = new Set([
  'rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
  'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15',
]);

function canonicalGpr(raw: string): string | null {
  const t = raw.trim().toLowerCase();
  if (REG64_SET.has(t)) return t;
  const map32To64: Record<string, string> = {
    eax: 'rax', ecx: 'rcx', edx: 'rdx', ebx: 'rbx',
    esp: 'rsp', ebp: 'rbp', esi: 'rsi', edi: 'rdi',
    r8d: 'r8', r9d: 'r9', r10d: 'r10', r11d: 'r11',
    r12d: 'r12', r13d: 'r13', r14d: 'r14', r15d: 'r15',
    al: 'rax', cl: 'rcx', dl: 'rdx', bl: 'rbx',
    spl: 'rsp', bpl: 'rbp', sil: 'rsi', dil: 'rdi',
    r8b: 'r8', r9b: 'r9', r10b: 'r10', r11b: 'r11',
    r12b: 'r12', r13b: 'r13', r14b: 'r14', r15b: 'r15',
  };
  return map32To64[t] ?? null;
}

function parseHexOrDecImmediate(token: string): number | null {
  const t = token.trim().toLowerCase();
  if (!t) return null;
  const neg = t.startsWith('-');
  const body = neg || t.startsWith('+') ? t.slice(1).trim() : t;
  let val: number;
  if (body.startsWith('0x')) {
    val = Number.parseInt(body.slice(2), 16);
  } else if (/^[0-9]+$/.test(body)) {
    val = Number.parseInt(body, 10);
  } else {
    return null;
  }
  if (!Number.isFinite(val)) return null;
  return neg ? -val : val;
}

export function formatSignedHexOffset(offset: number): string {
  if (offset === 0) return '+0x00';
  const absHex = Math.abs(Math.trunc(offset))
    .toString(16)
    .toUpperCase()
    .padStart(2, '0');
  return offset > 0 ? `+0x${absHex}` : `-0x${absHex}`;
}

function formatBracketExpr(reg: string, offset: number): string {
  if (offset === 0) return `[${reg}]`;
  const absHex = Math.abs(Math.trunc(offset))
    .toString(16)
    .toUpperCase()
    .padStart(2, '0');
  return offset > 0 ? `[${reg} + 0x${absHex}]` : `[${reg} - 0x${absHex}]`;
}

/**
 * Resolves the enclosing function symbol for any instruction VA in O(log F).
 */
export function resolveContainingFunction(
  summary: ParsedBinarySummary,
  targetVa: number
): {
  fn: FunctionEntry;
  maxScanBytes: number;
} | null {
  const sec = summary.sections.find((s) => {
    const span = Math.max(s.virtualSize, s.rawSize);
    return s.executable && targetVa >= s.virtualAddress && targetVa < s.virtualAddress + span;
  });
  if (!sec) return null;

  const secEndVa = sec.virtualAddress + Math.max(sec.virtualSize, sec.rawSize);
  const fns = summary.functions;

  // Binary search for greatest fn.va <= targetVa
  let lo = 0;
  let hi = fns.length - 1;
  let bestIdx = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (fns[mid].va <= targetVa) {
      bestIdx = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }

  if (bestIdx >= 0) {
    const candidate = fns[bestIdx];
    const nextFnVa =
      bestIdx + 1 < fns.length && fns[bestIdx + 1].va > candidate.va
        ? Math.min(secEndVa, fns[bestIdx + 1].va)
        : secEndVa;
    const maxReach = Math.max(candidate.size, Math.min(1024, nextFnVa - candidate.va));
    if (
      candidate.va >= sec.virtualAddress &&
      targetVa - candidate.va < Math.max(64, maxReach)
    ) {
      const boundedBytes = Math.max(
        16,
        Math.min(1024, nextFnVa - candidate.va)
      );
      return { fn: candidate, maxScanBytes: boundedBytes };
    }
  }

  // Fallback ad-hoc function rooted at targetVa
  let nextFnAbove = secEndVa;
  if (bestIdx + 1 < fns.length && fns[bestIdx + 1].va > targetVa) {
    nextFnAbove = Math.min(secEndVa, fns[bestIdx + 1].va);
  }
  return {
    fn: {
      va: targetVa,
      name: `sub_${targetVa.toString(16).toUpperCase()}`,
      size: Math.min(256, Math.max(16, nextFnAbove - targetVa)),
      sectionName: sec.name,
      seedKind: 'prologue',
      guessed: true,
    },
    maxScanBytes: Math.max(16, Math.min(512, nextFnAbove - targetVa)),
  };
}

interface ParsedStackMemRef {
  baseReg: 'rbp' | 'ebp' | 'rsp' | 'esp';
  disp: number;
  operandIndex: 0 | 1;
  otherOperand: string;
}

function extractStackMemRef(operands: string): ParsedStackMemRef | null {
  if (!operands.includes('[')) return null;
  const parts = operands.split(',').map((s) => s.trim());
  for (let i = 0; i < Math.min(2, parts.length); i++) {
    const part = parts[i];
    const match = /\[\s*(rbp|ebp|rsp|esp)(?:\s*\+\s*[a-z][a-z0-9]*(?:\*[1248])?)?(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?\s*\]/i.exec(
      part
    );
    if (match) {
      const baseReg = match[1].toLowerCase() as 'rbp' | 'ebp' | 'rsp' | 'esp';
      let disp = 0;
      if (match[2] && match[3]) {
        const parsed = parseHexOrDecImmediate(match[3]);
        if (parsed !== null) {
          disp = match[2] === '-' ? -parsed : parsed;
        }
      }
      const otherOperand = parts.length > 1 ? parts[i === 0 ? 1 : 0] : '';
      return {
        baseReg,
        disp,
        operandIndex: (i === 0 ? 0 : 1) as 0 | 1,
        otherOperand,
      };
    }
  }
  return null;
}

function inferAccessSizeBytes(
  operands: string,
  otherOperand: string,
  arch: ArchMode
): number {
  const lowerAll = operands.toLowerCase();
  if (lowerAll.includes('byte ptr')) return 1;
  if (lowerAll.includes('word ptr') && !lowerAll.includes('dword') && !lowerAll.includes('qword')) {
    return 2;
  }
  if (lowerAll.includes('dword ptr')) return 4;
  if (lowerAll.includes('qword ptr')) return 8;
  if (lowerAll.includes('xmmword')) return 16;

  const otherLower = otherOperand.trim().toLowerCase();
  if (REG8_SET.has(otherLower)) return 1;
  if (REG16_SET.has(otherLower)) return 2;
  if (REG32_SET.has(otherLower)) return 4;
  if (REG64_SET.has(otherLower)) return 8;

  return arch === 'x64' ? 8 : 4;
}

function inferAccessMode(
  mnemonic: string,
  operandIndex: 0 | 1
): 'R' | 'W' | 'RW' {
  const m = mnemonic.toLowerCase();
  if (m === 'lea') return 'R';
  if (m === 'cmp' || m === 'test') return 'R';
  if (operandIndex === 1) return 'R';
  if (m === 'mov' || m === 'movzx' || m === 'movsx' || m === 'movsxd') {
    return 'W';
  }
  return 'RW';
}

function mergeAccess(
  prev: 'R' | 'W' | 'RW' | 'implicit',
  next: 'R' | 'W' | 'RW'
): 'R' | 'W' | 'RW' {
  if (prev === 'implicit') return next;
  if (prev === next) return prev;
  return 'RW';
}

/**
 * Pure, deterministic function stack-frame & prologue/epilogue boundary analyzer.
 * Runs off-thread inside the dedicated Binary Web Worker and is directly unit-tested.
 */
export function analyzeFunctionStackFrame(
  buf: Uint8Array,
  summary: ParsedBinarySummary,
  ctx: SymbolLookupContext,
  targetVa: number
): StackFrameAnalysisResult | null {
  const resolved = resolveContainingFunction(summary, targetVa);
  if (!resolved) return null;

  const { fn, maxScanBytes } = resolved;
  const startOff = vaToFileOffset(summary.sections, summary.imageBase, fn.va);
  if (startOff < 0 || startOff >= buf.length) return null;

  const arch: ArchMode = summary.arch;
  const wordBytes = arch === 'x64' ? 8 : 4;
  const stackPointerReg: 'rsp' | 'esp' = arch === 'x64' ? 'rsp' : 'esp';
  const baseFrameCandidate: 'rbp' | 'ebp' = arch === 'x64' ? 'rbp' : 'ebp';

  // 1. Decode bounded instruction stream across intra-function forward branches
  const insns: FunctionDecodedInsn[] = [];
  const hardEndOff = Math.min(buf.length, startOff + maxScanBytes);
  let curOff = startOff;
  let maxForwardBranchVa = fn.va;

  while (curOff < hardEndOff && insns.length < 220) {
    const va = fn.va + (curOff - startOff);
    const raw = decodeSingleInstruction(buf, curOff, va, arch);
    const step = Math.max(1, raw.length);

    if (raw.mnemonic === 'int3' && insns.length > 0 && va >= maxForwardBranchVa) {
      break;
    }

    insns.push({
      va,
      offset: curOff,
      length: step,
      mnemonic: raw.mnemonic,
      operands: raw.operands,
      flow: raw.flow,
      targetVa: raw.targetVa,
      memRefVa: raw.memRefVa,
    });

    if (
      (raw.flow === 'cond_jump' || raw.flow === 'jump') &&
      raw.targetVa !== null &&
      raw.targetVa > va &&
      raw.targetVa < fn.va + maxScanBytes
    ) {
      if (raw.targetVa > maxForwardBranchVa) {
        maxForwardBranchVa = raw.targetVa;
      }
    }

    curOff += step;

    if (
      (raw.flow === 'ret' ||
        (raw.flow === 'jump' &&
          (raw.targetVa === null ||
            raw.targetVa < fn.va ||
            raw.targetVa >= fn.va + maxScanBytes))) &&
      fn.va + (curOff - startOff) > maxForwardBranchVa
    ) {
      break;
    }
  }

  if (insns.length === 0) return null;

  const lastFnInsn = insns[insns.length - 1];
  const functionEndVa = lastFnInsn.va + lastFnInsn.length;

  // 2. Detect Prologue boundary & frame setup
  let prologueEndIdx = -1;
  let spDelta = 0;
  let hasFramePointer = false;
  let framePtrEntrySpOffset = 0;
  let localAllocationBytes = 0;
  const savedRegisters: string[] = [];
  const savedRegOffsets: Array<{ reg: string; entrySpOffset: number; refVa: number }> = [];

  for (let i = 0; i < Math.min(insns.length, 16); i++) {
    const insn = insns[i];
    const m = insn.mnemonic.toLowerCase();
    const ops = insn.operands.trim().toLowerCase();

    if ((m === 'endbr64' || m === 'endbr32') && i === 0) {
      prologueEndIdx = i;
      continue;
    }

    if (m === 'nop' && localAllocationBytes === 0 && savedRegisters.length === 0 && !hasFramePointer) {
      // Allow leading hotpatch or NOP-patched entry padding before frame setup;
      // prologueEndIdx only advances if a real frame-setup instruction follows.
      continue;
    }

    if (m === 'push' && (REG64_SET.has(ops) || REG32_SET.has(ops))) {
      // Only treat register pushes before local sub rsp (or right after) as prologue saves
      if (localAllocationBytes === 0) {
        spDelta -= wordBytes;
        savedRegisters.push(ops);
        savedRegOffsets.push({
          reg: ops,
          entrySpOffset: spDelta,
          refVa: insn.va,
        });
        prologueEndIdx = i;
        continue;
      }
    }

    if (
      m === 'mov' &&
      (ops === 'rbp, rsp' || ops === 'ebp, esp')
    ) {
      hasFramePointer = true;
      framePtrEntrySpOffset = spDelta;
      prologueEndIdx = i;
      continue;
    }

    if (
      m === 'lea' &&
      ops.startsWith(`${baseFrameCandidate}, [${stackPointerReg}`)
    ) {
      const mem = extractStackMemRef(insn.operands);
      if (mem && (mem.baseReg === 'rsp' || mem.baseReg === 'esp')) {
        hasFramePointer = true;
        framePtrEntrySpOffset = spDelta + mem.disp;
        prologueEndIdx = i;
        continue;
      }
    }

    if (m === 'sub' || m === 'add') {
      const parts = ops.split(',').map((s) => s.trim());
      if (parts.length === 2 && (parts[0] === 'rsp' || parts[0] === 'esp')) {
        const imm = parseHexOrDecImmediate(parts[1]);
        if (imm !== null) {
          const alloc = m === 'sub' ? imm : -imm;
          if (alloc > 0 && alloc <= 0x100000) {
            localAllocationBytes += alloc;
            spDelta -= alloc;
            prologueEndIdx = i;
            continue;
          }
        }
      }
    }

    // Stop prologue scan once first non-setup body instruction is reached
    break;
  }

  const bodySpDelta = spDelta;
  const savedRegsBytes = savedRegisters.length * wordBytes;

  let prologue: FunctionBoundarySpan | null = null;
  const prologueVaSet = new Set<number>();
  if (prologueEndIdx >= 0) {
    const pSlice = insns.slice(0, prologueEndIdx + 1);
    for (const p of pSlice) prologueVaSet.add(p.va);
    const pLast = pSlice[pSlice.length - 1];
    prologue = {
      kind: 'prologue',
      index: 0,
      startVa: pSlice[0].va,
      endVa: pLast.va + pLast.length,
      lastInsnVa: pLast.va,
      byteLength: pLast.va + pLast.length - pSlice[0].va,
      instructionCount: pSlice.length,
      instructionVas: pSlice.map((p) => p.va),
      summaryText: pSlice
        .map((p) => (p.operands ? `${p.mnemonic} ${p.operands}` : p.mnemonic))
        .join(' ; '),
    };
  }

  // 3. Detect all Epilogue boundaries (supports multiple exit blocks ending in ret / tail tear-down)
  const epilogues: FunctionBoundarySpan[] = [];
  const epilogueVaSet = new Set<number>();

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i];
    if (insn.flow !== 'ret') continue;

    let startIdx = i;
    for (let k = i - 1; k >= 0 && k > prologueEndIdx; k--) {
      const prev = insns[k];
      const pm = prev.mnemonic.toLowerCase();
      const pops = prev.operands.trim().toLowerCase();

      const isPopGpr =
        pm === 'pop' && (REG64_SET.has(pops) || REG32_SET.has(pops));
      const isLeave = pm === 'leave';
      const isSpRestore =
        ((pm === 'add' || pm === 'sub') &&
          (pops.startsWith('rsp,') || pops.startsWith('esp,'))) ||
        (pm === 'mov' && (pops === 'rsp, rbp' || pops === 'esp, ebp')) ||
        (pm === 'lea' &&
          (pops.startsWith('rsp, [rbp') || pops.startsWith('esp, [ebp')));

      if (isPopGpr || isLeave || isSpRestore) {
        startIdx = k;
      } else {
        break;
      }
    }

    const eSlice = insns.slice(startIdx, i + 1);
    for (const e of eSlice) epilogueVaSet.add(e.va);
    const eLast = eSlice[eSlice.length - 1];
    epilogues.push({
      kind: 'epilogue',
      index: epilogues.length,
      startVa: eSlice[0].va,
      endVa: eLast.va + eLast.length,
      lastInsnVa: eLast.va,
      byteLength: eLast.va + eLast.length - eSlice[0].va,
      instructionCount: eSlice.length,
      instructionVas: eSlice.map((e) => e.va),
      summaryText: eSlice
        .map((e) => (e.operands ? `${e.mnemonic} ${e.operands}` : e.mnemonic))
        .join(' ; '),
    });
  }

  // 4. Simulate per-instruction SP delta, track register semantic hints, and extract all stack slots
  const instructionStates: Record<number, InstructionFrameState> = {};
  const slotMap = new Map<string, StackFrameSlot>();
  let hasNestedCalls = false;

  // Seed ABI argument register hints
  const regHints = new Map<string, string>();
  if (arch === 'x64') {
    regHints.set('rcx', 'arg1 (rcx)');
    regHints.set('rdx', 'arg2 (rdx)');
    regHints.set('r8', 'arg3 (r8)');
    regHints.set('r9', 'arg4 (r9)');
  }

  const registerSlotRef = (va: number, slotId: string) => {
    const st = instructionStates[va];
    if (st && !st.slotIds.includes(slotId)) {
      st.slotIds.push(slotId);
    }
  };

  // Seed Return Address slot at entrySpOffset = 0
  const retFrameOffset = hasFramePointer ? 0 - framePtrEntrySpOffset : null;
  const retStackOffset = 0 - bodySpDelta;
  slotMap.set('return_addr', {
    id: 'return_addr',
    label: 'return_address',
    category: 'return_addr',
    entrySpOffset: 0,
    frameRegOffset: retFrameOffset,
    stackRegOffset: retStackOffset,
    primaryExpr:
      hasFramePointer && retFrameOffset !== null
        ? formatBracketExpr(baseFrameCandidate, retFrameOffset)
        : formatBracketExpr(stackPointerReg, retStackOffset),
    secondaryExpr:
      hasFramePointer && retFrameOffset !== null
        ? `${stackPointerReg.toUpperCase()}${formatSignedHexOffset(retStackOffset)}`
        : `Entry+0x00`,
    sizeBytes: wordBytes,
    access: 'implicit',
    refVas: epilogues.map((e) => e.lastInsnVa),
    hint: 'Caller RIP return target',
  });

  // Seed Saved Callee-Saved Register slots from prologue pushes
  for (const saved of savedRegOffsets) {
    const slotId = `saved_${saved.reg}_${saved.entrySpOffset}`;
    const fOff = hasFramePointer
      ? saved.entrySpOffset - framePtrEntrySpOffset
      : null;
    const sOff = saved.entrySpOffset - bodySpDelta;

    // Also attach matching epilogue `pop <reg>` instruction VAs!
    const popRefs = [saved.refVa];
    for (const insn of insns) {
      if (
        epilogueVaSet.has(insn.va) &&
        ((insn.mnemonic.toLowerCase() === 'pop' &&
          insn.operands.trim().toLowerCase() === saved.reg) ||
          (insn.mnemonic.toLowerCase() === 'leave' &&
            (saved.reg === 'rbp' || saved.reg === 'ebp')))
      ) {
        popRefs.push(insn.va);
      }
    }

    slotMap.set(slotId, {
      id: slotId,
      label: `saved_${saved.reg}`,
      category: 'saved_reg',
      entrySpOffset: saved.entrySpOffset,
      frameRegOffset: fOff,
      stackRegOffset: sOff,
      primaryExpr:
        hasFramePointer && fOff !== null
          ? formatBracketExpr(baseFrameCandidate, fOff)
          : formatBracketExpr(stackPointerReg, sOff),
      secondaryExpr:
        hasFramePointer && fOff !== null
          ? `${stackPointerReg.toUpperCase()}${formatSignedHexOffset(sOff)}`
          : `Entry${formatSignedHexOffset(saved.entrySpOffset)}`,
      sizeBytes: wordBytes,
      access: 'RW',
      refVas: popRefs,
      hint:
        saved.reg === 'rbp' || saved.reg === 'ebp'
          ? 'Caller frame pointer anchor'
          : `Callee-saved ${saved.reg.toUpperCase()}`,
    });
  }

  let simSp = 0;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i];
    const phase: InstructionFramePhase = prologueVaSet.has(insn.va)
      ? 'prologue'
      : epilogueVaSet.has(insn.va)
        ? 'epilogue'
        : 'body';

    const spBefore = simSp;
    const m = insn.mnemonic.toLowerCase();
    const ops = insn.operands.trim();
    const opsLower = ops.toLowerCase();

    if (insn.flow === 'call') {
      hasNestedCalls = true;
    }

    // Track register hints from RIP-relative strings & function/import calls
    if ((m === 'lea' || m === 'mov') && insn.memRefVa !== null) {
      const dst = canonicalGpr(ops.split(',')[0] ?? '');
      if (dst) {
        const strInfo = resolveStringAtVa(ctx, insn.memRefVa, arch, true);
        if (strInfo) {
          const preview =
            strInfo.text.length > 28
              ? `${strInfo.text.slice(0, 25)}...`
              : strInfo.text;
          regHints.set(dst, `"${preview}"`);
        }
      }
    }

    // Advance simulated SP for stack-mutating instructions
    if (m === 'push') {
      simSp -= wordBytes;
    } else if (m === 'pop') {
      simSp += wordBytes;
    } else if (m === 'leave' && hasFramePointer) {
      simSp = framePtrEntrySpOffset + wordBytes;
    } else if (m === 'sub' || m === 'add') {
      const parts = opsLower.split(',').map((s) => s.trim());
      if (parts.length === 2 && (parts[0] === 'rsp' || parts[0] === 'esp')) {
        const imm = parseHexOrDecImmediate(parts[1]);
        if (imm !== null) {
          simSp += m === 'sub' ? -imm : imm;
        }
      }
    }

    instructionStates[insn.va] = {
      spDelta: simSp,
      phase,
      slotIds: [],
    };

    if (insn.flow === 'ret') {
      registerSlotRef(insn.va, 'return_addr');
    }

    // Link saved register push/pop VAs into instructionStates
    for (const slot of slotMap.values()) {
      if (slot.category === 'saved_reg' && slot.refVas.includes(insn.va)) {
        registerSlotRef(insn.va, slot.id);
      }
    }

    // Extract explicit `[rbp ± disp]` or `[rsp + disp]` variable/argument access
    const stackRef = extractStackMemRef(ops);
    if (stackRef && phase === 'body') {
      let entrySpOffset: number;
      if (
        (stackRef.baseReg === 'rbp' || stackRef.baseReg === 'ebp') &&
        hasFramePointer
      ) {
        entrySpOffset = framePtrEntrySpOffset + stackRef.disp;
      } else {
        entrySpOffset = spBefore + stackRef.disp;
      }

      const category: StackSlotCategory =
        entrySpOffset > 0 ? 'caller_arg' : 'local_var';
      const slotKey = `mem_${entrySpOffset}`;
      const sizeBytes = inferAccessSizeBytes(ops, stackRef.otherOperand, arch);
      const accessMode = inferAccessMode(m, stackRef.operandIndex);

      const fOff = hasFramePointer
        ? entrySpOffset - framePtrEntrySpOffset
        : null;
      const sOff = entrySpOffset - bodySpDelta;

      let slotLabel: string;
      if (category === 'caller_arg') {
        const argSlotNum = Math.max(
          1,
          Math.floor((entrySpOffset - wordBytes) / wordBytes) + 1
        );
        slotLabel =
          arch === 'x64' && argSlotNum <= 4
            ? `arg${argSlotNum}_home`
            : `stack_arg_${(entrySpOffset - wordBytes).toString(16).toUpperCase()}`;
      } else if (hasFramePointer && fOff !== null && fOff < 0) {
        slotLabel = `local_${Math.abs(fOff).toString(16).toUpperCase().padStart(2, '0')}`;
      } else if (sOff < 0) {
        slotLabel = `local_sp_m${Math.abs(sOff).toString(16).toUpperCase().padStart(2, '0')}`;
      } else {
        slotLabel = `local_sp_${sOff.toString(16).toUpperCase().padStart(2, '0')}`;
      }

      // Semantic hint from source register or immediate
      let hint: string | null = null;
      if (m === 'lea' && stackRef.operandIndex === 1) {
        hint = 'Address taken (&local)';
      } else if (stackRef.operandIndex === 0) {
        const srcGpr = canonicalGpr(stackRef.otherOperand);
        if (srcGpr && regHints.has(srcGpr)) {
          hint = regHints.get(srcGpr) ?? null;
        } else if (parseHexOrDecImmediate(stackRef.otherOperand) !== null) {
          hint = `init ${stackRef.otherOperand.trim()}`;
        }
      }

      const existing = slotMap.get(slotKey);
      if (existing) {
        existing.access = mergeAccess(existing.access, accessMode);
        existing.sizeBytes = Math.max(existing.sizeBytes, sizeBytes);
        if (!existing.refVas.includes(insn.va)) {
          existing.refVas.push(insn.va);
        }
        if (!existing.hint && hint) {
          existing.hint = hint;
        }
      } else {
        slotMap.set(slotKey, {
          id: slotKey,
          label: slotLabel,
          category,
          entrySpOffset,
          frameRegOffset: fOff,
          stackRegOffset: sOff,
          primaryExpr:
            hasFramePointer && fOff !== null
              ? formatBracketExpr(baseFrameCandidate, fOff)
              : formatBracketExpr(stackPointerReg, sOff),
          secondaryExpr:
            hasFramePointer && fOff !== null
              ? `${stackPointerReg.toUpperCase()}${formatSignedHexOffset(sOff)}`
              : `Entry${formatSignedHexOffset(entrySpOffset)}`,
          sizeBytes,
          access: accessMode,
          refVas: [insn.va],
          hint,
        });
      }

      registerSlotRef(insn.va, slotKey);

      // Propagate slot hint back to destination register when reading a slot
      if (stackRef.operandIndex === 1 && m === 'mov') {
        const dstGpr = canonicalGpr(stackRef.otherOperand);
        const slotHint = slotMap.get(slotKey)?.hint;
        if (dstGpr && slotHint) {
          regHints.set(dstGpr, slotHint);
        }
      }
    }

    // Update return register hint (`rax`) after a call instruction
    if (insn.flow === 'call') {
      let calleeName: string | null = null;
      if (insn.targetVa !== null) {
        calleeName =
          ctx.functionsByVa.get(insn.targetVa)?.name ??
          ctx.importsByVa.get(insn.targetVa) ??
          null;
      } else if (insn.memRefVa !== null) {
        calleeName = ctx.importsByVa.get(insn.memRefVa) ?? null;
      }
      if (calleeName) {
        const shortName = calleeName.includes('!')
          ? calleeName.split('!')[1]
          : calleeName;
        regHints.set('rax', `${shortName}() result`);
      } else {
        regHints.set('rax', 'call return value');
      }
    }
  }

  // 5. Add Win64 32-byte Outgoing Call Homing / Shadow Space region if nested calls exist and >= 0x20 allocated
  let outgoingArgAreaBytes = 0;
  if (arch === 'x64' && hasNestedCalls && localAllocationBytes >= 0x20) {
    // Check whether any local variable already occupies [rsp + 0x00 .. 0x1F]
    const shadowEntryStart = bodySpDelta;
    const hasLowRspLocal = Array.from(slotMap.values()).some(
      (s) =>
        s.category === 'local_var' &&
        s.stackRegOffset >= 0 &&
        s.stackRegOffset < 0x20
    );
    if (!hasLowRspLocal) {
      outgoingArgAreaBytes = 0x20;
      const fOff = hasFramePointer
        ? shadowEntryStart - framePtrEntrySpOffset
        : null;
      const callVas = insns
        .filter((ins) => ins.flow === 'call')
        .map((ins) => ins.va);
      slotMap.set('outgoing_shadow_space', {
        id: 'outgoing_shadow_space',
        label: 'callee_shadow_space',
        category: 'shadow_space',
        entrySpOffset: shadowEntryStart,
        frameRegOffset: fOff,
        stackRegOffset: 0,
        primaryExpr: '[rsp + 0x00..0x1F]',
        secondaryExpr:
          hasFramePointer && fOff !== null
            ? `${baseFrameCandidate.toUpperCase()}${formatSignedHexOffset(fOff)}`
            : '32B Win64 Homing',
        sizeBytes: 32,
        access: 'implicit',
        refVas: callVas,
        hint: 'Win64 32-byte outgoing call homing space',
      });
    }
  }

  // Sort slots High Address -> Low Address (descending entrySpOffset) like canonical stack diagrams
  const slots = Array.from(slotMap.values()).sort(
    (a, b) => b.entrySpOffset - a.entrySpOffset
  );

  // 6. Compute ABI 16-byte stack alignment diagnosis
  const totalAllocatedBelowEntry = Math.abs(bodySpDelta);
  const totalWithRetAddr = wordBytes + totalAllocatedBelowEntry;
  const mod16 = totalWithRetAddr % 16;
  const abiAligned16 = !hasNestedCalls || mod16 === 0;
  const abiAlignmentNote = !hasNestedCalls
    ? `Leaf frame (${formatHexVa(totalWithRetAddr)} B incl. RET)`
    : mod16 === 0
      ? `16B ABI Aligned (${totalWithRetAddr} B = 16 × ${totalWithRetAddr / 16})`
      : `Unaligned before call (${totalWithRetAddr} B ≡ +${mod16} mod 16)`;

  return {
    epoch: summary.epoch,
    functionVa: fn.va,
    functionEndVa,
    functionName: fn.name,
    functionGuessed: fn.guessed,
    arch,
    hasFramePointer,
    framePointerReg: hasFramePointer ? baseFrameCandidate : stackPointerReg,
    stackPointerReg,
    returnAddressBytes: wordBytes,
    savedRegsBytes,
    savedRegisters,
    localAllocationBytes,
    outgoingArgAreaBytes,
    totalFrameBytes: totalAllocatedBelowEntry,
    abiAligned16,
    abiAlignmentNote,
    hasNestedCalls,
    prologue,
    epilogues,
    slots,
    instructionStates,
  };
}
