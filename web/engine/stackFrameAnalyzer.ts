import type {
  DecodedInstruction,
  InstructionSpTrace,
  StackFrameAnalysis,
  StackSlotItem,
} from '../types';
import { vaToFileOffset } from './binaryParser';
import { decodeInstructionRange, type DecoderContext } from './x86Decoder';

const NON_VOLATILE_REGS = new Set([
  'rbp', 'ebp', 'rbx', 'ebx', 'rsi', 'esi', 'rdi', 'edi', 'r12', 'r13', 'r14', 'r15',
]);

function parseHexOrDecImmediate(token: string): number | null {
  const cleaned = token.trim().toLowerCase();
  if (/^-?0x[0-9a-f]+$/.test(cleaned)) {
    const neg = cleaned.startsWith('-');
    const val = parseInt(cleaned.replace(/^-?0x/, ''), 16);
    return neg ? -val : val;
  }
  if (/^-?[0-9]+$/.test(cleaned)) {
    return parseInt(cleaned, 10);
  }
  return null;
}

/**
 * Analyze function prologue, epilogues, saved registers, stack frame layout (RBP/EBP-framed and RSP/ESP FPO),
 * local variable & argument slots, per-instruction SP deltas, and 16-byte ABI alignment.
 */
export function analyzeFunctionStackFrame(
  ctx: DecoderContext,
  targetVa: number
): StackFrameAnalysis {
  const wordSize = ctx.meta.arch === 'x64' ? 8 : 4;
  const spName = ctx.meta.arch === 'x64' ? 'rsp' : 'esp';
  const bpName = ctx.meta.arch === 'x64' ? 'rbp' : 'ebp';
  const isWin64 = ctx.meta.arch === 'x64' && (ctx.meta.format === 'PE32+' || ctx.meta.format === 'RAW');

  // Resolve owning function (or nearest preceding function)
  const orderedFns = [...ctx.meta.functions].sort((a, b) => a.va - b.va);
  let owningFn = orderedFns.find(
    (f) => targetVa >= f.va && targetVa < f.va + Math.max(f.size, 64)
  );
  if (!owningFn) {
    for (let i = orderedFns.length - 1; i >= 0; i--) {
      if (orderedFns[i].va <= targetVa && targetVa - orderedFns[i].va <= 512) {
        owningFn = orderedFns[i];
        break;
      }
    }
  }
  const fnVa = owningFn ? owningFn.va : targetVa;
  const fnName = owningFn ? owningFn.name : `sub_${fnVa.toString(16)}`;
  const maxBytes = Math.min(512, Math.max(owningFn?.size ?? 192, 128));
  const startOff = vaToFileOffset(ctx.meta.sections, fnVa);

  const rawInsns: DecodedInstruction[] =
    startOff >= 0 ? decodeInstructionRange(ctx, startOff, fnVa, maxBytes, 128) : [];

  // Trim at next function boundary if decoded range crosses into next discovered function
  const insns: DecodedInstruction[] = [];
  for (let i = 0; i < rawInsns.length; i++) {
    if (i > 0 && rawInsns[i].functionHeader) break;
    insns.push(rawInsns[i]);
  }

  let usesFramePointer = false;
  let frameAnchorSp = -wordSize; // Entry SP already holds return address (-8 on x64, -4 on x86)
  const savedRegisters: string[] = [];
  let localAreaBytes = 0;
  let hasCall = false;

  // 1. Prologue detection (supports leading hotpatch `mov edi, edi` / `nop` / `endbr64`)
  const prologueVas: number[] = [];
  let inPrologue = true;
  let leadingPadAllowed = true;

  const spTrace: InstructionSpTrace[] = [];
  let cumulativeSp = -wordSize; // Upon entry after CALL pushed Return Address

  // Identify epilogue instruction indices backwards from every `ret` / tail `jmp` after stack restore
  const epilogueIndexSet = new Set<number>();
  const epilogueSpans: Array<{ startVa: number; endVa: number; instructionVas: number[] }> = [];

  for (let idx = 0; idx < insns.length; idx++) {
    const ins = insns[idx];
    if (ins.flow === 'call') hasCall = true;
    if (ins.flow === 'ret') {
      const spanIndices: number[] = [idx];
      let back = idx - 1;
      while (back >= 0) {
        const prev = insns[back];
        const m = prev.mnemonic;
        const ops = prev.operands.toLowerCase();
        const isEpiStep =
          m === 'leave' ||
          (m === 'pop' && NON_VOLATILE_REGS.has(ops)) ||
          (m === 'add' && (ops.startsWith(`${spName},`) || ops.startsWith('rsp,') || ops.startsWith('esp,'))) ||
          (m === 'mov' && (ops === `${spName}, ${bpName}` || ops === 'rsp, rbp' || ops === 'esp, ebp')) ||
          (m === 'lea' && ops.startsWith(`${spName}, [${bpName}`));
        if (isEpiStep) {
          spanIndices.unshift(back);
          back--;
        } else {
          break;
        }
      }
      // Only treat bare `ret` with preceding restore (or if function has >1 instructions) as an epilogue span
      const vas = spanIndices.map((k) => insns[k].va);
      for (const k of spanIndices) epilogueIndexSet.add(k);
      const firstIns = insns[spanIndices[0]];
      const lastIns = insns[spanIndices[spanIndices.length - 1]];
      epilogueSpans.push({
        startVa: firstIns.va,
        endVa: lastIns.va + lastIns.size,
        instructionVas: vas,
      });
    }
  }

  // 2. Forward SP & Frame tracking + slot discovery
  const slotMap = new Map<string, StackSlotItem>();

  for (let idx = 0; idx < insns.length; idx++) {
    const ins = insns[idx];
    const m = ins.mnemonic;
    const ops = ins.operands.trim();
    const opsLower = ops.toLowerCase();
    let spDelta = 0;

    const isPad =
      m === 'nop' ||
      m === 'endbr64' ||
      (m === 'mov' && (opsLower === 'edi, edi' || opsLower === 'rdi, rdi'));

    if (inPrologue) {
      if (isPad && leadingPadAllowed && prologueVas.length === 0) {
        // Skip hotpatch/alignment pad before prologue begins
      } else if (m === 'push' && NON_VOLATILE_REGS.has(opsLower)) {
        leadingPadAllowed = false;
        prologueVas.push(ins.va);
        savedRegisters.push(opsLower);
        spDelta = -wordSize;
      } else if (
        m === 'mov' &&
        (opsLower === `${bpName}, ${spName}` || opsLower === 'rbp, rsp' || opsLower === 'ebp, esp')
      ) {
        leadingPadAllowed = false;
        usesFramePointer = true;
        prologueVas.push(ins.va);
        frameAnchorSp = cumulativeSp;
      } else if (
        m === 'lea' &&
        opsLower.startsWith(`${bpName}, [${spName}`)
      ) {
        leadingPadAllowed = false;
        usesFramePointer = true;
        prologueVas.push(ins.va);
        frameAnchorSp = cumulativeSp;
      } else if (
        m === 'sub' &&
        (opsLower.startsWith(`${spName},`) || opsLower.startsWith('rsp,') || opsLower.startsWith('esp,'))
      ) {
        leadingPadAllowed = false;
        const parts = opsLower.split(',');
        const imm = parts.length === 2 ? parseHexOrDecImmediate(parts[1]) : null;
        if (imm !== null && imm > 0) {
          prologueVas.push(ins.va);
          localAreaBytes += imm;
          spDelta = -imm;
        }
        // Check if non-volatile register saves via `mov [rsp+...], reg` immediately follow, otherwise prologue remains open briefly
      } else if (
        prologueVas.length > 0 &&
        m === 'mov' &&
        (opsLower.startsWith(`qword ptr [${spName}`) ||
          opsLower.startsWith(`dword ptr [${spName}`) ||
          opsLower.startsWith(`qword ptr [${bpName}`))
      ) {
        const comma = opsLower.indexOf(',');
        const srcReg = comma > 0 ? opsLower.slice(comma + 1).trim() : '';
        if (NON_VOLATILE_REGS.has(srcReg)) {
          prologueVas.push(ins.va);
          if (!savedRegisters.includes(srcReg)) savedRegisters.push(srcReg);
        } else {
          inPrologue = false;
        }
      } else {
        inPrologue = false;
      }
    }

    // Non-prologue SP adjustments
    if (spDelta === 0) {
      if (m === 'push') {
        spDelta = -wordSize;
      } else if (m === 'pop') {
        spDelta = wordSize;
      } else if (
        (m === 'sub' || m === 'add') &&
        (opsLower.startsWith(`${spName},`) || opsLower.startsWith('rsp,') || opsLower.startsWith('esp,'))
      ) {
        const parts = opsLower.split(',');
        const imm = parts.length === 2 ? parseHexOrDecImmediate(parts[1]) : null;
        if (imm !== null) {
          spDelta = m === 'sub' ? -imm : imm;
        }
      } else if (m === 'leave') {
        spDelta = frameAnchorSp - cumulativeSp + wordSize;
      } else if (
        m === 'mov' &&
        (opsLower === `${spName}, ${bpName}` || opsLower === 'rsp, rbp' || opsLower === 'esp, ebp')
      ) {
        spDelta = frameAnchorSp - cumulativeSp;
      } else if (m === 'ret') {
        spDelta = wordSize;
      }
    }

    cumulativeSp += spDelta;

    const phase: 'prologue' | 'body' | 'epilogue' = prologueVas.includes(ins.va)
      ? 'prologue'
      : epilogueIndexSet.has(idx)
        ? 'epilogue'
        : 'body';

    spTrace.push({
      va: ins.va,
      text: `${ins.mnemonic} ${ins.operands}`.trim(),
      spDelta,
      cumulativeSp,
      phase,
    });

    // 3. Extract memory operand stack references `[rbp - 0x18]`, `[rbp + 0x10]`, `[rsp + 0x20]`
    const memMatch = /\[(rbp|ebp|rsp|esp)(?:\s*([+-])\s*(0x[0-9a-f]+|[0-9]+))?\]/i.exec(ops);
    if (memMatch && phase === 'body') {
      const baseReg = memMatch[1].toLowerCase();
      const sign = memMatch[2] === '-' ? -1 : 1;
      const rawDisp = memMatch[3] ? parseHexOrDecImmediate(memMatch[3]) ?? 0 : 0;
      const signedDisp = sign * rawDisp;

      const signChar = signedDisp < 0 ? '-' : '+';
      const absHex = `0x${Math.abs(signedDisp).toString(16)}`;
      const displayOffset = signedDisp === 0 ? `[${baseReg}]` : `[${baseReg} ${signChar} ${absHex}]`;
      const key = `${baseReg}:${signedDisp}`;

      const isArg =
        (baseReg === bpName && signedDisp >= 2 * wordSize) ||
        (!usesFramePointer && baseReg === spName && signedDisp > localAreaBytes + savedRegisters.length * wordSize);

      const isShadow =
        isWin64 &&
        ((baseReg === bpName && signedDisp >= 2 * wordSize && signedDisp < 2 * wordSize + 0x20) ||
          (!usesFramePointer && baseReg === spName && signedDisp >= localAreaBytes && signedDisp < localAreaBytes + 0x20 && hasCall));

      const role: StackSlotItem['role'] = isShadow
        ? 'shadow_space'
        : isArg
          ? 'caller_arg'
          : 'local_var';

      const slotSize = opsLower.includes('byte ptr')
        ? 1
        : opsLower.includes('word ptr') && !opsLower.includes('dword') && !opsLower.includes('qword')
          ? 2
          : opsLower.includes('dword ptr')
            ? 4
            : wordSize;

      const label =
        role === 'caller_arg'
          ? `arg_${Math.abs(signedDisp).toString(16)}`
          : role === 'shadow_space'
            ? `home_slot_${Math.abs(signedDisp).toString(16)}`
            : `var_${Math.abs(signedDisp).toString(16)}`;

      const hint = ins.stringPreview ?? ins.symbolComment;

      const existing = slotMap.get(key);
      if (existing) {
        if (!existing.refVas.includes(ins.va)) existing.refVas.push(ins.va);
        if (!existing.hint && hint) existing.hint = hint;
      } else {
        slotMap.set(key, {
          offsetFromFrame: signedDisp,
          displayOffset,
          size: slotSize,
          role,
          label,
          hint,
          refVas: [ins.va],
        });
      }
    }
  }

  // Build canonical High-to-Low address stack slot diagram
  const shadowSpaceBytes = isWin64 && (hasCall || localAreaBytes >= 0x20) ? 32 : 0;
  const slots: StackSlotItem[] = [];

  if (shadowSpaceBytes > 0) {
    slots.push({
      offsetFromFrame: usesFramePointer ? 16 : localAreaBytes + savedRegisters.length * wordSize + wordSize,
      displayOffset: usesFramePointer ? `[${bpName} + 0x10..0x2f]` : `[entry_sp + 0x8..0x27]`,
      size: 32,
      role: 'shadow_space',
      label: 'Win64 Homing / Shadow Space (rcx, rdx, r8, r9)',
      refVas: [],
    });
  }

  // Return address pushed by CALL
  slots.push({
    offsetFromFrame: usesFramePointer ? wordSize : localAreaBytes + savedRegisters.length * wordSize,
    displayOffset: usesFramePointer
      ? `[${bpName} + 0x${wordSize.toString(16)}]`
      : `[${spName} + 0x${(localAreaBytes + savedRegisters.length * wordSize).toString(16)}]`,
    size: wordSize,
    role: 'return_addr',
    label: 'Return Address (Caller RIP)',
    refVas: prologueVas.length > 0 ? [prologueVas[0]] : [fnVa],
  });

  // Saved registers
  for (let i = 0; i < savedRegisters.length; i++) {
    const reg = savedRegisters[i];
    const off = usesFramePointer
      ? (reg === bpName ? 0 : -(i * wordSize))
      : localAreaBytes + (savedRegisters.length - 1 - i) * wordSize;
    const dispText = usesFramePointer
      ? off === 0
        ? `[${bpName}]`
        : `[${bpName} - 0x${Math.abs(off).toString(16)}]`
      : `[${spName} + 0x${off.toString(16)}]`;
    slots.push({
      offsetFromFrame: off,
      displayOffset: dispText,
      size: wordSize,
      role: 'saved_reg',
      label: `Saved ${reg.toUpperCase()}`,
      refVas: prologueVas[i] !== undefined ? [prologueVas[i]] : [],
    });
  }

  // Discovered local & caller arg slots
  for (const item of slotMap.values()) {
    slots.push(item);
  }

  // If localAreaBytes > 0 and no explicit memory operands were touched yet, include the reserved local allocation block
  if (
    localAreaBytes > 0 &&
    !Array.from(slotMap.values()).some((s) => s.role === 'local_var')
  ) {
    slots.push({
      offsetFromFrame: usesFramePointer ? -localAreaBytes : 0,
      displayOffset: usesFramePointer
        ? `[${bpName} - 0x${localAreaBytes.toString(16)}]`
        : `[${spName} + 0x00..0x${(localAreaBytes - 1).toString(16)}]`,
      size: localAreaBytes,
      role: 'local_var',
      label: hasCall && isWin64 && localAreaBytes === 0x28
        ? 'Callee Shadow Space + Alignment Frame (40 B)'
        : `Reserved Local Frame (${localAreaBytes} B)`,
      refVas: prologueVas.length > 0 ? [prologueVas[prologueVas.length - 1]] : [],
    });
  }

  // Sort high memory address -> low memory address
  const roleRank: Record<StackSlotItem['role'], number> = {
    caller_arg: 5,
    shadow_space: 4,
    return_addr: 3,
    saved_reg: 2,
    local_var: 1,
  };
  slots.sort((a, b) => {
    if (roleRank[a.role] !== roleRank[b.role]) {
      return roleRank[b.role] - roleRank[a.role];
    }
    return b.offsetFromFrame - a.offsetFromFrame;
  });

  // 16-byte ABI stack alignment verification at call sites (or steady-state frame body)
  // On x86-64 (both Win64 & SysV), entry RSP is 16n - 8. Before executing `call`, RSP must be 16n (so cumulativeSp % 16 === 0).
  const totalPushed = wordSize + savedRegisters.length * wordSize + localAreaBytes;
  const steadyBodySp = -(totalPushed);
  const abiAligned16 = ctx.meta.arch === 'x64' ? Math.abs(steadyBodySp) % 16 === 0 : true;
  const alignmentNote =
    ctx.meta.arch === 'x64'
      ? abiAligned16
        ? `16-byte ABI aligned (${Math.abs(steadyBodySp)} B total: ${wordSize}B ret + ${savedRegisters.length * wordSize}B pushes + 0x${localAreaBytes.toString(16)} frame)`
        : !hasCall
          ? `Leaf function (${Math.abs(steadyBodySp)} B stack delta; 16B call alignment not required without nested CALL)`
          : `Unaligned before CALL (${Math.abs(steadyBodySp)} B delta mod 16 = ${Math.abs(steadyBodySp) % 16}; expected 0)`
      : `x86 cdecl/stdcall 4-byte stack granularity (${Math.abs(steadyBodySp)} B frame)`;

  let prologueSpan: StackFrameAnalysis['prologueSpan'];
  if (prologueVas.length > 0) {
    const firstP = insns.find((x) => x.va === prologueVas[0]);
    const lastP = insns.find((x) => x.va === prologueVas[prologueVas.length - 1]);
    if (firstP && lastP) {
      prologueSpan = {
        startVa: firstP.va,
        endVa: lastP.va + lastP.size,
        instructionVas: prologueVas,
      };
    }
  }

  const framePointer: StackFrameAnalysis['framePointer'] = usesFramePointer
    ? bpName
    : spName;

  return {
    functionVa: fnVa,
    functionName: fnName,
    framePointer,
    usesFramePointer,
    prologueSpan,
    epilogueSpans,
    savedRegisters,
    localAreaBytes,
    shadowSpaceBytes,
    totalFrameBytes: savedRegisters.length * wordSize + localAreaBytes,
    abiAligned16: abiAligned16 || !hasCall,
    alignmentNote,
    slotsHighToLow: slots,
    spTrace,
  };
}
