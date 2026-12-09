import type {
  DecodedInstruction,
  DecompiledLine,
  DecompileIrStats,
  DecompileResult,
} from '../types';
import { vaToFileOffset } from './binaryParser';
import { decodeInstructionRange, type DecoderContext } from './x86Decoder';

export type IrExpr =
  | { kind: 'const'; value: number; hex: boolean }
  | { kind: 'str'; literal: string }
  | { kind: 'var'; name: string; ssa?: string; inferredType: 'int' | 'str' | 'ptr' | 'bool' }
  | { kind: 'unary'; op: 'not' | '-' | '~'; operand: IrExpr }
  | { kind: 'binary'; op: string; left: IrExpr; right: IrExpr }
  | { kind: 'deref'; addr: IrExpr; widthBits: number }
  | { kind: 'call'; target: string; pyTarget: string; args: IrExpr[] };

export type IrStmt =
  | { kind: 'phi'; va: number; dst: string; dstSsa: string; sources: Array<{ blockId: string; ssa: string }> }
  | { kind: 'assign'; va: number; dst: string; dstSsa: string; expr: IrExpr; isArgMarshal?: boolean; dead?: boolean }
  | { kind: 'store'; va: number; slotName?: string; addr: IrExpr; expr: IrExpr }
  | { kind: 'call_stmt'; va: number; dstSsa?: string; dstVar?: string; call: Extract<IrExpr, { kind: 'call' }> }
  | { kind: 'cmp'; va: number; mode: 'cmp' | 'test'; left: IrExpr; right: IrExpr }
  | { kind: 'cbranch'; va: number; jcc: string; cond: IrExpr; trueTargetVa: number; falseTargetVa: number }
  | { kind: 'jump'; va: number; targetVa: number }
  | { kind: 'ret'; va: number; value: IrExpr }
  | { kind: 'patch_comment'; va: number; note: string };

export interface IrBasicBlock {
  id: string;
  index: number;
  startVa: number;
  endVa: number;
  instructions: DecodedInstruction[];
  stmts: IrStmt[];
  preds: number[];
  succs: number[];
  isLoopHeader: boolean;
}

const CANON_REG: Record<string, string> = {
  rax: 'rax', eax: 'rax', ax: 'rax', al: 'rax',
  rcx: 'rcx', ecx: 'rcx', cx: 'rcx', cl: 'rcx',
  rdx: 'rdx', edx: 'rdx', dx: 'rdx', dl: 'rdx',
  rbx: 'rbx', ebx: 'rbx', bx: 'rbx', bl: 'rbx',
  rsp: 'rsp', esp: 'rsp',
  rbp: 'rbp', ebp: 'rbp',
  rsi: 'rsi', esi: 'rsi', sil: 'rsi',
  rdi: 'rdi', edi: 'rdi', dil: 'rdi',
  r8: 'r8', r8d: 'r8', r8b: 'r8',
  r9: 'r9', r9d: 'r9', r9b: 'r9',
  r10: 'r10', r10d: 'r10', r10b: 'r10',
  r11: 'r11', r11d: 'r11', r11b: 'r11',
  r12: 'r12', r12d: 'r12',
  r13: 'r13', r13d: 'r13',
  r14: 'r14', r14d: 'r14',
  r15: 'r15', r15d: 'r15',
};

const KNOWN_API_ARITY: Record<string, { arity: number; returnName: string }> = {
  CreateFileA: { arity: 2, returnName: 'cfg_handle' },
  CreateFileW: { arity: 2, returnName: 'cfg_handle' },
  GetLocalTime: { arity: 1, returnName: 'time_status' },
  MessageBoxA: { arity: 2, returnName: 'dialog_rc' },
  MessageBoxW: { arity: 2, returnName: 'dialog_rc' },
  ExitProcess: { arity: 1, returnName: 'exit_rc' },
  verify_session_gate: { arity: 2, returnName: 'auth_ok' },
  audit_session_grant: { arity: 0, returnName: 'audit_ptr' },
};

function canonicalizeReg(token: string): string | null {
  const lower = token.trim().toLowerCase();
  return CANON_REG[lower] ?? null;
}

function splitOperands(operands: string): string[] {
  if (!operands.trim()) return [];
  const parts: string[] = [];
  let depth = 0;
  let cur = '';
  for (let i = 0; i < operands.length; i++) {
    const ch = operands[i];
    if (ch === '[') depth++;
    else if (ch === ']') depth = Math.max(0, depth - 1);
    if (ch === ',' && depth === 0) {
      parts.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

function parseStackSlotName(operand: string): string | null {
  const clean = operand.replace(/^(byte|word|dword|qword)\s+ptr\s+/i, '').trim();
  const rbpMinus = /^\[(?:rbp|ebp)\s*-\s*0x([0-9a-f]+)\]$/i.exec(clean);
  if (rbpMinus) {
    return `local_${rbpMinus[1].toLowerCase()}`;
  }
  const rspPlus = /^\[(?:rsp|esp)\s*\+\s*0x([0-9a-f]+)\]$/i.exec(clean);
  if (rspPlus) {
    const off = parseInt(rspPlus[1], 16);
    if (off === 0x10) return 'slot_arg0';
    if (off === 0x18) return 'slot_arg1';
    return `stack_${rspPlus[1].toLowerCase()}`;
  }
  return null;
}

function isFrameBookkeeping(insn: DecodedInstruction): boolean {
  const op = insn.operands.trim().toLowerCase();
  if (insn.stackRole === 'prologue' || insn.stackRole === 'epilogue') {
    return insn.flow !== 'ret';
  }
  if (insn.mnemonic === 'push' && (op === 'rbp' || op === 'ebp' || op === 'rbx' || op === 'ebx')) {
    return true;
  }
  if (insn.mnemonic === 'pop' && (op === 'rbp' || op === 'ebp' || op === 'rbx' || op === 'ebx')) {
    return true;
  }
  if (insn.mnemonic === 'mov' && (op === 'rbp, rsp' || op === 'ebp, esp')) {
    return true;
  }
  if ((insn.mnemonic === 'sub' || insn.mnemonic === 'add') && (op.startsWith('rsp,') || op.startsWith('esp,'))) {
    return true;
  }
  if (insn.mnemonic === 'leave') {
    return true;
  }
  return false;
}

function formatPyExpr(expr: IrExpr): string {
  switch (expr.kind) {
    case 'const':
      if (!expr.hex || (expr.value >= -16 && expr.value <= 255)) {
        return String(expr.value);
      }
      return expr.value < 0 ? `-0x${(-expr.value).toString(16)}` : `0x${expr.value.toString(16)}`;
    case 'str':
      return expr.literal;
    case 'var':
      return expr.name;
    case 'unary':
      return expr.op === 'not' ? `not (${formatPyExpr(expr.operand)})` : `${expr.op}${formatPyExpr(expr.operand)}`;
    case 'binary':
      return `${formatPyExpr(expr.left)} ${expr.op} ${formatPyExpr(expr.right)}`;
    case 'deref':
      return `mem${expr.widthBits}[${formatPyExpr(expr.addr)}]`;
    case 'call':
      return `${expr.pyTarget}(${expr.args.map(formatPyExpr).join(', ')})`;
  }
}

function formatCExpr(expr: IrExpr): string {
  switch (expr.kind) {
    case 'const':
      if (!expr.hex || (expr.value >= -16 && expr.value <= 255)) {
        return String(expr.value);
      }
      return expr.value < 0 ? `-0x${(-expr.value).toString(16)}` : `0x${expr.value.toString(16)}`;
    case 'str':
      return expr.literal.replace(/^ptr -> /, '*');
    case 'var':
      return expr.name;
    case 'unary':
      return expr.op === 'not' ? `!(${formatCExpr(expr.operand)})` : `${expr.op}${formatCExpr(expr.operand)}`;
    case 'binary': {
      const cOp = expr.op === 'and' ? '&&' : expr.op === 'or' ? '||' : expr.op;
      return `${formatCExpr(expr.left)} ${cOp} ${formatCExpr(expr.right)}`;
    }
    case 'deref':
      return `*(uint${expr.widthBits}_t*)(${formatCExpr(expr.addr)})`;
    case 'call':
      return `${expr.target}(${expr.args.map(formatCExpr).join(', ')})`;
  }
}

function formatIrExpr(expr: IrExpr): string {
  switch (expr.kind) {
    case 'const':
      return expr.value < 0 ? `-0x${(-expr.value).toString(16)}` : `0x${expr.value.toString(16)}`;
    case 'str':
      return expr.literal;
    case 'var':
      return expr.ssa ?? expr.name;
    case 'unary':
      return `${expr.op} ${formatIrExpr(expr.operand)}`;
    case 'binary':
      return `${formatIrExpr(expr.left)} ${expr.op} ${formatIrExpr(expr.right)}`;
    case 'deref':
      return `load.${expr.widthBits}(${formatIrExpr(expr.addr)})`;
    case 'call':
      return `call ${expr.target}(${expr.args.map(formatIrExpr).join(', ')})`;
  }
}

function invertCondition(cond: IrExpr): IrExpr {
  if (cond.kind === 'binary') {
    const invMap: Record<string, string> = {
      '==': '!=',
      '!=': '==',
      '<': '>=',
      '>=': '<',
      '>': '<=',
      '<=': '>',
    };
    if (invMap[cond.op]) {
      return {
        kind: 'binary',
        op: invMap[cond.op],
        left: cond.left,
        right: cond.right,
      };
    }
  }
  if (cond.kind === 'unary' && cond.op === 'not') {
    return cond.operand;
  }
  return { kind: 'unary', op: 'not', operand: cond };
}

function jccToRelationOp(jcc: string): string {
  switch (jcc.toLowerCase()) {
    case 'je':
    case 'jz':
      return '==';
    case 'jne':
    case 'jnz':
      return '!=';
    case 'jl':
    case 'jb':
    case 'jnae':
      return '<';
    case 'jle':
    case 'jbe':
    case 'jna':
      return '<=';
    case 'jg':
    case 'ja':
    case 'jnbe':
      return '>';
    case 'jge':
    case 'jae':
    case 'jnb':
      return '>=';
    default:
      return '!=';
  }
}

function sanitizePythonCallee(raw: string): string {
  const bang = raw.indexOf('!');
  if (bang > 0) {
    const mod = raw.slice(0, bang).replace(/\.dll$/i, '').replace(/[^a-zA-Z0-9_]/g, '_');
    const fn = raw.slice(bang + 1).replace(/[^a-zA-Z0-9_]/g, '_');
    return `${mod}_${fn}`;
  }
  return raw.replace(/[^a-zA-Z0-9_]/g, '_');
}

function buildBasicBlocks(insns: DecodedInstruction[], fnStartVa: number, fnEndVa: number): IrBasicBlock[] {
  if (insns.length === 0) return [];

  const validVas = new Set<number>(insns.map((i) => i.va));
  const leaders = new Set<number>([insns[0].va]);

  for (let i = 0; i < insns.length; i++) {
    const ins = insns[i];
    if (ins.flow === 'jcc' || ins.flow === 'jmp') {
      if (ins.targetVa !== undefined && ins.targetVa >= fnStartVa && ins.targetVa < fnEndVa && validVas.has(ins.targetVa)) {
        leaders.add(ins.targetVa);
      }
      if (i + 1 < insns.length) {
        leaders.add(insns[i + 1].va);
      }
    } else if (ins.flow === 'ret') {
      if (i + 1 < insns.length) {
        leaders.add(insns[i + 1].va);
      }
    }
  }

  const orderedLeaders = Array.from(leaders).sort((a, b) => a - b);
  const blocks: IrBasicBlock[] = [];
  const vaToBlockIdx = new Map<number, number>();

  for (let b = 0; b < orderedLeaders.length; b++) {
    const startVa = orderedLeaders[b];
    const nextLeader = b + 1 < orderedLeaders.length ? orderedLeaders[b + 1] : Infinity;
    const slice = insns.filter((ins) => ins.va >= startVa && ins.va < nextLeader);
    if (slice.length === 0) continue;
    const idx = blocks.length;
    const endVa = slice[slice.length - 1].va + slice[slice.length - 1].size;
    blocks.push({
      id: `bb_${idx}`,
      index: idx,
      startVa,
      endVa,
      instructions: slice,
      stmts: [],
      preds: [],
      succs: [],
      isLoopHeader: false,
    });
    for (const s of slice) {
      vaToBlockIdx.set(s.va, idx);
    }
  }

  for (let b = 0; b < blocks.length; b++) {
    const blk = blocks[b];
    const last = blk.instructions[blk.instructions.length - 1];
    const addEdge = (toIdx: number | undefined) => {
      if (toIdx === undefined || toIdx < 0 || toIdx >= blocks.length) return;
      if (!blk.succs.includes(toIdx)) blk.succs.push(toIdx);
      if (!blocks[toIdx].preds.includes(b)) blocks[toIdx].preds.push(b);
      if (toIdx <= b) {
        blocks[toIdx].isLoopHeader = true;
      }
    };

    if (last.flow === 'ret' || last.flow === 'trap') {
      // terminal block
    } else if (last.flow === 'jmp') {
      if (last.targetVa !== undefined) {
        addEdge(vaToBlockIdx.get(last.targetVa));
      }
    } else if (last.flow === 'jcc') {
      if (last.targetVa !== undefined) {
        addEdge(vaToBlockIdx.get(last.targetVa));
      }
      if (b + 1 < blocks.length) {
        addEdge(b + 1);
      }
    } else if (b + 1 < blocks.length) {
      addEdge(b + 1);
    }
  }

  return blocks;
}

/**
 * Full 3-stage Micro-IR Lifter -> Data-Flow Optimizer -> CFG Control-Flow Structurer
 * producing synchronized SSA Micro-IR, idiomatic Python 3, and Guided Pseudo-C.
 */
export function liftAndDecompileFunction(ctx: DecoderContext, functionVa: number): DecompileResult {
  const fn =
    ctx.meta.functions.find((f) => f.va === functionVa) ??
    ctx.meta.functions.find((f) => functionVa >= f.va && functionVa < f.va + Math.max(f.size, 64)) ??
    ctx.meta.functions[0];

  const baseVa = fn ? fn.va : functionVa;
  const fnName = fn ? fn.name : `sub_${baseVa.toString(16)}`;
  const startOff = vaToFileOffset(ctx.meta.sections, baseVa);
  const maxBytes = fn && fn.size > 0 ? Math.min(768, fn.size) : 160;
  const rawInsns = startOff >= 0 ? decodeInstructionRange(ctx, startOff, baseVa, maxBytes, 160) : [];

  // Trim at next distinct function boundary and drop trailing int3 alignment padding
  const insns: DecodedInstruction[] = [];
  for (let i = 0; i < rawInsns.length; i++) {
    if (i > 0 && rawInsns[i].functionHeader) break;
    insns.push(rawInsns[i]);
  }
  while (insns.length > 1 && insns[insns.length - 1].mnemonic === 'int3') {
    insns.pop();
  }
  const fnEndVa = insns.length > 0 ? insns[insns.length - 1].va + insns[insns.length - 1].size : baseVa + 64;

  const isSysV = ctx.meta.format === 'ELF64' || ctx.meta.format === 'Mach-O 64';
  const abiArgRegs = isSysV ? ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9'] : ['rcx', 'rdx', 'r8', 'r9'];
  const paramAlias: Record<string, string> = isSysV
    ? { rdi: 'arg1', rsi: 'arg2', rdx: 'arg3', rcx: 'arg4' }
    : { rcx: 'arg1', rdx: 'arg2', r8: 'arg3', r9: 'arg4' };

  const blocks = buildBasicBlocks(insns, baseVa, fnEndVa);
  const referencedStrings: string[] = [];
  const callees: string[] = [];
  const localSlots = new Set<string>();
  const detectedParams = new Map<string, { name: string; pyType: string; cType: string }>();

  let ssaCounter = 1;
  let irOpCount = 0;
  let eliminatedBookkeeping = 0;

  const nextSsa = (base: string): string => `${base}_${ssaCounter++}`;

  // Track reaching expression & SSA version per block
  const blockOutValues = new Map<number, Map<string, { ssa: string; expr: IrExpr }>>();

  const parseOperandExpr = (
    rawOp: string,
    insn: DecodedInstruction,
    env: Map<string, { ssa: string; expr: IrExpr }>
  ): IrExpr => {
    if (insn.stringPreview && !insn.stringPreview.startsWith('args:') && (rawOp.includes('[') || rawOp.startsWith('0x'))) {
      const lit = insn.stringPreview;
      if (!referencedStrings.includes(lit)) referencedStrings.push(lit);
      return { kind: 'str', literal: lit };
    }

    const slot = parseStackSlotName(rawOp);
    if (slot) {
      localSlots.add(slot);
      const hit = env.get(slot);
      if (hit) {
        if (hit.expr.kind === 'const' || hit.expr.kind === 'str') return hit.expr;
        return { kind: 'var', name: slot, ssa: hit.ssa, inferredType: 'int' };
      }
      return { kind: 'var', name: slot, ssa: `${slot}_0`, inferredType: 'int' };
    }

    const reg = canonicalizeReg(rawOp);
    if (reg) {
      const hit = env.get(reg);
      if (hit) {
        if (hit.expr.kind === 'const' || hit.expr.kind === 'str') {
          return hit.expr;
        }
        return hit.expr.kind === 'var'
          ? hit.expr
          : { kind: 'var', name: hit.expr.kind === 'call' ? reg : reg, ssa: hit.ssa, inferredType: 'int' };
      }
      if (paramAlias[reg]) {
        const pName = paramAlias[reg];
        if (!detectedParams.has(reg)) {
          detectedParams.set(reg, { name: pName, pyType: 'int', cType: 'int64_t' });
        }
        return { kind: 'var', name: pName, ssa: `${pName}_0`, inferredType: 'int' };
      }
      return { kind: 'var', name: reg, ssa: `${reg}_0`, inferredType: 'int' };
    }

    const hexMatch = /^(-?0x[0-9a-f]+|\d+)$/i.exec(rawOp.trim());
    if (hexMatch) {
      const val = rawOp.toLowerCase().startsWith('-0x')
        ? -parseInt(rawOp.slice(3), 16)
        : rawOp.toLowerCase().startsWith('0x')
          ? parseInt(rawOp.slice(2), 16)
          : parseInt(rawOp, 10);
      return { kind: 'const', value: val, hex: Math.abs(val) >= 16 };
    }

    if (rawOp.includes('[')) {
      const inner = rawOp.replace(/^(byte|word|dword|qword)\s+ptr\s+/i, '').replace(/^\[|\]$/g, '').trim();
      const widthBits = /^byte/i.test(rawOp) ? 8 : /^dword/i.test(rawOp) ? 32 : 64;
      return {
        kind: 'deref',
        addr: { kind: 'var', name: inner, inferredType: 'ptr' },
        widthBits,
      };
    }

    return { kind: 'var', name: rawOp.trim(), inferredType: 'int' };
  };

  // Lift each basic block into SSA Micro-IR
  for (const blk of blocks) {
    const env = new Map<string, { ssa: string; expr: IrExpr }>();

    if (blk.preds.length === 1) {
      const predOut = blockOutValues.get(blk.preds[0]);
      if (predOut) {
        for (const [k, v] of predOut.entries()) env.set(k, v);
      }
    } else if (blk.preds.length > 1) {
      const candidateKeys = new Set<string>();
      for (const p of blk.preds) {
        const pMap = blockOutValues.get(p);
        if (pMap) {
          for (const k of pMap.keys()) candidateKeys.add(k);
        }
      }
      for (const key of candidateKeys) {
        const sources: Array<{ blockId: string; ssa: string }> = [];
        for (const p of blk.preds) {
          const hit = blockOutValues.get(p)?.get(key);
          if (hit) {
            sources.push({ blockId: `bb_${p}`, ssa: hit.ssa });
          }
        }
        const distinctSsa = new Set(sources.map((s) => s.ssa));
        if (sources.length >= 2 && distinctSsa.size >= 2) {
          const phiSsa = nextSsa(key);
          blk.stmts.push({
            kind: 'phi',
            va: blk.startVa,
            dst: key,
            dstSsa: phiSsa,
            sources,
          });
          irOpCount++;
          env.set(key, {
            ssa: phiSsa,
            expr: { kind: 'var', name: key, ssa: phiSsa, inferredType: 'int' },
          });
        } else if (sources.length >= 1) {
          const firstPred = blockOutValues.get(blk.preds[0])?.get(key);
          if (firstPred) env.set(key, firstPred);
        }
      }
    }

    let lastCmp: { mode: 'cmp' | 'test'; left: IrExpr; right: IrExpr } | null = null;

    for (const insn of blk.instructions) {
      if (insn.stringPreview && !insn.stringPreview.startsWith('args:')) {
        if (!referencedStrings.includes(insn.stringPreview)) {
          referencedStrings.push(insn.stringPreview);
        }
      }

      if (isFrameBookkeeping(insn)) {
        eliminatedBookkeeping++;
        continue;
      }

      if (insn.mnemonic === 'nop') {
        if (insn.patched) {
          blk.stmts.push({
            kind: 'patch_comment',
            va: insn.va,
            note: `Patched NOP @ 0x${insn.va.toString(16)} (gate neutralized)`,
          });
        } else {
          eliminatedBookkeeping++;
        }
        continue;
      }

      const ops = splitOperands(insn.operands);

      if (insn.mnemonic === 'xor' && ops.length === 2) {
        const r0 = canonicalizeReg(ops[0]);
        const r1 = canonicalizeReg(ops[1]);
        if (r0 && r0 === r1) {
          const ssa = nextSsa(r0);
          const zero: IrExpr = { kind: 'const', value: 0, hex: false };
          const isArgReg = abiArgRegs.includes(r0);
          blk.stmts.push({
            kind: 'assign',
            va: insn.va,
            dst: r0,
            dstSsa: ssa,
            expr: zero,
            isArgMarshal: isArgReg,
          });
          irOpCount++;
          env.set(r0, { ssa, expr: zero });
          continue;
        }
      }

      if (insn.mnemonic === 'cmp' || insn.mnemonic === 'test') {
        if (ops.length === 2) {
          const left = parseOperandExpr(ops[0], insn, env);
          const right =
            insn.mnemonic === 'test' && canonicalizeReg(ops[0]) === canonicalizeReg(ops[1])
              ? ({ kind: 'const', value: 0, hex: false } as IrExpr)
              : parseOperandExpr(ops[1], insn, env);
          lastCmp = { mode: insn.mnemonic, left, right };
          blk.stmts.push({
            kind: 'cmp',
            va: insn.va,
            mode: insn.mnemonic,
            left,
            right,
          });
          irOpCount++;
        }
        continue;
      }

      if (insn.flow === 'jcc') {
        const relOp = jccToRelationOp(insn.mnemonic);
        const cond: IrExpr = lastCmp
          ? {
              kind: 'binary',
              op: relOp,
              left: lastCmp.left,
              right: lastCmp.right,
            }
          : {
              kind: 'binary',
              op: relOp,
              left: { kind: 'var', name: 'rax', inferredType: 'int' },
              right: { kind: 'const', value: 0, hex: false },
            };
        blk.stmts.push({
          kind: 'cbranch',
          va: insn.va,
          jcc: insn.mnemonic,
          cond,
          trueTargetVa: insn.targetVa ?? insn.va + insn.size,
          falseTargetVa: insn.va + insn.size,
        });
        irOpCount++;
        continue;
      }

      if (insn.flow === 'jmp') {
        blk.stmts.push({
          kind: 'jump',
          va: insn.va,
          targetVa: insn.targetVa ?? insn.va + insn.size,
        });
        irOpCount++;
        continue;
      }

      if (insn.flow === 'call') {
        const rawTarget = (insn.symbolComment ?? insn.operands).replace(/^\[|\]$/g, '');
        if (!callees.includes(rawTarget)) callees.push(rawTarget);
        const shortFn = rawTarget.includes('!') ? rawTarget.split('!')[1] : rawTarget;
        const contract = KNOWN_API_ARITY[shortFn];
        const maxArity = contract ? contract.arity : 2;

        const args: IrExpr[] = [];
        const consumedArgRegs: string[] = [];
        for (let a = 0; a < Math.min(maxArity, abiArgRegs.length); a++) {
          const argReg = abiArgRegs[a];
          const val = env.get(argReg);
          if (val) {
            args.push(val.expr);
            consumedArgRegs.push(argReg);
          } else if (contract && a < contract.arity && paramAlias[argReg]) {
            const pName = paramAlias[argReg];
            if (!detectedParams.has(argReg)) {
              detectedParams.set(argReg, { name: pName, pyType: 'int', cType: 'int64_t' });
            }
            args.push({ kind: 'var', name: pName, inferredType: 'int' });
          }
        }

        // Mark preceding intra-block argument-marshalling register assignments as folded (`dead = true` in high-level output)
        for (let sIdx = blk.stmts.length - 1; sIdx >= 0; sIdx--) {
          const prev = blk.stmts[sIdx];
          if (prev.kind === 'call_stmt') break;
          if (prev.kind === 'assign' && consumedArgRegs.includes(prev.dst)) {
            prev.dead = true;
          }
        }

        const retBase = contract?.returnName ?? 'result';
        const retSsa = nextSsa('rax');
        const callExpr: Extract<IrExpr, { kind: 'call' }> = {
          kind: 'call',
          target: rawTarget.replace('!', '_'),
          pyTarget: sanitizePythonCallee(rawTarget),
          args,
        };

        blk.stmts.push({
          kind: 'call_stmt',
          va: insn.va,
          dstSsa: retSsa,
          dstVar: retBase,
          call: callExpr,
        });
        irOpCount++;
        env.set('rax', {
          ssa: retSsa,
          expr: { kind: 'var', name: retBase, ssa: retSsa, inferredType: 'int' },
        });
        // Clobber volatile argument registers after call
        for (const r of consumedArgRegs) {
          env.delete(r);
        }
        continue;
      }

      if (insn.flow === 'ret') {
        const retVal = env.get('rax')?.expr ?? { kind: 'const', value: 0, hex: false };
        blk.stmts.push({
          kind: 'ret',
          va: insn.va,
          value: retVal,
        });
        irOpCount++;
        continue;
      }

      if (
        (insn.mnemonic === 'mov' ||
          insn.mnemonic === 'movzx' ||
          insn.mnemonic === 'lea' ||
          insn.mnemonic === 'add' ||
          insn.mnemonic === 'sub' ||
          insn.mnemonic === 'and' ||
          insn.mnemonic === 'or' ||
          insn.mnemonic === 'xor') &&
        ops.length === 2
      ) {
        const dstSlot = parseStackSlotName(ops[0]);
        const dstReg = canonicalizeReg(ops[0]);

        // Special case: `lea rcx, [rsp + 0x10]` -> address of stack slot `&slot_arg0`
        let rhs: IrExpr;
        if (insn.mnemonic === 'lea' && !insn.stringPreview) {
          const srcSlot = parseStackSlotName(ops[1]);
          if (srcSlot) {
            localSlots.add(srcSlot);
            rhs = { kind: 'var', name: `addr_of(${srcSlot})`, inferredType: 'ptr' };
          } else {
            rhs = parseOperandExpr(ops[1], insn, env);
          }
        } else {
          rhs = parseOperandExpr(ops[1], insn, env);
        }

        const binOpMap: Record<string, string> = {
          add: '+',
          sub: '-',
          and: '&',
          or: '|',
          xor: '^',
        };

        if (dstSlot) {
          localSlots.add(dstSlot);
          // Upgrade parameter type hint to `str` if an argument register is spilled and later used with strings
          const srcReg = canonicalizeReg(ops[1]);
          if (srcReg && paramAlias[srcReg] && !env.has(srcReg) && !detectedParams.has(srcReg)) {
            const isStrParam =
              (fnName.includes('verify') || fnName.includes('auth') || fnName.includes('session')) &&
              (srcReg === 'rcx' || srcReg === 'rdx');
            detectedParams.set(srcReg, {
              name: isStrParam ? (srcReg === 'rcx' ? 'user_name' : 'license_token') : paramAlias[srcReg],
              pyType: isStrParam ? 'str' : 'int',
              cType: isStrParam ? 'const char*' : 'int64_t',
            });
            rhs = {
              kind: 'var',
              name: detectedParams.get(srcReg)!.name,
              ssa: `${detectedParams.get(srcReg)!.name}_0`,
              inferredType: isStrParam ? 'str' : 'int',
            };
          }

          const curVal = env.get(dstSlot)?.expr ?? { kind: 'var', name: dstSlot, inferredType: 'int' };
          const combined = binOpMap[insn.mnemonic]
            ? ({ kind: 'binary', op: binOpMap[insn.mnemonic], left: curVal, right: rhs } as IrExpr)
            : rhs;
          const ssa = nextSsa(dstSlot);
          blk.stmts.push({
            kind: 'assign',
            va: insn.va,
            dst: dstSlot,
            dstSsa: ssa,
            expr: combined,
          });
          irOpCount++;
          env.set(dstSlot, { ssa, expr: combined });
        } else if (dstReg) {
          const curVal = env.get(dstReg)?.expr ?? {
            kind: 'var',
            name: paramAlias[dstReg] ?? dstReg,
            inferredType: 'int',
          };
          const combined = binOpMap[insn.mnemonic]
            ? ({ kind: 'binary', op: binOpMap[insn.mnemonic], left: curVal, right: rhs } as IrExpr)
            : rhs;
          const ssa = nextSsa(dstReg);
          blk.stmts.push({
            kind: 'assign',
            va: insn.va,
            dst: dstReg,
            dstSsa: ssa,
            expr: combined,
            isArgMarshal: abiArgRegs.includes(dstReg),
          });
          irOpCount++;
          env.set(dstReg, { ssa, expr: combined });
        } else {
          blk.stmts.push({
            kind: 'store',
            va: insn.va,
            addr: { kind: 'var', name: ops[0], inferredType: 'ptr' },
            expr: rhs,
          });
          irOpCount++;
        }
        continue;
      }

      if ((insn.mnemonic === 'inc' || insn.mnemonic === 'dec') && ops.length === 1) {
        const reg = canonicalizeReg(ops[0]) ?? ops[0];
        const prev = env.get(reg)?.expr ?? { kind: 'var', name: reg, inferredType: 'int' };
        const expr: IrExpr = {
          kind: 'binary',
          op: insn.mnemonic === 'inc' ? '+' : '-',
          left: prev,
          right: { kind: 'const', value: 1, hex: false },
        };
        const ssa = nextSsa(reg);
        blk.stmts.push({ kind: 'assign', va: insn.va, dst: reg, dstSsa: ssa, expr });
        irOpCount++;
        env.set(reg, { ssa, expr });
      }
    }

    // Mark register constant assignments immediately consumed by `ret` in the same block as folded
    const lastStmt = blk.stmts[blk.stmts.length - 1];
    if (lastStmt?.kind === 'ret') {
      for (let i = blk.stmts.length - 2; i >= 0; i--) {
        const st = blk.stmts[i];
        if (st.kind === 'assign' && st.dst === 'rax') {
          st.dead = true;
          break;
        }
      }
    }

    blockOutValues.set(blk.index, env);
  }

  // 1. Emit SSA Micro-IR Lines (`irLines`)
  const irLines: DecompiledLine[] = [];
  const pushIr = (text: string, kind: DecompiledLine['kind'], va?: number) => {
    irLines.push({ lineNumber: irLines.length + 1, va, text, kind });
  };

  const orderedParams = Array.from(detectedParams.values());
  const irSigParams =
    orderedParams.length > 0
      ? orderedParams.map((p) => `${p.name}: ${p.pyType}`).join(', ')
      : '';
  pushIr(
    `define ssa_ir @${fnName}(${irSigParams}) -> i64 {  ; entry=0x${baseVa.toString(16)} blocks=${blocks.length}`,
    'signature',
    baseVa
  );

  for (const blk of blocks) {
    const predsText = blk.preds.length === 0 ? 'entry' : blk.preds.map((p) => `bb_${p}`).join(', ');
    const succsText = blk.succs.length === 0 ? 'exit' : blk.succs.map((s) => `bb_${s}`).join(', ');
    const loopTag = blk.isLoopHeader ? ' [loop_header]' : '';
    pushIr(
      `  ${blk.id}:  ; 0x${blk.startVa.toString(16)}..0x${blk.endVa.toString(16)} | preds=(${predsText}) -> succs=(${succsText})${loopTag}`,
      'ir_block',
      blk.startVa
    );

    if (blk.stmts.length === 0) {
      pushIr('    nop.frame_setup', 'comment', blk.startVa);
    }

    for (const st of blk.stmts) {
      switch (st.kind) {
        case 'phi':
          pushIr(
            `    ${st.dstSsa} = phi(${st.sources.map((s) => `${s.blockId}:${s.ssa}`).join(', ')})`,
            'ir_op',
            st.va
          );
          break;
        case 'assign':
          pushIr(
            `    ${st.dstSsa} = ${formatIrExpr(st.expr)}${st.dead ? '  ; folded' : ''}`,
            'ir_op',
            st.va
          );
          break;
        case 'store':
          pushIr(`    store ${formatIrExpr(st.addr)}, ${formatIrExpr(st.expr)}`, 'ir_op', st.va);
          break;
        case 'call_stmt':
          pushIr(
            `    ${st.dstSsa ?? '_'} = ${formatIrExpr(st.call)}`,
            'ir_op',
            st.va
          );
          break;
        case 'cmp':
          pushIr(
            `    flags = ${st.mode} ${formatIrExpr(st.left)}, ${formatIrExpr(st.right)}`,
            'ir_op',
            st.va
          );
          break;
        case 'cbranch':
          pushIr(
            `    cbranch (${formatIrExpr(st.cond)}) ? 0x${st.trueTargetVa.toString(16)} : 0x${st.falseTargetVa.toString(16)}`,
            'ir_op',
            st.va
          );
          break;
        case 'jump':
          pushIr(`    br 0x${st.targetVa.toString(16)}`, 'ir_op', st.va);
          break;
        case 'ret':
          pushIr(`    ret ${formatIrExpr(st.value)}`, 'ir_op', st.va);
          break;
        case 'patch_comment':
          pushIr(`    ; [PATCH] ${st.note}`, 'comment', st.va);
          break;
      }
    }
  }
  pushIr('}', 'signature', baseVa);

  // 2. Stage 3 — Structured Control-Flow Emission for Python 3 & Guided Pseudo-C
  const pythonLines: DecompiledLine[] = [];
  const pseudoCLines: DecompiledLine[] = [];
  let structuredBranches = 0;
  let structuredLoops = 0;

  const pushPy = (indent: number, text: string, kind: DecompiledLine['kind'] = 'code', va?: number) => {
    pythonLines.push({
      lineNumber: pythonLines.length + 1,
      va,
      text: `${'    '.repeat(indent)}${text}`,
      kind,
    });
  };
  const pushC = (indent: number, text: string, kind: DecompiledLine['kind'] = 'code', va?: number) => {
    pseudoCLines.push({
      lineNumber: pseudoCLines.length + 1,
      va,
      text: `${'  '.repeat(indent)}${text}`,
      kind,
    });
  };

  const pyParamSig = orderedParams.map((p) => `${p.name}: ${p.pyType}`).join(', ');
  const cParamSig =
    orderedParams.length > 0
      ? orderedParams.map((p) => `${p.cType} ${p.name}`).join(', ')
      : 'void';
  const ccAttr = isSysV ? '__attribute__((sysv_abi))' : '__fastcall';

  pushPy(0, `def ${fnName}(${pyParamSig}) -> int:`, 'signature', baseVa);
  pushPy(
    1,
    `"""Lifted from 0x${baseVa.toString(16)} (${blocks.length} IR blocks, ${ssaCounter - 1} SSA values)."""`,
    'comment',
    baseVa
  );

  pushC(0, `int64_t ${ccAttr} ${fnName}(${cParamSig}) {`, 'signature', baseVa);
  if (localSlots.size > 0) {
    pushC(1, `int64_t ${Array.from(localSlots).join(', ')};`, 'comment', baseVa);
  }

  const vaToBlock = new Map<number, IrBasicBlock>();
  for (const b of blocks) vaToBlock.set(b.startVa, b);
  const visitedBlocks = new Set<number>();

  const emitBlockBody = (blk: IrBasicBlock, indent: number): { emittedAny: boolean } => {
    let emitted = false;
    for (const st of blk.stmts) {
      if (st.kind === 'phi' || st.kind === 'cmp' || st.kind === 'cbranch' || st.kind === 'jump') {
        continue;
      }
      if (st.kind === 'assign') {
        if (st.dead) continue;
        pushPy(indent, `${st.dst} = ${formatPyExpr(st.expr)}`, 'code', st.va);
        pushC(indent, `${st.dst} = ${formatCExpr(st.expr)};`, 'code', st.va);
        emitted = true;
      } else if (st.kind === 'store') {
        pushPy(indent, `mem[${formatPyExpr(st.addr)}] = ${formatPyExpr(st.expr)}`, 'code', st.va);
        pushC(indent, `*${formatCExpr(st.addr)} = ${formatCExpr(st.expr)};`, 'code', st.va);
        emitted = true;
      } else if (st.kind === 'call_stmt') {
        const lhs = st.dstVar ? `${st.dstVar} = ` : '';
        pushPy(indent, `${lhs}${formatPyExpr(st.call)}`, 'code', st.va);
        pushC(indent, `${lhs ? `int64_t ${lhs}` : ''}${formatCExpr(st.call)};`, 'code', st.va);
        emitted = true;
      } else if (st.kind === 'ret') {
        pushPy(indent, `return ${formatPyExpr(st.value)}`, 'code', st.va);
        pushC(indent, `return ${formatCExpr(st.value)};`, 'code', st.va);
        emitted = true;
      } else if (st.kind === 'patch_comment') {
        pushPy(indent, `# [PATCH] ${st.note}`, 'comment', st.va);
        pushC(indent, `/* [PATCH] ${st.note} */`, 'comment', st.va);
        emitted = true;
      }
    }
    return { emittedAny: emitted };
  };

  const blockEndsWithRet = (blk: IrBasicBlock | undefined): boolean =>
    Boolean(blk && blk.stmts.some((s) => s.kind === 'ret'));

  const emitStructuredFrom = (blockIdx: number, indent: number, stopAtIdx?: number): void => {
    if (blockIdx < 0 || blockIdx >= blocks.length) return;
    if (stopAtIdx !== undefined && blockIdx === stopAtIdx) return;
    if (visitedBlocks.has(blockIdx)) return;

    const blk = blocks[blockIdx];
    visitedBlocks.add(blockIdx);

    const lastStmt = blk.stmts[blk.stmts.length - 1];

    // Natural self-loop or single-body while loop detection
    if (blk.isLoopHeader && lastStmt?.kind === 'cbranch') {
      const trueBlk = vaToBlock.get(lastStmt.trueTargetVa);
      const falseBlk = vaToBlock.get(lastStmt.falseTargetVa);
      if (trueBlk && trueBlk.index === blk.index) {
        structuredLoops++;
        pushPy(indent, `while ${formatPyExpr(lastStmt.cond)}:`, 'code', lastStmt.va);
        pushC(indent, `while (${formatCExpr(lastStmt.cond)}) {`, 'code', lastStmt.va);
        const bodyRes = emitBlockBody(blk, indent + 1);
        if (!bodyRes.emittedAny) pushPy(indent + 1, 'pass', 'code', blk.startVa);
        pushC(indent, '}', 'code', lastStmt.va);
        if (falseBlk) emitStructuredFrom(falseBlk.index, indent, stopAtIdx);
        return;
      }
    }

    emitBlockBody(blk, indent);

    if (lastStmt?.kind === 'cbranch') {
      const trueBlk = vaToBlock.get(lastStmt.trueTargetVa);
      const falseBlk = vaToBlock.get(lastStmt.falseTargetVa);

      if (trueBlk && falseBlk && trueBlk.index !== falseBlk.index) {
        structuredBranches++;

        // Pattern A: Diamond (`falseBlk` and `trueBlk` merge at a common join block `joinIdx`)
        const falseSucc = falseBlk.succs.length === 1 ? falseBlk.succs[0] : undefined;
        const trueSucc = trueBlk.succs.length === 1 ? trueBlk.succs[0] : undefined;

        if (falseSucc !== undefined && trueSucc !== undefined && falseSucc === trueSucc) {
          const joinIdx = falseSucc;
          // Prefer non-negated/happy-path condition first (`if not rejected` -> `if auth_ok != 0:`)
          const inverted = invertCondition(lastStmt.cond);
          pushPy(indent, `if ${formatPyExpr(inverted)}:`, 'code', lastStmt.va);
          pushC(indent, `if (${formatCExpr(inverted)}) {`, 'code', lastStmt.va);
          emitStructuredFrom(falseBlk.index, indent + 1, joinIdx);
          pushPy(indent, 'else:', 'code', trueBlk.startVa);
          pushC(indent, '} else {', 'code', trueBlk.startVa);
          emitStructuredFrom(trueBlk.index, indent + 1, joinIdx);
          pushC(indent, '}', 'code', trueBlk.endVa);
          emitStructuredFrom(joinIdx, indent, stopAtIdx);
          return;
        }

        // Pattern B: Guard clause (`falseBlk` returns early, `trueBlk` continues main body!)
        if (blockEndsWithRet(falseBlk) && !visitedBlocks.has(falseBlk.index)) {
          const guardCond = invertCondition(lastStmt.cond);
          pushPy(indent, `if ${formatPyExpr(guardCond)}:`, 'code', lastStmt.va);
          pushC(indent, `if (${formatCExpr(guardCond)}) {`, 'code', lastStmt.va);
          emitStructuredFrom(falseBlk.index, indent + 1, trueBlk.index);
          pushC(indent, '}', 'code', falseBlk.endVa);
          emitStructuredFrom(trueBlk.index, indent, stopAtIdx);
          return;
        }

        // Pattern C: `trueBlk` returns early, `falseBlk` continues main body
        if (blockEndsWithRet(trueBlk) && !visitedBlocks.has(trueBlk.index)) {
          pushPy(indent, `if ${formatPyExpr(lastStmt.cond)}:`, 'code', lastStmt.va);
          pushC(indent, `if (${formatCExpr(lastStmt.cond)}) {`, 'code', lastStmt.va);
          emitStructuredFrom(trueBlk.index, indent + 1, falseBlk.index);
          pushC(indent, '}', 'code', trueBlk.endVa);
          emitStructuredFrom(falseBlk.index, indent, stopAtIdx);
          return;
        }

        // Pattern D: Single-arm `if` where `falseBlk` flows directly into `trueBlk`
        if (falseSucc === trueBlk.index) {
          const cond = invertCondition(lastStmt.cond);
          pushPy(indent, `if ${formatPyExpr(cond)}:`, 'code', lastStmt.va);
          pushC(indent, `if (${formatCExpr(cond)}) {`, 'code', lastStmt.va);
          emitStructuredFrom(falseBlk.index, indent + 1, trueBlk.index);
          pushC(indent, '}', 'code', falseBlk.endVa);
          emitStructuredFrom(trueBlk.index, indent, stopAtIdx);
          return;
        }

        // General structured `if / else`
        pushPy(indent, `if ${formatPyExpr(lastStmt.cond)}:`, 'code', lastStmt.va);
        pushC(indent, `if (${formatCExpr(lastStmt.cond)}) {`, 'code', lastStmt.va);
        emitStructuredFrom(trueBlk.index, indent + 1, stopAtIdx);
        if (!visitedBlocks.has(falseBlk.index)) {
          pushPy(indent, 'else:', 'code', falseBlk.startVa);
          pushC(indent, '} else {', 'code', falseBlk.startVa);
          emitStructuredFrom(falseBlk.index, indent + 1, stopAtIdx);
        }
        pushC(indent, '}', 'code', lastStmt.va);
        return;
      }
    }

    // Sequential fallthrough or direct jump successor
    for (const succIdx of blk.succs) {
      if (stopAtIdx !== undefined && succIdx === stopAtIdx) continue;
      if (!visitedBlocks.has(succIdx)) {
        emitStructuredFrom(succIdx, indent, stopAtIdx);
      }
    }
  };

  if (blocks.length > 0) {
    emitStructuredFrom(0, 1);
    // Emit any remaining unvisited islands cleanly
    for (let i = 0; i < blocks.length; i++) {
      if (!visitedBlocks.has(i)) {
        pushPy(1, `# unreachable_island bb_${i} @ 0x${blocks[i].startVa.toString(16)}`, 'comment', blocks[i].startVa);
        emitStructuredFrom(i, 1);
      }
    }
  } else {
    pushPy(1, 'return 0', 'code', baseVa);
    pushC(1, 'return 0;', 'code', baseVa);
  }

  // Ensure valid Python body if every statement in a tiny stub was prologue/epilogue
  if (pythonLines.filter((l) => l.kind === 'code').length === 0) {
    pushPy(1, 'return 0', 'code', baseVa);
    pushC(1, 'return 0;', 'code', baseVa);
  }

  pushC(0, '}', 'signature', fnEndVa);

  const irStats: DecompileIrStats = {
    blockCount: blocks.length,
    irOpCount,
    ssaValueCount: ssaCounter - 1,
    structuredBranches,
    structuredLoops,
    eliminatedBookkeeping,
    recoveredLocals: localSlots.size,
  };

  return {
    functionVa: baseVa,
    functionName: fnName,
    pseudoCLines,
    pythonLines,
    irLines,
    irStats,
    referencedStrings,
    callees,
  };
}
