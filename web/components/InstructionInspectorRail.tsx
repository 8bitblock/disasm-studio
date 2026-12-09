import React from 'react';
import {
  ArrowDownToLine,
  ArrowRightToLine,
  ArrowUpFromLine,
  Cpu,
  Crosshair,
  Play,
  RotateCcw,
  Trash2,
  Wrench,
} from 'lucide-react';
import type {
  ArchitectureMode,
  BreakpointRecord,
  BytePatchRecord,
  DecodedInstruction,
} from '../types';

export interface SimulatedCpuState {
  rip: number;
  rsp: number;
  rbp: number;
  rax: number;
  rbx: number;
  rcx: number;
  rdx: number;
  r8: number;
  r9: number;
  zf: boolean;
  cf: boolean;
  sf: boolean;
  of: boolean;
  pf: boolean;
  df: boolean;
  stepCount: number;
}

interface InstructionInspectorRailProps {
  arch: ArchitectureMode;
  cpu: SimulatedCpuState;
  selectedInstruction: DecodedInstruction | null;
  breakpoints: BreakpointRecord[];
  patches: BytePatchRecord[];
  onStepInto: () => void;
  onStepOver: () => void;
  onStepOut: () => void;
  onResetCpu: () => void;
  onJumpToVa: (va: number) => void;
  onToggleBreakpoint: (va: number) => void;
  onApplyNopPatch: (insn: DecodedInstruction) => void;
  onInvertBranchPatch: (insn: DecodedInstruction) => void;
  onRevertPatch: (va: number) => void;
  onTogglePatchEnabled?: (va: number, enabled: boolean) => void;
  onRevertAllPatches?: () => void;
  onOpenPatchStudio?: (va: number) => void;
  onEmulateAtVa?: (va: number) => void;
}

function formatRegHex(value: number, arch: ArchitectureMode): string {
  const width = arch === 'x64' ? 12 : 8;
  return `0x${Math.max(0, Math.floor(value)).toString(16).padStart(width, '0')}`;
}

export const InstructionInspectorRail: React.FC<InstructionInspectorRailProps> = ({
  arch,
  cpu,
  selectedInstruction,
  breakpoints,
  patches,
  onStepInto,
  onStepOver,
  onStepOut,
  onResetCpu,
  onJumpToVa,
  onToggleBreakpoint,
  onApplyNopPatch,
  onInvertBranchPatch,
  onRevertPatch,
  onTogglePatchEnabled,
  onRevertAllPatches,
  onOpenPatchStudio,
  onEmulateAtVa,
}) => {
  const registers: Array<[string, number, boolean]> =
    arch === 'x64'
      ? [
          ['RIP', cpu.rip, true],
          ['RSP', cpu.rsp, false],
          ['RBP', cpu.rbp, false],
          ['RAX', cpu.rax, false],
          ['RCX', cpu.rcx, false],
          ['RDX', cpu.rdx, false],
          ['RBX', cpu.rbx, false],
          ['R8', cpu.r8, false],
          ['R9', cpu.r9, false],
        ]
      : [
          ['EIP', cpu.rip, true],
          ['ESP', cpu.rsp, false],
          ['EBP', cpu.rbp, false],
          ['EAX', cpu.rax, false],
          ['ECX', cpu.rcx, false],
          ['EDX', cpu.rdx, false],
          ['EBX', cpu.rbx, false],
        ];

  const flags: Array<[string, boolean]> = [
    ['ZF', cpu.zf],
    ['PF', cpu.pf],
    ['CF', cpu.cf],
    ['SF', cpu.sf],
    ['OF', cpu.of],
    ['DF', cpu.df],
  ];

  const canInvertBranch =
    selectedInstruction !== null &&
    selectedInstruction.flow === 'jcc' &&
    (selectedInstruction.size === 2 || selectedInstruction.size === 6);

  return (
    <aside
      aria-label="Registers, Instruction Inspector, Breakpoints, and Patches"
      className="flex h-full w-full flex-col overflow-y-auto border-l border-[var(--ds-border)] bg-[var(--ds-panel)]"
    >
      {/* 1. Compact Step Into / Step Over / Step Out Bar + Registers */}
      <section className="border-b border-[var(--ds-border)]">
        <div className="flex items-center justify-between border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-2.5 py-1.5">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-[var(--ds-text)]">
            <Cpu className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
            <span>Registers ({arch.toUpperCase()})</span>
          </div>
          <span className="font-mono text-[10px] text-[var(--ds-muted)] tabular-nums">
            Trace #{cpu.stepCount}
          </span>
        </div>

        {/* Original compact Step Into / Over / Out button strip */}
        <div className="grid grid-cols-4 gap-1 border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] p-1.5">
          <button
            type="button"
            onClick={onStepInto}
            title="Step Into (F7) — follow direct CALL/branch target"
            className="inline-flex items-center justify-center gap-1 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1 py-1 text-[11px] font-semibold whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
          >
            <ArrowDownToLine className="h-3 w-3 shrink-0 text-[var(--ds-call)]" />
            <span>Step In</span>
          </button>

          <button
            type="button"
            onClick={onStepOver}
            title="Step Over (F8) — advance to next linear instruction"
            className="inline-flex items-center justify-center gap-1 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1 py-1 text-[11px] font-semibold whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
          >
            <ArrowRightToLine className="h-3 w-3 shrink-0 text-[var(--ds-accent)]" />
            <span>Over</span>
          </button>

          <button
            type="button"
            onClick={onStepOut}
            title="Step Out — advance to enclosing function epilogue/return"
            className="inline-flex items-center justify-center gap-1 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1 py-1 text-[11px] font-semibold whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
          >
            <ArrowUpFromLine className="h-3 w-3 shrink-0 text-[var(--ds-warn)]" />
            <span>Out</span>
          </button>

          <button
            type="button"
            onClick={onResetCpu}
            title="Reset RIP to image entry point"
            className="inline-flex items-center justify-center gap-1 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1 py-1 text-[11px] font-medium whitespace-nowrap text-[var(--ds-muted)] hover:border-[var(--ds-accent)] hover:text-[var(--ds-text)]"
          >
            <RotateCcw className="h-3 w-3 shrink-0" />
            <span>Entry</span>
          </button>
        </div>

        {/* Register Value Grid */}
        <div className="grid grid-cols-1 divide-y divide-[var(--ds-border)]/40 bg-[var(--ds-code)] px-2.5 py-1 font-mono text-[11px] tabular-nums">
          {registers.map(([name, val, highlight]) => (
            <div key={name} className="flex items-center justify-between py-0.5">
              <span className="font-semibold text-[var(--ds-muted)]">{name}</span>
              <button
                type="button"
                onClick={() => onJumpToVa(val)}
                className={`hover:underline ${
                  highlight ? 'font-semibold text-[var(--ds-accent)]' : 'text-[var(--ds-text)]'
                }`}
              >
                {formatRegHex(val, arch)}
              </button>
            </div>
          ))}
        </div>

        {/* CPU Flags Strip (clean unboxed metadata) */}
        <div className="flex flex-wrap items-center justify-between border-t border-[var(--ds-border)] bg-[var(--ds-bg1)] px-2.5 py-1.5 font-mono text-[11px] tabular-nums">
          {flags.map(([flag, set]) => (
            <span
              key={flag}
              className={set ? 'font-semibold text-[var(--ds-good)]' : 'text-[var(--ds-faint)]'}
            >
              {flag}={set ? 1 : 0}
            </span>
          ))}
        </div>
      </section>

      {/* 2. Selected Instruction & Patch Actions */}
      <section className="border-b border-[var(--ds-border)]">
        <div className="flex items-center justify-between border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-2.5 py-1.5">
          <span className="text-xs font-semibold text-[var(--ds-text)]">Selected Instruction</span>
          {selectedInstruction && (
            <span className="font-mono text-[10px] text-[var(--ds-accent)] tabular-nums">
              0x{selectedInstruction.va.toString(16)} (+0x{selectedInstruction.fileOffset.toString(16)})
            </span>
          )}
        </div>

        {selectedInstruction ? (
          <div className="space-y-2 bg-[var(--ds-code)] p-2.5 text-xs">
            <div className="rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg1)] p-2 font-mono">
              <div className="text-[11px] font-semibold text-[var(--ds-text)]">
                {selectedInstruction.mnemonic}{' '}
                <span className="font-normal text-[var(--ds-muted)]">
                  {selectedInstruction.operands}
                </span>
              </div>
              <div className="mt-1 text-[10px] text-[var(--ds-faint)] tabular-nums">
                Bytes ({selectedInstruction.size} B): {selectedInstruction.bytesHex}
              </div>
              {selectedInstruction.symbolComment && (
                <div className="mt-1 text-[10px] text-[var(--ds-call)]">
                  Target: {selectedInstruction.symbolComment}
                </div>
              )}
              {selectedInstruction.stringPreview && (
                <div className="mt-1 break-all text-[10px] text-[var(--ds-str)]">
                  String: {selectedInstruction.stringPreview}
                </div>
              )}
              {selectedInstruction.calleePreview && (
                <div className="mt-0.5 break-all text-[10px] text-[var(--ds-warn)]">
                  Preview: {selectedInstruction.calleePreview}
                </div>
              )}
            </div>

            <div className="flex flex-wrap gap-1.5">
              {onOpenPatchStudio && (
                <button
                  type="button"
                  onClick={() => onOpenPatchStudio(selectedInstruction.va)}
                  className="inline-flex items-center gap-1 rounded-sm border border-[var(--ds-accent)] bg-[var(--ds-selection)] px-2 py-1 text-[11px] font-semibold text-[var(--ds-text)] hover:opacity-90"
                >
                  <Wrench className="h-3 w-3 text-[var(--ds-accent)]" />
                  <span>Patch Studio</span>
                </button>
              )}

              <button
                type="button"
                onClick={() => onToggleBreakpoint(selectedInstruction.va)}
                className="inline-flex items-center gap-1 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-1 text-[11px] font-medium text-[var(--ds-text)] hover:border-[var(--ds-bad)]"
              >
                <Crosshair className="h-3 w-3 text-[var(--ds-bad)]" />
                <span>Toggle BP</span>
              </button>

              {selectedInstruction.mnemonic !== 'db' && (
                <button
                  type="button"
                  onClick={() => onApplyNopPatch(selectedInstruction)}
                  className="inline-flex items-center gap-1 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-1 text-[11px] font-medium text-[var(--ds-text)] hover:border-[var(--ds-warn)]"
                >
                  <Wrench className="h-3 w-3 text-[var(--ds-warn)]" />
                  <span>NOP ({selectedInstruction.size}B)</span>
                </button>
              )}

              {canInvertBranch && (
                <button
                  type="button"
                  onClick={() => onInvertBranchPatch(selectedInstruction)}
                  className="inline-flex items-center gap-1 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-1 text-[11px] font-medium text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                >
                  <span>Invert Jcc</span>
                </button>
              )}

              {selectedInstruction.patched && (
                <button
                  type="button"
                  onClick={() => onRevertPatch(selectedInstruction.va)}
                  className="inline-flex shrink-0 items-center gap-1 rounded border border-[var(--ds-bad)] bg-[var(--ds-bg2)] px-2 py-1 text-[11px] font-medium whitespace-nowrap text-[var(--ds-bad)] hover:bg-[var(--ds-bg3)]"
                >
                  <RotateCcw className="h-3 w-3" />
                  <span>Revert</span>
                </button>
              )}

              {onEmulateAtVa && (
                <button
                  type="button"
                  onClick={() => onEmulateAtVa(selectedInstruction.va)}
                  className="inline-flex shrink-0 items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-1 text-[11px] font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                >
                  <Play className="h-3 w-3 text-[var(--ds-call)]" />
                  <span>Emulate VA</span>
                </button>
              )}
            </div>
          </div>
        ) : (
          <div className="p-2.5 text-xs text-[var(--ds-muted)]">
            Select any assembly row to inspect bytes, symbols, and patch controls.
          </div>
        )}
      </section>

      {/* 3. Active Breakpoints List */}
      <section className="border-b border-[var(--ds-border)]">
        <div className="flex items-center justify-between border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-2.5 py-1.5">
          <span className="text-xs font-semibold text-[var(--ds-text)]">Breakpoints</span>
          <span className="font-mono text-[10px] text-[var(--ds-muted)] tabular-nums">
            {breakpoints.length}
          </span>
        </div>

        <div className="divide-y divide-[var(--ds-border)]/40 bg-[var(--ds-code)]">
          {breakpoints.length === 0 ? (
            <div className="px-2.5 py-2 text-xs text-[var(--ds-muted)]">
              Click the BP column on any instruction to set software or conditional breakpoints.
            </div>
          ) : (
            breakpoints.map((bp) => (
              <div
                key={bp.va}
                className="flex items-center justify-between gap-2 px-2.5 py-1.5 font-mono text-[11px] tabular-nums"
              >
                <button
                  type="button"
                  onClick={() => onJumpToVa(bp.va)}
                  className="min-w-0 flex-1 truncate text-left text-[var(--ds-bad)] hover:underline"
                >
                  <span>0x{bp.va.toString(16)}</span>
                  <span className="ml-1.5 text-[10px] text-[var(--ds-muted)]">
                    [{bp.mode === 'hardware_dr0' ? 'DR0' : bp.mode === 'conditional' ? 'COND' : 'INT3'}]
                  </span>
                  {bp.condition && (
                    <span className="ml-1 text-[10px] text-[var(--ds-warn)]">
                      if ({bp.condition})
                    </span>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => onToggleBreakpoint(bp.va)}
                  aria-label={`Remove breakpoint at 0x${bp.va.toString(16)}`}
                  className="text-[var(--ds-muted)] hover:text-[var(--ds-bad)]"
                >
                  <Trash2 className="h-3 w-3" />
                </button>
              </div>
            ))
          )}
        </div>
      </section>

      {/* 4. Active Byte Patches List */}
      <section className="flex-1">
        <div className="flex items-center justify-between border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-2.5 py-1.5">
          <span className="text-xs font-semibold text-[var(--ds-text)]">Active Patches</span>
          <div className="flex items-center gap-2">
            {patches.length > 0 && onRevertAllPatches && (
              <button
                type="button"
                onClick={onRevertAllPatches}
                className="text-[10px] font-medium text-[var(--ds-muted)] hover:text-[var(--ds-bad)]"
              >
                Revert All
              </button>
            )}
            <span className="font-mono text-[10px] text-[var(--ds-warn)] tabular-nums">
              {patches.filter((p) => p.enabled).length}/{patches.length}
            </span>
          </div>
        </div>

        <div className="divide-y divide-[var(--ds-border)]/40 bg-[var(--ds-code)]">
          {patches.length === 0 ? (
            <div className="px-2.5 py-2 text-xs text-[var(--ds-muted)]">
              Pristine image (0 byte modifications). Press P or open Patch Studio to edit strings, instructions, or wildcard hex.
            </div>
          ) : (
            patches.map((patch) => (
              <div
                key={patch.va}
                className={`flex items-center justify-between gap-2 px-2.5 py-1.5 font-mono text-[11px] tabular-nums ${
                  patch.enabled ? '' : 'opacity-55'
                }`}
              >
                {onTogglePatchEnabled && (
                  <input
                    type="checkbox"
                    checked={patch.enabled}
                    onChange={(e) => onTogglePatchEnabled(patch.va, e.target.checked)}
                    aria-label={`Enable or disable patch at 0x${patch.va.toString(16)}`}
                    className="shrink-0 rounded border-[var(--ds-border)]"
                  />
                )}
                <button
                  type="button"
                  onClick={() => onJumpToVa(patch.va)}
                  className="min-w-0 flex-1 truncate text-left hover:underline"
                >
                  <div className="text-[var(--ds-warn)]">
                    0x{patch.va.toString(16)}{' '}
                    <span className="font-sans text-[10px] text-[var(--ds-text)]">
                      {patch.description}
                    </span>
                  </div>
                  <div className="truncate text-[10px] text-[var(--ds-muted)]">
                    {patch.originalBytes.slice(0, 8).map((b) => b.toString(16).padStart(2, '0')).join(' ')} →{' '}
                    <span className="text-[var(--ds-good)]">
                      {patch.patchedBytes.slice(0, 8).map((b) => b.toString(16).padStart(2, '0')).join(' ')}
                    </span>
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => onRevertPatch(patch.va)}
                  aria-label={`Revert patch at 0x${patch.va.toString(16)}`}
                  title="Restore pristine original bytes"
                  className="rounded-sm border border-[var(--ds-border)] bg-[var(--ds-bg2)] p-1 text-[var(--ds-muted)] hover:text-[var(--ds-bad)]"
                >
                  <RotateCcw className="h-3 w-3" />
                </button>
              </div>
            ))
          )}
        </div>
      </section>
    </aside>
  );
};
