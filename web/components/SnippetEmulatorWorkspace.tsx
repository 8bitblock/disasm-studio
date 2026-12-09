import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Play, RotateCcw, SkipForward, Sparkles, Terminal } from 'lucide-react';
import type {
  BinaryMetadataSnapshot,
  SnippetEmulationRequest,
  SnippetEmulationResult,
  SnippetRegisterState,
  SnippetStringArgInjection,
} from '../types';

interface SnippetEmulatorWorkspaceProps {
  meta: BinaryMetadataSnapshot;
  selectedVa: number;
  initialTargetVa?: number | null;
  onRunEmulation: (request: SnippetEmulationRequest) => Promise<SnippetEmulationResult | null>;
  onJumpToVa: (va: number) => void;
}

type ArgSeedMode = 'string' | 'hex';

interface RegisterSeedRow {
  register: 'rcx' | 'rdx' | 'r8' | 'r9';
  label: string;
  mode: ArgSeedMode;
  value: string;
}

function formatHex(val: number, pad = 8): string {
  return `0x${(val >>> 0 === val && val <= 0xffffffff ? val >>> 0 : Math.max(0, Math.floor(val)))
    .toString(16)
    .padStart(pad, '0')}`;
}

function parseHexOrDec(input: string): number | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  if (/^0x[0-9a-fA-F]+$/.test(trimmed)) {
    return Number.parseInt(trimmed.slice(2), 16);
  }
  if (/^[0-9a-fA-F]+$/.test(trimmed) && /[a-fA-F]/.test(trimmed)) {
    return Number.parseInt(trimmed, 16);
  }
  if (/^\d+$/.test(trimmed)) {
    return Number.parseInt(trimmed, 10);
  }
  return null;
}

const STOP_REASON_LABELS: Record<SnippetEmulationResult['stopReason'], string> = {
  returned: 'Returned cleanly to caller sentinel',
  reached_stop_va: 'Reached target stop address',
  step_budget_reached: 'Step budget reached',
  unmapped_exec: 'Stopped at unmapped or non-executable address',
  trap: 'Stopped on trap (INT3)',
};

export const SnippetEmulatorWorkspace: React.FC<SnippetEmulatorWorkspaceProps> = ({
  meta,
  selectedVa,
  initialTargetVa,
  onRunEmulation,
  onJumpToVa,
}) => {
  const enclosingFn = useMemo(() => {
    const target = initialTargetVa ?? selectedVa;
    return (
      meta.functions.find((fn) => target >= fn.va && target < fn.va + Math.max(fn.size, 32)) ??
      meta.functions[0] ??
      null
    );
  }, [meta.functions, initialTargetVa, selectedVa]);

  const [targetVaInput, setTargetVaInput] = useState<string>(() =>
    `0x${(initialTargetVa ?? enclosingFn?.va ?? meta.entryPointVa).toString(16)}`
  );
  const [stopVaInput, setStopVaInput] = useState<string>('');
  const [maxSteps, setMaxSteps] = useState<number>(64);
  const [followInternalCalls, setFollowInternalCalls] = useState<boolean>(true);
  const [defaultStubReturn, setDefaultStubReturn] = useState<number>(1);
  const [raxHex, setRaxHex] = useState<string>('0x0');
  const [rbxHex, setRbxHex] = useState<string>('0x140000000');

  const buildDefaultSeeds = useCallback((): RegisterSeedRow[] => {
    const loginReq = meta.prerequisites.find((p) => p.kind === 'login_name');
    const dateReq = meta.prerequisites.find((p) => p.kind === 'login_date');
    const keyReq = meta.prerequisites.find((p) => p.kind === 'license_key');
    const cfgReq = meta.prerequisites.find((p) => p.kind === 'config_file');

    return [
      {
        register: 'rcx',
        label: meta.arch === 'x64' ? 'RCX (Arg 1)' : 'ECX / Arg 1',
        mode: 'string',
        value:
          loginReq?.appliedExampleValue ??
          loginReq?.exampleValid ??
          cfgReq?.appliedExampleValue ??
          cfgReq?.exampleValid ??
          'operator_alice',
      },
      {
        register: 'rdx',
        label: meta.arch === 'x64' ? 'RDX (Arg 2)' : 'EDX / Arg 2',
        mode: 'string',
        value: dateReq?.appliedExampleValue ?? dateReq?.exampleValid ?? '2026-05-01',
      },
      {
        register: 'r8',
        label: 'R8 (Arg 3)',
        mode: keyReq ? 'string' : 'hex',
        value: keyReq ? (keyReq.appliedExampleValue ?? keyReq.exampleValid) : '0x0',
      },
      {
        register: 'r9',
        label: 'R9 (Arg 4)',
        mode: 'hex',
        value: '0x0',
      },
    ];
  }, [meta.arch, meta.prerequisites]);

  const [seeds, setSeeds] = useState<RegisterSeedRow[]>(() => buildDefaultSeeds());
  const [result, setResult] = useState<SnippetEmulationResult | null>(null);
  const [selectedStepIdx, setSelectedStepIdx] = useState<number | null>(null);
  const [isRunning, setIsRunning] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    setSeeds(buildDefaultSeeds());
    const startTarget = initialTargetVa ?? enclosingFn?.va ?? meta.entryPointVa;
    setTargetVaInput(`0x${startTarget.toString(16)}`);
  }, [meta.documentId, initialTargetVa, enclosingFn?.va, meta.entryPointVa, buildDefaultSeeds]);

  const executeWithSteps = useCallback(
    async (overrideSteps?: number, overrideStartVa?: number) => {
      const parsedStart =
        overrideStartVa ?? parseHexOrDec(targetVaInput.replace(/^0x/i, '0x'));
      if (parsedStart === null || Number.isNaN(parsedStart)) {
        setErrorMsg('Enter a valid hexadecimal virtual address (for example 0x140001000).');
        return;
      }

      const parsedStop = stopVaInput.trim() ? parseHexOrDec(stopVaInput) : null;
      const initialRegisters: Partial<SnippetRegisterState> = {};
      const stringInjections: SnippetStringArgInjection[] = [];

      const raxParsed = parseHexOrDec(raxHex);
      if (raxParsed !== null) initialRegisters.rax = raxParsed;
      const rbxParsed = parseHexOrDec(rbxHex);
      if (rbxParsed !== null) initialRegisters.rbx = rbxParsed;

      for (const row of seeds) {
        const trimmed = row.value.trim();
        if (!trimmed) continue;
        if (row.mode === 'string') {
          stringInjections.push({ register: row.register, value: trimmed });
        } else {
          const num = parseHexOrDec(trimmed);
          if (num !== null) {
            initialRegisters[row.register] = num;
          }
        }
      }

      setIsRunning(true);
      setErrorMsg(null);
      try {
        const res = await onRunEmulation({
          startVa: parsedStart,
          stopVa: parsedStop ?? undefined,
          maxSteps: overrideSteps ?? maxSteps,
          followInternalCalls,
          stubExternalCalls: true,
          defaultStubReturn,
          initialRegisters,
          stringInjections,
        });
        setResult(res);
        setSelectedStepIdx(res && res.trace.length > 0 ? res.trace.length - 1 : null);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Snippet emulation failed.');
      } finally {
        setIsRunning(false);
      }
    },
    [
      targetVaInput,
      stopVaInput,
      raxHex,
      rbxHex,
      seeds,
      onRunEmulation,
      maxSteps,
      followInternalCalls,
      defaultStubReturn,
    ]
  );

  // Run an initial deterministic trace on mount / target change so the workspace opens populated
  useEffect(() => {
    const startTarget = initialTargetVa ?? enclosingFn?.va ?? meta.entryPointVa;
    void executeWithSteps(maxSteps, startTarget);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [meta.documentId, initialTargetVa]);

  const handleSeedPrerequisiteExamples = () => {
    const seeded = buildDefaultSeeds();
    setSeeds(seeded);
    const gateFn = meta.functions.find((fn) =>
      meta.prerequisites.some((p) => p.functionName === fn.name)
    );
    const nextStart = gateFn?.va ?? enclosingFn?.va ?? meta.entryPointVa;
    setTargetVaInput(`0x${nextStart.toString(16)}`);
    void executeWithSteps(maxSteps, nextStart);
  };

  const handleStepForward = () => {
    const nextBudget = result ? Math.min(512, result.stepsExecuted + 1) : 1;
    void executeWithSteps(nextBudget);
  };

  const handleReset = () => {
    const nextStart = enclosingFn?.va ?? meta.entryPointVa;
    setTargetVaInput(`0x${nextStart.toString(16)}`);
    setStopVaInput('');
    setResult(null);
    setSelectedStepIdx(null);
    setErrorMsg(null);
  };

  const presets = useMemo(() => {
    const items: Array<{ label: string; va: number }> = [
      { label: `Entry Point (0x${meta.entryPointVa.toString(16)})`, va: meta.entryPointVa },
    ];
    if (enclosingFn && enclosingFn.va !== meta.entryPointVa) {
      items.push({
        label: `${enclosingFn.name} (0x${enclosingFn.va.toString(16)})`,
        va: enclosingFn.va,
      });
    }
    if (selectedVa !== meta.entryPointVa && selectedVa !== enclosingFn?.va) {
      items.push({
        label: `Selected VA (0x${selectedVa.toString(16)})`,
        va: selectedVa,
      });
    }
    for (const fn of meta.functions.slice(0, 12)) {
      if (!items.some((i) => i.va === fn.va)) {
        items.push({ label: `${fn.name} (0x${fn.va.toString(16)})`, va: fn.va });
      }
    }
    return items;
  }, [meta.entryPointVa, meta.functions, enclosingFn, selectedVa]);

  const displayedRegisters: Array<[string, number]> = useMemo(() => {
    const regs = result?.finalRegisters;
    if (!regs) return [];
    return [
      ['RIP', regs.rip],
      ['RAX', regs.rax],
      ['RCX', regs.rcx],
      ['RDX', regs.rdx],
      ['RBX', regs.rbx],
      ['RSP', regs.rsp],
      ['RBP', regs.rbp],
      ['RSI', regs.rsi],
      ['RDI', regs.rdi],
      ['R8', regs.r8],
      ['R9', regs.r9],
    ];
  }, [result]);

  return (
    <div className="flex h-full min-h-0 flex-col overflow-hidden bg-[var(--ds-code)] text-xs">
      {/* Top Emulator Command Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor="emu-preset-select" className="text-xs font-medium text-[var(--ds-muted)]">
            Snippet Start
          </label>
          <select
            id="emu-preset-select"
            value={
              presets.some((p) => `0x${p.va.toString(16)}` === targetVaInput.toLowerCase())
                ? targetVaInput.toLowerCase()
                : 'custom'
            }
            onChange={(e) => {
              if (e.target.value !== 'custom') {
                setTargetVaInput(e.target.value);
                const parsed = parseHexOrDec(e.target.value);
                if (parsed !== null) void executeWithSteps(maxSteps, parsed);
              }
            }}
            className="rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2.5 py-1.5 font-mono text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
          >
            {presets.map((p) => (
              <option key={p.va} value={`0x${p.va.toString(16)}`}>
                {p.label}
              </option>
            ))}
            <option value="custom">Custom Start VA</option>
          </select>

          <input
            type="text"
            value={targetVaInput}
            onChange={(e) => setTargetVaInput(e.target.value)}
            aria-label="Snippet emulator start virtual address"
            placeholder="0x140001000"
            className="w-32 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2.5 py-1.5 font-mono text-xs text-[var(--ds-text)] tabular-nums focus:border-[var(--ds-accent)] focus:outline-none"
          />

          <input
            type="text"
            value={stopVaInput}
            onChange={(e) => setStopVaInput(e.target.value)}
            aria-label="Optional stop virtual address"
            placeholder="Stop VA (optional)"
            className="w-36 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2.5 py-1.5 font-mono text-xs text-[var(--ds-text)] tabular-nums placeholder:text-[var(--ds-faint)] focus:border-[var(--ds-accent)] focus:outline-none"
          />

          <label htmlFor="emu-max-steps" className="text-xs text-[var(--ds-muted)]">
            Budget
          </label>
          <select
            id="emu-max-steps"
            value={maxSteps}
            onChange={(e) => setMaxSteps(Number(e.target.value))}
            className="rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-1.5 font-mono text-xs text-[var(--ds-text)] tabular-nums focus:border-[var(--ds-accent)] focus:outline-none"
          >
            <option value={32}>32 steps</option>
            <option value={64}>64 steps</option>
            <option value={128}>128 steps</option>
            <option value={256}>256 steps</option>
          </select>

          <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-[var(--ds-muted)] select-none">
            <input
              type="checkbox"
              checked={followInternalCalls}
              onChange={(e) => setFollowInternalCalls(e.target.checked)}
              className="accent-[var(--ds-accent)]"
            />
            <span className="whitespace-nowrap">Follow Calls</span>
          </label>

          <label htmlFor="emu-stub-ret" className="text-xs text-[var(--ds-muted)]">
            API Stub
          </label>
          <select
            id="emu-stub-ret"
            value={defaultStubReturn}
            onChange={(e) => setDefaultStubReturn(Number(e.target.value))}
            className="rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-1.5 font-mono text-xs text-[var(--ds-text)] tabular-nums focus:border-[var(--ds-accent)] focus:outline-none"
          >
            <option value={1}>RAX = 0x1</option>
            <option value={0}>RAX = 0x0</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleSeedPrerequisiteExamples}
            className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
          >
            <Sparkles className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
            <span>Seed Prerequisite Examples</span>
          </button>

          <button
            type="button"
            onClick={handleStepForward}
            disabled={isRunning}
            className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)] disabled:opacity-50"
          >
            <SkipForward className="h-3.5 w-3.5 text-[var(--ds-call)]" />
            <span>Step (+1)</span>
          </button>

          <button
            type="button"
            onClick={() => void executeWithSteps()}
            disabled={isRunning}
            className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-3.5 py-1.5 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            <span>{isRunning ? 'Running...' : 'Run Snippet'}</span>
          </button>

          <button
            type="button"
            onClick={handleReset}
            className="inline-flex shrink-0 items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="border-b border-[var(--ds-border)] bg-[var(--ds-panel)] px-4 py-2 text-xs text-[var(--ds-bad)]">
          {errorMsg}
        </div>
      )}

      {/* Main Split Body: Left Argument Seeder & Final State | Right Execution Trace & Stack/API */}
      <div className="grid min-h-0 flex-1 grid-cols-1 divide-y divide-[var(--ds-border)] overflow-hidden lg:grid-cols-12 lg:divide-x lg:divide-y-0">
        {/* Left Pane: Register & Scratch-Heap Argument Seeder + Final Register Snapshot */}
        <div className="flex min-h-0 flex-col overflow-y-auto bg-[var(--ds-panel)] p-4 lg:col-span-4">
          <div className="pb-3">
            <h2 className="text-sm font-semibold text-[var(--ds-text)]">
              Register &amp; Scratch-Heap Seeding
            </h2>
            <p className="mt-0.5 text-xs text-[var(--ds-muted)]">
              Seed ABI arguments as scratch-heap strings (0x20000000+) or raw hex registers. Copy-on-write memory honors all active byte patches.
            </p>
          </div>

          <div className="space-y-2.5 border-t border-[var(--ds-border)] pt-3">
            {seeds.map((row, idx) => (
              <div key={row.register} className="space-y-1">
                <div className="flex items-center justify-between">
                  <label
                    htmlFor={`seed-input-${row.register}`}
                    className="font-mono text-xs font-medium text-[var(--ds-text)]"
                  >
                    {row.label}
                  </label>
                  <div className="flex items-center gap-1" role="group" aria-label={`${row.register} input mode`}>
                    {(['string', 'hex'] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() =>
                          setSeeds((prev) =>
                            prev.map((item, i) =>
                              i === idx
                                ? {
                                    ...item,
                                    mode: m,
                                    value:
                                      m === 'hex' && !item.value.startsWith('0x')
                                        ? '0x0'
                                        : item.value,
                                  }
                                : item
                            )
                          )
                        }
                        className={`rounded px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${
                          row.mode === m
                            ? 'bg-[var(--ds-bg3)] text-[var(--ds-text)]'
                            : 'text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
                        }`}
                      >
                        {m === 'string' ? 'String' : 'Hex'}
                      </button>
                    ))}
                  </div>
                </div>
                <input
                  id={`seed-input-${row.register}`}
                  type="text"
                  value={row.value}
                  onChange={(e) =>
                    setSeeds((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, value: e.target.value } : item))
                    )
                  }
                  placeholder={row.mode === 'string' ? 'UTF-8 string literal' : '0x0'}
                  className="w-full rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2.5 py-1.5 font-mono text-xs text-[var(--ds-text)] tabular-nums focus:border-[var(--ds-accent)] focus:outline-none"
                />
              </div>
            ))}

            <div className="grid grid-cols-2 gap-2 pt-1">
              <div>
                <label htmlFor="seed-rax" className="block font-mono text-[11px] text-[var(--ds-muted)]">
                  Initial RAX
                </label>
                <input
                  id="seed-rax"
                  type="text"
                  value={raxHex}
                  onChange={(e) => setRaxHex(e.target.value)}
                  className="mt-1 w-full rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-1 font-mono text-xs text-[var(--ds-text)] tabular-nums focus:border-[var(--ds-accent)] focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="seed-rbx" className="block font-mono text-[11px] text-[var(--ds-muted)]">
                  Initial RBX
                </label>
                <input
                  id="seed-rbx"
                  type="text"
                  value={rbxHex}
                  onChange={(e) => setRbxHex(e.target.value)}
                  className="mt-1 w-full rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-1 font-mono text-xs text-[var(--ds-text)] tabular-nums focus:border-[var(--ds-accent)] focus:outline-none"
                />
              </div>
            </div>
          </div>

          {/* Final Register & Flag State */}
          {result && (
            <div className="mt-4 space-y-3 border-t border-[var(--ds-border)] pt-4">
              <div className="flex items-baseline justify-between">
                <h3 className="text-xs font-semibold text-[var(--ds-text)]">Final CPU State</h3>
                <span className="font-mono text-xs font-semibold text-[var(--ds-good)] tabular-nums">
                  Return RAX = {result.returnValueHex}
                </span>
              </div>

              <div className="divide-y divide-[var(--ds-border)]/50 border-y border-[var(--ds-border)] font-mono text-xs tabular-nums">
                {displayedRegisters.map(([name, val]) => (
                  <div key={name} className="flex items-center justify-between py-1">
                    <span className="text-[var(--ds-muted)]">{name}</span>
                    <span className={name === 'RAX' ? 'font-semibold text-[var(--ds-good)]' : 'text-[var(--ds-text)]'}>
                      {formatHex(val, meta.arch === 'x64' ? 8 : 8)}
                    </span>
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[var(--ds-muted)] tabular-nums">
                <span>ZF={result.finalRegisters.zf ? '1' : '0'}</span>
                <span aria-hidden="true">·</span>
                <span>CF={result.finalRegisters.cf ? '1' : '0'}</span>
                <span aria-hidden="true">·</span>
                <span>SF={result.finalRegisters.sf ? '1' : '0'}</span>
                <span aria-hidden="true">·</span>
                <span>OF={result.finalRegisters.of ? '1' : '0'}</span>
              </div>

              {result.injectedStrings.length > 0 && (
                <div className="space-y-1 border-t border-[var(--ds-border)] pt-2.5">
                  <div className="text-xs font-medium text-[var(--ds-text)]">
                    Scratch-Heap Allocations
                  </div>
                  {result.injectedStrings.map((alloc) => (
                    <div
                      key={`${alloc.register}-${alloc.address}`}
                      className="flex items-center justify-between gap-2 font-mono text-[11px] tabular-nums"
                    >
                      <span className="text-[var(--ds-call)]">
                        {alloc.register.toUpperCase()} → 0x{alloc.address.toString(16)}
                      </span>
                      <span className="truncate text-[var(--ds-str)]">&quot;{alloc.value}&quot;</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Right Pane: Instruction Execution Trace Table + Virtual Stack & Stubbed API Calls */}
        <div className="flex min-h-0 flex-col overflow-hidden lg:col-span-8">
          {/* Summary Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] px-4 py-2 text-xs">
            {result ? (
              <div className="flex flex-wrap items-center gap-2 text-[var(--ds-muted)]">
                <span className="font-semibold text-[var(--ds-text)]">
                  {result.stepsExecuted} instructions executed
                </span>
                <span aria-hidden="true">·</span>
                <span>{STOP_REASON_LABELS[result.stopReason]}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-[var(--ds-good)] tabular-nums">
                  RAX {result.returnValueHex}
                </span>
              </div>
            ) : (
              <span className="text-[var(--ds-muted)]">
                Configure arguments and click Run Snippet to inspect sandboxed execution.
              </span>
            )}
          </div>

          {/* Step Trace Table */}
          <div className="min-h-0 flex-1 overflow-auto">
            {!result || result.trace.length === 0 ? (
              <div className="flex h-48 flex-col items-center justify-center gap-2 p-6 text-center text-[var(--ds-muted)]">
                <Terminal className="h-5 w-5 text-[var(--ds-accent)]" />
                <p>No execution trace recorded yet. Click Run Snippet to emulate from {targetVaInput}.</p>
              </div>
            ) : (
              <table className="w-full min-w-[680px] border-collapse text-left font-mono text-xs tabular-nums">
                <thead className="sticky top-0 bg-[var(--ds-header)] text-[11px] font-medium text-[var(--ds-muted)]">
                  <tr className="border-b border-[var(--ds-border)]">
                    <th className="w-9 px-2.5 py-2 text-right whitespace-nowrap">#</th>
                    <th className="px-2.5 py-2 whitespace-nowrap">Address</th>
                    <th className="hidden px-2.5 py-2 whitespace-nowrap 2xl:table-cell">Bytes</th>
                    <th className="px-2.5 py-2 whitespace-nowrap">Decoded Instruction</th>
                    <th className="px-2.5 py-2 whitespace-nowrap">Register Deltas</th>
                    <th className="px-2.5 py-2 whitespace-nowrap">Flags &amp; Note</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--ds-border)]/40">
                  {result.trace.map((step, idx) => {
                    const isSelected = selectedStepIdx === idx;
                    return (
                      <tr
                        key={`${step.step}-${step.va}`}
                        onClick={() => {
                          setSelectedStepIdx(idx);
                        }}
                        className={`cursor-pointer ${
                          isSelected ? 'bg-[var(--ds-selection)]' : 'hover:bg-[var(--ds-bg1)]'
                        }`}
                      >
                        <td className="px-2.5 py-1.5 text-right whitespace-nowrap text-[var(--ds-faint)]">
                          {step.step}
                        </td>
                        <td className="px-2.5 py-1.5 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onJumpToVa(step.va);
                            }}
                            className="text-[var(--ds-accent)] hover:underline"
                          >
                            0x{step.va.toString(16)}
                          </button>
                          {step.patched && (
                            <span className="ml-1.5 font-sans text-[11px] font-medium text-[var(--ds-warn)]">
                              Patched
                            </span>
                          )}
                        </td>
                        <td className="hidden px-2.5 py-1.5 whitespace-nowrap text-[var(--ds-faint)] 2xl:table-cell">
                          {step.bytesHex}
                        </td>
                        <td className="px-2.5 py-1.5 font-medium whitespace-nowrap text-[var(--ds-text)]">
                          {step.instructionText}
                        </td>
                        <td className="px-2.5 py-1.5 whitespace-nowrap text-[var(--ds-good)]">
                          {step.regDeltas.length === 0
                            ? '—'
                            : step.regDeltas
                                .map((d) => `${d.reg.toUpperCase()}=${d.afterHex}`)
                                .join(', ')}
                        </td>
                        <td className="px-2.5 py-1.5 whitespace-nowrap text-[var(--ds-muted)]">
                          <span>{step.flagsSummary}</span>
                          {step.memoryNote && (
                            <span className="ml-2 font-sans text-[var(--ds-call)]">
                              · {step.memoryNote}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>

          {/* Bottom Split: Intercepted IAT API Calls & Top-of-Stack Snapshot */}
          {result && (
            <div className="grid max-h-48 shrink-0 grid-cols-1 divide-y divide-[var(--ds-border)] overflow-y-auto border-t border-[var(--ds-border)] bg-[var(--ds-panel)] md:grid-cols-2 md:divide-x md:divide-y-0">
              <div className="p-3">
                <div className="mb-1.5 text-xs font-semibold text-[var(--ds-text)]">
                  Intercepted IAT &amp; External API Calls ({result.apiCalls.length})
                </div>
                {result.apiCalls.length === 0 ? (
                  <p className="text-xs text-[var(--ds-muted)]">
                    No imported OS API thunks were invoked during this snippet window.
                  </p>
                ) : (
                  <div className="space-y-1 font-mono text-[11px] tabular-nums">
                    {result.apiCalls.map((api) => (
                      <div key={`${api.step}-${api.callSiteVa}`} className="truncate">
                        <span className="text-[var(--ds-faint)]">#{api.step}</span>{' '}
                        <span className="font-medium text-[var(--ds-call)]">{api.targetSymbol}</span>
                        <span className="text-[var(--ds-muted)]">({api.argsSummary})</span>{' '}
                        <span className="text-[var(--ds-good)]">→ {api.returnValueHex}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="p-3">
                <div className="mb-1.5 text-xs font-semibold text-[var(--ds-text)]">
                  Virtual Stack Snapshot (RSP 0x{result.finalRegisters.rsp.toString(16)})
                </div>
                <div className="space-y-0.5 font-mono text-[11px] tabular-nums">
                  {result.stackSnapshot.slice(0, 6).map((word) => (
                    <div key={word.address} className="flex items-center justify-between gap-2">
                      <span className="text-[var(--ds-muted)]">
                        [RSP+0x{word.offsetFromRsp.toString(16).padStart(2, '0')}]
                      </span>
                      <span className="text-[var(--ds-text)]">{word.valueHex}</span>
                      <span className="truncate text-[var(--ds-faint)]">
                        {word.annotation ?? ''}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
