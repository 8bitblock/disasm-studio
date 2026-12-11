import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileCode2,
  FileJson,
  Play,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import type {
  BytePatchRecord,
  PatchBundleExportOptions,
  PatchExportBundle,
  UnpackedPatchRunResult,
} from '../types';

interface PatchCmdExportModalProps {
  bundle: PatchExportBundle;
  patchedBinaryBytes: Uint8Array;
  patches: BytePatchRecord[];
  onRebuildBundle: (options: PatchBundleExportOptions) => Promise<void>;
  onTestUnpackedExecution: (
    usePackedOnlyFallback: boolean,
    options?: PatchBundleExportOptions
  ) => Promise<UnpackedPatchRunResult | null>;
  onClose: () => void;
}

type PreviewTab = 'cmd' | 'manifest' | 'audit' | 'runner';

function triggerBlobDownload(bytes: Uint8Array | string, fileName: string, mimeType: string): void {
  const blob =
    typeof bytes === 'string'
      ? new Blob([bytes], { type: mimeType })
      : new Blob([bytes.slice().buffer], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = fileName;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const PatchCmdExportModal: React.FC<PatchCmdExportModalProps> = ({
  bundle,
  patchedBinaryBytes,
  patches,
  onRebuildBundle,
  onTestUnpackedExecution,
  onClose,
}) => {
  const enabledPatches = patches.filter((p) => p.enabled);
  const [activeTab, setActiveTab] = useState<PreviewTab>('cmd');
  const [copied, setCopied] = useState(false);
  const [runResult, setRunResult] = useState<UnpackedPatchRunResult | null>(null);
  const [isExecuting, setIsExecuting] = useState(false);

  const [selectedVas, setSelectedVas] = useState<number[]>(() =>
    enabledPatches.map((p) => p.va)
  );
  const [settleDelayMs, setSettleDelayMs] = useState<number>(() => bundle.defaultSettleDelayMs);
  const [timeoutMs, setTimeoutMs] = useState<number>(20000);
  const [simulateAslr, setSimulateAslr] = useState<boolean>(true);
  const [preferDrVirtualMode, setPreferDrVirtualMode] = useState<boolean>(
    () => bundle.patchStrategy !== 'ram_live_untouched_disk'
  );
  const [postInitSettleMode, setPostInitSettleMode] = useState<boolean>(
    () => bundle.patchTimingMode === 'post_init_settle'
  );

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  const currentOptions = (): PatchBundleExportOptions => ({
    selectedPatchVas: selectedVas,
    settleDelayMs,
    timeoutMs,
    preferDrVirtualMode,
    forcePostInit: postInitSettleMode,
    forcePreEntry: !postInitSettleMode && !preferDrVirtualMode,
    simulatedLiveModuleBase: simulateAslr ? 0x7ff720000000 : undefined,
  });

  const handleOptionChange = async (
    nextVas: number[],
    nextSettle: number,
    nextTimeout: number,
    nextPreferDr: boolean = preferDrVirtualMode,
    nextPostInit: boolean = postInitSettleMode
  ) => {
    setSelectedVas(nextVas);
    setSettleDelayMs(nextSettle);
    setTimeoutMs(nextTimeout);
    setPreferDrVirtualMode(nextPreferDr);
    setPostInitSettleMode(nextPostInit);
    await onRebuildBundle({
      selectedPatchVas: nextVas,
      settleDelayMs: nextSettle,
      timeoutMs: nextTimeout,
      preferDrVirtualMode: nextPreferDr,
      forcePostInit: nextPostInit,
      forcePreEntry: !nextPostInit && !nextPreferDr,
    });
  };

  const activeText =
    activeTab === 'cmd'
      ? bundle.batchScript
      : activeTab === 'manifest'
      ? bundle.manifestJson
      : activeTab === 'audit'
      ? bundle.sampleAuditLog
      : runResult
      ? runResult.transcript.join('\n')
      : 'Click "Run Patch on Real Normal .exe" above to verify instant 0ms ASLR-aware readiness and runtime RVA patching on the real executable.';

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const handleExecuteTest = async (testUnpackedOnlyGuard: boolean) => {
    setIsExecuting(true);
    try {
      const res = await onTestUnpackedExecution(testUnpackedOnlyGuard, currentOptions());
      setRunResult(res);
      setActiveTab('runner');
    } finally {
      setIsExecuting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="patch-export-dialog-title"
      onClick={onClose}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-3 sm:p-4"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="flex max-h-[92vh] w-full max-w-4xl flex-col overflow-hidden rounded-lg border border-[var(--ds-border)] bg-[var(--ds-panel)] shadow-2xl"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-3">
          <div className="flex min-w-0 flex-1 items-start gap-2.5">
            <Terminal className="mt-0.5 h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
            <div className="min-w-0 flex-1">
              <h2
                id="patch-export-dialog-title"
                className="text-sm font-semibold text-[var(--ds-text)]"
              >
                Export &amp; Execute Patched Bundle ({bundle.scriptFileName})
              </h2>
              <p className="mt-0.5 text-xs text-[var(--ds-muted)]">
                Targets real normal executable ({bundle.realNormalTargetFileName}) · Instant 0ms ASLR-aware readiness · SHA-256 verified · PE CheckSum repaired
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close export modal"
            className="shrink-0 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] p-1.5 text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Real Normal Target Priority & Live Execution Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] px-4 py-2.5 text-xs">
          <div className="min-w-0 flex-1 space-y-0.5">
            <div className="font-medium text-[var(--ds-text)]">
              {bundle.isUnpackedApp
                ? `Targets Real Normal Executable: ${bundle.realNormalTargetFileName}`
                : `Direct Executable Target: ${bundle.realNormalTargetFileName}`}
            </div>
            <div className="font-mono text-[11px] text-[var(--ds-muted)] tabular-nums">
              {bundle.isUnpackedApp
                ? `Authored on ${bundle.analysisSourceFileName} · Polls live moduleBase+RVA at 8ms with 64KB-aligned ASLR pointer rebasing`
                : `Target: ${bundle.realNormalTargetFileName} · ${bundle.patchCount} exported patch(es)`}
            </div>
            <div
              className={`mt-1 flex items-start gap-1.5 font-mono text-[11px] font-semibold ${
                bundle.patchStrategy === 'ram_live_untouched_disk'
                  ? 'text-[var(--ds-good)]'
                  : 'text-[var(--ds-warn)]'
              }`}
            >
              <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span className="leading-snug">
                {bundle.patchStrategy === 'zero_byte_dr_virtual'
                  ? `Opt-In HW DR0-DR3 (--dr): ${bundle.codePatchCount} code slot${bundle.codePatchCount === 1 ? '' : 's'} · Warning: attaches debug loop (can trigger anti-debug checks)`
                  : bundle.patchStrategy === 'hybrid_dr_plus_data'
                    ? `Opt-In Hybrid DR0-DR3 (--dr): ${bundle.codePatchCount} code + ${bundle.dataPatchCount} data · Warning: attaches debug loop`
                    : bundle.patchTimingMode === 'post_init_settle'
                      ? `Zero-Debugger Post-Init RAM (--post-init · ${settleDelayMs}ms settle): startup self-CRC runs on pristine bytes first · prevents "File corrupted" · untouched disk`
                      : 'Zero-Debugger Pre-Entry Live RAM: 0 debuggers attached · DebugPort=0 · auto-retries --post-init if startup self-CRC exits early · untouched disk'}
              </span>
            </div>
            {bundle.hasSelfIntegrityCheck && bundle.integrityReasons.length > 0 && (
              <div className="mt-0.5 font-mono text-[11px] text-[var(--ds-warn)]">
                Self-Integrity Guard: {bundle.integrityReasons[0]} (blocks destructive offline fallback in --run)
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex cursor-pointer items-center gap-1.5 font-mono text-[11px] text-[var(--ds-muted)]">
              <input
                type="checkbox"
                checked={simulateAslr}
                onChange={(e) => setSimulateAslr(e.target.checked)}
                className="rounded border-[var(--ds-border)]"
              />
              <span>Test ASLR (0x7ff720000000)</span>
            </label>

            <button
              type="button"
              disabled={isExecuting}
              onClick={() => void handleExecuteTest(false)}
              className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-3 py-1.5 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              <span>Run Patch on Real Normal .exe</span>
            </button>

            {bundle.isUnpackedApp && (
              <button
                type="button"
                disabled={isExecuting}
                onClick={() => void handleExecuteTest(true)}
                className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)] disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5 text-[var(--ds-warn)]" />
                <span>Verify Unpacked Dump Guard</span>
              </button>
            )}
          </div>
        </div>

        {/* Runtime Timing & Selective Patch Inclusion Controls */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--ds-border)] bg-[var(--ds-panel)] px-4 py-2 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <label
              className="inline-flex cursor-pointer items-center gap-1.5 text-[var(--ds-muted)]"
              title="Wait for startup self-CRC / unpack verification to finish on pristine bytes before writing RAM patches (prevents 'File corrupted' dialogs)."
            >
              <input
                type="checkbox"
                checked={postInitSettleMode}
                disabled={preferDrVirtualMode}
                onChange={(e) => {
                  const nextPost = e.target.checked;
                  const nextSettle = nextPost ? Math.max(600, settleDelayMs) : 0;
                  void handleOptionChange(
                    selectedVas,
                    nextSettle,
                    timeoutMs,
                    preferDrVirtualMode,
                    nextPost
                  );
                }}
                className="rounded border-[var(--ds-border)]"
              />
              <span className="font-mono text-[11px] text-[var(--ds-text)]">
                Post-Init Anti-Corrupt (--post-init)
              </span>
            </label>

            <label
              className="inline-flex cursor-pointer items-center gap-1.5 text-[var(--ds-muted)]"
              title="Default uses zero-debugger live RAM patching so anti-debug checks never detect an attached debugger. Enable only if target checks .text RAM hashes continuously after startup."
            >
              <input
                type="checkbox"
                checked={preferDrVirtualMode}
                onChange={(e) =>
                  void handleOptionChange(
                    selectedVas,
                    settleDelayMs,
                    timeoutMs,
                    e.target.checked,
                    postInitSettleMode
                  )
                }
                className="rounded border-[var(--ds-border)]"
              />
              <span className="font-mono text-[11px] text-[var(--ds-text)]">
                Opt-in HW DR0-DR3 (--dr)
              </span>
            </label>

            <label className="inline-flex items-center gap-1.5 text-[var(--ds-muted)]">
              <span>Settle Delay (ms)</span>
              <input
                type="number"
                min={0}
                max={30000}
                step={50}
                value={settleDelayMs}
                onChange={(e) => {
                  const nextSettle = Math.max(0, Number(e.target.value) || 0);
                  void handleOptionChange(
                    selectedVas,
                    nextSettle,
                    timeoutMs,
                    preferDrVirtualMode,
                    nextSettle > 0 ? true : postInitSettleMode
                  );
                }}
                className="w-20 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-0.5 font-mono text-xs text-[var(--ds-text)] tabular-nums"
              />
            </label>

            <label className="inline-flex items-center gap-1.5 text-[var(--ds-muted)]">
              <span>Unpack Timeout (ms)</span>
              <input
                type="number"
                min={1000}
                max={120000}
                step={1000}
                value={timeoutMs}
                onChange={(e) =>
                  void handleOptionChange(
                    selectedVas,
                    settleDelayMs,
                    Math.max(1000, Number(e.target.value) || 20000),
                    preferDrVirtualMode
                  )
                }
                className="w-24 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-0.5 font-mono text-xs text-[var(--ds-text)] tabular-nums"
              />
            </label>
          </div>

          {enabledPatches.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] tabular-nums">
              <span className="font-sans text-[var(--ds-muted)]">Included patches:</span>
              {enabledPatches.slice(0, 5).map((p) => {
                const checked = selectedVas.includes(p.va);
                return (
                  <label
                    key={p.va}
                    className="inline-flex cursor-pointer items-center gap-1 text-[var(--ds-text)]"
                    title={p.description}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) => {
                        const next = e.target.checked
                          ? [...selectedVas, p.va]
                          : selectedVas.filter((v) => v !== p.va);
                        void handleOptionChange(next, settleDelayMs, timeoutMs);
                      }}
                      className="rounded border-[var(--ds-border)]"
                    />
                    <span>0x{p.va.toString(16)}</span>
                  </label>
                );
              })}
            </div>
          )}
        </div>

        {/* Digest & Checksum Verification Strip */}
        <div className="grid grid-cols-1 divide-y divide-[var(--ds-border)] border-b border-[var(--ds-border)] bg-[var(--ds-panel)] font-mono text-xs tabular-nums sm:grid-cols-3 sm:divide-x sm:divide-y-0">
          <div className="px-4 py-2">
            <div className="font-sans text-[11px] text-[var(--ds-muted)]">Pristine SHA-256</div>
            <div className="truncate text-[var(--ds-text)]" title={bundle.originalSha256}>
              {bundle.originalSha256}
            </div>
          </div>
          <div className="px-4 py-2">
            <div className="font-sans text-[11px] text-[var(--ds-muted)]">Patched SHA-256</div>
            <div className="truncate text-[var(--ds-good)]" title={bundle.patchedSha256}>
              {bundle.patchedSha256}
            </div>
          </div>
          <div className="px-4 py-2">
            <div className="font-sans text-[11px] text-[var(--ds-muted)]">Repaired PE CheckSum · Patches</div>
            <div className="flex items-center justify-between text-[var(--ds-accent)]">
              <span>0x{bundle.patchedChecksum.toString(16).padStart(8, '0')}</span>
              <span className="text-[var(--ds-text)]">{bundle.patchCount} exported</span>
            </div>
          </div>
        </div>

        {/* Live Runner Outcome Summary Banner */}
        {runResult && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] px-4 py-2 font-mono text-xs tabular-nums">
            <div className={runResult.ok ? 'text-[var(--ds-good)]' : 'text-[var(--ds-warn)]'}>
              {runResult.ok
                ? 'VERIFIED'
                : runResult.resolutionMethod === 'refused_unpacked_only'
                ? 'GUARD BLOCKED UNPACKED DUMP'
                : 'FAILED'}{' '}
              · Target: <strong>{runResult.resolvedTargetFileName || bundle.realNormalTargetFileName}</strong> · Mode: {runResult.resolutionMethod} · Applied: {runResult.appliedPatchCount} patch(es)
            </div>
            <div className="text-[var(--ds-muted)]">
              {runResult.realExeUntouchedOnDisk
                ? 'Real .exe untouched on disk (ASLR runtime RVA patch)'
                : `Output: ${runResult.outputFileName} · CheckSum 0x${runResult.repairedPeChecksum.toString(16).padStart(8, '0')}`}
            </div>
          </div>
        )}

        {/* Artifact Preview Tabs */}
        <div className="flex items-center justify-between gap-2 border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-2">
          <div
            className="flex min-w-0 items-center gap-1 overflow-x-auto"
            role="tablist"
            aria-label="Patch export artifacts"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'cmd'}
              onClick={() => setActiveTab('cmd')}
              title={bundle.scriptFileName}
              className={`inline-flex shrink-0 items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-medium whitespace-nowrap ${
                activeTab === 'cmd'
                  ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                  : 'border-transparent text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
              }`}
            >
              <FileCode2 className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
              <span>Patch Script (.cmd)</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'manifest'}
              onClick={() => setActiveTab('manifest')}
              title={bundle.manifestFileName}
              className={`inline-flex shrink-0 items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-medium whitespace-nowrap ${
                activeTab === 'manifest'
                  ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                  : 'border-transparent text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
              }`}
            >
              <FileJson className="h-3.5 w-3.5 text-[var(--ds-warn)]" />
              <span>Manifest (.json)</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'audit'}
              onClick={() => setActiveTab('audit')}
              className={`inline-flex shrink-0 items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-medium whitespace-nowrap ${
                activeTab === 'audit'
                  ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                  : 'border-transparent text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
              }`}
            >
              <ShieldCheck className="h-3.5 w-3.5 text-[var(--ds-good)]" />
              <span>Audit Log</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'runner'}
              onClick={() => setActiveTab('runner')}
              className={`inline-flex shrink-0 items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-medium whitespace-nowrap ${
                activeTab === 'runner'
                  ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                  : 'border-transparent text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
              }`}
            >
              <Play className="h-3.5 w-3.5 text-[var(--ds-call)]" />
              <span>Target Run Log</span>
            </button>
          </div>

          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-[var(--ds-good)]" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                <span>Copy Preview</span>
              </>
            )}
          </button>
        </div>

        {/* Code Preview Body */}
        <div className="min-h-0 flex-1 overflow-auto bg-[var(--ds-code)] p-4">
          <pre className="font-mono text-xs leading-relaxed text-[var(--ds-text)] whitespace-pre-wrap break-all">
            {activeText}
          </pre>
        </div>

        {/* Download Actions Footer */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-3">
          <div className="font-mono text-xs text-[var(--ds-muted)]">
            CLI flags: <code className="text-[var(--ds-text)]">--run</code> ·{' '}
            <code className="text-[var(--ds-text)]">--force-ram</code> ·{' '}
            <code className="text-[var(--ds-text)]">--post-init</code> ·{' '}
            <code className="text-[var(--ds-text)]">--pre-entry</code> ·{' '}
            <code className="text-[var(--ds-text)]">--dr</code> ·{' '}
            <code className="text-[var(--ds-text)]">--list</code> ·{' '}
            <code className="text-[var(--ds-text)]">--copy</code> ·{' '}
            <code className="text-[var(--ds-text)]">--in-place</code> ·{' '}
            <code className="text-[var(--ds-text)]">--rollback</code> ·{' '}
            <code className="text-[var(--ds-text)]">--verify</code>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() =>
                triggerBlobDownload(
                  bundle.manifestJson,
                  bundle.manifestFileName,
                  'application/json;charset=utf-8'
                )
              }
              className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
            >
              <Download className="h-3.5 w-3.5 text-[var(--ds-warn)]" />
              <span>Download .patch.json</span>
            </button>

            <button
              type="button"
              onClick={() =>
                triggerBlobDownload(
                  runResult?.patchedBytesOut ?? patchedBinaryBytes,
                  runResult?.outputFileName ?? bundle.patchedBinaryFileName,
                  'application/octet-stream'
                )
              }
              className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3 py-1.5 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
            >
              <Download className="h-3.5 w-3.5 text-[var(--ds-good)]" />
              <span>Download Patched Binary</span>
            </button>

            <button
              type="button"
              onClick={() =>
                triggerBlobDownload(
                  bundle.batchScript,
                  bundle.scriptFileName,
                  'application/x-bat;charset=utf-8'
                )
              }
              className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-3.5 py-1.5 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Download {bundle.scriptFileName}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
