import React, { useEffect, useState } from 'react';
import { formatHexVa } from '../engine/x86Decoder';
import type {
  ExportedPatchCmdBundle,
  PatchCmdDefaultMode,
  PatchCmdExportOptions,
} from '../types';

export interface PatchCmdExportModalProps {
  bundle: ExportedPatchCmdBundle | null;
  onUpdateOptions: (options: PatchCmdExportOptions) => void;
  onClose: () => void;
}

function formatByteHexList(bytes: number[]): string {
  return bytes
    .map((b) => (b & 0xff).toString(16).toUpperCase().padStart(2, '0'))
    .join(' ');
}

function triggerBlobDownload(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const PatchCmdExportModal: React.FC<PatchCmdExportModalProps> = ({
  bundle,
  onUpdateOptions,
  onClose,
}) => {
  const [activePreview, setActivePreview] = useState<
    'script' | 'manifest' | 'audit'
  >('script');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    if (!bundle) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [bundle, onClose]);

  if (!bundle) return null;

  const totalPatchedBytes = bundle.spans.reduce(
    (acc, s) => acc + s.patchedBytes.length,
    0
  );

  const copyText = async (key: string, payload: string) => {
    try {
      await navigator.clipboard.writeText(payload);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      setCopiedKey(null);
    }
  };

  const handleModeChange = (defaultMode: PatchCmdDefaultMode) => {
    if (bundle.options.defaultMode === defaultMode) return;
    onUpdateOptions({
      ...bundle.options,
      defaultMode,
    });
  };

  const handleToggleChecksum = () => {
    onUpdateOptions({
      ...bundle.options,
      recalculatePeChecksum: !bundle.options.recalculatePeChecksum,
    });
  };

  const handleDownloadCmd = () => {
    triggerBlobDownload(
      new Blob([bundle.cmdScript], {
        type: 'application/x-bat;charset=utf-8',
      }),
      bundle.scriptFileName
    );
  };

  const handleDownloadManifest = () => {
    triggerBlobDownload(
      new Blob([bundle.jsonManifest], {
        type: 'application/json;charset=utf-8',
      }),
      bundle.manifestFileName
    );
  };

  const handleDownloadPatchedBinary = () => {
    const safeBytes = new Uint8Array(bundle.patchedBinaryBytes);
    triggerBlobDownload(
      new Blob([safeBytes.buffer], {
        type: 'application/octet-stream',
      }),
      bundle.outputBinaryName
    );
  };

  const activePreviewPayload =
    activePreview === 'script'
      ? bundle.cmdScript
      : activePreview === 'manifest'
        ? bundle.jsonManifest
        : bundle.previewAuditLog;

  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center p-4 bg-slate-950/65"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="patch-cmd-modal-title"
        data-testid="patch-cmd-export-modal"
        onClick={(e) => e.stopPropagation()}
        className="flex flex-col w-full max-w-4xl max-h-[88vh] rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0e131d] text-slate-900 dark:text-slate-100 shadow-xl overflow-hidden"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <div className="space-y-1 min-w-0">
            <h2
              id="patch-cmd-modal-title"
              className="text-base font-semibold text-slate-900 dark:text-slate-100"
            >
              Hardened Patch Utility Export ({bundle.scriptFileName})
            </h2>
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              <span>Target {bundle.targetFileName}</span>
              <span aria-hidden="true">·</span>
              <span>{bundle.fileSize.toLocaleString()} B</span>
              <span aria-hidden="true">·</span>
              <span>
                {bundle.spans.length} span{bundle.spans.length === 1 ? '' : 's'} (
                {totalPatchedBytes} B)
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">
                SHA256 {bundle.patchedSha256Hex.slice(0, 16)}…
              </span>
              {bundle.peHeaderRepair.applicable && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono text-emerald-700 dark:text-emerald-400">
                    PE CheckSum 0x
                    {bundle.peHeaderRepair.oldCheckSum
                      .toString(16)
                      .toUpperCase()
                      .padStart(8, '0')}{' '}
                    → 0x
                    {bundle.peHeaderRepair.newCheckSum
                      .toString(16)
                      .toUpperCase()
                      .padStart(8, '0')}
                  </span>
                </>
              )}
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close patch launcher export dialog"
            className="px-2.5 py-1 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            Close
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 min-h-0 overflow-y-auto p-5 space-y-4">
          {/* Interactive Export Configuration Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Default Action:
              </span>
              <div className="flex items-center gap-1 p-0.5 rounded-md bg-slate-100 dark:bg-[#141c2a]">
                <button
                  type="button"
                  onClick={() => handleModeChange('copy_on_write')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    bundle.options.defaultMode === 'copy_on_write'
                      ? 'bg-white dark:bg-[#1f2b40] text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  Copy-on-Write ({bundle.outputBinaryName})
                </button>
                <button
                  type="button"
                  onClick={() => handleModeChange('in_place_backup')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    bundle.options.defaultMode === 'in_place_backup'
                      ? 'bg-white dark:bg-[#1f2b40] text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  In-Place + .bak ({bundle.backupBinaryName})
                </button>
              </div>
            </div>

            {bundle.peHeaderRepair.applicable && (
              <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={bundle.options.recalculatePeChecksum}
                  onChange={handleToggleChecksum}
                  className="rounded border-slate-300 dark:border-slate-700 text-sky-600 focus:ring-sky-500"
                />
                <span>Recalculate PE OptionalHeader.CheckSum</span>
              </label>
            )}
          </div>

          {/* Supported CLI Modes & Capabilities Table */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-800 dark:text-slate-200">
                Exported Script CLI Capabilities
              </span>
              <span className="text-slate-500 dark:text-slate-400 font-mono text-[11px] tabular-nums">
                FNV1a64 {bundle.baselineFnv1a64Hex} → {bundle.patchedFnv1a64Hex}
              </span>
            </div>

            <div className="rounded-md border border-slate-200 dark:border-slate-800 divide-y divide-slate-100 dark:divide-slate-800/80">
              {bundle.supportedFlags.map((cap) => (
                <div
                  key={cap.flag}
                  className="flex flex-wrap sm:flex-nowrap items-center justify-between gap-2 px-3 py-1.5 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <span className="font-mono font-semibold text-sky-700 dark:text-sky-300 mr-2">
                      {cap.commandPreview}
                    </span>
                    <span className="text-slate-600 dark:text-slate-400">
                      {cap.description}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText(`cli-${cap.flag}`, cap.commandPreview)}
                    className="px-2 py-0.5 text-[11px] font-medium rounded border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
                  >
                    {copiedKey === `cli-${cap.flag}` ? 'Copied' : 'Copy CLI'}
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* Coalesced Spans Table */}
          {bundle.spans.length > 0 && (
            <div className="rounded-md border border-slate-200 dark:border-slate-800 overflow-hidden">
              <table className="w-full text-left text-xs font-mono tabular-nums">
                <thead className="bg-slate-50 dark:bg-[#121926] text-slate-500 dark:text-slate-400 font-sans border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    <th className="px-3 py-2 font-medium">Address</th>
                    <th className="px-3 py-2 font-medium">File Offset</th>
                    <th className="px-3 py-2 font-medium">Section</th>
                    <th className="px-3 py-2 font-medium">Original Bytes</th>
                    <th className="px-3 py-2 font-medium">Patched Bytes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                  {bundle.spans.map((sp) => (
                    <tr key={`${sp.fileOffset}-${sp.va}`}>
                      <td className="px-3 py-1.5 text-sky-700 dark:text-sky-300">
                        {formatHexVa(sp.va)}
                      </td>
                      <td className="px-3 py-1.5 text-slate-600 dark:text-slate-300">
                        0x{sp.fileOffset.toString(16).toUpperCase()}
                      </td>
                      <td className="px-3 py-1.5 text-slate-600 dark:text-slate-300">
                        {sp.sectionName}
                      </td>
                      <td className="px-3 py-1.5 text-slate-500 dark:text-slate-400">
                        {formatByteHexList(sp.originalBytes)}
                      </td>
                      <td className="px-3 py-1.5 text-amber-700 dark:text-amber-300 font-medium">
                        {formatByteHexList(sp.patchedBytes)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* Segmented Script vs JSON Manifest vs Structured Audit Log Preview */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1 p-0.5 rounded-md bg-slate-100 dark:bg-[#141c2a]">
                <button
                  type="button"
                  onClick={() => setActivePreview('script')}
                  className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    activePreview === 'script'
                      ? 'bg-white dark:bg-[#1f2b40] text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  Hardened .cmd Script
                </button>
                <button
                  type="button"
                  onClick={() => setActivePreview('manifest')}
                  className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    activePreview === 'manifest'
                      ? 'bg-white dark:bg-[#1f2b40] text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  JSON Manifest ({bundle.manifestFileName})
                </button>
                <button
                  type="button"
                  onClick={() => setActivePreview('audit')}
                  className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    activePreview === 'audit'
                      ? 'bg-white dark:bg-[#1f2b40] text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  Audit Log ({bundle.logFileName})
                </button>
              </div>

              <button
                type="button"
                onClick={() => copyText(activePreview, activePreviewPayload)}
                className="px-2.5 py-1 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#192334] transition-colors whitespace-nowrap shrink-0"
              >
                {copiedKey === activePreview
                  ? 'Copied to Clipboard'
                  : activePreview === 'script'
                    ? 'Copy .cmd Script'
                    : activePreview === 'manifest'
                      ? 'Copy JSON Manifest'
                      : 'Copy Audit Log'}
              </button>
            </div>

            <pre
              data-testid="patch-cmd-preview-code"
              className="p-3.5 min-h-[132px] max-h-64 overflow-auto rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#090c12] text-[11.5px] leading-relaxed font-mono text-slate-800 dark:text-slate-200 whitespace-pre"
            >
              {activePreviewPayload}
            </pre>
          </div>
        </div>

        {/* Footer Actions */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 px-5 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b0f17] shrink-0">
          <span className="text-xs text-slate-500 dark:text-slate-400 truncate">
            CLI modes: <span className="font-mono">--verify</span> ·{' '}
            <span className="font-mono">--dry-run</span> ·{' '}
            <span className="font-mono">--in-place</span> ·{' '}
            <span className="font-mono">--rollback</span> ·{' '}
            <span className="font-mono">--run</span>
          </span>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleDownloadManifest}
              className="px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131a26] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#192334] transition-colors whitespace-nowrap shrink-0"
            >
              Download Manifest
            </button>

            <button
              type="button"
              onClick={handleDownloadPatchedBinary}
              className="px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131a26] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#192334] transition-colors whitespace-nowrap shrink-0"
            >
              Download {bundle.outputBinaryName}
            </button>

            <button
              type="button"
              onClick={handleDownloadCmd}
              className="px-4 py-1.5 text-xs font-medium rounded-md bg-slate-900 dark:bg-sky-600 text-white hover:bg-slate-800 dark:hover:bg-sky-500 transition-colors whitespace-nowrap shrink-0"
            >
              Download {bundle.scriptFileName}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
