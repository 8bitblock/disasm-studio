import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2, Code2, Quote, ShieldCheck, Wrench, X } from 'lucide-react';
import type {
  ArchitectureMode,
  BinarySection,
  PatchTargetInspection,
  StringPatchEncoding,
  StringPatchRequest,
  StringZeroFillPolicy,
} from '../types';
import {
  assembleQuickX86Patch,
  buildSemanticCodePreset,
  mergeWildcardHexBytes,
  planStringLiteralPatch,
  type SemanticCodePatchPreset,
} from '../engine/stringPatchPlanner';

type PatchStudioMode = 'string' | 'asm' | 'hex';

interface PatchStudioModalProps {
  isOpen: boolean;
  arch: ArchitectureMode;
  sections: BinarySection[];
  imageBytesPreview: Uint8Array | null;
  inspection: PatchTargetInspection | null;
  onClose: () => void;
  onCommitRawPatch: (va: number, bytes: number[], description: string) => Promise<void>;
  onCommitStringPatch: (req: StringPatchRequest) => Promise<void>;
}

function formatHexPreview(bytes: number[], maxBytes = 24): string {
  if (bytes.length === 0) return '(empty)';
  const head = bytes
    .slice(0, maxBytes)
    .map((b) => (b & 0xff).toString(16).padStart(2, '0'))
    .join(' ');
  return bytes.length > maxBytes ? `${head} ... (${bytes.length} B)` : head;
}

function formatAsciiPreview(bytes: number[], maxBytes = 32): string {
  return bytes
    .slice(0, maxBytes)
    .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : b === 0 ? '·' : '.'))
    .join('');
}

export const PatchStudioModal: React.FC<PatchStudioModalProps> = ({
  isOpen,
  arch,
  sections,
  imageBytesPreview,
  inspection,
  onClose,
  onCommitRawPatch,
  onCommitStringPatch,
}) => {
  const [mode, setMode] = useState<PatchStudioMode>('string');
  const [stringDraft, setStringDraft] = useState('');
  const [encoding, setEncoding] = useState<StringPatchEncoding>('utf8');
  const [zeroFillPolicy, setZeroFillPolicy] = useState<StringZeroFillPolicy>('null_and_zero_fill');
  const [interpretEscapes, setInterpretEscapes] = useState(true);
  const [allowOverflow, setAllowOverflow] = useState(false);

  const [asmDraft, setAsmDraft] = useState('nop');
  const [hexDraft, setHexDraft] = useState('');
  const [descriptionDraft, setDescriptionDraft] = useState('');
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [isApplying, setIsApplying] = useState(false);

  useEffect(() => {
    if (!isOpen || !inspection) return;
    setSubmitError(null);
    setAllowOverflow(false);
    if (inspection.isStringSlot || !inspection.executableSection) {
      setMode('string');
      setStringDraft(inspection.escapedDraft || inspection.currentText || '');
      setEncoding(inspection.encoding);
      setZeroFillPolicy('null_and_zero_fill');
      setDescriptionDraft('');
    } else {
      setMode('asm');
      setStringDraft(inspection.escapedDraft || '');
      setEncoding('utf8');
      setAsmDraft(inspection.instructionText || 'nop');
      setHexDraft(
        inspection.activeBytes
          .slice(0, Math.max(1, inspection.instructionLength))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join(' ')
      );
      setDescriptionDraft('');
    }
  }, [isOpen, inspection]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose]);

  const previewResult = useMemo(() => {
    if (!inspection) {
      return { ok: false, targetVa: 0, bytes: [] as number[], error: 'No target VA selected.', warning: '' };
    }

    if (mode === 'string') {
      // Build local section slice buffer if full image isn't held on main thread
      if (imageBytesPreview) {
        const plan = planStringLiteralPatch(imageBytesPreview, sections, {
          targetVa: inspection.slotStartVa,
          draftText: stringDraft,
          encoding,
          zeroFillPolicy,
          interpretEscapes,
          allowOverflow,
        });
        return {
          ok: plan.ok,
          targetVa: plan.startVa,
          bytes: plan.replacementBytes,
          error: plan.error,
          warning: plan.warning,
        };
      }

      // Lightweight preview directly against `inspection.activeBytes`
      const fakeSec: BinarySection = {
        name: inspection.sectionName,
        virtualAddress: inspection.slotStartVa,
        virtualSize: Math.max(inspection.activeBytes.length, 256),
        rawOffset: 0,
        rawSize: Math.max(inspection.activeBytes.length, 64),
        executable: inspection.executableSection,
        writable: true,
        readable: true,
        entropy: 4.5,
      };
      const localBuf = new Uint8Array(Math.max(inspection.activeBytes.length, 64));
      localBuf.set(inspection.activeBytes);
      const plan = planStringLiteralPatch(localBuf, [fakeSec], {
        targetVa: inspection.slotStartVa,
        draftText: stringDraft,
        encoding,
        zeroFillPolicy,
        interpretEscapes,
        allowOverflow,
      });
      return {
        ok: plan.ok,
        targetVa: inspection.slotStartVa,
        bytes: plan.replacementBytes,
        error: plan.error,
        warning: plan.warning,
      };
    }

    if (mode === 'asm') {
      const assembled = assembleQuickX86Patch(
        asmDraft,
        inspection.va,
        inspection.executableSection ? inspection.instructionLength : 0
      );
      return {
        ok: assembled.ok,
        targetVa: inspection.va,
        bytes: assembled.bytes,
        error: assembled.error ?? '',
        warning:
          assembled.ok &&
          inspection.executableSection &&
          assembled.bytes.length > inspection.instructionLength
            ? `Assembled patch (${assembled.bytes.length} B) spans past current ${inspection.instructionLength}-byte instruction.`
            : '',
      };
    }

    const merged = mergeWildcardHexBytes(hexDraft, inspection.originalBytes);
    return {
      ok: merged.ok,
      targetVa: inspection.va,
      bytes: merged.bytes,
      error: merged.error ?? '',
      warning: '',
    };
  }, [
    inspection,
    mode,
    imageBytesPreview,
    sections,
    stringDraft,
    encoding,
    zeroFillPolicy,
    interpretEscapes,
    allowOverflow,
    asmDraft,
    hexDraft,
  ]);

  if (!isOpen || !inspection) return null;

  const applyPreset = (preset: SemanticCodePatchPreset) => {
    const baseBytes = inspection.originalBytes.slice(
      0,
      Math.max(1, inspection.instructionLength)
    );
    const built = buildSemanticCodePreset(preset, baseBytes, arch);
    if (!built.ok) {
      setSubmitError(built.error ?? 'Preset is not valid on this instruction.');
      return;
    }
    setSubmitError(null);
    setMode('hex');
    setHexDraft(built.bytes.map((b) => b.toString(16).padStart(2, '0')).join(' '));
    setDescriptionDraft(built.summary);
  };

  const handleApply = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!previewResult.ok || previewResult.bytes.length === 0) {
      setSubmitError(previewResult.error || 'Enter a valid patch replacement.');
      return;
    }
    setIsApplying(true);
    setSubmitError(null);
    try {
      if (mode === 'string') {
        await onCommitStringPatch({
          va: inspection.slotStartVa,
          text: stringDraft,
          encoding,
          zeroFillPolicy,
          interpretEscapes,
          allowOverflow,
          description:
            descriptionDraft.trim() ||
            `String literal (${encoding.toUpperCase()}, 0x00 fill) = "${stringDraft.slice(0, 40)}"`,
        });
      } else {
        const desc =
          descriptionDraft.trim() ||
          (mode === 'asm'
            ? `ASM [${asmDraft.trim()}]`
            : `Hex patch (${previewResult.bytes.length} B)`);
        await onCommitRawPatch(previewResult.targetVa, previewResult.bytes, desc);
      }
      onClose();
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsApplying(false);
    }
  };

  const originalCompareSlice = inspection.originalBytes.slice(
    0,
    Math.max(previewResult.bytes.length, Math.min(16, inspection.originalBytes.length))
  );

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="patch-studio-title"
      onClick={onClose}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-3 sm:p-4"
    >
      <form
        onSubmit={(e) => void handleApply(e)}
        onClick={(e) => e.stopPropagation()}
        className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-lg border border-[var(--ds-border)] bg-[var(--ds-panel)] shadow-2xl"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-3">
          <div className="flex items-start gap-2.5">
            <Wrench className="mt-0.5 h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
            <div>
              <h2 id="patch-studio-title" className="text-sm font-semibold text-[var(--ds-text)]">
                Patch Studio · 0x{(mode === 'string' ? inspection.slotStartVa : inspection.va).toString(16)}
              </h2>
              <p className="mt-0.5 font-mono text-[11px] text-[var(--ds-muted)] tabular-nums">
                Section {inspection.sectionName} · File +0x
                {(mode === 'string' ? inspection.slotFileOffset : inspection.fileOffset).toString(16)} ·{' '}
                {inspection.isStringSlot
                  ? `Detected ${inspection.encoding.toUpperCase()} string slot (${inspection.slotCapacityBytes} B capacity)`
                  : `Instruction: ${inspection.instructionText} (${inspection.instructionLength} B)`}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close Patch Studio"
            className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] p-1.5 text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Mode Tabs: String Literal (0x00 fill) | Assembly & Presets | Hex & Wildcards (??) */}
        <div className="flex items-center gap-1 border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] px-4 py-2 text-xs">
          <button
            type="button"
            onClick={() => setMode('string')}
            className={`inline-flex items-center gap-1.5 rounded border px-3 py-1 font-medium whitespace-nowrap ${
              mode === 'string'
                ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                : 'border-transparent text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
            }`}
          >
            <Quote className="h-3.5 w-3.5 text-[var(--ds-str)]" />
            <span>String Literal (0x00 Fill)</span>
          </button>

          <button
            type="button"
            onClick={() => setMode('asm')}
            className={`inline-flex items-center gap-1.5 rounded border px-3 py-1 font-medium whitespace-nowrap ${
              mode === 'asm'
                ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                : 'border-transparent text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
            }`}
          >
            <Code2 className="h-3.5 w-3.5 text-[var(--ds-call)]" />
            <span>Assembly &amp; Presets</span>
          </button>

          <button
            type="button"
            onClick={() => setMode('hex')}
            className={`inline-flex items-center gap-1.5 rounded border px-3 py-1 font-medium whitespace-nowrap ${
              mode === 'hex'
                ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                : 'border-transparent text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
            }`}
          >
            <span>Hex &amp; Wildcards (??)</span>
          </button>
        </div>

        {/* Body */}
        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4 text-xs">
          {mode === 'string' && (
            <div className="space-y-3">
              <div>
                <div className="mb-1 flex items-center justify-between">
                  <label htmlFor="patch-string-input" className="font-medium text-[var(--ds-text)]">
                    Replacement String Literal
                  </label>
                  <span className="font-mono text-[11px] text-[var(--ds-muted)] tabular-nums">
                    {previewResult.bytes.length} / {Math.max(1, inspection.slotCapacityBytes)} slot bytes · 0x00 padded (never 0x90)
                  </span>
                </div>
                <input
                  id="patch-string-input"
                  type="text"
                  value={stringDraft}
                  onChange={(e) => setStringDraft(e.target.value)}
                  placeholder="Enter replacement string (e.g. OOOOOOOO)"
                  className="w-full rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-3 py-2 font-mono text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
                  autoFocus
                />
                {inspection.currentText && (
                  <p className="mt-1 font-mono text-[11px] text-[var(--ds-muted)]">
                    Current literal: <span className="text-[var(--ds-str)]">&quot;{inspection.currentText}&quot;</span>
                  </p>
                )}
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="patch-string-encoding" className="mb-1 block font-medium text-[var(--ds-muted)]">
                    Encoding
                  </label>
                  <select
                    id="patch-string-encoding"
                    value={encoding}
                    onChange={(e) => setEncoding(e.target.value as StringPatchEncoding)}
                    className="w-full rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2.5 py-1.5 text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
                  >
                    <option value="utf8">ASCII / UTF-8 (1-byte NUL)</option>
                    <option value="utf16le">UTF-16LE Wide (2-byte WCHAR NUL)</option>
                  </select>
                </div>

                <div>
                  <label htmlFor="patch-string-fill" className="mb-1 block font-medium text-[var(--ds-muted)]">
                    Terminator &amp; Trailing Bytes
                  </label>
                  <select
                    id="patch-string-fill"
                    value={zeroFillPolicy}
                    onChange={(e) => setZeroFillPolicy(e.target.value as StringZeroFillPolicy)}
                    className="w-full rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2.5 py-1.5 text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
                  >
                    <option value="null_and_zero_fill">NUL + 0x00 Zero-Fill Old Tail (Recommended)</option>
                    <option value="null_preserve_tail">NUL Terminator Only (Preserve Tail)</option>
                    <option value="exact_no_null">Exact Character Bytes (No NUL)</option>
                  </select>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-4 pt-1">
                <label className="inline-flex cursor-pointer items-center gap-2 text-[var(--ds-text)]">
                  <input
                    type="checkbox"
                    checked={interpretEscapes}
                    onChange={(e) => setInterpretEscapes(e.target.checked)}
                    className="rounded border-[var(--ds-border)]"
                  />
                  <span>Interpret C escapes (\n, \r, \t, \0, \xHH)</span>
                </label>

                <label className="inline-flex cursor-pointer items-center gap-2 text-[var(--ds-warn)]">
                  <input
                    type="checkbox"
                    checked={allowOverflow}
                    onChange={(e) => setAllowOverflow(e.target.checked)}
                    className="rounded border-[var(--ds-border)]"
                  />
                  <span>Unlock slot overflow (overwrite adjacent data)</span>
                </label>
              </div>
            </div>
          )}

          {mode === 'asm' && (
            <div className="space-y-3">
              <div>
                <div className="mb-1.5 font-medium text-[var(--ds-muted)]">
                  One-Click Semantic Code Presets
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      ['nop', `NOP Out (${inspection.instructionLength}B)`],
                      ['ret0', 'Force Return 0'],
                      ['ret1', 'Force Return 1'],
                      ['invert_jcc', 'Invert Jcc'],
                      ['force_jmp', 'Force Unconditional JMP'],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => applyPreset(id)}
                      className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2.5 py-1 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label htmlFor="patch-asm-input" className="mb-1 block font-medium text-[var(--ds-text)]">
                  Quick x86/x64 Patch Statements (semicolon separated)
                </label>
                <input
                  id="patch-asm-input"
                  type="text"
                  value={asmDraft}
                  onChange={(e) => setAsmDraft(e.target.value)}
                  placeholder="e.g. xor eax, eax; ret   or   jmp 0x140001080"
                  className="w-full rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-3 py-2 font-mono text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
                />
                <p className="mt-1 text-[11px] text-[var(--ds-muted)]">
                  Shorter instruction sequences automatically pad remaining bytes of the replaced instruction with 0x90 NOPs to preserve instruction stream alignment.
                </p>
              </div>
            </div>
          )}

          {mode === 'hex' && (
            <div className="space-y-2">
              <label htmlFor="patch-hex-input" className="block font-medium text-[var(--ds-text)]">
                Hex Bytes with Optional Wildcards (??, 4?, ?F keep pristine byte/nibble)
              </label>
              <textarea
                id="patch-hex-input"
                rows={3}
                value={hexDraft}
                onChange={(e) => setHexDraft(e.target.value)}
                placeholder="e.g. 90 90   or   0F 85 ?? ?? ?? ??"
                className="w-full rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-3 py-2 font-mono text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
              />
            </div>
          )}

          {/* Optional Description */}
          <div>
            <label htmlFor="patch-desc-input" className="mb-1 block font-medium text-[var(--ds-muted)]">
              Patch Ledger Note (optional)
            </label>
            <input
              id="patch-desc-input"
              type="text"
              value={descriptionDraft}
              onChange={(e) => setDescriptionDraft(e.target.value)}
              placeholder="Optional description recorded in patch.cmd manifest"
              className="w-full rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-3 py-1.5 text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
            />
          </div>

          {/* Live Pristine vs Replacement Preview */}
          <div className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg1)] p-3 font-mono text-[11px] tabular-nums">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div>
                <div className="font-sans font-medium text-[var(--ds-muted)]">Pristine Bytes</div>
                <div className="mt-0.5 break-all text-[var(--ds-bad)]">
                  {formatHexPreview(originalCompareSlice)}
                </div>
                <div className="mt-0.5 text-[var(--ds-muted)]">
                  ASCII: {formatAsciiPreview(originalCompareSlice)}
                </div>
              </div>
              <div>
                <div className="font-sans font-medium text-[var(--ds-muted)]">
                  Effective Replacement ({previewResult.bytes.length} B)
                </div>
                <div className="mt-0.5 break-all text-[var(--ds-good)]">
                  {previewResult.ok ? formatHexPreview(previewResult.bytes) : '—'}
                </div>
                <div className="mt-0.5 text-[var(--ds-str)]">
                  ASCII: {previewResult.ok ? formatAsciiPreview(previewResult.bytes) : '—'}
                </div>
              </div>
            </div>
          </div>

          {(submitError || (!previewResult.ok && previewResult.error)) && (
            <div className="flex items-start gap-2 rounded border border-[var(--ds-bad)] bg-[var(--ds-code)] p-2.5 text-xs text-[var(--ds-bad)]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{submitError || previewResult.error}</span>
            </div>
          )}

          {previewResult.ok && previewResult.warning && (
            <div className="flex items-start gap-2 rounded border border-[var(--ds-warn)] bg-[var(--ds-code)] p-2.5 text-xs text-[var(--ds-warn)]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{previewResult.warning}</span>
            </div>
          )}

          {previewResult.ok && !previewResult.warning && mode === 'string' && (
            <div className="flex items-center gap-2 text-xs text-[var(--ds-good)]">
              <ShieldCheck className="h-4 w-4 shrink-0" />
              <span>
                Verified safe in-place string slot write · Atomic pristine span · Synchronizes Strings &amp; Decompiler views immediately.
              </span>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-2 border-t border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-3">
          <button
            type="button"
            onClick={onClose}
            className="rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-3.5 py-1.5 text-xs font-medium text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={!previewResult.ok || previewResult.bytes.length === 0 || isApplying}
            className="inline-flex items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-45"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            <span>Apply Atomic Patch</span>
          </button>
        </div>
      </form>
    </div>
  );
};
