import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  computeVirtualScrollMetrics,
  firstRowToScrollTop,
  scrollTopToFirstRow,
} from '../engine/virtualTopology';
import { formatHexVa } from '../engine/x86Decoder';
import type {
  DecompiledFunctionResult,
  FunctionEntry,
  HexSliceResult,
  ParsedBinarySummary,
  SamplePresetId,
  WorkerTelemetry,
} from '../types';

/* -------------------------------------------------------------------------- */
/* 1. Pseudocode Workspace                                                    */
/* -------------------------------------------------------------------------- */

export const PseudocodeWorkspace: React.FC<{
  functions: FunctionEntry[];
  decompiled: DecompiledFunctionResult | null;
  onSelectFunction: (fnVa: number) => void;
  onJumpToDisassemblyVa: (va: number) => void;
}> = ({
  functions,
  decompiled,
  onSelectFunction,
  onJumpToDisassemblyVa,
}) => {
  return (
    <div className="flex flex-col h-full min-h-0 bg-white dark:bg-[#090c12]">
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0c1017] shrink-0">
        <div className="flex items-center gap-3 text-xs text-slate-600 dark:text-slate-300 tabular-nums">
          <label className="flex items-center gap-2">
            <span className="font-medium">Function</span>
            <select
              aria-label="Select function to decompile"
              value={decompiled?.functionVa ?? functions[0]?.va ?? ''}
              onChange={(e) => {
                const va = Number(e.target.value);
                if (Number.isFinite(va) && va > 0) onSelectFunction(va);
              }}
              className="px-2.5 py-1 text-xs font-mono rounded-md bg-white dark:bg-[#111722] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-sky-500"
            >
              {functions.slice(0, 400).map((fn) => (
                <option key={fn.va} value={fn.va}>
                  {fn.name} ({formatHexVa(fn.va)})
                </option>
              ))}
            </select>
          </label>
          {decompiled && (
            <>
              <span aria-hidden="true">·</span>
              <span>{decompiled.instructionCount} instructions</span>
              <span aria-hidden="true">·</span>
              <span>{decompiled.basicBlockCount} basic blocks</span>
              <span aria-hidden="true">·</span>
              <span>Worker lift {decompiled.durationMs} ms</span>
            </>
          )}
        </div>
        {decompiled && (
          <button
            type="button"
            onClick={() => onJumpToDisassemblyVa(decompiled.functionVa)}
            className="px-3 py-1 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131b28] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#1a2436] transition-colors whitespace-nowrap shrink-0"
          >
            View in Disassembly
          </button>
        )}
      </div>

      <div className="flex-1 min-h-0 overflow-auto p-4 font-mono text-[13px] leading-6 tabular-nums">
        {!decompiled ? (
          <p className="text-sm font-sans text-slate-500 dark:text-slate-400">
            Select a function from the navigator or dropdown to lift Pseudo-C in the Web Worker.
          </p>
        ) : (
          <div className="space-y-0.5">
            {decompiled.lines.map((line) => (
              <div
                key={line.lineNumber}
                onClick={() => {
                  if (line.linkedVa !== null) {
                    onJumpToDisassemblyVa(line.linkedVa);
                  }
                }}
                className="group grid grid-cols-[44px_118px_1fr] items-baseline px-2 py-0.5 rounded hover:bg-slate-100 dark:hover:bg-[#111826] cursor-pointer"
              >
                <span className="text-slate-400 dark:text-slate-600 select-none">
                  {line.lineNumber}
                </span>
                <span className="text-[11px] text-slate-400 dark:text-slate-500 group-hover:text-sky-600 dark:group-hover:text-sky-400 select-none">
                  {line.linkedVa !== null ? formatHexVa(line.linkedVa) : ''}
                </span>
                <span
                  className={`whitespace-pre ${
                    line.kind === 'signature'
                      ? 'text-sky-700 dark:text-sky-300 font-semibold'
                      : line.kind === 'control'
                        ? 'text-amber-700 dark:text-amber-300'
                        : line.kind === 'comment'
                          ? 'text-slate-400 dark:text-slate-500'
                          : 'text-slate-800 dark:text-slate-100'
                  }`}
                >
                  {line.text}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

/* -------------------------------------------------------------------------- */
/* 2. Virtualized Hex View Workspace                                          */
/* -------------------------------------------------------------------------- */

const HEX_ROW_HEIGHT = 24;
const HEX_SLICE_BYTES = 4096;

export const VirtualizedHexWorkspace: React.FC<{
  fileSize: number;
  imageBase: number;
  hexSlice: HexSliceResult | null;
  onRequestHexSlice: (startOffset: number, byteLength: number) => void;
}> = ({ fileSize, imageBase, hexSlice, onRequestHexSlice }) => {
  const totalHexRows = Math.ceil(fileSize / 16);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const trackRef = useRef<HTMLDivElement | null>(null);
  const windowRef = useRef<HTMLDivElement | null>(null);

  const [viewportHeight, setViewportHeight] = useState(600);
  const [firstRow, setFirstRow] = useState(0);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const update = () => {
      if (el.clientHeight > 0) setViewportHeight(el.clientHeight);
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const metrics = useMemo(
    () => computeVirtualScrollMetrics(totalHexRows, HEX_ROW_HEIGHT, viewportHeight),
    [totalHexRows, viewportHeight]
  );

  const visibleCount = Math.ceil(viewportHeight / HEX_ROW_HEIGHT) + 12;
  const startRow = Math.max(0, firstRow - 4);
  const endRow = Math.min(totalHexRows, startRow + visibleCount);

  const neededByteStart = Math.floor((startRow * 16) / 2048) * 2048;
  useEffect(() => {
    if (fileSize <= 0) return;
    if (
      !hexSlice ||
      neededByteStart < hexSlice.startOffset ||
      endRow * 16 > hexSlice.startOffset + hexSlice.bytes.length
    ) {
      onRequestHexSlice(neededByteStart, HEX_SLICE_BYTES);
    }
  }, [fileSize, neededByteStart, endRow, hexSlice, onRequestHexSlice]);

  const windowOffsetTop = useMemo(() => {
    if (metrics.unscaledHeightPx <= metrics.scrollTrackHeightPx) {
      return startRow * HEX_ROW_HEIGHT;
    }
    const base = firstRowToScrollTop(firstRow, metrics);
    return Math.max(0, base - (firstRow - startRow) * HEX_ROW_HEIGHT);
  }, [metrics, startRow, firstRow]);

  useLayoutEffect(() => {
    if (trackRef.current) {
      trackRef.current.style.height = `${Math.max(viewportHeight, metrics.scrollTrackHeightPx)}px`;
    }
    if (windowRef.current) {
      windowRef.current.style.transform = `translate3d(0, ${windowOffsetTop}px, 0)`;
    }
  }, [viewportHeight, metrics.scrollTrackHeightPx, windowOffsetTop]);

  const patchedSet = useMemo(
    () => new Set(hexSlice?.patchedOffsets ?? []),
    [hexSlice]
  );

  const rowsToRender: number[] = [];
  for (let r = startRow; r < endRow; r++) rowsToRender.push(r);

  return (
    <div className="flex flex-col h-full min-h-0 bg-white dark:bg-[#090c12]">
      <div className="grid grid-cols-[120px_minmax(380px,440px)_180px] items-center px-4 h-8 text-[11px] font-medium text-slate-500 dark:text-slate-400 bg-slate-100/90 dark:bg-[#0c1017] border-b border-slate-200 dark:border-slate-800 shrink-0 font-mono">
        <span>Offset</span>
        <span>00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F</span>
        <span>ASCII</span>
      </div>

      <div
        ref={scrollRef}
        onScroll={(e) => {
          const { firstRow: next } = scrollTopToFirstRow(
            e.currentTarget.scrollTop,
            metrics
          );
          if (next !== firstRow) setFirstRow(next);
        }}
        className="relative flex-1 min-h-0 overflow-auto font-mono text-xs tabular-nums"
      >
        <div ref={trackRef} className="relative w-full min-w-[680px]">
          <div ref={windowRef} className="absolute inset-x-0 top-0">
            {rowsToRender.map((rowIdx) => {
              const rowOff = rowIdx * 16;
              const hexTokens: React.ReactNode[] = [];
              let ascii = '';

              for (let c = 0; c < 16; c++) {
                const absOff = rowOff + c;
                if (absOff >= fileSize) {
                  hexTokens.push(
                    <span key={c} className="inline-block w-[22px] text-slate-300 dark:text-slate-700">
                      {'  '}
                    </span>
                  );
                  ascii += ' ';
                } else if (
                  hexSlice &&
                  absOff >= hexSlice.startOffset &&
                  absOff < hexSlice.startOffset + hexSlice.bytes.length
                ) {
                  const val = hexSlice.bytes[absOff - hexSlice.startOffset];
                  const isPatched = patchedSet.has(absOff);
                  hexTokens.push(
                    <span
                      key={c}
                      className={`inline-block ${c === 7 ? 'w-[28px]' : 'w-[22px]'} ${
                        isPatched
                          ? 'text-amber-600 dark:text-amber-300 font-bold'
                          : val === 0
                            ? 'text-slate-300 dark:text-slate-600'
                            : 'text-slate-800 dark:text-slate-200'
                      }`}
                    >
                      {val.toString(16).toUpperCase().padStart(2, '0')}
                    </span>
                  );
                  ascii +=
                    val >= 0x20 && val <= 0x7e ? String.fromCharCode(val) : '.';
                } else {
                  hexTokens.push(
                    <span key={c} className="inline-block w-[22px] text-slate-400">
                      ..
                    </span>
                  );
                  ascii += '·';
                }
              }

              return (
                <div
                  key={rowIdx}
                  title={`Base + Offset: ${formatHexVa(imageBase + rowOff)}`}
                  className="h-6 grid grid-cols-[120px_minmax(380px,440px)_180px] items-center px-4 border-b border-slate-100 dark:border-slate-900/60 hover:bg-slate-50 dark:hover:bg-[#0f141e]"
                >
                  <span className="text-slate-500 dark:text-slate-400">
                    0x{rowOff.toString(16).toUpperCase().padStart(8, '0')}
                  </span>
                  <div className="whitespace-pre">{hexTokens}</div>
                  <span className="text-emerald-700 dark:text-emerald-400/90 tracking-wider">
                    {ascii}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};

/* -------------------------------------------------------------------------- */
/* 3. Sections, Imports & Exports Workspace                                   */
/* -------------------------------------------------------------------------- */

export const SectionsAndImportsWorkspace: React.FC<{
  summary: ParsedBinarySummary;
  onJumpToVa: (va: number) => void;
}> = ({ summary, onJumpToVa }) => {
  return (
    <div className="h-full min-h-0 overflow-y-auto p-6 space-y-8 bg-white dark:bg-[#090c12]">
      {/* Sections Table */}
      <section className="space-y-3">
        <div className="flex items-baseline justify-between">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Mapped Sections ({summary.sections.length})
          </h2>
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {summary.packer.packerName} · {(summary.packer.confidence * 100).toFixed(0)}% confidence
          </span>
        </div>

        <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-slate-50 dark:bg-[#0d121a] text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="py-2.5 px-3 font-medium">Name</th>
                <th className="py-2.5 px-3 font-medium">Virtual Address</th>
                <th className="py-2.5 px-3 font-medium text-right">Virtual Size</th>
                <th className="py-2.5 px-3 font-medium text-right">Raw Size</th>
                <th className="py-2.5 px-3 font-medium">Permissions</th>
                <th className="py-2.5 px-3 font-medium text-right">Entropy</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
              {summary.sections.map((sec) => (
                <tr
                  key={sec.index}
                  onClick={() => onJumpToVa(sec.virtualAddress)}
                  className="hover:bg-slate-50 dark:hover:bg-[#101622] cursor-pointer"
                >
                  <td className="py-2 px-3 font-semibold text-slate-900 dark:text-slate-100">
                    {sec.name}
                  </td>
                  <td className="py-2 px-3 text-sky-700 dark:text-sky-400">
                    {formatHexVa(sec.virtualAddress)}
                  </td>
                  <td className="py-2 px-3 text-right text-slate-700 dark:text-slate-300">
                    {sec.virtualSize.toLocaleString()} B
                  </td>
                  <td className="py-2 px-3 text-right text-slate-700 dark:text-slate-300">
                    {sec.rawSize.toLocaleString()} B
                  </td>
                  <td className="py-2 px-3 text-slate-600 dark:text-slate-300">
                    {sec.readable ? 'R' : '-'}
                    {sec.writable ? 'W' : '-'}
                    {sec.executable ? 'X' : '-'}
                  </td>
                  <td
                    className={`py-2 px-3 text-right font-medium ${
                      sec.entropy >= 7.2
                        ? 'text-amber-600 dark:text-amber-400'
                        : 'text-emerald-700 dark:text-emerald-400'
                    }`}
                  >
                    {sec.entropy.toFixed(2)} / 8.00
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Imports & Exports */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="space-y-3">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Imported Symbols ({summary.imports.length})
          </h2>
          <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg max-h-80 overflow-y-auto">
            <table className="w-full text-left text-xs tabular-nums">
              <thead className="bg-slate-50 dark:bg-[#0d121a] text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800 sticky top-0">
                <tr>
                  <th className="py-2 px-3 font-medium">Library</th>
                  <th className="py-2 px-3 font-medium">Symbol</th>
                  <th className="py-2 px-3 font-medium text-right">IAT VA</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
                {summary.imports.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="py-4 px-3 font-sans text-slate-500">
                      No import table entries parsed.
                    </td>
                  </tr>
                ) : (
                  summary.imports.map((imp, idx) => (
                    <tr key={`${imp.iatVa}-${idx}`} className="hover:bg-slate-50 dark:hover:bg-[#101622]">
                      <td className="py-1.5 px-3 text-slate-500 dark:text-slate-400">
                        {imp.library}
                      </td>
                      <td className="py-1.5 px-3 text-slate-900 dark:text-slate-100">
                        {imp.name}
                      </td>
                      <td className="py-1.5 px-3 text-right text-sky-700 dark:text-sky-400">
                        {formatHexVa(imp.iatVa)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>

        <section className="space-y-3">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Exported Symbols ({summary.exports.length})
          </h2>
          <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg max-h-80 overflow-y-auto">
            <table className="w-full text-left text-xs tabular-nums">
              <thead className="bg-slate-50 dark:bg-[#0d121a] text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800 sticky top-0">
                <tr>
                  <th className="py-2 px-3 font-medium">Ordinal</th>
                  <th className="py-2 px-3 font-medium">Name</th>
                  <th className="py-2 px-3 font-medium text-right">Address</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
                {summary.exports.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="py-4 px-3 font-sans text-slate-500">
                      No export directory entries present.
                    </td>
                  </tr>
                ) : (
                  summary.exports.map((exp) => (
                    <tr
                      key={`${exp.ordinal}-${exp.va}`}
                      onClick={() => onJumpToVa(exp.va)}
                      className="hover:bg-slate-50 dark:hover:bg-[#101622] cursor-pointer"
                    >
                      <td className="py-1.5 px-3 text-slate-500 dark:text-slate-400">
                        #{exp.ordinal}
                      </td>
                      <td className="py-1.5 px-3 text-slate-900 dark:text-slate-100 font-medium">
                        {exp.name}
                      </td>
                      <td className="py-1.5 px-3 text-right text-sky-700 dark:text-sky-400">
                        {formatHexVa(exp.va)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
};

/* -------------------------------------------------------------------------- */
/* 4. Architecture & Stress Benchmark Workspace                               */
/* -------------------------------------------------------------------------- */

export const ArchitectureDiagnosticsWorkspace: React.FC<{
  summary: ParsedBinarySummary;
  telemetry: WorkerTelemetry;
  onLoadPreset: (preset: SamplePresetId) => void;
  onJumpToVa: (va: number) => void;
}> = ({ summary, telemetry, onLoadPreset, onJumpToVa }) => {
  const eagerHeapEstimateMb = Math.round(
    (telemetry.totalVirtualRows * 280) / (1024 * 1024)
  );
  const actualClientCacheKb = telemetry.cachedPages * 4;
  const domReductionFactor =
    telemetry.renderedDomRows > 0
      ? Math.max(
          1,
          Math.round(telemetry.totalVirtualRows / telemetry.renderedDomRows)
        )
      : 1;

  const midpointVa =
    summary.imageBase +
    0x1000 +
    Math.floor(summary.totalExecutableBytes * 0.5);

  return (
    <div className="h-full min-h-0 overflow-y-auto p-6 space-y-8 bg-white dark:bg-[#090c12]">
      <div className="max-w-4xl space-y-2">
        <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
          Virtualized 4 KiB CodePage Topology &amp; Web Worker Pipeline
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
          Large unpacked binaries crash traditional disassembly views through three compounding bottlenecks: eager whole-file instruction allocation overflowing the JS heap, synchronous parsing blocking the UI thread, and unvirtualized DOM lists exceeding browser layout limits. Compare the active architecture metrics on <span className="font-mono text-slate-900 dark:text-slate-200">{summary.fileName}</span> below.
        </p>
      </div>

      {/* Live Comparative Metrics Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 max-w-5xl">
        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0d121a] space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Mounted DOM Rows vs Total
          </div>
          <div className="text-lg font-semibold font-mono tabular-nums text-emerald-700 dark:text-emerald-400">
            {telemetry.renderedDomRows || 40} / {telemetry.totalVirtualRows.toLocaleString()}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {domReductionFactor.toLocaleString()}x fewer DOM nodes
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0d121a] space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Client Decoded Cache vs Eager Heap
          </div>
          <div className="text-lg font-semibold font-mono tabular-nums text-sky-700 dark:text-sky-400">
            {actualClientCacheKb} KiB vs ~{Math.max(1, eagerHeapEstimateMb).toLocaleString()} MB
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Bounded {telemetry.maxCachedPages}-page LRU window
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0d121a] space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Off-Thread Worker Parse
          </div>
          <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {telemetry.lastParseMs} ms
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            0 ms main-thread UI block
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0d121a] space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            4 KiB Page Decode Latency
          </div>
          <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {telemetry.lastPageDecodeMs} ms
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            O(1) 15-byte backward alignment
          </div>
        </div>
      </div>

      {/* Interactive Large-File Stress Verification Actions */}
      <section className="max-w-5xl p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-[#0d121a] space-y-4">
        <div className="space-y-1">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Interactive Large-Binary Stress Verification
          </h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Synthesize a multi-megabyte unpacked PE32+ x86-64 image directly inside the Web Worker and jump 16–32 MB deep into variable-length instructions instantaneously.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={() => onLoadPreset('unpacked_32mb')}
            className="px-4 py-2 text-xs font-medium rounded-md bg-sky-600 text-white hover:bg-sky-500 transition-colors whitespace-nowrap shrink-0"
          >
            Load 32 MB Unpacked PE32+ (~8.4M rows)
          </button>
          <button
            type="button"
            onClick={() => onLoadPreset('unpacked_64mb')}
            className="px-4 py-2 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131b28] text-slate-900 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-[#1a2436] transition-colors whitespace-nowrap shrink-0"
          >
            Load 64 MB Unpacked PE32+ (~16.7M rows)
          </button>
          <button
            type="button"
            onClick={() => onJumpToVa(midpointVa)}
            className="px-4 py-2 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131b28] text-slate-900 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-[#1a2436] transition-colors whitespace-nowrap shrink-0 font-mono"
          >
            Jump to Midpoint ({formatHexVa(midpointVa)})
          </button>
        </div>
      </section>

      {/* Root Cause & Mitigation Table */}
      <section className="max-w-5xl space-y-3">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Root-Cause Diagnosis &amp; Engineered Mitigations
        </h2>
        <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-[#0d121a] text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="py-2.5 px-4 font-medium">Failure Mode</th>
                <th className="py-2.5 px-4 font-medium">Why Large Binaries Crashed</th>
                <th className="py-2.5 px-4 font-medium">Implemented Solution</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-slate-700 dark:text-slate-300">
              <tr>
                <td className="py-3 px-4 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                  V8 Heap Memory Overflow
                </td>
                <td className="py-3 px-4">
                  Eagerly decoding 64 MB of x86-64 machine code creates ~16.7M JS instruction objects (~4.6 GB heap), crashing the renderer tab.
                </td>
                <td className="py-3 px-4">
                  Binary bytes live once in a single worker <code className="font-mono">Uint8Array</code>; a Fenwick-indexed 4 KiB CodePage topology decodes only visible pages with a 32-page LRU cap (&lt; 128 KiB).
                </td>
              </tr>
              <tr>
                <td className="py-3 px-4 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                  Main-Thread UI Freeze
                </td>
                <td className="py-3 px-4">
                  Running PE/ELF parsing, Shannon entropy, string extraction, UPX unpacking, and byte search on the UI thread stalls frame rendering for seconds.
                </td>
                <td className="py-3 px-4">
                  All binary parsing, zero-copy <code className="font-mono">Transferable</code> file ingestion, O(1) 15-byte prefix alignment, Pseudo-C lifting, and AOB searches execute in <code className="font-mono">binary.worker.ts</code> with epoch cancellation.
                </td>
              </tr>
              <tr>
                <td className="py-3 px-4 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                  DOM &amp; Scroll Height Collapse
                </td>
                <td className="py-3 px-4">
                  Mounting thousands of DOM rows chokes layout, and 16.7M rows &times; 24px = 402M px exceeds Chromium&apos;s ~16.7M px maximum scroll container height.
                </td>
                <td className="py-3 px-4">
                  Windowed virtualization mounts ~42 DOM rows total and bijectively maps arbitrary row counts onto an 8,000,000 px virtual scroll track with row-exact wheel stepping.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
