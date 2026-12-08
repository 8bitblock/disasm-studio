import React, { useMemo, useRef, useState } from 'react';
import { formatHexVa } from '../engine/x86Decoder';
import type { ExtractedString, FunctionEntry } from '../types';

export interface VirtualizedNavigatorSidebarProps {
  functions: FunctionEntry[];
  strings: ExtractedString[];
  selectedVa: number | null;
  onJumpToVa: (va: number, switchToDisassembly?: boolean) => void;
  onDecompileFunction: (fnVa: number) => void;
}

const ITEM_HEIGHT = 32;

export const VirtualizedNavigatorSidebar: React.FC<
  VirtualizedNavigatorSidebarProps
> = ({
  functions,
  strings,
  selectedVa,
  onJumpToVa,
  onDecompileFunction,
}) => {
  const [mode, setMode] = useState<'functions' | 'strings'>('functions');
  const [filter, setFilter] = useState('');
  const [scrollTop, setScrollTop] = useState(0);
  const listRef = useRef<HTMLDivElement | null>(null);
  const trackRef = useRef<HTMLDivElement | null>(null);
  const windowRef = useRef<HTMLDivElement | null>(null);

  const q = filter.trim().toLowerCase();

  const filteredFunctions = useMemo(() => {
    if (!q) return functions;
    return functions.filter(
      (f) =>
        f.name.toLowerCase().includes(q) ||
        formatHexVa(f.va).toLowerCase().includes(q)
    );
  }, [functions, q]);

  const filteredStrings = useMemo(() => {
    if (!q) return strings;
    return strings.filter(
      (s) =>
        s.text.toLowerCase().includes(q) ||
        formatHexVa(s.va).toLowerCase().includes(q)
    );
  }, [strings, q]);

  const totalCount =
    mode === 'functions' ? filteredFunctions.length : filteredStrings.length;
  const containerHeight = 620;
  const firstIdx = Math.max(0, Math.floor(scrollTop / ITEM_HEIGHT) - 4);
  const visibleCount = Math.ceil(containerHeight / ITEM_HEIGHT) + 10;
  const endIdx = Math.min(totalCount, firstIdx + visibleCount);

  React.useLayoutEffect(() => {
    if (trackRef.current) {
      trackRef.current.style.height = `${totalCount * ITEM_HEIGHT}px`;
    }
    if (windowRef.current) {
      windowRef.current.style.transform = `translate3d(0, ${firstIdx * ITEM_HEIGHT}px, 0)`;
    }
  }, [totalCount, firstIdx]);

  return (
    <aside
      aria-label="Functions and strings navigator"
      className="flex flex-col h-full min-h-0 bg-slate-50 dark:bg-[#0d121a] border-r border-slate-200 dark:border-slate-800 w-full md:w-[264px] shrink-0"
    >
      {/* Segmented Switch */}
      <div className="p-2.5 border-b border-slate-200 dark:border-slate-800 space-y-2 shrink-0">
        <div
          role="tablist"
          aria-label="Navigator category"
          className="grid grid-cols-2 gap-1 p-0.5 rounded-md bg-slate-200/70 dark:bg-[#131a26]"
        >
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'functions'}
            onClick={() => {
              setMode('functions');
              setScrollTop(0);
              if (listRef.current) listRef.current.scrollTop = 0;
            }}
            className={`px-2.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 tabular-nums ${
              mode === 'functions'
                ? 'bg-white dark:bg-[#1c2638] text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            Functions ({functions.length.toLocaleString()})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'strings'}
            onClick={() => {
              setMode('strings');
              setScrollTop(0);
              if (listRef.current) listRef.current.scrollTop = 0;
            }}
            className={`px-2.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 tabular-nums ${
              mode === 'strings'
                ? 'bg-white dark:bg-[#1c2638] text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            Strings ({strings.length.toLocaleString()})
          </button>
        </div>

        <label className="block">
          <span className="sr-only">
            Filter {mode === 'functions' ? 'functions' : 'strings'}
          </span>
          <input
            type="search"
            value={filter}
            onChange={(e) => {
              setFilter(e.target.value);
              setScrollTop(0);
              if (listRef.current) listRef.current.scrollTop = 0;
            }}
            placeholder={
              mode === 'functions'
                ? 'Filter symbol or VA...'
                : 'Filter string literal...'
            }
            className="w-full px-2.5 py-1.5 text-xs rounded-md bg-white dark:bg-[#090c12] text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
          />
        </label>
      </div>

      {/* Virtualized Sidebar List */}
      <div
        ref={listRef}
        onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
        className="relative flex-1 min-h-0 overflow-y-auto font-mono text-xs tabular-nums"
      >
        {totalCount === 0 ? (
          <div className="p-4 text-xs font-sans text-slate-500 dark:text-slate-400">
            No matching {mode} found.
          </div>
        ) : (
          <div ref={trackRef} className="relative w-full">
            <div ref={windowRef} className="absolute inset-x-0 top-0">
              {mode === 'functions'
                ? filteredFunctions.slice(firstIdx, endIdx).map((fn) => {
                    const active =
                      selectedVa !== null &&
                      selectedVa >= fn.va &&
                      selectedVa < fn.va + Math.max(16, fn.size);
                    return (
                      <div
                        key={fn.va}
                        className={`h-8 group flex items-center justify-between px-2.5 border-b border-slate-200/50 dark:border-slate-800/50 transition-colors ${
                          active
                            ? 'bg-sky-500/15 dark:bg-sky-500/20'
                            : 'hover:bg-slate-200/60 dark:hover:bg-[#141c29]'
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => onJumpToVa(fn.va, true)}
                          className="flex-1 min-w-0 text-left flex items-center gap-2 py-1 focus:outline-none"
                          title={`${fn.name} @ ${formatHexVa(fn.va)}`}
                        >
                          <span className="text-[11px] text-slate-400 dark:text-slate-500 shrink-0">
                            {formatHexVa(fn.va).slice(-6)}
                          </span>
                          <span
                            className={`truncate ${
                              fn.guessed
                                ? 'text-amber-700 dark:text-amber-300/90'
                                : 'text-slate-800 dark:text-slate-100 font-medium'
                            }`}
                          >
                            {fn.name}
                          </span>
                        </button>
                        <button
                          type="button"
                          onClick={() => onDecompileFunction(fn.va)}
                          aria-label={`Decompile ${fn.name}`}
                          title="Decompile in Web Worker"
                          className="opacity-0 group-hover:opacity-100 focus:opacity-100 px-1.5 py-0.5 text-[10px] font-sans font-medium rounded text-sky-700 dark:text-sky-300 hover:bg-sky-500/15 transition-opacity shrink-0"
                        >
                          Pseudo-C
                        </button>
                      </div>
                    );
                  })
                : filteredStrings.slice(firstIdx, endIdx).map((str) => (
                    <button
                      key={`${str.fileOffset}-${str.va}`}
                      type="button"
                      onClick={() => onJumpToVa(str.va, false)}
                      title={`${str.text} (${formatHexVa(str.va)})`}
                      className="h-8 w-full px-2.5 flex items-center gap-2 text-left border-b border-slate-200/50 dark:border-slate-800/50 hover:bg-slate-200/60 dark:hover:bg-[#141c29] transition-colors"
                    >
                      <span className="text-[11px] text-slate-400 dark:text-slate-500 shrink-0">
                        {formatHexVa(str.va).slice(-6)}
                      </span>
                      <span className="truncate text-emerald-700 dark:text-emerald-400">
                        &quot;{str.text}&quot;
                      </span>
                    </button>
                  ))}
            </div>
          </div>
        )}
      </div>
    </aside>
  );
};
