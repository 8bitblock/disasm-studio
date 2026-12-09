import React, { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Code2, Quote, Search } from 'lucide-react';
import type { BinaryFunction, ExtractedString } from '../types';

type SidebarSection = 'functions' | 'strings';
type FunctionFilterTab = 'all' | 'user' | 'sym' | 'guessed' | 'sub';

interface VirtualizedNavigatorSidebarProps {
  functions: BinaryFunction[];
  strings: ExtractedString[];
  selectedVa: number;
  entryPointVa: number;
  onJumpToVa: (va: number) => void;
  onPatchStringVa?: (va: number) => void;
}

const ITEM_HEIGHT_PX = 28;
const VIEWPORT_FALLBACK_PX = 520;

export const VirtualizedNavigatorSidebar: React.FC<VirtualizedNavigatorSidebarProps> = ({
  functions,
  strings,
  selectedVa,
  entryPointVa,
  onJumpToVa,
  onPatchStringVa,
}) => {
  const [section, setSection] = useState<SidebarSection>('functions');
  const [fnFilter, setFnFilter] = useState<FunctionFilterTab>('all');
  const [query, setQuery] = useState('');
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(VIEWPORT_FALLBACK_PX);

  const listRef = useRef<HTMLDivElement | null>(null);
  const spacerRef = useRef<HTMLDivElement | null>(null);
  const windowRef = useRef<HTMLDivElement | null>(null);

  const filteredFunctions = useMemo(() => {
    const q = query.trim().toLowerCase();
    return functions.filter((fn) => {
      if (fnFilter === 'user' && fn.origin !== 'user' && fn.origin !== 'entry') return false;
      if (fnFilter === 'sym' && fn.origin !== 'export' && fn.origin !== 'symbol' && fn.origin !== 'pdata') {
        return false;
      }
      if (fnFilter === 'guessed' && !fn.guessed) return false;
      if (fnFilter === 'sub' && !fn.name.startsWith('sub_')) return false;

      if (!q) return true;
      return fn.name.toLowerCase().includes(q) || `0x${fn.va.toString(16)}`.includes(q);
    });
  }, [functions, fnFilter, query]);

  const filteredStrings = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return strings;
    return strings.filter(
      (s) =>
        s.value.toLowerCase().includes(q) ||
        s.section.toLowerCase().includes(q) ||
        `0x${s.va.toString(16)}`.includes(q)
    );
  }, [strings, query]);

  const totalCount = section === 'functions' ? filteredFunctions.length : filteredStrings.length;
  const totalHeightPx = Math.max(viewportHeight, totalCount * ITEM_HEIGHT_PX);
  const startIndex = Math.max(0, Math.floor(scrollTop / ITEM_HEIGHT_PX) - 4);
  const visibleCount = Math.ceil(viewportHeight / ITEM_HEIGHT_PX) + 10;
  const endIndex = Math.min(totalCount, startIndex + visibleCount);

  useLayoutEffect(() => {
    const el = listRef.current;
    if (!el) return;
    const measure = () => {
      if (el.clientHeight > 0) setViewportHeight(el.clientHeight);
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useLayoutEffect(() => {
    if (spacerRef.current) {
      spacerRef.current.style.height = `${totalHeightPx}px`;
    }
    if (windowRef.current) {
      windowRef.current.style.transform = `translateY(${startIndex * ITEM_HEIGHT_PX}px)`;
    }
  }, [totalHeightPx, startIndex]);

  const resetScroll = () => {
    setScrollTop(0);
    if (listRef.current) listRef.current.scrollTop = 0;
  };

  return (
    <aside
      aria-label="Functions and Strings Navigator"
      className="flex h-full w-full flex-col border-r border-[var(--ds-border)] bg-[var(--ds-panel)]"
    >
      {/* Top Switcher: Functions vs Strings */}
      <div className="grid grid-cols-2 border-b border-[var(--ds-border)] bg-[var(--ds-header)]">
        <button
          type="button"
          onClick={() => {
            setSection('functions');
            resetScroll();
          }}
          className={`flex items-center justify-center gap-1.5 border-b-2 py-2 text-xs font-semibold ${
            section === 'functions'
              ? 'border-[var(--ds-accent)] bg-[var(--ds-panel)] text-[var(--ds-text)]'
              : 'border-transparent text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
          }`}
        >
          <Code2 className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
          <span>Functions</span>
          <span className="font-mono text-[10px] text-[var(--ds-muted)] tabular-nums">
            ({functions.length.toLocaleString()})
          </span>
        </button>

        <button
          type="button"
          onClick={() => {
            setSection('strings');
            resetScroll();
          }}
          className={`flex items-center justify-center gap-1.5 border-b-2 py-2 text-xs font-semibold ${
            section === 'strings'
              ? 'border-[var(--ds-accent)] bg-[var(--ds-panel)] text-[var(--ds-text)]'
              : 'border-transparent text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
          }`}
        >
          <Quote className="h-3.5 w-3.5 text-[var(--ds-str)]" />
          <span>Strings</span>
          <span className="font-mono text-[10px] text-[var(--ds-muted)] tabular-nums">
            ({strings.length.toLocaleString()})
          </span>
        </button>
      </div>

      {/* Function Origin Filter Strip */}
      {section === 'functions' && (
        <div
          role="group"
          aria-label="Function origin filters"
          className="grid grid-cols-5 gap-1 border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] px-2 py-1.5"
        >
          {(
            [
              ['all', 'ALL'],
              ['user', 'USR'],
              ['sym', 'SYM'],
              ['guessed', '?'],
              ['sub', 'SUB'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => {
                setFnFilter(id);
                resetScroll();
              }}
              className={`rounded-sm border py-0.5 font-mono text-[10px] font-semibold ${
                fnFilter === id
                  ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                  : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      )}

      {/* Search Filter Input */}
      <div className="border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] px-2 py-1.5">
        <div className="relative flex items-center">
          <Search className="pointer-events-none absolute left-2 h-3.5 w-3.5 text-[var(--ds-muted)]" />
          <input
            type="search"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              resetScroll();
            }}
            aria-label={section === 'functions' ? 'Filter functions' : 'Filter extracted strings'}
            placeholder={
              section === 'functions' ? 'Filter symbol or 0xVA...' : 'Filter string or section...'
            }
            className="w-full rounded-sm border border-[var(--ds-border)] bg-[var(--ds-code)] py-1 pr-2 pl-7 text-xs text-[var(--ds-text)] placeholder:text-[var(--ds-faint)] focus:border-[var(--ds-accent)] focus:outline-none"
          />
        </div>
      </div>

      {/* Windowed Virtual List */}
      <div
        ref={listRef}
        onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
        className="relative min-h-0 flex-1 overflow-y-auto bg-[var(--ds-code)]"
      >
        {totalCount === 0 ? (
          <div className="p-3 text-xs text-[var(--ds-muted)]">
            No matching {section} in current image filter.
          </div>
        ) : (
          <div ref={spacerRef} className="relative w-full">
            <div ref={windowRef} className="absolute top-0 right-0 left-0">
              {section === 'functions'
                ? filteredFunctions.slice(startIndex, endIndex).map((fn) => {
                    const isEntry = fn.va === entryPointVa;
                    const isActive =
                      selectedVa >= fn.va && selectedVa < fn.va + Math.max(fn.size, 16);
                    return (
                      <button
                        key={fn.va}
                        type="button"
                        onClick={() => onJumpToVa(fn.va)}
                        className={`flex h-7 w-full items-center justify-between gap-2 border-b border-[var(--ds-border)]/40 px-2.5 text-left text-xs hover:bg-[var(--ds-bg2)] ${
                          isActive ? 'bg-[var(--ds-selection)]' : ''
                        }`}
                      >
                        <div className="flex min-w-0 items-center gap-1.5">
                          <span
                            className={`truncate font-mono text-[11px] ${
                              isEntry
                                ? 'font-semibold text-[var(--ds-good)]'
                                : fn.guessed
                                  ? 'text-[var(--ds-warn)]'
                                  : 'text-[var(--ds-call)]'
                            }`}
                          >
                            {fn.name}
                          </span>
                          {fn.guessed && (
                            <span
                              title={fn.guessReason ?? 'Heuristic prologue discovery'}
                              className="shrink-0 rounded-sm border border-[var(--ds-warn)] px-1 font-mono text-[9px] text-[var(--ds-warn)]"
                            >
                              ?
                            </span>
                          )}
                        </div>
                        <span className="shrink-0 font-mono text-[10px] text-[var(--ds-muted)] tabular-nums">
                          0x{fn.va.toString(16)}
                        </span>
                      </button>
                    );
                  })
                : filteredStrings.slice(startIndex, endIndex).map((str, idx) => {
                    const isSelected = str.va === selectedVa;
                    return (
                      <div
                        key={`${str.va}-${idx}`}
                        title={`[${str.section} · ${str.encoding}] 0x${str.va.toString(16)}: "${str.value}"`}
                        className={`group flex h-7 w-full items-center justify-between gap-1.5 border-b border-[var(--ds-border)]/40 px-2.5 text-left text-xs hover:bg-[var(--ds-bg2)] ${
                          isSelected ? 'bg-[var(--ds-selection)]' : ''
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => onJumpToVa(str.va)}
                          className="min-w-0 flex-1 truncate text-left font-mono text-[11px] text-[var(--ds-str)]"
                        >
                          &quot;{str.value}&quot;
                        </button>
                        {onPatchStringVa && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onPatchStringVa(str.va);
                            }}
                            className="hidden shrink-0 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-1.5 py-0 font-mono text-[9px] font-semibold text-[var(--ds-warn)] hover:border-[var(--ds-warn)] group-hover:inline-block"
                          >
                            Patch
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => onJumpToVa(str.va)}
                          className="shrink-0 font-mono text-[10px] text-[var(--ds-muted)] tabular-nums"
                        >
                          0x{str.va.toString(16)}
                        </button>
                      </div>
                    );
                  })}
            </div>
          </div>
        )}
      </div>
    </aside>
  );
};
