import React, { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Bookmark, Code2, Plus, Quote, Search, Trash2 } from 'lucide-react';
import type { BinaryFunction, BookmarkRecord, ExtractedString } from '../types';

type SidebarSection = 'functions' | 'strings' | 'bookmarks';
type FunctionFilterTab = 'all' | 'user' | 'sym' | 'guessed' | 'sub';

interface VirtualizedNavigatorSidebarProps {
  functions: BinaryFunction[];
  strings: ExtractedString[];
  bookmarks: BookmarkRecord[];
  selectedVa: number;
  entryPointVa: number;
  onJumpToVa: (va: number) => void;
  onPatchStringVa?: (va: number) => void;
  onAddBookmark?: (va: number, label: string) => void;
  onRemoveBookmark?: (va: number) => void;
  onUpdateBookmarkLabel?: (va: number, label: string) => void;
}

const ITEM_HEIGHT_PX = 28;
const VIEWPORT_FALLBACK_PX = 520;

export const VirtualizedNavigatorSidebar: React.FC<VirtualizedNavigatorSidebarProps> = ({
  functions,
  strings,
  bookmarks,
  selectedVa,
  entryPointVa,
  onJumpToVa,
  onPatchStringVa,
  onAddBookmark,
  onRemoveBookmark,
  onUpdateBookmarkLabel,
}) => {
  const [section, setSection] = useState<SidebarSection>('functions');
  const [fnFilter, setFnFilter] = useState<FunctionFilterTab>('all');
  const [query, setQuery] = useState('');
  const [bookmarkLabelDraft, setBookmarkLabelDraft] = useState('');
  const [editingBmVa, setEditingBmVa] = useState<number | null>(null);
  const [editingBmText, setEditingBmText] = useState('');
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

  const filteredBookmarks = useMemo(() => {
    const q = query.trim().toLowerCase();
    const sorted = [...bookmarks].sort((a, b) => a.va - b.va);
    if (!q) return sorted;
    return sorted.filter(
      (bm) =>
        bm.label.toLowerCase().includes(q) ||
        `0x${bm.va.toString(16)}`.includes(q) ||
        (bm.note ?? '').toLowerCase().includes(q)
    );
  }, [bookmarks, query]);

  const totalCount =
    section === 'functions'
      ? filteredFunctions.length
      : section === 'strings'
        ? filteredStrings.length
        : filteredBookmarks.length;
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
      {/* Top Switcher: Functions vs Strings vs Bookmarks */}
      <div className="grid grid-cols-3 border-b border-[var(--ds-border)] bg-[var(--ds-header)]">
        <button
          type="button"
          onClick={() => {
            setSection('functions');
            resetScroll();
          }}
          className={`flex items-center justify-center gap-1 border-b-2 px-1 py-2 text-[11px] font-semibold whitespace-nowrap ${
            section === 'functions'
              ? 'border-[var(--ds-accent)] bg-[var(--ds-panel)] text-[var(--ds-text)]'
              : 'border-transparent text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
          }`}
        >
          <Code2 className="h-3 w-3 shrink-0 text-[var(--ds-accent)]" />
          <span>Funcs</span>
          <span className="font-mono text-[10px] text-[var(--ds-muted)] tabular-nums">
            ({functions.length})
          </span>
        </button>

        <button
          type="button"
          onClick={() => {
            setSection('strings');
            resetScroll();
          }}
          className={`flex items-center justify-center gap-1 border-b-2 px-1 py-2 text-[11px] font-semibold whitespace-nowrap ${
            section === 'strings'
              ? 'border-[var(--ds-accent)] bg-[var(--ds-panel)] text-[var(--ds-text)]'
              : 'border-transparent text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
          }`}
        >
          <Quote className="h-3 w-3 shrink-0 text-[var(--ds-str)]" />
          <span>Strings</span>
          <span className="font-mono text-[10px] text-[var(--ds-muted)] tabular-nums">
            ({strings.length})
          </span>
        </button>

        <button
          type="button"
          onClick={() => {
            setSection('bookmarks');
            resetScroll();
          }}
          className={`flex items-center justify-center gap-1 border-b-2 px-1 py-2 text-[11px] font-semibold whitespace-nowrap ${
            section === 'bookmarks'
              ? 'border-[var(--ds-accent)] bg-[var(--ds-panel)] text-[var(--ds-text)]'
              : 'border-transparent text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
          }`}
        >
          <Bookmark className="h-3 w-3 shrink-0 text-[var(--ds-warn)]" />
          <span>Marks</span>
          <span className="font-mono text-[10px] text-[var(--ds-muted)] tabular-nums">
            ({bookmarks.length})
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

      {/* Quick Add Bookmark Strip */}
      {section === 'bookmarks' && onAddBookmark && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            onAddBookmark(selectedVa, bookmarkLabelDraft.trim());
            setBookmarkLabelDraft('');
          }}
          className="flex items-center gap-1 border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] px-2 py-1.5"
        >
          <input
            type="text"
            value={bookmarkLabelDraft}
            onChange={(e) => setBookmarkLabelDraft(e.target.value)}
            aria-label="Bookmark label for current address"
            placeholder={`Label @ 0x${selectedVa.toString(16)}...`}
            className="min-w-0 flex-1 rounded-sm border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-1 text-[11px] text-[var(--ds-text)] placeholder:text-[var(--ds-faint)] focus:border-[var(--ds-accent)] focus:outline-none"
          />
          <button
            type="submit"
            title={`Bookmark current address 0x${selectedVa.toString(16)}`}
            className="inline-flex shrink-0 items-center gap-0.5 rounded-sm border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-2 py-1 text-[11px] font-semibold text-white hover:opacity-90"
          >
            <Plus className="h-3 w-3" />
            <span>Add</span>
          </button>
        </form>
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
            aria-label={
              section === 'functions'
                ? 'Filter functions'
                : section === 'strings'
                  ? 'Filter extracted strings'
                  : 'Filter address bookmarks'
            }
            placeholder={
              section === 'functions'
                ? 'Filter symbol or 0xVA...'
                : section === 'strings'
                  ? 'Filter string or section...'
                  : 'Filter bookmark label or 0xVA...'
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
            {section === 'bookmarks'
              ? 'No address bookmarks yet. Press B on any instruction or click Add above.'
              : `No matching ${section} in current image filter.`}
          </div>
        ) : section === 'bookmarks' ? (
          <div className="divide-y divide-[var(--ds-border)]/40">
            {filteredBookmarks.map((bm) => {
              const isSelected = bm.va === selectedVa;
              const isEditing = editingBmVa === bm.va;
              return (
                <div
                  key={bm.va}
                  className={`group flex items-center justify-between gap-1.5 px-2.5 py-1.5 text-xs hover:bg-[var(--ds-bg2)] ${
                    isSelected ? 'bg-[var(--ds-selection)]' : ''
                  }`}
                >
                  {isEditing && onUpdateBookmarkLabel ? (
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        if (editingBmText.trim()) {
                          onUpdateBookmarkLabel(bm.va, editingBmText.trim());
                        }
                        setEditingBmVa(null);
                      }}
                      className="flex min-w-0 flex-1 items-center gap-1"
                    >
                      <input
                        type="text"
                        value={editingBmText}
                        onChange={(e) => setEditingBmText(e.target.value)}
                        aria-label={`Edit bookmark label at 0x${bm.va.toString(16)}`}
                        autoFocus
                        onBlur={() => setEditingBmVa(null)}
                        className="min-w-0 flex-1 rounded-sm border border-[var(--ds-accent)] bg-[var(--ds-code)] px-1.5 py-0.5 text-[11px] text-[var(--ds-text)] focus:outline-none"
                      />
                    </form>
                  ) : (
                    <button
                      type="button"
                      onClick={() => onJumpToVa(bm.va)}
                      onDoubleClick={() => {
                        if (onUpdateBookmarkLabel) {
                          setEditingBmVa(bm.va);
                          setEditingBmText(bm.label);
                        }
                      }}
                      title={`${bm.label} @ 0x${bm.va.toString(16)} (double-click to rename)`}
                      className="flex min-w-0 flex-1 flex-col text-left"
                    >
                      <span className="truncate font-medium text-[11px] text-[var(--ds-text)]">
                        {bm.label}
                      </span>
                      <span className="font-mono text-[10px] text-[var(--ds-warn)] tabular-nums">
                        0x{bm.va.toString(16)}
                      </span>
                    </button>
                  )}

                  {onRemoveBookmark && (
                    <button
                      type="button"
                      onClick={() => onRemoveBookmark(bm.va)}
                      aria-label={`Remove bookmark 0x${bm.va.toString(16)}`}
                      title="Remove bookmark"
                      className="shrink-0 rounded p-1 text-[var(--ds-faint)] hover:text-[var(--ds-bad)]"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  )}
                </div>
              );
            })}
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
