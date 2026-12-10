import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  Bookmark,
  Code2,
  Cpu,
  Download,
  GitBranch,
  KeyRound,
  PackageOpen,
  Play,
  Search,
  Wrench,
  X,
} from 'lucide-react';
import type { BinaryMetadataSnapshot, BookmarkRecord, RepresentationTab } from '../types';

interface CommandPaletteModalProps {
  isOpen: boolean;
  meta: BinaryMetadataSnapshot | null;
  selectedVa?: number;
  bookmarks?: BookmarkRecord[];
  onClose: () => void;
  onSelectTab: (tab: RepresentationTab) => void;
  onJumpToVa: (va: number) => void;
  onStaticUnpack: () => void;
  onOpenExportModal: () => void;
  onOpenPatchStudio?: (va: number) => void;
  onToggleBookmark?: (va: number) => void;
}

interface PaletteActionItem {
  id: string;
  category: 'Workflow' | 'Function' | 'String' | 'Address';
  title: string;
  subtitle: string;
  icon: React.ReactNode;
  run: () => void;
}

export const CommandPaletteModal: React.FC<CommandPaletteModalProps> = ({
  isOpen,
  meta,
  selectedVa,
  bookmarks = [],
  onClose,
  onSelectTab,
  onJumpToVa,
  onStaticUnpack,
  onOpenExportModal,
  onOpenPatchStudio,
  onToggleBookmark,
}) => {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setQuery('');
    setActiveIndex(0);
    const id = window.setTimeout(() => inputRef.current?.focus(), 10);
    return () => window.clearTimeout(id);
  }, [isOpen]);

  const items: PaletteActionItem[] = useMemo(() => {
    if (!isOpen) return [];
    const q = query.trim().toLowerCase();
    const list: PaletteActionItem[] = [];

    // Direct hex VA jump if query looks like an address
    const cleanedHex = q.replace(/^0x/, '');
    if (cleanedHex.length >= 3 && /^[0-9a-f]+$/.test(cleanedHex)) {
      const parsedVa = Number.parseInt(cleanedHex, 16);
      list.push({
        id: `jump-va-${parsedVa}`,
        category: 'Address',
        title: `Jump to Virtual Address 0x${parsedVa.toString(16)}`,
        subtitle: 'Open Disassembly at exact address',
        icon: <ArrowRight className="h-4 w-4 text-[var(--ds-accent)]" />,
        run: () => {
          onSelectTab('assembly');
          onJumpToVa(parsedVa);
          onClose();
        },
      });
    }

    const workflowActions: PaletteActionItem[] = [];
    if (meta?.packer.canStaticUnpack) {
      workflowActions.push({
        id: 'wf-unpack',
        category: 'Workflow',
        title: 'Unpack UPX1 Executable Stream',
        subtitle: 'Recover original entry point (OEP), imports, strings, and startup gates',
        icon: <PackageOpen className="h-4 w-4 text-[var(--ds-warn)]" />,
        run: () => {
          onStaticUnpack();
          onClose();
        },
      });
    }

    workflowActions.push(
      {
        id: 'wf-cfg',
        category: 'Workflow',
        title: 'Open Interactive Control Flow Graph (CFG)',
        subtitle: 'Sugiyama basic-block graph with Assembly, SSA IR, and Python cards + minimap',
        icon: <GitBranch className="h-4 w-4 text-[var(--ds-accent)]" />,
        run: () => {
          onSelectTab('cfg');
          onClose();
        },
      },
      {
        id: 'wf-triage',
        category: 'Workflow',
        title: 'Open Triage & Startup Prerequisites',
        subtitle: 'Patch gates using discovered valid examples and validate startup rules',
        icon: <KeyRound className="h-4 w-4 text-[var(--ds-accent)]" />,
        run: () => {
          onSelectTab('prerequisites');
          onClose();
        },
      },
      {
        id: 'wf-decompiler',
        category: 'Workflow',
        title: 'Open SSA Micro-IR & Python 3 Decompiler',
        subtitle: 'Inspect lifted SSA IR basic blocks alongside structured Python 3 pseudocode',
        icon: <Code2 className="h-4 w-4 text-[var(--ds-good)]" />,
        run: () => {
          onSelectTab('pseudocode');
          onClose();
        },
      },
      {
        id: 'wf-emulator',
        category: 'Workflow',
        title: 'Open Sandboxed Snippet Emulator',
        subtitle: 'Emulate x86/x64 functions with scratch-heap strings and active byte patches',
        icon: <Play className="h-4 w-4 text-[var(--ds-call)]" />,
        run: () => {
          onSelectTab('emulator');
          onClose();
        },
      },
      {
        id: 'wf-disasm',
        category: 'Workflow',
        title: 'Open Disassembly Listing',
        subtitle: 'Virtualized instruction listing, stack frame layout, and branch patching',
        icon: <Cpu className="h-4 w-4 text-[var(--ds-accent)]" />,
        run: () => {
          onSelectTab('assembly');
          onClose();
        },
      },
      ...(onToggleBookmark && selectedVa !== undefined
        ? [
            {
              id: 'wf-toggle-bookmark',
              category: 'Workflow' as const,
              title: `Toggle Address Bookmark at 0x${selectedVa.toString(16)} (B)`,
              subtitle: 'Save or remove a persistent address bookmark for quick return',
              icon: <Bookmark className="h-4 w-4 text-[var(--ds-warn)]" />,
              run: () => {
                onToggleBookmark(selectedVa);
                onClose();
              },
            },
          ]
        : []),
      ...bookmarks.slice(0, 12).map((bm) => ({
        id: `bm-${bm.va}`,
        category: 'Address' as const,
        title: `Bookmark: ${bm.label}`,
        subtitle: `Jump to saved address 0x${bm.va.toString(16)}`,
        icon: <Bookmark className="h-4 w-4 text-[var(--ds-warn)]" />,
        run: () => {
          onSelectTab('assembly');
          onJumpToVa(bm.va);
          onClose();
        },
      })),
      ...(onOpenPatchStudio && selectedVa !== undefined
        ? [
            {
              id: 'wf-patch-studio',
              category: 'Workflow' as const,
              title: `Open Patch Studio at 0x${selectedVa.toString(16)}`,
              subtitle: 'Safe 0x00-padded UTF-8/UTF-16LE string literal, assembly, and wildcard hex patching',
              icon: <Wrench className="h-4 w-4 text-[var(--ds-warn)]" />,
              run: () => {
                onOpenPatchStudio(selectedVa);
                onClose();
              },
            },
          ]
        : []),
      {
        id: 'wf-export',
        category: 'Workflow',
        title: 'Export & Test Patched .cmd Bundle',
        subtitle: 'Generate ASLR-aware patch.cmd script and test execution against unpacked targets',
        icon: <Download className="h-4 w-4 text-[var(--ds-accent)]" />,
        run: () => {
          onOpenExportModal();
          onClose();
        },
      }
    );

    for (const wf of workflowActions) {
      if (!q || wf.title.toLowerCase().includes(q) || wf.subtitle.toLowerCase().includes(q)) {
        list.push(wf);
      }
    }

    if (meta) {
      let fnMatches = 0;
      for (const fn of meta.functions) {
        if (fnMatches >= 16) break;
        const hex = `0x${fn.va.toString(16)}`;
        if (!q || fn.name.toLowerCase().includes(q) || hex.includes(q)) {
          fnMatches++;
          list.push({
            id: `fn-${fn.va}`,
            category: 'Function',
            title: fn.name,
            subtitle: `${hex} · ${fn.size} B · ${fn.origin}`,
            icon: <Code2 className="h-4 w-4 text-[var(--ds-call)]" />,
            run: () => {
              onJumpToVa(fn.va);
              onClose();
            },
          });
        }
      }

      if (q.length >= 2) {
        let strMatches = 0;
        for (const str of meta.strings) {
          if (strMatches >= 12) break;
          const hex = `0x${str.va.toString(16)}`;
          if (str.value.toLowerCase().includes(q) || hex.includes(q)) {
            strMatches++;
            list.push({
              id: `str-${str.va}-${strMatches}`,
              category: 'String',
              title: `"${str.value}"`,
              subtitle: `${hex} · ${str.section}`,
              icon: <Search className="h-4 w-4 text-[var(--ds-str)]" />,
              run: () => {
                onJumpToVa(str.va);
                onClose();
              },
            });
          }
        }
      }
    }

    return list;
  }, [isOpen, query, meta, selectedVa, onSelectTab, onJumpToVa, onClose, onStaticUnpack, onOpenExportModal, onOpenPatchStudio]);

  if (!isOpen) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Workbench Command Palette"
      onClick={onClose}
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/65 p-4 pt-16"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            e.preventDefault();
            onClose();
          } else if (e.key === 'ArrowDown') {
            e.preventDefault();
            setActiveIndex((i) => (items.length > 0 ? (i + 1) % items.length : 0));
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            setActiveIndex((i) => (items.length > 0 ? (i - 1 + items.length) % items.length : 0));
          } else if (e.key === 'Enter' && items[activeIndex]) {
            e.preventDefault();
            items[activeIndex].run();
          }
        }}
        className="flex max-h-[72vh] w-full max-w-2xl flex-col overflow-hidden rounded-lg border border-[var(--ds-border)] bg-[var(--ds-panel)] shadow-2xl"
      >
        <div className="flex items-center gap-2.5 border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-[var(--ds-accent)]" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            aria-label="Search commands, functions, strings, or virtual addresses"
            placeholder="Jump to function, string, hex VA (0x140001000), or run workflow command..."
            className="min-w-0 flex-1 bg-transparent text-sm text-[var(--ds-text)] placeholder:text-[var(--ds-faint)] focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="rounded p-1 text-[var(--ds-muted)] hover:text-[var(--ds-text)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="min-h-0 flex-1 divide-y divide-[var(--ds-border)]/40 overflow-y-auto bg-[var(--ds-code)]">
          {items.length === 0 ? (
            <div className="p-6 text-center text-xs text-[var(--ds-muted)]">
              No matching commands, functions, or strings found for &quot;{query}&quot;.
            </div>
          ) : (
            items.map((item, idx) => {
              const selected = idx === activeIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={item.run}
                  className={`flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left transition-colors ${
                    selected ? 'bg-[var(--ds-selection)]' : 'hover:bg-[var(--ds-bg1)]'
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <span className="shrink-0">{item.icon}</span>
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium text-[var(--ds-text)]">
                        {item.title}
                      </div>
                      <div className="truncate font-mono text-[11px] text-[var(--ds-muted)] tabular-nums">
                        {item.subtitle}
                      </div>
                    </div>
                  </div>
                  <span className="shrink-0 text-[11px] text-[var(--ds-muted)]">
                    {item.category}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
