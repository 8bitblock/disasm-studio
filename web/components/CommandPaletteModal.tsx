import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, Search, X } from 'lucide-react';
import {
  BinaryDocument,
  FeatureWorkspace,
  Representation,
  ThemeName,
} from '../types';
import { formatVa } from '../engine/x86Decoder';
import type { NativeModalId } from './NativeDialogs';

export interface CommandPaletteItem {
  id: string;
  label: string;
  group: string;
  action: () => void;
}

export interface CommandPaletteModalProps {
  open: boolean;
  initialQuery: string;
  doc: BinaryDocument;
  onClose: () => void;
  onSelectFeature: (f: FeatureWorkspace) => void;
  onSelectRepresentation: (r: Representation) => void;
  onSelectDetailTab: (tab: string) => void;
  onSelectTheme: (t: ThemeName) => void;
  onOpenNativeModal: (m: NativeModalId) => void;
  onNavigateVa: (va: bigint) => void;
  onRunDebugCommand: (cmd: 'continue' | 'stepInto' | 'stepOver' | 'stepOut' | 'runToCursor' | 'trace') => void;
  onUnpackDocument: () => void;
  onExportBinary: () => void;
}

export const CommandPaletteModal: React.FC<CommandPaletteModalProps> = ({
  open,
  initialQuery,
  doc,
  onClose,
  onSelectFeature,
  onSelectRepresentation,
  onSelectDetailTab,
  onSelectTheme,
  onOpenNativeModal,
  onNavigateVa,
  onRunDebugCommand,
  onUnpackDocument,
  onExportBinary,
}) => {
  const [query, setQuery] = useState(initialQuery);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery(initialQuery);
      setTimeout(() => inputRef.current?.focus(), 10);
    }
  }, [open, initialQuery]);

  const items = useMemo<CommandPaletteItem[]>(() => {
    const list: CommandPaletteItem[] = [];

    if (doc.packer.canStaticUnpack) {
      list.push({
        id: 'cmd-unpack',
        label: doc.repackProvenance
          ? `Re-Unpack with Context (${doc.name})`
          : `Unpack & Recover Context (${doc.name})`,
        group: 'Unpacker',
        action: () => onUnpackDocument(),
      });
    }

    list.push(
      {
        id: 'dlg-repack',
        label:
          doc.packer.verdict === 'Packed'
            ? `Post-Repack Smoke Test Runner (${doc.name})`
            : `Repack & Continue Testing... (Ctrl+Shift+R)`,
        group: 'Repacker',
        action: () => onOpenNativeModal('repackBinary'),
      },
      {
        id: 'dlg-hide',
        label: 'Hide Debugger / Anti-Anti-Debug Policy...',
        group: 'Native Dialog',
        action: () => onOpenNativeModal('hideDebugger'),
      },
      {
        id: 'dlg-unpack',
        label: 'Static Packed-PE Recovery...',
        group: 'Native Dialog',
        action: () => onOpenNativeModal('staticUnpack'),
      },
      {
        id: 'dlg-dump',
        label: 'Passive Process Dump...',
        group: 'Native Dialog',
        action: () => onOpenNativeModal('passiveDump'),
      },
      {
        id: 'dlg-openapp',
        label: 'Open Installed / Running App (Ctrl+Shift+O)',
        group: 'Native Dialog',
        action: () => onOpenNativeModal('openApp'),
      },
      {
        id: 'dlg-sym',
        label: 'Symbol Settings...',
        group: 'Native Dialog',
        action: () => onOpenNativeModal('symbolSettings'),
      }
    );

    for (const req of doc.startupRequirements) {
      list.push({
        id: `req-${req.id}`,
        label: `Prerequisite: ${req.label} (${req.expectedFormat})`,
        group: 'Startup Requirement',
        action: () => {
          onSelectFeature(FeatureWorkspace.BinaryView);
          onSelectRepresentation(Representation.Prerequisites);
        },
      });
    }

    for (const fw of Object.values(FeatureWorkspace)) {
      list.push({
        id: `fw-${fw}`,
        label: fw,
        group: 'Top-Level Tab',
        action: () => onSelectFeature(fw),
      });
    }

    for (const rp of Object.values(Representation)) {
      list.push({
        id: `rp-${rp}`,
        label: rp,
        group: 'Binary View Tab',
        action: () => {
          onSelectFeature(FeatureWorkspace.BinaryView);
          onSelectRepresentation(rp);
        },
      });
    }

    for (const th of Object.values(ThemeName)) {
      list.push({
        id: `th-${th}`,
        label: `Theme: ${th}`,
        group: 'Palette (Theme.cpp)',
        action: () => onSelectTheme(th),
      });
    }

    const drawerTools = [
      'Breakpoints',
      'Registers',
      'Watch',
      'Threads',
      'Call Stack',
      'Patches',
      'Imports',
      'Notes',
      'Hotkeys',
      'Triage',
      'Xrefs',
      'Modules',
      'Debug Output',
      'Address Inspector',
      'Algorithms',
    ];
    for (const dt of drawerTools) {
      list.push({
        id: `dt-${dt}`,
        label: `Drawer: ${dt}`,
        group: 'Bottom Tool Drawer',
        action: () => {
          onSelectFeature(FeatureWorkspace.BinaryView);
          onSelectDetailTab(dt);
        },
      });
    }

    list.push(
      { id: 'cmd-cont', label: 'Continue / Pause (F5)', group: 'Debug', action: () => onRunDebugCommand('continue') },
      { id: 'cmd-in', label: 'Step Into (F11)', group: 'Debug', action: () => onRunDebugCommand('stepInto') },
      { id: 'cmd-over', label: 'Step Over (F10)', group: 'Debug', action: () => onRunDebugCommand('stepOver') },
      { id: 'cmd-out', label: 'Step Out (Shift+F11)', group: 'Debug', action: () => onRunDebugCommand('stepOut') },
      { id: 'cmd-rtc', label: 'Run to Cursor (Ctrl+F9)', group: 'Debug', action: () => onRunDebugCommand('runToCursor') },
      { id: 'cmd-trace', label: 'Toggle Trace Coverage', group: 'Debug', action: () => onRunDebugCommand('trace') },
      { id: 'cmd-save', label: 'Save Patched Binary As...', group: 'File', action: () => onExportBinary() }
    );

    for (const fn of doc.functions) {
      list.push({
        id: `fn-${fn.va.toString()}`,
        label: `${fn.defaultName} (0x${formatVa(fn.va, doc.arch)})`,
        group: 'Function',
        action: () => {
          onSelectFeature(FeatureWorkspace.BinaryView);
          onNavigateVa(fn.va);
        },
      });
    }

    for (const str of doc.strings.slice(0, 40)) {
      list.push({
        id: `str-${str.fileOffset}`,
        label: `"${str.value}" (0x${formatVa(str.va, doc.arch)})`,
        group: 'String',
        action: () => {
          onSelectFeature(FeatureWorkspace.BinaryView);
          onNavigateVa(str.va);
        },
      });
    }

    return list;
  }, [
    doc,
    onSelectFeature,
    onSelectRepresentation,
    onSelectDetailTab,
    onSelectTheme,
    onOpenNativeModal,
    onNavigateVa,
    onRunDebugCommand,
    onUnpackDocument,
    onExportBinary,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items.slice(0, 48);

    const directHex = q.replace(/^0x/, '');
    const hexJump: CommandPaletteItem[] = [];
    if (/^[0-9a-f]{4,16}$/.test(directHex)) {
      const targetVa = BigInt('0x' + directHex);
      hexJump.push({
        id: `goto-${directHex}`,
        label: `Go to address 0x${targetVa.toString(16).toUpperCase()}`,
        group: 'Direct VA',
        action: () => {
          onSelectFeature(FeatureWorkspace.BinaryView);
          onNavigateVa(targetVa);
        },
      });
    }

    return [
      ...hexJump,
      ...items.filter(
        (it) => it.label.toLowerCase().includes(q) || it.group.toLowerCase().includes(q)
      ),
    ];
  }, [items, query, onNavigateVa, onSelectFeature]);

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Search commands, symbols, themes, and addresses"
      onClick={onClose}
      className="fixed inset-0 z-50 bg-black/60 flex items-start justify-center pt-16 px-4"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-[660px] max-w-full ds-popup rounded-[6px] overflow-hidden text-[var(--ds-text)]"
      >
        <div className="p-3 ds-chrome border-b flex items-center gap-2.5">
          <Search className="w-4 h-4 text-[var(--ds-link)] shrink-0" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') onClose();
              if (e.key === 'Enter' && filtered[0]) {
                filtered[0].action();
                onClose();
              }
            }}
            placeholder="Search commands, 10 themes, unpack, login_name, login_date, functions, or 0xVA..."
            className="flex-1 bg-transparent border-0 outline-none text-[13px] text-[var(--ds-text)] min-w-0"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="w-6 h-6 rounded-[3px] grid place-items-center text-[var(--ds-secondary)] hover:bg-[var(--ds-bg2)]"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="max-h-[52vh] overflow-y-auto p-1.5">
          {filtered.length === 0 ? (
            <div className="p-3 text-[12px] text-[var(--ds-secondary)]">
              No matching commands, themes, symbols, or hex addresses.
            </div>
          ) : (
            filtered.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  item.action();
                  onClose();
                }}
                className="w-full px-2.5 py-1.5 rounded-[4px] flex items-center gap-2.5 text-left text-[12px] hover:bg-[var(--ds-bg2)]"
              >
                <ArrowRight className="w-3.5 h-3.5 text-[var(--ds-faint)] shrink-0" />
                <span className="truncate font-medium">{item.label}</span>
                <span className="ml-auto text-[10.5px] font-mono-code text-[var(--ds-secondary)] shrink-0">
                  {item.group}
                </span>
              </button>
            ))
          )}
        </div>

        <div className="px-3 py-1.5 ds-chrome border-t text-[11px] text-[var(--ds-secondary)] flex items-center justify-between">
          <span>10 workspaces · 10 Dear ImGui themes · native dialogs · symbols</span>
          <span className="font-mono-code">Enter select · Esc close</span>
        </div>
      </div>
    </div>
  );
};
