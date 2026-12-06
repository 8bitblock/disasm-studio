import React, { useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  MoreHorizontal,
} from 'lucide-react';
import {
  AddressSpace,
  BinaryDocument,
  BreakpointEntry,
  BreakpointState,
  DecodedInstruction,
  FunctionRecord,
  LiveRegisters,
  LiveSessionState,
  MnemonicCategory,
  Representation,
  TokenKind,
  WorkflowPreset,
} from '../types';
import { formatVa } from '../engine/x86Decoder';
import { parseBinaryDocument, vaToFileOffset } from '../engine/peElfLoader';
import {
  buildFunctionCfg,
  evaluateBranchAtPausedRip,
  generatePseudocode,
} from '../engine/analysisEngine';
import {
  simulateApplicationSmokeTest,
  SmokeTestInputs,
  validateStartupCandidate,
} from '../engine/unpackAndRequirements';

const REPRESENTATION_TABS: Representation[] = [
  Representation.Overview,
  Representation.Assembly,
  Representation.Pseudocode,
  Representation.Hex,
  Representation.Graph,
  Representation.CallGraph,
  Representation.LiveAssembly,
  Representation.Prerequisites,
];

const CORE_DRAWER_TABS = [
  'Breakpoints',
  'Registers',
  'Watch',
  'Threads',
  'Call Stack',
  'Patches',
  'Imports',
  'Notes',
  'Hotkeys',
] as const;

const ANALYSIS_DRAWER_TABS = [
  'Triage',
  'Xrefs',
  'Modules',
  'Debug Output',
  'Address Inspector',
  'Algorithms',
] as const;

function mnemonicColorClass(cat: MnemonicCategory): string {
  switch (cat) {
    case MnemonicCategory.Mov:
      return 'text-[var(--ds-ins)]';
    case MnemonicCategory.Branch:
      return 'text-[var(--ds-branch)] font-semibold';
    case MnemonicCategory.Call:
      return 'text-[var(--ds-call)] font-semibold';
    case MnemonicCategory.Math:
      return 'text-[var(--ds-ins)]';
    case MnemonicCategory.Stack:
      return 'text-[var(--ds-secondary)]';
    case MnemonicCategory.Return:
      return 'text-[var(--ds-return)] font-semibold';
    default:
      return 'text-[var(--ds-ins)]';
  }
}

function tokenColorClass(kind: TokenKind): string {
  switch (kind) {
    case TokenKind.Register:
      return 'text-[var(--ds-reg)]';
    case TokenKind.Immediate:
      return 'text-[var(--ds-num)]';
    case TokenKind.Pointer:
      return 'text-[var(--ds-secondary)]';
    case TokenKind.Symbol:
      return 'text-[var(--ds-string)] hover:underline cursor-pointer';
    case TokenKind.Target:
      return 'text-[var(--ds-jump)] hover:underline cursor-pointer';
    default:
      return 'text-[var(--ds-text)]';
  }
}

function bpVisualSpec(bp?: BreakpointEntry): {
  glyph: string;
  shortLabel: string;
  badgeCls: string;
} {
  if (!bp) {
    return {
      glyph: '·',
      shortLabel: '',
      badgeCls:
        'border-transparent text-[var(--ds-faint)] group-hover:border-[var(--ds-line)] group-hover:bg-[var(--ds-bg1)] group-hover:text-[var(--ds-secondary)]',
    };
  }
  switch (bp.state) {
    case BreakpointState.Armed:
      return {
        glyph: '●',
        shortLabel: bp.hitCount > 0 ? `ARMED (${bp.hitCount})` : 'ARMED',
        badgeCls: 'border-[var(--ds-bad)]/55 bg-[var(--ds-bad-soft)] text-[var(--ds-bad)] font-semibold',
      };
    case BreakpointState.Hardware:
      return {
        glyph: '◈',
        shortLabel: `HW ${bp.hwSlot ?? 'DR0'}`,
        badgeCls: 'border-[var(--ds-call)]/55 bg-[var(--ds-accent-soft)] text-[var(--ds-call)] font-semibold',
      };
    case BreakpointState.Conditional:
      return {
        glyph: '◇',
        shortLabel: 'COND',
        badgeCls: 'border-[var(--ds-warn)]/55 bg-[var(--ds-warn-soft)] text-[var(--ds-warn)] font-semibold',
      };
    case BreakpointState.Saved:
      return {
        glyph: '○',
        shortLabel: 'SAVED',
        badgeCls: 'border-[var(--ds-bad)]/40 bg-[var(--ds-bg1)] text-[var(--ds-secondary)]',
      };
    case BreakpointState.Disabled:
      return {
        glyph: '⊘',
        shortLabel: 'OFF',
        badgeCls: 'border-[var(--ds-line)] bg-[var(--ds-bg1)] text-[var(--ds-faint)]',
      };
  }
}

export interface BinaryViewWorkspaceProps {
  doc: BinaryDocument;
  representation: Representation;
  onChangeRepresentation: (r: Representation) => void;
  space: AddressSpace;
  onToggleSpace: () => void;
  selectedRow: number;
  onSelectRow: (row: number) => void;
  onNavigateVa: (va: bigint) => void;
  navCanBack: boolean;
  navCanForward: boolean;
  onNavBack: () => void;
  onNavForward: () => void;
  onApplyPreset: (p: WorkflowPreset) => void;
  breakpoints: Record<string, BreakpointEntry>;
  onToggleBreakpoint: (va: bigint) => void;
  onSetBreakpointState: (
    va: bigint,
    state: BreakpointState | 'remove',
    opts?: { condition?: string; hwSlot?: 'DR0' | 'DR1' | 'DR2' | 'DR3' }
  ) => void;
  onUnpackDocument: () => void;
  onOpenStaticUnpackModal: () => void;
  onOpenRepackModal: () => void;
  onAskCortexInstruction: (insn: DecodedInstruction) => void;
  onDebugRunToCursor: () => void;
  onLaunchDebug: () => void;
  live: LiveSessionState;
  onUpdateRegister: (reg: keyof LiveRegisters, val: bigint | number) => void;
  onAddWatchExpression: (expr: string) => void;
  detailTab: string;
  onChangeDetailTab: (tab: string) => void;
  leftRailOpen: boolean;
  onToggleLeftRail: () => void;
  bottomDrawerOpen: boolean;
  onToggleBottomDrawer: () => void;
  rightRailOpen: boolean;
  onToggleRightRail: () => void;
  onApplyBytePatch: (fileOffset: number, va: bigint, newByte: number, setId: string, note: string) => void;
  onRevertPatch: (patchId: string) => void;
  onTogglePatchSet: (setId: string) => void;
  onExportPatchedBinary: () => void;
  onSetComment: (va: bigint, comment: string) => void;
  onRenameSymbol: (va: bigint, newName: string) => void;
  onToggleBookmark: (va: bigint, label: string) => void;
  onUpdateNotes: (notes: string) => void;
}

export const BinaryViewWorkspace: React.FC<BinaryViewWorkspaceProps> = ({
  doc,
  representation,
  onChangeRepresentation,
  space,
  onToggleSpace,
  selectedRow,
  onSelectRow,
  onNavigateVa,
  navCanBack,
  navCanForward,
  onNavBack,
  onNavForward,
  onApplyPreset,
  breakpoints,
  onToggleBreakpoint,
  onSetBreakpointState,
  onUnpackDocument,
  onOpenStaticUnpackModal,
  onOpenRepackModal,
  onAskCortexInstruction,
  onDebugRunToCursor,
  onLaunchDebug,
  live,
  onUpdateRegister,
  onAddWatchExpression,
  detailTab,
  onChangeDetailTab,
  leftRailOpen,
  onToggleLeftRail,
  bottomDrawerOpen,
  onToggleBottomDrawer,
  rightRailOpen,
  onToggleRightRail,
  onApplyBytePatch,
  onRevertPatch,
  onTogglePatchSet,
  onExportPatchedBinary,
  onSetComment,
  onRenameSymbol,
  onToggleBookmark,
  onUpdateNotes,
}) => {
  // Left SidePanel state (Functions + Strings permanently split, plus optional Navigator strip)
  const [funcFilter, setFuncFilter] = useState('');
  const [funcCategory, setFuncCategory] = useState<'ALL' | 'USR' | 'SYM' | 'GUESS' | 'SUB' | 'LIB'>('ALL');
  const [showGuessedNames, setShowGuessedNames] = useState(true);
  const [extraNavOpen, setExtraNavOpen] = useState(false);
  const [extraNavTab, setExtraNavTab] = useState<'Bookmarks' | 'Sections' | 'Exports'>('Bookmarks');
  const [funcMenuOpen, setFuncMenuOpen] = useState(false);

  const [strFilter, setStrFilter] = useState('');
  const [strEncFilter, setStrEncFilter] = useState<'ALL' | 'ASCII' | 'UTF-16LE'>('ALL');
  const [strScope, setStrScope] = useState<'FILE' | 'LIVE'>('FILE');

  // Top Representation Bar popups
  const [goMenuOpen, setGoMenuOpen] = useState(false);
  const [workspaceMenuOpen, setWorkspaceMenuOpen] = useState(false);
  const [gotoInputHex, setGotoInputHex] = useState('');

  // Center Listing Toolbar options (Display / More)
  const [displayMenuOpen, setDisplayMenuOpen] = useState(false);
  const [moreMenuOpen, setMoreMenuOpen] = useState(false);
  const [showBytesCol, setShowBytesCol] = useState(true);
  const [showBpCol, setShowBpCol] = useState(true);
  const [showFlowCol, setShowFlowCol] = useState(true);
  const [showCommentsCol, setShowCommentsCol] = useState(true);
  const [showInlineExplain, setShowInlineExplain] = useState(false);

  // Breakpoint inline popover & Right-click ictx menu
  const [bpEditorVaKey, setBpEditorVaKey] = useState<string | null>(null);
  const [bpConditionDraft, setBpConditionDraft] = useState('RAX == 0');
  const [ctxMenu, setCtxMenu] = useState<{ row: number; va: bigint } | null>(null);

  // Inline rename / comment / patch / add-bp editors
  const [inlinePrompt, setInlinePrompt] = useState<{
    mode: 'rename' | 'comment' | 'patch' | 'addBp';
    va: bigint;
    value: string;
  } | null>(null);

  // Pseudocode language mode
  const [pseudoLang, setPseudoLang] = useState<'c' | 'python' | 'split'>('split');

  // Hex editor selected byte
  const [selectedHexOff, setSelectedHexOff] = useState<number>(doc.sections[0]?.rawOffset ?? 0x200);
  const [hexByteDraft, setHexByteDraft] = useState('');

  // Startup Prerequisites interactive validator inputs + full smoke test inputs
  const [prereqInputs, setPrereqInputs] = useState<Record<string, string>>({});
  const [smokeInputs, setSmokeInputs] = useState<SmokeTestInputs>({
    loginName: 'alice_analyst',
    loginDate: '2026-12-05',
    licenseKey: 'DS-PRO-2026',
    configPath: 'config\\session.json',
  });

  // Bottom drawer group
  const drawerGroup: 'core' | 'analysis' = (ANALYSIS_DRAWER_TABS as readonly string[]).includes(detailTab)
    ? 'analysis'
    : 'core';
  const [newWatchExpr, setNewWatchExpr] = useState('');

  // Right rail inline register edit & collapsible Details
  const [editingReg, setEditingReg] = useState<keyof LiveRegisters | null>(null);
  const [regHexDraft, setRegHexDraft] = useState('');
  const [rightDetailsOpen, setRightDetailsOpen] = useState(true);

  const clampedRow = Math.min(selectedRow, Math.max(0, doc.instructions.length - 1));
  const selectedInsn = doc.instructions[clampedRow];

  const currentFunc: FunctionRecord | undefined = useMemo(
    () => doc.functions.find((f) => f.va === selectedInsn?.functionVa) ?? doc.functions[0],
    [doc.functions, selectedInsn]
  );

  const resolveFunctionDisplay = (fn: FunctionRecord): { name: string; origin: 'USR' | 'SYM' | 'GUESS' | 'SUB' | 'LIB' } => {
    const userRename = doc.userRenames[fn.va.toString(16)];
    if (userRename) return { name: userRename, origin: 'USR' };
    if (fn.defaultName.startsWith('j_')) return { name: fn.defaultName, origin: 'LIB' };
    if (fn.guessReason) {
      return {
        name: showGuessedNames ? fn.defaultName : `sub_${fn.va.toString(16)}`,
        origin: 'GUESS',
      };
    }
    if (fn.defaultName.startsWith('sub_')) return { name: fn.defaultName, origin: 'SUB' };
    return { name: fn.defaultName, origin: 'SYM' };
  };

  const filteredFunctions = useMemo(() => {
    const q = funcFilter.trim().toLowerCase();
    return doc.functions.filter((fn) => {
      const disp = resolveFunctionDisplay(fn);
      if (funcCategory !== 'ALL' && disp.origin !== funcCategory) return false;
      if (!q) return true;
      return (
        disp.name.toLowerCase().includes(q) ||
        fn.va.toString(16).toLowerCase().includes(q)
      );
    });
  }, [doc.functions, doc.userRenames, funcFilter, funcCategory, showGuessedNames]);

  const filteredStrings = useMemo(() => {
    const q = strFilter.trim().toLowerCase();
    return doc.strings.filter((s) => {
      if (strEncFilter !== 'ALL' && s.encoding !== strEncFilter) return false;
      if (!q) return true;
      return s.value.toLowerCase().includes(q) || s.va.toString(16).toLowerCase().includes(q);
    });
  }, [doc.strings, strFilter, strEncFilter]);

  const funcStartMap = useMemo(() => {
    const m = new Map<bigint, FunctionRecord>();
    for (const f of doc.functions) m.set(f.va, f);
    return m;
  }, [doc.functions]);

  const branchTargetVa = selectedInsn?.branchTargetVa ?? selectedInsn?.callTargetVa;

  const decisionEv = useMemo(
    () => (selectedInsn ? evaluateBranchAtPausedRip(selectedInsn, live) : null),
    [selectedInsn, live]
  );

  const activeBpCount = useMemo(
    () =>
      Object.values(breakpoints).filter(
        (b) =>
          b.state === BreakpointState.Armed ||
          b.state === BreakpointState.Hardware ||
          b.state === BreakpointState.Conditional
      ).length,
    [breakpoints]
  );

  const resolvePointerHint = (val: bigint): string | null => {
    const hitStr = doc.strings.find((s) => s.va === val);
    if (hitStr) return `"${hitStr.value.slice(0, 22)}"`;
    const hitFn = doc.functions.find((f) => f.va === val);
    if (hitFn) return resolveFunctionDisplay(hitFn).name;
    return null;
  };

  const handleNopInstruction = (ins: DecodedInstruction) => {
    for (let i = 0; i < ins.size; i++) {
      onApplyBytePatch(
        ins.fileOffset + i,
        ins.va + BigInt(i),
        0x90,
        doc.patchSets[0]?.id ?? 'default',
        `NOP ${ins.mnemonic} @ 0x${formatVa(ins.va, doc.arch)}`
      );
    }
  };

  const handleInvertConditional = (ins: DecodedInstruction) => {
    const b0 = ins.rawBytes[0];
    if (b0 >= 0x70 && b0 <= 0x7f) {
      const inverted = b0 ^ 0x01;
      onApplyBytePatch(
        ins.fileOffset,
        ins.va,
        inverted,
        doc.patchSets[0]?.id ?? 'default',
        `Invert ${ins.mnemonic.toUpperCase()} @ 0x${formatVa(ins.va, doc.arch)}`
      );
    }
  };

  const closeAllMenus = () => {
    setGoMenuOpen(false);
    setWorkspaceMenuOpen(false);
    setDisplayMenuOpen(false);
    setMoreMenuOpen(false);
    setFuncMenuOpen(false);
    setCtxMenu(null);
  };

  const cLines = useMemo(
    () => (currentFunc ? generatePseudocode(doc, currentFunc, 'c') : []),
    [doc, currentFunc]
  );
  const pyLines = useMemo(
    () => (currentFunc ? generatePseudocode(doc, currentFunc, 'python') : []),
    [doc, currentFunc]
  );
  const cfgBlocks = useMemo(
    () => (currentFunc ? buildFunctionCfg(doc, currentFunc) : []),
    [doc, currentFunc]
  );

  return (
    <div
      onClick={closeAllMenus}
      className="flex-1 min-h-0 flex flex-col overflow-hidden text-[var(--ds-text)]"
    >
      {/* =====================================================================
          ROW 1 OF BINARY VIEW: Flat Representation Strip (renderRepresentationBar)
          ===================================================================== */}
      <div className="h-[31px] shrink-0 ds-chrome border-b flex items-stretch justify-between px-2 gap-2">
        <div className="flex items-stretch overflow-x-auto">
          {REPRESENTATION_TABS.map((rep) => {
            const active = representation === rep;
            const reqCount = rep === Representation.Prerequisites ? doc.startupRequirements.length : 0;
            return (
              <button
                key={rep}
                type="button"
                onClick={() => onChangeRepresentation(rep)}
                className={`px-3 text-[12px] relative flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                  active
                    ? 'bg-[var(--ds-panel)] text-[var(--ds-text)] font-medium'
                    : 'text-[var(--ds-secondary)] hover:text-[var(--ds-text)] hover:bg-[var(--ds-bg1)]'
                }`}
              >
                <span>{rep}</span>
                {reqCount > 0 && (
                  <span className="font-mono-code text-[10.5px] text-[var(--ds-warn)]">[{reqCount}]</span>
                )}
                {active && (
                  <span className="absolute bottom-0 left-2 right-2 h-[2px] bg-[var(--ds-accent)]" />
                )}
              </button>
            );
          })}
        </div>

        {/* Right-aligned native utility controls: Find behavior | Go ▾ | Workspace ▾ */}
        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={() => onChangeRepresentation(Representation.Prerequisites)}
            className="ds-btn px-2 py-0.5 text-[11.5px] whitespace-nowrap"
          >
            Find behavior
          </button>

          {/* Go ▾ */}
          <div className="relative">
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                const next = !goMenuOpen;
                closeAllMenus();
                setGoMenuOpen(next);
              }}
              className="ds-btn px-2 py-0.5 text-[11.5px] flex items-center gap-1 whitespace-nowrap"
            >
              <span>Go</span>
              <ChevronDown className="w-3 h-3 text-[var(--ds-secondary)]" />
            </button>
            {goMenuOpen && (
              <div
                onClick={(e) => e.stopPropagation()}
                className="absolute right-0 top-7 w-60 ds-popup rounded-[5px] p-2 z-50 text-[12px] space-y-1"
              >
                <div className="flex items-center gap-1 pb-1.5 border-b border-[var(--ds-line)]">
                  <input
                    value={gotoInputHex}
                    onChange={(e) => setGotoInputHex(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        const clean = gotoInputHex.trim().replace(/^0x/i, '');
                        if (/^[0-9a-fA-F]+$/.test(clean)) {
                          onNavigateVa(BigInt('0x' + clean));
                          setGoMenuOpen(false);
                        }
                      }
                    }}
                    placeholder="0x140001018"
                    className="flex-1 min-w-0 ds-input px-2 py-1 text-[11.5px] font-mono-code"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      const clean = gotoInputHex.trim().replace(/^0x/i, '');
                      if (/^[0-9a-fA-F]+$/.test(clean)) {
                        onNavigateVa(BigInt('0x' + clean));
                        setGoMenuOpen(false);
                      }
                    }}
                    className="ds-btn-accent px-2 py-1 text-[11px]"
                  >
                    Go
                  </button>
                </div>
                <button
                  type="button"
                  disabled={!navCanBack}
                  onClick={() => {
                    onNavBack();
                    setGoMenuOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] disabled:opacity-40 flex justify-between"
                >
                  <span>Navigate Back</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">Alt+Left</span>
                </button>
                <button
                  type="button"
                  disabled={!navCanForward}
                  onClick={() => {
                    onNavForward();
                    setGoMenuOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] disabled:opacity-40 flex justify-between"
                >
                  <span>Navigate Forward</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">Alt+Right</span>
                </button>
                <div className="border-t border-[var(--ds-line)] my-1" />
                <button
                  type="button"
                  onClick={() => {
                    onNavigateVa(doc.entryPointVa);
                    setGoMenuOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                >
                  <span>Image Entry Point</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-link)]">
                    0x{doc.entryPointVa.toString(16).toUpperCase()}
                  </span>
                </button>
                {live.attached && (
                  <button
                    type="button"
                    onClick={() => {
                      onNavigateVa(live.ripVa);
                      setGoMenuOpen(false);
                    }}
                    className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                  >
                    <span>Current Live RIP</span>
                    <span className="font-mono-code text-[11px] text-[var(--ds-good)]">
                      0x{live.ripVa.toString(16).toUpperCase()}
                    </span>
                  </button>
                )}
              </div>
            )}
          </div>

          {/* Workspace ▾ */}
          <div className="relative">
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                const next = !workspaceMenuOpen;
                closeAllMenus();
                setWorkspaceMenuOpen(next);
              }}
              className="ds-btn px-2 py-0.5 text-[11.5px] flex items-center gap-1 whitespace-nowrap"
            >
              <span>Workspace</span>
              <ChevronDown className="w-3 h-3 text-[var(--ds-secondary)]" />
            </button>
            {workspaceMenuOpen && (
              <div
                onClick={(e) => e.stopPropagation()}
                className="absolute right-0 top-7 w-60 ds-popup rounded-[5px] p-1.5 z-50 text-[12px]"
              >
                <div className="px-2 py-1 text-[10.5px] font-semibold text-[var(--ds-secondary)]">
                  Workflow Presets
                </div>
                {Object.values(WorkflowPreset).map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => {
                      onApplyPreset(p);
                      setWorkspaceMenuOpen(false);
                    }}
                    className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                  >
                    {p}
                  </button>
                ))}
                <div className="border-t border-[var(--ds-line)] my-1" />
                <div className="px-2 py-1 text-[10.5px] font-semibold text-[var(--ds-secondary)]">
                  Dockable Panels
                </div>
                <button
                  type="button"
                  onClick={() => onToggleLeftRail()}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                >
                  <span>Functions + Strings Rail</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">
                    {leftRailOpen ? '[x]' : '[ ]'}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => onToggleBottomDrawer()}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                >
                  <span>Center Tool Drawer</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">
                    {bottomDrawerOpen ? '[x]' : '[ ]'}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => onToggleRightRail()}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                >
                  <span>Registers / Evidence Rail</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">
                    {rightRailOpen ? '[x]' : '[ ]'}
                  </span>
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* =====================================================================
          ROW 2 OF BINARY VIEW: 3-Column Body (##binbody)
          Left Rail (Functions+Strings) | Center (Canvas + Center Drawer) | Right Rail (Registers+Evidence)
          ===================================================================== */}
      <div className="flex-1 min-h-0 flex overflow-hidden">
        {/* -------------------------------------------------------------------
            LEFT RAIL: Permanent Split — Functions (top) + Strings (bottom)
            Matches BinaryViewTab::renderSidePanel (252px)
            ------------------------------------------------------------------- */}
        {leftRailOpen ? (
          <aside className="w-[252px] shrink-0 ds-panel border-r flex flex-col min-h-0 overflow-hidden">
            {/* TOP HALF: Functions */}
            <div className="h-[52%] min-h-[160px] flex flex-col border-b border-[var(--ds-line)]">
              <div className="h-[28px] shrink-0 px-2.5 ds-table-header border-b flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-[12px] font-semibold">
                  <span>Functions</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-link)]">
                    {filteredFunctions.length}
                  </span>
                </div>
                <div className="relative flex items-center gap-1">
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      setFuncMenuOpen((v) => !v);
                    }}
                    title="Function navigator options"
                    className="w-5 h-5 rounded-[3px] grid place-items-center text-[var(--ds-secondary)] hover:bg-[var(--ds-bg2)] hover:text-[var(--ds-text)]"
                  >
                    <MoreHorizontal className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={onToggleLeftRail}
                    title="Collapse left navigator"
                    className="w-5 h-5 rounded-[3px] grid place-items-center text-[var(--ds-secondary)] hover:bg-[var(--ds-bg2)] hover:text-[var(--ds-text)]"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                  </button>

                  {funcMenuOpen && (
                    <div
                      onClick={(e) => e.stopPropagation()}
                      className="absolute right-0 top-6 w-56 ds-popup rounded-[5px] p-1.5 z-50 text-[11.5px]"
                    >
                      <button
                        type="button"
                        onClick={() => setShowGuessedNames((v) => !v)}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                      >
                        <span>Guess heuristic names</span>
                        <span className="font-mono-code text-[var(--ds-warn)]">
                          {showGuessedNames ? '[x]' : '[ ]'}
                        </span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setExtraNavOpen((v) => !v)}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                      >
                        <span>Navigator tools (Bookmarks/Secs)</span>
                        <span className="font-mono-code text-[var(--ds-secondary)]">
                          {extraNavOpen ? '[x]' : '[ ]'}
                        </span>
                      </button>
                    </div>
                  )}
                </div>
              </div>

              <div className="p-1.5 space-y-1 shrink-0 border-b border-[var(--ds-line-soft)]">
                <input
                  value={funcFilter}
                  onChange={(e) => setFuncFilter(e.target.value)}
                  placeholder="Filter functions"
                  className="w-full ds-input px-2 py-1 text-[11.5px]"
                />
                <div className="flex items-center gap-0.5 text-[10px] font-mono-code">
                  {(
                    [
                      ['ALL', 'ALL'],
                      ['USR', 'USR'],
                      ['SYM', 'SYM'],
                      ['GUESS', '?'],
                      ['SUB', 'SUB'],
                      ['LIB', 'LIB'],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setFuncCategory(id)}
                      className={`flex-1 py-0.5 rounded-[3px] text-center transition-colors ${
                        funcCategory === id
                          ? 'ds-btn-accent font-semibold'
                          : 'text-[var(--ds-secondary)] hover:bg-[var(--ds-bg1)]'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex-1 min-h-0 overflow-y-auto font-mono-code text-[11.5px]">
                {filteredFunctions.map((fn) => {
                  const disp = resolveFunctionDisplay(fn);
                  const isCurrent = currentFunc?.va === fn.va;
                  return (
                    <button
                      key={fn.va.toString()}
                      type="button"
                      title={
                        disp.origin === 'GUESS' && fn.guessReason
                          ? `Guessed name (not PDB ground truth): ${fn.guessReason}`
                          : `${disp.name} @ 0x${formatVa(fn.va, doc.arch)}`
                      }
                      onClick={() => {
                        onNavigateVa(fn.va);
                        if (
                          representation !== Representation.Assembly &&
                          representation !== Representation.LiveAssembly &&
                          representation !== Representation.Pseudocode &&
                          representation !== Representation.Graph
                        ) {
                          onChangeRepresentation(
                            space === AddressSpace.LIVE ? Representation.LiveAssembly : Representation.Assembly
                          );
                        }
                      }}
                      className={`w-full px-2 py-1 flex items-center justify-between gap-2 text-left border-b border-[var(--ds-line-soft)]/50 ${
                        isCurrent ? 'ds-row-selected' : 'hover:bg-[var(--ds-bg1)]'
                      }`}
                    >
                      <span
                        className={`truncate ${
                          disp.origin === 'GUESS'
                            ? 'text-[var(--ds-warn)]'
                            : disp.origin === 'LIB'
                              ? 'text-[var(--ds-call)]'
                              : disp.origin === 'USR'
                                ? 'text-[var(--ds-good)] font-semibold'
                                : 'text-[var(--ds-text)]'
                        }`}
                      >
                        {disp.name}
                      </span>
                      <span className="text-[10.5px] text-[var(--ds-faint)] shrink-0">
                        {fn.va.toString(16).toUpperCase()}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* OPTIONAL NAVIGATOR STRIP (Bookmarks / Sections / Exports) */}
            {extraNavOpen && (
              <div className="h-[130px] shrink-0 flex flex-col border-b border-[var(--ds-line)] bg-[var(--ds-bg0)]">
                <div className="h-[24px] px-2 ds-table-header border-b flex items-center gap-1 text-[11px]">
                  {(['Bookmarks', 'Sections', 'Exports'] as const).map((t) => (
                    <button
                      key={t}
                      type="button"
                      onClick={() => setExtraNavTab(t)}
                      className={`px-1.5 py-0.5 rounded-[3px] ${
                        extraNavTab === t ? 'text-[var(--ds-text)] bg-[var(--ds-bg2)] font-medium' : 'text-[var(--ds-secondary)]'
                      }`}
                    >
                      {t}
                    </button>
                  ))}
                </div>
                <div className="flex-1 overflow-y-auto font-mono-code text-[11px]">
                  {extraNavTab === 'Bookmarks' &&
                    doc.bookmarks.map((bm, idx) => (
                      <button
                        key={`${bm.va.toString()}-${idx}`}
                        type="button"
                        onClick={() => onNavigateVa(bm.va)}
                        className="w-full px-2 py-1 text-left flex justify-between gap-2 hover:bg-[var(--ds-bg1)]"
                      >
                        <span className="truncate">{bm.label}</span>
                        <span className="text-[var(--ds-link)]">0x{bm.va.toString(16).toUpperCase()}</span>
                      </button>
                    ))}
                  {extraNavTab === 'Sections' &&
                    doc.sections.map((s) => (
                      <button
                        key={s.name}
                        type="button"
                        onClick={() => {
                          setSelectedHexOff(s.rawOffset);
                          onChangeRepresentation(Representation.Hex);
                        }}
                        className="w-full px-2 py-1 text-left flex justify-between gap-2 hover:bg-[var(--ds-bg1)]"
                      >
                        <span>{s.name}</span>
                        <span className="text-[var(--ds-secondary)]">ent {s.entropy.toFixed(1)}</span>
                      </button>
                    ))}
                  {extraNavTab === 'Exports' &&
                    (doc.exports.length === 0 ? (
                      <div className="p-2 text-[var(--ds-secondary)]">No export table entries.</div>
                    ) : (
                      doc.exports.map((ex) => (
                        <button
                          key={ex.name}
                          type="button"
                          onClick={() => onNavigateVa(ex.va)}
                          className="w-full px-2 py-1 text-left flex justify-between gap-2 hover:bg-[var(--ds-bg1)]"
                        >
                          <span className="truncate">{ex.name}</span>
                          <span className="text-[var(--ds-link)]">0x{ex.va.toString(16).toUpperCase()}</span>
                        </button>
                      ))
                    ))}
                </div>
              </div>
            )}

            {/* BOTTOM HALF: Permanently Visible Strings */}
            <div className="flex-1 min-h-0 flex flex-col">
              <div className="h-[28px] shrink-0 px-2.5 ds-table-header border-b flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-[12px] font-semibold">
                  <span>Strings</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-string)]">
                    {filteredStrings.length}
                  </span>
                </div>
                <div className="flex items-center gap-0.5 text-[10px] font-mono-code">
                  {(['FILE', 'LIVE'] as const).map((sc) => (
                    <button
                      key={sc}
                      type="button"
                      onClick={() => setStrScope(sc)}
                      className={`px-1.5 py-0.5 rounded-[3px] ${
                        strScope === sc ? 'ds-btn-accent font-semibold' : 'text-[var(--ds-secondary)]'
                      }`}
                    >
                      {sc}
                    </button>
                  ))}
                </div>
              </div>

              <div className="p-1.5 space-y-1 shrink-0 border-b border-[var(--ds-line-soft)]">
                <input
                  value={strFilter}
                  onChange={(e) => setStrFilter(e.target.value)}
                  placeholder="Filter strings"
                  className="w-full ds-input px-2 py-1 text-[11.5px]"
                />
                <div className="flex items-center gap-0.5 text-[10px] font-mono-code">
                  {(
                    [
                      ['ALL', 'ALL'],
                      ['ASCII', 'ASCII'],
                      ['UTF-16LE', 'UTF-16'],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setStrEncFilter(id)}
                      className={`flex-1 py-0.5 rounded-[3px] text-center ${
                        strEncFilter === id ? 'ds-btn-accent font-semibold' : 'text-[var(--ds-secondary)]'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex-1 min-h-0 overflow-y-auto font-mono-code text-[11px]">
                {filteredStrings.map((s) => {
                  const refInsn = doc.instructions.find((ins) => ins.autoComment === `"${s.value}"`);
                  return (
                    <button
                      key={`${s.fileOffset}-${s.value}`}
                      type="button"
                      title={`${s.encoding} @ 0x${formatVa(s.va, doc.arch)} (${s.sectionName})`}
                      onClick={() => {
                        if (refInsn) {
                          onNavigateVa(refInsn.va);
                        } else {
                          setSelectedHexOff(s.fileOffset);
                          onChangeRepresentation(Representation.Hex);
                        }
                      }}
                      className="w-full px-2 py-1 flex items-center gap-1.5 text-left border-b border-[var(--ds-line-soft)]/50 hover:bg-[var(--ds-bg1)]"
                    >
                      <span className="text-[10px] text-[var(--ds-faint)] shrink-0">
                        {s.encoding === 'ASCII' ? 'A' : 'W'}
                      </span>
                      <span className="truncate text-[var(--ds-string)] flex-1">"{s.value}"</span>
                      <span className="text-[10px] text-[var(--ds-faint)] shrink-0">
                        {s.va.toString(16).toUpperCase()}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </aside>
        ) : (
          <button
            type="button"
            onClick={onToggleLeftRail}
            title="Expand Functions & Strings Navigator"
            className="w-[26px] shrink-0 ds-panel border-r flex flex-col items-center py-2 gap-2 text-[11px] text-[var(--ds-secondary)] hover:text-[var(--ds-text)]"
          >
            <ChevronRight className="w-3.5 h-3.5" />
            <span className="ds-writing-vertical tracking-wide">Functions / Strings</span>
          </button>
        )}

        {/* -------------------------------------------------------------------
            CENTER COLUMN: Representation Context + Code Canvas + Center-Only Drawer
            Matches BinaryViewTab.cpp:28140-28410
            ------------------------------------------------------------------- */}
        <div className="flex-1 min-w-0 flex flex-col min-h-0 overflow-hidden">
          {/* Representation Context / Listing Toolbar (renderListingToolbar) */}
          <div className="min-h-[32px] shrink-0 px-3 py-1 ds-panel border-b flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-2 text-[12px] min-w-0">
              <button
                type="button"
                onClick={onToggleSpace}
                title="Switch between static FILE bytes and attached LIVE address space"
                className={`px-1.5 py-0.5 rounded-[3px] font-mono-code text-[10.5px] font-semibold border whitespace-nowrap ${
                  space === AddressSpace.LIVE
                    ? 'border-[var(--ds-good)]/45 bg-[var(--ds-good-soft)] text-[var(--ds-good)]'
                    : 'border-[var(--ds-accent)]/45 bg-[var(--ds-accent-soft)] text-[var(--ds-link)]'
                }`}
              >
                {space} 0x{selectedInsn ? formatVa(selectedInsn.va, doc.arch) : formatVa(doc.entryPointVa, doc.arch)}
              </button>

              {currentFunc && (
                <div className="flex items-center gap-1.5 min-w-0 font-mono-code text-[12px]">
                  <span
                    className={`font-semibold truncate ${
                      currentFunc.guessReason && !doc.userRenames[currentFunc.va.toString(16)]
                        ? 'text-[var(--ds-warn)]'
                        : 'text-[var(--ds-text)]'
                    }`}
                  >
                    {resolveFunctionDisplay(currentFunc).name}
                  </span>
                  <span className="text-[11px] text-[var(--ds-secondary)] whitespace-nowrap">
                    · {selectedInsn?.sectionName ?? currentFunc.sectionName} · {currentFunc.instructionCount} insns
                  </span>
                </div>
              )}
            </div>

            {/* Contextual Unpack / Repack / Provenance Action Strip right inside the Center Bar */}
            <div className="flex items-center gap-1.5 shrink-0">
              {doc.repackProvenance && (
                <button
                  type="button"
                  onClick={onOpenRepackModal}
                  title="Inspect repacked UPX1 container, baked patches, and run post-repack smoke tests"
                  className="px-2.5 py-0.5 rounded-[4px] border border-[var(--ds-good)]/50 bg-[var(--ds-good-soft)] text-[var(--ds-good)] text-[11px] font-semibold hover:opacity-90 whitespace-nowrap shrink-0"
                >
                  Repacked ({doc.repackProvenance.bakedPatchCount} baked · {doc.repackProvenance.roundTripVerified ? 'Verified' : 'Check'})
                </button>
              )}

              {doc.packer.canStaticUnpack && (
                <button
                  type="button"
                  onClick={onUnpackDocument}
                  className="px-2.5 py-0.5 rounded-[4px] border border-[var(--ds-warn)]/50 bg-[var(--ds-warn-soft)] text-[var(--ds-warn)] text-[11.5px] font-semibold hover:opacity-90 whitespace-nowrap shrink-0"
                >
                  {doc.repackProvenance
                    ? 'Re-Unpack with Context'
                    : `Unpack & Recover Context (${doc.packer.family})`}
                </button>
              )}

              {doc.unpackProvenance && (
                <button
                  type="button"
                  onClick={() => onChangeRepresentation(Representation.Prerequisites)}
                  className="px-2 py-0.5 rounded-[4px] border border-[var(--ds-good)]/45 bg-[var(--ds-good-soft)] text-[var(--ds-good)] text-[11px] font-medium whitespace-nowrap shrink-0"
                >
                  Unpacked OEP 0x{doc.unpackProvenance.recoveredOepVa.toString(16).toUpperCase()} · {doc.startupRequirements.length} Gates
                </button>
              )}

              {doc.packer.verdict !== 'Packed' && (
                <button
                  type="button"
                  onClick={onOpenRepackModal}
                  title="Repack working image (with patches & analyst context) into a runnable PE32+ container for continued testing"
                  className="ds-btn-accent px-2.5 py-0.5 text-[11.5px] font-semibold whitespace-nowrap shrink-0"
                >
                  Repack &amp; Test{doc.patches.length > 0 ? ` (${doc.patches.length})` : ''}
                </button>
              )}

              {!live.attached && (
                <button
                  type="button"
                  onClick={onLaunchDebug}
                  className="ds-btn px-2 py-0.5 text-[11.5px] font-medium whitespace-nowrap shrink-0"
                >
                  &gt; Run
                </button>
              )}

              {/* Display ▾ */}
              <div className="relative">
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    const next = !displayMenuOpen;
                    closeAllMenus();
                    setDisplayMenuOpen(next);
                  }}
                  className="ds-btn px-2 py-0.5 text-[11.5px] flex items-center gap-1 whitespace-nowrap"
                >
                  <span>Display</span>
                  <ChevronDown className="w-3 h-3 text-[var(--ds-secondary)]" />
                </button>
                {displayMenuOpen && (
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="absolute right-0 top-7 w-56 ds-popup rounded-[5px] p-1.5 z-50 text-[12px]"
                  >
                    {(
                      [
                        ['Flow arrows', showFlowCol, () => setShowFlowCol((v) => !v)],
                        ['Raw opcode bytes', showBytesCol, () => setShowBytesCol((v) => !v)],
                        ['Breakpoint status column', showBpCol, () => setShowBpCol((v) => !v)],
                        ['Auto-comments & strings', showCommentsCol, () => setShowCommentsCol((v) => !v)],
                        ['Inline plain-English ABI explain', showInlineExplain, () => setShowInlineExplain((v) => !v)],
                      ] as const
                    ).map(([label, checked, toggle]) => (
                      <button
                        key={label}
                        type="button"
                        onClick={toggle}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                      >
                        <span>{label}</span>
                        <span className="font-mono-code text-[11px] text-[var(--ds-link)]">
                          {checked ? '[x]' : '[ ]'}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {/* More ▾ */}
              <div className="relative">
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    const next = !moreMenuOpen;
                    closeAllMenus();
                    setMoreMenuOpen(next);
                  }}
                  className="ds-btn px-2 py-0.5 text-[11.5px] flex items-center gap-1 whitespace-nowrap"
                >
                  <span>More</span>
                  <ChevronDown className="w-3 h-3 text-[var(--ds-secondary)]" />
                </button>
                {moreMenuOpen && selectedInsn && (
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="absolute right-0 top-7 w-60 ds-popup rounded-[5px] p-1.5 z-50 text-[12px]"
                  >
                    <button
                      type="button"
                      onClick={() => {
                        onToggleBreakpoint(selectedInsn.va);
                        setMoreMenuOpen(false);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                    >
                      <span>Toggle Breakpoint</span>
                      <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">F9</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setBpEditorVaKey(selectedInsn.va.toString(16));
                        setMoreMenuOpen(false);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                    >
                      Configure BP Condition / DR0...
                    </button>
                    <div className="border-t border-[var(--ds-line)] my-1" />
                    <button
                      type="button"
                      onClick={() => {
                        handleNopInstruction(selectedInsn);
                        setMoreMenuOpen(false);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                    >
                      NOP Selected Instruction (0x90)
                    </button>
                    {selectedInsn.isConditionalBranch && (
                      <button
                        type="button"
                        onClick={() => {
                          handleInvertConditional(selectedInsn);
                          setMoreMenuOpen(false);
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                      >
                        Invert Conditional Branch
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => {
                        setInlinePrompt({
                          mode: 'rename',
                          va: currentFunc?.va ?? selectedInsn.va,
                          value: currentFunc ? resolveFunctionDisplay(currentFunc).name : '',
                        });
                        setMoreMenuOpen(false);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                    >
                      Rename Function...
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setInlinePrompt({
                          mode: 'comment',
                          va: selectedInsn.va,
                          value: doc.userComments[selectedInsn.va.toString(16)] ?? '',
                        });
                        setMoreMenuOpen(false);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                    >
                      Edit Comment...
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        onToggleBookmark(selectedInsn.va, `${selectedInsn.mnemonic} @ 0x${selectedInsn.va.toString(16)}`);
                        setMoreMenuOpen(false);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                    >
                      Toggle Bookmark
                    </button>
                    <div className="border-t border-[var(--ds-line)] my-1" />
                    <button
                      type="button"
                      onClick={() => {
                        onOpenStaticUnpackModal();
                        setMoreMenuOpen(false);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                    >
                      Static Packed-PE Recovery...
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        onOpenRepackModal();
                        setMoreMenuOpen(false);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                    >
                      <span>Repack &amp; Continue Testing...</span>
                      <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">Ctrl+Shift+R</span>
                    </button>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Inline quick prompt bar for Rename / Comment / Add BP */}
          {inlinePrompt && (
            <div className="px-3 py-1.5 ds-chrome border-b flex items-center gap-2 text-[12px]">
              <span className="font-semibold whitespace-nowrap">
                {inlinePrompt.mode === 'rename'
                  ? `Rename 0x${formatVa(inlinePrompt.va, doc.arch)}:`
                  : inlinePrompt.mode === 'comment'
                    ? `Comment @ 0x${formatVa(inlinePrompt.va, doc.arch)}:`
                    : inlinePrompt.mode === 'addBp'
                      ? 'Add Breakpoint at Hex VA:'
                      : `Patch byte @ 0x${formatVa(inlinePrompt.va, doc.arch)}:`}
              </span>
              <input
                autoFocus
                value={inlinePrompt.value}
                onChange={(e) => setInlinePrompt({ ...inlinePrompt, value: e.target.value })}
                onKeyDown={(e) => {
                  if (e.key === 'Escape') setInlinePrompt(null);
                  if (e.key === 'Enter') {
                    const v = inlinePrompt.value.trim();
                    if (inlinePrompt.mode === 'rename' && v) {
                      onRenameSymbol(inlinePrompt.va, v);
                    } else if (inlinePrompt.mode === 'comment') {
                      onSetComment(inlinePrompt.va, v);
                    } else if (inlinePrompt.mode === 'addBp') {
                      const clean = v.replace(/^0x/i, '');
                      if (/^[0-9a-fA-F]+$/.test(clean)) {
                        onSetBreakpointState(BigInt('0x' + clean), BreakpointState.Armed);
                      }
                    }
                    setInlinePrompt(null);
                  }
                }}
                placeholder={inlinePrompt.mode === 'addBp' ? '0x140001018' : 'Enter text...'}
                className="flex-1 ds-input px-2 py-0.5 text-[12px] font-mono-code"
              />
              <button
                type="button"
                onClick={() => {
                  const v = inlinePrompt.value.trim();
                  if (inlinePrompt.mode === 'rename' && v) onRenameSymbol(inlinePrompt.va, v);
                  else if (inlinePrompt.mode === 'comment') onSetComment(inlinePrompt.va, v);
                  else if (inlinePrompt.mode === 'addBp') {
                    const clean = v.replace(/^0x/i, '');
                    if (/^[0-9a-fA-F]+$/.test(clean)) {
                      onSetBreakpointState(BigInt('0x' + clean), BreakpointState.Armed);
                    }
                  }
                  setInlinePrompt(null);
                }}
                className="ds-btn-accent px-2.5 py-0.5 text-[11.5px]"
              >
                Apply
              </button>
              <button
                type="button"
                onClick={() => setInlinePrompt(null)}
                className="ds-btn px-2 py-0.5 text-[11.5px]"
              >
                Cancel
              </button>
            </div>
          )}

          {/* =================================================================
              MAIN CODE / REPRESENTATION CANVAS
              ================================================================= */}
          <div className="flex-1 min-h-0 overflow-auto ds-code-surface relative">
            {/* 1. ASSEMBLY & LIVE ASSEMBLY */}
            {(representation === Representation.Assembly ||
              representation === Representation.LiveAssembly) && (
              <div className="min-w-[680px]">
                {/* Native BeginDataTable Sticky Column Header */}
                <div className="sticky top-0 z-20 h-[25px] px-2 ds-table-header border-b flex items-center text-[10.5px] font-semibold text-[var(--ds-secondary)] font-mono-code tracking-wide">
                  {showFlowCol && <span className="w-[34px] shrink-0">FLOW</span>}
                  <span className="w-[152px] shrink-0">ADDRESS</span>
                  {showBytesCol && <span className="w-[144px] shrink-0">BYTES</span>}
                  {showBpCol && (
                    <span
                      title="Interactive Breakpoint Status Column directly next to Instruction"
                      className="w-[116px] shrink-0 text-[var(--ds-text)]"
                    >
                      BREAKPOINT
                    </span>
                  )}
                  <span className="w-[260px] shrink-0">INSTRUCTION</span>
                  {showCommentsCol && <span className="flex-1 min-w-0">COMMENT / CONTEXT</span>}
                </div>

                {/* Disassembly Listing Rows */}
                <div className="font-mono-code text-[12px]">
                  {doc.instructions.map((ins, idx) => {
                    const fnHeader = funcStartMap.get(ins.va);
                    const vaKey = ins.va.toString(16);
                    const bp = breakpoints[vaKey];
                    const bpSpec = bpVisualSpec(bp);
                    const isSelected = idx === clampedRow;
                    const isRip =
                      space === AddressSpace.LIVE && live.attached && ins.va === live.ripVa;
                    const isJumpTarget = branchTargetVa !== undefined && ins.va === branchTargetVa;
                    const isTraced = live.tracedVas.has(vaKey);
                    const userComment = doc.userComments[vaKey];
                    const commentText = userComment || ins.autoComment;

                    let rowHighlight = 'hover:bg-[var(--ds-bg1)]/70';
                    if (isRip) rowHighlight = 'ds-row-rip';
                    else if (isSelected) rowHighlight = 'ds-row-selected';
                    else if (isJumpTarget) rowHighlight = 'ds-row-jump-target';
                    else if (
                      bp &&
                      (bp.state === BreakpointState.Armed ||
                        bp.state === BreakpointState.Hardware ||
                        bp.state === BreakpointState.Conditional)
                    ) {
                      rowHighlight = 'ds-row-bp-active';
                    } else if (isTraced) {
                      rowHighlight = 'ds-row-trace';
                    }

                    // Flow indicator glyph
                    let flowGlyph = '';
                    if (ins.isConditionalBranch && ins.branchTargetVa !== undefined) {
                      flowGlyph = ins.branchTargetVa < ins.va ? '↰' : '↳';
                    } else if (ins.mnemonic === 'jmp' && ins.branchTargetVa !== undefined) {
                      flowGlyph = ins.branchTargetVa < ins.va ? '↺' : '⇢';
                    } else if (isJumpTarget) {
                      flowGlyph = '⇥';
                    }

                    return (
                      <React.Fragment key={ins.va.toString()}>
                        {/* Function Boundary Divider with Plain-English Job Context */}
                        {fnHeader && (
                          <div className="px-3 py-1.5 bg-[var(--ds-panel)] border-y border-[var(--ds-line)] text-[11.5px] space-y-0.5">
                            <div className="flex items-center justify-between gap-2 flex-wrap">
                              <span
                                className={`font-semibold ${
                                  fnHeader.guessReason && !doc.userRenames[fnHeader.va.toString(16)]
                                    ? 'text-[var(--ds-warn)]'
                                    : 'text-[var(--ds-link)]'
                                }`}
                              >
                                ; ── {fnHeader.signature}{' '}
                                {fnHeader.guessReason && !doc.userRenames[fnHeader.va.toString(16)]
                                  ? '[Heuristic]'
                                  : ''}
                              </span>
                              <span className="text-[10.5px] text-[var(--ds-secondary)]">
                                {fnHeader.sectionName} · {fnHeader.instructionCount} insns
                              </span>
                            </div>
                            <div className="text-[11px] text-[var(--ds-comment)] font-sans">
                              {fnHeader.plainSummary}
                            </div>
                          </div>
                        )}

                        <div
                          onClick={() => onSelectRow(idx)}
                          onContextMenu={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            onSelectRow(idx);
                            setCtxMenu({ row: idx, va: ins.va });
                          }}
                          className={`ds-asm-row px-2 flex items-center border-b border-[var(--ds-line-soft)]/30 group relative cursor-pointer ${rowHighlight}`}
                        >
                          {/* FLOW COLUMN */}
                          {showFlowCol && (
                            <span
                              className={`w-[34px] shrink-0 text-[11.5px] ${
                                isJumpTarget
                                  ? 'text-[var(--ds-jump)] font-bold'
                                  : ins.isConditionalBranch
                                    ? 'text-[var(--ds-branch)]'
                                    : 'text-[var(--ds-faint)]'
                              }`}
                            >
                              {flowGlyph}
                            </span>
                          )}

                          {/* ADDRESS COLUMN */}
                          <span
                            className={`w-[152px] shrink-0 whitespace-nowrap ${
                              isRip
                                ? 'text-[var(--ds-good)] font-bold'
                                : isJumpTarget
                                  ? 'text-[var(--ds-jump)] font-semibold'
                                  : 'text-[var(--ds-link)]'
                            }`}
                          >
                            {isRip ? '> ' : '  '}0x{formatVa(ins.va, doc.arch)}
                          </span>

                          {/* BYTES COLUMN */}
                          {showBytesCol && (
                            <span className="w-[144px] shrink-0 truncate pr-2 text-[var(--ds-byte)] text-[11px]">
                              {ins.bytesHex}
                            </span>
                          )}

                          {/* DEDICATED BREAKPOINT STATUS COLUMN (DIRECTLY NEXT TO INSTRUCTION) */}
                          {showBpCol && (
                            <div className="w-[116px] shrink-0 pr-2 relative flex items-center">
                              <div className="inline-flex items-center rounded-[3px] border text-[10.5px] leading-none transition-colors">
                                <button
                                  type="button"
                                  title={
                                    bp
                                      ? `${bp.state.toUpperCase()}${bp.condition ? ` (${bp.condition})` : ''} · Hits: ${bp.hitCount} — Click to toggle`
                                      : 'Click to arm software breakpoint (F9)'
                                  }
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onToggleBreakpoint(ins.va);
                                  }}
                                  className={`px-1.5 py-0.5 rounded-l-[3px] flex items-center gap-1 whitespace-nowrap ${bpSpec.badgeCls}`}
                                >
                                  <span>{bpSpec.glyph}</span>
                                  <span>{bpSpec.shortLabel || 'BP'}</span>
                                </button>
                                <button
                                  type="button"
                                  title="Configure breakpoint mode (Armed / Hardware DR0 / Conditional / Disabled)"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setBpConditionDraft(bp?.condition ?? 'RAX == 0');
                                    setBpEditorVaKey((cur) => (cur === vaKey ? null : vaKey));
                                  }}
                                  className={`px-1 py-0.5 rounded-r-[3px] border-l border-[var(--ds-line-soft)] ${
                                    bp
                                      ? 'text-[var(--ds-secondary)] hover:text-[var(--ds-text)]'
                                      : 'opacity-0 group-hover:opacity-100 text-[var(--ds-faint)] hover:text-[var(--ds-text)]'
                                  }`}
                                >
                                  ▾
                                </button>
                              </div>

                              {/* Inline Breakpoint State & Condition Popover */}
                              {bpEditorVaKey === vaKey && (
                                <div
                                  onClick={(e) => e.stopPropagation()}
                                  className="absolute left-0 top-6 w-60 ds-popup rounded-[5px] p-2 z-40 text-[11.5px] font-sans space-y-1.5"
                                >
                                  <div className="font-semibold text-[var(--ds-text)] flex items-center justify-between">
                                    <span>Breakpoint @ 0x{ins.va.toString(16).toUpperCase()}</span>
                                    <button
                                      type="button"
                                      onClick={() => setBpEditorVaKey(null)}
                                      className="text-[var(--ds-secondary)] hover:text-[var(--ds-text)]"
                                    >
                                      ×
                                    </button>
                                  </div>
                                  <div className="grid grid-cols-2 gap-1">
                                    <button
                                      type="button"
                                      onClick={() => {
                                        onSetBreakpointState(ins.va, BreakpointState.Armed);
                                        setBpEditorVaKey(null);
                                      }}
                                      className="ds-btn px-2 py-1 text-left text-[11px] text-[var(--ds-bad)]"
                                    >
                                      ● Armed (0xCC)
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => {
                                        onSetBreakpointState(ins.va, BreakpointState.Hardware, { hwSlot: 'DR0' });
                                        setBpEditorVaKey(null);
                                      }}
                                      className="ds-btn px-2 py-1 text-left text-[11px] text-[var(--ds-call)]"
                                    >
                                      ◈ Hardware DR0
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => {
                                        onSetBreakpointState(ins.va, BreakpointState.Saved);
                                        setBpEditorVaKey(null);
                                      }}
                                      className="ds-btn px-2 py-1 text-left text-[11px]"
                                    >
                                      ○ Saved (FILE)
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => {
                                        onSetBreakpointState(ins.va, BreakpointState.Disabled);
                                        setBpEditorVaKey(null);
                                      }}
                                      className="ds-btn px-2 py-1 text-left text-[11px] text-[var(--ds-secondary)]"
                                    >
                                      ⊘ Disabled
                                    </button>
                                  </div>
                                  <div className="pt-1 border-t border-[var(--ds-line)] space-y-1">
                                    <div className="text-[10.5px] text-[var(--ds-secondary)]">
                                      Conditional expression:
                                    </div>
                                    <div className="flex items-center gap-1">
                                      <input
                                        value={bpConditionDraft}
                                        onChange={(e) => setBpConditionDraft(e.target.value)}
                                        placeholder="RAX == 0"
                                        className="flex-1 min-w-0 ds-input px-1.5 py-0.5 text-[11px] font-mono-code"
                                      />
                                      <button
                                        type="button"
                                        onClick={() => {
                                          onSetBreakpointState(ins.va, BreakpointState.Conditional, {
                                            condition: bpConditionDraft.trim() || 'RAX == 0',
                                          });
                                          setBpEditorVaKey(null);
                                        }}
                                        className="ds-btn-accent px-2 py-0.5 text-[11px]"
                                      >
                                        ◇ Set
                                      </button>
                                    </div>
                                  </div>
                                  {bp && (
                                    <button
                                      type="button"
                                      onClick={() => {
                                        onSetBreakpointState(ins.va, 'remove');
                                        setBpEditorVaKey(null);
                                      }}
                                      className="w-full ds-btn py-1 text-center text-[11px] text-[var(--ds-bad)]"
                                    >
                                      Remove Breakpoint
                                    </button>
                                  )}
                                </div>
                              )}
                            </div>
                          )}

                          {/* INSTRUCTION COLUMN (Mnemonic + Syntax-Colored Tokens) */}
                          <div className="w-[260px] shrink-0 pr-3 flex items-baseline gap-2 whitespace-nowrap overflow-hidden">
                            <span className={`w-[58px] shrink-0 ${mnemonicColorClass(ins.category)}`}>
                              {ins.mnemonic}
                            </span>
                            <span className="truncate">
                              {ins.tokens.map((tok, tIdx) => (
                                <span
                                  key={tIdx}
                                  onClick={(e) => {
                                    if (tok.targetVa !== undefined) {
                                      e.stopPropagation();
                                      onNavigateVa(tok.targetVa);
                                    }
                                  }}
                                  className={tokenColorClass(tok.kind)}
                                >
                                  {tok.text}
                                </span>
                              ))}
                            </span>
                          </div>

                          {/* COMMENT / EVIDENCE COLUMN */}
                          {showCommentsCol && (
                            <span className="flex-1 min-w-0 truncate text-[11.5px] text-[var(--ds-comment)]">
                              {bp?.state === BreakpointState.Conditional && bp.condition
                                ? `; [BP if ${bp.condition}] `
                                : ''}
                              {commentText
                                ? `; ${commentText}`
                                : showInlineExplain
                                  ? `; ${ins.explanation}`
                                  : ''}
                            </span>
                          )}
                        </div>
                      </React.Fragment>
                    );
                  })}
                </div>

                {/* Native Right-Click Context Menu (ictx) */}
                {ctxMenu && doc.instructions[ctxMenu.row] && (
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="fixed left-1/2 top-1/3 -translate-x-1/2 w-64 ds-popup rounded-[5px] p-1.5 z-50 text-[12px]"
                  >
                    <div className="px-2 py-1 border-b border-[var(--ds-line)] font-mono-code text-[11px] text-[var(--ds-link)] flex justify-between">
                      <span>0x{formatVa(ctxMenu.va, doc.arch)}</span>
                      <span>{doc.instructions[ctxMenu.row].mnemonic}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        onToggleBreakpoint(ctxMenu.va);
                        setCtxMenu(null);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                    >
                      <span>Toggle Software Breakpoint</span>
                      <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">F9</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        onSetBreakpointState(ctxMenu.va, BreakpointState.Hardware, { hwSlot: 'DR0' });
                        setCtxMenu(null);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                    >
                      Set Hardware Exec Breakpoint (DR0)
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        onDebugRunToCursor();
                        setCtxMenu(null);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                    >
                      <span>Run to Cursor</span>
                      <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">Ctrl+F9</span>
                    </button>
                    <div className="border-t border-[var(--ds-line)] my-1" />
                    <button
                      type="button"
                      onClick={() => {
                        handleNopInstruction(doc.instructions[ctxMenu.row]);
                        setCtxMenu(null);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                    >
                      NOP Instruction Bytes (0x90)
                    </button>
                    {doc.instructions[ctxMenu.row].isConditionalBranch && (
                      <button
                        type="button"
                        onClick={() => {
                          handleInvertConditional(doc.instructions[ctxMenu.row]);
                          setCtxMenu(null);
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                      >
                        Invert Conditional Jump
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => {
                        setInlinePrompt({
                          mode: 'comment',
                          va: ctxMenu.va,
                          value: doc.userComments[ctxMenu.va.toString(16)] ?? '',
                        });
                        setCtxMenu(null);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                    >
                      Edit Comment...
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        onAskCortexInstruction(doc.instructions[ctxMenu.row]);
                        setCtxMenu(null);
                      }}
                      className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] text-[var(--ds-link)]"
                    >
                      Ask Cortex about this instruction
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* 2. OVERVIEW REPRESENTATION */}
            {representation === Representation.Overview && (
              <div className="p-4 space-y-4 text-[12.5px]">
                <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 font-mono-code">
                  <div className="p-2.5 rounded-[4px] bg-[var(--ds-panel)] border border-[var(--ds-line)]">
                    <div className="text-[11px] text-[var(--ds-secondary)]">Format / Arch</div>
                    <div className="font-semibold mt-0.5">{doc.format}</div>
                  </div>
                  <div className="p-2.5 rounded-[4px] bg-[var(--ds-panel)] border border-[var(--ds-line)]">
                    <div className="text-[11px] text-[var(--ds-secondary)]">Entry Point VA</div>
                    <div className="font-semibold text-[var(--ds-link)] mt-0.5">
                      0x{formatVa(doc.entryPointVa, doc.arch)}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-[4px] bg-[var(--ds-panel)] border border-[var(--ds-line)]">
                    <div className="text-[11px] text-[var(--ds-secondary)]">Packer / Entropy</div>
                    <div
                      className={`font-semibold mt-0.5 ${
                        doc.packer.verdict === 'Packed' ? 'text-[var(--ds-warn)]' : 'text-[var(--ds-good)]'
                      }`}
                    >
                      {doc.packer.verdict} ({doc.packer.family})
                    </div>
                  </div>
                  <div className="p-2.5 rounded-[4px] bg-[var(--ds-panel)] border border-[var(--ds-line)]">
                    <div className="text-[11px] text-[var(--ds-secondary)]">Startup Prerequisites</div>
                    <div className="font-semibold text-[var(--ds-warn)] mt-0.5">
                      {doc.startupRequirements.length} Required Check(s)
                    </div>
                  </div>
                </div>

                {/* Repack Provenance Card (when inspecting a repacked .exe) */}
                {doc.repackProvenance && (
                  <div className="p-3 rounded-[4px] bg-[var(--ds-panel)] border border-[var(--ds-line)] space-y-2.5">
                    <div className="flex items-center justify-between flex-wrap gap-2">
                      <div>
                        <span className="font-semibold text-[var(--ds-good)]">
                          Repacked Test Container — {doc.repackProvenance.sourceUnpackedName} → {doc.name}
                        </span>
                        <div className="text-[11.5px] text-[var(--ds-secondary)] font-mono-code mt-0.5">
                          {doc.repackProvenance.packerProfile} · {doc.repackProvenance.bakedPatchCount} baked patch(es) · Round-Trip Check:{' '}
                          <span className={doc.repackProvenance.roundTripVerified ? 'text-[var(--ds-good)] font-semibold' : 'text-[var(--ds-bad)]'}>
                            {doc.repackProvenance.roundTripVerified ? 'PASSED (100% byte-identical)' : 'FAILED'}
                          </span>
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={onOpenRepackModal}
                          className="ds-btn-accent px-3 py-1 text-[12px] font-semibold whitespace-nowrap shrink-0"
                        >
                          Run Post-Repack Smoke Test
                        </button>
                        <button
                          type="button"
                          onClick={onUnpackDocument}
                          className="ds-btn px-2.5 py-1 text-[12px] whitespace-nowrap shrink-0"
                        >
                          Re-Unpack with Context
                        </button>
                      </div>
                    </div>

                    {doc.repackProvenance.bakedPatchSummaries.length > 0 && (
                      <div className="text-[11.5px] font-mono-code text-[var(--ds-secondary)] space-y-0.5">
                        {doc.repackProvenance.bakedPatchSummaries.map((s, idx) => (
                          <div key={idx}>• Baked Patch: {s}</div>
                        ))}
                      </div>
                    )}

                    {doc.repackProvenance.gateSummaries.length > 0 && (
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-1">
                        {doc.repackProvenance.gateSummaries.map((g) => (
                          <div
                            key={g.id}
                            className="p-2 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)] text-[11.5px]"
                          >
                            <div className="flex items-center justify-between gap-2 font-mono-code">
                              <span className="font-semibold text-[var(--ds-text)]">{g.label}</span>
                              <span
                                className={
                                  g.status === 'BypassedByPatch'
                                    ? 'text-[var(--ds-good)] font-semibold'
                                    : g.status === 'InvertedByPatch'
                                      ? 'text-[var(--ds-warn)] font-semibold'
                                      : 'text-[var(--ds-link)]'
                                }
                              >
                                {g.status}
                              </span>
                            </div>
                            <div className="text-[var(--ds-secondary)] mt-0.5">{g.detail}</div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* Unpack Callout or Unpack Provenance Lineage */}
                {doc.packer.canStaticUnpack && !doc.repackProvenance && (
                  <div className="p-3 rounded-[4px] bg-[var(--ds-warn-soft)] border border-[var(--ds-line)] flex items-center justify-between gap-3 flex-wrap">
                    <div className="space-y-0.5">
                      <div className="font-semibold text-[var(--ds-warn)]">
                        Packed Executable Detected — {doc.packer.family}
                      </div>
                      <div className="text-[12px] text-[var(--ds-text)]">{doc.packer.route}</div>
                    </div>
                    <button
                      type="button"
                      onClick={onUnpackDocument}
                      className="ds-btn-accent px-3 py-1.5 text-[12px] font-semibold whitespace-nowrap shrink-0"
                    >
                      Unpack &amp; Recover Context
                    </button>
                  </div>
                )}

                {doc.unpackProvenance && (
                  <div className="p-3 rounded-[4px] bg-[var(--ds-panel)] border border-[var(--ds-line)] space-y-2">
                    <div className="flex items-center justify-between flex-wrap gap-2">
                      <span className="font-semibold text-[var(--ds-good)]">
                        Unpack Provenance: {doc.unpackProvenance.parentName} → {doc.name}
                      </span>
                      <div className="flex items-center gap-2">
                        <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">
                          Stub 0x{doc.unpackProvenance.stubEntryVa.toString(16).toUpperCase()} → OEP 0x{doc.unpackProvenance.recoveredOepVa.toString(16).toUpperCase()}
                        </span>
                        <button
                          type="button"
                          onClick={onOpenRepackModal}
                          className="ds-btn-accent px-2.5 py-1 text-[11.5px] font-semibold whitespace-nowrap shrink-0"
                        >
                          Repack &amp; Continue Testing...
                        </button>
                      </div>
                    </div>
                    <div className="space-y-1 text-[12px] text-[var(--ds-secondary)]">
                      {doc.unpackProvenance.summaryNotes.map((n, idx) => (
                        <div key={idx}>• {n}</div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Discovered Startup Prerequisites Table */}
                <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                  <div className="px-3 py-1.5 ds-table-header border-b flex items-center justify-between">
                    <span className="font-semibold text-[12px]">
                      Required Inputs & Environment Checks for Proper Execution
                    </span>
                    <button
                      type="button"
                      onClick={() => onChangeRepresentation(Representation.Prerequisites)}
                      className="ds-btn-accent px-2.5 py-0.5 text-[11px] font-medium"
                    >
                      Open Interactive Validator
                    </button>
                  </div>
                  <table className="w-full text-left border-collapse text-[12px]">
                    <thead>
                      <tr className="ds-table-header border-b text-[11px] text-[var(--ds-secondary)]">
                        <th className="px-3 py-1.5 font-medium">Prerequisite</th>
                        <th className="px-3 py-1.5 font-medium">Confidence</th>
                        <th className="px-3 py-1.5 font-medium">Expected Format</th>
                        <th className="px-3 py-1.5 font-medium">Gate VA</th>
                      </tr>
                    </thead>
                    <tbody>
                      {doc.startupRequirements.map((r) => (
                        <tr
                          key={r.id}
                          onClick={() => {
                            if (r.checkVa !== undefined) {
                              onNavigateVa(r.checkVa);
                              onChangeRepresentation(Representation.Assembly);
                            }
                          }}
                          className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                        >
                          <td className="px-3 py-1.5 font-medium">{r.label}</td>
                          <td className="px-3 py-1.5 font-mono-code text-[11px] text-[var(--ds-good)]">
                            {r.confidence}
                          </td>
                          <td className="px-3 py-1.5 text-[var(--ds-secondary)]">{r.expectedFormat}</td>
                          <td className="px-3 py-1.5 font-mono-code text-[var(--ds-link)]">
                            {r.checkVa !== undefined ? `0x${formatVa(r.checkVa, doc.arch)}` : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {/* Triage Stages */}
                <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                  <div className="px-3 py-1.5 ds-table-header border-b font-semibold text-[12px]">
                    Evidence-Bearing Triage Trail
                  </div>
                  <table className="w-full text-left border-collapse text-[12px]">
                    <thead>
                      <tr className="ds-table-header border-b text-[11px] text-[var(--ds-secondary)]">
                        <th className="px-3 py-1.5 font-medium">Stage</th>
                        <th className="px-3 py-1.5 font-medium">Status</th>
                        <th className="px-3 py-1.5 font-medium">Finding</th>
                        <th className="px-3 py-1.5 font-medium">Address</th>
                      </tr>
                    </thead>
                    <tbody>
                      {doc.triageStages.map((st, idx) => (
                        <tr
                          key={idx}
                          onClick={() => {
                            if (st.va !== undefined) {
                              onNavigateVa(st.va);
                              onChangeRepresentation(Representation.Assembly);
                            }
                          }}
                          className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                        >
                          <td className="px-3 py-1.5 font-medium whitespace-nowrap">{st.stage}</td>
                          <td className="px-3 py-1.5 font-mono-code text-[11px] text-[var(--ds-link)]">
                            {st.status}
                          </td>
                          <td className="px-3 py-1.5 text-[var(--ds-secondary)]">{st.detail}</td>
                          <td className="px-3 py-1.5 font-mono-code text-[var(--ds-link)] whitespace-nowrap">
                            {st.va !== undefined ? `0x${formatVa(st.va, doc.arch)}` : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* 3. PSEUDOCODE REPRESENTATION (Guided C + Python + Plain-English ABI Guide) */}
            {representation === Representation.Pseudocode && currentFunc && (
              <div className="p-3 space-y-3">
                <div className="p-2.5 rounded-[4px] bg-[var(--ds-panel)] border border-[var(--ds-line)] space-y-1.5">
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <div className="font-mono-code font-semibold text-[12.5px] text-[var(--ds-link)]">
                      {currentFunc.signature}
                    </div>
                    <div className="flex items-center gap-1">
                      {(
                        [
                          ['split', 'C + Python Split'],
                          ['c', 'Readable C'],
                          ['python', 'Readable Python'],
                        ] as const
                      ).map(([m, label]) => (
                        <button
                          key={m}
                          type="button"
                          onClick={() => setPseudoLang(m)}
                          className={`px-2 py-0.5 rounded-[3px] text-[11px] ${
                            pseudoLang === m ? 'ds-btn-accent font-medium' : 'ds-btn text-[var(--ds-secondary)]'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="text-[12px] text-[var(--ds-text)]">{currentFunc.plainSummary}</div>
                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-[var(--ds-secondary)] font-mono-code">
                    {currentFunc.abiNotes.map((n, i) => (
                      <span key={i}>• {n}</span>
                    ))}
                  </div>
                </div>

                <div
                  className={`grid gap-3 ${
                    pseudoLang === 'split' ? 'grid-cols-1 lg:grid-cols-2' : 'grid-cols-1'
                  }`}
                >
                  {(pseudoLang === 'c' || pseudoLang === 'split') && (
                    <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                      <div className="px-2.5 py-1 ds-table-header border-b text-[11px] font-semibold text-[var(--ds-secondary)]">
                        Guided C Decompilation (Patch-Aware)
                      </div>
                      <div className="p-2 font-mono-code text-[12px] space-y-0.5">
                        {cLines.map((ln) => (
                          <div
                            key={ln.lineNumber}
                            onClick={() => {
                              if (ln.va !== undefined) onNavigateVa(ln.va);
                            }}
                            className="px-1.5 py-0.5 rounded-[3px] hover:bg-[var(--ds-bg1)] cursor-pointer flex gap-3"
                          >
                            <span className="w-6 text-right text-[var(--ds-faint)] select-none">
                              {ln.lineNumber}
                            </span>
                            <span className="whitespace-pre text-[var(--ds-text)]">
                              {'  '.repeat(ln.indent)}
                              {ln.text}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {(pseudoLang === 'python' || pseudoLang === 'split') && (
                    <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                      <div className="px-2.5 py-1 ds-table-header border-b text-[11px] font-semibold text-[var(--ds-secondary)]">
                        Readable Python Pseudocode
                      </div>
                      <div className="p-2 font-mono-code text-[12px] space-y-0.5">
                        {pyLines.map((ln) => (
                          <div
                            key={ln.lineNumber}
                            onClick={() => {
                              if (ln.va !== undefined) onNavigateVa(ln.va);
                            }}
                            className="px-1.5 py-0.5 rounded-[3px] hover:bg-[var(--ds-bg1)] cursor-pointer flex gap-3"
                          >
                            <span className="w-6 text-right text-[var(--ds-faint)] select-none">
                              {ln.lineNumber}
                            </span>
                            <span className="whitespace-pre text-[var(--ds-text)]">
                              {'    '.repeat(ln.indent)}
                              {ln.text}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* 4. HEX VIEW WITH INLINE BYTE PATCHING */}
            {representation === Representation.Hex && (
              <div className="p-3 space-y-2.5">
                <div className="flex items-center justify-between gap-2 flex-wrap pb-2 border-b border-[var(--ds-line)] text-[12px]">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="text-[var(--ds-secondary)]">Section jump:</span>
                    {doc.sections.map((s) => (
                      <button
                        key={s.name}
                        type="button"
                        onClick={() => setSelectedHexOff(s.rawOffset)}
                        className="ds-btn px-2 py-0.5 text-[11px] font-mono-code"
                      >
                        {s.name} (+0x{s.rawOffset.toString(16).toUpperCase()})
                      </button>
                    ))}
                  </div>
                  <div className="flex items-center gap-1.5 font-mono-code text-[11.5px]">
                    <span className="text-[var(--ds-secondary)]">
                      Offset +0x{selectedHexOff.toString(16).toUpperCase()}:
                    </span>
                    <input
                      value={hexByteDraft}
                      onChange={(e) => setHexByteDraft(e.target.value)}
                      placeholder="90"
                      maxLength={2}
                      className="w-12 ds-input px-1.5 py-0.5 text-center"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        if (/^[0-9a-fA-F]{1,2}$/.test(hexByteDraft.trim())) {
                          const newVal = parseInt(hexByteDraft.trim(), 16);
                          const ownerSec = doc.sections.find(
                            (s) =>
                              selectedHexOff >= s.rawOffset &&
                              selectedHexOff < s.rawOffset + s.rawSize
                          );
                          const va = ownerSec
                            ? ownerSec.virtualAddress + BigInt(selectedHexOff - ownerSec.rawOffset)
                            : doc.imageBase + BigInt(selectedHexOff);
                          onApplyBytePatch(
                            selectedHexOff,
                            va,
                            newVal,
                            doc.patchSets[0]?.id ?? 'default',
                            `Hex edit @ +0x${selectedHexOff.toString(16).toUpperCase()}`
                          );
                          setHexByteDraft('');
                        }
                      }}
                      className="ds-btn-accent px-2 py-0.5 text-[11px]"
                    >
                      Write Byte
                    </button>
                  </div>
                </div>

                <div className="font-mono-code text-[11.5px] space-y-0.5">
                  {Array.from({ length: 28 }, (_, rowIdx) => {
                    const baseOff = ((selectedHexOff >>> 4) << 4) + rowIdx * 16;
                    if (baseOff >= doc.workingBytes.length) return null;
                    const rowSlice = doc.workingBytes.subarray(
                      baseOff,
                      Math.min(doc.workingBytes.length, baseOff + 16)
                    );
                    const ascii = Array.from(rowSlice)
                      .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.'))
                      .join('');
                    return (
                      <div
                        key={baseOff}
                        className="flex items-center gap-3 px-2 py-0.5 hover:bg-[var(--ds-bg1)] rounded-[3px]"
                      >
                        <span className="w-20 text-[var(--ds-link)] shrink-0">
                          +{baseOff.toString(16).toUpperCase().padStart(6, '0')}
                        </span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          {Array.from({ length: 16 }, (__, col) => {
                            const off = baseOff + col;
                            if (off >= doc.workingBytes.length) {
                              return (
                                <span key={col} className="w-5 text-center text-[var(--ds-faint)]">
                                  {'  '}
                                </span>
                              );
                            }
                            const val = doc.workingBytes[off];
                            const changed = val !== doc.originalBytes[off];
                            const active = off === selectedHexOff;
                            return (
                              <button
                                key={col}
                                type="button"
                                onClick={() => {
                                  setSelectedHexOff(off);
                                  setHexByteDraft(val.toString(16).toUpperCase().padStart(2, '0'));
                                }}
                                className={`w-5 text-center rounded-[2px] ${
                                  active
                                    ? 'bg-[var(--ds-accent)] text-white font-bold'
                                    : changed
                                      ? 'bg-[var(--ds-bad-soft)] text-[var(--ds-bad)] font-bold'
                                      : 'text-[var(--ds-text)] hover:bg-[var(--ds-bg2)]'
                                }`}
                              >
                                {val.toString(16).toUpperCase().padStart(2, '0')}
                              </button>
                            );
                          })}
                        </div>
                        <span className="text-[var(--ds-string)] tracking-wider pl-2">{ascii}</span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* 5. CONTROL FLOW GRAPH (CFG) */}
            {representation === Representation.Graph && (
              <div className="p-4 space-y-3">
                <div className="text-[12px] text-[var(--ds-secondary)]">
                  Control-Flow Basic Blocks for{' '}
                  <span className="font-mono-code font-semibold text-[var(--ds-text)]">
                    {currentFunc ? resolveFunctionDisplay(currentFunc).name : 'entry'}
                  </span>{' '}
                  ({cfgBlocks.length} blocks)
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {cfgBlocks.map((bb) => (
                    <div
                      key={bb.id}
                      className="rounded-[4px] bg-[var(--ds-panel)] border border-[var(--ds-line)] overflow-hidden"
                    >
                      <div className="px-2.5 py-1 ds-table-header border-b flex items-center justify-between font-mono-code text-[11px]">
                        <span className="text-[var(--ds-link)] font-semibold">
                          loc_{bb.startVa.toString(16).toUpperCase()}
                        </span>
                        <span className="text-[var(--ds-secondary)]">{bb.instructions.length} insns</span>
                      </div>
                      <div className="p-2 font-mono-code text-[11.5px] space-y-0.5">
                        {bb.instructions.map((ins) => (
                          <div
                            key={ins.va.toString()}
                            onClick={() => {
                              onNavigateVa(ins.va);
                              onChangeRepresentation(Representation.Assembly);
                            }}
                            className="flex gap-2 hover:bg-[var(--ds-bg1)] px-1 rounded-[2px] cursor-pointer"
                          >
                            <span className="text-[var(--ds-faint)]">
                              {ins.va.toString(16).toUpperCase()}
                            </span>
                            <span className={mnemonicColorClass(ins.category)}>{ins.mnemonic}</span>
                            <span className="truncate">{ins.operandsText}</span>
                          </div>
                        ))}
                      </div>
                      {bb.outEdges.length > 0 && (
                        <div className="px-2.5 py-1 ds-table-header border-t flex flex-wrap gap-2 font-mono-code text-[10.5px]">
                          {bb.outEdges.map((edge, eIdx) => (
                            <button
                              key={eIdx}
                              type="button"
                              onClick={() => onNavigateVa(edge.toVa)}
                              className={`hover:underline ${
                                edge.kind === 'true'
                                  ? 'text-[var(--ds-good)]'
                                  : edge.kind === 'false'
                                    ? 'text-[var(--ds-bad)]'
                                    : 'text-[var(--ds-link)]'
                              }`}
                            >
                              {edge.kind.toUpperCase()} → 0x{edge.toVa.toString(16).toUpperCase()}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* 6. CALL GRAPH */}
            {representation === Representation.CallGraph && (
              <div className="p-4 space-y-2.5">
                <div className="text-[12px] text-[var(--ds-secondary)]">
                  Inter-procedural caller / callee topology across {doc.functions.length} discovered functions.
                </div>
                <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden">
                  <table className="w-full text-left border-collapse text-[12px] font-mono-code">
                    <thead>
                      <tr className="ds-table-header border-b text-[11px] text-[var(--ds-secondary)]">
                        <th className="px-3 py-1.5 font-medium">Function</th>
                        <th className="px-3 py-1.5 font-medium">Address</th>
                        <th className="px-3 py-1.5 font-medium">Callers (In)</th>
                        <th className="px-3 py-1.5 font-medium">Callees (Out)</th>
                      </tr>
                    </thead>
                    <tbody>
                      {doc.functions.map((fn) => (
                        <tr
                          key={fn.va.toString()}
                          onClick={() => {
                            onNavigateVa(fn.va);
                            onChangeRepresentation(Representation.Assembly);
                          }}
                          className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                        >
                          <td className="px-3 py-1.5 font-semibold">{resolveFunctionDisplay(fn).name}</td>
                          <td className="px-3 py-1.5 text-[var(--ds-link)]">
                            0x{formatVa(fn.va, doc.arch)}
                          </td>
                          <td className="px-3 py-1.5 text-[var(--ds-secondary)]">{fn.calledBy.length}</td>
                          <td className="px-3 py-1.5 text-[var(--ds-call)]">
                            {fn.callsTo
                              .map((target) => {
                                const callee = doc.functions.find((x) => x.va === target);
                                return callee ? resolveFunctionDisplay(callee).name : `0x${target.toString(16)}`;
                              })
                              .join(', ') || 'Leaf'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* 7. PREREQUISITES & STARTUP INPUT VALIDATOR */}
            {representation === Representation.Prerequisites && (
              <div className="p-4 space-y-3.5 text-[12.5px]">
                <div className="flex items-center justify-between gap-2 flex-wrap pb-2 border-b border-[var(--ds-line)]">
                  <div>
                    <div className="font-semibold text-[13.5px]">
                      Startup Prerequisites & Live Input Validator ({doc.name})
                    </div>
                    <div className="text-[12px] text-[var(--ds-secondary)]">
                      Identifies required runtime inputs (such as <span className="font-mono-code">login_name</span>, ISO <span className="font-mono-code">login_date</span>, activation keys, and config files) directly from instruction predicates and tests candidate values against the decoded gates.
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {doc.packer.canStaticUnpack && (
                      <button
                        type="button"
                        onClick={onUnpackDocument}
                        className="ds-btn px-3 py-1.5 text-[12px] text-[var(--ds-warn)] font-semibold whitespace-nowrap shrink-0"
                      >
                        {doc.repackProvenance ? 'Re-Unpack with Context' : 'Unpack & Recover Real Gates'}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={onOpenRepackModal}
                      className="ds-btn-accent px-3 py-1.5 text-[12px] font-semibold whitespace-nowrap shrink-0"
                    >
                      {doc.packer.verdict === 'Packed'
                        ? 'Open Post-Repack Smoke Tester...'
                        : 'Repack & Continue Testing...'}
                    </button>
                  </div>
                </div>

                {/* End-to-End Startup Smoke Test (runs real UPX1 decompression + patched/unpatched gate evaluation) */}
                {(() => {
                  const smokeReport = simulateApplicationSmokeTest(doc, parseBinaryDocument, smokeInputs);
                  return (
                    <div className="border border-[var(--ds-line)] rounded-[4px] overflow-hidden bg-[var(--ds-panel)]">
                      <div className="px-3 py-1.5 ds-table-header border-b flex items-center justify-between gap-2 flex-wrap">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-[12px]">
                            End-to-End Startup Smoke Test (Patch &amp; Repack Aware)
                          </span>
                          <span
                            className={`font-mono-code text-[11px] font-semibold ${
                              smokeReport.passed ? 'text-[var(--ds-good)]' : 'text-[var(--ds-bad)]'
                            }`}
                          >
                            · Result: {smokeReport.passed ? 'PASS (EAX = 1)' : 'REJECTED (EAX = 0)'}
                          </span>
                        </div>
                        <div className="flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() =>
                              setSmokeInputs({
                                loginName: 'alice_analyst',
                                loginDate: '2026-12-05',
                                licenseKey: 'DS-PRO-2026',
                                configPath: 'config\\session.json',
                              })
                            }
                            className="ds-btn px-2 py-0.5 text-[11px] whitespace-nowrap shrink-0"
                          >
                            Preset: Valid Inputs
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              setSmokeInputs((prev) => ({
                                ...prev,
                                loginName: '',
                                licenseKey: 'INVALID',
                              }))
                            }
                            className="ds-btn px-2 py-0.5 text-[11px] whitespace-nowrap shrink-0"
                          >
                            Preset: Empty Login / Bad Key (Test Bypass)
                          </button>
                        </div>
                      </div>
                      <div className="p-2.5 grid grid-cols-2 md:grid-cols-4 gap-2 border-b border-[var(--ds-line-soft)] text-[11.5px]">
                        <div>
                          <label className="block text-[10.5px] text-[var(--ds-secondary)] mb-0.5">
                            login_name
                          </label>
                          <input
                            value={smokeInputs.loginName}
                            onChange={(e) => setSmokeInputs((p) => ({ ...p, loginName: e.target.value }))}
                            placeholder="alice_analyst"
                            className="w-full ds-input px-2 py-0.5 font-mono-code text-[11.5px]"
                          />
                        </div>
                        <div>
                          <label className="block text-[10.5px] text-[var(--ds-secondary)] mb-0.5">
                            login_date (YYYY-MM-DD)
                          </label>
                          <input
                            value={smokeInputs.loginDate}
                            onChange={(e) => setSmokeInputs((p) => ({ ...p, loginDate: e.target.value }))}
                            placeholder="2026-12-05"
                            className="w-full ds-input px-2 py-0.5 font-mono-code text-[11.5px]"
                          />
                        </div>
                        <div>
                          <label className="block text-[10.5px] text-[var(--ds-secondary)] mb-0.5">
                            license_key
                          </label>
                          <input
                            value={smokeInputs.licenseKey}
                            onChange={(e) => setSmokeInputs((p) => ({ ...p, licenseKey: e.target.value }))}
                            placeholder="DS-PRO-2026"
                            className="w-full ds-input px-2 py-0.5 font-mono-code text-[11.5px]"
                          />
                        </div>
                        <div>
                          <label className="block text-[10.5px] text-[var(--ds-secondary)] mb-0.5">
                            config_file
                          </label>
                          <input
                            value={smokeInputs.configPath}
                            onChange={(e) => setSmokeInputs((p) => ({ ...p, configPath: e.target.value }))}
                            placeholder="config\session.json"
                            className="w-full ds-input px-2 py-0.5 font-mono-code text-[11.5px]"
                          />
                        </div>
                      </div>
                      <table className="w-full text-left border-collapse text-[11.5px] font-mono-code">
                        <thead>
                          <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                            <th className="px-2.5 py-1 font-medium">Execution Stage</th>
                            <th className="px-2.5 py-1 font-medium">Gate VA</th>
                            <th className="px-2.5 py-1 font-medium">Outcome</th>
                            <th className="px-2.5 py-1 font-medium">Evidence</th>
                          </tr>
                        </thead>
                        <tbody>
                          {smokeReport.steps.map((st, sIdx) => (
                            <tr
                              key={sIdx}
                              onClick={() => {
                                if (st.va !== undefined && doc.vaToInsnIndex.has(st.va)) {
                                  onNavigateVa(st.va);
                                  onChangeRepresentation(Representation.Assembly);
                                }
                              }}
                              className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                            >
                              <td className="px-2.5 py-1 font-sans font-medium">{st.stage}</td>
                              <td className="px-2.5 py-1 text-[var(--ds-link)] whitespace-nowrap">
                                {st.va !== undefined ? `0x${formatVa(st.va, doc.arch)}` : '—'}
                              </td>
                              <td
                                className={`px-2.5 py-1 font-semibold whitespace-nowrap ${
                                  st.outcome === 'PASS' || st.outcome === 'BYPASSED'
                                    ? 'text-[var(--ds-good)]'
                                    : st.outcome === 'FAIL'
                                      ? 'text-[var(--ds-bad)]'
                                      : 'text-[var(--ds-link)]'
                                }`}
                              >
                                {st.outcome}
                              </td>
                              <td className="px-2.5 py-1 font-sans text-[var(--ds-secondary)]">{st.detail}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  );
                })()}

                <div className="space-y-2.5">
                  {doc.startupRequirements.map((req) => {
                    const candidate = prereqInputs[req.id] ?? req.exampleValidValue;
                    const check = validateStartupCandidate(req, candidate);
                    return (
                      <div
                        key={req.id}
                        className="p-3 rounded-[4px] bg-[var(--ds-panel)] border border-[var(--ds-line)] space-y-2"
                      >
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                          <div className="flex items-center gap-2">
                            <span className="font-semibold text-[13px]">{req.label}</span>
                            <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">
                              · {req.confidence} · {req.required ? 'Required' : 'Optional'}
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5">
                            {req.checkVa !== undefined && (
                              <button
                                type="button"
                                onClick={() => {
                                  onNavigateVa(req.checkVa!);
                                  onChangeRepresentation(Representation.Assembly);
                                }}
                                className="ds-btn px-2 py-0.5 text-[11px] font-mono-code text-[var(--ds-link)] whitespace-nowrap shrink-0"
                              >
                                Jump to 0x{formatVa(req.checkVa, doc.arch)}
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() =>
                                setPrereqInputs((prev) => ({
                                  ...prev,
                                  [req.id]: req.exampleValidValue,
                                }))
                              }
                              className="ds-btn px-2 py-0.5 text-[11px] whitespace-nowrap shrink-0"
                            >
                              Use Valid Example
                            </button>
                          </div>
                        </div>

                        <div className="text-[12px] text-[var(--ds-secondary)]">{req.plainExplanation}</div>
                        <div className="text-[11.5px] font-mono-code text-[var(--ds-faint)]">
                          Evidence: {req.evidenceSource} · Failure: {req.failureConsequence}
                        </div>

                        <div className="flex items-center gap-2 flex-wrap pt-1">
                          <input
                            value={candidate}
                            onChange={(e) =>
                              setPrereqInputs((prev) => ({
                                ...prev,
                                [req.id]: e.target.value,
                              }))
                            }
                            placeholder={req.expectedFormat}
                            className="w-64 ds-input px-2.5 py-1 text-[12px] font-mono-code"
                          />
                          <span
                            className={`text-[12px] font-medium ${
                              check.valid ? 'text-[var(--ds-good)]' : 'text-[var(--ds-bad)]'
                            }`}
                          >
                            {check.valid ? 'PASS' : 'REJECT'} — {check.reason}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {/* =================================================================
              CENTER-ONLY BOTTOM TOOL DRAWER (renderLowerTabs)
              Sits strictly inside the Center Viewport, never under Left/Right rails
              ================================================================= */}
          <div
            className={`shrink-0 ds-panel border-t flex flex-col overflow-hidden ${
              bottomDrawerOpen ? 'h-[192px]' : 'h-[28px]'
            }`}
          >
            {/* Drawer Header Strip */}
            <div className="h-[28px] shrink-0 px-2 ds-chrome border-b flex items-center justify-between gap-2">
              <div className="flex items-center gap-1 overflow-x-auto min-w-0">
                <button
                  type="button"
                  onClick={onToggleBottomDrawer}
                  title={bottomDrawerOpen ? 'Collapse bottom tool drawer' : 'Expand bottom tool drawer'}
                  className="w-5 h-5 rounded-[3px] grid place-items-center text-[var(--ds-secondary)] hover:bg-[var(--ds-bg2)] shrink-0"
                >
                  {bottomDrawerOpen ? (
                    <ChevronDown className="w-3.5 h-3.5" />
                  ) : (
                    <ChevronUp className="w-3.5 h-3.5" />
                  )}
                </button>

                {/* Core/Debug vs Analysis/Triage Mode Switch */}
                <div className="flex items-center gap-0.5 pr-1.5 mr-1 border-r border-[var(--ds-line)] shrink-0 text-[11px]">
                  <button
                    type="button"
                    onClick={() => {
                      onChangeDetailTab('Breakpoints');
                      if (!bottomDrawerOpen) onToggleBottomDrawer();
                    }}
                    className={`px-1.5 py-0.5 rounded-[3px] whitespace-nowrap ${
                      drawerGroup === 'core'
                        ? 'bg-[var(--ds-bg2)] text-[var(--ds-text)] font-medium'
                        : 'text-[var(--ds-secondary)] hover:text-[var(--ds-text)]'
                    }`}
                  >
                    Core / Debug
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      onChangeDetailTab('Triage');
                      if (!bottomDrawerOpen) onToggleBottomDrawer();
                    }}
                    className={`px-1.5 py-0.5 rounded-[3px] whitespace-nowrap ${
                      drawerGroup === 'analysis'
                        ? 'bg-[var(--ds-bg2)] text-[var(--ds-text)] font-medium'
                        : 'text-[var(--ds-secondary)] hover:text-[var(--ds-text)]'
                    }`}
                  >
                    Analysis / Triage
                  </button>
                </div>

                {/* Drawer Tabs */}
                {(drawerGroup === 'core' ? CORE_DRAWER_TABS : ANALYSIS_DRAWER_TABS).map((tab) => {
                  const active = detailTab === tab;
                  let countSuffix = '';
                  if (tab === 'Breakpoints') countSuffix = ` [${Object.keys(breakpoints).length}]`;
                  else if (tab === 'Patches') countSuffix = ` [${doc.patches.length}]`;
                  else if (tab === 'Imports') countSuffix = ` [${doc.imports.length}]`;
                  else if (tab === 'Threads') countSuffix = ` [${live.threads.length}]`;
                  else if (tab === 'Watch') countSuffix = ` [${live.watchExpressions.length}]`;
                  else if (tab === 'Triage') countSuffix = ` [${doc.triageStages.length}]`;
                  else if (tab === 'Xrefs') countSuffix = ` [${doc.xrefs.length}]`;
                  else if (tab === 'Modules') countSuffix = ` [${live.modules.length}]`;

                  return (
                    <button
                      key={tab}
                      type="button"
                      onClick={() => {
                        onChangeDetailTab(tab);
                        if (!bottomDrawerOpen) onToggleBottomDrawer();
                      }}
                      className={`px-2 py-0.5 text-[11.5px] relative whitespace-nowrap shrink-0 rounded-[3px] ${
                        active
                          ? 'bg-[var(--ds-panel)] text-[var(--ds-text)] font-medium'
                          : 'text-[var(--ds-secondary)] hover:text-[var(--ds-text)]'
                      }`}
                    >
                      {tab === 'Breakpoints' && activeBpCount > 0 ? '● ' : ''}
                      {tab}
                      <span className="font-mono-code text-[10.5px] text-[var(--ds-faint)]">{countSuffix}</span>
                    </button>
                  );
                })}
              </div>

              {/* Drawer Contextual Right Actions */}
              <div className="flex items-center gap-1.5 shrink-0">
                {detailTab === 'Breakpoints' && (
                  <button
                    type="button"
                    onClick={() =>
                      setInlinePrompt({
                        mode: 'addBp',
                        va: selectedInsn?.va ?? doc.entryPointVa,
                        value: `0x${(selectedInsn?.va ?? doc.entryPointVa).toString(16).toUpperCase()}`,
                      })
                    }
                    className="ds-btn px-2 py-0.5 text-[11px] whitespace-nowrap"
                  >
                    + Add breakpoint
                  </button>
                )}
                {detailTab === 'Patches' && (
                  <>
                    {doc.packer.verdict !== 'Packed' && (
                      <button
                        type="button"
                        onClick={onOpenRepackModal}
                        className="ds-btn-accent px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap shrink-0"
                      >
                        Repack &amp; Test{doc.patches.length > 0 ? ` (${doc.patches.length})` : ''}
                      </button>
                    )}
                    {doc.patches.length > 0 && (
                      <button
                        type="button"
                        onClick={onExportPatchedBinary}
                        className="ds-btn px-2 py-0.5 text-[11px] whitespace-nowrap shrink-0"
                      >
                        Save Unpacked PE
                      </button>
                    )}
                  </>
                )}
              </div>
            </div>

            {/* Drawer Body */}
            {bottomDrawerOpen && (
              <div className="flex-1 min-h-0 overflow-auto text-[11.5px]">
                {detailTab === 'Breakpoints' && (
                  <table className="w-full text-left border-collapse font-mono-code">
                    <thead>
                      <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                        <th className="px-2.5 py-1 font-medium">State</th>
                        <th className="px-2.5 py-1 font-medium">Address</th>
                        <th className="px-2.5 py-1 font-medium">Symbol / Instruction</th>
                        <th className="px-2.5 py-1 font-medium">Condition / HW</th>
                        <th className="px-2.5 py-1 font-medium">Hits</th>
                        <th className="px-2.5 py-1 font-medium text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(breakpoints).map(([hexKey, entry]) => {
                        const va = BigInt('0x' + hexKey);
                        const rowIdx = doc.vaToInsnIndex.get(va);
                        const ins = rowIdx !== undefined ? doc.instructions[rowIdx] : undefined;
                        const spec = bpVisualSpec(entry);
                        return (
                          <tr
                            key={hexKey}
                            onClick={() => onNavigateVa(va)}
                            className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                          >
                            <td className="px-2.5 py-1">
                              <span className={`px-1.5 py-0.5 rounded-[3px] border text-[10.5px] ${spec.badgeCls}`}>
                                {spec.glyph} {spec.shortLabel}
                              </span>
                            </td>
                            <td className="px-2.5 py-1 text-[var(--ds-link)]">
                              0x{formatVa(va, doc.arch)}
                            </td>
                            <td className="px-2.5 py-1 truncate">
                              {ins ? `${ins.mnemonic} ${ins.operandsText}` : 'Unmapped VA'}
                            </td>
                            <td className="px-2.5 py-1 text-[var(--ds-warn)]">
                              {entry.condition ?? entry.hwSlot ?? '—'}
                            </td>
                            <td className="px-2.5 py-1">{entry.hitCount}</td>
                            <td
                              onClick={(e) => e.stopPropagation()}
                              className="px-2.5 py-1 text-right space-x-1 whitespace-nowrap"
                            >
                              <button
                                type="button"
                                onClick={() =>
                                  onSetBreakpointState(
                                    va,
                                    entry.state === BreakpointState.Disabled
                                      ? BreakpointState.Armed
                                      : BreakpointState.Disabled
                                  )
                                }
                                className="ds-btn px-1.5 py-0.5 text-[10.5px]"
                              >
                                {entry.state === BreakpointState.Disabled ? 'Enable' : 'Disable'}
                              </button>
                              <button
                                type="button"
                                onClick={() => onSetBreakpointState(va, 'remove')}
                                className="ds-btn px-1.5 py-0.5 text-[10.5px] text-[var(--ds-bad)]"
                              >
                                Remove
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}

                {detailTab === 'Registers' && (
                  <div className="grid grid-cols-1 md:grid-cols-2 divide-x divide-[var(--ds-line)] h-full">
                    <div className="p-2 font-mono-code space-y-1 overflow-auto">
                      <div className="text-[10.5px] font-semibold text-[var(--ds-secondary)] pb-1">
                        Thread {live.tid} General Registers (Click value in Right Rail to edit)
                      </div>
                      {(
                        ['RAX', 'RBX', 'RCX', 'RDX', 'RSI', 'RDI', 'RBP', 'RSP', 'RIP', 'R8', 'R9'] as const
                      ).map((r) => (
                        <div key={r} className="flex justify-between px-1.5 py-0.5 hover:bg-[var(--ds-bg1)]">
                          <span className="text-[var(--ds-reg)]">{r}</span>
                          <span className="text-[var(--ds-text)]">
                            0x{formatVa(live.registers[r], doc.arch)}
                          </span>
                        </div>
                      ))}
                    </div>
                    <div className="p-2 font-mono-code space-y-1 overflow-auto">
                      <div className="text-[10.5px] font-semibold text-[var(--ds-secondary)] pb-1">
                        Stack Frame (RSP 0x{formatVa(live.registers.RSP, doc.arch)})
                      </div>
                      {[0, 8, 16, 24, 32, 40].map((disp) => {
                        const slotVa = live.registers.RSP + BigInt(disp);
                        const val =
                          disp === 0
                            ? live.callStack[0]?.returnVa ?? doc.entryPointVa
                            : disp === 8
                              ? live.registers.RCX
                              : disp === 16
                                ? live.registers.RDX
                                : 0n;
                        return (
                          <div key={disp} className="flex justify-between gap-2 px-1.5 py-0.5">
                            <span className="text-[var(--ds-faint)]">[rsp+0x{disp.toString(16).padStart(2, '0')}]</span>
                            <span className="text-[var(--ds-link)]">0x{formatVa(val, doc.arch)}</span>
                            <span className="text-[var(--ds-comment)] truncate">
                              {disp === 0 ? 'return addr' : resolvePointerHint(val) ?? `0x${slotVa.toString(16)}`}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {detailTab === 'Watch' && (
                  <div className="p-2 space-y-2">
                    <div className="flex items-center gap-1.5">
                      <input
                        value={newWatchExpr}
                        onChange={(e) => setNewWatchExpr(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' && newWatchExpr.trim()) {
                            onAddWatchExpression(newWatchExpr.trim());
                            setNewWatchExpr('');
                          }
                        }}
                        placeholder="Add watch expression (e.g. [RCX], RAX, [RSP+0x08])..."
                        className="flex-1 ds-input px-2 py-1 font-mono-code text-[11.5px]"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          if (newWatchExpr.trim()) {
                            onAddWatchExpression(newWatchExpr.trim());
                            setNewWatchExpr('');
                          }
                        }}
                        className="ds-btn-accent px-2.5 py-1 text-[11px]"
                      >
                        Add Watch
                      </button>
                    </div>
                    <table className="w-full text-left border-collapse font-mono-code">
                      <thead>
                        <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                          <th className="px-2 py-1 font-medium">Expression</th>
                          <th className="px-2 py-1 font-medium">Evaluated Value</th>
                          <th className="px-2 py-1 font-medium">Resolved Hint</th>
                        </tr>
                      </thead>
                      <tbody>
                        {live.watchExpressions.map((expr, i) => {
                          const upper = expr.toUpperCase();
                          const val =
                            upper.includes('RCX')
                              ? live.registers.RCX
                              : upper.includes('RDX')
                                ? live.registers.RDX
                                : live.registers.RAX;
                          return (
                            <tr key={i} className="border-b border-[var(--ds-line-soft)]">
                              <td className="px-2 py-1 text-[var(--ds-reg)]">{expr}</td>
                              <td className="px-2 py-1 text-[var(--ds-link)]">0x{formatVa(val, doc.arch)}</td>
                              <td className="px-2 py-1 text-[var(--ds-string)]">
                                {resolvePointerHint(val) ?? 'integer / scalar'}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}

                {detailTab === 'Threads' && (
                  <table className="w-full text-left border-collapse font-mono-code">
                    <thead>
                      <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                        <th className="px-2.5 py-1 font-medium">TID</th>
                        <th className="px-2.5 py-1 font-medium">Name</th>
                        <th className="px-2.5 py-1 font-medium">RIP</th>
                        <th className="px-2.5 py-1 font-medium">State</th>
                      </tr>
                    </thead>
                    <tbody>
                      {live.threads.map((th) => (
                        <tr
                          key={th.tid}
                          onClick={() => onNavigateVa(th.rip)}
                          className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                        >
                          <td className="px-2.5 py-1 font-semibold">
                            {th.tid === live.tid ? `> ${th.tid}` : th.tid}
                          </td>
                          <td className="px-2.5 py-1">{th.name}</td>
                          <td className="px-2.5 py-1 text-[var(--ds-link)]">0x{formatVa(th.rip, doc.arch)}</td>
                          <td className="px-2.5 py-1 text-[var(--ds-good)]">
                            {th.suspended ? 'Suspended' : live.paused ? 'Paused' : 'Running'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}

                {detailTab === 'Call Stack' && (
                  <table className="w-full text-left border-collapse font-mono-code">
                    <thead>
                      <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                        <th className="px-2.5 py-1 font-medium">#</th>
                        <th className="px-2.5 py-1 font-medium">Function</th>
                        <th className="px-2.5 py-1 font-medium">Instruction VA</th>
                        <th className="px-2.5 py-1 font-medium">Return Address</th>
                      </tr>
                    </thead>
                    <tbody>
                      {live.callStack.map((fr) => (
                        <tr
                          key={fr.frame}
                          onClick={() => onNavigateVa(fr.va)}
                          className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                        >
                          <td className="px-2.5 py-1 text-[var(--ds-secondary)]">{fr.frame}</td>
                          <td className="px-2.5 py-1 font-semibold">{fr.funcName}</td>
                          <td className="px-2.5 py-1 text-[var(--ds-link)]">0x{formatVa(fr.va, doc.arch)}</td>
                          <td className="px-2.5 py-1 text-[var(--ds-secondary)]">
                            0x{formatVa(fr.returnVa, doc.arch)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}

                {detailTab === 'Patches' && (
                  <div className="p-2 space-y-2">
                    <div className="flex items-center justify-between text-[11px]">
                      <div className="flex items-center gap-2">
                        {doc.patchSets.map((ps) => (
                          <label key={ps.id} className="flex items-center gap-1 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={ps.enabled}
                              onChange={() => onTogglePatchSet(ps.id)}
                              className="accent-[var(--ds-accent)]"
                            />
                            <span className="font-medium">{ps.name}</span>
                          </label>
                        ))}
                      </div>
                      <span className="text-[var(--ds-secondary)] font-mono-code">
                        {doc.patches.length} byte modification(s)
                      </span>
                    </div>
                    {doc.patches.length === 0 ? (
                      <div className="text-[var(--ds-secondary)] py-2">
                        No byte patches recorded. Right-click any instruction to NOP or invert a conditional branch, or edit bytes in Hex view.
                      </div>
                    ) : (
                      <table className="w-full text-left border-collapse font-mono-code">
                        <thead>
                          <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                            <th className="px-2 py-1 font-medium">VA</th>
                            <th className="px-2 py-1 font-medium">Original → Patched</th>
                            <th className="px-2 py-1 font-medium">Note</th>
                            <th className="px-2 py-1 font-medium text-right">Action</th>
                          </tr>
                        </thead>
                        <tbody>
                          {doc.patches.map((p) => (
                            <tr key={p.id} className="border-b border-[var(--ds-line-soft)]">
                              <td
                                onClick={() => onNavigateVa(p.va)}
                                className="px-2 py-1 text-[var(--ds-link)] cursor-pointer"
                              >
                                0x{formatVa(p.va, doc.arch)}
                              </td>
                              <td className="px-2 py-1">
                                0x{p.originalByte.toString(16).toUpperCase().padStart(2, '0')} →{' '}
                                <span className="text-[var(--ds-bad)] font-semibold">
                                  0x{p.patchedByte.toString(16).toUpperCase().padStart(2, '0')}
                                </span>
                              </td>
                              <td className="px-2 py-1 text-[var(--ds-secondary)]">{p.note}</td>
                              <td className="px-2 py-1 text-right">
                                <button
                                  type="button"
                                  onClick={() => onRevertPatch(p.id)}
                                  className="ds-btn px-1.5 py-0.5 text-[10.5px]"
                                >
                                  Revert
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}

                {detailTab === 'Imports' && (
                  <table className="w-full text-left border-collapse font-mono-code">
                    <thead>
                      <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                        <th className="px-2.5 py-1 font-medium">Module</th>
                        <th className="px-2.5 py-1 font-medium">Function</th>
                        <th className="px-2.5 py-1 font-medium">IAT VA</th>
                        <th className="px-2.5 py-1 font-medium">Behavior Role</th>
                      </tr>
                    </thead>
                    <tbody>
                      {doc.imports.map((im, i) => (
                        <tr
                          key={i}
                          onClick={() => {
                            const thunk = doc.instructions.find((ins) =>
                              ins.autoComment?.includes(im.name)
                            );
                            if (thunk) onNavigateVa(thunk.va);
                          }}
                          className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                        >
                          <td className="px-2.5 py-1 text-[var(--ds-secondary)]">{im.dll}</td>
                          <td className="px-2.5 py-1 text-[var(--ds-call)] font-semibold">{im.name}</td>
                          <td className="px-2.5 py-1 text-[var(--ds-link)]">
                            0x{formatVa(im.iatVa, doc.arch)}
                          </td>
                          <td className="px-2.5 py-1 font-sans text-[var(--ds-secondary)]">{im.summary}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}

                {detailTab === 'Notes' && (
                  <div className="p-2 h-full flex flex-col">
                    <textarea
                      value={doc.notes}
                      onChange={(e) => onUpdateNotes(e.target.value)}
                      placeholder="Analyst investigation notes (automatically preserved across static unpacking)..."
                      className="flex-1 w-full ds-input p-2 font-mono-code text-[11.5px] resize-none"
                    />
                  </div>
                )}

                {detailTab === 'Hotkeys' && (
                  <div className="p-2.5 grid grid-cols-2 md:grid-cols-3 gap-2 font-mono-code text-[11px]">
                    <div><span className="text-[var(--ds-link)]">F5</span> — Continue / Pause</div>
                    <div><span className="text-[var(--ds-link)]">F9 / B</span> — Toggle Breakpoint</div>
                    <div><span className="text-[var(--ds-link)]">F10</span> — Step Over</div>
                    <div><span className="text-[var(--ds-link)]">F11</span> — Step Into</div>
                    <div><span className="text-[var(--ds-link)]">Shift+F11</span> — Step Out</div>
                    <div><span className="text-[var(--ds-link)]">Ctrl+K</span> — Command Search</div>
                  </div>
                )}

                {detailTab === 'Triage' && (
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                        <th className="px-2.5 py-1 font-medium">Stage</th>
                        <th className="px-2.5 py-1 font-medium">Status</th>
                        <th className="px-2.5 py-1 font-medium">Detail</th>
                        <th className="px-2.5 py-1 font-medium">VA</th>
                      </tr>
                    </thead>
                    <tbody>
                      {doc.triageStages.map((s, idx) => (
                        <tr
                          key={idx}
                          onClick={() => s.va !== undefined && onNavigateVa(s.va)}
                          className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                        >
                          <td className="px-2.5 py-1 font-medium whitespace-nowrap">{s.stage}</td>
                          <td className="px-2.5 py-1 font-mono-code text-[var(--ds-good)]">{s.status}</td>
                          <td className="px-2.5 py-1 text-[var(--ds-secondary)]">{s.detail}</td>
                          <td className="px-2.5 py-1 font-mono-code text-[var(--ds-link)]">
                            {s.va !== undefined ? `0x${s.va.toString(16).toUpperCase()}` : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}

                {detailTab === 'Xrefs' && (
                  <table className="w-full text-left border-collapse font-mono-code">
                    <thead>
                      <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                        <th className="px-2.5 py-1 font-medium">From VA</th>
                        <th className="px-2.5 py-1 font-medium">To VA</th>
                        <th className="px-2.5 py-1 font-medium">Kind</th>
                        <th className="px-2.5 py-1 font-medium">Caller Function</th>
                      </tr>
                    </thead>
                    <tbody>
                      {doc.xrefs.map((x, idx) => (
                        <tr
                          key={idx}
                          onClick={() => onNavigateVa(x.fromVa)}
                          className="border-b border-[var(--ds-line-soft)] hover:bg-[var(--ds-bg1)] cursor-pointer"
                        >
                          <td className="px-2.5 py-1 text-[var(--ds-link)]">
                            0x{formatVa(x.fromVa, doc.arch)}
                          </td>
                          <td className="px-2.5 py-1 text-[var(--ds-jump)]">
                            0x{formatVa(x.toVa, doc.arch)}
                          </td>
                          <td className="px-2.5 py-1">{x.kind} ({x.mnemonic})</td>
                          <td className="px-2.5 py-1 text-[var(--ds-secondary)]">{x.fromFunctionName}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}

                {detailTab === 'Modules' && (
                  <table className="w-full text-left border-collapse font-mono-code">
                    <thead>
                      <tr className="ds-table-header border-b text-[10.5px] text-[var(--ds-secondary)]">
                        <th className="px-2.5 py-1 font-medium">Module</th>
                        <th className="px-2.5 py-1 font-medium">Base VA</th>
                        <th className="px-2.5 py-1 font-medium">Size</th>
                        <th className="px-2.5 py-1 font-medium">Path</th>
                      </tr>
                    </thead>
                    <tbody>
                      {live.modules.map((m) => (
                        <tr key={m.name} className="border-b border-[var(--ds-line-soft)]">
                          <td className="px-2.5 py-1 font-semibold">{m.name}</td>
                          <td className="px-2.5 py-1 text-[var(--ds-link)]">0x{formatVa(m.base, doc.arch)}</td>
                          <td className="px-2.5 py-1">0x{m.size.toString(16).toUpperCase()}</td>
                          <td className="px-2.5 py-1 text-[var(--ds-secondary)]">{m.path}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}

                {detailTab === 'Debug Output' && (
                  <div className="p-2 font-mono-code space-y-1">
                    {live.debugOutput.map((ln, idx) => (
                      <div key={idx} className="text-[var(--ds-secondary)]">
                        {ln}
                      </div>
                    ))}
                  </div>
                )}

                {detailTab === 'Address Inspector' && selectedInsn && (
                  <div className="p-2.5 grid grid-cols-2 md:grid-cols-4 gap-2 font-mono-code">
                    <div>
                      <div className="text-[10.5px] text-[var(--ds-secondary)]">Virtual Address</div>
                      <div className="text-[var(--ds-link)]">0x{formatVa(selectedInsn.va, doc.arch)}</div>
                    </div>
                    <div>
                      <div className="text-[10.5px] text-[var(--ds-secondary)]">RVA</div>
                      <div>0x{(selectedInsn.va - doc.imageBase).toString(16).toUpperCase()}</div>
                    </div>
                    <div>
                      <div className="text-[10.5px] text-[var(--ds-secondary)]">Raw File Offset</div>
                      <div>
                        {vaToFileOffset(doc.sections, selectedInsn.va) !== null
                          ? `+0x${vaToFileOffset(doc.sections, selectedInsn.va)!.toString(16).toUpperCase()}`
                          : 'Unmapped'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10.5px] text-[var(--ds-secondary)]">Section</div>
                      <div>{selectedInsn.sectionName}</div>
                    </div>
                  </div>
                )}

                {detailTab === 'Algorithms' && (
                  <div className="p-2.5 space-y-1 text-[var(--ds-secondary)]">
                    <div>
                      • Entropy & constant scan across {doc.sections.length} mapped sections: highest entropy{' '}
                      <span className="font-mono-code text-[var(--ds-text)]">
                        {Math.max(...doc.sections.map((s) => s.entropy)).toFixed(2)} bits/B
                      </span>
                      .
                    </div>
                    <div>
                      • Crypto / Hash IV check:{' '}
                      {doc.instructions.some((i) => i.operandsText.includes('67452301'))
                        ? 'Matched 0x67452301 (MD5/SHA-1 state constant).'
                        : 'No standard symmetric/hash IV constants in .text.'}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        {/* -------------------------------------------------------------------
            RIGHT RAIL: Registers-First + Selected Instruction + Decision Evidence
            Matches BinaryViewTab::renderEvidenceInspector (268px or 26px collapsed)
            ------------------------------------------------------------------- */}
        {rightRailOpen ? (
          <aside className="w-[268px] shrink-0 ds-panel border-l flex flex-col min-h-0 overflow-y-auto text-[11.5px]">
            {/* 1. REGISTERS PANEL */}
            <div className="border-b border-[var(--ds-line)]">
              <div className="h-[28px] px-2.5 ds-table-header border-b flex items-center justify-between">
                <div className="flex items-center gap-1.5">
                  <span className="font-semibold text-[12px]">Registers</span>
                  <span className="font-mono-code text-[10.5px] text-[var(--ds-secondary)]">
                    {live.attached ? `tid 0x${live.tid.toString(16).toUpperCase()} / ${doc.arch}` : `FILE / ${doc.arch}`}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={onToggleRightRail}
                  title="Collapse Registers & Evidence rail"
                  className="w-5 h-5 rounded-[3px] grid place-items-center text-[var(--ds-secondary)] hover:bg-[var(--ds-bg2)] hover:text-[var(--ds-text)]"
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>

              {/* CPU Flags Bar (ZF PF CF SF OF DF) */}
              <div className="px-2.5 py-1.5 border-b border-[var(--ds-line-soft)] flex items-center justify-between font-mono-code text-[10.5px]">
                {(['ZF', 'PF', 'CF', 'SF', 'OF', 'DF'] as const).map((fl) => {
                  const v = Number(live.registers[fl] ?? 0);
                  return (
                    <button
                      key={fl}
                      type="button"
                      title={`Toggle ${fl} flag`}
                      onClick={() => onUpdateRegister(fl, v === 1 ? 0 : 1)}
                      className={`px-1.5 py-0.5 rounded-[3px] border ${
                        v === 1
                          ? 'border-[var(--ds-warn)]/50 bg-[var(--ds-warn-soft)] text-[var(--ds-warn)] font-bold'
                          : 'border-[var(--ds-line-soft)] text-[var(--ds-secondary)] hover:text-[var(--ds-text)]'
                      }`}
                    >
                      {fl}:{v}
                    </button>
                  );
                })}
              </div>

              {/* GENERAL PURPOSE REGISTERS */}
              <div className="px-2.5 py-1 text-[10px] font-semibold text-[var(--ds-faint)] tracking-wider">
                GENERAL PURPOSE
              </div>
              <div className="px-2 pb-1.5 font-mono-code text-[11px] space-y-0.5">
                {(['RAX', 'RBX', 'RCX', 'RDX', 'RSI', 'RDI', 'R8', 'R9'] as const).map((reg) => {
                  const val = live.registers[reg];
                  const isChanged = live.changedRegs.includes(reg);
                  const hint = resolvePointerHint(val);
                  return (
                    <div
                      key={reg}
                      onDoubleClick={() => {
                        setEditingReg(reg);
                        setRegHexDraft(`0x${val.toString(16).toUpperCase()}`);
                      }}
                      className="px-1 py-0.5 rounded-[3px] hover:bg-[var(--ds-bg1)] flex items-center justify-between gap-1.5"
                    >
                      <span className="w-8 shrink-0 text-[var(--ds-reg)] lowercase">{reg}</span>
                      {editingReg === reg ? (
                        <input
                          autoFocus
                          value={regHexDraft}
                          onChange={(e) => setRegHexDraft(e.target.value)}
                          onBlur={() => setEditingReg(null)}
                          onKeyDown={(e) => {
                            if (e.key === 'Escape') setEditingReg(null);
                            if (e.key === 'Enter') {
                              const clean = regHexDraft.trim().replace(/^0x/i, '');
                              if (/^[0-9a-fA-F]+$/.test(clean)) {
                                onUpdateRegister(reg, BigInt('0x' + clean));
                              }
                              setEditingReg(null);
                            }
                          }}
                          className="flex-1 min-w-0 ds-input px-1 py-0 text-[11px]"
                        />
                      ) : (
                        <>
                          <button
                            type="button"
                            title="Click to edit register hex value"
                            onClick={() => {
                              setEditingReg(reg);
                              setRegHexDraft(`0x${val.toString(16).toUpperCase()}`);
                            }}
                            className={`truncate text-left ${
                              isChanged ? 'text-[var(--ds-warn)] font-semibold' : 'text-[var(--ds-text)]'
                            }`}
                          >
                            {formatVa(val, doc.arch)}
                          </button>
                          {hint && (
                            <span className="truncate text-[10px] text-[var(--ds-string)] max-w-[78px]">
                              {hint}
                            </span>
                          )}
                        </>
                      )}
                    </div>
                  );
                })}
              </div>

              {/* FRAME REGISTERS */}
              <div className="px-2.5 py-1 border-t border-[var(--ds-line-soft)] text-[10px] font-semibold text-[var(--ds-faint)] tracking-wider">
                FRAME
              </div>
              <div className="px-2 pb-2 font-mono-code text-[11px] space-y-0.5">
                {(['RBP', 'RSP', 'RIP'] as const).map((reg) => (
                  <div
                    key={reg}
                    onClick={() => onNavigateVa(live.registers[reg])}
                    className="px-1 py-0.5 rounded-[3px] hover:bg-[var(--ds-bg1)] flex items-center justify-between cursor-pointer"
                  >
                    <span className="w-8 text-[var(--ds-reg)] lowercase">{reg}</span>
                    <span
                      className={
                        reg === 'RIP' ? 'text-[var(--ds-good)] font-semibold' : 'text-[var(--ds-link)]'
                      }
                    >
                      {formatVa(live.registers[reg], doc.arch)}
                    </span>
                  </div>
                ))}
                <button
                  type="button"
                  onClick={() => {
                    onChangeDetailTab('Registers');
                    if (!bottomDrawerOpen) onToggleBottomDrawer();
                  }}
                  className="w-full mt-1 ds-btn py-1 text-[11px] font-sans text-center"
                >
                  Open register & stack editor
                </button>
              </div>
            </div>

            {/* 2. SELECTED INSTRUCTION & DECISION EVIDENCE */}
            {selectedInsn && (
              <div className="p-2.5 border-b border-[var(--ds-line)] space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-[12px]">Selected instruction</span>
                  <span className="font-mono-code text-[10.5px] text-[var(--ds-secondary)]">
                    {space}
                  </span>
                </div>

                <div className="p-2 rounded-[4px] bg-[var(--ds-code)] border border-[var(--ds-line-soft)] font-mono-code space-y-0.5">
                  <div className="text-[10.5px] text-[var(--ds-link)]">
                    0x{formatVa(selectedInsn.va, doc.arch)} · {selectedInsn.bytesHex}
                  </div>
                  <div className="text-[12px] font-semibold">
                    <span className={mnemonicColorClass(selectedInsn.category)}>
                      {selectedInsn.mnemonic}
                    </span>{' '}
                    <span>{selectedInsn.operandsText}</span>
                  </div>
                </div>

                <div className="text-[11.5px] text-[var(--ds-secondary)] leading-snug">
                  {selectedInsn.explanation}
                </div>

                <button
                  type="button"
                  onClick={() => onAskCortexInstruction(selectedInsn)}
                  className="w-full ds-btn py-1 text-[11px] text-[var(--ds-link)]"
                >
                  Ask Cortex about this instruction
                </button>

                {/* Decision Evidence */}
                {decisionEv && (
                  <div className="p-2 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)] space-y-1">
                    <div className="text-[10.5px] font-semibold text-[var(--ds-secondary)]">
                      Decision evidence
                    </div>
                    <div
                      className={`font-semibold text-[11.5px] ${
                        !decisionEv.known
                          ? 'text-[var(--ds-secondary)]'
                          : decisionEv.taken
                            ? 'text-[var(--ds-good)]'
                            : 'text-[var(--ds-warn)]'
                      }`}
                    >
                      {decisionEv.summary}
                    </div>
                    <div className="font-mono-code text-[10.5px] text-[var(--ds-text)]">
                      {decisionEv.equation}
                    </div>
                    {selectedInsn.branchTargetVa !== undefined && (
                      <div className="flex gap-1 pt-1">
                        <button
                          type="button"
                          onClick={() => onNavigateVa(selectedInsn.branchTargetVa!)}
                          className="flex-1 ds-btn py-0.5 text-[10.5px] text-[var(--ds-jump)]"
                        >
                          Follow destination
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            onNavigateVa(selectedInsn.va + BigInt(selectedInsn.size))
                          }
                          className="flex-1 ds-btn py-0.5 text-[10.5px]"
                        >
                          Fallthrough
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* 3. COLLAPSIBLE DETAILS (Job Context, Unpack Lineage & Startup Requirements) */}
            <div className="p-2.5 space-y-2">
              <button
                type="button"
                onClick={() => setRightDetailsOpen((v) => !v)}
                className="w-full flex items-center justify-between font-semibold text-[12px]"
              >
                <span>Details & Job Context</span>
                {rightDetailsOpen ? (
                  <ChevronUp className="w-3.5 h-3.5 text-[var(--ds-secondary)]" />
                ) : (
                  <ChevronDown className="w-3.5 h-3.5 text-[var(--ds-secondary)]" />
                )}
              </button>

              {rightDetailsOpen && (
                <div className="space-y-2 text-[11.5px]">
                  {currentFunc && (
                    <div className="p-2 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)] space-y-1">
                      <div className="font-semibold text-[var(--ds-text)]">
                        Win64 ABI Guide ({resolveFunctionDisplay(currentFunc).name})
                      </div>
                      {currentFunc.abiNotes.map((note, idx) => (
                        <div key={idx} className="text-[11px] text-[var(--ds-secondary)]">
                          • {note}
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="p-2 rounded-[4px] bg-[var(--ds-bg1)] border border-[var(--ds-line-soft)] space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold">Startup Prerequisites</span>
                      <span className="font-mono-code text-[10.5px] text-[var(--ds-warn)]">
                        {doc.startupRequirements.length}
                      </span>
                    </div>
                    {doc.startupRequirements.slice(0, 3).map((r) => (
                      <div key={r.id} className="text-[11px] text-[var(--ds-secondary)]">
                        • <span className="text-[var(--ds-text)] font-medium">{r.label}</span>:{' '}
                        {r.exampleValidValue}
                      </div>
                    ))}
                    <button
                      type="button"
                      onClick={() => onChangeRepresentation(Representation.Prerequisites)}
                      className="w-full ds-btn-accent py-1 text-[11px] font-medium"
                    >
                      Validate Login / Date Inputs
                    </button>
                  </div>
                </div>
              )}
            </div>
          </aside>
        ) : (
          <button
            type="button"
            onClick={onToggleRightRail}
            title="Expand Registers & Evidence Rail"
            className="w-[26px] shrink-0 ds-panel border-l flex flex-col items-center py-2 gap-2 text-[11px] text-[var(--ds-secondary)] hover:text-[var(--ds-text)]"
          >
            <ChevronLeft className="w-3.5 h-3.5" />
            <span className="ds-writing-vertical tracking-wide">Registers / evidence</span>
          </button>
        )}
      </div>
    </div>
  );
};
