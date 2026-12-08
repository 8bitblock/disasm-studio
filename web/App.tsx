import React, {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { InstructionInspectorRail } from './components/InstructionInspectorRail';
import { PatchCmdExportModal } from './components/PatchCmdExportModal';
import {
  ArchitectureDiagnosticsWorkspace,
  PseudocodeWorkspace,
  SectionsAndImportsWorkspace,
  VirtualizedHexWorkspace,
} from './components/SecondaryWorkspaces';
import { VirtualizedDisassemblyView } from './components/VirtualizedDisassemblyView';
import { VirtualizedNavigatorSidebar } from './components/VirtualizedNavigatorSidebar';
import { DEFAULT_PATCH_CMD_OPTIONS } from './engine/patchCmdExport';
import { VirtualDisassemblyTopology } from './engine/virtualTopology';
import { formatHexVa } from './engine/x86Decoder';
import type {
  DecodedCodePage,
  DecodedInstructionRow,
  DecompiledFunctionResult,
  ExportedPatchCmdBundle,
  FunctionBoundarySpan,
  HexSliceResult,
  ParsedBinarySummary,
  PatchCmdExportOptions,
  RowDensity,
  SamplePresetId,
  SearchMatch,
  StackFrameAnalysisResult,
  StackFrameSlot,
  WorkerTelemetry,
  WorkspaceTab,
} from './types';
import { BinaryWorkerClient } from './worker/workerClient';

const MAX_LRU_PAGES = 32;

export const App: React.FC = () => {
  const [darkMode, setDarkMode] = useState(true);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('disassembly');
  const [density, setDensity] = useState<RowDensity>('compact');
  const [selectedPreset, setSelectedPreset] =
    useState<SamplePresetId>('session_portal');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [summary, setSummary] = useState<ParsedBinarySummary | null>(null);
  const [topologyVersion, setTopologyVersion] = useState(0);
  const [firstVirtualRow, setFirstVirtualRow] = useState(0);
  const [renderedDomRows, setRenderedDomRows] = useState(0);
  const [selectedInstruction, setSelectedInstruction] =
    useState<DecodedInstructionRow | null>(null);

  const [breakpoints, setBreakpoints] = useState<Set<number>>(() => new Set());
  const [navHistory, setNavHistory] = useState<number[]>([]);
  const [navHistoryIdx, setNavHistoryIdx] = useState(-1);

  const [decompiled, setDecompiled] =
    useState<DecompiledFunctionResult | null>(null);
  const [stackFrame, setStackFrame] =
    useState<StackFrameAnalysisResult | null>(null);
  const [stackOverlayOpen, setStackOverlayOpen] = useState(false);
  const [activeStackSlotId, setActiveStackSlotId] = useState<string | null>(
    null
  );
  const [activeBoundaryKey, setActiveBoundaryKey] = useState<string | null>(
    null
  );
  const [hexSlice, setHexSlice] = useState<HexSliceResult | null>(null);
  const [patchExportOptions, setPatchExportOptions] =
    useState<PatchCmdExportOptions>(DEFAULT_PATCH_CMD_OPTIONS);
  const [exportedPatchBundle, setExportedPatchBundle] =
    useState<ExportedPatchCmdBundle | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [searchMatches, setSearchMatches] = useState<SearchMatch[]>([]);
  const [searchOpen, setSearchOpen] = useState(false);

  const [workerBusy, setWorkerBusy] = useState(true);
  const [workerStage, setWorkerStage] = useState('Initializing Web Worker');
  const [workerProgress, setWorkerProgress] = useState(0);
  const [lastPageDecodeMs, setLastPageDecodeMs] = useState(0);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const topologyRef = useRef<VirtualDisassemblyTopology>(
    new VirtualDisassemblyTopology([], MAX_LRU_PAGES)
  );
  const workerRef = useRef<BinaryWorkerClient | null>(null);
  const firstRowRef = useRef(0);
  firstRowRef.current = firstVirtualRow;
  const pendingJumpVaRef = useRef<number | null>(null);
  const selectedVaRef = useRef<number | null>(null);
  selectedVaRef.current = selectedInstruction?.va ?? null;
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Sync dark mode class cleanly on <html> and <body>
  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
      document.body.className =
        'bg-[#0b0e14] text-slate-100 antialiased overflow-hidden';
    } else {
      root.classList.remove('dark');
      document.body.className =
        'bg-slate-100 text-slate-900 antialiased overflow-hidden';
    }
  }, [darkMode]);

  // Boot dedicated Web Worker once on mount
  useEffect(() => {
    const client = new BinaryWorkerClient({
      onProgress: (stage, percent) => {
        setWorkerBusy(percent < 100);
        setWorkerStage(stage);
        setWorkerProgress(percent);
      },
      onBinaryLoaded: (loadedSummary, initialPages) => {
        const topo = new VirtualDisassemblyTopology(
          loadedSummary.pages,
          MAX_LRU_PAGES
        );
        let latestDecodeMs = 0;
        let firstDecodedRow: DecodedInstructionRow | null = null;

        for (const page of initialPages) {
          topo.ingestDecodedPage(page, -1);
          latestDecodeMs = page.decodeDurationMs;
          if (!firstDecodedRow && page.rows.length > 0) {
            firstDecodedRow =
              page.rows.find((r) => r.va === loadedSummary.entryPointVa) ??
              page.rows[0];
          }
        }

        topologyRef.current = topo;
        setSummary(loadedSummary);
        setLastPageDecodeMs(latestDecodeMs);
        setWorkerBusy(false);
        setWorkerStage('Ready');
        setWorkerProgress(100);
        setErrorBanner(null);
        setHexSlice(null);
        setExportedPatchBundle(null);
        setActiveStackSlotId(null);
        setActiveBoundaryKey(null);
        setSearchMatches([]);
        setSearchOpen(false);

        const entryLoc = topo.locateAddress(loadedSummary.entryPointVa);
        const startRow = entryLoc ? entryLoc.virtualRow : 0;
        setFirstVirtualRow(startRow);
        setSelectedInstruction(firstDecodedRow);
        setNavHistory([loadedSummary.entryPointVa]);
        setNavHistoryIdx(0);
        setTopologyVersion((v) => v + 1);

        // Pre-lift entry function Pseudo-C and analyze entry Stack Frame in background worker
        client.decompileFunction(loadedSummary.entryPointVa);
        client.analyzeStackFrame(
          firstDecodedRow?.va ?? loadedSummary.entryPointVa
        );
      },
      onPagesDecoded: (pages: DecodedCodePage[]) => {
        const topo = topologyRef.current;
        const currentLoc = topo.locateVirtualRow(firstRowRef.current);
        const anchorPage = currentLoc ? currentLoc.pageIndex : -1;

        let rowShift = 0;
        let decodeMs = 0;
        for (const p of pages) {
          rowShift += topo.ingestDecodedPage(p, anchorPage);
          decodeMs = p.decodeDurationMs;
        }
        if (decodeMs > 0) setLastPageDecodeMs(decodeMs);

        if (pendingJumpVaRef.current !== null) {
          const targetVa = pendingJumpVaRef.current;
          const loc = topo.locateAddress(targetVa);
          if (loc && loc.exact) {
            pendingJumpVaRef.current = null;
            setFirstVirtualRow(loc.virtualRow);
            const cachedPage = topo.getCachedPage(loc.pageIndex);
            const exactRow = cachedPage?.rows.find((r) => r.va === targetVa);
            if (exactRow) setSelectedInstruction(exactRow);
          } else if (loc) {
            setFirstVirtualRow(loc.virtualRow);
          }
        } else if (rowShift !== 0) {
          setFirstVirtualRow((prev) => Math.max(0, prev + rowShift));
        }

        setTopologyVersion((v) => v + 1);
      },
      onFunctionDecompiled: (result) => {
        setDecompiled(result);
      },
      onStackFrameAnalyzed: (result) => {
        setStackFrame((prev) => {
          if (prev?.functionVa !== result?.functionVa) {
            setActiveStackSlotId(null);
            setActiveBoundaryKey(null);
          }
          return result;
        });
      },
      onHexSlice: (slice) => {
        setHexSlice(slice);
      },
      onSearchResults: (matches) => {
        setSearchMatches(matches);
        setSearchOpen(true);
      },
      onPatchApplied: (patchCount, affectedPages) => {
        const topo = topologyRef.current;
        for (const p of affectedPages) {
          topo.ingestDecodedPage(p, -1);
        }
        setSummary((prev) => (prev ? { ...prev, patchCount } : prev));
        setSelectedInstruction((prev) => {
          if (!prev) return null;
          for (const p of affectedPages) {
            const hit = p.rows.find((r) => r.va === prev.va);
            if (hit) return hit;
          }
          return prev;
        });
        setHexSlice(null);
        setTopologyVersion((v) => v + 1);
        if (selectedVaRef.current !== null) {
          client.analyzeStackFrame(selectedVaRef.current);
        }
      },
      onPatchCmdExported: (bundle) => {
        setExportedPatchBundle(bundle);
      },
      onError: (message) => {
        setWorkerBusy(false);
        setErrorBanner(message);
      },
    });

    workerRef.current = client;
    client.loadPreset('session_portal');

    return () => {
      client.dispose();
      workerRef.current = null;
    };
  }, []);

  const handleLoadPreset = useCallback((preset: SamplePresetId) => {
    setSelectedPreset(preset);
    setWorkerBusy(true);
    setWorkerStage('Dispatching binary job to Web Worker');
    setWorkerProgress(5);
    setErrorBanner(null);
    workerRef.current?.loadPreset(preset);
  }, []);

  const handleFileUpload = useCallback(
    async (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      e.target.value = '';
      if (!file) return;
      try {
        setWorkerBusy(true);
        setWorkerStage(`Reading ${file.name}`);
        setWorkerProgress(5);
        setErrorBanner(null);
        const buffer = await file.arrayBuffer();
        workerRef.current?.loadArrayBuffer(file.name, buffer);
      } catch (err) {
        setWorkerBusy(false);
        setErrorBanner(
          err instanceof Error ? err.message : 'Failed to read binary file.'
        );
      }
    },
    []
  );

  const jumpToVa = useCallback(
    (targetVa: number, recordHistory = true, switchToDisasm = true) => {
      const topo = topologyRef.current;
      const loc = topo.locateAddress(targetVa);
      if (switchToDisasm) {
        setActiveTab('disassembly');
      }
      setMobileNavOpen(false);

      if (!loc) {
        // Might be a data-section VA (e.g. .rdata string) — open Hex View if outside executable CodePages
        if (summary) {
          const rva = targetVa - summary.imageBase;
          if (rva >= 0 && rva < summary.fileSize) {
            setActiveTab('hex');
            workerRef.current?.requestHexSlice(
              Math.floor(rva / 2048) * 2048,
              4096
            );
          }
        }
        return;
      }

      const pageDesc = topo.getPageDescriptor(loc.pageIndex);
      if (
        pageDesc &&
        (targetVa < pageDesc.startVa ||
          targetVa >= pageDesc.startVa + pageDesc.byteLength)
      ) {
        // Target VA lies in non-executable section (e.g. .rdata string literal): jump Hex View to its offset
        if (summary) {
          const sec = summary.sections.find(
            (s) =>
              targetVa >= s.virtualAddress &&
              targetVa < s.virtualAddress + Math.max(s.virtualSize, s.rawSize)
          );
          if (sec && !sec.executable) {
            const fileOff = sec.rawOffset + (targetVa - sec.virtualAddress);
            setActiveTab('hex');
            workerRef.current?.requestHexSlice(
              Math.max(0, Math.floor(fileOff / 2048) * 2048),
              4096
            );
            return;
          }
        }
      }

      if (!loc.exact) {
        pendingJumpVaRef.current = targetVa;
        workerRef.current?.requestPages([loc.pageIndex]);
      } else {
        pendingJumpVaRef.current = null;
        const cached = topo.getCachedPage(loc.pageIndex);
        const exactRow = cached?.rows.find((r) => r.va === targetVa);
        if (exactRow) setSelectedInstruction(exactRow);
      }

      setFirstVirtualRow(loc.virtualRow);

      if (recordHistory) {
        setNavHistory((prev) => {
          const base = prev.slice(0, navHistoryIdx + 1);
          if (base[base.length - 1] === targetVa) return base;
          const next = [...base, targetVa];
          setNavHistoryIdx(next.length - 1);
          return next;
        });
      }
    },
    [navHistoryIdx, summary]
  );

  const handleHistoryBack = () => {
    if (navHistoryIdx > 0) {
      const nextIdx = navHistoryIdx - 1;
      setNavHistoryIdx(nextIdx);
      jumpToVa(navHistory[nextIdx], false, true);
    }
  };

  const handleHistoryForward = () => {
    if (navHistoryIdx + 1 < navHistory.length) {
      const nextIdx = navHistoryIdx + 1;
      setNavHistoryIdx(nextIdx);
      jumpToVa(navHistory[nextIdx], false, true);
    }
  };

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q) return;

    // Direct Go-To-Address when input is an explicit hex VA (e.g. 0x142000000 or 140001060h)
    const hexMatch =
      /^0x([0-9a-fA-F]{1,16})$/i.exec(q) ??
      /^([0-9a-fA-F]{7,16})h?$/i.exec(q);
    if (hexMatch) {
      const parsedVa = Number.parseInt(hexMatch[1], 16);
      if (Number.isFinite(parsedVa) && parsedVa >= 0) {
        setSearchOpen(false);
        jumpToVa(parsedVa, true, true);
        return;
      }
    }

    workerRef.current?.searchBinary(q);
  };

  const handleDecompileFunction = useCallback(
    (va: number) => {
      // Snap VA to enclosing function start if known
      let targetFnVa = va;
      if (summary) {
        for (let i = summary.functions.length - 1; i >= 0; i--) {
          const fn = summary.functions[i];
          if (va >= fn.va && va < fn.va + Math.max(16, fn.size)) {
            targetFnVa = fn.va;
            break;
          }
        }
      }
      workerRef.current?.decompileFunction(targetFnVa);
      setActiveTab('pseudocode');
      setMobileNavOpen(false);
    },
    [summary]
  );

  const handleToggleBreakpoint = useCallback((va: number) => {
    setBreakpoints((prev) => {
      const next = new Set(prev);
      if (next.has(va)) next.delete(va);
      else next.add(va);
      return next;
    });
  }, []);

  const querySlice = useCallback(
    (startRow: number, count: number) =>
      topologyRef.current.queryViewportSlice(startRow, count),
    []
  );

  const locateAddress = useCallback(
    (va: number) => topologyRef.current.locateAddress(va),
    []
  );

  const getPageStartRow = useCallback(
    (pageIndex: number) => topologyRef.current.getPageStartRow(pageIndex),
    []
  );

  const getPageWeight = useCallback(
    (pageIndex: number) => topologyRef.current.getPageWeight(pageIndex),
    []
  );

  const requestMissingPages = useCallback((pageIndices: number[]) => {
    workerRef.current?.requestPages(pageIndices);
  }, []);

  const requestHexSlice = useCallback(
    (startOffset: number, byteLength: number) => {
      workerRef.current?.requestHexSlice(startOffset, byteLength);
    },
    []
  );

  const handleExportPatchCmd = useCallback(() => {
    workerRef.current?.exportPatchCmd(patchExportOptions);
  }, [patchExportOptions]);

  const handleUpdatePatchExportOptions = useCallback(
    (nextOpts: PatchCmdExportOptions) => {
      setPatchExportOptions(nextOpts);
      workerRef.current?.exportPatchCmd(nextOpts);
    },
    []
  );

  // Re-analyze containing function stack frame whenever selectedInstruction moves outside current analyzed function
  useEffect(() => {
    const selVa = selectedInstruction?.va;
    if (selVa === undefined || selVa === null) return;
    if (
      stackFrame &&
      stackFrame.epoch === summary?.epoch &&
      selVa >= stackFrame.functionVa &&
      selVa < stackFrame.functionEndVa
    ) {
      return;
    }
    workerRef.current?.analyzeStackFrame(selVa);
  }, [selectedInstruction?.va, stackFrame, summary?.epoch]);

  const handleToggleStackOverlay = useCallback(() => {
    setStackOverlayOpen((v) => !v);
  }, []);

  const handleSelectStackSlot = useCallback((slot: StackFrameSlot | null) => {
    setActiveStackSlotId(slot ? slot.id : null);
  }, []);

  const handleSelectBoundary = useCallback(
    (boundary: FunctionBoundarySpan | null) => {
      setActiveBoundaryKey(
        boundary ? `${boundary.kind}-${boundary.index}` : null
      );
    },
    []
  );

  const telemetry: WorkerTelemetry = useMemo(
    () => ({
      workerBusy,
      activeStage: workerStage,
      progressPercent: workerProgress,
      lastParseMs: summary?.parseDurationMs ?? 0,
      lastPageDecodeMs,
      cachedPages: topologyRef.current.cachedPageCount,
      maxCachedPages: topologyRef.current.maxCacheLimit,
      totalVirtualRows: topologyRef.current.totalRows,
      renderedDomRows,
      workerBytesOwned: summary?.fileSize ?? 0,
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [
      workerBusy,
      workerStage,
      workerProgress,
      summary,
      lastPageDecodeMs,
      renderedDomRows,
      topologyVersion,
    ]
  );

  const navItems: Array<{ id: WorkspaceTab; label: string }> = [
    { id: 'disassembly', label: 'Disassembly' },
    { id: 'pseudocode', label: 'Pseudocode' },
    { id: 'hex', label: 'Hex View' },
    { id: 'sections', label: 'Sections & Imports' },
    { id: 'architecture', label: 'Architecture' },
  ];

  return (
    <div
      data-state={workerBusy ? 'loading' : 'ready'}
      className="flex flex-col h-screen w-screen overflow-hidden bg-slate-100 dark:bg-[#0b0e14] text-slate-900 dark:text-slate-100"
    >
      {/* Hidden File Input */}
      <input
        ref={fileInputRef}
        type="file"
        accept=".exe,.dll,.sys,.elf,.so,.bin,.o,.dylib,application/octet-stream"
        onChange={handleFileUpload}
        className="hidden"
      />

      {/* Top Bar Contract: 1-row, 3-zone header separated by gap-8 */}
      <header className="flex items-center justify-between gap-8 px-5 h-13 bg-white dark:bg-[#0f141d] border-b border-slate-200 dark:border-slate-800 shrink-0">
        {/* Zone 1: Single text element Brand Wordmark */}
        <a
          href="#disassembly"
          onClick={(e) => {
            e.preventDefault();
            setActiveTab('disassembly');
          }}
          className="text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0"
        >
          DisasmStudio
        </a>

        {/* Zone 2: 5 single-line navigation links */}
        <nav
          aria-label="Primary workspaces"
          className="hidden md:flex items-center gap-6 text-sm font-medium"
        >
          {navItems.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`py-3.5 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'border-sky-500 text-slate-900 dark:text-white font-semibold'
                    : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        {/* Zone 3: 1 primary action */}
        <div className="flex items-center shrink-0">
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="px-4 py-1.5 text-xs font-medium rounded-md bg-slate-900 dark:bg-sky-600 text-white hover:bg-slate-800 dark:hover:bg-sky-500 transition-colors whitespace-nowrap shrink-0"
          >
            Open Binary
          </button>
        </div>
      </header>

      {/* Mobile Workspace Nav Switcher (< md) */}
      <div className="flex md:hidden items-center gap-2 px-3 py-1.5 overflow-x-auto bg-white dark:bg-[#0f141d] border-b border-slate-200 dark:border-slate-800 shrink-0">
        <button
          type="button"
          onClick={() => setMobileNavOpen((o) => !o)}
          className="px-2.5 py-1 text-xs font-medium rounded border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 whitespace-nowrap shrink-0"
        >
          {mobileNavOpen ? 'Hide Symbols' : 'Symbols'}
        </button>
        {navItems.map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => {
              setActiveTab(item.id);
              setMobileNavOpen(false);
            }}
            className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
              activeTab === item.id
                ? 'bg-sky-600 text-white'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      {/* Workspace Control & Unboxed Telemetry Toolbar */}
      <div className="flex flex-wrap xl:flex-nowrap items-center justify-between gap-2.5 px-4 py-2 bg-slate-50 dark:bg-[#0c1018] border-b border-slate-200 dark:border-slate-800 shrink-0">
        {/* Left: Target selector, UPX unpack, Back/Forward, Go-to-VA / AOB Search */}
        <div className="flex flex-wrap sm:flex-nowrap items-center gap-2 min-w-0">
          <label className="flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300">
            <span className="sr-only">Target binary preset</span>
            <select
              aria-label="Target binary preset"
              value={selectedPreset}
              onChange={(e) =>
                handleLoadPreset(e.target.value as SamplePresetId)
              }
              className="max-w-52 xl:max-w-56 truncate px-2.5 py-1.5 text-xs font-medium rounded-md bg-white dark:bg-[#131a26] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-sky-500"
            >
              <option value="session_portal">
                session_portal_x64.exe (16 KB PE32+)
              </option>
              <option value="upx_packed">
                upx_packed_client.exe (Packed UPX1)
              </option>
              <option value="unpacked_32mb">
                unpacked_engine_32mb_x64.exe (32 MB Stress)
              </option>
              <option value="unpacked_64mb">
                unpacked_engine_64mb_x64.exe (64 MB Stress)
              </option>
            </select>
          </label>

          {summary?.packer.canStaticUnpack && (
            <button
              type="button"
              onClick={() => workerRef.current?.unpackCurrent()}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-amber-600 text-white hover:bg-amber-500 transition-colors whitespace-nowrap shrink-0"
            >
              Static Unpack UPX
            </button>
          )}

          {summary && summary.patchCount > 0 && (
            <button
              type="button"
              onClick={handleExportPatchCmd}
              className="xl:hidden px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131a26] text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-[#192334] transition-colors whitespace-nowrap shrink-0"
            >
              Export Patch .cmd ({summary.patchCount} B)
            </button>
          )}

          <div className="hidden sm:flex items-center gap-1">
            <button
              type="button"
              onClick={handleHistoryBack}
              disabled={navHistoryIdx <= 0}
              aria-label="Navigate back"
              className="px-2 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131a26] text-slate-700 dark:text-slate-200 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-[#192334] whitespace-nowrap shrink-0"
            >
              Back
            </button>
            <button
              type="button"
              onClick={handleHistoryForward}
              disabled={navHistoryIdx < 0 || navHistoryIdx + 1 >= navHistory.length}
              aria-label="Navigate forward"
              className="px-2 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131a26] text-slate-700 dark:text-slate-200 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-[#192334] whitespace-nowrap shrink-0"
            >
              Forward
            </button>
          </div>

          {/* Search / Go to VA / AOB Wildcard Form */}
          <div className="relative">
            <form onSubmit={handleSearchSubmit} className="flex items-center gap-1">
              <label className="block">
                <span className="sr-only">Go to VA, symbol, or AOB pattern</span>
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    if (!e.target.value.trim()) setSearchOpen(false);
                  }}
                  placeholder="Go to VA (0x140001060), symbol, or AOB"
                  className="w-48 sm:w-56 xl:w-60 px-2.5 py-1.5 text-xs font-mono rounded-md bg-white dark:bg-[#090c12] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
                />
              </label>
              <button
                type="submit"
                className="px-2.5 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131a26] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#192334] transition-colors whitespace-nowrap shrink-0"
              >
                Find
              </button>
            </form>

            {searchOpen && (
              <div className="absolute left-0 top-full mt-1 z-30 w-80 sm:w-96 max-h-72 overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111722] shadow-lg divide-y divide-slate-100 dark:divide-slate-800">
                <div className="flex items-center justify-between px-3 py-1.5 text-[11px] text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-[#0d121a]">
                  <span>Worker search matches ({searchMatches.length})</span>
                  <button
                    type="button"
                    onClick={() => setSearchOpen(false)}
                    className="hover:text-slate-900 dark:hover:text-white"
                  >
                    Close
                  </button>
                </div>
                {searchMatches.length === 0 ? (
                  <div className="p-3 text-xs text-slate-500 dark:text-slate-400">
                    No matching VA, symbol, string, or byte pattern found.
                  </div>
                ) : (
                  searchMatches.map((m, idx) => (
                    <button
                      key={`${m.va}-${m.kind}-${idx}`}
                      type="button"
                      onClick={() => {
                        setSearchOpen(false);
                        jumpToVa(m.va, true, m.kind !== 'string');
                      }}
                      className="w-full px-3 py-2 text-left hover:bg-slate-50 dark:hover:bg-[#172030] transition-colors block"
                    >
                      <div className="text-xs font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                        {m.label}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        {m.kind} · {m.detail}
                      </div>
                    </button>
                  ))
                )}
              </div>
            )}
          </div>
        </div>

        {/* Right: Clean Unboxed Metadata + Density + Theme */}
        <div className="flex items-center gap-2.5 shrink-0">
          {summary && (
            <div
              data-testid="binary-telemetry-summary"
              className="hidden xl:flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap"
            >
              <span className="font-medium text-slate-800 dark:text-slate-200">
                {summary.format} {summary.arch}
              </span>
              <span aria-hidden="true">·</span>
              <span>
                {(summary.fileSize / (1024 * 1024) >= 1
                  ? `${(summary.fileSize / (1024 * 1024)).toFixed(2)} MB`
                  : `${(summary.fileSize / 1024).toFixed(1)} KB`)}
              </span>
              <span aria-hidden="true">·</span>
              <span>
                {telemetry.totalVirtualRows.toLocaleString()} rows ({telemetry.renderedDomRows} DOM)
              </span>
              <span aria-hidden="true">·</span>
              <span>
                Worker {summary.parseDurationMs} ms
              </span>
            </div>
          )}

          <div className="flex items-center gap-1 p-0.5 rounded-md bg-slate-200/70 dark:bg-[#131a26]">
            <button
              type="button"
              onClick={() => setDensity('compact')}
              className={`px-2 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                density === 'compact'
                  ? 'bg-white dark:bg-[#1c2638] text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Compact
            </button>
            <button
              type="button"
              onClick={() => setDensity('comfortable')}
              className={`px-2 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                density === 'comfortable'
                  ? 'bg-white dark:bg-[#1c2638] text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Comfort
            </button>
          </div>

          <button
            type="button"
            onClick={() => setDarkMode((d) => !d)}
            aria-label={darkMode ? 'Switch to Light theme' : 'Switch to Midnight theme'}
            className="px-2.5 py-1 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131a26] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#192334] transition-colors whitespace-nowrap shrink-0"
          >
            {darkMode ? 'Light' : 'Midnight'}
          </button>
        </div>
      </div>

      {/* Non-blocking Worker Progress / Error Notice */}
      {(workerBusy || errorBanner || summary?.unpackedFrom) && (
        <div className="flex items-center justify-between gap-4 px-4 py-1.5 text-xs border-b border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-[#101622] shrink-0">
          {errorBanner ? (
            <div className="flex items-center justify-between w-full text-rose-700 dark:text-rose-400">
              <span>Worker notice: {errorBanner}</span>
              <button
                type="button"
                onClick={() => setErrorBanner(null)}
                className="underline whitespace-nowrap shrink-0"
              >
                Dismiss
              </button>
            </div>
          ) : workerBusy ? (
            <div className="flex items-center gap-3 text-sky-700 dark:text-sky-300 tabular-nums">
              <span className="font-medium">Web Worker processing:</span>
              <span>{workerStage}</span>
              <span aria-hidden="true">·</span>
              <span>{workerProgress}%</span>
            </div>
          ) : summary?.unpackedFrom ? (
            <div className="text-emerald-700 dark:text-emerald-400">
              Restored unpacked image from <span className="font-mono">{summary.unpackedFrom}</span> at OEP <span className="font-mono">{formatHexVa(summary.entryPointVa)}</span> ({summary.sections.length} sections, {summary.imports.length} imports recovered).
            </div>
          ) : null}
        </div>
      )}

      {/* Main 3-Pane Workbench Body */}
      <main className="flex flex-1 min-h-0 overflow-hidden relative">
        {/* Left Navigator Sidebar (Desktop permanent, Mobile drawer toggle) */}
        <div
          className={`${
            mobileNavOpen
              ? 'absolute inset-y-0 left-0 z-20 flex w-72 shadow-xl'
              : 'hidden md:flex'
          } h-full min-h-0 shrink-0`}
        >
          <VirtualizedNavigatorSidebar
            functions={summary?.functions ?? []}
            strings={summary?.strings ?? []}
            selectedVa={selectedInstruction?.va ?? null}
            onJumpToVa={(va, toDisasm) => jumpToVa(va, true, toDisasm)}
            onDecompileFunction={handleDecompileFunction}
          />
        </div>

        {/* Center Active Workspace */}
        <section
          aria-label="Active analysis view"
          className="flex-1 min-w-0 min-h-0 h-full overflow-hidden"
        >
          {activeTab === 'disassembly' && (
            <VirtualizedDisassemblyView
              summary={summary}
              totalRows={topologyRef.current.totalRows}
              density={density}
              firstVirtualRow={firstVirtualRow}
              onFirstVirtualRowChange={setFirstVirtualRow}
              querySlice={querySlice}
              locateAddress={locateAddress}
              getPageStartRow={getPageStartRow}
              getPageWeight={getPageWeight}
              onRequestMissingPages={requestMissingPages}
              selectedVa={selectedInstruction?.va ?? null}
              onSelectInstruction={setSelectedInstruction}
              onNavigateToVa={(va) => jumpToVa(va, true, true)}
              breakpoints={breakpoints}
              onToggleBreakpoint={handleToggleBreakpoint}
              onRenderedRowCountChange={setRenderedDomRows}
              topologyVersion={topologyVersion}
              stackFrame={stackFrame}
              stackOverlayOpen={stackOverlayOpen}
              onToggleStackOverlay={handleToggleStackOverlay}
              activeStackSlotId={activeStackSlotId}
              activeBoundaryKey={activeBoundaryKey}
              onSelectStackSlot={handleSelectStackSlot}
              onSelectBoundary={handleSelectBoundary}
            />
          )}

          {activeTab === 'pseudocode' && (
            <PseudocodeWorkspace
              functions={summary?.functions ?? []}
              decompiled={decompiled}
              onSelectFunction={handleDecompileFunction}
              onJumpToDisassemblyVa={(va) => jumpToVa(va, true, true)}
            />
          )}

          {activeTab === 'hex' && summary && (
            <VirtualizedHexWorkspace
              fileSize={summary.fileSize}
              imageBase={summary.imageBase}
              hexSlice={hexSlice}
              onRequestHexSlice={requestHexSlice}
            />
          )}

          {activeTab === 'sections' && summary && (
            <SectionsAndImportsWorkspace
              summary={summary}
              onJumpToVa={(va) => jumpToVa(va, true, true)}
            />
          )}

          {activeTab === 'architecture' && summary && (
            <ArchitectureDiagnosticsWorkspace
              summary={summary}
              telemetry={telemetry}
              onLoadPreset={(preset) => {
                handleLoadPreset(preset);
                setActiveTab('disassembly');
              }}
              onJumpToVa={(va) => jumpToVa(va, true, true)}
            />
          )}
        </section>

        {/* Right Instruction Inspector & Virtualization Budget Rail */}
        <InstructionInspectorRail
          selectedInstruction={selectedInstruction}
          summary={summary}
          telemetry={telemetry}
          stackFrame={stackFrame}
          stackOverlayOpen={stackOverlayOpen}
          onToggleStackOverlay={handleToggleStackOverlay}
          hasBreakpoint={
            selectedInstruction ? breakpoints.has(selectedInstruction.va) : false
          }
          onToggleBreakpoint={handleToggleBreakpoint}
          onJumpToVa={(va) => jumpToVa(va, true, true)}
          onDecompileNearby={handleDecompileFunction}
          onPatchBytes={(va, bytes) => workerRef.current?.patchBytes(va, bytes)}
          onRestorePatches={() => workerRef.current?.restoreAllPatches()}
          onExportPatchCmd={handleExportPatchCmd}
        />
      </main>

      <PatchCmdExportModal
        bundle={exportedPatchBundle}
        onUpdateOptions={handleUpdatePatchExportOptions}
        onClose={() => setExportedPatchBundle(null)}
      />
    </div>
  );
};
