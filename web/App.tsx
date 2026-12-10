import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronRight,
  Download,
  FolderOpen,
  PackageOpen,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRightClose,
  PanelRightOpen,
  Search,
  X,
} from 'lucide-react';
import type {
  BinaryMetadataSnapshot,
  BookmarkRecord,
  BreakpointMode,
  BreakpointRecord,
  BytePatchRecord,
  CfgBlockDisplayMode,
  CfgVisualModel,
  DecodedInstruction,
  DecompileResult,
  PatchBundleExportOptions,
  PatchExportBundle,
  PatchTargetInspection,
  PrerequisitePatchMode,
  RepresentationTab,
  RowDensity,
  SavedWorkspaceSummary,
  SignatureMatch,
  SnippetEmulationRequest,
  SnippetEmulationResult,
  StackFrameAnalysis,
  StartupDependencyTrace,
  StartupStateWriter,
  StringPatchRequest,
  ThemeName,
  UnpackedPatchRunResult,
} from './types';
import { buildMinimapModel } from './engine/minimapModel';
import { SAMPLE_BINARIES } from './engine/sampleBinaries';
import { VirtualDisassemblyTopology } from './engine/virtualTopology';
import type { HexSliceResponse } from './engine/workerEngineCore';
import { fnv1a64Hex } from './engine/patchCmdExport';
import {
  getLastActiveWorkspaceSha,
  linkParentToUnpackedWorkspace,
  listSavedWorkspaces,
  loadBinaryBytesFromIndexedDb,
  loadSavedWorkspaceState,
  loadStaticDiscoveryCache,
  saveBinaryBytesToIndexedDb,
  saveStaticDiscoveryCache,
  saveWorkspaceState,
  setLastActiveWorkspaceSha,
} from './engine/workspacePersistence';
import { BinaryWorkerClient } from './worker/workerClient';
import { CommandPaletteModal } from './components/CommandPaletteModal';
import { ControlFlowGraphView } from './components/ControlFlowGraphView';
import { InstructionInspectorRail, type SimulatedCpuState } from './components/InstructionInspectorRail';
import { PatchCmdExportModal } from './components/PatchCmdExportModal';
import { PatchStudioModal } from './components/PatchStudioModal';
import { SecondaryWorkspaces } from './components/SecondaryWorkspaces';
import { SnippetEmulatorWorkspace } from './components/SnippetEmulatorWorkspace';
import { VirtualizedDisassemblyView } from './components/VirtualizedDisassemblyView';
import { VirtualizedNavigatorSidebar } from './components/VirtualizedNavigatorSidebar';

const LIGHT_THEMES = new Set<ThemeName>(['light', 'paper']);

function createInitialCpuState(entryVa: number): SimulatedCpuState {
  return {
    rip: entryVa,
    rsp: 0x00007ffef000,
    rbp: 0x00007ffef040,
    rax: 0x000000000001,
    rbx: 0x000014000000,
    rcx: entryVa,
    rdx: 0x00007ffef080,
    r8: 0x000000000000,
    r9: 0x000000000000,
    zf: false,
    cf: false,
    sf: false,
    of: false,
    pf: true,
    df: false,
    stepCount: 0,
  };
}

export const App: React.FC = () => {
  const workerRef = useRef<BinaryWorkerClient | null>(null);
  const inflightPagesRef = useRef<Set<number>>(new Set());
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [sampleId, setSampleId] = useState<string>(SAMPLE_BINARIES[0].id);
  const [theme, setTheme] = useState<ThemeName>('midnight');
  const [density, setDensity] = useState<RowDensity>('comfortable');
  const [activeTab, setActiveTab] = useState<RepresentationTab>('assembly');

  const [leftNavOpen, setLeftNavOpen] = useState<boolean>(true);
  const [rightInspectorOpen, setRightInspectorOpen] = useState<boolean>(true);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState<boolean>(false);
  const [emulatorTargetVa, setEmulatorTargetVa] = useState<number | null>(null);

  const [splitCfgOpen, setSplitCfgOpen] = useState<boolean>(false);
  const [cfgDisplayMode, setCfgDisplayMode] = useState<CfgBlockDisplayMode>('assembly');
  const [cfgModel, setCfgModel] = useState<CfgVisualModel | null>(null);
  const [overlayEmulationInCfg, setOverlayEmulationInCfg] = useState<boolean>(true);
  const [lastEmulationResult, setLastEmulationResult] = useState<SnippetEmulationResult | null>(null);

  const [patchStudioInspection, setPatchStudioInspection] = useState<PatchTargetInspection | null>(null);

  const [meta, setMeta] = useState<BinaryMetadataSnapshot | null>(null);
  const [topology, setTopology] = useState<VirtualDisassemblyTopology | null>(null);
  const [topologyVersion, setTopologyVersion] = useState(0);
  const [isLoadingBinary, setIsLoadingBinary] = useState(true);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const [selectedVa, setSelectedVa] = useState<number>(0x140001000);
  const [selectedInstruction, setSelectedInstruction] = useState<DecodedInstruction | null>(null);
  const [cpu, setCpu] = useState<SimulatedCpuState>(() => createInitialCpuState(0x140001000));
  const [scrollCommand, setScrollCommand] = useState<{ row: number; token: number } | null>(null);

  const [breakpoints, setBreakpoints] = useState<BreakpointRecord[]>([]);
  const [bookmarks, setBookmarks] = useState<BookmarkRecord[]>([]);
  const [patches, setPatches] = useState<BytePatchRecord[]>([]);
  const [patchRevision, setPatchRevision] = useState<number>(0);
  const [savedWorkspaces, setSavedWorkspaces] = useState<SavedWorkspaceSummary[]>(() =>
    listSavedWorkspaces()
  );

  const restoringWorkspaceRef = useRef<boolean>(false);
  const workspaceExtrasRef = useRef<{
    isUnpackedCreation?: boolean;
    parentSha256?: string;
    parentFileName?: string;
    linkedUnpackedSha256?: string;
    linkedUnpackedFileName?: string;
  }>({});
  const selectedVaRef = useRef<number>(0x140001000);
  useEffect(() => {
    selectedVaRef.current = selectedVa;
  }, [selectedVa]);

  const pristineMetaRef = useRef<BinaryMetadataSnapshot | null>(null);
  const [stackFrameOpen, setStackFrameOpen] = useState(false);
  const [stackFrameAnalysis, setStackFrameAnalysis] = useState<StackFrameAnalysis | null>(null);
  const [decompileResult, setDecompileResult] = useState<DecompileResult | null>(null);
  const [hexSlice, setHexSlice] = useState<HexSliceResponse | null>(null);
  const [signatureMatches, setSignatureMatches] = useState<SignatureMatch[]>([]);

  const [exportModalData, setExportModalData] = useState<{
    bundle: PatchExportBundle;
    patchedBinaryBytes: Uint8Array;
  } | null>(null);

  // Sync theme attributes on <html> (`data-theme` + `.dark` class for Tailwind v4)
  useEffect(() => {
    const root = document.documentElement;
    root.setAttribute('data-theme', theme);
    if (LIGHT_THEMES.has(theme)) {
      root.classList.remove('dark');
    } else {
      root.classList.add('dark');
    }
  }, [theme]);

  const defaultBookmarkLabelForVa = useCallback(
    (va: number): string => {
      if (meta) {
        const fn = meta.functions.find(
          (f) => va >= f.va && va < f.va + Math.max(f.size, 32)
        );
        if (fn) {
          const delta = va - fn.va;
          return delta === 0 ? fn.name : `${fn.name}+0x${delta.toString(16)}`;
        }
        const str = meta.strings.find((s) => s.va === va);
        if (str) {
          return `str: ${str.value.slice(0, 28)}`;
        }
      }
      return `loc_0x${va.toString(16)}`;
    },
    [meta]
  );

  const handleToggleBookmark = useCallback(
    (va: number, customLabel?: string) => {
      setBookmarks((prev) => {
        const existing = prev.find((b) => b.va === va);
        if (existing) {
          setStatusNotice(`Removed bookmark at 0x${va.toString(16)}`);
          return prev.filter((b) => b.va !== va);
        }
        const label = (customLabel && customLabel.trim()) || defaultBookmarkLabelForVa(va);
        setStatusNotice(`Bookmarked 0x${va.toString(16)} (${label})`);
        return [...prev, { va, label, createdAt: Date.now() }].sort((a, b) => a.va - b.va);
      });
    },
    [defaultBookmarkLabelForVa]
  );

  const handleAddBookmark = useCallback((va: number, label: string) => {
    const trimmed = label.trim() || `loc_0x${va.toString(16)}`;
    setBookmarks((prev) => {
      const existing = prev.find((b) => b.va === va);
      if (existing) {
        return prev.map((b) => (b.va === va ? { ...b, label: trimmed } : b));
      }
      return [...prev, { va, label: trimmed, createdAt: Date.now() }].sort((a, b) => a.va - b.va);
    });
    setStatusNotice(`Saved bookmark "${trimmed}" at 0x${va.toString(16)}`);
  }, []);

  const handleRemoveBookmark = useCallback((va: number) => {
    setBookmarks((prev) => prev.filter((b) => b.va !== va));
    setStatusNotice(`Removed bookmark at 0x${va.toString(16)}`);
  }, []);

  const handleUpdateBookmarkLabel = useCallback((va: number, label: string) => {
    const trimmed = label.trim();
    if (!trimmed) return;
    setBookmarks((prev) => prev.map((b) => (b.va === va ? { ...b, label: trimmed } : b)));
  }, []);

  // Global Ctrl+K / Cmd+K shortcut for Command Palette and B shortcut for Address Bookmarking
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandPaletteOpen((open) => !open);
        return;
      }
      if (!e.ctrlKey && !e.metaKey && !e.altKey && e.key.toLowerCase() === 'b') {
        const target = e.target as HTMLElement | null;
        const tag = target?.tagName?.toUpperCase() ?? '';
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable) {
          return;
        }
        e.preventDefault();
        handleToggleBookmark(selectedVaRef.current);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleToggleBookmark]);

  const getWorkerClient = useCallback((): BinaryWorkerClient => {
    if (!workerRef.current || workerRef.current.isDisposed) {
      workerRef.current = new BinaryWorkerClient();
    }
    return workerRef.current;
  }, []);

  useEffect(() => {
    return () => {
      workerRef.current?.dispose();
      workerRef.current = null;
    };
  }, []);

  const findDecodedInstructionAtVa = useCallback(
    (topo: VirtualDisassemblyTopology, va: number): DecodedInstruction | null => {
      const loc = topo.vaToGlobalRow(va);
      if (!loc) return null;
      const page = topo.getCachedPage(loc.pageIndex);
      if (!page) return null;
      return (
        page.instructions.find((ins) => ins.va === va) ??
        page.instructions.find((ins) => va >= ins.va && va < ins.va + ins.size) ??
        page.instructions[0] ??
        null
      );
    },
    []
  );

  const adoptLoadedMetadata = useCallback(
    async (
      client: BinaryWorkerClient,
      loadedMeta: BinaryMetadataSnapshot,
      epoch: number,
      rawBytes?: Uint8Array | null,
      extrasOverride?: {
        isUnpackedCreation?: boolean;
        parentSha256?: string;
        parentFileName?: string;
        fromDiscoveryCache?: boolean;
        cachedSignatures?: SignatureMatch[];
      }
    ) => {
      if (client.isDisposed || workerRef.current !== client) return;

      restoringWorkspaceRef.current = true;
      try {
        inflightPagesRef.current.clear();
        pristineMetaRef.current = loadedMeta;

        if (rawBytes && rawBytes.length > 0 && rawBytes.length <= 32 * 1024 * 1024) {
          void saveBinaryBytesToIndexedDb(loadedMeta.sha256, rawBytes);
        }

        const saved = loadSavedWorkspaceState(loadedMeta.sha256);
        const restoredSignatures =
          extrasOverride?.cachedSignatures && extrasOverride.cachedSignatures.length > 0
            ? extrasOverride.cachedSignatures
            : (saved?.discoveredSignatures ?? []);

        if (!extrasOverride?.fromDiscoveryCache) {
          void saveStaticDiscoveryCache(loadedMeta, restoredSignatures);
        }

        workspaceExtrasRef.current = {
          isUnpackedCreation: extrasOverride?.isUnpackedCreation ?? saved?.isUnpackedCreation,
          parentSha256: extrasOverride?.parentSha256 ?? saved?.parentSha256,
          parentFileName: extrasOverride?.parentFileName ?? saved?.parentFileName,
          linkedUnpackedSha256: saved?.linkedUnpackedSha256,
          linkedUnpackedFileName: saved?.linkedUnpackedFileName,
        };

        let activeMeta = loadedMeta;
        let restoredPatches: BytePatchRecord[] = [];
        if (saved && saved.patches.length > 0) {
          for (const p of saved.patches) {
            if (!p.enabled) continue;
            try {
              const res = await client.applyPatch(p.va, p.patchedBytes, p.description);
              if (res) {
                activeMeta = res.meta;
                restoredPatches = res.patches;
              }
            } catch {
              // Ignore patches that cannot replay cleanly
            }
          }
        }

        if (client.isDisposed || workerRef.current !== client || client.epoch !== epoch) return;

        const newTopo = new VirtualDisassemblyTopology(activeMeta.sections);
        const restoredVa =
          saved && saved.selectedVa && newTopo.vaToGlobalRow(saved.selectedVa)
            ? saved.selectedVa
            : activeMeta.entryPointVa;
        const focusLoc = newTopo.vaToGlobalRow(restoredVa) ?? newTopo.vaToGlobalRow(activeMeta.entryPointVa);
        const initialPages: number[] = [];
        if (focusLoc) {
          initialPages.push(focusLoc.pageIndex);
          if (focusLoc.pageIndex + 1 < newTopo.totalPages) {
            initialPages.push(focusLoc.pageIndex + 1);
          }
        } else if (newTopo.totalPages > 0) {
          initialPages.push(0);
        }

        if (initialPages.length > 0) {
          const decoded = await client.decodePages(initialPages, epoch);
          if (client.isDisposed || workerRef.current !== client || client.epoch !== epoch) return;
          for (const p of decoded) newTopo.ingestDecodedPage(p);
        }

        const entryInsn = findDecodedInstructionAtVa(newTopo, restoredVa);
        const restoredBookmarks = saved?.bookmarks ?? [];
        const restoredBreakpoints =
          saved && saved.breakpoints.length > 0
            ? saved.breakpoints
            : [{ va: activeMeta.entryPointVa, mode: 'software' as const, hits: 0, note: 'Entry OEP' }];

        setMeta(activeMeta);
        setTopology(newTopo);
        setTopologyVersion((v) => v + 1);
        setSelectedVa(restoredVa);
        setEmulatorTargetVa(activeMeta.entryPointVa);
        setSelectedInstruction(entryInsn);
        setCpu(createInitialCpuState(activeMeta.entryPointVa));
        setBreakpoints(restoredBreakpoints);
        setBookmarks(restoredBookmarks);
        setPatches(restoredPatches);
        setPatchRevision((r) => r + 1);
        setSignatureMatches(restoredSignatures);
        setStackFrameAnalysis(null);
        setDecompileResult(null);
        setCfgModel(null);
        setLastEmulationResult(null);
        setPatchStudioInspection(null);
        setHexSlice(null);

        setLastActiveWorkspaceSha(activeMeta.sha256);

        // Immediately record summary in saved workspaces index so linked creations always resolve
        const nextList = saveWorkspaceState({
          sha256: activeMeta.sha256,
          fileName: activeMeta.fileName,
          fileSize: activeMeta.fileSize,
          format: activeMeta.format,
          arch: activeMeta.arch,
          updatedAt: Date.now(),
          selectedVa: restoredVa,
          functionRenames: saved?.functionRenames ?? {},
          comments: saved?.comments ?? {},
          bookmarks: restoredBookmarks,
          patches: restoredPatches,
          breakpoints: restoredBreakpoints,
          discoveredSignatures: restoredSignatures,
          functionCount: activeMeta.functions.length,
          stringCount: activeMeta.strings.length,
          ...workspaceExtrasRef.current,
        });
        setSavedWorkspaces(nextList);

        if (focusLoc) {
          setScrollCommand({ row: Math.max(0, focusLoc.globalRow), token: Date.now() });
        }
        if (extrasOverride?.fromDiscoveryCache) {
          const parts: string[] = [
            `${activeMeta.functions.length} funcs`,
            `${activeMeta.strings.length} strings`,
          ];
          if (restoredSignatures.length > 0) parts.push(`${restoredSignatures.length} signatures`);
          if (restoredBookmarks.length > 0) parts.push(`${restoredBookmarks.length} bookmarks`);
          if (restoredPatches.length > 0) parts.push(`${restoredPatches.length} patches`);
          setStatusNotice(`Restored cached static discovery (${parts.join(', ')})`);
        } else if (saved && (restoredBookmarks.length > 0 || restoredPatches.length > 0 || restoredSignatures.length > 0)) {
          setStatusNotice(
            `Restored saved workspace (${restoredBookmarks.length} bookmarks, ${restoredPatches.length} patches, ${restoredSignatures.length} signatures)`
          );
        }
      } finally {
        restoringWorkspaceRef.current = false;
      }
    },
    [findDecodedInstructionAtVa]
  );

  const loadBinaryImage = useCallback(
    async (
      bytes: Uint8Array,
      fileName: string,
      extrasOverride?: {
        isUnpackedCreation?: boolean;
        parentSha256?: string;
        parentFileName?: string;
      }
    ) => {
      const client = getWorkerClient();
      setIsLoadingBinary(true);
      setStatusNotice(null);
      try {
        const fingerprint = fnv1a64Hex(bytes);
        const cachedDiscovery = await loadStaticDiscoveryCache(fingerprint, bytes.length);
        if (client.isDisposed || workerRef.current !== client) {
          return;
        }
        const { meta: loadedMeta, epoch, fromDiscoveryCache } = await client.loadBinary(
          bytes,
          fileName,
          cachedDiscovery?.meta ?? null
        );
        if (client.isDisposed || workerRef.current !== client || client.epoch !== epoch) {
          return;
        }
        await adoptLoadedMetadata(client, loadedMeta, epoch, bytes, {
          ...extrasOverride,
          fromDiscoveryCache,
          cachedSignatures: cachedDiscovery?.discoveredSignatures,
        });
      } catch (err) {
        if (client.isDisposed || workerRef.current !== client) {
          return;
        }
        setStatusNotice(err instanceof Error ? err.message : 'Failed to parse binary image');
      } finally {
        if (!client.isDisposed && workerRef.current === client) {
          setIsLoadingBinary(false);
        }
      }
    },
    [adoptLoadedMetadata, getWorkerClient]
  );

  // Auto-persist workspace annotations, bookmarks, patches, breakpoints, and discovered signatures whenever they change
  useEffect(() => {
    if (!meta || restoringWorkspaceRef.current) return;
    const prevSaved = loadSavedWorkspaceState(meta.sha256);
    const nextList = saveWorkspaceState({
      sha256: meta.sha256,
      fileName: meta.fileName,
      fileSize: meta.fileSize,
      format: meta.format,
      arch: meta.arch,
      updatedAt: Date.now(),
      selectedVa,
      functionRenames: prevSaved?.functionRenames ?? {},
      comments: prevSaved?.comments ?? {},
      bookmarks,
      patches,
      breakpoints,
      discoveredSignatures: signatureMatches,
      functionCount: meta.functions.length,
      stringCount: meta.strings.length,
      isUnpackedCreation: workspaceExtrasRef.current.isUnpackedCreation ?? prevSaved?.isUnpackedCreation,
      parentSha256: workspaceExtrasRef.current.parentSha256 ?? prevSaved?.parentSha256,
      parentFileName: workspaceExtrasRef.current.parentFileName ?? prevSaved?.parentFileName,
      linkedUnpackedSha256:
        workspaceExtrasRef.current.linkedUnpackedSha256 ?? prevSaved?.linkedUnpackedSha256,
      linkedUnpackedFileName:
        workspaceExtrasRef.current.linkedUnpackedFileName ?? prevSaved?.linkedUnpackedFileName,
    });
    setSavedWorkspaces(nextList);

    const pristineMeta = pristineMetaRef.current;
    if (pristineMeta && pristineMeta.sha256 === meta.sha256 && signatureMatches.length > 0) {
      void saveStaticDiscoveryCache(pristineMeta, signatureMatches);
    }
  }, [meta, bookmarks, patches, breakpoints, signatureMatches, selectedVa]);

  // Restore last active workspace across browser reloads (falling back to default sample binary)
  useEffect(() => {
    let cancelled = false;
    const boot = async () => {
      const lastSha = getLastActiveWorkspaceSha();
      if (lastSha) {
        const saved = loadSavedWorkspaceState(lastSha);
        if (saved) {
          const matchingSample = !saved.isUnpackedCreation
            ? SAMPLE_BINARIES.find((s) => s.name === saved.fileName)
            : undefined;
          if (matchingSample) {
            if (!cancelled) {
              setSampleId(matchingSample.id);
              await loadBinaryImage(matchingSample.build(), matchingSample.name);
            }
            return;
          }
          const storedBytes = await loadBinaryBytesFromIndexedDb(lastSha);
          if (storedBytes && storedBytes.length > 0 && !cancelled) {
            setSampleId(`saved:${lastSha}`);
            await loadBinaryImage(storedBytes, saved.fileName);
            return;
          }
        }
      }
      if (!cancelled) {
        const initial = SAMPLE_BINARIES[0];
        setSampleId(initial.id);
        await loadBinaryImage(initial.build(), initial.name);
      }
    };
    void boot();
    return () => {
      cancelled = true;
    };
  }, [loadBinaryImage]);

  const handleOpenSavedWorkspace = useCallback(
    async (sha256: string) => {
      const saved = loadSavedWorkspaceState(sha256);
      if (!saved) {
        setStatusNotice('Saved workspace metadata not found.');
        return;
      }
      const matchingSample = !saved.isUnpackedCreation
        ? SAMPLE_BINARIES.find((s) => s.name === saved.fileName)
        : undefined;
      if (matchingSample) {
        setSampleId(matchingSample.id);
        await loadBinaryImage(matchingSample.build(), matchingSample.name);
        return;
      }
      const bytes = await loadBinaryBytesFromIndexedDb(sha256);
      if (!bytes || bytes.length === 0) {
        setStatusNotice(
          `Saved binary bytes for ${saved.fileName} are not in browser storage; reopen the file to restore.`
        );
        return;
      }
      setSampleId(`saved:${sha256}`);
      await loadBinaryImage(bytes, saved.fileName);
    },
    [loadBinaryImage]
  );

  const handleSelectSample = async (nextId: string) => {
    if (nextId.startsWith('saved:')) {
      const sha = nextId.slice('saved:'.length);
      setActiveTab('assembly');
      await handleOpenSavedWorkspace(sha);
      return;
    }
    setSampleId(nextId);
    const descriptor = SAMPLE_BINARIES.find((s) => s.id === nextId);
    if (!descriptor) return;
    setActiveTab('assembly');
    await loadBinaryImage(descriptor.build(), descriptor.name);
  };

  const handleUploadFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const ab = await file.arrayBuffer();
    setSampleId('custom_upload');
    await loadBinaryImage(new Uint8Array(ab), file.name);
    e.target.value = '';
  };

  const handleRequestPages = useCallback(
    (pageIndices: number[]) => {
      if (!topology) return;
      const client = getWorkerClient();
      const toFetch = pageIndices.filter(
        (idx) => !topology.getCachedPage(idx) && !inflightPagesRef.current.has(idx)
      );
      if (toFetch.length === 0) return;

      const epoch = client.epoch;
      for (const idx of toFetch) inflightPagesRef.current.add(idx);

      void client
        .decodePages(toFetch, epoch)
        .then((pages) => {
          for (const idx of toFetch) inflightPagesRef.current.delete(idx);
          if (pages.length === 0) return;
          for (const page of pages) {
            topology.ingestDecodedPage(page);
          }
          setTopologyVersion((v) => v + 1);
        })
        .catch(() => {
          for (const idx of toFetch) inflightPagesRef.current.delete(idx);
        });
    },
    [topology, getWorkerClient]
  );

  const handleJumpToVa = useCallback(
    async (targetVa: number) => {
      if (!topology) return;
      const client = getWorkerClient();

      if (activeTab !== 'assembly' && activeTab !== 'pseudocode' && activeTab !== 'cfg') {
        setActiveTab('assembly');
      }

      let loc = topology.vaToGlobalRow(targetVa);
      if (!loc) {
        setSelectedVa(targetVa);
        return;
      }

      if (!topology.getCachedPage(loc.pageIndex)) {
        const pages = await client.decodePages([loc.pageIndex], client.epoch);
        for (const p of pages) topology.ingestDecodedPage(p);
        setTopologyVersion((v) => v + 1);
        loc = topology.vaToGlobalRow(targetVa) ?? loc;
      }

      const insn = findDecodedInstructionAtVa(topology, targetVa);
      const exactVa = insn ? insn.va : targetVa;
      setSelectedVa(exactVa);
      setSelectedInstruction(insn);
      setScrollCommand({ row: Math.max(0, loc.globalRow - 3), token: Date.now() });
    },
    [topology, activeTab, findDecodedInstructionAtVa, getWorkerClient]
  );

  const handleEmulateAtVa = useCallback((va: number) => {
    setEmulatorTargetVa(va);
    setSelectedVa(va);
    setActiveTab('emulator');
  }, []);

  // Compute enclosing function VA for Decompiler & Visual CFG
  const enclosingFunctionVa = useMemo(() => {
    if (!meta || meta.functions.length === 0) return selectedVa;
    const exactOrInside = meta.functions.find(
      (fn) => selectedVa >= fn.va && selectedVa < fn.va + Math.max(fn.size, 32)
    );
    if (exactOrInside) return exactOrInside.va;

    let bestBefore: number | null = null;
    for (const fn of meta.functions) {
      if (fn.va <= selectedVa) {
        if (bestBefore === null || fn.va > bestBefore) bestBefore = fn.va;
      }
    }
    return bestBefore ?? meta.functions[0].va ?? meta.entryPointVa;
  }, [meta, selectedVa]);

  // Refresh Visual CFG whenever standalone CFG or Split CFG is visible
  const cfgVisible =
    activeTab === 'cfg' ||
    (splitCfgOpen && (activeTab === 'assembly' || activeTab === 'pseudocode'));

  useEffect(() => {
    if (!cfgVisible || !meta) return;
    const client = getWorkerClient();
    let cancelled = false;
    void client
      .buildFunctionCfg(enclosingFunctionVa, {
        displayMode: cfgDisplayMode,
        overlayEmulation: overlayEmulationInCfg,
      })
      .then((res) => {
        if (!cancelled) setCfgModel(res);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [
    cfgVisible,
    meta,
    enclosingFunctionVa,
    cfgDisplayMode,
    overlayEmulationInCfg,
    lastEmulationResult,
    patchRevision,
    getWorkerClient,
  ]);

  // Refresh Stack Frame analysis whenever Stack Frame overlay is open and selectedVa changes
  useEffect(() => {
    if (!stackFrameOpen || !meta) return;
    const client = getWorkerClient();
    let cancelled = false;
    void client
      .analyzeStackFrame(selectedVa)
      .then((res) => {
        if (!cancelled) setStackFrameAnalysis(res);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [stackFrameOpen, selectedVa, meta, patchRevision, getWorkerClient]);

  // Refresh secondary workspace payloads when switching tabs or editing patches
  useEffect(() => {
    if (!meta) return;
    const client = getWorkerClient();
    if (activeTab === 'pseudocode') {
      void client.decompileFunction(enclosingFunctionVa).then(setDecompileResult).catch(() => {});
    } else if (activeTab === 'hex' && !hexSlice) {
      const firstOff = meta.sections[0]?.rawOffset ?? 0;
      void client.readHexSlice(firstOff, 1024).then(setHexSlice).catch(() => {});
    } else if (activeTab === 'signatures' && signatureMatches.length === 0) {
      void client.scanSignature('48 83 EC ??').then(setSignatureMatches).catch(() => {});
    }
  }, [
    activeTab,
    meta,
    enclosingFunctionVa,
    hexSlice,
    signatureMatches.length,
    patchRevision,
    getWorkerClient,
  ]);

  const handleToggleBreakpoint = useCallback(
    (va: number, mode: BreakpointMode = 'software', condition?: string) => {
      setBreakpoints((prev) => {
        const existing = prev.find((b) => b.va === va);
        if (existing && condition === undefined && mode === 'software') {
          return prev.filter((b) => b.va !== va);
        }
        const record: BreakpointRecord = {
          va,
          mode,
          condition,
          hits: existing?.hits ?? 0,
        };
        if (existing) {
          return prev.map((b) => (b.va === va ? record : b));
        }
        return [...prev, record].sort((a, b) => a.va - b.va);
      });
    },
    []
  );

  const refreshCachedPageAtVa = useCallback(
    async (va: number) => {
      if (!topology) return;
      const client = getWorkerClient();
      const loc = topology.vaToGlobalRow(va) ?? topology.vaToGlobalRow(selectedVa);
      topology.invalidateCache();
      if (!loc) {
        setTopologyVersion((v) => v + 1);
        return;
      }
      const indices = [loc.pageIndex];
      if (loc.pageIndex + 1 < topology.totalPages) indices.push(loc.pageIndex + 1);
      const decoded = await client.decodePages(indices, client.epoch);
      for (const p of decoded) topology.ingestDecodedPage(p);
      setTopologyVersion((v) => v + 1);
      const updatedInsn = findDecodedInstructionAtVa(topology, selectedVa);
      setSelectedInstruction(updatedInsn);
    },
    [topology, selectedVa, findDecodedInstructionAtVa, getWorkerClient]
  );

  const applyMutationResult = useCallback(
    async (
      res: { patches: BytePatchRecord[]; meta: BinaryMetadataSnapshot } | null,
      refreshVa: number,
      notice: string
    ) => {
      if (!res) return;
      inflightPagesRef.current.clear();
      setPatches(res.patches);
      setMeta(res.meta);
      setHexSlice(null);
      setPatchRevision((r) => r + 1);
      await refreshCachedPageAtVa(refreshVa);
      setStatusNotice(notice);
    },
    [refreshCachedPageAtVa]
  );

  const handleOpenPatchStudio = useCallback(
    async (va: number) => {
      const client = getWorkerClient();
      const inspection = await client.inspectPatchTarget(va);
      if (inspection) {
        setPatchStudioInspection(inspection);
      } else {
        setStatusNotice(`Address 0x${va.toString(16)} is outside raw file-backed section bytes.`);
      }
    },
    [getWorkerClient]
  );

  const handleCommitRawPatch = useCallback(
    async (va: number, bytes: number[], description: string) => {
      const client = getWorkerClient();
      const res = await client.applyPatch(va, bytes, description);
      if (!res) {
        throw new Error(`Patch span at 0x${va.toString(16)} exceeds raw section bounds.`);
      }
      await applyMutationResult(
        res,
        va,
        `Applied ${bytes.length}B patch at 0x${va.toString(16)} (${description})`
      );
    },
    [applyMutationResult, getWorkerClient]
  );

  const handleCommitStringPatch = useCallback(
    async (req: StringPatchRequest) => {
      const client = getWorkerClient();
      const res = await client.applyStringPatch(req);
      if (!res) {
        throw new Error(
          'String literal exceeds static slot capacity or lies outside mapped section bytes.'
        );
      }
      await applyMutationResult(
        res,
        req.va,
        `Patched string literal at 0x${req.va.toString(16)} with 0x00 zero-fill`
      );
    },
    [applyMutationResult, getWorkerClient]
  );

  const handleApplyNopPatch = useCallback(
    async (insn: DecodedInstruction) => {
      const client = getWorkerClient();
      const nops = new Array<number>(insn.size).fill(0x90);
      const res = await client.applyPatch(
        insn.va,
        nops,
        `NOP ${insn.mnemonic} ${insn.operands}`.trim()
      );
      await applyMutationResult(
        res,
        insn.va,
        `Patched ${insn.size}B NOP at 0x${insn.va.toString(16)}`
      );
    },
    [applyMutationResult, getWorkerClient]
  );

  const handleInvertBranchPatch = useCallback(
    async (insn: DecodedInstruction) => {
      if (insn.flow !== 'jcc') return;
      const client = getWorkerClient();
      const bytes = [...insn.rawBytes];
      if (bytes.length === 2 && bytes[0] >= 0x70 && bytes[0] <= 0x7f) {
        bytes[0] ^= 0x01;
      } else if (bytes.length === 6 && bytes[0] === 0x0f && bytes[1] >= 0x80 && bytes[1] <= 0x8f) {
        bytes[1] ^= 0x01;
      } else {
        return;
      }
      const res = await client.applyPatch(insn.va, bytes, `Invert Jcc (${insn.mnemonic})`);
      await applyMutationResult(
        res,
        insn.va,
        `Inverted conditional branch at 0x${insn.va.toString(16)}`
      );
    },
    [applyMutationResult, getWorkerClient]
  );

  const handleApplyPrerequisitePatch = useCallback(
    async (
      prerequisiteId: string,
      mode: PrerequisitePatchMode,
      candidateValue?: string
    ): Promise<boolean> => {
      const client = getWorkerClient();
      const res = await client.applyPrerequisitePatch(prerequisiteId, mode, candidateValue);
      if (!res) return false;
      await applyMutationResult(
        res,
        selectedVa,
        mode === 'apply_example_data'
          ? `Applied example patch "${candidateValue ?? ''}" (${res.patches.length} active)`
          : `Updated startup prerequisite gate (${res.patches.length} active)`
      );
      return true;
    },
    [applyMutationResult, getWorkerClient, selectedVa]
  );

  const handleTogglePatchEnabled = useCallback(
    async (va: number, enabled: boolean) => {
      const client = getWorkerClient();
      const res = await client.togglePatchEnabled(va, enabled);
      await applyMutationResult(
        res,
        va,
        `${enabled ? 'Enabled' : 'Disabled'} patch at 0x${va.toString(16)}`
      );
    },
    [applyMutationResult, getWorkerClient]
  );

  const handleRevertPatch = useCallback(
    async (va: number) => {
      const client = getWorkerClient();
      const res = await client.revertPatch(va);
      await applyMutationResult(res, va, `Reverted patch at 0x${va.toString(16)}`);
    },
    [applyMutationResult, getWorkerClient]
  );

  const handleRevertAllPatches = useCallback(async () => {
    const client = getWorkerClient();
    const res = await client.revertAllPatches();
    await applyMutationResult(res, selectedVa, 'Reverted all patches to pristine image bytes');
  }, [applyMutationResult, getWorkerClient, selectedVa]);

  const handleStaticUnpack = useCallback(async () => {
    const client = getWorkerClient();
    const parentSha = meta?.sha256;
    const parentName = meta?.fileName;
    setIsLoadingBinary(true);
    try {
      const { meta: unpackedMeta, epoch } = await client.staticUnpack();
      if (unpackedMeta) {
        const unpackedBytes = await client.getPristineBytes();
        setSampleId(`saved:${unpackedMeta.sha256}`);
        await adoptLoadedMetadata(client, unpackedMeta, epoch, unpackedBytes, {
          isUnpackedCreation: true,
          parentSha256: parentSha,
          parentFileName: parentName,
        });
        if (parentSha) {
          linkParentToUnpackedWorkspace(parentSha, unpackedMeta.sha256, unpackedMeta.fileName);
          setSavedWorkspaces(listSavedWorkspaces());
        }
        setActiveTab('prerequisites');
        setStatusNotice(
          `Recovered & saved unpacked executable ${unpackedMeta.fileName} at OEP 0x${unpackedMeta.entryPointVa.toString(16)}`
        );
      } else {
        setStatusNotice('Image does not contain an unpackable UPX1 stream.');
      }
    } finally {
      if (!client.isDisposed && workerRef.current === client) {
        setIsLoadingBinary(false);
      }
    }
  }, [adoptLoadedMetadata, getWorkerClient, meta?.fileName, meta?.sha256]);

  const handleTraceStateDependency = useCallback(
    async (query: string): Promise<StartupDependencyTrace | null> => {
      return getWorkerClient().traceStateDependency(query);
    },
    [getWorkerClient]
  );

  const handleBypassEnablerGate = useCallback(
    async (writer: StartupStateWriter): Promise<boolean> => {
      if (writer.enablerGateVa === undefined) return false;
      const client = getWorkerClient();
      const gateSize = writer.enablerGateSize ?? 2;
      const jumpsToAccept = writer.enablerPolarity === 'jumps_to_accept';
      const res = await client.bypassEnablerGate(
        writer.enablerGateVa,
        gateSize,
        jumpsToAccept,
        `Bypass enabler gate in ${writer.functionName} (enables state writer)`
      );
      if (!res) return false;
      await applyMutationResult(
        res,
        writer.enablerGateVa,
        `Auto-bypassed upstream enabler gate at 0x${writer.enablerGateVa.toString(16)} (${writer.functionName})`
      );
      return true;
    },
    [applyMutationResult, getWorkerClient]
  );

  const handleOpenExportModal = useCallback(async () => {
    const client = getWorkerClient();
    const exported = await client.exportPatchBundle();
    if (exported) {
      setExportModalData(exported);
    }
  }, [getWorkerClient]);

  const handleRebuildExportBundle = useCallback(
    async (options: PatchBundleExportOptions) => {
      const client = getWorkerClient();
      const exported = await client.exportPatchBundle(options);
      if (exported) {
        setExportModalData(exported);
      }
    },
    [getWorkerClient]
  );

  const handleRunSnippetEmulation = useCallback(
    async (req: SnippetEmulationRequest): Promise<SnippetEmulationResult | null> => {
      const res = await getWorkerClient().emulateSnippet(req);
      if (res) {
        setLastEmulationResult(res);
      }
      return res;
    },
    [getWorkerClient]
  );

  const handleTestUnpackedExecution = useCallback(
    async (
      usePackedOnlyFallback: boolean,
      options?: PatchBundleExportOptions
    ): Promise<UnpackedPatchRunResult | null> => {
      return getWorkerClient().testUnpackedPatchExecution(usePackedOnlyFallback, options);
    },
    [getWorkerClient]
  );

  // Deterministic static execution trace stepping (Step Into / Step Over / Step Out)
  const executeSimulatedStep = useCallback(
    async (mode: 'into' | 'over' | 'out') => {
      if (!topology || !meta) return;
      const curInsn = findDecodedInstructionAtVa(topology, cpu.rip);
      if (!curInsn) {
        await handleJumpToVa(cpu.rip);
        return;
      }

      let nextRip = curInsn.va + curInsn.size;
      let nextRsp = cpu.rsp;
      let nextRbp = cpu.rbp;
      let nextRax = cpu.rax;
      let nextZf = cpu.zf;

      if (curInsn.mnemonic === 'push') {
        nextRsp -= 8;
      } else if (curInsn.mnemonic === 'pop') {
        nextRsp += 8;
      } else if (curInsn.mnemonic === 'mov' && curInsn.operands === 'rbp, rsp') {
        nextRbp = nextRsp;
      } else if (curInsn.mnemonic === 'sub' && curInsn.operands.startsWith('rsp,')) {
        const imm = parseInt(curInsn.operands.split(',')[1]?.trim().replace(/^0x/, '') ?? '0', 16);
        if (!Number.isNaN(imm)) nextRsp -= imm;
      } else if (curInsn.mnemonic === 'add' && curInsn.operands.startsWith('rsp,')) {
        const imm = parseInt(curInsn.operands.split(',')[1]?.trim().replace(/^0x/, '') ?? '0', 16);
        if (!Number.isNaN(imm)) nextRsp += imm;
      } else if (curInsn.mnemonic === 'xor' && curInsn.operands.startsWith('eax, eax')) {
        nextRax = 0;
        nextZf = true;
      } else if (curInsn.mnemonic === 'test' || curInsn.mnemonic === 'cmp') {
        nextZf = nextRax === 0;
      }

      if (mode === 'into') {
        if (
          (curInsn.flow === 'call' || curInsn.flow === 'jmp') &&
          curInsn.targetVa !== undefined &&
          meta.sections.some(
            (s) =>
              curInsn.targetVa! >= s.virtualAddress &&
              curInsn.targetVa! < s.virtualAddress + s.virtualSize &&
              s.executable
          )
        ) {
          if (curInsn.flow === 'call') nextRsp -= 8;
          nextRip = curInsn.targetVa;
        } else if (curInsn.flow === 'jcc' && curInsn.targetVa !== undefined) {
          const take =
            (curInsn.mnemonic === 'je' && nextZf) ||
            (curInsn.mnemonic === 'jne' && !nextZf);
          if (take) nextRip = curInsn.targetVa;
        }
      } else if (mode === 'out') {
        const owning = meta.functions.find(
          (f) => cpu.rip >= f.va && cpu.rip < f.va + Math.max(f.size, 64)
        );
        if (owning) {
          nextRip = owning.va + Math.max(owning.size - 1, 1);
        }
      }

      setCpu((prev) => ({
        ...prev,
        rip: nextRip,
        rsp: nextRsp,
        rbp: nextRbp,
        rax: nextRax,
        zf: nextZf,
        stepCount: prev.stepCount + 1,
      }));
      await handleJumpToVa(nextRip);
    },
    [topology, meta, cpu, findDecodedInstructionAtVa, handleJumpToVa]
  );

  const minimapModel = useMemo(() => {
    if (!meta || !topology) {
      return { binCount: 96, totalRows: 1, bins: [], orderedBreakpoints: [] };
    }
    void topologyVersion;
    return buildMinimapModel(meta, topology, breakpoints, patches, selectedVa, 96);
  }, [meta, topology, topologyVersion, breakpoints, patches, selectedVa]);

  // 5 Primary Navigation Links for the 3-Zone Top Bar
  const primaryNavLinks: Array<{ id: RepresentationTab; label: string }> = [
    { id: 'assembly', label: 'Disassembly' },
    { id: 'pseudocode', label: 'Decompiler' },
    { id: 'cfg', label: 'CFG' },
    { id: 'emulator', label: 'Emulator' },
    { id: 'prerequisites', label: 'Triage' },
  ];

  // Secondary Analytical Views accessible from the Workflow Toolbar
  const secondaryTools: Array<{ id: RepresentationTab; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'diff', label: 'Patch Diff' },
    { id: 'hex', label: 'Hex' },
    { id: 'signatures', label: 'Signatures' },
  ];

  const patchedPrereqCount = meta
    ? meta.prerequisites.filter((r) => r.status !== 'Enforced').length
    : 0;
  const enabledPatchCount = patches.filter((p) => p.enabled).length;

  const savedUnpackedCreation = useMemo(() => {
    if (!meta) return null;
    const ownSummary = savedWorkspaces.find((w) => w.sha256 === meta.sha256);
    if (ownSummary?.linkedUnpackedSha256 && ownSummary.linkedUnpackedFileName) {
      return {
        sha256: ownSummary.linkedUnpackedSha256,
        fileName: ownSummary.linkedUnpackedFileName,
      };
    }
    const child = savedWorkspaces.find(
      (w) => w.isUnpackedCreation && w.parentSha256 === meta.sha256
    );
    if (child) {
      return { sha256: child.sha256, fileName: child.fileName };
    }
    return null;
  }, [meta, savedWorkspaces]);

  const savedCustomWorkspaces = useMemo(() => {
    const sampleNames = new Set(SAMPLE_BINARIES.map((s) => s.name));
    return savedWorkspaces.filter(
      (w) => w.isUnpackedCreation || !sampleNames.has(w.fileName)
    );
  }, [savedWorkspaces]);

  const renderCfgPane = (embeddedSplit: boolean) => {
    if (!meta) return null;
    return (
      <ControlFlowGraphView
        functions={meta.functions}
        activeFunctionVa={enclosingFunctionVa}
        selectedVa={selectedVa}
        model={cfgModel}
        displayMode={cfgDisplayMode}
        hasEmulationResult={lastEmulationResult !== null}
        overlayEmulation={overlayEmulationInCfg}
        embeddedSplit={embeddedSplit}
        onChangeDisplayMode={setCfgDisplayMode}
        onSelectFunction={(fnVa) => {
          void handleJumpToVa(fnVa);
        }}
        onSelectVa={(va) => {
          void handleJumpToVa(va);
        }}
        onOpenPatchStudio={(va) => void handleOpenPatchStudio(va)}
        onEmulateFunction={(fnVa) => handleEmulateAtVa(fnVa)}
        onToggleOverlayEmulation={() => setOverlayEmulationInCfg((v) => !v)}
        onCloseSplit={embeddedSplit ? () => setSplitCfgOpen(false) : undefined}
      />
    );
  };

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-[var(--ds-bg0)] text-[var(--ds-text)]">
      {/* Strict 1-Row, 3-Zone Top Bar Contract */}
      <header className="flex items-center justify-between gap-8 border-b border-[var(--ds-border)] bg-[var(--ds-header)] px-5 py-2.5">
        {/* Zone 1: Single text element wordmark */}
        <a
          href="#disassembly"
          onClick={(e) => {
            e.preventDefault();
            setActiveTab('assembly');
          }}
          className="text-base font-bold tracking-tight whitespace-nowrap text-[var(--ds-text)] shrink-0"
        >
          DisasmStudio
        </a>

        {/* Zone 2: 5 concise single-line text navigation links */}
        <nav
          aria-label="Primary workbench views"
          className="hidden items-center gap-6 text-xs font-medium md:flex"
        >
          {primaryNavLinks.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`border-b-2 py-1 whitespace-nowrap shrink-0 transition-colors ${
                  active
                    ? 'border-[var(--ds-accent)] font-semibold text-[var(--ds-text)]'
                    : 'border-transparent text-[var(--ds-muted)] hover:border-[var(--ds-border)] hover:text-[var(--ds-text)]'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        {/* Zone 3: 1 primary action */}
        <div className="flex items-center shrink-0">
          {meta?.packer.canStaticUnpack ? (
            <button
              type="button"
              onClick={() => void handleStaticUnpack()}
              className="inline-flex items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-3.5 py-1.5 text-xs font-semibold whitespace-nowrap text-white shrink-0 transition-opacity hover:opacity-90"
            >
              <PackageOpen className="h-3.5 w-3.5" />
              <span>Unpack UPX1</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => void handleOpenExportModal()}
              className="inline-flex items-center gap-1.5 rounded border border-[var(--ds-accent)] bg-[var(--ds-accent)] px-3.5 py-1.5 text-xs font-semibold whitespace-nowrap text-white shrink-0 transition-opacity hover:opacity-90"
            >
              <Download className="h-3.5 w-3.5" />
              <span>
                Export Patched .cmd{enabledPatchCount > 0 ? ` (${enabledPatchCount})` : ''}
              </span>
            </button>
          )}
        </div>
      </header>

      {/* Workspace Toolbar & Guided 5-Stage Engineering Workflow Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--ds-border)] bg-[var(--ds-bg1)] px-3 py-1.5 text-xs xl:flex-nowrap">
        {/* Left: Target Binary Selector + File Open + Collapsible Navigator Toggle */}
        <div className="flex min-w-0 items-center gap-1.5">
          <button
            type="button"
            onClick={() => setLeftNavOpen((v) => !v)}
            aria-label={leftNavOpen ? 'Hide symbol navigator' : 'Show symbol navigator'}
            title={leftNavOpen ? 'Hide Functions & Strings Navigator' : 'Show Functions & Strings Navigator'}
            className="hidden shrink-0 items-center justify-center rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] p-1.5 text-[var(--ds-muted)] hover:text-[var(--ds-text)] md:inline-flex"
          >
            {leftNavOpen ? (
              <PanelLeftClose className="h-3.5 w-3.5" />
            ) : (
              <PanelLeftOpen className="h-3.5 w-3.5" />
            )}
          </button>

          <label htmlFor="target-binary-select" className="sr-only">
            Select target binary image
          </label>
          <select
            id="target-binary-select"
            value={sampleId}
            onChange={(e) => void handleSelectSample(e.target.value)}
            className="w-[185px] truncate rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-1 font-mono text-xs text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none sm:w-[215px]"
          >
            <optgroup label="Sample Binaries">
              {SAMPLE_BINARIES.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.badge} · {s.sizeLabel})
                </option>
              ))}
            </optgroup>
            {savedCustomWorkspaces.length > 0 && (
              <optgroup label="Saved Workspaces & Creations">
                {savedCustomWorkspaces.map((w) => (
                  <option key={w.sha256} value={`saved:${w.sha256}`}>
                    {w.fileName} ({w.isUnpackedCreation ? 'Unpacked' : 'Saved'} · {w.patchCount}P/{w.bookmarkCount}B)
                  </option>
                ))}
              </optgroup>
            )}
            {sampleId === 'custom_upload' && meta && (
              <option value="custom_upload">{meta.fileName} (Uploaded)</option>
            )}
          </select>

          <input
            ref={fileInputRef}
            type="file"
            onChange={(e) => void handleUploadFile(e)}
            className="hidden"
            aria-label="Upload local PE, ELF, Mach-O, or raw binary file"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex shrink-0 items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] px-2 py-1 text-xs font-medium whitespace-nowrap text-[var(--ds-text)] hover:border-[var(--ds-accent)]"
          >
            <FolderOpen className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
            <span>Open</span>
          </button>

          {statusNotice && (
            <div className="hidden max-w-[260px] items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-0.5 text-[11px] text-[var(--ds-muted)] 2xl:inline-flex">
              <span className="truncate" title={statusNotice}>
                {statusNotice}
              </span>
              <button
                type="button"
                onClick={() => setStatusNotice(null)}
                aria-label="Dismiss notice"
                className="shrink-0 text-[var(--ds-faint)] hover:text-[var(--ds-text)]"
              >
                <X className="h-3 w-3" />
              </button>
            </div>
          )}
        </div>

        {/* Center: Guided 5-Stage Workflow Pipeline */}
        <div
          className="hidden shrink-0 items-center gap-0.5 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-1 py-0.5 xl:flex"
          role="group"
          aria-label="Reverse engineering workflow pipeline"
        >
          <button
            type="button"
            onClick={() =>
              meta?.packer.canStaticUnpack ? void handleStaticUnpack() : setActiveTab('overview')
            }
            className={`px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap rounded transition-colors ${
              activeTab === 'overview'
                ? 'bg-[var(--ds-selection)] text-[var(--ds-text)]'
                : meta?.packer.canStaticUnpack
                  ? 'text-[var(--ds-warn)] hover:text-[var(--ds-text)]'
                  : 'text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
            }`}
          >
            01. {meta?.packer.canStaticUnpack ? 'Unpack UPX1' : meta?.unpackProvenance ? 'Unpacked' : 'Target'}
          </button>
          <ChevronRight className="h-3 w-3 shrink-0 text-[var(--ds-faint)]" />
          <button
            type="button"
            onClick={() => setActiveTab('prerequisites')}
            className={`px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap rounded transition-colors ${
              activeTab === 'prerequisites'
                ? 'bg-[var(--ds-selection)] text-[var(--ds-text)]'
                : 'text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
            }`}
          >
            02. Triage ({patchedPrereqCount}/{meta?.prerequisites.length ?? 0})
          </button>
          <ChevronRight className="h-3 w-3 shrink-0 text-[var(--ds-faint)]" />
          <button
            type="button"
            onClick={() => setActiveTab('cfg')}
            className={`px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap rounded transition-colors ${
              activeTab === 'cfg' || activeTab === 'pseudocode'
                ? 'bg-[var(--ds-selection)] text-[var(--ds-text)]'
                : 'text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
            }`}
          >
            03. CFG &amp; IR
          </button>
          <ChevronRight className="h-3 w-3 shrink-0 text-[var(--ds-faint)]" />
          <button
            type="button"
            onClick={() => setActiveTab('emulator')}
            className={`px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap rounded transition-colors ${
              activeTab === 'emulator'
                ? 'bg-[var(--ds-selection)] text-[var(--ds-text)]'
                : 'text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
            }`}
          >
            04. Emulator
          </button>
          <ChevronRight className="h-3 w-3 shrink-0 text-[var(--ds-faint)]" />
          <button
            type="button"
            onClick={() => void handleOpenExportModal()}
            className="rounded px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap text-[var(--ds-accent)] hover:bg-[var(--ds-selection)]"
          >
            05. Export ({enabledPatchCount})
          </button>
        </div>

        {/* Right: Secondary Views, Command Palette, Density, Theme, Inspector Toggle */}
        <div className="flex shrink-0 items-center gap-1.5">
          <div className="flex items-center gap-1" role="group" aria-label="Secondary binary tools">
            {secondaryTools.map((tool) => (
              <button
                key={tool.id}
                type="button"
                onClick={() => setActiveTab(tool.id)}
                className={`rounded border px-2 py-1 text-[11px] font-medium whitespace-nowrap shrink-0 ${
                  activeTab === tool.id
                    ? 'border-[var(--ds-accent)] bg-[var(--ds-selection)] text-[var(--ds-text)]'
                    : 'border-[var(--ds-border)] bg-[var(--ds-bg2)] text-[var(--ds-muted)] hover:text-[var(--ds-text)]'
                }`}
              >
                {tool.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setCommandPaletteOpen(true)}
            aria-label="Open command palette"
            className="inline-flex shrink-0 items-center gap-1 rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-2 py-1 text-[11px] whitespace-nowrap text-[var(--ds-muted)] hover:border-[var(--ds-accent)] hover:text-[var(--ds-text)]"
          >
            <Search className="h-3.5 w-3.5 text-[var(--ds-accent)]" />
            <span className="hidden font-mono text-[10px] text-[var(--ds-faint)] sm:inline">
              Ctrl+K
            </span>
          </button>

          <label htmlFor="density-select" className="sr-only">
            Row density
          </label>
          <select
            id="density-select"
            value={density}
            onChange={(e) => setDensity(e.target.value as RowDensity)}
            className="hidden rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-1.5 py-1 text-[11px] text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none 2xl:inline-block"
          >
            <option value="compact">Compact</option>
            <option value="comfortable">Comfortable</option>
            <option value="spacious">Spacious</option>
          </select>

          <label htmlFor="theme-select" className="sr-only">
            Color theme
          </label>
          <select
            id="theme-select"
            value={theme}
            onChange={(e) => setTheme(e.target.value as ThemeName)}
            className="rounded border border-[var(--ds-border)] bg-[var(--ds-code)] px-1.5 py-1 text-[11px] text-[var(--ds-text)] focus:border-[var(--ds-accent)] focus:outline-none"
          >
            <option value="midnight">Midnight</option>
            <option value="axiom">Axiom</option>
            <option value="slate">Slate</option>
            <option value="light">Light</option>
            <option value="paper">Paper</option>
          </select>

          <button
            type="button"
            onClick={() => setRightInspectorOpen((v) => !v)}
            aria-label={rightInspectorOpen ? 'Hide register inspector' : 'Show register inspector'}
            title={rightInspectorOpen ? 'Hide Registers & Patch Inspector' : 'Show Registers & Patch Inspector'}
            className="hidden shrink-0 items-center justify-center rounded border border-[var(--ds-border)] bg-[var(--ds-bg2)] p-1.5 text-[var(--ds-muted)] hover:text-[var(--ds-text)] xl:inline-flex"
          >
            {rightInspectorOpen ? (
              <PanelRightClose className="h-3.5 w-3.5" />
            ) : (
              <PanelRightOpen className="h-3.5 w-3.5" />
            )}
          </button>
        </div>
      </div>

      {/* Mobile Primary View Switcher (visible only below md breakpoint) */}
      <nav
        aria-label="Mobile workspace switcher"
        className="flex items-center gap-1 overflow-x-auto border-b border-[var(--ds-border)] bg-[var(--ds-panel)] px-3 py-1.5 md:hidden"
      >
        {primaryNavLinks.map((item) => {
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveTab(item.id)}
              className={`rounded px-2.5 py-1 text-xs font-medium whitespace-nowrap shrink-0 ${
                active
                  ? 'bg-[var(--ds-selection)] font-semibold text-[var(--ds-text)]'
                  : 'text-[var(--ds-muted)]'
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </nav>

      {/* 3-Pane Workbench Body: Collapsible Left Navigator | Center Canvas | Collapsible Right Inspector */}
      <div className="flex min-h-0 flex-1 overflow-hidden">
        {meta && leftNavOpen && (
          <div className="hidden h-full w-64 shrink-0 md:block">
            <VirtualizedNavigatorSidebar
              functions={meta.functions}
              strings={meta.strings}
              bookmarks={bookmarks}
              selectedVa={selectedVa}
              entryPointVa={meta.entryPointVa}
              onJumpToVa={(va) => void handleJumpToVa(va)}
              onPatchStringVa={(va) => void handleOpenPatchStudio(va)}
              onAddBookmark={handleAddBookmark}
              onRemoveBookmark={handleRemoveBookmark}
              onUpdateBookmarkLabel={handleUpdateBookmarkLabel}
            />
          </div>
        )}

        <main className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
          {isLoadingBinary || !meta || !topology ? (
            <div className="flex flex-1 items-center justify-center bg-[var(--ds-code)] font-mono text-xs text-[var(--ds-muted)]">
              Decoding binary image and building virtual page topology...
            </div>
          ) : activeTab === 'cfg' ? (
            renderCfgPane(false)
          ) : activeTab === 'assembly' ? (
            <div
              className={`flex min-h-0 flex-1 overflow-hidden ${
                splitCfgOpen
                  ? 'grid grid-cols-1 divide-y divide-[var(--ds-border)] lg:grid-cols-2 lg:divide-x lg:divide-y-0'
                  : 'flex-col'
              }`}
            >
              <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
                <VirtualizedDisassemblyView
                  meta={meta}
                  topology={topology}
                  topologyVersion={topologyVersion}
                  density={density}
                  selectedVa={selectedVa}
                  ripVa={cpu.rip}
                  breakpoints={breakpoints}
                  bookmarks={bookmarks}
                  patches={patches}
                  minimapModel={minimapModel}
                  stackFrameOpen={stackFrameOpen}
                  stackFrameAnalysis={stackFrameAnalysis}
                  onToggleStackFrame={() => setStackFrameOpen((v) => !v)}
                  onSelectInstruction={(va, insn) => {
                    setSelectedVa(va);
                    if (insn) setSelectedInstruction(insn);
                  }}
                  onJumpToVa={(va) => void handleJumpToVa(va)}
                  onRequestPages={handleRequestPages}
                  onToggleBreakpoint={handleToggleBreakpoint}
                  onToggleBookmark={(va) => handleToggleBookmark(va)}
                  onApplyNopPatch={(insn) => void handleApplyNopPatch(insn)}
                  onInvertBranchPatch={(insn) => void handleInvertBranchPatch(insn)}
                  onRevertPatch={(va) => void handleRevertPatch(va)}
                  onEmulateAtVa={handleEmulateAtVa}
                  onOpenPatchStudio={(va) => void handleOpenPatchStudio(va)}
                  splitCfgOpen={splitCfgOpen}
                  onToggleSplitCfg={() => setSplitCfgOpen((v) => !v)}
                  scrollCommand={scrollCommand}
                />
              </div>
              {splitCfgOpen && (
                <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
                  {renderCfgPane(true)}
                </div>
              )}
            </div>
          ) : activeTab === 'emulator' ? (
            <SnippetEmulatorWorkspace
              meta={meta}
              selectedVa={selectedVa}
              initialTargetVa={emulatorTargetVa}
              onRunEmulation={handleRunSnippetEmulation}
              onJumpToVa={(va) => void handleJumpToVa(va)}
            />
          ) : (
            <div
              className={`flex min-h-0 flex-1 overflow-hidden ${
                activeTab === 'pseudocode' && splitCfgOpen
                  ? 'grid grid-cols-1 divide-y divide-[var(--ds-border)] lg:grid-cols-2 lg:divide-x lg:divide-y-0'
                  : 'flex-col'
              }`}
            >
              <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
                <SecondaryWorkspaces
                  activeTab={activeTab}
                  meta={meta}
                  selectedVa={selectedVa}
                  patches={patches}
                  bookmarks={bookmarks}
                  decompileResult={decompileResult}
                  hexSlice={hexSlice}
                  signatureMatches={signatureMatches}
                  splitCfgOpen={splitCfgOpen}
                  savedUnpackedCreation={savedUnpackedCreation}
                  onToggleSplitCfg={() => setSplitCfgOpen((v) => !v)}
                  onOpenPatchStudio={(va) => void handleOpenPatchStudio(va)}
                  onTogglePatchEnabled={(va, enabled) => void handleTogglePatchEnabled(va, enabled)}
                  onRevertAllPatches={() => void handleRevertAllPatches()}
                  onJumpToVa={(va) => void handleJumpToVa(va)}
                  onSelectFunctionForPseudocode={(fnVa) => {
                    setSelectedVa(fnVa);
                    void getWorkerClient()
                      .decompileFunction(fnVa)
                      .then(setDecompileResult)
                      .catch(() => {});
                  }}
                  onRequestHexOffset={(off) => {
                    void getWorkerClient()
                      .readHexSlice(off, 1024)
                      .then(setHexSlice)
                      .catch(() => {});
                  }}
                  onRunSignatureScan={(pat) => {
                    void getWorkerClient()
                      .scanSignature(pat)
                      .then(setSignatureMatches)
                      .catch(() => {});
                  }}
                  onStaticUnpack={() => void handleStaticUnpack()}
                  onApplyPrerequisitePatch={handleApplyPrerequisitePatch}
                  onRevertPatch={(va) => void handleRevertPatch(va)}
                  onOpenExportModal={() => void handleOpenExportModal()}
                  onEmulateAtVa={handleEmulateAtVa}
                  onToggleBookmark={handleToggleBookmark}
                  onTraceStateDependency={handleTraceStateDependency}
                  onBypassEnablerGate={handleBypassEnablerGate}
                  onOpenSavedWorkspace={(sha) => void handleOpenSavedWorkspace(sha)}
                />
              </div>
              {activeTab === 'pseudocode' && splitCfgOpen && (
                <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
                  {renderCfgPane(true)}
                </div>
              )}
            </div>
          )}
        </main>

        {meta && rightInspectorOpen && (
          <div className="hidden h-full w-72 shrink-0 xl:block">
            <InstructionInspectorRail
              arch={meta.arch}
              cpu={cpu}
              selectedInstruction={selectedInstruction}
              breakpoints={breakpoints}
              patches={patches}
              onStepInto={() => void executeSimulatedStep('into')}
              onStepOver={() => void executeSimulatedStep('over')}
              onStepOut={() => void executeSimulatedStep('out')}
              onResetCpu={() => {
                setCpu(createInitialCpuState(meta.entryPointVa));
                void handleJumpToVa(meta.entryPointVa);
              }}
              onJumpToVa={(va) => void handleJumpToVa(va)}
              onToggleBreakpoint={(va) => handleToggleBreakpoint(va)}
              onApplyNopPatch={(insn) => void handleApplyNopPatch(insn)}
              onInvertBranchPatch={(insn) => void handleInvertBranchPatch(insn)}
              onRevertPatch={(va) => void handleRevertPatch(va)}
              onTogglePatchEnabled={(va, enabled) => void handleTogglePatchEnabled(va, enabled)}
              onRevertAllPatches={() => void handleRevertAllPatches()}
              onOpenPatchStudio={(va) => void handleOpenPatchStudio(va)}
              onEmulateAtVa={handleEmulateAtVa}
            />
          </div>
        )}
      </div>

      {/* Command Palette (Ctrl+K) */}
      <CommandPaletteModal
        isOpen={commandPaletteOpen}
        meta={meta}
        selectedVa={selectedVa}
        bookmarks={bookmarks}
        onClose={() => setCommandPaletteOpen(false)}
        onSelectTab={(tab) => setActiveTab(tab)}
        onJumpToVa={(va) => void handleJumpToVa(va)}
        onStaticUnpack={() => void handleStaticUnpack()}
        onOpenExportModal={() => void handleOpenExportModal()}
        onOpenPatchStudio={(va) => void handleOpenPatchStudio(va)}
        onToggleBookmark={(va) => handleToggleBookmark(va)}
      />

      {/* Safe String & Code Patch Studio Modal */}
      {meta && (
        <PatchStudioModal
          isOpen={patchStudioInspection !== null}
          arch={meta.arch}
          sections={meta.sections}
          imageBytesPreview={null}
          inspection={patchStudioInspection}
          onClose={() => setPatchStudioInspection(null)}
          onCommitRawPatch={handleCommitRawPatch}
          onCommitStringPatch={handleCommitStringPatch}
        />
      )}

      {/* Verified patch.cmd + Unpacked Target Runner Modal */}
      {exportModalData && (
        <PatchCmdExportModal
          bundle={exportModalData.bundle}
          patchedBinaryBytes={exportModalData.patchedBinaryBytes}
          patches={patches}
          onRebuildBundle={handleRebuildExportBundle}
          onTestUnpackedExecution={handleTestUnpackedExecution}
          onClose={() => setExportModalData(null)}
        />
      )}
    </div>
  );
};

export default App;
