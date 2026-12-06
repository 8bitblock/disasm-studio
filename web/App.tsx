import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown } from 'lucide-react';
import {
  AddressSpace,
  AntiDebugPolicyState,
  BinaryDocument,
  BreakpointEntry,
  BreakpointState,
  DecodedInstruction,
  DecoderEngine,
  FeatureWorkspace,
  LiveRegisters,
  LiveSessionState,
  PatchRecord,
  Representation,
  ThemeName,
  UiDensity,
  WorkflowPreset,
} from './types';
import { SAMPLE_BINARIES } from './engine/sampleBinaries';
import { parseBinaryDocument, RawLoadOptions } from './engine/peElfLoader';
import { formatVa } from './engine/x86Decoder';
import { evaluateBranchAtPausedRip } from './engine/analysisEngine';
import {
  repackDocumentForTesting,
  RepackOptions,
  unpackDocumentWithContext,
} from './engine/unpackAndRequirements';
import { BinaryViewWorkspace } from './components/BinaryViewWorkspace';
import { SpecialistWorkspaces } from './components/SpecialistWorkspaces';
import { CommandPaletteModal } from './components/CommandPaletteModal';
import { NativeDialogs, NativeModalId } from './components/NativeDialogs';

const TOP_LEVEL_TABS: FeatureWorkspace[] = [
  FeatureWorkspace.Projects,
  FeatureWorkspace.Communications,
  FeatureWorkspace.SigScanner,
  FeatureWorkspace.BinaryView,
  FeatureWorkspace.MemoryTools,
  FeatureWorkspace.BinaryDiff,
  FeatureWorkspace.BinaryTech,
  FeatureWorkspace.Cortex,
  FeatureWorkspace.Prism,
  FeatureWorkspace.Sources,
];

const ZOOM_LEVELS = [75, 90, 100, 110, 125, 150] as const;

const DEFAULT_ANTI_DEBUG_POLICY: AntiDebugPolicyState = {
  preserveCodeIntegrity: false,
  hideBeingDebugged: true,
  normalizeProcessHeap: true,
  hideProcessDebugQueries: true,
  neutralizeInvalidHandleClose: true,
  maskDebugRegisters: true,
  interceptDirectSyscalls: false,
  byteCleanNtdllDrHooks: true,
  pinnedDirectSyscallRvas: '',
};

function createInitialLiveSession(
  doc: BinaryDocument,
  pid = 4240,
  prevPolicy?: AntiDebugPolicyState
): LiveSessionState {
  const defaultRip =
    doc.name === 'activation_demo.exe'
      ? 0x0000000140001018n
      : doc.vaToInsnIndex.has(0x0000000140001017n)
        ? 0x0000000140001017n
        : doc.entryPointVa;

  const rcxDefault = doc.strings[1]?.va ?? 0x0000000140004020n;
  const rdxDefault = doc.strings[2]?.va ?? 0x0000000140003024n;

  return {
    attached: true,
    paused: true,
    pid,
    tid: 4812,
    sessionId: 2,
    lastEvent: `EXCEPTION_BREAKPOINT @ 0x${defaultRip.toString(16).toUpperCase()}`,
    ripVa: defaultRip,
    registers: {
      RAX: 1n,
      RBX: 0n,
      RCX: rcxDefault,
      RDX: rdxDefault,
      RSI: 0n,
      RDI: 0n,
      RBP: 0x000000000014fdb0n,
      RSP: 0x000000000014fd80n,
      RIP: defaultRip,
      R8: 0n,
      R9: 0n,
      R10: 0n,
      R11: 0x0000000000000246n,
      R12: 0n,
      R13: 0n,
      R14: 0n,
      R15: 0n,
      RFL: 0x0000000000000204n,
      ZF: 0,
      CF: 0,
      SF: 0,
      OF: 0,
      PF: 1,
      DF: 0,
    },
    changedRegs: ['RAX', 'RIP'],
    traceEnabled: false,
    tracedVas: new Set<string>(),
    threads: [
      { tid: 4812, rip: defaultRip, name: 'MainThread', suspended: false },
      { tid: 5104, rip: 0x00007ff810240194n, name: 'ntdll!TppWorkerThread', suspended: false },
    ],
    modules: [
      {
        name: doc.name,
        base: doc.imageBase,
        size: Math.max(0x6000, doc.workingBytes.length),
        path: `C:\\Targets\\${doc.name}`,
        isMain: true,
      },
      {
        name: 'KERNEL32.DLL',
        base: 0x00007ff810000000n,
        size: 0x000be000,
        path: 'C:\\Windows\\System32\\kernel32.dll',
        isMain: false,
      },
      {
        name: 'ntdll.dll',
        base: 0x00007ff810200000n,
        size: 0x00214000,
        path: 'C:\\Windows\\System32\\ntdll.dll',
        isMain: false,
      },
      {
        name: 'ucrtbase.dll',
        base: 0x00007ff80ee00000n,
        size: 0x00100000,
        path: 'C:\\Windows\\System32\\ucrtbase.dll',
        isMain: false,
      },
    ],
    debugOutput: [
      `[session 2] Attached to ${doc.name} (PID ${pid}, x64)`,
      `[loader] Mapped ImageBase 0x${doc.imageBase.toString(16).toUpperCase()} (${doc.sections.length} sections)`,
      `[break] Thread 4812 stopped at 0x${defaultRip.toString(16).toUpperCase()}`,
    ],
    watchExpressions: ['[RCX]', '[RDX]', 'RAX'],
    antiDebugPolicy: prevPolicy ?? DEFAULT_ANTI_DEBUG_POLICY,
    callStack: [
      {
        frame: 0,
        funcName: doc.functions[0]?.defaultName ?? 'entry',
        va: defaultRip,
        returnVa: 0x000000014000133cn,
      },
      {
        frame: 1,
        funcName: 'KERNEL32!BaseThreadInitThunk',
        va: 0x00007ff810001020n,
        returnVa: 0x00007ff810240010n,
      },
    ],
    serverWatchActive: true,
    networkEvents: [
      {
        id: 1,
        api: 'WINHTTP!WinHttpSendRequest',
        endpoint: 'https://auth.example.internal/v1/verify',
        direction: 'Request',
        bytes: 148,
        status: '200 OK (transport only — not license proof)',
        callerVa: doc.entryPointVa,
      },
    ],
  };
}

export const App: React.FC = () => {
  const [documents, setDocuments] = useState<BinaryDocument[]>(() => {
    const initialSpec = SAMPLE_BINARIES[0];
    return [parseBinaryDocument(initialSpec.name, initialSpec.buildBytes())];
  });
  const [activeDocIdx, setActiveDocIdx] = useState(0);

  const doc = documents[Math.min(activeDocIdx, documents.length - 1)];

  // Native Dear ImGui Theme / Density / Zoom / Decoder state (src/Ui/Theme.cpp)
  const [theme, setTheme] = useState<ThemeName>(ThemeName.Midnight);
  const [density, setDensity] = useState<UiDensity>(UiDensity.Compact);
  const [zoom, setZoom] = useState<number>(100);
  const [decoder, setDecoder] = useState<DecoderEngine>(DecoderEngine.Zydis);

  // Top-level workspace & Binary View state
  const [feature, setFeature] = useState<FeatureWorkspace>(FeatureWorkspace.BinaryView);
  const [representation, setRepresentation] = useState<Representation>(Representation.LiveAssembly);
  const [, setPreset] = useState<WorkflowPreset>(WorkflowPreset.Debug);
  const [space, setSpace] = useState<AddressSpace>(AddressSpace.LIVE);

  const [selectedRow, setSelectedRow] = useState<number>(() => {
    const idx = doc.vaToInsnIndex.get(0x0000000140001018n);
    return idx ?? 0;
  });

  const [navHistory, setNavHistory] = useState<{ past: bigint[]; future: bigint[] }>({
    past: [],
    future: [],
  });

  const [breakpoints, setBreakpoints] = useState<Record<string, BreakpointEntry>>({
    '140001011': { state: BreakpointState.Armed, hitCount: 1 },
    '140001018': { state: BreakpointState.Conditional, condition: 'RAX == 0', hitCount: 0 },
    '140001030': { state: BreakpointState.Saved, hitCount: 0 },
    '14000104a': { state: BreakpointState.Disabled, hitCount: 0 },
    '140001200': { state: BreakpointState.Hardware, hwSlot: 'DR0', hwKind: 'exec', hitCount: 0 },
  });

  const [live, setLive] = useState<LiveSessionState>(() => createInitialLiveSession(doc));

  // BinaryView dockable panes
  const [detailTab, setDetailTab] = useState<string>('Breakpoints');
  const [leftRailOpen, setLeftRailOpen] = useState(true);
  const [bottomDrawerOpen, setBottomDrawerOpen] = useState(true);
  const [rightRailOpen, setRightRailOpen] = useState(true);

  // Header & Toolbar popups + Modals
  const [activeMenu, setActiveMenu] = useState<'file' | 'view' | 'debug' | 'help' | null>(null);
  const [docCapsuleOpen, setDocCapsuleOpen] = useState(false);
  const [gotoPresetsOpen, setGotoPresetsOpen] = useState(false);
  const [threadPopupOpen, setThreadPopupOpen] = useState(false);
  const [toolbarMoreOpen, setToolbarMoreOpen] = useState(false);
  const [toolbarGotoHex, setToolbarGotoHex] = useState('0x140001018');

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteInitialQuery, setPaletteInitialQuery] = useState('');
  const [activeModal, setActiveModal] = useState<NativeModalId>(null);
  const [cortexSeedQuery, setCortexSeedQuery] = useState<string>('');
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const noticeTimerRef = useRef<number | null>(null);

  const showNotice = useCallback((msg: string) => {
    setStatusNotice(msg);
    if (noticeTimerRef.current !== null) {
      window.clearTimeout(noticeTimerRef.current);
    }
    noticeTimerRef.current = window.setTimeout(() => setStatusNotice(null), 5000);
  }, []);

  const closeChromePopups = useCallback(() => {
    setActiveMenu(null);
    setDocCapsuleOpen(false);
    setGotoPresetsOpen(false);
    setThreadPopupOpen(false);
    setToolbarMoreOpen(false);
  }, []);

  // Sync theme/density/zoom onto documentElement so portals/popups also inherit variables
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    document.documentElement.setAttribute('data-density', density);
    document.documentElement.setAttribute('data-zoom', String(zoom));
  }, [theme, density, zoom]);

  const rebuildActiveDocument = useCallback(
    (
      updater: (prev: BinaryDocument) => {
        patchSets?: BinaryDocument['patchSets'];
        patches?: PatchRecord[];
        userComments?: Record<string, string>;
        userRenames?: Record<string, string>;
        bookmarks?: BinaryDocument['bookmarks'];
        notes?: string;
      }
    ) => {
      setDocuments((prevDocs) =>
        prevDocs.map((d, idx) => {
          if (idx !== activeDocIdx) return d;
          const nextMeta = updater(d);
          return parseBinaryDocument(
            d.name,
            d.originalBytes,
            { arch: d.arch, imageBase: d.imageBase, entryPointVa: d.entryPointVa },
            {
              patchSets: nextMeta.patchSets ?? d.patchSets,
              patches: nextMeta.patches ?? d.patches,
              userComments: nextMeta.userComments ?? d.userComments,
              userRenames: nextMeta.userRenames ?? d.userRenames,
              bookmarks: nextMeta.bookmarks ?? d.bookmarks,
              notes: nextMeta.notes ?? d.notes,
            },
            d.unpackProvenance,
            d.repackProvenance
          );
        })
      );
    },
    [activeDocIdx]
  );

  const navigateVa = useCallback(
    (targetVa: bigint, recordHistory = true) => {
      const currentInsn = doc.instructions[selectedRow];
      let resolvedIdx = doc.vaToInsnIndex.get(targetVa);
      if (resolvedIdx === undefined) {
        const near = doc.instructions.findIndex(
          (ins) => targetVa >= ins.va && targetVa < ins.va + BigInt(ins.size)
        );
        if (near >= 0) resolvedIdx = near;
      }
      if (resolvedIdx !== undefined) {
        if (recordHistory && currentInsn && currentInsn.va !== targetVa) {
          setNavHistory((h) => ({ past: [...h.past.slice(-30), currentInsn.va], future: [] }));
        }
        setSelectedRow(resolvedIdx);
        setToolbarGotoHex(`0x${targetVa.toString(16).toUpperCase()}`);
      } else {
        showNotice(
          `VA 0x${targetVa.toString(16).toUpperCase()} is outside decoded instructions; inspect in Hex view.`
        );
      }
    },
    [doc, selectedRow, showNotice]
  );

  const navBack = useCallback(() => {
    setNavHistory((h) => {
      if (h.past.length === 0) return h;
      const prevVa = h.past[h.past.length - 1];
      const curVa = doc.instructions[selectedRow]?.va;
      const idx = doc.vaToInsnIndex.get(prevVa);
      if (idx !== undefined) setSelectedRow(idx);
      return {
        past: h.past.slice(0, -1),
        future: curVa !== undefined ? [curVa, ...h.future] : h.future,
      };
    });
  }, [doc, selectedRow]);

  const navForward = useCallback(() => {
    setNavHistory((h) => {
      if (h.future.length === 0) return h;
      const nextVa = h.future[0];
      const curVa = doc.instructions[selectedRow]?.va;
      const idx = doc.vaToInsnIndex.get(nextVa);
      if (idx !== undefined) setSelectedRow(idx);
      return {
        past: curVa !== undefined ? [...h.past, curVa] : h.past,
        future: h.future.slice(1),
      };
    });
  }, [doc, selectedRow]);

  const openDocumentOrActivate = useCallback(
    (newDoc: BinaryDocument, pid = 4240) => {
      setDocuments((prev) => {
        const existingIdx = prev.findIndex((x) => x.hash === newDoc.hash && x.name === newDoc.name);
        if (existingIdx >= 0) {
          setActiveDocIdx(existingIdx);
          return prev;
        }
        const capped = prev.length >= 8 ? [...prev.slice(1), newDoc] : [...prev, newDoc];
        setActiveDocIdx(capped.length - 1);
        return capped;
      });
      const entryRow =
        newDoc.name === 'activation_demo.exe'
          ? newDoc.vaToInsnIndex.get(0x0000000140001018n) ?? 0
          : newDoc.vaToInsnIndex.get(newDoc.entryPointVa) ?? 0;
      setSelectedRow(entryRow);
      setLive((prev) => createInitialLiveSession(newDoc, pid, prev.antiDebugPolicy));
      setToolbarGotoHex(`0x${newDoc.entryPointVa.toString(16).toUpperCase()}`);
    },
    []
  );

  const handleLoadSample = useCallback(
    (sampleId: string, attachLive = false, pid = 4240) => {
      const spec = SAMPLE_BINARIES.find((s) => s.id === sampleId);
      if (!spec) return;
      const parsed = parseBinaryDocument(spec.name, spec.buildBytes());
      openDocumentOrActivate(parsed, pid);
      if (attachLive) {
        setRepresentation(Representation.LiveAssembly);
        setSpace(AddressSpace.LIVE);
      } else if (parsed.packer.verdict === 'Packed') {
        setRepresentation(Representation.Overview);
        setSpace(AddressSpace.FILE);
      } else {
        setRepresentation(Representation.Assembly);
        setSpace(AddressSpace.FILE);
      }
      showNotice(`Opened ${spec.name} (${parsed.format}).`);
    },
    [openDocumentOrActivate, showNotice]
  );

  const handleOpenUploadedBytes = useCallback(
    (name: string, bytes: Uint8Array, rawOpts?: RawLoadOptions) => {
      const parsed = parseBinaryDocument(name, bytes, rawOpts);
      openDocumentOrActivate(parsed);
      setFeature(FeatureWorkspace.BinaryView);
      setRepresentation(Representation.Overview);
      setSpace(AddressSpace.FILE);
      showNotice(`Loaded ${name} (${parsed.format}, ${bytes.length.toLocaleString()} bytes).`);
    },
    [openDocumentOrActivate, showNotice]
  );

  const handleUnpackCurrentDocument = useCallback(() => {
    const res = unpackDocumentWithContext(doc, parseBinaryDocument);
    if (!res) {
      showNotice('Active image has no statically recoverable UPX1 or embedded PE stream.');
      return;
    }
    const { unpackedDoc, summaryToast } = res;
    openDocumentOrActivate(unpackedDoc, 7304);
    setFeature(FeatureWorkspace.BinaryView);
    setRepresentation(Representation.Assembly);
    setSpace(AddressSpace.FILE);
    setBreakpoints((prev) => ({
      ...prev,
      '140001010': { state: BreakpointState.Armed, hitCount: 0 },
      '14000101d': { state: BreakpointState.Armed, hitCount: 0 },
    }));
    showNotice(summaryToast);
  }, [doc, openDocumentOrActivate, showNotice]);

  const handleRepackDocument = useCallback(
    (opts: RepackOptions, afterAction: 'openLive' | 'download') => {
      const res = repackDocumentForTesting(doc, parseBinaryDocument, opts);
      if (!res) {
        showNotice('Active image is already packed — unpack first before repacking.');
        return;
      }
      const { repackedDoc, summaryToast } = res;
      openDocumentOrActivate(repackedDoc, 7820);
      setFeature(FeatureWorkspace.BinaryView);
      setRepresentation(Representation.LiveAssembly);
      setSpace(AddressSpace.LIVE);

      if (repackedDoc.repackProvenance) {
        const oepKey = repackedDoc.repackProvenance.targetOepVa.toString(16);
        setBreakpoints((prev) => ({
          ...prev,
          [oepKey]: {
            state: BreakpointState.Hardware,
            hwSlot: 'DR0',
            hwKind: 'exec',
            hitCount: 0,
          },
        }));
      }

      if (afterAction === 'download') {
        const copy = new Uint8Array(repackedDoc.workingBytes);
        const blob = new Blob([copy], { type: 'application/octet-stream' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = repackedDoc.name;
        a.click();
        URL.revokeObjectURL(url);
      }

      showNotice(summaryToast);
    },
    [doc, openDocumentOrActivate, showNotice]
  );

  const handleApplyPreset = useCallback((p: WorkflowPreset) => {
    setPreset(p);
    if (p === WorkflowPreset.Compare) {
      setFeature(FeatureWorkspace.BinaryDiff);
      return;
    }
    setFeature(FeatureWorkspace.BinaryView);
    if (p === WorkflowPreset.Analyze) {
      setRepresentation(Representation.Assembly);
      setSpace(AddressSpace.FILE);
      setDetailTab('Triage');
    } else if (p === WorkflowPreset.Debug) {
      setRepresentation(Representation.LiveAssembly);
      setSpace(AddressSpace.LIVE);
      setDetailTab('Breakpoints');
    } else if (p === WorkflowPreset.Memory) {
      setRepresentation(Representation.Hex);
      setSpace(AddressSpace.FILE);
      setDetailTab('Patches');
    }
  }, []);

  const handleDebugCommand = useCallback(
    (cmd: 'continue' | 'stepInto' | 'stepOver' | 'stepOut' | 'runToCursor' | 'trace') => {
      if (cmd === 'trace') {
        setLive((prev) => {
          const next = !prev.traceEnabled;
          const nextSet = new Set(prev.tracedVas);
          if (next) nextSet.add(prev.ripVa.toString(16));
          showNotice(next ? 'Trace coverage active.' : 'Trace coverage stopped.');
          return { ...prev, traceEnabled: next, tracedVas: nextSet };
        });
        return;
      }

      // Launch if detached and user clicks Launch/Continue
      if (!live.attached && cmd === 'continue') {
        setLive((prev) => ({
          ...prev,
          attached: true,
          paused: true,
          lastEvent: `CREATE_PROCESS_DEBUG_EVENT @ 0x${prev.ripVa.toString(16).toUpperCase()}`,
        }));
        setSpace(AddressSpace.LIVE);
        if (feature === FeatureWorkspace.BinaryView) {
          setRepresentation(Representation.LiveAssembly);
        }
        showNotice(`Launched & attached to ${doc.name} (PID ${live.pid}).`);
        return;
      }

      if (!live.attached) {
        showNotice('No target attached. Click Launch & Debug first.');
        return;
      }

      if (space !== AddressSpace.LIVE) {
        setSpace(AddressSpace.LIVE);
      }

      if (cmd === 'continue') {
        setLive((prev) => {
          const nextPaused = !prev.paused;
          return {
            ...prev,
            paused: nextPaused,
            lastEvent: nextPaused
              ? `Manual Break @ 0x${prev.ripVa.toString(16).toUpperCase()}`
              : 'Target Running',
          };
        });
        return;
      }

      if (!live.paused) return;

      const curIdx = doc.vaToInsnIndex.get(live.ripVa) ?? selectedRow;
      const curInsn = doc.instructions[curIdx];
      if (!curInsn) return;

      let nextRip = curInsn.va + BigInt(curInsn.size);
      let nextStack = [...live.callStack];
      let nextRax = live.registers.RAX;
      let nextZf = live.registers.ZF;

      if (cmd === 'runToCursor') {
        const selInsn = doc.instructions[selectedRow];
        if (selInsn) nextRip = selInsn.va;
      } else if (cmd === 'stepOut') {
        if (nextStack.length > 1 && doc.vaToInsnIndex.has(nextStack[0].returnVa)) {
          nextRip = nextStack[0].returnVa;
          nextStack = nextStack.slice(1);
        } else {
          const fn = doc.functions.find((f) => f.va === curInsn.functionVa);
          if (fn) nextRip = fn.endVa;
        }
      } else if (
        cmd === 'stepInto' &&
        curInsn.callTargetVa !== undefined &&
        doc.vaToInsnIndex.has(curInsn.callTargetVa)
      ) {
        const calleeFn = doc.functions.find((f) => f.va === curInsn.callTargetVa);
        nextStack = [
          {
            frame: 0,
            funcName: calleeFn?.defaultName ?? `sub_${curInsn.callTargetVa.toString(16)}`,
            va: curInsn.callTargetVa,
            returnVa: curInsn.va + BigInt(curInsn.size),
          },
          ...nextStack.map((f, idx) => ({ ...f, frame: idx + 1 })),
        ];
        nextRip = curInsn.callTargetVa;
      } else if (curInsn.isConditionalBranch && curInsn.branchTargetVa !== undefined) {
        const ev = evaluateBranchAtPausedRip(curInsn, live);
        if (ev.known && ev.taken) {
          nextRip = curInsn.branchTargetVa;
        }
      } else if (curInsn.mnemonic === 'jmp' && curInsn.branchTargetVa !== undefined) {
        nextRip = curInsn.branchTargetVa;
        // Live stub tail-jump -> OEP transition on packed / repacked images!
        if (!doc.vaToInsnIndex.has(nextRip) && doc.packer.canStaticUnpack) {
          const liveUnpacked = unpackDocumentWithContext(doc, parseBinaryDocument);
          if (liveUnpacked) {
            const { unpackedDoc } = liveUnpacked;
            openDocumentOrActivate(unpackedDoc, live.pid);
            setRepresentation(Representation.LiveAssembly);
            setSpace(AddressSpace.LIVE);
            showNotice(
              `Stub tail jump -> OEP 0x${formatVa(unpackedDoc.entryPointVa, unpackedDoc.arch)} reached; continuing live session in decompressed image.`
            );
            return;
          }
        }
      } else if (curInsn.mnemonic === 'ret') {
        if (nextStack.length > 1 && doc.vaToInsnIndex.has(nextStack[0].returnVa)) {
          nextRip = nextStack[0].returnVa;
          nextStack = nextStack.slice(1);
        } else {
          nextRip = doc.entryPointVa;
        }
      } else if (curInsn.mnemonic === 'xor' && curInsn.operandsText === 'eax, eax') {
        nextRax = 0n;
        nextZf = 1;
      } else if (curInsn.mnemonic === 'mov' && curInsn.operandsText === 'eax, 1') {
        nextRax = 1n;
      }

      const nextRowIdx = doc.vaToInsnIndex.get(nextRip);
      if (nextRowIdx !== undefined) {
        setSelectedRow(nextRowIdx);
      }
      setToolbarGotoHex(`0x${nextRip.toString(16).toUpperCase()}`);

      const hitKey = nextRip.toString(16);
      setBreakpoints((prev) => {
        const hitBp = prev[hitKey];
        if (
          !hitBp ||
          (hitBp.state !== BreakpointState.Armed &&
            hitBp.state !== BreakpointState.Hardware &&
            hitBp.state !== BreakpointState.Conditional)
        ) {
          return prev;
        }
        return {
          ...prev,
          [hitKey]: { ...hitBp, hitCount: hitBp.hitCount + 1 },
        };
      });

      setLive((prev) => {
        const nextTraced = new Set(prev.tracedVas);
        if (prev.traceEnabled) {
          nextTraced.add(curInsn.va.toString(16));
          nextTraced.add(nextRip.toString(16));
        }
        return {
          ...prev,
          ripVa: nextRip,
          lastEvent: `EXCEPTION_SINGLE_STEP @ 0x${nextRip.toString(16).toUpperCase()}`,
          registers: {
            ...prev.registers,
            RIP: nextRip,
            RAX: nextRax,
            ZF: nextZf,
          },
          threads: prev.threads.map((th) =>
            th.tid === prev.tid ? { ...th, rip: nextRip } : th
          ),
          changedRegs: nextRax !== prev.registers.RAX ? ['RAX', 'RIP'] : ['RIP'],
          callStack: nextStack,
          tracedVas: nextTraced,
        };
      });
    },
    [doc, feature, live, openDocumentOrActivate, selectedRow, showNotice, space]
  );

  const handleExportBinary = useCallback(() => {
    const copy = new Uint8Array(doc.workingBytes);
    const blob = new Blob([copy], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const isAlreadyTagged = /\.(repacked|unpacked)\./i.test(doc.name);
    a.download = doc.patches.length > 0 && !isAlreadyTagged ? `patched_${doc.name}` : doc.name;
    a.click();
    URL.revokeObjectURL(url);
    showNotice(`Saved ${a.download} (${doc.workingBytes.length.toLocaleString()} bytes).`);
  }, [doc, showNotice]);

  const handleExportAsm = useCallback(() => {
    const lines = [
      `; DisasmStudio ASM Export — ${doc.name} (${doc.format}, ${doc.arch})`,
      `; ImageBase: 0x${formatVa(doc.imageBase, doc.arch)}`,
      '',
      ...doc.instructions.map(
        (ins) =>
          `${formatVa(ins.va, doc.arch)}  ${ins.bytesHex.padEnd(22)}  ${ins.mnemonic.padEnd(7)} ${ins.operandsText}${
            ins.autoComment ? ` ; ${ins.autoComment}` : ''
          }`
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${doc.name}.asm`;
    a.click();
    URL.revokeObjectURL(url);
    showNotice(`Exported ${doc.instructions.length} instructions to ${doc.name}.asm.`);
  }, [doc, showNotice]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteInitialQuery('');
        setPaletteOpen(true);
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'o') {
        e.preventDefault();
        setActiveModal('openApp');
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'r') {
        e.preventDefault();
        setActiveModal('repackBinary');
        return;
      }
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === 'o') {
        e.preventDefault();
        fileInputRef.current?.click();
        return;
      }
      if (e.key === 'F1') {
        e.preventDefault();
        setActiveModal((cur) => (cur === 'shortcuts' ? null : 'shortcuts'));
        return;
      }
      if (e.key === 'Escape') {
        closeChromePopups();
        setActiveModal(null);
        return;
      }

      const tag = (e.target as HTMLElement | null)?.tagName?.toLowerCase();
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || paletteOpen || activeModal) {
        return;
      }

      if (e.key === 'F5') {
        e.preventDefault();
        handleDebugCommand('continue');
      } else if (e.key === 'F10') {
        e.preventDefault();
        handleDebugCommand('stepOver');
      } else if (e.key === 'F11') {
        e.preventDefault();
        handleDebugCommand(e.shiftKey ? 'stepOut' : 'stepInto');
      } else if (e.ctrlKey && e.key === 'F9') {
        e.preventDefault();
        handleDebugCommand('runToCursor');
      } else if (e.key === 'F9' || e.key.toLowerCase() === 'b') {
        e.preventDefault();
        const ins = doc.instructions[selectedRow];
        if (ins) {
          const k = ins.va.toString(16);
          setBreakpoints((prev) => {
            const next = { ...prev };
            if (next[k]) delete next[k];
            else {
              next[k] = {
                state: space === AddressSpace.LIVE ? BreakpointState.Armed : BreakpointState.Saved,
                hitCount: 0,
              };
            }
            return next;
          });
        }
      } else if (e.altKey && e.key === 'ArrowLeft') {
        e.preventDefault();
        navBack();
      } else if (e.altKey && e.key === 'ArrowRight') {
        e.preventDefault();
        navForward();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setSelectedRow((r) => Math.min(doc.instructions.length - 1, r + 1));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setSelectedRow((r) => Math.max(0, r - 1));
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    activeModal,
    closeChromePopups,
    doc,
    handleDebugCommand,
    navBack,
    navForward,
    paletteOpen,
    selectedRow,
    space,
  ]);

  const armedCount = useMemo(
    () =>
      Object.values(breakpoints).filter(
        (b) =>
          b.state === BreakpointState.Armed ||
          b.state === BreakpointState.Hardware ||
          b.state === BreakpointState.Conditional
      ).length,
    [breakpoints]
  );

  const selectedInsn = doc.instructions[Math.min(selectedRow, Math.max(0, doc.instructions.length - 1))];
  const currentFunc = useMemo(
    () => doc.functions.find((f) => f.va === selectedInsn?.functionVa) ?? doc.functions[0],
    [doc.functions, selectedInsn]
  );

  const handleAskCortexInstruction = useCallback(
    (ins: DecodedInstruction) => {
      const fnName =
        doc.functions.find((f) => f.va === ins.functionVa)?.defaultName ??
        `0x${ins.va.toString(16)}`;
      setCortexSeedQuery(fnName);
      setFeature(FeatureWorkspace.Cortex);
    },
    [doc.functions]
  );

  return (
    <div
      data-theme={theme}
      data-density={density}
      data-zoom={String(zoom)}
      onClick={closeChromePopups}
      className="h-screen w-screen flex flex-col ds-shell overflow-hidden select-none"
    >
      <input
        ref={fileInputRef}
        type="file"
        onChange={async (e) => {
          const f = e.target.files?.[0];
          if (!f) return;
          const bytes = new Uint8Array(await f.arrayBuffer());
          handleOpenUploadedBytes(f.name, bytes);
          e.target.value = '';
        }}
        className="hidden"
      />

      {/* =====================================================================
          ROW 1: Native Dear ImGui Main Menu Bar (src/App.cpp: renderMenuBar)
          ===================================================================== */}
      <header className="h-[32px] shrink-0 px-2.5 ds-chrome border-b flex items-center justify-between gap-4 relative z-40">
        {/* Left: [DS] DisasmStudio + File / View / Debug / Help + Search */}
        <div className="flex items-center gap-1 min-w-0">
          <div className="flex items-center gap-1.5 pr-2 font-semibold text-[13px] whitespace-nowrap shrink-0">
            <span className="inline-flex items-center justify-center w-4 h-4 rounded-[3px] bg-[var(--ds-accent)] text-white text-[9.5px] font-bold">
              DS
            </span>
            <span>DisasmStudio</span>
          </div>

          {(['file', 'view', 'debug', 'help'] as const).map((m) => (
            <div key={m} className="relative">
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  const next = activeMenu === m ? null : m;
                  closeChromePopups();
                  setActiveMenu(next);
                }}
                className={`px-2 py-0.5 rounded-[3px] text-[12px] capitalize whitespace-nowrap ${
                  activeMenu === m
                    ? 'bg-[var(--ds-bg2)] text-[var(--ds-text)]'
                    : 'text-[var(--ds-secondary)] hover:bg-[var(--ds-bg1)] hover:text-[var(--ds-text)]'
                }`}
              >
                {m}
              </button>

              {activeMenu === m && (
                <div
                  onClick={(e) => e.stopPropagation()}
                  className="absolute left-0 top-7 w-64 ds-popup rounded-[5px] p-1.5 z-50 text-[12px]"
                >
                  {m === 'file' && (
                    <>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          fileInputRef.current?.click();
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                      >
                        <span>Open Binary...</span>
                        <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">Ctrl+O</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          setActiveModal('openApp');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                      >
                        <span>Open Installed / Running App...</span>
                        <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">Ctrl+Shift+O</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          handleLoadSample('upx_packed_loader');
                          setFeature(FeatureWorkspace.BinaryView);
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] text-[var(--ds-warn)]"
                      >
                        Load Packed Login Target (UPX)
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          handleLoadSample('session_portal_app');
                          setFeature(FeatureWorkspace.BinaryView);
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                      >
                        Load Session Portal (Login + Date)
                      </button>
                      <div className="border-t border-[var(--ds-line)] my-1" />
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          setActiveModal('staticUnpack');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                      >
                        Static Packed-PE Recovery...
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          setActiveModal('repackBinary');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between text-[var(--ds-good)]"
                      >
                        <span>Repack &amp; Continue Testing...</span>
                        <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">Ctrl+Shift+R</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          handleExportBinary();
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                      >
                        Save Binary As...
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          handleExportAsm();
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                      >
                        Export ASM Listing...
                      </button>
                      <div className="border-t border-[var(--ds-line)] my-1" />
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          setActiveModal('symbolSettings');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                      >
                        Symbol Settings...
                      </button>
                    </>
                  )}

                  {m === 'view' && (
                    <>
                      <div className="px-2 py-0.5 text-[10.5px] font-semibold text-[var(--ds-secondary)]">
                        Palette (src/Ui/Theme.cpp)
                      </div>
                      <div className="grid grid-cols-2 gap-0.5 px-1 pb-1">
                        {Object.values(ThemeName).map((th) => (
                          <button
                            key={th}
                            type="button"
                            onClick={() => setTheme(th)}
                            className={`px-2 py-0.5 rounded-[3px] text-left text-[11px] ${
                              theme === th ? 'ds-btn-accent font-semibold' : 'hover:bg-[var(--ds-bg2)]'
                            }`}
                          >
                            {th}
                          </button>
                        ))}
                      </div>
                      <div className="border-t border-[var(--ds-line)] my-1" />
                      <div className="px-2 py-0.5 text-[10.5px] font-semibold text-[var(--ds-secondary)]">
                        Row Density
                      </div>
                      <div className="flex gap-1 px-1 pb-1">
                        {Object.values(UiDensity).map((d) => (
                          <button
                            key={d}
                            type="button"
                            onClick={() => setDensity(d)}
                            className={`flex-1 py-0.5 rounded-[3px] text-[11px] ${
                              density === d ? 'ds-btn-accent font-semibold' : 'ds-btn'
                            }`}
                          >
                            {d}
                          </button>
                        ))}
                      </div>
                      <div className="px-2 py-0.5 text-[10.5px] font-semibold text-[var(--ds-secondary)]">
                        UI Zoom
                      </div>
                      <div className="grid grid-cols-3 gap-1 px-1 pb-1 font-mono-code">
                        {ZOOM_LEVELS.map((z) => (
                          <button
                            key={z}
                            type="button"
                            onClick={() => setZoom(z)}
                            className={`py-0.5 rounded-[3px] text-[11px] ${
                              zoom === z ? 'ds-btn-accent font-semibold' : 'ds-btn'
                            }`}
                          >
                            {z}%
                          </button>
                        ))}
                      </div>
                      <div className="border-t border-[var(--ds-line)] my-1" />
                      <div className="px-2 py-0.5 text-[10.5px] font-semibold text-[var(--ds-secondary)]">
                        Disassembler Backend
                      </div>
                      <div className="flex gap-1 px-1 pb-1">
                        {Object.values(DecoderEngine).map((dec) => (
                          <button
                            key={dec}
                            type="button"
                            onClick={() => setDecoder(dec)}
                            className={`flex-1 py-0.5 rounded-[3px] text-[11px] ${
                              decoder === dec ? 'ds-btn-accent font-semibold' : 'ds-btn'
                            }`}
                          >
                            {dec}
                          </button>
                        ))}
                      </div>
                      <div className="border-t border-[var(--ds-line)] my-1" />
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          setFeature(FeatureWorkspace.BinaryView);
                          setRepresentation(Representation.Prerequisites);
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] text-[var(--ds-warn)]"
                      >
                        Startup Prerequisites & Validator
                      </button>
                    </>
                  )}

                  {m === 'debug' && (
                    <>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          handleDebugCommand('continue');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                      >
                        <span>{!live.attached ? 'Launch & Debug' : live.paused ? 'Continue' : 'Pause'}</span>
                        <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">F5</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          handleDebugCommand('stepInto');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                      >
                        <span>Step Into</span>
                        <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">F11</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          handleDebugCommand('stepOver');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                      >
                        <span>Step Over</span>
                        <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">F10</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          handleDebugCommand('stepOut');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                      >
                        <span>Step Out</span>
                        <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">Shift+F11</span>
                      </button>
                      <div className="border-t border-[var(--ds-line)] my-1" />
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          setActiveModal('hideDebugger');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                      >
                        Hide Debugger / Anti-Anti-Debug...
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          setActiveModal('passiveDump');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                      >
                        Passive Process Dump...
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          setActiveModal('repackBinary');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                      >
                        <span>Repack &amp; Smoke Test...</span>
                        <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">Ctrl+Shift+R</span>
                      </button>
                    </>
                  )}

                  {m === 'help' && (
                    <>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          setActiveModal('shortcuts');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                      >
                        <span>Keyboard Shortcuts</span>
                        <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">F1</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveMenu(null);
                          setActiveModal('about');
                        }}
                        className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                      >
                        About DisasmStudio
                      </button>
                    </>
                  )}
                </div>
              )}
            </div>
          ))}

          <button
            type="button"
            onClick={() => {
              setPaletteInitialQuery('');
              setPaletteOpen(true);
            }}
            className="px-2 py-0.5 rounded-[3px] text-[12px] text-[var(--ds-secondary)] hover:bg-[var(--ds-bg1)] hover:text-[var(--ds-text)] whitespace-nowrap"
          >
            Search <span className="font-mono-code text-[10.5px] text-[var(--ds-faint)]">Ctrl+K</span>
          </button>
        </div>

        {/* Right: Document Selector Capsule + Debug State Capsule + Windows Caption Glyphs */}
        <div className="flex items-center gap-2 shrink-0">
          {/* Document Selector Capsule (src/App.cpp: renderDocumentStrip) */}
          <div className="relative">
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                const next = !docCapsuleOpen;
                closeChromePopups();
                setDocCapsuleOpen(next);
              }}
              className="ds-btn px-2.5 py-0.5 text-[11.5px] font-mono-code flex items-center gap-1.5 whitespace-nowrap"
            >
              <span className="font-semibold text-[var(--ds-text)]">{doc.name}</span>
              <span className="text-[var(--ds-faint)]">/</span>
              <span className="text-[var(--ds-secondary)]">
                {live.attached ? `pid ${live.pid}` : doc.arch}
              </span>
              <ChevronDown className="w-3 h-3 text-[var(--ds-secondary)]" />
            </button>

            {docCapsuleOpen && (
              <div
                onClick={(e) => e.stopPropagation()}
                className="absolute right-0 top-7 w-72 ds-popup rounded-[5px] p-1.5 z-50 text-[12px]"
              >
                <div className="px-2 py-1 text-[10.5px] font-semibold text-[var(--ds-secondary)]">
                  Open documents ({documents.length} / 8)
                </div>
                {documents.map((d, idx) => (
                  <div
                    key={d.id}
                    className={`px-2 py-1 rounded-[4px] flex items-center justify-between gap-2 ${
                      idx === activeDocIdx ? 'ds-row-selected' : 'hover:bg-[var(--ds-bg2)]'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        setActiveDocIdx(idx);
                        setSelectedRow(0);
                        setDocCapsuleOpen(false);
                      }}
                      className="flex-1 text-left font-mono-code truncate"
                    >
                      {d.name} <span className="text-[var(--ds-secondary)]">({d.arch})</span>
                    </button>
                    {documents.length > 1 && (
                      <button
                        type="button"
                        onClick={() => {
                          setDocuments((prev) => prev.filter((_, i) => i !== idx));
                          setActiveDocIdx(0);
                        }}
                        className="text-[var(--ds-secondary)] hover:text-[var(--ds-bad)] px-1"
                      >
                        ×
                      </button>
                    )}
                  </div>
                ))}

                <div className="border-t border-[var(--ds-line)] my-1" />
                <div className="px-2 py-1 text-[10.5px] font-semibold text-[var(--ds-secondary)]">
                  Quick Load Verification Target
                </div>
                {SAMPLE_BINARIES.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => {
                      handleLoadSample(s.id);
                      setFeature(FeatureWorkspace.BinaryView);
                      setDocCapsuleOpen(false);
                    }}
                    className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] font-mono-code text-[11.5px] flex justify-between"
                  >
                    <span>{s.name}</span>
                    <span className="text-[10.5px] font-sans text-[var(--ds-secondary)]">
                      {s.id === 'upx_packed_loader' ? 'UPX Packed' : 'PE32+'}
                    </span>
                  </button>
                ))}
                <div className="border-t border-[var(--ds-line)] my-1" />
                <button
                  type="button"
                  onClick={() => {
                    setDocCapsuleOpen(false);
                    fileInputRef.current?.click();
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                >
                  Open another binary... (Ctrl+O)
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setDocCapsuleOpen(false);
                    setActiveModal('openApp');
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                >
                  Open installed / running app...
                </button>
              </div>
            )}
          </div>

          {/* Header Debug State Button (PAUSED / RUNNING / DETACHED) */}
          <button
            type="button"
            onClick={() => handleDebugCommand('continue')}
            title="Click to toggle Continue / Pause (F5)"
            className={`px-2 py-0.5 rounded-[4px] border font-mono-code text-[10.5px] font-semibold whitespace-nowrap ${
              !live.attached
                ? 'border-[var(--ds-line)] bg-[var(--ds-bg1)] text-[var(--ds-secondary)]'
                : live.paused
                  ? 'border-[var(--ds-warn)]/45 bg-[var(--ds-pause-surface)] text-[var(--ds-warn)]'
                  : 'border-[var(--ds-good)]/45 bg-[var(--ds-good-soft)] text-[var(--ds-good)]'
            }`}
          >
            {!live.attached ? 'DETACHED' : live.paused ? 'PAUSED' : 'RUNNING'}
          </button>

          {/* Native Windows Caption Controls (Minimize Drawer / Toggle Focus Canvas) */}
          <div className="hidden sm:flex items-center ml-1 text-[11px] font-mono-code text-[var(--ds-secondary)]">
            <button
              type="button"
              title="Toggle Center Tool Drawer"
              onClick={() => setBottomDrawerOpen((v) => !v)}
              className="w-6 h-6 grid place-items-center rounded-[3px] hover:bg-[var(--ds-bg2)] hover:text-[var(--ds-text)]"
            >
              —
            </button>
            <button
              type="button"
              title="Toggle Focus Code Canvas (Collapse/Expand Side Rails)"
              onClick={() => {
                const focus = leftRailOpen || rightRailOpen;
                setLeftRailOpen(!focus);
                setRightRailOpen(!focus);
              }}
              className="w-6 h-6 grid place-items-center rounded-[3px] hover:bg-[var(--ds-bg2)] hover:text-[var(--ds-text)]"
            >
              □
            </button>
          </div>
        </div>
      </header>

      {/* =====================================================================
          ROW 2: Flat Top-Level Workspace Strip (src/App.cpp: renderTabCardStrip)
          10 Native Tabs: Projects .. Prism .. Sources
          ===================================================================== */}
      <nav
        aria-label="DisasmStudio top-level workspaces"
        className="h-[30px] shrink-0 px-2 ds-chrome border-b flex items-stretch gap-0.5 overflow-x-auto"
      >
        {TOP_LEVEL_TABS.map((tab) => {
          const active = feature === tab;
          return (
            <button
              key={tab}
              type="button"
              onClick={() => setFeature(tab)}
              aria-current={active ? 'page' : undefined}
              className={`px-3 text-[12px] relative flex items-center whitespace-nowrap shrink-0 transition-colors ${
                active
                  ? 'bg-[var(--ds-panel)] text-[var(--ds-text)] font-medium'
                  : 'text-[var(--ds-secondary)] hover:text-[var(--ds-text)] hover:bg-[var(--ds-bg1)]'
              }`}
            >
              <span>{tab}</span>
              {active && (
                <span className="absolute bottom-0 left-2 right-2 h-[2px] bg-[var(--ds-accent)]" />
              )}
            </button>
          );
        })}
      </nav>

      {/* =====================================================================
          ROW 3: Single Execution Command Bar (src/App.cpp: renderDebugToolbar)
          ===================================================================== */}
      <div className="h-[36px] shrink-0 px-2.5 ds-table-header border-b flex items-center justify-between gap-2 relative z-30">
        <div className="flex items-center gap-1.5 overflow-x-auto min-w-0">
          {/* Launch / Continue / Pause */}
          <button
            type="button"
            onClick={() => handleDebugCommand('continue')}
            className={`px-2.5 py-1 rounded-[4px] border text-[11.5px] font-medium whitespace-nowrap shrink-0 ${
              !live.attached
                ? 'ds-btn-accent'
                : live.paused
                  ? 'border-[var(--ds-good)]/45 bg-[var(--ds-good-soft)] text-[var(--ds-good)]'
                  : 'border-[var(--ds-warn)]/45 bg-[var(--ds-warn-soft)] text-[var(--ds-warn)]'
            }`}
          >
            {!live.attached ? '> Launch & Debug' : live.paused ? '> Continue' : '|| Pause'}
          </button>

          <span className="w-px h-4 bg-[var(--ds-line)] shrink-0" />

          {/* Approved Original Step Into / Over / Out Button Group */}
          <div className="flex items-center gap-1 shrink-0 font-mono-code text-[11.5px]">
            <button
              type="button"
              disabled={!live.attached || !live.paused}
              onClick={() => handleDebugCommand('stepInto')}
              title="Step Into (F11)"
              className="ds-btn px-2 py-1 disabled:opacity-40 whitespace-nowrap"
            >
              <span className="text-[var(--ds-link)]">v</span>{' '}
              <span className="font-sans">Step Into</span>
            </button>
            <button
              type="button"
              disabled={!live.attached || !live.paused}
              onClick={() => handleDebugCommand('stepOver')}
              title="Step Over (F10)"
              className="ds-btn px-2 py-1 disabled:opacity-40 whitespace-nowrap"
            >
              <span className="text-[var(--ds-link)]">&gt;&gt;</span>{' '}
              <span className="font-sans">Step Over</span>
            </button>
            <button
              type="button"
              disabled={!live.attached || !live.paused}
              onClick={() => handleDebugCommand('stepOut')}
              title="Step Out (Shift+F11)"
              className="ds-btn px-2 py-1 disabled:opacity-40 whitespace-nowrap"
            >
              <span className="text-[var(--ds-link)]">^</span>{' '}
              <span className="font-sans">Step Out</span>
            </button>
          </div>

          <span className="w-px h-4 bg-[var(--ds-line)] shrink-0" />

          {/* Follow RIP & Trace */}
          <button
            type="button"
            disabled={!live.attached}
            onClick={() => {
              setFeature(FeatureWorkspace.BinaryView);
              setSpace(AddressSpace.LIVE);
              setRepresentation(Representation.LiveAssembly);
              navigateVa(live.ripVa);
            }}
            className="ds-btn px-2 py-1 text-[11.5px] disabled:opacity-40 whitespace-nowrap shrink-0"
          >
            Follow RIP
          </button>

          <button
            type="button"
            onClick={() => handleDebugCommand('trace')}
            className={`px-2 py-1 rounded-[4px] border text-[11.5px] whitespace-nowrap shrink-0 ${
              live.traceEnabled
                ? 'border-[var(--ds-good)]/50 bg-[var(--ds-good-soft)] text-[var(--ds-good)] font-medium'
                : 'ds-btn'
            }`}
          >
            <span className="font-mono-code">tr</span> Trace
          </button>

          {/* Armed [N] Breakpoints Capsule (##toolbar_armed) */}
          <button
            type="button"
            onClick={() => {
              setFeature(FeatureWorkspace.BinaryView);
              setDetailTab('Breakpoints');
              setBottomDrawerOpen(true);
            }}
            className={`px-2 py-1 rounded-[4px] border text-[11.5px] font-mono-code whitespace-nowrap shrink-0 ${
              armedCount > 0
                ? 'border-[var(--ds-bad)]/50 bg-[var(--ds-bad-soft)] text-[var(--ds-bad)] font-semibold'
                : 'ds-btn text-[var(--ds-secondary)]'
            }`}
          >
            Armed [{armedCount}]
          </button>

          {/* Hex Goto Input + Presets Dropdown */}
          <div className="relative flex items-center shrink-0">
            <input
              value={toolbarGotoHex}
              onChange={(e) => setToolbarGotoHex(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  const clean = toolbarGotoHex.trim().replace(/^0x/i, '');
                  if (/^[0-9a-fA-F]+$/.test(clean)) {
                    setFeature(FeatureWorkspace.BinaryView);
                    navigateVa(BigInt('0x' + clean));
                  }
                }
              }}
              aria-label="Go to virtual address"
              className="w-[132px] ds-input px-2 py-0.5 text-[11.5px] font-mono-code rounded-r-none"
            />
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                const next = !gotoPresetsOpen;
                closeChromePopups();
                setGotoPresetsOpen(next);
              }}
              aria-label="Address navigation presets"
              className="ds-btn px-1.5 py-1 rounded-l-none border-l-0 text-[11px]"
            >
              <ChevronDown className="w-3 h-3 text-[var(--ds-secondary)]" />
            </button>

            {gotoPresetsOpen && (
              <div
                onClick={(e) => e.stopPropagation()}
                className="absolute left-0 top-8 w-56 ds-popup rounded-[5px] p-1.5 z-50 text-[12px]"
              >
                <button
                  type="button"
                  onClick={() => {
                    setFeature(FeatureWorkspace.BinaryView);
                    navigateVa(doc.entryPointVa);
                    setGotoPresetsOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                >
                  <span>Entry point</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-link)]">
                    0x{doc.entryPointVa.toString(16).toUpperCase()}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setFeature(FeatureWorkspace.BinaryView);
                    navigateVa(doc.imageBase);
                    setGotoPresetsOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                >
                  <span>Image base</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-link)]">
                    0x{doc.imageBase.toString(16).toUpperCase()}
                  </span>
                </button>
                {live.attached && (
                  <button
                    type="button"
                    onClick={() => {
                      setFeature(FeatureWorkspace.BinaryView);
                      navigateVa(live.ripVa);
                      setGotoPresetsOpen(false);
                    }}
                    className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                  >
                    <span>Live RIP</span>
                    <span className="font-mono-code text-[11px] text-[var(--ds-good)]">
                      0x{live.ripVa.toString(16).toUpperCase()}
                    </span>
                  </button>
                )}
                <div className="border-t border-[var(--ds-line)] my-1" />
                <button
                  type="button"
                  onClick={() => {
                    setFeature(FeatureWorkspace.MemoryTools);
                    setGotoPresetsOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                >
                  Inspect in Memory Tools
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Right-Aligned Session Controls: Thread Selector + Detach/Attach + More */}
        <div className="flex items-center gap-1.5 shrink-0">
          {/* Thread Selector Popup (src/App.cpp: renderDebugSessionControls) */}
          <div className="relative">
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                const next = !threadPopupOpen;
                closeChromePopups();
                setThreadPopupOpen(next);
              }}
              className="ds-btn px-2 py-1 text-[11.5px] font-mono-code flex items-center gap-1 whitespace-nowrap"
            >
              <span>{live.attached ? `Thread ${live.tid}` : 'No Thread'}</span>
              <ChevronDown className="w-3 h-3 text-[var(--ds-secondary)]" />
            </button>

            {threadPopupOpen && (
              <div
                onClick={(e) => e.stopPropagation()}
                className="absolute right-0 top-8 w-72 ds-popup rounded-[5px] p-2 z-50 text-[12px] space-y-1.5"
              >
                <div className="text-[11px] font-mono-code text-[var(--ds-secondary)]">
                  PID {live.pid} | session {live.sessionId} | Native x64 controls
                </div>
                <div className="text-[11px] font-mono-code text-[var(--ds-warn)] truncate">
                  {live.lastEvent}
                </div>
                <div className="border-t border-[var(--ds-line)] pt-1 space-y-0.5">
                  {live.threads.map((th) => (
                    <button
                      key={th.tid}
                      type="button"
                      onClick={() => {
                        setLive((prev) => ({
                          ...prev,
                          tid: th.tid,
                          ripVa: th.rip,
                          registers: { ...prev.registers, RIP: th.rip },
                        }));
                        navigateVa(th.rip);
                        setThreadPopupOpen(false);
                      }}
                      className={`w-full px-2 py-1 rounded-[4px] text-left font-mono-code text-[11.5px] flex justify-between ${
                        th.tid === live.tid ? 'ds-row-selected' : 'hover:bg-[var(--ds-bg2)]'
                      }`}
                    >
                      <span>
                        TID {th.tid} · {th.name}
                      </span>
                      <span className="text-[var(--ds-link)]">
                        0x{th.rip.toString(16).toUpperCase()}
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Detach / Attach */}
          <button
            type="button"
            onClick={() =>
              setLive((prev) => {
                const nextAttached = !prev.attached;
                if (!nextAttached) {
                  setSpace(AddressSpace.FILE);
                } else {
                  setSpace(AddressSpace.LIVE);
                }
                return {
                  ...prev,
                  attached: nextAttached,
                  paused: true,
                  lastEvent: nextAttached ? 'Re-attached to target' : 'Detached',
                };
              })
            }
            className="ds-btn px-2 py-1 text-[11.5px] whitespace-nowrap"
          >
            {live.attached ? 'X Detach' : 'Attach'}
          </button>

          {/* More ▾ */}
          <div className="relative">
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                const next = !toolbarMoreOpen;
                closeChromePopups();
                setToolbarMoreOpen(next);
              }}
              className="ds-btn px-2 py-1 text-[11.5px] flex items-center gap-1 whitespace-nowrap"
            >
              <span>More</span>
              <ChevronDown className="w-3 h-3 text-[var(--ds-secondary)]" />
            </button>

            {toolbarMoreOpen && (
              <div
                onClick={(e) => e.stopPropagation()}
                className="absolute right-0 top-8 w-64 ds-popup rounded-[5px] p-1.5 z-50 text-[12px]"
              >
                <button
                  type="button"
                  onClick={() => {
                    handleDebugCommand('runToCursor');
                    setToolbarMoreOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                >
                  <span>Run to cursor</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">Ctrl+F9</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setFeature(FeatureWorkspace.BinaryView);
                    setDetailTab('Breakpoints');
                    setBottomDrawerOpen(true);
                    setToolbarMoreOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                >
                  Breakpoints drawer
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setFeature(FeatureWorkspace.BinaryView);
                    setDetailTab('Call Stack');
                    setBottomDrawerOpen(true);
                    setToolbarMoreOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                >
                  Backtrace / Call Stack
                </button>
                <div className="border-t border-[var(--ds-line)] my-1" />
                <button
                  type="button"
                  onClick={() => {
                    setActiveModal('hideDebugger');
                    setToolbarMoreOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                >
                  Hide Debugger / Anti-Anti-Debug...
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setActiveModal('passiveDump');
                    setToolbarMoreOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                >
                  Passive Process Dump...
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setActiveModal('staticUnpack');
                    setToolbarMoreOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)]"
                >
                  Static Packed-PE Recovery...
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setActiveModal('repackBinary');
                    setToolbarMoreOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                >
                  <span>Repack &amp; Continue Testing...</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">Ctrl+Shift+R</span>
                </button>
                <div className="border-t border-[var(--ds-line)] my-1" />
                <button
                  type="button"
                  onClick={() => {
                    setPaletteInitialQuery('');
                    setPaletteOpen(true);
                    setToolbarMoreOpen(false);
                  }}
                  className="w-full text-left px-2 py-1 rounded-[4px] hover:bg-[var(--ds-bg2)] flex justify-between"
                >
                  <span>Search commands...</span>
                  <span className="font-mono-code text-[11px] text-[var(--ds-secondary)]">Ctrl+K</span>
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* =====================================================================
          ROW 4: Active Workspace Viewport (src/App.cpp: renderMainWindow)
          ===================================================================== */}
      {feature === FeatureWorkspace.BinaryView ? (
        <BinaryViewWorkspace
          doc={doc}
          representation={representation}
          onChangeRepresentation={(r) => {
            setRepresentation(r);
            if (r === Representation.LiveAssembly) setSpace(AddressSpace.LIVE);
            else if (r === Representation.Assembly || r === Representation.Hex) {
              setSpace(AddressSpace.FILE);
            }
          }}
          space={space}
          onToggleSpace={() => {
            const next = space === AddressSpace.LIVE ? AddressSpace.FILE : AddressSpace.LIVE;
            setSpace(next);
            setRepresentation(
              next === AddressSpace.LIVE ? Representation.LiveAssembly : Representation.Assembly
            );
          }}
          selectedRow={selectedRow}
          onSelectRow={setSelectedRow}
          onNavigateVa={(va) => navigateVa(va, true)}
          navCanBack={navHistory.past.length > 0}
          navCanForward={navHistory.future.length > 0}
          onNavBack={navBack}
          onNavForward={navForward}
          onApplyPreset={handleApplyPreset}
          breakpoints={breakpoints}
          onToggleBreakpoint={(va) => {
            const k = va.toString(16);
            setBreakpoints((prev) => {
              const next = { ...prev };
              if (next[k]) delete next[k];
              else {
                next[k] = {
                  state: space === AddressSpace.LIVE ? BreakpointState.Armed : BreakpointState.Saved,
                  hitCount: 0,
                };
              }
              return next;
            });
          }}
          onSetBreakpointState={(va, st, opts) => {
            const k = va.toString(16);
            setBreakpoints((prev) => {
              const next = { ...prev };
              if (st === 'remove') delete next[k];
              else {
                next[k] = {
                  state: st,
                  condition: opts?.condition ?? prev[k]?.condition,
                  hwSlot: opts?.hwSlot ?? prev[k]?.hwSlot,
                  hitCount: prev[k]?.hitCount ?? 0,
                };
              }
              return next;
            });
          }}
          onUnpackDocument={handleUnpackCurrentDocument}
          onOpenStaticUnpackModal={() => setActiveModal('staticUnpack')}
          onOpenRepackModal={() => setActiveModal('repackBinary')}
          onAskCortexInstruction={handleAskCortexInstruction}
          onDebugRunToCursor={() => handleDebugCommand('runToCursor')}
          onLaunchDebug={() => handleDebugCommand('continue')}
          live={live}
          onUpdateRegister={(reg: keyof LiveRegisters, val: bigint | number) => {
            setLive((prev) => ({
              ...prev,
              registers: {
                ...prev.registers,
                [reg]: val,
              },
              changedRegs: [String(reg)],
            }));
          }}
          onAddWatchExpression={(expr) => {
            setLive((prev) => ({
              ...prev,
              watchExpressions: [...prev.watchExpressions, expr],
            }));
          }}
          detailTab={detailTab}
          onChangeDetailTab={setDetailTab}
          leftRailOpen={leftRailOpen}
          onToggleLeftRail={() => setLeftRailOpen((v) => !v)}
          bottomDrawerOpen={bottomDrawerOpen}
          onToggleBottomDrawer={() => setBottomDrawerOpen((v) => !v)}
          rightRailOpen={rightRailOpen}
          onToggleRightRail={() => setRightRailOpen((v) => !v)}
          onApplyBytePatch={(fileOffset, va, newByte, setId, note) => {
            const origByte = doc.originalBytes[fileOffset] ?? 0;
            const rec: PatchRecord = {
              id: `${Date.now()}-${fileOffset}`,
              setId,
              fileOffset,
              va,
              originalByte: origByte,
              patchedByte: newByte,
              note,
            };
            rebuildActiveDocument((d) => ({ patches: [...d.patches, rec] }));
            showNotice(
              `Patched 0x${origByte.toString(16).toUpperCase().padStart(2, '0')} -> 0x${newByte
                .toString(16)
                .toUpperCase()
                .padStart(2, '0')} @ 0x${formatVa(va, doc.arch)}.`
            );
          }}
          onRevertPatch={(patchId) => {
            rebuildActiveDocument((d) => ({
              patches: d.patches.filter((p) => p.id !== patchId),
            }));
            showNotice('Reverted byte patch from pristine original image.');
          }}
          onTogglePatchSet={(setId) => {
            rebuildActiveDocument((d) => ({
              patchSets: d.patchSets.map((s) =>
                s.id === setId ? { ...s, enabled: !s.enabled } : s
              ),
            }));
          }}
          onExportPatchedBinary={handleExportBinary}
          onSetComment={(va, comment) => {
            rebuildActiveDocument((d) => ({
              userComments: { ...d.userComments, [va.toString(16)]: comment },
            }));
          }}
          onRenameSymbol={(va, newName) => {
            rebuildActiveDocument((d) => ({
              userRenames: { ...d.userRenames, [va.toString(16)]: newName },
            }));
            showNotice(`Renamed 0x${formatVa(va, doc.arch)} to "${newName}".`);
          }}
          onToggleBookmark={(va, label) => {
            rebuildActiveDocument((d) => {
              const exists = d.bookmarks.some((b) => b.va === va);
              return {
                bookmarks: exists
                  ? d.bookmarks.filter((b) => b.va !== va)
                  : [...d.bookmarks, { va, label }],
              };
            });
          }}
          onUpdateNotes={(notes) => rebuildActiveDocument(() => ({ notes }))}
        />
      ) : (
        <SpecialistWorkspaces
          activeFeature={feature}
          doc={doc}
          live={live}
          initialCortexQuery={cortexSeedQuery}
          onSelectFeature={setFeature}
          onLoadSample={(id) => handleLoadSample(id)}
          onOpenUploadedBytes={handleOpenUploadedBytes}
          onUnpackDocument={handleUnpackCurrentDocument}
          onOpenNativeModal={setActiveModal}
          onOpenPrerequisitesInBinaryView={() => {
            setFeature(FeatureWorkspace.BinaryView);
            setRepresentation(Representation.Prerequisites);
          }}
          onNavigateVaInBinaryView={(va) => {
            setFeature(FeatureWorkspace.BinaryView);
            setRepresentation(
              space === AddressSpace.LIVE ? Representation.LiveAssembly : Representation.Assembly
            );
            navigateVa(va, true);
          }}
          onToggleServerWatch={() =>
            setLive((prev) => ({ ...prev, serverWatchActive: !prev.serverWatchActive }))
          }
          onToggleAttachSimulated={() =>
            setLive((prev) => ({
              ...prev,
              attached: !prev.attached,
              paused: true,
            }))
          }
        />
      )}

      {/* =====================================================================
          ROW 5: Native Bottom Status Bar (src/App.cpp: renderStatusBar)
          ===================================================================== */}
      <footer className="h-[24px] shrink-0 px-3 ds-chrome border-t flex items-center justify-between gap-4 font-mono-code text-[11px] text-[var(--ds-secondary)]">
        <div className="flex items-center gap-2 overflow-hidden whitespace-nowrap">
          <span className="text-[var(--ds-text)]">{doc.arch}</span>
          <span>·</span>
          <span>{doc.format}</span>
          <span>·</span>
          <span
            className={
              !live.attached
                ? 'text-[var(--ds-secondary)]'
                : live.paused
                  ? 'text-[var(--ds-warn)]'
                  : 'text-[var(--ds-good)]'
            }
          >
            {!live.attached ? '[Static]' : live.paused ? '[Paused]' : '[Running]'}
          </span>
          <span>·</span>
          <span className="text-[var(--ds-text)]">{doc.name}</span>
          <span>·</span>
          <span className="text-[var(--ds-link)]">
            0x{selectedInsn ? formatVa(selectedInsn.va, doc.arch) : formatVa(doc.entryPointVa, doc.arch)}
            {currentFunc ? ` (${currentFunc.defaultName})` : ''}
          </span>
          <span>·</span>
          <span>{decoder}</span>
          <span>·</span>
          <span>{theme}</span>
          <span>·</span>
          <span>{zoom}%</span>
        </div>

        <div className="truncate text-right text-[var(--ds-text)]">
          {statusNotice ?? 'Ready'}
        </div>
      </footer>

      {/* Native Command Search (Ctrl+K) */}
      <CommandPaletteModal
        open={paletteOpen}
        initialQuery={paletteInitialQuery}
        doc={doc}
        onClose={() => setPaletteOpen(false)}
        onSelectFeature={setFeature}
        onSelectRepresentation={setRepresentation}
        onSelectDetailTab={(tab) => {
          setDetailTab(tab);
          setBottomDrawerOpen(true);
        }}
        onSelectTheme={setTheme}
        onOpenNativeModal={setActiveModal}
        onNavigateVa={(va) => navigateVa(va, true)}
        onRunDebugCommand={handleDebugCommand}
        onUnpackDocument={handleUnpackCurrentDocument}
        onExportBinary={handleExportBinary}
      />

      {/* Native Dear ImGui Modals (Hide Debugger, Auto Unpack, Passive Dump, Open App, Symbols, Shortcuts, About) */}
      <NativeDialogs
        activeModal={activeModal}
        onClose={() => setActiveModal(null)}
        doc={doc}
        live={live}
        theme={theme}
        decoder={decoder}
        onUpdateAntiDebug={(next) =>
          setLive((prev) => ({
            ...prev,
            antiDebugPolicy: next,
          }))
        }
        onUnpackDocument={handleUnpackCurrentDocument}
        onRepackDocument={handleRepackDocument}
        onLoadSample={(id) => {
          handleLoadSample(id);
          setFeature(FeatureWorkspace.BinaryView);
        }}
        onBrowseLocalFile={() => fileInputRef.current?.click()}
        onAttachProcess={(pid, sampleId) => {
          handleLoadSample(sampleId, true, pid);
          setFeature(FeatureWorkspace.BinaryView);
        }}
        onNavigateVa={(va) => {
          setFeature(FeatureWorkspace.BinaryView);
          navigateVa(va, true);
        }}
        onExportBinary={handleExportBinary}
      />
    </div>
  );
};
