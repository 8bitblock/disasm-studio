export type ArchMode = 'x64' | 'x86';

export type BinaryFormat =
  | 'PE32+'
  | 'PE32'
  | 'ELF64'
  | 'ELF32'
  | 'Mach-O 64'
  | 'Raw x64';

export type WorkspaceTab =
  | 'disassembly'
  | 'pseudocode'
  | 'hex'
  | 'sections'
  | 'architecture';

export type RowDensity = 'compact' | 'comfortable';

export type SamplePresetId =
  | 'session_portal'
  | 'upx_packed'
  | 'unpacked_32mb'
  | 'unpacked_64mb';

export interface BinarySection {
  index: number;
  name: string;
  virtualAddress: number;
  rva: number;
  virtualSize: number;
  rawOffset: number;
  rawSize: number;
  executable: boolean;
  writable: boolean;
  readable: boolean;
  entropy: number;
}

export interface BinaryImport {
  library: string;
  name: string;
  iatVa: number;
}

export interface BinaryExport {
  name: string;
  ordinal: number;
  va: number;
  rva?: number;
}

export interface FunctionEntry {
  va: number;
  name: string;
  size: number;
  sectionName: string;
  seedKind: 'entry' | 'export' | 'pdata' | 'prologue' | 'symbol';
  guessed: boolean;
}

export interface ExtractedString {
  va: number;
  fileOffset: number;
  sectionName: string;
  encoding: 'ascii' | 'utf16le';
  text: string;
}

export interface PackerAssessment {
  packed: boolean;
  packerName: string;
  canStaticUnpack: boolean;
  confidence: number;
  notes: string[];
}

export interface CodePageDescriptor {
  pageIndex: number;
  sectionIndex: number;
  sectionName: string;
  startVa: number;
  byteLength: number;
  rawOffset: number;
  estimatedRows: number;
  cumulativeRowStart: number;
}

export type FlowCategory =
  | 'none'
  | 'call'
  | 'jump'
  | 'cond_jump'
  | 'ret'
  | 'syscall'
  | 'trap';

export type ControlFlowStringRole =
  | 'direct'
  | 'pointer_indirection'
  | 'call_arg'
  | 'branch_target'
  | 'callee_target';

export interface ControlFlowStringClue {
  role: ControlFlowStringRole;
  stringVa: number;
  sourceVa: number;
  text: string;
  encoding: 'ascii' | 'utf16le';
  slotLabel?: string;
}

export interface DecodedInstructionRow {
  va: number;
  fileOffset: number;
  length: number;
  bytesHex: string;
  mnemonic: string;
  operands: string;
  flow: FlowCategory;
  targetVa: number | null;
  targetLabel: string | null;
  functionHeader: string | null;
  functionGuessed: boolean;
  annotation: string | null;
  patched: boolean;
  stringLiteral: string | null;
  flowStrings?: ControlFlowStringClue[];
}

export interface DecodedCodePage {
  epoch: number;
  pageIndex: number;
  startVa: number;
  byteLength: number;
  prefixSkip: number;
  nextPrefixSkip: number;
  boundaryExact: boolean;
  rows: DecodedInstructionRow[];
  decodeDurationMs: number;
}

export interface PseudocodeLine {
  lineNumber: number;
  text: string;
  linkedVa: number | null;
  kind:
    | 'signature'
    | 'declaration'
    | 'statement'
    | 'branch'
    | 'control'
    | 'comment';
}

export interface DecompiledFunctionResult {
  epoch: number;
  functionVa: number;
  functionName: string;
  instructionCount: number;
  basicBlockCount: number;
  durationMs: number;
  lines: PseudocodeLine[];
}

export type StackSlotCategory =
  | 'caller_arg'
  | 'return_addr'
  | 'saved_reg'
  | 'local_var'
  | 'shadow_space';

export type InstructionFramePhase = 'prologue' | 'body' | 'epilogue';

export interface FunctionBoundarySpan {
  kind: 'prologue' | 'epilogue';
  index: number;
  startVa: number;
  endVa: number;
  lastInsnVa: number;
  byteLength: number;
  instructionCount: number;
  instructionVas: number[];
  summaryText: string;
}

export interface StackFrameSlot {
  id: string;
  label: string;
  category: StackSlotCategory;
  entrySpOffset: number;
  frameRegOffset: number | null;
  stackRegOffset: number;
  primaryExpr: string;
  secondaryExpr: string;
  sizeBytes: number;
  access: 'R' | 'W' | 'RW' | 'implicit';
  refVas: number[];
  hint: string | null;
}

export interface InstructionFrameState {
  spDelta: number;
  phase: InstructionFramePhase;
  slotIds: string[];
}

export interface StackFrameAnalysisResult {
  epoch: number;
  functionVa: number;
  functionEndVa: number;
  functionName: string;
  functionGuessed: boolean;
  arch: ArchMode;
  hasFramePointer: boolean;
  framePointerReg: 'rbp' | 'ebp' | 'rsp' | 'esp';
  stackPointerReg: 'rsp' | 'esp';
  returnAddressBytes: number;
  savedRegsBytes: number;
  savedRegisters: string[];
  localAllocationBytes: number;
  outgoingArgAreaBytes: number;
  totalFrameBytes: number;
  abiAligned16: boolean;
  abiAlignmentNote: string;
  hasNestedCalls: boolean;
  prologue: FunctionBoundarySpan | null;
  epilogues: FunctionBoundarySpan[];
  slots: StackFrameSlot[];
  instructionStates: Record<number, InstructionFrameState>;
}

export interface HexSliceResult {
  epoch: number;
  startOffset: number;
  totalFileSize: number;
  bytes: Uint8Array;
  patchedOffsets: number[];
}

export interface SearchMatch {
  va: number;
  fileOffset: number;
  kind: 'symbol' | 'string' | 'import' | 'aob' | 'address' | 'bytes' | 'function';
  label: string;
  detail: string;
}

export interface PatchSpanRecord {
  va: number;
  rva: number;
  fileOffset: number;
  sectionName: string;
  originalBytes: number[];
  patchedBytes: number[];
}

export type PatchCmdDefaultMode = 'copy_on_write' | 'in_place_backup';

export interface PatchCmdExportOptions {
  recalculatePeChecksum: boolean;
  defaultMode: PatchCmdDefaultMode;
}

export interface PeHeaderRepairSummary {
  applicable: boolean;
  oldCheckSum: number;
  newCheckSum: number;
  checksumUpdated: boolean;
}

export interface PatchCmdFlagCapability {
  flag: string;
  commandPreview: string;
  description: string;
}

export interface ExportedPatchCmdBundle {
  epoch: number;
  scriptFileName: string;
  manifestFileName: string;
  logFileName: string;
  outputBinaryName: string;
  backupBinaryName: string;
  targetFileName: string;
  fileSize: number;
  imageBase: number;
  baselineFnv1a64Hex: string;
  patchedFnv1a64Hex: string;
  baselineSha256Hex: string;
  patchedSha256Hex: string;
  options: PatchCmdExportOptions;
  peHeaderRepair: PeHeaderRepairSummary;
  supportedFlags: PatchCmdFlagCapability[];
  spans: PatchSpanRecord[];
  cmdScript: string;
  jsonManifest: string;
  previewAuditLog: string;
  patchedBinaryBytes: Uint8Array;
}

export interface ParsedBinarySummary {
  epoch: number;
  fileName: string;
  fileSize: number;
  format: BinaryFormat;
  arch: ArchMode;
  imageBase: number;
  entryPointVa: number;
  sections: BinarySection[];
  imports: BinaryImport[];
  exports: BinaryExport[];
  functions: FunctionEntry[];
  strings: ExtractedString[];
  packer: PackerAssessment;
  pages: CodePageDescriptor[];
  totalExecutableBytes: number;
  totalEstimatedRows: number;
  parseDurationMs: number;
  patchCount: number;
  unpackedFrom?: string;
}

export interface WorkerTelemetry {
  workerBusy: boolean;
  activeStage: string;
  progressPercent: number;
  lastParseMs: number;
  lastPageDecodeMs: number;
  cachedPages: number;
  maxCachedPages: number;
  totalVirtualRows: number;
  renderedDomRows: number;
  workerBytesOwned: number;
}
