export type BinaryFormat = 'PE32+' | 'PE32' | 'ELF64' | 'ELF32' | 'Mach-O 64' | 'RAW';

export type ArchitectureMode = 'x64' | 'x86';

export type ThemeName = 'midnight' | 'axiom' | 'slate' | 'light' | 'paper';

export type RowDensity = 'compact' | 'comfortable' | 'spacious';

export type RepresentationTab =
  | 'overview'
  | 'assembly'
  | 'pseudocode'
  | 'cfg'
  | 'emulator'
  | 'prerequisites'
  | 'diff'
  | 'hex'
  | 'signatures';

export interface BinarySection {
  name: string;
  virtualAddress: number;
  virtualSize: number;
  rawOffset: number;
  rawSize: number;
  executable: boolean;
  writable: boolean;
  readable: boolean;
  entropy: number;
}

export interface BinaryImport {
  module: string;
  name: string;
  iatVa: number;
}

export interface BinaryExport {
  name: string;
  va: number;
  ordinal: number;
}

export type FunctionOrigin = 'entry' | 'export' | 'pdata' | 'symbol' | 'prologue' | 'user';

export interface BinaryFunction {
  va: number;
  size: number;
  name: string;
  origin: FunctionOrigin;
  guessed: boolean;
  guessReason?: string;
  isLibrary?: boolean;
}

export interface ExtractedString {
  va: number;
  fileOffset: number;
  encoding: 'ascii' | 'utf16le';
  value: string;
  section: string;
}

export interface PackerTriage {
  verdict: 'Clean' | 'Packed' | 'Suspicious';
  family: string;
  confidence: number;
  canStaticUnpack: boolean;
  oepHintVa?: number;
  notes: string[];
}

export type PrerequisitePatchMode =
  | 'apply_example_data'
  | 'bypass_gate_nop'
  | 'force_gate_pass'
  | 'force_fn_return_1';

export interface PrerequisitePatchOption {
  mode: PrerequisitePatchMode;
  label: string;
  targetVa: number;
  fileOffset: number;
  byteCapacity: number;
  summary: string;
}

export type PrerequisiteHashAlgorithm = 'fnv1a32' | 'crc32' | 'djb2' | 'add_sum' | 'xor_sum';

export interface StartupPrerequisiteEvaluation {
  passed: boolean;
  bypassed: boolean;
  headline: string;
  detail: string;
  charCount: number;
  computedHashHex?: string;
  expectedHashHex?: string;
}

export interface StartupStateWriter {
  writeVa: number;
  functionVa: number;
  functionName: string;
  instructionText: string;
  valueWritten: string;
  isEnablingWrite: boolean;
  enablerGateVa?: number;
  enablerGateSize?: number;
  enablerGateInsn?: string;
  enablerSummary?: string;
  enablerPolarity?: 'jumps_to_reject' | 'jumps_to_accept';
  enablerGateJumpsToAccept?: boolean;
  hopDepth?: number;
  callerChain?: string[];
}

export interface StartupFunctionLockRisk {
  mayLockProcessIfSkipped: boolean;
  hasBlockingWaitOrSpinLoop: boolean;
  spinWaitFlagVa?: number;
  criticalSideEffects: string[];
  blockingPrimitives: string[];
  plainRiskReason: string;
}

export interface StartupDependencyTrace {
  isFunctionStartTrace?: boolean;
  targetFunctionVa?: number;
  targetFunctionName?: string;
  checkedVarVa?: number;
  checkedVarLabel: string;
  errorCheckVa: number;
  errorString?: string;
  whyNaivePatchFails: string;
  lockImpactSummary?: string;
  blockingPrimitives?: string[];
  writers: StartupStateWriter[];
  stepByStepGuide: string[];
}

export interface StartupFunctionReadiness {
  functionVa: number;
  functionName: string;
  callers: Array<{ va: number; name: string }>;
  callerGateCount: number;
  primaryGateVa?: number;
  primaryGateSize?: number;
  primaryGateInsn?: string;
  primaryGatePolarity?: 'jumps_to_reject' | 'jumps_to_accept';
  stateVarsRead: number[];
  stateVarsWritten: number[];
  downstreamDependents: Array<{ functionVa: number; functionName: string; stateVarVa: number }>;
  blockingPrimitives: string[];
  mayLockProcess: boolean;
  startConditionSummary: string;
  ifNotStartedImpact: string;
  recommendedAction: string;
}

export interface StartupPrerequisite {
  id: string;
  label: string;
  kind:
    | 'login_name'
    | 'login_date'
    | 'license_key'
    | 'config_file'
    | 'environment'
    | 'input_length'
    | 'hash_checksum'
    | 'state_gate'
    | 'process_lock'
    | 'api_gate'
    | 'mutex_lock'
    | 'dll_dependency'
    | 'integrity_check'
    | 'privilege_check'
    | 'generic_gate';
  categoryLabel: string;
  whatItDoes: string;
  ruleSteps: string[];
  onPassSummary: string;
  onFailSummary: string;
  gateVa: number;
  gateBranchVa?: number;
  gateBranchSize?: number;
  gatePolarity?: 'jumps_to_reject' | 'jumps_to_accept';
  stringLiteralVa?: number;
  stringLiteralCapacity?: number;
  functionName: string;
  parameterReg?: string;
  ruleSummary: string;
  minLength?: number;
  exactLength?: number;
  requiredPrefix?: string;
  hashAlgorithm?: PrerequisiteHashAlgorithm;
  expectedHashHex?: string;
  exampleValid: string;
  appliedExampleValue?: string;
  status: 'Enforced' | 'BypassedByPatch' | 'PatchedWithExample' | 'ModifiedByPatch';
  mayLockProcessIfSkipped?: boolean;
  lockRiskReason?: string;
  criticalSideEffects?: string[];
  stageOrder?: number;
  decodedConditionInsn?: string;
  branchPassVa?: number;
  branchFailVa?: number;
  callers?: string[];
  referencedApis?: string[];
  referencedStrings?: string[];
  stateVarVa?: number;
  downstreamDependents?: string[];
  downstreamImpact?: string;
  confidence?: number;
  proven?: boolean;
  evidenceItems?: string[];
  patchOptions: PrerequisitePatchOption[];
  dependencyTrace?: StartupDependencyTrace;
}

export interface BinaryMetadataSnapshot {
  documentId: string;
  fileName: string;
  fileSize: number;
  format: BinaryFormat;
  arch: ArchitectureMode;
  imageBase: number;
  entryPointVa: number;
  checksum: number;
  sha256: string;
  fnv1a64: string;
  sections: BinarySection[];
  imports: BinaryImport[];
  exports: BinaryExport[];
  functions: BinaryFunction[];
  strings: ExtractedString[];
  packer: PackerTriage;
  prerequisites: StartupPrerequisite[];
  functionReadiness?: StartupFunctionReadiness[];
  unpackProvenance?: {
    parentFileName: string;
    stubEntryVa: number;
    recoveredOepVa: number;
    restoredBytes: number;
  };
}

export type FlowCategory = 'none' | 'call' | 'jcc' | 'jmp' | 'ret' | 'syscall' | 'trap';

export type StackBoundaryRole = 'prologue' | 'epilogue';

export interface DecodedInstruction {
  va: number;
  fileOffset: number;
  size: number;
  bytesHex: string;
  rawBytes: number[];
  patched: boolean;
  originalBytes?: number[];
  mnemonic: string;
  operands: string;
  flow: FlowCategory;
  targetVa?: number;
  symbolComment?: string;
  stringPreview?: string;
  calleePreview?: string;
  functionHeader?: string;
  stackRole?: StackBoundaryRole;
}

export interface DecodedCodePage {
  pageIndex: number;
  startVa: number;
  endVa: number;
  sectionName: string;
  executable: boolean;
  instructions: DecodedInstruction[];
}

export type BreakpointMode = 'software' | 'hardware_dr0' | 'conditional' | 'disabled';

export interface BreakpointRecord {
  va: number;
  mode: BreakpointMode;
  condition?: string;
  hits: number;
  note?: string;
}

export type BookmarkCategory = 'general' | 'prerequisite' | 'writer' | 'gate' | 'function';

export interface BookmarkRecord {
  va: number;
  label: string;
  note?: string;
  category?: BookmarkCategory;
  createdAt: number;
}

export interface SavedWorkspaceSummary {
  sha256: string;
  fileName: string;
  fileSize: number;
  format: BinaryFormat;
  arch: ArchitectureMode;
  updatedAt: number;
  patchCount: number;
  bookmarkCount: number;
  renameCount: number;
  functionCount: number;
  stringCount: number;
  isUnpackedCreation?: boolean;
  parentSha256?: string;
  parentFileName?: string;
  linkedUnpackedSha256?: string;
  linkedUnpackedFileName?: string;
}

export interface BytePatchRecord {
  va: number;
  rva?: number;
  fileOffset: number;
  originalBytes: number[];
  patchedBytes: number[];
  description: string;
  enabled: boolean;
  prerequisiteId?: string;
  patchKind?: PrerequisitePatchMode | 'manual';
}

export interface SignatureMatch {
  va: number;
  fileOffset: number;
  section: string;
  bytesHex: string;
  contextInstruction: string;
}

export interface DecompiledLine {
  lineNumber: number;
  va?: number;
  text: string;
  kind: 'signature' | 'code' | 'comment' | 'ir_block' | 'ir_op';
}

export interface DecompileIrStats {
  blockCount: number;
  irOpCount: number;
  ssaValueCount: number;
  structuredBranches: number;
  structuredLoops: number;
  eliminatedBookkeeping: number;
  recoveredLocals: number;
}

export interface DecompileResult {
  functionVa: number;
  functionName: string;
  pseudoCLines: DecompiledLine[];
  pythonLines: DecompiledLine[];
  irLines: DecompiledLine[];
  irStats: DecompileIrStats;
  referencedStrings: string[];
  callees: string[];
}

export interface StackSlotItem {
  offsetFromFrame: number;
  displayOffset: string;
  size: number;
  role: 'caller_arg' | 'shadow_space' | 'return_addr' | 'saved_reg' | 'local_var';
  label: string;
  hint?: string;
  refVas: number[];
}

export interface InstructionSpTrace {
  va: number;
  text: string;
  spDelta: number;
  cumulativeSp: number;
  phase: 'prologue' | 'body' | 'epilogue';
}

export interface StackFrameAnalysis {
  functionVa: number;
  functionName: string;
  framePointer: 'rbp' | 'ebp' | 'rsp' | 'esp';
  usesFramePointer: boolean;
  prologueSpan?: { startVa: number; endVa: number; instructionVas: number[] };
  epilogueSpans: Array<{ startVa: number; endVa: number; instructionVas: number[] }>;
  savedRegisters: string[];
  localAreaBytes: number;
  shadowSpaceBytes: number;
  totalFrameBytes: number;
  abiAligned16: boolean;
  alignmentNote: string;
  slotsHighToLow: StackSlotItem[];
  spTrace: InstructionSpTrace[];
}

export interface MinimapBin {
  index: number;
  startRow: number;
  endRow: number;
  startVa: number;
  endVa: number;
  sectionName: string;
  executableRatio: number;
  functionDensity: number;
  hasEntryPoint: boolean;
  hasSelection: boolean;
  breakpointVas: number[];
  patchedCount: number;
}

export interface MinimapModel {
  binCount: number;
  totalRows: number;
  bins: MinimapBin[];
  orderedBreakpoints: number[];
}

export type PatchAntiTamperStrategy =
  | 'zero_byte_dr_virtual'
  | 'hybrid_dr_plus_data'
  | 'ram_live_untouched_disk';

export type PatchTimingMode =
  | 'pre_entry_suspended'
  | 'post_init_settle'
  | 'hw_dr_virtual';

export interface PatchExportBundle {
  scriptFileName: string;
  manifestFileName: string;
  patchedBinaryFileName: string;
  batchScript: string;
  manifestJson: string;
  sampleAuditLog: string;
  originalSha256: string;
  patchedSha256: string;
  originalFnv1a64: string;
  patchedChecksum: number;
  patchCount: number;
  isUnpackedApp: boolean;
  hasSelfIntegrityCheck: boolean;
  integrityReasons: string[];
  defaultSettleDelayMs: number;
  patchTimingMode: PatchTimingMode;
  patchStrategy: PatchAntiTamperStrategy;
  codePatchCount: number;
  dataPatchCount: number;
  /** Real normal executable filename targeted by the exported patch.cmd (e.g. `app.exe`, never `app.unpacked.exe`). */
  realNormalTargetFileName: string;
  /** Analysis artifact filename where RVAs/patches were authored (e.g. `app.unpacked.exe`). */
  analysisSourceFileName: string;
  /** Known unpacked artifact names explicitly skipped by default unless `--unpacked` is passed. */
  ignoredUnpackedArtifacts: string[];
}

export interface UnpackedPatchRunResult {
  ok: boolean;
  resolvedTargetFileName: string;
  resolutionMethod:
    | 'real_normal_exe_runtime'
    | 'standard_target'
    | 'explicit_unpacked_opt_in'
    | 'refused_unpacked_only'
    | 'failed';
  outputFileName: string;
  appliedPatchCount: number;
  beforeSha256: string;
  afterSha256: string;
  repairedPeChecksum: number;
  realExeUntouchedOnDisk?: boolean;
  patchedBytesOut?: Uint8Array;
  transcript: string[];
}

export interface SnippetRegisterState {
  rip: number;
  rsp: number;
  rbp: number;
  rax: number;
  rbx: number;
  rcx: number;
  rdx: number;
  rsi: number;
  rdi: number;
  r8: number;
  r9: number;
  zf: boolean;
  cf: boolean;
  sf: boolean;
  of: boolean;
}

export interface SnippetStringArgInjection {
  register: 'rcx' | 'rdx' | 'r8' | 'r9' | 'rdi' | 'rsi';
  value: string;
}

export interface SnippetEmulationRequest {
  startVa: number;
  stopVa?: number;
  maxSteps: number;
  followInternalCalls: boolean;
  stubExternalCalls: boolean;
  defaultStubReturn: number;
  initialRegisters?: Partial<SnippetRegisterState>;
  stringInjections?: SnippetStringArgInjection[];
}

export interface SnippetRegDelta {
  reg: string;
  beforeHex: string;
  afterHex: string;
}

export interface SnippetApiCallRecord {
  step: number;
  callSiteVa: number;
  targetSymbol: string;
  argsSummary: string;
  returnValueHex: string;
}

export interface SnippetStepTrace {
  step: number;
  va: number;
  bytesHex: string;
  instructionText: string;
  patched: boolean;
  regDeltas: SnippetRegDelta[];
  flagsSummary: string;
  memoryNote?: string;
  branchOutcome?: 'taken' | 'not_taken' | 'call' | 'ret';
}

export interface SnippetStackWord {
  address: number;
  offsetFromRsp: number;
  valueHex: string;
  annotation?: string;
}

export interface SnippetEmulationResult {
  startVa: number;
  finalVa: number;
  stepsExecuted: number;
  stopReason: 'returned' | 'reached_stop_va' | 'step_budget_reached' | 'unmapped_exec' | 'trap';
  returnValueHex: string;
  initialRegisters: SnippetRegisterState;
  finalRegisters: SnippetRegisterState;
  trace: SnippetStepTrace[];
  apiCalls: SnippetApiCallRecord[];
  stackSnapshot: SnippetStackWord[];
  injectedStrings: Array<{ register: string; address: number; value: string }>;
}

export type CfgBlockDisplayMode = 'assembly' | 'ssa_ir' | 'python';

export type CfgEdgePolarity = 'unconditional' | 'true' | 'false' | 'switch' | 'loop';

export interface CfgBlockLine {
  va: number;
  bytesHex?: string;
  mnemonic?: string;
  text: string;
  comment?: string;
  patched?: boolean;
  emulatedHits?: number;
}

export interface CfgVisualNode {
  id: string;
  startVa: number;
  endVa: number;
  label: string;
  layer: number;
  orderInLayer: number;
  x: number;
  y: number;
  width: number;
  height: number;
  isEntry: boolean;
  isReturn: boolean;
  isLoopHeader: boolean;
  isFolded: boolean;
  matchesSearch: boolean;
  emulatedVisits: number;
  preds: number[];
  succs: number[];
  assemblyLines: CfgBlockLine[];
  ssaIrLines: CfgBlockLine[];
  pythonLines: CfgBlockLine[];
}

export interface CfgVisualEdge {
  id: string;
  fromVa: number;
  toVa: number;
  polarity: CfgEdgePolarity;
  isBackEdge: boolean;
  emulatedTraversed: boolean;
  emulatedCount: number;
  label?: string;
  points: Array<{ x: number; y: number }>;
}

export interface CfgVisualModel {
  functionVa: number;
  functionName: string;
  nodes: CfgVisualNode[];
  edges: CfgVisualEdge[];
  canvasWidth: number;
  canvasHeight: number;
  loopCount: number;
  matchedBlockCount: number;
}

export type StringPatchEncoding = 'utf8' | 'utf16le';

export type StringZeroFillPolicy = 'null_and_zero_fill' | 'null_preserve_tail' | 'exact_no_null';

export interface PatchTargetInspection {
  va: number;
  fileOffset: number;
  sectionName: string;
  executableSection: boolean;
  isStringSlot: boolean;
  encoding: StringPatchEncoding;
  slotStartVa: number;
  slotFileOffset: number;
  payloadBytes: number;
  slotCapacityBytes: number;
  maxWritableChars: number;
  currentText: string;
  escapedDraft: string;
  originalBytes: number[];
  activeBytes: number[];
  instructionText: string;
  instructionLength: number;
}

export interface StringPatchRequest {
  va: number;
  text: string;
  encoding: StringPatchEncoding;
  zeroFillPolicy: StringZeroFillPolicy;
  interpretEscapes: boolean;
  allowOverflow: boolean;
  description?: string;
}

export interface PatchBundleExportOptions {
  selectedPatchVas?: number[];
  settleDelayMs?: number;
  timeoutMs?: number;
  simulatedLiveModuleBase?: number;
  /** Opt-in to Win32 debugger-attached HW DR0-DR3 virtual patching (`--dr`). Defaults to false (Zero-Debugger Live RAM mode). */
  preferDrVirtualMode?: boolean;
  /** Force pre-entry CREATE_SUSPENDED patching (`--pre-entry`) even if self-integrity indicators exist. */
  forcePreEntry?: boolean;
  /** Force post-startup settle patching (`--post-init`) so startup self-CRC completes on pristine bytes first. */
  forcePostInit?: boolean;
}

