export enum FeatureWorkspace {
  Projects = 'Projects',
  Communications = 'Communications',
  SigScanner = 'Sig Scanner',
  BinaryView = 'Binary View',
  MemoryTools = 'Memory Tools',
  BinaryDiff = 'Binary Diff',
  BinaryTech = 'Binary Tech',
  Cortex = 'Cortex',
  Prism = 'Prism',
  Sources = 'Sources',
}

export enum Representation {
  Overview = 'Overview',
  Assembly = 'Assembly',
  Pseudocode = 'Pseudocode',
  Hex = 'Hex',
  Graph = 'Graph',
  CallGraph = 'Call Graph',
  LiveAssembly = 'Live Assembly',
  ActionTrails = 'Action Trails',
  Prerequisites = 'Prerequisites',
}

export enum WorkflowPreset {
  Analyze = 'Analyze',
  Debug = 'Debug',
  Memory = 'Memory',
  Compare = 'Compare',
}

export enum ThemeName {
  Midnight = 'Midnight',
  Slate = 'Slate',
  Light = 'Light',
  Monokai = 'Monokai',
  SolarizedDark = 'Solarized Dark',
  Dracula = 'Dracula',
  Nord = 'Nord',
  Matrix = 'Matrix',
  Paper = 'Paper',
  Axiom = 'Axiom',
}

export enum UiDensity {
  Compact = 'Compact',
  Comfortable = 'Comfortable',
  Spacious = 'Spacious',
}

export enum DecoderEngine {
  Zydis = 'Zydis',
  Capstone = 'Capstone',
}

export enum AddressSpace {
  FILE = 'FILE',
  LIVE = 'LIVE',
}

export enum ArchMode {
  X64 = 'x64',
  X86 = 'x86',
  X86_16 = 'x86-16',
}

export enum BinaryFormat {
  PE64 = 'PE32+ (x64)',
  PE32 = 'PE32 (x86)',
  ELF64 = 'ELF64',
  ELF32 = 'ELF32',
  MACHO = 'Mach-O',
  JVM_CLASS = 'JVM .class',
  RAW = 'Raw Binary',
}

export enum BreakpointState {
  Armed = 'armed',
  Hardware = 'hardware',
  Conditional = 'conditional',
  Saved = 'saved',
  Disabled = 'disabled',
}

export interface BreakpointEntry {
  state: BreakpointState;
  condition?: string;
  hwSlot?: 'DR0' | 'DR1' | 'DR2' | 'DR3';
  hwKind?: 'exec' | 'write' | 'rdwr';
  hitCount: number;
}

export enum MnemonicCategory {
  Mov = 'mov',
  Branch = 'branch',
  Call = 'call',
  Math = 'math',
  Stack = 'stack',
  Return = 'return',
  Other = 'other',
}

export enum TokenKind {
  Register = 'reg',
  Immediate = 'number',
  Pointer = 'pointer',
  Symbol = 'symbol',
  Target = 'target',
  Plain = 'plain',
}

export interface OperandToken {
  kind: TokenKind;
  text: string;
  targetVa?: bigint;
}

export interface BinarySection {
  name: string;
  virtualAddress: bigint;
  virtualSize: number;
  rawOffset: number;
  rawSize: number;
  executable: boolean;
  writable: boolean;
  readable: boolean;
  entropy: number;
}

export interface ImportEntry {
  dll: string;
  name: string;
  iatVa: bigint;
  category: string;
  summary: string;
}

export interface ExportEntry {
  name: string;
  va: bigint;
  ordinal: number;
}

export interface ExtractedString {
  va: bigint;
  fileOffset: number;
  encoding: 'ASCII' | 'UTF-16LE';
  value: string;
  sectionName: string;
}

export interface DecodedInstruction {
  index: number;
  va: bigint;
  fileOffset: number;
  size: number;
  bytesHex: string;
  rawBytes: number[];
  mnemonic: string;
  category: MnemonicCategory;
  tokens: OperandToken[];
  operandsText: string;
  branchTargetVa?: bigint;
  callTargetVa?: bigint;
  isConditionalBranch: boolean;
  conditionCode?: string;
  autoComment?: string;
  explanation: string;
  functionVa?: bigint;
  sectionName: string;
}

export interface BasicBlock {
  id: string;
  startVa: bigint;
  endVa: bigint;
  instructions: DecodedInstruction[];
  outEdges: { toVa: bigint; kind: 'true' | 'false' | 'unconditional' | 'fallthrough' }[];
}

export interface FunctionRecord {
  va: bigint;
  endVa: bigint;
  defaultName: string;
  guessedName?: string;
  guessReason?: string;
  signature: string;
  plainSummary: string;
  abiNotes: string[];
  sectionName: string;
  instructionCount: number;
  callsTo: bigint[];
  calledBy: bigint[];
  isEntry: boolean;
  isExport: boolean;
}

export interface PatchRecord {
  id: string;
  setId: string;
  fileOffset: number;
  va: bigint;
  originalByte: number;
  patchedByte: number;
  note: string;
}

export interface PatchSet {
  id: string;
  name: string;
  enabled: boolean;
}

export interface XrefRecord {
  fromVa: bigint;
  toVa: bigint;
  kind: 'call' | 'branch' | 'data';
  mnemonic: string;
  fromFunctionName: string;
}

export interface TriageStage {
  stage: string;
  title: string;
  status: 'Observed' | 'Proven' | 'Candidate' | 'Unknown';
  detail: string;
  va?: bigint;
}

export interface PackerFinding {
  verdict: 'Clean' | 'Packed' | 'Suspicious';
  family: string;
  confidence: string;
  route: string;
  oepHintVa?: bigint;
  canStaticUnpack: boolean;
  evidence: string[];
}

export interface EmbeddedPayload {
  offset: number;
  size: number;
  encoding: string;
  summary: string;
  sectionName: string;
}

export interface PseudocodeLine {
  lineNumber: number;
  text: string;
  va?: bigint;
  indent: number;
}

export interface UnpackProvenance {
  parentName: string;
  parentHash: string;
  parentPackedBytes?: Uint8Array;
  packerStripped: string;
  stubEntryVa: bigint;
  recoveredOepVa: bigint;
  rebuiltImportsCount: number;
  recoveredFunctionsCount: number;
  recoveredStringsCount: number;
  transferredNotesCount: number;
  summaryNotes: string[];
  limitations: string[];
}

export interface RepackGateSummary {
  id: string;
  label: string;
  va: bigint;
  status: 'Enforced' | 'BypassedByPatch' | 'InvertedByPatch';
  detail: string;
}

export interface RepackProvenance {
  sourceUnpackedName: string;
  sourceUnpackedHash: string;
  parentTemplateName: string;
  parentPackedBytes?: Uint8Array;
  packerProfile: string;
  bakedPatchCount: number;
  bakedPatchSummaries: string[];
  payloadSize: number;
  containerSize: number;
  stubEntryVa: bigint;
  targetOepVa: bigint;
  roundTripVerified: boolean;
  preservedSections: string[];
  gateSummaries: RepackGateSummary[];
  carriedContext: {
    userComments: Record<string, string>;
    userRenames: Record<string, string>;
    bookmarks: { va: bigint; label: string }[];
    notes: string;
  };
}

export interface StartupRequirement {
  id: string;
  kind: 'login_name' | 'login_date' | 'license_key' | 'config_file' | 'registry_state' | 'network_endpoint';
  label: string;
  required: boolean;
  confidence: 'Proven' | 'Candidate';
  expectedFormat: string;
  plainExplanation: string;
  failureConsequence: string;
  evidenceSource: string;
  checkVa?: bigint;
  functionName?: string;
  exampleValidValue: string;
}

export interface BinaryDocument {
  id: string;
  name: string;
  hash: string;
  format: BinaryFormat;
  arch: ArchMode;
  imageBase: bigint;
  entryPointVa: bigint;
  originalBytes: Uint8Array;
  workingBytes: Uint8Array;
  sections: BinarySection[];
  imports: ImportEntry[];
  exports: ExportEntry[];
  strings: ExtractedString[];
  instructions: DecodedInstruction[];
  vaToInsnIndex: Map<bigint, number>;
  functions: FunctionRecord[];
  xrefs: XrefRecord[];
  triageStages: TriageStage[];
  startupRequirements: StartupRequirement[];
  unpackProvenance?: UnpackProvenance;
  repackProvenance?: RepackProvenance;
  packer: PackerFinding;
  embeddedPayloads: EmbeddedPayload[];
  patchSets: PatchSet[];
  patches: PatchRecord[];
  userComments: Record<string, string>;
  userRenames: Record<string, string>;
  bookmarks: { va: bigint; label: string }[];
  notes: string;
}

export interface LiveRegisters {
  RAX: bigint;
  RBX: bigint;
  RCX: bigint;
  RDX: bigint;
  RSI: bigint;
  RDI: bigint;
  RBP: bigint;
  RSP: bigint;
  RIP: bigint;
  R8: bigint;
  R9: bigint;
  R10?: bigint;
  R11?: bigint;
  R12?: bigint;
  R13?: bigint;
  R14?: bigint;
  R15?: bigint;
  RFL?: bigint;
  ZF: number;
  CF: number;
  SF: number;
  OF: number;
  PF: number;
  DF?: number;
}

export interface LiveThreadInfo {
  tid: number;
  rip: bigint;
  name: string;
  suspended: boolean;
}

export interface LiveModuleInfo {
  name: string;
  base: bigint;
  size: number;
  path: string;
  isMain: boolean;
}

export interface AntiDebugPolicyState {
  preserveCodeIntegrity: boolean;
  hideBeingDebugged: boolean;
  normalizeProcessHeap: boolean;
  hideProcessDebugQueries: boolean;
  neutralizeInvalidHandleClose: boolean;
  maskDebugRegisters: boolean;
  interceptDirectSyscalls: boolean;
  byteCleanNtdllDrHooks: boolean;
  spoofExplorerParentPid: boolean;
  bypassTlsCallbacks: boolean;
  runAsInvoker: boolean;
  pinnedDirectSyscallRvas: string;
}

export interface AntiDebugFinding {
  id: string;
  va: bigint;
  kind:
    | 'api_probe'
    | 'direct_syscall'
    | 'peb_read'
    | 'code_crc_int3'
    | 'timing_rdtsc'
    | 'thread_hide';
  severity: 'Blocker' | 'High' | 'Medium';
  title: string;
  instructionText: string;
  failureSymptom: string;
  policyKey: keyof Omit<AntiDebugPolicyState, 'pinnedDirectSyscallRvas'>;
  mitigation: string;
  concealed: boolean;
}

export type WorkflowCategory =
  | 'denial'
  | 'login'
  | 'subscribe'
  | 'anti_debug'
  | 'success'
  | 'other';

export interface WorkflowStringTrail {
  id: string;
  stringVa: bigint;
  stringFileOffset: number;
  stringValue: string;
  encoding: 'ASCII' | 'UTF-16LE';
  category: WorkflowCategory;
  relevanceScore: number;
  matchedKeywords: string[];
  refVa?: bigint;
  refInstructionText?: string;
  ownerFunctionVa?: bigint;
  ownerFunctionName?: string;
  ownerIsHeuristicName?: boolean;
  predicateVa?: bigint;
  predicateText?: string;
  controllingGateVa?: bigint;
  controllingGateText?: string;
  gatePatchedState: 'Unmodified' | 'Bypassed (NOP)' | 'Inverted' | 'Patched';
  branchPolarity: string;
  upstreamCallVa?: bigint;
  upstreamCalleeVa?: bigint;
  upstreamCalleeName?: string;
  upstreamByteChecks: string[];
  honestyNote: string;
}

export interface TraceHitRecord {
  step: number;
  va: bigint;
  funcName: string;
  insnText: string;
  landmark: 'ANTI_DEBUG_MASKED' | 'VALIDATOR_CALL' | 'DECISION_GATE' | 'WORKFLOW_STRING' | 'STEP';
  category?: WorkflowCategory;
  detail: string;
}

export interface LaunchBlockedError {
  title: string;
  code: string;
  va: bigint;
  detail: string;
  requiredFixes: string[];
}

export interface LiveSessionState {
  attached: boolean;
  paused: boolean;
  stealthMode: boolean;
  launchBlockedError: LaunchBlockedError | null;
  pid: number;
  tid: number;
  sessionId: number;
  lastEvent: string;
  ripVa: bigint;
  registers: LiveRegisters;
  changedRegs: string[];
  traceEnabled: boolean;
  tracedVas: Set<string>;
  traceHits: TraceHitRecord[];
  antiDebugEvents: {
    id: number;
    va: bigint;
    probe: string;
    mitigation: string;
    status: 'Concealed' | 'Triggered';
  }[];
  threads: LiveThreadInfo[];
  modules: LiveModuleInfo[];
  debugOutput: string[];
  watchExpressions: string[];
  antiDebugPolicy: AntiDebugPolicyState;
  callStack: { frame: number; funcName: string; va: bigint; returnVa: bigint }[];
  serverWatchActive: boolean;
  networkEvents: {
    id: number;
    api: string;
    endpoint: string;
    direction: 'Connect' | 'Request' | 'Reply';
    bytes: number;
    status: string;
    callerVa: bigint;
  }[];
}
