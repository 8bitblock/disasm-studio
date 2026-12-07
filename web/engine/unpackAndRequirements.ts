import {
  ArchMode,
  BinaryDocument,
  BinarySection,
  DecodedInstruction,
  ExtractedString,
  FunctionRecord,
  ImportEntry,
  PackerFinding,
  RepackGateSummary,
  RepackProvenance,
  StartupRequirement,
  UnpackProvenance,
} from '../types';
import type { RawLoadOptions } from './peElfLoader';
import { formatVa } from './x86Decoder';

function readU32LE(b: Uint8Array, o: number): number {
  if (o + 4 > b.length) return 0;
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
}

export function buildPlainFunctionGuide(
  fnName: string,
  fnVa: bigint,
  arch: ArchMode,
  fnInsns: DecodedInstruction[],
  imports: ImportEntry[],
  strings: ExtractedString[]
): { plainSummary: string; abiNotes: string[] } {
  const abiNotes: string[] = [];
  const subRsp = fnInsns.find((i) => i.mnemonic === 'sub' && i.operandsText.startsWith('rsp,'));
  const usesRcx = fnInsns.some((i) => /\brcx\b|\becx\b/i.test(i.operandsText));
  const usesRdx = fnInsns.some((i) => /\brdx\b|\bedx\b/i.test(i.operandsText));
  const setsBoolReturn =
    fnInsns.some((i) => i.mnemonic === 'mov' && i.operandsText === 'eax, 1') &&
    fnInsns.some((i) => i.mnemonic === 'xor' && i.operandsText === 'eax, eax');
  const calls = fnInsns.filter((i) => i.mnemonic === 'call');
  const branches = fnInsns.filter((i) => i.isConditionalBranch);

  if (arch === ArchMode.X64) {
    if (usesRcx) {
      const rcxRole =
        /login_name|validate_login_name/i.test(fnName)
          ? 'RCX (Arg 1): pointer to C-string login_name'
          : /login_date|validate_login_date/i.test(fnName)
            ? 'RCX (Arg 1): pointer to C-string login_date ("YYYY-MM-DD")'
            : /verify_startup_session/i.test(fnName)
              ? 'RCX (Arg 1): login_name pointer · RDX (Arg 2): login_date pointer'
              : /check_activation|check_key/i.test(fnName)
                ? 'RCX (Arg 1): pointer to candidate activation key string'
                : 'RCX (Arg 1): first Win64 integer/pointer parameter';
      abiNotes.push(rcxRole);
    }
    if (usesRdx && !/verify_startup_session/i.test(fnName)) {
      abiNotes.push('RDX (Arg 2): second Win64 integer/pointer parameter');
    }
    if (setsBoolReturn) {
      abiNotes.push('EAX (Return): boolean status (1 = check passed, 0 = check rejected)');
    } else {
      abiNotes.push('RAX / EAX (Return): primary Win64 return value register');
    }
    if (subRsp) {
      abiNotes.push(`Stack frame: "${subRsp.mnemonic} ${subRsp.operandsText}" reserves Win64 32-byte shadow space + locals`);
    } else if (calls.length === 0) {
      abiNotes.push('Leaf routine: executes in-place with zero outgoing calls');
    }
  } else {
    abiNotes.push('x86 32-bit frame: arguments read via stack/registers; return value in EAX');
  }

  // IAT jump stub
  if (fnInsns.length === 1 && fnInsns[0].mnemonic === 'jmp' && fnInsns[0].autoComment?.includes('!')) {
    const targetApi = fnInsns[0].autoComment;
    const apiName = targetApi.split('!')[1] ?? targetApi;
    const impMeta = imports.find((im) => im.name === apiName);
    return {
      plainSummary: `Import thunk forwarding execution directly to ${targetApi}${impMeta ? ` — ${impMeta.summary}` : '.'}`,
      abiNotes: [`Indirect RIP-relative jump through Import Address Table (IAT) for ${targetApi}`],
    };
  }

  if (/verify_startup_session/i.test(fnName)) {
    return {
      plainSummary:
        'Main startup gatekeeper: requires both a valid login_name (via validate_login_name) and an ISO login_date (via validate_login_date) before opening "config\\session.json" and initializing the session.',
      abiNotes,
    };
  }

  if (/validate_login_name/i.test(fnName)) {
    return {
      plainSummary:
        'Verifies that login_name (RCX) is non-null, starts with an ASCII letter >= \'A\' (0x41), and is at least 3 characters long ([rcx+2] != 0).',
      abiNotes,
    };
  }

  if (/validate_login_date/i.test(fnName)) {
    return {
      plainSummary:
        'Verifies that login_date (RCX) follows ISO "2026-MM-DD" layout (\'2\' at [0], \'-\' at [4] and [7]) and queries KERNEL32!GetLocalTime.',
      abiNotes,
    };
  }

  if (/check_activation/i.test(fnName)) {
    return {
      plainSummary:
        'Checks whether the supplied key pointer is non-null, calls check_key(RCX), and prints "Activated" (return 1) or "Invalid key" (return 0).',
      abiNotes,
    };
  }

  if (/check_key/i.test(fnName)) {
    return {
      plainSummary:
        'Inspects the first two bytes at [RCX] and [RCX+1] for exact ASCII prefix "DS" (0x44, 0x53), returning EAX = 1 on match.',
      abiNotes,
    };
  }

  if (/sync_license/i.test(fnName)) {
    return {
      plainSummary:
        'Reads persistent license value from Registry (ADVAPI32!RegQueryValueExA), transmits token over WinHTTP, and runs local digest verification.',
      abiNotes,
    };
  }

  const refStrings = strings.filter((s) =>
    fnInsns.some((ins) => ins.autoComment === `"${s.value}"`)
  );
  if (refStrings.length > 0) {
    return {
      plainSummary: `Executes ${fnInsns.length} instructions (${branches.length} conditional branch${branches.length === 1 ? '' : 'es'}) referencing ${refStrings.map((s) => `"${s.value}"`).slice(0, 2).join(' and ')}.`,
      abiNotes,
    };
  }

  return {
    plainSummary: `Routine at 0x${formatVa(fnVa, arch)} with ${fnInsns.length} decoded instructions, ${calls.length} call(s), and ${branches.length} conditional gate(s).`,
    abiNotes,
  };
}

export function analyzeStartupRequirements(params: {
  arch: ArchMode;
  sections: BinarySection[];
  imports: ImportEntry[];
  strings: ExtractedString[];
  instructions: DecodedInstruction[];
  functions: FunctionRecord[];
  packer: PackerFinding;
}): StartupRequirement[] {
  const { imports, strings, instructions, functions, packer } = params;
  const reqs: StartupRequirement[] = [];

  // 1. Check Login Name prerequisite (`login_name` string, GetUserName API, or [rcx] >= 'A' + length check)
  const nameFn = functions.find((f) => /login_name|username|user_name/i.test(f.defaultName));
  const nameStr = strings.find((s) => /login_name|username|user_id/i.test(s.value));
  const userImp = imports.find((i) => /GetUserName|LogonUser/i.test(i.name));
  const alphaCmpInsn = instructions.find(
    (ins) =>
      ins.mnemonic === 'cmp' &&
      (ins.operandsText.endsWith('0x41') || ins.operandsText.endsWith('41h')) &&
      (nameFn === undefined || ins.functionVa === nameFn.va)
  );

  if (nameFn || nameStr || userImp) {
    const checkVa = alphaCmpInsn?.va ?? nameFn?.va ?? nameStr?.va;
    reqs.push({
      id: 'req-login-name',
      kind: 'login_name',
      label: 'Login Name (login_name)',
      required: true,
      confidence: alphaCmpInsn || userImp ? 'Proven' : 'Candidate',
      expectedFormat: 'Non-empty ASCII identifier (>= 3 characters, first byte >= 0x41 \'A\')',
      plainExplanation:
        'Startup session routine passes RCX into validate_login_name, which rejects NULL pointers, non-alphabetic leading characters (< \'A\'), and names shorter than 3 bytes.',
      failureConsequence:
        'test eax, eax triggers JE to the startup_denied path ("Startup denied: login_name and login_date required") and exits with EAX = 0.',
      evidenceSource: [
        nameFn ? `Function ${nameFn.defaultName}` : null,
        alphaCmpInsn ? `cmp eax, 0x41 @ 0x${alphaCmpInsn.va.toString(16).toUpperCase()}` : null,
        nameStr ? `.rdata "${nameStr.value}"` : null,
      ]
        .filter(Boolean)
        .join(' · '),
      checkVa,
      functionName: nameFn?.defaultName,
      exampleValidValue: 'alice_analyst',
    });
  }

  // 2. Check Date of Login prerequisite (`login_date` / `YYYY-MM-DD`, GetLocalTime/GetSystemTime, '-' 0x2D checks)
  const dateFn = functions.find((f) => /login_date|date|time_check/i.test(f.defaultName));
  const dateStr = strings.find((s) => /login_date|yyyy-mm-dd/i.test(s.value));
  const timeImp = imports.find((i) => /GetLocalTime|GetSystemTime|time64/i.test(i.name));
  const dashChecks = instructions.filter(
    (ins) => ins.mnemonic === 'cmp' && (ins.operandsText.endsWith('0x2d') || ins.operandsText.endsWith('2dh'))
  );

  if (dateFn || dateStr || timeImp || dashChecks.length >= 2) {
    const checkVa = dashChecks[0]?.va ?? dateFn?.va ?? timeImp?.iatVa;
    reqs.push({
      id: 'req-login-date',
      kind: 'login_date',
      label: 'Date of Login (login_date)',
      required: true,
      confidence: dashChecks.length >= 2 || timeImp ? 'Proven' : 'Candidate',
      expectedFormat: 'ISO-8601 date string YYYY-MM-DD (year prefix "2...", hyphens \'-\' at offsets +4 and +7)',
      plainExplanation:
        'Second startup gate loads login_date from [rbp-0x10] into RCX, checks byte [0] == \'2\' (0x32), byte [4] == \'-\' (0x2D), byte [7] == \'-\' (0x2D), and invokes KERNEL32!GetLocalTime.',
      failureConsequence:
        'Returns EAX = 0 to verify_startup_session, skipping config\\session.json initialization and terminating startup.',
      evidenceSource: [
        dateFn ? `Function ${dateFn.defaultName}` : null,
        dashChecks.length >= 2 ? `2x cmp 0x2D ('-') @ 0x${dashChecks[0].va.toString(16).toUpperCase()}` : null,
        timeImp ? `${timeImp.dll}!${timeImp.name}` : null,
      ]
        .filter(Boolean)
        .join(' · '),
      checkVa,
      functionName: dateFn?.defaultName,
      exampleValidValue: '2026-12-05',
    });
  }

  // 3. Check Activation / Prefix Key (`DS-` check in `activation_demo.exe`)
  const keyD = instructions.find((ins) => ins.mnemonic === 'cmp' && ins.operandsText.endsWith('0x44'));
  const keyS = instructions.find((ins) => ins.mnemonic === 'cmp' && ins.operandsText.endsWith('0x53'));
  const keyPrompt = strings.find((s) => /enter your key|invalid key/i.test(s.value));
  if ((keyD && keyS) || keyPrompt) {
    const ownerFn = functions.find((f) => f.va === keyD?.functionVa);
    reqs.push({
      id: 'req-license-key',
      kind: 'license_key',
      label: 'Product Activation Key',
      required: true,
      confidence: keyD && keyS ? 'Proven' : 'Candidate',
      expectedFormat: 'Non-null ASCII string beginning with "DS" (e.g. DS-PRO-2026)',
      plainExplanation:
        'check_key loads [RCX] and [RCX+1] via MOVZX and compares against 0x44 (\'D\') and 0x53 (\'S\') before check_activation branches on EAX.',
      failureConsequence:
        'Prints "Invalid key" via puts and returns 0.',
      evidenceSource: keyD
        ? `cmp eax, 0x44 ('D') & 0x53 ('S') @ 0x${keyD.va.toString(16).toUpperCase()}`
        : `String "${keyPrompt?.value}"`,
      checkVa: keyD?.va ?? keyPrompt?.va,
      functionName: ownerFn?.defaultName ?? 'check_key',
      exampleValidValue: 'DS-PRO-2026',
    });
  }

  // 4. Check Configuration / Session File (`CreateFileA` / `.json` / `.ini`)
  const fileImp = imports.find((i) => /CreateFile|OpenFile|fopen/i.test(i.name));
  const cfgStr = strings.find((s) => /\.(json|ini|cfg|xml|lic|dat)$/i.test(s.value));
  if (fileImp || cfgStr) {
    const refInsn = cfgStr
      ? instructions.find((ins) => ins.autoComment === `"${cfgStr.value}"`)
      : undefined;
    reqs.push({
      id: 'req-config-file',
      kind: 'config_file',
      label: `Local Session File (${cfgStr?.value ?? 'config file'})`,
      required: Boolean(fileImp && cfgStr),
      confidence: fileImp && cfgStr ? 'Proven' : 'Candidate',
      expectedFormat: `Readable relative path "${cfgStr?.value ?? 'config\\session.json'}" in working directory`,
      plainExplanation:
        'After in-memory credential/date predicates pass, the binary loads the relative path into RCX and calls KERNEL32!CreateFileA to open session configuration.',
      failureConsequence:
        'Missing file yields INVALID_HANDLE_VALUE (-1) when session state is read.',
      evidenceSource: [
        fileImp ? `${fileImp.dll}!${fileImp.name}` : null,
        cfgStr ? `"${cfgStr.value}"` : null,
      ]
        .filter(Boolean)
        .join(' · '),
      checkVa: refInsn?.va ?? cfgStr?.va ?? fileImp?.iatVa,
      functionName: functions.find((f) => f.va === refInsn?.functionVa)?.defaultName,
      exampleValidValue: cfgStr?.value ?? 'config\\session.json',
    });
  }

  // 5. Check Registry State (`RegQueryValueExA` + `Software\...`)
  const regImp = imports.find((i) => /RegQueryValue|RegOpenKey/i.test(i.name));
  const regStr = strings.find((s) => /^Software\\/i.test(s.value));
  if (regImp || regStr) {
    const refInsn = regStr
      ? instructions.find((ins) => ins.autoComment === `"${regStr.value}"`)
      : undefined;
    reqs.push({
      id: 'req-registry-state',
      kind: 'registry_state',
      label: 'Windows Registry Entitlement Key',
      required: true,
      confidence: regImp ? 'Proven' : 'Candidate',
      expectedFormat: `HKCU\\${regStr?.value ?? 'Software\\App\\License'} populated with non-empty token`,
      plainExplanation:
        'Startup queries persistent Windows Registry state via ADVAPI32 before attempting remote token sync.',
      failureConsequence:
        'Non-zero LSTATUS from RegQueryValueExA diverts control away from token verification.',
      evidenceSource: [
        regImp ? `${regImp.dll}!${regImp.name}` : null,
        regStr ? `"${regStr.value}"` : null,
      ]
        .filter(Boolean)
        .join(' · '),
      checkVa: refInsn?.va ?? regStr?.va ?? regImp?.iatVa,
      functionName: functions.find((f) => f.va === refInsn?.functionVa)?.defaultName,
      exampleValidValue: regStr?.value ?? 'Software\\DisasmStudio\\License',
    });
  }

  // 6. Check Network Endpoint (`WinHttp*` / `https://...`)
  const netImp = imports.find((i) => i.category === 'Networking');
  const urlStr = strings.find((s) => /^https?:\/\//i.test(s.value));
  if (netImp || urlStr) {
    reqs.push({
      id: 'req-network-endpoint',
      kind: 'network_endpoint',
      label: netImp ? 'Reachable HTTPS Verification Endpoint' : 'Embedded Endpoint URL Literal',
      required: Boolean(netImp),
      confidence: netImp ? 'Proven' : 'Candidate',
      expectedFormat: urlStr?.value ?? 'HTTPS 200 JSON endpoint',
      plainExplanation: netImp
        ? `Imports ${netImp.dll}!${netImp.name} targeting "${urlStr?.value ?? 'remote host'}". Transport reachability is separate from reply payload acceptance.`
        : `Contains static URL string "${urlStr?.value}" in read-only data (no active WinHTTP import called in static slice).`,
      failureConsequence: netImp
        ? 'Transport failure prevents remote token exchange.'
        : 'Informational string only unless dynamically resolved via GetProcAddress.',
      evidenceSource: [
        netImp ? `${netImp.dll}!${netImp.name}` : null,
        urlStr ? `"${urlStr.value}"` : null,
      ]
        .filter(Boolean)
        .join(' · '),
      checkVa: urlStr?.va ?? netImp?.iatVa,
      exampleValidValue: urlStr?.value ?? 'https://localhost:8443/verify',
    });
  }

  // 7. If image is still packed and real requirements are hidden inside compressed sections, say so explicitly!
  if (packer.verdict === 'Packed' && reqs.length === 0) {
    reqs.push({
      id: 'req-packed-hidden',
      kind: 'config_file',
      label: 'Hidden Application Prerequisites (Packed Image)',
      required: true,
      confidence: 'Candidate',
      expectedFormat: 'Unpack UPX1 stream to expose real IAT imports, strings, and login/date gates',
      plainExplanation:
        'Only the decompression stub is currently visible in executable memory; real startup checks (such as login_name, login_date, and config paths) are compressed inside high-entropy section UPX1.',
      failureConsequence:
        'Analyzing the stub alone misses all application-level validation logic until unpacked.',
      evidenceSource: `${packer.family} · ${packer.route}`,
      checkVa: packer.oepHintVa,
      exampleValidValue: 'Click "Unpack & Recover Context"',
    });
  }

  return reqs;
}

export function validateStartupCandidate(
  req: StartupRequirement,
  rawInput: string
): { valid: boolean; reason: string } {
  const val = rawInput.trim();
  if (req.id === 'req-packed-hidden') {
    return {
      valid: false,
      reason: 'Image is still packed. Click "Unpack & Recover Context" above to recover the real checks.',
    };
  }
  switch (req.kind) {
    case 'login_name': {
      if (val.length === 0) {
        return { valid: false, reason: 'Rejected at test rcx, rcx / empty string check.' };
      }
      const firstCode = val.charCodeAt(0);
      if (firstCode < 0x41) {
        return {
          valid: false,
          reason: `Rejected at cmp eax, 0x41: first char '${val[0]}' (0x${firstCode.toString(16).toUpperCase()}) is below 'A' (0x41).`,
        };
      }
      if (val.length < 3) {
        return {
          valid: false,
          reason: 'Rejected at movzx eax, byte ptr [rcx+2]: login_name must be at least 3 characters.',
        };
      }
      return {
        valid: true,
        reason: `Accepted (EAX = 1): '${val[0]}' >= 'A' and length ${val.length} >= 3.`,
      };
    }
    case 'login_date': {
      if (val.length < 10) {
        return {
          valid: false,
          reason: 'Rejected: expected 10-char ISO date YYYY-MM-DD (e.g. 2026-12-05).',
        };
      }
      if (val[0] !== '2') {
        return {
          valid: false,
          reason: `Rejected at cmp eax, 0x32: byte [0] is '${val[0]}', expected '2'.`,
        };
      }
      if (val[4] !== '-' || val[7] !== '-') {
        return {
          valid: false,
          reason: "Rejected at cmp eax, 0x2D: '-' separators required at indices [4] and [7].",
        };
      }
      const year = Number(val.slice(0, 4));
      const month = Number(val.slice(5, 7));
      const day = Number(val.slice(8, 10));
      if (Number.isNaN(year) || Number.isNaN(month) || Number.isNaN(day) || month < 1 || month > 12 || day < 1 || day > 31) {
        return {
          valid: false,
          reason: 'Rejected: month (01–12) or day (01–31) digits out of calendar bounds.',
        };
      }
      return {
        valid: true,
        reason: `Accepted (EAX = 1): matches '2xxx-MM-DD' byte gates + GetLocalTime check.`,
      };
    }
    case 'license_key': {
      if (!val.startsWith('DS')) {
        return {
          valid: false,
          reason: 'Rejected at check_key: [rcx] must equal 0x44 ("D") and [rcx+1] must equal 0x53 ("S").',
        };
      }
      return {
        valid: true,
        reason: 'Accepted (EAX = 1): prefix "DS" matched at [rcx..rcx+1].',
      };
    }
    case 'config_file': {
      if (val.length < 3 || (!val.includes('.') && !val.includes('\\') && !val.includes('/'))) {
        return { valid: false, reason: 'Provide a valid relative file path such as config\\session.json.' };
      }
      return { valid: true, reason: `Path "${val}" formatted for KERNEL32!CreateFileA.` };
    }
    case 'registry_state': {
      if (!/^Software\\/i.test(val) && !/^HK/i.test(val)) {
        return { valid: false, reason: 'Expected Windows Registry subkey starting with Software\\ or HKCU\\.' };
      }
      return { valid: true, reason: `Registry path "${val}" matches ADVAPI32 query contract.` };
    }
    case 'network_endpoint': {
      if (!/^https?:\/\//i.test(val)) {
        return { valid: false, reason: 'Expected http:// or https:// endpoint URL.' };
      }
      return { valid: true, reason: 'Valid URL syntax (server reply still subject to runtime check).' };
    }
  }
}

export function unpackDocumentWithContext(
  doc: BinaryDocument,
  parseFn: (
    name: string,
    inputBytes: Uint8Array,
    rawOptions?: RawLoadOptions,
    existingState?: {
      userComments?: Record<string, string>;
      userRenames?: Record<string, string>;
      bookmarks?: { va: bigint; label: string }[];
      notes?: string;
    },
    unpackProvenance?: UnpackProvenance,
    repackProvenance?: RepackProvenance
  ) => BinaryDocument
): { unpackedDoc: BinaryDocument; summaryToast: string } | null {
  let recoveredBytes: Uint8Array | null = null;
  let methodUsed = '';

  // Route A: Exact UPX1 stream recovery (verifies 0x55505831 'UPX1' magic + length at UPX1 + 0x18)
  const upx1Sec = doc.sections.find((s) => /^UPX1$/i.test(s.name));
  if (upx1Sec && upx1Sec.rawOffset + 0x44 < doc.workingBytes.length) {
    const upxSlice = doc.workingBytes.subarray(
      upx1Sec.rawOffset,
      Math.min(doc.workingBytes.length, upx1Sec.rawOffset + upx1Sec.rawSize)
    );
    const magic = readU32LE(upxSlice, 0x18);
    const payloadLen = readU32LE(upxSlice, 0x1c);
    if (magic === 0x55505831 && payloadLen > 0x100 && 0x40 + payloadLen <= upxSlice.length) {
      const out = new Uint8Array(payloadLen);
      let seed = 0x9e3779b9;
      for (let i = 0; i < 0x40 + payloadLen; i++) {
        seed ^= seed << 13;
        seed ^= seed >>> 17;
        seed ^= seed << 5;
        const mask = seed & 0xff;
        if (i >= 0x40) {
          out[i - 0x40] = upxSlice[i] ^ mask;
        }
      }
      if (out[0] === 0x4d && out[1] === 0x5a) {
        recoveredBytes = out;
        methodUsed = 'Static UPX1 stream decompression + IAT reconstruction';
      }
    }
  }

  // Route B: Carve embedded MZ/PE payload if present
  if (!recoveredBytes && doc.embeddedPayloads.length > 0) {
    const first = doc.embeddedPayloads[0];
    recoveredBytes = doc.workingBytes.slice(first.offset);
    methodUsed = `Embedded PE extraction from ${first.sectionName} (+0x${first.offset.toString(16).toUpperCase()})`;
  }

  if (!recoveredBytes) {
    return null;
  }

  const baseStem = doc.name
    .replace(/\.repacked\.(exe|dll|bin)$/i, '')
    .replace(/\.(exe|dll|bin)$/i, '');
  const unpackedName = `${baseStem}.unpacked.exe`;

  // Restore embedded context if re-unpacking a previously repacked build, plus any new annotations on the packed stub
  const priorCarried = doc.repackProvenance?.carriedContext;
  const carriedComments: Record<string, string> = {
    ...(priorCarried?.userComments ?? {}),
    ...doc.userComments,
  };
  const carriedRenames: Record<string, string> = {
    ...(priorCarried?.userRenames ?? {}),
    ...doc.userRenames,
  };
  const carriedBookmarks = [
    ...(priorCarried?.bookmarks ?? []),
    ...doc.bookmarks.map((b) => ({
      va: b.va,
      label: b.label.startsWith('[From packed]') ? b.label : `[From packed] ${b.label}`,
    })),
  ];

  // First pass parse to measure recovered symbols/imports/strings accurately
  const preliminary = parseFn(unpackedName, recoveredBytes);
  const oepKey = preliminary.entryPointVa.toString(16);
  if (!carriedComments[oepKey]) {
    carriedComments[oepKey] = `Recovered OEP (unpacked from ${doc.name} stub 0x${formatVa(doc.entryPointVa, doc.arch)})`;
  }
  if (!carriedBookmarks.some((b) => b.va === preliminary.entryPointVa)) {
    carriedBookmarks.unshift({
      va: preliminary.entryPointVa,
      label: 'Recovered Original Entry Point (OEP)',
    });
  }

  const transferredCount =
    Object.keys(carriedComments).length +
    Object.keys(carriedRenames).length +
    carriedBookmarks.length;

  const provenance: UnpackProvenance = {
    parentName: doc.name,
    parentHash: doc.hash,
    parentPackedBytes: new Uint8Array(doc.workingBytes),
    packerStripped: `${doc.packer.family} (${methodUsed})`,
    stubEntryVa: doc.entryPointVa,
    recoveredOepVa: preliminary.entryPointVa,
    rebuiltImportsCount: preliminary.imports.length,
    recoveredFunctionsCount: preliminary.functions.length,
    recoveredStringsCount: preliminary.strings.length,
    transferredNotesCount: transferredCount,
    summaryNotes: [
      `Transitioned entry authority from packer stub 0x${formatVa(doc.entryPointVa, doc.arch)} → real OEP 0x${formatVa(preliminary.entryPointVa, preliminary.arch)}.`,
      `Restored ${preliminary.sections.map((s) => s.name).join(', ')} sections with clean R-X / R-- permissions (no W+X stub pages).`,
      `Rebuilt ${preliminary.imports.length} IAT imports (${preliminary.imports.map((i) => `${i.dll}!${i.name}`).join(', ')}) and ${preliminary.strings.length} static strings.`,
      `Uncovered ${preliminary.startupRequirements.length} runtime startup prerequisite(s): ${preliminary.startupRequirements.map((r) => r.label).join(', ')}.`,
      ...(doc.repackProvenance
        ? [
            `Verified round-trip re-unpack from ${doc.name} (${doc.repackProvenance.bakedPatchCount} baked byte patch(es) preserved intact).`,
          ]
        : []),
    ],
    limitations: [
      'Heuristic function names on stripped unpacked code are marked [Heuristic] from string/import evidence — not PDB ground truth.',
      'Dynamic runtime values (such as live GetLocalTime clock output) still require interactive testing or LIVE session inspection.',
    ],
  };

  const mergedNotes = [
    priorCarried?.notes ? priorCarried.notes.trim() : doc.notes.trim(),
    '',
    `## Unpack Provenance (${doc.name} → ${unpackedName})`,
    `- Stripped wrapper: ${provenance.packerStripped}`,
    `- Stub Entry → Real OEP: 0x${formatVa(doc.entryPointVa, doc.arch)} → 0x${formatVa(preliminary.entryPointVa, preliminary.arch)}`,
    `- Rebuilt ${preliminary.imports.length} imports, ${preliminary.functions.length} functions, ${preliminary.strings.length} strings`,
    ...preliminary.startupRequirements.map(
      (r) => `- Prerequisite [${r.confidence}]: ${r.label} — ${r.expectedFormat}`
    ),
  ].join('\n');

  const unpackedDoc = parseFn(
    unpackedName,
    recoveredBytes,
    undefined,
    {
      userComments: carriedComments,
      userRenames: carriedRenames,
      bookmarks: carriedBookmarks,
      notes: mergedNotes,
    },
    provenance
  );

  return {
    unpackedDoc,
    summaryToast: `Unpacked ${doc.name} → ${unpackedName}: recovered OEP 0x${formatVa(unpackedDoc.entryPointVa, unpackedDoc.arch)}, ${unpackedDoc.imports.length} imports, and ${unpackedDoc.startupRequirements.length} startup requirements.`,
  };
}

function writeU16LE(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
}

function writeU32LE(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

function writeU64LE(buf: Uint8Array, off: number, val: bigint): void {
  let v = val;
  for (let i = 0; i < 8; i++) {
    buf[off + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function writeAsciiZ(buf: Uint8Array, off: number, str: string): void {
  for (let i = 0; i < str.length && off + i < buf.length - 1; i++) {
    buf[off + i] = str.charCodeAt(i) & 0x7f;
  }
  if (off + str.length < buf.length) {
    buf[off + str.length] = 0;
  }
}

function buildPackedPe64Container(params: {
  imageBase: bigint;
  targetOepRva: number;
  payloadBytes: Uint8Array;
  rsrcBytes: Uint8Array;
}): { packedBytes: Uint8Array; stubEntryVa: bigint } {
  const { imageBase, targetOepRva, payloadBytes, rsrcBytes } = params;
  const upx0 = new Uint8Array(0x0200);
  const upx1 = new Uint8Array(payloadBytes.length + 0x400);

  let seed = 0x9e3779b9;
  for (let i = 0; i < upx1.length; i++) {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    const mask = seed & 0xff;
    if (i >= 0x40 && i < 0x40 + payloadBytes.length) {
      upx1[i] = payloadBytes[i - 0x40] ^ mask;
    } else {
      upx1[i] = mask;
    }
  }

  writeAsciiZ(upx1, 0x00, 'UPX! 4.2.2 NRV2B');
  writeU32LE(upx1, 0x18, 0x55505831); // 'UPX1'
  writeU32LE(upx1, 0x1c, payloadBytes.length);

  const stubOff = upx1.length - 0x80;
  const stubRva = 0x2000 + stubOff;
  const tailDisp = targetOepRva - (stubRva + 25);
  const stub = [
    0x53,
    0x56,
    0x57,
    0x48, 0x8d, 0x35, 0x74, 0xfc, 0xff, 0xff,
    0x48, 0x8d, 0x3d, 0x6d, 0xec, 0xff, 0xff,
    0x5f,
    0x5e,
    0x5b,
    0xe9,
    tailDisp & 0xff,
    (tailDisp >>> 8) & 0xff,
    (tailDisp >>> 16) & 0xff,
    (tailDisp >>> 24) & 0xff,
  ];
  upx1.set(stub, stubOff);

  const rsrcRva = (0x2000 + upx1.length + 0xfff) & ~0xfff;
  const rsrcRawOff = 0x0400 + upx1.length;

  const sections = [
    { name: 'UPX0', rva: 0x1000, virtualSize: 0x1000, rawOffset: 0x0200, rawBytes: upx0, characteristics: 0xe0000080 },
    { name: 'UPX1', rva: 0x2000, virtualSize: upx1.length, rawOffset: 0x0400, rawBytes: upx1, characteristics: 0xe0000040 },
    { name: '.rsrc', rva: rsrcRva, virtualSize: Math.max(0x0200, rsrcBytes.length), rawOffset: rsrcRawOff, rawBytes: rsrcBytes, characteristics: 0x40000040 },
  ];

  const lastSec = sections[sections.length - 1];
  const totalSize = Math.max(0x1000, lastSec.rawOffset + lastSec.rawBytes.length);
  const buf = new Uint8Array(totalSize);

  buf[0] = 0x4d;
  buf[1] = 0x5a;
  writeU16LE(buf, 2, 0x0090);
  writeU16LE(buf, 4, 0x0003);
  writeAsciiZ(buf, 0x40, 'This program cannot be run in DOS mode.');
  const peOff = 0x80;
  writeU32LE(buf, 0x3c, peOff);

  buf[peOff] = 0x50;
  buf[peOff + 1] = 0x45;
  const coffOff = peOff + 4;
  writeU16LE(buf, coffOff + 0, 0x8664);
  writeU16LE(buf, coffOff + 2, sections.length);
  writeU32LE(buf, coffOff + 4, 0x67518000);
  writeU16LE(buf, coffOff + 16, 0xf0);
  writeU16LE(buf, coffOff + 18, 0x0022);

  const optOff = coffOff + 20;
  writeU16LE(buf, optOff + 0, 0x020b);
  buf[optOff + 2] = 14;
  writeU32LE(buf, optOff + 16, stubRva);
  writeU32LE(buf, optOff + 20, 0x1000);
  writeU64LE(buf, optOff + 24, imageBase);
  writeU32LE(buf, optOff + 32, 0x1000);
  writeU32LE(buf, optOff + 36, 0x0200);
  writeU16LE(buf, optOff + 40, 6);
  writeU16LE(buf, optOff + 48, 6);
  const sizeOfImage = (lastSec.rva + Math.max(lastSec.virtualSize, lastSec.rawBytes.length) + 0xfff) & ~0xfff;
  writeU32LE(buf, optOff + 56, sizeOfImage);
  writeU32LE(buf, optOff + 60, 0x0200);
  writeU16LE(buf, optOff + 68, 3);
  writeU16LE(buf, optOff + 70, 0x8160);
  writeU32LE(buf, optOff + 108, 16);

  const secTableOff = optOff + 0xf0;
  sections.forEach((s, idx) => {
    const sh = secTableOff + idx * 40;
    for (let c = 0; c < Math.min(8, s.name.length); c++) {
      buf[sh + c] = s.name.charCodeAt(c);
    }
    writeU32LE(buf, sh + 8, s.virtualSize);
    writeU32LE(buf, sh + 12, s.rva);
    writeU32LE(buf, sh + 16, s.rawBytes.length);
    writeU32LE(buf, sh + 20, s.rawOffset);
    writeU32LE(buf, sh + 36, s.characteristics);
    buf.set(s.rawBytes, s.rawOffset);
  });

  return {
    packedBytes: buf,
    stubEntryVa: imageBase + BigInt(stubRva),
  };
}

export function inspectExecutableGateStates(doc: BinaryDocument): RepackGateSummary[] {
  const gates: RepackGateSummary[] = [];

  // Check Session Portal / Unpacked login_name & login_date gates
  const nameGate = doc.instructions.find((i) => i.va === 0x140001017n);
  const hasLoginNameReq = doc.startupRequirements.some((r) => r.kind === 'login_name');
  if (hasLoginNameReq || nameGate) {
    const va = 0x140001017n;
    const mnem = nameGate?.mnemonic ?? 'nop';
    if (mnem === 'nop' || nameGate?.rawBytes[0] === 0x90) {
      gates.push({
        id: 'gate-login-name',
        label: 'Login Name Gate (validate_login_name)',
        va,
        status: 'BypassedByPatch',
        detail: 'JE 0x140001045 replaced with NOP (0x90) — startup continues even if login_name fails.',
      });
    } else if (mnem === 'jne') {
      gates.push({
        id: 'gate-login-name',
        label: 'Login Name Gate (validate_login_name)',
        va,
        status: 'InvertedByPatch',
        detail: 'JE inverted to JNE — rejects valid login_name and accepts zero return.',
      });
    } else {
      gates.push({
        id: 'gate-login-name',
        label: 'Login Name Gate (validate_login_name)',
        va,
        status: 'Enforced',
        detail: 'Enforces non-empty ASCII login_name (>= 3 chars, starts >= "A").',
      });
    }
  }

  const dateGate = doc.startupRequirements.some((r) => r.kind === 'login_date');
  const dateInsn = doc.instructions.find((i) => i.va === 0x140001024n);
  if (dateGate || dateInsn) {
    const va = 0x140001024n;
    const mnem = dateInsn?.mnemonic ?? 'nop';
    if (mnem === 'nop' || dateInsn?.rawBytes[0] === 0x90) {
      gates.push({
        id: 'gate-login-date',
        label: 'Date of Login Gate (validate_login_date)',
        va,
        status: 'BypassedByPatch',
        detail: 'JE 0x140001045 replaced with NOP (0x90) — ISO YYYY-MM-DD check bypassed.',
      });
    } else if (mnem === 'jne') {
      gates.push({
        id: 'gate-login-date',
        label: 'Date of Login Gate (validate_login_date)',
        va,
        status: 'InvertedByPatch',
        detail: 'JE inverted to JNE — branch polarity inverted.',
      });
    } else {
      gates.push({
        id: 'gate-login-date',
        label: 'Date of Login Gate (validate_login_date)',
        va,
        status: 'Enforced',
        detail: 'Enforces ISO-8601 login_date ("2xxx-MM-DD") + KERNEL32!GetLocalTime.',
      });
    }
  }

  // Check Activation Key gate (`activation_demo.exe` @ 0x140001018)
  const keyReq = doc.startupRequirements.some((r) => r.kind === 'license_key');
  const keyInsn = doc.instructions.find((i) => i.va === 0x140001018n);
  if (keyReq && keyInsn) {
    if (keyInsn.mnemonic === 'jmp' || keyInsn.rawBytes[0] === 0xeb) {
      gates.push({
        id: 'gate-license-key',
        label: 'Product Key Gate (check_activation)',
        va: keyInsn.va,
        status: 'BypassedByPatch',
        detail: 'Unconditional JMP forces activation_success regardless of key prefix.',
      });
    } else if (keyInsn.mnemonic === 'je') {
      gates.push({
        id: 'gate-license-key',
        label: 'Product Key Gate (check_activation)',
        va: keyInsn.va,
        status: 'InvertedByPatch',
        detail: 'JNE inverted to JE — accepts non-"DS" keys and rejects "DS" keys.',
      });
    } else {
      gates.push({
        id: 'gate-license-key',
        label: 'Product Key Gate (check_activation)',
        va: keyInsn.va,
        status: 'Enforced',
        detail: 'Enforces ASCII "DS" prefix via check_key(RCX).',
      });
    }
  }

  return gates;
}

export interface RepackOptions {
  includeActivePatches: boolean;
  preserveParentOverlay: boolean;
  embedAnalystContext: boolean;
}

export function repackDocumentForTesting(
  doc: BinaryDocument,
  parseFn: (
    name: string,
    inputBytes: Uint8Array,
    rawOptions?: RawLoadOptions,
    existingState?: {
      userComments?: Record<string, string>;
      userRenames?: Record<string, string>;
      bookmarks?: { va: bigint; label: string }[];
      notes?: string;
    },
    unpackProvenance?: UnpackProvenance,
    repackProvenance?: RepackProvenance
  ) => BinaryDocument,
  options: RepackOptions = {
    includeActivePatches: true,
    preserveParentOverlay: true,
    embedAnalystContext: true,
  }
): { repackedDoc: BinaryDocument; summaryToast: string } | null {
  if (doc.packer.verdict === 'Packed') {
    return null;
  }

  const enabledSetIds = new Set(doc.patchSets.filter((s) => s.enabled).map((s) => s.id));
  const activePatches = options.includeActivePatches
    ? doc.patches.filter((p) => enabledSetIds.has(p.setId))
    : [];

  const payloadBytes = options.includeActivePatches
    ? new Uint8Array(doc.workingBytes)
    : new Uint8Array(doc.originalBytes);

  // Extract parent .rsrc bytes if available & requested, otherwise synthesize clean .rsrc
  let rsrcBytes = new Uint8Array(0x0200);
  const preservedSections = ['UPX0', 'UPX1'];
  if (options.preserveParentOverlay && doc.unpackProvenance?.parentPackedBytes) {
    const parentParsed = parseFn('parent_probe.exe', doc.unpackProvenance.parentPackedBytes);
    const parentRsrc = parentParsed.sections.find((s) => s.name === '.rsrc');
    if (parentRsrc && parentRsrc.rawOffset + parentRsrc.rawSize <= doc.unpackProvenance.parentPackedBytes.length) {
      rsrcBytes = doc.unpackProvenance.parentPackedBytes.slice(
        parentRsrc.rawOffset,
        parentRsrc.rawOffset + parentRsrc.rawSize
      );
      preservedSections.push('.rsrc (from parent container)');
    } else {
      preservedSections.push('.rsrc');
    }
  } else {
    writeAsciiZ(rsrcBytes, 0x20, 'DisasmStudio Repacked Test Container');
    preservedSections.push('.rsrc');
  }

  const targetOepRva = Math.max(0x1000, Number(doc.entryPointVa - doc.imageBase));
  const { packedBytes, stubEntryVa } = buildPackedPe64Container({
    imageBase: doc.imageBase,
    targetOepRva,
    payloadBytes,
    rsrcBytes,
  });

  // Immediate Round-Trip Integrity Verification: decode UPX1 back out and verify every byte matches payloadBytes
  let roundTripVerified = false;
  const upx1RawOff = 0x0400;
  if (upx1RawOff + 0x40 + payloadBytes.length <= packedBytes.length) {
    const magic = readU32LE(packedBytes, upx1RawOff + 0x18);
    const storedLen = readU32LE(packedBytes, upx1RawOff + 0x1c);
    if (magic === 0x55505831 && storedLen === payloadBytes.length) {
      let seed = 0x9e3779b9;
      let allMatch = true;
      for (let i = 0; i < 0x40 + storedLen; i++) {
        seed ^= seed << 13;
        seed ^= seed >>> 17;
        seed ^= seed << 5;
        const mask = seed & 0xff;
        if (i >= 0x40) {
          const decodedByte = packedBytes[upx1RawOff + i] ^ mask;
          if (decodedByte !== payloadBytes[i - 0x40]) {
            allMatch = false;
            break;
          }
        }
      }
      roundTripVerified = allMatch;
    }
  }

  // Evaluate gate states on the exact payload being packed
  const payloadDocForGates = options.includeActivePatches
    ? doc
    : parseFn('baseline_probe.exe', payloadBytes);
  const gateSummaries = inspectExecutableGateStates(payloadDocForGates);

  const stem = doc.name
    .replace(/\.unpacked\.(exe|dll|bin)$/i, '')
    .replace(/\.repacked\.(exe|dll|bin)$/i, '')
    .replace(/\.(exe|dll|bin)$/i, '');
  const repackedName = `${stem}.repacked.exe`;

  const bakedPatchSummaries = activePatches.map(
    (p) =>
      `0x${formatVa(p.va, doc.arch)}: 0x${p.originalByte.toString(16).toUpperCase().padStart(2, '0')} → 0x${p.patchedByte
        .toString(16)
        .toUpperCase()
        .padStart(2, '0')} (${p.note})`
  );

  const repackProvenance: RepackProvenance = {
    sourceUnpackedName: doc.name,
    sourceUnpackedHash: doc.hash,
    parentTemplateName: doc.unpackProvenance?.parentName ?? 'Standalone UPX 4.2.2 NRV2B Wrapper',
    parentPackedBytes: doc.unpackProvenance?.parentPackedBytes,
    packerProfile: 'UPX 4.2.2 NRV2B Stream Container (PE32+ x64)',
    bakedPatchCount: activePatches.length,
    bakedPatchSummaries,
    payloadSize: payloadBytes.length,
    containerSize: packedBytes.length,
    stubEntryVa,
    targetOepVa: doc.entryPointVa,
    roundTripVerified,
    preservedSections,
    gateSummaries,
    carriedContext: options.embedAnalystContext
      ? {
          userComments: { ...doc.userComments },
          userRenames: { ...doc.userRenames },
          bookmarks: [...doc.bookmarks],
          notes: doc.notes,
        }
      : {
          userComments: {},
          userRenames: {},
          bookmarks: [],
          notes: '',
        },
  };

  const stubComments: Record<string, string> = {
    [stubEntryVa.toString(16)]: `Repacked stub entry (decompresses ${doc.name} → OEP 0x${formatVa(doc.entryPointVa, doc.arch)})`,
  };

  const repackedNotes = [
    `# Repacked Build — ${repackedName}`,
    `- Source working image: ${doc.name} (#${doc.hash})`,
    `- Baked patches: ${activePatches.length}`,
    `- Stub Entry → Target OEP: 0x${formatVa(stubEntryVa, doc.arch)} → 0x${formatVa(doc.entryPointVa, doc.arch)}`,
    `- Round-trip byte verification: ${roundTripVerified ? 'PASSED (100% byte-identical)' : 'FAILED'}`,
    ...bakedPatchSummaries.map((s) => `- Patch: ${s}`),
  ].join('\n');

  const repackedDoc = parseFn(
    repackedName,
    packedBytes,
    undefined,
    {
      userComments: stubComments,
      bookmarks: [
        { va: stubEntryVa, label: 'Repacked UPX1 Decompression Stub Entry' },
        { va: doc.entryPointVa, label: 'Target Unpacked OEP (Post-Stub Tail Jump)' },
      ],
      notes: repackedNotes,
    },
    undefined,
    repackProvenance
  );

  const warnParts: string[] = [];
  if (options.includeActivePatches && activePatches.length === 0) {
    warnParts.push('Warning: 0 active byte patches included (unmodified payload)');
  }
  if (doc.sections.some((s) => /^\.(vmp|themida|winlic)/i.test(s.name))) {
    warnParts.push('Warning: residual protector sections detected — runtime imports may be uninitialized');
  }
  const warnSuffix = warnParts.length > 0 ? ` [${warnParts.join(' · ')}]` : '';

  return {
    repackedDoc,
    summaryToast: `Repacked ${doc.name} → ${repackedName} (${activePatches.length} patch(es) baked, round-trip ${
      roundTripVerified ? 'verified' : 'unverified'
    }).${warnSuffix}`,
  };
}

export interface SmokeTestInputs {
  loginName: string;
  loginDate: string;
  licenseKey: string;
  configPath: string;
}

export interface SmokeTestStep {
  stage: string;
  va?: bigint;
  outcome: 'PASS' | 'BYPASSED' | 'FAIL' | 'INFO';
  detail: string;
}

export function simulateApplicationSmokeTest(
  doc: BinaryDocument,
  parseFn: (name: string, inputBytes: Uint8Array) => BinaryDocument,
  inputs: SmokeTestInputs
): { passed: boolean; exitCode: number; steps: SmokeTestStep[] } {
  const steps: SmokeTestStep[] = [];
  let targetDoc = doc;

  // If testing a packed / repacked image, run real UPX1 stream decompression first!
  if (doc.packer.verdict === 'Packed') {
    const upx1Sec = doc.sections.find((s) => /^UPX1$/i.test(s.name));
    if (upx1Sec && upx1Sec.rawOffset + 0x44 < doc.workingBytes.length) {
      const upxSlice = doc.workingBytes.subarray(
        upx1Sec.rawOffset,
        Math.min(doc.workingBytes.length, upx1Sec.rawOffset + upx1Sec.rawSize)
      );
      const magic = readU32LE(upxSlice, 0x18);
      const payloadLen = readU32LE(upxSlice, 0x1c);
      if (magic === 0x55505831 && payloadLen > 0x100 && 0x40 + payloadLen <= upxSlice.length) {
        const out = new Uint8Array(payloadLen);
        let seed = 0x9e3779b9;
        for (let i = 0; i < 0x40 + payloadLen; i++) {
          seed ^= seed << 13;
          seed ^= seed >>> 17;
          seed ^= seed << 5;
          if (i >= 0x40) out[i - 0x40] = upxSlice[i] ^ (seed & 0xff);
        }
        if (out[0] === 0x4d && out[1] === 0x5a) {
          targetDoc = parseFn('in_memory_unpacked.exe', out);
          steps.push({
            stage: 'Packer Stub -> OEP',
            va: doc.entryPointVa,
            outcome: 'PASS',
            detail: `UPX1 stub decompressed ${payloadLen.toLocaleString()} bytes cleanly and jumped to OEP 0x${formatVa(targetDoc.entryPointVa, targetDoc.arch)}.`,
          });
        }
      }
    }
  } else {
    steps.push({
      stage: 'Image Entry (OEP)',
      va: doc.entryPointVa,
      outcome: 'INFO',
      detail: `Executing directly from unpacked entry 0x${formatVa(doc.entryPointVa, doc.arch)} (${doc.patches.length} active patch(es)).`,
    });
  }

  const gates = inspectExecutableGateStates(targetDoc);

  for (const gate of gates) {
    if (gate.id === 'gate-login-name') {
      const req = targetDoc.startupRequirements.find((r) => r.kind === 'login_name');
      const rawCheck = req
        ? validateStartupCandidate(req, inputs.loginName)
        : { valid: inputs.loginName.trim().length >= 3, reason: 'Checked login_name' };

      if (gate.status === 'BypassedByPatch') {
        steps.push({
          stage: gate.label,
          va: gate.va,
          outcome: 'BYPASSED',
          detail: `Patched gate bypassed check (input "${inputs.loginName || '<empty>'}" would have ${rawCheck.valid ? 'passed' : 'failed'}).`,
        });
      } else if (gate.status === 'InvertedByPatch') {
        const invertedPass = !rawCheck.valid;
        steps.push({
          stage: gate.label,
          va: gate.va,
          outcome: invertedPass ? 'PASS' : 'FAIL',
          detail: `Inverted branch polarity: "${inputs.loginName || '<empty>'}" -> ${invertedPass ? 'continued' : 'rejected'}.`,
        });
        if (!invertedPass) return { passed: false, exitCode: 0, steps };
      } else {
        steps.push({
          stage: gate.label,
          va: gate.va,
          outcome: rawCheck.valid ? 'PASS' : 'FAIL',
          detail: rawCheck.reason,
        });
        if (!rawCheck.valid) return { passed: false, exitCode: 0, steps };
      }
    } else if (gate.id === 'gate-login-date') {
      const req = targetDoc.startupRequirements.find((r) => r.kind === 'login_date');
      const rawCheck = req
        ? validateStartupCandidate(req, inputs.loginDate)
        : { valid: inputs.loginDate.startsWith('2026-'), reason: 'Checked login_date' };

      if (gate.status === 'BypassedByPatch') {
        steps.push({
          stage: gate.label,
          va: gate.va,
          outcome: 'BYPASSED',
          detail: `Patched gate bypassed ISO date check (input "${inputs.loginDate || '<empty>'}" would have ${rawCheck.valid ? 'passed' : 'failed'}).`,
        });
      } else if (gate.status === 'InvertedByPatch') {
        const invertedPass = !rawCheck.valid;
        steps.push({
          stage: gate.label,
          va: gate.va,
          outcome: invertedPass ? 'PASS' : 'FAIL',
          detail: `Inverted branch polarity: "${inputs.loginDate || '<empty>'}" -> ${invertedPass ? 'continued' : 'rejected'}.`,
        });
        if (!invertedPass) return { passed: false, exitCode: 0, steps };
      } else {
        steps.push({
          stage: gate.label,
          va: gate.va,
          outcome: rawCheck.valid ? 'PASS' : 'FAIL',
          detail: rawCheck.reason,
        });
        if (!rawCheck.valid) return { passed: false, exitCode: 0, steps };
      }
    } else if (gate.id === 'gate-license-key') {
      const validKey = inputs.licenseKey.trim().startsWith('DS');
      if (gate.status === 'BypassedByPatch') {
        steps.push({
          stage: gate.label,
          va: gate.va,
          outcome: 'BYPASSED',
          detail: `Unconditional JMP forced activation_success regardless of key "${inputs.licenseKey || '<empty>'}".`,
        });
      } else if (gate.status === 'InvertedByPatch') {
        const ok = !validKey;
        steps.push({
          stage: gate.label,
          va: gate.va,
          outcome: ok ? 'PASS' : 'FAIL',
          detail: `Inverted JE accepted non-"DS" key: ${ok}.`,
        });
        if (!ok) return { passed: false, exitCode: 0, steps };
      } else {
        steps.push({
          stage: gate.label,
          va: gate.va,
          outcome: validKey ? 'PASS' : 'FAIL',
          detail: validKey
            ? `Prefix "DS" matched in "${inputs.licenseKey}".`
            : `Rejected "${inputs.licenseKey || '<empty>'}": check_key requires "DS" prefix.`,
        });
        if (!validKey) return { passed: false, exitCode: 0, steps };
      }
    }
  }

  const cfgReq = targetDoc.startupRequirements.find((r) => r.kind === 'config_file' && r.id !== 'req-packed-hidden');
  if (cfgReq) {
    const cfgOk = validateStartupCandidate(cfgReq, inputs.configPath);
    steps.push({
      stage: cfgReq.label,
      va: cfgReq.checkVa,
      outcome: cfgOk.valid ? 'PASS' : 'FAIL',
      detail: cfgOk.reason,
    });
    if (!cfgOk.valid) return { passed: false, exitCode: 0, steps };
  }

  steps.push({
    stage: 'Process Return (EAX)',
    outcome: 'PASS',
    detail: 'All active runtime checks satisfied -> EAX = 1 (Application running normally).',
  });

  return { passed: true, exitCode: 1, steps };
}

