import { computePeFileChecksum } from './patchCmdExport';

export interface SampleBinaryDescriptor {
  id: string;
  name: string;
  subtitle: string;
  badge: string;
  sizeLabel: string;
  build: () => Uint8Array;
}

function writeAscii(buf: Uint8Array, offset: number, text: string, nullTerminate = true): number {
  let i = 0;
  for (; i < text.length && offset + i < buf.length; i++) {
    buf[offset + i] = text.charCodeAt(i) & 0xff;
  }
  if (nullTerminate && offset + i < buf.length) {
    buf[offset + i] = 0;
    return i + 1;
  }
  return i;
}

function emitRel32(buf: Uint8Array, immOffset: number, nextInsnRva: number, targetRva: number): void {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  dv.setInt32(immOffset, targetRva - nextInsnRva, true);
}

/**
 * Deterministic PE32+ x64 binary (`session_portal_x64.exe`, 16 KiB) with valid headers,
 * `.text`, `.rdata`, `.idata`, `.pdata`, imports, RIP-relative strings, pointer-to-string indirection,
 * control-escaped strings (`\t`, `\n`), RBP-framed and RSP-framed (FPO) functions, and conditional gates.
 */
export function createSessionPortalPe64(): Uint8Array {
  const size = 0x4000; // 16 KiB
  const buf = new Uint8Array(size);
  const dv = new DataView(buf.buffer);
  const imageBase = 0x140000000n;

  // DOS Header
  buf[0] = 0x4d; // 'M'
  buf[1] = 0x5a; // 'Z'
  dv.setUint32(0x3c, 0x80, true); // e_lfanew

  // PE Signature
  const pe = 0x80;
  writeAscii(buf, pe, 'PE', false);
  dv.setUint16(pe + 4, 0x8664, true); // IMAGE_FILE_MACHINE_AMD64
  dv.setUint16(pe + 6, 4, true); // 4 sections: .text, .rdata, .idata, .pdata
  dv.setUint32(pe + 8, 0x67554210, true); // TimeDateStamp
  dv.setUint16(pe + 20, 0xf0, true); // SizeOfOptionalHeader (PE32+)
  dv.setUint16(pe + 22, 0x0022, true); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

  // Optional Header (PE32+)
  const opt = pe + 24;
  dv.setUint16(opt + 0, 0x020b, true); // PE32+
  buf[opt + 2] = 14; // Linker major
  buf[opt + 3] = 40;
  dv.setUint32(opt + 4, 0x1000, true); // SizeOfCode
  dv.setUint32(opt + 8, 0x2400, true); // SizeOfInitializedData
  dv.setUint32(opt + 16, 0x1000, true); // AddressOfEntryPoint (.text @ RVA 0x1000)
  dv.setUint32(opt + 20, 0x1000, true); // BaseOfCode
  dv.setBigUint64(opt + 24, imageBase, true);
  dv.setUint32(opt + 32, 0x1000, true); // SectionAlignment
  dv.setUint32(opt + 36, 0x0200, true); // FileAlignment
  dv.setUint16(opt + 40, 6, true); // MajorOperatingSystemVersion
  dv.setUint16(opt + 48, 6, true); // MajorSubsystemVersion
  dv.setUint32(opt + 56, 0x5000, true); // SizeOfImage
  dv.setUint32(opt + 60, 0x0400, true); // SizeOfHeaders
  dv.setUint16(opt + 68, 3, true); // IMAGE_SUBSYSTEM_WINDOWS_CUI
  dv.setUint16(opt + 70, 0x8160, true); // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
  dv.setBigUint64(opt + 72, 0x100000n, true);
  dv.setBigUint64(opt + 80, 0x1000n, true);
  dv.setBigUint64(opt + 88, 0x100000n, true);
  dv.setBigUint64(opt + 96, 0x1000n, true);
  dv.setUint32(opt + 108, 16, true); // NumberOfRvaAndSizes

  // Data Directories (opt + 112)
  const dd = opt + 112;
  // Import Directory (index 1) -> .idata RVA 0x3000
  dv.setUint32(dd + 1 * 8, 0x3000, true);
  dv.setUint32(dd + 1 * 8 + 4, 60, true);
  // Exception Directory / .pdata (index 3) -> RVA 0x4000 (6 RUNTIME_FUNCTION entries = 72 bytes)
  dv.setUint32(dd + 3 * 8, 0x4000, true);
  dv.setUint32(dd + 3 * 8 + 4, 72, true);

  // Section Headers (opt + 0xf0 = 0x188)
  const shBase = opt + 0xf0;
  const defs = [
    { name: '.text', vSize: 0x1000, vRva: 0x1000, rSize: 0x1000, rOff: 0x0400, chars: 0x60000020 },
    { name: '.rdata', vSize: 0x1000, vRva: 0x2000, rSize: 0x1000, rOff: 0x1400, chars: 0x40000040 },
    { name: '.idata', vSize: 0x1000, vRva: 0x3000, rSize: 0x1000, rOff: 0x2400, chars: 0x40000040 },
    { name: '.pdata', vSize: 0x1000, vRva: 0x4000, rSize: 0x0c00, rOff: 0x3400, chars: 0x40000040 },
  ];
  defs.forEach((s, idx) => {
    const sh = shBase + idx * 40;
    writeAscii(buf, sh, s.name, false);
    dv.setUint32(sh + 8, s.vSize, true);
    dv.setUint32(sh + 12, s.vRva, true);
    dv.setUint32(sh + 16, s.rSize, true);
    dv.setUint32(sh + 20, s.rOff, true);
    dv.setUint32(sh + 36, s.chars, true);
  });

  // Populate .rdata (raw 0x1400, RVA 0x2000)
  const rdataRaw = 0x1400;
  const strMap: Record<string, number> = {};
  let strCursor = 0x20;
  const addStr = (key: string, val: string) => {
    strMap[key] = 0x2000 + strCursor;
    strCursor += writeAscii(buf, rdataRaw + strCursor, val, true);
    while (strCursor & 7) strCursor++;
  };

  addStr('banner', 'DisasmStudio Session Portal v2.6\t[x64]\n');
  addStr('user', 'operator_alice');
  addStr('date', '2026-12-08');
  addStr('license', 'DS-2026-PRO-OK');
  addStr('config', 'config\\session.json');
  addStr('granted', 'Session authorized\t[OK]\n');
  addStr('denied', 'Access denied: invalid session token or date\r\n');
  addStr('secret', 'OMG YOU FOUND ME');
  addStr('indirectTarget', ' IndirectVaultPolicy::EnforceStrictCheck ');
  addStr('hashNotStarted', "Hashing algorithm hasn't started - complete username stage first");
  addStr('hashStageReady', 'Username hashing stage initialized');

  // Pointer-to-string indirection slot at RVA 0x2300 -> points to VA of `indirectTarget`
  const ptrSlotRva = 0x2300;
  dv.setBigUint64(rdataRaw + 0x300, imageBase + BigInt(strMap.indirectTarget), true);

  // Global 2-stage state flag at RVA 0x2340 (0 = hashing algorithm has not started, 1 = started)
  const hashStateFlagRva = 0x2340;
  buf[rdataRaw + 0x340] = 0x00;

  // Populate .idata (raw 0x2400, RVA 0x3000)
  const idataRaw = 0x2400;
  // 2 descriptors (KERNEL32.dll, USER32.dll) + null terminator (3 * 20 = 60 bytes)
  // KERNEL32 ILT @ 0x3080, IAT @ 0x3100, Name @ 0x3180
  dv.setUint32(idataRaw + 0, 0x3080, true);
  dv.setUint32(idataRaw + 12, 0x3180, true);
  dv.setUint32(idataRaw + 16, 0x3100, true);
  // USER32 ILT @ 0x30b0, IAT @ 0x3130, Name @ 0x3198
  dv.setUint32(idataRaw + 20 + 0, 0x30b0, true);
  dv.setUint32(idataRaw + 20 + 12, 0x3198, true);
  dv.setUint32(idataRaw + 20 + 16, 0x3130, true);

  writeAscii(buf, idataRaw + 0x180, 'KERNEL32.dll', true);
  writeAscii(buf, idataRaw + 0x198, 'USER32.dll', true);

  // Hint/Name entries
  dv.setUint16(idataRaw + 0x200, 0x0110, true);
  writeAscii(buf, idataRaw + 0x202, 'GetLocalTime', true);
  dv.setUint16(idataRaw + 0x220, 0x0084, true);
  writeAscii(buf, idataRaw + 0x222, 'CreateFileA', true);
  dv.setUint16(idataRaw + 0x240, 0x00b2, true);
  writeAscii(buf, idataRaw + 0x242, 'ExitProcess', true);
  dv.setUint16(idataRaw + 0x260, 0x0214, true);
  writeAscii(buf, idataRaw + 0x262, 'MessageBoxA', true);

  // KERNEL32 thunks (IAT RVA: GetLocalTime=0x3100, CreateFileA=0x3108, ExitProcess=0x3110)
  dv.setBigUint64(idataRaw + 0x080, 0x3200n, true);
  dv.setBigUint64(idataRaw + 0x088, 0x3220n, true);
  dv.setBigUint64(idataRaw + 0x090, 0x3240n, true);
  dv.setBigUint64(idataRaw + 0x100, 0x3200n, true);
  dv.setBigUint64(idataRaw + 0x108, 0x3220n, true);
  dv.setBigUint64(idataRaw + 0x110, 0x3240n, true);

  // USER32 thunk (IAT RVA: MessageBoxA=0x3130)
  dv.setBigUint64(idataRaw + 0x0b0, 0x3260n, true);
  dv.setBigUint64(idataRaw + 0x130, 0x3260n, true);

  // Populate .text (raw 0x0400, RVA 0x1000)
  const textRaw = 0x0400;
  buf.fill(0xcc, textRaw, textRaw + 0x0300);

  // Function 1 @ RVA 0x1000 (`entry`, RBP-framed, 16-byte ABI aligned: 8 ret + 8 rbp + 8 rbx + 0x28 sub = 64 B)
  let c = 0;
  const emit = (...bytes: number[]) => {
    for (const b of bytes) buf[textRaw + c++] = b & 0xff;
  };

  // Prologue: push rbp; mov rbp, rsp; push rbx; sub rsp, 0x28
  emit(0x55); // push rbp
  emit(0x48, 0x89, 0xe5); // mov rbp, rsp
  emit(0x53); // push rbx
  emit(0x48, 0x83, 0xec, 0x28); // sub rsp, 0x28

  // lea rcx, [rip + banner]
  emit(0x48, 0x8d, 0x0d, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, strMap.banner);

  // mov qword ptr [rbp - 0x18], rcx
  emit(0x48, 0x89, 0x4d, 0xe8);

  // lea rdx, [rip + config]
  emit(0x48, 0x8d, 0x15, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, strMap.config);

  // call qword ptr [rip + KERNEL32!CreateFileA (0x3108)]
  emit(0xff, 0x15, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, 0x3108);

  // lea rcx, [rip + user]; lea rdx, [rip + license]; call verify_session_gate (RVA 0x1080)
  emit(0x48, 0x8d, 0x0d, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, strMap.user);
  emit(0x48, 0x8d, 0x15, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, strMap.license);
  emit(0xe8, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, 0x1080);

  // test eax, eax; je denied_branch
  emit(0x85, 0xc0); // test eax, eax
  const jeOff = c;
  emit(0x74, 0x00); // je +rel8 (patched below)

  // Authorized path: lea rdx, [rip + granted]; xor ecx, ecx; call USER32!MessageBoxA (0x3130); xor eax, eax; jmp epilogue
  emit(0x48, 0x8d, 0x15, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, strMap.granted);
  emit(0x31, 0xc9); // xor ecx, ecx
  emit(0xff, 0x15, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, 0x3130);
  emit(0x31, 0xc0); // xor eax, eax
  const jmpEpiOff = c;
  emit(0xeb, 0x00); // jmp short epilogue

  // Denied branch target
  const deniedRvaOff = c;
  buf[textRaw + jeOff + 1] = (deniedRvaOff - (jeOff + 2)) & 0xff;
  emit(0x48, 0x8d, 0x15, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, strMap.denied);
  emit(0xb8, 0x01, 0x00, 0x00, 0x00); // mov eax, 1

  // Epilogue: add rsp, 0x28; pop rbx; pop rbp; ret
  const epiOff = c;
  buf[textRaw + jmpEpiOff + 1] = (epiOff - (jmpEpiOff + 2)) & 0xff;
  emit(0x48, 0x83, 0xc4, 0x28); // add rsp, 0x28
  emit(0x5b); // pop rbx
  emit(0x5d); // pop rbp
  emit(0xc3); // ret
  const fn1End = 0x1000 + c;

  // Function 2 @ RVA 0x1080 (`verify_session_gate`, RSP-framed FPO: 8 ret + 0x28 sub = 48 B -> 16-byte aligned!)
  c = 0x80;
  emit(0x48, 0x83, 0xec, 0x28); // sub rsp, 0x28
  emit(0x48, 0x89, 0x4c, 0x24, 0x10); // mov qword ptr [rsp + 0x10], rcx
  emit(0x48, 0x89, 0x54, 0x24, 0x18); // mov qword ptr [rsp + 0x18], rdx

  // Pointer-to-string indirection load: mov rax, qword ptr [rip + ptrSlotRva]
  emit(0x48, 0x8b, 0x05, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, ptrSlotRva);

  // lea r8, [rip + date]
  emit(0x4c, 0x8d, 0x05, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, strMap.date);

  // lea rcx, [rsp + 0x10]; call KERNEL32!GetLocalTime (0x3100)
  emit(0x48, 0x8d, 0x4c, 0x24, 0x10);
  emit(0xff, 0x15, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, 0x3100);

  // cmp dword ptr [rsp + 0x10], 0; jne ok_gate
  emit(0x83, 0x7c, 0x24, 0x10, 0x00);
  emit(0x75, 0x07); // jne +7
  emit(0x31, 0xc0); // xor eax, eax
  emit(0x48, 0x83, 0xc4, 0x28); // add rsp, 0x28
  emit(0xc3); // ret (early guard epilogue 1)

  // ok_gate: call audit_helper (0x1100); mov eax, 1; add rsp, 0x28; ret (epilogue 2)
  emit(0xe8, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, 0x1100);
  emit(0xb8, 0x01, 0x00, 0x00, 0x00);
  emit(0x48, 0x83, 0xc4, 0x28);
  emit(0xc3);
  const fn2End = 0x1000 + c;

  // Function 3 @ RVA 0x1100 (`audit_telemetry_tick`, RBP-framed leaf)
  c = 0x100;
  emit(0x55); // push rbp
  emit(0x48, 0x89, 0xe5); // mov rbp, rsp
  emit(0x48, 0x83, 0xec, 0x20); // sub rsp, 0x20
  emit(0x48, 0x8d, 0x05, 0, 0, 0, 0); // lea rax, [rip + granted]
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, strMap.granted);
  emit(0x48, 0x89, 0x45, 0xf8); // mov qword ptr [rbp - 0x8], rax
  emit(0xc9); // leave
  emit(0xc3); // ret
  const fn3End = 0x1000 + c;

  // Function 4 @ RVA 0x1140 (`verify_token_hash_and_len`: real x64 length >= 8 & FNV-1a 32-bit hash validator)
  const expectedLicense = 'DS-2026-PRO-OK';
  let fnvHash = 0x811c9dc5;
  for (let i = 0; i < expectedLicense.length; i++) {
    fnvHash ^= expectedLicense.charCodeAt(i) & 0xff;
    fnvHash = Math.imul(fnvHash, 0x01000193) >>> 0;
  }
  c = 0x140;
  emit(0x55); // push rbp
  emit(0x48, 0x89, 0xe5); // mov rbp, rsp
  emit(0x48, 0x85, 0xc9); // test rcx, rcx
  const fn4JeNull = c;
  emit(0x74, 0x00); // je fail_ret
  emit(0x45, 0x31, 0xc0); // xor r8d, r8d (length counter = 0)
  emit(0xb8, 0xc5, 0x9d, 0x1c, 0x81); // mov eax, 0x811c9dc5 (FNV-1a 32-bit offset basis)
  emit(0xbe, 0x93, 0x01, 0x00, 0x01); // mov esi, 0x01000193 (FNV-1a 32-bit prime)
  const fn4Loop = c;
  emit(0x0f, 0xb6, 0x11); // movzx edx, byte ptr [rcx]
  emit(0x85, 0xd2); // test edx, edx
  const fn4JeDone = c;
  emit(0x74, 0x00); // je check_len_and_hash
  emit(0x31, 0xd0); // xor eax, edx
  emit(0x0f, 0xaf, 0xc6); // imul eax, esi
  emit(0x48, 0x83, 0xc1, 0x01); // add rcx, 1
  emit(0x41, 0x83, 0xc0, 0x01); // add r8d, 1
  const fn4JmpBack = c;
  emit(0xeb, 0x00); // jmp short fn4Loop
  buf[textRaw + fn4JmpBack + 1] = (fn4Loop - (fn4JmpBack + 2)) & 0xff;

  const fn4CheckLen = c;
  buf[textRaw + fn4JeDone + 1] = (fn4CheckLen - (fn4JeDone + 2)) & 0xff;
  emit(0x41, 0x83, 0xf8, 0x08); // cmp r8d, 8 (minimum length >= 8 characters)
  const fn4JbLen = c;
  emit(0x72, 0x00); // jb fail_ret
  emit(
    0x3d,
    fnvHash & 0xff,
    (fnvHash >>> 8) & 0xff,
    (fnvHash >>> 16) & 0xff,
    (fnvHash >>> 24) & 0xff
  ); // cmp eax, expectedHash
  const fn4JneHash = c;
  emit(0x75, 0x00); // jne fail_ret
  emit(0xb8, 0x01, 0x00, 0x00, 0x00); // mov eax, 1
  emit(0x5d); // pop rbp
  emit(0xc3); // ret

  const fn4Fail = c;
  buf[textRaw + fn4JeNull + 1] = (fn4Fail - (fn4JeNull + 2)) & 0xff;
  buf[textRaw + fn4JbLen + 1] = (fn4Fail - (fn4JbLen + 2)) & 0xff;
  buf[textRaw + fn4JneHash + 1] = (fn4Fail - (fn4JneHash + 2)) & 0xff;
  emit(0x31, 0xc0); // xor eax, eax
  emit(0x5d); // pop rbp
  emit(0xc3); // ret
  const fn4End = 0x1000 + c;

  // Function 5 @ RVA 0x11c0 (`init_username_hasher_stage`: Stage 1 checks username gate, then sets g_hash_stage_started = 1)
  c = 0x1c0;
  emit(0x55); // push rbp
  emit(0x48, 0x89, 0xe5); // mov rbp, rsp
  emit(0x48, 0x83, 0xec, 0x20); // sub rsp, 0x20
  // call verify_token_hash_and_len (RVA 0x1140)
  emit(0xe8, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, 0x1140);
  // test eax, eax; je skip_hash_start (enabler gate skipping state initialization!)
  emit(0x85, 0xc0);
  const fn5JeSkip = c;
  emit(0x74, 0x00);
  // lea rdx, [rip + hashStageReady]
  emit(0x48, 0x8d, 0x15, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, strMap.hashStageReady);
  // mov byte ptr [rip + hashStateFlagRva], 1  (c6 05 disp32 01)
  emit(0xc6, 0x05, 0, 0, 0, 0, 0x01);
  emitRel32(buf, textRaw + c - 5, 0x1000 + c, hashStateFlagRva);
  emit(0xb8, 0x01, 0x00, 0x00, 0x00); // mov eax, 1
  emit(0xc9); // leave
  emit(0xc3); // ret
  const fn5Skip = c;
  buf[textRaw + fn5JeSkip + 1] = (fn5Skip - (fn5JeSkip + 2)) & 0xff;
  emit(0x31, 0xc0); // xor eax, eax
  emit(0xc9); // leave
  emit(0xc3); // ret
  const fn5End = 0x1000 + c;

  // Function 6 @ RVA 0x1220 (`submit_hash_stage_check`: Stage 2 checks g_hash_stage_started != 0; otherwise reports error)
  c = 0x220;
  emit(0x55); // push rbp
  emit(0x48, 0x89, 0xe5); // mov rbp, rsp
  // cmp byte ptr [rip + hashStateFlagRva], 0  (80 3d disp32 00)
  emit(0x80, 0x3d, 0, 0, 0, 0, 0x00);
  emitRel32(buf, textRaw + c - 5, 0x1000 + c, hashStateFlagRva);
  // je not_started
  const fn6JeNotStarted = c;
  emit(0x74, 0x00);
  emit(0xb8, 0x01, 0x00, 0x00, 0x00); // mov eax, 1
  emit(0x5d); // pop rbp
  emit(0xc3); // ret
  const fn6NotStarted = c;
  buf[textRaw + fn6JeNotStarted + 1] = (fn6NotStarted - (fn6JeNotStarted + 2)) & 0xff;
  // lea rdx, [rip + hashNotStarted]
  emit(0x48, 0x8d, 0x15, 0, 0, 0, 0);
  emitRel32(buf, textRaw + c - 4, 0x1000 + c, strMap.hashNotStarted);
  emit(0x31, 0xc0); // xor eax, eax
  emit(0x5d); // pop rbp
  emit(0xc3); // ret
  const fn6End = 0x1000 + c;

  // Populate .pdata RUNTIME_FUNCTION entries (BeginAddress, EndAddress, UnwindInfoAddress)
  const pdataRaw = 0x3400;
  const rtFns = [
    [0x1000, fn1End, 0x2500],
    [0x1080, fn2End, 0x2510],
    [0x1100, fn3End, 0x2520],
    [0x1140, fn4End, 0x2530],
    [0x11c0, fn5End, 0x2540],
    [0x1220, fn6End, 0x2550],
  ];
  rtFns.forEach(([begin, end, unwind], idx) => {
    dv.setUint32(pdataRaw + idx * 12 + 0, begin, true);
    dv.setUint32(pdataRaw + idx * 12 + 4, end, true);
    dv.setUint32(pdataRaw + idx * 12 + 8, unwind, true);
  });

  // Stamp valid PE CheckSum
  const { checksum, checksumOffset } = computePeFileChecksum(buf);
  if (checksumOffset >= 0) {
    dv.setUint32(checksumOffset, checksum, true);
  }
  return buf;
}

/**
 * Deterministic UPX-packed PE32+ container (`upx_packed_client.exe`) wrapping `session_portal_x64.exe`
 * inside a `0x55505831` (`UPX1`) xorshift32 high-entropy stream so 1-click Static Unpack recovers
 * the inner PE32+ image byte-identically.
 */
export function createUpxPackedSample(): Uint8Array {
  const inner = createSessionPortalPe64();
  const upx1RawSize = Math.ceil((20 + inner.length) / 0x200) * 0x200;
  const totalSize = 0x400 + 0x200 + upx1RawSize;
  const buf = new Uint8Array(totalSize);
  const dv = new DataView(buf.buffer);
  const imageBase = 0x140000000n;

  buf[0] = 0x4d;
  buf[1] = 0x5a;
  dv.setUint32(0x3c, 0x80, true);

  const pe = 0x80;
  writeAscii(buf, pe, 'PE', false);
  dv.setUint16(pe + 4, 0x8664, true);
  dv.setUint16(pe + 6, 2, true); // UPX0, UPX1
  dv.setUint32(pe + 8, 0x67554299, true);
  dv.setUint16(pe + 20, 0xf0, true);
  dv.setUint16(pe + 22, 0x0022, true);

  const opt = pe + 24;
  dv.setUint16(opt + 0, 0x020b, true);
  dv.setUint32(opt + 4, upx1RawSize, true);
  dv.setUint32(opt + 16, 0x9000, true); // Stub entry point in UPX1 @ RVA 0x9000
  dv.setUint32(opt + 20, 0x1000, true);
  dv.setBigUint64(opt + 24, imageBase, true);
  dv.setUint32(opt + 32, 0x1000, true);
  dv.setUint32(opt + 36, 0x0200, true);
  dv.setUint16(opt + 40, 6, true);
  dv.setUint16(opt + 48, 6, true);
  dv.setUint32(opt + 56, 0x10000, true);
  dv.setUint32(opt + 60, 0x0400, true);
  dv.setUint16(opt + 68, 3, true);
  dv.setUint32(opt + 108, 16, true);

  const shBase = opt + 0xf0;
  // Section 0: UPX0 (virtual reservation, minimal raw stub)
  writeAscii(buf, shBase, 'UPX0', false);
  dv.setUint32(shBase + 8, 0x8000, true);
  dv.setUint32(shBase + 12, 0x1000, true);
  dv.setUint32(shBase + 16, 0x0200, true);
  dv.setUint32(shBase + 20, 0x0400, true);
  dv.setUint32(shBase + 36, 0xe0000080, true);

  // Section 1: UPX1 (compressed stream + unpacker stub)
  const sh1 = shBase + 40;
  writeAscii(buf, sh1, 'UPX1', false);
  dv.setUint32(sh1 + 8, Math.max(0x5000, upx1RawSize), true);
  dv.setUint32(sh1 + 12, 0x9000, true);
  dv.setUint32(sh1 + 16, upx1RawSize, true);
  dv.setUint32(sh1 + 20, 0x0600, true);
  dv.setUint32(sh1 + 36, 0xe0000040, true);

  writeAscii(buf, 0x0410, 'UPX! 4.24 stub loader', true);

  // UPX1 stream header @ raw 0x0600: magic 0x55505831, unpackedLen, seed
  const upxRaw = 0x0600;
  const seed0 = 0x9e3779b9;
  dv.setUint32(upxRaw + 0, 0x55505831, true);
  dv.setUint32(upxRaw + 4, inner.length, true);
  dv.setUint32(upxRaw + 8, seed0, true);
  // Embed small valid x64 unpacker stub instructions in bytes 12..19 so RVA 0x900c decodes cleanly too
  buf.set([0x53, 0x56, 0x57, 0x48, 0x31, 0xc0, 0xeb, 0xfe], upxRaw + 12);

  let state = seed0 >>> 0;
  for (let i = 0; i < inner.length; i++) {
    state ^= (state << 13) >>> 0;
    state ^= state >>> 17;
    state ^= (state << 5) >>> 0;
    buf[upxRaw + 20 + i] = inner[i] ^ (state & 0xff);
  }

  const { checksum, checksumOffset } = computePeFileChecksum(buf);
  if (checksumOffset >= 0) {
    dv.setUint32(checksumOffset, checksum, true);
  }
  return buf;
}

/**
 * Deterministic ELF64 x86-64 Linux daemon sample (`telemetry_daemon_elf64`, 8 KiB).
 */
export function createElf64Sample(): Uint8Array {
  const buf = new Uint8Array(0x2000);
  const dv = new DataView(buf.buffer);

  // ELF64 Header
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  dv.setUint16(16, 2, true); // ET_EXEC
  dv.setUint16(18, 0x3e, true); // EM_X86_64
  dv.setUint32(20, 1, true);
  dv.setBigUint64(24, 0x401000n, true); // e_entry
  dv.setBigUint64(32, 64n, true); // e_phoff
  dv.setBigUint64(40, 0x1800n, true); // e_shoff
  dv.setUint16(52, 64, true);
  dv.setUint16(54, 56, true);
  dv.setUint16(56, 1, true);
  dv.setUint16(58, 64, true);
  dv.setUint16(60, 4, true); // null, .text, .rodata, .shstrtab
  dv.setUint16(62, 3, true); // e_shstrndx

  // .shstrtab @ 0x1700
  const shstr = 0x1700;
  buf[shstr] = 0;
  writeAscii(buf, shstr + 1, '.text', true); // 1
  writeAscii(buf, shstr + 7, '.rodata', true); // 7
  writeAscii(buf, shstr + 15, '.shstrtab', true); // 15

  // Section Headers @ 0x1800 (64 bytes each)
  const writeSh64 = (
    idx: number,
    nameOff: number,
    type: number,
    flags: bigint,
    addr: bigint,
    off: bigint,
    size: bigint
  ) => {
    const base = 0x1800 + idx * 64;
    dv.setUint32(base + 0, nameOff, true);
    dv.setUint32(base + 4, type, true);
    dv.setBigUint64(base + 8, flags, true);
    dv.setBigUint64(base + 16, addr, true);
    dv.setBigUint64(base + 24, off, true);
    dv.setBigUint64(base + 32, size, true);
  };
  writeSh64(1, 1, 1, 0x6n, 0x401000n, 0x0400n, 0x0800n); // .text
  writeSh64(2, 7, 1, 0x2n, 0x402000n, 0x0c00n, 0x0800n); // .rodata
  writeSh64(3, 15, 3, 0x0n, 0n, 0x1700n, 0x0040n); // .shstrtab

  // .rodata strings @ raw 0x0c00 (VA 0x402000)
  writeAscii(buf, 0x0c20, 'disasmstudio-telemetryd/2.6\tready\n', true);
  writeAscii(buf, 0x0c50, '/etc/telemetryd/agent.conf', true);
  writeAscii(buf, 0x0c80, 'heartbeat_interval_ms=2500', true);

  // .text @ raw 0x0400 (VA 0x401000)
  const code = [
    0x55, // push rbp
    0x48, 0x89, 0xe5, // mov rbp, rsp
    0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
    0x48, 0x8d, 0x3d, 0x11, 0x10, 0x00, 0x00, // lea rdi, [rip + 0x1011] -> 0x402020
    0x48, 0x8d, 0x35, 0x3a, 0x10, 0x00, 0x00, // lea rsi, [rip + 0x103a] -> 0x402050
    0xe8, 0x13, 0x00, 0x00, 0x00, // call 0x401030
    0x31, 0xc0, // xor eax, eax
    0xc9, // leave
    0xc3, // ret
  ];
  buf.set(code, 0x0400);

  // Helper function @ VA 0x401030
  const helper = [
    0x55,
    0x48, 0x89, 0xe5,
    0x48, 0x8d, 0x05, 0x45, 0x10, 0x00, 0x00, // lea rax, [rip + 0x1045] -> 0x402080
    0x5d,
    0xc3,
  ];
  buf.set(helper, 0x0430);

  return buf;
}

/**
 * On-demand 64 MiB PE32+ x64 stress binary (`unpacked_engine_64mb_x64.exe`) with > 16.7M virtual rows
 * across 16,384 4 KiB CodePages to exercise O(log P) Fenwick virtualization and 32-page LRU memory bounds.
 */
export function create64MbStressPeBinary(): Uint8Array {
  const totalBytes = 64 * 1024 * 1024; // 67,108,864 bytes
  const buf = new Uint8Array(totalBytes);
  const dv = new DataView(buf.buffer);
  const imageBase = 0x140000000n;

  buf[0] = 0x4d;
  buf[1] = 0x5a;
  dv.setUint32(0x3c, 0x80, true);

  const pe = 0x80;
  writeAscii(buf, pe, 'PE', false);
  dv.setUint16(pe + 4, 0x8664, true);
  dv.setUint16(pe + 6, 2, true); // .text (63.5 MiB), .rdata (512 KiB - 1 KiB headers)
  dv.setUint32(pe + 8, 0x67559900, true);
  dv.setUint16(pe + 20, 0xf0, true);
  dv.setUint16(pe + 22, 0x0022, true);

  const textRawOff = 0x0400;
  const textRawSize = 0x03f80000; // 63.5 MiB (~22.1M estimated virtual rows!)
  const rdataRawOff = textRawOff + textRawSize;
  const rdataRawSize = totalBytes - rdataRawOff;
  const rdataRva = 0x1000 + textRawSize;

  const opt = pe + 24;
  dv.setUint16(opt + 0, 0x020b, true);
  dv.setUint32(opt + 4, textRawSize, true);
  dv.setUint32(opt + 8, rdataRawSize, true);
  dv.setUint32(opt + 16, 0x1000, true);
  dv.setUint32(opt + 20, 0x1000, true);
  dv.setBigUint64(opt + 24, imageBase, true);
  dv.setUint32(opt + 32, 0x1000, true);
  dv.setUint32(opt + 36, 0x0200, true);
  dv.setUint32(opt + 56, rdataRva + 0x80000, true);
  dv.setUint32(opt + 60, 0x0400, true);
  dv.setUint16(opt + 68, 3, true);
  dv.setUint32(opt + 108, 16, true);

  const shBase = opt + 0xf0;
  writeAscii(buf, shBase, '.text', false);
  dv.setUint32(shBase + 8, textRawSize, true);
  dv.setUint32(shBase + 12, 0x1000, true);
  dv.setUint32(shBase + 16, textRawSize, true);
  dv.setUint32(shBase + 20, textRawOff, true);
  dv.setUint32(shBase + 36, 0x60000020, true);

  const sh1 = shBase + 40;
  writeAscii(buf, sh1, '.rdata', false);
  dv.setUint32(sh1 + 8, rdataRawSize, true);
  dv.setUint32(sh1 + 12, rdataRva, true);
  dv.setUint32(sh1 + 16, rdataRawSize, true);
  dv.setUint32(sh1 + 20, rdataRawOff, true);
  dv.setUint32(sh1 + 36, 0x40000040, true);

  // Stamp realistic x64 function blocks every 64 KiB across the 63.5 MiB .text section
  // and fill the page lead-ins with clean multi-byte x64 sequences (including 4 KiB crossing instructions)
  const blockTemplate = new Uint8Array([
    0x55, // push rbp
    0x48, 0x89, 0xe5, // mov rbp, rsp
    0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
    0x48, 0x89, 0x4d, 0xf8, // mov [rbp-8], rcx
    0x48, 0x85, 0xc9, // test rcx, rcx
    0x74, 0x07, // je +7
    0x48, 0x83, 0xc1, 0x01, // add rcx, 1
    0x48, 0x89, 0xc8, // mov rax, rcx
    0xc9, // leave
    0xc3, // ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // alignment nops (32 bytes total)
  ]);

  // Fast 4 KiB tile fill using `TypedArray.set` doubling so 64 MiB initializes in < 25 ms
  const tile4k = new Uint8Array(4096);
  for (let off = 0; off < 4096; off += 32) {
    tile4k.set(blockTemplate, off);
  }
  buf.set(tile4k, textRawOff);
  let filled = 4096;
  while (filled < textRawSize) {
    const copyLen = Math.min(filled, textRawSize - filled);
    buf.copyWithin(textRawOff + filled, textRawOff, textRawOff + copyLen);
    filled += copyLen;
  }

  // Place landmark strings in .rdata
  writeAscii(buf, rdataRawOff + 0x20, 'Engine64MB::StreamingWorldRenderer::Init\t[OK]\n', true);
  writeAscii(buf, rdataRawOff + 0x60, 'Engine64MB::ShaderPipelineCache::WarmupComplete', true);
  writeAscii(buf, rdataRawOff + 0xa0, 'config\\engine_64mb_profile.json', true);

  return buf;
}

export const SAMPLE_BINARIES: SampleBinaryDescriptor[] = [
  {
    id: 'session_portal_x64',
    name: 'session_portal_x64.exe',
    subtitle: 'PE32+ x64 auth gate, pointer strings & RBP/FPO frames',
    badge: 'PE32+ x64',
    sizeLabel: '16 KB',
    build: createSessionPortalPe64,
  },
  {
    id: 'upx_packed_client',
    name: 'upx_packed_client.exe',
    subtitle: 'UPX1 high-entropy packed PE32+ (1-click Static Unpack)',
    badge: 'UPX1 Packed',
    sizeLabel: '18 KB',
    build: createUpxPackedSample,
  },
  {
    id: 'telemetry_daemon_elf64',
    name: 'telemetry_daemon_elf64',
    subtitle: 'ELF64 SysV x86-64 Linux daemon (.text + .rodata)',
    badge: 'ELF64',
    sizeLabel: '8 KB',
    build: createElf64Sample,
  },
  {
    id: 'unpacked_engine_64mb_x64',
    name: 'unpacked_engine_64mb_x64.exe',
    subtitle: '64 MB PE32+ stress image (>22M virtual rows, 32-page LRU)',
    badge: '64 MB Stress',
    sizeLabel: '64 MB',
    build: create64MbStressPeBinary,
  },
];
