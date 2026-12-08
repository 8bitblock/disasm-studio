import { UPX_STREAM_MAGIC } from './binaryParser';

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

function writeU64LE(buf: Uint8Array, off: number, lo: number, hi: number): void {
  writeU32LE(buf, off, lo);
  writeU32LE(buf, off + 4, hi);
}

function writeAscii(buf: Uint8Array, off: number, text: string): number {
  for (let i = 0; i < text.length; i++) {
    buf[off + i] = text.charCodeAt(i) & 0x7f;
  }
  buf[off + text.length] = 0;
  return text.length + 1;
}

function emitBytes(buf: Uint8Array, off: number, bytes: number[]): number {
  for (let i = 0; i < bytes.length; i++) {
    buf[off + i] = bytes[i] & 0xff;
  }
  return off + bytes.length;
}

/**
 * Builds a clean, realistic unpacked PE32+ x64 executable (`session_portal_x64.exe`)
 * containing `.text`, `.rdata` (imports + strings), `.data`, and `.pdata` exception records.
 */
export function buildSessionPortalPe64(): Uint8Array {
  const totalSize = 0x4000; // 16 KiB crisp initial sample
  const buf = new Uint8Array(totalSize);

  // DOS Header
  buf[0] = 0x4d; // 'M'
  buf[1] = 0x5a; // 'Z'
  writeU32LE(buf, 0x3c, 0x80);

  // PE Signature
  const pe = 0x80;
  buf[pe] = 0x50; // 'P'
  buf[pe + 1] = 0x45; // 'E'

  // COFF Header (x86-64, 3 sections: .text, .rdata, .pdata)
  writeU16LE(buf, pe + 4, 0x8664);
  writeU16LE(buf, pe + 6, 3);
  writeU32LE(buf, pe + 8, 0x67541000);
  writeU16LE(buf, pe + 20, 0xf0); // SizeOfOptionalHeader (PE32+)
  writeU16LE(buf, pe + 22, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

  // Optional Header PE32+
  const opt = pe + 24;
  writeU16LE(buf, opt + 0, 0x20b); // PE32+
  buf[opt + 2] = 14;
  writeU32LE(buf, opt + 4, 0x1000); // SizeOfCode
  writeU32LE(buf, opt + 16, 0x1000); // AddressOfEntryPoint (.text)
  writeU32LE(buf, opt + 20, 0x1000); // BaseOfCode
  writeU64LE(buf, opt + 24, 0x40000000, 0x00000001); // ImageBase = 0x140000000
  writeU32LE(buf, opt + 32, 0x1000); // SectionAlignment
  writeU32LE(buf, opt + 36, 0x1000); // FileAlignment
  writeU16LE(buf, opt + 40, 6);
  writeU16LE(buf, opt + 48, 6);
  writeU32LE(buf, opt + 56, 0x5000); // SizeOfImage
  writeU32LE(buf, opt + 60, 0x400); // SizeOfHeaders
  writeU16LE(buf, opt + 68, 3); // CONSOLE
  writeU16LE(buf, opt + 70, 0x8160); // DYNAMIC_BASE | NX_COMPAT | HIGH_ENTROPY_VA
  writeU32LE(buf, opt + 108, 16); // NumberOfRvaAndSizes

  const dd = opt + 112;
  // Export Directory at RVA 0x2500
  writeU32LE(buf, dd + 0, 0x2500);
  writeU32LE(buf, dd + 4, 0x80);
  // Import Directory at RVA 0x2000
  writeU32LE(buf, dd + 8, 0x2000);
  writeU32LE(buf, dd + 12, 60);
  // Exception Directory (.pdata) at RVA 0x3000
  writeU32LE(buf, dd + 24, 0x3000);
  writeU32LE(buf, dd + 28, 4 * 12);

  // Section Headers
  const sh = opt + 0xf0;
  const writeSec = (
    idx: number,
    name: string,
    vsize: number,
    rva: number,
    rawSize: number,
    rawOff: number,
    chars: number
  ) => {
    const o = sh + idx * 40;
    writeAscii(buf, o, name);
    writeU32LE(buf, o + 8, vsize);
    writeU32LE(buf, o + 12, rva);
    writeU32LE(buf, o + 16, rawSize);
    writeU32LE(buf, o + 20, rawOff);
    writeU32LE(buf, o + 36, chars);
  };

  writeSec(0, '.text', 0x1000, 0x1000, 0x1000, 0x1000, 0x60000020);
  writeSec(1, '.rdata', 0x1000, 0x2000, 0x1000, 0x2000, 0x40000040);
  writeSec(2, '.pdata', 0x1000, 0x3000, 0x1000, 0x3000, 0x40000040);

  // .rdata (file offset 0x2000 = RVA 0x2000)
  // Import descriptors: KERNEL32.dll & WINHTTP.dll
  // Descriptor 0: KERNEL32.dll (ILT=0x2080, Name=0x2100, IAT=0x20C0)
  writeU32LE(buf, 0x2000, 0x2080);
  writeU32LE(buf, 0x2000 + 12, 0x2100);
  writeU32LE(buf, 0x2000 + 16, 0x20c0);
  // Descriptor 1: WINHTTP.dll (ILT=0x20A0, Name=0x2110, IAT=0x20E0)
  writeU32LE(buf, 0x2014, 0x20a0);
  writeU32LE(buf, 0x2014 + 12, 0x2110);
  writeU32LE(buf, 0x2014 + 16, 0x20e0);

  writeAscii(buf, 0x2100, 'KERNEL32.dll');
  writeAscii(buf, 0x2110, 'WINHTTP.dll');

  // Hint/Names
  writeU16LE(buf, 0x2130, 0x112);
  writeAscii(buf, 0x2132, 'GetLocalTime');
  writeU16LE(buf, 0x2150, 0x09a);
  writeAscii(buf, 0x2152, 'CreateFileW');
  writeU16LE(buf, 0x2170, 0x041);
  writeAscii(buf, 0x2172, 'ExitProcess');
  writeU16LE(buf, 0x2190, 0x014);
  writeAscii(buf, 0x2192, 'WinHttpOpen');
  writeU16LE(buf, 0x21b0, 0x022);
  writeAscii(buf, 0x21b2, 'WinHttpSendRequest');

  // ILT & IAT
  writeU64LE(buf, 0x2080, 0x2130, 0);
  writeU64LE(buf, 0x2088, 0x2150, 0);
  writeU64LE(buf, 0x2090, 0x2170, 0);
  writeU64LE(buf, 0x20c0, 0x2130, 0); // IAT 0x1400020C0 = GetLocalTime
  writeU64LE(buf, 0x20c8, 0x2150, 0); // IAT 0x1400020C8 = CreateFileW
  writeU64LE(buf, 0x20d0, 0x2170, 0); // IAT 0x1400020D0 = ExitProcess

  writeU64LE(buf, 0x20a0, 0x2190, 0);
  writeU64LE(buf, 0x20a8, 0x21b0, 0);
  writeU64LE(buf, 0x20e0, 0x2190, 0); // IAT 0x1400020E0 = WinHttpOpen
  writeU64LE(buf, 0x20e8, 0x21b0, 0); // IAT 0x1400020E8 = WinHttpSendRequest

  // Strings in .rdata at 0x2200+
  writeAscii(buf, 0x2200, 'DisasmStudio Session Portal v2.4 - Auth Ready');
  writeAscii(buf, 0x2240, 'config\\session_manifest.json');
  writeAscii(buf, 0x2270, 'https://telemetry.internal.corp/api/v2/verify');
  writeAscii(buf, 0x22b0, 'Session license verified: active token accepted');
  writeAscii(buf, 0x22f0, 'ERR_AUTH_GATE: startup token signature mismatch');

  // Export table at 0x2500 exporting VerifyPortalSession (0x1060) & DispatchTelemetry (0x10C0)
  writeU32LE(buf, 0x2500 + 12, 0x2540); // Name RVA
  writeU32LE(buf, 0x2500 + 16, 1); // Base ordinal
  writeU32LE(buf, 0x2500 + 20, 2); // NumberOfFunctions
  writeU32LE(buf, 0x2500 + 24, 2); // NumberOfNames
  writeU32LE(buf, 0x2500 + 28, 0x2528); // AddressOfFunctions
  writeU32LE(buf, 0x2500 + 32, 0x2530); // AddressOfNames
  writeU32LE(buf, 0x2500 + 36, 0x2538); // AddressOfNameOrdinals
  writeU32LE(buf, 0x2528, 0x1060);
  writeU32LE(buf, 0x252c, 0x10c0);
  writeU32LE(buf, 0x2530, 0x2558);
  writeU32LE(buf, 0x2534, 0x2570);
  writeU16LE(buf, 0x2538, 0);
  writeU16LE(buf, 0x253a, 1);
  writeAscii(buf, 0x2540, 'session_portal_x64.exe');
  writeAscii(buf, 0x2558, 'VerifyPortalSession');
  writeAscii(buf, 0x2570, 'DispatchTelemetry');

  // .text code at 0x1000 (RVA 0x1000, VA 0x140001000)
  // Helper for RIP-relative disp32 from nextVa to targetRva
  const ripDispBytes = (nextRva: number, targetRva: number): number[] => {
    const d = targetRva - nextRva;
    return [d & 0xff, (d >> 8) & 0xff, (d >> 16) & 0xff, (d >> 24) & 0xff];
  };

  // Function 1: entry_point @ RVA 0x1000 (RBP-framed: push rbp; mov rbp, rsp; sub rsp, 0x40)
  let p = 0x1000;
  p = emitBytes(buf, p, [0xf3, 0x0f, 0x1e, 0xfa]); // endbr64
  p = emitBytes(buf, p, [0x55]); // push rbp
  p = emitBytes(buf, p, [0x48, 0x89, 0xe5]); // mov rbp, rsp
  p = emitBytes(buf, p, [0x48, 0x83, 0xec, 0x40]); // sub rsp, 0x40
  p = emitBytes(buf, p, [0x48, 0x89, 0x4d, 0x10]); // mov [rbp + 0x10], rcx (Win64 caller home slot)
  // lea rcx, [rip -> 0x2200] ("DisasmStudio Session Portal v2.4 - Auth Ready")
  p = emitBytes(buf, p, [0x48, 0x8d, 0x0d, ...ripDispBytes(p + 7, 0x2200)]);
  p = emitBytes(buf, p, [0x48, 0x89, 0x4d, 0xf8]); // mov [rbp - 0x08], rcx (local banner ptr)
  // lea rdx, [rip -> 0x2240] ("config\session_manifest.json")
  p = emitBytes(buf, p, [0x48, 0x8d, 0x15, ...ripDispBytes(p + 7, 0x2240)]);
  p = emitBytes(buf, p, [0x48, 0x89, 0x55, 0xf0]); // mov [rbp - 0x10], rdx (local manifest ptr)
  // call VerifyPortalSession (0x1060)
  p = emitBytes(buf, p, [0xe8, ...ripDispBytes(p + 5, 0x1060)]);
  p = emitBytes(buf, p, [0x89, 0x45, 0xe8]); // mov [rbp - 0x18], eax (local auth status)
  p = emitBytes(buf, p, [0x48, 0x85, 0xc0]); // test rax, rax
  p = emitBytes(buf, p, [0x74, 0x0f]); // je +0x0F (fail branch)
  // call DispatchTelemetry (0x10C0)
  p = emitBytes(buf, p, [0xe8, ...ripDispBytes(p + 5, 0x10c0)]);
  p = emitBytes(buf, p, [0x31, 0xc9]); // xor ecx, ecx
  // call [rip -> IAT ExitProcess 0x20D0]
  p = emitBytes(buf, p, [0xff, 0x15, ...ripDispBytes(p + 6, 0x20d0)]);
  p = emitBytes(buf, p, [0xeb, 0x10]); // jmp +0x10 (epilogue)
  // fail branch:
  p = emitBytes(buf, p, [0x48, 0x8d, 0x0d, ...ripDispBytes(p + 7, 0x22f0)]); // ERR_AUTH_GATE
  p = emitBytes(buf, p, [0x48, 0x89, 0x4d, 0xf8]); // mov [rbp - 0x08], rcx (update diagnostic msg ptr)
  p = emitBytes(buf, p, [0xb9, 0x02, 0x00, 0x00, 0x00]); // mov ecx, 2
  // epilogue:
  p = emitBytes(buf, p, [0x48, 0x83, 0xc4, 0x40]); // add rsp, 0x40
  p = emitBytes(buf, p, [0x5d, 0xc3]); // pop rbp; ret
  while (p < 0x1060) buf[p++] = 0xcc;

  // Function 2: VerifyPortalSession @ RVA 0x1060 (RSP-framed / FPO: push rbx; sub rsp, 0x20; 2 epilogues)
  p = emitBytes(buf, p, [0xf3, 0x0f, 0x1e, 0xfa]); // endbr64
  p = emitBytes(buf, p, [0x53]); // push rbx
  p = emitBytes(buf, p, [0x48, 0x83, 0xec, 0x20]); // sub rsp, 0x20
  p = emitBytes(buf, p, [0x48, 0x89, 0x4c, 0x24, 0x30]); // mov [rsp + 0x30], rcx (caller shadow arg1)
  p = emitBytes(buf, p, [0x48, 0x89, 0x54, 0x24, 0x18]); // mov [rsp + 0x18], rdx (local manifest path)
  p = emitBytes(buf, p, [0x48, 0x89, 0xcb]); // mov rbx, rcx
  p = emitBytes(buf, p, [0x48, 0x85, 0xc9]); // test rcx, rcx
  p = emitBytes(buf, p, [0x74, 0x29]); // je +0x29 (fail epilogue)
  // call [rip -> IAT GetLocalTime 0x20C0]
  p = emitBytes(buf, p, [0xff, 0x15, ...ripDispBytes(p + 6, 0x20c0)]);
  // call [rip -> IAT CreateFileW 0x20C8]
  p = emitBytes(buf, p, [0xff, 0x15, ...ripDispBytes(p + 6, 0x20c8)]);
  p = emitBytes(buf, p, [0x48, 0x89, 0x44, 0x24, 0x10]); // mov [rsp + 0x10], rax (local file handle)
  p = emitBytes(buf, p, [0x48, 0x83, 0xf8, 0xff]); // cmp rax, -1
  p = emitBytes(buf, p, [0x74, 0x12]); // je fail epilogue
  p = emitBytes(buf, p, [0x48, 0x8d, 0x05, ...ripDispBytes(p + 7, 0x22b0)]); // "Session license verified..."
  p = emitBytes(buf, p, [0xb8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1
  p = emitBytes(buf, p, [0x48, 0x83, 0xc4, 0x20, 0x5b, 0xc3]); // add rsp, 0x20; pop rbx; ret
  // fail:
  p = emitBytes(buf, p, [0x31, 0xc0]); // xor eax, eax
  p = emitBytes(buf, p, [0x48, 0x83, 0xc4, 0x20, 0x5b, 0xc3]); // add rsp, 0x20; pop rbx; ret
  while (p < 0x10c0) buf[p++] = 0xcc;

  // Function 3: DispatchTelemetry @ RVA 0x10C0 (FPO without pushed GPRs: sub rsp, 0x28)
  p = emitBytes(buf, p, [0xf3, 0x0f, 0x1e, 0xfa]); // endbr64
  p = emitBytes(buf, p, [0x48, 0x83, 0xec, 0x28]); // sub rsp, 0x28
  p = emitBytes(buf, p, [0x48, 0x8d, 0x0d, ...ripDispBytes(p + 7, 0x2270)]); // https://telemetry...
  p = emitBytes(buf, p, [0x48, 0x89, 0x4c, 0x24, 0x20]); // mov [rsp + 0x20], rcx (local endpoint URL)
  p = emitBytes(buf, p, [0xff, 0x15, ...ripDispBytes(p + 6, 0x20e0)]); // call WinHttpOpen
  p = emitBytes(buf, p, [0x48, 0x89, 0x44, 0x24, 0x18]); // mov [rsp + 0x18], rax (local hSession)
  p = emitBytes(buf, p, [0x48, 0x85, 0xc0]); // test rax, rax
  p = emitBytes(buf, p, [0x74, 0x0a]); // je +0x0a
  p = emitBytes(buf, p, [0x48, 0x89, 0xc1]); // mov rcx, rax
  p = emitBytes(buf, p, [0xff, 0x15, ...ripDispBytes(p + 6, 0x20e8)]); // call WinHttpSendRequest
  p = emitBytes(buf, p, [0x48, 0x83, 0xc4, 0x28, 0xc3]); // add rsp, 0x28; ret
  while (p < 0x1110) buf[p++] = 0xcc;

  // Fill remainder of .text with 28 structured helper functions so browsing is rich out-of-the-box
  let fnIdx = 0;
  while (p + 56 <= 0x1ff0) {
    const fnStartRva = p;
    p = emitBytes(buf, p, [
      0x55,
      0x48, 0x89, 0xe5,
      0x48, 0x83, 0xec, 0x20,
      0x48, 0x89, 0x4d, 0xf8, // mov [rbp - 0x08], rcx
      0x48, 0x89, 0x55, 0xf0, // mov [rbp - 0x10], rdx
      0x48, 0x89, 0xc8,
      0x48, 0x31, 0xd0,
      0x48, 0xc1, 0xe0, 0x03,
      0x48, 0x83, 0xc0, (fnIdx * 7 + 3) & 0x7f,
      0x48, 0x89, 0x45, 0xe8, // mov [rbp - 0x18], rax
      0x48, 0x83, 0xf8, 0x40,
      0x7c, 0x04,
      0x48, 0x29, 0xd0,
      0x90,
      0x48, 0x83, 0xc4, 0x20,
      0x5d,
      0xc3,
    ]);
    while ((p & 0x0f) !== 0 && p < 0x1ff8) buf[p++] = 0xcc;
    fnIdx++;
    void fnStartRva;
  }

  // .pdata records at 0x3000
  const pdataFns = [
    [0x1000, 0x1055],
    [0x1060, 0x10b8],
    [0x10c0, 0x1105],
    [0x1110, 0x1138],
  ];
  pdataFns.forEach(([bRva, eRva], idx) => {
    writeU32LE(buf, 0x3000 + idx * 12, bRva);
    writeU32LE(buf, 0x3000 + idx * 12 + 4, eRva);
    writeU32LE(buf, 0x3000 + idx * 12 + 8, 0x2800);
  });

  return buf;
}

/**
 * Wraps `buildSessionPortalPe64()` inside a UPX0/UPX1 PE32+ packed container
 * so clicking "Static Unpack UPX" in the worker decompresses and switches to the
 * clean multi-section unpacked PE32+ image!
 */
export function buildUpxPackedPe64(): Uint8Array {
  const inner = buildSessionPortalPe64();
  const payloadAligned = (inner.length + 32 + 0xfff) & ~0xfff;
  const totalSize = 0x1000 + payloadAligned;
  const buf = new Uint8Array(totalSize);

  buf[0] = 0x4d;
  buf[1] = 0x5a;
  writeU32LE(buf, 0x3c, 0x80);

  const pe = 0x80;
  buf[pe] = 0x50;
  buf[pe + 1] = 0x45;
  writeU16LE(buf, pe + 4, 0x8664);
  writeU16LE(buf, pe + 6, 2); // UPX0, UPX1
  writeU16LE(buf, pe + 20, 0xf0);
  writeU16LE(buf, pe + 22, 0x0022);

  const opt = pe + 24;
  writeU16LE(buf, opt + 0, 0x20b);
  writeU32LE(buf, opt + 16, 0x5000); // stub entry in UPX1
  writeU64LE(buf, opt + 24, 0x40000000, 0x00000001);
  writeU32LE(buf, opt + 32, 0x1000);
  writeU32LE(buf, opt + 36, 0x1000);
  writeU32LE(buf, opt + 56, 0x5000 + payloadAligned);
  writeU32LE(buf, opt + 60, 0x400);
  writeU32LE(buf, opt + 108, 16);

  const sh = opt + 0xf0;
  // UPX0: virtual-only unpacked target region
  writeAscii(buf, sh, 'UPX0');
  writeU32LE(buf, sh + 8, 0x4000);
  writeU32LE(buf, sh + 12, 0x1000);
  writeU32LE(buf, sh + 16, 0);
  writeU32LE(buf, sh + 20, 0x1000);
  writeU32LE(buf, sh + 36, 0xe0000080);

  // UPX1: stub + compressed stream
  writeAscii(buf, sh + 40, 'UPX1');
  writeU32LE(buf, sh + 48, payloadAligned);
  writeU32LE(buf, sh + 52, 0x5000);
  writeU32LE(buf, sh + 56, payloadAligned);
  writeU32LE(buf, sh + 60, 0x1000);
  writeU32LE(buf, sh + 76, 0xe0000060);

  // Realistic x64 UPX unpacker stub @ 0x1000 (VA 0x140005000) ending in tail-jump `jmp 0x140001000`
  let p = 0x1000;
  p = emitBytes(buf, p, [
    0x53, 0x56, 0x57, 0x55, // push rbx, rsi, rdi, rbp
    0x48, 0x8d, 0x35, 0x29, 0x00, 0x00, 0x00, // lea rsi, [rip+0x29]
    0x48, 0x8d, 0x3d, 0xe8, 0xbf, 0xff, 0xff, // lea rdi, [UPX0]
    0xb9, 0x00, 0x40, 0x00, 0x00, // mov ecx, 0x4000
    0x8a, 0x06, // decode_loop: mov al, [rsi]
    0x34, 0x5a, // xor al, 0x5A
    0x88, 0x07, // mov [rdi], al
    0x48, 0xff, 0xc6, // inc rsi
    0x48, 0xff, 0xc7, // inc rdi
    0xff, 0xc9, // dec ecx
    0x75, 0xf1, // jne decode_loop
    0x5d, 0x5f, 0x5e, 0x5b, // pop rbp, rdi, rsi, rbx
    0xe9, 0xc9, 0xbf, 0xff, 0xff, // jmp OEP (0x140001000)
  ]);

  const streamOff = 0x1040;
  const seedInit = 0x74b1c923;
  writeU32LE(buf, streamOff, UPX_STREAM_MAGIC);
  writeU32LE(buf, streamOff + 4, 0x53445055);
  writeU32LE(buf, streamOff + 8, inner.length);
  writeU32LE(buf, streamOff + 12, seedInit);

  let state = seedInit >>> 0;
  for (let k = 0; k < inner.length; k++) {
    if ((k & 3) === 0) {
      state ^= state << 13;
      state ^= state >>> 17;
      state ^= state << 5;
      state >>>= 0;
    }
    const mask = (state >>> ((k & 3) * 8)) & 0xff;
    buf[streamOff + 16 + k] = inner[k] ^ mask;
  }

  return buf;
}

/**
 * Worker-side large unpacked PE32+ x64 stress generator (e.g. 32 MB or 64 MB).
 * Synthesizes a valid multi-section PE32+ executable filled with realistic, structured
 * 64-byte x86-64 functions (~8.5 million - ~17 million instructions!) in < 120 ms inside
 * the Web Worker using 64 KiB block stamping so memory stays flat and UI never blocks.
 */
export function buildLargeUnpackedPeStressImage(
  sizeMb: number,
  onProgress?: (stage: string, pct: number) => void
): Uint8Array {
  const clampedMb = Math.max(4, Math.min(128, Math.floor(sizeMb)));
  const totalBytes = clampedMb * 1024 * 1024;
  const headerSize = 0x1000;
  const rdataSize = 0x10000; // 64 KiB .rdata
  const textSize = totalBytes - headerSize - rdataSize;

  onProgress?.(`Allocating ${clampedMb} MB unpacked PE32+ image in Web Worker`, 5);
  const buf = new Uint8Array(totalBytes);

  // DOS + PE32+ Header
  buf[0] = 0x4d;
  buf[1] = 0x5a;
  writeU32LE(buf, 0x3c, 0x80);

  const pe = 0x80;
  buf[pe] = 0x50;
  buf[pe + 1] = 0x45;
  writeU16LE(buf, pe + 4, 0x8664);
  writeU16LE(buf, pe + 6, 2); // .text + .rdata
  writeU16LE(buf, pe + 20, 0xf0);
  writeU16LE(buf, pe + 22, 0x0022);

  const opt = pe + 24;
  writeU16LE(buf, opt + 0, 0x20b);
  writeU32LE(buf, opt + 4, textSize);
  writeU32LE(buf, opt + 16, 0x1000); // EntryPoint RVA
  writeU32LE(buf, opt + 20, 0x1000);
  writeU64LE(buf, opt + 24, 0x40000000, 0x00000001); // 0x140000000
  writeU32LE(buf, opt + 32, 0x1000);
  writeU32LE(buf, opt + 36, 0x1000);
  writeU32LE(buf, opt + 56, totalBytes + 0x1000);
  writeU32LE(buf, opt + 60, 0x400);
  writeU32LE(buf, opt + 108, 16);

  const rdataRva = 0x1000 + textSize;
  const dd = opt + 112;
  writeU32LE(buf, dd + 8, rdataRva); // Import Directory
  writeU32LE(buf, dd + 12, 40);

  const sh = opt + 0xf0;
  writeAscii(buf, sh, '.text');
  writeU32LE(buf, sh + 8, textSize);
  writeU32LE(buf, sh + 12, 0x1000);
  writeU32LE(buf, sh + 16, textSize);
  writeU32LE(buf, sh + 20, 0x1000);
  writeU32LE(buf, sh + 36, 0x60000020);

  writeAscii(buf, sh + 40, '.rdata');
  writeU32LE(buf, sh + 48, rdataSize);
  writeU32LE(buf, sh + 52, rdataRva);
  writeU32LE(buf, sh + 56, rdataSize);
  writeU32LE(buf, sh + 60, rdataRva);
  writeU32LE(buf, sh + 76, 0x40000040);

  // Populate .rdata imports & diagnostic strings
  writeU32LE(buf, rdataRva, rdataRva + 0x40);
  writeU32LE(buf, rdataRva + 12, rdataRva + 0x80);
  writeU32LE(buf, rdataRva + 16, rdataRva + 0x60);
  writeAscii(buf, rdataRva + 0x80, 'KERNEL32.dll');
  writeU16LE(buf, rdataRva + 0xa0, 0x10);
  writeAscii(buf, rdataRva + 0xa2, 'QueryPerformanceCounter');
  writeU16LE(buf, rdataRva + 0xd0, 0x24);
  writeAscii(buf, rdataRva + 0xd2, 'VirtualProtect');
  writeU64LE(buf, rdataRva + 0x40, rdataRva + 0xa0, 0);
  writeU64LE(buf, rdataRva + 0x48, rdataRva + 0xd0, 0);
  writeU64LE(buf, rdataRva + 0x60, rdataRva + 0xa0, 0);
  writeU64LE(buf, rdataRva + 0x68, rdataRva + 0xd0, 0);

  const stringRvas: number[] = [];
  let strCursor = rdataRva + 0x120;
  for (let s = 0; s < 120 && strCursor + 96 < totalBytes; s++) {
    stringRvas.push(strCursor);
    strCursor += writeAscii(
      buf,
      strCursor,
      `[module::subsystem_${s.toString().padStart(3, '0')}] unpacked worker dispatch frame ready`
    );
  }

  // Build three 64 KiB templates (high-density 48B functions, medium 80B functions, sparse 192B functions)
  // so the 32 MB / 64 MB stress image exhibits realistic undulating subsystem density across the minimap!
  const blockSize = 65536;
  const buildTemplateWithStride = (fnStride: number): Uint8Array => {
    const tpl = new Uint8Array(blockSize);
    tpl.fill(0xcc);
    const count = Math.floor(blockSize / fnStride);
    for (let fn = 0; fn < count; fn++) {
      const base = fn * fnStride;
      const imm = (fn * 13 + 7) & 0x7f;
      const relNextFn = fn + 1 < count ? fnStride - 33 : -fnStride - 33;
      let c = base;
      c = emitBytes(tpl, c, [
        0xf3, 0x0f, 0x1e, 0xfa, // endbr64 (offset +0)
        0x55, // push rbp (+4)
        0x48, 0x89, 0xe5, // mov rbp, rsp (+5)
        0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20 (+8)
        0x48, 0x8d, 0x0d, 0x00, 0x00, 0x00, 0x00, // lea rcx, [rip + disp32] (+12..+19, patched per block to .rdata string!)
        0x48, 0x89, 0x4d, 0xf8, // mov [rbp - 0x08], rcx (+19..+23)
        0x48, 0x85, 0xc9, // test rcx, rcx (+23..+26)
        0x74, 0x19, // je +0x19 -> add rsp, 0x20 (+26..+28)
        0xe8,
        relNextFn & 0xff,
        (relNextFn >> 8) & 0xff,
        (relNextFn >> 16) & 0xff,
        (relNextFn >> 24) & 0xff, // call neighbor function (+28..+33)
        0x48, 0x83, 0xc0, imm, // add rax, imm8 (+33..+37)
        0x48, 0x89, 0x45, 0xf0, // mov [rbp - 0x10], rax (+37..+41)
        0x48, 0x31, 0xd0, // xor rax, rdx (+41..+44)
        0x48, 0x83, 0xf8, 0x20, // cmp rax, 0x20 (+44..+48)
        0x7f, 0x03, // jg +3 (+48..+50)
        0x48, 0x89, 0xd0, // mov rax, rdx (+50..+53)
        0x48, 0x83, 0xc4, 0x20, // add rsp, 0x20 (+53..+57)
        0x5d, // pop rbp (+57..+58)
        0xc3, // ret (+58..+59)
      ]);
      void c;
    }
    return tpl;
  };

  const denseTpl = buildTemplateWithStride(64);
  const mediumTpl = buildTemplateWithStride(96);
  const sparseTpl = buildTemplateWithStride(192);

  onProgress?.(`Synthesizing ${(textSize / (1024 * 1024)).toFixed(1)} MB x86-64 .text section`, 20);
  let dest = 0x1000;
  const textEnd = 0x1000 + textSize;
  let stamped = 0;
  while (dest < textEnd) {
    const chunk = Math.min(blockSize, textEnd - dest);
    const wave = stamped % 8;
    const chosenTpl =
      wave === 0 || wave === 1 || wave === 4
        ? denseTpl
        : wave === 3 || wave === 7
          ? sparseTpl
          : mediumTpl;
    const chosenStride =
      chosenTpl === denseTpl ? 64 : chosenTpl === sparseTpl ? 192 : 96;

    buf.set(chosenTpl.subarray(0, chunk), dest);

    // Patch all functions in each 64 KiB block with real RIP-relative disp32 into .rdata strings
    if (stringRvas.length > 0) {
      const patchFns = Math.floor(chunk / chosenStride);
      for (let f = 0; f < patchFns; f++) {
        const leaOff = dest + f * chosenStride + 12;
        if (leaOff + 7 <= textEnd) {
          const targetStrRva = stringRvas[(stamped * 7 + f) % stringRvas.length];
          const disp = targetStrRva - (leaOff + 7);
          writeU32LE(buf, leaOff + 3, disp >>> 0);
        }
      }
    }

    dest += chunk;
    stamped++;
  }

  return buf;
}
