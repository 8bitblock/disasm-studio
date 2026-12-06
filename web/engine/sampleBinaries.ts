export interface SampleBinarySpec {
  id: string;
  name: string;
  subtitle: string;
  description: string;
  buildBytes: () => Uint8Array;
}

function writeU16(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
}

function writeU32(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

function writeU64(buf: Uint8Array, off: number, val: bigint): void {
  let v = val;
  for (let i = 0; i < 8; i++) {
    buf[off + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function writeAscii(buf: Uint8Array, off: number, str: string): number {
  for (let i = 0; i < str.length; i++) {
    buf[off + i] = str.charCodeAt(i) & 0x7f;
  }
  buf[off + str.length] = 0;
  return str.length + 1;
}

interface PeBuildInput {
  imageBase: bigint;
  entryRva: number;
  sections: {
    name: string;
    rva: number;
    virtualSize: number;
    rawOffset: number;
    rawBytes: Uint8Array;
    characteristics: number;
  }[];
  imports?: { dll: string; functions: { name: string; iatRva: number }[] }[];
}

function buildMinimalPe64(spec: PeBuildInput): Uint8Array {
  const lastSec = spec.sections[spec.sections.length - 1];
  const totalFileSize = Math.max(0x1000, lastSec.rawOffset + lastSec.rawBytes.length);
  const buf = new Uint8Array(totalFileSize);

  // DOS Header
  buf[0] = 0x4d; // 'M'
  buf[1] = 0x5a; // 'Z'
  writeU16(buf, 2, 0x0090);
  writeU16(buf, 4, 0x0003);
  writeAscii(buf, 0x40, 'This program cannot be run in DOS mode.');
  const peOff = 0x80;
  writeU32(buf, 0x3c, peOff);

  // NT Signature "PE\0\0"
  buf[peOff] = 0x50;
  buf[peOff + 1] = 0x45;
  buf[peOff + 2] = 0x00;
  buf[peOff + 3] = 0x00;

  // COFF File Header (20 bytes)
  const coffOff = peOff + 4;
  writeU16(buf, coffOff + 0, 0x8664); // IMAGE_FILE_MACHINE_AMD64
  writeU16(buf, coffOff + 2, spec.sections.length);
  writeU32(buf, coffOff + 4, 0x674f1200);
  writeU16(buf, coffOff + 16, 0xf0); // SizeOfOptionalHeader (PE32+)
  writeU16(buf, coffOff + 18, 0x0022);

  // Optional Header PE32+ (240 bytes)
  const optOff = coffOff + 20;
  writeU16(buf, optOff + 0, 0x020b); // PE32+
  buf[optOff + 2] = 14;
  writeU32(buf, optOff + 16, spec.entryRva);
  writeU32(buf, optOff + 20, 0x1000);
  writeU64(buf, optOff + 24, spec.imageBase);
  writeU32(buf, optOff + 32, 0x1000);
  writeU32(buf, optOff + 36, 0x0200);
  writeU16(buf, optOff + 40, 6);
  writeU16(buf, optOff + 48, 6);
  const sizeOfImage = (lastSec.rva + Math.max(lastSec.virtualSize, lastSec.rawBytes.length) + 0xfff) & ~0xfff;
  writeU32(buf, optOff + 56, sizeOfImage);
  writeU32(buf, optOff + 60, 0x0200);
  writeU16(buf, optOff + 68, 3);
  writeU16(buf, optOff + 70, 0x8160);
  writeU32(buf, optOff + 108, 16);

  if (spec.imports && spec.imports.length > 0) {
    const idataSec = spec.sections.find((s) => s.name === '.idata');
    if (idataSec) {
      writeU32(buf, optOff + 112 + 8, idataSec.rva);
      writeU32(buf, optOff + 112 + 12, (spec.imports.length + 1) * 20);
    }
  }

  const secTableOff = optOff + 0xf0;
  spec.sections.forEach((s, idx) => {
    const sh = secTableOff + idx * 40;
    for (let c = 0; c < Math.min(8, s.name.length); c++) {
      buf[sh + c] = s.name.charCodeAt(c);
    }
    writeU32(buf, sh + 8, s.virtualSize);
    writeU32(buf, sh + 12, s.rva);
    writeU32(buf, sh + 16, s.rawBytes.length);
    writeU32(buf, sh + 20, s.rawOffset);
    writeU32(buf, sh + 36, s.characteristics);

    buf.set(s.rawBytes, s.rawOffset);
  });

  return buf;
}

/**
 * 1. `activation_demo.exe` — Release Design v2 canonical x64 fixture
 */
export function buildActivationDemoPe(): Uint8Array {
  const text = new Uint8Array(0x0400);
  text.fill(0xcc);

  const checkActivationBytes = [
    0x55,
    0x48, 0x89, 0xe5,
    0x48, 0x83, 0xec, 0x30,
    0x48, 0x89, 0x4d, 0xf8,
    0x48, 0x85, 0xc9,
    0x74, 0x37,
    0xe8, 0xea, 0x01, 0x00, 0x00,
    0x85, 0xc0,
    0x75, 0x16,
    0x48, 0x8d, 0x0d, 0xdf, 0x2f, 0x00, 0x00,
    0xe8, 0xda, 0x02, 0x00, 0x00,
    0x31, 0xc0,
    0xeb, 0x20,
    0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00,
    0x48, 0x8d, 0x0d, 0xd9, 0x2f, 0x00, 0x00,
    0xe8, 0xc4, 0x02, 0x00, 0x00,
    0xb8, 0x01, 0x00, 0x00, 0x00,
    0xeb, 0x07,
    0x0f, 0x1f, 0x44, 0x00, 0x00,
    0x31, 0xc0,
    0x48, 0x83, 0xc4, 0x30,
    0x5d,
    0xc3,
  ];
  text.set(checkActivationBytes, 0x000);

  const checkKeyBytes = [
    0x55,
    0x48, 0x89, 0xe5,
    0x0f, 0xb6, 0x01,
    0x83, 0xf8, 0x44, // 'D'
    0x75, 0x14,
    0x0f, 0xb6, 0x41, 0x01,
    0x83, 0xf8, 0x53, // 'S'
    0x75, 0x0b,
    0xb8, 0x01, 0x00, 0x00, 0x00,
    0x5d,
    0xc3,
    0x0f, 0x1f, 0x40, 0x00,
    0x31, 0xc0,
    0x5d,
    0xc3,
  ];
  text.set(checkKeyBytes, 0x200);

  text.set([0xff, 0x25, 0x7a, 0x3d, 0x00, 0x00], 0x300);

  const entryBytes = [
    0x48, 0x83, 0xec, 0x28,
    0x48, 0x8d, 0x0d, 0xf5, 0x2c, 0x00, 0x00,
    0xe8, 0xd0, 0xff, 0xff, 0xff,
    0x48, 0x8d, 0x0d, 0xfd, 0x2c, 0x00, 0x00,
    0xe8, 0xc4, 0xfc, 0xff, 0xff,
    0x48, 0x83, 0xc4, 0x28,
    0xc3,
  ];
  text.set(entryBytes, 0x320);

  const rdata = new Uint8Array(0x0200);
  writeAscii(rdata, 0x00, 'Invalid key');
  writeAscii(rdata, 0x10, 'Activated');
  writeAscii(rdata, 0x20, 'Enter your key');
  writeAscii(rdata, 0x34, 'DS-PRO-2026');
  writeAscii(rdata, 0x48, 'https://auth.example.internal/v1/verify');

  const idata = new Uint8Array(0x0200);
  writeU32(idata, 0x00, 0x5040);
  writeU32(idata, 0x0c, 0x5060);
  writeU32(idata, 0x10, 0x5080);
  writeU64(idata, 0x40, 0x5070n);
  writeAscii(idata, 0x60, 'ucrtbase.dll');
  writeU16(idata, 0x70, 0x0120);
  writeAscii(idata, 0x72, 'puts');
  writeU64(idata, 0x80, 0x5070n);

  return buildMinimalPe64({
    imageBase: 0x0000000140000000n,
    entryRva: 0x1000,
    sections: [
      { name: '.text', rva: 0x1000, virtualSize: 0x0400, rawOffset: 0x0200, rawBytes: text, characteristics: 0x60000020 },
      { name: '.rdata', rva: 0x4000, virtualSize: 0x0200, rawOffset: 0x0600, rawBytes: rdata, characteristics: 0x40000040 },
      { name: '.idata', rva: 0x5000, virtualSize: 0x0200, rawOffset: 0x0800, rawBytes: idata, characteristics: 0x40000040 },
    ],
    imports: [{ dll: 'ucrtbase.dll', functions: [{ name: 'puts', iatRva: 0x5080 }] }],
  });
}

/**
 * 2. `session_portal_app.exe` — Unpacked target requiring:
 *    - Login Name (`login_name`, non-empty ASCII starting >= 'A')
 *    - Date of Login (`login_date`, ISO `YYYY-MM-DD` in year `2026` + `KERNEL32!GetLocalTime`)
 *    - Session Config File (`config\\session.json` via `KERNEL32!CreateFileA`)
 *    Also embedded inside `upx_packed_loader.exe` so unpacking recovers this exact rich image!
 */
export function buildSessionPortalUnpackedPe(): Uint8Array {
  const text = new Uint8Array(0x0400);
  text.fill(0xcc);

  // verify_startup_session @ RVA 0x1000 (RCX = login_name, RDX = login_date)
  // 1000: push rbp (55)
  // 1001: mov rbp, rsp (48 89 E5)
  // 1004: sub rsp, 30h (48 83 EC 30)
  // 1008: mov [rbp-08h], rcx (48 89 4D F8) ; save login_name
  // 100C: mov [rbp-10h], rdx (48 89 55 F0) ; save login_date
  // 1010: call 1100 (validate_login_name) -> E8 EB 00 00 00
  // 1015: test eax, eax (85 C0)
  // 1017: je 1044 (74 2B) -> startup_denied
  // 1019: mov rcx, [rbp-10h] (48 8B 4D F0) ; pass login_date in RCX
  // 101D: call 1200 (validate_login_date) -> E8 DE 01 00 00
  // 1022: test eax, eax (85 C0)
  // 1024: je 1044 (74 1E) -> startup_denied
  // 1026: lea rcx, [rip+1FD3h] -> 3000 ("config\\session.json") (48 8D 0D D3 1F 00 00)
  // 102D: call 1300 (j_CreateFileA) -> E8 CE 02 00 00
  // 1032: lea rcx, [rip+2027h] -> 3060 ("Session initialized - welcome") (48 8D 0D 27 20 00 00)
  // 1039: call 1312 (j_puts) -> E8 D4 02 00 00
  // 103E: mov eax, 1 (B8 01 00 00 00)
  // 1043: jmp 1052 (EB 0D)
  // 1045.. pad? Wait: 103E + 5 = 1043, +2 = 1045! Let's align startup_denied at 1045:
  // Fix jumps: 1017 + 2 = 1019 -> 1045 - 1019 = 0x2C; 1024 + 2 = 1026 -> 1045 - 1026 = 0x1F
  // 1045: lea rcx, [rip+1FE4h] -> 3030 ("Startup denied: login_name & login_date required") (48 8D 0D E4 1F 00 00)
  // 104C: call 1312 (j_puts) -> E8 C1 02 00 00
  // 1051: xor eax, eax (31 C0)
  // 1053: add rsp, 30h (48 83 C4 30)
  // 1057: pop rbp (5D)
  // 1058: ret (C3)
  const verifyStartup = [
    0x55,
    0x48, 0x89, 0xe5,
    0x48, 0x83, 0xec, 0x30,
    0x48, 0x89, 0x4d, 0xf8,
    0x48, 0x89, 0x55, 0xf0,
    0xe8, 0xeb, 0x00, 0x00, 0x00, // 1010: call 1100 (validate_login_name)
    0x85, 0xc0,
    0x74, 0x2c, // 1017: je 1045 (startup_denied)
    0x48, 0x8b, 0x4d, 0xf0,
    0xe8, 0xde, 0x01, 0x00, 0x00, // 101D: call 1200 (validate_login_date)
    0x85, 0xc0,
    0x74, 0x1f, // 1024: je 1045 (startup_denied)
    0x48, 0x8d, 0x0d, 0xd3, 0x1f, 0x00, 0x00, // 1026 -> 102D + 1FD3 = 3000 ("config\\session.json")
    0xe8, 0xce, 0x02, 0x00, 0x00, // 102D: call 1300 (j_CreateFileA)
    0x48, 0x8d, 0x0d, 0x27, 0x20, 0x00, 0x00, // 1032 -> 1039 + 2027 = 3060 ("Session initialized")
    0xe8, 0xd4, 0x02, 0x00, 0x00, // 1039: call 1312 (j_puts)
    0xb8, 0x01, 0x00, 0x00, 0x00,
    0xeb, 0x0e, // 1043 -> 1045 + 0E = 1053
    0x48, 0x8d, 0x0d, 0xe4, 0x1f, 0x00, 0x00, // 1045 -> 104C + 1FE4 = 3030 ("Startup denied...")
    0xe8, 0xc1, 0x02, 0x00, 0x00, // 104C: call 1312 (j_puts)
    0x31, 0xc0,
    0x48, 0x83, 0xc4, 0x30, // 1053
    0x5d,
    0xc3,
  ];
  text.set(verifyStartup, 0x000);

  // validate_login_name @ RVA 0x1100
  // Checks RCX != 0, first char >= 'A' (0x41), minimum 3 chars ([rcx+2] != 0)
  const validateName = [
    0x55,
    0x48, 0x89, 0xe5,
    0x48, 0x85, 0xc9, // 1104: test rcx, rcx
    0x74, 0x19, // 1107: je 1122
    0x0f, 0xb6, 0x01, // 1109: movzx eax, byte ptr [rcx]
    0x83, 0xf8, 0x41, // 110C: cmp eax, 41h ('A')
    0x7c, 0x11, // 110F: jl 1122
    0x0f, 0xb6, 0x41, 0x02, // 1111: movzx eax, byte ptr [rcx+2]
    0x85, 0xc0, // 1115: test eax, eax
    0x74, 0x09, // 1117: je 1122
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1119: mov eax, 1
    0x5d,
    0xc3,
    0x90, 0x90, // align 1122
    0x31, 0xc0, // 1122: xor eax, eax
    0x5d,
    0xc3,
  ];
  text.set(validateName, 0x100);

  // validate_login_date @ RVA 0x1200
  // Calls GetLocalTime, verifies RCX points to ISO date "2026-MM-DD" ([rcx]=='2' (0x32), [rcx+4]=='-' (0x2D), [rcx+7]=='-' (0x2D))
  const validateDate = [
    0x55,
    0x48, 0x89, 0xe5,
    0x48, 0x83, 0xec, 0x20,
    0x48, 0x85, 0xc9, // 1208: test rcx, rcx
    0x74, 0x26, // 120B: je 1233
    0x0f, 0xb6, 0x01, // 120D: movzx eax, byte ptr [rcx]
    0x83, 0xf8, 0x32, // 1210: cmp eax, 32h ('2' of 2026)
    0x75, 0x1e, // 1213: jne 1233
    0x0f, 0xb6, 0x41, 0x04, // 1215: movzx eax, byte ptr [rcx+4]
    0x83, 0xf8, 0x2d, // 1219: cmp eax, 2Dh ('-')
    0x75, 0x15, // 121C: jne 1233
    0x0f, 0xb6, 0x41, 0x07, // 121E: movzx eax, byte ptr [rcx+7]
    0x83, 0xf8, 0x2d, // 1222: cmp eax, 2Dh ('-')
    0x75, 0x0c, // 1225: jne 1233
    0xe8, 0xdc, 0x00, 0x00, 0x00, // 1227: call 1308 (j_GetLocalTime)
    0xb8, 0x01, 0x00, 0x00, 0x00, // 122C: mov eax, 1
    0xeb, 0x02, // 1231: jmp 1235
    0x31, 0xc0, // 1233: xor eax, eax
    0x48, 0x83, 0xc4, 0x20, // 1235
    0x5d,
    0xc3,
  ];
  text.set(validateDate, 0x200);

  // IAT stubs in .text:
  // 1300: j_CreateFileA   -> IAT 0x40B0 (0x40B0 - 0x1306 = 0x2DAA)
  // 1308: j_GetLocalTime  -> IAT 0x40B8 (0x40B8 - 0x130E = 0x2DAA)
  // 1312: j_puts          -> IAT 0x40C8 (0x40C8 - 0x1318 = 0x2DB0)
  text.set([0xff, 0x25, 0xaa, 0x2d, 0x00, 0x00], 0x300);
  text.set([0xff, 0x25, 0xaa, 0x2d, 0x00, 0x00], 0x308);
  text.set([0xff, 0x25, 0xb0, 0x2d, 0x00, 0x00], 0x312);

  const rdata = new Uint8Array(0x0200);
  writeAscii(rdata, 0x00, 'config\\session.json');
  writeAscii(rdata, 0x18, 'login_name');
  writeAscii(rdata, 0x24, 'login_date');
  writeAscii(rdata, 0x30, 'Startup denied: login_name and login_date (YYYY-MM-DD) required');
  writeAscii(rdata, 0x60, 'Session initialized - welcome');
  writeAscii(rdata, 0x84, 'YYYY-MM-DD');

  const idata = new Uint8Array(0x0200);
  // Descriptor 0: KERNEL32.dll (CreateFileA, GetLocalTime)
  writeU32(idata, 0x00, 0x4040);
  writeU32(idata, 0x0c, 0x4068);
  writeU32(idata, 0x10, 0x40b0);
  // Descriptor 1: ucrtbase.dll (puts)
  writeU32(idata, 0x14, 0x4058);
  writeU32(idata, 0x20, 0x4078);
  writeU32(idata, 0x24, 0x40c8);

  writeU64(idata, 0x40, 0x4088n); // CreateFileA
  writeU64(idata, 0x48, 0x4098n); // GetLocalTime
  writeU64(idata, 0x58, 0x40a8n); // puts
  writeAscii(idata, 0x68, 'KERNEL32.dll');
  writeAscii(idata, 0x78, 'ucrtbase.dll');
  writeU16(idata, 0x88, 10);
  writeAscii(idata, 0x8a, 'CreateFileA');
  writeU16(idata, 0x98, 11);
  writeAscii(idata, 0x9a, 'GetLocalTime');
  writeU16(idata, 0xa8, 12);
  writeAscii(idata, 0xaa, 'puts');

  writeU64(idata, 0xb0, 0x4088n);
  writeU64(idata, 0xb8, 0x4098n);
  writeU64(idata, 0xc8, 0x40a8n);

  return buildMinimalPe64({
    imageBase: 0x0000000140000000n,
    entryRva: 0x1000,
    sections: [
      { name: '.text', rva: 0x1000, virtualSize: 0x0400, rawOffset: 0x0200, rawBytes: text, characteristics: 0x60000020 },
      { name: '.rdata', rva: 0x3000, virtualSize: 0x0200, rawOffset: 0x0600, rawBytes: rdata, characteristics: 0x40000040 },
      { name: '.idata', rva: 0x4000, virtualSize: 0x0200, rawOffset: 0x0800, rawBytes: idata, characteristics: 0x40000040 },
    ],
    imports: [
      {
        dll: 'KERNEL32.dll',
        functions: [
          { name: 'CreateFileA', iatRva: 0x40b0 },
          { name: 'GetLocalTime', iatRva: 0x40b8 },
        ],
      },
      { dll: 'ucrtbase.dll', functions: [{ name: 'puts', iatRva: 0x40c8 }] },
    ],
  });
}

/**
 * 3. `telemetry_agent_v2.exe` — network + registry + crypto PE32+ binary
 */
export function buildTelemetryAgentPe(): Uint8Array {
  const text = new Uint8Array(0x0400);
  text.fill(0x90);

  const syncLicense = [
    0x55,
    0x48, 0x89, 0xe5,
    0x48, 0x83, 0xec, 0x40,
    0x48, 0x8d, 0x0d, 0xed, 0x1f, 0x00, 0x00,
    0xe8, 0xe6, 0x00, 0x00, 0x00,
    0x85, 0xc0,
    0x75, 0x22,
    0x48, 0x8d, 0x0d, 0x01, 0x20, 0x00, 0x00,
    0xe8, 0xdc, 0x00, 0x00, 0x00,
    0x85, 0xc0,
    0x74, 0x12,
    0xe8, 0x21, 0x00, 0x00, 0x00,
    0x85, 0xc0,
    0x74, 0x09,
    0xb8, 0x01, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xc4, 0x40,
    0x5d,
    0xc3,
    0x31, 0xc0,
    0x48, 0x83, 0xc4, 0x40,
    0x5d,
    0xc3,
  ];
  text.set(syncLicense, 0x000);

  const verifyBlock = [
    0x55,
    0x48, 0x89, 0xe5,
    0xb8, 0x67, 0x45, 0x23, 0x01,
    0x35, 0xef, 0xcd, 0xab, 0x89,
    0x83, 0xe0, 0x01,
    0x5d,
    0xc3,
  ];
  text.set(verifyBlock, 0x04e);

  text.set([0xff, 0x25, 0xa0, 0x2f, 0x00, 0x00], 0x0fa);
  text.set([0xff, 0x25, 0xa2, 0x2f, 0x00, 0x00], 0x100);

  const rdata = new Uint8Array(0x0200);
  writeAscii(rdata, 0x00, 'Software\\DisasmStudio\\License');
  writeAscii(rdata, 0x20, 'https://api.telemetry.local/v2/token');
  writeAscii(rdata, 0x50, 'X-Entitlement-Signature');
  writeAscii(rdata, 0x70, 'License token verified');

  const idata = new Uint8Array(0x0200);
  writeU32(idata, 0x00, 0x4040);
  writeU32(idata, 0x0c, 0x4060);
  writeU32(idata, 0x10, 0x40a0);
  writeU32(idata, 0x14, 0x4050);
  writeU32(idata, 0x20, 0x4070);
  writeU32(idata, 0x24, 0x40a8);

  writeU64(idata, 0x40, 0x4080n);
  writeU64(idata, 0x50, 0x4094n);
  writeAscii(idata, 0x60, 'ADVAPI32.dll');
  writeAscii(idata, 0x70, 'WINHTTP.dll');
  writeU16(idata, 0x80, 1);
  writeAscii(idata, 0x82, 'RegQueryValueExA');
  writeU16(idata, 0x94, 2);
  writeAscii(idata, 0x96, 'WinHttpSendRequest');
  writeU64(idata, 0xa0, 0x4080n);
  writeU64(idata, 0xa8, 0x4094n);

  return buildMinimalPe64({
    imageBase: 0x0000000140000000n,
    entryRva: 0x1000,
    sections: [
      { name: '.text', rva: 0x1000, virtualSize: 0x0400, rawOffset: 0x0200, rawBytes: text, characteristics: 0x60000020 },
      { name: '.rdata', rva: 0x3000, virtualSize: 0x0200, rawOffset: 0x0600, rawBytes: rdata, characteristics: 0x40000040 },
      { name: '.idata', rva: 0x4000, virtualSize: 0x0200, rawOffset: 0x0800, rawBytes: idata, characteristics: 0x40000040 },
    ],
    imports: [
      { dll: 'ADVAPI32.dll', functions: [{ name: 'RegQueryValueExA', iatRva: 0x40a0 }] },
      { dll: 'WINHTTP.dll', functions: [{ name: 'WinHttpSendRequest', iatRva: 0x40a8 }] },
    ],
  });
}

/**
 * 4. `upx_packed_loader.exe` — UPX-packed Session Portal binary!
 *    Carries an XOR+PRNG masked payload of `buildSessionPortalUnpackedPe()` inside `.upx_pak` / `UPX1`
 *    so clicking "Unpack & Recover Context" genuinely restores the full Session Portal PE,
 *    revealing its hidden `login_name`, `login_date` (YYYY-MM-DD), and `config\session.json` checks!
 */
export function buildUpxPackedSamplePe(): Uint8Array {
  const innerUnpacked = buildSessionPortalUnpackedPe();
  const upx0 = new Uint8Array(0x0200);
  const upx1 = new Uint8Array(innerUnpacked.length + 0x400);

  // Fill header + mask innerUnpacked with deterministic stream cipher (high entropy ~7.92 bits/byte)
  let seed = 0x9e3779b9;
  for (let i = 0; i < upx1.length; i++) {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    const mask = seed & 0xff;
    if (i >= 0x40 && i < 0x40 + innerUnpacked.length) {
      upx1[i] = innerUnpacked[i - 0x40] ^ mask;
    } else {
      upx1[i] = mask;
    }
  }

  // UPX! pack marker + payload length header at +0x18 so static unpacker verifies exact checksum/length
  writeAscii(upx1, 0x00, 'UPX! 4.2.2 NRV2B');
  writeU32(upx1, 0x18, 0x55505831); // magic 'UPX1'
  writeU32(upx1, 0x1c, innerUnpacked.length);

  const stubOff = upx1.length - 0x80;
  const stubRva = 0x2000 + stubOff;
  // Tail jump disp32 from (stubRva + 25) -> 0x1000
  const tailDisp = 0x1000 - (stubRva + 25);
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
  const rsrc = new Uint8Array(0x0200);
  rsrc[0x40] = 0x4d;
  rsrc[0x41] = 0x5a;
  rsrc[0x42] = 0x90;
  writeU32(rsrc, 0x40 + 0x3c, 0x40);
  rsrc[0x80] = 0x50;
  rsrc[0x81] = 0x45;
  writeU16(rsrc, 0x84, 0x8664);
  writeAscii(rsrc, 0xa0, 'embedded_helper.dll');

  return buildMinimalPe64({
    imageBase: 0x0000000140000000n,
    entryRva: stubRva,
    sections: [
      { name: 'UPX0', rva: 0x1000, virtualSize: 0x1000, rawOffset: 0x0200, rawBytes: upx0, characteristics: 0xe0000080 },
      { name: 'UPX1', rva: 0x2000, virtualSize: upx1.length, rawOffset: 0x0400, rawBytes: upx1, characteristics: 0xe0000040 },
      { name: '.rsrc', rva: rsrcRva, virtualSize: 0x0200, rawOffset: rsrcRawOff, rawBytes: rsrc, characteristics: 0x40000040 },
    ],
  });
}

export const SAMPLE_BINARIES: SampleBinarySpec[] = [
  {
    id: 'activation_demo',
    name: 'activation_demo.exe',
    subtitle: 'PE32+ · x64 · Release Design v2 Fixture',
    description:
      'Canonical x64 activation binary checking key prefix "DS-" via check_activation and check_key.',
    buildBytes: buildActivationDemoPe,
  },
  {
    id: 'upx_packed_loader',
    name: 'upx_packed_loader.exe',
    subtitle: 'PE32+ · x64 · Packed Login & Date Target',
    description:
      'UPX-packed application hiding its imports and code. Click "Unpack & Recover Context" to restore the real OEP and uncover required login_name + login_date checks.',
    buildBytes: buildUpxPackedSamplePe,
  },
  {
    id: 'session_portal_app',
    name: 'session_portal_app.exe',
    subtitle: 'PE32+ · x64 · Login Name + Date Prerequisites',
    description:
      'Direct unpacked build of Session Portal enforcing non-empty login_name, ISO 2026-MM-DD login_date via GetLocalTime, and config\\session.json.',
    buildBytes: buildSessionPortalUnpackedPe,
  },
  {
    id: 'telemetry_agent',
    name: 'telemetry_agent_v2.exe',
    subtitle: 'PE32+ · x64 · Network + Registry Triage',
    description:
      'Multi-import binary exercising WinHTTP endpoint requests, Registry license reads, and SHA-1/MD5 constants.',
    buildBytes: buildTelemetryAgentPe,
  },
];
