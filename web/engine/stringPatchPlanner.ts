import type {
  ArchitectureMode,
  BinarySection,
  StringPatchEncoding,
  StringZeroFillPolicy,
} from '../types';
import { vaToFileOffset } from './binaryParser';

export interface DetectedStringSlot {
  valid: boolean;
  encoding: StringPatchEncoding;
  startVa: number;
  fileOffset: number;
  sectionName: string;
  executableSection: boolean;
  payloadBytes: number;
  totalSlotBytes: number;
  maxCharsBeforeNull: number;
  decodedPreview: string;
  escapedDraft: string;
}

export interface StringPatchPlanResult {
  ok: boolean;
  startVa: number;
  fileOffset: number;
  replacementBytes: number[];
  encodedPayloadBytes: number;
  slotCapacityBytes: number;
  overflowedSlot: boolean;
  error: string;
  warning: string;
}

function isPrintableAscii(b: number): boolean {
  return (b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d;
}

export function escapeStringForPatchDraft(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    const code = raw.charCodeAt(i);
    if (ch === '\\') out += '\\\\';
    else if (ch === '"') out += '\\"';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (code === 0) out += '\\0';
    else if (code < 0x20 || code === 0x7f) {
      out += `\\x${code.toString(16).padStart(2, '0')}`;
    } else {
      out += ch;
    }
  }
  return out;
}

export function unescapeStringPatchDraft(
  draft: string,
  interpretEscapes: boolean
): { ok: boolean; text: string; rawEscapedBytes?: number[]; error?: string } {
  if (!interpretEscapes) {
    return { ok: true, text: draft };
  }
  let out = '';
  for (let i = 0; i < draft.length; i++) {
    const ch = draft[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    if (i + 1 >= draft.length) {
      return { ok: false, text: '', error: 'Trailing backslash in string draft.' };
    }
    const next = draft[++i];
    if (next === 'n') out += '\n';
    else if (next === 'r') out += '\r';
    else if (next === 't') out += '\t';
    else if (next === '0') out += '\0';
    else if (next === '\\') out += '\\';
    else if (next === '"') out += '"';
    else if (next === "'") out += "'";
    else if (next === 'x') {
      if (i + 2 >= draft.length) {
        return { ok: false, text: '', error: 'Incomplete \\xHH hex escape sequence.' };
      }
      const hex = draft.slice(i + 1, i + 3);
      if (!/^[0-9a-fA-F]{2}$/.test(hex)) {
        return { ok: false, text: '', error: `Invalid hex escape \\x${hex}.` };
      }
      out += String.fromCharCode(parseInt(hex, 16));
      i += 2;
    } else {
      out += next;
    }
  }
  return { ok: true, text: out };
}

/**
 * Detect whether `targetVa` lies at the start or interior of a static ASCII/UTF-8 or UTF-16LE
 * string slot in `bytes`, aligning backward to the true start when needed and measuring safe capacity
 * up to the end of its NUL terminator + alignment NUL padding within the owning section.
 */
export function detectStaticStringSlot(
  bytes: Uint8Array,
  sections: BinarySection[],
  targetVa: number
): DetectedStringSlot {
  const fileOff = vaToFileOffset(sections, targetVa);
  const owningSec = sections.find(
    (s) =>
      targetVa >= s.virtualAddress &&
      targetVa < s.virtualAddress + Math.max(s.virtualSize, s.rawSize)
  );
  if (fileOff < 0 || fileOff >= bytes.length || !owningSec) {
    return {
      valid: false,
      encoding: 'utf8',
      startVa: targetVa,
      fileOffset: fileOff,
      sectionName: owningSec?.name ?? '.raw',
      executableSection: owningSec?.executable ?? false,
      payloadBytes: 0,
      totalSlotBytes: 0,
      maxCharsBeforeNull: 0,
      decodedPreview: '',
      escapedDraft: '',
    };
  }

  const secStart = Math.max(0, owningSec.rawOffset);
  const secEnd = Math.min(bytes.length, owningSec.rawOffset + owningSec.rawSize);

  // 1. Check UTF-16LE candidate first if alternating 0x00 high bytes exist
  if (
    fileOff + 3 < secEnd &&
    ((isPrintableAscii(bytes[fileOff]) && bytes[fileOff + 1] === 0 && isPrintableAscii(bytes[fileOff + 2]) && bytes[fileOff + 3] === 0) ||
      (fileOff > secStart && bytes[fileOff] === 0 && isPrintableAscii(bytes[fileOff - 1])))
  ) {
    let start = fileOff;
    if (bytes[start] === 0 && start > secStart && isPrintableAscii(bytes[start - 1])) {
      start--;
    }
    while (
      start - 2 >= secStart &&
      start - fileOff > -256 &&
      isPrintableAscii(bytes[start - 2]) &&
      bytes[start - 1] === 0
    ) {
      start -= 2;
    }

    let cur = start;
    let chars = '';
    while (cur + 1 < secEnd && cur - start < 512 && isPrintableAscii(bytes[cur]) && bytes[cur + 1] === 0) {
      chars += String.fromCharCode(bytes[cur]);
      cur += 2;
    }

    if (chars.length >= 2 && cur + 1 < secEnd && bytes[cur] === 0 && bytes[cur + 1] === 0) {
      const payloadBytes = cur - start;
      let padEnd = cur + 2; // include UTF-16LE WCHAR NUL
      while (padEnd + 1 < secEnd && padEnd - start < 512 && bytes[padEnd] === 0 && bytes[padEnd + 1] === 0) {
        padEnd += 2;
      }
      const totalSlotBytes = Math.max(payloadBytes + 2, padEnd - start);
      const startVa = owningSec.virtualAddress + (start - owningSec.rawOffset);
      return {
        valid: true,
        encoding: 'utf16le',
        startVa,
        fileOffset: start,
        sectionName: owningSec.name,
        executableSection: owningSec.executable,
        payloadBytes,
        totalSlotBytes,
        maxCharsBeforeNull: Math.max(0, Math.floor((totalSlotBytes - 2) / 2)),
        decodedPreview: chars,
        escapedDraft: escapeStringForPatchDraft(chars),
      };
    }
  }

  // 2. Narrow ASCII / UTF-8 NUL-terminated string detection (with interior backward alignment)
  if (isPrintableAscii(bytes[fileOff])) {
    let start = fileOff;
    // Only walk backward in non-executable sections or if immediately preceded by printable ASCII after a NUL
    if (!owningSec.executable) {
      while (start > secStart && fileOff - start < 256 && isPrintableAscii(bytes[start - 1])) {
        start--;
      }
    }
    let end = start;
    let alphaNum = 0;
    while (end < secEnd && end - start < 512 && isPrintableAscii(bytes[end])) {
      const c = bytes[end];
      if ((c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)) {
        alphaNum++;
      }
      end++;
    }
    const payloadBytes = end - start;
    const hasNull = end < secEnd && bytes[end] === 0;
    const minLen = owningSec.executable ? 4 : 2;
    if (payloadBytes >= minLen && (hasNull || (!owningSec.executable && alphaNum >= 2))) {
      let padEnd = hasNull ? end + 1 : end;
      // Consume trailing alignment NULs up to the next non-zero byte (without eating another string's lead byte)
      while (padEnd < secEnd && padEnd - start < 512 && bytes[padEnd] === 0) {
        padEnd++;
      }
      const totalSlotBytes = Math.max(payloadBytes + (hasNull ? 1 : 0), padEnd - start);
      let rawText = '';
      for (let k = start; k < end; k++) rawText += String.fromCharCode(bytes[k]);
      const startVa = owningSec.virtualAddress + (start - owningSec.rawOffset);
      return {
        valid: true,
        encoding: 'utf8',
        startVa,
        fileOffset: start,
        sectionName: owningSec.name,
        executableSection: owningSec.executable,
        payloadBytes,
        totalSlotBytes,
        maxCharsBeforeNull: Math.max(0, totalSlotBytes - 1),
        decodedPreview: rawText,
        escapedDraft: escapeStringForPatchDraft(rawText),
      };
    }
  }

  return {
    valid: false,
    encoding: 'utf8',
    startVa: targetVa,
    fileOffset: fileOff,
    sectionName: owningSec.name,
    executableSection: owningSec.executable,
    payloadBytes: 0,
    totalSlotBytes: Math.min(32, secEnd - fileOff),
    maxCharsBeforeNull: Math.max(0, Math.min(31, secEnd - fileOff - 1)),
    decodedPreview: '',
    escapedDraft: '',
  };
}

/**
 * Plan a safe static string/data literal patch.
 * CRITICAL: Unused trailing bytes in a string slot are NEVER padded with 0x90 (x86 NOP) —
 * they are strictly NUL-terminated and zero-filled with `0x00` (or preserve original tail bytes).
 */
export function planStringLiteralPatch(
  bytes: Uint8Array,
  sections: BinarySection[],
  options: {
    targetVa: number;
    draftText: string;
    encoding: StringPatchEncoding;
    zeroFillPolicy: StringZeroFillPolicy;
    interpretEscapes: boolean;
    allowOverflow: boolean;
  }
): StringPatchPlanResult {
  const slot = detectStaticStringSlot(bytes, sections, options.targetVa);
  const startVa = slot.valid ? slot.startVa : options.targetVa;
  const fileOffset = slot.valid ? slot.fileOffset : vaToFileOffset(sections, options.targetVa);

  if (fileOffset < 0 || fileOffset >= bytes.length) {
    return {
      ok: false,
      startVa,
      fileOffset,
      replacementBytes: [],
      encodedPayloadBytes: 0,
      slotCapacityBytes: 0,
      overflowedSlot: false,
      error: `Target VA 0x${options.targetVa.toString(16)} is not backed by raw file bytes.`,
      warning: '',
    };
  }

  const owningSec = sections.find(
    (s) => fileOffset >= s.rawOffset && fileOffset < s.rawOffset + s.rawSize
  );
  const maxSectionAvail = owningSec
    ? owningSec.rawOffset + owningSec.rawSize - fileOffset
    : bytes.length - fileOffset;

  const unescaped = unescapeStringPatchDraft(options.draftText, options.interpretEscapes);
  if (!unescaped.ok) {
    return {
      ok: false,
      startVa,
      fileOffset,
      replacementBytes: [],
      encodedPayloadBytes: 0,
      slotCapacityBytes: slot.totalSlotBytes,
      overflowedSlot: false,
      error: unescaped.error ?? 'Invalid escape sequence.',
      warning: '',
    };
  }

  const encodedPayload: number[] = [];
  if (options.encoding === 'utf16le') {
    for (let i = 0; i < unescaped.text.length; i++) {
      const code = unescaped.text.charCodeAt(i);
      encodedPayload.push(code & 0xff, (code >>> 8) & 0xff);
    }
  } else {
    // Preserve direct byte values 0x00..0xFF if produced via \xHH, otherwise UTF-8 encode
    let hasRawHighByte = false;
    for (let i = 0; i < unescaped.text.length; i++) {
      const c = unescaped.text.charCodeAt(i);
      if (c > 0x7f && c <= 0xff && options.draftText.includes('\\x')) {
        hasRawHighByte = true;
        break;
      }
    }
    if (hasRawHighByte) {
      for (let i = 0; i < unescaped.text.length; i++) {
        encodedPayload.push(unescaped.text.charCodeAt(i) & 0xff);
      }
    } else {
      const utf8 = new TextEncoder().encode(unescaped.text);
      for (let i = 0; i < utf8.length; i++) encodedPayload.push(utf8[i]);
    }
  }

  const nullSize =
    options.zeroFillPolicy === 'exact_no_null'
      ? 0
      : options.encoding === 'utf16le'
      ? 2
      : 1;
  const requiredBytes = encodedPayload.length + nullSize;
  const slotCap = slot.valid ? slot.totalSlotBytes : Math.min(maxSectionAvail, Math.max(requiredBytes, 16));

  if (requiredBytes > maxSectionAvail) {
    return {
      ok: false,
      startVa,
      fileOffset,
      replacementBytes: [],
      encodedPayloadBytes: encodedPayload.length,
      slotCapacityBytes: slotCap,
      overflowedSlot: true,
      error: `Replacement (${requiredBytes} bytes) exceeds owning section boundary (${maxSectionAvail} bytes available).`,
      warning: '',
    };
  }

  const overflowedSlot = slot.valid && requiredBytes > slot.totalSlotBytes;
  if (overflowedSlot && !options.allowOverflow) {
    const maxPayload = Math.max(0, slot.totalSlotBytes - nullSize);
    return {
      ok: false,
      startVa,
      fileOffset,
      replacementBytes: [],
      encodedPayloadBytes: encodedPayload.length,
      slotCapacityBytes: slot.totalSlotBytes,
      overflowedSlot: true,
      error: `String requires ${requiredBytes} bytes (including NUL), exceeding detected ${slot.totalSlotBytes}-byte slot (${maxPayload} max payload bytes). Shorten string or explicitly unlock slot overflow.`,
      warning: '',
    };
  }

  let outLen = requiredBytes;
  if (options.zeroFillPolicy === 'null_and_zero_fill' && slot.valid && !overflowedSlot) {
    // Zero-fill through at least the original non-NUL payload + NUL terminator so no stale tail characters survive!
    outLen = Math.max(requiredBytes, Math.min(slot.totalSlotBytes, slot.payloadBytes + nullSize));
  }

  const replacement = new Array<number>(outLen).fill(0x00);
  for (let i = 0; i < encodedPayload.length; i++) {
    replacement[i] = encodedPayload[i] & 0xff;
  }
  // Note: NUL terminator and any trailing cleared characters are strictly 0x00 (never 0x90)!
  if (options.zeroFillPolicy === 'null_preserve_tail') {
    // Only write payload + NUL terminator; leave any subsequent bytes untouched
    replacement.length = requiredBytes;
  }

  let warning = '';
  if (overflowedSlot) {
    warning = `Warning: Overwriting ${requiredBytes - slot.totalSlotBytes} byte(s) past detected string slot boundary.`;
  } else if (slot.executableSection) {
    warning = 'Target resides inside an executable section; verify these bytes are data and not live instructions.';
  }

  return {
    ok: true,
    startVa,
    fileOffset,
    replacementBytes: replacement,
    encodedPayloadBytes: encodedPayload.length,
    slotCapacityBytes: slotCap,
    overflowedSlot,
    error: '',
    warning,
  };
}

/**
 * Parse a hex patch string supporting full-byte (`??` / `?`) and nibble (`4?`, `?F`) wildcards
 * merged against `originalBytes`.
 */
export function mergeWildcardHexBytes(
  patternText: string,
  originalBytes: number[]
): { ok: boolean; bytes: number[]; error?: string } {
  const cleaned = patternText.trim();
  if (!cleaned) {
    return { ok: false, bytes: [], error: 'Enter one or more hex byte tokens (e.g. 90 90 or ?? 01).' };
  }
  const tokens = cleaned.split(/[\s,]+/).filter(Boolean);
  const out: number[] = [];

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i].replace(/^0x/i, '');
    const orig = i < originalBytes.length ? originalBytes[i] & 0xff : 0x00;

    if (tok === '?' || tok === '??') {
      if (i >= originalBytes.length) {
        return {
          ok: false,
          bytes: [],
          error: `Wildcard token "${tokens[i]}" at byte #${i + 1} exceeds available original span (${originalBytes.length} bytes).`,
        };
      }
      out.push(orig);
      continue;
    }

    if (tok.length === 2 && /^[0-9a-fA-F?]{2}$/.test(tok)) {
      if (tok.includes('?') && i >= originalBytes.length) {
        return {
          ok: false,
          bytes: [],
          error: `Nibble wildcard "${tokens[i]}" at byte #${i + 1} exceeds available original span.`,
        };
      }
      const hi = tok[0] === '?' ? (orig >>> 4) & 0x0f : parseInt(tok[0], 16);
      const lo = tok[1] === '?' ? orig & 0x0f : parseInt(tok[1], 16);
      out.push(((hi << 4) | lo) & 0xff);
      continue;
    }

    return {
      ok: false,
      bytes: [],
      error: `Invalid hex/wildcard token "${tokens[i]}". Expected two hex digits or ?/??.`,
    };
  }

  return { ok: true, bytes: out };
}

export type SemanticCodePatchPreset = 'nop' | 'ret0' | 'ret1' | 'invert_jcc' | 'force_jmp';

/**
 * Build an exact machine-code replacement for common reverse-engineering branch/return patches,
 * including safe 6-byte near Jcc (`0F 8x disp32`) -> `E9 (disp32 + 1) 90` target preservation!
 */
export function buildSemanticCodePreset(
  preset: SemanticCodePatchPreset,
  originalBytes: number[],
  _arch: ArchitectureMode = 'x64'
): { ok: boolean; bytes: number[]; summary: string; error?: string } {
  const len = Math.max(1, originalBytes.length);
  const b0 = originalBytes[0] ?? 0x90;
  const b1 = originalBytes[1] ?? 0x00;

  if (preset === 'nop') {
    return {
      ok: true,
      bytes: new Array<number>(len).fill(0x90),
      summary: `NOP out (${len} byte${len === 1 ? '' : 's'})`,
    };
  }

  if (preset === 'ret0') {
    // `31 C0 C3` = xor eax, eax; ret (3 bytes)
    const seq = [0x31, 0xc0, 0xc3];
    const padded =
      len > seq.length ? [...seq, ...new Array<number>(len - seq.length).fill(0x90)] : seq;
    return {
      ok: true,
      bytes: padded,
      summary: 'Force return 0 (xor eax, eax; ret)',
    };
  }

  if (preset === 'ret1') {
    // `B0 01 C3` (3B) if instruction slot is 3..5 bytes, or `B8 01 00 00 00 C3` (6B)
    const seq = len >= 6 || len < 3 ? [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3] : [0x31, 0xc0, 0xff, 0xc0, 0xc3].slice(0, len >= 5 ? 5 : 3);
    const cleanSeq = len >= 3 && len < 6 ? [0x6a, 0x01, 0x58, 0xc3] : [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
    const chosen = len === 3 ? [0xb0, 0x01, 0xc3] : len >= 4 && len < 6 ? cleanSeq : seq;
    const padded =
      len > chosen.length ? [...chosen, ...new Array<number>(len - chosen.length).fill(0x90)] : chosen;
    return {
      ok: true,
      bytes: padded,
      summary: 'Force return 1',
    };
  }

  if (preset === 'invert_jcc') {
    if (b0 >= 0x70 && b0 <= 0x7f && originalBytes.length >= 2) {
      return {
        ok: true,
        bytes: [b0 ^ 0x01, originalBytes[1], ...originalBytes.slice(2)],
        summary: `Invert short conditional jump (0x${b0.toString(16)} -> 0x${(b0 ^ 0x01).toString(16)})`,
      };
    }
    if (b0 === 0x0f && b1 >= 0x80 && b1 <= 0x8f && originalBytes.length >= 6) {
      return {
        ok: true,
        bytes: [0x0f, b1 ^ 0x01, ...originalBytes.slice(2, 6)],
        summary: `Invert near conditional jump (0F ${b1.toString(16)} -> 0F ${(b1 ^ 0x01).toString(16)})`,
      };
    }
    return {
      ok: false,
      bytes: [],
      summary: '',
      error: 'Selected instruction is not a short (70..7F) or near (0F 80..8F) conditional branch.',
    };
  }

  if (preset === 'force_jmp') {
    if (b0 >= 0x70 && b0 <= 0x7f && originalBytes.length >= 2) {
      return {
        ok: true,
        bytes: [0xeb, originalBytes[1], ...new Array<number>(Math.max(0, originalBytes.length - 2)).fill(0x90)],
        summary: 'Convert short Jcc into unconditional JMP rel8 (EB)',
      };
    }
    if (b0 === 0x0f && b1 >= 0x80 && b1 <= 0x8f && originalBytes.length >= 6) {
      // Near Jcc is 6 bytes (target = VA + 6 + disp32). Near JMP E9 is 5 bytes (target = VA + 5 + newDisp32).
      // Therefore newDisp32 = disp32 + 1, followed by trailing 0x90 NOP!
      const disp32 =
        (originalBytes[2] |
          (originalBytes[3] << 8) |
          (originalBytes[4] << 16) |
          (originalBytes[5] << 24)) |
        0;
      const adjusted = (disp32 + 1) | 0;
      return {
        ok: true,
        bytes: [
          0xe9,
          adjusted & 0xff,
          (adjusted >>> 8) & 0xff,
          (adjusted >>> 16) & 0xff,
          (adjusted >>> 24) & 0xff,
          0x90,
          ...new Array<number>(Math.max(0, originalBytes.length - 6)).fill(0x90),
        ],
        summary: 'Convert 6-byte near Jcc (0F 8x) into unconditional JMP rel32 + NOP (disp32 + 1)',
      };
    }
    return {
      ok: false,
      bytes: [],
      summary: '',
      error: 'Selected instruction is not a conditional jump (70..7F or 0F 80..8F).',
    };
  }

  return { ok: false, bytes: [], summary: '', error: 'Unknown preset.' };
}

const SHORT_JCC_OPCODES: Record<string, number> = {
  jo: 0x70, jno: 0x71, jb: 0x72, jc: 0x72, jnae: 0x72, jae: 0x73, jnb: 0x73, jnc: 0x73,
  je: 0x74, jz: 0x74, jne: 0x75, jnz: 0x75, jbe: 0x76, jna: 0x76, ja: 0x77, jnbe: 0x77,
  js: 0x78, jns: 0x79, jp: 0x7a, jpe: 0x7a, jnp: 0x7b, jpo: 0x7b, jl: 0x7c, jnge: 0x7c,
  jge: 0x7d, jnl: 0x7d, jle: 0x7e, jng: 0x7e, jg: 0x7f, jnle: 0x7f,
};

/**
 * Lightweight deterministic x86/x64 patch micro-assembler for semicolon/newline-separated patch statements
 * (`nop`, `ret`, `int3`, `xor eax, eax`, `mov eax, 1`, `jmp 0x140001050`, `je/jne 0x140001050`).
 */
export function assembleQuickX86Patch(
  asmSource: string,
  startVa: number,
  slotLength = 0
): { ok: boolean; bytes: number[]; error?: string } {
  const statements = asmSource
    .split(/[;\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (statements.length === 0) {
    return { ok: false, bytes: [], error: 'Enter at least one x86/x64 instruction.' };
  }

  const out: number[] = [];
  for (const stmt of statements) {
    const curVa = startVa + out.length;
    const norm = stmt.toLowerCase().replace(/\s+/g, ' ').trim();

    if (norm === 'nop') {
      out.push(0x90);
      continue;
    }
    if (norm === 'ret' || norm === 'retn') {
      out.push(0xc3);
      continue;
    }
    if (norm === 'int3' || norm === 'int 3') {
      out.push(0xcc);
      continue;
    }
    if (norm === 'xor eax, eax' || norm === 'xor eax,eax') {
      out.push(0x31, 0xc0);
      continue;
    }
    if (norm === 'xor rax, rax' || norm === 'xor rax,rax') {
      out.push(0x48, 0x31, 0xc0);
      continue;
    }

    const movEaxMatch = /^mov\s+(e?ax|rax)\s*,\s*(-?0x[0-9a-f]+|-?\d+)$/i.exec(norm);
    if (movEaxMatch) {
      const reg = movEaxMatch[1].toLowerCase();
      const val = Number(movEaxMatch[2]);
      if (!Number.isFinite(val)) {
        return { ok: false, bytes: [], error: `Invalid immediate in "${stmt}".` };
      }
      if (reg === 'al') {
        out.push(0xb0, val & 0xff);
      } else {
        const u32 = val >>> 0;
        out.push(
          0xb8,
          u32 & 0xff,
          (u32 >>> 8) & 0xff,
          (u32 >>> 16) & 0xff,
          (u32 >>> 24) & 0xff
        );
      }
      continue;
    }

    const movAlMatch = /^mov\s+al\s*,\s*(-?0x[0-9a-f]+|-?\d+)$/i.exec(norm);
    if (movAlMatch) {
      const val = Number(movAlMatch[1]);
      out.push(0xb0, val & 0xff);
      continue;
    }

    const jmpMatch = /^(jmp|call|[a-z]{2,4})\s+(0x[0-9a-f]+|\d+)$/i.exec(norm);
    if (jmpMatch) {
      const mnem = jmpMatch[1].toLowerCase();
      const targetVa = Number(jmpMatch[2]);
      if (!Number.isFinite(targetVa)) {
        return { ok: false, bytes: [], error: `Invalid target address in "${stmt}".` };
      }
      if (mnem === 'jmp') {
        const rel8 = targetVa - (curVa + 2);
        if (rel8 >= -128 && rel8 <= 127 && slotLength < 5) {
          out.push(0xeb, rel8 & 0xff);
        } else {
          const rel32 = (targetVa - (curVa + 5)) | 0;
          out.push(
            0xe9,
            rel32 & 0xff,
            (rel32 >>> 8) & 0xff,
            (rel32 >>> 16) & 0xff,
            (rel32 >>> 24) & 0xff
          );
        }
        continue;
      }
      if (mnem === 'call') {
        const rel32 = (targetVa - (curVa + 5)) | 0;
        out.push(
          0xe8,
          rel32 & 0xff,
          (rel32 >>> 8) & 0xff,
          (rel32 >>> 16) & 0xff,
          (rel32 >>> 24) & 0xff
        );
        continue;
      }
      const shortOp = SHORT_JCC_OPCODES[mnem];
      if (shortOp !== undefined) {
        const rel8 = targetVa - (curVa + 2);
        if (rel8 >= -128 && rel8 <= 127 && slotLength < 6) {
          out.push(shortOp, rel8 & 0xff);
        } else {
          const nearOp2 = 0x80 + (shortOp - 0x70);
          const rel32 = (targetVa - (curVa + 6)) | 0;
          out.push(
            0x0f,
            nearOp2,
            rel32 & 0xff,
            (rel32 >>> 8) & 0xff,
            (rel32 >>> 16) & 0xff,
            (rel32 >>> 24) & 0xff
          );
        }
        continue;
      }
    }

    return {
      ok: false,
      bytes: [],
      error: `Unsupported quick-patch statement "${stmt}". Supported: nop, ret, int3, xor eax, eax, mov eax/al, imm, jmp/call/jcc 0xADDR.`,
    };
  }

  if (slotLength > out.length) {
    // Pad remaining bytes of the replaced instruction cleanly with NOPs so instruction alignment stays intact
    while (out.length < slotLength) out.push(0x90);
  }

  return { ok: true, bytes: out };
}
