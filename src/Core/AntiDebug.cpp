#include "AntiDebug.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <limits>

namespace ds {

namespace {
constexpr uint32_t kStatusSuccess = 0x00000000u;
constexpr uint32_t kStatusInvalidHandle = 0xC0000008u;
constexpr uint32_t kStatusPortNotSet = 0xC0000353u;

uint64_t saturatingAdd(uint64_t a, uint64_t b) {
    if (b > std::numeric_limits<uint64_t>::max() - a)
        return std::numeric_limits<uint64_t>::max();
    return a + b;
}

} // namespace

bool AntiDebugPolicy::enabled() const {
    return normalizePeb || hideBeingDebugged || normalizeProcessHeap ||
           hideProcessDebugQueries || hideKernelDebuggerQuery ||
           acceptThreadHideRequests || neutralizeInvalidHandleClose ||
           maskDebugRegisters || hardwareEntryBreakpoint || preserveCodeIntegrity ||
           byteCleanNtdllDrHooks || interceptDirectSyscalls || !pinnedDirectSyscallRvas.empty() ||
           syntheticClock || rdtsc != RdtscInterception::Off;
}

AntiDebugPolicy RecommendedAntiDebugPolicy() {
    AntiDebugPolicy p;
    p.normalizePeb = true;
    p.hideBeingDebugged = true;
    p.normalizeProcessHeap = true;
    p.hideProcessDebugQueries = true;
    p.hideKernelDebuggerQuery = true;
    p.acceptThreadHideRequests = true;
    p.neutralizeInvalidHandleClose = true;
    p.maskDebugRegisters = true;
    p.hardwareEntryBreakpoint = true;
    p.preserveCodeIntegrity = true;
    p.byteCleanNtdllDrHooks = true;
    p.interceptDirectSyscalls = true;
    p.rdtsc = RdtscInterception::Off;
    return p;
}

AntiDebugPolicy ApiHookAntiDebugPolicy() {
    AntiDebugPolicy p;
    p.normalizePeb = true;
    p.hideBeingDebugged = true;
    p.normalizeProcessHeap = true;
    p.hideProcessDebugQueries = true;
    p.hideKernelDebuggerQuery = true;
    p.acceptThreadHideRequests = true;
    p.neutralizeInvalidHandleClose = true;
    p.maskDebugRegisters = true;
    p.hardwareEntryBreakpoint = true;
    p.preserveCodeIntegrity = false;
    p.byteCleanNtdllDrHooks = false;
    p.interceptDirectSyscalls = false;
    p.syntheticClock = true;
    p.rdtsc = RdtscInterception::Off;
    return p;
}

bool AntiDebugPolicy::requiresNtdllHooks() const {
    if (preserveCodeIntegrity) return false;
    return hideProcessDebugQueries || hideKernelDebuggerQuery ||
           acceptThreadHideRequests || neutralizeInvalidHandleClose ||
           maskDebugRegisters || syntheticClock;
}

bool AntiDebugPolicy::mediatesCalls() const {
    return hideProcessDebugQueries || hideKernelDebuggerQuery ||
           acceptThreadHideRequests || neutralizeInvalidHandleClose ||
           maskDebugRegisters || syntheticClock;
}

bool AntiDebugPolicy::usesDirectSyscallMediation() const {
    return byteCleanNtdllDrHooks || interceptDirectSyscalls || !pinnedDirectSyscallRvas.empty();
}

AntiDebugDecision DecideAntiDebugCall(const AntiDebugPolicy& p,
                                      AntiDebugCall call,
                                      uint32_t infoClass,
                                      size_t outputLength,
                                      bool invalidHandle,
                                      size_t pointerSize,
                                      bool sameTargetHandle,
                                      bool informationBufferPresent) {
    AntiDebugDecision d;
    pointerSize = pointerSize == 4 ? 4 : 8;
    switch (call) {
        case AntiDebugCall::NtQueryInformationProcess:
            if (!p.hideProcessDebugQueries || !sameTargetHandle || !informationBufferPresent) break;
            if (infoClass == 7 && outputLength == pointerSize) { // ProcessDebugPort
                d = { true, kStatusSuccess, AntiDebugOutput::ZeroPointer, pointerSize,
                      "ProcessDebugPort concealed" };
            } else if (infoClass == 30 && outputLength == pointerSize) { // ProcessDebugObjectHandle
                d = { true, kStatusPortNotSet, AntiDebugOutput::ZeroPointer, pointerSize,
                      "ProcessDebugObjectHandle concealed" };
            } else if (infoClass == 31 && outputLength == 4) { // ProcessDebugFlags
                d = { true, kStatusSuccess, AntiDebugOutput::OneU32, 4,
                      "ProcessDebugFlags reports no debugger" };
            }
            break;
        case AntiDebugCall::NtQuerySystemInformation:
            if (p.hideKernelDebuggerQuery && infoClass == 35 && outputLength >= 2 &&
                outputLength <= 1024 && informationBufferPresent) {
                d = { true, kStatusSuccess, AntiDebugOutput::KernelDebuggerInfo, 2,
                      "kernel debugger reported absent" };
            }
            break;
        case AntiDebugCall::NtQueryInformationThread:
            if (p.acceptThreadHideRequests && sameTargetHandle && infoClass == 17 &&
                outputLength == 1 && informationBufferPresent) {
                d = { true, kStatusSuccess, AntiDebugOutput::FalseByte, 1,
                      "ThreadHideFromDebugger reported clear" };
            }
            break;
        case AntiDebugCall::NtSetInformationThread:
            if (p.acceptThreadHideRequests && sameTargetHandle && infoClass == 17 &&
                outputLength == 0 && !informationBufferPresent) {
                d = { true, kStatusSuccess, AntiDebugOutput::None, 0,
                      "ThreadHideFromDebugger accepted without hiding events" };
            }
            break;
        case AntiDebugCall::NtClose:
            if (p.neutralizeInvalidHandleClose && invalidHandle) {
                d = { true, kStatusInvalidHandle, AntiDebugOutput::None, 0,
                      "invalid NtClose returned status without debugger exception" };
            }
            break;
        case AntiDebugCall::NtGetContextThread:
        case AntiDebugCall::NtSetContextThread:
        case AntiDebugCall::NtContinue:
            if (p.maskDebugRegisters && sameTargetHandle) {
                d = { true, kStatusSuccess, AntiDebugOutput::None, 0,
                      "thread context mediated with owned DR state hidden" };
            }
            break;
        case AntiDebugCall::NtQueryObject:
            if (p.hideProcessDebugQueries && (infoClass == 2 || infoClass == 3) &&
                informationBufferPresent && outputLength >= 104) {
                d = { true, kStatusSuccess, AntiDebugOutput::None, 0,
                      "DebugObject kernel object counts concealed" };
            }
            break;
        case AntiDebugCall::NtQueryPerformanceCounter:
        case AntiDebugCall::NtQuerySystemTime:
            if (p.syntheticClock) {
                d = { true, kStatusSuccess, AntiDebugOutput::None, 0,
                      "synthetic monotonic clock" };
            }
            break;
    }
    return d;
}

size_t AntiDebugX86StackArgumentBytes(AntiDebugCall call) {
    switch (call) {
        case AntiDebugCall::NtQueryInformationProcess:
        case AntiDebugCall::NtQueryInformationThread:
        case AntiDebugCall::NtQueryObject:
            return 20;
        case AntiDebugCall::NtQuerySystemInformation:
        case AntiDebugCall::NtSetInformationThread:
            return 16;
        case AntiDebugCall::NtGetContextThread:
        case AntiDebugCall::NtSetContextThread:
        case AntiDebugCall::NtContinue:
        case AntiDebugCall::NtQueryPerformanceCounter:
            return 8;
        case AntiDebugCall::NtClose:
        case AntiDebugCall::NtQuerySystemTime:
            return 4;
    }
    return 0;
}

uint32_t NormalizeNtGlobalFlag(uint32_t value) {
    // FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK |
    // FLG_HEAP_VALIDATE_PARAMETERS
    return value & ~uint32_t{0x70};
}

uint32_t NormalizeHeapFlags(uint32_t value) {
    // Keep all application heap policy, remove only the three debugger-induced
    // validation bits, and preserve/force HEAP_GROWABLE as ordinary process heaps do.
    constexpr uint32_t kDebugHeapBits = 0x40000060u;
    constexpr uint32_t kHeapGrowable = 0x00000002u;
    return (value & ~kDebugHeapBits) | kHeapGrowable;
}

uint32_t NormalizeHeapForceFlags(uint32_t value) {
    // ForceFlags is a policy mask, not a boolean. Preserve target-selected heap
    // behavior and remove only the debugger-induced validation bits.
    constexpr uint32_t kDebugHeapBits = 0x40000060u;
    return value & ~kDebugHeapBits;
}

bool PristinePatchSet::remember(uint64_t address,
                                const std::vector<uint8_t>& original,
                                const std::vector<uint8_t>& concealed,
                                std::string_view label) noexcept {
    constexpr size_t kPatchCap = 64;
    if (!address || original.empty() || original.size() != concealed.size()) return false;
    if (find(address) || patches_.size() >= kPatchCap) return false;
    try {
        patches_.push_back({ address, original, concealed, std::string(label) });
        return true;
    } catch (...) {
        return false;
    }
}

bool PristinePatchSet::forget(uint64_t address) noexcept {
    auto it = std::find_if(patches_.begin(), patches_.end(),
                           [address](const PristineMemoryPatch& patch) {
                               return patch.address == address;
                           });
    if (it == patches_.end()) return false;
    patches_.erase(it);
    return true;
}

const PristineMemoryPatch* PristinePatchSet::find(uint64_t address) const {
    auto it = std::find_if(patches_.begin(), patches_.end(),
                           [address](const PristineMemoryPatch& p) { return p.address == address; });
    return it == patches_.end() ? nullptr : &*it;
}

bool PristinePatchSet::shouldRestore(const PristineMemoryPatch& patch,
                                     const std::vector<uint8_t>& current) {
    // Do not overwrite a value the target legitimately changed after concealment.
    return current == patch.concealed;
}

DebugRegisterState MaskDebugRegisters(const DebugRegisterState& /*in*/) {
    return {};
}

bool CanMediateSetContext(bool targetsCurrentEventThread, uint32_t contextFlags) {
    // The low 16 bits are CONTEXT group selections on both i386 and AMD64;
    // 0x10 is CONTEXT_DEBUG_REGISTERS. Synthesizing the function return writes
    // the event thread's control/integer state, so only debug-only self updates
    // can be mediated without undoing requested non-DR groups.
    constexpr uint32_t kDebugRegistersGroup = 0x10u;
    const uint32_t groups = contextFlags & 0xFFFFu;
    return !targetsCurrentEventThread || (groups & ~kDebugRegistersGroup) == 0;
}

bool AntiDebugTrapRangeValid(uint64_t ownerImageBase, uint64_t ownerImageSize,
                             uint64_t address, size_t instructionLength) {
    if (!ownerImageBase || !ownerImageSize || !instructionLength ||
        ownerImageSize > std::numeric_limits<uint64_t>::max() - ownerImageBase)
        return false;
    const uint64_t ownerEnd = ownerImageBase + ownerImageSize;
    if (address < ownerImageBase || address >= ownerEnd ||
        instructionLength > std::numeric_limits<uint64_t>::max() - address)
        return false;
    return address + instructionLength <= ownerEnd;
}

bool AntiDebugRearmState::begin(uint32_t tid, uint64_t address,
                                uint64_t ownerImageBase) noexcept {
    constexpr size_t kPendingThreadCap = 4096;
    if (!tid || !address || find(tid) || pending_.size() >= kPendingThreadCap) return false;
    try {
        pending_.push_back({ tid, address, ownerImageBase });
        return true;
    } catch (...) {
        return false;
    }
}

const PendingAntiDebugRearm* AntiDebugRearmState::find(uint32_t tid) const noexcept {
    auto it = std::find_if(pending_.begin(), pending_.end(),
                           [tid](const PendingAntiDebugRearm& pending) {
                               return pending.tid == tid;
                           });
    return it == pending_.end() ? nullptr : &*it;
}

bool AntiDebugRearmState::hasAddress(uint64_t address) const noexcept {
    return std::any_of(pending_.begin(), pending_.end(),
                       [address](const PendingAntiDebugRearm& pending) {
                           return pending.address == address;
                       });
}

std::optional<PendingAntiDebugRearm> AntiDebugRearmState::take(uint32_t tid) noexcept {
    auto it = std::find_if(pending_.begin(), pending_.end(),
                           [tid](const PendingAntiDebugRearm& pending) {
                               return pending.tid == tid;
                           });
    if (it == pending_.end()) return std::nullopt;
    PendingAntiDebugRearm result = *it;
    pending_.erase(it);
    return result;
}

std::optional<PendingAntiDebugRearm> AntiDebugRearmState::takeOwner(
    uint64_t ownerImageBase) noexcept {
    if (!ownerImageBase) return std::nullopt;
    auto it = std::find_if(pending_.begin(), pending_.end(),
                           [ownerImageBase](const PendingAntiDebugRearm& pending) {
                               return pending.ownerImageBase == ownerImageBase;
                           });
    if (it == pending_.end()) return std::nullopt;
    PendingAntiDebugRearm result = *it;
    pending_.erase(it);
    return result;
}

std::optional<PendingAntiDebugRearm> AntiDebugRearmState::takeAny() noexcept {
    if (pending_.empty()) return std::nullopt;
    PendingAntiDebugRearm result = pending_.back();
    pending_.pop_back();
    return result;
}

bool IsExecutablePageProtect(uint32_t protect) noexcept {
    constexpr uint32_t kPageNoAccess = 0x01u;
    constexpr uint32_t kPageGuard = 0x100u;
    constexpr uint32_t kPageExecuteMask = 0xF0u; // PAGE_EXECUTE | _READ | _READWRITE | _WRITECOPY
    if (protect & (kPageNoAccess | kPageGuard)) return false;
    const uint32_t base = protect & 0xFFu;
    return (base & kPageExecuteMask) != 0 &&
           (base == 0x10u || base == 0x20u || base == 0x40u || base == 0x80u);
}

uint32_t StripExecutePageProtect(uint32_t protect) noexcept {
    constexpr uint32_t kPageNoAccess = 0x01u;
    constexpr uint32_t kPageReadOnly = 0x02u;
    constexpr uint32_t kPageReadWrite = 0x04u;
    constexpr uint32_t kPageWriteCopy = 0x08u;
    constexpr uint32_t kPageExecuteRead = 0x20u;
    constexpr uint32_t kPageExecuteReadWrite = 0x40u;
    constexpr uint32_t kPageExecuteWriteCopy = 0x80u;
    constexpr uint32_t kPageGuard = 0x100u;
    constexpr uint32_t kPreservedModifiers = 0x600u; // PAGE_NOCACHE | PAGE_WRITECOMBINE
    if (protect & (kPageNoAccess | kPageGuard)) return 0;
    const uint32_t base = protect & 0xFFu;
    uint32_t demoted = 0;
    switch (base) {
        case kPageExecuteRead:      demoted = kPageReadOnly;  break;
        case kPageExecuteReadWrite: demoted = kPageReadWrite; break;
        case kPageExecuteWriteCopy: demoted = kPageWriteCopy; break;
        default: return 0; // PAGE_EXECUTE (0x10) has no readable non-exec equivalent; skip safely
    }
    return demoted | (protect & kPreservedModifiers);
}

std::optional<uint32_t> ParseX64NtdllSyscallNumber(const uint8_t* bytes, size_t len) noexcept {
    if (!bytes || len < 10) return std::nullopt;
    // Reject software/trampoline hooks at stub entry.
    if (bytes[0] == 0xE9u || bytes[0] == 0xEBu || bytes[0] == 0xCCu ||
        (bytes[0] == 0xFFu && bytes[1] == 0x25u))
        return std::nullopt;
    const size_t scanLimit = std::min<size_t>(len, 32);
    auto hasSyscallAfter = [&](size_t start) -> bool {
        for (size_t i = start; i + 1 < scanLimit; ++i) {
            if (bytes[i] == 0x0Fu && bytes[i + 1] == 0x05u) return true;
        }
        return false;
    };
    auto readU32 = [&](size_t off) -> uint32_t {
        return uint32_t{bytes[off]} |
               (uint32_t{bytes[off + 1]} << 8) |
               (uint32_t{bytes[off + 2]} << 16) |
               (uint32_t{bytes[off + 3]} << 24);
    };
    // Canonical x64 Windows ntdll stub: 4C 8B D1 B8 <ssn:u32> ... 0F 05
    if (bytes[0] == 0x4Cu && bytes[1] == 0x8Bu && bytes[2] == 0xD1u && bytes[3] == 0xB8u) {
        const uint32_t ssn = readU32(4);
        if (ssn < 0x1000u && hasSyscallAfter(8)) return ssn;
        return std::nullopt;
    }
    // Tolerate `mov eax, imm32` before `mov r10, rcx` if both precede `syscall`.
    for (size_t i = 0; i + 5 <= std::min<size_t>(scanLimit, 12); ++i) {
        if (bytes[i] == 0xB8u) {
            const uint32_t ssn = readU32(i + 1);
            if (ssn < 0x1000u && hasSyscallAfter(i + 5)) return ssn;
            break;
        }
    }
    return std::nullopt;
}

std::optional<size_t> FindX64NtdllSyscallOffset(const uint8_t* bytes, size_t len) noexcept {
    if (!ParseX64NtdllSyscallNumber(bytes, len)) return std::nullopt;
    const size_t scanLimit = std::min<size_t>(len, 32);
    for (size_t i = 5; i + 1 < scanLimit; ++i) {
        if (bytes[i] == 0x0Fu && bytes[i + 1] == 0x05u) return i;
    }
    return std::nullopt;
}

size_t ScrubX64DebugObjectTypesBuffer(uint8_t* buffer, size_t bytesWritten, uint32_t infoClass) noexcept {
    // x64 OBJECT_TYPE_INFORMATION header is 104 bytes before inline TypeName string;
    // TypeName is UNICODE_STRING { USHORT Length; USHORT MaximumLength; pad32; PWSTR Buffer; }.
    // L"DebugObject" is 11 UTF-16LE code units (22 bytes).
    if (!buffer || bytesWritten < 104) return 0;
    static constexpr uint8_t kDebugObjectUtf16[22] = {
        'D',0, 'e',0, 'b',0, 'u',0, 'g',0, 'O',0, 'b',0, 'j',0, 'e',0, 'c',0, 't',0
    };
    auto readU16 = [&](size_t off) -> uint16_t {
        return static_cast<uint16_t>(buffer[off] | (uint16_t{buffer[off + 1]} << 8));
    };
    auto readU32 = [&](size_t off) -> uint32_t {
        return uint32_t{buffer[off]} |
               (uint32_t{buffer[off + 1]} << 8) |
               (uint32_t{buffer[off + 2]} << 16) |
               (uint32_t{buffer[off + 3]} << 24);
    };
    auto zeroEntryCounts = [&](size_t hdrOff) {
        // Zero TotalNumberOfObjects/Handles, pool/handle-table usage, and HighWaterObjects/Handles (+16..+44).
        for (size_t field : { size_t{16}, size_t{20}, size_t{24}, size_t{28},
                              size_t{32}, size_t{36}, size_t{40}, size_t{44} }) {
            if (hdrOff + field + 4 <= bytesWritten) {
                buffer[hdrOff + field + 0] = 0;
                buffer[hdrOff + field + 1] = 0;
                buffer[hdrOff + field + 2] = 0;
                buffer[hdrOff + field + 3] = 0;
            }
        }
    };
    size_t scrubbed = 0;
    if (infoClass == 2) { // ObjectTypeInformation: single OBJECT_TYPE_INFORMATION at offset 0
        const uint16_t nameBytes = readU16(0);
        if (nameBytes == sizeof(kDebugObjectUtf16) && 104 + nameBytes <= bytesWritten &&
            std::equal(std::begin(kDebugObjectUtf16), std::end(kDebugObjectUtf16), buffer + 104)) {
            zeroEntryCounts(0);
            ++scrubbed;
        }
        return scrubbed;
    }
    if (infoClass != 3 || bytesWritten < 8 + 104) return 0; // ObjectTypesInformation
    const uint32_t count = readU32(0);
    size_t off = 8; // 4-byte NumberOfTypes + 4-byte pointer alignment padding on x64
    for (uint32_t i = 0; i < count && i < 512 && off + 104 <= bytesWritten; ++i) {
        const uint16_t nameBytes = readU16(off);
        const uint16_t maxBytes = readU16(off + 2);
        if (maxBytes < nameBytes || off + 104 + maxBytes > bytesWritten) break;
        if (nameBytes == sizeof(kDebugObjectUtf16) &&
            std::equal(std::begin(kDebugObjectUtf16), std::end(kDebugObjectUtf16), buffer + off + 104)) {
            zeroEntryCounts(off);
            ++scrubbed;
        }
        const size_t alignedMax = (static_cast<size_t>(maxBytes) + 7u) & ~size_t{7u};
        if (104 + alignedMax > bytesWritten - off) break;
        off += 104 + alignedMax;
    }
    return scrubbed;
}

namespace {
bool isPlausibleTwoByte0FOpcode(uint8_t b1) noexcept {
    if (b1 >= 0x80u && b1 <= 0x8Fu) return true; // jcc rel32
    if (b1 >= 0x40u && b1 <= 0x4Fu) return true; // cmovcc
    if (b1 >= 0x90u && b1 <= 0x9Fu) return true; // setcc
    switch (b1) {
        case 0x1Fu: // multi-byte nop
        case 0xA3u: case 0xABu: case 0xB3u: case 0xBAu: case 0xBBu: // bt/bts/btr/btc
        case 0xB6u: case 0xB7u: case 0xBEu: case 0xBFu: // movzx / movsx
        case 0xAFu: // imul
            return true;
        default:
            return false;
    }
}

bool isPlausibleDirectPostOpcode(uint8_t b0, const uint8_t* tail, size_t tailLen) noexcept {
    if (b0 >= 0x50u && b0 <= 0x5Fu) return true; // push / pop r64
    if (b0 >= 0x70u && b0 <= 0x7Fu) return true; // jcc rel8
    if (b0 >= 0xB8u && b0 <= 0xBFu) return true; // mov r32/64, imm
    switch (b0) {
        case 0x01u: case 0x03u: case 0x09u: case 0x0Bu: // add / or
        case 0x21u: case 0x23u: case 0x29u: case 0x2Bu: // and / sub
        case 0x31u: case 0x33u: case 0x39u: case 0x3Bu: case 0x3Du: // xor / cmp
        case 0x63u: // movsxd
        case 0x81u: case 0x83u: case 0x84u: case 0x85u: // ALU imm / test
        case 0x89u: case 0x8Bu: case 0x8Du: // mov / lea
        case 0x90u: case 0x98u: case 0x99u: case 0x9Cu: case 0x9Du: // nop / cdqe / pushfq / popfq
        case 0xA8u: case 0xA9u: // test al/eax, imm
        case 0xC1u: case 0xC2u: case 0xC3u: case 0xC7u: case 0xC9u: // shift / ret / mov / leave
        case 0xD1u: case 0xD3u: // shift by 1 / cl
        case 0xE8u: case 0xE9u: case 0xEBu: // call / jmp
        case 0xF7u: // test / not / neg
            return true;
        case 0xFFu: {
            if (tailLen < 1) return false;
            const uint8_t reg = (tail[0] >> 3) & 7u;
            return reg == 0 || reg == 1 || reg == 2 || reg == 4 || reg == 6;
        }
        case 0x0Fu:
            return tailLen >= 1 && isPlausibleTwoByte0FOpcode(tail[0]);
        default:
            return false;
    }
}
} // namespace

bool LooksLikeDirectSyscallFollowBytes(const uint8_t* afterSyscall, size_t len) noexcept {
    if (!afterSyscall || len == 0) return false;
    const uint8_t b0 = afterSyscall[0];
    // REX prefix (0x40..0x4F) followed by a plausible 64-bit opcode.
    if (b0 >= 0x40u && b0 <= 0x4Fu) {
        if (len < 2) return false;
        const uint8_t b1 = afterSyscall[1];
        // REX + short jcc/ret/jmp/call isn't standard; allow ALU/mov/push/pop/0F/FF.
        if (b1 == 0xC2u || b1 == 0xC3u || b1 == 0xE8u || b1 == 0xE9u || b1 == 0xEBu ||
            (b1 >= 0x70u && b1 <= 0x7Fu))
            return false;
        return isPlausibleDirectPostOpcode(b1, afterSyscall + 2, len - 2);
    }
    // 16-bit operand-size prefix (0x66) for common multi-byte NOP / test / cmp / mov.
    if (b0 == 0x66u) {
        if (len < 2) return false;
        const uint8_t b1 = afterSyscall[1];
        if (b1 == 0x90u || b1 == 0x85u || b1 == 0x39u || b1 == 0x3Bu || b1 == 0x89u || b1 == 0x8Bu)
            return true;
        if (b1 == 0x0Fu && len >= 3 && afterSyscall[2] == 0x1Fu) return true;
        return false;
    }
    return isPlausibleDirectPostOpcode(b0, afterSyscall + 1, len - 1);
}

std::vector<uint64_t> FindDirectSyscallCandidates(uint64_t baseVa,
                                                  const uint8_t* bytes,
                                                  size_t len,
                                                  size_t maxCandidates) {
    std::vector<uint64_t> out;
    if (!bytes || len < 3 || !maxCandidates) return out;
    for (size_t i = 0; i + 2 < len && out.size() < maxCandidates; ++i) {
        if (bytes[i] == 0x0Fu && bytes[i + 1] == 0x05u) {
            if (LooksLikeDirectSyscallFollowBytes(bytes + i + 2, len - (i + 2))) {
                if (i <= std::numeric_limits<uint64_t>::max() - baseVa)
                    out.push_back(baseVa + i);
            }
        }
    }
    return out;
}

bool NxPageRearmState::begin(uint32_t tid, uint64_t pageBase,
                             uint64_t ownerImageBase) noexcept {
    constexpr size_t kPendingThreadCap = 4096;
    if (!tid || !pageBase || find(tid) || pending_.size() >= kPendingThreadCap) return false;
    try {
        pending_.push_back({ tid, pageBase, ownerImageBase });
        return true;
    } catch (...) {
        return false;
    }
}

const PendingNxPageRearm* NxPageRearmState::find(uint32_t tid) const noexcept {
    auto it = std::find_if(pending_.begin(), pending_.end(),
                           [tid](const PendingNxPageRearm& pending) {
                               return pending.tid == tid;
                           });
    return it == pending_.end() ? nullptr : &*it;
}

bool NxPageRearmState::hasPage(uint64_t pageBase) const noexcept {
    return std::any_of(pending_.begin(), pending_.end(),
                       [pageBase](const PendingNxPageRearm& pending) {
                           return pending.pageBase == pageBase;
                       });
}

std::optional<PendingNxPageRearm> NxPageRearmState::take(uint32_t tid) noexcept {
    auto it = std::find_if(pending_.begin(), pending_.end(),
                           [tid](const PendingNxPageRearm& pending) {
                               return pending.tid == tid;
                           });
    if (it == pending_.end()) return std::nullopt;
    PendingNxPageRearm result = *it;
    pending_.erase(it);
    return result;
}

std::optional<PendingNxPageRearm> NxPageRearmState::takeOwner(
    uint64_t ownerImageBase) noexcept {
    if (!ownerImageBase) return std::nullopt;
    auto it = std::find_if(pending_.begin(), pending_.end(),
                           [ownerImageBase](const PendingNxPageRearm& pending) {
                               return pending.ownerImageBase == ownerImageBase;
                           });
    if (it == pending_.end()) return std::nullopt;
    PendingNxPageRearm result = *it;
    pending_.erase(it);
    return result;
}

std::optional<PendingNxPageRearm> NxPageRearmState::takeAny() noexcept {
    if (pending_.empty()) return std::nullopt;
    PendingNxPageRearm result = pending_.back();
    pending_.pop_back();
    return result;
}

bool ParsePinnedDirectSyscallRvas(std::string_view text,
                                  std::vector<uint64_t>& out,
                                  std::string* error) {
    out.clear();
    if (error) error->clear();
    auto isSep = [](unsigned char c) {
        return c == ',' || c == ';' || std::isspace(c) != 0;
    };
    size_t pos = 0;
    while (pos < text.size()) {
        while (pos < text.size() && isSep(static_cast<unsigned char>(text[pos]))) ++pos;
        if (pos >= text.size()) break;
        size_t end = pos;
        while (end < text.size() && !isSep(static_cast<unsigned char>(text[end]))) ++end;
        std::string_view tok = text.substr(pos, end - pos);
        pos = end;

        // Strip optional "main+" or leading "+" prefix (case-insensitive for "main+").
        if (tok.size() >= 5) {
            bool isMainPlus =
                (tok[0] == 'm' || tok[0] == 'M') &&
                (tok[1] == 'a' || tok[1] == 'A') &&
                (tok[2] == 'i' || tok[2] == 'I') &&
                (tok[3] == 'n' || tok[3] == 'N') &&
                tok[4] == '+';
            if (isMainPlus) tok.remove_prefix(5);
        }
        if (!tok.empty() && tok[0] == '+') tok.remove_prefix(1);
        if (tok.size() >= 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X'))
            tok.remove_prefix(2);
        if (tok.empty() || tok.size() > 16) {
            if (error) *error = "invalid hex RVA token (expected e.g. 0x2FF2313)";
            out.clear();
            return false;
        }
        uint64_t val = 0;
        for (char ch : tok) {
            uint64_t digit = 0;
            if (ch >= '0' && ch <= '9') digit = static_cast<uint64_t>(ch - '0');
            else if (ch >= 'a' && ch <= 'f') digit = static_cast<uint64_t>(10 + ch - 'a');
            else if (ch >= 'A' && ch <= 'F') digit = static_cast<uint64_t>(10 + ch - 'A');
            else {
                if (error) *error = "invalid hex digit in pinned direct-syscall RVA";
                out.clear();
                return false;
            }
            val = (val << 4) | digit;
        }
        if (val == 0) {
            if (error) *error = "pinned direct-syscall RVA must be non-zero";
            out.clear();
            return false;
        }
        if (std::find(out.begin(), out.end(), val) != out.end()) continue;
        if (out.size() >= 3) {
            if (error) *error = "at most 3 pinned direct-syscall RVAs fit alongside entry BP";
            out.clear();
            return false;
        }
        out.push_back(val);
    }
    return true;
}

std::string FormatPinnedDirectSyscallRvas(const std::vector<uint64_t>& rvas) {
    std::string out;
    char buf[32]{};
    for (size_t i = 0; i < rvas.size(); ++i) {
        if (i) out += ", ";
        std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(rvas[i]));
        out += buf;
    }
    return out;
}

SyntheticClock::SyntheticClock(SyntheticClockConfig config) { reset(config); }

void SyntheticClock::reset(SyntheticClockConfig config) {
    if (!config.qpcFrequency) config.qpcFrequency = 10'000'000;
    if (!config.qpcQuantum) config.qpcQuantum = 1;
    if (!config.tscQuantum) config.tscQuantum = 1;
    config_ = config;
    elapsedQpcTicks_ = 0;
}

void SyntheticClock::advanceRunningQpcTicks(uint64_t ticks) {
    elapsedQpcTicks_ = saturatingAdd(elapsedQpcTicks_, ticks);
}

void SyntheticClock::advanceQueryQuantum() {
    elapsedQpcTicks_ = saturatingAdd(elapsedQpcTicks_, config_.qpcQuantum);
}

uint64_t SyntheticClock::nextQpc() {
    const uint64_t result = saturatingAdd(config_.qpcStart, elapsedQpcTicks_);
    advanceQueryQuantum();
    return result;
}

uint64_t SyntheticClock::nextSystemTime100ns() {
    // All time sources sample one shared virtual elapsed timeline. Thus an RDTSC
    // query advances subsequent QPC/system-time results rather than maintaining
    // three independently detectable counters.
    const uint64_t elapsed = elapsedQpcTicks_;
    uint64_t delta100ns = 0;
    if (config_.qpcFrequency) {
        const uint64_t whole = elapsed / config_.qpcFrequency;
        const uint64_t rem = elapsed % config_.qpcFrequency;
        const uint64_t wholePart = whole > std::numeric_limits<uint64_t>::max() / 10'000'000ULL
                                 ? std::numeric_limits<uint64_t>::max()
                                 : whole * 10'000'000ULL;
        const uint64_t remScaled = rem > std::numeric_limits<uint64_t>::max() / 10'000'000ULL
                                 ? std::numeric_limits<uint64_t>::max()
                                 : rem * 10'000'000ULL;
        delta100ns = saturatingAdd(wholePart, remScaled / config_.qpcFrequency);
    }
    const uint64_t result = saturatingAdd(config_.systemTimeStart100ns, delta100ns);
    advanceQueryQuantum();
    return result;
}

RdtscValue SyntheticClock::nextTsc(bool rdtscp) {
    uint64_t tscDelta = 0;
    if (elapsedQpcTicks_ &&
        config_.tscQuantum <= std::numeric_limits<uint64_t>::max() / elapsedQpcTicks_) {
        tscDelta = (elapsedQpcTicks_ * config_.tscQuantum) / config_.qpcQuantum;
    } else if (elapsedQpcTicks_) {
        // The production values stay on the exact integer path for many days.
        // Keep hostile/test configurations bounded instead of overflowing.
        const long double scaled = static_cast<long double>(elapsedQpcTicks_) *
                                   static_cast<long double>(config_.tscQuantum) /
                                   static_cast<long double>(config_.qpcQuantum);
        tscDelta = scaled >= static_cast<long double>(std::numeric_limits<uint64_t>::max())
                 ? std::numeric_limits<uint64_t>::max()
                 : static_cast<uint64_t>(scaled);
    }
    const uint64_t value = saturatingAdd(config_.tscStart, tscDelta);
    advanceQueryQuantum();
    RdtscValue out;
    out.eax = static_cast<uint32_t>(value);
    out.edx = static_cast<uint32_t>(value >> 32);
    out.ecx = rdtscp ? config_.rdtscpAux : 0;
    return out;
}

AntiDebugCapabilityReport BuildAntiDebugCapabilityReport(const AntiDebugPolicy& p) {
    AntiDebugCapabilityReport r;
    if (!p.enabled()) {
        r.userModeCoverage.push_back("concealment is off (default)");
    } else {
        if (p.hideBeingDebugged) {
            r.userModeCoverage.push_back(
                "reversible PEB.BeingDebugged concealment with wake-mediated Pause/Detach");
        }
        if (p.normalizePeb) {
            r.userModeCoverage.push_back("reversible PEB.NtGlobalFlag normalization");
            if (!p.hideBeingDebugged) {
                r.userModeCoverage.push_back(
                    "PEB.BeingDebugged remains visible to preserve Windows initial-break/Pause/Detach controls");
            }
        }
        if (p.hardwareEntryBreakpoint) {
            r.userModeCoverage.push_back(
                "byte-clean hardware execute entry breakpoint (preserves packed stub CRC)");
        }
        if (p.preserveCodeIntegrity) {
            r.userModeCoverage.push_back(
                "byte-clean protector mode (no INT3 patches in ntdll.dll or target code; preserves VMProtect/Themida memory-integrity CRCs)");
        }
        if (p.byteCleanNtdllDrHooks) {
            r.userModeCoverage.push_back(
                "byte-clean DR0-DR3 traps on ntdll syscall stubs (NtQueryInformationProcess, NtQueryObject DebugObject, NtContinue/KiUserExceptionDispatcher DR masking, NtGetContextThread)");
        }
        if (!p.pinnedDirectSyscallRvas.empty()) {
            r.userModeCoverage.push_back(
                "pinned DR0-DR3 hardware execute traps on " +
                std::to_string(p.pinnedDirectSyscallRvas.size()) +
                " main-image direct-syscall RVA(s) (0 page faults, survives VirtualProtect)");
        }
        if (p.interceptDirectSyscalls) {
            r.userModeCoverage.push_back(
                "byte-clean x64 direct-syscall (0F 05) interception via NX-only pages (zero data-read faults) + DR0-DR3 hardware promotion");
        }
        if (p.normalizeProcessHeap) r.userModeCoverage.push_back("reversible process-heap debug-flag normalization");
        if (!p.preserveCodeIntegrity &&
            (p.hideProcessDebugQueries || p.hideKernelDebuggerQuery || p.acceptThreadHideRequests ||
             p.neutralizeInvalidHandleClose))
            r.userModeCoverage.push_back("breakpoint-mediated selected ntdll anti-debug calls");
        if (p.neutralizeInvalidHandleClose)
            r.userModeCoverage.push_back("first-chance STATUS_INVALID_HANDLE concealment for NtClose / direct-syscall probes");
        if ((!p.preserveCodeIntegrity || p.usesDirectSyscallMediation()) && p.maskDebugRegisters)
            r.userModeCoverage.push_back("NtGet/SetContextThread debug-register mediation with owned DR re-arm");
        if (!p.preserveCodeIntegrity && p.syntheticClock)
            r.userModeCoverage.push_back(
                "session-seeded, target-run-time-accounted QPC/system-time virtualization");
        if (!p.preserveCodeIntegrity && p.rdtsc != RdtscInterception::Off)
            r.userModeCoverage.push_back(
                "software traps only at recursively reachable, loader-proven RDTSC/RDTSCP instruction starts");
    }

    // Be explicit: these guarantees cannot truthfully be made by a Win32 debugger
    // and are out of scope for this tool.
    r.beyondUserMode = {
        "trap every RDTSC/RDTSCP, including generated/self-modifying code, without patching target bytes",
        "virtualize KUSER_SHARED_DATA time reads or intercept dynamically generated direct syscalls on unguarded private pages",
        "eliminate the one-instruction restore/single-step/re-arm window used for ntdll pass-through calls",
        "hide kernel debug objects, debug ports, process instrumentation and debugger event side effects",
        "make debug-register state invisible to kernel-mode code and cross-process/kernel inspections",
        "provide instruction-perfect time across every core/thread and every timing source",
    };
    return r;
}

bool AddAntiDebugWarning(AntiDebugSessionStats& stats, std::string warning, size_t cap) {
    // The caller may be inspecting hostile module metadata. Keep both cardinality
    // and per-message storage bounded before the snapshot is copied to the UI.
    cap = std::min(cap, kAntiDebugWarningCap);
    constexpr size_t kMessageCap = 256;
    if (warning.size() > kMessageCap) {
        warning.resize(kMessageCap - 3);
        warning += "...";
    }
    if (std::find(stats.warnings.begin(), stats.warnings.end(), warning) != stats.warnings.end()) {
        ++stats.warningsDeduplicated;
        return false;
    }
    if (!cap || stats.warnings.size() >= cap) {
        ++stats.warningsDropped;
        return false;
    }
    stats.warnings.push_back(std::move(warning));
    return true;
}

void RecordDirectSyscallEvent(AntiDebugSessionStats& stats,
                              DirectSyscallEventSummary event,
                              size_t cap) {
    cap = std::min(cap, kDirectSyscallRecentEventCap);
    if (!cap) return;
    for (auto& existing : stats.recentDirectSyscalls) {
        if (existing.va == event.va && existing.ssn == event.ssn &&
            existing.infoClass == event.infoClass && existing.concealed == event.concealed) {
            ++existing.count;
            existing.viaDr = existing.viaDr || event.viaDr;
            if (!event.reason.empty()) existing.reason = std::move(event.reason);
            return;
        }
    }
    if (stats.recentDirectSyscalls.size() >= cap) {
        stats.recentDirectSyscalls.erase(stats.recentDirectSyscalls.begin());
    }
    if (event.count == 0) event.count = 1;
    stats.recentDirectSyscalls.push_back(std::move(event));
}

} // namespace ds
