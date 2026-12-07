#include "VerificationTargets.h"
#include "PeRepack.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace ds {
namespace {

constexpr uint64_t kDefaultImageBase = 0x0000000140000000ull;
constexpr uint32_t kTextRva          = 0x1000u;
constexpr uint32_t kRdataRva         = 0x2000u;
constexpr uint32_t kIdataRva         = 0x3000u;
constexpr uint32_t kSizeOfHeaders    = 0x400u;
constexpr uint32_t kTextRawOff       = 0x400u;
constexpr uint32_t kRdataRawOff      = 0x600u;
constexpr uint32_t kIdataRawOff      = 0x800u;
constexpr uint32_t kSectionRawSize   = 0x200u;
constexpr uint32_t kSizeOfImage      = 0x4000u;

template <class T>
void putLe(std::vector<uint8_t>& buf, size_t off, T val) {
    if (off + sizeof(T) > buf.size()) buf.resize(off + sizeof(T), 0);
    std::memcpy(buf.data() + off, &val, sizeof(T));
}

template <class T>
void appendLe(std::vector<uint8_t>& buf, T val) {
    const size_t pos = buf.size();
    buf.resize(pos + sizeof(T), 0);
    std::memcpy(buf.data() + pos, &val, sizeof(T));
}

struct IdataLayout {
    std::vector<uint8_t> bytes;
    uint32_t impDirRva = kIdataRva;
    uint32_t impDirSize = 40;
    uint32_t iatRva = 0;
    uint32_t iatSize = 0;
    std::vector<uint32_t> iatSlotRvas;
};

// Build a clean single-DLL (KERNEL32.dll) PE32+ .idata section with valid ILT + IAT.
IdataLayout buildKernel32Idata(const std::vector<const char*>& funcs) {
    IdataLayout id;
    const size_t n = funcs.size();
    id.impDirRva = kIdataRva;
    id.impDirSize = 40u;
    id.bytes.resize(40u, 0);

    const uint32_t iltOff = static_cast<uint32_t>(id.bytes.size());
    const uint32_t iltRva = kIdataRva + iltOff;
    id.bytes.resize(id.bytes.size() + (n + 1) * 8, 0);

    const uint32_t iatOff = static_cast<uint32_t>(id.bytes.size());
    id.iatRva = kIdataRva + iatOff;
    id.iatSize = static_cast<uint32_t>((n + 1) * 8);
    id.bytes.resize(id.bytes.size() + id.iatSize, 0);

    std::vector<uint32_t> hnRvas;
    hnRvas.reserve(n);
    for (const char* name : funcs) {
        if (id.bytes.size() & 1u) id.bytes.push_back(0);
        const uint32_t rva = kIdataRva + static_cast<uint32_t>(id.bytes.size());
        appendLe<uint16_t>(id.bytes, 0u);
        const size_t len = std::strlen(name);
        id.bytes.insert(id.bytes.end(), name, name + len);
        id.bytes.push_back(0);
        hnRvas.push_back(rva);
    }

    const uint32_t dllNameRva = kIdataRva + static_cast<uint32_t>(id.bytes.size());
    static const char kDll[] = "KERNEL32.dll";
    id.bytes.insert(id.bytes.end(), kDll, kDll + sizeof(kDll));

    putLe<uint32_t>(id.bytes, 0,  iltRva);
    putLe<uint32_t>(id.bytes, 12, dllNameRva);
    putLe<uint32_t>(id.bytes, 16, id.iatRva);

    for (size_t i = 0; i < n; ++i) {
        putLe<uint64_t>(id.bytes, iltOff + i * 8, hnRvas[i]);
        putLe<uint64_t>(id.bytes, iatOff + i * 8, hnRvas[i]);
        id.iatSlotRvas.push_back(id.iatRva + static_cast<uint32_t>(i * 8));
    }
    id.bytes.resize(kSectionRawSize, 0);
    return id;
}

std::vector<uint8_t> assembleSimplePe64(std::vector<uint8_t> text,
                                        std::vector<uint8_t> rdata,
                                        const IdataLayout& idata,
                                        uint32_t entryRva = kTextRva) {
    text.resize(kSectionRawSize, 0xCC);
    rdata.resize(kSectionRawSize, 0);

    std::vector<uint8_t> pe(kIdataRawOff + kSectionRawSize, 0);
    pe[0] = 'M'; pe[1] = 'Z';
    putLe<uint16_t>(pe, 0x02, 0x0090);
    putLe<uint16_t>(pe, 0x04, 0x0003);
    putLe<uint16_t>(pe, 0x08, 0x0004);
    putLe<uint16_t>(pe, 0x0C, 0xFFFF);
    putLe<uint16_t>(pe, 0x10, 0x00B8);
    putLe<uint16_t>(pe, 0x18, 0x0040);
    const uint32_t peOff = 0x80u;
    putLe<uint32_t>(pe, 0x3C, peOff);

    putLe<uint32_t>(pe, peOff, 0x00004550u);
    putLe<uint16_t>(pe, peOff + 4, 0x8664u);   // AMD64
    putLe<uint16_t>(pe, peOff + 6, 3u);        // 3 sections
    putLe<uint16_t>(pe, peOff + 20, 0xF0u);    // SizeOfOptionalHeader
    putLe<uint16_t>(pe, peOff + 22, 0x0023u);  // EXEC | LARGE_ADDRESS_AWARE | RELOCS_STRIPPED

    const size_t opt = peOff + 24;
    putLe<uint16_t>(pe, opt + 0,  0x020Bu);    // PE32+
    pe[opt + 2] = 14;
    putLe<uint32_t>(pe, opt + 4,  kSectionRawSize);
    putLe<uint32_t>(pe, opt + 8,  kSectionRawSize * 2);
    putLe<uint32_t>(pe, opt + 16, entryRva);
    putLe<uint32_t>(pe, opt + 20, kTextRva);
    putLe<uint64_t>(pe, opt + 24, kDefaultImageBase);
    putLe<uint32_t>(pe, opt + 32, 0x1000u);
    putLe<uint32_t>(pe, opt + 36, 0x200u);
    putLe<uint16_t>(pe, opt + 40, 6);
    putLe<uint16_t>(pe, opt + 48, 6);
    putLe<uint32_t>(pe, opt + 56, kSizeOfImage);
    putLe<uint32_t>(pe, opt + 60, kSizeOfHeaders);
    putLe<uint16_t>(pe, opt + 68, 3u);         // CUI
    putLe<uint16_t>(pe, opt + 70, 0x0100u);    // NX_COMPAT (no DYNAMIC_BASE / no GUARD_CF)
    putLe<uint64_t>(pe, opt + 72, 0x100000ull);
    putLe<uint64_t>(pe, opt + 80, 0x1000ull);
    putLe<uint64_t>(pe, opt + 88, 0x100000ull);
    putLe<uint64_t>(pe, opt + 96, 0x1000ull);
    putLe<uint32_t>(pe, opt + 108, 16u);

    const size_t dd = opt + 112;
    putLe<uint32_t>(pe, dd + 1 * 8 + 0, idata.impDirRva);
    putLe<uint32_t>(pe, dd + 1 * 8 + 4, idata.impDirSize);
    putLe<uint32_t>(pe, dd + 12 * 8 + 0, idata.iatRva);
    putLe<uint32_t>(pe, dd + 12 * 8 + 4, idata.iatSize);

    auto writeSec = [&](size_t idx, const char* name, uint32_t vaddr, uint32_t rawOff, uint32_t chars) {
        const size_t sh = opt + 0xF0 + idx * 40;
        std::memcpy(pe.data() + sh, name, std::min<size_t>(std::strlen(name), 8));
        putLe<uint32_t>(pe, sh + 8,  kSectionRawSize);
        putLe<uint32_t>(pe, sh + 12, vaddr);
        putLe<uint32_t>(pe, sh + 16, kSectionRawSize);
        putLe<uint32_t>(pe, sh + 20, rawOff);
        putLe<uint32_t>(pe, sh + 36, chars);
    };
    writeSec(0, ".text",  kTextRva,  kTextRawOff,  0x60000020u);
    writeSec(1, ".rdata", kRdataRva, kRdataRawOff, 0x40000040u);
    writeSec(2, ".idata", kIdataRva, kIdataRawOff, 0xC0000040u); // writable so Windows loader populates IAT

    std::memcpy(pe.data() + kTextRawOff,  text.data(),  kSectionRawSize);
    std::memcpy(pe.data() + kRdataRawOff, rdata.data(), kSectionRawSize);
    std::memcpy(pe.data() + kIdataRawOff, idata.bytes.data(), kSectionRawSize);
    return pe;
}

uint32_t addRdataString(std::vector<uint8_t>& rdata, const char* s) {
    const uint32_t rva = kRdataRva + static_cast<uint32_t>(rdata.size());
    const size_t n = std::strlen(s);
    rdata.insert(rdata.end(), s, s + n);
    rdata.push_back(0);
    while (rdata.size() & 3u) rdata.push_back(0);
    return rva;
}

void emitRipDisp(std::vector<uint8_t>& code, uint32_t targetRva) {
    const uint32_t nextIpRva = kTextRva + static_cast<uint32_t>(code.size()) + 4;
    const int32_t disp = static_cast<int32_t>(static_cast<int64_t>(targetRva) - static_cast<int64_t>(nextIpRva));
    appendLe<int32_t>(code, disp);
}

// Target 1: activation_demo.exe
// Imports ExitProcess + GetCommandLineA; checks license key ("DS-" prefix, len >= 8)
// against built-in "BAD-KEY" so unpatched exits 1 and NOP'ing the jz gate exits 0!
std::vector<uint8_t> buildActivationDemo() {
    const auto idata = buildKernel32Idata({ "ExitProcess", "GetCommandLineA" });
    std::vector<uint8_t> rdata;
    const uint32_t sBanner = addRdataString(rdata, "License Activation Portal v1");
    (void)sBanner;
    const uint32_t sBadKey = addRdataString(rdata, "BAD-KEY");
    const uint32_t sHint   = addRdataString(rdata, "Expected license format: DS-XXXX");
    (void)sHint;

    std::vector<uint8_t> code;
    // entry @ 0x1000
    code.insert(code.end(), { 0x48, 0x83, 0xEC, 0x28 });             // sub rsp, 0x28
    code.insert(code.end(), { 0xFF, 0x15 }); emitRipDisp(code, idata.iatSlotRvas[1]); // call [GetCommandLineA]
    code.insert(code.end(), { 0x48, 0x8D, 0x0D }); emitRipDisp(code, sBadKey);        // lea rcx, [sBadKey]
    const size_t callPatchPos = code.size() + 1;
    code.insert(code.end(), { 0xE8, 0, 0, 0, 0 });                   // call check_license_format
    code.insert(code.end(), { 0x85, 0xC0 });                         // test eax, eax
    const size_t jzDenyPos = code.size() + 1;
    code.insert(code.end(), { 0x74, 0x00 });                         // jz deny (2-byte controllable gate)
    code.insert(code.end(), { 0x31, 0xC9 });                         // xor ecx, ecx (exit 0)
    code.insert(code.end(), { 0xFF, 0x15 }); emitRipDisp(code, idata.iatSlotRvas[0]); // call [ExitProcess]
    const size_t denyOff = code.size();
    code[jzDenyPos] = static_cast<uint8_t>(denyOff - (jzDenyPos + 1));
    code.insert(code.end(), { 0xB9, 0x01, 0x00, 0x00, 0x00 });       // mov ecx, 1
    code.insert(code.end(), { 0xFF, 0x15 }); emitRipDisp(code, idata.iatSlotRvas[0]); // call [ExitProcess]
    code.insert(code.end(), { 0x48, 0x83, 0xC4, 0x28, 0xC3 });       // add rsp, 0x28; ret

    while (code.size() & 0x0Fu) code.push_back(0xCC);
    const size_t checkOff = code.size();
    putLe<int32_t>(code, callPatchPos, static_cast<int32_t>(checkOff - (callPatchPos + 4)));

    // check_license_format(rcx = key): non-null, key[0]=='D', key[1]=='S', key[2]=='-', key[7]!=0
    std::vector<size_t> failJumps;
    code.insert(code.end(), { 0x48, 0x85, 0xC9, 0x74, 0 }); failJumps.push_back(code.size() - 1); // test rcx,rcx; jz fail
    code.insert(code.end(), { 0x80, 0x39, 'D',  0x75, 0 }); failJumps.push_back(code.size() - 1); // cmp [rcx], 'D'; jne fail
    code.insert(code.end(), { 0x80, 0x79, 0x01, 'S', 0x75, 0 }); failJumps.push_back(code.size() - 1);
    code.insert(code.end(), { 0x80, 0x79, 0x02, '-', 0x75, 0 }); failJumps.push_back(code.size() - 1);
    code.insert(code.end(), { 0x80, 0x79, 0x07, 0x00, 0x74, 0 }); failJumps.push_back(code.size() - 1);
    code.insert(code.end(), { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 }); // mov eax, 1; ret
    const size_t failOff = code.size();
    for (size_t jp : failJumps) code[jp] = static_cast<uint8_t>(failOff - (jp + 1));
    code.insert(code.end(), { 0x31, 0xC0, 0xC3 });                   // xor eax, eax; ret

    return assembleSimplePe64(std::move(code), std::move(rdata), idata);
}

// Target 2: session_portal_app.exe
// Real validate_login_name(rcx: 'A' + len>=3) & validate_login_date(rdx: "2026-" + len>=10).
// Passes built-in "Alice" + "2026-01-15" and calls ExitProcess(0).
std::vector<uint8_t> buildSessionPortalApp() {
    const auto idata = buildKernel32Idata({ "ExitProcess" });
    std::vector<uint8_t> rdata;
    const uint32_t sUser   = addRdataString(rdata, "Alice");
    const uint32_t sDate   = addRdataString(rdata, "2026-01-15");
    const uint32_t sPortal = addRdataString(rdata, "Session Portal Login (username + YYYY-MM-DD date)");
    (void)sPortal;

    std::vector<uint8_t> code;
    // entry @ 0x1000
    code.insert(code.end(), { 0x48, 0x83, 0xEC, 0x28 });             // sub rsp, 0x28
    code.insert(code.end(), { 0x48, 0x8D, 0x0D }); emitRipDisp(code, sUser); // lea rcx, [sUser]
    const size_t callNamePos = code.size() + 1;
    code.insert(code.end(), { 0xE8, 0, 0, 0, 0 });                   // call validate_login_name
    code.insert(code.end(), { 0x85, 0xC0 });                         // test eax, eax
    const size_t jzDeny1 = code.size() + 1;
    code.insert(code.end(), { 0x74, 0x00 });                         // jz deny
    code.insert(code.end(), { 0x48, 0x8D, 0x15 }); emitRipDisp(code, sDate); // lea rdx, [sDate]
    const size_t callDatePos = code.size() + 1;
    code.insert(code.end(), { 0xE8, 0, 0, 0, 0 });                   // call validate_login_date
    code.insert(code.end(), { 0x85, 0xC0 });                         // test eax, eax
    const size_t jzDeny2 = code.size() + 1;
    code.insert(code.end(), { 0x74, 0x00 });                         // jz deny
    code.insert(code.end(), { 0x31, 0xC9 });                         // xor ecx, ecx
    code.insert(code.end(), { 0xFF, 0x15 }); emitRipDisp(code, idata.iatSlotRvas[0]); // call [ExitProcess]
    const size_t denyOff = code.size();
    code[jzDeny1] = static_cast<uint8_t>(denyOff - (jzDeny1 + 1));
    code[jzDeny2] = static_cast<uint8_t>(denyOff - (jzDeny2 + 1));
    code.insert(code.end(), { 0xB9, 0x01, 0x00, 0x00, 0x00 });       // mov ecx, 1
    code.insert(code.end(), { 0xFF, 0x15 }); emitRipDisp(code, idata.iatSlotRvas[0]);
    code.insert(code.end(), { 0x48, 0x83, 0xC4, 0x28, 0xC3 });

    // validate_login_name(rcx): non-null, name[0]=='A', name[1]!=0, name[2]!=0 (min length 3)
    while (code.size() & 0x0Fu) code.push_back(0xCC);
    const size_t nameOff = code.size();
    putLe<int32_t>(code, callNamePos, static_cast<int32_t>(nameOff - (callNamePos + 4)));
    {
        std::vector<size_t> fails;
        code.insert(code.end(), { 0x48, 0x85, 0xC9, 0x74, 0 }); fails.push_back(code.size() - 1);
        code.insert(code.end(), { 0x80, 0x39, 'A',  0x75, 0 }); fails.push_back(code.size() - 1);
        code.insert(code.end(), { 0x80, 0x79, 0x01, 0x00, 0x74, 0 }); fails.push_back(code.size() - 1);
        code.insert(code.end(), { 0x80, 0x79, 0x02, 0x00, 0x74, 0 }); fails.push_back(code.size() - 1);
        code.insert(code.end(), { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 });
        const size_t fOff = code.size();
        for (size_t jp : fails) code[jp] = static_cast<uint8_t>(fOff - (jp + 1));
        code.insert(code.end(), { 0x31, 0xC0, 0xC3 });
    }

    // validate_login_date(rdx): non-null, "2026-" at [0..4], byte[9]!=0 (min length 10)
    while (code.size() & 0x0Fu) code.push_back(0xCC);
    const size_t dateOff = code.size();
    putLe<int32_t>(code, callDatePos, static_cast<int32_t>(dateOff - (callDatePos + 4)));
    {
        std::vector<size_t> fails;
        code.insert(code.end(), { 0x48, 0x85, 0xD2, 0x74, 0 }); fails.push_back(code.size() - 1); // test rdx,rdx; jz fail
        code.insert(code.end(), { 0x80, 0x3A, '2',  0x75, 0 }); fails.push_back(code.size() - 1); // cmp [rdx], '2'
        code.insert(code.end(), { 0x80, 0x7A, 0x01, '0', 0x75, 0 }); fails.push_back(code.size() - 1);
        code.insert(code.end(), { 0x80, 0x7A, 0x02, '2', 0x75, 0 }); fails.push_back(code.size() - 1);
        code.insert(code.end(), { 0x80, 0x7A, 0x03, '6', 0x75, 0 }); fails.push_back(code.size() - 1);
        code.insert(code.end(), { 0x80, 0x7A, 0x04, '-', 0x75, 0 }); fails.push_back(code.size() - 1);
        code.insert(code.end(), { 0x80, 0x7A, 0x09, 0x00, 0x74, 0 }); fails.push_back(code.size() - 1);
        code.insert(code.end(), { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 });
        const size_t fOff = code.size();
        for (size_t jp : fails) code[jp] = static_cast<uint8_t>(fOff - (jp + 1));
        code.insert(code.end(), { 0x31, 0xC0, 0xC3 });
    }

    return assembleSimplePe64(std::move(code), std::move(rdata), idata);
}

// Target 4: telemetry_agent_v2.exe
// Imports IsDebuggerPresent + CheckRemoteDebuggerPresent + QueryPerformanceCounter + ExitProcess,
// executes gs:[0x60] PEB BeingDebugged check + rdtsc, references config/endpoint/registry strings.
std::vector<uint8_t> buildTelemetryAgentV2() {
    const auto idata = buildKernel32Idata({
        "ExitProcess", "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "QueryPerformanceCounter"
    });
    std::vector<uint8_t> rdata;
    const uint32_t sUrl = addRdataString(rdata, "https://telemetry.example.invalid/v2/checkin");
    const uint32_t sCfg = addRdataString(rdata, "agent_config.json");
    const uint32_t sReg = addRdataString(rdata, "Software\\DisasmStudio\\TelemetryAgent");
    (void)sUrl; (void)sCfg; (void)sReg;

    std::vector<uint8_t> code;
    code.insert(code.end(), { 0x48, 0x83, 0xEC, 0x28 });             // sub rsp, 0x28
    // mov rax, gs:[0x60] (PEB)
    code.insert(code.end(), { 0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00 });
    code.insert(code.end(), { 0x0F, 0xB6, 0x40, 0x02 });             // movzx eax, byte ptr [rax + 2] (BeingDebugged)
    code.insert(code.end(), { 0x0F, 0x31 });                         // rdtsc
    code.insert(code.end(), { 0xFF, 0x15 }); emitRipDisp(code, idata.iatSlotRvas[1]); // call [IsDebuggerPresent]
    code.insert(code.end(), { 0x31, 0xC9 });                         // xor ecx, ecx (exit 0 cleanly)
    code.insert(code.end(), { 0xFF, 0x15 }); emitRipDisp(code, idata.iatSlotRvas[0]); // call [ExitProcess]
    code.insert(code.end(), { 0x48, 0x83, 0xC4, 0x28, 0xC3 });

    return assembleSimplePe64(std::move(code), std::move(rdata), idata);
}

constexpr std::array<VerificationTargetSpec, 4> kTargets = {{
    {
        "activation_demo.exe",
        "Activation Demo (License Gate)",
        "Unpacked PE64",
        "Runnable x64 PE with a license-format predicate ('DS-' prefix, min length 8) and patchable startup gate."
    },
    {
        "session_portal_app.exe",
        "Session Portal App (Login Name + Date)",
        "Unpacked PE64",
        "Runnable x64 PE with separate Win64 login-name ('A', len>=3) and login-date ('2026-', len>=10) validators."
    },
    {
        "upx_packed_loader.exe",
        "UPX Packed Loader (Runnable UPX0/UPX1)",
        "UPX Packed PE64",
        "Runnable UPX0/UPX1-packed container wrapping session_portal_app.exe for unpack -> inspect -> patch -> repack testing."
    },
    {
        "telemetry_agent_v2.exe",
        "Telemetry Agent v2 (Anti-Debug + Config)",
        "Anti-Debug PE64",
        "Runnable x64 PE with PEB gs:[60h], RDTSC, IsDebuggerPresent probes, config file, registry, and telemetry URL cues."
    },
}};

} // namespace

std::span<const VerificationTargetSpec> GetVerificationTargets() noexcept {
    return kTargets;
}

bool BuildVerificationTargetBytes(std::string_view slug,
                                  std::vector<uint8_t>& outBytes,
                                  std::string* error) {
    outBytes.clear();
    if (slug == "activation_demo.exe") {
        outBytes = buildActivationDemo();
        return !outBytes.empty();
    }
    if (slug == "session_portal_app.exe") {
        outBytes = buildSessionPortalApp();
        return !outBytes.empty();
    }
    if (slug == "upx_packed_loader.exe") {
        const std::vector<uint8_t> inner = buildSessionPortalApp();
        PeRepackOptions opt;
        opt.mode = PeRepackSourceMode::ActivePatched;
        opt.embedContext = false;
        PeRepackResult rep = BuildRepackedUpxPe(inner, inner, opt);
        if (!rep.ok) {
            if (error) *error = rep.error;
            return false;
        }
        outBytes = std::move(rep.packedPe);
        return true;
    }
    if (slug == "telemetry_agent_v2.exe") {
        outBytes = buildTelemetryAgentV2();
        return !outBytes.empty();
    }
    if (error) *error = "Unknown verification target slug.";
    return false;
}

} // namespace ds
