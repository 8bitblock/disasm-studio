#include "../src/Core/PeRepack.h"
#include "../src/Core/VerificationTargets.h"
#include "../src/Core/BinaryFile.h"
#include "../src/Core/PackerDetect.h"
#include "../src/Core/StaticUnpack.h"
#include "../src/Core/UpxUnpack.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

using namespace ds;

namespace {

thread_local uint32_t g_repackTlsCanary = 0x5A5AA5A5u;

bool containsWarningSubstring(const std::vector<std::string>& warnings, const char* needle) {
    for (const auto& w : warnings)
        if (w.find(needle) != std::string::npos) return true;
    return false;
}

__declspec(noinline) void throwTestRuntimeError() {
    throw std::runtime_error("pdata-unwind-probe");
}

std::filesystem::path writeTempExe(const std::string& name, const std::vector<uint8_t>& bytes) {
    const std::filesystem::path p = std::filesystem::path("build/Tests") / name;
    std::filesystem::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    assert(out.good());
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    out.flush();
    assert(out.good());
    return p;
}

#ifdef _WIN32
DWORD runChildExe(const std::filesystem::path& exePath, const wchar_t* extraArgs = nullptr) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exePath.wstring() + L"\"";
    if (extraArgs && *extraArgs) {
        cmd += L" ";
        cmd += extraArgs;
    }
    BOOL ok = CreateProcessW(exePath.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    assert(ok && "CreateProcessW failed for repacked executable");
    const DWORD waitRes = WaitForSingleObject(pi.hProcess, 15000);
    assert(waitRes == WAIT_OBJECT_0 && "Repacked executable timed out");
    DWORD exitCode = 0xFFFFFFFFu;
    assert(GetExitCodeProcess(pi.hProcess, &exitCode));
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return exitCode;
}
#endif

// Minimal valid PE32 (x86) image for testing x86 repacking + POPAD; JMP detection + round-trip.
std::vector<uint8_t> buildMinimalPe32() {
    std::vector<uint8_t> pe(0x600, 0);
    auto put16 = [&](size_t off, uint16_t v) { std::memcpy(pe.data() + off, &v, 2); };
    auto put32 = [&](size_t off, uint32_t v) { std::memcpy(pe.data() + off, &v, 4); };
    pe[0] = 'M'; pe[1] = 'Z';
    put32(0x3C, 0x80);
    put32(0x80, 0x00004550u); // PE\0\0
    put16(0x84, 0x014Cu);     // i386
    put16(0x86, 1u);          // 1 section
    put16(0x94, 0xE0u);       // SizeOfOptionalHeader
    put16(0x96, 0x0103u);     // EXEC | 32BIT | RELOCS_STRIPPED
    const size_t opt = 0x98;
    put16(opt + 0, 0x010Bu);  // PE32
    put32(opt + 16, 0x1000u); // EntryPoint
    put32(opt + 20, 0x1000u); // BaseOfCode
    put32(opt + 28, 0x00400000u); // ImageBase
    put32(opt + 32, 0x1000u); // SectionAlignment
    put32(opt + 36, 0x200u);  // FileAlignment
    put16(opt + 40, 6);
    put16(opt + 48, 6);
    put32(opt + 56, 0x2000u); // SizeOfImage
    put32(opt + 60, 0x400u);  // SizeOfHeaders
    put16(opt + 68, 3);       // CUI
    put32(opt + 92, 16);
    const size_t sh = opt + 0xE0;
    std::memcpy(pe.data() + sh, ".text", 5);
    put32(sh + 8,  0x200u);
    put32(sh + 12, 0x1000u);
    put32(sh + 16, 0x200u);
    put32(sh + 20, 0x400u);
    put32(sh + 36, 0x60000020u);
    // xor eax, eax; ret
    pe[0x400] = 0x31; pe[0x401] = 0xC0; pe[0x402] = 0xC3;
    return pe;
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "--repacked-self-probe") == 0) {
        // Exercises real MSVC UCRT startup (__scrt_is_nonwritable_in_current_image),
        // ASLR relocations, static thread_local TLS, and x64 .pdata C++ unwinding!
        if (g_repackTlsCanary != 0x5A5AA5A5u) return 11;
        g_repackTlsCanary += 7u;
        if (g_repackTlsCanary != 0x5A5AA5ACu) return 12;
        bool caught = false;
        try {
            throwTestRuntimeError();
        } catch (const std::runtime_error& ex) {
            caught = std::strcmp(ex.what(), "pdata-unwind-probe") == 0;
        }
        if (!caught) return 13;
        return 42;
    }

    // 1. x64 PE32+ repack + embedded context round-trip + PackerDetect tail-jump OEP hint.
    {
        std::vector<uint8_t> portal;
        assert(BuildVerificationTargetBytes("session_portal_app.exe", portal));

        PeRepackOptions opt;
        opt.mode = PeRepackSourceMode::ActivePatched;
        opt.embedContext = true;
        opt.context.sourceName = "session_portal_app.exe";
        opt.context.sourceHash = 0x1122334455667788ull;
        opt.context.names.push_back({ 0x140001050ull, "validate_login_name" });
        opt.context.comments.push_back({ 0x140001000ull, "Entry login gate" });
        opt.context.bookmarks.push_back({ 0x140001000ull, "OEP" });
        opt.context.notes = "Analyst note carried in UPX1";

        const PeRepackResult rep = BuildRepackedUpxPe(portal, portal, opt);
        assert(rep.ok && rep.is64 && rep.roundTripVerified);
        assert(rep.originalEntryRva == 0x1000u);
        assert(rep.stubEntryRva > 0x4000u);
        assert(rep.tailJumpRva > rep.stubEntryRva);

        const auto packedPath = writeTempExe("pe_repack_portal_tmp.exe", rep.packedPe);
        BinaryFile packedBin;
        assert(packedBin.load(packedPath.string()));
        const PackerReport pk = DetectPacker(packedBin);
        assert(pk.applicable && pk.verdict == PackerVerdict::Packed);
        assert(pk.route == PackerRoute::StaticPackedPeRecovery);
        assert(!pk.oepHints.empty() && pk.oepHints.front().targetVA == 0x140001000ull);

        const UpxUnpackResult upx = UpxUnpackPe(rep.packedPe);
        assert(upx.status == UpxUnpackStatus::Ok && upx.image == portal);

        const StaticUnpackResult st = StaticUnpackPe(rep.packedPe);
        assert(st.success && st.diskImageReady && st.oepTrusted);
        assert(st.image == portal);
        assert(st.hasRecoveredContext);
        assert(st.recoveredContext.sourceName == "session_portal_app.exe");
        assert(st.recoveredContext.names.size() == 1 && st.recoveredContext.names[0].text == "validate_login_name");
        assert(st.recoveredContext.comments.size() == 1 && st.recoveredContext.comments[0].text == "Entry login gate");
        assert(st.recoveredContext.bookmarks.size() == 1 && st.recoveredContext.bookmarks[0].text == "OEP");
        assert(st.recoveredContext.notes == "Analyst note carried in UPX1");

        std::error_code ec;
        std::filesystem::remove(packedPath, ec);
    }

    // 2. x86 PE32 repack + POPAD; JMP tail-jump detection + byte-identical round-trip.
    {
        const std::vector<uint8_t> pe32 = buildMinimalPe32();
        const PeRepackResult rep = BuildRepackedUpxPe(pe32, pe32);
        assert(rep.ok && !rep.is64 && rep.roundTripVerified);

        const auto p32 = writeTempExe("pe_repack_x86_tmp.exe", rep.packedPe);
        BinaryFile bin32;
        assert(bin32.load(p32.string()));
        const PackerReport pk = DetectPacker(bin32);
        assert(pk.verdict == PackerVerdict::Packed);
        assert(pk.route == PackerRoute::StaticPackedPeRecovery);
        assert(!pk.oepHints.empty() && pk.oepHints.front().targetVA == 0x00401000ull);

        const UpxUnpackResult upx = UpxUnpackPe(rep.packedPe);
        assert(upx.status == UpxUnpackStatus::Ok && upx.image == pe32);
        std::error_code ec;
        std::filesystem::remove(p32, ec);
    }

#ifdef _WIN32
    // 3. Real Windows native execution of repacked x64 executables:
    //    - upx_packed_loader.exe (wraps session_portal_app.exe) -> exit code 0
    //    - activation_demo.exe unpatched repacked               -> exit code 1
    //    - activation_demo.exe gate-NOP patched repacked        -> exit code 0
    //    - activation_demo.exe PristineBaseline repacked        -> exit code 1
    {
        std::vector<uint8_t> upxLoader;
        assert(BuildVerificationTargetBytes("upx_packed_loader.exe", upxLoader));
        const auto loaderPath = writeTempExe("pe_repack_run_loader.exe", upxLoader);
        const DWORD loaderExit = runChildExe(loaderPath);
        assert(loaderExit == 0u && "upx_packed_loader.exe did not exit cleanly with 0");

        std::vector<uint8_t> actOrig;
        assert(BuildVerificationTargetBytes("activation_demo.exe", actOrig));
        const PeRepackResult repUnpatched = BuildRepackedUpxPe(actOrig, actOrig);
        assert(repUnpatched.ok && repUnpatched.roundTripVerified);
        const auto actUnpatchedPath = writeTempExe("pe_repack_run_act_unpatched.exe", repUnpatched.packedPe);
        assert(runChildExe(actUnpatchedPath) == 1u && "Unpatched repacked activation_demo should exit 1");

        // Locate the `test eax, eax; jz deny` (85 C0 74 XX) gate in .text raw bytes (offset 0x400..0x460) and NOP the jz.
        std::vector<uint8_t> actPatched = actOrig;
        size_t jzFileOff = 0;
        for (size_t i = 0x400; i + 4 < 0x460; ++i) {
            if (actPatched[i] == 0x85 && actPatched[i + 1] == 0xC0 && actPatched[i + 2] == 0x74) {
                jzFileOff = i + 2;
                break;
            }
        }
        assert(jzFileOff != 0);
        actPatched[jzFileOff]     = 0x90;
        actPatched[jzFileOff + 1] = 0x90;

        PeRepackOptions optPatched;
        optPatched.mode = PeRepackSourceMode::ActivePatched;
        const PeRepackResult repPatched = BuildRepackedUpxPe(actPatched, actOrig, optPatched);
        assert(repPatched.ok && repPatched.roundTripVerified && repPatched.appliedPatchByteCount == 2);
        const auto actPatchedPath = writeTempExe("pe_repack_run_act_patched.exe", repPatched.packedPe);
        assert(runChildExe(actPatchedPath) == 0u && "Gate-patched repacked activation_demo should exit 0");

        PeRepackOptions optPristine;
        optPristine.mode = PeRepackSourceMode::PristineBaseline;
        const PeRepackResult repPristine = BuildRepackedUpxPe(actPatched, actOrig, optPristine);
        assert(repPristine.ok && repPristine.roundTripVerified);
        const auto actPristinePath = writeTempExe("pe_repack_run_act_pristine.exe", repPristine.packedPe);
        assert(runChildExe(actPristinePath) == 1u && "PristineBaseline repacked activation_demo should exit 1");

        std::error_code ec;
        std::filesystem::remove(loaderPath, ec);
        std::filesystem::remove(actUnpatchedPath, ec);
        std::filesystem::remove(actPatchedPath, ec);
        std::filesystem::remove(actPristinePath, ec);
    }

    // 4. Real MSVC C++20 x64 executable (this test binary itself: UCRT, ASLR .reloc,
    //    static thread_local TLS, and .pdata C++ FH4 exception unwinding) repacked & executed!
    {
        wchar_t selfPathBuf[MAX_PATH * 4]{};
        const DWORD nChars = GetModuleFileNameW(nullptr, selfPathBuf, static_cast<DWORD>(std::size(selfPathBuf)));
        assert(nChars > 0 && nChars < std::size(selfPathBuf));
        std::ifstream selfIn(std::filesystem::path(selfPathBuf), std::ios::binary | std::ios::ate);
        assert(selfIn.good());
        const auto selfSize = static_cast<size_t>(selfIn.tellg());
        assert(selfSize > 0x1000);
        std::vector<uint8_t> selfBytes(selfSize);
        selfIn.seekg(0);
        assert(selfIn.read(reinterpret_cast<char*>(selfBytes.data()), static_cast<std::streamsize>(selfSize)).good());

        std::vector<uint8_t> selfPatched = selfBytes;
        selfPatched[0x20] ^= 0x01; // harmless DOS e_res[2] header byte diff so patch count > 0
        const PeRepackResult repSelf = BuildRepackedUpxPe(selfPatched, selfBytes);
        if (!repSelf.ok) std::cerr << "BuildRepackedUpxPe(self) error: " << repSelf.error << "\n";
        assert(repSelf.ok && repSelf.is64 && repSelf.roundTripVerified);

        std::vector<uint8_t> selfRestored;
        assert(UnpackDsUpx1Stream(repSelf.packedPe, selfRestored));
        assert(selfRestored == selfPatched);

        const auto repSelfPath = writeTempExe("pe_repack_msvc_self_tmp.exe", repSelf.packedPe);
        const DWORD selfExit = runChildExe(repSelfPath, L"--repacked-self-probe");
        if (selfExit != 42u) {
            std::cerr << "Repacked MSVC C++20 binary exited with code 0x" << std::hex << selfExit << std::dec << "\n";
        }
        assert(selfExit == 42u && "Repacked real MSVC C++20 binary (UCRT + ASLR + TLS + .pdata) must exit with 42");

        std::error_code ec;
        std::filesystem::remove(repSelfPath, ec);

        // Verify ComputePeFileCheckSum bit-for-bit against Windows imagehlp.dll!CheckSumMappedFile!
        if (HMODULE hImgHlp = ::LoadLibraryW(L"imagehlp.dll")) {
            using CheckSumMappedFileFn = void* (WINAPI*)(void*, DWORD, DWORD*, DWORD*);
            if (auto fn = reinterpret_cast<CheckSumMappedFileFn>(::GetProcAddress(hImgHlp, "CheckSumMappedFile"))) {
                DWORD hdrSum = 0, winCheckSum = 0;
                std::vector<uint8_t> probeBuf = repSelf.packedPe;
                (void)fn(probeBuf.data(), static_cast<DWORD>(probeBuf.size()), &hdrSum, &winCheckSum);
                assert(winCheckSum != 0);
                assert(repSelf.peCheckSum == winCheckSum);
                assert(ComputePeFileCheckSum(probeBuf) == winCheckSum);
            }
            ::FreeLibrary(hImgHlp);
        }

        // Verify InPlaceChecksumRepair on a .vmp0 / FORCE_INTEGRITY / broken-Authenticode PE:
        // cleans FORCE_INTEGRITY + broken cert directory, stamps valid PE CheckSum, extracts
        // mappedPatchSpans, and runs natively via CreateProcessW with exit code 0!
        std::vector<uint8_t> actOrig;
        assert(BuildVerificationTargetBytes("activation_demo.exe", actOrig));
        uint32_t actPeOff = 0;
        std::memcpy(&actPeOff, actOrig.data() + 0x3C, 4);
        const size_t actOpt = static_cast<size_t>(actPeOff) + 24;
        uint16_t dllCh = 0;
        std::memcpy(&dllCh, actOrig.data() + actOpt + 70, 2);
        dllCh |= 0x0080u; // IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY (blocks launch if unverified!)
        std::memcpy(actOrig.data() + actOpt + 70, &dllCh, 2);
        const uint32_t certOff = static_cast<uint32_t>(actOrig.size());
        const uint32_t certLen = 32u;
        actOrig.resize(actOrig.size() + certLen, 0xAB);
        std::memcpy(actOrig.data() + actOpt + 112 + 4 * 8, &certOff, 4);
        std::memcpy(actOrig.data() + actOpt + 112 + 4 * 8 + 4, &certLen, 4);

        std::vector<uint8_t> actVmpPatched = actOrig;
        // Tag last section name as .vmp0 so Auto strategy selects InPlaceChecksumRepair, and NOP the gate.
        uint16_t actNumSec = 0, actOptSz = 0;
        std::memcpy(&actNumSec, actVmpPatched.data() + actPeOff + 6, 2);
        std::memcpy(&actOptSz, actVmpPatched.data() + actPeOff + 20, 2);
        const size_t lastSh = actOpt + actOptSz + static_cast<size_t>(actNumSec - 1) * 40;
        std::memset(actVmpPatched.data() + lastSh, 0, 8);
        std::memcpy(actVmpPatched.data() + lastSh, ".vmp0", 5);
        std::memcpy(actOrig.data() + lastSh, actVmpPatched.data() + lastSh, 8);

        size_t jzOff = 0;
        for (size_t i = 0x400; i + 4 < 0x460; ++i) {
            if (actVmpPatched[i] == 0x85 && actVmpPatched[i + 1] == 0xC0 && actVmpPatched[i + 2] == 0x74) {
                jzOff = i + 2;
                break;
            }
        }
        assert(jzOff != 0);
        actVmpPatched[jzOff] = 0x90;
        actVmpPatched[jzOff + 1] = 0x90;

        const PeRepackResult vmpRep = BuildRepackedUpxPe(actVmpPatched, actOrig);
        assert(vmpRep.ok && vmpRep.strategyUsed == PeRepackStrategy::InPlaceChecksumRepair);
        assert(vmpRep.peCheckSum != 0 && vmpRep.peCheckSum == ComputePeFileCheckSum(vmpRep.packedPe));
        assert(vmpRep.mappedPatchSpans.size() == 1 && vmpRep.mappedPatchSpans[0].patchedBytes.size() == 2);
        assert(containsWarningSubstring(vmpRep.warnings, "Protector section '.vmp0'"));
        assert(containsWarningSubstring(vmpRep.warnings, "Authenticode"));

        const auto vmpFixedPath = writeTempExe("pe_repack_inplace_vmp_tmp.exe", vmpRep.packedPe);
        assert(runChildExe(vmpFixedPath) == 0u && "InPlaceChecksumRepair should clear FORCE_INTEGRITY + broken cert and exit 0");
        std::filesystem::remove(vmpFixedPath, ec);
    }
#endif

    // 5. Structured warning diagnostics & .NET CLR handling checks.
    {
        std::vector<uint8_t> portal;
        assert(BuildVerificationTargetBytes("session_portal_app.exe", portal));

        // 0-patch ActivePatched mode warns explicitly.
        const PeRepackResult zeroPatch = BuildRepackedUpxPe(portal, portal);
        assert(zeroPatch.ok && containsWarningSubstring(zeroPatch.warnings, "0 patched bytes"));

        // Nested repacking of an already-repacked UPX0/UPX1 image warns explicitly.
        const PeRepackResult doubleRepack = BuildRepackedUpxPe(zeroPatch.packedPe, {});
        assert(doubleRepack.ok && containsWarningSubstring(doubleRepack.warnings, "already a repacked UPX0/UPX1"));

        // Residual protector static dump warns explicitly about uninitialized runtime imports.
        PeRepackOptions residOpt;
        residOpt.sourceHasResidualProtector = true;
        const PeRepackResult residRep = BuildRepackedUpxPe(portal, {}, residOpt);
        assert(residRep.ok && containsWarningSubstring(residRep.warnings, "residual protector sections"));

        // Appended PE overlay is preserved at EOF with warning + 100% round-trip recovery.
        std::vector<uint8_t> withOverlay = portal;
        const char kOverlayTag[] = "DS_OVERLAY_FOOTER_V1";
        withOverlay.insert(withOverlay.end(), kOverlayTag, kOverlayTag + sizeof(kOverlayTag));
        const PeRepackResult ovRep = BuildRepackedUpxPe(withOverlay, portal);
        assert(ovRep.ok && ovRep.roundTripVerified);
        assert(containsWarningSubstring(ovRep.warnings, "appended PE overlay"));
        assert(ovRep.packedPe.size() > sizeof(kOverlayTag));
        assert(std::memcmp(ovRep.packedPe.data() + ovRep.packedPe.size() - sizeof(kOverlayTag),
                           kOverlayTag, sizeof(kOverlayTag)) == 0);

        // Managed .NET (CLR DataDirectory[14]) image: Auto mode uses InPlaceChecksumRepair cleanly,
        // while explicit UpxContainer refuses with actionable guidance!
        std::vector<uint8_t> fakeClr = buildMinimalPe32();
        const uint32_t clrRva = 0x1010u, clrSz = 0x48u;
        std::memcpy(fakeClr.data() + 0x98 + 96 + 14 * 8, &clrRva, 4);
        std::memcpy(fakeClr.data() + 0x98 + 96 + 14 * 8 + 4, &clrSz, 4);
        const PeRepackResult clrAuto = BuildRepackedUpxPe(fakeClr, {});
        assert(clrAuto.ok && clrAuto.strategyUsed == PeRepackStrategy::InPlaceChecksumRepair && clrAuto.peCheckSum != 0);

        PeRepackOptions forceUpx;
        forceUpx.strategy = PeRepackStrategy::UpxContainer;
        const PeRepackResult clrRep = BuildRepackedUpxPe(fakeClr, {}, forceUpx);
        assert(!clrRep.ok && clrRep.error.find(".NET") != std::string::npos);
    }

    std::cout << "pe_repack_test: ALL PASSED\n";
    return 0;
}
