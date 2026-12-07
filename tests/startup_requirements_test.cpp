#include "../src/Core/StartupRequirements.h"
#include "../src/Core/VerificationTargets.h"
#include "../src/Core/BinaryFile.h"
#include "../src/Core/PackerDetect.h"
#include "../src/Disasm/ZydisDisassembler.h"

#include <cassert>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

using namespace ds;

namespace {

bool loadBytesViaTemp(const std::string& fileName, const std::vector<uint8_t>& bytes, BinaryFile& out) {
    const std::filesystem::path p = std::filesystem::path("build/Tests") / fileName;
    std::filesystem::create_directories(p.parent_path());
    {
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        if (!f) return false;
        f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    const bool ok = out.load(p.string());
    std::error_code ec;
    std::filesystem::remove(p, ec);
    return ok;
}

// Build a synthetic x64 PE with the validator function shifted to an unusual RVA (0x1180)
// and custom byte constraints ('Z' at offset 0, non-null at offset 3 -> minLength == 4)
// to prove StartupRequirements never relies on hardcoded demo VAs or literals.
std::vector<uint8_t> buildShiftedRvaSyntheticPe() {
    std::vector<uint8_t> pe(0x600, 0);
    auto put16 = [&](size_t off, uint16_t v) { std::memcpy(pe.data() + off, &v, 2); };
    auto put32 = [&](size_t off, uint32_t v) { std::memcpy(pe.data() + off, &v, 4); };
    auto put64 = [&](size_t off, uint64_t v) { std::memcpy(pe.data() + off, &v, 8); };
    pe[0] = 'M'; pe[1] = 'Z';
    put32(0x3C, 0x80);
    put32(0x80, 0x00004550u);
    put16(0x84, 0x8664u);
    put16(0x86, 1u);
    put16(0x94, 0xF0u);
    put16(0x96, 0x0023u);
    const size_t opt = 0x98;
    put16(opt + 0, 0x020Bu);
    put32(opt + 16, 0x1000u);
    put32(opt + 20, 0x1000u);
    put64(opt + 24, 0x140000000ull);
    put32(opt + 32, 0x1000u);
    put32(opt + 36, 0x200u);
    put16(opt + 40, 6);
    put16(opt + 48, 6);
    put32(opt + 56, 0x2000u);
    put32(opt + 60, 0x400u);
    put16(opt + 68, 3);
    put32(opt + 108, 16);
    const size_t sh = opt + 0xF0;
    std::memcpy(pe.data() + sh, ".text", 5);
    put32(sh + 8,  0x200u);
    put32(sh + 12, 0x1000u);
    put32(sh + 16, 0x200u);
    put32(sh + 20, 0x400u);
    put32(sh + 36, 0x60000020u);

    // Entry at RVA 0x1000 (file 0x400): call 0x1180; test eax, eax; jz fail; xor eax, eax; ret; fail: mov eax, 1; ret
    std::vector<uint8_t> entry = {
        0xE8, 0x7B, 0x01, 0x00, 0x00, // call +0x17B -> 0x1005 + 0x17B = 0x1180
        0x85, 0xC0,                   // test eax, eax
        0x74, 0x03,                   // jz +3
        0x31, 0xC0, 0xC3,             // xor eax, eax; ret
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3
    };
    std::memcpy(pe.data() + 0x400, entry.data(), entry.size());

    // Validator at RVA 0x1180 (file 0x580): test rcx, rcx; jz fail; cmp byte ptr [rcx], 'Z'; jne fail; cmp byte ptr [rcx+3], 0; je fail; mov eax, 1; ret; fail: xor eax, eax; ret
    std::vector<uint8_t> val = {
        0x48, 0x85, 0xC9, 0x74, 0x11,       // test rcx, rcx; jz fail (+17)
        0x80, 0x39, 'Z',  0x75, 0x0C,       // cmp [rcx], 'Z'; jne fail (+12)
        0x80, 0x79, 0x03, 0x00, 0x74, 0x06, // cmp [rcx+3], 0; je fail (+6)
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3, // mov eax, 1; ret
        0x31, 0xC0, 0xC3                    // fail: xor eax, eax; ret
    };
    std::memcpy(pe.data() + 0x580, val.data(), val.size());
    return pe;
}

} // namespace

int main() {
    ZydisDisassembler dis64(Arch::X64);
    assert(dis64.ready());

    // 1. session_portal_app.exe: login name ('A', len>=3) + login date ("2026-", len>=10)
    {
        std::vector<uint8_t> bytes;
        assert(BuildVerificationTargetBytes("session_portal_app.exe", bytes));
        BinaryFile bin;
        assert(loadBytesViaTemp("sr_portal_tmp.exe", bytes, bin));
        const PackerReport pk = DetectPacker(bin);
        const StartupRequirementsReport rep = AnalyzeStartupRequirements(bin, &dis64, pk, bytes);
        assert(rep.applicable && !rep.packedHidden);

        const StartupRequirement* nameReq = nullptr;
        const StartupRequirement* dateReq = nullptr;
        for (const auto& r : rep.requirements) {
            if (r.kind == StartupReqKind::LoginName) nameReq = &r;
            if (r.kind == StartupReqKind::LoginDate) dateReq = &r;
        }
        assert(nameReq && nameReq->proven && nameReq->minLength >= 3);
        assert(dateReq && dateReq->proven && dateReq->minLength >= 10);
        assert(!nameReq->validExample.empty() && nameReq->validExample[0] == 'A');
        assert(dateReq->validExample.rfind("2026-", 0) == 0);

        const StartupValidationResult good = ValidateStartupCandidate(rep, { "Alice", "2026-01-15", "", "" });
        assert(good.allPassed && !good.packedBlocked);
        const StartupValidationResult badName = ValidateStartupCandidate(rep, { "Bob", "2026-01-15", "", "" });
        assert(!badName.allPassed);
        const StartupValidationResult badDate = ValidateStartupCandidate(rep, { "Alice", "2025-01-15", "", "" });
        assert(!badDate.allPassed);

        const PlainFunctionGuide guide = BuildPlainFunctionGuide(
            bin, &dis64, nameReq->checkVA, 64, "validate_login_name", false, &rep);
        assert(guide.abiConvention.find("Microsoft x64") != std::string::npos);
        assert(!guide.parameters.empty() && guide.parameters[0].find("RCX") != std::string::npos);
        assert(guide.returnContract.find("boolean") != std::string::npos);
    }

    // 2. Shifted-RVA synthetic PE proves zero hardcoded VAs or demo literals
    {
        const std::vector<uint8_t> synth = buildShiftedRvaSyntheticPe();
        BinaryFile bin;
        assert(loadBytesViaTemp("sr_shifted_tmp.exe", synth, bin));
        const PackerReport pk = DetectPacker(bin);
        const StartupRequirementsReport rep = AnalyzeStartupRequirements(bin, &dis64, pk, synth);
        assert(rep.applicable && !rep.requirements.empty());
        const auto& r = rep.requirements.front();
        assert(r.proven && r.checkVA == 0x140001180ull && r.minLength == 4);
        assert(!r.validExample.empty() && r.validExample[0] == 'Z' && r.validExample.size() >= 4);
        assert(ValidateStartupCandidate(rep, { "Zeta", "", "", "" }).allPassed);
        assert(!ValidateStartupCandidate(rep, { "Alpha", "", "", "" }).allPassed);
        assert(!ValidateStartupCandidate(rep, { "Zed", "", "", "" }).allPassed);
    }

    // 3. activation_demo.exe: pristine gate Enforced -> NOP-patched gate BypassedByPatch
    {
        std::vector<uint8_t> orig;
        assert(BuildVerificationTargetBytes("activation_demo.exe", orig));
        BinaryFile bin;
        assert(loadBytesViaTemp("sr_act_tmp.exe", orig, bin));
        const PackerReport pk = DetectPacker(bin);
        const StartupRequirementsReport repBefore = AnalyzeStartupRequirements(bin, &dis64, pk, orig);
        const StartupRequirement* licBefore = nullptr;
        for (const auto& r : repBefore.requirements)
            if (r.kind == StartupReqKind::LicenseKey) licBefore = &r;
        assert(licBefore && licBefore->proven && licBefore->hasGateVA);
        assert(licBefore->gateMode == StartupGateMode::Enforced);
        assert(ValidateStartupCandidate(repBefore, { "", "", "DS-2026-OK", "" }).allPassed);
        assert(!ValidateStartupCandidate(repBefore, { "", "", "BAD-KEY", "" }).allPassed);

        // Patch the discovered gateVA to 2-byte NOP (0x90 0x90) in-memory on BinaryFile
        const uint8_t nops[2] = { 0x90, 0x90 };
        assert(bin.writeImage(licBefore->gateVA, nops, 2) == 2);
        const StartupRequirementsReport repAfter = AnalyzeStartupRequirements(bin, &dis64, pk, orig);
        const StartupRequirement* licAfter = nullptr;
        for (const auto& r : repAfter.requirements)
            if (r.kind == StartupReqKind::LicenseKey) licAfter = &r;
        assert(licAfter && licAfter->gateMode == StartupGateMode::BypassedByPatch);
        const StartupValidationResult valAfter = ValidateStartupCandidate(repAfter, { "", "", "BAD-KEY", "" });
        assert(valAfter.allPassed);
        bool sawBypass = false;
        for (const auto& c : valAfter.checks) if (c.bypassedByPatch) sawBypass = true;
        assert(sawBypass);
    }

    // 4. upx_packed_loader.exe: packedHidden == true, in-memory static-unpack smoke test succeeds
    {
        std::vector<uint8_t> packed;
        assert(BuildVerificationTargetBytes("upx_packed_loader.exe", packed));
        BinaryFile bin;
        assert(loadBytesViaTemp("sr_upx_tmp.exe", packed, bin));
        const PackerReport pk = DetectPacker(bin);
        assert(pk.verdict == PackerVerdict::Packed);

        const StartupRequirementsReport rep = AnalyzeStartupRequirements(bin, &dis64, pk, packed);
        assert(rep.packedHidden);

        const StartupSmokeTestResult simPass = SimulateStartupGateSmokeTest(
            bin, &dis64, pk, packed, { "Alice", "2026-01-15", "", "" });
        assert(simPass.ran && simPass.usedStaticUnpack && simPass.startupAllowed);

        const StartupSmokeTestResult simFail = SimulatePackedPeBytesSmokeTest(
            packed, { "Bob", "2025-01-01", "", "" });
        assert(simFail.ran && simFail.usedStaticUnpack && !simFail.startupAllowed);
    }

    // 5. ScanPeIntegrityChecks: FORCE_INTEGRITY, WinVerifyTrust FF 15 call,
    //    "File corrupted!" LEA + guarding Jcc candidate, and .vmp0 self-CRC advisory.
    {
        auto w16 = [](std::vector<uint8_t>& v, size_t off, uint16_t val) {
            v[off] = static_cast<uint8_t>(val & 0xFFu);
            v[off + 1] = static_cast<uint8_t>((val >> 8) & 0xFFu);
        };
        auto w32 = [](std::vector<uint8_t>& v, size_t off, uint32_t val) {
            v[off] = static_cast<uint8_t>(val & 0xFFu);
            v[off + 1] = static_cast<uint8_t>((val >> 8) & 0xFFu);
            v[off + 2] = static_cast<uint8_t>((val >> 16) & 0xFFu);
            v[off + 3] = static_cast<uint8_t>((val >> 24) & 0xFFu);
        };
        auto w64 = [&](std::vector<uint8_t>& v, size_t off, uint64_t val) {
            w32(v, off, static_cast<uint32_t>(val & 0xFFFFFFFFu));
            w32(v, off + 4, static_cast<uint32_t>(val >> 32));
        };

        // Minimal 3-section x64 PE: .text (RVA 0x1000, file 0x200), .rdata (RVA 0x2000, file 0x400),
        // .vmp0 (RVA 0x3000, file 0x600). Total file size 0x800.
        std::vector<uint8_t> pe(0x800, 0);
        pe[0] = 'M'; pe[1] = 'Z';
        w32(pe, 0x3C, 0x80);
        pe[0x80] = 'P'; pe[0x81] = 'E';
        w16(pe, 0x84, 0x8664); // AMD64
        w16(pe, 0x86, 3);      // NumberOfSections
        w16(pe, 0x94, 0xF0);   // SizeOfOptionalHeader
        w16(pe, 0x96, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

        const size_t opt = 0x98;
        w16(pe, opt + 0, 0x20B);            // PE32+
        w32(pe, opt + 16, 0x1000);          // AddressOfEntryPoint
        w64(pe, opt + 24, 0x140000000ULL);  // ImageBase
        w32(pe, opt + 32, 0x1000);          // SectionAlignment
        w32(pe, opt + 36, 0x200);           // FileAlignment
        w32(pe, opt + 56, 0x4000);          // SizeOfImage
        w32(pe, opt + 60, 0x200);           // SizeOfHeaders
        w32(pe, opt + 64, 0x12345678u);     // Intentionally mismatched CheckSum
        w16(pe, opt + 68, 3);               // CUI
        w16(pe, opt + 70, 0x0080);          // IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY
        w32(pe, opt + 108, 16);             // NumberOfRvaAndSizes
        // DataDirectory[1] = Import Table at RVA 0x2000, size 40
        w32(pe, opt + 112 + 1 * 8, 0x2000);
        w32(pe, opt + 112 + 1 * 8 + 4, 40);

        auto writeSec = [&](size_t idx, const char* name, uint32_t vSize, uint32_t vAddr,
                            uint32_t rSize, uint32_t rPtr, uint32_t chars) {
            const size_t sh = opt + 0xF0 + idx * 40;
            std::memcpy(pe.data() + sh, name, std::min<size_t>(std::strlen(name), 8));
            w32(pe, sh + 8, vSize);
            w32(pe, sh + 12, vAddr);
            w32(pe, sh + 16, rSize);
            w32(pe, sh + 20, rPtr);
            w32(pe, sh + 36, chars);
        };
        writeSec(0, ".text",  0x200, 0x1000, 0x200, 0x200, 0x60000020);
        writeSec(1, ".rdata", 0x200, 0x2000, 0x200, 0x400, 0x40000040);
        writeSec(2, ".vmp0",  0x200, 0x3000, 0x200, 0x600, 0xE0000060);

        // .rdata (file 0x400 -> RVA 0x2000):
        //   +0x00..0x27: IMAGE_IMPORT_DESCRIPTOR (2 entries, 2nd null)
        //   +0x30: ILT (RVA 0x2030) -> hint/name at RVA 0x2060
        //   +0x40: IAT (RVA 0x2040) -> hint/name at RVA 0x2060
        //   +0x50: "wintrust.dll\0" (RVA 0x2050)
        //   +0x60: 0x0000, "WinVerifyTrust\0" (RVA 0x2060)
        //   +0x80: "File corrupted!\0" (RVA 0x2080)
        const size_t rd = 0x400;
        w32(pe, rd + 0, 0x2030);  // OriginalFirstThunk
        w32(pe, rd + 12, 0x2050); // Name
        w32(pe, rd + 16, 0x2040); // FirstThunk (IAT)
        w64(pe, rd + 0x30, 0x2060);
        w64(pe, rd + 0x40, 0x2060);
        std::memcpy(pe.data() + rd + 0x50, "wintrust.dll", 13);
        std::memcpy(pe.data() + rd + 0x62, "WinVerifyTrust", 15);
        std::memcpy(pe.data() + rd + 0x80, "File corrupted!", 16);

        // .text (file 0x200 -> RVA 0x1000):
        //   0x1000: FF 15 3A 10 00 00   call qword ptr [rip + 0x103A]  (0x1006 + 0x103A = 0x2040 = IAT)
        //   0x1006: 85 C0               test eax, eax
        //   0x1008: 74 09               je +9 -> 0x1013 (past tamper error block)
        //   0x100A: 48 8D 0D 6F 10 00 00 lea rcx, [rip + 0x106F]       (0x1011 + 0x106F = 0x2080 = "File corrupted!")
        //   0x1011: EB 00               jmp +0
        //   0x1013: C3                  ret
        const uint8_t textCode[] = {
            0xFF, 0x15, 0x3A, 0x10, 0x00, 0x00,
            0x85, 0xC0,
            0x74, 0x09,
            0x48, 0x8D, 0x0D, 0x6F, 0x10, 0x00, 0x00,
            0xEB, 0x00,
            0xC3
        };
        std::memcpy(pe.data() + 0x200, textCode, sizeof(textCode));

        BinaryFile bin;
        assert(loadBytesViaTemp("sr_sanitize_tmp.exe", pe, bin));
        const PackerReport pk = DetectPacker(bin);
        const IntegritySanitizeReport san = ScanPeIntegrityChecks(bin, &dis64, pk);
        assert(san.applicable);
        assert(san.hasVirtualizedSelfCrc);

        bool sawForceInt = false, sawChecksum = false, sawVmpAdv = false;
        bool sawWinVerify = false, sawTamperBranch = false;
        for (const auto& f : san.findings) {
            if (f.kind == IntegritySanitizeKind::ForceIntegrityFlag && f.proven) sawForceInt = true;
            if (f.kind == IntegritySanitizeKind::PeHeaderCheckSum && f.proven) sawChecksum = true;
            if (f.kind == IntegritySanitizeKind::VirtualizedSelfCrcAdvisory && f.proven) sawVmpAdv = true;
            if (f.kind == IntegritySanitizeKind::WinVerifyTrustCall) {
                sawWinVerify = true;
                assert(f.proven && f.canAutoPatch && f.defaultSelected);
                assert(f.va == 0x140001000ULL);
                assert(f.sanitizedBytes.size() == 6 && f.sanitizedBytes[0] == 0x31 && f.sanitizedBytes[1] == 0xC0);
            }
            if (f.kind == IntegritySanitizeKind::TamperStringBranch) {
                sawTamperBranch = true;
                assert(!f.proven && f.canAutoPatch && !f.defaultSelected);
                assert(f.va == 0x140001008ULL);
                assert(f.sanitizedBytes.size() == 2 && f.sanitizedBytes[0] == 0xEB && f.sanitizedBytes[1] == 0x09);
            }
        }
        assert(sawForceInt && sawChecksum && sawVmpAdv && sawWinVerify && sawTamperBranch);

        // 6. BuildInstructionAlignedPatchSpans:
        //    (a) 6-byte `0F 84 21 03 00 00 -> E9 22 03 00 00 90` with matching internal `00 00` bytes
        //        must stay ONE intact 6-byte span (not two broken fragments `{E9,22,03}` + `{90}`).
        //    (b) 1-byte mid-instruction Hex View edit (`84 -> 85` at +1 of `0F 84 0A 07 00 00`)
        //        must snap backward & forward to ONE intact 6-byte span `{0F,85,0A,07,00,00}`.
        std::vector<uint8_t> pristinePe = pe;
        // Put two 6-byte near Jcc instructions at .text+0x20 (VA 0x140001020) and .text+0x30 (VA 0x140001030).
        const uint8_t jccA[6] = { 0x0F, 0x84, 0x21, 0x03, 0x00, 0x00 };
        const uint8_t jccB[6] = { 0x0F, 0x84, 0x0A, 0x07, 0x00, 0x00 };
        std::memcpy(pristinePe.data() + 0x220, jccA, 6);
        std::memcpy(pristinePe.data() + 0x230, jccB, 6);

        std::vector<uint8_t> activePe = pristinePe;
        const uint8_t jmpA[6] = { 0xE9, 0x22, 0x03, 0x00, 0x00, 0x90 };
        std::memcpy(activePe.data() + 0x220, jmpA, 6);
        activePe[0x231] = 0x85; // 1-byte Hex View flip inside jccB

        BinaryFile spanBin;
        assert(loadBytesViaTemp("sr_span_align_tmp.exe", activePe, spanBin));

        const VirtualPatchInputRange ranges[2] = {
            { 0x140001020ULL, 6 }, // full instruction patch with unchanged internal 00 00
            { 0x140001031ULL, 1 }, // 1-byte mid-instruction Hex View edit
        };
        const auto alignedSpans = BuildInstructionAlignedPatchSpans(
            spanBin, activePe, pristinePe, ranges, &dis64);
        assert(alignedSpans.size() == 2);
        assert(alignedSpans[0].rva == 0x1020u && alignedSpans[0].patchedBytes.size() == 6 &&
               alignedSpans[0].patchedBytes[0] == 0xE9u && alignedSpans[0].patchedBytes[5] == 0x90u &&
               alignedSpans[0].origBytes[0] == 0x0Fu && alignedSpans[0].origBytes[1] == 0x84u);
        assert(alignedSpans[1].rva == 0x1030u && alignedSpans[1].patchedBytes.size() == 6 &&
               alignedSpans[1].patchedBytes[0] == 0x0Fu && alignedSpans[1].patchedBytes[1] == 0x85u &&
               alignedSpans[1].origBytes[0] == 0x0Fu && alignedSpans[1].origBytes[1] == 0x84u);
    }

    std::cout << "startup_requirements_test: ALL PASSED\n";
    return 0;
}
