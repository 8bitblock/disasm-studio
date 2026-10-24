#include "Core/PeEntryRecovery.h"

#include <cstdio>
#include "pe_entry_recovery_fixture.inc"

using namespace ds;
using namespace entry_recovery_fixture;

static int failures = 0;
#define CHECK(condition) do { if (!(condition)) { \
    std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); ++failures; \
} } while (0)

int main() {
    const auto image = MakeMappedPe();
    const auto original = image;
    const auto result = RecoverPeEntryCandidates(image);
    CHECK(result.candidates.size() == 1);
    CHECK(!result.ambiguous && !result.truncated && !result.cancelled);
    CHECK(result.runtimeFunctionsInspected == 4);
    CHECK(image == original);
    if (!result.candidates.empty()) {
        const auto& candidate = result.candidates[0];
        CHECK(candidate.entryRva == 0x1000);
        CHECK(candidate.cookieInitRva == 0x1100);
        CHECK(candidate.crtStartupRva == 0x1200);
        CHECK(candidate.securityCookieRva == 0x3000);
        CHECK(candidate.loadConfigRva == 0x2300);
        CHECK(candidate.runtimeFunctionRecordRva == 0x2100);
        CHECK(candidate.cookieRuntimeFunctionRecordRva == 0x210c);
        CHECK(candidate.crtRuntimeFunctionRecordRva == 0x2118);
        CHECK(candidate.cookieLoadRva == 0x110d);
        CHECK(candidate.cookieCompareRva == 0x111e);
        CHECK(candidate.confidence < 1.0f);
        CHECK(candidate.evidence.find("not established") != std::string::npos);
    }

    // Any lost component invalidates the combined evidence. A familiar byte
    // pattern, a section name, or an executable destination alone is insufficient.
    for (int variant = 0; variant < 15; ++variant) {
        auto invalid = image;
        switch (variant) {
        case 0: invalid[0x1000] = 0x90; break; // wrapper instruction
        case 1: Relative(invalid, 0x1005, 0x1009, 0x1101); break; // no exact function start
        case 2: Relative(invalid, 0x100e, 0x1012, 0x3000); break; // data destination
        case 3: Relative(invalid, 0x1110, 0x1114, 0x3008); break; // wrong cookie
        case 4: invalid[0x1116] ^= 1; break; // different immediate constant
        case 5: invalid[0x1122] = 0xff; break; // cookie branch backwards
        case 6: invalid[0x1200] = 0x90; break; // unsupported CRT shape
        case 7: Relative(invalid, 0x1215, 0x1219, 0x3000); break; // initialize function not executable
        case 8: Relative(invalid, 0x121d, 0x1221, 0x1300); break; // failure edge outside body
        case 9: Put<uint32_t>(invalid, 0x2104, 0x1013); break; // unwind extent not exact
        case 10: Put<uint32_t>(invalid, 0x188 + 36, 0x40000040); break; // executable ownership
        case 11: Put<uint64_t>(invalid, 0x2358, 0x180004000ull); break; // unowned load-config pointer
        case 12: Put<uint32_t>(invalid, 0x2300, 95); break; // truncated load config
        case 13: Put<uint16_t>(invalid, 0x84, 0x014c); break; // unsupported machine
        case 14: invalid[0x2200] = 0x21; break; // chained unwind not direct evidence
        }
        CHECK(RecoverPeEntryCandidates(invalid).candidates.empty());
    }

    // Reject malformed/incomplete table evidence even after an earlier valid
    // wrapper: no prefix-only uniqueness result can escape.
    {
        auto invalid = image;
        Put<uint32_t>(invalid, 0x2124, 0x1201);
        CHECK(RecoverPeEntryCandidates(invalid).candidates.empty());
        invalid = image;
        Put<uint32_t>(invalid, 0x98 + 116 + 3 * 8, 47);
        CHECK(RecoverPeEntryCandidates(invalid).candidates.empty());
        invalid = image;
        invalid.resize(0x3000);
        CHECK(RecoverPeEntryCandidates(invalid).candidates.empty());
        invalid = image;
        Put<uint32_t>(invalid, 0x188 + 40 + 12, 0x1800);
        CHECK(RecoverPeEntryCandidates(invalid).candidates.empty());
    }

    {
        auto ambiguous = image;
        Wrapper(ambiguous, 0x1500);
        RuntimeFunction(ambiguous, 4, 0x1500, 0x1512);
        Put<uint32_t>(ambiguous, 0x98 + 116 + 3 * 8, 5 * 12);
        const auto rejected = RecoverPeEntryCandidates(ambiguous);
        CHECK(rejected.ambiguous && rejected.candidates.empty());
    }

    {
        PeEntryRecoveryOptions options;
        options.maxRuntimeFunctions = 3;
        const auto capped = RecoverPeEntryCandidates(image, options);
        CHECK(capped.truncated && capped.candidates.empty());
        options.maxRuntimeFunctions = 0;
        CHECK(RecoverPeEntryCandidates(image, options).candidates.empty());
        options = {};
        options.maxImageBytes = 0x3000;
        CHECK(RecoverPeEntryCandidates(image, options).candidates.empty());
        const auto immediate = RecoverPeEntryCandidates(image, {}, [] { return true; });
        CHECK(immediate.cancelled && immediate.candidates.empty());
        unsigned checks = 0;
        const auto late = RecoverPeEntryCandidates(image, {}, [&] { return ++checks >= 4; });
        CHECK(late.cancelled && late.candidates.empty()); // retires a completed tentative match
    }
    if (!failures) std::printf("pe_entry_recovery_test: all checks passed\n");
    return failures ? 1 : 0;
}
