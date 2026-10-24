#include "Core/LibraryCode.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <limits>
#include <vector>

#if defined(_WIN32) && (defined(_M_X64) || defined(_M_IX86))
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#endif

using namespace ds;
static int failures = 0;
#define CHECK(expr) do { if (!(expr)) { std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); ++failures; } } while (0)

#if defined(_WIN32) && (defined(_M_X64) || defined(_M_IX86))
// Execute the independently authored catalog bodies as real machine code. The
// x64 System V shim translates the three argument registers and preserves the
// Windows nonvolatile registers; x86 tests use the platform cdecl ABI directly.
// This validates behavior, including overlap/direction and unsigned bytes,
// rather than merely matching each signature against a copy of itself.
struct ExecutableBody {
    using Function = uintptr_t (__cdecl *)(uintptr_t, uintptr_t, size_t);
    void* allocation = nullptr;
    Function function = nullptr;
    explicit ExecutableBody(const LibraryCodeSignature& s) {
        allocation = VirtualAlloc(nullptr, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(allocation != nullptr);
        if (!allocation) return;
        auto* code = static_cast<uint8_t*>(allocation);
        std::memcpy(code, s.bytes.data(), s.bytes.size());
        function = reinterpret_cast<Function>(code);
#if defined(_M_X64)
        if (s.abi == "x64 System V") {
            std::vector<uint8_t> shim = {
                0x57, 0x56, 0x48, 0x83, 0xec, 0x28, // save rdi/rsi and align stack
                0x48, 0x89, 0xcf, 0x48, 0x89, 0xd6, 0x4c, 0x89, 0xc2, // args
                0x48, 0xb8};
            const auto address = reinterpret_cast<uintptr_t>(code);
            for (size_t i = 0; i != 8; ++i) shim.push_back(uint8_t(address >> (8 * i)));
            const uint8_t tail[] = {0xff, 0xd0, 0x48, 0x83, 0xc4, 0x28, 0x5e, 0x5f, 0xc3};
            shim.insert(shim.end(), std::begin(tail), std::end(tail));
            std::memcpy(code + 4096, shim.data(), shim.size());
            function = reinterpret_cast<Function>(code + 4096);
        }
#endif
        DWORD previous = 0;
        CHECK(VirtualProtect(allocation, 8192, PAGE_EXECUTE_READ, &previous) != FALSE);
        CHECK(FlushInstructionCache(GetCurrentProcess(), allocation, 8192) != FALSE);
    }
    ~ExecutableBody() { if (allocation) VirtualFree(allocation, 0, MEM_RELEASE); }
};

static int sign(int value) { return (value > 0) - (value < 0); }
static void verifySemantics(const LibraryCodeSignature& s) {
#if defined(_M_X64)
    if (s.arch != Arch::X64) return;
#else
    if (s.arch != Arch::X86) return;
#endif
    ExecutableBody executable(s);
    if (!executable.function) return;
    auto call = [&](void* a, const void* b, size_t n) {
        const auto result = executable.function(reinterpret_cast<uintptr_t>(a), reinterpret_cast<uintptr_t>(b), n);
        CHECK((__readeflags() & 0x400) == 0); // required clear DF on return
        return result;
    };
    for (size_t n = 0; n != 49; ++n) {
        std::array<uint8_t, 128> source{}, actual{}, expected{};
        for (size_t i = 0; i < source.size(); ++i) source[i] = uint8_t(i * 73 + n);
        actual.fill(0xa5); expected = actual;
        if (s.functionName == "memcpy") {
            std::memcpy(expected.data() + 8, source.data() + 8, n);
            CHECK(call(actual.data() + 8, source.data() + 8, n) == reinterpret_cast<uintptr_t>(actual.data() + 8));
            CHECK(actual == expected);
        } else if (s.functionName == "memmove") {
            for (int delta = -8; delta != 9; ++delta) {
                actual = source; expected = source;
                std::memmove(expected.data() + 16 + delta, expected.data() + 16, n);
                CHECK(call(actual.data() + 16 + delta, actual.data() + 16, n) == reinterpret_cast<uintptr_t>(actual.data() + 16 + delta));
                CHECK(actual == expected);
            }
        } else if (s.functionName == "memset") {
            for (int value : {0, 1, 0x80, 0xff, 0x101, -1}) {
                actual.fill(0xa5); expected = actual;
                std::memset(expected.data() + 8, value, n);
                CHECK(executable.function(reinterpret_cast<uintptr_t>(actual.data() + 8),
                    static_cast<uintptr_t>(value), n) == reinterpret_cast<uintptr_t>(actual.data() + 8));
                CHECK(actual == expected);
            }
        } else if (s.functionName == "strlen") {
            actual.fill(0xfe); actual[n] = 0;
            CHECK(call(actual.data(), nullptr, 0) == n);
        } else if (s.functionName == "strcmp") {
            actual.fill(0xfe); actual[n] = 0; expected = actual;
            CHECK(static_cast<int>(call(actual.data(), expected.data(), 0)) == 0);
            if (n) {
                expected[n / 2] = 0x7f;
                CHECK(sign(static_cast<int>(call(actual.data(), expected.data(), 0))) == 1);
                CHECK(sign(static_cast<int>(call(expected.data(), actual.data(), 0))) == -1);
                expected[n / 2] = 0;
                CHECK(sign(static_cast<int>(call(actual.data(), expected.data(), 0))) == 1);
            }
        } else if (s.functionName == "memcmp") {
            actual = source; expected = actual;
            CHECK(static_cast<int>(call(actual.data(), expected.data(), n)) == 0);
            if (n) {
                for (size_t index : {size_t(0), n / 2, n - 1}) {
                    expected = actual; expected[index] ^= 0x80;
                    CHECK(sign(static_cast<int>(call(actual.data(), expected.data(), n))) ==
                        sign(std::memcmp(actual.data(), expected.data(), n)));
                }
            }
        }
    }
    // Optimized library bodies often take different aligned/word paths. Cover
    // unaligned pointers and tails around 8/32/64-byte boundaries too.
    if (s.functionName == "strlen" || s.functionName == "strcmp" || s.functionName == "memcmp") {
        for (size_t alignment = 0; alignment != 8; ++alignment) {
            for (size_t n : {size_t(0), size_t(1), size_t(7), size_t(8), size_t(9),
                    size_t(31), size_t(32), size_t(33), size_t(63), size_t(64), size_t(65), size_t(95)}) {
                std::array<uint8_t, 128> a{}, b{};
                a.fill(0x81); b.fill(0x81);
                uint8_t* left = a.data() + alignment;
                uint8_t* right = b.data() + 7 - alignment;
                left[n] = 0; right[n] = 0;
                if (s.functionName == "strlen") CHECK(call(left, nullptr, 0) == n);
                else {
                    CHECK(static_cast<int>(call(left, right, n)) == 0);
                    if (n) {
                        right[n - 1] = 1;
                        CHECK(sign(static_cast<int>(call(left, right, n))) == 1);
                        CHECK(sign(static_cast<int>(call(right, left, n))) == -1);
                    }
                }
            }
        }
    }
    std::printf("  executed %s / %s\n", s.functionName.c_str(), s.variant.c_str());
}
#endif

int main() {
    const auto& builtin = BuiltinLibraryCodeCatalog();
    CHECK(builtin.errors().empty());
    CHECK(builtin.signatures().size() == 21);
    for (const auto& s : builtin.signatures()) {
        CHECK(ValidateLibraryCodeSignature(s).empty());
        CHECK(s.mask.empty()); // no wildcard constants in authored bodies
        auto result = builtin.match(s.arch, s.bytes, s.bytes.size(), true);
        CHECK(result.matched()); CHECK(result.functionName == s.functionName);
        CHECK(result.abi == s.abi); CHECK(result.matchedBytes == s.bytes.size());
        CHECK(result.evidence.find(s.library) != std::string::npos);
        if (!s.sourceHash.empty()) CHECK(result.evidence.find(s.sourceHash) != std::string::npos);
        CHECK(result.evidence.find("complete") != std::string::npos || result.evidence.find("Complete") != std::string::npos);
        CHECK(!builtin.match(Arch::ARM64, s.bytes).matched());
        CHECK(!builtin.match(s.arch, std::span(s.bytes).first(s.bytes.size() - 1)).matched());
        CHECK(!builtin.match(s.arch, s.bytes, s.bytes.size() - 1).matched());
        CHECK(!builtin.match(s.arch, s.bytes, 0, true).matched());
        auto extended = s.bytes; extended.insert(extended.end(), {0xcc, 0x90, 0xcc});
        CHECK(builtin.match(s.arch, extended, extended.size()).matched());
        CHECK(!builtin.match(s.arch, extended, extended.size(), true).matched());
        CHECK(builtin.match(s.arch, extended, s.bytes.size(), true).matched());
        for (size_t i = 0; i < s.bytes.size(); ++i) {
            auto changed = s.bytes; changed[i] ^= 1;
            CHECK(!builtin.match(s.arch, changed, changed.size(), true).matched());
        }
#if defined(_WIN32) && (defined(_M_X64) || defined(_M_IX86))
        verifySemantics(s);
#endif
    }
    auto s = builtin.signatures().front();
    CHECK(!builtin.match(s.arch, {}).matched());
    CHECK(!builtin.match(Arch::X86_16, s.bytes).matched());

    // Conflicting names never become a naming decision; agreeing captures can
    // coexist with shipped entries without inventing a vendor attribution.
    auto conflicting = s; conflicting.functionName = "another_operation";
    LibraryCodeCatalog ambiguous({s, conflicting});
    auto result = ambiguous.match(s.arch, s.bytes);
    CHECK(result.state == LibraryCodeMatchState::Ambiguous);
    CHECK(result.functionName.empty()); CHECK(result.candidateCount == 2);
    conflicting.functionName = s.functionName; conflicting.library = "User catalog";
    LibraryCodeCatalog agreeing({s, conflicting});
    result = agreeing.match(s.arch, s.bytes);
    CHECK(result.matched()); CHECK(result.candidateCount == 2);
    CHECK(result.library == "Multiple agreeing catalog sources");

    // A partial collision-bucket search cannot expose an earlier successful
    // pattern: an unseen entry may conflict. Budgets account for mismatches.
    size_t budget = s.bytes.size() + 1;
    result = ambiguous.match(s.arch, s.bytes, 0, false, &budget);
    CHECK(result.budgetExhausted); CHECK(!result.matched()); CHECK(result.functionName.empty());
    CHECK(budget == 0);
    budget = (s.bytes.size() + 1) * 2;
    result = ambiguous.match(s.arch, s.bytes, 0, false, &budget);
    CHECK(!result.budgetExhausted); CHECK(result.state == LibraryCodeMatchState::Ambiguous);
    CHECK(budget == 0);
    budget = 0;
    CHECK(builtin.match(s.arch, s.bytes, 0, false, &budget).budgetExhausted);
    auto nearMiss = s.bytes; nearMiss.back() ^= 1;
    budget = s.bytes.size();
    CHECK(LibraryCodeCatalog({s}).match(s.arch, nearMiss, 0, false, &budget).budgetExhausted);

    // Generic trusted data-only signatures can mask relocation bytes, but not
    // the entry anchor or terminal return. Builtins never use this ability.
    auto masked = s; masked.mask.assign(s.bytes.size(), 0xff); masked.mask[5] = 0;
    CHECK(ValidateLibraryCodeSignature(masked).empty());
    auto relocated = s.bytes; relocated[5] ^= 0x80;
    CHECK(LibraryCodeCatalog({masked}).match(s.arch, relocated).matched());
    relocated[6] ^= 1;
    CHECK(!LibraryCodeCatalog({masked}).match(s.arch, relocated).matched());
    auto invalid = masked; invalid.mask[0] = 0;
    CHECK(!ValidateLibraryCodeSignature(invalid).empty());
    invalid = masked; invalid.mask.back() = 0;
    CHECK(!ValidateLibraryCodeSignature(invalid).empty());
    invalid = masked; invalid.mask[5] = 0x0f;
    CHECK(!ValidateLibraryCodeSignature(invalid).empty());
    invalid = masked; invalid.mask.pop_back();
    CHECK(!ValidateLibraryCodeSignature(invalid).empty());
    invalid = s; invalid.bytes.back() = 0x90;
    CHECK(!ValidateLibraryCodeSignature(invalid).empty());
    invalid = s; invalid.bytes.resize(7);
    CHECK(!ValidateLibraryCodeSignature(invalid).empty());
    invalid = s; invalid.bytes.resize(LibraryCodeMaxBodyBytes + 1, 0xc3);
    CHECK(!ValidateLibraryCodeSignature(invalid).empty());
    invalid = s; invalid.arch = Arch::ARM64;
    CHECK(!ValidateLibraryCodeSignature(invalid).empty());
    invalid = s; invalid.functionName.clear();
    CHECK(!ValidateLibraryCodeSignature(invalid).empty());
    invalid = s; invalid.provenance = "bad\nmetadata";
    CHECK(!ValidateLibraryCodeSignature(invalid).empty());
    LibraryCodeCatalog rejected({invalid, s});
    CHECK(rejected.errors().size() == 1); CHECK(rejected.signatures().size() == 1);
    CHECK(rejected.match(s.arch, s.bytes).matched());
    std::vector<LibraryCodeSignature> tooMany(LibraryCodeMaxSignatures + 1, s);
    LibraryCodeCatalog bounded(std::move(tooMany));
    CHECK(bounded.signatures().size() == LibraryCodeMaxSignatures); CHECK(!bounded.errors().empty());

    std::printf("library_code_test: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
