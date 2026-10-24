#include "../src/Core/OwnedModuleRead.h"
#include <cstdio>
#include <cstring>
using namespace ds;
static int failures;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (0)
int main() {
    OwnedModuleReadIdentity current{{7, 11}, RuntimeVA{0}, 8, 3};
    const OwnedModuleReadRequest request{current, RuntimeVA{0}, 8};
    int reads = 0, checks = 0, progressCalls = 0;
    bool cancelled = false;
    auto matches = [&](const auto& expected) { ++checks; return OwnedModuleReadMatches(current, expected); };
    auto stop = [&] { return cancelled; };
    auto progress = [&](size_t, size_t) { ++progressCalls; };
    auto zero = [&](DebugTargetIdentity target, RuntimeVA address, std::span<uint8_t> bytes) {
        CHECK(DebugTargetIdentityMatches(target, request.module.target));
        CHECK(address.value() == static_cast<uint64_t>(reads * 4));
        ++reads; std::memset(bytes.data(), 0, bytes.size()); return bytes.size();
    };
    CHECK(request.valid());
    auto result = ReadOwnedModulePrefix(request, matches, zero, stop, progress, 4);
    CHECK(result.status == OwnedModuleReadStatus::Complete && result.bytes == std::vector<uint8_t>(8, 0));
    CHECK(reads == 2 && progressCalls == 2);
    // A same-base unload/reload is distinct even with identical PID, size and bytes.
    ++current.loadGeneration; reads = checks = 0;
    result = ReadOwnedModulePrefix(request, matches, zero, stop, progress, 4);
    CHECK(result.status == OwnedModuleReadStatus::Retired && result.bytes.empty() && reads == 0);
    current = request.module;
    result = ReadOwnedModulePrefix(request, matches,
        [&](auto, auto, auto bytes) { ++reads; ++current.loadGeneration; std::memset(bytes.data(), 0, bytes.size()); return bytes.size(); }, stop, progress, 4);
    CHECK(result.status == OwnedModuleReadStatus::Retired && result.bytes.empty() && reads == 1);
    current = request.module; reads = 0;
    result = ReadOwnedModulePrefix(request, matches,
        [&](auto, auto, auto bytes) { ++reads; bytes[0] = 0; bytes[1] = 42; return size_t{2}; }, stop, progress, 4);
    CHECK(result.status == OwnedModuleReadStatus::Partial && result.bytes == std::vector<uint8_t>({0, 42}) && reads == 1);
    reads = 0;
    result = ReadOwnedModulePrefix(request, matches,
        [&](auto, auto, auto) { ++reads; return size_t{0}; }, stop, progress, 4);
    CHECK(result.status == OwnedModuleReadStatus::Unavailable && result.bytes.empty() && reads == 1);
    reads = 0;
    result = ReadOwnedModulePrefix(request, matches,
        [&](auto, auto, auto bytes) { ++reads; return bytes.size() + 1; }, stop, progress, 4);
    CHECK(result.status == OwnedModuleReadStatus::InvalidReadCount && result.bytes.empty() && reads == 1);
    cancelled = true; reads = 0;
    result = ReadOwnedModulePrefix(request, matches, zero, stop, progress, 4);
    CHECK(result.status == OwnedModuleReadStatus::Cancelled && reads == 0);
    cancelled = false;
    result = ReadOwnedModulePrefix(request, matches,
        [&](auto, auto, auto bytes) { ++reads; cancelled = true; return bytes.size(); }, stop, progress, 4);
    CHECK(result.status == OwnedModuleReadStatus::Cancelled && result.bytes.empty() && reads == 1);
    cancelled = false; reads = 0;
    // Retirement from progress must also refuse final publication.
    result = ReadOwnedModulePrefix(request, matches, zero, stop,
        [&](size_t, size_t) { ++current.target.sessionGeneration; }, 4);
    CHECK(result.status == OwnedModuleReadStatus::Retired && result.bytes.empty() && reads == 1);
    current = request.module; current.target = {}; reads = 0;
    result = ReadOwnedModulePrefix(request, matches, zero, stop, progress, 4);
    CHECK(result.status == OwnedModuleReadStatus::Retired && reads == 0);
    OwnedModuleReadRequest last{{{1, 1}, RuntimeVA{UINT64_MAX}, 1, 1}, RuntimeVA{UINT64_MAX}, 1};
    CHECK(last.valid());
    result = ReadOwnedModulePrefix(last, [](auto) { return true; },
        [](auto, RuntimeVA address, auto bytes) { CHECK(address.value() == UINT64_MAX); bytes[0] = 0; return size_t{1}; }, stop, progress);
    CHECK(result.status == OwnedModuleReadStatus::Complete && result.bytes == std::vector<uint8_t>{0});
    last.module.size = 2;
    CHECK(!last.valid());
    auto invalid = request; invalid.module.loadGeneration = 0;
    result = ReadOwnedModulePrefix(invalid, matches, zero, stop, progress);
    CHECK(result.status == OwnedModuleReadStatus::InvalidRequest && reads == 0);
    // Unknown extent is explicit and remains exact identity, never a guessed bound.
    OwnedModuleReadRequest unknown{{{7, 11}, RuntimeVA{0}, 0, 3}, RuntimeVA{0}, 8};
    CHECK(unknown.module.valid() && !unknown.valid());
    unknown.allowUnknownModuleExtent = true;
    CHECK(unknown.valid());
    current = unknown.module; reads = 0;
    result = ReadOwnedModulePrefix(unknown, matches, zero, stop, progress, 4, 8);
    CHECK(result.status == OwnedModuleReadStatus::Complete && reads == 2);
    reads = 0;
    result = ReadOwnedModulePrefix(unknown, matches, zero, stop, progress, 4, 7);
    CHECK(result.status == OwnedModuleReadStatus::InvalidRequest && reads == 0);
    unknown.base = RuntimeVA{1}; CHECK(!unknown.valid());
    unknown.base = RuntimeVA{UINT64_MAX}; unknown.module.base = unknown.base;
    CHECK(!unknown.valid());
    unknown.base = unknown.module.base = RuntimeVA{0}; current.size = 8;
    result = ReadOwnedModulePrefix(unknown, matches, zero, stop, progress, 4, 8);
    CHECK(result.status == OwnedModuleReadStatus::Retired && reads == 0);
    std::printf("owned_module_read_test: %d failures\n", failures);
    return failures ? 1 : 0;
}
