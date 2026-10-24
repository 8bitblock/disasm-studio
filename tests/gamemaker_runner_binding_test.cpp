// The wire binding a profile projects to the helper, and the single adapter-trust
// decision. Pure logic; never touches a process.
#include "../src/Core/GameMakerRunner.h"
#include <cassert>
#include <cstdio>
#include <cstring>

using namespace ds;

static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %d: %s\n", __LINE__, #x); ++failures; } } while (0)

namespace {
// A structurally valid discovered profile: the pinned adapter with its identity,
// capabilities and proven relay unwind stripped, exactly as discovery yields.
GmlRunnerProfile discoveredLike() {
    GmlRunnerProfile p = NubbyGameMakerRunner();
    p.sha256 = {};
    p.capabilityMask = 0;
    p.dispatchRelayUnwindBytes = 0;
    p.dispatchRelayUnwind = {};
    return p;
}
bool bindingValid(const GmlRunnerBinding& b) {
    const char* why = nullptr;
    return ValidateGmlRunnerBinding(b, &why);
}
}

int main() {
    const auto& nubby = NubbyGameMakerRunner();

    // Round trip: the binding reproduces every field a reader or image check uses.
    const GmlRunnerBinding pinned = MakeGmlRunnerBinding(nubby);
    CHECK(pinned.pinned == 1 && pinned.dispatchUnwindBytes == kGmlRunnerRelayUnwindBytes);
    CHECK(pinned.capabilityMask == nubby.capabilityMask && pinned.adapterId == nubby.adapterId);
    const GmlRunnerProfile back = GmlRunnerProfileFromBinding(pinned);
    CHECK(back.imageSize == nubby.imageSize);
    CHECK(back.interpreterEntry == nubby.interpreterEntry && back.instructionDispatch == nubby.instructionDispatch);
    CHECK(back.instanceConstructor == nubby.instanceConstructor && back.instanceDestructor == nubby.instanceDestructor);
    CHECK(back.debuggerObjectRva == nubby.debuggerObjectRva && back.globalObjectRva == nubby.globalObjectRva);
    CHECK(back.variableNamesRva == nubby.variableNamesRva && back.variableNameCountRva == nubby.variableNameCountRva);
    CHECK(back.modernNamesFlagRva == nubby.modernNamesFlagRva && back.instanceVtableRva == nubby.instanceVtableRva);
    CHECK(back.objectVtableRva == nubby.objectVtableRva && back.codeVtableRva == nubby.codeVtableRva);
    CHECK(back.instanceRegistryRva == nubby.instanceRegistryRva);
    CHECK(back.layout == nubby.layout && back.capabilityMask == nubby.capabilityMask);
    CHECK(back.dispatchRelayUnwindBytes == nubby.dispatchRelayUnwindBytes && back.dispatchRelayUnwind == nubby.dispatchRelayUnwind);
    CHECK(!GmlRunnerProfilePinned(back)); // reconstructed carries no hash
    // Re-projecting the reconstructed profile yields the identical binding.
    GmlRunnerBinding again = MakeGmlRunnerBinding(back);
    again.pinned = 1; // reconstruction dropped the hash; restore only the flag to compare wire bytes
    CHECK(again == pinned);
    CHECK(bindingValid(pinned));

    // A discovered profile projects an unpinned binding with no capabilities/unwind.
    const GmlRunnerProfile discovered = discoveredLike();
    const GmlRunnerBinding disc = MakeGmlRunnerBinding(discovered);
    CHECK(disc.pinned == 0 && disc.capabilityMask == 0 && disc.dispatchUnwindBytes == 0);
    CHECK(bindingValid(disc));
    // The reconstructed discovered profile still reads records (layout intact).
    CHECK(ValidateGmlRunnerProfile(GmlRunnerProfileFromBinding(disc)));

    // Binding validation is strict and fail-closed.
    const auto rejected = [](GmlRunnerBinding b) { const char* w = nullptr; return !ValidateGmlRunnerBinding(b, &w) && w; };
    { auto b = pinned; b.reserved = 1; CHECK(rejected(b)); }
    { auto b = pinned; b.dispatchUnwindBytes = 7; CHECK(rejected(b)); }        // not 0 or 24
    { auto b = pinned; b.dispatchUnwindBytes = 0; CHECK(rejected(b)); }        // pinned must carry unwind
    { auto b = pinned; b.capabilityMask = 0; CHECK(rejected(b)); }            // pinned must claim capabilities
    { auto b = disc; b.capabilityMask = 1; CHECK(rejected(b)); }              // unverified may not claim capability
    { auto b = disc; b.dispatchUnwindBytes = kGmlRunnerRelayUnwindBytes; CHECK(rejected(b)); } // nor a proven unwind
    { auto b = pinned; b.layout = {}; CHECK(rejected(b)); }                   // an empty layout never defaults
    { auto b = pinned; b.instanceVtableRva = b.objectVtableRva; CHECK(rejected(b)); } // profile invariants still checked

    // The adapter-trust decision: the one gate on live instrumentation.
    const auto verified = DecideGmlAdapter(nubby, false);
    CHECK(verified.trust == GmlAdapterTrust::Verified && verified.mayInstrument() && verified.numericEdits());
    const auto verifiedAuthd = DecideGmlAdapter(nubby, true);
    CHECK(verifiedAuthd.trust == GmlAdapterTrust::Verified && verifiedAuthd.numericEdits()); // authorization is irrelevant when pinned

    const auto needsAuth = DecideGmlAdapter(discovered, false);
    CHECK(needsAuth.trust == GmlAdapterTrust::Refused && !needsAuth.mayInstrument() && needsAuth.reason);
    const auto unverified = DecideGmlAdapter(discovered, true);
    CHECK(unverified.trust == GmlAdapterTrust::Unverified && unverified.mayInstrument() && unverified.unverified());
    CHECK(!unverified.numericEdits()); // the whole point: no value edits without a pinned adapter

    GmlRunnerProfile invalid = nubby;
    invalid.instanceRegistryRva = 0;
    CHECK(DecideGmlAdapter(invalid, true).trust == GmlAdapterTrust::Refused);   // invalid never instruments
    CHECK(DecideGmlAdapter(invalid, false).trust == GmlAdapterTrust::Refused);

    if (failures) { std::printf("%d failure(s)\n", failures); return 1; }
    std::printf("gamemaker_runner_binding_test passed\n");
    return 0;
}
