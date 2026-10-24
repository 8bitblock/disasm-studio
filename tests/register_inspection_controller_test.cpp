#include "../src/Core/RegisterInspectionController.h"
#include <cassert>
#include <cstring>
#include <iostream>

using namespace ds;
static RegisterObservation stopped(bool is32 = false) {
    RegisterObservation o;
    o.authority = {{{7, 2}, 3, 4, 9, 0}, true, false, false, true, false};
    o.values.rax = 0x1234; o.is32 = is32; o.threadIncarnation = 11;
    return o;
}
static void input(RegisterInspectionController& c, const char* text) {
    assert(std::strlen(text) < c.inputCapacity());
    std::strcpy(c.input(), text);
}
int main() {
    RegisterInspectionController c;
    auto o = stopped();
    auto unknown = o; unknown.authority.contextAvailable = false;
    c.observe(unknown); assert(!c.inspection().values);
    assert(c.begin(4, o) && c.row() == 4 && c.pause().rip == 0);
    assert(std::string(c.input()) == "1234");
    input(c, "a deliberately unsaved text");
    c.observe(o);
    assert(std::string(c.input()) == "a deliberately unsaved text");
    auto edit = c.prepare(o);
    assert(edit && edit->value.isText() && edit->pause == o.authority.identity && std::string(edit->name) == "rax");
    const auto old = edit->generation;
    assert(c.complete(old, false, "native refusal") && c.row() == 4 && c.statusError());
    assert(!c.complete(old, true, "duplicate success") && c.row() == 4);
    assert(std::string(c.input()) == "a deliberately unsaved text");
    const auto retry = c.prepare(o);
    assert(retry && retry->generation != old);
    assert(!c.complete(old, true, "late prior attempt") && c.row() == 4);
    assert(c.begin(5, o));
    assert(!c.complete(old, true, "late prior result") && c.row() == 5 && c.status().empty());
    c.cancel();
    assert(c.row() == -1 && !c.statusError());

    // Repeated RIP is a new authority; target/thread/bitness/known capture all
    // participate. Rejected state can never adopt a stale input draft.
    for (int change = 0; change < 10; ++change) {
        auto next = o;
        assert(c.begin(4, o)); input(c, "FEED");
        switch (change) {
        case 0: ++next.authority.identity.stopGeneration; break;
        case 1: ++next.authority.identity.target.sessionGeneration; break;
        case 2: ++next.authority.identity.tid; break;
        case 3: ++next.authority.identity.controlEpoch; break;
        case 4: next.authority.contextAvailable = false; break;
        case 5: next.authority.cleanupOnly = true; break;
        case 6: next.authority.lifecycleBusy = true; break;
        case 7: next.is32 = true; break;
        case 8: next.values.rip = 1; break;
        case 9: ++next.threadIncarnation; break;
        }
        assert(!c.prepare(next) && c.row() == -1 && c.statusError());
        assert(std::string(c.input()) == "FEED");
    }
    assert(!c.begin(-1, o) && !c.begin(18, o));
    auto x86 = stopped(true);
    assert(!c.begin(10, x86));
    assert(c.begin(4, x86)); input(c, "-1");
    edit = c.prepare(x86);
    assert(edit && edit->value.value == UINT64_C(0xffffffff));
    input(c, "100000000");
    assert(!c.prepare(x86) && c.row() == 4 && c.statusError());
    assert(c.begin(0, o)); input(c, "\"text\"");
    assert(!c.prepare(o) && c.row() == 0);
    input(c, "0"); edit = c.prepare(o);
    assert(edit && edit->value.value == 0);
    assert(c.complete(edit->generation, true, "saved") && c.row() == -1 && !c.statusError());
    assert(!c.complete(edit->generation, true, "duplicate"));
    assert(c.begin(4, o));
    std::fill(c.input(), c.input() + c.inputCapacity(), 'A');
    assert(!c.prepare(o));
    assert(c.begin(4, o)); input(c, "123"); edit = c.prepare(o); assert(edit);
    input(c, "0x"); assert(!c.prepare(o));
    assert(!c.complete(edit->generation, true, "old parse success") && c.row() == 4);
    assert(c.begin(0, o)); input(c, "123"); edit = c.prepare(o); assert(edit);
    input(c, "\"text\""); assert(!c.prepare(o));
    assert(!c.complete(edit->generation, true, "old control success") && c.row() == 0);
    assert(c.begin(4, o)); input(c, "123"); edit = c.prepare(o); assert(edit);
    input(c, "456");
    assert(!c.complete(edit->generation, true, "old input success") && c.row() == 4);
    c.reset();

    // Only consecutive captured stops of the same native thread/architecture
    // produce deltas; running/unknown observations never color retained values.
    c.observe(o); assert(!c.changed(&Registers::rax));
    auto next = o; ++next.authority.identity.stopGeneration; next.values.rax = 9;
    c.observe(next); assert(c.changed(&Registers::rax));
    next.authority.contextAvailable = false; c.observe(next);
    assert(!c.changed(&Registers::rax));
    assert(c.inspection().values && !c.inspection().current && c.inspection().values->rax == 9);
    // Unknown bytes for a different thread cannot relabel a retained capture.
    ++next.authority.identity.tid; c.observe(next); assert(!c.inspection().values);
    --next.authority.identity.tid;
    next.authority.contextAvailable = true; ++next.authority.identity.tid;
    c.observe(next); assert(!c.changed(&Registers::rax));
    // A replacement native thread may reuse both TID and RIP. Neither retained
    // observations, stop deltas nor a prepared draft belong to that incarnation.
    c.reset(); c.observe(o);
    auto replacement = o; ++replacement.threadIncarnation;
    replacement.authority.contextAvailable = false;
    c.observe(replacement); assert(!c.inspection().values);
    replacement.authority.contextAvailable = true; replacement.values.rax = 9;
    c.observe(replacement);
    assert(c.inspection().current && c.inspection().threadIncarnation == replacement.threadIncarnation);
    assert(!c.changed(&Registers::rax));
    ++replacement.authority.identity.stopGeneration; replacement.values.rax = 10;
    c.observe(replacement); assert(c.changed(&Registers::rax));
    assert(c.begin(4, o)); input(c, "234"); edit = c.prepare(o);
    assert(edit && edit->threadIncarnation == o.threadIncarnation);
    auto samePauseReplacement = o; ++samePauseReplacement.threadIncarnation;
    c.observe(samePauseReplacement);
    assert(c.row() == -1 && !c.complete(edit->generation, true, "old thread success"));
    // An unknown incarnation can display its current verified context, but
    // cannot retain it as history or establish a same-thread comparison.
    auto noIncarnation = o; noIncarnation.threadIncarnation = 0;
    c.reset(); c.observe(noIncarnation); assert(c.inspection().current);
    noIncarnation.authority.contextAvailable = false;
    c.observe(noIncarnation); assert(!c.inspection().values);
    noIncarnation.authority.contextAvailable = true;
    assert(c.begin(4, noIncarnation)); edit = c.prepare(noIncarnation); assert(edit);
    c.observe(o);
    assert(!c.changed(&Registers::rax) && c.inspection().current && c.row() == -1);
    assert(!c.complete(edit->generation, true, "unknown owner success"));
    c.reset(); c.observe(x86);
    ++x86.authority.identity.stopGeneration; x86.values.rax |= UINT64_C(1) << 48;
    c.observe(x86); assert(!c.changed(&Registers::rax));
    std::cout << "register_inspection_controller_test: passed\n";
}
