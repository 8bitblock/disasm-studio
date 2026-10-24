#include "Core/ExecutionChanges.h"
#include <cstdio>
using namespace ds;
static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (0)
int main() {
    ExecutionHistorySnapshot history;
    CHECK(!DescribeExecutionChanges(history, 0).hasAfter);
    history.target = {1, 2}; history.tid = 3; history.generation = 1;
    history.entries.resize(2);
    auto& before = history.entries[0]; auto& after = history.entries[1];
    before.sequence = 4; after.sequence = 5;
    before.regs.rip = after.regs.rip = 0x1000; // repeated RIP does not imply no execution
    before.regs.rax = 1; after.regs.rax = 2;
    after.regs.rflags = 0x10100; // debugger TF/RF are not program changes
    auto changes = DescribeExecutionChanges(history, 0);
    CHECK(changes.hasAfter && !changes.verifiedSingleStep);
    CHECK(changes.registers.size() == 1 && changes.registers[0].before == 1 && changes.registers[0].after == 2);
    after.fromPreviousSingleStep = true;
    CHECK(DescribeExecutionChanges(history, 0).verifiedSingleStep);
    after.sequence = 7;
    CHECK(!DescribeExecutionChanges(history, 0).verifiedSingleStep);
    after.sequence = 5; history.tid = 0;
    CHECK(!DescribeExecutionChanges(history, 0).verifiedSingleStep);
    history.tid = 3; history.is32 = true;
    before.regs.rax = 0x100000001; after.regs.rax = 1;
    after.regs.r8 = 7;
    CHECK(DescribeExecutionChanges(history, 0).registers.empty());
    after.regs.rflags |= 0x40;
    changes = DescribeExecutionChanges(history, 0);
    CHECK(changes.registers.size() == 1 && changes.registers[0].after == 0x40);
    CHECK(!DescribeExecutionChanges(history, 1).hasAfter);
    CHECK(!DescribeExecutionChanges(history, SIZE_MAX).hasAfter);
    // Displayed register observations use real capture revisions, never RIP as
    // a proxy for a debugger stop or a claim of single-instruction execution.
    RegisterObservationState observed;
    DbgSnapshot snapshot;
    snapshot.state = DbgState::Paused;
    snapshot.pid = 7; snapshot.sessionGeneration = 11; snapshot.activeTid = 13;
    snapshot.controlEpoch = 17; snapshot.stopGeneration = 19; snapshot.registersValid = true;
    snapshot.threads.push_back({13, 0, false, 23});
    snapshot.regs.rip = 0; // VA zero is a valid captured context.
    snapshot.regs.rax = 1;
    observed.observe(snapshot);
    CHECK(!observed.matches(snapshot) && !observed.hasPrevious); // revision unavailable
    snapshot.registerObservationRevision = 1;
    observed.observe(snapshot);
    CHECK(observed.matches(snapshot) && !observed.hasPrevious);
    snapshot.regs.rax = 2; ++snapshot.registerObservationRevision;
    observed.observe(snapshot);
    CHECK(observed.changed(snapshot, &Registers::rax));
    CHECK(observed.before(&Registers::rax) == 1 && observed.after(&Registers::rax) == 2);
    observed.observe(snapshot); // repaint does not consume the before value
    CHECK(observed.changed(snapshot, &Registers::rax) && observed.before(&Registers::rax) == 1);
    ++snapshot.stackRevision; observed.observe(snapshot); // refreshing the backtrace is not a new context
    CHECK(observed.changed(snapshot, &Registers::rax));
    ++snapshot.registerObservationRevision; observed.observe(snapshot); // identical next stop clears old change
    CHECK(observed.hasPrevious && !observed.changed(snapshot, &Registers::rax));
    snapshot.regs.rflags ^= 0x10100; ++snapshot.registerObservationRevision; observed.observe(snapshot);
    CHECK(!observed.changed(snapshot, &Registers::rflags));
    snapshot.regs.rflags ^= 0x40; ++snapshot.registerObservationRevision; observed.observe(snapshot);
    CHECK(observed.changed(snapshot, &Registers::rflags));
    CHECK(observed.before(&Registers::rflags) == 0 && observed.after(&Registers::rflags) == 0x40);
    snapshot.state = DbgState::Running; observed.observe(snapshot);
    CHECK(!observed.matches(snapshot) && !observed.hasPrevious);
    snapshot.state = DbgState::Paused; observed.observe(snapshot); // stale capture cannot manufacture another observation
    CHECK(!observed.hasPrevious);
    ++snapshot.registerObservationRevision; snapshot.regs.rax = 3; observed.observe(snapshot);
    CHECK(observed.changed(snapshot, &Registers::rax) && observed.before(&Registers::rax) == 2);
    ++snapshot.activeTid; snapshot.threads.front().tid = snapshot.activeTid;
    ++snapshot.registerObservationRevision; observed.observe(snapshot);
    CHECK(!observed.hasPrevious && !observed.changed(snapshot, &Registers::rax));
    ++snapshot.sessionGeneration; observed.observe(snapshot);
    CHECK(!observed.hasPrevious && observed.matches(snapshot));
    snapshot.is32 = true; snapshot.regs.rax = 0x100000001; observed.observe(snapshot);
    CHECK(!observed.hasPrevious);
    snapshot.regs.rax = 1; snapshot.regs.r8 = 123; ++snapshot.registerObservationRevision;
    observed.observe(snapshot);
    CHECK(!observed.changed(snapshot, &Registers::rax) && !observed.changed(snapshot, &Registers::r8));
    snapshot.regs.rax = 2; ++snapshot.registerObservationRevision; observed.observe(snapshot);
    CHECK(observed.before(&Registers::rax) == 1 && observed.after(&Registers::rax) == 2);
    DbgSnapshot stale = snapshot; ++stale.registerObservationRevision;
    CHECK(!observed.matches(stale) && !observed.changed(stale, &Registers::rax));
    const uint64_t capturedRevision = snapshot.registerObservationRevision;
    snapshot.registerObservationRevision = 0; observed.observe(snapshot);
    CHECK(!observed.matches(snapshot) && !observed.hasPrevious);
    snapshot.registerObservationRevision = capturedRevision + 1; observed.observe(snapshot);
    CHECK(observed.matches(snapshot) && !observed.hasPrevious);
    snapshot.regs.rax = 4; ++snapshot.registerObservationRevision; observed.observe(snapshot);
    CHECK(observed.changed(snapshot, &Registers::rax));
    ++snapshot.controlEpoch; observed.observe(snapshot);
    CHECK(observed.matches(snapshot) && !observed.hasPrevious);
    snapshot.regs.rax = 5; ++snapshot.registerObservationRevision; observed.observe(snapshot);
    ++snapshot.threads.front().incarnation; observed.observe(snapshot);
    CHECK(observed.matches(snapshot) && !observed.hasPrevious);
    snapshot.threads.front().incarnation = 0; observed.observe(snapshot);
    CHECK(!observed.matches(snapshot) && !observed.hasPrevious);
    snapshot.threads.front().incarnation = 29; observed.observe(snapshot);
    snapshot.registersValid = false; observed.observe(snapshot);
    CHECK(!observed.matches(snapshot) && !observed.hasPrevious);
    snapshot.registersValid = true; observed.observe(snapshot);
    CHECK(observed.matches(snapshot) && !observed.hasPrevious);
    snapshot.cleanupOnly = true; observed.observe(snapshot);
    CHECK(!observed.matches(snapshot) && !observed.hasPrevious);
    snapshot.cleanupOnly = false; observed.observe(snapshot);
    CHECK(observed.matches(snapshot) && !observed.hasPrevious);
    snapshot.state = DbgState::Detached; observed.observe(snapshot);
    CHECK(!observed.matches(snapshot) && !observed.hasPrevious);
    std::printf("execution_changes_test: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
