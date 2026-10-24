#include "Core/DebuggerCommands.h"
#include "Core/DebuggerWakePolicy.h"
#include <cstdio>

static int failures = 0;
#define CHECK(...) do { if (!(__VA_ARGS__)) { ++failures; std::printf("FAIL %d: %s\n",__LINE__,#__VA_ARGS__); } } while (0)
int main() {
    using namespace ds;
    const DebugSessionAuthority session{{17,19},23};
    DebugSoftwareBreakpointRequest request{session};
    request.edits.push_back(DebugSoftwareBreakpointCreate{RuntimeVA{0},DebugBreakpointModule{RuntimeVA{0},4096,5}});
    CHECK(ValidateDebugSoftwareBreakpointRequest(request));
    std::get<DebugSoftwareBreakpointCreate>(request.edits[0]).expectedLogicalByte = uint8_t{0};
    CHECK(ValidateDebugSoftwareBreakpointRequest(request));
    auto invalid = request;
    std::get<DebugSoftwareBreakpointCreate>(invalid.edits[0]).address = RuntimeVA{4096};
    CHECK(!ValidateDebugSoftwareBreakpointRequest(invalid));
    invalid=request;
    invalid.heldStop=DebugHeldStopIdentity{session,29,{session.target,31,37}};
    CHECK(ValidateDebugSoftwareBreakpointRequest(invalid));
    ++invalid.heldStop->session.controlEpoch;
    CHECK(!ValidateDebugSoftwareBreakpointRequest(invalid));
    const DebugSoftwareBreakpointId original{41,1,RuntimeVA{0}};
    CHECK(!(original==DebugSoftwareBreakpointId{42,1,RuntimeVA{0}}));
    CHECK(!(original==DebugSoftwareBreakpointId{41,1,RuntimeVA{1}}));
    CHECK(original.valid());
    invalid = request;
    std::get<DebugSoftwareBreakpointCreate>(invalid.edits[0]).condition.reserve(kDebugSoftwareBreakpointMaxRequestBytes);
    CHECK(!ValidateDebugSoftwareBreakpointRequest(invalid));
    invalid = request; invalid.edits.reserve(kDebugSoftwareBreakpointMaxRequestBytes);
    CHECK(!ValidateDebugSoftwareBreakpointRequest(invalid));
    invalid = request; invalid.edits[0] = DebugSoftwareBreakpointRemove{};
    CHECK(!ValidateDebugSoftwareBreakpointRequest(invalid));
    invalid = request;
    std::get<DebugSoftwareBreakpointCreate>(invalid.edits[0]).condition = std::string("a\0b",3);
    CHECK(!ValidateDebugSoftwareBreakpointRequest(invalid));

    DebugCommandJournal journal;
    const auto admitted = journal.admit(request); CHECK(admitted);
    CHECK(journal.beginSoftwareBreakpoint(admitted.id));
    auto report = std::make_shared<DebugSoftwareBreakpointReport>();
    report->rowCount = report->completedRows = 1;
    auto& row = report->rows[0];
    row.breakpoint = {admitted.id,1}; row.address = RuntimeVA{0}; row.addressKnown = true;
    row.present = row.enabled = row.originalKnown = row.attempted = true;
    row.configurationRevision = 1; row.physical = DebugSoftwareBreakpointPhysical::Armed;
    row.effect = DebugSoftwareBreakpointEffect::RecoveryRequired;
    CHECK(journal.softwareBreakpointRecovering(admitted.id,DebugCommandError::RollbackFailed));
    CHECK(!journal.completeSoftwareBreakpoint(admitted.id,DebugCommandOutcome::Failed,DebugCommandError::RollbackFailed,report));
    CHECK(!journal.observe(admitted.id).terminal());
    row.effect = DebugSoftwareBreakpointEffect::Applied;
    CHECK(journal.completeSoftwareBreakpoint(admitted.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,report));
    CHECK(journal.observe(admitted.id).effect == DebugCommandEffect::SoftwareBreakpointApplied);
    CHECK(!journal.completeSoftwareBreakpoint(admitted.id,DebugCommandOutcome::Cancelled,DebugCommandError::None,report));

    request.edits.push_back(DebugSoftwareBreakpointEnabled{{admitted.id,1},false});
    const auto partial = journal.admit(request); CHECK(partial && journal.beginSoftwareBreakpoint(partial.id));
    report = std::make_shared<DebugSoftwareBreakpointReport>();
    report->rowCount = report->completedRows = 2;
    report->rows[0].effect = DebugSoftwareBreakpointEffect::Unchanged;
    report->rows[0].error = DebugCommandError::ModuleChanged;
    report->rows[1] = row; report->rows[1].enabled = false;
    report->rows[1].physical = DebugSoftwareBreakpointPhysical::Disabled;
    CHECK(!journal.completeSoftwareBreakpoint(partial.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,report));
    CHECK(journal.completeSoftwareBreakpoint(partial.id,DebugCommandOutcome::Failed,DebugCommandError::ModuleChanged,report));
    CHECK(journal.observe(partial.id).effect == DebugCommandEffect::SoftwareBreakpointPartiallyApplied);

    using namespace ds::debugger_detail;
    DebugWakeWitness wake;
    wake.session=session; wake.thread={session.target,31,37}; wake.request=41;
    wake.start={{RuntimeVA{0x1000},0x1000,43},RuntimeVA{0x1200}};
    wake.breakpoints[0]={wake.start.module,RuntimeVA{0x1300}};
    wake.breakpoints[1]={{RuntimeVA{0x10000},0x1000,47},RuntimeVA{0x10300}};
    const auto proves = [&](const DebugWakeWitness& candidate,DebugThreadIdentity thread,
        const DebugWakeExport& start,const DebugWakeExport& bp,bool complete) {
        return ProvesDebugWake(candidate,session,41,thread,bp.address,start,bp,complete);
    };
    CHECK(proves(wake,wake.thread,wake.start,wake.breakpoints[0],true));
    CHECK(proves(wake,wake.thread,wake.start,wake.breakpoints[1],true));
    CHECK(!proves(wake,wake.thread,wake.start,wake.breakpoints[0],false));
    auto thread=wake.thread; ++thread.incarnation;
    CHECK(!proves(wake,thread,wake.start,wake.breakpoints[0],true));
    auto start=wake.start; ++start.module.generation;
    CHECK(!proves(wake,wake.thread,start,wake.breakpoints[0],true));
    auto bp=wake.breakpoints[0]; ++bp.module.generation;
    CHECK(!proves(wake,wake.thread,wake.start,bp,true));
    bp=wake.breakpoints[0]; bp.address=RuntimeVA{0x1400};
    CHECK(!proves(wake,wake.thread,wake.start,bp,true));
    CHECK(!ProvesDebugWake(wake,session,42,wake.thread,wake.breakpoints[0].address,wake.start,wake.breakpoints[0],true));
    CHECK(!ProvesDebugWake(wake,{session.target,24},41,wake.thread,wake.breakpoints[0].address,wake.start,wake.breakpoints[0],true));
    std::printf("debugger_breakpoint_command_policy_test: %s\n",failures?"FAILED":"passed");
    return failures?1:0;
}
