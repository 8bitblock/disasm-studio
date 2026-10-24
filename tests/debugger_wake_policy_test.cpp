#include "Core/DebuggerWakePolicy.h"
#include <cstdio>
static int failures=0;
#define CHECK(...) do { if(!(__VA_ARGS__)) { ++failures; std::printf("FAIL %d: %s\n",__LINE__,#__VA_ARGS__); } } while(0)
int main() {
    using namespace ds;
    using namespace ds::debugger_detail;
    DebugWakeWitness wake;
    wake.session={{17,19},23}; wake.thread={wake.session.target,31,37}; wake.request=41;
    wake.start={{RuntimeVA{0x1000},0x1000,43},RuntimeVA{0x1200}};
    wake.breakpoints[0]={wake.start.module,RuntimeVA{0x1300}};
    wake.breakpoints[1]={{RuntimeVA{0x10000},0x1000,47},RuntimeVA{0x10300}};
    const auto proves=[&](const DebugWakeWitness& owner,DebugThreadIdentity thread,
        const DebugWakeExport& start,const DebugWakeExport& site,bool read) {
        return ProvesDebugWake(owner,wake.session,wake.request,thread,site.address,start,site,read);
    };
    CHECK(proves(wake,wake.thread,wake.start,wake.breakpoints[0],true));
    CHECK(proves(wake,wake.thread,wake.start,wake.breakpoints[1],true));
    CHECK(!proves(wake,wake.thread,wake.start,wake.breakpoints[0],false));
    CHECK(!proves({},wake.thread,wake.start,wake.breakpoints[0],true));
    auto thread=wake.thread; ++thread.incarnation;
    CHECK(!proves(wake,thread,wake.start,wake.breakpoints[0],true));
    thread=wake.thread; ++thread.tid;
    CHECK(!proves(wake,thread,wake.start,wake.breakpoints[0],true));
    auto start=wake.start; ++start.module.generation;
    CHECK(!proves(wake,wake.thread,start,wake.breakpoints[0],true));
    auto site=wake.breakpoints[0]; ++site.module.generation;
    CHECK(!proves(wake,wake.thread,wake.start,site,true));
    site=wake.breakpoints[0]; site.address=RuntimeVA{0x1400};
    CHECK(!proves(wake,wake.thread,wake.start,site,true));
    CHECK(!ProvesDebugWake(wake,wake.session,42,wake.thread,wake.breakpoints[0].address,wake.start,wake.breakpoints[0],true));
    CHECK(!ProvesDebugWake(wake,{wake.session.target,24},41,wake.thread,wake.breakpoints[0].address,wake.start,wake.breakpoints[0],true));
    auto target=wake.session; ++target.target.sessionGeneration;
    CHECK(!ProvesDebugWake(wake,target,41,wake.thread,wake.breakpoints[0].address,wake.start,wake.breakpoints[0],true));
    // A same-thread canonical address is still insufficient after the exact
    // helper witness was retired by exit/unload/control replacement.
    auto retired=wake; retired.request=0;
    CHECK(!proves(retired,wake.thread,wake.start,wake.breakpoints[0],true));
    retired=wake; retired.breakpoints={};
    CHECK(!proves(retired,wake.thread,wake.start,wake.breakpoints[0],true));
    std::printf("debugger_wake_policy_test: %s\n",failures?"FAILED":"passed");
    return failures?1:0;
}
