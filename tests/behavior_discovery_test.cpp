#include "Core/BehaviorDiscovery.h"
#include <cmath>
#include <cstdio>
using namespace ds;
static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %d: %s\n", __LINE__, #x); ++failures; } } while (0)
static std::shared_ptr<PrismReport> report(uint64_t va, int self, uint64_t events, uint64_t stacks) {
    auto result = std::make_shared<PrismReport>();
    result->totalSamples = static_cast<int>(stacks);
    result->quality.collector = PrismCollectorKind::Etw;
    result->quality.sampledEvents = events; result->quality.samplesWithStacks = stacks;
    PrismFuncStat f; f.address = va; f.symbol = "fixture!candidate"; f.self = self; f.inclusive = self * 4;
    result->functions.push_back(f); return result;
}
int main() {
    BehaviorSampleTrial trial{{5000,report(0x1011,10,100,100)}, {15000,report(0x1022,30,300,300)}};
    const std::vector<BehaviorSampleRange> ranges{{0x1000,0x100,0x4000}};
    auto compared = CompareBehaviorActivity({trial},ranges);
    CHECK(compared.candidates.size() == 1 && compared.comparedTrials == 1);
    CHECK(compared.candidates[0].fileFunction && compared.candidates[0].address == 0x4000);
    CHECK(std::abs(compared.candidates[0].excessPerSecond) < 0.0001); // duration normalization
    trial.action.report = report(0x1022,15,300,150);
    compared = CompareBehaviorActivity({trial},ranges);
    CHECK(std::abs(compared.candidates[0].excessPerSecond) < 0.0001); // coverage normalization
    trial.action.report = report(0x1022,60,300,300);
    compared = CompareBehaviorActivity({trial,trial},ranges);
    CHECK(compared.candidates[0].supportingTrials == 2);
    CHECK(compared.candidates[0].comparedTrials == 2);
    CHECK(std::abs(compared.candidates[0].excessPerSecond - 2.0) < 0.0001);
    auto missing = trial; missing.baseline.report = report(0x1000,2,100,0);
    compared = CompareBehaviorActivity({missing},ranges);
    CHECK(compared.candidates.empty() && compared.partial && compared.comparedTrials == 0);
    auto mismatch = trial; auto fallback = report(0x1022,20,300,300);
    fallback->quality.collector = PrismCollectorKind::SuspendWalk; mismatch.action.report = fallback;
    CHECK(CompareBehaviorActivity({mismatch},ranges).comparedTrials == 0);
    compared = CompareBehaviorActivity({trial},{{0x1000,0x100,0x4000},{0x1000,0x100,0x5000}});
    CHECK(!compared.candidates[0].fileFunction); // conflicting function ownership
    auto later = trial; later.action.report = report(0x2010,60,300,300);
    compared = CompareBehaviorActivity({trial,later},{{0x1000,0x100,0x4000},{0x2000,0x100,0x5000}});
    bool sawLate = false;
    for (const auto& c : compared.candidates) if(c.address == 0x5000) {
        sawLate = true; CHECK(c.comparedTrials == 2); CHECK(std::abs(c.actionPerSecond - 2.0) < 0.0001);
    }
    CHECK(sawLate); // absent prior-window function still has prior exposure
    auto lost = trial; auto lossy = report(0x1022,15,150,150); lossy->quality.lostEvents = 150;
    lost.action.report = lossy; compared = CompareBehaviorActivity({lost},ranges);
    CHECK(std::abs(compared.candidates[0].excessPerSecond) < 0.0001);
    CHECK(CompareBehaviorActivity({}).candidates.empty());
    auto rolling = trial; auto retained = report(0x1022,15,300,300); retained->totalSamples=150;
    rolling.action.report=retained; compared=CompareBehaviorActivity({rolling},ranges);
    CHECK(compared.partial && std::abs(compared.candidates[0].excessPerSecond)<0.0001);
    BehaviorOperation op; op.exact=true;op.kind=BehaviorOperationKind::Increment;
    op.field={0x4000,"@4000:ecx;",0x20,32,{{"@4000:edx;",4}},false,true};
    op.functionVA=0x4000;op.instructionVA=0x4010;
    ActionCaptureEvent event;event.kind=ActionCaptureEventKind::Write;event.writerKnown=event.completed=true;
    event.beforeValid=event.afterValid=true;event.addressComponentsValid=true;event.addressWidthBits=32;
    event.baseValue=0x10000;event.baseRegister="ecx";event.indexRegister="edx";event.indexValue=7;event.scale=4;
    event.displacement=0x20;event.memoryAddress=0x1003c;event.valueSize=4;event.sequence=9;
    BehaviorObservedElement observed;
    CHECK(BindBehaviorObservedElement(op,event,true,0x1003c,4,"Zen Ball",observed));
    CHECK(observed.family.indices.size()==1 && observed.machineIndexValid && observed.machineIndex==7);
    CHECK(observed.address==0x1003c && observed.label=="Zen Ball" && observed.operation=="increment");
    event.completed=false; CHECK(!BindBehaviorObservedElement(op,event,true,0x1003c,4,"Zen Ball",observed));
    event.completed=true;event.kind=ActionCaptureEventKind::HardwareWrite;
    CHECK(!BindBehaviorObservedElement(op,event,true,0x1003c,4,"Zen Ball",observed));
    event.kind=ActionCaptureEventKind::Write;event.indexValue=8;
    CHECK(!BindBehaviorObservedElement(op,event,true,0x1003c,4,"Zen Ball",observed));
    event.indexValue=7;CHECK(!BindBehaviorObservedElement(op,event,true,0x1003c,8,"Zen Ball",observed));
    std::vector<BehaviorSampleTrial> many(10,trial);
    compared = CompareBehaviorActivity(many,ranges);
    CHECK(compared.partial && compared.comparedTrials == 8);
    std::printf("behavior discovery: %d failures\n", failures);
    return failures ? 1 : 0;
}
