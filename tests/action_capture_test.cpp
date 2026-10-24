#include "Core/ActionCapture.h"
#include <cassert>
#include <iostream>
using namespace ds;
static ActionCapturePlan validPlan() {
    ActionCapturePlan plan;
    plan.documentIdentity = "fixture"; plan.documentId = 1; plan.documentImageGeneration = 2; plan.documentImageRevision = 1;
    plan.expectedModule = {0x10000,0x2000,"fixture.exe","C:\\fixture.exe",3};
    ActionCaptureSite site;
    site.signature.length = 1; site.signature.expected[0] = 0x90; site.signature.compareMask[0] = 0xff;
    plan.sites.push_back(site);
    return plan;
}
int main() {
    assert(!ActionCaptureEvent{}.registersValid);
    auto plan = validPlan();
    std::string error;
    assert(ValidateActionCapturePlan(plan,false,&error) && error.empty()); // RVA zero is valid
    plan.scopeLimited=true; assert(ValidateActionCapturePlan(plan,false)); plan.scopeLimited=false;
    auto bad = plan; bad.expectedModule.loadGeneration = 0;
    assert(!ValidateActionCapturePlan(bad,false,&error) && !error.empty());
    bad = plan; bad.documentImageGeneration = 0; assert(!ValidateActionCapturePlan(bad,false));
    bad = plan; bad.documentImageRevision = 0; assert(!ValidateActionCapturePlan(bad,false));
    bad = plan; bad.sites[0].signature.compareMask[0] = 0; assert(!ValidateActionCapturePlan(bad,false));
    bad = plan; bad.sites[0].moduleRva = 0x2000; assert(!ValidateActionCapturePlan(bad,false));
    bad = plan; bad.sites.push_back(bad.sites.front()); assert(!ValidateActionCapturePlan(bad,false));
    bad = plan; bad.durationMs = 30001; assert(!ValidateActionCapturePlan(bad,false));
    bad = plan; bad.durationMs = 0; assert(!ValidateActionCapturePlan(bad,false));
    bad = plan; bad.sites.clear(); assert(!ValidateActionCapturePlan(bad,false));
    plan.watches.push_back({0x20000,8,"counter"});
    assert(ValidateActionCapturePlan(plan,false));
    assert(!ValidateActionCapturePlan(plan,true));
    plan.watches[0].size = 4; assert(ValidateActionCapturePlan(plan,true));
    bad = plan; ++bad.watches[0].address; assert(!ValidateActionCapturePlan(bad,false));
    bad = plan; bad.watches[0].address = UINT64_MAX-3; assert(!ValidateActionCapturePlan(bad,false));
    bad = plan; bad.watches.push_back(bad.watches.front()); assert(!ValidateActionCapturePlan(bad,false));
    bad = plan; bad.watches[0].address = 0x100000000ull; assert(!ValidateActionCapturePlan(bad,true));
    bad = plan; bad.sites.clear(); assert(ValidateActionCapturePlan(bad,false)); // value-only capture
    bad = plan;
    for (size_t i=1; i<64; ++i) { auto site=plan.sites.front(); site.moduleRva=i; site.kind=ActionCaptureSiteKind::Call; bad.sites.push_back(site); }
    assert(ValidateActionCapturePlan(bad,false));
    { auto site=plan.sites.front(); site.moduleRva=64; bad.sites.push_back(site); }
    assert(!ValidateActionCapturePlan(bad,false));
    bad = plan;
    for (size_t i=1; i<17; ++i) { auto site=plan.sites.front(); site.moduleRva=i; site.functionRva=i; bad.sites.push_back(site); }
    assert(!ValidateActionCapturePlan(bad,false));
    std::cout << "action_capture_test: all checks passed\n";
}
