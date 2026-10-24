#include "ActionCapture.h"
#include <set>

namespace ds {
bool ValidateActionCapturePlan(const ActionCapturePlan& plan, bool is32, std::string* error) {
    auto fail = [&](const char* message) { if (error) *error = message; return false; };
    if (error) error->clear();
    const auto& module = plan.expectedModule;
    if (plan.documentIdentity.empty() || !plan.documentId || !plan.documentImageGeneration || !plan.documentImageRevision ||
        !module.base || !module.size || module.path.empty() || !module.loadGeneration ||
        module.base > UINT64_MAX - module.size)
        return fail("Action capture requires an exact document and live module binding");
    if (plan.sites.empty() && plan.watches.empty()) return fail("Select functions or a value to observe");
    if (plan.sites.size() > kActionCaptureSiteCap || plan.watches.size() > 4 ||
        !plan.durationMs || plan.durationMs > kActionCaptureDurationMs ||
        plan.actionLabel.size() > 256 || plan.documentIdentity.size() > 256)
        return fail("Action capture exceeds its site, duration, or text limits");
    std::set<uint64_t> functions, sites, watches;
    for (const auto& site : plan.sites) {
        if (!ValidCodeByteSignature(site.signature) || site.signature.length > 15 ||
            site.moduleRva >= module.size || site.signature.length > module.size - site.moduleRva ||
            site.functionRva >= module.size || site.label.size() > 256 ||
            !sites.insert(site.moduleRva).second ||
            (site.kind != ActionCaptureSiteKind::FunctionEntry && site.kind != ActionCaptureSiteKind::Write &&
             site.kind != ActionCaptureSiteKind::Call && site.kind != ActionCaptureSiteKind::Return))
            return fail("Action capture contains an invalid or duplicate instruction site");
        functions.insert(site.functionRva);
    }
    if (functions.size() > kActionCaptureFunctionCap) return fail("Select at most 16 functions per capture");
    for (const auto& watch : plan.watches) {
        if ((watch.size != 1 && watch.size != 2 && watch.size != 4 && watch.size != 8) ||
            (is32 && watch.size == 8) || watch.address % watch.size ||
            watch.address > UINT64_MAX - watch.size ||
            (is32 && (watch.address > UINT32_MAX || watch.size - 1 > UINT32_MAX - watch.address)) ||
            watch.label.size() > 256 || !watches.insert(watch.address).second)
            return fail("Watched values need unique aligned addresses and a supported scalar width");
    }
    return true;
}
} // namespace ds
