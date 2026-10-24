#include "ModuleRegistry.h"

#include "AnalysisService.h"

#include <utility>

namespace ds {

ModuleAnalysisRoute ModuleRegistry::applyAnalysisResult(AnalysisResult&& result) {
    if (!result.moduleBase) return ModuleAnalysisRoute::Ignored;
    LoadedModule* module = byBase(result.moduleBase);
    if (!module || !module->analyzing || !module->analysisEpoch ||
        module->analysisEpoch != result.epoch)
        return ModuleAnalysisRoute::Ignored;

    if (result.has<AnalysisFailure>()) {
        module->analyzing = false;
        module->analysisComplete = false;
        module->analysisError = result.as<AnalysisFailure>().failure.empty()
                              ? "unknown module-analysis worker error"
                              : std::move(result.as<AnalysisFailure>().failure);
        constexpr size_t kMaxStoredFailure = 1024;
        if (module->analysisError.size() > kMaxStoredFailure)
            module->analysisError.resize(kMaxStoredFailure);
        return ModuleAnalysisRoute::Failed;
    }

    bool applied = false;
    if (result.has<StringsAnalysisOutput>()) {
        module->cache.strings = std::move(result.as<StringsAnalysisOutput>().strings);
        module->cache.stringsTruncated = result.as<StringsAnalysisOutput>().stringsTruncated;
        module->cache.stringsValid = true;
        applied = true;
    }
    if (result.has<FunctionsAnalysisOutput>()) {
        module->cache.functions = std::move(result.as<FunctionsAnalysisOutput>().functions);
        module->cache.summary = std::move(result.as<FunctionsAnalysisOutput>().summary);
        module->cache.codeData = std::move(result.classification());
        module->cache.funcsValid = true;
        applied = true;
    }
    if (result.has<ListingAnalysisOutput>()) {
        module->cache.listRows = std::move(result.as<ListingAnalysisOutput>().listRows);
        module->cache.listingCodeBytes = result.as<ListingAnalysisOutput>().listingCodeBytes;
        module->cache.listingCodePages = result.as<ListingAnalysisOutput>().listingCodePages;
        module->cache.listingValid = true;
        applied = true;
    }
    if (result.has<XrefAnalysisOutput>()) {
        module->cache.xref = std::move(result.as<XrefAnalysisOutput>().xref);
        module->analyzing = false;
        module->analysisComplete = true;
        module->analysisError.clear();
        return ModuleAnalysisRoute::Completed;
    }
    return applied ? ModuleAnalysisRoute::Applied : ModuleAnalysisRoute::Ignored;
}

} // namespace ds
