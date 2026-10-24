#pragma once
#include "AnalysisOutputs.h"
#include "AnalysisCache.h"
#include <atomic>
#include <functional>

namespace ds {
struct AnalysisExecutionRequest {
        std::shared_ptr<const BinaryFile> bin;
        DecoderConfig     decoder;
        uint32_t          kinds  = 0;
        bool              guess  = false;
        uint64_t          epoch  = 0;
        uint64_t          modBase = 0;
        uint64_t          regionLo = 0, regionHi = 0;   // K_Synthesis / K_PathExplore target
        bool              regionValid = false;          // explicit because regionLo may be VA 0
        std::shared_ptr<const std::vector<uint64_t>> noreturnTargets;
        std::shared_ptr<const ProjectAnalysisOverrides> analysisOverrides;
        uint64_t          orderedPatchDigest = 0;
        ListingAnalysisInputs listing;
        AnalysisTargetInputs target;
        template<class T> const T& targetInputs() const {
            static const T empty;
            const T* value = std::get_if<T>(&target);
            return value ? *value : empty;
        }
};
struct AnalysisExecutionContext {
    std::function<std::unique_ptr<IDisassembler>(const DecoderConfig&)> decoderFactory;
    AnalysisCache& cache;
    std::function<bool()> cancelled;
    std::function<bool(const BinaryFile&, const std::function<bool()>&, uint64_t&)> imageDigest;
    std::function<void(uint32_t, uint32_t)> phase;
    std::function<void(AnalysisResult&&)> publish;
    std::function<void(const char*)> fail;
    std::atomic<uint32_t>& progress;
    std::atomic<uint64_t>& cacheHits;
    std::atomic<uint64_t>& cacheMisses;
};
void ExecuteAnalysisPasses(const AnalysisExecutionRequest& request,
                           AnalysisExecutionContext& context);
} // namespace ds
