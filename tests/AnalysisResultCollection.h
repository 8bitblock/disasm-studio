#pragma once
#include "../src/Core/AnalysisService.h"
#include <map>
#include "TriageReportBaseline.h"

// Test-only collection of distinct deliveries, for assertions spanning several
// completed passes. Production transports exactly one typed payload per event.
struct AnalysisResultCollection : ds::AnalysisResult {
    std::map<uint32_t, ds::AnalysisPayload> completed;
    AnalysisResultCollection() = default;
    AnalysisResultCollection(ds::AnalysisResult value) { replace(std::move(value)); }
    void replace(ds::AnalysisResult value) {
        completed.clear();
        static_cast<ds::AnalysisResult&>(*this) = std::move(value);
        completed.emplace(pass(), std::move(payload));
    }
    template<class T> bool has() const {
        const auto found = completed.find(T::kind);
        return found != completed.end() && std::holds_alternative<T>(found->second);
    }
    template<class T> T& as() {
        auto& item = completed[T::kind];
        if (!std::holds_alternative<T>(item)) item.template emplace<T>();
        return std::get<T>(item);
    }
    template<class T> const T& as() const {
        const auto found = completed.find(T::kind);
        static const T empty;
        return found != completed.end() && std::holds_alternative<T>(found->second)
            ? std::get<T>(found->second) : empty;
    }
    template<class T> T& set(T value = {}) {
        return completed[T::kind].template emplace<T>(std::move(value));
    }
    std::shared_ptr<const ds::CodeDataMap> classification() const {
        if (has<ds::FunctionsAnalysisOutput>()) return as<ds::FunctionsAnalysisOutput>().codeData;
        if (has<ds::XrefAnalysisOutput>()) return as<ds::XrefAnalysisOutput>().codeData;
        return {};
    }
};
inline bool TakeAnalysis(ds::AnalysisService& service, AnalysisResultCollection& output) {
    ds::AnalysisResult result;
    do {
        if (!service.tryTakeBulk(result)) return false;
        // Legacy aggregate assertions collect final pass facts. Initial-layout
        // ordering is tested through the direct publication API.
    } while (result.has<ds::ListingAnalysisOutput>() &&
             result.as<ds::ListingAnalysisOutput>().initial);
    if(result.has<ds::TriageAnalysisOutput>()) triage_baseline::Observe(result.as<ds::TriageAnalysisOutput>().crackmeTriage);
    output.replace(std::move(result));
    return true;
}
inline size_t EstimateAnalysisResultBytes(const AnalysisResultCollection& values) {
    size_t bytes = sizeof(ds::AnalysisResult);
    for (const auto& [pass, payload] : values.completed) {
        bytes += std::visit([](const auto& output) -> size_t {
            using T = std::decay_t<decltype(output)>;
            if constexpr (std::is_same_v<T, std::monostate>) return 0;
            else return ds::EstimateAnalysisOutputBytes(output);
        }, payload);
    }
    return bytes;
}
