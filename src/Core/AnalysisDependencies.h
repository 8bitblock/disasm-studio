#pragma once
#include "AnalysisOutputs.h"
#include <tuple>

namespace ds {
// Execution-local facts. Consumers retain the same immutable typed owner as
// the cache; neither publication moves nor cache eviction can drain a dependency.
// These owners are released when execution yields; bounded cache reuse restores
// them on resumption without making queued jobs retain every large artifact.
class AnalysisDependenciesState {
public:
    template<class T> static constexpr bool retained =
        T::kind == K_Strings || T::kind == K_Funcs || T::kind == K_Xref ||
        T::kind == K_CallGraph || T::kind == K_Intent;
    template<class T> void retain(std::shared_ptr<const T> value) {
        if constexpr (retained<T>) std::get<std::shared_ptr<const T>>(outputs_) = std::move(value);
    }
    template<class T> std::shared_ptr<const T> owner() const {
        return std::get<std::shared_ptr<const T>>(outputs_);
    }
    template<class T> const T& optional() const {
        static const T empty;
        const auto& value = std::get<std::shared_ptr<const T>>(outputs_);
        return value ? *value : empty;
    }
private:
    std::tuple<std::shared_ptr<const StringsAnalysisOutput>,
        std::shared_ptr<const FunctionsAnalysisOutput>,
        std::shared_ptr<const XrefAnalysisOutput>,
        std::shared_ptr<const CallGraphAnalysisOutput>,
        std::shared_ptr<const IntentAnalysisOutput>> outputs_;
};
} // namespace ds
