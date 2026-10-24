#pragma once
#include "TriageImageEvidence.h"
#include <exception>

namespace ds::detail {
// Per-producer work/publication ceilings, independent of result-cache limits.
// Extracted adapters poll at most every 64 examined rows/fields plus boundaries.
// Delegated pure reducers keep their existing byte/graph limits and callbacks;
// their callbacks charge the same producer work counter.
// Retained bytes exclude shared prerequisites and are checked before delivery.
// Queue/alias admission caps separately bound transient search cardinalities;
// this does not claim an allocator-wide scratch or process-RSS ceiling.
struct TriageReducerLimits {
    size_t maxPolls=1024*1024;
    size_t maxRetainedBytes=64*1024*1024;
};
struct TriageReducerUsage {size_t polls=0,retainedBytes=0;};
struct TriageEvidenceBudgetExceeded : std::exception {
    const char* reason;
    explicit TriageEvidenceBudgetExceeded(const char* value):reason(value){}
    const char* what() const noexcept override {return reason;}
};
class TriageReducerWork {
    const std::function<bool()>& cancelled_;
    TriageReducerLimits limits_;
    size_t polls_=0;
    std::function<bool()> checkpoint_;
    TriageFactPoll poll_;
public:
    TriageReducerWork(const std::function<bool()>& cancelled,TriageReducerLimits limits)
        :cancelled_(cancelled),limits_(limits),checkpoint_([this] {
            if(cancelled_ && cancelled_()) return true;
            if(polls_>=limits_.maxPolls)
                throw TriageEvidenceBudgetExceeded("triage reducer work budget exhausted");
            ++polls_;return false;
        }),poll_(checkpoint_) {}
    TriageFactPoll& poll() noexcept {return poll_;}
    TriageReducerUsage finish(size_t retainedBytes) const {
        if(retainedBytes>limits_.maxRetainedBytes)
            throw TriageEvidenceBudgetExceeded("triage reducer retained storage budget exhausted");
        return {polls_,retainedBytes};
    }
};
} // namespace ds::detail
