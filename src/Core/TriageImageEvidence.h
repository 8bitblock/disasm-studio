#pragma once
// Internal image facts for one synchronous triage invocation. These owners do
// not schedule, cache or publish; the existing executor retains that authority.
#include "AnalysisTriagePass.h"
#include "BinaryFile.h"
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace ds::detail {
class TriageFactSource;
using TriageSourceOwner=std::shared_ptr<const TriageFactSource>;
class TriageFactSource {
    AnalysisTriageInputs inputs_;
    uint64_t revision_;
    explicit TriageFactSource(const AnalysisTriageInputs& inputs)
        : inputs_(inputs), revision_(inputs.bin->imageRevision()) {}
    friend TriageSourceOwner CaptureTriageSource(const AnalysisTriageInputs&);
public:
    TriageFactSource(const TriageFactSource&)=delete;
    // Const prerequisite projections retain the existing executor's provenance;
    // the source object's identity additionally prevents cross-invocation joins.
    const AnalysisTriageInputs& inputs() const { return inputs_; }
    const std::shared_ptr<const BinaryFile>& image() const { return inputs_.bin; }
    uint64_t imageRevision() const { return revision_; }
};
TriageSourceOwner CaptureTriageSource(const AnalysisTriageInputs&);
void RequireTriageSource(const TriageSourceOwner& actual,const TriageSourceOwner& expected);

struct TriageFactCancelled {};
class TriageFactPoll {
    const std::function<bool()>& cancelled_;
    size_t examined_=0;
public:
    explicit TriageFactPoll(const std::function<bool()>& cancelled):cancelled_(cancelled) {}
    void checkpoint() const { if(cancelled_ && cancelled_()) throw TriageFactCancelled{}; }
    void tick() { if((examined_++ & 63u)==0) checkpoint(); }
};

// Mutable reducer inputs are values owned by the coordinator, never shared
// report outputs. Their raw byte/xref views are pinned by this exact source.
struct TriageSeedInputs {
    TriageSourceOwner source;
    CrackmeTriageInput input;
    size_t retainedOwnershipRanges=0;
};
TriageSeedInputs BuildTriageSeedInputs(const TriageSourceOwner&,
    const std::function<bool()>& cancelled,CrackmeTriageLimits limits={});

struct AuthorizationOwnershipRange {
    uint64_t lo=0,hi=0,owner=0;
    std::string name;
};
struct TriageImageEvidence {
    TriageSourceOwner source;
    std::vector<AuthorizationOwnershipRange> ownership;
    std::unordered_set<uint64_t> candidateAddresses;
    std::unordered_map<uint64_t,std::string> namesByVA,stringsByVA;
    std::unordered_map<uint64_t,CrackmeLiteralEncoding> stringEncodingByVA;
    std::unordered_map<uint64_t,bool> stringTruncatedByVA;
    std::unordered_set<uint64_t> internalFunctionEntries;
    std::unordered_map<uint64_t,std::unordered_set<uint64_t>> fanoutCallers;
    bool eligible=false,functionOwnershipComplete=false;
    bool candidateFunctionsTruncated=false,networkCandidateNeighborhoodTruncated=false;
    bool predicateCandidateDiscoveryTruncated=false;
    size_t candidateFunctionsAvailable=0;
    bool ownerOf(const TriageSourceOwner& expected,uint64_t address,
        uint64_t& owner,std::string& name) const;
};
struct TriageImageSetup {
    std::shared_ptr<const TriageImageEvidence> facts;
    AuthorizationAnalysisInput authorization;
};
TriageImageSetup BuildTriageImageEvidence(const TriageSourceOwner&,const TriageSeedInputs&,
    const CrackmeTriageReport& initial,const std::function<bool()>& cancelled,
    AuthorizationAnalysisLimits limits={});
} // namespace ds::detail
