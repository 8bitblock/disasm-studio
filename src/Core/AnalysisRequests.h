#pragma once
#include "AnalysisPass.h"
#include "AnalysisJobs.h"
#include "Decompiler.h"
#include <memory>
#include <variant>

namespace ds {
class BinaryFile;
struct ProjectAnalysisOverrides;
struct ValueOriginRequest;
struct StringActionTraceRequest;
struct BehaviorTraceRequest;
struct BehaviorSearchRequest;

// Submission occurs on the image owner; AnalysisService captures an owned
// immutable image before returning. This pointer never reaches a worker.
struct AnalysisRequestSource {
    const BinaryFile* binary = nullptr;
    DecoderConfig decoder;
    uint64_t epoch = 0;
    uint64_t moduleBase = 0;
    bool guessNames = false;
    std::shared_ptr<const ProjectAnalysisOverrides> authority;
    uint64_t orderedPatchDigest = 0;
    std::shared_ptr<const std::vector<uint64_t>> noreturnTargets;
};

struct AnalysisRegion {
    uint64_t begin = 0, end = 0;
    bool valid = false; // VA zero is a normal address
};

struct DecompileAnalysisInputs {
    std::shared_ptr<const DecompileNameMap> names;
    std::string signature;
    std::shared_ptr<const FunctionPrototype> prototype;
    std::shared_ptr<const DecompileBindingContext> bindings;
    std::shared_ptr<const TypeRegistry> typeRegistry;
    uint64_t context = 0;
    std::shared_ptr<const std::vector<FunctionChunk>> chunks;
    bool ownershipTruncated = false;
    bool bypassCache = false;
    DecompileRepresentationLevel representation = DecompileRepresentationLevel::High;
};

struct ListingAnalysisInputs {
    std::shared_ptr<const ListingLayout> layout;
    std::shared_ptr<const std::vector<StrResult>> strings;
    std::shared_ptr<const CodeDataMap> codeData;
    uint64_t revision = 0;
};

struct DecompileAnalysisRequest {
    AnalysisRequestSource source;
    AnalysisRegion region;
    DecompileAnalysisInputs inputs;
};

struct ImageAnalysisRequest {
    AnalysisRequestSource source;
    uint32_t passes = 0;
    ListingAnalysisInputs listing;
};

struct ListingPrefixAnalysisInputs {
    // readBytes is the contiguous code-only extent from region.begin, including
    // bounded lookahead. Zero permits no read; callers must provide ownership.
    uint64_t pageBase = 0, topologyGeneration = 0, requestId = 0, readBytes = 0;
};
struct ValueOriginAnalysisInputs { std::shared_ptr<const ValueOriginRequest> request; };
struct StringActionAnalysisInputs {
    std::shared_ptr<const StringActionTraceRequest> request;
    std::shared_ptr<const std::vector<FuncResult>> functions;
};
struct BehaviorAnalysisInputs {
    std::shared_ptr<const BehaviorTraceRequest> request;
    std::shared_ptr<const std::vector<FuncResult>> functions;
};
struct BehaviorSearchAnalysisInputs {
    std::shared_ptr<const BehaviorSearchRequest> request;
    std::shared_ptr<const std::vector<FuncResult>> functions;
    std::shared_ptr<const std::vector<StrResult>> strings;
    uint64_t generation = 0;
};

struct SynthesisAnalysisInputs { uint64_t requestId = 0; };

// A job cannot accidentally carry another selected view's payload. Shared
// image/listing facts remain outside this variant for whole-image coalescing.
using AnalysisTargetInputs = std::variant<std::monostate, DecompileAnalysisInputs,
    ListingPrefixAnalysisInputs, ValueOriginAnalysisInputs,
    StringActionAnalysisInputs, BehaviorAnalysisInputs, BehaviorSearchAnalysisInputs, SynthesisAnalysisInputs>;

// Named request contract for composing passes. Admission validates the target
// family before snapshot capture; consumers never infer a target from VA zero.
struct AnalysisRequest {
    AnalysisRequestSource source;
    uint32_t passes = 0;
    AnalysisRegion region;
    ListingAnalysisInputs listing;
    AnalysisTargetInputs target;
};

} // namespace ds
