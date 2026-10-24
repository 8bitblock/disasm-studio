#pragma once
#include "TypeSystem.h"
#include <functional>
#include <memory>

namespace ds {
class BinaryFile;
class IDisassembler;
struct FuncResult;
struct GameKnowledgeReport {
    bool matched = false;
    bool complete = true;
    std::string title;
    std::string status;
    std::vector<std::string> evidence;
    TypeRegistry proposedTypes;
    uint64_t consumerVA = 0;
    uint64_t functionVA = 0;
    uint64_t sourceRevision = 0;
    uint64_t typeDigest = 0;
};
// Worker-only, borrowed image protected by AnalysisService's mutation barrier.
// Known labels require independent unique executable signatures and exact
// instruction boundaries in an owned function. No filename is trusted.
GameKnowledgeReport RecognizeGameKnowledge(const BinaryFile& binary,
    IDisassembler& decoder, const std::vector<FuncResult>& functions,
    const TypeRegistry& types, const std::function<bool()>& cancelled = {});
} // namespace ds
