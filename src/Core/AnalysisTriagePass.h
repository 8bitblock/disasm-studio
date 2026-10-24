#pragma once
#include "AnalysisOutputs.h"
namespace ds {
struct AnalysisTriageInputs {
    std::shared_ptr<const BinaryFile> bin;
    DecoderConfig decoder;
    std::shared_ptr<const StringsAnalysisOutput> strings;
    std::shared_ptr<const FunctionsAnalysisOutput> functions;
    std::shared_ptr<const XrefAnalysisOutput> xrefs;
    std::shared_ptr<const CallGraphAnalysisOutput> calls;
    std::shared_ptr<const IntentAnalysisOutput> intent;
    NoreturnCallResolver noreturn;
};
TriageAnalysisOutput ExecuteTriageAnalysis(const AnalysisTriageInputs& input,
    IDisassembler& decoder, const std::function<bool()>& cancelled);
} // namespace ds
