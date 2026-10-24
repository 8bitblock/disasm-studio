#pragma once

#include "DecompileOutput.h"

namespace ds {

std::shared_ptr<const DecompilePresentationBindings> BuildDecompilePresentationBindings(
    const DecompileIRFunction& ir, const std::vector<DecompileValueInfo>& values);
bool ApplyTypedDecompileValueAnnotations(DecompResult& result,
    const std::vector<ValueAnnotation>& annotations);

// Admission is all-or-nothing: no partial function is emitted from this model.
// The reason is retained on DecompResult when the legacy path is selected.
std::shared_ptr<const DecompilePresentation> BuildDecompilePresentation(
    const ControlFlowGraph& graph, const DecompileIRFunction& ir,
    const DecompileOptions& options, std::string& fallbackReason);
} // namespace ds
