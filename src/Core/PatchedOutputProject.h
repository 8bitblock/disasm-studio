#pragma once

#include "BinaryFile.h"
#include "Project.h"

namespace ds {

// A byte patch can change loader headers. Reparse the written file and require
// identical address/file mappings before copying any address-bound annotation.
// The caller separately verifies that the reopened bytes are the saved output.
inline bool PatchedOutputMappingMatches(const BinaryFile& source,
                                        const BinaryFile& output) {
    if (!source.loaded() || !output.loaded() || source.isMappedImage() ||
        output.isMappedImage() || source.format() != output.format() ||
        source.machine() != output.machine() || source.is64Bit() != output.is64Bit() ||
        source.bigEndian() != output.bigEndian() ||
        source.mappedHeaderBytes() != output.mappedHeaderBytes() ||
        source.elfDecoderMetadata().flags != output.elfDecoderMetadata().flags ||
        source.imageBase() != output.imageBase() ||
        source.bytes().size() != output.bytes().size() ||
        source.hasEntryPoint() != output.hasEntryPoint() ||
        (source.hasEntryPoint() && source.entryPointVA() != output.entryPointVA()) ||
        source.sections().size() != output.sections().size()) return false;
    for (size_t i = 0; i < source.sections().size(); ++i) {
        const auto& a = source.sections()[i];
        const auto& b = output.sections()[i];
        if (a.name != b.name || a.virtualAddress != b.virtualAddress ||
            a.virtualSize != b.virtualSize || a.rawOffset != b.rawOffset ||
            a.rawSize != b.rawSize || a.characteristics != b.characteristics ||
            a.executable != b.executable) return false;
    }
    return true;
}

inline ProjectState ProjectForPatchedOutput(const ProjectState& source,
                                           const BinaryFile& output) {
    ProjectState copy = source;
    copy.hash = output.contentHash();
    copy.binaryPath = output.path();
    const auto slash = copy.binaryPath.find_last_of("/\\");
    copy.name = slash == std::string::npos ? copy.binaryPath : copy.binaryPath.substr(slash + 1);
    // Output bytes are the new pristine baseline. Carrying original records
    // would reapply patches and make Revert restore bytes from another image.
    copy.patches.clear();
    copy.patchSets.clear();
    copy.patchRecoveryPending = false;
    copy.patchRecoveryImageRevision = 0;
    return copy;
}

} // namespace ds
