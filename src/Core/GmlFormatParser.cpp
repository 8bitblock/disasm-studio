#include "BinaryFormatBuilder.h"
#include <algorithm>
#include <cstdio>
#include <functional>
#include <limits>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include "GameMakerArchive.h"

namespace ds {
namespace {
class GmlFormatParser final : private detail::BinaryFormatBuilder {
public:
    GmlFormatParser(const std::vector<uint8_t>& bytes) : BinaryFormatBuilder(bytes) {  }
    ParsedBinaryImage run(const std::function<bool()>& cancelled) {
        bool observedCancellation = false;
        auto check = [&] {
            observedCancellation = observedCancellation || (cancelled && cancelled());
            return observedCancellation;
        };
        const bool valid = parse(cancelled ? std::function<bool()>(check) : cancelled);
        if (observedCancellation) loadError_ = BinaryLoadError::Cancelled;
        return finish(valid && !observedCancellation, BinaryLoadError::MalformedGameMakerArchive);
    }
private:
    bool parse(const std::function<bool()>& cancelled);

};

using detail::rd;
using detail::rdOrder;

bool GmlFormatParser::parse(const std::function<bool()>& cancelled) {
    auto archive = std::make_shared<GameMakerArchive>(
        ParseGameMakerArchive(data_.data(), data_.size(), cancelled));
    if (!archive->ok) {
        loadErrorText_ = archive->error;
        return false;
    }
    format_ = BinFormat::GameMakerArchive;
    machine_ = MachineArch::GML;
    imageBase_ = 0;
    is64_ = false; // archive offsets are not native runner pointers
    entryRVA_ = 0;
    entryPointPresent_ = false;
    gameMakerArchive_ = archive;
    // Child functions share the parent's physical bytecode. Map each body only
    // once; code-entry identity and aliases remain in the immutable archive.
    for (const auto& code : archive->code) {
        if (code.parentIndex != UINT32_MAX || !code.bytecodeLength) continue;
        Section section;
        section.name = code.name;
        section.virtualAddress = section.rawOffset = code.bytecodeOffset;
        section.virtualSize = section.rawSize = code.bytecodeLength;
        section.executable = archive->bytecodeSupported;
        sections_.push_back(std::move(section));
    }
    Section all;
    all.name = "GameMaker archive";
    all.virtualSize = all.rawSize = data_.size();
    sections_.push_back(std::move(all));
    return true;
}

} // namespace

ParsedBinaryImage ParseGmlImage(const std::vector<uint8_t>& bytes, const std::function<bool()>& cancelled) {
    return GmlFormatParser(bytes).run(cancelled);
}

} // namespace ds
