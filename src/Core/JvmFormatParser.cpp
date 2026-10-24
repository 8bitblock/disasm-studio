#include "BinaryFormatBuilder.h"
#include <algorithm>
#include <cstdio>
#include <functional>
#include <limits>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include "JvmClass.h"

namespace ds {
namespace {
class JvmFormatParser final : private detail::BinaryFormatBuilder {
public:
    JvmFormatParser(const std::vector<uint8_t>& bytes) : BinaryFormatBuilder(bytes) {  }
    ParsedBinaryImage run() { return finish(parse(), BinaryLoadError::MalformedJavaClass); }
private:
    bool parse();

};

using detail::rd;
using detail::rdOrder;

// ------------------------------------------------------------- Java class --
// imageBase_ stays 0 and every section maps identity (virtualAddress ==
// rawOffset == file offset), so VA == file offset throughout: ptrFromVA /
// vaToOffset / offsetToVA line up, and JvmDisassembler's bci math
// (va - method code start) is exact. Each method body becomes its own
// executable section (the listing walks executable sections, so dividers and
// function discovery land on real method starts); one whole-file data section
// at the end backs hex / string-scan / byte-search views for the rest.
bool JvmFormatParser::parse() {
    auto cf = std::make_shared<JvmClassFile>(ParseJavaClass(data_.data(), data_.size()));
    if (!cf->ok) return false;
    format_    = BinFormat::JavaClass;
    machine_   = MachineArch::JVM;
    is64_      = false;
    imageBase_ = 0;
    javaClass_ = cf;

    const std::string cls = JvmShortClassName(cf->thisClass);
    for (const auto& m : cf->methods) {
        if (!m.codeLength) continue;                      // abstract / native: no body
        if ((uint64_t)m.codeOffset + m.codeLength > data_.size()) continue;
        Section s;
        s.name           = cls + "." + m.name;
        s.virtualAddress = m.codeOffset;
        s.virtualSize    = m.codeLength;
        s.rawOffset      = m.codeOffset;
        s.rawSize        = m.codeLength;
        s.executable     = true;
        sections_.push_back(std::move(s));
    }
    // A class file has method bodies and optional conventional launcher roots,
    // but no loader-declared process entry point. FunctionAnalyzer consumes the
    // authoritative method table directly; do not relabel main/<clinit>/the first
    // method as a structured-format entry.
    entryRVA_ = 0;
    entryPointPresent_ = false;

    Section all;
    all.name           = "classfile";
    all.virtualAddress = 0;
    all.virtualSize    = data_.size();
    all.rawOffset      = 0;
    all.rawSize        = data_.size();
    all.executable     = false;
    sections_.push_back(std::move(all));                  // last: method sections win per-VA lookups
    return true;
}

} // namespace

ParsedBinaryImage ParseJvmImage(const std::vector<uint8_t>& bytes) {
    return JvmFormatParser(bytes).run();
}

} // namespace ds
