#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace ds {

enum class PeArtifactType : uint8_t { Unknown, Executable, Library };

// Select a save-file type from the artifact itself, never its outer container.
// This is bounded header identification only; it does not establish loader
// readiness, an unpacked entry point, or successful runtime initialization.
inline PeArtifactType IdentifyPeArtifactType(std::span<const uint8_t> bytes) {
    const auto available = [&](size_t at, size_t size) {
        return at <= bytes.size() && size <= bytes.size() - at;
    };
    const auto u16 = [&](size_t at) {
        return static_cast<uint16_t>(bytes[at] | (uint16_t(bytes[at + 1]) << 8));
    };
    const auto u32 = [&](size_t at) {
        return uint32_t(u16(at)) | (uint32_t(u16(at + 2)) << 16);
    };
    if (!available(0, 0x40) || u16(0) != 0x5a4d) return PeArtifactType::Unknown;
    const size_t nt = u32(0x3c);
    if (nt < 0x40 || !available(nt, 24) || u32(nt) != 0x00004550)
        return PeArtifactType::Unknown;
    const uint16_t machine = u16(nt + 4);
    const uint16_t sections = u16(nt + 6);
    const uint16_t optionalSize = u16(nt + 20);
    const uint16_t characteristics = u16(nt + 22);
    const size_t optional = nt + 24;
    if (!sections || sections > 96 || optionalSize < 2 ||
        !available(optional, optionalSize) || !(characteristics & 0x0002))
        return PeArtifactType::Unknown;
    const uint16_t magic = u16(optional);
    const bool pe64 = magic == 0x20b;
    if ((magic != 0x10b && !pe64) || optionalSize < (pe64 ? 112 : 96) ||
        !available(optional + optionalSize, size_t(sections) * 40))
        return PeArtifactType::Unknown;
    // Match the PE architectures supported by the normal BinaryFile loader.
    bool machine64 = false;
    switch (machine) {
        case 0x8664: case 0xaa64: case 0x5064: machine64 = true; break;
        case 0x014c: case 0x01c0: case 0x01c2: case 0x01c4:
        case 0x0166: case 0x0266: case 0x0366: case 0x0466:
        case 0x01f0: case 0x01f1: case 0x5032: break;
        default: return PeArtifactType::Unknown;
    }
    if (machine64 != pe64) return PeArtifactType::Unknown;
    return (characteristics & 0x2000) ? PeArtifactType::Library : PeArtifactType::Executable;
}

inline const char* PeArtifactExtension(PeArtifactType type) {
    return type == PeArtifactType::Library ? "dll" :
           type == PeArtifactType::Executable ? "exe" : "bin";
}

} // namespace ds
