#include "BinaryFile.h"
#include "BinaryFormatParsers.h"
#include "BinaryImageMapping.h"
#include "../Disasm/IDisassembler.h"
#include "AddressSpan.h"
#include "JvmClass.h"
#include "GameMakerArchive.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <fstream>
#include <limits>
#include <new>
#include <stdexcept>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>

namespace ds {

namespace {
// C++20's filesystem::path has a native char8_t constructor. Build a u8string
// explicitly instead of using the deprecated filesystem::u8path compatibility
// shim, while keeping this Core module portable and free of Win32 APIs.
std::filesystem::path PathFromUtf8(const std::string& path) {
    std::u8string u8(path.size(), u8'\0');
    if (!path.empty()) std::memcpy(u8.data(), path.data(), path.size());
    return std::filesystem::path(u8);
}

std::string Utf8FromPath(const std::filesystem::path& path) {
    const std::u8string u8 = path.u8string();
    std::string out(u8.size(), '\0');
    if (!u8.empty()) std::memcpy(out.data(), u8.data(), u8.size());
    return out;
}

// Store a durable spelling after a successful open. In particular, a binary
// supplied as a relative startup argument must still reopen after the process
// working directory changes or the path is written to the recents index.
std::string DurableUtf8Path(const std::filesystem::path& openedPath) {
    std::error_code ec;
    std::filesystem::path absolute = std::filesystem::absolute(openedPath, ec);
    if (ec) absolute = openedPath;
    std::error_code canonicalEc;
    std::filesystem::path canonical = std::filesystem::weakly_canonical(absolute, canonicalEc);
    if (!canonicalEc) absolute = std::move(canonical);
    else absolute = absolute.lexically_normal();
    return Utf8FromPath(absolute);
}

} // namespace

DecoderConfig DecoderConfigForImage(const BinaryFile& image,
                                    DecoderConfig config) {
    if (!image.loaded() || image.format() == BinFormat::Raw) return config;

    switch (image.machine()) {
        case MachineArch::X86:     config.arch = Arch::X86; break;
        case MachineArch::X64:     config.arch = Arch::X64; break;
        case MachineArch::ARM:     config.arch = Arch::ARM; break;
        case MachineArch::THUMB:   config.arch = Arch::THUMB; break;
        case MachineArch::ARM64:   config.arch = Arch::ARM64; break;
        case MachineArch::MIPS:    config.arch = Arch::MIPS; break;
        case MachineArch::MIPS64:  config.arch = Arch::MIPS64; break;
        case MachineArch::PPC:     config.arch = Arch::PPC; break;
        case MachineArch::PPC64:   config.arch = Arch::PPC64; break;
        case MachineArch::RISCV:   config.arch = Arch::RISCV32; break;
        case MachineArch::RISCV64: config.arch = Arch::RISCV64; break;
        case MachineArch::JVM:     config.arch = Arch::JVM; break;
        case MachineArch::GML:     config.arch = Arch::GML; break;
        case MachineArch::Unknown: break; // retain an explicit caller choice
    }

    config.byteOrder = image.bigEndian() ? ByteOrder::Big : ByteOrder::Little;
    config.features = DecoderFeatures{};
    if (image.format() == BinFormat::ELF) {
        const BinaryFile::ElfDecoderMetadata& metadata = image.elfDecoderMetadata();
        if (metadata.present &&
            (image.machine() == MachineArch::RISCV ||
             image.machine() == MachineArch::RISCV64))
            config.features.riscvCompressed = metadata.riscvCompressed;
        if (metadata.present &&
            (image.machine() == MachineArch::MIPS ||
             image.machine() == MachineArch::MIPS64))
            config.features.mipsMicro = metadata.mipsMicro;
    }
    return config;
}

void BinaryFile::clear() {
    ++imageRevision_;
    path_.clear();
    loadError_ = BinaryLoadError::None;
    loadErrorText_.clear();
    data_.clear();
    metadata_ = EmptyBinaryImageMetadata();
    hash_ = 0; hashValid_ = false;
}

bool BinaryFile::adoptParsedFormat(ParsedBinaryImage parsed) {
    loadError_ = parsed.error;
    loadErrorText_ = std::move(parsed.errorText);
    if (!parsed.metadata) return false;
    metadata_ = std::move(parsed.metadata);
    return true;
}

bool BinaryFile::rejectLoad(BinaryLoadError code, const char* message) noexcept {
    clear();
    loadError_ = code;
    try {
        loadErrorText_ = message ? message : "";
    } catch (...) {
        loadErrorText_.clear();
    }
    return false;
}

const char* BinaryFile::formatName() const {
    switch (metadata_->format_) {
        case BinFormat::PE32:     return "PE32";
        case BinFormat::PE32Plus: return "PE32+";
        case BinFormat::ELF:      return "ELF";
        case BinFormat::MachO:    return metadata_->machO_.universal ? "Mach-O Universal" : "Mach-O";
        case BinFormat::JavaClass: return "Java class";
        case BinFormat::GameMakerArchive: return "GameMaker archive";
        case BinFormat::Raw:      return "Raw";
        default:                  return "Unknown";
    }
}

bool BinaryFile::load(const std::string& path) {
    return load(path, BinaryLoadOptions{});
}

bool BinaryFile::load(const std::string& path, const BinaryLoadOptions& options) {
    clear();
    try {
    // All public paths are UTF-8 (Win32 dialogs and command-line startup both
    // convert at the boundary). A char8_t filesystem path preserves non-ASCII
    // file names on Windows instead of sending UTF-8 bytes through the active
    // ANSI codepage.
    const std::filesystem::path fsPath = PathFromUtf8(path);
    const size_t chunkBytes = std::clamp<size_t>(
        options.readChunkBytes ? options.readChunkBytes : 1,
        64ull * 1024ull, 64ull * 1024ull * 1024ull);
    std::ifstream f(fsPath, std::ios::binary | std::ios::ate);
    const bool streamOpen = static_cast<bool>(f);
    const std::streampos end = streamOpen ? f.tellg() : std::streampos(-1);
    if (!streamOpen || end <= std::streampos(0)) {
        if (options.sharedFileFallback) {
            std::vector<uint8_t> fallbackBytes;
            std::string resolvedPath;
            BinaryLoadError fallbackErr = BinaryLoadError::None;
            std::string fallbackMsg;
            if (options.sharedFileFallback(path, options.maxBytes, chunkBytes,
                                           options.cancelled, fallbackBytes,
                                           resolvedPath, fallbackErr, fallbackMsg) &&
                !fallbackBytes.empty()) {
                data_ = std::move(fallbackBytes);
                path_ = DurableUtf8Path(
                    resolvedPath.empty() ? fsPath : PathFromUtf8(resolvedPath));
            } else if (fallbackErr == BinaryLoadError::Cancelled) {
                return rejectLoad(BinaryLoadError::Cancelled,
                                  fallbackMsg.empty() ? "binary load cancelled"
                                                      : fallbackMsg.c_str());
            } else if (!streamOpen) {
                return rejectLoad(fallbackErr != BinaryLoadError::None
                                      ? fallbackErr : BinaryLoadError::OpenFailed,
                                  fallbackMsg.empty() ? "could not open file"
                                                      : fallbackMsg.c_str());
            } else {
                return rejectLoad(fallbackErr != BinaryLoadError::None &&
                                          fallbackErr != BinaryLoadError::OpenFailed
                                      ? fallbackErr : BinaryLoadError::EmptyFile,
                                  fallbackMsg.empty()
                                      ? "file is empty or its size is unavailable"
                                      : fallbackMsg.c_str());
            }
        } else if (!streamOpen) {
            return rejectLoad(BinaryLoadError::OpenFailed, "could not open file");
        } else {
            return rejectLoad(BinaryLoadError::EmptyFile,
                              "file is empty or its size is unavailable");
        }
    } else {
        const uintmax_t fileSize = static_cast<uintmax_t>(static_cast<std::streamoff>(end));
        if ((options.maxBytes && fileSize > options.maxBytes) ||
            fileSize > static_cast<uintmax_t>((std::numeric_limits<size_t>::max)()) ||
            fileSize > static_cast<uintmax_t>(data_.max_size()) ||
            fileSize > static_cast<uintmax_t>((std::numeric_limits<std::streamsize>::max)()))
            return rejectLoad(BinaryLoadError::FileTooLarge,
                              "file exceeds the configured in-memory load admission limit");
        if (options.cancelled && options.cancelled())
            return rejectLoad(BinaryLoadError::Cancelled, "binary load cancelled");
        const size_t byteCount = static_cast<size_t>(fileSize);
        try {
            data_.resize(byteCount);
        } catch (const std::bad_alloc&) {
            return rejectLoad(BinaryLoadError::AllocationFailed,
                              "not enough memory to load file");
        } catch (const std::length_error&) {
            return rejectLoad(BinaryLoadError::FileTooLarge,
                              "file size exceeds the in-memory image limit");
        }
        f.seekg(0);
        if (!f) return rejectLoad(BinaryLoadError::ReadFailed, "could not seek to file start");
        size_t offset = 0;
        while (offset < byteCount) {
            if (options.cancelled && options.cancelled())
                return rejectLoad(BinaryLoadError::Cancelled, "binary load cancelled");
            const size_t chunk = std::min(chunkBytes, byteCount - offset);
            if (!f.read(reinterpret_cast<char*>(data_.mutableData() + offset),
                        static_cast<std::streamsize>(chunk)))
                return rejectLoad(BinaryLoadError::ReadFailed, "could not read complete file");
            offset += chunk;
        }
        if (options.cancelled && options.cancelled())
            return rejectLoad(BinaryLoadError::Cancelled, "binary load cancelled");
        path_ = DurableUtf8Path(fsPath);
    }

    uint32_t magic = 0;
    if (data_.size() >= 4) std::memcpy(&magic, data_.data(), 4);
    const bool machMagic = magic == 0xFEEDFACEu || magic == 0xFEEDFACFu ||
                           magic == 0xCEFAEDFEu || magic == 0xCFFAEDFEu ||
                           magic == 0xBEBAFECAu || magic == 0xBFBAFECAu ||
                           magic == 0xCAFEBABEu || magic == 0xCAFEBABFu;

    if (data_.size() >= 2 && data_[0] == 'M' && data_[1] == 'Z') {
        // MZ is an authoritative structured-format claim. A malformed PE/DOS
        // image must not silently inherit Raw's unspecified architecture and
        // then be decoded as the caller's x86/x64 default. Intentional DOS,
        // firmware, and damaged-image work remains available through loadRaw().
        if (!adoptParsedFormat(ParsePeImage(data_.bytes()))) {
            const bool unsupported = loadError_ == BinaryLoadError::UnsupportedMachine;
            return rejectLoad(unsupported ? BinaryLoadError::UnsupportedMachine
                                          : BinaryLoadError::MalformedPE,
                              unsupported ? "unsupported PE machine type"
                                          : "malformed MZ/PE image");
        }
    } else if (data_.size() >= 4 && std::memcmp(data_.data(), "\x7F""ELF", 4) == 0) {
        // A recognized but invalid ELF is not an analyst-authorized Raw image.
        // Normal Open must report the structural failure; Open as Raw remains
        // the explicit route for intentionally treating those bytes as a blob.
        if (!adoptParsedFormat(ParseElfImage(data_.bytes()))) {
            const bool unsupported = loadError_ == BinaryLoadError::UnsupportedMachine;
            return rejectLoad(unsupported ? BinaryLoadError::UnsupportedMachine
                                          : BinaryLoadError::MalformedELF,
                              unsupported ? "unsupported ELF machine type"
                                          : "malformed ELF image");
        }
    } else if (IsJavaClassImage(data_.data(), data_.size())) {   // 0xCAFEBABE
        // IsJavaClassImage also validates the class-file version, which
        // disambiguates ordinary fat Mach-O headers sharing CAFEBABE. Once that
        // structured claim is present, a malformed constant pool/method table
        // is an error rather than analyst-authorized Raw input.
        if (!adoptParsedFormat(ParseJvmImage(data_.bytes())))
            return rejectLoad(BinaryLoadError::MalformedJavaClass,
                              "malformed Java class file");
    } else if (IsGameMakerArchiveImage(data_.data(), data_.size())) {
        if (!adoptParsedFormat(ParseGmlImage(data_.bytes(), options.cancelled))) {
            const std::string reason = loadErrorText_.empty()
                ? "malformed GameMaker archive" : loadErrorText_;
            return rejectLoad(loadError_ == BinaryLoadError::Cancelled || (options.cancelled && options.cancelled())
                ? BinaryLoadError::Cancelled : BinaryLoadError::MalformedGameMakerArchive,
                reason.c_str());
        }
    } else if (machMagic) {
        // A recognized Mach-O container with an unsupported or malformed CPU
        // is not a Raw blob. Normal Open must fail instead of granting a
        // default x86/x64 decoder authority; Open as Raw remains explicit.
        if (!adoptParsedFormat(ParseMachOImage(data_.bytes()))) {
            const bool unsupported = loadError_ == BinaryLoadError::UnsupportedMachine;
            return rejectLoad(unsupported ? BinaryLoadError::UnsupportedMachine
                                          : BinaryLoadError::MalformedMachO,
                              unsupported ? "unsupported Mach-O machine type"
                                          : "malformed Mach-O image");
        }
    } else {
        if (!initializeRawLayout(0))
            return rejectLoad(BinaryLoadError::InvalidRawMapping,
                              "raw mapping exceeds the address space");
    }
    return true;
    } catch (const std::bad_alloc&) {
        return rejectLoad(BinaryLoadError::AllocationFailed,
                          "not enough memory to finish loading image");
    } catch (const std::length_error&) {
        return rejectLoad(BinaryLoadError::AllocationFailed,
                          "loader metadata exceeds an allocation limit");
    } catch (const std::exception& error) {
        return rejectLoad(BinaryLoadError::ReadFailed, error.what());
    } catch (...) {
        return rejectLoad(BinaryLoadError::ReadFailed,
                          "binary loader failed with an unknown error");
    }
}

bool BinaryFile::initializeRawLayout(uint64_t base, bool mappedImage) {
    if (data_.empty() || static_cast<uint64_t>(data_.size() - 1) >
        std::numeric_limits<uint64_t>::max() - base) return false;
    auto prepared = std::make_shared<BinaryImageMetadata>();
    prepared->format_ = BinFormat::Raw;
    prepared->mappedImage_ = mappedImage;
    prepared->mappedBase_ = mappedImage ? base : 0;
    prepared->imageBase_ = base;
    Section raw;
    raw.name = ".raw";
    raw.virtualSize = raw.rawSize = static_cast<uint64_t>(data_.size());
    raw.characteristics = 0x60000020u;
    raw.executable = true;
    prepared->sections_.push_back(std::move(raw));
    metadata_ = std::move(prepared);
    return true;
}

bool BinaryFile::loadRaw(const std::string& path, uint64_t base) {
    return loadRaw(path, base, BinaryLoadOptions{});
}

bool BinaryFile::loadRaw(const std::string& path, uint64_t base,
                         const BinaryLoadOptions& options) {
    clear();
    try {
    const std::filesystem::path fsPath = PathFromUtf8(path);
    const size_t chunkBytes = std::clamp<size_t>(
        options.readChunkBytes ? options.readChunkBytes : 1,
        64ull * 1024ull, 64ull * 1024ull * 1024ull);
    std::filesystem::path effectiveFsPath = fsPath;
    std::ifstream f(fsPath, std::ios::binary | std::ios::ate);
    const bool streamOpen = static_cast<bool>(f);
    const std::streampos end = streamOpen ? f.tellg() : std::streampos(-1);
    if (!streamOpen || end <= std::streampos(0)) {
        if (options.sharedFileFallback) {
            std::vector<uint8_t> fallbackBytes;
            std::string resolvedPath;
            BinaryLoadError fallbackErr = BinaryLoadError::None;
            std::string fallbackMsg;
            if (options.sharedFileFallback(path, options.maxBytes, chunkBytes,
                                           options.cancelled, fallbackBytes,
                                           resolvedPath, fallbackErr, fallbackMsg) &&
                !fallbackBytes.empty()) {
                data_ = std::move(fallbackBytes);
                if (!resolvedPath.empty()) effectiveFsPath = PathFromUtf8(resolvedPath);
            } else if (fallbackErr == BinaryLoadError::Cancelled) {
                return rejectLoad(BinaryLoadError::Cancelled,
                                  fallbackMsg.empty() ? "raw binary load cancelled"
                                                      : fallbackMsg.c_str());
            } else if (!streamOpen) {
                return rejectLoad(fallbackErr != BinaryLoadError::None
                                      ? fallbackErr : BinaryLoadError::OpenFailed,
                                  fallbackMsg.empty() ? "could not open raw file"
                                                      : fallbackMsg.c_str());
            } else {
                return rejectLoad(fallbackErr != BinaryLoadError::None &&
                                          fallbackErr != BinaryLoadError::OpenFailed
                                      ? fallbackErr : BinaryLoadError::EmptyFile,
                                  fallbackMsg.empty()
                                      ? "raw file is empty or its size is unavailable"
                                      : fallbackMsg.c_str());
            }
        } else if (!streamOpen) {
            return rejectLoad(BinaryLoadError::OpenFailed, "could not open raw file");
        } else {
            return rejectLoad(BinaryLoadError::EmptyFile,
                              "raw file is empty or its size is unavailable");
        }
    } else {
        const uintmax_t fileSize = static_cast<uintmax_t>(static_cast<std::streamoff>(end));
        if ((options.maxBytes && fileSize > options.maxBytes) ||
            fileSize > static_cast<uintmax_t>((std::numeric_limits<size_t>::max)()) ||
            fileSize > static_cast<uintmax_t>(data_.max_size()) ||
            fileSize > static_cast<uintmax_t>((std::numeric_limits<std::streamsize>::max)()))
            return rejectLoad(BinaryLoadError::FileTooLarge,
                              "raw file exceeds the configured in-memory load admission limit");
        if (options.cancelled && options.cancelled())
            return rejectLoad(BinaryLoadError::Cancelled, "raw binary load cancelled");
        const size_t byteCount = static_cast<size_t>(fileSize);
        try {
            data_.resize(byteCount);
        } catch (const std::bad_alloc&) {
            return rejectLoad(BinaryLoadError::AllocationFailed,
                              "not enough memory to load raw file");
        } catch (const std::length_error&) {
            return rejectLoad(BinaryLoadError::FileTooLarge,
                              "raw file size exceeds the in-memory image limit");
        }
        f.seekg(0);
        if (!f) return rejectLoad(BinaryLoadError::ReadFailed,
                                  "could not seek to raw file start");
        size_t offset = 0;
        while (offset < byteCount) {
            if (options.cancelled && options.cancelled())
                return rejectLoad(BinaryLoadError::Cancelled, "raw binary load cancelled");
            const size_t chunk = std::min(chunkBytes, byteCount - offset);
            if (!f.read(reinterpret_cast<char*>(data_.mutableData() + offset),
                        static_cast<std::streamsize>(chunk)))
                return rejectLoad(BinaryLoadError::ReadFailed,
                                  "could not read complete raw file");
            offset += chunk;
        }
        if (options.cancelled && options.cancelled())
            return rejectLoad(BinaryLoadError::Cancelled, "raw binary load cancelled");
    }
    if (!initializeRawLayout(base))
        return rejectLoad(BinaryLoadError::InvalidRawMapping,
                          "raw mapping exceeds the address space");
    path_ = DurableUtf8Path(effectiveFsPath);
    return true;
    } catch (const std::bad_alloc&) {
        return rejectLoad(BinaryLoadError::AllocationFailed,
                          "not enough memory to finish loading raw image");
    } catch (const std::length_error&) {
        return rejectLoad(BinaryLoadError::AllocationFailed,
                          "raw image metadata exceeds an allocation limit");
    } catch (const std::exception& error) {
        return rejectLoad(BinaryLoadError::ReadFailed, error.what());
    } catch (...) {
        return rejectLoad(BinaryLoadError::ReadFailed,
                          "raw binary loader failed with an unknown error");
    }
}

bool BinaryFile::remapRaw(uint64_t base, uint64_t entryVA, bool entryExplicit,
                          std::vector<AnalysisLandmark> landmarks) {
    if (metadata_->format_ != BinFormat::Raw || metadata_->mappedImage_ || data_.empty() ||
        static_cast<uint64_t>(data_.size() - 1) >
            std::numeric_limits<uint64_t>::max() - base ||
        landmarks.size() > kMaxAnalysisLandmarks)
        return false;
    const auto mapped = [&](uint64_t va) {
        return va >= base && va - base < data_.size();
    };
    if (entryExplicit && !mapped(entryVA)) return false;
    for (const AnalysisLandmark& landmark : landmarks)
        if (landmark.name.empty() || !mapped(landmark.address)) return false;

    // Normalize the caller-owned temporary before committing any metadata.
    // This uses the same ordering/deduplication contract as setAnalysisLandmarks.
    std::sort(landmarks.begin(), landmarks.end(), [](const AnalysisLandmark& a,
                                                    const AnalysisLandmark& b) {
        if (a.address != b.address) return a.address < b.address;
        return a.name < b.name;
    });
    landmarks.erase(std::unique(landmarks.begin(), landmarks.end(),
                                [](const AnalysisLandmark& a, const AnalysisLandmark& b) {
        return a.address == b.address && a.name == b.name;
    }), landmarks.end());

    std::shared_ptr<BinaryImageMetadata> prepared;
    try { prepared = std::make_shared<BinaryImageMetadata>(*metadata_); }
    catch (const std::bad_alloc&) { return false; }
    catch (const std::length_error&) { return false; }
    prepared->imageBase_ = base;
    prepared->entryRVA_ = entryExplicit ? entryVA - base : 0;
    prepared->entryPointPresent_ = prepared->rawEntryExplicit_ = entryExplicit;
    prepared->analysisLandmarks_ = std::move(landmarks);
    metadata_ = std::move(prepared);
    ++imageRevision_;
    return true;
}

bool BinaryFile::setRawEntryPointVA(uint64_t va) {
    if (metadata_->format_ != BinFormat::Raw) return false;
    size_t avail = 0;
    if (!ptrFromVA(va, avail) || avail == 0 || va < metadata_->imageBase_) return false;
    const uint64_t rva = va - metadata_->imageBase_;
    // The synthetic raw section spans exactly data_.size(), so this also guards
    // the cast-free RVA representation and a one-past-the-image entry.
    if (rva >= data_.size()) return false;
    std::shared_ptr<BinaryImageMetadata> prepared;
    try { prepared = std::make_shared<BinaryImageMetadata>(*metadata_); }
    catch (const std::bad_alloc&) { return false; }
    catch (const std::length_error&) { return false; }
    prepared->entryRVA_ = rva;
    prepared->entryPointPresent_ = true;
    prepared->rawEntryExplicit_ = true;
    metadata_ = std::move(prepared);
    ++imageRevision_;
    return true;
}

bool BinaryFile::setAnalysisLandmarks(std::vector<AnalysisLandmark> landmarks) {
    if (metadata_->format_ != BinFormat::Raw) return false;
    if (landmarks.size() > kMaxAnalysisLandmarks) return false;
    for (const AnalysisLandmark& lm : landmarks) {
        size_t avail = 0;
        if (lm.name.empty() || !ptrFromVA(lm.address, avail) || avail == 0) return false;
    }
    std::sort(landmarks.begin(), landmarks.end(), [](const AnalysisLandmark& a,
                                                     const AnalysisLandmark& b) {
        if (a.address != b.address) return a.address < b.address;
        return a.name < b.name;
    });
    landmarks.erase(std::unique(landmarks.begin(), landmarks.end(),
                                [](const AnalysisLandmark& a, const AnalysisLandmark& b) {
        return a.address == b.address && a.name == b.name;
    }), landmarks.end());
    std::shared_ptr<BinaryImageMetadata> prepared;
    try { prepared = std::make_shared<BinaryImageMetadata>(*metadata_); }
    catch (const std::bad_alloc&) { return false; }
    catch (const std::length_error&) { return false; }
    prepared->analysisLandmarks_ = std::move(landmarks);
    metadata_ = std::move(prepared);
    ++imageRevision_;
    return true;
}

bool BinaryFile::loadFromMemory(std::vector<uint8_t> bytes, uint64_t base, const std::string& name) {
    clear();
    if (bytes.size() < 0x40)
        return rejectLoad(BinaryLoadError::EmptyFile, "memory image is too small to map");
    try {
    data_ = std::move(bytes);
        path_ = name;
        // A live PE mapping: parse the headers but locate section data by RVA and force
        // the runtime base. Only a buffer without an MZ claim is treated as a flat blob.
        if (data_[0] == 'M' && data_[1] == 'Z') {
            if (adoptParsedFormat(ParsePeImage(data_.bytes(), true, base))) return true;
            const bool unsupported = loadError_ == BinaryLoadError::UnsupportedMachine;
            return rejectLoad(unsupported ? BinaryLoadError::UnsupportedMachine
                                          : BinaryLoadError::MalformedPE,
                              unsupported ? "unsupported mapped PE machine type"
                                          : "malformed mapped MZ/PE image");
        }
        if (!initializeRawLayout(base, true))
            return rejectLoad(BinaryLoadError::InvalidRawMapping,
                              "memory mapping exceeds the address space");
        return true;
    } catch (const std::bad_alloc&) {
        return rejectLoad(BinaryLoadError::AllocationFailed,
                          "not enough memory to finish mapping image");
    } catch (const std::length_error&) {
        return rejectLoad(BinaryLoadError::AllocationFailed,
                          "mapped-image metadata exceeds an allocation limit");
    }
}

std::shared_ptr<const BinaryFile> BinaryFile::snapshot() const {
    if (auto retained = snapshot_.lock();
        retained && retained->imageRevision() == imageRevision_)
        return retained;
    // Freeze the otherwise lazy hash before concurrent readers see this copy.
    (void)contentHash();
    auto frozen = std::make_shared<BinaryFile>(*this);
    frozen->snapshot_.reset();
    snapshot_ = frozen;
    return frozen;
}

uint64_t BinaryFile::contentHash() const {
    if (hashValid_) return hash_;   // pristine value, cached before any writeImage() patch
    // FNV-1a, 64-bit. Mixes the length in so two blobs that differ only by
    // trailing zero padding still hash differently.
    uint64_t h = 1469598103934665603ull;
    for (uint8_t b : data_) { h ^= b; h *= 1099511628211ull; }
    h ^= data_.size(); h *= 1099511628211ull;
    hash_ = h; hashValid_ = true;
    return h;
}

// Transactionally overwrite exactly n mapped bytes of the in-memory image so
// the disassembly reflects an applied or reverted patch. Validate every mapped
// span before changing data_: a patch crossing virtual padding or an unmapped
// gap must leave the whole image pristine. contentHash() intentionally remains
// keyed to the original file.
bool BinaryFile::canWriteImage(uint64_t va, size_t n) const {
    // The GML document's code identities and reference chains describe the
    // pristine archive. Archive rewriting is not a supported patch operation;
    // live scalar edits go through the separately validated runtime session.
    if (metadata_->format_ == BinFormat::GameMakerArchive) return false;
    if (!n) return false;
    uint64_t currentVA = va;
    size_t consumed = 0;
    uint64_t expectedFileOffset = 0;
    bool firstSpan = true;
    while (consumed < n) {
        uint64_t fileOffset = 0;
        size_t available = 0;
        if (!vaToOffset(currentVA, fileOffset) ||
            !ptrFromVA(currentVA, available) || !available ||
            fileOffset >= data_.size())
            return false;
        const size_t chunk = std::min(available, n - consumed);
        if (!chunk || chunk > data_.size() - static_cast<size_t>(fileOffset)) return false;
        if (!firstSpan && fileOffset != expectedFileOffset) return false;
        firstSpan = false;
        if (chunk > std::numeric_limits<uint64_t>::max() - fileOffset) return false;
        expectedFileOffset = fileOffset + chunk;
        consumed += chunk;
        if (consumed < n) {
            if (chunk > std::numeric_limits<uint64_t>::max() - currentVA) return false;
            currentVA += chunk;
        }
    }
    return true;
}

size_t BinaryFile::writeImage(uint64_t va, const uint8_t* in, size_t n) {
    if (!in || !canWriteImage(va, n)) return 0;

    struct WriteSpan { size_t fileOffset = 0, inputOffset = 0, size = 0; };
    try {
        std::vector<WriteSpan> spans;
        spans.reserve(std::min<size_t>(metadata_->sections_.size() + 1, n));
        uint64_t currentVA = va;
        size_t consumed = 0;
        while (consumed < n) {
            uint64_t fileOffset = 0;
            size_t available = 0;
            if (!vaToOffset(currentVA, fileOffset) ||
                !ptrFromVA(currentVA, available) || !available ||
                fileOffset >= data_.size())
                return 0;
            const size_t chunk = std::min(available, n - consumed);
            if (!chunk || chunk > data_.size() - static_cast<size_t>(fileOffset)) return 0;
            spans.push_back({ static_cast<size_t>(fileOffset), consumed, chunk });
            consumed += chunk;
            if (consumed < n) {
                if (chunk > std::numeric_limits<uint64_t>::max() - currentVA) return 0;
                currentVA += chunk;
            }
        }

        // Stabilize overlapping/self-sourced writes before the first mutation.
        std::vector<uint8_t> replacement(n);
        std::memcpy(replacement.data(), in, n);
        // Freeze the project identity before the first mutation even for a
        // caller that has not queried contentHash() yet.
        (void)contentHash();
        uint8_t* writable = data_.mutableData();
        for (const WriteSpan& span : spans)
            std::memcpy(writable + span.fileOffset,
                        replacement.data() + span.inputOffset, span.size);
        ++imageRevision_;
        return n;
    } catch (const std::bad_alloc&) {
        return 0;
    } catch (const std::length_error&) {
        return 0;
    }
}

bool BinaryFile::commitPatchedImage(std::vector<uint8_t>&& replacement) {
    PreparedPatchImage prepared;
    return preparePatchedImage(std::move(replacement), prepared) &&
        commitPreparedPatchedImage(std::move(prepared));
}

bool BinaryFile::preparePatchedImage(std::vector<uint8_t>&& replacement,
                                    PreparedPatchImage& prepared) const {
    // GML code identities and instruction starts describe the pristine archive.
    // Whole-image publication must not bypass the ordinary archive write ban.
    if (!loaded() || metadata_->format_ == BinFormat::GameMakerArchive || replacement.size() != data_.size()) return false;
    // Preserve the pristine sidecar identity and existing snapshot allocations.
    // Allocate the new owner before publishing; failure leaves this image intact.
    (void)contentHash();
    PreparedPatchImage candidate;
    try { candidate.image_ = std::move(replacement); }
    catch (const std::bad_alloc&) { return false; }
    candidate.owner_ = this;
    candidate.revision_ = imageRevision_;
    prepared = std::move(candidate);
    return true;
}

bool BinaryFile::acceptsPreparedPatchedImage(const PreparedPatchImage& prepared) const noexcept {
    return loaded() && prepared.owner_ == this && prepared.revision_ == imageRevision_ &&
        prepared.image_.size() == data_.size();
}

bool BinaryFile::commitPreparedPatchedImage(PreparedPatchImage&& prepared) noexcept {
    if (!acceptsPreparedPatchedImage(prepared)) return false;
    data_.swap(prepared.image_);
    prepared.owner_ = nullptr;
    ++imageRevision_;
    return true;
}

// x64 .pdata: an array of 12-byte RUNTIME_FUNCTION { BeginAddress, EndAddress,
// UnwindData } RVAs. Two kinds of entry describe a CONTINUATION of an earlier
// function rather than a new one and are skipped:
//   - UnwindData with bit 0 set points at a parent RUNTIME_FUNCTION directly;
//   - an UNWIND_INFO whose flags carry UNW_FLAG_CHAININFO (0x4).
// Bounded + clamped like every other table walk (a hostile size/RVA must not
// spin or read wild).
std::vector<std::pair<uint64_t, uint64_t>> BinaryFile::pdataRanges() const {
    std::vector<std::pair<uint64_t, uint64_t>> out;
    if (!metadata_->exceptRVA_ || metadata_->exceptSize_ < 12) return out;
    if (metadata_->format_ != BinFormat::PE32Plus || metadata_->machine_ != MachineArch::X64) return out;
    const uint32_t count = std::min<uint32_t>(metadata_->exceptSize_ / 12, 200000);
    out.reserve(std::min<uint32_t>(count, 4096));
    for (uint32_t i = 0; i < count; ++i) {
        size_t av = 0;
        const uint8_t* p = ptrFromRVA(static_cast<uint64_t>(metadata_->exceptRVA_) +
                                      static_cast<uint64_t>(i) * 12, av);
        if (!p || av < 12) break;
        uint32_t begin = 0, end = 0, unwind = 0;
        std::memcpy(&begin, p, 4);
        std::memcpy(&end, p + 4, 4);
        std::memcpy(&unwind, p + 8, 4);
        if (!begin || end <= begin) continue;
        if (unwind & 1u) continue;
        size_t unwindAvail = 0;
        if (const uint8_t* info = ptrFromRVA(unwind, unwindAvail);
            info && unwindAvail >= 1 && ((info[0] >> 3) & 0x4u) != 0)
            continue;
        uint64_t beginVA = 0, endVA = 0;
        if (!CheckedAddressAdd(metadata_->imageBase_, begin, beginVA) ||
            !CheckedAddressAdd(metadata_->imageBase_, end, endVA))
            continue;
        out.emplace_back(beginVA, endVA);
    }
    return out;
}

const Section* BinaryFile::firstCodeSection() const {
    for (const auto& s : metadata_->sections_) if (s.executable) return &s;
    return nullptr;
}

const uint8_t* BinaryFile::ptrFromRVA(uint64_t rva, size_t& available) const {
    return BinaryMappingView(data_.bytes(), *metadata_).ptrFromRVA(rva, available);
}

const uint8_t* BinaryFile::ptrFromVA(uint64_t va, size_t& available) const {
    return BinaryMappingView(data_.bytes(), *metadata_).ptrFromVA(va, available);
}

bool BinaryFile::offsetToVA(uint64_t offset, uint64_t& va) const {
    return BinaryMappingView(data_.bytes(), *metadata_).offsetToVA(offset, va);
}

bool BinaryFile::vaToOffset(uint64_t va, uint64_t& offset) const {
    return BinaryMappingView(data_.bytes(), *metadata_).vaToOffset(va, offset);
}

bool BinaryFile::resolveRealModeAlias(uint16_t segment, uint32_t offset,
                                      uint64_t& vaOut) const {
    const uint64_t linear = (static_cast<uint64_t>(segment) << 4) +
                            static_cast<uint64_t>(offset);
    uint64_t fileOffset = 0;
    if (vaToOffset(linear, fileOffset)) {
        vaOut = linear;
        return true;
    }

    // Only explicit flat firmware mappings receive the legacy BIOS tail
    // alias. Structured binaries must not acquire an invented second mapping.
    constexpr uint64_t kOneMiB = 1u << 20;
    if (metadata_->format_ != BinFormat::Raw || data_.empty() || linear >= kOneMiB)
        return false;
    const uint64_t tailSpan = std::min<uint64_t>(data_.size(), kOneMiB);
    const uint64_t lowBase = kOneMiB - tailSpan;
    if (linear < lowBase) return false;
    fileOffset = static_cast<uint64_t>(data_.size()) - tailSpan + (linear - lowBase);
    return offsetToVA(fileOffset, vaOut);
}

bool BinaryFile::resolveInstructionTarget(const Instruction& instruction,
                                          uint64_t& vaOut) const {
    if (TryGetDirectTarget(instruction, vaOut)) return true;
    return instruction.farTarget.valid &&
           resolveRealModeAlias(instruction.farTarget.segment,
                                instruction.farTarget.offset, vaOut);
}

} // namespace ds
