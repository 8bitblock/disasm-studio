#pragma once
//
// BinaryFile.h
// Owns image bytes/revisions and adopts immutable format-parser metadata.
//
#include "BinaryImageMetadata.h"
#include "OwnedImage.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace ds {

struct ParsedBinaryImage;

class BinaryFile {
public:
    // Keep the in-memory Raw root set within the same bound accepted by the
    // project schema. The bound applies before deduplication so callers cannot
    // install state that this build would serialize but reject on reopen.
    static constexpr size_t kMaxAnalysisLandmarks = 4096;

    // Normalized symbol metadata shared by PE exports and ELF symbol tables.
    // PE does not encode these distinctions, so its rows retain Unknown while
    // `isCode` continues to describe the mapped target section. ELF rows carry
    // the exact st_info/st_other classification recovered from the file.
    using SymbolKind = ds::SymbolKind;
    using SymbolBinding = ds::SymbolBinding;
    using SymbolVisibility = ds::SymbolVisibility;

    bool        load(const std::string& path);
    bool        load(const std::string& path, const BinaryLoadOptions& options);
    // Load `path` as a flat code blob (shellcode / firmware) mapped at `base`,
    // with no header parsing. The caller selects the disassembler arch.
    bool        loadRaw(const std::string& path, uint64_t base);
    bool        loadRaw(const std::string& path, uint64_t base,
                        const BinaryLoadOptions& options);
    // Load a PE image already MAPPED in a live process: `bytes` is a copy of the
    // module's in-memory image starting at runtime base `base` (section data sits at
    // its RVA, not its file PointerToRawData), `name` labels it. Sets metadata_->imageBase_ to
    // the real runtime base (so addresses are runtime VAs, no ASLR delta) and parses
    // the PE headers/sections/imports. A non-MZ buffer falls back to Raw@base;
    // recognized but malformed/unsupported MZ input is rejected.
    // contentHash() reflects the memory image, which deliberately differs from an
    // on-disk load — live-module analysis is in-session only (not sidecar-persisted).
    bool        loadFromMemory(std::vector<uint8_t> bytes, uint64_t base, const std::string& name);
    bool        loaded() const { return !data_.empty(); }
    BinaryLoadError             loadError() const { return loadError_; }
    const std::string&          loadErrorText() const { return loadErrorText_; }
    // True when the current image came from loadFromMemory (a live process mapping).
    bool        isMappedImage() const { return metadata_->mappedImage_; }
    void        clear();

    const std::string&          path()       const { return path_; }
    BinFormat                   format()      const { return metadata_->format_; }
    const char*                 formatName()  const;
    MachineArch                 machine()     const { return metadata_->machine_; }
    bool                        is64Bit()     const { return metadata_->is64_; }
    // Authoritative byte order of the selected structured image/slice. Current
    // ELF and Mach-O both preserve the selected image/slice byte order.
    // PE, JVM class executable payloads, and explicit Raw mappings report false.
    bool                        bigEndian()   const { return metadata_->bigEndian_; }
    // Decoder-relevant ELF header metadata. e_flags is authoritative for an
    // ELF image even when every optional ISA bit is clear; `present` keeps
    // that state distinct from non-ELF formats and Raw analyst settings.
    using ElfDecoderMetadata = ds::ElfDecoderMetadata;
    const ElfDecoderMetadata& elfDecoderMetadata() const { return metadata_->elfDecoderMetadata_; }
    uint16_t                    fileCharacteristics() const { return metadata_->fileCharacteristics_; }
    bool                        isDll() const {
        return (metadata_->format_ == BinFormat::PE32 || metadata_->format_ == BinFormat::PE32Plus) &&
               (metadata_->fileCharacteristics_ & 0x2000u) != 0; // IMAGE_FILE_DLL
    }
    uint64_t                    imageBase()   const { return metadata_->imageBase_; }
    uint64_t                    entryPoint()  const { return metadata_->entryRVA_; }
    // entryPoint() retains its historical RVA return contract.  These helpers
    // distinguish a real entry at RVA/VA zero from "no entry" and are therefore
    // the preferred interface for raw firmware.
    bool                        hasEntryPoint() const {
        if (!metadata_->entryPointPresent_) return false;
        uint64_t va = 0;
        return CheckedAddressAdd(metadata_->imageBase_, metadata_->entryRVA_, va);
    }
    bool                        rawEntryExplicit() const { return metadata_->format_ == BinFormat::Raw && metadata_->rawEntryExplicit_; }
    uint64_t                    entryPointVA() const {
        uint64_t va = 0;
        return CheckedAddressAdd(metadata_->imageBase_, metadata_->entryRVA_, va) ? va : 0;
    }
    const std::vector<uint8_t>& bytes()       const { return data_.bytes(); }
    // Constant-time, immutable byte ownership for exports/extraction. Later
    // checked image writes detach; closing/replacing this document is safe.
    std::shared_ptr<const std::vector<uint8_t>> ownedBytes() const { return data_.snapshot(); }
    // Capture on the image owner's thread (serialized with mutations). Includes
    // mapping, sections, symbols, roots and immutable JVM/GML parse models, not
    // just bytes. Workers may retain it after this object changes or is destroyed.
    // Repeated captures share one frozen revision; the cache owns no image bytes.
    std::shared_ptr<const BinaryFile> snapshot() const;
    const std::vector<Section>& sections()    const { return metadata_->sections_; }
    uint32_t                    mappedHeaderBytes() const { return metadata_->sizeOfHeaders_; }

    // Configure the analyst/detector-selected entry and additional named roots
    // for a Raw image.  Every accepted address must be backed by the mapping;
    // invalid input leaves the prior metadata unchanged.
    bool setRawEntryPointVA(uint64_t va);
    bool setAnalysisLandmarks(std::vector<AnalysisLandmark> landmarks);
    // Replace a disk-backed Raw image's complete mapping without rereading or
    // copying its bytes. Entry/landmarks are absolute addresses in the new
    // mapping. Validation is atomic; success preserves the pristine hash/path
    // and advances imageRevision so existing analysis cannot reuse old VAs.
    bool remapRaw(uint64_t base, uint64_t entryVA, bool entryExplicit,
                  std::vector<AnalysisLandmark> landmarks);
    const std::vector<AnalysisLandmark>& analysisLandmarks() const { return metadata_->analysisLandmarks_; }

    // Stable 64-bit content hash (FNV-1a) used as the persistence sidecar key.
    // Cached on first use (at load, before any patch) so writeImage() patches do
    // not change the key and split a binary's saved analysis across two sidecars.
    uint64_t                    contentHash() const;
    // Monotone in-memory image generation. Unlike contentHash(), this changes on
    // load/clear and every successful writeImage(), so derived views can invalidate
    // analysis after a patch without changing the persistence key.
    uint64_t                    imageRevision() const { return imageRevision_; }

    // Translate a virtual address to a pointer into the loaded image, or null.
    const uint8_t* ptrFromVA(uint64_t va, size_t& availOut) const;
    // Same but addressed by RVA (relative to image base). 64-bit so table walks
    // (rva + k*stride) can't wrap a 32-bit add into an aliased in-bounds slot.
    const uint8_t* ptrFromRVA(uint64_t rva, size_t& availOut) const;

    // Translate a raw file offset (an index into bytes()) to its mapped virtual
    // address. Returns false if the offset isn't backed by mapped data. Use this
    // when scanning bytes() directly (strings, byte search) so reported addresses
    // line up with the disassembly instead of being treated as RVAs.
    bool offsetToVA(uint64_t fileOffset, uint64_t& vaOut) const;

    // Inverse of offsetToVA: translate a virtual address to its backing file
    // offset (an index into bytes()). Returns false when the VA is in virtual
    // padding or otherwise has no on-disk bytes. Needed to write patches back to
    // a copy of the file.
    bool vaToOffset(uint64_t va, uint64_t& offOut) const;

    // Resolve an x86 real-mode segment:offset target to a VA backed by this
    // image. Direct conventional mappings win; Raw firmware mapped at the top
    // of the address space may also alias its final (at most) 1 MiB through the
    // conventional real-mode window. Numeric VA zero remains a valid result.
    bool resolveRealModeAlias(uint16_t segment, uint32_t offset,
                              uint64_t& vaOut) const;
    // Resolve either an ordinary decoder-supplied direct target or an x86-16
    // segment:offset transfer through this image's explicit firmware mapping.
    // The validity result is separate from the numeric VA, so mapped VA zero is
    // representable.
    bool resolveInstructionTarget(const Instruction& instruction,
                                  uint64_t& vaOut) const;

    // Transactionally overwrite exactly n bytes of the in-memory image at VA
    // `va`, so the disassembly reflects an applied (or reverted) patch. Returns
    // n on success and 0 without modifying any byte if the complete VA range is
    // not file-backed. Deliberately does NOT change contentHash() or the file.
    bool   canWriteImage(uint64_t va, size_t n) const;
    size_t writeImage(uint64_t va, const uint8_t* data, size_t n);

    // Atomically install a complete same-sized image produced by a private
    // patch-list transaction. The replacement is validated before the no-throw
    // vector swap, so allocation or validation failure while constructing the
    // candidate cannot leave a valid prefix of persisted patches applied.
    bool commitPatchedImage(std::vector<uint8_t>&& replacement);

    // Preparation owns the allocation before a document publishes bytes,
    // patch records and history together. Tokens belong to this exact image.
    class PreparedPatchImage {
        friend class BinaryFile;
        OwnedImage image_;
        const BinaryFile* owner_ = nullptr;
        uint64_t revision_ = 0;
    public:
        PreparedPatchImage() = default;
        PreparedPatchImage(PreparedPatchImage&&) noexcept = default;
        PreparedPatchImage& operator=(PreparedPatchImage&&) noexcept = default;
        PreparedPatchImage(const PreparedPatchImage&) = delete;
        PreparedPatchImage& operator=(const PreparedPatchImage&) = delete;
    };
    bool preparePatchedImage(std::vector<uint8_t>&& replacement, PreparedPatchImage& prepared) const;
    bool acceptsPreparedPatchedImage(const PreparedPatchImage& prepared) const noexcept;
    bool commitPreparedPatchedImage(PreparedPatchImage&& prepared) noexcept;

    // The first executable section, if any (used as the default disasm target).
    const Section* firstCodeSection() const;

    // PE export directory (RVA + size), zero if none / not a PE.
    uint32_t exportDirRVA()  const { return metadata_->exportRVA_; }
    uint32_t exportDirSize() const { return metadata_->exportSize_; }

    // Complete PE export-address table. There is one row per exported alias;
    // an ordinal-only slot has an empty name. Forwarders retain their textual
    // target (for example "KERNEL32.Sleep"), while local targets expose their
    // VA and whether the containing section is executable. Parsed once with
    // the image so consumers do not each grow a partial PE parser.
    using Export = ds::Export;
    const std::vector<Export>& exports() const { return metadata_->exports_; }

    // One leaf of the PE resource directory (data directory [2]). The directory
    // is a three-level tree Type -> Name/ID -> Language; a leaf carries a data
    // RVA + size + code page. `typeId`/`nameId` hold the numeric id at each
    // level unless that level used a string entry, in which case the decoded
    // UTF-8 text is in `typeName`/`name` and the corresponding *Named flag is
    // set. `va` is imageBase + dataRVA (for cross-view navigation); `fileOffset`
    // is the backing offset into bytes() when `mapped`. Parsed once with the
    // image, bounded like the export table so a hostile tree cannot spin/allocate.
    using Resource = ds::Resource;
    const std::vector<Resource>& resources() const { return metadata_->resources_; }
    // PE resource directory (RVA + size), zero if none / not a PE.
    uint32_t resourceDirRVA()  const { return metadata_->resourceRVA_; }
    uint32_t resourceDirSize() const { return metadata_->resourceSize_; }

    // PE TLS directory (data directory [9]). The directory stores VAs rather
    // than RVAs, including the callback-table pointer. A present-but-malformed
    // directory remains visible through `present`, while `directoryValid` and
    // the table flags make partial/hostile input explicit. Callback order is
    // preserved and capped; no consumer needs to walk target-controlled memory.
    using PeTlsInfo = ds::PeTlsInfo;
    const PeTlsInfo& peTls() const { return metadata_->peTls_; }

    // One symbol in an IMAGE_DELAYLOAD_DESCRIPTOR (data directory [13]).
    // Descriptor metadata is retained alongside its bounded symbol list so
    // tooling can distinguish delay-loading from the normal import table.
    using PeDelayImportSymbol = ds::PeDelayImportSymbol;
    using PeDelayImportDescriptor = ds::PeDelayImportDescriptor;
    const std::vector<PeDelayImportDescriptor>& delayImports() const { return metadata_->delayImports_; }

    // IMAGE_DEBUG_DIRECTORY records (data directory [6]). CodeView RSDS data
    // is decoded without depending on Win32 GUID types. The GUID bytes remain
    // authoritative; `codeViewGuid` is the conventional printable spelling.
    using PeDebugEntry = ds::PeDebugEntry;
    const std::vector<PeDebugEntry>& peDebugEntries() const { return metadata_->peDebugEntries_; }

    // Security-relevant prefix fields from IMAGE_LOAD_CONFIG_DIRECTORY32/64
    // (data directory [10]). Presence bits distinguish an absent field in an
    // older/smaller structure from a present field whose value is zero.
    using PeLoadConfig = ds::PeLoadConfig;
    const PeLoadConfig& peLoadConfig() const { return metadata_->peLoadConfig_; }

    // Parsed x64 IMAGE_RUNTIME_FUNCTION_ENTRY plus its UNWIND_INFO prefix.
    // Raw 16-bit unwind-code slots are retained exactly (bounded globally),
    // allowing later UI/analysis decoders to interpret operation-specific
    // operand slots without reparsing untrusted image bytes.
    using PeRuntimeFunction = ds::PeRuntimeFunction;
    const std::vector<PeRuntimeFunction>& runtimeFunctions() const { return metadata_->runtimeFunctions_; }

    // x64 PE exception directory (.pdata): the linker-emitted RUNTIME_FUNCTION
    // table, one [begin, end) VA range per function (chained-unwind continuation
    // entries are folded away). Authoritative function boundaries for function
    // discovery. Empty for non-x64 / non-PE images (ARM64 .pdata differs).
    std::vector<std::pair<uint64_t, uint64_t>> pdataRanges() const;

    // PE overlay: file bytes appended past the end of every section's raw data
    // (installers, self-extractors, and Java launchers like launch4j/jpackage
    // stash payloads there — it has no VA, so vaToOffset never reaches it).
    // Zero for ELF/Mach-O/raw and for live mappings (rawOffset is an RVA there).
    uint64_t overlayOffset() const { return metadata_->overlayOffset_; }
    uint64_t overlaySize()   const { return metadata_->overlaySize_; }
    bool     hasOverlay()    const { return metadata_->overlaySize_ != 0; }

    // PE security directory (data directory [4], the Authenticode certificate
    // table). Uniquely among directories its first field is a FILE OFFSET, not
    // an RVA — needed to carve a trailing cert off an appended-payload scan.
    uint32_t securityDirOffset() const { return metadata_->securityOff_; }
    uint32_t securityDirSize()   const { return metadata_->securitySize_; }

    // PE data directory [14] (CLR/COM descriptor). Nonzero RVA => .NET assembly.
    uint32_t clrDirRVA() const { return metadata_->clrRva_; }
    uint32_t clrDirSize() const { return metadata_->clrSize_; }

    // Resolved PE imports and undefined ELF symbols. PE rows have a
    // concrete IAT slot. An ELF undefined symbol has no one-to-one address until
    // relocation/loader resolution, so addressKnown is false and iatVA remains 0.
    using Import = ds::Import;
    const std::vector<Import>& imports() const { return metadata_->imports_; }
    // PE base relocations as (VA, type) pairs (type = IMAGE_REL_BASED_*).
    const std::vector<std::pair<uint64_t, int>>& relocations() const { return metadata_->relocs_; }

    // Bounded ELF metadata. REL/RELA rows retain the encoded offset and an
    // explicit target-valid bit so a legitimate VA zero is never confused with
    // an unresolved target. ET_REL offsets are resolved through the same
    // synthetic per-section analysis addresses used by symbols and sections.
    using ElfRelocation = ds::ElfRelocation;
    using ElfRelocationTable = ds::ElfRelocationTable;
    const std::vector<ElfRelocationTable>& elfRelocationTables() const { return metadata_->elfRelocationTables_; }
    bool elfRelocationsTruncated() const { return metadata_->elfRelocationsTruncated_; }

    using ElfLinkageKind = ds::ElfLinkageKind;
    using ElfLinkageSlot = ds::ElfLinkageSlot;
    using ElfLinkageSection = ds::ElfLinkageSection;
    const std::vector<ElfLinkageSection>& elfLinkageSections() const { return metadata_->elfLinkageSections_; }
    bool elfLinkageTruncated() const { return metadata_->elfLinkageTruncated_; }

    using ElfDynamicDependency = ds::ElfDynamicDependency;
    using ElfDynamicMetadata = ds::ElfDynamicMetadata;
    const ElfDynamicMetadata& elfDynamic() const { return metadata_->elfDynamic_; }

    using ElfVersionDefinition = ds::ElfVersionDefinition;
    using ElfVersionRequirement = ds::ElfVersionRequirement;
    using ElfSymbolVersion = ds::ElfSymbolVersion;
    using ElfVersionMetadata = ds::ElfVersionMetadata;
    const ElfVersionMetadata& elfVersions() const { return metadata_->elfVersions_; }

    using ElfInitializerKind = ds::ElfInitializerKind;
    using ElfInitializer = ds::ElfInitializer;
    using ElfInitializationMetadata = ds::ElfInitializationMetadata;
    const ElfInitializationMetadata& elfInitializers() const { return metadata_->elfInitializers_; }

    // Bounded Mach-O metadata. For a universal image, offsets in Slice refer to
    // the outer file and exactly one supported slice is selected by a stable
    // architecture preference. The remaining records describe that slice.
    using MachOSlice = ds::MachOSlice;
    using MachOSymbol = ds::MachOSymbol;
    using MachOBinding = ds::MachOBinding;
    using MachOTrieExport = ds::MachOTrieExport;
    using MachOInitializerKind = ds::MachOInitializerKind;
    using MachOInitializer = ds::MachOInitializer;
    using MachOMetadata = ds::MachOMetadata;
    const MachOMetadata& machO() const { return metadata_->machO_; }

    // Parsed Java class file (constant pool, method table) when the loaded
    // image is BinFormat::JavaClass; null otherwise. Shared so the worker's
    // JvmDisassembler can hold it across the analysis job safely.
    std::shared_ptr<const JvmClassFile> javaClass() const { return metadata_->javaClass_; }
    std::shared_ptr<const GameMakerArchive> gameMakerArchive() const { return metadata_->gameMakerArchive_; }

private:
    friend struct BehaviorImageFixtureAccess;
    // Turn the already-loaded byte buffer into one flat executable mapping.
    // Returns false when [base, base + size) cannot be represented in uint64_t.
    // This is shared by explicit raw loads, unknown files, failed structured
    // parses, and non-PE live buffers so every BinFormat::Raw has one coherent
    // section model rather than retaining partial parser state.
    bool initializeRawLayout(uint64_t base, bool mappedImage = false);
    bool rejectLoad(BinaryLoadError code, const char* message) noexcept;
    bool adoptParsedFormat(ParsedBinaryImage parsed);

    std::string          path_;
    BinaryLoadError      loadError_ = BinaryLoadError::None;
    std::string          loadErrorText_;
    OwnedImage data_;
    uint64_t             imageRevision_ = 1;
    mutable std::weak_ptr<const BinaryFile> snapshot_;
    mutable uint64_t     hash_      = 0;       // cached contentHash of the pristine file
    mutable bool         hashValid_ = false;   // false until first contentHash() / reset by clear()
    std::shared_ptr<const BinaryImageMetadata> metadata_ = EmptyBinaryImageMetadata();
};

// Apply loader-owned decoder metadata to a requested configuration. Structured
// image architecture, byte order, and declared ISA feature bits are
// authoritative; Raw images retain every analyst-selected field unchanged.
DecoderConfig DecoderConfigForImage(const BinaryFile& image,
                                    DecoderConfig requested);

} // namespace ds
