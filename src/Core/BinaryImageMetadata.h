#pragma once
#include "BinaryMetadataTypes.h"

namespace ds {

// Constructed privately by one format parser (or a Raw edit transaction), then
// shared only as const. Byte edits do not rewrite loader facts; snapshots retain
// the exact mapping and parsed metadata independently of later replacements.
struct BinaryImageMetadata {
    std::vector<Section> sections_;
    BinFormat            format_     = BinFormat::Unknown;
    MachineArch          machine_    = MachineArch::Unknown;
    bool                 is64_       = true;
    bool                 bigEndian_  = false;
    ElfDecoderMetadata   elfDecoderMetadata_;
    uint16_t             fileCharacteristics_ = 0; // PE COFF Characteristics
    bool                 mappedImage_ = false;   // image came from a live process mapping
    uint64_t             mappedBase_  = 0;        // runtime base override for a mapped image
    uint64_t             imageBase_  = 0;
    uint64_t             entryRVA_   = 0;
    bool                 entryPointPresent_ = false;
    bool                 rawEntryExplicit_ = false;
    std::vector<AnalysisLandmark> analysisLandmarks_;
    uint32_t             exportRVA_  = 0;
    uint32_t             exportSize_ = 0;
    uint32_t             importRVA_  = 0;
    uint32_t             importSize_ = 0;
    uint32_t             relocRVA_   = 0;
    uint32_t             relocSize_  = 0;
    uint32_t             exceptRVA_  = 0;   // data dir [3]: exception directory (.pdata)
    uint32_t             exceptSize_ = 0;
    uint32_t             resourceRVA_  = 0; // data dir [2]: resource directory (.rsrc)
    uint32_t             resourceSize_ = 0;
    uint32_t             debugRVA_      = 0; // data dir [6]: IMAGE_DEBUG_DIRECTORY array
    uint32_t             debugSize_     = 0;
    uint32_t             tlsRVA_        = 0; // data dir [9]: IMAGE_TLS_DIRECTORY
    uint32_t             tlsSize_       = 0;
    uint32_t             loadConfigRVA_ = 0; // data dir [10]: IMAGE_LOAD_CONFIG_DIRECTORY
    uint32_t             loadConfigSize_= 0;
    uint32_t             delayImportRVA_= 0; // data dir [13]: delay-load descriptors
    uint32_t             delayImportSize_= 0;
    uint64_t             overlayOffset_ = 0;   // file offset of PE overlay data (0 = none)
    uint64_t             overlaySize_   = 0;
    uint32_t             securityOff_   = 0;   // data dir [4]: file offset (not RVA!)
    uint32_t             securitySize_  = 0;
    uint32_t             clrRva_        = 0;   // data dir [14]: CLR/COM descriptor
    uint32_t             clrSize_       = 0;
    uint32_t             sizeOfHeaders_ = 0;   // effective PE header span (declared size clamped before sections)
    std::vector<Export>                    exports_;
    std::vector<Resource>                  resources_;
    std::vector<Import>                    imports_;
    std::vector<std::pair<uint64_t, int>>  relocs_;
    std::vector<ElfRelocationTable>        elfRelocationTables_;
    bool                                   elfRelocationsTruncated_ = false;
    std::vector<ElfLinkageSection>         elfLinkageSections_;
    bool                                   elfLinkageTruncated_ = false;
    ElfDynamicMetadata                     elfDynamic_;
    ElfVersionMetadata                     elfVersions_;
    ElfInitializationMetadata              elfInitializers_;
    MachOMetadata                          machO_;
    PeTlsInfo                              peTls_;
    std::vector<PeDelayImportDescriptor>   delayImports_;
    std::vector<PeDebugEntry>              peDebugEntries_;
    PeLoadConfig                           peLoadConfig_;
    std::vector<PeRuntimeFunction>         runtimeFunctions_;
    std::shared_ptr<const JvmClassFile>    javaClass_;   // set for BinFormat::JavaClass
    std::shared_ptr<const GameMakerArchive> gameMakerArchive_;
};

// Empty images and noexcept clear/reject paths require no allocation.
inline const BinaryImageMetadata kEmptyBinaryImageMetadata;
inline std::shared_ptr<const BinaryImageMetadata> EmptyBinaryImageMetadata() noexcept {
    return {std::shared_ptr<const BinaryImageMetadata>{}, &kEmptyBinaryImageMetadata};
}

} // namespace ds
