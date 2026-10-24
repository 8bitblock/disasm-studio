#pragma once
#include "LiveCodeObservation.h"

namespace ds {
enum class LiveListingExecution : uint8_t { Unavailable, Running, Paused };
// Listing reads may observe a running target. This witness never grants pause,
// register, execution or mutation authority and does not weaken pseudocode's
// held-stop-only owner.
struct LiveListingReadOwner {
    DebugSessionAuthority session;
    LiveListingExecution execution = LiveListingExecution::Unavailable;
    uint64_t stopGeneration = 0, memoryRevision = 0;
    uint32_t selectedTid = 0;
    DebugThreadIdentity selected;
    bool selectedKnown = false, is32 = false;
    RuntimeVA address{0};
    uint32_t bytes = 0;
    uint8_t moduleCount = 0;
    std::array<LiveCodeModule,16> modules{};
    bool valid() const noexcept {
        if (!session.valid() || !memoryRevision || !bytes || bytes > 4352 ||
            uint64_t(bytes-1) > UINT64_MAX-address.value() || moduleCount > modules.size()) return false;
        if (execution != LiveListingExecution::Running && execution != LiveListingExecution::Paused) return false;
        if (selectedKnown && (!selected.valid() || selected.tid != selectedTid ||
            !DebugTargetIdentityMatches(selected.target,session.target))) return false;
        if (execution == LiveListingExecution::Paused && (!stopGeneration || !selectedKnown)) return false;
        for (size_t i=0;i<moduleCount;++i) if (!modules[i].incarnation ||
            (modules[i].size && modules[i].size-1 > UINT64_MAX-modules[i].base.value())) return false;
        return true;
    }
    bool operator==(const LiveListingReadOwner&) const = default;
};
inline bool LiveListingModuleRelevant(const LiveListingReadOwner& owner,const LiveCodeModule& module) noexcept {
    return module.size ? LiveCodeRangesOverlap(owner.address,owner.bytes,module.base,module.size) :
        module.base <= owner.address || module.base.value()-owner.address.value() < owner.bytes;
}
template<class ModuleAt>
bool LiveListingReadOwnerMatches(const LiveListingReadOwner& expected,
    DebugSessionAuthority session,LiveListingExecution execution,uint64_t stopGeneration,
    uint32_t selectedTid,DebugThreadIdentity selected,bool selectedKnown,
    uint64_t memoryRevision,bool pending,bool is32,size_t moduleCount,ModuleAt moduleAt) noexcept {
    if(!expected.valid() || expected.session!=session || expected.execution!=execution ||
       expected.stopGeneration!=stopGeneration || expected.selectedTid!=selectedTid ||
       expected.selectedKnown!=selectedKnown || (selectedKnown && expected.selected!=selected) ||
       expected.memoryRevision!=memoryRevision || pending || expected.is32!=is32 || moduleCount>4096)return false;
    size_t seen=0;
    for(size_t i=0;i<moduleCount;++i){
        const LiveCodeModule module=moduleAt(i);
        if(!LiveListingModuleRelevant(expected,module))continue;
        if(seen>=expected.moduleCount || module!=expected.modules[seen++])return false;
    }
    return seen==expected.moduleCount;
}
// No native handles or mutable function pointers are retained in this stamp.
struct LiveListingSource {
    DocumentId document;
    uint64_t imageGeneration=0,imageRevision=0,functionsRevision=0,liveRevision=0;
    uintptr_t functionStorage=0;
    size_t functionCount=0;
    DecoderConfig fileDecoder,decoder;
    bool mapped=false;
    RuntimeVA mappedBase{0};
    uint64_t mappedSize=0,fileBase=0;
    bool operator==(const LiveListingSource&) const = default;
};
struct LiveListingScope {
    LiveListingReadOwner read;
    LiveListingSource source;
    bool valid() const noexcept {
        return read.valid() && bool(source.document) && source.imageGeneration &&
            source.decoder.arch == (read.is32?Arch::X86:Arch::X64) && source.decoder.byteOrder == ByteOrder::Little;
    }
    bool operator==(const LiveListingScope&) const = default;
};
inline bool CompatibleLiveListingGeometry(const LiveListingScope& a,const LiveListingScope& b) noexcept {
    // Only addresses/boundaries from a retired window may cross observation
    // refreshes. Its bytes/decoded semantics never become current again.
    return a.read.session==b.read.session && a.read.is32==b.read.is32 &&
        a.source.document==b.source.document && a.source.imageGeneration==b.source.imageGeneration &&
        a.source.fileDecoder==b.source.fileDecoder && a.source.decoder==b.source.decoder &&
        a.source.mapped==b.source.mapped && a.source.mappedBase==b.source.mappedBase &&
        a.source.mappedSize==b.source.mappedSize && a.source.fileBase==b.source.fileBase;
}
inline bool SameLiveListingEnvironment(LiveListingScope a,LiveListingScope b) noexcept {
    // Read envelope changes during scrolling; all other witnesses remain exact.
    a.read.address=b.read.address; a.read.bytes=b.read.bytes;
    a.read.modules=b.read.modules; a.read.moduleCount=b.read.moduleCount;
    return a==b;
}
} // namespace ds
