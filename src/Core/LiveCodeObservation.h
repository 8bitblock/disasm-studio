#pragma once
#include "DebuggerThreadCommands.h"
#include "DocumentNavigation.h"
#include "../Disasm/IDisassembler.h"
#include <array>

namespace ds {
// A busy ownership lock is unknown, not evidence that the captured stop retired.
enum class LiveCodeObservationState : uint8_t { Current, Busy, Retired };
struct LiveCodeModule {
    RuntimeVA base{0};
    uint64_t size = 0, incarnation = 0;
    bool operator==(const LiveCodeModule&) const = default;
};
// Byte-observation authority only. A held stop remains useful after a failed
// register capture; it never authorizes a register, execution or memory mutation.
struct LiveCodeReadOwner {
    DebugHeldStopIdentity stop;
    uint64_t memoryRevision = 0;
    RuntimeVA address{0};
    uint32_t bytes = 0;
    bool is32 = false;
    uint8_t moduleCount = 0;
    std::array<LiveCodeModule,16> modules{};
    bool valid() const noexcept {
        if (!stop.valid() || !memoryRevision || !bytes || bytes > 16384 ||
            uint64_t(bytes - 1) > UINT64_MAX-address.value() || moduleCount > modules.size()) return false;
        for(size_t i=0;i<moduleCount;++i) if(!modules[i].incarnation ||
            (modules[i].size&&modules[i].size-1 > UINT64_MAX-modules[i].base.value())) return false;
        return true;
    }
    bool operator==(const LiveCodeReadOwner&) const = default;
};
struct LivePseudocodeScope {
    LiveCodeReadOwner read;
    DocumentId document;
    uint64_t imageGeneration=0,imageRevision=0,liveRevision=0;
    uint64_t functionsRevision=0,namesRevision=0,projectRevision=0,symbolRevision=0,symbolGeneration=0;
    DecoderConfig decoder,fileDecoder;
    bool extentKnown=false,extentClipped=false,mappedImage=false;
    RuntimeVA mappedBase{0};
    uint64_t mappedSize=0;
    bool valid() const noexcept {
        return read.valid()&&bool(document)&&imageGeneration&&
            decoder.arch==(read.is32?Arch::X86:Arch::X64)&&decoder.byteOrder==ByteOrder::Little&&
            (extentKnown||read.bytes<=4096);
    }
    bool operator==(const LivePseudocodeScope&) const = default;
};
inline bool LiveCodeRangesOverlap(RuntimeVA a,uint64_t as,RuntimeVA b,uint64_t bs) noexcept {
    return as&&bs&&(a<=b ? b.value()-a.value()<as : a.value()-b.value()<bs);
}
inline bool LiveCodeModuleRelevant(const LiveCodeReadOwner& owner,const LiveCodeModule& module) noexcept {
    // An unknown-size module preceding the range might cover it. Track that
    // incarnation conservatively for retirement; this does not invent bounds.
    return module.size?LiveCodeRangesOverlap(owner.address,owner.bytes,module.base,module.size):
        module.base<=owner.address||module.base.value()-owner.address.value()<owner.bytes;
}
template<class ModuleAt>
bool LiveCodeReadOwnerMatches(const LiveCodeReadOwner& expected,const DebugHeldStopIdentity& stop,
    uint64_t memoryRevision,bool pending,bool is32,size_t moduleCount,ModuleAt moduleAt) noexcept {
    if(!expected.valid()||expected.stop!=stop||expected.memoryRevision!=memoryRevision||pending||
        expected.is32!=is32||moduleCount>4096)return false;
    size_t seen=0;
    for(size_t i=0;i<moduleCount;++i){
        const LiveCodeModule module=moduleAt(i);
        if(!LiveCodeModuleRelevant(expected,module))continue;
        if(seen>=expected.moduleCount||module!=expected.modules[seen++])return false;
    }
    return seen==expected.moduleCount;
}
} // namespace ds
