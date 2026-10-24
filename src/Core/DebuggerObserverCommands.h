#pragma once
#include "DebuggerCommand.h"
#include "DebuggerThreadCommands.h"
#include "DebuggerSoftwareBreakpointCommands.h"
#include "AuthorizationWatch.h"
#include "GameMakerDebugProtocol.h"
#include <array>
#include <vector>
#include <memory>

namespace ds {
// Three independently bounded policy owners; a second request for the same
// owner is refused until its receipt settles. No queued request is overwritten.
enum class DebugObserverOperation { TraceStart, TraceStop, NetworkStart, NetworkStop, AuthorizationStart, AuthorizationStop };
inline constexpr size_t kDebugObserverFamilyCount = 3;
inline size_t DebugObserverFamily(DebugObserverOperation operation) noexcept { return static_cast<size_t>(operation)/2; }
inline bool DebugObserverStarting(DebugObserverOperation operation) noexcept { return static_cast<size_t>(operation)%2 == 0; }
struct DebugObserverRequest {
    DebugSessionAuthority session;
    DebugObserverOperation operation = DebugObserverOperation::TraceStop;
    std::vector<uint64_t> traceSites;
    size_t traceLimit = 65536;
    DebugBreakpointBinding traceBinding{DebugBreakpointProcessAddress{}}; // explicit direct/JIT address authority
    std::shared_ptr<const AuthorizationWatchPlan> authorization;
    AuthorizationWatchOptions authorizationOptions;
};
struct DebugObserverDescription {
    DebugSessionAuthority session;
    DebugObserverOperation operation = DebugObserverOperation::TraceStop;
    size_t requestedSites = 0;
    DebugBreakpointBinding binding{DebugBreakpointProcessAddress{}};
    uint64_t documentId=0, imageGeneration=0;
};
inline DebugCommandError ValidateDebugObserverRequest(const DebugObserverRequest& request) noexcept {
    if (!request.session.valid() || DebugObserverFamily(request.operation)>=kDebugObserverFamilyCount ||
        request.traceSites.size()>65536 || request.traceSites.capacity()>65536 || !request.traceLimit || request.traceLimit>65536)
        return DebugCommandError::InvalidArgument;
    if (request.operation==DebugObserverOperation::TraceStart) {
        if(request.traceSites.empty())return DebugCommandError::InvalidArgument;
        if(const auto* module=std::get_if<DebugBreakpointModule>(&request.traceBinding))
            for(uint64_t va:request.traceSites)if(!module->contains(RuntimeVA{va}))return DebugCommandError::ModuleChanged;
    }
    if (request.operation!=DebugObserverOperation::TraceStart && !request.traceSites.empty()) return DebugCommandError::InvalidArgument;
    if (request.operation!=DebugObserverOperation::AuthorizationStart) return request.authorization ? DebugCommandError::InvalidArgument : DebugCommandError::None;
    if(!request.authorization)return DebugCommandError::InvalidArgument;
    const auto& p=*request.authorization;
    // Attached commands carry signatures, not prelaunch image copies. Bound
    // both retained capacities and text before making an independent snapshot.
    if(!p.requireExactModuleIdentity || !p.documentId || !p.documentImageGeneration || !CompleteAuthorizationWatchModuleIdentity(p.expectedModule) ||
       p.sites.empty() || p.sites.size()>512 || p.sites.capacity()>512 || p.launchSource.bytes ||
       p.documentIdentity.capacity()>4096 || p.imagePath.capacity()>32768 || p.expectedModule.name.capacity()>4096 || p.expectedModule.path.capacity()>32768)
        return DebugCommandError::InvalidArgument;
    for(const auto& site:p.sites) {
        if(site.label.capacity()>4096)return DebugCommandError::InvalidArgument;
        if(site.stateApi && (site.stateApi->dll.capacity()>4096 || site.stateApi->symbol.capacity()>4096 || site.stateApi->operation.capacity()>4096))return DebugCommandError::InvalidArgument;
    }
    return DebugCommandError::None;
}
inline DebugObserverDescription DescribeDebugObserver(const DebugObserverRequest& r) noexcept {
    DebugObserverDescription description{r.session,r.operation,r.authorization?r.authorization->sites.size():r.traceSites.size(),r.traceBinding};
    if(r.authorization) {
        const auto& module=r.authorization->expectedModule;
        description.binding=DebugBreakpointModule{RuntimeVA{module.base},module.size,module.loadGeneration};
        description.documentId=r.authorization->documentId;description.imageGeneration=r.authorization->documentImageGeneration;
    }
    return description;
}
struct DebugGmlNumericRequest {
    DebugSessionAuthority session;
    GmlPauseIdentity owner;
    DebugThreadIdentity thread;
    uint64_t snapshotRevision=0;
    uint32_t slot=0;
    std::array<char,129> value{};
    uint32_t valueSize=0;
};
inline DebugCommandError ValidateDebugGmlNumericRequest(const DebugGmlNumericRequest& r) noexcept {
    return r.session.valid() && r.owner.pid==r.session.target.pid && r.owner.sessionGeneration==r.session.target.sessionGeneration &&
        r.owner.helperGeneration && r.owner.stopSequence && r.thread.valid() && r.thread.tid==r.owner.tid && DebugTargetIdentityMatches(r.thread.target,r.session.target) &&
        r.snapshotRevision && r.valueSize && r.valueSize<=128 && r.value[r.valueSize]==0 ? DebugCommandError::None : DebugCommandError::InvalidArgument;
}
// Allocation-free checked numeric payload policy, shared by the native owner
// and fault-injection tests. The caller retains the original process handle and
// held event until this reports Committed, Restored or original-object exit.
struct DebugNumericWrite {
    uint64_t address=0;
    GmlRValue before;
    std::array<uint8_t,8> bytes{};
    uint32_t count=0;
};
struct DebugNumericIo {
    void* original=nullptr;
    bool (*read)(void*,uint64_t,void*,size_t)=nullptr;
    bool (*write)(void*,uint64_t,const void*,size_t)=nullptr;
};
inline bool RestoreDebugNumeric(const DebugNumericIo& io,const DebugNumericWrite& write) noexcept {
    if(!io.original || !io.read || !io.write || !write.count || write.count>8 || write.address>UINT64_MAX-(sizeof(GmlRValue)-1))return false;
    GmlRValue observed{};
    return io.write(io.original,write.address,&write.before.payload,write.count) &&
        io.read(io.original,write.address,&observed,sizeof(observed)) && observed==write.before;
}
inline bool ApplyDebugNumeric(const DebugNumericIo& io,const DebugNumericWrite& write,GmlRValue& observed,bool& attempted) noexcept {
    attempted=false;
    if(!io.original || !io.read || !io.write || !write.count || write.count>8 || write.address>UINT64_MAX-(sizeof(GmlRValue)-1))return false;
    GmlRValue desired=write.before;
    for(size_t i=0;i<write.count;++i)reinterpret_cast<uint8_t*>(&desired.payload)[i]=write.bytes[i];
    GmlRValue before{};
    if(!io.read(io.original,write.address,&before,sizeof(before)) || before!=write.before)return false;
    attempted=true;
    return io.write(io.original,write.address,write.bytes.data(),write.count) &&
        io.read(io.original,write.address,&observed,sizeof(observed)) && observed==desired;
}
enum class DebugObserverEffect { Unchanged, PolicyApplied, VerifiedCommitted, VerifiedRestored, RecoveryRequired, TargetExited };
struct DebugObserverReport {
    DebugObserverEffect effect=DebugObserverEffect::Unchanged;
    size_t installed=0, skipped=0;
    uint64_t generation=0;
    // PolicyApplied with zero installed probes explicitly means an accepted
    // live policy awaiting module discovery, never successful probe installation.
};
} // namespace ds
