#include "BinaryViewTab.h"
#include "../App.h"
#include "imgui.h"
#include <algorithm>
#include <cstdio>

namespace ds {
LiveExportScope BinaryViewTab::liveExportScope(AppContext& ctx,const DbgSnapshot& snapshot) const {
    if(!documentMatches(ctx)||snapshot.memoryMutationPending||
       (snapshot.state!=DbgState::Running&&snapshot.state!=DbgState::Paused))return {};
    LiveExportScope scope{ctx.staticDocumentId(),ctx.staticImageGeneration(),ctx.staticBinary().imageRevision(),
        snapshot.memoryObservationRevision,ctx.staticDecoderConfig(),{snapshot.pid,snapshot.sessionGeneration}};
    return scope;
}
bool BinaryViewTab::currentLiveExport(AppContext& ctx,const LiveExportRequest& request) const {
    const auto* snapshot=ctx.frameDebugSnapshot?ctx.frameDebugSnapshot:frameSnap_;
    return snapshot&&request.valid()&&liveExportScope_==request.scope&&liveExports_.owns(request)&&
        liveExportScope(ctx,*snapshot)==request.scope&&
        ctx.debug.moduleReadOwnerMatches(request.module,request.scope.memoryRevision);
}
void BinaryViewTab::maintainLiveExports(AppContext& ctx,const DbgSnapshot& snapshot) {
    const auto scope=liveExportScope(ctx,snapshot);
    const int frame=ImGui::GetCurrentContext()?ImGui::GetFrameCount():liveExportFrame_+1;
    if(scope==liveExportScope_&&frame==liveExportFrame_&&liveExports_.boundTo(scope))return;
    liveExportFrame_=frame;
    bool sameModules=snapshot.modules.size()==liveExportModuleOwners_.size();
    if(sameModules)for(size_t i=0;i<snapshot.modules.size();++i) {
        const auto& a=snapshot.modules[i];const auto& b=liveExportModuleOwners_[i];
        if(a.base!=b.base.value()||a.size!=b.size||a.loadGeneration!=b.loadGeneration){sameModules=false;break;}
    }
    if(scope!=liveExportScope_||!sameModules||!liveExports_.boundTo(scope)) {
        liveExports_.retire();liveExportScope_={};
        symCacheLive_.clear();liveExportStarts_.clear();
        symbolIndexSig_=~0ull;liveExportStatus_=LiveExportStatus::Missing;
        if(snapshot.modules.size()>4096){liveExportStatus_=LiveExportStatus::Budget;return;}
        try {
            std::vector<LiveInspectionModule> modules;modules.reserve(snapshot.modules.size());
            for(const auto& module:snapshot.modules)modules.push_back({RuntimeVA{module.base},module.size,module.loadGeneration});
            liveExportModuleOwners_.swap(modules);liveExportScope_=scope;liveExports_.bind(scope);
        }catch(...){liveExportStatus_=LiveExportStatus::Failed;return;}
    }
    try {
        liveExports_.poll([&](const auto& request){
            return request.scope==scope&&ctx.debug.moduleReadOwnerMatches(request.module,request.scope.memoryRevision);
        });
    }catch(...){liveExports_.retire();liveExportScope_={};liveExportStatus_=LiveExportStatus::Failed;symbolIndexSig_=~0ull;}
    if(liveExportRevision_!=liveExports_.revision()) {
        liveExportRevision_=liveExports_.revision();symCacheLive_.clear();
    }
    if(liveExports_.working())ctx.wantContinuousRedraw=true;
}
LiveExportObservation BinaryViewTab::requestLiveExports(AppContext& ctx,const DbgSnapshot& snapshot,
                                                        const DbgModule& module) {
    if(!liveExportScope_.valid()||module.name.size()>4096)return {LiveExportStatus::Invalid};
    try {
        const auto slash=module.name.find_last_of("/\\");
        std::string name=slash==std::string::npos?module.name:module.name.substr(slash+1);
        const auto dot=name.find_last_of('.');if(dot!=std::string::npos)name.resize(dot);
        LiveExportRequest request{liveExportScope(ctx,snapshot),
            {{snapshot.pid,snapshot.sessionGeneration},RuntimeVA{module.base},module.size,module.loadGeneration},std::move(name)};
        if(!request.valid())return {LiveExportStatus::Invalid};
        if(!ctx.debug.moduleReadOwnerMatches(request.module,request.scope.memoryRevision))return {LiveExportStatus::Retired};
        auto* debugger=&ctx.debug;const auto revision=request.scope.memoryRevision;
        LiveExportReader reader{
            [debugger,revision](const auto& owner){return debugger->moduleReadOwnerMatches(owner,revision);},
            [debugger](auto target,auto address,auto output){return debugger->readMemory(target,address,output);}};
        auto result=liveExports_.request(std::move(request),reader);
        if(result.status==LiveExportStatus::Queued||result.status==LiveExportStatus::Reading)ctx.wantContinuousRedraw=true;
        liveExportStatus_=result.status;return result;
    }catch(...){liveExportStatus_=LiveExportStatus::Failed;return {LiveExportStatus::Failed};}
}
void BinaryViewTab::appendLiveExportSymbols(AppContext& ctx,const DbgSnapshot& snapshot) {
    const int frame=ImGui::GetCurrentContext()?ImGui::GetFrameCount():liveExportGoFrame_+1;
    if(frame==liveExportGoFrame_)return;
    liveExportGoFrame_=frame;
    if(liveExportGoBlocked_)return;
    if(liveExportGoBytes_>=64u*1024u*1024u||symbolIndex_.size()>=120000) {
        liveExportGoStatus_=LiveExportStatus::Budget;liveExportGoBlocked_=true;return;
    }
    if(!liveExportScope_.valid()||snapshot.modules.size()>4096){
        if(snapshot.modules.size()>4096)liveExportStatus_=LiveExportStatus::Budget;
        return;
    }
    constexpr size_t maxRows=120000,maxBytes=64u*1024u*1024u;
    size_t rows=0,copied=0,modules=0;
    while(liveExportGoModule_<snapshot.modules.size()&&rows<512&&modules<16) {
        const auto& module=snapshot.modules[liveExportGoModule_];
        auto observed=requestLiveExports(ctx,snapshot,module);
        if(observed.status!=LiveExportStatus::Complete&&observed.status!=LiveExportStatus::Empty&&
           observed.status!=LiveExportStatus::Reading&&observed.status!=LiveExportStatus::Queued)
            liveExportGoStatus_=observed.status;
        if(observed.status==LiveExportStatus::Reading||observed.status==LiveExportStatus::Queued||
           observed.status==LiveExportStatus::Busy)return;
        if(observed.catalog) {
            const auto& catalog=*observed.catalog;
            while(liveExportGoRow_<catalog.entries.size()&&rows<512) {
                const auto& row=catalog.entries[liveExportGoRow_];
                const size_t text=row.name.capacity()+row.lower.capacity()+2;
                if(text>256u*1024u-copied){ctx.wantContinuousRedraw=true;return;}
                if(symbolIndex_.size()>=maxRows||text+sizeof(SymEntry)>maxBytes-liveExportGoBytes_){
                    liveExportGoStatus_=LiveExportStatus::Budget;liveExportGoBlocked_=true;return;
                }
                // Strings and any vector growth are prepared before the row is
                // counted. Failure leaves the cursor on this same owned row.
                try {
                    SymEntry prepared{row.address.value(),row.name,row.lower,{},true,observed.catalog,liveExportGoRow_};
                    const size_t retained=prepared.name.capacity()+prepared.lower.capacity()+prepared.alias.capacity()+3;
                    size_t capacity=symbolIndex_.capacity();
                    if(symbolIndex_.size()==capacity)capacity=(std::min)(maxRows,(std::max)(symbolIndex_.size()+1,capacity+capacity/2));
                    const size_t storage=(capacity-symbolIndex_.capacity())*sizeof(SymEntry);
                    if(retained+storage>maxBytes-liveExportGoBytes_){liveExportGoStatus_=LiveExportStatus::Budget;liveExportGoBlocked_=true;return;}
                    if(capacity>symbolIndex_.capacity())symbolIndex_.reserve(capacity);
                    if(!ctx.debug.moduleReadOwnerMatches(catalog.owner.module,catalog.owner.scope.memoryRevision)) {
                        liveExportGoStatus_=LiveExportStatus::Retired;liveExportGoBlocked_=true;return;
                    }
                    symbolIndex_.push_back(std::move(prepared));liveExportGoBytes_+=retained+storage;
                }catch(...){liveExportGoStatus_=LiveExportStatus::Failed;liveExportGoBlocked_=true;return;}
                ++liveExportGoRow_;++rows;copied+=text;gotoFilterLast_="\x01";
            }
            if(liveExportGoRow_<catalog.entries.size()){ctx.wantContinuousRedraw=true;return;}
        }
        ++liveExportGoModule_;liveExportGoRow_=0;++modules;
    }
    if(liveExportGoModule_<snapshot.modules.size())ctx.wantContinuousRedraw=true;
}
void BinaryViewTab::updateLiveExportStarts(AppContext& ctx,const DbgSnapshot& snapshot) {
    maintainLiveExports(ctx,snapshot);liveExportStarts_.clear();
    if(liveListing_.rows().empty())return;
    const auto first=liveListing_.rows().front().address;
    for(const auto& module:snapshot.modules) {
        if(!module.size||first<module.base||first-module.base>=module.size)continue;
        const auto observed=requestLiveExports(ctx,snapshot,module);
        if(!observed.catalog)return;
        const auto& entries=observed.catalog->entries;
        // At most the decoded window's256 rows, even when100,000 export names
        // alias one address. Range-scanning names would still be unbounded UI work.
        try { for(const auto& instruction:liveListing_.rows()) {
            const auto found=std::lower_bound(entries.begin(),entries.end(),RuntimeVA{instruction.address},
                [](const auto& row,RuntimeVA address){return row.address<address;});
            if(found!=entries.end()&&found->address.value()==instruction.address)liveExportStarts_.insert(instruction.address);
        }}catch(...){liveExportStarts_.clear();liveExportStatus_=LiveExportStatus::Failed;}
        return;
    }
}
bool BinaryViewTab::navigateExportSymbol(AppContext& ctx,const SymEntry& symbol,bool popup) {
    if(!symbol.live)return resolveGotoAddress(ctx,symbol.addr,false,popup);
    const auto owner=symbol.exportOwner;
    const auto row=symbol.exportRow;const auto address=symbol.addr;
    if(!owner||row>=owner->entries.size()||
       owner->entries[row].address.value()!=address||!currentLiveExport(ctx,owner->owner)) {
        // Refuse immediately, but do not clear a table/filter while its caller
        // still borrows a row. The next index build retires the displayed rows.
        symbolIndexSig_=~0ull;
        gotoStatus_="Export navigation retired: rebuild names for the current document and module.";return false;
    }
    pendingGoto_={};
    if(!liveNavigate(RuntimeVA{address},owner->owner.scope.target)) {
        gotoStatus_="Export navigation retired: the target changed.";return false;
    }
    gotoStatus_.clear();return true;
}
} // namespace ds
