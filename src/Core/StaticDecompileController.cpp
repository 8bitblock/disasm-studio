#include "StaticDecompileController.h"
#include "BinaryFile.h"
#include <tuple>
#include <algorithm>
#include <limits>
#include <stdexcept>

namespace ds {
namespace {
uint64_t mintRequest() noexcept {
    static std::atomic_uint64_t next{1};
    uint64_t value=next.load();
    while(value!=UINT64_MAX) if(next.compare_exchange_weak(value,value+1))return value;
    return 0; // Exhaustion refuses, never reuses another controller's authority.
}
}
bool StaticDecompileScope::valid() const noexcept {
    if (!owner.valid() || !generation || end <= function || end - function > (bounded ? 4096u : 16384u) ||
        (bounded && !boundedGeneration) || chunks.empty() || chunks.size() > 8192 ||
        representation < DecompileRepresentationLevel::Low || representation > DecompileRepresentationLevel::High) return false;
    if(bounded&&(chunks.size()!=1||chunks.front().address!=function||chunks.front().size!=end-function))return false;
    for (const auto& chunk : chunks)
        if (!chunk.size || chunk.size > UINT64_MAX - chunk.address) return false;
    return true;
}
bool StaticDecompileScope::operator==(const StaticDecompileScope& rhs) const noexcept {
    if (owner != rhs.owner || generation != rhs.generation || function != rhs.function || end != rhs.end ||
        boundedGeneration != rhs.boundedGeneration || bounded != rhs.bounded ||
        ownershipTruncated != rhs.ownershipTruncated || representation != rhs.representation || chunks.size() != rhs.chunks.size()) return false;
    for (size_t i=0;i<chunks.size();++i)
        if (chunks[i].address!=rhs.chunks[i].address || chunks[i].size!=rhs.chunks[i].size) return false;
    return true;
}
const char* StaticDecompileStateText(StaticDecompileState state) noexcept {
    switch(state) {
    case StaticDecompileState::Idle: return "Choose a function to decompile.";
    case StaticDecompileState::Pending: return "Decompiling on the analysis worker.";
    case StaticDecompileState::Ready: return "Decompilation ready.";
    case StaticDecompileState::Cancelled: return "Decompilation was cancelled or superseded; select Refresh to retry.";
    case StaticDecompileState::Failed: return "Decompilation preparation or publication failed; select Refresh to retry.";
    case StaticDecompileState::Overloaded: return "Decompilation ownership budget exceeded; select Refresh to retry.";
    case StaticDecompileState::Unowned: return "No analyzed function owns this address; an explicit bounded request is required.";
    } return "Decompilation unavailable.";
}
StaticDecompileResult::~StaticDecompileResult() { if(storage) {storage->bytes.fetch_sub(bytes);storage->entries.fetch_sub(1);} }
StaticDecompileController::StaticDecompileController(StaticDecompileLimits limits)
    :limits_(limits),storage_(std::make_shared<StaticDecompileStorage>()) {}
void StaticDecompileController::retire() noexcept {
    if (!++generation_) ++generation_;
    selected_=0; selection_.reset(); current_.reset(); cache_.clear();attempt_.valid=false;
    for(auto& request:requests_) request.reset();
    state_=StaticDecompileState::Idle;
}
void StaticDecompileController::synchronize(StaticDecompileOwner owner) noexcept {
    if(owner_==owner) return;
    retire();owner_=owner;metadata_.bindings.reset();metadata_.seen=false;clearMetadataRecords();
    ownershipPending_=false;ownershipValid_=false;
    boundedValid_=false; if(!++boundedGeneration_) ++boundedGeneration_;
    retireNames();
}
void StaticDecompileController::ownershipPending() noexcept {
    if(!ownershipPending_) retire();
    ownershipPending_=true;ownershipValid_=false;
}
void StaticDecompileController::ownershipAvailable(bool available) noexcept {
    const bool changed=ownershipPending_||ownershipValid_!=available;
    ownershipPending_=false;ownershipValid_=available;
    if(!available&&changed) {retire();state_=StaticDecompileState::Unowned;}
}
void StaticDecompileController::authorizeBounded(uint64_t cursor) noexcept {
    retire();boundedCursor_=cursor;boundedValid_=true;
    if(!++boundedGeneration_) ++boundedGeneration_;
}
bool StaticDecompileController::boundedAuthorized(uint64_t cursor,bool owned) noexcept {
    if(boundedValid_&&(boundedCursor_!=cursor||owned)) retireBounded();
    return boundedValid_;
}
void StaticDecompileController::retireBounded() noexcept {
    if(boundedValid_) {boundedValid_=false;retire();}
}
void StaticDecompileController::refresh() noexcept {retire();bypass_=true;}
bool StaticDecompileController::matchesSelection(const StaticDecompileScope& scope) const noexcept {
    return selection_&&*selection_==scope;
}
bool StaticDecompileController::terminalFor(const StaticDecompileScope& scope) const noexcept {
    // This allocation-free stamp only suppresses automatic retry after refusal;
    // it never grants result/action authority (which needs the complete scope).
    return state_!=StaticDecompileState::Pending&&state_!=StaticDecompileState::Ready&&
        attempt_.valid&&attempt_.owner==scope.owner&&attempt_.generation==scope.generation&&
        attempt_.function==scope.function&&attempt_.end==scope.end&&attempt_.boundedGeneration==scope.boundedGeneration&&
        attempt_.representation==scope.representation&&attempt_.bounded==scope.bounded;
}
StaticDecompileHandle StaticDecompileController::lookup(const StaticDecompileScope& scope) noexcept {
    for(auto it=cache_.begin();it!=cache_.end();++it) if(it->value->scope==scope) {
        cache_.splice(cache_.begin(),cache_,it);return cache_.front().value;
    }
    return {};
}
bool StaticDecompileController::request(StaticDecompileScope scope,DecompileAnalysisRequest request,
    const std::function<void(DecompileAnalysisRequest)>& submit) noexcept {
    if(terminalFor(scope))return false;
    attempt_={scope.owner,scope.generation,scope.function,scope.end,scope.boundedGeneration,scope.representation,scope.bounded,true};
    if(!scope.valid()||request.source.binary!=scope.owner.image||request.source.decoder!=scope.owner.decoder||
        request.source.epoch!=scope.owner.epoch||!request.source.binary||
        request.source.binary->imageRevision()!=scope.owner.imageRevision||scope.owner!=owner_||scope.generation!=generation_||scope.chunks.size()>limits_.chunks||
        scope.chunks.capacity()>limits_.chunks*2||ownershipPending_||
        (scope.bounded ? !boundedValid_||boundedCursor_!=scope.function : !ownershipValid_)) {
        fail(StaticDecompileState::Unowned);return false;
    }
    if(matchesSelection(scope)) return state_!=StaticDecompileState::Failed&&state_!=StaticDecompileState::Overloaded;
    try {
        // Prepare both retained scopes and immutable chunk storage before any
        // selected-state publication. No queue entry borrows the view's vector.
        Ticket ticket{mintRequest(),scope};
        if(!ticket.id){fail(StaticDecompileState::Overloaded);return false;}
        auto chosen=std::optional<StaticDecompileScope>{scope};
        request.region={scope.function,scope.end,true};
        request.inputs.context=ticket.id;
        request.inputs.chunks=std::make_shared<const std::vector<FunctionChunk>>(scope.chunks);
        request.inputs.ownershipTruncated=scope.ownershipTruncated;
        request.inputs.representation=scope.representation;request.inputs.bypassCache=bypass_;
        const auto cached=bypass_?StaticDecompileHandle{}:lookup(scope);
        selection_.swap(chosen);current_=cached;selected_=ticket.id;
        if(cached) {state_=StaticDecompileState::Ready;return true;}
        requests_[nextSlot_]=std::move(ticket);nextSlot_=(nextSlot_+1)%requests_.size();
        state_=StaticDecompileState::Pending;
        submit(std::move(request));bypass_=false;return true;
    } catch(const std::bad_alloc&) {fail(StaticDecompileState::Failed);return false;}
      catch(...) {fail(StaticDecompileState::Failed);return false;}
}
void StaticDecompileController::remember(StaticDecompileHandle value) noexcept {
    if(!value||value->bytes>limits_.cacheBytes||!limits_.cacheEntries) return;
    try {
        std::list<CacheEntry> prepared;
        prepared.push_front({value,value->bytes});
        // Optional replacement allocates first; any refusal preserves the prior
        // cache and cannot unwind accepted display/canonical ownership.
        for(auto it=cache_.begin();it!=cache_.end();++it) if(it->value->scope==value->scope) {cache_.erase(it);break;}
        cache_.splice(cache_.begin(),prepared);
        size_t bytes=0;for(const auto& entry:cache_) bytes+=entry.bytes;
        while(cache_.size()>limits_.cacheEntries||bytes>limits_.cacheBytes) {bytes-=cache_.back().bytes;cache_.pop_back();}
    } catch(...) {}
}
bool StaticDecompileController::accept(AnalysisResult& output,const StaticDecompileOwner& current) noexcept {
    if(current!=owner_) {synchronize(current);return false;}
    const uint64_t id=output.has<DecompileAnalysisOutput>()?output.as<DecompileAnalysisOutput>().decompContext:output.requestId;
    auto found=std::find_if(requests_.begin(),requests_.end(),[&](const auto& item){return item&&item->id==id;});
    if(found==requests_.end()) return false;
    const auto& scope=(*found)->scope;
    if(scope.owner!=current||scope.generation!=generation_||output.moduleBase||!(output.kinds&K_Decompile)||
        output.requestId!=id||output.epoch!=current.epoch||
        output.imageRevision!=current.imageRevision||output.decoderSignature!=AnalysisIsaSignature(current.decoder)||
        !output.regionValid||output.regionLo!=scope.function||output.regionHi!=scope.end) return false;
    if(output.has<AnalysisFailure>()) {found->reset();if(id==selected_)fail();return false;}
    if(!output.has<DecompileAnalysisOutput>()) return false;
    auto& incoming=output.as<DecompileAnalysisOutput>();
    if(incoming.decompVA!=scope.function||incoming.decompRepresentation!=scope.representation) return false;
    try {
        const size_t measured=EstimateDecompileResultBytes(incoming.decomp);
        const size_t overhead=sizeof(StaticDecompileResult)+scope.chunks.capacity()*sizeof(FunctionChunk)+sizeof(CacheEntry)+128;
        if(measured>SIZE_MAX-overhead) {found->reset();if(id==selected_)fail(StaticDecompileState::Overloaded);return false;}
        const size_t bytes=measured+overhead;
        if(bytes>limits_.singleResultBytes||bytes>limits_.retainedResultBytes||!limits_.cacheEntries) {
            found->reset();if(id==selected_)fail(StaticDecompileState::Overloaded);return false;
        }
        auto retained=std::make_shared<StaticDecompileResult>();retained->scope=scope;
        // Allocation is prepared before eviction. Only cache-exclusive entries
        // are reclaimable; current/externally pinned and retired handles remain
        // charged until their final owner releases them.
        size_t remaining=storage_->bytes.load(),entries=storage_->entries.load();
        for(auto it=cache_.rbegin();it!=cache_.rend()&&
            (remaining>limits_.retainedResultBytes-bytes||entries>=limits_.cacheEntries);++it)
            if(it->value.use_count()==1){remaining-=it->bytes;--entries;}
        if(remaining>limits_.retainedResultBytes-bytes||entries>=limits_.cacheEntries) {
            found->reset();if(id==selected_)fail(StaticDecompileState::Overloaded);return false;
        }
        for(auto it=cache_.end();it!=cache_.begin()&&
            (storage_->bytes.load()>limits_.retainedResultBytes-bytes||storage_->entries.load()>=limits_.cacheEntries);) {
            --it;if(it->value.use_count()==1)it=cache_.erase(it);
        }
        retained->result=std::move(incoming.decomp);retained->bytes=bytes;retained->storage=storage_;storage_->bytes.fetch_add(bytes);
        storage_->entries.fetch_add(1);
        found->reset();
        if(id==selected_) {current_=retained;state_=StaticDecompileState::Ready;}
        remember(std::move(retained));return true;
    } catch(...) {found->reset();if(id==selected_)fail();return false;}
}
void StaticDecompileController::idle(bool busy) noexcept {if(!busy&&pending())fail(StaticDecompileState::Cancelled);}
void StaticDecompileController::fail(StaticDecompileState state) noexcept {state_=state;selected_=0;}
bool StaticDecompileController::bindingsCurrent(StaticDecompileOwner owner,uint64_t project,uint64_t symbols,uint64_t function) noexcept {
    synchronize(owner);
    return metadata_.seen&&metadata_.bindings&&metadata_.owner==owner&&metadata_.project==project&&metadata_.symbols==symbols&&metadata_.function==function;
}
namespace {
bool sameLocals(const std::vector<SymbolLocal>& left,const std::vector<SymbolLocal>& right) noexcept {
    if(left.size()!=right.size())return false;
    auto fields=[](const SymbolLocal& item) {
        return std::tie(item.name,item.type,item.location,item.parameter,item.storage,item.registerId,
            item.displacement,item.address,item.constantValue,item.widthBits,item.widthValid,
            item.scope,item.scopeStart,item.scopeEnd);
    };
    for(size_t i=0;i<left.size();++i)if(fields(left[i])!=fields(right[i]))return false;
    return true;
}
bool sameGlobals(const DecompileBindingContext& left,const DecompileBindingContext& right) noexcept {
    return left.annotations==right.annotations&&left.types&&right.types&&*left.types==*right.types;
}
}
void StaticDecompileController::clearMetadataRecords() noexcept {
    for(auto& record:functionMetadata_)record={};
    functionMetadataCount_=0;functionMetadataBytes_=0;
}
bool StaticDecompileController::publishBindings(StaticDecompileOwner owner,uint64_t project,uint64_t symbols,
    uint64_t function,std::shared_ptr<const DecompileBindingContext> bindings,std::string prototype) noexcept {
    if(owner!=owner_||!bindings||!bindings->types)return false;
    const size_t measured=measureBindings(bindings->annotations,*bindings->types,bindings->knownLocals);
    constexpr size_t overhead=sizeof(DecompileBindingContext)+128;
    if(measured>limits_.metadataBytes||prototype.capacity()>limits_.metadataBytes-measured||
        overhead>limits_.metadataBytes-measured-prototype.capacity()) {fail(StaticDecompileState::Overloaded);return false;}
    const size_t bytes=measured+prototype.capacity()+overhead;
    bool changed=metadata_.seen&&metadata_.bindings&&!sameGlobals(*metadata_.bindings,*bindings);
    size_t at=0;for(;at<functionMetadataCount_;++at)if(functionMetadata_[at].function==function)break;
    bool same=at<functionMetadataCount_&&sameGlobals(*functionMetadata_[at].bindings,*bindings)&&
        functionMetadata_[at].bindings->revision==bindings->revision&&
        sameLocals(functionMetadata_[at].bindings->knownLocals,bindings->knownLocals)&&
        functionMetadata_[at].symbolPrototype==prototype;
    changed|=at<functionMetadataCount_&&!same;
    if(changed||at==functionMetadata_.size()||(!same&&bytes>limits_.metadataBytes-functionMetadataBytes_)) {
        retire();clearMetadataRecords();at=0;same=false;
    }
    if(same)bindings=functionMetadata_[at].bindings;
    else {
        functionMetadata_[at]={function,bindings,std::move(prototype),bytes};
        ++functionMetadataCount_;functionMetadataBytes_+=bytes;
    }
    metadata_={owner,project,symbols,function,std::move(bindings),true};return true;
}
void StaticDecompileController::NameBuilder::add(uint64_t address,const std::string& name) {
    if(++rows_>limits_.metadataRows)throw std::length_error("decompile name row limit");
    if(name.empty())return;
    if(name.size()>limits_.metadataBytes/2)throw std::length_error("decompile name byte limit");
    const size_t cost=sizeof(DecompileNameMap::value_type)+64+name.size()*2;
    if(cost>limits_.metadataBytes||planned_>limits_.metadataBytes-cost)throw std::length_error("decompile name byte limit");
    planned_+=cost;names_[address]=name;
}
void StaticDecompileController::NameBuilder::noreturn(uint64_t address) {
    if(noreturn_.size()>=limits_.metadataRows)throw std::length_error("decompile noreturn limit");
    noreturn_.push_back(address);
}
size_t StaticDecompileController::measureBindings(const std::vector<ValueAnnotation>& annotations,
    const TypeRegistry& types,const std::vector<SymbolLocal>& locals) const noexcept {
    size_t bytes=0,rows=0;
    auto add=[&](size_t value){if(value>limits_.metadataBytes-bytes)return false;bytes+=value;return true;};
    auto vector=[&](const auto& values) {
        if(values.size()>limits_.metadataRows-rows||values.capacity()>limits_.metadataBytes/sizeof(values[0]))return false;
        rows+=values.size();return add(values.capacity()*sizeof(values[0]));
    };
    auto string=[&](const std::string& value){return value.capacity()<SIZE_MAX&&add(value.capacity()+1);};
    bool valid=vector(annotations)&&vector(types.types)&&vector(types.applications)&&vector(locals);
    if(valid)for(const auto& value:annotations)if(!string(value.name)||!string(value.anchor.storage)){valid=false;break;}
    if(valid)for(const auto& value:locals)if(!string(value.name)||!string(value.type)||!string(value.location)){valid=false;break;}
    if(valid)for(const auto& value:types.applications)if(!string(value.name)){valid=false;break;}
    if(valid)for(const auto& value:types.types) {
        if(!string(value.name)||!string(value.callingConvention)||!vector(value.fields)||!vector(value.parameters)||!vector(value.enumValues)){valid=false;break;}
        for(const auto& field:value.fields)if(!string(field.name)){valid=false;break;}
        for(const auto& field:value.parameters)if(!string(field.name)){valid=false;break;}
        for(const auto& field:value.enumValues)if(!string(field.name)){valid=false;break;}
        if(!valid)break;
    }
    return valid?bytes:SIZE_MAX;
}
bool StaticDecompileController::admitBindings(const std::vector<ValueAnnotation>& annotations,
    const TypeRegistry& types,const std::vector<SymbolLocal>& locals) noexcept {
    const bool valid=measureBindings(annotations,types,locals)<=limits_.metadataBytes;
    if(!valid)fail(StaticDecompileState::Overloaded);
    return valid;
}
bool StaticDecompileController::captureNames(uint64_t functions,uint32_t names,const std::function<void(NameBuilder&)>& capture) noexcept {
    if(names_&&noreturn_&&namesFunctions_==functions&&namesGeneration_==names)return true;
    try {
        NameBuilder builder(limits_);capture(builder);
        std::sort(builder.noreturn_.begin(),builder.noreturn_.end());
        builder.noreturn_.erase(std::unique(builder.noreturn_.begin(),builder.noreturn_.end()),builder.noreturn_.end());
        size_t bytes=builder.names_.bucket_count()*sizeof(void*)+builder.names_.size()*(sizeof(DecompileNameMap::value_type)+64)+builder.noreturn_.capacity()*sizeof(uint64_t);
        for(const auto& [at,name]:builder.names_)bytes+=name.capacity()+1;
        if(bytes>limits_.metadataBytes){fail(StaticDecompileState::Overloaded);return false;}
        auto nameCopy=std::make_shared<const DecompileNameMap>(std::move(builder.names_));
        auto noReturnCopy=std::make_shared<const std::vector<uint64_t>>(std::move(builder.noreturn_));
        if(names_&&(namesFunctions_!=functions||namesGeneration_!=names))retire();
        names_=std::move(nameCopy);noreturn_=std::move(noReturnCopy);namesFunctions_=functions;namesGeneration_=names;return true;
    } catch(const std::length_error&){fail(StaticDecompileState::Overloaded);return false;}
      catch(...){fail();return false;}
}
void StaticDecompileController::retireNames() noexcept {names_.reset();noreturn_.reset();namesFunctions_=~0ull;namesGeneration_=~0u;}
} // namespace ds
