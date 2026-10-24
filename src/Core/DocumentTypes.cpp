#include "DocumentContext.h"
#include <algorithm>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <unordered_map>

namespace ds {
namespace {
constexpr size_t absent = std::numeric_limits<size_t>::max();
template<class Row> using Change = DocumentOverrideChange<Row>;

bool bounded(const TypeDefinition& type) {
    if (type.name.size() > 96 || type.callingConvention.size() > 96 ||
        type.fields.size() > kMaxTypeMembers || type.parameters.size() > kMaxTypeMembers ||
        type.enumValues.size() > kMaxTypeMembers) return false;
    for (const auto& field : type.fields) if (field.name.size() > 96) return false;
    for (const auto& field : type.parameters) if (field.name.size() > 96) return false;
    for (const auto& value : type.enumValues) if (value.name.size() > 96) return false;
    return true;
}
size_t storage(const TypeDefinition& type) {
    size_t bytes = type.name.capacity() + type.callingConvention.capacity() + 2 +
        type.fields.capacity() * sizeof(TypeField) + type.parameters.capacity() * sizeof(TypeField) +
        type.enumValues.capacity() * sizeof(TypeEnumValue);
    for (const auto& field : type.fields) bytes += field.name.capacity() + 1;
    for (const auto& field : type.parameters) bytes += field.name.capacity() + 1;
    for (const auto& value : type.enumValues) bytes += value.name.capacity() + 1;
    return bytes;
}
size_t storage(const TypeApplication& value) { return value.name.capacity() + 1; }
size_t storage(const TypeBinding& value) { return value.name.capacity() + value.location.capacity() + 2; }
size_t storage(const TypeFunctionApplication&) { return 0; }
size_t storage(const TypeVariableAnnotation& value) { return value.name.capacity() + value.registerName.capacity() + 2; }
template<class Row> size_t storage(const std::vector<Change<Row>>& rows) {
    size_t bytes = rows.capacity() * sizeof(Change<Row>);
    for (const auto& row : rows) {
        if (row.before) bytes += storage(*row.before);
        if (row.after) bytes += storage(*row.after);
    }
    return bytes;
}
template<class Row, class Key> void changes(const std::vector<Row>& before,
    const std::vector<Row>& after, std::vector<Change<Row>>& out, Key key) {
    using KeyType = std::decay_t<decltype(key(std::declval<const Row&>()))>;
    std::unordered_map<KeyType,size_t> indices; indices.reserve(before.size());
    for (size_t i=0;i<before.size();++i) indices.emplace(key(before[i]),i);
    std::vector<bool> retained(before.size(),false);
    for (size_t i=0;i<after.size();++i) {
        const auto found=indices.find(key(after[i]));
        if (found==indices.end()) out.push_back({0,i,{},after[i]});
        else {
            retained[found->second]=true;
            if (!(before[found->second]==after[i])) out.push_back({found->second,i,before[found->second],after[i]});
        }
    }
    for (size_t i=0;i<before.size();++i) if(!retained[i]) out.push_back({i,0,before[i],{}});
}
template<class Row> struct PreparedRows {
    std::vector<Row> rows;
    std::vector<size_t> sources;
    bool changed=false;
    bool prepare(const std::vector<Row>& original,const std::vector<Change<Row>>& delta,bool forward,size_t limit) {
        if (delta.empty()) return true;
        changed=true;size_t size=original.size();
        std::vector<bool> removed(original.size(),false);
        for(const auto& change:delta) {
            const auto& before=forward?change.before:change.after;
            const auto& after=forward?change.after:change.before;
            const size_t index=forward?change.beforeIndex:change.afterIndex;
            if(!before&&!after)return false;
            if(before) {
                if(index>=original.size()||removed[index]||!(original[index]==*before))return false;
                removed[index]=true;--size;
            }
            if(after)++size;
        }
        if(size>limit)return false;
        rows.resize(size);sources.assign(size,absent);std::vector<bool> filled(size,false);
        for(const auto& change:delta) {
            const auto& after=forward?change.after:change.before;
            if(!after)continue;
            const size_t index=forward?change.afterIndex:change.beforeIndex;
            if(index>=size||filled[index])return false;
            rows[index]=*after;filled[index]=true;
        }
        size_t target=0;
        for(size_t i=0;i<original.size();++i)if(!removed[i]) {
            while(target<size&&filled[target])++target;
            if(target==size)return false;
            sources[target]=i;filled[target++]=true;
        }
        return true;
    }
    const Row& get(size_t i,const std::vector<Row>& original)const {
        return sources[i]==absent?rows[i]:original[sources[i]];
    }
    void commit(std::vector<Row>& original)noexcept {
        static_assert(std::is_nothrow_move_assignable_v<Row>);
        if(!changed)return;
        for(size_t i=0;i<rows.size();++i)if(sources[i]!=absent)rows[i]=std::move(original[sources[i]]);
        rows.swap(original);
    }
};
void validate(const TypeRegistry& registry,const BinaryFile& image,bool allBacked=false,
    std::optional<uint64_t> selectedAddress={}) {
    std::string error;
    if(!ValidateTypeRegistry(registry,&error))throw std::invalid_argument(error);
    std::unordered_map<TypeId,const TypeDefinition*> types;types.reserve(registry.types.size());
    for(const auto& type:registry.types)types.emplace(type.id,&type);
    for(const auto& application:registry.applications) {
        if(!allBacked&&(!selectedAddress||application.address!=*selectedAddress))continue;
        const auto found=types.find(application.typeId);size_t available=0;
        if(found==types.end()||!image.ptrFromVA(application.address,available)||found->second->sizeBytes>available)
            throw std::invalid_argument("The complete type must fit in backed FILE memory at each applied location.");
    }
    if (allBacked) {
        const auto requireLocation = [&](uint64_t address) {
            size_t available = 0;
            if (!image.ptrFromVA(address, available) || !available)
                throw std::invalid_argument("The annotated function or instruction must have backed FILE memory.");
        };
        for (const auto& binding : registry.bindings) {
            requireLocation(binding.functionVA);
            if (binding.definitionValid) requireLocation(binding.definitionVA);
        }
        for (const auto& function : registry.functions) requireLocation(function.address);
        for (const auto& variable : registry.variables) requireLocation(variable.functionAddress);
    }
}
void presets(TypeRegistry& registry) {
    constexpr const char* names[]={"uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t","float32","float64"};
    for(size_t i=0;i<std::size(names);++i) {
        if(std::any_of(registry.types.begin(),registry.types.end(),[&](const auto& type){return type.name==names[i];}))continue;
        const auto id=NextTypeId(registry);
        if(!id||registry.types.size()==kMaxTypeDefinitions)throw std::invalid_argument("No more type identities are available in this document.");
        TypeDefinition type;type.id=id;type.name=names[i];type.kind=i<8?TypeKind::Integer:TypeKind::Float;
        type.sizeBytes=i<8?uint64_t{1}<<(i%4):i==8?4:8;type.signedValue=i>=4&&i<8;
        registry.types.push_back(std::move(type));
    }
}
} // namespace

struct PreparedDocumentTypes::State {
    DocumentEditTicket ticket;
    PreparedRows<TypeDefinition> types;
    PreparedRows<TypeApplication> applications;
    PreparedRows<TypeBinding> bindings;
    PreparedRows<TypeFunctionApplication> functions;
    PreparedRows<TypeVariableAnnotation> variables;
    std::list<DocumentProjectEdit> history;
    std::optional<ProjectState> durableSnapshot;
    std::string staleError="The project changed. Review the current document and retry the Types edit.";
    std::string pendingViewError="The listing layout is still pending; save its checkpoint before the Types draft.";
    std::string storeFallback="The Types definition could not be saved; the draft and previous registry were kept.";
    std::string storeError;
    bool replay=false,redo=false,barrier=false;
    bool prepare(const TypeRegistry& registry,const DocumentProjectEdit& edit,bool forward) {
        return types.prepare(registry.types,edit.typeChanges,forward,kMaxTypeDefinitions)&&
            applications.prepare(registry.applications,edit.typeApplicationChanges,forward,kMaxTypeApplications)&&
            bindings.prepare(registry.bindings,edit.typeBindingChanges,forward,kMaxTypeBindings)&&
            functions.prepare(registry.functions,edit.typeFunctionChanges,forward,kMaxTypeFunctionApplications)&&
            variables.prepare(registry.variables,edit.typeVariableChanges,forward,kMaxTypeVariableAnnotations);
    }
    TypeRegistry prospective(const TypeRegistry& registry)const {
        TypeRegistry result;
        if(types.changed) {result.types.reserve(types.rows.size());for(size_t i=0;i<types.rows.size();++i)result.types.push_back(types.get(i,registry.types));}
        else result.types=registry.types;
        if(applications.changed) {result.applications.reserve(applications.rows.size());for(size_t i=0;i<applications.rows.size();++i)result.applications.push_back(applications.get(i,registry.applications));}
        else result.applications=registry.applications;
        if(bindings.changed) {result.bindings.reserve(bindings.rows.size());for(size_t i=0;i<bindings.rows.size();++i)result.bindings.push_back(bindings.get(i,registry.bindings));}
        else result.bindings=registry.bindings;
        if(functions.changed) {result.functions.reserve(functions.rows.size());for(size_t i=0;i<functions.rows.size();++i)result.functions.push_back(functions.get(i,registry.functions));}
        else result.functions=registry.functions;
        if(variables.changed) {result.variables.reserve(variables.rows.size());for(size_t i=0;i<variables.rows.size();++i)result.variables.push_back(variables.get(i,registry.variables));}
        else result.variables=registry.variables;
        return result;
    }
};
PreparedDocumentTypes::PreparedDocumentTypes()=default;
PreparedDocumentTypes::~PreparedDocumentTypes()=default;
PreparedDocumentTypes::PreparedDocumentTypes(PreparedDocumentTypes&&)noexcept=default;
PreparedDocumentTypes& PreparedDocumentTypes::operator=(PreparedDocumentTypes&&)noexcept=default;

PreparedDocumentTypes DocumentContext::prepareTypesEdit(const DocumentEditTicket& ticket,
    const DocumentTypesCommand& command,std::string label,bool durable) {
    PreparedDocumentTypes prepared;
    try {
        if(!validEditTicket(ticket))throw std::invalid_argument("The project changed. Review the current document and retry the Types edit.");
        if(durable&&viewCheckpointPending_)
            throw std::invalid_argument("The listing layout is still pending; save its checkpoint before the Types draft.");
        if(durable&&(persistence_==DocumentInstallPersistence::Ephemeral||binary_.isMappedImage()))
            throw std::invalid_argument("This live-image document has no persistent project sidecar. Cancel to keep the Types draft open, or explicitly discard it.");
        if(durable&&!saveCallback_)throw std::invalid_argument("No project save store is configured; the Types draft was kept.");
        // Reject oversized caller drafts before copying any nested payload.
        if(const auto* upsert=std::get_if<UpsertDocumentTypeDefinition>(&command);upsert&&!bounded(upsert->definition))
            throw std::invalid_argument("The Types definition exceeds the existing name or member limits.");
        if(const auto* apply=std::get_if<ApplyDocumentType>(&command);apply&&apply->name.size()>96)
            throw std::invalid_argument("The global name exceeds the existing 96-byte identifier limit.");
        if(const auto* upsert=std::get_if<UpsertDocumentTypeMetadata>(&command);upsert&&upsert->definition&&!bounded(*upsert->definition))
            throw std::invalid_argument("The Types definition exceeds the existing name or member limits.");
        if(const auto* replace=std::get_if<ReplaceDocumentTypeMetadata>(&command);replace&&!ValidateTypeRegistry(replace->registry))
            throw std::invalid_argument("The proposed Types metadata is invalid or exceeds its limits.");
        std::string validation;
        if(!ValidateTypeRegistry(project_.typeRegistry,&validation))throw std::invalid_argument(validation);
        TypeRegistry proposed=project_.typeRegistry;
        std::visit([&](const auto& value) {
            using T=std::decay_t<decltype(value)>;
            if constexpr(std::is_same_v<T,UpsertDocumentTypeDefinition>) {
                if(auto* old=FindType(proposed,value.definition.id))*old=value.definition;
                else {if(proposed.types.size()==kMaxTypeDefinitions)throw std::invalid_argument("Type definition limit exceeded.");proposed.types.push_back(value.definition);}
                if(!RecomputeTypeArraySizes(proposed,&validation))throw std::invalid_argument(validation);
            } else if constexpr(std::is_same_v<T,AddDocumentScalarTypes>) presets(proposed);
            else if constexpr(std::is_same_v<T,ApplyDocumentType>) {
                const auto found=std::find_if(proposed.applications.begin(),proposed.applications.end(),[&](const auto& row){return row.address==value.address.value();});
                TypeApplication row{value.address.value(),value.type,value.name};
                if(found==proposed.applications.end()) {if(proposed.applications.size()==kMaxTypeApplications)throw std::invalid_argument("Type application limit exceeded.");proposed.applications.push_back(std::move(row));}
                else *found=std::move(row);
            } else if constexpr(std::is_same_v<T,UpsertDocumentTypeMetadata>) {
                if(value.definition) {
                    if(auto* old=FindType(proposed,value.definition->id))*old=*value.definition;
                    else proposed.types.push_back(*value.definition);
                    if(!RecomputeTypeArraySizes(proposed,&validation))throw std::invalid_argument(validation);
                }
                if(value.binding) {
                    const auto found=std::find_if(proposed.bindings.begin(),proposed.bindings.end(),[&](const auto& row){return row.id==value.binding->id;});
                    if(found==proposed.bindings.end())proposed.bindings.push_back(*value.binding);
                    else *found=*value.binding;
                }
            } else if constexpr(std::is_same_v<T,ReplaceDocumentTypeMetadata>) {
                proposed=value.registry;
                if(!RecomputeTypeArraySizes(proposed,&validation))throw std::invalid_argument(validation);
            } else {
                const auto found=std::find(proposed.applications.begin(),proposed.applications.end(),value.expected);
                if(found==proposed.applications.end())throw std::invalid_argument("The selected type application changed; select it again before removing it.");
                proposed.applications.erase(found);
            }
        },command);
        const auto* applied=std::get_if<ApplyDocumentType>(&command);
        validate(proposed,binary_,std::holds_alternative<UpsertDocumentTypeDefinition>(command)||
            std::holds_alternative<UpsertDocumentTypeMetadata>(command)||
            std::holds_alternative<ReplaceDocumentTypeMetadata>(command),
            applied?std::optional<uint64_t>(applied->address.value()):std::nullopt);
        prepared.state_=std::make_unique<PreparedDocumentTypes::State>();auto& state=*prepared.state_;state.ticket=ticket;
        DocumentProjectEdit edit;edit.kind=DocumentEditKind::Types;edit.typesTransaction=true;edit.label=std::move(label);
        changes(project_.typeRegistry.types,proposed.types,edit.typeChanges,[](const auto& row){return row.id;});
        changes(project_.typeRegistry.applications,proposed.applications,edit.typeApplicationChanges,[](const auto& row){return row.address;});
        changes(project_.typeRegistry.bindings,proposed.bindings,edit.typeBindingChanges,[](const auto& row){return row.id;});
        changes(project_.typeRegistry.functions,proposed.functions,edit.typeFunctionChanges,[](const auto& row){return row.address;});
        changes(project_.typeRegistry.variables,proposed.variables,edit.typeVariableChanges,[](const auto& row){
            return std::to_string(row.functionAddress)+":"+std::to_string(static_cast<unsigned>(row.kind))+":"+
                row.registerName+":"+std::to_string(row.offset);});
        if(!state.prepare(project_.typeRegistry,edit,true))throw std::invalid_argument("The type registry changed during preparation.");
        if(durable) {
            // Construct the destination during preparation, then use the
            // allocation-free move assignment also used by publication.
            state.durableSnapshot.emplace();
            *state.durableSnapshot=saveSnapshot();
            state.durableSnapshot->typeRegistry=std::move(proposed);
        }
        const bool changed=!edit.typeChanges.empty()||!edit.typeApplicationChanges.empty()||
            !edit.typeBindingChanges.empty()||!edit.typeFunctionChanges.empty()||!edit.typeVariableChanges.empty();
        prepared.result_.status=changed?DocumentEditStatus::Applied:DocumentEditStatus::Unchanged;
        if(!changed)return prepared;
        prepared.result_.domains=DocumentTypes;
        edit.retainedBytes=sizeof(edit)+2*sizeof(void*)+edit.label.capacity()+1+storage(edit.typeChanges)+storage(edit.typeApplicationChanges)+
            storage(edit.typeBindingChanges)+storage(edit.typeFunctionChanges)+storage(edit.typeVariableChanges);
        state.barrier=edit.retainedBytes>kDocumentHistoryBytes;prepared.result_.historyBarrier=state.barrier;
        if(!state.barrier)state.history.push_back(std::move(edit));
    } catch(const std::bad_alloc&) {prepared.state_.reset();prepared.result_={};prepared.result_.error="Insufficient memory to prepare the Types edit; the previous registry and draft were kept.";}
    catch(const std::exception& error) {prepared.state_.reset();prepared.result_={};prepared.result_.error=error.what();}
    return prepared;
}

DocumentEditResult DocumentContext::commitTypesEdit(PreparedDocumentTypes&& prepared) {
    if(!prepared.ready())return std::move(prepared.result_);
    auto& state=*prepared.state_;
    if(!validEditTicket(state.ticket)) {DocumentEditResult result;result.error=std::move(state.staleError);return result;}
    if(state.durableSnapshot) {
        // A view draft can become pending without changing the project revision.
        // Recheck at the store boundary, using a prepared refusal payload.
        if(viewCheckpointPending_) {DocumentEditResult result;result.error=std::move(state.pendingViewError);return result;}
        // Cursor-only checkpoints intentionally do not dirty the project. Keep
        // the latest navigation when this explicit durable save claims it.
        state.durableSnapshot->lastCursor=project_.lastCursor;
        state.durableSnapshot->lastCursorValid=project_.lastCursorValid;
        // Claim the owner before crossing the synchronous checked store. All
        // supported document mutation gateways refuse while publication is
        // claimed. There is no rejectable ticket check after a successful save.
        struct Claim {bool& held;explicit Claim(bool& value):held(value){held=true;}~Claim(){held=false;}} claim(publishingProject_);
        bool saved=false;
        try {saved=saveCallback_(binary_,*state.durableSnapshot,state.storeError);}
        catch(const std::exception& error) {try {state.storeError=error.what();} catch(...) {}}
        catch(...) {}
        if(!saved) {DocumentEditResult result;result.error=state.storeError.empty()?std::move(state.storeFallback):std::move(state.storeError);return result;}
    }
    if(state.durableSnapshot) {
        // Saving a Types draft must not retire unrelated annotation iterators
        // or Notes/Watch mirrors when their generations have not changed.
        publishSaveDerivedFields(*state.durableSnapshot);
    }
    state.types.commit(project_.typeRegistry.types);
    state.applications.commit(project_.typeRegistry.applications);
    state.bindings.commit(project_.typeRegistry.bindings);
    state.functions.commit(project_.typeRegistry.functions);
    state.variables.commit(project_.typeRegistry.variables);
    if(prepared.result_.applied()) {
        if(state.replay) {
            auto& source=state.redo?projectRedo_:projectUndo_;auto& destination=state.redo?projectUndo_:projectRedo_;
            destination.splice(destination.end(),source,std::prev(source.end()));
        } else if(state.barrier) {projectUndo_.clear();projectRedo_.clear();}
        else {projectUndo_.splice(projectUndo_.end(),state.history);projectRedo_.clear();}
        markDirty();if(!++typeGeneration_)++typeGeneration_;trimProjectHistory();
    }
    if(state.durableSnapshot) {
        savedRevision_=revision_;savedCursor_=project_.lastCursor;savedCursorValid_=project_.lastCursorValid;
        saveState_=DocumentSaveState::Clean;saveError_.clear();
    }
    prepared.state_.reset();return std::move(prepared.result_);
}
DocumentEditResult DocumentContext::editTypes(const DocumentEditTicket& ticket,
    const DocumentTypesCommand& command,std::string label,bool durable) {
    return commitTypesEdit(prepareTypesEdit(ticket,command,std::move(label),durable));
}
PreparedDocumentTypes DocumentContext::prepareTypesReplay(const DocumentEditTicket& ticket,bool redo) {
    PreparedDocumentTypes prepared;
    try {
        const auto& source=redo?projectRedo_:projectUndo_;
        if(!validEditTicket(ticket)||source.empty()||!source.back().typesTransaction)
            throw std::invalid_argument("The selected Types history changed; retry from the current document.");
        prepared.state_=std::make_unique<PreparedDocumentTypes::State>();auto& state=*prepared.state_;
        state.ticket=ticket;state.replay=true;state.redo=redo;
        if(!state.prepare(project_.typeRegistry,source.back(),redo))throw std::invalid_argument("Types history does not match the current registry.");
        validate(state.prospective(project_.typeRegistry),binary_);
        prepared.result_.status=DocumentEditStatus::Applied;prepared.result_.domains=DocumentTypes;
    } catch(const std::bad_alloc&) {prepared.state_.reset();prepared.result_={};prepared.result_.error="Insufficient memory to prepare Types history; the current registry was kept.";}
    catch(const std::exception& error) {prepared.state_.reset();prepared.result_={};prepared.result_.error=error.what();}
    return prepared;
}
} // namespace ds
