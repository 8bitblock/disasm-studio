#include "DataFlowControl.h"
#include <algorithm>
#include <unordered_map>
#include <unordered_set>

namespace ds {
namespace {
using Refusal = detail::DataFlowTypedRefusal;
[[noreturn]] void refuse(DecompileOutputStatus status) { throw Refusal{status}; }
size_t plus(size_t a,size_t b) { return b>SIZE_MAX-a?SIZE_MAX:a+b; }
size_t times(size_t a,size_t b) { return a&&b>SIZE_MAX/a?SIZE_MAX:a*b; }
struct Budget {
    const DataFlowTypedControl& control;
    size_t work = 0, bytes = 0;
    void tick(size_t count=1) {
        if(control.cancelled&&control.cancelled())refuse(DecompileOutputStatus::Cancelled);
        if(count>control.limits.work-work)refuse(DecompileOutputStatus::ModelLimit);
        work+=count;
    }
    void retain(size_t count) {
        bytes=plus(bytes,count);
        if(bytes>control.limits.retainedBytes)refuse(DecompileOutputStatus::ModelLimit);
    }
    template<class T> void push(std::vector<T>& out,T item) {
        tick();
        if(out.size()==out.capacity()) {
            const size_t old=out.capacity(),next=(std::max)(size_t{1},times(old,2));
            retain(times(next-old,sizeof(T)));out.reserve(next);
            if(out.capacity()>next)retain(times(out.capacity()-next,sizeof(T)));
        }
        out.push_back(std::move(item));
    }
};
const DecompileIRValue& value(const DecompileIRFunction& ir,DecompileIRValueId id) {
    if(!id||id>ir.values.size()||ir.values[id-1].id!=id)refuse(DecompileOutputStatus::InvalidBinding);
    return ir.values[id-1];
}
bool sameSpace(const DecompileIRValue& a,const DecompileIRValue& b) {
    return a.memoryState==b.memoryState&&a.flagState==b.flagState&&
        a.hasRegisterLocation==b.hasRegisterLocation&&
        (!a.hasRegisterLocation||a.location.storage==b.location.storage);
}
DataFlowControlModel build(std::shared_ptr<const DataFlowTypedModel> producers,Budget& budget) {
    budget.tick();
    if(!producers)refuse(DecompileOutputStatus::InvalidBinding);
    size_t typedWork=0;
    budget.retain(detail::ValidateDataFlowTypedModel(*producers,budget.control,&typedWork));
    budget.tick(typedWork);
    const auto& ir=*producers->ir;
    if(ir.blocks.size()>4096)refuse(DecompileOutputStatus::ModelLimit);
    if(ir.blocks.empty())refuse(DecompileOutputStatus::InvalidBinding);
    DataFlowControlModel model;model.producers=std::move(producers);
    budget.retain(sizeof(model)+32+times(ir.blocks.size(),sizeof(DataFlowControlBlock)));
    model.blocks.resize(ir.blocks.size());
    budget.retain(times(ir.blocks.size(),sizeof(std::pair<uint64_t,size_t>)+64));
    std::unordered_map<uint64_t,size_t> byAddress;
    byAddress.reserve(ir.blocks.size());
    for(size_t i=0;i<ir.blocks.size();++i) {
        budget.tick();
        if(!byAddress.emplace(ir.blocks[i].start,i).second||!ir.blocks[i].control.captured)
            refuse(DecompileOutputStatus::InvalidBinding);
    }
    if(auto entry=byAddress.find(ir.entry);entry!=byAddress.end())model.entryBlock=entry->second;
    budget.retain(times(ir.blocks.size(),2*sizeof(bool)+sizeof(size_t)));
    std::vector<bool> roots(ir.blocks.size()),reachable(ir.blocks.size());
    if(model.entryBlock!=SIZE_MAX)roots[model.entryBlock]=true;
    for(auto address:ir.roots){budget.tick();if(auto found=byAddress.find(address);found!=byAddress.end())roots[found->second]=true;}
    if(std::find(roots.begin(),roots.end(),true)==roots.end())roots[0]=true;
    auto cover=[&](size_t root) {
        std::vector<size_t> pending;pending.reserve(ir.blocks.size());pending.push_back(root);reachable[root]=true;
        while(!pending.empty()) {
            budget.tick();auto current=pending.back();pending.pop_back();
            for(auto next:ir.blocks[current].successors) {
                budget.tick();if(next>=ir.blocks.size())refuse(DecompileOutputStatus::InvalidBinding);
                if(!reachable[next]){reachable[next]=true;pending.push_back(next);}
            }
        }
    };
    for(size_t i=0;i<roots.size();++i)if(roots[i])cover(i);
    for(size_t i=0;i<roots.size();++i) {
        budget.tick();bool island=!reachable[i];if(island){roots[i]=true;cover(i);}
        if(ir.blocks[i].control.root!=roots[i]||ir.blocks[i].control.retainedIsland!=island)
            refuse(DecompileOutputStatus::InvalidBinding);
    }
    bool complete=ir.complete&&model.entryBlock!=SIZE_MAX;
    size_t offset=0;
    for(size_t i=0;i<ir.blocks.size();++i) {
        budget.tick();
        const auto& raw=ir.blocks[i];const auto& source=raw.control;auto& out=model.blocks[i];
        out.operationBegin=offset;offset+=raw.operations.size();out.operationEnd=offset;
        out.root=source.root;out.retainedIsland=source.retainedIsland;out.delaySlots=source.delaySlots;
        if(source.transferIndex!=SIZE_MAX) {
            if(source.transferIndex>=raw.operations.size())refuse(DecompileOutputStatus::InvalidBinding);
            out.transfer=out.operationBegin+source.transferIndex;
            const auto& flow=raw.operations[source.transferIndex].machine.flow;
            if(source.flow!=flow.kind||source.delaySlots!=flow.delaySlots||
                (flow.kind!=FlowKind::None&&(source.directTargetValid!=flow.directTargetValid||
                    (source.directTargetValid&&source.directTarget!=flow.directTarget))))
                refuse(DecompileOutputStatus::InvalidBinding);
            out.sourceVA=raw.operations[source.transferIndex].machine.sourceVA;out.sourceValid=true;
            if(source.delaySlots>raw.operations.size()-source.transferIndex-1)
                complete=false;
        }
        std::unordered_set<size_t> successors,predecessors;
        budget.retain(times(raw.successors.size()+raw.predecessors.size(),sizeof(size_t)+64));
        for(size_t next:raw.successors) {
            budget.tick();
            if(next<ir.blocks.size())budget.tick(ir.blocks[next].predecessors.size());
            if(next>=ir.blocks.size()||!successors.insert(next).second||
                std::count(ir.blocks[next].predecessors.begin(),ir.blocks[next].predecessors.end(),i)!=1)
                refuse(DecompileOutputStatus::InvalidBinding);
        }
        for(size_t previous:raw.predecessors) {
            budget.tick();
            if(previous<ir.blocks.size())budget.tick(ir.blocks[previous].successors.size());
            if(previous>=ir.blocks.size()||!predecessors.insert(previous).second||
                std::count(ir.blocks[previous].successors.begin(),ir.blocks[previous].successors.end(),i)!=1)
                refuse(DecompileOutputStatus::InvalidBinding);
        }
        auto edge=[&](DataFlowEdgeKind kind,uint64_t target,bool valid,int64_t key=0) {
            DataFlowControlEdge item;item.kind=kind;item.target=target;item.targetValid=valid;item.caseValue=key;
            if(valid)if(auto found=byAddress.find(target);found!=byAddress.end()) {
                if(!successors.count(found->second))refuse(DecompileOutputStatus::InvalidBinding);
                item.block=found->second;
            }
            budget.push(out.edges,item);
        };
        const auto opcode=out.transfer==SIZE_MAX?IntermediateOpcode::Unknown:
            raw.operations[source.transferIndex].machine.opcode;
        if(source.isReturn) {
            if(source.isNoReturnCall||source.isSwitch||source.isUncond||opcode!=IntermediateOpcode::Return||!raw.successors.empty())
                refuse(DecompileOutputStatus::InvalidBinding);
            out.kind=DataFlowControlKind::Return;out.edgesComplete=true;
            const auto& operation=raw.operations[source.transferIndex];
            const auto name=ir.architecture==Arch::X86?"eax":"rax";
            if(ir.abi!=DecompileABI::Unknown)for(const auto& binding:operation.registers) {
                budget.tick();
                if(binding.reads&&binding.slice.storage==name&&binding.input) {
                    const auto& input=value(ir,binding.input);
                    if(!input.hasRegisterLocation||input.location.storage!=name)refuse(DecompileOutputStatus::InvalidBinding);
                    out.returnValue=binding.input;out.returnBits=model.producers->storageBits;
                }
            }
        } else if(source.isNoReturnCall) {
            if(source.isSwitch||source.isUncond||opcode!=IntermediateOpcode::Call||!raw.successors.empty()||
                !model.producers->operations[out.transfer].call||!model.producers->operations[out.transfer].call->noReturn)
                refuse(DecompileOutputStatus::InvalidBinding);
            out.kind=DataFlowControlKind::NoReturnCall;out.edgesComplete=true;
        } else if(source.isSwitch) {
            out.kind=DataFlowControlKind::Switch;
            if(out.transfer==SIZE_MAX)refuse(DecompileOutputStatus::InvalidBinding);
            std::unordered_set<int64_t> keys;
            budget.retain(times(source.switchCases.size(),sizeof(int64_t)+64));
            for(const auto& item:source.switchCases) {
                budget.tick();if(!keys.insert(item.value).second)refuse(DecompileOutputStatus::InvalidBinding);
                edge(DataFlowEdgeKind::Case,item.target,item.targetValid,item.value);
            }
            // Legacy targets retain transport only; inventing dense keys here
            // would silently upgrade metadata lacking validity-bearing cases.
            edge(DataFlowEdgeKind::Default,source.switchDefaultTarget,source.switchDefaultTargetValid);
            out.edgesComplete=!source.switchCases.empty()&&source.switchDefaultTargetValid;
        } else if(source.flow==FlowKind::ConditionalBranch||
            (opcode==IntermediateOpcode::Branch&&source.flow==FlowKind::None&&!source.isUncond)) {
            out.kind=DataFlowControlKind::Conditional;
            if(out.transfer==SIZE_MAX)refuse(DecompileOutputStatus::InvalidBinding);
            edge(DataFlowEdgeKind::Taken,source.directTarget,source.directTargetValid);
            edge(DataFlowEdgeKind::Fallthrough,source.fallthroughTarget,source.fallthroughTargetValid);
            if(model.producers->operations[out.transfer].consumer&&
                model.producers->operations[out.transfer].consumer->kind==DataFlowPredicateConsumer::Kind::Branch)
                out.predicate=out.transfer;
            out.edgesComplete=source.directTargetValid&&source.fallthroughTargetValid;
        } else if(source.isUncond||source.flow==FlowKind::UnconditionalBranch||source.flow==FlowKind::IndirectBranch) {
            out.kind=source.directTargetValid?DataFlowControlKind::Jump:DataFlowControlKind::Indirect;
            edge(DataFlowEdgeKind::Taken,source.directTarget,source.directTargetValid);
            out.edgesComplete=source.directTargetValid;
        } else if(source.fallthroughTargetValid) {
            out.kind=DataFlowControlKind::Fallthrough;
            edge(DataFlowEdgeKind::Fallthrough,source.fallthroughTarget,true);out.edgesComplete=true;
        }
        for(size_t next:raw.successors) {
            budget.tick();bool found=false;
            for(const auto& e:out.edges){budget.tick();found|=e.block==next;}
            if(!found){edge(DataFlowEdgeKind::Unclassified,ir.blocks[next].start,true);out.edgesComplete=false;}
        }
        for(const auto& e:out.edges){budget.tick();if(!e.targetValid||e.block==SIZE_MAX)out.edgesComplete=false;}
        if(source.delaySlots>raw.operations.size()-(source.transferIndex<raw.operations.size()?source.transferIndex+1:raw.operations.size()))
            out.edgesComplete=false;
        complete&=out.edgesComplete;
    }
    uint32_t temporary=0;
    for(size_t destination=0;destination<ir.blocks.size();++destination) {
        budget.tick();const auto& block=ir.blocks[destination];
        std::unordered_set<DecompileIRValueId> phis;
        budget.retain(times(block.entryPhis.size(),sizeof(DecompileIRValueId)+64));
        for(auto id:block.entryPhis) {
            budget.tick();const auto& phi=value(ir,id);
            if(!phis.insert(id).second||phi.kind!=DecompileIRValueKind::Phi||phi.origin.valid||phi.constantValid||
                unsigned(phi.memoryState)+unsigned(phi.flagState)+unsigned(phi.hasRegisterLocation)!=1||
                (phi.hasRegisterLocation&&!((phi.widthBits==model.producers->storageBits&&phi.location.widthBits==model.producers->storageBits)||
                    (!phi.widthBits&&!phi.location.widthBits)))||
                phi.phiInputs.size()!=block.predecessors.size()+size_t(block.control.root))
                refuse(DecompileOutputStatus::InvalidBinding);
            for(size_t k=0;k<phi.phiInputs.size();++k) {
                budget.tick();const auto& incoming=phi.phiInputs[k];const auto& input=value(ir,incoming.value);
                const bool external=block.control.root&&k==0;
                const size_t predecessor=external?destination:block.predecessors[k-size_t(block.control.root)];
                if(incoming.externalEntry!=external||incoming.blockIndex!=predecessor||!sameSpace(phi,input)||
                    (phi.hasRegisterLocation&&(phi.location.widthBits!=input.location.widthBits||
                        phi.widthBits>phi.location.widthBits||input.widthBits>input.location.widthBits)))
                    refuse(DecompileOutputStatus::InvalidBinding);
            }
        }
        auto addPlan=[&](size_t predecessor,bool external) {
            DataFlowEdgeCopies plan;plan.predecessor=predecessor;plan.destination=destination;plan.externalEntry=external;
            for(auto id:block.entryPhis) {
                budget.tick();const auto& phi=value(ir,id);
                const DecompileIRPhiInput* source=nullptr;
                for(const auto& input:phi.phiInputs){budget.tick();if(input.blockIndex==predecessor&&input.externalEntry==external)source=&input;}
                if(!source)refuse(DecompileOutputStatus::InvalidBinding);
                if(temporary==UINT32_MAX)refuse(DecompileOutputStatus::ModelLimit);
                budget.push(plan.copies,DataFlowPhiCopy{id,source->value,++temporary,phi.widthBits,phi.memoryState,phi.flagState,phi.hasRegisterLocation&&!phi.widthBits});
            }
            budget.push(model.copies,std::move(plan));
        };
        if(block.control.root)addPlan(destination,true);
        for(size_t predecessor:block.predecessors)addPlan(predecessor,false);
    }
    model.topologyComplete=complete;budget.tick();return model;
}
void validate(const DataFlowControlModel& model,Budget& budget) {
    budget.retain(times(model.blocks.capacity(),sizeof(DataFlowControlBlock)));
    budget.retain(times(model.copies.capacity(),sizeof(DataFlowEdgeCopies)));
    for(const auto& block:model.blocks){budget.tick();budget.retain(times(block.edges.capacity(),sizeof(DataFlowControlEdge)));}
    for(const auto& plan:model.copies){budget.tick();budget.retain(times(plan.copies.capacity(),sizeof(DataFlowPhiCopy)));}
    const auto expected=build(model.producers,budget);
    if(model.blocks!=expected.blocks||model.copies!=expected.copies||model.entryBlock!=expected.entryBlock||
        model.topologyComplete!=expected.topologyComplete)refuse(DecompileOutputStatus::InvalidBinding);
}
} // namespace
bool TryBuildDataFlowControl(std::shared_ptr<const DataFlowTypedModel> producers,
    std::shared_ptr<const DataFlowControlModel>& result,DecompileOutputStatus& status,const DataFlowTypedControl& control) {
    try {
        Budget budget{control};auto prepared=std::make_shared<const DataFlowControlModel>(build(std::move(producers),budget));
        budget.tick();result=std::move(prepared);status=DecompileOutputStatus::Ready;return true;
    }catch(const Refusal& e){status=e.status;}catch(const std::bad_alloc&){status=DecompileOutputStatus::AllocationFailure;}
     catch(...){status=DecompileOutputStatus::Failed;}
    return false;
}
bool ValidateDataFlowControl(const DataFlowControlModel& model,DecompileOutputStatus& status,const DataFlowTypedControl& control) {
    try {Budget budget{control};validate(model,budget);status=DecompileOutputStatus::Ready;return true;}
    catch(const Refusal& e){status=e.status;}catch(const std::bad_alloc&){status=DecompileOutputStatus::AllocationFailure;}
    catch(...){status=DecompileOutputStatus::Failed;}return false;
}
DataFlowEvaluationStatus EvaluateDataFlowEdgeCopies(const DataFlowControlModel& model,size_t predecessor,size_t destination,bool external,
    const std::function<std::optional<uint64_t>(DecompileIRValueId)>& input,std::vector<DataFlowEvaluatedCopy>& result,
    const DataFlowTypedControl& control) {
    try {
        Budget budget{control};validate(model,budget);
        const DataFlowEdgeCopies* plan=nullptr;
        for(const auto& candidate:model.copies){budget.tick();if(candidate.predecessor==predecessor&&candidate.destination==destination&&candidate.externalEntry==external)plan=&candidate;}
        if(!plan)return DataFlowEvaluationStatus::Unknown;
        std::vector<std::pair<DecompileIRValueId,uint64_t>> snapshots;
        std::vector<DataFlowEvaluatedCopy> prepared;
        for(const auto& copy:plan->copies) {
            budget.tick();if(copy.opaque)return DataFlowEvaluationStatus::Unknown;
            if(copy.memory||copy.flags)continue;
            std::optional<uint64_t> observed;
            for(const auto& saved:snapshots){budget.tick();if(saved.first==copy.source)observed=saved.second;}
            if(!observed) {
                budget.tick();observed=input?input(copy.source):std::nullopt;
                if(!observed)return DataFlowEvaluationStatus::Unknown;
                budget.push(snapshots,std::make_pair(copy.source,*observed));
            }
            const auto mask=copy.widthBits==64?UINT64_MAX:(uint64_t{1}<<copy.widthBits)-1;
            budget.push(prepared,DataFlowEvaluatedCopy{copy.destination,*observed&mask});
        }
        budget.tick();result=std::move(prepared);return DataFlowEvaluationStatus::Ready;
    }catch(...){return DataFlowEvaluationStatus::Refused;}
}
bool detail::DataFlowReturnOwnsControlEffects(const DecompileIRFunction& ir, size_t block, size_t instruction) {
    if (block >= ir.blocks.size()) return false;
    const auto& source = ir.blocks[block];
    if (!source.control.captured || !source.control.isReturn || source.control.isNoReturnCall ||
        source.control.isSwitch || source.control.isUncond || source.control.delaySlots ||
        source.control.transferIndex != instruction || instruction >= source.operations.size() ||
        !source.successors.empty()) return false;
    const auto& operation = source.operations[instruction];
    const auto& machine = operation.machine;
    if (machine.opcode != IntermediateOpcode::Return || machine.flow.kind != FlowKind::Return ||
        operation.optimizationBarrier || machine.unknownRegisterEffects || machine.unknownMemoryEffects ||
        machine.unknownFlagEffects || machine.writesMemory || machine.flagsRead || machine.flagsWritten)
        return false;
    const bool x86 = ir.architecture == Arch::X86;
    if (!x86 && ir.architecture != Arch::X64) return false;
    const char* stack = x86 ? "esp" : "rsp";
    const char* instructionPointer = x86 ? "eip" : "rip";
    const char* returned = x86 ? "eax" : "rax";
    for (const auto& binding : operation.registers) {
        const auto& name = binding.slice.storage;
        if (binding.writes && name != stack && name != instructionPointer) return false;
        if (binding.reads && name != stack && name != "ss" && name != returned) return false;
    }
    return true;
}
} // namespace ds
