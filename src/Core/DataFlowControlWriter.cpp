#include "DataFlowControl.h"
#include "DecompileOutputWriter.h"
#include <algorithm>

namespace ds {
namespace {
using Fragment = DecompileOutputFragment;
[[noreturn]] void invalid() { throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding); }
bool scalar(const DecompileIRValue& value) {
    return value.hasRegisterLocation && value.widthBits && !value.memoryState && !value.flagState;
}
DecompileDiagnosticKind diagnosticKind(CFGDiagnosticKind kind) {
    switch(kind) {
#define DS_DIAGNOSTIC(name) case CFGDiagnosticKind::name: return DecompileDiagnosticKind::name;
        DS_DIAGNOSTIC(ClippedInput) DS_DIAGNOSTIC(InstructionLimit) DS_DIAGNOSTIC(DecodeFailure)
        DS_DIAGNOSTIC(InvalidInstruction) DS_DIAGNOSTIC(MissingDelaySlot) DS_DIAGNOSTIC(JumpTableLimit)
        DS_DIAGNOSTIC(MissingTarget) DS_DIAGNOSTIC(ExternalTarget) DS_DIAGNOSTIC(MissingChunk)
        DS_DIAGNOSTIC(OverlappingChunk) DS_DIAGNOSTIC(TruncatedOwnership) DS_DIAGNOSTIC(AddressOverflow)
        DS_DIAGNOSTIC(Other)
#undef DS_DIAGNOSTIC
    }
    return DecompileDiagnosticKind::Other;
}
Fragment variable(DecompileIRValueId id,bool writes=false) {
    Fragment result("v"+std::to_string(id)); result.value(id,0,!writes,writes);return result;
}
Fragment temporary(uint32_t id,bool writes=false) {
    Fragment result("copy_"+std::to_string(id));result.value(0,0,!writes,writes,id);return result;
}
// Row ownership and semantic spans are supplied by the typed producer. Newline
// slicing/reindentation is syntax transport only, never semantic recognition.
Fragment ownedRow(const DecompResult& source,size_t row,size_t begin,size_t end,
                  size_t& tokenIndex,size_t& calleeIndex) {
    Fragment result(source.text.substr(begin,end-begin));
    while(tokenIndex<source.tokenRanges.size()&&source.tokenRanges[tokenIndex].line==row) {
        const auto& token=source.tokenRanges[tokenIndex++];
        if(token.byteOffset<begin||token.byteOffset>end||token.byteLength>end-token.byteOffset)invalid();
        DecompileOutputSpan span;span.offset=token.byteOffset-begin;span.length=token.byteLength;span.kind=token.kind;
        if(!token.values.empty()) {
            if(token.values.size()!=1)invalid();const auto& value=token.values.front();
            span.value=value.irValue;span.group=value.valueId;span.reads=value.reads;span.writes=value.writes;span.temporary=value.temporary;
        }
        if(token.kind==DecompileTokenKind::Callee) {
            if(calleeIndex>=source.calleeLinks.size())invalid();const auto& callee=source.calleeLinks[calleeIndex++];
            if(callee.byteOffset!=token.byteOffset||callee.byteLength!=token.byteLength)invalid();
            span.target=callee.target;span.targetValid=callee.targetValid;span.callSite=callee.callSite;
        }
        result.spans.erase(std::remove_if(result.spans.begin(),result.spans.end(),[&](const auto& existing) {
            return existing.offset<span.offset+span.length&&span.offset<existing.offset+existing.length;
        }),result.spans.end());
        result.spans.push_back(span);
    }
    std::sort(result.spans.begin(),result.spans.end(),[](const auto& a,const auto& b){return a.offset<b.offset;});
    return result;
}
}
bool TryRenderDataFlowControl(const DataFlowControlModel& model,bool python,
    DecompResult& result,DecompileOutputStatus& status,const DataFlowTypedControl& control) {
    try {
        // Three bounded stages coexist: immutable model, owned producer rows,
        // and final output. Reserve one third for each stage before allocating.
        // Work has six sequential portions, including writer and transport.
        auto stage=control;stage.limits.retainedBytes/=3;stage.limits.work/=6;
        if(!ValidateDataFlowControl(model,status,stage))return false;
        const auto& producers=*model.producers;const auto& ir=*producers.ir;
        const auto modelBytes=detail::ValidateDataFlowTypedModel(producers,stage);
        size_t extra=sizeof(model)+model.blocks.capacity()*sizeof(DataFlowControlBlock)+model.copies.capacity()*sizeof(DataFlowEdgeCopies);
        for(const auto& block:model.blocks)extra+=block.edges.capacity()*sizeof(DataFlowControlEdge);
        for(const auto& copies:model.copies)extra+=copies.copies.capacity()*sizeof(DataFlowPhiCopy);
        if(extra>stage.limits.retainedBytes||modelBytes>stage.limits.retainedBytes-extra)
            throw DecompileOutputRefusal(DecompileOutputStatus::ModelLimit);
        detail::DataFlowOperationOutput rows;
        if(!detail::TryRenderDataFlowOperations(producers,python,rows,status,stage))return false;
        DecompileOutputControl outControl;outControl.cancelled=control.cancelled;
        outControl.limits.retainedBytes=stage.limits.retainedBytes;
        outControl.limits.work=stage.limits.work;
        DecompileOutputWriter writer(&ir,outControl,python);
        size_t remaining=stage.limits.work;
        auto tick=[&](size_t count=1) {
            if(control.cancelled&&control.cancelled())throw DecompileOutputRefusal(DecompileOutputStatus::Cancelled);
            if(count>remaining)throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);remaining-=count;
        };
        const std::string term=python?"":";";
        auto num=[&](uint64_t value){return std::to_string(value)+(python?"":"ULL");};
        auto mask=[&](uint16_t bits){return num(bits==64?UINT64_MAX:(uint64_t{1}<<bits)-1);};
        auto emit=[&](size_t indent,Fragment text,SourceOrigin origin=SourceOrigin{},std::vector<SourceOrigin> origins=std::vector<SourceOrigin>{}) {
            if(origin.valid&&origins.empty())origins.push_back(origin);
            tick(text.text.size()+1);writer.line(Fragment(std::string(indent*4,' '))+text,origin,std::move(origins));
        };
        bool complete=model.topologyComplete;
        if(ir.values.size()+1>stage.limits.retainedBytes-modelBytes-extra)
            throw DecompileOutputRefusal(DecompileOutputStatus::ModelLimit);
        std::vector<bool> needed(ir.values.size()+1);
        for(const auto& expression:producers.expressions){tick();if(expression.kind==DataFlowTypedExpression::Kind::MemoryLoad&&!expression.memory.addressBits)complete=false;if(expression.kind==DataFlowTypedExpression::Kind::Leaf&&expression.leaf==DataFlowLeafKind::Register)needed[expression.value]=true;}
        for(const auto& snapshot:producers.snapshots){tick();if(snapshot.kind==DataFlowSnapshotUse::Kind::Register)needed[snapshot.value]=true;}
        for(const auto& operation:producers.operations){tick();if(operation.consumer){needed[operation.consumer->oldValue]=true;if(operation.consumer->memory.writes&&!operation.consumer->memory.addressBits)complete=false;}for(size_t e=0;e<operation.effectCount;++e){tick();if(operation.effects[e].kind==DataFlowTypedEffect::Kind::Memory&&!operation.effects[e].memory.addressBits)complete=false;}}
        for(const auto& plan:model.copies)for(const auto& copy:plan.copies){tick();if(!copy.memory&&!copy.flags&&!copy.opaque)needed[copy.source]=true;}
        for(const auto& block:model.blocks){tick();needed[block.returnValue]=true;}
        emit(0,python?"def decompiled():":"uint64_t decompiled(void) {");
        for(const auto& value:ir.values) {
            tick();if(!scalar(value))continue;
            if(value.kind==DecompileIRValueKind::Phi) {
                if(!python)emit(1,Fragment("uint64_t ")+variable(value.id,true)+";");
            } else if(value.kind==DecompileIRValueKind::Undefined&&!value.origin.valid) {
                emit(1,Fragment(python?"":"uint64_t ")+variable(value.id,true)+" = input_value("+num(value.id)+") & "+mask(producers.storageBits)+term);
            }
            writer.registerName("v"+std::to_string(value.id),value.location.storage);
        }
        auto copies=[&](size_t from,size_t to,bool external,size_t indent) {
            const DataFlowEdgeCopies* found=nullptr;
            for(const auto& plan:model.copies) {tick();if(plan.predecessor==from&&plan.destination==to&&plan.externalEntry==external){if(found)invalid();found=&plan;}}
            if(!found)return;
            for(const auto& copy:found->copies) {tick();if(copy.memory||copy.flags||copy.opaque)continue;
                emit(indent,Fragment(python?"":"uint64_t ")+temporary(copy.temporary,true)+" = "+variable(copy.source)+" & "+mask(copy.widthBits)+term);
            }
            for(const auto& copy:found->copies) {tick();if(copy.memory||copy.flags||copy.opaque)continue;
                emit(indent,variable(copy.destination,true)+" = "+temporary(copy.temporary)+term);
            }
        };
        emit(1,Fragment(python?"pc = entry_block(":"uint64_t pc = entry_block(")+num(model.entryBlock)+")"+term);
        bool hasRoot=false;
        for(size_t i=0;i<model.blocks.size();++i)if(model.blocks[i].root) {
            tick();hasRoot=true;
            emit(1,"if (pc == "+num(i)+")"+(python?":":" {"));
            copies(i,i,true,2);
            if(python)emit(2,"pass");else emit(1,"}");
        }
        if(!hasRoot)complete=false;
        if(python) {
            std::string accepted;
            for(size_t i=0;i<model.blocks.size();++i)if(model.blocks[i].root){if(!accepted.empty())accepted+=" or ";accepted+="pc == "+num(i);}
            emit(1,"if not ("+(accepted.empty()?"False":accepted)+"):");emit(2,"return unknown_control(pc)");
            emit(1,"while True:");
        }
        else {
            emit(1,"switch (pc) {");
            for(size_t i=0;i<model.blocks.size();++i)if(model.blocks[i].root)emit(2,"case "+num(i)+": goto block_"+std::to_string(i)+";");
            emit(2,"default: return unknown_control(pc);");emit(1,"}");
        }
        size_t row=0,begin=0,tokenIndex=0,calleeIndex=0;
        for(size_t index=0;index<model.blocks.size();++index) {
            tick();const auto& block=model.blocks[index];const auto& raw=ir.blocks[index];
            const SourceOrigin blockOrigin{raw.start,true,SourceOriginGranularity::BasicBlock};
            const SourceOrigin transferOrigin{block.sourceVA,block.sourceValid,SourceOriginGranularity::Instruction};
            const size_t indent=python?3:1;
            emit(python?2:0,python?"if pc == "+num(index)+":":"block_"+std::to_string(index)+":;",blockOrigin);
            for(size_t opIndex=block.operationBegin;opIndex<block.operationEnd;++opIndex) {
                tick();const auto& operation=producers.operations[opIndex];
                while(row<rows.lineOperations.size()&&rows.lineOperations[row]==opIndex) {
                    const auto end=rows.output.text.find('\n',begin);if(end==std::string::npos)invalid();tick(end-begin);
                    emit(indent,ownedRow(rows.output,row,begin,end,tokenIndex,calleeIndex),rows.output.lineOrigins[row],rows.output.lineOriginSets[row]);
                    begin=end+1;++row;
                }
                const auto& machine=raw.operations[opIndex-block.operationBegin];
                if(!operation.converted&&!operation.call&&!operation.consumer&&machine.machine.opcode!=IntermediateOpcode::Branch&&machine.machine.opcode!=IntermediateOpcode::Return&&machine.machine.opcode!=IntermediateOpcode::Compare&&machine.machine.opcode!=IntermediateOpcode::Test&&machine.machine.opcode!=IntermediateOpcode::NoOperation) {
                    // Observations below name this operation's post-state, so
                    // its opaque side-effect barrier must execute first.
                    complete=false;emit(indent,"unknown_effect("+num(opIndex)+")"+term,operation.origin);
                }
                for(auto id:machine.outputs) {
                    tick();const auto& value=ir.values[id-1];if(!scalar(value)||!needed[id])continue;
                    bool defined=operation.call&&operation.call->result==id;
                    defined|=operation.consumer&&operation.consumer->bindingKnown&&operation.consumer->output==id;
                    for(size_t e=0;e<operation.effectCount;++e)defined|=operation.converted&&operation.effects[e].kind==DataFlowTypedEffect::Kind::Register&&operation.effects[e].output==id;
                    if(!defined) {
                        complete=false;emit(indent,Fragment(python?"":"uint64_t ")+variable(id,true)+" = unknown_value("+num(id)+")"+term,operation.origin);
                    }
                }
                if((operation.recoveredExpression||!operation.machineEffectsKnown)&&
                    !detail::DataFlowReturnOwnsControlEffects(ir,operation.block,operation.instruction))complete=false;
            }
            auto edge=[&](const DataFlowControlEdge* target,size_t depth) {
                tick();
                if(!target||!target->targetValid) {complete=false;emit(depth,"return unknown_control("+num(index)+")"+term,transferOrigin);return;}
                if(target->block==SIZE_MAX) {complete=false;emit(depth,"return external_exit("+num(target->target)+")"+term,transferOrigin);return;}
                copies(index,target->block,false,depth);
                if(python){emit(depth,"pc = "+num(target->block),transferOrigin);emit(depth,"continue",transferOrigin);}
                else emit(depth,"goto block_"+std::to_string(target->block)+";",transferOrigin);
            };
            auto findEdge=[&](DataFlowEdgeKind kind)->const DataFlowControlEdge* {for(const auto& e:block.edges){tick();if(e.kind==kind)return &e;}return nullptr;};
            if(block.kind==DataFlowControlKind::Return) {
                if(block.returnValue)emit(indent,Fragment("return ")+variable(block.returnValue)+" & "+mask(block.returnBits)+term,transferOrigin);
                else {complete=false;emit(indent,"return unknown_return("+num(index)+")"+term,transferOrigin);}
            } else if(block.kind==DataFlowControlKind::NoReturnCall) {
                emit(indent,"return noreturn_returned("+num(index)+")"+term,transferOrigin);
            } else if(block.kind==DataFlowControlKind::Conditional) {
                const auto predicate=block.predicate==SIZE_MAX?"unknown_predicate("+num(index)+")":"p"+std::to_string(block.predicate);
                if(block.predicate==SIZE_MAX)complete=false;
                emit(indent,"if ("+predicate+")"+(python?":":" {"),transferOrigin);
                edge(findEdge(DataFlowEdgeKind::Taken),indent+1);
                if(!python)emit(indent,"}");
                // A scope gives every predecessor/target copy plan its own C
                // temporary lifetime, including duplicate switch destinations.
                if(!python)emit(indent,"{");
                edge(findEdge(DataFlowEdgeKind::Fallthrough),indent+(python?0:1));
                if(!python)emit(indent,"}");
            } else if(block.kind==DataFlowControlKind::Switch) {
                complete=false; // CFG keys are evidence; no selector SSA binding exists yet.
                emit(indent,Fragment(python?"":"uint64_t ")+"key_"+std::to_string(index)+" = switch_key("+num(index)+")"+term,transferOrigin);
                for(const auto& target:block.edges)if(target.kind==DataFlowEdgeKind::Case) {
                    emit(indent,"if (key_"+std::to_string(index)+" == "+num(static_cast<uint64_t>(target.caseValue))+")"+(python?":":" {"),transferOrigin);
                    edge(&target,indent+1);if(!python)emit(indent,"}");
                }
                if(!python)emit(indent,"{");edge(findEdge(DataFlowEdgeKind::Default),indent+(python?0:1));if(!python)emit(indent,"}");
            } else {
                const auto* target=findEdge(block.kind==DataFlowControlKind::Fallthrough?DataFlowEdgeKind::Fallthrough:DataFlowEdgeKind::Taken);
                if(!python)emit(indent,"{");edge(target,indent+(python?0:1));if(!python)emit(indent,"}");
            }
        }
        if(row!=rows.lineOperations.size()||begin!=rows.output.text.size()||tokenIndex!=rows.output.tokenRanges.size()||calleeIndex!=rows.output.calleeLinks.size())invalid();
        if(python)emit(2,"return unknown_control(pc)");else emit(0,"}");
        auto prepared=writer.finish();prepared.normalizedIR=producers.ir;prepared.complete=complete;
        if(!complete)prepared.incompleteReason="Typed shadow output retains unresolved effects, control or recovered inputs.";
        for(const auto& diagnostic:ir.diagnostics) {
            tick(diagnostic.message.size()+1);
            prepared.diagnostics.push_back({diagnosticKind(diagnostic.kind),diagnostic.message,diagnostic.address,diagnostic.addressValid});
        }
        if(EstimateDecompileResultBytes(prepared)>stage.limits.retainedBytes)
            throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
        result=std::move(prepared);status=DecompileOutputStatus::Ready;return true;
    } catch(const DecompileOutputRefusal& refusal) {status=refusal.status;}
      catch(const detail::DataFlowTypedRefusal& refusal) {status=refusal.status;}
      catch(const std::bad_alloc&) {status=DecompileOutputStatus::AllocationFailure;}
      catch(...) {status=DecompileOutputStatus::Failed;}
    return false;
}
} // namespace ds
