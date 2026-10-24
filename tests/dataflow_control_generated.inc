static ControlFlowGraph countedLoop(bool exchange=false){
    ControlFlowGraph g;g.funcStart=0;g.roots={0};
    g.blocks={block(0,{ins(0,"mov",{reg("eax",32,OperandAccess::Write),imm(0)}),jump(4,16)}),
        block(16,{ins(16,"cmp",{reg("rax",64),reg("rcx",64)}),jump(20,48,true)}),
        block(32,{ins(32,"add",{reg("rax",64,OperandAccess::ReadWrite),imm(1)}),jump(36,16)}),block(48,{ret(48)})};
    g.blocks[0].transferIndex=1;g.blocks[0].isUncond=true;g.blocks[0].succ={1};
    g.blocks[1].transferIndex=1;g.blocks[1].succ={3,2};g.blocks[1].fallthroughTarget=32;g.blocks[1].fallthroughTargetValid=true;
    g.blocks[2].transferIndex=1;g.blocks[2].isUncond=true;g.blocks[2].succ={1};
    g.blocks[3].transferIndex=0;g.blocks[3].isReturn=true;
    if(exchange){
        g.blocks[0]=block(0,{jump(0,16)});g.blocks[0].transferIndex=0;g.blocks[0].isUncond=true;g.blocks[0].succ={1};
        g.blocks[1].insns[0]=ins(16,"cmp",{reg("r8",64),imm(0)});
        g.blocks[2]=block(32,{ins(32,"xchg",{reg("rax",64,OperandAccess::ReadWrite),reg("rdx",64,OperandAccess::ReadWrite)}),
            ins(36,"sub",{reg("r8",64,OperandAccess::ReadWrite),imm(1)}),jump(40,16)});
        g.blocks[2].transferIndex=2;g.blocks[2].isUncond=true;g.blocks[2].succ={1};
    }
    return g;
}
static ControlFlowGraph sparseSwitch(){
    auto g=diamond();g.blocks[0].isSwitch=true;g.blocks[0].insns={ins(0,"jmp",{reg("rax",64)})};
    g.blocks[0].insns[0].flow.kind=FlowKind::IndirectBranch;g.blocks[0].transferIndex=0;
    g.blocks[0].switchCases={{-7,16,true},{44,32,true},{55,32,true}};
    g.blocks[0].switchDefaultTarget=16;g.blocks[0].switchDefaultTargetValid=true;g.blocks[0].succ={1,2};g.blocks[0].fallthroughTargetValid=false;return g;
}
static ControlFlowGraph delayedBranch(){
    auto g=diamond();g.blocks[0].insns[1].flow.delaySlots=1;
    g.blocks[0].insns.push_back(ins(8,"add",{reg("rcx",64,OperandAccess::ReadWrite),imm(1)}));g.blocks[0].end=12;return g;
}
static ControlFlowGraph zeroCall(){
    ControlFlowGraph g;g.funcStart=0;g.roots={0};auto call=ins(4,"call",{imm(0)});call.isCall=true;call.flow={FlowKind::DirectCall,true,0};
    g.blocks={block(0,{ins(0,"mov",{reg("rcx",64,OperandAccess::Write),imm(3)}),call,
        ins(8,"add",{reg("rax",64,OperandAccess::ReadWrite),imm(1)}),ret(12)})};g.blocks[0].isReturn=true;g.blocks[0].transferIndex=3;return g;
}
static ControlFlowGraph opaqueEffect(){
    ControlFlowGraph g;g.funcStart=0;g.roots={0};auto opaque=ins(0,"unmodeled",{reg("rax",64,OperandAccess::Write)});opaque.registersWritten={"rax"};
    g.blocks={block(0,{opaque,ret(4)})};g.blocks[0].transferIndex=1;g.blocks[0].isReturn=true;return g;
}
static bool emitControl(const char* path,bool python,bool structured=false){
    std::string code=python?"values = {}\nkey = 0\nunknowns = 0\ndef input_value(i): return values.get(i, 0)\ndef entry_block(i): return i\ndef switch_key(i): return key\ndef unknown_control(i): raise AssertionError(('control', i))\ndef unknown_return(i): raise AssertionError(('return', i))\ndef unknown_value(i): raise AssertionError(('value', i))\ndef unknown_effect(i): raise AssertionError(('effect', i))\ndef unknown_predicate(i): raise AssertionError(('predicate', i))\ndef unknown_flag(i, b): raise AssertionError(('flag', i, b))\ndef external_exit(i): return i\ndef noreturn_returned(i): raise AssertionError(('noreturn', i))\n":
        "#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\nstatic uint64_t values[1024], key;\nstatic uint64_t input_value(uint64_t i){if(i>=1024)abort();return values[i];}\nstatic uint64_t entry_block(uint64_t i){return i;}\nstatic uint64_t switch_key(uint64_t i){(void)i;return key;}\nstatic uint64_t unknown_control(uint64_t i){printf(\"unknown control %llu\\n\",(unsigned long long)i);abort();}\n#define unknown_return unknown_control\n#define unknown_value unknown_control\n#define unknown_effect unknown_control\n#define unknown_predicate unknown_control\nstatic uint64_t unknown_flag(uint64_t i,uint64_t b){(void)b;return unknown_control(i);}\nstatic uint64_t external_exit(uint64_t i){return i;}\n#define noreturn_returned unknown_control\n";
    code+=python?"def call_direct_1(value): return value * 7\n":"static uint64_t call_direct_1(uint64_t value){return value*7;}\n";
    code+=python?"effect_enabled = False\neffect_state = 0\ndef unknown_effect(i):\n    global effect_state\n    assert effect_enabled and i == 0 and effect_state == 0\n    effect_state = 91\ndef unknown_value(i):\n    assert effect_enabled and effect_state == 91\n    return effect_state\n":
        "#undef unknown_effect\n#undef unknown_value\nstatic int effect_enabled;static uint64_t effect_state;\nstatic void unknown_effect(uint64_t i){if(!effect_enabled||i||effect_state)abort();effect_state=91;}\nstatic uint64_t unknown_value(uint64_t i){(void)i;if(!effect_enabled||effect_state!=91)abort();return effect_state;}\n";
    const std::vector<ControlFlowGraph> graphs={diamond(),countedLoop(),countedLoop(true),sparseSwitch(),delayedBranch(),zeroCall(),opaqueEffect()};
    std::vector<std::shared_ptr<const DataFlowControlModel>> models;
    for(size_t i=0;i<graphs.size();++i){
        auto model=capture(graphs[i]);if(!model)return false;models.push_back(model);DecompResult result;DecompileOutputStatus status;
        std::shared_ptr<const DataFlowGeneralPresentation> presentation;
        if(structured&&!TryBuildDataFlowGeneralPresentation(model,presentation,status,{},DataFlowPresentationOptions{true,true,true,true}))return false;
        const bool rendered=structured?TryRenderDataFlowGeneralPresentation(*presentation,python,result,status):TryRenderDataFlowControl(*model,python,result,status);
        if(!rendered){std::printf("Generated writer refusal %u graph %zu\n",unsigned(status),i);return false;}
        if(i==5){CHECK(result.calleeLinks.size()==1&&result.calleeLinks[0].targetValid&&result.calleeLinks[0].target==0);
            CHECK(result.calleeLinks[0].callSite.valid&&result.calleeLinks[0].callSite.va==4);}
        if(i==6)CHECK(!result.complete);
        if(!python)code+="#define decompiled f"+std::to_string(i)+"\n";
        code+=result.text;
        code+=python?"f"+std::to_string(i)+" = decompiled\n":"#undef decompiled\n";
    }
    code+=python?"checks = 0\n":"int main(void){unsigned checks=0;\n";
    auto setup=[&](size_t graph,const std::string& rcx,const std::string& rdx,const std::string& rax,const std::string& r8){
        std::string out;
        for(const auto& value:models[graph]->producers->ir->values)if(value.kind==DecompileIRValueKind::Undefined&&!value.origin.valid&&value.hasRegisterLocation){
            const auto& name=value.location.storage;
            std::string rhs=name=="rcx"?rcx:name=="rdx"?rdx:name=="rax"?rax:name=="r8"?r8:"0";
            out+=std::string(python?"        ":"values[")+ (python?"values[":"") +std::to_string(value.id)+"] = "+rhs+(python?"\n":";\n");
        }
        return out;
    };
    code+=python?"for a in range(256):\n    for b in range(256):\n":"for(uint64_t a=0;a<256;++a)for(uint64_t b=0;b<256;++b){\n";
    code+=setup(0,"a","b","0","0");
    code+=python?"        assert f0() == (22 if a == b else 11)\n        checks += 1\n":"if(f0()!=(a==b?22:11))return 1;++checks;}\n";
    code+=python?"for a in range(32):\n    for b in range(1):\n":"for(uint64_t a=0;a<32;++a){\n";
    code+=setup(1,"a","0","0","0");code+=python?"        assert f1() == a\n        checks += 1\n":"if(f1()!=a)return 2;++checks;}\n";
    code+=python?"for a in range(32):\n    for b in range(17):\n":"for(uint64_t a=0;a<32;++a)for(uint64_t b=0;b<17;++b){\n";
    code+=setup(2,"0","b + 91","b + 37","a");code+=python?"        assert f2() == (b + 91 if a & 1 else b + 37)\n        checks += 1\n":"if(f2()!=(a&1?b+91:b+37))return 3;++checks;}\n";
    code+=python?"for a in [(-7) & ((1 << 64) - 1), 44, 55, 0, 7]:\n    for b in range(1):\n        key = a\n":"uint64_t cases[]={UINT64_MAX-6,44,55,0,7};for(unsigned n=0;n<5;++n){uint64_t a=cases[n];key=a;\n";
    code+=setup(3,"0","0","0","0");code+=python?"        assert f3() == (22 if a in (44, 55) else 11)\n        checks += 1\n":"if(f3()!=((a==44||a==55)?22:11))return 4;++checks;}\n";
    code+=python?"for a in range(256):\n    for b in range(256):\n":"for(uint64_t a=0;a<256;++a)for(uint64_t b=0;b<256;++b){\n";
    code+=setup(4,"a","b","0","0");code+=python?"        assert f4() == (22 if a == b else 11)\n        checks += 1\n":"if(f4()!=(a==b?22:11))return 5;++checks;}\n";
    code+=python?"assert f5() == 22\nchecks += 1\n":"if(f5()!=22)return 6;++checks;\n";
    code+=python?"effect_enabled = True\nassert f6() == 91 and effect_state == 91\nchecks += 1\n":"effect_enabled=1;if(f6()!=91||effect_state!=91)return 7;++checks;\n";
    code+=python?"assert checks == 131655\nprint('Typed control generated Python: %d oracle results' % checks)\n":"if(checks!=131655)return 8;printf(\"Typed control generated C: %u oracle results\\n\",checks);return 0;}\n";
    auto file=std::fopen(path,"wb");if(!file)return false;const bool ok=std::fwrite(code.data(),1,code.size(),file)==code.size();std::fclose(file);return ok;
}
