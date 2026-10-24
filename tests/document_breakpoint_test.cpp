#include "Core/DocumentContext.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <new>
#undef assert
#define assert(value) do { if (!(value)) { std::fprintf(stderr,"FAILED line %d: %s\n",__LINE__,#value); std::abort(); } } while(false)
thread_local ptrdiff_t allocationFailure = -1;
void* operator new(size_t size) {
    if (allocationFailure == 0) { allocationFailure = -1; throw std::bad_alloc{}; }
    if (allocationFailure > 0) --allocationFailure;
    if (void* result = std::malloc(size ? size : 1)) return result;
    throw std::bad_alloc{};
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, size_t) noexcept { std::free(value); }
using namespace ds;
class Decoder final : public IDisassembler {
public:
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "breakpoint-test"; }
    bool decodeOne(const uint8_t*,size_t,uint64_t,Instruction&) override { return false; }
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t) override { return {}; }
};
static DocumentContext::DecoderFactory factory = [](const DecoderConfig&) { return std::make_unique<Decoder>(); };
static void load(DocumentContext& document, ProjectState project,
    DocumentInstallPersistence persistence = DocumentInstallPersistence::Ephemeral) {
    BinaryFile image; assert(image.loadRaw("breakpoints.bin",0)); project.hash = image.contentHash();
    assert(document.replaceImage(std::move(image),std::move(project),Engine::Zydis,Arch::X64,persistence));
}
int main(int argc, char** argv) {
    std::setvbuf(stdout,nullptr,_IONBF,0);
    assert(argc > 0 && argv[0] && *argv[0]);
    // Each runner invocation owns a unique executable directory under build/Tests.
    std::filesystem::current_path(std::filesystem::absolute(argv[0]).parent_path());
    { std::ofstream out("breakpoints.bin",std::ios::binary); std::string bytes(131072,'\x90'); out.write(bytes.data(),bytes.size()); }
    ProjectState initial; initial.breakpoints={0,8,UINT64_MAX}; initial.bpDisabled={8};
    initial.bpConditions[0]="rax == 1"; initial.bpConditions[8]="saved invalid syntax remains visible";
    initial.bpEveryN[8]=7;
    DocumentContext document(DocumentId{16411},"breakpoints",factory); load(document,initial);
    const auto before=SerializeProject(document.project()); const auto ticket=document.editTicket();
    const auto epoch=document.analysis().epoch(); const auto generation=document.breakpointGeneration();
    const auto* conditionStorage=document.project().bpConditions.at(8).data();
    const DocumentBreakpointCommand add=AddDocumentBreakpoints{{ImageVA{16},ImageVA{16},ImageVA{24}}};
    auto prepared=document.prepareBreakpointEdit(ticket,add,"add selected breakpoints");
    assert(prepared.ready() && prepared.preview().breakpointChanges.size()==2 && SerializeProject(document.project())==before);
    allocationFailure=0; auto result=document.commitBreakpointEdit(std::move(prepared)); assert(allocationFailure==0); allocationFailure=-1;
    assert(result.applied() && result.domains==DocumentBreakpoints && document.revision()==ticket.revision+1);
    assert(document.analysis().epoch()==epoch && document.binary().imageRevision()==ticket.imageRevision);
    assert(document.breakpointGeneration()==generation+1 && document.project().bpConditions.at(8).data()==conditionStorage);
    assert((document.project().breakpoints==std::vector<uint64_t>{0,8,UINT64_MAX,16,24}));
    assert(document.replayProjectEdit(document.editTicket(),false).applied() && SerializeProject(document.project())==before);
    const auto noOp=document.editTicket();
    assert(document.editBreakpoints(noOp,AddDocumentBreakpoints{{ImageVA{0},ImageVA{8}}},"same").status==DocumentEditStatus::Unchanged);
    assert(document.editBreakpoints(noOp,RemoveDocumentBreakpoint{ImageVA{777}},"absent").status==DocumentEditStatus::Unchanged);
    assert(!document.editBreakpoints(noOp,SetDocumentBreakpointEveryN{ImageVA{8},UINT32_MAX},"unsavable").accepted());
    assert(!document.editBreakpoints(noOp,SetDocumentBreakpointCondition{ImageVA{8},"rax ???",false},"invalid").accepted());
    assert(document.projectRedoCount()==1 && document.revision()==noOp.revision && SerializeProject(document.project())==before);
    assert(document.editBreakpoints(document.editTicket(),SetDocumentBreakpointEnabled{ImageVA{UINT64_MAX},false},"disable invalid saved").applied());
    assert(document.project().bpDisabled.contains(UINT64_MAX));
    assert(document.replayProjectEdit(document.editTicket(),false).applied() && SerializeProject(document.project())==before);
    assert(document.editBreakpoints(document.editTicket(),RemoveDocumentBreakpoint{ImageVA{8}},"remove full intent").applied());
    assert(!document.project().bpConditions.contains(8) && !document.project().bpEveryN.contains(8) && !document.project().bpDisabled.contains(8));
    assert(document.replayProjectEdit(document.editTicket(),false).applied() && SerializeProject(document.project())==before);
    const DocumentBreakpointCommand condition=SetDocumentBreakpointCondition{ImageVA{8},"rax == 3",false};
    load(document,initial); size_t faults=0;
    for(ptrdiff_t at=0;at<192;++at) {
        allocationFailure=at; auto attempt=document.prepareBreakpointEdit(document.editTicket(),condition,"condition");
        const bool consumed=allocationFailure==-1; allocationFailure=-1;
        assert(SerializeProject(document.project())==before && document.projectUndoCount()==0);
        if(attempt.ready()){assert(!consumed);break;} assert(consumed);++faults;
    }
    assert(faults>10 && faults<192); std::printf("Breakpoint preparation: %zu allocation faults\n",faults);
    assert(document.editBreakpoints(document.editTicket(),condition,"condition").applied());
    const auto changed=SerializeProject(document.project()); const auto replayTicket=document.editTicket(); faults=0;
    for(ptrdiff_t at=0;at<192;++at) {
        allocationFailure=at; auto attempt=document.prepareBreakpointReplay(replayTicket,false);
        const bool consumed=allocationFailure==-1; allocationFailure=-1;
        assert(SerializeProject(document.project())==changed && document.revision()==replayTicket.revision);
        if(attempt.ready()) {
            assert(!consumed); allocationFailure=0; result=document.commitBreakpointEdit(std::move(attempt));
            assert(allocationFailure==0);allocationFailure=-1;assert(result.applied());break;
        }
        assert(consumed);++faults;
    }
    assert(faults>5 && faults<192 && SerializeProject(document.project())==before);
    std::printf("Breakpoint replay: %zu allocation faults\n",faults);
    prepared=document.prepareBreakpointEdit(document.editTicket(),add,"stale project");
    assert(document.editAnnotations(document.editTicket(),SetDocumentComment{ImageVA{0},"external"},"external").applied());
    const auto stale=SerializeProject(document.project()); allocationFailure=0;
    result=document.commitBreakpointEdit(std::move(prepared)); assert(allocationFailure==0); allocationFailure=-1;
    assert(!result.accepted() && SerializeProject(document.project())==stale);
    prepared=document.prepareBreakpointEdit(document.editTicket(),add,"stale bytes");
    const uint8_t byte=0xc3;assert(document.writeImage(0,&byte,1)==1);
    assert(!document.commitBreakpointEdit(std::move(prepared)).accepted());
    load(document,initial);
    std::unordered_set<uint64_t> mirror(initial.breakpoints.begin(),initial.breakpoints.end()),disabled=initial.bpDisabled;
    auto conditions=initial.bpConditions; auto every=initial.bpEveryN;
    prepared=document.prepareBreakpointEdit(document.editTicket(),RemoveDocumentBreakpoint{ImageVA{8}},"mirror remove");
    PreparedDocumentBreakpointMirror view; assert(view.prepare(mirror,disabled,conditions,every,prepared.preview().breakpointChanges));
    allocationFailure=0;result=document.commitBreakpointEdit(std::move(prepared));view.commit(mirror,disabled,conditions,every);
    assert(allocationFailure==0);allocationFailure=-1;
    assert(result.applied() && !mirror.contains(8) && !disabled.contains(8) && !conditions.contains(8) && !every.contains(8));
    // A failed later mirror attempt must retire an earlier ready draft.
    load(document,initial);
    mirror={initial.breakpoints.begin(),initial.breakpoints.end()}; disabled=initial.bpDisabled;
    conditions=initial.bpConditions; every=initial.bpEveryN;
    prepared=document.prepareBreakpointEdit(document.editTicket(),RemoveDocumentBreakpoint{ImageVA{8}},"mirror reuse");
    const auto delta=prepared.preview().breakpointChanges;
    const auto unchangedMirror=mirror; const auto unchangedDisabled=disabled;
    const auto unchangedConditions=conditions; const auto unchangedEvery=every;
    assert(view.prepare(mirror,disabled,conditions,every,delta));
    auto invalid=delta;invalid.front().before->condition="stale mirror";
    assert(!view.prepare(mirror,disabled,conditions,every,invalid));view.commit(mirror,disabled,conditions,every);
    assert(mirror==unchangedMirror && disabled==unchangedDisabled && conditions==unchangedConditions && every==unchangedEvery);
    assert(view.prepare(mirror,disabled,conditions,every,delta));
    auto duplicate=delta;duplicate.push_back(delta.front());
    assert(!view.prepare(mirror,disabled,conditions,every,duplicate));view.commit(mirror,disabled,conditions,every);
    assert(mirror==unchangedMirror && conditions==unchangedConditions);
    assert(view.prepare(mirror,disabled,conditions,every,delta));
    allocationFailure=0;bool threw=false;
    try{view.prepare(mirror,disabled,conditions,every,delta);}catch(const std::bad_alloc&){threw=true;}
    allocationFailure=-1;assert(threw);view.commit(mirror,disabled,conditions,every);
    assert(mirror==unchangedMirror && disabled==unchangedDisabled && conditions==unchangedConditions && every==unchangedEvery);
    load(document,initial);prepared=document.prepareBreakpointEdit(document.editTicket(),add,std::string(kDocumentHistoryBytes,'L'));
    assert(prepared.ready() && prepared.preview().historyBarrier);
    allocationFailure=0;result=document.commitBreakpointEdit(std::move(prepared));assert(allocationFailure==0);allocationFailure=-1;
    assert(result.applied() && document.projectUndoCount()==0 && document.projectRedoCount()==0);
    ProjectState full;full.breakpoints.reserve(kDocumentBreakpointEntries);
    for(size_t i=0;i<kDocumentBreakpointEntries;++i)full.breakpoints.push_back(i);
    load(document,full);const auto fullRevision=document.revision();
    assert(!document.editBreakpoints(document.editTicket(),AddDocumentBreakpoints{{ImageVA{kDocumentBreakpointEntries}}},"overload").accepted());
    assert(document.revision()==fullRevision && document.project().breakpoints==full.breakpoints);
    DocumentBreakpointCommand huge=AddDocumentBreakpoints{std::vector<ImageVA>(kDocumentBreakpointEntries+1,ImageVA{0})};
    assert(!document.editBreakpoints(document.editTicket(),huge,"too much work").accepted() && document.revision()==fullRevision);
    load(document,initial,DocumentInstallPersistence::RequiresInitialSave); bool fail=true;std::string saved;
    document.setSaveCallback([&](const BinaryFile&,const ProjectState& project,std::string& error){if(fail){error="disk failure";return false;}saved=SerializeProject(project);return true;});
    assert(document.editBreakpoints(document.editTicket(),SetDocumentBreakpointEveryN{ImageVA{0},kDocumentBreakpointEveryN},"maximum hit count").applied());
    assert(!document.flush());BinaryFile replacement;assert(replacement.loadRaw("breakpoints.bin",0));
    assert(!document.replaceImage(std::move(replacement),{},Engine::Zydis,Arch::X64,DocumentInstallPersistence::Ephemeral));
    fail=false;assert(document.flush());ProjectState restored;assert(DeserializeProject(saved,restored) && restored.bpEveryN.at(0)==kDocumentBreakpointEveryN);
    assert(document.replayProjectEdit(document.editTicket(),false).applied() && document.flush());
    assert(DeserializeProject(saved,restored) && restored.bpConditions.at(8)==initial.bpConditions.at(8));
    // Clearing the entry retires prepared replay without a persisted edit.
    load(document,initial);
    assert(document.editBreakpoints(document.editTicket(),condition,"condition").applied());
    auto retiredReplay=document.prepareBreakpointReplay(document.editTicket(),false);
    assert(retiredReplay.ready());
    const auto beforeRetirement=SerializeProject(document.project());
    const auto retirementRevision=document.revision();
    document.clearProjectHistory();
    allocationFailure=0;auto retiredResult=document.commitBreakpointEdit(std::move(retiredReplay));
    assert(allocationFailure==0);allocationFailure=-1;
    assert(!retiredResult.accepted()&&document.revision()==retirementRevision);
    assert(SerializeProject(document.project())==beforeRetirement&&document.projectUndoCount()==0&&document.projectRedoCount()==0);
    std::puts("document_breakpoint_test: passed");
}
