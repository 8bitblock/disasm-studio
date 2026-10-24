#include "Core/DocumentContext.h"
#include "Core/GameMakerArchive.h"
#include "gamemaker_fixture.h"
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <new>
#include <exception>

#define CHECK(value) do { if (!(value)) { std::fprintf(stderr,"FAIL %d: %s\n",__LINE__,#value); std::abort(); } } while(false)
thread_local ptrdiff_t allocationFailure = -1;
void* operator new(size_t size) {
    if (allocationFailure == 0) { allocationFailure = -1; throw std::bad_alloc{}; }
    if (allocationFailure > 0) --allocationFailure;
    if (void* value = std::malloc(size ? size : 1)) return value;
    throw std::bad_alloc{};
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, size_t) noexcept { std::free(value); }
using namespace ds;
class Decoder final : public IDisassembler {
public:
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "saved-gml-owner-test"; }
    bool decodeOne(const uint8_t*, size_t, uint64_t, Instruction&) override { return false; }
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t) override { return {}; }
};
static DocumentContext::DecoderFactory factory=[](const DecoderConfig&){return std::make_unique<Decoder>();};
static void load(DocumentContext& owner, ProjectState project = {}, DocumentInstallPersistence persistence = DocumentInstallPersistence::Ephemeral) {
    BinaryFile binary; CHECK(binary.load("gml-owner.win")); project.hash = binary.contentHash();
    CHECK(owner.replaceImage(std::move(binary),std::move(project),Engine::Zydis,Arch::GML,persistence));
}
static GmlSavedWatch watch(uint64_t hash, std::string name, uint32_t object = kGmlNoCodeIndex) {
    GmlSavedWatch row; row.target.archiveHash=hash; row.target.variableName=std::move(name);
    if(object!=kGmlNoCodeIndex){row.target.scope=GmlVariableScope::UniqueObject;row.target.objectIndex=object;}
    row.label=std::string(180,'L'); return row;
}
int main(int argc,char** argv) {
    std::set_terminate([]{ try { if(auto error=std::current_exception())std::rethrow_exception(error); } catch(const std::exception& error){std::fprintf(stderr,"UNCAUGHT: %s\n",error.what());} std::abort(); });
    std::setvbuf(stdout,nullptr,_IONBF,0); CHECK(argc>0);
    std::puts("GML owner: load");
    std::filesystem::current_path(std::filesystem::absolute(argv[0]).parent_path());
    const auto fixture=gmltest::BuildArchive();
    {std::ofstream file("gml-owner.win",std::ios::binary);file.write(reinterpret_cast<const char*>(fixture.bytes.data()),fixture.bytes.size());}
    DocumentContext owner(DocumentId{8192},"gml",factory); load(owner);
    const auto hash=owner.binary().contentHash();
    const auto archiveOwner=owner.binary().gameMakerArchive();const auto byteRevision=owner.binary().imageRevision();
    auto replacement=fixture.bytes;replacement[fixture.rootOffset]^=0x80;
    CHECK(!owner.commitPatchedImage(std::move(replacement),DocumentLiveImageCommit::InvalidateMappedIdentity));
    CHECK(owner.binary().bytes()==fixture.bytes&&owner.binary().gameMakerArchive()==archiveOwner&&owner.binary().imageRevision()==byteRevision);
    BinaryFile direct;CHECK(direct.load("gml-owner.win"));const auto directArchive=direct.gameMakerArchive();const auto directRevision=direct.imageRevision();
    replacement=fixture.bytes;replacement[fixture.rootOffset]^=0x80;
    CHECK(!direct.commitPatchedImage(std::move(replacement))&&direct.bytes()==fixture.bytes&&direct.gameMakerArchive()==directArchive&&direct.imageRevision()==directRevision);
    const GmlCodeLocation root{hash,0,0}, child{hash,1,fixture.childOffset-fixture.rootOffset,0};
    const auto original=SerializeProject(owner.project());
    std::puts("GML owner: breakpoint admission");
    auto result=owner.editGameMaker(owner.editTicket(),AddDocumentGmlBreakpoints{{root,child,root}},"add");
    CHECK(result.applied()&&result.domains==DocumentGmlBreakpoints&&owner.project().gmlBreakpoints.size()==2);
    CHECK(owner.project().gmlBreakpoints[0].location==root&&owner.project().gmlBreakpoints[1].location==child);
    auto before=SerializeProject(owner.project());auto ticket=owner.editTicket();
    auto bad=child;bad.parentCodeIndex=kGmlNoCodeIndex;
    CHECK(!owner.editGameMaker(ticket,AddDocumentGmlBreakpoints{{root,bad}},"wrong parent").accepted());
    bad=root;bad.byteOffset=fixture.variableInstruction-fixture.rootOffset+4;
    CHECK(!owner.editGameMaker(ticket,ToggleDocumentGmlBreakpoint{bad},"operand").accepted());
    bad=root;bad.reserved=1;CHECK(!owner.editGameMaker(ticket,ToggleDocumentGmlBreakpoint{bad},"reserved").accepted());
    bad=root;++bad.archiveHash;CHECK(!owner.editGameMaker(ticket,ToggleDocumentGmlBreakpoint{bad},"foreign").accepted());
    CHECK(SerializeProject(owner.project())==before&&owner.revision()==ticket.revision);
    CHECK(owner.replayProjectEdit(owner.editTicket(),false).applied()&&SerializeProject(owner.project())==original);
    ticket=owner.editTicket();CHECK(owner.editGameMaker(ticket,AddDocumentGmlBreakpoints{},"noop").status==DocumentEditStatus::Unchanged);
    CHECK(owner.revision()==ticket.revision&&owner.projectRedoCount()==1);
    CHECK(owner.replayProjectEdit(owner.editTicket(),true).applied());
    CHECK(owner.editGameMaker(owner.editTicket(),SetDocumentGmlBreakpointEnabled{0,owner.project().gmlBreakpoints[0],false},"disable").applied());
    CHECK(owner.editGameMaker(owner.editTicket(),AddDocumentGmlBreakpoints{{root}},"enable").applied()&&owner.project().gmlBreakpoints[0].enabled);
    auto global=watch(hash,"unresolved-global"), object=watch(hash,"money",0);
    CHECK(owner.editGameMaker(owner.editTicket(),AppendDocumentGmlWatch{global},"global").applied());
    CHECK(owner.editGameMaker(owner.editTicket(),AppendDocumentGmlWatch{object},"object-zero").applied());
    auto duplicate=global;duplicate.label="different display name";ticket=owner.editTicket();
    CHECK(owner.editGameMaker(ticket,AppendDocumentGmlWatch{duplicate},"dedup target").status==DocumentEditStatus::Unchanged&&owner.revision()==ticket.revision);
    for(int kind=0;kind<5;++kind){auto invalid=global;
        if(kind==0)invalid.target.owner={1,2,3,4,5};
        if(kind==1)invalid.target.scope=GmlVariableScope::SessionInstance;
        if(kind==2)invalid.target.variableName=std::string(kGmlMaxVariableNameBytes+1,'x');
        if(kind==3)invalid.label=std::string(kDocumentGmlWatchLabelBytes+1,'x');
        if(kind==4)invalid.target.instanceId=1;
        CHECK(!owner.editGameMaker(owner.editTicket(),AppendDocumentGmlWatch{invalid},"transient/limit").accepted());
    }
    // Existing duplicate watch rows and unresolved code/object bindings remain
    // exact ordered saved intent. Removal targets the displayed ordinal+value.
    ProjectState initial;initial.gmlWatches={global,object,global};initial.gmlWatches[2].label="duplicate third";
    std::puts("GML owner: duplicates and replay");
    initial.gmlBreakpoints={{{hash,777,0xfffffffc,0},false},{root,true}};
    load(owner,initial);before=SerializeProject(owner.project());
    const char* retained=owner.project().gmlWatches[0].label.data();
    auto command=RemoveDocumentGmlWatch{1,owner.project().gmlWatches[1]};
    auto prepared=owner.prepareGameMakerEdit(owner.editTicket(),command,"remove object");CHECK(prepared.ready());
    allocationFailure=0;result=owner.commitGameMakerEdit(std::move(prepared));CHECK(allocationFailure==0);allocationFailure=-1;
    CHECK(result.applied()&&owner.project().gmlWatches.size()==2&&owner.project().gmlWatches[0].label.data()==retained);
    CHECK(owner.project().gmlWatches[1].label=="duplicate third");
    prepared=owner.prepareGameMakerReplay(owner.editTicket(),false);CHECK(prepared.ready());
    allocationFailure=0;result=owner.commitGameMakerEdit(std::move(prepared));CHECK(allocationFailure==0);allocationFailure=-1;
    CHECK(result.applied()&&SerializeProject(owner.project())==before);
    CHECK(owner.editGameMaker(owner.editTicket(),SetDocumentGmlBreakpointEnabled{0,initial.gmlBreakpoints[0],true},"unbound intent").applied());
    CHECK(owner.replayProjectEdit(owner.editTicket(),false).applied()&&SerializeProject(owner.project())==before);
    auto wrong=command;wrong.expected.label="wrong duplicate";
    CHECK(!owner.editGameMaker(owner.editTicket(),wrong,"wrong row").accepted());
    // Every captured authority dimension must survive preparation unchanged.
    prepared=owner.prepareGameMakerEdit(owner.editTicket(),command,"stale revision");CHECK(owner.editAnalystMetadata(owner.editTicket(),SetDocumentNotes{"newer project",{}},"new revision").applied());before=SerializeProject(owner.project());
    allocationFailure=0;result=owner.commitGameMakerEdit(std::move(prepared));CHECK(allocationFailure==0);allocationFailure=-1;
    CHECK(!result.accepted()&&SerializeProject(owner.project())==before);
    ticket=owner.editTicket();auto foreign=ticket;foreign.document=DocumentId{8193};
    CHECK(!owner.prepareGameMakerEdit(foreign,command,"foreign document").ready());
    foreign=ticket;++foreign.imageRevision;CHECK(!owner.prepareGameMakerEdit(foreign,command,"foreign bytes").ready());
    foreign=ticket;++foreign.imageGeneration;CHECK(!owner.prepareGameMakerEdit(foreign,command,"foreign image").ready());
    prepared=owner.prepareGameMakerEdit(ticket,command,"replaced image");load(owner,initial);
    CHECK(!owner.commitGameMakerEdit(std::move(prepared)).accepted());
    // Fault every preparation and replay allocation; no row/history/revision
    // publication happens until an entirely prepared move-only commit.
    size_t failures=0,replayFailures=0;
    std::puts("GML owner: allocation sweeps");
    const DocumentGameMakerCommand ownedCommand=command;
    for(ptrdiff_t fault=0;fault<100;++fault){load(owner,initial);before=SerializeProject(owner.project());ticket=owner.editTicket();
        allocationFailure=fault;prepared=owner.prepareGameMakerEdit(ticket,ownedCommand,"fault");allocationFailure=-1;
        CHECK(SerializeProject(owner.project())==before&&owner.revision()==ticket.revision&&owner.projectUndoCount()==0);
        if(prepared.ready()){CHECK(owner.commitGameMakerEdit(std::move(prepared)).applied());break;}++failures;
    }
    CHECK(failures>5&&failures<100);before=SerializeProject(owner.project());ticket=owner.editTicket();
    for(ptrdiff_t fault=0;fault<100;++fault){allocationFailure=fault;prepared=owner.prepareGameMakerReplay(ticket,false);allocationFailure=-1;
        CHECK(SerializeProject(owner.project())==before&&owner.revision()==ticket.revision&&owner.projectUndoCount()==1);
        if(prepared.ready()){CHECK(owner.commitGameMakerEdit(std::move(prepared)).applied());break;}++replayFailures;
    }
    CHECK(replayFailures>3&&replayFailures<100);
    prepared=owner.prepareGameMakerReplay(owner.editTicket(),true);CHECK(prepared.ready());
    before=SerializeProject(owner.project());ticket=owner.editTicket();owner.clearProjectHistory();
    CHECK(owner.revision()==ticket.revision);
    allocationFailure=0;result=owner.commitGameMakerEdit(std::move(prepared));CHECK(allocationFailure==0);allocationFailure=-1;
    CHECK(!result.accepted()&&SerializeProject(owner.project())==before&&owner.projectUndoCount()==0&&owner.projectRedoCount()==0);
    ProjectState full;for(uint32_t i=0;i<kGmlMaxBreakpoints;++i)full.gmlBreakpoints.push_back({{hash,i+10,0},false});
    std::puts("GML owner: capacity limits");
    load(owner,full);ticket=owner.editTicket();result=owner.editGameMaker(ticket,AddDocumentGmlBreakpoints{{root}},"full");
    CHECK(result.status==DocumentEditStatus::Unchanged&&!result.error.empty()&&owner.revision()==ticket.revision);
    CHECK(!owner.editGameMaker(ticket,ToggleDocumentGmlBreakpoint{root},"full toggle").accepted());
    full.gmlBreakpoints.pop_back();load(owner,full);result=owner.editGameMaker(owner.editTicket(),AddDocumentGmlBreakpoints{{root,child}},"bounded prefix");
    CHECK(result.applied()&&!result.error.empty()&&owner.project().gmlBreakpoints.size()==4096&&owner.project().gmlBreakpoints.back().location==root);
    CHECK(owner.replayProjectEdit(owner.editTicket(),false).applied()&&owner.project().gmlBreakpoints.size()==4095);
    ProjectState watches;watches.gmlWatches.assign(kGmlMaxWatches,global);load(owner,watches);
    CHECK(!owner.editGameMaker(owner.editTicket(),AppendDocumentGmlWatch{object},"watch cap").accepted());
    // Checked persistence remains a document boundary, including retry. History
    // is metadata only: this Core owner has no Debugger dependency or dispatch.
    load(owner,{},DocumentInstallPersistence::DurableSnapshot);
    bool failSave=true;size_t saves=0;owner.setSaveCallback([&](const BinaryFile&,const ProjectState&,std::string& error){++saves;if(failSave){error="injected refusal";return false;}return true;});
    CHECK(owner.editGameMaker(owner.editTicket(),AppendDocumentGmlWatch{global},"dirty").applied());
    CHECK(!owner.flush()&&saves==1&&owner.project().gmlWatches.size()==1);failSave=false;CHECK(owner.flush()&&saves==2);
    std::printf("PASS saved GML intent: %zu preparation / %zu replay allocation refusals, exact ownership, duplicates, limits and checked save\n",failures,replayFailures);
}
