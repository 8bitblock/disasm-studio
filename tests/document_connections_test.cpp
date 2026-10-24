#include "Core/DocumentContext.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <new>

#undef assert
#define assert(value) do { if (!(value)) { std::fprintf(stderr,"FAILED line %d: %s\n",__LINE__,#value); std::abort(); } } while(false)
thread_local ptrdiff_t allocationFailure=-1;
void* operator new(size_t size) {
    if(allocationFailure==0){allocationFailure=-1;throw std::bad_alloc{};}
    if(allocationFailure>0)--allocationFailure;
    if(void* value=std::malloc(size?size:1))return value;
    throw std::bad_alloc{};
}
void operator delete(void* value) noexcept {std::free(value);}
void operator delete(void* value,size_t) noexcept {std::free(value);}
using namespace ds;
class Decoder final:public IDisassembler {
public:
    Engine engine() const override{return Engine::Zydis;}
    const char* engineName() const override{return "connections-owner-test";}
    bool decodeOne(const uint8_t*,size_t,uint64_t,Instruction&) override{return false;}
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t) override{return {};}
};
static DocumentContext::DecoderFactory factory=[](const DecoderConfig&){return std::make_unique<Decoder>();};
static void load(DocumentContext& document,ProjectState project={},DocumentInstallPersistence persistence=DocumentInstallPersistence::Ephemeral) {
    BinaryFile image;assert(image.loadRaw("connections.bin",0));project.hash=image.contentHash();
    assert(document.replaceImage(std::move(image),std::move(project),Engine::Zydis,Arch::X64,persistence));
}
static ConnectionEnvelope row(std::string method="event") {
    return {"event","tool","project","artifact","0x0",std::move(method),"{\"retained\":\""+std::string(96,'x')+"\"}","fixture time"};
}
static DocumentConnectionsCommand append{AppendDocumentConnection{row("duplicate")}};
int main(int argc,char** argv) {
    std::setvbuf(stdout,nullptr,_IONBF,0);
    assert(argc>0&&argv[0]&&*argv[0]);std::filesystem::current_path(std::filesystem::absolute(argv[0]).parent_path());
    {std::ofstream output("connections.bin",std::ios::binary);const std::string bytes(128,'\x90');output.write(bytes.data(),bytes.size());}
    DocumentContext document(DocumentId{17801},"connections",factory);
    ProjectState initial;initial.notes="other metadata";initial.connectionEvents={row("late"),row("early"),row("late")};
    initial.connection={true,true,true,"inert token"};load(document,initial);
    const auto before=SerializeProject(document.project());ProjectState roundtrip;
    assert(DeserializeProject(before,roundtrip)&&SerializeProject(roundtrip)==before);
    auto draft=document.beginConnectionsDraft();const auto ticket=document.editTicket();
    const auto* retained=document.project().connectionEvents[1].payloadJson.data();
    auto prepared=document.prepareConnectionsEdit(draft,append,"append");
    assert(prepared.ready()&&SerializeProject(document.project())==before);
    allocationFailure=0;auto result=document.commitConnectionsEdit(std::move(prepared));assert(allocationFailure==0);allocationFailure=-1;
    assert(result.applied()&&result.domains==DocumentConnections&&document.revision()==ticket.revision+1);
    assert(document.project().connectionEvents.size()==4&&document.project().connectionEvents[1].payloadJson.data()==retained);
    assert(document.project().connection.enabled&&document.project().connection.accessToken=="inert token");
    assert(!document.validConnectionsDraft(draft)&&!document.retryConnectionsDraft(draft));
    assert(document.editConnections(document.beginConnectionsDraft(),append,"duplicate").applied());
    assert(document.replayProjectEdit(document.editTicket(),false).applied()&&document.project().connectionEvents.size()==4);
    assert(document.replayProjectEdit(document.editTicket(),true).applied()&&document.project().connectionEvents.size()==5);
    assert(document.editConnections(document.beginConnectionsDraft(),ClearDocumentConnections{},"clear").applied());
    assert(document.project().connectionEvents.empty());
    assert(document.replayProjectEdit(document.editTicket(),false).applied()&&document.project().connectionEvents.size()==5);
    assert(document.replayProjectEdit(document.editTicket(),true).applied());
    assert(document.replayProjectEdit(document.editTicket(),false).applied());
    load(document);assert(document.editConnections(document.beginConnectionsDraft(),append,"append").applied());
    assert(document.replayProjectEdit(document.editTicket(),false).applied());
    const auto noOpRevision=document.revision(),noOpGeneration=document.connectionGeneration();
    assert(document.editConnections(document.beginConnectionsDraft(),ClearDocumentConnections{},"empty").status==DocumentEditStatus::Unchanged);
    assert(document.projectRedoCount()==1&&document.revision()==noOpRevision&&document.connectionGeneration()==noOpGeneration);

    // Project retry is explicit and only allowed when the same image/timeline survives.
    load(document,initial);draft=document.beginConnectionsDraft();
    prepared=document.prepareConnectionsEdit(draft,append,"append");
    assert(document.editAnalystMetadata(document.editTicket(),SetDocumentNotes{"other",{}},"notes").applied());
    assert(!document.validConnectionsDraft(draft)&&!document.commitConnectionsEdit(std::move(prepared)).accepted());
    auto retry=document.retryConnectionsDraft(draft);assert(retry&&document.validConnectionsDraft(retry));
    assert(document.editConnections(retry,append,"retry").applied()&&!document.retryConnectionsDraft(draft));
    draft=document.beginConnectionsDraft();uint8_t changed=0xCC;assert(document.writeImage(0,&changed,1)==1);
    assert(!document.retryConnectionsDraft(draft));load(document,initial);assert(!document.retryConnectionsDraft(draft));
    DocumentContext other(DocumentId{17802},"same counters",factory);load(other,initial);
    assert(!other.editConnections(document.beginConnectionsDraft(),append,"foreign").accepted());

    // Loaded schema compatibility is independent from prospective append retention.
    ProjectState large=initial;large.connectionEvents.clear();
    for(size_t i=0;i<8192;++i)large.connectionEvents.push_back(row(std::to_string(i)));
    load(document,large);const auto largeBefore=SerializeProject(document.project());
    assert(DeserializeProject(largeBefore,roundtrip)&&roundtrip.connectionEvents.size()==8192);
    assert(document.editConnections(document.beginConnectionsDraft(),append,"retain newest").applied());
    assert(document.project().connectionEvents.size()==512&&document.project().connectionEvents.front().method=="7681");
    prepared=document.prepareConnectionsReplay(document.editTicket(),false);assert(prepared.ready());
    allocationFailure=0;result=document.commitConnectionsEdit(std::move(prepared));assert(allocationFailure==0);allocationFailure=-1;
    assert(result.applied()&&SerializeProject(document.project())==largeBefore);
    assert(document.replayProjectEdit(document.editTicket(),true).applied()&&document.project().connectionEvents.size()==512);
    // Retiring shared history after replay preparation cannot splice an empty list.
    prepared=document.prepareConnectionsReplay(document.editTicket(),false);assert(prepared.ready());
    document.clearProjectHistory();const auto kept=SerializeProject(document.project());
    allocationFailure=0;result=document.commitConnectionsEdit(std::move(prepared));assert(allocationFailure==0);allocationFailure=-1;
    assert(!result.accepted()&&SerializeProject(document.project())==kept);

    // Preparation and replay failures preserve all authoritative state.
    load(document,initial);const auto faultBefore=SerializeProject(document.project());const auto faultRevision=document.revision();
    draft=document.beginConnectionsDraft();size_t faults=0;
    for(ptrdiff_t point=0;point<256;++point) {
        allocationFailure=point;prepared=document.prepareConnectionsEdit(draft,append,"append");allocationFailure=-1;
        if(prepared.ready())break;
        ++faults;assert(SerializeProject(document.project())==faultBefore&&document.revision()==faultRevision&&document.projectUndoCount()==0);
    }
    assert(faults>10&&faults<256);std::printf("Connections preparation: %zu allocation faults\n",faults);
    assert(document.commitConnectionsEdit(std::move(prepared)).applied());
    assert(document.editConnections(document.beginConnectionsDraft(),ClearDocumentConnections{},"clear").applied());
    const auto replayRevision=document.revision();faults=0;
    for(ptrdiff_t point=0;point<256;++point) {
        allocationFailure=point;prepared=document.prepareConnectionsReplay(document.editTicket(),false);allocationFailure=-1;
        if(prepared.ready())break;
        ++faults;assert(document.project().connectionEvents.empty()&&document.revision()==replayRevision&&document.projectUndoCount()==2);
    }
    assert(faults>3&&faults<256);std::printf("Connections replay: %zu allocation faults\n",faults);
    assert(document.commitConnectionsEdit(std::move(prepared)).applied()&&document.project().connectionEvents.size()==4);

    // Malformed, escaped-token, nested-depth and aggregate-node refusals.
    load(document,initial);const auto boundedBefore=SerializeProject(document.project());
    auto invalid=row();invalid.payloadJson="[]";
    assert(!document.editConnections(document.beginConnectionsDraft(),AppendDocumentConnection{invalid},"invalid").accepted());
    invalid=row();invalid.address="0x10000000000000000";
    assert(!document.editConnections(document.beginConnectionsDraft(),AppendDocumentConnection{invalid},"address").accepted());
    invalid=row();invalid.payloadJson="{\"v\":\""+std::string(kProjectJsonStringTokenBytes+1,'x')+"\"}";
    assert(!document.editConnections(document.beginConnectionsDraft(),AppendDocumentConnection{invalid},"token").accepted());
    invalid=row();invalid.payloadJson="{\"v\":\"";for(size_t i=0;i<kProjectJsonStringTokenBytes/2+1;++i)invalid.payloadJson+="\\t";invalid.payloadJson+="\"}";
    assert(!document.editConnections(document.beginConnectionsDraft(),AppendDocumentConnection{invalid},"escaped").accepted());
    invalid=row();invalid.payloadJson="{}";for(int i=0;i<198;++i)invalid.payloadJson="{\"v\":"+invalid.payloadJson+"}";
    assert(!document.editConnections(document.beginConnectionsDraft(),AppendDocumentConnection{invalid},"depth").accepted());
    assert(SerializeProject(document.project())==boundedBefore);
    auto crowded=row();crowded.payloadJson="{\"v\":[0";for(int i=1;i<2000;++i)crowded.payloadJson+=",0";crowded.payloadJson+="]}";
    ProjectState nodeBound;nodeBound.connectionEvents.assign(497,crowded);load(document,nodeBound);
    assert(!document.editConnections(document.beginConnectionsDraft(),AppendDocumentConnection{crowded},"nodes").accepted());
    assert(document.project().connectionEvents.size()==497&&document.projectUndoCount()==0);

    // Large clear avoids copying unusable history; exact publication stays no-alloc.
    ProjectState heavy;auto huge=row();huge.payloadJson="{\"v\":\""+std::string(900000,'x')+"\"}";
    heavy.connectionEvents.assign(10,huge);load(document,heavy);
    prepared=document.prepareConnectionsEdit(document.beginConnectionsDraft(),ClearDocumentConnections{},"large clear");
    assert(prepared.ready()&&prepared.preview().historyBarrier);
    allocationFailure=0;result=document.commitConnectionsEdit(std::move(prepared));assert(allocationFailure==0);allocationFailure=-1;
    assert(result.applied()&&document.project().connectionEvents.empty()&&document.projectUndoCount()==0);
    load(document,initial);
    prepared=document.prepareConnectionsEdit(document.beginConnectionsDraft(),append,std::string(kDocumentHistoryBytes,'L'));
    assert(prepared.ready()&&prepared.preview().historyBarrier&&document.commitConnectionsEdit(std::move(prepared)).applied());

    bool failSave=true;std::string saved;
    DocumentContext durable(DocumentId{17803},"durable",factory);load(durable,initial,DocumentInstallPersistence::RequiresInitialSave);
    durable.setSaveCallback([&](const BinaryFile&,const ProjectState& project,std::string& error){
        if(failSave){error="fixture storage failure";return false;}saved=SerializeProject(project);return true;});
    assert(durable.editConnections(durable.beginConnectionsDraft(),append,"save").applied());
    assert(!durable.flush()&&durable.dirty());failSave=false;assert(durable.flush()&&!durable.dirty());
    assert(DeserializeProject(saved,roundtrip)&&roundtrip.connectionEvents.size()==4&&roundtrip.connectionEvents[0].method=="late");
    assert(durable.replayProjectEdit(durable.editTicket(),false).applied()&&durable.flush());
    assert(DeserializeProject(saved,roundtrip)&&roundtrip.connectionEvents.size()==3);
    assert(durable.replayProjectEdit(durable.editTicket(),true).applied()&&durable.flush());
    assert(DeserializeProject(saved,roundtrip)&&roundtrip.connectionEvents.size()==4);
    durable.setSaveCallback([](const BinaryFile&,const ProjectState&,std::string&){return true;});
    std::puts("document_connections_test: passed");
}
