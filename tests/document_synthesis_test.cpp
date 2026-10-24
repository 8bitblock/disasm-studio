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
    const char* engineName() const override{return "synthesis-owner-test";}
    bool decodeOne(const uint8_t*,size_t,uint64_t,Instruction&) override{return false;}
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t) override{return {};}
};
static DocumentContext::DecoderFactory factory=[](const DecoderConfig&){return std::make_unique<Decoder>();};
static void load(DocumentContext& document,ProjectState project={},DocumentInstallPersistence persistence=DocumentInstallPersistence::Ephemeral) {
    BinaryFile image;assert(image.loadRaw("synthesis.bin",0));project.hash=image.contentHash();
    assert(document.replaceImage(std::move(image),std::move(project),Engine::Zydis,Arch::X64,persistence));
}
static AppendDocumentSynthesis request(DocumentContext& document,uint64_t address=0) {
    auto source=document.beginSynthesisRequest(ImageVA{address},ImageVA{address+8});assert(source);
    return {source,{address,8,std::string(128,'c'),7,11,false,std::string(129,'r')}};
}
int main(int argc,char** argv) {
    std::setvbuf(stdout,nullptr,_IONBF,0);
    assert(argc>0&&argv[0]&&*argv[0]);std::filesystem::current_path(std::filesystem::absolute(argv[0]).parent_path());
    {std::ofstream output("synthesis.bin",std::ios::binary);const std::string bytes(512,'\x90');output.write(bytes.data(),bytes.size());}
    DocumentContext document(DocumentId{16701},"synthesis",factory);
    ProjectState initial;initial.notes="unchanged notes";
    initial.syntheses={{200,8,std::string(200,'a'),1,3,false,"earlier sample evidence"},
                      {8,8,"second",2,2,true,"solver evidence"},
                      {200,8,"third",0,4,false,"distinct duplicate-address evidence"}};
    load(document,initial);const auto before=SerializeProject(document.project());
    ProjectState ordered;assert(DeserializeProject(before,ordered));
    assert(ordered.syntheses.size()==3&&ordered.syntheses[0].address==200&&ordered.syntheses[1].address==8&&
        ordered.syntheses[2].reasoning==initial.syntheses[2].reasoning&&SerializeProject(ordered)==before);
    auto command=request(document);const auto ticket=document.editTicket();
    const auto* unchanged=document.project().syntheses[0].pseudoC.data();
    auto prepared=document.prepareAnalystMetadata(ticket,command,"save synthesis");
    assert(prepared.ready()&&SerializeProject(document.project())==before);
    allocationFailure=0;auto result=document.commitAnalystMetadata(std::move(prepared));
    assert(allocationFailure==0);allocationFailure=-1;
    assert(result.applied()&&result.domains==DocumentSyntheses&&document.revision()==ticket.revision+1);
    assert(document.project().syntheses.size()==4&&document.project().syntheses[0].pseudoC.data()==unchanged);
    const auto& row=document.project().syntheses.back();
    assert(row.address==0&&row.samplesPassed==7&&row.samplesTotal==11&&!row.z3Equivalent&&row.reasoning==command.result.reasoning);
    // Duplicate acceptance remains an append; evidence/order is not deduplicated.
    assert(document.editAnalystMetadata(document.editTicket(),command,"duplicate").applied()&&document.project().syntheses.size()==5);
    assert(document.replayProjectEdit(document.editTicket(),false).applied()&&document.project().syntheses.size()==4);
    const auto redo=document.editTicket();
    assert(document.editAnalystMetadata(redo,AppendDocumentWatch{""},"no-op").status==DocumentEditStatus::Unchanged);
    assert(document.revision()==redo.revision&&document.projectRedoCount()==1);
    assert(document.replayProjectEdit(document.editTicket(),true).applied()&&document.project().syntheses.size()==5);
    assert(document.replayProjectEdit(document.editTicket(),false).applied());
    assert(document.replayProjectEdit(document.editTicket(),false).applied()&&SerializeProject(document.project())==before);
    // Unrelated metadata leaves the byte-only producer valid, but a prepared
    // edit still refuses any intervening project revision.
    assert(document.editAnalystMetadata(document.editTicket(),SetDocumentNotes{"other",{}},"notes").applied());
    assert(document.validSynthesisWitness(command.source));
    prepared=document.prepareAnalystMetadata(document.editTicket(),command,"stale");
    assert(prepared.ready());assert(document.editAnalystMetadata(document.editTicket(),SetDocumentNotes{"newer project",{}},"new revision").applied());const auto stale=SerializeProject(document.project());
    allocationFailure=0;result=document.commitAnalystMetadata(std::move(prepared));
    assert(allocationFailure==0);allocationFailure=-1;
    assert(!result.accepted()&&SerializeProject(document.project())==stale);
    assert(document.editAnalystMetadata(document.editTicket(),command,"current").applied());
    // Same-region newer request has a distinct ID even with unchanged counters.
    prepared=document.prepareAnalystMetadata(document.editTicket(),command,"old request");
    auto newer=request(document);assert(newer.source.requestId()!=command.source.requestId());
    assert(!document.commitAnalystMetadata(std::move(prepared)).accepted());
    assert(!document.editAnalystMetadata(document.editTicket(),command,"old result").accepted());
    command=newer;prepared=document.prepareAnalystMetadata(document.editTicket(),command,"old decoder");
    auto decoder=document.decoderConfig();decoder.features.armV8=!decoder.features.armV8;
    assert(document.setDecoderConfiguration(decoder));
    assert(!document.validSynthesisWitness(command.source)&&!document.commitAnalystMetadata(std::move(prepared)).accepted());
    command=request(document);prepared=document.prepareAnalystMetadata(document.editTicket(),command,"old bytes");
    const uint8_t byte=0xC3;assert(document.writeImage(0,&byte,1)==1);
    assert(!document.commitAnalystMetadata(std::move(prepared)).accepted());
    command=request(document);document.analysis().cancelPending();
    assert(!document.validSynthesisWitness(command.source));
    load(document,initial);assert(!document.validSynthesisWitness(command.source));
    DocumentContext other(DocumentId{16702},"other",factory);load(other,initial);
    command=request(document);assert(!other.editAnalystMetadata(other.editTicket(),command,"foreign").accepted());
    auto wrongRegion=command;++wrongRegion.result.address;
    assert(!document.editAnalystMetadata(document.editTicket(),wrongRegion,"wrong region").accepted());
    assert(!document.beginSynthesisRequest(ImageVA{0},ImageVA{0})&&!document.beginSynthesisRequest(ImageVA{508},ImageVA{516}));
    const DocumentAnalystMetadataCommand allocated=command;
    size_t faults=0;
    for(ptrdiff_t point=0;point<128;++point){
        allocationFailure=point;auto attempt=document.prepareAnalystMetadata(document.editTicket(),allocated,"prepare");
        const bool consumed=allocationFailure==-1;allocationFailure=-1;
        assert(SerializeProject(document.project())==before&&document.projectUndoCount()==0);
        if(attempt.ready()){assert(!consumed);break;}assert(consumed);++faults;
    }
    assert(faults>10&&faults<128);std::printf("Synthesis preparation: %zu allocation faults\n",faults);
    assert(document.editAnalystMetadata(document.editTicket(),allocated,"save").applied());
    const auto accepted=SerializeProject(document.project());const auto replay=document.editTicket();faults=0;
    for(ptrdiff_t point=0;point<128;++point){
        allocationFailure=point;result=document.replayProjectEdit(replay,false);
        const bool consumed=allocationFailure==-1;allocationFailure=-1;
        if(result.applied()){assert(!consumed);break;}
        assert(consumed&&SerializeProject(document.project())==accepted&&document.revision()==replay.revision);++faults;
    }
    assert(faults>1&&faults<128&&SerializeProject(document.project())==before);
    std::printf("Synthesis replay: %zu allocation faults\n",faults);
    auto tooLong=command;tooLong.result.pseudoC.assign((1u<<20)+1,'x');
    assert(!document.editAnalystMetadata(document.editTicket(),tooLong,"text bound").accepted());
    tooLong=command;tooLong.result.reasoning.assign((1u<<19)+1,'\n');
    assert(!document.editAnalystMetadata(document.editTicket(),tooLong,"escaped bound").accepted()&&document.projectRedoCount()==1);
    ProjectState full=initial;full.syntheses.resize(kDocumentSynthesisEntries);load(document,full);command=request(document);
    const auto fullBefore=SerializeProject(document.project());
    assert(!document.editAnalystMetadata(document.editTicket(),command,"row bound").accepted()&&SerializeProject(document.project())==fullBefore);
    load(document,initial);command=request(document);
    prepared=document.prepareAnalystMetadata(document.editTicket(),command,std::string(kDocumentHistoryBytes,'L'));
    assert(prepared.ready()&&prepared.preview().historyBarrier);
    allocationFailure=0;result=document.commitAnalystMetadata(std::move(prepared));assert(allocationFailure==0);allocationFailure=-1;
    assert(result.applied()&&document.projectUndoCount()==0);
    bool failSave=true;std::string saved;
    DocumentContext durable(DocumentId{16703},"durable",factory);load(durable,initial,DocumentInstallPersistence::RequiresInitialSave);
    durable.setSaveCallback([&](const BinaryFile&,const ProjectState& project,std::string& error){
        if(failSave){error="fixture storage failure";return false;}saved=SerializeProject(project);return true;});
    assert(durable.editAnalystMetadata(durable.editTicket(),request(durable),"save").applied());
    assert(!durable.flush()&&durable.dirty());
    failSave=false;assert(durable.flush()&&!durable.dirty());
    assert(DeserializeProject(saved,ordered)&&ordered.syntheses.size()==4&&SerializeProject(ordered)==saved);
    assert(durable.replayProjectEdit(durable.editTicket(),false).applied()&&durable.flush());
    assert(DeserializeProject(saved,ordered)&&ordered.syntheses.size()==3);
    assert(durable.replayProjectEdit(durable.editTicket(),true).applied()&&durable.flush());
    assert(DeserializeProject(saved,ordered)&&ordered.syntheses.size()==4);
    durable.setSaveCallback([](const BinaryFile&,const ProjectState&,std::string&){return true;});
    std::puts("document_synthesis_test: passed");
}
