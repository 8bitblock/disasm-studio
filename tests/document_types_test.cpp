#include "Core/DocumentContext.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <filesystem>
#include <new>
#undef assert
#define assert(value) do {if(!(value)){std::fprintf(stderr,"FAILED line %d: %s\n",__LINE__,#value);std::abort();}}while(false)
thread_local ptrdiff_t allocationFailure=-1;
void* operator new(size_t size){if(allocationFailure==0){allocationFailure=-1;throw std::bad_alloc{};}if(allocationFailure>0)--allocationFailure;if(void* value=std::malloc(size?size:1))return value;throw std::bad_alloc{};}
void operator delete(void* value)noexcept{std::free(value);}
void operator delete(void* value,size_t)noexcept{std::free(value);}
using namespace ds;
class Decoder final:public IDisassembler {
public:
    Engine engine()const override{return Engine::Zydis;}
    const char* engineName()const override{return "types-test";}
    bool decodeOne(const uint8_t*,size_t,uint64_t,Instruction&)override{return false;}
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t)override{return {};}
};
static DocumentContext::DecoderFactory factory=[](const DecoderConfig&){return std::make_unique<Decoder>();};
static ProjectState fixture(){
    ProjectState project;TypeDefinition scalar;scalar.id=1;scalar.name="integer";
    TypeDefinition array;array.id=2;array.name="Array";array.kind=TypeKind::Array;array.targetType=1;array.count=3;array.sizeBytes=12;
    TypeDefinition nested=array;nested.id=3;nested.name="Nested";nested.targetType=2;nested.count=2;nested.sizeBytes=24;
    project.typeRegistry.types={scalar,array,nested};project.typeRegistry.applications={{0,3,"global"}};return project;
}
static void load(DocumentContext& document,ProjectState project,DocumentInstallPersistence persistence=DocumentInstallPersistence::Ephemeral){
    BinaryFile image;assert(image.loadRaw("types.bin",0));project.hash=image.contentHash();
    assert(document.replaceImage(std::move(image),std::move(project),Engine::Zydis,Arch::X64,persistence));
}
int main(int argc,char** argv){
    assert(argc&&argv&&argv[0]);
    std::filesystem::current_path(std::filesystem::absolute(argv[0]).parent_path());
    std::setvbuf(stdout,nullptr,_IONBF,0);
    {std::ofstream out("types.bin",std::ios::binary);std::string bytes(131072,'\x90');out.write(bytes.data(),bytes.size());}
    auto initial=fixture();DocumentContext document(DocumentId{17711},"types",factory);load(document,initial);
    auto scalar=initial.typeRegistry.types[0];scalar.sizeBytes=8;
    const DocumentTypesCommand command=UpsertDocumentTypeDefinition{scalar};
    const auto before=SerializeProject(document.project());const auto ticket=document.editTicket();
    const auto epoch=document.analysis().epoch();
    auto prepared=document.prepareTypesEdit(ticket,command,"edit scalar");assert(prepared.ready());
    assert(SerializeProject(document.project())==before);
    allocationFailure=0;auto result=document.commitTypesEdit(std::move(prepared));assert(allocationFailure==0);allocationFailure=-1;
    assert(result.applied()&&document.revision()==ticket.revision+1&&document.analysis().epoch()==epoch);
    assert(FindType(document.project().typeRegistry,2)->sizeBytes==24&&FindType(document.project().typeRegistry,3)->sizeBytes==48);
    assert(document.nextProjectEdit(false)->typeChanges.size()==3);
    assert(document.replayProjectEdit(document.editTicket(),false).applied()&&SerializeProject(document.project())==before);
    const auto redo=document.projectRedoCount();const auto noOp=document.editTicket();
    assert(document.editTypes(noOp,UpsertDocumentTypeDefinition{initial.typeRegistry.types[0]},"same").status==DocumentEditStatus::Unchanged);
    assert(document.revision()==noOp.revision&&document.projectRedoCount()==redo);
    auto invalid=scalar;invalid.sizeBytes=3;
    assert(!document.editTypes(noOp,UpsertDocumentTypeDefinition{invalid},"invalid").accepted());
    assert(!document.editTypes(noOp,ApplyDocumentType{ImageVA{4},1,"overlap"},"overlap").accepted());
    assert(!document.editTypes(noOp,ApplyDocumentType{ImageVA{131071},1,"past_end"},"extent").accepted());
    assert(document.revision()==noOp.revision&&document.projectRedoCount()==redo);
    assert(document.editTypes(noOp,ApplyDocumentType{ImageVA{80},1,"second"},"apply").applied());
    const auto remove=document.project().typeRegistry.applications[0];
    assert(document.editTypes(document.editTicket(),RemoveDocumentTypeApplication{remove},"remove").applied());
    assert(document.replayProjectEdit(document.editTicket(),false).applied());
    assert(document.project().typeRegistry.applications[0]==remove&&document.project().typeRegistry.applications[1].address==80);
    auto wrong=remove;wrong.name="stale";
    assert(!document.editTypes(document.editTicket(),RemoveDocumentTypeApplication{wrong},"stale row").accepted());
    load(document,initial);size_t faults=0;
    for(ptrdiff_t at=0;at<512;++at){
        allocationFailure=at;auto attempt=document.prepareTypesEdit(document.editTicket(),command,"edit scalar");
        const bool consumed=allocationFailure==-1;allocationFailure=-1;
        assert(SerializeProject(document.project())==before&&document.projectUndoCount()==0&&document.revision()==0);
        if(attempt.ready()){assert(!consumed);break;}assert(consumed);++faults;
    }
    assert(faults>20&&faults<512);std::printf("Types preparation: %zu allocation faults\n",faults);
    assert(document.editTypes(document.editTicket(),command,"edit scalar").applied());
    const auto changed=SerializeProject(document.project());const auto replayTicket=document.editTicket();faults=0;
    for(ptrdiff_t at=0;at<512;++at){
        allocationFailure=at;auto attempt=document.prepareTypesReplay(replayTicket,false);
        const bool consumed=allocationFailure==-1;allocationFailure=-1;
        assert(SerializeProject(document.project())==changed&&document.revision()==replayTicket.revision);
        if(attempt.ready()){
            assert(!consumed);allocationFailure=0;result=document.commitTypesEdit(std::move(attempt));assert(allocationFailure==0);allocationFailure=-1;break;
        }assert(consumed);++faults;
    }
    assert(faults>10&&faults<512&&SerializeProject(document.project())==before);std::printf("Types replay: %zu allocation faults\n",faults);
    prepared=document.prepareTypesEdit(document.editTicket(),command,"stale");
    assert(document.editAnnotations(document.editTicket(),SetDocumentComment{ImageVA{0},"external"},"external").applied());
    allocationFailure=0;result=document.commitTypesEdit(std::move(prepared));assert(allocationFailure==0);allocationFailure=-1;assert(!result.accepted());
    prepared=document.prepareTypesEdit(document.editTicket(),command,"stale bytes");const uint8_t ret=0xc3;
    assert(document.writeImage(0,&ret,1)==1&&!document.commitTypesEdit(std::move(prepared)).accepted());
    load(document,initial);
    assert(document.editTypes(document.editTicket(),AddDocumentScalarTypes{},"presets").applied());
    assert(document.project().typeRegistry.types.size()==13);
    const auto presetRevision=document.revision();assert(document.editTypes(document.editTicket(),AddDocumentScalarTypes{},"presets").status==DocumentEditStatus::Unchanged);
    assert(document.revision()==presetRevision&&document.replayProjectEdit(document.editTicket(),false).applied());
    assert(document.project().typeRegistry==initial.typeRegistry);
    // All merged metadata families share the same checked transaction/history.
    auto metadata = initial.typeRegistry;
    TypeDefinition pointer; pointer.id=4; pointer.name="IntegerPtr";
    pointer.kind=TypeKind::Pointer; pointer.sizeBytes=8; pointer.targetType=1;
    TypeDefinition signature; signature.id=5; signature.name="ReadInteger";
    signature.kind=TypeKind::Function; signature.sizeBytes=0; signature.returnType=1;
    signature.callingConvention="win64"; signature.parameters={{11,"value",4,0}};
    metadata.types.push_back(pointer); metadata.types.push_back(signature);
    metadata.bindings={{1,0,TypeBindingKind::Argument,"1",4,"input",0,false}};
    metadata.functions={{0,5}};
    metadata.variables={{0,TypeVariableKind::EntryRegister,"edx",0,1,"count"}};
    assert(document.editTypes(document.editTicket(),ReplaceDocumentTypeMetadata{metadata},"metadata").applied());
    auto renamed=pointer; renamed.name="RenamedIntegerPtr";
    assert(document.editTypes(document.editTicket(),UpsertDocumentTypeDefinition{renamed},"rename").applied());
    assert(document.project().typeRegistry.bindings==metadata.bindings &&
           document.project().typeRegistry.functions==metadata.functions &&
           document.project().typeRegistry.variables==metadata.variables);
    assert(document.replayProjectEdit(document.editTicket(),false).applied()&&document.project().typeRegistry==metadata);
    assert(document.replayProjectEdit(document.editTicket(),false).applied()&&document.project().typeRegistry==initial.typeRegistry);
    metadata.bindings[0].functionVA=131072;
    assert(!document.editTypes(document.editTicket(),ReplaceDocumentTypeMetadata{metadata},"outside FILE").accepted());
    prepared=document.prepareTypesEdit(document.editTicket(),command,std::string(kDocumentHistoryBytes,'L'));
    assert(prepared.ready()&&prepared.preview().historyBarrier);allocationFailure=0;result=document.commitTypesEdit(std::move(prepared));
    assert(allocationFailure==0);allocationFailure=-1;assert(result.applied()&&document.projectUndoCount()==0);
    // Durable save publishes once after the store; neither failure nor public
    // reentrant callbacks may modify the live registry, revision or history.
    DocumentContext durable(DocumentId{17712},"durable",factory);durable.setSaveCallback([](const auto&,const auto&,std::string&){return true;});
    auto durableInitial=initial;
    durableInitial.comments.emplace(0,std::string(200,'C'));durableInitial.names.emplace(1,std::string(200,'N'));
    durableInitial.notes.assign(200,'T');durableInitial.watches={std::string(200,'W')};
    load(durable,durableInitial,DocumentInstallPersistence::DurableSnapshot);durable.setTypeDraftPending(true);
    const auto* commentNode=&*durable.project().comments.begin();
    const auto* commentText=durable.project().comments.begin()->second.data();
    const auto* nameNode=&*durable.project().names.begin();
    const auto* notesText=durable.project().notes.data();
    const auto* watchRows=durable.project().watches.data();
    const auto* watchText=durable.project().watches[0].data();
    const auto untouchedStorage=[&] {
        assert(&*durable.project().comments.begin()==commentNode&&durable.project().comments.begin()->second.data()==commentText);
        assert(&*durable.project().names.begin()==nameNode&&durable.project().notes.data()==notesText);
        assert(durable.project().watches.data()==watchRows&&durable.project().watches[0].data()==watchText);
    };
    const auto durableBefore=SerializeProject(durable.project());const auto durableRevision=durable.revision();
    durable.setSaveCallback([](const auto&,const auto&,std::string& error){error="store failed";return false;});
    result=durable.editTypes(durable.editTicket(),command,"durable",true);
    assert(!result.accepted()&&result.error=="store failed"&&SerializeProject(durable.project())==durableBefore);
    assert(durable.revision()==durableRevision&&durable.projectUndoCount()==0&&durable.typeDraftPending());
    durable.setSaveCallback([](const auto&,const auto&,std::string& error){error.clear();return false;});
    result=durable.editTypes(durable.editTicket(),command,"empty diagnostic",true);
    assert(!result.accepted()&&!result.error.empty()&&SerializeProject(durable.project())==durableBefore);
    durable.setSaveCallback([](const auto&,const auto&,std::string&)->bool{throw std::runtime_error("store exception");});
    result=durable.editTypes(durable.editTicket(),command,"throwing store",true);
    assert(!result.accepted()&&result.error=="store exception"&&durable.typeDraftPending());
    faults=0;
    for(ptrdiff_t at=0;at<512;++at){
        allocationFailure=at;auto attempt=durable.prepareTypesEdit(durable.editTicket(),command,"durable",true);
        const bool consumed=allocationFailure==-1;allocationFailure=-1;
        assert(SerializeProject(durable.project())==durableBefore&&durable.revision()==durableRevision&&durable.projectUndoCount()==0&&durable.typeDraftPending());
        if(attempt.ready()){assert(!consumed);break;}assert(consumed);++faults;
    }
    assert(faults>90&&faults<512);std::printf("Types durable preparation: %zu allocation faults\n",faults);
    bool callback=false;size_t refused=0;
    durable.setSaveCallback([&](const auto&,const ProjectState& snapshot,std::string&){
        callback=true;assert(FindType(snapshot.typeRegistry,1)->sizeBytes==8);
        const auto revision=durable.revision();const auto undo=durable.projectUndoCount();
        assert(!durable.editTypes(durable.editTicket(),command,"nested").accepted());
        assert(!durable.editAnnotations(durable.editTicket(),SetDocumentComment{ImageVA{0},"bad"},"nested").accepted());
        assert(!durable.setDecoderConfiguration(Engine::Zydis,Arch::X64)&&durable.writeImage(0,&ret,1)==0);
        durable.clearProjectHistory();
        std::string error;assert(!durable.flush(&error)&&!durable.clearImage(&error)&&!durable.close(&error));
        auto rejects=[&](auto operation){try{operation();}catch(const std::logic_error&){++refused;}};
        rejects([&]{durable.setTitle("reentrant title");});rejects([&]{durable.setDebugImageIdentity({});});
        rejects([&]{durable.setTypeDraftPending(false);});rejects([&]{durable.setSaveCallback({});});
        assert(durable.revision()==revision&&durable.projectUndoCount()==undo&&SerializeProject(durable.project())==durableBefore);
        allocationFailure=0;return true;
    });
    prepared=durable.prepareTypesEdit(durable.editTicket(),command,"durable",true);assert(prepared.ready());
    result=durable.commitTypesEdit(std::move(prepared));assert(allocationFailure==0);allocationFailure=-1;
    untouchedStorage();
    assert(callback&&refused==4&&result.applied()&&durable.revision()==durableRevision+1&&!durable.dirty());
    assert(durable.projectUndoCount()==1&&FindType(durable.project().typeRegistry,1)->sizeBytes==8&&durable.typeDraftPending());
    durable.setTypeDraftPending(false);durable.setSaveCallback([](const auto&,const auto&,std::string&){return true;});
    assert(durable.replayProjectEdit(durable.editTicket(),false).applied()&&durable.project().typeRegistry==initial.typeRegistry);
    ProjectState roundtrip;assert(DeserializeProject(SerializeProject(durable.project()),roundtrip)&&roundtrip.typeRegistry==initial.typeRegistry);
    const auto durableRedo=durable.projectRedoCount();const auto noOpRevision=durable.revision();
    assert(durable.editTypes(durable.editTicket(),UpsertDocumentTypeDefinition{initial.typeRegistry.types[0]},"save unchanged",true).status==DocumentEditStatus::Unchanged);
    assert(durable.projectRedoCount()==durableRedo&&durable.revision()==noOpRevision&&!durable.dirty());
    untouchedStorage();
    // Saved intent outside current backing stays removable and replayable;
    // defining a changed layout still checks every applied extent.
    auto unbacked=initial;unbacked.typeRegistry.applications[0].address=UINT64_MAX-23;
    load(document,unbacked);
    assert(document.editTypes(document.editTicket(),AddDocumentScalarTypes{},"presets with saved intent").applied());
    const auto outside=document.project().typeRegistry.applications[0];
    assert(document.editTypes(document.editTicket(),RemoveDocumentTypeApplication{outside},"remove saved intent").applied());
    assert(document.replayProjectEdit(document.editTicket(),false).applied()&&document.project().typeRegistry.applications[0]==outside);
    assert(!document.editTypes(document.editTicket(),command,"definition checks backing").accepted());
    auto exhausted=initial;exhausted.typeRegistry.types[0].id=UINT64_MAX;exhausted.typeRegistry.types[1].targetType=UINT64_MAX;
    load(document,exhausted);const auto exhaustedBefore=SerializeProject(document.project());
    assert(!document.editTypes(document.editTicket(),AddDocumentScalarTypes{},"exhausted").accepted());
    assert(SerializeProject(document.project())==exhaustedBefore&&document.projectUndoCount()==0);
    auto oversized=scalar;oversized.fields.resize(kMaxTypeMembers+1);
    assert(!document.editTypes(document.editTicket(),UpsertDocumentTypeDefinition{oversized},"oversized").accepted());
    assert(!document.editTypes(document.editTicket(),command,"ephemeral",true).accepted());
    // A prepared undo cannot publish after its transient history was cleared.
    load(document,initial);
    assert(document.editTypes(document.editTicket(),AddDocumentScalarTypes{},"presets").applied());
    auto retiredReplay=document.prepareTypesReplay(document.editTicket(),false);
    assert(retiredReplay.ready());
    const auto beforeRetirement=SerializeProject(document.project());
    const auto retirementRevision=document.revision();
    document.clearProjectHistory();
    allocationFailure=0;auto retiredResult=document.commitTypesEdit(std::move(retiredReplay));
    assert(allocationFailure==0);allocationFailure=-1;
    assert(!retiredResult.accepted()&&document.revision()==retirementRevision);
    assert(SerializeProject(document.project())==beforeRetirement&&document.projectUndoCount()==0&&document.projectRedoCount()==0);
    std::puts("document_types_test: passed");
}
