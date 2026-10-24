#include "Core/DocumentContext.h"
#include "Core/ListingPage.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <new>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

#undef assert
#define assert(value) do {if(!(value)){std::fprintf(stderr,"FAILED line %d: %s\n",__LINE__,#value);std::abort();}}while(false)
thread_local ptrdiff_t allocationFailure=-1;
thread_local bool persistentFailure=false;
thread_local size_t allocationRefusals=0;
void* operator new(size_t size) {
    if(allocationFailure==0){++allocationRefusals;if(!persistentFailure)allocationFailure=-1;throw std::bad_alloc{};}
    if(allocationFailure>0)--allocationFailure;
    if(void* p=std::malloc(size?size:1))return p;
    throw std::bad_alloc{};
}
void operator delete(void* p)noexcept{std::free(p);}
void operator delete(void* p,size_t)noexcept{std::free(p);}
using namespace ds;
class Decoder final:public IDisassembler {
public:
    Engine engine()const override{return Engine::Zydis;}
    const char* engineName()const override{return "save-snapshot-test";}
    bool decodeOne(const uint8_t*,size_t,uint64_t,Instruction&)override{return false;}
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t)override{return {};}
};
static auto factory=[](const DecoderConfig&){return std::make_unique<Decoder>();};
static void load(DocumentContext& document) {
    BinaryFile image;assert(image.loadRaw("save.bin",0));
    std::vector<AnalysisLandmark> landmarks;
    for(uint64_t i=0;i<12;++i)landmarks.push_back({i,std::string(100,'L'),std::string(150,'E')});
    assert(image.setAnalysisLandmarks(std::move(landmarks)));
    ProjectState project;project.hash=image.contentHash();project.notes="original";
    project.rawLandmarks={{999,"stale mapping","must remain until accepted sync save"}};
    project.comments.emplace(0,std::string(200,'C'));project.names.emplace(1,std::string(200,'N'));
    project.watches={std::string(200,'W')};
    assert(document.replaceImage(std::move(image),std::move(project),Engine::Zydis,Arch::X64,DocumentInstallPersistence::DurableSnapshot));
}
static void note(DocumentContext& document,const char* value) {
    assert(document.editAnalystMetadata(document.editTicket(),SetDocumentNotes{value,{ }},"notes").applied());
}
struct TeardownState {
    std::atomic<unsigned> decoders{0}, destroyed{0}, activeDecodes{0}, verifiedBytes{0};
    std::mutex mutex;
    std::condition_variable changed;
    bool block=false, entered=false, release=false, destroying=false, done=false;
};
class TeardownDecoder final:public IDisassembler {
    std::shared_ptr<TeardownState> state_;
public:
    explicit TeardownDecoder(std::shared_ptr<TeardownState> state):state_(std::move(state)){++state_->decoders;}
    ~TeardownDecoder(){assert(state_->activeDecodes==0);--state_->decoders;++state_->destroyed;}
    Engine engine()const override{return Engine::Zydis;}
    const char* engineName()const override{return "terminal-teardown-test";}
    bool decodeOne(const uint8_t* data,size_t size,uint64_t,Instruction&)override {
        ++state_->activeDecodes;
        {
            std::unique_lock lock(state_->mutex);
            if(state_->block){state_->entered=true;state_->changed.notify_all();state_->changed.wait(lock,[&]{return state_->release;});}
        }
        assert(data&&size&&data[0]==0x90);++state_->verifiedBytes;--state_->activeDecodes;
        return false;
    }
    std::vector<Instruction> disassemble(const uint8_t* data,size_t size,uint64_t va,size_t)override {
        Instruction instruction;(void)decodeOne(data,size,va,instruction);return {};
    }
};
static void terminalTeardown() {
    auto state=std::make_shared<TeardownState>();
    auto makeDecoder=[state](const DecoderConfig&){return std::make_unique<TeardownDecoder>(state);};
    auto makeDocument=[&](uint64_t id){auto value=std::make_unique<DocumentContext>(DocumentId{id},"terminal owner",makeDecoder);load(*value);return value;};
    // A fully populated clean owner must tear down without constructing fresh
    // unordered-map/list sentinels, even while every allocation keeps failing.
    std::puts("Terminal teardown: populated standalone under persistent refusal");
    {
        auto value=makeDocument(5200);assert(state->decoders==1);
        const auto refusals=allocationRefusals;persistentFailure=true;allocationFailure=0;
        value.reset();
        assert(allocationFailure==0&&allocationRefusals==refusals);
        allocationFailure=-1;persistentFailure=false;assert(state->decoders==0);
    }
    {
        size_t calls=0;auto value=makeDocument(5201);note(*value,"dirty refused snapshot");
        value->setSaveCallback([&](const auto&,const auto&,std::string&){++calls;return true;});
        const auto refusals=allocationRefusals;persistentFailure=true;allocationFailure=0;
        value.reset();allocationFailure=-1;persistentFailure=false;
        assert(calls==0&&allocationRefusals>refusals&&state->decoders==0);
    }
    std::puts("Terminal teardown: populated manager under persistent refusal");
    {
        auto manager=std::make_unique<DocumentManager>(makeDecoder);
        for(unsigned i=0;i<3;++i){auto id=manager->create("populated child");assert(id);load(*manager->find(*id));}
        assert(state->decoders==3);const auto refusals=allocationRefusals;
        persistentFailure=true;allocationFailure=0;manager.reset();
        assert(allocationFailure==0&&allocationRefusals==refusals);
        allocationFailure=-1;persistentFailure=false;assert(state->decoders==0);
    }
    {
        size_t calls=0;auto value=makeDocument(5202);note(*value,"successful final save");
        value->setSaveCallback([&](const BinaryFile& image,const ProjectState& saved,std::string&){
            ++calls;assert(image.loaded()&&saved.notes=="successful final save"&&state->decoders==1);return true;
        });
        value.reset();assert(calls==1&&state->decoders==0);
    }
    {
        size_t calls=0;auto value=makeDocument(5203);note(*value,"throwing final save");
        value->setSaveCallback([&](const auto&,const auto&,std::string&)->bool{
            ++calls;persistentFailure=true;allocationFailure=0;throw std::bad_alloc{};
        });
        value.reset();allocationFailure=-1;persistentFailure=false;
        assert(calls==1&&state->decoders==0);
    }
    // One rejected or throwing child's final save cannot skip later children.
    // The manager-owned callback remains alive throughout child destruction.
    {
        unsigned calls[3]{};auto token=std::make_shared<unsigned>(7);std::weak_ptr<unsigned> weak=token;
        auto manager=std::make_unique<DocumentManager>(makeDecoder,
            [token,&calls](const BinaryFile&,const ProjectState& saved,std::string&)->bool{
                assert(*token==7);const auto index=static_cast<unsigned>(saved.notes[0]-'0');assert(index<3);++calls[index];
                if(index==0)return false;
                if(index==1)throw std::runtime_error("one final store throws");
                return true;
            });
        token.reset();DocumentId ids[3];
        for(unsigned i=0;i<3;++i){const auto id=manager->create("final-save child");assert(id);ids[i]=*id;load(*manager->find(*id));}
        for(unsigned i=0;i<3;++i){char text[2]{static_cast<char>('0'+i),0};note(*manager->find(ids[i]),text);}
        manager.reset();assert(calls[0]==1&&calls[1]==1&&calls[2]==1&&weak.expired()&&state->decoders==0);
    }
    {
        size_t calls=0;auto value=makeDocument(5204);note(*value,"unsaved draft");value->setTypeDraftPending(true);
        value->setSaveCallback([&](const auto&,const auto&,std::string&){++calls;return true;});
        const auto refusals=allocationRefusals;persistentFailure=true;allocationFailure=0;value.reset();
        assert(allocationFailure==0&&allocationRefusals==refusals);
        allocationFailure=-1;persistentFailure=false;assert(calls==0&&state->decoders==0);
    }
    // Hold a real analysis decoder inside its captured bytes, then destroy its
    // owner under persistent allocation refusal on another thread. Completion
    // cannot happen until that decoder leaves and both service threads join.
    std::puts("Terminal teardown: held worker and decoder lifetime");
    {
        auto value=makeDocument(5205);state->block=true;
        value->analysis().requestAnalysis({.source={.binary=&value->binary(),.decoder=value->decoderConfig(),.epoch=value->analysis().epoch()},.passes=K_Xref});
        {
            std::unique_lock lock(state->mutex);
            assert(state->changed.wait_for(lock,std::chrono::seconds(5),[&]{return state->entered;}));
        }
        assert(state->activeDecodes==1&&state->decoders>=2);
        std::thread destroyer([state,owner=std::move(value)]()mutable{
            {std::lock_guard lock(state->mutex);state->destroying=true;}state->changed.notify_all();
            persistentFailure=true;allocationFailure=0;owner.reset();allocationFailure=-1;persistentFailure=false;
            {std::lock_guard lock(state->mutex);state->done=true;}state->changed.notify_all();
        });
        bool waited=false;
        {
            std::unique_lock lock(state->mutex);
            assert(state->changed.wait_for(lock,std::chrono::seconds(5),[&]{return state->destroying;}));
            waited=!state->changed.wait_for(lock,std::chrono::milliseconds(50),[&]{return state->done;});
            state->release=true;
        }
        state->changed.notify_all();destroyer.join();
        assert(waited&&state->done&&state->activeDecodes==0&&state->decoders==0&&state->verifiedBytes>0);
    }
    std::printf("Terminal teardown: persistent standalone/manager, final saves, failed child continuation, draft refusal, joined worker (%u decoder releases)\n",state->destroyed.load());
}

// Reusable transitions must prepare all fallible state before final stores.
static void preparedPublicTransitions() {
    size_t faultCounts[2]{};
    for (unsigned closing=0;closing<2;++closing) {
        bool completed=false;
        for (ptrdiff_t boundary=0;boundary<256&&!completed;++boundary) {
            size_t stores=0;
            DocumentContext doc(DocumentId{6000+closing},"prepared reset",factory);
            load(doc);note(doc,"retain across refusal");
            doc.setSaveCallback([&](const auto&,const auto&,std::string&){++stores;return true;});
            const auto project=SerializeProject(doc.project());
            const auto retained=doc.binary().snapshot();
            const auto decoder=doc.decoder();const auto epoch=doc.analysis().epoch();
            const auto image=doc.imageGeneration(),bytes=doc.binary().imageRevision(),revision=doc.revision();
            const auto history=doc.projectUndoCount();
            bool accepted=false,escaped=false;
            persistentFailure=true;allocationFailure=boundary;
            try { accepted=closing?doc.close():doc.clearImage(); } catch (...) { escaped=true; }
            allocationFailure=-1;persistentFailure=false;
            assert(!escaped);
            if (!accepted) {
                ++faultCounts[closing];assert(stores==0&&doc.open());
                assert(doc.decoder()==decoder&&doc.analysis().epoch()==epoch&&doc.imageGeneration()==image);
                assert(doc.binary().imageRevision()==bytes&&doc.revision()==revision&&doc.projectUndoCount()==history);
                assert(SerializeProject(doc.project())==project&&doc.binary().bytes()==retained->bytes());
            } else {
                completed=true;assert(stores==1&&!doc.binary().loaded()&&!doc.project().hasContent());
                assert(doc.projectUndoCount()==0&&doc.analysis().epoch()!=epoch);
                assert(closing?!doc.open():doc.open());
            }
        }
        assert(completed&&faultCounts[closing]>10);
        // Accepted callback deliberately exhausts allocation for everything
        // after durable acceptance, including publication and owner cleanup.
        DocumentContext doc(DocumentId{6010+closing},"callback boundary",factory);
        load(doc);note(doc,"durably accepted");size_t stores=0,atCallback=0;
        doc.setSaveCallback([&](const auto&,const auto&,std::string&){
            ++stores;atCallback=allocationRefusals;persistentFailure=true;allocationFailure=0;return true;
        });
        const bool accepted=closing?doc.close():doc.clearImage();
        const bool noAttempt=allocationRefusals==atCallback&&allocationFailure==0;
        allocationFailure=-1;persistentFailure=false;
        assert(accepted&&stores==1&&noAttempt&&!doc.binary().loaded());
    }
    // Measure exactly one clean empty-state preparation, then refuse the
    // second child's first allocation (not merely an arbitrary early fault).
    ptrdiff_t oneResetAllocations=0;
    {
        DocumentContext doc(DocumentId{6020},"count empty state",factory);load(doc);
        allocationFailure=10000;assert(doc.close());oneResetAllocations=10000-allocationFailure;allocationFailure=-1;
        assert(oneResetAllocations>0);
    }
    {
        DocumentManager manager(factory);DocumentId ids[3];
        for(auto& id:ids){const auto created=manager.create();assert(created);id=*created;load(*manager.find(id));}
        const auto active=manager.activeId();uint64_t epochs[3];
        for(unsigned i=0;i<3;++i)epochs[i]=manager.find(ids[i])->analysis().epoch();
        persistentFailure=true;allocationFailure=oneResetAllocations;
        const bool cleared=manager.clear();allocationFailure=-1;persistentFailure=false;
        assert(!cleared&&manager.size()==3&&manager.activeId()==active);
        for(unsigned i=0;i<3;++i)assert(manager.find(ids[i])->open()&&manager.find(ids[i])->binary().loaded()&&manager.find(ids[i])->analysis().epoch()==epochs[i]);
        assert(manager.clear()&&manager.empty()&&!manager.activeId());
    }
    size_t managerFaults=0;bool managerCompleted=false;
    for(ptrdiff_t boundary=0;boundary<512&&!managerCompleted;++boundary) {
        size_t stores=0;
        DocumentManager manager(factory,[&](const auto&,const auto&,std::string&){++stores;return true;});
        DocumentId ids[3];std::string before[3];IDisassembler* decoders[3]{};uint64_t epochs[3]{},images[3]{},revisions[3]{};
        for(auto& id:ids){const auto created=manager.create();assert(created);id=*created;load(*manager.find(id));}
        assert(manager.activate(ids[1]));
        for(unsigned i=0;i<3;++i){auto* doc=manager.find(ids[i]);note(*doc,"all stay alive");before[i]=SerializeProject(doc->project());decoders[i]=doc->decoder();epochs[i]=doc->analysis().epoch();images[i]=doc->imageGeneration();revisions[i]=doc->revision();}
        const auto active=manager.activeId();bool accepted=false,escaped=false;
        persistentFailure=true;allocationFailure=boundary;
        try{accepted=manager.clear();}catch(...){escaped=true;}
        allocationFailure=-1;persistentFailure=false;
        assert(!escaped);
        if(!accepted){
            ++managerFaults;assert(stores==0&&manager.size()==3&&manager.activeId()==active);
            for(unsigned i=0;i<3;++i){auto* doc=manager.find(ids[i]);assert(doc&&doc->open()&&doc->decoder()==decoders[i]);assert(doc->analysis().epoch()==epochs[i]&&doc->imageGeneration()==images[i]&&doc->revision()==revisions[i]);assert(SerializeProject(doc->project())==before[i]);}
        }else{managerCompleted=true;assert(stores==3&&manager.empty()&&!manager.activeId());}
    }
    assert(managerCompleted&&managerFaults>faultCounts[1]);
    // The collection claim blocks membership and other-child mutation during
    // every store, including callbacks after an earlier child is already saved.
    {
        DocumentManager manager(factory);DocumentId ids[3];
        for(auto& id:ids){const auto made=manager.create();assert(made);id=*made;load(*manager.find(id));}
        for(auto id:ids)note(*manager.find(id),"claim all children");
        size_t stores=0,atLast=0;
        manager.setSaveCallback([&](const auto&,const auto&,std::string&){
            ++stores;for(auto id:ids)assert(!manager.find(id)->open());
            auto* first=manager.find(ids[0]);uint8_t byte=0xcc;assert(first->writeImage(0,&byte,1)==0);
            assert(!first->editAnnotations(first->editTicket(),SetDocumentName{ImageVA{0},"reentrant"},"name").accepted());
            assert(!manager.create()&&!manager.close(ids[0])&&!manager.clear()&&!manager.activate(ids[0]));
            assert(!manager.activate(*manager.activeId())); // Same-active is still a claimed transition.
            if(stores==3){atLast=allocationRefusals;persistentFailure=true;allocationFailure=0;}
            return true;
        });
        std::string error;const bool accepted=manager.clear({},&error);
        const bool noAttempt=allocationRefusals==atLast&&allocationFailure==0;
        allocationFailure=-1;persistentFailure=false;
        assert(accepted&&stores==3&&noAttempt&&manager.empty()&&error.empty()&&manager.lastError().empty());
    }
    // A later failed store leaves all members open; an earlier successful save
    // remains truthfully acknowledged, and retry does not save it again.
    {
        bool allow=false;size_t stores[3]{};DocumentManager manager(factory);
        DocumentId ids[3];for(auto& id:ids){const auto made=manager.create();assert(made);id=*made;load(*manager.find(id));}
        for(unsigned i=0;i<3;++i){char text[2]{char('0'+i),0};note(*manager.find(ids[i]),text);}
        manager.setSaveCallback([&](const auto&,const ProjectState& saved,std::string&){
            const auto index=unsigned(saved.notes[0]-'0');++stores[index];
            if(index==1&&!allow){persistentFailure=true;allocationFailure=0;throw std::bad_alloc{};}
            return true;
        });
        const auto active=manager.activeId();const bool refused=!manager.clear();allocationFailure=-1;persistentFailure=false;
        assert(refused&&manager.size()==3&&manager.activeId()==active);
        for(auto id:ids)assert(manager.find(id)->open()&&manager.find(id)->binary().loaded());
        assert(!manager.find(ids[0])->dirty()&&manager.find(ids[1])->dirty()&&manager.find(ids[2])->dirty());
        assert(stores[0]==1&&stores[1]==1&&stores[2]==0);allow=true;
        assert(manager.clear()&&manager.empty()&&stores[0]==1&&stores[1]==2&&stores[2]==1);
    }
    {
        DocumentManager manager(factory);const auto a=manager.create(),b=manager.create();assert(a&&b);
        manager.find(*a)->setTypeDraftPending(true);
        assert(!manager.clear()&&manager.size()==2&&manager.find(*a)->open()&&manager.find(*b)->open());
        manager.find(*a)->setTypeDraftPending(false);manager.find(*b)->setTypeDraftPending(true);
        assert(manager.clear([](DocumentContext& active,std::string&){active.setTypeDraftPending(false);return true;}));
        const auto closed=manager.create();assert(closed&&manager.find(*closed)->close());assert(manager.clear());
    }
    // Forwarding an existing rejection must not overwrite/invalidate its source
    // when optional outward diagnostic allocation fails persistently.
    {
        DocumentManager manager(factory);const auto id=manager.create();assert(id);load(*manager.find(*id));
        const std::string expected(400,'D');std::string error;
        const auto epoch=manager.find(*id)->analysis().epoch();
        const bool accepted=manager.clear([&](DocumentContext&,std::string& diagnostic){
            diagnostic=expected;persistentFailure=true;allocationFailure=0;return false;
        },&error);
        allocationFailure=-1;persistentFailure=false;
        assert(!accepted&&manager.lastError()==expected&&error.empty());
        assert(manager.size()==1&&manager.activeId()==id&&manager.find(*id)->open());
        assert(manager.find(*id)->analysis().epoch()==epoch&&manager.clear());
    }
    // Pending layout survives both reusable refusals and can be checkpointed
    // by the active transition callback before the final owner is claimed.
    {
        DocumentContext doc(DocumentId{6030},"pending view",factory);load(doc);
        const auto epoch=doc.analysis().epoch(),image=doc.imageGeneration();
        assert(doc.markViewCheckpointPending(doc.editTicket()));
        persistentFailure=true;allocationFailure=0;
        const bool clearRefused=!doc.clearImage(),closeRefused=!doc.close();
        allocationFailure=-1;persistentFailure=false;
        assert(clearRefused&&closeRefused&&doc.open()&&doc.viewCheckpointPending());
        assert(doc.analysis().epoch()==epoch&&doc.imageGeneration()==image&&doc.binary().loaded());
        ListingLayout layout;assert(doc.checkpointView(doc.editTicket(),ImageVA{0},false,&layout).accepted);
        doc.setSaveCallback([](const auto&,const auto&,std::string&){return true;});assert(doc.clearImage());
        DocumentManager manager(factory);const auto id=manager.create();assert(id);
        auto* child=manager.find(*id);load(*child);assert(child->markViewCheckpointPending(child->editTicket()));
        assert(!manager.clear()&&child->open()&&child->viewCheckpointPending());
        manager.setSaveCallback([](const auto&,const auto&,std::string&){return true;});
        assert(manager.clear([&](DocumentContext& active,std::string&){
            return active.checkpointView(active.editTicket(),ImageVA{0},false,&layout).accepted;
        }));
    }
    std::printf("Prepared public transitions: clear=%zu close=%zu manager=%zu persistent faults; later-child offset=%td; callback-exit publication and claims passed\n",faultCounts[0],faultCounts[1],managerFaults,oneResetAllocations);
}

struct ResetWorkerState {
    std::mutex mutex;
    std::condition_variable changed;
    bool entered=false,release=false,started=false,done=false;
    std::atomic<unsigned> decoders{0},verifiedBytes{0};
};
class ResetWorkerDecoder final:public IDisassembler {
    std::shared_ptr<ResetWorkerState> state_;
    bool active_=false;
public:
    explicit ResetWorkerDecoder(std::shared_ptr<ResetWorkerState> state):state_(std::move(state)){++state_->decoders;}
    ~ResetWorkerDecoder(){assert(!active_);--state_->decoders;}
    Engine engine()const override{return Engine::Zydis;}
    const char* engineName()const override{return "prepared-reset-lifetime";}
    bool decodeOne(const uint8_t* data,size_t size,uint64_t,Instruction&)override {
        active_=true;
        {std::unique_lock lock(state_->mutex);state_->entered=true;state_->changed.notify_all();
            state_->changed.wait(lock,[&]{return state_->release;});}
        assert(data&&size&&data[0]==0x90);++state_->verifiedBytes;active_=false;return false;
    }
    std::vector<Instruction> disassemble(const uint8_t* data,size_t size,uint64_t address,size_t)override {
        Instruction instruction;(void)decodeOne(data,size,address,instruction);return {};
    }
};
static void preparedResetWorkerLifetime() {
    for(unsigned closing=0;closing<2;++closing) {
        auto state=std::make_shared<ResetWorkerState>();
        auto makeDecoder=[state](const DecoderConfig&){return std::make_unique<ResetWorkerDecoder>(state);};
        auto doc=std::make_unique<DocumentContext>(DocumentId{6100+closing},"reset worker",makeDecoder);load(*doc);
        note(*doc,"save before retirement");size_t stores=0;
        doc->setSaveCallback([&](const auto&,const auto&,std::string&){
            ++stores;persistentFailure=true;allocationFailure=0;return true;
        });
        doc->analysis().requestAnalysis({.source={.binary=&doc->binary(),.decoder=doc->decoderConfig(),.epoch=doc->analysis().epoch()},.passes=K_Xref});
        {std::unique_lock lock(state->mutex);assert(state->changed.wait_for(lock,std::chrono::seconds(5),[&]{return state->entered;}));}
        assert(state->decoders>=2);bool accepted=false,noAllocation=false;
        std::thread transition([&]{
            {std::lock_guard lock(state->mutex);state->started=true;}state->changed.notify_all();
            const auto refused=allocationRefusals;
            accepted=closing?doc->close():doc->clearImage();
            noAllocation=allocationFailure==0&&allocationRefusals==refused;
            allocationFailure=-1;persistentFailure=false;
            {std::lock_guard lock(state->mutex);state->done=true;}state->changed.notify_all();
        });
        bool completedWhileBlocked=false;
        {std::unique_lock lock(state->mutex);assert(state->changed.wait_for(lock,std::chrono::seconds(5),[&]{return state->started;}));
            completedWhileBlocked=state->changed.wait_for(lock,closing?std::chrono::milliseconds(50):std::chrono::seconds(5),[&]{return state->done;});
            state->release=true;}
        state->changed.notify_all();transition.join();
        // Always release and join before asserting the timing observation, so
        // a joining-clear regression produces a failure rather than a deadlock.
        assert(accepted&&stores==1&&noAllocation&&completedWhileBlocked==!closing);
        assert(!doc->binary().loaded()&&(closing?!doc->open():doc->open()));
        doc.reset();assert(state->decoders==0&&state->verifiedBytes>0);
    }
    std::puts("Prepared reset worker lifetime: clear returned with old decode held; close waited; original bytes and decoder lifetime verified");
}

int main(int argc,char** argv) {
    assert(argc&&argv&&argv[0]);std::filesystem::current_path(std::filesystem::absolute(argv[0]).parent_path());
    std::setvbuf(stdout,nullptr,_IONBF,0);
    {std::ofstream out("save.bin",std::ios::binary);std::string bytes(4096,'\x90');out.write(bytes.data(),bytes.size());}
    DocumentContext document(DocumentId{5112},"saved owner",factory);size_t stores=0;
    document.setSaveCallback([&](const auto&,const auto&,std::string&){++stores;return true;});
    load(document);note(document,"changed");
    const auto original=SerializeProject(document.project());const auto revision=document.revision();
    const auto history=document.projectUndoCount();
    const auto* commentNode=&*document.project().comments.begin();
    const auto* commentData=document.project().comments.begin()->second.data();
    const auto* nameNode=&*document.project().names.begin();
    const auto* watchData=document.project().watches.data();
    const auto* watchText=document.project().watches[0].data();
    const auto* noteData=document.project().notes.data();
    const auto* historyEntry=document.nextProjectEdit(false);
    size_t preparationFaults=0;PreparedDocumentSave ready;
    for(ptrdiff_t point=0;point<1024;++point) {
        allocationFailure=point;auto prepared=document.prepareSaveSnapshot();
        const auto remaining=allocationFailure;allocationFailure=-1;
        assert(SerializeProject(document.project())==original&&document.revision()==revision&&document.projectUndoCount()==history);
        assert(prepared.ticket().document==document.id()&&prepared.ticket().revision==revision);
        if(prepared.ready()){assert(remaining==0);ready=std::move(prepared);break;}
        ++preparationFaults;assert(remaining==-1&&prepared.error());
    }
    assert(ready.ready()&&preparationFaults>20&&stores==0);
    assert(ready.snapshot().rawMappingSaved&&ready.snapshot().rawLandmarks.size()==12);
    assert(ready.snapshot().rawLandmarks[0].address==0&&ready.snapshot().notes=="changed");
    // Ownership transfer itself cannot allocate (including empty map sentinels).
    allocationFailure=0;auto moved=std::move(ready);assert(allocationFailure==0);allocationFailure=-1;
    assert(moved.ready()&&!ready.ready());
    const auto preparedBytes=SerializeProject(moved.snapshot());
    size_t flushFaults=0;bool flushed=false;
    for(ptrdiff_t point=0;point<1024;++point) {
        allocationFailure=point;const bool saved=document.flush();
        const auto remaining=allocationFailure;allocationFailure=-1;
        if(saved){assert(remaining==0);flushed=true;break;}
        ++flushFaults;assert(remaining==-1&&document.dirty()&&stores==0);
        assert(SerializeProject(document.project())==original&&document.revision()==revision&&document.projectUndoCount()==history);
    }
    assert(flushed&&flushFaults==preparationFaults&&stores==1&&!document.dirty());
    assert(SerializeProject(document.project())==preparedBytes);
    assert(&*document.project().comments.begin()==commentNode&&document.project().comments.begin()->second.data()==commentData);
    assert(&*document.project().names.begin()==nameNode&&document.project().watches.data()==watchData);
    assert(document.project().watches[0].data()==watchText&&document.project().notes.data()==noteData);
    assert(document.nextProjectEdit(false)==historyEntry);
    note(document,"older snapshot");
    assert(document.checkpointView(document.editTicket(),ImageVA{0},true).accepted);
    document.checkpointNavigationForSave();
    auto older=document.prepareSaveSnapshot();assert(older.ready()&&older.ticket().cursorValid&&older.ticket().cursor==0);
    note(document,"newer edit");
    assert(document.checkpointView(document.editTicket(),ImageVA{12},true).accepted);
    assert(document.acknowledgeExternalSave(older.ticket())&&document.dirty());
    assert(older.snapshot().notes=="older snapshot"&&document.project().notes=="newer edit");
    document.clearProjectHistory();
    assert(document.acknowledgeExternalSave(older.ticket())); // history is not a persistence receipt
    assert(document.markViewCheckpointPending(document.editTicket()));
    const auto storesBefore=stores;
    allocationFailure=0;auto pending=document.prepareSaveSnapshot();
    assert(!pending.ready()&&allocationFailure==0);allocationFailure=-1;
    assert(!document.flush()&&stores==storesBefore&&document.viewCheckpointPending());
    ListingLayout layout;
    assert(document.checkpointView(document.editTicket(),ImageVA{12},true,&layout).accepted);
    assert(document.flush());load(document);
    assert(!document.acknowledgeExternalSave(older.ticket()));
    note(document,"failure retained");
    const auto failureBefore=SerializeProject(document.project());const auto failureRevision=document.revision();
    std::string error;
    persistentFailure=true;allocationFailure=0;
    assert(!document.flush(&error));assert(allocationFailure==0);
    allocationFailure=-1;persistentFailure=false;
    assert(document.dirty()&&document.revision()==failureRevision&&SerializeProject(document.project())==failureBefore);
    // Synchronous callbacks cannot reenter mutation and then have it overwritten
    // by the snapshot. Accepted publication remains allocation-free.
    bool callback=false;
    document.setSaveCallback([&](const BinaryFile&,const ProjectState& snapshot,std::string&){
        callback=true;assert(snapshot.notes=="failure retained"&&!document.open());
        const auto undo=document.projectUndoCount();const auto current=document.revision();
        assert(!document.editAnnotations(document.editTicket(),SetDocumentName{ImageVA{0},"reentrant"},"nested").accepted());
        auto refused=document.prepareSaveSnapshot();assert(!refused.ready());
        uint8_t byte=0xCC;assert(document.writeImage(0,&byte,1)==0);
        assert(!document.setDecoderConfiguration(Engine::Zydis,Arch::X64));
        document.clearProjectHistory();
        assert(document.revision()==current&&document.projectUndoCount()==undo);
        bool threw=false;try{document.setTitle("reentrant title");}catch(const std::logic_error&){threw=true;}assert(threw);
        assert(!document.flush()&&!document.close());
        allocationFailure=0;return true;
    });
    assert(document.flush());assert(allocationFailure==0);allocationFailure=-1;
    assert(callback&&document.open()&&!document.dirty()&&document.project().names.count(0)==0);
    note(document,"failed store");const auto failedStore=SerializeProject(document.project());
    document.setSaveCallback([&](const auto&,const auto&,std::string&)->bool{
        allocationFailure=0;persistentFailure=true;throw std::bad_alloc{};
    });
    assert(!document.flush(&error));allocationFailure=-1;persistentFailure=false;
    assert(document.open()&&document.dirty()&&SerializeProject(document.project())==failedStore);
    document.setSaveCallback([](const auto&,const auto&,std::string&){return true;});assert(document.close());
    std::printf("Document save snapshot: %zu preparation faults, %zu flush faults\n",preparationFaults,flushFaults);
    terminalTeardown();
    preparedPublicTransitions();
    preparedResetWorkerLifetime();
    std::puts("document_save_snapshot_test: passed");
}
