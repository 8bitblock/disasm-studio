#include "Core/LiveExportCatalog.h"
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstring>
#include <cstdio>
#include <future>
#include <new>
#include <cstdlib>
#include <thread>
using namespace ds;
static thread_local long allocationCountdown=-1;
void* operator new(size_t n){if(allocationCountdown==0)throw std::bad_alloc();if(allocationCountdown>0)--allocationCountdown;
    if(auto p=std::malloc(n?n:1))return p;throw std::bad_alloc();}
void operator delete(void* p)noexcept{std::free(p);}void operator delete(void* p,size_t)noexcept{std::free(p);}
namespace {
LiveExportRequest request(uint64_t base=0) {
    LiveExportRequest result;
    result.scope.document=DocumentId{1};result.scope.imageGeneration=2;result.scope.imageRevision=3;
    result.scope.memoryRevision=4;result.scope.target={123,9};
    result.module={result.scope.target,RuntimeVA{base},0x6000,7};result.moduleName="module";result.request=1;
    return result;
}
struct Image {
    LiveExportRequest owner=request();
    std::vector<uint8_t> bytes=std::vector<uint8_t>(0x6000);
    size_t reads=0,checks=0,retireCheck=SIZE_MAX,partialOffset=SIZE_MAX,partialBytes=0;
    bool throwRead=false,overcount=false;
    template<class T>void put(size_t offset,T value){std::memcpy(bytes.data()+offset,&value,sizeof(value));}
    Image(){
        put<uint16_t>(0,0x5a4d);put<uint32_t>(0x3c,0x80);put<uint32_t>(0x80,0x4550);
        put<uint16_t>(0x94,240);put<uint16_t>(0x98,0x20b);put<uint32_t>(0x104,16);
        put<uint32_t>(0x108,0x1000);put<uint32_t>(0x10c,0x100);
        put<uint32_t>(0x1014,3);put<uint32_t>(0x1018,3);
        put<uint32_t>(0x101c,0x1100);put<uint32_t>(0x1020,0x1200);put<uint32_t>(0x1024,0x1300);
        put<uint32_t>(0x1100,0x3000);put<uint32_t>(0x1104,0x3100);put<uint32_t>(0x1108,0x3000);
        put<uint32_t>(0x1200,0x2000);put<uint32_t>(0x1204,0x2020);put<uint32_t>(0x1208,0x2040);
        put<uint16_t>(0x1300,0);put<uint16_t>(0x1302,1);put<uint16_t>(0x1304,2);
        std::memcpy(bytes.data()+0x2000,"Zulu",5);std::memcpy(bytes.data()+0x2020,"Beta",5);
        std::memcpy(bytes.data()+0x2040,"Alpha",6);
    }
    LiveExportReader reader(){return {
        [this](const auto& key){++checks;return checks<retireCheck&&OwnedModuleReadMatches(key,owner.module);},
        [this](DebugTargetIdentity target,RuntimeVA address,std::span<uint8_t> out){
            ++reads;assert(DebugTargetIdentityMatches(target,owner.scope.target));if(throwRead)throw std::bad_alloc();
            const auto offset=address.value()-owner.module.base.value();assert(offset<bytes.size());
            size_t got=(std::min)(out.size(),bytes.size()-size_t(offset));
            if(offset==partialOffset)got=(std::min)(got,partialBytes);
            std::memcpy(out.data(),bytes.data()+offset,got);return overcount?out.size()+1:got;
        }};}
    auto run(LiveExportLimits limits={}){return ReadLiveExportCatalog(owner,reader(),{},limits);}
};
void drain(LiveExportService& service,const LiveExportRequest& owner){
    for(unsigned i=0;i<5000&&service.working();++i){service.poll([&](const auto& value){return SameLiveExportSource(value,owner);});
        std::this_thread::sleep_for(std::chrono::milliseconds(1));}
    assert(!service.working());
}
}
int main(){
    {Image source;auto result=source.run();assert(result->status==LiveExportStatus::Complete&&result->entries.size()==3);
        assert(result->entries[0].rawName=="Alpha"&&result->entries[1].rawName=="Zulu"&&result->entries[2].rawName=="Beta");
        assert(result->entries[0].address==RuntimeVA{0x3000}&&result->entries[0].name=="module.Alpha");
        assert(source.reads==3&&result->readAttempts==3&&result->observedBytes==3*4096);
        assert(result->retainedBytes>=result->entries.capacity()*sizeof(LiveExportEntry));}
    {Image source;source.owner.module.base=RuntimeVA{UINT64_MAX-source.bytes.size()+1};source.put<uint32_t>(0x1100,0x5fff);
        auto result=source.run();assert(result->status==LiveExportStatus::Complete&&result->entries.back().address==RuntimeVA{UINT64_MAX});}
    {Image source;source.owner.module.base=RuntimeVA{UINT64_MAX};auto result=source.run();
        assert(result->status==LiveExportStatus::Invalid&&source.reads==0);}
    {Image source;source.put<uint32_t>(0x108,0);auto result=source.run();assert(result->status==LiveExportStatus::Empty&&result->entries.empty());}
    {Image source;source.partialOffset=0;source.partialBytes=0;auto result=source.run();
        assert(result->status==LiveExportStatus::Unavailable&&result->entries.empty()&&source.reads==1);}
    {Image source;source.partialOffset=0x2000;source.partialBytes=3;auto result=source.run();
        assert(result->status==LiveExportStatus::Partial&&result->entries.size()==1&&result->entries[0].rawName=="Zul");
        assert(!result->entries[0].completeName&&result->incompleteNames==1&&result->unavailableNames==2);}
    {Image source;source.partialOffset=0x2000;source.partialBytes=5;auto result=source.run();
        assert(result->status==LiveExportStatus::Partial&&result->entries.size()==1&&result->entries[0].completeName);}
    {Image source;source.put<uint32_t>(0x1100,0);source.put<uint32_t>(0x1104,0x1050);source.put<uint16_t>(0x1304,9);
        auto result=source.run();assert(result->status==LiveExportStatus::Partial&&result->entries.empty()&&result->invalidRows==1);}
    {Image source;source.partialOffset=0x2000;source.partialBytes=0;LiveExportLimits limits;limits.readAttempts=2;
        auto result=source.run(limits);assert(result->status==LiveExportStatus::Budget&&source.reads==2&&result->entries.empty());}
    {Image source;LiveExportLimits limits;limits.catalogBytes=100;auto result=source.run(limits);
        assert(result->status==LiveExportStatus::Budget&&source.reads==0);}
    {Image source;constexpr size_t names=100000;
        source.bytes.resize(0xc0000);source.owner.module.size=source.bytes.size();
        source.put<uint32_t>(0x1014,1);source.put<uint32_t>(0x1018,names);
        source.put<uint32_t>(0x1020,0x10000);source.put<uint32_t>(0x1024,0x80000);
        for(size_t i=0;i<names;++i){source.put<uint32_t>(0x10000+4*i,0x2000);source.put<uint16_t>(0x80000+2*i,0);}
        const auto complete=source.run();assert(complete->status==LiveExportStatus::Complete&&complete->entries.size()==names);
        size_t retained=sizeof(LiveExportCatalog)+complete->owner.moduleName.capacity()+1+
            complete->entries.capacity()*sizeof(LiveExportEntry);
        for(const auto& row:complete->entries){assert(row.address==RuntimeVA{0x3000}&&row.rawName=="Zulu");
            retained+=row.rawName.capacity()+row.name.capacity()+row.lower.capacity()+3;}
        assert(retained==complete->retainedBytes);
        LiveExportLimits limits;limits.catalogBytes=retained-1;const auto bounded=source.run(limits);
        assert(bounded->status==LiveExportStatus::Budget&&bounded->entries.size()<names&&bounded->retainedBytes<=limits.catalogBytes);
        source.put<uint32_t>(0x1018,names+1);const auto capped=source.run();
        assert(capped->status==LiveExportStatus::Budget&&capped->entries.size()==names);
        std::puts("live_export_catalog_test: 100000 aliases preserve exact retained capacities and partial cap reporting");}
    {Image source;source.overcount=true;auto result=source.run();assert(result->status==LiveExportStatus::Failed&&result->entries.empty());}
    for(size_t check:{size_t(1),size_t(4),size_t(10),size_t(19)}){Image source;source.retireCheck=check;
        auto result=source.run();assert(result->status==LiveExportStatus::Retired&&result->entries.empty());}
    {Image source;auto stale=source.owner;++stale.module.loadGeneration;
        auto result=ReadLiveExportCatalog(stale,source.reader(),{});assert(result->status==LiveExportStatus::Retired&&source.reads==0);}
    {Image source;std::stop_source stop;stop.request_stop();auto result=ReadLiveExportCatalog(source.owner,source.reader(),stop.get_token());
        assert(result->status==LiveExportStatus::Cancelled&&source.reads==0);}
    {Image source;source.throwRead=true;bool threw=false;try{source.run();}catch(const std::bad_alloc&){threw=true;}assert(threw);}
    {Image source;LiveExportService service;service.bind(source.owner.scope);
        auto pending=service.request(source.owner,source.reader());assert(pending.status==LiveExportStatus::Reading);
        drain(service,source.owner);auto ready=service.find(source.owner);assert(ready.status==LiveExportStatus::Complete&&ready.catalog);
        const auto reads=source.reads;assert(service.request(source.owner,source.reader()).request==ready.request&&source.reads==reads);
        const auto retained=service.retainedBytes();service.retire();assert(service.retainedBytes()>=ready.catalog->retainedBytes);
        assert(service.find(source.owner).status==LiveExportStatus::Retired);ready.catalog.reset();service.poll({});assert(service.retainedBytes()<retained);}
    {Image source;source.throwRead=true;LiveExportService service;service.bind(source.owner.scope);
        service.request(source.owner,source.reader());drain(service,source.owner);assert(service.find(source.owner).status==LiveExportStatus::Failed);
        const auto reads=source.reads;service.request(source.owner,source.reader());assert(source.reads==reads&&!service.working());
        source.throwRead=false;service.retry(source.owner);service.request(source.owner,source.reader());drain(service,source.owner);
        assert(service.find(source.owner).status==LiveExportStatus::Complete);}
    {Image source;LiveExportService service;service.bind(source.owner.scope);std::promise<void> entered,release;
        auto gate=release.get_future().share();auto reader=source.reader();auto physical=reader.read;
        reader.read=[&](auto target,auto address,auto span){entered.set_value();gate.wait();return physical(target,address,span);};
        service.request(source.owner,reader);entered.get_future().wait();
        service.retire();assert(service.working()); // request_stop and retirement do not join a blocked provider.
        release.set_value();drain(service,source.owner);assert(service.find(source.owner).status==LiveExportStatus::Retired);}
    {Image source;LiveExportService service;service.bind(source.owner.scope);service.request(source.owner,source.reader());
        auto replacement=source.owner.scope;++replacement.imageRevision;service.bind(replacement);
        drain(service,source.owner);assert(service.find(source.owner).status==LiveExportStatus::Retired);}
    {Image source;LiveExportLimits limits;limits.cacheSlots=1;LiveExportService service(limits);service.bind(source.owner.scope);
        service.request(source.owner,source.reader());drain(service,source.owner);auto pinned=service.find(source.owner);
        service.retry(source.owner);assert(!service.owns(pinned.catalog->owner));
        assert(service.request(source.owner,source.reader()).status==LiveExportStatus::Busy);
        pinned.catalog.reset();service.poll({});assert(service.request(source.owner,source.reader()).status==LiveExportStatus::Reading);
        drain(service,source.owner);assert(service.find(source.owner).status==LiveExportStatus::Complete);}
    {Image source;LiveExportService service;service.bind(source.owner.scope);service.request(source.owner,source.reader());
        for(unsigned i=0;i<1000&&service.working();++i){service.poll([&](const auto&){service.retire();return true;});std::this_thread::sleep_for(std::chrono::milliseconds(1));}
        assert(!service.working()&&service.find(source.owner).status==LiveExportStatus::Retired);}
    {Image source;source.throwRead=true;LiveExportService service;service.bind(source.owner.scope);std::promise<void> reached;
        auto reader=source.reader();auto physical=reader.read;reader.read=[&](auto a,auto b,auto c){reached.set_value();return physical(a,b,c);};
        service.request(source.owner,reader);reached.get_future().wait();
        service.close();assert(!service.working()&&service.failedWorkers()==1);}
    {Image source;source.owner.moduleName.reserve(8u*1024u*1024u);auto result=source.run();
        assert(result->status==LiveExportStatus::Complete&&result->retainedBytes<64u*1024u);}
    {Image source;LiveExportService service;service.bind(source.owner.scope);std::promise<void> entered,release;
        auto gate=release.get_future().share();auto reader=source.reader();auto physical=reader.read;
        reader.read=[&](auto a,auto b,auto c){entered.set_value();gate.wait();return physical(a,b,c);};
        const auto active=service.request(source.owner,reader);entered.get_future().wait();
        for(unsigned i=0;i<16;++i){auto queued=source.owner;queued.module.loadGeneration+=i+1;
            assert(service.request(queued,source.reader()).status==LiveExportStatus::Queued);}
        auto excess=source.owner;excess.module.loadGeneration+=99;
        assert(service.request(excess,source.reader()).status==LiveExportStatus::Busy);
        assert(service.find(source.owner).request==active.request);
        service.retire();release.set_value();drain(service,source.owner);assert(!service.working());}
    size_t refused=0;
    for(long fault=0;fault<200;++fault){Image source;bool threw=false;allocationCountdown=fault;
        try{auto result=source.run();allocationCountdown=-1;assert(result->entries.size()==3);}catch(const std::bad_alloc&){allocationCountdown=-1;threw=true;++refused;}
        if(!threw)break;}
    assert(refused>5);std::printf("live_export_catalog_test: %zu allocation refusals; parser ownership, prefix validity, budgets and worker retirement passed\n",refused);
    size_t admissionFaults=0,launchFaults=0;
    for(long fault=0;fault<100;++fault){Image source;source.owner.moduleName.assign(300,'m');
        LiveExportService service;service.bind(source.owner.scope);auto incoming=source.owner;auto reader=source.reader();
        bool threw=false;LiveExportObservation observation;allocationCountdown=fault;
        try{observation=service.request(std::move(incoming),reader);}catch(const std::bad_alloc&){threw=true;}
        allocationCountdown=-1;
        if(threw){++admissionFaults;assert(!service.working()&&service.find(source.owner).status==LiveExportStatus::Missing);}
        else if(observation.status==LiveExportStatus::Failed){++launchFaults;assert(!service.working()&&service.failedWorkers()==1&&source.reads==0);}
        else {assert(observation.status==LiveExportStatus::Reading);drain(service,source.owner);
            assert(service.find(source.owner).status==LiveExportStatus::Complete);break;}
    }
    assert(admissionFaults&&launchFaults);
    {Image source;source.throwRead=true;LiveExportLimits limits;limits.cacheSlots=1;LiveExportService service(limits);
        service.bind(source.owner.scope);service.request(source.owner,source.reader());drain(service,source.owner);
        const auto failed=service.find(source.owner);assert(failed.status==LiveExportStatus::Failed);
        auto other=source.owner;++other.module.loadGeneration;
        assert(service.request(other,source.reader()).status==LiveExportStatus::Busy&&!service.working());
        assert(service.find(source.owner).request==failed.request);}
    std::printf("live_export_catalog_test: %zu synchronous admission and %zu launch faults preserve owned state\n",admissionFaults,launchFaults);
}
