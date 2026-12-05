#include "Core/AdaptiveUnpack.h"
#include "fixtures/owned_task_fixture.h"
#include <cstdio>
#include <cstring>
#include <future>
#include <thread>
#include <cstdlib>
#include <new>

thread_local ptrdiff_t failAllocation = -1;
void* operator new(size_t size) {
    if (failAllocation == 0) { failAllocation = -1; throw std::bad_alloc{}; }
    if (failAllocation > 0) --failAllocation;
    if (void* result = std::malloc(size ? size : 1)) return result;
    throw std::bad_alloc{};
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, size_t) noexcept { std::free(value); }
namespace ds {
struct AdaptiveUnpackTestAccess {
    static bool ready(const AdaptiveUnpackService& service) { return service.task_.ready(); }
    static std::shared_ptr<UnpackStorageLedger> ledger(const AdaptiveUnpackService& service) { return service.ledger_; }
    static void hooks(AdaptiveUnpackService& service, detail::OwnedTaskHooks hooks) {
        detail::OwnedTaskTestAccess::hooks(service.task_,hooks);
    }
};
}

using namespace ds;
static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %d: %s\n", __LINE__, #x); ++failures; } } while (0)
static UnpackSourceIdentity owner(uint64_t base = 0, uint64_t size = 8192) {
    UnpackSourceIdentity result;
    result.document = {1}; result.imageGeneration = 1; result.imageRevision = 2; result.request = 3;
    result.module = {{11, 12}, RuntimeVA{base}, size, 13}; return result;
}
static UnpackMemoryRegion region(uint64_t base, uint64_t size) {
    UnpackMemoryRegion result;
    result.range = {RuntimeVA{base}, size}; result.allocationBase = RuntimeVA{base};
    result.allocationBaseKnown = result.readable = result.executable = true; return result;
}
struct Provider {
    bool alive = true, mapComplete = true;
    size_t reads = 0, queries = 0, maximumRead = SIZE_MAX;
    int retireAt = 0, remapAt = 0;
    std::vector<UnpackMemoryRegion> regions{region(0,8192)};
    UnpackNativeReader reader() {
        UnpackNativeReader out;
        out.moduleCurrent = [this](const auto&) { return alive; };
        out.pauseCurrent = [this](const auto&) { return alive; };
        out.query = [this](auto) {
            ++queries;
            auto copy = regions;
            if (remapAt && queries == remapAt) ++copy.front().protect;
            return UnpackMemoryMap{std::move(copy), alive, mapComplete, false};
        };
        out.read = [this](auto, RuntimeVA address, std::span<uint8_t> buffer, bool) {
            ++reads;
            const auto got = (std::min)(buffer.size(), maximumRead);
            std::memset(buffer.data(), 0, got); // known zero, including address zero
            if (retireAt && reads == retireAt) alive = false;
            return got;
        };
        out.samples = [](auto target) {
            UnpackThreadSamples samples; samples.current = true; samples.count = 1;
            samples.rows[0] = {{target, 2, 3}, {}, true, false}; return samples;
        };
        return out;
    }
};
static void wait(AdaptiveUnpackService& service, const UnpackSourceIdentity& identity) {
    for (int i = 0; i < 10000 && service.busy(); ++i) { service.pump(&identity); std::this_thread::sleep_for(std::chrono::milliseconds(1)); }
    CHECK(!service.busy());
}
template<class T> static void put(std::vector<uint8_t>& bytes, size_t offset, T value) {
    std::memcpy(bytes.data()+offset,&value,sizeof(value));
}
static void importTests() {
    UnpackLimits limits; auto ledger = MakeUnpackStorageLedger(limits); std::atomic_bool cancel{false};
    AdaptiveUnpackService projection;
    UnpackCapturedSource source; source.identity = owner(); source.file = projection.captureFile(BinaryFile{});
    source.imageRange = {RuntimeVA{0},8192};
    UnpackSparseCapture capture; capture.range = {RuntimeVA{0},16}; capture.bytes.resize(16);
    capture.observed = {{0,16}};
    constexpr uint64_t moduleBase = 0x10000;
    put<uint64_t>(capture.bytes,0,moduleBase+0x800); put<uint64_t>(capture.bytes,8,moduleBase+0x900);
    std::vector<uint8_t> moduleBytes(4096);
    put<uint16_t>(moduleBytes,0,0x5a4d); put<uint32_t>(moduleBytes,60,0x80);
    put<uint32_t>(moduleBytes,0x80,0x4550); put<uint16_t>(moduleBytes,0x98,0x20b);
    put<uint32_t>(moduleBytes,0x98+112,0x200); put<uint32_t>(moduleBytes,0x98+116,40);
    put<uint32_t>(moduleBytes,0x210,12); put<uint32_t>(moduleBytes,0x214,2); put<uint32_t>(moduleBytes,0x218,1);
    put<uint32_t>(moduleBytes,0x21c,0x300); put<uint32_t>(moduleBytes,0x220,0x400); put<uint32_t>(moduleBytes,0x224,0x500);
    put<uint32_t>(moduleBytes,0x300,0x800); put<uint32_t>(moduleBytes,0x304,0x900);
    put<uint32_t>(moduleBytes,0x400,0x600); put<uint16_t>(moduleBytes,0x500,0);
    std::memcpy(moduleBytes.data()+0x600,"Named",6);
    UnpackModule module{{source.identity.module.target,RuntimeVA{moduleBase},4096,77},"First.DLL"};
    std::vector<UnpackModule> modules{module};
    Provider provider; auto native=provider.reader();
    size_t nameReadLimit=SIZE_MAX;
    native.read=[&](auto,RuntimeVA at,std::span<uint8_t> out,bool masked) {
        CHECK(!masked);
        const auto offset=at.value()-moduleBase;
        if(offset>=moduleBytes.size())return size_t{0};
        auto got=(std::min)(out.size(),moduleBytes.size()-static_cast<size_t>(offset));
        if(offset==0x600)got=(std::min)(got,nameReadLimit);
        std::memcpy(out.data(),moduleBytes.data()+offset,got);return got;
    };
    DebugPauseIdentity pause{{11,12},1,2,3,0};
    auto run=[&]{return RecoverUnpackImports(source,capture,modules,false,pause,native,limits,ledger,cancel);};
    {
        auto result=run();
        CHECK(result.complete&&!result.retired&&result.imports.size()==2);
        CHECK(!result.imports[0].byOrdinal&&result.imports[0].name=="Named"&&result.imports[0].dll=="First.DLL");
        CHECK(result.imports[1].byOrdinal&&result.imports[1].ordinal==13);
        CHECK(result.imports[0].slotVA==0); // actual slot zero survives
    }
    nameReadLimit=5;
    {
        auto result=run();
        CHECK(!result.complete&&result.unknownNames==1&&result.imports.size()==2);
        CHECK(result.imports[0].byOrdinal&&result.imports[0].name.empty()&&result.imports[0].ordinal==12);
    }
    nameReadLimit=SIZE_MAX;put<uint32_t>(moduleBytes,0x210,UINT32_MAX);
    {
        auto result=run();
        CHECK(!result.complete&&result.rejectedOrdinals==1&&result.imports.empty());
        // A single named hit remains unsupported without a known FILE IAT slot.
    }
    put<uint32_t>(moduleBytes,0x210,12);capture.observed={{0,8}};
    {auto result=run();CHECK(!result.complete&&result.imports.empty());}
    capture.observed={{0,16}};limits.exportReadAttempts=0;
    {auto result=run();CHECK(result.overloaded&&!result.complete&&result.readAttempts==0&&result.imports.empty());}
    limits.exportReadAttempts=262144;provider.alive=false;
    {auto result=run();CHECK(result.retired&&result.readAttempts==0&&result.imports.empty());}
}

// Minimal PE32+ export image: named direct exports and forwarders. The export
// directory spans 0x200..0x400 so forwarder strings at 0x240+ are inside it.
struct FixtureExport { std::string name; uint32_t rva = 0; std::string forwarder; };
static std::vector<uint8_t> exportModule(const std::vector<FixtureExport>& exports) {
    std::vector<uint8_t> bytes(0x2000);
    put<uint16_t>(bytes,0,0x5a4d); put<uint32_t>(bytes,60,0x80);
    put<uint32_t>(bytes,0x80,0x4550); put<uint16_t>(bytes,0x98,0x20b);
    put<uint32_t>(bytes,0x98+112,0x200); put<uint32_t>(bytes,0x98+116,0x200);
    const auto count=static_cast<uint32_t>(exports.size());
    put<uint32_t>(bytes,0x210,1); put<uint32_t>(bytes,0x214,count); put<uint32_t>(bytes,0x218,count);
    put<uint32_t>(bytes,0x21c,0x400); put<uint32_t>(bytes,0x220,0x500); put<uint32_t>(bytes,0x224,0x580);
    size_t forwarderText=0x240, nameText=0x600;
    for(uint32_t i=0;i<count;++i) {
        const auto& item=exports[i];
        uint32_t target=item.rva;
        if(!item.forwarder.empty()) {
            target=static_cast<uint32_t>(forwarderText);
            std::memcpy(bytes.data()+forwarderText,item.forwarder.c_str(),item.forwarder.size()+1);
            forwarderText+=item.forwarder.size()+1;
        }
        put<uint32_t>(bytes,0x400+i*4,target);
        put<uint32_t>(bytes,0x500+i*4,static_cast<uint32_t>(nameText)); put<uint16_t>(bytes,0x580+i*2,static_cast<uint16_t>(i));
        std::memcpy(bytes.data()+nameText,item.name.c_str(),item.name.size()+1);
        nameText+=item.name.size()+1;
    }
    return bytes;
}

static void forwarderAndStubTests() {
    UnpackLimits limits; auto ledger=MakeUnpackStorageLedger(limits); std::atomic_bool cancel{false};
    AdaptiveUnpackService projection;
    UnpackCapturedSource source; source.identity=owner(); source.file=projection.captureFile(BinaryFile{});
    source.imageRange={RuntimeVA{0},8192};
    constexpr uint64_t k32=0x20000, nt=0x40000, kb=0x60000, stubs=0x900000;
    struct Image { uint64_t base; std::vector<uint8_t> bytes; };
    std::vector<Image> images{
        {k32,exportModule({{"CreateFileA",0x1100,{}},{"HeapAlloc",0,"NTDLL.RtlAllocateHeap"},
                           {"HeapFree",0,"NTDLL.RtlFreeHeap"},{"CloseHandle",0,"api-ms-win-core-handle-l1-1-0.CloseHandle"},
                           {"LocalFree",0,"KERNELBASE.LocalFree"}})},
        {nt,exportModule({{"RtlAllocateHeap",0x1000,{}},{"RtlFreeHeap",0x1010,{}},{"NtClose",0x1020,{}},{"RtlLocalFree",0x1030,{}}})},
        {kb,exportModule({{"CloseHandle",0x1000,{}},{"LocalFree",0,"NTDLL.RtlLocalFree"}})},
    };
    std::vector<uint8_t> stubBytes(0x1000);
    // jmp rel32 -> NTDLL!NtClose
    stubBytes[0]=0xE9; put<int32_t>(stubBytes,1,static_cast<int32_t>(int64_t(nt+0x1020)-int64_t(stubs+5)));
    // mov rax, imm64; jmp rax -> KERNEL32!CreateFileA
    stubBytes[0x10]=0x48; stubBytes[0x11]=0xB8; put<uint64_t>(stubBytes,0x12,k32+0x1100); stubBytes[0x1a]=0xFF; stubBytes[0x1b]=0xE0;
    // push lo; mov dword [rsp+4], hi; ret -> NTDLL!RtlFreeHeap
    stubBytes[0x20]=0x68; put<uint32_t>(stubBytes,0x21,static_cast<uint32_t>(nt+0x1010));
    stubBytes[0x25]=0xC7; stubBytes[0x26]=0x44; stubBytes[0x27]=0x24; stubBytes[0x28]=0x04;
    put<uint32_t>(stubBytes,0x29,static_cast<uint32_t>((nt+0x1010)>>32)); stubBytes[0x2d]=0xC3;
    // jmp [rip+disp] -> pointer at 0x100 -> NTDLL!RtlAllocateHeap
    stubBytes[0x30]=0xFF; stubBytes[0x31]=0x25; put<int32_t>(stubBytes,0x32,0x100-0x36); put<uint64_t>(stubBytes,0x100,nt+0x1000);
    // endbr64; nop; REX.W jmp [rip+disp] -> pointer at 0x108 -> NTDLL!NtClose
    stubBytes[0x40]=0xF3; stubBytes[0x41]=0x0F; stubBytes[0x42]=0x1E; stubBytes[0x43]=0xFA; stubBytes[0x44]=0x90;
    stubBytes[0x45]=0x48; stubBytes[0x46]=0xFF; stubBytes[0x47]=0x25; put<int32_t>(stubBytes,0x48,0x108-0x4C); put<uint64_t>(stubBytes,0x108,nt+0x1020);
    // mov r10, imm64; jmp r10 -> KERNEL32!CreateFileA
    stubBytes[0x50]=0x49; stubBytes[0x51]=0xBA; put<uint64_t>(stubBytes,0x52,k32+0x1100); stubBytes[0x5A]=0x41; stubBytes[0x5B]=0xFF; stubBytes[0x5C]=0xE2;
    images.push_back({stubs,stubBytes});
    std::vector<UnpackModule> modules{
        {{source.identity.module.target,RuntimeVA{nt},0x2000,81},"ntdll.dll"},
        {{source.identity.module.target,RuntimeVA{k32},0x2000,82},"KERNEL32.DLL"},
        {{source.identity.module.target,RuntimeVA{kb},0x2000,83},"KERNELBASE.dll"},
    };
    bool mapCurrent=true;
    Provider provider; auto native=provider.reader();
    native.read=[&](auto,RuntimeVA at,std::span<uint8_t> out,bool) {
        for(const auto& image:images) {
            if(at.value()<image.base||at.value()-image.base>=image.bytes.size())continue;
            const auto offset=static_cast<size_t>(at.value()-image.base);
            const auto got=(std::min)(out.size(),image.bytes.size()-offset);
            std::memcpy(out.data(),image.bytes.data()+offset,got);return got;
        }
        return size_t{0};
    };
    native.query=[&](auto) {
        UnpackMemoryMap map; map.current=mapCurrent; map.complete=true;
        for(uint64_t base:{nt,k32,kb}) { auto r=region(base,0x2000); r.imageBacked=true; map.regions.push_back(r); }
        auto privateCode=region(stubs,0x1000); privateCode.privateMemory=true; map.regions.push_back(privateCode);
        auto heap=region(0x700000,0x1000); heap.executable=false; heap.privateMemory=true; map.regions.push_back(heap);
        return map;
    };
    DebugPauseIdentity pause{{11,12},1,2,3,0};
    auto slots=[](UnpackSparseCapture& capture,std::initializer_list<uint64_t> values) {
        capture.range={RuntimeVA{0},values.size()*8}; capture.bytes.resize(values.size()*8);
        capture.observed={{0,capture.bytes.size()}};
        size_t i=0; for(auto value:values) put<uint64_t>(capture.bytes,8*i++,value);
    };
    auto find=[](const UnpackImportRecovery& result,uint64_t slot)->const PeUnpackImport*{
        for(const auto& value:result.imports) if(value.slotVA==slot) return &value;
        return nullptr;
    };
    {
        // A KERNEL32 descriptor whose slots resolve into NTDLL stays one run;
        // a real NTDLL run with no common forwarding module stays NTDLL.
        UnpackSparseCapture capture; slots(capture,{k32+0x1100,nt+0x1000,nt+0x1010,0,nt+0x1020,nt+0x1000,0,kb+0x1000,k32+0x1100,0,nt+0x1030,k32+0x1100});
        auto result=RecoverUnpackImports(source,capture,modules,false,pause,native,limits,ledger,cancel);
        CHECK(result.complete&&!result.retired&&!result.overloaded);
        CHECK(result.forwarderAliases==5&&result.apiSetAliases==1&&result.unresolvedForwarders==0);
        CHECK(result.imports.size()==9);
        const auto* heapAlloc=find(result,8); const auto* heapFree=find(result,16);
        CHECK(find(result,0)&&find(result,0)->dll=="KERNEL32.DLL"&&find(result,0)->name=="CreateFileA");
        CHECK(heapAlloc&&heapAlloc->dll=="KERNEL32.DLL"&&heapAlloc->name=="HeapAlloc"&&heapAlloc->resolvedVA==nt+0x1000);
        CHECK(heapFree&&heapFree->dll=="KERNEL32.DLL"&&heapFree->name=="HeapFree");
        CHECK(find(result,32)&&find(result,32)->dll=="ntdll.dll"&&find(result,32)->name=="NtClose");
        CHECK(find(result,40)&&find(result,40)->dll=="ntdll.dll"&&find(result,40)->name=="RtlAllocateHeap");
        // API-set forwarder resolved through the unique direct CloseHandle host.
        CHECK(find(result,56)&&find(result,56)->dll=="KERNEL32.DLL"&&find(result,56)->name=="CloseHandle");
        // Chained KERNEL32 -> KERNELBASE -> NTDLL forwarder keeps the KERNEL32 identity.
        CHECK(find(result,80)&&find(result,80)->dll=="KERNEL32.DLL"&&find(result,80)->name=="LocalFree");
        CHECK(result.redirectedSlots==0&&result.stubReads==0);
    }
    {
        // Redirection stubs in private executable memory resolve to exports;
        // a non-executable heap pointer is never read as code.
        UnpackSparseCapture capture; slots(capture,{stubs+0x10,stubs+0x30,stubs+0x20,0,stubs,nt+0x1020,0,0x700000,0x700008});
        auto result=RecoverUnpackImports(source,capture,modules,false,pause,native,limits,ledger,cancel);
        CHECK(result.complete&&!result.retired);
        // Four emitted redirected slots; the jmp [rip] stub needs a second read.
        CHECK(result.redirectedSlots==4&&result.stubReads==5&&!result.stubBudgetExhausted&&!result.stubMapUnavailable);
        CHECK(find(result,0)&&find(result,0)->dll=="KERNEL32.DLL"&&find(result,0)->name=="CreateFileA"&&find(result,0)->resolvedVA==k32+0x1100);
        CHECK(find(result,8)&&find(result,8)->name=="HeapAlloc"&&find(result,8)->resolvedVA==nt+0x1000);
        CHECK(find(result,16)&&find(result,16)->name=="HeapFree");
        CHECK(find(result,32)&&find(result,32)->dll=="ntdll.dll"&&find(result,32)->name=="NtClose");
        CHECK(!find(result,56)&&!find(result,64));
    }
    {
        // CET endbr64/nop + REX.W jmp [rip+disp] and r10 trampoline stubs resolve cleanly.
        UnpackSparseCapture capture; slots(capture,{stubs+0x40,nt+0x1020,0,stubs+0x50,k32+0x1100,0});
        auto result=RecoverUnpackImports(source,capture,modules,false,pause,native,limits,ledger,cancel);
        CHECK(result.complete&&result.redirectedSlots==2&&result.imports.size()==4);
        CHECK(find(result,0)&&find(result,0)->name=="NtClose");
        CHECK(find(result,24)&&find(result,24)->name=="CreateFileA");
    }
    {
        UnpackSparseCapture capture; slots(capture,{stubs+0x10,stubs+0x30,stubs+0x20});
        UnpackLimits tight=limits; tight.stubReads=1;
        auto bounded=RecoverUnpackImports(source,capture,modules,false,pause,native,tight,ledger,cancel);
        CHECK(!bounded.overloaded&&bounded.stubBudgetExhausted&&bounded.stubReads==1&&!bounded.retired);
        CHECK(bounded.imports.empty()); // one resolved slot alone is not an IAT run
    }
    {
        UnpackSparseCapture capture; slots(capture,{stubs+0x10,stubs+0x30,stubs+0x20});
        mapCurrent=false;
        auto unmapped=RecoverUnpackImports(source,capture,modules,false,pause,native,limits,ledger,cancel);
        CHECK(!unmapped.overloaded&&unmapped.stubMapUnavailable&&unmapped.redirectedSlots==0&&unmapped.stubReads==0);
        mapCurrent=true;
    }
}

static void serviceRebuildTests() {
    Provider provider; std::vector<uint8_t> image(0x3000);
    put<uint16_t>(image,0,0x5a4d);put<uint32_t>(image,60,0x80);put<uint32_t>(image,0x80,0x4550);
    put<uint16_t>(image,0x84,0x8664);put<uint16_t>(image,0x86,2);put<uint16_t>(image,0x94,0xf0);put<uint16_t>(image,0x96,0x22);
    put<uint16_t>(image,0x98,0x20b);put<uint32_t>(image,0xa8,0x1000);put<uint64_t>(image,0xb0,0x140000000);
    put<uint32_t>(image,0xb8,0x1000);put<uint32_t>(image,0xbc,0x200);put<uint32_t>(image,0xd0,0x3000);put<uint32_t>(image,0xd4,0x400);
    put<uint16_t>(image,0xdc,3);put<uint32_t>(image,0x104,16);
    for(size_t i=0;i<2;++i) { const size_t at=0x188+i*40;
        std::memcpy(image.data()+at,i?".data":".text",5);put<uint32_t>(image,at+8,0x1000);
        put<uint32_t>(image,at+12,0x1000+i*0x1000);put<uint32_t>(image,at+16,0x1000);put<uint32_t>(image,at+20,0x1000+i*0x1000);
        put<uint32_t>(image,at+36,i?0xc0000040:0x60000020); }
    image[0x1000]=0xc3; provider.regions={region(0,image.size())};
    AdaptiveUnpackService service; auto ledger=AdaptiveUnpackTestAccess::ledger(service);
    auto source=std::make_shared<UnpackCapturedSource>();source->identity=owner(0,image.size());
    source->file=service.captureFile(BinaryFile{});source->identity.imageRevision=source->file->imageRevision();source->imageRange={RuntimeVA{0},image.size()};
    bool pauseCurrent=true;
    auto native=provider.reader();native.pauseCurrent=[&](auto){return pauseCurrent;};
    native.read=[&](auto,RuntimeVA at,std::span<uint8_t> bytes,bool) {
        ++provider.reads;if(at.value()>=image.size())return size_t{0};
        const auto got=(std::min)({bytes.size(),image.size()-static_cast<size_t>(at.value()),provider.maximumRead});
        std::memcpy(bytes.data(),image.data()+at.value(),got);return got;
    };
    CHECK(service.begin(source,native));const auto exact=source->identity;
    // Mutable caller aliases cannot rewrite the immutable admitted evidence.
    ++source->identity.request;CHECK(UnpackSourceMatches(service.source()->identity,exact));source->identity=exact;
    CHECK(service.observe(0,false));wait(service,exact);CHECK(service.observation());
    DebugPauseIdentity pause{{11,12},1,2,3,0};
    CHECK(service.rebuild(pause,RuntimeVA{0x1000},true,{},0));wait(service,exact);
    const auto held=service.artifact();CHECK(held&&held->rebuilt.success&&held->capture->range.base==RuntimeVA{0});
    if(!held)return;
    // Worker completion is insufficient: the exact pause must still own final adoption.
    CHECK(service.rebuild(pause,RuntimeVA{0x1000},true,{},1));
    for(int i=0;i<10000&&!AdaptiveUnpackTestAccess::ready(service);++i)std::this_thread::sleep_for(std::chrono::milliseconds(1));
    CHECK(AdaptiveUnpackTestAccess::ready(service));pauseCurrent=false;
    failAllocation=0;service.pump(&exact);failAllocation=-1;
    CHECK(!service.active()&&service.status()==UnpackWorkStatus::Retired&&service.artifact()==held);
    pauseCurrent=true;CHECK(service.begin(source,native));CHECK(service.observe(0,false));wait(service,exact);
    provider.mapComplete=false;
    CHECK(service.rebuild(pause,RuntimeVA{0x1000},true,{},2));wait(service,exact);
    CHECK(service.artifact()&&!service.artifact()->rebuilt.success&&service.artifact()->rebuilt.repairs.failureArtifactOnly);
    CHECK(service.artifact()->capture->covers(0,image.size())&&!service.artifact()->capture->mapComplete);
    // Fully read zero and partially read bytes remain distinct through runnable downgrade.
    provider.mapComplete=true;provider.maximumRead=0x2000;
    CHECK(service.rebuild(pause,RuntimeVA{0x1000},true,{},3));wait(service,exact);
    CHECK(service.artifact()&&!service.artifact()->rebuilt.success&&!service.artifact()->capture->covers(0x2000,1));
    provider.maximumRead=SIZE_MAX;CHECK(service.observe(5,false));
    for(int i=0;i<10000&&!AdaptiveUnpackTestAccess::ready(service);++i)std::this_thread::sleep_for(std::chrono::milliseconds(1));
    failAllocation=0;service.pump(&exact);failAllocation=-1;
    CHECK(service.active()&&service.observation()&&service.observation()->capture->covers(0,image.size()));
    auto changed=exact;changed.decoder.arch=changed.decoder.arch==Arch::X86?Arch::X64:Arch::X86;
    service.pump(&changed);CHECK(!service.active());
    service.close();CHECK(UnpackRetainedImageBytes(ledger)>0&&held->capture->bytes==image);
    // Retained result leases remain accounted after service closure.
    CHECK(UnpackRetainedMetadataBytes(ledger)>0);
    UnpackLimits limits;std::atomic_bool cancelled{false};auto directLedger=MakeUnpackStorageLedger(limits);
    UnpackCaptureRequest external{exact,{RuntimeVA{0},image.size()},pause,true,RuntimeVA{0x1000}};
    put<uint32_t>(image,0xd0,0x2000);
    auto narrowed=CaptureUnpackMemory(external,native,limits,directLedger,cancelled);
    CHECK(narrowed->range.base==RuntimeVA{0}&&narrowed->range.size==0x2000&&narrowed->covers(0,0x2000));
    UnpackLimits narrow; narrow.rebuildWorkspaceBytes=1u<<20;
    AdaptiveUnpackService bounded(narrow);auto boundedSource=std::make_shared<UnpackCapturedSource>(*source);
    boundedSource->file=bounded.captureFile(BinaryFile{});
    CHECK(bounded.begin(boundedSource,native)&&bounded.observe(0,false));wait(bounded,exact);
    CHECK(bounded.rebuild(pause,RuntimeVA{0x1000},true,{},4));wait(bounded,exact);
    CHECK(!bounded.active()&&bounded.status()==UnpackWorkStatus::Overloaded&&!bounded.artifact());
    auto partialNative=native;partialNative.samples=[](auto target){UnpackThreadSamples value;value.current=true;value.count=2;value.limited=true;
        value.rows[0]={{target,2,3},{},true,false};value.rows[1]={{target,3,4},{},false,true};return value;};
    CHECK(bounded.begin(boundedSource,partialNative)&&bounded.observe(0,false));wait(bounded,exact);
    CHECK(bounded.observation()&&bounded.observation()->status==UnpackWorkStatus::Partial&&bounded.observation()->invalidThreads==1&&bounded.observation()->threadLimitReached&&bounded.observation()->suspensionRetained);
    partialNative.samples=[](auto){UnpackThreadSamples value;value.current=true;return value;};
    CHECK(bounded.begin(boundedSource,partialNative)&&bounded.observe(0,false));wait(bounded,exact);
    CHECK(bounded.status()==UnpackWorkStatus::NoContext&&!bounded.observation());
    // Exact budget exhaustion at the end of one section must report the
    // untouched following section, rather than silently calling imports complete.
    put<uint32_t>(image,0xd0,0x3000);BinaryFile mapped;
    CHECK(mapped.loadFromMemory(image,0,"projection.exe"));auto projection=service.captureFile(mapped);
    CHECK(projection&&projection->sections().size()==2&&projection->path()==mapped.path()&&projection->imageBase()==mapped.imageBase());
    auto projectedSource=*source;projectedSource.file=projection;projectedSource.path=projection->path();projectedSource.identity.imageRevision=projection->imageRevision();
    UnpackSparseCapture sparse;sparse.range={RuntimeVA{0},image.size()};sparse.bytes=image;sparse.observed={{0,image.size()}};
    auto scanLimits=limits;scanLimits.importScanBytes=0x1000;
    const auto exhausted=RecoverUnpackImports(projectedSource,sparse,{},true,pause,native,scanLimits,directLedger,cancelled);
    CHECK(exhausted.overloaded&&!exhausted.complete&&exhausted.imports.empty());
    AdaptiveUnpackService scanBounded(scanLimits);auto scanSource=std::make_shared<UnpackCapturedSource>(projectedSource);
    scanSource->file=scanBounded.captureFile(mapped);
    CHECK(scanBounded.begin(scanSource,native)&&scanBounded.observe(0,false));wait(scanBounded,scanSource->identity);
    CHECK(scanBounded.rebuild(pause,RuntimeVA{0x1000},true,{},0));wait(scanBounded,scanSource->identity);
    CHECK(scanBounded.artifact()&&scanBounded.artifact()->status==UnpackWorkStatus::Partial);
    CHECK(scanBounded.artifact()&&scanBounded.artifact()->report.find("import budget exhausted: yes")!=std::string::npos);
    CHECK(scanBounded.artifact()&&scanBounded.artifact()->report.find("import read attempts: 0")!=std::string::npos);
    mapped.clear();CHECK(projection->sections().size()==2&&projection->path()=="projection.exe"&&projection->sections()[1].rva==0x2000);
    auto invalid=native;invalid.read=[](auto,auto,std::span<uint8_t> bytes,bool){return bytes.size()+1;};
    CHECK(CaptureUnpackMemory(external,invalid,limits,directLedger,cancelled)->status==UnpackWorkStatus::Failed);
}
int main() {
    UnpackLimits limits;
    std::atomic_bool cancelled{false};
    auto ledger = MakeUnpackStorageLedger(limits);
    UnpackCaptureRequest request{owner(), {RuntimeVA{0},8192}};
    {
        Provider provider;
        auto result = CaptureUnpackMemory(request, provider.reader(), limits, ledger, cancelled);
        CHECK(result->status == UnpackWorkStatus::Ready);
        CHECK(result->observedBytes == 8192 && result->covers(0,8192));
        CHECK(result->bytes[0] == 0 && result->validPages[0] && result->validPages[1]);
        CHECK(provider.reads == 1 && provider.queries == 2);
        CHECK(UnpackRetainedImageBytes(ledger) == result->bytes.capacity());
    }
    CHECK(UnpackRetainedImageBytes(ledger) == 0 && UnpackRetainedMetadataBytes(ledger) == 0);
    {
        Provider provider; provider.regions = {region(0,4096),region(2048,4096),region(6144,2048)};
        provider.maximumRead = 4096;
        auto result = CaptureUnpackMemory(request, provider.reader(), limits, ledger, cancelled);
        CHECK(result->status == UnpackWorkStatus::Partial && result->observedBytes == 4096);
        CHECK(result->validPages[0] && !result->validPages[1]);
        CHECK(provider.reads == 1); // overlapping/adjacent requests were unioned
        CHECK(!result->covers(4096,1) && result->covers(4095,1));
    }
    {
        Provider provider; provider.mapComplete = false;
        auto result = CaptureUnpackMemory(request, provider.reader(), limits, ledger, cancelled);
        CHECK(result->status == UnpackWorkStatus::Partial && !result->mapComplete && result->covers(0,8192));
    }
    {
        Provider provider; provider.maximumRead = 0;
        auto result = CaptureUnpackMemory(request, provider.reader(), limits, ledger, cancelled);
        CHECK(result->status == UnpackWorkStatus::NoBytes && result->readAttempts == 1 && result->failedReads == 1);
        CHECK(!result->covers(0,1) && !result->validPages[0]);
    }
    for (int phase = 0; phase < 3; ++phase) {
        Provider provider;
        if (phase == 0) provider.alive = false;
        if (phase == 1) provider.retireAt = 1;
        if (phase == 2) provider.remapAt = 2;
        auto result = CaptureUnpackMemory(request, provider.reader(), limits, ledger, cancelled);
        CHECK(result->status == UnpackWorkStatus::Retired && result->observed.empty());
        if (phase == 0) CHECK(provider.reads == 0 && provider.queries == 0);
    }
    {
        Provider provider; provider.regions = {region(UINT64_MAX,1)};
        auto last = request; last.source = owner(UINT64_MAX,1); last.range = {RuntimeVA{UINT64_MAX},1};
        auto result = CaptureUnpackMemory(last, provider.reader(), limits, ledger, cancelled);
        CHECK(result->status == UnpackWorkStatus::Ready && result->covers(0,1));
        last.range.size = 2; const auto before = provider.reads, beforeQueries = provider.queries;
        result = CaptureUnpackMemory(last, provider.reader(), limits, ledger, cancelled);
        CHECK(result->status == UnpackWorkStatus::InvalidRequest && provider.reads == before && provider.queries == beforeQueries);
    }
    {
        Provider provider; auto outside = request;
        outside.externalAllocation = true; outside.pause = {{11,12},1,2,3,0}; outside.selectedOep = RuntimeVA{0};
        auto result = CaptureUnpackMemory(outside, provider.reader(), limits, ledger, cancelled);
        CHECK(result->status == UnpackWorkStatus::Ready && result->range.base == RuntimeVA{0});
        provider.regions[0].allocationBaseKnown = false;
        result = CaptureUnpackMemory(outside, provider.reader(), limits, ledger, cancelled);
        CHECK(result->status == UnpackWorkStatus::InvalidRequest);
    }
    {
        Provider provider; auto low = limits; low.retainedImageBytes = 16000;
        auto smallLedger = MakeUnpackStorageLedger(low);
        auto result = CaptureUnpackMemory(request, provider.reader(), low, smallLedger, cancelled);
        CHECK(result->status == UnpackWorkStatus::Overloaded && provider.reads == 0);
    }
    {
        Provider provider;
        auto source = std::make_shared<UnpackCapturedSource>(); source->identity = request.source;
        AdaptiveUnpackService service;
        source->file = service.captureFile(BinaryFile{}); source->imageRange = request.range;
        source->identity.imageRevision=source->file->imageRevision();
        CHECK(service.begin(source, provider.reader()));
        CHECK(service.observe(0,false)); CHECK(!service.observe(1,false)); wait(service, source->identity);
        CHECK(service.observation() && service.observation()->report.status.totalSamples == 1);
        CHECK(service.observation() && service.observation()->report.samples.size()==1 && service.observation()->report.samples[0].imageEntropy==0);
        CHECK(service.observation()->previousRip == 0 && service.observation()->hasPreviousRip);
        auto held = service.observation();
        CHECK(service.observe(1,false)); auto stale = source->identity; ++stale.imageRevision;
        wait(service, stale);
        CHECK(service.status() == UnpackWorkStatus::Retired && service.observation() == held);
        CHECK(!service.observe(2,false));
    }
    {
        Provider provider;provider.maximumRead=0;
        AdaptiveUnpackService service;auto source=std::make_shared<UnpackCapturedSource>();source->identity=request.source;
        source->file=service.captureFile(BinaryFile{});source->identity.imageRevision=source->file->imageRevision();source->imageRange=request.range;
        CHECK(service.begin(source,provider.reader())&&service.observe(0,false));wait(service,source->identity);
        // No observed byte means unavailable evidence, never a zero-entropy sample.
        CHECK(service.status()==UnpackWorkStatus::NoBytes&&!service.observation());
        provider.maximumRead=SIZE_MAX;CHECK(service.observe(1,false));wait(service,source->identity);
        const auto known=service.observation();CHECK(known&&known->report.status.totalSamples==1);
        provider.maximumRead=0;CHECK(service.observe(2,false));wait(service,source->identity);
        CHECK(service.status()==UnpackWorkStatus::NoBytes&&service.observation()==known&&known->report.status.totalSamples==1);
    }
    {
        Provider provider;auto native=provider.reader();
        native.read=[](auto,auto,std::span<uint8_t> bytes,bool){const auto got=(std::min)(bytes.size(),size_t{256});
            for(size_t i=0;i<got;++i)bytes[i]=static_cast<uint8_t>(i);return got;};
        AdaptiveUnpackService service;auto source=std::make_shared<UnpackCapturedSource>();source->identity=request.source;
        source->file=service.captureFile(BinaryFile{});source->identity.imageRevision=source->file->imageRevision();source->imageRange=request.range;
        CHECK(service.begin(source,native)&&service.observe(0,false));wait(service,source->identity);
        const auto evidence=service.observation();CHECK(evidence&&evidence->capture->observedBytes==256&&!evidence->capture->validPages[0]);
        CHECK(evidence&&evidence->report.samples.size()==1&&evidence->report.samples[0].imageEntropy>7.99&&evidence->report.samples[0].imageEntropy<8.01);
    }
    {
        size_t faults=0;
        for(ptrdiff_t fail=0;fail<128;++fail) {
            Provider provider; auto native=provider.reader();
            failAllocation=fail;
            try { auto result=CaptureUnpackMemory(request,native,limits,ledger,cancelled); failAllocation=-1;
                CHECK(result->status==UnpackWorkStatus::Ready); break;
            } catch(const std::bad_alloc&) {failAllocation=-1;++faults;}
            CHECK(UnpackRetainedImageBytes(ledger)==0&&UnpackRetainedMetadataBytes(ledger)==0);
        }
        CHECK(faults>=8); std::printf("capture preparation faults: %zu\n",faults);
    }
    {
        Provider provider;
        auto source=std::make_shared<UnpackCapturedSource>();source->identity=request.source;
        AdaptiveUnpackService service;source->file=service.captureFile(BinaryFile{});source->imageRange=request.range;
        source->identity.imageRevision=source->file->imageRevision();CHECK(service.begin(source,provider.reader()));
        for(int phase:{0,1}) {
            ds::test::OwnedTaskGate gate;gate.failLaunch=phase;gate.launchBadAlloc=true;
            AdaptiveUnpackTestAccess::hooks(service,gate.hooks(false));
            CHECK(!service.observe(0,false)&&!service.busy()&&service.active()&&UnpackSourceMatches(service.source()->identity,source->identity)&&provider.reads==0);
        }
        ds::test::OwnedTaskGate gate;AdaptiveUnpackTestAccess::hooks(service,gate.hooks());
        CHECK(service.observe(0,false)&&gate.waitEntered());
        service.retire();CHECK(service.busy()&&!service.active()&&!service.begin(source,provider.reader()));
        gate.release();wait(service,source->identity);CHECK(!service.observation()&&provider.reads==0);
        CHECK(service.begin(source,provider.reader()));
        ds::test::OwnedTaskGate failure;failure.failWork=true;failure.released=true;
        AdaptiveUnpackTestAccess::hooks(service,failure.hooks());
        CHECK(service.observe(0,false));wait(service,source->identity);
        CHECK(service.status()==UnpackWorkStatus::Failed&&!service.active()&&!service.observation());
    }
    {
        Provider provider;auto source=std::make_shared<UnpackCapturedSource>();source->identity=request.source;
        auto service=std::make_unique<AdaptiveUnpackService>();source->file=service->captureFile(BinaryFile{});source->imageRange=request.range;
        source->identity.imageRevision=source->file->imageRevision();CHECK(service->begin(source,provider.reader()));
        ds::test::OwnedTaskGate gate;AdaptiveUnpackTestAccess::hooks(*service,gate.hooks());
        CHECK(service->observe(0,false)&&gate.waitEntered());
        std::atomic_bool started=false,closed=false;
        std::thread closer([owned=std::move(service),&started,&closed]()mutable{started=true;owned.reset();closed=true;});
        while(!started)std::this_thread::yield();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));CHECK(!closed);
        gate.release();closer.join();CHECK(closed);
    }
    importTests();
    forwarderAndStubTests();
    serviceRebuildTests();
    std::printf("adaptive_unpack_test: %d failures\n", failures);
    return failures ? 1 : 0;
}
