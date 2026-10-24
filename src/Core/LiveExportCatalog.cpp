#include "LiveExportCatalog.h"
#include "Demangle.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>
#include <type_traits>

namespace ds {
const char* LiveExportStatusText(LiveExportStatus value) noexcept {
    switch (value) {
    case LiveExportStatus::Missing: return "Exports not requested";
    case LiveExportStatus::Queued: return "Exports queued";
    case LiveExportStatus::Reading: return "Reading exports";
    case LiveExportStatus::Complete: return "Exports ready";
    case LiveExportStatus::Empty: return "No named exports";
    case LiveExportStatus::Partial: return "Partial export names";
    case LiveExportStatus::Unavailable: return "Export memory unavailable";
    case LiveExportStatus::Invalid: return "Invalid export metadata";
    case LiveExportStatus::Retired: return "Export owner changed";
    case LiveExportStatus::Cancelled: return "Export read cancelled";
    case LiveExportStatus::Budget: return "Export budget reached; partial results";
    case LiveExportStatus::Failed: return "Export worker failed";
    case LiveExportStatus::Busy: return "Export queue/cache full";
    }
    return "Export state unavailable";
}
namespace {
constexpr size_t pageBytes = 4096;
LiveExportLimits bounded(LiveExportLimits limits) noexcept {
    limits.pageSlots=(std::min)(limits.pageSlots,size_t(64));
    limits.readAttempts=(std::min)(limits.readAttempts,size_t(8192));
    limits.readBytes=(std::min)(limits.readBytes,uint64_t(32u*1024u*1024u));
    limits.namedEntries=(std::min)(limits.namedEntries,size_t(100000));
    limits.functionEntries=(std::min)(limits.functionEntries,size_t(200000));
    limits.catalogBytes=(std::min)(limits.catalogBytes,size_t(64u*1024u*1024u));
    limits.cacheBytes=(std::min)(limits.cacheBytes,size_t(64u*1024u*1024u));
    limits.cacheSlots=(std::min)(limits.cacheSlots,size_t(64));
    limits.queuedRequests=(std::min)(limits.queuedRequests,size_t(16));
    return limits;
}
struct Page { uint64_t offset = UINT64_MAX; std::vector<uint8_t> bytes; };
size_t requestBytes(const LiveExportRequest& request) noexcept {
    return sizeof(request) + request.moduleName.capacity() + 1;
}
size_t catalogBytes(const LiveExportCatalog& result) noexcept {
    size_t total = sizeof(result) + result.owner.moduleName.capacity() + 1 +
        result.entries.capacity() * sizeof(LiveExportEntry);
    // Count small-string storage conservatively as well: this never understates
    // retention and does not rely on a particular standard library's SSO ABI.
    for (const auto& row : result.entries)
        total += row.rawName.capacity() + row.name.capacity() + row.lower.capacity() + 3;
    return total;
}
struct Parser {
    LiveExportCatalog& out;
    const LiveExportReader& reader;
    std::stop_token stop;
    LiveExportLimits limits;
    std::array<Page,64> pages;
    size_t next = 0, retainedStrings = 0;
    bool budget = false, retired = false, cancelled = false, invalidCount = false;
    bool current() {
        if (stop.stop_requested()) { cancelled = true; return false; }
        if (!reader.current(out.owner.module)) { retired = true; return false; }
        return true;
    }
    bool contains(uint64_t offset, size_t length) const noexcept {
        return offset < out.owner.module.size && length <= out.owner.module.size - offset;
    }
    const Page* page(uint64_t offset) {
        if (!current()) return nullptr;
        const uint64_t base = offset - offset % pageBytes;
        for (const auto& page : pages) if (page.offset == base) return &page;
        const size_t wanted = static_cast<size_t>((std::min)(uint64_t(pageBytes), out.owner.module.size - base));
        if (out.readAttempts >= limits.readAttempts || wanted > limits.readBytes - out.attemptedBytes) {
            budget = true; return nullptr;
        }
        ++out.readAttempts; out.attemptedBytes += wanted;
        auto result = ReadOwnedModulePrefix(
            OwnedModuleReadRequest{out.owner.module, RuntimeVA{out.owner.module.base.value()+base}, wanted},
            reader.current, reader.read, [&]{ return stop.stop_requested(); },
            [](size_t,size_t){}, pageBytes, pageBytes);
        if (result.status == OwnedModuleReadStatus::Retired) { retired=true; return nullptr; }
        if (result.status == OwnedModuleReadStatus::Cancelled) { cancelled=true; return nullptr; }
        if (result.status == OwnedModuleReadStatus::InvalidReadCount) { invalidCount=true; return nullptr; }
        out.observedBytes += result.bytes.size();
        auto& destination = pages[next++ % limits.pageSlots];
        destination.offset = base; destination.bytes = std::move(result.bytes);
        return &destination;
    }
    size_t prefix(uint64_t offset, std::span<uint8_t> bytes) {
        if (bytes.empty() || !contains(offset,bytes.size())) return 0;
        size_t copied=0;
        while(copied<bytes.size()) {
            const auto* source=page(offset+copied); if(!source) break;
            const size_t within=static_cast<size_t>((offset+copied)%pageBytes);
            if(within>=source->bytes.size()) break;
            const size_t count=(std::min)(source->bytes.size()-within,bytes.size()-copied);
            std::memcpy(bytes.data()+copied,source->bytes.data()+within,count); copied+=count;
            if(within+count<pageBytes && copied<bytes.size()) break;
        }
        return copied;
    }
    template<class T> bool scalar(uint64_t offset,T& value) {
        return prefix(offset,{reinterpret_cast<uint8_t*>(&value),sizeof(value)})==sizeof(value);
    }
    template<class T> bool table(uint64_t offset,size_t count,std::vector<T>& values) {
        if(count>SIZE_MAX/sizeof(T)||!contains(offset,count*sizeof(T)))return false;
        values.resize(count);
        return prefix(offset,{reinterpret_cast<uint8_t*>(values.data()),count*sizeof(T)})==count*sizeof(T);
    }
    bool append(LiveExportEntry row) {
        size_t capacity=out.entries.capacity();
        if(out.entries.size()==capacity) capacity=(std::min)(limits.namedEntries,(std::max)(size_t(16),capacity+capacity/2));
        const size_t addedStrings=row.rawName.capacity()+row.name.capacity()+row.lower.capacity()+3;
        // Each row contributes its actual retained string capacities once.
        // Rescanning the previous rows here makes the admitted100k-name case
        // quadratic, despite the bounded read count and worker ownership.
        const size_t retained=sizeof(out)+out.owner.moduleName.capacity()+1+
            capacity*sizeof(LiveExportEntry)+retainedStrings+addedStrings;
        if(retained>limits.catalogBytes) {budget=true;return false;}
        if(capacity>out.entries.capacity())out.entries.reserve(capacity);
        out.entries.push_back(std::move(row));retainedStrings+=addedStrings;return true;
    }
    LiveExportStatus parse() {
        if(!out.owner.valid()||!reader.current||!reader.read) return LiveExportStatus::Invalid;
        if(!current())return LiveExportStatus::Retired;
        if(!limits.pageSlots||limits.pageSlots>pages.size()||!limits.namedEntries||!limits.functionEntries||
            !limits.readAttempts||!limits.readBytes||catalogBytes(out)>limits.catalogBytes) {
            budget=true;return LiveExportStatus::Budget;
        }
        uint16_t mz=0,magic=0,optionalSize=0;uint32_t peOffset=0,signature=0;
        if(!scalar(0,mz)||!scalar(0x3c,peOffset))return LiveExportStatus::Unavailable;
        if(mz!=0x5a4d||peOffset>0x1000)return LiveExportStatus::Invalid;
        if(!scalar(peOffset,signature)||!scalar(uint64_t(peOffset)+20,optionalSize)||
            !scalar(uint64_t(peOffset)+24,magic))return LiveExportStatus::Unavailable;
        if(signature!=0x4550||(magic!=0x20b&&magic!=0x10b))return LiveExportStatus::Invalid;
        const uint64_t directoryOffset=magic==0x20b?112:96;
        if(optionalSize<directoryOffset+8)return LiveExportStatus::Invalid;
        uint32_t directoryCount=0,exportRva=0,exportSize=0;
        if(!scalar(uint64_t(peOffset)+24+directoryOffset-4,directoryCount))return LiveExportStatus::Unavailable;
        if(!directoryCount)return LiveExportStatus::Empty;
        if(!scalar(uint64_t(peOffset)+24+directoryOffset,exportRva)||
            !scalar(uint64_t(peOffset)+28+directoryOffset,exportSize))return LiveExportStatus::Unavailable;
        if(!exportRva||!exportSize)return LiveExportStatus::Empty;
        if(exportSize<40||!contains(exportRva,exportSize))return LiveExportStatus::Invalid;
        std::array<uint32_t,10> directory{};
        if(prefix(exportRva,{reinterpret_cast<uint8_t*>(directory.data()),40})!=40)return LiveExportStatus::Unavailable;
        const size_t functions=(std::min)(size_t(directory[5]),limits.functionEntries);
        const size_t names=(std::min)(size_t(directory[6]),limits.namedEntries);
        if(!directory[5]||!directory[6])return LiveExportStatus::Empty;
        budget=directory[5]>limits.functionEntries||directory[6]>limits.namedEntries;
        std::vector<uint32_t> addresses,nameRvas;std::vector<uint16_t> ordinals;
        if(!table(directory[7],functions,addresses)||!table(directory[8],names,nameRvas)||
            !table(directory[9],names,ordinals))return LiveExportStatus::Unavailable;
        for(size_t i=0;i<names;++i) {
            if(!current())break;
            const auto ordinal=ordinals[i];
            if(ordinal>=addresses.size()){++out.invalidRows;continue;}
            const uint32_t rva=addresses[ordinal];
            if(!rva)continue; // EAT zero is a documented absent export, not an unread value.
            if(rva>=exportRva&&uint64_t(rva)-exportRva<exportSize)continue;
            if(!contains(rva,1)||!contains(nameRvas[i],1)){++out.invalidRows;continue;}
            std::array<uint8_t,127> raw{};
            const size_t want=static_cast<size_t>((std::min)(uint64_t(raw.size()),out.owner.module.size-nameRvas[i]));
            const size_t got=prefix(nameRvas[i],std::span<uint8_t>{raw.data(),want});
            if(!got){++out.unavailableNames;if(budget||retired||cancelled||invalidCount)break;continue;}
            const auto end=std::find(raw.begin(),raw.begin()+got,uint8_t(0));
            const size_t length=static_cast<size_t>(end-raw.begin());
            if(!length)continue;
            LiveExportEntry row; row.address=RuntimeVA{out.owner.module.base.value()+rva};
            row.rawName.assign(reinterpret_cast<const char*>(raw.data()),length);
            row.completeName=length<got;
            if(!row.completeName)++out.incompleteNames;
            // An incomplete prefix is useful display evidence, but must not be
            // interpreted as a complete mangled name or fabricated terminator.
            const auto label=row.completeName?DemangleSymbol(row.rawName).label:row.rawName;
            row.name=out.owner.moduleName+"."+label;
            if(!row.completeName)row.name+=" [partial]";
            row.lower=row.name;
            std::transform(row.lower.begin(),row.lower.end(),row.lower.begin(),[](unsigned char c){return char(std::tolower(c));});
            if(!append(std::move(row)))break;
        }
        if(!current())return LiveExportStatus::Retired;
        std::sort(out.entries.begin(),out.entries.end(),[](const auto& a,const auto& b){
            return a.address<b.address||(a.address==b.address&&a.rawName<b.rawName);
        });
        return out.unavailableNames||out.incompleteNames||out.invalidRows?LiveExportStatus::Partial:
            out.entries.empty()?LiveExportStatus::Empty:LiveExportStatus::Complete;
    }
};
}
std::shared_ptr<const LiveExportCatalog> ReadLiveExportCatalog(LiveExportRequest request,
        const LiveExportReader& reader,std::stop_token stop,LiveExportLimits limits) {
    // Do not retain an arbitrarily reserved caller string in an otherwise tiny
    // request. Its accepted text is bounded; the worker owns a compact copy.
    if(request.moduleName.size()<=4096&&request.moduleName.capacity()>4096)
        request.moduleName=std::string(request.moduleName.data(),request.moduleName.size());
    auto result=std::make_shared<LiveExportCatalog>();result->owner=std::move(request);
    Parser parser{*result,reader,stop,bounded(limits)};result->status=parser.parse();
    if(parser.cancelled)result->status=LiveExportStatus::Cancelled;
    else if(parser.retired)result->status=LiveExportStatus::Retired;
    else if(parser.invalidCount)result->status=LiveExportStatus::Failed;
    else if(parser.budget)result->status=LiveExportStatus::Budget;
    if(parser.cancelled||parser.retired||parser.invalidCount)std::vector<LiveExportEntry>().swap(result->entries);
    result->retainedBytes=catalogBytes(*result);
    const char* message=LiveExportStatusText(result->status);
    std::strncpy(result->diagnostic.data(),message,result->diagnostic.size()-1);
    return result;
}

LiveExportService::LiveExportService(LiveExportLimits limits):limits_(bounded(limits)){}
LiveExportService::~LiveExportService(){retire();task_.join();}
void LiveExportService::close(){retire();task_.join();if(task_.valid()){try{(void)task_.get();}catch(...){++failedWorkers_;}}active_.reset();}
void LiveExportService::bind(const LiveExportScope& scope) noexcept {
    if(scope_==scope)return;
    retire();scope_=scope;
}
void LiveExportService::retire() noexcept {
    cancellation_.request_stop();
    for(auto& job:queue_)job.reset();queueSize_=0;
    for(auto& item:cache_)if(item.owner){item.retired=true;item.status=LiveExportStatus::Retired;}
    scope_={};++revision_;sweep();
}
size_t LiveExportService::retainedBytes() const noexcept {
    size_t total=sizeof(*this);
    for(const auto& item:cache_) {
        if(item.owner)total+=item.owner->moduleName.capacity()+1;
        if(item.catalog)total+=item.catalog->retainedBytes;
    }
    for(const auto& job:queue_)if(job)total+=requestBytes(job->request);
    return total;
}
void LiveExportService::sweep() noexcept {
    for(auto& item:cache_)if(item.retired&&(!item.catalog||item.catalog.use_count()==1))item=Slot{};
}
LiveExportService::Slot* LiveExportService::slot(const LiveExportRequest& request) noexcept {
    for(auto& item:cache_)if(item.owner&&!item.retired&&SameLiveExportSource(*item.owner,request))return &item;
    return nullptr;
}
LiveExportObservation LiveExportService::find(const LiveExportRequest& request) noexcept {
    if(scope_!=request.scope)return {LiveExportStatus::Retired};
    if(auto* item=slot(request)){item->used=++use_;return {item->status,item->catalog,item->owner->request};}
    return {};
}
bool LiveExportService::owns(const LiveExportRequest& request) const noexcept {
    if(scope_!=request.scope)return false;
    for(const auto& item:cache_)if(item.owner&&!item.retired&&item.catalog&&
        item.owner->request==request.request&&SameLiveExportSource(*item.owner,request))return true;
    return false;
}
LiveExportObservation LiveExportService::request(LiveExportRequest request,const LiveExportReader& reader) {
    if(!request.valid()||!reader.current||!reader.read)return {LiveExportStatus::Invalid};
    if(nextRequest_==UINT64_MAX)return {LiveExportStatus::Busy};
    if(scope_!=request.scope)return {LiveExportStatus::Retired};
    if(auto existing=find(request);existing.status!=LiveExportStatus::Missing)return existing;
    sweep();
    if(queueSize_>=(std::min)(queue_.size(),limits_.queuedRequests))return {LiveExportStatus::Busy};
    Slot* destination=nullptr;
    for(size_t i=0;i<(std::min)(cache_.size(),limits_.cacheSlots);++i)if(!cache_[i].owner){destination=&cache_[i];break;}
    if(!destination)for(size_t i=0;i<(std::min)(cache_.size(),limits_.cacheSlots);++i){auto& item=cache_[i];
        // Failure/partial/budget observations remain terminal until explicit
        // retry or owner retirement. LRU churn must not restart failed I/O.
        if((item.status==LiveExportStatus::Complete||item.status==LiveExportStatus::Empty)&&
           (!item.catalog||item.catalog.use_count()==1)&&(!destination||item.used<destination->used))destination=&item;
    }
    if(!destination)return {LiveExportStatus::Busy};
    request.request=nextRequest_+1;
    Slot prepared;prepared.owner=request;prepared.status=LiveExportStatus::Queued;prepared.used=use_+1;
    Job preparedJob{std::move(request),reader};
    const size_t removed=(destination->owner?destination->owner->moduleName.capacity()+1:0)+
        (destination->catalog?destination->catalog->retainedBytes:0);
    if(retainedBytes()-removed+prepared.owner->moduleName.capacity()+1+requestBytes(preparedJob.request)>limits_.cacheBytes)
        return {LiveExportStatus::Busy};
    // All fallible copies precede publication, including callback captures.
    static_assert(std::is_nothrow_move_assignable_v<Slot>);
    static_assert(std::is_nothrow_move_constructible_v<Job>);
    *destination=std::move(prepared);queue_[queueSize_++].emplace(std::move(preparedJob));
    ++nextRequest_;++use_;++revision_;startNext();
    return {destination->status,destination->catalog,destination->owner->request};
}
void LiveExportService::startNext() noexcept {
    if(task_.valid()||!queueSize_)return;
    auto& queued=*queue_[0];auto* destination=slot(queued.request);
    try {
        auto active=queued.request;auto job=queued;std::stop_source cancellation;
        const auto token=cancellation.get_token();const auto limits=limits_;
        if(!task_.start([job=std::move(job),token,limits]()mutable{
            return ReadLiveExportCatalog(std::move(job.request),job.reader,token,limits);
        }))return;
        active_.emplace(std::move(active));cancellation_=std::move(cancellation);
        if(destination)destination->status=LiveExportStatus::Reading;
    }catch(...){++failedWorkers_;if(destination)destination->status=LiveExportStatus::Failed;}
    for(size_t i=1;i<queueSize_;++i)queue_[i-1]=std::move(queue_[i]);
    queue_[--queueSize_].reset();++revision_;
}
void LiveExportService::poll(const std::function<bool(const LiveExportRequest&)>& current) noexcept {
    if(task_.ready()) {
        std::shared_ptr<const LiveExportCatalog> result;
        bool failed=false;try{result=task_.get();}catch(...){failed=true;++failedWorkers_;}
        auto active=std::move(active_);active_.reset();
        bool valid=false;
        try{valid=active&&current&&current(*active)&&scope_==active->scope;}catch(...){valid=false;}
        // The borrowed validator may retire/rebind this service. Re-find only
        // after it returns; never publish through a pre-callback slot reference.
        auto* destination=active?slot(*active):nullptr;
        if(destination&&destination->owner->request==active->request) {
            if(!valid){destination->retired=true;destination->status=LiveExportStatus::Retired;}
            else if(failed||!result||result->owner.request!=active->request||!SameLiveExportSource(result->owner,*active))
                destination->status=LiveExportStatus::Failed;
            else if(result->retainedBytes>limits_.cacheBytes-(std::min)(retainedBytes(),limits_.cacheBytes))
                destination->status=LiveExportStatus::Budget;
            else {destination->status=result->status;destination->catalog=std::move(result);}
        }
        ++revision_;
    }
    sweep();startNext();
}
void LiveExportService::retry(const LiveExportRequest& request) noexcept {
    if(auto* destination=slot(request)) {
        if(destination->status==LiveExportStatus::Queued||destination->status==LiveExportStatus::Reading)return;
        destination->retired=true;sweep();++revision_;
    }
}
} // namespace ds
