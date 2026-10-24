#include "LiveListingBuild.h"
#include <algorithm>
#include <cstdio>
#include <stdexcept>

namespace ds {
bool LiveListingEnvelope(const LiveListingIntent& intent,const LiveListingWindow* previous,
                        RuntimeVA& start,uint32_t& bytes) noexcept {
    uint64_t lo=intent.focus.value();
    size_t back=intent.kind==LiveListingIntentKind::Earlier?256:128;
    if(intent.kind==LiveListingIntentKind::Refresh && previous) {lo=previous->start.value();back=0;}
    else if(intent.kind==LiveListingIntentKind::Later && previous && !previous->rows.empty()) {
        lo=previous->rows[previous->rows.size()/2].address;back=0;
    }
    const size_t preceding=static_cast<size_t>((std::min<uint64_t>)(back,lo));
    lo-=preceding;
    const uint64_t wanted=4096+preceding;
    bytes=static_cast<uint32_t>(lo>UINT64_MAX-(wanted-1)?UINT64_MAX-lo+1:wanted);
    start=RuntimeVA{lo};return bytes!=0;
}
namespace {
struct Stop {LiveListingStatus status;};
struct Builder {
    const OwnedLiveListingRequest& request;
    IDisassembler& decoder;
    const std::function<bool()>& cancelled;
    std::shared_ptr<LiveListingWindow> out;
    size_t storageLimit=0,instructionStorage=0,storageBase=0;
    void checkpoint() const {if(cancelled && cancelled())throw Stop{LiveListingStatus::Cancelled};}
    size_t read(uint64_t address,uint8_t* data,size_t wanted) {
        checkpoint();
        const auto& envelope=request.ticket->scope.read;
        if(!wanted || address<envelope.address.value() || address-envelope.address.value()>=envelope.bytes ||
            wanted>envelope.bytes-(address-envelope.address.value()) || out->reads>=13 ||
            wanted>8192-out->requestedBytes)throw Stop{LiveListingStatus::Overloaded};
        ++out->reads;out->requestedBytes+=wanted;
        const size_t got=request.reader(address,data,wanted);
        if(got>wanted)throw Stop{LiveListingStatus::Failed};
        checkpoint();
        // A new overlapping read must describe the same bytes as the earlier
        // alignment probe. Running observations remain non-atomic, never guessed.
        for(const auto& prior:out->receipts) {
            if(address>=prior.address.value()) {
                const uint64_t delta=address-prior.address.value();
                if(delta<prior.read)for(size_t i=0;i<(std::min<size_t>)(got,prior.read-static_cast<size_t>(delta));++i)
                    if(data[i]!=prior.bytes[static_cast<size_t>(delta)+i])throw Stop{LiveListingStatus::Failed};
            } else {
                const uint64_t delta=prior.address.value()-address;
                if(delta<got)for(size_t i=0;i<(std::min<size_t>)(prior.read,got-static_cast<size_t>(delta));++i)
                    if(data[static_cast<size_t>(delta)+i]!=prior.bytes[i])throw Stop{LiveListingStatus::Failed};
            }
        }
        LiveListingReadReceipt receipt{RuntimeVA{address},static_cast<uint16_t>(wanted),static_cast<uint16_t>(got)};
        receipt.bytes.assign(data,data+got);out->receipts.push_back(std::move(receipt));
        return got;
    }
    bool decode(const uint8_t* data,size_t n,uint64_t va,Instruction& result) {
        checkpoint();if(out->decoderCalls>=65536)throw Stop{LiveListingStatus::Overloaded};
        ++out->decoderCalls;
        return decoder.decodeOne(data,n,va,result) && result.length && result.length<=n && result.address==va;
    }
    bool reaches(const uint8_t* data,size_t n,uint64_t from,uint64_t target) {
        size_t offset=0;
        for(size_t steps=0;from<target && offset<n && steps<256;++steps) {
            Instruction in;
            const size_t step=decode(data+offset,n-offset,from,in)?in.length:
                (std::min<size_t>)(n-offset,(std::max<uint32_t>)(1,decoder.invalidDecodeWidth()));
            if(!step || step>target-from)return false;
            from+=step;offset+=step;
        }
        return from==target;
    }
    uint64_t align() {
        const auto& intent=request.ticket->intent;
        const uint64_t focus=intent.focus.value();
        const size_t back=static_cast<size_t>((std::min<uint64_t>)(focus,
            intent.kind==LiveListingIntentKind::Earlier?256:128));
        if(!back)return focus;
        std::array<uint8_t,271> pre{};
        auto suffix=[&](size_t n){return read(focus-n,pre.data(),n)==n;};
        size_t readable=0;
        if(suffix(back))readable=back;
        else {
            size_t good=0,bad=back;
            while(good+1<bad) {checkpoint();const size_t trial=good+(bad-good)/2;if(suffix(trial))good=trial;else bad=trial;}
            if(good && suffix(good))readable=good;
        }
        if(!readable)return focus;
        const uint64_t base=focus-readable;
        const size_t room=static_cast<size_t>((std::min<uint64_t>)(15,UINT64_MAX-focus+uint64_t(focus!=0)));
        const size_t lookahead=room?read(focus,pre.data()+readable,room):0;
        const size_t got=readable+lookahead;
        const bool earlier=intent.kind==LiveListingIntentKind::Earlier;
        if(intent.anchor && intent.anchor->value()>=base && intent.anchor->value()<=focus &&
            (!earlier || intent.anchor->value()<focus)) {
            const size_t offset=static_cast<size_t>(intent.anchor->value()-base);
            if(offset<got && reaches(pre.data()+offset,got-offset,intent.anchor->value(),focus))return intent.anchor->value();
        }
        for(size_t offset=0;offset<readable;++offset) {
            checkpoint();if(reaches(pre.data()+offset,got-offset,base+offset,focus))return base+offset;
        }
        return earlier?base:focus;
    }
    void build() {
        checkpoint();
        const auto& intent=request.ticket->intent;
        const auto previous=request.previous;
        uint64_t start=intent.focus.value();
        if(intent.kind==LiveListingIntentKind::Refresh && previous)start=previous->start.value();
        else if(intent.kind==LiveListingIntentKind::Later && previous && !previous->rows.empty())
            start=previous->rows[previous->rows.size()/2].address;
        else start=align();
        out->start=out->captureStart=RuntimeVA{start};
        const size_t wanted=static_cast<size_t>(start>UINT64_MAX-4095?UINT64_MAX-start+1:4096);
        out->bytes.resize(wanted);
        size_t got=0;
        while(got<wanted) {
            const uint64_t address=start+got;
            const size_t piece=(std::min<size_t>)(wanted-got,4096-(address&4095));
            const size_t count=read(address,out->bytes.data()+got,piece);got+=count;
            if(count!=piece)break;
        }
        out->bytes.resize(got);out->partial=got!=wanted;
        if(!got)throw Stop{intent.kind==LiveListingIntentKind::Earlier||intent.kind==LiveListingIntentKind::Later?
            LiveListingStatus::NoProgress:LiveListingStatus::Failed};
        if(previous && intent.kind!=LiveListingIntentKind::Navigate)out->boundaries=previous->boundaries;
        else out->boundaries.push_back(intent.focus.value());
        const bool earlier=intent.kind==LiveListingIntentKind::Earlier;
        if(earlier && previous && !previous->rows.empty())out->boundaries.push_back(previous->rows.front().address);
        std::sort(out->boundaries.begin(),out->boundaries.end());
        out->boundaries.erase(std::unique(out->boundaries.begin(),out->boundaries.end()),out->boundaries.end());
        if(out->boundaries.size()>257)throw Stop{LiveListingStatus::Overloaded};
        out->rows.reserve(earlier?512:256);out->index.reserve(256);out->callStarts.reserve(256);
        // Reserve capacity before retaining rows; include all future index nodes.
        storageBase=ListingStorageAdd(MeasureLiveListingWindow(*out),256*(sizeof(std::pair<const uint64_t,int>)+sizeof(uint64_t)+128));
        if(storageBase>storageLimit)throw Stop{LiveListingStatus::Overloaded};
        size_t offset=0;
        auto segment=[&](size_t end) {
            while(offset<end && out->rows.size()<(earlier?512u:256u)) {
                Instruction row;
                if(!decode(out->bytes.data()+offset,end-offset,start+offset,row)) {
                    row={};row.address=start+offset;row.length=1;row.mnemonic="db";
                    char hex[8];std::snprintf(hex,sizeof(hex),"%02X",out->bytes[offset]);row.bytes=hex;
                    std::snprintf(hex,sizeof(hex),"0x%02X",out->bytes[offset]);row.operands=hex;
                }
                instructionStorage=ListingStorageAdd(instructionStorage,ListingInstructionStorageBytes(row));
                if(ListingStorageAdd(instructionStorage,storageBase)>storageLimit)throw Stop{LiveListingStatus::Overloaded};
                offset+=row.length;out->rows.push_back(std::move(row));
            }
            offset=end;
        };
        for(uint64_t boundary:out->boundaries)if(boundary>start && boundary-start<got)segment(static_cast<size_t>(boundary-start));
        segment(got);
        if(earlier && previous && !previous->rows.empty() && !out->rows.empty()) {
            auto boundary=std::find_if(out->rows.begin(),out->rows.end(),[&](const auto& in){return in.address==previous->rows.front().address;});
            if(boundary!=out->rows.end() && boundary-out->rows.begin()>128)
                out->rows.erase(out->rows.begin(),boundary-128);
            if(out->rows.size()>256)out->rows.resize(256);
            out->start=RuntimeVA{out->rows.front().address};
        }
        if(out->rows.size()>256)out->rows.resize(256);
        if(out->rows.empty())throw Stop{LiveListingStatus::Failed};
        if(previous && ((earlier && out->start>=previous->start) ||
            (intent.kind==LiveListingIntentKind::Later && LiveListingEnd(*out)<=LiveListingEnd(*previous))))throw Stop{LiveListingStatus::NoProgress};
        const uint64_t end=LiveListingEnd(*out);
        std::erase_if(out->boundaries,[&](uint64_t va){return va<=out->start.value()||va>=end;});
        out->index.reserve(out->rows.size());
        for(size_t i=0;i<out->rows.size();++i) {
            checkpoint();const auto& row=out->rows[i];out->index.emplace(row.address,static_cast<int>(i));
            if(row.isCall && HasBranchTarget(row))out->callStarts.insert(row.branchTarget);
        }
        checkpoint();
    }
};
}
LiveListingDelivery BuildLiveListing(const OwnedLiveListingRequest& request,uint64_t token,
    const std::shared_ptr<LiveListingLease>& lease,IDisassembler& decoder,
    const std::function<bool()>& cancelled,LiveListingLimits limits) {
    LiveListingDelivery result{request.ticket,lease,{},token,request.epoch,LiveListingStatus::Failed};
    if(!request.ticket || !request.ticket->scope.valid() || !request.reader || !request.current || !lease || !decoder.ready())return result;
    try {
        RuntimeVA expectedStart{0};uint32_t expectedBytes=0;
        if(!LiveListingEnvelope(request.ticket->intent,request.previous.get(),expectedStart,expectedBytes) ||
            request.ticket->scope.read.address!=expectedStart || request.ticket->scope.read.bytes!=expectedBytes ||
            decoder.engine()!=EffectiveDisasmEngine(request.ticket->scope.source.decoder.engine,request.ticket->scope.source.decoder.arch))return result;
        if(request.previous && !CompatibleLiveListingGeometry(request.previous->scope,request.ticket->scope)) {
            result.status=LiveListingStatus::Retired;return result;
        }
        auto status=request.current(request.ticket->scope.read);
        if(status!=LiveCodeObservationState::Current){result.status=status==LiveCodeObservationState::Busy?LiveListingStatus::Busy:LiveListingStatus::Retired;return result;}
        auto output=std::make_shared<LiveListingWindow>();
        output->lease=lease;output->scope=request.ticket->scope;output->intent=request.ticket->intent;
        output->requestId=request.ticket->requestId;output->token=token;output->epoch=request.epoch;
        Builder builder{request,decoder,cancelled,output,limits.windowBytes};builder.build();
        status=request.current(request.ticket->scope.read);
        if(status!=LiveCodeObservationState::Current){result.status=status==LiveCodeObservationState::Busy?LiveListingStatus::Busy:LiveListingStatus::Retired;return result;}
        const size_t bytes=MeasureLiveListingWindow(*output);
        if(bytes>limits.windowBytes || (lease->reservedWindow()<bytes && !lease->charge(bytes))) {result.status=LiveListingStatus::Overloaded;return result;}
        result.window=std::move(output);result.status=LiveListingStatus::Ready;
    } catch(const Stop& stopped) {result.status=stopped.status;}
    return result;
}
} // namespace ds
