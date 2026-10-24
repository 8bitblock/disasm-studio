#pragma once
#include "DebuggerThreadCommands.h"
#include "DebuggerExecutionPolicy.h"
#include <algorithm>
#include <cassert>
#include <optional>
#include <vector>

namespace ds::debugger_detail {
// Callbacks address duplicated original thread objects and may not throw.
struct StepSuspensionIo {
    void* (*duplicate)(void*)=nullptr;
    void (*close)(void*)=nullptr;
    ThreadSuspendAttempt (*suspend)(void*)=nullptr;
    bool (*resume)(void*)=nullptr;
    bool (*exited)(void*,uint32_t)=nullptr;
};
enum class StepSuspensionPhase { Idle, Exclusive, ReleaseRequired };
class StepSuspensionOwner {
public:
    static constexpr size_t capacity=65536;
    explicit StepSuspensionOwner(StepSuspensionIo io):io_(io) {}
    StepSuspensionOwner(const StepSuspensionOwner&)=delete;
    StepSuspensionOwner& operator=(const StepSuspensionOwner&)=delete;
    ~StepSuspensionOwner() {assert(leases_.empty());} // caller must finish original-object cleanup
    StepSuspensionPhase phase() const noexcept {
        return owner_?StepSuspensionPhase::Exclusive:leases_.empty()?StepSuspensionPhase::Idle:StepSuspensionPhase::ReleaseRequired;
    }
    bool active() const noexcept {return owner_.has_value();}
    bool owns(DebugThreadIdentity thread) const noexcept {return owner_ && *owner_==thread;}
    bool empty() const noexcept {return leases_.empty();}
    bool begin(DebugThreadIdentity owner) noexcept {
        if(!owner.valid())return false;
        if(owns(owner))return true;
        if(owner_ || !leases_.empty())return false;
        owner_=owner;return true;
    }
    ThreadSuspendAttempt acquire(DebugThreadIdentity thread,void* original,bool additional=false) {
        if(phase()==StepSuspensionPhase::ReleaseRequired)return {};
        if(!thread.valid() || !original || !io_.duplicate || !io_.close || !io_.suspend || !io_.resume || !io_.exited)return {};
        auto found=find(thread);
        if(found!=leases_.end() && !additional)return {ThreadSuspendState::Acquired}; // already owns one; do not acquire again
        if(found==leases_.end()) {
            if(leases_.size()==capacity)return {};
            // All fallible container growth precedes the duplicated handle and
            // suspension. Every acquired increment is recorded without allocation.
            leases_.emplace_back();found=leases_.end()-1;
            found->thread=thread;found->handle=io_.duplicate(original);
            if(!found->handle){leases_.pop_back();return {};}
        }
        if(found->count==UINT32_MAX)return {};
        if(io_.exited(found->handle,thread.tid)) {
            erase(found);return {ThreadSuspendState::Terminating};
        }
        const auto result=io_.suspend(found->handle);
        if(result.state==ThreadSuspendState::Acquired)++found->count;
        else if(!found->count)erase(found);
        return result;
    }
    bool releaseOne(DebugThreadIdentity thread) noexcept {
        auto found=find(thread);
        if(found==leases_.end())return false;
        if(io_.exited(found->handle,thread.tid)){erase(found);return true;}
        if(!found->count || io_.resume(found->handle)) {
            if(found->count)--found->count;
            if(!found->count)erase(found);
            return true;
        }
        owner_.reset();return false;
    }
    bool releaseAll() noexcept {
        owner_.reset();
        for(auto found=leases_.begin();found!=leases_.end();) {
            if(io_.exited(found->handle,found->thread.tid)){found=erase(found);continue;}
            while(found->count && io_.resume(found->handle))--found->count;
            if(!found->count || io_.exited(found->handle,found->thread.tid))found=erase(found);
            else ++found;
        }
        return leases_.empty();
    }
    void observedThreadExit(DebugThreadIdentity thread) noexcept {
        if(owns(thread))owner_.reset();
        const auto found=find(thread);if(found!=leases_.end())erase(found);
    }
    void observedOriginalProcessExit() noexcept {
        owner_.reset();for(auto& lease:leases_)io_.close(lease.handle);leases_.clear();
    }
    uint32_t count(DebugThreadIdentity thread) const noexcept {
        const auto found=std::find_if(leases_.begin(),leases_.end(),[&](const auto& value){return value.thread==thread;});
        return found==leases_.end()?0:found->count;
    }
private:
    struct Lease {DebugThreadIdentity thread;void* handle=nullptr;uint32_t count=0;};
    using Iterator=std::vector<Lease>::iterator;
    Iterator find(DebugThreadIdentity thread) noexcept {
        return std::find_if(leases_.begin(),leases_.end(),[&](const auto& value){return value.thread==thread;});
    }
    Iterator erase(Iterator found) noexcept {io_.close(found->handle);return leases_.erase(found);}
    StepSuspensionIo io_;
    std::optional<DebugThreadIdentity> owner_;
    std::vector<Lease> leases_;
};
} // namespace ds::debugger_detail
