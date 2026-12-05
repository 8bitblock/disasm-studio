#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace ds {

// A call instance is established only by an observed near-CALL instruction
// transition. Repeated addresses (including recursion) retain distinct IDs.
struct CallObservation {
    enum class State { Active, Returned, Interrupted };
    uint64_t sequence = 0, parentSequence = 0;
    uint32_t depth = 0, tid = 0;
    uint64_t source = 0, callee = 0, continuation = 0, returnSlot = 0;
    uint8_t returnWidth = 0;
    State state = State::Active;
    uint64_t retSource = 0, destination = 0, returnSequence = 0;
    uint64_t parentCallSource = 0, parentCallee = 0;
};

// Observed near-RET transitions. A zero callSequence explicitly means that
// no matching observed call is known; address zero itself remains valid.
struct ReturnObservation {
    uint64_t sequence = 0;
    uint32_t tid = 0;
    uint64_t source = 0, destination = 0;
    uint64_t stackBefore = 0, stackAfter = 0;
    uint64_t callSequence = 0, parentCallSequence = 0;
    uint32_t callDepth = 0;
    uint64_t callSource = 0, callee = 0, continuation = 0;
    uint64_t parentCallSource = 0, parentCallee = 0;
};

class ReturnHistory {
public:
    static constexpr std::size_t capacity = 128;
    void clear() {
        entries_.clear(); calls_.clear(); pending_.reset();
        nextSequence_ = nextCallSequence_ = 0;
    }
    void cancelPending() { pending_.reset(); }
    void invalidateThread(uint32_t tid) {
        for (auto& call : calls_)
            if (call.tid == tid && call.state == CallObservation::State::Active)
                call.state = CallObservation::State::Interrupted;
        if (pending_ && pending_->tid == tid) pending_.reset();
    }
    void invalidateActive() {
        for (auto& call : calls_)
            if (call.state == CallObservation::State::Active)
                call.state = CallObservation::State::Interrupted;
        pending_.reset();
    }
    void arm(uint32_t tid, uint64_t source, uint64_t stack) {
        pending_ = Pending{tid, source, stack};
    }
    void armCall(uint32_t tid, uint64_t source, uint64_t stackBefore,
                 uint64_t continuation, uint8_t returnWidth) {
        pending_ = Pending{tid, source, stackBefore, continuation, returnWidth, true};
    }
    bool complete(uint32_t tid, uint64_t destination, uint64_t stack, bool trustedStep) {
        const auto pending = pending_;
        pending_.reset();
        if (!pending) return false;
        if (!trustedStep || pending->tid != tid) {
            invalidateThread(pending->tid);
            return false;
        }
        if (pending->isCall) {
            const uint8_t width = pending->returnWidth;
            if ((width != 2 && width != 4 && width != 8) ||
                pending->stack < width || stack != pending->stack - width) {
                invalidateThread(tid);
                return false;
            }
            // An active row's eviction breaks its thread's retained ancestry.
            // Completed rows can roll off without breaking newer active calls.
            if (calls_.size() == capacity) {
                if (calls_.front().state == CallObservation::State::Active)
                    invalidateThread(calls_.front().tid);
                calls_.erase(calls_.begin());
            }
            CallObservation call;
            call.sequence = ++nextCallSequence_;
            call.tid = tid;
            call.source = pending->source;
            call.callee = destination;
            call.continuation = pending->continuation;
            call.returnSlot = stack;
            call.returnWidth = width;
            // An observed stack unwind can bypass RET. A new CALL must push
            // below the active frame without starting above its return slot;
            // otherwise the retained frame cannot establish this call's parent.
            if (const auto* parent = activeTop(tid);
                parent && (pending->stack > parent->returnSlot ||
                           call.returnSlot >= parent->returnSlot))
                invalidateThread(tid);
            if (const auto* parent = activeTop(tid)) {
                call.parentSequence = parent->sequence;
                call.depth = parent->depth + 1;
                call.parentCallSource = parent->source;
                call.parentCallee = parent->callee;
            }
            calls_.push_back(call);
            return true;
        }
        ReturnObservation entry;
        entry.sequence = ++nextSequence_;
        entry.tid = tid;
        entry.source = pending->source;
        entry.stackBefore = pending->stack;
        entry.destination = destination;
        entry.stackAfter = stack;
        if (auto* call = activeTop(tid)) {
            // The return slot distinguishes recursive instances that share a
            // continuation. Never search older frames to hide a missed return.
            if (call->returnSlot == pending->stack &&
                call->continuation == destination &&
                call->returnSlot <= UINT64_MAX - call->returnWidth &&
                stack >= call->returnSlot + call->returnWidth) {
                entry.callSequence = call->sequence;
                entry.parentCallSequence = call->parentSequence;
                entry.callDepth = call->depth;
                entry.callSource = call->source;
                entry.callee = call->callee;
                entry.continuation = call->continuation;
                entry.parentCallSource = call->parentCallSource;
                entry.parentCallee = call->parentCallee;
                call->state = CallObservation::State::Returned;
                call->retSource = entry.source;
                call->destination = destination;
                call->returnSequence = entry.sequence;
            } else {
                invalidateThread(tid);
            }
        }
        if (entries_.size() == capacity) entries_.erase(entries_.begin());
        entries_.push_back(entry);
        return true;
    }
    const std::vector<ReturnObservation>& entries() const { return entries_; }
    const std::vector<CallObservation>& calls() const { return calls_; }
    bool hasPending() const noexcept { return pending_.has_value(); }
private:
    struct Pending {
        uint32_t tid = 0;
        uint64_t source = 0, stack = 0, continuation = 0;
        uint8_t returnWidth = 0;
        bool isCall = false;
    };
    CallObservation* activeTop(uint32_t tid) {
        for (auto it = calls_.rbegin(); it != calls_.rend(); ++it)
            if (it->tid == tid && it->state == CallObservation::State::Active)
                return &*it;
        return nullptr;
    }
    std::optional<Pending> pending_;
    std::vector<ReturnObservation> entries_;
    std::vector<CallObservation> calls_;
    uint64_t nextSequence_ = 0, nextCallSequence_ = 0;
};
} // namespace ds
