#pragma once
#include "Core/OwnedTask.h"
#include <condition_variable>
#include <mutex>
#include <stdexcept>

namespace ds::detail {
struct OwnedTaskTestAccess {
    template<class T> static void hooks(OwnedTask<T>& task, OwnedTaskHooks hooks) { task.hooks_ = hooks; }
    template<class T> static bool joinable(const OwnedTask<T>& task) { return task.thread_.joinable(); }
};
}
namespace ds::test {
struct OwnedTaskGate {
    std::mutex mutex;
    std::condition_variable changed;
    bool entered = false, released = false, failWork = false, launchBadAlloc = false;
    int failLaunch = -1;
    static void launch(void* raw, bool thread) {
        auto& gate = *static_cast<OwnedTaskGate*>(raw);
        if (gate.failLaunch == int(thread)) {
            if (gate.launchBadAlloc) throw std::bad_alloc{};
            throw std::runtime_error("injected owned launch refusal");
        }
    }
    static void work(void* raw) {
        auto& gate = *static_cast<OwnedTaskGate*>(raw);
        std::unique_lock lock(gate.mutex);
        gate.entered = true;
        gate.changed.notify_all();
        gate.changed.wait(lock, [&] { return gate.released; });
        if (gate.failWork) throw std::runtime_error("injected owned completion failure");
    }
    detail::OwnedTaskHooks hooks(bool block = true) {
        return {this, launch, block ? work : nullptr};
    }
    bool waitEntered() {
        std::unique_lock lock(mutex);
        return changed.wait_for(lock, std::chrono::seconds(5), [&] { return entered; });
    }
    void release() {
        { std::lock_guard lock(mutex); released = true; }
        changed.notify_all();
    }
};
}
