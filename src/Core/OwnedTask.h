#pragma once
#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <optional>
#include <thread>
#include <type_traits>
#include <utility>

namespace ds { class Debugger; }
namespace ds::detail {
struct OwnedTaskTestAccess;
struct OwnedTaskHooks {
    void* context = nullptr;
    void (*launch)(void*, bool beforeThread) = nullptr;
    void (*work)(void*) = nullptr;
};

// One owner-thread job, including a ready but unconsumed completion. Workers
// own their captures; cancellation and publication authority belong to callers.
// No async/PPL future can hide launch failure or join during future replacement.
template<class Result>
class OwnedTask {
public:
    OwnedTask() = default;
    OwnedTask(const OwnedTask&) = delete;
    OwnedTask& operator=(const OwnedTask&) = delete;
    ~OwnedTask() { join(); }

    template<class Function>
    bool start(Function&& function) {
        if (valid()) return false;
        const auto hooks = hooks_;
        if (hooks.launch) hooks.launch(hooks.context, false);
        auto done = std::make_shared<std::atomic_bool>(false);
        using Callable = std::decay_t<Function>;
        std::packaged_task<Result()> task(
            [function = std::optional<Callable>(std::forward<Function>(function)), hooks]() mutable -> Result {
                // MSVC retains the packaged callable in its future state. Move
                // the input out explicitly, including on throwing-move paths,
                // so a completed result does not retain hidden producer inputs.
                struct Release {
                    std::optional<Callable>& value;
                    ~Release() { value.reset(); }
                } release{function};
                auto owned = std::move(*function);
                function.reset();
                if (hooks.work) hooks.work(hooks.context);
                return owned();
            });
        auto future = task.get_future();
        if (hooks.launch) hooks.launch(hooks.context, true);
        std::thread thread([task = std::move(task), done]() mutable {
            // Release all captured inputs before signalling readiness. Polling
            // owners never wait for a still-running producer or its destruction.
            { auto owned = std::move(task); owned(); }
            done->store(true, std::memory_order_release);
        });
        // Every fallible preparation/launch step is complete. These transfers
        // cannot throw, and start refuses even a ready unconsumed prior result.
        static_assert(std::is_nothrow_move_assignable_v<std::future<Result>>);
        future_ = std::move(future);
        thread_.swap(thread);
        done_.swap(done);
        return true;
    }

    bool valid() const noexcept { return future_.valid(); }
    bool ready() const noexcept {
        return valid() && done_->load(std::memory_order_acquire);
    }
    void join() {
        if (thread_.joinable()) thread_.join();
    }
    Result get() {
        // Join before get so an exceptional result cannot strand a joinable
        // thread or defer its lifetime barrier to an unrelated later operation.
        join();
        done_.reset();
        return future_.get();
    }

private:
    // Deterministic instance-scoped fixture seams, unavailable to product UI.
    OwnedTaskHooks hooks_;
    std::future<Result> future_;
    std::thread thread_;
    std::shared_ptr<std::atomic_bool> done_;
    friend struct OwnedTaskTestAccess;
    friend class ds::Debugger;
};
} // namespace ds::detail
