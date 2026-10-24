#include "fixtures/owned_task_fixture.h"

namespace ds {
struct AppOwnedTaskTestAccess {
    static void hooks(AppContext& ctx, detail::OwnedTaskHooks hooks) {
        detail::OwnedTaskTestAccess::hooks(ctx.binaryLoadFuture_, hooks);
    }
    static bool ready(const AppContext& ctx) { return ctx.binaryLoadFuture_.ready(); }
    static void finish(AppContext& ctx) {
        ctx.cancelBinaryLoad(); ctx.binaryLoadFuture_.join(); (void)ctx.pollBinaryLoad();
    }
    static bool clean(const AppContext& ctx) {
        return !ctx.binaryLoadFuture_.valid() && !ctx.binaryLoadCancelled_ && ctx.binaryLoadPath_.empty() && !ctx.binaryLiveLoadOwner_ && !ctx.pendingDocumentCommand_;
    }
};
}

static void checkOwnedBinaryLoadTasks(const std::string& path) { return ds::DocumentLifecycleUiFixtureAccess::checkOwnedBinaryLoadTasks(path); }

void ds::DocumentLifecycleUiFixtureAccess::checkOwnedBinaryLoadTasks(const std::string& path) {
    const int before = failures;
    AppContext ctx;
    const auto original = ctx.staticDocumentId();
    const auto generation = ctx.staticImageGeneration();
    const auto project = SerializeProject(ctx.staticProject());
    const auto unchanged = [&] {
        CHECK(ctx.staticDocumentId() == original && ctx.staticImageGeneration() == generation);
        CHECK(SerializeProject(ctx.staticProject()) == project && !ctx.staticBinary().loaded());
    };
    const auto poll = [&](AppContext& owner) {
        AppContext::BinaryLoadPoll result;
        const auto deadline = GetTickCount64() + 5000;
        while (GetTickCount64() < deadline) {
            result = owner.pollBinaryLoad();
            if (result.completed) return result;
            Sleep(1);
        }
        CHECK(false); return result;
    };
    test::OwnedTaskGate refusal;
    for (int phase : {0,1}) for (bool raw : {false,true}) for(bool allocation : {false,true}) {
        refusal.launchBadAlloc = allocation;
        refusal.failLaunch = phase;
        AppOwnedTaskTestAccess::hooks(ctx, refusal.hooks(false));
        CHECK(!(raw ? ctx.beginRawLoadPath(path,0,Arch::X64,0,{},{}) : ctx.beginBinaryLoadPath(path)));
        CHECK(AppOwnedTaskTestAccess::clean(ctx)); unchanged();
    }
    test::OwnedTaskGate exception;
    exception.released = true; exception.failWork = true;
    AppOwnedTaskTestAccess::hooks(ctx, exception.hooks());
    CHECK(ctx.beginRawLoadPath(path,0,Arch::X64,0,{},{}));
    auto result = poll(ctx);
    CHECK(result.completed && !result.success && result.error.find("injected owned completion failure") != std::string::npos);
    CHECK(AppOwnedTaskTestAccess::clean(ctx)); unchanged();

    test::OwnedTaskGate gate;
    AppOwnedTaskTestAccess::hooks(ctx, gate.hooks());
    std::string submitted = path;
    CHECK(ctx.beginRawLoadPath(submitted,0,Arch::X64,0,{},{}));
    submitted = "caller path no longer exists";
    CHECK(gate.waitEntered());
    ctx.cancelBinaryLoad();
    CHECK(!ctx.beginBinaryLoadPath(path) && ctx.binaryLoadPending());
    unchanged(); gate.release(); result = poll(ctx);
    CHECK(result.cancelled && !result.success && result.path == path);
    CHECK(AppOwnedTaskTestAccess::clean(ctx)); unchanged();

    // Cancellation after producer readiness still revokes document adoption.
    AppOwnedTaskTestAccess::hooks(ctx, {});
    CHECK(ctx.beginRawLoadPath(path,0,Arch::X64,0,{},{}));
    const auto deadline = GetTickCount64() + 5000;
    while (!AppOwnedTaskTestAccess::ready(ctx) && GetTickCount64() < deadline) Sleep(1);
    CHECK(AppOwnedTaskTestAccess::ready(ctx));
    CHECK(!ctx.beginBinaryLoadPath(path)); // ready but unconsumed is still busy
    ctx.cancelBinaryLoad(); result = poll(ctx);
    CHECK(result.cancelled && !result.success && AppOwnedTaskTestAccess::clean(ctx)); unchanged();
    CHECK(ctx.beginRawLoadPath(path,0,Arch::X64,0,{},{})); result = poll(ctx);
    CHECK(result.success && result.path == path);
    CHECK(ctx.applyPendingDocumentCommand().success && ctx.staticBinary().loaded());

    test::OwnedTaskGate closeGate;
    std::atomic_bool closingStarted = false, closed = false, launchAccepted = false;
    std::thread closer([&] {
        {
            AppContext owned;
            AppOwnedTaskTestAccess::hooks(owned, closeGate.hooks());
            launchAccepted = owned.beginRawLoadPath(path,0,Arch::X64,0,{},{});
            closingStarted = true;
        }
        closed = true;
    });
    CHECK(closeGate.waitEntered());
    while (!closingStarted) std::this_thread::yield();
    Sleep(20); CHECK(launchAccepted && !closed);
    closeGate.release(); closer.join(); CHECK(closed);
    std::printf("Owned binary load tasks: %s (%d new failure(s))\n", failures == before ? "passed" : "FAILED", failures-before);
}
