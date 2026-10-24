#include "fixtures/owned_task_fixture.h"
#include <cassert>
#include <cstdio>

using ds::detail::OwnedTask;
using ds::detail::OwnedTaskTestAccess;
using ds::test::OwnedTaskGate;
int main() {
    OwnedTask<int> task;
    OwnedTaskGate fault;
    int executions = 0;
    for (int phase : {0,1}) {
        fault.failLaunch = phase;
        OwnedTaskTestAccess::hooks(task, fault.hooks(false));
        bool refused = false;
        try { task.start([&] { ++executions; return 7; }); }
        catch (const std::runtime_error&) { refused = true; }
        assert(refused && !task.valid() && !task.ready() && !OwnedTaskTestAccess::joinable(task) && executions == 0);
    }
    OwnedTaskGate gate;
    OwnedTaskTestAccess::hooks(task, gate.hooks());
    auto input = std::make_shared<const std::string>("immutable owned input");
    std::weak_ptr<const std::string> retained = input;
    assert(task.start([input] { assert(*input == "immutable owned input"); return 42; }));
    input.reset(); assert(gate.waitEntered());
    assert(!retained.expired() && !task.ready());
    assert(!task.start([&] { ++executions; return -1; }));
    gate.release();
    while (!task.ready()) std::this_thread::yield();
    assert(retained.expired());
    assert(!task.start([&] { ++executions; return -1; })); // unconsumed completion
    assert(task.get() == 42 && !task.valid() && !OwnedTaskTestAccess::joinable(task) && executions == 0);

    // Readiness covers actual capture cleanup, not merely future readiness.
    // A worker-owned destructor can block independently of the callable body.
    struct CapturedInput {
        OwnedTaskGate* destructor;
        ~CapturedInput() { OwnedTaskGate::work(destructor); }
    };
    OwnedTaskGate destruction;
    OwnedTaskTestAccess::hooks(task,{});
    assert(task.start([input=std::make_unique<CapturedInput>(&destruction)] { return 73; }));
    assert(destruction.waitEntered());
    assert(!task.ready() && task.valid());
    assert(!task.start([] { return -1; }));
    destruction.release();
    while(!task.ready())std::this_thread::yield();
    assert(task.get()==73&&!OwnedTaskTestAccess::joinable(task));

    OwnedTaskGate exception;
    exception.failWork = true; exception.released = true;
    OwnedTaskTestAccess::hooks(task, exception.hooks());
    assert(task.start([] { return 9; }));
    while (!task.ready()) std::this_thread::yield();
    bool caught = false;
    try { (void)task.get(); } catch (const std::runtime_error& error) {
        caught = std::string(error.what()) == "injected owned completion failure";
    }
    assert(caught && !task.valid() && !OwnedTaskTestAccess::joinable(task));

    OwnedTaskGate closeGate;
    auto closing = std::make_unique<OwnedTask<int>>();
    OwnedTaskTestAccess::hooks(*closing, closeGate.hooks());
    assert(closing->start([] { return 1; }) && closeGate.waitEntered());
    std::atomic_bool closed = false, closingStarted = false;
    std::thread closer([owned = std::move(closing), &closed, &closingStarted]() mutable {
        closingStarted = true; owned.reset(); closed = true;
    });
    while (!closingStarted) std::this_thread::yield();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    assert(!closed); closeGate.release(); closer.join(); assert(closed);
    std::puts("owned_task_test: strong launch refusal, bounded pending, immutable inputs, exception join and close passed");
}
