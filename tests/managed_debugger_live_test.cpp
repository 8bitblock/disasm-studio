#define NOMINMAX
#include <windows.h>
#include "../src/Core/ManagedDebugger.h"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <thread>

using namespace ds;
using Clock = std::chrono::steady_clock;
static void Check(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
static std::string Env(const char* name) { char* value = nullptr; size_t size = 0; _dupenv_s(&value, &size, name); std::string result = value ? value : ""; std::free(value); return result; }
static std::shared_ptr<const ManagedSnapshot> Wait(ManagedDebugger& debugger, const char* operation,
    const std::function<bool(const ManagedSnapshot&)>& predicate) {
    const auto until = Clock::now() + std::chrono::seconds(30);
    std::shared_ptr<const ManagedSnapshot> s;
    while (Clock::now() < until) {
        s = debugger.snapshot();
        if (predicate(*s)) { std::cout << "OK " << operation << " session=" << s->session << " stop=" << s->stopEpoch << " pid=" << s->processId << "\n"; return s; }
        if (s->state == ManagedState::Error) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    std::cerr << operation << " failed: " << s->status << " | " << s->error << " | " << s->inspectionError << "\n";
    for (const auto& line : s->output) std::cerr << line << "\n";
    throw std::runtime_error(operation);
}
int main() {
    uint32_t ownedPid = 0;
    try {
        ManagedConfig config;
        config.adapterPath = Env("DS_MANAGED_ADAPTER");
        config.program = Env("DS_MANAGED_PROGRAM");
        std::string source = Env("DS_MANAGED_SOURCE");
        std::replace(source.begin(), source.end(), '\\', '/'); // common pasted/portable Windows path
        std::string nativeSource = source;
        std::replace(nativeSource.begin(), nativeSource.end(), '/', '\\');
        if (config.program.empty() || source.empty()) {
            std::cerr << "Set DS_MANAGED_PROGRAM and DS_MANAGED_SOURCE to the built managed_debuggee fixture; "
                         "DS_MANAGED_ADAPTER optionally selects the official adapter.\n";
            return 2;
        }
        config.cwd = std::filesystem::path(config.program).parent_path().string();
        config.stopAtEntry = false; config.breakpoints.push_back({source, {13}});
        ManagedDebugger debugger;
        Check(debugger.launch(config), "launch admission");
        auto s = Wait(debugger, "source breakpoint", [](const auto& x) {
            return x.state == ManagedState::Paused && !x.frames.empty() && x.frames.front().line == 13 &&
                !x.scopes.empty() && !x.sourceContent.empty();
        });
        ownedPid = s->processId;
        Check(s->status.find("breakpoint") != std::string::npos, "actual breakpoint stop reason");
        Check(std::any_of(s->breakpoints.begin(), s->breakpoints.end(), [](const auto& b) { return b.verified && b.line == 13; }),
              "source breakpoint verified by adapter");
        Check(std::any_of(s->breakpoints.begin(), s->breakpoints.end(), [&](const auto& b) {
            return b.verified && b.path == nativeSource;
        }), "forward-slash source breakpoint has the native source key");
        Check(!s->sourceTruncated && s->sourceContent.find("int answer = Add(40)") != std::string::npos, "local source read");
        const auto session = s->session, initialEpoch = s->stopEpoch;
        const auto oldSnapshot = s;
        Check(debugger.setBreakpoints(session, source, {8, 13}), "edit breakpoints with forward-slash source");
        s = Wait(debugger, "source breakpoint edit", [&](const auto& x) {
            return x.breakpoints.size() == 2 && std::all_of(x.breakpoints.begin(), x.breakpoints.end(),
                [&](const auto& b) { return b.path == nativeSource; });
        });
        Check(!debugger.resume(session + 1, s->stopEpoch, s->stoppedThreadId), "stale session rejected");
        Check(debugger.stepInto(session, s->stopEpoch, s->stoppedThreadId), "step into accepted");
        s = Wait(debugger, "step into", [&](const auto& x) { return x.state == ManagedState::Paused && x.stopEpoch > initialEpoch && !x.frames.empty() && x.frames.front().name.find("Add") != std::string::npos; });
        auto stepEpoch = s->stopEpoch;
        Check(!debugger.resume(session, initialEpoch, s->stoppedThreadId), "old stop rejected");
        Check(oldSnapshot->frames.front().line == 13 && oldSnapshot->stopEpoch == initialEpoch, "immutable snapshot");
        // Entry stops can point at the opening brace before the first sequence point.
        for (int count = 0; count < 4; ++count) {
            s = Wait(debugger, "managed locals", [](const auto& x) { return x.state == ManagedState::Paused && !x.frames.empty() && !x.variables.empty(); });
            if (s->frames.front().line >= 8) break;
            stepEpoch = s->stopEpoch;
            Check(debugger.stepOver(session, stepEpoch, s->stoppedThreadId), "step over accepted");
            s = Wait(debugger, "step over", [&](const auto& x) { return x.state == ManagedState::Paused && x.stopEpoch > stepEpoch && !x.frames.empty(); });
        }
        s = Wait(debugger, "typed local result", [](const auto& x) {
            return std::any_of(x.variables.begin(), x.variables.end(), [](const auto& v) { return v.name == "result" && v.value == "42" && v.type == "int"; });
        });
        const auto namedReference = [&](const char* name) {
            const auto row = std::find_if(s->variables.begin(),s->variables.end(),
                [&](const auto& v) { return v.name == name && v.variablesReference > 0; });
            Check(row != s->variables.end(),"nested variable reference");
            return row->variablesReference;
        };
        const int rootReference = namedReference("nested");
        const auto inspect = [&](int reference) {
            Check(debugger.variables(session,s->stopEpoch,reference),"nested variables admitted");
            s = Wait(debugger,"nested variables",[&](const auto& x) {
                return x.variablesReference == reference && !x.variables.empty();
            });
        };
        inspect(rootReference);
        const int parentReference = namedReference("Next");
        inspect(parentReference);
        const int leafReference = namedReference("Next");
        inspect(leafReference);
        Check(std::any_of(s->variables.begin(),s->variables.end(),[](const auto& v) {
            return v.name == "Value" && v.value == "7";
        }),"nested leaf value");
        inspect(parentReference); // Back must retain parents beyond the current rows.
        Check(namedReference("Next") > 0 && std::any_of(s->variables.begin(),s->variables.end(),
            [](const auto& v) { return v.name == "Value" && v.value == "0"; }),
            "nested Back retains the correct parent");
        inspect(rootReference);
        stepEpoch = s->stopEpoch;
        Check(debugger.stepOut(session, stepEpoch, s->stoppedThreadId), "step out accepted");
        s = Wait(debugger, "step out", [&](const auto& x) { return x.state == ManagedState::Paused && x.stopEpoch > stepEpoch && !x.frames.empty() && x.frames.front().name.find("Main") != std::string::npos; });
        Check(debugger.setBreakpoints(session, nativeSource, {}), "remove source breakpoints with alternate slash style");
        s = Wait(debugger, "breakpoint removal", [](const auto& x) { return x.breakpoints.empty(); });
        stepEpoch = s->stopEpoch;
        Check(debugger.resume(session, stepEpoch, s->stoppedThreadId), "continue accepted");
        s = Wait(debugger, "continue", [](const auto& x) { return x.state == ManagedState::Running; });
        Check(s->frames.empty() && s->scopes.empty() && s->variables.empty() && s->sourceContent.empty(), "paused data retired on continue");
        Check(!debugger.scopes(session, stepEpoch, 0), "scope reference retired after resume");
        Check(debugger.pause(session), "pause accepted");
        s = Wait(debugger, "pause", [&](const auto& x) { return x.state == ManagedState::Paused && x.stopEpoch > stepEpoch && !x.frames.empty(); });
        if (!ownedPid) ownedPid = s->processId;
        Check(ownedPid != 0, "adapter reports target process identity");
        Check(debugger.disconnect(session), "non-terminating disconnect enqueued");
        s = Wait(debugger, "launched detach limitation", [](const auto& x) {
            return x.state == ManagedState::Paused && x.inspectionError.find("cannot detach a launched") != std::string::npos;
        });
        HANDLE target = OpenProcess(SYNCHRONIZE, FALSE, ownedPid);
        Check(target != nullptr && WaitForSingleObject(target, 0) == WAIT_TIMEOUT, "refused detach preserves launched target");
        Check(debugger.disconnect(session, true), "explicitly end owned launched target");
        Wait(debugger, "end launched target", [](const auto& x) { return x.state == ManagedState::Detached || x.state == ManagedState::Ended; });
        Check(WaitForSingleObject(target, 3000) == WAIT_OBJECT_0, "explicit terminate ends launched target");
        CloseHandle(target); ownedPid = 0;
        // Independently create our second fixture to test a genuine attach,
        // including non-terminating detach from a paused process.
        const auto executable = std::filesystem::path(config.program).replace_extension(".exe").wstring();
        std::wstring commandLine = L"\"" + executable + L"\"";
        STARTUPINFOW startup{}; startup.cb = sizeof(startup); PROCESS_INFORMATION process{};
        Check(CreateProcessW(executable.c_str(), commandLine.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process) != FALSE, "start external fixture");
        ownedPid = process.dwProcessId; CloseHandle(process.hThread); CloseHandle(process.hProcess);
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        config.processId = ownedPid; config.breakpoints.clear(); config.program.clear();
        Check(debugger.attach(config), "attach admission");
        s = Wait(debugger, "attach existing CoreCLR process", [&](const auto& x) { return x.session != session && x.attachedSession && (x.state == ManagedState::Running || x.state == ManagedState::Paused) && !x.threads.empty(); });
        Check(!debugger.pause(session), "previous session cannot control attached session");
        if (s->state == ManagedState::Running) {
            Check(debugger.pause(s->session), "attached pause accepted");
            s = Wait(debugger, "attached pause", [](const auto& x) { return x.state == ManagedState::Paused && !x.frames.empty(); });
        }
        Check(debugger.disconnect(s->session), "attached detach accepted");
        Wait(debugger, "attached detach", [](const auto& x) { return x.state == ManagedState::Detached || x.state == ManagedState::Ended; });
        target = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, ownedPid);
        Check(target != nullptr && WaitForSingleObject(target, 0) == WAIT_TIMEOUT, "detach preserves attached target");
        TerminateProcess(target, 0); CloseHandle(target); ownedPid = 0;
        std::cout << "Live CoreCLR launch, verified C# breakpoint, source, threads, stack, typed locals, "
                     "step into/over/out, pause/continue, stale identities, launch ownership, attach and non-terminating detach passed\n";
        return 0;
    } catch (const std::exception& e) {
        if (ownedPid) { HANDLE p = OpenProcess(PROCESS_TERMINATE, FALSE, ownedPid); if (p) { TerminateProcess(p, 1); CloseHandle(p); } }
        std::cerr << "FAIL: " << e.what() << "\n"; return 1;
    }
}
