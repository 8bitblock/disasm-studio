#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include "ManagedDebugger.h"
#include "ManagedDebuggerPackage.h"
#include "DapProtocol.h"
#include "Json.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <thread>

namespace ds {
namespace {
using Clock = std::chrono::steady_clock;
using J = json::Value;
constexpr size_t MaxRows = 512, MaxSource = 512 * 1024, MaxOutput = 256;
std::wstring Wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (!n) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}
std::string Text(const J& v, const char* key, size_t cap = 8192) {
    auto p = v.find(key);
    return p && p->isStr() ? p->str.substr(0, cap) : std::string{};
}
int Number(const J& v, const char* key, int fallback = 0) {
    auto p = v.find(key);
    if (!p || !p->isNum() || !std::isfinite(p->num) || p->num < 0 ||
        p->num > INT_MAX || std::floor(p->num) != p->num) return fallback;
    return static_cast<int>(p->num);
}
const J& Child(const J& v, const char* key) {
    static const J empty;
    auto p = v.find(key); return p ? *p : empty;
}
std::string WinError(const char* what) { return std::string(what) + " (Windows error " + std::to_string(GetLastError()) + ")"; }
bool Active(ManagedState s) {
    return s == ManagedState::Starting || s == ManagedState::Running || s == ManagedState::Paused;
}
bool SafeString(const std::string& s, size_t cap) { return s.size() <= cap && s.find('\0') == std::string::npos; }
std::string NativeSourcePath(std::string path) {
    // netcoredbg matches Windows PDB document paths using native separators.
    // Use the same key for initial requests, later edits, frames and snapshots,
    // so changing slash style cannot leave stale breakpoint rows behind.
    std::replace(path.begin(), path.end(), '/', '\\');
    return path;
}
bool ValidBreakpoints(const std::string& path, const std::vector<int>& lines) {
    return !path.empty() && SafeString(path, 32768) && lines.size() <= 256 &&
        std::all_of(lines.begin(), lines.end(), [](int n) { return n > 0; });
}
struct Handle {
    HANDLE h = nullptr;
    ~Handle() { reset(); }
    void reset(HANDLE value = nullptr) { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); h = value; }
};
}

struct ManagedDebugger::Impl {
    struct Command {
        std::string name, path;
        uint64_t session = 0, epoch = 0;
        int id = 0;
        bool flag = false;
        ManagedConfig config;
        std::vector<int> lines;
    };
    struct Pending {
        std::string name, path;
        uint64_t epoch = 0;
        int id = 0;
        Clock::time_point deadline;
    };
    mutable std::mutex mutex;
    std::condition_variable wake;
    std::deque<Command> commands;
    std::shared_ptr<const ManagedSnapshot> published = std::make_shared<ManagedSnapshot>();
    const std::shared_ptr<const ManagedSnapshot> pendingStart = [] {
        auto snapshot = std::make_shared<ManagedSnapshot>();
        snapshot->state = ManagedState::Starting;
        snapshot->status = "Managed session queued";
        return snapshot;
    }();
    bool startQueued = false;
    std::atomic<bool> shutdown{false};
    std::thread worker;
    ManagedSnapshot state;
    ManagedConfig config;
    Handle process, stdoutRead, stderrRead, stdinWrite;
    dap::Framer framer;
    std::map<int, Pending> pending;
    std::map<std::string, int> breakpointRequests;
    int sequence = 1;
    bool initialized = false, initializeComplete = false, configured = false, dirty = true;
    bool launchAccepted = false, configurationAccepted = false;
    Clock::time_point stopDeadline{};
    bool stopping = false;
    std::mutex writeMutex;
    std::condition_variable writeWake;
    std::deque<std::string> writes;
    std::atomic<bool> writerStop{false}, writerDone{true}, writerFailed{false};
    std::atomic<int64_t> writeStarted{0};
    std::thread writer;
    std::atomic<uint64_t> rejected{0};
    bool automaticStack = false;
    std::set<int> attemptedStacks;
    std::set<int> knownVariables; // bounded to the selected frame at this stop

    Impl() { worker = std::thread([this] { run(); }); }
    ~Impl() { shutdown = true; wake.notify_all(); if (worker.joinable()) worker.join(); }
    void publish() {
        state.droppedCommands = rejected.load();
        auto copy = std::make_shared<const ManagedSnapshot>(state);
        std::lock_guard lock(mutex); published = std::move(copy); dirty = false;
    }
    void log(std::string text) {
        dirty = true;
        if (text.empty()) return;
        if (text.size() > 4096) { text.resize(4096); ++state.droppedOutput; }
        if (state.output.size() == MaxOutput) { state.output.erase(state.output.begin()); ++state.droppedOutput; }
        state.output.push_back(std::move(text));
    }
    void clearStopped() {
        ++state.stopEpoch;
        state.stoppedThreadId = state.selectedThreadId = state.selectedFrameId = state.variablesReference = 0;
        state.frames.clear(); state.scopes.clear(); state.variables.clear();
        state.sourceContent.clear(); state.sourcePath.clear(); state.sourceTruncated = false;
        state.inspectionError.clear();
        automaticStack = false; attemptedStacks.clear();
        knownVariables.clear();
    }
    bool submit(Command c) {
        std::lock_guard lock(mutex);
        if (shutdown) return false;
        const bool starting = c.name == "launch" || c.name == "attach";
        if (starting) {
            if (startQueued || Active(published->state) || published->state == ManagedState::Stopping) return false;
        } else {
            if (c.session != published->session || !Active(published->state)) return false;
            if (c.epoch && (published->state != ManagedState::Paused || c.epoch != published->stopEpoch)) return false;
        }
        if (commands.size() >= 128) {
            ++rejected; return false;
        }
        try {
            if (c.name == "disconnect") commands.push_front(std::move(c));
            else commands.push_back(std::move(c));
        } catch (...) {
            ++rejected; return false;
        }
        if (starting) startQueued = true;
        wake.notify_one();
        return true;
    }
    bool queueWire(std::string data) {
        dirty = true;
        if (data.size() > 65536) { fail("DAP request exceeds 64 KiB"); return false; }
        std::lock_guard lock(writeMutex);
        if (writes.size() >= 128) { writerFailed = true; return false; }
        writes.push_back(std::move(data)); writeWake.notify_one(); return true;
    }
    int request(const std::string& name, J args = J::Obj(), int id = 0,
                std::string path = {}, uint64_t epoch = 0) {
        if (pending.size() >= 128) { fail("Managed debugger has too many outstanding requests"); return 0; }
        const int seq = sequence++;
        J msg = J::Obj(); msg.set("seq", J::Int(seq)); msg.set("type", J::Str("request"));
        msg.set("command", J::Str(name)); msg.set("arguments", std::move(args));
        if (!queueWire(dap::Frame(json::Dump(msg, false)))) return 0;
        pending.emplace(seq, Pending{name, std::move(path), epoch, id, Clock::now() + std::chrono::seconds(30)});
        return seq;
    }
    void fail(const std::string& error) {
        dirty = true;
        if (state.state != ManagedState::Error) {
            state.error = error; state.status = "Managed debugger error";
            state.state = ManagedState::Error; clearStopped(); state.threads.clear(); log(error);
        }
        stopping = true; stopDeadline = Clock::now();
    }
    void beginWriter() {
        writerStop = false; writerDone = false; writerFailed = false; writeStarted = 0;
        writer = std::thread([this] {
            for (;;) {
                std::string data;
                {
                    std::unique_lock lock(writeMutex);
                    writeWake.wait(lock, [this] { return writerStop || !writes.empty(); });
                    if (writerStop) break;
                    data = std::move(writes.front()); writes.pop_front();
                }
                size_t at = 0;
                writeStarted = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
                while (at < data.size() && !writerStop) {
                    DWORD count = 0;
                    if (!WriteFile(stdinWrite.h, data.data() + at, static_cast<DWORD>(data.size() - at), &count, nullptr) || !count) {
                        writerFailed = true; break;
                    }
                    at += count;
                }
                writeStarted = 0;
                if (writerFailed) break;
            }
            writerDone = true;
        });
    }
    void closeAdapter() {
        writerStop = true; writeWake.notify_one();
        // Only the adapter process is owned. Never terminate the target here.
        if (process.h && WaitForSingleObject(process.h, 0) == WAIT_TIMEOUT) TerminateProcess(process.h, 1);
        if (writer.joinable()) {
            while (!writerDone) {
                CancelSynchronousIo(static_cast<HANDLE>(writer.native_handle()));
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            writer.join();
        }
        stdinWrite.reset(); stdoutRead.reset(); stderrRead.reset(); process.reset();
        { std::lock_guard lock(writeMutex); writes.clear(); }
        pending.clear(); breakpointRequests.clear(); framer.reset();
        stopping = false;
    }
    bool spawn(std::string& error) {
        if (config.adapterPath.empty() && !ResolveManagedDebuggerAdapter(config.adapterPath, error)) return false;
        const std::wstring adapter = Wide(config.adapterPath);
        if (adapter.empty() || !std::filesystem::path(adapter).is_absolute()) {
            error = "Choose an absolute path to netcoredbg.exe"; return false;
        }
        const auto attributes = GetFileAttributesW(adapter.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY)) {
            error = "netcoredbg.exe was not found at the selected path"; return false;
        }
        SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
        Handle childIn, childOut, childErr;
        if (!CreatePipe(&childIn.h, &stdinWrite.h, &sa, 65536) ||
            !CreatePipe(&stdoutRead.h, &childOut.h, &sa, 65536) ||
            !CreatePipe(&stderrRead.h, &childErr.h, &sa, 65536)) {
            error = WinError("Cannot create managed debugger pipes"); return false;
        }
        if (!SetHandleInformation(stdinWrite.h, HANDLE_FLAG_INHERIT, 0) ||
            !SetHandleInformation(stdoutRead.h, HANDLE_FLAG_INHERIT, 0) ||
            !SetHandleInformation(stderrRead.h, HANDLE_FLAG_INHERIT, 0)) {
            error = WinError("Cannot isolate managed debugger pipe handles"); return false;
        }
        SIZE_T attrSize = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
        std::vector<unsigned char> attributesBuffer(attrSize);
        auto list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributesBuffer.data());
        if (!InitializeProcThreadAttributeList(list, 1, 0, &attrSize)) {
            error = WinError("Cannot prepare adapter handle list"); return false;
        }
        HANDLE inherited[] = {childIn.h, childOut.h, childErr.h};
        if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited), nullptr, nullptr)) {
            error = WinError("Cannot isolate adapter inherited handles"); DeleteProcThreadAttributeList(list); return false;
        }
        STARTUPINFOEXW si{}; si.StartupInfo.cb = sizeof(si);
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = childIn.h; si.StartupInfo.hStdOutput = childOut.h; si.StartupInfo.hStdError = childErr.h;
        si.lpAttributeList = list;
        PROCESS_INFORMATION pi{};
        auto commandLine = dap::QuoteWindowsArgument(adapter) + L" --interpreter=vscode";
        const bool ok = CreateProcessW(adapter.c_str(), commandLine.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &si.StartupInfo, &pi) != FALSE;
        if (!ok) error = WinError("Cannot start netcoredbg");
        DeleteProcThreadAttributeList(list);
        if (!ok) return false;
        CloseHandle(pi.hThread); process.reset(pi.hProcess);
        state.adapterPath = config.adapterPath;
        beginWriter(); return true;
    }
    void begin(Command c) {
        closeAdapter();
        const uint64_t next = state.session + 1;
        state = ManagedSnapshot{}; state.session = next; state.state = ManagedState::Starting;
        state.attachedSession = c.name == "attach";
        config = std::move(c.config); state.program = config.program; state.processId = config.processId;
        for (auto& source : config.breakpoints) source.path = NativeSourcePath(std::move(source.path));
        initialized = initializeComplete = configured = launchAccepted = configurationAccepted = false; sequence = 1;
        state.status = "Starting CoreCLR debug adapter"; publish();
        { std::lock_guard lock(mutex); startQueued = false; }
        std::string error;
        if (!spawn(error)) { fail(error); return; }
        J args = J::Obj(); args.set("clientID", J::Str("disasmstudio")); args.set("clientName", J::Str("DisasmStudio"));
        args.set("adapterID", J::Str("coreclr")); args.set("pathFormat", J::Str("path"));
        args.set("linesStartAt1", J::Bool(true)); args.set("columnsStartAt1", J::Bool(true));
        args.set("supportsVariableType", J::Bool(true)); args.set("supportsVariablePaging", J::Bool(false));
        args.set("supportsRunInTerminalRequest", J::Bool(false));
        request("initialize", std::move(args));
    }
    void breakpoints(const std::string& path, const std::vector<int>& lines) {
        J args = J::Obj(), source = J::Obj(), bps = J::Arr();
        source.set("path", J::Str(path)); args.set("source", std::move(source));
        std::vector<int> unique = lines;
        std::sort(unique.begin(), unique.end()); unique.erase(std::unique(unique.begin(), unique.end()), unique.end());
        for (int line : unique) { J b = J::Obj(); b.set("line", J::Int(line)); bps.push(std::move(b)); }
        args.set("breakpoints", std::move(bps)); args.set("sourceModified", J::Bool(false));
        const int seq = request("setBreakpoints", std::move(args), 0, path);
        if (seq) breakpointRequests[path] = seq;
    }
    void configure() {
        if (!initialized || !initializeComplete || configured) return;
        configured = true;
        for (const auto& source : config.breakpoints) breakpoints(source.path, source.lines);
        // DAP requires all breakpoint responses before configurationDone.
        finishConfiguration();
    }
    void finishConfiguration() {
        if (!configured || !initialized) return;
        for (const auto& [seq, p] : pending) {
            (void)seq;
            if (p.name == "setBreakpoints") return;
            if (p.name == "configurationDone") return;
        }
        initialized = false;
        if (state.supportsConfigurationDone) request("configurationDone");
        else { configurationAccepted = true; completeStartup(); }
    }
    void completeStartup() {
        if (launchAccepted && configurationAccepted && state.state == ManagedState::Starting) {
            state.state = ManagedState::Running; state.status = "Running"; request("threads");
        }
    }
    void requestStack(int thread, bool automatic = false) {
        if (thread <= 0) return;
        automaticStack = automatic;
        if (automatic) attemptedStacks.insert(thread);
        state.selectedThreadId = thread;
        state.selectedFrameId = state.variablesReference = 0;
        knownVariables.clear();
        state.frames.clear(); state.scopes.clear(); state.variables.clear();
        state.sourcePath.clear(); state.sourceContent.clear(); state.sourceTruncated = false;
        J a = J::Obj(); a.set("threadId", J::Int(thread)); a.set("startFrame", J::Int(0)); a.set("levels", J::Int(128));
        request("stackTrace", std::move(a), thread, {}, state.stopEpoch);
    }
    void requestScopes(int frame) {
        state.selectedFrameId = frame; state.variablesReference = 0;
        knownVariables.clear();
        state.scopes.clear(); state.variables.clear();
        J a = J::Obj(); a.set("frameId", J::Int(frame));
        request("scopes", std::move(a), frame, {}, state.stopEpoch);
    }
    void requestVariables(int ref) {
        if (ref <= 0) return;
        state.variablesReference = ref; state.variables.clear();
        J a = J::Obj(); a.set("variablesReference", J::Int(ref));
        request("variables", std::move(a), ref, {}, state.stopEpoch);
    }
    void requestSource(const std::string& path, int ref) {
        state.sourcePath = path; state.sourceContent.clear(); state.sourceTruncated = false;
        if (ref > 0) {
            J a = J::Obj(), source = J::Obj(); source.set("path", J::Str(path));
            source.set("sourceReference", J::Int(ref)); a.set("source", std::move(source)); a.set("sourceReference", J::Int(ref));
            request("source", std::move(a), ref, path, state.stopEpoch);
        } else if (!path.empty()) {
            auto wide = Wide(path);
            if (wide.empty() || !std::filesystem::path(wide).is_absolute() || wide.starts_with(L"\\\\")) {
                state.inspectionError = "Source must be a local absolute path; remote sources are not read automatically";
                return;
            }
            std::ifstream input(std::filesystem::path(wide), std::ios::binary);
            if (!input) { state.inspectionError = "Source file unavailable: " + path; return; }
            state.sourceContent.resize(MaxSource);
            input.read(state.sourceContent.data(), static_cast<std::streamsize>(MaxSource));
            state.sourceContent.resize(static_cast<size_t>(input.gcount()));
            state.sourceTruncated = input.peek() != std::char_traits<char>::eof();
            if (state.sourceContent.starts_with("\xEF\xBB\xBF")) state.sourceContent.erase(0, 3);
        }
    }
    void execute(Command c) {
        if (c.name == "launch" || c.name == "attach") { begin(std::move(c)); return; }
        if (c.session != state.session || !Active(state.state)) return;
        if (c.epoch && (state.state != ManagedState::Paused || c.epoch != state.stopEpoch)) return;
        if (c.name == "disconnect") {
            if (!state.attachedSession && !c.flag) {
                state.inspectionError = "netcoredbg cannot detach a launched target. Continue running, or explicitly end the launched target.";
                log(state.inspectionError);
                return;
            }
            J a = J::Obj(); a.set("terminateDebuggee", J::Bool(c.flag)); a.set("restart", J::Bool(false));
            request("disconnect", std::move(a)); clearStopped(); state.threads.clear();
            state.state = ManagedState::Stopping; state.status = "Disconnecting managed debugger";
            stopping = true; stopDeadline = Clock::now() + std::chrono::seconds(3); return;
        }
        if (c.name == "setBreakpoints") {
            if (!configured) {
                auto p = std::find_if(config.breakpoints.begin(), config.breakpoints.end(), [&](const auto& b) { return b.path == c.path; });
                if (p != config.breakpoints.end()) p->lines = c.lines;
                else if (config.breakpoints.size() < 32) config.breakpoints.push_back({c.path, c.lines});
            } else {
                if (!breakpointRequests.contains(c.path) && breakpointRequests.size() >= 32) {
                    state.inspectionError = "Managed source breakpoints are limited to 32 source files";
                    return;
                }
                breakpoints(c.path, c.lines);
            }
            return;
        }
        if (c.name == "threads") { if (state.state != ManagedState::Starting) request("threads"); return; }
        if (c.name == "pause") {
            if (state.state != ManagedState::Running) return;
            if (c.id <= 0 && !state.threads.empty()) c.id = state.threads.front().id;
            if (c.id <= 0) { state.inspectionError = "Refresh managed threads before pausing"; return; }
            J a = J::Obj(); a.set("threadId", J::Int(c.id)); request("pause", std::move(a)); return;
        }
        if (c.name == "stackTrace") { requestStack(c.id); return; }
        if (c.name == "scopes") {
            if (std::none_of(state.frames.begin(), state.frames.end(), [&](const auto& f) { return f.id == c.id; })) return;
            requestScopes(c.id);
            const auto f = std::find_if(state.frames.begin(), state.frames.end(), [&](const auto& row) { return row.id == c.id; });
            if (f != state.frames.end()) requestSource(f->sourcePath, f->sourceReference);
            return;
        }
        if (c.name == "variables") {
            if (knownVariables.contains(c.id)) requestVariables(c.id);
            else state.inspectionError = "Variable reference is no longer available in this frame, or the inspection limit was reached";
            return;
        }
        if (c.name == "source") { requestSource(c.path, c.id); return; }
        if (c.name == "continue" || c.name == "next" || c.name == "stepIn" || c.name == "stepOut") {
            if (c.id <= 0 || std::none_of(state.threads.begin(), state.threads.end(), [&](const auto& t) { return t.id == c.id; })) return;
            J a = J::Obj(); a.set("threadId", J::Int(c.id)); a.set("singleThread", J::Bool(false));
            clearStopped(); state.state = ManagedState::Running; state.status = "Running";
            request(c.name, std::move(a), c.id);
        }
    }
    void response(const J& message) {
        const int seq = Number(message, "request_seq", -1);
        auto found = pending.find(seq); if (found == pending.end()) return;
        Pending p = std::move(found->second); pending.erase(found);
        if (Text(message, "command") != p.name) { fail("DAP response command does not match its request"); return; }
        if (p.epoch && (state.state != ManagedState::Paused || p.epoch != state.stopEpoch)) return;
        if (!message.getBool("success")) {
            const std::string error = p.name + ": " + Text(message, "message");
            if (p.name == "initialize" || p.name == "launch" || p.name == "attach" || p.name == "configurationDone") fail(error);
            else {
                state.inspectionError = error; log(error);
                if (state.state == ManagedState::Running &&
                    (p.name == "continue" || p.name == "next" || p.name == "stepIn" || p.name == "stepOut")) {
                    // A rejected execution request did not resume the target.
                    state.state = ManagedState::Paused; state.stoppedThreadId = p.id;
                    state.status = "Paused (execution request rejected)"; request("threads"); requestStack(p.id);
                }
            }
            if (p.name == "setBreakpoints") finishConfiguration();
            return;
        }
        const auto& body = Child(message, "body");
        if (p.name == "initialize") {
            initializeComplete = true;
            state.supportsConfigurationDone = body.getBool("supportsConfigurationDoneRequest");
            J a = J::Obj();
            if (state.attachedSession) a.set("processId", J::Int(config.processId));
            else {
                a.set("program", J::Str(config.program)); a.set("cwd", J::Str(config.cwd));
                J args = J::Arr(); for (const auto& arg : config.args) args.push(J::Str(arg));
                a.set("args", std::move(args)); a.set("stopAtEntry", J::Bool(config.stopAtEntry));
                a.set("console", J::Str("internalConsole")); a.set("justMyCode", J::Bool(false));
            }
            request(state.attachedSession ? "attach" : "launch", std::move(a));
            configure();
        } else if (p.name == "launch" || p.name == "attach") {
            launchAccepted = true; completeStartup();
        } else if (p.name == "configurationDone") {
            configurationAccepted = true; completeStartup();
        } else if (p.name == "disconnect") {
            state.state = ManagedState::Detached; state.status = "Detached"; stopDeadline = Clock::now();
        } else if (p.name == "threads" && Active(state.state)) {
            state.threads.clear();
            for (const auto& t : Child(body, "threads").arr) {
                if (state.threads.size() == MaxRows) break;
                int id = Number(t, "id");
                if (id > 0) state.threads.push_back({id, Text(t, "name")});
            }
            if (state.state == ManagedState::Paused && !state.selectedThreadId && !state.threads.empty()) requestStack(state.threads.front().id,true);
            else if (state.state == ManagedState::Paused && automaticStack && state.frames.empty() &&
                     attemptedStacks.size() < 16 && std::none_of(pending.begin(),pending.end(),
                         [](const auto& item) { return item.second.name == "stackTrace"; })) {
                const auto next = std::find_if(state.threads.begin(),state.threads.end(),
                    [&](const auto& t) { return !attemptedStacks.contains(t.id); });
                if (next != state.threads.end()) requestStack(next->id,true);
            }
        } else if (p.name == "stackTrace" && p.id == state.selectedThreadId) {
            state.frames.clear();
            for (const auto& f : Child(body, "stackFrames").arr) {
                if (state.frames.size() == 128) break;
                ManagedFrame row; row.id = Number(f, "id", -1); row.name = Text(f, "name");
                row.line = Number(f, "line"); row.column = Number(f, "column");
                row.sourcePath = NativeSourcePath(Text(Child(f, "source"), "path", 32768));
                row.sourceReference = Number(Child(f, "source"), "sourceReference");
                if (row.id >= 0) state.frames.push_back(std::move(row));
            }
            if (!state.frames.empty()) {
                auto frame = state.frames.front();
                requestScopes(frame.id); requestSource(frame.sourcePath, frame.sourceReference);
            } else if (automaticStack && attemptedStacks.size() < 16) {
                const auto next = std::find_if(state.threads.begin(),state.threads.end(),
                    [&](const auto& t) { return !attemptedStacks.contains(t.id); });
                if (next != state.threads.end()) requestStack(next->id,true);
            }
        } else if (p.name == "scopes" && p.id == state.selectedFrameId) {
            state.scopes.clear();
            for (const auto& s : Child(body, "scopes").arr) {
                if (state.scopes.size() == 64) break;
                state.scopes.push_back({Text(s, "name"), Number(s, "variablesReference"), s.getBool("expensive")});
                if (state.scopes.back().variablesReference > 0)
                    knownVariables.insert(state.scopes.back().variablesReference);
            }
            for (const auto& s : state.scopes) if (!s.expensive && s.variablesReference > 0) { requestVariables(s.variablesReference); break; }
        } else if (p.name == "variables" && p.id == state.variablesReference) {
            state.variables.clear();
            for (const auto& v : Child(body, "variables").arr) {
                if (state.variables.size() == MaxRows) { state.inspectionError = "Variables truncated to 512 rows"; break; }
                state.variables.push_back({Text(v, "name"), Text(v, "value"), Text(v, "type"), Number(v, "variablesReference")});
                if (state.variables.back().variablesReference > 0 && knownVariables.size() < 4096)
                    knownVariables.insert(state.variables.back().variablesReference);
            }
        } else if (p.name == "source" && p.path == state.sourcePath) {
            const auto& content = Child(body, "content");
            if (content.isStr()) {
                state.sourceContent = content.str.substr(0, MaxSource);
                state.sourceTruncated = content.str.size() > MaxSource;
            }
        } else if (p.name == "setBreakpoints") {
            if (breakpointRequests[p.path] != seq) return;
            std::erase_if(state.breakpoints, [&](const auto& b) { return b.path == p.path; });
            for (const auto& b : Child(body, "breakpoints").arr) {
                if (state.breakpoints.size() >= 8192) break;
                state.breakpoints.push_back({Number(b, "id"), Number(b, "line"), b.getBool("verified"), p.path, Text(b, "message")});
            }
            finishConfiguration();
        }
    }
    void event(const J& message) {
        const auto name = Text(message, "event"); const auto& body = Child(message, "body");
        if (name == "initialized") { initialized = true; configure(); }
        else if (name == "stopped" && !stopping) {
            clearStopped(); state.state = ManagedState::Paused; state.status = "Paused: " + Text(body, "reason");
            state.stoppedThreadId = Number(body, "threadId");
            request("threads"); requestStack(state.stoppedThreadId,true);
        } else if (name == "continued" && !stopping) {
            clearStopped(); state.state = ManagedState::Running; state.status = "Running";
        } else if (name == "terminated" || name == "exited") {
            clearStopped(); state.threads.clear();
            state.state = ManagedState::Ended; state.status = name == "exited" ? "Target exited (" + std::to_string(body.getInt("exitCode")) + ")" : "Managed session ended";
            stopping = true; stopDeadline = Clock::now() + std::chrono::milliseconds(200);
        } else if (name == "output") log(Text(body, "category", 64) + ": " + Text(body, "output", 4096));
        else if (name == "process") {
            state.processId = static_cast<uint32_t>(Number(body, "systemProcessId"));
        } else if (name == "breakpoint") {
            const auto& b = Child(body, "breakpoint"); const int id = Number(b, "id");
            for (auto& row : state.breakpoints) if (id && row.id == id) {
                row.verified = b.getBool("verified"); row.line = Number(b, "line", row.line); row.message = Text(b, "message");
            }
        }
    }
    bool readPipe(HANDLE pipe, bool protocol) {
        for (unsigned iteration = 0; iteration < 32; ++iteration) {
            DWORD available = 0;
            if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr)) return false;
            if (!available) return true;
            char data[4096]; DWORD read = 0;
            if (!ReadFile(pipe, data, std::min<DWORD>(sizeof(data), available), &read, nullptr) || !read) return false;
            dirty = true;
            if (!protocol) { log("adapter: " + std::string(data, read)); continue; }
            if (!framer.append(std::string_view(data, read))) { fail(framer.error()); return false; }
            for (;;) {
                std::string text; const auto result = framer.pop(text);
                if (result == dap::Framer::Result::NeedMore) break;
                if (result == dap::Framer::Result::Error) { fail(framer.error()); return false; }
                J message; json::JsonParseLimits limits;
                limits.maxDepth = 48; limits.maxNodes = 65536; limits.maxStringBytes = dap::MaxMessageBytes;
                limits.maxStringTokenBytes = dap::MaxMessageBytes; limits.maxContainerEntries = 16384;
                if (!json::Parse(text, message, limits) || !message.isObj()) { fail("Malformed or oversized DAP JSON response"); return false; }
                const auto type = Text(message, "type");
                if (type == "response") response(message);
                else if (type == "event") event(message);
                else if (type == "request") {
                    J reply = J::Obj(); reply.set("seq", J::Int(sequence++)); reply.set("type", J::Str("response"));
                    reply.set("request_seq", J::Int(Number(message, "seq"))); reply.set("command", J::Str(Text(message, "command")));
                    reply.set("success", J::Bool(false)); reply.set("message", J::Str("DisasmStudio does not support adapter reverse requests"));
                    queueWire(dap::Frame(json::Dump(reply, false)));
                }
            }
        }
        return true;
    }
    void run() noexcept {
        try {
            bool closing = false;
            for (;;) {
                std::deque<Command> batch;
                { std::unique_lock lock(mutex);
                  wake.wait_for(lock, std::chrono::milliseconds(10), [&] { return shutdown || !commands.empty(); });
                  batch.swap(commands); }
                if (shutdown && !closing) {
                    closing = true;
                    if (process.h && Active(state.state)) {
                        // netcoredbg owns its launched child and cannot detach it.
                        // Closing this owner ends a launched session, but never
                        // requests termination of an externally attached process.
                        Command c; c.name = "disconnect"; c.session = state.session;
                        c.flag = !state.attachedSession;
                        execute(std::move(c));
                    } else if (!process.h) break;
                }
                if (!closing) for (auto& c : batch) { dirty = true; execute(std::move(c)); }
                if (process.h) {
                    const bool readOk = readPipe(stdoutRead.h, true);
                    readPipe(stderrRead.h, false);
                    const auto now = Clock::now();
                    const auto started = writeStarted.load();
                    const auto millis = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
                    if (writerFailed || (started && millis - started > 5000)) fail("Managed adapter input pipe stalled or closed");
                    if (!readOk && !stopping) fail("Managed adapter output pipe closed unexpectedly");
                    if (WaitForSingleObject(process.h, 0) == WAIT_OBJECT_0 && !stopping) fail("Managed adapter exited unexpectedly");
                    if (!stopping) {
                        for (auto it = pending.begin(); it != pending.end();) {
                            if (now < it->second.deadline) { ++it; continue; }
                            const std::string name = it->second.name; it = pending.erase(it);
                            if (name == "initialize" || name == "launch" || name == "attach" || name == "configurationDone") {
                                fail("Managed adapter timed out during " + name); break;
                            }
                            state.inspectionError = "Managed adapter timed out during " + name; log(state.inspectionError);
                        }
                    }
                    if (stopping && now >= stopDeadline) {
                        closeAdapter();
                        if (state.state == ManagedState::Stopping) { state.state = ManagedState::Detached; state.status = "Detached (adapter did not acknowledge disconnect)"; }
                        if (closing) { publish(); break; }
                    }
                } else if (closing) break;
                if (dirty || state.droppedCommands != rejected.load()) publish();
            }
        } catch (const std::exception& e) {
            state.error = std::string("Managed worker failed: ") + e.what(); state.state = ManagedState::Error;
        } catch (...) { state.error = "Managed worker failed"; state.state = ManagedState::Error; }
        closeAdapter();
        {
            std::lock_guard lock(mutex);
            startQueued = false;
            shutdown = true; // A stopped worker cannot admit another launch.
        }
        try { publish(); } catch (...) {}
    }
};

ManagedDebugger::ManagedDebugger() : impl_(std::make_unique<Impl>()) {}
ManagedDebugger::~ManagedDebugger() = default;
std::shared_ptr<const ManagedSnapshot> ManagedDebugger::snapshot() const {
    std::lock_guard lock(impl_->mutex);
    // Admission is already exclusive before the worker has begun the session.
    // A prebuilt immutable view also keeps this render-thread read allocation-free.
    return impl_->startQueued ? impl_->pendingStart : impl_->published;
}
namespace {
bool ValidConfig(const ManagedConfig& c, bool attach) {
    if (!SafeString(c.adapterPath, 32768) || !SafeString(c.program, 32768) || !SafeString(c.cwd, 32768) ||
        c.breakpoints.size() > 32 || c.args.size() > 64) return false;
    size_t size = c.program.size() + c.cwd.size();
    for (const auto& a : c.args) { if (!SafeString(a, 4096)) return false; size += a.size(); }
    if (size > 48000) return false;
    for (const auto& b : c.breakpoints) if (!ValidBreakpoints(b.path, b.lines)) return false;
    return attach ? c.processId > 0 && c.processId <= INT_MAX : !c.program.empty();
}
}
bool ManagedDebugger::launch(const ManagedConfig& c) {
    if (!ValidConfig(c, false)) return false;
    Impl::Command cmd; cmd.name = "launch"; cmd.config = c; return impl_->submit(std::move(cmd));
}
bool ManagedDebugger::attach(const ManagedConfig& c) {
    if (!ValidConfig(c, true)) return false;
    Impl::Command cmd; cmd.name = "attach"; cmd.config = c; return impl_->submit(std::move(cmd));
}
bool ManagedDebugger::disconnect(uint64_t session, bool terminate) {
    Impl::Command c; c.name = "disconnect"; c.session = session; c.flag = terminate; return impl_->submit(std::move(c));
}
bool ManagedDebugger::pause(uint64_t session, int thread) {
    Impl::Command c; c.name = "pause"; c.session = session; c.id = thread; return impl_->submit(std::move(c));
}
#define DS_MANAGED_STOP_COMMAND(method, protocol) \
bool ManagedDebugger::method(uint64_t session, uint64_t epoch, int id) { \
    if (!epoch || id < 0) return false; \
    Impl::Command c; c.name = protocol; c.session = session; c.epoch = epoch; c.id = id; return impl_->submit(std::move(c)); \
}
DS_MANAGED_STOP_COMMAND(resume, "continue")
DS_MANAGED_STOP_COMMAND(stepInto, "stepIn")
DS_MANAGED_STOP_COMMAND(stepOver, "next")
DS_MANAGED_STOP_COMMAND(stepOut, "stepOut")
DS_MANAGED_STOP_COMMAND(stackTrace, "stackTrace")
DS_MANAGED_STOP_COMMAND(scopes, "scopes")
DS_MANAGED_STOP_COMMAND(variables, "variables")
#undef DS_MANAGED_STOP_COMMAND
bool ManagedDebugger::threads(uint64_t session) {
    Impl::Command c; c.name = "threads"; c.session = session; return impl_->submit(std::move(c));
}
bool ManagedDebugger::source(uint64_t session, uint64_t epoch, const std::string& path, int ref) {
    if (!epoch || ref < 0 || !SafeString(path, 32768)) return false;
    Impl::Command c; c.name = "source"; c.session = session; c.epoch = epoch; c.path = NativeSourcePath(path); c.id = ref;
    return impl_->submit(std::move(c));
}
bool ManagedDebugger::setBreakpoints(uint64_t session, const std::string& path, const std::vector<int>& lines) {
    if (!ValidBreakpoints(path, lines)) return false;
    Impl::Command c; c.name = "setBreakpoints"; c.session = session; c.path = NativeSourcePath(path); c.lines = lines;
    return impl_->submit(std::move(c));
}
}
