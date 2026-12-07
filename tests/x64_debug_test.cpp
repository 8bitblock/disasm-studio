#include "fixtures/native_allocation_fixture.h"
#include "fixtures/register_command_fixture.h"
// Live end-to-end check for the production x64 debugger path.  The test binary
// launches itself as the debuggee; an inherited environment marker prevents
// recursion and gives the child a deterministic, short-lived workload.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include "Core/Debugger.h"
#include "fixtures/software_breakpoint_fixture.h"
#include "fixtures/hardware_breakpoint_fixture.h"
#include "fixtures/memory_command_fixture.h"
#include "fixtures/observer_command_fixture.h"
#include "Core/ExecutionChanges.h"
#include "fixtures/network_http_fixture.h"
#include "fixtures/native_action_fixture.h"

#include <windows.h>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); ++g_fail; } } while (0)

// The attach/stepping fixture deliberately has two threads hammering the same
// direct CALL. Its exact code addresses are recovered as image RVAs by the
// parent, so ASLR does not weaken the assertions.
static volatile LONG g_fixtureStop = 0;
static volatile LONG g_fixtureData = 0;
// Dedicated memory-write target. Worker threads intentionally mutate
// g_fixtureData, which made an immediate write/readback assertion race them.
static volatile LONG g_fixtureScratch = 0;
static volatile LONG g_fixtureHits = 0;
static DWORD g_fixtureWorkerTids[2]{};
static volatile LONG g_fixtureSecondaryTid = 0;
static volatile LONG g_fixtureTlsEntries = 0;
static void NTAPI fixtureTlsCallback(void*, DWORD reason, void*) {
    if (reason == DLL_PROCESS_ATTACH) InterlockedIncrement(&g_fixtureTlsEntries);
}
#pragma section(".CRT$XLB", long, read)
extern "C" __declspec(allocate(".CRT$XLB")) PIMAGE_TLS_CALLBACK g_fixtureTlsCallback = fixtureTlsCallback;
#pragma comment(linker, "/include:_tls_used")
#pragma comment(linker, "/include:g_fixtureTlsCallback")

// Only this dedicated child peer may be terminated by the exclusive-step
// regression. After publishing ready it owns no locks and calls no APIs.
static volatile LONG g_exclusivePeerTid = 0;
static volatile LONG g_exclusivePeerReady = 0;
static volatile LONG g_exclusivePeerStop = 0;



#pragma optimize("", off)
__declspec(noinline) static LONG fixtureLeaf(LONG input) {
    const LONG hit = InterlockedIncrement(&g_fixtureHits);
    return input + hit + 7;
}

__declspec(noinline) static LONG fixtureCaller(LONG input) {
    const LONG value = fixtureLeaf(input);
    InterlockedExchangeAdd(&g_fixtureData, value & 1);
    return value ^ 0x13579BDF;
}
#pragma optimize("", on)

static DWORD WINAPI fixtureWorker(void* parameter) {
    const LONG seed = static_cast<LONG>(reinterpret_cast<uintptr_t>(parameter));
    while (InterlockedCompareExchange(&g_fixtureStop, 0, 0) == 0) {
        (void)fixtureCaller(seed);
        SwitchToThread();
    }
    return 0;
}

static bool waitPaused(Debugger& debugger, int timeoutMs) {
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 10) {
        if (debugger.snapshot().state == DbgState::Paused) return true;
        Sleep(10);
    }
    return false;
}

static bool waitTerminated(Debugger& debugger, int timeoutMs) {
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 10) {
        const DbgState state = debugger.snapshot().state;
        if (state == DbgState::Terminated || state == DbgState::Detached) return true;
        Sleep(10);
    }
    return false;
}

static bool waitRunning(Debugger& debugger, int timeoutMs) {
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 5) {
        if (debugger.snapshot().state == DbgState::Running) return true;
        Sleep(5);
    }
    return false;
}

static bool waitPausedAt(Debugger& debugger, uint64_t address, int timeoutMs,
                         uint32_t ownerTid = 0) {
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 5) {
        const DbgSnapshot snapshot = debugger.snapshot();
        if (snapshot.state == DbgState::Paused && snapshot.regs.rip == address &&
            (!ownerTid || snapshot.activeTid == ownerTid))
            return true;
        Sleep(5);
    }
    return false;
}

static bool waitPausedEvent(Debugger& debugger, const char* eventText, int timeoutMs) {
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 5) {
        const DbgSnapshot snapshot = debugger.snapshot();
        if (snapshot.state == DbgState::Paused &&
            snapshot.lastEvent.find(eventText) != std::string::npos)
            return true;
        Sleep(5);
    }
    return false;
}

static bool waitSoftwareStop(Debugger& debugger, uint64_t address,
                             uint32_t minimumHits, int timeoutMs) {
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 5) {
        const DbgSnapshot snapshot = debugger.snapshot();
        if (snapshot.state == DbgState::Paused && snapshot.regs.rip == address) {
            for (const auto& bp : snapshot.breakpoints)
                if (bp.address == address && bp.hits >= minimumHits) return true;
        }
        Sleep(5);
    }
    return false;
}

static bool waitSecondChance(Debugger& debugger, int timeoutMs) {
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 10) {
        const DbgSnapshot snapshot = debugger.snapshot();
        if (snapshot.state == DbgState::Paused && snapshot.exceptionSequence &&
            !snapshot.exceptionFirstChance)
            return true;
        Sleep(10);
    }
    return false;
}

static bool liveTestRequired() {
    char value[8]{};
    return GetEnvironmentVariableA("DS_REQUIRE_LIVE_DEBUG_TESTS", value,
                                   static_cast<DWORD>(sizeof(value))) != 0 &&
           value[0] == '1';
}

static int debuggeeMain() {
    volatile unsigned value = GetCurrentProcessId();
    for (unsigned i = 0; i < 10000; ++i) value = value * 1664525u + 1013904223u;
    Sleep(3000); // leave a deterministic running window for async-mutation/detach checks
    return value == 0xFFFFFFFFu ? 1 : 0;
}

// History redirects a thread only after this child's own startup and peer
// rendezvous have completed. Redirecting the initial loader breakpoint could
// leave a CREATE_THREAD event pending during the 4,096-instruction recording.
static DWORD g_historyPeerTids[2]{};
static DWORD WINAPI historyFixturePeer(void* ready) {
    if(!SetEvent(static_cast<HANDLE>(ready)))return 1;
    Sleep(INFINITE);
    return 0;
}
__declspec(noinline) static void historyFixtureReady() {
    for(;;)Sleep(INFINITE);
}
static int historyDebuggeeMain() {
    HANDLE ready[2]{CreateEventA(nullptr,TRUE,FALSE,nullptr),CreateEventA(nullptr,TRUE,FALSE,nullptr)};
    if(!ready[0]||!ready[1])return 81;
    HANDLE peers[2]{
        CreateThread(nullptr,0,historyFixturePeer,ready[0],0,&g_historyPeerTids[0]),
        CreateThread(nullptr,0,historyFixturePeer,ready[1],0,&g_historyPeerTids[1])};
    if(!peers[0]||!peers[1]||WaitForMultipleObjects(2,ready,TRUE,5000)!=WAIT_OBJECT_0)return 82;
    historyFixtureReady();
    return 0;
}

static int fixtureDebuggeeMain() {
    InterlockedExchange(&g_fixtureStop, 0);
    InterlockedExchange(&g_fixtureData, 0);
    InterlockedExchange(&g_fixtureScratch, 0);
    InterlockedExchange(&g_fixtureHits, 0);

    char workerCount[2]{};
    const bool singleWorker = GetEnvironmentVariableA("DS_X64_FIXTURE_WORKERS", workerCount, sizeof(workerCount)) && workerCount[0] == '1';
    HANDLE workers[2] = {
        CreateThread(nullptr, 0, fixtureWorker, reinterpret_cast<void*>(1), 0, &g_fixtureWorkerTids[0]),
        singleWorker ? nullptr : CreateThread(nullptr, 0, fixtureWorker, reinterpret_cast<void*>(2), 0, &g_fixtureWorkerTids[1]),
    };
    InterlockedExchange(&g_fixtureSecondaryTid,
        workers[1] ? static_cast<LONG>(GetThreadId(workers[1])) : 0);
    char readyName[128]{};
    if (GetEnvironmentVariableA("DS_X64_FIXTURE_READY", readyName,
                                static_cast<DWORD>(sizeof(readyName)))) {
        HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, readyName);
        if (ready) { SetEvent(ready); CloseHandle(ready); }
    }

    // Include the additional held-stop pause/resume checks. Their debugger-side
    // work consumes wall-clock time while these workers cannot make progress;
    // the controller still stops the fixture explicitly on the success path.
    const ULONGLONG deadline = GetTickCount64() + 90000;
    while (InterlockedCompareExchange(&g_fixtureStop, 0, 0) == 0 &&
           GetTickCount64() < deadline)
        Sleep(5);
    InterlockedExchange(&g_fixtureStop, 1);
    for (HANDLE worker : workers)
        if (worker) WaitForSingleObject(worker, 5000);
    for (HANDLE worker : workers)
        if (worker) CloseHandle(worker);
    return 0;
}

static DWORD WINAPI exclusivePeerWorker(void*) {
    InterlockedExchange(&g_exclusivePeerTid, static_cast<LONG>(GetCurrentThreadId()));
    InterlockedExchange(&g_exclusivePeerReady, 1);
    while (!InterlockedCompareExchange(&g_exclusivePeerStop, 0, 0))
        YieldProcessor();
    return 0;
}

static int exclusivePeerDebuggeeMain() {
    HANDLE peer = CreateThread(nullptr, 0, exclusivePeerWorker, nullptr, 0, nullptr);
    if (!peer) return 30;
    while (!InterlockedCompareExchange(&g_exclusivePeerReady, 0, 0))
        SwitchToThread();
    // The parent owns a breakpoint at this function's direct CALL to fixtureLeaf.
    // Its peer is now exclusively inside the lock-free loop above.
    (void)fixtureCaller(7);
    InterlockedExchange(&g_exclusivePeerStop, 1);
    const DWORD waited = WaitForSingleObject(peer, 5000);
    CloseHandle(peer);
    return waited == WAIT_OBJECT_0 ? 0 : 31;
}

static int crashingDebuggeeMain() {
    volatile int* invalid = nullptr;
    *invalid = 1;
    return 0;
}

// A completely local stand-in for the sort of hosted reply service used by a
// networked crackme. Both ends live in the debuggee, so the fixture is
// deterministic and never contacts the public network, while still exercising
// name resolution, connect, send, and recv in the production debugger.
static DWORD WINAPI networkReplyWorker(void* parameter) {
    const SOCKET listener = static_cast<SOCKET>(reinterpret_cast<uintptr_t>(parameter));
    SOCKET peer = accept(listener, nullptr, nullptr);
    if (peer == INVALID_SOCKET) return 1;
    char request[64]{};
    const int received = recv(peer, request, static_cast<int>(sizeof(request)), 0);
    static constexpr char reply[] = "hosted-reply:accepted";
    if (received > 0)
        (void)send(peer, reply, static_cast<int>(sizeof(reply) - 1), 0);
    closesocket(peer);
    return received > 0 ? 0 : 2;
}

static int networkDebuggeeMain() {
    char releaseName[128]{};
    if (!GetEnvironmentVariableA("DS_X64_NETWORK_RELEASE", releaseName, sizeof(releaseName)))
        return 16;
    HANDLE release = OpenEventA(SYNCHRONIZE, FALSE, releaseName);
    if (!release) return 16;
    struct CloseRelease {
        HANDLE handle;
        ~CloseRelease() { CloseHandle(handle); }
    } closeRelease{release};
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) return 10;

    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) { WSACleanup(); return 11; }
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) == SOCKET_ERROR ||
        listen(listener, 1) == SOCKET_ERROR) {
        closesocket(listener); WSACleanup(); return 12;
    }
    int localLength = sizeof(local);
    if (getsockname(listener, reinterpret_cast<sockaddr*>(&local), &localLength) == SOCKET_ERROR) {
        closesocket(listener); WSACleanup(); return 13;
    }

    HANDLE replyWorker = CreateThread(nullptr, 0, networkReplyWorker,
        reinterpret_cast<void*>(static_cast<uintptr_t>(listener)), 0, nullptr);
    if (!replyWorker) { closesocket(listener); WSACleanup(); return 14; }

    char service[16]{};
    std::snprintf(service, sizeof(service), "%u", static_cast<unsigned>(ntohs(local.sin_port)));
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* addresses = nullptr;
    const int resolved = getaddrinfo("localhost", service, &hints, &addresses);
    SOCKET client = INVALID_SOCKET;
    if (resolved == 0) {
        for (addrinfo* it = addresses; it; it = it->ai_next) {
            client = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
            if (client != INVALID_SOCKET &&
                connect(client, it->ai_addr, static_cast<int>(it->ai_addrlen)) == 0)
                break;
            if (client != INVALID_SOCKET) closesocket(client);
            client = INVALID_SOCKET;
        }
    }

    int replyLength = SOCKET_ERROR;
    char reply[64]{};
    static constexpr char request[] = "crackme-query:serial";
    if (client != INVALID_SOCKET &&
        send(client, request, static_cast<int>(sizeof(request) - 1), 0) > 0)
        replyLength = recv(client, reply, static_cast<int>(sizeof(reply)), 0);

    if (addresses) freeaddrinfo(addresses);
    if (client != INVALID_SOCKET) closesocket(client);
    WaitForSingleObject(replyWorker, 5000);
    DWORD workerResult = 99;
    (void)GetExitCodeThread(replyWorker, &workerResult);
    CloseHandle(replyWorker);
    closesocket(listener);
    const bool rawOk = resolved == 0 && replyLength > 0 && workerResult == 0 &&
        std::string(reply, reply + replyLength) == "hosted-reply:accepted";
    const bool failedBooleanSendsOk = ds::testfixture::RunExpectedFailedBooleanIo();
    const bool winHttpOk = ds::testfixture::RunLocalWinHttpExchange();
    const bool winInetOk = ds::testfixture::RunLocalWinInetExchange();
    WSACleanup();
    // The controller explicitly releases this target after inspecting coverage.
    // A scheduling delay must not reset the observed session before assertions.
    const bool inspected = WaitForSingleObject(release, 60000) == WAIT_OBJECT_0;
    return inspected && rawOk && failedBooleanSendsOk && winHttpOk && winInetOk ? 0 : 15;
}

struct NetworkFixtureRelease {
    HANDLE event = nullptr;
    std::string name;
    NetworkFixtureRelease() {
        static unsigned sequence = 0;
        name = "Local\\DisasmStudioNetworkRelease_" + std::to_string(GetCurrentProcessId()) +
            "_" + std::to_string(++sequence);
        event = CreateEventA(nullptr, TRUE, FALSE, name.c_str());
    }
    bool signal() const { return event && SetEvent(event); }
    ~NetworkFixtureRelease() { if (event) { SetEvent(event); CloseHandle(event); } }
};

static void checkLocalHttpPeerCancellation() {
    WSADATA winsock{};
    const bool started = WSAStartup(MAKEWORD(2, 2), &winsock) == 0;
    CHECK(started);
    if (!started) return;
    for (bool connectBeforeCancel : {false, true}) {
        ds::testfixture::LocalHttpPeer state;
        state.listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in local{};
        local.sin_family = AF_INET; local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int length = sizeof(local);
        u_long nonblocking = 1;
        const bool listening = state.listener != INVALID_SOCKET &&
            bind(state.listener, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != SOCKET_ERROR &&
            listen(state.listener, 1) != SOCKET_ERROR &&
            getsockname(state.listener, reinterpret_cast<sockaddr*>(&local), &length) != SOCKET_ERROR &&
            ioctlsocket(state.listener, FIONBIO, &nonblocking) != SOCKET_ERROR;
        CHECK(listening);
        if (!listening) { if (state.listener != INVALID_SOCKET) closesocket(state.listener); continue; }
        HANDLE worker = CreateThread(nullptr, 0, ds::testfixture::LocalHttpReplyWorker, &state, 0, nullptr);
        CHECK(worker != nullptr);
        if (!worker) { closesocket(state.listener); continue; }
        SOCKET client = INVALID_SOCKET;
        if (connectBeforeCancel) {
            client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            CHECK(client != INVALID_SOCKET &&
                connect(client, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != SOCKET_ERROR);
            const ULONGLONG deadline = GetTickCount64() + 3000;
            while (!state.accepted.load(std::memory_order_acquire) && GetTickCount64() < deadline) Sleep(1);
            CHECK(state.accepted.load(std::memory_order_acquire));
            // Keep the connection open without sending any request bytes: the
            // worker must leave its receive wait on cancellation alone.
        }
        const ULONGLONG beforeJoin = GetTickCount64();
        const DWORD result = ds::testfixture::JoinLocalHttpPeer(state, worker);
        CHECK(result != STILL_ACTIVE && result != 99);
        CHECK(GetTickCount64() - beforeJoin < 3000);
        if (client != INVALID_SOCKET) closesocket(client);
    }
    WSACleanup();
}

static bool launchSelf(Debugger& debugger, const char* self, std::string& error,
                       const char* mode = "1", bool breakAtEntry = true,
                       bool containedJob = false, const char* networkRelease = nullptr) {
    SetEnvironmentVariableA("DS_X64_DEBUGGEE", mode);
    SetEnvironmentVariableA("DS_X64_NETWORK_RELEASE", networkRelease);
    DbgLaunchRequest request;
    request.executable = self;
    request.breakAtEntry = breakAtEntry;
    request.containedJob = containedJob;
    const ULONGLONG requestedAt = GetTickCount64();
    const uint64_t requestId = debugger.requestLaunch(std::move(request), &error);
    CHECK(GetTickCount64() - requestedAt < 500);
    bool launched = false;
    if (requestId) {
        for (int elapsed = 0; elapsed < 35000; elapsed += 10) {
            const auto lifecycle = debugger.lifecycleSnapshot();
            if (lifecycle.requestId == requestId && lifecycle.completed) {
                launched = lifecycle.succeeded && !lifecycle.cancelled;
                error = lifecycle.error;
                if (launched) {
                    const auto snapshot = debugger.snapshot();
                    CHECK(DebugTargetIdentityMatches(lifecycle.target,
                        {snapshot.pid, snapshot.sessionGeneration}));
                    CHECK(!snapshot.modules.empty());
                    const auto regions = debugger.queryRegions(DebugTargetIdentity{snapshot.pid, snapshot.sessionGeneration});
                    CHECK(regions.complete && regions.error.empty() && !regions.regions.empty());
                }
                break;
            }
            Sleep(10);
        }
        if (!launched && error.empty()) {
            debugger.cancelLifecycle(requestId);
            error = "queued fixture launch did not complete";
        }
    }
    SetEnvironmentVariableA("DS_X64_DEBUGGEE", nullptr);
    SetEnvironmentVariableA("DS_X64_NETWORK_RELEASE", nullptr);
    return launched;
}

static const uint8_t* directFixtureCall() {
    const auto* code = reinterpret_cast<const uint8_t*>(&fixtureCaller);
    const auto target = reinterpret_cast<uintptr_t>(&fixtureLeaf);
    for (size_t offset = 0; offset + 5 <= 128; ++offset) {
        if (code[offset] != 0xE8) continue;
        int32_t relative = 0;
        std::memcpy(&relative, code + offset + 1, sizeof(relative));
        const uintptr_t resolved = reinterpret_cast<uintptr_t>(code + offset + 5) + relative;
        if (resolved == target) return code + offset;
    }
    return nullptr;
}

static uint64_t remoteAddress(const DbgSnapshot& snapshot, const void* localAddress) {
    if (snapshot.modules.empty()) return 0;
    const uintptr_t localBase = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    const uintptr_t local = reinterpret_cast<uintptr_t>(localAddress);
    if (!localBase || local < localBase) return 0;
    return snapshot.modules.front().base + static_cast<uint64_t>(local - localBase);
}

static uint64_t remoteSystemExport(const DbgSnapshot& snapshot, const char* moduleName,
                                   const char* exportName) {
    HMODULE localModule = GetModuleHandleA(moduleName);
    if (!localModule) localModule = LoadLibraryA(moduleName);
    const FARPROC localExport = localModule ? GetProcAddress(localModule, exportName) : nullptr;
    if (!localModule || !localExport) return 0;
    const uint64_t rva = reinterpret_cast<uintptr_t>(localExport) -
                         reinterpret_cast<uintptr_t>(localModule);
    for (const DbgModule& module : snapshot.modules) {
        const std::string& candidate = module.name.empty() ? module.path : module.name;
        const size_t slash = candidate.find_last_of("/\\");
        const char* base = candidate.c_str() +
            (slash == std::string::npos ? 0 : slash + 1);
        if (_stricmp(base, moduleName) == 0 && (!module.size || rva < module.size))
            return module.base + rva;
    }
    return 0;
}

static bool spawnAttachFixture(const char* self, PROCESS_INFORMATION& process,
                               HANDLE& readyEvent) {
    char readyName[128]{};
    std::snprintf(readyName, sizeof(readyName), "Local\\DS_X64_DEBUG_%lu_%llu",
                  static_cast<unsigned long>(GetCurrentProcessId()),
                  static_cast<unsigned long long>(GetTickCount64()));
    readyEvent = CreateEventA(nullptr, TRUE, FALSE, readyName);
    if (!readyEvent) return false;

    SetEnvironmentVariableA("DS_X64_DEBUGGEE", "3");
    SetEnvironmentVariableA("DS_X64_FIXTURE_READY", readyName);
    std::string commandLine = "\"" + std::string(self) + "\"";
    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    const BOOL created = CreateProcessA(self, commandLine.data(), nullptr, nullptr, FALSE,
                                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
    SetEnvironmentVariableA("DS_X64_FIXTURE_READY", nullptr);
    SetEnvironmentVariableA("DS_X64_DEBUGGEE", nullptr);
    if (!created) {
        CloseHandle(readyEvent);
        readyEvent = nullptr;
        return false;
    }
    CloseHandle(process.hThread);
    process.hThread = nullptr;
    if (WaitForSingleObject(readyEvent, 5000) == WAIT_OBJECT_0) return true;
    TerminateProcess(process.hProcess, 1);
    WaitForSingleObject(process.hProcess, 2000);
    CloseHandle(process.hProcess);
    process.hProcess = nullptr;
    CloseHandle(readyEvent);
    readyEvent = nullptr;
    return false;
}

static bool waitBreakpointCount(Debugger& debugger, size_t count, int timeoutMs) {
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 10) {
        if (debugger.snapshot().breakpoints.size() == count) return true;
        Sleep(10);
    }
    return false;
}

static bool waitBreakpointResult(Debugger& debugger, uint64_t address, bool armed,
                                 const char* errorContains, int timeoutMs) {
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 5) {
        for (const auto& bp : debugger.snapshot().breakpoints) {
            if (bp.address == address && bp.armed == armed &&
                (errorContains ? bp.error.find(errorContains) != std::string::npos
                               : bp.error.empty()))
                return true;
        }
        Sleep(5);
    }
    return false;
}

static bool waitBreakpointEnabled(Debugger& debugger, uint64_t address, bool enabled,
                                  int timeoutMs = 4000) {
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 5) {
        for (const auto& bp : debugger.snapshot().breakpoints)
            if (bp.address == address && bp.enabled == enabled && bp.error.empty() &&
                (enabled || !bp.armed)) return true;
        Sleep(5);
    }
    return false;
}

// A held debug event can delay a peer's published exit status. Exercise that
// state separately from a genuinely live peer that cannot accept another
// suspension, retaining the production failure and recovery paths in both cases.
static void checkExclusivePeerFixture(const char* self, bool terminatePeer) {
    const int failuresBefore = g_fail;
    Debugger debugger;
    std::string error;
    const bool launched = launchSelf(debugger, self, error, "B", true, true);
    CHECK(launched);
    if (!launched) {
        std::printf("[exclusive-peer] launch failed: %s\n", error.c_str());
        return;
    }
    CHECK(waitPaused(debugger, 8000));
    const DbgSnapshot initial = debugger.snapshot();
    CHECK(initial.state == DbgState::Paused && initial.containedJob);
    HANDLE child = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION |
                               PROCESS_TERMINATE, FALSE, initial.pid);
    HANDLE peer = nullptr;
    unsigned externalSuspensions = 0;
    bool completed = false;
    do {
        CHECK(child != nullptr);
        if (!child || initial.state != DbgState::Paused || !initial.containedJob) break;
        const DebugTargetIdentity target{initial.pid, initial.sessionGeneration};
        const uint8_t* localCall = directFixtureCall();
        const uint64_t callAddress = localCall ? remoteAddress(initial, localCall) : 0;
        const uint64_t continuation = callAddress + 5;
        const uint64_t peerTidAddress = remoteAddress(initial,
            const_cast<const LONG*>(&g_exclusivePeerTid));
        const uint64_t peerReadyAddress = remoteAddress(initial,
            const_cast<const LONG*>(&g_exclusivePeerReady));
        CHECK(callAddress && peerTidAddress && peerReadyAddress);
        if (!callAddress || !peerTidAddress || !peerReadyAddress) break;
        CHECK(ds::test::AddBreakpointFixture(debugger, target, callAddress));
        CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
        const bool stopped = waitSoftwareStop(debugger, callAddress, 1, 8000);
        CHECK(stopped);
        if (!stopped) break;
        const DbgSnapshot owner = debugger.snapshot();
        DWORD peerTid = 0;
        LONG peerReady = 0;
        CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
            peerTidAddress, &peerTid, sizeof(peerTid)) == sizeof(peerTid));
        CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
            peerReadyAddress, &peerReady, sizeof(peerReady)) == sizeof(peerReady));
        CHECK(peerReady == 1 && peerTid && peerTid != owner.activeTid);
        if (peerReady != 1 || !peerTid || peerTid == owner.activeTid) break;
        peer = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION |
                          THREAD_TERMINATE | SYNCHRONIZE, FALSE, peerTid);
        CHECK(peer != nullptr);
        if (!peer) break;
        CHECK(GetProcessIdOfThread(peer) == target.pid && GetThreadId(peer) == peerTid);
        CHECK(WaitForSingleObject(peer, 0) == WAIT_TIMEOUT);
        DWORD exitCode = 0;
        CHECK(GetExitCodeThread(peer, &exitCode) && exitCode == STILL_ACTIVE);
        uint8_t continuationByte = 0;
        CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
            continuation, &continuationByte, 1) == 1 && continuationByte != 0xCC);

        if (terminatePeer) {
            // This exact child peer is in our lock-free spin loop; no thread
            // from another process or from the debugger is ever terminated.
            CHECK(TerminateThread(peer, 0x51A7) != FALSE);
            CHECK(WaitForSingleObject(peer, 0) == WAIT_TIMEOUT);
            CHECK(GetExitCodeThread(peer, &exitCode) && exitCode == STILL_ACTIVE);
            const DWORD previous = SuspendThread(peer);
            const DWORD suspendError = GetLastError();
            CHECK(previous == DWORD(-1) && suspendError == ERROR_ACCESS_DENIED);
            if (previous != DWORD(-1)) {
                CHECK(ResumeThread(peer) == previous + 1);
                break;
            }
        } else {
            // Debug-event freezing is separate from caller-owned suspend
            // counts. Fill the real kernel count, then require the debugger to
            // refuse instead of treating any failed suspend as thread exit.
            constexpr unsigned maximumSuspendCount = 127;
            bool reachedLimit = false;
            for (unsigned attempt = 0; attempt <= maximumSuspendCount; ++attempt) {
                const DWORD previous = SuspendThread(peer);
                if (previous == DWORD(-1)) { reachedLimit = true; break; }
                CHECK(previous == externalSuspensions);
                ++externalSuspensions;
            }
            CHECK(reachedLimit && externalSuspensions == maximumSuspendCount);
            if (!reachedLimit || externalSuspensions != maximumSuspendCount) break;
            const DbgSnapshot beforeRefusal = debugger.snapshot();
            constexpr uint64_t refusedToken = UINT64_C(0xEAC100);
            const auto refusedCommand = debugger.submit(DebugRunToRequest{
                ds::test::FixturePause(debugger,target,owner.activeTid),RuntimeVA{continuation},
                refusedToken,DebugRunToSharing::AllowSupportedOwners});
            CHECK(refusedCommand);
            bool refused = false;
            DbgSnapshot refusal;
            for (int elapsed = 0; elapsed < 5000; elapsed += 5) {
                refusal = debugger.snapshot();
                if (refusal.mutationErrorRevision > beforeRefusal.mutationErrorRevision &&
                    refusal.state == DbgState::Paused &&
                    refusal.lastEvent.find("could not suspend peer") != std::string::npos) {
                    refused = true;
                    break;
                }
                Sleep(5);
            }
            CHECK(refused);
            CHECK(refusal.regs.rip == callAddress && refusal.activeTid == owner.activeTid);
            CHECK(refusal.lastEvent.find("target remains paused") != std::string::npos);
            // RunTo had armed its continuation before peer acquisition failed;
            // verified temporary-breakpoint cleanup preserves the failed
            // command receipt and restores the continuation byte.
            CHECK(refusal.checkedRunTo.requestToken == refusedCommand.id &&
                  refusal.checkedRunTo.state == CheckedRunToState::Failed &&
                  !refusal.checkedRunTo.error.empty());
            uint8_t afterRefusal = 0;
            CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                continuation, &afterRefusal, 1) == 1 && afterRefusal == continuationByte);
            CHECK(WaitForSingleObject(peer, 0) == WAIT_TIMEOUT);
            CHECK(GetExitCodeThread(peer, &exitCode) && exitCode == STILL_ACTIVE);
            // In particular, the first ResumeThread must still return 127:
            // cleanup must not steal one of the external owner's counts.
            while (externalSuspensions) {
                const DWORD previous = ResumeThread(peer);
                CHECK(previous == externalSuspensions);
                if (previous == DWORD(-1)) break;
                --externalSuspensions;
            }
            CHECK(externalSuspensions == 0);
            if (!refused || externalSuspensions) break;
        }

        constexpr uint64_t successToken = UINT64_C(0xEAC101);
        error.clear();
        const auto successCommand = debugger.submit(DebugRunToRequest{
            ds::test::FixturePause(debugger,target,owner.activeTid),RuntimeVA{continuation},
            successToken,DebugRunToSharing::AllowSupportedOwners});
        CHECK(successCommand);
        const bool arrived = waitPausedAt(debugger, continuation, 8000, owner.activeTid);
        if (!arrived) {
            const DbgSnapshot failed = debugger.snapshot();
            std::printf("[exclusive-peer] terminate=%u state=%u rip=0x%llX event=%s\n",
                terminatePeer, static_cast<unsigned>(failed.state),
                static_cast<unsigned long long>(failed.regs.rip), failed.lastEvent.c_str());
        }
        CHECK(arrived);
        if (!arrived) break;
        const DbgSnapshot arrivedSnapshot = debugger.snapshot();
        CHECK(arrivedSnapshot.activeTid == owner.activeTid &&
              arrivedSnapshot.checkedRunTo.requestToken == successCommand.id &&
              arrivedSnapshot.checkedRunTo.state == CheckedRunToState::Hit);
        uint8_t raw = 0, logical = 0;
        CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
            callAddress, &raw, 1) == 1 && raw == 0xCC);
        CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
            callAddress, &logical, 1) == 1 && logical == 0xE8);
        CHECK(ds::test::RemoveBreakpointFixture(debugger, target, callAddress));
        CHECK(waitBreakpointCount(debugger, 0, 4000));
        CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
        completed = waitTerminated(debugger, 8000);
        CHECK(completed);
        CHECK(WaitForSingleObject(child, 5000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(child, &exitCode) && exitCode == 0);
        CHECK(WaitForSingleObject(peer, 0) == WAIT_OBJECT_0);
        CHECK(GetExitCodeThread(peer, &exitCode) &&
              exitCode == (terminatePeer ? 0x51A7u : 0u));
    } while (false);
    while (peer && externalSuspensions) {
        const DWORD previous = ResumeThread(peer);
        if (previous == DWORD(-1)) break;
        --externalSuspensions;
    }
    if (child && !completed) (void)TerminateProcess(child, 1);
    (void)debugger.detach();
    if (peer) CloseHandle(peer);
    if (child) { (void)WaitForSingleObject(child, 5000); CloseHandle(child); }
    std::printf("[%s] exclusive stepping with %s peer\n",
        failuresBefore == g_fail ? "pass" : "fail",
        terminatePeer ? "held terminating" : "suspend-count saturated live");
}

// Breakpoint UI edits must complete while the same debug event remains held.
// No Continue, step, or unrelated memory write may be needed to wake the owner.
static void checkPausedBreakpointMutation(Debugger& debugger, const DbgSnapshot& before) {
    const DebugTargetIdentity target{before.pid, before.sessionGeneration};
    const uint64_t address = before.regs.rip;
    uint8_t original = 0;
    CHECK(debugger.readMemory(target, RuntimeVA{address}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&original), 1}) == 1);
    CHECK(original != 0xCC);
    bool pauseStayedOwned = true;
    auto waitForMutation = [&](bool wantArmed) {
        const ULONGLONG deadline = GetTickCount64() + 4000;
        do {
            const DbgSnapshot current = debugger.snapshot();
            pauseStayedOwned &= current.state == DbgState::Paused &&
                current.pid == before.pid &&
                current.sessionGeneration == before.sessionGeneration &&
                current.activeTid == before.activeTid && current.tid == before.tid &&
                current.regs.rip == before.regs.rip && current.is32 == before.is32;
            bool present = false, armed = false;
            for (const auto& bp : current.breakpoints) {
                if (bp.address != address) continue;
                present = true;
                armed = bp.armed && bp.error.empty();
                break;
            }
            uint8_t raw = 0, masked = 0;
            const bool bytesRead = debugger.readMemory(target, RuntimeVA{address}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&raw), 1}) == 1 &&
                debugger.readMemoryMasked(DebugTargetIdentity{target.pid, target.sessionGeneration}, RuntimeVA{address}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&masked), 1}) == 1;
            if (bytesRead && masked == original &&
                (wantArmed ? present && armed && raw == 0xCC
                           : !present && raw == original))
                return true;
            Sleep(5);
        } while (GetTickCount64() < deadline);
        return false;
    };
    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{address}); })));
    CHECK(waitForMutation(true));
    CHECK(pauseStayedOwned);
    CHECK(ds::test::BreakpointRefused(ds::test::CompleteBreakpointEdit(debugger,{target.pid, target.sessionGeneration + 1},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{address}),false}; }), DebugCommandError::SessionChanged));
    CHECK(ds::test::BreakpointRefused(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{1}),false}; }), DebugCommandError::InvalidArgument));
    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointCondition{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{address}),"rax == rax"}; })));
    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEveryN{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{address}),3}; })));
    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{address}),false}; })));
    CHECK(waitBreakpointEnabled(debugger, address, false));
    CHECK(ds::test::HasFixtureBreakpoint(debugger, address));
    uint8_t disabledRaw = 0, disabledMasked = 0;
    CHECK(debugger.readMemory(target, RuntimeVA{address}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&disabledRaw), 1}) == 1 && disabledRaw == original);
    CHECK(debugger.readMemoryMasked(target, RuntimeVA{address}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&disabledMasked), 1}) == 1 && disabledMasked == original);
    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointCondition{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{address}),"rax != 7"}; })));
    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEveryN{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{address}),5}; })));
    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{address}),true}; })));
    CHECK(waitForMutation(true));
    for (const auto& bp : debugger.snapshot().breakpoints) if (bp.address == address) {
        CHECK(bp.enabled && bp.condition == "rax != 7" && bp.everyN == 5);
        CHECK(bp.hits == 0 && bp.stops == 0);
    }
    CHECK(pauseStayedOwned);
    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{address})}; })));
    CHECK(waitForMutation(false));
    CHECK(pauseStayedOwned);
    const DbgSnapshot after = debugger.snapshot();
    CHECK(after.state == DbgState::Paused && after.pid == before.pid &&
          after.sessionGeneration == before.sessionGeneration &&
          after.activeTid == before.activeTid && after.tid == before.tid &&
          after.regs.rip == before.regs.rip && after.is32 == before.is32);
}

// Trace requests are target mutations too. Exercise the real held-event owner,
// byte masking, rejection of data/native INT3 sites, generation replacement and
// recovery from an unreadable page without issuing an execution command.
static void checkPausedTraceMutation(Debugger& debugger, const DbgSnapshot& before) {
    const DebugTargetIdentity target{before.pid, before.sessionGeneration};
    HANDLE process = static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target));
    CHECK(process != nullptr);
    if (!process) return;
    void* codePage = VirtualAllocEx(process, nullptr, 4096, MEM_COMMIT | MEM_RESERVE,
                                   PAGE_EXECUTE_READWRITE);
    void* dataPage = VirtualAllocEx(process, nullptr, 4096, MEM_COMMIT | MEM_RESERVE,
                                   PAGE_READWRITE);
    CHECK(codePage != nullptr && dataPage != nullptr);
    if (codePage && dataPage) {
        const uint64_t code = reinterpret_cast<uintptr_t>(codePage);
        const uint64_t data = reinterpret_cast<uintptr_t>(dataPage);
        const uint8_t original[] = {0x90, 0xC3, 0xCC};
        SIZE_T written = 0;
        CHECK(WriteProcessMemory(process, codePage, original, sizeof(original), &written) &&
              written == sizeof(original));
        bool pauseStayedOwned = true;
        auto waitTrace = [&](auto predicate) {
            const ULONGLONG deadline = GetTickCount64() + 4000;
            do {
                const auto current = debugger.snapshot();
                pauseStayedOwned &= current.state == DbgState::Paused &&
                    current.pid == before.pid && current.sessionGeneration == before.sessionGeneration &&
                    current.activeTid == before.activeTid && current.regs.rip == before.regs.rip;
                if (predicate(debugger.traceCoverageSnapshot())) return true;
                Sleep(5);
            } while (GetTickCount64() < deadline);
            return false;
        };
        auto byteEquals = [&](uint64_t address, uint8_t rawExpected, uint8_t maskedExpected) {
            uint8_t raw = 0, masked = 0;
            return debugger.readMemory(target, RuntimeVA{address}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&raw), 1}) == 1 && raw == rawExpected &&
                debugger.readMemoryMasked(target, RuntimeVA{address}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&masked), 1}) == 1 && masked == maskedExpected;
        };
        CHECK(ds::test::ObserverSucceeded(ds::test::CompleteTraceStart(debugger,target,
            {code, code + 1, code + 2, data, 1, code})));
        CHECK(waitTrace([](const auto& trace) {
            return trace.active && trace.plannedSites == 5 &&
                trace.armedSites == 2 && trace.skippedSites == 3;
        }));
        CHECK(byteEquals(code, 0xCC, original[0]));
        CHECK(byteEquals(code + 1, 0xCC, original[1]));
        CHECK(byteEquals(code + 2, 0xCC, original[2]));
        CHECK(byteEquals(data, 0, 0));
        TraceCoverageSnapshot retained;
        CHECK(debugger.traceCoverageSnapshotIfChanged(retained));
        CHECK(!debugger.traceCoverageSnapshotIfChanged(retained));
        const uint64_t generation = retained.generation;
        const DebugTargetIdentity stale{target.pid, target.sessionGeneration + 1};
        CHECK(!ds::test::ObserverSucceeded(ds::test::CompleteTraceStart(debugger,stale, {code})));
        CHECK(!ds::test::ObserverSucceeded(ds::test::CompleteObserver(debugger,stale, DebugObserverOperation::TraceStop)));
        CHECK(!debugger.clearTraceCoverageForSession(stale));
        CHECK(debugger.traceCoverageSnapshot().generation == generation);

        // A user breakpoint takes physical ownership of a trace site. Stopping
        // the trace must preserve the user's trap and its pristine-byte mask.
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{code}); })));
        CHECK(waitBreakpointResult(debugger, code, true, nullptr, 4000));
        CHECK(waitTrace([](const auto& trace) { return trace.armedSites == 1; }));
        CHECK(ds::test::ObserverSucceeded(ds::test::CompleteObserver(debugger,target, DebugObserverOperation::TraceStop)));
        CHECK(waitTrace([](const auto& trace) { return !trace.active && trace.armedSites == 0; }));
        CHECK(byteEquals(code, 0xCC, original[0]));
        CHECK(byteEquals(code + 1, original[1], original[1]));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{code})}; })));
        CHECK(waitBreakpointCount(debugger, 0, 4000));
        CHECK(byteEquals(code, original[0], original[0]));

        CHECK(ds::test::ObserverSucceeded(ds::test::CompleteTraceStart(debugger,target, {code})));
        CHECK(waitTrace([](const auto& trace) { return trace.active && trace.armedSites == 1; }));
        DWORD priorProtection = 0;
        const bool protectedPage = VirtualProtectEx(process, codePage, 4096,
                                                    PAGE_NOACCESS, &priorProtection) != FALSE;
        CHECK(protectedPage);
        if (protectedPage) {
            const auto stopping=debugger.submit(ds::test::ObserverRequest(debugger.snapshot(),target,DebugObserverOperation::TraceStop));
            CHECK(stopping);
            const auto recovering=ds::test::AwaitObserver(debugger,stopping,true);
            CHECK(recovering.phase==DebugCommandPhase::Recovering && !recovering.terminal() &&
                  recovering.error==DebugCommandError::RollbackFailed);
            CHECK(debugger.snapshot().state==DbgState::Paused);
            const auto failedRestore = debugger.traceCoverageSnapshot();
            CHECK(!failedRestore.active && failedRestore.armedSites == 1);
            CHECK(debugger.snapshot().traceOwnedSites == 1);
            // A new policy cannot hide the old generation's original-byte debt.
            // Keep the same stop receipt until repair, then exercise retry below.
            const auto replacement=debugger.submit(ds::test::TraceRequest(debugger.snapshot(),target,{code+1}));
            CHECK(!replacement && replacement.error==DebugCommandError::Busy);
            CHECK(debugger.traceCoverageSnapshot().generation==failedRestore.generation);
            CHECK(debugger.traceCoverageSnapshot().armedSites==1);
            CHECK(debugger.snapshot().traceOwnedSites==1);
            DWORD ignoredProtection = 0;
            CHECK(VirtualProtectEx(process, codePage, 4096, priorProtection,
                                   &ignoredProtection) != FALSE);
            const auto repaired=ds::test::AwaitObserver(debugger,stopping);
            CHECK(repaired.terminal() && repaired.outcome==DebugCommandOutcome::Failed &&
                  repaired.error==DebugCommandError::RollbackFailed && repaired.observerResult &&
                  repaired.observerResult->effect==DebugObserverEffect::VerifiedRestored);
        } else {
            CHECK(ds::test::ObserverSucceeded(ds::test::CompleteObserver(debugger,target,DebugObserverOperation::TraceStop)));
        }
        CHECK(waitTrace([&](const auto& trace) {
            return !trace.active && trace.armedSites == 0 && debugger.snapshot().traceOwnedSites == 0;
        }));
        CHECK(byteEquals(code, original[0], original[0]));

        // Restart replaces a live generation only after restoring its bytes.
        CHECK(ds::test::ObserverSucceeded(ds::test::CompleteTraceStart(debugger,target, {code})));
        CHECK(waitTrace([](const auto& trace) { return trace.active && trace.armedSites == 1; }));
        const auto oldGeneration = debugger.traceCoverageSnapshot().generation;
        CHECK(ds::test::ObserverSucceeded(ds::test::CompleteTraceStart(debugger,target, {code + 1})));
        CHECK(waitTrace([&](const auto& trace) {
            return trace.active && trace.generation != oldGeneration && trace.armedSites == 1 &&
                trace.armed.size() == 1 && trace.armed.front() == code + 1;
        }));
        CHECK(byteEquals(code, original[0], original[0]));
        CHECK(byteEquals(code + 1, 0xCC, original[1]));
        CHECK(ds::test::ObserverSucceeded(ds::test::CompleteObserver(debugger,target, DebugObserverOperation::TraceStop)));
        CHECK(waitTrace([](const auto& trace) { return !trace.active && trace.armedSites == 0; }));
        CHECK(byteEquals(code + 1, original[1], original[1]));
        CHECK(pauseStayedOwned);
    }
    if (codePage) CHECK(VirtualFreeEx(process, codePage, 0, MEM_RELEASE) != FALSE);
    if (dataPage) CHECK(VirtualFreeEx(process, dataPage, 0, MEM_RELEASE) != FALSE);
    CloseHandle(process);
}

// Force a real Win32 cleanup failure without allowing the debuggee to run.
// The breakpoint is on a private, unused page; restoring its protection lets
// the same event owner prove its original byte and complete a later detach.
static void checkFailedDetachRecovery(const char* self) {
    const int failuresBefore = g_fail;
    Debugger debugger;
    std::string error;
    if (!launchSelf(debugger, self, error) || !waitPaused(debugger, 8000)) {
        CHECK(false);
        return;
    }
    const auto initial = debugger.snapshot();
    const DebugTargetIdentity target{initial.pid, initial.sessionGeneration};
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
        PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, target.pid);
    CHECK(process != nullptr);
    if (!process) return;
    FILETIME created{}, exited{}, kernel{}, user{};
    const bool identityKnown = GetProcessTimes(process, &created, &exited, &kernel, &user) != FALSE;
    CHECK(identityKnown);
    const NativeProcessMemoryIdentity memoryIdentity{target.pid,
        (static_cast<uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime};
    auto checkPassiveOwnership = [&](bool owned) {
        PassiveMemoryWriteScope passive(memoryIdentity);
        if (owned) CHECK(!passive && passive.refusal() == PassiveMemoryWriteScope::Refusal::DebuggerOwned);
        else CHECK(static_cast<bool>(passive));
    };
    if (identityKnown) checkPassiveOwnership(true);
    void* page = VirtualAllocEx(process, nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(page != nullptr);
    if (page) {
        const uint8_t original = 0x90;
        SIZE_T count = 0;
        const bool written = WriteProcessMemory(process, page, &original, 1, &count) && count == 1;
        CHECK(written);
        const auto address = reinterpret_cast<uint64_t>(page);
        CHECK(written && ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{address}); })));
        bool armed = false;
        for (int elapsed = 0; elapsed < 5000; elapsed += 5) {
            uint8_t current = 0;
            if (ReadProcessMemory(process, page, &current, 1, &count) && count == 1 && current == 0xCC) {
                armed = true;
                break;
            }
            Sleep(5);
        }
        CHECK(armed);
        DWORD originalProtection = 0;
        const bool protectedPage = armed && VirtualProtectEx(process, page, 4096,
            PAGE_NOACCESS, &originalProtection) != FALSE;
        CHECK(protectedPage);
        auto waitCompletion = [&](uint64_t request) {
            for (int elapsed = 0; request && elapsed < 5000; elapsed += 5) {
                const auto state = debugger.lifecycleSnapshot();
                if (state.requestId == request && state.completed && !state.busy) return true;
                Sleep(5);
            }
            return false;
        };
        if (protectedPage) {
            const uint64_t failedRequest = debugger.requestDetach(target);
            CHECK(failedRequest != 0);
            const bool finished = waitCompletion(failedRequest);
            CHECK(finished);
            const auto failure = debugger.lifecycleSnapshot();
            const auto retained = debugger.snapshot();
            CHECK(finished && !failure.succeeded && !failure.error.empty());
            CHECK(retained.cleanupOnly && retained.state == DbgState::Paused);
            CHECK(DebugTargetIdentityMatches(target, {retained.pid, retained.sessionGeneration}));
            CHECK(!([&] { auto captured = debugger.snapshot().pauseIdentity(); captured.target = target; return debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, captured}); }()));
            CHECK(!([&] { auto captured = debugger.snapshot().pauseIdentity(); captured.target = target; return debugger.submit(DebugExecutionRequest{DebugExecutionCommand::StepInto, captured}); }()));
            DebugSoftwareBreakpointRequest blocked{{target,retained.controlEpoch}};
            blocked.edits.push_back(ds::test::BreakpointCreate(retained,RuntimeVA{address+1}));
            const auto blockedAdmission=debugger.submit(std::move(blocked));
            CHECK(!blockedAdmission&&!blockedAdmission.id&&blockedAdmission.error==DebugCommandError::CleanupOnly);
            CHECK(WaitForSingleObject(process, 0) == WAIT_TIMEOUT);
            // This is actual event-owner cleanup failure, not a simulated
            // retained lease: passive mutation must remain excluded.
            if (identityKnown) checkPassiveOwnership(true);
            DWORD unused = 0;
            const bool repaired = VirtualProtectEx(process, page, 4096, originalProtection, &unused) != FALSE;
            CHECK(repaired);
            // Even a failed assertion must release the deliberately injected
            // obstruction before the fixture attempts another cleanup.
            if (repaired && !debugger.lifecycleSnapshot().busy) {
                const uint64_t retry = debugger.requestDetach(target);
                CHECK(retry != 0 && retry != failedRequest);
                CHECK(waitCompletion(retry));
                CHECK(debugger.lifecycleSnapshot().succeeded);
                CHECK(debugger.snapshot().state == DbgState::Detached);
                if (identityKnown) checkPassiveOwnership(false);
                uint8_t restored = 0;
                CHECK(ReadProcessMemory(process, page, &restored, 1, &count) && count == 1 && restored == original);
            }
        }
        if (debugger.snapshot().state != DbgState::Detached) (void)debugger.detach();
        CHECK(VirtualFreeEx(process, page, 0, MEM_RELEASE) != FALSE);
    }
    // Reap only the self-launched fixture, including when an assertion failed.
    TerminateProcess(process, 0);
    (void)debugger.detach();
    WaitForSingleObject(process, 5000);
    CloseHandle(process);
    std::printf("[%s] failed detach retains ownership and explicit retry restores it\n",
        failuresBefore == g_fail ? "pass" : "fail");
}

// Keep pause/resume's intentionally queued peer hits separate from the older
// checked-RunTo fixture, whose expected starting event belongs to its first stop.
static void checkLiveBreakpointPauseFixture(Debugger& debugger, const char* self, bool runningPeers) {
    PROCESS_INFORMATION process{};
    HANDLE ready = nullptr;
    std::string error;
    bool attached = false;
    if (runningPeers) {
        CHECK(spawnAttachFixture(self, process, ready));
        if (process.hProcess) attached = debugger.attach(process.dwProcessId, error);
    } else {
        // Launch's loader stop belongs to the main thread; an injected attach
        // helper can still be retiring when a hot worker first traps, which is
        // an independent source of safe exclusive-step refusal.
        SetEnvironmentVariableA("DS_X64_FIXTURE_WORKERS", "1");
        attached = launchSelf(debugger, self, error, "3");
        SetEnvironmentVariableA("DS_X64_FIXTURE_WORKERS", nullptr);
        if (attached) process.hProcess = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
            FALSE, debugger.snapshot().pid);
    }
    CHECK(process.hProcess != nullptr);
    if (!process.hProcess) { debugger.detach(); return; }
    CHECK(attached && waitPaused(debugger, 8000));
    if (attached && debugger.snapshot().state == DbgState::Paused) {
        const auto initial = debugger.snapshot();
        const DebugTargetIdentity fixtureSession{initial.pid, initial.sessionGeneration};
        const auto* localCall = directFixtureCall();
        const uint64_t callAddress = localCall ? remoteAddress(initial, localCall) : 0;
        const uint64_t callReturn = callAddress + 5;
        const uint64_t stopAddress = remoteAddress(initial, const_cast<const LONG*>(&g_fixtureStop));
        CHECK(callAddress && stopAddress);
        if (callAddress && stopAddress) {
            CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,fixtureSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{callAddress}); })));
            debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
            CHECK(waitSoftwareStop(debugger, callAddress, 1, 5000));
            if (!runningPeers) {
                // Pause and immediately resume the breakpoint at its own held
                // stop: do not plant INT3 back under RIP or count a duplicate
                // stop before the original CALL has executed once.
                const auto held = debugger.snapshot();
                uint32_t heldHits = 0;
                for (const auto& bp : held.breakpoints) if (bp.address == callAddress) heldHits = bp.hits;
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,fixtureSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{callAddress}),false}; })));
                CHECK(waitBreakpointEnabled(debugger, callAddress, false));
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,fixtureSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{callAddress}),true}; })));
                CHECK(waitBreakpointEnabled(debugger, callAddress, true));
                uint8_t restoredCall = 0;
                CHECK(debugger.readMemory(fixtureSession, RuntimeVA{callAddress}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&restoredCall), 1}) == 1 && restoredCall == 0xE8);
                CHECK(debugger.snapshot().regs.rip == callAddress);
                debugger.submit(DebugExecutionRequest{DebugExecutionCommand::StepOver, debugger.snapshot().pauseIdentity()});
                const bool stepped = waitPausedAt(debugger, callReturn, 5000, held.activeTid);
                if (!stepped) {
                    const auto state = debugger.snapshot();
                    DWORD exitCode = STILL_ACTIVE;
                    GetExitCodeProcess(process.hProcess, &exitCode);
                    std::printf("[diag] pause fixture immediate resume state=%u tid=%u expectedTid=%u rip=0x%llX event=%s exit=0x%lX\n",
                        static_cast<unsigned>(state.state), state.activeTid, held.activeTid,
                        static_cast<unsigned long long>(state.regs.rip), state.lastEvent.c_str(), exitCode);
                }
                CHECK(stepped);
                for (const auto& bp : debugger.snapshot().breakpoints) if (bp.address == callAddress)
                    CHECK(bp.enabled && bp.armed && bp.hits == heldHits);
                // Re-enter the identical instruction on the single worker. A
                // fresh observation cannot be identified by RIP alone.
                ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, {debugger.snapshot().pid,debugger.snapshot().sessionGeneration});
                CHECK(waitSoftwareStop(debugger, callAddress, heldHits + 1, 5000));
                const DbgSnapshot repeated = debugger.snapshot();
                CHECK(repeated.regs.rip == held.regs.rip && repeated.activeTid == held.activeTid);
                CHECK(repeated.observationRevision > held.observationRevision);
                CHECK(!debugger.memoryObservationMatches(held));
                CHECK(debugger.memoryObservationMatches(repeated));
            }
            if (runningPeers) {
                const DbgSnapshot firstBreakpointStop = debugger.snapshot();
                uint32_t retainedHits = 0, retainedStops = 0;
                for (const auto& bp : firstBreakpointStop.breakpoints) if (bp.address == callAddress) {
                    retainedHits = bp.hits; retainedStops = bp.stops;
                }
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,fixtureSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{callAddress}),false}; })));
                CHECK(waitBreakpointEnabled(debugger, callAddress, false));
                CHECK(debugger.snapshot().regs.rip == callAddress);
                CHECK(debugger.snapshot().activeTid == firstBreakpointStop.activeTid);
                debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
                CHECK(waitRunning(debugger, 2000));
                Sleep(80); // both child workers traverse the disabled site repeatedly
                CHECK(debugger.snapshot().state == DbgState::Running);
                for (const auto& bp : debugger.snapshot().breakpoints) if (bp.address == callAddress)
                    CHECK(!bp.enabled && bp.hits == retainedHits && bp.stops == retainedStops);
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,fixtureSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{callAddress}),true}; })));
                CHECK(waitSoftwareStop(debugger, callAddress, retainedHits + 1, 5000));
                const DbgSnapshot repeated = debugger.snapshot();
                CHECK(repeated.regs.rip == firstBreakpointStop.regs.rip);
                CHECK(repeated.observationRevision > firstBreakpointStop.observationRevision);
                CHECK(!debugger.memoryObservationMatches(firstBreakpointStop));
                CHECK(debugger.memoryObservationMatches(repeated));
                for (const auto& bp : repeated.breakpoints) if (bp.address == callAddress)
                    CHECK(bp.enabled && bp.hits > retainedHits && bp.stops == retainedStops + 1);
            }
            CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,fixtureSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{callAddress}),false}; })));
            CHECK(waitBreakpointEnabled(debugger, callAddress, false));
            const LONG stop = 1;
            CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot()), RuntimeVA{stopAddress}, &stop, sizeof(stop))));
            debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
            const bool ended = waitTerminated(debugger, 8000);
            if (!ended) {
                const auto state = debugger.snapshot();
                std::printf("[diag] pause fixture cleanup state=%u tid=%u rip=0x%llX event=%s\n",
                    static_cast<unsigned>(state.state), state.activeTid,
                    static_cast<unsigned long long>(state.regs.rip), state.lastEvent.c_str());
            }
            CHECK(ended);
        }
    }
    debugger.detach();
    if (WaitForSingleObject(process.hProcess, 1000) == WAIT_TIMEOUT)
        TerminateProcess(process.hProcess, 1);
    WaitForSingleObject(process.hProcess, 2000);
    CloseHandle(process.hProcess);
    if (ready) CloseHandle(ready);
}

// A real executable scratch page gives this test an exact path independently of
// compiler code generation, loaded-module RVAs, and the debuggee's other work.
// These are observed instruction contexts: reading history must never restore
// an old RIP/register set or execute an instruction in the paused target.
static DebugCommandObservation waitThreadReceipt(Debugger& debugger, DebugAdmission admission) {
    if (!admission) {
        std::printf("[thread-command] admission refused: %s\n",DebugCommandErrorText(admission.error));
        return {};
    }
    const ULONGLONG deadline = GetTickCount64() + 5000;
    for (;;) {
        const auto receipt = debugger.observe(admission.id);
        if (receipt.terminal() || receipt.phase == DebugCommandPhase::Expired) return receipt;
        if (GetTickCount64() >= deadline) {
            std::printf("[thread-command] timeout id=%llu phase=%d; cancellation requested\n",
                static_cast<unsigned long long>(admission.id),static_cast<int>(receipt.phase));
            CHECK(false); debugger.cancel(admission.id); return debugger.observe(admission.id);
        }
        Sleep(5);
    }
}
static bool fixtureThreadFrozen(Debugger& debugger, uint32_t tid) {
    const auto snapshot = debugger.snapshot();
    return std::any_of(snapshot.threads.begin(),snapshot.threads.end(),[&](const auto& row) {
        return row.tid == tid && row.suspended && row.suspensionLease;
    });
}
class FixtureOwnedThreadSuspension {
    Debugger& debugger_;
    DebugTargetIdentity target_;
    DebugThreadIdentity thread_;
    uint64_t lease_ = 0;
public:
    FixtureOwnedThreadSuspension(Debugger& debugger, DebugTargetIdentity target)
        : debugger_(debugger), target_(target) {}
    ~FixtureOwnedThreadSuspension() { if (lease_) CHECK(release()); }
    bool acquire(uint32_t tid) {
        const auto snapshot = debugger_.snapshot();
        if (lease_ || !tid || !snapshot.pauseIdentity().valid() ||
            !DebugTargetIdentityMatches(target_,{snapshot.pid,snapshot.sessionGeneration})) return false;
        const auto peer = std::find_if(snapshot.threads.begin(),snapshot.threads.end(),
            [&](const auto& row) { return row.tid == tid; });
        if (peer == snapshot.threads.end() || peer->suspended) return false;
        const auto receipt = waitThreadReceipt(debugger_,debugger_.submit(DebugThreadRequest{
            {target_,snapshot.controlEpoch},peer->identity(target_),DebugThreadOperation::Freeze}));
        if (!receipt.threadResult || !receipt.threadResult->acquiredSuspension) return false;
        thread_ = receipt.threadResult->thread; lease_ = receipt.threadResult->suspensionLease;
        return receipt.outcome == DebugCommandOutcome::Succeeded && fixtureThreadFrozen(debugger_,tid);
    }
    bool release() {
        if (!lease_) return true;
        const auto current = debugger_.snapshot();
        const auto receipt = waitThreadReceipt(debugger_,debugger_.submit(DebugThreadRequest{
            {target_,current.controlEpoch},thread_,DebugThreadOperation::Thaw,{},lease_}));
        if (!receipt.threadResult || receipt.threadResult->ownsSuspension ||
            (receipt.outcome != DebugCommandOutcome::Succeeded && receipt.effect != DebugCommandEffect::ThreadExited)) return false;
        lease_ = 0; return true;
    }
};

class HistoryPeerSuspension {
    Debugger& debugger_;
    DebugTargetIdentity target_;
    uint32_t ownerTid_;
    struct Owned { DebugThreadIdentity thread; uint64_t lease; };
    std::vector<Owned> owned_;
public:
    HistoryPeerSuspension(Debugger& debugger, DebugTargetIdentity target, uint32_t ownerTid)
        : debugger_(debugger), target_(target), ownerTid_(ownerTid) {}
    ~HistoryPeerSuspension() {
        for (auto at = owned_.rbegin(); at != owned_.rend(); ++at) {
            const auto current = debugger_.snapshot();
            const auto receipt = waitThreadReceipt(debugger_,debugger_.submit(DebugThreadRequest{
                {target_,current.controlEpoch},at->thread,DebugThreadOperation::Thaw,{},at->lease}));
            CHECK(receipt.threadResult && !receipt.threadResult->ownsSuspension &&
                (receipt.outcome == DebugCommandOutcome::Succeeded || receipt.effect == DebugCommandEffect::ThreadExited));
        }
        const auto after = debugger_.snapshot();
        for (const auto& row : after.threads)
            if (std::any_of(owned_.begin(),owned_.end(),[&](const auto& owned) {
                return owned.thread == row.identity(target_);
            })) CHECK(!row.suspended);
    }
    bool acquire(const DbgSnapshot& ready) {
        if (!ready.pauseIdentity().valid() || ready.activeTid != ownerTid_ ||
            !DebugTargetIdentityMatches(target_,{ready.pid,ready.sessionGeneration})) return false;
        owned_.reserve(ready.threads.size()); // no allocation after native +1
        for (const auto& peer : ready.threads) {
            if (peer.tid == ownerTid_) continue;
            if (peer.suspended) return false;
            const auto receipt = waitThreadReceipt(debugger_,debugger_.submit(DebugThreadRequest{
                {target_,ready.controlEpoch},peer.identity(target_),DebugThreadOperation::Freeze}));
            if (!receipt.threadResult || !receipt.threadResult->acquiredSuspension) return false;
            owned_.push_back({receipt.threadResult->thread,receipt.threadResult->suspensionLease});
            if (receipt.outcome != DebugCommandOutcome::Succeeded) return false;
        }
        std::printf("[history-peer-scope] owner=%u verified peer increments=%zu\n",ownerTid_,owned_.size());
        return covers(debugger_.snapshot());
    }
    bool covers(const DbgSnapshot& current) const {
        if (!current.pauseIdentity().valid() || current.activeTid != ownerTid_ ||
            !DebugTargetIdentityMatches(target_,{current.pid,current.sessionGeneration}) ||
            current.threads.size() != owned_.size() + 1) return false;
        for (const auto& peer : current.threads) {
            if (peer.tid == ownerTid_) continue;
            if (!peer.suspended || std::none_of(owned_.begin(),owned_.end(),[&](const auto& owned) {
                return owned.thread == peer.identity(target_) && owned.lease == peer.suspensionLease;
            })) return false;
        }
        return true; // a new incarnation is never confused with an owned peer
    }
};

static void checkExecutionHistoryFixture(const char* self) {
    const int failuresBefore = g_fail;
    Debugger debugger;
    std::string error;
    if (!launchSelf(debugger, self, error, "A") || !waitPaused(debugger, 8000)) {
        std::printf("[diag] execution history fixture launch: %s\n", error.c_str());
        CHECK(false);
        return;
    }
    auto initial = debugger.snapshot();
    const DebugTargetIdentity startupTarget{initial.pid,initial.sessionGeneration};
    HANDLE startupProcess=static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(startupTarget));
    CHECK(startupProcess!=nullptr);
    if(!startupProcess){debugger.detach();return;}
    const auto reapStartup=[&] {
        if(WaitForSingleObject(startupProcess,0)!=WAIT_OBJECT_0)CHECK(TerminateProcess(startupProcess,1)!=FALSE);
        CHECK(debugger.detach());
        CHECK(WaitForSingleObject(startupProcess,5000)==WAIT_OBJECT_0);
        CloseHandle(startupProcess);
    };
    const uint64_t rendezvous=remoteAddress(initial,reinterpret_cast<const void*>(&historyFixtureReady));
    const auto readyBreakpoint=ds::test::CompleteBreakpointEdit(debugger,startupTarget,[&](const ds::DbgSnapshot& owner) {
        return ds::test::BreakpointCreate(owner,RuntimeVA{rendezvous});
    });
    const bool armed=ds::test::BreakpointSucceeded(readyBreakpoint);
    CHECK(armed);
    const auto resumed=armed?debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,debugger.snapshot().pauseIdentity()}):DebugAdmission{};
    CHECK(resumed);
    const bool ready=resumed&&waitSoftwareStop(debugger,rendezvous,1,8000);
    CHECK(ready);
    if(!ready){reapStartup();return;}
    initial=debugger.snapshot();
    DWORD peerTids[2]{};
    const auto peerAddress=remoteAddress(initial,reinterpret_cast<const void*>(&g_historyPeerTids));
    const bool peersKnown=debugger.readMemory(startupTarget,RuntimeVA{peerAddress},std::span<uint8_t>{reinterpret_cast<uint8_t*>(peerTids),sizeof(peerTids)})==sizeof(peerTids)&&
        peerTids[0]&&peerTids[1]&&peerTids[0]!=peerTids[1]&&peerTids[0]!=initial.activeTid&&peerTids[1]!=initial.activeTid;
    CHECK(peersKnown);
    bool peersPublished=peersKnown;
    for(const auto tid:peerTids) {
        const bool found=std::any_of(initial.threads.begin(),initial.threads.end(),[&](const auto& thread){return thread.tid==tid&&thread.incarnation;});
        CHECK(found);
        peersPublished=peersPublished&&found;
    }
    const bool removed=ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,startupTarget,[&](const ds::DbgSnapshot& owner) {
        return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(owner,RuntimeVA{rendezvous})};
    }));
    CHECK(removed);
    if(!peersPublished||!removed){reapStartup();return;}
    CloseHandle(startupProcess);
    initial=debugger.snapshot();
    const DebugTargetIdentity target{initial.pid, initial.sessionGeneration};
    CHECK(initial.registerObservationRevision != 0);
    CHECK(debugger.snapshot().registerObservationRevision == initial.registerObservationRevision);
    PausedRegisterSnapshot revalidated;
    CHECK(debugger.readPausedRegistersForPause(initial.pauseIdentity(), revalidated));
    CHECK(debugger.snapshot().registerObservationRevision == initial.registerObservationRevision);
    CHECK(ds::test::WriteRegister(debugger, initial.pauseIdentity(), "rax", initial.regs.rax ^ 0x42));
    const auto edited = debugger.snapshot();
    CHECK(edited.regs.rip == initial.regs.rip && edited.regs.rax == (initial.regs.rax ^ 0x42));
    CHECK(edited.registerObservationRevision != initial.registerObservationRevision);
    CHECK(debugger.readPausedRegistersForPause(edited.pauseIdentity(), revalidated));
    CHECK(debugger.snapshot().registerObservationRevision == edited.registerObservationRevision);
    CHECK(ds::test::WriteRegister(debugger, edited.pauseIdentity(), "rax", initial.regs.rax));
    const auto beforeStack = debugger.snapshot();
    CHECK(debugger.refreshCallStack(beforeStack.heldStopIdentity()));
    bool stackRefreshed = false;
    for (int elapsed = 0; elapsed < 5000; elapsed += 5) {
        const auto current = debugger.snapshot();
        if (current.stackRevision != beforeStack.stackRevision) { stackRefreshed = true; break; }
        Sleep(5);
    }
    CHECK(stackRefreshed);
    CHECK(debugger.snapshot().registerObservationRevision == beforeStack.registerObservationRevision);
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
        PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_TERMINATE | SYNCHRONIZE,
        FALSE, target.pid);
    CHECK(process != nullptr);
    if (!process) { debugger.detach(); return; }

    void* page = VirtualAllocEx(process, nullptr, 4096, MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE);
    CHECK(page != nullptr);
    if (page) {
        HistoryPeerSuspension peers(debugger, target, initial.activeTid);
        // mov ecx,3; xor eax,eax; loop: inc eax; dec ecx; jnz loop;
        // terminal: nop; jmp $ (never run past the terminal breakpoint).
        static constexpr uint8_t code[] = {
            0xB9, 0x03, 0x00, 0x00, 0x00, 0x31, 0xC0, 0xFF, 0xC0,
            0xFF, 0xC9, 0x75, 0xFA, 0x90, 0xEB, 0xFE
        };
        static constexpr uint64_t expectedOffsets[] = {
            0, 5, 7, 9, 11, 7, 9, 11, 7, 9, 11, 13
        };
        const uint64_t start = reinterpret_cast<uint64_t>(page);
        const uint64_t terminal = start + 13;
        SIZE_T written = 0;
        const bool initialized = WriteProcessMemory(process, page, code,
            sizeof(code), &written) && written == sizeof(code) &&
            FlushInstructionCache(process, page, sizeof(code));
        CHECK(initialized);
        auto setRip = [&](uint64_t address) {
            const auto paused = debugger.snapshot();
            const auto result = ds::test::WriteRegister(debugger,paused.pauseIdentity(), "rip", address);
            if (!result) {
                const auto failed = debugger.snapshot();
                std::printf("[diag] history set RIP refusal=%u (%s) valid=%u state=%u before=0x%llX after=0x%llX flags=0x%llX/0x%llX event=%s\n",
                    static_cast<unsigned>(result.error), DebugCommandErrorText(result.error), paused.registersValid,
                    static_cast<unsigned>(paused.state), paused.regs.rip, failed.regs.rip,
                    paused.regs.rflags, failed.regs.rflags, failed.lastEvent.c_str());
            }
            return static_cast<bool>(result);
        };
        auto findCall = [](const DbgSnapshot& snapshot, uint64_t sequence) -> const CallObservation* {
            for (const auto& call : snapshot.calls)
                if (call.sequence == sequence) return &call;
            return nullptr;
        };
        auto waitHistoryStopped = [&](uint64_t previousGeneration,
                                       ExecutionHistorySnapshot& history, int timeoutMs) {
            for (int elapsed = 0; elapsed < timeoutMs; elapsed += 5) {
                debugger.executionHistorySnapshotIfChanged(history);
                if (history.generation != previousGeneration && !history.recording &&
                    debugger.snapshot().state == DbgState::Paused)
                    return true;
                Sleep(5);
            }
            const auto state = debugger.snapshot();
            std::printf("[diag] history stop state=%u rip=0x%llX count=%zu recording=%u status=%s event=%s\n",
                static_cast<unsigned>(state.state),
                static_cast<unsigned long long>(state.regs.rip), history.entries.size(),
                static_cast<unsigned>(history.recording), history.status.c_str(), state.lastEvent.c_str());
            return false;
        };
        if (initialized) {
            CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{start}); })));
            CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{terminal}); })));
            // A jump-to-self completes one actual debugger step with the same
            // RIP and GPR values. Its context revision must still advance.
            static constexpr uint8_t selfLoop[] = {0xEB, 0xFE};
            CHECK(ds::test::WriteFixture(debugger, target.pid, target.sessionGeneration,
                start + 256, selfLoop, sizeof(selfLoop)) == sizeof(selfLoop));
            CHECK(setRip(start + 256));
            const auto beforeSelfStep = debugger.snapshot();
            CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::StepInto, beforeSelfStep.pauseIdentity()}));
            bool steppedSelf = false;
            for (int elapsed = 0; elapsed < 5000; elapsed += 5) {
                const auto current = debugger.snapshot();
                if (current.state == DbgState::Paused &&
                    current.registerObservationRevision != beforeSelfStep.registerObservationRevision) {
                    steppedSelf = true;
                    CHECK(current.regs.rip == beforeSelfStep.regs.rip);
                    CHECK(current.regs.rax == beforeSelfStep.regs.rax);
                    CHECK(current.activeTid == beforeSelfStep.activeTid);
                    break;
                }
                Sleep(5);
            }
            CHECK(steppedSelf);
            CHECK(waitBreakpointResult(debugger, start, true, nullptr, 4000));
            CHECK(waitBreakpointResult(debugger, terminal, true, nullptr, 4000));
            CHECK(setRip(start));
            CHECK(([&] { auto captured = debugger.snapshot().pauseIdentity(); captured.target = target; return debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, captured}); }()));
            const bool atStart = waitSoftwareStop(debugger, start, 1, 5000);
            CHECK(atStart);
            const bool peersReady = !atStart || peers.acquire(debugger.snapshot());
            CHECK(peersReady);
            if (atStart && peersReady) {
                const auto owner = debugger.snapshot();
                auto additionalPeer = owner;
                additionalPeer.threads.push_back(ThreadInfo{UINT32_MAX});
                CHECK(!peers.covers(additionalPeer));
                auto releasedPeer = owner;
                for (auto& thread : releasedPeer.threads) if (thread.tid != owner.activeTid) {
                    thread.suspended = false; CHECK(!peers.covers(releasedPeer)); break;
                }
                const auto recordReady = [&]() -> DebugAdmission {
                    const auto ready = debugger.snapshot();
                    if (!peers.covers(ready)) return {0, DebugCommandError::ThreadChanged};
                    return debugger.submit(DebugRecordingRequest{ready.pauseIdentity()});
                };
                ExecutionHistorySnapshot history;
                debugger.executionHistorySnapshotIfChanged(history);
                CHECK(history.entries.empty() && !history.recording);
                auto wrongRecordPause = owner.pauseIdentity(); ++wrongRecordPause.target.sessionGeneration;
                CHECK(!debugger.submit(DebugRecordingRequest{wrongRecordPause}));
                wrongRecordPause = owner.pauseIdentity(); wrongRecordPause.tid ^= 0x80000000u;
                CHECK(!debugger.submit(DebugRecordingRequest{wrongRecordPause}));
                CHECK(debugger.snapshot().regs.rip == start);
                const auto previousGeneration = history.generation;
                CHECK(recordReady());
                const bool recorded = waitHistoryStopped(previousGeneration, history, 10000);
                CHECK(recorded);
                if (recorded) {
                    if (history.entries.size() != sizeof(expectedOffsets) / sizeof(expectedOffsets[0])) {
                        std::printf("[diag] loop history count=%zu status=%s event=%s offsets=",
                            history.entries.size(), history.status.c_str(), debugger.snapshot().lastEvent.c_str());
                        for (size_t i = 0; i < history.entries.size() && i < 24; ++i)
                            std::printf(" %lld", static_cast<long long>(history.entries[i].regs.rip - start));
                        std::printf("\n");
                    }
                    CHECK(DebugTargetIdentityMatches(history.target, target));
                    CHECK(history.tid == owner.activeTid && !history.is32);
                    CHECK(history.generation != 0);
                    CHECK(history.entries.size() == sizeof(expectedOffsets) / sizeof(expectedOffsets[0]));
                    for (size_t i = 0; i < history.entries.size(); ++i) {
                        const auto& entry = history.entries[i];
                        if (i < sizeof(expectedOffsets) / sizeof(expectedOffsets[0]))
                            CHECK(entry.regs.rip == start + expectedOffsets[i]);
                        if (i) CHECK(entry.sequence == history.entries[i - 1].sequence + 1);
                        // Only the owner-confirmed TF transition grants step
                        // provenance. The initial observation has no predecessor.
                        if (i == 0) CHECK(!entry.fromPreviousSingleStep);
                        else if (i + 1 < history.entries.size()) CHECK(entry.fromPreviousSingleStep);
                        CHECK(entry.byteCount > 0 && entry.byteCount <= entry.bytes.size());
                        if (entry.regs.rip >= start && entry.regs.rip < start + sizeof(code))
                            CHECK(entry.bytes[0] == code[entry.regs.rip - start]);
                    }
                    if (history.entries.size() == sizeof(expectedOffsets) / sizeof(expectedOffsets[0])) {
                        CHECK(history.entries[2].regs.rax == 0 && history.entries[2].regs.rcx == 3);
                        CHECK(history.entries[5].regs.rax == 1 && history.entries[5].regs.rcx == 2);
                        CHECK(history.entries[8].regs.rax == 2 && history.entries[8].regs.rcx == 1);
                        CHECK(history.entries.back().regs.rip == terminal);
                        CHECK(history.entries.back().regs.rax == 3 && history.entries.back().regs.rcx == 0);
                        CHECK(history.entries.front().bytes[0] == 0xB9); // entry BP is masked
                        CHECK(history.entries.front().byteCount >= 14);
                        CHECK(history.entries.front().bytes[13] == 0x90); // still-armed BP in lookahead is masked
                        CHECK(history.entries.back().bytes[0] == 0x90); // terminal BP is masked
                        CHECK(DescribeExecutionChanges(history, 0).verifiedSingleStep);
                        CHECK(DescribeExecutionChanges(history, history.entries.size() - 3).verifiedSingleStep);
                        // A terminal INT3 may interrupt before a TF observation
                        // or refine an unchanged context already captured by TF.
                        // The former must remain unknown. Neither case claims
                        // the terminal instruction itself executed.
                        if (!history.entries.back().fromPreviousSingleStep)
                            CHECK(!DescribeExecutionChanges(history, history.entries.size() - 2).verifiedSingleStep);
                        CHECK(!DescribeExecutionChanges(history, history.entries.size() - 1).hasAfter);
                    }
                    bool terminalHit = false;
                    for (const auto& bp : debugger.snapshot().breakpoints)
                        if (bp.address == terminal) terminalHit = bp.hits == 1 && bp.stops == 1;
                    CHECK(terminalHit);
                    const auto held = debugger.snapshot();
                    CHECK(held.activeTid == owner.activeTid && held.regs.rip == terminal);
                    CHECK(held.regs.rax == 3 && held.regs.rcx == 0);
                    CHECK(!debugger.submit(DebugRecordingRequest{wrongRecordPause}));
                    CHECK(debugger.submit(DebugRecordingRequest{owner.pauseIdentity()}).error == DebugCommandError::StopChanged);
                    CHECK(!debugger.executionHistorySnapshotIfChanged(history));
                    CHECK(debugger.snapshot().regs.rip == held.regs.rip);
                    CHECK(debugger.snapshot().regs.rax == held.regs.rax);

                    // Retain actual destinations after a breakpointed RET,
                    // Step Out through RET imm16, and a recorded CALL/RET.
                    const uint64_t caller = start + 256, callee = caller + 8;
                    const uint64_t returnSite = caller + 5, ret = callee + 5;
                    const uint8_t callCode[] = {
                        0xE8, 3, 0, 0, 0, 0x90, 0xEB, 0xFE,
                        0xB8, 42, 0, 0, 0, 0xC3, 0, 0
                    };
                    CHECK(ds::test::WriteFixture(debugger,debugger.snapshot().pid,debugger.snapshot().sessionGeneration,caller, callCode, sizeof(callCode)) == sizeof(callCode));
                    CHECK(ds::test::AddBreakpointFixture(debugger, target, ret));
                    CHECK(ds::test::AddBreakpointFixture(debugger, target, returnSite));
                    CHECK(waitBreakpointCount(debugger, 4, 4000));
                    CHECK(setRip(caller));
                    CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepInto, target));
                    CHECK(waitPausedAt(debugger, callee, 5000, owner.activeTid));
                    const auto enteredCall = debugger.snapshot();
                    CHECK(!enteredCall.calls.empty());
                    const uint64_t firstCallSequence = enteredCall.calls.empty() ? 0 : enteredCall.calls.back().sequence;
                    if (!enteredCall.calls.empty()) {
                        const auto& call = enteredCall.calls.back();
                        CHECK(call.state == CallObservation::State::Active);
                        CHECK(call.source == caller && call.callee == callee && call.continuation == returnSite);
                        CHECK(call.tid == owner.activeTid && call.returnSlot == enteredCall.regs.rsp);
                        CHECK(call.returnWidth == 8 && call.depth == 0 && call.parentSequence == 0);
                    }
                    CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepOut, target));
                    CHECK(waitPausedAt(debugger, ret, 5000, owner.activeTid));
                    const auto beforeReturn = debugger.snapshot();
                    CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepInto, target));
                    CHECK(waitPausedAt(debugger, returnSite, 5000, owner.activeTid));
                    auto returns = debugger.snapshot().returns;
                    CHECK(!returns.empty());
                    if (!returns.empty()) {
                        CHECK(returns.back().tid == owner.activeTid);
                        CHECK(returns.back().source == ret && returns.back().destination == returnSite);
                        CHECK(returns.back().stackBefore == beforeReturn.regs.rsp);
                        CHECK(returns.back().stackAfter == beforeReturn.regs.rsp + 8);
                        CHECK(returns.back().callSequence == firstCallSequence && firstCallSequence != 0);
                        CHECK(returns.back().callSource == caller && returns.back().callee == callee);
                        CHECK(returns.back().continuation == returnSite);
                        CHECK(returns.back().parentCallSequence == 0 && returns.back().callDepth == 0);
                        const auto returned = debugger.snapshot();
                        const auto* call = findCall(returned, firstCallSequence);
                        CHECK(call != nullptr);
                        if (call) {
                            CHECK(call->state == CallObservation::State::Returned);
                            CHECK(call->retSource == ret && call->destination == returnSite);
                            CHECK(call->returnSequence == returns.back().sequence);
                        }
                    }
                    CHECK(ds::test::RemoveBreakpointFixture(debugger, target, ret));
                    CHECK(waitBreakpointCount(debugger, 3, 4000));
                    const uint8_t retImmediate[] = {0xC2, 0, 0};
                    CHECK(ds::test::WriteFixture(debugger,debugger.snapshot().pid,debugger.snapshot().sessionGeneration,ret, retImmediate, sizeof(retImmediate)) == sizeof(retImmediate));
                    CHECK(setRip(caller));
                    CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepInto, target));
                    CHECK(waitPausedAt(debugger, callee, 5000, owner.activeTid));
                    CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepOut, target));
                    CHECK(waitPausedAt(debugger, returnSite, 5000, owner.activeTid));
                    CHECK(debugger.snapshot().returns.size() == returns.size() + 1);
                    const auto immediateReturn = debugger.snapshot();
                    if (!immediateReturn.returns.empty()) {
                        CHECK(immediateReturn.returns.back().callSequence != 0);
                        CHECK(immediateReturn.returns.back().callSequence != firstCallSequence);
                        CHECK(immediateReturn.returns.back().callSource == caller);
                    }
                    CHECK(setRip(caller));
                    const auto returnsGeneration = history.generation;
                    CHECK(ds::test::RecordFixture(debugger, target, owner.activeTid));
                    CHECK(waitHistoryStopped(returnsGeneration, history, 10000));
                    returns = debugger.snapshot().returns;
                    CHECK(returns.size() >= 3);
                    if (!returns.empty()) {
                        CHECK(returns.back().source == ret && returns.back().destination == returnSite);
                        CHECK(returns.back().callSequence != 0 && returns.back().callSource == caller);
                    }

                    // A Continue gap cannot preserve observed ancestry even
                    // when the same thread later reaches the expected RET.
                    CHECK(ds::test::AddBreakpointFixture(debugger, target, ret));
                    CHECK(waitBreakpointCount(debugger, 4, 4000));
                    CHECK(setRip(caller));
                    CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepInto, target));
                    CHECK(waitPausedAt(debugger, callee, 5000, owner.activeTid));
                    const auto beforeGap = debugger.snapshot();
                    CHECK(!beforeGap.calls.empty());
                    const uint64_t gapCallSequence = beforeGap.calls.empty() ? 0 : beforeGap.calls.back().sequence;
                    CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
                    CHECK(waitPausedAt(debugger, ret, 5000, owner.activeTid));
                    CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepInto, target));
                    CHECK(waitPausedAt(debugger, returnSite, 5000, owner.activeTid));
                    const auto afterGap = debugger.snapshot();
                    CHECK(afterGap.returns.size() == beforeGap.returns.size() + 1);
                    CHECK(!afterGap.returns.empty() && afterGap.returns.back().callSequence == 0);
                    if (!afterGap.returns.empty())
                        CHECK(afterGap.returns.back().source == ret && afterGap.returns.back().destination == returnSite);
                    const auto* gapCall = findCall(afterGap, gapCallSequence);
                    CHECK(gapCall != nullptr && gapCall->state == CallObservation::State::Interrupted);
                    CHECK(ds::test::RemoveBreakpointFixture(debugger, target, ret));
                    CHECK(waitBreakpointCount(debugger, 3, 4000));

                    // Redirecting RIP with the original stack slot intact is
                    // also a gap, not proof that the observed call returned.
                    // Remove the source breakpoint first: redirecting onto an
                    // armed INT3 would stop before the RET actually executes.
                    CHECK(setRip(caller));
                    CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepInto, target));
                    CHECK(waitPausedAt(debugger, callee, 5000, owner.activeTid));
                    const auto beforeRedirect = debugger.snapshot();
                    CHECK(!beforeRedirect.calls.empty());
                    const uint64_t redirectedCallSequence = beforeRedirect.calls.empty() ? 0 : beforeRedirect.calls.back().sequence;
                    CHECK(setRip(ret));
                    CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepInto, target));
                    CHECK(waitPausedAt(debugger, returnSite, 5000, owner.activeTid));
                    const auto afterRedirect = debugger.snapshot();
                    CHECK(afterRedirect.returns.size() == beforeRedirect.returns.size() + 1);
                    CHECK(!afterRedirect.returns.empty() && afterRedirect.returns.back().callSequence == 0);
                    if (!afterRedirect.returns.empty())
                        CHECK(afterRedirect.returns.back().source == ret && afterRedirect.returns.back().destination == returnSite);
                    const auto* redirectedCall = findCall(afterRedirect, redirectedCallSequence);
                    CHECK(redirectedCall != nullptr && redirectedCall->state == CallObservation::State::Interrupted);
                    CHECK(ds::test::RemoveBreakpointFixture(debugger, target, returnSite));
                    CHECK(waitBreakpointCount(debugger, 2, 4000));

                    // Record a direct outer CALL and an indirect inner CALL.
                    // Each RET must close its exact invocation in LIFO order,
                    // preserving the parent and both real stack return slots.
                    const uint64_t chain = start + 512;
                    const uint64_t outerCallee = chain + 16, innerCall = chain + 26;
                    const uint64_t outerRet = chain + 28, innerCallee = chain + 48, innerRet = chain + 53;
                    uint8_t chainCode[54]{};
                    chainCode[0] = 0xE8; chainCode[1] = 11; // call +16
                    chainCode[5] = 0x90; chainCode[6] = 0xEB; chainCode[7] = 0xFE;
                    chainCode[16] = 0x48; chainCode[17] = 0xB8; // mov rax,innerCallee
                    std::memcpy(chainCode + 18, &innerCallee, sizeof(innerCallee));
                    chainCode[26] = 0xFF; chainCode[27] = 0xD0; // call rax
                    chainCode[28] = 0xC3;
                    chainCode[48] = 0xB8; chainCode[49] = 77; chainCode[53] = 0xC3;
                    CHECK(ds::test::WriteFixture(debugger,debugger.snapshot().pid,debugger.snapshot().sessionGeneration,chain, chainCode, sizeof(chainCode)) == sizeof(chainCode));
                    CHECK(ds::test::AddBreakpointFixture(debugger, target, chain + 5));
                    CHECK(waitBreakpointCount(debugger, 3, 4000));
                    CHECK(setRip(chain));
                    const auto beforeChain = debugger.snapshot();
                    const auto chainGeneration = history.generation;
                    CHECK(ds::test::RecordFixture(debugger, target, owner.activeTid));
                    CHECK(waitHistoryStopped(chainGeneration, history, 10000));
                    static constexpr uint64_t chainOffsets[] = {0, 16, 26, 48, 53, 28, 5};
                    CHECK(history.entries.size() == sizeof(chainOffsets) / sizeof(chainOffsets[0]));
                    for (size_t i = 0; i < history.entries.size() && i < 7; ++i)
                        CHECK(history.entries[i].regs.rip == chain + chainOffsets[i]);
                    const auto chainResult = debugger.snapshot();
                    CHECK(chainResult.calls.size() == beforeChain.calls.size() + 2);
                    CHECK(chainResult.returns.size() == beforeChain.returns.size() + 2);
                    CHECK(chainResult.regs.rip == chain + 5 && chainResult.regs.rsp == beforeChain.regs.rsp);
                    if (chainResult.calls.size() >= 2 && chainResult.returns.size() >= 2) {
                        const auto& outer = chainResult.calls[chainResult.calls.size() - 2];
                        const auto& inner = chainResult.calls.back();
                        const auto& innerReturn = chainResult.returns[chainResult.returns.size() - 2];
                        const auto& outerReturn = chainResult.returns.back();
                        CHECK(outer.source == chain && outer.callee == outerCallee && outer.continuation == chain + 5);
                        CHECK(inner.source == innerCall && inner.callee == innerCallee && inner.continuation == outerRet);
                        CHECK(outer.state == CallObservation::State::Returned && inner.state == CallObservation::State::Returned);
                        CHECK(outer.parentSequence == 0 && outer.depth == 0);
                        CHECK(inner.parentSequence == outer.sequence && inner.depth == outer.depth + 1);
                        CHECK(outer.tid == owner.activeTid && inner.tid == owner.activeTid);
                        CHECK(outer.returnSlot + 8 == beforeChain.regs.rsp && inner.returnSlot + 8 == outer.returnSlot);
                        CHECK(outer.returnWidth == 8 && inner.returnWidth == 8);
                        CHECK(innerReturn.callSequence == inner.sequence && outerReturn.callSequence == outer.sequence);
                        CHECK(innerReturn.parentCallSequence == outer.sequence && innerReturn.callDepth == 1);
                        CHECK(innerReturn.callSource == innerCall && innerReturn.callee == innerCallee);
                        CHECK(innerReturn.source == innerRet && innerReturn.destination == outerRet);
                        CHECK(outerReturn.source == outerRet && outerReturn.destination == chain + 5);
                        CHECK(inner.retSource == innerRet && outer.retSource == outerRet);
                        CHECK(inner.returnSequence == innerReturn.sequence && outer.returnSequence == outerReturn.sequence);
                        CHECK(inner.returnSequence < outer.returnSequence);
                    }
                    CHECK(ds::test::RemoveBreakpointFixture(debugger, target, chain + 5));
                    CHECK(waitBreakpointCount(debugger, 2, 4000));

                    // Re-recording replaces the earlier path and pauses at the
                    // hard instruction bound even when RIP repeats forever.
                    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{start})}; })));
                    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{terminal})}; })));
                    CHECK(waitBreakpointCount(debugger, 0, 4000));
                    static constexpr uint8_t endlessLoop[] = {0xFF, 0xC0, 0xEB, 0xFC}; // inc eax; jmp loop
                    CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot()), RuntimeVA{start + 48}, endlessLoop, sizeof(endlessLoop))));
                    CHECK(setRip(start + 48));
                    const uint64_t boundedRip = start + 48;
                    const auto boundedPause = debugger.snapshot().pauseIdentity();
                    CHECK(DebugTargetIdentityMatches(boundedPause.target, target) && boundedPause.tid == owner.activeTid &&
                          boundedPause.rip == boundedRip);
                    CHECK(ds::test::WriteRegister(debugger,boundedPause, "rax", 0));
                    const auto boundedGeneration = history.generation;
                    const auto boundedAdmission = recordReady();
                    CHECK(boundedAdmission);
                    const bool bounded = boundedAdmission && waitHistoryStopped(boundedGeneration, history, 30000);
                    CHECK(bounded);
                    if (bounded) {
                        const auto completion = debugger.observe(boundedAdmission.id);
                        CHECK(completion.terminal() && completion.outcome == DebugCommandOutcome::Succeeded);
                        CHECK(completion.effect == DebugCommandEffect::ExecutionResumed);
                        CHECK(completion.stop == debugger.snapshot().pauseIdentity());
                        if (history.entries.size() != Debugger::kExecutionHistoryMaxEntries)
                            std::printf("[diag] bounded history count=%zu status=%s event=%s\n",
                                history.entries.size(), history.status.c_str(), debugger.snapshot().lastEvent.c_str());
                        CHECK(history.entries.size() == Debugger::kExecutionHistoryMaxEntries);
                        CHECK(!history.status.empty());
                        bool repeatedRip = true, capturedLoop = true, orderedSequence = true, countedExecutions = true;
                        bool exactStepProvenance = true;
                        for (size_t i = 0; i < history.entries.size(); ++i) {
                            repeatedRip &= history.entries[i].regs.rip == start + 48 + (i % 2 ? 2 : 0);
                            capturedLoop &= history.entries[i].bytes[0] == (i % 2 ? 0xEB : 0xFF);
                            countedExecutions &= history.entries[i].regs.rax == (i + 1) / 2;
                            if (i) orderedSequence &= history.entries[i].sequence == history.entries[i - 1].sequence + 1;
                            exactStepProvenance &= history.entries[i].fromPreviousSingleStep == (i != 0);
                        }
                        CHECK(repeatedRip && capturedLoop && orderedSequence && countedExecutions);
                        CHECK(exactStepProvenance);
                        CHECK(!DescribeExecutionChanges(history, history.entries.size() - 1).hasAfter);
                        CHECK(debugger.snapshot().regs.rip == start + 50);
                        CHECK(debugger.snapshot().regs.rax == Debugger::kExecutionHistoryMaxEntries / 2);
                        CHECK((debugger.snapshot().regs.rflags & 0x100u) == 0);

                        // A recorded user-mode path must stop before control
                        // transfers whose execution mode cannot be observed.
                        // Invalid pointer/stack targets also prove the far
                        // forms are rejected before an attempted execution.
                        struct PreflightCase {
                            uint8_t bytes[3];
                            uint8_t size;
                            const char* reason;
                        };
                        static constexpr PreflightCase preflights[] = {
                            {{0x0F, 0x05}, 2, "system or control-state transition"}, // SYSCALL
                            {{0xF1}, 1, "system or control-state transition"}, // INT1 is not an owner-generated TF completion
                            {{0x8E, 0xD0}, 2, "system or control-state transition"}, // MOV SS suppresses the next debug trap
                            {{0x9C}, 1, "system or control-state transition"}, // PUSHFQ would store debugger TF
                            {{0x66, 0x9C}, 2, "system or control-state transition"}, // PUSHF
                            {{0xCB}, 1, "far control transfer"}, // RETF
                            {{0xFF, 0x18}, 2, "far control transfer"}, // CALL FAR [RAX]
                            {{0xFF, 0x28}, 2, "far control transfer"}, // JMP FAR [RAX]
                            {{0x48, 0xFF, 0x28}, 3, "far control transfer"}, // REX.W JMP FAR [RAX]
                        };
                        for (size_t i = 0; i < sizeof(preflights) / sizeof(preflights[0]); ++i) {
                            const auto& preflight = preflights[i];
                            const uint64_t address = start + 64 + i * 16;
                            CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot()), RuntimeVA{address}, preflight.bytes, preflight.size)));
                            CHECK(setRip(address));
                            const auto beforeTransition = debugger.snapshot();
                            const auto transitionGeneration = history.generation;
                            const auto preflightAdmission = recordReady();
                            CHECK(preflightAdmission);
                            const bool refusedTransition = waitHistoryStopped(transitionGeneration, history, 5000);
                            CHECK(refusedTransition);
                            const auto preflightResult = debugger.observe(preflightAdmission.id);
                            CHECK(preflightResult.terminal() && preflightResult.outcome == DebugCommandOutcome::Failed);
                            CHECK(preflightResult.effect == DebugCommandEffect::Unchanged);
                            CHECK(preflightResult.error == DebugCommandError::ExecutionFailed);
                            if (!refusedTransition || history.entries.size() != 1 ||
                                history.status.find(preflight.reason) == std::string::npos)
                                std::printf("[diag] preflight case=%zu count=%zu status=%s event=%s\n",
                                    i, history.entries.size(), history.status.c_str(), debugger.snapshot().lastEvent.c_str());
                            CHECK(history.entries.size() == 1);
                            CHECK(history.status.find(preflight.reason) != std::string::npos);
                            if (!history.entries.empty()) {
                                CHECK(history.entries.front().regs.rip == address);
                                CHECK(!history.entries.front().fromPreviousSingleStep);
                                CHECK(!DescribeExecutionChanges(history, 0).hasAfter);
                            }
                            const auto afterTransition = debugger.snapshot();
                            CHECK(afterTransition.regs.rip == address);
                            CHECK(afterTransition.regs.rax == beforeTransition.regs.rax);
                            CHECK(afterTransition.regs.rsp == beforeTransition.regs.rsp);
                            CHECK(afterTransition.exceptionSequence == beforeTransition.exceptionSequence);
                        }

                        // A target exception is a real stop, with its faulting
                        // context retained instead of an invented successor.
                        static constexpr uint8_t illegal[] = {0x0F, 0x0B}; // UD2
                        CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot()), RuntimeVA{start + 32}, illegal, sizeof(illegal))));
                        CHECK(setRip(start + 32));
                        const auto exceptionGeneration = history.generation;
                        CHECK(recordReady());
                        const bool faulted = waitHistoryStopped(exceptionGeneration, history, 5000);
                        CHECK(faulted);
                        if (faulted) {
                            CHECK(!history.entries.empty() && history.entries.size() <= 2);
                            CHECK(history.entries.back().regs.rip == start + 32);
                            CHECK(history.entries.back().bytes[0] == 0x0F);
                            CHECK(debugger.snapshot().exceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION);
                            CHECK(debugger.snapshot().regs.rip == start + 32);
                            // UD2 faults before completing a debugger step.
                            // A retained/refined terminal observation must not
                            // invent a successful transition from the initial row.
                            for (const auto& entry : history.entries)
                                CHECK(!entry.fromPreviousSingleStep);
                            CHECK(!DescribeExecutionChanges(history, 0).verifiedSingleStep);
                            CHECK(!DescribeExecutionChanges(history, history.entries.size() - 1).hasAfter);
                        }
                    }
                }
            }
        }
    }
    // This deliberately redirected rendezvous thread cannot resume its ordinary
    // workload. Reap only our self-launched process, then inspect cleared state.
    CHECK(TerminateProcess(process, 0) != FALSE);
    CHECK(debugger.detach());
    ExecutionHistorySnapshot cleared;
    debugger.executionHistorySnapshotIfChanged(cleared);
    CHECK(cleared.entries.empty() && !cleared.recording);
    CHECK(debugger.snapshot().returns.empty());
    CHECK(debugger.snapshot().calls.empty());
    CHECK(cleared.target.pid == 0 && cleared.target.sessionGeneration == 0 && cleared.tid == 0);
    CHECK(!debugger.submit(DebugRecordingRequest{initial.pauseIdentity()}));
    WaitForSingleObject(process, 5000);
    CloseHandle(process);
    std::printf("[%s] execution history ordered path, context/byte capture, step provenance, bounds and ownership\n",
        failuresBefore == g_fail ? "pass" : "fail");
}

#include "memory_access_live_fixture.inc"
#include "backtrace_live_fixture.inc"
#include "action_capture_live_fixture.inc"
#include "thread_suspend_live_fixture.inc"
#include "wake_live_fixture.inc"
#include "dll_unload_live_fixture.inc"

// The child is this benign test executable and is always contained. The first
// pass proves a real held event precedes TLS and admits a hardware observation;
// the second restores only this child's BeingDebugged field before continuing
// to exercise a possible later loader breakpoint and explicit Pause ownership.


// Build a disposable copy of this authored test executable whose entry begins
// with an unowned INT3. The debugger must refuse to claim that byte as its own
// temporary breakpoint and retain the actual loader event for inspection.
static bool writeUnownedEntryFixture(const char* self, char* path, uint32_t& entryRva) {
    std::ifstream input(self, std::ios::binary);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(input)),
                                std::istreambuf_iterator<char>());
    if (bytes.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, bytes.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 ||
        static_cast<size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > bytes.size()) return false;
    IMAGE_NT_HEADERS64 nt{};
    std::memcpy(&nt, bytes.data() + dos.e_lfanew, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64) ||
        nt.FileHeader.NumberOfSections > 96) return false;
    entryRva = nt.OptionalHeader.AddressOfEntryPoint;
    size_t entryOffset = bytes.size();
    const size_t sectionTable = static_cast<size_t>(dos.e_lfanew) +
        sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;
    for (uint16_t i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        const size_t at = sectionTable + i * sizeof(IMAGE_SECTION_HEADER);
        if (at + sizeof(IMAGE_SECTION_HEADER) > bytes.size()) return false;
        IMAGE_SECTION_HEADER section{};
        std::memcpy(&section, bytes.data() + at, sizeof(section));
        if (entryRva >= section.VirtualAddress &&
            entryRva - section.VirtualAddress < section.SizeOfRawData) {
            entryOffset = static_cast<size_t>(section.PointerToRawData) + entryRva - section.VirtualAddress;
            break;
        }
    }
    if (entryOffset >= bytes.size() || bytes[entryOffset] == 0xcc) return false;
    bytes[entryOffset] = 0xcc;
    char temporaryDirectory[MAX_PATH]{};
    const DWORD length = GetTempPathA(MAX_PATH, temporaryDirectory);
    if (!length || length >= MAX_PATH || !GetTempFileNameA(temporaryDirectory, "dse", 0, path)) return false;
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    output.close();
    return output.good();
}

static void checkOrdinaryStartupStops(const char* self) {
    const int failuresBefore = g_fail;
    char copy[MAX_PATH]{};
    uint32_t entryRva = 0;
    const bool copied = writeUnownedEntryFixture(self, copy, entryRva);
    CHECK(copied);
    for (const bool failedEntry : {false, true}) {
        if (failedEntry && !copied) continue;
        Debugger debugger;
        std::string error;
        const bool launched = launchSelf(debugger, failedEntry ? copy : self,
                                         error, "1", failedEntry, true);
        CHECK(launched);
        if (!launched) {
            std::printf("[diag] ordinary startup launch: %s\n", error.c_str());
            continue;
        }
        const auto owner = debugger.snapshot();
        const DebugTargetIdentity target{owner.pid, owner.sessionGeneration};
        HANDLE process = static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target));
        CHECK(process != nullptr);
        const bool paused = waitPaused(debugger, 4000);
        CHECK(paused);
        if (!paused) {
            const auto missed = debugger.snapshot();
            std::printf("[diag] ordinary startup failedEntry=%u state=%u rip=0x%llX event=%s\n",
                        failedEntry ? 1u : 0u, static_cast<unsigned>(missed.state),
                        static_cast<unsigned long long>(missed.regs.rip), missed.lastEvent.c_str());
        }
        if (paused) {
            const auto initial = debugger.snapshot();
            CHECK(initial.containedJob && !initial.antiDebug.active && !initial.antiDebug.policy.enabled());
            CHECK(initial.activeTid && initial.regs.rip && initial.regs.rsp);
            CHECK(!initial.modules.empty() && initial.modules.front().fileIdentity.valid);
            CHECK(initial.breakpoints.empty() && initial.hwBreakpoints.empty());
            PausedRegisterSnapshot registers;
            CHECK(ds::test::ReadRegistersFixture(debugger, target, initial.activeTid, registers, &error));
            CHECK(registers.regs.rip == initial.regs.rip && registers.regs.rsp == initial.regs.rsp);
            uint8_t instruction[15]{};
            CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
                initial.regs.rip, instruction, sizeof(instruction)) > 0);
            if (failedEntry) {
                CHECK(initial.lastEvent.find("entry breakpoint could not be armed") != std::string::npos);
                CHECK(initial.lastEvent.find("target remains paused") != std::string::npos);
                CHECK(initial.mutationError == initial.lastEvent);
                const uint64_t entry = initial.modules.empty() ? 0 : initial.modules.front().base + entryRva;
                CHECK(entry && initial.regs.rip != entry && initial.regs.rip != entry + 1);
                uint8_t entryByte = 0;
                CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                    entry, &entryByte, 1) == 1 && entryByte == 0xcc);
                const uint64_t marker = remoteAddress(initial, const_cast<const LONG*>(&g_fixtureTlsEntries));
                LONG tlsEntries = -1;
                CHECK(marker && ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                    marker, &tlsEntries, sizeof(tlsEntries)) == sizeof(tlsEntries) && tlsEntries == 0);
                Sleep(30);
                const auto stillHeld = debugger.snapshot();
                CHECK(stillHeld.state == DbgState::Paused && stillHeld.regs.rip == initial.regs.rip &&
                      stillHeld.activeTid == initial.activeTid);
            } else {
                CHECK(initial.lastEvent == "initial break");
                CHECK(initial.mutationError.empty());
                CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepInto, target));
                bool stepped = false;
                for (int elapsed = 0; elapsed < 4000; elapsed += 5) {
                    const auto step = debugger.snapshot();
                    if (step.state == DbgState::Paused && step.lastEvent == "step" &&
                        step.regs.rip != initial.regs.rip) { stepped = true; break; }
                    Sleep(5);
                }
                CHECK(stepped);
                const auto afterStep = debugger.snapshot();
                CHECK(afterStep.activeTid == initial.activeTid);
                CHECK(DebugTargetIdentityMatches(target, {afterStep.pid, afterStep.sessionGeneration}));
                CHECK(ds::test::ReadRegistersFixture(debugger, target, afterStep.activeTid, registers, &error));
                CHECK(registers.regs.rip == afterStep.regs.rip);
                CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
                    afterStep.regs.rip, instruction, sizeof(instruction)) > 0);
            }
        }
        if (process) {
            DWORD exitCode = STILL_ACTIVE;
            const bool exited = GetExitCodeProcess(process, &exitCode) && exitCode != STILL_ACTIVE;
            if (!exited) CHECK(TerminateProcess(process, 0) != FALSE);
        }
        CHECK(debugger.detachForSession(target));
        if (process) {
            CHECK(WaitForSingleObject(process, 2000) == WAIT_OBJECT_0);
            CloseHandle(process);
        }
    }
    if (copy[0]) CHECK(DeleteFileA(copy) != FALSE);
    std::printf("[%s] ordinary loader stop/step and refused entry breakpoint retain real context\n",
                failuresBefore == g_fail ? "pass" : "fail");
}

// The child is this benign test executable and is always contained. The first
// pass proves a real held event precedes TLS and admits a hardware observation;
// the second verifies that BeingDebugged remains intact and that a later
// loader breakpoint and explicit Pause need no test-side repair.
static void checkPreTlsInitialStop(const char* self) {
    for (const bool observeTls : {true, false}) {
        Debugger debugger;
        AntiDebugPolicy policy;
        policy.normalizePeb = true;
        std::string error;
        CHECK(debugger.setAntiDebugPolicy(policy, &error));
        const bool launched = launchSelf(debugger, self, error, "1", false, true);
        CHECK(launched);
        if (!launched) { std::printf("[diag] pre-TLS launch: %s\n", error.c_str()); continue; }
        const auto owner = debugger.snapshot();
        const DebugTargetIdentity target{owner.pid, owner.sessionGeneration};
        HANDLE process = static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target));
        CHECK(process != nullptr);
        const bool paused = waitPaused(debugger, 4000);
        CHECK(paused);
        if (paused) {
            const auto initial = debugger.snapshot();
            CHECK(initial.lastEvent == "initial break before TLS (PEB normalization)");
            CHECK(initial.containedJob && initial.activeTid != 0 && initial.regs.rip != 0);
            CHECK(!initial.modules.empty() && initial.modules.front().fileIdentity.valid);
            CHECK(initial.antiDebug.active && initial.antiDebug.policy.normalizePeb);
            CHECK(initial.antiDebug.ntdllHooksArmed == 0);
            CHECK(initial.breakpoints.empty() && initial.hwBreakpoints.empty());
            const uint64_t marker = remoteAddress(initial, const_cast<const LONG*>(&g_fixtureTlsEntries));
            const uint64_t callback = remoteAddress(initial, reinterpret_cast<const void*>(&fixtureTlsCallback));
            LONG entries = -1;
            CHECK(marker && callback);
            CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
                marker, &entries, sizeof(entries)) == sizeof(entries) && entries == 0);
            uint8_t original[16]{}, observed[16]{};
            std::memcpy(original, reinterpret_cast<const void*>(&fixtureTlsCallback), sizeof(original));
            CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
                callback, observed, sizeof(observed)) == sizeof(observed));
            CHECK(std::memcmp(original, observed, sizeof(original)) == 0);
            if (observeTls) {
                CHECK(!ds::test::AddHardwareFixture(debugger,
                    {target.pid, target.sessionGeneration + 1}, callback));
                CHECK(ds::test::AddHardwareFixture(debugger, target, callback));
                CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
                CHECK(waitPausedAt(debugger, callback, 4000, initial.activeTid));
                const auto hit = debugger.snapshot();
                CHECK(hit.lastEvent == "hw breakpoint" && hit.regs.rdx == DLL_PROCESS_ATTACH);
                entries = -1;
                CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
                    marker, &entries, sizeof(entries)) == sizeof(entries) && entries == 0);
                CHECK(ds::test::RemoveHardwareFixture(debugger, target, callback));
            } else {
                // Standard Windows break helpers must remain usable without
                // repairing target memory in the test.
                using QueryProcess = LONG (NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
                const auto query = reinterpret_cast<QueryProcess>(
                    GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
                struct BasicInfo { void* reserved1; void* peb; void* reserved2[2]; ULONG_PTR pid; void* reserved3; } info{};
                const bool located = process && query && query(process, 0, &info, sizeof(info), nullptr) >= 0 && info.peb;
                CHECK(located);
                if (located) {
                    uint8_t debugged = 0;
                    CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                        reinterpret_cast<uintptr_t>(info.peb) + 2, &debugged, 1) == 1 && debugged != 0);
                }
            }
            CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
            CHECK(waitRunning(debugger, 1000));
            bool tlsRan = false;
            for (int elapsed = 0; elapsed < 1500; elapsed += 5) {
                entries = -1;
                if (ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
                    marker, &entries, sizeof(entries)) == sizeof(entries) && entries == 1) { tlsRan = true; break; }
                Sleep(5);
            }
            CHECK(tlsRan);
            if (!observeTls) {
                CHECK(debugger.pauseForSession(target));
                CHECK(waitPausedEvent(debugger, "paused", 1500));
                const auto explicitPause = debugger.snapshot();
                CHECK(explicitPause.activeTid == initial.activeTid);
                CHECK(explicitPause.lastEvent == "paused");
                CHECK(DebugTargetIdentityMatches(target, {explicitPause.pid, explicitPause.sessionGeneration}));
            }
        }
        if (process) TerminateProcess(process, 0); // only our exact contained child
        (void)debugger.detachForSession(target);
        if (process) { WaitForSingleObject(process, 2000); CloseHandle(process); }
    }
}

#include "x64_debug_peer_wait_fixture.inc"
#include "x64_debug_early_pause_fixture.inc"
#include "x64_debug_startup_mutation_fixture.inc"
#include "x64_debug_heap_inventory_fixture.inc"
#include "x64_debug_peer_exit_fixture.inc"
#include "x64_debug_peb_controls_fixture.inc"
#include "x64_debug_exit_fixture.inc"
#include "x64_debug_handle_exit_fixture.inc"
#include "x64_debug_pause_thread_fixture.inc"

int main() {
    char marker[8]{};
    if (GetEnvironmentVariableA("DS_X64_DEBUGGEE", marker,
                                static_cast<DWORD>(sizeof(marker))) != 0)
        return marker[0] == '2' ? crashingDebuggeeMain()
             : marker[0] == '3' ? fixtureDebuggeeMain()
             : marker[0] == '4' ? networkDebuggeeMain()
             : marker[0] == '5' ? backtraceDebuggeeMain()
             : marker[0] == '6' ? actionCaptureDebuggeeMain()
             : marker[0] == '7' ? threadSuspendDebuggeeMain()
             : marker[0] == '8' ? wakeDebuggeeMain()
             : marker[0] == '9' ? dllUnloadDebuggeeMain()
             : marker[0] == 'A' ? historyDebuggeeMain()
             : marker[0] == 'B' ? exclusivePeerDebuggeeMain()
             : marker[0] == 'C' ? peerWaitDebuggeeMain()
             : marker[0] == 'D' ? exitMetadataDebuggeeMain()
             : marker[0] == 'E' ? peerExitDebuggeeMain()
             : marker[0] == 'F' ? pauseSelectionDebuggeeMain()
             : marker[0] == 'G' ? directSyscallDebuggeeMain()
             : marker[0] == 'H' ? stealthAttachDebuggeeMain()
             : marker[0] == 'I' ? virtualPatchBurstDebuggeeMain()
                                : debuggeeMain();

    std::setvbuf(stdout, nullptr, _IONBF, 0); // retain useful diagnostics if a live check stalls

    using debugger_detail::ClassifyTempBreakpointCleanup;
    using debugger_detail::TempBreakpointByteState;
    using debugger_detail::TempBreakpointCleanupDisposition;
    // Never discard the sole metadata owner while an INT3 may still be live.
    CHECK(ClassifyTempBreakpointCleanup(
              false, false, TempBreakpointByteState::Int3) ==
          TempBreakpointCleanupDisposition::Retain);
    CHECK(ClassifyTempBreakpointCleanup(
              false, false, TempBreakpointByteState::Unknown) ==
          TempBreakpointCleanupDisposition::Retain);
    // A proved restore, superseding byte/unmap, or a persistent user/DLL/anti
    // owner makes releasing the temporary metadata safe.
    CHECK(ClassifyTempBreakpointCleanup(
              false, true, TempBreakpointByteState::Int3) ==
          TempBreakpointCleanupDisposition::Release);
    CHECK(ClassifyTempBreakpointCleanup(
              false, false, TempBreakpointByteState::Other) ==
          TempBreakpointCleanupDisposition::Release);
    CHECK(ClassifyTempBreakpointCleanup(
              false, false, TempBreakpointByteState::Unmapped) ==
          TempBreakpointCleanupDisposition::Release);
    CHECK(ClassifyTempBreakpointCleanup(
              true, false, TempBreakpointByteState::Unknown) ==
          TempBreakpointCleanupDisposition::Release);

    char self[MAX_PATH]{};
    const DWORD selfLength = GetModuleFileNameA(nullptr, self, MAX_PATH);
    if (!selfLength || selfLength >= MAX_PATH) {
        std::printf("x64_debug_test: %s (could not resolve test executable)\n",
                    liveTestRequired() ? "FAIL" : "SKIP");
        return liveTestRequired() ? 1 : 0;
    }

    Debugger debugger;
    char pauseThreadOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_PAUSE_THREAD_ONLY", pauseThreadOnly, sizeof(pauseThreadOnly)) &&
        pauseThreadOnly[0] == '1') {
        checkPauseThreadSelection(self);
        std::printf("x64_debug_test Pause thread selection: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    char handleExitOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_HANDLE_EXIT_ONLY", handleExitOnly, sizeof(handleExitOnly)) &&
        handleExitOnly[0] == '1') {
        checkHandleConfirmedExit(self);
        std::printf("x64_debug_test process-handle exits: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    char peerExitOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_PEER_EXIT_ONLY", peerExitOnly, sizeof(peerExitOnly)) &&
        peerExitOnly[0] == '1') {
        checkTerminatingPeerSuspension(self);
        std::printf("x64_debug_test terminating peers: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    char earlyPauseOnly[2]{};
    char pebControlsOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_PEB_CONTROLS_ONLY", pebControlsOnly, sizeof(pebControlsOnly)) &&
        pebControlsOnly[0] == '1') {
        checkPebControlCompatibility(self);
        std::printf("x64_debug_test PEB controls: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    char heapInventoryOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_HEAP_INVENTORY_ONLY", heapInventoryOnly, sizeof(heapInventoryOnly)) &&
        heapInventoryOnly[0] == '1') {
        checkBoundedHeapInventory(self);
        std::printf("x64_debug_test heap inventory: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    char exitMetadataOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_EXIT_METADATA_ONLY", exitMetadataOnly, sizeof(exitMetadataOnly)) &&
        exitMetadataOnly[0] == '1') {
        checkProcessExitMetadata(self);
        std::printf("x64_debug_test process exits: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    if (GetEnvironmentVariableA("DS_X64_EARLY_PAUSE_ONLY", earlyPauseOnly, sizeof(earlyPauseOnly)) &&
        earlyPauseOnly[0] == '1') {
        checkEarlyPause(self);
        std::printf("x64_debug_test early Pause: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    char peerWaitOnly[2]{};
    char startupMutationOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_STARTUP_MUTATION_ONLY", startupMutationOnly, sizeof(startupMutationOnly)) &&
        startupMutationOnly[0] == '1') {
        checkStartupMutationEntry(self);
        std::printf("x64_debug_test startup mutation: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    if (GetEnvironmentVariableA("DS_X64_PEER_WAIT_ONLY", peerWaitOnly, sizeof(peerWaitOnly)) &&
        peerWaitOnly[0] == '1') {
        checkPeerDependentSteps(self);
        std::printf("x64_debug_test peer waits: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    char startupOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_STARTUP_ONLY", startupOnly, sizeof(startupOnly)) &&
        startupOnly[0] == '1') {
        checkOrdinaryStartupStops(self);
        std::printf("x64_debug_test ordinary startup: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    char preTlsOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_PRETLS_ONLY", preTlsOnly, sizeof(preTlsOnly)) &&
        preTlsOnly[0] == '1') {
        checkPreTlsInitialStop(self);
        std::printf("x64_debug_test pre-TLS initial stop: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    char dllOwnerOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_DLL_OWNER_ONLY",dllOwnerOnly,sizeof(dllOwnerOnly)) && dllOwnerOnly[0]=='1') {
        checkDllUnloadFixture(self);
        std::printf("x64_debug_test DLL unload ownership: %d failure(s)\n",g_fail);
        return g_fail?1:0;
    }
    char wakeOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_WAKE_ONLY",wakeOnly,sizeof(wakeOnly)) && wakeOnly[0]=='1') {
        checkInternalWakeFixture(self);
        std::printf("x64_debug_test internal wake: %d failure(s)\n",g_fail);
        return g_fail?1:0;
    }
    char actionOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_ACTION_CAPTURE_ONLY",actionOnly,sizeof(actionOnly)) && actionOnly[0]=='1') {
        checkActionCaptureFixture(self);
        std::printf("x64_debug_test action capture: %d failure(s)\n",g_fail);
        return g_fail ? 1 : 0;
    }
    char historyOnly[2]{};
    char memoryAccessOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_MEMORY_ACCESS_ONLY", memoryAccessOnly, sizeof(memoryAccessOnly)) && memoryAccessOnly[0] == '1') {
        checkMemoryAccessLiveFixture(self);
        std::printf("x64_debug_test memory access: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    char backtraceOnly[2]{};
    char exclusivePeerOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_EXCLUSIVE_PEER_ONLY", exclusivePeerOnly,
                                sizeof(exclusivePeerOnly)) && exclusivePeerOnly[0] == '1') {
        checkExclusivePeerFixture(self, true);
        checkExclusivePeerFixture(self, false);
        std::printf("x64_debug_test exclusive peer: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    if (GetEnvironmentVariableA("DS_X64_BACKTRACE_ONLY", backtraceOnly, sizeof(backtraceOnly)) &&
        backtraceOnly[0] == '1') {
        checkBacktraceLiveFixture(self);
        std::printf("x64_debug_test backtrace: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    if (GetEnvironmentVariableA("DS_X64_EXECUTION_HISTORY_ONLY", historyOnly, sizeof(historyOnly)) &&
        historyOnly[0] == '1') {
        checkExecutionHistoryFixture(self);
        std::printf("x64_debug_test execution history: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    char pauseOnly[2]{};
    if (GetEnvironmentVariableA("DS_X64_BREAKPOINT_PAUSE_ONLY", pauseOnly, sizeof(pauseOnly)) &&
        pauseOnly[0] == '1') {
        checkLiveBreakpointPauseFixture(debugger, self, false);
        checkLiveBreakpointPauseFixture(debugger, self, true);
        std::printf("x64_debug_test breakpoint pause/resume: %d failure(s)\n", g_fail);
        return g_fail ? 1 : 0;
    }
    checkDllUnloadFixture(self);
    checkLocalHttpPeerCancellation();
    checkInternalWakeFixture(self);
    checkThreadSuspendTerminationFixture(self);
    std::string error;
    checkPreTlsInitialStop(self);
    checkOrdinaryStartupStops(self);
    checkEarlyPause(self);
    checkStartupMutationEntry(self);
    checkBoundedHeapInventory(self);
    checkPebControlCompatibility(self);
    checkTerminatingPeerSuspension(self);
    checkPeerDependentSteps(self);
    checkProcessExitMetadata(self);
    checkHandleConfirmedExit(self);
    checkPauseThreadSelection(self);
    const bool launched = launchSelf(debugger, self, error);
    if (!launched) {
        std::printf("x64_debug_test: %s (launch failed: %s)\n",
                    liveTestRequired() ? "FAIL" : "SKIP", error.c_str());
        return liveTestRequired() ? 1 : 0;
    }

    const bool paused = waitPaused(debugger, 8000);
    CHECK(paused);
    if (paused) {
        const DbgSnapshot before = debugger.snapshot();
        CHECK(!before.is32);
        CHECK(before.pid != 0 && before.regs.rip != 0 && before.regs.rsp != 0);
        CHECK(before.observationRevision != 0);
        CHECK(debugger.memoryObservationMatches(before));
        CHECK(debugger.snapshot().observationRevision == before.observationRevision);
        DbgSnapshot wrongObservation = before;
        ++wrongObservation.sessionGeneration;
        CHECK(!debugger.memoryObservationMatches(wrongObservation));
        wrongObservation = before; wrongObservation.observationRevision = 0;
        CHECK(!debugger.memoryObservationMatches(wrongObservation));
        wrongObservation = before; wrongObservation.is32 = !before.is32;
        CHECK(!debugger.memoryObservationMatches(wrongObservation));
        wrongObservation = before; wrongObservation.activeTid ^= 0x80000000u;
        CHECK(!debugger.memoryObservationMatches(wrongObservation));
        wrongObservation = before; wrongObservation.state = DbgState::Running;
        CHECK(!debugger.memoryObservationMatches(wrongObservation));
        const uint64_t observationScratch = ds::test::AllocateFixtureMemory(debugger,16);
        CHECK(observationScratch != 0);
        if (observationScratch) {
            const DbgSnapshot allocated = debugger.snapshot();
            CHECK(allocated.observationRevision > before.observationRevision);
            CHECK(!debugger.memoryObservationMatches(before));
            CHECK(debugger.memoryObservationMatches(allocated));
            ds::test::FreeFixtureMemory(debugger,observationScratch);
            const DbgSnapshot released = debugger.snapshot();
            CHECK(released.observationRevision > allocated.observationRevision);
            CHECK(!debugger.memoryObservationMatches(allocated));
            CHECK(debugger.memoryObservationMatches(released));
            ds::test::FreeFixtureMemory(debugger,observationScratch); // rejected duplicate free changes nothing
            CHECK(debugger.memoryObservationMatches(released));
            CHECK(ds::test::AllocateFixtureMemory(debugger,16) != 0);
            const DbgSnapshot beforeReleaseAll = debugger.snapshot();
            ds::test::FreeAllFixtureMemory(debugger);
            CHECK(debugger.snapshot().observationRevision > beforeReleaseAll.observationRevision);
            CHECK(!debugger.memoryObservationMatches(beforeReleaseAll));
            CHECK(debugger.memoryObservationMatches(debugger.snapshot()));
        }

        // Authorization experiments consume one coherent, identity-bound
        // register observation.  Stale sessions/threads fail closed, and the
        // verified accumulator edit checks both RIP and the prior RAX value
        // before changing anything.
        PausedRegisterSnapshot pausedRegisters;
        auto staleRegisterRead = before.pauseIdentity();
        ++staleRegisterRead.target.sessionGeneration;
        const auto refusedRegisterRead = debugger.readPausedRegistersForPause(staleRegisterRead, pausedRegisters);
        CHECK(refusedRegisterRead.status == DebugCommandStatus::Rejected &&
              refusedRegisterRead.error == DebugCommandError::SessionChanged);
        CHECK(!pausedRegisters.pause.valid());
        CHECK(debugger.readPausedRegistersForPause(before.pauseIdentity(), pausedRegisters));
        CHECK(pausedRegisters.target.pid == before.pid);
        CHECK(pausedRegisters.target.sessionGeneration == before.sessionGeneration);
        CHECK(pausedRegisters.tid == before.activeTid && !pausedRegisters.is32);
        CHECK(pausedRegisters.regs.rip == before.regs.rip);
        CHECK(pausedRegisters.regs.rax == before.regs.rax);
        CHECK(pausedRegisters.eax == static_cast<uint32_t>(before.regs.rax));
        CHECK(pausedRegisters.al == static_cast<uint8_t>(before.regs.rax));

        const uint64_t forcedAccumulator = before.regs.rax ^ UINT64_C(1);
        PausedRegisterSnapshot afterAccumulatorWrite;
        const auto returnPause = before.pauseIdentity();
        CHECK(returnPause.valid() && before.registersValid);
        CHECK(pausedRegisters.pause == returnPause);
        auto wrongPause = returnPause; ++wrongPause.rip;
        CHECK(ds::test::WriteAccumulator(debugger,wrongPause,
            before.regs.rax, UINT64_MAX, forcedAccumulator, afterAccumulatorWrite).error ==
            DebugCommandError::InstructionChanged);
        wrongPause = returnPause; ++wrongPause.stopGeneration;
        CHECK(ds::test::WriteAccumulator(debugger,wrongPause,
            before.regs.rax, UINT64_MAX, forcedAccumulator, afterAccumulatorWrite).error ==
            DebugCommandError::StopChanged);
        CHECK(debugger.snapshot().regs.rax == before.regs.rax);
        CHECK(ds::test::WriteAccumulator(debugger,returnPause,
            before.regs.rax ^ UINT64_C(2), UINT64_MAX, forcedAccumulator, afterAccumulatorWrite).error ==
            DebugCommandError::AccumulatorChanged);
        CHECK(debugger.snapshot().regs.rax == before.regs.rax);
        CHECK(ds::test::WriteAccumulator(debugger,returnPause,
            before.regs.rax, UINT64_MAX, forcedAccumulator, afterAccumulatorWrite));
        CHECK(afterAccumulatorWrite.regs.rax == forcedAccumulator && afterAccumulatorWrite.pause == returnPause);
        CHECK(ds::test::WriteAccumulator(debugger,returnPause,
            forcedAccumulator, UINT64_MAX, before.regs.rax, afterAccumulatorWrite));
        CHECK(afterAccumulatorWrite.regs.rax == before.regs.rax);

        // An actually read null instruction is valid; validity never comes
        // from Paused/TID alone. Do not execute the deliberately redirected IP.
        CHECK(ds::test::WriteRegister(debugger,returnPause, "rip", 0));
        const auto zeroInstruction = debugger.snapshot();
        CHECK(zeroInstruction.registersValid && zeroInstruction.pauseIdentity().valid());
        CHECK(zeroInstruction.regs.rip == 0);
        CHECK(debugger.readPausedRegistersForPause(zeroInstruction.pauseIdentity(), pausedRegisters));
        CHECK(pausedRegisters.regs.rip == 0 && pausedRegisters.pause == zeroInstruction.pauseIdentity());
        CHECK(ds::test::WriteRegister(debugger,zeroInstruction.pauseIdentity(), "rip", before.regs.rip));

        // Register drawer drafts capture both the displayed thread and RIP.
        // Refuse stale drafts before modifying any register in the new context.
        const auto exactRegisterPause = before.pauseIdentity();
        CHECK(exactRegisterPause.valid());
        CHECK(ds::test::WriteRegister(debugger,exactRegisterPause, "rax", forcedAccumulator));
        CHECK(debugger.snapshot().regs.rax == forcedAccumulator);
        CHECK(ds::test::WriteRegister(debugger,exactRegisterPause, "rax", before.regs.rax));
        const uint64_t wrongEditorRip = before.regs.rip ^ UINT64_C(1);
        const auto beforeRefusal = debugger.snapshot();
        auto wrongEditorPause = beforeRefusal.pauseIdentity();
        wrongEditorPause.tid ^= 0x80000000u;
        CHECK(ds::test::WriteRegister(debugger,wrongEditorPause, "rax", forcedAccumulator).error ==
              DebugCommandError::ThreadChanged);
        CHECK(debugger.snapshot().regs == beforeRefusal.regs &&
              debugger.snapshot().memoryObservationRevision == beforeRefusal.memoryObservationRevision);
        wrongEditorPause = beforeRefusal.pauseIdentity();
        wrongEditorPause.rip = wrongEditorRip;
        CHECK(ds::test::WriteRegister(debugger,wrongEditorPause, "rax", forcedAccumulator).error ==
              DebugCommandError::InstructionChanged);
        CHECK(debugger.snapshot().regs == beforeRefusal.regs &&
              debugger.snapshot().memoryObservationRevision == beforeRefusal.memoryObservationRevision);
        CHECK(ds::test::WriteRegister(debugger,beforeRefusal.pauseIdentity(), "rax", forcedAccumulator));
        CHECK(debugger.snapshot().regs.rax == forcedAccumulator);
        CHECK(ds::test::WriteRegister(debugger,before.pauseIdentity(), "rax", before.regs.rax));
        CHECK(debugger.snapshot().regs == beforeRefusal.regs);

        // A text register edit allocates non-executable target memory, writes a
        // NUL-terminated C string, then installs its pointer in the exact paused
        // thread. Stale session/thread identities must fail before mutation.
        const std::vector<uint8_t> registerText{
            't','h','i','s',' ','i','s',' ','s','o','m','e',' ','t','e','x','t',0
        };
        const size_t regionsBeforeRejectedEdits = ds::test::AccessibleFixtureRegions(debugger).size();
        const uint64_t raxBeforeRejectedEdits = before.regs.rax;
        uint64_t textAddress = 123;
        std::string textError;
        auto staleTextPause=before.pauseIdentity();++staleTextPause.target.sessionGeneration;
        CHECK(!ds::test::WriteRegisterText(debugger, staleTextPause, "rax", registerText, textAddress, &textError));
        CHECK(textAddress == 0);
        CHECK(!textError.empty());
        auto wrongThreadTextPause=before.pauseIdentity();wrongThreadTextPause.tid ^= 0x80000000u;
        CHECK(!ds::test::WriteRegisterText(debugger, wrongThreadTextPause, "rax", registerText, textAddress, &textError));
        CHECK(textAddress == 0);
        CHECK(!textError.empty());
        CHECK(debugger.snapshot().regs.rax == raxBeforeRejectedEdits);
        auto wrongRipTextPause=before.pauseIdentity();wrongRipTextPause.rip=wrongEditorRip;
        CHECK(!ds::test::WriteRegisterText(debugger, wrongRipTextPause, "rax", registerText, textAddress, &textError));
        CHECK(textAddress == 0);
        CHECK(!textError.empty());
        CHECK(debugger.snapshot().regs.rax == raxBeforeRejectedEdits);
        CHECK(ds::test::AccessibleFixtureRegions(debugger).size() == regionsBeforeRejectedEdits);
        const bool textSet = ds::test::WriteRegisterText(debugger, before.pauseIdentity(), "rax", registerText, textAddress, &textError);
        CHECK(textSet);
        if (textSet) {
            CHECK(textAddress != 0);
            CHECK(debugger.snapshot().regs.rax == textAddress);
            std::vector<uint8_t> observed(registerText.size());
            CHECK(debugger.readMemory(DebugTargetIdentity{before.pid, before.sessionGeneration}, RuntimeVA{textAddress}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(observed.data()), observed.size()}) ==
                  observed.size());
            CHECK(observed == registerText);
            bool foundWritableNonExecutableRegion = false;
            for (const MemRegion& region : ds::test::AccessibleFixtureRegions(debugger)) {
                if (textAddress < region.base ||
                    textAddress - region.base >= region.size)
                    continue;
                foundWritableNonExecutableRegion =
                    region.write && !region.exec &&
                    (region.protect & 0xFFu) == PAGE_READWRITE;
                break;
            }
            CHECK(foundWritableNonExecutableRegion);
            CHECK(ds::test::WriteRegister(debugger,before.pauseIdentity(), "rax", before.regs.rax));
        }

        uint8_t instructionByte = 0;
        CHECK(debugger.readMemoryMasked(DebugTargetIdentity{before.pid, before.sessionGeneration}, RuntimeVA{before.regs.rip}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&instructionByte), 1}) == 1);

        checkPausedBreakpointMutation(debugger, before);
        checkPausedTraceMutation(debugger, before);
        CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::StepInto, debugger.snapshot().pauseIdentity()}));
        bool advanced = false;
        for (int elapsed = 0; elapsed < 4000; elapsed += 10) {
            const DbgSnapshot after = debugger.snapshot();
            if (after.state == DbgState::Paused && after.regs.rip != before.regs.rip) {
                advanced = true;
                break;
            }
            Sleep(10);
        }
        CHECK(advanced);

        debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
        CHECK(waitTerminated(debugger, 8000));
    }

    debugger.detach();
    CHECK(debugger.snapshot().state == DbgState::Detached ||
          debugger.snapshot().state == DbgState::Terminated);

    // Software breakpoint mutations are applied by the debug thread even while
    // the target is otherwise quiet. Installation/removal preserve the pristine
    // byte, and a program-authored INT3 is rejected without fabricating an orig.
    error.clear();
    CHECK(launchSelf(debugger, self, error));
    CHECK(waitPaused(debugger, 8000));
    const uint64_t generationA = debugger.snapshot().sessionGeneration;

    // Identity-bound writes must not silently broaden their authority. A
    // read-only data page is denied with the default address-table/freeze
    // policy, succeeds only when protection changes are explicitly allowed,
    // and is returned to its exact original protection after the transaction.
    const DbgSnapshot protectionOwner = debugger.snapshot();
    HANDLE protectionProcess = static_cast<HANDLE>(
        debugger.duplicateProcessHandleForSession(
            { protectionOwner.pid, protectionOwner.sessionGeneration }));
    CHECK(protectionProcess != nullptr);
    if (protectionProcess) {
        SYSTEM_INFO systemInfo{};
        GetSystemInfo(&systemInfo);
        void* protectionPage = VirtualAllocEx(
            protectionProcess, nullptr, systemInfo.dwPageSize,
            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(protectionPage != nullptr);
        if (protectionPage) {
            const uint8_t originalBytes[] = { 0x11, 0x22, 0x33, 0x44 };
            SIZE_T initializedBytes = 0;
            const bool initialized =
                WriteProcessMemory(protectionProcess, protectionPage,
                                   originalBytes, sizeof(originalBytes),
                                   &initializedBytes) != FALSE &&
                initializedBytes == sizeof(originalBytes);
            CHECK(initialized);

            DWORD writableProtection = 0;
            const bool madeReadOnly = initialized &&
                VirtualProtectEx(protectionProcess, protectionPage,
                                 systemInfo.dwPageSize, PAGE_READONLY,
                                 &writableProtection) != FALSE;
            CHECK(madeReadOnly);
            if (madeReadOnly) {
                MEMORY_BASIC_INFORMATION beforeWrite{};
                CHECK(VirtualQueryEx(protectionProcess, protectionPage,
                                     &beforeWrite, sizeof(beforeWrite)) ==
                      sizeof(beforeWrite));
                CHECK((beforeWrite.Protect & 0xFFu) == PAGE_READONLY);
                const DWORD originalProtection = beforeWrite.Protect;
                const uint64_t remotePage = static_cast<uint64_t>(
                    reinterpret_cast<uintptr_t>(protectionPage));
                const uint8_t replacementBytes[] = { 0xA1, 0xB2, 0xC3, 0xD4 };

                CHECK(!ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot(), {protectionOwner.pid, protectionOwner.sessionGeneration}), RuntimeVA{remotePage}, replacementBytes, sizeof(replacementBytes), /*allowProtectionChange=*/false)));
                uint8_t observedBytes[sizeof(originalBytes)]{};
                CHECK(debugger.readMemory(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{remotePage}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(observedBytes), sizeof(observedBytes)}) == sizeof(observedBytes));
                CHECK(std::memcmp(observedBytes, originalBytes,
                                  sizeof(originalBytes)) == 0);
                MEMORY_BASIC_INFORMATION afterDeniedWrite{};
                CHECK(VirtualQueryEx(protectionProcess, protectionPage,
                                     &afterDeniedWrite,
                                     sizeof(afterDeniedWrite)) ==
                      sizeof(afterDeniedWrite));
                CHECK(afterDeniedWrite.Protect == originalProtection);

                CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot(), {protectionOwner.pid, protectionOwner.sessionGeneration}), RuntimeVA{remotePage}, replacementBytes, sizeof(replacementBytes), /*allowProtectionChange=*/true)));
                std::memset(observedBytes, 0, sizeof(observedBytes));
                CHECK(debugger.readMemory(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{remotePage}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(observedBytes), sizeof(observedBytes)}) == sizeof(observedBytes));
                CHECK(std::memcmp(observedBytes, replacementBytes,
                                  sizeof(replacementBytes)) == 0);
                MEMORY_BASIC_INFORMATION afterAuthorizedWrite{};
                CHECK(VirtualQueryEx(protectionProcess, protectionPage,
                                     &afterAuthorizedWrite,
                                     sizeof(afterAuthorizedWrite)) ==
                      sizeof(afterAuthorizedWrite));
                CHECK(afterAuthorizedWrite.Protect == originalProtection);
            }
            CHECK(VirtualFreeEx(protectionProcess, protectionPage, 0,
                                MEM_RELEASE) != FALSE);
        }
        CloseHandle(protectionProcess);
    }

    const uint64_t scratch = ds::test::AllocateFixtureMemory(debugger, 16);
    CHECK(scratch != 0);
    if (scratch) {
        const uint8_t pristine[2] = { 0x90, 0xCC };
        CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot()), RuntimeVA{scratch}, pristine, sizeof(pristine))));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,{},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch}); })));
        debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
        CHECK(waitRunning(debugger,2000)); // installed-row presence does not complete Continue
        CHECK(waitBreakpointCount(debugger, 1, 2000));
        CHECK(waitBreakpointResult(debugger, scratch, true, nullptr, 2000));
        uint8_t raw = 0, masked = 0;
        CHECK(debugger.readMemory(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&raw), 1}) == 1 && raw == 0xCC);
        CHECK(debugger.readMemoryMasked(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&masked), 1}) == 1 && masked == 0x90);

        const uint8_t patched = 0xC3;
        CHECK(!ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot()), RuntimeVA{scratch}, &patched, 1))); // executable writes require pause
        debugger.pause();
        CHECK(waitPaused(debugger, 2000));
        const auto exactWritePause = debugger.snapshot().pauseIdentity();
        auto staleWritePause = exactWritePause; ++staleWritePause.stopGeneration;
        const auto staleWrite = ds::test::CompleteMemoryWrite(debugger,staleWritePause,RuntimeVA{scratch},&patched,1);
        if(staleWrite.error!=DebugCommandError::StopChanged)std::printf("[stale-write] id=%llu phase=%u outcome=%u effect=%u error=%s stop=%llu current=%llu\n",
            staleWrite.id,unsigned(staleWrite.phase),unsigned(staleWrite.outcome),unsigned(staleWrite.effect),DebugCommandErrorText(staleWrite.error),
            staleWritePause.stopGeneration,debugger.snapshot().stopGeneration);
        CHECK(staleWrite.terminal() && staleWrite.effect == DebugCommandEffect::Unchanged && staleWrite.error == DebugCommandError::StopChanged);
        CHECK(debugger.readMemoryMasked(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&masked), 1}) == 1 && masked == 0x90);
        const auto exactWrite = ds::test::CompleteMemoryWrite(debugger,exactWritePause,RuntimeVA{scratch},&patched,1);
        CHECK(ds::test::MemoryCommitted(exactWrite));
        CHECK(debugger.readMemory(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&raw), 1}) == 1 && raw == 0xCC);
        CHECK(debugger.readMemoryMasked(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&masked), 1}) == 1 && masked == patched);
        const DbgSnapshot pausedMutationOwner = debugger.snapshot();
        const DebugTargetIdentity pausedMutationSession{
            pausedMutationOwner.pid, pausedMutationOwner.sessionGeneration
        };
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch})}; })));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch} ,"rax == 1"); })));
        const auto orderedOwner=debugger.snapshot();
        const auto orderedId=ds::test::BreakpointIdAt(orderedOwner,RuntimeVA{scratch});
        DebugSoftwareBreakpointRequest ordered{{pausedMutationSession,orderedOwner.controlEpoch}};
        ordered.heldStop=orderedOwner.heldStopIdentity();
        ordered.edits={DebugSoftwareBreakpointCondition{orderedId,"rax == 9"},
            DebugSoftwareBreakpointEveryN{orderedId,3},DebugSoftwareBreakpointCondition{orderedId,"rax == 2"},
            DebugSoftwareBreakpointEveryN{orderedId,0}};
        const auto orderedCompletion=ds::test::AwaitSoftwareBreakpoint(debugger,debugger.submit(std::move(ordered)));
        CHECK(ds::test::BreakpointSucceeded(orderedCompletion));
        CHECK(orderedCompletion.softwareBreakpointResult&&orderedCompletion.softwareBreakpointResult->completedRows==4);
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch + 2}); })));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 2})}; })));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch + 3} ,"rax == 3"); })));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEveryN{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 3}),7}; })));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 3})}; })));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch + 3} ,"rax == 4"); })));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointCondition{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch+3}),"rax == 5"}; })));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,{},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch + 4}); })));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,{},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 4})}; })));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,{},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch + 4} ,"rax == 6"); })));
        debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
        CHECK(waitRunning(debugger, 2000));
        CHECK(waitBreakpointCount(debugger, 3, 2000));
        CHECK(ds::test::HasFixtureBreakpoint(debugger, scratch) && !ds::test::HasFixtureBreakpoint(debugger, scratch + 2));
        bool finalExisting = false, finalNew = false, finalLegacy = false;
        for (const auto& bp : debugger.snapshot().breakpoints) {
            finalExisting |= bp.address == scratch && bp.armed && bp.condition == "rax == 2";
            finalNew |= bp.address == scratch + 3 && bp.armed && bp.condition == "rax == 5" && bp.everyN == 0;
            finalLegacy |= bp.address == scratch + 4 && bp.armed && bp.condition == "rax == 6";
        }
        CHECK(finalExisting && finalNew && finalLegacy);
        // Pausing while running restores the byte without deleting the record;
        // writes while paused are not hidden by an inactive breakpoint baseline.
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch}),false}; })));
        CHECK(waitBreakpointEnabled(debugger, scratch, false));
        CHECK(ds::test::HasFixtureBreakpoint(debugger, scratch));
        CHECK(debugger.readMemory(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&raw), 1}) == 1 && raw == patched);
        debugger.pause();
        CHECK(waitPaused(debugger, 2000));
        const uint8_t nativeTrap = 0xCC;
        CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot()), RuntimeVA{scratch}, &nativeTrap, 1)));
        CHECK(debugger.readMemoryMasked(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&masked), 1}) == 1 && masked == nativeTrap);
        const auto nativeTrapEnable=ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch}),true}; });
        CHECK(nativeTrapEnable.terminal()&&nativeTrapEnable.id&&nativeTrapEnable.error==DebugCommandError::BreakpointConflict);
        CHECK(waitBreakpointResult(debugger, scratch, false, "native INT3", 2000));
        bool failedResumeRetained = false;
        for (const auto& bp : debugger.snapshot().breakpoints)
            if (bp.address == scratch) failedResumeRetained = !bp.enabled && bp.condition == "rax == 2";
        CHECK(failedResumeRetained);
        CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot()), RuntimeVA{scratch}, &patched, 1)));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch}),true}; })));
        CHECK(waitBreakpointEnabled(debugger, scratch, true));
        CHECK(debugger.readMemory(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&raw), 1}) == 1 && raw == 0xCC);
        CHECK(debugger.readMemoryMasked(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&masked), 1}) == 1 && masked == patched);
        // Add+pause retains the new row, whereas remove still deletes it.
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch + 5} ,"rax == 8"); })));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 5}),false}; })));
        CHECK(waitBreakpointEnabled(debugger, scratch + 5, false));
        CHECK(ds::test::HasFixtureBreakpoint(debugger, scratch + 5));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 5})}; })));
        CHECK(waitBreakpointCount(debugger, 3, 2000));
        debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
        CHECK(waitRunning(debugger, 2000));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,pausedMutationSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 3})}; })));
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,{},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 4})}; })));
        CHECK(waitBreakpointCount(debugger, 1, 2000));

        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,{},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch})}; })));
        CHECK(waitBreakpointCount(debugger, 0, 2000));
        CHECK(debugger.readMemory(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&raw), 1}) == 1 && raw == patched);

        const DbgSnapshot breakpointOwner = debugger.snapshot();
        const DebugTargetIdentity breakpointSession{
            breakpointOwner.pid, breakpointOwner.sessionGeneration
        };
        CHECK(ds::test::BreakpointRefused(ds::test::CompleteBreakpointEdit(debugger,{ breakpointOwner.pid, breakpointOwner.sessionGeneration + 1 },[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch + 1}); }), DebugCommandError::SessionChanged));
        const auto nativeTrapCreate=ds::test::CompleteBreakpointEdit(debugger,breakpointSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch + 1} ,"rax == 1"); });
        CHECK(nativeTrapCreate.terminal()&&nativeTrapCreate.id&&nativeTrapCreate.error==DebugCommandError::BreakpointConflict);
        CHECK(waitBreakpointResult(debugger, scratch + 1, false, "native INT3", 2000));
        CHECK(!ds::test::HasFixtureBreakpoint(debugger, scratch + 1)); // diagnostic, never byte ownership
        CHECK(debugger.snapshot().breakpoints.size() == 1);
        CHECK(debugger.snapshot().breakpoints.front().condition == "rax == 1");
        CHECK(ds::test::BreakpointRefused(ds::test::CompleteBreakpointEdit(debugger,{ breakpointOwner.pid, breakpointOwner.sessionGeneration + 1 },[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch + 1}); }), DebugCommandError::SessionChanged));
        CHECK(waitBreakpointResult(debugger, scratch + 1, false, "native INT3", 2000));
        CHECK(debugger.readMemory(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch + 1}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&raw), 1}) == 1 && raw == 0xCC);
        CHECK(debugger.readMemoryMasked(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch + 1}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&masked), 1}) == 1 && masked == 0xCC);

        // Removal retires diagnostics without restoring a fabricated displaced byte.
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,breakpointSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 1})}; })));
        CHECK(waitBreakpointCount(debugger, 0, 2000));
        CHECK(debugger.readMemory(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch + 1}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&raw), 1}) == 1 && raw == 0xCC);

        // A corrected native-INT3 site can be retried normally. The successful
        // record replaces the old failure instead of duplicating/shadowing it.
        const auto nativeTrapRetry=ds::test::CompleteBreakpointEdit(debugger,breakpointSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch + 1}); });
        CHECK(nativeTrapRetry.terminal()&&nativeTrapRetry.id&&nativeTrapRetry.error==DebugCommandError::BreakpointConflict);
        CHECK(waitBreakpointResult(debugger, scratch + 1, false, "native INT3", 2000));
        debugger.pause();
        CHECK(waitPaused(debugger, 2000));
        const uint8_t corrected = 0x90;
        CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot()), RuntimeVA{scratch + 1}, &corrected, 1)));
        const auto retryId=ds::test::BreakpointIdAt(debugger.snapshot(),RuntimeVA{scratch+1});
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,breakpointSession,[&](const ds::DbgSnapshot&) { return ds::DebugSoftwareBreakpointEnabled{retryId,true}; })));
        // Terminal success proves this exact retained row is installed now;
        // an absent row or a replacement at the same address is not success.
        const auto retriedBreakpoint = debugger.snapshot();
        const bool cleanRetry = retryId.valid() && retriedBreakpoint.breakpoints.size() == 1 &&
             retriedBreakpoint.breakpoints.front().id == retryId &&
             retriedBreakpoint.breakpoints.front().address == scratch + 1 &&
             retriedBreakpoint.breakpoints.front().armed && retriedBreakpoint.breakpoints.front().error.empty();
        if (!cleanRetry) for (const auto& entry : retriedBreakpoint.breakpoints)
            std::printf("[breakpoint-retry] address=0x%llX armed=%d error=%s\n",
                static_cast<unsigned long long>(entry.address),entry.armed,entry.error.c_str());
        CHECK(cleanRetry);
        debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
        // The breakpoint was armed before Continue admission. Its old armed
        // snapshot cannot acknowledge execution or authorize a Running edit.
        CHECK(waitRunning(debugger,2000));
        CHECK(waitBreakpointResult(debugger, scratch + 1, true, nullptr, 2000));
        CHECK(debugger.snapshot().breakpoints.size() == 1);
        CHECK(ds::test::HasFixtureBreakpoint(debugger, scratch + 1));
        CHECK(debugger.readMemory(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch + 1}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&raw), 1}) == 1 && raw == 0xCC);
        CHECK(debugger.readMemoryMasked(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch + 1}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&masked), 1}) == 1 && masked == corrected);
        CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,breakpointSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 1})}; })));
        CHECK(waitBreakpointCount(debugger, 0, 2000));
        CHECK(debugger.readMemory(DebugTargetIdentity{protectionOwner.pid, protectionOwner.sessionGeneration}, RuntimeVA{scratch + 1}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&raw), 1}) == 1 && raw == corrected);

        const auto unreadableCreate=ds::test::CompleteBreakpointEdit(debugger,breakpointSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{1}); });
        CHECK(unreadableCreate.terminal()&&unreadableCreate.id&&unreadableCreate.error==DebugCommandError::DestinationUnavailable);
        CHECK(waitBreakpointResult(debugger, 1, false, "unreadable", 2000));
        CHECK(!ds::test::HasFixtureBreakpoint(debugger, 1));
    } else {
        debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
    }

    // Detach while running used to leave Cmd::Detach queued. Reusing the same
    // Debugger must start a new epoch that remains paused at its first stop.
    debugger.detach();
    error.clear();
    CHECK(launchSelf(debugger, self, error));
    CHECK(waitPaused(debugger, 8000));
    const DbgSnapshot generationB = debugger.snapshot();
    CHECK(generationB.sessionGeneration != generationA);
    CHECK(generationB.observationRevision != 0 && debugger.memoryObservationMatches(generationB));
    CHECK(!debugger.memoryObservationMatches(protectionOwner));
    CHECK(generationB.breakpoints.empty()); // old-session installation failures are retired
    const std::vector<uint8_t> detachOwnedText{
        's','u','r','v','i','v','e','s',' ','d','e','t','a','c','h',0
    };
    uint64_t detachOwnedAddress = 0;
    std::string detachOwnedError;
    const bool detachOwnedSet = ds::test::WriteRegisterText(debugger, generationB.pauseIdentity(), "rax", detachOwnedText, detachOwnedAddress, &detachOwnedError);
    CHECK(detachOwnedSet);
    HANDLE detachOwnedProcess = static_cast<HANDLE>(
        debugger.duplicateProcessHandleForSession(
            { generationB.pid, generationB.sessionGeneration }));
    CHECK(detachOwnedProcess != nullptr);
    if (detachOwnedSet)
        CHECK(ds::test::WriteRegister(debugger,generationB.pauseIdentity(), "rax", generationB.regs.rax));
    Sleep(250);
    CHECK(debugger.snapshot().state == DbgState::Paused);
    debugger.detach();
    if (detachOwnedProcess && detachOwnedAddress) {
        std::vector<uint8_t> afterDetach(detachOwnedText.size());
        SIZE_T readAfterDetach = 0;
        CHECK(ReadProcessMemory(detachOwnedProcess,
                                reinterpret_cast<const void*>(detachOwnedAddress),
                                afterDetach.data(), afterDetach.size(),
                                &readAfterDetach) != FALSE);
        CHECK(readAfterDetach == afterDetach.size());
        CHECK(afterDetach == detachOwnedText);
    }
    if (detachOwnedProcess) CloseHandle(detachOwnedProcess);

    checkLiveBreakpointPauseFixture(debugger, self, false);
    checkLiveBreakpointPauseFixture(debugger, self, true);
    checkExclusivePeerFixture(self, true);
    checkExclusivePeerFixture(self, false);

    // Attach to an already-running, genuinely multithreaded target. Both workers
    // execute the same CALL site: Step Over and Step Out must remain owned by the
    // thread that stopped, while peer threads are held through each process-wide
    // software-breakpoint exposure/re-arm window. This session also covers HW
    // execute breakpoints and queued running-state data writes.
    PROCESS_INFORMATION fixtureProcess{};
    HANDLE fixtureReady = nullptr;
    const bool fixtureStarted = spawnAttachFixture(self, fixtureProcess, fixtureReady);
    CHECK(fixtureStarted);
    if (fixtureStarted) {
        error.clear();
        const bool attached = debugger.attach(fixtureProcess.dwProcessId, error);
        CHECK(attached);
        CHECK(attached && waitPaused(debugger, 8000));
        if (attached && debugger.snapshot().state == DbgState::Paused) {
            const DbgSnapshot initial = debugger.snapshot();
            CHECK(initial.threads.size() >= 3); // main + both hot-loop workers
            for (const ThreadInfo& thread : initial.threads) {
                if (thread.tid == initial.activeTid) continue;
                const bool selected = ds::test::SelectThreadFixture(debugger,
                    {initial.pid, initial.sessionGeneration}, thread.tid);
                CHECK(selected);
                if (selected) {
                    const DbgSnapshot switched = debugger.snapshot();
                    CHECK(switched.activeTid == thread.tid);
                    CHECK(switched.observationRevision > initial.observationRevision);
                    CHECK(!debugger.memoryObservationMatches(initial));
                    CHECK(debugger.memoryObservationMatches(switched));
                    CHECK(ds::test::SelectThreadFixture(debugger,
                        {initial.pid, initial.sessionGeneration}, initial.activeTid));
                    const DbgSnapshot restored = debugger.snapshot();
                    CHECK(restored.activeTid == initial.activeTid);
                    CHECK(restored.observationRevision > switched.observationRevision);
                    CHECK(!debugger.memoryObservationMatches(switched));
                    CHECK(debugger.memoryObservationMatches(restored));
                }
                break;
            }

            const uint8_t* localCall = directFixtureCall();
            CHECK(localCall != nullptr);
            const uint64_t callAddress = localCall ? remoteAddress(initial, localCall) : 0;
            const uint64_t callReturn = callAddress ? callAddress + 5 : 0;
            const uint64_t leafAddress = remoteAddress(initial,
                reinterpret_cast<const void*>(&fixtureLeaf));
            const uint64_t dataAddress = remoteAddress(initial,
                const_cast<const LONG*>(&g_fixtureScratch));
            const uint64_t stopAddress = remoteAddress(initial,
                const_cast<const LONG*>(&g_fixtureStop));
            CHECK(callAddress && leafAddress && dataAddress && stopAddress);

            if (callAddress && leafAddress && dataAddress && stopAddress) {
                const DebugTargetIdentity fixtureSession{ initial.pid, initial.sessionGeneration };
                DWORD workerTids[2]{};
                const auto workerIdsAddress = remoteAddress(initial,g_fixtureWorkerTids);
                const bool workerIdsKnown = workerIdsAddress && debugger.readMemory(fixtureSession, RuntimeVA{workerIdsAddress}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(workerTids), sizeof(workerTids)}) == sizeof(workerTids) &&
                    workerTids[0] && workerTids[1] && workerTids[0] != workerTids[1];
                CHECK(workerIdsKnown);
                // A success-only RunTo cannot promise arrival while another
                // worker is allowed to hit its starting user breakpoint. Own
                // the second worker's increment BEFORE arming the first CALL,
                // so no competing CALL exception has already been queued.
                FixtureOwnedThreadSuspension runToPeer(debugger,fixtureSession);
                const bool runToPeerHeld = workerIdsKnown && runToPeer.acquire(workerTids[1]);
                CHECK(runToPeerHeld);
                std::printf("[runto-peer-scope] owner=%lu peer=%lu verified increment=%u\n",
                    workerTids[0],workerTids[1],runToPeerHeld ? 1u : 0u);
                if (runToPeerHeld) {
                CHECK(ds::test::BreakpointRefused(ds::test::CompleteBreakpointEdit(debugger,{ initial.pid, initial.sessionGeneration + 1 },[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{callAddress}); }), DebugCommandError::SessionChanged));
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,fixtureSession,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{callAddress}); })));
                debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
                CHECK(waitSoftwareStop(debugger, callAddress, 1, 5000));
                const uint32_t stepOverOwner = debugger.snapshot().activeTid;
                CHECK(stepOverOwner != 0);
                CHECK(stepOverOwner == workerTids[0] && fixtureThreadFrozen(debugger,workerTids[1]));
                const DbgSnapshot runToOwner = debugger.snapshot();
                constexpr uint64_t checkedRunToToken = UINT64_C(0xA117);
                auto wrongRunToPause = runToOwner.pauseIdentity();
                ++wrongRunToPause.target.sessionGeneration;
                CHECK(debugger.submit(DebugRunToRequest{wrongRunToPause, RuntimeVA{callReturn}, checkedRunToToken}).error == DebugCommandError::SessionChanged);
                wrongRunToPause = runToOwner.pauseIdentity(); wrongRunToPause.tid ^= 0x80000000u;
                CHECK(debugger.submit(DebugRunToRequest{wrongRunToPause, RuntimeVA{callReturn}, checkedRunToToken}).error == DebugCommandError::ThreadChanged);
                CHECK(debugger.submit(DebugRunToRequest{runToOwner.pauseIdentity(), RuntimeVA{dataAddress}, checkedRunToToken}).error == DebugCommandError::DestinationUnavailable);
                CHECK(debugger.submit(DebugRunToRequest{runToOwner.pauseIdentity(), RuntimeVA{1}, checkedRunToToken}).error == DebugCommandError::DestinationUnavailable);
                const DbgSnapshot failedRunTo = debugger.snapshot();
                CHECK(failedRunTo.state == DbgState::Paused);
                CHECK(failedRunTo.regs.rip == callAddress);
                CHECK(failedRunTo.activeTid == stepOverOwner);
                CHECK(failedRunTo.pauseIdentity() == runToOwner.pauseIdentity());
                auto staleRunToPause = runToOwner.pauseIdentity(); ++staleRunToPause.stopGeneration;
                CHECK(debugger.submit(DebugRunToRequest{staleRunToPause, RuntimeVA{callReturn}, checkedRunToToken}).error == DebugCommandError::StopChanged);
                const auto runToAdmission = debugger.submit(DebugRunToRequest{failedRunTo.pauseIdentity(), RuntimeVA{callReturn}, checkedRunToToken});
                CHECK(runToAdmission);
                uint64_t queuedRunToRevision = 0;
                CheckedRunToState queuedRunToState =
                    CheckedRunToState::None;
                {
                    const DbgSnapshot queuedRunTo = debugger.snapshot();
                    queuedRunToRevision =
                        queuedRunTo.checkedRunTo.revision;
                    queuedRunToState = queuedRunTo.checkedRunTo.state;
                    CHECK(queuedRunTo.checkedRunTo.requestToken ==
                          runToAdmission.id);
                    CHECK(queuedRunTo.checkedRunTo.revision != 0);
                    CHECK(queuedRunTo.checkedRunTo.target.pid ==
                          runToOwner.pid);
                    CHECK(queuedRunTo.checkedRunTo.target.sessionGeneration ==
                          runToOwner.sessionGeneration);
                    CHECK(queuedRunTo.checkedRunTo.tid == stepOverOwner);
                    CHECK(queuedRunTo.checkedRunTo.address == callReturn);
                    CHECK(queuedRunTo.checkedRunTo.state ==
                              CheckedRunToState::Pending ||
                          queuedRunTo.checkedRunTo.state ==
                              CheckedRunToState::Armed ||
                          queuedRunTo.checkedRunTo.state ==
                              CheckedRunToState::Hit);
                }
                const bool checkedRunToArrived = waitPausedAt(debugger, callReturn, 5000, stepOverOwner);
                if (!checkedRunToArrived) {
                    const DbgSnapshot failed = debugger.snapshot();
                    std::printf("[diag] checked RunTo state=%u tid=%u expectedTid=%u rip=0x%llX expectedRip=0x%llX outcome=%u error=%s event=%s exception=0x%08X at=0x%llX\n",
                        static_cast<unsigned>(failed.state), failed.activeTid, stepOverOwner,
                        static_cast<unsigned long long>(failed.regs.rip),
                        static_cast<unsigned long long>(callReturn),
                        static_cast<unsigned>(failed.checkedRunTo.state),
                        failed.checkedRunTo.error.c_str(), failed.lastEvent.c_str(), failed.exceptionCode,
                        static_cast<unsigned long long>(failed.exceptionAddress));
                }
                CHECK(checkedRunToArrived);
                {
                    const DbgSnapshot hitRunTo = debugger.snapshot();
                    CHECK(hitRunTo.checkedRunTo.requestToken ==
                          runToAdmission.id);
                    CHECK(hitRunTo.checkedRunTo.state ==
                          CheckedRunToState::Hit);
                    CHECK(hitRunTo.checkedRunTo.revision != 0);
                    CHECK(hitRunTo.checkedRunTo.revision >=
                          queuedRunToRevision);
                    if (queuedRunToState != CheckedRunToState::Hit)
                        CHECK(hitRunTo.checkedRunTo.revision >
                              queuedRunToRevision);
                    CHECK(hitRunTo.checkedRunTo.error.empty());
                    CHECK(hitRunTo.checkedRunTo.hitPause.valid());
                    CHECK(hitRunTo.checkedRunTo.hitPause == hitRunTo.pauseIdentity());
                    const auto completion = debugger.observe(runToAdmission.id);
                    CHECK(completion.terminal() && completion.outcome == DebugCommandOutcome::Succeeded);
                    CHECK(completion.stop == hitRunTo.pauseIdentity());
                    CHECK(completion.effect == DebugCommandEffect::ExecutionResumed);
                    CHECK(std::get<DebugRunToRequest>(completion.request).correlation == checkedRunToToken);
                }

                uint8_t physical = 0, logical = 0;
                CHECK(debugger.readMemory(fixtureSession, RuntimeVA{callAddress}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&physical), 1}) == 1 &&
                      physical == 0xCC); // user bp re-armed after the owner returned
                CHECK(debugger.readMemoryMasked(fixtureSession, RuntimeVA{callAddress}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&logical), 1}) == 1 &&
                      logical == 0xE8);

                // Ordinary RunTo retains the existing supported trace-owner
                // transfer; experiment RunTo requires an exclusive destination.
                CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()}));
                CHECK(waitSoftwareStop(debugger, callAddress, 2, 5000));
                CHECK(ds::test::ObserverSucceeded(ds::test::CompleteTraceStart(debugger,fixtureSession, {callReturn})));
                bool traceArmed = false;
                for (int elapsed = 0; elapsed < 4000; elapsed += 5) {
                    if (debugger.traceCoverageSnapshot().armedSites == 1) { traceArmed = true; break; }
                    Sleep(5);
                }
                CHECK(traceArmed);
                const auto tracePause = debugger.snapshot().pauseIdentity();
                CHECK(debugger.submit(DebugRunToRequest{tracePause,RuntimeVA{callReturn}}).error == DebugCommandError::BreakpointConflict);
                const auto sharedRunTo = debugger.submit(DebugRunToRequest{tracePause,RuntimeVA{callReturn},0,
                    DebugRunToSharing::AllowSupportedOwners});
                CHECK(sharedRunTo);
                CHECK(waitPausedAt(debugger,callReturn,5000,tracePause.tid));
                const auto sharedCompletion = debugger.observe(sharedRunTo.id);
                CHECK(sharedCompletion.terminal() && sharedCompletion.outcome == DebugCommandOutcome::Succeeded);
                CHECK(sharedCompletion.stop == debugger.snapshot().pauseIdentity());
                CHECK(ds::test::ObserverSucceeded(ds::test::CompleteObserver(debugger,fixtureSession, DebugObserverOperation::TraceStop)));
                }
                // Keep the explicit peer lease through this success-only Step
                // Out check; a peer hitting the same leaf breakpoint would
                // correctly interrupt the command before its chosen return.

                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,{},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{callAddress})}; })));
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,{},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{leafAddress}); })));
                debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
                const bool leafStopped = waitSoftwareStop(debugger, leafAddress, 1, 5000);
                if (!leafStopped) {
                    DWORD exitCode = STILL_ACTIVE;
                    GetExitCodeProcess(fixtureProcess.hProcess, &exitCode);
                    const auto failed = debugger.snapshot();
                    std::printf("[diag] leaf stop state=%u rip=0x%llX leaf=0x%llX call=0x%llX return=0x%llX exit=0x%lX event=%s\n",
                        static_cast<unsigned>(failed.state), static_cast<unsigned long long>(failed.regs.rip),
                        static_cast<unsigned long long>(leafAddress), static_cast<unsigned long long>(callAddress),
                        static_cast<unsigned long long>(callReturn), static_cast<unsigned long>(exitCode),
                        failed.lastEvent.c_str());
                }
                CHECK(leafStopped);
                const uint32_t stepOutOwner = debugger.snapshot().activeTid;
                CHECK(stepOutOwner != 0);
                debugger.submit(DebugExecutionRequest{DebugExecutionCommand::StepOut, debugger.snapshot().pauseIdentity()});
                CHECK(waitPausedAt(debugger, callReturn, 5000, stepOutOwner));

                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,{},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{leafAddress})}; })));
                CHECK(runToPeer.release()); // restore both hot workers for the remaining multithread checks
                const auto hardwareStale=debugger.submit(ds::test::HardwareRequest(debugger,
                    {initial.pid,initial.sessionGeneration+1},[&](const auto& owner){return ds::test::HardwareCreate(owner,RuntimeVA{callAddress});}));
                CHECK(!hardwareStale&&hardwareStale.error==DebugCommandError::SessionChanged);
                CHECK(ds::test::HardwareSucceeded(ds::test::CompleteHardwareEdit(debugger,fixtureSession,
                    [&](const auto& owner){return ds::test::HardwareCreate(owner,RuntimeVA{callAddress});})));
                debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
                CHECK(waitPausedAt(debugger, callAddress, 5000));
                const DbgSnapshot hardwareStop = debugger.snapshot();
                CHECK(hardwareStop.lastEvent.find("hw breakpoint") != std::string::npos);
                CHECK(hardwareStop.hwBreakpoints.size() == 1);
                if (hardwareStop.hwBreakpoints.size() == 1) {
                    CHECK(hardwareStop.hwBreakpoints.front().address == callAddress);
                    CHECK(hardwareStop.hwBreakpoints.front().kind == HwKind::Execute);
                    CHECK(hardwareStop.hwBreakpoints.front().size == 1);
                }
                const auto removal=ds::test::CompleteHardwareEdit(debugger,fixtureSession,
                    [&](const auto& owner){return ds::test::HardwareRemove(owner,RuntimeVA{callAddress});});
                CHECK(ds::test::HardwareSucceeded(removal));
                // A peer may have trapped before the first event froze the
                // process. Removing the slot preserves that old cause; drain
                // only its exact retired-slot event before expecting Running.
                const size_t retained=removal.hardwareResult?removal.hardwareResult->retainedCauseThreads:0;
                CHECK(debugger.snapshot().retainedHardwareCauseThreads==retained);
                std::vector<DebugThreadIdentity> drained;
                drained.reserve(retained);
                const auto resume=debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
                CHECK(resume);
                const auto settleRemovedCauses=[&] {
                    uint64_t resumedStop=hardwareStop.stopGeneration;
                    for(unsigned elapsed=0;elapsed<8000;elapsed+=5) {
                        const auto current=debugger.snapshot();
                        if(!DebugTargetIdentityMatches({current.pid,current.sessionGeneration},fixtureSession))return false;
                        if(current.state==DbgState::Running&&!current.retainedHardwareCauseThreads)
                            return drained.size()==retained;
                        if(current.state==DbgState::Paused&&current.stopGeneration!=resumedStop) {
                            const auto& event=current.hardwareEvent;
                            if(!event||!event->complete||!event->retained||!event->retiredSlots||
                               event->userSlots||event->actionSlots||event->unknownSlots||event->unmatchedStatus||
                               !removal.hardwareResult||event->session!=removal.hardwareResult->session||
                               event->thread.tid!=current.activeTid||event->retained->thread!=event->thread||
                               event->retained->session!=event->session||
                               event->retained->stopGeneration!=hardwareStop.stopGeneration||
                               hardwareStop.hwBreakpoints.size()!=1||drained.size()>=retained)return false;
                            const auto& removed=hardwareStop.hwBreakpoints.front();
                            const auto& cause=*event->retained;
                            if((cause.rawStatus&debugger_detail::kHardwareStatusMask)!=event->retiredSlots)return false;
                            if(std::any_of(drained.begin(),drained.end(),[&](const auto& thread){return thread==event->thread;}))return false;
                            if(std::none_of(hardwareStop.threads.begin(),hardwareStop.threads.end(),[&](const auto& thread){return thread.identity(fixtureSession)==event->thread;}))return false;
                            for(size_t slot=0;slot<cause.slots.size();++slot)if(event->retiredSlots&(1u<<slot)) {
                                const auto& oldSlot=cause.slots[slot];
                                if(!oldSlot.known||oldSlot.actionOwner||oldSlot.breakpoint!=removed.id||
                                   oldSlot.configurationRevision!=removed.configurationRevision||
                                   oldSlot.specification.address!=RuntimeVA{callAddress}||
                                   oldSlot.specification.kind!=HwKind::Execute||oldSlot.specification.size!=1||
                                   oldSlot.specification.binding!=removed.binding)return false;
                            }
                            drained.push_back(event->thread);
                            resumedStop=current.stopGeneration;
                            if(!debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,current.pauseIdentity()}))return false;
                        } else if(current.state!=DbgState::Running&&current.state!=DbgState::Paused)return false;
                        Sleep(5);
                    }
                    return false;
                };
                const bool causesSettled=resume&&settleRemovedCauses();
                if(!causesSettled) {
                    const auto failed=debugger.snapshot();
                    std::printf("[hardware-cause-drain] captured=%zu drained=%zu pending=%zu state=%u event=%s\\n",
                        retained,drained.size(),failed.retainedHardwareCauseThreads,static_cast<unsigned>(failed.state),failed.lastEvent.c_str());
                }
                CHECK(causesSettled);
                std::printf("[hardware-cause-drain] captured=%zu drained=%zu\\n",retained,drained.size());
                CHECK(waitRunning(debugger, 2000));

                const LONG dataPatch = 0x2468ACE;
                CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot(), {initial.pid, initial.sessionGeneration}), RuntimeVA{dataAddress}, &dataPatch, sizeof(dataPatch))));
                LONG dataRead = 0;
                CHECK(debugger.readMemory(fixtureSession, RuntimeVA{dataAddress}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&dataRead), sizeof(dataRead)}) ==
                      sizeof(dataRead) && dataRead == dataPatch);
                CHECK(debugger.snapshot().state == DbgState::Running);

                debugger.pause();
                CHECK(waitPaused(debugger, 3000));
                const LONG stop = 1;
                CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot()), RuntimeVA{stopAddress}, &stop, sizeof(stop))));
                CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()}));
                CHECK(waitTerminated(debugger, 8000));
            }
        }
        debugger.detach();
        if (WaitForSingleObject(fixtureProcess.hProcess, 1000) == WAIT_TIMEOUT)
            TerminateProcess(fixtureProcess.hProcess, 1);
        WaitForSingleObject(fixtureProcess.hProcess, 2000);
        CloseHandle(fixtureProcess.hProcess);
        CloseHandle(fixtureReady);
    }

    // Detach may race the first trace hit while another worker has already
    // queued the same INT3. Drain those exact events before surrendering the
    // debugger, then prove both the process and its workload keep running.
    for (int attempt = 0; attempt < 3; ++attempt) {
        PROCESS_INFORMATION traceProcess{};
        HANDLE traceReady = nullptr;
        const bool traceStarted = spawnAttachFixture(self, traceProcess, traceReady);
        CHECK(traceStarted);
        if (!traceStarted) continue;
        error.clear();
        const bool attached = debugger.attach(traceProcess.dwProcessId, error);
        CHECK(attached && waitPaused(debugger, 8000));
        uint64_t stopAddress = 0;
        uint64_t hitsAddress = 0;
        if (attached && debugger.snapshot().state == DbgState::Paused) {
            const auto owner = debugger.snapshot();
            const uint8_t* localCall = directFixtureCall();
            const uint64_t call = localCall ? remoteAddress(owner, localCall) : 0;
            const uint64_t leaf = remoteAddress(owner, reinterpret_cast<const void*>(&fixtureLeaf));
            stopAddress = remoteAddress(owner, const_cast<const LONG*>(&g_fixtureStop));
            hitsAddress = remoteAddress(owner, const_cast<const LONG*>(&g_fixtureHits));
            CHECK(call && leaf && stopAddress && hitsAddress);
            if (call && leaf) {
                const DebugTargetIdentity traceSession{owner.pid, owner.sessionGeneration};
                // Start + Continue in one control epoch must arm the full plan
                // before either hot worker resumes. One-shot hits stay invisible
                // and each pristine instruction remains executable afterwards.
                for (int iteration = 0; iteration < 4; ++iteration) {
                    CHECK(ds::test::ObserverSucceeded(ds::test::CompleteTraceStart(debugger,traceSession,
                        {call, leaf, call + 5})));
                    CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()}));
                    bool traced = false;
                    for (int elapsed = 0; elapsed < 4000; elapsed += 5) {
                        const auto coverage = debugger.traceCoverageSnapshot();
                        const auto state = debugger.snapshot().state;
                        if (coverage.hitSites == 3 && coverage.armedSites == 0 &&
                            state == DbgState::Running) {
                            traced = true;
                            break;
                        }
                        if (state == DbgState::Terminated || state == DbgState::Detached) break;
                        Sleep(5);
                    }
                    if (!traced) {
                        const auto failed = debugger.snapshot();
                        const auto coverage = debugger.traceCoverageSnapshot();
                        DWORD exitCode = STILL_ACTIVE;
                        GetExitCodeProcess(traceProcess.hProcess, &exitCode);
                        std::printf("[diag] trace iteration=%d state=%u hits=%zu armed=%zu exit=0x%lX exception=0x%X at=0x%llX event=%s\n",
                            iteration, static_cast<unsigned>(failed.state), coverage.hitSites,
                            coverage.armedSites, static_cast<unsigned long>(exitCode),
                            failed.exceptionCode, static_cast<unsigned long long>(failed.exceptionAddress),
                            failed.lastEvent.c_str());
                    }
                    CHECK(traced);
                    if (!traced) break;
                    debugger.pause();
                    CHECK(waitPaused(debugger, 3000));
                    CHECK(ds::test::ObserverSucceeded(ds::test::CompleteObserver(debugger,traceSession, DebugObserverOperation::TraceStop)));
                    uint8_t actualCall = 0;
                    CHECK(debugger.readMemory(traceSession, RuntimeVA{call}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&actualCall), 1}) == 1 && actualCall == 0xE8);
                    CHECK(debugger.traceCoverageSnapshot().blockHitTotal >= 3);
                }

                CHECK(ds::test::ObserverSucceeded(ds::test::CompleteTraceStart(debugger,
                    {owner.pid, owner.sessionGeneration}, {call, leaf, call + 5})));
                CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()}));
                const ULONGLONG deadline = GetTickCount64() + 4000;
                bool sawHit = false;
                do {
                    if (debugger.traceCoverageSnapshot().hitSites) { sawHit = true; break; }
                    SwitchToThread();
                } while (GetTickCount64() < deadline);
                CHECK(sawHit);
            }
        }
        debugger.detach();
        CHECK(debugger.snapshot().lastEvent.find("queued trace") == std::string::npos);
        CHECK(WaitForSingleObject(traceProcess.hProcess, 100) == WAIT_TIMEOUT);
        LONG beforeHits = 0, afterHits = 0;
        SIZE_T read = 0;
        CHECK(hitsAddress && ReadProcessMemory(traceProcess.hProcess, (LPCVOID)hitsAddress,
            &beforeHits, sizeof(beforeHits), &read) && read == sizeof(beforeHits));
        Sleep(50);
        CHECK(hitsAddress && ReadProcessMemory(traceProcess.hProcess, (LPCVOID)hitsAddress,
            &afterHits, sizeof(afterHits), &read) && read == sizeof(afterHits));
        CHECK(afterHits > beforeHits);
        const LONG stop = 1;
        SIZE_T wrote = 0;
        CHECK(stopAddress && WriteProcessMemory(traceProcess.hProcess, (LPVOID)stopAddress,
            &stop, sizeof(stop), &wrote) && wrote == sizeof(stop));
        const bool exited = WaitForSingleObject(traceProcess.hProcess, 5000) == WAIT_OBJECT_0;
        CHECK(exited);
        DWORD exitCode = STILL_ACTIVE;
        if (!GetExitCodeProcess(traceProcess.hProcess, &exitCode) || exitCode != 0)
            std::printf("[diag] trace detach attempt=%d exit=0x%lX event=%s beforeHits=%ld afterHits=%ld\n",
                attempt, static_cast<unsigned long>(exitCode), debugger.snapshot().lastEvent.c_str(),
                static_cast<long>(beforeHits), static_cast<long>(afterHits));
        CHECK(GetExitCodeProcess(traceProcess.hProcess, &exitCode) && exitCode == 0);
        if (!exited) {
            TerminateProcess(traceProcess.hProcess, 1);
            WaitForSingleObject(traceProcess.hProcess, 2000);
        }
        CloseHandle(traceProcess.hProcess);
        CloseHandle(traceReady);
    }

    // Removing a user breakpoint parked on a shared network-probe byte while
    // stopping Server Watch in the same resume must retire both owners cleanly.
    // The original instruction should run once with no spurious transition
    // pause and no attempt to re-arm the now-retired internal probe.
    error.clear();
    NetworkFixtureRelease sharedNetworkRelease;
    CHECK(sharedNetworkRelease.event != nullptr);
    CHECK(launchSelf(debugger, self, error, "4", true, false, sharedNetworkRelease.name.c_str()));
    CHECK(waitPaused(debugger, 8000));
    if (debugger.snapshot().state == DbgState::Paused) {
        const uint64_t sharedWinHttpSend = remoteSystemExport(
            debugger.snapshot(), "winhttp.dll", "WinHttpSendRequest");
        CHECK(sharedWinHttpSend != 0);
        const auto networkOwner=debugger.snapshot();
        CHECK(ds::test::ObserverSucceeded(ds::test::AwaitObserver(debugger,debugger.submit(
            ds::test::ObserverRequest(networkOwner,{networkOwner.pid,networkOwner.sessionGeneration},DebugObserverOperation::NetworkStart)))));
        if (sharedWinHttpSend) {
            CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,{},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{sharedWinHttpSend}); })));
            CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()}));
            const bool parked = waitSoftwareStop(
                debugger, sharedWinHttpSend, 1, 8000);
            CHECK(parked);
            if (parked) {
                const auto owner = debugger.snapshot();
                const DebugTargetIdentity target{owner.pid, owner.sessionGeneration};
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{sharedWinHttpSend}),false}; })));
                CHECK(waitBreakpointEnabled(debugger, sharedWinHttpSend, false));
                CHECK(ds::test::HasFixtureBreakpoint(debugger, sharedWinHttpSend));
                CHECK(debugger.snapshot().regs.rip == sharedWinHttpSend);
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{sharedWinHttpSend}),true}; })));
                CHECK(waitBreakpointEnabled(debugger, sharedWinHttpSend, true));
                CHECK(debugger.snapshot().regs.rip == sharedWinHttpSend);
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEnabled{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{sharedWinHttpSend}),false}; })));
                CHECK(waitBreakpointEnabled(debugger, sharedWinHttpSend, false));
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,{},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{sharedWinHttpSend})}; })));
                CHECK(ds::test::ObserverSucceeded(ds::test::CompleteObserver(debugger,target,DebugObserverOperation::NetworkStop)));
                CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()}));
                CHECK(sharedNetworkRelease.signal());
                const bool completedWithoutTransitionPause =
                    waitTerminated(debugger, 15000);
                if (!completedWithoutTransitionPause) {
                    const DbgSnapshot stuck = debugger.snapshot();
                    std::printf("[diag] shared-stop state=%u event=%s rip=0x%llX\n",
                                static_cast<unsigned>(stuck.state),
                                stuck.lastEvent.c_str(),
                                static_cast<unsigned long long>(stuck.regs.rip));
                }
                CHECK(completedWithoutTransitionPause);
            }
        }
    }
    CHECK(sharedNetworkRelease.signal());
    debugger.detach();

    // Guided network observation must remain invisible to the analyst's normal
    // breakpoint list while collecting a complete local hosted-reply exchange.
    error.clear();
    NetworkFixtureRelease observedNetworkRelease;
    CHECK(observedNetworkRelease.event != nullptr);
    const auto observationLaunchStarted = GetTickCount64();
    CHECK(launchSelf(debugger, self, error, "4", true, false, observedNetworkRelease.name.c_str()));
    const bool observationPaused = waitPaused(debugger, 8000);
    if (!observationPaused) {
        const auto failed = debugger.snapshot();
        const auto lifecycle = debugger.lifecycleSnapshot();
        DWORD nativeExit = STILL_ACTIVE;
        bool exitKnown = false;
        if (HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,failed.pid)) {
            exitKnown = GetExitCodeProcess(process,&nativeExit) != FALSE;
            CloseHandle(process);
        }
        std::printf("[diag] guided-network initial pause failed elapsed=%llu state=%u pid=%u session=%llu epoch=%llu stop=%llu tid=%u valid=%u rip=0x%llX modules=%zu threads=%zu cleanup=%u lifecycleBusy=%u exitKnown=%u exit=%lu event=%s mutation=%s launch=%s\n",
            static_cast<unsigned long long>(GetTickCount64()-observationLaunchStarted),static_cast<unsigned>(failed.state),failed.pid,
            static_cast<unsigned long long>(failed.sessionGeneration),static_cast<unsigned long long>(failed.controlEpoch),
            static_cast<unsigned long long>(failed.stopGeneration),failed.activeTid,failed.registersValid ? 1u : 0u,
            static_cast<unsigned long long>(failed.regs.rip),failed.modules.size(),failed.threads.size(),failed.cleanupOnly ? 1u : 0u,
            lifecycle.busy ? 1u : 0u,exitKnown ? 1u : 0u,nativeExit,failed.lastEvent.c_str(),failed.mutationError.c_str(),error.c_str());
    }
    CHECK(observationPaused);
    char observationTemp[MAX_PATH]{};
    char observationLog[MAX_PATH]{};
    const DWORD observationTempLength = GetTempPathA(MAX_PATH, observationTemp);
    const bool observationLogReady = observationTempLength > 0 &&
        observationTempLength < MAX_PATH &&
        GetTempFileNameA(observationTemp, "dsn", 0, observationLog) != 0;
    CHECK(observationLogReady);
    const auto observationLogDroppedBefore = debugger.netCaptureLogStatus().droppedRecords;
    CHECK(observationLogDroppedBefore == 0); // no earlier fixture opened a network log
    if (observationLogReady)
        CHECK(debugger.setNetCaptureLogFile(observationLog, false, &error));
    if (debugger.snapshot().state == DbgState::Paused) {
        const auto networkOwner=debugger.snapshot();
        CHECK(ds::test::ObserverSucceeded(ds::test::AwaitObserver(debugger,debugger.submit(
            ds::test::ObserverRequest(networkOwner,{networkOwner.pid,networkOwner.sessionGeneration},DebugObserverOperation::NetworkStart)))));
        CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()}));
        NetworkObservation observation;
        for (int elapsed = 0; elapsed < 12000; elapsed += 10) {
            observation = debugger.networkObservationSnapshot();
            bool sawQuery = false, sawReply = false, sawHttpReply = false,
                 sawInetReply = false;
            uint64_t waitSession = 0, waitConnection = 0, waitRequest = 0;
            uint64_t waitInetSession = 0, waitInetConnection = 0, waitInetRequest = 0;
            bool waitSessionClosed = false, waitConnectionClosed = false,
                 waitRequestClosed = false;
            bool waitInetSessionClosed = false, waitInetConnectionClosed = false,
                 waitInetRequestClosed = false;
            for (const NetworkObservationEvent& event : observation.events) {
                const std::string payload(event.payload.begin(), event.payload.end());
                sawQuery |= event.stage == NetworkObservationStage::Send &&
                            payload.find("crackme-query") != std::string::npos;
                sawReply |= event.stage == NetworkObservationStage::Receive &&
                            payload.find("hosted-reply") != std::string::npos;
                sawHttpReply |= event.api == NetworkProbeApi::WinHttpReadData &&
                                payload.find("hosted-http-reply") != std::string::npos;
                sawInetReply |= event.api == NetworkProbeApi::InternetReadFile &&
                                payload.find("hosted-wininet-reply") != std::string::npos;
                if (event.api == NetworkProbeApi::WinHttpOpen && event.handle && !waitSession)
                    waitSession = event.handle;
                else if (event.api == NetworkProbeApi::WinHttpConnect && event.handle &&
                         event.hostname == "127.0.0.1")
                    waitConnection = event.handle;
                else if (event.api == NetworkProbeApi::WinHttpOpenRequest && event.handle &&
                         event.object == "/serial-check")
                    waitRequest = event.handle;
                else if (event.api == NetworkProbeApi::WinHttpCloseHandle &&
                         event.stage == NetworkObservationStage::HandleClosed) {
                    waitSessionClosed |= event.handle == waitSession;
                    waitConnectionClosed |= event.handle == waitConnection;
                    waitRequestClosed |= event.handle == waitRequest;
                }
                if (event.api == NetworkProbeApi::InternetOpenW && event.handle &&
                    !waitInetSession)
                    waitInetSession = event.handle;
                else if (event.api == NetworkProbeApi::InternetConnectW && event.handle &&
                         event.hostname == "127.0.0.1")
                    waitInetConnection = event.handle;
                else if (event.api == NetworkProbeApi::HttpOpenRequestW && event.handle &&
                         event.path == "/wininet-check")
                    waitInetRequest = event.handle;
                else if (event.api == NetworkProbeApi::InternetCloseHandle &&
                         event.stage == NetworkObservationStage::HandleClosed) {
                    waitInetSessionClosed |= event.handle == waitInetSession;
                    waitInetConnectionClosed |= event.handle == waitInetConnection;
                    waitInetRequestClosed |= event.handle == waitInetRequest;
                }
            }
            if (sawQuery && sawReply && sawHttpReply && waitSessionClosed &&
                waitConnectionClosed && waitRequestClosed && sawInetReply &&
                waitInetSessionClosed && waitInetConnectionClosed &&
                waitInetRequestClosed) break;
            Sleep(10);
        }
        CHECK(observation.coverage.requested);
        CHECK(observation.coverage.active);
        CHECK(!observation.coverage.wow64);
        CHECK(observation.coverage.winsock);
        CHECK(observation.coverage.nameResolution);
        CHECK(observation.coverage.handleStatesDropped == 0);
        CHECK(debugger.snapshot().breakpoints.empty());
        bool resolved = false, resolvedStructured = false, connected = false;
        bool sent = false, received = false;
        uint64_t httpSession = 0, httpConnection = 0, httpRequest = 0;
        uint64_t openSequence = 0, connectSequence = 0, requestSequence = 0;
        uint64_t sendSequence = 0, responseSequence = 0, readSequence = 0;
        bool httpSent = false, httpResponded = false, httpRead = false;
        bool failedWinHttpSendHonest = false, failedWinInetSendHonest = false;
        bool failedWinHttpWriteHonest = false, failedWinInetWriteHonest = false;
        bool failedWinHttpReadHonest = false, failedWinInetReadHonest = false;
        bool failedWinInetReadExHonest = false;
        bool failedWinHttpQueryHonest = false, failedWinInetQueryHonest = false;
        size_t exactHttpSendCount = 0;
        bool closedRequest = false, closedConnection = false, closedSession = false;
        bool validHttpCallerMapping = false;
        uint64_t inetSession = 0, inetConnection = 0, inetRequest = 0;
        uint64_t inetOpenSequence = 0, inetConnectSequence = 0,
                 inetRequestSequence = 0, inetSendSequence = 0, inetReadSequence = 0;
        bool inetSent = false, inetRead = false;
        bool inetClosedRequest = false, inetClosedConnection = false,
             inetClosedSession = false;
        for (const NetworkObservationEvent& event : observation.events) {
            const std::string payload(event.payload.begin(), event.payload.end());
            failedWinHttpSendHonest |= event.api == NetworkProbeApi::WinHttpSendRequest &&
                event.handle == 0 && event.result == 0 &&
                event.requestedBytes == sizeof("failed-winhttp-inline") - 1 &&
                event.transferred == 0 && payload == "failed-winhttp-inline";
            failedWinInetSendHonest |= event.api == NetworkProbeApi::HttpSendRequestW &&
                event.handle == 0 && event.result == 0 &&
                event.requestedBytes == sizeof("failed-wininet-inline") - 1 &&
                event.transferred == 0 && payload == "failed-wininet-inline";
            failedWinHttpWriteHonest |= event.api == NetworkProbeApi::WinHttpWriteData &&
                event.handle == 0 && event.result == 0 &&
                event.requestedBytes == sizeof("failed-winhttp-write") - 1 &&
                event.transferred == 0 && payload == "failed-winhttp-write";
            failedWinInetWriteHonest |= event.api == NetworkProbeApi::InternetWriteFile &&
                event.handle == 0 && event.result == 0 &&
                event.requestedBytes == sizeof("failed-wininet-write") - 1 &&
                event.transferred == 0 && payload == "failed-wininet-write";
            failedWinHttpReadHonest |= event.api == NetworkProbeApi::WinHttpReadData &&
                event.handle == 0 && event.result == 0 &&
                event.requestedBytes == 17 && event.transferred == 0 && payload.empty();
            failedWinInetReadHonest |= event.api == NetworkProbeApi::InternetReadFile &&
                event.handle == 0 && event.result == 0 &&
                event.requestedBytes == 19 && event.transferred == 0 && payload.empty();
            failedWinInetReadExHonest |= event.api == NetworkProbeApi::InternetReadFileExW &&
                event.handle == 0 && event.result == 0 &&
                event.requestedBytes == 23 && event.transferred == 0 && payload.empty();
            failedWinHttpQueryHonest |= event.api == NetworkProbeApi::WinHttpQueryHeaders &&
                event.handle == 0 && event.result == 0 &&
                event.requestedBytes == 29 && event.transferred == 0 && payload.empty();
            failedWinInetQueryHonest |= event.api == NetworkProbeApi::HttpQueryInfoW &&
                event.handle == 0 && event.result == 0 &&
                event.requestedBytes == 31 && event.transferred == 0 && payload.empty();
            resolved |= event.stage == NetworkObservationStage::NameResolution &&
                        event.hostname == "localhost";
            resolvedStructured |= event.stage == NetworkObservationStage::NameResolution &&
                                  event.hostname == "localhost" && !event.ip.empty();
            connected |= event.stage == NetworkObservationStage::Connect &&
                         event.direction == NetworkDirection::Outbound && !event.endpoint.empty() &&
                         event.ip == "127.0.0.1" && event.portValid && event.port != 0;
            sent |= event.stage == NetworkObservationStage::Send &&
                    event.direction == NetworkDirection::Outbound &&
                    event.ip == "127.0.0.1" && event.portValid && event.port != 0 &&
                    payload.find("crackme-query") != std::string::npos;
            received |= event.stage == NetworkObservationStage::Receive &&
                        event.direction == NetworkDirection::Inbound &&
                        event.ip == "127.0.0.1" && event.portValid && event.port != 0 &&
                        payload.find("hosted-reply") != std::string::npos;
            if (event.api == NetworkProbeApi::WinHttpOpen && event.handle && !httpSession) {
                httpSession = event.handle;
                openSequence = event.sequence;
            } else if (event.api == NetworkProbeApi::WinHttpConnect && event.handle &&
                       event.hostname == "127.0.0.1" && event.ip == "127.0.0.1" &&
                       event.portValid && event.port != 0 && !event.endpoint.empty()) {
                httpConnection = event.handle;
                connectSequence = event.sequence;
            } else if (event.api == NetworkProbeApi::WinHttpOpenRequest && event.handle &&
                       event.method == "POST" && event.object == "/serial-check" &&
                       event.path == "/serial-check" &&
                       event.hostname == "127.0.0.1") {
                httpRequest = event.handle;
                requestSequence = event.sequence;
            } else if (event.api == NetworkProbeApi::WinHttpSendRequest &&
                       event.handle == httpRequest && event.method == "POST" &&
                       event.object == "/serial-check" &&
                       event.path == "/serial-check" && event.ip == "127.0.0.1" &&
                       event.portValid && event.port != 0 &&
                       payload == "serial=crackme-query" && !event.payloadOpaque &&
                       event.requestedBytes == sizeof("serial=crackme-query") - 1 &&
                       event.transferred == 0 &&
                       !event.asyncPartial &&
                       event.detail.find("Content-Type: application/x-www-form-urlencoded") !=
                           std::string::npos) {
                httpSent = true;
                ++exactHttpSendCount;
                sendSequence = event.sequence;
                validHttpCallerMapping |= event.fileOffsetValid &&
                    event.evidenceQuality == NetworkEvidenceQuality::Observed &&
                    event.mappingEvidence.find("identity/extent not proven") !=
                        std::string::npos && !event.runtimeModule.empty();
            } else if (event.api == NetworkProbeApi::WinHttpReceiveResponse &&
                       event.handle == httpRequest && event.result != 0 &&
                       event.method == "POST" && event.object == "/serial-check") {
                httpResponded = true;
                responseSequence = event.sequence;
            } else if (event.api == NetworkProbeApi::WinHttpReadData &&
                       event.handle == httpRequest &&
                       payload.find("hosted-http-reply:accepted") != std::string::npos &&
                       event.path == "/serial-check" && event.ip == "127.0.0.1" &&
                       event.portValid && event.port != 0 &&
                       !event.payloadOpaque && !event.asyncPartial) {
                httpRead = true;
                readSequence = event.sequence;
            } else if (event.api == NetworkProbeApi::WinHttpCloseHandle &&
                       event.stage == NetworkObservationStage::HandleClosed && event.result != 0) {
                closedRequest |= event.handle == httpRequest && event.method == "POST" &&
                                 event.object == "/serial-check";
                closedConnection |= event.handle == httpConnection &&
                                    event.hostname == "127.0.0.1";
                closedSession |= event.handle == httpSession;
            }
            if (event.api == NetworkProbeApi::InternetOpenW && event.handle && !inetSession) {
                inetSession = event.handle;
                inetOpenSequence = event.sequence;
            } else if (event.api == NetworkProbeApi::InternetConnectW && event.handle &&
                       event.hostname == "127.0.0.1" && event.ip == "127.0.0.1" &&
                       event.portValid && event.port != 0) {
                inetConnection = event.handle;
                inetConnectSequence = event.sequence;
            } else if (event.api == NetworkProbeApi::HttpOpenRequestW && event.handle &&
                       event.method == "POST" && event.path == "/wininet-check" &&
                       event.ip == "127.0.0.1" && event.portValid) {
                inetRequest = event.handle;
                inetRequestSequence = event.sequence;
            } else if (event.api == NetworkProbeApi::HttpSendRequestW &&
                       event.handle == inetRequest && event.path == "/wininet-check" &&
                       payload == "serial=wininet-query" &&
                       event.requestedBytes == sizeof("serial=wininet-query") - 1 &&
                       event.transferred == 0 && !event.asyncPartial) {
                inetSent = true;
                inetSendSequence = event.sequence;
            } else if (event.api == NetworkProbeApi::InternetReadFile &&
                       event.handle == inetRequest && event.path == "/wininet-check" &&
                       payload.find("hosted-wininet-reply:accepted") != std::string::npos &&
                       !event.asyncPartial) {
                inetRead = true;
                inetReadSequence = event.sequence;
            } else if (event.api == NetworkProbeApi::InternetCloseHandle &&
                       event.stage == NetworkObservationStage::HandleClosed && event.result != 0) {
                inetClosedRequest |= event.handle == inetRequest &&
                                     event.path == "/wininet-check";
                inetClosedConnection |= event.handle == inetConnection &&
                                         event.hostname == "127.0.0.1";
                inetClosedSession |= event.handle == inetSession;
            }
        }
        CHECK(resolved);
        CHECK(resolvedStructured);
        CHECK(connected);
        CHECK(sent);
        CHECK(received);
        CHECK(observation.coverage.winHttp);
        CHECK(observation.coverage.winInet);
        CHECK(httpSession && httpConnection && httpRequest);
        CHECK(httpSession != httpConnection && httpConnection != httpRequest &&
              httpSession != httpRequest);
        if (!httpSent || !httpResponded || !httpRead || !inetSent || !inetRead) {
            const auto failed = debugger.snapshot();
            DWORD exitStatus = STILL_ACTIVE;
            bool exitKnown = false;
            HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, failed.pid);
            if (process) {
                exitKnown = GetExitCodeProcess(process, &exitStatus) != FALSE;
                CloseHandle(process);
            }
            std::printf("[diag] network exchange incomplete state=%u tid=%u exitKnown=%u exit=0x%lX event=%s mutation=%s\n",
                static_cast<unsigned>(failed.state), failed.activeTid,
                static_cast<unsigned>(exitKnown), static_cast<unsigned long>(exitStatus),
                failed.lastEvent.c_str(), failed.mutationError.c_str());
        }
        CHECK(httpSent);
        if (!failedWinHttpSendHonest || !failedWinInetSendHonest) {
            for (const NetworkObservationEvent& event : observation.events) {
                if (event.api != NetworkProbeApi::WinHttpSendRequest &&
                    event.api != NetworkProbeApi::HttpSendRequestW) continue;
                const std::string payload(event.payload.begin(), event.payload.end());
                std::printf("[diag] failed-send api=%u handle=0x%llX result=%lld requested=%llu transferred=%u payload=%s\n",
                            static_cast<unsigned>(event.api),
                            static_cast<unsigned long long>(event.handle),
                            static_cast<long long>(event.result),
                            static_cast<unsigned long long>(event.requestedBytes),
                            event.transferred, payload.c_str());
            }
        }
        CHECK(failedWinHttpSendHonest);
        CHECK(failedWinInetSendHonest);
        CHECK(failedWinHttpWriteHonest);
        CHECK(failedWinInetWriteHonest);
        CHECK(failedWinHttpReadHonest);
        CHECK(failedWinInetReadHonest);
        CHECK(failedWinInetReadExHonest);
        CHECK(failedWinHttpQueryHonest);
        CHECK(failedWinInetQueryHonest);
        CHECK(exactHttpSendCount == 1);
        CHECK(httpResponded);
        CHECK(httpRead);
        if (!(closedRequest && closedConnection && closedSession)) {
            std::printf("[diag] WinHTTP handles session=0x%llX connection=0x%llX request=0x%llX\n",
                        static_cast<unsigned long long>(httpSession),
                        static_cast<unsigned long long>(httpConnection),
                        static_cast<unsigned long long>(httpRequest));
            for (const NetworkObservationEvent& event : observation.events) {
                if (event.api < NetworkProbeApi::WinHttpOpen ||
                    event.api > NetworkProbeApi::WinHttpCloseHandle) continue;
                std::printf("[diag] api=%u stage=%u handle=0x%llX result=%lld host=%s method=%s object=%s\n",
                            static_cast<unsigned>(event.api), static_cast<unsigned>(event.stage),
                            static_cast<unsigned long long>(event.handle),
                            static_cast<long long>(event.result), event.hostname.c_str(),
                            event.method.c_str(), event.object.c_str());
            }
        }
        CHECK(closedRequest && closedConnection && closedSession);
        CHECK(openSequence < connectSequence && connectSequence < requestSequence &&
              requestSequence < sendSequence && sendSequence < responseSequence &&
              responseSequence < readSequence);
        CHECK(validHttpCallerMapping);
        CHECK(inetSession && inetConnection && inetRequest);
        CHECK(inetSession != inetConnection && inetConnection != inetRequest &&
              inetSession != inetRequest);
        CHECK(inetSent && inetRead);
        CHECK(inetClosedRequest && inetClosedConnection && inetClosedSession);
        CHECK(inetOpenSequence < inetConnectSequence &&
              inetConnectSequence < inetRequestSequence &&
              inetRequestSequence < inetSendSequence &&
              inetSendSequence < inetReadSequence);
        CHECK(observedNetworkRelease.signal());
        CHECK(waitTerminated(debugger, 12000));
        CHECK(!debugger.netTapEnabled());
        CHECK(!debugger.networkObservationSnapshot().coverage.requested);
        const auto terminatedOwner=debugger.snapshot();
        CHECK(!debugger.submit(ds::test::ObserverRequest(terminatedOwner,
            {terminatedOwner.pid,terminatedOwner.sessionGeneration},DebugObserverOperation::NetworkStart)));
        CHECK(!debugger.netTapEnabled());
        CHECK(!debugger.networkObservationSnapshot().coverage.requested);
    }
    debugger.closeNetCaptureLogFile();
    if (observationLogReady) {
        // This fixture owns the only open/close generation. Close is queued;
        // only the writer clears draining after fclose for that generation.
        // Empty queue counts alone do not prove in-flight I/O has finished.
        bool logClosed = false;
        NetCaptureLogStatus logStatus;
        for (int elapsed = 0; elapsed < 5000; elapsed += 5) {
            logStatus = debugger.netCaptureLogStatus();
            if (!logStatus.enabled && !logStatus.opening && !logStatus.draining &&
                !logStatus.queuedRecords && !logStatus.queuedBytes) { logClosed = true; break; }
            Sleep(5);
        }
        if (!logClosed || !logStatus.error.empty() || logStatus.droppedRecords != observationLogDroppedBefore)
            std::printf("[diag] network log close path=%s complete=%u enabled=%u opening=%u draining=%u queued=%zu bytes=%zu dropped=%llu previousDropped=%llu error=%s\n",
                observationLog,logClosed ? 1u : 0u,logStatus.enabled ? 1u : 0u,
                logStatus.opening ? 1u : 0u,logStatus.draining ? 1u : 0u,
                logStatus.queuedRecords,logStatus.queuedBytes,
                static_cast<unsigned long long>(logStatus.droppedRecords),
                static_cast<unsigned long long>(observationLogDroppedBefore),logStatus.error.c_str());
        CHECK(logClosed);
        CHECK(logStatus.error.empty());
        CHECK(logStatus.droppedRecords == 0);
        std::ifstream typedLog(observationLog, std::ios::binary);
        CHECK(typedLog.is_open());
        if (!typedLog.is_open()) std::printf("[diag] network log readback open failed path=%s errno=%d\n",observationLog,errno);
        const std::string typedLogText((std::istreambuf_iterator<char>(typedLog)),
                                       std::istreambuf_iterator<char>());
        CHECK(typedLogText.find(
                  "stage=request direction=outbound api=WinHttpSendRequest") !=
              std::string::npos);
        CHECK(typedLogText.find("ip=127.0.0.1") != std::string::npos);
        CHECK(typedLogText.find("path=/serial-check") != std::string::npos);
        CHECK(typedLogText.find("serial=crackme-query") != std::string::npos);
        CHECK(typedLogText.find("api=HttpSendRequestW") != std::string::npos);
        CHECK(typedLogText.find("path=/wininet-check") != std::string::npos);
        CHECK(typedLogText.find("serial=wininet-query") != std::string::npos);
        typedLog.close();
        const bool logDeleted = DeleteFileA(observationLog) != FALSE;
        if (!logDeleted) std::printf("[diag] network log deletion failed path=%s win32=%lu\n",observationLog,GetLastError());
        CHECK(logDeleted);
    }
    CHECK(observedNetworkRelease.signal());
    debugger.detach();

    // A last-chance fault must remain inspectable before the default
    // DBG_EXCEPTION_NOT_HANDLED continuation terminates the target.
    error.clear();
    CHECK(launchSelf(debugger, self, error, "2"));
    CHECK(waitPaused(debugger, 8000));
    CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()}));
    CHECK(waitSecondChance(debugger, 4000));
    const DbgSnapshot crash = debugger.snapshot();
    CHECK(crash.exceptionCode == EXCEPTION_ACCESS_VIOLATION);
    CHECK(!crash.exceptionFirstChance);
    CHECK(crash.regs.rip != 0 && !crash.frames.empty());
    debugger.detach();

    checkExecutionHistoryFixture(self);
    checkFailedDetachRecovery(self);
    checkBacktraceLiveFixture(self);
    checkActionCaptureFixture(self);

    checkMemoryAccessLiveFixture(self);

    if (g_fail) {
        std::printf("%d CHECK(s) FAILED\n", g_fail);
        return 1;
    }
    std::printf("x64_debug_test: all checks passed (launch/attach/detach + SW/HW bp + multithread step + local-loopback network observation + memory/exit cleanup)\n");
    return 0;
}
