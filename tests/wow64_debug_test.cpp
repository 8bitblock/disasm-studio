#include "fixtures/native_allocation_fixture.h"
#include "fixtures/register_command_fixture.h"
//
// wow64_debug_test.cpp
// Live end-to-end check that the debugger handles a 32-bit (WOW64) target: launch a
// 32-bit process under it, confirm it is detected as 32-bit, that EIP/ESP are 32-bit
// addresses, and that a single-step advances EIP. Cleans up the child afterwards.
//
// Build & run (x64 VS Dev Shell, from project root):
//   tests\run_core_tests.bat wow64_debug_test
//
#include "Core/Debugger.h"
#include "fixtures/observer_command_fixture.h"
#include "fixtures/software_breakpoint_fixture.h"
#include "fixtures/hardware_breakpoint_fixture.h"
#include "fixtures/memory_command_fixture.h"

#include <windows.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); ++g_fail; } } while (0)

static bool liveTestRequired() {
    char value[8]{};
    return GetEnvironmentVariableA("DS_REQUIRE_LIVE_DEBUG_TESTS", value,
                                   static_cast<DWORD>(sizeof(value))) != 0 &&
           value[0] == '1';
}

static bool waitPaused(Debugger& d, int ms) {
    for (int t = 0; t < ms; t += 10) {
        if (d.snapshot().state == DbgState::Paused) return true;
        Sleep(10);
    }
    return false;
}

static bool waitRunning(Debugger& d, int ms) {
    for (int t = 0; t < ms; t += 5) {
        if (d.snapshot().state == DbgState::Running) return true;
        Sleep(5);
    }
    return false;
}

static bool waitTerminated(Debugger& d, int ms) {
    for (int t = 0; t < ms; t += 10) {
        const DbgState state = d.snapshot().state;
        if (state == DbgState::Terminated || state == DbgState::Detached) return true;
        Sleep(10);
    }
    return false;
}

static bool waitPausedAt(Debugger& d, uint64_t address, int ms,
                         const char* eventContains = nullptr) {
    for (int t = 0; t < ms; t += 5) {
        const DbgSnapshot snapshot = d.snapshot();
        if (snapshot.state == DbgState::Paused && snapshot.regs.rip == address &&
            (!eventContains || snapshot.lastEvent.find(eventContains) != std::string::npos))
            return true;
        Sleep(5);
    }
    return false;
}

// Hardware edits are still asynchronous legacy commands. Observe the requested
// slot's removal under the exact held stop before admitting a register command;
// queue acceptance alone does not mean the event owner has consumed the edit.
static bool waitHardwareSlotAbsent(Debugger& d, DebugPauseIdentity expected,
                                   uint64_t address, int ms) {
    DbgSnapshot last;
    for (int t=0;t<ms;t+=5) {
        last=d.snapshot();
        if (!(last.pauseIdentity()==expected)) break;
        bool present=false;
        for (const auto& slot:last.hwBreakpoints) present|=slot.address==address;
        if (!present) return true;
        Sleep(5);
    }
    const auto observed=last.pauseIdentity();
    std::printf("[hw-remove-wait] address=%llX expected pid=%lu/session=%llu/control=%llu/stop=%llu/tid=%lu/rip=%llX observed pid=%lu/session=%llu/control=%llu/stop=%llu/tid=%lu/rip=%llX slots=%zu cleanup=%d mutation='%s'\n",
        address,static_cast<unsigned long>(expected.target.pid),expected.target.sessionGeneration,
        expected.controlEpoch,expected.stopGeneration,static_cast<unsigned long>(expected.tid),expected.rip,
        static_cast<unsigned long>(observed.target.pid),observed.target.sessionGeneration,
        observed.controlEpoch,observed.stopGeneration,static_cast<unsigned long>(observed.tid),observed.rip,
        last.hwBreakpoints.size(),last.cleanupOnly,last.mutationError.c_str());
    return false;
}

static bool waitSoftwareStop(Debugger& d, uint64_t address, int ms) {
    for (int t = 0; t < ms; t += 5) {
        const DbgSnapshot snapshot = d.snapshot();
        if (snapshot.state == DbgState::Paused && snapshot.regs.rip == address) {
            for (const auto& bp : snapshot.breakpoints)
                if (bp.address == address && bp.hits) return true;
        }
        Sleep(5);
    }
    return false;
}

static bool createSuspendedTarget(const std::string& path, PROCESS_INFORMATION& process) {
    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    std::string commandLine = "\"" + path + "\"";
    return CreateProcessA(path.c_str(), commandLine.data(), nullptr, nullptr, FALSE,
                          CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr,
                          &startup, &process) != FALSE;
}

// The live controller is built x64, so produce a disposable x86 debuggee with
// the same installed Visual Studio toolchain. Keeping this in the live fixture
// avoids checking a generated executable into the repository.
static bool buildX86NetworkFixture(std::string& executable, std::string& object,
                                   std::string& error, const char* fixtureSource = "network_loopback_fixture.cpp") {
    error.clear(); executable.clear(); object.clear();
    char current[MAX_PATH]{};
    char temporary[MAX_PATH]{};
    char vsRoot[MAX_PATH]{};
    if (!GetCurrentDirectoryA(MAX_PATH, current) || !GetTempPathA(MAX_PATH, temporary)) {
        error = "could not resolve working/temp directory";
        return false;
    }
    DWORD rootLength = GetEnvironmentVariableA("VSINSTALLDIR", vsRoot, MAX_PATH);
    std::string vcvars;
    if (rootLength && rootLength < MAX_PATH) {
        vcvars = std::string(vsRoot) + "VC\\Auxiliary\\Build\\vcvarsall.bat";
    } else {
        rootLength = GetEnvironmentVariableA("VCINSTALLDIR", vsRoot, MAX_PATH);
        if (rootLength && rootLength < MAX_PATH)
            vcvars = std::string(vsRoot) + "Auxiliary\\Build\\vcvarsall.bat";
    }
    if (vcvars.empty() || GetFileAttributesA(vcvars.c_str()) == INVALID_FILE_ATTRIBUTES) {
        error = "Visual Studio x86 environment script was not found";
        return false;
    }

    const std::string source = std::string(current) + "\\tests\\fixtures\\" + fixtureSource;
    if (GetFileAttributesA(source.c_str()) == INVALID_FILE_ATTRIBUTES) {
        error = "tests\\fixtures\\network_loopback_fixture.cpp was not found from the test root";
        return false;
    }
    const std::string stem = std::string(temporary) + "ds_net_x86_" +
        std::to_string(GetCurrentProcessId()) + "_" + std::to_string(GetTickCount64());
    executable = stem + ".exe";
    object = stem + ".obj";

    // cmd's /s /c contract needs the outer quote pair in addition to quotes
    // around each path. vcvarsall supplies the matching x86 INCLUDE/LIB paths.
    std::string command = "cmd.exe /d /s /c \"\"" + vcvars +
        "\" x86 >nul && cl.exe /nologo /std:c++20 /EHsc /MT /W4 \"" + source +
        "\" /Fo\"" + object + "\" /Fe\"" + executable +
        "\" /link ws2_32.lib winhttp.lib wininet.lib\"";
    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION compiler{};
    if (!CreateProcessA(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, current, &startup, &compiler)) {
        error = "could not launch the x86 compiler environment";
        return false;
    }
    CloseHandle(compiler.hThread);
    const DWORD waited = WaitForSingleObject(compiler.hProcess, 120000);
    DWORD exitCode = 1;
    (void)GetExitCodeProcess(compiler.hProcess, &exitCode);
    CloseHandle(compiler.hProcess);
    if (waited != WAIT_OBJECT_0 || exitCode != 0 ||
        GetFileAttributesA(executable.c_str()) == INVALID_FILE_ATTRIBUTES) {
        error = "x86 loopback fixture compilation failed";
        DeleteFileA(executable.c_str());
        DeleteFileA(object.c_str());
        executable.clear(); object.clear();
        return false;
    }
    return true;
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
    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,target,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{address})}; })));
    CHECK(waitForMutation(false));
    CHECK(pauseStayedOwned);
    const DbgSnapshot after = debugger.snapshot();
    CHECK(after.state == DbgState::Paused && after.pid == before.pid &&
          after.sessionGeneration == before.sessionGeneration &&
          after.activeTid == before.activeTid && after.tid == before.tid &&
          after.regs.rip == before.regs.rip && after.is32 == before.is32);
}

#include "action_capture_wow64_fixture.inc"
#define DS_WAKE_FIXTURE_WOW64
#include "wake_live_fixture.inc"

static void checkWow64InternalWake() {
    std::string executable,object,error;
    const bool built=buildX86NetworkFixture(executable,object,error,"wake_x86_fixture.cpp");
    CHECK(built);
    if(!built) { std::printf("[wake] x86 fixture build: %s\n",error.c_str()); return; }
    std::printf("[wake] retained x86 fixture: %s\n",executable.c_str());
    checkInternalWakeFixture(executable.c_str());
}

int main(int argc, char** argv) {
    std::setvbuf(stdout,nullptr,_IONBF,0);
    std::puts("wow64_debug_test: starting live WOW64 fixtures");
    char wakeOnly[2]{};
    if(GetEnvironmentVariableA("DS_WOW64_WAKE_ONLY",wakeOnly,sizeof(wakeOnly)) && wakeOnly[0]=='1') {
        checkWow64InternalWake();
        std::printf("wow64_debug_test internal wake: %d failure(s)\n",g_fail);
        return g_fail?1:0;
    }
    char actionOnly[2]{};
    if(GetEnvironmentVariableA("DS_WOW64_ACTION_CAPTURE_ONLY",actionOnly,sizeof(actionOnly)) && actionOnly[0]=='1') {
        checkWow64ActionCapture();
        std::printf("wow64_debug_test action capture: %d failure(s)\n",g_fail);
        return g_fail?1:0;
    }
    checkWow64InternalWake();
    std::string target, targetObject, targetError;
    struct FixtureFiles {
        std::string& executable;
        std::string& object;
        ~FixtureFiles() {
            if (!object.empty()) { DeleteFileA(executable.c_str()); DeleteFileA(object.c_str()); }
        }
    } targetFiles{target,targetObject};
    if (argc > 1) target = argv[1];
    else if (!buildX86NetworkFixture(target,targetObject,targetError,"native_x86_debuggee.cpp")) {
        std::printf("wow64_debug_test: FAIL (owned x86 fixture: %s)\n",targetError.c_str());
        return 1;
    }
    if (GetFileAttributesA(target.c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::printf("wow64_debug_test: %s (no 32-bit target at %s)\n",
                    liveTestRequired() ? "FAIL" : "SKIP", target.c_str());
        return liveTestRequired() ? 1 : 0;
    }

    Debugger d;
    std::string err;
    if (!d.launchAndAttach(target, err, /*breakAtEntry=*/true)) {
        std::printf("wow64_debug_test: %s (launch failed: %s)\n",
                    liveTestRequired() ? "FAIL" : "SKIP", err.c_str());
        return liveTestRequired() ? 1 : 0;
    }

    bool gotPaused = waitPaused(d, 8000);
    { DbgSnapshot s = d.snapshot();
      std::printf("[diag] paused=%d state=%d is32=%d pid=%u rip=0x%llX lastEvent=%s\n",
                  (int)gotPaused, (int)s.state, (int)s.is32, s.pid,
                  (unsigned long long)s.regs.rip, s.lastEvent.c_str()); }
    uint32_t pid = 0;
    HANDLE launchedProcess = nullptr;
    bool exitedUnderDebugger = false;
    if (gotPaused) {
        DbgSnapshot s = d.snapshot();
        launchedProcess = static_cast<HANDLE>(d.duplicateProcessHandleForSession({s.pid,s.sessionGeneration}));
        CHECK(launchedProcess && GetProcessId(launchedProcess) == s.pid && s.pid != GetCurrentProcessId());
        // Canonical thread selection uses the real WOW64 context adapter and
        // publishes a fresh exact pause without moving EIP or acquiring a count.
        const auto oldPause = s.pauseIdentity();
        const auto active = std::find_if(s.threads.begin(),s.threads.end(),
            [&](const auto& row) { return row.tid == s.activeTid; });
        CHECK(active != s.threads.end());
        if (active != s.threads.end()) {
            const DebugSessionAuthority owner{{s.pid,s.sessionGeneration},s.controlEpoch};
            auto completion = [&](DebugThreadRequest request) {
                const auto admitted = d.submit(request); CHECK(admitted);
                const auto deadline = GetTickCount64() + 5000;
                auto receipt = d.observe(admitted.id);
                while (!receipt.terminal() && GetTickCount64() < deadline) { Sleep(5); receipt = d.observe(admitted.id); }
                CHECK(receipt.terminal() && receipt.outcome == DebugCommandOutcome::Succeeded);
                return receipt;
            };
            const auto identity = active->identity(owner.target);
            const auto selected = completion({owner,identity,DebugThreadOperation::Select,s.heldStopIdentity()});
            CHECK(selected.threadResult && selected.threadResult->instruction == RuntimeVA{oldPause.rip});
            s = d.snapshot();
            CHECK(s.pauseIdentity().valid() && s.stopGeneration != oldPause.stopGeneration && s.regs.rip == oldPause.rip);
            const auto frozen = completion({owner,identity,DebugThreadOperation::Freeze});
            CHECK(frozen.threadResult && frozen.threadResult->acquiredSuspension);
            if (frozen.threadResult) {
                const auto thawed = completion({owner,identity,DebugThreadOperation::Thaw,{},frozen.threadResult->suspensionLease});
                CHECK(thawed.threadResult && !thawed.threadResult->ownsSuspension);
            }
        }
        pid = s.pid;
        const DebugTargetIdentity session{ s.pid, s.sessionGeneration };
        CHECK(s.is32);                                  // detected as a 32-bit (WOW64) target
        CHECK(s.regs.rip != 0);
        CHECK(s.regs.rip < 0x100000000ull);             // 32-bit EIP
        CHECK(s.regs.rsp != 0 && s.regs.rsp < 0x100000000ull);
        CHECK(!s.modules.empty());
        if (!s.modules.empty()) {
            const DbgModule& mainModule = s.modules.front();
            IMAGE_DOS_HEADER dos{};
            CHECK(d.readMemory(session, RuntimeVA{mainModule.base}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&dos), sizeof(dos)}) == sizeof(dos));
            CHECK(dos.e_magic == IMAGE_DOS_SIGNATURE);
            CHECK(dos.e_lfanew > 0 && static_cast<uint64_t>(dos.e_lfanew) < mainModule.size);
            if (dos.e_lfanew > 0 && static_cast<uint64_t>(dos.e_lfanew) < mainModule.size) {
                IMAGE_NT_HEADERS32 nt{};
                CHECK(d.readMemory(session, RuntimeVA{mainModule.base + dos.e_lfanew}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&nt), sizeof(nt)}) == sizeof(nt));
                CHECK(nt.Signature == IMAGE_NT_SIGNATURE);
                CHECK(nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC);
                // Entry stops are translated from image RVA to the actual loaded
                // module base, even when ASLR chose a different preferred base.
                CHECK(s.regs.rip == mainModule.base + nt.OptionalHeader.AddressOfEntryPoint);
            }
        }
        const uint64_t originalEax = s.regs.rax;

        PausedRegisterSnapshot pausedRegisters;
        CHECK(d.readPausedRegistersForPause(s.pauseIdentity(), pausedRegisters));
        CHECK(pausedRegisters.is32 && pausedRegisters.tid == s.activeTid);
        CHECK(pausedRegisters.regs.rip == s.regs.rip);
        CHECK(pausedRegisters.regs.rax == originalEax);
        CHECK(pausedRegisters.eax == static_cast<uint32_t>(originalEax));
        CHECK(pausedRegisters.al == static_cast<uint8_t>(originalEax));

        const uint64_t forcedEax = static_cast<uint32_t>(originalEax ^ 1u);
        PausedRegisterSnapshot afterAccumulatorWrite;
        const auto returnPause = s.pauseIdentity();
        CHECK(returnPause.valid() && s.registersValid && pausedRegisters.pause == returnPause);
        CHECK(ds::test::WriteAccumulator(d,returnPause, originalEax,
            UINT64_C(0xffffffff), forcedEax, afterAccumulatorWrite));
        CHECK(afterAccumulatorWrite.regs.rax == forcedEax && afterAccumulatorWrite.pause == returnPause);
        CHECK((afterAccumulatorWrite.regs.rax >> 32) == 0);
        CHECK(ds::test::WriteAccumulator(d,returnPause, forcedEax,
            UINT64_C(0xffffffff), originalEax, afterAccumulatorWrite));
        CHECK(afterAccumulatorWrite.regs.rax == originalEax);
        CHECK(ds::test::WriteAccumulator(d,returnPause, originalEax,
            UINT64_C(0xffffffff), UINT64_C(0x100000000), afterAccumulatorWrite).error ==
            DebugCommandError::ValueOutOfRange);

        const auto beforeWidthRefusal = d.snapshot();
        CHECK(ds::test::WriteRegister(d,beforeWidthRefusal.pauseIdentity(), "rax",
            static_cast<uint64_t>(UINT32_MAX) + 1).error == DebugCommandError::ValueOutOfRange);
        CHECK(d.snapshot().regs == beforeWidthRefusal.regs &&
              d.snapshot().memoryObservationRevision == beforeWidthRefusal.memoryObservationRevision);
        CHECK(ds::test::WriteRegister(d,beforeWidthRefusal.pauseIdentity(), "r8", 1).error ==
              DebugCommandError::ValueOutOfRange); // no x64-only GPRs in WOW64
        CHECK(d.snapshot().regs == beforeWidthRefusal.regs &&
              d.snapshot().memoryObservationRevision == beforeWidthRefusal.memoryObservationRevision);

        const uint64_t wrongEditorRip = s.regs.rip ^ UINT64_C(1);
        const auto exactRegisterPause = s.pauseIdentity();
        CHECK(exactRegisterPause.valid());
        CHECK(ds::test::WriteRegister(d,exactRegisterPause, "rax", forcedEax));
        CHECK(d.snapshot().regs.rax == forcedEax);
        CHECK(ds::test::WriteRegister(d,exactRegisterPause, "rax", originalEax));
        CHECK(ds::test::WriteRegister(d,exactRegisterPause, "rax", UINT64_C(0x100000000)).error == DebugCommandError::ValueOutOfRange);
        const auto beforeEditorRefusal = d.snapshot();
        auto wrongEditorPause = beforeEditorRefusal.pauseIdentity();
        wrongEditorPause.tid ^= 0x80000000u;
        CHECK(ds::test::WriteRegister(d,wrongEditorPause, "rax", forcedEax).error == DebugCommandError::ThreadChanged);
        CHECK(d.snapshot().regs == beforeEditorRefusal.regs &&
              d.snapshot().memoryObservationRevision == beforeEditorRefusal.memoryObservationRevision);
        wrongEditorPause = beforeEditorRefusal.pauseIdentity();
        wrongEditorPause.rip = wrongEditorRip;
        CHECK(ds::test::WriteRegister(d,wrongEditorPause, "rax", forcedEax).error == DebugCommandError::InstructionChanged);
        CHECK(d.snapshot().regs == beforeEditorRefusal.regs &&
              d.snapshot().memoryObservationRevision == beforeEditorRefusal.memoryObservationRevision);
        CHECK(ds::test::WriteRegister(d,beforeEditorRefusal.pauseIdentity(), "rax", forcedEax));
        CHECK(d.snapshot().regs.rax == forcedEax);
        CHECK(ds::test::WriteRegister(d,d.snapshot().pauseIdentity(), "rax", originalEax));
        CHECK(d.snapshot().regs == beforeEditorRefusal.regs);

        const std::vector<uint8_t> registerText{
            't','h','i','s',' ','i','s',' ','s','o','m','e',' ','t','e','x','t',0
        };
        uint64_t textAddress = 0;
        std::string textError;
        const size_t regionsBeforeRejectedEdit = ds::test::AccessibleFixtureRegions(d).size();
        auto wrongTextPause=s.pauseIdentity();wrongTextPause.rip=wrongEditorRip;
        CHECK(!ds::test::WriteRegisterText(d, wrongTextPause, "rax", registerText, textAddress, &textError));
        CHECK(textAddress == 0);
        CHECK(!textError.empty());
        CHECK(d.snapshot().regs.rax == originalEax);
        CHECK(ds::test::AccessibleFixtureRegions(d).size() == regionsBeforeRejectedEdit);
        const bool textSet = ds::test::WriteRegisterText(d, s.pauseIdentity(), "rax", registerText, textAddress, &textError);
        CHECK(textSet);
        if (textSet) {
            CHECK(textAddress != 0 && textAddress <= UINT32_MAX);
            const DbgSnapshot edited = d.snapshot();
            CHECK(edited.regs.rax == textAddress);
            CHECK((edited.regs.rax >> 32) == 0);         // real EAX, not a stale host high half
            std::vector<uint8_t> observed(registerText.size());
            CHECK(d.readMemory(session, RuntimeVA{textAddress}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(observed.data()), observed.size()}) ==
                  observed.size());
            CHECK(observed == registerText);
            bool foundWritableNonExecutableRegion = false;
            for (const MemRegion& region : ds::test::AccessibleFixtureRegions(d)) {
                if (textAddress < region.base ||
                    textAddress - region.base >= region.size)
                    continue;
                foundWritableNonExecutableRegion =
                    region.write && !region.exec &&
                    (region.protect & 0xFFu) == PAGE_READWRITE;
                break;
            }
            CHECK(foundWritableNonExecutableRegion);
            CHECK(ds::test::WriteRegister(d,s.pauseIdentity(), "rax", s.regs.rax));
        }

        checkPausedBreakpointMutation(d, s);
        uint64_t rip0 = s.regs.rip;
        CHECK(d.submit(DebugExecutionRequest{DebugExecutionCommand::StepInto, d.snapshot().pauseIdentity()}));
        bool advanced = false;
        for (int t = 0; t < 4000; t += 20) {
            DbgSnapshot s2 = d.snapshot();
            if (s2.state == DbgState::Paused && s2.regs.rip != rip0) {
                CHECK(s2.is32);
                CHECK(s2.regs.rip < 0x100000000ull);    // still a 32-bit EIP after stepping
                advanced = true;
                break;
            }
            Sleep(20);
        }
        CHECK(advanced);                                // single-step moved EIP

        // Exercise the production SW/HW breakpoint and Step Over/Out paths with
        // a tiny deterministic x86 function graph in debugger-owned memory:
        //   call leaf; nop; loop     leaf: mov eax,imm; ret
        if (advanced && d.snapshot().state == DbgState::Paused) {
            const uint64_t scratch = ds::test::AllocateFixtureMemory(d, 64);
            CHECK(scratch != 0 && scratch < 0x100000000ull);
            if (scratch) {
                uint8_t code[64];
                std::memset(code, 0x90, sizeof(code));
                code[0] = 0xE8;
                const int32_t leafRelative = 16 - 5;
                std::memcpy(code + 1, &leafRelative, sizeof(leafRelative));
                code[5] = 0x90;
                code[6] = 0xEB; code[7] = 0xFE;
                code[16] = 0xB8;
                const uint32_t resultValue = 0x12345678;
                std::memcpy(code + 17, &resultValue, sizeof(resultValue));
                code[21] = 0xC3;
                code[32] = 0x90;
                code[33] = 0xEB; code[34] = 0xFE;
                code[48] = 0xCC; // native trap: failure diagnostic must never own or mask this byte
                CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(d, ds::test::MemoryAuthority(d.snapshot()), RuntimeVA{scratch}, code, sizeof(code))));

                Registers jump = d.snapshot().regs;
                jump.rip = scratch;
                CHECK(ds::test::WriteRegister(d,d.snapshot().pauseIdentity(), "rip", jump.rip));
                CHECK(d.snapshot().regs == jump);
                CHECK(ds::test::BreakpointRefused(ds::test::CompleteBreakpointEdit(d,{ session.pid, session.sessionGeneration + 1 },[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch}); }), DebugCommandError::SessionChanged));
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(d,session,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch}); })));
                const auto nativeTrapCreate=ds::test::CompleteBreakpointEdit(d,session,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch + 48}); });
                CHECK(nativeTrapCreate.terminal()&&nativeTrapCreate.id&&nativeTrapCreate.error==DebugCommandError::BreakpointConflict);
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(d,session,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointEveryN{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 48}),3}; })));
                const auto unreadableCreate=ds::test::CompleteBreakpointEdit(d,session,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{1}); });
                CHECK(unreadableCreate.terminal()&&unreadableCreate.id&&unreadableCreate.error==DebugCommandError::DestinationUnavailable);
                CHECK(d.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, d.snapshot().pauseIdentity()}));
                CHECK(waitSoftwareStop(d, scratch, 4000));
                const DbgSnapshot initialStop = d.snapshot();
                bool nativeFailure = false, unreadableFailure = false;
                for (const auto& bp : initialStop.breakpoints) {
                    nativeFailure |= bp.address == scratch + 48 && !bp.armed &&
                                     bp.error.find("native INT3") != std::string::npos && bp.everyN == 3;
                    unreadableFailure |= bp.address == 1 && !bp.armed &&
                                         bp.error.find("unreadable") != std::string::npos;
                }
                CHECK(nativeFailure && unreadableFailure);
                CHECK(!ds::test::HasFixtureBreakpoint(d, scratch + 48) && !ds::test::HasFixtureBreakpoint(d, 1));
                uint8_t untouchedTrap = 0;
                CHECK(d.readMemoryMasked(session, RuntimeVA{scratch + 48}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&untouchedTrap), 1}) == 1 &&
                      untouchedTrap == 0xCC);
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(d,session,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 48})}; })));
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(d,session,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{1})}; })));
                const uint32_t stepOwner = d.snapshot().activeTid;
                d.submit(DebugExecutionRequest{DebugExecutionCommand::StepOver, d.snapshot().pauseIdentity()});
                CHECK(waitPausedAt(d, scratch + 5, 4000));
                const DbgSnapshot afterOver = d.snapshot();
                CHECK(afterOver.activeTid == stepOwner);
                CHECK(static_cast<uint32_t>(afterOver.regs.rax) == resultValue);
                CHECK(afterOver.breakpoints.size() == 1);
                if (afterOver.breakpoints.size() == 1) {
                    CHECK(afterOver.breakpoints.front().address == scratch);
                    CHECK(afterOver.breakpoints.front().armed);
                    CHECK(afterOver.breakpoints.front().error.empty());
                }
                uint8_t physical = 0, logical = 0;
                CHECK(d.readMemory(session, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&physical), 1}) == 1 && physical == 0xCC);
                CHECK(d.readMemoryMasked(session, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&logical), 1}) == 1 && logical == 0xE8);

                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(d,{},[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch})}; })));
                Registers leaf = d.snapshot().regs;
                leaf.rip = scratch + 16;
                CHECK(ds::test::WriteRegister(d,d.snapshot().pauseIdentity(), "rip", leaf.rip));
                CHECK(d.snapshot().regs == leaf);
                d.submit(DebugExecutionRequest{DebugExecutionCommand::StepOut, d.snapshot().pauseIdentity()});
                bool steppedOut = false;
                for (int t = 0; t < 4000; t += 5) {
                    const DbgSnapshot out = d.snapshot();
                    if (out.state == DbgState::Paused && out.regs.rip != scratch + 16 &&
                        out.lastEvent.find("step out") != std::string::npos) {
                        steppedOut = true;
                        break;
                    }
                    Sleep(5);
                }
                CHECK(steppedOut);

                Registers hardware = d.snapshot().regs;
                hardware.rip = scratch + 32;
                CHECK(ds::test::WriteRegister(d,d.snapshot().pauseIdentity(), "rip", hardware.rip));
                CHECK(d.snapshot().regs == hardware);
                const auto hardwareStale=d.submit(ds::test::HardwareRequest(d,
                    {session.pid,session.sessionGeneration+1},[&](const auto& owner){return ds::test::HardwareCreate(owner,RuntimeVA{scratch+32});}));
                CHECK(!hardwareStale&&hardwareStale.error==DebugCommandError::SessionChanged);
                CHECK(ds::test::HardwareSucceeded(ds::test::CompleteHardwareEdit(d,session,
                    [&](const auto& owner){return ds::test::HardwareCreate(owner,RuntimeVA{scratch+32});})));
                CHECK(d.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, d.snapshot().pauseIdentity()}));
                CHECK(waitPausedAt(d, scratch + 32, 4000, "hw breakpoint"));
                CHECK(d.snapshot().hwBreakpoints.size() == 1);
                if (d.snapshot().hwBreakpoints.size() == 1) {
                    const HwBreakpointInfo installed = d.snapshot().hwBreakpoints.front();
                    CHECK(installed.address == scratch + 32);
                    CHECK(installed.kind == HwKind::Execute && installed.size == 1);
                }
                const auto hardwareRemovalPause=d.snapshot().pauseIdentity();
                CHECK(ds::test::HardwareSucceeded(ds::test::CompleteHardwareEdit(d,session,
                    [&](const auto& owner){return ds::test::HardwareRemove(owner,RuntimeVA{scratch+32});})));
                CHECK(waitHardwareSlotAbsent(d,hardwareRemovalPause,scratch+32,4000));

                // Record the actual WOW64 CALL/RET path, including the callee,
                // and stop at the user's return-site breakpoint. The retained
                // contexts must use 32-bit EIP/ESP and preserve execution order.
                Registers historyStart = d.snapshot().regs;
                historyStart.rip = scratch;
                historyStart.rax = 0;
                const auto historyPauseBefore=d.snapshot().pauseIdentity();
                DebugCommandObservation historyRipReceipt;
                const auto historyRipResult=ds::test::CompleteRegister(d,
                    ds::test::RegisterRequest(d,historyPauseBefore,"rip",historyStart.rip),&historyRipReceipt);
                CHECK(historyRipResult);
                const auto historyRaxResult=ds::test::WriteRegister(d,d.snapshot().pauseIdentity(), "rax", historyStart.rax);
                CHECK(historyRaxResult);
                const auto historyAfter=d.snapshot();
                std::printf("[hw-remove-register] rip status=%d error=%d(%s) receipt=%llu phase=%d outcome=%d effect=%d rax status=%d error=%d before pid=%lu/session=%llu/control=%llu/stop=%llu/tid=%lu/rip=%llX after pid=%lu/session=%llu/control=%llu/stop=%llu/tid=%lu/rip=%llX hw=%zu cleanup=%d mutation='%s'\n",
                    static_cast<int>(historyRipResult.status),static_cast<int>(historyRipResult.error),DebugCommandErrorText(historyRipResult.error),
                    static_cast<unsigned long long>(historyRipReceipt.id),static_cast<int>(historyRipReceipt.phase),static_cast<int>(historyRipReceipt.outcome),static_cast<int>(historyRipReceipt.effect),
                    static_cast<int>(historyRaxResult.status),static_cast<int>(historyRaxResult.error),
                    static_cast<unsigned long>(historyPauseBefore.target.pid),historyPauseBefore.target.sessionGeneration,historyPauseBefore.controlEpoch,historyPauseBefore.stopGeneration,static_cast<unsigned long>(historyPauseBefore.tid),historyPauseBefore.rip,
                    static_cast<unsigned long>(historyAfter.pid),historyAfter.sessionGeneration,historyAfter.controlEpoch,historyAfter.stopGeneration,static_cast<unsigned long>(historyAfter.activeTid),historyAfter.regs.rip,
                    historyAfter.hwBreakpoints.size(),historyAfter.cleanupOnly,historyAfter.mutationError.c_str());
                CHECK(d.snapshot().regs == historyStart);
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(d,session,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch}); })));
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(d,session,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{scratch + 5}); })));
                CHECK(([&] { auto captured = d.snapshot().pauseIdentity(); captured.target = session; return d.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, captured}); }()));
                const bool historyAtStart = waitSoftwareStop(d, scratch, 4000);
                CHECK(historyAtStart);
                if (historyAtStart) {
                    const uint32_t historyTid = d.snapshot().activeTid;
                    ExecutionHistorySnapshot history;
                    d.executionHistorySnapshotIfChanged(history);
                    const uint64_t previousGeneration = history.generation;
                    CHECK(d.submit(DebugRecordingRequest{d.snapshot().pauseIdentity()}));
                    bool recorded = false;
                    for (int elapsed = 0; elapsed < 5000; elapsed += 5) {
                        d.executionHistorySnapshotIfChanged(history);
                        if (history.generation != previousGeneration && !history.recording &&
                            d.snapshot().state == DbgState::Paused) {
                            recorded = true;
                            break;
                        }
                        Sleep(5);
                    }
                    if (!recorded || history.entries.size() != 4)
                        std::printf("[diag] WOW64 history count=%zu status=%s event=%s\n",
                            history.entries.size(), history.status.c_str(), d.snapshot().lastEvent.c_str());
                    CHECK(recorded && history.entries.size() == 4);
                    CHECK(history.is32 && history.tid == historyTid);
                    CHECK(DebugTargetIdentityMatches(history.target, session));
                    static constexpr uint64_t expectedOffsets[] = {0, 16, 21, 5};
                    for (size_t i = 0; i < history.entries.size(); ++i) {
                        const auto& entry = history.entries[i];
                        if (i < 4) CHECK(entry.regs.rip == scratch + expectedOffsets[i]);
                        CHECK(entry.regs.rip < 0x100000000ull && entry.regs.rsp < 0x100000000ull);
                        CHECK(entry.byteCount > 0 && entry.byteCount <= entry.bytes.size());
                        if (entry.regs.rip >= scratch && entry.regs.rip < scratch + sizeof(code))
                            CHECK(entry.bytes[0] == code[entry.regs.rip - scratch]);
                        if (i) CHECK(entry.sequence == history.entries[i - 1].sequence + 1);
                    }
                    if (history.entries.size() == 4) {
                        CHECK(history.entries[1].regs.rsp + 4 == history.entries.front().regs.rsp);
                        CHECK(history.entries.back().regs.rsp == history.entries.front().regs.rsp);
                        CHECK(history.entries.front().regs.rax == 0);
                        CHECK(history.entries.back().regs.rax == resultValue);
                        CHECK(history.entries.front().byteCount >= 6 && history.entries.front().bytes[5] == 0x90);
                    }
                    CHECK(d.snapshot().activeTid == historyTid && d.snapshot().regs.rip == scratch + 5);
                    CHECK(d.snapshot().regs.rax == resultValue);
                    const auto returns = d.snapshot().returns;
                    CHECK(!returns.empty());
                    if (!returns.empty() && history.entries.size() == 4) {
                        CHECK(returns.back().tid == historyTid);
                        CHECK(returns.back().source == history.entries[2].regs.rip);
                        CHECK(returns.back().destination == scratch + 5);
                        CHECK(returns.back().stackAfter == returns.back().stackBefore + 4);
                        CHECK(returns.back().callSequence != 0);
                        CHECK(returns.back().callSource == scratch && returns.back().callee == scratch + 16);
                        CHECK(returns.back().continuation == scratch + 5);
                        CHECK(returns.back().parentCallSequence == 0 && returns.back().callDepth == 0);
                        const auto calls = d.snapshot().calls;
                        CHECK(!calls.empty());
                        if (!calls.empty()) {
                            const auto& call = calls.back();
                            CHECK(call.sequence == returns.back().callSequence);
                            CHECK(call.state == CallObservation::State::Returned);
                            CHECK(call.source == scratch && call.callee == scratch + 16 && call.continuation == scratch + 5);
                            CHECK(call.returnSlot == history.entries[1].regs.rsp && call.returnWidth == 4);
                            CHECK(call.parentSequence == 0 && call.depth == 0 && call.tid == historyTid);
                            CHECK(call.retSource == scratch + 21 && call.destination == scratch + 5);
                            CHECK(call.returnSequence == returns.back().sequence);
                        }
                    }
                    CHECK(!d.executionHistorySnapshotIfChanged(history));
                    CHECK(d.snapshot().regs.rip == scratch + 5);
                }
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(d,session,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch})}; })));
                CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(d,session,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{scratch + 5})}; })));

                // The Peggle-style indexed field write is a 32-bit effective
                // address. Observe one exact step, then an unstepped candidate;
                // the post-access EIP must never become the reported writer.
                const uint8_t accessCode[] = {
                    0x01,0x8C,0x86,0x7C,0x01,0,0,
                    0x01,0x8C,0x86,0x7C,0x01,0,0, 0xEB,0xFE};
                CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(d,
                    ds::test::MemoryAuthority(d.snapshot(),session),
                    RuntimeVA{scratch + 32},accessCode,sizeof(accessCode))));
                uint32_t initialValue = 5;
                CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(d,
                    ds::test::MemoryAuthority(d.snapshot(),session),
                    RuntimeVA{scratch + 60},&initialValue,4)));
                const auto setAccessRegister = [&](const char* name, uint64_t value) {
                    const auto before = d.snapshot();
                    DebugCommandObservation receipt;
                    const auto result = ds::test::CompleteRegister(d,
                        ds::test::RegisterRequest(d,before.pauseIdentity(),name,value),&receipt);
                    const auto after = d.snapshot();
                    if (!result) std::printf("[access-register] %s status=%d error=%s receipt=%llu state=%d pid=%lu/self=%lu stop=%llu rip=%llX registers=%d event='%s'\n",
                            name,int(result.status),DebugCommandErrorText(result.error),receipt.id,int(after.state),
                            static_cast<unsigned long>(after.pid),static_cast<unsigned long>(GetCurrentProcessId()),
                            after.stopGeneration,after.regs.rip,int(after.registersValid),after.lastEvent.c_str());
                    return result;
                };
                CHECK(setAccessRegister("rsi",scratch + 60 - 0x17c));
                CHECK(setAccessRegister("rax",0));
                CHECK(setAccessRegister("rcx",2));
                CHECK(setAccessRegister("rip",scratch + 32));
                CHECK(!d.startMemoryAccessCaptureForSession(session, scratch + 56, 8, false));
                CHECK(d.startMemoryAccessCaptureForSession(session, scratch + 60, 4, false));
                auto waitAccess = [&](MemoryAccessCaptureState state, uint64_t hits) {
                    for (int elapsed = 0; elapsed < 5000; elapsed += 5) {
                        const auto capture = d.memoryAccessCaptureSnapshot();
                        if (capture.state == state && capture.totalHits >= hits && d.snapshot().state == DbgState::Paused) return true;
                        Sleep(5);
                    }
                    return false;
                };
                CHECK(waitAccess(MemoryAccessCaptureState::Armed, 0));
                CHECK(d.submit(DebugExecutionRequest{DebugExecutionCommand::StepInto,d.snapshot().pauseIdentity()}));
                CHECK(waitAccess(MemoryAccessCaptureState::Armed, 1));
                auto access = d.memoryAccessCaptureSnapshot();
                if (!access.records.empty()) {
                    const auto& hit = access.records.back();
                    CHECK(hit.evidence == MemoryAccessInstructionEvidence::ObservedStep);
                    CHECK(hit.stopRip == scratch + 39 && hit.instructions[0].address == scratch + 32);
                    CHECK(hit.previous.complete(4) && hit.previous.bytes[0] == 5 && hit.current.bytes[0] == 7);
                } else CHECK(false);
                CHECK(d.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,d.snapshot().pauseIdentity()}));
                CHECK(waitAccess(MemoryAccessCaptureState::Armed, 2));
                access = d.memoryAccessCaptureSnapshot();
                if (!access.records.empty()) {
                    const auto& hit = access.records.back();
                    CHECK(hit.evidence == MemoryAccessInstructionEvidence::BackwardCandidate);
                    CHECK(hit.stopRip == scratch + 46 && hit.current.complete(4) && hit.current.bytes[0] == 9);
                    bool found = false;
                    for (const auto& candidate : hit.instructions) found |= candidate.address == scratch + 39 && candidate.length == 7;
                    CHECK(found);
                } else CHECK(false);
                CHECK(d.stopMemoryAccessCaptureForSession(session, access.token));
                CHECK(waitAccess(MemoryAccessCaptureState::Stopped, 2));

                const DbgSnapshot owner = d.snapshot();
                HANDLE process = static_cast<HANDLE>(d.duplicateProcessHandleForSession(
                    { owner.pid, owner.sessionGeneration }));
                CHECK(process != nullptr);
                if (process) {
                    CHECK(TerminateProcess(process, 0) != FALSE);
                    CloseHandle(process);
                    CHECK(d.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, d.snapshot().pauseIdentity()}));
                    exitedUnderDebugger = waitTerminated(d, 5000);
                    CHECK(exitedUnderDebugger);
                }
            }
        }
    } else {
        CHECK(false && "never paused at entry");
        pid = d.snapshot().pid;
    }

    d.detach();
    if (launchedProcess) { // retain the exact child kernel object across detach
        if (!exitedUnderDebugger) TerminateProcess(launchedProcess,0);
        CloseHandle(launchedProcess);
    }

    // Attach-by-PID uses a separately created suspended WOW64 process. Continue
    // releases the debugger's initial break while the external main-thread
    // suspend count keeps the fixture deterministic; running detach must not
    // terminate it or leak a stale Detach command into the next session.
    PROCESS_INFORMATION attachTarget{};
    const bool targetCreated = createSuspendedTarget(target, attachTarget);
    CHECK(targetCreated);
    if (targetCreated) {
        err.clear();
        const bool attached = d.attach(attachTarget.dwProcessId, err);
        CHECK(attached);
        CHECK(attached && waitPaused(d, 8000));
        if (attached && d.snapshot().state == DbgState::Paused) {
            CHECK(d.snapshot().is32);
            CHECK(d.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, d.snapshot().pauseIdentity()}));
            CHECK(waitRunning(d, 2000));
            d.detach();
            DWORD exitCode = 0;
            CHECK(GetExitCodeProcess(attachTarget.hProcess, &exitCode) &&
                  exitCode == STILL_ACTIVE);
        } else {
            d.detach();
        }
        ResumeThread(attachTarget.hThread);
        TerminateProcess(attachTarget.hProcess, 0);
        WaitForSingleObject(attachTarget.hProcess, 2000);
        CloseHandle(attachTarget.hThread);
        CloseHandle(attachTarget.hProcess);
    }

    // Exercise the exact WOW64 stack ABI used by internal network entry/return
    // probes against a deterministic local hosted-reply exchange.
    std::string networkTarget, networkObject, fixtureError;
    const bool fixtureBuilt = buildX86NetworkFixture(networkTarget, networkObject, fixtureError);
    if (!fixtureBuilt)
        std::printf("[diag] WOW64 network fixture: %s\n", fixtureError.c_str());
    CHECK(fixtureBuilt);
    if (fixtureBuilt) {
        err.clear();
        const bool networkLaunched = d.launchAndAttach(networkTarget, err, /*breakAtEntry=*/true);
        CHECK(networkLaunched);
        CHECK(networkLaunched && waitPaused(d, 8000));
        if (networkLaunched && d.snapshot().state == DbgState::Paused) {
            CHECK(d.snapshot().is32);
            const auto observerOwner=d.snapshot();
            CHECK(ds::test::ObserverSucceeded(ds::test::CompleteObserver(d,
                {observerOwner.pid,observerOwner.sessionGeneration},DebugObserverOperation::NetworkStart)));
            CHECK(d.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, d.snapshot().pauseIdentity()}));
            NetworkObservation observation;
            for (int elapsed = 0; elapsed < 12000; elapsed += 10) {
                observation = d.networkObservationSnapshot();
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
            CHECK(observation.coverage.wow64);
            CHECK(observation.coverage.winsock);
            CHECK(observation.coverage.nameResolution);
            CHECK(observation.coverage.handleStatesDropped == 0);
            CHECK(d.snapshot().breakpoints.empty());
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
                failedWinHttpSendHonest |=
                    event.api == NetworkProbeApi::WinHttpSendRequest &&
                    event.handle == 0 && event.result == 0 &&
                    event.requestedBytes == sizeof("failed-winhttp-inline") - 1 &&
                    event.transferred == 0 && payload == "failed-winhttp-inline";
                failedWinInetSendHonest |=
                    event.api == NetworkProbeApi::HttpSendRequestW &&
                    event.handle == 0 && event.result == 0 &&
                    event.requestedBytes == sizeof("failed-wininet-inline") - 1 &&
                    event.transferred == 0 && payload == "failed-wininet-inline";
                failedWinHttpWriteHonest |=
                    event.api == NetworkProbeApi::WinHttpWriteData &&
                    event.handle == 0 && event.result == 0 &&
                    event.requestedBytes == sizeof("failed-winhttp-write") - 1 &&
                    event.transferred == 0 && payload == "failed-winhttp-write";
                failedWinInetWriteHonest |=
                    event.api == NetworkProbeApi::InternetWriteFile &&
                    event.handle == 0 && event.result == 0 &&
                    event.requestedBytes == sizeof("failed-wininet-write") - 1 &&
                    event.transferred == 0 && payload == "failed-wininet-write";
                failedWinHttpReadHonest |=
                    event.api == NetworkProbeApi::WinHttpReadData &&
                    event.handle == 0 && event.result == 0 &&
                    event.requestedBytes == 17 && event.transferred == 0 && payload.empty();
                failedWinInetReadHonest |=
                    event.api == NetworkProbeApi::InternetReadFile &&
                    event.handle == 0 && event.result == 0 &&
                    event.requestedBytes == 19 && event.transferred == 0 && payload.empty();
                failedWinInetReadExHonest |=
                    event.api == NetworkProbeApi::InternetReadFileExW &&
                    event.handle == 0 && event.result == 0 &&
                    event.requestedBytes == 23 && event.transferred == 0 && payload.empty();
                failedWinHttpQueryHonest |=
                    event.api == NetworkProbeApi::WinHttpQueryHeaders &&
                    event.handle == 0 && event.result == 0 &&
                    event.requestedBytes == 29 && event.transferred == 0 && payload.empty();
                failedWinInetQueryHonest |=
                    event.api == NetworkProbeApi::HttpQueryInfoW &&
                    event.handle == 0 && event.result == 0 &&
                    event.requestedBytes == 31 && event.transferred == 0 && payload.empty();
                resolved |= event.stage == NetworkObservationStage::NameResolution &&
                            event.hostname == "localhost";
                resolvedStructured |= event.stage == NetworkObservationStage::NameResolution &&
                                      event.hostname == "localhost" && !event.ip.empty();
                connected |= event.stage == NetworkObservationStage::Connect &&
                             event.direction == NetworkDirection::Outbound &&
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
            CHECK(httpSent);
            CHECK(failedWinHttpSendHonest);
            CHECK(failedWinInetSendHonest);
            CHECK(failedWinHttpWriteHonest);
            CHECK(failedWinInetWriteHonest);
            CHECK(failedWinHttpReadHonest);
            CHECK(failedWinInetReadHonest);
            CHECK(failedWinInetReadExHonest);
            CHECK(failedWinHttpQueryHonest);
            CHECK(failedWinInetQueryHonest);
            CHECK(httpResponded);
            CHECK(httpRead);
            CHECK(closedRequest && closedConnection && closedSession);
            if (!(openSequence < connectSequence && connectSequence < requestSequence &&
                  requestSequence < sendSequence && sendSequence < responseSequence &&
                  responseSequence < readSequence)) {
                std::printf("[diag] WOW64 WinHTTP sequence open=%llu connect=%llu request=%llu send=%llu response=%llu read=%llu\n",
                            static_cast<unsigned long long>(openSequence),
                            static_cast<unsigned long long>(connectSequence),
                            static_cast<unsigned long long>(requestSequence),
                            static_cast<unsigned long long>(sendSequence),
                            static_cast<unsigned long long>(responseSequence),
                            static_cast<unsigned long long>(readSequence));
                for (const NetworkObservationEvent& event : observation.events) {
                    if (event.api < NetworkProbeApi::WinHttpOpen ||
                        event.api > NetworkProbeApi::WinHttpCloseHandle) continue;
                    std::printf("[diag] seq=%llu api=%u stage=%u handle=0x%llX result=%lld host=%s method=%s object=%s bytes=%u\n",
                                static_cast<unsigned long long>(event.sequence),
                                static_cast<unsigned>(event.api), static_cast<unsigned>(event.stage),
                                static_cast<unsigned long long>(event.handle),
                                static_cast<long long>(event.result), event.hostname.c_str(),
                                event.method.c_str(), event.object.c_str(), event.transferred);
                }
            }
            CHECK(openSequence < connectSequence && connectSequence < requestSequence &&
                  requestSequence < sendSequence && sendSequence < responseSequence &&
                  responseSequence < readSequence);
            CHECK(validHttpCallerMapping);
            CHECK(inetSession && inetConnection && inetRequest);
            CHECK(inetSession != inetConnection && inetConnection != inetRequest &&
                  inetSession != inetRequest);
            if (!inetSent || !inetRead || !inetClosedRequest || !inetClosedConnection || !inetClosedSession) {
                const auto stopped=d.snapshot();
                std::printf("[inet-diag] state=%u tid=%u active=%u rip=%llX cleanup=%u event=%s mutation=%s events=%zu\n",
                    unsigned(stopped.state),stopped.tid,stopped.activeTid,(unsigned long long)stopped.regs.rip,
                    unsigned(stopped.cleanupOnly),stopped.lastEvent.c_str(),stopped.mutationError.c_str(),observation.events.size());
                for(const auto& line:stopped.debugOutput)std::printf("[target-diag] %s\n",line.c_str());
                for(const auto& event:observation.events) {
                    if(event.api>=NetworkProbeApi::InternetOpenW && event.api<=NetworkProbeApi::InternetCloseHandle)
                        std::printf("[inet-diag] seq=%llu api=%u stage=%u handle=%llX result=%lld path=%s detail=%s\n",
                            (unsigned long long)event.sequence,unsigned(event.api),unsigned(event.stage),
                            (unsigned long long)event.handle,(long long)event.result,event.path.c_str(),event.detail.c_str());
                }
            }
            CHECK(inetSent && inetRead);
            CHECK(inetClosedRequest && inetClosedConnection && inetClosedSession);
            CHECK(inetOpenSequence < inetConnectSequence &&
                  inetConnectSequence < inetRequestSequence &&
                  inetRequestSequence < inetSendSequence &&
                  inetSendSequence < inetReadSequence);
            CHECK(waitTerminated(d, 12000));
        }
        d.detach();
        DeleteFileA(networkTarget.c_str());
        DeleteFileA(networkObject.c_str());
    }

    checkWow64ActionCapture();
    if (g_fail) { std::printf("%d CHECK(s) FAILED\n", g_fail); return 1; }
    std::printf("wow64_debug_test: all checks passed (launch/attach/detach + SW/HW bp + step/memory/exit cleanup + x86 local-loopback network observation)\n");
    return 0;
}
