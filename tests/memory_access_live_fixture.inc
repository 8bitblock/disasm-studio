// Real DR data traps in our self-launched child. Scratch code provides exact
// instruction addresses independent of compiler generation or a user's game.
static void checkMemoryAccessLiveFixture(const char* self) {
    const int failuresBefore = g_fail;
    Debugger debugger;
    std::string error;
    CHECK(launchSelf(debugger, self, error));
    if (!waitPaused(debugger, 8000)) { CHECK(false); debugger.detach(); return; }
    const auto initial = debugger.snapshot();
    const DebugTargetIdentity owner{initial.pid, initial.sessionGeneration};
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
        PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, owner.pid);
    CHECK(process != nullptr);
    if (!process) { debugger.detach(); return; }
    void* page = VirtualAllocEx(process, nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(page != nullptr);
    if (page) {
        // mov [rip+246],11223344h; add [rip+239],1; mov eax,[rip+233]; jmp $
        // Storage lives at offset 256; no instruction touches the child's stack.
        const uint8_t code[] = {0xC7,0x05,0xF6,0,0,0,0x44,0x33,0x22,0x11,
            0x83,0x05,0xEF,0,0,0,0x01, 0x8B,0x05,0xE9,0,0,0, 0xEB,0xFE};
        const uint64_t start = reinterpret_cast<uint64_t>(page), storage = start + 256;
        SIZE_T written = 0;
        CHECK(WriteProcessMemory(process, page, code, sizeof(code), &written) && written == sizeof(code));
        CHECK(FlushInstructionCache(process, page, sizeof(code)) != FALSE);
        auto setRip = [&](uint64_t address) {
            const auto stopped = debugger.snapshot();
            auto pause = stopped.pauseIdentity(); pause.target = owner;
            return static_cast<bool>(ds::test::WriteRegister(debugger,pause,"rip",address));
        };
        auto execution = [&](DebugExecutionCommand command) {
            auto pause = debugger.snapshot().pauseIdentity(); pause.target = owner;
            return debugger.submit(DebugExecutionRequest{command,pause});
        };
        auto hasHardware = [&](uint64_t address) {
            const auto snapshot = debugger.snapshot();
            return std::any_of(snapshot.hwBreakpoints.begin(),snapshot.hwBreakpoints.end(),[&](const auto& row) { return row.address == address; });
        };
        auto hardwareCreate = [&](uint64_t address,HwKind kind,uint8_t size = 1) {
            return ds::test::CompleteHardwareEdit(debugger,owner,[&](const auto& snap) {
                return ds::test::HardwareCreate(snap,RuntimeVA{address},kind,size);
            });
        };
        auto waitCapture = [&](MemoryAccessCaptureState state, uint64_t hits) {
            for (int i = 0; i < 1600; ++i) {
                const auto capture = debugger.memoryAccessCaptureSnapshot();
                if (capture.state == state && capture.totalHits >= hits && debugger.snapshot().state == DbgState::Paused) return true;
                Sleep(5);
            }
            const auto capture = debugger.memoryAccessCaptureSnapshot();
            std::printf("[access] state=%u hits=%llu status=%s debug=%s\n", unsigned(capture.state),
                static_cast<unsigned long long>(capture.totalHits), capture.status.c_str(), debugger.snapshot().lastEvent.c_str());
            return false;
        };
        CHECK(setRip(start));
        CHECK(!debugger.startMemoryAccessCaptureForSession({owner.pid, owner.sessionGeneration + 1}, storage, 4, false));
        CHECK(!debugger.startMemoryAccessCaptureForSession(owner, storage + 1, 4, false));
        CHECK(ds::test::HardwareSucceeded(hardwareCreate(storage + 8,HwKind::Write,4)));
        CHECK(debugger.startMemoryAccessCaptureForSession(owner, storage, 4, false, &error));
        CHECK(waitCapture(MemoryAccessCaptureState::Armed, 0));
        const auto token = debugger.memoryAccessCaptureSnapshot().token;
        CHECK(debugger.snapshot().regs.rip == start); // arming never resumes
        CHECK(!debugger.submit(ds::test::HardwareRequest(debugger,owner,[&](const auto& snap) { return ds::test::HardwareRemove(snap,RuntimeVA{storage}); }))); // separate owner
        CHECK(!debugger.submit(ds::test::HardwareRequest(debugger,owner,[&](const auto& snap) { return ds::test::HardwareCreate(snap,RuntimeVA{storage},HwKind::Execute); })));
        CHECK(!debugger.stopMemoryAccessCaptureForSession(owner, token + 1));
        CHECK(execution(DebugExecutionCommand::StepInto));
        CHECK(waitCapture(MemoryAccessCaptureState::Armed, 1));
        auto capture = debugger.memoryAccessCaptureSnapshot();
        if (!capture.records.empty()) {
            const auto& hit = capture.records.back();
            CHECK(hit.tid == initial.activeTid && hit.stopRip == start + 10);
            CHECK(hit.evidence == MemoryAccessInstructionEvidence::ObservedStep);
            CHECK(hit.instructions.size() == 1 && hit.instructions[0].address == start);
            CHECK(hit.previousIsInstructionBefore && hit.previous.complete(4) && hit.current.complete(4));
            CHECK(hit.previous.bytes[0] == 0 && hit.current.bytes[0] == 0x44);
        } else CHECK(false);
        CHECK(execution(DebugExecutionCommand::Continue));
        CHECK(waitCapture(MemoryAccessCaptureState::Armed, 2));
        capture = debugger.memoryAccessCaptureSnapshot();
        if (!capture.records.empty()) {
            const auto& hit = capture.records.back();
            CHECK(hit.stopRip == start + 17 && hit.evidence == MemoryAccessInstructionEvidence::BackwardCandidate);
            CHECK(!hit.previousIsInstructionBefore && hit.current.bytes[0] == 0x45);
            CHECK(std::any_of(hit.instructions.begin(), hit.instructions.end(), [&](const auto& instruction) {
                return instruction.address == start + 10 && instruction.length == 7;
            }));
        }
        CHECK(debugger.stopMemoryAccessCaptureForSession(owner, token));
        CHECK(waitCapture(MemoryAccessCaptureState::Stopped, 2));
        CHECK(hasHardware(storage + 8)); // analyst's unrelated slot survived
        CHECK(!hasHardware(storage));
        CHECK(debugger.snapshot().regs.rip == start + 17); // stopping never resumes
        CHECK(debugger.startMemoryAccessCaptureForSession(owner, storage, 4, true, &error));
        CHECK(waitCapture(MemoryAccessCaptureState::Armed, 0));
        CHECK(execution(DebugExecutionCommand::StepInto));
        CHECK(waitCapture(MemoryAccessCaptureState::Armed, 1));
        capture = debugger.memoryAccessCaptureSnapshot();
        if (!capture.records.empty()) {
            const auto& hit = capture.records.back();
            CHECK(hit.stopRip == start + 23 && hit.evidence == MemoryAccessInstructionEvidence::ObservedStep);
            CHECK(hit.instructions[0].address == start + 17);
            CHECK(hit.previous.bytes == hit.current.bytes); // a read still counts with unchanged data
        }
        CHECK(debugger.stopMemoryAccessCaptureForSession(owner, capture.token));
        CHECK(waitCapture(MemoryAccessCaptureState::Stopped, 1));

        // Running arm/remove uses the event owner and preserves normal running
        // execution. A busy loop in our scratch page never accesses storage+16.
        CHECK(execution(DebugExecutionCommand::Continue));
        CHECK(waitRunning(debugger, 4000));
        CHECK(debugger.startMemoryAccessCaptureForSession(owner, storage + 16, 4, false));
        bool armedRunning = false;
        for (int i = 0; i < 1600; ++i) {
            capture = debugger.memoryAccessCaptureSnapshot();
            if (capture.state == MemoryAccessCaptureState::Armed && debugger.snapshot().state == DbgState::Running) {
                armedRunning = true; break;
            }
            Sleep(5);
        }
        CHECK(armedRunning);
        CHECK(debugger.stopMemoryAccessCaptureForSession(owner, capture.token));
        bool stoppedRunning = false;
        for (int i = 0; i < 1600; ++i) {
            capture = debugger.memoryAccessCaptureSnapshot();
            if (capture.state == MemoryAccessCaptureState::Stopped && debugger.snapshot().state == DbgState::Running) {
                stoppedRunning = true; break;
            }
            Sleep(5);
        }
        CHECK(stoppedRunning && capture.totalHits == 0 && hasHardware(storage + 8));
        CHECK(debugger.pauseForSession(owner));
        CHECK(waitPaused(debugger, 8000));
    }
    CHECK(TerminateProcess(process, 0) != FALSE);
    CHECK(debugger.detach());
    CHECK(debugger.memoryAccessCaptureSnapshot().state == MemoryAccessCaptureState::None);
    CHECK(!debugger.startMemoryAccessCaptureForSession(owner, 0x1000, 4, false));
    WaitForSingleObject(process, 5000); CloseHandle(process);
    std::printf("[%s] memory access capture native write/read traps, exact steps, candidates, ownership and retirement\n",
        failuresBefore == g_fail ? "pass" : "fail");
}
