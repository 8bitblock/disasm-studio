//
// upx_live_unpack_test.cpp
// Live end-to-end check of the unpack pipeline against real UPX 5.3.0 output
// of our own benign ground-truth program (tests/fixtures/upx):
//   1. static triage publishes a tail-jump OEP hint, and static UPX restoration
//      records the same original entry;
//   2. the packed fixture runs under the real Debugger in a kill-on-close job
//      until a hardware execute breakpoint at the hint, rebased to the observed module base;
//   3. the paused image is captured, IAT slots are recovered from live exports
//      (forwarded KERNEL32 -> KERNELBASE/NTDLL slots must keep KERNEL32
//      identities), and RebuildMappedPe produces a loadable dump;
//   4. the dump's entry, import names and .text bytes (outside relocation
//      sites) match the statically restored original.
// Without DS_REQUIRE_LIVE_DEBUG_TESTS, an environment that cannot debug skips.
//
#include "Core/AdaptiveUnpack.h"
#include "Core/BinaryFile.h"
#include "Core/Debugger.h"
#include "Core/PackerDetect.h"
#include "Core/UpxUnpack.h"
#include "fixtures/hardware_breakpoint_fixture.h"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <set>
#include <string>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

namespace {

bool liveRequired() {
    char value[8]{};
    return GetEnvironmentVariableA("DS_REQUIRE_LIVE_DEBUG_TESTS", value, sizeof(value)) && value[0] == '1';
}
std::vector<uint8_t> readAll(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    return { std::istreambuf_iterator<char>(file), {} };
}
bool writeAll(const std::filesystem::path& path, const std::vector<uint8_t>& bytes) {
    std::ofstream file(path, std::ios::binary);
    file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    return bool(file);
}
std::string utf8(const std::filesystem::path& path) {
    const auto text = path.u8string();
    return { reinterpret_cast<const char*>(text.data()), text.size() };
}
std::string lowerLeaf(std::string text) {
    const auto slash = text.find_last_of("/\\");
    if (slash != std::string::npos) text.erase(0, slash + 1);
    for (char& c : text) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return text;
}
bool waitPausedAt(Debugger& debugger, uint64_t address, int timeoutMs) {
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 5) {
        const DbgSnapshot snapshot = debugger.snapshot();
        if (snapshot.state == DbgState::Paused && snapshot.regs.rip == address) return true;
        if (snapshot.state == DbgState::Terminated || snapshot.state == DbgState::Detached) return false;
        Sleep(5);
    }
    return false;
}
bool waitPaused(Debugger& debugger, int timeoutMs) {
    for (int elapsed = 0; elapsed < timeoutMs; elapsed += 10) {
        if (debugger.snapshot().state == DbgState::Paused) return true;
        Sleep(10);
    }
    return false;
}

// Same adapters the workbench uses (App.cpp unpackReader).
UnpackNativeReader nativeReader(Debugger& debug) {
    UnpackNativeReader reader;
    reader.moduleCurrent = [&debug](const auto& owner) { return debug.moduleReadOwnerMatches(owner); };
    reader.pauseCurrent = [&debug](DebugPauseIdentity expected) {
        PausedRegisterSnapshot registers;
        return bool(debug.readPausedRegistersForPause(expected, registers));
    };
    reader.query = [&debug](DebugTargetIdentity target) {
        const auto native = debug.queryRegions(target);
        UnpackMemoryMap result;
        result.current = DebugTargetIdentityMatches(native.target, target);
        result.complete = native.complete;
        for (const auto& region : native.regions) result.regions.push_back({
            {RuntimeVA{region.base}, region.size}, RuntimeVA{region.allocationBase},
            region.state == MEM_COMMIT || region.state == MEM_RESERVE,
            region.protect, region.state, region.type, region.read && !(region.protect & (PAGE_GUARD | PAGE_NOACCESS)), region.exec,
            region.type == MEM_PRIVATE, region.type == MEM_IMAGE});
        return result;
    };
    reader.read = [&debug](DebugTargetIdentity target, RuntimeVA address, std::span<uint8_t> output, bool masked) {
        return masked ? debug.readMemoryMasked(target, address, output) : debug.readMemory(target, address, output);
    };
    reader.samples = [&debug](DebugTargetIdentity target) {
        const auto native = debug.sampleExecutionContexts(target, 32);
        UnpackThreadSamples result;
        result.current = native.current && DebugTargetIdentityMatches(native.target, target);
        result.is32 = native.is32; result.limited = native.limited;
        result.count = (std::min)(native.count, result.rows.size());
        for (size_t i = 0; i < result.count; ++i) result.rows[i] = {
            native.rows[i].thread, native.rows[i].registers, native.rows[i].valid, native.rows[i].suspensionRetained};
        return result;
    };
    return reader;
}

enum class CaseResult { Passed, Skipped, Failed };

CaseResult runCase(const char* fixtureName, const std::filesystem::path& workDir) {
    const int failuresBefore = g_fail;
    const auto source = std::filesystem::path(__FILE__).parent_path() / "fixtures" / "upx" / fixtureName;
    const auto packedBytes = readAll(source);
    CHECK(!packedBytes.empty());
    if (packedBytes.empty()) return CaseResult::Failed;
    const auto packedPath = workDir / fixtureName;
    CHECK(writeAll(packedPath, packedBytes));

    // ---- static references: triage hint and exact restoration
    BinaryFile packed;
    CHECK(packed.load(utf8(packedPath)));
    const PackerReport triage = DetectPacker(packed);
    CHECK(triage.route == PackerRoute::StaticPackedPeRecovery && !triage.oepHints.empty());
    if (triage.oepHints.empty()) return CaseResult::Failed;
    const uint64_t hintRva = triage.oepHints.front().targetVA - packed.imageBase();
    const UpxUnpackResult restored = UpxUnpackPe(packedBytes);
    CHECK(restored.status == UpxUnpackStatus::Ok && restored.entryRva == hintRva);
    const auto restoredPath = workDir / (std::string("restored.") + fixtureName);
    CHECK(writeAll(restoredPath, restored.image));
    BinaryFile truth;
    CHECK(truth.load(utf8(restoredPath)));
    if (!truth.loaded()) return CaseResult::Failed;

    // ---- live: run the packed program to the hinted OEP
    Debugger debugger;
    DbgLaunchRequest request;
    request.executable = utf8(packedPath);
    request.breakAtEntry = true;
    request.containedJob = true;
    std::string error;
    const uint64_t launchId = debugger.requestLaunch(std::move(request), &error);
    bool launched = false;
    for (int elapsed = 0; launchId && elapsed < 35000; elapsed += 10) {
        const auto lifecycle = debugger.lifecycleSnapshot();
        if (lifecycle.requestId == launchId && lifecycle.completed) {
            launched = lifecycle.succeeded && !lifecycle.cancelled;
            if (!launched) error = lifecycle.error;
            break;
        }
        Sleep(10);
    }
    if (!launched || !waitPaused(debugger, 10000)) {
        std::printf("[%s] live launch unavailable: %s\n", fixtureName, error.c_str());
        if (launchId) debugger.cancelLifecycle(launchId);
        return liveRequired() ? (++g_fail, CaseResult::Failed) : CaseResult::Skipped;
    }
    const DbgSnapshot initial = debugger.snapshot();
    const DebugTargetIdentity target{ initial.pid, initial.sessionGeneration };
    const DbgModule* main = nullptr;
    for (const auto& module : initial.modules)
        if (lowerLeaf(module.path.empty() ? module.name : module.path) == lowerLeaf(fixtureName)) { main = &module; break; }
    CHECK(main != nullptr);
    if (!main) return CaseResult::Failed;
    const uint64_t base = main->base, size = main->size, loadGeneration = main->loadGeneration;
    const uint64_t oep = base + hintRva;
    CHECK(test::HardwareSucceeded(test::CompleteHardwareEdit(debugger, target,
        [&](const auto& owner) { return test::HardwareCreate(owner, RuntimeVA{oep}); })));
    CHECK(debugger.submit(DebugExecutionRequest{ DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity() }));
    const bool atOep = waitPausedAt(debugger, oep, 20000);
    CHECK(atOep);
    if (!atOep) { std::printf("[%s] did not reach OEP 0x%llx: %s\n", fixtureName, (unsigned long long)oep, debugger.snapshot().lastEvent.c_str()); return CaseResult::Failed; }

    // ---- capture, recover imports and rebuild exactly as the workbench does
    const DbgSnapshot paused = debugger.snapshot();
    const DebugPauseIdentity pause = paused.pauseIdentity();
    const UnpackNativeReader reader = nativeReader(debugger);
    AdaptiveUnpackService service;
    auto captured = std::make_shared<UnpackCapturedSource>();
    captured->identity.document = DocumentId{1};
    captured->identity.imageGeneration = 1;
    captured->identity.request = 1;
    captured->identity.module = { target, RuntimeVA{base}, size, loadGeneration };
    captured->file = service.captureFile(packed);
    captured->identity.imageRevision = captured->file->imageRevision();
    captured->path = utf8(packedPath);
    captured->imageRange = { RuntimeVA{base}, size };
    captured->is32 = paused.is32;
    UnpackLimits limits;
    const auto ledger = MakeUnpackStorageLedger(limits);
    std::atomic_bool cancelled{ false };
    const auto capture = CaptureUnpackMemory({ captured->identity, captured->imageRange, pause, false, RuntimeVA{oep} },
                                             reader, limits, ledger, cancelled);
    CHECK(capture && capture->status == UnpackWorkStatus::Ready && capture->covers(0, static_cast<size_t>(size)));
    if (!capture || !capture->covers(0, static_cast<size_t>(size))) return CaseResult::Failed;
    std::vector<UnpackModule> modules;
    for (const auto& module : paused.modules)
        modules.push_back({ { target, RuntimeVA{module.base}, module.size, module.loadGeneration }, module.name });
    const UnpackImportRecovery imports = RecoverUnpackImports(*captured, *capture, modules, true, pause, reader,
                                                              limits, ledger, cancelled);
    CHECK(!imports.retired && !imports.overloaded && !imports.imports.empty());
    std::printf("[%s] base 0x%llx OEP 0x%llx: %zu import slots, %zu forwarder aliases (%zu API-set), %zu unresolved forwarders, %zu redirected\n",
                fixtureName, (unsigned long long)base, (unsigned long long)oep, imports.imports.size(), imports.forwarderAliases,
                imports.apiSetAliases, imports.unresolvedForwarders, imports.redirectedSlots);
    CHECK(imports.forwarderAliases > 0);
    // The production service performs the dump: observation, capture, import
    // recovery, FILE-declared section facts and reconstruction.
    auto settle = [&] {
        for (int i = 0; i < 30000 && service.busy(); ++i) { service.pump(&captured->identity); Sleep(1); }
        service.pump(&captured->identity);
        return !service.busy();
    };
    CHECK(service.begin(captured, reader));
    CHECK(service.observe(GetTickCount64(), false) && settle() && service.observation());
    CHECK(service.rebuild(pause, RuntimeVA{oep}, true, modules, GetTickCount64()) && settle());
    const auto artifact = service.artifact();
    CHECK(artifact && artifact->rebuilt.success);
    if (!artifact || !artifact->rebuilt.success) {
        if (artifact) std::printf("%s\n", artifact->report.c_str());
        return CaseResult::Failed;
    }
    const PeUnpackResult& rebuilt = artifact->rebuilt;
    // UPX's stub clears the write bit on its own section headers after
    // unpacking; the FILE declaration restores it so the IAT can be rebuilt.
    CHECK(rebuilt.repairs.sectionWriteRestored >= 1);
    // The packed file's relocations describe only the stub; the dump must stay
    // at its runtime base instead of letting the loader half-rebase it.
    CHECK(rebuilt.repairs.relocationsStripped);
    CHECK(rebuilt.repairs.importsRebuilt >= imports.imports.size() / 2);
    std::printf("[%s] service dump: %u imports in %u runs, %u write bits restored, %zu bytes\n", fixtureName,
                rebuilt.repairs.importsRebuilt, rebuilt.repairs.importRunsRebuilt, rebuilt.repairs.sectionWriteRestored,
                rebuilt.image.size());
    const auto dumpPath = workDir / (std::string("dump.") + fixtureName);
    CHECK(writeAll(dumpPath, rebuilt.image));
    {
        std::ofstream report(workDir / (std::string("dump.") + fixtureName + ".report.txt"), std::ios::binary);
        report << artifact->report;
    }
    BinaryFile dump;
    CHECK(dump.load(utf8(dumpPath)));
    if (!dump.loaded()) return CaseResult::Failed;

    // ---- compare with the statically restored original
    CHECK(dump.entryPoint() == hintRva);
    std::set<std::string> dumped;
    for (const auto& import : dump.imports()) dumped.insert(lowerLeaf(import.dll) + "!" + import.name);
    size_t kernel32 = 0, missing = 0;
    for (const auto& import : truth.imports()) {
        const std::string dll = lowerLeaf(import.dll);
        if (dll == "kernel32.dll" || dll == "user32.dll" || dll == "advapi32.dll") {
            kernel32 += dll == "kernel32.dll";
            if (!dumped.count(dll + "!" + import.name)) {
                ++missing;
                std::printf("[%s] import %s!%s not recovered under its original DLL\n", fixtureName, dll.c_str(), import.name.c_str());
            }
        }
    }
    CHECK(kernel32 > 0 && missing == 0);
    if (missing) {
        const auto& b = capture->bytes;
        const uint32_t pe = *reinterpret_cast<const uint32_t*>(b.data() + 0x3C);
        const uint16_t count = *reinterpret_cast<const uint16_t*>(b.data() + pe + 6);
        const uint16_t opt = *reinterpret_cast<const uint16_t*>(b.data() + pe + 20);
        for (uint16_t i = 0; i < count; ++i) {
            const uint8_t* s = b.data() + pe + 24 + opt + i * 40;
            std::printf("[%s] captured section %.8s rva 0x%x vsize 0x%x chars 0x%08x (file 0x%08x)\n", fixtureName,
                        reinterpret_cast<const char*>(s), *reinterpret_cast<const uint32_t*>(s + 12),
                        *reinterpret_cast<const uint32_t*>(s + 8), *reinterpret_cast<const uint32_t*>(s + 36),
                        i < packed.sections().size() ? packed.sections()[i].characteristics : 0u);
        }
        for (const auto& issue : rebuilt.issues)
            std::printf("[%s] rebuild issue %s: %s\n", fixtureName, issue.code.c_str(), issue.message.c_str());
        size_t shown = 0;
        for (const auto& import : dump.imports())
            if (shown++ < 12) std::printf("[%s] dump import %s!%s @0x%llx\n", fixtureName, import.dll.c_str(), import.name.c_str(),
                                          static_cast<unsigned long long>(import.iatVA));
        shown = 0;
        for (const auto& import : imports.imports)
            if (shown++ < 12) std::printf("[%s] recovered slot 0x%llx %s!%s\n", fixtureName, static_cast<unsigned long long>(import.slotVA),
                                          import.dll.c_str(), import.name.c_str());
    }
    const Section* text = nullptr;
    for (const auto& s : truth.sections()) if (s.name == ".text") { text = &s; break; }
    CHECK(text != nullptr);
    if (text) {
        std::vector<uint8_t> mask(static_cast<size_t>(text->virtualSize), 0);
        const unsigned width = truth.is64Bit() ? 8 : 4;
        for (const auto& [va, type] : truth.relocations()) {
            const uint64_t rva = va - truth.imageBase();
            if (rva < text->virtualAddress || rva - text->virtualAddress >= text->virtualSize) continue;
            for (unsigned i = 0; i < width && rva - text->virtualAddress + i < mask.size(); ++i)
                mask[static_cast<size_t>(rva - text->virtualAddress + i)] = 1;
            (void)type;
        }
        size_t available = 0, dumpAvailable = 0, differences = 0;
        const uint8_t* expected = truth.ptrFromRVA(text->virtualAddress, available);
        const uint8_t* actual = dump.ptrFromRVA(text->virtualAddress, dumpAvailable);
        CHECK(expected && actual && available >= mask.size() && dumpAvailable >= mask.size());
        if (expected && actual && available >= mask.size() && dumpAvailable >= mask.size())
            for (size_t i = 0; i < mask.size(); ++i) differences += !mask[i] && expected[i] != actual[i];
        std::printf("[%s] .text: %zu bytes compared outside %zu relocation bytes, %zu differences\n", fixtureName,
                    mask.size(), static_cast<size_t>(std::count(mask.begin(), mask.end(), uint8_t{1})), differences);
        CHECK(differences == 0);
    }
    // ---- the dump is our own benign program: it must load and run to a normal
    // exit (main returns acc & 0x7F), proving the rebuilt imports bind.
    {
        std::wstring commandLine = L"\"" + dumpPath.wstring() + L"\"";
        STARTUPINFOW startup{}; startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESHOWWINDOW; startup.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION process{};
        const BOOL started = CreateProcessW(nullptr, commandLine.data(), nullptr, nullptr, FALSE,
                                            CREATE_NO_WINDOW, nullptr, workDir.c_str(), &startup, &process);
        CHECK(started);
        if (started) {
            const DWORD waited = WaitForSingleObject(process.hProcess, 15000);
            CHECK(waited == WAIT_OBJECT_0);
            if (waited != WAIT_OBJECT_0) TerminateProcess(process.hProcess, 0xDEAD);
            DWORD exitCode = 0;
            GetExitCodeProcess(process.hProcess, &exitCode);
            std::printf("[%s] dumped program exit code 0x%lx\n", fixtureName, static_cast<unsigned long>(exitCode));
            CHECK(exitCode <= 0x7F);
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
        }
    }
    return g_fail == failuresBefore ? CaseResult::Passed : CaseResult::Failed;
}

} // namespace

int main() {
    char tempRoot[MAX_PATH]{};
    GetTempPathA(MAX_PATH, tempRoot);
    const auto workDir = std::filesystem::path(tempRoot) / ("ds-upx-live-" + std::to_string(GetCurrentProcessId()));
    std::error_code ec;
    std::filesystem::create_directories(workDir, ec);
    size_t passed = 0, skipped = 0;
    for (const char* name : { "gt_x64.nrv2e.exe", "gt_x86.lzma.exe" }) {
        switch (runCase(name, workDir)) {
        case CaseResult::Passed: ++passed; break;
        case CaseResult::Skipped: ++skipped; break;
        case CaseResult::Failed: break;
        }
    }
    // DS_UPX_LIVE_KEEP=1 retains the dumps and reports for investigation.
    char keep[8]{};
    if (GetEnvironmentVariableA("DS_UPX_LIVE_KEEP", keep, sizeof(keep)) && keep[0] == '1')
        std::printf("UPX live artifacts retained in %s\n", utf8(workDir).c_str());
    else
        std::filesystem::remove_all(workDir, ec);
    if (g_fail) { std::printf("%d UPX LIVE UNPACK CHECK(S) FAILED\n", g_fail); return 1; }
    if (skipped) std::printf("UPX LIVE UNPACK: %zu passed, %zu skipped (no live debugging in this environment)\n", passed, skipped);
    else std::printf("ALL UPX LIVE UNPACK TESTS PASSED (%zu live cases)\n", passed);
    return 0;
}
