#include "fixtures/native_allocation_fixture.h"
#include "fixtures/canonical_fixture_path.h"
#include "fixtures/register_command_fixture.h"
// Populated feature-tab regression against the actual application objects.
// Uses isolated APPDATA and authored raw bytes; no target process is started.
#include "Core/Prism.h"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>
// Ordinary declarations preserve the production access and symbol ABI.
#include "Core/PrismSampler.h"
#include "App.h"
#include "fixtures/document_context_fixture.h"
#include "fixtures/owned_task_fixture.h"
#include <fstream>
#include <filesystem>
#include <functional>
#include <list>
#include <map>
#include <sstream>
#include <stdexcept>
#include "imgui.h"
#include "imgui_internal.h"
#include <deque>
#include <condition_variable>
#include <unordered_set>
#include "Core/PrismSampler.h"
#include "Tabs/CortexTab.h"
#include "Tabs/SigScannerTab.h"
#include "Tabs/BinaryViewTab.h"
#include "Tabs/BinaryTechTab.h"
#include "Tabs/BinaryDiffTab.h"
#include "Tabs/ProjectsTab.h"
#include "Tabs/MemoryToolsTab.h"
#include "Tabs/BinaryViewTab.h"
#include "Tabs/PrismTab.h"
#include "Tabs/CommunicationsTab.h"
#include "Tabs/SourcesTab.h"
#include "Ui/Fonts.h"
#include "Ui/Theme.h"
#include "Ui/Widgets.h"
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <cmath>
#include <bit>
#include "fixtures/feature_ui_access.h"

// Narrow allocation seam: only the exact one-row debugger module vector copy.
// Disabled for every unrelated feature case; the worker arm excludes its issuer.
#include <cstdlib>
#include <new>
static thread_local int scannerModuleCopyFailure = -1;
static thread_local unsigned scannerModuleCopyFaults = 0;
static std::atomic<bool> scannerWorkerModuleCopyFailure{false};
static std::atomic<unsigned> scannerWorkerModuleCopyFaults{0};
static DWORD scannerModuleFaultIssuer = 0;
void* operator new(size_t size) {
    if (size == sizeof(ds::DbgModule)) {
        if (scannerModuleCopyFailure == 0) {
            scannerModuleCopyFailure = -1;
            ++scannerModuleCopyFaults;
            throw std::bad_alloc();
        }
        if (scannerModuleCopyFailure > 0) --scannerModuleCopyFailure;
        if (scannerWorkerModuleCopyFailure.load(std::memory_order_acquire) &&
            GetCurrentThreadId() != scannerModuleFaultIssuer &&
            scannerWorkerModuleCopyFailure.exchange(false, std::memory_order_acq_rel)) {
            scannerWorkerModuleCopyFaults.fetch_add(1);
            throw std::bad_alloc();
        }
    }
    if (void* value = std::malloc(size ? size : 1)) return value;
    throw std::bad_alloc();
}
void* operator new[](size_t size) { return ::operator new(size); }
void operator delete(void* value) noexcept { std::free(value); }
void operator delete[](void* value) noexcept { std::free(value); }
void operator delete(void* value, size_t) noexcept { std::free(value); }
void operator delete[](void* value, size_t) noexcept { std::free(value); }

using namespace ds;
static int failures = 0;
#define CHECK(value) do { if (!(value)) { std::printf("FAIL line %d: %s\n", __LINE__, #value); ++failures; } } while (0)

static void featureFrame(const std::function<void()>& body, ImVec2 size = ImVec2(1200, 800)) {
    ImGui::GetIO().DisplaySize = size;
    ImGui::NewFrame();
    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(size);
    ImGui::Begin("Feature UI integration", nullptr,
        ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoSavedSettings);
    body();
    ImGui::End();
    ImGui::Render();
}

static void featureLoadRaw(AppContext& ctx, const std::string& path) {
    CHECK(ctx.beginRawLoadPath(path, 0, Arch::X64, 0, {}, {}));
    bool loaded = false;
    for (int i = 0; i < 1000; ++i) {
        const auto result = ctx.pollBinaryLoad();
        if (result.completed) { loaded = result.success; break; }
        Sleep(2);
    }
    CHECK(loaded);
    CHECK(ctx.applyPendingDocumentCommand().success);
    ctx.staticAnalysis().cancelAndWaitIdle();
    // Rendering cases share authored bytes but never inherit a prior case's
    // persisted analyst state. Install detached defaults through the real owner;
    // keep durable persistence enabled so explicit Save still tests real I/O.
    BinaryFile pristine = *ctx.staticBinary().snapshot();
    CHECK(AppContextFixtureAccess::active(ctx).replaceImage(std::move(pristine),
        ProjectState{}, ctx.staticDecoderConfig(), DocumentInstallPersistence::DurableSnapshot));
    AppContextFixtureAccess::synchronizeProjectSaveMirror(ctx);
}

static void checkFeatureFixtureIsolation(const std::string& path) {
    uint64_t hash = 0;
    {
        AppContext ctx;
        featureLoadRaw(ctx, path);
        hash = ctx.staticProject().hash;
        CHECK(ctx.editStaticAnnotations(ctx.staticDocumentEditTicket(),
            SetDocumentName{ImageVA{0}, "persisted previous feature"}, "fixture name").applied());
        CHECK(ctx.saveProject());
    }
    ProjectState persisted;
    CHECK(LoadProject(hash, persisted) && persisted.names.count(0) == 1 && persisted.names.at(0) == "persisted previous feature");
    {
        AppContext ctx;
        featureLoadRaw(ctx, path);
        CHECK(ctx.staticProject().hash == hash && ctx.staticProject().names.empty());
        CHECK(AppContextFixtureAccess::active(ctx).persistence() == DocumentInstallPersistence::DurableSnapshot);
        CHECK(LoadProject(hash, persisted) && persisted.names.count(0) == 1 && persisted.names.at(0) == "persisted previous feature");
        CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(),
            SetDocumentNotes{"fresh feature saved", {}}, "fixture notes").applied());
        CHECK(ctx.saveProject());
    }
    CHECK(LoadProject(hash, persisted) && persisted.names.empty() && persisted.notes == "fresh feature saved");
}

#include "cortex_ui_fixture.inc"
static void setScannerFixtureTarget(Debugger& debugger, const std::optional<OwnedModuleReadIdentity>& owner);
#include "sigscanner_ui_fixture.inc"
#include "owned_feature_tasks_fixture.inc"
#include "library_code_ui_fixture.inc"
#include "library_code_analysis_fixture.inc"
#include "tech_diff_ui_fixture.inc"
#include "axiom_runtime_layout_fixture.inc"
#include "axiom_communications_fixture.inc"
#include "axiom_visual_capture_fixture.inc"
#include "sources_ui_fixture.inc"

static void checkResponsiveFeatureTools() { ds::RuntimeLayoutUiFixtureAccess::checkResponsiveFeatureTools(); }

void ds::RuntimeLayoutUiFixtureAccess::checkResponsiveFeatureTools() {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys();
    ImGui::GetIO().ClearInputMouse();
    ImGui::GetIO().AddMousePosEvent(-FLT_MAX, -FLT_MAX);
    AppContext ctx;
    PrismTab prism;
    PrismReport report;
    report.functions.push_back({"application!render_frame", 0x1000, 4, 4, 100.0f, 100.0f});
    report.threads.push_back({7, 4, 100.0f, ThreadState::Running, 100.0f, "application!render_frame"});
    report.modules.push_back({"application", 4, 100.0f});
    report.hotPaths.push_back({{"application!render_frame", std::string(140, 'x')}, 4, 100.0f});
    MemoryToolsTab memory;
    MemoryToolsTab::TargetToken target;
    const float scale = theme::UiScale();
    auto activeWindow = [](const char* fragment) -> ImGuiWindow* {
        for (ImGuiWindow* window : GImGui->Windows)
            if (window->LastFrameActive == ImGui::GetFrameCount() &&
                std::strstr(window->Name, fragment)) return window;
        return nullptr;
    };
    for (const auto palette : {theme::ThemeId::Midnight, theme::ThemeId::Light, theme::ThemeId::Axiom}) {
        theme::ApplyTheme(palette);
        const float firstSplit = prism.firstPaneSplit_, secondSplit = prism.secondPaneSplit_;
        for (int pane = 0; pane < 3; ++pane) {
            prism.compactReportView_ = pane;
            for (int frame = 0; frame < 3; ++frame) {
                featureFrame([&] { prism.renderReportPanes(ctx, report, {}, 0, false); },
                             ImVec2(520.0f * scale, 700.0f * scale));
                CHECK(GImGui->ErrorCountCurrentFrame == 0);
            }
            const char* names[] = {"/pr_funcs_", "/pr_mid_", "/pr_paths_"};
            for (int i = 0; i < 3; ++i) {
                ImGuiWindow* window = activeWindow(names[i]);
                CHECK((window != nullptr) == (i == pane));
                if (window) {
                    CHECK(window->Size.x > 470.0f * scale);
                    if (i == 2) CHECK(window->ScrollMax.x > 0.0f);
                    else CHECK(window->ScrollMax.x <= 1.0f);
                }
            }
        }
        CHECK(prism.firstPaneSplit_ == firstSplit && prism.secondPaneSplit_ == secondSplit);
        for (int frame = 0; frame < 3; ++frame)
            featureFrame([&] { prism.renderReportPanes(ctx, report, {}, 0, false); },
                         ImVec2(1200.0f * scale, 700.0f * scale));
        CHECK(activeWindow("/pr_funcs_") && activeWindow("/pr_mid_") && activeWindow("/pr_paths_"));
        for (int frame = 0; frame < 3; ++frame) {
            featureFrame([&] { memory.renderPointerScanner(ctx, target); },
                         ImVec2(360.0f * scale, 700.0f * scale));
            CHECK(GImGui->ErrorCountCurrentFrame == 0);
        }
        if (ImGuiWindow* window = activeWindow("Feature UI integration"))
            CHECK(window->ScrollMax.x <= 1.0f);
    }
    theme::ApplyTheme(theme::ThemeId::Midnight);
}

static void checkNetworkFilterRecovery() { ds::CommunicationsUiFixtureAccess::checkNetworkFilterRecovery(); }

void ds::CommunicationsUiFixtureAccess::checkNetworkFilterRecovery() {
    AppContext ctx;
    CommunicationsTab communications;
    communications.enumerated_ = true;
    communications.procs_.push_back({42, 1, "analysis-target.exe", true, true});
    communications.selProc_ = 0;
    communications.connsRequestedPid_ = communications.connsForPid_ = 42;
    communications.connAutoRefresh_ = false;
    communications.conns_.push_back({"127.0.0.1:9000", "127.0.0.1:80", "TCP", "IPv4", "ESTABLISHED", false});
    ConnectionsTab history;
    history.auto_ = false;
    ConnectionsTab::ConnRecord record;
    record.proto = "UDP"; record.proc = "analysis-target.exe"; record.pid = 42;
    record.local = "127.0.0.1:9000"; record.remote = "*";
    history.log_.push_back(record);

    // Exercise the actual reset button through keyboard activation. Each
    // synthetic snapshot is retained; no process/network collection is started.
    auto reset = [&](const std::function<void()>& render, const char* title, const char* action) {
        ImGuiID actionId = 0;
        for (int frame = 0; frame < 3; ++frame)
            featureFrame(render, ImVec2(520, 700));
        featureFrame([&] {
            ImGui::LogToBuffer();
            render();
            CHECK(std::string(GImGui->LogBuffer.c_str()).find(title) != std::string::npos);
            ImGui::LogFinish();
            for (ImGuiWindow* window : GImGui->Windows)
                if (window->LastFrameActive == ImGui::GetFrameCount() &&
                    std::strstr(window->Name, "##empty_state")) actionId = window->GetID(action);
        }, ImVec2(520, 700));
        CHECK(actionId != 0);
        ImGui::ActivateItemByID(actionId);
        featureFrame(render, ImVec2(520, 700));
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    std::snprintf(communications.filter_, sizeof(communications.filter_), "missing");
    reset([&] { communications.renderProcesses(ctx); }, "No matching processes", "Clear filter");
    CHECK(communications.filter_[0] == '\0' && communications.procs_.size() == 1);
    communications.connShowV4_ = false;
    std::snprintf(communications.connFilter_, sizeof(communications.connFilter_), "missing");
    reset([&] { communications.renderConnections(ctx); }, "No matching endpoints", "Reset filters");
    CHECK(communications.connFilter_[0] == '\0' && communications.connShowV4_ &&
          communications.connShowV6_ && communications.connShowTcp_ && communications.connShowUdp_);
    CHECK(communications.conns_.size() == 1);
    history.activeOnly_ = history.tcpOnly_ = true;
    std::snprintf(history.filter_, sizeof(history.filter_), "missing");
    reset([&] { history.render(ctx); }, "No matching connections", "Reset filters");
    CHECK(history.filter_[0] == '\0' && !history.activeOnly_ && !history.tcpOnly_ && !history.attachedOnly_);
    CHECK(history.log_.size() == 1 && !history.auto_ && !history.pollRunning_.load());
}

static void checkProjectsProductionUi() { ds::ProjectsUiFixtureAccess::checkProjectsProductionUi(); }

void ds::ProjectsUiFixtureAccess::checkProjectsProductionUi() {
    AppContext ctx;
    ProjectsTab tab;
    tab.loaded_ = true;
    tab.lastSeenHash_ = ctx.staticProject().hash;
    RecentEntry entry;
    entry.hash = 123;
    entry.name = "firmware##literal-name.bin";
    entry.path = "C:\\Analyses\\reference-images\\firmware-investigation\\September\\firmware##literal-name.bin";
    entry.arch = "x64";
    tab.recents_.push_back(entry);
    tab.selectedHash_ = entry.hash;
    tab.selectedHashValid_ = true;
    std::snprintf(tab.filter_, sizeof(tab.filter_), "no-match");
    for (const auto palette : {theme::ThemeId::Midnight, theme::ThemeId::Light, theme::ThemeId::Axiom}) {
        theme::ApplyTheme(palette);
        for (const ImVec2 size : {ImVec2(520, 700), ImVec2(1200, 800)}) {
            for (int i = 0; i < 3; ++i) featureFrame([&] { tab.render(ctx); }, size);
            featureFrame([&] {
                ImGui::LogToBuffer();
                tab.render(ctx);
                const std::string text = ImGui::GetCurrentContext()->LogBuffer.c_str();
                CHECK(text.find("No matching projects") != std::string::npos);
                CHECK(text.find("hidden by your search") != std::string::npos);
                CHECK(text.find("firmware##literal-name.bin") != std::string::npos);
                ImGui::LogFinish();
            }, size);
            for (ImGuiWindow* window : GImGui->Windows) {
                if (window->LastFrameActive == ImGui::GetFrameCount() &&
                    (std::strstr(window->Name, "proj_detail") || std::strstr(window->Name, "proj_list")))
                    CHECK(window->ScrollMax.x <= 1.0f);
            }
        }
    }
    theme::ApplyTheme(theme::ThemeId::Midnight);
}

static void checkGmlMemoryToolsHandoff() { ds::MemoryToolsUiFixtureAccess::checkGmlMemoryToolsHandoff(); }

void ds::MemoryToolsUiFixtureAccess::checkGmlMemoryToolsHandoff() {
    GmlHelperNumericSlot slot;
    slot.kind = GmlNumericKind::Real;
    slot.value.payload = std::bit_cast<uint64_t>(100.0);
    MemoryScanValue preset;
    uint32_t width = 0;
    CHECK(BuildGmlMemoryScanPreset(slot, preset, width));
    CHECK(width == 8 && preset.type == MemoryValueType::Float64);
    CHECK(preset.bytes.size() == 8 && FormatMemoryScanValue(preset) == "100");

    slot.kind = GmlNumericKind::Int32;
    slot.value.payload = static_cast<uint32_t>(static_cast<int32_t>(-123));
    CHECK(BuildGmlMemoryScanPreset(slot, preset, width));
    CHECK(width == 4 && preset.type == MemoryValueType::Int32);
    CHECK(FormatMemoryScanValue(preset) == "-123");

    slot.kind = GmlNumericKind::Int64;
    slot.value.payload = static_cast<uint64_t>(-INT64_C(9007199254740993));
    CHECK(BuildGmlMemoryScanPreset(slot, preset, width));
    CHECK(width == 8 && preset.type == MemoryValueType::Int64);
    CHECK(FormatMemoryScanValue(preset) == "-9007199254740993");

    slot.kind = GmlNumericKind::Boolean;
    slot.value.payload = std::bit_cast<uint64_t>(1.0);
    CHECK(BuildGmlMemoryScanPreset(slot, preset, width));
    CHECK(width == 8 && preset.type == MemoryValueType::Float64);
    CHECK(FormatMemoryScanValue(preset) == "1");

    slot.kind = GmlNumericKind::None;
    CHECK(!BuildGmlMemoryScanPreset(slot, preset, width));
    CHECK(width == 1 && !preset.valid());

    AppContext ctx;
    MemoryToolsTab tab;
    MemoryToolsTab::TargetToken target;
    target.source = MemoryToolsTab::TargetSource::Debugger;
    target.pid = 44;
    target.generation = 9;

    // Plain Inspect only changes viewer navigation/selection. Existing scanner
    // inputs and scope remain untouched.
    tab.valueKind_ = 3;
    tab.signedIntegers_ = false;
    tab.scanMode_ = static_cast<int>(MemoryScanMode::NotEqual);
    std::snprintf(tab.scanValue_, sizeof(tab.scanValue_), "%s", "unchanged");
    std::snprintf(tab.scanStart_, sizeof(tab.scanStart_), "%s", "1111");
    std::snprintf(tab.scanEnd_, sizeof(tab.scanEnd_), "%s", "2222");
    CHECK(ctx.openMemoryToolsAt(RuntimeVA{0x123f}, {target.pid, target.generation}, 8));
    CHECK(ctx.requestedMemory.pending && !ctx.requestedMemory.prepareScan);
    CHECK(ctx.requestedMemory.target.pid == target.pid &&
          ctx.requestedMemory.target.sessionGeneration == target.generation);
    tab.consumeMemoryRequest(ctx, target);
    CHECK(!ctx.requestedMemory.pending);
    CHECK(tab.viewBase_ == 0x1230 && tab.viewSelectionBegin_ == 15 &&
          tab.viewSelectionEnd_ == 22);
    CHECK(tab.valueKind_ == 3 && !tab.signedIntegers_ &&
          tab.scanMode_ == static_cast<int>(MemoryScanMode::NotEqual));
    CHECK(std::strcmp(tab.scanValue_, "unchanged") == 0);
    CHECK(std::strcmp(tab.scanStart_, "1111") == 0 &&
          std::strcmp(tab.scanEnd_, "2222") == 0);

    CHECK(!ctx.openMemoryToolsAt(RuntimeVA{0}, {}));
    CHECK(!ctx.requestedMemory.pending && tab.viewBase_ == 0x1230);
    CHECK(ctx.openMemoryToolsAt(RuntimeVA{0}, {target.pid, target.generation}));
    // A refused request cannot overwrite an already queued, owned destination.
    CHECK(!ctx.openMemoryToolsAt(RuntimeVA{0xdead}, {target.pid, 0}));
    CHECK(ctx.requestedMemory.address == RuntimeVA{0});
    tab.consumeMemoryRequest(ctx, target);
    CHECK(tab.viewBase_ == 0 && tab.viewSelectionBegin_ == 0 && tab.viewSelectionEnd_ == 0);
    CHECK(std::strcmp(tab.scanValue_, "unchanged") == 0);
    CHECK(ctx.openMemoryToolsAt(RuntimeVA{0x5000}, {target.pid, target.generation + 1}));
    tab.consumeMemoryRequest(ctx, target);
    CHECK(!ctx.requestedMemory.pending && tab.viewBase_ == 0);
    // Malformed direct records cannot select an ambient debugger/passive target.
    ctx.requestedMemory.pending = true;
    ctx.requestedMemory.address = RuntimeVA{0x5000};
    tab.consumeMemoryRequest(ctx, target);
    CHECK(!ctx.requestedMemory.pending && tab.viewBase_ == 0);

    // Explicit preparation replaces only scan shape/value, retaining scope and
    // waiting for the analyst to press First scan.
    slot.kind = GmlNumericKind::Real;
    slot.value.payload = std::bit_cast<uint64_t>(100.0);
    CHECK(BuildGmlMemoryScanPreset(slot, preset, width));
    tab.firstScanDone_ = true;
    tab.floatTolerance_ = true;
    ctx.prepareMemoryToolsScanAt(RuntimeVA{0x2008}, {target.pid, target.generation},
                                 preset, width);
    CHECK(ctx.requestedMemory.pending && ctx.requestedMemory.prepareScan);
    tab.consumeMemoryRequest(ctx, target);
    CHECK(!ctx.requestedMemory.pending && !tab.firstScanDone_ &&
          !tab.scanRunning_.load());
    CHECK(tab.valueKind_ == 5 && !tab.signedIntegers_ && !tab.scanHex_ &&
          tab.scanMode_ == static_cast<int>(MemoryScanMode::Exact));
    CHECK(std::strcmp(tab.scanValue_, "100") == 0 && tab.alignment_ == 1 &&
          !tab.floatTolerance_);
    CHECK(std::strcmp(tab.scanStart_, "1111") == 0 &&
          std::strcmp(tab.scanEnd_, "2222") == 0);
    CHECK(tab.viewBase_ == 0x2000 && tab.viewSelectionBegin_ == 8 &&
          tab.viewSelectionEnd_ == 15);

    // A delayed preset cannot affect another debugger attachment.
    const int retainedKind = tab.valueKind_;
    const uint64_t retainedBase = tab.viewBase_;
    ctx.prepareMemoryToolsScanAt(RuntimeVA{0x4000}, {55, 10}, preset, width);
    tab.consumeMemoryRequest(ctx, target);
    CHECK(!ctx.requestedMemory.pending && tab.valueKind_ == retainedKind &&
          tab.viewBase_ == retainedBase);
    CHECK(tab.targetStatus_.find("expired") != std::string::npos);
}

static void checkMemoryViewerProductionUi() { ds::MemoryToolsUiFixtureAccess::checkMemoryViewerProductionUi(); }

void ds::MemoryToolsUiFixtureAccess::checkMemoryViewerProductionUi() {
    AppContext ctx;
    MemoryToolsTab tab;
    // The last byte of the address space remains a selectable byte, without
    // wrapping the grid or allowing an overflowing multi-byte selection.
    tab.navigateViewer(UINT64_MAX, true, 8);
    CHECK(tab.viewBase_ == UINT64_MAX - 255 && tab.viewSelectionBegin_ == 255 &&
          tab.viewSelectionEnd_ == 255);
    CHECK(!tab.viewerRangeReadable(-1, 1) && !tab.viewerRangeReadable(255, 2));
    tab.lastTarget_.source = MemoryToolsTab::TargetSource::Debugger;
    tab.lastTarget_.pid = 1; tab.lastTarget_.generation = 1; tab.lastTarget_.is32 = true;
    tab.navigateViewer(UINT32_MAX, true, 8);
    CHECK(tab.viewBase_ == UINT32_MAX - 255 && tab.viewSelectionBegin_ == 255 &&
          tab.viewSelectionEnd_ == 255);
    const size_t historySize = tab.viewHistory_.size();
    tab.navigateViewer(uint64_t{UINT32_MAX} + 1);
    CHECK(tab.viewBase_ == UINT32_MAX - 255 && tab.viewHistory_.size() == historySize);
    tab.lastTarget_ = {};
    for (uint64_t i = 0; i < 300; ++i) tab.navigateViewer(0x1000 + i * 0x100, true, 4);
    CHECK(tab.viewHistory_.size() == 256 && tab.viewHistoryIndex_ == 255);
    CHECK(tab.viewHistory_.back().selectionBytes == 4);
    std::snprintf(tab.viewEdit_, sizeof(tab.viewEdit_), "AA BB CC DD");
    tab.selectViewerByte(7, true);
    CHECK(tab.viewEdit_[0] == '\0');
    CHECK(tab.viewHistory_.back().selectionBytes == 8);
    tab.viewHistoryIndex_ -= 2;
    tab.navigateViewer(0x1234, true, 2);
    CHECK(tab.viewHistoryIndex_ == tab.viewHistory_.size() - 1);
    CHECK(tab.viewHistory_.back().address == 0x1234);

    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const size_t page = info.dwPageSize;
    auto* allocation = static_cast<uint8_t*>(VirtualAlloc(nullptr, page * 2,
        MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    CHECK(allocation != nullptr);
    if (!allocation) return;
    allocation[page] = 10;
    allocation[page + 4] = 'A';
    allocation[page + 5] = 'B';
    DWORD oldProtection = 0;
    CHECK(VirtualProtect(allocation, page, PAGE_NOACCESS, &oldProtection));
    std::string error;
    CHECK(tab.passive_.open(GetCurrentProcessId(), {false, true}, &error));
    tab.targetSource_ = MemoryToolsTab::TargetSource::Passive;
    auto target = tab.currentTarget(ctx);
    CHECK(target.valid() && !target.canWrite);
    // Passive selection must never acquire a native breakpoint or manufacture
    // a debugger owner. The capture page explains the necessary handoff.
    featureFrame([&] {
        ImGui::LogToBuffer();
        tab.renderAccessCapture(ctx, target);
        const std::string text = GImGui->LogBuffer.c_str();
        CHECK(text.find("Find what changes a value") != std::string::npos);
        CHECK(text.find("Communications") != std::string::npos);
        ImGui::LogFinish();
        tab.requestAccessCapture(ctx, target, 0x1000, 4, false);
    });
    CHECK(ctx.debug.memoryAccessCaptureSnapshot().state == MemoryAccessCaptureState::None);
    tab.handleTargetTransition(target);
    tab.navigateViewer(reinterpret_cast<uint64_t>(allocation + page - 128), true, 256);
    featureFrame([&] { tab.refreshViewer(ctx, target, true); });
    CHECK(tab.viewBytesRead_ == 128);
    CHECK(!tab.viewerRangeReadable(0, 1) && !tab.viewerRangeReadable(127, 2));
    CHECK(tab.viewerRangeReadable(128, 128));
    CHECK(!tab.viewerSelectionText(false).size());
    const std::string pattern = tab.viewerSelectionText(true);
    CHECK(pattern.starts_with("?? ?? ??") && pattern.find("0A 00 00 00 41 42") != std::string::npos);
    CHECK(!tab.viewStatus_.empty());

    tab.selectViewerByte(128, false);
    tab.selectViewerByte(131, true);
    CHECK(tab.viewerSelectionText(false) == "0A 00 00 00");
    tab.viewWildcard_[129] = 1;
    CHECK(tab.viewerSelectionText(true) == "0A ?? 00 00");
    CHECK(tab.viewerSelectionText(false) == "0A 00 00 00");
    tab.selectViewerByte(132, false); tab.selectViewerByte(134, true);
    CHECK(tab.viewerSelectionText(false, true) == "AB.");
    tab.selectViewerByte(128, false); tab.selectViewerByte(131, true);
    tab.viewAutoRefresh_ = false;
    for (const auto palette : {theme::ThemeId::Midnight, theme::ThemeId::Light, theme::ThemeId::Axiom}) {
        theme::ApplyTheme(palette);
        for (const ImVec2 size : {ImVec2(520, 700), ImVec2(1200, 800)}) {
            for (int i = 0; i < 3; ++i)
                featureFrame([&] { tab.renderHexViewer(ctx, target); }, size);
            featureFrame([&] {
                ImGui::LogToBuffer();
                tab.renderHexViewer(ctx, target);
                const std::string text = ImGui::GetCurrentContext()->LogBuffer.c_str();
                CHECK(text.find("128/256 bytes readable") != std::string::npos);
                CHECK(text.find("Value at selection") != std::string::npos);
                CHECK(text.find("little-endian") != std::string::npos);
                CHECK(text.find("10") != std::string::npos);
                CHECK(text.find("Find writes") != std::string::npos && text.find("Find accesses") != std::string::npos);
                ImGui::LogFinish();
            }, size);
        }
    }
    // Exercise the actual focused-grid shortcut path, including a manually
    // wildcarded byte, rather than only calling its formatter directly.
    featureFrame([&] {
        tab.renderHexViewer(ctx, target);
        for (ImGuiWindow* window : GImGui->Windows)
            if (window->LastFrameActive == ImGui::GetFrameCount() &&
                std::strstr(window->Name, "memory_hex_grid")) ImGui::FocusWindow(window);
    });
    ImGuiIO& io = ImGui::GetIO();
    io.AddKeyEvent(ImGuiMod_Ctrl, true);
    io.AddKeyEvent(ImGuiKey_C, true);
    featureFrame([&] { tab.renderHexViewer(ctx, target); });
    CHECK(std::string(ImGui::GetClipboardText()) == "0A 00 00 00");
    io.AddKeyEvent(ImGuiKey_C, false);
    featureFrame([&] { tab.renderHexViewer(ctx, target); });
    io.AddKeyEvent(ImGuiMod_Shift, true);
    io.AddKeyEvent(ImGuiKey_C, true);
    featureFrame([&] { tab.renderHexViewer(ctx, target); });
    CHECK(std::string(ImGui::GetClipboardText()) == "0A ?? 00 00");
    io.AddKeyEvent(ImGuiKey_C, false);
    io.AddKeyEvent(ImGuiMod_Ctrl, false);
    io.AddKeyEvent(ImGuiMod_Shift, false);
    featureFrame([&] { tab.renderHexViewer(ctx, target); });
    // Newly readable bytes never inherit a zero-filled previous sample as
    // evidence of a change. Previously readable bytes keep a real baseline.
    CHECK(VirtualProtect(allocation, page, PAGE_READWRITE, &oldProtection));
    allocation[page - 128] = 9;
    allocation[page] = 11;
    featureFrame([&] { tab.refreshViewer(ctx, target, true); });
    CHECK(tab.viewBytesRead_ == 256 && tab.viewValid_[0] && !tab.viewPreviousValid_[0]);
    CHECK(tab.viewPreviousValid_[128] && tab.viewPrevious_[128] == 10 &&
          tab.viewBytes_[128] == 11);
    tab.passive_.close();
    featureFrame([&] { tab.refreshViewer(ctx, target, true); });
    CHECK(tab.viewBytesRead_ == 0 && !tab.viewerRangeReadable(128, 4));
    CHECK(tab.viewerSelectionText(false).empty());
    tab.handleTargetTransition({});
    CHECK(tab.viewHistory_.empty() && tab.viewEdit_[0] == '\0' &&
          !tab.viewBaseValid_ && !tab.viewWildcard_[129]);
    VirtualFree(allocation, 0, MEM_RELEASE);
    theme::ApplyTheme(theme::ThemeId::Midnight);
}

namespace ds::debugger_detail {
struct LifecycleTestAccess {
    static DebugTargetIdentity beginAuthoredMemoryCapture(Debugger& debugger) {
        const DebugTargetIdentity owner{GetCurrentProcessId(), 70001};
        std::scoped_lock lock(debugger.mtx_, debugger.hProcMtx_);
        debugger.pid_ = owner.pid; debugger.sessionGeneration_ = owner.sessionGeneration;
        debugger.state_ = DbgState::Paused; debugger.activeTid_ = debugger.tid_ = 101;
        // A borrowed pseudo-handle admits read-only identity checks in rendering.
        // It is never an owned process handle and is reset before destruction.
        debugger.hProcessShared_.store(GetCurrentProcess());
        debugger.hProcessIdentity_ = owner;
        auto& capture = debugger.memoryAccessCapture_;
        capture = {}; capture.target = owner; capture.token = 1;
        capture.address = 0x1234017c; capture.size = 4;
        capture.state = MemoryAccessCaptureState::Armed;
        capture.status = "Authored visual fixture: these records demonstrate the UI, not observed gameplay. No debugger is attached.";
        MemoryAccessRecord record;
        record.sequence = 1; record.tid = 101; record.stopRip = 0x45d896;
        record.moduleBase = 0x400000; record.moduleGeneration = 1;
        record.moduleName = "popcapgame1.exe (authored example)";
        record.evidence = MemoryAccessInstructionEvidence::ObservedStep;
        record.previousIsInstructionBefore = true;
        record.previous.validMask = record.current.validMask = 0x0f;
        record.previous.bytes[0] = 2; record.current.bytes[0] = 3;
        MemoryAccessInstruction instruction;
        instruction.address = 0x45d88f; instruction.length = 7;
        instruction.bytes = {0x01,0x8c,0x86,0x7c,0x01,0,0};
        instruction.text = "add [esi+eax*4+0x17c], ecx";
        record.instructions.push_back(instruction);
        capture.records.push_back(record);
        record.sequence = 2; record.hits = 7; record.stopRip = 0x45d916;
        record.evidence = MemoryAccessInstructionEvidence::BackwardCandidate;
        record.previousIsInstructionBefore = false;
        record.instructions[0].address = 0x45d90f;
        record.callerValid = true; record.callerContinuation = 0x418020;
        record.callerName = "Authored caller continuation";
        record.callerModuleBase = 0x400000; record.callerModuleGeneration = 1;
        capture.records.push_back(record);
        record.sequence = 3; record.hits = 1; record.tid = 202; record.stopRip = 0x46a010;
        record.evidence = MemoryAccessInstructionEvidence::Unresolved;
        record.instructions.clear(); record.callerValid = false;
        record.previous.validMask = 0; record.current.bytes[0] = 6;
        capture.records.push_back(record);
        capture.totalHits = 9; capture.revision = 1;
        return owner;
    }
    static void endAuthoredMemoryCapture(Debugger& debugger) {
        std::scoped_lock lock(debugger.mtx_, debugger.hProcMtx_);
        debugger.hProcessShared_.store(nullptr); debugger.hProcessIdentity_ = {};
        debugger.state_ = DbgState::Detached; debugger.pid_ = debugger.activeTid_ = debugger.tid_ = 0;
        debugger.sessionGeneration_ = 0; debugger.memoryAccessCapture_ = {};
    }
    static void checkLiveExportCatalog(const std::string& path);
    static void scannerTarget(Debugger& debugger, const std::optional<OwnedModuleReadIdentity>& owner) {
        // This fixture observes only its own readable allocation. No target,
        // debug-event thread, native command or borrowed external handle exists.
        std::lock_guard stateLock(debugger.mtx_);
        std::lock_guard processLock(debugger.hProcMtx_);
        debugger.dbgModules_.clear();
        debugger.hProcess_ = debugger.hProcessShared_ = owner ? GetCurrentProcess() : nullptr;
        debugger.hProcessIdentity_ = owner ? owner->target : DebugTargetIdentity{};
        debugger.pid_ = owner ? owner->target.pid : 0;
        debugger.sessionGeneration_ = owner ? owner->target.sessionGeneration : 0;
        debugger.state_ = owner ? DbgState::Running : DbgState::Detached;
        if (owner) {
            DbgModule module; module.base = owner->base.value(); module.size = owner->size;
            module.loadGeneration = owner->loadGeneration;
            debugger.dbgModules_.push_back(std::move(module));
        }
    }
    static void checkMemoryToolsCommandReceipts() {
        AppContext ctx;
        auto& debugger = ctx.debug;
        auto writeRegister=[&](DebugPauseIdentity pause,std::string_view name,uint64_t value) {
            return ds::test::CompleteRegister(debugger,ds::test::RegisterRequest(debugger,pause,name,value),nullptr,
                [&]{debugger.serviceRegisterCommands(pause.controlEpoch);});
        };
        DWORD tid = 0;
        HANDLE thread = CreateThread(nullptr,0,[](LPVOID)->DWORD { return 0; },nullptr,CREATE_SUSPENDED,&tid);
        auto* bytes = static_cast<uint8_t*>(VirtualAlloc(nullptr,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE));
        CHECK(thread && bytes);
        if (!thread || !bytes) {
            if (thread) { ResumeThread(thread); WaitForSingleObject(thread,5000); CloseHandle(thread); }
            if (bytes) VirtualFree(bytes,0,MEM_RELEASE);
            return;
        }
        const DebugTargetIdentity identity{GetCurrentProcessId(),17};
        {
            std::lock_guard lock(debugger.mtx_); std::lock_guard processLock(debugger.hProcMtx_);
            debugger.hProcess_ = debugger.hProcessShared_ = GetCurrentProcess(); debugger.hProcessIdentity_ = identity;
            debugger.pid_ = identity.pid; debugger.sessionGeneration_ = identity.sessionGeneration;
            debugger.controlEpoch_ = 23; debugger.stopGeneration_ = 29; debugger.state_ = DbgState::Paused;
            debugger.tid_ = debugger.activeTid_ = tid; debugger.threadHandles_.push_back({tid,thread,31});
            debugger.threadList_.push_back({tid,0,false,31});
        }
        DebugHeldStopIdentity held;
        { std::lock_guard lock(debugger.mtx_); held = debugger.heldStopIdentityLocked(); }
        const auto selection = debugger.submit(DebugThreadRequest{{identity,23},{identity,tid,31},DebugThreadOperation::Select,held});
        CHECK(selection); debugger.serviceThreadCommands(23);
        CHECK(debugger.observe(selection.id).outcome == DebugCommandOutcome::Succeeded);
        auto frame = debugger.snapshot(); ctx.frameDebugSnapshot = &frame;
        {
            MemoryToolsTab tab;
            const auto target = tab.currentTarget(ctx); tab.handleTargetTransition(target);
            CHECK(target.valid() && target.controlEpoch == 23 && target.pause.valid());
            const auto address = reinterpret_cast<uint64_t>(bytes);
            std::string error;
            auto waitFor = [&](auto condition) {
                for (int elapsed = 0; elapsed < 5000; elapsed += 5) { if (condition()) return true; Sleep(5); }
                return false;
            };
            bytes[0] = 0x90;
            CHECK(tab.queueDebuggerWrite(ctx,target,address,{0x11},false,0,0,error));
            const auto first = tab.pendingMemoryWrites_[0]->command;
            CHECK(bytes[0] == 0x90 && debugger.observe(first).phase == DebugCommandPhase::Queued);
            featureFrame([&] { tab.pumpMemoryWrites(ctx,target); });
            CHECK(tab.manualWriteStatus_ == "Write queued." && bytes[0] == 0x90);
            debugger.serviceMemoryCommands(23);
            featureFrame([&] { tab.pumpMemoryWrites(ctx,target); });
            CHECK(bytes[0] == 0x11 && tab.manualWriteStatus_ == "Verified write applied." && !tab.pendingMemoryWrites_[0]);

            // Session scan artifacts survive Continue/Step and can refine the
            // same candidate when the process changes its value and stops again.
            MemoryScanConfig initial; initial.type = MemoryValueType::UInt8; initial.mode = MemoryScanMode::UnknownInitial;
            tab.scanSnapshot_ = std::make_shared<MemoryScanSnapshot>();
            CHECK(tab.scanSnapshot_->appendInitialChunk(initial,address,bytes,1));
            const auto scanOwner = tab.scanSnapshot_; const auto scanEpoch = tab.scanEpoch_;
            tab.firstScanDone_ = true; tab.scanShape_ = initial;
            tab.valueKind_ = 0; tab.signedIntegers_ = false; tab.scanMode_ = static_cast<int>(MemoryScanMode::Changed);
            auto running = target; ++running.controlEpoch; running.pause = {}; running.paused = false;
            tab.handleTargetTransition(running);
            CHECK(tab.scanSnapshot_ == scanOwner && tab.firstScanDone_ && tab.scanEpoch_ == scanEpoch);
            bytes[0] = 0x12; tab.handleTargetTransition(target);
            tab.nextScan(ctx,target);
            CHECK(waitFor([&] { return !tab.scanRunning_.load(); })); tab.pumpScanCompletion();
            CHECK(tab.firstScanDone_ && tab.scanSnapshot_ && tab.scanSnapshot_->candidateCount() == 1 &&
                tab.scanSnapshot_->page(0,1).matches.front().bytes.front() == 0x12);
            bytes[0] = 0x11;

            MemoryToolsTab::TableRow row;
            row.id = 31; row.record.enabled = true; row.absoluteOwner = target;
            row.record.address.absoluteAddress = address; row.record.type = MemoryValueType::UInt8;
            row.record.desiredValueText = "34"; row.writeAttempt = 1;
            tab.table_.push_back(std::move(row));
            CHECK(tab.queueDebuggerWrite(ctx,target,address,{0x22},false,31,1,error));
            const auto staleDraft = tab.pendingMemoryWrites_[0]->command;
            ++tab.table_[0].writeAttempt; tab.table_[0].status = "new draft";
            featureFrame([&] { tab.pumpMemoryWrites(ctx,target); });
            CHECK(debugger.observe(staleDraft).effect == DebugCommandEffect::Unchanged && bytes[0] == 0x11);
            CHECK(tab.table_[0].status == "new draft" && !tab.table_[0].writeOk);
            CHECK(tab.queueDebuggerWrite(ctx,target,address,{0x33},false,0,0,error));
            const auto staleTarget = tab.pendingMemoryWrites_[0]->command;
            auto replaced = target; ++replaced.generation;
            featureFrame([&] { tab.pumpMemoryWrites(ctx,replaced); });
            CHECK(debugger.observe(staleTarget).effect == DebugCommandEffect::Unchanged && bytes[0] == 0x11);
            for (unsigned variant = 0; variant != 4; ++variant) {
                CHECK(tab.queueDebuggerWrite(ctx,target,address,{0x33},false,0,0,error));
                const auto stalePause = tab.pendingMemoryWrites_[0]->command;
                auto changed = target;
                if (variant == 0) ++changed.controlEpoch;
                if (variant == 1) ++changed.pause.stopGeneration;
                if (variant == 2) ++changed.pause.tid;
                if (variant == 3) ++changed.pause.rip;
                featureFrame([&] { tab.pumpMemoryWrites(ctx,changed); });
                CHECK(debugger.observe(stalePause).terminal() && debugger.observe(stalePause).effect == DebugCommandEffect::Unchanged &&
                    bytes[0] == 0x11 && !tab.pendingMemoryWrites_[0]);
            }
            // Receipt completion can precede UI adoption: a replaced module
            // cannot borrow the old row's verified effect at the same pause.
            DbgModule module; module.base = address; module.size = 4096; module.loadGeneration = 7;
            { std::lock_guard lock(debugger.mtx_); debugger.dbgModules_.push_back(module); }
            frame = debugger.snapshot();
            tab.table_[0].resolutionModule = DebugMemoryModuleIdentity{RuntimeVA{address},4096,7};
            CHECK(tab.queueDebuggerWrite(ctx,target,address,{0x22},false,31,tab.table_[0].writeAttempt,error));
            const auto oldModule = tab.pendingMemoryWrites_[0]->command;
            debugger.serviceMemoryCommands(23);
            CHECK(debugger.observe(oldModule).effect == DebugCommandEffect::VerifiedCommitted && bytes[0] == 0x22);
            { std::lock_guard lock(debugger.mtx_); ++debugger.dbgModules_.back().loadGeneration; }
            frame = debugger.snapshot(); tab.table_[0].writeOk = false;
            featureFrame([&] { tab.pumpMemoryWrites(ctx,target); });
            CHECK(!tab.table_[0].writeOk && tab.table_[0].status == "Write observation retired after owner change." && !tab.pendingMemoryWrites_[0]);
            { std::lock_guard lock(debugger.mtx_); debugger.dbgModules_.pop_back(); }
            frame = debugger.snapshot(); tab.table_[0].resolutionModule.reset(); bytes[0] = 0x11;
            for (size_t i = 0; i < tab.pendingMemoryWrites_.size(); ++i)
                CHECK(tab.queueDebuggerWrite(ctx,target,address,{0x44},false,0,0,error));
            CHECK(!tab.queueDebuggerWrite(ctx,target,address,{0x55},false,0,0,error));
            tab.retireMemoryWrites();
            CHECK(bytes[0] == 0x11);
            { std::lock_guard lock(debugger.mtx_); CHECK(debugger.pendingMemoryCommands_.empty() && !debugger.activeMemoryCommand_); }

            tab.table_[0].record.freezeMode = MemoryFreezeMode::Constant;
            tab.table_[0].record.freezeActive = true;
            tab.publishFreezePlan(ctx,target);
            DebugCommandId freezing = 0;
            CHECK(waitFor([&] { std::lock_guard lock(tab.freezeMutex_); freezing = tab.freezeCommand_; return freezing != 0; }));
            MemoryToolsTab::FreezePlan collision;
            uint64_t sameFingerprint = 0, priorPlanRevision = 0;
            { std::lock_guard lock(tab.freezeMutex_); collision = tab.freezePlan_; sameFingerprint = tab.freezePlanFingerprint_; priorPlanRevision = tab.freezePlanRevision_; }
            collision.rows.front().record.desiredValueText = "35";
            tab.publishFreezePlan(std::move(collision),sameFingerprint);
            CHECK(tab.freezePlanRevision_ != priorPlanRevision && debugger.observe(freezing).terminal() &&
                debugger.observe(freezing).effect == DebugCommandEffect::Unchanged && bytes[0] == 0x11);
            tab.table_[0].record.freezeActive = false;
            tab.publishFreezePlan(ctx,target); // exact queued ID is cancelled on plan retirement
            CHECK(debugger.observe(freezing).terminal() && debugger.observe(freezing).effect == DebugCommandEffect::Unchanged);
            CHECK(bytes[0] == 0x11);
            CHECK(waitFor([&] { std::lock_guard lock(tab.freezeMutex_); return tab.freezeCommand_ == 0; }));
            tab.table_[0].record.freezeActive = true;
            tab.publishFreezePlan(ctx,target);
            CHECK(waitFor([&] { std::lock_guard lock(tab.freezeMutex_); freezing = tab.freezeCommand_; return freezing != 0; }));
            debugger.serviceMemoryCommands(23);
            CHECK(waitFor([&] { std::lock_guard lock(tab.freezeMutex_); return tab.freezeCompletionReady_ &&
                tab.freezeCompletion_.revision == tab.freezePlanRevision_ && !tab.freezeCompletion_.rows.empty() && tab.freezeCompletion_.rows[0].wrote; }));
            tab.pumpFreezeCompletion(ctx);
            CHECK(bytes[0] == 34 && tab.table_[0].writeOk && tab.table_[0].status == "Verified write applied.");
            tab.table_[0].record.freezeActive = false; tab.publishFreezePlan(ctx,target);
        } // worker and pending UI owners retire before their debugger lifetime
        {
            class WorkflowDecoder final : public IDisassembler {
            public:
                Engine engine() const override { return Engine::Zydis; }
                const char* engineName() const override { return "memory-workflow-test"; }
                bool decodeOne(const uint8_t*,size_t,uint64_t,Instruction&) override { return false; }
                std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t) override { return {}; }
            };
            DocumentContext::DecoderFactory factory = [](const DecoderConfig&) { return std::make_unique<WorkflowDecoder>(); };
            DocumentContext document(DocumentId{171},"native-file-workflow",factory);
            DocumentContext other(DocumentId{172},"other-document",factory);
            auto load = [&](DocumentContext& destination) {
                BinaryFile image; CHECK(image.loadFromMemory(std::vector<uint8_t>(64,0x90),0,"native-file-workflow"));
                ProjectState project; project.hash = image.contentHash();
                CHECK(destination.replaceImage(std::move(image),std::move(project),Engine::Zydis,Arch::X64,DocumentInstallPersistence::Ephemeral));
            };
            load(document); load(other); bytes[0] = 0x34;
            auto prepare = [&](uint8_t value) {
                auto file = document.preparePatchEdit(document.editTicket(),UpsertDocumentPatch{ImageVA{0},0,{value}},"native-file-write");
                DebugMemoryWriteRequest native{debugger.snapshot().pauseIdentity(),DebugMemoryWritePolicy::Provisional,
                    {{RuntimeVA{reinterpret_cast<uint64_t>(bytes)},{value},false,std::vector<uint8_t>{bytes[0]}}}};
                return std::make_unique<LivePatchWorkflow>(debugger,document.id(),std::move(file),std::move(native));
            };
            auto workflow = prepare(0x11);
            CHECK(workflow->start());
            CHECK(bytes[0] == 0x34 && document.binary().bytes()[0] == 0x90);
            debugger.serviceMemoryCommands(23);
            CHECK(bytes[0] == 0x11 && document.binary().bytes()[0] == 0x90);
            workflow->poll(&document);
            CHECK(workflow->filePublished() && document.binary().bytes()[0] == 0x11 && !workflow->receipt().terminal());
            debugger.serviceMemoryCommands(23); workflow->poll(&document);
            CHECK(workflow->receipt().terminal() && workflow->receipt().effect == DebugCommandEffect::VerifiedCommitted &&
                workflow->receipt().memoryResult->filePublicationApplied && document.projectUndoCount() == 1);
            workflow->poll(&document); CHECK(document.projectUndoCount() == 1); // one publication/one history edit

            workflow = prepare(0x22); CHECK(workflow->start()); debugger.serviceMemoryCommands(23);
            CHECK(document.editAnnotations(document.editTicket(),SetDocumentComment{ImageVA{0},"newer owner edit"},"comment").applied());
            workflow->poll(&document);
            CHECK(!workflow->filePublished() && workflow->decisionError() == DebugCommandError::PublicationRejected);
            debugger.serviceMemoryCommands(23); workflow->poll(&document);
            CHECK(workflow->receipt().effect == DebugCommandEffect::VerifiedRestored && bytes[0] == 0x11 &&
                document.binary().bytes()[0] == 0x11 && document.projectUndoCount() == 2);

            workflow = prepare(0x33); CHECK(workflow->start()); debugger.serviceMemoryCommands(23);
            const auto abandoned = workflow->command(); workflow.reset();
            debugger.serviceMemoryCommands(23);
            CHECK(debugger.observe(abandoned).effect == DebugCommandEffect::VerifiedRestored &&
                bytes[0] == 0x11 && document.binary().bytes()[0] == 0x11);

            workflow = prepare(0x44); CHECK(workflow->start()); workflow->poll(&other);
            CHECK(workflow->retired() && workflow->receipt().effect == DebugCommandEffect::Unchanged &&
                !workflow->filePublished() && other.binary().bytes()[0] == 0x90);

            workflow = prepare(0x55); CHECK(workflow->start()); debugger.serviceMemoryCommands(23);
            workflow->poll(&document); CHECK(workflow->filePublished());
            const auto claimed = workflow->command(); workflow.reset();
            debugger.serviceMemoryCommands(23);
            CHECK(debugger.observe(claimed).effect == DebugCommandEffect::VerifiedCommitted &&
                bytes[0] == 0x55 && document.binary().bytes()[0] == 0x55);
        }
        {
            BinaryViewTab stackView(ctx.staticDocumentId());
            frame = debugger.snapshot();
            const auto originalStackPointer = frame.regs.rsp;
            stackView.frameSnap_ = &frame;
            const auto address = RuntimeVA{reinterpret_cast<uint64_t>(bytes)};
            auto draft = [&](RuntimeVA location, const char* input) {
                stackView.stackWrite_.reset();
                CHECK(writeRegister(frame.pauseIdentity(),"rsp",location.value()));
                frame = debugger.snapshot(); bool prepared = false;
                featureFrame([&] {
                    const auto scope = stackView.stackObservationScope(ctx,frame);
                    if (scope && stackView.stackValueForRow(ctx,*scope,0).known()) prepared = stackView.beginStackEdit(ctx,*scope,0);
                });
                std::snprintf(stackView.stackEditBuf_,sizeof(stackView.stackEditBuf_),"%s",input);
                return prepared;
            };
            std::memset(bytes,0,8); CHECK(draft(address,"AABB"));
            CHECK(stackView.submitStackEdit(ctx,frame) && stackView.stackWrite_ && bytes[0] == 0);
            CHECK(!stackView.submitStackEdit(ctx,frame));
            debugger.serviceMemoryCommands(23); stackView.pumpStackWrite(frame);
            CHECK(!stackView.stackWrite_ && stackView.stackWriteStatus_ == "Stack write verified." && bytes[0] == 0xBB && bytes[1] == 0xAA);
            draft(address,"1tail"); CHECK(!stackView.submitStackEdit(ctx,frame) && !stackView.stackWrite_);
            draft(address,"FFFFFFFFFFFFFFFFF"); CHECK(!stackView.submitStackEdit(ctx,frame));
            draft(address,"100000000");
            auto narrow = frame; narrow.is32 = true;
            CHECK(!stackView.submitStackEdit(ctx,narrow)); // no silent 64-to-32 truncation
            draft(address,"CC"); auto changed = frame; ++changed.regs.rsp;
            CHECK(!stackView.submitStackEdit(ctx,changed));
            draft(address,"DD"); CHECK(stackView.submitStackEdit(ctx,frame));
            const auto stale = stackView.stackWrite_->command;
            changed = frame; ++changed.stopGeneration;
            stackView.pumpStackWrite(changed);
            CHECK(!stackView.stackWrite_ && debugger.observe(stale).effect == DebugCommandEffect::Unchanged && bytes[0] == 0xBB);
            draft(address,"EE"); CHECK(stackView.submitStackEdit(ctx,frame)); bytes[0] = 0xAB;
            const auto superseded = stackView.stackWrite_->command;
            debugger.serviceMemoryCommands(23); stackView.pumpStackWrite(frame);
            CHECK(debugger.observe(superseded).error == DebugCommandError::OriginalMismatch && bytes[0] == 0xAB);
            // VA zero remains a valid address; this actual unmapped slot has no
            // complete displayed original and therefore cannot mint a draft.
            CHECK(!draft(RuntimeVA{0},"0") && !stackView.submitStackEdit(ctx,frame) && !stackView.stackWrite_);
            CHECK(writeRegister(frame.pauseIdentity(),"rsp",originalStackPointer));
            frame = debugger.snapshot(); stackView.frameSnap_ = nullptr;
        }
        {
            // Actual product register adapter over the controlled held-event
            // owner: queue admission, native completion and UI adoption differ.
            BinaryViewTab view(ctx.staticDocumentId());
            const auto originalRegisters=debugger.snapshot().regs;
            auto observation=[](const DbgSnapshot& snapshot) {
                uint64_t incarnation=0;for(const auto& row:snapshot.threads)
                    if(row.tid==snapshot.activeTid)incarnation=row.incarnation;
                return RegisterObservation{{snapshot.pauseIdentity(),snapshot.state==DbgState::Paused,
                    snapshot.cleanupOnly,false,snapshot.registersValid,false},snapshot.regs,snapshot.is32,incarnation};
            };
            auto draft=[&](int row,const char* text) {
                frame=debugger.snapshot();CHECK(view.registerInspection_.begin(row,observation(frame)));
                std::snprintf(view.registerInspection_.input(),view.registerInspection_.inputCapacity(),"%s",text);
                return view.submitRegisterEdit(ctx,frame);
            };
            CHECK(draft(4,"1234"));
            const auto first=view.registerCommand_?view.registerCommand_->id:0;
            CHECK(first && debugger.observe(first).phase==DebugCommandPhase::Queued && debugger.snapshot().regs==originalRegisters);
            view.pumpRegisterCommand(ctx);CHECK(view.registerCommand_ && view.registerInspection_.row()==4);
            CHECK(!view.submitRegisterEdit(ctx,frame));debugger.serviceRegisterCommands(23);
            CHECK(debugger.observe(first).outcome==DebugCommandOutcome::Succeeded);
            const auto generation=view.liveGen_;view.pumpRegisterCommand(ctx);
            CHECK(!view.registerCommand_ && view.registerInspection_.row()==-1 && debugger.snapshot().regs.rax==0x1234 && view.liveGen_==generation+1);
            view.pumpRegisterCommand(ctx);CHECK(view.liveGen_==generation+1);
            // A late completion cannot close or label edited input/new drafts.
            CHECK(draft(4,"2345"));debugger.serviceRegisterCommands(23);
            std::strcpy(view.registerInspection_.input(),"later draft");view.pumpRegisterCommand(ctx);
            CHECK(!view.registerCommand_ && view.registerInspection_.row()==4 && std::string(view.registerInspection_.input())=="later draft");
            for(bool incarnation:{false,true}) {
                CHECK(draft(4,"3456"));debugger.serviceRegisterCommands(23);
                {std::lock_guard lock(debugger.mtx_);
                    if(incarnation) {++debugger.threadHandles_.front().incarnation;++debugger.threadList_.front().incarnation;}
                    else ++debugger.stopGeneration_;
                    debugger.publishRegisterContextLocked(tid,debugger.regs_);
                }
                frame=debugger.snapshot();CHECK(view.registerInspection_.begin(5,observation(frame)));
                std::strcpy(view.registerInspection_.input(),"new owner draft");view.pumpRegisterCommand(ctx);
                CHECK(!view.registerCommand_ && view.registerInspection_.row()==5 && std::string(view.registerInspection_.input())=="new owner draft");
                if(incarnation) {std::lock_guard lock(debugger.mtx_);--debugger.threadHandles_.front().incarnation;--debugger.threadList_.front().incarnation;}
            }
            CHECK(draft(4,"4567"));const auto cancelled=view.registerCommand_?view.registerCommand_->id:0;
            const auto beforeCancellation=debugger.snapshot().regs;view.registerCommand_.reset();view.registerInspection_.cancel();
            debugger.serviceRegisterCommands(23);
            CHECK(cancelled && debugger.observe(cancelled).outcome==DebugCommandOutcome::Cancelled && debugger.snapshot().regs==beforeCancellation);
            CHECK(draft(4,"\"receipt text\""));const auto textCommand=view.registerCommand_?view.registerCommand_->id:0;
            debugger.serviceRegisterCommands(23);const auto textReceipt=debugger.observe(textCommand);
            CHECK(textReceipt.outcome==DebugCommandOutcome::Succeeded && textReceipt.registerResult && textReceipt.registerResult->buffer);
            const auto buffer=textReceipt.registerResult&&textReceipt.registerResult->buffer?textReceipt.registerResult->buffer->value():0;
            CHECK(buffer && debugger.snapshot().regs.rax==buffer);
            if(buffer)CHECK(std::memcmp(reinterpret_cast<void*>(buffer),"receipt text",13)==0);
            view.pumpRegisterCommand(ctx);CHECK(!view.registerCommand_ && view.registerInspection_.row()==-1);
            CHECK(writeRegister(debugger.snapshot().pauseIdentity(),"rax",originalRegisters.rax));if(buffer)ds::test::FreeFixtureMemory(debugger, buffer);
            char rip[32];std::snprintf(rip,sizeof(rip),"%llX",static_cast<unsigned long long>(originalRegisters.rip^1));
            CHECK(draft(0,rip));debugger.serviceRegisterCommands(23);view.pumpRegisterCommand(ctx);
            CHECK(!view.registerCommand_ && view.registerInspection_.row()==-1 && debugger.snapshot().regs.rip==(originalRegisters.rip^1));
            CHECK(writeRegister(debugger.snapshot().pauseIdentity(),"rip",originalRegisters.rip));
            CHECK(debugger.snapshot().regs==originalRegisters);
            std::printf("Register receipts: scalar/text/RIP, queued cancellation, stale stop/incarnation and changed draft adoption checked\n");
        }
        {
            BinaryViewTab view;
            frame = debugger.snapshot(); view.frameSnap_ = &frame;
            auto row = frame.threads.front();
            row.rip = frame.regs.rip + 0x100; // deliberately stale list sample
            CHECK(view.submitThreadCommand(ctx,frame,row,DebugThreadOperation::Select,true));
            CHECK(view.threadCommand_ && !view.cursorLive_);
            debugger.serviceThreadCommands(23);
            frame = debugger.snapshot();
            view.pumpThreadCommand(ctx);
            CHECK(!view.threadCommand_ && view.cursorLive_ && view.cursorVA_ == frame.regs.rip && view.cursorVA_ != row.rip);
            // A completed selection must not navigate after a later same-TID
            // stop, or after a recycled TID acquires a new native incarnation.
            for (bool incarnation : {false,true}) {
                frame = debugger.snapshot(); row = frame.threads.front();
                CHECK(view.submitThreadCommand(ctx,frame,row,DebugThreadOperation::Select,true));
                debugger.serviceThreadCommands(23);
                view.cursorVA_ = 0xABCD;
                {
                    std::lock_guard lock(debugger.mtx_);
                    if (incarnation) ++debugger.threadHandles_.front().incarnation;
                    else ++debugger.stopGeneration_;
                }
                frame = debugger.snapshot(); view.pumpThreadCommand(ctx);
                CHECK(!view.threadCommand_ && view.cursorVA_ == 0xABCD);
                if (incarnation) { std::lock_guard lock(debugger.mtx_); --debugger.threadHandles_.front().incarnation; }
            }
            frame = debugger.snapshot(); row = frame.threads.front();
            CHECK(view.submitThreadCommand(ctx,frame,row,DebugThreadOperation::Select,true));
            const auto abandoned = view.threadCommand_->id;
            view.threadCommand_.reset();
            CHECK(debugger.observe(abandoned).outcome == DebugCommandOutcome::Cancelled);
            debugger.serviceThreadCommands(23);
            CHECK(view.cursorVA_ == 0xABCD);
            view.frameSnap_ = nullptr;
        }
        ctx.frameDebugSnapshot = nullptr;
        {
            std::lock_guard lock(debugger.mtx_); std::lock_guard processLock(debugger.hProcMtx_);
            CHECK(debugger.pendingMemoryCommands_.empty() && !debugger.activeMemoryCommand_);
            debugger.threadHandles_.clear(); debugger.threadList_.clear(); debugger.hProcess_ = nullptr; debugger.hProcessShared_ = nullptr;
            debugger.hProcessIdentity_ = {}; debugger.state_ = DbgState::Detached;
            debugger.pid_ = debugger.tid_ = debugger.activeTid_ = 0;
            debugger.sessionGeneration_ = debugger.controlEpoch_ = debugger.stopGeneration_ = 0;
            debugger.registersOwner_ = {}; debugger.regs_ = {};
        }
        CHECK(ResumeThread(thread) != DWORD(-1)); CHECK(WaitForSingleObject(thread,5000) == WAIT_OBJECT_0);
        CloseHandle(thread); VirtualFree(bytes,0,MEM_RELEASE);
    }
};
}
static void setScannerFixtureTarget(Debugger& debugger, const std::optional<OwnedModuleReadIdentity>& owner) {
    debugger_detail::LifecycleTestAccess::scannerTarget(debugger, owner);
}

#include "memory_access_ui_fixture.inc"
#include "managed_debugger_ui_fixture.inc"
#include "live_export_ui_fixture.inc"
#include "adaptive_unpack_ui_fixture.inc"
#include "unpack_evidence_capture_fixture.inc"

int main() {
    char temporary[MAX_PATH]{};
    if (!GetEnvironmentVariableA("DS_STATIC_LISTING_TEST_ROOT", temporary, MAX_PATH)) return 2;
    const std::string path = ds::test::CanonicalFixtureRoot(temporary) + "\\feature.raw";
    { std::ofstream output(path, std::ios::binary); for (size_t i = 0; i < 4096; ++i) output.put('\xC3'); }
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.LogFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    io.DeltaTime = 1.0f / 60.0f;
    io.Fonts->AddFontDefault();
    unsigned char* pixels = nullptr; int width = 0, height = 0;
    io.Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
    static std::string clipboard;
    ImGui::GetPlatformIO().Platform_SetClipboardTextFn = [](ImGuiContext*, const char* value) { clipboard = value ? value : ""; };
    ImGui::GetPlatformIO().Platform_GetClipboardTextFn = [](ImGuiContext*) -> const char* { return clipboard.c_str(); };
    theme::ApplyTheme();
    try {
        checkProjectsProductionUi();
        checkGmlMemoryToolsHandoff();
        checkMemoryViewerProductionUi();
        debugger_detail::LifecycleTestAccess::checkMemoryToolsCommandReceipts();
        checkFeatureFixtureIsolation(path);
        debugger_detail::LifecycleTestAccess::checkLiveExportCatalog(path);
        checkCortexProductionUi(path);
        checkSigScannerProductionUi(path);
        checkOwnedFeatureTasks(path);
        checkLibraryCodeProductionUi(path);
        checkLibraryCodeAnalysisProductionUi(path);
        ds::AdaptiveUnpackUiTestAccess::exercise(path);
        checkTechDiffProductionUi(path);
        checkSourcesProductionUi(path);
        checkResponsiveFeatureTools();
        checkNetworkFilterRecovery();
        checkManagedDebuggerSetupUi();
        checkAxiomCommunicationsUi();
        checkAxiomRuntimeLayouts();
        char captureDirectory[MAX_PATH]{};
        if (GetEnvironmentVariableA("DS_BEGINNER_CAPTURE_DIR", captureDirectory, MAX_PATH))
            captureBeginnerMemoryAccessPages(captureDirectory);
        if (GetEnvironmentVariableA("DS_UI_CAPTURE_DIR", captureDirectory, MAX_PATH)) {
            theme::SetUiScale(1.0f);
            ui::LoadFonts(theme::UiScale());
            io.Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
            captureAxiomAnalysisPages(path, captureDirectory);
            captureLibraryCodePages(path, captureDirectory);
            captureAxiomCommunicationsPages(captureDirectory);
            captureAxiomRuntimePages(path, captureDirectory);
        }
        if (GetEnvironmentVariableA("DS_UNPACK_CAPTURE_DIR", captureDirectory, MAX_PATH)) {
            theme::SetUiScale(1.0f);
            ui::LoadFonts(theme::UiScale());
            io.Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
            ds::UnpackEvidenceUiFixtureAccess::capture(captureDirectory,
                std::filesystem::path(path).parent_path() / "unpack-evidence");
        }
        if (GetEnvironmentVariableA("DS_MANAGED_CAPTURE_DIR", captureDirectory, MAX_PATH)) {
            theme::SetUiScale(1.0f);
            ui::LoadFonts(theme::UiScale());
            io.Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
            checkManagedDebuggerSetupUi();
            char program[MAX_PATH]{}, source[MAX_PATH]{}, adapter[MAX_PATH]{};
            if (GetEnvironmentVariableA("DS_MANAGED_UI_PROGRAM", program, MAX_PATH) &&
                GetEnvironmentVariableA("DS_MANAGED_UI_SOURCE", source, MAX_PATH) &&
                GetEnvironmentVariableA("DS_MANAGED_UI_ADAPTER", adapter, MAX_PATH))
                CommunicationsUiFixtureAccess::checkManagedDebuggerPausedUi(
                    program, source, adapter, captureDirectory);
        }
    } catch (const std::exception& error) {
        std::printf("EXCEPTION: %s\n", error.what()); ++failures;
    }
    ImGui::DestroyContext();
    std::printf("feature_tabs_ui_test: %s (%d failure(s))\n", failures ? "FAILED" : "passed", failures);
    return failures ? 1 : 0;
}
