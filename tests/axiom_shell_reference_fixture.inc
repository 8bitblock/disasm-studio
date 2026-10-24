// Authored debugger observations exercise the production shell without ever
// attaching to, starting, suspending, or editing a target process.
#include "ui_capture.h"
#include <cstdlib>
#include <cstring>

namespace ds {
struct AdaptiveUnpackTestAccess {
    static std::shared_ptr<const UnpackArtifact> seedArtifact(AdaptiveUnpackService& service,
        bool success, std::string report, std::vector<uint8_t> bytes) {
        auto artifact = std::make_shared<UnpackArtifact>();
        artifact->rebuilt.success = success;
        artifact->rebuilt.image = std::move(bytes);
        artifact->report = std::move(report);
        service.artifact_ = artifact;
        return artifact;
    }
};
struct AxiomShellTestAccess {
    static AppContext& context(App& app) { return app.ctx_; }
    static void staticUnpackSaveOwnership(const std::string& path);
    static void failedArtifactLoadOwnership(const std::string& validPath) {
        using Owner = App::PendingDocumentLoadOwner;
        const ImVec2 priorDisplay = ImGui::GetIO().DisplaySize;
        ImGui::GetIO().DisplaySize = ImVec2(1440, 900);
        auto paint = [](App& app) {
            ImGui::NewFrame();
            app.render();
            ImGui::Render();
            CHECK(GImGui->ErrorCountCurrentFrame == 0);
        };
        for (const Owner owner : {Owner::StaticUnpack, Owner::PassiveDump,
                                  Owner::AdaptiveUnpack}) {
            for (const bool cancelled : {false, true}) {
                App app;
                auto& ctx = app.ctx_;
                app.staticUnpackPopup_.result.report = "retained static recovery";
                app.staticUnpackPopup_.result.image = {0x53, 0x54};
                app.passiveDumpPopup_.result.report = "retained passive capture";
                app.passiveDumpPopup_.result.rebuilt.image = {0x50, 0x44};
                const auto adaptiveArtifact = AdaptiveUnpackTestAccess::seedArtifact(app.unpackService_,
                    false, "retained adaptive recovery", {0x41, 0x55});
                app.pendingDocumentLoadOwner_ = owner;
                const std::string missing = validPath + ".missing-artifact";
                CHECK(!std::filesystem::exists(missing));
                if (cancelled) {
                    // Gate the production worker before I/O, then cancel its exact owner.
                    test::OwnedTaskGate gate;
                    AppOwnedTaskTestAccess::hooks(ctx, gate.hooks());
                    CHECK(ctx.beginBinaryLoadPath(missing));
                    CHECK(gate.waitEntered());
                    ctx.cancelBinaryLoad();
                    gate.release();
                    while (!AppOwnedTaskTestAccess::ready(ctx)) Sleep(1);
                    AppOwnedTaskTestAccess::hooks(ctx, {});
                } else {
                    CHECK(ctx.beginBinaryLoadPath(missing));
                }
                for (int i = 0; i < 1000 && ctx.binaryLoadPending(); ++i) {
                    paint(app);
                    if (ctx.binaryLoadPending()) Sleep(2);
                }
                CHECK(!ctx.binaryLoadPending());
                CHECK(app.pendingDocumentLoadOwner_ == Owner::None);
                const std::string error = owner == Owner::StaticUnpack
                    ? app.staticUnpackPopup_.error : owner == Owner::PassiveDump
                    ? app.passiveDumpPopup_.error : app.unpackPopup_.error;
                CHECK(!error.empty());
                if (cancelled) CHECK(error.find("cancelled") != std::string::npos);
                auto retained = [&] {
                    CHECK(app.staticUnpackPopup_.result.report == "retained static recovery");
                    CHECK(app.staticUnpackPopup_.result.image == std::vector<uint8_t>({0x53, 0x54}));
                    CHECK(app.passiveDumpPopup_.result.report == "retained passive capture");
                    CHECK(app.passiveDumpPopup_.result.rebuilt.image == std::vector<uint8_t>({0x50, 0x44}));
                    CHECK(app.unpackService_.artifact() == adaptiveArtifact);
                    CHECK(adaptiveArtifact->report == "retained adaptive recovery");
                    CHECK(adaptiveArtifact->rebuilt.image == std::vector<uint8_t>({0x41, 0x55}));
                    CHECK(!app.staticUnpackPopup_.closeAfterDocumentLoad);
                    CHECK(!app.passiveDumpPopup_.closeAfterDocumentLoad);
                    CHECK(!app.unpackPopup_.closeAfterDocumentLoad);
                };
                retained();
                // A real later document open must not consume the failed load's
                // result, nor treat its popup as successfully completed.
                CHECK(ctx.loadRawPath(validPath, 0, Arch::X64, 0, {}, {}));
                app.applyPendingDocumentCommand();
                CHECK(ctx.staticBinary().loaded());
                retained();
                CHECK(ctx.debug.snapshot().state == DbgState::Detached);
            }
        }
        ImGui::GetIO().DisplaySize = priorDisplay;
    }
    static void exitNotificationProvenance() {
        // Exercise the production toast formatter with authored exit evidence;
        // no debugger session, process handle, or lifecycle action is needed.
        DbgSnapshot snapshot;
        snapshot.state = DbgState::Terminated;
        snapshot.pid = 900042;
        snapshot.sessionGeneration = 71;
        snapshot.processExit.observed = true;
        snapshot.processExit.target = {snapshot.pid, snapshot.sessionGeneration};
        snapshot.processExit.source = DebugProcessExitSource::DebugEvent;
        snapshot.processExit.codeKnown = true;
        const std::string suffix = " - ending debug session";
        CHECK(App::debuggerExitMessage(snapshot) == "Debuggee exited (code 0x00000000)" + suffix);
        snapshot.processExit.code = 0xDEADC0DE;
        CHECK(App::debuggerExitMessage(snapshot) == "Debuggee exited (code 0xDEADC0DE)" + suffix);
        snapshot.processExit.source = DebugProcessExitSource::ProcessHandle;
        snapshot.processExit.eventTid = 0;
        const std::string provenance = " [confirmed by process handle; no exit debug event observed]";
        CHECK(App::debuggerExitMessage(snapshot) ==
            "Debuggee exited (code 0xDEADC0DE)" + provenance + suffix);
        snapshot.processExit.codeKnown = false;
        snapshot.processExit.code = 0; // unknown is not a successful zero exit
        CHECK(App::debuggerExitMessage(snapshot) ==
            "Debuggee exited (exit code unavailable)" + provenance + suffix);
        snapshot.processExit.source = DebugProcessExitSource::DebugEvent;
        CHECK(App::debuggerExitMessage(snapshot) == "Debuggee exited (exit code unavailable)" + suffix);
        for (const bool wrongPid : {false, true}) {
            auto stale = snapshot;
            if (wrongPid) ++stale.processExit.target.pid;
            else ++stale.processExit.target.sessionGeneration;
            CHECK(App::debuggerExitMessage(stale) == "Debuggee exited" + suffix);
        }
        snapshot.processExit.observed = false;
        CHECK(App::debuggerExitMessage(snapshot) == "Debuggee exited" + suffix);
    }
    static void mutationFailureNotifications() {
        App app;
        const float priorDelta = ImGui::GetIO().DeltaTime;
        auto expire = [&] {
            ImGui::GetIO().DeltaTime = 4.1f;
            frame([&] { ui::RenderToasts(0); });
            ImGui::GetIO().DeltaTime = priorDelta;
            CHECK(!ui::ToastsActive());
        };
        expire();
        DbgSnapshot running;
        running.state = DbgState::Running;
        running.pid = 900042; running.sessionGeneration = 71;
        running.mutationError = "Pause failed: authored Windows API refusal";
        running.mutationErrorRevision = 5;
        app.notifyDebuggerMutationFailure(running);
        CHECK(ui::ToastsActive());
        CHECK(running.state == DbgState::Running);
        expire();
        // Retained errors survive later status text without creating a toast
        // on every frame, and an older snapshot cannot replay the notification.
        running.lastEvent = "module loaded";
        app.notifyDebuggerMutationFailure(running);
        CHECK(!ui::ToastsActive());
        --running.mutationErrorRevision;
        app.notifyDebuggerMutationFailure(running);
        CHECK(!ui::ToastsActive());
        running.state = DbgState::Paused;
        running.mutationError = "Step failed: authored context refusal; target remains paused";
        running.mutationErrorRevision = 6;
        app.notifyDebuggerMutationFailure(running);
        CHECK(ui::ToastsActive());
        expire();
        // A new generation of the same PID owns an independent revision stream.
        ++running.sessionGeneration;
        running.mutationError = "Continue failed: authored new-session refusal";
        running.mutationErrorRevision = 1;
        app.notifyDebuggerMutationFailure(running);
        CHECK(ui::ToastsActive());
        expire();
        DbgSnapshot detached = running;
        detached.state = DbgState::Detached;
        app.notifyDebuggerMutationFailure(detached);
        CHECK(!ui::ToastsActive());
        ++running.sessionGeneration;
        running.mutationError.clear();
        app.notifyDebuggerMutationFailure(running);
        CHECK(!ui::ToastsActive());
        running.mutationError = "Continue failed: authored context refusal";
        ++running.mutationErrorRevision;
        app.notifyDebuggerMutationFailure(running);
        CHECK(ui::ToastsActive());
        expire();
        CHECK(app.ctx_.debug.snapshot().state == DbgState::Detached);
    }
    static void launchModeActions(const std::string& path) {
        App app;
        auto& ctx = app.ctx_;
        using Queue = debugger_detail::LifecycleTestAccess;
        Queue::stopWorkerForLaunchRouting(ctx.debug);
        ImGuiIO& io = ImGui::GetIO();
        const ImVec2 priorDisplay = io.DisplaySize;
        io.DisplaySize = ImVec2(1440, 1000);
        const char* label = "Launch at System Breakpoint";
        DbgSnapshot observation;
        auto resetUi = [&] {
            app.palette_.close();
            ImGui::ClosePopupsOverWindow(nullptr, false);
            ImGui::ClearActiveID(); io.ClearInputKeys(); io.ClearInputMouse();
        };
        auto paint = [&](bool palette = false) {
            ImGui::NewFrame();
            ImGui::LogToBuffer();
            if (palette) app.palette_.render(ctx);
            else shell(app, observation);
            const std::string text = GImGui->LogBuffer.c_str();
            ImGui::LogFinish(); ImGui::Render();
            CHECK(GImGui->ErrorCountCurrentFrame == 0);
            return text;
        };
        auto checkCommand = [&](int surface, bool available) {
            const int priorFailures = failures;
            resetUi();
            if (surface == 2) {
                app.openCommandPalette(observation);
                paint(true); paint(true);
                io.AddInputCharactersUTF8(label);
                paint(true);
                const std::string text = paint(true);
                CHECK((text.find("initial Windows loader stop") != std::string::npos) == available);
                if (available) {
                    io.AddKeyEvent(ImGuiKey_Enter, true); paint(true);
                    io.AddKeyEvent(ImGuiKey_Enter, false); paint(true);
                }
            } else {
                paint(); paint();
                ImGuiWindow* owner = ImGui::FindWindowByName(surface == 0 ? "##debugbar" : "##MainMenuBar");
                CHECK(owner != nullptr);
                if (!owner) return;
                ImGui::FocusWindow(owner);
                const ImGuiID button = surface == 0 ? owner->GetID("More##toolbar_more")
                    : ImHashStr("Debug", 0, ImHashStr("##MenuBar", 0, owner->ID));
                ImGui::ActivateItemByID(button);
                paint();
                const std::string text = paint();
                CHECK(text.find(label) != std::string::npos);
                ImGuiWindow* popup = GImGui->OpenPopupStack.empty() ? nullptr : GImGui->OpenPopupStack.back().Window;
                CHECK(popup != nullptr);
                if (popup) {
                    // The action is the first menu row. Use real pointer input:
                    // forced NavActivate can bypass a disabled item's normal
                    // navigation eligibility inside Dear ImGui.
                    io.AddMousePosEvent(popup->WorkRect.Min.x + 24.0f,
                        popup->WorkRect.Min.y + ImGui::GetTextLineHeight() * 0.5f);
                    paint();
                    io.AddMouseButtonEvent(ImGuiMouseButton_Left, true); paint();
                    io.AddMouseButtonEvent(ImGuiMouseButton_Left, false); paint();
                }
            }
            const uint64_t requestId = ctx.debugLaunchRequest;
            const auto request = Queue::takeLaunchForRouting(ctx.debug);
            CHECK(request.has_value() == available);
            if (request) {
                CHECK(!request->breakAtEntry && request->executable == path);
                CHECK(!request->containedJob && !request->prelaunchNetworkObservation && !request->authorizationPlan);
                CHECK(ctx.debugLaunchSourceCurrent(requestId));
            }
            CHECK(ctx.debug.snapshot().state == DbgState::Detached);
            CHECK(!ctx.debug.antiDebugPolicy().normalizePeb);
            if (priorFailures != failures)
                std::printf("[launch UI] surface=%d available=%d loaded=%d launchable=%d observedState=%d\n",
                    surface, available, ctx.staticBinary().loaded(), ctx.binaryLaunchable(), static_cast<int>(observation.state));
        };
        for (int surface = 0; surface < 3; ++surface) checkCommand(surface, false);
        CHECK(ctx.beginBinaryLoadPath(path));
        bool loaded = false;
        for (int attempt = 0; attempt < 1000; ++attempt) {
            const auto outcome = ctx.pollBinaryLoad();
            if (outcome.completed) { loaded = outcome.success; break; }
            Sleep(2);
        }
        CHECK(loaded && ctx.applyPendingDocumentCommand().success);
        ctx.staticAnalysis().cancelAndWaitIdle();
        AppContextFixtureAccess::active(ctx).setSaveCallback([](const auto&, const auto&, std::string&) { return true; });
        CHECK(ctx.binaryLaunchable());
        std::string error;
        CHECK(ctx.launchAndDebug(error));
        const auto defaultLaunch = Queue::takeLaunchForRouting(ctx.debug);
        CHECK(defaultLaunch && defaultLaunch->breakAtEntry); // existing Launch remains unchanged
        for (int surface = 0; surface < 3; ++surface) checkCommand(surface, true);
        for (int unavailable = 0; unavailable < 3; ++unavailable) {
            if (unavailable == 0) observation.state = DbgState::Paused;
            if (unavailable == 2) {
                const std::string rawPath = path + ".raw";
                { std::ofstream raw(rawPath, std::ios::binary); raw.put('\x90'); raw.put('\xc3'); }
                CHECK(ctx.beginRawLoadPath(rawPath, 0, Arch::X64, 0, {}, {}));
                bool rawLoaded = false;
                for (int attempt = 0; attempt < 1000; ++attempt) {
                    const auto outcome = ctx.pollBinaryLoad();
                    if (outcome.completed) { rawLoaded = outcome.success; break; }
                    Sleep(2);
                }
                CHECK(rawLoaded && ctx.applyPendingDocumentCommand().success);
                ctx.staticAnalysis().cancelAndWaitIdle();
                AppContextFixtureAccess::active(ctx).setSaveCallback([](const auto&, const auto&, std::string&) { return true; });
                CHECK(!ctx.binaryLaunchable());
            }
            for (int surface = 0; surface < 3; ++surface) {
                if (unavailable == 1) {
                    DbgLifecycleSnapshot busy;
                    busy.busy = true; busy.state = DbgLifecycleState::Starting;
                    Queue::publish(ctx.debug, busy);
                }
                checkCommand(surface, false);
            }
            observation = {};
        }
        CHECK(!ctx.launchAndDebug(error, false) && !error.empty());
        CHECK(!Queue::takeLaunchForRouting(ctx.debug));
        ctx.staticAnalysis().cancelAndWaitIdle();
        resetUi(); io.DisplaySize = priorDisplay;
    }
    static void automaticUnpack(const std::string& path) {
        App app;
        auto& ctx = app.ctx_;
        CHECK(!app.requestStaticUnpack(true));
        CHECK(!app.staticUnpackService_.pending());

        // An authored PE is sufficient to exercise source binding and automatic
        // admission. It has no packed payload and must never launch a process.
        std::vector<uint8_t> bytes(0x400, 0);
        IMAGE_DOS_HEADER dos{};
        dos.e_magic = IMAGE_DOS_SIGNATURE;
        dos.e_lfanew = 0x80;
        std::memcpy(bytes.data(), &dos, sizeof(dos));
        IMAGE_NT_HEADERS64 nt{};
        nt.Signature = IMAGE_NT_SIGNATURE;
        nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
        nt.FileHeader.NumberOfSections = 1;
        nt.FileHeader.SizeOfOptionalHeader = sizeof(nt.OptionalHeader);
        nt.FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
        nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        nt.OptionalHeader.ImageBase = 0x140000000;
        nt.OptionalHeader.AddressOfEntryPoint = 0x1000;
        nt.OptionalHeader.BaseOfCode = 0x1000;
        nt.OptionalHeader.SectionAlignment = 0x1000;
        nt.OptionalHeader.FileAlignment = 0x200;
        nt.OptionalHeader.SizeOfHeaders = 0x200;
        nt.OptionalHeader.SizeOfImage = 0x2000;
        nt.OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
        std::memcpy(bytes.data() + 0x80, &nt, sizeof(nt));
        IMAGE_SECTION_HEADER section{};
        std::memcpy(section.Name, ".text", 5);
        section.Misc.VirtualSize = section.SizeOfRawData = 0x200;
        section.VirtualAddress = 0x1000;
        section.PointerToRawData = 0x200;
        section.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
        std::memcpy(bytes.data() + 0x80 + sizeof(nt), &section, sizeof(section));
        bytes[0x200] = 0xc3;
        auto save = [&] {
            std::ofstream output(path, std::ios::binary | std::ios::trunc);
            output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
            CHECK(output.good());
        };
        save();
        auto load = [&](const std::string& filename) {
            CHECK(ctx.beginBinaryLoadPath(filename));
            bool loaded = false;
            for (int attempt = 0; attempt < 1000; ++attempt) {
                const auto outcome = ctx.pollBinaryLoad();
                if (outcome.completed) { loaded = outcome.success; break; }
                Sleep(2);
            }
            CHECK(loaded);
            CHECK(ctx.applyPendingDocumentCommand().success);
            ctx.staticAnalysis().cancelAndWaitIdle();
            AppContextFixtureAccess::active(ctx).setSaveCallback([](const auto&, const auto&, std::string&) { return true; });
        };
        load(path);

        CHECK(AppContextFixtureAccess::active(ctx).editPatches(ctx.staticDocumentEditTicket(), UpsertDocumentPatch{ImageVA{0x140001000}, 0, {0x90}}, "authored patch").applied());
        CHECK(!app.requestStaticUnpack(true));
        CHECK(app.staticUnpackPopup_.error.find("patched binary") != std::string::npos);
        CHECK(!app.staticUnpackService_.pending());
        if (!ctx.staticProject().patches.empty()) CHECK(AppContextFixtureAccess::active(ctx).editPatches(ctx.staticDocumentEditTicket(), RemoveDocumentPatch{0}, "remove authored patch").applied());
        app.staticUnpackPopup_.strategy = static_cast<int>(StaticUnpackStrategy::EmbeddedLzmaAlone);
        app.staticUnpackPopup_.rebuildDiskPe = false;
        std::memcpy(app.staticUnpackPopup_.oep, "invalid", 8);
        CHECK(!app.requestStaticUnpack());
        CHECK(!app.staticUnpackService_.pending());
        CHECK(app.requestStaticUnpack(true));
        CHECK(app.staticUnpackPopup_.strategy == static_cast<int>(StaticUnpackStrategy::Auto));
        CHECK(app.staticUnpackPopup_.rebuildDiskPe && !app.staticUnpackPopup_.oep[0]);
        CHECK(app.staticUnpackPopup_.sourcePath == path);
        CHECK(app.staticUnpackPopup_.sourceHash == ctx.staticBinary().contentHash());
        CHECK(app.staticUnpackPopup_.sourceRevision == ctx.staticBinary().imageRevision());

        auto take = [&] {
            StaticUnpackResult result;
            bool completed = false;
            for (int attempt = 0; attempt < 5000; ++attempt) {
                if (app.staticUnpackService_.tryTakeResult(result)) { completed = true; break; }
                Sleep(1);
            }
            CHECK(completed);
            return result;
        };
        const auto result = take();
        CHECK(!result.success && !result.report.empty());
        CHECK(!ctx.debug.lifecycleSnapshot().busy && ctx.debug.snapshot().state == DbgState::Detached);

        // The reconstruction action accepts only a unique complete candidate
        // tied to this exact unpatched source. It never starts a target.
        auto candidateResult = result;
        candidateResult.entryRecoveryAttempted = true;
        PeEntryCandidate candidate;
        candidate.entryRva = 0x1000;
        candidate.confidence = 0.95f;
        candidate.evidence = "Authored unique CRT entry candidate; runtime startup remains unverified.";
        candidateResult.entryRecovery.candidates.push_back(candidate);
        for (int invalid = 0; invalid < 9; ++invalid) {
            app.staticUnpackPopup_.result = candidateResult;
            auto& recovery = app.staticUnpackPopup_.result.entryRecovery;
            if (invalid == 0) app.staticUnpackPopup_.result.entryRecoveryAttempted = false;
            if (invalid == 1) recovery.candidates.clear();
            if (invalid == 2) recovery.cancelled = true;
            if (invalid == 3) recovery.truncated = true;
            if (invalid == 4) recovery.ambiguous = true;
            if (invalid == 5) recovery.candidates.push_back(candidate);
            if (invalid == 6) ++app.staticUnpackPopup_.sourceHash;
            if (invalid == 7) ++app.staticUnpackPopup_.sourceRevision;
            if (invalid == 8) CHECK(AppContextFixtureAccess::active(ctx).editPatches(ctx.staticDocumentEditTicket(), UpsertDocumentPatch{ImageVA{0x140001000}, 0, {0x90}}, "authored patch").applied());
            CHECK(!app.useStaticEntryCandidate());
            CHECK(!app.staticUnpackService_.pending() && !app.staticUnpackPopup_.oep[0]);
            if (!ctx.staticProject().patches.empty()) CHECK(AppContextFixtureAccess::active(ctx).editPatches(ctx.staticDocumentEditTicket(), RemoveDocumentPatch{0}, "remove authored patch").applied());
            app.staticUnpackPopup_.sourceHash = ctx.staticBinary().contentHash();
            app.staticUnpackPopup_.sourceRevision = ctx.staticBinary().imageRevision();
        }
        app.staticUnpackPopup_.result = candidateResult;
        CHECK(app.useStaticEntryCandidate());
        CHECK(std::strtoull(app.staticUnpackPopup_.oep, nullptr, 16) == 0x140001000ull);
        CHECK(app.staticUnpackPopup_.rebuildDiskPe);
        take();
        CHECK(!ctx.debug.lifecycleSnapshot().busy && ctx.debug.snapshot().state == DbgState::Detached);

        // Admission uses the real service and debugger ownership. A retained
        // FILE snapshot alone must never authorize a native capture or rebuild.
        auto seedUnpackOwner = [&] {
            app.unpackPopup_.sourceDocument = ctx.staticDocumentId();
            app.unpackPopup_.sourceImageGeneration = ctx.staticImageGeneration();
            app.unpackPopup_.sourceImageRevision = ctx.staticBinary().imageRevision();
            app.unpackPopup_.sourceDecoder = ctx.staticDecoderConfig();
            app.unpackPopup_.sourceImage = app.unpackService_.captureFile(ctx.staticBinary());
            app.unpackPopup_.moduleBase = 0x140000000ull;
            app.unpackPopup_.moduleSize = 0x2000;
            std::memcpy(app.unpackPopup_.manualOep, "140001000", 10);
        };
        seedUnpackOwner();
        CHECK(app.unpackSourceCurrent());
        ++app.unpackPopup_.sourceImageRevision;
        CHECK(!app.unpackSourceCurrent());
        seedUnpackOwner();
        ++app.unpackPopup_.sourceImageGeneration;
        CHECK(!app.unpackSourceCurrent());
        seedUnpackOwner();
        app.rebuildUnpackImage(0x140001000ull, true);
        CHECK(!app.unpackService_.busy() && !app.unpackService_.artifact());
        CHECK(std::string_view(app.unpackPopup_.status).find("current observation") != std::string_view::npos);

        // Keep the base/entry range but change an inert tail byte: identical
        // content reuses the current document, so copying A would not load B.
        // A's candidate VA must not silently become B's analyst-selected OEP.
        const std::string secondPath = path + ".second.exe";
        CHECK(ctx.staticBinary().path() == path);
        const uint64_t originalHash = ctx.staticBinary().contentHash();
        auto secondBytes = bytes;
        secondBytes.back() = 0x5a;
        {
            std::ofstream output(secondPath, std::ios::binary | std::ios::trunc);
            output.write(reinterpret_cast<const char*>(secondBytes.data()), secondBytes.size());
            CHECK(output.good());
        }
        load(secondPath);
        CHECK(ctx.staticBinary().path() == secondPath);
        CHECK(ctx.staticBinary().contentHash() != originalHash);
        CHECK(ctx.staticBinary().imageBase() == 0x140000000ull);
        CHECK(!app.unpackSourceCurrent());
        app.rebuildUnpackImage(0x140001000ull, true);
        CHECK(!app.unpackService_.busy() && !app.unpackService_.artifact());
        CHECK(std::string_view(app.unpackPopup_.status).find("original source") != std::string_view::npos);
        CHECK(app.staticUnpackPopup_.sourcePath == path);
        CHECK(app.staticUnpackPopup_.sourceHash == originalHash);
        app.staticUnpackPopup_.result = candidateResult;
        CHECK(!app.useStaticEntryCandidate());
        CHECK(!app.staticUnpackService_.pending());
        CHECK(app.requestStaticUnpack());
        CHECK(!app.staticUnpackPopup_.oep[0]);
        CHECK(app.staticUnpackPopup_.sourcePath == secondPath);
        take();
        load(path);
        CHECK(ctx.staticBinary().path() == path);
        CHECK(ctx.staticBinary().contentHash() == originalHash);
        CHECK(app.requestStaticUnpack(true));
        take();

        char captureDirectory[MAX_PATH]{};
        if (GetEnvironmentVariableA("DS_UI_CAPTURE_DIR", captureDirectory, MAX_PATH)) {
            const std::filesystem::path directory(captureDirectory);
            std::filesystem::create_directories(directory);
            app.staticUnpackPopup_.result = candidateResult;
            ImGuiIO& io = ImGui::GetIO();
            const ImVec2 priorDisplay = io.DisplaySize;
            for (const ImVec2 size : {ImVec2(1440, 1000), ImVec2(820, 700)}) {
                ImGui::ClosePopupsOverWindow(nullptr, false);
                ImGui::ClearActiveID(); io.ClearInputKeys(); io.ClearInputMouse();
                app.staticUnpackPopup_.open = true;
                auto paint = [&] {
                    io.DisplaySize = size;
                    ImGui::NewFrame();
                    ImGui::LogToBuffer();
                    app.renderStaticUnpackPopup();
                    const std::string text = GImGui->LogBuffer.c_str();
                    ImGui::LogFinish();
                    ImGui::Render();
                    CHECK(GImGui->ErrorCountCurrentFrame == 0);
                    return text;
                };
                std::string text;
                for (int settle = 0; settle < 4; ++settle) text = paint();
                CHECK(text.find("Source:") != std::string::npos);
                CHECK(text.find("Review Adaptive Unpack...") != std::string::npos);
                CHECK(text.find("Use candidate OEP for reconstruction") != std::string::npos);
                ImGuiWindow* popup = ImGui::FindWindowByName("Static Packed-PE Recovery");
                CHECK(popup != nullptr);
                if (popup) {
                    CHECK(popup->Pos.x >= 0 && popup->Pos.y >= 0);
                    CHECK(popup->Pos.x + popup->Size.x <= size.x + 1);
                    CHECK(popup->Pos.y + popup->Size.y <= size.y + 1);
                }
                const std::string suffix = size.x > 1000 ? "desktop" : "compact";
                std::string error;
                CHECK(ds::test::captureUiFrame(directory / ("auto-unpack-" + suffix + ".bmp"), &error));
                if (!error.empty()) std::printf("Auto unpack capture: %s\n", error.c_str());
                if (popup && popup->ScrollMax.y > 1.0f) {
                    ImGui::SetScrollY(popup, popup->ScrollMax.y);
                    paint(); paint();
                    CHECK(popup->Scroll.y >= popup->ScrollMax.y - 1.0f);
                    CHECK(ds::test::captureUiFrame(directory / ("auto-unpack-" + suffix + "-bottom.bmp"), &error));
                    if (!error.empty()) std::printf("Auto unpack scrolled capture: %s\n", error.c_str());
                }
            }
            ImGui::ClosePopupsOverWindow(nullptr, false);
            ImGui::ClearActiveID(); io.ClearInputKeys(); io.ClearInputMouse();
            io.DisplaySize = priorDisplay;
        }

        // Authored result states verify the production save labels independently
        // of runtime execution. An entry-valid PE must never acquire a runnable
        // claim merely because its selected address is executable.
        for (const bool entryValidated : {false, true}) {
            ImGui::ClosePopupsOverWindow(nullptr, false);
            app.staticUnpackPopup_.result = candidateResult;
            app.staticUnpackPopup_.result.success = true;
            app.staticUnpackPopup_.result.diskImageReady = true;
            app.staticUnpackPopup_.result.oepTrusted = entryValidated;
            app.staticUnpackPopup_.result.entryRVA = 0x1000;
            app.staticUnpackPopup_.result.image = bytes;
            app.staticUnpackPopup_.open = true;
            ImGui::GetIO().DisplaySize = ImVec2(1440, 1000);
            std::string text;
            for (int settle = 0; settle < 3; ++settle) {
                ImGui::NewFrame();
                ImGui::LogToBuffer();
                app.renderStaticUnpackPopup();
                text = GImGui->LogBuffer.c_str();
                ImGui::LogFinish();
                ImGui::Render();
                CHECK(GImGui->ErrorCountCurrentFrame == 0);
            }
            CHECK(text.find("runtime unverified") != std::string::npos);
            CHECK(text.find("runnable") == std::string::npos);
            CHECK(text.find("Use candidate OEP for reconstruction") != std::string::npos);
            CHECK(text.find(entryValidated ? "Save reconstructed PE + report"
                : "Save analysis PE (entry unverified) + report") != std::string::npos);
        }
        ImGui::ClosePopupsOverWindow(nullptr, false);

        // The loaded bytes still match their captured UI identity, but the disk
        // source changed. The shared path must retain the worker's hash check.
        bytes[0x200] = 0x90;
        save();
        CHECK(app.requestStaticUnpack(true));
        const auto replaced = take();
        CHECK(!replaced.success);
        CHECK(std::any_of(replaced.issues.begin(), replaced.issues.end(), [](const StaticUnpackIssue& issue) {
            return issue.code == "input-identity";
        }));
        CHECK(!ctx.debug.lifecycleSnapshot().busy && ctx.debug.snapshot().state == DbgState::Detached);
    }
    static void unpackArtifactLabels() {
        App app;
        ImGuiIO& io = ImGui::GetIO();
        const ImVec2 priorDisplay = io.DisplaySize;
        io.DisplaySize = ImVec2(1440, 1000);
        // Authored results test the real popups without starting a process or
        // claiming that reconstruction has verified a fresh launch.
        for (int variant = 0; variant < 4; ++variant) {
            ImGui::ClosePopupsOverWindow(nullptr, false);
            ImGui::ClearActiveID(); io.ClearInputKeys(); io.ClearInputMouse();
            const bool adaptive = variant == 3;
            if (adaptive) {
                AdaptiveUnpackTestAccess::seedArtifact(app.unpackService_, true,
                    "Authored retained reconstruction", std::vector<uint8_t>(16, 0));
            } else {
                auto& result = app.passiveDumpPopup_.result;
                result = {};
                result.capture.bytes.assign(16, 0);
                result.rebuilt.success = true;
                result.rebuilt.image.assign(16, 0);
                result.oep.entryRVA = 0x1000;
                result.importObservationRequested = true;
                result.ambiguousImportSlots = 2;
                result.incompleteImportSlots = 3;
                result.oep.trust = variant == 0 ? PassiveOepTrust::HeaderEntryUnverified
                                               : PassiveOepTrust::ManualOepValidated;
                result.artifactAssessment = AssessPassiveArtifact(true, result.oep.trust, variant == 2);
            }
            std::string text;
            for (int settle = 0; settle < 3; ++settle) {
                ImGui::NewFrame();
                if (!settle) ImGui::OpenPopup(adaptive ? "Adaptive Unpacker" : "Passive Process Dump");
                ImGui::LogToBuffer();
                if (adaptive) app.renderUnpackPopup();
                else app.renderPassiveDumpPopup();
                text = GImGui->LogBuffer.c_str();
                ImGui::LogFinish();
                ImGui::Render();
                CHECK(GImGui->ErrorCountCurrentFrame == 0);
            }
            CHECK(text.find("runtime unverified") != std::string::npos);
            CHECK(text.find("runnable") == std::string::npos);
            CHECK(text.find("Runnable") == std::string::npos);
            if (!adaptive)
                CHECK(text.find("Import identity evidence: 2 ambiguous, 3 incomplete slots") != std::string::npos);
            CHECK(text.find(variant == 0 ? "Save analysis PE (OEP unverified) + report"
                           : variant == 2 ? "Save analysis PE (disk backfill) + report"
                                          : "Save reconstructed PE + report") != std::string::npos);
            CHECK(!app.ctx_.debug.lifecycleSnapshot().busy && app.ctx_.debug.snapshot().state == DbgState::Detached);
            CHECK(!app.passiveDumpService_.busy());
            char captureDirectory[MAX_PATH]{};
            if (GetEnvironmentVariableA("DS_UI_CAPTURE_DIR", captureDirectory, MAX_PATH)) {
                const std::filesystem::path directory(captureDirectory);
                std::filesystem::create_directories(directory);
                const char* state = adaptive ? "adaptive-reconstructed" : variant == 0
                    ? "passive-entry-unverified" : variant == 1 ? "passive-entry-validated" : "passive-disk-backfill";
                auto capture = [&](const char* sizeName, bool reopen = false) {
                    if (reopen) {
                        ImGui::ClosePopupsOverWindow(nullptr, false);
                        ImGui::ClearActiveID(); io.ClearInputKeys(); io.ClearInputMouse();
                    }
                    for (int settle = 0; settle < 3; ++settle) {
                        if (ImGuiWindow* popup = ImGui::FindWindowByName(adaptive ? "Adaptive Unpacker" : "Passive Process Dump"))
                            ImGui::SetScrollY(popup, popup->ScrollMax.y);
                        ImGui::NewFrame();
                        if (reopen && !settle) ImGui::OpenPopup(adaptive ? "Adaptive Unpacker" : "Passive Process Dump");
                        if (adaptive) app.renderUnpackPopup();
                        else app.renderPassiveDumpPopup();
                        ImGui::Render();
                        CHECK(GImGui->ErrorCountCurrentFrame == 0);
                    }
                    ImGuiWindow* popup = ImGui::FindWindowByName(adaptive ? "Adaptive Unpacker" : "Passive Process Dump");
                    CHECK(popup != nullptr);
                    if (popup) {
                        CHECK(popup->Pos.x >= 0 && popup->Pos.y >= 0);
                        CHECK(popup->Pos.x + popup->Size.x <= io.DisplaySize.x + 1);
                        CHECK(popup->Pos.y + popup->Size.y <= io.DisplaySize.y + 1);
                        CHECK(popup->Scroll.y >= popup->ScrollMax.y - 1);
                    }
                    std::string error;
                    CHECK(ds::test::captureUiFrame(directory / (std::string(state) + "-" + sizeName + ".bmp"), &error));
                    if (!error.empty()) std::printf("Unpack artifact capture: %s\n", error.c_str());
                };
                capture("desktop");
                if (variant == 1 || adaptive) {
                    io.DisplaySize = ImVec2(820, 700);
                    capture("compact", true);
                    io.DisplaySize = ImVec2(1440, 1000);
                }
            }
        }
        ImGui::ClosePopupsOverWindow(nullptr, false);
        ImGui::ClearActiveID(); io.ClearInputKeys(); io.ClearInputMouse();
        io.DisplaySize = priorDisplay;
    }
    static void prime(App& app, const DbgSnapshot& snap, bool paused = true) {
        app.toolbarThreadPopupTarget_ = {snap.pid, snap.sessionGeneration};
        app.toolbarThreadPopupStop_ = snap.heldStopIdentity();
        app.toolbarThreadPopupPaused_ = paused;
    }
    static bool select(App& app, const DbgSnapshot& snap, uint32_t tid) {
        return app.selectDebugToolbarThread(snap, tid);
    }
    static void controls(App& app, const DbgSnapshot& snap, float width, bool blocked = false) {
        app.renderDebugSessionControls(snap, width,
            std::max({30.0f * theme::UiScale(), ImGui::GetFrameHeight(),
                ImGui::GetTextLineHeight() * 2.0f + 4.0f * theme::UiScale()}), blocked);
    }
    static void shell(App& app, const DbgSnapshot& snap) {
        app.ctx_.frameDebugSnapshot = &snap;
        app.renderMenuBar();
        app.renderTabCardStrip(snap);
        app.renderDebugToolbar(snap);
        app.renderStatusBar(snap);
        app.ctx_.frameDebugSnapshot = nullptr;
    }
};
}

#include "static_unpack_save_generation_fixture.inc"

static DbgSnapshot authoredShellPause() { return ds::WorkbenchUiFixtureAccess::authoredShellPause(); }

DbgSnapshot ds::WorkbenchUiFixtureAccess::authoredShellPause() {
    DbgSnapshot snapshot;
    snapshot.state = DbgState::Paused;
    snapshot.registersValid = true;
    snapshot.controlEpoch = 3;
    snapshot.pid = 900042;
    snapshot.sessionGeneration = 71;
    snapshot.stopGeneration = 12;
    snapshot.tid = snapshot.activeTid = 6240;
    snapshot.regs.rip = 0x140001040;
    snapshot.lastEvent = "Authored breakpoint at 0x140001040";
    snapshot.threads = {{6240, 0x140001040, false,1,0,true}, {6241, 0x140002040, true,2,3,true}};
    return snapshot;
}

static void checkShellFollowInstructionPointer(App& app, const DbgSnapshot& paused) { return ds::WorkbenchUiFixtureAccess::checkShellFollowInstructionPointer(app, paused); }

void ds::WorkbenchUiFixtureAccess::checkShellFollowInstructionPointer(App& app, const DbgSnapshot& paused) {
    auto& ctx = AxiomShellTestAccess::context(app);
    ImGuiIO& io = ImGui::GetIO();
    const auto priorDensity = theme::CurrentDensity();
    theme::SetDensity(theme::Density::Compact);
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID(); io.ClearInputKeys(); io.ClearInputMouse();
    auto paint = [&](const DbgSnapshot& snapshot, ImGuiID activate = 0) {
        ImGui::NewFrame();
        if (activate) {
            GImGui->NavActivateId = activate;
            GImGui->NavActivateDownId = activate;
            GImGui->NavActivatePressedId = activate;
        }
        AxiomShellTestAccess::shell(app, snapshot);
        ImGui::Render();
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    auto clearRequest = [&] {
        ctx.gotoAddress(ds::ImageVA{0}); // a later ordinary navigation must retire Follow RIP
        CHECK(!ctx.requestedFollowRip);
        ctx.requestedGoto = {};
        ctx.requestedTab.clear();
    };
    for (float width : {640.0f, 820.0f, 1440.0f}) for (bool wow64 : {false, true}) {
        io.DisplaySize = ImVec2(width, 560);
        DbgSnapshot snapshot = paused;
        snapshot.is32 = wow64;
        if (wow64) snapshot.regs.rip = 0x401040;
        paint(snapshot); paint(snapshot);
        ImGuiWindow* toolbar = ImGui::FindWindowByName("##debugbar");
        CHECK(toolbar != nullptr);
        if (!toolbar) continue;
        const ImGuiID follow = toolbar->GetID("##cmd_follow_rip");
        // Focusing the submitted native button publishes its exact bounds; the
        // control must stay visible even when secondary commands move to More.
        ImGui::FocusWindow(toolbar);
        ImGui::SetNavID(follow, ImGuiNavLayer_Main, toolbar->NavRootFocusScopeId,
                       ImRect(ImVec2(0, 0), ImVec2(1, 1)));
        paint(snapshot);
        ImRect bounds = toolbar->NavRectRel[ImGuiNavLayer_Main];
        bounds.Translate(toolbar->Pos);
        CHECK(bounds.GetWidth() > 20.0f && bounds.GetHeight() > 10.0f);
        CHECK(bounds.Min.x >= toolbar->Pos.x &&
              bounds.Max.x <= toolbar->Pos.x + toolbar->Size.x);
        clearRequest();
        const ImVec2 click = bounds.GetCenter();
        io.AddMousePosEvent(click.x, click.y); paint(snapshot); paint(snapshot);
        io.AddMouseButtonEvent(ImGuiMouseButton_Left, true); paint(snapshot);
        io.AddMouseButtonEvent(ImGuiMouseButton_Left, false); paint(snapshot);
        CHECK(ctx.requestedGoto.valid() && (ctx.requestedGoto.addressSpace() == DocumentAddressSpace::Live) && ctx.requestedFollowRip);
        CHECK(ctx.requestedGoto.va() == snapshot.regs.rip && ctx.requestedTab == "Binary View");
        CHECK(DebugTargetIdentityMatches(ctx.requestedGoto.target(),
              {snapshot.pid, snapshot.sessionGeneration}));
        CHECK(ctx.requestedFollowRipTid == snapshot.activeTid &&
              ctx.requestedFollowRipStop == snapshot.stopGeneration);
        clearRequest();
        // Native CPU navigation remains available while GML stepping is chosen.
        ctx.gmlExecutionMode = true;
        paint(snapshot, follow);
        CHECK(ctx.requestedGoto.valid() && ctx.requestedFollowRip &&
              ctx.requestedGoto.va() == snapshot.regs.rip);
        ctx.gmlExecutionMode = false;
        clearRequest();
        DbgSnapshot zero = snapshot;
        zero.regs.rip = 0; // a known paused null-execute fault is still a location
        paint(zero, follow);
        CHECK(ctx.requestedGoto.valid() && ctx.requestedGoto.va() == 0 && ctx.requestedFollowRip);
        CHECK(ctx.requestedGoto.addressSpace() == DocumentAddressSpace::Live);
        clearRequest();
        for (int variation = 0; variation < 6; ++variation) {
            DbgSnapshot unavailable = snapshot;
            if (variation == 0) unavailable.state = DbgState::Running;
            if (variation == 1) unavailable.state = DbgState::Detached;
            if (variation == 2) unavailable.cleanupOnly = true;
            if (variation == 3) unavailable.activeTid = 0;
            if (variation == 4) unavailable.sessionGeneration = 0;
            if (variation == 5) { unavailable.registersValid = false; unavailable.regs.rip = 0; }
            paint(unavailable, follow);
            CHECK(!ctx.requestedGoto.valid() && !ctx.requestedFollowRip);
        }
    }
    CHECK(ctx.debug.snapshot().state == DbgState::Detached);
    clearRequest();
    ImGui::ClearActiveID(); io.ClearInputKeys(); io.ClearInputMouse();
    theme::SetDensity(priorDensity);
}

static void checkAxiomShellReference() { return ds::WorkbenchUiFixtureAccess::checkAxiomShellReference(); }

void ds::WorkbenchUiFixtureAccess::checkAxiomShellReference() {
    AxiomShellTestAccess::mutationFailureNotifications();
    AxiomShellTestAccess::exitNotificationProvenance();
    char unpackRoot[MAX_PATH]{};
    if (GetEnvironmentVariableA("DS_STATIC_LISTING_TEST_ROOT", unpackRoot, MAX_PATH)) {
        AxiomShellTestAccess::automaticUnpack(std::string(unpackRoot) + "\\automatic-unpack.exe");
        AxiomShellTestAccess::staticUnpackSaveOwnership(std::string(unpackRoot) + "\\automatic-unpack.exe");
        AxiomShellTestAccess::launchModeActions(std::string(unpackRoot) + "\\automatic-unpack.exe");
        AxiomShellTestAccess::failedArtifactLoadOwnership(std::string(unpackRoot) + "\\automatic-unpack.exe");
    }
    AxiomShellTestAccess::unpackArtifactLabels();

    ImGuiIO& io = ImGui::GetIO();
    const auto priorTheme = theme::CurrentTheme();
    const auto priorDensity = theme::CurrentDensity();
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID(); io.ClearInputKeys(); io.ClearInputMouse();
    App app;
    theme::ApplyTheme(theme::ThemeId::Axiom);
    const DbgSnapshot paused = authoredShellPause();
    auto& ctx = AxiomShellTestAccess::context(app);
    checkShellFollowInstructionPointer(app, paused);

    // A plausible retained UI snapshot is never target authority. The real
    // detached debugger must refuse even a matching popup and listed thread.
    AxiomShellTestAccess::prime(app, paused);
    CHECK(!AxiomShellTestAccess::select(app, paused, 6241));
    CHECK(!ctx.debug.submit(DebugThreadRequest{{{paused.pid,paused.sessionGeneration},paused.controlEpoch},
        {{paused.pid,paused.sessionGeneration},6241,1},DebugThreadOperation::Select,paused.heldStopIdentity()}));
    CHECK(ctx.debug.snapshot().state == DbgState::Detached);
    for (int variation = 0; variation < 7; ++variation) {
        DbgSnapshot changed = paused;
        AxiomShellTestAccess::prime(app, paused);
        if (variation == 0) changed.state = DbgState::Running;
        if (variation == 1) changed.cleanupOnly = true;
        if (variation == 2) ++changed.sessionGeneration;
        if (variation == 3) ++changed.pid;
        if (variation == 4) ++changed.activeTid;
        if (variation == 5) ++changed.stopGeneration;
        if (variation == 6) changed.threads.clear();
        CHECK(!AxiomShellTestAccess::select(app, changed, 6241));
    }
    AxiomShellTestAccess::prime(app, paused, false);
    CHECK(!AxiomShellTestAccess::select(app, paused, 6241));

    auto controlsFrame = [&](float available, bool openPopup, const DbgSnapshot& snapshot,
                             bool blocked = false, std::string* text = nullptr) {
        io.DisplaySize = ImVec2(820, 560);
        ImGui::NewFrame();
        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(io.DisplaySize);
        ImGui::Begin("Authored shell controls", nullptr,
            ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoSavedSettings);
        const ImVec2 before = ImGui::GetCursorScreenPos();
        if (openPopup) {
            AxiomShellTestAccess::prime(app, snapshot);
            ImGui::OpenPopup("##toolbar_session_popup");
        }
        if (text) ImGui::LogToBuffer();
        AxiomShellTestAccess::controls(app, snapshot, available, blocked);
        if (text) { *text = GImGui->LogBuffer.c_str(); ImGui::LogFinish(); }
        if (!ImGui::IsPopupOpen("##toolbar_session_popup"))
            CHECK(ImGui::GetItemRectMax().x <= before.x + available + 1.0f);
        const bool popup = ImGui::IsPopupOpen("##toolbar_session_popup");
        ImGui::End(); ImGui::Render();
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
        return popup;
    };
    for (int palette = 0; palette < static_cast<int>(theme::ThemeId::Count); ++palette) {
        theme::ApplyTheme(static_cast<theme::ThemeId>(palette));
        for (const auto state : {DbgState::Detached, DbgState::Paused, DbgState::Running,
                                 DbgState::Terminated}) {
            DbgSnapshot observation = state == DbgState::Detached ? DbgSnapshot{} : paused;
            observation.state = state;
            if (state == DbgState::Running) observation.lastEvent = "Authored process running";
            if (state == DbgState::Terminated) observation.lastEvent = "Authored process exit";
            for (float available : {380.0f, 260.0f, 140.0f, 90.0f}) {
                controlsFrame(available, false, observation);
                controlsFrame(available, false, observation);
            }
        }
    }
    std::string text;
    CHECK(controlsFrame(380, true, paused, false, &text));
    CHECK(text.find(paused.lastEvent) != std::string::npos);
    CHECK(text.find("Thread 6240") != std::string::npos);
    CHECK(text.find("Thread 6241 (suspended)") != std::string::npos);
    CHECK(text.find("step complete") == std::string::npos);
    CHECK(!controlsFrame(380, false, paused, true)); // same-frame execution retires the popup
    controlsFrame(380, true, paused);
    DbgSnapshot changed = paused; ++changed.sessionGeneration;
    CHECK(!controlsFrame(380, false, changed));
    controlsFrame(380, true, paused);
    changed = paused; changed.state = DbgState::Running;
    CHECK(!controlsFrame(380, false, changed));
    controlsFrame(380, true, paused);
    changed = paused; changed.cleanupOnly = true;
    CHECK(!controlsFrame(380, false, changed));
    ImGui::ClosePopupsOverWindow(nullptr, false);

    for (int palette = 0; palette < static_cast<int>(theme::ThemeId::Count); ++palette) {
        for (auto density : {theme::Density::Compact, theme::Density::Comfortable, theme::Density::Spacious}) {
            theme::SetDensity(density); theme::ApplyTheme(static_cast<theme::ThemeId>(palette));
            for (const ImVec2 size : {ImVec2(640, 560), ImVec2(820, 560), ImVec2(1440, 900), ImVec2(1920, 1080)}) {
                for (int settle = 0; settle < 3; ++settle) {
                    io.DisplaySize = size; ImGui::NewFrame();
                    AxiomShellTestAccess::shell(app, paused);
                    ImGui::Render();
                }
                ImGuiWindow* toolbar = ImGui::FindWindowByName("##debugbar");
                ImGuiWindow* header = ImGui::FindWindowByName("##MainMenuBar");
                ImGuiWindow* tabs = ImGui::FindWindowByName("##tabstrip");
                ImGuiWindow* documents = ImGui::FindWindowByName("##document-strip");
                CHECK(toolbar && header && tabs);
                CHECK(!documents || documents->LastFrameActive != ImGui::GetFrameCount());
                const float scale = theme::UiScale();
                const float textHeight = ImGui::GetTextLineHeight();
                if (header && tabs && toolbar) {
                    CHECK(std::abs(header->Size.y - std::max(32.0f * scale, textHeight + 8.0f * scale)) <= 1.0f);
                    CHECK(std::abs(tabs->Size.y - std::max(30.0f * scale, textHeight + 12.0f * scale)) <= 1.0f);
                    const float commandHeight = std::max({30.0f * scale, ImGui::GetFrameHeight(),
                        textHeight * 2.0f + 4.0f * scale});
                    CHECK(std::abs(toolbar->Size.y - commandHeight - 10.0f * scale) <= 1.0f);
                    CHECK(std::abs(tabs->Pos.y - header->Pos.y - header->Size.y) <= 1.0f);
                    CHECK(std::abs(toolbar->Pos.y - tabs->Pos.y - tabs->Size.y) <= 1.0f);
                    CHECK(header->DC.CursorMaxPos.x <= header->Pos.x + header->Size.x + 1.0f);
                }
                if (toolbar) {
                    if (toolbar->ScrollMax.x > 1.0f || toolbar->ScrollMax.y > 1.0f)
                        std::printf("[shell bounds] theme=%s density=%d viewport=%.0fx%.0f scroll=%.1f,%.1f bar=%.1fx%.1f cursor=%.1f,%.1f content=%.1f,%.1f padding=%.1f,%.1f\n",
                            theme::ThemeName(static_cast<theme::ThemeId>(palette)), static_cast<int>(density),
                            size.x, size.y, toolbar->ScrollMax.x, toolbar->ScrollMax.y,
                            toolbar->Size.x, toolbar->Size.y,
                            toolbar->DC.CursorMaxPos.x - toolbar->Pos.x,
                            toolbar->DC.CursorMaxPos.y - toolbar->Pos.y,
                            toolbar->ContentSize.x, toolbar->ContentSize.y,
                            toolbar->WindowPadding.x, toolbar->WindowPadding.y);
                    CHECK(toolbar->ScrollMax.x <= 1.0f && toolbar->ScrollMax.y <= 1.0f);
                    CHECK(toolbar->DC.CursorMaxPos.x <= toolbar->Pos.x + toolbar->Size.x + 1.0f);
                }
                CHECK(GImGui->ErrorCountCurrentFrame == 0);
            }
        }
        // State lives in the header. Activating the real toolbar thread capsule
        // still opens the checked stop/session popup in every palette.
        ImGuiWindow* toolbar = ImGui::FindWindowByName("##debugbar");
        CHECK(toolbar);
        if (toolbar) {
            const ImGuiID statusId = ImHashStr("##toolbar_thread", 0, toolbar->ID);
            const ImGuiID popupId = ImHashStr("##toolbar_session_popup", 0, toolbar->ID);
            ImGui::NewFrame();
            GImGui->NavActivateId = statusId;
            GImGui->NavActivateDownId = statusId;
            GImGui->NavActivatePressedId = statusId;
            AxiomShellTestAccess::shell(app, paused);
            CHECK(ImGui::IsPopupOpen(popupId, ImGuiPopupFlags_AnyPopupLevel));
            ImGui::Render();
            ImGui::ClosePopupsOverWindow(nullptr, false);
        }
    }
    CHECK(!ctx.gmlExecutionMode);
    CHECK(ctx.debug.snapshot().state == DbgState::Detached);
    io.ClearInputKeys(); io.ClearInputMouse();
    theme::SetDensity(priorDensity); theme::ApplyTheme(priorTheme);
}

static void captureAxiomShellReference(const std::string& outputDirectory) { return ds::WorkbenchUiFixtureAccess::captureAxiomShellReference(outputDirectory); }

void ds::WorkbenchUiFixtureAccess::captureAxiomShellReference(const std::string& outputDirectory) {
    const auto priorTheme = theme::CurrentTheme();
    const auto priorDensity = theme::CurrentDensity();
    const std::filesystem::path directory(outputDirectory);
    std::filesystem::create_directories(directory);
    App app;
    theme::SetDensity(theme::Density::Compact);
    ImGuiIO& io = ImGui::GetIO();
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID(); io.ClearInputKeys(); io.ClearInputMouse();
    const DbgSnapshot paused = authoredShellPause();
    for (const auto palette : {theme::ThemeId::Axiom, theme::ThemeId::Midnight, theme::ThemeId::Light}) {
        theme::ApplyTheme(palette);
        for (const auto state : {DbgState::Paused, DbgState::Detached, DbgState::Running}) {
            DbgSnapshot observation = state == DbgState::Detached ? DbgSnapshot{} : paused;
            observation.state = state;
            if (state == DbgState::Running) observation.lastEvent = "Authored process running";
            for (const ImVec2 size : {ImVec2(1920, 400), ImVec2(1440, 400), ImVec2(820, 400)}) {
                for (int settle = 0; settle < 4; ++settle) {
                    io.DisplaySize = size; ImGui::NewFrame();
                    AxiomShellTestAccess::shell(app, observation);
                    ImGui::GetBackgroundDrawList()->AddText(ImVec2(12, size.y - 65),
                        ImGui::GetColorU32(theme::col::muted()),
                        "Authored UI snapshot: session state and native thread IDs. No target is attached or executed.");
                    ImGui::Render();
                }
                std::string error;
                const std::string prefix = palette == theme::ThemeId::Axiom ? "shell-reference-"
                    : std::string("shell-reference-") + theme::ThemeName(palette) + "-";
                const std::string stateName = state == DbgState::Paused ? "paused"
                    : state == DbgState::Running ? "running" : "detached";
                const std::string filename = prefix + stateName + "-" + std::to_string(static_cast<int>(size.x)) + ".bmp";
                const bool captured = ds::test::captureUiFrame(directory / filename, &error);
                if (!captured) std::printf("Capture %s: %s\n", filename.c_str(), error.c_str());
                CHECK(captured);
            }
        }
    }
    CHECK(AxiomShellTestAccess::context(app).debug.snapshot().state == DbgState::Detached);
    theme::SetDensity(priorDensity); theme::ApplyTheme(priorTheme);
}
