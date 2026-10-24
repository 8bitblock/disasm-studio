// Production AppContext worker over authored bytes in this process. No native
// debug attachment, process launch, execution, suspension or target write.
namespace ds {
struct LiveModuleLoadTestAccess {
    static void instructionCache(const std::string& path);
    struct Gate : test::OwnedTaskGate {
        AppContext& ctx;
        explicit Gate(AppContext& owner) : ctx(owner) {
            AppOwnedTaskTestAccess::hooks(ctx, hooks());
        }
        ~Gate() {
            release();
            AppOwnedTaskTestAccess::finish(ctx);
            AppOwnedTaskTestAccess::hooks(ctx, {});
        }
    };
    static bool loadRaw(AppContext& ctx, const std::string& path, uint64_t base, Arch arch, uint64_t entry) {
        if (!ctx.beginRawLoadPath(path,base,arch,entry,{},{})) return false;
        const auto deadline=GetTickCount64()+5000;
        while(GetTickCount64()<deadline) {
            const auto result=ctx.pollBinaryLoad();
            if(result.completed) return result.success;
            Sleep(1);
        }
        return false;
    }
    static bool loadLive(AppContext& ctx, const DbgModule& module,
                         LiveDocumentOpenOrigin origin=LiveDocumentOpenOrigin::Manual) {
        const auto snap=ctx.debug.snapshot();
        return ctx.loadLiveModule({snap.pid,snap.sessionGeneration},module,origin);
    }
    static void notes(AppContext& ctx,const std::string& text) {
        const auto result=ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(),
            SetDocumentNotes{text,{}}, "fixture notes");
        CHECK(result.status != DocumentEditStatus::Rejected);
    }

    static void automaticHandoff() {
        using Session = debugger_detail::LifecycleTestAccess;
        for (const auto origin : {LiveDocumentOpenOrigin::AttachMain,
                                  LiveDocumentOpenOrigin::HostedDll,
                                  LiveDocumentOpenOrigin::Manual}) {
            for (const int expiry : {0, 1, 2}) {
                App app;
                auto& ctx = app.ctx_;
                std::vector<uint8_t> bytes(0x2000, 0x90);
                std::fill_n(bytes.begin(), 0x200, 0);
                IMAGE_DOS_HEADER dos{}; dos.e_magic = IMAGE_DOS_SIGNATURE; dos.e_lfanew = 0x80;
                std::memcpy(bytes.data(), &dos, sizeof(dos));
                IMAGE_NT_HEADERS64 nt{}; nt.Signature = IMAGE_NT_SIGNATURE;
                nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
                nt.FileHeader.NumberOfSections = 1;
                nt.FileHeader.SizeOfOptionalHeader = sizeof(nt.OptionalHeader);
                nt.FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE;
                nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
                nt.OptionalHeader.ImageBase = 0x140000000;
                nt.OptionalHeader.AddressOfEntryPoint = 0x1000;
                nt.OptionalHeader.SectionAlignment = 0x1000; nt.OptionalHeader.FileAlignment = 0x200;
                nt.OptionalHeader.SizeOfHeaders = 0x200; nt.OptionalHeader.SizeOfImage = 0x2000;
                std::memcpy(bytes.data() + 0x80, &nt, sizeof(nt));
                IMAGE_SECTION_HEADER section{}; std::memcpy(section.Name, ".text", 5);
                section.VirtualAddress = 0x1000; section.PointerToRawData = 0x200;
                section.Misc.VirtualSize = section.SizeOfRawData = 0x200;
                section.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
                std::memcpy(bytes.data() + 0x80 + sizeof(nt), &section, sizeof(section));
                DbgModule module;
                module.base = reinterpret_cast<uint64_t>(bytes.data());
                module.size = bytes.size(); module.name = "authored-handoff.raw";
                module.loadGeneration = 1;
                auto cleanup = std::unique_ptr<AppContext, std::function<void(AppContext*)>>(&ctx,
                    [&](AppContext*) {
                        ctx.cancelLiveModuleLoad();
                        AppOwnedTaskTestAccess::finish(ctx);
                        ctx.frameDebugSnapshot = nullptr;
                        Session::publishMemoryFixture(ctx.debug, nullptr);
                    });
                Session::publishMemoryFixture(ctx.debug, &module, 71, 0,
                    origin == LiveDocumentOpenOrigin::HostedDll);
                auto observation = ctx.debug.snapshot();
                ctx.frameDebugSnapshot = &observation;
                // Lifecycle completion opens LIVE on the outgoing child first.
                ctx.openLiveAssemblyView();
                frame([&] { app.binaryView_->render(ctx); });
                CHECK(app.binaryView_->activeChild_ && app.binaryView_->activeChild_->mainView_ == 4);
                CHECK(!ctx.requestedLiveAssembly);
                CHECK(!ctx.requestedLiveAssemblyTarget.valid());
                const auto outgoing = ctx.staticDocumentId();
                CHECK(loadLive(ctx, module, origin));
                AppContext::BinaryLoadPoll loaded;
                for (unsigned i = 0; i < 1500; ++i) {
                    loaded = ctx.pollBinaryLoad();
                    if (loaded.completed) break;
                    Sleep(2);
                }
                CHECK(loaded.completed && loaded.success && !loaded.liveOutcome.success);
                app.applyPendingDocumentCommand();
                CHECK(ctx.staticDocumentId() != outgoing && ctx.staticBinary().isMappedImage());
                const bool automatic = origin != LiveDocumentOpenOrigin::Manual;
                CHECK(ctx.requestedLiveAssembly == automatic);
                CHECK(ctx.requestedLiveAssemblyTarget.valid() == automatic);
                if (expiry == 1) {
                    Session::publishMemoryFixture(ctx.debug, &module, 72, 0,
                        origin == LiveDocumentOpenOrigin::HostedDll);
                    observation = ctx.debug.snapshot();
                } else if (expiry == 2) observation.state = DbgState::Terminated;
                frame([&] { app.binaryView_->render(ctx); });
                const int expectedView = automatic && !expiry ? 4 : 0;
                CHECK(app.binaryView_->activeChild_ && app.binaryView_->activeChild_->mainView_ == expectedView);
                CHECK(!ctx.requestedLiveAssembly);
                CHECK(!ctx.requestedLiveAssemblyTarget.valid());
                ctx.staticAnalysis().cancelAndWaitIdle();
                
            }
        }
        AppContext detached;
        detached.openLiveAssemblyView();
        CHECK(!detached.requestedLiveAssembly && !detached.requestedLiveAssemblyTarget.valid());
    }
    static void automaticCancellation(const std::string& path) {
        using Session = debugger_detail::LifecycleTestAccess;
        std::ifstream input(path, std::ios::binary);
        const std::vector<uint8_t> file((std::istreambuf_iterator<char>(input)), {});
        CHECK(file.size() >= 0x400);
        if (file.size() < 0x400) return;
        std::vector<uint8_t> mapped(0x2000, 0);
        std::copy_n(file.begin(), 0x200, mapped.begin());
        std::copy_n(file.begin() + 0x200, 0x200, mapped.begin() + 0x1000);
        const auto rawPath = path + ".cancel-source.raw";
        const auto otherPath = path + ".cancel-other.raw";
        { std::ofstream output(rawPath, std::ios::binary); output.put('\x90'); output.put('\xc3'); }
        { std::ofstream output(otherPath, std::ios::binary); output.put('\xcc'); output.put('\xc3'); }
        auto paint = [](App& app) {
            workbenchFrame(app, ImVec2(1440, 900));
            CHECK(GImGui->ErrorCountCurrentFrame == 0);
        };
        for (const bool hosted : {false, true}) {
            for (int scenario = 0; scenario != 7; ++scenario) {
                // Explicit cancellation/source supersession, then an unrelated
                // document transition/save. Scenario 4 is a real save failure
                // rejecting the automatic open, which must remain retryable.
                // Scenario 5 supersedes a staged result before the UI commit.
                // Scenario 6 cancels a producer that also throws on completion.
                App app;
                auto& ctx = app.ctx_;
                CHECK(loadRaw(ctx, rawPath, 0x10000, Arch::X64, 0x10000));
                app.applyPendingDocumentCommand();
                ctx.staticAnalysis().cancelAndWaitIdle();
                notes(ctx, "authored cancellation source");
                CHECK(ctx.saveProject());
                const auto source = ctx.staticDocumentId();
                DbgModule module;
                module.base = reinterpret_cast<uint64_t>(mapped.data());
                module.size = mapped.size(); module.name = hosted ? "target.dll" : "cancel.exe";
                module.loadGeneration = 9;
                Gate gate(ctx);
                HANDLE lockedSidecar = INVALID_HANDLE_VALUE;
                auto cleanup = std::unique_ptr<AppContext, std::function<void(AppContext*)>>(&ctx,
                    [&](AppContext*) {
                        gate.release();
                        if (lockedSidecar != INVALID_HANDLE_VALUE) CloseHandle(lockedSidecar);
                        ctx.cancelLiveModuleLoad();
                        AppOwnedTaskTestAccess::finish(ctx);
                        AppOwnedTaskTestAccess::hooks(ctx, {});
                        Session::publishMemoryFixture(ctx.debug, nullptr);
                    });
                Session::publishMemoryFixture(ctx.debug, &module, 71, 0, hosted);
                paint(app); // real application automatic-admission path
                CHECK(ctx.liveModuleLoadPending());
                CHECK(gate.waitEntered());
                if (scenario == 4) {
                    const auto sidecar = ProjectPathForHash(ctx.staticProject().hash);
                    lockedSidecar = CreateFileA(sidecar.c_str(), GENERIC_READ, 0, nullptr,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                    CHECK(lockedSidecar != INVALID_HANDLE_VALUE);
                    notes(ctx, "a real dirty sidecar cannot be replaced while locked");
                } else if (scenario >= 2 && scenario < 4) {
                    const auto engine = ctx.staticEngine() == Engine::Zydis ? Engine::Capstone : Engine::Zydis;
                    CHECK(ctx.setStaticDecoderConfiguration(engine, Arch::X64));
                } else if (scenario < 2) ctx.cancelLiveModuleLoad();
                else if (scenario == 6) {
                    ctx.cancelLiveModuleLoad();
                    gate.failWork = true;
                }
                gate.release();
                if (scenario == 5) {
                    AppContext::BinaryLoadPoll completion;
                    for (int i = 0; i != 1000 && !completion.completed; ++i) {
                        completion = ctx.pollBinaryLoad();
                        if (!completion.completed) Sleep(2);
                    }
                    CHECK(completion.success && ctx.documentCommandPending());
                    const auto engine = ctx.staticEngine() == Engine::Zydis ? Engine::Capstone : Engine::Zydis;
                    CHECK(ctx.setStaticDecoderConfiguration(engine, Arch::X64));
                    app.applyPendingDocumentCommand();
                } else {
                    for (int i = 0; i != 1000 && ctx.liveModuleLoadPending(); ++i) {
                        paint(app);
                        if (ctx.liveModuleLoadPending()) Sleep(2);
                    }
                }
                CHECK(!ctx.liveModuleLoadPending());
                CHECK(ctx.staticDocumentId() == source);
                auto& failed = hosted ? app.dllRetargetFailure_ : app.attachMainDocumentFailure_;
                CHECK(failed.matches(GetCurrentProcessId(), 71, module.base,module.loadGeneration));
                const uint64_t failedRevision = ctx.documentRetryRevision();
                if (scenario == 4) {
                    CHECK(ctx.documentCommandError().find("sidecar") != std::string::npos);
                    CHECK(!ctx.saveProject()); // the real sharing denial still applies
                    CloseHandle(lockedSidecar); lockedSidecar = INVALID_HANDLE_VALUE;
                }
                if (scenario < 4 && scenario % 2 == 0) {
                    CHECK(loadRaw(ctx, otherPath, 0x20000, Arch::X64, 0x20000));
                    app.applyPendingDocumentCommand();
                    CHECK(ctx.staticDocumentId() != source);
                } else {
                    notes(ctx, "unrelated successful save after cancellation or recovery");
                    CHECK(ctx.saveProject());
                }
                CHECK(ctx.documentRetryRevision() != failedRevision);
                const auto chosenDocument = ctx.staticDocumentId();
                paint(app);
                if (scenario == 4) {
                    CHECK(ctx.liveModuleLoadPending());
                    for (int i = 0; i != 1000 && ctx.liveModuleLoadPending(); ++i) {
                        paint(app);
                        if (ctx.liveModuleLoadPending()) Sleep(2);
                    }
                    CHECK(ctx.staticDocumentId() != chosenDocument && ctx.staticBinary().isMappedImage());
                    CHECK(!failed.valid);
                } else {
                    // This is the historical failure: unrelated revision changes
                    // silently admitted another automatic capture after Cancel.
                    const bool restarted = ctx.liveModuleLoadPending() || ctx.documentCommandPending() ||
                        ctx.staticDocumentId() != chosenDocument;
                    CHECK(!restarted);
                    if (restarted) {
                        ctx.cancelLiveModuleLoad();
                        for (int i = 0; i != 1000 && ctx.liveModuleLoadPending(); ++i) {
                            paint(app);
                            if (ctx.liveModuleLoadPending()) Sleep(2);
                        }
                    }
                    for (int i = 0; i != 3; ++i) paint(app);
                    CHECK(!ctx.liveModuleLoadPending() && ctx.staticDocumentId() == chosenDocument);
                    if (scenario == 0) {
                        // Cancellation suppresses only automatic admission. An
                        // explicit manual capture remains available immediately.
                        CHECK(loadLive(ctx, module));
                        for (int i = 0; i != 1000 && ctx.liveModuleLoadPending(); ++i) {
                            paint(app);
                            if (ctx.liveModuleLoadPending()) Sleep(2);
                        }
                        CHECK(ctx.staticDocumentId() != chosenDocument && ctx.staticBinary().isMappedImage());
                        const auto manualDocument = ctx.staticDocumentId();
                        // A replacement session gets its own automatic handoff.
                        Session::publishMemoryFixture(ctx.debug, &module, 72, 0, hosted);
                        paint(app);
                        CHECK(ctx.liveModuleLoadPending());
                        for (int i = 0; i != 1000 && ctx.liveModuleLoadPending(); ++i) {
                            paint(app);
                            if (ctx.liveModuleLoadPending()) Sleep(2);
                        }
                        CHECK(ctx.staticDocumentId() != manualDocument && ctx.staticBinary().isMappedImage());
                        CHECK(ctx.staticRuntimeMetadata().liveImage.sessionGeneration == 72);
                    }
                }
                ctx.staticAnalysis().cancelAndWaitIdle();
                
            }
        }
    }
    static void run(const std::string& path) {
        using Session = debugger_detail::LifecycleTestAccess;
        std::ifstream input(path, std::ios::binary);
        const std::vector<uint8_t> file((std::istreambuf_iterator<char>(input)), {});
        CHECK(file.size() >= 0x400);
        if (file.size() < 0x400) return;
        std::vector<uint8_t> mapped(4 * 1024 * 1024, 0);
        std::copy_n(file.begin(), 0x200, mapped.begin());
        std::copy_n(file.begin() + 0x200, 0x200, mapped.begin() + 0x1000);
        mapped[0x1000] = 0xcc; // masked by authored debugger byte ownership
        DbgModule module;
        module.base = reinterpret_cast<uint64_t>(mapped.data());
        module.size = mapped.size();
        module.name = "authored-live.exe";
        module.path = path;
        module.loadGeneration = 9;
        HANDLE disk = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE |
            FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        BY_HANDLE_FILE_INFORMATION info{};
        CHECK(disk != INVALID_HANDLE_VALUE && GetFileInformationByHandle(disk, &info));
        if (disk != INVALID_HANDLE_VALUE) {
            module.fileIdentity = {true, info.dwVolumeSerialNumber,
                (uint64_t(info.nFileIndexHigh) << 32) | info.nFileIndexLow,
                (uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow,
                (uint64_t(info.ftLastWriteTime.dwHighDateTime) << 32) | info.ftLastWriteTime.dwLowDateTime};
            CloseHandle(disk);
        }
        const std::string rawPath = path + ".live-load.raw";
        { std::ofstream output(rawPath, std::ios::binary); output.put('\x90'); output.put('\xc3'); }
        for (int variant = 0; variant < 9; ++variant) {
            // Capture, matching FILE, cancellation, source switch, stale module,
            // commit-time stale module, and a decoder change during capture.
            mapped[0x1000] = variant == 1 ? file[0x200] : 0xcc;
            App app;
            AppContext& ctx = app.ctx_;
            auto cleanup = std::unique_ptr<AppContext, std::function<void(AppContext*)>>(&ctx,
                [&](AppContext*) {
                    ctx.cancelLiveModuleLoad();
                    AppOwnedTaskTestAccess::finish(ctx);
                    Session::publishMemoryFixture(ctx.debug, nullptr);
                });
            if (variant == 1) {
                CHECK(ctx.beginBinaryLoadPath(path));
                bool loaded = false;
                for (int i = 0; i < 1000; ++i) {
                    const auto result = ctx.pollBinaryLoad();
                    if (result.completed) { loaded = result.success; break; }
                    Sleep(2);
                }
                CHECK(loaded && ctx.applyPendingDocumentCommand().success);
                ctx.staticAnalysis().cancelAndWaitIdle();
                CHECK(installFixtureProject(ctx, nullptr));
            }
            const DocumentId before = ctx.staticDocumentId();
            auto observedModule = module;
            if (variant == 7) observedModule.size = 0; // retain caller's bounded size fallback
            Session::publishMemoryFixture(ctx.debug, &observedModule, 71,
                variant == 1 ? 0 : module.base + 0x1000);
            std::unique_ptr<BinaryViewTab> matchingFileTab;
            auto observation = ctx.debug.snapshot();
            const uint64_t fileEntry = ctx.staticBinary().imageBase() + 0x1000;
            if (variant == 1) {
                matchingFileTab = std::make_unique<BinaryViewTab>(ctx.staticDocumentId());
                matchingFileTab->synchronizeDocumentImage(ctx);
                ctx.staticAnalysis().cancelAndWaitIdle();
                matchingFileTab->codeDataMap_.reset();
                BinaryViewTab::ListRow row{};
                row.type = ListingRowType::CodePage; row.addr = fileEntry; row.aux = 0x200;
                row.sectionIndex = 0; row.codeRegion = 1;
                const auto stamp=matchingFileTab->listingSig(ctx);
                CHECK(matchingFileTab->listingTopology_.publish(stamp,stamp,
                    std::span<const BinaryViewTab::ListRow>{&row,1},{}));
                matchingFileTab->frameSnap_ = &observation;
                matchingFileTab->breakpoints_.insert(fileEntry);
                frame([&] { matchingFileTab->restoreSavedBreakpointBoundaries(ctx); });
                CHECK(matchingFileTab->listingInstructions_.analystAccepted(ImageVA{fileEntry}));
                CHECK(matchingFileTab->staticBreakpointSweepPosition_ ==
                    matchingFileTab->staticBreakpointSweep_.size());
                CHECK(!matchingFileTab->staticBreakpointRetryPending_);
                CHECK(Session::pendingBreakpointAdds(ctx.debug, module.base + 0x1000) == 0);
                // A retained stamp from another session is not a successful
                // identity transition, even with the same PID/module address.
                DocumentRuntimeMetadata::LiveImageIdentity stale;
                stale.valid = true; stale.pid = observation.pid;
                stale.sessionGeneration = observation.sessionGeneration - 1;
                stale.moduleBase = module.base; stale.moduleSize = module.size;
                stale.moduleName = module.name; stale.modulePath = module.path;
                stale.moduleLoadGeneration = module.loadGeneration;
                ctx.setStaticDebugImageIdentity(stale);
                frame([&] { matchingFileTab->armPendingStaticBreakpoints(ctx); });
                CHECK(Session::pendingBreakpointAdds(ctx.debug, module.base + 0x1000) == 0);
            }
            Gate gate(ctx);
            const auto started = std::chrono::steady_clock::now();
            CHECK(loadLive(ctx, observedModule, LiveDocumentOpenOrigin::AttachMain));
            CHECK(std::chrono::steady_clock::now() - started < std::chrono::milliseconds(500));
            CHECK(gate.waitEntered());
            CHECK(ctx.liveModuleLoadPending());
            CHECK(!loadLive(ctx, observedModule));
            const auto polling = std::chrono::steady_clock::now();
            for (int i = 0; i < 100; ++i) CHECK(!ctx.pollBinaryLoad().completed);
            CHECK(std::chrono::steady_clock::now() - polling < std::chrono::milliseconds(500));
            // A real production status frame still paints while the worker waits.
            const auto painting = std::chrono::steady_clock::now();
            frame([&] { app.renderStatusBar(ctx.debug.snapshot()); });
            CHECK(std::chrono::steady_clock::now() - painting < std::chrono::milliseconds(500));
            CHECK(GImGui->ErrorCountCurrentFrame == 0);
            if (variant == 2) {
                ctx.cancelLiveModuleLoad();
                CHECK(std::string(ctx.liveModuleLoadStatus()) == "Cancelling live-image load");
            } else if (variant == 3) {
                // The production worker admits one producer at a time. Use the
                // synchronous fixture load to author a source transition while
                // the live producer is gated, then verify stale adoption fails.
                CHECK(ctx.loadRawPath(rawPath, 0x10000, Arch::X64, 0x10000));
                CHECK(ctx.applyPendingDocumentCommand().success);
            } else if (variant == 4) {
                auto replacement = module;
                ++replacement.loadGeneration;
                Session::publishMemoryFixture(ctx.debug, &replacement, 71);
            } else if (variant == 6) {
                CHECK(ctx.setStaticDecoderConfiguration(Engine::Capstone, Arch::X64));
            } else if (variant == 8) {
                Session::publishMemoryFixture(ctx.debug, &module, 72);
            }
            gate.release();
            AppContext::BinaryLoadPoll result;
            for (int i = 0; i < 1500; ++i) {
                result = ctx.pollBinaryLoad();
                if (result.completed) break;
                Sleep(2);
            }
            CHECK(result.completed && !ctx.liveModuleLoadPending());
            if (variant == 1) {
                CHECK(result.success && result.liveOutcome.success);
                CHECK(ctx.staticDocumentId() == before && !ctx.staticBinary().isMappedImage());
                CHECK(ctx.staticRuntimeMetadata().liveImage.valid);
                CHECK(ctx.staticRuntimeMetadata().liveImage.sessionGeneration == 71);
                CHECK(!ctx.documentCommandPending());
                // The real matching-file worker supplied the only changed input:
                // no new pause, module, instruction, or breakpoint publication.
                uint64_t translated = 0;
                CHECK(matchingFileTab->staticBreakpointRuntimeVA(ctx, fileEntry, translated) &&
                    translated == module.base + 0x1000);
                frame([&] { matchingFileTab->armPendingStaticBreakpoints(ctx); });
                CHECK(Session::pendingBreakpointAdds(ctx.debug, translated) == 1);
                // A fresh validated instruction sweep is a positive control for
                // the same production command path, and cannot enqueue twice.
                matchingFileTab->staticBreakpointSweepDirty_ = true;
                frame([&] { matchingFileTab->armPendingStaticBreakpoints(ctx); });
                CHECK(Session::pendingBreakpointAdds(ctx.debug, translated) == 1);
                frame([&] { matchingFileTab->armPendingStaticBreakpoints(ctx); });
                CHECK(Session::pendingBreakpointAdds(ctx.debug, translated) == 1);
            } else if (variant == 0 || variant == 5 || variant == 7) {
                CHECK(result.success && !result.liveOutcome.success && ctx.documentCommandPending());
                if (variant == 5) {
                    auto replacement = module;
                    ++replacement.loadGeneration;
                    Session::publishMemoryFixture(ctx.debug, &replacement, 71);
                }
                const auto committed = ctx.applyPendingDocumentCommand();
                CHECK(committed.success == (variant != 5));
                if (committed.success) {
                    CHECK(ctx.staticBinary().isMappedImage());
                    CHECK(ctx.staticBinary().bytes().size() == (variant == 7 ? 0x10000 : mapped.size()));
                    CHECK(ctx.staticBinary().bytes()[0x1000] == 0x90);
                    CHECK(ctx.staticRuntimeMetadata().liveImage.moduleLoadGeneration == module.loadGeneration);
                } else CHECK(ctx.staticDocumentId() == before);
            } else {
                CHECK(!result.success && !result.error.empty() && !ctx.documentCommandPending());
                CHECK(result.cancelled == (variant != 4 && variant != 8));
                if (variant != 3) CHECK(ctx.staticDocumentId() == before);
            }
            ctx.staticAnalysis().cancelAndWaitIdle();
            
        }
    }
};
}
