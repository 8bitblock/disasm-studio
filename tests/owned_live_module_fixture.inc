// Actual App load-worker admission/publication using only this fixture's own
// allocation and read-only pseudo process handle. No debuggee or attach loop.
namespace {
struct LiveLoadGate : ds::test::OwnedTaskGate { ~LiveLoadGate() { release(); } };
struct OwnedLiveModuleFixture {
    AppContext& ctx;
    uint8_t* bytes = nullptr;
    DebugTargetIdentity target{GetCurrentProcessId(), 901};
    DbgModule module;
    explicit OwnedLiveModuleFixture(AppContext& owner, size_t allocationBytes = 0x10000) : ctx(owner) {
        bytes = static_cast<uint8_t*>(VirtualAlloc(nullptr, allocationBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        CHECK(bytes != nullptr);
        if (!bytes) throw std::bad_alloc{};
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(bytes);
        dos->e_magic = IMAGE_DOS_SIGNATURE; dos->e_lfanew = 0x80;
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(bytes + 0x80);
        nt->Signature = IMAGE_NT_SIGNATURE;
        nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
        nt->FileHeader.NumberOfSections = 1;
        nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
        nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        nt->OptionalHeader.ImageBase = reinterpret_cast<uint64_t>(bytes);
        nt->OptionalHeader.SectionAlignment = 0x1000; nt->OptionalHeader.FileAlignment = 0x200;
        nt->OptionalHeader.SizeOfImage = 0x2000; nt->OptionalHeader.SizeOfHeaders = 0x400;
        nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
        nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
        auto* section = IMAGE_FIRST_SECTION(nt);
        std::memcpy(section->Name, ".text", 5);
        section->VirtualAddress = 0x1000; section->Misc.VirtualSize = 0x1000;
        section->SizeOfRawData = 0x1000; section->PointerToRawData = 0x1000;
        section->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
        bytes[0x1000] = 0xC3;
        module.base = reinterpret_cast<uint64_t>(bytes); module.size = 0x2000;
        module.name = "owned-live-module.dll"; module.path = "C:\\fixture\\owned-live-module.dll";
        module.loadGeneration = 1; publish();
    }
    void publish() { debugger_detail::LifecycleTestAccess::publishReadOnlyModule(ctx.debug, target, module); }
    bool begin(LiveDocumentOpenOrigin origin = LiveDocumentOpenOrigin::Manual) {
        return ctx.loadLiveModule(target, module, origin);
    }
    ~OwnedLiveModuleFixture() {
        AppOwnedTaskTestAccess::finish(ctx);
        debugger_detail::LifecycleTestAccess::publishReadOnlyModule(ctx.debug, {}, {});
        if (bytes) VirtualFree(bytes, 0, MEM_RELEASE);
    }
};
}

static void checkOwnedLiveModuleLoads(const std::string& path) { return ds::DocumentLifecycleUiFixtureAccess::checkOwnedLiveModuleLoads(path); }
void ds::DocumentLifecycleUiFixtureAccess::checkOwnedLiveModuleLoads(const std::string& path) {
    const int before = failures;
    auto poll = [](AppContext& ctx) {
        AppContext::BinaryLoadPoll result;
        const auto deadline = GetTickCount64() + 5000;
        do { result = ctx.pollBinaryLoad(); if (result.completed) return result; Sleep(1); }
        while (GetTickCount64() < deadline);
        CHECK(false); return result;
    };
    auto ready = [](AppContext& ctx) {
        const auto deadline = GetTickCount64() + 5000;
        while (!AppOwnedTaskTestAccess::ready(ctx) && GetTickCount64() < deadline) Sleep(1);
        CHECK(AppOwnedTaskTestAccess::ready(ctx));
    };
    std::puts("Owned live load: attempt receipts"); std::fflush(stdout);
    { auto app = std::make_unique<App>(); AppExitTestAccess::checkLiveAttempts(*app); }
    // A module clicked in a previous frame is never refreshed into a new
    // target/incarnation at admission, even when its names and base repeat.
    std::puts("Owned live load: captured admission"); std::fflush(stdout);
    for (bool replaceSession : {false,true}) {
        auto context = std::make_unique<AppContext>(); auto& ctx = *context; OwnedLiveModuleFixture target(ctx);
        const auto selectedTarget = target.target; const auto selectedModule = target.module;
        if (replaceSession) ++target.target.sessionGeneration; else ++target.module.loadGeneration;
        target.publish();
        CHECK(!ctx.loadLiveModule(selectedTarget, selectedModule));
        CHECK(AppOwnedTaskTestAccess::clean(ctx) && !ctx.staticBinary().loaded());
    }
    // A hosted target record is evidence from one LOAD_DLL event. A later
    // module at its base must not inherit that automatic document handoff.
    std::puts("Owned live load: hosted event witness"); std::fflush(stdout);
    for (int boundary = 0; boundary < 5; ++boundary) {
        auto context = std::make_unique<AppContext>(); auto& ctx = *context; OwnedLiveModuleFixture target(ctx);
        const auto original = ctx.staticDocumentId();
        auto witness = target.module;
        if (boundary == 0) witness.loadGeneration = 0;
        if (boundary == 1) { ++target.module.loadGeneration; target.publish(); }
        debugger_detail::LifecycleTestAccess::publishHostedModuleWitness(ctx.debug, witness);
        if (boundary < 2) {
            CHECK(!target.begin(LiveDocumentOpenOrigin::HostedDll));
            CHECK(AppOwnedTaskTestAccess::clean(ctx));
            // Explicit selection remains independent from the old automatic witness.
            CHECK(target.begin()); CHECK(poll(ctx).success);
            CHECK(ctx.applyPendingDocumentCommand().success);
            continue;
        }
        CHECK(target.begin(LiveDocumentOpenOrigin::HostedDll)); ready(ctx);
        ++witness.loadGeneration;
        if (boundary == 2)
            debugger_detail::LifecycleTestAccess::publishHostedModuleWitness(ctx.debug, witness);
        const auto result = poll(ctx);
        if (boundary == 2) CHECK(!result.success);
        else {
            CHECK(result.success);
            if (boundary == 3)
                debugger_detail::LifecycleTestAccess::publishHostedModuleWitness(ctx.debug, witness);
            const auto outcome = ctx.applyPendingDocumentCommand([&](DocumentId, bool, std::string&) {
                if (boundary == 4)
                    debugger_detail::LifecycleTestAccess::publishHostedModuleWitness(ctx.debug, witness);
                return true;
            });
            CHECK(outcome.hadCommand && !outcome.success && outcome.liveModule);
        }
        CHECK(ctx.staticDocumentId() == original && !ctx.staticBinary().loaded());
    }
    { auto context = std::make_unique<AppContext>(); auto& ctx = *context; OwnedLiveModuleFixture target(ctx);
      debugger_detail::LifecycleTestAccess::publishHostedModuleWitness(ctx.debug, target.module);
      CHECK(ctx.debug.snapshot().dllTargetLoadGeneration == target.module.loadGeneration);
      CHECK(target.begin(LiveDocumentOpenOrigin::HostedDll)); CHECK(poll(ctx).success);
      const auto outcome = ctx.applyPendingDocumentCommand();
      CHECK(outcome.success && outcome.liveOrigin == LiveDocumentOpenOrigin::HostedDll);
    }
    // Strong launch refusal: neither source, public worker state nor any handoff
    // is published if preparation or thread creation throws.
    std::puts("Owned live load: launch refusal"); std::fflush(stdout);
    for (int phase : {0,1}) for (bool allocation : {false,true}) {
        auto context = std::make_unique<AppContext>(); auto& ctx = *context; OwnedLiveModuleFixture target(ctx); LiveLoadGate gate;
        gate.failLaunch = phase; gate.launchBadAlloc = allocation;
        AppOwnedTaskTestAccess::hooks(ctx, gate.hooks(false));
        const auto original = ctx.staticDocumentId();
        CHECK(!target.begin() && AppOwnedTaskTestAccess::clean(ctx));
        CHECK(ctx.staticDocumentId() == original && !ctx.staticBinary().loaded());
    }
    std::puts("Owned live load: cancellation and retirement"); std::fflush(stdout);
    for (int scenario = 0; scenario < 7; ++scenario) {
        auto context = std::make_unique<AppContext>(); auto& ctx = *context; OwnedLiveModuleFixture target(ctx); LiveLoadGate gate;
        AppOwnedTaskTestAccess::hooks(ctx, gate.hooks());
        const auto original = ctx.staticDocumentId();
        CHECK(target.begin(LiveDocumentOpenOrigin::AttachMain));
        CHECK(ctx.binaryLoadPending() && ctx.documentCommandPending() && gate.waitEntered());
        CHECK(!ctx.staticBinary().loaded() && !target.begin() && !ctx.beginBinaryLoadPath(path));
        if (scenario == 0) ctx.cancelBinaryLoad();
        if (scenario == 1) { ++target.target.sessionGeneration; target.publish(); }
        if (scenario == 2) { ++target.module.loadGeneration; target.publish(); }
        if (scenario == 3) CHECK(ctx.setStaticDecoderConfiguration(ctx.staticEngine(), Arch::X86));
        if (scenario == 4) {
            CHECK(ctx.loadRawPath(path, 0, Arch::X64, 0, {}, {}));
            CHECK(ctx.applyPendingDocumentCommand().success);
        }
        if (scenario == 5) gate.failWork = true;
        gate.release();
        if (scenario == 6) { ready(ctx); ctx.cancelBinaryLoad(); }
        const auto result = poll(ctx);
        CHECK(result.completed && !result.success && result.liveOutcome.liveModule);
        CHECK(result.liveOutcome.livePid == GetCurrentProcessId() && result.liveOutcome.liveSessionGeneration == 901);
        CHECK(result.liveOutcome.liveOrigin == LiveDocumentOpenOrigin::AttachMain && result.liveOutcome.liveModuleGeneration == 1);
        CHECK(!ctx.binaryLoadPending() && AppOwnedTaskTestAccess::clean(ctx));
        if (scenario != 4) CHECK(ctx.staticDocumentId() == original && !ctx.staticBinary().loaded());
        if (scenario == 0 || scenario == 6) CHECK(result.cancelled);
        if (scenario == 5) CHECK(result.error.find("injected owned completion failure") != std::string::npos);
    }
    // A completed producer stays busy until consumed; replacement at either
    // adoption boundary retires it without changing the current document.
    std::puts("Owned live load: publication barriers"); std::fflush(stdout);
    for (int boundary = 0; boundary < 6; ++boundary) {
        auto context = std::make_unique<AppContext>(); auto& ctx = *context; OwnedLiveModuleFixture target(ctx);
        const auto original = ctx.staticDocumentId();
        if (boundary == 3) { target.module.size = 0; target.publish(); }
        CHECK(target.begin()); ready(ctx);
        CHECK(ctx.binaryLoadPending() && !target.begin());
        if (boundary == 0) { ++target.module.loadGeneration; target.publish(); }
        const auto result = poll(ctx);
        if (boundary == 0) CHECK(!result.success);
        else {
            CHECK(result.success && !ctx.staticBinary().loaded());
            if (boundary == 1) { ++target.module.loadGeneration; target.publish(); }
            if (boundary == 3) { target.module.size = 0x2000; target.publish(); }
            const auto outcome = ctx.applyPendingDocumentCommand([&](DocumentId, bool, std::string& error) {
                if (boundary == 2) { ++target.module.loadGeneration; target.publish(); }
                if (boundary == 4) CHECK(ctx.setStaticDecoderConfiguration(ctx.staticEngine(), Arch::X86));
                if (boundary == 5) { error = "retained source save/transition refused"; return false; }
                return true;
            });
            CHECK(outcome.hadCommand && !outcome.success && outcome.liveModule);
        }
        CHECK(ctx.staticDocumentId() == original && !ctx.staticBinary().loaded());
    }
    // Native reads of owned pages: a complete first chunk plus an inaccessible
    // second chunk is an actual nonzero prefix, independent of partial-read OS behavior.
    std::puts("Owned live load: native owned prefixes"); std::fflush(stdout);
    for (bool prefix : {false,true}) {
        auto context = std::make_unique<AppContext>(); auto& ctx = *context; OwnedLiveModuleFixture target(ctx, 0x101000);
        target.module.size = 0x101000; target.publish();
        DWORD previous = 0;
        CHECK(VirtualProtect(target.bytes + (prefix ? 0x100000 : 0),
            0x1000, PAGE_NOACCESS, &previous) != FALSE);
        CHECK(target.begin()); const auto result = poll(ctx);
        if (prefix) {
            CHECK(result.success);
            const auto outcome = ctx.applyPendingDocumentCommand();
            CHECK(outcome.success && !outcome.warning.empty());
            CHECK(ctx.staticBinary().bytes().size() == 0x100000);
            CHECK(ctx.staticRuntimeMetadata().liveImage.moduleSize == 0x101000);
        } else {
            CHECK(!result.success && !result.error.empty());
            CHECK(!ctx.staticBinary().loaded() && AppOwnedTaskTestAccess::clean(ctx));
        }
    }
    // A successful document publication must still return its completion when
    // an optional registry/warning allocation is refused afterward.
    std::puts("Owned live load: publication allocation sweep"); std::fflush(stdout);
    bool refusedBefore = false, committedWithRefreshRefusal = false;
    for (ptrdiff_t count = 0; count < 128 && !(refusedBefore && committedWithRefreshRefusal); ++count) {
        std::printf("Owned live allocation: %td\n", count); std::fflush(stdout);
        auto context = std::make_unique<AppContext>(); auto& ctx = *context; OwnedLiveModuleFixture target(ctx);
        CHECK(target.begin()); CHECK(poll(ctx).success);
        const auto original = ctx.staticDocumentId();
        bool escaped = false; AppContext::DocumentCommandOutcome outcome;
        try {
            outcome = ctx.applyPendingDocumentCommand([&](DocumentId, bool, std::string&) {
                metadataAllocationFailure = count; metadataAllocationPersistent = true; return true;
            });
        } catch (...) { escaped = true; }
        metadataAllocationFailure = -1; metadataAllocationPersistent = false;
        if (ctx.staticDocumentId() != original) {
            CHECK(!escaped && outcome.success && outcome.opened && outcome.current == ctx.staticDocumentId());
            CHECK(outcome.liveModule && outcome.liveModuleGeneration == target.module.loadGeneration && ctx.binaryJustLoaded);
            CHECK(ctx.projectRevision == ctx.staticDocumentEditTicket().revision);
            committedWithRefreshRefusal |= outcome.refreshIncomplete;
        } else {
            CHECK(!outcome.success && !ctx.staticBinary().loaded()); refusedBefore = true;
        }
    }
    CHECK(refusedBefore && committedWithRefreshRefusal);
    std::puts("Owned live load: exact known and unknown extents"); std::fflush(stdout);
    for (bool unknownSize : {false,true}) {
        auto context = std::make_unique<AppContext>(); auto& ctx = *context; OwnedLiveModuleFixture target(ctx);
        if (unknownSize) { target.module.size = 0; target.publish(); }
        CHECK(target.begin()); CHECK(poll(ctx).success);
        const auto outcome = ctx.applyPendingDocumentCommand();
        CHECK(outcome.success && outcome.liveModule && outcome.opened);
        CHECK(ctx.staticBinary().loaded() && ctx.staticBinary().isMappedImage());
        CHECK(ctx.staticBinary().imageBase() == target.module.base && ctx.staticBinary().machine() == MachineArch::X64);
        CHECK(ctx.staticRuntimeMetadata().liveImage.moduleLoadGeneration == target.module.loadGeneration);
        CHECK(ctx.staticRuntimeMetadata().liveImage.moduleSize == target.module.size);
        CHECK(ctx.staticBinary().bytes().size() == (unknownSize ? 0x10000 : 0x2000));
        CHECK(unknownSize ? !outcome.warning.empty() : outcome.warning.empty());
    }
    std::printf("Owned live module loading: %s (%d new failure(s))\n", failures == before ? "passed" : "FAILED", failures-before);
}
