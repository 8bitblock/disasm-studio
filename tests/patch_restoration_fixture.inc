#include "fixtures/native_allocation_fixture.h"
#include "fixtures/software_breakpoint_fixture.h"
// FILE restoration uses the real production transaction, including failures
// that leave the selected record available for the user to inspect/retry.
static void checkStaticPatchRestoration(const std::string& path) { return ds::PatchUiFixtureAccess::checkStaticPatchRestoration(path); }

void ds::PatchUiFixtureAccess::checkStaticPatchRestoration(const std::string& path) {
    const int failuresBefore = failures;
    Fixture f(path);
    size_t available = 0;
    const uint8_t* original = f.ctx.staticBinary().ptrFromVA(kTarget, available);
    CHECK(original && available >= 8);
    if (!original || available < 8) return;
    const std::vector<uint8_t> pristine(original, original + 8);
    // Every optional allocation after a prepared FILE commit must preserve
    // acceptance, history and exact pending boundary ownership. Injection also
    // covers status/toast and the caller's selected-start refresh work.
    size_t postcommitFaults=0;
    bool reachedUnfaulted=false;
    for (ptrdiff_t fault=0;fault<128;++fault) {
        Fixture attempt(path);
        auto prepared = attempt.ctx.prepareStaticPatchEdit(
            UpsertDocumentPatch{ImageVA{kTarget},0,{0x90,0x90,0x90,0x90}},"FILE allocation regression");
        CHECK(prepared.ready());
        std::vector<uint64_t> boundaries{kTarget};
        std::string().swap(attempt.tab->codeExportStatus_);
        attempt.tab->codeExportStarted_=true; attempt.tab->decompValid_=true;
        const auto before=attempt.ctx.staticDocumentEditTicket();
        bool accepted=false, escaped=false;
        metadataAllocationFailure=fault;
        try { accepted=attempt.tab->commitPatchTransaction(attempt.ctx,std::move(prepared),"FILE allocation regression",
            DocumentLiveImageCommit::InvalidateMappedIdentity,false,true,std::move(boundaries)); }
        catch (const std::bad_alloc&) { escaped=true; }
        const bool injected=metadataAllocationFailure<0;
        metadataAllocationFailure=-1;
        CHECK(accepted && !escaped);
        CHECK(attempt.ctx.staticProject().patches.size()==1);
        CHECK(attempt.ctx.staticDocumentEditTicket().revision==before.revision+1);
        CHECK(!attempt.tab->codeExportStarted_ && !attempt.tab->decompValid_);
        if (injected) {
            ++postcommitFaults;
            if (attempt.tab->filePatchRefresh_) {
                CHECK(attempt.tab->filePatchRefresh_->selectedBoundaries==std::vector<uint64_t>{kTarget});
                CHECK(attempt.tab->listingTopology_.pages().empty() && attempt.tab->functionsDirty_);
                for (int retry=0;retry<2;++retry) {
                    std::string().swap(attempt.tab->codeExportStatus_);
                    metadataAllocationFailure=0;
                    attempt.tab->pumpFilePatchRefresh(attempt.ctx);
                    metadataAllocationFailure=-1;
                    CHECK(attempt.tab->filePatchRefresh_ && attempt.ctx.staticProject().patches.size()==1);
                    CHECK(attempt.ctx.staticDocumentEditTicket().revision==before.revision+1);
                }
                attempt.tab->pumpFilePatchRefresh(attempt.ctx);
                CHECK(!attempt.tab->filePatchRefresh_);
            } else {
                // Lower-level optional observers may handle their own fault.
                // Completion still requires the exact new selected start.
                const auto* boundary=attempt.tab->listingInstructions_.acceptedSnapshot(ImageVA{kTarget});
                std::printf("[file-postcommit] internally handled allocation=%td current-boundary=%d\n",fault,boundary!=nullptr);
                CHECK(boundary && !boundary->bytes.empty() && boundary->bytes.front()==0x90);
            }
        } else {
            reachedUnfaulted=true;
        }
        attempt.tab->revertPatchAt(attempt.ctx,kTarget,0);
        CHECK(attempt.ctx.staticProject().patches.empty());
        size_t restoredSize=0;
        const auto* restored=attempt.ctx.staticBinary().ptrFromVA(kTarget,restoredSize);
        CHECK(restored && restoredSize>=pristine.size() && std::equal(pristine.begin(),pristine.end(),restored));
        if (reachedUnfaulted) break;
    }
    CHECK(postcommitFaults>0 && reachedUnfaulted);
    std::printf("FILE postcommit allocation boundaries: %zu accepted faults; retry/revert checked\n",postcommitFaults);
    size_t callerAcceptedFaults=0;
    bool callerUnfaulted=false;
    for (ptrdiff_t fault=0;fault<512;++fault) {
        Fixture attempt(path);
        std::string().swap(attempt.tab->codeExportStatus_);
        BinaryViewTab::PatchApplyOutcome outcome;
        bool accepted=false,escaped=false;
        metadataAllocationFailure=fault;
        try { accepted=attempt.tab->applyPatchBytes(attempt.ctx,ImageVA{kTarget},
            {0x90,0x90,0x90,0x90},4,false,&outcome,true); }
        catch (const std::bad_alloc&) { escaped=true; }
        const bool injected=metadataAllocationFailure<0;
        metadataAllocationFailure=-1;
        if (!attempt.ctx.staticProject().patches.empty()) {
            CHECK(accepted && !escaped && outcome.staticCommitted && outcome.liveComplete && !outcome.pending);
            CHECK(attempt.ctx.staticProject().patches.size()==1);
            if (injected) ++callerAcceptedFaults;
            attempt.tab->pumpFilePatchRefresh(attempt.ctx);
            CHECK(!attempt.tab->filePatchRefresh_);
            attempt.tab->revertPatchAt(attempt.ctx,kTarget,0);
            CHECK(attempt.ctx.staticProject().patches.empty());
        } else CHECK(!accepted && !outcome.staticCommitted);
        if (!injected) { callerUnfaulted=true; break; }
    }
    CHECK(callerAcceptedFaults>0 && callerUnfaulted);
    std::printf("FILE patch caller allocation sweep: %zu accepted faults; popup outcome preserved\n",callerAcceptedFaults);
    {
        Fixture attempt(path);
        auto prepared=attempt.ctx.prepareStaticPatchEdit(
            UpsertDocumentPatch{ImageVA{kTarget},0,{0x90,0x90}},"old refresh");
        std::string().swap(attempt.tab->codeExportStatus_);
        metadataAllocationFailure=0;
        const bool accepted=attempt.tab->commitPatchTransaction(attempt.ctx,std::move(prepared),"old refresh",
            DocumentLiveImageCommit::InvalidateMappedIdentity,false,false);
        metadataAllocationFailure=-1;
        CHECK(accepted && attempt.tab->filePatchRefresh_);
        auto replacement=attempt.ctx.prepareStaticPatchEdit(
            UpsertDocumentPatch{ImageVA{kTarget+4},0,{0xCC,0xCC}},"new image");
        CHECK(attempt.ctx.commitStaticPatchEdit(std::move(replacement)).accepted());
        attempt.tab->patchStatus_="new image status";
        attempt.tab->pumpFilePatchRefresh(attempt.ctx);
        CHECK(!attempt.tab->filePatchRefresh_ && attempt.tab->patchStatus_=="new image status");
        CHECK(attempt.ctx.staticProject().patches.size()==2);
    }
    auto bytesAtTarget = [&] {
        size_t currentAvailable = 0;
        const uint8_t* current = f.ctx.staticBinary().ptrFromVA(kTarget, currentAvailable);
        CHECK(current && currentAvailable >= pristine.size());
        return current && currentAvailable >= pristine.size()
            ? std::vector<uint8_t>(current, current + pristine.size())
            : std::vector<uint8_t>{};
    };

    CHECK(f.tab->applyPatchBytes(f.ctx, ImageVA{kTarget}, {0x90, 0x90, 0x90, 0x90}, 4, false));
    const std::vector<uint8_t> patched = bytesAtTarget();
    const uint64_t patchedRevision = f.ctx.staticBinary().imageRevision();
    // Corrupt saved records enter through the real install/recovery boundary.
    // They cannot be injected into an already committed typed patch table.
    {
        ProjectState rejected=f.ctx.staticProject();
        rejected.patches.push_back({UINT64_MAX,{0x11},{0x22}});
        Fixture malformed(path,true,&rejected);
        CHECK(malformed.ctx.staticProject().patches.size()==2 && malformed.ctx.staticProject().patchRecoveryPending);
        const auto rejectedBytes=malformed.ctx.staticBinary().bytes();
        const auto rejectedRevision=malformed.ctx.staticDocumentEditTicket().revision;
        CHECK(!malformed.tab->restoreSavedPatches(malformed.ctx,true));
        CHECK(malformed.tab->patchStatus_.find("patch #2")!=std::string::npos);
        CHECK(malformed.tab->patchStatus_.find("overflows")!=std::string::npos);
        CHECK(malformed.tab->patchStatus_.find("rolled back")==std::string::npos);
        malformed.tab->revertPatchAt(malformed.ctx,kTarget,0);
        CHECK(malformed.tab->patchStatus_.find("saved records were not applied")!=std::string::npos);
        CHECK(malformed.ctx.staticProject().patches.size()==2 && malformed.ctx.staticBinary().bytes()==rejectedBytes);
        CHECK(malformed.ctx.staticDocumentEditTicket().revision==rejectedRevision);
        CHECK(bytesAtTarget()==patched && f.ctx.staticBinary().imageRevision()==patchedRevision);
    }

    f.tab->revertPatchAt(f.ctx, kTarget, 0);
    CHECK(f.ctx.staticProject().patches.empty());
    CHECK(bytesAtTarget() == pristine);
    f.tab->revertPatchAt(f.ctx, kTarget);
    CHECK(f.tab->patchStatus_.find("no recorded patch") != std::string::npos);

    // Exact rows distinguish same-address alternatives. Removing an inactive
    // row must keep the active bytes and must not bump the image revision.
    ProjectState alternative=f.ctx.staticProject();alternative.patchSets={{9,"inactive alternative",false}};
    CHECK(installFixtureProject(f.ctx,&alternative));
    CHECK(f.tab->restoreSavedPatches(f.ctx));
    CHECK(f.tab->applyPatchBytes(f.ctx, ImageVA{kTarget}, {0x90, 0x90}, 2, false));
    f.tab->patchDestinationSetId_ = 9;
    CHECK(f.tab->applyPatchBytes(f.ctx, ImageVA{kTarget}, {0xCC, 0xCC}, 2, false));
    CHECK(f.ctx.staticProject().patches.size() == 2);
    const std::vector<uint8_t> activeBytes = bytesAtTarget();
    const uint64_t activeRevision = f.ctx.staticBinary().imageRevision();
    f.tab->revertPatchAt(f.ctx, kTarget);
    CHECK(f.ctx.staticProject().patches.size() == 2);
    CHECK(f.tab->patchStatus_.find("exact row") != std::string::npos);
    f.tab->revertPatchAt(f.ctx, kTarget, 1);
    CHECK(f.ctx.staticProject().patches.size() == 1);
    CHECK(f.ctx.staticProject().patches.front().patchSetId == 0);
    CHECK(bytesAtTarget() == activeBytes);
    CHECK(f.ctx.staticBinary().imageRevision() == activeRevision);
    f.tab->revertPatchAt(f.ctx, kTarget, 0);
    CHECK(f.ctx.staticProject().patches.empty());
    CHECK(bytesAtTarget() == pristine);
    std::printf("Static patch restoration: %s (%d new failure(s))\n",
        failures == failuresBefore ? "passed" : "FAILED", failures - failuresBefore);
}

// Opt-in integration through the production Binary View patch/revert methods
// and the real debugger. Only a contained copy of this harness is launched;
// no existing process, executable code in the child, or user file is modified.
static bool waitPatchRestorationPause(Debugger& debugger) { return ds::PatchUiFixtureAccess::waitPatchRestorationPause(debugger); }

bool ds::PatchUiFixtureAccess::waitPatchRestorationPause(Debugger& debugger) {
    const ULONGLONG deadline = GetTickCount64() + 8000;
    do {
        const DbgSnapshot current = debugger.snapshot();
        if (current.state == DbgState::Paused) return true;
        if (current.state == DbgState::Terminated) return false;
        Sleep(5);
    } while (GetTickCount64() < deadline);
    return false;
}

static bool waitPatchRestorationBreakpoint(Debugger& debugger,
                                           DebugTargetIdentity owner,
                                           uint64_t address, bool armed) { return ds::PatchUiFixtureAccess::waitPatchRestorationBreakpoint(debugger, owner, address, armed); }

bool ds::PatchUiFixtureAccess::waitPatchRestorationBreakpoint(Debugger& debugger,
                                           DebugTargetIdentity owner,
                                           uint64_t address, bool armed) {
    const ULONGLONG deadline = GetTickCount64() + 4000;
    do {
        const DbgSnapshot current = debugger.snapshot();
        if (current.state != DbgState::Paused ||
            !DebugTargetIdentityMatches(
                {current.pid, current.sessionGeneration}, owner))
            return false;
        const auto found = std::find_if(current.breakpoints.begin(),
            current.breakpoints.end(), [&](const auto& bp) {
                return bp.address == address;
            });
        if (armed ? found != current.breakpoints.end() && found->armed &&
                        found->error.empty()
                  : found == current.breakpoints.end())
            return true;
        Sleep(5);
    } while (GetTickCount64() < deadline);
    return false;
}

static void checkLivePatchByteRestoration(const std::string& path) { return ds::PatchUiFixtureAccess::checkLivePatchByteRestoration(path); }

void ds::PatchUiFixtureAccess::checkLivePatchByteRestoration(const std::string& path) {
    char enabled[8]{};
    if (!GetEnvironmentVariableA("DS_PATCH_RESTORATION_LIVE_TEST", enabled,
                                 static_cast<DWORD>(sizeof(enabled))) ||
        enabled[0] != '1') {
        std::printf("SKIP live patch restoration (set DS_PATCH_RESTORATION_LIVE_TEST=1)\n");
        return;
    }
    const int failuresBefore = failures;
    Fixture f(path);
    char executable[MAX_PATH]{};
    const DWORD executableLength = GetModuleFileNameA(nullptr, executable, MAX_PATH);
    CHECK(executableLength != 0 && executableLength < MAX_PATH);
    if (!executableLength || executableLength >= MAX_PATH) return;

    // The child takes its bounded sleep branch before creating ImGui/AppContext.
    // The inherited marker cannot recur into another copy of the test suite.
    const DWORD oldLength = GetEnvironmentVariableA(
        "DS_PATCH_RESTORATION_CHILD", nullptr, 0);
    std::vector<char> oldMarker(oldLength ? oldLength : 1, '\0');
    if (oldLength)
        GetEnvironmentVariableA("DS_PATCH_RESTORATION_CHILD", oldMarker.data(),
                                static_cast<DWORD>(oldMarker.size()));
    CHECK(SetEnvironmentVariableA("DS_PATCH_RESTORATION_CHILD", "1") != FALSE);
    std::string error;
    const bool launched = f.ctx.debug.launchAndAttach(
        executable, error, true, /*containedJob=*/true);
    CHECK(SetEnvironmentVariableA("DS_PATCH_RESTORATION_CHILD",
                                 oldLength ? oldMarker.data() : nullptr) != FALSE);
    CHECK(launched);
    if (!launched) {
        std::printf("Live patch restoration launch failed: %s\n", error.c_str());
        return;
    }
    CHECK(waitPatchRestorationPause(f.ctx.debug));
    f.detached = f.ctx.debug.snapshot();
    if (f.detached.state != DbgState::Paused) return;
    const DebugTargetIdentity owner{
        f.detached.pid, f.detached.sessionGeneration
    };
    CHECK(owner.valid() && !f.detached.is32 && f.detached.containedJob);
    const uint64_t originalRip = f.detached.regs.rip;
    const uint32_t originalTid = f.detached.activeTid;

    constexpr size_t imageSize = 128 * 4096;
    const uint64_t scratch = ds::test::AllocateFixtureMemory(f.ctx.debug, imageSize);
    CHECK(scratch != 0);
    if (!scratch) return;
    const uint64_t target = scratch + kTarget;
    size_t available = 0;
    const uint8_t* original = f.ctx.staticBinary().ptrFromVA(kTarget, available);
    CHECK(original && available >= 4);
    if (!original || available < 4) return;
    const std::vector<uint8_t> pristine(original, original + 4);
    const std::vector<uint8_t> patched{0x90, 0x90, 0x90, 0x90};
    CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(f.ctx.debug, ds::test::MemoryAuthority(f.ctx.debug.snapshot(), {owner.pid, owner.sessionGeneration}), RuntimeVA{target}, pristine.data(), pristine.size())));

    // Publish the same test-owned scratch incarnation to both native owner and
    // retained frame. A frame-only mapping cannot authorize native consumption.
    DbgModule module;
    module.base = scratch;
    module.size = imageSize;
    module.name = "patch-restoration-scratch";
    module.path = path;
    module.loadGeneration = 1;
    installFixtureDebugModule(f.ctx.debug,module);
    f.detached = f.ctx.debug.snapshot();
    DocumentRuntimeMetadata::LiveImageIdentity identity;
    identity.valid = true;
    identity.pid = owner.pid;
    identity.sessionGeneration = owner.sessionGeneration;
    identity.moduleBase = module.base;
    identity.moduleSize = module.size;
    identity.moduleName = module.name;
    identity.modulePath = module.path;
    identity.moduleLoadGeneration = module.loadGeneration;
    f.ctx.setStaticDebugImageIdentity(identity);
    f.tab->mainView_ = 0;
    f.tab->frameSnap_ = &f.detached;

    checkLiveMultiRowPatch(f, scratch);
    f.ctx.setStaticDebugImageIdentity(identity);
    checkLiveWorkflowSelectionNops(f, scratch);
    f.ctx.setStaticDebugImageIdentity(identity);

    // Numeric observations use the same real, test-owned debugger process.
    // Decode absolute memory operands through the production x64 decoder.
    const uint64_t scalarAddress = scratch + 0x12340;
    const uint8_t ten[] = {10, 0, 0, 0};
    const uint8_t eleven[] = {11, 0, 0, 0};
    CHECK(f.ctx.debug.memorySessionMatches(owner));
    CHECK(!f.ctx.debug.memorySessionMatches({owner.pid, owner.sessionGeneration + 1}));
    CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(f.ctx.debug, ds::test::MemoryAuthority(f.ctx.debug.snapshot(), {owner.pid, owner.sessionGeneration}), RuntimeVA{scalarAddress}, ten, sizeof(ten))));
    auto scalarInstruction = [&](uint64_t address, bool byteWidth) {
        uint8_t bytes[9]{};
        bytes[0] = byteWidth ? 0xA0 : 0xA1; // mov al/eax, moffs64
        std::memcpy(bytes + 1, &address, sizeof(address));
        Instruction instruction;
        CHECK(f.ctx.staticDisassembler()->decodeOne(bytes, sizeof(bytes), scratch, instruction));
        return instruction;
    };
    const Instruction scalar = scalarInstruction(scalarAddress, false);
    auto observeScalar = [&](const Instruction& instruction) {
        MemoryValueHint value;
        frame([&] { value = f.tab->memoryValueHint(f.ctx, instruction, &f.detached); });
        return value;
    };
    CHECK(observeScalar(scalar).text.find(" = 10 (u32, 0x0000000A)") != std::string::npos);
    CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(f.ctx.debug, ds::test::MemoryAuthority(f.ctx.debug.snapshot(), {owner.pid, owner.sessionGeneration}), RuntimeVA{scalarAddress}, eleven, sizeof(eleven))));
    for (int i = 0; i < 20; ++i) frame([] {}); // advance the visible sample clock beyond 250 ms
    CHECK(observeScalar(scalar).text.find(" = 11 (u32, 0x0000000B)") != std::string::npos);

    // A one-byte operand at a page end must remain readable even when the next
    // page is inaccessible. Wider operands at that same address are unavailable.
    SYSTEM_INFO systemInfo{};
    GetSystemInfo(&systemInfo);
    const uint64_t edgeAddress = scratch + systemInfo.dwPageSize - 1;
    const uint8_t edgeByte = 127;
    CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(f.ctx.debug, ds::test::MemoryAuthority(f.ctx.debug.snapshot(), {owner.pid, owner.sessionGeneration}), RuntimeVA{edgeAddress}, &edgeByte, 1)));
    HANDLE childProcess = static_cast<HANDLE>(f.ctx.debug.duplicateProcessHandleForSession(owner));
    CHECK(childProcess != nullptr);
    if (childProcess) {
        DWORD oldProtection = 0;
        const BOOL protectedPage = VirtualProtectEx(childProcess,
            reinterpret_cast<void*>(scratch + systemInfo.dwPageSize),
            systemInfo.dwPageSize, PAGE_NOACCESS, &oldProtection);
        CHECK(protectedPage != FALSE);
        if (protectedPage) {
            CHECK(observeScalar(scalarInstruction(edgeAddress, true)).text.find(" = 127 (u8, 0x7F)") != std::string::npos);
            CHECK(observeScalar(scalarInstruction(edgeAddress, false)).text.find("unavailable (u32)") != std::string::npos);
            DWORD ignored = 0;
            CHECK(VirtualProtectEx(childProcess,
                reinterpret_cast<void*>(scratch + systemInfo.dwPageSize),
                systemInfo.dwPageSize, oldProtection, &ignored) != FALSE);
        }
        CloseHandle(childProcess);
    }

    auto logicalBytes = [&] {
        std::vector<uint8_t> bytes(pristine.size());
        CHECK(f.ctx.debug.readMemoryMasked(DebugTargetIdentity{owner.pid, owner.sessionGeneration}, RuntimeVA{target}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(bytes.data()), bytes.size()}) == bytes.size());
        return bytes;
    };
    auto rawByte = [&] {
        uint8_t byte = 0;
        CHECK(f.ctx.debug.readMemory(DebugTargetIdentity{owner.pid, owner.sessionGeneration}, RuntimeVA{target + 1}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&byte), 1}) == 1);
        return byte;
    };
    auto addBreakpoint = [&] {
        // This is real private memory. The synthetic FILE patch mapping cannot
        // grant MEM_IMAGE breakpoint authority; hide just that fixture mapping
        // through this held-event operation, then restore its exact inventory.
        withFixtureModuleHidden(f.ctx.debug,module,[&] {
            CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(f.ctx.debug,owner,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{target + 1}); })));
        });
        CHECK(waitPatchRestorationBreakpoint(f.ctx.debug, owner, target + 1, true));
        CHECK(rawByte() == 0xCC);
    };
    auto removeBreakpoint = [&] {
        withFixtureModuleHidden(f.ctx.debug,module,[&] {
            CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(f.ctx.debug,owner,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::DebugSoftwareBreakpointRemove{ds::test::BreakpointIdAt(bpSnapshot,ds::RuntimeVA{target + 1})}; })));
        });
        CHECK(waitPatchRestorationBreakpoint(f.ctx.debug, owner, target + 1, false));
    };
    auto applyPatch = [&] {
        // A real FILE edit retires its backing-file stamp even after a verified
        // live mirror. Each independent scratch scenario starts pristine again,
        // so reestablish only this synthetic mapping after checking that state.
        CHECK(f.ctx.staticProject().patches.empty());
        CHECK(f.tab->livePatchOriginals_.empty());
        CHECK(logicalBytes() == pristine);
        f.ctx.setStaticDebugImageIdentity(identity);
        BinaryViewTab::PatchApplyOutcome outcome;
        CHECK(f.tab->applyPatchBytes(f.ctx, ImageVA{kTarget}, patched,
            static_cast<uint32_t>(patched.size()), false, &outcome));
        CHECK(outcome.pending && outcome.command && !outcome.staticCommitted && outcome.liveRequested && !outcome.liveComplete);
        CHECK(waitLivePatch(f));
        CHECK(ds::test::MemoryCommitted(f.ctx.debug.observe(outcome.command)));
        CHECK(f.ctx.staticProject().patches.size() == 1);
        const auto saved = f.tab->livePatchOriginals_.find(kTarget);
        CHECK(saved != f.tab->livePatchOriginals_.end());
        if (saved != f.tab->livePatchOriginals_.end())
            CHECK(saved->second.bytes == pristine);
        CHECK(logicalBytes() == patched);
    };
    auto checkRestored = [&] {
        CHECK(waitLivePatch(f));
        CHECK(f.ctx.staticProject().patches.empty());
        CHECK(f.tab->livePatchOriginals_.empty());
        CHECK(f.tab->livePatchSetOwners_.empty());
        CHECK(f.tab->livePatchOriginalBytes_ == 0);
        CHECK(logicalBytes() == pristine);
        size_t currentAvailable = 0;
        const uint8_t* current = f.ctx.staticBinary().ptrFromVA(kTarget, currentAvailable);
        CHECK(current && currentAvailable >= pristine.size());
        if (current && currentAvailable >= pristine.size())
            CHECK(std::equal(pristine.begin(), pristine.end(), current));
    };

    // An armed INT3 inside the span must remain physical debugger ownership,
    // while the retained patch original and final restored bytes remain logical.
    addBreakpoint();
    applyPatch();
    f.tab->revertPatchAt(f.ctx, kTarget);
    checkRestored();
    CHECK(rawByte() == 0xCC);
    removeBreakpoint();
    CHECK(rawByte() == pristine[1]);

    // Removing the breakpoint first must not turn a captured trap into a new,
    // unowned INT3 when the patch is reverted later.
    addBreakpoint();
    applyPatch();
    removeBreakpoint();
    CHECK(rawByte() == patched[1]);
    f.tab->revertPatchAt(f.ctx, kTarget);
    checkRestored();
    CHECK(rawByte() == pristine[1]);

    // A malformed loaded project must not change this exact paused target.
    // Keep a pristine FILE snapshot to restore valid saved intent afterward.
    BinaryFile pristineSavedImage=*f.ctx.staticBinary().snapshot();
    addBreakpoint();
    applyPatch();
    ProjectState validSavedProject=f.ctx.staticProject();
    const auto liveMetadata=f.ctx.staticRuntimeMetadata();
    ProjectState rejectedSavedProject=validSavedProject;
    // This saved document describes the already-patched FILE image as its
    // pristine input. The bad second record still refuses the whole recovery.
    for(auto& row:rejectedSavedProject.patches)row.orig=row.bytes;
    rejectedSavedProject.patches.push_back({UINT64_MAX,{0x11},{0x22}});
    BinaryFile rejectedSavedImage=*f.ctx.staticBinary().snapshot();
    CHECK(AppContextFixtureAccess::active(f.ctx).replaceImage(std::move(rejectedSavedImage),
        std::move(rejectedSavedProject),f.ctx.staticDecoderConfig(),DocumentInstallPersistence::DurableSnapshot,liveMetadata));
    AppContextFixtureAccess::synchronizeProjectSaveMirror(f.ctx);
    const auto rejectedBytes=f.ctx.staticBinary().bytes();
    CHECK(!f.tab->restoreSavedPatches(f.ctx,true));
    CHECK(f.ctx.staticProject().patches.size()==2 && f.ctx.staticBinary().bytes()==rejectedBytes);
    CHECK(f.tab->patchStatus_.find("rolled back")==std::string::npos);
    CHECK(f.tab->patchStatus_.find("patch #2")!=std::string::npos);
    CHECK(f.tab->patchStatus_.find("overflows")!=std::string::npos);
    f.tab->revertPatchAt(f.ctx,kTarget);
    CHECK(f.tab->patchStatus_.find("saved records were not applied")!=std::string::npos);
    CHECK(f.tab->livePatchOriginals_.size()==1 && logicalBytes()==patched && rawByte()==0xCC);
    CHECK(AppContextFixtureAccess::active(f.ctx).replaceImage(std::move(pristineSavedImage),
        std::move(validSavedProject),f.ctx.staticDecoderConfig(),DocumentInstallPersistence::DurableSnapshot,liveMetadata));
    AppContextFixtureAccess::synchronizeProjectSaveMirror(f.ctx);
    CHECK(f.tab->restoreSavedPatches(f.ctx,true));
    f.ctx.setStaticDebugImageIdentity(identity);
    f.tab->revertPatchAt(f.ctx, kTarget);
    checkRestored();
    removeBreakpoint();
    CHECK(rawByte() == pristine[1]);

    const DbgSnapshot after = f.ctx.debug.snapshot();
    CHECK(after.state == DbgState::Paused && after.pid == owner.pid &&
          after.sessionGeneration == owner.sessionGeneration &&
          after.regs.rip == originalRip && after.activeTid == originalTid);

    // A post-FILE allocation failure keeps the committed original map exactly
    // once, retires every stale decoded claim, and retries only presentation.
    f.ctx.setStaticDebugImageIdentity(identity);
    BinaryViewTab::PatchApplyOutcome allocationOutcome;
    CHECK(f.tab->applyPatchBytes(f.ctx,ImageVA{kTarget},patched,4,false,&allocationOutcome));
    const auto waitDecision = [&](DebugCommandId command) {
        const auto deadline=GetTickCount64()+5000;
        while (GetTickCount64()<deadline) {
            const auto receipt=f.ctx.debug.observe(command);
            if (receipt.phase==DebugCommandPhase::AwaitingDecision) return true;
            if (receipt.terminal()) return false;
            Sleep(2);
        }
        return false;
    };
    CHECK(waitDecision(allocationOutcome.command));
    std::string().swap(f.tab->codeExportStatus_);
    f.tab->codeExportStarted_=true; f.tab->decompValid_=true; StaticDecompileUiFixtureAccess::ownership(*f.tab,f.ctx,true);
    metadataAllocationFailure=0;
    f.tab->pumpLivePatch(f.ctx);
    CHECK(metadataAllocationFailure==-1);
    metadataAllocationFailure=-1;
    CHECK(f.tab->livePatchWorkflow_ && f.tab->livePatchWorkflow_->fileAdopted && f.tab->livePatchWorkflow_->refreshPending);
    CHECK(f.ctx.staticProject().patches.size()==1 && f.tab->livePatchOriginals_.size()==1);
    CHECK(f.tab->livePatchOriginals_.at(kTarget).bytes==pristine);
    CHECK(!f.tab->codeExportStarted_ && !f.tab->decompValid_ && !f.tab->staticDecompile_.hasOwnership());
    CHECK(f.tab->listingTopology_.pages().empty() && f.tab->functionsDirty_);
    CHECK(waitLivePatch(f));
    CHECK(f.tab->livePatchOriginals_.size()==1 && f.tab->livePatchOriginals_.at(kTarget).bytes==pristine);
    f.tab->revertPatchAt(f.ctx,kTarget); checkRestored();

    // Freeze an actual native terminal receipt before UI adoption, then fault
    // every allocating presentation edge. Repeated pumps may never add the
    // same immutable committed-byte total twice or swap originals back.
    size_t terminalFaults=0;
    bool terminalUnfaulted=false;
    for (ptrdiff_t fault=0;fault<64;++fault) {
        f.ctx.setStaticDebugImageIdentity(identity);
        CHECK(f.tab->applyPatchBytes(f.ctx,ImageVA{kTarget},patched,4,false,&f.tab->patchPopupOutcome_));
        const auto command=f.tab->patchPopupOutcome_.command;
        CHECK(waitDecision(command));
        f.ctx.pollStaticLivePatch(*f.tab->livePatchWorkflow_->workflow);
        const auto deadline=GetTickCount64()+5000;
        auto receipt=f.ctx.debug.observe(command);
        while (!receipt.terminal() && GetTickCount64()<deadline) { Sleep(2); receipt=f.ctx.debug.observe(command); }
        CHECK(receipt.terminal() && receipt.effect==DebugCommandEffect::VerifiedCommitted);
        std::string().swap(f.tab->patchStatus_);
        std::string().swap(f.tab->codeExportStatus_);
        bool escaped=false;
        metadataAllocationFailure=fault;
        try { f.tab->pumpLivePatch(f.ctx); } catch (const std::bad_alloc&) { escaped=true; }
        const bool injected=metadataAllocationFailure<0;
        metadataAllocationFailure=-1;
        CHECK(!escaped);
        CHECK(waitLivePatch(f));
        for (int repeat=0;repeat<3;++repeat) f.tab->pumpLivePatch(f.ctx);
        CHECK(f.tab->patchPopupOutcome_.staticCommitted && f.tab->patchPopupOutcome_.liveComplete);
        CHECK(!f.tab->patchPopupOutcome_.pending && f.tab->patchPopupOutcome_.liveBytesWritten==patched.size());
        CHECK(f.tab->livePatchOriginals_.size()==1 && f.tab->livePatchOriginals_.at(kTarget).bytes==pristine);
        CHECK(f.ctx.staticProject().patches.size()==1 && logicalBytes()==patched);
        f.tab->revertPatchAt(f.ctx,kTarget); checkRestored();
        if (injected) ++terminalFaults;
        else { terminalUnfaulted=true; break; }
    }
    CHECK(terminalFaults>0 && terminalUnfaulted);
    std::printf("LIVE terminal presentation allocation sweep: %zu faults; byte totals adopted once\n",terminalFaults);

    // Module replacement after preparation rejects publication and rolls back
    // only bytes already owned by the original command. No UI retry dispatches
    // a new write against the replacement incarnation.
    f.ctx.setStaticDebugImageIdentity(identity);
    BinaryViewTab::PatchApplyOutcome staleMapping;
    CHECK(f.tab->applyPatchBytes(f.ctx,ImageVA{kTarget},patched,4,false,&staleMapping));
    CHECK(waitDecision(staleMapping.command));
    ++module.loadGeneration; installFixtureDebugModule(f.ctx.debug,module);
    CHECK(waitLivePatch(f));
    const auto refused=f.ctx.debug.observe(staleMapping.command);
    CHECK(refused.terminal() && refused.error==DebugCommandError::ModuleChanged && refused.effect==DebugCommandEffect::VerifiedRestored);
    CHECK(f.ctx.staticProject().patches.empty() && logicalBytes()==pristine);
    --module.loadGeneration; installFixtureDebugModule(f.ctx.debug,module); f.detached=f.ctx.debug.snapshot();

    f.ctx.setStaticDebugImageIdentity(identity);
    BinaryViewTab::PatchApplyOutcome abandoned;
    CHECK(f.tab->applyPatchBytes(f.ctx,ImageVA{kTarget},patched,4,false,&abandoned));
    CHECK(waitDecision(abandoned.command));
    (void)f.tab->retryPendingPatchRollback(f.ctx); // same native ID, no captured-byte UI writer
    CHECK(waitLivePatch(f));
    CHECK(f.ctx.debug.observe(abandoned.command).effect==DebugCommandEffect::VerifiedRestored);
    CHECK(f.ctx.staticProject().patches.empty() && logicalBytes()==pristine);
    std::string transitionError;
    CHECK(f.tab->prepareDocumentTransition(f.ctx,true,transitionError));
    f.ctx.debug.detach(); // closes the kill-on-close job containing only our child
    CHECK(!f.ctx.debug.memorySessionMatches(owner));
    f.tab->retireChangedLiveSession(f.ctx);
    CHECK(!f.tab->livePatchWorkflow_);
    // Retaining the former pause/cached value after detach grants no authority.
    CHECK(observeScalar(scalar).text.empty());
    std::printf("Live patch restoration: %s (%d new failure(s))\n",
        failures == failuresBefore ? "passed" : "FAILED", failures - failuresBefore);
}
