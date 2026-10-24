#include "Debugger.h"
#include "DebuggerInternal.h"
#include <windows.h>
#include <Zydis/Zydis.h>
#include <algorithm>
#include <cstring>

namespace ds {
namespace {
std::array<uint64_t, 16> captureRegisters(const Registers& r) {
    return {r.rax,r.rbx,r.rcx,r.rdx,r.rsi,r.rdi,r.rbp,r.rsp,
            r.r8,r.r9,r.r10,r.r11,r.r12,r.r13,r.r14,r.r15};
}
bool scalarWrite(const ActionCaptureSite& site, const Registers& r, bool is32,
                 ActionCaptureEvent& event) {
    ZydisDecoder decoder;
    ZydisDecodedInstruction in{};
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
    if (ZYAN_FAILED(ZydisDecoderInit(&decoder,
            is32 ? ZYDIS_MACHINE_MODE_LEGACY_32 : ZYDIS_MACHINE_MODE_LONG_64,
            is32 ? ZYDIS_STACK_WIDTH_32 : ZYDIS_STACK_WIDTH_64)) ||
        ZYAN_FAILED(ZydisDecoderDecodeFull(&decoder, site.signature.expected.data(),
            site.signature.length, &in, operands)) || in.length != site.signature.length)
        return false;
    // These scalar instructions execute one explicit destination write. REP,
    // masked/vector, stack, conditional and implicit writes stay unresolved.
    switch (in.mnemonic) {
        case ZYDIS_MNEMONIC_MOV: case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_SUB:
        case ZYDIS_MNEMONIC_INC: case ZYDIS_MNEMONIC_DEC: case ZYDIS_MNEMONIC_AND:
        case ZYDIS_MNEMONIC_OR: case ZYDIS_MNEMONIC_XOR: break;
        default: return false;
    }
    const ZydisDecodedOperand* memory = nullptr;
    for (uint8_t i = 0; i < in.operand_count_visible; ++i) {
        if (operands[i].type != ZYDIS_OPERAND_TYPE_MEMORY ||
            !(operands[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
        if (memory) return false;
        memory = &operands[i];
    }
    if (!memory || memory->mem.segment == ZYDIS_REGISTER_FS ||
        memory->mem.segment == ZYDIS_REGISTER_GS ||
        (memory->size != 8 && memory->size != 16 && memory->size != 32 && memory->size != 64))
        return false;
    ZydisRegisterContext context{};
    const auto values = captureRegisters(r);
    constexpr ZydisRegister wide[] = {ZYDIS_REGISTER_RAX,ZYDIS_REGISTER_RBX,ZYDIS_REGISTER_RCX,
        ZYDIS_REGISTER_RDX,ZYDIS_REGISTER_RSI,ZYDIS_REGISTER_RDI,ZYDIS_REGISTER_RBP,ZYDIS_REGISTER_RSP,
        ZYDIS_REGISTER_R8,ZYDIS_REGISTER_R9,ZYDIS_REGISTER_R10,ZYDIS_REGISTER_R11,
        ZYDIS_REGISTER_R12,ZYDIS_REGISTER_R13,ZYDIS_REGISTER_R14,ZYDIS_REGISTER_R15};
    constexpr ZydisRegister narrow[] = {ZYDIS_REGISTER_EAX,ZYDIS_REGISTER_EBX,ZYDIS_REGISTER_ECX,
        ZYDIS_REGISTER_EDX,ZYDIS_REGISTER_ESI,ZYDIS_REGISTER_EDI,ZYDIS_REGISTER_EBP,ZYDIS_REGISTER_ESP,
        ZYDIS_REGISTER_R8D,ZYDIS_REGISTER_R9D,ZYDIS_REGISTER_R10D,ZYDIS_REGISTER_R11D,
        ZYDIS_REGISTER_R12D,ZYDIS_REGISTER_R13D,ZYDIS_REGISTER_R14D,ZYDIS_REGISTER_R15D};
    constexpr ZydisRegister word[] = {ZYDIS_REGISTER_AX,ZYDIS_REGISTER_BX,ZYDIS_REGISTER_CX,
        ZYDIS_REGISTER_DX,ZYDIS_REGISTER_SI,ZYDIS_REGISTER_DI,ZYDIS_REGISTER_BP,ZYDIS_REGISTER_SP,
        ZYDIS_REGISTER_R8W,ZYDIS_REGISTER_R9W,ZYDIS_REGISTER_R10W,ZYDIS_REGISTER_R11W,
        ZYDIS_REGISTER_R12W,ZYDIS_REGISTER_R13W,ZYDIS_REGISTER_R14W,ZYDIS_REGISTER_R15W};
    for (size_t i = 0; i < values.size(); ++i) {
        context.values[wide[i]] = values[i];
        context.values[narrow[i]] = uint32_t(values[i]);
        context.values[word[i]] = uint16_t(values[i]);
    }
    event.valueSize = uint8_t(memory->size / 8);
    if (ZYAN_FAILED(ZydisCalcAbsoluteAddressEx(&in,memory,r.rip,&context,&event.memoryAddress)) ||
        event.memoryAddress > UINT64_MAX-event.valueSize) return false;
    if (memory->mem.base != ZYDIS_REGISTER_NONE) {
        const char* name=ZydisRegisterGetString(memory->mem.base);
        if(name) event.baseRegister=name;
        event.baseValue=context.values[memory->mem.base];
        if(memory->mem.base==ZYDIS_REGISTER_RIP) event.baseValue=r.rip+in.length;
        if(memory->mem.base==ZYDIS_REGISTER_EIP) event.baseValue=uint32_t(r.rip+in.length);
    }
    if (memory->mem.index != ZYDIS_REGISTER_NONE) {
        const char* name=ZydisRegisterGetString(memory->mem.index);
        if(name) event.indexRegister=name;
        event.indexValue=context.values[memory->mem.index];
    }
    event.displacement=memory->mem.disp.has_displacement ? memory->mem.disp.value : 0;
    event.scale=memory->mem.scale;
    event.addressWidthBits=in.address_width;
    event.addressComponentsValid=true;
    return true;
}
}

bool Debugger::startActionCapture(const ActionCapturePlan& plan, DebugTargetIdentity expected,
                                  std::string* error) {
    std::lock_guard startLock(observerStartMtx_);
    auto fail = [&](const char* reason) { if (error) *error = reason; return false; };
    if (!expected.valid() || !ValidateActionCapturePlan(plan, isWow64_.load(), error)) return false;
    const uint64_t creationTime = processCreationTimeForSession(expected);
    if (!creationTime) return fail("The exact process creation identity is unavailable");
    AuthorizationWatchPlan backend;
    backend.documentIdentity = plan.documentIdentity;
    backend.documentId = plan.documentId;
    backend.documentImageGeneration = plan.documentImageGeneration;
    backend.imagePath = plan.expectedModule.path;
    backend.imageSize = plan.expectedModule.size;
    backend.requireExactModuleIdentity = true;
    backend.expectedModule = plan.expectedModule;
    for (const auto& site : plan.sites) {
        AuthorizationWatchSite probe;
        probe.moduleRva = site.moduleRva;
        probe.flowId = site.functionRva;
        probe.label = site.label;
        probe.signature = site.signature;
        backend.sites.push_back(std::move(probe));
    }
    {
        std::lock_guard lock(mtx_);
        if (cleanupOnly_ || !DebugTargetIdentityMatches({pid_,sessionGeneration_},expected) ||
            (state_ != DbgState::Running && state_ != DbgState::Paused))
            return fail("The debugger session changed before capture could start");
        if (mutationCommandsBlockLocked()) return fail("A memory command owns the current target mutation");
        if (actionCaptureBackend_ || authorizationWatch_.active() || !authorizationBps_.empty() ||
            pendingAuthorizationStart_ || pendingAuthorizationStop_ || networkObservationWant_.load() ||
            !networkProbeBps_.empty() || !networkReturnBps_.empty() || traceCoverage_.active() ||
            !traceBps_.empty() || executionHistory_.recording || gmlSession_ ||
            pendingCommand_.command != Cmd::None || runtimeTempBpAddr_)
            return fail("Stop other observations and finish the current execution command before action capture");
        if (dbgModules_.empty()) return fail("The exact live main module is unavailable");
        const auto& main = dbgModules_.front();
        if (!ExactAuthorizationWatchModuleMatch(plan.expectedModule,
                {main.base,main.size,main.name,main.path,main.loadGeneration}))
            return fail("Action capture requires the exact attached main image");
        if (hardwareCommandsBlockLocked())
            return fail("Wait for pending hardware breakpoint changes before capture");
        size_t free = 0;
        for (const auto& slot : hwSlots_) {
            if (!slot.used) ++free;
            else for (const auto& watch : plan.watches)
                if (watch.address == slot.addr) return fail("A user hardware breakpoint already owns this address");
        }
        if (plan.watches.size() > free) return fail("Not enough free hardware breakpoint slots");
        ActionCaptureReport report;
        report.generation = actionCapture_.generation + 1;
        report.revision = actionCapture_.revision + 1;
        report.target = expected; report.plan = plan; report.is32 = isWow64_.load();
        report.processCreationTime100ns = creationTime;
        report.active = report.starting = true;
        report.startedMs = GetTickCount64();
        report.status = "Preparing bounded function and value observations";
        report.events.reserve(kActionCaptureEventCap);
        actionCapture_ = std::move(report);
        actionCaptureBackend_ = true;
        pendingActionSync_ = true;
        pendingActionWrite_.reset();
        actionCallFrames_.clear();
    }
    if (!backend.sites.empty() && !startAuthorizationWatchImpl(backend,expected,{},error,true)) {
        std::lock_guard lock(mtx_);
        finishActionCaptureLocked("Action capture could not bind its instruction probes",false);
        actionCaptureBackend_ = pendingActionSync_ = false;
        return false;
    }
    requestTraceSyncBreak(expected);
    return true;
}

void Debugger::finishActionCaptureLocked(const char* reason, bool complete) {
    if (!actionCapture_.active && !actionCapture_.starting) {
        if (!complete && actionCapture_.complete) {
            actionCapture_.complete = false;
            actionCapture_.status = reason;
            ++actionCapture_.revision;
        }
        return;
    }
    actionCapture_.active = actionCapture_.starting = false;
    for (const auto& event : actionCapture_.events) {
        const bool incomplete = !event.completed ||
            (event.kind == ActionCaptureEventKind::Write && (!event.writerKnown || !event.beforeValid || !event.afterValid)) ||
            (event.kind == ActionCaptureEventKind::HardwareWrite && (!event.writerKnown || !event.beforeValid || !event.afterValid)) ||
            (event.kind == ActionCaptureEventKind::Return && (!event.returnMatched || !event.returnValueValid));
        if (incomplete) ++actionCapture_.incompleteEvents;
    }
    actionCapture_.complete = complete && !actionCapture_.plan.scopeLimited && !actionCapture_.skippedSites && !actionCapture_.droppedEvents &&
        !actionCapture_.incompleteEvents &&
        !pendingActionWrite_ && std::none_of(actionCallFrames_.begin(),actionCallFrames_.end(),
            [](const auto& item) { return !item.second.empty(); });
    actionCapture_.status = reason;
    actionCapture_.endedMs = GetTickCount64();
    pendingActionWrite_.reset();
    ++actionCapture_.revision;
    pendingActionSync_ = true;
}

bool Debugger::stopActionCaptureForSession(DebugTargetIdentity expected) {
    {
        std::lock_guard lock(mtx_);
        if (mutationCommandsBlockLocked()) return false;
        if (!DebugTargetIdentityMatches({pid_,sessionGeneration_},expected) ||
            !DebugTargetIdentityMatches(actionCapture_.target,expected) || !actionCaptureBackend_)
            return false;
        finishActionCaptureLocked("Capture stopped; results cover only the selected probes and interval",true);
    }
    requestTraceSyncBreak(expected);
    return true;
}

void Debugger::retireActionCaptureEvidenceLocked(const char* reason) {
    if (!actionCapture_.generation) return;
    finishActionCaptureLocked(reason,false);
    if (!actionCapture_.evidenceRetired) {
        actionCapture_.evidenceRetired=true;
        actionCapture_.complete=false;
        actionCapture_.status=reason;
        ++actionCapture_.revision;
    }
    pendingActionWrite_.reset();
}

bool Debugger::actionCaptureSnapshotIfChanged(ActionCaptureReport& retained) const {
    std::lock_guard lock(mtx_);
    if (retained.generation == actionCapture_.generation && retained.revision == actionCapture_.revision)
        return false;
    retained = actionCapture_;
    return true;
}

void Debugger::serviceActionCapture(bool eventHeld) {
    bool wake = false, changeHardware = false, hardwareFailed = false;
    HardwareSlots desired;
    {
        std::lock_guard lock(mtx_);
        if (mutationCommandsBlockLocked()) return;
        if (!actionCaptureBackend_) return;
        if (state_ == DbgState::Terminated || state_ == DbgState::Detached) {
            retireActionCaptureEvidenceLocked("Capture retired because the target is no longer live");
            pendingActionSync_ = false;
            return; // Dead mappings are retired by the existing detach owner.
        }
        if (actionCapture_.active) {
            bool current = DebugTargetIdentityMatches({pid_,sessionGeneration_},actionCapture_.target);
            FILETIME created{}, exited{}, kernel{}, user{};
            current = current && hProcess_ && GetProcessTimes((HANDLE)hProcess_,&created,&exited,&kernel,&user) &&
                ((uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime) == actionCapture_.processCreationTime100ns;
            if (current) {
                const auto& expected = actionCapture_.plan.expectedModule;
                current = std::any_of(dbgModules_.begin(),dbgModules_.end(),[&](const auto& m) {
                    return ExactAuthorizationWatchModuleMatch(expected,{m.base,m.size,m.name,m.path,m.loadGeneration});
                });
            }
            if (!current) retireActionCaptureEvidenceLocked("Capture retired: the process or module identity changed");
            else if (GetTickCount64() - actionCapture_.startedMs >= actionCapture_.plan.durationMs)
                finishActionCaptureLocked("Partial capture: stopped at the time limit",false);
            else if (!executionFailure_.empty())
                finishActionCaptureLocked("Capture stopped after a debugger transition failure",false);
        }
        wake = pendingActionSync_ && !eventHeld;
        if (eventHeld) {
            // A probe's original byte must finish its owner-bound step before
            // retiring the recurring byte owner. Never leave a stale rearm.
            const bool stepping = std::any_of(authorizationBps_.begin(),authorizationBps_.end(),
                [](const auto& pair) { return pair.second.ownsByte && !pair.second.armed; });
            if (!actionCapture_.active && stepping) { pendingActionSync_ = false; return; }
            desired=hwSlots_;
            // All diagnostics that can follow a verified native publication
            // fit this buffer; no new state allocation follows DR mutation.
            actionCapture_.status.reserve(256);
            if (!actionCapture_.active) {
                for (auto& slot : desired) if (slot.actionOwner) { slot = {}; changeHardware = true; }
                if (!authorizationBps_.empty() || pendingAuthorizationStart_) {
                    authorizationWatch_.stop();
                    pendingAuthorizationStart_ = false;
                    pendingAuthorizationStop_ = true;
                }
                if (authorizationBps_.empty() && !pendingAuthorizationStart_ && !pendingAuthorizationStop_) {
                    authorizationWatch_.reset(); // generic events must not appear as authorization evidence
                    actionCaptureBackend_ = false;
                    pendingActionWrite_.reset();
                }
                pendingActionSync_ = false;
            } else if (pendingActionSync_) {
                for (const auto& watch : actionCapture_.plan.watches) {
                    if (std::any_of(std::begin(desired),std::end(desired),[&](const auto& slot) {
                            return slot.used && slot.addr == watch.address; })) continue;
                    auto slot = std::find_if(std::begin(desired),std::end(desired),[](const auto& s) { return !s.used; });
                    if (slot == std::end(desired)) {
                        ++actionCapture_.skippedSites;
                        continue;
                    }
                    const auto& owner=actionCapture_.plan.expectedModule;
                    *slot = {true,watch.address,HwKind::Write,watch.size,true,{},0,
                        DebugBreakpointModule{RuntimeVA{owner.base},owner.size,owner.loadGeneration}};
                    changeHardware = true;
                }
                pendingActionSync_ = false;
            }
            if(changeHardware) {
                DebugCommandError error;
                hardwareFailed=!applyHardwareConfigurationLocked(desired,!actionCapture_.active,{},error);
                if(hardwareFailed) {
                    actionCaptureBackend_=true;
                    finishActionCaptureLocked("Hardware observation setup or cleanup failed; target remains paused",false);
                    pendingActionSync_=true;
                }
            }
            const size_t armed = std::count_if(authorizationBps_.begin(),authorizationBps_.end(),
                    [](const auto& pair) { return pair.second.armed; }) +
                std::count_if(std::begin(hwSlots_),std::end(hwSlots_),[](const auto& s) { return s.used && s.actionOwner; });
            if (actionCapture_.armedSites != armed) { actionCapture_.armedSites = armed; ++actionCapture_.revision; }
            if (actionCapture_.active && !pendingAuthorizationStart_ && !actionCapture_.starting) {
                const size_t retained = authorizationBps_.size() +
                    std::count_if(std::begin(hwSlots_),std::end(hwSlots_),[](const auto& s) { return s.used && s.actionOwner; });
                const size_t missing = actionCapture_.plan.sites.size()+actionCapture_.plan.watches.size()-retained;
                if (missing > actionCapture_.skippedSites) { actionCapture_.skippedSites=missing; ++actionCapture_.revision; }
            }
            if (actionCapture_.starting && !pendingAuthorizationStart_) {
                actionCapture_.starting = false;
                actionCapture_.skippedSites = actionCapture_.plan.sites.size() + actionCapture_.plan.watches.size() - armed;
                actionCapture_.status = armed ? "Recording selected functions and values; perform the labelled action" : "No requested observation sites could be armed";
                ++actionCapture_.revision;
                if (!armed) finishActionCaptureLocked("No requested observation sites could be armed",false);
            }
        }
    }
    if (hardwareFailed)
        recordExecutionFailure("action capture hardware transaction failed; original-thread repair retained");
    if (wake) requestTraceSyncBreak();
}

void Debugger::actionCaptureProbe(uint64_t va, uint32_t tid, bool canCompleteWrite) {
    ActionCaptureSite site;
    uint64_t generation = 0;
    {
        std::lock_guard lock(mtx_);
        if (!actionCapture_.active || !actionCaptureBackend_) return;
        const uint64_t base = actionCapture_.plan.expectedModule.base;
        const auto found = std::find_if(actionCapture_.plan.sites.begin(),actionCapture_.plan.sites.end(),
            [&](const auto& s) { return va >= base && s.moduleRva == va - base; });
        if (found == actionCapture_.plan.sites.end()) return;
        site = *found; generation = actionCapture_.generation;
    }
    const auto thread = threads_.find(tid);
    Registers regs{};
    if (thread == threads_.end() || !ctxReadFull(thread->second,regs) || regs.rip != va) {
        std::lock_guard lock(mtx_);
        if (actionCapture_.active && generation == actionCapture_.generation) {
            ++actionCapture_.incompleteEvents;
            ++actionCapture_.revision;
        }
        return;
    }
    ActionCaptureEvent event;
    event.timestampMs = GetTickCount64(); event.tid = tid; event.runtimePc = va;
    event.functionRva = site.functionRva; event.siteRva = site.moduleRva;
    event.functionRvaValid = event.siteRvaValid = true;
    event.registers = captureRegisters(regs);
    event.registersValid = true;
    event.kind = site.kind == ActionCaptureSiteKind::Write ? ActionCaptureEventKind::Write :
        site.kind == ActionCaptureSiteKind::Call ? ActionCaptureEventKind::Call :
        site.kind == ActionCaptureSiteKind::Return ? ActionCaptureEventKind::Return : ActionCaptureEventKind::FunctionEntry;
    event.writerKnown = site.kind == ActionCaptureSiteKind::Write;
    bool pending = false;
    uint64_t expectedNext = va + site.signature.length;
    uint64_t expectedStackAfter = regs.rsp;
    uint64_t frameReturn = 0;
    bool frameReturnValid = false;
    const uint8_t pointerBytes = isWow64_.load() ? 4 : 8;
    if (site.kind == ActionCaptureSiteKind::Write) {
        if (!scalarWrite(site,regs,isWow64_.load(),event)) {
            event.writerKnown = false;
            event.detail = "Instruction reached; a supported exact scalar write could not be decoded";
        } else {
            event.beforeValid = readRemoteExact((HANDLE)hProcess_,event.memoryAddress,&event.before,event.valueSize);
            pending = canCompleteWrite;
            event.detail = pending ? "Write reached; waiting for its exact instruction step" : "User breakpoint stopped before the write; no completed mutation is claimed";
        }
    } else if (site.kind == ActionCaptureSiteKind::Call || site.kind == ActionCaptureSiteKind::Return) {
        ZydisDecoder decoder;
        ZydisDecodedInstruction in{};
        ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
        const bool decoded = ZYAN_SUCCESS(ZydisDecoderInit(&decoder,
                isWow64_.load() ? ZYDIS_MACHINE_MODE_LEGACY_32 : ZYDIS_MACHINE_MODE_LONG_64,
                isWow64_.load() ? ZYDIS_STACK_WIDTH_32 : ZYDIS_STACK_WIDTH_64)) &&
            ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder,site.signature.expected.data(),
                site.signature.length,&in,operands)) && in.length == site.signature.length &&
            in.meta.branch_type == ZYDIS_BRANCH_TYPE_NEAR &&
            in.stack_width == pointerBytes * 8 && in.operand_width == pointerBytes * 8;
        if (site.kind == ActionCaptureSiteKind::Call) {
            pending = decoded && in.mnemonic == ZYDIS_MNEMONIC_CALL && canCompleteWrite && regs.rsp >= pointerBytes;
            expectedStackAfter = regs.rsp - pointerBytes;
            event.detail = "Call site reached; awaiting a verified near-call step";
        } else {
            uint64_t adjustment = 0;
            if (in.operand_count_visible && operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                adjustment = operands[0].imm.value.u & 0xffffu;
            frameReturnValid = readRemoteExact((HANDLE)hProcess_,regs.rsp,&frameReturn,pointerBytes);
            pending = decoded && in.mnemonic == ZYDIS_MNEMONIC_RET && canCompleteWrite && frameReturnValid &&
                regs.rsp <= UINT64_MAX - pointerBytes - adjustment;
            expectedNext = frameReturn;
            expectedStackAfter = regs.rsp + pointerBytes + adjustment;
            event.detail = "Return instruction reached; no return or unwind is assumed before execution";
        }
        if (!pending) event.detail += "; exact follow-through unavailable";
    } else {
        event.completed = true;
        event.detail = "Function entry observed; registers are raw values, not inferred arguments";
        frameReturnValid = readRemoteExact((HANDLE)hProcess_,regs.rsp,&frameReturn,pointerBytes);
    }
    std::lock_guard lock(mtx_);
    if (!actionCapture_.active || generation != actionCapture_.generation) return;
    if (actionCapture_.events.size() >= kActionCaptureEventCap) {
        ++actionCapture_.droppedEvents;
        finishActionCaptureLocked("Capture stopped at the 4,096-event limit; additional events were not retained",false);
        return;
    }
    event.sequence = actionCapture_.events.size() + 1;
    const bool observesReturns = std::any_of(actionCapture_.plan.sites.begin(),actionCapture_.plan.sites.end(),
        [&](const auto& s) { return s.kind == ActionCaptureSiteKind::Return && s.functionRva == site.functionRva; });
    if (site.kind == ActionCaptureSiteKind::FunctionEntry && observesReturns && frameReturnValid &&
        (actionCallFrames_.count(tid) || actionCallFrames_.size() < 64)) {
        auto& frames = actionCallFrames_[tid];
        if (frames.empty() || frames.back().stackAddress != regs.rsp || frames.back().returnAddress != frameReturn) {
            if (frames.size() < 64) frames.push_back({regs.rsp,frameReturn,event.sequence});
            else { event.detail += "; frame tracking limit reached"; ++actionCapture_.incompleteEvents; }
        } else event.relatedSequence = frames.back().sequence;
    }
    else if (site.kind == ActionCaptureSiteKind::FunctionEntry && observesReturns) {
        event.detail += "; caller frame unavailable";
        ++actionCapture_.incompleteEvents;
    }
    actionCapture_.events.push_back(std::move(event));
    ++actionCapture_.revision;
    if (pending) pendingActionWrite_ = PendingActionWrite{generation,va,expectedNext,regs.rsp,expectedStackAfter,tid,actionCapture_.events.size()-1};
    if (actionCapture_.events.size() == kActionCaptureEventCap)
        finishActionCaptureLocked("Partial capture: stopped at the 4,096-event limit",false);
}

void Debugger::completeActionCaptureWrite(uint64_t va, uint32_t tid) {
    std::lock_guard lock(mtx_);
    if (!pendingActionWrite_ || pendingActionWrite_->site != va || pendingActionWrite_->tid != tid) return;
    const auto pending = *pendingActionWrite_;
    pendingActionWrite_.reset();
    if (pending.generation != actionCapture_.generation || pending.eventIndex >= actionCapture_.events.size()) return;
    auto& event = actionCapture_.events[pending.eventIndex];
    const auto thread = threads_.find(tid);
    Registers regs{};
    if (thread == threads_.end() || !ctxReadFull(thread->second,regs)) {
        event.detail = "The expected post-instruction context was unavailable; observation remains incomplete";
    } else if (event.kind == ActionCaptureEventKind::Call) {
        uint64_t actualReturn = 0;
        const uint8_t pointerBytes = actionCapture_.is32 ? 4 : 8;
        event.afterPc = regs.rip;
        event.completed = regs.rsp == pending.expectedStackAfter &&
            readRemoteExact((HANDLE)hProcess_,regs.rsp,&actualReturn,pointerBytes) && actualReturn == pending.expectedNext;
        event.detail = event.completed ? "Near call executed; target and pushed continuation verified" : "Near-call stack transition was not verified";
        if (event.completed && (actionCallFrames_.count(tid) || actionCallFrames_.size() < 64)) {
            auto& frames = actionCallFrames_[tid];
            if (frames.size() < 64) frames.push_back({regs.rsp,actualReturn,event.sequence});
            else { event.detail += "; frame tracking limit reached"; ++actionCapture_.incompleteEvents; }
        }
        else if (event.completed) ++actionCapture_.incompleteEvents;
    } else if (regs.rip == pending.expectedNext && regs.rsp == pending.expectedStackAfter) {
        event.afterPc = regs.rip;
        event.completed = true;
        if (event.kind == ActionCaptureEventKind::Return) {
            event.returnValue = actionCapture_.is32 ? uint32_t(regs.rax) : regs.rax;
            event.returnValueValid = true;
            auto frames = actionCallFrames_.find(tid);
            if (frames != actionCallFrames_.end()) {
                auto& entries = frames->second;
                auto frame = std::find_if(entries.rbegin(),entries.rend(),[&](const auto& item) {
                    return item.stackAddress == pending.stackAddress && item.returnAddress == regs.rip;
                });
                if (frame != entries.rend()) {
                    event.returnMatched = true;
                    event.relatedSequence = frame->sequence;
                    // Inner abandoned frames are retired, never fabricated as returns.
                    entries.erase((frame+1).base(),entries.end());
                }
            }
            event.detail = event.returnMatched ? "Exact RET executed and matched a recorded entry/call; accumulator is a raw return observation" : "Exact RET executed; its entry/call was outside recorded scope";
        } else {
            event.afterValid = readRemoteExact((HANDLE)hProcess_,event.memoryAddress,&event.after,event.valueSize);
            event.detail = "Exact scalar write completed during the owner-thread step; peer threads were suspended";
        }
    } else event.detail = "The expected post-instruction context was unavailable; observation remains incomplete";
    ++actionCapture_.revision;
}

uint64_t Debugger::captureActionHardwareHits(uint64_t dr6, uint32_t tid) {
    std::lock_guard lock(mtx_);
    uint64_t consumed = 0;
    for (size_t i = 0; i < 4; ++i) {
        const auto& slot = hwSlots_[i];
        if (!(dr6 & (1ull << i)) || !slot.used || !slot.actionOwner) continue;
        consumed |= 1ull << i;
        if (!actionCapture_.active) continue;
        if (actionCapture_.events.size() >= kActionCaptureEventCap) {
            ++actionCapture_.droppedEvents;
            finishActionCaptureLocked("Capture stopped at the 4,096-event limit",false);
            continue;
        }
        ActionCaptureEvent event;
        event.kind = ActionCaptureEventKind::HardwareWrite;
        event.sequence = actionCapture_.events.size()+1;
        event.timestampMs = GetTickCount64(); event.tid = tid;
        event.memoryAddress = slot.addr; event.valueSize = slot.size;
        event.afterValid = readRemoteExact((HANDLE)hProcess_,slot.addr,&event.after,slot.size);
        const auto thread = threads_.find(tid);
        Registers regs{};
        if (thread != threads_.end() && ctxReadFull(thread->second,regs)) {
            event.runtimePc = regs.rip; event.registers = captureRegisters(regs);
            event.registersValid = true;
            const auto& module=actionCapture_.plan.expectedModule;
            if(regs.rip>=module.base && regs.rip-module.base<module.size) {
                event.siteRva=regs.rip-module.base;
                event.siteRvaValid=true;
            }
        }
        event.completed = true;
        event.detail = "Hardware write observed after the instruction; writer and immediate previous value are unknown. Trace a verified write site to establish the mutation.";
        actionCapture_.events.push_back(std::move(event));
        ++actionCapture_.revision;
        if (actionCapture_.events.size() == kActionCaptureEventCap)
            finishActionCaptureLocked("Partial capture: stopped at the 4,096-event limit",false);
    }
    return consumed;
}
} // namespace ds
