#include "Debugger.h"
#include "DebuggerInternal.h"
#include <cctype>

namespace ds {
bool Debugger::startMemoryAccessCaptureForSession(DebugTargetIdentity expected, uint64_t va,
    uint8_t size, bool readWrite, std::string* error) {
    std::lock_guard lifecycleLock(lifecycleMtx_);
    if (lifecycle_.busy) {
        if (error) *error = DebugCommandErrorText(DebugCommandError::LifecycleBusy);
        return false;
    }
    DebugHardwareBreakpointRequest request;
    {
        std::lock_guard lock(mtx_);
        if (!expected.valid() || !DebugTargetIdentityMatches(expected,{pid_,sessionGeneration_})) {
            if (error) *error = "The debugger target changed. Select the current memory session.";
            return false;
        }
        if (memoryAccessCapture_.ownsSlot()) {
            if (error) *error = "Stop the existing access capture first.";
            return false;
        }
        request.session = {expected,controlEpoch_};
        if (state_ == DbgState::Paused) request.heldStop = heldStopIdentityLocked();
        request.is32 = isWow64_.load();
        DebugHardwareBreakpointSpec spec{RuntimeVA{va},DebugBreakpointProcessAddress{},
            readWrite?HwKind::ReadWrite:HwKind::Write,size};
        for (const auto& module : dbgModules_)
            if (module.size && va >= module.base && va - module.base < module.size) {
                spec.binding = DebugBreakpointModule{RuntimeVA{module.base},module.size,module.loadGeneration};
                break;
            }
        request.edit = DebugHardwareBreakpointCreate{spec};
    }
    const auto admitted = admitHardwareBreakpoint(request,true);
    if (!admitted && error) *error = DebugCommandErrorText(admitted.error);
    return static_cast<bool>(admitted);
}

bool Debugger::stopMemoryAccessCaptureForSession(DebugTargetIdentity expected, uint64_t token) {
    std::lock_guard lifecycleLock(lifecycleMtx_);
    if (lifecycle_.busy) return false;
    DebugHardwareBreakpointRequest request;
    {
        std::lock_guard lock(mtx_);
        if (!expected.valid() || !DebugTargetIdentityMatches(expected,{pid_,sessionGeneration_}) ||
            !DebugTargetIdentityMatches(expected,memoryAccessCapture_.target) ||
            token != memoryAccessCapture_.token || !memoryAccessCapture_.ownsSlot() || cleanupOnly_) return false;
        const auto slot = std::find_if(hwSlots_.begin(),hwSlots_.end(),[&](const auto& value) {
            return value.used && value.id == memoryAccessBreakpoint_;
        });
        if (slot == hwSlots_.end()) {
            if (cancelHardwareBreakpointLocked(memoryAccessBreakpoint_.creationCommand,false) != DebugCommandCancelResult::Cancelled)
                return false;
            memoryAccessCapture_.state = MemoryAccessCaptureState::Stopped;
            memoryAccessCapture_.status = "Pending capture cancelled before installation.";
            ++memoryAccessCapture_.revision;
            return true;
        }
        request.session = {expected,controlEpoch_}; request.is32 = isWow64_.load();
        if (state_ == DbgState::Paused) request.heldStop = heldStopIdentityLocked();
        request.edit = DebugHardwareBreakpointRemove{memoryAccessBreakpoint_,slot->configurationRevision};
    }
    return static_cast<bool>(admitHardwareBreakpoint(request,false,token));
}

MemoryAccessCaptureSnapshot Debugger::memoryAccessCaptureSnapshot() {
    std::lock_guard lock(mtx_);
    return memoryAccessCapture_;
}

MemoryAccessValue Debugger::readMemoryAccessValue(uint64_t address, uint8_t size) {
    MemoryAccessValue value;
    // Individual byte reads retain validity across unreadable page boundaries.
    for (uint8_t i = 0; i < size && i < 8 && i <= UINT64_MAX - address; ++i)
        if (readMemoryMasked(address + i, &value.bytes[i], 1) == 1) value.validMask |= uint8_t(1u << i);
    return value;
}

void Debugger::captureMemoryAccessStep(uint32_t tid) {
    memoryAccessStep_ = {};
    uint64_t token = 0, address = 0; uint8_t size = 0;
    {
        std::lock_guard lock(mtx_);
        if (memoryAccessCapture_.state != MemoryAccessCaptureState::Armed) return;
        token = memoryAccessCapture_.token; address = memoryAccessCapture_.address; size = memoryAccessCapture_.size;
    }
    const auto thread = threads_.find(tid);
    Registers regs;
    if (thread == threads_.end() || !ctxReadFull(thread->second, regs)) return;
    auto* decoder = isWow64_.load() ? ownDis32_.get() : ownDis_.get();
    MemoryAccessInstruction captured; captured.address = regs.rip;
    const size_t got = readMemoryMasked(regs.rip, captured.bytes.data(), captured.bytes.size());
    Instruction instruction;
    if (!decoder || !got || !decoder->decodeOne(captured.bytes.data(), got, regs.rip, instruction) ||
        !instruction.length || instruction.length > got || instruction.length > 15 || instruction.isRepString) return;
    captured.length = uint8_t(instruction.length); captured.text = InstructionText(instruction);
    std::fill(captured.bytes.begin() + captured.length, captured.bytes.end(), 0);
    memoryAccessStep_.tid = tid; memoryAccessStep_.token = token;
    memoryAccessStep_.instruction = std::move(captured);
    memoryAccessStep_.before = readMemoryAccessValue(address, size);
}

void Debugger::captureMemoryAccessHit(uint32_t tid, uint64_t dr6) {
    const auto step = std::move(memoryAccessStep_);
    memoryAccessStep_ = {};
    MemoryAccessCaptureSnapshot capture;
    MemoryAccessValue previous;
    {
        std::lock_guard lock(mtx_);
        bool owned = false;
        for (int i = 0; i < 4; ++i)
            owned |= (dr6 & (1ull << i)) && hwSlots_[i].used && memoryAccessBreakpoint_.valid() &&
                hwSlots_[i].id == memoryAccessBreakpoint_;
        if (!owned || !memoryAccessCapture_.ownsSlot()) return;
        // Copy only request fields; the record ring stays on the publication side.
        capture.target = memoryAccessCapture_.target; capture.token = memoryAccessCapture_.token;
        capture.address = memoryAccessCapture_.address; capture.size = memoryAccessCapture_.size;
        capture.readWrite = memoryAccessCapture_.readWrite;
        previous = memoryAccessPrevious_;
    }
    const auto thread = threads_.find(tid);
    Registers regs;
    if (thread == threads_.end() || !ctxReadFull(thread->second, regs)) return;
    MemoryAccessRecord record; record.tid = tid; record.stopRip = regs.rip;
    record.previous = previous;
    record.current = readMemoryAccessValue(capture.address, capture.size);
    const bool observedStep = step.tid == tid && step.token == capture.token && step.instruction.length &&
        step.instruction.length <= UINT64_MAX - step.instruction.address &&
        step.instruction.address + step.instruction.length == regs.rip;
    if (observedStep) {
        record.evidence = MemoryAccessInstructionEvidence::ObservedStep;
        record.instructions.push_back(step.instruction);
        record.previous = step.before;
        record.previousIsInstructionBefore = true;
    } else {
        // x86 cannot be decoded backward uniquely. Keep every plausible memory
        // access ending at RIP and call them candidates, even if only one fits.
        auto* decoder = isWow64_.load() ? ownDis32_.get() : ownDis_.get();
        auto registerValue = [&](const std::string& name, uint64_t& value) {
            const std::pair<const char*, uint64_t> all[] = {{"rax",regs.rax},{"rbx",regs.rbx},{"rcx",regs.rcx},
                {"rdx",regs.rdx},{"rsi",regs.rsi},{"rdi",regs.rdi},{"rsp",regs.rsp},{"rbp",regs.rbp},
                {"r8",regs.r8},{"r9",regs.r9},{"r10",regs.r10},{"r11",regs.r11},{"r12",regs.r12},
                {"r13",regs.r13},{"r14",regs.r14},{"r15",regs.r15}};
            if (name.empty()) { value = 0; return true; }
            if (name == "rip" || name == "eip") { value = regs.rip; return true; }
            for (const auto& [canonical, v] : all) {
                if (name == canonical) { value = v; return true; }
                const std::string n(canonical);
                if (n.size() == 3 && name == "e" + n.substr(1)) { value = uint32_t(v); return true; }
                if (n.size() >= 2 && std::isdigit(static_cast<unsigned char>(n[1])) && name == n + "d")
                    { value = uint32_t(v); return true; }
            }
            return false;
        };
        for (uint8_t length = 1; decoder && length <= 15 && length <= regs.rip; ++length) {
            MemoryAccessInstruction candidate; candidate.address = regs.rip - length;
            if (readMemoryMasked(candidate.address, candidate.bytes.data(), length) != length) continue;
            Instruction instruction;
            if (!decoder->decodeOne(candidate.bytes.data(), length, candidate.address, instruction) ||
                instruction.length != length || instruction.isBranch || instruction.isRepString) continue;
            bool plausible = false;
            for (const auto& op : instruction.typedOperands) {
                if (op.kind != OperandKind::Memory || !op.widthBits || op.widthBits % 8 ||
                    (!OperandWrites(op.access) && !(capture.readWrite && OperandReads(op.access))) ||
                    op.segmentRegister == "fs" || op.segmentRegister == "gs") continue;
                // A load can overwrite its addressing register. In that case
                // post-context cannot establish the effective address at all.
                auto family = [](std::string n) {
                    if (n.size() == 3 && n[0] == 'e') n[0] = 'r';
                    if (n.size() > 2 && n[0] == 'r' && std::isdigit(static_cast<unsigned char>(n[1])) && n.back() == 'd') n.pop_back();
                    return n;
                };
                bool changed = false;
                for (const auto& written : instruction.registersWritten)
                    changed |= (!op.baseRegister.empty() && family(written) == family(op.baseRegister)) ||
                               (!op.indexRegister.empty() && family(written) == family(op.indexRegister));
                if (changed) continue;
                uint64_t base = 0, index = 0;
                if (!registerValue(op.baseRegister, base) || !registerValue(op.indexRegister, index)) continue;
                uint64_t effective = base + index * uint64_t((std::max)(1, op.scale)) + uint64_t(op.displacement);
                if (isWow64_.load()) effective = uint32_t(effective);
                if (MemoryAccessRangesOverlap(effective, op.widthBits / 8, capture.address, capture.size)) plausible = true;
            }
            if (plausible) {
                candidate.length = length; candidate.text = InstructionText(instruction);
                record.instructions.push_back(std::move(candidate));
            }
        }
        if (!record.instructions.empty()) record.evidence = MemoryAccessInstructionEvidence::BackwardCandidate;
    }
    std::lock_guard lock(mtx_);
    if (memoryAccessCapture_.token != capture.token || !memoryAccessCapture_.ownsSlot()) return;
    const uint64_t location = record.instructions.empty() ? regs.rip : record.instructions.front().address;
    for (const auto& module : dbgModules_)
        if (module.size && location >= module.base && location - module.base < module.size) {
            record.moduleBase = module.base; record.moduleGeneration = module.loadGeneration;
            record.moduleName = module.name; break;
        }
    memoryAccessPrevious_ = record.current;
    AppendMemoryAccessRecord(memoryAccessCapture_, std::move(record));
    memoryAccessCapture_.status = "Access observed. The target is paused; inspect the evidence, then Continue to collect another hit.";
}

void Debugger::captureMemoryAccessCaller(uint32_t tid) {
    std::lock_guard lock(mtx_);
    if (memoryAccessCapture_.records.empty() || frames_.size() < 2 || stackTid_ != tid) return;
    auto& record = memoryAccessCapture_.records.back();
    if (record.tid != tid || record.stopRip != stackRip_ || record.callerValid) return;
    record.callerContinuation = frames_[1].pc;
    record.callerName = frames_[1].name;
    record.callerValid = true;
    for (const auto& module : dbgModules_)
        if (module.size && record.callerContinuation >= module.base && record.callerContinuation - module.base < module.size) {
            record.callerModuleBase = module.base; record.callerModuleGeneration = module.loadGeneration; break;
        }
    ++memoryAccessCapture_.revision;
}


} // namespace ds
