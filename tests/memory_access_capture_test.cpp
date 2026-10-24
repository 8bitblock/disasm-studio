#include "Core/MemoryAccessCapture.h"
#include "Core/DebuggerExecutionPolicy.h"
#include <cassert>
#include <iostream>

int main() {
    using namespace ds;
    MemoryAccessValue partial; partial.bytes[0] = 0; partial.validMask = 1;
    assert(partial.complete(1) && !partial.complete(2) && !partial.complete(0));
    assert(!partial.complete(9));
    partial.validMask = 255; assert(partial.complete(8));
    assert(MemoryAccessRangesOverlap(0, 4, 3, 4));
    assert(!MemoryAccessRangesOverlap(0, 4, 4, 4));
    assert(!MemoryAccessRangesOverlap(UINT64_MAX, 2, 0, 1));
    assert(!debugger_detail::ValidHardwareBreakpoint(0x1001, false, 4, false));
    assert(!debugger_detail::ValidHardwareBreakpoint(0x1000, false, 8, true));
    assert(debugger_detail::ValidHardwareBreakpoint(0x1000, false, 8, false));
    MemoryAccessCaptureSnapshot capture;
    capture.state = MemoryAccessCaptureState::Armed;
    assert(capture.ownsSlot());
    MemoryAccessRecord record; record.tid = 7; record.stopRip = 0x1010;
    record.moduleBase = 0x1000; record.moduleGeneration = 1;
    record.evidence = MemoryAccessInstructionEvidence::BackwardCandidate;
    MemoryAccessInstruction instruction; instruction.address = 0x100a; instruction.length = 6;
    instruction.bytes[0] = 0x89; record.instructions.push_back(instruction);
    record.current.validMask = 1; record.current.bytes[0] = 0x11;
    AppendMemoryAccessRecord(capture, record);
    record.current.bytes[0] = 0x12;
    AppendMemoryAccessRecord(capture, record);
    assert(capture.totalHits == 2 && capture.records.size() == 1 && capture.records[0].hits == 2);
    assert(capture.records[0].current.bytes[0] == 0x12 && !capture.records[0].previousIsInstructionBefore);
    record.evidence = MemoryAccessInstructionEvidence::ObservedStep;
    record.previousIsInstructionBefore = true;
    AppendMemoryAccessRecord(capture, record);
    assert(capture.records.size() == 2); // proof never coalesces with candidate evidence
    record.tid = 8; AppendMemoryAccessRecord(capture, record);
    record.moduleGeneration = 2; AppendMemoryAccessRecord(capture, record);
    record.instructions[0].bytes[0] = 0x88; AppendMemoryAccessRecord(capture, record);
    assert(capture.records.size() == 5); // mapping/thread/bytes independently disambiguate
    for (uint32_t i = 0; i < 256; ++i) { record.tid = 100 + i; AppendMemoryAccessRecord(capture, record); }
    assert(capture.records.size() == 128 && capture.droppedRecords == 133);
    capture.state = MemoryAccessCaptureState::Stopping; assert(capture.ownsSlot());
    capture.state = MemoryAccessCaptureState::Stopped; assert(!capture.ownsSlot());
    std::cout << "memory_access_capture_test passed\n";
}
