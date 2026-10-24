#pragma once
#include "../Core/BehaviorEvidence.h"
#include "../Core/BehaviorDiscovery.h"
#include "../Core/ActionCapture.h"
#include "../Disasm/IDisassembler.h"
#include <unordered_map>
namespace ds {
struct BehaviorViewState {
    bool open = false, focus = false, pending = false, waiting = false;
    bool functionValid = false, valueValid = false;
    uint64_t functionVA = 0, valueAddress = 0, requestId = 0;
    uint8_t valueBytes = 4;
    DebugTargetIdentity valueTarget{};
    uint64_t imageSerial = 0, imageRevision = 0, epoch = 0, functionsGeneration = 0, namesGeneration = 0;
    DecoderConfig decoder{};
    char action[192]{}, subjectQuery[129]{}, valueLabel[96]{};
    uint64_t typeMetadataRevision = 0, typeMetadataDigest = 0;
    std::string status;
    int selected = 0, selectedActivity = 0, selectedEvent = 0, selectedOperation = 0;
    unsigned idleFrames = 0;
    std::shared_ptr<std::atomic<bool>> cancellation;
    std::shared_ptr<const BehaviorReport> result;
    std::shared_ptr<const XrefIndex> xrefs;
    ActionCaptureReport capture;
    std::vector<uint64_t> traceFunctions;
    std::vector<BehaviorSubjectEvidence> analystSubjects;
    DebugTargetIdentity subjectTarget{};
    AttachedModuleIdentity subjectModule{};
    bool focusedWriterValid = false;
    uint64_t focusedWriterVA = 0, focusedWriterFunction = 0;
    std::vector<BehaviorObservedElement> observedElements;
    DebugTargetIdentity observedTarget{};
    AttachedModuleIdentity observedModule{};
    struct PreviousGuess { std::string oldName, oldReason, appliedName; bool wasGuessed = false; };
    std::unordered_map<uint64_t, PreviousGuess> appliedGuesses;
};
} // namespace ds
