#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace ds::debugger_detail {

// Internal read-only startup evidence. Call before native attach, while the
// target can run. A result is immutable and belongs only to this one request.
struct HeapInventoryEvidence {
    uint32_t pid = 0;
    uint64_t creationTime = 0;
    std::vector<uint64_t> heaps;
    std::string unavailable;
};

// Bounded wait, at most one in-flight OS query process-wide. Cancellation and
// timeout return unavailable evidence; eventual completion is never reused.
std::shared_ptr<const HeapInventoryEvidence> CaptureHeapInventory(
    uint32_t pid, const std::function<bool()>& cancelled);

}
