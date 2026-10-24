#pragma once
#include "AddressTypes.h"
#include "DebugTargetIdentity.h"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <vector>

namespace ds {

// A captured module incarnation, never a base/name lookup that adopts a later
// mapping. Zero is an address; a nonzero loadGeneration establishes incarnation. Size zero remains unknown.
struct OwnedModuleReadIdentity {
    DebugTargetIdentity target;
    RuntimeVA base;
    uint64_t size = 0;
    uint64_t loadGeneration = 0;

    constexpr bool valid() const noexcept {
        return target.valid() && loadGeneration && (!size ||
            size - 1 <= (std::numeric_limits<uint64_t>::max)() - base.value());
    }
};

inline constexpr bool OwnedModuleReadMatches(const OwnedModuleReadIdentity& a,
                                             const OwnedModuleReadIdentity& b) noexcept {
    return a.valid() && b.valid() && DebugTargetIdentityMatches(a.target, b.target) &&
        a.base == b.base && a.size == b.size && a.loadGeneration == b.loadGeneration;
}

struct OwnedModuleReadRequest {
    OwnedModuleReadIdentity module;
    RuntimeVA base;
    uint64_t size = 0;
    // Explicit best-effort prefix at an unknown-size module's recorded base.
    // This grants no containment claim; callers must set their request cap.
    bool allowUnknownModuleExtent = false;

    constexpr bool valid() const noexcept {
        if (!module.valid() || !size || size > (std::numeric_limits<size_t>::max)() ||
            size - 1 > (std::numeric_limits<uint64_t>::max)() - base.value()) return false;
        if (!module.size) return allowUnknownModuleExtent && base == module.base;
        return base >= module.base && base.value() - module.base.value() < module.size &&
            size <= module.size - (base.value() - module.base.value());
    }
};

enum class OwnedModuleReadStatus : uint8_t {
    Complete, Partial, Unavailable, Retired, Cancelled, InvalidRequest, InvalidReadCount
};
struct OwnedModuleReadResult {
    OwnedModuleReadStatus status = OwnedModuleReadStatus::InvalidRequest;
    std::vector<uint8_t> bytes;
    bool hasPrefix() const noexcept {
        return (status == OwnedModuleReadStatus::Complete ||
                status == OwnedModuleReadStatus::Partial) && !bytes.empty();
    }
};

// Borrowed callbacks are synchronous and cannot escape. The caller owns native
// handle/session validation, while this boundary checks the captured module
// around each typed read. Running memory can change between observations: this
// is observed owner consistency, not an atomic memory or mapping snapshot.
// Only a successful prefix is returned; raced/cancelled reads publish no bytes.
// Allocation and callback exceptions propagate to the existing worker boundary.
template<class Current, class Read, class Cancelled, class Progress>
OwnedModuleReadResult ReadOwnedModulePrefix(
    const OwnedModuleReadRequest& request, Current&& current, Read&& read,
    Cancelled&& cancelled, Progress&& progress, size_t chunkBytes = 1u << 20,
    uint64_t maxBytes = (std::numeric_limits<size_t>::max)()) {
    OwnedModuleReadResult result;
    if (!request.valid() || request.size > maxBytes || !chunkBytes || chunkBytes > (1u << 20)) return result;
    auto status = [&] {
        if (cancelled()) return OwnedModuleReadStatus::Cancelled;
        return current(request.module) ? OwnedModuleReadStatus::Complete
                                       : OwnedModuleReadStatus::Retired;
    };
    result.status = status();
    if (result.status != OwnedModuleReadStatus::Complete) return result;
    std::vector<uint8_t> bytes(static_cast<size_t>(request.size));
    size_t copied = 0;
    while (copied < bytes.size()) {
        result.status = status();
        if (result.status != OwnedModuleReadStatus::Complete) return result;
        const size_t want = (std::min)(chunkBytes, bytes.size() - copied);
        const size_t got = read(request.module.target, RuntimeVA{request.base.value() + copied},
                               std::span<uint8_t>{bytes.data() + copied, want});
        result.status = status();
        if (result.status != OwnedModuleReadStatus::Complete) return result;
        if (got > want) {
            result.status = OwnedModuleReadStatus::InvalidReadCount;
            return result;
        }
        copied += got;
        if (got) progress(copied, bytes.size());
        if (got < want) break;
    }
    result.status = status();
    if (result.status != OwnedModuleReadStatus::Complete) return result;
    result.status = copied == bytes.size() ? OwnedModuleReadStatus::Complete
                  : copied ? OwnedModuleReadStatus::Partial : OwnedModuleReadStatus::Unavailable;
    bytes.resize(copied);
    if (copied) result.bytes = std::move(bytes);
    return result;
}

} // namespace ds
