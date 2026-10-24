#pragma once

#include "AddressTypes.h"
#include "DebugTargetIdentity.h"

#include <variant>

namespace ds {

struct LivePatchTarget {
    RuntimeVA address;
    DebugTargetIdentity owner;
};

// A write's address space is part of the command. UI representation changes
// cannot reinterpret a queued FILE write as LIVE, or silently turn a stale
// LIVE request into a FILE edit. Bare integers/runtime addresses are rejected
// by the type system; a LIVE command must carry its originating session.
class PatchTarget {
public:
    PatchTarget(ImageVA address) : location_(address) {}
    PatchTarget(LivePatchTarget target) : location_(target) {}

    bool live() const noexcept { return std::holds_alternative<LivePatchTarget>(location_); }
    uint64_t address() const noexcept {
        if (const auto* target = std::get_if<LivePatchTarget>(&location_))
            return target->address.value();
        return std::get<ImageVA>(location_).value();
    }
    bool acceptsSession(DebugTargetIdentity current) const noexcept {
        const auto* target = std::get_if<LivePatchTarget>(&location_);
        return !target || DebugTargetIdentityMatches(target->owner, current);
    }

private:
    std::variant<ImageVA, LivePatchTarget> location_;
};

} // namespace ds
