#pragma once

#include <compare>
#include <cstdint>
#include <limits>
#include <optional>

namespace ds {

// The numeric value is never an ownership token or a validity flag. In
// particular, zero is a valid address in every space. Cross-space conversion
// requires a checked mapping, not an implicit integer conversion.
template<class Space>
class Address {
public:
    explicit constexpr Address(uint64_t value = 0) noexcept : value_(value) {}
    constexpr uint64_t value() const noexcept { return value_; }
    friend constexpr auto operator<=>(Address, Address) = default;
private:
    uint64_t value_;
};

struct FileOffsetSpace;
struct ImageVASpace;
struct RuntimeVASpace;
using FileOffset = Address<FileOffsetSpace>;
using ImageVA = Address<ImageVASpace>;
using RuntimeVA = Address<RuntimeVASpace>;

// This arithmetic mapping grants no target authority. Callers must first
// validate the document/module/session whose bases and extent they supply.
template<class From, class To>
constexpr std::optional<To> RebaseAddress(From address, From sourceBase,
                                        To destinationBase, uint64_t size) noexcept {
    if (address < sourceBase) return std::nullopt;
    const uint64_t delta = address.value() - sourceBase.value();
    if (delta >= size || delta > (std::numeric_limits<uint64_t>::max)() - destinationBase.value())
        return std::nullopt;
    return To{destinationBase.value() + delta};
}

} // namespace ds
