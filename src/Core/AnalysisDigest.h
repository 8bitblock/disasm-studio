#pragma once
#include <cstdint>
#include <string_view>
namespace ds {
class PassDigest {
public:
    void u8(uint8_t value) { byte(value); }
    void u32(uint32_t value) {
        for (unsigned i = 0; i < 4; ++i) byte(static_cast<uint8_t>(value >> (i * 8)));
    }
    void u64(uint64_t value) {
        for (unsigned i = 0; i < 8; ++i) byte(static_cast<uint8_t>(value >> (i * 8)));
    }
    void text(std::string_view value) {
        u64(static_cast<uint64_t>(value.size()));
        for (unsigned char ch : value) byte(ch);
    }
    uint64_t finish() const { return value_; }

private:
    void byte(uint8_t value) {
        value_ ^= value;
        value_ *= 1099511628211ull;
    }
    uint64_t value_ = 1469598103934665603ull;
};

}
