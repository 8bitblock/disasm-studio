#include <cstdint>
#include <cstring>
#include <vector>

// Authored mapped PE fixture. Every address and function extent is synthetic;
// only the documented narrow MSVC instruction forms are shared with the model.
namespace entry_recovery_fixture {

template<class T>
inline void Put(std::vector<uint8_t>& bytes, size_t offset, T value) {
    std::memcpy(bytes.data() + offset, &value, sizeof(value));
}

inline void Relative(std::vector<uint8_t>& bytes, size_t displacement,
                     uint32_t next, uint32_t target) {
    Put<int32_t>(bytes, displacement, static_cast<int32_t>(int64_t(target) - next));
}

inline void Wrapper(std::vector<uint8_t>& bytes, uint32_t entry) {
    const uint8_t shape[] = {
        0x48,0x83,0xec,0x28,0xe8,0,0,0,0,0x48,0x83,0xc4,0x28,0xe9,0,0,0,0
    };
    std::memcpy(bytes.data() + entry, shape, sizeof(shape));
    Relative(bytes, entry + 5, entry + 9, 0x1100);
    Relative(bytes, entry + 14, entry + 18, 0x1200);
}

inline void RuntimeFunction(std::vector<uint8_t>& bytes, size_t index,
                            uint32_t begin, uint32_t end) {
    Put<uint32_t>(bytes, 0x2100 + index * 12, begin);
    Put<uint32_t>(bytes, 0x2104 + index * 12, end);
    Put<uint32_t>(bytes, 0x2108 + index * 12, 0x2200);
}

inline std::vector<uint8_t> MakeMappedPe() {
    std::vector<uint8_t> bytes(0x4000, 0);
    Put<uint16_t>(bytes, 0, 0x5a4d);
    Put<uint32_t>(bytes, 0x3c, 0x80);
    Put<uint32_t>(bytes, 0x80, 0x4550);
    Put<uint16_t>(bytes, 0x84, 0x8664);
    Put<uint16_t>(bytes, 0x86, 3);
    Put<uint16_t>(bytes, 0x94, 0xf0);
    Put<uint16_t>(bytes, 0x98, 0x20b);
    Put<uint32_t>(bytes, 0x98 + 16, 0x1400); // deliberately not the inferred entry
    Put<uint64_t>(bytes, 0x98 + 24, 0x180000000ull);
    Put<uint32_t>(bytes, 0x98 + 32, 0x1000);
    Put<uint32_t>(bytes, 0x98 + 36, 0x200);
    Put<uint32_t>(bytes, 0x98 + 56, 0x4000);
    Put<uint32_t>(bytes, 0x98 + 60, 0x400);
    Put<uint32_t>(bytes, 0x98 + 108, 16);
    Put<uint32_t>(bytes, 0x98 + 112 + 3 * 8, 0x2100);
    Put<uint32_t>(bytes, 0x98 + 116 + 3 * 8, 4 * 12);
    Put<uint32_t>(bytes, 0x98 + 112 + 10 * 8, 0x2300);
    Put<uint32_t>(bytes, 0x98 + 116 + 10 * 8, 96);
    for (size_t i = 0; i < 3; ++i) {
        const size_t section = 0x188 + i * 40;
        std::memcpy(bytes.data() + section, i == 0 ? ".oddcode" : ".odddata", 8);
        Put<uint32_t>(bytes, section + 8, 0x1000);
        Put<uint32_t>(bytes, section + 12, static_cast<uint32_t>(0x1000 * (i + 1)));
        Put<uint32_t>(bytes, section + 16, 0x1000);
        Put<uint32_t>(bytes, section + 20, static_cast<uint32_t>(0x400 + 0x1000 * i));
        Put<uint32_t>(bytes, section + 36, i == 0 ? 0x60000020 : 0xc0000040);
    }
    RuntimeFunction(bytes, 0, 0x1000, 0x1012);
    RuntimeFunction(bytes, 1, 0x1100, 0x1180);
    RuntimeFunction(bytes, 2, 0x1200, 0x1300);
    RuntimeFunction(bytes, 3, 0x1400, 0x1410);
    const uint8_t unwind[] = { 0x01,0x04,0x01,0x00,0x04,0x42,0x00,0x00 };
    std::memcpy(bytes.data() + 0x2200, unwind, sizeof(unwind));
    Put<uint32_t>(bytes, 0x2300, 96);
    Put<uint64_t>(bytes, 0x2300 + 88, 0x180003000ull);
    Put<uint64_t>(bytes, 0x3000, 0x2b992ddfa232ull);
    Wrapper(bytes, 0x1000);
    const uint8_t cookie[] = {
        0x48,0x89,0x5c,0x24,0x18,0x55,0x48,0x8b,0xec,0x48,0x83,0xec,0x30,0x48,0x8b,0x05,
        0,0,0,0,0x48,0xbb,0x32,0xa2,0xdf,0x2d,0x99,0x2b,0,0,0x48,0x3b,0xc3,0x75,0x4d
    };
    std::memcpy(bytes.data() + 0x1100, cookie, sizeof(cookie));
    Relative(bytes, 0x1110, 0x1114, 0x3000);
    const uint8_t crt[] = {
        0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48,0x83,0xec,0x30,
        0xb9,1,0,0,0,0xe8,0,0,0,0,0x84,0xc0,0x0f,0x84,0,0,0,0
    };
    std::memcpy(bytes.data() + 0x1200, crt, sizeof(crt));
    Relative(bytes, 0x1215, 0x1219, 0x1400);
    Relative(bytes, 0x121d, 0x1221, 0x1270);
    return bytes;
}

} // namespace entry_recovery_fixture
