#include <algorithm>

// Synthetic packed sections with the same PE layout relationship seen in
// CheatGear: the compressor includes file padding beyond VirtualSize. No
// third-party executable bytes are needed by these regressions.
static void runStaticUnpackPaddingTests() {
    const auto plain = payload();
    for (bool pe32 : {false, true}) {
        for (uint32_t virtualSize : {500u, 512u}) {
            auto fixture = pe32 ? packerInfo32Fixture() : packerInfoFixture();
            put<uint32_t>(fixture.bytes, fixture.sectionTable + 8, virtualSize);
            // Names cannot be an admission requirement for a validated table.
            std::memset(fixture.bytes.data() + fixture.sectionTable + 40, 0, 8);
            std::memcpy(fixture.bytes.data() + fixture.sectionTable + 40, ".odd", 4);
            const auto original = fixture.bytes;
            StaticUnpackOptions options;
            options.strategy = StaticUnpackStrategy::VmprotectPackerInfo;
            const auto result = StaticUnpackPe(fixture.bytes, options);
            CHECK(result.success && result.decoded && result.diskImageReady);
            CHECK(result.blocks.size() == 1);
            if (!result.blocks.empty()) {
                CHECK(result.blocks[0].outputSize == plain.size());
                CHECK(result.blocks[0].outputLimit == 512);
                CHECK(result.blocks[0].status.find("end marker") != std::string::npos);
            }
            CHECK(fixture.bytes == original);
            CHECK(get<uint32_t>(result.image, fixture.sectionTable + 8) == virtualSize);
            const auto raw = diskRva(result.image, 0x1000);
            CHECK(raw != static_cast<size_t>(-1) && raw + plain.size() <= result.image.size());
            if (raw != static_cast<size_t>(-1) && raw + plain.size() <= result.image.size())
                CHECK(std::equal(plain.begin(), plain.end(), result.image.begin() + raw));
        }
    }

    // Cap exhaustion must still reject data-producing symbols. These raw
    // LZMA1 streams decode the 512-byte fixture plus one repetition/literal.
    constexpr uint8_t repetitionOverrun[] = {
        0x00,0x24,0x0c,0x54,0x0c,0x34,0x8a,0x1a,0x77,0xeb,
        0xd4,0x1c,0xef,0xff,0xff,0xdd,0x01,0x00,0x00
    };
    constexpr uint8_t literalOverrun[] = {
        0x00,0x24,0x0c,0x54,0x0c,0x34,0x8a,0x1a,0x77,0xeb,
        0x37,0xdf,0xe5,0xef,0xff,0xff,0xee,0x81,0x00,0x00
    };
    for (bool literal : {false, true}) {
        auto fixture = packerInfoFixture();
        put<uint32_t>(fixture.bytes, fixture.sectionTable + 8, 500);
        if (literal) std::memcpy(fixture.bytes.data() + 0x250, literalOverrun, sizeof(literalOverrun));
        else std::memcpy(fixture.bytes.data() + 0x250, repetitionOverrun, sizeof(repetitionOverrun));
        StaticUnpackOptions options;
        options.strategy = StaticUnpackStrategy::VmprotectPackerInfo;
        const auto result = StaticUnpackPe(fixture.bytes, options);
        CHECK(!result.success && !result.decoded && !result.diskImageReady);
        CHECK(issue(result, "lzma-decode"));
    }

    // Missing terminators remain failures even when the declared extent is full.
    {
        auto fixture = packerInfoFixture();
        put<uint32_t>(fixture.bytes, fixture.sectionTable + 8, 512);
        fixture.bytes.resize(0x250 + sizeof(kCompressed) - 6);
        put<uint32_t>(fixture.bytes, fixture.sectionTable + 40 + 16,
                      static_cast<uint32_t>(fixture.bytes.size() - 0x200));
        StaticUnpackOptions options;
        options.strategy = StaticUnpackStrategy::VmprotectPackerInfo;
        const auto result = StaticUnpackPe(fixture.bytes, options);
        CHECK(!result.success && issue(result, "lzma-decode"));
    }

    // A malicious file-alignment claim may not expand a destination into its
    // neighbor. Original bounded section bytes remain the only admitted extent.
    {
        auto fixture = packerInfoFixture();
        put<uint32_t>(fixture.bytes, fixture.sectionTable + 8, 500);
        put<uint32_t>(fixture.bytes, 0x98 + 36, 0x2000);
        StaticUnpackOptions options;
        options.strategy = StaticUnpackStrategy::VmprotectPackerInfo;
        const auto probe = ProbeStaticPackedPe(fixture.bytes, options);
        CHECK(probe.recognized && probe.blocks.size() == 1);
        if (!probe.blocks.empty()) CHECK(probe.blocks[0].outputLimit == 500);
        const auto result = StaticUnpackPe(fixture.bytes, options);
        CHECK(!result.success && issue(result, "lzma-decode"));
    }

    // A short initialized stream leaves the section's remaining virtual BSS
    // zeroed; it is not required to fill the larger admitted capacity.
    {
        const auto fixture = packerInfoFixture();
        const auto result = StaticUnpackPe(fixture.bytes);
        CHECK(result.success && result.blocks[0].outputSize == 512);
        CHECK(result.mappedImage.size() >= 0x2000);
        if (result.mappedImage.size() >= 0x2000)
            CHECK(std::all_of(result.mappedImage.begin() + 0x1200,
                              result.mappedImage.begin() + 0x2000,
                              [](uint8_t byte) { return byte == 0; }));
    }
}
