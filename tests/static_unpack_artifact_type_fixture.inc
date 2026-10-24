// Same authored nested PE as kNestedPackedPeCompressed, with only its DLL bit
// set before LZMA1 compression. The outer PE's type is independently controlled.
static constexpr uint8_t kNestedDllCompressed[] = {
    0x00, 0x26, 0x96, 0x7c, 0x1b, 0x8c, 0xbb, 0x18, 0x1b, 0x8c, 0x36, 0xce, 0xda, 0xba, 0x3f, 0x17,
    0x4e, 0x3c, 0x4b, 0x29, 0xad, 0x8b, 0x12, 0x27, 0x72, 0x75, 0xa7, 0x0c, 0xb5, 0x79, 0x43, 0xd0,
    0x46, 0x58, 0x38, 0xec, 0xbd, 0x82, 0x2a, 0x7c, 0xdd, 0x7b, 0x90, 0x75, 0x9b, 0xed, 0x23, 0x73,
    0xb9, 0xad, 0x15, 0x3c, 0x25, 0x15, 0x45, 0x88, 0xad, 0x52, 0x01, 0x6f, 0x1f, 0x5e, 0xd5, 0xfa,
    0xc5, 0x61, 0x2a, 0x34, 0xcd, 0x21, 0x8a, 0xe4, 0x1d, 0x21, 0x33, 0xef, 0xe4, 0x98, 0xfe, 0x23,
    0xfb, 0xc4, 0x8a, 0xbd, 0xed, 0x5b, 0x44, 0xb4, 0x1a, 0x76, 0xb0, 0xe1, 0xf6, 0x97, 0xf0, 0xf5,
    0xa1, 0x89, 0x05, 0xc2, 0x2f, 0xff, 0xff, 0xfb, 0x9f, 0xf9, 0x20,
};

static void checkRecoveredArtifactType() {
    for (const bool sourceDll : {false, true}) {
        for (const bool payloadDll : {false, true}) {
            Fixture fixture = nestedPackedPeFixture();
            if (sourceDll) put<uint16_t>(fixture.bytes, 0x96, 0x2022);
            if (payloadDll) std::memcpy(fixture.bytes.data() + 0x22d,
                                       kNestedDllCompressed, sizeof(kNestedDllCompressed));
            const auto recovered = StaticUnpackPe(fixture.bytes);
            CHECK(recovered.success && recovered.diskImageReady && recovered.decoded);
            CHECK(recovered.blocks.size() == 1 && recovered.blocks[0].destinationRVA == 0);
            CHECK(!recovered.oepTrusted);
            CHECK(recovered.report.find("runtime launch: UNVERIFIED") != std::string::npos);
            const auto sourceType = IdentifyPeArtifactType(fixture.bytes);
            const auto artifactType = IdentifyPeArtifactType(recovered.image);
            CHECK(sourceType == (sourceDll ? PeArtifactType::Library : PeArtifactType::Executable));
            CHECK(artifactType == (payloadDll ? PeArtifactType::Library : PeArtifactType::Executable));
            CHECK(std::strcmp(PeArtifactExtension(artifactType), payloadDll ? "dll" : "exe") == 0);
            if (sourceDll != payloadDll) {
                // The old save decision used this outer type. These are actual
                // completed recovery results whose required extensions differ.
                CHECK(sourceType != artifactType);
                std::printf("Recovered artifact type: outer %s -> payload %s\n",
                            PeArtifactExtension(sourceType), PeArtifactExtension(artifactType));
            }
        }
    }

    CHECK(IdentifyPeArtifactType(basePe32().bytes) == PeArtifactType::Executable);
    const auto valid = basePe().bytes;
    const auto expectUnknown = [](const std::vector<uint8_t>& bytes) {
        const auto type = IdentifyPeArtifactType(bytes);
        CHECK(type == PeArtifactType::Unknown);
        CHECK(std::strcmp(PeArtifactExtension(type), "bin") == 0);
    };
    // Every truncated prefix before the complete section table must fail closed.
    for (size_t size = 0; size < 0x98 + 0xf0 + 2 * 40; ++size)
        expectUnknown(std::vector<uint8_t>(valid.begin(), valid.begin() + size));
    for (int malformed = 0; malformed < 12; ++malformed) {
        auto bytes = valid;
        switch (malformed) {
            case 0: put<uint16_t>(bytes, 0, 0); break;
            case 1: put<uint32_t>(bytes, 0x3c, UINT32_MAX); break;
            case 2: put<uint32_t>(bytes, 0x80, 0); break;
            case 3: put<uint16_t>(bytes, 0x84, 0); break;
            case 4: put<uint16_t>(bytes, 0x84, 0x14c); break; // x86 / PE32+ conflict
            case 5: put<uint16_t>(bytes, 0x86, 0); break;
            case 6: put<uint16_t>(bytes, 0x86, 97); break;
            case 7: put<uint16_t>(bytes, 0x94, 0xffff); break;
            case 8: put<uint16_t>(bytes, 0x94, 111); break;
            case 9: put<uint16_t>(bytes, 0x96, 0x2000); break; // not an executable image
            case 10: put<uint16_t>(bytes, 0x98, 0x107); break; // ROM header
            case 11: put<uint32_t>(bytes, 0x3c, 0x20); break;
        }
        expectUnknown(bytes);
    }
    auto mismatch32 = basePe32().bytes;
    put<uint16_t>(mismatch32, 0x84, 0x8664);
    expectUnknown(mismatch32);
}
