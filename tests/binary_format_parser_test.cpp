// Independent parser link: deliberately does not include or link BinaryFile.
#include "Core/BinaryFormatParsers.h"
#include "Core/BinaryImageMapping.h"
#include "Core/GameMakerArchive.h"
#include "gamemaker_fixture.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <type_traits>

static size_t allocationLimit = SIZE_MAX;
void* operator new(size_t size) {
    if (!allocationLimit) throw std::bad_alloc();
    if (allocationLimit != SIZE_MAX) --allocationLimit;
    if (void* value = std::malloc(size ? size : 1)) return value;
    throw std::bad_alloc();
}
void* operator new[](size_t n) { return ::operator new(n); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p,size_t) noexcept { std::free(p); }
void operator delete[](void* p,size_t) noexcept { std::free(p); }

using namespace ds;
static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); ++failures; } } while (0)
template<class T> static void put(std::vector<uint8_t>& bytes, size_t at, T value) {
    std::memcpy(bytes.data() + at, &value, sizeof(value));
}
static std::vector<uint8_t> pe() {
    std::vector<uint8_t> bytes(0x600);
    bytes[0] = 'M'; bytes[1] = 'Z'; put<uint32_t>(bytes, 0x3c, 0x80);
    put<uint32_t>(bytes, 0x80, 0x4550); put<uint16_t>(bytes, 0x84, 0x14c);
    put<uint16_t>(bytes, 0x86, 1); put<uint16_t>(bytes, 0x94, 0xe0);
    put<uint16_t>(bytes, 0x98, 0x10b); put<uint32_t>(bytes, 0xa8, 0x1000);
    put<uint32_t>(bytes, 0xb4, 0x400000); put<uint32_t>(bytes, 0xd4, 0x400);
    put<uint32_t>(bytes, 0xf4, 16);
    std::memcpy(bytes.data()+0x178, ".text", 5);
    put<uint32_t>(bytes, 0x180, 0x300); put<uint32_t>(bytes, 0x184, 0x1000);
    put<uint32_t>(bytes, 0x188, 0x200); put<uint32_t>(bytes, 0x18c, 0x400);
    put<uint32_t>(bytes, 0x19c, 0x60000020); bytes[0x400] = 0x90;
    return bytes;
}
int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    static_assert(std::is_same_v<decltype(ParsedBinaryImage{}.metadata),
                  std::shared_ptr<const BinaryImageMetadata>>);
    auto bytes = pe();
    auto disk = ParsePeImage(bytes);
    CHECK(disk && disk.error == BinaryLoadError::None);
    if (!disk) return 1;
    CHECK(disk.metadata->sections_.size() == 1 && disk.metadata->imageBase_ == 0x400000);
    CHECK(disk.metadata->machine_ == MachineArch::X86 && !disk.metadata->is64_);
    BinaryMappingView mapping(bytes, *disk.metadata);
    size_t available = 999; uint64_t offset = 0, va = 0;
    CHECK(mapping.ptrFromVA(0x401000, available) == bytes.data() + 0x400 && available == 0x200);
    CHECK(mapping.vaToOffset(0x401000, offset) && offset == 0x400);
    CHECK(mapping.offsetToVA(offset, va) && va == 0x401000);
    CHECK(!mapping.ptrFromVA(0x401200, available) && available == 0);
    CHECK(!mapping.ptrFromVA(0x400400, available) && available == 0);
    CHECK(!mapping.ptrFromRVA(UINT64_MAX, available) && available == 0);
    auto memory = bytes; memory.resize(0x1300);
    memory[0x1000] = 0xc3;
    auto live = ParsePeImage(memory, true, 0);
    CHECK(live && live.metadata->mappedImage_ && live.metadata->imageBase_ == 0);
    if (!live) return 1;
    BinaryMappingView liveMapping(memory, *live.metadata);
    CHECK(liveMapping.ptrFromVA(0x1000, available) == memory.data()+0x1000);
    CHECK(liveMapping.vaToOffset(0x1000, offset) && offset == 0x1000);
    CHECK(disk.metadata->imageBase_ == 0x400000 && disk.metadata->sections_[0].rawOffset == 0x400);

    auto malformed = bytes; put<uint16_t>(malformed, 0x86, 1000);
    auto rejected = ParsePeImage(malformed);
    CHECK(!rejected && !rejected.metadata && rejected.error == BinaryLoadError::MalformedPE);
    malformed = bytes; put<uint16_t>(malformed, 0x84, 0xffff);
    rejected = ParsePeImage(malformed);
    CHECK(!rejected && rejected.error == BinaryLoadError::UnsupportedMachine);
    malformed = bytes; malformed[0] = 0;
    CHECK(!ParsePeImage(malformed));
    for (size_t size = 0; size < 0x40; ++size) {
        auto shortBytes = bytes; shortBytes.resize(size);
        CHECK(!ParsePeImage(shortBytes));
    }
    std::vector<uint8_t> elf(0x200);
    elf[0]=0x7f; elf[1]='E'; elf[2]='L'; elf[3]='F'; elf[4]=2; elf[5]=1; elf[6]=1;
    put<uint16_t>(elf,16,2); put<uint16_t>(elf,18,62); put<uint32_t>(elf,20,1);
    put<uint16_t>(elf,52,64); put<uint16_t>(elf,54,56); put<uint16_t>(elf,58,64);
    put<uint64_t>(elf,32,64); put<uint16_t>(elf,56,1);
    put<uint32_t>(elf,64,1); put<uint32_t>(elf,68,5);
    put<uint64_t>(elf,80,0x400000); put<uint64_t>(elf,96,elf.size());
    put<uint64_t>(elf,104,elf.size());
    auto elfImage = ParseElfImage(elf);
    CHECK(elfImage && elfImage.metadata->format_ == BinFormat::ELF);
    if (!elfImage) return 1;
    CHECK(elfImage.metadata->machine_ == MachineArch::X64 && !elfImage.metadata->bigEndian_);
    auto bigElf=elf;
    bigElf[5]=2; bigElf[16]=0;bigElf[17]=2;bigElf[18]=0;bigElf[19]=62;
    bigElf[20]=0;bigElf[23]=1;bigElf[52]=0;bigElf[53]=64;bigElf[54]=0;bigElf[55]=56;bigElf[58]=0;bigElf[59]=64;
    for (auto [at, width] : {std::pair<size_t,size_t>{32,8},{56,2},{64,4},{68,4},{80,8},{96,8},{104,8}})
        std::reverse(bigElf.begin()+at, bigElf.begin()+at+width);
    auto bigImage=ParseElfImage(bigElf);
    CHECK(bigImage && bigImage.metadata->bigEndian_ && !elfImage.metadata->bigEndian_);
    if (!bigImage) return 1;
    bigElf[18]=0xff;bigElf[19]=0xff;
    rejected=ParseElfImage(bigElf);
    CHECK(!rejected && rejected.error == BinaryLoadError::UnsupportedMachine);
    std::vector<uint8_t> mach(0x200);
    put<uint32_t>(mach,0,0xfeedfacf);put<uint32_t>(mach,4,0x01000007);
    put<uint32_t>(mach,8,3);put<uint32_t>(mach,12,2);
    put<uint32_t>(mach,16,1);put<uint32_t>(mach,20,72+80);
    put<uint32_t>(mach,32,0x19);put<uint32_t>(mach,36,72+80);
    std::memcpy(mach.data()+40,"__TEXT",6);
    put<uint64_t>(mach,56,0x100000000ull);put<uint64_t>(mach,64,0x1000);
    put<uint64_t>(mach,80,0x200);put<uint32_t>(mach,88,7);put<uint32_t>(mach,92,5);put<uint32_t>(mach,96,1);
    std::memcpy(mach.data()+104,"__text",6);std::memcpy(mach.data()+120,"__TEXT",6);
    put<uint64_t>(mach,136,0x100000100ull);put<uint64_t>(mach,144,0x100);
    put<uint32_t>(mach,152,0x100);put<uint32_t>(mach,168,0x80000400);
    auto macho=ParseMachOImage(mach);
    CHECK(macho && macho.metadata->format_ == BinFormat::MachO && macho.metadata->is64_);
    if (!macho) return 1;
    CHECK(macho.metadata->machO_.loadCommandsValid && !macho.metadata->entryPointPresent_);
    put<uint32_t>(mach,16,1000);
    rejected=ParseMachOImage(mach);
    CHECK(!rejected && !rejected.metadata && rejected.error == BinaryLoadError::MalformedMachO);
    CHECK(!ParseJvmImage({}) && !ParseGmlImage({}));
    auto archive = gmltest::BuildArchive();
    auto gml = ParseGmlImage(archive.bytes);
    CHECK(gml && gml.metadata->gameMakerArchive_ && gml.metadata->gameMakerArchive_->code.size() == 2);
    CHECK(gml && gml.metadata->sections_.size() == 2 && gml.metadata->sections_[0].rawOffset == archive.rootOffset);
    size_t cancellationCalls = 0;
    auto cancelledGml = ParseGmlImage(archive.bytes, [&] { return ++cancellationCalls == 1; });
    CHECK(!cancelledGml && cancelledGml.error == BinaryLoadError::Cancelled && cancellationCalls == 1);
    CHECK(!ParseElfImage(bytes) && !ParseMachOImage(bytes));
    size_t refused = 0;
    bool prepared = false;
    for (size_t failAt = 0; failAt < 100; ++failAt) {
        allocationLimit = failAt;
        try {
            auto candidate = ParsePeImage(bytes);
            allocationLimit = SIZE_MAX;
            CHECK(candidate && candidate.metadata->sections_[0].rawOffset == 0x400);
            prepared = !!candidate;
            break;
        } catch (const std::bad_alloc&) {
            allocationLimit = SIZE_MAX;
            ++refused;
            CHECK(disk.metadata->sections_[0].rawOffset == 0x400 && disk.metadata->format_ == BinFormat::PE32);
        }
    }
    CHECK(prepared && refused >= 2); // section preparation and immutable publication
    bytes.clear(); bytes.shrink_to_fit();
    CHECK(disk.metadata->sections_[0].name == ".text" && disk.metadata->entryRVA_ == 0x1000);
    std::printf("binary_format_parser_test: %s (%d failures)\n", failures ? "FAILED" : "passed", failures);
    return failures ? 1 : 0;
}
