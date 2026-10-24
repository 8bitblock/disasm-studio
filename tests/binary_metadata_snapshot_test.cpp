#include "Core/BinaryFile.h"
#include "Core/BinaryFormatParsers.h"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <new>

static size_t beforeFailure = SIZE_MAX;
void* operator new(size_t size) {
    if (!beforeFailure) throw std::bad_alloc();
    if (beforeFailure != SIZE_MAX) --beforeFailure;
    if (void* result = std::malloc(size ? size : 1)) return result;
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
int main() {
    const char* path = "metadata_snapshot.bin";
    const std::vector<uint8_t> bytes(256, 0x90);
    { std::ofstream file(path,std::ios::binary); file.write(reinterpret_cast<const char*>(bytes.data()),bytes.size()); }
    BinaryFile image;
    CHECK(image.loadRaw(path, 0));
    CHECK(image.setAnalysisLandmarks({{0,"entry","known root"}}));
    auto original = image.snapshot();
    CHECK(&original->sections() == &image.sections());
    CHECK(original->ownedBytes() == image.ownedBytes());
    const uint64_t revision = image.imageRevision();
    size_t refusals = 0;
    for (size_t after = 0; after < 100; ++after) {
        beforeFailure = after;
        const bool accepted = image.setRawEntryPointVA(0);
        beforeFailure = SIZE_MAX;
        if (accepted) break;
        ++refusals;
        CHECK(image.imageRevision() == revision && !image.hasEntryPoint());
        CHECK(&original->sections() == &image.sections());
        CHECK(image.analysisLandmarks().size() == 1);
    }
    CHECK(refusals > 0 && image.hasEntryPoint() && image.entryPointVA() == 0);
    CHECK(!original->hasEntryPoint() && original->imageBase() == 0);
    CHECK(&original->sections() != &image.sections());
    auto entered = image.snapshot();
    CHECK(entered->hasEntryPoint() && entered->entryPointVA() == 0);
    beforeFailure = 0;
    const bool refusedRemap = image.remapRaw(0x1000, 0x1000, true, {});
    beforeFailure = SIZE_MAX;
    CHECK(!refusedRemap && image.imageBase() == 0 && &entered->sections() == &image.sections());
    std::vector<AnalysisLandmark> replacement = {{1,"replacement","known root"}};
    beforeFailure = 0;
    const bool refusedLandmarks = image.setAnalysisLandmarks(std::move(replacement));
    beforeFailure = SIZE_MAX;
    CHECK(!refusedLandmarks && image.analysisLandmarks()[0].address == 0 && &entered->sections() == &image.sections());
    CHECK(image.remapRaw(UINT64_MAX-255, UINT64_MAX, true, {{UINT64_MAX,"last","limit"}}));
    CHECK(image.entryPointVA() == UINT64_MAX && image.hasEntryPoint());
    CHECK(entered->imageBase() == 0 && entered->analysisLandmarks()[0].address == 0);
    CHECK(!image.remapRaw(UINT64_MAX-254, UINT64_MAX, true, {}));
    CHECK(image.imageBase() == UINT64_MAX-255);
    auto mapped = image.snapshot();
    const uint8_t changed = 0xc3;
    CHECK(image.writeImage(UINT64_MAX, &changed, 1) == 1);
    CHECK(mapped->bytes().back() == 0x90 && image.bytes().back() == 0xc3);
    CHECK(&mapped->sections() == &image.sections());
    beforeFailure = 0;
    image.clear(); // failure/rejection clearing must stay allocation-free
    BinaryFile empty;
    beforeFailure = SIZE_MAX;
    CHECK(!image.loaded() && image.format() == BinFormat::Unknown && image.sections().empty());
    CHECK(!empty.loaded() && empty.sections().empty());
    CHECK(mapped->loaded() && mapped->entryPointVA() == UINT64_MAX);
    CHECK(original->bytes()[0] == 0x90 && original->analysisLandmarks()[0].name == "entry");
    std::remove(path);
    std::printf("binary_metadata_snapshot_test: %s (%d failures, %zu refused metadata allocations)\n",
                failures ? "FAILED" : "passed", failures, refusals);
    return failures ? 1 : 0;
}
