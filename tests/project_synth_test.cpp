//
// project_synth_test.cpp
// Round-trip test for the F1/F2 project-sidecar additions (PjSynthesis + PjHotPatch)
// in src/Core/Project.cpp — Serialize -> Deserialize preserves every field.
//
//   cl /std:c++20 /EHsc /I src tests\project_synth_test.cpp src\Core\Project.cpp src\Core\Json.cpp
//   .\project_synth_test.exe
//
#include "Core/Project.h"

#include <cstdio>

using namespace ds;

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

int main() {
    ProjectState st;
    st.hash = 0xDEADBEEFCAFEull;
    st.binaryPath = "x.exe";

    PjSynthesis s;
    s.address = 0x401000; s.size = 16;
    s.pseudoC = "rax = (* v0:64 0x2:64);";
    s.samplesPassed = 256; s.samplesTotal = 256; s.z3Equivalent = true;
    s.reasoning = "I/O-equivalent on 256/256 samples";
    st.syntheses.push_back(s);
    st.syntheses.push_back({0,8,"later at VA zero",2,7,false,"sample evidence, not proof"});
    st.syntheses.push_back({s.address,4,"same address, distinct result",0,1,false,"different evidence"});

    PjHotPatch h{ 0x401100, "c", "int hot(int a){ return a + 1; }" };
    st.hotPatches.push_back(h);
    // Python hot-patching is no longer executable, but old sidecars must retain the
    // source verbatim so the UI can expose it as read-only migration evidence. VA 0
    // is also a legitimate raw-image patch site.
    PjHotPatch legacy{ 0, "python", "patch = bytes([0x90, 0xC3])" };
    st.hotPatches.push_back(legacy);

    CHECK(st.hasContent());

    std::string txt = SerializeProject(st);
    ProjectState got;
    CHECK(DeserializeProject(txt, got));

    CHECK(got.syntheses.size() == 3);
    if (got.syntheses.size() == 3) {
        const auto& g = got.syntheses[0];
        CHECK(g.address == 0x401000);
        CHECK(g.size == 16);
        CHECK(g.pseudoC == s.pseudoC);
        CHECK(g.samplesPassed == 256 && g.samplesTotal == 256);
        CHECK(g.z3Equivalent == true);
        CHECK(g.reasoning == s.reasoning);
        CHECK(got.syntheses[1].address == 0 && got.syntheses[1].samplesPassed == 2 && got.syntheses[1].samplesTotal == 7);
        CHECK(got.syntheses[2].address == s.address && got.syntheses[2].reasoning == "different evidence");
    }
    CHECK(got.hotPatches.size() == 2);
    if (got.hotPatches.size() == 2) {
        const PjHotPatch* loadedC = nullptr;
        const PjHotPatch* loadedLegacy = nullptr;
        for (const PjHotPatch& patch : got.hotPatches) {
            if (patch.lang == "c") loadedC = &patch;
            if (patch.lang == "python") loadedLegacy = &patch;
        }
        CHECK(loadedC && loadedC->address == 0x401100 && loadedC->source == h.source);
        CHECK(loadedLegacy && loadedLegacy->address == 0 && loadedLegacy->source == legacy.source);
    }

    // 64-bit address precision preserved through the hex-string encoding.
    CHECK(got.hash == 0xDEADBEEFCAFEull);

    if (g_fail == 0) std::printf("ALL PROJECT-SYNTH TESTS PASSED\n");
    else             std::printf("%d CHECK(S) FAILED\n", g_fail);
    return g_fail ? 1 : 0;
}
