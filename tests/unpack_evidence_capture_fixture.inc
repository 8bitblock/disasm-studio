// Visual evidence of static UPX restoration and encrypted-payload recovery,
// rendered by the production App, Binary View and Binary Tech owners from real
// analysis of repository fixtures (no authored findings). Runs only when
// DS_UNPACK_CAPTURE_DIR names an output directory; captures are BMP files.
#include "ui_capture.h"
#include "Core/PayloadCarve.h"
#include "Core/UpxUnpack.h"

namespace ds {
struct UnpackEvidenceUiFixtureAccess {
    static void capture(const std::filesystem::path& outputDirectory, const std::filesystem::path& workDirectory);
};
}

void ds::UnpackEvidenceUiFixtureAccess::capture(const std::filesystem::path& out,
                                                const std::filesystem::path& work) {
    const auto priorTheme = theme::CurrentTheme();
    theme::ApplyTheme(theme::ThemeId::Axiom);
    ImGuiIO& io = ImGui::GetIO();
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    io.ClearInputKeys();
    io.ClearInputMouse();
    io.AddMousePosEvent(-FLT_MAX, -FLT_MAX);
    std::error_code ec;
    std::filesystem::create_directories(out, ec);
    std::filesystem::create_directories(work, ec);
    const ImVec2 size(1440, 900);

    const auto readAll = [](const std::filesystem::path& path) {
        std::ifstream file(path, std::ios::binary);
        return std::vector<uint8_t>(std::istreambuf_iterator<char>(file), {});
    };
    const auto writeAll = [](const std::filesystem::path& path, const std::vector<uint8_t>& bytes) {
        std::ofstream file(path, std::ios::binary | std::ios::trunc);
        file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        return file.good();
    };
    const auto noise = [](uint32_t n, uint32_t seed) {
        std::vector<uint8_t> out(n);
        uint32_t x = seed ? seed : 0x9E3779B9u;
        for (auto& b : out) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; b = static_cast<uint8_t>(x >> 11); }
        return out;
    };
    const auto shot = [&](const char* name) {
        std::string error;
        const auto path = out / (std::string(name) + ".bmp");
        const bool saved = ds::test::captureUiFrame(path, &error);
        CHECK(saved);
        std::printf("Unpack evidence capture %s: %s\n", name, saved ? path.string().c_str() : error.c_str());
    };
    const auto frame = [&](const std::function<void()>& body) {
        for (int i = 0; i < 3; ++i) featureFrame(body, size);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };

    App app;
    auto& ctx = app.ctx_;
    const auto load = [&](const std::filesystem::path& file) {
        CHECK(ctx.beginBinaryLoadPath(file.string()));
        bool loaded = false;
        for (int attempt = 0; attempt < 5000; ++attempt) {
            const auto outcome = ctx.pollBinaryLoad();
            if (outcome.completed) { loaded = outcome.success; break; }
            Sleep(2);
        }
        CHECK(loaded);
        CHECK(ctx.applyPendingDocumentCommand().success);
        ctx.staticAnalysis().cancelAndWaitIdle();
        return loaded;
    };
    const auto overview = [&](const char* name) {
        BinaryViewTab view(ctx.staticDocumentId());
        CHECK(view.synchronizeDocumentImage(ctx));
        if (!view.projectLoaded_) view.loadProjectState(ctx);
        frame([&] { view.renderOverview(ctx); });
        shot(name);
    };
    const auto techScan = [&](BinaryTechTab& tech) {
        tech.runTechScan(ctx);
        for (int i = 0; i < 5000 && tech.pending_; ++i) { featureFrame([&] { tech.render(ctx); }, size); Sleep(2); }
        CHECK(!tech.pending_ && tech.scanned_);
    };
    const auto select = [](BinaryTechTab& tech, const std::string& name) -> const Capability* {
        for (size_t i = 0; i < tech.caps_.size(); ++i)
            if (tech.caps_[i].name == name) { tech.selected_ = static_cast<int>(i); return &tech.caps_[i]; }
        return nullptr;
    };
    const auto fixtures = std::filesystem::path(__FILE__).parent_path() / "fixtures" / "upx";

    // ---- 1. The UPX-packed program as loaded.
    const auto packedPath = work / "gt_x64.upx-lzma.exe";
    const auto packedBytes = readAll(fixtures / "gt_x64.lzma.exe");
    CHECK(!packedBytes.empty() && writeAll(packedPath, packedBytes));
    if (!load(packedPath)) return;
    CHECK(ctx.staticRuntimeMetadata().packer.route == PackerRoute::StaticPackedPeRecovery);
    overview("01-packed-overview");
    {
        BinaryTechTab tech;
        techScan(tech);
        CHECK(select(tech, "UPX packer") != nullptr);
        frame([&] { tech.render(ctx); });
        shot("02-packed-tech-upx");
        CHECK(select(tech, "Static tail-jump OEP hint") != nullptr);
        frame([&] { tech.render(ctx); });
        shot("03-packed-tech-oep-hint");
    }

    // ---- 2. Static Packed-PE Recovery through the production dialog/service.
    app.staticUnpackPopup_.open = true;
    CHECK(app.requestStaticUnpack(true));
    const auto paintPopup = [&] {
        io.DisplaySize = size;
        ImGui::NewFrame();
        app.renderStaticUnpackPopup();
        ImGui::Render();
    };
    for (int i = 0; i < 5000 && (app.staticUnpackService_.pending() || !app.staticUnpackPopup_.result.success); ++i) {
        paintPopup();
        Sleep(2);
    }
    const StaticUnpackResult recovered = app.staticUnpackPopup_.result;
    CHECK(recovered.success && recovered.oepTrusted && recovered.strategy == StaticUnpackStrategy::Upx);
    CHECK(recovered.image == UpxUnpackPe(packedBytes).image);
    for (int i = 0; i < 4; ++i) paintPopup();
    shot("04-static-recovery-dialog");
    if (ImGuiWindow* popup = ImGui::FindWindowByName("Static Packed-PE Recovery"); popup && popup->ScrollMax.y > 1.0f) {
        ImGui::SetScrollY(popup, popup->ScrollMax.y);
        paintPopup(); paintPopup();
        shot("05-static-recovery-dialog-details");
    }
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();

    // ---- 3. The restored original.
    const auto restoredPath = work / "gt_x64.restored.exe";
    CHECK(writeAll(restoredPath, recovered.image));
    if (!load(restoredPath)) return;
    CHECK(ctx.staticRuntimeMetadata().packer.verdict == PackerVerdict::NotIndicated);
    CHECK(ctx.staticBinary().entryPoint() == recovered.entryRVA);
    overview("06-restored-overview");
    {
        BinaryTechTab tech;
        techScan(tech);
        frame([&] { tech.render(ctx); });
        shot("07-restored-tech");
    }

    // ---- 4. A dropper carrying an XOR-encrypted copy of a different program.
    const auto payload = UpxUnpackPe(readAll(fixtures / "gt_x86.nrv2e.exe")).image;
    CHECK(!payload.empty());
    const std::vector<uint8_t> key{ 'D', 'S', '-', 'x', 'o', 'r', '!', '8' };
    std::vector<uint8_t> dropper = recovered.image;
    dropper.resize(dropper.size() + 0x200, 0);
    for (size_t i = 0; i < payload.size(); ++i) dropper.push_back(payload[i] ^ key[i % key.size()]);
    const auto dropperPath = work / "dropper-with-encrypted-payload.exe";
    CHECK(writeAll(dropperPath, dropper));
    if (!load(dropperPath)) return;
    std::vector<uint8_t> decrypted;
    {
        BinaryTechTab tech;
        techScan(tech);
        const Capability* hit = select(tech, "XOR-encoded PE payload");
        CHECK(hit && hit->payload && hit->payload->xorKey == key && hit->detail.find("[overlay]") != std::string::npos);
        frame([&] { tech.render(ctx); });
        shot("08-dropper-encrypted-payload");
        std::string error;
        if (hit && hit->payload)
            CHECK(ExtractEmbeddedPayload(ctx.staticBinary().bytes(), *hit->payload, decrypted, 64u << 20, error));
        CHECK(decrypted == payload);
    }

    // ---- 5. The decrypted payload opened as its own document.
    const auto decryptedPath = work / "dropper-payload.decrypted.exe";
    CHECK(writeAll(decryptedPath, decrypted));
    if (load(decryptedPath)) {
        CHECK(!ctx.staticBinary().is64Bit());
        overview("09-decrypted-payload-overview");
        BinaryTechTab tech;
        techScan(tech);
        frame([&] { tech.render(ctx); });
        shot("10-decrypted-payload-tech");
    }

    // ---- 6. A VMProtect-class "pack the output" image: original sections
    // present but stripped to virtual-only, with the compressed image in a
    // renamed section. Detection must name it and route to Static Recovery.
    {
        std::vector<uint8_t> b(0x400, 0);
        const auto put16 = [&](size_t o, uint16_t v) { std::memcpy(b.data() + o, &v, 2); };
        const auto put32 = [&](size_t o, uint32_t v) { std::memcpy(b.data() + o, &v, 4); };
        const auto put64 = [&](size_t o, uint64_t v) { std::memcpy(b.data() + o, &v, 8); };
        b[0] = 'M'; b[1] = 'Z'; put32(0x3C, 0x80); put32(0x80, 0x00004550);
        put16(0x84, 0x8664); put16(0x86, 5); put16(0x94, 0xF0); put16(0x96, 0x22);
        put16(0x98, 0x20B); put32(0x98 + 16, 0xE100); put64(0x98 + 24, 0x140000000ull);
        put32(0x98 + 32, 0x1000); put32(0x98 + 36, 0x200); put32(0x98 + 56, 0x15000);
        put32(0x98 + 60, 0x400); put32(0x98 + 108, 16);
        struct S { const char* name; uint32_t rva, vsize, raw, chars; };
        const S secs[] = {
            { ".text", 0x1000, 0x8000, 0, 0x60000020u }, { ".rdata", 0x9000, 0x2000, 0, 0x40000040u },
            { ".data", 0xB000, 0x2000, 0, 0xC0000040u }, { ".pdata", 0xD000, 0x1000, 0, 0x40000040u },
            { "K.Y.S1", 0xE000, 0x6000, 0x6000, 0xE0000020u },
        };
        uint32_t rawCursor = 0x400;
        const size_t table = 0x98 + 0xF0;
        for (size_t i = 0; i < 5; ++i) {
            const size_t s = table + i * 40;
            std::memcpy(b.data() + s, secs[i].name, std::strlen(secs[i].name));
            const uint32_t rawSize = secs[i].raw ? ((secs[i].raw + 0x1FF) & ~0x1FFu) : 0;
            put32(s + 8, secs[i].vsize); put32(s + 12, secs[i].rva);
            put32(s + 16, rawSize); put32(s + 20, rawSize ? rawCursor : 0); put32(s + 36, secs[i].chars);
            if (rawSize) { b.resize(std::max<size_t>(b.size(), rawCursor + rawSize)); auto n = noise(rawSize, 4242);
                           std::memcpy(b.data() + rawCursor, n.data(), rawSize); rawCursor += rawSize; }
        }
        const auto vmpPath = work / "vmprotect-class-packed.exe";
        CHECK(writeAll(vmpPath, b));
        if (load(vmpPath)) {
            CHECK(ctx.staticRuntimeMetadata().packer.route == PackerRoute::StaticPackedPeRecovery);
            overview("11-vmprotect-class-overview");
            BinaryTechTab tech;
            techScan(tech);
            CHECK(select(tech, "VMProtect-class packer protector") != nullptr);
            frame([&] { tech.render(ctx); });
            shot("12-vmprotect-class-tech");
        }
    }
    theme::ApplyTheme(priorTheme);
}
