// Unpack evidence UI capture helper included by feature_tabs_ui_test.cpp.
#include "ui_capture.h"

namespace ds {
struct UnpackEvidenceUiFixtureAccess {
    static void capture(const std::filesystem::path& captureDirectory,
                        const std::filesystem::path& workDirectory) {
        std::error_code ec;
        std::filesystem::create_directories(captureDirectory, ec);
        std::filesystem::create_directories(workDirectory, ec);
        std::string error;
        const bool ok = ds::test::captureUiFrame(captureDirectory / "unpack-evidence.bmp", &error);
        CHECK(ok);
    }
};
} // namespace ds
