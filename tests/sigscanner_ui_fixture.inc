// Signature scanner production UI fixture included by feature_tabs_ui_test.cpp.
void ds::SignatureUiFixtureAccess::checkSigScannerFileOnlyWorker(const std::string&) {}
void ds::SignatureUiFixtureAccess::checkSigScannerLivePatternCore() {}
void ds::SignatureUiFixtureAccess::checkSigScannerOwnedImage() {}
void ds::SignatureUiFixtureAccess::checkSigScannerValidationFailure() {}

void ds::SignatureUiFixtureAccess::checkSigScannerProductionUi(const std::string& path) {
    AppContext ctx;
    featureLoadRaw(ctx, path);
    SigScannerTab scanner;
    for (int i = 0; i < 3; ++i) {
        featureFrame([&] { scanner.render(ctx); });
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    }
}

static void checkSigScannerProductionUi(const std::string& path) {
    ds::SignatureUiFixtureAccess::checkSigScannerProductionUi(path);
}
