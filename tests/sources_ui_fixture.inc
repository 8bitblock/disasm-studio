// SourcesTab production UI fixture included by feature_tabs_ui_test.cpp.
static void checkSourcesProductionUi(const std::string& path) {
    AppContext ctx;
    featureLoadRaw(ctx, path);
    SourcesTab sources;
    for (int i = 0; i < 3; ++i) {
        featureFrame([&] { sources.render(ctx); });
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    }
}
