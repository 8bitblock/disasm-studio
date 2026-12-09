// BinaryTechTab & BinaryDiffTab production UI fixture included by feature_tabs_ui_test.cpp.
void ds::ComparisonUiFixtureAccess::checkTechDiffProductionUi(const std::string& path) {
    AppContext ctx;
    featureLoadRaw(ctx, path);
    BinaryTechTab tech;
    BinaryDiffTab diff;
    for (int i = 0; i < 2; ++i) {
        featureFrame([&] { tech.render(ctx); });
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
        featureFrame([&] { diff.render(ctx); });
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    }
}

static void checkTechDiffProductionUi(const std::string& path) {
    ds::ComparisonUiFixtureAccess::checkTechDiffProductionUi(path);
}
