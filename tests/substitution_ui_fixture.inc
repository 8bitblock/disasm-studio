// Decompiler substitution evidence UI fixture included by release_workbench_test.cpp.
void ds::DecompilerUiFixtureAccess::checkSubstitutionEvidenceUi(const std::string& path) {
    Fixture f(path);
    f.tab->mainView_ = 1;
    frame([&] {
        f.tab->frameSnap_ = &f.detached;
        f.tab->render(f.ctx);
    }, "Substitution evidence QA", ImVec2(1280, 800));
    CHECK(ImGui::GetCurrentContext()->ErrorCountCurrentFrame == 0);
}
