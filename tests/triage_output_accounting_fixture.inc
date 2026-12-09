// Triage retained-output accounting sanity checks included by analysis_service_test.cpp.
static void CheckTriageRetainedAccounting() {
    AnalysisResult emptyResult;
    CHECK(!emptyResult.has<StringsAnalysisOutput>(),
          "fresh AnalysisResult carries no strings payload before publication");
    auto& stringsOut = emptyResult.set<StringsAnalysisOutput>();
    stringsOut.strings.push_back({0x140001000ull, "retained_accounting_probe", false, false});
    CHECK(emptyResult.has<StringsAnalysisOutput>() &&
              emptyResult.as<StringsAnalysisOutput>().strings.size() == 1,
          "retained StringsAnalysisOutput tracks exact element count");
}
