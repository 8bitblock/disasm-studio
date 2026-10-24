// Included by analysis_service_test.cpp; exercises the production worker boundary.
#include "fixtures/behavior_image_fixture_access.h"
static void checkBehaviorService(BinaryFile& image, uint64_t base) {
    auto calls = std::make_shared<std::atomic<size_t>>(0);
    AnalysisService service([calls](Engine, Arch) {
        return std::make_unique<SharedCountDisasm>(calls);
    }, 1);
    auto functions = std::make_shared<std::vector<FuncResult>>();
    FuncResult function;
    function.address = base;
    function.size = 16;
    function.name = "Zen_Ball_setter";
    function.guessed = true;
    functions->push_back(function);
    auto request = [&](uint64_t id, const char* entity) {
        auto value = std::make_shared<BehaviorTraceRequest>();
        value->requestId = id;
        value->functionVA = base;
        value->functionVAValid = true;
        value->entity = entity;
        value->cancellation = std::make_shared<std::atomic<bool>>(false);
        return value;
    };
    auto wait = [&](AnalysisService& target) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (target.bulkPending() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        CHECK(!target.bulkPending(), "behavior worker completes bounded request");
    };
    auto first = request(501, "Zen Ball");
    service.requestBehaviorTrace(&image, {Engine::Zydis, Arch::X86}, service.epoch(), first, functions);
    wait(service);
    AnalysisResultCollection result;
    CHECK(TakeAnalysis(service, result) && result.as<BehaviorAnalysisOutput>().behavior && result.requestId == 501 &&
          (result.kinds & K_Behavior), "behavior report publishes with request ownership");
    CHECK(result.as<BehaviorAnalysisOutput>().behavior && result.as<BehaviorAnalysisOutput>().behavior->candidates.empty(),
          "action label and existing guessed name do not fabricate behavior");
    const size_t initialCalls = calls->load();
    CHECK(initialCalls != 0, "behavior worker decodes requested function");
    service.requestBehaviorTrace(&image, {Engine::Zydis, Arch::X86}, service.epoch(), request(502, "Zen Ball"), functions);
    wait(service);
    CHECK(TakeAnalysis(service, result) && result.requestId == 502 && result.as<BehaviorAnalysisOutput>().behavior,
          "cached behavior report carries the new request identity");
    CHECK(calls->load() == initialCalls && service.progress().cacheHits != 0,
          "identical immutable behavior inputs reuse bounded cache");
    auto live = request(506, "Zen Ball");
    live->sessionBound = true;
    service.requestBehaviorTrace(&image, {Engine::Zydis, Arch::X86}, service.epoch(), live, functions);
    wait(service);
    CHECK(TakeAnalysis(service, result) && result.requestId == 506 && calls->load() > initialCalls,
          "live-grounded behavior bypasses reusable FILE cache");
    const size_t afterLive = calls->load();
    live = request(507, "Zen Ball");
    live->sessionBound = true;
    service.requestBehaviorTrace(&image, {Engine::Zydis, Arch::X86}, service.epoch(), live, functions);
    wait(service);
    CHECK(TakeAnalysis(service, result) && result.requestId == 507 && calls->load() > afterLive,
          "live-grounded behavior is never retained as a reusable static result");
    service.requestBehaviorTrace(&image, {Engine::Zydis, Arch::X86}, service.epoch(), request(503, "Ball"), functions);
    wait(service);
    CHECK(TakeAnalysis(service, result) && result.requestId == 503 && calls->load() > initialCalls,
          "behavior query changes invalidate request cache");
    auto cancelled = request(504, "Zen Ball");
    cancelled->cancellation->store(true);
    service.requestBehaviorTrace(&image, {Engine::Zydis, Arch::X86}, service.epoch(), cancelled, functions);
    wait(service);
    CHECK(!TakeAnalysis(service, result), "cancelled behavior request never publishes a cache hit");
    service.cancelAndWaitIdle();

    BinaryFile symbolImage = BehaviorImageFixtureAccess::withScalarAndRejectedSymbols(image, base);
    service.requestBehaviorTrace(&symbolImage, {Engine::Zydis, Arch::X86}, service.epoch(), request(508, "Ball"), functions);
    wait(service);
    CHECK(TakeAnalysis(service, result) && result.as<BehaviorAnalysisOutput>().behavior && result.requestId == 508,
          "exact object-symbol evidence publishes through the behavior worker");
    bool sawObject = false, sawInvalidObject = false;
    if (result.as<BehaviorAnalysisOutput>().behavior) for (const auto& subject : result.as<BehaviorAnalysisOutput>().behavior->subjects) {
        sawObject |= subject.entity == "Ball" && subject.field.global && subject.field.widthBits == 32 &&
            subject.field.displacement == static_cast<int64_t>(base + 8) && !subject.analystSupplied && subject.symbolSupplied;
        sawInvalidObject |= subject.entity == "Unknown_Width" || subject.entity == "Forwarded_Value" || subject.entity == "Thread_Value";
    }
    CHECK(sawObject && !sawInvalidObject, "only exact scalar object symbols ground value identities");
    service.cancelAndWaitIdle();

    AnalysisService failure([](Engine, Arch) -> std::unique_ptr<IDisassembler> { return {}; }, 1);
    failure.requestBehaviorTrace(&image, {Engine::Zydis, Arch::X86}, failure.epoch(), request(505, "Ball"), functions);
    wait(failure);
    CHECK(TakeAnalysis(failure, result) && result.has<AnalysisFailure>() && result.requestId == 505,
          "behavior failure retires the exact pending request");
    failure.cancelAndWaitIdle();

    AnalysisResultCollection accounting;
    auto report = std::make_shared<BehaviorReport>();
    FunctionNameCandidate candidate;
    candidate.evidence.assign(20000, 'e');
    candidate.path.push_back({base, base, std::string(3000, 'p')});
    candidate.field.indices.push_back({std::string(2000, 'i'), 4});
    report->candidates.push_back(candidate);
    accounting.as<BehaviorAnalysisOutput>().behavior = report;
    CHECK(EstimateAnalysisResultBytes(accounting) >= 25000 + sizeof(AnalysisResultCollection),
          "behavior cache accounts for nested evidence, indices and paths");
}
