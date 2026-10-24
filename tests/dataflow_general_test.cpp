#include <fstream>
#include "Core/DecompileOutputWriter.h"
#define main dataflow_control_fixture_main
#include "dataflow_control_test.cpp"
#undef main

static ControlFlowGraph generalScalar() {
    ControlFlowGraph g;
    g.funcStart = 0;
    g.roots = {0};
    g.blocks = {
        block(0, {ins(0, "mov", {reg("rax", 64, OperandAccess::Write), reg("rcx", 64)}),
                  ins(4, "add", {reg("rax", 64, OperandAccess::ReadWrite), imm(7)}), ret(8)})};
    g.blocks[0].transferIndex = 2;
    g.blocks[0].isReturn = true;
    g.blocks[0].insns.back().registersRead = {"rax", "rsp"};
    g.blocks[0].insns.back().registersWritten = {"rsp"};
    return g;
}
static DecompileOptions generalOptions() {
    DecompileOptions options;
    options.target = {Arch::X64, DecompileABI::Win64};
    options.representation = DecompileRepresentationLevel::High;
    options.nameFor = [](uint64_t) { return "decompiled"; };
    FunctionPrototype prototype;
    CHECK(ParseFunctionPrototype("uint64_t decompiled(uint64_t count)", prototype));
    options.prototype = std::make_shared<const FunctionPrototype>(std::move(prototype));
    return options;
}
static void generalBindings() {
    auto graph = generalScalar();
    auto options = generalOptions();
    DecompResult result;
    DecompileOutputStatus status;
    CHECK(TryDecompileGeneralWithMap(graph, options, result, status));
    if (!result.generalPresentation) {
        std::printf("General refusal %u\n", unsigned(status));
        return;
    }
    CHECK(result.outputTokensOwned && result.normalizedIR && result.presentationBindings);
    CHECK(result.generalPresentation->parameters.size() == 1 &&
          result.generalPresentation->parameters[0].value);
    CHECK(result.text.find("uint64_t decompiled(uint64_t count)") != std::string::npos);
    const auto original = result;
    const auto found =
        std::find_if(result.values.begin(), result.values.end(), [](const auto &value) {
            return value.aliasEligible && value.anchor.kind == ValueAnchorKind::Definition;
        });
    CHECK(found != result.values.end());
    if (found == result.values.end()) {
        for (const auto &v : result.values)
            std::printf("value %u %s eligible=%d kind=%u def=%d\n", v.id, v.generatedName.c_str(),
                        v.aliasEligible, unsigned(v.anchor.kind), v.anchor.definitionValid);
        for (const auto &op : result.normalizedIR->blocks[0].operations)
            std::printf("op %u barrier=%d\n", unsigned(op.machine.opcode), op.optimizationBarrier);
        return;
    }
    const auto anchor = found->anchor;
    CHECK(ApplyDecompileValueAnnotations(result, {{anchor, "total"}}));
    CHECK(result.text.find("total") != std::string::npos &&
          original.text.find("total") == std::string::npos);
    CHECK(result.generalPresentation == original.generalPresentation);
    auto python = DecompileToPython(result);
    CHECK(python.generalPresentation == result.generalPresentation);
    CHECK(python.text.find("def decompiled(count):") != std::string::npos &&
          python.text.find("total") != std::string::npos);
    for (const auto &token : result.tokenRanges)
        for (const auto &value : token.values)
            if (value.irValue)
                CHECK(value.valueId && value.valueId <= result.values.size());
    CHECK(ApplyDecompileValueAnnotations(result, {}));
    CHECK(result.text == original.text);
    CHECK(!ApplyDecompileValueAnnotations(result, {{anchor, "e1"}}));
    CHECK(result.text == original.text);
    auto stale = anchor;
    ++stale.fingerprint;
    CHECK(!ApplyDecompileValueAnnotations(result, {{stale, "stale"}}));
    DataFlowTypedControl limit;
    limit.limits.work = 0;
    CHECK(!TryDecompileGeneralWithMap(graph, options, result, status, limit));
    CHECK(result.text == original.text);
    limit = {};
    limit.cancelled = []() { return true; };
    CHECK(!TryDecompileGeneralWithMap(graph, options, result, status, limit) &&
          status == DecompileOutputStatus::Cancelled);
    CHECK(result.text == original.text);
    auto corrupted = *result.generalPresentation;
    corrupted.parameters[0].value = 0;
    CHECK(!ValidateDataFlowGeneralPresentation(corrupted, status));
    std::printf("General aliases/prototype: exact values, both writers, immutable reset, "
                "stale/collision/budget/cancel rejection\n");
}
static void generalDefaultReadiness() {
    auto graph = generalScalar();
    auto options = generalOptions();
    const auto ir = std::make_shared<const DecompileIRFunction>(
        BuildNormalizedDecompilerIR(graph, options.target));
    DecompResult result;
    DecompileOutputStatus status;
    CHECK(detail::TryDecompileGeneralWithMapPrepared(graph, options, ir, result, status));
    CHECK(result.normalizedIR == ir && result.generalPresentation->control->producers->ir == ir);
    const auto original = result;
    std::shared_ptr<const DecompileIRFunction> preparedIR = ir;
    DataFlowTypedControl prepareLimit;
    prepareLimit.limits.work = 0;
    CHECK(!detail::TryPrepareGeneralDecompileIR(graph, options, preparedIR, status, prepareLimit));
    CHECK(status == DecompileOutputStatus::ModelLimit && preparedIR == ir);
    auto oversizedGraph = graph;
    oversizedGraph.roots.resize(4097);
    CHECK(!detail::TryPrepareGeneralDecompileIR(oversizedGraph, options, preparedIR, status));
    CHECK(status == DecompileOutputStatus::ModelLimit && preparedIR == ir);
    CHECK(detail::TryPrepareGeneralDecompileIR(graph, options, preparedIR, status));
    CHECK(preparedIR && preparedIR != ir && preparedIR->entry == graph.funcStart);
    unsigned resolverCalls = 0;
    auto observedOptions = options;
    observedOptions.nameFor = [&](uint64_t) { ++resolverCalls; return "decompiled"; };
    DataFlowTypedControl limit;
    limit.limits.operations = graph.blocks[0].insns.size() - 1;
    CHECK(!detail::TryDecompileGeneralWithMapPrepared(graph, observedOptions, ir, result, status, limit));
    CHECK(status == DecompileOutputStatus::ModelLimit && resolverCalls == 0 &&
          result.text == original.text && result.normalizedIR == ir);
    auto wrongGraph = graph;
    ++wrongGraph.funcStart;
    CHECK(!detail::TryDecompileGeneralWithMapPrepared(wrongGraph, observedOptions, ir, result, status));
    CHECK(status == DecompileOutputStatus::InvalidBinding && resolverCalls == 0 &&
          result.text == original.text && result.normalizedIR == ir);

    auto checkFormal = [&](const DecompResult& output) {
        const auto value = output.generalPresentation->parameters[0].value;
        CHECK(value != 0);
        CHECK(std::any_of(output.tokenRanges.begin(), output.tokenRanges.end(), [&](const auto& token) {
            return token.line == 0 && output.text.substr(token.byteOffset, token.byteLength) == "count" &&
                std::any_of(token.values.begin(), token.values.end(), [&](const auto& binding) {
                    return binding.irValue == value && binding.valueId && binding.writes && !binding.reads;
                });
        }));
    };
    checkFormal(result);
    checkFormal(DecompileToPython(result));
    auto prototypeOptions = options;
    FunctionPrototype prototype;
    CHECK(ParseFunctionPrototype("uint64_t decompiled(uint64_t count, uint64_t unused)", prototype));
    prototypeOptions.prototype = std::make_shared<const FunctionPrototype>(prototype);
    CHECK(TryDecompileGeneralWithMap(graph, prototypeOptions, result, status));
    CHECK(result.generalPresentation->parameters.size() == 2 &&
          result.generalPresentation->parameters[0].value &&
          !result.generalPresentation->parameters[1].value);
    for (const char* declaration : {"uint64_t decompiled(double floating)",
        "uint64_t decompiled(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t stack)"}) {
        CHECK(ParseFunctionPrototype(declaration, prototype));
        prototypeOptions.prototype = std::make_shared<const FunctionPrototype>(prototype);
        const auto prior = result.text;
        CHECK(!TryDecompileGeneralWithMap(graph, prototypeOptions, result, status));
        CHECK(status == DecompileOutputStatus::InvalidBinding && result.text == prior);
    }
    prototypeOptions = options;
    prototypeOptions.target = {Arch::X86, DecompileABI::X86Cdecl};
    CHECK(!TryDecompileGeneralWithMap(graph, prototypeOptions, result, status) &&
          status == DecompileOutputStatus::InvalidBinding);

    graph.complete = false;
    graph.incompleteReason = "Captured only the first 4096 bytes";
    CHECK(TryDecompileGeneralWithMap(graph, options, result, status));
    CHECK(!result.complete && result.incompleteReason.starts_with(graph.incompleteReason));
    CHECK(DecompileToPython(result).incompleteReason == result.incompleteReason);

    // The service can discover an extent limitation after the immutable typed
    // model was captured. Decorations survive language/alias output replacement.
    result = original;
    result.complete = false;
    result.incompleteReason = "LIVE extent is unknown";
    PrependDecompileWarning(result);
    CHECK(result.incompleteWarningPresent && result.text.starts_with("// WARNING:"));
    const auto found = std::find_if(result.values.begin(), result.values.end(), [](const auto& value) {
        return value.aliasEligible && value.anchor.kind == ValueAnchorKind::Definition;
    });
    CHECK(found != result.values.end());
    if (found != result.values.end()) {
        const auto anchor = found->anchor;
        const auto warned = result;
        for (bool cancelled : {false, true}) {
            DataFlowTypedControl annotationLimit;
            annotationLimit.limits.work = 0;
            if (cancelled) annotationLimit.cancelled = [] { return true; };
            bool refused = false;
            try { ApplyGeneralDecompileValueAnnotations(result, {{anchor, "total"}}, annotationLimit); }
            catch (const DecompileOutputRefusal& error) {
                refused = error.status == (cancelled ? DecompileOutputStatus::Cancelled :
                                                       DecompileOutputStatus::OutputLimit);
            }
            CHECK(refused && result.text == warned.text &&
                  result.presentationBindings == warned.presentationBindings);
        }
        CHECK(ApplyDecompileValueAnnotations(result, {{anchor, "total"}}));
        CHECK(result.incompleteWarningPresent && result.text.starts_with("// WARNING:") &&
              result.text.find("LIVE extent is unknown") != std::string::npos);
        CHECK(result.text.find("WARNING:", result.text.find("WARNING:") + 1) == std::string::npos);
        auto python = DecompileToPython(result);
        CHECK(python.incompleteWarningPresent && python.text.starts_with("# WARNING:") &&
              python.text.find("LIVE extent is unknown") != std::string::npos);
        CHECK(ApplyDecompileValueAnnotations(python, {}));
        CHECK(python.incompleteWarningPresent && python.text.starts_with("# WARNING:"));
        for (const auto& token : python.tokenRanges) {
            CHECK(token.byteOffset + token.byteLength <= python.text.size());
            CHECK(token.line == static_cast<size_t>(std::count(python.text.begin(),
                  python.text.begin() + token.byteOffset, '\n')));
        }
    }
    std::puts("General default readiness: prepared IR reuse/budgets, formal spans, supported unused formals, explicit unsupported ABI/type refusals and warning retention");
}
static void generalCapturedReferences() {
    auto graph = generalScalar();
    graph.blocks[0].insns[0].typedOperands[1] = imm(4096);
    auto options = generalOptions();
    options.dataRefFor = [](uint64_t address) { return address == 4096 ? "\"banner\"" : ""; };
    DecompResult result;
    DecompileOutputStatus status;
    CHECK(TryDecompileGeneralWithMap(graph, options, result, status));
    CHECK(result.text.find("// literal reference: \"banner\"") != std::string::npos);
    const auto python = DecompileToPython(result);
    CHECK(python.text.find("# literal reference: \"banner\"") != std::string::npos);
    options.dataRefFor = [](uint64_t address) { return address == 4096 ? "global state\n// injected\\" : ""; };
    CHECK(TryDecompileGeneralWithMap(graph, options, result, status));
    CHECK(result.text.find("// symbol reference: global state\\x0A// injected\\x5C") != std::string::npos);
    CHECK(result.text.find("\n// injected") == std::string::npos);
    for (const auto& expression : result.generalPresentation->control->producers->expressions)
        if (expression.leaf == DataFlowLeafKind::SymbolAddress)
            CHECK(expression.constant == 4096);
    std::puts("General captured references: literal/symbol comments retain machine address and escape source text");
}
static ControlFlowGraph switchLoopExit() {
    auto graph = countedLoop();
    auto increment = block(
        64, {ins(64, "add", {reg("rax", 64, OperandAccess::ReadWrite), imm(1)}), jump(68, 16)});
    increment.transferIndex = 1;
    increment.isUncond = true;
    increment.succ = {1};
    graph.blocks.push_back(std::move(increment));
    graph.blocks[2] = block(32, {ins(32, "jmp", {reg("rdx", 64)})});
    graph.blocks[2].insns[0].flow.kind = FlowKind::IndirectBranch;
    graph.blocks[2].transferIndex = 0;
    graph.blocks[2].isSwitch = true;
    graph.blocks[2].switchCases = {{0, 48, true}};
    graph.blocks[2].switchDefaultTarget = 64;
    graph.blocks[2].switchDefaultTargetValid = true;
    graph.blocks[2].succ = {3, 4};
    return graph;
}
static void generalReadability() {
    auto graph = generalScalar();
    graph.blocks[0].insns[1].typedOperands[1] = reg("rdx", 64);
    auto options = generalOptions();
    FunctionPrototype prototype;
    CHECK(ParseFunctionPrototype("uint64_t decompiled(uint64_t count, uint64_t delta)", prototype));
    options.prototype = std::make_shared<const FunctionPrototype>(prototype);
    DecompResult result;
    DecompileOutputStatus status;
    CHECK(TryDecompileGeneralWithMap(graph, options, result, status));
    CHECK(result.text.find("count + delta") != std::string::npos);
    const auto python = DecompileToPython(result);
    CHECK(python.text.find("count + delta") != std::string::npos);
    auto decisions = diamond();
    CHECK(TryDecompileGeneralWithMap(decisions, options, result, status));
    CHECK(result.text.find("if ((count == delta))") != std::string::npos);
    const auto row = result.text.find("if ((count == delta))");
    CHECK(row != std::string::npos);
    if (row != std::string::npos) {
        const auto line =
            static_cast<size_t>(std::count(result.text.begin(), result.text.begin() + row, '\n'));
        CHECK(std::any_of(result.lineOriginSets[line].begin(), result.lineOriginSets[line].end(),
                          [](const auto &o) { return o.valid && o.va == 0; }));
        CHECK(std::any_of(result.lineOriginSets[line].begin(), result.lineOriginSets[line].end(),
                          [](const auto &o) { return o.valid && o.va == 4; }));
    }
    CHECK(TryDecompileGeneralWithMap(delayedBranch(), options, result, status));
    CHECK(result.text.find("if (p1)") != std::string::npos); // sample before the delay-slot write
    auto mixed = diamond();
    mixed.blocks[0].insns = {ins(0, "cmp", {reg("rcx", 64), reg("rdx", 64)}),
                             ins(4, "inc", {reg("r8", 64, OperandAccess::ReadWrite)}),
                             jump(8, 32, true)};
    mixed.blocks[0].insns[2].mnemonic = "ja";
    mixed.blocks[0].transferIndex = 2;
    mixed.blocks[0].end = 12;
    CHECK(TryDecompileGeneralWithMap(mixed, options, result, status));
    CHECK(result.text.find("if (p2)") !=
          std::string::npos); // mixed carry/zero producers remain explicit
    CHECK(TryDecompileGeneralWithMap(switchLoopExit(), generalOptions(), result, status));
    for (const auto &block : result.normalizedIR->blocks)
        for (auto id : block.entryPhis)
            CHECK(result.normalizedIR->values[id - 1].phiInputs.size() ==
                  block.predecessors.size() + size_t(block.control.root));
    CHECK(!result.complete && result.text.find("goto block_3;") != std::string::npos);
}
static void generalStorage() {
    DecompResult result;
    DecompileOutputStatus status;
    CHECK(TryDecompileGeneralWithMap(generalScalar(), generalOptions(), result, status));
    auto without = result;
    without.generalPresentation.reset();
    const auto graphBytes = EstimateDataFlowGeneralPresentationBytes(*result.generalPresentation);
    CHECK(EstimateDecompileResultBytes(result) >=
          EstimateDecompileResultBytes(without) + graphBytes);
    auto model = std::make_shared<DataFlowGeneralPresentation>(*result.generalPresentation);
    result.generalPresentation = model;
    const auto before = EstimateDecompileResultBytes(result);
    const auto capacity = model->nodes.front().body.capacity();
    model->nodes.front().body.reserve(capacity + 1024);
    const auto growth =
        (model->nodes.front().body.capacity() - capacity) * sizeof(DataFlowDisplayNodeId);
    CHECK(EstimateDecompileResultBytes(result) >= before + growth);
    DecompResult baselineOnly, noGraphBaseline;
    baselineOnly.unannotated = std::make_shared<const DecompResult>(result);
    auto stripped = result;
    stripped.generalPresentation.reset();
    noGraphBaseline.unannotated = std::make_shared<const DecompResult>(stripped);
    CHECK(EstimateDecompileResultBytes(baselineOnly) >=
          EstimateDecompileResultBytes(noGraphBaseline) +
              EstimateDataFlowGeneralPresentationBytes(*model));
    std::puts(
        "General retained storage: outer graph, spare node capacity and baseline graph charged");
}
static void generalRefusals() {
    const auto graph = generalScalar();
    const auto options = generalOptions();
    DecompResult result;
    DecompileOutputStatus status;
    CHECK(TryDecompileGeneralWithMap(graph, options, result, status));
    const auto original = result;
    auto unchanged = [&]() {
        CHECK(result.text == original.text &&
              result.generalPresentation == original.generalPresentation &&
              result.normalizedIR == original.normalizedIR &&
              result.presentationBindings == original.presentationBindings &&
              result.tokenRanges.size() == original.tokenRanges.size() &&
              result.lineVA == original.lineVA &&
              result.lineOriginSets.size() == original.lineOriginSets.size() &&
              std::equal(result.lineOriginSets.begin(), result.lineOriginSets.end(),
                         original.lineOriginSets.begin(), [](const auto &a, const auto &b) {
                             return a.size() == b.size() &&
                                    std::equal(a.begin(), a.end(), b.begin(),
                                               [](const auto &x, const auto &y) {
                                                   return x.va == y.va && x.valid == y.valid &&
                                                          x.granularity == y.granularity;
                                               });
                         }));
    };
    unsigned refused = 0;
    bool completed = false;
    for (long point = 0; point < 32768; ++point) {
        fault = point;
        const bool ready = TryDecompileGeneralWithMap(graph, options, result, status);
        fault = -1;
        if (ready) {
            completed = true;
            break;
        }
        CHECK(status == DecompileOutputStatus::AllocationFailure);
        unchanged();
        ++refused;
    }
    CHECK(completed && refused > 100);
    result = original;
    unsigned cancelled = 0;
    completed = false;
    for (size_t point = 0; point < 32768; ++point) {
        size_t remaining = point;
        DataFlowTypedControl control;
        control.cancelled = [&]() {
            if (!remaining)
                return true;
            --remaining;
            return false;
        };
        const bool ready = TryDecompileGeneralWithMap(graph, options, result, status, control);
        if (ready) {
            completed = true;
            break;
        }
        CHECK(status == DecompileOutputStatus::Cancelled);
        unchanged();
        ++cancelled;
    }
    CHECK(completed && cancelled > 100);
    result = original;
    DataFlowTypedControl limited;
    limited.limits.retainedBytes =
        EstimateDataFlowGeneralPresentationBytes(*result.generalPresentation) - 1;
    CHECK(!TryRenderDataFlowGeneralPresentation(*result.generalPresentation, false, result, status,
                                                limited));
    unchanged();
    const auto found =
        std::find_if(result.values.begin(), result.values.end(), [](const auto &value) {
            return value.aliasEligible && value.anchor.kind == ValueAnchorKind::Definition;
        });
    CHECK(found != result.values.end());
    auto oversized = options;
    FunctionPrototype tooMany;
    tooMany.parameters.resize(65536, "uint64_t value");
    oversized.prototype = std::make_shared<const FunctionPrototype>(std::move(tooMany));
    CHECK(!TryDecompileGeneralWithMap(graph, oversized, result, status) &&
          status == DecompileOutputStatus::ModelLimit);
    unchanged();
    oversized = options;
    oversized.signature.assign(4096, 'x');
    limited = {};
    limited.limits.retainedBytes = 1024;
    CHECK(!TryDecompileGeneralWithMap(graph, oversized, result, status, limited) &&
          status == DecompileOutputStatus::ModelLimit);
    unchanged();
    unsigned aliasRefused = 0;
    if (found != result.values.end()) {
        const std::vector<ValueAnnotation> annotations = {{found->anchor, "total"}};
        completed = false;
        for (long point = 0; point < 16384; ++point) {
            bool ready = false;
            fault = point;
            try {
                ready = ApplyDecompileValueAnnotations(result, annotations);
            } catch (const std::bad_alloc &) {
            } catch (const DecompileOutputRefusal& error) {
                CHECK(error.status == DecompileOutputStatus::AllocationFailure);
            }
            fault = -1;
            if (ready) {
                completed = true;
                break;
            }
            unchanged();
            ++aliasRefused;
        }
        CHECK(completed && aliasRefused > 10);
    }
    std::printf("General transactional refusal: %u allocation sites, %u cancellation observations, "
                "%u alias allocation sites\n",
                refused, cancelled, aliasRefused);
}
static std::string emitPredicates(bool python) {
    std::string code;
    const char *conditions[] = {"je", "jne", "jb", "jbe", "ja", "jae", "jl", "jle", "jg", "jge"};
    const char *names[] = {"cl", "cx", "ecx", "rcx"}, *rightNames[] = {"dl", "dx", "edx", "rdx"};
    const uint16_t widths[] = {8, 16, 32, 64};
    std::vector<std::string> functions;
    for (size_t width = 0; width < 4; ++width)
        for (size_t relation = 0; relation < 10; ++relation) {
            auto graph = diamond();
            graph.blocks[0].insns[0].typedOperands = {reg(names[width], widths[width]),
                                                      reg(rightNames[width], widths[width])};
            graph.blocks[0].insns[1].mnemonic = conditions[relation];
            const auto name = "predicate_" + std::to_string(width) + "_" + std::to_string(relation);
            functions.push_back(name);
            auto options = generalOptions();
            options.nameFor = [name](uint64_t) { return name; };
            FunctionPrototype prototype;
            CHECK(ParseFunctionPrototype("uint64_t candidate(uint64_t left, uint64_t right)",
                                         prototype));
            options.prototype = std::make_shared<const FunctionPrototype>(std::move(prototype));
            DecompResult result;
            DecompileOutputStatus status;
            if (!TryDecompileGeneralWithMap(graph, options, result, status)) {
                CHECK(false);
                return {};
            }
            if (python)
                result = DecompileToPython(result);
            code += result.text;
        }
    auto options = generalOptions();
    options.nameFor = [](uint64_t) { return "switch_exit"; };
    DecompResult loop;
    DecompileOutputStatus status;
    CHECK(TryDecompileGeneralWithMap(switchLoopExit(), options, loop, status));
    if (python)
        loop = DecompileToPython(loop);
    code += loop.text;
    if (python) {
        code += "for switch_selector in (0, 1):\n    for value in range(32):\n        assert "
                "switch_exit(value) == (0 if switch_selector == 0 else value)\n";
        code += "samples = [0, 1, 2, 127, 128, 129, 255, 256, 32767, 32768, 65535, 65536, "
                "0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, 0x7fffffffffffffff, "
                "0x8000000000000000, 0xffffffffffffffff]\n";
        code += "predicate_checks = 0\n";
        for (size_t width = 0; width < 4; ++width) {
            code += "for a in samples:\n    for b in samples:\n        mask = (1 << " +
                    std::to_string(widths[width]) + ") - 1\n        sign = 1 << " +
                    std::to_string(widths[width] - 1) +
                    "\n        x, y = a & mask, b & mask\n        sx = x - (1 << " +
                    std::to_string(widths[width]) +
                    ") if x & sign else x\n        sy = y - (1 << " +
                    std::to_string(widths[width]) + ") if y & sign else y\n";
            const char *oracle[] = {"x == y", "x != y",  "x < y",    "x <= y",  "x > y",
                                    "x >= y", "sx < sy", "sx <= sy", "sx > sy", "sx >= sy"};
            for (size_t relation = 0; relation < 10; ++relation)
                code += "        assert " + functions[width * 10 + relation] + "(a, b) == (22 if " +
                        oracle[relation] + " else 11)\n        predicate_checks += 1\n";
        }
        code += "assert predicate_checks == 14440\nprint('Typed general predicate Python: %d "
                "oracle results' % predicate_checks)\n";
    } else {
        code +=
            "static void predicates(void){uint64_t "
            "samples[]={0,1,2,127,128,129,255,256,32767,32768,65535,65536,0x7fffffffULL,"
            "0x80000000ULL,0xffffffffULL,0x100000000ULL,0x7fffffffffffffffULL,"
            "0x8000000000000000ULL,UINT64_MAX};unsigned "
            "checks=0;\nfor(switch_selector=0;switch_selector<2;++switch_selector)for(uint64_t "
            "value=0;value<32;++value)if(switch_exit(value)!=(switch_selector?value:0))abort();\n";
        for (size_t width = 0; width < 4; ++width) {
            code += "for(unsigned i=0;i<19;++i)for(unsigned j=0;j<19;++j){uint64_t "
                    "a=samples[i],b=samples[j],mask=" +
                    std::to_string(widths[width] == 64 ? UINT64_MAX
                                                       : (uint64_t{1} << widths[width]) - 1) +
                    "ULL,sign=" + std::to_string(uint64_t{1} << (widths[width] - 1)) +
                    "ULL;uint64_t x=a&mask,y=b&mask;int less=((x^y)&sign)?(x&sign)!=0:x<y;\n";
            const char *oracle[] = {"x==y", "x!=y", "x<y",        "x<=y",        "x>y",
                                    "x>=y", "less", "less||x==y", "!less&&x!=y", "!less"};
            for (size_t relation = 0; relation < 10; ++relation)
                code += "if(" + functions[width * 10 + relation] + "(a,b)!=(" + oracle[relation] +
                        "?22:11))abort();++checks;\n";
            code += "}\n";
        }
        code += "if(checks!=14440)abort();printf(\"Typed general predicate C: %u oracle "
                "results\\n\",checks);}\n";
    }
    return code;
}
static bool emitGeneral(const char *path, bool python) {
    const auto graph = generalScalar();
    auto options = generalOptions();
    DecompResult result;
    DecompileOutputStatus status;
    if (!TryDecompileGeneralWithMap(graph, options, result, status)) {
        std::printf("General emitter refusal %u\n", unsigned(status));
        return false;
    }
    const auto found =
        std::find_if(result.values.begin(), result.values.end(), [](const auto &value) {
            return value.aliasEligible && value.anchor.kind == ValueAnchorKind::Definition;
        });
    if (found == result.values.end() ||
        !ApplyDecompileValueAnnotations(result, {{found->anchor, "total"}}))
        return false;
    if (python)
        result = DecompileToPython(result);
    std::string code =
        python ? "switch_selector = 0\ndef switch_key(i): return switch_selector\ndef "
                 "input_value(i): return 0\ndef entry_block(i): return i\ndef unknown_control(i): "
                 "raise AssertionError(i)\n"
               : "#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\nstatic uint64_t "
                 "switch_selector;\nstatic uint64_t switch_key(uint64_t i){(void)i;return "
                 "switch_selector;}\nstatic uint64_t input_value(uint64_t i){(void)i;return "
                 "0;}\nstatic uint64_t entry_block(uint64_t i){return i;}\nstatic uint64_t "
                 "unknown_control(uint64_t i){(void)i;abort();}\n";
    code += result.text;
    auto forwardOptions = options;
    forwardOptions.nameFor = [](uint64_t) { return "forwarded"; };
    DecompResult forwarded;
    CHECK(TryDecompileGeneralWithMap(graph, forwardOptions, forwarded, status));
    if (python)
        forwarded = DecompileToPython(forwarded);
    code += forwarded.text;
    code += emitPredicates(python);
    code +=
        python ? "for i in list(range(65536)) + [0xffffffffffffffff, 0xfffffffffffffffa, "
                 "0x8000000000000000]:\n    assert decompiled(i) == ((i + 7) & 0xffffffffffffffff) "
                 "and forwarded(i) == ((i + 7) & 0xffffffffffffffff)\nprint('Typed general "
                 "metadata Python: 65539 oracle results')\n"
               : "int main(void){predicates();for(uint64_t "
                 "i=0;i<65536;i++)if(decompiled(i)!=i+7||forwarded(i)!=i+7)abort();uint64_t "
                 "extra[]={UINT64_MAX,UINT64_MAX-5,1ULL<<63};for(unsigned "
                 "i=0;i<3;i++)if(decompiled(extra[i])!=extra[i]+7||forwarded(extra[i])!=extra[i]+7)"
                 "abort();puts(\"Typed general metadata C: 65539 oracle results\");return 0;}\n";
    std::ofstream stream(path, std::ios::binary);
    stream << code;
    return bool(stream);
}
int main(int argc, char **argv) {
    if (argc == 3)
        return emitGeneral(argv[2], std::string(argv[1]).find("python") != std::string::npos) &&
                       !failures
                   ? 0
                   : 1;
    try {
        generalBindings();
        generalDefaultReadiness();
        generalCapturedReferences();
        generalReadability();
        generalRefusals();
        generalStorage();
    } catch (...) {
        fault = -1;
        std::puts("Unexpected general exception");
        ++failures;
    }
    std::printf("dataflow_general_test: %d failures\n", failures);
    return failures ? 1 : 0;
}
