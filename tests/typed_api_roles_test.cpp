#include "Core/DataFlowTyped.h"
#include "Core/DecompileImportContracts.h"
#include <algorithm>
#include <cstdio>
#include <stdexcept>

using namespace ds;
static unsigned failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %d: %s\n", __LINE__, #x); ++failures; } } while (0)
constexpr uint64_t importSlot = 0x8000;
constexpr uint64_t wideValue = 0xfedcba9800000004ull;
static TypedOperand reg(const char* name, uint16_t bits, OperandAccess access = OperandAccess::Read) {
    TypedOperand operand; operand.kind = OperandKind::Register; operand.registerName = name;
    operand.widthBits = bits; operand.access = access; return operand;
}
static TypedOperand imm(uint64_t value, uint16_t bits = 64) {
    TypedOperand operand; operand.kind = OperandKind::Immediate; operand.immediate = value;
    operand.widthBits = bits; operand.access = OperandAccess::Read; return operand;
}
static TypedOperand mem(const char* base, int64_t offset, uint16_t bits, OperandAccess access) {
    TypedOperand operand; operand.kind = OperandKind::Memory; operand.baseRegister = base;
    operand.displacement = offset; operand.displacementValid = true;
    operand.widthBits = bits; operand.access = access; return operand;
}
static Instruction ins(const char* name, std::vector<TypedOperand> operands = {}) {
    Instruction instruction; instruction.mnemonic = name; instruction.length = 4;
    instruction.typedOperands = std::move(operands);
    if (instruction.mnemonic == "ret") { instruction.isRet = true; instruction.flow.kind = FlowKind::Return; }
    return instruction;
}
static Instruction importedCall() {
    auto instruction = ins("call", {mem("", importSlot, 64, OperandAccess::Read)});
    instruction.isCall = true; instruction.flow.kind = FlowKind::IndirectCall; return instruction;
}
static Instruction unclassifiedCall() {
    auto instruction = ins("call", {imm(0x9000)});
    instruction.isCall = true; instruction.flow = {FlowKind::DirectCall, true, 0x9000}; return instruction;
}
static ControlFlowGraph graph(std::vector<Instruction> instructions) {
    ControlFlowGraph graph; graph.complete = true; graph.funcStart = 0x1000; graph.roots = {0};
    BasicBlock block; block.start = graph.funcStart; block.isReturn = true;
    block.transferIndex = instructions.size() - 1;
    for (size_t index = 0; index < instructions.size(); ++index)
        instructions[index].address = graph.funcStart + index * 4;
    block.end = graph.funcStart + instructions.size() * 4;
    block.insns = std::move(instructions); graph.blocks.push_back(std::move(block)); return graph;
}
static std::string provider(uint64_t address) {
    return address == importSlot ? "advapi32.RegSetValueExW" : "";
}
static DecompileCallResolver resolver(DecompileCallContract contract =
    *Win64DecompileImportContract("ADVAPI32.dll", "RegSetValueExW")) {
    return [contract = std::move(contract)](const Instruction& instruction)
        -> std::optional<DecompileCallContract> {
        if (instruction.mnemonic != "call" || instruction.typedOperands.size() != 1) return {};
        const auto& operand = instruction.typedOperands[0];
        if (operand.kind != OperandKind::Memory || !operand.baseRegister.empty() ||
            !operand.displacementValid || operand.displacement != importSlot) return {};
        return contract;
    };
}
static DataFlowTypedResult capture(const ControlFlowGraph& graph,
    const DecompileCallResolver& contract = resolver()) {
    DataFlowTypedResult result; DecompileOutputStatus status;
    const bool success = TryAnalyzeDataFlowTyped(graph, {Arch::X64, DecompileABI::Win64},
        result, status, {}, {}, provider, true, nullptr, {}, contract, true);
    CHECK(success);
    if (!success || !result.model)
        throw std::runtime_error("typed producer refused status " + std::to_string(static_cast<unsigned>(status)));
    return result;
}
static std::vector<Instruction> body(bool earlierStackOwned = false) {
    constexpr auto W = OperandAccess::Write, RW = OperandAccess::ReadWrite;
    std::vector<Instruction> result{
        ins("sub", {reg("rsp",64,RW),imm(0x38)}),
        ins("mov", {reg("rcx",64,W),imm(0x1234)}),
        // Only a byte of the earlier RDX argument is known; never synthesize a pointer.
        ins("mov", {reg("dl",8,W),imm(3,8)}),
        ins("mov", {reg("r8d",32,W),imm(0,32)}),
        ins("mov", {reg("r9d",32,W),imm(4,32)})};
    if (earlierStackOwned)
        result.push_back(ins("mov", {mem("rsp",0x20,64,W),imm(0x7777)}));
    result.push_back(ins("mov", {mem("rsp",0x28,64,W),imm(wideValue)}));
    result.push_back(importedCall());
    result.push_back(ins("mov", {reg("rbx",64,W),reg("rax",64)}));
    result.push_back(ins("ret"));
    return result;
}
static size_t callIndex(const DataFlowTypedModel& model, size_t ordinal = 0) {
    for (size_t index = 0; index < model.operations.size(); ++index)
        if (model.operations[index].call && ordinal-- == 0) return index;
    throw std::runtime_error("missing call");
}
static void mappedRoleLines(const DecompResult& output, const DataFlowTypedModel& model, size_t operation) {
    CHECK(output.lineVA.size() == output.lineOrigins.size());
    const auto& call = *model.operations[operation].call;
    size_t foundRoles = 0, line = 0, begin = 0;
    while (begin < output.text.size()) {
        const auto end = output.text.find('\n', begin);
        const auto text = output.text.substr(begin, end - begin);
        for (const auto id : call.arguments) {
            const auto name = DataFlowSnapshotName(model.snapshots[id - 1], id);
            if (text.find(name + " = ") == std::string::npos) continue;
            ++foundRoles;
            CHECK(line < output.lineOrigins.size());
            if (line < output.lineOrigins.size())
                CHECK(output.lineOrigins[line].valid &&
                    output.lineOrigins[line].va == model.operations[operation].origin.va);
        }
        if (end == std::string::npos) break;
        begin = end + 1; ++line;
    }
    CHECK(foundRoles == 6);
}
static void exactRolesAndWidths() {
    const auto source = graph(body());
    const auto result = capture(source);
    const auto& model = *result.model; const auto operation = callIndex(model);
    const auto& call = *model.operations[operation].call;
    CHECK(call.kind == DataFlowCallTargetKind::ImportSlot && call.target == importSlot);
    CHECK(call.callableRole == "RegSetValueExW" && call.resultRole == "status");
    CHECK(call.arguments.size() == 6 && call.argumentWidths == std::vector<uint16_t>({64,64,32,32,64,32}));
    CHECK(call.resultRoleBits == 32 && call.returnBits == 64);
    CHECK(model.ir->values[call.result - 1].kind == DecompileIRValueKind::Undefined);
    CHECK(model.ir->values[call.result - 1].location.widthBits == 64);
    CHECK(model.snapshots[call.arguments[1] - 1].reg.storage == "rdx");
    CHECK(model.snapshots[call.arguments[4] - 1].kind == DataFlowSnapshotUse::Kind::Unknown);
    const auto& later = model.snapshots[call.arguments[5] - 1];
    CHECK(later.kind == DataFlowSnapshotUse::Kind::Stack && later.widthBits == 64);
    CHECK(later.stores.size() == 1 && later.stores[0].instruction == operation - 1);
    const char* roles[] = {"registry_key","setting_name","reserved","value_type","value_data_address","value_size"};
    for (size_t index = 0; index < call.arguments.size(); ++index) {
        const auto id = call.arguments[index];
        CHECK(model.snapshots[id - 1].role == roles[index]);
        CHECK(DataFlowSnapshotName(model.snapshots[id - 1], id) == "s" + std::to_string(id) + "_" + roles[index]);
    }
    DataFlowEvaluatedCall evaluated;
    CHECK(EvaluateDataFlowCall(model,operation,
        [](DataFlowSnapshotId) -> std::optional<uint64_t> { return wideValue; }, {}, evaluated) ==
        DataFlowEvaluationStatus::Ready);
    CHECK(evaluated.arguments == std::vector<uint64_t>({wideValue,wideValue,4,4,wideValue,4}));
    // A documented 32-bit result never makes the upper half of physical RAX zero.
    uint64_t observed = 17;
    CHECK(!EvaluateDataFlowTyped(model,operation + 1,{},observed) && observed == 17);
    CHECK(EvaluateDataFlowTyped(model,operation + 1,
        [&](DecompileIRValueId id) -> std::optional<uint64_t> { return id == call.result ?
            std::optional<uint64_t>(wideValue) : std::nullopt; },observed) && observed == wideValue);
    for (const bool python : {false,true}) {
        DecompResult output; DecompileOutputStatus status;
        CHECK(TryRenderDataFlowTyped(model,python,output,status));
        CHECK(output.text.find("Upper bits remain unknown") != std::string::npos);
        CHECK(output.text.find("call_import_" + std::to_string(operation) + "(") != std::string::npos);
        CHECK(output.text.find("RegSetValueExW(") == std::string::npos);
        CHECK(output.text.find(DataFlowSnapshotName(later,call.arguments[5]) + ") & 4294967295") != std::string::npos);
        mappedRoleLines(output,model,operation);
    }
    for (const auto level : {DecompileRepresentationLevel::Mid,DecompileRepresentationLevel::High}) {
        DecompileOptions options; options.target = {Arch::X64,DecompileABI::Win64};
        options.representation = level; options.callContractFor = resolver();
        options.dataRefFor = provider; options.splitValueLifetimes = true;
        const auto output = DecompileWithMap(source,options);
        if (!output.generalPresentation)
            std::printf("Missing general presentation (%u): %s\n%s\n",
                static_cast<unsigned>(level),output.presentationFallbackReason.c_str(),output.text.c_str());
        CHECK(output.text.find("Documented API roles for RegSetValueExW") != std::string::npos);
        CHECK(output.text.find("s6_value_size") != std::string::npos);
        CHECK(output.text.find("Upper bits remain unknown") != std::string::npos);
        mappedRoleLines(output,model,operation);
        mappedRoleLines(DecompileToPython(output),model,operation);
    }
    auto overwrite = body(true);
    overwrite.insert(overwrite.end() - 3,ins("mov",{mem("rsp",0x28,32,OperandAccess::Write),imm(9,32)}));
    const auto overwritten = capture(graph(std::move(overwrite)));
    const auto nextCall = callIndex(*overwritten.model);
    const auto& next = *overwritten.model->operations[nextCall].call;
    const auto& latest = overwritten.model->snapshots[next.arguments[5] - 1];
    CHECK(latest.widthBits == 32 && latest.stores.size() == 1 && latest.stores[0].instruction == nextCall - 1);
}
static void noArgumentInheritance() {
    auto instructions = body(true);
    instructions.insert(instructions.end() - 1,unclassifiedCall());
    instructions.insert(instructions.end() - 1,importedCall());
    const auto result = capture(graph(std::move(instructions)));
    const auto& model = *result.model;
    const auto first = callIndex(model), middle = callIndex(model,1), final = callIndex(model,2);
    const auto& plain = *model.operations[middle].call;
    CHECK(plain.arguments.empty() && plain.argumentWidths.empty() && plain.callableRole.empty());
    const auto& before = *model.operations[first].call;
    const auto& after = *model.operations[final].call;
    CHECK(after.arguments.size() == 6);
    for (const auto id : after.arguments) {
        CHECK(std::find(before.arguments.begin(),before.arguments.end(),id) == before.arguments.end());
        CHECK(model.snapshots[id - 1].operation == final);
    }
    CHECK(model.snapshots[after.arguments[4] - 1].kind == DataFlowSnapshotUse::Kind::Unknown);
    CHECK(model.snapshots[after.arguments[5] - 1].kind == DataFlowSnapshotUse::Kind::Unknown);
}
static void rejectInvalidRoles() {
    const auto source = graph(body(true));
    for (int mutation = 0; mutation != 5; ++mutation) {
        auto contract = *Win64DecompileImportContract("advapi32.dll","RegSetValueExW");
        if (mutation == 0) contract.callableName = "wrong();";
        if (mutation == 1) contract.parameters[2].name = "bad role";
        if (mutation == 2) contract.parameters[5].widthBits = 24;
        if (mutation == 3) contract.resultWidthBits = 8;
        if (mutation == 4) contract.resultName = "bad\nrole";
        const auto captured = capture(source,resolver(contract));
        const auto& call = *captured.model->operations[callIndex(*captured.model)].call;
        CHECK(call.callableRole.empty() && call.resultRole.empty() && call.argumentWidths.empty());
        for (const auto id : call.arguments) CHECK(captured.model->snapshots[id - 1].role.empty());
    }
    const auto good = capture(source);
    for (int mutation = 0; mutation != 4; ++mutation) {
        auto invalid = *good.model; auto& call = *invalid.operations[callIndex(invalid)].call;
        if (mutation == 0) invalid.snapshots[call.arguments[0] - 1].role = "injected();";
        if (mutation == 1) call.argumentWidths.pop_back();
        if (mutation == 2) call.resultRoleBits = 16;
        if (mutation == 3) call.callableRole.clear();
        DecompResult output; output.text = "unchanged";
        DecompileOutputStatus status;
        CHECK(!TryRenderDataFlowTyped(invalid,false,output,status));
        CHECK(status == DecompileOutputStatus::InvalidBinding && output.text == "unchanged");
        DataFlowEvaluatedCall evaluated; evaluated.target = 0xfeed;
        CHECK(EvaluateDataFlowCall(invalid,callIndex(invalid),{}, {}, evaluated) == DataFlowEvaluationStatus::Refused);
        CHECK(evaluated.target == 0xfeed);
    }
}
int main() {
    try { exactRolesAndWidths(); noArgumentInheritance(); rejectInvalidRoles(); }
    catch (const std::exception& error) { std::printf("FAIL: %s\n",error.what()); ++failures; }
    std::printf("typed_api_roles_test: %s (%u failures)\n",failures ? "FAILED" : "passed",failures);
    return failures ? 1 : 0;
}
