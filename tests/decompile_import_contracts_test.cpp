#include "Core/DecompileImportContracts.h"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
using namespace ds;
static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %d: %s\n", __LINE__, #x); ++failures; } } while (0)
template<typename T> static void put(std::vector<uint8_t>& b, size_t at, T value) { std::memcpy(b.data() + at, &value, sizeof(value)); }
static std::vector<uint8_t> fixture(const std::string& dll, const std::string& name, bool conflictingSlot = false) {
    std::vector<uint8_t> b(0x1200, 0);
    const auto text = [&](size_t at, const std::string& v) { std::memcpy(b.data() + at, v.c_str(), v.size() + 1); };
    b[0] = 'M'; b[1] = 'Z'; put<uint32_t>(b, 0x3c, 0x80); put<uint32_t>(b, 0x80, 0x4550);
    constexpr size_t coff = 0x84, opt = 0x98, sec = 0x188;
    put<uint16_t>(b, coff, 0x8664); put<uint16_t>(b, coff + 2, 1); put<uint16_t>(b, coff + 16, 0xF0); put<uint16_t>(b, coff + 18, 0x22);
    put<uint16_t>(b, opt, 0x20b); put<uint32_t>(b, opt + 16, 0x1000); put<uint64_t>(b, opt + 24, 0x400000);
    put<uint32_t>(b, opt + 32, 0x1000); put<uint32_t>(b, opt + 36, 0x200); put<uint32_t>(b, opt + 56, 0x2000); put<uint32_t>(b, opt + 60, 0x200);
    put<uint32_t>(b, opt + 108, 16); put<uint32_t>(b, opt + 120, 0x1800); put<uint32_t>(b, opt + 124, conflictingSlot ? 60 : 40);
    text(sec, ".text"); put<uint32_t>(b, sec + 8, 0x1000); put<uint32_t>(b, sec + 12, 0x1000); put<uint32_t>(b, sec + 16, 0x1000); put<uint32_t>(b, sec + 20, 0x200); put<uint32_t>(b, sec + 36, 0x60000020);
    put<uint32_t>(b, 0xa00, 0x1840); put<uint32_t>(b, 0xa0c, 0x1870); put<uint32_t>(b, 0xa10, 0x1850);
    put<uint64_t>(b, 0xa40, 0x18a0); put<uint64_t>(b, 0xa50, 0x18a0); text(0xa70, dll); text(0xaa2, name);
    if (conflictingSlot) {
        put<uint32_t>(b, 0xa14, 0x1840); put<uint32_t>(b, 0xa20, 0x18e0); put<uint32_t>(b, 0xa24, 0x1850);
        text(0xae0, "unrelated.dll");
    }
    return b;
}
static Instruction call(uint64_t slot = 0x401850) {
    Instruction in; in.address = 0; in.length = 6; in.mnemonic = "call"; in.flow.kind = FlowKind::IndirectCall;
    TypedOperand o; o.kind = OperandKind::Memory; o.widthBits = 64; o.access = OperandAccess::Read;
    o.displacement = static_cast<int64_t>(slot); o.displacementValid = true; in.typedOperands.push_back(o); return in;
}
int main() {
    const auto file = std::filesystem::temp_directory_path() / ("ds_call_roles_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".exe");
    BinaryFile bin;
    const auto load = [&](const std::string& dll, const std::string& name, bool conflict = false) {
        const auto b = fixture(dll, name, conflict);
        { std::ofstream out(file, std::ios::binary); out.write(reinterpret_cast<const char*>(b.data()), b.size()); }
        CHECK(bin.load(file.string()));
    };
    load("ADVAPI32.dll", "RegSetValueExW");
    auto resolver = MakeDecompileCallResolver(bin, Arch::X64); CHECK(bool(resolver));
    auto in = call(); auto value = resolver(in); CHECK(value.has_value());
    if (value) {
        CHECK(value->callableName == "RegSetValueExW" && value->resultName == "status" && value->resultWidthBits == 32);
        CHECK(value->parameters.size() == 6);
        CHECK(value->parameters[1].name == "setting_name" && value->parameters[1].widthBits == 64);
        CHECK(value->parameters[4].name == "value_data_address" && value->parameters[4].widthBits == 64);
        CHECK(value->parameters[5].name == "value_size" && value->parameters[5].widthBits == 32);
        const auto& pointed = value->parameters[4].pointee;
        CHECK(pointed && pointed->name == "value_to_write" && pointed->widthBits == 32);
        CHECK(pointed && pointed->access == DecompilePointeeAccess::Input && pointed->conditions.size() == 2);
        if (pointed && pointed->conditions.size() == 2) {
            CHECK(pointed->conditions[0].parameterIndex == 3 && pointed->conditions[0].equalsValue == 4);
            CHECK(pointed->conditions[1].parameterIndex == 5 && pointed->conditions[1].equalsValue == 4);
        }
        CHECK(!value->parameters[0].pointee && !value->parameters[1].pointee);
    }
    CHECK(!resolver(call(0x401858)));
    in.typedOperands[0].baseRegister = "rip"; in.typedOperands[0].displacement -= in.length;
    CHECK(resolver(in).has_value()); // source VA zero is valid
    in.typedOperands[0].baseRegister = "rax"; CHECK(!resolver(in));
    in = call(); in.typedOperands[0].segmentRegister = "gs"; CHECK(!resolver(in));
    in = call(); in.typedOperands[0].widthBits = 32; CHECK(!resolver(in));
    in = call(); in.flow.kind = FlowKind::DirectCall; in.typedOperands[0].kind = OperandKind::Immediate; CHECK(!resolver(in));
    in = call(); in.flow.kind = FlowKind::UnconditionalBranch; in.mnemonic = "jmp"; CHECK(!resolver(in));
    CHECK(!MakeDecompileCallResolver(bin, Arch::X86));
    load("unrelated.dll", "RegSetValueExW"); CHECK(!MakeDecompileCallResolver(bin, Arch::X64));
    load("ADVAPI32.dll", "RegSetValueExW_extra"); CHECK(!MakeDecompileCallResolver(bin, Arch::X64));
    load("ADVAPI32.dll", "RegSetValueExW", true); CHECK(bin.imports().size() == 2); CHECK(!MakeDecompileCallResolver(bin, Arch::X64));
    load("advapi32.DLL", "RegQueryValueExA"); resolver = MakeDecompileCallResolver(bin, Arch::X64); CHECK(bool(resolver));
    value = resolver(call()); CHECK(value && value->parameters[5].name == "value_size_address" && value->parameters[5].widthBits == 64);
    CHECK(value && value->parameters[3].pointee && value->parameters[3].pointee->name == "value_type" &&
        value->parameters[3].pointee->access == DecompilePointeeAccess::Output);
    CHECK(value && value->parameters[5].pointee && value->parameters[5].pointee->widthBits == 32 &&
        value->parameters[5].pointee->access == DecompilePointeeAccess::InputOutput);
    CHECK(value && !value->parameters[4].pointee); // variable-format data remains unknown
    for (const auto* name : {"ReadFile", "WriteFile"}) {
        load("KERNEL32.dll", name); resolver = MakeDecompileCallResolver(bin, Arch::X64); CHECK(bool(resolver));
        value = resolver(call()); CHECK(value && value->parameters.size() == 5 && value->parameters[0].name == "file_handle");
        CHECK(value && value->parameters[2].widthBits == 32 && value->parameters[4].widthBits == 64);
        CHECK(value && value->resultName == (std::string(name) == "ReadFile" ? "read_result" : "write_result"));
        CHECK(value && value->parameters[3].pointee && value->parameters[3].pointee->widthBits == 32 &&
            value->parameters[3].pointee->access == DecompilePointeeAccess::Output && value->parameters[3].pointee->conditions.empty());
        CHECK(value && value->parameters[3].pointee && value->parameters[3].pointee->name ==
            (std::string(name) == "ReadFile" ? "bytes_read" : "bytes_written"));
        CHECK(value && !value->parameters[1].pointee); // no fixed width inferred for the data buffer
    }
    std::error_code ec; std::filesystem::remove(file, ec);
    std::printf("decompile_import_contracts_test: %s (%d failures)\n", failures ? "FAILED" : "passed", failures);
    return failures ? 1 : 0;
}
