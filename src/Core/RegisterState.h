#pragma once
#include <cstdint>
#include <array>

namespace ds {
struct Registers {
    uint64_t rip = 0, rsp = 0, rbp = 0, rflags = 0;
    uint64_t rax = 0, rbx = 0, rcx = 0, rdx = 0, rsi = 0, rdi = 0;
    uint64_t r8 = 0, r9 = 0, r10 = 0, r11 = 0, r12 = 0, r13 = 0, r14 = 0, r15 = 0;
    friend bool operator==(const Registers&, const Registers&) = default;
};
enum class DebugRegister : uint8_t { Rip, Rsp, Rbp, Rflags, Rax, Rbx, Rcx, Rdx, Rsi, Rdi,
    R8, R9, R10, R11, R12, R13, R14, R15, Count };
struct RegisterDescriptor { const char* disp; const char* low; uint64_t Registers::* f; };
inline constexpr std::array<RegisterDescriptor,18> kDebugRegisters{{
    {"RIP","rip",&Registers::rip},{"RSP","rsp",&Registers::rsp},{"RBP","rbp",&Registers::rbp},{"RFL","rflags",&Registers::rflags},
    {"RAX","rax",&Registers::rax},{"RBX","rbx",&Registers::rbx},{"RCX","rcx",&Registers::rcx},{"RDX","rdx",&Registers::rdx},
    {"RSI","rsi",&Registers::rsi},{"RDI","rdi",&Registers::rdi},{"R8 ","r8",&Registers::r8},{"R9 ","r9",&Registers::r9},
    {"R10","r10",&Registers::r10},{"R11","r11",&Registers::r11},{"R12","r12",&Registers::r12},{"R13","r13",&Registers::r13},
    {"R14","r14",&Registers::r14},{"R15","r15",&Registers::r15}}};
} // namespace ds
