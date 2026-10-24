#include <windows.h>
#include <cstdint>
#pragma section(".action", read, execute)
extern "C" {
__declspec(dllexport) __declspec(allocate(".action")) extern const uint8_t DsActionIncrement[] = {
    0x8b,0x4c,0x24,0x04, 0xff,0x01, 0x8b,0x01, 0xc3
};
__declspec(dllexport) volatile LONG DsActionCount = 0;
}
int main() {
    const auto increment = reinterpret_cast<LONG(__cdecl*)(volatile LONG*)>(const_cast<uint8_t*>(DsActionIncrement));
    const uint64_t until = GetTickCount64()+10000;
    while(GetTickCount64()<until) { increment(&DsActionCount); Sleep(2); }
}
