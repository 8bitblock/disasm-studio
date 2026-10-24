#include <windows.h>
extern "C" __declspec(dllexport) __declspec(noinline) int OwnerTarget(int value) { return value + 17; }
BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID) { return TRUE; }
