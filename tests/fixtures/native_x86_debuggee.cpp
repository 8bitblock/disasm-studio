#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Purpose-built, bounded target for WOW64 register, memory and stepping tests.
// The harness owns this process; no operating-system utility is modified.
int main() {
    Sleep(90000);
    return 0;
}
