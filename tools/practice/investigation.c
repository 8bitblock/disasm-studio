// DisasmStudio practice target. No files, networking, persistence or prompts.
// The program prints one message and exits. Both builds use this exact source.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

volatile int practice_input = 4;

__declspec(noinline) int sum_to(int count) {
    int total = 0;
    for (int i = 1; i <= count; ++i) total += i;
    return total;
}

__declspec(noinline) const char* message_for(int value) {
    if (value >= 10) return "Practice: the total reached ten.\r\n";
    return "Practice: the total is below ten.\r\n";
}

__declspec(noinline) void print_message(const char* message) {
    DWORD written = 0;
    DWORD length = 0;
    while (message[length]) ++length;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), message, length, &written, 0);
}

void WINAPI practice_entry(void) {
    int total = sum_to(practice_input);
    const char* message = message_for(total);
    print_message(message);
    ExitProcess(0);
}
