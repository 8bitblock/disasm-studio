// Real native C++ input for the Python pseudocode comparison.
// Exports retain stable function names; the decompiler reads the compiled PE.
#include <cstdio>
#include <cstring>
#include <string>

#define DEMO_FUNCTION extern "C" __declspec(dllexport) __declspec(noinline)

DEMO_FUNCTION const char* message_literal() {
    const char* stringsss = "this is some text";
    return stringsss;
}

DEMO_FUNCTION int square(int value) {
    return value * value;
}

DEMO_FUNCTION int sum_squares(int count) {
    int total = 0;
    for (int i = 1; i <= count; ++i) {
        total += square(i);
    }
    return total;
}

DEMO_FUNCTION int count_spaces(const char* text) {
    int spaces = 0;
    for (int i = 0; text[i] != '\0'; ++i) {
        if (text[i] == ' ') {
            ++spaces;
        }
    }
    return spaces;
}

DEMO_FUNCTION int build_greeting(const char* name, char* output, int capacity) {
    std::string stringsss = "this is some text";
    stringsss += " for ";
    stringsss += name;
    return std::snprintf(output, capacity, "%s", stringsss.c_str());
}

int main() {
    char greeting[128]{};
    const int written = build_greeting("Oliver", greeting, sizeof(greeting));
    const int total = sum_squares(5);
    const int spaces = count_spaces(message_literal());
    std::printf("message: %s\ngreeting: %s\nsum_squares(5): %d\nspaces: %d\n",
                message_literal(), greeting, total, spaces);
    const bool passed = std::strcmp(greeting, "this is some text for Oliver") == 0
        && written == 28 && total == 55 && spaces == 3
        && sum_squares(0) == 0 && count_spaces("") == 0;
    std::puts(passed ? "self-check: PASS" : "self-check: FAIL");
    return passed ? 0 : 1;
}
