#include "Core/FunctionPrototype.h"

#include <cstdio>
#include <string>

using namespace ds;

static int failures = 0;
#define CHECK(condition, message) do { \
    if (!(condition)) { std::fprintf(stderr, "FAIL: %s\n", message); ++failures; } \
} while (0)

int main() {
    FunctionPrototype prototype;

    CHECK(ParseFunctionPrototype("void analyst_root(void)", prototype),
          "persisted full prototype parses");
    CHECK(prototype.returnType == "void" && prototype.callingConvention.empty() &&
          prototype.declaratorName == "analyst_root" && prototype.parameters.empty() &&
          prototype.explicitVoidParameters,
          "full prototype fields are structural");
    CHECK(FormatFunctionPrototype(prototype) == "void analyst_root(void)",
          "full prototype round-trips");
    CHECK(FormatFunctionPrototype(prototype, "") == "void (void)",
          "name-free rendering cannot duplicate the persisted name");
    CHECK(FormatFunctionPrototype(prototype, "renamed_root") == "void renamed_root(void)",
          "an authoritative rename replaces the persisted declarator name");

    CHECK(ParseFunctionPrototype("  __int64   ( a1,  const char *name ) ; ", prototype),
          "legacy inferred name-free signature parses");
    CHECK(prototype.returnType == "__int64" && prototype.declaratorName.empty() &&
          prototype.parameters.size() == 2 && prototype.parameters[0] == "a1" &&
          prototype.parameters[1] == "const char *name" && !prototype.explicitVoidParameters,
          "legacy signature fields remain intact");
    CHECK(FormatFunctionPrototype(prototype, "sub_1000") ==
              "__int64 sub_1000(a1, const char *name)",
          "legacy signature receives exactly one name");

    CHECK(ParseFunctionPrototype(
              "const char * __stdcall parse_packet(const uint8_t *data, size_t size)",
              prototype),
          "calling convention prototype parses");
    CHECK(prototype.returnType == "const char *" &&
          prototype.callingConvention == "__stdcall" &&
          prototype.declaratorName == "parse_packet" && prototype.parameters.size() == 2,
          "calling convention is not folded into the return type or name");
    CHECK(FormatFunctionPrototype(prototype) ==
              "const char * __stdcall parse_packet(const uint8_t *data, size_t size)",
          "calling convention has a stable canonical position");

    CHECK(ParseFunctionPrototype(
              "bool register_cb(void (*callback)(int, const char *), "
              "std::pair<int, int> value)", prototype),
          "nested function-pointer and template parameter commas parse");
    CHECK(prototype.parameters.size() == 2 &&
          prototype.parameters[0] == "void (*callback)(int, const char *)" &&
          prototype.parameters[1] == "std::pair<int, int> value",
          "only top-level commas split parameters");

    CHECK(ParseFunctionPrototype("int Widget::method(int value) const noexcept(false)", prototype),
          "qualified name and trailing qualifiers parse");
    CHECK(prototype.returnType == "int" && prototype.declaratorName == "Widget::method" &&
          prototype.trailingQualifiers == "const noexcept(false)",
          "qualified name and suffix stay distinct");
    CHECK(FormatFunctionPrototype(prototype, "Widget::renamed") ==
              "int Widget::renamed(int value) const noexcept(false)",
          "qualified declaration formats with replacement name");

    CHECK(ParseFunctionPrototype("const Widget (void)", prototype) &&
          prototype.returnType == "const Widget" && prototype.declaratorName.empty(),
          "qualified user return type is not mistaken for a function name");
    CHECK(ParseFunctionPrototype("struct Widget make_widget(void)", prototype) &&
          prototype.returnType == "struct Widget" &&
          prototype.declaratorName == "make_widget",
          "tagged return type and function name separate correctly");

    CHECK(!ParseFunctionPrototype("void broken(int,", prototype),
          "unbalanced prototype fails closed");
    CHECK(prototype.returnType.empty() && prototype.parameters.empty(),
          "failed parse clears partial output");
    CHECK(!ParseFunctionPrototype("void __cdecl __stdcall conflict(void)", prototype),
          "conflicting calling conventions fail closed");
    CHECK(!ParseFunctionPrototype("int (__stdcall *callback)(int)", prototype),
          "indirect top-level declarator is not silently rewritten as an ordinary function");

    if (!failures) std::printf("function_prototype_test: all checks passed\n");
    return failures ? 1 : 0;
}
