"""Parse and execute the Python actually produced by decompiler_python_test.

Build the focused C++ test first, then pass its executable:
    py tests/decompiler_python_source_execution_test.py <decompiler_python_test.exe>

The C++ fixture checks exact text and source maps. This independently checks
Python syntax, recovered string values, constructor calls, and evaluation order.
Only the fixed in-tree fixture is executed; this is not a target-binary runner.
"""

import argparse
import ast
from pathlib import Path
import subprocess
from types import SimpleNamespace


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    args = parser.parse_args()
    emitted = subprocess.run(
        [str(args.executable.resolve()), "--emit-source-fixture"],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    ).stdout
    tree = ast.parse(emitted, filename="<decompiler source fixture>")
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    check(set(functions) == {
        "source_text", "declaration_guards", "source_headers", "source_initializers"
    }, "The executable must emit all actual transformed fixtures.")
    source = functions["source_text"]
    check([arg.arg for arg in source.args.args] ==
          ["name", "count", "consume", "helper", "make_values"],
          "C++ parameter qualifiers must leave the original argument names.")
    assignments = {
        node.targets[0].id: node.value
        for node in source.body
        if isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
    }
    check(isinstance(assignments.get("stringsss"), ast.Constant) and
          assignments["stringsss"].value == "this is some text",
          "The user's std::string example must be an ordinary Python string assignment.")
    check(not any(isinstance(node, ast.AnnAssign) for node in ast.walk(source)),
          "C++ local types must not survive as Python type annotations.")
    check("scratch" not in assignments and "unused" not in assignments,
          "Unknown scalar values must not be invented.")
    check(isinstance(assignments.get("constructed"), ast.Call),
          "Unknown object construction must remain a call.")
    check(isinstance(assignments.get("repeated"), ast.Call),
          "A count/character string constructor must retain its arguments.")

    events = []

    def widget(value):
        events.append(("Widget", value))
        return ("widget", value)

    def native_string(*values):
        events.append(("std.string", *values))
        if len(values) == 1:
            return str(values[0]).split("\0", 1)[0]
        check(len(values) == 2, "Unexpected native string constructor shape.")
        return values[1] * values[0]

    def list_init(type_name, values):
        events.append(("list_init", type_name, tuple(values)))
        if type_name == "std::string":
            return "".join(values)
        if type_name == "Widget":
            return ("widget_list", *values)
        check(type_name == "std::vector<int>", "Unexpected list-initialized type.")
        return list(values)

    namespace = {
        "Widget": widget, "std": SimpleNamespace(string=native_string),
        "list_init": list_init,
    }
    exec(compile(tree, "<decompiler source fixture>", "exec"), namespace)

    for name, count in [("Ada", 0), ("x,y; // data", 3), ("", -2)]:
        events.clear()

        def make_values(left, right):
            events.append(("make_values", left, right))
            return [(left, right)]

        def helper(value, number):
            events.append(("helper", value, number))
            return f"{value}:{number}"

        result = namespace["source_text"](
            name, count, lambda *values: values, helper, make_values
        )
        check(result == (
            "this is some text", "direct text", "brace text", "this is some text",
            "basic text", [(1, 2)], f"{name}:{count}", "one,two",
            f"three,four:{count}", "https://host/a/*b*/; x && y, z->q",
            'quote: "yes"; slash: \\; newline: \n', count + 1,
            ("widget", 7), "xxx", "this is some text",
        ), "Literal values, declaration splitting, or constructor arguments changed.")
        check(events == [
            ("make_values", 1, 2), ("helper", name, count),
            ("helper", "three,four", count), ("Widget", 7),
            ("std.string", 3, "x"), ("std.string", "this is some text"),
        ], "Initialized declarations must evaluate once, in source order.")

    for value in [0, 2, -4]:
        events.clear()

        def ready(argument):
            events.append(("READY", argument))
            return argument != 0

        def checked(argument):
            events.append(("CHECK", argument))
            return True

        def helper(argument):
            events.append(("helper", argument))
            return argument * 2

        result = namespace["declaration_guards"](
            value, helper, ready, checked, 10, 5, object()
        )
        check(result == value * 3 + 5, "A type-looking assignment or update was dropped.")
        expected_events = [("READY", value), ("helper", value), ("READY", value)]
        if value:
            expected_events.append(("CHECK", value))
        check(events == expected_events,
              "A type-looking call was dropped or short-circuit evaluation changed.")

    header = functions["source_headers"]
    check([arg.arg for arg in header.args.args] ==
          ["entries", "a2", "a3", "label", "limit", "READY"],
          "Template commas, unnamed types, or defaults corrupted the signature.")
    check(not header.args.defaults,
          "The display transform must not invent behavior for omitted defaults.")
    check(not any(isinstance(node, (ast.Assign, ast.AnnAssign)) for node in header.body),
          "Declaration-only native locals must not gain fake initial values.")
    for entries in [{1: (2, 3)}, []]:
        check(namespace["source_headers"](entries, None, None, "label", 7, True) is entries,
              "Qualified return/argument types corrupted the identity return.")

    events.clear()
    values = namespace["source_initializers"](lambda *items: items)
    check(values == (
        7, 8, 0, False, None, [1, 2, 3], [[1, 2], [3, 4]], ["{a,b}", "x; y"],
        7, [7], "hello", "ab", "ab", "ab", ("widget_list", 7), [3, 4],
    ), "Scalar, array, native string, or object list initialization changed.")
    check(type(values[2]) is int and values[3] is False and values[4] is None,
          "Known empty initialization must preserve scalar/null value kinds.")
    check(events == [
        ("std.string", "ab\0cd"), ("std.string", "ab\0cd"),
        ("list_init", "std::string", ("a", "b")),
        ("list_init", "Widget", (7,)), ("list_init", "std::vector<int>", (3, 4)),
    ], "Native string construction and object list initialization must stay distinct.")

    print("decompiler_python_source_execution_test: syntax and 9 execution cases passed")


if __name__ == "__main__":
    main()
