"""Execute the fixed JavaScriptSource fixture with explicit JS helper stubs.

Usage: py tests/javascript_source_execution_test.py <javascript_source_test.exe>
These stubs cover fixture operations only. They are test oracles, not an
application JavaScript runtime, plugin API, or promise of universal translation.
"""

import argparse
import ast
import math
from pathlib import Path
import subprocess


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    args = parser.parse_args()
    executable = str(args.executable.resolve())

    def emitted(option):
        return subprocess.run([executable, option], check=True, capture_output=True,
                              text=True, encoding="utf-8", timeout=60).stdout

    source = emitted("--emit-python")
    tree = ast.parse(source, filename="<actual JavaScriptSource output>")
    ast.parse(emitted("--emit-budget-fixtures"), filename="<bounded JavaScriptSource output>")
    undefined = object()

    def truthy(value):
        if value is undefined or value is None:
            return False
        if isinstance(value, (str, bool, int, float)):
            return bool(value) and not (isinstance(value, float) and math.isnan(value))
        return True

    def strict_equal(left, right):
        numeric = lambda value: isinstance(value, (int, float)) and not isinstance(value, bool)
        if numeric(left) and numeric(right):
            return left == right
        if type(left) is not type(right):
            return False
        if isinstance(left, (str, bool)) or left is None or left is undefined:
            return left == right
        return left is right

    def add(left, right):
        if isinstance(left, str) or isinstance(right, str):
            def text(value):
                if value is None:
                    return "null"
                if value is undefined:
                    return "undefined"
                if isinstance(value, bool):
                    return "true" if value else "false"
                return str(value)
            return text(left) + text(right)
        return left + right

    def get(obj, key):
        key = str(key)
        if key == "length" and isinstance(obj, (list, str)):
            return len(obj)
        if key == "push" and isinstance(obj, list):
            def push(value):
                obj.append(value)
                return len(obj)
            return push
        return obj[key]

    def call_method(obj, key, arguments):
        method = get(obj, key)
        return method(*arguments())

    def update(obj, key, operation, rhs):
        key = str(key)
        old = obj[key]
        check(operation == "+=", "Unexpected property update in fixture.")
        obj[key] = add(old, rhs())

    def assign(obj, key, rhs):
        key = str(key)
        obj[key] = rhs()

    def logical_and(first, second):
        value = first()
        return second() if truthy(value) else value

    exports = {}
    namespace = {
        "js_undefined": undefined, "js_truthy": truthy,
        "js_strict_equal": strict_equal, "js_add": add, "js_sub": lambda a, b: a - b,
        "js_less": lambda a, b: a < b, "js_greater": lambda a, b: a > b,
        "js_increment": lambda value: value + 1, "js_iterable": iter,
        "js_array": list, "js_get": get, "js_call_method": call_method,
        "js_update": update, "js_set": assign, "js_and": logical_and,
        "js_export": lambda name, value: exports.__setitem__(name, value),
    }
    exec(compile(tree, "<actual JavaScriptSource output>", "exec"), namespace)
    check(exports["exportedText"]() == "module text" and exports["exported"]()("value") == "value",
          "Named ESM export identity or value changed.")
    check(exports["exportedCount"]() == 2, "An exported mutable binding was snapshotted instead of remaining live.")
    check(namespace["greeting"]("") == "this is some text", "String assignment changed.")
    check(namespace["greeting"]("Ada") == "this is some text: Ada", "Concatenation changed.")
    for count in range(8):
        expected = sum(value for value in range(count) if value != 2)
        check(namespace["sum"](count) == expected, "Continue did not preserve the JS for-loop step.")
    check(namespace["countNames"](["", "Ada", "", "Grace"]) == 2, "for...of or property reading changed.")
    check(namespace["countdown"](3) == [3, 2, 1], "While loop or method receiver changed.")
    check(namespace["punctuation"]() ==
          'https://host/a/*b*/; x && y, z->q; quote: "yes"; slash: \\',
          "Quoted comment/operator punctuation changed.")
    check(namespace["escaped"]() == "a\nAB\U0001f600\0q", "JavaScript string escape values changed.")
    check(namespace["templateText"]() == "one\ntwo `quoted` ${data}", "Literal template text changed.")
    check(namespace["rawTab"]() == "a\tbc\td", "Raw tab escaping produced invalid or altered text.")
    check(namespace["equality"](True, 1) is False, "JS strict equality cannot use Python bool/int equality.")
    check(namespace["equality"](1, 1.0) is True, "JavaScript Number identity changed.")
    check(namespace["returnLine"]() is undefined, "Return newline ASI changed.")
    check(namespace["shadow"]() == 1, "Block-local shadowing overwrote the outer binding.")
    check(namespace["varRepeat"]() == 3, "A duplicate var declaration erased the existing value.")
    check(namespace["undefinedArg"](17) == 17, "A shadowed undefined identifier ignored its parameter.")
    check(namespace["fallthrough"]() is undefined, "Function fallthrough must return JS undefined.")

    for first_value, should_call in [(0, False), ("", False), ([], True), ({}, True), (7, True)]:
        events = []
        def first():
            events.append("first")
            return first_value
        def second():
            events.append("second")
            return "second value"
        result = namespace["logical"](first, second)
        check(events == (["first", "second"] if should_call else ["first"]),
              "JS truthiness or lazy logical evaluation changed.")
        check(result == ("second value" if should_call else first_value), "Logical operand value changed.")

    events = []
    class Target:
        value = 4
        def __getitem__(self, key):
            events.append(("get", key))
            if key == "method":
                def method(value):
                    events.append(("call", value))
                    return value + 1
                return method
            return self.value
        def __setitem__(self, key, value):
            events.append(("set", key, value))
            self.value = value

    target = Target()
    def argument():
        events.append("argument")
        return 8
    check(namespace["methodOrder"](target, argument) == 9, "Method call result changed.")
    check(events == [("get", "method"), "argument", ("call", 8)],
          "The method getter must execute before its arguments.")

    class Key:
        def __str__(self):
            events.append("key conversion")
            return "value"
    def key():
        events.append("key")
        return Key()
    def rhs():
        events.append("rhs")
        return 3
    events.clear()
    namespace["propertyOrder"](target, key, rhs)
    check(events == ["key", "key conversion", ("get", "value"), "rhs", ("set", "value", 7)],
          "Compound property assignment changed getter/key/RHS ordering.")
    events.clear()
    namespace["setOrder"](target, key, rhs)
    check(events == ["key", "key conversion", "rhs", ("set", "value", 3)],
          "Property assignment must coerce its key before the RHS.")
    print("javascript_source_execution_test: AST, bounded output, and behavior checks passed")


if __name__ == "__main__":
    main()
