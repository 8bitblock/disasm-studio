"""Compare pure authored JavaScript functions with the actual native AST output.

Usage: py tests/js_bundled_behavior_execution_test.py <javascript_demo.exe>

This runs only the fixture below, never an installed app. Python helper stubs
cover its small primitive/object input domain, not a general JavaScript runtime.
The exported module is parsed in full; execution selects its unchanged generated
function definitions and supplies their explicit js_* operations. Module loading,
scope/closure lifetimes, classes, promises and application behavior are not tested.
"""

import argparse
import ast
import json
import math
from pathlib import Path
import shutil
import subprocess
import sys


SOURCE = r'''const unicodeMarker = "é";
const greeting = (name, count = 2) => `${name}:${count}`;
const choose = (enabled, yes, no) => enabled ? yes : no;
function label(value) { return value?.label ?? "missing"; }
function property(name) { const item = {label: name, count: 3}; return item.label; }
function rendered(name) { return `Hello \`${name}\`!\nline`; }
function callback(value) { const twice = x => x * 2; return twice(value); }
function total(values) { let result = 0; for (const value of values) { result = result + value; } return result; }
function same(left, right) { return left === right; }
function switchFall(value) { let text = ""; switch (value) { case 0: text = text + "a"; case 1: text = text + "b"; break; default: text = "z"; } return text; }
function forFinally(limit) { let text = ""; for (let i = 0; i < limit; i++) { try { if (i === 1) continue; text = `${text}B${i}`; } finally { text = `${text}F${i}`; } } return text; }
function labeledFinally(limit) { let text = ""; outer: for (let i = 0; i < limit; i++) { try { for (let j = 0; j < 2; j++) { text = `${text}B${i}`; if (j === 0) continue outer; } } finally { text = `${text}F${i}`; } } return text; }
function doFinally(limit) { let remaining = limit; let text = ""; do { try { text = text + "B"; continue; } finally { remaining = remaining - 1; text = text + remaining; } } while (remaining > 0); return text; }
function labeledBreak(limit) { let text = ""; outer: for (let i = 0; i < limit; i++) { try { if (i === 2) break outer; text = text + "B"; } finally { text = text + i; } } return text; }
function blockShadow(value) { let result = value; { let result = 99; result += 1; } return result; }
function varRepeated(value) { var result = value; var result; return result; }
function undefinedParameter(undefined) { return undefined; }
function escaped(value) { const na\u006de = value; return name; }
function compound(value) { let result = value; result += 3; return result; }
function labeledAliases(limit) { let text = ""; A: B: for (let i = 0; i < limit; i++) { try { if (i === 1) continue A; text = `${text}B${i}`; } finally { text = `${text}F${i}`; } } return text; }
'''

CASES = {
    "greeting": [[""], ["Ada"], ["é", 0], ["line\nbreak", 3], ["quote\"", None], ["😀", False]],
    "choose": [[value, "yes", "no"] for value in [False, True, 0, 1, "", "x", None, [], {}]],
    "label": [[value] for value in [None, {}, {"label": None}, {"label": "ready"}, {"label": ""}, {"label": 0}, {"label": False}]],
    "property": [[value] for value in ["", "Ada", "é", "😀", "quote\"\\"]],
    "rendered": [[value] for value in ["", "Ada", "é", "😀", "${not_code}"]],
    "callback": [[value] for value in [-5, 0, 1, 7, 12.5]],
    "total": [[value] for value in [[], [1], [1, 2, 3], [-5, 3, 2], [1.5, 2.5]]],
    "same": [[True, 1], [False, 0], [1, 1.0], ["1", 1], [None, None], ["same", "same"], [[], []], [{}, {}]],
    "switchFall": [[value] for value in [-1, 0, 1, 2, "0", None, False]],
    "forFinally": [[value] for value in [0, 1, 2, 3, 5]],
    "labeledFinally": [[value] for value in [0, 1, 2, 3, 5]],
    "doFinally": [[value] for value in [0, 1, 2, 3, 5]],
    "labeledBreak": [[value] for value in [0, 1, 2, 3, 5]],
    "blockShadow": [[value] for value in [0, 4, "outer", None]],
    "varRepeated": [[value] for value in [0, 4, "kept", None]],
    "undefinedParameter": [[value] for value in [0, False, None, "argument"]],
    "escaped": [[value] for value in [0, 4, "name", None]],
    "compound": [[value] for value in [0, 4, -2, 1.5, "x", ""]],
    "labeledAliases": [[value] for value in [0, 1, 2, 3, 5]],
}

NODE_DRIVER = r'''
const fs = require('node:fs');
const vm = require('node:vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const context = vm.createContext({cases: input.cases}, {codeGeneration: {strings:false, wasm:false}});
const calls = Object.keys(input.cases).map(name => JSON.stringify(name) + ':cases[' + JSON.stringify(name) + '].map(args=>' + name + '(...args))');
const script = new vm.Script(input.source + '\nJSON.stringify({' + calls.join(',') + '});', {filename:'authored-bundled-fixture.js'});
process.stdout.write(script.runInContext(context, {timeout:1000}));
'''


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--output", type=Path, default=Path("build/javascript-bundled-behavior"))
    parser.add_argument("--node", default=shutil.which("node"))
    args = parser.parse_args()
    check(args.node, "Node.js is required for the independent original-JavaScript oracle.")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    fixture = output / "bundled-behavior.js"
    fixture.write_text(SOURCE, encoding="utf-8", newline="\n")
    exported = output / "generated"
    run = subprocess.run([str(args.executable.resolve()), str(fixture), str(exported)],
                         capture_output=True, text=True, encoding="utf-8", timeout=120)
    (output / "export.log").write_text(run.stdout + run.stderr, encoding="utf-8")
    check(run.returncode == 0, f"Production exporter failed: {run.stdout}{run.stderr}")
    report = json.loads((exported / "report.json").read_text(encoding="utf-8"))
    check(len(report["files"]) == 1, "Expected exactly the authored source fixture.")
    entry = report["files"][0]
    check(entry["engine"] == "tree-sitter", "The broader fixture must exercise the native syntax parser.")
    check(entry["complete"] and not entry["diagnostics"] and entry["unsupportedSyntaxNodes"] == 0,
          "The authored syntax fixture was incompletely translated.")
    check((exported / entry["original"]).read_bytes() == fixture.read_bytes(), "Original source bytes changed.")
    python = (exported / entry["python"]).read_text(encoding="utf-8")
    tree = ast.parse(python, filename=str(exported / entry["python"]))
    source_bytes = SOURCE.encode("utf-8")
    check(len(entry["lineSource"]) == len(entry["lineSourceByte"]) == python.count("\n"),
          "The generated line and byte maps must cover every output line.")
    check(all(0 <= line <= entry["sourceLines"] for line in entry["lineSource"]), "Source line map escaped the input.")
    check(all(0 <= byte <= len(source_bytes) for byte in entry["lineSourceByte"]), "Source byte map escaped the input.")
    definitions = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
    by_line = {node.lineno: node for node in definitions}
    identities = {}
    arrow_prefixes = {"greeting": b"(name, count = 2) =>", "choose": b"(enabled, yes, no) =>", "twice": b"x =>"}
    for function in entry["functions"]:
        check(0 <= function["startByte"] < function["endByte"] <= len(source_bytes), "Invalid source function range.")
        expected_prefix = arrow_prefixes.get(function["name"], ("function " + function["name"] + "(").encode())
        check(source_bytes[function["startByte"]:function["endByte"]].startswith(expected_prefix),
              "Function byte navigation does not identify its exact original syntax.")
        check(function["pythonLine"] in by_line, "Function navigation does not point at its generated definition.")
        check(function["pythonEndLine"] >= by_line[function["pythonLine"]].end_lineno,
              "Function navigation omits generated body lines.")
        identities[function["name"]] = by_line[function["pythonLine"]]
    check(all(name in identities for name in CASES), "A named authored function disappeared from the index.")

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

    def js_string(value):
        if value is undefined:
            return "undefined"
        if value is None:
            return "null"
        if isinstance(value, bool):
            return "true" if value else "false"
        check(isinstance(value, (str, int, float)), "Fixture string conversion received an unsupported object.")
        return str(value)

    def template(parts, values):
        check(len(parts) == len(values) + 1, "Template literal lost a cooked segment.")
        return "".join(part + (js_string(values[i]()) if i < len(values) else "") for i, part in enumerate(parts))

    def get(obj, key):
        check(isinstance(obj, dict), "Fixture property read exceeded the tested plain-object domain.")
        return obj.get(key, undefined)

    def nullish(left, right):
        value = left()
        return right() if value is None or value is undefined else value

    def chain(base, operations, *, delete_last=False):
        check(not delete_last, "Delete is outside this fixture's helper domain.")
        value = base()
        for key, optional in operations:
            if optional and (value is None or value is undefined):
                return undefined
            value = get(value, key())
        return value

    def property_value(key, value, *, prototype_setter=False):
        check(not (prototype_setter and key == "__proto__"), "Prototype mutation is outside this fixture's helper domain.")
        return key, value

    def function_value(function, environment, *, lexical_this, async_function=False, generator=False):
        check(environment == {}, "This fixture does not emulate nonempty closure environments.")
        check(not async_function and not generator, "This fixture does not emulate promises or generators.")
        return function

    class SwitchBreak(BaseException):
        pass

    class LabelBreak(BaseException):
        def __init__(self, label):
            self.label = label

    class LabelContinue(BaseException):
        def __init__(self, label):
            self.label = label

    def add(left, right):
        return js_string(left) + js_string(right) if isinstance(left, str) or isinstance(right, str) else left + right

    namespace = {
        "__builtins__": {}, "js_undefined": undefined, "js_truthy": truthy,
        "js_is_undefined": lambda value: value is undefined, "js_strict_equal": strict_equal,
        "js_template": template, "js_nullish": nullish,
        "js_get": get, "js_optional_get": lambda obj, key: undefined if obj is None or obj is undefined else get(obj, key()),
        "js_chain": chain, "js_chain_get": lambda key, *, optional: (key, optional),
        "js_property": property_value, "js_object": dict, "js_property_key": lambda key: key,
        "js_environment": lambda: {}, "js_function": function_value,
        "js_call": lambda function, arguments: function(*arguments()),
        "js_mul": lambda left, right: left * right, "js_add": add, "js_sub": lambda left, right: left - right,
        "js_less": lambda left, right: left < right, "js_greater": lambda left, right: left > right,
        "js_increment": lambda value: value + 1,
        "js_switch_break": SwitchBreak, "js_label_break": LabelBreak, "js_label_continue": LabelContinue,
        "js_label_name": lambda error: error.label,
        "js_iterable": iter,
    }
    # No module initialization executes. Function AST nodes are copied without
    # rewriting their bodies, signatures, identifiers or helper calls.
    functions_only = ast.Module(body=definitions, type_ignores=[])
    exec(compile(functions_only, "<actual generated pure functions>", "exec"), namespace)
    original = subprocess.run([args.node, "-e", NODE_DRIVER], input=json.dumps({"source": SOURCE, "cases": CASES}),
                              capture_output=True, text=True, encoding="utf-8", timeout=10)
    check(original.returncode == 0, f"Node fixture oracle failed: {original.stderr}")
    expected = json.loads(original.stdout)
    actual = {}
    steps = 0

    def bounded_execution(frame, event, arg):
        nonlocal steps
        if event == "line" and frame.f_code.co_filename == "<actual generated pure functions>":
            steps += 1
            check(steps <= 20000, "Generated fixture exceeded its bounded execution budget (possible loop regression).")
        return bounded_execution

    for name, cases in CASES.items():
        definition = identities[name]
        function = namespace[definition.name]
        actual[name] = []
        for supplied in cases:
            # JS missing arguments arrive as undefined; the explicit generated
            # default-initializer branch then decides whether to use a default.
            values = supplied + [undefined] * (len(definition.args.args) - len(supplied))
            steps = 0
            prior_trace = sys.gettrace()
            try:
                sys.settrace(bounded_execution)
                actual[name].append(function(*values))
            finally:
                sys.settrace(prior_trace)
        check(actual[name] == expected[name], f"Original/generated result mismatch for {name}: {actual[name]} != {expected[name]}")
    count = sum(len(cases) for cases in CASES.values())
    result = {"passedCases": count, "functions": len(CASES), "syntaxNodes": entry["syntaxNodeCount"],
              "scope": "Authored pure function bodies with fixture-only JS helper stubs; no application or module initialization.",
              "results": actual}
    (output / "behavior-comparison.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Matched {count} Node/Python cases across {len(CASES)} authored native-AST functions; complete maps and Python syntax verified.")


if __name__ == "__main__":
    main()
