"""Compare reviewed pure functions selected from a full Discord translation.

Usage: py tests/execute_full_discord_functions.py build/discord-python-full

This test consumes the production full-file report and its original/Python files.
It never retranslates excerpts or evaluates the generated module. Only two
hash-pinned JavaScript functions and their unchanged generated Python definition
nodes run, with primitive inputs, strict AST/callable checks, and bounded steps.
The helper semantics cover these cases only, not arbitrary JavaScript or Discord.
"""

import argparse
import ast
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

from execute_real_electron_excerpts import (
    NODE_DRIVER, REVIEWED, check, helpers, sha256,
)


BUNDLE_SHA256 = "316fb6200a9e923133674679d65457593462dba9a524b318bf4d11a48f79b408"
CALL_ARITY = {"js_add": 2, "js_less": 2, "js_increment": 1, "js_truthy": 1}
CASES = {
    "buildSentryDSN": [[key] for key in [
        "fixture-key", "", "a+b/c", 'quotes"\\', "with whitespace", "Delta \u0394 \U0001f642",
        None, False, True, 0, 1, -7, 42, 9007199254740991,
    ]],
    "repeatChar": [[char, bound] for char in ["*", "ab", "", "\U0001f642", None, True, False, 7]
                   for bound in [-1, 0, 1, 2, 5, 2.5, "3", "0", True, False, None, "not-a-number"]],
}


def validate_definition(source, name, record):
    check(len(source.encode("utf-8")) <= 16384, "Unexpectedly large selected Python definition.")
    tree = ast.parse(source, filename=f"<full-generated {name}>")
    check(len(tree.body) == 1 and isinstance(tree.body[0], ast.FunctionDef),
          "The full-report range must select exactly one function definition.")
    function = tree.body[0]
    check(function.name == f"_js_body_{name}_{record['startByte']}",
          "Unexpected private function identity in the full-file translation.")
    check([arg.arg for arg in function.args.args] == REVIEWED[name]["params"],
          "Generated parameter names or order changed.")
    check(not function.decorator_list and function.returns is None and
          not function.args.posonlyargs and not function.args.vararg and
          not function.args.kwarg and not function.args.kwonlyargs and
          not function.args.kw_defaults and not getattr(function, "type_params", []),
          "Unexpected executable function-definition metadata.")
    check(all(arg.annotation is None for arg in function.args.args),
          "Unexpected parameter annotation.")
    check(len(function.args.defaults) == len(function.args.args) and
          all(isinstance(value, ast.Name) and value.id == "js_undefined"
              for value in function.args.defaults),
          "Native function defaults must reference only the inert undefined sentinel.")
    allowed = {
        ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.Assign,
        ast.Name, ast.Load, ast.Store, ast.Return, ast.Constant, ast.Call,
        ast.While, ast.If, ast.UnaryOp, ast.Not, ast.Break,
    }
    nodes = list(ast.walk(tree))
    check(len(nodes) <= 256, "Unexpectedly complex selected Python function.")
    check(sum(isinstance(node, ast.FunctionDef) for node in nodes) == 1,
          "Nested definitions are outside the reviewed function scope.")
    locals_ = set(REVIEWED[name]["params"])
    if name == "repeatChar":
        locals_.update({"text", "i"})
        locals_.update(node.id for node in nodes if isinstance(node, ast.Name)
                       and re.fullmatch(r"_js_tmp_[0-9]+", node.id))
    readable = locals_ | set(CALL_ARITY) | {"js_undefined"}
    for node in nodes:
        check(type(node) in allowed, f"Unreviewed Python syntax: {type(node).__name__}")
        if isinstance(node, ast.Name):
            check(node.id in readable, f"Unreviewed generated name: {node.id}")
            if isinstance(node.ctx, ast.Store):
                check(node.id in locals_, "Generated code attempts to assign outside its local names.")
        elif isinstance(node, ast.Assign):
            check(len(node.targets) == 1 and isinstance(node.targets[0], ast.Name),
                  "Only a single local-name assignment is reviewed.")
        elif isinstance(node, ast.Call):
            check(isinstance(node.func, ast.Name) and node.func.id in CALL_ARITY
                  and len(node.args) == CALL_ARITY[node.func.id] and not node.keywords,
                  "An unreviewed callable or call shape appears in generated Python.")
        elif isinstance(node, ast.While):
            check(name == "repeatChar" and isinstance(node.test, ast.Constant)
                  and node.test.value is True and not node.orelse,
                  "Unexpected loop shape; this test reviews the native first-iteration lowering.")
        elif isinstance(node, ast.Constant):
            check(type(node.value) in {str, int, bool, type(None)},
                  "Unexpected literal value type.")
    return tree, function.name


def execute_definition(tree, private_name, name):
    namespace, helper_steps = helpers()
    namespace["js_undefined"] = object()

    def js_truthy(value):
        check(type(value) is bool, "Only reviewed comparison results may enter js_truthy.")
        return value

    namespace["js_truthy"] = js_truthy
    filename = f"<full-generated {name}>"
    # This module consists of the one validated definition, with inert defaults.
    # The full generated module, its initialization, and wrappers never execute.
    exec(compile(tree, filename, "exec"), namespace)
    observed = []
    maximum_steps = 0
    for arguments in CASES[name]:
        helper_steps[0] = 0
        steps = [0]

        def trace(frame, event, argument):
            if frame.f_code.co_filename == filename and event == "line":
                steps[0] += 1
                check(steps[0] <= 2000, "Generated Python exceeded its per-call line-step bound.")
            return trace

        previous_trace = sys.gettrace()
        try:
            sys.settrace(trace)
            observed.append(namespace[private_name](*arguments))
        finally:
            sys.settrace(previous_trace)
        maximum_steps = max(maximum_steps, steps[0])
    return observed, maximum_steps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact_root", type=Path)
    parser.add_argument("--node", default=shutil.which("node"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    check(args.node, "Node.js was not found; use --node with its executable path.")
    root = args.artifact_root.resolve()
    generated_root = root / "generated"
    report_path = generated_root / "report.json"
    report_bytes = report_path.read_bytes()
    report = json.loads(report_bytes)
    bundle_files = [item for item in report["files"] if item["path"] == "bundle.js"]
    check(len(bundle_files) == 1, "The full-file report must have exactly one bundle.js entry.")
    file = bundle_files[0]
    check(file["engine"] == "tree-sitter" and file["complete"] is True and
          file["diagnostics"] == [] and file["unsupportedSyntaxNodes"] == 0,
          "The full bundle must have complete syntax coverage before behavior testing.")
    original_path = generated_root / file["original"]
    python_path = generated_root / file["python"]
    check(original_path.resolve().is_relative_to(generated_root) and
          python_path.resolve().is_relative_to(generated_root),
          "Report file paths must remain under the generated artifact directory.")
    original = original_path.read_bytes()
    check(sha256(original) == BUNDLE_SHA256 and len(original) == file["sourceBytes"],
          "Full bundle bytes changed; review the new installed artifact before updating pins.")
    python_bytes = python_path.read_bytes()
    check(len(python_bytes) <= 64 * 1024 * 1024, "Unexpectedly large generated Python file.")
    python_lines = python_bytes.decode("utf-8").splitlines(keepends=True)
    check(len(file["lineSource"]) == len(file["lineSourceByte"]) == len(python_lines),
          "Full-file source maps are not parallel to generated lines.")

    selected = []
    payload = []
    for name, reviewed in REVIEWED.items():
        records = [item for item in file["functions"] if item["name"] == name]
        check(len(records) == 1, f"Expected exactly one full-bundle function named {name}.")
        record = records[0]
        start, end = record["startByte"], record["endByte"]
        check(0 <= start < end <= len(original), "Invalid recorded original function byte range.")
        source = original[start:end]
        check(sha256(source) == reviewed["sha256"],
              f"{name} differs from the reviewed pure JavaScript function.")
        first, last = record["pythonLine"] - 1, record["pythonEndLine"]
        check(0 <= first < last <= len(python_lines), "Invalid Python definition line range.")
        selected_python = "".join(python_lines[first:last])
        check(all(offset == 0 or start <= offset < end
                  for offset in file["lineSourceByte"][first:last]),
              f"{name}: selected Python maps outside its original source function.")
        tree, private_name = validate_definition(selected_python, name, record)
        selected.append((name, record, selected_python, tree, private_name))
        payload.append({"name": name, "source": source.decode("utf-8"), "cases": CASES[name]})

    node_run = subprocess.run([args.node, "-e", NODE_DRIVER],
                              input=json.dumps(payload, ensure_ascii=True), capture_output=True,
                              text=True, encoding="utf-8", timeout=10, check=True)
    reference = json.loads(node_run.stdout)
    results = []
    for name, record, selected_python, tree, private_name in selected:
        observed, maximum_steps = execute_definition(tree, private_name, name)
        check(observed == reference[name], f"{name}: full-file Python differs from original JavaScript.")
        results.append({
            "function": name, "privatePythonName": private_name, "cases": len(observed),
            "passed": True, "sourceSha256": REVIEWED[name]["sha256"],
            "sourceByteStart": record["startByte"], "sourceByteEndExclusive": record["endByte"],
            "pythonLineStart": record["pythonLine"], "pythonLineEndInclusive": record["pythonEndLine"],
            "pythonDefinitionSha256": sha256(selected_python.encode("utf-8")),
            "maximumObservedLineSteps": maximum_steps, "scope": REVIEWED[name]["scope"],
        })
    result = {
        "passed": True, "entrySha256": BUNDLE_SHA256,
        "fullPythonSha256": sha256(python_bytes), "fullReportSha256": sha256(report_bytes),
        "nodeVersion": subprocess.run([args.node, "--version"], capture_output=True,
                                      text=True, timeout=5, check=True).stdout.strip(),
        "functionInventoryCount": len(file["functions"]), "results": results,
        "totalCases": sum(item["cases"] for item in results),
        "selection": "Unchanged function-definition ASTs selected by full-file report Python line ranges; no excerpt retranslation.",
        "limitations": "Two hash-pinned pure functions and tested primitive/string inputs only. No full JavaScript/Python module initialization, Discord bootstrap, network endpoint, or account state was executed. This does not establish whole-app equivalence.",
    }
    output = args.output.resolve() if args.output else root / "full-function-behavior.json"
    output.write_text(json.dumps(result, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"execute_full_discord_functions: {result['totalCases']} Node/Python cases passed across 2 full-file function definitions")
    print(f"Report: {output}")


if __name__ == "__main__":
    main()
