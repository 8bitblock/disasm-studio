"""Compare two reviewed, unchanged Discord function excerpts with their Python view.

Usage:
    py tests/execute_real_electron_excerpts.py build/discord-python-demo

Requires the excerpt/provenance/export artifacts and Node.js on PATH (or --node).
Only the two source hashes below have been reviewed for local, pure behavior.
No Discord bootstrap, account state, network request, or surrounding bundle runs.
The three Python helpers intentionally implement only this test's primitive
input domain; this is not a general JavaScript runtime or whole-app equivalence
test. Generated Python is also AST-restricted before execution.
"""

import argparse
import ast
import hashlib
import json
import math
from pathlib import Path
import shutil
import subprocess


REVIEWED = {
    "buildSentryDSN": {
        "sha256": "c4f7e2ba6f8762911efecf63519c71df642eb33d4969772bb60a27439da8faa9",
        "params": ["dsnKey"],
        "scope": "String construction only; the returned URL is never contacted.",
    },
    "repeatChar": {
        "sha256": "c4f92d9fa810bb6b96d3762d951bbd4790bfdca38116c99d473fd73f8c0a80e9",
        "params": ["char", "to"],
        "scope": "Local string repetition only; tested iteration bounds are small.",
    },
}

NODE_DRIVER = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const items = JSON.parse(fs.readFileSync(0, 'utf8'));
const results = {};
for (const item of items) {
    const context = vm.createContext({cases: item.cases}, {
        codeGeneration: {strings: false, wasm: false}
    });
    // The original function bytes are unchanged. Only the invocation harness
    // is appended; no module loader, app bootstrap, process, or require is exposed.
    const code = item.source + '\nJSON.stringify(cases.map(args => ' + item.name + '(...args)));';
    const script = new vm.Script(code, {filename: item.name + '.reviewed.js'});
    results[item.name] = JSON.parse(script.runInContext(context, {timeout: 1000}));
}
process.stdout.write(JSON.stringify(results));
"""


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def validate_python(source, name):
    check(len(source.encode("utf-8")) <= 16384, "Unexpectedly large generated Python excerpt.")
    tree = ast.parse(source, filename=f"<generated {name}>")
    check(len(tree.body) == 1 and isinstance(tree.body[0], ast.FunctionDef),
          "A generated excerpt must contain exactly one function definition.")
    function = tree.body[0]
    check(function.name == name, "Generated function identity changed.")
    check([arg.arg for arg in function.args.args] == REVIEWED[name]["params"],
          "Generated argument names/order changed.")
    check(not function.decorator_list and not function.args.defaults and
          not function.args.vararg and not function.args.kwarg and not function.args.kwonlyargs,
          "Unexpected executable definition metadata.")
    allowed_nodes = {
        ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.Assign, ast.Name,
        ast.Load, ast.Store, ast.Return, ast.Constant, ast.Call, ast.While,
    }
    nodes = list(ast.walk(tree))
    check(len(nodes) <= 256, "Unexpectedly complex generated excerpt.")
    check(sum(isinstance(node, ast.FunctionDef) for node in nodes) == 1,
          "Nested definitions are outside the reviewed fixture.")
    for node in nodes:
        check(type(node) in allowed_nodes, f"Unreviewed generated Python syntax: {type(node).__name__}")
        if isinstance(node, ast.Call):
            check(isinstance(node.func, ast.Name) and node.func.id in
                  {"js_add", "js_less", "js_increment"} and not node.keywords,
                  "An unreviewed callable appears in generated Python.")
        if isinstance(node, ast.While):
            check(isinstance(node.test, ast.Call) and isinstance(node.test.func, ast.Name)
                  and node.test.func.id == "js_less",
                  "Every reviewed loop must pass through the bounded comparison helper.")
    return tree


def helpers():
    steps = [0]

    def js_text(value):
        if value is None:
            return "null"
        if isinstance(value, bool):
            return "true" if value else "false"
        check(isinstance(value, (str, int)), "String-coercion test domain exceeded.")
        return str(value)

    def js_add(left, right):
        check(isinstance(left, str), "Only the reviewed string concatenations are supported.")
        return left + js_text(right)

    def js_numeric(value):
        if value is None:
            return 0.0
        if isinstance(value, bool):
            return float(value)
        if isinstance(value, (int, float)):
            check(math.isfinite(value), "Nonfinite numeric inputs are outside this fixture.")
            return float(value)
        check(isinstance(value, str), "Numeric-coercion test domain exceeded.")
        if not value.strip():
            return 0.0
        try:
            return float(value.strip())
        except ValueError:
            return math.nan

    def js_less(left, right):
        steps[0] += 1
        check(steps[0] <= 1000, "Generated Python exceeded the reviewed loop budget.")
        check(type(left) is int, "The reviewed loop counter must remain an integer Number value.")
        return js_numeric(left) < js_numeric(right)

    def js_increment(value):
        check(type(value) is int and 0 <= value <= 1000, "Unexpected loop update value.")
        return value + 1

    return {"__builtins__": {}, "js_add": js_add, "js_less": js_less,
            "js_increment": js_increment}, steps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact_root", type=Path)
    parser.add_argument("--node", default=shutil.which("node"))
    args = parser.parse_args()
    check(args.node, "Node.js was not found; use --node with its executable path.")
    root = args.artifact_root.resolve()
    provenance = json.loads((root / "excerpts" / "provenance.json").read_text(encoding="utf-8"))
    bundle = (root / "generated" / "original" / "bundle.js").read_bytes()
    check(sha256(bundle) == provenance["entrySha256"], "Original bundle no longer matches recorded provenance.")
    records = {item["name"]: item for item in provenance["excerpts"]}
    cases = {
        "buildSentryDSN": [[key] for key in [
            "fixture-key", "", "a+b/c", 'quotes"\\', "with whitespace", "Delta \u0394 \U0001f642",
            None, False, True, 0, 1, -7, 42, 9007199254740991,
        ]],
        "repeatChar": [[char, bound] for char in ["*", "ab", "", "\U0001f642", None, True, False, 7]
                       for bound in [-1, 0, 1, 2, 5, 2.5, "3", "0", True, False, None, "not-a-number"]],
    }
    payload = []
    translations = {}
    for name, reviewed in REVIEWED.items():
        original = (root / "excerpts" / f"{name}.js").read_bytes()
        record = records[name]
        check(sha256(original) == reviewed["sha256"] == record["sha256"],
              f"{name} differs from the reviewed pure source; inspect it before changing this test.")
        span = record["utf8ByteRange"]
        check(record["rewritten"] is False and
              bundle[span["start"]:span["endExclusive"]] == original,
              f"{name} is not an unchanged source slice at its recorded byte range.")
        exported = root / "excerpt-results" / name
        report = json.loads((exported / "report.json").read_text(encoding="utf-8"))
        check(len(report["files"]) == 1, "Unexpected excerpt export inventory.")
        file = report["files"][0]
        check(file["complete"] is True and file["diagnostics"] == [],
              f"{name} does not have complete supported-subset translation.")
        generated = (exported / "python" / f"{name}.js.py").read_text(encoding="utf-8")
        check(len(file["lineSource"]) == len(generated.splitlines()) and
              all(line in (0, 1) for line in file["lineSource"]),
              f"{name} source-line mapping is not parallel to output.")
        translations[name] = (validate_python(generated, name), generated)
        payload.append({"name": name, "source": original.decode("utf-8"), "cases": cases[name]})

    node_run = subprocess.run([args.node, "-e", NODE_DRIVER],
                              input=json.dumps(payload, ensure_ascii=True), capture_output=True,
                              text=True, encoding="utf-8", timeout=10, check=True)
    reference = json.loads(node_run.stdout)
    results = []
    for name, (tree, generated) in translations.items():
        namespace, steps = helpers()
        exec(compile(tree, f"<generated {name}>", "exec"), namespace)
        observed = []
        for arguments in cases[name]:
            steps[0] = 0
            observed.append(namespace[name](*arguments))
        check(observed == reference[name],
              f"{name}: generated Python differs from the unmodified JavaScript reference.")
        results.append({"function": name, "cases": len(observed), "passed": True,
                        "sourceSha256": REVIEWED[name]["sha256"],
                        "pythonSha256": sha256(generated.encode("utf-8")),
                        "scope": REVIEWED[name]["scope"]})

    report = {
        "entrySha256": provenance["entrySha256"],
        "nodeVersion": subprocess.run([args.node, "--version"], capture_output=True, text=True,
                                      timeout=5, check=True).stdout.strip(),
        "results": results,
        "totalCases": sum(item["cases"] for item in results),
        "limitations": "Two hash-pinned pure function excerpts only. Python helpers cover only tested primitive/string inputs. No surrounding module, app bootstrap, network endpoint, or account state was executed. This does not establish whole-app equivalence.",
    }
    output = root / "behavior-comparison.json"
    output.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"execute_real_electron_excerpts: {report['totalCases']} Node/Python cases passed across 2 unchanged functions")
    print(f"Report: {output}")


if __name__ == "__main__":
    main()
