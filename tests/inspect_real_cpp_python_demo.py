"""Inspect the fixed native fixture's real generated output, including failures.

Usage: py tests/inspect_real_cpp_python_demo.py build/python-real-program/generated
The exit code reports whether this inspection completed, not semantic equivalence.
This intentionally supplies no runtime helpers or invented values to the output.
"""
import ast
import json
from pathlib import Path
import sys


def main():
    directory = Path(sys.argv[1])
    report = json.loads((directory / "report.json").read_text(encoding="utf-8"))
    arguments = {
        "message_literal": (),
        "square": (7,),
        "sum_squares": (5,),
        "count_spaces": ("this is some text",),
        "build_greeting": ("Oliver", bytearray(128), 128),
    }
    results = []
    for function in report["functions"]:
        name = function["name"]
        source = (directory / f"{name}.py").read_text(encoding="utf-8")
        assert source == function["python"], "Saved Python must be unchanged"
        tree = ast.parse(source, filename=f"{name}.py")
        result = {"name": name, "syntax": "pass"}
        namespace = {}
        exec(compile(tree, f"{name}.py", "exec"), namespace)
        try:
            value = namespace[name](*arguments[name])
            result.update(execution="returned", value=value)
        except Exception as error:
            result.update(execution="failed", error=f"{type(error).__name__}: {error}")
        if name == "square":
            # These values avoid native signed-int overflow. This checks the
            # arithmetic contract in the original fixture, not all native inputs.
            inputs = [-10, -1, 0, 1, 5, 7, 100]
            assert all(namespace[name](x) == x * x for x in inputs)
            result["bounded_arithmetic_cases"] = len(inputs)
        results.append(result)
        print(f"{name}: syntax PASS; execution {result['execution']}; "
              f"{result.get('error', result.get('value'))}")
    (directory / "validation.json").write_text(json.dumps({
        "scope": "Fixed sample, unedited generated Python, no supplied runtime helpers. CFG completeness is not semantic equivalence.",
        "results": results,
    }, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
