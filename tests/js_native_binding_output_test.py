"""Inspect actual native pseudocode for authored binding regressions.

This checks variable identity, write/reference intent and emitted initializer
ordering. It never executes either language and is not a runtime equivalence test.
Run js_full_bundle_coverage.py separately for independent syntax/source coverage.
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
import sys

from inspect_real_electron_demo import below, json_load, read_bounded, require


def calls(node: ast.AST, name: str) -> list[ast.Call]:
    return [item for item in ast.walk(node) if isinstance(item, ast.Call)
            and isinstance(item.func, ast.Name) and item.func.id == name]


def constant(node: ast.AST) -> object:
    return node.value if isinstance(node, ast.Constant) else None


def result_name(node: ast.FunctionDef) -> str:
    returns = [item for item in node.body if isinstance(item, ast.Return)]
    require(bool(returns) and isinstance(returns[0].value, ast.Name),
            f"Expected a retained identifier return in {node.name}")
    return returns[0].value.id


def writes(node: ast.AST, name: str) -> list[ast.Name]:
    return [item for item in ast.walk(node) if isinstance(item, ast.Name)
            and isinstance(item.ctx, ast.Store) and item.id == name]


def inspect(generated: Path) -> dict:
    generated = generated.resolve(strict=True)
    report = json_load(read_bounded(generated / "report.json"))
    fixture_root = Path(__file__).resolve().parent / "fixtures" / "javascript_full"
    units = {}
    for path in ("scoped_bindings.mjs", "evaluation_order.js"):
        entries = [entry for entry in report["files"] if entry["path"] == path]
        require(len(entries) == 1, f"Missing or duplicate fixture export: {path}")
        entry = entries[0]
        require(entry["engine"] == "tree-sitter" and entry["complete"] and not entry["diagnostics"],
                f"Fixture did not complete using the production AST engine: {path}")
        require(read_bounded(below(generated, entry["original"])) == read_bounded(fixture_root / path),
                f"Export is stale or has different source bytes: {path}")
        tree = ast.parse(read_bounded(below(generated, entry["python"])), filename=path)
        definitions = {node.lineno: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        functions = {item["name"]: definitions[item["pythonLine"]] for item in entry["functions"]}
        require(len(functions) == len(entry["functions"]), f"Ambiguous authored function names: {path}")
        units[path] = tree, functions

    tree, functions = units["scoped_bindings.mjs"]
    checks = []

    def check(condition: bool, text: str) -> None:
        require(condition, text)
        checks.append(text)

    for name, helper, initializations in (
        ("constantAssignment", "js_assign", 1),
        ("constantUpdate", "js_update_ref", 1),
        ("constantCompound", "js_assign", 1),
        ("importAssignment", "js_assign", 0),
        ("innerName", "js_assign", 0),
        ("replace", "js_assign", 0),
    ):
        function = functions[name]
        target = result_name(function)
        operations = calls(function, helper)
        check(len(operations) == 1 and len(calls(operations[0], "js_const_ref")) == 1
              and constant(calls(operations[0], "js_const_ref")[0].args[0]) == target,
              f"{name}: write retains its resolved read-only reference")
        check(len(writes(function, target)) == initializations,
              f"{name}: read-only write is not replaced with Python assignment")

    for name in ("constantDestructure", "constantNestedDestructure", "importDestructure"):
        function = functions[name]
        target = result_name(function)
        operations = calls(function, "js_destructure")
        check(len(operations) == 1 and len(calls(operations[0], "js_const_ref")) == 1
              and constant(calls(operations[0], "js_const_ref")[0].args[0]) == target
              and not calls(operations[0], "js_bind"),
              f"{name}: nested assignment pattern retains read-only target")

    function = functions["assignmentPattern"]
    target = result_name(function)
    operations = calls(function, "js_destructure")
    check(len(operations) == 1 and len(calls(operations[0], "js_ref")) == 1
          and constant(calls(operations[0], "js_ref")[0].args[0]) == target
          and not calls(operations[0], "js_bind"),
          "assignmentPattern: existing mutable binding is assigned, not redeclared")

    function = functions["declarationPattern"]
    target = result_name(function)
    bindings = calls(function, "js_bind")
    check(len(bindings) == 1 and constant(bindings[0].args[0]) == target
          and not calls(function, "js_const_ref"),
          "declarationPattern: const initialization remains allowed")

    function = functions["localClassReassignment"]
    target = result_name(function)
    check(len(writes(function, target)) == 2 and not calls(function, "js_const_ref"),
          "localClassReassignment: outer class declaration remains writable")

    function = functions["blockAndGlobal"]
    target = result_name(function)
    local_stores = {node.id for node in ast.walk(function)
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
    check(bool(local_stores) and target not in local_stores,
          "blockAndGlobal: block binding cannot capture unbound outer read")

    function = functions["aliases"]
    arrays = calls(function, "js_array")
    returned = arrays[0].args[0] if len(arrays) == 1 else None
    check(isinstance(returned, ast.List) and len(returned.elts) == 2
          and all(isinstance(item, ast.Name) for item in returned.elts)
          and returned.elts[0].id != returned.elts[1].id,
          "aliases: normalized source identifiers retain distinct bindings")

    function = functions["parameterVar"]
    target = result_name(function)
    check(target in {argument.arg for argument in function.args.args} and not writes(function, target),
          "parameterVar: no-initializer var does not reset the argument")

    exported_body = functions["_dollar_exported"].name
    matching_assignments = [node for node in tree.body if isinstance(node, ast.Assign)
                            and isinstance(node.value, ast.Call)
                            and isinstance(node.value.func, ast.Name) and node.value.func.id == "js_function"
                            and isinstance(node.value.args[0], ast.Name)
                            and node.value.args[0].id == exported_body]
    exports = [node for node in calls(tree, "js_export") if constant(node.args[0]) == "_dollar_exported"]
    check(len(matching_assignments) == len(exports) == 1
          and isinstance(matching_assignments[0].targets[0], ast.Name)
          and isinstance(exports[0].args[1], ast.Lambda)
          and isinstance(exports[0].args[1].body, ast.Name)
          and matching_assignments[0].targets[0].id == exports[0].args[1].body.id,
          "export alias: exported getter reads the actual resolved function binding")

    _, functions = units["evaluation_order.js"]
    for name in ("lexicalShadow", "catchShadow"):
        function = functions[name]
        returned = result_name(function)
        local_stores = {node.id for node in ast.walk(function)
                        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
                        and not node.id.startswith("_js_tmp_")}
        check(returned in local_stores and len(local_stores) == 2,
              f"{name}: inner and outer references retain distinct identities")
    function = functions["varRedeclaration"]
    check(len(writes(function, result_name(function))) == 1,
          "varRedeclaration: repeated declaration retains the initialized value")
    check(result_name(functions["shadowUndefined"]) != "js_undefined",
          "shadowUndefined: parameter reference does not become the undefined constant")
    tdzes = calls(functions["defaultParameterOrder"], "js_tdz")
    check(len(tdzes) == 1 and constant(tdzes[0].args[0]) == "later",
          "defaultParameterOrder: reading an uninitialized later parameter stays explicit")

    return {"checks": checks, "count": len(checks), "scope":
            "Static assertions over unchanged native output for authored fixtures. No source or generated "
            "code executed; JavaScript runtime behavior and helper implementation are not proven."}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("generated", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        result = inspect(args.generated)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"PASS: {result['count']} native binding-output checks")
        print(result["scope"])
        return 0
    except (OSError, ValueError, TypeError, KeyError, SyntaxError, IndexError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
