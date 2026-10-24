"""Check full production translation against an independent Babel inventory.

No JavaScript or generated Python is executed. This verifies file identity,
reported full syntax coverage, retention of every function including wrappers,
Python grammar, and navigation metadata. It does not prove runtime equivalence.
"""
from __future__ import annotations

import argparse
import ast
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import re
import sys

from inspect_real_electron_demo import (OriginalSource, below, digest, integer,
                                       json_load, physical_lines, read_bounded, require)

FALLBACK_PREFIXES = ("js_unsupported", "js_unknown", "js_ast_", "js_raw_expression",
                     "js_raw_statement", "js_untranslated")


def verify(generated: Path, source_path: Path, inventory_path: Path, engine: str) -> dict:
    generated = generated.resolve(strict=True)
    report = json_load(read_bounded(generated / "report.json", 64 * 1024 * 1024))
    inventory = json_load(read_bounded(inventory_path, 64 * 1024 * 1024))
    require(inventory.get("oracle") == "@babel/parser", "Expected independent Babel syntax inventory")
    entries, expected = report.get("files"), inventory.get("files")
    require(isinstance(entries, list) and bool(entries) and isinstance(expected, list) and bool(expected),
            "Empty report or syntax inventory")
    require(len({entry["path"] for entry in entries}) == len(entries), "Duplicate report entries")
    oracle = {entry["path"]: entry for entry in expected}
    require(len(oracle) == len(expected), "Duplicate inventory entries")
    require({entry["path"] for entry in entries} == set(oracle), "Report does not cover every inventoried file")
    source = OriginalSource(source_path)
    results = []
    for entry in entries:
        name = entry["path"]
        expected_file = oracle[name]
        original, integrity = source.read(name)
        require(original == read_bounded(below(generated, entry["original"])),
                f"Exported original differs from source package: {name}")
        require(digest(original) == expected_file["sha256"] and len(original) == expected_file["bytes"],
                f"Independent inventory is for a different file: {name}")
        require(entry.get("complete") is True, f"Full translation is incomplete: {name}")
        require(entry.get("diagnostics") == [], f"Full translation retains diagnostics: {name}")
        require(entry.get("engine") == engine, f"Unexpected translation engine: {name}")
        require(entry.get("unsupportedSyntaxNodes") == 0, f"Unknown syntax nodes remain: {name}")
        require(physical_lines(original) == expected_file["physicalLines"] == entry["sourceLines"],
                f"Physical source line count differs: {name}")
        require(entry.get("sourceBytes") == len(original), f"Reported source byte count differs: {name}")
        require(integer(entry.get("syntaxNodeCount"), 1, 10000000), f"Missing native syntax inventory: {name}")
        if "parserErrorCount" in entry:
            require(entry["parserErrorCount"] == 0, f"Native parser errors remain: {name}")
        python_bytes = read_bounded(below(generated, entry["python"]), 128 * 1024 * 1024)
        python = python_bytes.decode("utf-8")
        require(python.endswith("\n") and "\r" not in python, f"Malformed Python line endings: {name}")
        tree = ast.parse(python, filename=entry["python"])
        # Compilation checks context-sensitive grammar (e.g. return/break scope)
        # without evaluating imports, decorators, defaults, or application code.
        compile(tree, entry["python"], "exec")
        lines = python[:-1].split("\n")
        mapping = entry["lineSource"]
        require(isinstance(mapping, list) and len(mapping) == len(lines) and
                all(integer(line, 0, entry["sourceLines"]) for line in mapping),
                f"Invalid Python source navigation map: {name}")
        byte_mapping = entry.get("lineSourceByte")
        require(isinstance(byte_mapping, list) and len(byte_mapping) == len(lines) and
                all(integer(byte, 0, len(original)) for byte in byte_mapping),
                f"Invalid Python byte navigation map: {name}")
        line_ends = [match.end() for match in re.finditer(rb"\r\n|\r|\n|\xe2\x80[\xa8\xa9]", original)]
        for line, byte in zip(mapping, byte_mapping):
            if line:
                require(bisect_right(line_ends, byte) + 1 == line,
                        f"Byte navigation disagrees with physical source line: {name}, byte {byte}")
                require(byte == len(original) or original[byte] & 0xc0 != 0x80,
                        f"Byte navigation splits a UTF-8 codepoint: {name}, byte {byte}")
        definitions = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                definitions[node.lineno] = node
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                require(not node.func.id.startswith(FALLBACK_PREFIXES),
                        f"Opaque fallback helper {node.func.id} remains: {name}")
        for line in lines:
            stripped = line.lstrip().lower()
            require(not stripped.startswith(("# unsupported javascript", "# untranslated javascript",
                                              "# unknown javascript")),
                    f"Unsupported source comment remains: {name}")
        functions = entry["functions"]
        require(isinstance(functions, list), f"Invalid function inventory: {name}")
        expected_functions = expected_file["functions"]
        expected_ranges = Counter((fn["startByte"], fn["endByte"]) for fn in expected_functions)
        actual_ranges = Counter((fn.get("startByte"), fn.get("endByte")) for fn in functions)
        missing, extra = expected_ranges - actual_ranges, actual_ranges - expected_ranges
        require(not missing and not extra,
                f"Function source ranges differ: {name}; missing {sum(missing.values())}, extra {sum(extra.values())}")
        functions_by_range = {(fn["startByte"], fn["endByte"]): fn for fn in expected_functions}
        used_python_lines = set()
        for function in functions:
            expected_function = functions_by_range[function["startByte"], function["endByte"]]
            python_line, python_end = function.get("pythonLine"), function.get("pythonEndLine")
            require(integer(python_line, 1, len(lines)) and integer(python_end, python_line, len(lines)),
                    f"Invalid function Python range: {name}, {function.get('name')}")
            require(python_line not in used_python_lines and python_line in definitions,
                    f"Missing/duplicate emitted function definition: {name}, byte {function['startByte']}")
            used_python_lines.add(python_line)
            definition = definitions[python_line]
            require(definition.end_lineno <= python_end,
                    f"Function body extends past navigation range: {name}, byte {function['startByte']}")
            require(function["line"] == expected_function["sourceLine"] and
                    function["endLine"] == expected_function["endLine"] and
                    mapping[python_line - 1] == expected_function["sourceLine"],
                    f"Function source line differs: {name}, byte {function['startByte']}")
            require(byte_mapping[python_line - 1] == function["startByte"],
                    f"Function definition byte navigation differs: {name}, byte {function['startByte']}")
            if expected_function.get("bodyStatementCount", 0) > 0:
                require(not all(isinstance(node, ast.Pass) for node in definition.body),
                        f"Nonempty function was reduced to pass: {name}, byte {function['startByte']}")
        unindexed = [line for line in definitions if line not in used_python_lines and mapping[line - 1] != 0]
        require(not unindexed, f"Source-backed function definitions missing from index: {name}")
        results.append({"path": name, "sourceSha256": digest(original), "pythonSha256": digest(python_bytes),
                        "sourceBytes": len(original), "pythonBytes": len(python_bytes), "pythonLines": len(lines),
                        "babelNodeCount": expected_file["nodeCount"], "nativeNodeCount": entry["syntaxNodeCount"],
                        "functionCount": len(functions), "functionForms": expected_file["functionCounts"],
                        "engine": engine, "complete": True, "unsupportedSyntaxNodes": 0,
                        "archiveIntegrity": integrity})
        print(f"PASS {name}: exact {len(original)} bytes; all {len(functions)} functions retained; "
              f"{len(lines)} Python lines compile; no reported syntax fallback")
    return {"files": results, "scope": "Full-file identity and reported syntax coverage, exact independent "
            "function ranges, Python parse/compile, and navigation metadata. No target code executed. "
            "These checks do not establish JavaScript/Python runtime equivalence."}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("generated", type=Path)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--engine", default="tree-sitter")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        result = verify(args.generated, args.source, args.inventory, args.engine)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(result["scope"])
        return 0
    except (OSError, ValueError, TypeError, SyntaxError, KeyError, RecursionError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
