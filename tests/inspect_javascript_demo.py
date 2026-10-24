"""Validate the actual package-reader/translator output; never execute app code."""
import ast
import json
from pathlib import Path
import sys

generated = Path(sys.argv[1]).resolve()
fixture = Path(__file__).resolve().parent / "fixtures" / "javascript_app"
report = json.loads((generated / "report.json").read_text(encoding="utf-8"))
assert len(report["files"]) == 6
functions = 0
indexed = {}
for entry in report["files"]:
    source = (generated / entry["original"]).read_bytes()
    assert source == (fixture / entry["path"]).read_bytes(), entry["path"]
    python = (generated / entry["python"]).read_text(encoding="utf-8")
    tree = ast.parse(python, filename=entry["python"])
    compile(tree, entry["python"], "exec")
    assert entry["sourceFormatComplete"], entry["sourceFormatDiagnostic"]
    assert entry["pythonFormatComplete"], entry["pythonFormatDiagnostic"]
    formatted = (generated / entry["formattedPython"]).read_text(encoding="utf-8")
    formatted_tree = ast.parse(formatted, filename=entry["formattedPython"])
    compile(formatted_tree, entry["formattedPython"], "exec")
    assert ast.dump(tree, include_attributes=False) == ast.dump(formatted_tree, include_attributes=False), entry["path"]
    assert entry['readableComplete'], entry['readableDiagnostics']
    assert entry['readableFormatComplete'], entry['readableFormatDiagnostic']
    readable = (generated / entry['readablePython']).read_text(encoding='utf8')
    readable_tree = ast.parse(readable, filename=entry['readablePython'])
    readable_formatted = (generated / entry['formattedReadablePython']).read_text(encoding='utf8')
    readable_formatted_tree = ast.parse(readable_formatted, filename=entry['formattedReadablePython'])
    compile(readable_tree, entry['readablePython'], 'exec')
    compile(readable_formatted_tree, entry['formattedReadablePython'], 'exec')
    assert ast.dump(readable_tree, include_attributes=False) == ast.dump(readable_formatted_tree, include_attributes=False)
    assert len(entry['readableLineSource']) == len(entry['readableLineSourceByte']) == readable.count('\n')
    assert all(0 <= line <= entry['sourceLines'] for line in entry['readableLineSource'])
    assert all(0 <= byte <= len(source) for byte in entry['readableLineSourceByte'])
    assert entry['readablePresentationNotes'], 'Readable approximations must be explained'
    assert len(entry["lineSource"]) == len(entry["lineSourceByte"]) == python.count("\n"), entry["path"]
    assert all(0 <= line <= entry["sourceLines"] for line in entry["lineSource"])
    assert all(0 <= byte <= len(source) for byte in entry["lineSourceByte"])
    definitions = {node.lineno: node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    indexed[entry["path"]] = {}
    for function in entry["functions"]:
        assert 0 <= function["startByte"] < function["endByte"] <= len(source), function
        assert function["pythonLine"] in definitions, function
        definition = definitions[function["pythonLine"]]
        assert function["pythonEndLine"] >= definition.end_lineno, function
        indexed[entry["path"]][function["name"]] = definition
    functions += len(entry["functions"])
messages = (generated / "python/modules/messages.cjs.py").read_text(encoding="utf-8")
assert 'stringsss = "this is some text"' in messages
assert {"makeGreeting", "sumFirst"} <= indexed["modules/messages.cjs"].keys()
assert "while " in messages and "for " in messages
print(f"PASS: 6 archived JavaScript files match their originals; Detailed and Readable Python syntax/maps and beautified ASTs verified ({functions} indexed functions).")
print("Both outputs are static pseudocode; Readable approximates JavaScript semantics and Detailed retains explicit helpers.")
