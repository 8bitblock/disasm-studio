"""Compare full raw and beautified production Python ASTs without execution."""
import argparse
import ast
import hashlib
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('generated', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    root = args.generated.resolve()
    report = json.loads((root / 'report.json').read_text(encoding='utf8'))
    records = []
    for entry in report['files']:
        assert entry['pythonFormatComplete'], entry['pythonFormatDiagnostic']
        paths = [(root / entry[key]).resolve() for key in ['python', 'formattedPython']]
        assert all(path.is_relative_to(root) for path in paths)
        raw, formatted = [path.read_bytes() for path in paths]
        original_tree = ast.parse(raw, filename=str(paths[0]))
        display_tree = ast.parse(formatted, filename=str(paths[1]))
        compile(display_tree, str(paths[1]), 'exec')
        assert ast.dump(original_tree, include_attributes=False) == ast.dump(display_tree, include_attributes=False), entry['path']
        # Report function ranges must resolve to the unchanged generated names,
        # including exact multibyte offsets after non-ASCII string contents.
        definitions = {node.name: node for node in original_tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        for function in entry['functions']:
            first, end = function['formattedPythonStartByte'], function['formattedPythonEndByte']
            assert 0 <= first < end <= len(formatted), function
            declaration = formatted[first:end].decode('utf8').split('\n', 1)[0]
            assert declaration.startswith('def ') or declaration.startswith('async def '), declaration
            name = declaration.split('def ', 1)[1].split('(', 1)[0]
            assert name in definitions, name
        records.append({'path': entry['path'], 'pythonAstUnchanged': True,
                        'rawBytes': len(raw), 'formattedBytes': len(formatted),
                        'formattedLines': formatted.count(b'\n'),
                        'rawSha256': hashlib.sha256(raw).hexdigest(),
                        'formattedSha256': hashlib.sha256(formatted).hexdigest(),
                        'functions': len(entry['functions'])})
        print(f"PASS {entry['path']}: full formatted Python AST unchanged; {len(entry['functions'])} function ranges verified")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps({'files': records, 'scope': 'Presentation only; full Python AST equivalence, compile and exact function navigation.'}, indent=2) + '\n', encoding='utf8')


if __name__ == '__main__':
    main()
