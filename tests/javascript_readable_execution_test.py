"""Verify readable Python syntax/maps and scoped authored JS/Python behavior.

Default behavior checks execute only the fixed fixture emitted by javascript_readable_test.
Installed application exports are parsed and compiled without executing modules.
The explicit --execute-reviewed option additionally executes only two previously
reviewed, hash-pinned pure function definitions with string/integer inputs.
Readable output is deliberately approximate; recorded counterexamples
prevent these narrow behavior checks from implying a general JS runtime.
"""
from __future__ import annotations

import argparse
import ast
from bisect import bisect_right
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys


def require(value, message):
    if not value:
        raise AssertionError(message)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def ast_metrics(tree):
    """Count AST operations, not strings, comments, or rename-only assignments."""
    helpers = Counter()
    temps = set()
    bound = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    bound.update(n.arg for n in ast.walk(tree) if isinstance(n, ast.arg))
    bound.update(n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id.startswith("js_") and node.func.id not in bound):
            helpers[node.func.id] += 1
        if isinstance(node, ast.Name) and re.fullmatch(r"_js_tmp_\d+", node.id):
            temps.add(node.id)
    return {"helperCalls": sum(helpers.values()), "helperCallKinds": dict(sorted(helpers.items())),
            "uniqueGeneratedTemporaries": len(temps)}


def definitions_and_maps(python, source, functions, line_map, byte_map, source_lines):
    tree = ast.parse(python)
    compile(tree, "<syntax-only generated output>", "exec")
    lines = python.splitlines()
    require(len(lines) == len(line_map) == len(byte_map), "Generated line maps must cover the full output")
    ends = [m.end() for m in re.finditer(rb"\r\n|\r|\n|\xe2\x80[\xa8\xa9]", source)]
    for line, byte in zip(line_map, byte_map):
        require(isinstance(line, int) and 0 <= line <= source_lines, "Source line escaped the input")
        require(isinstance(byte, int) and 0 <= byte <= len(source), "Source byte escaped the input")
        if line:
            require(bisect_right(ends, byte) + 1 == line, "Byte and physical-line maps disagree")
            require(byte == len(source) or source[byte] & 0xc0 != 0x80, "Byte map splits a UTF-8 codepoint")
    definitions = {n.lineno: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    identities, used = {}, set()
    for fn in functions:
        begin, end, pyline, pyend = (fn[key] for key in ("startByte", "endByte", "pythonLine", "pythonEndLine"))
        require(0 <= begin < end <= len(source), "Function source byte range is invalid")
        require(pyline in definitions and pyline not in used, "Function definition is missing or indexed twice")
        require(pyline <= definitions[pyline].end_lineno <= pyend <= len(lines), "Function output range truncates its body")
        require(line_map[pyline - 1] == fn["line"] and byte_map[pyline - 1] == begin,
                "Function definition map disagrees with the original byte range")
        used.add(pyline)
        identities[fn["name"]] = definitions[pyline]
    require(all(line in used or not line_map[line - 1] for line in definitions), "Source-backed definition lacks an index")
    return tree, identities


CASES = {
    "greeting": [[x] for x in ["", "Ada", "é", "🙂", "quote\"\\\n", "${name}"]],
    "repeatText": [[text, n] for text in ["", "a", "é🙂", "\"\\\n"] for n in range(9)],
    "sum": [[x] for x in [[], [1], [1, 2, 3], [-5, 0, 8], [2.5, 3.5]]],
    "countDown": [[n] for n in range(11)],
    "double": [[n] for n in [-9, 0, 1, 3, 2.5]],
    "callTwice": [[n] for n in [-9, 0, 1, 3, 2.5]],
    "choose": [[n] for n in [-9, 0, 1, 2.5]],
    "same": [[a, b] for a, b in [(0, 0), (1, 1.0), ("a", "a"), ("1", 1), (None, None)]],
    "loose": [[a, b] for a, b in [("1", 1), ("0", 0), (1, 2), (None, None)]],
    "andValue": [[x, "rhs"] for x in [False, True, 0, 1, "", "a", None]],
    "orValue": [[x, "rhs"] for x in [False, True, 0, 1, "", "a", None]],
    "shadow": [[x] for x in [0, 3, "outer", None]],
    "userNames": [[1, 2, 3], [-2, 0, 4], [1.5, 2.5, 3]],
    "literalText": [[]], "templateText": [[]],
    "forFinally": [[n] for n in range(6)],
    "switchFall": [[n] for n in [-1, 0, 1, 2]],
    "simpleChoice": [[n] for n in [-1, 0, 1, 2]],
    "variableBound": [[n] for n in range(10)],
    "counterWrite": [[n] for n in range(10)],
}

NODE_DRIVER = r'''
const fs=require('node:fs'),vm=require('node:vm');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const context=vm.createContext({cases:input.cases},{codeGeneration:{strings:false,wasm:false}});
const calls=Object.keys(input.cases).map(name=>JSON.stringify(name)+':cases['+JSON.stringify(name)+'].map(args=>'+name+'(...args))');
const probe=`
const probes=[];
const normalize=value=>value===undefined?{undefined:true}:value;
for(const name of ['lazyAnd','lazyOr','coalesce'])for(const value of [false,true,0,2,'','x',null]) {
  const log=[]; const result=({lazyAnd,lazyOr,coalesce})[name](()=>{log.push('first');return value},()=>{log.push('second');return 'rhs'});
  probes.push({name,value,result:normalize(result),log});
}
for(const name of ['methodOrder','factoryOrder','optionalMethod']) {
 const log=[]; const obj={tag:'receiver',get method(){log.push('get');return function(value){log.push('call:'+this.tag);return value+'!'}}};
 const arg=()=>{log.push('arg');return 'value'};const make=()=>{log.push('make');return obj};
 const result=({methodOrder,factoryOrder,optionalMethod})[name](name==='factoryOrder'?make:obj,arg);
 probes.push({name,result,log});
}
{const log=[];const result=optionalMethod(null,()=>{log.push('arg');return 'bad'});probes.push({name:'optionalNull',result:normalize(result),log})}
{const log=[];let storage=2;const obj={get value(){log.push('get');return storage},set value(x){log.push('set');storage=x}};
 const result=propertyOrder(obj,()=>{log.push('key');return 'value'},()=>{log.push('rhs');return 3});probes.push({name:'propertyOrder',result,log});}
{const log=[];const result=userCallable(x=>{log.push('callback');return x*3},7);probes.push({name:'userCallable',result,log})}
{const outer=function inner(n){return n?inner(n-1):1};for(const n of [0,1,2,8])probes.push({name:'namedRecursion',value:n,result:outer(n)})}
{const outer=function range(n){return n?range(n-1):1};for(const n of [0,1,2,8])probes.push({name:'builtinNamedRecursion',value:n,result:outer(n)})}
const counterexamples=[{name:'andValue',args:[[],'rhs'],result:andValue([],'rhs')},{name:'orValue',args:[{},'rhs'],result:orValue({},'rhs')},{name:'same',args:[true,1],result:same(true,1)}];
JSON.stringify({cases:{${calls.join(',')}},probes,counterexamples});`;
process.stdout.write(new vm.Script(input.source+'\n'+probe,{filename:'authored-readable-fixture.js'}).runInContext(context,{timeout:1000}));
'''


def execute_authored(executable, node):
    def emitted(mode):
        result = subprocess.run([str(executable.resolve()), mode], capture_output=True, timeout=60)
        require(result.returncode == 0, f"C++ fixture failed: {result.stderr.decode('utf-8', errors='replace')}")
        # MSVC stdout text mode writes CRLF; canonical source is UTF-8 LF.
        return result.stdout.replace(b"\r\n", b"\n")
    source = emitted("--emit-source")
    readable = emitted("--emit-readable").decode("utf-8")
    detailed = emitted("--emit-detailed").decode("utf-8")
    edges = ast.parse(emitted("--emit-edge-readable").decode("utf-8"))
    compile(edges, "<readable regression edges syntax-only>", "exec")
    replacements = [n for n in edges.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "replacement" for t in n.targets)]
    require(len(replacements) == 2 and isinstance(replacements[-1].value, ast.Name)
            and replacements[-1].value.id != "replacement", "Function-valued replacement silently reused an overwritten variable")
    report = json.loads(emitted("--emit-report"))
    require(report["complete"] and report["presentationNotes"], "Readable approximation must be explicitly disclosed")
    tree, identities = definitions_and_maps(readable, source, report["functions"], report["lineSource"],
                                           report["lineSourceByte"], report["sourceLines"])
    baseline = ast.parse(detailed)
    compile(baseline, "<detailed syntax-only>", "exec")
    original = subprocess.run([node, "-e", NODE_DRIVER], input=json.dumps({"source": source.decode("utf-8"), "cases": CASES}),
                              capture_output=True, text=True, encoding="utf-8", timeout=10)
    require(original.returncode == 0, f"Node authored oracle failed: {original.stderr}")
    expected = json.loads(original.stdout)
    undefined = object()

    def normalize(value):
        return {"undefined": True} if value is undefined else value

    def nullish(first, second):
        value = first()
        return second() if value is None or value is undefined else value

    def loose_equal(left, right):
        require(type(left) in (int, float, str, type(None)) and type(right) in (int, float, str, type(None)),
                "Loose-equality test helper exceeded the reviewed primitive domain")
        if left is None or right is None:
            return left is right
        if isinstance(left, str) != isinstance(right, str):
            return float(left or 0) == float(right or 0)
        return left == right

    def get(obj, key):
        return obj[key] if isinstance(obj, (dict, list)) else getattr(obj, key)

    def chain(base, operations, *, delete_last=False):
        require(not delete_last, "Delete is outside this authored chain helper's scope")
        value = base()
        for kind, supplier, optional in operations:
            if optional and (value is None or value is undefined):
                return undefined
            value = get(value, supplier()) if kind == "get" else value(*supplier())
        return value

    def property_ref(obj, key):
        return obj, key

    def assign_ref(reference, operation, supplier):
        obj, key = reference
        old = get(obj, key)
        require(operation == "+=", "Only authored numeric += is permitted by this reference helper")
        value = old + supplier()
        if isinstance(obj, dict):
            obj[key] = value
        else:
            setattr(obj, key, value)
        return value

    class SwitchBreak(BaseException):
        pass

    namespace = {"__builtins__": {}, "range": range, "len": len, "str": str, "js_undefined": undefined,
                 "js_equal": loose_equal, "js_nullish": nullish,
                 "js_chain": chain, "js_chain_get": lambda key, *, optional: ("get", key, optional),
                 "js_chain_call": lambda args, *, optional: ("call", args, optional),
                 "js_property_ref": property_ref, "js_assign": assign_ref,
                 "js_truthy": lambda value: bool(value), "js_get": get,
                 "js_add": lambda a, b: a + b, "js_sub": lambda a, b: a - b,
                 "js_increment": lambda x: x + 1, "js_strict_equal": lambda a, b: type(a) is type(b) and a == b,
                 "js_switch_break": SwitchBreak, "js_iterable": iter}
    selected = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    allowed = (ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.Return, ast.Assign, ast.AugAssign,
               ast.Expr, ast.Name, ast.Load, ast.Store, ast.Constant, ast.BinOp, ast.UnaryOp, ast.BoolOp,
               ast.Compare, ast.IfExp, ast.If, ast.While, ast.For, ast.Break, ast.Continue, ast.Pass,
               ast.Try, ast.ExceptHandler, ast.Raise, ast.Call, ast.keyword, ast.Lambda, ast.List, ast.Tuple,
               ast.Dict, ast.Attribute, ast.Subscript, ast.operator, ast.unaryop, ast.boolop, ast.cmpop,
               ast.Match, ast.match_case, ast.MatchValue, ast.MatchAs)
    module = ast.Module(body=selected, type_ignores=[])
    for item in ast.walk(module):
        require(isinstance(item, allowed), f"Generated execution syntax exceeds authored allowlist: {type(item).__name__}")
        if isinstance(item, ast.Attribute):
            require(item.attr in {"method", "value"}, f"Unreviewed attribute in authored function: {item.attr}")
        if isinstance(item, ast.Name):
            require(not item.id.startswith("__"), f"Dunder access is not permitted: {item.id}")
    # These are unchanged AST nodes. No module initialization, import, decorator,
    # installed JavaScript, or generated application entry point executes.
    for item in selected:
        require(not item.decorator_list and item.returns is None, "Unexpected function setup execution")
        require(all(isinstance(value, (ast.Constant, ast.Name)) for value in item.args.defaults), "Unexpected default expression")
    filename = "<reviewed authored readable functions>"
    exec(compile(module, filename, "exec"), namespace)
    steps = 0

    def trace(frame, event, _arg):
        nonlocal steps
        if event == "line" and frame.f_code.co_filename == filename:
            steps += 1
            require(steps <= 20000, "Generated function exceeded the execution-step budget")
        return trace

    def call(name, *args):
        nonlocal steps
        steps = 0
        previous = sys.gettrace()
        sys.settrace(trace)
        try:
            return namespace[identities[name].name](*args)
        finally:
            sys.settrace(previous)

    results = {}
    for name, cases in CASES.items():
        results[name] = [normalize(call(name, *args)) for args in cases]
        require(results[name] == expected["cases"][name], f"Authored behavior differs for {name}: {results[name]!r} != {expected['cases'][name]!r}")
    probes = []
    for name in ("lazyAnd", "lazyOr", "coalesce"):
        for value in (False, True, 0, 2, "", "x", None):
            log = []
            def first():
                log.append("first")
                return value
            def second():
                log.append("second")
                return "rhs"
            probes.append({"name": name, "value": value, "result": normalize(call(name, first, second)), "log": log})
    for name in ("methodOrder", "factoryOrder", "optionalMethod"):
        log = []
        class Probe:
            tag = "receiver"
            @property
            def method(self):
                log.append("get")
                def invoke(value):
                    log.append("call:" + self.tag)
                    return value + "!"
                return invoke
        obj = Probe()
        def arg():
            log.append("arg")
            return "value"
        def make():
            log.append("make")
            return obj
        probes.append({"name": name, "result": normalize(call(name, make if name == "factoryOrder" else obj, arg)), "log": log})
    log = []
    probes.append({"name": "optionalNull", "result": normalize(call("optionalMethod", None, lambda: log.append("arg"))), "log": log})
    log = []
    class ValueProbe:
        storage = 2
        @property
        def value(self):
            log.append("get")
            return self.storage
        @value.setter
        def value(self, value):
            log.append("set")
            self.storage = value
    def key():
        log.append("key")
        return "value"
    def rhs():
        log.append("rhs")
        return 3
    probes.append({"name": "propertyOrder", "result": call("propertyOrder", ValueProbe(), key, rhs), "log": log})
    log = []
    def callback(value):
        log.append("callback")
        return value * 3
    probes.append({"name": "userCallable", "result": call("userCallable", callback, 7), "log": log})
    # One additional unchanged authored definition tests the internal name of a
    # named function expression; its surrounding module setup is never executed.
    recursive = [n for n in edges.body if isinstance(n, ast.FunctionDef) and n.name == "inner"]
    require(len(recursive) == 1, "Named function expression lost its self-recursion binding")
    for item in ast.walk(recursive[0]):
        require(isinstance(item, allowed), "Named recursion exceeds the authored syntax allowlist")
        if isinstance(item, ast.Name):
            require(item.id in {"inner", "n"}, "Named recursion escaped its local function/parameter scope")
    exec(compile(ast.Module(body=recursive, type_ignores=[]), filename, "exec"), namespace)
    for value in (0, 1, 2, 8):
        steps = 0
        previous = sys.gettrace()
        sys.settrace(trace)
        try:
            result = namespace["inner"](value)
        finally:
            sys.settrace(previous)
        probes.append({"name": "namedRecursion", "value": value, "result": result})
    collision_source = "const outer=function range(n){return n ? range(n-1) : 1;};"
    collision_run = subprocess.run([str(executable.resolve()), "--translate-readable", collision_source],
                                   capture_output=True, text=True, encoding="utf-8", timeout=60)
    require(collision_run.returncode == 0, "Builtin-named recursive function did not translate")
    collision_tree = ast.parse(collision_run.stdout)
    compile(collision_tree, "<builtin-named recursion syntax-only>", "exec")
    collision_defs = [n for n in collision_tree.body if isinstance(n, ast.FunctionDef)]
    require(len(collision_defs) == 1, "Builtin-named recursive expression lost its function definition")
    recursive_name = collision_defs[0].name
    for item in ast.walk(collision_defs[0]):
        require(isinstance(item, allowed), "Builtin-named recursion exceeds the authored syntax allowlist")
        if isinstance(item, ast.Name):
            require(item.id in {recursive_name, "n"}, "Builtin-named recursion calls a different binding")
    exec(compile(ast.Module(body=collision_defs, type_ignores=[]), filename, "exec"), namespace)
    for value in (0, 1, 2, 8):
        steps = 0
        previous = sys.gettrace()
        sys.settrace(trace)
        try:
            result = namespace[recursive_name](value)
        finally:
            sys.settrace(previous)
        probes.append({"name": "builtinNamedRecursion", "value": value, "result": result})
    require(probes == expected["probes"], f"Call order/laziness/receiver probes differ: {probes!r} != {expected['probes']!r}")
    counterexamples = []
    for example in expected["counterexamples"]:
        actual = call(example["name"], *example["args"])
        require(actual != example["result"], "Expected JS/Python approximation counterexample disappeared; review disclosure policy")
        counterexamples.append({**example, "readablePythonResult": actual})
    return {"sourceSha256": digest(source), "readablePythonSha256": digest(readable.encode()),
            "functionCount": len(report["functions"]), "matchedPrimitiveCases": sum(map(len, CASES.values())),
            "matchedOrderAndLazyProbes": len(probes), "counterexamples": counterexamples,
            "detailed": ast_metrics(baseline), "readable": ast_metrics(tree),
            "presentationNotes": report["presentationNotes"],
            "scope": "Only authored functions executed. Equivalence limited to the listed small primitive domains; "
                     "object truthiness and strict equality deliberately have recorded counterexamples."}


def verify_full(generated, inventory):
    generated = generated.resolve(strict=True)
    report = json.loads((generated / "report.json").read_text(encoding="utf-8"))
    oracle = {entry["path"]: entry for entry in json.loads(inventory.read_text(encoding="utf-8"))["files"]}
    require({entry["path"] for entry in report["files"]} == set(oracle), "Full report/inventory file sets differ")
    verified = []
    def read(path):
        target = (generated / path).resolve(strict=True)
        require(target.is_relative_to(generated), "Generated report path escapes its root")
        require(target.stat().st_size <= 128 * 1024 * 1024, "Generated artifact exceeds the verification bound")
        return target.read_bytes()
    for entry in report["files"]:
        source = read(entry["original"])
        expected = oracle[entry["path"]]
        require(digest(source) == expected["sha256"] and len(source) == expected["bytes"], "Original bytes differ from independent inventory")
        require(entry["readableComplete"] and not entry["readableDiagnostics"] and entry["readableUnsupportedSyntaxNodes"] == 0,
                "Readable full-file translation is incomplete")
        require(entry["readablePresentationNotes"], "Readable approximation is not disclosed")
        python_bytes = read(entry["readablePython"])
        tree, _ = definitions_and_maps(python_bytes.decode("utf-8"), source, entry["readableFunctions"],
                                      entry["readableLineSource"], entry["readableLineSourceByte"], entry["sourceLines"])
        ranges = lambda functions: Counter((fn["startByte"], fn["endByte"]) for fn in functions)
        require(ranges(entry["readableFunctions"]) == ranges(entry["functions"]) == ranges(expected["functions"]),
                "Readable output lost or added an independently inventoried function")
        expected_functions = {(fn["startByte"], fn["endByte"]): fn for fn in expected["functions"]}
        definitions = {n.lineno: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        for fn in entry["readableFunctions"]:
            original = expected_functions[fn["startByte"], fn["endByte"]]
            require(fn["line"] == original["sourceLine"] and fn["endLine"] == original["endLine"],
                    "Readable function source lines differ from independent inventory")
            if original.get("bodyStatementCount", 0):
                require(not all(isinstance(n, ast.Pass) for n in definitions[fn["pythonLine"]].body),
                        "Nonempty source function was replaced by pass")
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                require(not node.func.id.startswith(("js_unsupported", "js_unknown", "js_ast_", "js_raw_expression",
                                                    "js_raw_statement", "js_untranslated")),
                        "An opaque fallback helper remains in the readable full-file output")
        formatted_bytes = read(entry["formattedReadablePython"])
        formatted = ast.parse(formatted_bytes.decode("utf-8"))
        compile(formatted, "<formatted readable syntax-only>", "exec")
        require(entry["readableFormatComplete"], "Readable formatting was incomplete")
        require(ast.dump(tree, include_attributes=False) == ast.dump(formatted, include_attributes=False), "Formatting changed Python syntax")
        for fn in entry["readableFunctions"]:
            begin, end = fn["formattedPythonStartByte"], fn["formattedPythonEndByte"]
            require(0 <= begin <= end <= len(formatted_bytes), "Formatted function byte range escaped output")
            require(formatted_bytes[begin:begin + 10].startswith((b"def ", b"async def ")), "Formatted function navigation does not point to a definition")
        detailed = ast.parse(read(entry["python"]).decode("utf-8"))
        verified.append({"path": entry["path"], "sourceSha256": digest(source), "readableSha256": digest(python_bytes),
                         "formattedReadableSha256": digest(formatted_bytes), "functionCount": len(entry["readableFunctions"]),
                         "readableLines": len(entry["readableLineSource"]), "detailed": ast_metrics(detailed),
                         "readable": ast_metrics(tree), "parseCompileMapsInventoryFormatting": "passed"})
    return {"files": verified, "scope": "Full-file bytes checked against independent Babel inventory; every function retained, "
            "Python parsed/compiled, maps and formatting verified. No installed application or generated module executed."}


def execute_reviewed_full(generated, node):
    from execute_real_electron_excerpts import NODE_DRIVER as REVIEWED_NODE_DRIVER, REVIEWED
    from execute_full_discord_functions import BUNDLE_SHA256

    root = generated.resolve(strict=True)
    report_bytes = (root / "report.json").read_bytes()
    report = json.loads(report_bytes)
    entries = [item for item in report["files"] if item["path"] == "bundle.js"]
    require(len(entries) == 1, "Expected exactly one full Discord bundle")
    entry = entries[0]
    require(entry["readableComplete"] and not entry["readableDiagnostics"] and entry["readableUnsupportedSyntaxNodes"] == 0,
            "Reviewed behavior requires complete full-file syntax coverage")
    def read(path, bound):
        target = (root / path).resolve(strict=True)
        require(target.is_relative_to(root) and target.stat().st_size <= bound, "Reviewed artifact path/size escaped its bound")
        return target.read_bytes()
    source = read(entry["original"], 16 * 1024 * 1024)
    require(digest(source) == BUNDLE_SHA256, "Full Discord bundle changed; review it before changing hash pins")
    python_bytes = read(entry["readablePython"], 64 * 1024 * 1024)
    lines = python_bytes.decode("utf-8").splitlines(keepends=True)
    cases = {
        "buildSentryDSN": [[key] for key in ["fixture-key", "", "a+b/c", 'quotes"\\', "with whitespace", "Delta Δ🙂", "\n", "${literal}"]],
        "repeatChar": [[char, bound] for char in ["*", "ab", "", "🙂", "é", '"\n\\'] for bound in [-2, -1, 0, 1, 2, 5, 8]],
    }
    payload, selected = [], []
    allowed = {ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.Assign, ast.AugAssign,
               ast.Name, ast.Load, ast.Store, ast.Return, ast.Constant, ast.Call, ast.For, ast.While,
               ast.If, ast.Break, ast.Compare, ast.Lt, ast.BinOp, ast.Add, ast.UnaryOp, ast.Not}
    for name, reviewed in REVIEWED.items():
        functions = [fn for fn in entry["readableFunctions"] if fn["name"] == name]
        require(len(functions) == 1, f"Missing or ambiguous reviewed function {name}")
        record = functions[0]
        start, end = record["startByte"], record["endByte"]
        require(0 <= start < end <= len(source), "Reviewed source function range escaped the bundle")
        original = source[start:end]
        require(digest(original) == reviewed["sha256"], f"Reviewed original {name} changed")
        first, last = record["pythonLine"] - 1, record["pythonEndLine"]
        require(0 <= first < last <= len(lines), "Reviewed Python range escaped the full output")
        require(all(offset == 0 or start <= offset < end for offset in entry["readableLineSourceByte"][first:last]),
                "Selected definition maps outside its original source function")
        selected_python = "".join(lines[first:last])
        require(len(selected_python.encode()) <= 16384, "Reviewed definition exceeds its size bound")
        tree = ast.parse(selected_python)
        require(len(tree.body) == 1 and isinstance(tree.body[0], ast.FunctionDef), "Range must select one unchanged definition")
        fn = tree.body[0]
        require(re.fullmatch(re.escape(name) + r"(?:_function)?(?:_at_[0-9]+)?", fn.name), "Unexpected reviewed generated function identity")
        require([arg.arg for arg in fn.args.args] == reviewed["params"], "Reviewed parameter names/order changed")
        require(not fn.decorator_list and fn.returns is None and not fn.args.defaults and not fn.args.posonlyargs
                and not fn.args.kwonlyargs and not fn.args.kw_defaults and not fn.args.vararg and not fn.args.kwarg
                and not getattr(fn, "type_params", []) and all(arg.annotation is None for arg in fn.args.args),
                "Unexpected executable definition metadata")
        nodes = list(ast.walk(tree))
        require(len(nodes) <= 256 and sum(isinstance(n, ast.FunctionDef) for n in nodes) == 1, "Reviewed function grew unreviewed nested syntax")
        local_names = set(reviewed["params"]) | ({"text", "i"} if name == "repeatChar" else set())
        for item in nodes:
            require(type(item) in allowed, f"Unreviewed generated function syntax: {type(item).__name__}")
            if isinstance(item, ast.Name):
                require(item.id in local_names | {"range"}, f"Unreviewed generated identifier: {item.id}")
                require(not isinstance(item.ctx, ast.Store) or item.id in local_names, "Store escapes reviewed local names")
            elif isinstance(item, ast.Call):
                require(name == "repeatChar" and isinstance(item.func, ast.Name) and item.func.id == "range"
                        and len(item.args) == 1 and isinstance(item.args[0], ast.Name) and item.args[0].id == "to"
                        and not item.keywords, "Reviewed code calls an unapproved callable")
            elif isinstance(item, (ast.For, ast.While)):
                require(name == "repeatChar" and not item.orelse, "Unexpected reviewed loop shape")
            elif isinstance(item, ast.Constant):
                require(type(item.value) in {str, int, bool, type(None)}, "Unexpected reviewed literal type")
        selected.append((name, record, selected_python, tree, fn.name))
        payload.append({"name": name, "source": original.decode("utf-8"), "cases": cases[name]})
    oracle = subprocess.run([node, "-e", REVIEWED_NODE_DRIVER], input=json.dumps(payload), capture_output=True,
                            text=True, encoding="utf-8", timeout=10)
    require(oracle.returncode == 0, f"Reviewed pure JavaScript oracle failed: {oracle.stderr}")
    expected = json.loads(oracle.stdout)
    results = []
    for name, record, selected_python, tree, function_name in selected:
        filename = f"<reviewed full-readable {name}>"
        namespace = {"__builtins__": {}, "range": range}
        # Exactly the validated definition AST is compiled, without changing any
        # signature/body/name and without executing surrounding module setup.
        exec(compile(tree, filename, "exec"), namespace)
        actual, maximum_steps = [], 0
        for args in cases[name]:
            steps = 0
            def trace(frame, event, _argument):
                nonlocal steps
                if event == "line" and frame.f_code.co_filename == filename:
                    steps += 1
                    require(steps <= 2000, "Reviewed generated function exceeded its line-step bound")
                return trace
            previous = sys.gettrace()
            sys.settrace(trace)
            try:
                actual.append(namespace[function_name](*args))
            finally:
                sys.settrace(previous)
            maximum_steps = max(maximum_steps, steps)
        require(actual == expected[name], f"Reviewed string/integer behavior differs for {name}")
        results.append({"name": name, "cases": len(actual), "sourceSha256": REVIEWED[name]["sha256"],
                        "sourceStartByte": record["startByte"], "sourceEndByte": record["endByte"],
                        "pythonLine": record["pythonLine"], "pythonEndLine": record["pythonEndLine"],
                        "pythonDefinitionSha256": digest(selected_python.encode()), "maximumLineSteps": maximum_steps})
    return {"bundleSha256": digest(source), "fullReadableSha256": digest(python_bytes),
            "reportSha256": digest(report_bytes), "totalCases": sum(x["cases"] for x in results), "functions": results,
            "selection": "Unchanged definitions from full-file Readable report; no excerpt retranslation.",
            "scope": "Hash-reviewed pure string construction/repetition only, string arguments and small integer iteration bounds. "
                     "No bundle/module initialization, app startup, endpoint access, network or account state executed. "
                     "Coercion inputs outside this domain are excluded; no whole-app behavioral equivalence claimed."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path, nargs="?")
    parser.add_argument("--node", default=shutil.which("node"))
    parser.add_argument("--generated", type=Path)
    parser.add_argument("--inventory", type=Path)
    parser.add_argument("--execute-reviewed", action="store_true", help="Run only two hash-pinned pure full-file definitions")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    require(args.executable or args.generated, "Supply an authored test executable and/or full generated report")
    result = {}
    if args.executable:
        require(args.node, "Node.js is required for the authored oracle")
        result["authored"] = execute_authored(args.executable, args.node)
        print(f"PASS authored: {result['authored']['matchedPrimitiveCases']} primitive cases; "
              f"{result['authored']['matchedOrderAndLazyProbes']} order/lazy probes; "
              f"{len(result['authored']['counterexamples'])} disclosed approximation counterexamples")
    if args.generated:
        require(args.inventory, "Full-file verification requires an independent Babel inventory")
        result["fullFiles"] = verify_full(args.generated, args.inventory)
        for entry in result["fullFiles"]["files"]:
            print(f"PASS {entry['path']}: {entry['functionCount']} functions; "
                  f"helper calls {entry['detailed']['helperCalls']} -> {entry['readable']['helperCalls']}; "
                  f"temps {entry['detailed']['uniqueGeneratedTemporaries']} -> {entry['readable']['uniqueGeneratedTemporaries']}")
    if args.execute_reviewed:
        require(args.generated and args.node, "Reviewed execution requires full output and Node.js")
        result["reviewedFunctions"] = execute_reviewed_full(args.generated, args.node)
        print(f"PASS reviewed full-file functions: {result['reviewedFunctions']['totalCases']} string/integer cases")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
