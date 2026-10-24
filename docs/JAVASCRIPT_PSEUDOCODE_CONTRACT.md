# JavaScript pseudocode operations

The Sources view is a static reading aid. `complete` means the file was parsed
and its syntax translated without a reported unsupported node or budget stop.
It does **not** mean the output is a runnable Python port. There is no shipped
helper runtime, JavaScript evaluator or scripting/plugin API.

This document describes **Detailed Python**, retained unchanged as the Core
API default and available in the Sources selector. The UI defaults to
[Readable Python](READABLE_PYTHON_PSEUDOCODE.md), which deliberately uses familiar
Python notation for common operations and labels its JavaScript approximations.
It is not a replacement implementation of the detailed helper contract.

The compact detailed path keeps common statements close to source. The native
detailed AST path uses explicit operations where Python would change JavaScript
behavior:

| Operations | Meaning in the pseudocode |
| --- | --- |
| `js_undefined`, `js_hole`, `js_number`, `js_bigint`, `js_regexp` | Distinct JavaScript values, array holes, numeric spelling and regular expressions. |
| `js_add`, comparisons, bit and shift operations, `js_truthy` | JavaScript coercion, equality, integer widths and truthiness. Python operators are used only when their role is unambiguous. |
| `js_and`, `js_or`, `js_nullish`, `js_sequence` | Evaluate operand thunks in order, short-circuit as appropriate, and return the JavaScript operand value. |
| `js_ref`, `js_const_ref`, `js_property_ref`, `js_assign`, `js_update_ref` | Resolve the indicated binding or property, preserve read/write ordering and receiver identity, enforce readonly writes, and distinguish prefix/postfix values. |
| `js_call`, `js_call_method`, `js_new` | Resolve the callable/constructor before arguments; method calls preserve their original receiver. |
| `js_chain`, `js_chain_get`, `js_chain_call` | Propagate optional-chain short circuit through the chain; grouping terminates propagation. Keys and arguments stay lazy. |
| `js_destructure`, `js_bind`, `js_target`, `js_default` | Evaluate the right side before lazy pattern resolution, then bind targets in order with defaults, rest and iterator/property semantics. |
| `js_object`, `js_property`, `js_method`, spreads | Preserve construction order, computed-key conversion, methods/accessors and the special literal `__proto__` form. |
| `js_template`, `js_template_site`, `js_tagged_template` | Preserve cooked/raw segments, expression evaluation order and per-site tagged-template identity. |
| `js_function`, `js_environment`, `js_this`, `js_super` | Describe the source creation site's lexical environment, function flavor and receiver. Out-of-line Python bodies are indexed by exact source ranges. |
| `js_class`, class fields/methods, `js_private_key` | Describe inheritance, instance/static initialization, method kinds and private member identity. |
| `js_await`, generator/yield operations | Describe promise suspension and generator delegation. They require JavaScript completion semantics. |
| `js_throw`, `js_exception`, `js_switch_break`, label completion types | Distinguish catchable JavaScript values from internal switch/labeled transfers. Python `finally` structure places loop steps and conditions after cleanup. |
| Imports and exports | Describe module bindings and loading without resolving or running modules. |

Aliases keep distinct lexical bindings readable, including shadowed parameters,
locals and free names. They do not themselves allocate JavaScript environments.
Declaration instantiation/hoisting, temporal dead zones, per-iteration closure
cells, function activation, dynamic `with`/`eval` name resolution, JavaScript
promises, and generator completion cannot be reproduced by executing these
Python assignments directly. Generator suspension inside a lazy operation also
needs that execution model. These are runtime-model limitations, not claims
that the original program has those errors.

Source maps contain a line number and UTF-8 byte offset for each generated line.
The source line definition includes CRLF, CR, LF, U+2028 and U+2029; Python output
rows use emitted newlines. Function records additionally retain the exact
half-open source byte range and the generated definition's line range. A mapped
byte zero is valid; a zero source line marks synthetic output.

Verification checks actual production output: an independent Babel inventory
checks every function range; Python parsing and compilation check syntax; byte
and line maps are validated against the original package. Separate differential
tests execute only reviewed pure functions with narrowly scoped helper stubs.
Those tests do not establish runtime equivalence for Discord or another app.
