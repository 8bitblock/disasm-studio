# Python pseudocode on a compiled C++ program

Tested 2026-10-12 with MSVC x64 v143 14.44.35207, C++20, `/Od /Ob0 /GS- /EHsc /MD /Zi`.
The input is `tests/fixtures/python_source_demo.cpp`, compiled into an actual PE
executable. Its native self-check passes: the greeting is
`this is some text for Oliver`, `sum_squares(5)` returns 55 and `count_spaces`
returns 3. Empty-input cases also pass.

The demonstration calls the production pipeline:
`BinaryFile -> Zydis -> DecompileRegion -> DecompileToPython`. Function names
come from PE exports. Function extents come from PE unwind metadata, except
the branchless `square` leaf, decoded through its first return within a bounded
window. The harness receives no original source, hand-written pseudo-C, PDB
types or local names. The PDB and map are build artifacts only.

The result is **not yet close enough to recovered Python source**:

- `square` becomes `def square(a1): return a1 * a1`; seven bounded arithmetic cases pass.
- The literal `"this is some text"` survives, but the literal-returning function
  retains stack-adjustment statements on an undefined `v1`.
- Both loops are structured as `while`, but spilled input arguments become
  undefined `local_3` references. Temporary/register assignments remain noisy.
- `std::string` construction, append, `c_str` and destruction remain native
  `sub_...` calls; the greeting's three input arguments also lose stack aliases.
- All five outputs parse with Python's AST parser. Four fail an unassisted call
  at undefined `v1`. Syntax success and complete CFG coverage do **not** prove
  equivalent executable Python.

These findings expose upstream lifting/data-flow and C++ object-recovery gaps.
The earlier display-transform tests only show that already-recovered declarations
can be rendered cleanly; they do not establish recovery from compiled C++.
No production-code repair was made during this demonstration.

## Reproduce

```powershell
tests/run_real_cpp_python_demo.ps1 -DependencyRoot <vcpkg-triplet-directory>
py tests/inspect_real_cpp_python_demo.py build/python-real-program/generated
```

The dependency directory contains `include/` and `lib/Zydis.lib`. The wrapper
compiles and executes the native sample, builds a harness against the current
production sources, and emits unedited `.py`, `.pseudo.c`, assembly and source
maps under `build/python-real-program/generated/`. `compiler.json`, build/run
logs and the executable hash are retained alongside them. `validation.json`
records syntax and observed execution failures; the inspection script's exit
code reports successful inspection, not semantic equivalence.

Observed native executable SHA256:
`60E36B856AB5FDB97583D8885B03A62D19A8A7EB95AEA722FECD57C60B45F9F6`.
Compiler/linker timestamps can change this hash on a rebuild.
