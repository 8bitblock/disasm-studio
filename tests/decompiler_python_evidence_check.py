"""Parse and execute Python emitted by decompiler_python_test's evidence fixture.

Usage: python tests/decompiler_python_evidence_check.py path/to/decompiler_python_test.exe
This executes only the synthetic fixture emitted by the test binary, never a target.
"""

import ast
from pathlib import Path
import subprocess
import sys


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Expected the path to decompiler_python_test.exe")
    binary = Path(sys.argv[1]).resolve(strict=True)
    source = subprocess.check_output(
        [str(binary), "--emit-evidence-fixture"], text=True, encoding="utf-8"
    )
    tree = ast.parse(source, filename="generated_evidence.py")
    plain = subprocess.check_output(
        [str(binary), "--emit-evidence-plain-fixture"], text=True, encoding="utf-8"
    )
    assert ast.dump(tree) == ast.dump(ast.parse(plain)), "Evidence changed Python operations"
    calls = []
    environment = {
        "u8": lambda value: value & 0xFF,
        "mem": {100: 0x123, 101: 0, 102: 7, 103: 200, 200: 0},
        "asm": lambda value: calls.append(("asm", value)),
        "goto_label": lambda value: calls.append(("direct", value)),
        "indirect_jump": lambda value: calls.append(("indirect", value)),
    }
    exec(compile(tree, "generated_evidence.py", "exec"), environment)

    assert environment["evidence_memory"](100) == 0x23
    assert environment["mem"] == {
        100: 0x123, 101: 0x23, 102: (7 + 0x23) << 1, 103: 200, 200: 0x23
    }

    observed_strings = []
    assert environment["evidence_literals"](
        lambda value: value + 10, observed_strings.append
    ) == 17
    assert observed_strings == ["*(p) (uint8_t) __asm { cpuid } goto loc_AB"]

    environment["mem"][100] = 1
    values = []
    environment["evidence_loop"](100, values.append)
    assert values == [1, 2, 3]

    # These calls remain placeholders, not an implementation of Python goto.
    # Executing stubs verifies that explanatory comments do not suppress them.
    assert environment["evidence_unknown"](0) == 0
    assert calls == [("asm", "cpuid"), ("direct", "loc_10"), ("indirect", 0)]

    urls = []
    def consume_url(value):
        urls.append(value)
        return 41
    assert environment["evidence_comments"](consume_url) == 42
    assert urls == ["https://host/path/*literal*/"]

    assert "# observed load; evidence: reads native memory" in source
    assert "high-level effects unresolved" in source
    print("decompiler_python_evidence_check: parse and behavior checks passed")


if __name__ == "__main__":
    main()
