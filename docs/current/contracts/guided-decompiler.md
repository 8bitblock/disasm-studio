# Guided decompiler and value names

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Guided decompiler

- Guided mode is an optional remembered display preference, independent of C/Python and Low/Mid/High; do not rerun analysis for visibility changes. Keep the full displayed DecompResult, token/value bindings, all source origins and exact callee links.
- Value names belong to proved function-local lifetimes, never every occurrence of EAX/RAX. Preserve unknown joins, partial-write effects and exact source scope. Suggested names remain unaccepted; constants alone cannot identify health/gold.
- Project v6 retains valueAnnotations with exact function/definition/storage/width/fingerprint anchors and reads v1–v5. Retain unmatched names as inactive. SymbolLocal query-point evidence cannot establish a whole-function local lifetime.
- Admitted Low x64 scalar parameters bind exact external-entry IR values under Win64/SysV64 ABI ownership. Entry aliases include ordered canonical parameter types, widths and storage in their fingerprint; display-name changes do not change identity. Declared low bits do not prove upper register bits. Signature and synthetic initialization tokens bind directly to those values; initialization has no machine origin, and aliases name separate full-width storage. Unsupported parameter/type/local/control forms remain fallback, and unresolved merges cannot gain alias authority.
- Low byte/word and high-byte register writes require a fully defined preserved full-storage IR input and exact canonical slice identity. Direct C/Python rendering inserts only the written bits; MOVZX/MOVSX use exact source widths and x64 32-bit writes zero upper storage. Preserve separate input/output token identities. Unknown preserved bits remain fallback, and partial-write aliases remain conservative even when a later operation reads only the new byte.
- Low C/Python admits exact register-only two/three-operand IMUL at 16/32/64 bits. Incoming IR IDs,
  decoder widths/access and signed immediates remain authoritative; unsigned modular C arithmetic and
  Python masks represent the low product. Word writes require known preserved upper bits; x64 dword
  writes zero them. Retire all modified/undefined arithmetic flags and prior comparison facts. Implicit
  high:low products, memory operands, flag consumers and unresolved ownership remain explicit fallback.
- Branch comments share consumed-flag provenance and exact comparator contracts. Paired assembly uses retained worker instructions and clipped rows. Preserve source navigation at VA zero, byte-bounded caches and generation-safe publication after metadata changes.
- See [GUIDED_DECOMPILER.md](../../GUIDED_DECOMPILER.md) and the core, worker, persistence and production decompiler_guided_fixture.inc regressions. Append implemented fixes/additions as bullets in additions.md.
- Value copies retain separate identities with explicit input links. Refuse aliases for incoming definitions of unresolved merges and incomplete function ownership; the CFG must carry completeness before building guidance. Type memory names require exact-width Integer/Enum metadata, never a float/pointer/array reinterpretation.
- Metadata fingerprints are bounded per function, with separate global annotation/type identity. Keep valid navigation cache entries; retire generations for changed metadata, image ownership or fingerprint rollover. Name acceptance must verify that the exact alias actually applies before saving.
- RET has a logical ABI return-value input in normalized IR while its raw decoded machine effects stay unchanged. Unknown rendered uses must retire alias eligibility; renaming only a definition can otherwise leave stale return references.
- x86 cdecl/stdcall prototype names require exact entry-ESP offsets, observed widths and unambiguous frame state. Do not infer argument order from sparse reads, grant durable stack aliases, or turn pointer byte arithmetic into scaled typed-pointer arithmetic.
