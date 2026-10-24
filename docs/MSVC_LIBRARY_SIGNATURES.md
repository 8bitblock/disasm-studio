# Verified Microsoft runtime signature corpus

- Added three exact Win64 function bodies to `src/Core/LibraryCodeMsvcCatalog.inc`: Microsoft Visual C++ runtime `memcmp`, and Microsoft Universal C Runtime `strlen` and `strcmp`. These are real installed static-library bodies, distinct from the independently authored canonical implementations.
- The observation establishes compatibility with these bytes. It does not prove that an analyzed program was produced by this compiler, SDK version or library vendor. The catalog's library/provenance labels state that limitation; `sourceHash` identifies the extracted reference object.
- Extraction used Microsoft's installed `lib.exe`; object identity, boundaries, symbols, relocation tables and disassembly were inspected with `dumpbin.exe`. All three function code sections have zero relocations. Branches remain internal, memory accesses use arguments/constants, and each complete body ends with a return. No wildcard masks are used.
- Reference objects retain internal alignment NOPs, every return arm, and bytes after early returns. Catalog lengths exclude the leading 16-byte object alignment prefix. `memcmp` starts at offset zero of its own COMDAT; the UCRT functions begin 16 bytes into their code section.
- The shipped `crt/src/x64/memcmp.asm` source corroborates the complete scalar routine and its internal branches. Installed `memcpy.asm` and `memset.asm` instead show CPU dispatch globals, out-of-body tables and helper contracts. Those main routines were deliberately excluded from this exact standalone-body corpus. No broad MSVC `memcpy` recognition is claimed.
- REA was attempted using the reverse-engineer-anything skill. Its `open_binary` rejected the `.lib` format and accepted the linked PE fixture. `analyze_function` reported `provider_unavailable`: Ghidra and IDA were unconfigured, and Hopper does not support this host. No REA disassembly or function-evidence claim is made; the observations above come from the installed Microsoft tools and local source. The REA session was closed.

| Routine | Installed source | Object file bytes | Length | Linked fixture VA |
| --- | --- | --- | ---: | --- |
| `memcmp` | MSVC `14.44.35207/lib/x64/libvcruntime.lib`, member ending `amd64/memcmp.obj` | `0x63C..0x702` inclusive | 199 | `0x180001010` |
| `strlen` | Windows SDK `10.0.26100.0/ucrt/x64/libucrt.lib`, member ending `amd64/strlen.obj` | `0x13C..0x1E3` inclusive | 168 | `0x1800010F0` |
| `strcmp` | Same UCRT archive, member ending `amd64/strcmp.obj` | `0x13C..0x1A2` inclusive | 103 | `0x1800011B0` |

- `libvcruntime.lib` SHA-256: `9784cc9f686de9d8537f23435357ca31bd223b7cc01e90511107b09f9b14d8be`.
- `libucrt.lib` SHA-256: `ea2ffa5d9b1ebc3fa76f34c364471750db8951b341dbccbc1bef628ef1a20e39`.
- `memcmp.obj` SHA-256: `8d3fa91ffeab4a0abb1ba71ab665526ee96ef1d3e03b532117cdbc9559f94ef3`.
- `strlen.obj` SHA-256: `a6e1067bfbe4075eaa190dbaae6edaaf14a183a158b0c83e86404e15895d8add`.
- `strcmp.obj` SHA-256: `207b1de6e5eb9ebe970a201cd45a0e66a8f1f1ded1dd82234289d305d78f6f33`.
- Installed `crt/src/x64/memcmp.asm` SHA-256: `8ad6affb65952255f84a2f6ba3fffa44c9197dfa31c4852f76d3b7a09732aa92`.

## Reproduction and validation

- Run `tests/verify_msvc_library_catalog.ps1` with the installed versions above. Optional `VisualStudioPath`, `ToolsetVersion`, `WindowsSdkVersion` and `OutputRoot` parameters select existing toolchains/output; the script installs nothing and does not modify installed files.
- The script extracts the three objects, retains metadata/disassembly, and links a DLL with no entry point, exports, COFF symbols or PDB. An independent map is retained outside the DLL for provenance. The fixture is never loaded or executed by that script.
- A verifier uses production `BinaryFile::runtimeFunctions()` to discover the three ranges from `.pdata` and production `BuiltinLibraryCodeCatalog()` to identify the complete FILE-backed bodies. It requires all three expected names, nonempty source hashes, zero exports and zero COFF symbols. A one-byte patch in each function must invalidate its exact match.
- This verification passed on October 14, 2026: three exact identifications and three patched-body rejections. Output is under `build/library-code-msvc/verification/`; the fixture SHA-256 is `c937ddde363df62bf48af3676bc93653cee80c496d4e3e243f2169a6461433fe`. `provenance.json` records the exact archive/member/object identities for each run.
- The matcher regression additionally executes these reference bodies as native Win64 code and verifies unsigned comparisons, equality, string lengths, unaligned pointers and word/block boundaries against the host library. Static identification and native semantic checks are separate checks; neither implies every MSVC runtime variant is supported.
