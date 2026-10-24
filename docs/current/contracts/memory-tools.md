# Memory Tools validity and coverage

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Memory values

- Memory Tools uses per-byte validity for page-boundary reads, bounded session-owned viewer history, keyboard/ASCII selection, explicit exact/AOB copying with manual wildcard marks, and a typed value preview. Cross-tab viewer/scan requests carry `RuntimeVA` and an explicit debugger target; admission and consumption reject missing or retired owners, while address zero remains valid. Behavior's stack fallback requires a captured valid pause. Selection/navigation retire write drafts. `Core/MemoryValueHint.h` and Binary View's Values toggle display decoder-width FILE/LIVE scalar observations; never infer dereferences from LEA/immediates or turn partial reads into zero. Cached LIVE values require `Debugger::memorySessionMatches` and expire after 250 ms. Assembly copying uses `Core/InstructionBytePattern.h` for decoder-accurate x86 wildcard masks and preserves disjoint selections as separate lines. See [MEMORY_VIEWER_VALUES_AND_COPY.md](../../MEMORY_VIEWER_VALUES_AND_COPY.md) and the production memory-viewer/value-hint fixtures.

## Region enumeration

- Added validity-bearing memory-region enumeration and carried incomplete coverage and query errors through Memory Tools scans, refinements and pointer results.

## Cross-reference coverage

- LiveScanService distinguishes successful xref jobs from complete search coverage: preserve partial hits, report capped bytes/ranges, short/unreadable reads and incomplete region inventories, and retain actual decoder errors. Never report zero hits as exhaustive when coverage is incomplete.
