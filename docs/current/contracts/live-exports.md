# Live export catalogue

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Live export catalogue

- `LiveExportService` captures document/image/full decoder, target, exact module
  base/size/load generation and memory revision. Typed prefix reads and parsing run off
  the UI thread; adoption and lookup revalidate the same owner without copying the module
  inventory. Unknown bytes never become table entries. Running observations are not atomic.
- Bound each parse to 100,000 names, 200,000 functions, 127 observed name bytes, 8,192 reads
  and 32 MiB attempted input. Catalogue entries and retained cache have separate 64 MiB
  bounds; pinned retired handles stay charged. Parsing also caps page buffers at 256 KiB
  and PE arrays at 1.4 MB. Queue 16 modules; failed/partial/budget results need
  explicit retry. Go adds at most 512 rows/256 KiB and visits 16 modules per frame, with
  120,000 total rows/64 MiB; retained FILE rows count and are never silently truncated.
  Ordinal-only unpack recovery retains its separate contract.
