# Live strings, symbols and stack observations

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Live observations and symbols

- Native pointer/string hints use `LiveTextInspection`: exact pause/full registers/native thread incarnation, document/image/decoder,
  mapped-image and ordered module-incarnation ownership, with bounded retained storage and capture work.
  Unknown/partial reads never become known-empty text. Each hit checks a nonblocking exact-pause memory
  observation; native writes, allocations, repair and GameMaker helper mutations retire prior hints.
  Full native context checks occur before/after capture and once per unchanged scope/frame. Rich symbols
  require a known nonzero allocation-free SymbolService identity stamp, exact module ownership and asynchronous lookup. Cached descriptions
  grant no action authority and cannot prove absence of external memory changes.
  RIP-row register strings use a separate kind in this same cache and 32-capture/frame
  budget: captured-target typed physical reads of at most 64 bytes, direct text only,
  and at most 24 displayed characters, without symbol or indirect-pointer expansion. Numeric token/alias formatting and the toggle
  remain unchanged. A stale tab document, unavailable ownership or ownership change during later operands
  retains numeric hints but drops all string suffixes for that line. Complete empty bytes remain distinct from
  unread/partial non-string data. Stack-specific ownership is defined [below](#stack-and-register-string-display).
- Passive writes use an original-handle PID/creation-time lease. Native debugger ownership blocks passive
  mutation of that same process while retaining passive reads; the user can select the debugger memory
  target for checked writes. The bounded registry releases unrelated identities during native I/O and
  retains exclusion through failed detach until cleanup is proved.
- **DbgHelp is process-global single-threaded.** The `SymbolService` worker owns the UI's static/live resolver
  (using a duplicated process handle), while the debugger thread owns its independent local-only unwind session.
  Every `Sym*`/`StackWalk64` call in either session takes `DbgHelpMutex()` (`Core/DbgHelpLock.h`); the render thread
  only enqueues symbol requests and polls immutable results.
- Symbol queue admission commits the pending identity and retained-byte charge only with the
  queued request; allocation failure rolls back pending identity. Nonblocking contention remains
  pending and permits bounded later-frame enrichment of already captured text, without repeating
  native reads. Enrichment requires the same native/document/module owner and a known symbol
  generation/revision; ownership or byte changes retire the capture. A symbol-only completion may
  retain explicitly pending fallbacks, while unrelated cached descriptions are invalidated.

## Stack and register-string display

RIP-row register strings use the [live-observation contract](#live-observations-and-symbols), including its shared budget, exact ownership, direct-text limits, unchanged numeric formatting and whole-line retirement.

- Native stack slots use `NativeStackObservation` and `BinaryViewStack`: fixed 128-row storage, checked typed 32/64-bit spans, exact document/image/decoder/module scope, pause/full registers, thread incarnation and memory revision. Stack and inspection incarnation fields must match; contradictory records refuse observation and action ownership. Unknown/partial reads cannot authorize Follow or edits; genuine zero remains known. The main stack surfaces and compact 12-slot register panel share per-frame limits of 32 reads, 65 full checks and 512 cheap probes; owner churn cannot reset budgets. Actions reread the complete displayed value and refuse changed originals. Compact popup Copy retains the opening displayed slot/value; Follow cannot acquire a replacement row after owner or original-value changes. Active inline editors remain in the clipper and scale to fit the full value. Dispatched write receipts/repair survive display-cache retirement and their own memory revision change. Existing backtrace computation remains separate.

