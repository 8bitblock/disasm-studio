# Native exclusive stepping — October 2026

## Cause and correction

The native WinINet regression stopped after successful send/read observations because its local responder peer began exiting while another debug event was held. Windows had not yet delivered the peer's exit event: its handle remained unsignaled and `GetExitCodeThread` still reported `STILL_ACTIVE`. `SuspendThread` failed with Win32 error 5, which also represents a genuine access denial on a live thread. Treating every error 5 as exit would permit unsafe execution.

`Core/DebuggerThreadControl.h` now retains the result of `NtSuspendThread`. Only the exact `STATUS_THREAD_IS_TERMINATING` (`0xC000004B`) identifies this terminal state. Microsoft's [NTSTATUS reference](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55) defines it as an attempted suspension of a thread that has begun termination. The debugger can step the event owner without acquiring a count on that terminal peer; the peer stays in the normal event inventory until its exit is delivered.

Successful suspensions still acquire exactly one debugger-owned count in the preallocated ledger. A terminal result acquires and releases none. Access denial, invalid handles, suspend-count exhaustion, and every other error retain the existing refusal, paused state, verified temporary-breakpoint cleanup, and owned-count cleanup. Diagnostics include the native status alongside the mapped Win32 error. If the native export is unavailable, the adapter uses `SuspendThread` and preserves the original conservative refusal behavior.

No timeout, existing assertion, target/thread/session ownership check, or stepping safeguard was relaxed.

## Regression workflow

- `debugger_thread_control_test` uses a thread in its own test process to distinguish live access denial, invalid handles, a real acquired count on top of an external count, a saturated live count, and a completed terminal thread. It verifies count preservation and the exact native statuses.
- `x64_debug_test` launches a contained fixture with a dedicated lock-free peer. With the owner's CALL breakpoint held, the fixture terminates only that peer, verifies the unsignaled/`STILL_ACTIVE`/error-5 window, and requires checked RunTo to reach the continuation. It verifies rearmed breakpoint bytes, normal exit delivery, and successful child termination.
- The second contained case fills the live peer's kernel suspend count. Checked RunTo must report the peer-suspension refusal with unchanged owner and RIP, cancel the armed request, and restore the temporary continuation byte. Releasing the first external count must return 127; every external count is then released before a successful checked retry.
- Both cases run by default in the native suite. `DS_X64_EXCLUSIVE_PEER_ONLY=1` selects them for diagnosis; it is unset for the complete native and declared-suite runs. The new adapter test is part of the declared suite, bringing its inventory to 150.

## Evidence

- The original failing peer's raw suspend status was `0xC000004B`, despite its Win32 exit query still returning `STILL_ACTIVE`: `build/network-diag-100948761/thread-probe-run/run.log`. A separate held-event probe reproduced the same window and subsequent exit delivery in `build/network-diag-100948761/held-exit-probe.log`.
- The focused adapter test passed: `build/native-peer-fix-focused/20261015T103049144Z-20171f2bd1d04671b02ef12cf5ec704f/summary.json`.
- Both contained production-debugger regressions passed: `build/test-results/20261015T103333487Z-268a5074679f49268d6f6f88929538e2/x64_debug_test/run.log`.
- The complete default native x64 fixture passed, including the original local-loopback WinINet observations, software/hardware breakpoints, multithread stepping, execution history, detach recovery, backtrace, and both new peer cases: `build/test-results/20261015T103533761Z-04a05b82d4a749eb86606e047e8522af/x64_debug_test/run.log`.
- Release x64 and embedded-helper verification passed with VS 2022 Professional / v143 14.44.35207: `build/native-peer-fix-build.log`.
- The Release executable SHA256 is `FFA8542BBE5F633E9310412751A9370702C20AB97893C0CD5C5FE0DACC48E359`. Its isolated five-second startup smoke passed with separate settings/cache/temp directories: `build/native-peer-fix-smoke/run.log`.
- The complete declared suite passed **150/150**, with **0 failures, 0 not run, and 0 excluded**. Required native live checks, `DS_LIVE_SCROLL_TEST=1`, and live patch restoration were enabled. The x64 and WOW64 debugger suites and all three production UI suites passed. Summary: `build/native-peer-fix-full/20261015T103229215Z-15413994e6c545f1b8386a4de24a6436/summary.json`; combined output: `build/native-peer-fix-full.log`.
- Each production UI suite's 129 snapshotted object hashes matches the verified Release build. Source and executable hashes remained unchanged during final verification. The run directory retains `candidate-hashes.json` and `integration-hashes.json`.
- Eighteen fresh hardware DX11 captures were reviewed under `build/native-peer-fix-captures/`: Light/Midnight compact and desktop listings, saved FILE references, 100%/100%-DPI, 150%/100%-DPI, 75%/200%-DPI and 90%/150%-DPI cases, both themes' paused shell at 820/1440/1920 widths, and combined Midnight shell at 900/1440. Selected instructions and destinations remain visible, and Step controls retain their designs without overlap. These are authored fixture captures; no interactive user target was modified.
- Final `git diff --check` passed.
