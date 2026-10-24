# .NET / C# debugging

Open **Communications → .NET / C#** in DisasmStudio. This console uses the
bundled NetCoreDbg adapter to debug modern .NET/CoreCLR applications. It supports
launch, attach by PID, source breakpoints, pause, continue, step into/over/out,
threads, stack frames, scopes, variables, source preview and target output.

## Launch a program

1. Build the C# project in Debug configuration with portable PDB symbols.
2. Select **Launch**, enter the target `.dll` or managed executable and its
   working directory. Enter each command-line argument on a separate line.
3. Add a breakpoint using the source file's full path and one-based line number.
4. Choose **Launch managed program**. Check the breakpoint's verified status;
   rejected or unresolved breakpoints retain the adapter's diagnostic.
5. At a pause, select a thread and stack frame to inspect source, scopes and
   typed variable values. Use the console's execution controls to continue
   or step.

Leave the adapter override empty to use the embedded adapter. A custom
NetCoreDbg executable may be selected explicitly. The target's compatible
.NET runtime must be installed; the app does not install an SDK or runtime.
Matching PDBs and source files are needed for reliable source stepping.

## Attach and session ownership

Choose **Attach to PID** for an already running CoreCLR process.
**Disconnect** releases an attached process and leaves it running.
For a process launched by this adapter, **End launched target** ends the
process. Closing DisasmStudio also ends a target launched by this adapter.
NetCoreDbg's launch session does not provide reliable detach-and-keep-running
behavior, so the app refuses that operation.

Native, JVM and managed debug sessions retain distinct state and execution
controls. The UI refuses competing native/managed attachment workflows.
Inspection handles carry their session and pause identity; a result from an
earlier pause cannot control a later pause. Adapter errors, process exits,
unverified breakpoints and incomplete inspection are visible.

This integration does not add managed assembly decompilation, classic
.NET Framework support, or mixed native/managed stepping.

## Build and implementation

- `tools/prepare_managed_debugger.ps1` prepares the pinned official NetCoreDbg
  `3.2.0-1092` Windows x64 archive. It verifies SHA-256 before generating
  `ManagedDebuggerResource.rc`.
- The application embeds the adapter and its required DLLs and license texts.
  `ManagedDebuggerPackage` extracts only the fixed resource inventory into
  a private, randomly named per-user directory on first use. No adapter
  download occurs when debugging. Normal shutdown removes those files;
  an abnormal process exit can leave that private directory behind.
- `DapProtocol` handles bounded DAP framing. `ManagedDebugger` owns the adapter
  process, bounded command queues, pipe I/O and immutable state publication
  off the render thread.
- `tests/verify_managed_debugger_resource.ps1` checks the embedded resource
  hashes against the pinned package. `managed_debugger_test` checks protocol,
  quoting and stale request handling. `run_managed_debugger_test.ps1` builds
  and debugs the owned .NET 8 fixture.

Upstream: [NetCoreDbg](https://github.com/Samsung/netcoredbg).
