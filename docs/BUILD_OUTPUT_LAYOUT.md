# Build output layout

Application builds and test artifacts have separate directories under `build`:

```text
build/
  Release/             Release application and its build companions
  Debug/               Debug application, when built
  Tests/               Test runs, captures, baselines, logs and scratch artifacts
    results/           Default destination for new manifest test runs
    test-results/      Preserved manifest results from before the migration
    configurations/    Preserved named candidate/verification builds
  int/x64/<Config>/    Compiler and linker intermediates
  peggle_*/            Existing standalone tool outputs, at their original paths
```

Run the application from `build/Release/DisasmStudio.exe` or
`build/Debug/DisasmStudio.exe`. New verification runs should write beneath
`build/Tests`, including when selecting an explicit output directory. The
manifest runner's default is `build/Tests/results`. `build/int` remains the
source of production objects for the native integration harness.

The September 2026 reorganization retained existing artifacts using this mapping:

| Previous location | Current location |
| --- | --- |
| `build/x64/Release/` | `build/Release/` |
| `build/x64/Debug/`, if present | `build/Debug/` |
| `build/x64/<other configuration>/` | `build/Tests/configurations/<other configuration>/` |
| `build/test-results/` | `build/Tests/test-results/` |
| Other test/capture/baseline directories at `build/<name>/` | `build/Tests/<name>/` |
| Loose verification logs, scripts and scratch files at `build/<name>` | `build/Tests/<name>` |

Historical reports and the contents of old logs retain the paths recorded when
they were produced. Apply the mapping above when following those references;
they do not describe the destination for a new run. In particular, the preserved
`test-results` directory is distinct from the new `results` default. Build
artifacts are local and ignored by Git, so a historical reference does not
guarantee that its artifact exists in every checkout.

The existing `peggle_*` tool directories and `build/int` retain their locations.
Moving verification artifacts does not change application project sidecars or
user binaries.
