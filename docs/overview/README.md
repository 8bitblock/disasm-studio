# Technical overview chapters

Edit the relevant chapter here. Run `./tools/maintain_docs.ps1` from the repository
root to regenerate [PROJECT_OVERVIEW.md](../PROJECT_OVERVIEW.md); do not edit that
generated file directly. `./tools/maintain_docs.ps1 -Check` detects drift.

These are detailed descriptive tours. [Current instructions](../../AGENTS.md) and
[topic contracts](../current/INDEX.md) govern implementation work when an older
tour describes superseded behavior. Read only the chapter needed for the task.

| Chapter | Topic |
|---|---|
| [00](00_front.md) | Purpose and capabilities |
| [01](01_architecture.md) | Application shell and service ownership |
| [02](02_disasm.md) | Decoders and assembler |
| [03](03_loaders.md) | Binary formats and addresses |
| [04](04_analysis.md) | Discovery, analysis and evidence |
| [05](05_decompiler.md) | Decompiler and data flow |
| [06](06_debugger.md) | Live debugger |
| [07](07_binaryview.md) | Binary View |
| [08](08_tabs.md) | Other feature pages |
| [09](09_persistence.md) | Persistence and exports |
| [10](10_ui.md) | UI, themes and fonts |
| [12](12_build.md) | Build and verification |
| [13](13_appendix.md) | Source map, limitations and roadmap |

The numbering preserves the existing chapter names; chapter 11 does not exist.
