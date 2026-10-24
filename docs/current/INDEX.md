# Current engineering references

Start with [task routes](SOURCE_MAP.md): each row names source owners, semantic
contracts and starting tests. Read only the affected contracts. [AGENTS.md](../../AGENTS.md)
contains standing project rules; current source and current tests establish behavior.

## Core and document

[Loading](contracts/image-loading.md) · [Save ownership](contracts/document-save.md) ·
[Metadata and Types](contracts/analyst-metadata.md) · [Breakpoint/Watch intent](contracts/breakpoint-watch-intent.md) ·
[Overrides](contracts/document-overrides.md) · [Patches](contracts/patches.md) ·
[Owned images and workers](OWNERSHIP.md)

## Analysis and presentation

[Analysis/listing](contracts/analysis.md) · [Navigation](contracts/navigation.md) ·
[Decompiler semantics](contracts/decompiler-semantics.md) · [C/Python rendering](contracts/decompiler-presentation.md) ·
[Guided decompiler](contracts/guided-decompiler.md) · [Register origins](contracts/value-origins.md) ·
[String trails](contracts/string-trails.md) · [Function names/backtrace](contracts/backtrace.md)

## Native debugging and observation

[Execution/registers](contracts/native-execution.md) · [Breakpoints/wakes](contracts/native-breakpoints.md) ·
[Checked writes](contracts/native-memory.md) · [Live inspection](contracts/live-inspection.md) ·
[Code search](contracts/code-search.md) · [Scanner](contracts/scanner.md) ·
[Live exports](contracts/live-exports.md) · [Memory Tools](contracts/memory-tools.md) ·
[Tracing](contracts/tracing.md) · [Execution history](contracts/execution-history.md)

## Workbench and integrations

[Layout/theme/zoom](contracts/layout-theme.md) · [GML display](contracts/gamemaker.md) ·
[JVM](contracts/jvm.md) · [Build integration](contracts/build-workflows.md) ·
[Standalone experiments](contracts/standalone-tools.md)

## Further detail

[Validation](VALIDATION.md) retains suite prerequisites and affected-case selection.
[Detailed owners](SUBSYSTEM_OWNERS.md) and [capabilities](FEATURES.md) are optional discovery aids.
Feature usage/implementation guides remain linked from their semantic contracts;
[overview chapters](../overview/README.md) provide deeper descriptive tours.

[Core](CORE_CONTRACTS.md), [Workbench](WORKBENCH.md), and [Feature](FEATURE_CONTRACTS.md)
compatibility indexes preserve previous heading links. Their constraints now live in
the semantic files; do not copy new changes into each index. Complete earlier root
instructions remain unchanged in the [historical snapshot](../history/2026-09-25-context/README.md).
Current contracts take precedence over older tours. Historical validation is not a current pass.
