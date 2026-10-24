# Workbench build workflow

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Workbench build integration

- See [WORKBENCH_PROGRESS.md](../../WORKBENCH_PROGRESS.md) for the implemented scope, generated concept, verification and remaining architecture work. The optional `DsPowerShell` MSBuild property lets the build wrapper preserve its PowerShell Core host for resource verification.

## Feature regression references

- Implementation and verification details: [SEVEN_IMPROVEMENTS_IMPLEMENTATION.md](../../SEVEN_IMPROVEMENTS_IMPLEMENTATION.md); production-object regressions include `seven_improvements_fixture.inc`, `notes_editor_fixture.inc` and `value_origin_ui_fixture.inc`.
