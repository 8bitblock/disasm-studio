# Recorded native execution history

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## recorded execution history

- Native Record runs the selected paused thread through bounded single stepping and retains ordered captured contexts/code bytes for Step Back inspection. This is independent of the one-shot Trace coverage map; never infer order from coverage counts or label historical browsing as target rollback.
- Execution history is session/thread-owned and retired on detach or replacement. Decode captured bytes, keep unknown reads explicit, preserve repeated RIPs and show the actual live stop separately. The final observed instruction has not necessarily executed. See [EXECUTION_HISTORY.md](../../EXECUTION_HISTORY.md).
