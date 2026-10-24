# Context measurements

`tools/measure_context_routes.ps1` measures declared unique document ranges and
whole selected files, in normalized UTF-8 bytes and lines. It checks every route
with and without ownership against the 32 KiB dependency budget. These measures
describe retrieval scope; they are not model-token counts.

`tools/measure_task_usage.py` separately reads explicitly selected calls in local
session telemetry. A JSON plan supplies `session`, exact `call_id`, canonical
`task` and a description of the actual batched `scope` for each sample. Run:

```powershell
python -X utf8 tools/measure_task_usage.py build/Tests/context-observed-20260928/plan.json --output build/Tests/context-observed-20260928/new-observation.json
python -X utf8 tests/context_usage_test.py
```

The output records a bounded session-prefix hash, record locations, tool-output
hash/bytes and the next per-response usage record. It exports no command, prompt,
reasoning or result text. Existing receipts are never overwritten. Missing or
duplicate identities, inconsistent/unknown usage, corrupted complete records,
intervening compaction and turn boundaries refuse the observation. A partially
written final JSONL line is excluded and counted. Cumulative token events are
not summed or differenced.

## Observed task sample

The 2026-09-28 continuation contains these three real, explicitly selected reads.
They were selected to cover native read ownership, parser work and triage work;
they are an uncontrolled convenience sample, not an experiment comparing routes.
The receipt and exact call IDs are in
`build/Tests/context-observed-20260928/observed-usage-v2.json`.

| Actual task read | Recorded result bytes | Following response input tokens | Included cached input | Response output tokens |
|---|---:|---:|---:|---:|
| Native-read route/contracts, staged inventory and progress | 26,575 | 59,174 | 52,096 | 305 |
| Loader route/contracts/ownership, source discovery and checkpoint check | 36,348 | 60,858 | 60,032 | 169 |
| Triage route/contracts/ownership with root omission and source discovery | 32,553 | 217,425 | 209,152 | 251 |

Each result includes other work in the same tool batch. The following response
also includes system instructions, conversation history, source reads, tool
envelopes and cached context replay. The triage sample's larger input illustrates
why response input cannot be attributed to the selected route. Output reasoning
is already included in output tokens. No before/after saving percentage, price,
billing total or estimate of tokens belonging to an individual file is inferred.

For another observation, use a new plan and receipt with the actual call IDs and
accurate scope. Preserve the source session prefix long enough to reproduce the
receipt; later session growth does not invalidate its earlier prefix hash. A
claim that a route reduces tokens would require a separately designed comparison.
