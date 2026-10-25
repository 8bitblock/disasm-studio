# Function names and backtrace

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## function-name accuracy and backtrace

- FunctionNamer uses exact decoration-normalized API families and bounded entry-reachable evidence clipped at the next known function. Partial bodies cannot support narrow complete-operation claims. Preserve authoritative flow, delay slots, accumulator width/clobber guards, analyst/export names, cancellation and deterministic deduplication.
- Scalar leaf names require complete bounded getter/store/predicate evidence, exact return widths and no unmodeled side effects. Field offsets describe storage, not shared object identities or game meaning. State notes preserve exact zero/one/mask distinctions and same-block load/flag provenance; after register overwrites, describe the earlier compared value. Keep unresolved branch fallbacks and exact API comparison contracts. See [state names and comments](../../STATE_NAMES_AND_COMMENTS.md) and `state_semantics_pipeline_test`.
- Call Stack is reachable through Debug/More/Ctrl+K Backtrace. Frame zero is the captured current context; older rows retain return continuations, pc-1 caller attribution and separately labelled possible CALL boundaries. Scanned stack values are explicit candidates, never an unwound caller chain.
- Refresh runs on the existing held debug-event worker. Exact session/thread/revision/module ownership, register/memory/module retirement and generation-checked publication prevent stale backtraces; browsing never executes or rewinds the target. Keep DbgHelp off the renderer and preserve FILE/LIVE navigation.
- See [FUNCTION_NAMES_AND_BACKTRACE.md](../../FUNCTION_NAMES_AND_BACKTRACE.md), backtrace_test, backtrace_ui_fixture.inc and the contained self-child DS_X64_BACKTRACE_ONLY regression.
