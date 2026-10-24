# Automatic analysis and native tracing

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Trace ownership and planning

- Trace requests wake the paused debug-event owner and drain before execution. Failed restoration retains physical trace ownership and a retryable Stop action, including across a failed restart. Traced image unloads retire address-only coverage.
- Concurrent one-shot INT3 events require exact per-thread queued-hit provenance and checked RIP rewind; a restored one-shot does not need a new TF step. Preserve pre-existing user stepping and report incomplete detach cleanup honestly.
- Trace planning uses independent decoder roots after invalid bytes: listing fallback alignment and inherited prefixes are presentation, not invisible-breakpoint authority. Candidate validation requires a proven decoded span. Keep per-frame work bounded and do not shade data, folded, provisional, or unavailable gaps as executed.
- App retains revision-aware trace snapshots. Unchanged refreshes must not copy/sort the 65,536-site report; sort changed reports outside the recording lock. See [AUTO_ANALYSIS_TRACING.md](../../AUTO_ANALYSIS_TRACING.md) and the production-object trace_workflow_fixture.inc regression.

## Observer command receipts

- Trace, Server Watch and Authorization Watch use bounded common-journal commands:
  one in-flight request per family. Admission, policy application, installed probe
  counts and verified restoration are distinct. A policy with zero installed probes
  is reported explicitly and may await later module discovery.
- UI actions carry the displayed session/control witness; FILE trace plans additionally
  retain the exact planned module incarnation. Validate at admission and native dispatch.
  Freeze Authorization plans independently of caller storage. Prepare replacement trace
  and Authorization maps/text before publishing a generation or replacing active state.
- Public ambient/fire-and-forget observer wrappers are removed. Authorization submission
  requires the expected nonzero control epoch. Native fixtures wait on the admitted ID's
  terminal receipt; timeout remains pending. Recovery retains the same receipt and refuses
  replacement until the original-byte obligation has been discharged.
- The serialized native event owner applies effects. Prepare ownership records before
  writes; unverified partial writes retain original-byte repair. Cancellation or retirement
  cannot release that debt. Failure holds the original event and retires pre-failure
  Continue authority until verified restoration or original-object exit.
