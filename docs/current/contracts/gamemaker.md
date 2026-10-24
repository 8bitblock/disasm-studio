# GameMaker instruction display

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## GameMaker instruction display

- GML instruction wording uses the display-only `Core/GmlInstructionText.h` helper. Assembly and Graph default to readable operations; the evidence inspector and tooltips retain full explanations and raw bytecode. Keep decoder mnemonics, operands, references, and flow authoritative for breakpoints/navigation. `.v` means a dynamic GameMaker value, `rem` is GML integer division, and unknown reference/stack identities stay unresolved. Explanations must not suppress or push ahead of destination links and analyst comments. See [GAMEMAKER_DEBUGGING.md](../../GAMEMAKER_DEBUGGING.md) and the decoder/production-object GML regressions.

## Numeric mutation ownership

- GML numeric edits use bounded identity-bound common-journal commands (16 requests;
  at most 128 value characters). Require the exact target/control/helper stop, thread
  incarnation, selected slot and snapshot revision. Prepare display storage and duplicate
  the original process handle before effects. Verify the complete tagged value, including
  metadata, and retain the original slot/handle until checked rollback or original-object
  exit. Admission and a successful write attempt are not verified completion.
