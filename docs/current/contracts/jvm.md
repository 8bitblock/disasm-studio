# JVM decoding and debugging

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## JVM decoding and debugging

- **Java .class loads use an identity mapping** (imageBase 0, every section's
  virtualAddress == rawOffset), so VA == file offset == what `JvmDisassembler` needs for its
  tableswitch/lookupswitch padding math (pad is relative to the METHOD CODE START — the bci —
  not the instruction address). The parsed `JvmClassFile` lives in `BinaryFile::javaClass()`
  (shared_ptr); `AttachJvmClass(dis, cf)` (declared in JvmDisassembler.h, safe no-op on other
  backends) wires it into the UI decoder (`rebuildDisassembler`) and the worker decoder
  (`AnalysisService::runJob`). FunctionAnalyzer seeds JVM functions straight from the method
  table (exact names/sizes; no x86 heuristics).
- **`Instruction` has two decoder-annotation channels**: `comment` (resolved constant-pool
  text, rendered as a `; ...` inline comment in static/live listings + CFG blocks) and
  `extraTargets` (in-encoding switch case targets; CFG links them as switch successors and
  the listing offers "Follow switch case"). x86/ARM backends leave both empty. CFG also
  treats `goto`/`goto_w` as unconditional.
- **JdwpClient threading**: one connection thread exclusively owns every Winsock call and
  processes attach, detach, and public RPC commands from a bounded-wait command queue. UI
  callers never close or access the socket; detach/dispose cancels queued requests and the
  owner performs shutdown. Event-driven follow-up RPCs use the owner's nested pump without
  deadlocking the queue. Live bytecode symbolication uses
  `ParseConstantPoolOnly` over the `ReferenceType::ConstantPool` reply (cp-only JvmClassFile,
  set `ok = true` manually).
