# Decompiler machine semantics and source maps

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Decompiler semantics and source maps

### Source identity

- **Decompiler output carries a per-line source map**: `DecompileWithMap` returns
  `DecompResult{text, lineVA}` (instruction VA per line in the legacy lift, block start in the deep
  data-flow path, 0 = synthetic). `Decompile()` is its `.text` forward — output must stay
  byte-identical; `decompiler_linemap_test` enforces the parallel-vectors invariant.

### Strict typed presentation

- Admitted Low C/Python presentation shares typed expressions. Register CMOV requires
  a local exact CMP/TEST flag producer and both incoming value identities; retain x64
  false-arm zero-extension, known preserved bits, conservative aliases and both source
  origins. TEST supports equality predicates here. Multi-byte x86 NOP operands describe
  an address encoding, not a memory read; contradictory effects force explicit fallback.
- Admitted Mid presentation proves closed acyclic sequential/nested regions with exact CFG/IR edges,
  incoming value IDs, disjoint arms and nearest common joins. Limits are eight decisions, nesting depth
  four, 128 blocks and 8,192 operations. Linear continuation uses a work loop; nesting alone consumes
  recursive depth. Each arm stops at its proved join, emits fresh parallel-safe Phi copies, and emits the
  common continuation once. Known width is the intersection of the incoming paths. Real scalar definitions
  require the exact instruction origin, width and output kind (`InstructionResult`, or `Predicated` for
  Select), without contradictory constant/Phi metadata; synthetic Phi copies have no instruction origin.
  A bounded single natural while/do loop additionally proves exact preheader/header/latch/backedge/exit,
  Phi and continuation ownership. High admits exact pure two-leaf AND/OR predicates with lazy order,
  scalar arms and a common continuation. The same 128-block/8,192-operation bounds apply. Nested or
  sequential loops, side exits, body branches, crossing/irreducible/open regions, multiway Phi joins,
  broader High restructuring, memory/calls/switches and unresolved effects leave this strict domain;
  explicit Mid/High then attempts the general typed route before semantic compatibility fallback.
- `DecompileOutput` is the shared immutable contract for the strict builder and C/Python
  writers. Direct source/value/callee/temporary IDs own emitted spans; an owned result
  bypasses lexical provenance reconstruction. Check model/input/output/storage/work
  limits and cancellation before copying or traversing; refusal preserves the prior result.
  General typed producers use the same direct-span output contract; unsupported semantic bindings
  retain whole-function Structurer compatibility.
- Keep it dependency-light: JSON and the decompiler/tech-scan are hand-rolled (no new vcpkg deps added for them).

## Workbench machine effects

- `InstructionSemantics.h` retains typed machine effects in DataFlow results. Preserve unknown-operation inputs, LOCK/REP semantics, authoritative FlowInfo targets and line maps in both decompiler modes. Authorization evidence with conflicting comparison/destination/completeness claims cannot become proven branch evidence.

## General typed producer migration

- `DataFlowTyped` captures general scalar/pair, memory/address, call and per-flag predicate
  producers at their semantic boundaries. Default explicit Mid/High x86/x64 output attempts
  this immutable model after strict admission refuses. LegacyOptions and Low keep their
  compatibility boundaries; unsupported local/type/prototype bindings still fall back explicitly.
- Preserve exact operation/value/source ownership, widths, unknown effects and memory versions.
  Validate public models before callbacks; duplicate memory effects and contradictory payloads
  refuse. Loads/stores retain address width and validate the complete byte span, including its
  final address. Keep actual-decoder segment/address evidence distinct from rendered operands.
- Call records retain target kind/validity, ABI, ordered argument snapshots, recovered stack/store
  witnesses, memory/flag transitions and unknown effects. Predicate consumers retain independent
  flag-producer identities and required bits; mixed or unknown flags do not become proved conditions.
  Shadow evaluation reads captured snapshots; it never invokes target calls or repeats native reads.
  Both lightweight and general call paths use authoritative decoder targets, including valid zero;
  contradictory legacy target fields remain evidence and cannot replace the authoritative value.
  Retained storage includes spare capacities of call arguments and flag dependencies.
- Independent generated C/Python scalar, pair/trap, memory access-order, address-boundary and call/predicate
  oracles complement the strict presentation corpus. A fixture declaration alone does not run
  generated-language oracles; record their actual execution separately.
- `DataFlowControl` records immutable roots/islands, exact edge validity, switch/default
  targets, transfer timing and predecessor-specific parallel Phi copies. Shared C/Python
  writers preserve VA zero, delay-slot predicate sampling and opaque-effect order.
  Unknown switch selectors remain recovered helper inputs with explicit incompleteness.
  Zero-width decoder special-register Phis retain opaque edge identity; scalar writers
  never invent widths or values for them. An exactly owned x86 return can account for
  its stack/IP control effects; unexplained effects and unknown memory address widths
  remain incomplete, including predicate memory writes.
  Control transport alone never promotes a recovered selector or effect to proof.
- `TryDecompileGeneralWithMap` builds the same immutable general presentation used by
  eligible default product/export output. Shared C/Python writers retain exact block/edge,
  Phi, predicate-time and source ownership; Python uses a typed dispatcher when needed.
  Supported ABI/prototype parameters, annotations and bounded pure forwarding bind value IDs.
  Captured address/symbol/literal displays and call names are direct comments alongside numeric
  semantics, not parsed replacement expressions. Warning prefixes survive rerendering with
  their synthetic source lines and shifted direct spans. Refusal preserves prior output.
- Bound eligible inputs before normalization; prepared IR reuse must retain exact invocation
  ownership and input checks. Resource exhaustion/cancellation must not restart compatibility
  output. Retained estimates include nested general models in every unannotated baseline.
  Existing independent oracles and the strict corpus remain required. Full removal of lexical
  compatibility and broader display parity remain backlog; validation status belongs to the ledger.
