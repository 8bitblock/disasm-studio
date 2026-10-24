# Function behavior and guided discovery

Function names are evidence-backed guesses. An entity name and an operation are
separate facts: a string such as `ZenBall` does not, by itself, identify the
function which sets or increments its counter. The behavior report retains the
field, relevant instructions, and the relationship used to propose a name.

## Static investigation

Start **Discover behavior** from Binary View, a Functions or Strings context
menu, a Memory Tools value, or Ctrl+K. Investigate a selected function or a short
optional entity query, separately from the action description. Results link the
subject evidence to individual reads and writes,
and from those instructions to their owning functions.

- `setter` describes assignment to an identified field.
- `increment` and `decrement` require a same-field read/modify/write with a
  supported positive or negative delta.
- `adjust` describes a delta whose sign can vary, including argument-driven
  ball-count routines that both award and consume balls.
- Sampled activity remains an action-associated candidate until other evidence
  identifies what the function actually changes.

Fields retain object provenance, width, displacement, and affine index terms.
`counter[player]` is a field family; a watched address is one concrete element
in one live process. Equal offsets on unrelated objects are not aliases.
Analysis uses decoder effects and checked argument/stack provenance, and stops
at unresolved joins and calls. The default targeted search is bounded to 48
functions and two direct-call hops. Partial scope stays visible.

Declared object symbols with exact scalar extents, analyst integer/enum globals,
and scalar members of FILE-backed structures can
supply exact field labels. Anonymous heap objects require separate evidence.
The live workflow retains a labeled indexed element as a historical observation
with its observed address calculation; it does not apply that label to every
member of the decoded field family. Explicit analyst family labels are separate.

Supported suggestions appear as guesses in the normal function-name views.
**Why this name** exposes the evidence. **Accept/Edit name** saves an ordinary
analyst rename. Existing analyst names and authoritative symbols win. Inferred
names never become input evidence for additional guesses.

## Guided live recording

Describe an action, record a five-second baseline of normal activity after the
countdown, then record a 15-second action window while performing it. Repeat
the pair to compare trials. ETW is the default collector; failure is shown with
an explicit compatibility-collection option. Another active Prism recording is
not interrupted.

The comparison normalizes sampled activity for duration and reported stack
coverage. It cannot recover exact call order or guarantee that a short call was
sampled. Use Memory Tools to refine increased/decreased/changed/unchanged or
exact-delta values when function activity alone does not isolate the target.

Focused tracing is explicit. Selected function entry, call, return and write
sites use the existing debugger event owner. Value watches share available
hardware slots with user breakpoints. The default bounds are 16 functions, 64
software sites, 4,096 events and 30 seconds. Limits and unavailable observations
remain visible. User breakpoint hits still stop the process.

Hardware write exceptions report the PC after an instruction. They are shown
as observations, not an invented preceding writer. A verified software write
probe can collect before/after values around the exact instruction. Missing
reads stay unavailable. Register captures do not by themselves establish an ABI
argument or a domain meaning.

Live evidence belongs to the exact process creation identity, debugger session,
module incarnation, and analyzed image. Switching images, detaching or changing
the relevant code retires it. No game code is invoked to reproduce an action;
the user performs the action. Accepted function names persist through the
existing project format; live captures and heap addresses do not.

## Verification

The implementation's focused tests cover static evidence, worker caching,
sampled correlation, debugger ownership and UI integration. Actual build and
test results for this change are recorded in `additions.md` after execution.

`tools/behavior_probe.cpp` is a read-only diagnostic that runs normal function
discovery, xrefs and behavior analysis on a supplied native image. Its inputs are
the image path, an entity query and an optional function address. It contains no
Peggle-specific names, addresses, signatures or layouts. Existing Peggle helper
documentation is validation ground truth, not an analyzer input.

### September 24 validation

- Static fixtures passed for real Zydis x86/x64 operands, default versus thread
  segments, assignments versus same-value arithmetic, signed adjustments,
  distinct indexed objects, exact/ambiguous argument bindings, getter summaries,
  unknown callees, external exits, incomplete writes, budget truncation, and
  signed versus unsigned index extensions. Final evidence fixture artifacts:
  `build/Tests/behavior_evidence_final/20260924T092521842Z-e854e54a93554ba08909c1b6f4a0de3c`.
- Function naming and pipeline fixtures passed. The existing synthetic naming
  benchmark processed 16,384 duplicate naming functions in 106.337 ms and its
  thunk chain in 27.657 ms on this host. These are naming benchmark timings,
  not gameplay or capture-overhead measurements.
- Worker/cache, typed-symbol authority, live-cache exclusion, cancellation,
  String Action Trace, DataFlow, normalized IR, and activity-comparison fixtures
  passed. Artifacts are under `build/Tests/behavior-discovery`.
- Final Release x64 and embedded helper verification passed; the five-second
  startup smoke passed. Logs: `build/Tests/behavior-discovery/release-ui-verified.log`
  and `build/Tests/behavior-discovery/smoke-final.log`.
- All three production-object UI suites passed with zero failures in
  `build/Tests/behavior-discovery/20260924T093336029Z-3b639f49cedb44aba13066681f7a5211`.
  Each suite's 137 objects were hash-compared with the final Release objects:
  zero mismatches. Live scrolling and patch restoration were enabled. Native
  Light/Midnight compact and desktop captures were inspected under
  `build/Tests/behavior-discovery/captures`. The checks include actual name
  acceptance, save/load/reopen, authoritative-name precedence and type/image
  retirement. Test persistence profiles now use shorter isolated paths so
  atomic-save scratch filenames do not exceed Windows' path limit.
- Full required-live x64, WOW64 and Authorization Watch suites passed under
  `build/Tests/results` in runs beginning `20260924T091612073Z`,
  `20260924T091627117Z`, and `20260924T091719836Z`. After the final independent
  register-validity flag was added, focused x64/WOW64 and pure capture checks
  passed in the three runs beginning `20260924T092537`. Controlled captures
  recorded 40 events in 78 ms on x64 and 32 events in 140 ms on WOW64; hardware
  observations correctly retained incomplete writer attribution.
- The generic recovered-image probe discovered 6,074 functions and 121,528
  references. Its bounded `ZenBall` investigation inspected 48 functions,
  retained 974 operations and four subject relationships, and suggested
  `Zen_Ball_handler` in 1.607 seconds. It independently distinguished the Zen
  Ball field at object offset `0x20C` from Fireball at `0x234`, sharing the proved
  player-index load at `0x128`. Those offsets are results, not analyzer inputs.
  The report remains partial: a second string reference lacks an unambiguous
  discovered function owner, and a dedicated setter was not proved. See
  `build/Tests/behavior-probe/run.log`.
- A broader `Ball` query inspected 48 functions and retained 1,760 operations
  in 3.674 seconds. It returned broad Zen Ball/Fireball handler candidates,
  without establishing the ordinary ball-count adjustment routine within that
  bounded scope. This is a case for a narrower selected function or guided
  value discovery, not an automatic increment claim. Its separate diagnostic
  is `build/Tests/behavior-probe/ball.log`.

Ordinary Peggle ball/Zen gameplay recordings and a comparison of capture
overhead with ordinary gameplay have not been performed. The game was not
running during verification. Controlled native fixtures and FILE-only recovered
image analysis do not substitute for that interactive acceptance step.
