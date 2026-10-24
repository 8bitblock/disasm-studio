# Navigation and live browsing

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Navigation and reference ownership

- New cross-tab "go to an address": use `AppContext::gotoAddress(ImageVA)`,
  `gotoFileOffset(FileOffset)` or `gotoAddressLive(RuntimeVA, DebugTargetIdentity)`;
  Binary View consumes the typed `requestedGoto` location.
- **Investigation navigation and actions**: Binary View uses document-owned `DocumentNavigation` (512-entry stacks), explicit FILE VA/FILE offset/LIVE locations, representation-aware restoration, and selected-source anchors. UI navigation entrypoints take `ImageVA`, `FileOffset` or `RuntimeVA` with an explicit debugger owner; cross-tab requests retain one typed `DocumentLocation`. An image-address request cannot become LIVE because of the selected view. Rejected LIVE owners leave cursor/history unchanged; retained results pass their captured owner. A known paused instruction at zero remains navigable. Goto surfaces share strict parsing and identity-bound asynchronous symbol completion. Explicit references pin the existing nonmodal Xrefs panel; hits retire on image/epoch/decoder/classification or live-owner changes. Context actions capture document, image, full decoder, source granularity and live ownership; use `navigateToStaticView` for an explicit FILE handoff, because `gotoStatic` deliberately preserves the existing representation and translates only through a verified module. Patch preview/Copy/Apply share effective padded bytes and retain outcome details.
- **Reference analysis scope**: `Core/InstructionReference.h` owns typed-first reference helpers (`Tabs/DataRef.h` is a compatibility include). Unresolved typed/FS/GS memory references cannot fall through to display-text guesses; LEA remains address generation. Static xrefs plan Code/Unknown executable ranges around data islands, share analyst overrides with Cortex, and carry worker-stamped image/decoder/override/classification identities. Validate these before UI adoption; a matching image epoch alone is insufficient. Assembly tables explicitly opt into ImGui table settings despite the fixed shell's `NoSavedSettings` window flag.

## Navigation and workbench layout

- Static function lists share `Core/FunctionFilter.h`: case-insensitive names/hex addresses, AND terms, exclusions, and quoted phrases. `BinaryViewWorkflow.cpp` retains results by exact function/name generations and provides explicit FILE Assembly/Pseudocode/Graph/reference handoffs. Cursor-following Xrefs caches groups and edge counts by image/publication/signature, supports distant owned chunks, and exposes retry for exhausted work. Function naming streams one bounded decoded body and observes worker cancellation. See [STATIC_DISASSEMBLY_REVIEW.md](../../STATIC_DISASSEMBLY_REVIEW.md) for scope and verification.
- The approved native release layout keeps all feature tabs and Binary View representations, permanent Functions/Strings navigation, a central lower drawer and an independently collapsible evidence inspector. `navigatorOptionalMask` and `analysisQueueCollapsed` persist through Preferences; presets must not reset manual navigator choices. The direct Registers command must reopen the primary register drawer even from Focus code.

## Workflow presets and pins

- `Tabs/BinaryViewWorkflow.cpp` adds Analyze/Debug/Memory/Compare presets, a FILE/LIVE/FILE-offset breadcrumb and per-representation session pins. A representation change must preserve back/forward history; cursor selection and history restoration refresh active pins. Pins are not durable project state and retire with image/live ownership changes.

## Pinned FILE references

- Removed the 3,000-row pinned FILE-reference truncation; retain the immutable complete source list, clip display, and filter incrementally with publication/name/function/ownership invalidation.

## live instruction address navigation

- Fixed shared Binary View goto and Ctrl+G so bare numeric addresses follow the current FILE/LIVE view; explicit FILE:/VA:/LIVE: prefixes retain their meaning. The dedicated Live Assembly field uses the same routing.
- Added exact debugger-snapshot module+hex-offset navigation, including quoted names and full paths. Reject missing/ambiguous modules, unknown extents, offsets outside the module, overflow and WOW64 address truncation; failures preserve the cursor/history and never become fuzzy symbol lookups.
- Clarified that Memory Tools' Open in Live Assembly decodes the found storage bytes; accessing code requires its own instruction address. Direct scan-result read/write instruction capture remains unimplemented. See [LIVE_ADDRESS_NAVIGATION.md](../../LIVE_ADDRESS_NAVIGATION.md) and navigation_workflow_fixture.inc.

## continuous live assembly browsing

- Live Assembly retains its committed window start across idle frames and refreshes; never reapply a function-start alignment hint on the frame after an earlier refill, because it can undo backward progress after a string-reference jump.
- Edge refills preserve an overlapping row's vertical position and only commit directional progress. Manual scrolling releases Follow RIP, explicit navigation resets centering, and failed edge reads preserve the last useful extent. Keep target/session ownership, selected addresses and history independent of viewport movement.
- See [LIVE_ASSEMBLY_SCROLLING.md](../../LIVE_ASSEMBLY_SCROLLING.md) and the opt-in contained-child live_scroll_fixture.inc production regression.

## Live instruction checkpoints

- Live Assembly permits repeated earlier/later browsing through contiguous readable memory. Preserve committed instruction checkpoints through ambiguous x86 prefix bytes and content refreshes; continuously held scrollbar and arrow-key input must keep refilling the bounded window without changing selection/history. Real unreadable boundaries retain the useful current rows. See [LIVE_ASSEMBLY_SCROLLING.md](../../LIVE_ASSEMBLY_SCROLLING.md) and the contained long-distance live_scroll_fixture.inc.
