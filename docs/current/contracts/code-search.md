# Code text-search observations

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## Text-search observation ownership

- Code Text Search captures its initiating FILE/LIVE mode, document/image generation and byte revision,
  complete decoder configuration and request ID; LIVE also captures one debugger target. Region result,
  masked read prefix, decoded result, label and navigation adoption must still match that owner. Stale LIVE
  results cannot fall back to FILE bytes. Unrelated attachment cannot convert FILE search to LIVE.
- Preserve LIVE limits of 64 MiB executable scope, 256 KiB read chunks plus 16-byte lookahead,
  8,192 decoded instructions and four read attempts per frame, and 4,000 hits. Clip before label reads.
  Incomplete enumeration, skipped/protected ranges, short reads and unreadable bytes remain visible.
  The shared bounded chunk consumer decodes only returned bytes; zero-byte failure spends the attempt
  budget, while genuine zero values and VA zero remain valid. Context navigation retains the opening
  request/address and revalidates it. A running-process observation is not an immutable mapping snapshot
  and grants no write authority. Never display unknown bytes as zero. Unpack observations remain separate work.

## Code text search

Follow [text-search observation ownership](#text-search-observation-ownership) for mode/target identity, bounds, context-menu adoption, validity and mutation limits.

- Keep Cancel available and show a visible reason when stale results retire.

