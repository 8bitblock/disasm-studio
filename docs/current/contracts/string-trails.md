# String action trails and evidence

Read only the sections needed for the change. [Task routes](../SOURCE_MAP.md) identify source owners and starting tests.

## String evidence and naming

- Strings now expose Trace related value changes through Core/StringActionTrace and Tabs/BinaryViewStringTrace. The shared analysis worker follows verified references, owned CFGs and bounded direct-call neighborhoods to typed arithmetic/stores, preserving producer/write addresses, candidate naming and explicit scope. LIVE starts require exact FILE-image mapping; result actions keep FILE provenance and recheck runtime mapping. Retire on image/analysis/index/session changes and do not let Retry restamp old string evidence into a replacement owner.
- FunctionNamer only adds message/action candidate names after stronger evidence. Direct stack/frame mechanics, unknown/clobbered register lineage, conflicting/negated wording, mutually exclusive paths and known noreturn continuations cannot support the new claims. Signed negative immediate arithmetic is classified by effect direction. A string such as added! cannot alone identify a points field. See [STRING_ACTION_TRACING.md](../../STRING_ACTION_TRACING.md).
