#pragma once
#include "LiveListingStorage.h"
namespace ds {
// All native reads/alignment/decoding run inside this bounded computation. No
// mutable view container or shared decoder is borrowed by it.
LiveListingDelivery BuildLiveListing(const OwnedLiveListingRequest&,uint64_t token,
    const std::shared_ptr<LiveListingLease>&,IDisassembler&,
    const std::function<bool()>& cancelled,LiveListingLimits limits={});
// Inclusive envelope containing suffix probes, lookahead and final 4 KiB window.
bool LiveListingEnvelope(const LiveListingIntent&,const LiveListingWindow* previous,
                        RuntimeVA& start,uint32_t& bytes) noexcept;
} // namespace ds
