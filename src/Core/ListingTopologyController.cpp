#include "ListingTopologyController.h"
#include "AddressTypes.h"
#include <algorithm>
#include <new>
#include <limits>

namespace ds {
namespace {
bool needsPrefix(const DecoderConfig& config) {
    return ListingArchNeedsPagePrefix(config.arch) ||
        ((config.arch == Arch::MIPS || config.arch == Arch::MIPS64) && config.features.mipsMicro);
}
const uint8_t* readBounded(const ListingTopologyAccess& access, uint64_t address, size_t cap, size_t& available) {
    available = 0;
    const uint8_t* bytes = access.read(address, cap, available);
    if (!bytes || available > cap) { available = 0; return nullptr; }
    return bytes;
}
constexpr size_t kCodePagePrefixSyncPages = 1;
constexpr size_t kTreeNodeAllowance = 5 * sizeof(void*) + kListingAllocationAllowance;
}


uint64_t ListingTopologyController::estimatedRows(const ListRow& page) const {
    if (page.type != ListingRowType::CodePage) return 1;
    uint64_t width = 3; // x86/x64: deliberately neutral scroll estimate
    switch (owner_.scope.decoder.arch) {
        case Arch::ARM: case Arch::ARM64: case Arch::MIPS: case Arch::MIPS64:
        case Arch::PPC: case Arch::PPC64: case Arch::RISCV32: case Arch::RISCV64:
        case Arch::GML:
            width = 4; break;
        case Arch::X86_16: case Arch::THUMB: case Arch::JVM:
            width = 2; break;
        default: break;
    }
    return std::max<uint64_t>(1, page.aux / width + (page.aux % width != 0));
}

void ListingTopologyController::invalidateMaterializedPage(size_t descriptorIndex) {
    const auto cached = codePageCache_.find(descriptorIndex);
    if (cached == codePageCache_.end()) return;
    codePageCache_.erase(cached);
    if (descriptorIndex >= listRows_.size()) return;

    const uint64_t estimate = estimatedRows(listRows_[descriptorIndex]);
    if (listingRowsIndex_.rows(descriptorIndex) != estimate) {
        listingWeightsChanged_ = true;
        if (listingViewportAnchorValid_) {
            listingAnchorVA_ = listingViewportAnchorVA_;
            listingAnchorPending_ = true;
        }
        updateWeight(descriptorIndex, estimate);
    }
}

void ListingTopologyController::invalidatePageRows(uint64_t address) {
    // User names are rendered dynamically, but adding/removing one can suppress or
    // restore the synthetic loc_ row at that address. Invalidate only its already
    // materialized page. Keep the exact virtual weight until rematerialization so a
    // rename cannot make the viewport jump to a coarse estimate; the ordinary
    // weight-change anchor corrects the possible one-row delta on the next draw.
    size_t owner = 0;
    if (!listingRowsIndex_.itemForAddress(address, owner) || owner >= listRows_.size() ||
        listRows_[owner].type != ListingRowType::CodePage)
        return;
    codePageCache_.erase(owner);
}

bool ListingTopologyController::resolvePrefix(const ListingTopologyAccess& access, size_t descriptorIndex) {
    if (descriptorIndex >= listRows_.size()) return false;
    const ListRow& target = listRows_[descriptorIndex];
    if (target.type != ListingRowType::CodePage) return false;

    if (owner_.scope.decoder.arch == Arch::GML && access.formatPrefix) {
        if (auto prefix = access.formatPrefix(target.addr, target.aux))
            return setPrefix(descriptorIndex, *prefix, false);
    }
    // A fixed-width ISA can establish a boundary from architectural alignment
    // alone. Variable-width streams (including microMIPS) must inherit their
    // prefix from an authoritative/reconciled root or an exact predecessor.
    if (!needsPrefix(owner_.scope.decoder)) {
        const size_t alignment = std::max<size_t>(
            1, ArchInstructionAlignment(owner_.scope.decoder));
        const uint64_t remainder = target.addr % alignment;
        uint64_t prefix = remainder ? alignment - remainder : 0;
        prefix = std::min<uint64_t>(prefix, target.aux);
        return setPrefix(descriptorIndex, static_cast<uint32_t>(prefix), false);
    }
    auto region = codePageRegionFirst_.find(target.codeRegion);
    if (region == codePageRegionFirst_.end() || region->second > descriptorIndex) return false;
    const size_t sectionFirst = region->second;
    const uint64_t sectionBase = listRows_[sectionFirst].addr;

    auto paintProvisional = [&]() {
        uint32_t estimatedSkip = 0;
        if (owner_.scope.decoder.arch != Arch::JVM) {
            const size_t backtrack = ListingArchMaxInstructionBytes(owner_.scope.decoder.arch);
            const size_t alignment = ArchInstructionAlignment(owner_.scope.decoder);
            const uint64_t sectionDelta = target.addr - sectionBase;
            const size_t back = (size_t)std::min<uint64_t>(sectionDelta, backtrack);
            if (back) {
                const uint64_t windowVA = target.addr - back;
                size_t available = 0;
                if (const uint8_t* window = readBounded(access, windowVA,
                        back + std::min(backtrack, decodeSpan(descriptorIndex, backtrack)), available)) {
                    estimatedSkip = EstimateListingPagePrefix(
                        window, available, windowVA, target.addr, backtrack,
                        *access.decoder, alignment).prefixSkip;
                }
            }
        }
        return setPrefix(descriptorIndex, estimatedSkip, true);
    };

    // Function discovery can publish before the worker's matching descriptor
    // topology. Never treat checkpoints rooted in those retained old rows as
    // proof for the new function set; bounded provisional painting keeps the
    // listing usable until the normalized replacement is adopted atomically.
    if (listingTopologyPending_)
        return codePageRootCheckpoints_.count(descriptorIndex) || paintProvisional();

    // An exact checkpoint is final. A provisional estimate is only a paint
    // fallback: revisit it on every visible/on-demand request so it can queue
    // once the four-job prefix window has capacity, or reconcile synchronously
    // after a nearer exact predecessor arrives.
    if (codePagePrefixSkip_.find(descriptorIndex) != codePagePrefixSkip_.end() &&
        !codePagePrefixEstimated_.count(descriptorIndex))
        return true;

    // Find the closest EXACT checkpoint established by an authoritative chunk
    // root or an exact predecessor decode. Provisional guesses are intentionally
    // skipped: they may paint rows, but can never become proof for another page.
    size_t cursor = 0;
    bool haveExactAnchor = false;
    auto known = codePagePrefixSkip_.upper_bound(descriptorIndex);
    while (known != codePagePrefixSkip_.begin()) {
        --known;
        if (known->first < sectionFirst) break;
        if (known->first < listRows_.size() &&
            listRows_[known->first].type == ListingRowType::CodePage &&
            listRows_[known->first].codeRegion == target.codeRegion &&
            !codePagePrefixEstimated_.count(known->first)) {
            cursor = known->first;
            haveExactAnchor = true;
            break;
        }
    }
    // An unrooted classifier/prologue island remains display-only. In particular,
    // do not dereference or silently invent a zero-prefix `sectionFirst` anchor.
    if (!haveExactAnchor) return paintProvisional();

    const size_t lookahead = ListingArchMaxInstructionBytes(owner_.scope.decoder.arch);
    // Only a genuinely near target may be propagated on the render thread.
    // Advancing one page per repaint for a far provisional target would quietly
    // become a linear section-front sweep. Nearer <=64 KiB work is queued below;
    // farther targets intentionally stay provisional.
    const size_t synchronousEnd = descriptorIndex - cursor <= kCodePagePrefixSyncPages
                                ? descriptorIndex : cursor;
    while (cursor < synchronousEnd) {
        const size_t next = cursor + 1;
        const ListRow& page = listRows_[cursor];
        if (next >= listRows_.size() || page.type != ListingRowType::CodePage ||
            listRows_[next].type != ListingRowType::CodePage ||
            page.codeRegion != target.codeRegion ||
            listRows_[next].codeRegion != target.codeRegion ||
            page.addr > UINT64_MAX - page.aux || listRows_[next].addr != page.addr + page.aux)
            return false;

        size_t available = 0;
        const uint8_t* bytes = readBounded(access, page.addr, decodeSpan(cursor, lookahead), available);
        if (!bytes || !available) return false;
        const size_t logical = (size_t)std::min<uint64_t>(available, page.aux);
        const uint32_t prefix = codePagePrefixSkip_.find(cursor)->second;
        const DecodedListingPage decoded = DecodeListingCodePage(
            bytes, available, page.addr, logical, prefix, lookahead, *access.decoder, limits_.pageBytes);
        if (decoded.storageLimitReached) return fail("Listing prefix decode exceeds the storage limit.");
        if (codePageRootCheckpoints_.count(next)) {
            // This page begins from an independent exact stream. It bounds the
            // predecessor walk even if the predecessor would cross the page with
            // a different continuation count.
            cursor = next;
            continue;
        }
        const bool reconcilesEstimate = codePagePrefixEstimated_.count(next) != 0;
        const auto nextKnown = codePagePrefixSkip_.find(next);
        if (reconcilesEstimate || nextKnown == codePagePrefixSkip_.end() ||
            nextKnown->second != decoded.nextPrefixSkip) {
            codePageCache_.erase(next);
            const uint64_t estimateRows = estimatedRows(listRows_[next]);
            if (listingRowsIndex_.rows(next) != estimateRows) listingWeightsChanged_ = true;
            updateWeight(next, estimateRows);
        }
        if (!setPrefix(next, decoded.nextPrefixSkip, false)) return false;
        cursor = next;
    }
    if (codePagePrefixSkip_.find(descriptorIndex) != codePagePrefixSkip_.end() &&
        !codePagePrefixEstimated_.count(descriptorIndex))
        return true;

    // Start from the closest exact instruction boundary. Exact background
    // preparation is allowed only inside a strict 64 KiB budget; farther random
    // access falls through to the constant-work local estimate below.
    const ListRow& provenPage = listRows_[cursor];
    const auto proven = codePagePrefixSkip_.find(cursor);
    if (proven == codePagePrefixSkip_.end() || codePagePrefixEstimated_.count(cursor))
        return paintProvisional();
    const uint32_t provenSkip = proven->second;
    uint64_t startVA = provenPage.addr;
    if (provenSkip > UINT64_MAX - startVA) return false;
    startVA += provenSkip;
    if (startVA > target.addr) {
        const uint64_t continued = startVA - target.addr;
        if (continued > UINT32_MAX) return false;
        return setPrefix(descriptorIndex, static_cast<uint32_t>(continued), false);
    }

    if (startVA == target.addr) {
        // The continuation from the earlier checkpoint ends exactly at this
        // page. The target therefore begins on a real instruction boundary;
        // carrying the earlier page's skip would hide valid target-page bytes.
        return setPrefix(descriptorIndex, 0, false);
    }

    const uint64_t exactDistance = target.addr - startVA;
    if (exactDistance <= kListingPrefixExactByteCap &&
        !codePagePrefixPending_.count(descriptorIndex) && codePagePrefixPending_.size() < 4) {
        if (ListingStorageAdd(retainedTopologyBytes(), sizeof(ListingPrefixTicket) * 5 + kTreeNodeAllowance) > limits_.topologyBytes)
            return fail("Listing prefix request retained storage limit reached.");
        if (nextRequestId_ == UINT64_MAX) return fail("Listing prefix request identity exhausted.");
        ListingPrefixTicket ticket{owner_, nextRequestId_++, listingLayoutRevision_,
            listingTopologyGeneration_, startVA, target.addr, sectionBase,
            exactDistance + std::min(lookahead, decodeSpan(descriptorIndex, lookahead))};
        outgoing_.reserve(4); // prepare before pending publication
        codePagePrefixPending_.emplace(descriptorIndex, ticket);
        outgoing_.push_back(ticket);
    }

    return paintProvisional();
}

const ListingTopologyController::CodePageCache* ListingTopologyController::materialize(
    const ListingTopologyAccess& access, size_t descriptorIndex) {
    if (descriptorIndex >= listRows_.size() || !access.decoder) return nullptr;
    const ListRow& descriptor = listRows_[descriptorIndex];
    if (descriptor.type != ListingRowType::CodePage || !descriptor.aux) return nullptr;

    const size_t lookahead = ListingArchMaxInstructionBytes(owner_.scope.decoder.arch);
    if (!resolvePrefix(access, descriptorIndex)) return nullptr;

    auto hit = codePageCache_.find(descriptorIndex);
    if (hit != codePageCache_.end()) {
        hit->second.lastUse = ++codePageUseClock_;
        return &hit->second;
    }

    size_t available = 0;
    const uint8_t* bytes = readBounded(access, descriptor.addr, decodeSpan(descriptorIndex, lookahead), available);
    if (!bytes || !available) return nullptr;
    const size_t limit = (size_t)std::min<uint64_t>(available, descriptor.aux);
    const size_t nextDescriptor = descriptorIndex + 1;
    const bool continuesCodeRegion = nextDescriptor < listRows_.size() &&
        listRows_[nextDescriptor].type == ListingRowType::CodePage &&
        listRows_[nextDescriptor].codeRegion == descriptor.codeRegion &&
        descriptor.addr <= UINT64_MAX - descriptor.aux &&
        listRows_[nextDescriptor].addr == descriptor.addr + descriptor.aux;
    // A classified data island is a hard decode boundary. Lookahead is permitted
    // only when the next bytes belong to the same contiguous code run.
    const size_t decodeAvailable = continuesCodeRegion ? available : limit;
    // Native instructions can begin in this page and end in the next. Give the
    // decoder bounded lookahead (x86's architectural maximum is 15 bytes) and
    // transfer ownership of the covered prefix to this page. JVM switch opcodes
    // can be longer, so allow a still-bounded 64 KiB lookahead there.
    CodePageCache page;
    DecodedListingPage decoded = DecodeListingCodePage(
        bytes, decodeAvailable, descriptor.addr, limit, codePagePrefixSkip_[descriptorIndex],
        lookahead, *access.decoder, limits_.pageBytes);
    if (decoded.storageLimitReached) {
        fail("Listing decoded page exceeds the storage limit."); return nullptr;
    }
    page.insns = std::move(decoded.instructions);
    page.boundaryExact = !listingTopologyPending_ && codePagePrefixEstimated_.count(descriptorIndex) == 0;

    // Propagate a cross-boundary instruction's covered bytes. If the next page was
    // already viewed under an unknown/older checkpoint, invalidate just that page;
    // it will rematerialize with the exact prefix suppressed.
    const uint32_t nextSkip = decoded.nextPrefixSkip;
    if (continuesCodeRegion) {
        auto known = codePagePrefixSkip_.find(nextDescriptor);
        const bool knownEstimated = codePagePrefixEstimated_.count(nextDescriptor) != 0;
        const bool nextEstimated = !page.boundaryExact;
        // A provisional stream can never overwrite a later exact checkpoint.
        // Nor may any predecessor overwrite an independent authoritative root.
        if (!codePageRootCheckpoints_.count(nextDescriptor) &&
            !(nextEstimated && known != codePagePrefixSkip_.end() && !knownEstimated) &&
            (known == codePagePrefixSkip_.end() || known->second != nextSkip ||
             knownEstimated != nextEstimated)) {
            // Reconciliation retires only provisional descendants. Independent
            // exact section/function checkpoints remain valid and bound the work.
            for (auto it = codePagePrefixSkip_.lower_bound(nextDescriptor);
                 it != codePagePrefixSkip_.end();) {
                const size_t owner = it->first;
                if (owner >= listRows_.size() ||
                    listRows_[owner].type != ListingRowType::CodePage ||
                    listRows_[owner].codeRegion != descriptor.codeRegion)
                    break;
                if (!codePageRootCheckpoints_.count(owner) &&
                    (owner == nextDescriptor || codePagePrefixEstimated_.count(owner))) {
                    codePagePrefixEstimated_.erase(owner);
                    it = codePagePrefixSkip_.erase(it);
                } else {
                    ++it;
                }
            }
            std::vector<size_t> stalePages;
            for (const auto& cached : codePageCache_) {
                if (cached.first >= nextDescriptor && cached.first < listRows_.size() &&
                    listRows_[cached.first].type == ListingRowType::CodePage &&
                    listRows_[cached.first].codeRegion == descriptor.codeRegion &&
                    (cached.first == nextDescriptor || !cached.second.boundaryExact))
                    stalePages.push_back(cached.first);
            }
            for (size_t stale : stalePages) {
                codePageCache_.erase(stale);
                const uint64_t estimate = estimatedRows(listRows_[stale]);
                if (listingRowsIndex_.rows(stale) != estimate) listingWeightsChanged_ = true;
                updateWeight(stale, estimate);
            }
            if (!setPrefix(nextDescriptor, nextSkip, nextEstimated)) return nullptr;
        }
    }

    // First collect every visible direct/switch target. This makes backward targets
    // in the same page receive a label during this single materialization pass.
    std::vector<size_t> invalidatePages;
    auto rememberTarget = [&](uint64_t target) {
        size_t owner = 0;
        if (!listingRowsIndex_.itemForAddress(target, owner)) return;
        if (owner >= listRows_.size() || listRows_[owner].type != ListingRowType::CodePage)
            return; // classified data targets are navigable, never synthetic code labels
        if ((listingLocTargets_.size() >= limits_.targets ||
             ListingStorageAdd(retainedTopologyBytes(), sizeof(uint64_t) + kTreeNodeAllowance) > limits_.topologyBytes) &&
            !listingLocTargets_.count(target)) {
            fail("Listing target storage limit reached."); return;
        }
        if (!listingLocTargets_.insert(target).second || owner == descriptorIndex) return;
        if (codePageCache_.find(owner) != codePageCache_.end()) invalidatePages.push_back(owner);
    };
    if (page.boundaryExact) {
        boundariesChanged_ = true;
        for (const Instruction& in : page.insns) {
            uint64_t directTarget = 0;
            if (access.directTarget && access.directTarget(in, directTarget))
                rememberTarget(directTarget);
            for (uint64_t target : in.extraTargets) rememberTarget(target);
        }
    }
    std::sort(invalidatePages.begin(), invalidatePages.end());
    invalidatePages.erase(std::unique(invalidatePages.begin(), invalidatePages.end()),
                          invalidatePages.end());
    for (size_t owner : invalidatePages) {
        codePageCache_.erase(owner);
        const uint64_t estimate = estimatedRows(listRows_[owner]);
        if (listingRowsIndex_.rows(owner) != estimate) listingWeightsChanged_ = true;
        updateWeight(owner, estimate);
    }

    page.rows.reserve(page.insns.size() * 2);
    for (int i = 0; i < (int)page.insns.size(); ++i) {
        const uint64_t address = page.insns[(size_t)i].address;
        if (access.functionStart && access.functionStart(address)) {
            ListRow header; header.addr = address; header.divider = true;
            page.rows.push_back({ header, -1 });
        } else if (listingLocTargets_.count(address) && (!access.named || !access.named(address))) {
            ListRow label; label.addr = address; label.type = ListingRowType::LocationLabel;
            page.rows.push_back({ label, -1 });
        }
        ListRow row; row.addr = address;
        page.rows.push_back({ row, i });
    }
    const size_t retained = page.retainedBytes();
    if (retained > limits_.pageBytes || retained > limits_.cacheBytes || !limits_.pages) {
        fail("Listing decoded page exceeds the retained storage limit."); return nullptr;
    }
    // Allocate the map node before evicting/publishing. The prepared node is
    // inserted without allocation; publication cannot leave a dangling view.
    std::map<size_t, CodePageCache> prepared;
    page.lastUse = ++codePageUseClock_;
    prepared.emplace(descriptorIndex, std::move(page));
    while (!codePageCache_.empty() && (codePageCache_.size() >= limits_.pages ||
           ListingStorageAdd(retainedCacheBytes(), retained) > limits_.cacheBytes)) {
        auto victim = std::min_element(codePageCache_.begin(), codePageCache_.end(),
            [](const auto& a, const auto& b) { return a.second.lastUse < b.second.lastUse; });
        codePageCache_.erase(victim); // keep its last known virtual weight
    }
    auto node = prepared.extract(prepared.begin());
    auto inserted = codePageCache_.insert(std::move(node));
    updateWeight(descriptorIndex, inserted.position->second.rows.size());
    return &inserted.position->second;
}

bool ListingTopologyController::findInstructionOwner(const ListingTopologyAccess& access, size_t descriptorIndex,
                                                 uint64_t address, size_t& ownerOut,
                                                 int& instructionOut) {
    if (!matches(access) || descriptorIndex >= listRows_.size() ||
        listRows_[descriptorIndex].type != ListingRowType::CodePage)
        return false;
    const uint32_t codeRegion = listRows_[descriptorIndex].codeRegion;
    const size_t maxBytes = std::max<size_t>(1, ListingArchMaxInstructionBytes(owner_.scope.decoder.arch));
    const size_t maxBackPages = 1 + (maxBytes - 1) / kListingCodePageBytes;
    size_t owner = descriptorIndex;
    for (size_t depth = 0; depth <= maxBackPages; ++depth) {
        if (const CodePageCache* page = ensurePage(access, owner)) {
            for (int i = (int)page->insns.size() - 1; i >= 0; --i) {
                const Instruction& in = page->insns[(size_t)i];
                if (AddressInSpan(in.address, in.length, address)) {
                    ownerOut = owner;
                    instructionOut = i;
                    return true;
                }
                if (in.address < address && address - in.address >= maxBytes) break;
            }
        }
        if (depth == maxBackPages || owner == 0) break;
        const size_t previous = owner - 1;
        if (listRows_[previous].type != ListingRowType::CodePage ||
            listRows_[previous].codeRegion != codeRegion)
            break;
        uint64_t previousEnd = 0;
        if (!CheckedAddressAdd(listRows_[previous].addr, listRows_[previous].aux,
                               previousEnd) || previousEnd != listRows_[owner].addr)
            break;
        owner = previous;
    }
    return false;
}

bool ListingTopologyController::locateAddress(const ListingTopologyAccess& access, uint64_t address,
                                         uint64_t& virtualRow, bool instructionOnly) {
    if (!matches(access)) return false;
    size_t descriptor = 0;
    if (listingRowsIndex_.itemForAddress(address, descriptor)) {
        if (descriptor >= listRows_.size()) return false;
        if (listRows_[descriptor].type != ListingRowType::CodePage) {
            if (instructionOnly) return false;
            virtualRow = listingRowsIndex_.rowOfItem(descriptor);
            return true;
        }
        size_t owner = descriptor;
        int ownerInstruction = -1;
        if (findInstructionOwner(access, descriptor, address, owner,
                                        ownerInstruction)) {
            if (const CodePageCache* owningPage = ensurePage(access, owner)) {
                for (size_t ri = 0; ri < owningPage->rows.size(); ++ri) {
                    if (owningPage->rows[ri].insnIndex == ownerInstruction) {
                        virtualRow = listingRowsIndex_.rowOfItem(owner) + ri;
                        return true;
                    }
                }
            }
        }
        const CodePageCache* page = ensurePage(access, descriptor);
        if (!page || page->insns.empty()) return false;
        int chosenInsn = -1;
        for (int i = 0; i < (int)page->insns.size(); ++i) {
            const Instruction& in = page->insns[(size_t)i];
            if (AddressInSpan(in.address, in.length, address)) { chosenInsn = i; break; }
            if (in.address > address) { chosenInsn = i; break; }
        }
        if (chosenInsn < 0) chosenInsn = (int)page->insns.size() - 1;
        for (size_t i = 0; i < page->rows.size(); ++i) {
            if (page->rows[i].insnIndex == chosenInsn) {
                virtualRow = listingRowsIndex_.rowOfItem(descriptor) + i;
                return true;
            }
            if (!instructionOnly && page->rows[i].row.addr == address &&
                page->rows[i].row.type == ListingRowType::LocationLabel) {
                virtualRow = listingRowsIndex_.rowOfItem(descriptor) + i;
                return true;
            }
        }
        return false;
    }

    // Non-code rows are already materialized and sparse. Exact lookup preserves
    // data/string/header navigation without giving them address-span precedence.
    auto it = std::lower_bound(listRows_.begin(), listRows_.end(), address,
        [](const ListRow& row, uint64_t value) { return row.addr < value; });
    for (; it != listRows_.end() && it->addr == address; ++it) {
        if (it->type == ListingRowType::CodePage) continue;
        const size_t item = (size_t)(it - listRows_.begin());
        virtualRow = listingRowsIndex_.rowOfItem(item);
        return true;
    }
    return false;
}

bool ListingTopologyController::invalidatePatchedSpan(
    const ListingTopologyOwner& owner, uint64_t address, size_t byteCount) {
    // Only the image owner may announce a byte edit. Image/decoder replacement
    // is a different transition and cannot preserve page authority.
    if (!(owner.scope == owner_.scope)) {
        clear(owner); return fail("Listing patch image owner changed.");
    }
    if (owner.imageRevision < owner_.imageRevision) { return fail("Listing patch owner is stale."); }
    try {
        owner_ = owner;
        codePagePrefixPending_.clear(); outgoing_.clear();
        boundariesChanged_ = true;
        if (!byteCount || listRows_.empty()) return true;
        const uint64_t patchLast = SaturatingAddressAdd(
            address, static_cast<uint64_t>(byteCount - 1));
        auto intersectsPatch = [&](const ListRow& row) {
            return row.type == ListingRowType::CodePage && row.aux &&
                   row.addr <= patchLast &&
                   SaturatingAddressAdd(row.addr, row.aux - 1) >= address;
        };

        struct AffectedRegion {
            uint32_t codeRegion = 0;
            size_t first = 0;
            size_t last = 0;
            uint64_t firstTouched = 0;
        };
        std::vector<AffectedRegion> affected;
        auto rememberPage = [&](size_t index) {
            if (index >= listRows_.size() || !intersectsPatch(listRows_[index])) return;
            const ListRow& row = listRows_[index];
            const uint64_t touched = std::max(address, row.addr);
            auto region = std::find_if(affected.begin(), affected.end(),
                [&](const AffectedRegion& item) { return item.codeRegion == row.codeRegion; });
            if (region == affected.end()) {
                affected.push_back({row.codeRegion, index, index, touched});
            } else {
                region->first = std::min(region->first, index);
                region->last = std::max(region->last, index);
                region->firstTouched = std::min(region->firstTouched, touched);
            }
        };

        // Capture a descriptor which began before the edit, then walk only rows whose
        // start lies inside the changed span. Normal patches therefore inspect one or
        // two descriptors rather than sweeping the complete image.
        size_t containing = 0;
        size_t firstIndex = static_cast<size_t>(std::lower_bound(
            listRows_.begin(), listRows_.end(), address,
            [](const ListRow& row, uint64_t value) { return row.addr < value; }) - listRows_.begin());
        if (listingRowsIndex_.itemForAddress(address, containing)) {
            rememberPage(containing);
            firstIndex = std::min(firstIndex, containing);
        }
        for (size_t index = firstIndex; index < listRows_.size(); ++index) {
            const ListRow& row = listRows_[index];
            if (row.addr > patchLast) break;
            rememberPage(index);
        }

        const bool variableWidth = needsPrefix(owner_.scope.decoder);
        const uint64_t lookback = static_cast<uint64_t>(
            std::max<size_t>(1, ListingArchMaxInstructionBytes(owner_.scope.decoder.arch)) - 1);
        for (AffectedRegion& region : affected) {
            const uint64_t dependencyBegin = region.firstTouched > lookback
                                           ? region.firstTouched - lookback : 0;
            while (region.first > 0) {
                const size_t previous = region.first - 1;
                const ListRow& row = listRows_[previous];
                if (row.type != ListingRowType::CodePage ||
                    row.codeRegion != region.codeRegion || !row.aux ||
                    SaturatingAddressAdd(row.addr, row.aux - 1) < dependencyBegin)
                    break;
                region.first = previous;
            }

            std::vector<size_t> stalePages;
            stalePages.reserve(codePageCache_.size());
            for (const auto& cached : codePageCache_) {
                const size_t owner = cached.first;
                if (owner < region.first || owner >= listRows_.size()) continue;
                const ListRow& row = listRows_[owner];
                if (row.type != ListingRowType::CodePage || row.codeRegion != region.codeRegion)
                    continue;
                if (variableWidth || owner <= region.last) stalePages.push_back(owner);
            }
            for (size_t owner : stalePages)
                invalidateMaterializedPage( owner);

            if (!variableWidth) continue;
            // The first invalidated descriptor inherits an unchanged boundary from
            // its predecessor. Every derived checkpoint after it may depend on the
            // newly decoded bytes and must be proven again.
            auto checkpoint = codePagePrefixSkip_.upper_bound(region.first);
            while (checkpoint != codePagePrefixSkip_.end()) {
                const size_t owner = checkpoint->first;
                if (owner >= listRows_.size()) {
                    codePagePrefixEstimated_.erase(owner);
                    checkpoint = codePagePrefixSkip_.erase(checkpoint);
                    continue;
                }
                const ListRow& row = listRows_[owner];
                if (row.type != ListingRowType::CodePage || row.codeRegion != region.codeRegion)
                    break;
                if (codePageRootCheckpoints_.count(owner)) break;
                codePagePrefixEstimated_.erase(owner);
                checkpoint = codePagePrefixSkip_.erase(checkpoint);
            }
        }

        // Xref targets are recomputed after the quiet period. Retire only the bounded
        // set of materialized pages which actually contain a synthetic location row;
        // all other decoded pages and the full descriptor index stay resident.
        listingLocTargets_.clear();
        std::vector<size_t> labelledPages;
        labelledPages.reserve(codePageCache_.size());
        for (const auto& cached : codePageCache_) {
            if (std::any_of(cached.second.rows.begin(), cached.second.rows.end(),
                    [](const CodePageRow& row) {
                        return row.row.type == ListingRowType::LocationLabel;
                    }))
                labelledPages.push_back(cached.first);
        }
        for (size_t owner : labelledPages)
            invalidateMaterializedPage(owner);
        return true;
    } catch (const std::bad_alloc&) {
        retireDecodeAuthority(); owner_ = owner;
        return fail("Listing patch invalidation allocation failed; decoded authority retired.");
    }
}

size_t ListingTopologyController::decodeSpan(size_t descriptor, size_t lookahead) const {
    const auto& first = listRows_[descriptor];
    const size_t wanted = static_cast<size_t>(first.aux) + lookahead;
    size_t bytes = static_cast<size_t>(first.aux);
    size_t walked = 0;
    while (bytes < wanted && descriptor + 1 < listRows_.size() &&
           walked++ <= 1 + lookahead / kListingCodePageBytes) {
        const auto& before = listRows_[descriptor];
        const auto& next = listRows_[descriptor + 1];
        uint64_t end = 0;
        if (next.type != ListingRowType::CodePage || next.codeRegion != first.codeRegion ||
            next.sectionIndex != first.sectionIndex || !CheckedAddressAdd(before.addr, before.aux, end) ||
            next.addr != end) break;
        bytes += std::min<size_t>(wanted - bytes, static_cast<size_t>(next.aux));
        ++descriptor;
    }
    return bytes;
}

size_t ListingDecodedPage::retainedBytes() const {
    size_t result = ListingStorageAdd(sizeof(*this), kTreeNodeAllowance + sizeof(size_t));
    result = ListingStorageAdd(result, ListingBufferStorage(insns.capacity(), sizeof(Instruction)));
    result = ListingStorageAdd(result, ListingBufferStorage(rows.capacity(), sizeof(ListingPageRow)));
    for (const auto& instruction : insns)
        result = ListingStorageAdd(result, ListingInstructionStorageBytes(instruction) - sizeof(Instruction));
    return result;
}

size_t ListingTopologyController::retainedCacheBytes() const {
    size_t bytes = 0;
    for (const auto& page : codePageCache_)
        bytes = ListingStorageAdd(bytes, page.second.retainedBytes());
    return bytes;
}

size_t ListingTopologyController::retainedTopologyBytes() const {
    size_t bytes = ListingStorageAdd(sizeof(*this), std::max<size_t>(256, ListingStringStorage(diagnostic_)));
    bytes = ListingStorageAdd(bytes, ListingBufferStorage(listRows_.capacity(), sizeof(ListRow)));
    bytes = ListingStorageAdd(bytes, listingRowsIndex_.retainedStorageBytes());
    bytes = ListingStorageAdd(bytes, ListingBufferStorage(outgoing_.capacity(), sizeof(ListingPrefixTicket)));
    const auto tree = [&](const auto& value) {
        bytes = ListingStorageAdd(bytes, ListingStorageMultiply(value.size(),
            sizeof(typename std::decay_t<decltype(value)>::value_type) + kTreeNodeAllowance));
    };
    tree(codePagePrefixSkip_); tree(codePageRootCheckpoints_); tree(codePagePrefixEstimated_);
    tree(codePageRegionFirst_); tree(codePagePrefixPending_); tree(listingLocTargets_);
    return bytes;
}

void ListingTopologyController::nextGeneration() {
    if (++listingTopologyGeneration_ == 0) ++listingTopologyGeneration_;
    codePagePrefixPending_.clear(); outgoing_.clear();
    boundariesChanged_ = true;
}
void ListingTopologyController::retireDecodeAuthority() noexcept {
    for (const auto& page : codePageCache_)
        listingRowsIndex_.updateRows(page.first, estimatedRows(listRows_[page.first]));
    codePageCache_.clear(); codePagePrefixSkip_.clear();
    codePageRootCheckpoints_.clear(); codePagePrefixEstimated_.clear();
    codePagePrefixPending_.clear(); outgoing_.clear(); nextGeneration();
    listBuilt_ = false; listingWeightsChanged_ = true;
    if (listingViewportAnchorValid_) restoreAnchor(listingViewportAnchorVA_);
}
void ListingTopologyController::advanceLayout() {
    if (++listingLayoutRevision_ == 0) ++listingLayoutRevision_;
    listBuilt_ = false;
    nextGeneration();
}
void ListingTopologyController::functionsChanged(const ListingTopologyOwner& owner) {
    owner_ = owner;
    advanceLayout();
    listingTopologyPending_ = true;
    while (!codePageCache_.empty()) invalidateMaterializedPage(codePageCache_.begin()->first);
}
void ListingTopologyController::clear(const ListingTopologyOwner& owner, bool built) {
    ListingTopologyController empty(limits_);
    empty.owner_ = owner;
    empty.listingLayoutRevision_ = listingLayoutRevision_;
    empty.listingTopologyGeneration_ = listingTopologyGeneration_;
    empty.nextRequestId_ = nextRequestId_;
    empty.nextGeneration(); empty.listBuilt_ = built;
    *this = std::move(empty);
}
void ListingTopologyController::updateWeight(size_t descriptor, uint64_t rows) {
    const uint64_t old = listingRowsIndex_.rows(descriptor);
    const uint64_t remaining = listingRowsIndex_.totalRows() - old;
    if (rows > UINT64_MAX - remaining) { fail("Listing virtual row count overflow."); return; }
    if (old != rows) listingWeightsChanged_ = true;
    listingRowsIndex_.updateRows(descriptor, rows);
}
void ListingTopologyController::beginViewport() {
    if (listingWeightsChanged_ && listingViewportAnchorValid_) restoreAnchor(listingViewportAnchorVA_);
    settleWeights();
}

bool ListingTopologyController::setPrefix(size_t descriptor, uint32_t skip, bool estimated, bool root) {
    if (descriptor >= listRows_.size() || listRows_[descriptor].type != ListingRowType::CodePage ||
        skip > ListingArchMaxInstructionBytes(owner_.scope.decoder.arch))
        return fail("Invalid listing continuation checkpoint.");
    if (codePageRootCheckpoints_.count(descriptor)) return skip == 0 && !estimated;
    if (!codePagePrefixSkip_.count(descriptor) && codePagePrefixSkip_.size() >= limits_.checkpoints)
        return fail("Listing checkpoint storage limit reached.");
    if (ListingStorageAdd(retainedTopologyBytes(), 3 * (sizeof(uint64_t) * 2 + kTreeNodeAllowance)) > limits_.topologyBytes)
        return fail("Listing checkpoint retained storage limit reached.");
    std::map<size_t, uint32_t> prepared;
    std::set<size_t> preparedEstimated, preparedRoot;
    prepared.emplace(descriptor, skip);
    if (estimated) preparedEstimated.insert(descriptor);
    if (root) preparedRoot.insert(descriptor);
    const auto old = codePagePrefixSkip_.find(descriptor);
    const bool changes = old == codePagePrefixSkip_.end() || old->second != skip ||
                         bool(codePagePrefixEstimated_.count(descriptor)) != estimated;
    if (changes) invalidateMaterializedPage(descriptor);
    codePagePrefixSkip_.erase(descriptor);
    codePagePrefixSkip_.insert(prepared.extract(prepared.begin()));
    codePagePrefixEstimated_.erase(descriptor);
    if (estimated) codePagePrefixEstimated_.insert(preparedEstimated.extract(preparedEstimated.begin()));
    if (root) codePageRootCheckpoints_.insert(preparedRoot.extract(preparedRoot.begin()));
    return true;
}

bool ListingTopologyController::prepareIndex(std::span<const uint64_t> roots) {
    if (listRows_.size() > limits_.descriptors || roots.size() > limits_.checkpoints)
        return fail("Listing topology descriptor/root limit reached.");
    // Four virtual-index vectors plus a worst-case region node per descriptor.
    // Map/set nodes use a conservative allocator/node allowance, independently
    // of raw image bytes. The bound concerns retained ownership, not heap RSS.
    size_t storage = ListingStorageAdd(ListingBufferStorage(listRows_.capacity(), sizeof(ListRow)),
        ListingStorageMultiply(listRows_.size(), sizeof(VirtualListingItem) + 3 * sizeof(uint64_t) +
            sizeof(std::pair<const uint32_t, size_t>) + kTreeNodeAllowance));
    storage = ListingStorageAdd(storage, ListingStorageMultiply(roots.size(), 3 * (sizeof(uint64_t) * 2 + kTreeNodeAllowance)));
    if (storage > limits_.topologyBytes) return fail("Listing topology retained storage limit reached.");
    std::vector<VirtualListingItem> items;
    items.reserve(listRows_.size());
    uint64_t totalRows = 0;
    for (size_t i = 0; i < listRows_.size(); ++i) {
        const ListRow& row = listRows_[i];
        if (i && row.addr < listRows_[i - 1].addr)
            return fail("Listing descriptors are not address ordered.");
        VirtualListingItem item;
        item.rows = estimatedRows(row);
        if (item.rows > UINT64_MAX - totalRows) return fail("Listing virtual row count overflow.");
        totalRows += item.rows;
        if (row.type == ListingRowType::CodePage) {
            if (!row.aux || row.aux > kListingCodePageBytes || row.aux - 1 > UINT64_MAX - row.addr)
                return fail("Listing code descriptor exceeds page/address bounds.");
            item.address = row.addr; item.byteSize = row.aux;
            const bool contiguous = i && listRows_[i - 1].type == ListingRowType::CodePage &&
                listRows_[i - 1].sectionIndex == row.sectionIndex &&
                listRows_[i - 1].codeRegion == row.codeRegion &&
                listRows_[i - 1].aux <= UINT64_MAX - listRows_[i - 1].addr &&
                listRows_[i - 1].addr + listRows_[i - 1].aux == row.addr;
            if (!contiguous && !codePageRegionFirst_.emplace(row.codeRegion, i).second)
                return fail("Listing code region is not a contiguous owner.");
            listingCodeBytes_ = SaturatingAddressAdd(listingCodeBytes_, row.aux);
            ++listingCodePages_;
        } else if (row.type == ListingRowType::DataDirective && row.dataSize) {
            if (row.dataSize - 1 > UINT64_MAX - row.addr) return fail("Listing data address overflow.");
            item.address = row.addr; item.byteSize = row.dataSize;
        }
        items.push_back(item);
    }
    listingRowsIndex_.reset(items);
    for (uint64_t address : roots) {
        if (owner_.scope.decoder.arch == Arch::THUMB) address &= ~uint64_t{1};
        size_t descriptor = 0;
        if (listingRowsIndex_.itemForAddress(address, descriptor) &&
            listRows_[descriptor].type == ListingRowType::CodePage && listRows_[descriptor].addr == address)
            if (!setPrefix(descriptor, 0, false, true)) return false;
    }
    return retainedTopologyBytes() <= limits_.topologyBytes || fail("Listing topology retained storage limit reached.");
}

bool ListingTopologyController::publish(const ListingTopologyStamp& requested,
    const ListingTopologyStamp& current, std::span<const ListRow> rows,
    std::span<const uint64_t> roots, bool omitStrings) {
    if (!(requested == current) || current.layout != listingLayoutRevision_)
        return fail("Listing completion belongs to a superseded owner or layout.");
    if (rows.size() > limits_.descriptors || roots.size() > limits_.checkpoints ||
        ListingStorageAdd(rows.size(), ListingStorageMultiply(roots.size(), 2)) > limits_.descriptors)
        return fail("Listing topology descriptor/root limit reached.");
    try {
        ListingTopologyController prepared(limits_);
        prepared.owner_ = current.owner;
        prepared.listingLayoutRevision_ = listingLayoutRevision_;
        prepared.listingTopologyGeneration_ = listingTopologyGeneration_;
        prepared.nextRequestId_ = nextRequestId_;
        std::vector<ListRow> input;
        input.reserve(rows.size());
        for (const auto& row : rows) if (!omitStrings || !row.strData) input.push_back(row);
        // Reject hostile spans before normalization can iterate them.
        for (const auto& row : input)
            if (row.type == ListingRowType::CodePage && (!row.aux || row.aux > kListingCodePageBytes ||
                row.aux - 1 > UINT64_MAX - row.addr)) return fail("Listing code descriptor exceeds page/address bounds.");
        std::vector<uint64_t> normalizedRoots(roots.begin(), roots.end());
        if (current.owner.scope.decoder.arch == Arch::THUMB)
            for (auto& root : normalizedRoots) root &= ~uint64_t{1};
        prepared.listRows_ = NormalizeListingCodePagesAtRoots(input, normalizedRoots);
        if (!prepared.prepareIndex(normalizedRoots)) return fail(prepared.diagnostic_.c_str());
        const bool sameImage = owner_.scope == current.owner.scope && owner_.imageRevision == current.owner.imageRevision &&
                               owner_.imageHash == current.owner.imageHash;
        if (sameImage) {
            for (uint64_t target : listingLocTargets_) {
                size_t descriptor = 0;
                if (prepared.index().itemForAddress(target, descriptor) && prepared.rows()[descriptor].type == ListingRowType::CodePage)
                    prepared.listingLocTargets_.insert(target);
            }
            prepared.listingViewportAnchorValid_ = listingViewportAnchorValid_;
            prepared.listingViewportAnchorVA_ = listingViewportAnchorVA_;
            if (listingViewportAnchorValid_) {
                prepared.restoreAnchor(listingViewportAnchorVA_);
                prepared.listingWeightsChanged_ = true;
            }
        }
        prepared.nextGeneration();
        prepared.acknowledgeBuild(current);
        if (prepared.retainedTopologyBytes() > limits_.topologyBytes)
            return fail("Listing topology retained storage limit reached.");
        *this = std::move(prepared);
        return true;
    } catch (const std::bad_alloc&) { return fail("Listing topology allocation failed; previous snapshot retained."); }
}

bool ListingTopologyController::reset(const ListingTopologyOwner& owner,
                                     std::span<const uint64_t> roots, bool clearLocations) {
    const bool built = listBuilt_, pending = listingTopologyPending_;
    auto stamp = listStamp_; stamp.owner = owner; stamp.layout = listingLayoutRevision_;
    if (!publish(stamp, stamp, listRows_, roots)) return false;
    listBuilt_ = built; listingTopologyPending_ = pending;
    if (clearLocations) { listingLocTargets_.clear(); clearAnchors(); }
    return true;
}
bool ListingTopologyController::removeStringRows(const ListingTopologyOwner& owner, std::span<const uint64_t> roots) {
    auto stamp = listStamp_; stamp.owner = owner; stamp.layout = listingLayoutRevision_;
    return publish(stamp, stamp, listRows_, roots, true);
}

const ListingDecodedPage* ListingTopologyController::ensurePage(const ListingTopologyAccess& access, size_t descriptor) {
    if (!matches(access)) { fail("Listing page owner changed."); return nullptr; }
    try { return materialize(access, descriptor); }
    catch (const std::bad_alloc&) {
        retireDecodeAuthority();
        fail("Listing page allocation failed; decoded authority retired."); return nullptr;
    }
}
const ListingDecodedPage* ListingTopologyController::touchPage(size_t descriptor) {
    auto found = codePageCache_.find(descriptor);
    if (found == codePageCache_.end()) return nullptr;
    found->second.lastUse = ++codePageUseClock_;
    return &found->second;
}
bool ListingTopologyController::boundaryExact(uint64_t address) const {
    if (listingTopologyPending_) return false;
    size_t descriptor = 0;
    if (!listingRowsIndex_.itemForAddress(address, descriptor)) return false;
    const auto page = codePageCache_.find(descriptor);
    return page != codePageCache_.end() && page->second.boundaryExact &&
           ListingInstructionsHaveStart(page->second.insns, address);
}
void ListingTopologyController::absorbTarget(uint64_t address) {
    size_t owner = 0;
    if (!listingRowsIndex_.itemForAddress(address, owner) || listRows_[owner].type != ListingRowType::CodePage ||
        listingLocTargets_.count(address)) return;
    if (listingLocTargets_.size() >= limits_.targets ||
        ListingStorageAdd(retainedTopologyBytes(), sizeof(uint64_t) + kTreeNodeAllowance) > limits_.topologyBytes) {
        fail("Listing target storage limit reached."); return;
    }
    try { listingLocTargets_.insert(address); invalidatePageRows(address); }
    catch (const std::bad_alloc&) { fail("Listing target allocation failed."); }
}
std::vector<ListingPrefixTicket> ListingTopologyController::takeRequests() {
    std::vector<ListingPrefixTicket> requests;
    requests.swap(outgoing_);
    return requests;
}

bool ListingTopologyController::completePrefix(const ListingPrefixTicket& ticket, const ListingPrefixResult* result) {
    if (!(ticket.owner == owner_) || ticket.layout != listingLayoutRevision_ || ticket.generation != listingTopologyGeneration_)
        return false;
    size_t target = 0, start = 0;
    if (!listingRowsIndex_.itemForAddress(ticket.target, target) || !listingRowsIndex_.itemForAddress(ticket.begin, start) ||
        start > target || listRows_[target].addr != ticket.target || listRows_[target].type != ListingRowType::CodePage ||
        listRows_[start].type != ListingRowType::CodePage || listRows_[start].codeRegion != listRows_[target].codeRegion)
        return false;
    auto pending = codePagePrefixPending_.find(target);
    if (pending == codePagePrefixPending_.end() || !(pending->second == ticket)) return false;
    codePagePrefixPending_.erase(pending); // exact terminal delivery, even malformed
    if (!result) return true;
    // Even partial results may carry proven checkpoints, but each checkpoint
    // must be inside this exact bounded request and continue its code region.
    if (result->checkpoints.size() > kListingPrefixExactByteCap / kListingCodePageBytes + 2 ||
        result->bytesScanned > kListingPrefixExactByteCap)
        return fail("Listing prefix result exceeds its bounded request.");
    try {
        std::map<size_t, uint32_t> prepared;
        for (const auto& checkpoint : result->checkpoints) {
            size_t descriptor = 0;
            if (checkpoint.address < ticket.begin || checkpoint.address - ticket.begin > ticket.readBytes ||
                checkpoint.prefixSkip > ticket.readBytes - (checkpoint.address - ticket.begin) ||
                !listingRowsIndex_.itemForAddress(checkpoint.address, descriptor) || descriptor < start || descriptor > target ||
                listRows_[descriptor].type != ListingRowType::CodePage || listRows_[descriptor].addr != checkpoint.address ||
                listRows_[descriptor].codeRegion != listRows_[target].codeRegion ||
                checkpoint.prefixSkip > ListingArchMaxInstructionBytes(owner_.scope.decoder.arch))
                return fail("Listing prefix result has invalid checkpoint ownership.");
            if (!codePageRootCheckpoints_.count(descriptor) && !prepared.emplace(descriptor, checkpoint.prefixSkip).second)
                return fail("Listing prefix result repeats a checkpoint.");
        }
        size_t additions = 0;
        for (const auto& entry : prepared) if (!codePagePrefixSkip_.count(entry.first)) ++additions;
        if (ListingStorageAdd(codePagePrefixSkip_.size(), additions) > limits_.checkpoints)
            return fail("Listing checkpoint storage limit reached.");
        if (ListingStorageAdd(retainedTopologyBytes(), ListingStorageMultiply(additions,
                sizeof(std::pair<const size_t, uint32_t>) + kTreeNodeAllowance)) > limits_.topologyBytes)
            return fail("Listing checkpoint retained storage limit reached.");
        if (prepared.empty()) return true;
        const size_t first = prepared.begin()->first, last = prepared.rbegin()->first;
        for (auto it = codePagePrefixSkip_.lower_bound(first); it != codePagePrefixSkip_.end() && it->first <= last;) {
            if (codePageRootCheckpoints_.count(it->first)) { ++it; continue; }
            codePagePrefixEstimated_.erase(it->first);
            it = codePagePrefixSkip_.erase(it);
        }
        while (!prepared.empty()) codePagePrefixSkip_.insert(prepared.extract(prepared.begin()));
        for (auto it = codePageCache_.lower_bound(first); it != codePageCache_.end() && it->first <= last;) {
            const size_t descriptor = it++->first;
            invalidateMaterializedPage(descriptor);
        }
        boundariesChanged_ = true;
        return true;
    } catch (const std::bad_alloc&) { return fail("Listing checkpoint allocation failed; prior authority retained."); }
}

} // namespace ds
