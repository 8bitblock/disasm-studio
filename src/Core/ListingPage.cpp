#include "ListingPage.h"
#include "AddressSpan.h"
#include <cstdio>
#include <limits>

namespace ds {
static uint64_t ListingAddressRoom(uint64_t address) {
    // Number of representable bytes beginning at address. The mathematical value
    // at VA 0 is 2^64, which cannot fit in uint64_t; UINT64_MAX is the largest
    // describable region and is sufficient for every size_t-backed image here.
    return address == 0 ? UINT64_MAX : UINT64_MAX - address + 1;
}

std::vector<ListRowR> NormalizeListingCodePagesAtRoots(
    const std::vector<ListRowR>& rows,
    const std::vector<uint64_t>& authoritativeRoots) {
    std::vector<uint64_t> roots = authoritativeRoots;
    std::sort(roots.begin(), roots.end());
    roots.erase(std::unique(roots.begin(), roots.end()), roots.end());

    std::vector<ListRowR> normalized;
    normalized.reserve(rows.size());
    uint32_t nextCodeRegion = 1;
    auto allocateCodeRegion = [&]() {
        const uint32_t allocated = nextCodeRegion;
        ++nextCodeRegion;
        // Reaching this wrap would require more independently represented runs
        // than a vector-backed listing can practically contain. Keep zero
        // reserved even for a hostile synthetic caller.
        if (!nextCodeRegion) nextCodeRegion = 1;
        return allocated ? allocated : nextCodeRegion++;
    };

    for (size_t first = 0; first < rows.size();) {
        if (rows[first].type != ListingRowType::CodePage) {
            normalized.push_back(rows[first++]);
            continue;
        }

        // A production CodePage is always non-empty. Preserve a synthetic empty
        // descriptor rather than silently deleting caller state, but isolate it
        // from every real byte run.
        if (!rows[first].aux) {
            ListRowR empty = rows[first++];
            empty.codeRegion = allocateCodeRegion();
            normalized.push_back(std::move(empty));
            continue;
        }

        const uint64_t runAddress = rows[first].addr;
        uint64_t runBytes = rows[first].aux;
        size_t last = first + 1;
        while (last < rows.size() && rows[last].type == ListingRowType::CodePage &&
               rows[last].codeRegion == rows[first].codeRegion &&
               rows[last].sectionIndex == rows[first].sectionIndex && rows[last].aux) {
            uint64_t expectedAddress = 0;
            if (!CheckedAddressAdd(rows[last - 1].addr, rows[last - 1].aux,
                                   expectedAddress) ||
                rows[last].addr != expectedAddress ||
                runBytes > UINT64_MAX - rows[last].aux)
                break;
            runBytes += rows[last].aux;
            ++last;
        }

        // Offsets avoid an exclusive-end overflow for a valid one-byte page at
        // UINT64_MAX. A root is in the run exactly when subtraction is safe and
        // its offset is below the accumulated byte count.
        std::vector<uint64_t> boundaries{0};
        auto root = std::lower_bound(roots.begin(), roots.end(), runAddress);
        for (; root != roots.end() && *root >= runAddress; ++root) {
            const uint64_t offset = *root - runAddress;
            if (offset >= runBytes) break;
            if (offset && boundaries.back() != offset) boundaries.push_back(offset);
        }

        for (size_t boundary = 0; boundary < boundaries.size(); ++boundary) {
            const uint64_t beginOffset = boundaries[boundary];
            const uint64_t endOffset = boundary + 1 < boundaries.size()
                                     ? boundaries[boundary + 1] : runBytes;
            const uint32_t codeRegion = allocateCodeRegion();
            for (uint64_t offset = beginOffset; offset < endOffset;) {
                const uint64_t remaining = endOffset - offset;
                const uint64_t pageBytes = std::min<uint64_t>(
                    kListingCodePageBytes, remaining);
                ListRowR page = rows[first];
                page.addr = runAddress + offset;
                page.aux = pageBytes;
                page.codeRegion = codeRegion;
                normalized.push_back(std::move(page));
                offset += pageBytes;
            }
        }
        first = last;
    }
    return normalized;
}

size_t LongestReadableLookback(size_t requested,
                               const std::function<bool(size_t)>& readable) {
    if (!requested || !readable) return 0;
    if (readable(requested)) return requested;

    size_t good = 0;
    size_t bad = requested;
    while (good + 1 < bad) {
        const size_t candidate = good + (bad - good) / 2;
        if (readable(candidate)) good = candidate;
        else                     bad = candidate;
    }
    if (!good || !readable(good)) return 0;
    return good;
}

bool ListingDecodeReaches(const uint8_t* bytes, size_t available,
                          uint64_t from, uint64_t target,
                          IDisassembler& dis, size_t maxSteps) {
    if (!bytes || from > target) return false;
    uint64_t address = from;
    size_t offset = 0;
    size_t steps = 0;
    while (address < target && offset < available && steps++ < maxSteps) {
        Instruction instruction;
        const size_t remaining = available - offset;
        const bool decoded = dis.decodeOne(bytes + offset, remaining, address,
                                           instruction) &&
                             instruction.length && instruction.length <= remaining;
        const size_t step = decoded
                          ? static_cast<size_t>(instruction.length)
                          : std::min<size_t>(remaining,
                                std::max<uint32_t>(1, dis.invalidDecodeWidth()));
        if (!step || step > target - address) return false;
        address += static_cast<uint64_t>(step);
        offset += step;
    }
    return address == target;
}

DecodedListingPage DecodeListingCodePage(const uint8_t* bytes, size_t available,
                                         uint64_t address, size_t pageBytes,
                                         uint32_t prefixSkip, size_t lookaheadBytes,
                                         IDisassembler& dis, size_t storageLimit) {
    DecodedListingPage out;
    if (!bytes || !available || !pageBytes) return out;
    const uint64_t room64 = ListingAddressRoom(address);
    const size_t addressRoom = room64 > (uint64_t)std::numeric_limits<size_t>::max()
                             ? std::numeric_limits<size_t>::max() : (size_t)room64;
    const size_t logical = std::min(std::min(available, pageBytes), addressRoom);
    const size_t extended = logical > std::numeric_limits<size_t>::max() - lookaheadBytes
                          ? available : logical + lookaheadBytes;
    const size_t decodeLimit = std::min(std::min(available, extended), addressRoom);
    size_t off = std::min<size_t>(logical, prefixSkip);
    out.instructions.reserve(logical / 2 + 1);
    size_t retained = ListingBufferStorage(out.instructions.capacity(), sizeof(Instruction));
    while (off < logical) {
        if ((uint64_t)off > UINT64_MAX - address) break;
        Instruction in;
        if (!(dis.decodeOne(bytes + off, decodeLimit - off, address + off, in)
              && in.length && in.length <= decodeLimit - off)) {
            in = Instruction{};
            in.address = address + off;
            const size_t step = std::min<size_t>(decodeLimit - off,
                                                 std::max<uint32_t>(1, dis.invalidDecodeWidth()));
            in.length = static_cast<uint32_t>(step);
            char hb[8], ob[8];
            for (size_t k = 0; k < step; ++k) {
                if (k) { in.bytes += ' '; in.operands += ", "; }
                std::snprintf(hb, sizeof(hb), "%02X", bytes[off + k]); in.bytes += hb;
                std::snprintf(ob, sizeof(ob), "0x%02X", bytes[off + k]); in.operands += ob;
            }
            in.mnemonic = "db";
        }
        retained = ListingStorageAdd(retained, ListingInstructionStorageBytes(in));
        if (retained > storageLimit) {
            out.instructions.clear();
            out.storageLimitReached = true;
            return out;
        }
        out.instructions.push_back(std::move(in));
        off += out.instructions.back().length;
    }
    if (off > logical)
        out.nextPrefixSkip = (uint32_t)std::min<size_t>(off - logical, UINT32_MAX);
    else if (prefixSkip > logical)
        out.nextPrefixSkip = prefixSkip - (uint32_t)logical;
    return out;
}

bool ListingInstructionsHaveStart(const std::vector<Instruction>& instructions, uint64_t address) {
    const auto it = std::lower_bound(instructions.begin(), instructions.end(), address,
        [](const Instruction& in, uint64_t value) { return in.address < value; });
    return it != instructions.end() && it->address == address;
}

bool ListingArchNeedsPagePrefix(Arch arch) {
    return ArchIsX86(arch) || arch == Arch::JVM || arch == Arch::GML || arch == Arch::THUMB ||
           arch == Arch::RISCV32 || arch == Arch::RISCV64;
}

size_t ListingArchMaxInstructionBytes(Arch arch) {
    if (arch == Arch::JVM) return 65536;
    if (arch == Arch::GML) return 12;
    if (arch == Arch::THUMB || arch == Arch::RISCV32 || arch == Arch::RISCV64) return 4;
    return ArchIsX86(arch) ? 15 : ListingArchInstructionAlignment(arch);
}

size_t ListingArchInstructionAlignment(Arch arch) {
    if (arch == Arch::THUMB || arch == Arch::RISCV32 || arch == Arch::RISCV64) return 2;
    if (arch == Arch::ARM || arch == Arch::ARM64 || arch == Arch::MIPS ||
        arch == Arch::MIPS64 || arch == Arch::PPC || arch == Arch::PPC64 || arch == Arch::GML)
        return 4;
    return 1;
}

ListingPrefixEstimate EstimateListingPagePrefix(
    const uint8_t* bytes, size_t available, uint64_t windowAddress,
    uint64_t pageAddress, size_t maxInstructionBytes, IDisassembler& dis,
    size_t candidateAlignment) {
    ListingPrefixEstimate out;
    if (!bytes || !available || pageAddress <= windowAddress || !maxInstructionBytes)
        return out;
    maxInstructionBytes = std::min<size_t>(maxInstructionBytes, 15);
    candidateAlignment = std::max<size_t>(1, std::min(candidateAlignment, maxInstructionBytes));

    const uint64_t back64 = pageAddress - windowAddress;
    size_t maxBack = std::min<size_t>(
        maxInstructionBytes, back64 > (uint64_t)std::numeric_limits<size_t>::max()
                           ? std::numeric_limits<size_t>::max() : (size_t)back64);
    maxBack -= maxBack % candidateAlignment;
    if (!maxBack || back64 > available) return out;

    const size_t pageOffset = (size_t)back64;
    const size_t bounded = std::min(available,
        pageOffset > std::numeric_limits<size_t>::max() - maxInstructionBytes
            ? available : pageOffset + maxInstructionBytes);
    const size_t after = bounded > pageOffset ? bounded - pageOffset : 0;
    out.bytesExamined = (uint32_t)std::min<size_t>(maxBack + after, UINT32_MAX);

    // At most 15 candidates and 1+...+15 decode calls for x86. Votes favor the
    // locally most common continuation count; accumulated look-behind breaks ties
    // in favor of paths supported by more bytes, then the smaller skip wins.
    std::vector<uint32_t> votes(maxInstructionBytes + 1, 0);
    std::vector<uint32_t> evidence(maxInstructionBytes + 1, 0);
    const size_t first = pageOffset - maxBack;
    for (size_t candidate = first; candidate < pageOffset; candidate += candidateAlignment) {
        size_t off = candidate;
        bool valid = true;
        while (off < pageOffset) {
            Instruction in;
            ++out.decodeCalls;
            if (!dis.decodeOne(bytes + off, bounded - off, windowAddress + off, in) ||
                !in.length || in.length > bounded - off) {
                valid = false;
                break;
            }
            off += in.length;
        }
        if (!valid || off < pageOffset || off - pageOffset > maxInstructionBytes)
            continue;
        const size_t skip = off - pageOffset;
        ++out.candidates;
        ++votes[skip];
        evidence[skip] += (uint32_t)(pageOffset - candidate);
    }

    for (size_t skip = 1; skip < votes.size(); ++skip) {
        const size_t best = out.prefixSkip;
        if (votes[skip] > votes[best] ||
            (votes[skip] == votes[best] && evidence[skip] > evidence[best]))
            out.prefixSkip = (uint32_t)skip;
    }
    return out;
}

ListingPrefixResult BuildListingPrefixCheckpoints(
    const uint8_t* bytes, size_t available, uint64_t startAddress,
    uint64_t sectionPageBase, uint64_t targetPage, size_t lookaheadBytes,
    IDisassembler& dis, const std::function<bool()>& cancelled,
    std::atomic<uint32_t>* progress) {
    ListingPrefixResult out;
    if (!bytes || startAddress < sectionPageBase || targetPage < startAddress) return out;
    const uint64_t distance64 = targetPage - startAddress;
    if (distance64 > kListingPrefixExactByteCap) return out;
    if (distance64 > available || distance64 > std::numeric_limits<size_t>::max()) return out;
    const size_t distance = (size_t)distance64;
    const uint64_t room64 = ListingAddressRoom(startAddress);
    const size_t addressRoom = room64 > (uint64_t)std::numeric_limits<size_t>::max()
                             ? std::numeric_limits<size_t>::max() : (size_t)room64;
    available = std::min(available, addressRoom);
    if (distance > available) return out;

    const uint64_t baseDelta = startAddress - sectionPageBase;
    uint64_t pageNumber = baseDelta / kListingCodePageBytes;
    if (pageNumber > UINT64_MAX / kListingCodePageBytes) return out;
    uint64_t boundary = sectionPageBase + pageNumber * kListingCodePageBytes;
    if (boundary < startAddress) {
        if (boundary > UINT64_MAX - kListingCodePageBytes) return out;
        boundary += kListingCodePageBytes;
    }
    if (boundary == startAddress && boundary <= targetPage) {
        out.checkpoints.push_back({ boundary, 0 });
        if (boundary <= UINT64_MAX - kListingCodePageBytes)
            boundary += kListingCodePageBytes;
        else if (boundary != targetPage) return out;
    }

    size_t off = 0;
    uint32_t tick = 0;
    while (off < distance) {
        if (((++tick & 0xFFu) == 0) && cancelled && cancelled()) return out;
        const size_t remainingToTarget = distance - off;
        const size_t requested = remainingToTarget > std::numeric_limits<size_t>::max() - lookaheadBytes
                               ? available - off : remainingToTarget + lookaheadBytes;
        const size_t decodeAvail = std::min(available - off, requested);
        Instruction in;
        if (!(dis.decodeOne(bytes + off, decodeAvail, startAddress + off, in) &&
              in.length && in.length <= decodeAvail)) {
            in = Instruction{};
            in.address = startAddress + off;
            in.length = (uint32_t)std::min<size_t>(
                decodeAvail, std::max<uint32_t>(1, dis.invalidDecodeWidth()));
        }
        const size_t next = off + in.length;
        while (boundary <= targetPage) {
            const uint64_t boundaryOffset64 = boundary - startAddress;
            if (boundaryOffset64 > next) break;
            const uint32_t skip = boundaryOffset64 > off && boundaryOffset64 < next
                                ? (uint32_t)std::min<uint64_t>(next - boundaryOffset64, UINT32_MAX)
                                : 0;
            out.checkpoints.push_back({ boundary, skip });
            if (boundary == targetPage) break;
            if (boundary > UINT64_MAX - kListingCodePageBytes) return out;
            boundary += kListingCodePageBytes;
        }
        off = next;
        out.bytesScanned = std::min<uint64_t>(off, distance);
        if (progress) progress->store((uint32_t)std::min<uint64_t>(
            out.bytesScanned, UINT32_MAX), std::memory_order_relaxed);
    }
    if (distance == 0 && out.checkpoints.empty())
        out.checkpoints.push_back({ targetPage, 0 });
    out.complete = !out.checkpoints.empty() &&
                   out.checkpoints.back().address == targetPage;
    return out;
}


} // namespace ds

