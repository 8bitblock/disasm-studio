#include "StartupRequirements.h"
#include "PeRepack.h"
#include "UpxUnpack.h"
#if defined(_WIN32)
#include "../Disasm/ZydisDisassembler.h"
#endif

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <map>
#include <memory>
#include <mutex>
#include <numeric>
#include <queue>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace ds {
namespace {
std::vector<StartupFunctionSpan> prioritizeCandidateFunctions(
    const BinaryFile& binary,
    std::span<const StartupFunctionSpan> functions,
    std::span<const StartupStringRef> strings,
    size_t maxCount,
    std::span<const uint64_t> priorityVAs);
} // namespace
namespace {

// Cached single-pass executable & pointer-table reference index keyed by
// (contentHash, imageRevision, imageBase, byteSize). Replaces dozens of
// repeated 64 MiB linear scans with one tight byte pass + O(log N) queries.
struct StartupBinaryScanIndex {
    struct Key {
        uint64_t contentHash = 0;
        uint64_t imageRevision = 0;
        uint64_t imageBase = 0;
        size_t byteSize = 0;
        bool operator==(const Key& o) const noexcept {
            return contentHash == o.contentHash &&
                   imageRevision == o.imageRevision &&
                   imageBase == o.imageBase &&
                   byteSize == o.byteSize;
        }
    };
    struct StateWriteSite {
        uint64_t targetVA = 0;
        uint64_t writeVA = 0;
        uint8_t  kind = 0; // 1=mov8_imm, 2=mov32_imm, 3=mov64_imm, 4=mov8_reg, 5=mov32_reg, 6=mov64_reg, 7=inc, 8=or8_imm, 9=setne, 10=sete, 11=x86_mov_eax
        uint32_t imm = 0;
    };
    Key key;
    std::vector<std::pair<uint64_t, uint64_t>> directCalls;   // (targetVA, callOrJmpSiteVA)
    std::vector<std::pair<uint64_t, uint64_t>> e8CallsOnly;   // (targetVA, e8CallSiteVA)
    std::vector<std::pair<uint64_t, uint64_t>> codeRefs;      // (targetVA, codeSiteVA)
    std::vector<std::pair<uint64_t, uint64_t>> ptrTableSlots; // (targetVA, slotVA)
    std::vector<StateWriteSite> stateWrites;                  // sorted by (targetVA, writeVA)

    void queryRange(const std::vector<std::pair<uint64_t, uint64_t>>& vec,
                    uint64_t target, size_t maxOut,
                    std::vector<uint64_t>& out) const {
        if (vec.empty() || maxOut == 0) return;
        auto it = std::lower_bound(vec.begin(), vec.end(), target,
                                   [](const std::pair<uint64_t, uint64_t>& e, uint64_t k) {
                                       return e.first < k;
                                   });
        uint64_t lastSite = UINT64_MAX;
        while (it != vec.end() && it->first == target && out.size() < maxOut) {
            if (it->second != lastSite) {
                out.push_back(it->second);
                lastSite = it->second;
            }
            ++it;
        }
    }

    std::vector<uint64_t> findDirectCallers(uint64_t targetFnVA, size_t maxOut) const {
        std::vector<uint64_t> out;
        queryRange(directCalls, targetFnVA, maxOut, out);
        return out;
    }

    std::vector<uint64_t> findE8Callers(uint64_t targetFnVA, size_t maxOut) const {
        std::vector<uint64_t> out;
        queryRange(e8CallsOnly, targetFnVA, maxOut, out);
        return out;
    }

    std::vector<uint64_t> findCodeRefs(uint64_t targetVA, size_t maxOut) const {
        std::vector<uint64_t> out;
        queryRange(codeRefs, targetVA, maxOut, out);
        return out;
    }

    std::vector<uint64_t> findPointerSlots(uint64_t targetVA, size_t maxOut) const {
        std::vector<uint64_t> out;
        queryRange(ptrTableSlots, targetVA, maxOut, out);
        return out;
    }
};

std::shared_ptr<const StartupBinaryScanIndex> getStartupBinaryScanIndex(const BinaryFile& binary) {
    if (!binary.loaded()) return {};
    const StartupBinaryScanIndex::Key key{
        binary.contentHash(),
        binary.imageRevision(),
        binary.imageBase(),
        binary.bytes().size()
    };

    static std::mutex s_cacheMutex;
    static std::array<std::shared_ptr<const StartupBinaryScanIndex>, 2> s_cache;
    {
        std::lock_guard<std::mutex> lock(s_cacheMutex);
        for (const auto& entry : s_cache) {
            if (entry && entry->key == key) return entry;
        }
    }

    auto idx = std::make_shared<StartupBinaryScanIndex>();
    idx->key = key;

    const bool is64 = binary.is64Bit();
    const uint64_t imgBase = binary.imageBase();
    auto readI32 = [](const uint8_t* q) -> int32_t { int32_t v = 0; std::memcpy(&v, q, 4); return v; };
    auto readU32 = [](const uint8_t* q) -> uint32_t { uint32_t v = 0; std::memcpy(&v, q, 4); return v; };
    auto readU64 = [](const uint8_t* q) -> uint64_t { uint64_t v = 0; std::memcpy(&v, q, 8); return v; };

    uint64_t minMappedVA = UINT64_MAX, maxMappedVA = 0;
    uint64_t minExecVA = UINT64_MAX, maxExecVA = 0;
    uint64_t minDataVA = UINT64_MAX, maxDataVA = 0;
    for (const auto& s : binary.sections()) {
        const uint64_t sv = imgBase + s.virtualAddress;
        const uint64_t sp = (std::max)(static_cast<uint64_t>(s.virtualSize), static_cast<uint64_t>(s.rawSize));
        if (!sp) continue;
        const uint64_t ev = sv + sp;
        if (sv < minMappedVA) minMappedVA = sv;
        if (ev > maxMappedVA) maxMappedVA = ev;
        if (s.executable) {
            if (sv < minExecVA) minExecVA = sv;
            if (ev > maxExecVA) maxExecVA = ev;
        } else {
            if (sv < minDataVA) minDataVA = sv;
            if (ev > maxDataVA) maxDataVA = ev;
        }
    }
    const bool hasLow32Data = (minMappedVA <= 0xFFFFFFFFULL);

    constexpr size_t kMaxExecScanBytes = 64u * 1024u * 1024u;
    constexpr size_t kMaxDataScanBytes = 32u * 1024u * 1024u;
    constexpr size_t kMaxIndexedEdges = 2u * 1024u * 1024u;

    size_t scannedExec = 0;
    for (const auto& s : binary.sections()) {
        if (!s.executable) continue;
        const uint64_t secVA = imgBase + s.virtualAddress;
        size_t avail = 0;
        const uint8_t* p = binary.ptrFromVA(secVA, avail);
        if (!p || avail < 5) continue;
        const size_t limit = (std::min)(avail, kMaxExecScanBytes - (std::min)(scannedExec, kMaxExecScanBytes));

        for (size_t i = 0; i + 5 <= limit; ++i) {
            const uint8_t b0 = p[i];
            const uint64_t va = secVA + i;

            // 1. Direct CALL (0xE8) and JMP (0xE9)
            if (b0 == 0xE8u || b0 == 0xE9u) {
                const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 5) + readI32(p + i + 1));
                if (dst >= minExecVA && dst < maxExecVA && idx->directCalls.size() < kMaxIndexedEdges) {
                    idx->directCalls.emplace_back(dst, va);
                    if (b0 == 0xE8u) idx->e8CallsOnly.emplace_back(dst, va);
                }
                continue;
            }

            if (is64) {
                // 2. REX-prefixed x64 patterns (loads, movabs, writes)
                if (b0 >= 0x40u && b0 <= 0x4Fu) {
                    if (i + 7 <= limit) {
                        const uint8_t b1 = p[i + 1];
                        const uint8_t b2 = p[i + 2];
                        if ((b1 == 0x8Du || b1 == 0x8Bu || b1 == 0x3Bu || b1 == 0x85u) &&
                            (b2 & 0xC7u) == 0x05u) {
                            const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 3));
                            if (dst >= minMappedVA && dst < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges) {
                                idx->codeRefs.emplace_back(dst, va);
                            }
                            // Detect `lea rcx/rdi, [rip+g_singleton]` followed shortly by a direct `call`
                            // (in-place C++ singleton constructor / PlatformManager::Init(&g_pm)).
                            if ((b0 == 0x48u || b0 == 0x4Cu) && b1 == 0x8Du &&
                                (b2 == 0x0Du || b2 == 0x3Du) &&
                                dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                                const size_t callScanEnd = (std::min)(limit, i + 7u + 24u);
                                for (size_t ck = i + 7u; ck + 5u <= callScanEnd; ++ck) {
                                    if (p[ck] == 0xC3u || p[ck] == 0xCCu) break;
                                    if (p[ck] == 0xE8u) {
                                        idx->stateWrites.push_back({ dst, va, 14u, 1u });
                                        break;
                                    }
                                }
                            }
                            continue;
                        }
                        if ((b1 == 0x88u || b1 == 0x89u) && (b2 & 0xC7u) == 0x05u) {
                            const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 3));
                            if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                                const uint8_t kind = (b1 == 0x88u) ? 4u : ((b0 & 0x08u) ? 6u : 5u);
                                idx->stateWrites.push_back({ dst, va, kind, 0u });
                            }
                            continue;
                        }
                        // Atomic exchange: xchg [rip+disp32], reg (48/4C 87 ModRM)
                        if ((b0 == 0x48u || b0 == 0x4Cu) && b1 == 0x87u && (b2 & 0xC7u) == 0x05u) {
                            const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 3));
                            if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                                idx->stateWrites.push_back({ dst, va, 12u, 0u });
                            }
                            continue;
                        }
                        // Compare-exchange: [lock] cmpxchg [rip+disp32], reg (48/4C 0F B1 ModRM)
                        if ((b0 == 0x48u || b0 == 0x4Cu) && b1 == 0x0Fu && b2 == 0xB1u &&
                            i + 8 <= limit && (p[i + 3] & 0xC7u) == 0x05u) {
                            const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 8) + readI32(p + i + 4));
                            if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                                idx->stateWrites.push_back({ dst, va, 13u, 0u });
                            }
                            continue;
                        }
                        if (b0 == 0x48u && b1 == 0xC7u && b2 == 0x05u && i + 11 <= limit) {
                            const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 11) + readI32(p + i + 3));
                            if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                                idx->stateWrites.push_back({ dst, va, 3u, readU32(p + i + 7) });
                            }
                            continue;
                        }
                        if ((b0 & 0xF8u) == 0x48u && b1 >= 0xB8u && b1 <= 0xBFu && i + 10 <= limit) {
                            const uint64_t imm = readU64(p + i + 2);
                            if (imm >= minMappedVA && imm < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges) {
                                idx->codeRefs.emplace_back(imm, va);
                            }
                            continue;
                        }
                        if (b1 == 0x0Fu && i + 8 <= limit &&
                            (b2 == 0x10u || b2 == 0x28u || b2 == 0x6Fu) &&
                            (p[i + 3] & 0xC7u) == 0x05u) {
                            const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 8) + readI32(p + i + 4));
                            if (dst >= minMappedVA && dst < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges) {
                                idx->codeRefs.emplace_back(dst, va);
                            }
                            continue;
                        }
                    }
                    continue;
                }

                // 3. Non-REX RIP-relative loads / writes
                if ((b0 == 0x8Du || b0 == 0x8Bu || b0 == 0x3Bu || b0 == 0x85u) &&
                    i + 6 <= limit && (p[i + 1] & 0xC7u) == 0x05u) {
                    const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + readI32(p + i + 2));
                    if (dst >= minMappedVA && dst < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges) {
                        idx->codeRefs.emplace_back(dst, va);
                    }
                } else if (b0 == 0xC6u && i + 7 <= limit && p[i + 1] == 0x05u) {
                    const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 2));
                    if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                        idx->stateWrites.push_back({ dst, va, 1u, p[i + 6] });
                    }
                } else if (b0 == 0xC7u && i + 10 <= limit && p[i + 1] == 0x05u) {
                    const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 10) + readI32(p + i + 2));
                    if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                        idx->stateWrites.push_back({ dst, va, 2u, readU32(p + i + 6) });
                    }
                } else if ((b0 == 0x88u || b0 == 0x89u) && i + 6 <= limit && (p[i + 1] & 0xC7u) == 0x05u) {
                    const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + readI32(p + i + 2));
                    if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                        idx->stateWrites.push_back({ dst, va, static_cast<uint8_t>(b0 == 0x88u ? 4u : 5u), 0u });
                    }
                } else if ((b0 == 0xFEu || b0 == 0xFFu) && i + 6 <= limit && p[i + 1] == 0x05u) {
                    const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + readI32(p + i + 2));
                    if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                        idx->stateWrites.push_back({ dst, va, 7u, 1u });
                    }
                } else if (b0 == 0x80u && i + 7 <= limit && p[i + 1] == 0x0Du) {
                    const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 2));
                    if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                        idx->stateWrites.push_back({ dst, va, 8u, p[i + 6] });
                    }
                } else if (b0 == 0x0Fu && i + 7 <= limit) {
                    const uint8_t b1 = p[i + 1];
                    if ((b1 == 0x95u || b1 == 0x94u) && p[i + 2] == 0x05u) {
                        const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 3));
                        if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                            idx->stateWrites.push_back({ dst, va, static_cast<uint8_t>(b1 == 0x95u ? 9u : 10u), 1u });
                        }
                    } else if ((b1 == 0x10u || b1 == 0x28u || b1 == 0x6Fu) && (p[i + 2] & 0xC7u) == 0x05u) {
                        const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 3));
                        if (dst >= minMappedVA && dst < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges) {
                            idx->codeRefs.emplace_back(dst, va);
                        }
                    }
                } else if (b0 == 0x66u || b0 == 0xF2u || b0 == 0xF3u) {
                    size_t sk = i + 1;
                    if (sk < limit && p[sk] >= 0x40u && p[sk] <= 0x4Fu) ++sk;
                    if (sk + 7 <= limit && p[sk] == 0x0Fu &&
                        (p[sk + 1] == 0x10u || p[sk + 1] == 0x28u || p[sk + 1] == 0x6Fu) &&
                        (p[sk + 2] & 0xC7u) == 0x05u) {
                        const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(secVA + sk + 7) + readI32(p + sk + 3));
                        if (dst >= minMappedVA && dst < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges) {
                            idx->codeRefs.emplace_back(dst, va);
                        }
                    }
                } else if (hasLow32Data && (b0 == 0x68u || (b0 >= 0xB8u && b0 <= 0xBFu))) {
                    const uint64_t imm = readU32(p + i + 1);
                    if (imm >= minMappedVA && imm < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges) {
                        idx->codeRefs.emplace_back(imm, va);
                    }
                }
            } else {
                // x86 32-bit loads, immediates, and absolute state writes
                if (b0 == 0x68u || (b0 >= 0xB8u && b0 <= 0xBFu)) {
                    const uint64_t imm = readU32(p + i + 1);
                    if (imm >= minMappedVA && imm < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges) {
                        idx->codeRefs.emplace_back(imm, va);
                    }
                } else if ((b0 == 0x8Du || b0 == 0x8Bu) && i + 6 <= limit && (p[i + 1] & 0xC7u) == 0x05u) {
                    const uint64_t imm = readU32(p + i + 2);
                    if (imm >= minMappedVA && imm < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges) {
                        idx->codeRefs.emplace_back(imm, va);
                    }
                } else if (b0 == 0xC6u && i + 7 <= limit && p[i + 1] == 0x05u) {
                    const uint64_t dst = readU32(p + i + 2);
                    if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                        idx->stateWrites.push_back({ dst, va, 1u, p[i + 6] });
                    }
                } else if (b0 == 0xC7u) {
                    if (i + 7 <= limit && p[i + 1] == 0x45u) {
                        const uint64_t imm = readU32(p + i + 3);
                        if (imm >= minMappedVA && imm < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges)
                            idx->codeRefs.emplace_back(imm, va);
                    } else if (i + 8 <= limit && p[i + 1] == 0x44u && p[i + 2] == 0x24u) {
                        const uint64_t imm = readU32(p + i + 4);
                        if (imm >= minMappedVA && imm < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges)
                            idx->codeRefs.emplace_back(imm, va);
                    } else if (i + 10 <= limit && p[i + 1] == 0x85u) {
                        const uint64_t imm = readU32(p + i + 6);
                        if (imm >= minMappedVA && imm < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges)
                            idx->codeRefs.emplace_back(imm, va);
                    } else if (i + 11 <= limit && p[i + 1] == 0x84u && p[i + 2] == 0x24u) {
                        const uint64_t imm = readU32(p + i + 7);
                        if (imm >= minMappedVA && imm < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges)
                            idx->codeRefs.emplace_back(imm, va);
                    } else if (i + 10 <= limit && p[i + 1] == 0x05u) {
                        const uint64_t dst = readU32(p + i + 2);
                        const uint32_t imm = readU32(p + i + 6);
                        if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges)
                            idx->stateWrites.push_back({ dst, va, 2u, imm });
                        if (imm >= minMappedVA && imm < maxMappedVA && idx->codeRefs.size() < kMaxIndexedEdges)
                            idx->codeRefs.emplace_back(imm, va);
                    }
                } else if ((b0 == 0x88u || b0 == 0x89u) && i + 6 <= limit && (p[i + 1] & 0xC7u) == 0x05u) {
                    const uint64_t dst = readU32(p + i + 2);
                    if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                        idx->stateWrites.push_back({ dst, va, 5u, 0u });
                    }
                } else if ((b0 == 0xA2u || b0 == 0xA3u) && i + 5 <= limit) {
                    const uint64_t dst = readU32(p + i + 1);
                    if (dst >= minDataVA && dst < maxDataVA && idx->stateWrites.size() < kMaxIndexedEdges) {
                        idx->stateWrites.push_back({ dst, va, 11u, 0u });
                    }
                }
            }
        }
        scannedExec += limit;
        if (scannedExec >= kMaxExecScanBytes) break;
    }

    // Single pass over non-executable sections for 1-hop pointer tables / string structs
    const size_t ptrSize = is64 ? 8u : 4u;
    size_t scannedData = 0;
    for (const auto& s : binary.sections()) {
        if (s.executable) continue;
        const uint64_t secVA = imgBase + s.virtualAddress;
        size_t avail = 0;
        const uint8_t* p = binary.ptrFromVA(secVA, avail);
        if (!p || avail < ptrSize) continue;
        const size_t limit = (std::min)(avail, kMaxDataScanBytes - (std::min)(scannedData, kMaxDataScanBytes));
        for (size_t i = 0; i + ptrSize <= limit && idx->ptrTableSlots.size() < kMaxIndexedEdges; i += 4u) {
            const uint64_t val = is64 ? readU64(p + i) : static_cast<uint64_t>(readU32(p + i));
            if (val >= minDataVA && val < maxDataVA) {
                idx->ptrTableSlots.emplace_back(val, secVA + i);
            }
        }
        scannedData += limit;
        if (scannedData >= kMaxDataScanBytes) break;
    }

    auto pairLess = [](const std::pair<uint64_t, uint64_t>& a, const std::pair<uint64_t, uint64_t>& b) {
        if (a.first != b.first) return a.first < b.first;
        return a.second < b.second;
    };
    std::sort(idx->directCalls.begin(), idx->directCalls.end(), pairLess);
    std::sort(idx->e8CallsOnly.begin(), idx->e8CallsOnly.end(), pairLess);
    std::sort(idx->codeRefs.begin(), idx->codeRefs.end(), pairLess);
    std::sort(idx->ptrTableSlots.begin(), idx->ptrTableSlots.end(), pairLess);
    std::sort(idx->stateWrites.begin(), idx->stateWrites.end(),
              [](const StartupBinaryScanIndex::StateWriteSite& a, const StartupBinaryScanIndex::StateWriteSite& b) {
                  if (a.targetVA != b.targetVA) return a.targetVA < b.targetVA;
                  return a.writeVA < b.writeVA;
              });

    std::lock_guard<std::mutex> lock(s_cacheMutex);
    s_cache[1] = std::move(s_cache[0]);
    s_cache[0] = idx;
    return idx;
}

std::string toLower(std::string_view s) {
    std::string out(s.size(), '\0');
    for (size_t i = 0; i < s.size(); ++i)
        out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
    return out;
}

bool containsAny(const std::string& hay, std::initializer_list<const char*> needles) {
    for (const char* n : needles)
        if (hay.find(n) != std::string::npos) return true;
    return false;
}

std::string hexVa(uint64_t va) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(va));
    return buf;
}

std::string printableByte(uint8_t b) {
    if (b >= 0x20 && b < 0x7F) {
        std::string s = "'";
        s.push_back(static_cast<char>(b));
        s.push_back('\'');
        return s;
    }
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%02X", static_cast<unsigned>(b));
    return buf;
}

// Canonicalize x86/x64 register family name ("al"/"eax"/"rax" -> "rax", "rcx"/"ecx"/"cl" -> "rcx").
std::string canonReg(std::string_view r) {
    const std::string l = toLower(r);
    if (l == "rax" || l == "eax" || l == "ax" || l == "al" || l == "ah") return "rax";
    if (l == "rbx" || l == "ebx" || l == "bx" || l == "bl" || l == "bh") return "rbx";
    if (l == "rcx" || l == "ecx" || l == "cx" || l == "cl" || l == "ch") return "rcx";
    if (l == "rdx" || l == "edx" || l == "dx" || l == "dl" || l == "dh") return "rdx";
    if (l == "rsi" || l == "esi" || l == "si" || l == "sil") return "rsi";
    if (l == "rdi" || l == "edi" || l == "di" || l == "dil") return "rdi";
    if (l == "rbp" || l == "ebp" || l == "bp" || l == "bpl") return "rbp";
    if (l == "rsp" || l == "esp" || l == "sp" || l == "spl") return "rsp";
    if (l == "r8"  || l == "r8d" || l == "r8w" || l == "r8b") return "r8";
    if (l == "r9"  || l == "r9d" || l == "r9w" || l == "r9b") return "r9";
    if (l == "r10" || l == "r10d"|| l == "r10w"|| l == "r10b") return "r10";
    if (l == "r11" || l == "r11d"|| l == "r11w"|| l == "r11b") return "r11";
    if (l == "r12" || l == "r12d"|| l == "r12w"|| l == "r12b") return "r12";
    if (l == "r13" || l == "r13d"|| l == "r13w"|| l == "r13b") return "r13";
    if (l == "r14" || l == "r14d"|| l == "r14w"|| l == "r14b") return "r14";
    if (l == "r15" || l == "r15d"|| l == "r15w"|| l == "r15b") return "r15";
    return l;
}

bool isWin64Abi(const BinaryFile& bin) {
    return bin.is64Bit() &&
           (bin.format() == BinFormat::PE32Plus || bin.format() == BinFormat::PE32);
}

int paramSlotForReg(const BinaryFile& bin, const std::string& creg) {
    if (!bin.is64Bit()) return -1;
    if (isWin64Abi(bin)) {
        if (creg == "rcx") return 1;
        if (creg == "rdx") return 2;
        if (creg == "r8")  return 3;
        if (creg == "r9")  return 4;
    } else {
        if (creg == "rdi") return 1;
        if (creg == "rsi") return 2;
        if (creg == "rdx") return 3;
        if (creg == "rcx") return 4;
    }
    return -1;
}

std::string paramNameForSlot(const BinaryFile& bin, int slot) {
    if (bin.is64Bit()) {
        if (isWin64Abi(bin)) {
            switch (slot) {
            case 1: return "RCX (Win64 Arg 1)";
            case 2: return "RDX (Win64 Arg 2)";
            case 3: return "R8 (Win64 Arg 3)";
            case 4: return "R9 (Win64 Arg 4)";
            default: break;
            }
        } else {
            switch (slot) {
            case 1: return "RDI (SysV Arg 1)";
            case 2: return "RSI (SysV Arg 2)";
            case 3: return "RDX (SysV Arg 3)";
            case 4: return "RCX (SysV Arg 4)";
            default: break;
            }
        }
    } else if (slot >= 1 && slot <= 4) {
        return "[esp+" + std::to_string(slot * 4) + "] (x86 Arg " + std::to_string(slot) + ")";
    }
    return "Arg " + std::to_string(slot);
}

// Read bytes from pristineBytes (if matching file size) at a mapped VA, falling back to binary.
const uint8_t* ptrAtVa(const BinaryFile& bin, std::span<const uint8_t> overrideFileBytes,
                       uint64_t va, size_t& availOut) {
    availOut = 0;
    if (!overrideFileBytes.empty() && !bin.isMappedImage()) {
        uint64_t off = 0;
        if (bin.vaToOffset(va, off) && off < overrideFileBytes.size()) {
            size_t binAvail = 0;
            if (bin.ptrFromVA(va, binAvail) && binAvail > 0) {
                availOut = std::min<size_t>(binAvail, overrideFileBytes.size() - static_cast<size_t>(off));
                return overrideFileBytes.data() + static_cast<size_t>(off);
            }
        }
    }
    return bin.ptrFromVA(va, availOut);
}

std::vector<Instruction> decodeSpan(const BinaryFile& bin, IDisassembler* decoder,
                                    std::span<const uint8_t> overrideFileBytes,
                                    uint64_t startVA, size_t maxBytes, size_t maxInsns) {
    std::vector<Instruction> out;
    if (!decoder || !bin.loaded()) return out;
    size_t avail = 0;
    const uint8_t* p = ptrAtVa(bin, overrideFileBytes, startVA, avail);
    if (!p || !avail) return out;
    const size_t limit = std::min(avail, maxBytes);
    out = decoder->disassemble(p, limit, startVA, maxInsns);
    return out;
}

// Bounded ASCII string scan when caller does not supply pre-scanned strings.
std::vector<StartupStringRef> scanLocalStrings(const BinaryFile& bin, size_t maxCount = 512) {
    std::vector<StartupStringRef> out;
    const auto& bytes = bin.bytes();
    for (const auto& sec : bin.sections()) {
        if (!sec.rawSize || sec.rawOffset >= bytes.size()) continue;
        const size_t len = static_cast<size_t>(
            std::min<uint64_t>(sec.rawSize, bytes.size() - sec.rawOffset));
        const size_t cap = std::min<size_t>(len, 256u * 1024u);
        size_t i = 0;
        while (i < cap && out.size() < maxCount) {
            size_t run = 0;
            while (i + run < cap && run < 200) {
                const uint8_t c = bytes[static_cast<size_t>(sec.rawOffset) + i + run];
                if (c >= 0x20 && c < 0x7F) ++run;
                else break;
            }
            if (run >= 4) {
                uint64_t va = 0;
                if (bin.offsetToVA(sec.rawOffset + i, va)) {
                    out.push_back({ va, std::string(reinterpret_cast<const char*>(
                        bytes.data() + sec.rawOffset + i), run) });
                }
                i += run + 1;
            } else {
                ++i;
            }
        }
    }
    return out;
}

// Discover reachable functions from entry/exports when caller provides no function list.
std::vector<StartupFunctionSpan> discoverEntryFunctions(const BinaryFile& bin,
                                                        IDisassembler* decoder,
                                                        std::span<const uint8_t> pristineBytes) {
    std::vector<StartupFunctionSpan> out;
    if (!decoder || !bin.loaded()) return out;
    std::set<uint64_t> seen;
    std::queue<std::pair<uint64_t, int>> q;

    auto pushSeed = [&](uint64_t va, int depth) {
        if (!va || !seen.insert(va).second) return;
        size_t avail = 0;
        if (!bin.ptrFromVA(va, avail) || avail < 2) return;
        q.push({ va, depth });
    };
    if (bin.hasEntryPoint()) pushSeed(bin.entryPointVA(), 0);
    for (const auto& exp : bin.exports())
        if (exp.isCode && exp.va) pushSeed(exp.va, 0);

    while (!q.empty() && out.size() < 64) {
        const auto [va, depth] = q.front();
        q.pop();
        const auto insns = decodeSpan(bin, decoder, pristineBytes, va, 512, 140);
        if (insns.empty()) continue;

        uint64_t endVA = va;
        uint64_t maxInternalTarget = va;
        for (const auto& ins : insns) {
            endVA = ins.address + ins.length;
            uint64_t target = 0;
            if (TryGetDirectTarget(ins, target)) {
                if (InstructionIsCall(ins)) {
                    if (depth < 3) pushSeed(target, depth + 1);
                } else if (ins.flow.kind == FlowKind::ConditionalBranch ||
                           ins.flow.kind == FlowKind::UnconditionalBranch) {
                    if (target > ins.address && target < va + 512)
                        maxInternalTarget = std::max(maxInternalTarget, target);
                }
            }
            if (InstructionIsReturn(ins) && ins.address >= maxInternalTarget) {
                break;
            }
        }
        std::string name;
        if (bin.hasEntryPoint() && va == bin.entryPointVA()) name = "entry";
        else {
            for (const auto& exp : bin.exports())
                if (exp.va == va && !exp.name.empty()) { name = exp.name; break; }
            if (name.empty()) name = "sub_" + hexVa(va).substr(2);
        }
        const uint32_t sz = endVA > va ? static_cast<uint32_t>(std::min<uint64_t>(endVA - va, 2048)) : 64u;
        out.push_back({ va, sz, std::move(name) });
    }
    return out;
}

bool isJumpZero(const std::string& m) { return m == "jz" || m == "je"; }
bool isJumpNotZero(const std::string& m) { return m == "jnz" || m == "jne"; }
bool isJumpBelow(const std::string& m) { return m == "jb" || m == "jc" || m == "jnae" || m == "jl" || m == "jnge"; }
bool isJumpAbove(const std::string& m) { return m == "ja" || m == "jnbe" || m == "jg" || m == "jnle"; }
bool isJumpBelowEq(const std::string& m) { return m == "jbe" || m == "jna" || m == "jle" || m == "jng"; }
bool isJumpAboveEq(const std::string& m) { return m == "jae" || m == "jnb" || m == "jnc" || m == "jge" || m == "jnl"; }

bool isOppositeCond(const std::string& a, const std::string& b) {
    return (isJumpZero(a) && isJumpNotZero(b)) || (isJumpNotZero(a) && isJumpZero(b)) ||
           (isJumpBelow(a) && isJumpAboveEq(b)) || (isJumpAboveEq(a) && isJumpBelow(b)) ||
           (isJumpAbove(a) && isJumpBelowEq(b)) || (isJumpBelowEq(a) && isJumpAbove(b));
}

bool isConditionalBranchInsn(const Instruction& ins) {
    if (ins.flow.kind == FlowKind::ConditionalBranch) return true;
    const std::string m = toLower(ins.mnemonic);
    return isJumpZero(m) || isJumpNotZero(m) || isJumpBelow(m) ||
           isJumpAbove(m) || isJumpBelowEq(m) || isJumpAboveEq(m);
}

// Inspect a few instructions at `targetVA` to see whether that block returns 0 (false/reject)
// or returns 1 (true/accept). Returns: -1 = reject(0), +1 = accept(1), 0 = unknown.
int classifyReturnBlock(const BinaryFile& bin, IDisassembler* decoder,
                        std::span<const uint8_t> pristineBytes, uint64_t targetVA, int depth = 0) {
    if (depth > 2) return 0;
    const auto insns = decodeSpan(bin, decoder, pristineBytes, targetVA, 48, 8);
    int val = 0;
    for (const auto& ins : insns) {
        const std::string m = toLower(ins.mnemonic);
        if (m == "xor" && ins.typedOperands.size() >= 2 &&
            ins.typedOperands[0].kind == OperandKind::Register &&
            ins.typedOperands[1].kind == OperandKind::Register &&
            canonReg(ins.typedOperands[0].registerName) == "rax" &&
            canonReg(ins.typedOperands[1].registerName) == "rax") {
            val = -1;
        } else if (m == "mov" && ins.typedOperands.size() >= 2 &&
                   ins.typedOperands[0].kind == OperandKind::Register &&
                   canonReg(ins.typedOperands[0].registerName) == "rax" &&
                   ins.typedOperands[1].kind == OperandKind::Immediate) {
            val = (ins.typedOperands[1].immediate == 0) ? -1 : 1;
        } else if (InstructionIsReturn(ins)) {
            return val;
        } else if (ins.flow.kind == FlowKind::UnconditionalBranch) {
            uint64_t next = 0;
            if (TryGetDirectTarget(ins, next) && next != targetVA)
                return classifyReturnBlock(bin, decoder, pristineBytes, next, depth + 1);
            break;
        } else if (InstructionIsCall(ins)) {
            // Calling ExitProcess with ecx != 0 is also a reject path.
            break;
        }
    }
    return 0;
}

struct ExtractedPredicate {
    uint64_t funcVA = 0;
    std::string funcName;
    int paramSlot = 1;
    bool rejectNonNull = false;
    uint32_t minLength = 0;
    uint32_t exactLength = 0;
    bool explicitLengthLoop = false;
    bool hasHashCheck = false;
    std::string hashAlgorithmName;
    uint64_t expectedHashValue = 0;
    bool hasExpectedHashValue = false;
    std::vector<StartupByteConstraint> constraints;
    std::vector<std::string> evidence;
    uint64_t internalGateVA = 0;
    bool hasInternalGate = false;
    bool internalGateJumpsToAccept = false;
};

struct LoadedByteInfo {
    int paramSlot = -1;
    uint32_t offset = 0;
    uint64_t insnVA = 0;
};

struct LastCompare {
    bool valid = false;
    bool isNullCheck = false;
    int paramSlot = -1;
    uint32_t offset = 0;
    uint8_t immValue = 0;
    uint64_t insnVA = 0;
    bool isLengthCompare = false;
    uint32_t lengthImm = 0;
    bool isHashCompare = false;
    uint64_t hashImm = 0;
};

// Analyze a single function for parameter buffer null/byte/length/hash checks.
std::vector<ExtractedPredicate> extractFunctionPredicates(
    const BinaryFile& bin, IDisassembler* decoder,
    std::span<const uint8_t> pristineBytes, const StartupFunctionSpan& fn) {

    const size_t maxBytes = std::clamp<size_t>(fn.size ? fn.size : 512u, 32u, 2048u);
    const auto insns = decodeSpan(bin, decoder, pristineBytes, fn.address, maxBytes, 180);
    if (insns.size() < 2) return {};

    // Map canonical register name -> parameter slot (1..4)
    std::unordered_map<std::string, int> regParam;
    if (bin.is64Bit()) {
        if (isWin64Abi(bin)) {
            regParam["rcx"] = 1; regParam["rdx"] = 2; regParam["r8"] = 3; regParam["r9"] = 4;
        } else {
            regParam["rdi"] = 1; regParam["rsi"] = 2; regParam["rdx"] = 3; regParam["rcx"] = 4;
        }
    }

    // Track loaded byte values from [param + offset] into a register (e.g. rax/al)
    std::unordered_map<std::string, LoadedByteInfo> loadedByte;
    // Track simple strlen-like loop counter register -> paramSlot
    std::unordered_map<std::string, int> lenCounterParam;

    std::map<int, ExtractedPredicate> bySlot;
    auto getPred = [&](int slot) -> ExtractedPredicate& {
        auto& p = bySlot[slot];
        if (!p.funcVA) {
            p.funcVA = fn.address;
            p.funcName = fn.name;
            p.paramSlot = slot;
        }
        return p;
    };

    // Pre-scan function instructions for hash/checksum constants, crc32 opcodes,
    // backward byte-accumulation loops, and strlen-family calls.
    bool sawFnv32Basis = false, sawFnv32Prime = false;
    bool sawFnv64Basis = false, sawFnv64Prime = false;
    bool sawCrc32 = false, sawDjb2Basis = false;
    bool sawBackwardLoop = false;
    bool sawXorAccum = false, sawAddAccum = false, sawMulOrShiftAccum = false;
    std::unordered_map<std::string, int> hashAccParam;
    int activeLoopParamSlot = 1;

    for (size_t i = 0; i < insns.size(); ++i) {
        const auto& ins = insns[i];
        const std::string m = toLower(ins.mnemonic);
        const std::string opsLow = toLower(ins.operands);
        if (m == "crc32") sawCrc32 = true;
        if (opsLow.find("811c9dc5") != std::string::npos) sawFnv32Basis = true;
        if (opsLow.find("1000193") != std::string::npos || opsLow.find("01000193") != std::string::npos) sawFnv32Prime = true;
        if (opsLow.find("cbf29ce484222325") != std::string::npos) sawFnv64Basis = true;
        if (opsLow.find("100000001b3") != std::string::npos) sawFnv64Prime = true;
        if (opsLow.find("edb88320") != std::string::npos || opsLow.find("04c11db7") != std::string::npos) sawCrc32 = true;
        if (opsLow.find("0x1505") != std::string::npos || opsLow.find("5381") != std::string::npos) sawDjb2Basis = true;
        for (const auto& op : ins.typedOperands) {
            if (op.kind == OperandKind::Immediate) {
                const uint32_t lo32 = static_cast<uint32_t>(op.immediate & 0xFFFFFFFFull);
                if (lo32 == 0x811C9DC5u) sawFnv32Basis = true;
                if (lo32 == 0x01000193u) sawFnv32Prime = true;
                if (op.immediate == 0xCBF29CE484222325ull) sawFnv64Basis = true;
                if (op.immediate == 0x100000001B3ull) sawFnv64Prime = true;
                if (lo32 == 0xEDB88320u || lo32 == 0x04C11DB7u) sawCrc32 = true;
                if (op.immediate == 5381u) sawDjb2Basis = true;
            }
        }
        uint64_t brTarget = 0;
        if (isConditionalBranchInsn(ins) && TryGetDirectTarget(ins, brTarget) &&
            brTarget >= fn.address && brTarget < ins.address) {
            sawBackwardLoop = true;
        }
    }

    std::string detectedHashAlgo;
    if (sawFnv64Basis || sawFnv64Prime) detectedHashAlgo = "FNV-1a 64-bit";
    else if (sawFnv32Basis || sawFnv32Prime) detectedHashAlgo = "FNV-1a 32-bit";
    else if (sawCrc32) detectedHashAlgo = "CRC32";
    else if (sawDjb2Basis) detectedHashAlgo = "DJB2 32-bit";

    LastCompare lastCmp;
    auto memParamSlot = [&](const TypedOperand& op, uint32_t& dispOut) -> int {
        if (op.kind != OperandKind::Memory) return -1;
        const std::string base = canonReg(op.baseRegister);
        const int64_t disp = op.displacementValid ? op.displacement : 0;
        // x86 stack argument load: [esp+4*slot] or [ebp+4+4*slot]
        if (!bin.is64Bit() && (base == "esp" || base == "ebp")) {
            if (base == "esp" && disp >= 4 && disp <= 16 && (disp % 4) == 0)
                return static_cast<int>(disp / 4);
            if (base == "ebp" && disp >= 8 && disp <= 20 && (disp % 4) == 0)
                return static_cast<int>((disp - 4) / 4);
        }
        auto it = regParam.find(base);
        if (it == regParam.end()) return -1;
        if (disp < 0 || disp > 256) return -1;
        dispOut = static_cast<uint32_t>(disp);
        return it->second;
    };

    for (size_t i = 0; i < insns.size(); ++i) {
        const auto& ins = insns[i];
        const std::string m = toLower(ins.mnemonic);

        // Seed hash accumulator register when moving a known hash basis constant (e.g. mov eax, 0x811c9dc5)
        if (m == "mov" && ins.typedOperands.size() >= 2 &&
            ins.typedOperands[0].kind == OperandKind::Register &&
            ins.typedOperands[1].kind == OperandKind::Immediate) {
            const std::string dst = canonReg(ins.typedOperands[0].registerName);
            const uint64_t imm = ins.typedOperands[1].immediate;
            const uint32_t lo32 = static_cast<uint32_t>(imm & 0xFFFFFFFFull);
            if (lo32 == 0x811C9DC5u || imm == 0xCBF29CE484222325ull ||
                lo32 == 5381u || lo32 == 0xFFFFFFFFu) {
                hashAccParam[dst] = activeLoopParamSlot;
                regParam.erase(dst);
                loadedByte.erase(dst);
                continue;
            }
        }

        // Register aliasing: mov dst, src
        if (m == "mov" && ins.typedOperands.size() >= 2 &&
            ins.typedOperands[0].kind == OperandKind::Register) {
            const std::string dst = canonReg(ins.typedOperands[0].registerName);
            const auto& src = ins.typedOperands[1];
            if (src.kind == OperandKind::Register) {
                const std::string sr = canonReg(src.registerName);
                auto it = regParam.find(sr);
                if (it != regParam.end()) {
                    regParam[dst] = it->second;
                    activeLoopParamSlot = it->second;
                } else {
                    regParam.erase(dst);
                }
                auto lit = loadedByte.find(sr);
                if (lit != loadedByte.end()) loadedByte[dst] = lit->second;
                else loadedByte.erase(dst);
                auto hit = hashAccParam.find(sr);
                if (hit != hashAccParam.end()) hashAccParam[dst] = hit->second;
                continue;
            }
            if (src.kind == OperandKind::Memory) {
                // x86 loading arg pointer from stack: mov reg, [esp+4] / [ebp+8]
                if (!bin.is64Bit() && src.widthBits == 32) {
                    const std::string base = canonReg(src.baseRegister);
                    const int64_t d = src.displacementValid ? src.displacement : 0;
                    if (base == "esp" && d >= 4 && d <= 16 && (d % 4) == 0) {
                        regParam[dst] = static_cast<int>(d / 4);
                        loadedByte.erase(dst);
                        continue;
                    }
                    if (base == "ebp" && d >= 8 && d <= 20 && (d % 4) == 0) {
                        regParam[dst] = static_cast<int>((d - 4) / 4);
                        loadedByte.erase(dst);
                        continue;
                    }
                }
                // Byte load: mov al, byte ptr [param + disp] or [param + idx]
                if (src.widthBits == 8 || ins.typedOperands[0].widthBits == 8) {
                    uint32_t disp = 0;
                    const int slot = memParamSlot(src, disp);
                    if (slot > 0 && src.indexRegister.empty()) {
                        loadedByte[dst] = { slot, disp, ins.address };
                        activeLoopParamSlot = slot;
                        continue;
                    } else if (slot > 0 && !src.indexRegister.empty()) {
                        lenCounterParam[canonReg(src.indexRegister)] = slot;
                        loadedByte[dst] = { slot, 0, ins.address };
                        activeLoopParamSlot = slot;
                        continue;
                    }
                }
            }
            regParam.erase(dst);
            loadedByte.erase(dst);
            continue;
        }

        // movzx / movsx byte load: movzx eax, byte ptr [param + disp]
        if ((m == "movzx" || m == "movsx") && ins.typedOperands.size() >= 2 &&
            ins.typedOperands[0].kind == OperandKind::Register &&
            ins.typedOperands[1].kind == OperandKind::Memory &&
            ins.typedOperands[1].widthBits == 8) {
            const std::string dst = canonReg(ins.typedOperands[0].registerName);
            uint32_t disp = 0;
            const int slot = memParamSlot(ins.typedOperands[1], disp);
            if (slot > 0 && ins.typedOperands[1].indexRegister.empty()) {
                loadedByte[dst] = { slot, disp, ins.address };
                activeLoopParamSlot = slot;
            } else if (slot > 0 && !ins.typedOperands[1].indexRegister.empty()) {
                // Indexed scan loop (e.g. [rcx + rax]) -> mark index reg as length counter & track loaded loop byte
                lenCounterParam[canonReg(ins.typedOperands[1].indexRegister)] = slot;
                loadedByte[dst] = { slot, 0, ins.address };
                activeLoopParamSlot = slot;
            } else {
                loadedByte.erase(dst);
            }
            regParam.erase(dst);
            continue;
        }

        // Track rolling hash / checksum accumulation over loaded input bytes (`xor acc, byteReg`, `add acc, byteReg`, `crc32 acc, ...`, `imul acc, ...`)
        if ((m == "xor" || m == "add" || m == "crc32" || m == "imul" || m == "rol" || m == "ror" || m == "shl") &&
            ins.typedOperands.size() >= 2 &&
            ins.typedOperands[0].kind == OperandKind::Register) {
            const std::string dst = canonReg(ins.typedOperands[0].registerName);
            const auto& rhs = ins.typedOperands[1];
            const bool selfZero = (m == "xor" && rhs.kind == OperandKind::Register &&
                                   canonReg(rhs.registerName) == dst);
            if (!selfZero) {
                int slotFromByte = -1;
                if (rhs.kind == OperandKind::Register) {
                    auto lit = loadedByte.find(canonReg(rhs.registerName));
                    if (lit != loadedByte.end()) slotFromByte = lit->second.paramSlot;
                } else if (rhs.kind == OperandKind::Memory) {
                    uint32_t disp = 0;
                    slotFromByte = memParamSlot(rhs, disp);
                }
                if (slotFromByte > 0) {
                    hashAccParam[dst] = slotFromByte;
                    if (m == "xor") sawXorAccum = true;
                    if (m == "add") sawAddAccum = true;
                    if (m == "crc32") sawCrc32 = true;
                } else if (hashAccParam.count(dst) && (m == "imul" || m == "rol" || m == "ror" || m == "shl")) {
                    sawMulOrShiftAccum = true;
                }
            }
        }

        // test reg, reg -> null check on param pointer OR zero check on loaded byte
        if (m == "test" && ins.typedOperands.size() >= 2 &&
            ins.typedOperands[0].kind == OperandKind::Register &&
            ins.typedOperands[1].kind == OperandKind::Register &&
            canonReg(ins.typedOperands[0].registerName) == canonReg(ins.typedOperands[1].registerName)) {
            const std::string reg = canonReg(ins.typedOperands[0].registerName);
            lastCmp = {};
            if (auto lit = loadedByte.find(reg); lit != loadedByte.end()) {
                lastCmp.valid = true;
                lastCmp.paramSlot = lit->second.paramSlot;
                lastCmp.offset = lit->second.offset;
                lastCmp.immValue = 0;
                lastCmp.insnVA = ins.address;
            } else if (auto pit = regParam.find(reg); pit != regParam.end()) {
                lastCmp.valid = true;
                lastCmp.isNullCheck = true;
                lastCmp.paramSlot = pit->second;
                lastCmp.insnVA = ins.address;
            }
            continue;
        }

        // cmp lhs, imm
        if (m == "cmp" && ins.typedOperands.size() >= 2 &&
            ins.typedOperands[1].kind == OperandKind::Immediate) {
            const auto& lhs = ins.typedOperands[0];
            const uint64_t imm = ins.typedOperands[1].immediate;
            lastCmp = {};
            if (lhs.kind == OperandKind::Memory && lhs.widthBits == 8) {
                uint32_t disp = 0;
                const int slot = memParamSlot(lhs, disp);
                if (slot > 0 && lhs.indexRegister.empty() && imm <= 0xFF) {
                    lastCmp.valid = true;
                    lastCmp.paramSlot = slot;
                    lastCmp.offset = disp;
                    lastCmp.immValue = static_cast<uint8_t>(imm);
                    lastCmp.insnVA = ins.address;
                } else if (slot > 0 && !lhs.indexRegister.empty() && imm == 0) {
                    lenCounterParam[canonReg(lhs.indexRegister)] = slot;
                }
            } else if (lhs.kind == OperandKind::Register) {
                const std::string reg = canonReg(lhs.registerName);
                auto hit = hashAccParam.find(reg);
                if (hit != hashAccParam.end() && (imm > 0xFF || !detectedHashAlgo.empty() || sawBackwardLoop)) {
                    lastCmp.valid = true;
                    lastCmp.isHashCompare = true;
                    lastCmp.paramSlot = hit->second;
                    lastCmp.hashImm = imm;
                    lastCmp.insnVA = ins.address;
                } else if (!detectedHashAlgo.empty() && imm > 0xFFFFu) {
                    lastCmp.valid = true;
                    lastCmp.isHashCompare = true;
                    lastCmp.paramSlot = activeLoopParamSlot > 0 ? activeLoopParamSlot : 1;
                    lastCmp.hashImm = imm;
                    lastCmp.insnVA = ins.address;
                } else if (auto cit = lenCounterParam.find(reg); cit != lenCounterParam.end() && imm > 0 && imm <= 256) {
                    lastCmp.valid = true;
                    lastCmp.isLengthCompare = true;
                    lastCmp.paramSlot = cit->second;
                    lastCmp.lengthImm = static_cast<uint32_t>(imm);
                    lastCmp.insnVA = ins.address;
                } else if (auto lit = loadedByte.find(reg); lit != loadedByte.end() && imm <= 0xFF) {
                    lastCmp.valid = true;
                    lastCmp.paramSlot = lit->second.paramSlot;
                    lastCmp.offset = lit->second.offset;
                    lastCmp.immValue = static_cast<uint8_t>(imm);
                    lastCmp.insnVA = ins.address;
                } else if (auto pit = regParam.find(reg); pit != regParam.end() && imm == 0) {
                    lastCmp.valid = true;
                    lastCmp.isNullCheck = true;
                    lastCmp.paramSlot = pit->second;
                    lastCmp.insnVA = ins.address;
                }
            }
            continue;
        }

        // Conditional branch consuming `lastCmp`
        if (lastCmp.valid && isConditionalBranchInsn(ins)) {
            uint64_t target = 0;
            const bool hasTarget = TryGetDirectTarget(ins, target);
            if (hasTarget && target < ins.address && target >= fn.address) {
                // Backward loop latch branch — do not misclassify as failure exit gate
                lastCmp = {};
                continue;
            }
            int targetRole = hasTarget ? classifyReturnBlock(bin, decoder, pristineBytes, target) : 0;
            int fallRole = 0;
            if (i + 1 < insns.size()) {
                fallRole = classifyReturnBlock(bin, decoder, pristineBytes, insns[i + 1].address);
                if (targetRole == 0 && fallRole != 0) targetRole = -fallRole;
            }
            const bool jumpsToAccept = (targetRole == 1) || (fallRole == -1);
            const bool jumpsToReject = !jumpsToAccept && ((targetRole == -1) ||
                (targetRole == 0 && hasTarget && target > ins.address &&
                 (isJumpNotZero(m) || isJumpBelow(m) || (isJumpZero(m) && (lastCmp.isNullCheck || lastCmp.immValue == 0)))));

            auto& pred = getPred(lastCmp.paramSlot);
            if (!pred.hasInternalGate) {
                pred.internalGateVA = ins.address;
                pred.hasInternalGate = true;
                pred.internalGateJumpsToAccept = jumpsToAccept;
            }

            if (lastCmp.isNullCheck) {
                if ((isJumpZero(m) && jumpsToReject) || (isJumpNotZero(m) && jumpsToAccept)) {
                    pred.rejectNonNull = true;
                    pred.evidence.push_back("Non-empty / non-NULL pointer check at " + hexVa(lastCmp.insnVA) + " (" + InstructionText(ins) + ")");
                }
            } else if (lastCmp.isHashCompare) {
                pred.hasHashCheck = true;
                pred.hasExpectedHashValue = true;
                pred.expectedHashValue = lastCmp.hashImm;
                if (!detectedHashAlgo.empty()) {
                    pred.hashAlgorithmName = detectedHashAlgo;
                } else if (sawXorAccum && sawMulOrShiftAccum) {
                    pred.hashAlgorithmName = "Rolling XOR-Multiply Hash";
                } else if (sawXorAccum && !sawAddAccum) {
                    pred.hashAlgorithmName = "XOR Byte Checksum";
                } else if (sawAddAccum && !sawXorAccum && !sawMulOrShiftAccum) {
                    pred.hashAlgorithmName = "Additive Byte Sum";
                } else {
                    pred.hashAlgorithmName = "Rolling Hash / Checksum";
                }
                pred.internalGateVA = ins.address;
                pred.hasInternalGate = true;
                pred.internalGateJumpsToAccept = jumpsToAccept;
                pred.evidence.push_back(pred.hashAlgorithmName + " digest compared against " +
                                        hexVa(lastCmp.hashImm) + " at " + hexVa(lastCmp.insnVA) +
                                        " (gate " + InstructionText(ins) + ")");
            } else if (lastCmp.isLengthCompare) {
                if ((isJumpBelow(m) && jumpsToReject) || (isJumpAboveEq(m) && jumpsToAccept)) {
                    pred.minLength = std::max(pred.minLength, lastCmp.lengthImm);
                    pred.explicitLengthLoop = true;
                    pred.evidence.push_back("Input length >= " + std::to_string(lastCmp.lengthImm) +
                                            " characters checked at " + hexVa(lastCmp.insnVA));
                } else if ((isJumpNotZero(m) && jumpsToReject) || (isJumpZero(m) && jumpsToAccept)) {
                    pred.minLength = std::max(pred.minLength, lastCmp.lengthImm);
                    pred.exactLength = lastCmp.lengthImm;
                    pred.explicitLengthLoop = true;
                    pred.evidence.push_back("Exact input length == " + std::to_string(lastCmp.lengthImm) +
                                            " characters checked at " + hexVa(lastCmp.insnVA));
                }
            } else {
                const uint32_t off = lastCmp.offset;
                const uint8_t val = lastCmp.immValue;
                if (val == 0) {
                    if ((isJumpZero(m) && jumpsToReject) || (isJumpNotZero(m) && jumpsToAccept)) {
                        pred.constraints.push_back({ off, StartupByteOp::NonZero, 0, lastCmp.insnVA });
                        pred.minLength = std::max(pred.minLength, off + 1);
                        pred.evidence.push_back("Character at index " + std::to_string(off) + " must be non-NUL (length >= " +
                                                std::to_string(off + 1) + ") at " + hexVa(lastCmp.insnVA));
                    } else if ((isJumpNotZero(m) && jumpsToReject) || (isJumpZero(m) && jumpsToAccept)) {
                        pred.exactLength = (pred.exactLength == 0) ? off : std::min(pred.exactLength, off);
                        pred.evidence.push_back("NUL terminator required at index " + std::to_string(off) +
                                                " (exact length " + std::to_string(off) + ") at " + hexVa(lastCmp.insnVA));
                    }
                } else {
                    if ((isJumpNotZero(m) && jumpsToReject) || (isJumpZero(m) && jumpsToAccept)) {
                        pred.constraints.push_back({ off, StartupByteOp::Eq, val, lastCmp.insnVA });
                        pred.minLength = std::max(pred.minLength, off + 1);
                        pred.evidence.push_back("byte[" + std::to_string(off) + "] == " + printableByte(val) + " at " + hexVa(lastCmp.insnVA));
                    } else if ((isJumpZero(m) && jumpsToReject) || (isJumpNotZero(m) && jumpsToAccept)) {
                        pred.constraints.push_back({ off, StartupByteOp::Ne, val, lastCmp.insnVA });
                        pred.evidence.push_back("byte[" + std::to_string(off) + "] != " + printableByte(val) + " at " + hexVa(lastCmp.insnVA));
                    } else if ((isJumpBelow(m) && jumpsToReject) || (isJumpAboveEq(m) && jumpsToAccept)) {
                        pred.constraints.push_back({ off, StartupByteOp::Ge, val, lastCmp.insnVA });
                        pred.minLength = std::max(pred.minLength, off + 1);
                        pred.evidence.push_back("byte[" + std::to_string(off) + "] >= " + printableByte(val) + " at " + hexVa(lastCmp.insnVA));
                    } else if ((isJumpAbove(m) && jumpsToReject) || (isJumpBelowEq(m) && jumpsToAccept)) {
                        pred.constraints.push_back({ off, StartupByteOp::Le, val, lastCmp.insnVA });
                        pred.evidence.push_back("byte[" + std::to_string(off) + "] <= " + printableByte(val) + " at " + hexVa(lastCmp.insnVA));
                    }
                }
            }
            lastCmp = {};
            continue;
        }

        // Calls: detect strlen / lstrlen / wcslen setting rax to length of active parameter!
        if (InstructionIsCall(ins)) {
            const std::string opsLow = toLower(ins.operands);
            if (containsAny(opsLow, { "strlen", "lstrlena", "lstrlenw", "wcslen", "strnlen" })) {
                int argSlot = 1;
                if (bin.is64Bit()) {
                    const char* arg1 = isWin64Abi(bin) ? "rcx" : "rdi";
                    if (auto it = regParam.find(arg1); it != regParam.end()) argSlot = it->second;
                }
                lenCounterParam["rax"] = argSlot;
            } else {
                lenCounterParam.erase("rax");
            }
            loadedByte.erase("rax");
            hashAccParam.erase("rax");
            lastCmp = {};
        }
    }

    std::vector<ExtractedPredicate> results;
    for (auto& [slot, pred] : bySlot) {
        if (!pred.constraints.empty() || pred.minLength > 0 || pred.exactLength > 0 || pred.hasHashCheck) {
            std::sort(pred.constraints.begin(), pred.constraints.end(),
                      [](const StartupByteConstraint& a, const StartupByteConstraint& b) {
                          return a.offset != b.offset ? a.offset < b.offset : a.insnVA < b.insnVA;
                      });
            results.push_back(std::move(pred));
        }
    }
    return results;
}

// Inspect whether a gate branch jumps OVER a rejection block to accept (`true`),
// or jumps TO a rejection block (`false`).
bool inspectGateBranchPolarityJumpsToAccept(const BinaryFile& bin, IDisassembler* decoder,
                                            std::span<const uint8_t> pristineBytes,
                                            uint64_t gateVA) {
    const auto insns = decodeSpan(bin, decoder, pristineBytes, gateVA, 32, 2);
    if (insns.empty() || !isConditionalBranchInsn(insns.front())) return false;
    uint64_t target = 0;
    if (TryGetDirectTarget(insns.front(), target)) {
        const int targetRole = classifyReturnBlock(bin, decoder, pristineBytes, target);
        if (targetRole == 1) return true;
        if (targetRole == -1) return false;
    }
    if (insns.size() >= 2) {
        const int fallRole = classifyReturnBlock(bin, decoder, pristineBytes, insns[1].address);
        if (fallRole == -1) return true;
    }
    return false;
}

// Inspect a gate instruction in pristine vs current bytes.
StartupGateSummary inspectGateAt(const BinaryFile& bin, IDisassembler* decoder,
                                 std::span<const uint8_t> pristineBytes,
                                 uint64_t gateVA, const std::string& name) {
    StartupGateSummary g;
    g.gateVA = gateVA;
    g.name = name;

    const auto origInsns = decodeSpan(bin, decoder, pristineBytes, gateVA, 16, 1);
    const auto curInsns  = decodeSpan(bin, decoder, {}, gateVA, 16, 1);
    g.originalInsn = origInsns.empty() ? "<unreadable>" : InstructionText(origInsns.front());
    g.currentInsn  = curInsns.empty()  ? "<unreadable>" : InstructionText(curInsns.front());

    size_t origAvail = 0, curAvail = 0;
    const uint8_t* op = ptrAtVa(bin, pristineBytes, gateVA, origAvail);
    const uint8_t* cp = bin.ptrFromVA(gateVA, curAvail);
    const size_t checkLen = origInsns.empty() ? 2u : std::min<size_t>({ static_cast<size_t>(origInsns.front().length), origAvail, curAvail });
    const bool bytesIdentical = op && cp && checkLen > 0 && std::memcmp(op, cp, checkLen) == 0;

    if (bytesIdentical || pristineBytes.empty()) {
        g.mode = StartupGateMode::Enforced;
        g.plainImpact = "Gate branch is intact (pristine bytes); startup enforces this check.";
        return g;
    }

    // Check if every byte of the original gate instruction is now NOP (0x90) or decoded as nop / jmp.
    bool allNop = checkLen > 0;
    for (size_t i = 0; i < checkLen; ++i)
        if (cp[i] != 0x90u) { allNop = false; break; }

    const std::string om = origInsns.empty() ? "" : toLower(origInsns.front().mnemonic);
    const std::string cm = curInsns.empty()  ? "" : toLower(curInsns.front().mnemonic);

    if (allNop || cm == "nop") {
        g.mode = StartupGateMode::BypassedByPatch;
        g.plainImpact = "Patched to NOP: conditional reject jump never triggers, bypassing this startup gate.";
    } else if (!om.empty() && !cm.empty() && isOppositeCond(om, cm)) {
        g.mode = StartupGateMode::InvertedByPatch;
        g.plainImpact = "Branch condition inverted (" + om + " -> " + cm + "): pass/fail logic is reversed.";
    } else if (cm == "jmp") {
        g.mode = StartupGateMode::BypassedByPatch;
        g.plainImpact = "Patched to unconditional jump: original conditional check always takes passing path.";
    } else {
        g.mode = StartupGateMode::ModifiedByPatch;
        g.plainImpact = "Gate bytes were modified (" + g.originalInsn + " -> " + g.currentInsn + ").";
    }
    return g;
}

// Find a caller conditional gate immediately after `call <calleeVA>`.
bool findCallerGateForCallee(const BinaryFile& bin, IDisassembler* decoder,
                             std::span<const uint8_t> pristineBytes,
                             std::span<const StartupFunctionSpan> funcs,
                             uint64_t calleeVA, uint64_t& gateVAOut) {
    gateVAOut = 0;
    for (const auto& fn : funcs) {
        if (fn.address == calleeVA) continue;
        const size_t maxBytes = std::clamp<size_t>(fn.size ? fn.size : 512u, 32u, 2048u);
        const auto insns = decodeSpan(bin, decoder, pristineBytes, fn.address, maxBytes, 180);
        for (size_t i = 0; i < insns.size(); ++i) {
            uint64_t target = 0;
            if (!InstructionIsCall(insns[i]) || !TryGetDirectTarget(insns[i], target) || target != calleeVA)
                continue;
            // Look up to 4 instructions ahead for a conditional branch testing return value.
            for (size_t k = i + 1; k < insns.size() && k <= i + 4; ++k) {
                if (isConditionalBranchInsn(insns[k])) {
                    gateVAOut = insns[k].address;
                    return true;
                }
                if (InstructionIsCall(insns[k]) || InstructionIsReturn(insns[k])) break;
            }
        }
    }
    return false;
}

bool satisfiesConstraint(std::string_view s, const StartupByteConstraint& c) {
    if (c.offset >= s.size()) return false;
    const uint8_t b = static_cast<uint8_t>(s[c.offset]);
    switch (c.op) {
    case StartupByteOp::Eq:      return b == c.value;
    case StartupByteOp::Ne:      return b != c.value;
    case StartupByteOp::Ge:      return b >= c.value;
    case StartupByteOp::Le:      return b <= c.value;
    case StartupByteOp::NonZero: return b != 0;
    }
    return false;
}

std::string synthesizeValidExample(StartupReqKind kind, uint32_t minLength,
                                   const std::vector<StartupByteConstraint>& constraints) {
    uint32_t targetLen = std::max<uint32_t>(minLength, 3u);
    for (const auto& c : constraints) targetLen = std::max<uint32_t>(targetLen, c.offset + 1);

    std::string base;
    if (kind == StartupReqKind::LoginDate) {
        targetLen = std::max<uint32_t>(targetLen, 10u);
        base = "2026-01-15";
    } else if (kind == StartupReqKind::LicenseKey) {
        targetLen = std::max<uint32_t>(targetLen, 10u);
        base = "DS-2026-OK";
    } else {
        targetLen = std::max<uint32_t>(targetLen, 5u);
        base = "Alice";
    }
    while (base.size() < targetLen) base.push_back(kind == StartupReqKind::LoginDate ? '0' : '1');
    if (base.size() > targetLen && targetLen >= 3) base.resize(targetLen);

    // Apply Eq constraints verbatim first.
    for (const auto& c : constraints) {
        if (c.op == StartupByteOp::Eq && c.offset < base.size())
            base[c.offset] = static_cast<char>(c.value);
    }
    // Satisfy Ge/Le/Ne/NonZero constraints if base char doesn't already match.
    for (const auto& c : constraints) {
        if (c.offset >= base.size() || satisfiesConstraint(base, c)) continue;
        if (c.op == StartupByteOp::Ge) base[c.offset] = static_cast<char>(std::max<uint8_t>(c.value, '0'));
        else if (c.op == StartupByteOp::Le) base[c.offset] = static_cast<char>(std::min<uint8_t>(c.value, '9'));
        else if (c.op == StartupByteOp::Ne) base[c.offset] = (c.value == 'A') ? 'B' : 'A';
        else if (c.op == StartupByteOp::NonZero) base[c.offset] = 'x';
    }
    return base;
}

std::string formatConstraintsSummary(uint32_t minLength, bool rejectNonNull,
                                     const std::vector<StartupByteConstraint>& constraints) {
    std::vector<std::string> parts;
    if (rejectNonNull) parts.push_back("non-NULL");
    if (minLength > 0) parts.push_back("length >= " + std::to_string(minLength));

    // Collapse contiguous Eq byte runs starting at 0 into a prefix literal (e.g. prefix "2026-").
    std::string prefix;
    uint32_t nextOff = 0;
    for (const auto& c : constraints) {
        if (c.op == StartupByteOp::Eq && c.offset == nextOff && c.value >= 0x20 && c.value < 0x7F) {
            prefix.push_back(static_cast<char>(c.value));
            ++nextOff;
        }
    }
    if (!prefix.empty()) parts.push_back("prefix \"" + prefix + "\"");

    for (const auto& c : constraints) {
        if (c.op == StartupByteOp::Eq && c.offset < nextOff) continue;
        if (c.op == StartupByteOp::NonZero) continue; // captured by minLength
        std::string opStr = "==";
        if (c.op == StartupByteOp::Ne) opStr = "!=";
        else if (c.op == StartupByteOp::Ge) opStr = ">=";
        else if (c.op == StartupByteOp::Le) opStr = "<=";
        parts.push_back("byte[" + std::to_string(c.offset) + "] " + opStr + " " + printableByte(c.value));
    }
    if (parts.empty()) return "Validated byte predicate";
    std::string out;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i) out += ", ";
        out += parts[i];
    }
    return out;
}

StartupReqKind classifyPredicateKind(const ExtractedPredicate& p,
                                     const std::vector<StartupStringRef>& strings) {
    const std::string fnLower = toLower(p.funcName);
    if (p.hasHashCheck && !containsAny(fnLower, { "login", "user", "date" }))
        return StartupReqKind::HashChecksum;
    if (containsAny(fnLower, { "hash", "crc", "checksum", "digest", "fnv", "sha" }))
        return StartupReqKind::HashChecksum;
    if (containsAny(fnLower, { "date", "time", "expir", "day", "year" }))
        return StartupReqKind::LoginDate;
    if (containsAny(fnLower, { "licens", "serial", "activat", "key", "token" }))
        return StartupReqKind::LicenseKey;
    if (containsAny(fnLower, { "len", "length", "size_check" }) && p.constraints.empty() && !p.hasHashCheck)
        return StartupReqKind::InputLength;
    if (containsAny(fnLower, { "login", "user", "name", "account", "operator" }))
        return StartupReqKind::LoginName;

    if (p.hasHashCheck) return StartupReqKind::HashChecksum;
    if (p.constraints.empty() && (p.minLength > 0 || p.exactLength > 0) && p.explicitLengthLoop)
        return StartupReqKind::InputLength;

    // Inspect literal prefix bytes extracted from instructions!
    std::string prefix;
    uint32_t nextOff = 0;
    for (const auto& c : p.constraints) {
        if (c.op == StartupByteOp::Eq && c.offset == nextOff && c.value >= 0x20 && c.value < 0x7F) {
            prefix.push_back(static_cast<char>(c.value));
            ++nextOff;
        }
    }
    // Date shape: e.g. "2026-" / "2025-" / "202" + '-' or '/'
    if (prefix.size() >= 4 &&
        std::isdigit(static_cast<unsigned char>(prefix[0])) &&
        std::isdigit(static_cast<unsigned char>(prefix[1])) &&
        std::isdigit(static_cast<unsigned char>(prefix[2])) &&
        std::isdigit(static_cast<unsigned char>(prefix[3])) &&
        (prefix.size() == 4 || prefix[4] == '-' || prefix[4] == '/')) {
        return StartupReqKind::LoginDate;
    }

    // Check binary strings for license/activation vs login/session cues
    bool hasLicenseCue = false, hasLoginCue = false, hasDateCue = false;
    for (const auto& s : strings) {
        const std::string ls = toLower(s.text);
        if (containsAny(ls, { "license", "serial", "activation", "product key" })) hasLicenseCue = true;
        if (containsAny(ls, { "login", "username", "operator", "portal" })) hasLoginCue = true;
        if (containsAny(ls, { "date", "yyyy-mm-dd", "session_date" })) hasDateCue = true;
    }
    if (prefix.size() >= 2 && prefix.find('-') != std::string::npos && hasLicenseCue)
        return StartupReqKind::LicenseKey;
    if (hasLicenseCue && !hasLoginCue)
        return StartupReqKind::LicenseKey;
    if (p.paramSlot == 2 && hasDateCue)
        return StartupReqKind::LoginDate;
    return StartupReqKind::LoginName;
}

bool isFunctionForcedReturnTrue(const BinaryFile& bin, uint64_t funcVA) {
    size_t avail = 0;
    const uint8_t* ptr = bin.ptrFromVA(funcVA, avail);
    if (!ptr || avail < 3) return false;
    // B8 01 00 00 00 C3 (`mov eax, 1; ret`)
    if (avail >= 6 && ptr[0] == 0xB8 && ptr[1] == 0x01 && ptr[2] == 0x00 &&
        ptr[3] == 0x00 && ptr[4] == 0x00 && ptr[5] == 0xC3) {
        return true;
    }
    // 6A 01 58 C3 (`push 1; pop rax; ret`)
    if (avail >= 4 && ptr[0] == 0x6A && ptr[1] == 0x01 && ptr[2] == 0x58 && ptr[3] == 0xC3) {
        return true;
    }
    return false;
}

void populatePlainExplanationAndBypasses(StartupRequirement& r, const std::string& fnName) {
    // Extract contiguous leading literal prefix if any
    std::string prefix;
    uint32_t nextOff = 0;
    for (const auto& c : r.byteConstraints) {
        if (c.op == StartupByteOp::Eq && c.offset == nextOff && c.value >= 0x20 && c.value < 0x7F) {
            prefix.push_back(static_cast<char>(c.value));
            ++nextOff;
        }
    }

    r.plainRuleSteps.clear();
    if (r.rejectNonNullRequired) {
        r.plainRuleSteps.push_back("Input pointer in " + r.parameterLocation + " must not be NULL or empty.");
    }
    if (r.exactLength > 0) {
        r.plainRuleSteps.push_back("Length check: input must be exactly " + std::to_string(r.exactLength) + " characters long.");
    } else if (r.minLength > 0) {
        r.plainRuleSteps.push_back("Length check: input must be at least " + std::to_string(r.minLength) + " characters long.");
    }
    if (!prefix.empty()) {
        r.plainRuleSteps.push_back("Prefix check: input must begin with \"" + prefix + "\".");
    }
    for (const auto& c : r.byteConstraints) {
        if (c.op == StartupByteOp::Eq && c.offset < nextOff) continue;
        if (c.op == StartupByteOp::NonZero) continue;
        std::string verb = "equal ";
        if (c.op == StartupByteOp::Ne) verb = "not equal ";
        else if (c.op == StartupByteOp::Ge) verb = "be >= ";
        else if (c.op == StartupByteOp::Le) verb = "be <= ";
        r.plainRuleSteps.push_back("Character #" + std::to_string(c.offset + 1) +
                                   " (offset +" + std::to_string(c.offset) + ") must " +
                                   verb + printableByte(c.value) + ".");
    }
    if (r.hasHashCheck) {
        std::string hStep = "Hash check: computes " +
            (r.hashAlgorithmName.empty() ? std::string("a rolling checksum") : r.hashAlgorithmName) +
            " over the input bytes";
        if (r.hasExpectedHashValue) {
            hStep += " and checks that the digest equals " + hexVa(r.expectedHashValue);
        }
        hStep += ".";
        r.plainRuleSteps.push_back(std::move(hStep));
    }

    // Build human-friendly category label & "what this check does"
    if (r.hasHashCheck && (r.minLength > 0 || r.exactLength > 0)) {
        r.checkCategoryLabel = "Length & " + (r.hashAlgorithmName.empty() ? std::string("Hash") : r.hashAlgorithmName) + " Check";
        r.whatItChecks = "Measures the length of the input in " + r.parameterLocation +
                         " and verifies that its " + r.hashAlgorithmName + " digest matches " +
                         (r.hasExpectedHashValue ? hexVa(r.expectedHashValue) : std::string("the expected checksum")) + ".";
    } else if (r.hasHashCheck) {
        r.checkCategoryLabel = (r.hashAlgorithmName.empty() ? std::string("Hash / Checksum") : r.hashAlgorithmName) + " Verification";
        r.whatItChecks = "Hashes the input passed in " + r.parameterLocation + " using " +
                         (r.hashAlgorithmName.empty() ? std::string("a rolling hash loop") : r.hashAlgorithmName) +
                         " and checks whether the result equals " +
                         (r.hasExpectedHashValue ? hexVa(r.expectedHashValue) : std::string("the target digest")) + ".";
    } else if (r.byteConstraints.empty() && (r.minLength > 0 || r.exactLength > 0)) {
        r.checkCategoryLabel = "Input Length Check";
        r.whatItChecks = r.exactLength > 0
            ? ("Counts characters in " + r.parameterLocation + " and requires an exact length of " + std::to_string(r.exactLength) + " characters.")
            : ("Counts characters in " + r.parameterLocation + " and rejects inputs shorter than " + std::to_string(r.minLength) + " characters.");
    } else if (r.kind == StartupReqKind::LoginDate) {
        r.checkCategoryLabel = "Date Format & Delimiter Check";
        r.whatItChecks = "Verifies that the date string in " + r.parameterLocation +
                         " matches the expected date layout (" + r.expectedFormat + ") before allowing the session.";
    } else if (r.kind == StartupReqKind::LicenseKey) {
        r.checkCategoryLabel = "License / Token Format Check";
        r.whatItChecks = "Validates the activation key or token in " + r.parameterLocation +
                         " against required length, prefix, and character positions (" + r.expectedFormat + ").";
    } else {
        r.checkCategoryLabel = "Input String & Length Check";
        r.whatItChecks = "Checks the user/operator input in " + r.parameterLocation +
                         " inside " + fnName + " (" + r.expectedFormat + ").";
    }

    r.onPassOutcome = "Continues past " + (r.hasGateVA ? hexVa(r.gateVA) : fnName) +
                      " into the authorized execution path.";
    r.onFailOutcome = r.hasGateVA
        ? ("Conditional gate at " + hexVa(r.gateVA) + " routes execution to the rejection/error return path.")
        : ("Routine " + fnName + " returns failure (0) to its caller.");

    r.bypassSuggestions.clear();
    if (!r.validExample.empty()) {
        r.bypassSuggestions.push_back({
            StartupPatchStrategy::PatchValidExample,
            "Use / Patch Valid Example",
            "Satisfies the check naturally with \"" + r.validExample +
                "\" (or writes it into the binary's data/immediate slot with 0x00 padding).",
            r.checkVA
        });
    }
    if (r.hasGateVA) {
        r.bypassSuggestions.push_back({
            StartupPatchStrategy::SmartBypassGate,
            r.gateJumpsToAccept ? "Auto-Bypass Gate (Always Jump Pass)" : "Auto-Bypass Gate (NOP Failure Jump)",
            r.gateJumpsToAccept
                ? ("Rewrites the conditional jump at " + hexVa(r.gateVA) + " into an unconditional JMP so execution always jumps to the passing block without needing the prerequisite.")
                : ("Replaces the conditional failure jump at " + hexVa(r.gateVA) + " with NOPs so the program never branches to the error path even if input is empty or invalid."),
            r.gateVA
        });
    }
    if (r.hasCheckVA) {
        r.bypassSuggestions.push_back({
            StartupPatchStrategy::ForceValidatorReturnTrue,
            "Force Validator Return True (return 1)",
            "Patches the entry of validator routine " + fnName + " (" + hexVa(r.checkVA) +
                ") to `mov eax, 1; ret` so every caller sees the prerequisite as passed without running length or hash checks.",
            r.checkVA
        });
    }
}

} // namespace

bool ComputeKnownPrerequisiteHash(
    std::string_view algorithmName,
    std::string_view text,
    uint64_t& digestOut) noexcept {
    const std::string alg = toLower(algorithmName);
    if (alg.find("fnv-1a 32") != std::string::npos || alg == "fnv1a32") {
        uint32_t h = 0x811C9DC5u;
        for (unsigned char c : text) {
            h ^= static_cast<uint32_t>(c);
            h *= 0x01000193u;
        }
        digestOut = h;
        return true;
    }
    if (alg.find("fnv-1a 64") != std::string::npos || alg == "fnv1a64") {
        uint64_t h = 0xCBF29CE484222325ull;
        for (unsigned char c : text) {
            h ^= static_cast<uint64_t>(c);
            h *= 0x100000001B3ull;
        }
        digestOut = h;
        return true;
    }
    if (alg.find("djb2") != std::string::npos) {
        uint32_t h = 5381u;
        for (unsigned char c : text) {
            h = ((h << 5) + h) + static_cast<uint32_t>(c);
        }
        digestOut = h;
        return true;
    }
    if (alg.find("crc32") != std::string::npos) {
        uint32_t crc = 0xFFFFFFFFu;
        for (unsigned char c : text) {
            crc ^= static_cast<uint32_t>(c);
            for (int bit = 0; bit < 8; ++bit) {
                const uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1u));
                crc = (crc >> 1) ^ (0xEDB88320u & mask);
            }
        }
        digestOut = static_cast<uint64_t>(crc ^ 0xFFFFFFFFu);
        return true;
    }
    if (alg.find("additive") != std::string::npos) {
        uint32_t sum = 0;
        for (unsigned char c : text) sum += static_cast<uint32_t>(c);
        digestOut = sum;
        return true;
    }
    if (alg.find("xor byte") != std::string::npos) {
        uint32_t x = 0;
        for (unsigned char c : text) x ^= static_cast<uint32_t>(c);
        digestOut = x;
        return true;
    }
    return false;
}

StartupRequirementsReport AnalyzeStartupRequirements(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const PackerReport& packer,
    std::span<const uint8_t> pristineBytes,
    std::span<const StartupFunctionSpan> functions,
    std::span<const StartupStringRef> strings) {

    StartupRequirementsReport report;
    if (!binary.loaded()) return report;
    report.applicable = true;

    // 1. Packed-image warning whenever the outer image is still packed.
    if (packer.verdict == PackerVerdict::Packed) {
        report.packedHidden = true;
        StartupRequirement r;
        r.id = "packed_hidden";
        r.kind = StartupReqKind::PackedHidden;
        r.title = "Startup logic hidden inside packed payload";
        r.checkCategoryLabel = "Packed Container Gate";
        r.whatItChecks = "The outer executable is compressed/packed (" + packer.summary + "), hiding the real length, format, and hash checks until unpacked.";
        r.plainSummary = "The entry section appears packed (" + packer.summary +
                         "). Unpack with Static Packed-PE Recovery or Adaptive Unpack to inspect true startup prerequisites.";
        r.expectedFormat = "Unpacked executable";
        r.confidence = std::max(0.85f, packer.score);
        r.proven = false;
        r.checkVA = binary.hasEntryPoint() ? binary.entryPointVA() : 0;
        r.hasCheckVA = binary.hasEntryPoint();
        r.gateMode = StartupGateMode::NotApplicable;
        r.evidence.push_back(packer.routeAdvice);
        report.requirements.push_back(std::move(r));
    }

    // Prepare function spans and string list (bounded local fallback when caller omits them).
    std::vector<StartupFunctionSpan> localFuncs;
    if (functions.empty() && decoder) {
        localFuncs = discoverEntryFunctions(binary, decoder, pristineBytes);
        functions = localFuncs;
    }
    std::vector<StartupStringRef> localStrings;
    if (strings.empty()) {
        localStrings = scanLocalStrings(binary);
        strings = localStrings;
    }

    // 2. Instruction-level predicate extraction across prioritized candidate functions
    //    (non-CRT, string-referencing, and entry-reachable functions first instead of low-VA CRT stubs).
    if (decoder && !report.packedHidden) {
        size_t scanned = 0;
        std::unordered_set<uint64_t> gateSeen;
        const std::vector<StartupStringRef> strVec(strings.begin(), strings.end());
        const auto prioritized = prioritizeCandidateFunctions(binary, functions, strings, 384u, {});
        for (const auto& fn : prioritized) {
            if (scanned >= 384) break;
            ++scanned;
            auto preds = extractFunctionPredicates(binary, decoder, pristineBytes, fn);
            for (auto& p : preds) {
                const StartupReqKind kind = classifyPredicateKind(p, strVec);
                StartupRequirement r;
                r.kind = kind;
                const char* idPrefix =
                    kind == StartupReqKind::LoginDate    ? "login_date_"
                  : kind == StartupReqKind::LicenseKey   ? "license_key_"
                  : kind == StartupReqKind::HashChecksum ? "hash_check_"
                  : kind == StartupReqKind::InputLength  ? "length_check_"
                  : "login_name_";
                r.id = std::string(idPrefix) + hexVa(p.funcVA) + "_p" + std::to_string(p.paramSlot);
                r.title =
                    kind == StartupReqKind::LoginDate    ? "Validated Login / Session Date"
                  : kind == StartupReqKind::LicenseKey   ? "Validated License / Activation Key"
                  : kind == StartupReqKind::HashChecksum ? ("Input " + (p.hashAlgorithmName.empty() ? std::string("Hash / Checksum") : p.hashAlgorithmName) + " Verification")
                  : kind == StartupReqKind::InputLength  ? "Required Input Length Check"
                  : "Validated Login / Operator Name";
                r.parameterLocation = paramNameForSlot(binary, p.paramSlot);
                r.rejectNonNullRequired = p.rejectNonNull;
                r.minLength = p.minLength;
                r.exactLength = p.exactLength;
                r.hasHashCheck = p.hasHashCheck;
                r.hashAlgorithmName = p.hashAlgorithmName;
                r.expectedHashValue = p.expectedHashValue;
                r.hasExpectedHashValue = p.hasExpectedHashValue;

                std::string fmt = formatConstraintsSummary(p.minLength, p.rejectNonNull, p.constraints);
                if (p.exactLength > 0) {
                    fmt = "exact length == " + std::to_string(p.exactLength) + (p.constraints.empty() ? "" : (", " + fmt));
                }
                if (p.hasHashCheck) {
                    const std::string hDesc = (p.hashAlgorithmName.empty() ? std::string("hash") : p.hashAlgorithmName) +
                        (p.hasExpectedHashValue ? (" == " + hexVa(p.expectedHashValue)) : std::string(" match"));
                    fmt = (p.constraints.empty() && p.minLength == 0 && p.exactLength == 0)
                        ? hDesc
                        : (fmt + ", " + hDesc);
                }
                r.expectedFormat = std::move(fmt);

                // Synthesize a valid example, checking extracted binary strings first when a hash target is known!
                r.validExample = synthesizeValidExample(
                    kind == StartupReqKind::HashChecksum ? StartupReqKind::LicenseKey : kind,
                    p.exactLength > 0 ? p.exactLength : p.minLength,
                    p.constraints);
                if (p.hasHashCheck && p.hasExpectedHashValue) {
                    for (const auto& s : strVec) {
                        uint64_t digest = 0;
                        if (!s.text.empty() && s.text.size() <= 64 &&
                            ComputeKnownPrerequisiteHash(p.hashAlgorithmName, s.text, digest) &&
                            digest == p.expectedHashValue) {
                            r.validExample = s.text;
                            r.requiredSubstrings.push_back(s.text);
                            break;
                        }
                    }
                }

                r.confidence = (p.hasHashCheck || !p.constraints.empty()) ? 0.95f : 0.84f;
                r.proven = p.hasHashCheck || !p.constraints.empty() || p.explicitLengthLoop;
                r.checkVA = p.funcVA;
                r.hasCheckVA = true;
                r.byteConstraints = std::move(p.constraints);
                r.evidence = std::move(p.evidence);

                uint64_t gateVA = 0;
                if (p.hasInternalGate) {
                    r.gateVA = p.internalGateVA;
                    r.hasGateVA = true;
                    r.gateJumpsToAccept = p.internalGateJumpsToAccept;
                } else if (findCallerGateForCallee(binary, decoder, pristineBytes, functions, p.funcVA, gateVA)) {
                    r.gateVA = gateVA;
                    r.hasGateVA = true;
                    r.gateJumpsToAccept = inspectGateBranchPolarityJumpsToAccept(binary, decoder, pristineBytes, gateVA);
                }
                if (isFunctionForcedReturnTrue(binary, p.funcVA)) {
                    r.gateMode = StartupGateMode::BypassedByPatch;
                } else if (r.hasGateVA) {
                    auto gate = inspectGateAt(binary, decoder, pristineBytes, r.gateVA,
                                              r.title + " gate (" + p.funcName + ")");
                    r.gateMode = gate.mode;
                    if (gateSeen.insert(r.gateVA).second)
                        report.gates.push_back(std::move(gate));
                }
                populatePlainExplanationAndBypasses(r, p.funcName);
                r.plainSummary = r.whatItChecks;
                report.requirements.push_back(std::move(r));
            }
        }
    }

    // 3. Import & string grounded environmental prerequisites (never promoted to proof).
    std::vector<std::string> cmdApis, fileApis, regApis, netApis, dbgApis, cryptoApis, lockApis;
    std::vector<std::string> mutexApis, dllApis, envApis, privApis, integrityApis;
    for (const auto& im : binary.imports()) {
        const std::string ln = toLower(im.name);
        if (containsAny(ln, { "getcommandline", "commandlinetoargv", "__p___argv", "__getmainargs" }))
            cmdApis.push_back(im.name);
        if (containsAny(ln, { "createfile", "fopen", "getprivateprofilestring", "getfileattributes" }))
            fileApis.push_back(im.name);
        if (containsAny(ln, { "regopenkey", "regqueryvalue", "reggetvalue" }))
            regApis.push_back(im.name);
        if (containsAny(ln, { "winhttp", "internetopen", "wsastartup", "connect", "getaddrinfo" }))
            netApis.push_back(im.name);
        if (containsAny(ln, { "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess" }))
            dbgApis.push_back(im.name);
        if (containsAny(ln, { "crypthashdata", "cryptcreatehash", "bcrypthash", "bcryptcreatehash", "rtlcomputecrc32" }))
            cryptoApis.push_back(im.name);
        if (containsAny(ln, { "waitforsingleobject", "waitformultipleobjects", "entercriticalsection",
                              "acquiresrwlock", "sleepconditionvariable", "waitonaddress",
                              "msgwaitformultipleobjects", "suspendthread", "setevent", "releasemutex" }))
            lockApis.push_back(im.name);
        if (containsAny(ln, { "createmutex", "openmutex", "createevent", "openevent", "createsemaphore" }))
            mutexApis.push_back(im.name);
        if (containsAny(ln, { "loadlibrary", "getprocaddress", "dlopen", "dlsym" }))
            dllApis.push_back(im.name);
        if (containsAny(ln, { "getenvironmentvariable", "getenv", "expandenvironmentstrings" }))
            envApis.push_back(im.name);
        if (containsAny(ln, { "isuseranadmin", "checktokenmembership", "openprocesstoken", "adjusttokenprivileges", "geteuid" }))
            privApis.push_back(im.name);
        if (containsAny(ln, { "winverifytrust", "checksummappedfile", "mapfileandchecksum", "rtlcomputecrc32", "cryptverifysignature" }))
            integrityApis.push_back(im.name);
    }

    std::vector<StartupStringRef> cfgStrings, netStrings, regStrings;
    for (const auto& s : strings) {
        const std::string ls = toLower(s.text);
        if (containsAny(ls, { ".json", ".ini", ".cfg", ".conf", ".lic", ".toml" }) && cfgStrings.size() < 4)
            cfgStrings.push_back(s);
        if (containsAny(ls, { "http://", "https://", "wss://" }) && netStrings.size() < 4)
            netStrings.push_back(s);
        if (containsAny(ls, { "software\\", "hkey_", "hkcu\\", "hklm\\" }) && regStrings.size() < 4)
            regStrings.push_back(s);
    }

    if (!report.packedHidden) {
        if (!cryptoApis.empty()) {
            const bool alreadyHasHash = std::any_of(
                report.requirements.begin(), report.requirements.end(),
                [](const StartupRequirement& x) { return x.hasHashCheck || x.kind == StartupReqKind::HashChecksum; });
            if (!alreadyHasHash) {
                StartupRequirement r;
                r.id = "crypto_api_hash";
                r.kind = StartupReqKind::HashChecksum;
                r.title = "Cryptographic Hash / Digest Check";
                r.checkCategoryLabel = "OS Crypto Hash Verification";
                r.hasHashCheck = true;
                r.hashAlgorithmName = "Windows CryptoAPI / CNG Hash";
                r.whatItChecks = "Calls OS hashing APIs (" + cryptoApis.front() + ") to hash user input, a license token, or file contents before verifying the digest.";
                r.plainSummary = r.whatItChecks;
                r.plainRuleSteps.push_back("Hashes input buffer via " + cryptoApis.front() + ".");
                r.plainRuleSteps.push_back("Compares computed cryptographic digest against expected signature/hash bytes.");
                r.onPassOutcome = "Accepts digest match and continues initialization.";
                r.onFailOutcome = "Rejects mismatched hash digest and aborts authorization.";
                r.expectedFormat = "Matching cryptographic hash preimage";
                r.confidence = 0.82f;
                r.proven = false;
                for (const auto& a : cryptoApis) r.evidence.push_back("Import: " + a);
                report.requirements.push_back(std::move(r));
            }
        }
        if (!cmdApis.empty()) {
            StartupRequirement r;
            r.id = "cmdline_args";
            r.kind = StartupReqKind::CommandLineArg;
            r.title = "Command-Line Launch Argument Check";
            r.checkCategoryLabel = "CLI Launch Flag / Argument Check";
            r.whatItChecks = "Reads command-line flags passed when launching the executable (via " + cmdApis.front() + ") to check for requiredswitches or tokens.";
            r.plainSummary = r.whatItChecks;
            r.plainRuleSteps.push_back("Queries process command line via " + cmdApis.front() + ".");
            r.onPassOutcome = "Parses launch switches and enters selected startup mode.";
            r.onFailOutcome = "Exits early or prints usage error when required flags are missing.";
            r.expectedFormat = "CLI argument string";
            r.validExample = "--activate DS-2026-OK";
            r.confidence = 0.72f;
            r.proven = false;
            r.gateMode = StartupGateMode::NotApplicable;
            for (const auto& a : cmdApis) r.evidence.push_back("Import: " + a);
            report.requirements.push_back(std::move(r));
        }
        if (!cfgStrings.empty() || !fileApis.empty()) {
            StartupRequirement r;
            r.id = "config_file";
            r.kind = StartupReqKind::ConfigFile;
            r.title = "Required Configuration / License File Check";
            r.checkCategoryLabel = "Local File Existence & Read Check";
            r.whatItChecks = !cfgStrings.empty()
                ? ("Checks whether local file \"" + cfgStrings.front().text + "\" exists on disk and can be opened during startup.")
                : ("Calls filesystem APIs (" + fileApis.front() + ") to open a local configuration or license file.");
            r.plainSummary = r.whatItChecks;
            r.plainRuleSteps.push_back(!cfgStrings.empty()
                ? ("Opens \"" + cfgStrings.front().text + "\" relative to the working or application folder.")
                : ("Calls " + fileApis.front() + " to open a required local file."));
            r.onPassOutcome = "Reads file handle and continues startup initialization.";
            r.onFailOutcome = "Receives INVALID_HANDLE_VALUE / NULL and aborts or falls back to unactivated state.";
            r.expectedFormat = !cfgStrings.empty() ? cfgStrings.front().text : "Readable local file";
            r.validExample = !cfgStrings.empty() ? cfgStrings.front().text : "config.json";
            r.confidence = !cfgStrings.empty() ? 0.80f : 0.60f;
            r.proven = false;
            if (!cfgStrings.empty()) {
                r.checkVA = cfgStrings.front().address;
                r.hasCheckVA = true;
                r.bypassSuggestions.push_back({
                    StartupPatchStrategy::PatchValidExample,
                    "Redirect File Path Slot",
                    "Replaces \"" + cfgStrings.front().text + "\" in the binary data section (0x00-padded) with an existing filename you control.",
                    cfgStrings.front().address
                });
            }
            for (const auto& s : cfgStrings) r.evidence.push_back("String: \"" + s.text + "\" @ " + hexVa(s.address));
            for (const auto& a : fileApis) r.evidence.push_back("Import: " + a);
            report.requirements.push_back(std::move(r));
        }
        if (!regStrings.empty() || !regApis.empty()) {
            StartupRequirement r;
            r.id = "registry_state";
            r.kind = StartupReqKind::RegistryState;
            r.title = "Windows Registry Key / Value Check";
            r.checkCategoryLabel = "Registry Key Existence Check";
            r.whatItChecks = !regStrings.empty()
                ? ("Reads Windows Registry key \"" + regStrings.front().text + "\" to verify installation or license state.")
                : ("Queries Windows Registry keys during startup via " + regApis.front() + ".");
            r.plainSummary = r.whatItChecks;
            r.plainRuleSteps.push_back("Queries Windows Registry key/value (" + (!regStrings.empty() ? regStrings.front().text : regApis.front()) + ").");
            r.onPassOutcome = "Reads expected registry value and continues.";
            r.onFailOutcome = "Fails with ERROR_FILE_NOT_FOUND when registry entry is missing.";
            r.expectedFormat = !regStrings.empty() ? regStrings.front().text : "Registry key/value";
            r.confidence = !regStrings.empty() ? 0.78f : 0.65f;
            r.proven = false;
            if (!regStrings.empty()) { r.checkVA = regStrings.front().address; r.hasCheckVA = true; }
            for (const auto& s : regStrings) r.evidence.push_back("String: \"" + s.text + "\" @ " + hexVa(s.address));
            for (const auto& a : regApis) r.evidence.push_back("Import: " + a);
            report.requirements.push_back(std::move(r));
        }
        if (!netStrings.empty() || !netApis.empty()) {
            StartupRequirement r;
            r.id = "network_endpoint";
            r.kind = StartupReqKind::NetworkEndpoint;
            r.title = "Remote Server / Online Activation Check";
            r.checkCategoryLabel = "Network Reachability & Reply Check";
            r.whatItChecks = !netStrings.empty()
                ? ("Connects to remote endpoint \"" + netStrings.front().text + "\" to validate status or telemetry.")
                : ("Initializes networking APIs (" + netApis.front() + ") for remote server communication.");
            r.plainSummary = r.whatItChecks;
            r.plainRuleSteps.push_back(!netStrings.empty()
                ? ("Contacts \"" + netStrings.front().text + "\" over HTTP/TCP.")
                : ("Calls " + netApis.front() + " during startup."));
            r.onPassOutcome = "Receives expected server response and continues.";
            r.onFailOutcome = "Fails closed if offline or server rejects the request.";
            r.expectedFormat = !netStrings.empty() ? netStrings.front().text : "Reachable endpoint";
            r.confidence = !netStrings.empty() ? 0.82f : 0.65f;
            r.proven = false;
            if (!netStrings.empty()) { r.checkVA = netStrings.front().address; r.hasCheckVA = true; }
            for (const auto& s : netStrings) r.evidence.push_back("String: \"" + s.text + "\" @ " + hexVa(s.address));
            for (const auto& a : netApis) r.evidence.push_back("Import: " + a);
            report.requirements.push_back(std::move(r));
        }
        if (!dbgApis.empty()) {
            StartupRequirement r;
            r.id = "anti_debug_env";
            r.kind = StartupReqKind::EnvironmentCheck;
            r.title = "Anti-Debug / Analysis Tool Check";
            r.checkCategoryLabel = "Debugger Presence Check";
            r.whatItChecks = "Calls OS debugger-detection API (" + dbgApis.front() + ") and aborts or alters behavior if a debugger is attached.";
            r.plainSummary = r.whatItChecks;
            r.plainRuleSteps.push_back("Invokes " + dbgApis.front() + " and expects return value 0 (no debugger).");
            r.onPassOutcome = "No debugger detected; normal execution proceeds.";
            r.onFailOutcome = "Terminates or takes decoy path when debugger presence flag is non-zero.";
            r.expectedFormat = "Concealed debugger environment (PEB BeingDebugged == 0)";
            r.confidence = 0.85f;
            r.proven = false;
            for (const auto& a : dbgApis) r.evidence.push_back("Import: " + a);
            report.requirements.push_back(std::move(r));
        }

        // Backward State-Gate / Uninitialized Stage & Process-Lock discovery:
        // Detect strings indicating a prerequisite stage/worker has not started or locked
        // the process, trace backward to the checked global state flag, locate every upstream
        // writer/producer (including multi-hop callers) and its controlling enabler branch gate.
        size_t stateGatesAdded = 0;
        for (const auto& s : strings) {
            if (stateGatesAdded >= 6) break;
            const std::string ls = toLower(s.text);
            if (!containsAny(ls, {
                    "hasn't started", "has not started", "not started",
                    "did not start", "failed to start", "never started", "won't start", "cannot start",
                    "not initialized", "uninitialized", "init failed", "algorithm has not",
                    "hasher not", "stage not", "complete username",
                    "must run", "login first", "start first", "not ready",
                    "process locked", "deadlock", "still waiting", "waiting for" })) {
                continue;
            }
            StartupDependencyTrace trace = TracePrerequisiteStateDependency(
                binary, decoder, s.address, functions, strings, s.text);
            if (!trace.valid) continue;

            const bool isLockString = containsAny(ls, { "locked", "deadlock", "waiting for", "still waiting", "did not start", "failed to start", "never started" });
            StartupRequirement r;
            r.id = "state_gate_" + std::to_string(stateGatesAdded);
            r.kind = isLockString ? StartupReqKind::ProcessLock : StartupReqKind::StateGate;
            r.title = isLockString
                ? "Non-Starting Function / Process Lock Gate"
                : "Prerequisite Stage / State Initialization Gate";
            r.checkCategoryLabel = isLockString ? "Process Lock / Init Gate" : "State / Init Gate";
            r.stageOrder = 1;
            r.mayLockProcessIfSkipped = true;
            r.lockRiskReason = !trace.lockImpactSummary.empty()
                ? trace.lockImpactSummary
                : ("Forcing early return or only hiding the error jump at " +
                   (trace.hasErrorCheckVA ? hexVa(trace.errorCheckVA) : hexVa(s.address)) +
                   " leaves state flag " + (trace.hasCheckedVarVA ? hexVa(trace.checkedVarVA) : std::string("uninitialized")) +
                   " unset, preventing dependent functions from starting or locking the process.");
            r.dependencyTrace = trace;
            r.hasCheckVA = trace.hasErrorCheckVA;
            r.checkVA = trace.hasErrorCheckVA ? trace.errorCheckVA : s.address;
            r.whatItChecks = "Checks whether an earlier stage initialized state flag " +
                (trace.hasCheckedVarVA ? hexVa(trace.checkedVarVA) : std::string("(global state)")) +
                " before allowing this step; otherwise shows \"" + s.text + "\".";
            r.plainSummary = trace.whyNaivePatchFails.empty() ? r.whatItChecks : trace.whyNaivePatchFails;
            r.plainRuleSteps = trace.stepByStepGuide;
            r.onPassOutcome = "Upstream stage initialized state; downstream algorithm/worker starts normally.";
            r.onFailOutcome = "Fails or blocks with \"" + s.text + "\" (patching only this error jump skips the message without starting the required stage).";
            r.expectedFormat = trace.hasCheckedVarVA
                ? ("State flag " + hexVa(trace.checkedVarVA) + " != 0")
                : "Upstream stage initialized";
            r.confidence = trace.writers.empty() ? 0.72f : 0.92f;
            r.proven = !trace.writers.empty() && trace.hasCheckedVarVA;
            r.evidence.push_back("Error String: \"" + s.text + "\" @ " + hexVa(s.address));
            if (trace.hasCheckedVarVA)
                r.evidence.push_back("Checked State Variable: " + hexVa(trace.checkedVarVA));

            // Wire the first enabling writer's upstream enabler gate as the actionable bypass target!
            for (const auto& w : trace.writers) {
                r.evidence.push_back("State Writer @ " + hexVa(w.writeVA) + " (" + w.functionName + "): " + w.instructionText);
                if (w.isEnablingWrite && w.hasEnablerGate && !r.hasGateVA) {
                    r.hasGateVA = true;
                    r.gateVA = w.enablerGateVA;
                    r.gateJumpsToAccept = w.enablerGateJumpsToAccept;
                    r.gateMode = StartupGateMode::Enforced;
                    // Inspect pristine vs current bytes at enablerGateVA to detect active bypass patches.
                    size_t curAvail = 0, origAvail = 0;
                    const uint8_t* curPtr = binary.ptrFromVA(r.gateVA, curAvail);
                    const uint8_t* origPtr = ptrAtVa(binary, pristineBytes, r.gateVA, origAvail);
                    const uint32_t gLen = w.enablerGateSize ? w.enablerGateSize : 2u;
                    if (curPtr && origPtr && curAvail >= gLen && origAvail >= gLen) {
                        if (std::memcmp(curPtr, origPtr, gLen) != 0) {
                            const bool allNop = std::all_of(curPtr, curPtr + gLen, [](uint8_t b) { return b == 0x90u; });
                            const bool uncondJmp = (curPtr[0] == 0xEBu || curPtr[0] == 0xE9u);
                            if ((!r.gateJumpsToAccept && allNop) || (r.gateJumpsToAccept && uncondJmp))
                                r.gateMode = StartupGateMode::BypassedByPatch;
                            else
                                r.gateMode = StartupGateMode::ModifiedByPatch;
                        }
                    }
                    r.bypassSuggestions.push_back({
                        StartupPatchStrategy::SmartBypassGate,
                        "Auto-Bypass Upstream Enabler Gate",
                        "Patches upstream branch at " + hexVa(w.enablerGateVA) + " (" + w.enablerGateInsn +
                            ") so the initializer at " + hexVa(w.writeVA) + " executes and sets " +
                            hexVa(trace.checkedVarVA) + " (prevents non-starting function lock).",
                        w.enablerGateVA
                    });
                    StartupGateSummary gs;
                    gs.gateVA = r.gateVA;
                    gs.name = "Upstream Enabler Gate -> " + w.functionName;
                    gs.mode = r.gateMode;
                    gs.originalInsn = w.enablerGateInsn;
                    gs.currentInsn = r.gateMode == StartupGateMode::BypassedByPatch
                        ? (r.gateJumpsToAccept ? "jmp (bypassed)" : "nop (bypassed)")
                        : w.enablerGateInsn;
                    gs.plainImpact = "Controls whether upstream writer at " + hexVa(w.writeVA) + " initializes " + hexVa(trace.checkedVarVA) + ".";
                    report.gates.push_back(std::move(gs));
                }
            }
            report.requirements.push_back(std::move(r));
            ++stateGatesAdded;
        }

        // Detect explicit blocking synchronization / wait primitives that can lock the process
        // if an upstream startup stage or worker function fails to start.
        if (!lockApis.empty()) {
            StartupRequirement r;
            r.id = "process_sync_lock";
            r.kind = StartupReqKind::ProcessLock;
            r.title = "Blocking Synchronization / Process Lock Primitives";
            r.checkCategoryLabel = "Process Lock / Wait";
            r.stageOrder = 3;
            r.mayLockProcessIfSkipped = true;
            r.lockRiskReason =
                "Target imports blocking synchronization APIs (" + lockApis.front() +
                "). Skipping an initializer function via `Force Return 1` instead of bypassing its controlling branch can leave events/mutexes unsignaled and lock the process.";
            r.whatItChecks = "Uses OS synchronization/wait primitives (" + lockApis.front() +
                ") that block threads until an upstream startup stage or worker signals readiness.";
            r.plainSummary = r.lockRiskReason;
            r.plainRuleSteps.push_back("Imported lock/wait primitive: " + lockApis.front() + ".");
            r.plainRuleSteps.push_back("Always bypass gating branches at the condition site rather than forcing early return from functions that signal locks or spawn threads.");
            r.onPassOutcome = "Initializer runs and signals wait/lock primitive so process remains responsive.";
            r.onFailOutcome = "Skipped initializer never signals lock/event, leaving target process hung or locked.";
            r.expectedFormat = "Upstream initializer executes and signals synchronization object";
            r.confidence = 0.78f;
            r.proven = false;
            for (const auto& a : lockApis) r.evidence.push_back("Import: " + a);
            report.requirements.push_back(std::move(r));
        }
        if (!mutexApis.empty()) {
            StartupRequirement r;
            r.id = "mutex_single_instance";
            r.kind = StartupReqKind::MutexLock;
            r.title = "Named Mutex / Single-Instance Sync Gate";
            r.checkCategoryLabel = "Mutex / Sync Lock";
            r.stageOrder = 1;
            r.mayLockProcessIfSkipped = true;
            r.whatItChecks = "Creates or opens OS synchronization object via " + mutexApis.front() +
                " to enforce single-instance locking or signal cross-thread readiness.";
            r.plainSummary = r.whatItChecks;
            r.plainRuleSteps.push_back("Calls " + mutexApis.front() + " during initialization.");
            r.plainRuleSteps.push_back("Do not apply Force Return 1 to functions initializing synchronization objects; bypass the controlling condition branch instead.");
            r.onPassOutcome = "Acquires/signals sync object cleanly and proceeds.";
            r.onFailOutcome = "Exits on existing instance or leaves waiting threads locked.";
            r.expectedFormat = "Synchronization object initialized";
            r.lockRiskReason = "Skipping " + mutexApis.front() + " initialization leaves waiters blocked.";
            r.confidence = 0.80f;
            r.referencedApis = mutexApis;
            for (const auto& a : mutexApis) r.evidence.push_back("Import: " + a);
            report.requirements.push_back(std::move(r));
        }
        if (!dllApis.empty()) {
            StartupRequirement r;
            r.id = "dll_dependency";
            r.kind = StartupReqKind::DllDependency;
            r.title = "Dynamic Library / Plugin Loader";
            r.checkCategoryLabel = "Dynamic DLL Dep";
            r.stageOrder = 3;
            r.whatItChecks = "Dynamically loads external library or resolves exported symbols via " + dllApis.front() + ".";
            r.plainSummary = r.whatItChecks;
            r.plainRuleSteps.push_back("Invokes " + dllApis.front() + " at runtime; missing DLLs/symbols return NULL and prevent dependent stages from starting.");
            r.onPassOutcome = "Loads runtime module/symbol cleanly.";
            r.onFailOutcome = "Returns NULL handle; caller aborts or disables dependent feature.";
            r.expectedFormat = "Required dynamic library on search path";
            r.confidence = 0.78f;
            r.referencedApis = dllApis;
            for (const auto& a : dllApis) r.evidence.push_back("Import: " + a);
            report.requirements.push_back(std::move(r));
        }
        if (!envApis.empty()) {
            StartupRequirement r;
            r.id = "env_var_gate";
            r.kind = StartupReqKind::EnvironmentCheck;
            r.title = "Environment Variable Gate";
            r.checkCategoryLabel = "Environment Check";
            r.stageOrder = 3;
            r.whatItChecks = "Reads process environment variables via " + envApis.front() + " to configure or gate startup behavior.";
            r.plainSummary = r.whatItChecks;
            r.plainRuleSteps.push_back("Calls " + envApis.front() + "; missing or mismatched environment variables can divert or abort startup.");
            r.onPassOutcome = "Reads expected environment setting and proceeds.";
            r.onFailOutcome = "Takes fallback or aborts when environment variable is missing.";
            r.expectedFormat = "Expected environment variable";
            r.confidence = 0.76f;
            r.referencedApis = envApis;
            for (const auto& a : envApis) r.evidence.push_back("Import: " + a);
            report.requirements.push_back(std::move(r));
        }
        if (!privApis.empty()) {
            StartupRequirement r;
            r.id = "privilege_check";
            r.kind = StartupReqKind::PrivilegeCheck;
            r.title = "Elevation / Token Privilege Gate";
            r.checkCategoryLabel = "Privilege / Admin";
            r.stageOrder = 1;
            r.whatItChecks = "Checks process token or elevation privileges via " + privApis.front() + ".";
            r.plainSummary = r.whatItChecks;
            r.plainRuleSteps.push_back("Invokes " + privApis.front() + " to verify admin/elevated token state.");
            r.onPassOutcome = "Elevated/required privilege confirmed.";
            r.onFailOutcome = "Access denied or privileged subsystem skipped.";
            r.expectedFormat = "Elevated process token";
            r.confidence = 0.80f;
            r.referencedApis = privApis;
            for (const auto& a : privApis) r.evidence.push_back("Import: " + a);
            report.requirements.push_back(std::move(r));
        }
        if (!integrityApis.empty()) {
            StartupRequirement r;
            r.id = "self_integrity_check";
            r.kind = StartupReqKind::IntegrityCheck;
            r.title = "Self-Integrity / Anti-Tamper Check";
            r.checkCategoryLabel = "Integrity / Tamper";
            r.stageOrder = 1;
            r.whatItChecks = "Calls " + integrityApis.front() + " to verify executable signature or checksum during startup.";
            r.plainSummary = r.whatItChecks;
            r.plainRuleSteps.push_back("Use untouched-disk Patch Launcher with --post-init settle so startup CRC finishes before live RAM patches apply (prevents 'File corrupted').");
            r.onPassOutcome = "Startup integrity check succeeds on pristine image.";
            r.onFailOutcome = "Aborts with 'File corrupted' / tamper error if disk or pre-entry bytes were modified.";
            r.expectedFormat = "Untouched disk + --post-init RAM patch";
            r.confidence = 0.86f;
            r.referencedApis = integrityApis;
            for (const auto& a : integrityApis) r.evidence.push_back("Import: " + a);
            report.requirements.push_back(std::move(r));
        }
    }

    // 3b. Inter-procedural Function Start Readiness & Process-Lock Audit
    if (!report.packedHidden) {
        report.functionReadiness = BuildFunctionStartReadinessAudit(binary, functions, strings);

        // Generic Global-State Flag Gate Discovery (works EVEN WITHOUT "hasn't started" strings!)
        std::vector<uint64_t> coveredVars;
        for (const auto& existing : report.requirements) {
            if (existing.dependencyTrace.hasCheckedVarVA)
                coveredVars.push_back(existing.dependencyTrace.checkedVarVA);
        }
        size_t genericStateAdded = 0;
        for (const auto& fr : report.functionReadiness) {
            if (genericStateAdded >= 3u) break;
            for (uint64_t varVa : fr.stateVarsRead) {
                if (genericStateAdded >= 3u) break;
                if (std::find(coveredVars.begin(), coveredVars.end(), varVa) != coveredVars.end()) continue;
                const StartupFunctionReadiness* producer = nullptr;
                for (const auto& other : report.functionReadiness) {
                    if (other.functionVA == fr.functionVA) continue;
                    if (std::find(other.stateVarsWritten.begin(), other.stateVarsWritten.end(), varVa) !=
                        other.stateVarsWritten.end()) {
                        producer = &other;
                        break;
                    }
                }
                if (!producer) continue;
                coveredVars.push_back(varVa);

                StartupDependencyTrace trace = TracePrerequisiteStateDependency(
                    binary, decoder, varVa, functions, strings, {});
                StartupRequirement r;
                r.id = "generic_state_gate_" + hexVa(varVa);
                r.kind = StartupReqKind::StateGate;
                r.title = "Global State Gate (" + fr.functionName + " depends on " + producer->functionName + ")";
                r.checkCategoryLabel = "State / Init Gate";
                r.stageOrder = 1;
                r.mayLockProcessIfSkipped = true;
                r.hasCheckVA = true;
                r.checkVA = fr.functionVA;
                r.whatItChecks = fr.functionName + " @ " + hexVa(fr.functionVA) + " reads global state " +
                    hexVa(varVa) + ", which is written upstream by " + producer->functionName +
                    " @ " + hexVa(producer->functionVA) + ".";
                r.plainSummary = r.whatItChecks;
                r.plainRuleSteps.push_back("Consumer " + fr.functionName + " tests global flag " + hexVa(varVa) + ".");
                r.plainRuleSteps.push_back("Producer " + producer->functionName + " initializes " + hexVa(varVa) + ".");
                r.plainRuleSteps.push_back(producer->startConditionSummary);
                r.onPassOutcome = producer->functionName + " initializes " + hexVa(varVa) + " so " + fr.functionName + " executes cleanly.";
                r.onFailOutcome = "If " + producer->functionName + " does not start, " + hexVa(varVa) + " stays 0 and " + fr.functionName + " fails/stalls.";
                r.expectedFormat = "State flag " + hexVa(varVa) + " initialized by " + producer->functionName;
                r.lockRiskReason = "Skipping " + producer->functionName + " leaves " + hexVa(varVa) + " unset, blocking " + fr.functionName + ".";
                r.downstreamImpact = "Directly gates " + fr.functionName + " @ " + hexVa(fr.functionVA) + " via global " + hexVa(varVa) + ".";
                r.confidence = 0.88f;
                r.proven = true;
                r.dependencyTrace = trace;
                if (producer->hasPrimaryGate) {
                    r.hasGateVA = true;
                    r.gateVA = producer->primaryGateVA;
                    r.gateJumpsToAccept = producer->primaryGateJumpsToAccept;
                    r.gateMode = StartupGateMode::Enforced;
                    r.decodedConditionInsn = hexVa(producer->primaryGateVA) + ": " + producer->primaryGateInsn;
                    r.bypassSuggestions.push_back({
                        StartupPatchStrategy::SmartBypassGate,
                        "Auto-Bypass Enabler Gate",
                        "Bypasses controlling branch at " + hexVa(producer->primaryGateVA) + " so " +
                            producer->functionName + " runs and initializes " + hexVa(varVa) + ".",
                        producer->primaryGateVA
                    });
                }
                r.evidence.push_back("Global State Variable: " + hexVa(varVa));
                r.evidence.push_back("Producer: " + producer->functionName + " @ " + hexVa(producer->functionVA));
                r.evidence.push_back("Consumer: " + fr.functionName + " @ " + hexVa(fr.functionVA));
                report.requirements.push_back(std::move(r));
                ++genericStateAdded;
            }
        }
    }

    // 4. Side-effect, Process-Lock Risk, Stage Ordering & Technical Evidence Enrichment Pass
    auto decodeBranchEvidence = [&](uint64_t gateVa, bool jumpsToAccept,
                                    std::string& insnOut, uint64_t& passVaOut, uint64_t& failVaOut, bool& hasTargetsOut) {
        size_t avail = 0;
        const uint8_t* p = binary.ptrFromVA(gateVa, avail);
        if (!p || avail < 2) return;
        static constexpr const char* kJccNames[16] = {
            "jo","jno","jb","jae","je","jne","jbe","ja","js","jns","jp","jnp","jl","jge","jle","jg"
        };
        uint64_t targetVa = 0, fallthroughVa = 0;
        std::string mn;
        if (p[0] >= 0x70u && p[0] <= 0x7Fu) {
            mn = kJccNames[p[0] - 0x70u];
            fallthroughVa = gateVa + 2;
            targetVa = static_cast<uint64_t>(static_cast<int64_t>(fallthroughVa) + static_cast<int8_t>(p[1]));
        } else if (p[0] == 0x0Fu && p[1] >= 0x80u && p[1] <= 0x8Fu && avail >= 6) {
            mn = kJccNames[p[1] - 0x80u];
            int32_t rel = 0;
            std::memcpy(&rel, p + 2, 4);
            fallthroughVa = gateVa + 6;
            targetVa = static_cast<uint64_t>(static_cast<int64_t>(fallthroughVa) + rel);
        } else {
            return;
        }
        insnOut = hexVa(gateVa) + ": " + mn + " " + hexVa(targetVa);
        passVaOut = jumpsToAccept ? targetVa : fallthroughVa;
        failVaOut = jumpsToAccept ? fallthroughVa : targetVa;
        hasTargetsOut = true;
    };

    for (auto& req : report.requirements) {
        if (req.stageOrder == 0) {
            if (req.kind == StartupReqKind::StateGate || req.kind == StartupReqKind::ProcessLock ||
                req.kind == StartupReqKind::MutexLock)
                req.stageOrder = 1;
            else if (req.kind == StartupReqKind::LoginName || req.kind == StartupReqKind::LoginDate ||
                     req.kind == StartupReqKind::InputLength || req.kind == StartupReqKind::CommandLineArg ||
                     req.kind == StartupReqKind::IntegrityCheck)
                req.stageOrder = 1;
            else if (req.kind == StartupReqKind::HashChecksum || req.kind == StartupReqKind::LicenseKey ||
                     req.kind == StartupReqKind::GenericGate)
                req.stageOrder = 2;
            else
                req.stageOrder = 3;
        }
        if (req.hasGateVA && req.decodedConditionInsn.empty()) {
            decodeBranchEvidence(req.gateVA, req.gateJumpsToAccept,
                                 req.decodedConditionInsn, req.branchPassVA, req.branchFailVA, req.hasBranchTargets);
            if (!req.decodedConditionInsn.empty()) {
                req.evidence.push_back("Gate: " + req.decodedConditionInsn);
            }
        }
        if (req.hasCheckVA) {
            uint32_t fnSize = 0;
            uint64_t fnVa = req.checkVA;
            for (const auto& f : functions) {
                const uint32_t sz = f.size ? f.size : 256u;
                if (req.checkVA >= f.address && req.checkVA < f.address + sz) {
                    fnVa = f.address;
                    fnSize = sz;
                    break;
                }
            }
            for (const auto& fr : report.functionReadiness) {
                if (fr.functionVA == fnVa) {
                    if (req.callers.empty()) req.callers = fr.callers;
                    if (req.downstreamImpact.empty() && !fr.ifNotStartedImpact.empty())
                        req.downstreamImpact = fr.ifNotStartedImpact;
                    break;
                }
            }
            const auto risk = AnalyzeFunctionStartLockRisk(binary, fnVa, fnSize);
            if (risk.mayLockProcessIfSkipped) {
                req.mayLockProcessIfSkipped = true;
                if (req.lockRiskReason.empty()) req.lockRiskReason = risk.plainRiskReason;
                for (const auto& se : risk.criticalSideEffects) {
                    if (req.criticalSideEffects.size() < 6u) req.criticalSideEffects.push_back(se);
                }
                // Remove blind ForceValidatorReturnTrue suggestions from lock-risky functions
                req.bypassSuggestions.erase(
                    std::remove_if(req.bypassSuggestions.begin(), req.bypassSuggestions.end(),
                                   [](const StartupBypassSuggestion& s) {
                                       return s.strategy == StartupPatchStrategy::ForceValidatorReturnTrue;
                                   }),
                    req.bypassSuggestions.end());
            }
        }
    }

    size_t bypassed = 0;
    for (const auto& g : report.gates)
        if (g.mode == StartupGateMode::BypassedByPatch) ++bypassed;

    if (report.packedHidden) {
        report.summary = "Binary appears packed; unpack statically or adaptively to expose inner startup checks.";
    } else if (report.requirements.empty() && report.functionReadiness.empty()) {
        report.summary = "No explicit startup gates, state dependencies, or OS prerequisites detected.";
    } else {
        std::ostringstream ss;
        ss << "Detected " << report.requirements.size() << " startup prerequisite(s), "
           << report.gates.size() << " controlling gate(s), and "
           << report.functionReadiness.size() << " audited function start(s)";
        if (bypassed) ss << " (" << bypassed << " bypassed by active patch)";
        ss << ".";
        report.summary = ss.str();
    }
    return report;
}

std::vector<StartupFunctionReadiness> BuildFunctionStartReadinessAudit(
    const BinaryFile& binary,
    std::span<const StartupFunctionSpan> functions,
    std::span<const StartupStringRef> strings) {

    std::vector<StartupFunctionReadiness> out;
    if (!binary.loaded()) return out;

    std::vector<StartupFunctionSpan> localFns = prioritizeCandidateFunctions(binary, functions, strings, 256u, {});
    if (localFns.empty() && binary.hasEntryPoint()) {
        localFns.push_back({ binary.entryPointVA(), 256u, "entry" });
    }

    auto isDataVa = [&](uint64_t va) -> bool {
        uint64_t off = 0;
        if (!binary.vaToOffset(va, off)) return false;
        for (const auto& sec : binary.sections()) {
            const uint64_t span = (std::max)(sec.virtualSize, sec.rawSize);
            const uint64_t secVa = binary.imageBase() + sec.virtualAddress;
            if (va >= secVa && va < secVa + span) return !sec.executable;
        }
        return false;
    };
    auto isStringVa = [&](uint64_t va) -> bool {
        for (const auto& s : strings) if (s.address == va) return true;
        return false;
    };

    static constexpr const char* kJccNames[16] = {
        "jo","jno","jb","jae","je","jne","jbe","ja","js","jns","jp","jnp","jl","jge","jle","jg"
    };

    struct CallerEdge {
        uint64_t callerVa = 0;
        std::string callerName;
        uint64_t callSiteVa = 0;
        bool hasGate = false;
        uint64_t gateVa = 0;
        uint32_t gateSize = 0;
        std::string gateInsn;
        bool gateJumpsToAccept = false;
    };
    struct InternalGate {
        bool valid = false;
        uint64_t gateVa = 0;
        uint32_t gateSize = 0;
        std::string gateInsn;
        bool gateJumpsToAccept = false;
    };

    const size_t n = localFns.size();
    std::vector<std::vector<CallerEdge>> callersByIdx(n);
    std::vector<std::vector<uint64_t>> writesByIdx(n);
    std::vector<std::vector<uint64_t>> readsByIdx(n);
    std::vector<InternalGate> internalGateByIdx(n);

    auto findFnIdx = [&](uint64_t va) -> int {
        for (size_t i = 0; i < n; ++i) {
            if (localFns[i].address == va) return static_cast<int>(i);
        }
        return -1;
    };
    auto pushUniqueU64 = [](std::vector<uint64_t>& vec, uint64_t v) {
        if (std::find(vec.begin(), vec.end(), v) == vec.end()) vec.push_back(v);
    };

    for (size_t fi = 0; fi < n; ++fi) {
        const auto& fn = localFns[fi];
        size_t avail = 0;
        const uint8_t* ptr = binary.ptrFromVA(fn.address, avail);
        if (!ptr || avail < 4) continue;
        const size_t scanLen = (std::min)(avail, static_cast<size_t>(fn.size ? (std::min)(fn.size, 2048u) : 512u));

        bool hasLastJcc = false;
        uint64_t lastJccVa = 0, lastJccTarget = 0;
        uint32_t lastJccSize = 0;
        std::string lastJccInsn;

        for (size_t i = 0; i < scanLen; ++i) {
            const uint64_t va = fn.address + i;
            const uint8_t b0 = ptr[i];
            const uint8_t b1 = (i + 1 < scanLen) ? ptr[i + 1] : 0u;
            const uint8_t b2 = (i + 2 < scanLen) ? ptr[i + 2] : 0u;

            if (i + 2 <= scanLen && b0 >= 0x70u && b0 <= 0x7Fu) {
                hasLastJcc = true;
                lastJccVa = va;
                lastJccSize = 2;
                lastJccTarget = static_cast<uint64_t>(static_cast<int64_t>(va + 2) + static_cast<int8_t>(b1));
                lastJccInsn = std::string(kJccNames[b0 - 0x70u]) + " " + hexVa(lastJccTarget);
            } else if (i + 6 <= scanLen && b0 == 0x0Fu && b1 >= 0x80u && b1 <= 0x8Fu) {
                int32_t rel = 0;
                std::memcpy(&rel, ptr + i + 2, 4);
                hasLastJcc = true;
                lastJccVa = va;
                lastJccSize = 6;
                lastJccTarget = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + rel);
                lastJccInsn = std::string(kJccNames[b1 - 0x80u]) + " " + hexVa(lastJccTarget);
            }

            if ((b0 == 0xE8u || b0 == 0xE9u) && i + 5 <= scanLen) {
                int32_t rel = 0;
                std::memcpy(&rel, ptr + i + 1, 4);
                const uint64_t target = static_cast<uint64_t>(static_cast<int64_t>(va + 5) + rel);
                const int calleeIdx = findFnIdx(target);
                if (calleeIdx >= 0 && static_cast<size_t>(calleeIdx) != fi) {
                    CallerEdge edge;
                    edge.callerVa = fn.address;
                    edge.callerName = fn.name.empty() ? ("sub_" + hexVa(fn.address)) : fn.name;
                    edge.callSiteVa = va;
                    if (hasLastJcc && va >= lastJccVa && va - lastJccVa <= 32u) {
                        edge.hasGate = true;
                        edge.gateVa = lastJccVa;
                        edge.gateSize = lastJccSize;
                        edge.gateInsn = lastJccInsn;
                        edge.gateJumpsToAccept = (lastJccTarget <= va);
                    }
                    callersByIdx[static_cast<size_t>(calleeIdx)].push_back(std::move(edge));
                }
            }

            const bool is64 = binary.is64Bit();
            uint64_t writeDst = 0;
            if (is64) {
                if (i + 7 <= scanLen && b0 == 0xC6u && b1 == 0x05u) {
                    int32_t disp = 0; std::memcpy(&disp, ptr + i + 2, 4);
                    writeDst = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + disp);
                } else if (i + 10 <= scanLen && b0 == 0xC7u && b1 == 0x05u) {
                    int32_t disp = 0; std::memcpy(&disp, ptr + i + 2, 4);
                    writeDst = static_cast<uint64_t>(static_cast<int64_t>(va + 10) + disp);
                } else if (i + 6 <= scanLen && (b0 == 0x88u || b0 == 0x89u) && (b1 & 0xC7u) == 0x05u) {
                    int32_t disp = 0; std::memcpy(&disp, ptr + i + 2, 4);
                    writeDst = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + disp);
                } else if (i + 7 <= scanLen && (b0 == 0x48u || b0 == 0x4Cu) && b1 == 0x89u && (b2 & 0xC7u) == 0x05u) {
                    int32_t disp = 0; std::memcpy(&disp, ptr + i + 3, 4);
                    writeDst = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + disp);
                }
            } else {
                if (i + 7 <= scanLen && b0 == 0xC6u && b1 == 0x05u) {
                    uint32_t abs32 = 0; std::memcpy(&abs32, ptr + i + 2, 4);
                    writeDst = abs32;
                } else if (i + 10 <= scanLen && b0 == 0xC7u && b1 == 0x05u) {
                    uint32_t abs32 = 0; std::memcpy(&abs32, ptr + i + 2, 4);
                    writeDst = abs32;
                } else if (i + 6 <= scanLen && (b0 == 0x88u || b0 == 0x89u) && (b1 & 0xC7u) == 0x05u) {
                    uint32_t abs32 = 0; std::memcpy(&abs32, ptr + i + 2, 4);
                    writeDst = abs32;
                } else if (i + 5 <= scanLen && (b0 == 0xA2u || b0 == 0xA3u)) {
                    uint32_t abs32 = 0; std::memcpy(&abs32, ptr + i + 1, 4);
                    writeDst = abs32;
                }
            }
            if (writeDst && isDataVa(writeDst)) {
                pushUniqueU64(writesByIdx[fi], writeDst);
                if (!internalGateByIdx[fi].valid && hasLastJcc && va >= lastJccVa && va - lastJccVa <= 64u) {
                    internalGateByIdx[fi] = { true, lastJccVa, lastJccSize, lastJccInsn, lastJccTarget <= va };
                }
            }

            uint64_t readDst = 0;
            if (is64) {
                if (i + 7 <= scanLen && ((b0 == 0x80u && b1 == 0x3Du) || (b0 == 0x83u && b1 == 0x3Du) || (b0 == 0xF6u && b1 == 0x05u))) {
                    int32_t disp = 0; std::memcpy(&disp, ptr + i + 2, 4);
                    readDst = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + disp);
                } else if (i + 10 <= scanLen && b0 == 0x81u && b1 == 0x3Du) {
                    int32_t disp = 0; std::memcpy(&disp, ptr + i + 2, 4);
                    readDst = static_cast<uint64_t>(static_cast<int64_t>(va + 10) + disp);
                } else if (i + 6 <= scanLen && (b0 == 0x8Au || b0 == 0x8Bu) && (b1 & 0xC7u) == 0x05u) {
                    int32_t disp = 0; std::memcpy(&disp, ptr + i + 2, 4);
                    readDst = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + disp);
                } else if (i + 7 <= scanLen && (b0 == 0x48u || b0 == 0x4Cu) && b1 == 0x8Bu && (b2 & 0xC7u) == 0x05u) {
                    int32_t disp = 0; std::memcpy(&disp, ptr + i + 3, 4);
                    readDst = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + disp);
                }
            } else {
                if (i + 7 <= scanLen && ((b0 == 0x80u && b1 == 0x3Du) || (b0 == 0x83u && b1 == 0x3Du) || (b0 == 0xF6u && b1 == 0x05u))) {
                    uint32_t abs32 = 0; std::memcpy(&abs32, ptr + i + 2, 4);
                    readDst = abs32;
                } else if (i + 10 <= scanLen && b0 == 0x81u && b1 == 0x3Du) {
                    uint32_t abs32 = 0; std::memcpy(&abs32, ptr + i + 2, 4);
                    readDst = abs32;
                } else if (i + 6 <= scanLen && (b0 == 0x8Au || b0 == 0x8Bu) && (b1 & 0xC7u) == 0x05u) {
                    uint32_t abs32 = 0; std::memcpy(&abs32, ptr + i + 2, 4);
                    readDst = abs32;
                } else if (i + 5 <= scanLen && (b0 == 0xA0u || b0 == 0xA1u)) {
                    uint32_t abs32 = 0; std::memcpy(&abs32, ptr + i + 1, 4);
                    readDst = abs32;
                }
            }
            if (readDst && isDataVa(readDst) && !isStringVa(readDst)) {
                pushUniqueU64(readsByIdx[fi], readDst);
            }
        }
    }

    struct Scored {
        int score = 0;
        StartupFunctionReadiness item;
    };
    std::vector<Scored> scored;
    const uint64_t entryVa = binary.hasEntryPoint() ? binary.entryPointVA() : 0;

    for (size_t fi = 0; fi < n; ++fi) {
        const auto& fn = localFns[fi];
        StartupFunctionReadiness item;
        item.functionVA = fn.address;
        item.functionName = fn.name.empty() ? ("sub_" + hexVa(fn.address)) : fn.name;
        item.stateVarsRead = readsByIdx[fi];
        item.stateVarsWritten = writesByIdx[fi];

        const auto risk = AnalyzeFunctionStartLockRisk(binary, fn.address, fn.size);
        item.blockingPrimitives = risk.blockingPrimitives;

        const CallerEdge* gatedCaller = nullptr;
        for (const auto& ce : callersByIdx[fi]) {
            if (item.callers.size() < 4u)
                item.callers.push_back(ce.callerName + " @ " + hexVa(ce.callerVa));
            if (ce.hasGate) {
                ++item.callerGateCount;
                if (!gatedCaller) gatedCaller = &ce;
            }
        }
        if (internalGateByIdx[fi].valid) ++item.callerGateCount;

        for (uint64_t varVa : writesByIdx[fi]) {
            for (size_t oi = 0; oi < n; ++oi) {
                if (oi == fi) continue;
                if (std::find(readsByIdx[oi].begin(), readsByIdx[oi].end(), varVa) != readsByIdx[oi].end()) {
                    const std::string depName = localFns[oi].name.empty()
                        ? ("sub_" + hexVa(localFns[oi].address))
                        : localFns[oi].name;
                    item.downstreamDependents.push_back({ localFns[oi].address, depName, varVa });
                }
            }
        }

        if (gatedCaller) {
            item.hasPrimaryGate = true;
            item.primaryGateVA = gatedCaller->gateVa;
            item.primaryGateSize = gatedCaller->gateSize;
            item.primaryGateInsn = gatedCaller->gateInsn;
            item.primaryGateJumpsToAccept = gatedCaller->gateJumpsToAccept;
            item.startConditionSummary = "Gated in caller " + gatedCaller->callerName + " by `" +
                gatedCaller->gateInsn + "` @ " + hexVa(gatedCaller->gateVa) + ".";
        } else if (internalGateByIdx[fi].valid) {
            item.hasPrimaryGate = true;
            item.primaryGateVA = internalGateByIdx[fi].gateVa;
            item.primaryGateSize = internalGateByIdx[fi].gateSize;
            item.primaryGateInsn = internalGateByIdx[fi].gateInsn;
            item.primaryGateJumpsToAccept = internalGateByIdx[fi].gateJumpsToAccept;
            item.startConditionSummary = "Internal branch `" + internalGateByIdx[fi].gateInsn + "` @ " +
                hexVa(internalGateByIdx[fi].gateVa) + " guards state initialization.";
        } else if (!callersByIdx[fi].empty()) {
            item.startConditionSummary = "Called directly by " + callersByIdx[fi].front().callerName + ".";
        } else if (entryVa && fn.address == entryVa) {
            item.startConditionSummary = "Image entry point — executes first after OS loader / unpacker.";
        } else {
            item.startConditionSummary = "No direct static callers found (callback, vtable, or thread start).";
        }

        item.mayLockProcess = risk.mayLockProcessIfSkipped || !item.downstreamDependents.empty() || risk.hasBlockingWaitOrSpinLoop;

        if (!item.downstreamDependents.empty()) {
            const auto& d0 = item.downstreamDependents.front();
            item.ifNotStartedImpact = "Downstream " + d0.functionName + " @ " + hexVa(d0.functionVA) +
                " reads flag " + hexVa(d0.stateVarVA) + " == 0 and fails/stalls if " + item.functionName + " does not start.";
        } else if (risk.hasBlockingWaitOrSpinLoop && risk.hasSpinWaitFlagVA) {
            item.ifNotStartedImpact = "Spins waiting on " + hexVa(risk.spinWaitFlagVA) + " — locks process if upstream initializer never starts.";
        } else if (!risk.blockingPrimitives.empty()) {
            item.ifNotStartedImpact = "Touches sync/thread primitive " + risk.blockingPrimitives.front() + "; skipping can deadlock waiters.";
        } else if (!writesByIdx[fi].empty()) {
            item.ifNotStartedImpact = "Initializes global state " + hexVa(writesByIdx[fi].front()) + "; skipping leaves state unset.";
        } else if (!readsByIdx[fi].empty()) {
            item.ifNotStartedImpact = "Reads global state " + hexVa(readsByIdx[fi].front()) + "; fails if producer has not run.";
        } else {
            item.ifNotStartedImpact = "Local check/helper with no detected global state writes or blocking locks.";
        }

        item.recommendedAction = item.hasPrimaryGate
            ? ("Bypass controlling branch at " + hexVa(item.primaryGateVA) + " (" + item.primaryGateInsn + ") instead of forcing early return.")
            : (item.mayLockProcess
                ? "Keep executing (do not apply Force Return 1); trace callers if not starting."
                : "Safe to inspect or patch locally.");

        int score = 0;
        if (!item.downstreamDependents.empty()) score += 50 + static_cast<int>(item.downstreamDependents.size()) * 15;
        if (risk.hasBlockingWaitOrSpinLoop) score += 45;
        if (!risk.blockingPrimitives.empty()) score += 35;
        if (gatedCaller) score += 30;
        if (internalGateByIdx[fi].valid) score += 25;
        if (!writesByIdx[fi].empty()) score += 15;
        if (!readsByIdx[fi].empty()) score += 12;
        if (entryVa && fn.address == entryVa) score += 10;

        if (score > 0 || scored.size() < 8u) {
            scored.push_back({ score, std::move(item) });
        }
    }

    std::sort(scored.begin(), scored.end(), [](const Scored& a, const Scored& b) {
        if (a.score != b.score) return a.score > b.score;
        return a.item.functionVA < b.item.functionVA;
    });
    const size_t keep = (std::min)(scored.size(), size_t{24});
    out.reserve(keep);
    for (size_t i = 0; i < keep; ++i) out.push_back(std::move(scored[i].item));
    return out;
}

StartupValidationResult ValidateStartupCandidate(
    const StartupRequirementsReport& report,
    const StartupCandidateInput& input) {

    StartupValidationResult res;
    if (report.packedHidden) {
        res.packedBlocked = true;
        res.allPassed = false;
        res.summary = "Cannot validate inputs directly on a packed container; unpack first or run the static gate smoke test.";
        return res;
    }

    bool anyFailed = false;
    for (const auto& req : report.requirements) {
        if (req.kind != StartupReqKind::LoginName &&
            req.kind != StartupReqKind::LoginDate &&
            req.kind != StartupReqKind::LicenseKey &&
            req.kind != StartupReqKind::CommandLineArg &&
            req.kind != StartupReqKind::InputLength &&
            req.kind != StartupReqKind::HashChecksum) {
            continue;
        }
        const std::string& candidate =
            req.kind == StartupReqKind::LoginDate ? input.loginDate
          : (req.kind == StartupReqKind::LicenseKey || req.kind == StartupReqKind::HashChecksum)
              ? (!input.licenseKey.empty() ? input.licenseKey : input.loginName)
          : req.kind == StartupReqKind::CommandLineArg ? input.commandLineArgs
          : input.loginName;

        StartupCheckVerdict v;
        v.requirementId = req.id;
        v.title = req.title;
        v.va = req.hasGateVA ? req.gateVA : req.checkVA;
        v.hasVA = req.hasGateVA || req.hasCheckVA;

        if (req.gateMode == StartupGateMode::BypassedByPatch) {
            v.passed = true;
            v.bypassedByPatch = true;
            v.detail = "Bypassed by active byte patch at " + hexVa(v.va) + " (prerequisite no longer required).";
            res.checks.push_back(std::move(v));
            continue;
        }

        // Evaluate raw extracted constraints with plain-English diagnostics.
        bool rawPass = true;
        std::string failureReason;
        if (req.rejectNonNullRequired && candidate.empty()) {
            rawPass = false;
            failureReason = "Empty input rejected: check requires a non-empty string in " + req.parameterLocation + ".";
        }
        if (rawPass && req.exactLength > 0 && candidate.size() != req.exactLength) {
            rawPass = false;
            failureReason = "Length check failed: entered " + std::to_string(candidate.size()) +
                            " chars, but check requires exact length == " + std::to_string(req.exactLength) + ".";
        }
        if (rawPass && candidate.size() < req.minLength) {
            rawPass = false;
            failureReason = "Length check failed: entered " + std::to_string(candidate.size()) +
                            " chars, needs at least " + std::to_string(req.minLength) + " characters.";
        }
        if (rawPass) {
            for (const auto& c : req.byteConstraints) {
                if (!satisfiesConstraint(candidate, c)) {
                    rawPass = false;
                    failureReason = "Character check failed at position #" + std::to_string(c.offset + 1) +
                                    " (offset +" + std::to_string(c.offset) + "; expected " + req.expectedFormat + ").";
                    break;
                }
            }
        }
        if (rawPass && req.hasHashCheck && req.hasExpectedHashValue) {
            uint64_t actualDigest = 0;
            if (ComputeKnownPrerequisiteHash(req.hashAlgorithmName, candidate, actualDigest)) {
                if (actualDigest != req.expectedHashValue) {
                    rawPass = false;
                    failureReason = req.hashAlgorithmName + " mismatch: input hashes to " +
                                    hexVa(actualDigest) + ", expected " + hexVa(req.expectedHashValue) + ".";
                }
            }
        }
        if (rawPass) {
            for (const auto& sub : req.requiredSubstrings) {
                if (candidate.find(sub) == std::string::npos) {
                    rawPass = false;
                    failureReason = "Missing required value \"" + sub + "\".";
                    break;
                }
            }
        }

        if (req.gateMode == StartupGateMode::InvertedByPatch) {
            v.passed = !rawPass;
            v.detail = v.passed
                ? "Gate inverted by patch: non-matching input passes inverted branch."
                : "Gate inverted by patch: normally valid input is now rejected by inverted branch.";
        } else {
            v.passed = rawPass;
            if (rawPass) {
                uint64_t digest = 0;
                if (req.hasHashCheck && req.hasExpectedHashValue &&
                    ComputeKnownPrerequisiteHash(req.hashAlgorithmName, candidate, digest)) {
                    v.detail = "Passes " + req.expectedFormat + " (verified " + req.hashAlgorithmName +
                               " digest " + hexVa(digest) + ").";
                } else {
                    v.detail = "Passes " + req.expectedFormat + ".";
                }
            } else {
                v.detail = failureReason;
            }
        }
        if (!v.passed) anyFailed = true;
        res.checks.push_back(std::move(v));
    }

    res.allPassed = !anyFailed;
    if (res.checks.empty()) {
        res.summary = "No restrictive input predicates found; default inputs satisfy static gates.";
    } else if (res.allPassed) {
        res.summary = "All " + std::to_string(res.checks.size()) + " startup prerequisite check(s) passed static validation.";
    } else {
        size_t failed = 0;
        for (const auto& c : res.checks) if (!c.passed) ++failed;
        res.summary = std::to_string(failed) + " of " + std::to_string(res.checks.size()) +
                      " startup prerequisite check(s) failed -- use a valid example or apply an auto-bypass patch.";
    }
    return res;
}

StartupSmokeTestResult SimulateStartupGateSmokeTest(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const PackerReport& packer,
    std::span<const uint8_t> pristineBytes,
    const StartupCandidateInput& input,
    std::span<const StartupFunctionSpan> functions,
    std::span<const StartupStringRef> strings) {

    StartupSmokeTestResult sim;
    if (!binary.loaded()) {
        sim.headline = "No loaded binary to smoke-test.";
        return sim;
    }

    sim.ran = true;
    sim.traceSteps.push_back("Static gate simulation started (instruction/patch evaluator; not OS runtime execution).");

    if (packer.verdict == PackerVerdict::Packed) {
        sim.traceSteps.push_back("Outer image is packed (" + packer.summary + "); attempting in-memory static UPX/UPX1 recovery...");
        UpxUnpackResult upx = UpxUnpackPe(binary.bytes());
        if (upx.status != UpxUnpackStatus::Ok || upx.image.empty()) {
            sim.startupAllowed = false;
            sim.validation.packedBlocked = true;
            sim.headline = "Static smoke test blocked: packed image could not be unpacked in memory (" + upx.error + ").";
            sim.traceSteps.push_back(sim.headline);
            return sim;
        }
        sim.usedStaticUnpack = true;
        sim.traceSteps.push_back("In-memory static unpack succeeded (" + std::to_string(upx.image.size()) +
                                 " bytes, restored OEP RVA " + hexVa(upx.entryRva) + ").");

        // Map disk-layout unpacked PE bytes into virtual-address layout for loadFromMemory.
        std::vector<uint8_t> mappedPe;
        if (upx.image.size() >= 0x100) {
            uint32_t peOff = 0, sizeImg = 0, sizeHdr = 0;
            uint16_t numSec = 0, optSize = 0;
            std::memcpy(&peOff, upx.image.data() + 0x3C, 4);
            if (peOff + 24 + 64 <= upx.image.size()) {
                std::memcpy(&numSec,  upx.image.data() + peOff + 6, 2);
                std::memcpy(&optSize, upx.image.data() + peOff + 20, 2);
                std::memcpy(&sizeImg, upx.image.data() + peOff + 24 + 56, 4);
                std::memcpy(&sizeHdr, upx.image.data() + peOff + 24 + 60, 4);
                if (sizeImg >= 0x2000 && sizeImg <= 64u * 1024u * 1024u) {
                    mappedPe.assign(sizeImg, 0);
                    const size_t hdrCopy = std::min<size_t>({ sizeHdr, upx.image.size(), mappedPe.size() });
                    std::memcpy(mappedPe.data(), upx.image.data(), hdrCopy);
                    const size_t secTable = static_cast<size_t>(peOff) + 24 + optSize;
                    for (uint16_t s = 0; s < numSec && secTable + (s + 1) * 40 <= upx.image.size(); ++s) {
                        uint32_t vAddr = 0, rSize = 0, rOff = 0;
                        const size_t sh = secTable + static_cast<size_t>(s) * 40;
                        std::memcpy(&vAddr, upx.image.data() + sh + 12, 4);
                        std::memcpy(&rSize, upx.image.data() + sh + 16, 4);
                        std::memcpy(&rOff,  upx.image.data() + sh + 20, 4);
                        if (rSize && rOff < upx.image.size() && vAddr < mappedPe.size()) {
                            const size_t n = std::min<size_t>({ rSize, upx.image.size() - rOff, mappedPe.size() - vAddr });
                            std::memcpy(mappedPe.data() + vAddr, upx.image.data() + rOff, n);
                        }
                    }
                }
            }
        }
        BinaryFile unpackedMem;
        if (mappedPe.empty() || !unpackedMem.loadFromMemory(std::move(mappedPe), upx.imageBase, "unpacked-in-memory.exe")) {
            sim.headline = "Unpacked bytes could not be mapped for static gate evaluation.";
            return sim;
        }
        // Build a matching decoder if needed
        std::unique_ptr<IDisassembler> ownedDec;
        IDisassembler* useDec = decoder;
#if defined(_WIN32)
        if (!useDec) {
            ownedDec = std::make_unique<ZydisDisassembler>(unpackedMem.is64Bit() ? Arch::X64 : Arch::X86);
            useDec = ownedDec.get();
        }
#endif
        PackerReport unpackedPacker = DetectPacker(unpackedMem);
        StartupRequirementsReport rep = AnalyzeStartupRequirements(unpackedMem, useDec, unpackedPacker, {});
        sim.validation = ValidateStartupCandidate(rep, input);
        sim.startupAllowed = sim.validation.allPassed && !sim.validation.packedBlocked;
        for (const auto& chk : sim.validation.checks) {
            sim.traceSteps.push_back(std::string(chk.passed ? "[PASS] " : "[FAIL] ") +
                                     chk.title + ": " + chk.detail);
        }
        sim.headline = sim.startupAllowed
            ? "Static smoke test (via in-memory unpack): all startup gates PASSED."
            : "Static smoke test (via in-memory unpack): startup gate REJECTED candidate input.";
        return sim;
    }

    StartupRequirementsReport rep = AnalyzeStartupRequirements(binary, decoder, packer, pristineBytes, functions, strings);
    sim.validation = ValidateStartupCandidate(rep, input);
    sim.startupAllowed = sim.validation.allPassed && !sim.validation.packedBlocked;
    for (const auto& g : rep.gates) {
        sim.traceSteps.push_back("Gate @ " + hexVa(g.gateVA) + " [" + StartupGateModeName(g.mode) + "]: " + g.currentInsn);
    }
    for (const auto& chk : sim.validation.checks) {
        sim.traceSteps.push_back(std::string(chk.passed ? "[PASS] " : "[FAIL] ") +
                                 chk.title + ": " + chk.detail);
    }
    sim.headline = sim.startupAllowed
        ? "Static gate smoke test: candidate input & active patches PASS startup gates."
        : "Static gate smoke test: candidate input BLOCKED by enforced startup gate(s).";
    return sim;
}

StartupSmokeTestResult SimulatePackedPeBytesSmokeTest(
    std::span<const uint8_t> packedDiskPeBytes,
    const StartupCandidateInput& input) {

    StartupSmokeTestResult sim;
    sim.ran = true;
    sim.traceSteps.push_back("Static gate simulation started on packed PE bytes (instruction/patch evaluator; not OS runtime execution).");
    if (packedDiskPeBytes.empty()) {
        sim.headline = "No packed PE bytes supplied for smoke testing.";
        return sim;
    }

    UpxUnpackResult upx = UpxUnpackPe(packedDiskPeBytes);
    std::span<const uint8_t> diskImg;
    uint64_t evalBase = 0;
    if (upx.status == UpxUnpackStatus::Ok && !upx.image.empty()) {
        sim.usedStaticUnpack = true;
        sim.traceSteps.push_back("In-memory static unpack succeeded (" + std::to_string(upx.image.size()) +
                                 " bytes, restored OEP RVA " + hexVa(upx.entryRva) + ").");
        diskImg = upx.image;
        evalBase = upx.imageBase;
    } else if (upx.status == UpxUnpackStatus::NotUpx && packedDiskPeBytes.size() >= 0x100) {
        diskImg = packedDiskPeBytes;
        uint32_t peOff = 0;
        uint16_t magic = 0;
        std::memcpy(&peOff, packedDiskPeBytes.data() + 0x3C, 4);
        if (peOff + 24 + 32 <= packedDiskPeBytes.size()) {
            std::memcpy(&magic, packedDiskPeBytes.data() + peOff + 24, 2);
            if (magic == 0x020Bu && peOff + 24 + 32 <= packedDiskPeBytes.size())
                std::memcpy(&evalBase, packedDiskPeBytes.data() + peOff + 24 + 24, 8);
            else if (magic == 0x010Bu) {
                uint32_t b32 = 0;
                std::memcpy(&b32, packedDiskPeBytes.data() + peOff + 24 + 28, 4);
                evalBase = b32;
            }
        }
        sim.traceSteps.push_back("Evaluating direct in-place PE image (" + std::to_string(packedDiskPeBytes.size()) + " bytes).");
    } else {
        sim.startupAllowed = false;
        sim.validation.packedBlocked = true;
        sim.headline = "Static smoke test blocked: packed image could not be unpacked in memory (" + upx.error + ").";
        sim.traceSteps.push_back(sim.headline);
        return sim;
    }

    std::vector<uint8_t> mappedPe;
    if (diskImg.size() >= 0x100) {
        uint32_t peOff = 0, sizeImg = 0, sizeHdr = 0;
        uint16_t numSec = 0, optSize = 0;
        std::memcpy(&peOff, diskImg.data() + 0x3C, 4);
        if (peOff + 24 + 64 <= diskImg.size()) {
            std::memcpy(&numSec,  diskImg.data() + peOff + 6, 2);
            std::memcpy(&optSize, diskImg.data() + peOff + 20, 2);
            std::memcpy(&sizeImg, diskImg.data() + peOff + 24 + 56, 4);
            std::memcpy(&sizeHdr, diskImg.data() + peOff + 24 + 60, 4);
            if (sizeImg >= 0x2000 && sizeImg <= 256u * 1024u * 1024u) {
                mappedPe.assign(sizeImg, 0);
                const size_t hdrCopy = std::min<size_t>({ sizeHdr, diskImg.size(), mappedPe.size() });
                std::memcpy(mappedPe.data(), diskImg.data(), hdrCopy);
                const size_t secTable = static_cast<size_t>(peOff) + 24 + optSize;
                for (uint16_t s = 0; s < numSec && secTable + (s + 1) * 40 <= diskImg.size(); ++s) {
                    uint32_t vAddr = 0, rSize = 0, rOff = 0;
                    const size_t sh = secTable + static_cast<size_t>(s) * 40;
                    std::memcpy(&vAddr, diskImg.data() + sh + 12, 4);
                    std::memcpy(&rSize, diskImg.data() + sh + 16, 4);
                    std::memcpy(&rOff,  diskImg.data() + sh + 20, 4);
                    if (rSize && rOff < diskImg.size() && vAddr < mappedPe.size()) {
                        const size_t n = std::min<size_t>({ rSize, diskImg.size() - rOff, mappedPe.size() - vAddr });
                        std::memcpy(mappedPe.data() + vAddr, diskImg.data() + rOff, n);
                    }
                }
            }
        }
    }

    BinaryFile unpackedMem;
    if (mappedPe.empty() || !unpackedMem.loadFromMemory(std::move(mappedPe), evalBase, "unpacked-in-memory.exe")) {
        sim.headline = "Unpacked bytes could not be mapped for static gate evaluation.";
        return sim;
    }
#if defined(_WIN32)
    auto dec = std::make_unique<ZydisDisassembler>(unpackedMem.is64Bit() ? Arch::X64 : Arch::X86);
    IDisassembler* decPtr = dec.get();
#else
    IDisassembler* decPtr = nullptr;
#endif
    PackerReport unpackedPacker = DetectPacker(unpackedMem);
    StartupRequirementsReport rep = AnalyzeStartupRequirements(unpackedMem, decPtr, unpackedPacker, {});
    sim.validation = ValidateStartupCandidate(rep, input);
    sim.startupAllowed = sim.validation.allPassed && !sim.validation.packedBlocked;
    for (const auto& chk : sim.validation.checks) {
        sim.traceSteps.push_back(std::string(chk.passed ? "[PASS] " : "[FAIL] ") +
                                 chk.title + ": " + chk.detail);
    }
    sim.headline = sim.startupAllowed
        ? "Static smoke test (via in-memory unpack): all startup gates PASSED."
        : "Static smoke test (via in-memory unpack): startup gate REJECTED candidate input.";
    return sim;
}

PlainFunctionGuide BuildPlainFunctionGuide(
    const BinaryFile& binary,
    IDisassembler* decoder,
    uint64_t functionVA,
    uint32_t functionSize,
    const std::string& displayName,
    bool heuristicName,
    const StartupRequirementsReport* reqReport) {

    PlainFunctionGuide guide;
    guide.functionVA = functionVA;
    guide.displayName = displayName.empty() ? ("sub_" + hexVa(functionVA).substr(2)) : displayName;
    guide.heuristicName = heuristicName;

    if (binary.is64Bit()) {
        guide.abiConvention = isWin64Abi(binary)
            ? "Microsoft x64 (RCX, RDX, R8, R9 -> RAX)"
            : "System V AMD64 (RDI, RSI, RDX, RCX -> RAX)";
    } else {
        guide.abiConvention = "x86 Stack ABI ([esp+4], [esp+8], ... -> EAX)";
    }

    bool boolReturn = false;
    std::set<int> usedParams;
    if (decoder && binary.loaded()) {
        const auto insns = decodeSpan(binary, decoder, {}, functionVA,
                                      std::clamp<size_t>(functionSize ? functionSize : 256u, 32u, 1024u), 80);
        bool setsZero = false, setsOne = false;
        std::set<std::string> writtenBeforeRead;
        for (const auto& ins : insns) {
            const std::string m = toLower(ins.mnemonic);
            for (const auto& op : ins.typedOperands) {
                if (op.kind == OperandKind::Register && OperandReads(op.access)) {
                    const std::string cr = canonReg(op.registerName);
                    const int slot = paramSlotForReg(binary, cr);
                    if (slot > 0 && !writtenBeforeRead.count(cr)) usedParams.insert(slot);
                } else if (op.kind == OperandKind::Memory) {
                    const std::string br = canonReg(op.baseRegister);
                    const int slot = paramSlotForReg(binary, br);
                    if (slot > 0 && !writtenBeforeRead.count(br)) usedParams.insert(slot);
                }
            }
            for (const auto& op : ins.typedOperands) {
                if (op.kind == OperandKind::Register && OperandWrites(op.access) && !OperandReads(op.access))
                    writtenBeforeRead.insert(canonReg(op.registerName));
            }
            if (m == "xor" && ins.typedOperands.size() >= 2 &&
                ins.typedOperands[0].kind == OperandKind::Register &&
                ins.typedOperands[1].kind == OperandKind::Register &&
                canonReg(ins.typedOperands[0].registerName) == "rax" &&
                canonReg(ins.typedOperands[1].registerName) == "rax") {
                setsZero = true;
            }
            if (m == "mov" && ins.typedOperands.size() >= 2 &&
                ins.typedOperands[0].kind == OperandKind::Register &&
                canonReg(ins.typedOperands[0].registerName) == "rax" &&
                ins.typedOperands[1].kind == OperandKind::Immediate) {
                if (ins.typedOperands[1].immediate == 0) setsZero = true;
                if (ins.typedOperands[1].immediate == 1) setsOne = true;
            }
            if (m == "sete" || m == "setne" || m == "setz" || m == "setnz") boolReturn = true;
        }
        if (setsZero && setsOne) boolReturn = true;
    }

    for (int slot : usedParams)
        guide.parameters.push_back(paramNameForSlot(binary, slot) + " - read before overwrite");
    if (guide.parameters.empty())
        guide.parameters.push_back("No direct register parameters observed in first 80 instructions.");

    guide.returnContract = boolReturn
        ? "Returns boolean status in EAX/RAX (0 = reject/false, 1 = accept/true)."
        : "Returns value/status in EAX/RAX (or void).";

    if (reqReport) {
        for (const auto& r : reqReport->requirements) {
            if (r.hasCheckVA && r.checkVA == functionVA) {
                guide.jobSummary = r.plainSummary;
                guide.callerExpectations.push_back("Expected format: " + r.expectedFormat +
                                                   (r.validExample.empty() ? "" : " (e.g. " + r.validExample + ")"));
                if (r.hasGateVA)
                    guide.callerExpectations.push_back("Controlling gate at " + hexVa(r.gateVA) +
                                                       " [" + StartupGateModeName(r.gateMode) + "]");
            }
        }
    }
    if (guide.jobSummary.empty()) {
        if (binary.hasEntryPoint() && binary.entryPointVA() == functionVA)
            guide.jobSummary = "Program entry point: runs startup initialization and startup checks.";
        else if (boolReturn)
            guide.jobSummary = "Predicate/check routine returning 0 (reject) or 1 (accept) in RAX/EAX.";
        else
            guide.jobSummary = "Executable routine at " + hexVa(functionVA) + ".";
    }
    return guide;
}

StartupDependencyTrace TracePrerequisiteStateDependency(
    const BinaryFile& binary,
    IDisassembler* decoder,
    uint64_t targetVA,
    std::span<const StartupFunctionSpan> functions,
    std::span<const StartupStringRef> strings,
    std::string_view errorHint) {

    StartupDependencyTrace trace;
    if (!binary.loaded() || targetVA == 0) return trace;

    const auto& bytes = binary.bytes();
    const bool is64 = binary.is64Bit();
    const uint64_t imgBase = binary.imageBase();

    auto isVaInExecSection = [&](uint64_t va) -> bool {
        uint64_t off = 0;
        if (!binary.vaToOffset(va, off)) return false;
        for (const auto& sec : binary.sections()) {
            if (off >= sec.rawOffset && off < sec.rawOffset + sec.rawSize)
                return sec.executable;
        }
        return false;
    };

    auto isVaInDataSection = [&](uint64_t va) -> bool {
        if (va < imgBase) return false;
        const uint64_t rva = va - imgBase;
        for (const auto& sec : binary.sections()) {
            const uint64_t vEnd = sec.virtualAddress + std::max<uint64_t>(sec.virtualSize, sec.rawSize);
            if (rva >= sec.virtualAddress && rva < vEnd)
                return !sec.executable;
        }
        return false;
    };

    auto findFuncName = [&](uint64_t va, uint64_t& funcStartOut) -> std::string {
        for (const auto& f : functions) {
            const uint64_t end = f.address + (f.size ? f.size : 256u);
            if (va >= f.address && va < end) {
                funcStartOut = f.address;
                return f.name.empty() ? ("sub_" + hexVa(f.address).substr(2)) : f.name;
            }
        }
        funcStartOut = va;
        return "sub_" + hexVa(va).substr(2);
    };

    auto lookupStringAt = [&](uint64_t va) -> std::string {
        for (const auto& s : strings) {
            if (s.address == va) return s.text;
        }
        size_t avail = 0;
        const uint8_t* p = binary.ptrFromVA(va, avail);
        if (!p || avail < 4) return {};
        std::string out;
        for (size_t i = 0; i < avail && i < 120; ++i) {
            if (p[i] == 0) break;
            if (p[i] >= 0x20 && p[i] < 0x7F) out.push_back(static_cast<char>(p[i]));
            else if (p[i] == '\t' || p[i] == '\r' || p[i] == '\n') out.push_back(' ');
            else return {};
        }
        return out.size() >= 4 ? out : std::string{};
    };

    auto jccNameFromCode = [](uint8_t cc) -> const char* {
        static constexpr const char* kCc[16] = {
            "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
            "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg"
        };
        return kCc[cc & 0x0Fu];
    };

    auto readI32 = [](const uint8_t* p) -> int32_t {
        int32_t v = 0;
        std::memcpy(&v, p, 4);
        return v;
    };
    auto readU32 = [](const uint8_t* p) -> uint32_t {
        uint32_t v = 0;
        std::memcpy(&v, p, 4);
        return v;
    };

    // Helper: inspect a single code window [winStart, winEnd) for a RIP-relative or abs32 data read/cmp/test.
    auto findCheckedVarInWindow = [&](uint64_t winStartVA, size_t winLen, uint64_t ignoreDataVA,
                                      uint64_t& outVarVA, uint64_t& outBranchVA) -> bool {
        outVarVA = 0;
        outBranchVA = 0;
        size_t avail = 0;
        const uint8_t* p = binary.ptrFromVA(winStartVA, avail);
        if (!p || avail < 4) return false;
        const size_t limit = std::min(avail, winLen);

        // First try decoded instructions if decoder is present.
        if (decoder) {
            const auto insns = decoder->disassemble(p, limit, winStartVA, 64);
            for (const auto& ins : insns) {
                if (isConditionalBranchInsn(ins)) outBranchVA = ins.address;
                const std::string m = toLower(ins.mnemonic);
                if (m == "cmp" || m == "test" || m == "mov" || m == "movzx" || m == "movsx") {
                    for (const auto& op : ins.typedOperands) {
                        if (op.kind == OperandKind::Memory && !OperandWrites(op.access)) {
                            uint64_t memVa = 0;
                            if (toLower(op.baseRegister) == "rip") {
                                memVa = static_cast<uint64_t>(static_cast<int64_t>(ins.address + ins.length) + op.displacement);
                            } else if (op.baseRegister.empty() && op.displacement > 0) {
                                memVa = static_cast<uint64_t>(op.displacement);
                            }
                            if (memVa && memVa != ignoreDataVA && isVaInDataSection(memVa)) {
                                outVarVA = memVa;
                            }
                        }
                    }
                }
            }
            if (outVarVA != 0) return true;
        }

        // Raw x64 / x86 fallback pattern scan (works even when decoder == nullptr).
        for (size_t i = 0; i < limit; ++i) {
            const uint64_t va = winStartVA + i;
            if (is64) {
                // 80 3D disp32 imm8 : cmp byte ptr [rip+disp32], imm8 (7 bytes)
                // 83 3D disp32 imm8 : cmp dword ptr [rip+disp32], imm8 (7 bytes)
                // F6 05 disp32 imm8 : test byte ptr [rip+disp32], imm8 (7 bytes)
                if (i + 7 <= limit &&
                    ((p[i] == 0x80u && p[i + 1] == 0x3Du) ||
                     (p[i] == 0x83u && p[i + 1] == 0x3Du) ||
                     (p[i] == 0xF6u && p[i + 1] == 0x05u))) {
                    const uint64_t memVa = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 2));
                    if (memVa != ignoreDataVA && isVaInDataSection(memVa)) outVarVA = memVa;
                }
                // 81 3D disp32 imm32 : cmp dword ptr [rip+disp32], imm32 (10 bytes)
                if (i + 10 <= limit && p[i] == 0x81u && p[i + 1] == 0x3Du) {
                    const uint64_t memVa = static_cast<uint64_t>(static_cast<int64_t>(va + 10) + readI32(p + i + 2));
                    if (memVa != ignoreDataVA && isVaInDataSection(memVa)) outVarVA = memVa;
                }
                // 0F B6 05/0D/15/1D/25/2D/35/3D disp32 : movzx reg, byte ptr [rip+disp32] (7 bytes)
                if (i + 7 <= limit && p[i] == 0x0Fu && p[i + 1] == 0xB6u && (p[i + 2] & 0xC7u) == 0x05u) {
                    const uint64_t memVa = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 3));
                    if (memVa != ignoreDataVA && isVaInDataSection(memVa)) outVarVA = memVa;
                }
                // 8A/8B (mod=00, rm=101) disp32 : mov reg, byte/dword ptr [rip+disp32] (6 bytes)
                if (i + 6 <= limit && (p[i] == 0x8Au || p[i] == 0x8Bu) && (p[i + 1] & 0xC7u) == 0x05u) {
                    const uint64_t memVa = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + readI32(p + i + 2));
                    if (memVa != ignoreDataVA && isVaInDataSection(memVa)) outVarVA = memVa;
                }
                // 48/4C 8B (mod=00, rm=101) disp32 : mov reg64, qword ptr [rip+disp32] (7 bytes)
                if (i + 7 <= limit && (p[i] == 0x48u || p[i] == 0x4Cu) && p[i + 1] == 0x8Bu && (p[i + 2] & 0xC7u) == 0x05u) {
                    const uint64_t memVa = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 3));
                    if (memVa != ignoreDataVA && isVaInDataSection(memVa)) outVarVA = memVa;
                }
            } else {
                // x86 abs32: 80/83 3D imm32 imm8 or 8A/8B 05 imm32 or A0/A1 imm32
                if (i + 7 <= limit && ((p[i] == 0x80u || p[i] == 0x83u) && p[i + 1] == 0x3Du)) {
                    const uint64_t memVa = readU32(p + i + 2);
                    if (memVa != ignoreDataVA && isVaInDataSection(memVa)) outVarVA = memVa;
                }
                if (i + 6 <= limit && (p[i] == 0x8Au || p[i] == 0x8Bu) && (p[i + 1] & 0xC7u) == 0x05u) {
                    const uint64_t memVa = readU32(p + i + 2);
                    if (memVa != ignoreDataVA && isVaInDataSection(memVa)) outVarVA = memVa;
                }
                if (i + 5 <= limit && (p[i] == 0xA0u || p[i] == 0xA1u)) {
                    const uint64_t memVa = readU32(p + i + 1);
                    if (memVa != ignoreDataVA && isVaInDataSection(memVa)) outVarVA = memVa;
                }
            }
            if (i + 2 <= limit && p[i] >= 0x70u && p[i] <= 0x7Fu) {
                outBranchVA = va;
            } else if (i + 6 <= limit && p[i] == 0x0Fu && p[i + 1] >= 0x80u && p[i + 1] <= 0x8Fu) {
                outBranchVA = va;
            }
        }
        return outVarVA != 0;
    };

    // Step 1: Identify `checkedVarVA` and `errorCheckVA` from `targetVA`.
    uint64_t checkedVarVA = 0;
    uint64_t errorCheckVA = 0;
    std::string errorStr = std::string(errorHint);

    const auto scanIdx = getStartupBinaryScanIndex(binary);
    if (isVaInDataSection(targetVA)) {
        if (errorStr.empty()) errorStr = lookupStringAt(targetVA);
        if (!errorStr.empty()) {
            // O(log N) lookup of executable code referencing this string literal.
            uint64_t refCodeVA = 0;
            if (scanIdx) {
                const auto directRefs = scanIdx->findCodeRefs(targetVA, 1);
                if (!directRefs.empty()) refCodeVA = directRefs.front();
            }

            if (refCodeVA) {
                const uint64_t winStart = refCodeVA > 48 ? (refCodeVA - 48) : refCodeVA;
                findCheckedVarInWindow(winStart, static_cast<size_t>(refCodeVA - winStart + 16), targetVA,
                                       checkedVarVA, errorCheckVA);
                if (!errorCheckVA) errorCheckVA = refCodeVA;
            }
        }
        // If targetVA itself is a global state variable/pointer (not a readable string),
        // trace writers directly for targetVA without hijacking a nearby unrelated variable.
        if (checkedVarVA == 0 && errorStr.empty()) {
            checkedVarVA = targetVA;
        }
    } else if (isVaInExecSection(targetVA)) {
        errorCheckVA = targetVA;
        const uint64_t winStart = targetVA > 40 ? (targetVA - 40) : targetVA;
        findCheckedVarInWindow(winStart, 96, 0, checkedVarVA, errorCheckVA);
        if (!errorCheckVA) errorCheckVA = targetVA;
        // Try to pick up any nearby referenced string in [targetVA, targetVA + 48] for context.
        if (errorStr.empty()) {
            size_t avail = 0;
            const uint8_t* p = binary.ptrFromVA(targetVA, avail);
            const size_t limit = std::min<size_t>(avail, 48);
            for (size_t i = 0; is64 && i + 7 <= limit; ++i) {
                if ((p[i] == 0x48u || p[i] == 0x4Cu) && p[i + 1] == 0x8Du && (p[i + 2] & 0xC7u) == 0x05u) {
                    const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(targetVA + i + 7) + readI32(p + i + 3));
                    const std::string s = lookupStringAt(dst);
                    if (!s.empty()) { errorStr = s; break; }
                }
            }
        }
    }

    // Step 1b: If targetVA is inside an executable function and no local state-flag check was found,
    // pivot into "Why won't this function start?" mode: trace multi-hop callers (up to 3 hops) and
    // every conditional branch guarding calls to this function, plus any blocking waits / global
    // state writes inside the function itself that would lock the process if skipped.
    if (checkedVarVA == 0 && isVaInExecSection(targetVA)) {
        uint64_t targetFnVA = targetVA;
        uint32_t targetFnSize = 0;
        std::string targetFnName = findFuncName(targetVA, targetFnVA);
        for (const auto& f : functions) {
            const uint32_t sz = f.size ? f.size : 256u;
            if (targetVA >= f.address && targetVA < f.address + sz) {
                targetFnVA = f.address;
                targetFnSize = sz;
                break;
            }
        }
        const auto lockRisk = AnalyzeFunctionStartLockRisk(binary, targetFnVA, targetFnSize);

        // Local helper to find a conditional gate before `siteVA` inside `funcStartVA`.
        auto findGateBeforeCall = [&](uint64_t siteVA, uint64_t funcStartVA, StartupStateWriter& w) {
            const uint64_t scanStart = std::max(funcStartVA, siteVA > 96 ? (siteVA - 96) : funcStartVA);
            if (scanStart >= siteVA) return;
            size_t avail = 0;
            const uint8_t* p = binary.ptrFromVA(scanStart, avail);
            const size_t span = std::min<size_t>(avail, static_cast<size_t>(siteVA - scanStart));
            if (!p || span < 2) return;
            uint64_t bestGateVA = 0;
            uint32_t bestGateSize = 0;
            bool bestJumpsToAccept = false;
            std::string bestInsn;
            for (size_t i = 0; i + 2 <= span; ++i) {
                const uint64_t va = scanStart + i;
                if (p[i] >= 0x70u && p[i] <= 0x7Fu) {
                    const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 2) + static_cast<int8_t>(p[i + 1]));
                    if (dst > siteVA && dst <= siteVA + 160) {
                        bestGateVA = va; bestGateSize = 2; bestJumpsToAccept = false;
                        bestInsn = std::string(jccNameFromCode(p[i] - 0x70u)) + " " + hexVa(dst);
                    } else if (dst > va && dst <= siteVA) {
                        bestGateVA = va; bestGateSize = 2; bestJumpsToAccept = true;
                        bestInsn = std::string(jccNameFromCode(p[i] - 0x70u)) + " " + hexVa(dst);
                    }
                } else if (i + 6 <= span && p[i] == 0x0Fu && p[i + 1] >= 0x80u && p[i + 1] <= 0x8Fu) {
                    const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + readI32(p + i + 2));
                    if (dst > siteVA && dst <= siteVA + 512) {
                        bestGateVA = va; bestGateSize = 6; bestJumpsToAccept = false;
                        bestInsn = std::string(jccNameFromCode(p[i + 1] - 0x80u)) + " " + hexVa(dst);
                    } else if (dst > va && dst <= siteVA) {
                        bestGateVA = va; bestGateSize = 6; bestJumpsToAccept = true;
                        bestInsn = std::string(jccNameFromCode(p[i + 1] - 0x80u)) + " " + hexVa(dst);
                    }
                }
            }
            if (bestGateVA) {
                w.hasEnablerGate = true;
                w.enablerGateVA = bestGateVA;
                w.enablerGateSize = bestGateSize;
                w.enablerGateJumpsToAccept = bestJumpsToAccept;
                w.enablerGateInsn = bestInsn;
                w.enablerSummary = bestJumpsToAccept
                    ? ("Branch " + bestInsn + " @ " + hexVa(bestGateVA) + " jumps into the call path — convert to unconditional JMP so " + targetFnName + " always starts.")
                    : ("Branch " + bestInsn + " @ " + hexVa(bestGateVA) + " skips past the call site — NOP it so " + targetFnName + " always starts.");
            }
        };

        // Multi-hop BFS up the call graph (up to 3 hops) finding callers of targetFnVA.
        struct HopNode {
            uint64_t calleeVA = 0;
            int depth = 0;
            std::vector<std::string> chain;
        };
        std::vector<HopNode> frontier = { { targetFnVA, 0, { targetFnName } } };
        std::unordered_set<uint64_t> visitedFuncs = { targetFnVA };
        std::unordered_set<uint64_t> seenCalls;

        for (int hop = 1; hop <= 3 && !frontier.empty() && trace.writers.size() < 12u; ++hop) {
            std::vector<HopNode> nextFrontier;
            for (const auto& node : frontier) {
                const auto callSites = scanIdx ? scanIdx->findE8Callers(node.calleeVA, 24) : std::vector<uint64_t>{};
                for (uint64_t callVa : callSites) {
                    if (trace.writers.size() >= 12u) break;
                    if (!seenCalls.insert(callVa).second) continue;

                    uint64_t callerFnVA = callVa;
                    const std::string callerName = findFuncName(callVa, callerFnVA);
                    std::vector<std::string> chain = { callerName };
                    chain.insert(chain.end(), node.chain.begin(), node.chain.end());

                    StartupStateWriter w;
                    w.writeVA = callVa;
                    w.functionVA = callerFnVA;
                    w.functionName = callerName;
                    w.instructionText = "call " + node.chain.front() + " (" + hexVa(node.calleeVA) + ")";
                    w.valueWritten = "starts " + targetFnName;
                    w.isEnablingWrite = true;
                    w.hopDepth = hop;
                    w.callerChain = chain;
                    findGateBeforeCall(callVa, callerFnVA, w);
                    trace.writers.push_back(std::move(w));

                    if (callerFnVA != callVa && visitedFuncs.insert(callerFnVA).second) {
                        nextFrontier.push_back({ callerFnVA, hop, std::move(chain) });
                    }
                }
            }
            frontier = std::move(nextFrontier);
        }

        // Also scan inside the target function itself for internal guard branches skipping
        // its own global state writes (e.g., `test eax, eax; je skip; mov byte ptr [flag], 1`).
        uint64_t fnOff = 0;
        if (binary.vaToOffset(targetFnVA, fnOff) && fnOff < bytes.size() && trace.writers.size() < 12u) {
            const size_t fnScanLen = std::min<size_t>(
                bytes.size() - static_cast<size_t>(fnOff),
                targetFnSize > 0 ? std::min<size_t>(targetFnSize, 2048u) : 512u);
            const uint8_t* fp = bytes.data() + static_cast<size_t>(fnOff);
            for (size_t k = 0; k < fnScanLen && trace.writers.size() < 12u; ++k) {
                const uint64_t wVa = targetFnVA + k;
                const uint8_t b0 = fp[k];
                const uint8_t b1 = (k + 1 < fnScanLen) ? fp[k + 1] : 0;
                uint64_t dst = 0;
                std::string insnText;
                std::string valText;
                if (k + 7 <= fnScanLen && b0 == 0xC6u && b1 == 0x05u) {
                    dst = static_cast<uint64_t>(static_cast<int64_t>(wVa + 7) + readI32(fp + k + 2));
                    const uint8_t imm = fp[k + 6];
                    if (imm != 0 && isVaInDataSection(dst)) {
                        insnText = "mov byte ptr [" + hexVa(dst) + "], " + std::to_string(imm);
                        valText = std::to_string(imm) + " -> " + hexVa(dst);
                    } else {
                        dst = 0;
                    }
                } else if (k + 10 <= fnScanLen && b0 == 0xC7u && b1 == 0x05u) {
                    dst = static_cast<uint64_t>(static_cast<int64_t>(wVa + 10) + readI32(fp + k + 2));
                    const uint32_t imm = static_cast<uint32_t>(readI32(fp + k + 6));
                    if (imm != 0 && isVaInDataSection(dst)) {
                        insnText = "mov dword ptr [" + hexVa(dst) + "], " + hexVa(imm);
                        valText = hexVa(imm) + " -> " + hexVa(dst);
                    } else {
                        dst = 0;
                    }
                }
                if (!dst) continue;
                StartupStateWriter w;
                w.writeVA = wVa;
                w.functionVA = targetFnVA;
                w.functionName = targetFnName;
                w.instructionText = insnText;
                w.valueWritten = valText;
                w.isEnablingWrite = true;
                w.hopDepth = 0;
                w.callerChain = { targetFnName };
                findGateBeforeCall(wVa, targetFnVA, w);
                if (w.hasEnablerGate) {
                    trace.writers.push_back(std::move(w));
                }
            }
        }

        // Also check if this function spins on a global flag (`spinWaitFlagVA`) — if so, trace it!
        if (lockRisk.hasSpinWaitFlagVA) {
            checkedVarVA = lockRisk.spinWaitFlagVA;
            trace.blockingPrimitives = lockRisk.blockingPrimitives;
            trace.lockImpactSummary = lockRisk.plainRiskReason;
        } else if (!trace.writers.empty() || lockRisk.mayLockProcessIfSkipped) {
            trace.valid = true;
            trace.isFunctionStartTrace = true;
            trace.targetFunctionVA = targetFnVA;
            trace.targetFunctionName = targetFnName;
            trace.errorCheckVA = targetFnVA;
            trace.hasErrorCheckVA = true;
            trace.checkedVarLabel = "start_of_" + targetFnName;
            trace.blockingPrimitives = lockRisk.blockingPrimitives;
            trace.lockImpactSummary = lockRisk.plainRiskReason;
            trace.whyNaivePatchFails =
                "Function " + targetFnName + " (" + hexVa(targetFnVA) + ") may never start if an upstream caller branch skips its call site. " +
                (lockRisk.mayLockProcessIfSkipped
                    ? lockRisk.plainRiskReason
                    : "Bypass the controlling upstream caller gate below so this function executes cleanly instead of skipping callers with Force Return 1.");

            std::stable_sort(trace.writers.begin(), trace.writers.end(),
                             [](const StartupStateWriter& a, const StartupStateWriter& b) {
                                 if (a.hasEnablerGate != b.hasEnablerGate) return a.hasEnablerGate > b.hasEnablerGate;
                                 if (a.hopDepth != b.hopDepth) return a.hopDepth < b.hopDepth;
                                 return a.writeVA < b.writeVA;
                             });

            trace.stepByStepGuide.push_back("1. Target function " + targetFnName + " @ " + hexVa(targetFnVA) +
                                            " has " + std::to_string(trace.writers.size()) + " traced caller site(s) across up to 3 call-graph hops.");
            if (!trace.writers.empty() && trace.writers.front().hasEnablerGate) {
                const auto& g = trace.writers.front();
                trace.stepByStepGuide.push_back("2. Controlling upstream gate `" + g.enablerGateInsn + "` @ " +
                                                hexVa(g.enablerGateVA) + " in " + g.functionName +
                                                " decides whether " + targetFnName + " starts — use Auto-Bypass Gate there.");
            }
            if (!lockRisk.criticalSideEffects.empty()) {
                trace.stepByStepGuide.push_back("3. Side-effect guard: " + lockRisk.criticalSideEffects.front() +
                                                " — do NOT blindly apply `Force Return 1` or the process may lock.");
            }
            return trace;
        }
    }

    if (checkedVarVA == 0) return trace;

    trace.valid = true;
    trace.checkedVarVA = checkedVarVA;
    trace.hasCheckedVarVA = true;
    trace.checkedVarLabel = "g_state_" + hexVa(checkedVarVA).substr(2);
    trace.errorCheckVA = errorCheckVA;
    trace.hasErrorCheckVA = (errorCheckVA != 0);
    trace.errorString = errorStr;

    // Step 2: Scan executable sections for every instruction that WRITES to `checkedVarVA`.
    auto findEnablerGateBefore = [&](uint64_t siteVA, uint64_t funcStartVA, StartupStateWriter& w) {
        const uint64_t scanStart = std::max(funcStartVA, siteVA > 64 ? (siteVA - 64) : funcStartVA);
        if (scanStart >= siteVA) return;
        size_t avail = 0;
        const uint8_t* p = binary.ptrFromVA(scanStart, avail);
        const size_t span = std::min<size_t>(avail, static_cast<size_t>(siteVA - scanStart));
        if (!p || span < 2) return;

        // Pick the closest conditional jump before `siteVA` whose target skips over `siteVA` or enters it.
        uint64_t bestGateVA = 0;
        uint32_t bestGateSize = 0;
        bool bestJumpsToAccept = false;
        std::string bestInsn;

        for (size_t i = 0; i + 2 <= span; ++i) {
            const uint64_t va = scanStart + i;
            if (p[i] >= 0x70u && p[i] <= 0x7Fu) {
                const int8_t rel8 = static_cast<int8_t>(p[i + 1]);
                const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 2) + rel8);
                if (dst > siteVA && dst <= siteVA + 128) {
                    bestGateVA = va;
                    bestGateSize = 2;
                    bestJumpsToAccept = false;
                    bestInsn = std::string(jccNameFromCode(p[i] - 0x70u)) + " " + hexVa(dst);
                } else if (dst > va && dst <= siteVA) {
                    bestGateVA = va;
                    bestGateSize = 2;
                    bestJumpsToAccept = true;
                    bestInsn = std::string(jccNameFromCode(p[i] - 0x70u)) + " " + hexVa(dst);
                }
            } else if (i + 6 <= span && p[i] == 0x0Fu && p[i + 1] >= 0x80u && p[i + 1] <= 0x8Fu) {
                const int32_t rel32 = readI32(p + i + 2);
                const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + rel32);
                if (dst > siteVA && dst <= siteVA + 512) {
                    bestGateVA = va;
                    bestGateSize = 6;
                    bestJumpsToAccept = false;
                    bestInsn = std::string(jccNameFromCode(p[i + 1] - 0x80u)) + " " + hexVa(dst);
                } else if (dst > va && dst <= siteVA) {
                    bestGateVA = va;
                    bestGateSize = 6;
                    bestJumpsToAccept = true;
                    bestInsn = std::string(jccNameFromCode(p[i + 1] - 0x80u)) + " " + hexVa(dst);
                }
            }
        }
        if (bestGateVA) {
            w.hasEnablerGate = true;
            w.enablerGateVA = bestGateVA;
            w.enablerGateSize = bestGateSize;
            w.enablerGateJumpsToAccept = bestJumpsToAccept;
            w.enablerGateInsn = bestInsn;
            w.enablerSummary = bestJumpsToAccept
                ? ("Upstream branch " + bestInsn + " @ " + hexVa(bestGateVA) + " jumps into the initializer block — convert to unconditional JMP to always start this stage.")
                : ("Upstream branch " + bestInsn + " @ " + hexVa(bestGateVA) + " skips past the state writer — NOP it so this stage initializes unconditionally.");
        }
    };

    std::unordered_set<uint64_t> seenWriteVas;
    auto recordWriter = [&](uint64_t writeVA, std::string insnText, std::string valText, bool enabling) {
        if (trace.writers.size() >= 16u || !seenWriteVas.insert(writeVA).second) return;
        StartupStateWriter w;
        w.writeVA = writeVA;
        w.functionName = findFuncName(writeVA, w.functionVA);
        w.instructionText = std::move(insnText);
        w.valueWritten = std::move(valText);
        w.isEnablingWrite = enabling;
        findEnablerGateBefore(writeVA, w.functionVA, w);

        // If no conditional gate inside the writer's own function, walk up to 2 caller hops
        // via O(log N) indexed E8 call lookup instead of rescanning the full binary.
        if (!w.hasEnablerGate && w.functionVA && w.functionVA != writeVA && scanIdx) {
            struct CallerHop { uint64_t calleeVA; int hop; std::vector<std::string> chain; };
            std::vector<CallerHop> frontier = { { w.functionVA, 0, { w.functionName } } };
            std::unordered_set<uint64_t> visited = { w.functionVA };
            for (int hop = 1; hop <= 2 && !frontier.empty() && !w.hasEnablerGate; ++hop) {
                std::vector<CallerHop> nextFrontier;
                for (const auto& node : frontier) {
                    for (uint64_t callVa : scanIdx->findE8Callers(node.calleeVA, 24)) {
                        uint64_t callerFn = callVa;
                        const std::string callerName = findFuncName(callVa, callerFn);
                        std::vector<std::string> chain = { callerName };
                        chain.insert(chain.end(), node.chain.begin(), node.chain.end());
                        findEnablerGateBefore(callVa, callerFn, w);
                        if (w.hasEnablerGate) {
                            w.hopDepth = hop;
                            w.callerChain = std::move(chain);
                            w.enablerSummary = "Caller " + callerName + " (hop " + std::to_string(hop) +
                                               ") guards call to " + w.functionName +
                                               " via " + w.enablerGateInsn + " @ " + hexVa(w.enablerGateVA) + ".";
                            break;
                        }
                        if (callerFn != callVa && visited.insert(callerFn).second) {
                            nextFrontier.push_back({ callerFn, hop, std::move(chain) });
                        }
                    }
                    if (w.hasEnablerGate) break;
                }
                frontier = std::move(nextFrontier);
            }
        }
        trace.writers.push_back(std::move(w));
    };

    if (scanIdx && !scanIdx->stateWrites.empty()) {
        auto it = std::lower_bound(scanIdx->stateWrites.begin(), scanIdx->stateWrites.end(), checkedVarVA,
                                   [](const StartupBinaryScanIndex::StateWriteSite& e, uint64_t k) {
                                       return e.targetVA < k;
                                   });
        while (it != scanIdx->stateWrites.end() && it->targetVA == checkedVarVA && trace.writers.size() < 16u) {
            const auto& sw = *it++;
            switch (sw.kind) {
            case 1u:
                recordWriter(sw.writeVA, "mov byte ptr [" + hexVa(checkedVarVA) + "], " + std::to_string(sw.imm),
                             std::to_string(sw.imm), sw.imm != 0);
                break;
            case 2u:
                recordWriter(sw.writeVA, "mov dword ptr [" + hexVa(checkedVarVA) + "], " + hexVa(sw.imm),
                             hexVa(sw.imm), sw.imm != 0);
                break;
            case 3u:
                recordWriter(sw.writeVA, "mov qword ptr [" + hexVa(checkedVarVA) + "], " + hexVa(sw.imm),
                             hexVa(sw.imm), sw.imm != 0);
                break;
            case 4u:
                recordWriter(sw.writeVA, "mov byte ptr [" + hexVa(checkedVarVA) + "], reg", "register", true);
                break;
            case 5u:
                recordWriter(sw.writeVA, "mov dword ptr [" + hexVa(checkedVarVA) + "], reg", "register", true);
                break;
            case 6u:
                recordWriter(sw.writeVA, "mov qword ptr [" + hexVa(checkedVarVA) + "], reg64", "register", true);
                break;
            case 7u:
                recordWriter(sw.writeVA, "inc [" + hexVa(checkedVarVA) + "]", "+1", true);
                break;
            case 8u:
                recordWriter(sw.writeVA, "or byte ptr [" + hexVa(checkedVarVA) + "], " + hexVa(sw.imm),
                             hexVa(sw.imm), sw.imm != 0);
                break;
            case 9u:
                recordWriter(sw.writeVA, "setne byte ptr [" + hexVa(checkedVarVA) + "]", "bool", true);
                break;
            case 10u:
                recordWriter(sw.writeVA, "sete byte ptr [" + hexVa(checkedVarVA) + "]", "bool", true);
                break;
            case 11u:
                recordWriter(sw.writeVA, "mov [" + hexVa(checkedVarVA) + "], eax/al", "eax/al", true);
                break;
            case 12u:
                recordWriter(sw.writeVA, "xchg qword ptr [" + hexVa(checkedVarVA) + "], reg64", "atomic ptr", true);
                break;
            case 13u:
                recordWriter(sw.writeVA, "cmpxchg qword ptr [" + hexVa(checkedVarVA) + "], reg64", "atomic singleton", true);
                break;
            case 14u:
                recordWriter(sw.writeVA, "lea this, [" + hexVa(checkedVarVA) + "]; call init", "ctor/init", true);
                break;
            default:
                break;
            }
        }
    }

    // Sort enabling writes before resetting (`= 0`) writes so the producer that starts the stage comes first.
    std::stable_sort(trace.writers.begin(), trace.writers.end(),
                     [](const StartupStateWriter& a, const StartupStateWriter& b) {
                         if (a.isEnablingWrite != b.isEnablingWrite) return a.isEnablingWrite > b.isEnablingWrite;
                         if (a.hasEnablerGate != b.hasEnablerGate) return a.hasEnablerGate > b.hasEnablerGate;
                         return a.writeVA < b.writeVA;
                     });

    // Build clear plain-English explanation & step-by-step guide.
    trace.whyNaivePatchFails =
        "Flipping the downstream check at " + (trace.hasErrorCheckVA ? hexVa(trace.errorCheckVA) : std::string("the error branch")) +
        (trace.errorString.empty() ? "" : (" (\"" + trace.errorString + "\")")) +
        " only hides the error message without initializing state variable " + hexVa(checkedVarVA) +
        ". To make the algorithm actually start, execution must reach an upstream enabling write to " + hexVa(checkedVarVA) + ".";

    trace.stepByStepGuide.push_back("1. Downstream check inspects state flag " + hexVa(checkedVarVA) +
                                    (trace.hasErrorCheckVA ? (" around " + hexVa(trace.errorCheckVA)) : "") + ".");
    if (!trace.writers.empty()) {
        const auto& primary = trace.writers.front();
        trace.stepByStepGuide.push_back("2. Upstream initializer in " + primary.functionName + " writes `" +
                                        primary.instructionText + "` at " + hexVa(primary.writeVA) + ".");
        if (primary.hasEnablerGate) {
            trace.stepByStepGuide.push_back("3. Execution reaches that initializer only if upstream branch `" +
                                            primary.enablerGateInsn + "` at " + hexVa(primary.enablerGateVA) +
                                            " passes — jump there or use Auto-Bypass Enabler Gate.");
        } else {
            trace.stepByStepGuide.push_back("3. Jump to " + hexVa(primary.writeVA) +
                                            " and inspect callers of " + primary.functionName + " to see why it was not called.");
        }
    } else {
        trace.stepByStepGuide.push_back("2. No direct static write to " + hexVa(checkedVarVA) +
                                        " found in executable sections (it may be written via pointer/struct or unpacked dynamically).");
    }

    return trace;
}

StartupFunctionLockRisk AnalyzeFunctionStartLockRisk(
    const BinaryFile& binary,
    uint64_t functionVA,
    uint32_t functionSize) {
    StartupFunctionLockRisk risk;
    if (!binary.loaded() || functionVA == 0) return risk;

    size_t avail = 0;
    const uint8_t* p = binary.ptrFromVA(functionVA, avail);
    if (!p || avail < 4) return risk;

    const size_t scanLen = std::min<size_t>(avail, functionSize ? std::min<uint32_t>(functionSize, 2048u) : 512u);
    const bool is64 = binary.is64Bit();
    const uint64_t imgBase = binary.imageBase();

    auto isVaInData = [&](uint64_t va) -> bool {
        for (const auto& s : binary.sections()) {
            const uint64_t lo = imgBase + s.virtualAddress;
            const uint64_t sz = std::max(s.virtualSize, s.rawSize);
            if (va >= lo && va < lo + sz) return !s.executable;
        }
        return false;
    };
    auto readI32 = [](const uint8_t* q) -> int32_t {
        int32_t v = 0; std::memcpy(&v, q, 4); return v;
    };
    auto readU32 = [](const uint8_t* q) -> uint32_t {
        uint32_t v = 0; std::memcpy(&v, q, 4); return v;
    };

    // Map known IAT addresses to blocking/sync/thread API names.
    std::unordered_map<uint64_t, std::string> syncIatMap;
    for (const auto& im : binary.imports()) {
        if (!im.addressKnown || im.iatVA == 0) continue;
        const std::string ln = toLower(im.name);
        if (containsAny(ln, {
                "waitforsingleobject", "waitformultipleobjects", "entercriticalsection",
                "leavecriticalsection", "acquiresrwlock", "releasesrwlock",
                "sleepconditionvariable", "wakeconditionvariable", "wakeallconditionvariable",
                "waitonaddress", "msgwaitformultipleobjects", "suspendthread", "resumethread",
                "createthread", "_beginthread", "setevent", "resetevent", "releasemutex",
                "releasesemaphore", "enablewindow" })) {
            syncIatMap[im.iatVA] = im.name;
        }
    }

    size_t globalWriteCount = 0;
    uint64_t lastReadDataVA = 0;
    for (size_t i = 0; i < scanLen; ++i) {
        const uint64_t va = functionVA + i;
        // Detect global state writes (x64 RIP-relative)
        if (is64) {
            if (i + 7 <= scanLen && p[i] == 0xC6u && p[i + 1] == 0x05u) {
                const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 2));
                if (isVaInData(dst)) {
                    ++globalWriteCount;
                    if (risk.criticalSideEffects.size() < 4u)
                        risk.criticalSideEffects.push_back("Initializes global state byte @ " + hexVa(dst));
                }
            } else if (i + 10 <= scanLen && p[i] == 0xC7u && p[i + 1] == 0x05u) {
                const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 10) + readI32(p + i + 2));
                if (isVaInData(dst)) {
                    ++globalWriteCount;
                    if (risk.criticalSideEffects.size() < 4u)
                        risk.criticalSideEffects.push_back("Initializes global state dword @ " + hexVa(dst));
                }
            } else if (i + 6 <= scanLen && (p[i] == 0x88u || p[i] == 0x89u) && (p[i + 1] & 0xC7u) == 0x05u) {
                const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + readI32(p + i + 2));
                if (isVaInData(dst)) {
                    ++globalWriteCount;
                    if (risk.criticalSideEffects.size() < 4u)
                        risk.criticalSideEffects.push_back("Writes global state @ " + hexVa(dst));
                }
            }
            // Track RIP-relative reads to detect spin-wait loops (`cmp [rip+flag], 0; je <back>`)
            if (i + 7 <= scanLen &&
                ((p[i] == 0x80u && p[i + 1] == 0x3Du) ||
                 (p[i] == 0x83u && p[i + 1] == 0x3Du) ||
                 (p[i] == 0xF6u && p[i + 1] == 0x05u))) {
                const uint64_t memVa = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 2));
                if (isVaInData(memVa)) lastReadDataVA = memVa;
            }
            // Indirect IAT call `FF 15 disp32`
            if (i + 6 <= scanLen && p[i] == 0xFFu && p[i + 1] == 0x15u) {
                const uint64_t iatVa = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + readI32(p + i + 2));
                auto it = syncIatMap.find(iatVa);
                if (it != syncIatMap.end()) {
                    risk.blockingPrimitives.push_back(it->second);
                    risk.criticalSideEffects.push_back("Calls sync/thread API " + it->second + " @ " + hexVa(va));
                    const std::string ln = toLower(it->second);
                    if (containsAny(ln, { "wait", "entercritical", "acquiresrw", "sleepcondition", "suspend" }))
                        risk.hasBlockingWaitOrSpinLoop = true;
                }
            }
        } else {
            if (i + 7 <= scanLen && p[i] == 0xC6u && p[i + 1] == 0x05u) {
                const uint64_t dst = readU32(p + i + 2);
                if (isVaInData(dst)) {
                    ++globalWriteCount;
                    if (risk.criticalSideEffects.size() < 4u)
                        risk.criticalSideEffects.push_back("Initializes global state byte @ " + hexVa(dst));
                }
            }
            if (i + 6 <= scanLen && p[i] == 0xFFu && p[i + 1] == 0x15u) {
                const uint64_t iatVa = readU32(p + i + 2);
                auto it = syncIatMap.find(iatVa);
                if (it != syncIatMap.end()) {
                    risk.blockingPrimitives.push_back(it->second);
                    risk.criticalSideEffects.push_back("Calls sync/thread API " + it->second + " @ " + hexVa(va));
                    const std::string ln = toLower(it->second);
                    if (containsAny(ln, { "wait", "entercritical", "acquiresrw", "sleepcondition", "suspend" }))
                        risk.hasBlockingWaitOrSpinLoop = true;
                }
            }
        }

        // Spin-wait loop detector: short backward Jcc (`74..75` with negative rel8) right after reading a global flag
        if (lastReadDataVA != 0 && i + 2 <= scanLen && (p[i] == 0x74u || p[i] == 0x75u)) {
            const int8_t rel8 = static_cast<int8_t>(p[i + 1]);
            if (rel8 < 0 && rel8 >= -24) {
                risk.hasBlockingWaitOrSpinLoop = true;
                risk.hasSpinWaitFlagVA = true;
                risk.spinWaitFlagVA = lastReadDataVA;
                risk.blockingPrimitives.push_back("Spin-wait loop on " + hexVa(lastReadDataVA) + " @ " + hexVa(va));
                risk.criticalSideEffects.push_back("Spins waiting for global flag " + hexVa(lastReadDataVA) + " to become ready");
            }
        }
    }

    if (globalWriteCount > 0 || !risk.blockingPrimitives.empty() || risk.hasBlockingWaitOrSpinLoop) {
        risk.mayLockProcessIfSkipped = true;
        if (risk.hasBlockingWaitOrSpinLoop && risk.hasSpinWaitFlagVA) {
            risk.plainRiskReason =
                "Function waits in a spin-loop on global state " + hexVa(risk.spinWaitFlagVA) +
                " — if the upstream initializer fails to start or is skipped, the process locks/hangs.";
        } else if (!risk.blockingPrimitives.empty()) {
            risk.plainRiskReason =
                "Function touches synchronization/thread primitive `" + risk.blockingPrimitives.front() +
                "`. Forcing early `return 1` skips setup/unlocking and can deadlock or lock the process.";
        } else {
            risk.plainRiskReason =
                "Function initializes " + std::to_string(globalWriteCount) +
                " global state variable(s). Forcing early `return 1` prevents initialization from running and can prevent downstream functions from starting or lock the process.";
        }
    }
    return risk;
}

namespace {

std::string readShortPrintableStringAtVA(const BinaryFile& binary, uint64_t va) {
    size_t avail = 0;
    const uint8_t* p = binary.ptrFromVA(va, avail);
    if (!p || avail < 2) return {};
    const size_t lim = std::min<size_t>(avail, 160);
    // Try ASCII first
    std::string asc;
    for (size_t i = 0; i < lim && p[i] != 0; ++i) {
        if (p[i] >= 0x20 && p[i] < 0x7F) {
            asc.push_back(static_cast<char>(p[i]));
        } else {
            break;
        }
    }
    if (asc.size() >= 3) return asc;
    // Try UTF-16LE
    std::string wide;
    for (size_t i = 0; i + 1 < lim; i += 2) {
        if (p[i] == 0 && p[i + 1] == 0) break;
        if (p[i] >= 0x20 && p[i] < 0x7F && p[i + 1] == 0) {
            wide.push_back(static_cast<char>(p[i]));
        } else {
            break;
        }
    }
    if (wide.size() >= 3) return wide;
    return {};
}

const char* jccMnemonicFromOpcode(uint8_t cc) {
    static const char* const kCc[16] = {
        "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
        "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg"
    };
    return kCc[cc & 0x0Fu];
}

struct GateCandidateInfo {
    bool found = false;
    uint64_t gateVA = 0;
    uint32_t gateSize = 0;
    uint64_t branchTarget = 0;
    bool jumpsToTarget = false;
    bool cfgVerified = false;
    std::string gateInsn;
    std::string compareInsn;
};

bool looksLikeCrtOrBoilerplateFnName(std::string_view name) {
    if (name.empty()) return false;
    const std::string ln = toLower(name);
    if (ln.rfind("__scrt_", 0) == 0 || ln.rfind("_crt_", 0) == 0 ||
        ln.rfind("__acrt_", 0) == 0 || ln.rfind("_vcrt_", 0) == 0 ||
        ln.rfind("__security_", 0) == 0 || ln.rfind("__gshandler", 0) == 0 ||
        ln.rfind("__c_specific_handler", 0) == 0 || ln.rfind("_rtc_", 0) == 0 ||
        ln.rfind("__chkstk", 0) == 0 || ln.rfind("_chkstk", 0) == 0 ||
        ln.rfind("__report_gsfailure", 0) == 0 || ln.rfind("__fastfail", 0) == 0 ||
        ln.rfind("_guard_", 0) == 0 || ln.rfind("__isa_available", 0) == 0 ||
        ln.rfind("??0", 0) == 0 || ln.rfind("??1", 0) == 0 ||
        ln.rfind("std::", 0) == 0 || ln.rfind("operator new", 0) == 0 ||
        ln.rfind("operator delete", 0) == 0 || ln.rfind("_initterm", 0) == 0 ||
        ln == "atexit" || ln == "_onexit") {
        return true;
    }
    return false;
}

struct CfgInsn {
    uint64_t address = 0;
    uint32_t length = 0;
    uint64_t nextVA = 0;
    uint64_t branchTarget = 0;
    bool isJcc = false;
    bool isJmp = false;
    bool isCall = false;
    bool isTerminator = false; // ret, int3, ud2, hlt, indirect jmp
    bool isCompareOrTest = false;
    std::string mnemonic;
    std::string operands;
};

size_t decodeModRmTailLen(const uint8_t* p, size_t pos, size_t maxLen) noexcept {
    if (pos >= maxLen) return 0;
    const uint8_t modrm = p[pos];
    const uint8_t mod = (modrm >> 6) & 3u;
    const uint8_t rm  = modrm & 7u;
    size_t len = 1;
    if (mod == 3u) return len;
    if (rm == 4u) {
        if (pos + len >= maxLen) return len;
        const uint8_t sib = p[pos + len];
        ++len;
        if (mod == 0u && (sib & 7u) == 5u) len += 4;
    } else if (mod == 0u && rm == 5u) {
        len += 4;
    }
    if (mod == 1u) len += 1;
    else if (mod == 2u) len += 4;
    return len;
}

// Aligned x86/x64 length-and-control-flow decoder fallback used only when IDisassembler*
// is null (headless/unit tests). Never matches mid-instruction displacement bytes.
bool decodeMinimalX86Insn(const uint8_t* p, size_t maxLen, uint64_t va, bool is64, CfgInsn& out) {
    out = {};
    if (!p || maxLen == 0) return false;

    auto readI32 = [](const uint8_t* q) -> int32_t { int32_t v = 0; std::memcpy(&v, q, 4); return v; };

    size_t pos = 0;
    bool has66 = false;
    bool rexW = false;
    while (pos < maxLen && pos < 4) {
        const uint8_t b = p[pos];
        if (b == 0x66u) { has66 = true; ++pos; continue; }
        if (b == 0x67u || b == 0xF0u || b == 0xF2u || b == 0xF3u ||
            b == 0x2Eu || b == 0x3Eu || b == 0x26u || b == 0x36u ||
            b == 0x64u || b == 0x65u) {
            ++pos;
            continue;
        }
        break;
    }
    if (is64 && pos < maxLen && p[pos] >= 0x40u && p[pos] <= 0x4Fu) {
        rexW = (p[pos] & 0x08u) != 0;
        ++pos;
    }
    if (pos >= maxLen) return false;

    const uint8_t op = p[pos++];
    const size_t immOpSize = has66 ? 2u : 4u;
    size_t totalLen = pos;

    if (op == 0x0Fu) {
        if (pos >= maxLen) return false;
        const uint8_t op2 = p[pos++];
        totalLen = pos;
        if (op2 >= 0x80u && op2 <= 0x8Fu) {
            if (pos + 4 > maxLen) return false;
            const int32_t rel = readI32(p + pos);
            totalLen = pos + 4;
            out.isJcc = true;
            out.branchTarget = static_cast<uint64_t>(static_cast<int64_t>(va + totalLen) + rel);
            out.mnemonic = jccMnemonicFromOpcode(op2 - 0x80u);
            out.operands = hexVa(out.branchTarget);
        } else if (op2 == 0x0Bu) {
            out.isTerminator = true;
            out.mnemonic = "ud2";
        } else if (op2 == 0x05u || op2 == 0x31u || op2 == 0xA2u || op2 == 0x77u) {
            out.mnemonic = "op0f";
        } else if (op2 == 0xBAu || op2 == 0xA4u || op2 == 0xACu || op2 == 0xC2u || op2 == 0x70u ||
                   op2 == 0x71u || op2 == 0x72u || op2 == 0x73u) {
            totalLen = pos + decodeModRmTailLen(p, pos, maxLen) + 1;
            out.mnemonic = "op0f";
        } else {
            totalLen = pos + decodeModRmTailLen(p, pos, maxLen);
            out.mnemonic = (op2 >= 0x40u && op2 <= 0x4Fu) ? "cmovcc"
                         : (op2 >= 0x90u && op2 <= 0x9Fu) ? "setcc" : "op0f";
        }
    } else if (op >= 0x70u && op <= 0x7Fu) {
        if (pos + 1 > maxLen) return false;
        const int8_t rel = static_cast<int8_t>(p[pos]);
        totalLen = pos + 1;
        out.isJcc = true;
        out.branchTarget = static_cast<uint64_t>(static_cast<int64_t>(va + totalLen) + rel);
        out.mnemonic = jccMnemonicFromOpcode(op - 0x70u);
        out.operands = hexVa(out.branchTarget);
    } else if (op == 0xE3u) {
        if (pos + 1 > maxLen) return false;
        const int8_t rel = static_cast<int8_t>(p[pos]);
        totalLen = pos + 1;
        out.isJcc = true;
        out.branchTarget = static_cast<uint64_t>(static_cast<int64_t>(va + totalLen) + rel);
        out.mnemonic = is64 ? "jrcxz" : "jecxz";
        out.operands = hexVa(out.branchTarget);
    } else if (op == 0xEBu) {
        if (pos + 1 > maxLen) return false;
        const int8_t rel = static_cast<int8_t>(p[pos]);
        totalLen = pos + 1;
        out.isJmp = true;
        out.branchTarget = static_cast<uint64_t>(static_cast<int64_t>(va + totalLen) + rel);
        out.mnemonic = "jmp";
        out.operands = hexVa(out.branchTarget);
    } else if (op == 0xE9u) {
        if (pos + 4 > maxLen) return false;
        const int32_t rel = readI32(p + pos);
        totalLen = pos + 4;
        out.isJmp = true;
        out.branchTarget = static_cast<uint64_t>(static_cast<int64_t>(va + totalLen) + rel);
        out.mnemonic = "jmp";
        out.operands = hexVa(out.branchTarget);
    } else if (op == 0xE8u) {
        if (pos + 4 > maxLen) return false;
        const int32_t rel = readI32(p + pos);
        totalLen = pos + 4;
        out.isCall = true;
        out.branchTarget = static_cast<uint64_t>(static_cast<int64_t>(va + totalLen) + rel);
        out.mnemonic = "call";
        out.operands = hexVa(out.branchTarget);
    } else if (op == 0xC3u || op == 0xCBu || op == 0xCCu || op == 0xF4u) {
        out.isTerminator = true;
        out.mnemonic = (op == 0xCCu) ? "int3" : (op == 0xF4u ? "hlt" : "ret");
    } else if (op == 0xC2u || op == 0xCAu) {
        totalLen = pos + 2;
        out.isTerminator = true;
        out.mnemonic = "ret";
    } else if (op == 0x90u || (op >= 0x50u && op <= 0x5Fu) || op == 0xC9u || op == 0x98u || op == 0x99u ||
               (op >= 0xA4u && op <= 0xA7u) || (op >= 0xAAu && op <= 0xAFu) ||
               (!is64 && op >= 0x40u && op <= 0x4Fu)) {
        out.mnemonic = (op == 0x90u) ? "nop" : "op1";
    } else if ((op >= 0xB0u && op <= 0xB7u) || op == 0x6Au || op == 0xCDu ||
               op == 0x04u || op == 0x0Cu || op == 0x14u || op == 0x1Cu ||
               op == 0x24u || op == 0x2Cu || op == 0x34u || op == 0x3Cu || op == 0xA8u) {
        totalLen = pos + 1;
        out.isCompareOrTest = (op == 0x3Cu || op == 0xA8u);
        out.mnemonic = (op == 0x3Cu) ? "cmp" : (op == 0xA8u ? "test" : "op_imm8");
    } else if (op >= 0xB8u && op <= 0xBFu) {
        totalLen = pos + (rexW ? 8u : immOpSize);
        out.mnemonic = "mov";
    } else if (op == 0x68u || op == 0x05u || op == 0x0Du || op == 0x15u || op == 0x1Du ||
               op == 0x25u || op == 0x2Du || op == 0x35u || op == 0x3Du || op == 0xA9u) {
        totalLen = pos + immOpSize;
        out.isCompareOrTest = (op == 0x3Du || op == 0xA9u);
        out.mnemonic = (op == 0x3Du) ? "cmp" : (op == 0xA9u ? "test" : "op_imm");
    } else if (op >= 0xA0u && op <= 0xA3u) {
        totalLen = pos + (is64 ? 8u : 4u);
        out.mnemonic = "mov";
    } else if (op == 0xC8u) {
        totalLen = pos + 3;
        out.mnemonic = "enter";
    } else if (op == 0x80u || op == 0x82u || op == 0x83u || op == 0xC0u || op == 0xC1u || op == 0xC6u || op == 0x6Bu) {
        const uint8_t reg = (pos < maxLen) ? ((p[pos] >> 3) & 7u) : 0u;
        totalLen = pos + decodeModRmTailLen(p, pos, maxLen) + 1;
        out.isCompareOrTest = ((op == 0x80u || op == 0x83u) && reg == 7u);
        out.mnemonic = out.isCompareOrTest ? "cmp" : "op_rm_i8";
    } else if (op == 0x81u || op == 0xC7u || op == 0x69u) {
        const uint8_t reg = (pos < maxLen) ? ((p[pos] >> 3) & 7u) : 0u;
        totalLen = pos + decodeModRmTailLen(p, pos, maxLen) + immOpSize;
        out.isCompareOrTest = (op == 0x81u && reg == 7u);
        out.mnemonic = out.isCompareOrTest ? "cmp" : "op_rm_i32";
    } else if (op == 0xF6u || op == 0xF7u) {
        const uint8_t reg = (pos < maxLen) ? ((p[pos] >> 3) & 7u) : 0u;
        const size_t extra = (reg == 0u || reg == 1u) ? (op == 0xF6u ? 1u : immOpSize) : 0u;
        totalLen = pos + decodeModRmTailLen(p, pos, maxLen) + extra;
        out.isCompareOrTest = (reg == 0u || reg == 1u);
        out.mnemonic = out.isCompareOrTest ? "test" : "grp3";
    } else if (op == 0xFFu) {
        const uint8_t reg = (pos < maxLen) ? ((p[pos] >> 3) & 7u) : 0u;
        totalLen = pos + decodeModRmTailLen(p, pos, maxLen);
        if (reg == 2u || reg == 3u) {
            out.isCall = true;
            out.mnemonic = "call";
        } else if (reg == 4u || reg == 5u) {
            out.isTerminator = true; // indirect jump does not fall through
            out.mnemonic = "jmp";
        } else {
            out.mnemonic = "grp5";
        }
    } else if (op <= 0x03u || (op >= 0x08u && op <= 0x0Bu) || (op >= 0x10u && op <= 0x13u) ||
               (op >= 0x18u && op <= 0x1Bu) || (op >= 0x20u && op <= 0x23u) ||
               (op >= 0x28u && op <= 0x2Bu) || (op >= 0x30u && op <= 0x33u) ||
               (op >= 0x38u && op <= 0x3Bu) || (op >= 0x84u && op <= 0x8Eu) ||
               op == 0x63u || (op >= 0xD0u && op <= 0xD3u) || op == 0x8Fu || op == 0xFEu) {
        totalLen = pos + decodeModRmTailLen(p, pos, maxLen);
        out.isCompareOrTest = (op >= 0x38u && op <= 0x3Bu) || op == 0x84u || op == 0x85u;
        out.mnemonic = (op >= 0x38u && op <= 0x3Bu) ? "cmp"
                     : (op == 0x84u || op == 0x85u) ? "test" : "op_rm";
    } else {
        totalLen = pos;
        out.mnemonic = "unk";
    }

    if (totalLen == 0 || totalLen > maxLen) return false;
    out.address = va;
    out.length = static_cast<uint32_t>(totalLen);
    out.nextVA = va + totalLen;
    return true;
}

struct FunctionCfgSnapshot {
    uint64_t winStart = 0;
    uint64_t winEnd = 0;
    std::vector<CfgInsn> insns;
    std::unordered_map<uint64_t, size_t> addrToIdx;

    static FunctionCfgSnapshot build(
        const BinaryFile& binary,
        IDisassembler* decoder,
        std::span<const uint8_t> overrideBytes,
        uint64_t startVA,
        uint64_t endVA) {
        FunctionCfgSnapshot cfg;
        if (!binary.loaded() || endVA <= startVA) return cfg;
        constexpr uint64_t kMaxCfgBytes = 16384u;
        constexpr size_t   kMaxCfgInsns = 4096u;
        if (endVA - startVA > kMaxCfgBytes) endVA = startVA + kMaxCfgBytes;

        size_t avail = 0;
        const uint8_t* ptr = ptrAtVa(binary, overrideBytes, startVA, avail);
        if (!ptr || avail < 2) return cfg;
        const size_t scanLen = std::min<size_t>(avail, static_cast<size_t>(endVA - startVA));
        cfg.winStart = startVA;
        cfg.winEnd = startVA + scanLen;
        cfg.insns.reserve(std::min<size_t>(scanLen / 3 + 16, kMaxCfgInsns));

        const bool is64 = binary.is64Bit();
        size_t off = 0;
        while (off < scanLen && cfg.insns.size() < kMaxCfgInsns) {
            const uint64_t va = startVA + off;
            CfgInsn ci;
            bool ok = false;
            if (decoder) {
                Instruction one;
                if (decoder->decodeOne(ptr + off, scanLen - off, va, one) && one.length > 0) {
                    ci.address = one.address;
                    ci.length = one.length;
                    ci.nextVA = one.address + one.length;
                    ci.branchTarget = one.branchTarget;
                    ci.mnemonic = one.mnemonic;
                    ci.operands = one.operands;
                    const std::string mn = toLower(one.mnemonic);
                    ci.isCall = one.isCall;
                    ci.isTerminator = one.isRet || mn == "int3" || mn == "ud2" || mn == "hlt";
                    if (mn == "jmp") {
                        if (one.branchTarget != 0) ci.isJmp = true;
                        else ci.isTerminator = true; // indirect jump
                    } else if (one.isBranch && !one.isCall && !one.isRet && one.branchTarget != 0) {
                        ci.isJcc = true;
                    }
                    ci.isCompareOrTest = (mn == "cmp" || mn == "test" || mn == "sub" || mn == "and" || mn == "or");
                    ok = true;
                }
            }
            if (!ok) {
                ok = decodeMinimalX86Insn(ptr + off, scanLen - off, va, is64, ci);
            }
            if (!ok || ci.length == 0) {
                ++off;
                continue;
            }
            cfg.addrToIdx[ci.address] = cfg.insns.size();
            off += ci.length;
            cfg.insns.push_back(std::move(ci));
        }
        return cfg;
    }

    size_t findInsnIdx(uint64_t va) const {
        if (auto it = addrToIdx.find(va); it != addrToIdx.end()) return it->second;
        // Binary search for enclosing instruction when va points inside an instruction
        auto it = std::upper_bound(insns.begin(), insns.end(), va,
                                   [](uint64_t v, const CfgInsn& ins) { return v < ins.address; });
        if (it != insns.begin()) {
            --it;
            if (va >= it->address && va < it->nextVA) {
                return static_cast<size_t>(it - insns.begin());
            }
        }
        return static_cast<size_t>(-1);
    }

    // Bounded forward reachability from startVA to targetIdx.
    // avoidGateVA: do not expand through this instruction (breaks loop back-edges).
    // overrideGateVA / overrideDir: +1 = force taken, -1 = force fallthrough.
    bool canReachTarget(uint64_t startVA,
                        size_t targetIdx,
                        uint64_t avoidGateVA = 0,
                        uint64_t overrideGateVA = 0,
                        int overrideDir = 0) const {
        if (targetIdx >= insns.size()) return false;
        const size_t startIdx = findInsnIdx(startVA);
        if (startIdx == static_cast<size_t>(-1)) return false;

        std::vector<uint8_t> visited(insns.size(), 0);
        std::queue<size_t> q;
        visited[startIdx] = 1;
        q.push(startIdx);

        size_t steps = 0;
        while (!q.empty() && steps < 4096u) {
            const size_t idx = q.front();
            q.pop();
            ++steps;
            if (idx == targetIdx) return true;
            const auto& cur = insns[idx];
            if (avoidGateVA != 0 && cur.address == avoidGateVA) continue;
            if (cur.isTerminator) continue;

            auto pushVA = [&](uint64_t next) {
                const size_t ni = findInsnIdx(next);
                if (ni != static_cast<size_t>(-1) && !visited[ni]) {
                    visited[ni] = 1;
                    q.push(ni);
                }
            };

            if (cur.isJmp) {
                if (cur.branchTarget != 0) pushVA(cur.branchTarget);
            } else if (cur.isJcc) {
                const bool takeTaken = (overrideGateVA == cur.address) ? (overrideDir > 0) : true;
                const bool takeFall  = (overrideGateVA == cur.address) ? (overrideDir < 0) : true;
                if (takeTaken && cur.branchTarget != 0) pushVA(cur.branchTarget);
                if (takeFall) pushVA(cur.nextVA);
            } else {
                pushVA(cur.nextVA);
            }
        }
        return false;
    }

    // Bounded check: does there exist a path from startVA that exits the function/window
    // WITHOUT ever visiting targetIdx (and without looping back through avoidGateVA)?
    bool canAvoidTarget(uint64_t startVA,
                        size_t targetIdx,
                        uint64_t avoidGateVA = 0,
                        uint64_t overrideGateVA = 0,
                        int overrideDir = 0) const {
        if (startVA < winStart || startVA >= winEnd) return true; // already outside window without hitting target
        const size_t startIdx = findInsnIdx(startVA);
        if (startIdx == static_cast<size_t>(-1)) return true;
        if (startIdx == targetIdx) return false;

        std::vector<uint8_t> visited(insns.size(), 0);
        std::queue<size_t> q;
        visited[startIdx] = 1;
        q.push(startIdx);

        size_t steps = 0;
        while (!q.empty() && steps < 4096u) {
            const size_t idx = q.front();
            q.pop();
            ++steps;
            if (idx == targetIdx) continue; // path hit target -> does not avoid
            const auto& cur = insns[idx];
            if (avoidGateVA != 0 && cur.address == avoidGateVA) continue;
            if (cur.isTerminator) return true; // clean exit without hitting target

            auto followOrExit = [&](uint64_t next) -> bool {
                if (next < winStart || next >= winEnd) return true; // escaped window without hitting target
                const size_t ni = findInsnIdx(next);
                if (ni == static_cast<size_t>(-1)) return true;
                if (ni == targetIdx) return false;
                if (!visited[ni]) {
                    visited[ni] = 1;
                    q.push(ni);
                }
                return false;
            };

            if (cur.isJmp) {
                if (cur.branchTarget == 0 || followOrExit(cur.branchTarget)) return true;
            } else if (cur.isJcc) {
                const bool takeTaken = (overrideGateVA == cur.address) ? (overrideDir > 0) : true;
                const bool takeFall  = (overrideGateVA == cur.address) ? (overrideDir < 0) : true;
                if (takeTaken && cur.branchTarget != 0 && followOrExit(cur.branchTarget)) return true;
                if (takeFall && followOrExit(cur.nextVA)) return true;
            } else {
                if (followOrExit(cur.nextVA)) return true;
            }
        }
        return false;
    }

    std::string findPrecedingCompareText(size_t gateIdx) const {
        for (size_t back = 1; back <= 4 && gateIdx >= back; ++back) {
            const auto& prev = insns[gateIdx - back];
            if (prev.isJcc || prev.isJmp || prev.isTerminator) break;
            if (prev.isCompareOrTest) {
                return prev.mnemonic + (prev.operands.empty() ? "" : (" " + prev.operands));
            }
        }
        return {};
    }
};

std::vector<GateCandidateInfo> findAllControllingGatesBeforeSite(
    const BinaryFile& binary,
    IDisassembler* decoder,
    uint64_t fnStart,
    uint64_t fnEnd,
    uint64_t siteVA,
    size_t maxGates = 8,
    std::span<const uint8_t> pristineBytes = {}) {
    std::vector<GateCandidateInfo> results;
    if (!binary.loaded() || siteVA == 0) return results;

    // Build a generous function window (up to 16 KiB) covering BOTH gates far before siteVA
    // (common for MSVC /O2 cold error blocks) AND exit/continuation blocks past siteVA.
    uint64_t winStart = fnStart;
    if (winStart == 0 || winStart > siteVA) {
        winStart = (siteVA > 2048u) ? (siteVA - 2048u) : siteVA;
    } else if (siteVA - winStart > 12288u) {
        winStart = siteVA - 12288u;
    }
    uint64_t winEnd = (fnEnd > siteVA + 128u) ? fnEnd : (siteVA + 512u);
    if (winEnd > winStart + 16384u) winEnd = winStart + 16384u;

    // Discover gates on pristine bytes when supplied so already-patched gates stay visible
    // as ALREADY PATCHED during post-patch verification instead of vanishing!
    const FunctionCfgSnapshot cfg = FunctionCfgSnapshot::build(binary, decoder, pristineBytes, winStart, winEnd);
    const size_t siteIdx = cfg.findInsnIdx(siteVA);

    std::unordered_set<uint64_t> seenGateVAs;
    if (siteIdx != static_cast<size_t>(-1)) {
        for (size_t idx = 0; idx < cfg.insns.size(); ++idx) {
            const auto& ins = cfg.insns[idx];
            if (!ins.isJcc || ins.branchTarget == 0) continue;
            if (ins.address == cfg.insns[siteIdx].address) continue;

            // Reject loop back-edges (taken target <= gateVA and loops back to this gate):
            // patching a loop back-edge either creates an infinite loop or breaks the loop without
            // controlling whether the post-loop target executes.
            if (ins.branchTarget <= ins.address &&
                cfg.canReachTarget(ins.branchTarget, idx, /*avoidGateVA=*/0)) {
                continue;
            }

            // Formal two-property CFG control-dependence test:
            //  - Rejects SSO/allocator diamonds where BOTH edges inevitably reach siteVA.
            //  - Rejects unrelated earlier diamonds where BOTH edges reach and avoid siteVA.
            //  - Accepts OR-chains (multiple gates jumping to the same error block).
            //  - Accepts AND-chains (sequential guards skipping/returning before a success block).
            //  - Handles unconditional JMP trampolines and cold out-of-line blocks.
            const bool takenReach = cfg.canReachTarget(ins.branchTarget, siteIdx, ins.address);
            const bool fallReach  = cfg.canReachTarget(ins.nextVA, siteIdx, ins.address);
            if (!takenReach && !fallReach) continue;

            const bool takenAvoid = cfg.canAvoidTarget(ins.branchTarget, siteIdx, ins.address);
            const bool fallAvoid  = cfg.canAvoidTarget(ins.nextVA, siteIdx, ins.address);

            const bool takenControlsTarget =
                (takenReach && !takenAvoid && fallAvoid) ||
                (takenReach && !fallReach && fallAvoid);
            const bool fallControlsTarget =
                (fallReach && !fallAvoid && takenAvoid) ||
                (fallReach && !takenReach && takenAvoid);

            if (takenControlsTarget == fallControlsTarget) continue; // Ambiguous or non-controlling!

            if (!seenGateVAs.insert(ins.address).second) continue;
            GateCandidateInfo g;
            g.found = true;
            g.gateVA = ins.address;
            g.gateSize = ins.length;
            g.branchTarget = ins.branchTarget;
            g.jumpsToTarget = takenControlsTarget;
            g.cfgVerified = true;
            g.gateInsn = ins.mnemonic + (ins.operands.empty() ? "" : (" " + ins.operands));
            g.compareInsn = cfg.findPrecedingCompareText(idx);
            results.push_back(std::move(g));
        }
    }

    // Order closest controlling gate to siteVA first (highest VA <= siteVA first, then others), capped to maxGates
    std::sort(results.begin(), results.end(),
              [siteVA](const GateCandidateInfo& a, const GateCandidateInfo& b) {
                  const bool aBefore = a.gateVA < siteVA;
                  const bool bBefore = b.gateVA < siteVA;
                  if (aBefore != bBefore) return aBefore;
                  const uint64_t da = a.gateVA <= siteVA ? (siteVA - a.gateVA) : (a.gateVA - siteVA);
                  const uint64_t db = b.gateVA <= siteVA ? (siteVA - b.gateVA) : (b.gateVA - siteVA);
                  if (da != db) return da < db;
                  return a.gateVA < b.gateVA;
              });
    if (results.size() > maxGates) results.resize(maxGates);
    return results;
}

GateCandidateInfo findControllingGateBeforeSite(
    const BinaryFile& binary,
    IDisassembler* decoder,
    uint64_t fnStart,
    uint64_t fnEnd,
    uint64_t siteVA,
    std::span<const uint8_t> pristineBytes = {}) {
    const auto all = findAllControllingGatesBeforeSite(binary, decoder, fnStart, fnEnd, siteVA, 1, pristineBytes);
    return all.empty() ? GateCandidateInfo{} : all.front();
}

// Prioritize non-CRT, string-referencing, entry-reachable, and hinted functions over
// blindly slicing the first 192 low-VA functions (which are typically CRT/STL stubs).
std::vector<StartupFunctionSpan> prioritizeCandidateFunctions(
    const BinaryFile& binary,
    std::span<const StartupFunctionSpan> functions,
    std::span<const StartupStringRef> strings,
    size_t maxCount,
    std::span<const uint64_t> priorityVAs) {
    std::vector<StartupFunctionSpan> out;
    if (functions.empty() || maxCount == 0) return out;
    if (functions.size() <= maxCount) {
        out.assign(functions.begin(), functions.end());
        return out;
    }

    std::vector<StartupFunctionSpan> sorted(functions.begin(), functions.end());
    std::sort(sorted.begin(), sorted.end(),
              [](const StartupFunctionSpan& a, const StartupFunctionSpan& b) { return a.address < b.address; });

    auto findFnIdxForVA = [&](uint64_t va) -> int {
        auto it = std::upper_bound(sorted.begin(), sorted.end(), va,
                                   [](uint64_t v, const StartupFunctionSpan& f) { return v < f.address; });
        if (it == sorted.begin()) return -1;
        --it;
        const uint64_t end = it->address + (it->size ? it->size : 512u);
        return (va >= it->address && va < end) ? static_cast<int>(it - sorted.begin()) : -1;
    };

    std::vector<int> score(sorted.size(), 0);
    for (size_t i = 0; i < sorted.size(); ++i) {
        const auto& fn = sorted[i];
        if (looksLikeCrtOrBoilerplateFnName(fn.name)) {
            score[i] -= 200;
        } else {
            const std::string ln = toLower(fn.name);
            if (containsAny(ln, { "main", "winmain", "login", "auth", "check", "verify", "valid",
                                  "hash", "serial", "key", "licen", "crack", "pass", "stage",
                                  "init", "start", "unlock", "dialog", "button", "submit" })) {
                score[i] += 120;
            }
            if (fn.size >= 24 && fn.size <= 8192) score[i] += 10;
        }
    }

    for (uint64_t pva : priorityVAs) {
        if (pva == 0) continue;
        const int idx = findFnIdxForVA(pva);
        if (idx >= 0) score[static_cast<size_t>(idx)] += 500;
    }

    if (binary.hasEntryPoint()) {
        const int epIdx = findFnIdxForVA(binary.entryPointVA());
        if (epIdx >= 0) score[static_cast<size_t>(epIdx)] += 250;
    }

    if (const auto scanIdx = getStartupBinaryScanIndex(binary)) {
        // Boost functions referencing any extracted strings (especially decision/auth/error strings)
        size_t checkedStrings = 0;
        for (const auto& s : strings) {
            if (checkedStrings >= 512u) break;
            if (s.address == 0 || s.text.size() < 4) continue;
            const std::string lt = toLower(s.text);
            const bool interesting = containsAny(lt, {
                "wrong", "invalid", "fail", "denied", "error", "pass", "granted", "correct",
                "welcome", "login", "password", "user", "hash", "key", "license", "serial",
                "started", "initialized", "ready", "stage", "unlock", "crack", "flag"
            });
            if (!interesting && checkedStrings >= 128u) continue;
            ++checkedStrings;
            const auto refs = scanIdx->findCodeRefs(s.address, 4);
            for (uint64_t rva : refs) {
                const int idx = findFnIdxForVA(rva);
                if (idx >= 0) score[static_cast<size_t>(idx)] += interesting ? 150 : 35;
            }
        }
    }

    std::vector<size_t> order(sorted.size());
    std::iota(order.begin(), order.end(), 0);
    std::stable_sort(order.begin(), order.end(),
                     [&](size_t a, size_t b) {
                         if (score[a] != score[b]) return score[a] > score[b];
                         return sorted[a].address < sorted[b].address;
                     });

    const size_t keep = std::min(maxCount, order.size());
    out.reserve(keep);
    for (size_t i = 0; i < keep; ++i) {
        out.push_back(sorted[order[i]]);
    }
    return out;
}

std::vector<uint64_t> findCodeRefsToDataVA(
    const BinaryFile& binary,
    uint64_t dataVA,
    size_t maxRefs = 24,
    std::string* resolutionNoteOut = nullptr) {
    std::vector<uint64_t> refs;
    if (resolutionNoteOut) resolutionNoteOut->clear();
    if (!binary.loaded() || dataVA == 0 || maxRefs == 0) return refs;

    const auto scanIdx = getStartupBinaryScanIndex(binary);
    if (!scanIdx) return refs;
    const bool is64 = binary.is64Bit();

    // Pass 1: Direct O(log N) executable references to dataVA
    refs = scanIdx->findCodeRefs(dataVA, maxRefs);
    if (!refs.empty()) return refs;

    // Pass 2: Enclosing string-start walkback (handles substring/format-prefix offsets like "[Platform] ...")
    uint64_t strStartVA = dataVA;
    {
        const uint64_t backVA = dataVA > 96 ? (dataVA - 96) : dataVA;
        size_t avail = 0;
        const uint8_t* bp = binary.ptrFromVA(backVA, avail);
        const size_t backLen = static_cast<size_t>(dataVA - backVA);
        if (bp && avail > backLen && backLen > 0) {
            size_t pos = backLen;
            while (pos > 0 && bp[pos - 1] >= 0x20u && bp[pos - 1] <= 0x7Eu) --pos;
            if (pos < backLen && (pos == 0 || bp[pos - 1] == 0u)) {
                strStartVA = backVA + pos;
            } else if (backLen >= 2 && bp[backLen] >= 0x20u && bp[backLen] <= 0x7Eu &&
                       (backLen + 1 < avail && bp[backLen + 1] == 0u)) {
                size_t wpos = backLen;
                while (wpos >= 2 && bp[wpos - 2] >= 0x20u && bp[wpos - 2] <= 0x7Eu && bp[wpos - 1] == 0u) {
                    wpos -= 2;
                }
                if (wpos < backLen) strStartVA = backVA + wpos;
            }
        }
        if (strStartVA != dataVA) {
            refs = scanIdx->findCodeRefs(strStartVA, maxRefs);
            if (!refs.empty()) {
                if (resolutionNoteOut) {
                    *resolutionNoteOut = "Resolved via enclosing string start at " + hexVa(strStartVA) + ".";
                }
                return refs;
            }
        }
    }

    // Pass 3: O(log N) 1-hop pointer-table / std::string_view / Rust &str / static const char* indirection
    {
        const size_t ptrSize = is64 ? 8u : 4u;
        std::vector<uint64_t> primarySlots = scanIdx->findPointerSlots(dataVA, 16u);
        if (strStartVA != dataVA && primarySlots.size() < 16u) {
            auto extra = scanIdx->findPointerSlots(strStartVA, 16u - primarySlots.size());
            primarySlots.insert(primarySlots.end(), extra.begin(), extra.end());
        }
        if (!primarySlots.empty()) {
            std::unordered_set<uint64_t> seenOut;
            for (uint64_t slotVA : primarySlots) {
                const uint64_t candidates[3] = {
                    slotVA,
                    slotVA >= ptrSize ? (slotVA - ptrSize) : 0ULL,
                    (is64 && slotVA >= 16u) ? (slotVA - 16u) : 0ULL
                };
                for (uint64_t cand : candidates) {
                    if (!cand) continue;
                    for (uint64_t site : scanIdx->findCodeRefs(cand, maxRefs)) {
                        if (seenOut.insert(site).second) {
                            refs.push_back(site);
                            if (refs.size() >= maxRefs) break;
                        }
                    }
                    if (refs.size() >= maxRefs) break;
                }
                if (refs.size() >= maxRefs) break;
            }
            if (!refs.empty() && resolutionNoteOut) {
                *resolutionNoteOut = "Resolved via 1-hop pointer table / string struct slot at " +
                                     hexVa(primarySlots.front()) + ".";
            }
        }
    }

    return refs;
}

std::vector<uint64_t> findDirectCallersOfVA(const BinaryFile& binary, uint64_t targetFnVA, size_t maxCallers = 24) {
    if (!binary.loaded() || targetFnVA == 0) return {};
    const auto scanIdx = getStartupBinaryScanIndex(binary);
    return scanIdx ? scanIdx->findDirectCallers(targetFnVA, maxCallers) : std::vector<uint64_t>{};
}

bool isEarlyReturnPatchBytes(const uint8_t* bytes, size_t len) {
    if (!bytes || len == 0) return false;
    if (bytes[0] == 0xC3u || bytes[0] == 0xC2u) return true; // ret / ret imm16
    if (len >= 3 && (bytes[0] == 0x31u || bytes[0] == 0x33u) && bytes[1] == 0xC0u && bytes[2] == 0xC3u)
        return true; // xor eax, eax; ret
    if (len >= 4 && bytes[0] == 0x48u && (bytes[1] == 0x31u || bytes[1] == 0x33u) && bytes[2] == 0xC0u && bytes[3] == 0xC3u)
        return true; // xor rax, rax; ret
    if (len >= 6 && bytes[0] == 0xB8u && bytes[5] == 0xC3u)
        return true; // mov eax, imm32; ret
    if (len >= 3 && bytes[0] == 0xB0u && bytes[2] == 0xC3u)
        return true; // mov al, imm8; ret
    return false;
}

bool findPatchDiffInRange(
    const BinaryFile& binary,
    std::span<const uint8_t> pristineBytes,
    uint64_t startVA,
    uint64_t endVA,
    uint64_t& firstDiffVAOut,
    bool& looksLikeEarlyRetOut,
    bool& looksLikeBranchBypassOut) {
    firstDiffVAOut = 0;
    looksLikeEarlyRetOut = false;
    looksLikeBranchBypassOut = false;
    if (pristineBytes.empty() || endVA <= startVA) return false;
    const auto& curBytes = binary.bytes();
    const size_t maxBytes = std::min(curBytes.size(), pristineBytes.size());

    uint64_t fileOff = 0;
    if (!binary.vaToOffset(startVA, fileOff)) return false;
    const size_t spanLen = static_cast<size_t>(std::min<uint64_t>(endVA - startVA, 4096u));
    if (fileOff >= maxBytes) return false;
    const size_t checkLen = std::min<size_t>(spanLen, maxBytes - static_cast<size_t>(fileOff));

    for (size_t i = 0; i < checkLen; ++i) {
        if (curBytes[fileOff + i] != pristineBytes[fileOff + i]) {
            firstDiffVAOut = startVA + i;
            const size_t rem = checkLen - i;
            const uint8_t* curAt = curBytes.data() + fileOff + i;
            const uint8_t* prAt  = pristineBytes.data() + fileOff + i;
            if (isEarlyReturnPatchBytes(curAt, rem) && !isEarlyReturnPatchBytes(prAt, rem)) {
                looksLikeEarlyRetOut = true;
            }
            const uint8_t cb = curAt[0];
            const uint8_t pb = prAt[0];
            if (cb == 0x90u || cb == 0xEBu || cb == 0xE9u ||
                (cb >= 0x70u && cb <= 0x7Fu && pb >= 0x70u && pb <= 0x7Fu) ||
                (rem >= 2 && cb == 0x0Fu && curAt[1] >= 0x80u && curAt[1] <= 0x8Fu)) {
                looksLikeBranchBypassOut = true;
            }
            return true;
        }
    }
    return false;
}

} // namespace

std::vector<StringGateRoute> FindGatesRoutingToString(
    const BinaryFile& binary,
    IDisassembler* decoder,
    uint64_t stringVA,
    std::span<const StartupFunctionSpan> functions,
    std::span<const uint64_t> knownRefCodeVAs,
    std::string_view stringHint,
    std::span<const uint8_t> pristineBytes) {
    std::vector<StringGateRoute> routes;
    if (!binary.loaded() || stringVA == 0) return routes;

    const std::string resolvedText = !stringHint.empty()
        ? std::string(stringHint)
        : readShortPrintableStringAtVA(binary, stringVA);

    std::vector<StartupFunctionSpan> sortedFuncs(functions.begin(), functions.end());
    std::sort(sortedFuncs.begin(), sortedFuncs.end(),
              [](const StartupFunctionSpan& a, const StartupFunctionSpan& b) { return a.address < b.address; });

    auto findSpanForVA = [&](uint64_t va) -> StartupFunctionSpan {
        for (const auto& f : sortedFuncs) {
            const uint64_t fEnd = f.address + (f.size ? f.size : 512u);
            if (va >= f.address && va < fEnd) return f;
        }
        StartupFunctionSpan synth;
        synth.address = (va > 1024u) ? (va - 1024u) : va;
        synth.size = 2048u;
        synth.name = "sub_" + hexVa(synth.address).substr(2);
        return synth;
    };

    std::vector<uint64_t> refCodeVAs;
    std::unordered_set<uint64_t> seenRefs;
    for (uint64_t r : knownRefCodeVAs) {
        if (r != 0 && seenRefs.insert(r).second) {
            refCodeVAs.push_back(r);
            if (refCodeVAs.size() >= 24) break;
        }
    }
    if (refCodeVAs.empty()) {
        refCodeVAs = findCodeRefsToDataVA(binary, stringVA, 24);
    }

    std::set<std::pair<uint64_t, uint64_t>> seenGateRef;
    auto pushRoute = [&](uint64_t refVA, const StartupFunctionSpan& refFn,
                         const StartupFunctionSpan& gateFn, const GateCandidateInfo& gate, int hops) {
        if (!gate.found || gate.gateVA == 0) return;
        if (!seenGateRef.insert({gate.gateVA, refVA}).second) return;
        StringGateRoute r;
        r.stringVA = stringVA;
        r.stringText = resolvedText;
        r.refCodeVA = refVA;
        r.refFunctionVA = refFn.address;
        r.refFunctionName = refFn.name.empty() ? ("sub_" + hexVa(refFn.address).substr(2)) : refFn.name;
        r.gateVA = gate.gateVA;
        r.gateSize = gate.gateSize;
        r.gateInsn = gate.gateInsn;
        r.compareInsn = gate.compareInsn;
        r.gateFunctionVA = gateFn.address;
        r.gateFunctionName = gateFn.name.empty() ? ("sub_" + hexVa(gateFn.address).substr(2)) : gateFn.name;
        r.gateJumpsToString = gate.jumpsToTarget;
        r.cfgVerified = gate.cfgVerified;
        r.callerHops = hops;
        if (hops == 0) {
            r.summary = "Direct CFG-verified gate `" + r.gateInsn + "` at " + hexVa(r.gateVA) +
                        (r.gateJumpsToString ? " jumps into " : " falls through into ") +
                        "string reference at " + hexVa(refVA) + " (" + r.refFunctionName + ")";
        } else {
            r.summary = "Caller gate `" + r.gateInsn + "` at " + hexVa(r.gateVA) +
                        " (" + std::to_string(hops) + " hop" + (hops > 1 ? "s" : "") + " up in " +
                        r.gateFunctionName + ") controls path to " + r.refFunctionName;
        }
        routes.push_back(std::move(r));
    };

    for (uint64_t refVA : refCodeVAs) {
        const auto refFn = findSpanForVA(refVA);
        const uint64_t refFnEnd = refFn.address + (refFn.size ? refFn.size : 1024u);
        const auto directGates = findAllControllingGatesBeforeSite(
            binary, decoder, refFn.address, refFnEnd, refVA, 12, pristineBytes);
        for (const auto& directGate : directGates) {
            pushRoute(refVA, refFn, refFn, directGate, 0);
        }

        // Walk up to 3 caller hops when the string is used unconditionally in a helper/UI-page
        // function, OR walk 1 hop when refFn is a small error/reporting helper so upstream
        // decision gates in callers are also surfaced.
        const bool isSmallHelper = (refFn.size > 0 && refFn.size <= 384u);
        if ((directGates.empty() || isSmallHelper) && refFn.address != 0) {
            const int maxDepth = directGates.empty() ? 3 : 1;
            std::queue<std::pair<StartupFunctionSpan, int>> q;
            std::unordered_set<uint64_t> visitedFns;
            q.push({refFn, 0});
            visitedFns.insert(refFn.address);
            while (!q.empty() && routes.size() < 24) {
                auto [curFn, depth] = q.front();
                q.pop();
                if (depth >= maxDepth) continue;
                const auto callers = findDirectCallersOfVA(binary, curFn.address, 12);
                for (uint64_t callSiteVA : callers) {
                    const auto callerFn = findSpanForVA(callSiteVA);
                    const uint64_t callerEnd = callerFn.address + (callerFn.size ? callerFn.size : 1024u);
                    const auto callerGates = findAllControllingGatesBeforeSite(
                        binary, decoder, callerFn.address, callerEnd, callSiteVA, 6, pristineBytes);
                    if (!callerGates.empty()) {
                        for (const auto& cg : callerGates) {
                            pushRoute(refVA, refFn, callerFn, cg, depth + 1);
                        }
                    } else if (visitedFns.insert(callerFn.address).second) {
                        q.push({callerFn, depth + 1});
                    }
                }
            }
        }
        if (routes.size() >= 24) break;
    }

    std::stable_sort(routes.begin(), routes.end(),
                     [](const StringGateRoute& a, const StringGateRoute& b) {
                         if (a.callerHops != b.callerHops) return a.callerHops < b.callerHops;
                         const uint64_t da = a.refCodeVA >= a.gateVA ? (a.refCodeVA - a.gateVA) : (a.gateVA - a.refCodeVA);
                         const uint64_t db = b.refCodeVA >= b.gateVA ? (b.refCodeVA - b.gateVA) : (b.gateVA - b.refCodeVA);
                         if (a.callerHops == 0 && a.refCodeVA == b.refCodeVA && da != db) return da < db;
                         return a.gateVA < b.gateVA;
                     });
    return routes;
}

std::vector<KeywordFunctionCandidate> FindKeywordRelatedFunctions(
    std::string_view queryText,
    std::span<const StartupFunctionSpan> functions,
    size_t maxResults) {
    std::vector<KeywordFunctionCandidate> out;
    if (queryText.empty() || functions.empty() || maxResults == 0) return out;

    static const std::unordered_set<std::string> kStopWords = {
        "not", "the", "and", "for", "has", "hasnt", "hasn", "was", "were", "are", "this",
        "that", "with", "from", "into", "before", "after", "please", "error", "failed",
        "cannot", "could", "unable", "invalid", "missing", "message", "string", "first",
        "been", "being", "must", "need", "needs", "still", "yet", "ready", "uninitialized"
    };

    std::vector<std::string> tokens;
    std::unordered_set<std::string> seenTok;
    auto pushTok = [&](std::string tok) {
        if (tok.size() < 3) return;
        if (kStopWords.count(tok)) return;
        if (seenTok.insert(tok).second) tokens.push_back(std::move(tok));
    };

    std::string cur;
    for (char c : queryText) {
        if (std::isalnum(static_cast<unsigned char>(c))) {
            cur.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        } else {
            if (!cur.empty()) {
                pushTok(cur);
                cur.clear();
            }
        }
    }
    if (!cur.empty()) pushTok(cur);

    // Add useful short stems (initialized -> init, manager -> mgr, started -> start, hashing -> hash)
    const size_t baseCount = tokens.size();
    for (size_t i = 0; i < baseCount; ++i) {
        const std::string& t = tokens[i];
        if (t == "initialized" || t == "initialize" || t == "initialization") pushTok("init");
        else if (t == "manager") pushTok("mgr");
        else if (t == "started" || t == "starting") pushTok("start");
        else if (t == "hashing" || t == "hashed") pushTok("hash");
        else if (t == "username") pushTok("user");
        else if (t == "authentication" || t == "authenticated") pushTok("auth");
        else if (t == "license" || t == "licensed") pushTok("lic");
    }

    if (tokens.empty()) return out;

    for (const auto& fn : functions) {
        if (fn.address == 0 || fn.name.empty()) continue;
        const std::string lowName = toLower(fn.name);
        if (lowName.rfind("sub_", 0) == 0 || lowName.rfind("loc_", 0) == 0) continue;

        int score = 0;
        std::vector<std::string> matched;
        for (const auto& tok : tokens) {
            if (lowName.find(tok) != std::string::npos) {
                score += (tok == "init" || tok == "start" || tok == "mgr") ? 20 : 45;
                matched.push_back(tok);
            }
        }
        if (matched.empty()) continue;
        // Require at least one domain token (not just generic "init"/"start") when domain tokens exist
        bool hasNonGenericDomain = false;
        for (const auto& tok : tokens) {
            if (tok != "init" && tok != "start") { hasNonGenericDomain = true; break; }
        }
        if (hasNonGenericDomain) {
            bool matchedDomain = false;
            for (const auto& m : matched) {
                if (m != "init" && m != "start") { matchedDomain = true; break; }
            }
            if (!matchedDomain) continue;
        }
        if (matched.size() >= 2) score += 30 * static_cast<int>(matched.size() - 1);
        if (containsAny(lowName, {"init", "start", "create", "setup", "bootstrap", "load"})) score += 18;
        if (containsAny(lowName, {"check", "verify", "valid", "get", "instance"})) score += 10;

        KeywordFunctionCandidate cand;
        cand.functionVA = fn.address;
        cand.functionSize = fn.size;
        cand.functionName = fn.name;
        cand.matchScore = score;
        cand.matchedTokens = std::move(matched);
        out.push_back(std::move(cand));
    }

    std::stable_sort(out.begin(), out.end(),
                     [](const KeywordFunctionCandidate& a, const KeywordFunctionCandidate& b) {
                         if (a.matchScore != b.matchScore) return a.matchScore > b.matchScore;
                         return a.functionVA < b.functionVA;
                     });
    if (out.size() > maxResults) out.resize(maxResults);
    return out;
}

StagePrerequisiteDiagnosis DiagnoseUnstartedFunctionPrerequisites(
    const BinaryFile& binary,
    IDisassembler* decoder,
    uint64_t targetFunctionOrStringVA,
    std::span<const uint8_t> pristineBytes,
    std::span<const StartupFunctionSpan> functions,
    std::span<const StartupStringRef> strings,
    std::span<const uint64_t> knownRefCodeVAs) {
    StagePrerequisiteDiagnosis diag;
    if (!binary.loaded() || targetFunctionOrStringVA == 0) return diag;

    const bool is64 = binary.is64Bit();
    const uint64_t imgBase = binary.imageBase();
    auto readI32 = [](const uint8_t* q) -> int32_t { int32_t v = 0; std::memcpy(&v, q, 4); return v; };
    auto readU32 = [](const uint8_t* q) -> uint32_t { uint32_t v = 0; std::memcpy(&v, q, 4); return v; };

    auto isVaInData = [&](uint64_t va, bool* writableOut = nullptr) -> bool {
        for (const auto& s : binary.sections()) {
            const uint64_t lo = imgBase + s.virtualAddress;
            const uint64_t sz = std::max(s.virtualSize, s.rawSize);
            if (va >= lo && va < lo + sz) {
                if (writableOut) {
                    *writableOut = ((s.characteristics & 0x80000000u) != 0u) ||
                                   s.name == ".data" || s.name == ".bss";
                }
                return !s.executable;
            }
        }
        return false;
    };

    std::vector<StartupFunctionSpan> sortedFuncs(functions.begin(), functions.end());
    std::sort(sortedFuncs.begin(), sortedFuncs.end(),
              [](const StartupFunctionSpan& a, const StartupFunctionSpan& b) { return a.address < b.address; });

    auto findSpanForVA = [&](uint64_t va) -> StartupFunctionSpan {
        for (const auto& f : sortedFuncs) {
            const uint64_t fEnd = f.address + (f.size ? f.size : 512u);
            if (va >= f.address && va < fEnd) return f;
        }
        StartupFunctionSpan synth;
        synth.address = va;
        synth.size = 512;
        synth.name = "sub_" + hexVa(va).substr(2);
        return synth;
    };

    // Resolve targetFunctionOrStringVA: if it points to a string/data slot, pivot to the referencing function.
    uint64_t targetFnVA = targetFunctionOrStringVA;
    StartupFunctionSpan targetSpan;
    if (isVaInData(targetFunctionOrStringVA)) {
        std::vector<uint64_t> refs;
        for (uint64_t kr : knownRefCodeVAs) {
            if (kr != 0) {
                refs.push_back(kr);
                if (refs.size() >= 8) break;
            }
        }
        std::string refNote;
        if (refs.empty()) {
            refs = findCodeRefsToDataVA(binary, targetFunctionOrStringVA, 8, &refNote);
        } else {
            refNote = "Resolved from binary XrefIndex.";
        }
        // If this exact string copy has 0 static code refs (e.g. lowercase resource/table copy),
        // automatically check case-variant sibling strings (e.g. Title-Case copy) before giving up!
        if (refs.empty()) {
            std::string targetText;
            for (const auto& s : strings) {
                if (s.address == targetFunctionOrStringVA) { targetText = s.text; break; }
            }
            if (targetText.empty()) targetText = readShortPrintableStringAtVA(binary, targetFunctionOrStringVA);
            if (!targetText.empty()) {
                const std::string lowTarget = toLower(targetText);
                for (const auto& sib : strings) {
                    if (sib.address == 0 || sib.address == targetFunctionOrStringVA || sib.text.empty()) continue;
                    if (toLower(sib.text) != lowTarget) continue;
                    std::string sibNote;
                    auto sibRefs = findCodeRefsToDataVA(binary, sib.address, 8, &sibNote);
                    if (!sibRefs.empty()) {
                        refs = std::move(sibRefs);
                        refNote = "No direct code ref to " + hexVa(targetFunctionOrStringVA) +
                                  "; automatically pivoted to case-variant sibling \"" + sib.text + "\" @ " +
                                  hexVa(sib.address) + (sibNote.empty() ? "." : (" (" + sibNote + ")"));
                        break;
                    }
                }
            }
        }
        if (!refs.empty()) {
            targetSpan = findSpanForVA(refs.front());
            targetFnVA = targetSpan.address;
            diag.resolvedStaticCodeRef = true;
            diag.refResolutionNote = refNote;
        } else {
            diag.valid = true;
            diag.resolvedStaticCodeRef = false;
            diag.targetFunctionVA = targetFunctionOrStringVA;
            diag.targetFunctionName = "data_" + hexVa(targetFunctionOrStringVA).substr(2);
            diag.summary = "No static code reference to " + hexVa(targetFunctionOrStringVA) +
                           " was found (checked direct xrefs, movabs/SSE, enclosing string start, 1-hop pointer tables, and case-variant siblings). "
                           "Use the Dynamic / Unreferenced String Recovery tools below (Hardware Read Watchpoint, Trace Paused RIP, or Keyword Function Pivots) right inside Stage & String Tracer.";
            return diag;
        }
    } else {
        targetSpan = findSpanForVA(targetFunctionOrStringVA);
        targetFnVA = targetSpan.address;
    }

    diag.valid = true;
    diag.targetFunctionVA = targetFnVA;
    diag.targetFunctionName = targetSpan.name.empty() ? ("sub_" + hexVa(targetFnVA).substr(2)) : targetSpan.name;

    // Build set of known string VAs so we skip read-only UI text literals and focus on state variables.
    std::unordered_set<uint64_t> knownStringVAs;
    for (const auto& s : strings) knownStringVAs.insert(s.address);

    // Map IAT VAs to thread/timer/UI registration APIs for indirect start detection.
    std::unordered_map<uint64_t, std::string> starterApiIat;
    for (const auto& im : binary.imports()) {
        if (!im.addressKnown || im.iatVA == 0) continue;
        const std::string ln = toLower(im.name);
        if (containsAny(ln, {
                "createthread", "_beginthread", "settimer", "queueuserworkitem",
                "createwindow", "dialogbox", "postmessage", "sendmessage",
                "registerwaitforsingleobject", "submitthreadpoolwork" })) {
            starterApiIat[im.iatVA] = im.name;
        }
    }

    // Phase 1: Collect all global state variables read/checked by targetFnVA and its 1-hop direct callees.
    struct StateReadHit {
        uint64_t varVA = 0;
        uint64_t checkSiteVA = 0;
        uint64_t fnVA = 0;
        std::string fnName;
        std::string insnText;
        bool guardedEarlyExit = false;
    };
    std::vector<StateReadHit> stateReads;
    std::unordered_set<uint64_t> seenStateVars;

    auto scanFunctionReads = [&](const StartupFunctionSpan& fn, size_t maxBytes, std::vector<uint64_t>* directCalleesOut) {
        size_t avail = 0;
        const uint8_t* p = binary.ptrFromVA(fn.address, avail);
        if (!p || avail < 4) return;
        const size_t limit = std::min<size_t>(avail, fn.size ? std::min<size_t>(fn.size, maxBytes) : std::min<size_t>(512u, maxBytes));

        auto recordRead = [&](uint64_t varVA, size_t insnOffset, size_t insnLen, const std::string& desc) {
            bool writable = false;
            if (!isVaInData(varVA, &writable)) return;
            if (!writable) {
                if (knownStringVAs.count(varVA)) return;
                if (!readShortPrintableStringAtVA(binary, varVA).empty()) return;
            }
            if (seenStateVars.count(varVA) || stateReads.size() >= 16) return;
            seenStateVars.insert(varVA);

            bool hasBranchAfter = false;
            for (size_t k = insnOffset + insnLen; k < std::min<size_t>(limit, insnOffset + insnLen + 24); ++k) {
                if ((p[k] >= 0x70u && p[k] <= 0x7Fu) ||
                    (k + 1 < limit && p[k] == 0x0Fu && p[k + 1] >= 0x80u && p[k + 1] <= 0x8Fu)) {
                    hasBranchAfter = true;
                    break;
                }
            }
            StateReadHit h;
            h.varVA = varVA;
            h.checkSiteVA = fn.address + insnOffset;
            h.fnVA = fn.address;
            h.fnName = fn.name.empty() ? ("sub_" + hexVa(fn.address).substr(2)) : fn.name;
            h.insnText = desc;
            h.guardedEarlyExit = hasBranchAfter;
            stateReads.push_back(std::move(h));
        };

        for (size_t i = 0; i < limit; ++i) {
            const uint64_t va = fn.address + i;
            if (directCalleesOut && i + 5 <= limit && p[i] == 0xE8u && directCalleesOut->size() < 8) {
                const uint64_t callee = static_cast<uint64_t>(static_cast<int64_t>(va + 5) + readI32(p + i + 1));
                if (callee != fn.address) directCalleesOut->push_back(callee);
            }
            if (is64) {
                // cmp byte/dword [rip+disp32], imm8
                if (i + 7 <= limit && (p[i] == 0x80u || p[i] == 0x83u) && p[i + 1] == 0x3Du) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 2));
                    recordRead(memVA, i, 7, "cmp [" + hexVa(memVA) + "], " + std::to_string(p[i + 6]));
                    i += 6;
                    continue;
                }
                // test byte [rip+disp32], imm8
                if (i + 7 <= limit && p[i] == 0xF6u && p[i + 1] == 0x05u) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 2));
                    recordRead(memVA, i, 7, "test byte ptr [" + hexVa(memVA) + "], " + hexVa(p[i + 6]));
                    i += 6;
                    continue;
                }
                // movzx reg, byte/word [rip+disp32]
                if (i + 7 <= limit && p[i] == 0x0Fu && (p[i + 1] == 0xB6u || p[i + 1] == 0xB7u) && (p[i + 2] & 0xC7u) == 0x05u) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 3));
                    recordRead(memVA, i, 7, "movzx reg, [" + hexVa(memVA) + "]");
                    i += 6;
                    continue;
                }
                // [optional REX] cmp qword/dword [rip+disp32], imm8/imm32, movzx, or mov/cmp/test reg, [rip+disp32]
                size_t k = i;
                uint8_t rex = 0;
                if (p[k] >= 0x40u && p[k] <= 0x4Fu) { rex = p[k]; ++k; }
                if (rex != 0 && k + 7 <= limit && (p[k] == 0x80u || p[k] == 0x83u) && p[k + 1] == 0x3Du) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(fn.address + k + 7) + readI32(p + k + 2));
                    recordRead(memVA, i, (k - i) + 7,
                               ((rex & 0x08u) ? "cmp qword ptr [" : "cmp [") + hexVa(memVA) + "], " + std::to_string(p[k + 6]));
                    i = k + 6;
                    continue;
                }
                if (rex != 0 && k + 10 <= limit && p[k] == 0x81u && p[k + 1] == 0x3Du) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(fn.address + k + 10) + readI32(p + k + 2));
                    recordRead(memVA, i, (k - i) + 10,
                               ((rex & 0x08u) ? "cmp qword ptr [" : "cmp dword ptr [") + hexVa(memVA) + "], " + hexVa(readU32(p + k + 6)));
                    i = k + 9;
                    continue;
                }
                if (rex != 0 && k + 7 <= limit && p[k] == 0x0Fu && (p[k + 1] == 0xB6u || p[k + 1] == 0xB7u) &&
                    (p[k + 2] & 0xC7u) == 0x05u) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(fn.address + k + 7) + readI32(p + k + 3));
                    recordRead(memVA, i, (k - i) + 7, "movzx reg, [" + hexVa(memVA) + "]");
                    i = k + 6;
                    continue;
                }
                if (k + 6 <= limit &&
                    (p[k] == 0x8Au || p[k] == 0x8Bu || p[k] == 0x3Au || p[k] == 0x3Bu || p[k] == 0x84u || p[k] == 0x85u) &&
                    (p[k + 1] & 0xC7u) == 0x05u) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(fn.address + k + 6) + readI32(p + k + 2));
                    const char* mn = (p[k] == 0x3Au || p[k] == 0x3Bu) ? "cmp" :
                                     ((p[k] == 0x84u || p[k] == 0x85u) ? "test" : "mov");
                    recordRead(memVA, i, (k - i) + 6, std::string(mn) + " reg, [" + hexVa(memVA) + "]");
                    i = k + 5;
                    continue;
                }
            } else {
                // x86 32-bit absolute reads
                if (i + 7 <= limit && (p[i] == 0x80u || p[i] == 0x83u) && p[i + 1] == 0x3Du) {
                    const uint64_t memVA = readU32(p + i + 2);
                    recordRead(memVA, i, 7, "cmp [" + hexVa(memVA) + "], " + std::to_string(p[i + 6]));
                    i += 6;
                    continue;
                }
                if (i + 7 <= limit && p[i] == 0xF6u && p[i + 1] == 0x05u) {
                    const uint64_t memVA = readU32(p + i + 2);
                    recordRead(memVA, i, 7, "test byte ptr [" + hexVa(memVA) + "], " + hexVa(p[i + 6]));
                    i += 6;
                    continue;
                }
                if (i + 5 <= limit && (p[i] == 0xA0u || p[i] == 0xA1u)) {
                    const uint64_t memVA = readU32(p + i + 1);
                    recordRead(memVA, i, 5, "mov al/eax, [" + hexVa(memVA) + "]");
                    i += 4;
                    continue;
                }
                if (i + 6 <= limit && (p[i] == 0x8Au || p[i] == 0x8Bu) && (p[i + 1] & 0xC7u) == 0x05u) {
                    const uint64_t memVA = readU32(p + i + 2);
                    recordRead(memVA, i, 6, "mov reg, [" + hexVa(memVA) + "]");
                    i += 5;
                    continue;
                }
            }
        }
    };

    std::vector<uint64_t> directCallees;
    scanFunctionReads(targetSpan, 4096u, &directCallees);
    std::unordered_set<uint64_t> scannedCallees;
    scannedCallees.insert(targetFnVA);
    for (uint64_t calleeVA : directCallees) {
        if (!scannedCallees.insert(calleeVA).second) continue;
        const auto cSpan = findSpanForVA(calleeVA);
        scanFunctionReads(cSpan, 1024u, nullptr);
    }

    // Phase 2: Trace every collected state variable's upstream writers, enabler gates, and active-patch conflicts.
    std::unordered_set<uint64_t> seenConflictVAs;
    auto recordConflict = [&](uint64_t patchVA, const std::string& msg) {
        diag.hasActivePatchConflict = true;
        if (seenConflictVAs.insert(patchVA).second) {
            diag.activePatchConflicts.push_back(msg);
        }
    };

    for (const auto& sr : stateReads) {
        UnstartedStageDependency dep;
        dep.stateVarVA = sr.varVA;
        dep.stateVarLabel = "state_" + hexVa(sr.varVA).substr(2);
        dep.checkSiteVA = sr.checkSiteVA;
        dep.checkFunctionVA = sr.fnVA;
        dep.checkFunctionName = sr.fnName;
        dep.checkInsn = sr.insnText;
        dep.guardedEarlyExit = sr.guardedEarlyExit;

        const auto tr = TracePrerequisiteStateDependency(binary, decoder, sr.varVA, functions, strings);
        dep.writers = tr.writers;

        if (!pristineBytes.empty() && dep.writers.empty()) {
            // An active patch (e.g. `ret` or `mov eax, 1; ret` at byte 0 of a tiny initializer)
            // may have directly overwritten the write instruction itself. Inspect pristine bytes
            // for any clobbered write to `sr.varVA` so the conflict is still surfaced clearly.
            const auto& curBytes = binary.bytes();
            const size_t maxBytes = std::min(curBytes.size(), pristineBytes.size());
            const bool is64 = binary.is64Bit();
            for (const auto& sec : binary.sections()) {
                if (!sec.executable || sec.rawSize == 0) continue;
                const size_t secStart = static_cast<size_t>(sec.rawOffset);
                if (secStart >= maxBytes) continue;
                const size_t secLen = std::min<size_t>(static_cast<size_t>(sec.rawSize), maxBytes - secStart);
                const uint64_t secVA = binary.imageBase() + sec.virtualAddress;
                const uint8_t* pb = pristineBytes.data() + secStart;
                const uint8_t* cb = curBytes.data() + secStart;
                for (size_t i = 0; i + 7 <= secLen; ++i) {
                    uint64_t targetMem = 0;
                    size_t insnLen = 0;
                    if (is64 && pb[i] == 0xC6u && pb[i + 1] == 0x05u) {
                        targetMem = static_cast<uint64_t>(static_cast<int64_t>(secVA + i + 7) + readI32(pb + i + 2));
                        insnLen = 7;
                    } else if (is64 && i + 10 <= secLen && pb[i] == 0xC7u && pb[i + 1] == 0x05u) {
                        targetMem = static_cast<uint64_t>(static_cast<int64_t>(secVA + i + 10) + readI32(pb + i + 2));
                        insnLen = 10;
                    } else if (is64 && (pb[i] == 0x88u || pb[i] == 0x89u) && (pb[i + 1] & 0xC7u) == 0x05u) {
                        targetMem = static_cast<uint64_t>(static_cast<int64_t>(secVA + i + 6) + readI32(pb + i + 2));
                        insnLen = 6;
                    }
                    if (insnLen == 0 || targetMem != sr.varVA) continue;
                    bool modified = false;
                    for (size_t b = 0; b < insnLen; ++b) {
                        if (pb[i + b] != cb[i + b]) { modified = true; break; }
                    }
                    if (!modified) continue;
                    const uint64_t writeVA = secVA + i;
                    const auto wSpan = findSpanForVA(writeVA);
                    StartupStateWriter clobbered;
                    clobbered.writeVA = writeVA;
                    clobbered.functionVA = wSpan.address ? wSpan.address : writeVA;
                    clobbered.functionName = !wSpan.name.empty() ? wSpan.name : ("sub_" + hexVa(clobbered.functionVA).substr(2));
                    clobbered.instructionText = "clobbered initializer write to [" + hexVa(sr.varVA) + "]";
                    clobbered.isEnablingWrite = true;
                    dep.writers.push_back(clobbered);
                    dep.bypassedByActivePatch = true;
                    dep.conflictingPatchVA = writeVA;
                    dep.conflictDetail = "Active patch at " + hexVa(writeVA) + " inside " + clobbered.functionName +
                                         " directly overwrote the initializer write to " + hexVa(sr.varVA) + ".";
                    recordConflict(writeVA, dep.conflictDetail);
                    break;
                }
                if (!dep.writers.empty()) break;
            }
        }

        if (!pristineBytes.empty()) {
            for (const auto& w : dep.writers) {
                if (!w.isEnablingWrite) continue;
                const uint64_t checkStart = w.functionVA ? w.functionVA : (w.writeVA > 64 ? w.writeVA - 64 : w.writeVA);
                const uint64_t checkEnd = std::max(w.writeVA, checkStart + 16);
                uint64_t diffVA = 0;
                bool earlyRet = false;
                bool branchBypass = false;
                if (findPatchDiffInRange(binary, pristineBytes, checkStart, checkEnd, diffVA, earlyRet, branchBypass)) {
                    // Do NOT flag an intentional enabling branch patch (e.g., NOPing a Jcc that
                    // originally skipped over `w.writeVA`, or converting a Jcc into `w.writeVA` to
                    // an unconditional JMP) as an active conflict!
                    bool isEnablingPatch = false;
                    if (!earlyRet && branchBypass) {
                        uint64_t diffOff = 0;
                        const auto& curBytes = binary.bytes();
                        const size_t maxBytes = std::min(curBytes.size(), pristineBytes.size());
                        if (binary.vaToOffset(diffVA, diffOff) && diffOff + 2 <= maxBytes) {
                            const uint8_t pb0 = pristineBytes[diffOff];
                            const uint8_t cb0 = curBytes[diffOff];
                            uint64_t origTarget = 0;
                            if (pb0 >= 0x70u && pb0 <= 0x7Fu) {
                                origTarget = static_cast<uint64_t>(static_cast<int64_t>(diffVA + 2) +
                                                                   static_cast<int8_t>(pristineBytes[diffOff + 1]));
                                if (origTarget > w.writeVA && cb0 == 0x90u) isEnablingPatch = true;
                                if (origTarget > diffVA && origTarget <= w.writeVA && cb0 == 0xEBu &&
                                    curBytes[diffOff + 1] == pristineBytes[diffOff + 1]) isEnablingPatch = true;
                            } else if (diffOff + 6 <= maxBytes && pb0 == 0x0Fu &&
                                       pristineBytes[diffOff + 1] >= 0x80u && pristineBytes[diffOff + 1] <= 0x8Fu) {
                                origTarget = static_cast<uint64_t>(static_cast<int64_t>(diffVA + 6) +
                                                                   readI32(pristineBytes.data() + diffOff + 2));
                                if (origTarget > w.writeVA && cb0 == 0x90u) isEnablingPatch = true;
                                if (origTarget > diffVA && origTarget <= w.writeVA && cb0 == 0xE9u) isEnablingPatch = true;
                            }
                        }
                    }
                    if (isEnablingPatch) continue;

                    dep.bypassedByActivePatch = true;
                    dep.conflictingPatchVA = diffVA;
                    if (earlyRet) {
                        dep.conflictDetail = "Active early-return patch at " + hexVa(diffVA) +
                                             " inside " + w.functionName + " returns before initializing " +
                                             hexVa(dep.stateVarVA) + " at " + hexVa(w.writeVA) + ".";
                    } else if (branchBypass) {
                        dep.conflictDetail = "Active branch/jump patch at " + hexVa(diffVA) +
                                             " alters control flow before initializer write `" + w.instructionText +
                                             "` at " + hexVa(w.writeVA) + " (" + w.functionName + ").";
                    } else {
                        dep.conflictDetail = "Active byte edit at " + hexVa(diffVA) +
                                             " inside " + w.functionName + " precedes initializer write to " +
                                             hexVa(dep.stateVarVA) + " at " + hexVa(w.writeVA) + ".";
                    }
                    recordConflict(diffVA, dep.conflictDetail);
                    break;
                }
            }
        }
        diag.stateDependencies.push_back(std::move(dep));
    }

    // Phase 3: Find direct callers AND indirect thread/timer/callback registrations for targetFnVA.
    std::unordered_set<uint64_t> seenStartSites;
    auto addStartGate = [&](uint64_t siteVA, const std::string& kindDesc) {
        if (!seenStartSites.insert(siteVA).second) return;
        const auto callerFn = findSpanForVA(siteVA);
        const uint64_t callerEnd = callerFn.address + (callerFn.size ? callerFn.size : 512u);
        const auto gate = findControllingGateBeforeSite(binary, decoder, callerFn.address, callerEnd, siteVA);

        StartupStateWriter sw;
        sw.writeVA = siteVA;
        sw.functionVA = callerFn.address;
        sw.functionName = callerFn.name.empty() ? ("sub_" + hexVa(callerFn.address).substr(2)) : callerFn.name;
        sw.instructionText = kindDesc;
        sw.isEnablingWrite = true;
        if (gate.found) {
            sw.hasEnablerGate = true;
            sw.enablerGateVA = gate.gateVA;
            sw.enablerGateSize = gate.gateSize;
            sw.enablerGateInsn = gate.gateInsn;
            sw.enablerGateJumpsToAccept = gate.jumpsToTarget;
            sw.enablerSummary = gate.jumpsToTarget
                ? ("Branch jumps into " + kindDesc)
                : ("Branch falls through into " + kindDesc);
        }
        diag.callerStartGates.push_back(sw);

        if (!pristineBytes.empty()) {
            uint64_t diffVA = 0;
            bool earlyRet = false;
            bool branchBypass = false;
            if (findPatchDiffInRange(binary, pristineBytes, callerFn.address, siteVA, diffVA, earlyRet, branchBypass)) {
                recordConflict(diffVA,
                    "Active patch at " + hexVa(diffVA) + " in " + sw.functionName +
                    (earlyRet ? " early-returns before " : " may bypass ") +
                    kindDesc + " at " + hexVa(siteVA) + ".");
            }
        }
    };

    for (uint64_t callSite : findDirectCallersOfVA(binary, targetFnVA, 12)) {
        addStartGate(callSite, "call " + diag.targetFunctionName);
    }

    // O(log N) indirect callback/worker/timer registration lookup via StartupBinaryScanIndex
    if (const auto scanIdx = getStartupBinaryScanIndex(binary)) {
        for (uint64_t va : scanIdx->findCodeRefs(targetFnVA, 20)) {
            if (diag.callerStartGates.size() >= 20) break;
            size_t avail = 0;
            const uint8_t* p = binary.ptrFromVA(va, avail);
            if (!p || avail < 5) continue;
            size_t refLen = is64 ? ((p[0] >= 0x40u && p[0] <= 0x4Fu) ? 7u : 6u) : 5u;
            std::string regApi;
            const size_t lookLim = (std::min)(avail, refLen + 48u);
            for (size_t j = refLen; j + 6 <= lookLim; ++j) {
                if (p[j] == 0xFFu && p[j + 1] == 0x15u) {
                    const uint64_t iatVA = is64
                        ? static_cast<uint64_t>(static_cast<int64_t>(va + j + 6) + readI32(p + j + 2))
                        : static_cast<uint64_t>(readU32(p + j + 2));
                    auto it = starterApiIat.find(iatVA);
                    if (it != starterApiIat.end()) {
                        regApi = it->second;
                        break;
                    }
                }
            }
            addStartGate(va, regApi.empty()
                ? ("Registers callback/pointer to " + diag.targetFunctionName)
                : ("Registers " + diag.targetFunctionName + " via " + regApi));
        }
    }

    // Phase 4: Build plain-English summary and ordered recovery plan.
    if (diag.hasActivePatchConflict) {
        diag.orderedFixPlan.push_back(
            "1. PATCH CONFLICT DETECTED: An active patch skips or early-returns past upstream initialization. "
            "Revert or narrow that patch so login/init still executes the state writes and worker registrations, "
            "and patch only the failing comparison gate after setup finishes.");
    }
    int stepNo = diag.hasActivePatchConflict ? 2 : 1;
    for (const auto& dep : diag.stateDependencies) {
        if (!dep.writers.empty()) {
            const auto& primary = dep.writers.front();
            std::string line = std::to_string(stepNo++) + ". Ensure state " + hexVa(dep.stateVarVA) +
                               " (checked in " + dep.checkFunctionName + " @ " + hexVa(dep.checkSiteVA) +
                               ") is initialized by `" + primary.instructionText + "` in " + primary.functionName +
                               " @ " + hexVa(primary.writeVA);
            if (primary.hasEnablerGate) {
                line += " — gated by `" + primary.enablerGateInsn + "` @ " + hexVa(primary.enablerGateVA) + ".";
            } else {
                line += ".";
            }
            diag.orderedFixPlan.push_back(std::move(line));
        } else {
            diag.orderedFixPlan.push_back(
                std::to_string(stepNo++) + ". Inspect state " + hexVa(dep.stateVarVA) +
                " (checked @ " + hexVa(dep.checkSiteVA) +
                "): no direct static write found — check heap/struct setup or dynamic unpacker.");
        }
        if (diag.orderedFixPlan.size() >= 8) break;
    }
    for (const auto& cg : diag.callerStartGates) {
        if (diag.orderedFixPlan.size() >= 10) break;
        std::string line = std::to_string(stepNo++) + ". Starter `" + cg.instructionText + "` in " +
                           cg.functionName + " @ " + hexVa(cg.writeVA);
        if (cg.hasEnablerGate) {
            line += " requires branch `" + cg.enablerGateInsn + "` @ " + hexVa(cg.enablerGateVA) + " to reach it.";
        } else {
            line += " has no immediate local branch gate — trace callers of " + cg.functionName + ".";
        }
        diag.orderedFixPlan.push_back(std::move(line));
    }

    {
        std::ostringstream os;
        os << diag.targetFunctionName << " (" << hexVa(diag.targetFunctionVA) << "): found "
           << diag.stateDependencies.size() << " state prerequisite(s) and "
           << diag.callerStartGates.size() << " caller/callback starter(s).";
        if (diag.hasActivePatchConflict) {
            os << " WARNING: " << diag.activePatchConflicts.size()
               << " active patch conflict(s) may be preventing upstream setup from running!";
        }
        diag.summary = os.str();
    }

    return diag;
}

namespace {

bool buildBranchGatePatchBytes(
    const BinaryFile& binary,
    IDisassembler* decoder,
    uint64_t gateVA,
    bool forceTaken,
    std::vector<uint8_t>& origBytesOut,
    std::vector<uint8_t>& patchedBytesOut,
    std::string& origInsnOut,
    std::string& patchedInsnOut,
    bool& alreadySatisfiedOut) {
    origBytesOut.clear();
    patchedBytesOut.clear();
    origInsnOut.clear();
    patchedInsnOut.clear();
    alreadySatisfiedOut = false;

    size_t avail = 0;
    const uint8_t* raw = binary.ptrFromVA(gateVA, avail);
    if (!raw || avail < 2) return false;

    auto readI32 = [](const uint8_t* q) -> int32_t {
        int32_t v = 0;
        std::memcpy(&v, q, 4);
        return v;
    };

    uint32_t gateLen = 0;
    uint64_t targetVA = 0;
    bool isShortJcc = false;
    bool isNearJcc = false;
    bool isAlreadyJmp = false;
    bool isAlreadyNop = false;

    if (raw[0] >= 0x70u && raw[0] <= 0x7Fu) {
        gateLen = 2;
        isShortJcc = true;
        targetVA = static_cast<uint64_t>(static_cast<int64_t>(gateVA + 2) + static_cast<int8_t>(raw[1]));
        origInsnOut = std::string(jccMnemonicFromOpcode(raw[0] - 0x70u)) + " " + hexVa(targetVA);
    } else if (avail >= 6 && raw[0] == 0x0Fu && raw[1] >= 0x80u && raw[1] <= 0x8Fu) {
        gateLen = 6;
        isNearJcc = true;
        targetVA = static_cast<uint64_t>(static_cast<int64_t>(gateVA + 6) + readI32(raw + 2));
        origInsnOut = std::string(jccMnemonicFromOpcode(raw[1] - 0x80u)) + " " + hexVa(targetVA);
    } else if (raw[0] == 0xEBu) {
        gateLen = 2;
        isAlreadyJmp = true;
        targetVA = static_cast<uint64_t>(static_cast<int64_t>(gateVA + 2) + static_cast<int8_t>(raw[1]));
        origInsnOut = "jmp " + hexVa(targetVA);
    } else if (avail >= 5 && raw[0] == 0xE9u) {
        gateLen = (avail >= 6 && raw[5] == 0x90u) ? 6u : 5u;
        isAlreadyJmp = true;
        targetVA = static_cast<uint64_t>(static_cast<int64_t>(gateVA + 5) + readI32(raw + 1));
        origInsnOut = "jmp " + hexVa(targetVA);
    } else if (raw[0] == 0x90u) {
        gateLen = (avail >= 6 && raw[1] == 0x90u && raw[2] == 0x90u && raw[3] == 0x90u && raw[4] == 0x90u && raw[5] == 0x90u) ? 6u : 2u;
        isAlreadyNop = true;
        origInsnOut = "nop (x" + std::to_string(gateLen) + ")";
    } else if (decoder) {
        Instruction ins;
        if (decoder->decodeOne(raw, std::min<size_t>(avail, 16u), gateVA, ins) && ins.length >= 2 && ins.isBranch && !ins.isCall && !ins.isRet) {
            gateLen = ins.length;
            targetVA = ins.branchTarget;
            origInsnOut = ins.mnemonic + (ins.operands.empty() ? "" : (" " + ins.operands));
            const std::string lm = toLower(ins.mnemonic);
            if (lm == "jmp") isAlreadyJmp = true;
        } else {
            return false;
        }
    } else {
        return false;
    }

    if (avail < gateLen) return false;
    origBytesOut.assign(raw, raw + gateLen);

    if (forceTaken) {
        if (isAlreadyJmp) {
            patchedBytesOut = origBytesOut;
            patchedInsnOut = origInsnOut;
            alreadySatisfiedOut = true;
            return true;
        }
        if (isShortJcc) {
            patchedBytesOut = { 0xEBu, raw[1] };
            patchedInsnOut = "jmp " + hexVa(targetVA);
            return true;
        }
        if (isNearJcc) {
            const int32_t disp = readI32(raw + 2);
            const int32_t jmpDisp = disp + 1;
            patchedBytesOut.assign(6, 0x90u);
            patchedBytesOut[0] = 0xE9u;
            std::memcpy(patchedBytesOut.data() + 1, &jmpDisp, 4);
            patchedInsnOut = "jmp " + hexVa(targetVA) + "; nop";
            return true;
        }
        return false;
    }

    // !forceTaken -> fall through via NOPs
    if (isAlreadyNop) {
        patchedBytesOut = origBytesOut;
        patchedInsnOut = origInsnOut;
        alreadySatisfiedOut = true;
        return true;
    }
    patchedBytesOut.assign(gateLen, 0x90u);
    patchedInsnOut = "nop (x" + std::to_string(gateLen) + ")";
    return true;
}

bool stringLooksLikePass(std::string_view text, std::string_view customPassHint) {
    const std::string low = toLower(text);
    if (!customPassHint.empty()) {
        const std::string ch = toLower(customPassHint);
        if (!ch.empty() && low.find(ch) != std::string::npos) return true;
    }
    return containsAny(low, {
        "access granted", "granted", "pass", "passed", "welcome", "success",
        "correct", "valid", "unlocked", "cracked", "congrat", "flag{", "authenticated",
        "logged in", "stage 2", "hashing page", "verified"
    });
}

bool stringLooksLikeFail(std::string_view text, std::string_view customFailHint) {
    const std::string low = toLower(text);
    if (!customFailHint.empty()) {
        const std::string ch = toLower(customFailHint);
        if (!ch.empty() && low.find(ch) != std::string::npos) return true;
    }
    return containsAny(low, {
        "invalid", "wrong", "denied", "fail", "failed", "error", "bad ",
        "incorrect", "try again", "hasn't started", "hasnt started", "not started",
        "not initialized", "uninitialized", "rejected", "locked", "mismatch"
    });
}

bool stringLooksLikeNotStarted(std::string_view text) {
    const std::string low = toLower(text);
    return containsAny(low, {
        "hasn't started", "hasnt started", "not started", "not initialized",
        "uninitialized", "not ready", "not running", "init failed", "missing state"
    });
}

} // namespace

CrackmeLoginHashHelperReport AnalyzeAndBuildCrackmeLoginHashPlan(
    const BinaryFile& binary,
    IDisassembler* decoder,
    std::span<const uint8_t> pristineBytes,
    std::span<const StartupFunctionSpan> functions,
    std::span<const StartupStringRef> strings,
    const CrackmeLoginHashHelperRequest& request) {
    CrackmeLoginHashHelperReport report;
    if (!binary.loaded()) {
        report.summary = "Load a binary to run the Multi-Stage Gate & Prerequisite Patch Planner.";
        return report;
    }

    const bool is64 = binary.is64Bit();
    const uint64_t imgBase = binary.imageBase();
    auto readI32 = [](const uint8_t* q) -> int32_t { int32_t v = 0; std::memcpy(&v, q, 4); return v; };
    auto readU32 = [](const uint8_t* q) -> uint32_t { uint32_t v = 0; std::memcpy(&v, q, 4); return v; };

    auto isVaInData = [&](uint64_t va, bool* writableOut = nullptr) -> bool {
        for (const auto& s : binary.sections()) {
            const uint64_t lo = imgBase + s.virtualAddress;
            const uint64_t sz = std::max(s.virtualSize, s.rawSize);
            if (va >= lo && va < lo + sz) {
                if (writableOut) {
                    *writableOut = ((s.characteristics & 0x80000000u) != 0u) ||
                                   s.name == ".data" || s.name == ".bss";
                }
                return !s.executable;
            }
        }
        return false;
    };

    std::unordered_map<uint64_t, std::string> stringMap;
    stringMap.reserve(strings.size());
    for (const auto& s : strings) stringMap[s.address] = s.text;

    auto resolveStringAt = [&](uint64_t va) -> std::string {
        if (auto it = stringMap.find(va); it != stringMap.end()) return it->second;
        return readShortPrintableStringAtVA(binary, va);
    };

    std::vector<StartupFunctionSpan> sortedFuncs(functions.begin(), functions.end());
    std::sort(sortedFuncs.begin(), sortedFuncs.end(),
              [](const StartupFunctionSpan& a, const StartupFunctionSpan& b) { return a.address < b.address; });

    auto findSpanForVA = [&](uint64_t va) -> StartupFunctionSpan {
        for (const auto& f : sortedFuncs) {
            const uint64_t fEnd = f.address + (f.size ? f.size : 512u);
            if (va >= f.address && va < fEnd) return f;
        }
        StartupFunctionSpan synth;
        synth.address = va;
        synth.size = 512;
        synth.name = "sub_" + hexVa(va).substr(2);
        return synth;
    };

    struct LocalBranch {
        uint64_t gateVA = 0;
        uint32_t gateSize = 0;
        uint64_t targetVA = 0;
        uint64_t fallthroughVA = 0;
        std::string gateInsn;
        uint64_t compareVA = 0;
        std::string compareInsn;
        bool comparesGlobalState = false;
        uint64_t comparedGlobalVA = 0;
        bool targetHasPassStr = false;
        bool targetHasFailStr = false;
        bool targetHasNotStartedStr = false;
        bool fallHasPassStr = false;
        bool fallHasFailStr = false;
        bool fallHasNotStartedStr = false;
        bool targetIsEarlyZeroRet = false;
        bool fallIsEarlyZeroRet = false;
        std::string evidenceStr;
    };

    struct FnProfile {
        StartupFunctionSpan span;
        std::vector<uint64_t> stateVarsWritten;
        std::vector<uint64_t> stateVarsRead;
        std::vector<std::pair<uint64_t, std::string>> strRefs; // (codeVA, text)
        std::vector<LocalBranch> branches;
        bool hasHashConstant = false;
        bool hasHashApi = false;
        bool hasCompareApi = false;
    };

    std::unordered_map<uint64_t, std::string> hashIatVAs;
    std::unordered_map<uint64_t, std::string> cmpIatVAs;
    for (const auto& im : binary.imports()) {
        if (!im.addressKnown || im.iatVA == 0) continue;
        const std::string ln = toLower(im.name);
        if (containsAny(ln, { "bcrypthash", "crypthash", "sha", "md5", "crc32", "bcryptderivekey" }))
            hashIatVAs[im.iatVA] = im.name;
        if (containsAny(ln, { "strcmp", "stricmp", "strncmp", "wcscmp", "wcsicmp", "memcmp", "lstrcmp", "rtlcomparememory" }))
            cmpIatVAs[im.iatVA] = im.name;
    }

    auto looksLikeEarlyZeroReturn = [&](uint64_t va) -> bool {
        size_t avail = 0;
        const uint8_t* p = binary.ptrFromVA(va, avail);
        if (!p || avail < 3) return false;
        // xor eax, eax; ret  (31 C0 C3 / 33 C0 C3)
        if ((p[0] == 0x31u || p[0] == 0x33u) && p[1] == 0xC0u) {
            for (size_t k = 2; k < std::min<size_t>(avail, 16u); ++k) {
                if (p[k] == 0xC3u || p[k] == 0xC2u) return true;
            }
        }
        // mov eax, 0; ret (B8 00 00 00 00 ... C3)
        if (avail >= 6 && p[0] == 0xB8u && p[1] == 0 && p[2] == 0 && p[3] == 0 && p[4] == 0) {
            for (size_t k = 5; k < std::min<size_t>(avail, 16u); ++k) {
                if (p[k] == 0xC3u || p[k] == 0xC2u) return true;
            }
        }
        return false;
    };

    auto profileFunction = [&](const StartupFunctionSpan& span) -> FnProfile {
        FnProfile prof;
        prof.span = span;
        if (prof.span.name.empty()) prof.span.name = "sub_" + hexVa(span.address).substr(2);

        // Prefer pristine bytes when available so gates that the analyst already patched
        // (e.g., Jcc -> NOP/JMP) remain discoverable and accurately report SATISFIED.
        size_t avail = 0;
        const uint8_t* p = nullptr;
        uint64_t fnFileOff = 0;
        if (!pristineBytes.empty() && binary.vaToOffset(span.address, fnFileOff) &&
            fnFileOff < pristineBytes.size()) {
            p = pristineBytes.data() + static_cast<size_t>(fnFileOff);
            avail = pristineBytes.size() - static_cast<size_t>(fnFileOff);
        } else {
            p = binary.ptrFromVA(span.address, avail);
        }
        if (!p || avail < 2) return prof;
        const size_t limit = std::min<size_t>(avail, span.size ? std::min<size_t>(span.size, 4096u) : 512u);

        std::unordered_set<uint64_t> seenW, seenR;
        auto addWrite = [&](uint64_t va) {
            bool writable = false;
            if (isVaInData(va, &writable) && writable && seenW.insert(va).second)
                prof.stateVarsWritten.push_back(va);
        };
        auto addRead = [&](uint64_t va) {
            bool writable = false;
            if (isVaInData(va, &writable) && writable && seenR.insert(va).second)
                prof.stateVarsRead.push_back(va);
        };

        // Hash magic constants scan
        static constexpr uint32_t kHashMagics[] = {
            0x811C9DC5u, 0x01000193u, 0xEDB88320u, 0x00001505u,
            0x67452301u, 0xEFCDAB89u, 0xCC9E2D51u, 0x1B873593u,
            0x9E3779B9u, 0x6A09E667u
        };
        for (size_t i = 0; i + 4 <= limit && !prof.hasHashConstant; ++i) {
            const uint32_t v = readU32(p + i);
            for (uint32_t magic : kHashMagics) {
                if (v == magic) { prof.hasHashConstant = true; break; }
            }
        }

        uint64_t lastCmpVA = 0;
        std::string lastCmpInsn;
        bool lastCmpWasGlobal = false;
        uint64_t lastCmpGlobalVA = 0;

        for (size_t i = 0; i < limit; ++i) {
            const uint64_t va = span.address + i;
            if (is64) {
                // Indirect IAT call FF 15 disp32
                if (i + 6 <= limit && p[i] == 0xFFu && p[i + 1] == 0x15u) {
                    const uint64_t iatVA = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + readI32(p + i + 2));
                    if (hashIatVAs.count(iatVA)) prof.hasHashApi = true;
                    if (auto it = cmpIatVAs.find(iatVA); it != cmpIatVAs.end()) {
                        prof.hasCompareApi = true;
                        lastCmpVA = va;
                        lastCmpInsn = "call " + it->second;
                        lastCmpWasGlobal = false;
                        lastCmpGlobalVA = 0;
                    }
                    i += 5;
                    continue;
                }
                // Writes to [rip+disp32]
                if (i + 7 <= limit && p[i] == 0xC6u && p[i + 1] == 0x05u) {
                    addWrite(static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 2)));
                    i += 6; continue;
                }
                if (i + 10 <= limit && p[i] == 0xC7u && p[i + 1] == 0x05u) {
                    addWrite(static_cast<uint64_t>(static_cast<int64_t>(va + 10) + readI32(p + i + 2)));
                    i += 9; continue;
                }
                if (i + 11 <= limit && p[i] == 0x48u && p[i + 1] == 0xC7u && p[i + 2] == 0x05u) {
                    addWrite(static_cast<uint64_t>(static_cast<int64_t>(va + 11) + readI32(p + i + 3)));
                    i += 10; continue;
                }
                if (i + 6 <= limit && (p[i] == 0x88u || p[i] == 0x89u) && (p[i + 1] & 0xC7u) == 0x05u) {
                    addWrite(static_cast<uint64_t>(static_cast<int64_t>(va + 6) + readI32(p + i + 2)));
                    i += 5; continue;
                }
                if (i + 7 <= limit && (p[i] == 0x48u || p[i] == 0x4Cu) && p[i + 1] == 0x89u && (p[i + 2] & 0xC7u) == 0x05u) {
                    addWrite(static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 3)));
                    i += 6; continue;
                }
                // cmp [rip+disp32], imm8
                if (i + 7 <= limit && (p[i] == 0x80u || p[i] == 0x83u) && p[i + 1] == 0x3Du) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(p + i + 2));
                    addRead(memVA);
                    lastCmpVA = va;
                    lastCmpInsn = "cmp [" + hexVa(memVA) + "], " + std::to_string(p[i + 6]);
                    lastCmpWasGlobal = true;
                    lastCmpGlobalVA = memVA;
                    i += 6; continue;
                }
                // cmp [rip+disp32], imm32 (81 3D disp32 imm32)
                if (i + 10 <= limit && p[i] == 0x81u && p[i + 1] == 0x3Du) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(va + 10) + readI32(p + i + 2));
                    addRead(memVA);
                    lastCmpVA = va;
                    lastCmpInsn = "cmp dword ptr [" + hexVa(memVA) + "], " + hexVa(readU32(p + i + 6));
                    lastCmpWasGlobal = true;
                    lastCmpGlobalVA = memVA;
                    i += 9; continue;
                }
                // lea/mov/cmp/test reg, [rip+disp32]
                size_t k = i;
                if (p[k] >= 0x40u && p[k] <= 0x4Fu) ++k;
                if (k + 6 <= limit && (p[k] == 0x8Du || p[k] == 0x8Au || p[k] == 0x8Bu ||
                                       p[k] == 0x3Au || p[k] == 0x3Bu || p[k] == 0x84u || p[k] == 0x85u) &&
                    (p[k + 1] & 0xC7u) == 0x05u) {
                    const uint64_t tgt = static_cast<uint64_t>(static_cast<int64_t>(span.address + k + 6) + readI32(p + k + 2));
                    const std::string s = resolveStringAt(tgt);
                    if (!s.empty()) {
                        prof.strRefs.push_back({ va, s });
                    } else {
                        addRead(tgt);
                    }
                    if (p[k] == 0x3Au || p[k] == 0x3Bu || p[k] == 0x84u || p[k] == 0x85u) {
                        lastCmpVA = va;
                        lastCmpInsn = std::string((p[k] == 0x3Au || p[k] == 0x3Bu) ? "cmp" : "test") + " reg, [" + hexVa(tgt) + "]";
                        lastCmpWasGlobal = isVaInData(tgt);
                        lastCmpGlobalVA = lastCmpWasGlobal ? tgt : 0;
                    }
                    i = k + 5; continue;
                }
            } else {
                // x86 32-bit absolute writes/reads/string pushes
                if (i + 7 <= limit && p[i] == 0xC6u && p[i + 1] == 0x05u) {
                    addWrite(readU32(p + i + 2)); i += 6; continue;
                }
                if (i + 10 <= limit && p[i] == 0xC7u && p[i + 1] == 0x05u) {
                    addWrite(readU32(p + i + 2)); i += 9; continue;
                }
                if (i + 5 <= limit && (p[i] == 0xA2u || p[i] == 0xA3u)) {
                    addWrite(readU32(p + i + 1)); i += 4; continue;
                }
                if (i + 7 <= limit && (p[i] == 0x80u || p[i] == 0x83u) && p[i + 1] == 0x3Du) {
                    const uint64_t memVA = readU32(p + i + 2);
                    addRead(memVA);
                    lastCmpVA = va;
                    lastCmpInsn = "cmp [" + hexVa(memVA) + "], " + std::to_string(p[i + 6]);
                    lastCmpWasGlobal = true;
                    lastCmpGlobalVA = memVA;
                    i += 6; continue;
                }
                if (i + 5 <= limit && (p[i] == 0x68u || (p[i] >= 0xB8u && p[i] <= 0xBFu))) {
                    const uint64_t imm = readU32(p + i + 1);
                    const std::string s = resolveStringAt(imm);
                    if (!s.empty()) prof.strRefs.push_back({ va, s });
                    i += 4; continue;
                }
            }

            // Register-level compares/tests (x86/x64)
            if (i + 2 <= limit && (p[i] == 0x85u || p[i] == 0x39u || p[i] == 0x3Bu) && (p[i + 1] & 0xC0u) == 0xC0u) {
                lastCmpVA = va;
                lastCmpInsn = (p[i] == 0x85u) ? "test reg, reg" : "cmp reg, reg";
                lastCmpWasGlobal = false;
                lastCmpGlobalVA = 0;
                i += 1; continue;
            }
            if (i + 5 <= limit && p[i] == 0x3Du) {
                lastCmpVA = va;
                lastCmpInsn = "cmp eax, " + hexVa(readU32(p + i + 1));
                lastCmpWasGlobal = false;
                lastCmpGlobalVA = 0;
                i += 4; continue;
            }
            if (i + 3 <= limit && p[i] == 0x83u && (p[i + 1] & 0xF8u) == 0xF8u) {
                lastCmpVA = va;
                lastCmpInsn = "cmp reg, " + std::to_string(static_cast<int>(static_cast<int8_t>(p[i + 2])));
                lastCmpWasGlobal = false;
                lastCmpGlobalVA = 0;
                i += 2; continue;
            }

            // Conditional jump recording
            if (i + 2 <= limit && p[i] >= 0x70u && p[i] <= 0x7Fu) {
                const uint64_t tgt = static_cast<uint64_t>(static_cast<int64_t>(va + 2) + static_cast<int8_t>(p[i + 1]));
                LocalBranch b;
                b.gateVA = va;
                b.gateSize = 2;
                b.targetVA = tgt;
                b.fallthroughVA = va + 2;
                b.gateInsn = std::string(jccMnemonicFromOpcode(p[i] - 0x70u)) + " " + hexVa(tgt);
                if (lastCmpVA && va >= lastCmpVA && (va - lastCmpVA) <= 24) {
                    b.compareVA = lastCmpVA;
                    b.compareInsn = lastCmpInsn;
                    b.comparesGlobalState = lastCmpWasGlobal;
                    b.comparedGlobalVA = lastCmpGlobalVA;
                }
                b.targetIsEarlyZeroRet = looksLikeEarlyZeroReturn(tgt);
                b.fallIsEarlyZeroRet = looksLikeEarlyZeroReturn(b.fallthroughVA);
                prof.branches.push_back(std::move(b));
                i += 1; continue;
            }
            if (i + 6 <= limit && p[i] == 0x0Fu && p[i + 1] >= 0x80u && p[i + 1] <= 0x8Fu) {
                const uint64_t tgt = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + readI32(p + i + 2));
                LocalBranch b;
                b.gateVA = va;
                b.gateSize = 6;
                b.targetVA = tgt;
                b.fallthroughVA = va + 6;
                b.gateInsn = std::string(jccMnemonicFromOpcode(p[i + 1] - 0x80u)) + " " + hexVa(tgt);
                if (lastCmpVA && va >= lastCmpVA && (va - lastCmpVA) <= 24) {
                    b.compareVA = lastCmpVA;
                    b.compareInsn = lastCmpInsn;
                    b.comparesGlobalState = lastCmpWasGlobal;
                    b.comparedGlobalVA = lastCmpGlobalVA;
                }
                b.targetIsEarlyZeroRet = looksLikeEarlyZeroReturn(tgt);
                b.fallIsEarlyZeroRet = looksLikeEarlyZeroReturn(b.fallthroughVA);
                prof.branches.push_back(std::move(b));
                i += 5; continue;
            }
        }

        // Replace raw byte-by-byte branch guesses with decoded, instruction-aligned CFG branches
        // and CFG-reachability string outcome classification (prevents mid-instruction false branches
        // and eliminates 64-byte truncation / inverted polarity guesses).
        prof.branches.clear();
        const FunctionCfgSnapshot fnCfg = FunctionCfgSnapshot::build(
            binary, decoder, pristineBytes, span.address, span.address + limit);
        for (size_t idx = 0; idx < fnCfg.insns.size(); ++idx) {
            const auto& ins = fnCfg.insns[idx];
            if (!ins.isJcc || ins.branchTarget == 0) continue;
            // Reject loop back-edges
            if (ins.branchTarget <= ins.address && fnCfg.canReachTarget(ins.branchTarget, idx, 0)) continue;

            LocalBranch b;
            b.gateVA = ins.address;
            b.gateSize = ins.length;
            b.targetVA = ins.branchTarget;
            b.fallthroughVA = ins.nextVA;
            b.gateInsn = ins.mnemonic + (ins.operands.empty() ? "" : (" " + ins.operands));
            b.compareInsn = fnCfg.findPrecedingCompareText(idx);
            if (!b.compareInsn.empty() && idx > 0) b.compareVA = fnCfg.insns[idx - 1].address;
            b.targetIsEarlyZeroRet = looksLikeEarlyZeroReturn(b.targetVA);
            b.fallIsEarlyZeroRet = looksLikeEarlyZeroReturn(b.fallthroughVA);

            for (const auto& [refVA, txt] : prof.strRefs) {
                const size_t refIdx = fnCfg.findInsnIdx(refVA);
                if (refIdx == static_cast<size_t>(-1)) continue;
                const bool tReach = fnCfg.canReachTarget(b.targetVA, refIdx, b.gateVA);
                const bool fReach = fnCfg.canReachTarget(b.fallthroughVA, refIdx, b.gateVA);
                if (tReach == fReach) continue; // Both or neither reach this string -> not controlled by this branch
                if (tReach) {
                    if (stringLooksLikeNotStarted(txt)) { b.targetHasNotStartedStr = true; b.targetHasFailStr = true; b.evidenceStr = txt; }
                    else if (stringLooksLikePass(txt, request.passStringHint)) { b.targetHasPassStr = true; b.evidenceStr = txt; }
                    else if (stringLooksLikeFail(txt, request.failStringHint)) { b.targetHasFailStr = true; b.evidenceStr = txt; }
                }
                if (fReach) {
                    if (stringLooksLikeNotStarted(txt)) { b.fallHasNotStartedStr = true; b.fallHasFailStr = true; if (b.evidenceStr.empty()) b.evidenceStr = txt; }
                    else if (stringLooksLikePass(txt, request.passStringHint)) { b.fallHasPassStr = true; if (b.evidenceStr.empty()) b.evidenceStr = txt; }
                    else if (stringLooksLikeFail(txt, request.failStringHint)) { b.fallHasFailStr = true; if (b.evidenceStr.empty()) b.evidenceStr = txt; }
                }
            }
            prof.branches.push_back(std::move(b));
        }
        return prof;
    };

    auto populateDiscoveryFromBranch = [&](CrackmeGateDiscovery& dst, const FnProfile& prof, const LocalBranch& b, const std::string& evidence) {
        dst.found = true;
        dst.functionVA = prof.span.address;
        dst.functionName = prof.span.name;
        dst.compareVA = b.compareVA;
        dst.compareInsn = b.compareInsn;
        dst.gateVA = b.gateVA;
        dst.gateSize = b.gateSize;
        dst.gateInsn = b.gateInsn;
        dst.hasStatefulSideEffects = !prof.stateVarsWritten.empty();
        dst.stateVarsWritten = prof.stateVarsWritten;
        dst.stateVarsRead = prof.stateVarsRead;
        dst.matchedEvidence = evidence;

        bool jumpsToPass = false;
        if (b.targetHasPassStr && !b.fallHasPassStr) jumpsToPass = true;
        else if (b.fallHasPassStr && !b.targetHasPassStr) jumpsToPass = false;
        else if (b.fallHasFailStr && !b.targetHasFailStr) jumpsToPass = true;
        else if (b.targetHasFailStr && !b.fallHasFailStr) jumpsToPass = false;
        else if (b.fallIsEarlyZeroRet && !b.targetIsEarlyZeroRet) jumpsToPass = true;
        else if (b.targetIsEarlyZeroRet && !b.fallIsEarlyZeroRet) jumpsToPass = false;
        else jumpsToPass = false; // Default conservative: most C checks jump over the pass block on failure.

        dst.gateJumpsToPass = jumpsToPass;
        dst.passTargetVA = jumpsToPass ? b.targetVA : b.fallthroughVA;
        dst.failTargetVA = jumpsToPass ? b.fallthroughVA : b.targetVA;
    };

    // Profile prioritized non-CRT / string-referencing / hinted functions (up to 384) instead
    // of blindly truncating to the first 192 low-VA functions (which are usually CRT stubs).
    std::vector<FnProfile> profiles;
    std::unordered_set<uint64_t> profiledVAs;
    std::vector<uint64_t> hintCodeVAs;
    auto addHintFunc = [&](uint64_t hintVA) {
        if (hintVA == 0) return;
        uint64_t codeVA = hintVA;
        if (isVaInData(hintVA)) {
            const auto refs = findCodeRefsToDataVA(binary, hintVA, 4);
            if (!refs.empty()) codeVA = refs.front();
            else return;
        }
        hintCodeVAs.push_back(codeVA);
        const auto sp = findSpanForVA(codeVA);
        if (profiledVAs.insert(sp.address).second)
            profiles.push_back(profileFunction(sp));
    };
    addHintFunc(request.loginHintVA);
    addHintFunc(request.hashStageHintVA);
    addHintFunc(request.compareGateHintVA);

    const auto prioritizedFns = prioritizeCandidateFunctions(binary, sortedFuncs, strings, 384u, hintCodeVAs);
    for (const auto& fn : prioritizedFns) {
        if (profiles.size() >= 384u) break;
        if (profiledVAs.insert(fn.address).second)
            profiles.push_back(profileFunction(fn));
    }

    auto findProfileByVA = [&](uint64_t fnVA) -> const FnProfile* {
        for (const auto& pr : profiles) {
            const uint64_t end = pr.span.address + (pr.span.size ? pr.span.size : 512u);
            if (fnVA >= pr.span.address && fnVA < end) return &pr;
        }
        return nullptr;
    };

    // 1. Discover Stage 1: Upstream Entry / Prerequisite Gate (e.g. login, init, license, setup)
    if (request.loginHintVA != 0) {
        if (isVaInData(request.loginHintVA)) {
            const auto routes = FindGatesRoutingToString(binary, decoder, request.loginHintVA, functions, {}, {}, pristineBytes);
            if (!routes.empty()) {
                const auto& rt = routes.front();
                report.loginGate.found = true;
                report.loginGate.functionVA = rt.gateFunctionVA;
                report.loginGate.functionName = rt.gateFunctionName;
                report.loginGate.gateVA = rt.gateVA;
                report.loginGate.gateSize = rt.gateSize;
                report.loginGate.gateInsn = rt.gateInsn;
                report.loginGate.compareInsn = rt.compareInsn;
                report.loginGate.gateJumpsToPass = stringLooksLikeFail(rt.stringText, request.failStringHint)
                    ? !rt.gateJumpsToString : rt.gateJumpsToString;
                report.loginGate.matchedEvidence = "User Stage 1 string hint \"" + rt.stringText + "\"";
                if (const FnProfile* pr = findProfileByVA(rt.gateFunctionVA)) {
                    report.loginGate.hasStatefulSideEffects = !pr->stateVarsWritten.empty();
                    report.loginGate.stateVarsWritten = pr->stateVarsWritten;
                    report.loginGate.stateVarsRead = pr->stateVarsRead;
                }
            }
        } else if (const FnProfile* pr = findProfileByVA(request.loginHintVA)) {
            const LocalBranch* chosen = nullptr;
            for (const auto& b : pr->branches) {
                if (b.gateVA == request.loginHintVA) { chosen = &b; break; }
            }
            if (!chosen) {
                for (const auto& b : pr->branches) {
                    if (b.targetHasPassStr || b.targetHasFailStr || b.fallHasPassStr || b.fallHasFailStr ||
                        b.targetIsEarlyZeroRet || b.fallIsEarlyZeroRet) {
                        chosen = &b;
                        break;
                    }
                }
            }
            if (!chosen && !pr->branches.empty()) chosen = &pr->branches.front();
            if (chosen) {
                populateDiscoveryFromBranch(report.loginGate, *pr, *chosen, "User-specified Stage 1 hint " + hexVa(request.loginHintVA));
            } else {
                report.loginGate.found = true;
                report.loginGate.functionVA = pr->span.address;
                report.loginGate.functionName = pr->span.name;
                report.loginGate.hasStatefulSideEffects = !pr->stateVarsWritten.empty();
                report.loginGate.stateVarsWritten = pr->stateVarsWritten;
                report.loginGate.matchedEvidence = "User-specified Stage 1 function " + pr->span.name;
            }
        }
    } else {
        // Track global state variables that are read by at least one other non-CRT function so we can
        // score state-producing upstream gates without picking random CRT startup stubs.
        std::unordered_set<uint64_t> allReadGlobals;
        for (const auto& pr : profiles) {
            if (looksLikeCrtOrBoilerplateFnName(pr.span.name)) continue;
            for (uint64_t rv : pr.stateVarsRead) allReadGlobals.insert(rv);
        }

        int bestScore = 0;
        const FnProfile* bestProf = nullptr;
        const LocalBranch* bestBranch = nullptr;
        std::string bestEv;
        for (const auto& pr : profiles) {
            if (looksLikeCrtOrBoilerplateFnName(pr.span.name)) continue;
            int score = 0;
            bool hasDomainEvidence = false;
            std::string ev;
            const std::string ln = toLower(pr.span.name);
            if (containsAny(ln, { "login", "signin", "sign_in", "auth", "session", "stage1", "page1", "step1",
                                  "enter_user", "init_", "_init", "setup", "bootstrap", "unlock", "activate", "license" })) {
                score += 115;
                hasDomainEvidence = true;
                ev = "Function name `" + pr.span.name + "`";
            }
            if (containsAny(ln, { "hash", "digest", "crc", "sha", "md5", "worker", "stage2", "page2", "step2", "decrypt" }) &&
                !containsAny(ln, { "login", "init", "setup", "start" })) {
                score -= 50;
            }
            for (const auto& [cva, txt] : pr.strRefs) {
                const std::string lt = toLower(txt);
                if (containsAny(lt, { "login", "sign in", "password", "welcome", "logged in", "invalid user",
                                      "license", "activate", "step 1", "stage 1", "initialize" })) {
                    score += 75;
                    hasDomainEvidence = true;
                    if (ev.empty()) ev = "References string \"" + txt + "\"";
                }
            }
            bool writesSharedState = false;
            for (uint64_t wv : pr.stateVarsWritten) {
                if (allReadGlobals.count(wv)) { writesSharedState = true; break; }
            }
            if (writesSharedState) {
                score += 80;
                if (ev.empty()) ev = "Initializes shared state read by downstream stage";
            } else if (!pr.stateVarsWritten.empty()) {
                score += 35;
            }

            const LocalBranch* evidenceBranch = nullptr;
            for (const auto& b : pr.branches) {
                if (b.targetHasPassStr || b.targetHasFailStr || b.fallHasPassStr || b.fallHasFailStr ||
                    b.targetIsEarlyZeroRet || b.fallIsEarlyZeroRet) {
                    evidenceBranch = &b;
                    hasDomainEvidence = true;
                    break;
                }
            }
            if (evidenceBranch) score += 45;
            else if (!pr.branches.empty()) score += 15;

            // Require real evidence (name, string, evidence-bearing branch, or shared state written
            // for another non-CRT function) so arbitrary stubs are never patched blindly.
            if (!hasDomainEvidence && !writesSharedState) continue;

            const LocalBranch* chosenBranch =
                evidenceBranch ? evidenceBranch : (!pr.branches.empty() ? &pr.branches.front() : nullptr);

            if (score > bestScore) {
                bestScore = score;
                bestProf = &pr;
                bestBranch = chosenBranch;
                bestEv = ev;
            }
        }
        if (bestProf && bestScore >= 75) {
            if (bestBranch) {
                populateDiscoveryFromBranch(report.loginGate, *bestProf, *bestBranch, bestEv);
            } else {
                report.loginGate.found = true;
                report.loginGate.functionVA = bestProf->span.address;
                report.loginGate.functionName = bestProf->span.name;
                report.loginGate.hasStatefulSideEffects = !bestProf->stateVarsWritten.empty();
                report.loginGate.stateVarsWritten = bestProf->stateVarsWritten;
                report.loginGate.matchedEvidence = bestEv;
            }
        }
    }

    // 2. Discover Stage 2: Dependent Stage / Required Function That Must Start
    // (e.g., username hashing, payload decryption, worker engine, key derivation, or any
    // function guarded by an upstream state flag or unstarted-stage check).
    std::unordered_set<uint64_t> loginWrittenVars(
        report.loginGate.stateVarsWritten.begin(), report.loginGate.stateVarsWritten.end());

    if (request.hashStageHintVA != 0) {
        uint64_t codeVA = request.hashStageHintVA;
        if (isVaInData(request.hashStageHintVA)) {
            const auto refs = findCodeRefsToDataVA(binary, request.hashStageHintVA, 4);
            if (!refs.empty()) codeVA = refs.front();
        }
        const FnProfile* pr = findProfileByVA(codeVA);
        const StartupFunctionSpan sp = pr ? pr->span : findSpanForVA(codeVA);
        report.hashStage.found = true;
        report.hashStage.functionVA = sp.address;
        report.hashStage.functionName = sp.name.empty() ? ("sub_" + hexVa(sp.address).substr(2)) : sp.name;
        if (pr) {
            report.hashStage.stateVarsRead = pr->stateVarsRead;
            report.hashStage.stateVarsWritten = pr->stateVarsWritten;
            report.hashStage.hasStatefulSideEffects = !pr->stateVarsWritten.empty();
        }
        report.hashStage.matchedEvidence = "User-specified Stage 2 target " + hexVa(request.hashStageHintVA);
    } else {
        int bestScore = 0;
        const FnProfile* bestProf = nullptr;
        std::string bestEv;
        for (const auto& pr : profiles) {
            if (looksLikeCrtOrBoilerplateFnName(pr.span.name)) continue;
            int score = 0;
            std::string ev;
            const std::string ln = toLower(pr.span.name);
            if (containsAny(ln, { "hash", "username", "digest", "checksum", "fnv", "djb2", "crc", "sha", "md5", "murmur",
                                  "keygen", "stage2", "page2", "step2", "worker", "engine", "decrypt", "decode", "derive",
                                  "compute", "process", "pipeline", "verify", "validate", "handler" })) {
                score += 115;
                ev = "Function name `" + pr.span.name + "`";
            }
            if (pr.hasHashConstant) {
                score += 105;
                if (ev.empty()) ev = "Contains recognized algorithm/hash constant";
            }
            if (pr.hasHashApi) {
                score += 105;
                if (ev.empty()) ev = "Calls OS crypto/hash API";
            }
            for (const auto& [cva, txt] : pr.strRefs) {
                const std::string lt = toLower(txt);
                if (stringLooksLikeNotStarted(txt)) {
                    score += 110;
                    if (ev.empty()) ev = "References unstarted-stage string \"" + txt + "\"";
                } else if (containsAny(lt, { "hash", "username", "digest", "serial", "token",
                                             "decrypt", "worker", "stage 2", "step 2", "payload" })) {
                    score += 65;
                    if (ev.empty()) ev = "References string \"" + txt + "\"";
                }
            }
            for (uint64_t rv : pr.stateVarsRead) {
                if (loginWrittenVars.count(rv)) {
                    score += 110;
                    if (ev.empty()) ev = "Reads upstream-initialized state " + hexVa(rv);
                    break;
                }
            }
            if (report.loginGate.found && pr.span.address == report.loginGate.functionVA) score -= 55;
            if (score > bestScore) {
                bestScore = score;
                bestProf = &pr;
                bestEv = ev;
            }
        }
        if (bestProf && bestScore >= 65) {
            report.hashStage.found = true;
            report.hashStage.functionVA = bestProf->span.address;
            report.hashStage.functionName = bestProf->span.name;
            report.hashStage.stateVarsRead = bestProf->stateVarsRead;
            report.hashStage.stateVarsWritten = bestProf->stateVarsWritten;
            report.hashStage.hasStatefulSideEffects = !bestProf->stateVarsWritten.empty();
            report.hashStage.matchedEvidence = bestEv;
        }
    }

    // Diagnose upstream prerequisites and active-patch conflicts for Stage 2.
    if (report.hashStage.found) {
        report.hashStageDiagnosis = DiagnoseUnstartedFunctionPrerequisites(
            binary, decoder, report.hashStage.functionVA, pristineBytes, functions, strings);

        // If Stage 1 wasn't discovered by name/string yet, promote the primary upstream
        // state-writer or caller-start-gate function that initializes/starts Stage 2.
        if (!report.loginGate.found) {
            for (const auto& dep : report.hashStageDiagnosis.stateDependencies) {
                for (const auto& w : dep.writers) {
                    if (w.isEnablingWrite && w.functionVA && w.functionVA != report.hashStage.functionVA) {
                        report.loginGate.found = true;
                        report.loginGate.functionVA = w.functionVA;
                        report.loginGate.functionName = w.functionName;
                        report.loginGate.hasStatefulSideEffects = true;
                        report.loginGate.stateVarsWritten.push_back(dep.stateVarVA);
                        if (w.hasEnablerGate) {
                            report.loginGate.gateVA = w.enablerGateVA;
                            report.loginGate.gateSize = w.enablerGateSize;
                            report.loginGate.gateInsn = w.enablerGateInsn;
                            report.loginGate.gateJumpsToPass = w.enablerGateJumpsToAccept;
                        }
                        report.loginGate.matchedEvidence =
                            "Upstream initializer writing state " + hexVa(dep.stateVarVA) + " required by " + report.hashStage.functionName;
                        break;
                    }
                }
                if (report.loginGate.found) break;
            }
        }
        if (!report.loginGate.found) {
            for (const auto& cg : report.hashStageDiagnosis.callerStartGates) {
                if (cg.functionVA && cg.functionVA != report.hashStage.functionVA) {
                    report.loginGate.found = true;
                    report.loginGate.functionVA = cg.functionVA;
                    report.loginGate.functionName = cg.functionName;
                    if (cg.hasEnablerGate) {
                        report.loginGate.gateVA = cg.enablerGateVA;
                        report.loginGate.gateSize = cg.enablerGateSize;
                        report.loginGate.gateInsn = cg.enablerGateInsn;
                        report.loginGate.gateJumpsToPass = cg.enablerGateJumpsToAccept;
                    }
                    report.loginGate.matchedEvidence =
                        "Upstream caller/starter gate for " + report.hashStage.functionName;
                    break;
                }
            }
        }
    }

    // 3. Discover Final Username-Hash / Login Comparison Gate
    if (request.compareGateHintVA != 0) {
        if (isVaInData(request.compareGateHintVA)) {
            const auto routes = FindGatesRoutingToString(
                binary, decoder, request.compareGateHintVA, functions, {}, {}, pristineBytes);
            if (!routes.empty()) {
                const auto& rt = routes.front();
                report.compareGate.found = true;
                report.compareGate.functionVA = rt.gateFunctionVA;
                report.compareGate.functionName = rt.gateFunctionName;
                report.compareGate.gateVA = rt.gateVA;
                report.compareGate.gateSize = rt.gateSize;
                report.compareGate.gateInsn = rt.gateInsn;
                report.compareGate.compareInsn = rt.compareInsn;
                const bool isFailStr = stringLooksLikeFail(rt.stringText, request.failStringHint) &&
                                       !stringLooksLikePass(rt.stringText, request.passStringHint);
                report.compareGate.gateJumpsToPass = isFailStr ? !rt.gateJumpsToString : rt.gateJumpsToString;
                report.compareGate.matchedEvidence = "User comparison string hint \"" + rt.stringText + "\"";
            }
        } else if (const FnProfile* pr = findProfileByVA(request.compareGateHintVA)) {
            const LocalBranch* chosen = nullptr;
            for (const auto& b : pr->branches) {
                if (b.gateVA == request.compareGateHintVA) { chosen = &b; break; }
            }
            if (!chosen) {
                for (auto it = pr->branches.rbegin(); it != pr->branches.rend(); ++it) {
                    if (!it->targetHasNotStartedStr && !it->fallHasNotStartedStr) { chosen = &(*it); break; }
                }
            }
            if (!chosen && !pr->branches.empty()) chosen = &pr->branches.back();
            if (chosen) {
                populateDiscoveryFromBranch(report.compareGate, *pr, *chosen, "User-specified comparison hint " + hexVa(request.compareGateHintVA));
            }
        }
    } else {
        int bestScore = 0;
        const FnProfile* bestProf = nullptr;
        const LocalBranch* bestBranch = nullptr;
        std::string bestEv;

        for (const auto& pr : profiles) {
            if (looksLikeCrtOrBoilerplateFnName(pr.span.name)) continue;
            const bool isHashFn = report.hashStage.found && pr.span.address == report.hashStage.functionVA;
            const bool isLoginFn = report.loginGate.found && pr.span.address == report.loginGate.functionVA;
            for (const auto& b : pr.branches) {
                if (b.targetHasNotStartedStr || b.fallHasNotStartedStr) continue; // Readiness guard, not final pass compare!
                if (report.loginGate.found && b.gateVA == report.loginGate.gateVA && pr.branches.size() > 1) continue;

                int score = 0;
                std::string ev;
                if (isHashFn) score += 90;
                if (pr.hasCompareApi || pr.hasHashConstant || pr.hasHashApi) score += 50;
                if (b.targetHasPassStr || b.fallHasPassStr) {
                    score += 120;
                    ev = "Routes to pass string \"" + b.evidenceStr + "\"";
                }
                if (b.targetHasFailStr || b.fallHasFailStr) {
                    score += 85;
                    if (ev.empty()) ev = "Branches around fail string \"" + b.evidenceStr + "\"";
                }
                if (!b.compareInsn.empty() && !b.comparesGlobalState) {
                    score += 55;
                    if (ev.empty()) ev = "Follows `" + b.compareInsn + "` in " + pr.span.name;
                } else if (!b.compareInsn.empty()) {
                    score += 25;
                    if (ev.empty()) ev = "Follows `" + b.compareInsn + "` in " + pr.span.name;
                }
                if (isLoginFn && !isHashFn) score -= 35;

                if (score > bestScore) {
                    bestScore = score;
                    bestProf = &pr;
                    bestBranch = &b;
                    bestEv = ev;
                }
            }
        }
        if (bestProf && bestBranch && bestScore >= 70) {
            populateDiscoveryFromBranch(report.compareGate, *bestProf, *bestBranch, bestEv);
        }
    }

    // 4. Generate Ordered, Byte-Verified Safe Patch Plan
    std::unordered_set<uint64_t> emittedTargetVAs;
    int nextOrder = 1;

    // 4a. Revert active conflicting patches that skip upstream login/hash initialization
    if (report.hashStageDiagnosis.hasActivePatchConflict && !pristineBytes.empty()) {
        const auto& curBytes = binary.bytes();
        const size_t maxBytes = std::min(curBytes.size(), pristineBytes.size());
        for (const auto& dep : report.hashStageDiagnosis.stateDependencies) {
            if (!dep.bypassedByActivePatch || dep.conflictingPatchVA == 0) continue;
            if (!emittedTargetVAs.insert(dep.conflictingPatchVA).second) continue;

            uint64_t off = 0;
            if (!binary.vaToOffset(dep.conflictingPatchVA, off) || off >= maxBytes) continue;
            size_t len = 0;
            while (off + len < maxBytes && len < 32u && curBytes[off + len] != pristineBytes[off + len]) {
                ++len;
            }
            if (len == 0) continue;

            CrackmePatchStep step;
            step.order = nextOrder++;
            step.role = CrackmePatchStepRole::RevertConflictingPatch;
            step.safeDefault = true;
            step.alreadySatisfied = false;
            step.targetVA = dep.conflictingPatchVA;
            step.functionVA = dep.writers.empty() ? dep.conflictingPatchVA : dep.writers.front().functionVA;
            step.functionName = dep.writers.empty() ? ("sub_" + hexVa(dep.conflictingPatchVA).substr(2)) : dep.writers.front().functionName;
            step.title = "Revert premature patch blocking " + hexVa(dep.stateVarVA) + " initialization";
            step.rationale = dep.conflictDetail + " Restoring pristine bytes lets login/init populate the state required by " + report.hashStage.functionName + ".";
            step.origBytes.assign(curBytes.begin() + static_cast<std::ptrdiff_t>(off),
                                  curBytes.begin() + static_cast<std::ptrdiff_t>(off + len));
            step.patchedBytes.assign(pristineBytes.begin() + static_cast<std::ptrdiff_t>(off),
                                     pristineBytes.begin() + static_cast<std::ptrdiff_t>(off + len));
            step.originalInsn = "active conflicting edit (" + std::to_string(len) + " B)";
            step.patchedInsn = "restore pristine bytes (" + std::to_string(len) + " B)";
            report.patchSteps.push_back(std::move(step));
            report.warnings.push_back(dep.conflictDetail);
        }
    }

    auto tryEmitBranchStep = [&](CrackmePatchStepRole role,
                                 uint64_t gateVA,
                                 uint64_t fnVA,
                                 const std::string& fnName,
                                 bool forceTaken,
                                 const std::string& title,
                                 const std::string& rationale,
                                 const std::vector<std::string>& preservedEffects) {
        if (gateVA == 0 || !emittedTargetVAs.insert(gateVA).second) return;
        CrackmePatchStep step;
        step.order = nextOrder++;
        step.role = role;
        step.targetVA = gateVA;
        step.functionVA = fnVA;
        step.functionName = fnName;
        step.title = title;
        step.rationale = rationale;
        step.preservedSideEffects = preservedEffects;
        if (!buildBranchGatePatchBytes(binary, decoder, gateVA, forceTaken,
                                       step.origBytes, step.patchedBytes,
                                       step.originalInsn, step.patchedInsn,
                                       step.alreadySatisfied)) {
            return;
        }
        step.safeDefault = !step.alreadySatisfied;
        report.patchSteps.push_back(std::move(step));
    };

    // 4a-bis. Scan null-pointer singleton crash risks FIRST so proven crash-bypass reverts
    //         and verified upstream-init fixes (NULLPTR FIX) take priority over generic stage
    //         heuristics and cannot be hidden or inverted by duplicate target VAs.
    report.nullptrFindings = ScanNullPointerCrashRisks(binary, decoder, pristineBytes, functions, strings);
    for (const auto& nf : report.nullptrFindings) {
        if (nf.bypassAlreadyPatched && !pristineBytes.empty() && nf.checkGateVA != 0 &&
            nf.checkGateSize > 0 && emittedTargetVAs.insert(nf.checkGateVA).second) {
            uint64_t off = 0;
            if (binary.vaToOffset(nf.checkGateVA, off) &&
                off + nf.checkGateSize <= binary.bytes().size() &&
                off + nf.checkGateSize <= pristineBytes.size()) {
                CrackmePatchStep step;
                step.order = nextOrder++;
                step.role = CrackmePatchStepRole::RevertConflictingPatch;
                step.safeDefault = true;
                step.alreadySatisfied = false;
                step.targetVA = nf.checkGateVA;
                step.functionVA = nf.functionVA;
                step.functionName = nf.functionName;
                step.title = "Revert crash-inducing nullptr bypass in " + nf.functionName;
                step.rationale = nf.diagnosis + " " + nf.remediation;
                step.origBytes.assign(binary.bytes().begin() + static_cast<ptrdiff_t>(off),
                                      binary.bytes().begin() + static_cast<ptrdiff_t>(off + nf.checkGateSize));
                step.patchedBytes.assign(pristineBytes.begin() + static_cast<ptrdiff_t>(off),
                                         pristineBytes.begin() + static_cast<ptrdiff_t>(off + nf.checkGateSize));
                step.originalInsn = "patched null-guard (" + hexVa(nf.checkGateVA) + ")";
                step.patchedInsn = "restore pristine null-guard";
                step.preservedSideEffects.push_back("Prevents immediate NULL dereference crash on " +
                    (nf.testedPointerVA ? hexVa(nf.testedPointerVA) : std::string("checked pointer")));
                report.patchSteps.push_back(std::move(step));
            }
        }
        if (nf.hasActivePatchConflict && nf.conflictPatchVA != 0 && !pristineBytes.empty() &&
            emittedTargetVAs.insert(nf.conflictPatchVA).second) {
            uint64_t off = 0;
            if (binary.vaToOffset(nf.conflictPatchVA, off) &&
                off < binary.bytes().size() && off < pristineBytes.size()) {
                size_t diffLen = 0;
                while (off + diffLen < binary.bytes().size() &&
                       off + diffLen < pristineBytes.size() &&
                       diffLen < 16u &&
                       binary.bytes()[static_cast<size_t>(off + diffLen)] !=
                       pristineBytes[static_cast<size_t>(off + diffLen)]) {
                    ++diffLen;
                }
                if (diffLen > 0) {
                    CrackmePatchStep step;
                    step.order = nextOrder++;
                    step.role = CrackmePatchStepRole::RevertConflictingPatch;
                    step.safeDefault = true;
                    step.alreadySatisfied = false;
                    step.targetVA = nf.conflictPatchVA;
                    step.functionVA = nf.upstreamInitFnVA;
                    step.functionName = nf.upstreamInitFnName;
                    step.title = "Revert upstream patch blocking " + nf.upstreamInitFnName;
                    step.rationale = "Active patch at " + hexVa(nf.conflictPatchVA) +
                        " prevents singleton pointer " + hexVa(nf.testedPointerVA) +
                        " from initializing, triggering \"" + nf.stringText + "\" / nullptr crash.";
                    step.origBytes.assign(binary.bytes().begin() + static_cast<ptrdiff_t>(off),
                                          binary.bytes().begin() + static_cast<ptrdiff_t>(off + diffLen));
                    step.patchedBytes.assign(pristineBytes.begin() + static_cast<ptrdiff_t>(off),
                                             pristineBytes.begin() + static_cast<ptrdiff_t>(off + diffLen));
                    step.originalInsn = "conflicting patch @ " + hexVa(nf.conflictPatchVA);
                    step.patchedInsn = "restore pristine upstream bytes";
                    step.preservedSideEffects.push_back("Restores initialization path for " + nf.upstreamInitFnName);
                    report.patchSteps.push_back(std::move(step));
                }
            }
        }
        if (nf.upstreamGateVA != 0 && !nf.upstreamPatchedBytes.empty() &&
            nf.upstreamOrigBytes.size() == nf.upstreamPatchedBytes.size() &&
            emittedTargetVAs.insert(nf.upstreamGateVA).second) {
            uint64_t off = 0;
            bool alreadyPatched = false;
            if (binary.vaToOffset(nf.upstreamGateVA, off) &&
                off + nf.upstreamPatchedBytes.size() <= binary.bytes().size()) {
                alreadyPatched = std::equal(
                    nf.upstreamPatchedBytes.begin(), nf.upstreamPatchedBytes.end(),
                    binary.bytes().begin() + static_cast<ptrdiff_t>(off));
            }
            CrackmePatchStep step;
            step.order = nextOrder++;
            step.role = CrackmePatchStepRole::FixNullDerefUpstreamInit;
            step.safeDefault = !alreadyPatched;
            step.alreadySatisfied = alreadyPatched;
            step.targetVA = nf.upstreamGateVA;
            step.functionVA = nf.upstreamInitFnVA;
            step.functionName = nf.upstreamInitFnName;
            step.title = "Fix nullptr crash via upstream init (" + nf.upstreamInitFnName + ")";
            step.rationale = nf.diagnosis + " " + nf.remediation;
            step.originalInsn = "upstream gate @ " + hexVa(nf.upstreamGateVA);
            step.patchedInsn = nf.upstreamFixSummary.empty()
                ? "force upstream initializer to run"
                : nf.upstreamFixSummary;
            step.origBytes = nf.upstreamOrigBytes;
            step.patchedBytes = nf.upstreamPatchedBytes;
            if (nf.testedPointerVA != 0) {
                step.preservedSideEffects.push_back("Initializes pointer " + hexVa(nf.testedPointerVA) +
                    " so " + nf.functionName + " never dereferences NULL");
            }
            report.patchSteps.push_back(std::move(step));
        }
    }

    // 4b. Preserve upstream setup writes and bypass only the Stage 1 decision gate
    if (report.loginGate.found && report.loginGate.gateVA != 0 &&
        report.loginGate.gateVA != report.compareGate.gateVA) {
        std::vector<std::string> preserved;
        for (uint64_t sv : report.loginGate.stateVarsWritten) {
            preserved.push_back("Preserves state write to " + hexVa(sv) + " inside " + report.loginGate.functionName);
        }
        std::string rat = "Branch-only bypass at " + hexVa(report.loginGate.gateVA) +
                          " (" + report.loginGate.gateInsn + ") so Stage 1 proceeds without skipping upstream initialization.";
        if (!preserved.empty()) {
            rat += " Unlike `mov eax, 1; ret`, this preserves " + std::to_string(preserved.size()) +
                   " global state write(s) required before `" +
                   (report.hashStage.found ? report.hashStage.functionName : std::string("the next stage")) + "` can run.";
        }
        tryEmitBranchStep(
            CrackmePatchStepRole::PreserveLoginAndBypassGate,
            report.loginGate.gateVA,
            report.loginGate.functionVA,
            report.loginGate.functionName,
            report.loginGate.gateJumpsToPass,
            "Bypass upstream gate in " + report.loginGate.functionName + " (preserving setup)",
            rat,
            preserved);
    }

    // 4c. Enable upstream state writers and caller/callback starters for the required Stage 2 function
    if (report.hashStageDiagnosis.valid) {
        for (const auto& dep : report.hashStageDiagnosis.stateDependencies) {
            for (const auto& w : dep.writers) {
                if (!w.isEnablingWrite || !w.hasEnablerGate || w.enablerGateVA == 0) continue;
                tryEmitBranchStep(
                    CrackmePatchStepRole::EnableHashStageStart,
                    w.enablerGateVA,
                    w.functionVA,
                    w.functionName,
                    w.enablerGateJumpsToAccept,
                    "Enable state initializer for " + hexVa(dep.stateVarVA) + " (" + w.functionName + ")",
                    "Ensures `" + w.instructionText + "` @ " + hexVa(w.writeVA) +
                        " executes before `" + report.hashStage.functionName + "` checks " + hexVa(dep.stateVarVA) + ".",
                    { "Initializes " + hexVa(dep.stateVarVA) + " via " + w.instructionText });
                break;
            }
        }
        for (const auto& cg : report.hashStageDiagnosis.callerStartGates) {
            if (!cg.hasEnablerGate || cg.enablerGateVA == 0) continue;
            tryEmitBranchStep(
                CrackmePatchStepRole::EnableHashStageStart,
                cg.enablerGateVA,
                cg.functionVA,
                cg.functionName,
                cg.enablerGateJumpsToAccept,
                "Enable starter gate for " + report.hashStage.functionName + " (" + cg.functionName + ")",
                "Forces control flow through `" + cg.instructionText + "` @ " + hexVa(cg.writeVA) +
                    " so `" + report.hashStage.functionName + "` actually starts.",
                { "Reaches starter " + cg.instructionText });
        }
    }

    // 4d. Bypass the Stage 3 final comparison / pass gate (and any sibling pass/fail gates in the same validator)
    if (report.compareGate.found && report.compareGate.gateVA != 0) {
        std::string rat = "Redirects final decision branch `" + report.compareGate.gateInsn + "` @ " +
                          hexVa(report.compareGate.gateVA) + " to pass target " + hexVa(report.compareGate.passTargetVA) + ".";
        if (!report.compareGate.compareInsn.empty()) {
            rat += " Comparison site: `" + report.compareGate.compareInsn + "`.";
        }
        if (!report.compareGate.matchedEvidence.empty()) {
            rat += " Evidence: " + report.compareGate.matchedEvidence + ".";
        }
        tryEmitBranchStep(
            CrackmePatchStepRole::ForceHashComparePass,
            report.compareGate.gateVA,
            report.compareGate.functionVA,
            report.compareGate.functionName,
            report.compareGate.gateJumpsToPass,
            "Pass final decision gate in " + report.compareGate.functionName,
            rat,
            {});

        // If the validator has multiple sequential pass/fail checks (e.g. length + format + hash),
        // emit sibling comparison gates so bypassing only one check does not immediately fail on the next.
        size_t siblingAdded = 0;
        if (request.compareGateHintVA != 0 && isVaInData(request.compareGateHintVA)) {
            const auto routes = FindGatesRoutingToString(
                binary, decoder, request.compareGateHintVA, functions, {}, {}, pristineBytes);
            for (const auto& rt : routes) {
                if (siblingAdded >= 6u) break;
                if (rt.gateVA == 0 || !rt.cfgVerified || rt.gateVA == report.compareGate.gateVA) continue;
                const bool isFailStr = stringLooksLikeFail(rt.stringText, request.failStringHint) &&
                                       !stringLooksLikePass(rt.stringText, request.passStringHint);
                const bool forceTaken = isFailStr ? !rt.gateJumpsToString : rt.gateJumpsToString;
                tryEmitBranchStep(
                    CrackmePatchStepRole::ForceHashComparePass,
                    rt.gateVA,
                    rt.gateFunctionVA,
                    rt.gateFunctionName,
                    forceTaken,
                    "Pass sibling decision gate in " + rt.gateFunctionName,
                    "Sibling CFG-verified branch `" + rt.gateInsn + "` @ " + hexVa(rt.gateVA) +
                        " also routes to \"" + rt.stringText + "\" and must be patched with the primary gate.",
                    {});
                ++siblingAdded;
            }
        } else if (const FnProfile* cmpProf = findProfileByVA(report.compareGate.functionVA)) {
            for (const auto& sb : cmpProf->branches) {
                if (siblingAdded >= 6u) break;
                if (sb.gateVA == 0 || sb.gateVA == report.compareGate.gateVA) continue;
                if (sb.targetHasNotStartedStr || sb.fallHasNotStartedStr) continue;
                const bool hasClearPolarity =
                    (sb.targetHasPassStr != sb.fallHasPassStr) ||
                    (sb.targetHasFailStr != sb.fallHasFailStr);
                if (!hasClearPolarity) continue;
                bool forceTaken = false;
                if (sb.targetHasPassStr && !sb.fallHasPassStr) forceTaken = true;
                else if (sb.fallHasPassStr && !sb.targetHasPassStr) forceTaken = false;
                else if (sb.targetHasFailStr && !sb.fallHasFailStr) forceTaken = false;
                else forceTaken = true;
                tryEmitBranchStep(
                    CrackmePatchStepRole::ForceHashComparePass,
                    sb.gateVA,
                    cmpProf->span.address,
                    cmpProf->span.name,
                    forceTaken,
                    "Pass sibling check in " + cmpProf->span.name,
                    "Sibling CFG-verified pass/fail branch `" + sb.gateInsn + "` @ " + hexVa(sb.gateVA) +
                        (sb.evidenceStr.empty() ? std::string() : (" (" + sb.evidenceStr + ")")) +
                        " in the same validator function.",
                    {});
                ++siblingAdded;
            }
        }
    }

    report.valid = report.loginGate.found || report.hashStage.found || report.compareGate.found ||
                   !report.patchSteps.empty() || !report.nullptrFindings.empty();

    if (!report.valid) {
        report.summary = "No multi-stage prerequisite chain auto-matched — set a Stage 1 (Upstream Gate), Stage 2 (Required Function), or Stage 3 (Final Gate) VA/string hint above and click Auto-Detect.";
        return report;
    }

    {
        std::ostringstream os;
        os << "Multi-Stage Gate Plan: ";
        os << (report.loginGate.found ? ("Upstream=" + report.loginGate.functionName) : "Upstream=not set") << " -> ";
        os << (report.hashStage.found ? ("RequiredStage=" + report.hashStage.functionName) : "RequiredStage=not set") << " -> ";
        os << (report.compareGate.found ? ("FinalGate=" + hexVa(report.compareGate.gateVA)) : "FinalGate=not set");
        os << " | " << report.patchSteps.size() << " ordered patch step(s)";
        if (!report.nullptrFindings.empty()) {
            os << " | " << report.nullptrFindings.size() << " nullptr crash guard(s) analyzed";
        }
        os << ".";
        report.summary = os.str();
    }

    report.verificationSteps.push_back("1. Apply the selected ordered patch bundle (reverts any setup-breaking or nullptr-crashing patch first, initializes required singletons, enables the required stage, then flips the final gate).");
    report.verificationSteps.push_back("2. Review the 'Patch Verify & Console' tab to confirm every patch has valid VA/RVA/file offsets, aligned instruction boundaries, and 0 nullptr crash risks.");
    report.verificationSteps.push_back("3. Save Patched Binary As or Export Patch Launcher (.cmd) to test on disk against the untouched original .exe.");

    return report;
}

IntegritySanitizeReport ScanPeIntegrityChecks(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const PackerReport& packer) {
    IntegritySanitizeReport report;
    if (!binary.loaded() ||
        (binary.format() != BinFormat::PE32 && binary.format() != BinFormat::PE32Plus)) {
        report.summary = "Load an on-disk PE32 or PE32+ executable to scan integrity and tamper checks.";
        return report;
    }
    report.applicable = true;

    const auto& bytes = binary.bytes();
    auto readU16 = [&](size_t off, uint16_t& v) -> bool {
        if (off + 2 > bytes.size()) return false;
        v = static_cast<uint16_t>(bytes[off]) | (static_cast<uint16_t>(bytes[off + 1]) << 8);
        return true;
    };
    auto readU32 = [&](size_t off, uint32_t& v) -> bool {
        if (off + 4 > bytes.size()) return false;
        v = static_cast<uint32_t>(bytes[off]) |
            (static_cast<uint32_t>(bytes[off + 1]) << 8) |
            (static_cast<uint32_t>(bytes[off + 2]) << 16) |
            (static_cast<uint32_t>(bytes[off + 3]) << 24);
        return true;
    };

    // 1. PE Header integrity / signature gates (Proven).
    uint16_t dosMagic = 0;
    uint32_t peOff = 0;
    uint32_t peSig = 0;
    uint16_t optMagic = 0;
    if (readU16(0, dosMagic) && dosMagic == 0x5A4Du &&
        readU32(0x3C, peOff) && peOff >= 0x40u && peOff <= 0x100000u &&
        readU32(peOff, peSig) && peSig == 0x00004550u &&
        readU16(peOff + 24u, optMagic) && (optMagic == 0x10Bu || optMagic == 0x20Bu)) {
        const bool pe64 = (optMagic == 0x20Bu);
        const size_t optOff = static_cast<size_t>(peOff) + 24u;
        const size_t checkSumOff = optOff + 64u;
        const size_t dllCharOff = optOff + 70u;
        const size_t numRvaOff = optOff + (pe64 ? 108u : 92u);
        const size_t dataDirOff = optOff + (pe64 ? 112u : 96u);

        uint16_t dllChar = 0;
        if (readU16(dllCharOff, dllChar) && (dllChar & 0x0080u) != 0) {
            IntegritySanitizeFinding f;
            f.kind = IntegritySanitizeKind::ForceIntegrityFlag;
            f.proven = true;
            f.headerHandledByInPlaceRepack = true;
            f.title = "IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY set";
            f.detail = "Windows loader enforces a valid Authenticode signature at load time. "
                       "Use 'In-Place PE + CheckSum & Signature Repair' (or Zero-Byte DR Virtual Patching on untouched disk .exe).";
            report.findings.push_back(std::move(f));
        }

        uint32_t numRva = 0;
        uint32_t secVa = 0, secSize = 0;
        if (readU32(numRvaOff, numRva) && numRva > 4u &&
            readU32(dataDirOff + 4u * 8u, secVa) &&
            readU32(dataDirOff + 4u * 8u + 4u, secSize) &&
            (secVa != 0 || secSize != 0)) {
            IntegritySanitizeFinding f;
            f.kind = IntegritySanitizeKind::InvalidatedAuthenticode;
            f.proven = true;
            f.headerHandledByInPlaceRepack = true;
            f.title = "Authenticode certificate table present (DataDirectory[4])";
            f.detail = "Modifying bytes on disk invalidates the embedded signature (" +
                       std::to_string(secSize) + " bytes). Stripped automatically by In-Place Repair or avoided by Zero-Byte DR Virtual Patching.";
            report.findings.push_back(std::move(f));
        }

        uint32_t storedCheckSum = 0;
        if (readU32(checkSumOff, storedCheckSum) && storedCheckSum != 0) {
            const uint32_t computed = ComputePeFileCheckSum(bytes);
            if (computed != storedCheckSum) {
                char detailBuf[192]{};
                std::snprintf(detailBuf, sizeof(detailBuf),
                    "Stored OptionalHeader.CheckSum 0x%08X mismatches computed 0x%08X. Recalculated automatically by In-Place PE Repair.",
                    storedCheckSum, computed);
                IntegritySanitizeFinding f;
                f.kind = IntegritySanitizeKind::PeHeaderCheckSum;
                f.proven = true;
                f.headerHandledByInPlaceRepack = true;
                f.title = "OptionalHeader.CheckSum mismatch";
                f.detail = detailBuf;
                report.findings.push_back(std::move(f));
            }
        }
    }

    // 2. Virtualized protector self-CRC advisory (VMProtect / Themida / Enigma / ASPack).
    std::string protectorSections;
    for (const auto& sec : binary.sections()) {
        const std::string ln = toLower(sec.name);
        if (ln.rfind(".vmp", 0) == 0 || ln.rfind(".themida", 0) == 0 ||
            ln.rfind(".winlic", 0) == 0 || ln.rfind(".enigma", 0) == 0 ||
            ln.rfind(".aspack", 0) == 0 || ln == ".adata" ||
            ln.rfind(".petite", 0) == 0 || ln.rfind(".mpress", 0) == 0) {
            if (!protectorSections.empty()) protectorSections += ", ";
            protectorSections += sec.name;
        }
    }
    const bool residualProtector = std::any_of(
        packer.evidence.begin(), packer.evidence.end(),
        [](const PackerEvidence& ev) {
            const std::string c = toLower(ev.code);
            return c == "residual-protector-sections" ||
                   c.find("vmprotect") != std::string::npos ||
                   c.find("themida") != std::string::npos ||
                   c.find("enigma") != std::string::npos;
        });
    if (!protectorSections.empty() || residualProtector) {
        report.hasVirtualizedSelfCrc = true;
        IntegritySanitizeFinding f;
        f.kind = IntegritySanitizeKind::VirtualizedSelfCrcAdvisory;
        f.proven = true;
        f.canAutoPatch = false;
        f.title = "Commercial protector in-VM memory & disk self-CRC detected (" +
                  (protectorSections.empty() ? std::string("protector") : protectorSections) + ")";
        f.detail = "Protectors such as VMProtect/Themida verify both on-disk bytes and live in-memory .text pages "
                   "inside virtualized bytecode ('File corrupted! This program has been manipulated'). Keep the .exe "
                   "100% untouched on disk and use Zero-Byte DR Virtual Patching or Save Patch Launcher.";
        report.findings.push_back(std::move(f));
    }

    // 3. Imported integrity & CRC API call sites (Proven).
    struct IntegrityImportInfo {
        IntegritySanitizeKind kind = IntegritySanitizeKind::WinVerifyTrustCall;
        std::string name;
    };
    std::unordered_map<uint64_t, IntegrityImportInfo> iatTargets;
    for (const auto& imp : binary.imports()) {
        if (!imp.iatVA) continue;
        const std::string lname = toLower(imp.name);
        if (lname == "winverifytrust" || lname == "winverifytrustex") {
            iatTargets[imp.iatVA] = { IntegritySanitizeKind::WinVerifyTrustCall, imp.name };
        } else if (lname == "vmprotectisvalidimagecrc") {
            iatTargets[imp.iatVA] = { IntegritySanitizeKind::ProtectorCrcApiCall, imp.name };
        } else if (lname == "checksummappedfile" ||
                   lname == "mapfileandchecksuma" ||
                   lname == "mapfileandchecksumw") {
            iatTargets[imp.iatVA] = { IntegritySanitizeKind::ImagehlpCheckSumCall, imp.name };
        }
    }

    constexpr size_t kMaxScanBytes = 4u * 1024u * 1024u;
    const uint64_t imgBase = binary.imageBase();
    std::unordered_set<uint64_t> seenFindingVas;

    if (!iatTargets.empty()) {
        const bool is64 = binary.is64Bit();
        std::unordered_map<uint64_t, IntegrityImportInfo> thunkTargets;

        // First pass: find 6-byte `FF 25 disp32` IAT jump thunks.
        size_t scanned = 0;
        for (const auto& sec : binary.sections()) {
            if (!sec.executable || sec.rawSize < 6 || sec.rawOffset >= bytes.size()) continue;
            const size_t avail = std::min<size_t>(static_cast<size_t>(sec.rawSize),
                                                  bytes.size() - static_cast<size_t>(sec.rawOffset));
            const size_t limit = std::min(avail, kMaxScanBytes - std::min(scanned, kMaxScanBytes));
            if (limit < 6) break;
            const uint8_t* p = bytes.data() + static_cast<size_t>(sec.rawOffset);
            const uint64_t secBaseVa = imgBase + sec.virtualAddress;
            for (size_t i = 0; i + 6 <= limit; ++i) {
                if (p[i] == 0xFFu && p[i + 1] == 0x25u) {
                    uint32_t disp = 0;
                    std::memcpy(&disp, p + i + 2, 4);
                    const uint64_t thunkVa = secBaseVa + i;
                    const uint64_t iatVa = is64
                        ? static_cast<uint64_t>(static_cast<int64_t>(thunkVa + 6) + static_cast<int32_t>(disp))
                        : static_cast<uint64_t>(disp);
                    auto it = iatTargets.find(iatVa);
                    if (it != iatTargets.end()) {
                        thunkTargets[thunkVa] = it->second;
                        i += 5;
                    }
                }
            }
            scanned += limit;
            if (scanned >= kMaxScanBytes) break;
        }

        // Second pass: find direct `FF 15` IAT calls and `E8` calls to IAT thunks.
        auto emitImportCall = [&](uint64_t callVa, const uint8_t* origPtr, size_t len,
                                  const IntegrityImportInfo& info) {
            if (report.findings.size() >= 48u || !seenFindingVas.insert(callVa).second) return;
            IntegritySanitizeFinding f;
            f.kind = info.kind;
            f.proven = true;
            f.va = callVa;
            f.origBytes.assign(origPtr, origPtr + len);

            if (info.kind == IntegritySanitizeKind::WinVerifyTrustCall) {
                f.canAutoPatch = true;
                f.defaultSelected = true;
                f.title = "Imported " + info.name + " call at " + hexVa(callVa);
                if (is64) {
                    f.sanitizedBytes = (len == 6)
                        ? std::vector<uint8_t>{ 0x31, 0xC0, 0x90, 0x90, 0x90, 0x90 }
                        : std::vector<uint8_t>{ 0x31, 0xC0, 0x90, 0x90, 0x90 };
                    f.detail = "Replaces Authenticode verification call with `xor eax, eax` (ERROR_SUCCESS = 0).";
                } else {
                    f.sanitizedBytes = (len == 6)
                        ? std::vector<uint8_t>{ 0x31, 0xC0, 0x83, 0xC4, 0x0C, 0x90 }
                        : std::vector<uint8_t>{ 0x31, 0xC0, 0x83, 0xC4, 0x0C };
                    f.detail = "Replaces 3-arg stdcall WinVerifyTrust call with `xor eax, eax; add esp, 12` (ERROR_SUCCESS = 0).";
                }
            } else if (info.kind == IntegritySanitizeKind::ProtectorCrcApiCall) {
                f.canAutoPatch = true;
                f.defaultSelected = true;
                f.title = "Imported " + info.name + " call at " + hexVa(callVa);
                f.sanitizedBytes = (len == 6)
                    ? std::vector<uint8_t>{ 0xB8, 0x01, 0x00, 0x00, 0x00, 0x90 }
                    : std::vector<uint8_t>{ 0xB8, 0x01, 0x00, 0x00, 0x00 };
                f.detail = "Replaces imported VMProtectIsValidImageCRC call with `mov eax, 1` (TRUE).";
            } else {
                f.canAutoPatch = false;
                f.defaultSelected = false;
                f.title = "Imported " + info.name + " call at " + hexVa(callVa);
                f.detail = "Imagehlp PE checksum verification call site (recomputing OptionalHeader.CheckSum on save satisfies header-sum checks automatically).";
            }
            report.findings.push_back(std::move(f));
        };

        scanned = 0;
        for (const auto& sec : binary.sections()) {
            if (!sec.executable || sec.rawSize < 5 || sec.rawOffset >= bytes.size()) continue;
            const size_t avail = std::min<size_t>(static_cast<size_t>(sec.rawSize),
                                                  bytes.size() - static_cast<size_t>(sec.rawOffset));
            const size_t limit = std::min(avail, kMaxScanBytes - std::min(scanned, kMaxScanBytes));
            if (limit < 5) break;
            const uint8_t* p = bytes.data() + static_cast<size_t>(sec.rawOffset);
            const uint64_t secBaseVa = imgBase + sec.virtualAddress;
            for (size_t i = 0; i + 5 <= limit; ++i) {
                if (i + 6 <= limit && p[i] == 0xFFu && p[i + 1] == 0x15u) {
                    uint32_t disp = 0;
                    std::memcpy(&disp, p + i + 2, 4);
                    const uint64_t callVa = secBaseVa + i;
                    const uint64_t iatVa = is64
                        ? static_cast<uint64_t>(static_cast<int64_t>(callVa + 6) + static_cast<int32_t>(disp))
                        : static_cast<uint64_t>(disp);
                    auto it = iatTargets.find(iatVa);
                    if (it != iatTargets.end()) {
                        emitImportCall(callVa, p + i, 6, it->second);
                        i += 5;
                        continue;
                    }
                }
                if (p[i] == 0xE8u && !thunkTargets.empty()) {
                    int32_t rel = 0;
                    std::memcpy(&rel, p + i + 1, 4);
                    const uint64_t callVa = secBaseVa + i;
                    const uint64_t dstVa = static_cast<uint64_t>(static_cast<int64_t>(callVa + 5) + rel);
                    auto it = thunkTargets.find(dstVa);
                    if (it != thunkTargets.end()) {
                        emitImportCall(callVa, p + i, 5, it->second);
                        i += 4;
                    }
                }
            }
            scanned += limit;
            if (scanned >= kMaxScanBytes) break;
        }
    }

    // 3b. Self-hash / self-read integrity import pair heuristic (advisory, non-proven).
    {
        bool hasSelfPathImport = false;
        std::string hashImportName;
        for (const auto& imp : binary.imports()) {
            const std::string ln = toLower(imp.name);
            if (ln == "getmodulefilenamea" || ln == "getmodulefilenamew" ||
                ln == "getmodulefilenameexa" || ln == "getmodulefilenameexw") {
                hasSelfPathImport = true;
            } else if (ln == "crypthashdata" || ln == "bcrypthash" ||
                       ln == "bcrypthashdata" || ln == "rtlcomputecrc32") {
                if (hashImportName.empty()) hashImportName = imp.name;
            }
        }
        if (hasSelfPathImport && !hashImportName.empty()) {
            IntegritySanitizeFinding f;
            f.kind = IntegritySanitizeKind::ImagehlpCheckSumCall;
            f.proven = false;
            f.canAutoPatch = false;
            f.defaultSelected = false;
            f.title = "Self-path + hash API pair detected (GetModuleFileName + " + hashImportName + ")";
            f.detail = "Executable imports both self-path lookup and cryptographic/CRC hashing. "
                       "Use post-init live RAM patching or zero-byte DR0-DR3 virtual patching so startup self-checks run on untouched bytes.";
            report.findings.push_back(std::move(f));
        }
    }

    // 4. Candidate tamper error string -> guarding Jcc branch scan (x86 & x64, explicit opt-in).
    {
        const bool is64 = binary.is64Bit();
        static constexpr const char* kTamperNeedles[] = {
            "file corrupted",
            "file is corrupt",
            "is corrupted",
            "file has been manipulated",
            "program has been manipulated",
            "been manipulated",
            "has been tampered",
            "tamper detected",
            "integrity check failed",
            "checksum mismatch",
            "checksum failed",
            "executable has been modified",
            "binary has been modified",
            "file has been modified",
        };
        std::unordered_map<uint64_t, std::string> tamperStringVas;

        size_t dataScanned = 0;
        for (const auto& sec : binary.sections()) {
            if (sec.rawSize < 12 || sec.rawOffset >= bytes.size()) continue;
            const size_t avail = std::min<size_t>(static_cast<size_t>(sec.rawSize),
                                                  bytes.size() - static_cast<size_t>(sec.rawOffset));
            const size_t limit = std::min(avail, kMaxScanBytes - std::min(dataScanned, kMaxScanBytes));
            if (limit < 12) break;
            const uint8_t* p = bytes.data() + static_cast<size_t>(sec.rawOffset);
            const uint64_t secBaseVa = imgBase + sec.virtualAddress;

            // ASCII scan
            std::string lowerBuf(limit, '\0');
            for (size_t i = 0; i < limit; ++i) {
                const uint8_t c = p[i];
                lowerBuf[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : static_cast<char>(c);
            }
            for (const char* needle : kTamperNeedles) {
                const size_t nlen = std::strlen(needle);
                size_t pos = 0;
                while (tamperStringVas.size() < 24u &&
                       (pos = lowerBuf.find(needle, pos)) != std::string::npos) {
                    size_t start = pos;
                    size_t walk = 0;
                    while (start > 0 && walk < 128u && p[start - 1] >= 0x20u && p[start - 1] < 0x7Fu) {
                        --start;
                        ++walk;
                    }
                    size_t end = pos + nlen;
                    while (end < limit && end - start < 96u && p[end] >= 0x20u && p[end] < 0x7Fu)
                        ++end;
                    std::string snippet(reinterpret_cast<const char*>(p + start), end - start);
                    tamperStringVas.emplace(secBaseVa + start, snippet);
                    if (start != pos)
                        tamperStringVas.emplace(secBaseVa + pos, snippet);
                    pos += nlen;
                }
            }

            // UTF-16LE scan
            for (const char* needle : kTamperNeedles) {
                const size_t nlen = std::strlen(needle);
                const size_t wbytes = nlen * 2u;
                for (size_t i = 0; tamperStringVas.size() < 24u && i + wbytes <= limit; ++i) {
                    bool match = true;
                    for (size_t k = 0; k < nlen; ++k) {
                        const uint8_t lo = p[i + k * 2u];
                        const uint8_t hi = p[i + k * 2u + 1u];
                        const char cl = (lo >= 'A' && lo <= 'Z') ? static_cast<char>(lo + ('a' - 'A')) : static_cast<char>(lo);
                        if (hi != 0 || cl != needle[k]) { match = false; break; }
                    }
                    if (!match) continue;
                    size_t start = i;
                    size_t walk = 0;
                    while (start >= 2u && walk < 128u &&
                           p[start - 1] == 0 && p[start - 2] >= 0x20u && p[start - 2] < 0x7Fu) {
                        start -= 2u;
                        ++walk;
                    }
                    std::string snippet;
                    for (size_t q = start; q + 1 < limit && snippet.size() < 80u; q += 2u) {
                        if (p[q + 1] != 0 || p[q] < 0x20u || p[q] >= 0x7Fu) break;
                        snippet.push_back(static_cast<char>(p[q]));
                    }
                    tamperStringVas.emplace(secBaseVa + start, snippet);
                    if (start != i)
                        tamperStringVas.emplace(secBaseVa + i, snippet);
                    i += wbytes - 1u;
                }
            }

            dataScanned += limit;
            if (dataScanned >= kMaxScanBytes || tamperStringVas.size() >= 24u) break;
        }

        if (!tamperStringVas.empty() && !decoder) {
            const auto& firstStr = *tamperStringVas.begin();
            IntegritySanitizeFinding f;
            f.kind = IntegritySanitizeKind::TamperStringBranch;
            f.proven = false;
            f.canAutoPatch = false;
            f.defaultSelected = false;
            f.va = firstStr.first;
            f.title = "Tamper/corruption string detected: \"" + firstStr.second + "\"";
            f.detail = "Image contains a self-integrity tamper alert string; prefer post-init live RAM or zero-byte DR0-DR3 patching.";
            report.findings.push_back(std::move(f));
        }

        if (!tamperStringVas.empty() && decoder) {
            size_t codeScanned = 0;
            const size_t minRefInsnLen = is64 ? 7u : 5u;
            for (const auto& sec : binary.sections()) {
                if (!sec.executable || sec.rawSize < minRefInsnLen || sec.rawOffset >= bytes.size()) continue;
                const size_t avail = std::min<size_t>(static_cast<size_t>(sec.rawSize),
                                                      bytes.size() - static_cast<size_t>(sec.rawOffset));
                const size_t limit = std::min(avail, kMaxScanBytes - std::min(codeScanned, kMaxScanBytes));
                if (limit < minRefInsnLen) break;
                const uint8_t* p = bytes.data() + static_cast<size_t>(sec.rawOffset);
                const uint64_t secBaseVa = imgBase + sec.virtualAddress;

                for (size_t i = 0; i + minRefInsnLen <= limit && report.findings.size() < 48u; ++i) {
                    uint64_t refVa = 0;
                    uint64_t strVa = 0;
                    if (is64) {
                        if (i + 7 > limit) break;
                        if ((p[i] != 0x48u && p[i] != 0x4Cu) || p[i + 1] != 0x8Du || (p[i + 2] & 0xC7u) != 0x05u)
                            continue;
                        int32_t disp = 0;
                        std::memcpy(&disp, p + i + 3, 4);
                        refVa = secBaseVa + i;
                        strVa = static_cast<uint64_t>(static_cast<int64_t>(refVa + 7) + disp);
                    } else {
                        // PE32 (x86): `push imm32` (68 id), `mov r32, imm32` (B8..BF id), or `lea r32, [disp32]` (8D /r, mod=0, rm=5)
                        if (p[i] == 0x68u || (p[i] >= 0xB8u && p[i] <= 0xBFu)) {
                            uint32_t imm32 = 0;
                            std::memcpy(&imm32, p + i + 1, 4);
                            refVa = secBaseVa + i;
                            strVa = imm32;
                        } else if (i + 6 <= limit && p[i] == 0x8Du && (p[i + 1] & 0xC7u) == 0x05u) {
                            uint32_t disp32 = 0;
                            std::memcpy(&disp32, p + i + 2, 4);
                            refVa = secBaseVa + i;
                            strVa = disp32;
                        } else {
                            continue;
                        }
                    }
                    auto sit = tamperStringVas.find(strVa);
                    if (sit == tamperStringVas.end()) continue;

                    // Decode preceding up to 64 bytes, aligning cleanly so an instruction ends at `refVa`.
                    const size_t backMax = std::min<size_t>(i, 64u);
                    std::vector<Instruction> alignedInsns;
                    for (size_t skip = 0; skip < backMax && skip < 16u; ++skip) {
                        const size_t winOff = i - backMax + skip;
                        const size_t winLen = i - winOff;
                        std::vector<Instruction> decoded = decoder->disassemble(
                            p + winOff, winLen, secBaseVa + winOff, 24);
                        if (!decoded.empty() &&
                            decoded.back().address + decoded.back().length == refVa) {
                            alignedInsns = std::move(decoded);
                            break;
                        }
                    }

                    // Locate nearest preceding conditional Jcc within 12 instructions.
                    size_t checked = 0;
                    for (size_t idx = alignedInsns.size(); idx-- > 0 && checked < 12u; ++checked) {
                        const auto& ins = alignedInsns[idx];
                        uint64_t branchTarget = 0;
                        if (!ins.isBranch || !TryGetDirectTarget(ins, branchTarget) || ins.length < 2) continue;
                        if (ins.address < secBaseVa) continue;
                        const size_t jOff = static_cast<size_t>(ins.address - secBaseVa);
                        if (jOff + ins.length > limit) continue;

                        const bool isShortJcc = (ins.length == 2 && p[jOff] >= 0x70u && p[jOff] <= 0x7Fu);
                        const bool isNearJcc = (ins.length == 6 && p[jOff] == 0x0Fu &&
                                                p[jOff + 1] >= 0x80u && p[jOff + 1] <= 0x8Fu);
                        if (!isShortJcc && !isNearJcc) continue;

                        std::vector<uint8_t> patchBytes;
                        std::string actionDesc;
                        if (branchTarget > refVa) {
                            // Branch skips past error string -> force unconditional JMP past error block.
                            if (isShortJcc) {
                                patchBytes = { 0xEBu, p[jOff + 1] };
                                actionDesc = "Force unconditional short JMP past tamper-error block.";
                            } else {
                                const int64_t rel = static_cast<int64_t>(branchTarget) -
                                                    static_cast<int64_t>(ins.address + 5);
                                if (rel >= INT32_MIN && rel <= INT32_MAX) {
                                    const uint32_t r32 = static_cast<uint32_t>(static_cast<int32_t>(rel));
                                    patchBytes = {
                                        0xE9u,
                                        static_cast<uint8_t>(r32 & 0xFFu),
                                        static_cast<uint8_t>((r32 >> 8) & 0xFFu),
                                        static_cast<uint8_t>((r32 >> 16) & 0xFFu),
                                        static_cast<uint8_t>((r32 >> 24) & 0xFFu),
                                        0x90u
                                    };
                                    actionDesc = "Force unconditional near JMP past tamper-error block.";
                                }
                            }
                        } else if (branchTarget >= ins.address + ins.length && branchTarget <= refVa) {
                            // Branch jumps into tamper error block -> NOP it out.
                            patchBytes.assign(ins.length, 0x90u);
                            actionDesc = "NOP conditional jump into tamper-error block.";
                        }
                        if (patchBytes.empty()) continue;
                        if (!seenFindingVas.insert(ins.address).second) break;

                        IntegritySanitizeFinding f;
                        f.kind = IntegritySanitizeKind::TamperStringBranch;
                        f.proven = false; // Candidate heuristic: requires explicit analyst opt-in!
                        f.canAutoPatch = true;
                        f.defaultSelected = false;
                        f.va = ins.address;
                        f.origBytes.assign(p + jOff, p + jOff + ins.length);
                        f.sanitizedBytes = std::move(patchBytes);
                        f.title = "Candidate tamper guard `" + ins.mnemonic + "` at " + hexVa(ins.address) +
                                  " -> \"" + sit->second + "\"";
                        f.detail = actionDesc + " Guard precedes reference to tamper string at " + hexVa(refVa) +
                                   " (verify before applying).";
                        report.findings.push_back(std::move(f));
                        break;
                    }
                }
                codeScanned += limit;
                if (codeScanned >= kMaxScanBytes) break;
            }
        }
    }

    size_t provenCount = 0;
    size_t candidateCount = 0;
    size_t autoPatchCount = 0;
    for (const auto& f : report.findings) {
        if (f.proven) ++provenCount;
        else ++candidateCount;
        if (f.canAutoPatch) ++autoPatchCount;
    }
    if (report.findings.empty()) {
        report.summary = "No PE integrity flags, imported CRC APIs, or unvirtualized tamper-string guards found.";
    } else {
        report.summary = "Found " + std::to_string(report.findings.size()) + " finding(s): " +
                         std::to_string(provenCount) + " proven, " +
                         std::to_string(candidateCount) + " candidate heuristic(s), " +
                         std::to_string(autoPatchCount) + " code patch(es) ready to stage.";
    }
    return report;
}

std::vector<PeRepackPatchSpan> BuildInstructionAlignedPatchSpans(
    const BinaryFile& binary,
    std::span<const uint8_t> activeFileBytes,
    std::span<const uint8_t> pristineFileBytes,
    std::span<const VirtualPatchInputRange> patchRanges,
    IDisassembler* decoder) {
    std::vector<PeRepackPatchSpan> out;
    if (!binary.loaded() || activeFileBytes.empty() || pristineFileBytes.empty() || patchRanges.empty())
        return out;

    const size_t commonFileSize = (std::min)(activeFileBytes.size(), pristineFileBytes.size());
    const uint64_t imgBase = binary.imageBase();
    const auto& sections = binary.sections();

    struct SecInterval {
        size_t secIdx = 0;
        size_t startInSec = 0;
        size_t endInSec = 0;
    };
    std::vector<SecInterval> intervals;
    intervals.reserve(patchRanges.size());

    for (const auto& pr : patchRanges) {
        if (pr.length == 0 || pr.va < imgBase) continue;
        const uint64_t rva = pr.va - imgBase;
        for (size_t si = 0; si < sections.size(); ++si) {
            const auto& sec = sections[si];
            if (sec.rawSize == 0 || sec.rawOffset >= commonFileSize) continue;
            const size_t secAvail = static_cast<size_t>(std::min<uint64_t>(
                sec.rawSize, commonFileSize - sec.rawOffset));
            if (rva < sec.virtualAddress || rva - sec.virtualAddress >= secAvail) continue;
            const size_t startInSec = static_cast<size_t>(rva - sec.virtualAddress);
            const size_t endInSec = std::min<size_t>(startInSec + pr.length, secAvail);
            if (endInSec > startInSec)
                intervals.push_back({ si, startInSec, endInSec });
            break;
        }
    }
    if (intervals.empty()) return out;

    auto mergeIntervals = [](std::vector<SecInterval>& list) {
        std::sort(list.begin(), list.end(), [](const SecInterval& a, const SecInterval& b) {
            if (a.secIdx != b.secIdx) return a.secIdx < b.secIdx;
            if (a.startInSec != b.startInSec) return a.startInSec < b.startInSec;
            return a.endInSec < b.endInSec;
        });
        std::vector<SecInterval> merged;
        merged.reserve(list.size());
        for (const auto& iv : list) {
            if (!merged.empty() && merged.back().secIdx == iv.secIdx &&
                iv.startInSec <= merged.back().endInSec) {
                merged.back().endInSec = (std::max)(merged.back().endInSec, iv.endInSec);
            } else {
                merged.push_back(iv);
            }
        }
        list = std::move(merged);
    };

    mergeIntervals(intervals);

    if (decoder) {
        auto collectEnds = [&](const uint8_t* ptr, size_t maxBytes, uint64_t startVa) -> std::vector<size_t> {
            std::vector<size_t> ends;
            if (!ptr || maxBytes == 0) return ends;
            const auto insns = decoder->disassemble(ptr, maxBytes, startVa, 32);
            size_t cursor = 0;
            for (const auto& ins : insns) {
                if (ins.address != startVa + cursor || ins.length == 0 || ins.mnemonic == "invalid")
                    break;
                cursor += ins.length;
                ends.push_back(cursor);
            }
            return ends;
        };
        auto containsVal = [](const std::vector<size_t>& v, size_t target) -> bool {
            return std::binary_search(v.begin(), v.end(), target);
        };

        for (auto& iv : intervals) {
            const auto& sec = sections[iv.secIdx];
            if (!sec.executable) continue;
            const size_t secAvail = static_cast<size_t>(std::min<uint64_t>(
                sec.rawSize, commonFileSize - sec.rawOffset));
            const uint8_t* pSec = pristineFileBytes.data() + static_cast<size_t>(sec.rawOffset);
            const uint8_t* aSec = activeFileBytes.data() + static_cast<size_t>(sec.rawOffset);
            const uint64_t secBaseVa = imgBase + sec.virtualAddress;

            const size_t origLen = iv.endInSec - iv.startInSec;
            const size_t probeLen = (std::min)(secAvail - iv.startInSec, origLen + 16u);
            auto pEnds = collectEnds(pSec + iv.startInSec, probeLen, secBaseVa + iv.startInSec);
            auto aEnds = collectEnds(aSec + iv.startInSec, probeLen, secBaseVa + iv.startInSec);

            const bool alreadyExact = containsVal(pEnds, origLen) && containsVal(aEnds, origLen);
            if (!alreadyExact) {
                // Check if this span started mid-instruction (e.g. 1-byte Hex View edit inside a 6-byte Jcc).
                const size_t maxBack = (std::min)(iv.startInSec, size_t{15});
                for (size_t back = 1; back <= maxBack; ++back) {
                    const size_t candStart = iv.startInSec - back;
                    const size_t candMinLen = iv.endInSec - candStart;
                    const size_t candProbe = (std::min)(secAvail - candStart, candMinLen + 16u);
                    const auto cpEnds = collectEnds(pSec + candStart, candProbe, secBaseVa + candStart);
                    if (cpEnds.empty() || cpEnds.front() <= back) continue;
                    const auto caEnds = collectEnds(aSec + candStart, candProbe, secBaseVa + candStart);
                    size_t sharedEnd = 0;
                    for (size_t e : cpEnds) {
                        if (e >= candMinLen && containsVal(caEnds, e)) {
                            sharedEnd = e;
                            break;
                        }
                    }
                    if (sharedEnd > 0) {
                        iv.startInSec = candStart;
                        iv.endInSec = candStart + sharedEnd;
                        pEnds = cpEnds;
                        aEnds = caEnds;
                        break;
                    }
                }

                // Forward snap to the smallest synchronized instruction boundary >= current span length.
                const size_t curLen = iv.endInSec - iv.startInSec;
                size_t bestLen = 0;
                for (size_t e : pEnds) {
                    if (e >= curLen && containsVal(aEnds, e)) {
                        bestLen = e;
                        break;
                    }
                }
                if (bestLen == 0) {
                    for (size_t e : aEnds) {
                        if (e >= curLen) { bestLen = e; break; }
                    }
                }
                if (bestLen == 0) {
                    for (size_t e : pEnds) {
                        if (e >= curLen) { bestLen = e; break; }
                    }
                }
                if (bestLen > curLen && iv.startInSec + bestLen <= secAvail)
                    iv.endInSec = iv.startInSec + bestLen;
            }
        }
        mergeIntervals(intervals);
    }

    out.reserve(intervals.size());
    for (const auto& iv : intervals) {
        const auto& sec = sections[iv.secIdx];
        const size_t fileOff = static_cast<size_t>(sec.rawOffset) + iv.startInSec;
        const size_t len = iv.endInSec - iv.startInSec;
        if (len == 0 || fileOff + len > commonFileSize) continue;
        const uint8_t* pPtr = pristineFileBytes.data() + fileOff;
        const uint8_t* aPtr = activeFileBytes.data() + fileOff;
        if (std::memcmp(pPtr, aPtr, len) == 0) continue; // reverted back to pristine bytes

        PeRepackPatchSpan sp;
        sp.rva = static_cast<uint32_t>(sec.virtualAddress + iv.startInSec);
        sp.origBytes.assign(pPtr, pPtr + len);
        sp.patchedBytes.assign(aPtr, aPtr + len);
        out.push_back(std::move(sp));
    }
    return out;
}

StartupRequirementPatchPlan BuildStartupRequirementPatchPlan(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const StartupRequirement& req,
    std::string_view candidateExample,
    StartupPatchStrategy strategy) {

    StartupRequirementPatchPlan plan;
    if (!binary.loaded() || binary.isMappedImage()) {
        plan.error = "Static file-backed binary is required to build a prerequisite patch.";
        return plan;
    }

    // Strategy 3: Force validator routine entry (`req.checkVA`) to `mov eax, 1; ret` (`B8 01 00 00 00 C3`).
    // Guard against process-locking / non-starting side effects so blind `Force Return 1` never
    // skips global state initializers, thread launchers, or lock/event signalers.
    if (strategy == StartupPatchStrategy::ForceValidatorReturnTrue) {
        if (!req.hasCheckVA) {
            plan.error = "No validator function address is associated with this prerequisite.";
            return plan;
        }
        if (req.kind == StartupReqKind::StateGate || req.kind == StartupReqKind::ProcessLock ||
            req.mayLockProcessIfSkipped) {
            plan.error = "Refused unsafe Force Return 1: " +
                (!req.lockRiskReason.empty()
                    ? req.lockRiskReason
                    : "this function has state/lock side effects; skipping it prevents initialization and can lock the process.") +
                " Use Auto-Bypass Gate (branch-level) or Upstream Enabler Gate instead.";
            return plan;
        }
        const auto liveRisk = AnalyzeFunctionStartLockRisk(binary, req.checkVA);
        if (liveRisk.mayLockProcessIfSkipped) {
            plan.error = "Refused unsafe Force Return 1 at " + hexVa(req.checkVA) + ": " +
                liveRisk.plainRiskReason + " Use branch-level Auto-Bypass Gate instead.";
            return plan;
        }
        uint64_t fileOff = 0;
        if (!binary.vaToOffset(req.checkVA, fileOff)) {
            plan.error = "Validator address " + hexVa(req.checkVA) + " is not file-backed.";
            return plan;
        }
        bool inExec = false;
        for (const auto& sec : binary.sections()) {
            if (fileOff >= sec.rawOffset && fileOff < sec.rawOffset + sec.rawSize && sec.executable) {
                inExec = true;
                break;
            }
        }
        if (!inExec && !binary.sections().empty()) {
            plan.error = "Target " + hexVa(req.checkVA) + " is in a data section, not an executable validator function.";
            return plan;
        }
        size_t avail = 0;
        const uint8_t* raw = binary.ptrFromVA(req.checkVA, avail);
        if (!raw || avail < 6) {
            plan.error = "Validator entry at " + hexVa(req.checkVA) + " has fewer than 6 file-backed bytes.";
            return plan;
        }
        const std::vector<uint8_t> retTrue = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
        plan.origBytes.assign(raw, raw + 6);
        plan.patchedBytes = retTrue;
        if (plan.origBytes == plan.patchedBytes) {
            plan.error = "Validator routine at " + hexVa(req.checkVA) + " already forces `mov eax, 1; ret`.";
            return plan;
        }
        plan.ok = true;
        plan.patchedLiteral = false;
        plan.targetVA = req.checkVA;
        plan.summary = "Forced pure validator routine at " + hexVa(req.checkVA) +
                       " to return 1 (`mov eax, 1; ret`) -- prerequisite check skipped safely.";
        return plan;
    }

    auto tryDataStringSlotAt = [&](uint64_t stringVA) -> bool {
        if (candidateExample.empty()) return false;
        uint64_t fileOff = 0;
        if (!binary.vaToOffset(stringVA, fileOff)) return false;
        const auto& bytes = binary.bytes();
        if (fileOff >= bytes.size()) return false;

        bool inNonExecSection = false;
        uint64_t secEndOff = bytes.size();
        for (const auto& sec : binary.sections()) {
            if (fileOff >= sec.rawOffset && fileOff < sec.rawOffset + sec.rawSize) {
                if (sec.executable) return false;
                inNonExecSection = true;
                secEndOff = std::min<uint64_t>(bytes.size(), sec.rawOffset + sec.rawSize);
                break;
            }
        }
        if (!inNonExecSection) return false;

        size_t pos = static_cast<size_t>(fileOff);
        const size_t limit = static_cast<size_t>(secEndOff);
        size_t printableLen = 0;
        while (pos + printableLen < limit && printableLen < 512) {
            const uint8_t b = bytes[pos + printableLen];
            if (b >= 0x20 && b < 0x7F) ++printableLen;
            else break;
        }
        if (printableLen == 0) return false;
        if (pos + printableLen >= limit || bytes[pos + printableLen] != 0x00) return false;

        size_t nulRun = 0;
        while (pos + printableLen + nulRun < limit && nulRun < 256 &&
               bytes[pos + printableLen + nulRun] == 0x00) {
            ++nulRun;
        }
        const size_t totalSlot = printableLen + nulRun;
        if (candidateExample.size() + 1 > totalSlot) {
            plan.error = "Candidate example exceeds in-place string slot capacity (" +
                         std::to_string(totalSlot - 1) + " chars max).";
            return false;
        }

        const size_t writeLen = std::max<size_t>(printableLen + 1, candidateExample.size() + 1);
        plan.origBytes.assign(bytes.begin() + static_cast<std::ptrdiff_t>(pos),
                              bytes.begin() + static_cast<std::ptrdiff_t>(pos + writeLen));
        plan.patchedBytes.assign(writeLen, 0x00);
        std::memcpy(plan.patchedBytes.data(), candidateExample.data(), candidateExample.size());
        if (plan.origBytes == plan.patchedBytes) {
            plan.error = "Target literal slot already matches the candidate example.";
            return false;
        }
        plan.ok = true;
        plan.patchedLiteral = true;
        plan.targetVA = stringVA;
        plan.summary = "Patched literal slot at " + hexVa(stringVA) + " with \"" +
                       std::string(candidateExample) + "\" (0x00 zero-filled).";
        plan.error.clear();
        return true;
    };

    if (strategy == StartupPatchStrategy::PatchValidExample && !candidateExample.empty()) {
        if (req.hasCheckVA && tryDataStringSlotAt(req.checkVA))
            return plan;

        if (!req.requiredSubstrings.empty()) {
            const auto localStrs = scanLocalStrings(binary, 1024);
            for (const auto& sub : req.requiredSubstrings) {
                if (sub.empty()) continue;
                for (const auto& s : localStrs) {
                    if (s.text.find(sub) != std::string::npos && tryDataStringSlotAt(s.address))
                        return plan;
                }
            }
        }

        if (decoder && !req.byteConstraints.empty()) {
            struct ImmEdit {
                uint64_t insnVA = 0;
                uint32_t insnLen = 0;
                uint8_t oldImm = 0;
                uint8_t newImm = 0;
            };
            std::vector<ImmEdit> edits;
            uint64_t minVA = ~uint64_t{0};
            uint64_t maxEndVA = 0;
            bool allValid = true;

            for (const auto& c : req.byteConstraints) {
                if (c.op != StartupByteOp::Eq || c.insnVA == 0) continue;
                if (c.offset >= candidateExample.size()) { allValid = false; break; }
                const auto insns = decodeSpan(binary, decoder, {}, c.insnVA, 16, 1);
                if (insns.empty() || toLower(insns.front().mnemonic) != "cmp" || insns.front().length < 2) {
                    allValid = false;
                    break;
                }
                const auto& ins = insns.front();
                size_t avail = 0;
                const uint8_t* raw = binary.ptrFromVA(c.insnVA, avail);
                if (!raw || avail < ins.length || raw[ins.length - 1] != c.value) {
                    allValid = false;
                    break;
                }
                const uint8_t replacement = static_cast<uint8_t>(candidateExample[c.offset]);
                std::vector<uint8_t> probe(raw, raw + ins.length);
                probe.back() = replacement;
                const auto redec = decoder->disassemble(probe.data(), probe.size(), c.insnVA, 1);
                if (redec.empty() || redec.front().length != ins.length ||
                    toLower(redec.front().mnemonic) != "cmp") {
                    allValid = false;
                    break;
                }
                edits.push_back({ c.insnVA, ins.length, c.value, replacement });
                minVA = std::min(minVA, c.insnVA);
                maxEndVA = std::max(maxEndVA, c.insnVA + ins.length);
            }

            if (allValid && !edits.empty() && maxEndVA > minVA && (maxEndVA - minVA) <= 96) {
                size_t spanAvail = 0;
                const uint8_t* spanPtr = binary.ptrFromVA(minVA, spanAvail);
                const size_t spanLen = static_cast<size_t>(maxEndVA - minVA);
                if (spanPtr && spanAvail >= spanLen) {
                    std::vector<uint8_t> orig(spanPtr, spanPtr + spanLen);
                    std::vector<uint8_t> patched = orig;
                    for (const auto& e : edits) {
                        const size_t relEnd = static_cast<size_t>((e.insnVA - minVA) + e.insnLen - 1);
                        if (relEnd < patched.size()) patched[relEnd] = e.newImm;
                    }
                    if (patched != orig) {
                        plan.ok = true;
                        plan.patchedLiteral = true;
                        plan.targetVA = minVA;
                        plan.origBytes = std::move(orig);
                        plan.patchedBytes = std::move(patched);
                        plan.summary = "Updated " + std::to_string(edits.size()) +
                                       " immediate byte check(s) at " + hexVa(minVA) +
                                       " to match \"" + std::string(candidateExample) + "\".";
                        plan.error.clear();
                        return plan;
                    }
                }
            }
        }
    }

    // Polarity-aware conditional gate neutralization at req.gateVA:
    // - If `req.gateJumpsToAccept` is true (e.g. `jne ok_gate` jumping OVER early `return 0`),
    //   convert short `7x rel8 -> EB rel8` or near `0F 8x disp32 -> E9 (disp32+1) 90`!
    // - Otherwise, replace the failure jump with instruction-aligned `0x90` NOPs.
    if (req.hasGateVA) {
        size_t avail = 0;
        const uint8_t* raw = binary.ptrFromVA(req.gateVA, avail);
        if (!raw || avail < 2) {
            plan.error = "Gate bytes at " + hexVa(req.gateVA) + " are not file-backed.";
            return plan;
        }
        uint32_t gateLen = 0;
        std::string gateText;
        if (decoder) {
            const auto insns = decodeSpan(binary, decoder, {}, req.gateVA, 16, 1);
            if (insns.empty() || insns.front().length == 0) {
                plan.error = "Unable to decode gate instruction at " + hexVa(req.gateVA) + ".";
                return plan;
            }
            const auto& gateInsn = insns.front();
            const std::string mnem = toLower(gateInsn.mnemonic);
            if (!isConditionalBranchInsn(gateInsn) && mnem != "nop" && mnem != "jmp") {
                plan.error = "Gate instruction at " + hexVa(req.gateVA) + " (" +
                             InstructionText(gateInsn) + ") is not a conditional branch.";
                return plan;
            }
            gateLen = gateInsn.length;
            gateText = InstructionText(gateInsn);
        } else {
            // Decoder-free x86/x64 short/near Jcc fallback
            if (raw[0] >= 0x70u && raw[0] <= 0x7Fu) {
                gateLen = 2;
                gateText = "jcc short";
            } else if (avail >= 6 && raw[0] == 0x0Fu && raw[1] >= 0x80u && raw[1] <= 0x8Fu) {
                gateLen = 6;
                gateText = "jcc near";
            } else {
                plan.error = "Gate instruction at " + hexVa(req.gateVA) + " is not a recognized x86/x64 conditional jump.";
                return plan;
            }
        }
        if (avail < gateLen) {
            plan.error = "Gate bytes at " + hexVa(req.gateVA) + " are not file-backed.";
            return plan;
        }
        plan.origBytes.assign(raw, raw + gateLen);

        if (req.gateJumpsToAccept) {
            if (gateLen == 2 && raw[0] >= 0x70 && raw[0] <= 0x7F) {
                plan.patchedBytes = { 0xEB, raw[1] };
            } else if (gateLen == 6 && raw[0] == 0x0F && raw[1] >= 0x80 && raw[1] <= 0x8F) {
                int32_t disp = 0;
                std::memcpy(&disp, raw + 2, 4);
                const int32_t jmpDisp = disp + 1; // 6-byte Jcc nextRIP -> 5-byte E9 JMP nextRIP + 90
                plan.patchedBytes.resize(6, 0x90u);
                plan.patchedBytes[0] = 0xE9u;
                std::memcpy(plan.patchedBytes.data() + 1, &jmpDisp, 4);
            } else {
                plan.patchedBytes.assign(gateLen, 0x90u);
            }
        } else {
            plan.patchedBytes.assign(gateLen, 0x90u);
        }

        if (plan.origBytes == plan.patchedBytes) {
            plan.error = "Gate at " + hexVa(req.gateVA) + " is already bypassed.";
            return plan;
        }
        plan.ok = true;
        plan.patchedLiteral = false;
        plan.targetVA = req.gateVA;
        plan.summary = req.gateJumpsToAccept
            ? ("Bypassed startup gate at " + hexVa(req.gateVA) + " (" + gateText + " -> unconditional JMP to pass path).")
            : ("Bypassed startup gate at " + hexVa(req.gateVA) + " (" + gateText + " -> NOP).");
        plan.error.clear();
        return plan;
    }

    if (plan.error.empty())
        plan.error = "No patchable literal slot or conditional gate branch was proven for this prerequisite.";
    return plan;
}

StartupRequirementPatchPlan BuildStartupRequirementPatchPlan(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const StartupRequirement& req,
    std::string_view candidateExample,
    bool preferLiteralPatch) {
    return BuildStartupRequirementPatchPlan(
        binary,
        decoder,
        req,
        candidateExample,
        preferLiteralPatch ? StartupPatchStrategy::PatchValidExample
                           : StartupPatchStrategy::SmartBypassGate);
}

namespace {

bool looksLikeUninitializedErrorString(std::string_view text) {
    if (text.size() < 8 || text.size() > 260) return false;
    const std::string low = toLower(text);
    static const char* const kPhrases[] = {
        "not initialized",
        "not initalized",
        "not initialised",
        "uninitialized",
        "uninitialised",
        "not started",
        "hasn't started",
        "has not started",
        "didn't start",
        "did not start",
        "not ready",
        "not running",
        "must be initialized",
        "must be started",
        "initialize first",
        "init first",
        "before init",
        "failed to init",
        "failed to start",
        "failed to create",
        "manager not",
        "service not",
        "engine not",
        "subsystem not",
        "context not",
        "session not",
        "module not loaded",
        "not configured",
    };
    for (const char* p : kPhrases) {
        if (low.find(p) != std::string::npos) return true;
    }
    return false;
}

std::string clipGraphLabel(std::string_view s, size_t maxLen) {
    std::string out;
    out.reserve(std::min(s.size(), maxLen));
    for (char c : s) {
        if (c == '\r' || c == '\n' || c == '\t') out.push_back(' ');
        else out.push_back(c);
        if (out.size() >= maxLen) break;
    }
    if (s.size() > maxLen && out.size() >= 3) {
        out.resize(maxLen - 3);
        out += "...";
    }
    return out;
}

} // namespace

StartupStateDependencyGraph BuildStartupStateDependencyGraph(
    const BinaryFile& binary,
    IDisassembler* decoder,
    std::span<const uint8_t> pristineBytes,
    std::span<const StartupFunctionSpan> functions,
    std::span<const StartupStringRef> strings,
    uint64_t seedTargetVA,
    std::string_view seedLabelHint,
    size_t maxAutoStrings,
    std::span<const uint64_t> knownRefCodeVAs) {
    StartupStateDependencyGraph graph;
    if (!binary.loaded()) {
        graph.summary = "Load a binary to build the startup state dependency graph.";
        return graph;
    }

    // 1. Collect candidate uninitialized strings automatically (for dropdown & auto-scan mode)
    const size_t capStrings = std::clamp<size_t>(maxAutoStrings, 1, 24);
    std::vector<StartupStringRef> autoCandidates;
    autoCandidates.reserve(capStrings);
    std::unordered_set<uint64_t> seenStrVAs;
    for (const auto& s : strings) {
        if (s.address == 0 || s.text.empty()) continue;
        if (looksLikeUninitializedErrorString(s.text) && seenStrVAs.insert(s.address).second) {
            autoCandidates.push_back(s);
            if (autoCandidates.size() >= capStrings) break;
        }
    }
    graph.discoveredStrings = autoCandidates;

    // Decide which targets to trace into the graph
    struct SeedSpec {
        uint64_t va = 0;
        std::string text;
        bool isString = false;
    };
    std::vector<SeedSpec> seeds;
    if (seedTargetVA != 0) {
        std::string txt(seedLabelHint);
        bool isStr = false;
        for (const auto& s : strings) {
            if (s.address == seedTargetVA) {
                if (txt.empty()) txt = s.text;
                isStr = true;
                break;
            }
        }
        if (!isStr && !txt.empty()) {
            // Treat as string seed when VA is in a non-executable data section
            bool inExec = false;
            for (const auto& sec : binary.sections()) {
                uint64_t sv = 0;
                if (CheckedAddressAdd(binary.imageBase(), sec.virtualAddress, sv)) {
                    const uint64_t span = (std::max)(sec.virtualSize, sec.rawSize);
                    if (seedTargetVA >= sv && seedTargetVA < sv + span) {
                        inExec = sec.executable;
                        break;
                    }
                }
            }
            isStr = !inExec;
        }
        seeds.push_back({ seedTargetVA, txt, isStr });
        // Automatically include case-insensitive sibling strings (e.g.
        // "platform manager not initialized" alongside "Platform Manager not initialized")
        if (isStr && !txt.empty()) {
            const std::string lowSeed = toLower(txt);
            for (const auto& s : strings) {
                if (s.address == 0 || s.address == seedTargetVA || s.text.empty()) continue;
                if (toLower(s.text) == lowSeed) {
                    seeds.push_back({ s.address, s.text, true });
                    if (seeds.size() >= 6) break;
                }
            }
        }
    } else if (!seedLabelHint.empty()) {
        const std::string lq = toLower(seedLabelHint);
        for (const auto& s : strings) {
            if (toLower(s.text).find(lq) != std::string::npos) {
                seeds.push_back({ s.address, s.text, true });
                if (seeds.size() >= capStrings) break;
            }
        }
        if (seeds.empty()) {
            for (const auto& f : functions) {
                if (toLower(f.name).find(lq) != std::string::npos) {
                    seeds.push_back({ f.address, f.name, false });
                    if (seeds.size() >= 4) break;
                }
            }
        }
    } else {
        for (const auto& s : autoCandidates) {
            seeds.push_back({ s.address, s.text, true });
        }
    }

    if (seeds.empty()) {
        graph.summary = "No uninitialized/not-started error strings found automatically. Supply a string or function VA to trace.";
        return graph;
    }

    // Deduplicating node & edge builders
    std::unordered_map<uint64_t, uint32_t> nodeLookup;
    std::unordered_set<uint64_t> edgeLookup;

    auto makeNodeKey = [](StartupStateGraphNodeKind kind, uint64_t addr) -> uint64_t {
        return (static_cast<uint64_t>(kind) << 56) ^ (addr * 11400714819323198485ULL);
    };

    auto upsertNode = [&](StartupStateGraphNodeKind kind,
                          uint64_t addr,
                          uint64_t fnVA,
                          std::string label,
                          std::string subtitle,
                          std::string detail,
                          int rawLayer) -> uint32_t {
        const uint64_t key = makeNodeKey(kind, addr ? addr : fnVA);
        if (auto it = nodeLookup.find(key); it != nodeLookup.end()) {
            auto& existing = graph.nodes[it->second];
            if (existing.detail.size() < detail.size()) existing.detail = std::move(detail);
            return it->second;
        }
        const uint32_t id = static_cast<uint32_t>(graph.nodes.size());
        StartupStateGraphNode n;
        n.id = id;
        n.kind = kind;
        n.address = addr;
        n.functionVA = fnVA;
        n.label = std::move(label);
        n.subtitle = std::move(subtitle);
        n.detail = std::move(detail);
        n.layer = rawLayer;
        graph.nodes.push_back(std::move(n));
        nodeLookup.emplace(key, id);
        return id;
    };

    auto addEdge = [&](uint32_t fromId, uint32_t toId, StartupStateGraphEdgeKind kind, std::string label) {
        if (fromId == toId) return;
        const uint64_t ek = (static_cast<uint64_t>(fromId) << 32) |
                            (static_cast<uint64_t>(toId) << 4) |
                            static_cast<uint64_t>(kind);
        if (!edgeLookup.insert(ek).second) return;
        graph.edges.push_back({ fromId, toId, kind, std::move(label) });
    };

    // Track already-expanded initializer functions so 2nd-hop caller resolution stays bounded & cycle-free
    std::unordered_set<uint64_t> expandedUpstreams;

    for (const auto& seed : seeds) {
        if (graph.nodes.size() >= 96) break;

        // 2. Find controlling gates & referencing functions for this string
        const std::span<const uint64_t> seedKnownRefs =
            (seedTargetVA != 0 && seed.va == seedTargetVA) ? knownRefCodeVAs : std::span<const uint64_t>{};
        std::vector<StringGateRoute> routes;
        if (seed.isString) {
            routes = FindGatesRoutingToString(binary, decoder, seed.va, functions, seedKnownRefs, seed.text);
        }

        // 3. Run full prerequisite diagnosis on the seed (handles both string VA and function VA)
        const StagePrerequisiteDiagnosis diag = DiagnoseUnstartedFunctionPrerequisites(
            binary, decoder, seed.va, pristineBytes, functions, strings, seedKnownRefs);

        uint32_t stringNodeId = UINT32_MAX;
        if (seed.isString) {
            const bool hasAnyCodeLink = !routes.empty() || (diag.valid && diag.resolvedStaticCodeRef);
            std::string strDetail;
            if (hasAnyCodeLink) {
                strDetail = "Uninitialized/not-started message at " + hexVa(seed.va) + ": \"" + seed.text +
                            "\". Prefer fixing an upstream prerequisite gate so the required initializer runs instead of patching this string's jump.";
                if (!diag.refResolutionNote.empty()) {
                    strDetail += " (" + diag.refResolutionNote + ")";
                }
            } else {
                strDetail = "Uninitialized/not-started message at " + hexVa(seed.va) + ": \"" + seed.text +
                            "\". No static code reference was found (may be reached dynamically, via a runtime table, or unpacked at runtime) — use the Dynamic String Recovery watchpoint or Keyword Function pivots in Stage & String Tracer.";
            }
            stringNodeId = upsertNode(
                StartupStateGraphNodeKind::UninitializedString,
                seed.va,
                0,
                "\"" + clipGraphLabel(seed.text.empty() ? hexVa(seed.va) : seed.text, 34) + "\"",
                hasAnyCodeLink ? hexVa(seed.va) : (hexVa(seed.va) + " (no static xref)"),
                std::move(strDetail),
                5);
        }

        // Create check-site node(s) ONLY when real executable code references exist
        uint32_t primaryCheckNodeId = UINT32_MAX;
        if (!routes.empty()) {
            for (size_t ri = 0; ri < routes.size() && ri < 6; ++ri) {
                const auto& r = routes[ri];
                const uint64_t siteAddr = r.gateVA ? r.gateVA : r.refCodeVA;
                const uint64_t siteFn = r.refFunctionVA ? r.refFunctionVA : r.gateFunctionVA;
                const std::string fnLabel = !r.refFunctionName.empty() ? r.refFunctionName : hexVa(siteFn);
                const uint32_t checkId = upsertNode(
                    StartupStateGraphNodeKind::StringCheckSite,
                    siteAddr,
                    siteFn,
                    clipGraphLabel(fnLabel, 28),
                    r.gateVA ? (hexVa(r.gateVA) + ": " + clipGraphLabel(r.gateInsn, 22))
                             : ("ref @ " + hexVa(r.refCodeVA)),
                    r.summary.empty()
                        ? ("Checks initialization state inside " + fnLabel + " before displaying the uninitialized string.")
                        : r.summary,
                    4);
                if (primaryCheckNodeId == UINT32_MAX) primaryCheckNodeId = checkId;
                if (stringNodeId != UINT32_MAX) {
                    addEdge(checkId, stringNodeId, StartupStateGraphEdgeKind::TriggersString,
                            r.gateVA ? "if uninit" : "references");
                }
            }
        } else if (diag.valid && diag.resolvedStaticCodeRef && diag.targetFunctionVA != 0 &&
                   (!seed.isString || diag.targetFunctionVA != seed.va)) {
            primaryCheckNodeId = upsertNode(
                StartupStateGraphNodeKind::StringCheckSite,
                diag.targetFunctionVA,
                diag.targetFunctionVA,
                clipGraphLabel(diag.targetFunctionName.empty() ? hexVa(diag.targetFunctionVA) : diag.targetFunctionName, 28),
                hexVa(diag.targetFunctionVA),
                diag.summary,
                4);
            if (stringNodeId != UINT32_MAX) {
                addEdge(primaryCheckNodeId, stringNodeId, StartupStateGraphEdgeKind::TriggersString, "guards");
            }
        }

        // 4. Add State Variables, Initializer Functions, Prerequisite Gates, and 2nd-hop Callers
        for (const auto& dep : diag.stateDependencies) {
            if (graph.nodes.size() >= 96) break;
            const std::string varLbl = dep.stateVarLabel.empty() ? ("state_" + hexVa(dep.stateVarVA)) : dep.stateVarLabel;
            const uint32_t stateId = upsertNode(
                StartupStateGraphNodeKind::StateVariable,
                dep.stateVarVA,
                0,
                clipGraphLabel(varLbl, 28),
                hexVa(dep.stateVarVA),
                "Global state variable at " + hexVa(dep.stateVarVA) + " checked by " +
                    dep.checkFunctionName + " (" + dep.checkInsn + "). Must be set by an upstream initializer before this check runs.",
                3);

            // Connect state var -> check site
            uint32_t targetCheckId = primaryCheckNodeId;
            if (targetCheckId == UINT32_MAX && dep.checkSiteVA != 0) {
                targetCheckId = upsertNode(
                    StartupStateGraphNodeKind::StringCheckSite,
                    dep.checkSiteVA,
                    dep.checkFunctionVA,
                    clipGraphLabel(dep.checkFunctionName.empty() ? hexVa(dep.checkFunctionVA) : dep.checkFunctionName, 28),
                    hexVa(dep.checkSiteVA) + ": " + clipGraphLabel(dep.checkInsn, 20),
                    "Reads state variable " + hexVa(dep.stateVarVA) + " via " + dep.checkInsn + ".",
                    4);
                if (stringNodeId != UINT32_MAX) {
                    addEdge(targetCheckId, stringNodeId, StartupStateGraphEdgeKind::TriggersString, "if zero");
                }
            }
            if (targetCheckId != UINT32_MAX) {
                addEdge(stateId, targetCheckId, StartupStateGraphEdgeKind::ReadsState, "checked by");
            }

            // Active patch conflict blocking this state variable
            if (dep.bypassedByActivePatch && dep.conflictingPatchVA != 0) {
                const uint32_t conflictId = upsertNode(
                    StartupStateGraphNodeKind::PatchConflict,
                    dep.conflictingPatchVA,
                    0,
                    "Patch Conflict",
                    hexVa(dep.conflictingPatchVA),
                    dep.conflictDetail.empty()
                        ? ("Active patch at " + hexVa(dep.conflictingPatchVA) + " returns early before initializing " + hexVa(dep.stateVarVA) + ".")
                        : dep.conflictDetail,
                    0);
                graph.nodes[conflictId].hasPatchConflict = true;
                addEdge(conflictId, stateId, StartupStateGraphEdgeKind::BlocksByPatch, "skips init");
            }

            // Upstream writers / initializers
            for (size_t wi = 0; wi < dep.writers.size() && wi < 4; ++wi) {
                const auto& w = dep.writers[wi];
                if (!w.isEnablingWrite && dep.writers.size() > 1) continue;
                const uint64_t initFnVA = w.functionVA ? w.functionVA : w.writeVA;
                const std::string initName = w.functionName.empty() ? hexVa(initFnVA) : w.functionName;
                const uint32_t initId = upsertNode(
                    StartupStateGraphNodeKind::InitFunction,
                    initFnVA,
                    initFnVA,
                    clipGraphLabel(initName, 28),
                    "write @ " + hexVa(w.writeVA),
                    "Initializer function " + initName + " writes " + hexVa(dep.stateVarVA) +
                        " at " + hexVa(w.writeVA) + " (" + w.instructionText + ").",
                    2);
                addEdge(initId, stateId, StartupStateGraphEdgeKind::WritesState,
                        w.isEnablingWrite ? "initializes" : "writes");

                if (w.hasEnablerGate && w.enablerGateVA != 0) {
                    const uint32_t gateId = upsertNode(
                        StartupStateGraphNodeKind::PrerequisiteGate,
                        w.enablerGateVA,
                        initFnVA,
                        "Gate in " + clipGraphLabel(initName, 20),
                        hexVa(w.enablerGateVA) + ": " + clipGraphLabel(w.enablerGateInsn, 20),
                        w.enablerSummary.empty()
                            ? ("Conditional branch at " + hexVa(w.enablerGateVA) + " (" + w.enablerGateInsn +
                               ") controls whether " + initName + " executes its initialization write. Bypass THIS gate instead of the error string's jump.")
                            : w.enablerSummary,
                        0);
                    graph.nodes[gateId].hasBypassGate = true;
                    graph.nodes[gateId].gateVA = w.enablerGateVA;
                    graph.nodes[gateId].gateJumpsToAccept = w.enablerGateJumpsToAccept;
                    addEdge(gateId, initId, StartupStateGraphEdgeKind::ControlsCaller, "enables write");
                }

                // Walk 1 hop higher into callers of this initializer function so unconditional
                // initializers (e.g. init_platform_manager) expose the caller & prerequisite gate
                // that actually controls whether they ever execute!
                if (initFnVA != 0 && initFnVA != diag.targetFunctionVA &&
                    expandedUpstreams.insert(initFnVA).second && graph.nodes.size() < 88) {
                    const StagePrerequisiteDiagnosis upDiag = DiagnoseUnstartedFunctionPrerequisites(
                        binary, decoder, initFnVA, pristineBytes, functions, strings);
                    for (size_t ci = 0; ci < upDiag.callerStartGates.size() && ci < 4; ++ci) {
                        const auto& cg = upDiag.callerStartGates[ci];
                        const uint64_t callerFnVA = cg.functionVA ? cg.functionVA : cg.writeVA;
                        const std::string callerName = cg.functionName.empty() ? hexVa(callerFnVA) : cg.functionName;
                        const uint32_t callerId = upsertNode(
                            StartupStateGraphNodeKind::CallerFunction,
                            callerFnVA,
                            callerFnVA,
                            clipGraphLabel(callerName, 28),
                            "call @ " + hexVa(cg.writeVA),
                            "Upstream caller " + callerName + " invokes/starts " + initName +
                                " at " + hexVa(cg.writeVA) + " (" + cg.instructionText + ").",
                            1);
                        addEdge(callerId, initId, StartupStateGraphEdgeKind::CallsInit, "calls init");

                        if (cg.hasEnablerGate && cg.enablerGateVA != 0) {
                            const uint32_t cGateId = upsertNode(
                                StartupStateGraphNodeKind::PrerequisiteGate,
                                cg.enablerGateVA,
                                callerFnVA,
                                "Caller Gate (" + clipGraphLabel(callerName, 16) + ")",
                                hexVa(cg.enablerGateVA) + ": " + clipGraphLabel(cg.enablerGateInsn, 20),
                                "Branch at " + hexVa(cg.enablerGateVA) + " (" + cg.enablerGateInsn +
                                    ") in " + callerName + " controls whether " + initName +
                                    " is called. Bypassing this gate lets " + initName + " run naturally.",
                                0);
                            graph.nodes[cGateId].hasBypassGate = true;
                            graph.nodes[cGateId].gateVA = cg.enablerGateVA;
                            graph.nodes[cGateId].gateJumpsToAccept = cg.enablerGateJumpsToAccept;
                            addEdge(cGateId, callerId, StartupStateGraphEdgeKind::ControlsCaller, "allows call");
                        }
                    }
                }
            }
        }

        // 5. Direct callers / callback starters of the target check/stage function itself
        for (size_t ci = 0; ci < diag.callerStartGates.size() && ci < 4; ++ci) {
            if (graph.nodes.size() >= 96) break;
            const auto& cg = diag.callerStartGates[ci];
            const uint64_t callerFnVA = cg.functionVA ? cg.functionVA : cg.writeVA;
            const std::string callerName = cg.functionName.empty() ? hexVa(callerFnVA) : cg.functionName;
            const uint32_t callerId = upsertNode(
                StartupStateGraphNodeKind::CallerFunction,
                callerFnVA,
                callerFnVA,
                clipGraphLabel(callerName, 28),
                "start @ " + hexVa(cg.writeVA),
                "Caller/starter " + callerName + " reaches target stage at " + hexVa(cg.writeVA) +
                    " (" + cg.instructionText + ").",
                1);
            if (primaryCheckNodeId != UINT32_MAX) {
                addEdge(callerId, primaryCheckNodeId, StartupStateGraphEdgeKind::CallsInit, "invokes");
            }
            if (cg.hasEnablerGate && cg.enablerGateVA != 0) {
                const uint32_t cGateId = upsertNode(
                    StartupStateGraphNodeKind::PrerequisiteGate,
                    cg.enablerGateVA,
                    callerFnVA,
                    "Start Gate (" + clipGraphLabel(callerName, 16) + ")",
                    hexVa(cg.enablerGateVA) + ": " + clipGraphLabel(cg.enablerGateInsn, 20),
                    "Branch at " + hexVa(cg.enablerGateVA) + " (" + cg.enablerGateInsn +
                        ") controls whether " + callerName + " starts the downstream stage.",
                    0);
                graph.nodes[cGateId].hasBypassGate = true;
                graph.nodes[cGateId].gateVA = cg.enablerGateVA;
                graph.nodes[cGateId].gateJumpsToAccept = cg.enablerGateJumpsToAccept;
                addEdge(cGateId, callerId, StartupStateGraphEdgeKind::ControlsCaller, "enables start");
            }
        }
    }

    if (graph.nodes.empty()) {
        graph.summary = "No static references or startup prerequisites could be traced for the selected target.";
        return graph;
    }

    // 6. Compact layer columns & compute clean deterministic left-to-right layered layout
    std::vector<int> usedLayers;
    for (const auto& n : graph.nodes) {
        if (std::find(usedLayers.begin(), usedLayers.end(), n.layer) == usedLayers.end())
            usedLayers.push_back(n.layer);
    }
    std::sort(usedLayers.begin(), usedLayers.end());
    std::unordered_map<int, int> layerRemap;
    for (size_t i = 0; i < usedLayers.size(); ++i)
        layerRemap[usedLayers[i]] = static_cast<int>(i);

    std::vector<std::vector<uint32_t>> columns(usedLayers.size());
    for (auto& n : graph.nodes) {
        n.layer = layerRemap[n.layer];
        columns[static_cast<size_t>(n.layer)].push_back(n.id);
        switch (n.kind) {
        case StartupStateGraphNodeKind::UninitializedString: ++graph.uninitStringCount; break;
        case StartupStateGraphNodeKind::InitFunction:        ++graph.initializerCount; break;
        case StartupStateGraphNodeKind::PrerequisiteGate:    ++graph.gateCount; break;
        case StartupStateGraphNodeKind::PatchConflict:       ++graph.conflictCount; break;
        default: break;
        }
    }

    // One-pass barycenter ordering from right-to-left so upstream callers/gates line up
    // directly opposite the initializers and state variables they control.
    std::vector<float> orderRank(graph.nodes.size(), 0.0f);
    for (int col = static_cast<int>(columns.size()) - 1; col >= 0; --col) {
        auto& ids = columns[static_cast<size_t>(col)];
        if (col < static_cast<int>(columns.size()) - 1) {
            std::stable_sort(ids.begin(), ids.end(), [&](uint32_t a, uint32_t b) {
                auto bary = [&](uint32_t nid) -> float {
                    float sum = 0.0f;
                    int cnt = 0;
                    for (const auto& e : graph.edges) {
                        if (e.fromId == nid) { sum += orderRank[e.toId]; ++cnt; }
                    }
                    return cnt ? (sum / static_cast<float>(cnt)) : static_cast<float>(nid);
                };
                return bary(a) < bary(b);
            });
        }
        for (size_t r = 0; r < ids.size(); ++r)
            orderRank[ids[r]] = static_cast<float>(r);
    }

    constexpr float kNodeW = 224.0f;
    constexpr float kNodeH = 74.0f;
    constexpr float kColGap = 86.0f;
    constexpr float kRowGap = 28.0f;
    constexpr float kPadX = 28.0f;
    constexpr float kPadY = 28.0f;

    float maxColHeight = 0.0f;
    for (const auto& colIds : columns) {
        const float h = colIds.empty() ? 0.0f
            : static_cast<float>(colIds.size()) * kNodeH + static_cast<float>(colIds.size() - 1) * kRowGap;
        if (h > maxColHeight) maxColHeight = h;
    }

    for (size_t c = 0; c < columns.size(); ++c) {
        const auto& colIds = columns[c];
        const float colH = colIds.empty() ? 0.0f
            : static_cast<float>(colIds.size()) * kNodeH + static_cast<float>(colIds.size() - 1) * kRowGap;
        const float startY = kPadY + std::max(0.0f, (maxColHeight - colH) * 0.5f);
        const float x = kPadX + static_cast<float>(c) * (kNodeW + kColGap);
        for (size_t r = 0; r < colIds.size(); ++r) {
            auto& n = graph.nodes[colIds[r]];
            n.x = x;
            n.y = startY + static_cast<float>(r) * (kNodeH + kRowGap);
            n.width = kNodeW;
            n.height = kNodeH;
        }
    }

    graph.boundsWidth = kPadX * 2.0f + (columns.empty() ? 0.0f
        : static_cast<float>(columns.size()) * kNodeW + static_cast<float>(columns.size() - 1) * kColGap);
    graph.boundsHeight = kPadY * 2.0f + maxColHeight;
    graph.valid = true;

    char sumBuf[256];
    std::snprintf(sumBuf, sizeof(sumBuf),
                  "Startup State Graph: %zu node(s), %zu link(s) — %zu uninit string(s), %zu initializer(s), %zu prerequisite gate(s)%s.",
                  graph.nodes.size(), graph.edges.size(),
                  graph.uninitStringCount, graph.initializerCount, graph.gateCount,
                  graph.conflictCount ? (", " + std::to_string(graph.conflictCount) + " patch conflict(s)").c_str() : "");
    graph.summary = sumBuf;
    return graph;
}

namespace {

bool buildVerifiedGateBypassBytes(const BinaryFile& binary,
                                  uint64_t gateVA,
                                  uint32_t gateSize,
                                  bool jumpToAccept,
                                  std::vector<uint8_t>& origOut,
                                  std::vector<uint8_t>& patchedOut) {
    origOut.clear();
    patchedOut.clear();
    if (!binary.loaded() || gateVA == 0 || gateSize < 2 || gateSize > 8) return false;
    size_t avail = 0;
    const uint8_t* p = binary.ptrFromVA(gateVA, avail);
    if (!p || avail < gateSize) return false;

    const bool isShortJcc = (gateSize == 2 && p[0] >= 0x70u && p[0] <= 0x7Fu);
    const bool isNearJcc  = (gateSize == 6 && p[0] == 0x0Fu && p[1] >= 0x80u && p[1] <= 0x8Fu);
    const bool isJcxz     = (gateSize == 2 && p[0] == 0xE3u);
    if (!isShortJcc && !isNearJcc && !isJcxz) return false;

    origOut.assign(p, p + gateSize);
    if (!jumpToAccept) {
        // Branch jumps into error / skips accept -> NOP it out so execution falls through
        patchedOut.assign(gateSize, 0x90u);
        return origOut != patchedOut;
    }
    // Branch jumps to accept/init -> force unconditional jump to same target
    if (isShortJcc || isJcxz) {
        patchedOut = { 0xEBu, p[1] };
        return origOut != patchedOut;
    }
    if (isNearJcc) {
        int32_t rel32 = 0;
        std::memcpy(&rel32, p + 2, 4);
        const int64_t newRel = static_cast<int64_t>(rel32) + 1; // E9 is 5 bytes instead of 6
        if (newRel < INT32_MIN || newRel > INT32_MAX) return false;
        const int32_t d = static_cast<int32_t>(newRel);
        patchedOut.assign(6, 0x90u);
        patchedOut[0] = 0xE9u;
        std::memcpy(patchedOut.data() + 1, &d, 4);
        return origOut != patchedOut;
    }
    return false;
}

struct GateLocalAnalysis {
    uint64_t testedStateVarVA = 0;
    uint64_t getterFnVA = 0;
    bool testsNullPointer = false;
    int testedReg = -1; // 0=rax..15=r15
    bool successPathDerefsTestedReg = false;
    std::string conditionSummary;
};

const char* gpr64Name(int reg) noexcept {
    static const char* const kNames[16] = {
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
    };
    return (reg >= 0 && reg < 16) ? kNames[reg] : "reg";
}

// Peek inside a small singleton getter (e.g. PlatformManager::GetInstance():
// `mov rax, [rip+g_pm]; ret` or `jmp thunk -> mov rax, [rip+g_pm]; ret`)
// and return the global pointer VA it loads into RAX/EAX.
uint64_t probeSingletonGetterGlobalVA(const BinaryFile& binary, uint64_t fnVA, int depth = 0) {
    if (!binary.loaded() || fnVA == 0 || depth > 1) return 0;
    size_t avail = 0;
    const uint8_t* p = binary.ptrFromVA(fnVA, avail);
    if (!p || avail < 2) return 0;
    auto readI32 = [](const uint8_t* q) -> int32_t { int32_t v = 0; std::memcpy(&v, q, 4); return v; };
    auto readU32 = [](const uint8_t* q) -> uint32_t { uint32_t v = 0; std::memcpy(&v, q, 4); return v; };

    // Follow a single jump thunk (E9 rel32)
    if (avail >= 5 && p[0] == 0xE9u) {
        const uint64_t target = static_cast<uint64_t>(static_cast<int64_t>(fnVA + 5) + readI32(p + 1));
        return probeSingletonGetterGlobalVA(binary, target, depth + 1);
    }

    const bool is64 = binary.is64Bit();
    const size_t scanLen = std::min<size_t>(avail, 48u);
    uint64_t loadedGlobalVA = 0;
    for (size_t i = 0; i < scanLen; ) {
        const uint64_t va = fnVA + i;
        if (p[i] == 0xC3u || p[i] == 0xC2u) {
            return loadedGlobalVA;
        }
        if (p[i] == 0xCCu) break;
        if (is64) {
            size_t k = i;
            uint8_t rex = 0;
            if (p[k] >= 0x40u && p[k] <= 0x4Fu) { rex = p[k]; ++k; }
            if (k >= scanLen) break;
            // mov rax, [rip+disp32] (48 8B 05 disp32) or lea rax, [rip+disp32] (48 8D 05 disp32)
            if (k + 6 <= scanLen && (p[k] == 0x8Bu || p[k] == 0x8Du) && (p[k + 1] & 0xC7u) == 0x05u) {
                const int dstReg = static_cast<int>((p[k + 1] >> 3) & 7u) + ((rex & 0x04u) ? 8 : 0);
                if (dstReg == 0 && (rex & 0x08u)) {
                    loadedGlobalVA = static_cast<uint64_t>(static_cast<int64_t>(fnVA + k + 6) + readI32(p + k + 2));
                }
                i = k + 6;
                continue;
            }
            // Tail-call jmp rel32 inside tiny wrapper
            if (p[k] == 0xE9u && k + 5 <= scanLen && loadedGlobalVA == 0) {
                const uint64_t target = static_cast<uint64_t>(static_cast<int64_t>(va + (k - i) + 5) + readI32(p + k + 1));
                return probeSingletonGetterGlobalVA(binary, target, depth + 1);
            }
        } else {
            // x86 32-bit: mov eax, [abs32] (A1 abs32) or mov eax, [disp32] (8B 05 abs32)
            if (p[i] == 0xA1u && i + 5 <= scanLen) {
                loadedGlobalVA = readU32(p + i + 1);
                i += 5;
                continue;
            }
            if (p[i] == 0x8Bu && i + 6 <= scanLen && p[i + 1] == 0x05u) {
                loadedGlobalVA = readU32(p + i + 2);
                i += 6;
                continue;
            }
        }
        ++i;
    }
    return 0;
}

GateLocalAnalysis inspectGateConditionAndFallthrough(
    const BinaryFile& binary,
    uint64_t gateVA,
    uint32_t gateSize,
    bool gateJumpsToError) {
    GateLocalAnalysis info;
    if (!binary.loaded() || gateVA == 0 || gateSize < 2) return info;
    const bool is64 = binary.is64Bit();
    auto readI32 = [](const uint8_t* q) -> int32_t { int32_t v = 0; std::memcpy(&v, q, 4); return v; };
    auto readU32 = [](const uint8_t* q) -> uint32_t { uint32_t v = 0; std::memcpy(&v, q, 4); return v; };

    // 1. Inspect up to 64 bytes immediately preceding gateVA
    const uint64_t preStart = gateVA > 64 ? (gateVA - 64) : gateVA;
    size_t preAvail = 0;
    const uint8_t* pre = binary.ptrFromVA(preStart, preAvail);
    if (pre && preAvail > 0) {
        const size_t preLen = std::min<size_t>(preAvail, static_cast<size_t>(gateVA - preStart));
        // Scan forward in the short window so later (closer-to-gate) observations win;
        // reset whenever crossing an earlier branch/ret boundary so Branch #2 never inherits Branch #1's state.
        for (size_t i = 0; i < preLen; ++i) {
            const uint64_t va = preStart + i;
            if (pre[i] == 0xC3u || pre[i] == 0xCCu) {
                info = {};
                continue;
            }
            if (i + 2 <= preLen && (pre[i] == 0xEBu || (pre[i] >= 0x70u && pre[i] <= 0x7Fu))) {
                info = {};
                i += 1;
                continue;
            }
            if (i + 6 <= preLen && pre[i] == 0x0Fu && pre[i + 1] >= 0x80u && pre[i + 1] <= 0x8Fu) {
                info = {};
                i += 5;
                continue;
            }
            // call rel32 (E8) -> check if it's a singleton getter returning [rip+g_singleton] in RAX/EAX
            if (i + 5 <= preLen && pre[i] == 0xE8u) {
                const uint64_t calleeVA = static_cast<uint64_t>(static_cast<int64_t>(va + 5) + readI32(pre + i + 1));
                const uint64_t gVA = probeSingletonGetterGlobalVA(binary, calleeVA);
                if (gVA != 0) {
                    info.testedStateVarVA = gVA;
                    info.getterFnVA = calleeVA;
                    info.testedReg = 0; // RAX/EAX
                    info.testsNullPointer = false;
                    info.conditionSummary = "call " + hexVa(calleeVA) + " -> [" + hexVa(gVA) + "]";
                } else {
                    // Any opaque call clobbers RAX/EAX
                    if (info.testedReg == 0) info.testedReg = -1;
                }
                i += 4;
                continue;
            }
            if (is64) {
                // cmp byte/dword [rip+disp32], imm8 (80 3D / 83 3D)
                if (i + 7 <= preLen && (pre[i] == 0x80u || pre[i] == 0x83u) && pre[i + 1] == 0x3Du) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(pre + i + 2));
                    info.testedStateVarVA = memVA;
                    info.getterFnVA = 0;
                    info.testsNullPointer = false;
                    info.testedReg = -1;
                    info.conditionSummary = "cmp [" + hexVa(memVA) + "], " + std::to_string(pre[i + 6]);
                    i += 6;
                    continue;
                }
                // cmp dword [rip+disp32], imm32 (81 3D disp32 imm32)
                if (i + 10 <= preLen && pre[i] == 0x81u && pre[i + 1] == 0x3Du) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(va + 10) + readI32(pre + i + 2));
                    const uint32_t imm = readU32(pre + i + 6);
                    info.testedStateVarVA = memVA;
                    info.getterFnVA = 0;
                    info.testsNullPointer = false;
                    info.testedReg = -1;
                    info.conditionSummary = "cmp dword [" + hexVa(memVA) + "], " + std::to_string(imm);
                    i += 9;
                    continue;
                }
                // test byte [rip+disp32], imm8 (F6 05)
                if (i + 7 <= preLen && pre[i] == 0xF6u && pre[i + 1] == 0x05u) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + readI32(pre + i + 2));
                    info.testedStateVarVA = memVA;
                    info.getterFnVA = 0;
                    info.testsNullPointer = false;
                    info.testedReg = -1;
                    info.conditionSummary = "test byte [" + hexVa(memVA) + "], " + hexVa(pre[i + 6]);
                    i += 6;
                    continue;
                }
                // Optional REX prefix
                size_t k = i;
                uint8_t rex = 0;
                if (pre[k] >= 0x40u && pre[k] <= 0x4Fu) { rex = pre[k]; ++k; }
                if (k >= preLen) continue;

                // REX.W cmp qword [rip+disp32], imm8 (48 83 3D disp32 imm8) — MSVC x64's #1 null-pointer guard!
                if (k + 7 <= preLen && (rex & 0x08u) && pre[k] == 0x83u && pre[k + 1] == 0x3Du) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(preStart + k + 7) + readI32(pre + k + 2));
                    const uint8_t imm8 = pre[k + 6];
                    info.testedStateVarVA = memVA;
                    info.getterFnVA = 0;
                    info.testedReg = -1;
                    info.testsNullPointer = (imm8 == 0u);
                    info.conditionSummary = "cmp qword [" + hexVa(memVA) + "], " + std::to_string(imm8);
                    i = k + 6;
                    continue;
                }
                // REX.W cmp qword [rip+disp32], imm32 (48 81 3D disp32 imm32)
                if (k + 10 <= preLen && (rex & 0x08u) && pre[k] == 0x81u && pre[k + 1] == 0x3Du) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(preStart + k + 10) + readI32(pre + k + 2));
                    const uint32_t imm32 = readU32(pre + k + 6);
                    info.testedStateVarVA = memVA;
                    info.getterFnVA = 0;
                    info.testedReg = -1;
                    info.testsNullPointer = (imm32 == 0u);
                    info.conditionSummary = "cmp qword [" + hexVa(memVA) + "], " + std::to_string(imm32);
                    i = k + 9;
                    continue;
                }
                // mov/cmp/test reg, [rip+disp32]
                if (k + 6 <= preLen &&
                    (pre[k] == 0x8Au || pre[k] == 0x8Bu || pre[k] == 0x3Au || pre[k] == 0x3Bu ||
                     pre[k] == 0x84u || pre[k] == 0x85u) &&
                    (pre[k + 1] & 0xC7u) == 0x05u) {
                    const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(preStart + k + 6) + readI32(pre + k + 2));
                    const int dstReg = ((pre[k + 1] >> 3) & 7) + ((rex & 0x04u) ? 8 : 0);
                    info.testedStateVarVA = memVA;
                    info.getterFnVA = 0;
                    if (pre[k] == 0x8Bu && (rex & 0x08u)) {
                        info.testedReg = dstReg;
                        info.conditionSummary = std::string("mov ") + gpr64Name(dstReg) + ", [" + hexVa(memVA) + "]";
                    } else {
                        info.conditionSummary = std::string(pre[k] == 0x8Au || pre[k] == 0x8Bu ? "load " : "check ") +
                                                "[" + hexVa(memVA) + "]";
                    }
                    i = k + 5;
                    continue;
                }
                // mov dst, src (89 /r or 8B /r, mod=3) -> preserve testedReg alias across register moves
                if (k + 2 <= preLen && (pre[k] == 0x89u || pre[k] == 0x8Bu) && (pre[k + 1] & 0xC0u) == 0xC0u) {
                    const int regFld = ((pre[k + 1] >> 3) & 7) + ((rex & 0x04u) ? 8 : 0);
                    const int rmFld  = (pre[k + 1] & 7) + ((rex & 0x01u) ? 8 : 0);
                    const int srcReg = (pre[k] == 0x89u) ? regFld : rmFld;
                    const int dstReg = (pre[k] == 0x89u) ? rmFld  : regFld;
                    if (info.testedReg >= 0 && srcReg == info.testedReg && (rex & 0x08u)) {
                        info.testedReg = dstReg;
                    }
                    i = k + 1;
                    continue;
                }
                // test reg, reg (85 C0..FF or 84 C0..FF)
                if (k + 2 <= preLen && (pre[k] == 0x85u || pre[k] == 0x84u) && (pre[k + 1] & 0xC0u) == 0xC0u) {
                    const int r1 = ((pre[k + 1] >> 3) & 7) + ((rex & 0x04u) ? 8 : 0);
                    const int r2 = (pre[k + 1] & 7) + ((rex & 0x01u) ? 8 : 0);
                    if (r1 == r2) {
                        info.testsNullPointer = (pre[k] == 0x85u && ((rex & 0x08u) != 0 || info.testedReg == r1));
                        info.testedReg = r1;
                        if (info.testedStateVarVA != 0 && !info.conditionSummary.empty()) {
                            info.conditionSummary += "; test " + std::string(gpr64Name(r1)) + ", " + gpr64Name(r1);
                        } else {
                            info.conditionSummary = "test " + std::string(gpr64Name(r1)) + ", " + gpr64Name(r1);
                        }
                        i = k + 1;
                        continue;
                    }
                }
                // cmp reg, 0 (83 F8..FF 00)
                if (k + 3 <= preLen && pre[k] == 0x83u && (pre[k + 1] & 0xF8u) == 0xF8u && pre[k + 2] == 0x00u) {
                    const int r = (pre[k + 1] & 7) + ((rex & 0x01u) ? 8 : 0);
                    info.testsNullPointer = ((rex & 0x08u) != 0 || info.testedReg == r);
                    info.testedReg = r;
                    if (info.testedStateVarVA != 0 && !info.conditionSummary.empty()) {
                        info.conditionSummary += "; cmp " + std::string(gpr64Name(r)) + ", 0";
                    } else {
                        info.conditionSummary = "cmp " + std::string(gpr64Name(r)) + ", 0";
                    }
                    i = k + 2;
                    continue;
                }
                // cmp byte/dword/qword [reg+disp8], 0 (80/83 78..7F disp8 00)
                if (k + 4 <= preLen && (pre[k] == 0x80u || pre[k] == 0x83u) &&
                    (pre[k + 1] & 0xF8u) == 0x78u && pre[k + 3] == 0x00u) {
                    const int baseReg = (pre[k + 1] & 7) + ((rex & 0x01u) ? 8 : 0);
                    const int8_t disp = static_cast<int8_t>(pre[k + 2]);
                    char buf[72];
                    std::snprintf(buf, sizeof(buf), "cmp %s[%s+0x%X], 0",
                                  (pre[k] == 0x83u && (rex & 0x08u)) ? "qword " : "",
                                  gpr64Name(baseReg), static_cast<unsigned>(disp & 0xFF));
                    info.conditionSummary = buf;
                    info.testsNullPointer = (pre[k] == 0x83u && (rex & 0x08u));
                    info.testedReg = -1;
                    i = k + 3;
                    continue;
                }
                // cmp byte/dword/qword [reg+disp32], 0 (80/83 B8..BF disp32 00)
                if (k + 7 <= preLen && (pre[k] == 0x80u || pre[k] == 0x83u) &&
                    (pre[k + 1] & 0xF8u) == 0xB8u && pre[k + 6] == 0x00u) {
                    const int baseReg = (pre[k + 1] & 7) + ((rex & 0x01u) ? 8 : 0);
                    const int32_t disp = readI32(pre + k + 2);
                    char buf[72];
                    std::snprintf(buf, sizeof(buf), "cmp %s[%s+0x%X], 0",
                                  (pre[k] == 0x83u && (rex & 0x08u)) ? "qword " : "",
                                  gpr64Name(baseReg), static_cast<unsigned>(disp));
                    info.conditionSummary = buf;
                    info.testsNullPointer = (pre[k] == 0x83u && (rex & 0x08u));
                    info.testedReg = -1;
                    i = k + 6;
                    continue;
                }
            } else {
                // x86 32-bit patterns
                if (i + 7 <= preLen && (pre[i] == 0x80u || pre[i] == 0x83u) && pre[i + 1] == 0x3Du) {
                    const uint64_t memVA = readU32(pre + i + 2);
                    info.testedStateVarVA = memVA;
                    info.getterFnVA = 0;
                    info.testsNullPointer = (pre[i] == 0x83u && pre[i + 6] == 0u);
                    info.conditionSummary = "cmp [" + hexVa(memVA) + "], " + std::to_string(pre[i + 6]);
                    i += 6;
                    continue;
                }
                if (i + 5 <= preLen && pre[i] == 0xA1u) {
                    info.testedStateVarVA = readU32(pre + i + 1);
                    info.getterFnVA = 0;
                    info.testedReg = 0;
                    info.conditionSummary = "mov eax, [" + hexVa(info.testedStateVarVA) + "]";
                    i += 4;
                    continue;
                }
                if (i + 2 <= preLen && pre[i] == 0x85u && (pre[i + 1] & 0xC0u) == 0xC0u) {
                    const int r1 = (pre[i + 1] >> 3) & 7;
                    const int r2 = pre[i + 1] & 7;
                    if (r1 == r2) {
                        info.testsNullPointer = true;
                        info.testedReg = r1;
                        info.conditionSummary = "test reg, reg";
                        i += 1;
                        continue;
                    }
                }
            }
        }
    }

    // 2. Inspect up to 64 bytes on the success path right after the branch to detect
    //    immediate dereference of a null-tested pointer register, a register copy/alias of it,
    //    or a reload of the same null-tested global singleton pointer (`mov rcx, [rip+g_pm]; mov rax, [rcx]`).
    if (info.testsNullPointer && (info.testedReg >= 0 || info.testedStateVarVA != 0)) {
        size_t gAvail = 0;
        const uint8_t* gp = binary.ptrFromVA(gateVA, gAvail);
        uint64_t successVA = 0;
        if (gateJumpsToError) {
            successVA = gateVA + gateSize;
        } else if (gp && gAvail >= gateSize) {
            if (gateSize == 2 && gp[0] >= 0x70u && gp[0] <= 0x7Fu) {
                successVA = static_cast<uint64_t>(static_cast<int64_t>(gateVA + 2) + static_cast<int8_t>(gp[1]));
            } else if (gateSize == 6 && gp[0] == 0x0Fu && gp[1] >= 0x80u && gp[1] <= 0x8Fu) {
                successVA = static_cast<uint64_t>(static_cast<int64_t>(gateVA + 6) + readI32(gp + 2));
            }
        }
        size_t sAvail = 0;
        const uint8_t* sp = successVA ? binary.ptrFromVA(successVA, sAvail) : nullptr;
        if (sp && sAvail >= 2) {
            const size_t sLen = std::min<size_t>(sAvail, 64u);
            uint16_t nullRegMask = (info.testedReg >= 0 && info.testedReg < 16)
                                 ? static_cast<uint16_t>(1u << info.testedReg) : 0u;
            for (size_t i = 0; i < sLen; ) {
                const uint64_t curVA = successVA + i;
                size_t k = i;
                uint8_t rex = 0;
                if (is64 && sp[k] >= 0x40u && sp[k] <= 0x4Fu) { rex = sp[k]; ++k; }
                if (k >= sLen) break;
                const uint8_t op = sp[k];
                if (op == 0xC3u || op == 0xCCu || op == 0xEBu || op == 0xE9u) break;
                // Stop at another conditional branch
                if ((op >= 0x70u && op <= 0x7Fu) ||
                    (op == 0x0Fu && k + 1 < sLen && sp[k + 1] >= 0x80u && sp[k + 1] <= 0x8Fu)) {
                    break;
                }
                // call rel32 (E8) -> if it calls the same singleton getter, RAX holds the null pointer again
                if (op == 0xE8u && k + 5 <= sLen) {
                    const uint64_t calleeVA = static_cast<uint64_t>(static_cast<int64_t>(curVA + (k - i) + 5) + readI32(sp + k + 1));
                    if (info.getterFnVA != 0 && calleeVA == info.getterFnVA) {
                        nullRegMask |= 1u; // RAX
                    } else if (info.testedStateVarVA != 0 &&
                               probeSingletonGetterGlobalVA(binary, calleeVA) == info.testedStateVarVA) {
                        nullRegMask |= 1u;
                    } else {
                        // Volatile call clobbers RAX/RCX/RDX/R8-R11 (keep callee-saved bits)
                        nullRegMask &= static_cast<uint16_t>(~((1u << 0) | (1u << 1) | (1u << 2) | (1u << 8) | (1u << 9) | (1u << 10) | (1u << 11)));
                    }
                    i = k + 5;
                    continue;
                }
                // Register-to-register mov (89 /r or 8B /r with mod==3): propagate or clear nullRegMask!
                if ((op == 0x89u || op == 0x8Bu) && k + 1 < sLen && (sp[k + 1] & 0xC0u) == 0xC0u) {
                    const int regFld = static_cast<int>((sp[k + 1] >> 3) & 7u) + ((rex & 0x04u) ? 8 : 0);
                    const int rmFld  = static_cast<int>(sp[k + 1] & 7u) + ((rex & 0x01u) ? 8 : 0);
                    const int srcReg = (op == 0x89u) ? regFld : rmFld;
                    const int dstReg = (op == 0x89u) ? rmFld  : regFld;
                    if (nullRegMask & static_cast<uint16_t>(1u << srcReg)) {
                        nullRegMask |= static_cast<uint16_t>(1u << dstReg);
                    } else {
                        nullRegMask &= static_cast<uint16_t>(~(1u << dstReg));
                    }
                    i = k + 2;
                    continue;
                }
                // xor reg, reg (31 /r or 33 /r with mod==3) -> zeroes dstReg (clears tracked null ptr)
                if ((op == 0x31u || op == 0x33u) && k + 1 < sLen && (sp[k + 1] & 0xC0u) == 0xC0u) {
                    const int rmFld = static_cast<int>(sp[k + 1] & 7u) + ((rex & 0x01u) ? 8 : 0);
                    nullRegMask &= static_cast<uint16_t>(~(1u << rmFld));
                    i = k + 2;
                    continue;
                }
                // x86-32 mov eax, [abs32] (A1 abs32) reloading testedStateVarVA
                if (!is64 && op == 0xA1u && k + 5 <= sLen) {
                    if (info.testedStateVarVA != 0 && readU32(sp + k + 1) == info.testedStateVarVA) {
                        nullRegMask |= 1u;
                    } else {
                        nullRegMask &= static_cast<uint16_t>(~1u);
                    }
                    i = k + 5;
                    continue;
                }
                // Memory opcodes: mov/cmp/add/sub/call-indirect/movzx/movsx/lea/test-mem
                bool isMemOp = (op == 0x8Au || op == 0x8Bu || op == 0x88u || op == 0x89u ||
                                op == 0x8Du || op == 0x39u || op == 0x3Bu || op == 0xFFu ||
                                op == 0x80u || op == 0x81u || op == 0x83u || op == 0xF6u || op == 0xF7u);
                size_t modIdx = k + 1;
                if (op == 0x0Fu && k + 2 < sLen &&
                    (sp[k + 1] == 0xB6u || sp[k + 1] == 0xB7u || sp[k + 1] == 0xBEu || sp[k + 1] == 0xBFu)) {
                    isMemOp = true;
                    modIdx = k + 2;
                }
                if (isMemOp && modIdx < sLen) {
                    const uint8_t modrm = sp[modIdx];
                    const uint8_t mod = (modrm >> 6) & 3u;
                    const uint8_t rm = modrm & 7u;
                    const int regFld = static_cast<int>((modrm >> 3) & 7u) + ((rex & 0x04u) ? 8 : 0);
                    const int baseReg = static_cast<int>(rm) + ((rex & 0x01u) ? 8 : 0);

                    // Reload of the same null-tested global pointer: `mov dst, [rip+testedStateVarVA]`
                    if (is64 && op == 0x8Bu && (rex & 0x08u) && mod == 0u && rm == 5u && modIdx + 5 <= sLen) {
                        const uint64_t memVA = static_cast<uint64_t>(static_cast<int64_t>(curVA + (modIdx - i) + 5) + readI32(sp + modIdx + 1));
                        if (info.testedStateVarVA != 0 && memVA == info.testedStateVarVA) {
                            nullRegMask |= static_cast<uint16_t>(1u << regFld);
                        } else {
                            nullRegMask &= static_cast<uint16_t>(~(1u << regFld));
                        }
                        i = modIdx + 5;
                        continue;
                    }
                    // Dereference through any register in nullRegMask! (Exclude LEA 0x8D which only computes address)
                    if (op != 0x8Du && mod != 3u && !(mod == 0u && rm == 5u)) {
                        int derefBase = baseReg;
                        if (rm == 4u && modIdx + 1 < sLen) {
                            const uint8_t sib = sp[modIdx + 1];
                            const uint8_t sibBase = sib & 7u;
                            derefBase = (sibBase == 5u && mod == 0u) ? -1 : (static_cast<int>(sibBase) + ((rex & 0x01u) ? 8 : 0));
                        }
                        if (derefBase >= 0 && derefBase < 16 && (nullRegMask & static_cast<uint16_t>(1u << derefBase))) {
                            info.successPathDerefsTestedReg = true;
                            break;
                        }
                    }
                    // If a load/lea overwrites a tracked register from another source, clear its bit
                    if ((op == 0x8Bu || op == 0x8Au || op == 0x8Du || op == 0x0Fu) && regFld >= 0 && regFld < 16) {
                        nullRegMask &= static_cast<uint16_t>(~(1u << regFld));
                    }
                    // Advance past full instruction (ModRM + optional SIB + disp + imm)
                    size_t step = (modIdx - i) + 1;
                    if (rm == 4u && mod != 3u) step += 1; // SIB
                    if (mod == 1u) step += 1;
                    else if (mod == 2u || (mod == 0u && rm == 5u)) step += 4;
                    if (op == 0x80u || op == 0x83u) step += 1;
                    else if (op == 0x81u) step += 4;
                    else if (op == 0xF6u && ((modrm >> 3) & 7u) <= 1u) step += 1;
                    else if (op == 0xF7u && ((modrm >> 3) & 7u) <= 1u) step += 4;
                    i += std::max<size_t>(step, 1u);
                    continue;
                }
                // mov reg, imm32/64 overwrites dstReg
                if (op >= 0xB8u && op <= 0xBFu) {
                    const int dstReg = static_cast<int>(op - 0xB8u) + ((rex & 0x01u) ? 8 : 0);
                    nullRegMask &= static_cast<uint16_t>(~(1u << dstReg));
                    i = k + ((rex & 0x08u) ? 9u : 5u);
                    continue;
                }
                ++i;
            }
        }
    }

    return info;
}

} // namespace

MultiBranchPathReport AnalyzeMultiBranchStringPaths(
    const BinaryFile& binary,
    IDisassembler* decoder,
    std::span<const uint8_t> pristineBytes,
    std::span<const StartupFunctionSpan> functions,
    std::span<const StartupStringRef> strings,
    uint64_t seedTargetVA,
    std::string_view seedTextHint,
    std::span<const uint64_t> knownRefCodeVAs,
    BranchSteeringGoal goal,
    bool exactCaseOnly) {
    MultiBranchPathReport report;
    report.goal = goal;
    report.exactCaseOnly = exactCaseOnly;
    if (!binary.loaded()) {
        report.decisionSummary = "Load a binary to compare branches and decide which path to patch.";
        return report;
    }

    std::vector<StartupFunctionSpan> sortedFuncs(functions.begin(), functions.end());
    std::sort(sortedFuncs.begin(), sortedFuncs.end(),
              [](const StartupFunctionSpan& a, const StartupFunctionSpan& b) { return a.address < b.address; });

    auto findSpanForVA = [&](uint64_t va) -> StartupFunctionSpan {
        for (const auto& f : sortedFuncs) {
            const uint64_t fEnd = f.address + (f.size ? f.size : 512u);
            if (va >= f.address && va < fEnd) return f;
        }
        StartupFunctionSpan synth;
        synth.address = (va > 192) ? (va - 192) : va;
        synth.size = 320;
        synth.name = "sub_" + hexVa(synth.address).substr(2);
        return synth;
    };

    auto isExecutableVA = [&](uint64_t va) -> bool {
        if (!va) return false;
        const uint64_t imgBase = binary.imageBase();
        for (const auto& s : binary.sections()) {
            if (!s.executable) continue;
            const uint64_t sv = imgBase + s.virtualAddress;
            const uint64_t sp = (std::max)(static_cast<uint64_t>(s.virtualSize), static_cast<uint64_t>(s.rawSize));
            if (va >= sv && va < sv + sp) return true;
        }
        return false;
    };

    // 1. Resolve target string(s). Exact-case match is ALWAYS placed first; case-insensitive
    //    siblings (e.g. "platform manager not initialized" + "Platform Manager not initialized")
    //    are only grouped when exactCaseOnly == false.
    std::unordered_set<uint64_t> seenStrVAs;
    std::string seedText(seedTextHint);
    const bool seedIsCodeVA = (seedTargetVA != 0 && isExecutableVA(seedTargetVA));
    if (seedTargetVA != 0 && !seedIsCodeVA) {
        for (const auto& s : strings) {
            if (s.address == seedTargetVA) {
                if (seedText.empty()) seedText = s.text;
                if (seenStrVAs.insert(s.address).second) report.matchedStrings.push_back(s);
                break;
            }
        }
        if (report.matchedStrings.empty()) {
            if (seedText.empty()) seedText = readShortPrintableStringAtVA(binary, seedTargetVA);
            if (!seedText.empty() && seenStrVAs.insert(seedTargetVA).second) {
                report.matchedStrings.push_back({ seedTargetVA, seedText });
            }
        }
        if (!exactCaseOnly && !seedText.empty()) {
            const std::string lowSeed = toLower(seedText);
            for (const auto& s : strings) {
                if (s.address == 0 || s.text.empty()) continue;
                if (toLower(s.text) == lowSeed && seenStrVAs.insert(s.address).second) {
                    report.matchedStrings.push_back(s);
                    if (report.matchedStrings.size() >= 8) break;
                }
            }
        }
    } else if (!seedIsCodeVA && !seedText.empty()) {
        const std::string lowQuery = toLower(seedText);
        // Priority 1: Exact-case full matches first
        for (const auto& s : strings) {
            if (s.address == 0 || s.text.empty()) continue;
            if (s.text == seedText && seenStrVAs.insert(s.address).second) {
                report.matchedStrings.push_back(s);
                if (report.matchedStrings.size() >= 8) break;
            }
        }
        // Priority 2: Case-insensitive full matches (when exactCaseOnly == false)
        if (!exactCaseOnly && report.matchedStrings.size() < 8) {
            for (const auto& s : strings) {
                if (s.address == 0 || s.text.empty()) continue;
                if (toLower(s.text) == lowQuery && seenStrVAs.insert(s.address).second) {
                    report.matchedStrings.push_back(s);
                    if (report.matchedStrings.size() >= 8) break;
                }
            }
        }
        // Priority 3: Exact-case substring matches (if no full match existed)
        if (report.matchedStrings.empty()) {
            for (const auto& s : strings) {
                if (s.address == 0 || s.text.empty()) continue;
                if (s.text.find(seedText) != std::string::npos && seenStrVAs.insert(s.address).second) {
                    report.matchedStrings.push_back(s);
                    if (report.matchedStrings.size() >= 8) break;
                }
            }
        }
        // Priority 4: Case-insensitive substring matches (if still empty and !exactCaseOnly)
        if (!exactCaseOnly && report.matchedStrings.empty()) {
            for (const auto& s : strings) {
                if (s.address == 0 || s.text.empty()) continue;
                if (toLower(s.text).find(lowQuery) != std::string::npos && seenStrVAs.insert(s.address).second) {
                    report.matchedStrings.push_back(s);
                    if (report.matchedStrings.size() >= 8) break;
                }
            }
        }
    } else if (!seedIsCodeVA) {
        // Auto mode: collect uninitialized strings
        for (const auto& s : strings) {
            if (s.address == 0 || s.text.empty()) continue;
            if (looksLikeUninitializedErrorString(s.text) && seenStrVAs.insert(s.address).second) {
                report.matchedStrings.push_back(s);
                if (report.matchedStrings.size() >= 8) break;
            }
        }
    }

    if (seedIsCodeVA && seedText.empty()) {
        const auto sp = findSpanForVA(seedTargetVA);
        seedText = !sp.name.empty() ? sp.name : hexVa(seedTargetVA);
    }

    report.queryLabel = !seedText.empty() ? seedText
                      : (!report.matchedStrings.empty() ? report.matchedStrings.front().text : "Uninitialized strings");

    if (report.matchedStrings.empty() && !seedIsCodeVA) {
        report.decisionSummary = exactCaseOnly
            ? ("No exact-case string matches found for \"" + report.queryLabel + "\". Turn off \"Exact Case Only\" to also check differently-capitalized variants.")
            : "No matching target strings or code areas found. Select a string (e.g. \"wrong crack me input\") or enter a VA/name to steer paths.";
        return report;
    }

    // 2. Collect all distinct branches across every matched string variant (or executable target callers)
    std::unordered_map<uint64_t, StagePrerequisiteDiagnosis> diagCache;
    std::unordered_map<uint64_t, StartupFunctionLockRisk> lockCache;
    auto getDiag = [&](uint64_t fnVA) -> const StagePrerequisiteDiagnosis& {
        auto it = diagCache.find(fnVA);
        if (it != diagCache.end()) return it->second;
        return diagCache.emplace(fnVA,
            DiagnoseUnstartedFunctionPrerequisites(binary, decoder, fnVA, pristineBytes, functions, strings)).first->second;
    };
    auto getLockRisk = [&](uint64_t fnVA, uint32_t fnSize) -> const StartupFunctionLockRisk& {
        auto it = lockCache.find(fnVA);
        if (it != lockCache.end()) return it->second;
        return lockCache.emplace(fnVA, AnalyzeFunctionStartLockRisk(binary, fnVA, fnSize)).first->second;
    };

    auto bytesDifferFromPristine = [&](uint64_t va, uint32_t len) -> bool {
        if (pristineBytes.empty() || va == 0 || len == 0) return false;
        uint64_t off = 0;
        if (!binary.vaToOffset(va, off)) return false;
        const auto& cur = binary.bytes();
        if (off + len > cur.size() || off + len > pristineBytes.size()) return false;
        for (uint32_t i = 0; i < len; ++i) {
            if (cur[static_cast<size_t>(off) + i] != pristineBytes[static_cast<size_t>(off) + i]) return true;
        }
        return false;
    };

    std::vector<std::pair<StartupStringRef, std::vector<StringGateRoute>>> targetRouteGroups;
    if (!report.matchedStrings.empty()) {
        for (const auto& str : report.matchedStrings) {
            const std::span<const uint64_t> strKnownRefs =
                (seedTargetVA != 0 && str.address == seedTargetVA) ? knownRefCodeVAs : std::span<const uint64_t>{};
            targetRouteGroups.emplace_back(
                str, FindGatesRoutingToString(binary, decoder, str.address, functions, strKnownRefs, str.text, pristineBytes));
        }
    } else if (seedIsCodeVA) {
        // Code / function area target: inspect ALL controlling gates before the target site itself
        // AND before direct callers invoking this function (using pristineBytes so patched gates stay visible!).
        std::vector<StringGateRoute> codeRoutes;
        const auto targetSpan = findSpanForVA(seedTargetVA);
        const std::string targetLabel = !seedText.empty() ? seedText : targetSpan.name;
        const uint64_t targetEnd = targetSpan.address + (targetSpan.size ? targetSpan.size : 1024u);
        if (seedTargetVA > targetSpan.address) {
            const auto localGates = findAllControllingGatesBeforeSite(
                binary, decoder, targetSpan.address, targetEnd, seedTargetVA, 12, pristineBytes);
            for (const auto& localGate : localGates) {
                if (!localGate.found || localGate.gateVA == 0) continue;
                StringGateRoute r;
                r.stringVA = seedTargetVA;
                r.stringText = targetLabel;
                r.refCodeVA = seedTargetVA;
                r.refFunctionVA = targetSpan.address;
                r.refFunctionName = targetSpan.name;
                r.gateVA = localGate.gateVA;
                r.gateSize = localGate.gateSize ? localGate.gateSize : 2u;
                r.gateInsn = localGate.gateInsn;
                r.compareInsn = localGate.compareInsn;
                r.gateFunctionVA = targetSpan.address;
                r.gateFunctionName = targetSpan.name;
                r.gateJumpsToString = localGate.jumpsToTarget;
                r.cfgVerified = localGate.cfgVerified;
                r.callerHops = 0;
                codeRoutes.push_back(std::move(r));
            }
        }
        const uint64_t callTargetVA = targetSpan.address ? targetSpan.address : seedTargetVA;
        const auto callers = findDirectCallersOfVA(binary, callTargetVA, 12);
        for (uint64_t callSite : callers) {
            const auto cSpan = findSpanForVA(callSite);
            const uint64_t cEnd = cSpan.address + (cSpan.size ? cSpan.size : 1024u);
            const auto cGates = findAllControllingGatesBeforeSite(
                binary, decoder, cSpan.address, cEnd, callSite, 6, pristineBytes);
            for (const auto& cg : cGates) {
                if (!cg.found || cg.gateVA == 0) continue;
                StringGateRoute r;
                r.stringVA = callTargetVA;
                r.stringText = targetLabel;
                r.refCodeVA = callSite;
                r.refFunctionVA = cSpan.address;
                r.refFunctionName = cSpan.name;
                r.gateVA = cg.gateVA;
                r.gateSize = cg.gateSize ? cg.gateSize : 2u;
                r.gateInsn = cg.gateInsn;
                r.compareInsn = cg.compareInsn;
                r.gateFunctionVA = cSpan.address;
                r.gateFunctionName = cSpan.name;
                r.gateJumpsToString = cg.jumpsToTarget;
                r.cfgVerified = cg.cfgVerified;
                r.callerHops = 1;
                codeRoutes.push_back(std::move(r));
            }
        }
        targetRouteGroups.emplace_back(StartupStringRef{ seedTargetVA, targetLabel }, std::move(codeRoutes));
    }

    auto formatShortLabel = [](const std::string& s) -> std::string {
        if (s.size() <= 40) return s;
        return s.substr(0, 37) + "...";
    };

    // Helper: simulate forcing gateVA in its enclosing function's CFG to confirm the patch
    // actually steers execution as requested (avoids emitting ineffective patches).
    std::unordered_map<uint64_t, FunctionCfgSnapshot> cfgCache;
    auto verifyPatchEffectOnCfg = [&](uint64_t fnVA, uint64_t siteVA, uint64_t gateVA, bool forceTaken, BranchSteeringGoal g) -> bool {
        if (gateVA == 0 || siteVA == 0) return false;
        const auto sp = findSpanForVA(fnVA ? fnVA : gateVA);
        const uint64_t wStart = sp.address ? sp.address : (gateVA > 2048u ? gateVA - 2048u : gateVA);
        const uint64_t wEnd   = std::max(sp.address + (sp.size ? sp.size : 1024u), siteVA + 512u);
        auto it = cfgCache.find(wStart);
        if (it == cfgCache.end()) {
            it = cfgCache.emplace(wStart, FunctionCfgSnapshot::build(binary, decoder, {}, wStart, wEnd)).first;
        }
        const auto& cfg = it->second;
        const size_t siteIdx = cfg.findInsnIdx(siteVA);
        if (siteIdx == static_cast<size_t>(-1)) return false;
        const int dir = forceTaken ? +1 : -1;
        if (g == BranchSteeringGoal::ReachTarget) {
            return cfg.canReachTarget(gateVA, siteIdx, 0, gateVA, dir);
        }
        // AvoidTarget: patched edge must be able to avoid siteVA (eliminates the direct error route from gateVA)
        return cfg.canAvoidTarget(gateVA, siteIdx, 0, gateVA, dir);
    };

    std::set<std::pair<uint64_t, uint64_t>> seenBranchKey; // (gateVA, stringVA)
    for (const auto& [str, routes] : targetRouteGroups) {
        const std::string shortTarget = formatShortLabel(str.text);
        for (const auto& r : routes) {
            if (r.gateVA == 0) continue;
            if (!seenBranchKey.insert({ r.gateVA, str.address }).second) continue;

            BranchPathAssessment a;
            a.stringVA = str.address;
            a.stringText = str.text;
            a.refCodeVA = r.refCodeVA;
            a.gateVA = r.gateVA;
            a.gateSize = r.gateSize ? r.gateSize : 2u;
            a.gateJumpsToError = r.gateJumpsToString;
            a.cfgVerified = r.cfgVerified;
            a.gateInsn = r.gateInsn;
            a.functionVA = r.gateFunctionVA ? r.gateFunctionVA : r.refFunctionVA;
            a.functionName = !r.gateFunctionName.empty() ? r.gateFunctionName : r.refFunctionName;
            a.callerHops = r.callerHops;

            // Inspect local condition + fallthrough crash risk (including `cmp qword [rip+g], 0` and singleton getters)
            const auto local = inspectGateConditionAndFallthrough(binary, a.gateVA, a.gateSize, a.gateJumpsToError);
            a.testedStateVarVA = local.testedStateVarVA;
            a.getterFnVA = local.getterFnVA;
            a.testsNullPointer = local.testsNullPointer;
            a.successPathDerefsTestedReg = local.successPathDerefsTestedReg;
            a.conditionInsn = !r.compareInsn.empty() && local.conditionSummary.empty()
                ? r.compareInsn
                : (!local.conditionSummary.empty() ? local.conditionSummary : r.compareInsn);
            a.matchesExactSeedString =
                (seedTargetVA != 0 && str.address == seedTargetVA) ||
                (!seedText.empty() && str.text == seedText);

            // Discover who calls this branch's enclosing function ("When does this branch run?")
            if (a.functionVA != 0) {
                const auto callers = findDirectCallersOfVA(binary, a.functionVA, 6);
                std::unordered_set<uint64_t> seenCallerFns;
                for (uint64_t cSite : callers) {
                    const auto cSpan = findSpanForVA(cSite);
                    if (cSpan.address != 0 && cSpan.address != a.functionVA && seenCallerFns.insert(cSpan.address).second) {
                        a.callerVAs.push_back(cSpan.address);
                        a.callerNames.push_back(!cSpan.name.empty() ? cSpan.name : ("sub_" + hexVa(cSpan.address).substr(2)));
                    }
                }
            }

            // Side-effect & lock-risk check
            const auto fnSpan = findSpanForVA(a.functionVA);
            const auto& lockRisk = getLockRisk(a.functionVA, fnSpan.size);
            a.hasStatefulSideEffects = lockRisk.mayLockProcessIfSkipped ||
                !lockRisk.criticalSideEffects.empty() ||
                lockRisk.hasBlockingWaitOrSpinLoop;
            a.alreadyPatched = bytesDifferFromPristine(a.gateVA, a.gateSize);

            // Also detect already-patched gate when pristineBytes was omitted (NOP / JMP in place of Jcc)
            if (!a.alreadyPatched) {
                size_t curAvail = 0;
                const uint8_t* curP = binary.ptrFromVA(a.gateVA, curAvail);
                if (curP && curAvail >= 2 && (curP[0] == 0x90u || curP[0] == 0xEBu || curP[0] == 0xE9u)) {
                    a.alreadyPatched = true;
                }
            }

            // Helper: scan a function range for an active patch vs pristineBytes that actually SKIPS
            // or blocks `beforeVA` (ignoring helpful enabling patches such as NOPing a skip-branch
            // that previously jumped past `beforeVA`).
            auto findActivePatchInFunctionRange = [&](uint64_t fnStartVA, uint32_t fnSz, uint64_t beforeVA) -> uint64_t {
                if (pristineBytes.empty() || fnStartVA == 0) return 0;
                uint64_t off = 0;
                if (!binary.vaToOffset(fnStartVA, off)) return 0;
                const auto& cur = binary.bytes();
                const uint32_t cap = fnSz ? std::min<uint32_t>(fnSz, 4096u) : 512u;
                const uint64_t scanEndVA = (beforeVA > fnStartVA && beforeVA < fnStartVA + cap) ? beforeVA : (fnStartVA + cap);
                const size_t scanLen = static_cast<size_t>(scanEndVA - fnStartVA);
                if (off + scanLen > cur.size() || off + scanLen > pristineBytes.size()) return 0;
                auto readI32At = [](const uint8_t* p) -> int32_t { int32_t v = 0; std::memcpy(&v, p, 4); return v; };
                for (size_t di = 0; di < scanLen; ++di) {
                    const size_t pos = static_cast<size_t>(off) + di;
                    if (cur[pos] == pristineBytes[pos]) continue;

                    const uint64_t patchVA = fnStartVA + di;
                    // Check if pristine bytes here were a conditional branch skipping past `beforeVA`
                    // that the analyst safely NOP'd out (`90 90` or `90 x6`) to ENABLE `beforeVA`.
                    if (cur[pos] == 0x90u) {
                        const uint8_t pb0 = pristineBytes[pos];
                        if (pb0 >= 0x70u && pb0 <= 0x7Fu && di + 2 <= scanLen && cur[pos + 1] == 0x90u) {
                            const uint64_t origTarget = static_cast<uint64_t>(
                                static_cast<int64_t>(patchVA + 2) + static_cast<int8_t>(pristineBytes[pos + 1]));
                            if (origTarget > beforeVA) {
                                di += 1; // Enabling NOP of skip-Jcc — NOT a conflict!
                                continue;
                            }
                        } else if (pb0 == 0x0Fu && di + 6 <= scanLen &&
                                   pristineBytes[pos + 1] >= 0x80u && pristineBytes[pos + 1] <= 0x8Fu) {
                            bool allNop6 = true;
                            for (size_t k = 0; k < 6; ++k) if (cur[pos + k] != 0x90u) { allNop6 = false; break; }
                            if (allNop6) {
                                const uint64_t origTarget = static_cast<uint64_t>(
                                    static_cast<int64_t>(patchVA + 6) + readI32At(&pristineBytes[pos + 2]));
                                if (origTarget > beforeVA) {
                                    di += 5; // Enabling NOP of skip-near-Jcc — NOT a conflict!
                                    continue;
                                }
                            }
                        }
                    }
                    // Also allow an unconditional jump whose target lands AT or BEFORE `beforeVA` (forwarding into init).
                    if (cur[pos] == 0xEBu && di + 2 <= scanLen) {
                        const uint64_t tgt = static_cast<uint64_t>(
                            static_cast<int64_t>(patchVA + 2) + static_cast<int8_t>(cur[pos + 1]));
                        if (tgt >= patchVA + 2 && tgt <= beforeVA) {
                            di += 1;
                            continue;
                        }
                    } else if (cur[pos] == 0xE9u && di + 5 <= scanLen) {
                        const uint64_t tgt = static_cast<uint64_t>(
                            static_cast<int64_t>(patchVA + 5) + readI32At(&cur[pos + 1]));
                        if (tgt >= patchVA + 5 && tgt <= beforeVA) {
                            di += 4;
                            continue;
                        }
                    }
                    return patchVA;
                }
                return 0;
            };

            // Upstream initializer & prerequisite gate correlation (up to 3 caller hops + active-patch conflict detection!)
            if (goal == BranchSteeringGoal::AvoidTarget) {
                const auto& diag = getDiag(r.refFunctionVA ? r.refFunctionVA : a.functionVA);
                const UnstartedStageDependency* matchedDep = nullptr;
                if (a.testedStateVarVA != 0) {
                    for (const auto& dep : diag.stateDependencies) {
                        if (dep.stateVarVA == a.testedStateVarVA) {
                            matchedDep = &dep;
                            break;
                        }
                    }
                }
                if (!matchedDep && diag.stateDependencies.size() == 1 &&
                    a.testedStateVarVA == 0 && !a.testsNullPointer) {
                    matchedDep = &diag.stateDependencies.front();
                    a.testedStateVarVA = matchedDep->stateVarVA;
                }

                // Collect candidate enabling writers either from matchedDep or directly via StartupBinaryScanIndex
                // (critical when `testedStateVarVA` came from a singleton getter call or `cmp qword [rip+g], 0`).
                std::vector<StartupStateWriter> candidateWriters;
                if (matchedDep) {
                    if (matchedDep->bypassedByActivePatch) {
                        a.hasActivePatchConflict = true;
                        a.conflictPatchVA = matchedDep->conflictingPatchVA;
                    }
                    candidateWriters = matchedDep->writers;
                } else if (a.testedStateVarVA != 0) {
                    const auto scanIdx = getStartupBinaryScanIndex(binary);
                    if (scanIdx && !scanIdx->stateWrites.empty()) {
                        auto it = std::lower_bound(scanIdx->stateWrites.begin(), scanIdx->stateWrites.end(), a.testedStateVarVA,
                                                   [](const StartupBinaryScanIndex::StateWriteSite& e, uint64_t k) {
                                                       return e.targetVA < k;
                                                   });
                        while (it != scanIdx->stateWrites.end() && it->targetVA == a.testedStateVarVA &&
                               candidateWriters.size() < 12u) {
                            const auto& sw = *it++;
                            const bool isReset = (sw.kind == 1u || sw.kind == 2u || sw.kind == 3u) && sw.imm == 0u;
                            if (isReset) continue;
                            const auto wSpan = findSpanForVA(sw.writeVA);
                            if (wSpan.address == a.functionVA) continue;
                            StartupStateWriter w;
                            w.writeVA = sw.writeVA;
                            w.functionVA = wSpan.address;
                            w.functionName = wSpan.name;
                            w.isEnablingWrite = true;
                            const uint64_t wEnd = wSpan.address + (wSpan.size ? wSpan.size : 1024u);
                            const auto localGate = findControllingGateBeforeSite(
                                binary, decoder, wSpan.address, wEnd, sw.writeVA, pristineBytes);
                            if (localGate.found && localGate.gateVA != 0) {
                                w.hasEnablerGate = true;
                                w.enablerGateVA = localGate.gateVA;
                                w.enablerGateSize = localGate.gateSize ? localGate.gateSize : 2u;
                                w.enablerGateJumpsToAccept = localGate.jumpsToTarget;
                                w.enablerGateInsn = localGate.gateInsn;
                            }
                            candidateWriters.push_back(std::move(w));
                        }
                    }
                }

                for (const auto& w : candidateWriters) {
                    if (!w.isEnablingWrite) continue;
                    a.hasUpstreamInit = true;
                    a.upstreamInitFnVA = w.functionVA;
                    a.upstreamInitFnName = !w.functionName.empty() ? w.functionName : hexVa(w.functionVA);

                    // Check if an active patch inside the initializer itself skips this write!
                    if (!a.hasActivePatchConflict && w.functionVA != 0) {
                        const auto wSpan = findSpanForVA(w.functionVA);
                        const uint64_t patchVA = findActivePatchInFunctionRange(wSpan.address, wSpan.size, w.writeVA);
                        if (patchVA != 0) {
                            a.hasActivePatchConflict = true;
                            a.conflictPatchVA = patchVA;
                        }
                    }

                    if (w.hasEnablerGate && w.enablerGateVA != 0) {
                        a.upstreamGateVA = w.enablerGateVA;
                        a.upstreamGateSize = w.enablerGateSize ? w.enablerGateSize : 2u;
                        a.upstreamGateJumpsToAccept = w.enablerGateJumpsToAccept;
                        a.upstreamGateInsn = w.enablerGateInsn;
                        break;
                    }
                    // Walk up to 3 caller hops from the initializer to find a controlling startup gate
                    // (or an active patch in a caller that accidentally skipped calling the initializer!).
                    if (w.functionVA != 0) {
                        std::vector<uint64_t> frontier = { w.functionVA };
                        std::unordered_set<uint64_t> visitedFns = { w.functionVA, a.functionVA };
                        for (int hop = 1; hop <= 3 && !frontier.empty() && a.upstreamGateVA == 0; ++hop) {
                            std::vector<uint64_t> nextFrontier;
                            for (uint64_t curFn : frontier) {
                                const auto initCallers = findDirectCallersOfVA(binary, curFn, 6);
                                for (uint64_t callVA : initCallers) {
                                    const auto cSpan = findSpanForVA(callVA);
                                    if (!a.hasActivePatchConflict) {
                                        const uint64_t patchVA = findActivePatchInFunctionRange(cSpan.address, cSpan.size, callVA);
                                        if (patchVA != 0) {
                                            a.hasActivePatchConflict = true;
                                            a.conflictPatchVA = patchVA;
                                        }
                                    }
                                    const uint64_t cEnd = cSpan.address + (cSpan.size ? cSpan.size : 1024u);
                                    const auto cg = findControllingGateBeforeSite(binary, decoder, cSpan.address, cEnd, callVA, pristineBytes);
                                    if (cg.found && cg.gateVA != 0) {
                                        a.upstreamGateVA = cg.gateVA;
                                        a.upstreamGateSize = cg.gateSize ? cg.gateSize : 2u;
                                        a.upstreamGateJumpsToAccept = cg.jumpsToTarget;
                                        a.upstreamGateInsn = cg.gateInsn;
                                        break;
                                    }
                                    if (cSpan.address != 0 && visitedFns.insert(cSpan.address).second && nextFrontier.size() < 8u) {
                                        nextFrontier.push_back(cSpan.address);
                                    }
                                }
                                if (a.upstreamGateVA != 0) break;
                            }
                            frontier = std::move(nextFrontier);
                        }
                        if (a.upstreamGateVA != 0) break;
                    }
                }
            }

            // Build plain-English "When does this branch trigger?" explanation
            {
                std::string when = "Inside " + a.functionName;
                if (!a.callerNames.empty()) {
                    when += " (called by " + a.callerNames.front();
                    if (a.callerNames.size() > 1) when += " +" + std::to_string(a.callerNames.size() - 1) + " more";
                    when += ")";
                }
                if (a.testedStateVarVA != 0) {
                    when += " when global state " + hexVa(a.testedStateVarVA) + " is checked";
                } else if (a.testsNullPointer) {
                    when += " when tested pointer is NULL";
                } else if (!a.conditionInsn.empty()) {
                    when += " on `" + a.conditionInsn + "`";
                }
                when += " -> `" + a.gateInsn + "` (" +
                        std::string(a.gateJumpsToError ? "taken jump enters target" : "fallthrough enters target") +
                        (a.cfgVerified ? ", CFG-proven)" : ")");
                a.whenItTriggers = std::move(when);
            }

            // Decide Verdict, Score, Rationale, and Recommended Verified Patch based on Steering Goal
            if (goal == BranchSteeringGoal::ReachTarget) {
                if (a.alreadyPatched) {
                    a.verdict = BranchPathVerdict::AlreadyPatched;
                    a.priorityScore = 50;
                    a.whyVerdict = "This controlling branch at " + hexVa(a.gateVA) + " is already modified by an active patch.";
                } else {
                    a.recommendedPatchVA = a.gateVA;
                    const bool wantJumpTaken = a.gateJumpsToError; // taken edge enters target
                    if (buildVerifiedGateBypassBytes(binary, a.gateVA, a.gateSize, wantJumpTaken,
                                                     a.recommendedOrigBytes, a.recommendedPatchedBytes)) {
                        a.patchEffectVerified = (a.callerHops == 0)
                            ? verifyPatchEffectOnCfg(a.functionVA, a.refCodeVA, a.gateVA, wantJumpTaken, goal)
                            : a.cfgVerified;
                        a.recommendedPatchSummary =
                            "Reach \"" + shortTarget + "\": " +
                            (wantJumpTaken ? "force unconditional JMP into target at " : "NOP skip jump so execution falls into target at ") +
                            hexVa(a.gateVA) + " (" + a.functionName + ").";
                    }
                    if (a.hasStatefulSideEffects) {
                        a.verdict = BranchPathVerdict::CautionSideEffects;
                        a.priorityScore = 60 - a.callerHops * 5 + (a.patchEffectVerified ? 5 : 0);
                        a.whyVerdict = "FORCE REACH (CAUTION): Forces `" + a.gateInsn + "` to enter \"" + shortTarget +
                                       "\". " + a.functionName + " also performs stateful/sync work, so confirm live if needed.";
                    } else {
                        a.verdict = BranchPathVerdict::SafeDirectBypass;
                        a.priorityScore = 90 - a.callerHops * 5 + (a.patchEffectVerified ? 5 : 0);
                        a.whyVerdict = "FORCE REACH: Rewriting `" + a.gateInsn + "` at " + hexVa(a.gateVA) +
                                       (wantJumpTaken ? " to an unconditional JMP" : " to NOPs") +
                                       " steers execution directly into \"" + shortTarget + "\"." +
                                       (a.patchEffectVerified ? " Static CFG simulation verified." : "");
                        ++report.safeDirectCount;
                    }
                }
            } else {
                // Goal == AvoidTarget: keep execution AWAY from this target (e.g. "wrong crack me input" or uninit error)
                const bool upstreamAlreadyPatched =
                    a.upstreamGateVA != 0 && bytesDifferFromPristine(a.upstreamGateVA, a.upstreamGateSize);

                if (a.alreadyPatched || upstreamAlreadyPatched) {
                    a.alreadyPatched = true;
                    a.verdict = BranchPathVerdict::AlreadyPatched;
                    a.priorityScore = 50;
                    a.whyVerdict = upstreamAlreadyPatched
                        ? ("Upstream initializer gate at " + hexVa(a.upstreamGateVA) + " is already modified by an active patch.")
                        : ("This branch gate at " + hexVa(a.gateVA) + " is already modified by an active patch.");
                } else if (a.hasUpstreamInit && a.upstreamGateVA != 0) {
                    a.verdict = BranchPathVerdict::RecommendedUpstreamInit;
                    a.priorityScore = 100 + (a.successPathDerefsTestedReg ? 15 : 0);
                    a.recommendedPatchVA = a.upstreamGateVA;
                    if (buildVerifiedGateBypassBytes(binary, a.upstreamGateVA, a.upstreamGateSize,
                                                     a.upstreamGateJumpsToAccept,
                                                     a.recommendedOrigBytes, a.recommendedPatchedBytes)) {
                        a.patchEffectVerified = true;
                        a.recommendedPatchSummary =
                            "Avoid \"" + shortTarget + "\" cleanly: bypass upstream gate at " + hexVa(a.upstreamGateVA) +
                            " so " + a.upstreamInitFnName + " runs and sets " + hexVa(a.testedStateVarVA) + ".";
                    }
                    a.whyVerdict = "BEST FIX: State " + hexVa(a.testedStateVarVA) + " is initialized by " +
                                   a.upstreamInitFnName + ", gated by `" + a.upstreamGateInsn + "` at " +
                                   hexVa(a.upstreamGateVA) + ". Letting the initializer run avoids \"" + shortTarget + "\" naturally" +
                                   (a.successPathDerefsTestedReg ? " and prevents a null-pointer crash." : ".");
                    ++report.upstreamInitCount;
                } else if (a.successPathDerefsTestedReg) {
                    a.verdict = BranchPathVerdict::AvoidNullDerefOrCrash;
                    a.priorityScore = 10;
                    a.whyVerdict = "AVOID DIRECT BYPASS: The path skipping \"" + shortTarget + "\" immediately dereferences the null-tested pointer (" +
                                   a.conditionInsn + "). Patching `" + a.gateInsn + "` directly will likely crash — initialize the object upstream instead.";
                    ++report.avoidCrashCount;
                } else if (a.hasStatefulSideEffects) {
                    a.verdict = BranchPathVerdict::CautionSideEffects;
                    a.priorityScore = 45 - a.callerHops * 5 + (a.cfgVerified ? 5 : 0);
                    a.recommendedPatchVA = a.gateVA;
                    if (buildVerifiedGateBypassBytes(binary, a.gateVA, a.gateSize, !a.gateJumpsToError,
                                                     a.recommendedOrigBytes, a.recommendedPatchedBytes)) {
                        a.patchEffectVerified = (a.callerHops == 0)
                            ? verifyPatchEffectOnCfg(a.functionVA, a.refCodeVA, a.gateVA, !a.gateJumpsToError, goal)
                            : a.cfgVerified;
                        a.recommendedPatchSummary =
                            "Avoid \"" + shortTarget + "\": " +
                            (a.gateJumpsToError ? "NOP jump at " : "force JMP past target at ") +
                            hexVa(a.gateVA) + " (verify live; function has stateful/sync side effects).";
                    }
                    a.whyVerdict = "CAUTION: " + a.functionName + " performs stateful writes or wait/sync operations. Verify live whether this branch is the one firing, or trace its upstream initializer first.";
                } else if (a.testedStateVarVA == 0 && !a.testsNullPointer) {
                    a.verdict = BranchPathVerdict::SafeDirectBypass;
                    a.priorityScore = 80 - a.callerHops * 5 + (a.cfgVerified ? 5 : 0);
                    a.recommendedPatchVA = a.gateVA;
                    if (buildVerifiedGateBypassBytes(binary, a.gateVA, a.gateSize, !a.gateJumpsToError,
                                                     a.recommendedOrigBytes, a.recommendedPatchedBytes)) {
                        a.patchEffectVerified = (a.callerHops == 0)
                            ? verifyPatchEffectOnCfg(a.functionVA, a.refCodeVA, a.gateVA, !a.gateJumpsToError, goal)
                            : a.cfgVerified;
                        a.recommendedPatchSummary =
                            "Avoid \"" + shortTarget + "\": " +
                            (a.gateJumpsToError ? "NOP conditional jump at " : "force unconditional JMP past target at ") +
                            hexVa(a.gateVA) + " (" + a.functionName + ").";
                    }
                    a.whyVerdict = "SAFE AVOID PATCH: Rewriting `" + a.gateInsn + "` at " + hexVa(a.gateVA) +
                                   (a.gateJumpsToError ? " to NOPs" : " to an unconditional JMP") +
                                   " steers execution away from \"" + shortTarget + "\" with no null-deref or lock risk detected." +
                                   (a.patchEffectVerified ? " Static CFG simulation verified." : "");
                    ++report.safeDirectCount;
                } else {
                    a.verdict = BranchPathVerdict::ObserveAtRuntime;
                    a.priorityScore = 60 - a.callerHops * 5 + (a.cfgVerified ? 5 : 0);
                    a.recommendedPatchVA = a.gateVA;
                    if (buildVerifiedGateBypassBytes(binary, a.gateVA, a.gateSize, !a.gateJumpsToError,
                                                     a.recommendedOrigBytes, a.recommendedPatchedBytes)) {
                        a.patchEffectVerified = (a.callerHops == 0)
                            ? verifyPatchEffectOnCfg(a.functionVA, a.refCodeVA, a.gateVA, !a.gateJumpsToError, goal)
                            : a.cfgVerified;
                        a.recommendedPatchSummary =
                            "Avoid \"" + shortTarget + "\": " +
                            (a.gateJumpsToError ? "NOP jump at " : "force JMP past target at ") +
                            hexVa(a.gateVA) + " (confirm live hit if multiple paths exist).";
                    }
                    a.whyVerdict = a.hasUpstreamInit
                        ? ("Initialized by " + a.upstreamInitFnName + " (" + hexVa(a.upstreamInitFnVA) + "), but no single upstream branch gate was proven statically. Set a breakpoint here or apply the direct avoid patch after verifying live.")
                        : "Multiple checks or unlinked state variable — set a live breakpoint to confirm this path fires, or apply the avoid patch directly.";
                }
            }

            report.paths.push_back(std::move(a));
            if (report.paths.size() >= 24) break;
        }
        if (report.paths.size() >= 24) break;
    }

    if (report.paths.empty()) {
        report.decisionSummary = "Found target \"" + formatShortLabel(report.queryLabel) +
                                 "\", but no CFG-verified controlling conditional branch (Jcc) was resolved statically. Try scanning Xrefs or checking live execution.";
        return report;
    }

    // Diagnose explicitly if the user's exact string VA / exact-case text had 0 static refs
    // while a case-variant sibling (e.g. Title Case vs lowercase) produced all the paths.
    if (!seedIsCodeVA && !report.matchedStrings.empty() && !report.paths.empty()) {
        bool anyExactMatch = false;
        for (const auto& p : report.paths) {
            if (p.matchesExactSeedString) { anyExactMatch = true; break; }
        }
        if (!anyExactMatch && (seedTargetVA != 0 || !seedText.empty())) {
            report.exactSeedHadZeroStaticRefs = true;
            report.exactSeedDiagnostic =
                "Exact string \"" + formatShortLabel(seedText.empty() ? report.matchedStrings.front().text : seedText) + "\"" +
                (seedTargetVA ? (" @ " + hexVa(seedTargetVA)) : std::string()) +
                " had 0 direct static code refs; showing case-variant sibling \"" +
                formatShortLabel(report.paths.front().stringText) + "\" @ " + hexVa(report.paths.front().stringVA) +
                ". Toggle 'Exact Case Only' or arm a Hardware Read Watchpoint to catch the exact runtime reader.";
        }
    }

    // Sort highest-priority (safest/most actionable) patch path first, keeping active paths above already-patched paths
    // and prioritizing exact-case / exact-VA seed matches on ties so siblings never bury the chosen string.
    std::stable_sort(report.paths.begin(), report.paths.end(),
                     [](const BranchPathAssessment& a, const BranchPathAssessment& b) {
                         const bool aActive = !a.alreadyPatched && a.verdict != BranchPathVerdict::AvoidNullDerefOrCrash;
                         const bool bActive = !b.alreadyPatched && b.verdict != BranchPathVerdict::AvoidNullDerefOrCrash;
                         if (aActive != bActive) return aActive;
                         if (a.priorityScore != b.priorityScore) return a.priorityScore > b.priorityScore;
                         if (a.matchesExactSeedString != b.matchesExactSeedString) return a.matchesExactSeedString;
                         if (a.callerHops != b.callerHops) return a.callerHops < b.callerHops;
                         return a.gateVA < b.gateVA;
                     });
    for (size_t i = 0; i < report.paths.size(); ++i) {
        report.paths[i].pathIndex = static_cast<uint32_t>(i + 1);
    }

    // Aggregate multi-gate chain coverage & build complete bypass / complete force-reach plan.
    // In OR-chains (multiple checks jumping to an error string) AND in AND-chains (sequential guards
    // before a success string), patching only 1 gate leaves the remaining gates blocking the goal!
    std::unordered_map<uint64_t, uint32_t> activeCountByFn;
    std::unordered_set<uint64_t> seenCompletePatchVA;
    for (size_t i = 0; i < report.paths.size(); ++i) {
        const auto& p = report.paths[i];
        if (p.alreadyPatched) {
            ++report.alreadyPatchedCount;
            continue;
        }
        const bool isActionable =
            p.verdict != BranchPathVerdict::AvoidNullDerefOrCrash &&
            p.recommendedPatchVA != 0 &&
            !p.recommendedPatchedBytes.empty() &&
            p.recommendedOrigBytes.size() == p.recommendedPatchedBytes.size();
        if (isActionable) {
            ++report.activeActionableCount;
            activeCountByFn[p.functionVA]++;
            if (seenCompletePatchVA.insert(p.recommendedPatchVA).second) {
                report.completePatchPathIndices.push_back(static_cast<int>(i));
            }
        }
    }
    // Order complete patch bundle by ascending VA (execution order) so chained gates apply cleanly.
    std::sort(report.completePatchPathIndices.begin(), report.completePatchPathIndices.end(),
              [&](int aIdx, int bIdx) {
                  return report.paths[static_cast<size_t>(aIdx)].recommendedPatchVA <
                         report.paths[static_cast<size_t>(bIdx)].recommendedPatchVA;
              });

    for (auto& p : report.paths) {
        if (!p.alreadyPatched && p.verdict != BranchPathVerdict::AvoidNullDerefOrCrash) {
            const uint32_t fnActive = activeCountByFn[p.functionVA];
            if (fnActive > 1) {
                p.isPartOfMultiGateChain = true;
                p.siblingActiveGatesInFn = fnActive - 1;
                p.whyVerdict += " NOTE: " + std::to_string(fnActive - 1) +
                                " other active gate" + (fnActive == 2 ? "" : "s") +
                                " in " + p.functionName +
                                (goal == BranchSteeringGoal::ReachTarget
                                    ? " must also pass to reach this target — apply the Complete Chain."
                                    : " can still route execution to this target — apply All Safe Gates to block completely.");
            }
        }
    }

    report.allStaticPathsSatisfied =
        !report.paths.empty() &&
        report.activeActionableCount == 0 &&
        report.avoidCrashCount == 0 &&
        report.alreadyPatchedCount > 0;

    if (report.completePatchPathIndices.size() > 1) {
        std::ostringstream cs;
        cs << (goal == BranchSteeringGoal::ReachTarget ? "Complete Reach Chain: patch all " : "Complete Avoid Plan: patch all ")
           << report.completePatchPathIndices.size() << " active controlling gates (";
        for (size_t k = 0; k < report.completePatchPathIndices.size() && k < 5; ++k) {
            if (k > 0) cs << ", ";
            cs << hexVa(report.paths[static_cast<size_t>(report.completePatchPathIndices[k])].recommendedPatchVA);
        }
        if (report.completePatchPathIndices.size() > 5) cs << ", ...";
        cs << ") — patching only 1 leaves " << (report.completePatchPathIndices.size() - 1)
           << (goal == BranchSteeringGoal::ReachTarget
                   ? " other guard(s) blocking execution from reaching the target."
                   : " other path(s) still able to hit the target.");
        report.completePatchSummary = cs.str();
    }

    report.valid = true;
    report.bestPathIndex = 0;

    // Compose concise, honest plain-English decision summary
    std::string sum = (goal == BranchSteeringGoal::ReachTarget ? "[GOAL: REACH] " : "[GOAL: AVOID] ") +
                      std::string("Found ") + std::to_string(report.paths.size()) + " CFG-verified branch path" +
                      (report.paths.size() == 1 ? "" : "s");
    if (report.matchedStrings.size() > 1) {
        sum += " across " + std::to_string(report.matchedStrings.size()) + " case-variant string occurrences";
    }
    sum += ". ";

    const auto& top = report.paths.front();
    if (report.allStaticPathsSatisfied) {
        sum += "ALL " + std::to_string(report.alreadyPatchedCount) +
               " controlling gate(s) are patched (0 remaining active static paths contradict goal). Save Patched Binary As or Export Patch Launcher (.cmd) to test on disk.";
    } else if (report.completePatchPathIndices.size() > 1) {
        sum += std::to_string(report.completePatchPathIndices.size()) + " active gates remain";
        if (report.alreadyPatchedCount > 0) {
            sum += " (" + std::to_string(report.alreadyPatchedCount) + " already patched)";
        }
        sum += " — patching only 1 gate is NOT enough; use 'Apply All " +
               std::to_string(report.completePatchPathIndices.size()) + " Gates' to steer all paths.";
    } else if (goal == BranchSteeringGoal::ReachTarget) {
        if (top.verdict == BranchPathVerdict::AlreadyPatched) {
            sum += "Top branch at " + hexVa(top.gateVA) + " is already patched.";
        } else if (!top.recommendedPatchedBytes.empty()) {
            sum += "Recommended: " + top.recommendedPatchSummary;
        } else {
            sum += "Inspect Path #1 (" + top.functionName + " @ " + hexVa(top.gateVA) + ") to steer execution into this area.";
        }
    } else if (top.verdict == BranchPathVerdict::RecommendedUpstreamInit) {
        sum += "Recommended: Patch upstream initializer gate at " + hexVa(top.upstreamGateVA) +
               " (" + top.upstreamInitFnName + ") so initialization runs and downstream checks pass cleanly.";
    } else if (top.verdict == BranchPathVerdict::SafeDirectBypass && !top.recommendedPatchedBytes.empty()) {
        sum += "Recommended: " + top.recommendedPatchSummary;
        if (report.avoidCrashCount > 0) {
            sum += " Avoid the " + std::to_string(report.avoidCrashCount) + " null-deref crash-risk branch" +
                   (report.avoidCrashCount == 1 ? "." : "es.");
        }
    } else if (report.avoidCrashCount == report.paths.size()) {
        sum += "All branches guard a dereferenced pointer — DO NOT NOP the error jump directly; trace why the initializer did not run.";
    } else {
        sum += "Set a breakpoint on the candidate branches while attached to prove which path fires, or apply Path #1's avoid patch at " +
               hexVa(top.gateVA) + ".";
    }
    report.decisionSummary = std::move(sum);
    return report;
}

namespace {

uint64_t decodeJccTakenTargetVA(const BinaryFile& binary, uint64_t gateVA, uint32_t gateSize) noexcept {
    if (!gateVA) return 0;
    size_t avail = 0;
    const uint8_t* p = binary.ptrFromVA(gateVA, avail);
    if (!p || avail < 2) return 0;
    if (p[0] >= 0x70 && p[0] <= 0x7F) {
        const int8_t rel8 = static_cast<int8_t>(p[1]);
        const uint32_t len = gateSize >= 2 ? gateSize : 2u;
        return static_cast<uint64_t>(static_cast<int64_t>(gateVA + len) + rel8);
    }
    if (p[0] == 0x0F && avail >= 6 && p[1] >= 0x80 && p[1] <= 0x8F) {
        int32_t rel32 = 0;
        std::memcpy(&rel32, p + 2, 4);
        const uint32_t len = gateSize >= 6 ? gateSize : 6u;
        return static_cast<uint64_t>(static_cast<int64_t>(gateVA + len) + rel32);
    }
    return 0;
}

uint64_t findPrecursorConditionWindowStart(
    const BinaryFile& binary,
    uint64_t gateVA,
    uint64_t functionVA,
    const std::vector<uint64_t>& allGateVAs) noexcept {
    if (!gateVA) return 0;
    uint64_t lowerBound = (functionVA && functionVA < gateVA) ? functionVA : (gateVA > 16 ? gateVA - 16 : 0);
    if (gateVA > lowerBound + 20) lowerBound = gateVA - 20;
    // Never bleed across another precursor path's gate instruction.
    for (uint64_t otherGate : allGateVAs) {
        if (otherGate < gateVA && otherGate + 2 > lowerBound) {
            lowerBound = otherGate + 2;
        }
    }
    if (lowerBound >= gateVA) return gateVA;
    size_t avail = 0;
    const uint8_t* base = binary.ptrFromVA(lowerBound, avail);
    if (!base) return gateVA;
    const size_t span = (std::min)(avail, static_cast<size_t>(gateVA - lowerBound));
    if (span < 2) return gateVA;
    // Check exact common x86/x64 test/cmp instruction patterns ending right at gateVA.
    // Checking exact lengths ending at `span` prevents falsely landing on ModRM bytes
    // (such as `0x3D` inside `80 3D <disp32> <imm8>`).
    if (span >= 7 && (base[span - 7] == 0x80 || base[span - 7] == 0x83) && base[span - 6] == 0x3D)
        return lowerBound + (span - 7); // cmp byte/dword [rip+disp32], imm8
    if (span >= 8 && (base[span - 8] >= 0x40 && base[span - 8] <= 0x4F) &&
        (base[span - 7] == 0x80 || base[span - 7] == 0x83) && base[span - 6] == 0x3D)
        return lowerBound + (span - 8); // REX + cmp [rip+disp32], imm8
    if (span >= 7 && (base[span - 7] >= 0x40 && base[span - 7] <= 0x4F) &&
        (base[span - 6] == 0x39 || base[span - 6] == 0x3B || base[span - 6] == 0x85) &&
        ((base[span - 5] & 0xC7u) == 0x05u))
        return lowerBound + (span - 7); // REX + cmp/test reg, [rip+disp32]
    if (span >= 4 && (base[span - 4] >= 0x40 && base[span - 4] <= 0x4F) &&
        base[span - 3] == 0x83 && (base[span - 2] >= 0xF8))
        return lowerBound + (span - 4); // REX + cmp reg64, imm8
    if (span >= 3 && (base[span - 3] >= 0x40 && base[span - 3] <= 0x4F) &&
        (base[span - 2] == 0x85 || base[span - 2] == 0x84 || base[span - 2] == 0x39 || base[span - 2] == 0x3B))
        return lowerBound + (span - 3); // REX + test/cmp reg, reg
    if (span >= 3 && base[span - 3] == 0x83 && base[span - 2] >= 0xF8)
        return lowerBound + (span - 3); // cmp reg32, imm8
    if (span >= 2 && (base[span - 2] == 0x85 || base[span - 2] == 0x84 ||
                      base[span - 2] == 0x38 || base[span - 2] == 0x39 ||
                      base[span - 2] == 0x3A || base[span - 2] == 0x3B ||
                      base[span - 2] == 0x3C || base[span - 2] == 0xA8))
        return lowerBound + (span - 2); // 2-byte test/cmp reg, reg / al, imm8
    return gateVA;
}

int rolePriority(DisasmBranchRowRole role) noexcept {
    switch (role) {
    case DisasmBranchRowRole::BranchGate:     return 5;
    case DisasmBranchRowRole::UpstreamGate:   return 4;
    case DisasmBranchRowRole::ErrorStringRef: return 3;
    case DisasmBranchRowRole::UpstreamInit:   return 2;
    case DisasmBranchRowRole::PrecursorCond:  return 1;
    default:                                  return 0;
    }
}

} // namespace

DisasmBranchOverlay BuildDisasmBranchOverlay(
    const BinaryFile& binary,
    const MultiBranchPathReport& report) {
    DisasmBranchOverlay overlay;
    overlay.queryText = report.queryLabel;
    overlay.summary = report.decisionSummary;
    if (!report.valid || report.paths.empty()) return overlay;

    std::vector<uint64_t> allGateVAs;
    allGateVAs.reserve(report.paths.size());
    for (const auto& p : report.paths) {
        if (p.gateVA) allGateVAs.push_back(p.gateVA);
    }

    const size_t maxTracks = (std::min)(report.paths.size(), size_t{8});
    overlay.tracks.reserve(maxTracks);
    for (size_t i = 0; i < maxTracks; ++i) {
        const auto& src = report.paths[i];
        DisasmBranchPathTrack tr;
        tr.pathIndex = src.pathIndex ? src.pathIndex : static_cast<uint32_t>(i + 1);
        tr.lane = static_cast<uint32_t>(i);
        tr.verdict = src.verdict;
        tr.functionVA = src.functionVA;
        tr.functionName = src.functionName;
        tr.stringVA = src.stringVA;
        tr.stringText = src.stringText;
        tr.gateVA = src.gateVA;
        tr.gateSize = src.gateSize;
        tr.gateTargetVA = decodeJccTakenTargetVA(binary, src.gateVA, src.gateSize);
        tr.gateJumpsToError = src.gateJumpsToError;
        tr.refCodeVA = src.refCodeVA;
        tr.upstreamGateVA = src.upstreamGateVA;
        tr.upstreamInitFnVA = src.upstreamInitFnVA;
        tr.gateInsn = src.gateInsn;
        tr.conditionInsn = src.conditionInsn;
        tr.whenItTriggers = src.whenItTriggers;
        tr.whyVerdict = src.whyVerdict;
        tr.recommendedPatchVA = src.recommendedPatchVA;
        tr.conditionStartVA = findPrecursorConditionWindowStart(binary, src.gateVA, src.functionVA, allGateVAs);

        auto addWaypoint = [&](uint64_t va) {
            if (!va) return;
            if (std::find(tr.waypoints.begin(), tr.waypoints.end(), va) == tr.waypoints.end())
                tr.waypoints.push_back(va);
        };
        addWaypoint(tr.upstreamGateVA);
        addWaypoint(tr.upstreamInitFnVA);
        addWaypoint(tr.gateVA);
        addWaypoint(tr.refCodeVA);

        const uint32_t tIdx = static_cast<uint32_t>(overlay.tracks.size());
        if (tr.upstreamGateVA) overlay.marks.push_back({ tr.upstreamGateVA, tIdx, DisasmBranchRowRole::UpstreamGate });
        if (tr.upstreamInitFnVA) overlay.marks.push_back({ tr.upstreamInitFnVA, tIdx, DisasmBranchRowRole::UpstreamInit });
        if (tr.gateVA) overlay.marks.push_back({ tr.gateVA, tIdx, DisasmBranchRowRole::BranchGate });
        if (tr.refCodeVA) overlay.marks.push_back({ tr.refCodeVA, tIdx, DisasmBranchRowRole::ErrorStringRef });

        overlay.tracks.push_back(std::move(tr));
    }

    std::sort(overlay.marks.begin(), overlay.marks.end(),
              [](const DisasmBranchOverlay::RowMark& a, const DisasmBranchOverlay::RowMark& b) {
                  if (a.va != b.va) return a.va < b.va;
                  if (rolePriority(a.role) != rolePriority(b.role))
                      return rolePriority(a.role) > rolePriority(b.role);
                  return a.trackIndex < b.trackIndex;
              });
    overlay.valid = !overlay.tracks.empty();
    return overlay;
}

bool LookupDisasmBranchOverlayAtVA(
    const DisasmBranchOverlay& overlay,
    uint64_t va,
    int selectedTrack,
    int& primaryTrackOut,
    DisasmBranchRowRole& roleOut,
    uint32_t& trackMaskOut) noexcept {
    primaryTrackOut = -1;
    roleOut = DisasmBranchRowRole::None;
    trackMaskOut = 0;
    if (!overlay.valid || !va) return false;

    auto it = std::lower_bound(overlay.marks.begin(), overlay.marks.end(), va,
                               [](const DisasmBranchOverlay::RowMark& m, uint64_t key) {
                                   return m.va < key;
                               });
    int bestPrio = -1;
    while (it != overlay.marks.end() && it->va == va) {
        if (it->trackIndex < 32u) trackMaskOut |= (1u << it->trackIndex);
        const int prio = rolePriority(it->role) + (static_cast<int>(it->trackIndex) == selectedTrack ? 10 : 0);
        if (prio > bestPrio) {
            bestPrio = prio;
            primaryTrackOut = static_cast<int>(it->trackIndex);
            roleOut = it->role;
        }
        ++it;
    }

    // Check bounded precursor condition spans [conditionStartVA, gateVA) (tracks <= 8).
    for (size_t i = 0; i < overlay.tracks.size(); ++i) {
        const auto& tr = overlay.tracks[i];
        if (tr.conditionStartVA && tr.gateVA && tr.conditionStartVA < tr.gateVA &&
            va >= tr.conditionStartVA && va < tr.gateVA) {
            if (i < 32u) trackMaskOut |= (1u << i);
            const int prio = rolePriority(DisasmBranchRowRole::PrecursorCond) +
                             (static_cast<int>(i) == selectedTrack ? 10 : 0);
            if (prio > bestPrio) {
                bestPrio = prio;
                primaryTrackOut = static_cast<int>(i);
                roleOut = DisasmBranchRowRole::PrecursorCond;
            }
        }
    }
    return primaryTrackOut >= 0;
}

std::vector<NullptrCrashFinding> ScanNullPointerCrashRisks(
    const BinaryFile& binary,
    IDisassembler* decoder,
    std::span<const uint8_t> pristineBytes,
    std::span<const StartupFunctionSpan> functions,
    std::span<const StartupStringRef> strings) {
    std::vector<NullptrCrashFinding> out;
    if (!binary.loaded()) return out;

    const MultiBranchPathReport mb = AnalyzeMultiBranchStringPaths(
        binary, decoder, pristineBytes, functions, strings,
        0, {}, {}, BranchSteeringGoal::AvoidTarget, false);
    if (mb.paths.empty()) return out;

    std::unordered_set<uint64_t> seenGates;
    for (const auto& p : mb.paths) {
        if (p.gateVA == 0 || !p.testsNullPointer) continue;
        if (!p.successPathDerefsTestedReg &&
            p.verdict != BranchPathVerdict::AvoidNullDerefOrCrash &&
            p.verdict != BranchPathVerdict::RecommendedUpstreamInit) {
            continue;
        }
        if (!seenGates.insert(p.gateVA).second) continue;

        NullptrCrashFinding nf;
        nf.checkGateVA = p.gateVA;
        nf.checkGateSize = p.gateSize ? p.gateSize : 2u;
        nf.functionVA = p.functionVA;
        nf.functionName = p.functionName;
        nf.stringVA = p.stringVA;
        nf.stringText = p.stringText;
        nf.testedPointerVA = p.testedStateVarVA;
        nf.getterFnVA = p.getterFnVA;
        nf.conditionSummary = p.whenItTriggers;

        // Check if current binary bytes already modified this null-pointer guard!
        if (!pristineBytes.empty()) {
            uint64_t off = 0;
            if (binary.vaToOffset(nf.checkGateVA, off) &&
                off + nf.checkGateSize <= binary.bytes().size() &&
                off + nf.checkGateSize <= pristineBytes.size()) {
                for (uint32_t i = 0; i < nf.checkGateSize; ++i) {
                    if (binary.bytes()[static_cast<size_t>(off) + i] !=
                        pristineBytes[static_cast<size_t>(off) + i]) {
                        nf.bypassAlreadyPatched = true;
                        break;
                    }
                }
            }
        }

        nf.hasUpstreamInit = p.hasUpstreamInit;
        nf.upstreamInitFnVA = p.upstreamInitFnVA;
        nf.upstreamInitFnName = p.upstreamInitFnName;
        nf.upstreamGateVA = p.upstreamGateVA;
        nf.upstreamGateSize = p.upstreamGateSize;
        if (p.verdict == BranchPathVerdict::RecommendedUpstreamInit &&
            p.recommendedPatchVA == p.upstreamGateVA &&
            !p.recommendedPatchedBytes.empty()) {
            nf.upstreamOrigBytes = p.recommendedOrigBytes;
            nf.upstreamPatchedBytes = p.recommendedPatchedBytes;
            nf.upstreamFixSummary = p.recommendedPatchSummary;
        } else if (p.upstreamGateVA != 0 && p.upstreamGateSize >= 2) {
            // Compute upstream gate patch bytes directly if the check gate was already patched
            // (so p.verdict became AlreadyPatched instead of RecommendedUpstreamInit).
            std::vector<uint8_t> uOrig, uPatch;
            if (buildVerifiedGateBypassBytes(binary, p.upstreamGateVA, p.upstreamGateSize,
                                             p.upstreamGateJumpsToAccept, uOrig, uPatch)) {
                nf.upstreamOrigBytes = std::move(uOrig);
                nf.upstreamPatchedBytes = std::move(uPatch);
                nf.upstreamFixSummary = "Patch upstream gate @ " + hexVa(p.upstreamGateVA) +
                                        " to run " + p.upstreamInitFnName;
            }
        }
        nf.hasActivePatchConflict = p.hasActivePatchConflict;
        nf.conflictPatchVA = p.conflictPatchVA;

        if (nf.bypassAlreadyPatched) {
            nf.diagnosis = "CRASH HAZARD: Active patch at " + hexVa(nf.checkGateVA) +
                           " (" + nf.functionName + ") bypassed a null-pointer guard for \"" +
                           nf.stringText + "\" — continuing while pointer " +
                           (nf.testedPointerVA ? hexVa(nf.testedPointerVA) : std::string("reg")) +
                           " is NULL crashes immediately.";
        } else {
            nf.diagnosis = "Null-pointer guard at " + hexVa(nf.checkGateVA) + " (" + nf.functionName +
                           ") for \"" + nf.stringText + "\": success path dereferences " +
                           (nf.testedPointerVA ? ("singleton [" + hexVa(nf.testedPointerVA) + "]")
                                               : std::string("checked pointer")) + ".";
        }

        if (nf.hasActivePatchConflict && nf.conflictPatchVA != 0) {
            nf.remediation = "Revert conflicting upstream patch at " + hexVa(nf.conflictPatchVA) +
                             " so " + nf.upstreamInitFnName + " runs and initializes the pointer.";
        } else if (nf.upstreamGateVA != 0 && !nf.upstreamPatchedBytes.empty()) {
            nf.remediation = (nf.bypassAlreadyPatched ? "Revert the bypass at " + hexVa(nf.checkGateVA) + " and patch " : "Patch ") +
                             "upstream initializer gate at " + hexVa(nf.upstreamGateVA) +
                             " (" + nf.upstreamInitFnName + ") so the pointer is initialized cleanly.";
        } else if (nf.upstreamInitFnVA != 0) {
            nf.remediation = "Do NOT NOP " + hexVa(nf.checkGateVA) +
                             "; trace why upstream initializer " + nf.upstreamInitFnName +
                             " (" + hexVa(nf.upstreamInitFnVA) + ") did not run.";
        } else {
            nf.remediation = "Do NOT NOP " + hexVa(nf.checkGateVA) +
                             "; set a breakpoint to inspect why the checked pointer is NULL at runtime.";
        }

        out.push_back(std::move(nf));
    }
    return out;
}

namespace {

int verifySeverityRank(PatchVerifySeverity s) noexcept {
    switch (s) {
    case PatchVerifySeverity::Ok:        return 0;
    case PatchVerifySeverity::Info:      return 1;
    case PatchVerifySeverity::Warning:   return 2;
    case PatchVerifySeverity::CrashRisk: return 3;
    case PatchVerifySeverity::Error:     return 4;
    }
    return 0;
}

std::string formatBytesHexCompact(std::span<const uint8_t> b, size_t maxCount = 16) {
    std::string out;
    const size_t n = std::min(b.size(), maxCount);
    char buf[8];
    for (size_t i = 0; i < n; ++i) {
        if (i) out.push_back(' ');
        std::snprintf(buf, sizeof(buf), "%02X", static_cast<unsigned>(b[i]));
        out += buf;
    }
    if (b.size() > maxCount) out += " ...";
    return out;
}

std::string formatShortDisasmBytes(
    IDisassembler* decoder,
    std::span<const uint8_t> bytes,
    uint64_t va,
    bool is64) {
    if (bytes.empty()) return {};
    if (decoder) {
        std::string out;
        size_t off = 0;
        int count = 0;
        while (off < bytes.size() && count < 3) {
            Instruction one;
            if (!decoder->decodeOne(bytes.data() + off, bytes.size() - off, va + off, one) || one.length == 0) {
                break;
            }
            if (!out.empty()) out += "; ";
            out += one.mnemonic;
            if (!one.operands.empty()) {
                out += " ";
                out += one.operands;
            }
            off += one.length;
            ++count;
        }
        if (off < bytes.size() && !out.empty()) out += "; ...";
        if (!out.empty()) return out;
    }

    // Crisp fallback x86/x64 formatter when no decoder instance is supplied
    auto readI32 = [](const uint8_t* q) -> int32_t { int32_t v = 0; std::memcpy(&v, q, 4); return v; };
    bool allNop = true;
    for (uint8_t x : bytes) {
        if (x != 0x90u) { allNop = false; break; }
    }
    if (allNop) {
        return bytes.size() == 1 ? "nop" : ("nop x" + std::to_string(bytes.size()));
    }
    const uint8_t* p = bytes.data();
    const size_t n = bytes.size();
    if (n >= 2 && p[0] == 0xEBu) {
        const uint64_t tgt = static_cast<uint64_t>(static_cast<int64_t>(va + 2) + static_cast<int8_t>(p[1]));
        return "jmp " + hexVa(tgt) + (n > 2 ? " + pad" : "");
    }
    if (n >= 5 && p[0] == 0xE9u) {
        const uint64_t tgt = static_cast<uint64_t>(static_cast<int64_t>(va + 5) + readI32(p + 1));
        return "jmp " + hexVa(tgt) + (n > 5 ? " + pad" : "");
    }
    if (n >= 5 && p[0] == 0xE8u) {
        const uint64_t tgt = static_cast<uint64_t>(static_cast<int64_t>(va + 5) + readI32(p + 1));
        return "call " + hexVa(tgt);
    }
    static const char* const kJccNames[16] = {
        "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
        "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg"
    };
    if (n >= 2 && p[0] >= 0x70u && p[0] <= 0x7Fu) {
        const uint64_t tgt = static_cast<uint64_t>(static_cast<int64_t>(va + 2) + static_cast<int8_t>(p[1]));
        return std::string(kJccNames[p[0] & 0x0Fu]) + " " + hexVa(tgt);
    }
    if (n >= 6 && p[0] == 0x0Fu && p[1] >= 0x80u && p[1] <= 0x8Fu) {
        const uint64_t tgt = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + readI32(p + 2));
        return std::string(kJccNames[p[1] & 0x0Fu]) + " " + hexVa(tgt);
    }
    if (n == 6 && p[0] == 0xB8u && p[5] == 0xC3u) {
        uint32_t imm = 0;
        std::memcpy(&imm, p + 1, 4);
        return "mov eax, " + std::to_string(imm) + "; ret";
    }
    if (n == 1 && p[0] == 0xC3u) return "ret";
    if (n == 3 && p[0] == 0x31u && p[1] == 0xC0u && p[2] == 0xC3u) return "xor eax, eax; ret";
    (void)is64;
    return formatBytesHexCompact(bytes, 8);
}

bool decodePatchedRelativeTarget(
    std::span<const uint8_t> bytes,
    uint64_t va,
    uint64_t& targetVAOut,
    const char*& kindOut) noexcept {
    targetVAOut = 0;
    kindOut = nullptr;
    if (bytes.size() < 2) return false;
    auto readI32 = [](const uint8_t* q) -> int32_t { int32_t v = 0; std::memcpy(&v, q, 4); return v; };
    const uint8_t* p = bytes.data();
    const size_t n = bytes.size();
    if (p[0] == 0xEBu && n >= 2) {
        targetVAOut = static_cast<uint64_t>(static_cast<int64_t>(va + 2) + static_cast<int8_t>(p[1]));
        kindOut = "jmp short";
        return true;
    }
    if (p[0] == 0xE9u && n >= 5) {
        targetVAOut = static_cast<uint64_t>(static_cast<int64_t>(va + 5) + readI32(p + 1));
        kindOut = "jmp near";
        return true;
    }
    if (p[0] == 0xE8u && n >= 5) {
        targetVAOut = static_cast<uint64_t>(static_cast<int64_t>(va + 5) + readI32(p + 1));
        kindOut = "call";
        return true;
    }
    if (p[0] >= 0x70u && p[0] <= 0x7Fu && n >= 2) {
        targetVAOut = static_cast<uint64_t>(static_cast<int64_t>(va + 2) + static_cast<int8_t>(p[1]));
        kindOut = "jcc short";
        return true;
    }
    if (p[0] == 0x0Fu && n >= 6 && p[1] >= 0x80u && p[1] <= 0x8Fu) {
        targetVAOut = static_cast<uint64_t>(static_cast<int64_t>(va + 6) + readI32(p + 2));
        kindOut = "jcc near";
        return true;
    }
    return false;
}

bool looksLikeX86CodePatch(std::span<const uint8_t> bytes) noexcept {
    if (bytes.empty()) return false;
    bool allNop = true;
    for (uint8_t b : bytes) {
        if (b != 0x90u) { allNop = false; break; }
    }
    if (allNop && bytes.size() >= 2) return true;
    if (bytes[0] == 0xEBu || bytes[0] == 0xE9u || bytes[0] == 0xE8u || bytes[0] == 0xC3u) return true;
    if (bytes.size() == 6 && bytes[0] == 0xB8u && bytes[5] == 0xC3u) return true;
    return false;
}

} // namespace

PatchVerificationReport VerifyAppliedPatchesAndCrashRisks(
    const BinaryFile& binary,
    IDisassembler* decoder,
    std::span<const uint8_t> pristineBytes,
    std::span<const PatchVerificationInputRecord> patches,
    std::span<const StartupFunctionSpan> functions,
    std::span<const StartupStringRef> strings) {
    PatchVerificationReport rep;
    if (!binary.loaded()) {
        rep.headline = "Load a binary to verify applied patches and inspect diagnostics.";
        return rep;
    }

    rep.valid = true;
    rep.imageBase = binary.imageBase();
    rep.totalPatches = patches.size();

    auto emitLog = [&](PatchVerifySeverity sev, PatchIssueCode code, size_t pIdx,
                       uint64_t va, uint64_t off, std::string tag, std::string msg) {
        PatchDiagnosticLogLine line;
        line.severity = sev;
        line.code = code;
        line.patchIndex = pIdx;
        line.va = va;
        line.fileOffset = off;
        line.tag = std::move(tag);
        line.message = std::move(msg);
        rep.consoleLines.push_back(std::move(line));
    };

    // Build sorted function index for O(log N) lookup
    std::vector<StartupFunctionSpan> sortedFuncs(functions.begin(), functions.end());
    std::sort(sortedFuncs.begin(), sortedFuncs.end(),
              [](const StartupFunctionSpan& a, const StartupFunctionSpan& b) { return a.address < b.address; });
    auto findFuncForVA = [&](uint64_t va) -> const StartupFunctionSpan* {
        if (sortedFuncs.empty() || va == 0) return nullptr;
        auto it = std::upper_bound(sortedFuncs.begin(), sortedFuncs.end(), va,
                                   [](uint64_t k, const StartupFunctionSpan& f) { return k < f.address; });
        if (it == sortedFuncs.begin()) return nullptr;
        --it;
        const uint64_t endVA = it->address + (it->size ? it->size : 1024u);
        if (va >= it->address && va < endVA) return &(*it);
        return nullptr;
    };

    struct SecInfo {
        bool found = false;
        std::string name;
        bool executable = false;
        bool writable = false;
        uint64_t startVA = 0;
        uint64_t endVA = 0;
    };
    auto findSectionForVA = [&](uint64_t va) -> SecInfo {
        SecInfo out;
        if (va == 0) return out;
        const uint64_t base = binary.imageBase();
        for (const auto& s : binary.sections()) {
            const uint64_t sv = base + s.virtualAddress;
            const uint64_t span = std::max<uint64_t>(s.virtualSize, s.rawSize);
            if (va >= sv && va < sv + span) {
                out.found = true;
                out.name = s.name;
                out.executable = s.executable;
                out.writable = (s.characteristics & 0x80000000u) != 0;
                out.startVA = sv;
                out.endVA = sv + span;
                return out;
            }
        }
        return out;
    };

    // 1. Scan binary-wide null-pointer singleton crash risks & upstream initializers
    rep.nullptrFindings = ScanNullPointerCrashRisks(binary, decoder, pristineBytes, functions, strings);
    std::unordered_map<uint64_t, const NullptrCrashFinding*> nullptrByCheckGate;
    std::unordered_map<uint64_t, const NullptrCrashFinding*> nullptrByConflictVA;
    for (const auto& nf : rep.nullptrFindings) {
        if (nf.checkGateVA != 0) nullptrByCheckGate[nf.checkGateVA] = &nf;
        if (nf.hasActivePatchConflict && nf.conflictPatchVA != 0) nullptrByConflictVA[nf.conflictPatchVA] = &nf;
    }

    // 2. Build effective expected byte map (later-wins among enabled patches)
    std::unordered_map<uint64_t, uint8_t> effectiveActiveByte;
    std::unordered_map<uint64_t, size_t> lastWriterIdx;
    for (size_t i = 0; i < patches.size(); ++i) {
        const auto& p = patches[i];
        if (p.setEnabled) ++rep.activePatches;
        else ++rep.disabledPatches;
        if (!p.setEnabled || p.bytes.empty()) continue;
        for (size_t b = 0; b < p.bytes.size(); ++b) {
            if (p.address > UINT64_MAX - b) break;
            effectiveActiveByte[p.address + b] = p.bytes[b];
            lastWriterIdx[p.address + b] = i;
        }
    }

    // Cache decoded pristine CFG windows per function to check instruction boundaries fast
    std::unordered_map<uint64_t, FunctionCfgSnapshot> pristineCfgCache;
    const auto scanIdx = getStartupBinaryScanIndex(binary);

    rep.entries.reserve(patches.size());
    for (size_t i = 0; i < patches.size(); ++i) {
        const auto& rec = patches[i];
        PatchVerificationEntry e;
        e.patchIndex = rec.patchIndex ? rec.patchIndex : i;
        e.va = rec.address;
        e.rva = (rec.address >= rep.imageBase) ? (rec.address - rep.imageBase) : 0;
        e.patchSetId = rec.patchSetId;
        e.patchSetName = rec.patchSetName.empty() ? "Ungrouped" : rec.patchSetName;
        e.setEnabled = rec.setEnabled;
        e.origBytes = rec.orig;
        e.patchedBytes = rec.bytes;

        auto addIssue = [&](PatchVerifySeverity sev, PatchIssueCode code, const std::string& tag,
                            const std::string& msg, const std::string& hint = {}) {
            if (std::find(e.issueCodes.begin(), e.issueCodes.end(), code) == e.issueCodes.end()) {
                e.issueCodes.push_back(code);
            }
            if (verifySeverityRank(sev) > verifySeverityRank(e.severity)) {
                e.severity = sev;
                e.statusLabel = PatchIssueCodeName(code);
            }
            if (!e.diagnosticSummary.empty()) e.diagnosticSummary += " | ";
            e.diagnosticSummary += msg;
            if (!hint.empty() && e.remediationHint.empty()) e.remediationHint = hint;
            emitLog(sev, code, i, e.va, e.fileOffset, tag, msg);
        };

        // 2a. Section & Function metadata
        const SecInfo sec = findSectionForVA(e.va);
        if (sec.found) {
            e.sectionName = sec.name;
            e.sectionExecutable = sec.executable;
            e.sectionWritable = sec.writable;
        }
        if (const StartupFunctionSpan* fn = findFuncForVA(e.va)) {
            e.functionVA = fn->address;
            e.functionOffset = e.va - fn->address;
            e.functionName = fn->name;
        }

        // 2b. Empty / length checks
        if (rec.bytes.empty()) {
            addIssue(PatchVerifySeverity::Error, PatchIssueCode::EmptyPatch, "LENGTH",
                     "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) + " has 0 replacement bytes.",
                     "Remove or revert this empty patch record.");
        }
        if (rec.orig.size() != rec.bytes.size()) {
            addIssue(PatchVerifySeverity::Error, PatchIssueCode::LengthMismatch, "LENGTH",
                     "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) +
                     ": orig length (" + std::to_string(rec.orig.size()) +
                     ") != patched length (" + std::to_string(rec.bytes.size()) + ").",
                     "Revert this corrupted record and re-apply an equal-length patch.");
        }

        // 2c. VA -> File Offset & section bounds validation
        uint64_t fOff = 0;
        const size_t checkLen = std::max(rec.bytes.size(), rec.orig.size());
        if (!binary.vaToOffset(e.va, fOff)) {
            addIssue(PatchVerifySeverity::Error, PatchIssueCode::UnmappedAddress, "OFFSET",
                     "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) +
                     " (RVA +" + hexVa(e.rva) + ") does NOT map to any file offset in this binary.",
                     "Check if this patch was imported for a different image base or build; revert it before saving.");
        } else {
            e.hasFileOffset = true;
            e.fileOffset = fOff;
            if (checkLen > 0 && fOff + checkLen > binary.bytes().size()) {
                addIssue(PatchVerifySeverity::Error, PatchIssueCode::SectionBoundsOverflow, "OFFSET",
                         "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) +
                         " (file offset " + hexVa(fOff) + " + " + std::to_string(checkLen) +
                         " bytes) exceeds file size (" + std::to_string(binary.bytes().size()) + ").",
                         "Revert this out-of-bounds patch.");
            } else if (sec.found && checkLen > 0 && e.va + checkLen > sec.endVA) {
                addIssue(PatchVerifySeverity::Error, PatchIssueCode::SectionBoundsOverflow, "OFFSET",
                         "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) +
                         " crosses the end of section " + sec.name + " (" + hexVa(sec.endVA) + ").",
                         "Shorten or revert this patch so it stays inside " + sec.name + ".");
            } else if (checkLen > 0) {
                e.currentImageBytes.assign(
                    binary.bytes().begin() + static_cast<ptrdiff_t>(fOff),
                    binary.bytes().begin() + static_cast<ptrdiff_t>(fOff + checkLen));
            }
        }

        // 2d. Overlap & conflict detection against earlier patches
        if (rec.bytes.size() > 0 && rec.address <= UINT64_MAX - rec.bytes.size()) {
            const uint64_t aBegin = rec.address;
            const uint64_t aEnd = rec.address + rec.bytes.size();
            for (size_t j = 0; j < i; ++j) {
                const auto& prev = patches[j];
                if (prev.bytes.empty() || prev.address > UINT64_MAX - prev.bytes.size()) continue;
                const uint64_t bBegin = prev.address;
                const uint64_t bEnd = prev.address + prev.bytes.size();
                if (aEnd <= bBegin || bEnd <= aBegin) continue;
                const uint64_t ovBegin = std::max(aBegin, bBegin);
                const uint64_t ovEnd = std::min(aEnd, bEnd);
                e.overlappingPatchIndex = j;

                // Named patch-set overlap conflict when both sets are enabled and write different bytes
                if (rec.setEnabled && prev.setEnabled &&
                    (rec.patchSetId != 0 || prev.patchSetId != 0) &&
                    rec.patchSetId != prev.patchSetId) {
                    bool diff = false;
                    for (uint64_t a = ovBegin; a < ovEnd; ++a) {
                        if (rec.bytes[static_cast<size_t>(a - aBegin)] !=
                            prev.bytes[static_cast<size_t>(a - bBegin)]) {
                            diff = true;
                            break;
                        }
                    }
                    if (diff) {
                        addIssue(PatchVerifySeverity::Error, PatchIssueCode::ActiveOverlapConflict, "OVERLAP",
                                 "Patch #" + std::to_string(i + 1) + " (" + e.patchSetName + ") conflicts with Patch #" +
                                 std::to_string(j + 1) + " @ " + hexVa(ovBegin) + " (different bytes across enabled patch sets).",
                                 "Disable one of the overlapping patch sets or revert one of the conflicting records.");
                    }
                }
                // Pristine original-byte mismatch across overlapping records in distinct sets
                if (rec.orig.size() == rec.bytes.size() && prev.orig.size() == prev.bytes.size() &&
                    (rec.patchSetId != 0 || prev.patchSetId != 0)) {
                    bool origDiff = false;
                    for (uint64_t a = ovBegin; a < ovEnd; ++a) {
                        if (rec.orig[static_cast<size_t>(a - aBegin)] !=
                            prev.orig[static_cast<size_t>(a - bBegin)]) {
                            origDiff = true;
                            break;
                        }
                    }
                    if (origDiff) {
                        addIssue(PatchVerifySeverity::Error, PatchIssueCode::PristineOverlapMismatch, "OVERLAP",
                                 "Patch #" + std::to_string(i + 1) + " disagrees with Patch #" +
                                 std::to_string(j + 1) + " on pristine original bytes at " + hexVa(ovBegin) + ".",
                                 "Revert stale overlapping patch records and re-apply cleanly from pristine bytes.");
                    }
                }
            }
        }

        // 2e. Current loaded-image byte synchronization check
        if (e.hasFileOffset && !e.currentImageBytes.empty() && rec.orig.size() == rec.bytes.size() && !rec.bytes.empty()) {
            size_t firstMismatchOff = ~size_t{0};
            uint8_t expByte = 0, gotByte = 0;
            for (size_t b = 0; b < rec.bytes.size(); ++b) {
                const uint64_t addr = e.va + b;
                uint8_t expected = rec.orig[b];
                auto effIt = effectiveActiveByte.find(addr);
                if (effIt != effectiveActiveByte.end()) {
                    expected = effIt->second;
                } else if (!pristineBytes.empty() && e.fileOffset + b < pristineBytes.size()) {
                    expected = pristineBytes[static_cast<size_t>(e.fileOffset + b)];
                }
                if (e.currentImageBytes[b] != expected) {
                    firstMismatchOff = b;
                    expByte = expected;
                    gotByte = e.currentImageBytes[b];
                    break;
                }
            }
            if (firstMismatchOff != ~size_t{0}) {
                char msgBuf[256];
                std::snprintf(msgBuf, sizeof(msgBuf),
                    "Patch #%zu @ 0x%llX (+0x%zX): current image byte 0x%02X mismatches expected 0x%02X (expected [%s], image [%s]).",
                    i + 1, static_cast<unsigned long long>(e.va), firstMismatchOff,
                    static_cast<unsigned>(gotByte), static_cast<unsigned>(expByte),
                    formatBytesHexCompact(rec.setEnabled ? std::span<const uint8_t>(rec.bytes)
                                                         : std::span<const uint8_t>(rec.orig), 8).c_str(),
                    formatBytesHexCompact(e.currentImageBytes, 8).c_str());
                addIssue(PatchVerifySeverity::Error, PatchIssueCode::CurrentImageByteMismatch, "BYTES",
                         msgBuf,
                         "The loaded image is out of sync with this patch record (wrong binary revision or failed apply). Revert and re-apply.");
            }
        }

        // 2f. Disassembly preview (orig vs patched)
        if (e.sectionExecutable || (!sec.found && !rec.bytes.empty())) {
            e.origDisasm = formatShortDisasmBytes(decoder, rec.orig, e.va, binary.is64Bit());
            e.patchedDisasm = formatShortDisasmBytes(decoder, rec.bytes, e.va, binary.is64Bit());
        } else {
            e.origDisasm = formatBytesHexCompact(rec.orig, 8);
            e.patchedDisasm = formatBytesHexCompact(rec.bytes, 8);
        }

        // 2g. Non-executable section code write check
        if (sec.found && !sec.executable && rec.setEnabled && looksLikeX86CodePatch(rec.bytes)) {
            addIssue(PatchVerifySeverity::Warning, PatchIssueCode::NonExecutableSectionCodeWrite, "SECTION",
                     "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) +
                     " writes x86 code bytes (" + e.patchedDisasm + ") into non-executable section " + sec.name + ".",
                     "Verify you patched the right address — code patches belong in an executable (.text) section.");
        }

        // 2h. Executable code checks: instruction boundary alignment + relative branch target sanity
        if (e.hasFileOffset && sec.found && sec.executable && !rec.bytes.empty() && rec.orig.size() == rec.bytes.size()) {
            // Check instruction boundary alignment against pristine bytes inside enclosing function
            if (e.functionVA != 0 && e.va >= e.functionVA && e.va - e.functionVA < 12288u) {
                const StartupFunctionSpan* fn = findFuncForVA(e.va);
                const uint64_t fEnd = fn ? (fn->address + (fn->size ? fn->size : 1024u)) : (e.va + 256u);
                auto cfgIt = pristineCfgCache.find(e.functionVA);
                if (cfgIt == pristineCfgCache.end()) {
                    // Use pristineBytes if available; otherwise reconstruct local pristine slice by temporarily checking rec.orig
                    cfgIt = pristineCfgCache.emplace(
                        e.functionVA,
                        FunctionCfgSnapshot::build(binary, decoder, pristineBytes, e.functionVA,
                                                   std::max(fEnd, e.va + rec.bytes.size() + 64u))).first;
                }
                const auto& cfg = cfgIt->second;
                if (!cfg.insns.empty()) {
                    const bool startAligned = (cfg.addrToIdx.count(e.va) != 0);
                    const uint64_t patchEndVA = e.va + rec.bytes.size();
                    const bool endAligned = (cfg.addrToIdx.count(patchEndVA) != 0) ||
                                            (patchEndVA == cfg.insns.back().nextVA);
                    if (!startAligned || !endAligned) {
                        std::string detail = "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) +
                            " (" + e.functionName + "+0x" + hexVa(e.functionOffset).substr(2) + ") ";
                        if (!startAligned && !endAligned) detail += "starts AND ends mid-instruction!";
                        else if (!startAligned) detail += "starts mid-instruction (misaligned entry byte)!";
                        else detail += "truncates the tail of a multi-byte instruction (orphaned trailing bytes will crash with #UD/illegal instruction)!";
                        e.hasAutoFix = true;
                        e.autoFixRevertsThisPatch = true;
                        e.autoFixLabel = "Revert Misaligned Patch";
                        addIssue(PatchVerifySeverity::CrashRisk, PatchIssueCode::InstructionBoundarySplit, "ALIGN",
                                 detail,
                                 "Revert this patch and re-apply on full instruction boundaries (pad trailing bytes with 0x90 NOPs).");
                    }
                }
            }

            // Check patched relative branch / call target validity
            uint64_t brTarget = 0;
            const char* brKind = nullptr;
            if (rec.setEnabled && decodePatchedRelativeTarget(rec.bytes, e.va, brTarget, brKind)) {
                const SecInfo tgtSec = findSectionForVA(brTarget);
                if (!tgtSec.found || !tgtSec.executable) {
                    e.hasAutoFix = true;
                    e.autoFixRevertsThisPatch = true;
                    e.autoFixLabel = "Revert Broken Branch Patch";
                    addIssue(PatchVerifySeverity::CrashRisk, PatchIssueCode::BrokenRelativeBranchTarget, "BRANCH",
                             "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) +
                             " writes `" + std::string(brKind) + " " + hexVa(brTarget) +
                             "` which lands outside executable code (" +
                             (tgtSec.found ? ("section " + tgtSec.name + " is non-executable") : "unmapped address") + ")!",
                             "Fix the relative jump displacement or revert this patch before running.");
                } else if (e.functionVA != 0 && brTarget >= e.functionVA) {
                    auto cfgIt = pristineCfgCache.find(e.functionVA);
                    if (cfgIt != pristineCfgCache.end() && !cfgIt->second.insns.empty() &&
                        brTarget < cfgIt->second.insns.back().nextVA &&
                        cfgIt->second.addrToIdx.count(brTarget) == 0) {
                        e.hasAutoFix = true;
                        e.autoFixRevertsThisPatch = true;
                        e.autoFixLabel = "Revert Mid-Insn Branch Patch";
                        addIssue(PatchVerifySeverity::CrashRisk, PatchIssueCode::BrokenRelativeBranchTarget, "BRANCH",
                                 "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) +
                                 " writes `" + std::string(brKind) + " " + hexVa(brTarget) +
                                 "` jumping into the MIDDLE of an instruction!",
                                 "Recompute the branch displacement (remember E9 is 5 bytes vs 6-byte near Jcc) or revert.");
                    }
                }
            }

            // 2i. Null-pointer guard bypass & skipped upstream initializer conflict checks
            if (rec.setEnabled) {
                const NullptrCrashFinding* hitNull = nullptr;
                for (const auto& kv : nullptrByCheckGate) {
                    const uint64_t gVA = kv.first;
                    const uint32_t gSz = kv.second->checkGateSize ? kv.second->checkGateSize : 2u;
                    if (e.va < gVA + gSz && e.va + rec.bytes.size() > gVA) {
                        hitNull = kv.second;
                        break;
                    }
                }
                if (hitNull) {
                    e.relatedInitFnVA = hitNull->upstreamInitFnVA;
                    e.relatedInitFnName = hitNull->upstreamInitFnName;
                    e.relatedStateVarVA = hitNull->testedPointerVA;
                    e.relatedGetterFnVA = hitNull->getterFnVA;
                    e.hasAutoFix = true;
                    e.autoFixRevertsThisPatch = true;
                    if (hitNull->upstreamGateVA != 0 && !hitNull->upstreamPatchedBytes.empty()) {
                        e.autoFixTargetVA = hitNull->upstreamGateVA;
                        e.autoFixOrigBytes = hitNull->upstreamOrigBytes;
                        e.autoFixPatchedBytes = hitNull->upstreamPatchedBytes;
                        e.autoFixLabel = "Revert & Fix Upstream Init";
                    } else {
                        e.autoFixLabel = "Revert Crash Patch";
                    }
                    addIssue(PatchVerifySeverity::CrashRisk, PatchIssueCode::NullDerefCrashBypass, "NULLPTR",
                             hitNull->diagnosis, hitNull->remediation);
                } else if (rec.orig.size() >= 2 &&
                           ((rec.orig[0] >= 0x70u && rec.orig[0] <= 0x7Fu) ||
                            (rec.orig[0] == 0x0Fu && rec.orig.size() >= 6 && rec.orig[1] >= 0x80u && rec.orig[1] <= 0x8Fu))) {
                    // Fallback raw null-pointer guard check even without an error string!
                    const bool isJeOrJz = (rec.orig[0] == 0x74u) || (rec.orig[0] == 0x0Fu && rec.orig[1] == 0x84u);
                    const bool isJneOrJnz = (rec.orig[0] == 0x75u) || (rec.orig[0] == 0x0Fu && rec.orig[1] == 0x85u);
                    if (isJeOrJz || isJneOrJnz) {
                        const uint32_t gSz = (rec.orig[0] == 0x0Fu) ? 6u : 2u;
                        const GateLocalAnalysis local = inspectGateConditionAndFallthrough(
                            binary, e.va, gSz, isJeOrJz);
                        if (local.testsNullPointer && local.successPathDerefsTestedReg) {
                            e.relatedStateVarVA = local.testedStateVarVA;
                            e.relatedGetterFnVA = local.getterFnVA;
                            if (local.testedStateVarVA != 0 && scanIdx) {
                                auto itW = std::lower_bound(
                                    scanIdx->stateWrites.begin(), scanIdx->stateWrites.end(), local.testedStateVarVA,
                                    [](const StartupBinaryScanIndex::StateWriteSite& r, uint64_t k) { return r.targetVA < k; });
                                if (itW != scanIdx->stateWrites.end() && itW->targetVA == local.testedStateVarVA) {
                                    if (const StartupFunctionSpan* wFn = findFuncForVA(itW->writeVA)) {
                                        e.relatedInitFnVA = wFn->address;
                                        e.relatedInitFnName = wFn->name;
                                    }
                                }
                            }
                            e.hasAutoFix = true;
                            e.autoFixRevertsThisPatch = true;
                            e.autoFixLabel = "Revert Crash Patch";
                            addIssue(PatchVerifySeverity::CrashRisk, PatchIssueCode::NullDerefCrashBypass, "NULLPTR",
                                     "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) +
                                     " bypasses a null-pointer guard (" + local.conditionSummary +
                                     ") whose success path immediately dereferences the pointer — will crash with ACCESS VIOLATION!",
                                     e.relatedInitFnVA
                                         ? ("Revert this patch and trace initializer " + e.relatedInitFnName + " (" + hexVa(e.relatedInitFnVA) + ").")
                                         : "Revert this patch and trace why the checked pointer is NULL instead of NOPing the null check.");
                        }
                    }
                }

                // Check if this patch sits on a conflicting upstream initializer skip!
                const NullptrCrashFinding* hitConf = nullptr;
                for (const auto& kv : nullptrByConflictVA) {
                    if (kv.first >= e.va && kv.first < e.va + rec.bytes.size()) {
                        hitConf = kv.second;
                        break;
                    }
                }
                if (hitConf) {
                    e.relatedInitFnVA = hitConf->upstreamInitFnVA;
                    e.relatedInitFnName = hitConf->upstreamInitFnName;
                    e.relatedStateVarVA = hitConf->testedPointerVA;
                    e.hasAutoFix = true;
                    e.autoFixRevertsThisPatch = true;
                    e.autoFixLabel = "Revert Conflicting Patch";
                    addIssue(PatchVerifySeverity::CrashRisk, PatchIssueCode::SkippedUpstreamInitializer, "CONFLICT",
                             "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) +
                             " blocks upstream initializer " + hitConf->upstreamInitFnName +
                             " from initializing " + hexVa(hitConf->testedPointerVA) +
                             " (causes \"" + hitConf->stringText + "\" / nullptr crash downstream).",
                             "Revert this patch so " + hitConf->upstreamInitFnName + " executes normally.");
                }
            }
        }

        // 2j. Disabled patch set notice
        if (!rec.setEnabled) {
            addIssue(PatchVerifySeverity::Info, PatchIssueCode::DisabledPatchSet, "SET",
                     "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) +
                     " belongs to disabled patch set \"" + e.patchSetName + "\" (not active in saved output).",
                     "Enable patch set \"" + e.patchSetName + "\" if you want this patch applied.");
        }

        if (e.issueCodes.empty()) {
            e.severity = PatchVerifySeverity::Ok;
            e.statusLabel = "VERIFIED";
            e.diagnosticSummary = "Offset " + hexVa(e.fileOffset) + " (RVA +" + hexVa(e.rva) +
                                  "), bytes synced, instruction boundaries aligned.";
            emitLog(PatchVerifySeverity::Ok, PatchIssueCode::None, i, e.va, e.fileOffset, "OK",
                    "Patch #" + std::to_string(i + 1) + " @ " + hexVa(e.va) +
                    " (off " + hexVa(e.fileOffset) + ", " + e.sectionName + "): " +
                    e.origDisasm + " -> " + e.patchedDisasm + " [VERIFIED]");
        }

        switch (e.severity) {
        case PatchVerifySeverity::Ok:
        case PatchVerifySeverity::Info:      ++rep.okCount; break;
        case PatchVerifySeverity::Warning:   ++rep.warningCount; break;
        case PatchVerifySeverity::CrashRisk: ++rep.crashRiskCount; break;
        case PatchVerifySeverity::Error:     ++rep.errorCount; break;
        }
        rep.entries.push_back(std::move(e));
    }

    // 3. Emit diagnostic console lines for any binary-wide unpatched nullptr crash guards
    for (const auto& nf : rep.nullptrFindings) {
        if (nf.bypassAlreadyPatched) continue; // Already emitted on the patch entry above
        emitLog(nf.upstreamGateVA ? PatchVerifySeverity::Info : PatchVerifySeverity::Warning,
                PatchIssueCode::None, ~size_t{0}, nf.checkGateVA, 0, "NULLPTR-SCAN",
                nf.diagnosis + " " + nf.remediation);
    }

    rep.safeToRun = (rep.errorCount == 0 && rep.crashRiskCount == 0);
    if (rep.totalPatches == 0) {
        rep.headline = rep.nullptrFindings.empty()
            ? "No patches recorded yet. Binary is pristine."
            : ("No patches recorded yet — detected " + std::to_string(rep.nullptrFindings.size()) +
               " null-pointer guard(s) that can be fixed safely via upstream initializers.");
    } else if (!rep.safeToRun) {
        rep.headline = "BLOCKERS DETECTED: " + std::to_string(rep.errorCount) + " mismatch/offset error(s) and " +
                       std::to_string(rep.crashRiskCount) + " crash risk(s) across " +
                       std::to_string(rep.totalPatches) + " patch(es) — review and fix before running!";
    } else if (rep.warningCount > 0) {
        rep.headline = "Verified " + std::to_string(rep.totalPatches) + " patch(es) with " +
                       std::to_string(rep.warningCount) + " warning(s) and 0 crash/mismatch errors.";
    } else {
        rep.headline = "ALL " + std::to_string(rep.totalPatches) +
                       " patch(es) verified clean — offsets, bytes, instruction alignment, and nullptr guards OK.";
    }

    emitLog(rep.safeToRun ? PatchVerifySeverity::Ok : PatchVerifySeverity::Error,
            PatchIssueCode::None, ~size_t{0}, 0, 0, "SUMMARY", rep.headline);
    return rep;
}

} // namespace ds
