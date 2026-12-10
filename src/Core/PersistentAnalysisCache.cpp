#include "PersistentAnalysisCache.h"

#include "AtomicFile.h"
#include "Project.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace ds {

namespace {

inline constexpr uint8_t kCacheMagic[8]     = { 'D', 'S', 'C', 'A', 'C', 'H', 'E', '2' };
inline constexpr uint8_t kDiscoveryMagic[8] = { 'D', 'S', 'D', 'I', 'S', 'C', 'V', '2' };
inline constexpr size_t  kMaxStringBytes    = 1u * 1024u * 1024u;
inline constexpr size_t  kMaxVectorItems    = 4u * 1024u * 1024u;

uint64_t fnv1a64(const void* data, size_t size) noexcept {
    uint64_t h = 0xcbf29ce484222325ull;
    const auto* p = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < size; ++i) {
        h ^= p[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

uint64_t discoveryKeyHash(const PersistentStaticDiscoveryKey& key, const char* slug) noexcept {
    uint64_t h = 0xcbf29ce484222325ull;
    auto mix = [&](const void* p, size_t n) {
        const auto* b = static_cast<const uint8_t*>(p);
        for (size_t i = 0; i < n; ++i) {
            h ^= b[i];
            h *= 0x100000001b3ull;
        }
    };
    mix(&key.pristineHash, sizeof(key.pristineHash));
    mix(&key.orderedPatchDigest, sizeof(key.orderedPatchDigest));
    mix(&key.mappingDigest, sizeof(key.mappingDigest));
    mix(&key.schemaVersion, sizeof(key.schemaVersion));
    if (slug) mix(slug, std::strlen(slug));
    return h;
}

const char* passFileSlug(AnalysisCachePass pass) noexcept {
    switch (pass) {
    case AnalysisCachePass::Strings:   return "strings";
    case AnalysisCachePass::Functions: return "functions";
    case AnalysisCachePass::Xref:      return "xref";
    case AnalysisCachePass::CallGraph: return "callgraph";
    case AnalysisCachePass::Intent:    return "intent";
    default:                           return nullptr;
    }
}

struct Writer {
    std::string buf;

    void u8(uint8_t v) { buf.push_back(static_cast<char>(v)); }
    void b(bool v) { u8(v ? 1u : 0u); }
    void u16(uint16_t v) {
        const size_t pos = buf.size();
        buf.resize(pos + sizeof(v));
        std::memcpy(buf.data() + pos, &v, sizeof(v));
    }
    void u32(uint32_t v) {
        const size_t pos = buf.size();
        buf.resize(pos + sizeof(v));
        std::memcpy(buf.data() + pos, &v, sizeof(v));
    }
    void u64(uint64_t v) {
        const size_t pos = buf.size();
        buf.resize(pos + sizeof(v));
        std::memcpy(buf.data() + pos, &v, sizeof(v));
    }
    void f32(float v) {
        uint32_t bits = 0;
        std::memcpy(&bits, &v, sizeof(bits));
        u32(bits);
    }
    void f64(double v) {
        uint64_t bits = 0;
        std::memcpy(&bits, &v, sizeof(bits));
        u64(bits);
    }
    void str(const std::string& s) {
        const uint32_t n = static_cast<uint32_t>(
            s.size() > kMaxStringBytes ? kMaxStringBytes : s.size());
        u32(n);
        if (n > 0) buf.append(s.data(), n);
    }
    void bytes(const std::vector<uint8_t>& v) {
        const uint32_t n = static_cast<uint32_t>(
            v.size() > kMaxStringBytes ? kMaxStringBytes : v.size());
        u32(n);
        if (n > 0) buf.append(reinterpret_cast<const char*>(v.data()), n);
    }
};

struct Reader {
    const uint8_t* data = nullptr;
    size_t size = 0;
    size_t pos = 0;

    bool has(size_t n) const noexcept {
        return n <= size && pos <= size - n;
    }
    bool u8(uint8_t& out) noexcept {
        if (!has(1)) return false;
        out = data[pos++];
        return true;
    }
    bool b(bool& out) noexcept {
        uint8_t v = 0;
        if (!u8(v) || v > 1u) return false;
        out = (v != 0);
        return true;
    }
    bool u16(uint16_t& out) noexcept {
        if (!has(sizeof(out))) return false;
        std::memcpy(&out, data + pos, sizeof(out));
        pos += sizeof(out);
        return true;
    }
    bool u32(uint32_t& out) noexcept {
        if (!has(sizeof(out))) return false;
        std::memcpy(&out, data + pos, sizeof(out));
        pos += sizeof(out);
        return true;
    }
    bool u64(uint64_t& out) noexcept {
        if (!has(sizeof(out))) return false;
        std::memcpy(&out, data + pos, sizeof(out));
        pos += sizeof(out);
        return true;
    }
    bool f32(float& out) noexcept {
        uint32_t bits = 0;
        if (!u32(bits)) return false;
        std::memcpy(&out, &bits, sizeof(out));
        return true;
    }
    bool f64(double& out) noexcept {
        uint64_t bits = 0;
        if (!u64(bits)) return false;
        std::memcpy(&out, &bits, sizeof(out));
        return true;
    }
    bool str(std::string& out) {
        uint32_t n = 0;
        if (!u32(n) || n > kMaxStringBytes || !has(n)) return false;
        out.assign(reinterpret_cast<const char*>(data + pos), n);
        pos += n;
        return true;
    }
    bool bytes(std::vector<uint8_t>& out) {
        uint32_t n = 0;
        if (!u32(n) || n > kMaxStringBytes || !has(n)) return false;
        out.assign(data + pos, data + pos + n);
        pos += n;
        return true;
    }
};

void writeHeaderKey(Writer& w, const AnalysisCacheKey& key) {
    w.buf.append(reinterpret_cast<const char*>(kCacheMagic), sizeof(kCacheMagic));
    w.u32(kPersistentAnalysisCacheFormatVersion);
    w.u32(key.schemaVersion);
    w.u64(key.pristineHash);
    w.u64(key.orderedPatchDigest);
    w.u64(key.analystOverrideDigest);
    w.u64(key.passInputsDigest);
    w.u32(static_cast<uint32_t>(key.arch));
    w.u32(static_cast<uint32_t>(key.effectiveEngine));
    w.u32(static_cast<uint32_t>(key.byteOrder));
    w.u32(key.decoderFeatureBits);
    w.u8(static_cast<uint8_t>(key.pass));
    w.b(key.guessNames);
}

bool readAndVerifyHeaderKey(Reader& r, const AnalysisCacheKey& expected) {
    if (!r.has(sizeof(kCacheMagic))) return false;
    if (std::memcmp(r.data + r.pos, kCacheMagic, sizeof(kCacheMagic)) != 0) return false;
    r.pos += sizeof(kCacheMagic);
    uint32_t fmtVer = 0, schemaVer = 0, arch = 0, eng = 0, bo = 0, feats = 0;
    uint64_t ph = 0, pd = 0, od = 0, pid = 0;
    uint8_t pass = 0;
    bool guess = false;
    if (!r.u32(fmtVer) || !r.u32(schemaVer) || !r.u64(ph) || !r.u64(pd) ||
        !r.u64(od) || !r.u64(pid) || !r.u32(arch) || !r.u32(eng) ||
        !r.u32(bo) || !r.u32(feats) || !r.u8(pass) || !r.b(guess)) {
        return false;
    }
    return fmtVer == kPersistentAnalysisCacheFormatVersion &&
           schemaVer == expected.schemaVersion &&
           ph == expected.pristineHash &&
           pd == expected.orderedPatchDigest &&
           od == expected.analystOverrideDigest &&
           pid == expected.passInputsDigest &&
           arch == static_cast<uint32_t>(expected.arch) &&
           eng == static_cast<uint32_t>(expected.effectiveEngine) &&
           bo == static_cast<uint32_t>(expected.byteOrder) &&
           feats == expected.decoderFeatureBits &&
           pass == static_cast<uint8_t>(expected.pass) &&
           guess == expected.guessNames;
}

void writeDiscoveryHeaderKey(Writer& w, const PersistentStaticDiscoveryKey& key, const char* slug) {
    w.buf.append(reinterpret_cast<const char*>(kDiscoveryMagic), sizeof(kDiscoveryMagic));
    w.u32(kPersistentAnalysisCacheFormatVersion);
    w.u32(key.schemaVersion);
    w.u64(key.pristineHash);
    w.u64(key.orderedPatchDigest);
    w.u64(key.mappingDigest);
    w.str(slug ? std::string(slug) : std::string());
}

bool readAndVerifyDiscoveryHeaderKey(Reader& r,
                                     const PersistentStaticDiscoveryKey& expected,
                                     const char* expectedSlug) {
    if (!r.has(sizeof(kDiscoveryMagic))) return false;
    if (std::memcmp(r.data + r.pos, kDiscoveryMagic, sizeof(kDiscoveryMagic)) != 0) return false;
    r.pos += sizeof(kDiscoveryMagic);
    uint32_t fmtVer = 0, schemaVer = 0;
    uint64_t ph = 0, pd = 0, md = 0;
    std::string slug;
    if (!r.u32(fmtVer) || !r.u32(schemaVer) || !r.u64(ph) || !r.u64(pd) || !r.u64(md) || !r.str(slug))
        return false;
    return fmtVer == kPersistentAnalysisCacheFormatVersion &&
           schemaVer == expected.schemaVersion &&
           ph == expected.pristineHash &&
           pd == expected.orderedPatchDigest &&
           md == expected.mappingDigest &&
           slug == (expectedSlug ? expectedSlug : "");
}

bool finalizeAndWritePath(const std::filesystem::path& path, Writer& w) {
    if (path.empty()) return false;
    if (w.buf.size() + sizeof(uint64_t) > kPersistentAnalysisCacheMaxBytes) return false;
    const uint64_t checksum = fnv1a64(w.buf.data(), w.buf.size());
    w.u64(checksum);
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) return false;
    return atomic_file::Write(path, w.buf, /*replace=*/true);
}

bool finalizeAndWrite(const AnalysisCacheKey& key, Writer& w) {
    return finalizeAndWritePath(PersistentAnalysisCachePath(key), w);
}

bool readAndVerifyRawFile(const std::filesystem::path& path, std::string& rawOut, Reader& readerOut) {
    if (path.empty()) return false;
    if (!atomic_file::Read(path, rawOut, kPersistentAnalysisCacheMaxBytes)) return false;
    if (rawOut.size() < sizeof(kCacheMagic) + sizeof(uint64_t)) return false;
    const size_t bodySize = rawOut.size() - sizeof(uint64_t);
    uint64_t storedChecksum = 0;
    std::memcpy(&storedChecksum, rawOut.data() + bodySize, sizeof(storedChecksum));
    if (storedChecksum != fnv1a64(rawOut.data(), bodySize)) return false;
    readerOut = Reader{ reinterpret_cast<const uint8_t*>(rawOut.data()), bodySize, 0 };
    return true;
}

bool readAndVerifyFile(const AnalysisCacheKey& key, std::string& rawOut, Reader& readerOut) {
    if (!readAndVerifyRawFile(PersistentAnalysisCachePath(key), rawOut, readerOut)) return false;
    return readAndVerifyHeaderKey(readerOut, key);
}

bool readAndVerifyDiscoveryFile(const PersistentStaticDiscoveryKey& key,
                                const char* slug,
                                std::string& rawOut,
                                Reader& readerOut) {
    if (!readAndVerifyRawFile(PersistentStaticDiscoveryPath(key, slug), rawOut, readerOut)) return false;
    return readAndVerifyDiscoveryHeaderKey(readerOut, key, slug);
}

void writeCodeDataMap(Writer& w, const std::shared_ptr<const CodeDataMap>& map) {
    w.b(map != nullptr);
    if (!map) return;
    w.u64(map->imageRevision);
    w.u64(map->scopeDigest);
    w.u32(static_cast<uint32_t>(map->spans.size()));
    for (const auto& sp : map->spans) {
        w.u64(sp.address);
        w.u64(sp.size);
        w.u8(static_cast<uint8_t>(sp.kind));
        w.u8(sp.elementWidth);
        w.u8(static_cast<uint8_t>(sp.confidence));
        w.str(sp.evidence);
    }
    w.u32(static_cast<uint32_t>(map->functionSeeds.size()));
    for (const auto& seed : map->functionSeeds) {
        w.u64(seed.address);
        w.str(seed.evidence);
    }
    w.u64(map->stats.executableBytes);
    w.u64(map->stats.codeBytes);
    w.u64(map->stats.dataBytes);
    w.u64(map->stats.unknownBytes);
    w.u64(map->stats.stringBytes);
    w.u64(map->stats.literalBytes);
    w.u64(map->stats.jumpTableBytes);
    w.u64(map->stats.pointerTableBytes);
    w.u64(map->stats.paddingBytes);
    w.u64(map->stats.decodedInstructions);
    w.u64(map->stats.visitedBlocks);
    w.b(map->truncated);
    w.str(map->truncationReason);
}

bool readCodeDataMap(Reader& r, std::shared_ptr<const CodeDataMap>& out) {
    bool present = false;
    if (!r.b(present)) return false;
    if (!present) {
        out.reset();
        return true;
    }
    auto map = std::make_shared<CodeDataMap>();
    uint32_t spanCount = 0, seedCount = 0;
    if (!r.u64(map->imageRevision) || !r.u64(map->scopeDigest) || !r.u32(spanCount)) return false;
    if (spanCount > kMaxVectorItems) return false;
    map->spans.resize(spanCount);
    for (uint32_t i = 0; i < spanCount; ++i) {
        auto& sp = map->spans[i];
        uint8_t kind = 0, conf = 0;
        if (!r.u64(sp.address) || !r.u64(sp.size) || !r.u8(kind) || !r.u8(sp.elementWidth) ||
            !r.u8(conf) || !r.str(sp.evidence)) return false;
        sp.kind = static_cast<CodeDataKind>(kind);
        sp.confidence = static_cast<CodeDataConfidence>(conf);
    }
    if (!r.u32(seedCount) || seedCount > kMaxVectorItems) return false;
    map->functionSeeds.resize(seedCount);
    for (uint32_t i = 0; i < seedCount; ++i) {
        if (!r.u64(map->functionSeeds[i].address) || !r.str(map->functionSeeds[i].evidence))
            return false;
    }
    if (!r.u64(map->stats.executableBytes) || !r.u64(map->stats.codeBytes) ||
        !r.u64(map->stats.dataBytes) || !r.u64(map->stats.unknownBytes) ||
        !r.u64(map->stats.stringBytes) || !r.u64(map->stats.literalBytes) ||
        !r.u64(map->stats.jumpTableBytes) || !r.u64(map->stats.pointerTableBytes) ||
        !r.u64(map->stats.paddingBytes) || !r.u64(map->stats.decodedInstructions) ||
        !r.u64(map->stats.visitedBlocks) || !r.b(map->truncated) ||
        !r.str(map->truncationReason)) {
        return false;
    }
    out = std::move(map);
    return true;
}

void writePackerEvidence(Writer& w, const PackerEvidence& ev) {
    w.str(ev.code);
    w.str(ev.detail);
    w.f32(ev.weight);
    w.u64(ev.va);
    w.b(ev.vaValid);
    w.u64(ev.fileOffset);
    w.b(ev.fileOffsetValid);
}

bool readPackerEvidence(Reader& r, PackerEvidence& ev) {
    return r.str(ev.code) && r.str(ev.detail) && r.f32(ev.weight) &&
           r.u64(ev.va) && r.b(ev.vaValid) && r.u64(ev.fileOffset) && r.b(ev.fileOffsetValid);
}

void writeFirmwareAddress(Writer& w, const FirmwareAddress& addr) {
    w.b(addr.valid);
    w.u64(addr.fileOffset);
    w.b(addr.virtualAddressValid);
    w.u64(addr.virtualAddress);
}

bool readFirmwareAddress(Reader& r, FirmwareAddress& addr) {
    return r.b(addr.valid) && r.u64(addr.fileOffset) &&
           r.b(addr.virtualAddressValid) && r.u64(addr.virtualAddress);
}

void writeJavaScan(Writer& w, const JavaScanResult& j) {
    w.u32(static_cast<uint32_t>(j.kind));
    w.f32(j.confidence);
    w.str(j.detail);
    w.u64(j.jarOffset);
    w.u64(j.jarSize);
    w.b(j.isJar);
    w.str(j.mainClass);
    w.u32(static_cast<uint32_t>(j.entries.size()));
    for (const auto& e : j.entries) {
        w.str(e.name);
        w.u64(e.localHdrOff);
        w.u32(e.compSize);
        w.u32(e.uncompSize);
        w.u16(e.method);
    }
}

bool readJavaScan(Reader& r, JavaScanResult& j) {
    uint32_t kind = 0, entryCount = 0;
    if (!r.u32(kind) || !r.f32(j.confidence) || !r.str(j.detail) || !r.u64(j.jarOffset) ||
        !r.u64(j.jarSize) || !r.b(j.isJar) || !r.str(j.mainClass) || !r.u32(entryCount) ||
        entryCount > 65536u) {
        return false;
    }
    j.kind = static_cast<JavaWrapKind>(kind);
    j.entries.resize(entryCount);
    for (uint32_t i = 0; i < entryCount; ++i) {
        auto& e = j.entries[i];
        if (!r.str(e.name) || !r.u64(e.localHdrOff) || !r.u32(e.compSize) ||
            !r.u32(e.uncompSize) || !r.u16(e.method)) {
            return false;
        }
    }
    return true;
}

void writeRuntimeScan(Writer& w, const RuntimeScanResult& rt) {
    w.b(rt.wrapperLikely);
    w.str(rt.wrapperRuntime);
    w.f32(rt.wrapperConfidence);
    w.str(rt.wrapperDetail);
    w.b(rt.isStandaloneArchive);
    w.u32(static_cast<uint32_t>(rt.findings.size()));
    for (const auto& f : rt.findings) {
        w.str(f.analyzer);
        w.str(f.title);
        w.str(f.category);
        w.f32(f.confidence);
        w.str(f.detail);
        w.u64(f.address);
        w.b(f.addressValid);
        w.u32(static_cast<uint32_t>(f.evidence.size()));
        for (const auto& ev : f.evidence) {
            w.str(ev.what);
            w.u64(ev.va);
            w.u64(ev.fileOffset);
            w.b(ev.vaValid);
        }
    }
}

bool readRuntimeScan(Reader& r, RuntimeScanResult& rt) {
    uint32_t fCount = 0;
    if (!r.b(rt.wrapperLikely) || !r.str(rt.wrapperRuntime) || !r.f32(rt.wrapperConfidence) ||
        !r.str(rt.wrapperDetail) || !r.b(rt.isStandaloneArchive) || !r.u32(fCount) ||
        fCount > 65536u) {
        return false;
    }
    rt.findings.resize(fCount);
    for (uint32_t i = 0; i < fCount; ++i) {
        auto& f = rt.findings[i];
        uint32_t evCount = 0;
        if (!r.str(f.analyzer) || !r.str(f.title) || !r.str(f.category) || !r.f32(f.confidence) ||
            !r.str(f.detail) || !r.u64(f.address) || !r.b(f.addressValid) || !r.u32(evCount) ||
            evCount > 65536u) {
            return false;
        }
        f.evidence.resize(evCount);
        for (uint32_t j = 0; j < evCount; ++j) {
            auto& ev = f.evidence[j];
            if (!r.str(ev.what) || !r.u64(ev.va) || !r.u64(ev.fileOffset) || !r.b(ev.vaValid))
                return false;
        }
    }
    return true;
}

void writePackerReport(Writer& w, const PackerReport& p) {
    w.b(p.applicable);
    w.b(p.cancelled);
    w.b(p.partial);
    w.u8(static_cast<uint8_t>(p.verdict));
    w.f32(p.score);
    w.u8(static_cast<uint8_t>(p.route));
    w.u8(static_cast<uint8_t>(p.suggestedStrategy));
    w.str(p.routeAdvice);
    w.str(p.summary);
    w.u32(static_cast<uint32_t>(p.families.size()));
    for (const auto& fam : p.families) {
        w.str(fam.family);
        w.str(fam.version);
        w.u8(static_cast<uint8_t>(fam.cls));
        w.f32(fam.confidence);
        w.u32(static_cast<uint32_t>(fam.evidence.size()));
        for (const auto& ev : fam.evidence) writePackerEvidence(w, ev);
    }
    w.u32(static_cast<uint32_t>(p.evidence.size()));
    for (const auto& ev : p.evidence) writePackerEvidence(w, ev);
    w.u32(static_cast<uint32_t>(p.oepHints.size()));
    for (const auto& h : p.oepHints) {
        w.u64(h.targetVA);
        w.u64(h.sourceVA);
        w.str(h.targetSection);
        w.str(h.pattern);
        w.f32(h.confidence);
    }
    w.u32(static_cast<uint32_t>(p.sections.size()));
    for (const auto& s : p.sections) {
        w.str(s.name);
        w.u64(s.rva);
        w.u64(s.virtualSize);
        w.u64(s.rawSize);
        w.u32(s.characteristics);
        w.b(s.executable);
        w.b(s.writable);
        w.b(s.containsEntry);
        w.b(s.entropyKnown);
        w.f64(s.entropy);
    }
}

bool readPackerReport(Reader& r, PackerReport& p) {
    uint8_t verdict = 0, route = 0, strat = 0;
    uint32_t famCount = 0, evCount = 0, oepCount = 0, secCount = 0;
    if (!r.b(p.applicable) || !r.b(p.cancelled) || !r.b(p.partial) || !r.u8(verdict) ||
        !r.f32(p.score) || !r.u8(route) || !r.u8(strat) || !r.str(p.routeAdvice) ||
        !r.str(p.summary) || !r.u32(famCount) || famCount > 4096u) {
        return false;
    }
    p.verdict = static_cast<PackerVerdict>(verdict);
    p.route = static_cast<PackerRoute>(route);
    p.suggestedStrategy = static_cast<UnpackStrategy>(strat);
    p.families.resize(famCount);
    for (uint32_t i = 0; i < famCount; ++i) {
        auto& fam = p.families[i];
        uint8_t cls = 0;
        uint32_t fev = 0;
        if (!r.str(fam.family) || !r.str(fam.version) || !r.u8(cls) || !r.f32(fam.confidence) ||
            !r.u32(fev) || fev > 4096u) {
            return false;
        }
        fam.cls = static_cast<PackerClass>(cls);
        fam.evidence.resize(fev);
        for (uint32_t j = 0; j < fev; ++j) {
            if (!readPackerEvidence(r, fam.evidence[j])) return false;
        }
    }
    if (!r.u32(evCount) || evCount > 16384u) return false;
    p.evidence.resize(evCount);
    for (uint32_t i = 0; i < evCount; ++i) {
        if (!readPackerEvidence(r, p.evidence[i])) return false;
    }
    if (!r.u32(oepCount) || oepCount > 4096u) return false;
    p.oepHints.resize(oepCount);
    for (uint32_t i = 0; i < oepCount; ++i) {
        auto& h = p.oepHints[i];
        if (!r.u64(h.targetVA) || !r.u64(h.sourceVA) || !r.str(h.targetSection) ||
            !r.str(h.pattern) || !r.f32(h.confidence)) {
            return false;
        }
    }
    if (!r.u32(secCount) || secCount > 4096u) return false;
    p.sections.resize(secCount);
    for (uint32_t i = 0; i < secCount; ++i) {
        auto& s = p.sections[i];
        if (!r.str(s.name) || !r.u64(s.rva) || !r.u64(s.virtualSize) || !r.u64(s.rawSize) ||
            !r.u32(s.characteristics) || !r.b(s.executable) || !r.b(s.writable) ||
            !r.b(s.containsEntry) || !r.b(s.entropyKnown) || !r.f64(s.entropy)) {
            return false;
        }
    }
    return true;
}

void writeFirmwareDetection(Writer& w, const FirmwareDetection& fw) {
    w.u32(static_cast<uint32_t>(fw.kinds));
    w.u32(static_cast<uint32_t>(fw.primaryKind));
    w.u8(static_cast<uint8_t>(fw.confidence));
    w.b(fw.scanTruncated);
    w.b(fw.recommendedImageBaseValid);
    w.u64(fw.recommendedImageBase);
    w.str(fw.mappingEvidence);
    w.u8(static_cast<uint8_t>(fw.architecture.mode));
    w.u8(static_cast<uint8_t>(fw.architecture.confidence));
    w.str(fw.architecture.evidence);
    w.b(fw.entry.detected);
    writeFirmwareAddress(w, fw.entry.location);
    w.u8(static_cast<uint8_t>(fw.entry.mode));
    w.u8(static_cast<uint8_t>(fw.entry.confidence));
    w.str(fw.entry.evidence);
    w.u32(static_cast<uint32_t>(fw.entry.jumpChain.size()));
    for (const auto& j : fw.entry.jumpChain) {
        w.b(j.recognized);
        w.b(j.targetResolved);
        writeFirmwareAddress(w, j.source);
        writeFirmwareAddress(w, j.target);
        w.u8(j.instructionLength);
        w.str(j.form);
        w.str(j.evidence);
    }
    w.u32(static_cast<uint32_t>(fw.firmwareVolumes.size()));
    for (const auto& v : fw.firmwareVolumes) {
        w.u64(v.fileOffset); w.u64(v.length); w.u16(v.headerLength); w.u8(v.revision);
        w.b(v.complete); w.b(v.checksumValid); w.b(v.blockMapTerminated); w.b(v.knownFileSystemGuid);
        w.u8(static_cast<uint8_t>(v.confidence));
    }
    w.u32(static_cast<uint32_t>(fw.optionRoms.size()));
    for (const auto& rom : fw.optionRoms) {
        w.u64(rom.fileOffset); w.u64(rom.declaredSize); w.u64(rom.pcirOffset);
        w.u16(rom.vendorId); w.u16(rom.deviceId); w.u16(rom.pcirLength); w.u8(rom.codeType);
        w.b(rom.lastImage); w.b(rom.efiImage); w.u16(rom.efiMachine); w.u16(rom.efiImageOffset);
        w.u16(rom.efiCompressionType); w.b(rom.complete); w.b(rom.checksumValid);
        w.u8(static_cast<uint8_t>(rom.confidence));
    }
    w.u32(static_cast<uint32_t>(fw.flashDescriptors.size()));
    for (const auto& d : fw.flashDescriptors) {
        w.u64(d.fileOffset); w.u64(d.regionTableOffset); w.b(d.mapValid);
        w.b(d.biosRegionValid); w.u64(d.biosRegionOffset); w.u64(d.biosRegionSize);
        w.u8(static_cast<uint8_t>(d.confidence));
    }
    w.u32(static_cast<uint32_t>(fw.landmarks.size()));
    for (const auto& lm : fw.landmarks) {
        w.u8(static_cast<uint8_t>(lm.kind));
        writeFirmwareAddress(w, lm.location);
        w.str(lm.name);
        w.b(lm.code);
        w.u8(static_cast<uint8_t>(lm.confidence));
        w.str(lm.evidence);
    }
    w.u32(static_cast<uint32_t>(fw.evidence.size()));
    for (const auto& ev : fw.evidence) {
        w.u8(static_cast<uint8_t>(ev.confidence));
        w.u64(ev.fileOffset);
        w.str(ev.summary);
    }
}

bool readFirmwareDetection(Reader& r, FirmwareDetection& fw) {
    uint32_t kinds = 0, primary = 0, jCount = 0, vCount = 0, romCount = 0, dCount = 0, lmCount = 0, evCount = 0;
    uint8_t conf = 0, archMode = 0, archConf = 0, entMode = 0, entConf = 0;
    if (!r.u32(kinds) || !r.u32(primary) || !r.u8(conf) || !r.b(fw.scanTruncated) ||
        !r.b(fw.recommendedImageBaseValid) || !r.u64(fw.recommendedImageBase) ||
        !r.str(fw.mappingEvidence) || !r.u8(archMode) || !r.u8(archConf) ||
        !r.str(fw.architecture.evidence) || !r.b(fw.entry.detected) ||
        !readFirmwareAddress(r, fw.entry.location) || !r.u8(entMode) || !r.u8(entConf) ||
        !r.str(fw.entry.evidence) || !r.u32(jCount) || jCount > 256u) {
        return false;
    }
    fw.kinds = static_cast<FirmwareKind>(kinds);
    fw.primaryKind = static_cast<FirmwareKind>(primary);
    fw.confidence = static_cast<FirmwareConfidence>(conf);
    fw.architecture.mode = static_cast<FirmwareCpuMode>(archMode);
    fw.architecture.confidence = static_cast<FirmwareConfidence>(archConf);
    fw.entry.mode = static_cast<FirmwareCpuMode>(entMode);
    fw.entry.confidence = static_cast<FirmwareConfidence>(entConf);
    fw.entry.jumpChain.resize(jCount);
    for (uint32_t i = 0; i < jCount; ++i) {
        auto& j = fw.entry.jumpChain[i];
        if (!r.b(j.recognized) || !r.b(j.targetResolved) || !readFirmwareAddress(r, j.source) ||
            !readFirmwareAddress(r, j.target) || !r.u8(j.instructionLength) || !r.str(j.form) ||
            !r.str(j.evidence)) {
            return false;
        }
    }
    if (!r.u32(vCount) || vCount > 4096u) return false;
    fw.firmwareVolumes.resize(vCount);
    for (uint32_t i = 0; i < vCount; ++i) {
        auto& v = fw.firmwareVolumes[i];
        uint8_t vc = 0;
        if (!r.u64(v.fileOffset) || !r.u64(v.length) || !r.u16(v.headerLength) || !r.u8(v.revision) ||
            !r.b(v.complete) || !r.b(v.checksumValid) || !r.b(v.blockMapTerminated) ||
            !r.b(v.knownFileSystemGuid) || !r.u8(vc)) return false;
        v.confidence = static_cast<FirmwareConfidence>(vc);
    }
    if (!r.u32(romCount) || romCount > 4096u) return false;
    fw.optionRoms.resize(romCount);
    for (uint32_t i = 0; i < romCount; ++i) {
        auto& rom = fw.optionRoms[i];
        uint8_t rc = 0;
        if (!r.u64(rom.fileOffset) || !r.u64(rom.declaredSize) || !r.u64(rom.pcirOffset) ||
            !r.u16(rom.vendorId) || !r.u16(rom.deviceId) || !r.u16(rom.pcirLength) ||
            !r.u8(rom.codeType) || !r.b(rom.lastImage) || !r.b(rom.efiImage) ||
            !r.u16(rom.efiMachine) || !r.u16(rom.efiImageOffset) || !r.u16(rom.efiCompressionType) ||
            !r.b(rom.complete) || !r.b(rom.checksumValid) || !r.u8(rc)) return false;
        rom.confidence = static_cast<FirmwareConfidence>(rc);
    }
    if (!r.u32(dCount) || dCount > 1024u) return false;
    fw.flashDescriptors.resize(dCount);
    for (uint32_t i = 0; i < dCount; ++i) {
        auto& d = fw.flashDescriptors[i];
        uint8_t dc = 0;
        if (!r.u64(d.fileOffset) || !r.u64(d.regionTableOffset) || !r.b(d.mapValid) ||
            !r.b(d.biosRegionValid) || !r.u64(d.biosRegionOffset) || !r.u64(d.biosRegionSize) ||
            !r.u8(dc)) return false;
        d.confidence = static_cast<FirmwareConfidence>(dc);
    }
    if (!r.u32(lmCount) || lmCount > 4096u) return false;
    fw.landmarks.resize(lmCount);
    for (uint32_t i = 0; i < lmCount; ++i) {
        auto& lm = fw.landmarks[i];
        uint8_t lk = 0, lc = 0;
        if (!r.u8(lk) || !readFirmwareAddress(r, lm.location) || !r.str(lm.name) ||
            !r.b(lm.code) || !r.u8(lc) || !r.str(lm.evidence)) return false;
        lm.kind = static_cast<FirmwareLandmarkKind>(lk);
        lm.confidence = static_cast<FirmwareConfidence>(lc);
    }
    if (!r.u32(evCount) || evCount > 4096u) return false;
    fw.evidence.resize(evCount);
    for (uint32_t i = 0; i < evCount; ++i) {
        auto& ev = fw.evidence[i];
        uint8_t ec = 0;
        if (!r.u8(ec) || !r.u64(ev.fileOffset) || !r.str(ev.summary)) return false;
        ev.confidence = static_cast<FirmwareConfidence>(ec);
    }
    return true;
}

} // namespace

std::filesystem::path PersistentAnalysisCacheDir() {
    const std::string base = ProjectsDir();
    if (base.empty()) return {};
    return std::filesystem::path(base) / "cache";
}

std::filesystem::path PersistentAnalysisCachePath(const AnalysisCacheKey& key) {
    if (key.pristineHash == 0) return {};
    const char* slug = passFileSlug(key.pass);
    if (!slug) return {};
    const std::filesystem::path dir = PersistentAnalysisCacheDir();
    if (dir.empty()) return {};
    const size_t keyHash = AnalysisCacheKeyHash{}(key);
    char leaf[128];
    std::snprintf(leaf, sizeof(leaf), "%016llx_v%u_%s_%016llx.dscache",
                  static_cast<unsigned long long>(key.pristineHash),
                  static_cast<unsigned>(key.schemaVersion),
                  slug,
                  static_cast<unsigned long long>(keyHash));
    return dir / leaf;
}

std::filesystem::path PersistentStaticDiscoveryPath(const PersistentStaticDiscoveryKey& key,
                                                    const char* slug) {
    if (key.pristineHash == 0 || !slug || !*slug) return {};
    const std::filesystem::path dir = PersistentAnalysisCacheDir();
    if (dir.empty()) return {};
    const uint64_t kh = discoveryKeyHash(key, slug);
    char leaf[128];
    std::snprintf(leaf, sizeof(leaf), "%016llx_v%u_%s_%016llx.dscache",
                  static_cast<unsigned long long>(key.pristineHash),
                  static_cast<unsigned>(key.schemaVersion),
                  slug,
                  static_cast<unsigned long long>(kh));
    return dir / leaf;
}

bool SavePersistentAnalysisCache(const AnalysisCacheKey& key,
                                 const StringsAnalysisOutput& out) {
    if (key.pass != AnalysisCachePass::Strings || key.pristineHash == 0) return false;
    Writer w;
    w.buf.reserve(std::min<size_t>(kPersistentAnalysisCacheMaxBytes, 1024u + out.strings.size() * 40u));
    writeHeaderKey(w, key);
    w.b(out.stringsTruncated);
    w.u32(static_cast<uint32_t>(out.strings.size()));
    for (const auto& s : out.strings) {
        w.u64(s.address);
        w.str(s.text);
        w.b(s.wide);
        w.b(s.textTruncated);
    }
    return finalizeAndWrite(key, w);
}

bool LoadPersistentAnalysisCache(const AnalysisCacheKey& key,
                                 StringsAnalysisOutput& out) {
    if (key.pass != AnalysisCachePass::Strings || key.pristineHash == 0) return false;
    std::string raw;
    Reader r;
    if (!readAndVerifyFile(key, raw, r)) return false;
    StringsAnalysisOutput parsed;
    uint32_t count = 0;
    if (!r.b(parsed.stringsTruncated) || !r.u32(count) || count > kMaxVectorItems) return false;
    parsed.strings.resize(count);
    for (uint32_t i = 0; i < count; ++i) {
        auto& s = parsed.strings[i];
        if (!r.u64(s.address) || !r.str(s.text) || !r.b(s.wide) || !r.b(s.textTruncated))
            return false;
    }
    if (r.pos != r.size) return false;
    out = std::move(parsed);
    return true;
}

bool SavePersistentAnalysisCache(const AnalysisCacheKey& key,
                                 const FunctionsAnalysisOutput& out) {
    if (key.pass != AnalysisCachePass::Functions || key.pristineHash == 0) return false;
    Writer w;
    w.buf.reserve(std::min<size_t>(kPersistentAnalysisCacheMaxBytes, 4096u + out.functions.size() * 96u));
    writeHeaderKey(w, key);
    w.str(out.summary);
    w.u32(static_cast<uint32_t>(out.functions.size()));
    for (const auto& f : out.functions) {
        w.u64(f.address);
        w.u32(f.size);
        w.str(f.name);
        w.b(f.guessed);
        w.str(f.reason);
        w.b(f.isExport);
        w.b(f.analystDefined);
        w.b(f.noreturnValid);
        w.b(f.noreturn);
        w.u8(f.analystMode);
        w.str(f.callingConvention);
        w.str(f.prototype);
        w.u32(static_cast<uint32_t>(f.chunks.size()));
        for (const auto& ch : f.chunks) {
            w.u64(ch.address);
            w.u32(ch.size);
        }
        w.b(f.ownershipTruncated);
        w.u8(static_cast<uint8_t>(f.seedKind));
        w.u8(static_cast<uint8_t>(f.boundaryConfidence));
        w.b(f.libraryMatched);
        w.u8(static_cast<uint8_t>(f.nameEvidence.confidence));
        w.b(f.nameEvidence.bodySampled);
        w.b(f.nameEvidence.evidenceTruncated);
        w.u32(f.nameEvidence.sampledInstructionCount);
        w.u32(static_cast<uint32_t>(f.nameEvidence.observations.size()));
        for (const auto& obs : f.nameEvidence.observations) {
            w.u8(static_cast<uint8_t>(obs.kind));
            w.u8(static_cast<uint8_t>(obs.confidence));
            w.u64(obs.instructionVA);
            w.b(obs.instructionVAValid);
            w.u64(obs.relatedVA);
            w.b(obs.relatedVAValid);
            w.str(obs.text);
        }
    }
    writeCodeDataMap(w, out.codeData);
    return finalizeAndWrite(key, w);
}

bool LoadPersistentAnalysisCache(const AnalysisCacheKey& key,
                                 FunctionsAnalysisOutput& out) {
    if (key.pass != AnalysisCachePass::Functions || key.pristineHash == 0) return false;
    std::string raw;
    Reader r;
    if (!readAndVerifyFile(key, raw, r)) return false;
    FunctionsAnalysisOutput parsed;
    uint32_t fnCount = 0;
    if (!r.str(parsed.summary) || !r.u32(fnCount) || fnCount > kMaxVectorItems) return false;
    parsed.functions.resize(fnCount);
    for (uint32_t i = 0; i < fnCount; ++i) {
        auto& f = parsed.functions[i];
        uint32_t chunkCount = 0;
        uint8_t seedKind = 0, bConf = 0, evConf = 0;
        uint32_t obsCount = 0;
        if (!r.u64(f.address) || !r.u32(f.size) || !r.str(f.name) ||
            !r.b(f.guessed) || !r.str(f.reason) || !r.b(f.isExport) ||
            !r.b(f.analystDefined) || !r.b(f.noreturnValid) || !r.b(f.noreturn) ||
            !r.u8(f.analystMode) || !r.str(f.callingConvention) || !r.str(f.prototype) ||
            !r.u32(chunkCount) || chunkCount > 65536u) {
            return false;
        }
        f.chunks.resize(chunkCount);
        for (uint32_t c = 0; c < chunkCount; ++c) {
            if (!r.u64(f.chunks[c].address) || !r.u32(f.chunks[c].size)) return false;
        }
        if (!r.b(f.ownershipTruncated) || !r.u8(seedKind) || !r.u8(bConf) ||
            !r.b(f.libraryMatched) || !r.u8(evConf) ||
            !r.b(f.nameEvidence.bodySampled) || !r.b(f.nameEvidence.evidenceTruncated) ||
            !r.u32(f.nameEvidence.sampledInstructionCount) || !r.u32(obsCount) || obsCount > 128u) {
            return false;
        }
        f.seedKind = static_cast<FunctionSeedKind>(seedKind);
        f.boundaryConfidence = static_cast<FunctionBoundaryConfidence>(bConf);
        f.nameEvidence.confidence = static_cast<NameConfidence>(evConf);
        f.nameEvidence.observations.resize(obsCount);
        for (uint32_t o = 0; o < obsCount; ++o) {
            auto& obs = f.nameEvidence.observations[o];
            uint8_t ok = 0, oc = 0;
            if (!r.u8(ok) || !r.u8(oc) || !r.u64(obs.instructionVA) || !r.b(obs.instructionVAValid) ||
                !r.u64(obs.relatedVA) || !r.b(obs.relatedVAValid) || !r.str(obs.text)) {
                return false;
            }
            obs.kind = static_cast<NameEvidenceKind>(ok);
            obs.confidence = static_cast<NameConfidence>(oc);
        }
    }
    if (!readCodeDataMap(r, parsed.codeData)) return false;
    if (r.pos != r.size) return false;
    out = std::move(parsed);
    return true;
}

bool SavePersistentAnalysisCache(const AnalysisCacheKey& key,
                                 const XrefAnalysisOutput& out) {
    if (key.pass != AnalysisCachePass::Xref || key.pristineHash == 0 || !out.xref) return false;
    Writer w;
    writeHeaderKey(w, key);
    w.u64(out.xrefImageRevision);
    w.u64(out.xrefDecoderSignature);
    w.u64(out.xrefOverrideDigest);
    const auto& x = *out.xref;
    w.b(x.classificationApplied);
    w.b(x.classificationTruncated);
    w.u64(x.classificationScopeDigest);
    w.u64(x.classificationDataBytes);
    w.b(x.complete);
    w.u8(static_cast<uint8_t>(x.stopReason));
    w.u64(x.bytesSwept);
    w.u64(x.decodeAttempts);
    w.u64(x.acceptedEdges);
    w.u32(static_cast<uint32_t>(x.toTarget.size()));
    for (const auto& kv : x.toTarget) {
        w.u64(kv.first);
        w.u32(static_cast<uint32_t>(kv.second.size()));
        for (uint64_t src : kv.second) w.u64(src);
    }
    w.u32(static_cast<uint32_t>(x.accessOf.size()));
    for (const auto& kv : x.accessOf) {
        w.u64(kv.first);
        w.u8(kv.second);
    }
    writeCodeDataMap(w, out.codeData);
    return finalizeAndWrite(key, w);
}

bool LoadPersistentAnalysisCache(const AnalysisCacheKey& key,
                                 XrefAnalysisOutput& out) {
    if (key.pass != AnalysisCachePass::Xref || key.pristineHash == 0) return false;
    std::string raw;
    Reader r;
    if (!readAndVerifyFile(key, raw, r)) return false;
    XrefAnalysisOutput parsed;
    auto x = std::make_shared<XrefIndex>();
    uint8_t stopReason = 0;
    uint32_t targetCount = 0, accessCount = 0;
    if (!r.u64(parsed.xrefImageRevision) || !r.u64(parsed.xrefDecoderSignature) ||
        !r.u64(parsed.xrefOverrideDigest) || !r.b(x->classificationApplied) ||
        !r.b(x->classificationTruncated) || !r.u64(x->classificationScopeDigest) ||
        !r.u64(x->classificationDataBytes) || !r.b(x->complete) || !r.u8(stopReason) ||
        !r.u64(x->bytesSwept) || !r.u64(x->decodeAttempts) || !r.u64(x->acceptedEdges) ||
        !r.u32(targetCount) || targetCount > kMaxVectorItems) {
        return false;
    }
    x->stopReason = static_cast<XrefStopReason>(stopReason);
    x->toTarget.reserve(targetCount);
    for (uint32_t i = 0; i < targetCount; ++i) {
        uint64_t tgt = 0;
        uint32_t srcCount = 0;
        if (!r.u64(tgt) || !r.u32(srcCount) || srcCount > kMaxVectorItems) return false;
        std::vector<uint64_t> srcs(srcCount);
        for (uint32_t s = 0; s < srcCount; ++s) {
            if (!r.u64(srcs[s])) return false;
        }
        x->toTarget.emplace(tgt, std::move(srcs));
    }
    if (!r.u32(accessCount) || accessCount > kMaxVectorItems) return false;
    x->accessOf.reserve(accessCount);
    for (uint32_t i = 0; i < accessCount; ++i) {
        uint64_t src = 0;
        uint8_t acc = 0;
        if (!r.u64(src) || !r.u8(acc)) return false;
        x->accessOf.emplace(src, acc);
    }
    if (!readCodeDataMap(r, parsed.codeData)) return false;
    if (r.pos != r.size) return false;
    parsed.xref = std::move(x);
    out = std::move(parsed);
    return true;
}

bool SavePersistentAnalysisCache(const AnalysisCacheKey& key,
                                 const CallGraphAnalysisOutput& out) {
    if (key.pass != AnalysisCachePass::CallGraph || key.pristineHash == 0) return false;
    Writer w;
    w.buf.reserve(std::min<size_t>(kPersistentAnalysisCacheMaxBytes, 256u + out.callEdges.size() * 16u));
    writeHeaderKey(w, key);
    w.u32(static_cast<uint32_t>(out.callEdges.size()));
    for (const auto& edge : out.callEdges) {
        w.u64(edge.from);
        w.u64(edge.to);
    }
    return finalizeAndWrite(key, w);
}

bool LoadPersistentAnalysisCache(const AnalysisCacheKey& key,
                                 CallGraphAnalysisOutput& out) {
    if (key.pass != AnalysisCachePass::CallGraph || key.pristineHash == 0) return false;
    std::string raw;
    Reader r;
    if (!readAndVerifyFile(key, raw, r)) return false;
    CallGraphAnalysisOutput parsed;
    uint32_t count = 0;
    if (!r.u32(count) || count > kMaxVectorItems) return false;
    parsed.callEdges.resize(count);
    for (uint32_t i = 0; i < count; ++i) {
        if (!r.u64(parsed.callEdges[i].from) || !r.u64(parsed.callEdges[i].to)) return false;
    }
    if (r.pos != r.size) return false;
    out = std::move(parsed);
    return true;
}

bool SavePersistentAnalysisCache(const AnalysisCacheKey& key,
                                 const IntentAnalysisOutput& out) {
    if (key.pass != AnalysisCachePass::Intent || key.pristineHash == 0) return false;
    Writer w;
    w.buf.reserve(std::min<size_t>(kPersistentAnalysisCacheMaxBytes, 1024u + out.algos.size() * 160u));
    writeHeaderKey(w, key);
    w.u32(static_cast<uint32_t>(out.algos.size()));
    for (const auto& a : out.algos) {
        w.str(a.name);
        w.str(a.category);
        w.u8(static_cast<uint8_t>(a.kind));
        w.f32(a.confidence);
        w.u64(a.address);
        w.b(a.addressValid);
        w.u32(static_cast<uint32_t>(a.dataVAs.size()));
        for (uint64_t va : a.dataVAs) w.u64(va);
        w.str(a.section);
        w.str(a.detail);
        w.u32(static_cast<uint32_t>(a.referencedBy.size()));
        for (const auto& xr : a.referencedBy) {
            w.u64(xr.funcAddress);
            w.str(xr.funcName);
            w.u64(xr.refInsn);
            w.b(xr.funcAddressValid);
            w.b(xr.refInsnValid);
        }
        w.str(a.alphabet);
        w.str(a.substitutionNote);
    }
    return finalizeAndWrite(key, w);
}

bool LoadPersistentAnalysisCache(const AnalysisCacheKey& key,
                                 IntentAnalysisOutput& out) {
    if (key.pass != AnalysisCachePass::Intent || key.pristineHash == 0) return false;
    std::string raw;
    Reader r;
    if (!readAndVerifyFile(key, raw, r)) return false;
    IntentAnalysisOutput parsed;
    uint32_t count = 0;
    if (!r.u32(count) || count > 65536u) return false;
    parsed.algos.resize(count);
    for (uint32_t i = 0; i < count; ++i) {
        auto& a = parsed.algos[i];
        uint8_t kind = 0;
        uint32_t vaCount = 0, refCount = 0;
        if (!r.str(a.name) || !r.str(a.category) || !r.u8(kind) || !r.f32(a.confidence) ||
            !r.u64(a.address) || !r.b(a.addressValid) || !r.u32(vaCount) || vaCount > 65536u) {
            return false;
        }
        a.kind = static_cast<AlgoKind>(kind);
        a.dataVAs.resize(vaCount);
        for (uint32_t v = 0; v < vaCount; ++v) {
            if (!r.u64(a.dataVAs[v])) return false;
        }
        if (!r.str(a.section) || !r.str(a.detail) || !r.u32(refCount) || refCount > 65536u) {
            return false;
        }
        a.referencedBy.resize(refCount);
        for (uint32_t j = 0; j < refCount; ++j) {
            auto& xr = a.referencedBy[j];
            if (!r.u64(xr.funcAddress) || !r.str(xr.funcName) || !r.u64(xr.refInsn) ||
                !r.b(xr.funcAddressValid) || !r.b(xr.refInsnValid)) {
                return false;
            }
        }
        if (!r.str(a.alphabet) || !r.str(a.substitutionNote)) return false;
    }
    if (r.pos != r.size) return false;
    out = std::move(parsed);
    return true;
}

bool SavePersistentStaticDiscovery(const PersistentStaticDiscoveryKey& key,
                                   const PersistentStaticDiscoverySnapshot& out) {
    if (key.pristineHash == 0) return false;
    Writer w;
    w.buf.reserve(4096u);
    writeDiscoveryHeaderKey(w, key, "appdiscovery");
    writeJavaScan(w, out.java);
    writeRuntimeScan(w, out.runtime);
    writePackerReport(w, out.packer);
    writeFirmwareDetection(w, out.firmware);
    return finalizeAndWritePath(PersistentStaticDiscoveryPath(key, "appdiscovery"), w);
}

bool LoadPersistentStaticDiscovery(const PersistentStaticDiscoveryKey& key,
                                   PersistentStaticDiscoverySnapshot& out) {
    if (key.pristineHash == 0) return false;
    std::string raw;
    Reader r;
    if (!readAndVerifyDiscoveryFile(key, "appdiscovery", raw, r)) return false;
    PersistentStaticDiscoverySnapshot parsed;
    if (!readJavaScan(r, parsed.java) || !readRuntimeScan(r, parsed.runtime) ||
        !readPackerReport(r, parsed.packer) || !readFirmwareDetection(r, parsed.firmware)) {
        return false;
    }
    if (r.pos != r.size) return false;
    out = std::move(parsed);
    return true;
}

bool SavePersistentCapabilities(const PersistentStaticDiscoveryKey& key,
                                const std::vector<Capability>& caps) {
    if (key.pristineHash == 0) return false;
    Writer w;
    w.buf.reserve(std::min<size_t>(kPersistentAnalysisCacheMaxBytes, 1024u + caps.size() * 160u));
    writeDiscoveryHeaderKey(w, key, "techcaps");
    w.u32(static_cast<uint32_t>(caps.size()));
    for (const auto& c : caps) {
        w.str(c.name);
        w.str(c.category);
        w.f32(c.confidence);
        w.u64(c.address);
        w.str(c.detail);
        w.str(c.analyzer);
        w.u32(static_cast<uint32_t>(c.addresses.size()));
        for (uint64_t va : c.addresses) w.u64(va);
        w.u64(static_cast<uint64_t>(c.hitCount));
        w.b(c.addressValid);
        w.b(c.payload != nullptr);
        if (c.payload) {
            const auto& p = *c.payload;
            w.u8(static_cast<uint8_t>(p.encoding));
            w.u64(p.offset);
            w.u64(p.encodedSize);
            w.u64(p.imageSize);
            w.u64(p.decodedSize);
            w.b(p.complete);
            w.bytes(p.xorKey);
            w.u16(p.machine);
            w.u16(p.sections);
            w.b(p.is64);
            w.b(p.isDll);
            w.f32(p.confidence);
            w.str(p.detail);
        }
    }
    return finalizeAndWritePath(PersistentStaticDiscoveryPath(key, "techcaps"), w);
}

bool LoadPersistentCapabilities(const PersistentStaticDiscoveryKey& key,
                                std::vector<Capability>& capsOut) {
    if (key.pristineHash == 0) return false;
    std::string raw;
    Reader r;
    if (!readAndVerifyDiscoveryFile(key, "techcaps", raw, r)) return false;
    uint32_t count = 0;
    if (!r.u32(count) || count > 65536u) return false;
    std::vector<Capability> parsed(count);
    for (uint32_t i = 0; i < count; ++i) {
        auto& c = parsed[i];
        uint32_t addrCount = 0;
        uint64_t hits = 0;
        bool hasPayload = false;
        if (!r.str(c.name) || !r.str(c.category) || !r.f32(c.confidence) || !r.u64(c.address) ||
            !r.str(c.detail) || !r.str(c.analyzer) || !r.u32(addrCount) || addrCount > 65536u) {
            return false;
        }
        c.addresses.resize(addrCount);
        for (uint32_t a = 0; a < addrCount; ++a) {
            if (!r.u64(c.addresses[a])) return false;
        }
        if (!r.u64(hits) || !r.b(c.addressValid) || !r.b(hasPayload)) return false;
        c.hitCount = static_cast<size_t>(hits);
        if (hasPayload) {
            auto p = std::make_shared<EmbeddedPayload>();
            uint8_t enc = 0;
            if (!r.u8(enc) || !r.u64(p->offset) || !r.u64(p->encodedSize) || !r.u64(p->imageSize) ||
                !r.u64(p->decodedSize) || !r.b(p->complete) || !r.bytes(p->xorKey) ||
                !r.u16(p->machine) || !r.u16(p->sections) || !r.b(p->is64) || !r.b(p->isDll) ||
                !r.f32(p->confidence) || !r.str(p->detail)) {
                return false;
            }
            p->encoding = static_cast<PayloadEncoding>(enc);
            c.payload = std::move(p);
        }
    }
    if (r.pos != r.size) return false;
    capsOut = std::move(parsed);
    return true;
}

PersistentCacheSummary InspectPersistentAnalysisCache() {
    PersistentCacheSummary summary;
    const std::filesystem::path dir = PersistentAnalysisCacheDir();
    if (dir.empty()) return summary;
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec) || ec) return summary;
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (ec) break;
        if (!entry.is_regular_file(ec) || ec) continue;
        if (entry.path().extension() != ".dscache") continue;
        ++summary.fileCount;
        const auto sz = entry.file_size(ec);
        if (!ec) summary.totalBytes += static_cast<uint64_t>(sz);
    }
    return summary;
}

size_t PurgePersistentAnalysisCacheForBinary(uint64_t pristineHash) {
    if (pristineHash == 0) return 0;
    const std::filesystem::path dir = PersistentAnalysisCacheDir();
    if (dir.empty()) return 0;
    char prefix[32];
    std::snprintf(prefix, sizeof(prefix), "%016llx_", static_cast<unsigned long long>(pristineHash));
    const std::string prefixStr(prefix);
    size_t removed = 0;
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec) || ec) return 0;
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (ec) break;
        const std::string name = entry.path().filename().string();
        if (name.rfind(prefixStr, 0) == 0 && entry.path().extension() == ".dscache") {
            std::error_code rmEc;
            if (std::filesystem::remove(entry.path(), rmEc) && !rmEc) ++removed;
        }
    }
    return removed;
}

} // namespace ds
