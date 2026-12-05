//
// payload_carve_test.cpp
// Core/PayloadCarve: a minimal valid PE hidden in a noise buffer as plain,
// 1-byte and 4-byte XOR, base64 (ASCII and UTF-16LE), hex text, zlib, gzip and
// aPLib (headerless and AP32) must each be found once at its exact offset,
// measured complete, and extracted byte-identically. Truncation, the result
// cap, cancellation and the TechScan overlay projection are also covered.
// The aPLib streams come from a small test encoder that exercises all four
// aPLib codes (literal, 4-bit short, 7-bit offset, gamma long/repeat match).
//
#include "Core/PayloadCarve.h"
#include "Core/TechScan.h"
#include "Core/BinaryFile.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

namespace {

template <class T> void put(std::vector<uint8_t>& b, size_t off, T v) { std::memcpy(b.data() + off, &v, sizeof(T)); }

std::vector<uint8_t> minimalPe(uint8_t fill) {
    std::vector<uint8_t> pe(0x400, 0);
    pe[0] = 'M'; pe[1] = 'Z'; pe[2] = 0x90; put<uint32_t>(pe, 0x3C, 0x80);
    const char stub[] = "This program cannot be run in DOS mode.\r\r\n$";
    std::memcpy(pe.data() + 0x4E, stub, sizeof(stub) - 1);
    put<uint32_t>(pe, 0x80, 0x00004550);
    put<uint16_t>(pe, 0x84, 0x014C); put<uint16_t>(pe, 0x86, 1);
    put<uint16_t>(pe, 0x94, 0xE0); put<uint16_t>(pe, 0x96, 0x0102);
    const size_t opt = 0x98;
    put<uint16_t>(pe, opt, 0x10B); put<uint32_t>(pe, opt + 16, 0x1000); put<uint32_t>(pe, opt + 28, 0x400000);
    put<uint32_t>(pe, opt + 32, 0x1000); put<uint32_t>(pe, opt + 36, 0x200);
    put<uint32_t>(pe, opt + 56, 0x2000); put<uint32_t>(pe, opt + 60, 0x200); put<uint32_t>(pe, opt + 92, 16);
    const size_t sec = opt + 0xE0;
    std::memcpy(pe.data() + sec, ".text\0\0\0", 8);
    put<uint32_t>(pe, sec + 8, 0x200); put<uint32_t>(pe, sec + 12, 0x1000);
    put<uint32_t>(pe, sec + 16, 0x200); put<uint32_t>(pe, sec + 20, 0x200); put<uint32_t>(pe, sec + 36, 0x60000020u);
    for (size_t i = 0; i < 0x200; ++i) pe[0x200 + i] = static_cast<uint8_t>((i % 7 == 0) ? fill : (i & 0x3F));
    return pe;
}

std::vector<uint8_t> noise(size_t n, uint32_t seed) {
    std::vector<uint8_t> out(n);
    uint32_t x = seed;
    for (auto& b : out) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; b = static_cast<uint8_t>(x >> 9); }
    return out;
}

std::string base64(const std::vector<uint8_t>& in) {
    static const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    size_t i = 0;
    for (; i + 3 <= in.size(); i += 3) {
        const uint32_t v = (in[i] << 16) | (in[i + 1] << 8) | in[i + 2];
        out += t[(v >> 18) & 63]; out += t[(v >> 12) & 63]; out += t[(v >> 6) & 63]; out += t[v & 63];
    }
    if (i + 1 == in.size()) { const uint32_t v = in[i] << 16; out += t[(v >> 18) & 63]; out += t[(v >> 12) & 63]; out += "=="; }
    else if (i + 2 == in.size()) { const uint32_t v = (in[i] << 16) | (in[i + 1] << 8); out += t[(v >> 18) & 63]; out += t[(v >> 12) & 63]; out += t[(v >> 6) & 63]; out += '='; }
    return out;
}

// One final fixed-Huffman block of literals (RFC 1951 3.2.6), so the raw PE
// bytes do not appear verbatim inside the compressed stream.
std::vector<uint8_t> deflateFixed(const std::vector<uint8_t>& in) {
    std::vector<uint8_t> out;
    uint32_t acc = 0; int count = 0;
    auto bits = [&](uint32_t value, int n) { // LSB-first header fields
        for (int i = 0; i < n; ++i) { acc |= ((value >> i) & 1u) << count; if (++count == 8) { out.push_back(static_cast<uint8_t>(acc)); acc = 0; count = 0; } }
    };
    auto code = [&](uint32_t value, int n) { // Huffman codes, MSB first
        for (int i = n - 1; i >= 0; --i) bits((value >> i) & 1u, 1);
    };
    bits(1, 1); bits(1, 2);
    for (uint8_t b : in) {
        if (b < 144) code(0x30u + b, 8);
        else code(0x190u + (b - 144u), 9);
    }
    code(0, 7); // end of block (256)
    if (count) out.push_back(static_cast<uint8_t>(acc));
    return out;
}

// Greedy aPLib encoder mirroring aP_depack's four codes and LWM/R0 state.
struct ApEncoder {
    std::vector<uint8_t> out;
    size_t tag = 0; int left = 0;
    void bit(int b) {
        if (!left) { tag = out.size(); out.push_back(0); left = 8; }
        --left;
        if (b) out[tag] |= static_cast<uint8_t>(1u << left);
    }
    void gamma(uint32_t v) {
        int top = 31; while (!(v >> top)) --top;
        for (int i = top - 1; i >= 0; --i) { bit((v >> i) & 1); bit(i > 0); }
    }
};
std::vector<uint8_t> aplibCompress(const std::vector<uint8_t>& data, size_t& matches) {
    ApEncoder e; matches = 0;
    e.out.push_back(data[0]);
    bool lwm = false; uint32_t r0 = 0; bool haveR0 = false;
    size_t i = 1;
    while (i < data.size()) {
        uint32_t bestLen = 0, bestOff = 0;
        const size_t window = std::min<size_t>(i, 4000);
        for (size_t off = 1; off <= window; ++off) {
            uint32_t len = 0;
            while (i + len < data.size() && len < 200 && data[i + len] == data[i + len - off]) ++len;
            if (len > bestLen) { bestLen = len; bestOff = static_cast<uint32_t>(off); }
        }
        if (bestLen >= 2 && !lwm && haveR0 && bestOff == r0) {
            e.bit(1); e.bit(0); e.gamma(2); e.gamma(bestLen); lwm = true; i += bestLen; ++matches; continue;
        }
        if (bestLen >= 2 && bestLen <= 3 && bestOff <= 127) {
            e.bit(1); e.bit(1); e.bit(0); e.out.push_back(static_cast<uint8_t>((bestOff << 1) | (bestLen - 2)));
            r0 = bestOff; haveR0 = true; lwm = true; i += bestLen; ++matches; continue;
        }
        const uint32_t adj = (bestOff >= 32000) + (bestOff >= 1280) + (bestOff < 128 ? 2 : 0);
        if (bestLen >= 2 && bestLen >= adj + 2) {
            e.bit(1); e.bit(0);
            e.gamma((bestOff >> 8) + (lwm ? 2 : 3));
            e.out.push_back(static_cast<uint8_t>(bestOff & 0xFF));
            e.gamma(bestLen - adj);
            r0 = bestOff; haveR0 = true; lwm = true; i += bestLen; ++matches; continue;
        }
        int nibble = -1;
        if (data[i] == 0) nibble = 0;
        else for (int off = 1; off <= 15 && static_cast<size_t>(off) <= i; ++off) if (data[i - off] == data[i]) { nibble = off; break; }
        if (nibble >= 0) {
            e.bit(1); e.bit(1); e.bit(1);
            for (int b = 3; b >= 0; --b) e.bit((nibble >> b) & 1);
            lwm = false; ++i; continue;
        }
        e.bit(0); e.out.push_back(data[i]); lwm = false; ++i;
    }
    e.bit(1); e.bit(1); e.bit(0); e.out.push_back(0);
    return e.out;
}

void place(std::vector<uint8_t>& buffer, size_t offset, const std::vector<uint8_t>& bytes) {
    std::memcpy(buffer.data() + offset, bytes.data(), bytes.size());
}
const EmbeddedPayload* findPayload(const PayloadScanResult& r, PayloadEncoding encoding, uint64_t offset) {
    for (const auto& p : r.payloads) if (p.encoding == encoding && p.offset == offset) return &p;
    return nullptr;
}
size_t countEncoding(const PayloadScanResult& r, PayloadEncoding encoding) {
    size_t n = 0;
    for (const auto& p : r.payloads) n += p.encoding == encoding;
    return n;
}

void testAplibRoundTrip() {
    std::vector<uint8_t> data = minimalPe(0x41);
    for (int i = 0; i < 6; ++i) data.insert(data.end(), data.begin() + 0x200, data.begin() + 0x280);
    size_t matches = 0;
    const auto packed = aplibCompress(data, matches);
    CHECK(matches > 10 && packed.size() < data.size());
    std::vector<uint8_t> out;
    size_t used = 0;
    CHECK(AplibDecompress(packed, out, 1 << 20, false, &used));
    CHECK(out == data && used == packed.size());
    CHECK(!AplibDecompress(packed, out, 100, false));          // cap without truncation permission
    CHECK(AplibDecompress(packed, out, 100, true) && out.size() == 100 &&
          std::equal(out.begin(), out.end(), data.begin()));
    std::vector<uint8_t> broken(packed.begin(), packed.begin() + packed.size() / 2);
    CHECK(!AplibDecompress(broken, out, 1 << 20, false));
    std::vector<uint8_t> scratch;
    CHECK(!AplibDecompress(std::vector<uint8_t>{ 'M', 0xFF }, scratch, 64, false)); // 111 1111: offset 15 > history
}

void testScan() {
    const auto pe = minimalPe(0x99);
    std::vector<uint8_t> buffer = noise(0x20000, 0x1234567u);
    const size_t plainAt = 0x1000, xor1At = 0x2000, xor4At = 0x3000, b64At = 0x4000, b64wAt = 0x5000,
                 hexAt = 0x7000, zlibAt = 0x8000, gzipAt = 0x9000, apAt = 0xA000, ap32At = 0xB000, truncAt = 0x20000 - 0x300;
    place(buffer, plainAt, pe);
    std::vector<uint8_t> x1 = pe; for (auto& b : x1) b ^= 0x5A; place(buffer, xor1At, x1);
    const uint8_t key4[4] = { 'K', '3', 'y', '!' };
    std::vector<uint8_t> x4 = pe; for (size_t i = 0; i < x4.size(); ++i) x4[i] ^= key4[i % 4]; place(buffer, xor4At, x4);
    const std::string text = base64(pe);
    std::vector<uint8_t> t(text.begin(), text.end()); t.push_back('"'); place(buffer, b64At, t);
    std::vector<uint8_t> wide; for (char c : text) { wide.push_back(static_cast<uint8_t>(c)); wide.push_back(0); }
    wide.push_back('"'); wide.push_back(0); place(buffer, b64wAt, wide);
    std::string hex; char h[3]; for (uint8_t b : pe) { std::snprintf(h, sizeof(h), "%02X", b); hex += h; }
    std::vector<uint8_t> hx(hex.begin(), hex.end()); hx.push_back('#'); place(buffer, hexAt, hx);
    std::vector<uint8_t> z{ 0x78, 0x01 }; const auto stored = deflateFixed(pe); z.insert(z.end(), stored.begin(), stored.end());
    place(buffer, zlibAt, z);
    std::vector<uint8_t> gz{ 0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0x03 }; gz.insert(gz.end(), stored.begin(), stored.end());
    place(buffer, gzipAt, gz);
    size_t matches = 0;
    const auto ap = aplibCompress(pe, matches); place(buffer, apAt, ap);
    std::vector<uint8_t> ap32{ 'A', 'P', '3', '2' }; ap32.resize(24, 0); put<uint32_t>(ap32, 4, 24);
    put<uint32_t>(ap32, 8, static_cast<uint32_t>(ap.size())); put<uint32_t>(ap32, 16, static_cast<uint32_t>(pe.size()));
    ap32.insert(ap32.end(), ap.begin(), ap.end()); place(buffer, ap32At, ap32);
    std::vector<uint8_t> truncated(pe.begin(), pe.begin() + 0x300); place(buffer, truncAt, truncated);

    const PayloadScanResult r = ScanEmbeddedPayloads(buffer);
    CHECK(!r.cancelled && !r.truncated);
    struct Expect { PayloadEncoding encoding; size_t offset; };
    const Expect expected[] = {
        { PayloadEncoding::Plain, plainAt }, { PayloadEncoding::Xor, xor1At }, { PayloadEncoding::Xor, xor4At },
        { PayloadEncoding::Base64, b64At }, { PayloadEncoding::Base64Utf16, b64wAt }, { PayloadEncoding::HexText, hexAt },
        { PayloadEncoding::Zlib, zlibAt }, { PayloadEncoding::Gzip, gzipAt }, { PayloadEncoding::Aplib, apAt },
        { PayloadEncoding::Aplib, ap32At },
    };
    for (const auto& e : expected) {
        const auto* p = findPayload(r, e.encoding, e.offset);
        CHECK(p != nullptr);
        if (!p) { std::printf("  missing %s at 0x%zx\n", PayloadEncodingName(e.encoding), e.offset); continue; }
        CHECK(p->complete && p->imageSize == 0x400 && p->decodedSize == 0x400);
        CHECK(p->machine == 0x014C && p->sections == 1 && !p->is64 && !p->isDll);
        std::vector<uint8_t> out; std::string error;
        CHECK(ExtractEmbeddedPayload(buffer, *p, out, 1 << 20, error));
        CHECK(out == pe);
    }
    CHECK(countEncoding(r, PayloadEncoding::Xor) == 2);
    if (const auto* p = findPayload(r, PayloadEncoding::Xor, xor1At)) CHECK(p->xorKey == std::vector<uint8_t>{ 0x5A });
    if (const auto* p = findPayload(r, PayloadEncoding::Xor, xor4At)) CHECK(p->xorKey == std::vector<uint8_t>(key4, key4 + 4));
    const auto* cut = findPayload(r, PayloadEncoding::Plain, truncAt);
    CHECK(cut && !cut->complete && cut->decodedSize == 0x300 && cut->confidence < 0.9f);
    CHECK(countEncoding(r, PayloadEncoding::Plain) == 2);
    CHECK(r.payloads.size() == 11);

    PayloadScanOptions capped; capped.maxPayloads = 3;
    const PayloadScanResult few = ScanEmbeddedPayloads(buffer, capped);
    CHECK(few.truncated && few.payloads.size() == 3);
    const PayloadScanResult stopped = ScanEmbeddedPayloads(buffer, {}, [] { return true; });
    CHECK(stopped.cancelled && stopped.payloads.empty());
    // The scanned image's own header is not an embedded payload unless asked.
    CHECK(ScanEmbeddedPayloads(pe).payloads.empty());
    PayloadScanOptions self; self.includeOffsetZero = true;
    CHECK(ScanEmbeddedPayloads(pe, self).payloads.size() == 1);
    // Clean noise yields nothing.
    CHECK(ScanEmbeddedPayloads(noise(0x40000, 77)).payloads.empty());
}

void testTechScanOverlay() {
    std::vector<uint8_t> host = minimalPe(0x10);
    std::vector<uint8_t> payload = minimalPe(0x20);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] ^= static_cast<uint8_t>(0xA5 + (i % 3));
    std::vector<uint8_t> file = host;
    file.insert(file.end(), 0x100, 0xCC);
    const size_t payloadAt = file.size();
    file.insert(file.end(), payload.begin(), payload.end());
    char tmp[L_tmpnam_s]; CHECK(tmpnam_s(tmp, sizeof(tmp)) == 0);
    const std::string path = std::string(tmp) + ".exe";
    { std::ofstream f(path, std::ios::binary); f.write(reinterpret_cast<const char*>(file.data()), static_cast<std::streamsize>(file.size())); }
    BinaryFile bf;
    CHECK(bf.load(path));
    std::remove(path.c_str());
    if (!bf.loaded()) return;
    const auto caps = ScanCapabilities(bf);
    const Capability* hit = nullptr;
    for (const auto& c : caps) if (c.category == "payload") { CHECK(!hit); hit = &c; }
    CHECK(hit && hit->name == "XOR-encoded PE payload" && hit->analyzer == "PayloadCarve");
    if (!hit) return;
    CHECK(hit->detail.find("[overlay]") != std::string::npos);
    CHECK(!hit->addressValid && hit->addresses.empty());
    CHECK(hit->payload && hit->payload->offset == payloadAt && hit->payload->xorKey.size() == 3);
    std::vector<uint8_t> out; std::string error;
    CHECK(hit->payload && ExtractEmbeddedPayload(bf.bytes(), *hit->payload, out, 1 << 20, error) && out == minimalPe(0x20));
}

} // namespace

int main() {
    testAplibRoundTrip();
    testScan();
    testTechScanOverlay();
    if (g_fail) { std::printf("%d PAYLOAD CARVE CHECK(S) FAILED\n", g_fail); return 1; }
    std::printf("ALL PAYLOAD CARVE TESTS PASSED\n");
    return 0;
}
