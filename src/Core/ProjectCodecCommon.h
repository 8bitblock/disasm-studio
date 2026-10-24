#pragma once
// Shared scalar parsing and budgets for project domain codecs. No file I/O.
#include "ProjectCodec.h"
#include "Project.h"
#include "Json.h"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>

namespace ds::project_codec {
using json::Value;
inline constexpr json::JsonParseLimits kProjectJsonLimits{
    200,        // nesting depth
    1'000'000,  // complete Value nodes
    64u * 1024u * 1024u, // decoded key/value string bytes
    131'072,    // entries in any one array/object
    kProjectJsonStringTokenBytes, // bytes in any one encoded/decoded string token
    128         // numeric token bytes
};
inline constexpr size_t kMaxProjectSidecarBytes = 64u * 1024u * 1024u;
inline constexpr size_t kMaxRecentsBytes = 4u * 1024u * 1024u;
inline constexpr size_t kMaxPatches = 4096;

inline std::string hexU64(uint64_t v) {
    char b[20]; std::snprintf(b, sizeof(b), "0x%llX", (unsigned long long)v); return b;
}
inline bool tryParseU64(const std::string& s, uint64_t& out) {
    size_t first = 0;
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) first = 2;
    const size_t digits = s.size() - first;
    if (!digits || digits > 16) return false;
    for (size_t i = first; i < s.size(); ++i)
        if (!std::isxdigit(static_cast<unsigned char>(s[i]))) return false;
    const char* p = s.c_str() + first;
    errno = 0;
    char* end = nullptr;
    unsigned long long v = std::strtoull(p, &end, 16);
    if (end == p || !end || *end != '\0' || errno == ERANGE) return false;
    out = static_cast<uint64_t>(v);
    return true;
}
inline bool optionalHexField(const Value& object, const char* key,
                             uint64_t& out, uint64_t defaultValue = 0) {
    const Value* value = object.find(key);
    if (!value) { out = defaultValue; return true; }
    return value->isStr() && tryParseU64(value->str, out);
}

inline bool optionalBoundedString(const Value& object, const char* key,
                                  std::string& out, size_t maxBytes,
                                  const char* defaultValue = "") {
    const Value* value = object.find(key);
    if (!value) { out = defaultValue; return true; }
    if (!value->isStr() || value->str.size() > maxBytes) return false;
    out = value->str;
    return true;
}

inline bool optionalInt64(const Value& object, const char* key, int64_t& out,
                          int64_t defaultValue = 0) {
    const Value* value = object.find(key);
    if (!value) { out = defaultValue; return true; }
    // JSON stores numbers as double. Stay inside its exact-integer range so a
    // cast cannot overflow or silently change persisted metadata.
    constexpr double kMaxExactInteger = 9'007'199'254'740'991.0;
    if (!value->isNum() || !std::isfinite(value->num) ||
        value->num != std::floor(value->num) ||
        value->num < -kMaxExactInteger || value->num > kMaxExactInteger)
        return false;
    out = static_cast<int64_t>(value->num);
    return true;
}

inline bool optionalU32(const Value& object, const char* key, uint32_t& out,
                        uint32_t defaultValue = 0) {
    const Value* value = object.find(key);
    if (!value) { out = defaultValue; return true; }
    if (!value->isNum() || !std::isfinite(value->num) ||
        value->num != std::floor(value->num) || value->num < 0.0 ||
        value->num > static_cast<double>(UINT32_MAX))
        return false;
    out = static_cast<uint32_t>(value->num);
    return true;
}

inline bool optionalBool(const Value& object, const char* key, bool& out,
                         bool defaultValue) {
    const Value* value = object.find(key);
    if (!value) { out = defaultValue; return true; }
    if (value->type != json::Type::Bool) return false;
    out = value->b;
    return true;
}

} // namespace ds::project_codec
