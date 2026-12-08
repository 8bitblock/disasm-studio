#include "SymbolResolver.h"
#include "BinaryFormatParsers.h"
#include "DbgHelpLock.h"   // serialize all DbgHelp use against the debug thread's StackWalk64
#include "Demangle.h"

#include <windows.h>
#include <dbghelp.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <exception>
#include <filesystem>
#include <limits>
#include <sstream>
#include <unordered_map>
#include <utility>

#pragma comment(lib, "dbghelp.lib")

namespace ds {

namespace {

constexpr size_t kMaxTypeDepth = 12;
constexpr ULONG  kMaxTypeChildren = 32;
constexpr size_t kMaxTypeNodes = 1024;
constexpr size_t kMaxLocals = 256;
constexpr size_t kMaxLocalCandidates = 2048;
constexpr size_t kMaxPdbText = 4096;
constexpr size_t kMaxSearchPart = 32767;
constexpr size_t kMaxServerText = 4096;
constexpr size_t kMaxSearchPath = 32767;
// DIA's SymTagEnum values. The Windows SDK's DbgHelp header accepts these via
// TI_GET_SYMTAG but some SDK editions do not ship cvconst.h, so keep the small
// stable subset used here dependency-free.
constexpr DWORD kSymTagUDT = 11;
constexpr DWORD kSymTagEnum = 12;
constexpr DWORD kSymTagFunctionType = 13;
constexpr DWORD kSymTagPointerType = 14;
constexpr DWORD kSymTagArrayType = 15;
constexpr DWORD kSymTagBaseType = 16;
constexpr DWORD kSymTagTypedef = 17;
constexpr DWORD kSymTagFunctionArgType = 20;
constexpr DWORD kSymTagFunction = 5;
constexpr DWORD kSymTagPublicSymbol = 10;

bool sameOptions(const SymbolResolverOptions& a, const SymbolResolverOptions& b) {
    return a.networkEnabled == b.networkEnabled &&
           a.cacheDirectory == b.cacheDirectory &&
           a.serverUrl == b.serverUrl &&
           a.collectSourceLines == b.collectSourceLines &&
           a.collectTypes == b.collectTypes &&
           a.collectLocals == b.collectLocals;
}

std::string narrowWide(const wchar_t* value) {
    if (!value || !*value) return {};
    const size_t chars = wcsnlen_s(value, kMaxPdbText + 1);
    if (!chars) return {};
    const int inputChars = static_cast<int>((std::min)(chars, kMaxPdbText));
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, inputChars,
                                           nullptr, 0, nullptr, nullptr);
    if (count <= 0) return {};
    std::string out(static_cast<size_t>(count), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, inputChars,
                            out.data(), count, nullptr, nullptr) != count)
        return {};
    return out;
}

std::string boundedText(std::string value) {
    if (value.size() > kMaxPdbText) value.resize(kMaxPdbText);
    return value;
}

struct TypeQueryBudget {
    size_t remaining = kMaxTypeNodes;
};

// POD-only SEH wrappers around DbgHelp entry points. Under /EHsc, C++ try/catch
// does not catch Win32 access violations or in-page faults raised inside
// dbghelp.dll when deferred symbol loading parses corrupted unpacked PE tables
// or malformed PDB records. Keeping each wrapper free of C++ destructors avoids
// MSVC C2712 while isolating faults at the DLL boundary.
DWORD safeSymGetOptions() noexcept {
#ifdef _MSC_VER
    __try { return SymGetOptions(); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
#else
    return SymGetOptions();
#endif
}

DWORD safeSymSetOptions(DWORD opts) noexcept {
#ifdef _MSC_VER
    __try { return SymSetOptions(opts); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
#else
    return SymSetOptions(opts);
#endif
}

BOOL safeSymInitialize(HANDLE process, PCSTR searchPath, BOOL invade) noexcept {
#ifdef _MSC_VER
    __try { return SymInitialize(process, searchPath, invade); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
#else
    return SymInitialize(process, searchPath, invade);
#endif
}

BOOL safeSymSetSearchPath(HANDLE process, PCSTR searchPath) noexcept {
#ifdef _MSC_VER
    __try { return SymSetSearchPath(process, searchPath); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
#else
    return SymSetSearchPath(process, searchPath);
#endif
}

BOOL safeSymCleanup(HANDLE process) noexcept {
#ifdef _MSC_VER
    __try { return SymCleanup(process); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
#else
    return SymCleanup(process);
#endif
}

DWORD64 safeSymLoadModuleEx(HANDLE process, HANDLE file, PCSTR imageName,
                            PCSTR moduleName, DWORD64 baseOfDll, DWORD dllSize,
                            PMODLOAD_DATA data, DWORD flags) noexcept {
#ifdef _MSC_VER
    __try {
        return SymLoadModuleEx(process, file, imageName, moduleName,
                               baseOfDll, dllSize, data, flags);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
#else
    return SymLoadModuleEx(process, file, imageName, moduleName,
                           baseOfDll, dllSize, data, flags);
#endif
}

BOOL safeSymFromAddr(HANDLE process, DWORD64 addr, PDWORD64 displacement,
                     PSYMBOL_INFO symbol) noexcept {
#ifdef _MSC_VER
    __try { return SymFromAddr(process, addr, displacement, symbol); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
#else
    return SymFromAddr(process, addr, displacement, symbol);
#endif
}

BOOL safeSymGetLineFromAddr64(HANDLE process, DWORD64 addr, PDWORD displacement,
                              PIMAGEHLP_LINE64 line) noexcept {
#ifdef _MSC_VER
    __try { return SymGetLineFromAddr64(process, addr, displacement, line); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
#else
    return SymGetLineFromAddr64(process, addr, displacement, line);
#endif
}

BOOL safeSymGetTypeInfo(HANDLE process, DWORD64 modBase, ULONG typeId,
                        IMAGEHLP_SYMBOL_TYPE_INFO getType, PVOID info) noexcept {
#ifdef _MSC_VER
    __try { return SymGetTypeInfo(process, modBase, typeId, getType, info); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
#else
    return SymGetTypeInfo(process, modBase, typeId, getType, info);
#endif
}

BOOL safeSymSetContext(HANDLE process, PIMAGEHLP_STACK_FRAME stackFrame,
                       PIMAGEHLP_CONTEXT context) noexcept {
#ifdef _MSC_VER
    __try { return SymSetContext(process, stackFrame, context); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
#else
    return SymSetContext(process, stackFrame, context);
#endif
}

BOOL safeSymEnumSymbols(HANDLE process, ULONG64 baseOfDll, PCSTR mask,
                        PSYM_ENUMERATESYMBOLS_CALLBACK callback,
                        PVOID userContext) noexcept {
#ifdef _MSC_VER
    __try { return SymEnumSymbols(process, baseOfDll, mask, callback, userContext); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
#else
    return SymEnumSymbols(process, baseOfDll, mask, callback, userContext);
#endif
}

BOOL safeSymFromName(HANDLE process, PCSTR name, PSYMBOL_INFO symbol) noexcept {
#ifdef _MSC_VER
    __try { return SymFromName(process, name, symbol); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
#else
    return SymFromName(process, name, symbol);
#endif
}

bool isOnDiskBinarySafeForDbgHelp(const std::string& path) noexcept {
    try {
        const std::filesystem::path fsPath = std::filesystem::path(reinterpret_cast<const char8_t*>(path.data()), reinterpret_cast<const char8_t*>(path.data() + path.size()));
        HANDLE file = CreateFileW(
            fsPath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER sizeLi{};
        if (!GetFileSizeEx(file, &sizeLi) || sizeLi.QuadPart < 0) {
            CloseHandle(file);
            return false;
        }
        const uint64_t totalSize = static_cast<uint64_t>(sizeLi.QuadPart);
        const bool safe = IsPeSafeForDbgHelp(
            totalSize,
            [file, totalSize](uint64_t offset, void* dst, size_t len) -> bool {
                if (offset > totalSize || len > totalSize - offset) return false;
                if (len == 0) return true;
                if (len > static_cast<size_t>((std::numeric_limits<DWORD>::max)()))
                    return false;
                LARGE_INTEGER pos{};
                pos.QuadPart = static_cast<LONGLONG>(offset);
                if (!SetFilePointerEx(file, pos, nullptr, FILE_BEGIN)) return false;
                DWORD got = 0;
                return ReadFile(file, dst, static_cast<DWORD>(len), &got, nullptr) &&
                       got == static_cast<DWORD>(len);
            });
        CloseHandle(file);
        return safe;
    } catch (...) {
        return false;
    }
}

std::string typeSymbolName(HANDLE process, DWORD64 moduleBase, ULONG typeId) {
    PWSTR value = nullptr;
    if (!safeSymGetTypeInfo(process, moduleBase, typeId, TI_GET_SYMNAME, &value) || !value)
        return {};
    std::string out = narrowWide(value);
    LocalFree(value);
    return out;
}

std::string basicTypeName(DWORD basic, ULONG64 length) {
    switch (basic) {
        case 1:  return "void";
        case 2:  return "char";
        case 3:  return "wchar_t";
        case 6:
            if (length == 1) return "int8_t";
            if (length == 2) return "int16_t";
            if (length == 4) return "int32_t";
            if (length == 8) return "int64_t";
            return "int";
        case 7:
            if (length == 1) return "uint8_t";
            if (length == 2) return "uint16_t";
            if (length == 4) return "uint32_t";
            if (length == 8) return "uint64_t";
            return "unsigned int";
        case 8:  return length == 4 ? "float" : length == 8 ? "double" : "long double";
        case 10: return "bool";
        case 13: return "long";
        case 14: return "unsigned long";
        case 31: return "HRESULT";
        case 32: return "char16_t";
        case 33: return "char32_t";
        default: return "unknown";
    }
}

std::vector<ULONG> typeChildren(HANDLE process, DWORD64 moduleBase, ULONG typeId) {
    DWORD requested = 0;
    if (!safeSymGetTypeInfo(process, moduleBase, typeId, TI_GET_CHILDRENCOUNT, &requested) || !requested)
        return {};
    const ULONG count = (std::min)(requested, kMaxTypeChildren);
    const size_t bytes = sizeof(TI_FINDCHILDREN_PARAMS) +
                         static_cast<size_t>(count - 1) * sizeof(ULONG);
    std::vector<unsigned char> storage(bytes, 0);
    auto* params = reinterpret_cast<TI_FINDCHILDREN_PARAMS*>(storage.data());
    params->Count = count;
    params->Start = 0;
    if (!safeSymGetTypeInfo(process, moduleBase, typeId, TI_FINDCHILDREN, params)) return {};
    return std::vector<ULONG>(params->ChildId, params->ChildId + count);
}

std::string pdbTypeName(HANDLE process, DWORD64 moduleBase, ULONG typeId,
                        TypeQueryBudget& budget, size_t depth = 0) {
    if (!typeId || depth >= kMaxTypeDepth || !budget.remaining) return "unknown";
    --budget.remaining;
    DWORD tag = 0;
    if (!safeSymGetTypeInfo(process, moduleBase, typeId, TI_GET_SYMTAG, &tag)) return "unknown";

    switch (tag) {
        case kSymTagBaseType: {
            DWORD basic = 0;
            ULONG64 length = 0;
            safeSymGetTypeInfo(process, moduleBase, typeId, TI_GET_BASETYPE, &basic);
            safeSymGetTypeInfo(process, moduleBase, typeId, TI_GET_LENGTH, &length);
            return basicTypeName(basic, length);
        }
        case kSymTagPointerType: {
            ULONG child = 0;
            if (!safeSymGetTypeInfo(process, moduleBase, typeId, TI_GET_TYPEID, &child))
                return "void*";
            return boundedText(pdbTypeName(process, moduleBase, child, budget, depth + 1) + "*");
        }
        case kSymTagArrayType: {
            ULONG child = 0;
            ULONG64 count = 0;
            safeSymGetTypeInfo(process, moduleBase, typeId, TI_GET_TYPEID, &child);
            safeSymGetTypeInfo(process, moduleBase, typeId, TI_GET_COUNT, &count);
            return boundedText(pdbTypeName(process, moduleBase, child, budget, depth + 1) + "[" +
                               std::to_string(count) + "]");
        }
        case kSymTagFunctionArgType: {
            ULONG child = 0;
            if (!safeSymGetTypeInfo(process, moduleBase, typeId, TI_GET_TYPEID, &child))
                return "unknown";
            return pdbTypeName(process, moduleBase, child, budget, depth + 1);
        }
        case kSymTagFunctionType: {
            ULONG returnId = 0;
            safeSymGetTypeInfo(process, moduleBase, typeId, TI_GET_TYPEID, &returnId);
            std::string out = pdbTypeName(process, moduleBase, returnId, budget, depth + 1) + " (";
            const auto children = typeChildren(process, moduleBase, typeId);
            for (size_t i = 0; i < children.size(); ++i) {
                if (i) out += ", ";
                out += pdbTypeName(process, moduleBase, children[i], budget, depth + 1);
                if (out.size() >= kMaxPdbText - 16) { out.resize(kMaxPdbText - 16); break; }
            }
            if (children.size() == kMaxTypeChildren) out += ", ...";
            out += ")";
            return boundedText(std::move(out));
        }
        case kSymTagTypedef:
        case kSymTagUDT:
        case kSymTagEnum: {
            std::string name = typeSymbolName(process, moduleBase, typeId);
            return name.empty() ? "unknown" : name;
        }
        default: {
            ULONG child = 0;
            if (safeSymGetTypeInfo(process, moduleBase, typeId, TI_GET_TYPEID, &child) &&
                child != typeId)
                return pdbTypeName(process, moduleBase, child, budget, depth + 1);
            std::string name = typeSymbolName(process, moduleBase, typeId);
            return name.empty() ? "unknown" : name;
        }
    }
}

std::string searchPathFor(const SymbolResolverOptions& options,
                          const std::string& binaryPath = {}) {
    auto safePart = [](const std::string& value, size_t maxLength) {
        return !value.empty() && value.size() <= maxLength &&
               value.find_first_of(";*\r\n") == std::string::npos &&
               value.find('\0') == std::string::npos;
    };
    auto remotePath = [](const std::string& value) {
        return value.starts_with("\\\\") || value.starts_with("//") ||
               value.find("://") != std::string::npos;
    };
    std::vector<std::string> parts;
    if (!binaryPath.empty()) {
        const std::filesystem::path parent = std::filesystem::path(binaryPath).parent_path();
        const std::string parentText = parent.string();
        if (safePart(parentText, kMaxSearchPart)) parts.push_back(parentText);
    }
    // The cache is intentionally a local store. A UNC/URL value would perform
    // network I/O even without an SRV entry and would contradict offline mode.
    const bool safeCache = safePart(options.cacheDirectory, kMaxSearchPart) &&
                           !remotePath(options.cacheDirectory);
    const bool safeServer = safePart(options.serverUrl, kMaxServerText);
    if (safeCache) parts.push_back(options.cacheDirectory);
    if (parts.empty()) parts.emplace_back(".");
    // DbgHelp treats both semicolons and `srv*...` as search-path syntax. Never
    // splice untrusted path text into that grammar: in particular, an offline
    // cache value beginning with `srv*` must not be able to enable network I/O.
    if (options.networkEnabled && safeCache && safeServer)
        parts.emplace_back("srv*" + options.cacheDirectory + "*" + options.serverUrl);

    std::string out;
    for (const auto& part : parts) {
        if (part.empty()) continue;
        const size_t separator = out.empty() ? 0 : 1;
        const size_t remaining = kMaxSearchPath - out.size();
        if (separator > remaining || part.size() > remaining - separator)
            continue;
        if (!out.empty()) out.push_back(';');
        out += part;
    }
    return out.empty() ? std::string(".") : out;
}

DWORD resolverOptions(const SymbolResolverOptions& options) {
    DWORD value = SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS |
                  SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_NO_PROMPTS |
                  SYMOPT_CASE_INSENSITIVE;
    if (options.collectSourceLines) value |= SYMOPT_LOAD_LINES;
#ifdef SYMOPT_DISABLE_SYMSRV_AUTODETECT
    if (!options.networkEnabled) value |= SYMOPT_DISABLE_SYMSRV_AUTODETECT;
#endif
    return value;
}

class ScopedResolverOptions {
public:
    explicit ScopedResolverOptions(const SymbolResolverOptions& options)
        : previous_(safeSymGetOptions()) {
        safeSymSetOptions(resolverOptions(options));
    }
    ~ScopedResolverOptions() { safeSymSetOptions(previous_); }
    ScopedResolverOptions(const ScopedResolverOptions&) = delete;
    ScopedResolverOptions& operator=(const ScopedResolverOptions&) = delete;
private:
    DWORD previous_ = 0;
};

struct LocalEnumContext {
    HANDLE process = nullptr;
    SymbolRecord* record = nullptr;
    TypeQueryBudget* typeBudget = nullptr;
    size_t visited = 0;
};

BOOL CALLBACK collectLocal(PSYMBOL_INFO symbol, ULONG, PVOID opaque) {
    auto* context = static_cast<LocalEnumContext*>(opaque);
    if (!context || !context->record || !symbol) return FALSE;
    try {
        if (++context->visited > kMaxLocalCandidates) return FALSE;
        if (context->record->locals.size() >= kMaxLocals) return FALSE;
        const ULONG localFlags = SYMFLAG_LOCAL | SYMFLAG_PARAMETER;
        if (!(symbol->Flags & localFlags)) return TRUE;

        SymbolLocal value;
        value.name.assign(symbol->Name, (std::min<size_t>)(symbol->NameLen, 1024));
        value.parameter = (symbol->Flags & SYMFLAG_PARAMETER) != 0;
        if (symbol->TypeIndex && symbol->ModBase && context->typeBudget)
            value.type = pdbTypeName(context->process, symbol->ModBase,
                                     symbol->TypeIndex, *context->typeBudget);
        // Size and TI_GET_LENGTH are byte lengths supplied by DbgHelp. A missing
        // or excessive length stays unavailable instead of guessing from a name.
        ULONG64 length = symbol->Size;
        if (!length && symbol->TypeIndex && symbol->ModBase && context->typeBudget &&
            context->typeBudget->remaining) {
            --context->typeBudget->remaining;
            if (!safeSymGetTypeInfo(context->process, symbol->ModBase, symbol->TypeIndex,
                                    TI_GET_LENGTH, &length)) length = 0;
        }
    if (length && length <= UINT32_MAX / 8u) {
        value.widthBits = static_cast<uint32_t>(length * 8u);
        value.widthValid = true;
    }
    value.scope = SymbolLocalScope::QueryPoint;
    value.scopeStart = context->record->queryAddress;

    char location[96] = {};
    if (symbol->Flags & SYMFLAG_NULL) {
        // Optimized-away/unavailable local: even a stale Address field cannot
        // authorize a storage name. Its type/name remain useful inspection data.
    } else if (symbol->Flags & SYMFLAG_VALUEPRESENT) {
        value.storage = SymbolLocalStorage::Constant;
        value.constantValue = symbol->Value;
        std::snprintf(location, sizeof(location), "constant 0x%llX",
                      static_cast<unsigned long long>(symbol->Value));
    } else if (symbol->Flags & SYMFLAG_REGISTER) {
        value.storage = SymbolLocalStorage::Register;
        value.registerId = symbol->Register;
        std::snprintf(location, sizeof(location), "register %lu", symbol->Register);
    } else if (symbol->Flags & SYMFLAG_REGREL) {
        value.storage = SymbolLocalStorage::RegisterRelative;
        value.registerId = symbol->Register;
        value.displacement = static_cast<int64_t>(symbol->Address);
        std::snprintf(location, sizeof(location), "register %lu %+lld", symbol->Register,
                      static_cast<long long>(static_cast<int64_t>(symbol->Address)));
    } else if (symbol->Flags & SYMFLAG_FRAMEREL) {
        value.storage = SymbolLocalStorage::FrameRelative;
        value.displacement = static_cast<int64_t>(symbol->Address);
        std::snprintf(location, sizeof(location), "frame %+lld",
                      static_cast<long long>(static_cast<int64_t>(symbol->Address)));
    } else if (symbol->Address && !(symbol->Flags & SYMFLAG_TLSREL)) {
        value.storage = SymbolLocalStorage::Address;
        value.address = symbol->Address;
        std::snprintf(location, sizeof(location), "0x%llX",
                      static_cast<unsigned long long>(symbol->Address));
    }
    value.location = location;
        context->record->locals.push_back(std::move(value));
        return TRUE;
    } catch (...) {
        return FALSE;
    }
}

struct FunctionEnumContext {
    uint64_t moduleBase = 0;
    size_t maxCount = 0;
    size_t maxBytes = 0;
    size_t retainedBytes = sizeof(SymbolFunctionCatalog);
    const std::function<bool()>* cancelled = nullptr;
    SymbolFunctionCatalog* catalog = nullptr;
    std::unordered_map<uint64_t, size_t> byAddress;
    std::exception_ptr failure;
    bool cancelledObserved = false;
};

void sanitizeFunctionName(std::string& value) {
    // Rebuild into exact bounded storage: resize() alone can retain a very
    // large demangler allocation and silently defeat the catalog byte budget.
    std::string compact(value.data(), (std::min)(value.size(), kMaxPdbText));
    value.swap(compact);
    for (char& ch : value) {
        const unsigned char byte = static_cast<unsigned char>(ch);
        if (byte < 0x20 || byte == 0x7f) ch = '?';
    }
}

size_t functionRecordCost(const SymbolFunctionRecord& value) {
    return sizeof(SymbolFunctionRecord) + value.name.size();
}

bool preferFunctionRecord(const SymbolFunctionRecord& candidate,
                          const SymbolFunctionRecord& current) {
    if (candidate.publicSymbol != current.publicSymbol)
        return !candidate.publicSymbol;
    if ((candidate.size != 0) != (current.size != 0)) return candidate.size != 0;
    if (candidate.name.size() != current.name.size())
        return candidate.name.size() < current.name.size();
    return candidate.name < current.name;
}

BOOL CALLBACK collectFunctionSymbol(PSYMBOL_INFO symbol, ULONG, PVOID opaque) {
    auto* context = static_cast<FunctionEnumContext*>(opaque);
    if (!context || !context->catalog || !symbol) return FALSE;
    try {
        if (context->cancelled && *context->cancelled && (*context->cancelled)()) {
            context->cancelledObserved = true;
            return FALSE;
        }
        const bool function = symbol->Tag == kSymTagFunction;
        const bool publicSymbol = symbol->Tag == kSymTagPublicSymbol &&
                                  (symbol->Flags & SYMFLAG_FUNCTION) != 0;
        if (!function && !publicSymbol) return TRUE;
        if (symbol->ModBase && context->moduleBase &&
            symbol->ModBase != context->moduleBase)
            return TRUE;
        if (!symbol->NameLen) return TRUE;

        const size_t rawLength = (std::min<size_t>)(symbol->NameLen, kMaxPdbText);
        std::string raw(symbol->Name, rawLength);
        if (raw.find('\0') != std::string::npos) return TRUE;
        SymbolFunctionRecord candidate;
        candidate.address = symbol->Address;
        candidate.size = symbol->Size;
        if (candidate.size && candidate.address >
            (std::numeric_limits<uint64_t>::max)() - candidate.size)
            candidate.size = 0;
        candidate.name = DemangleForLabel(raw);
        sanitizeFunctionName(candidate.name);
        if (candidate.name.empty()) return TRUE;
        candidate.publicSymbol = publicSymbol;

        auto existing = context->byAddress.find(candidate.address);
        if (existing != context->byAddress.end()) {
            SymbolFunctionRecord& current =
                context->catalog->functions[existing->second];
            if (!preferFunctionRecord(candidate, current)) return TRUE;
            const size_t oldCost = functionRecordCost(current);
            const size_t newCost = functionRecordCost(candidate);
            if (newCost > oldCost && newCost - oldCost >
                context->maxBytes - (std::min)(context->retainedBytes,
                                                context->maxBytes)) {
                context->catalog->truncated = true;
                return TRUE;
            }
            context->retainedBytes -= (std::min)(context->retainedBytes, oldCost);
            context->retainedBytes += newCost;
            current = std::move(candidate);
            return TRUE;
        }

        const size_t cost = functionRecordCost(candidate);
        if (context->catalog->functions.size() >= context->maxCount ||
            cost > context->maxBytes - (std::min)(context->retainedBytes,
                                                   context->maxBytes)) {
            context->catalog->truncated = true;
            return FALSE;
        }
        const size_t index = context->catalog->functions.size();
        context->catalog->functions.push_back(std::move(candidate));
        context->byAddress.emplace(context->catalog->functions.back().address, index);
        context->retainedBytes += cost;
        return TRUE;
    } catch (...) {
        context->failure = std::current_exception();
        return FALSE;
    }
}

} // namespace

std::string BuildSymbolSearchPath(const SymbolResolverOptions& options,
                                  const std::string& binaryPath) {
    return searchPathFor(options, binaryPath);
}

SymbolResolver::~SymbolResolver() { reset(); }

void SymbolResolver::configure(SymbolResolverOptions options) {
    std::lock_guard<std::recursive_mutex> lk(DbgHelpMutex());
    if (sameOptions(options_, options)) return;
    reset();
    options_ = std::move(options);
}

void SymbolResolver::reset() {
    std::lock_guard<std::recursive_mutex> lk(DbgHelpMutex());
    if (inited_ && h_) safeSymCleanup((HANDLE)h_);
    inited_ = false; h_ = nullptr; live_ = false;
    loaded_.clear(); binaryPath_.clear(); binaryImageBase_ = 0;
    binaryModuleBase_ = 0;
}

bool SymbolResolver::useLive(void* hProcess) {
    std::lock_guard<std::recursive_mutex> lk(DbgHelpMutex());
    if (inited_ && live_ && h_ == hProcess) return true;   // already bound to this process
    reset();
    if (!hProcess) return false;
    const std::string search = BuildSymbolSearchPath(options_);
    ScopedResolverOptions scopedOptions(options_);
    if (safeSymInitialize((HANDLE)hProcess, search.c_str(), FALSE)) {
        safeSymSetSearchPath((HANDLE)hProcess, search.c_str());
        inited_ = true; live_ = true; h_ = hProcess;
        return true;
    }
    return false;
}

bool SymbolResolver::useBinary(const std::string& path, uint64_t imageBase) {
    std::lock_guard<std::recursive_mutex> lk(DbgHelpMutex());
    if (inited_ && !live_ && binaryPath_ == path && binaryImageBase_ == imageBase) return true;
    reset();
    if (path.empty()) return false;
    if (!isOnDiskBinarySafeForDbgHelp(path)) return false;
    const std::string search = BuildSymbolSearchPath(options_, path);
    ScopedResolverOptions scopedOptions(options_);
    // DbgHelp only requires a unique, non-zero session key when fInvadeProcess
    // is false. `this` is lifetime-stable and prevents multiple static
    // documents from colliding on the old process-wide constant key.
    HANDLE fake = reinterpret_cast<HANDLE>(this);
    if (safeSymInitialize(fake, search.c_str(), FALSE)) {
        safeSymSetSearchPath(fake, search.c_str());
        inited_ = true; live_ = false; h_ = (void*)fake;
        binaryPath_ = path; binaryImageBase_ = imageBase;
        // size 0 asks DbgHelp to read the on-disk image headers. A successful
        // SymInitialize without a loaded image is not a usable symbol session.
        const DWORD64 moduleBase = safeSymLoadModuleEx(fake, nullptr, path.c_str(), nullptr,
                                                       imageBase, 0, nullptr, 0);
        if (moduleBase) {
            binaryModuleBase_ = moduleBase;
            return true;
        }
        reset();
    }
    return false;
}

void SymbolResolver::ensureModule(uint64_t base, uint64_t size, const std::string& imagePath) {
    std::lock_guard<std::recursive_mutex> lk(DbgHelpMutex());
    if (!inited_ || !live_ || !base) return;
    ScopedResolverOptions scopedOptions(options_);
    if (std::find(loaded_.begin(), loaded_.end(), base) != loaded_.end()) return;
    if (!imagePath.empty() && !isOnDiskBinarySafeForDbgHelp(imagePath)) return;
    const DWORD moduleSize = size > (std::numeric_limits<DWORD>::max)()
                           ? (std::numeric_limits<DWORD>::max)()
                           : static_cast<DWORD>(size);
    if (safeSymLoadModuleEx((HANDLE)h_, nullptr,
                            imagePath.empty() ? nullptr : imagePath.c_str(), nullptr,
                            base, moduleSize, nullptr, 0))
        loaded_.push_back(base);
}

bool SymbolResolver::resolve(uint64_t addr, std::string& nameOut, uint64_t& dispOut) {
    std::lock_guard<std::recursive_mutex> lk(DbgHelpMutex());
    nameOut.clear();
    dispOut = 0;
    if (!inited_ || !h_) return false;
    ScopedResolverOptions scopedOptions(options_);
    // SYMBOL_INFO + room for the name; ULONG64 array guarantees 8-byte alignment.
    ULONG64 buffer[(sizeof(SYMBOL_INFO) + 512 + sizeof(ULONG64) - 1) / sizeof(ULONG64)]{};
    SYMBOL_INFO* si = reinterpret_cast<SYMBOL_INFO*>(buffer);
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen   = 511;
    DWORD64 disp = 0;
    if (safeSymFromAddr((HANDLE)h_, addr, &disp, si) && si->NameLen) {
        const size_t len = (std::min<size_t>)(si->NameLen, si->MaxNameLen);
        nameOut = boundedText(DemangleForLabel(std::string_view(si->Name, len)));
        dispOut = (uint64_t)disp;
        return true;
    }
    return false;
}

bool SymbolResolver::resolveDetailed(uint64_t addr, SymbolRecord& recordOut) {
    std::lock_guard<std::recursive_mutex> lk(DbgHelpMutex());
    recordOut = {};
    recordOut.queryAddress = addr;
    if (!inited_ || !h_) return false;
    ScopedResolverOptions scopedOptions(options_);

    ULONG64 buffer[(sizeof(SYMBOL_INFO) + 1024 + sizeof(ULONG64) - 1) / sizeof(ULONG64)]{};
    SYMBOL_INFO* symbol = reinterpret_cast<SYMBOL_INFO*>(buffer);
    symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
    symbol->MaxNameLen = 1023;
    DWORD64 displacement = 0;
    const HANDLE process = (HANDLE)h_;
    if (!safeSymFromAddr(process, addr, &displacement, symbol) || !symbol->NameLen) return false;

    recordOut.found = true;
    recordOut.symbolAddress = symbol->Address;
    recordOut.displacement = displacement;
    const size_t symNameLen = (std::min<size_t>)(symbol->NameLen, symbol->MaxNameLen);
    recordOut.name = boundedText(
        DemangleForLabel(std::string_view(symbol->Name, symNameLen)));

    TypeQueryBudget typeBudget;

    if (options_.collectSourceLines) {
        IMAGEHLP_LINE64 line{};
        line.SizeOfStruct = sizeof(line);
        DWORD lineDisplacement = 0;
        if (safeSymGetLineFromAddr64(process, addr, &lineDisplacement, &line) && line.FileName) {
            recordOut.source.file.assign(line.FileName,
                strnlen_s(line.FileName, kMaxPdbText));
            recordOut.source.line = line.LineNumber;
            recordOut.source.displacement = lineDisplacement;
        }
    }

    if (options_.collectTypes && symbol->TypeIndex && symbol->ModBase)
        recordOut.prototype = boundedText(
            pdbTypeName(process, symbol->ModBase, symbol->TypeIndex, typeBudget));

    if (options_.collectLocals) {
        IMAGEHLP_STACK_FRAME frame{};
        frame.InstructionOffset = addr;
        if (safeSymSetContext(process, &frame, nullptr)) {
            LocalEnumContext context{process, &recordOut, &typeBudget};
            safeSymEnumSymbols(process, 0, nullptr, collectLocal, &context);
        }
    }
    return true;
}

bool SymbolResolver::addressOf(const std::string& name, uint64_t& addrOut) {
    std::lock_guard<std::recursive_mutex> lk(DbgHelpMutex());
    addrOut = 0;
    if (!inited_ || !h_ || name.empty() || name.size() > kMaxPdbText) return false;
    ScopedResolverOptions scopedOptions(options_);
    ULONG64 buffer[(sizeof(SYMBOL_INFO) + 512 + sizeof(ULONG64) - 1) / sizeof(ULONG64)]{};
    SYMBOL_INFO* si = reinterpret_cast<SYMBOL_INFO*>(buffer);
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen   = 511;
    if (safeSymFromName((HANDLE)h_, name.c_str(), si)) {
        addrOut = (uint64_t)si->Address;
        return true;
    }
    return false;
}

bool SymbolResolver::enumerateStaticFunctions(
    size_t maxCount, size_t maxBytes,
    const std::function<bool()>& cancelled,
    SymbolFunctionCatalog& catalogOut) {
    std::lock_guard<std::recursive_mutex> lk(DbgHelpMutex());
    catalogOut = {};
    if (!inited_ || !h_ || live_ || !binaryModuleBase_ || !maxCount ||
        maxBytes <= sizeof(SymbolFunctionCatalog))
        return false;
    if (cancelled && cancelled()) return false;
    ScopedResolverOptions scopedOptions(options_);

    FunctionEnumContext context;
    context.moduleBase = binaryModuleBase_;
    context.maxCount = maxCount;
    context.maxBytes = maxBytes;
    context.cancelled = &cancelled;
    context.catalog = &catalogOut;
    const size_t maxByBytes = (maxBytes - sizeof(SymbolFunctionCatalog)) /
                              sizeof(SymbolFunctionRecord);
    context.catalog->functions.reserve((std::min)(maxCount, maxByBytes));
    context.byAddress.reserve((std::min)(maxCount, maxByBytes));

    safeSymEnumSymbols(static_cast<HANDLE>(h_), binaryModuleBase_, nullptr,
                       collectFunctionSymbol, &context);
    if (context.failure) std::rethrow_exception(context.failure);
    if (context.cancelledObserved || (cancelled && cancelled())) {
        catalogOut = {};
        return false;
    }
    std::sort(catalogOut.functions.begin(), catalogOut.functions.end(),
              [](const SymbolFunctionRecord& a, const SymbolFunctionRecord& b) {
                  if (a.address != b.address) return a.address < b.address;
                  return a.name < b.name;
              });
    return true;
}

} // namespace ds
