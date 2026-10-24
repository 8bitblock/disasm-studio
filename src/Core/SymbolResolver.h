#pragma once
//
// SymbolResolver.h
// Thin DbgHelp wrapper that resolves addresses to symbol names: rich PDB names
// when a .pdb is available (the target if it ships one, or cached system PDBs),
// and export-table names otherwise. Degrades gracefully (resolve() returns false)
// so callers fall back to their own export/heuristic naming.
//
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace ds {

// DbgHelp does not have a per-session "offline" switch: passing a null search
// path lets environment variables opt the process into a symbol server.  Keep an
// explicit, local-only search path unless the analyst deliberately enables the
// network tier.
struct SymbolResolverOptions {
    bool        networkEnabled = false;
    std::string cacheDirectory;
    std::string serverUrl = "https://msdl.microsoft.com/download/symbols";
    bool        collectSourceLines = true;
    bool        collectTypes = true;
    bool        collectLocals = true;
};

struct SymbolSourceLine {
    std::string file;
    uint32_t    line = 0;
    uint32_t    displacement = 0;
};

enum class SymbolLocalStorage : uint8_t {
    Unknown, Register, RegisterRelative, FrameRelative, Address, Constant
};
enum class SymbolLocalScope : uint8_t { Unknown, QueryPoint, Range };

struct SymbolLocal {
    std::string name;
    std::string type;
    std::string location;
    bool        parameter = false;
    // Provider facts, never parsed from the presentation-only location text.
    // Register numbers use the PDB/CodeView namespace, not debugger enum ids.
    SymbolLocalStorage storage = SymbolLocalStorage::Unknown;
    uint32_t registerId = 0;
    int64_t displacement = 0;
    uint64_t address = 0;
    uint64_t constantValue = 0;
    uint32_t widthBits = 0;
    bool widthValid = false;
    // SymSetContext/SymEnumSymbols establishes visibility at the queried PC;
    // it does not establish an optimized local's whole-function live range.
    SymbolLocalScope scope = SymbolLocalScope::Unknown;
    uint64_t scopeStart = 0;
    uint64_t scopeEnd = 0; // exclusive, only meaningful for Range
};

inline bool SymbolLocalInScope(const SymbolLocal& local, uint64_t address) {
    if (local.scope == SymbolLocalScope::QueryPoint) return address == local.scopeStart;
    return local.scope == SymbolLocalScope::Range &&
           local.scopeEnd > local.scopeStart &&
           address >= local.scopeStart && address < local.scopeEnd;
}

struct SymbolRecord {
    bool                    found = false;
    uint64_t                queryAddress = 0;
    uint64_t                symbolAddress = 0;
    uint64_t                displacement = 0;
    std::string             name;
    SymbolSourceLine        source;
    std::string             prototype;
    std::vector<SymbolLocal> locals;
};

// One exact static-image typed function or public function label returned by
// DbgHelp enumeration. `publicSymbol` distinguishes a public label from a typed
// function record when aliases share an address; consumers may still use either
// as an authoritative display name. Names are compact display labels, never raw
// linker spellings.
struct SymbolFunctionRecord {
    uint64_t    address = 0;
    uint64_t    size = 0;
    std::string name;
    bool        publicSymbol = false;
};

struct SymbolFunctionCatalog {
    uint64_t generation = 0; // stamped by SymbolService when the result is published
    std::vector<SymbolFunctionRecord> functions;
    bool truncated = false;
};

// Pure policy helper used by tests and diagnostics. Offline options never emit
// an SRV component, so _NT_SYMBOL_PATH cannot silently opt the app into network.
std::string BuildSymbolSearchPath(const SymbolResolverOptions& options,
                                  const std::string& binaryPath = {});

class SymbolResolver {
public:
    ~SymbolResolver();

    // Must be set before binding a session. Changing it resets the current
    // session so DbgHelp never carries a previous network search path forward.
    void configure(SymbolResolverOptions options);

    // Bind to the live debuggee via its process handle (re-binds if it changed).
    bool useLive(void* hProcess);
    // Bind to a loaded binary file (static / not-attached) at the given image base.
    bool useBinary(const std::string& path, uint64_t imageBase);
    void reset();

    // Live mode: register the module covering an address so its symbols can load.
    void ensureModule(uint64_t base, uint64_t size, const std::string& imagePath);

    // Resolve addr -> undecorated symbol name (+ displacement). false if none.
    bool resolve(uint64_t addr, std::string& nameOut, uint64_t& dispOut);

    // Rich form used by the asynchronous SymbolService. Source/type/local
    // discovery is bounded and best-effort; `found` still means the symbol name
    // itself resolved even when optional PDB records were unavailable.
    bool resolveDetailed(uint64_t addr, SymbolRecord& recordOut);

    // Reverse lookup: resolve a symbol name -> address via DbgHelp (PDB/exports).
    // false if not found. Used by the "go to name" box as an extra source.
    bool addressOf(const std::string& name, uint64_t& addrOut);

    // Enumerate exact typed-function/public-function records for the currently
    // bound static binary. DbgHelp and the cancellation callback are both
    // invoked only by SymbolService's worker. Count and retained-byte limits
    // are enforced while SymEnumSymbols runs, before a large PDB can accumulate.
    bool enumerateStaticFunctions(size_t maxCount, size_t maxBytes,
                                  const std::function<bool()>& cancelled,
                                  SymbolFunctionCatalog& catalogOut);

private:
    void*                 h_ = nullptr;
    bool                  inited_ = false;
    bool                  live_ = false;
    std::string           binaryPath_;
    uint64_t              binaryImageBase_ = 0;  // caller-requested static base
    uint64_t              binaryModuleBase_ = 0; // exact SymLoadModuleEx result
    std::vector<uint64_t> loaded_;   // module bases registered in live mode
    SymbolResolverOptions options_;
};

} // namespace ds
