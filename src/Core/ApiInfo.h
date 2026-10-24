#pragma once
//
// ApiInfo.h
// One-line behavioral descriptions for common imported APIs, shared by the
// listing's inline comments (BinaryViewTab) and the per-function annotation
// engine (FuncAnnotate). General descriptions remain bounded heuristics, but
// networking is classified only through the exact DLL-aware catalog: names such
// as USER32!SendMessageW and KERNEL32!ConnectNamedPipeW are not socket evidence.
//
#include "NetworkApiCatalog.h"

#include <cctype>
#include <string>
#include <string_view>

namespace ds {

// One-line purpose for a (possibly "dll.func"-qualified) API name. "" when unknown.
inline std::string ApiPurpose(const std::string& dllDotFunc) {
    size_t separator = dllDotFunc.rfind('!');
    if (separator == std::string::npos) separator = dllDotFunc.rfind('.');
    std::string_view module;
    std::string_view symbol = dllDotFunc;
    if (separator != std::string::npos && separator != 0 &&
        separator + 1 < dllDotFunc.size()) {
        module = std::string_view(dllDotFunc).substr(0, separator);
        symbol = std::string_view(dllDotFunc).substr(separator + 1);
    }
    if (const auto network = LookupNetworkApi(module, symbol)) {
        switch (network->family) {
        case NetworkApiFamily::Winsock: return "network socket I/O";
        case NetworkApiFamily::DnsApi:  return "resolve a network host name";
        case NetworkApiFamily::WinHttp:
        case NetworkApiFamily::WinInet:
        case NetworkApiFamily::UrlMon:  return "HTTP / internet I/O";
        }
    }

    std::string fn(symbol);
    for (char& c : fn) c = (char)std::tolower((unsigned char)c);
    auto has = [&](const char* k) { return fn.find(k) != std::string::npos; };

    // Resolved CRT and standard-library labels are useful even when they are
    // not PE imports (for example, an adjacent PDB can name an instantiated
    // iostream function).  Keep these matches substantially narrower than the
    // general API hints below: C functions must have an exact basename, while
    // C++ functions must retain their std:: scope and exact member/operator.
    auto exactCrtName = [&](std::string_view expected) {
        std::string_view candidate(fn);
        constexpr std::string_view thunkPrefix = "import thunk for ";
        if (candidate.starts_with(thunkPrefix)) candidate.remove_prefix(thunkPrefix.size());
        if (candidate.starts_with("__imp_")) candidate.remove_prefix(6);
        if (candidate.size() > 1 && candidate.front() == '_') candidate.remove_prefix(1);
        return candidate == expected ||
               (candidate.size() > expected.size() && candidate.starts_with(expected) &&
                candidate[expected.size()] == '(');
    };
    auto qualifiedCallable = [&](std::string_view qualified) {
        size_t at = fn.find(qualified);
        while (at != std::string::npos) {
            const bool cleanStart = at == 0 ||
                (!std::isalnum((unsigned char)fn[at - 1]) && fn[at - 1] != '_' && fn[at - 1] != ':');
            const size_t end = at + qualified.size();
            const bool cleanEnd = end == fn.size() || fn[end] == '<' || fn[end] == '(' ||
                                  std::isspace((unsigned char)fn[end]);
            if (cleanStart && cleanEnd) return true;
            at = fn.find(qualified, at + 1);
        }
        return false;
    };
    auto qualifiedMember = [&](std::string_view qualifiedType, std::string_view member) {
        size_t at = fn.find(qualifiedType);
        while (at != std::string::npos) {
            const bool cleanStart = at == 0 ||
                (!std::isalnum((unsigned char)fn[at - 1]) && fn[at - 1] != '_' && fn[at - 1] != ':');
            size_t memberAt = at + qualifiedType.size();
            if (cleanStart && memberAt < fn.size() && fn[memberAt] == '<') {
                size_t depth = 0;
                for (; memberAt < fn.size(); ++memberAt) {
                    if (fn[memberAt] == '<') {
                        ++depth;
                    } else if (fn[memberAt] == '>' && depth && --depth == 0) {
                        ++memberAt;
                        break;
                    }
                }
            }
            while (memberAt < fn.size() && std::isspace((unsigned char)fn[memberAt]))
                ++memberAt;
            const size_t memberEnd = memberAt + member.size();
            const bool cleanMemberEnd = memberEnd == fn.size() ||
                (memberEnd < fn.size() &&
                 (fn[memberEnd] == '<' || fn[memberEnd] == '(' ||
                  std::isspace((unsigned char)fn[memberEnd])));
            if (cleanStart && memberEnd <= fn.size() && cleanMemberEnd &&
                std::string_view(fn).substr(memberAt, member.size()) == member)
                return true;
            at = fn.find(qualifiedType, at + 1);
        }
        return false;
    };

    if (exactCrtName("strtod") || exactCrtName("strtof"))
        return "parse text as a floating-point number";
    if (exactCrtName("strtol"))  return "parse text as an integer";
    if (exactCrtName("isspace")) return "test whether a character is whitespace";

    if (qualifiedMember("std::basic_istream", "::operator>>") ||
        qualifiedCallable("std::operator>>"))
        return "extract formatted input from a C++ stream";
    if (qualifiedCallable("std::ios_base::operator!") ||
        qualifiedMember("std::basic_ios", "::operator!"))
        return "test whether a C++ stream operation failed";
    if (qualifiedCallable("std::ws"))
        return "skip leading whitespace in a C++ input stream";
    if (qualifiedCallable("std::ios_base::eof"))
        return "test whether a C++ stream reached end of input";
    if (qualifiedCallable("std::getline") ||
        qualifiedMember("std::basic_istream", "::getline"))
        return "read one line from a C++ input stream";
    if (qualifiedMember("std::basic_ostream", "::operator<<") ||
        qualifiedCallable("std::operator<<"))
        return "write formatted output to a C++ stream";

    if (has("createfile"))        return "open / create a file or device";
    if (has("readfile"))          return "read from a file/handle";
    if (has("writefile"))         return "write to a file/handle";
    if (has("createprocess") || has("winexec") || has("shellexecute")) return "spawn a process";
    if (has("virtualalloc"))      return "allocate memory (often RWX)";
    if (has("virtualprotect"))    return "change memory protection";
    if (has("writeprocessmemory"))return "write another process's memory";
    if (has("readprocessmemory")) return "read another process's memory";
    if (has("createremotethread") || has("ntcreatethreadex")) return "start a thread in another process";
    if (has("queueuserapc"))      return "queue an APC (injection)";
    if (has("loadlibrary"))       return "load a DLL at runtime";
    if (has("getprocaddress"))    return "resolve an export by name";
    if (has("getmodulehandle"))   return "get a loaded module base";
    if (has("isdebuggerpresent") || has("checkremotedebugger")) return "anti-debug check";
    if (has("ntqueryinformationprocess")) return "query process info (often anti-debug)";
    if (has("setwindowshookex"))  return "install a hook (injection)";
    if (has("regsetvalue") || has("regcreatekey")) return "write the registry (persistence?)";
    if (has("regopenkey") || has("regqueryvalue")) return "read the registry";
    if (has("createservice"))     return "install a service (persistence)";
    if (has("crypt") || has("bcrypt"))   return "cryptography";
    if (has("messagebox"))        return "show a message box";
    if (has("exitprocess") || has("terminateprocess")) return "terminate the process";
    if (has("getprocessheap") || has("heapalloc")) return "heap allocation";
    if (has("sleep"))             return "delay execution";
    if (has("gettickcount") || has("queryperformancecounter") || has("timegettime")) return "read a timer (timing/anti-debug)";
    if (has("createmutex"))       return "create a mutex (single-instance?)";
    // String / input / UI APIs the annotation engine reasons about.
    if (has("strcmp") || has("stricmp") || has("memcmp") || has("wcscmp") || has("comparestring")) return "compare strings/memory";
    if (has("strcpy") || has("strncpy") || has("wcscpy") || has("lstrcpy")) return "copy a string";
    if (has("strlen") || has("wcslen") || has("lstrlen")) return "string length";
    if (has("readconsole") || has("getchar") || has("_getch") || has("scanf") || (has("gets") && !has("getsystem"))) return "read user input";
    if (has("getwindowtext") || has("getdlgitemtext")) return "read text from a UI control";
    if (has("getasynckeystate") || has("getkeystate") || has("getkeyboardstate")) return "poll keyboard state (input handler?)";
    if (has("getcursorpos") || has("setcursorpos")) return "mouse cursor position (input?)";
    if (has("peekmessage") || has("getmessage") || has("dispatchmessage")) return "Windows message pump";
    if (has("settimer"))          return "register a periodic timer callback";
    if (has("createthread"))      return "start a thread";
    if (has("registerclass"))     return "register a window class (WndProc callback)";
    if (has("getenvironmentvariable")) return "read an environment variable";
    if (has("getcommandline"))    return "read the command line";
    if (has("findfirstfile") || has("findnextfile")) return "enumerate files";
    if (has("getmodulefilename")) return "get a module's path";
    if (has("rand") && fn.size() <= 6) return "pseudo-random number";   // rand / srand
    return std::string();
}

} // namespace ds
