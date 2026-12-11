//
// function_namer_test.cpp
// Off-target unit test for the PURE part of the heuristic function namer
// (src/Core/FunctionNamer.cpp): GuessFromEvidence() and ToSnakeIdentifier().
// These take a small FuncEvidence struct (no disassembler) so they test cleanly.
//
// Build & run (Windows, from project root, in a VS dev shell):
//   cl /std:c++20 /EHsc /I src tests\function_namer_test.cpp src\Core\FunctionNamer.cpp src\Core\BinaryFile.cpp
//   .\function_namer_test.exe
//
#include "Core/FunctionNamer.h"
#include "Core/FunctionNamePresentation.h"

#include <cstdio>
#include <string>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)
#define CHECK_EQ(a, b) do { auto _a = (a); auto _b = (b); if (!(_a == _b)) { \
    std::printf("FAIL %s:%d  %s == %s   got \"%s\" want \"%s\"\n", \
        __FILE__, __LINE__, #a, #b, std::string(_a).c_str(), std::string(_b).c_str()); ++g_fail; } } while (0)

// Build evidence whose only signal is the set of called APIs.
static FuncEvidence apis(std::vector<std::string> a, int instr = 30, int calls = 3) {
    FuncEvidence e; e.apis = std::move(a); e.instrCount = instr; e.callCount = calls; return e;
}

static FuncEvidence numericTextPredicate() {
    FuncEvidence e = apis({"strtod", "isspace"}, /*instr*/42, /*calls*/2);
    e.apiCallSequence = {"strtod", "isspace"};
    NumericTextPredicateEvidence proof;
    proof.parserApi = "strtod";
    proof.whitespaceApi = "isspace";
    proof.rejectsNoConversion = true;
    proof.whitespaceConsumesParsedTail = true;
    proof.advancesParsedTail = true;
    proof.validatesTerminator = true;
    proof.materializesBooleanResult = true;
    proof.complete = true;
    e.numericTextPredicates.push_back(std::move(proof));
    return e;
}

int main() {
    // ---- ToSnakeIdentifier ------------------------------------------------
    CHECK_EQ(ToSnakeIdentifier("CreateFileW"),  "create_file");
    CHECK_EQ(ToSnakeIdentifier("ReadFile"),     "read_file");
    CHECK_EQ(ToSnakeIdentifier("GetTickCount"), "get_tick_count");
    CHECK_EQ(ToSnakeIdentifier("GetProcAddress"), "get_proc_address");
    CHECK_EQ(ToSnakeIdentifier("RtlZeroMemory"), "rtl_zero_memory");
    CHECK_EQ(ToSnakeIdentifier("_malloc"),      "malloc");
    CHECK_EQ(ToSnakeIdentifier("VirtualAllocEx"), "virtual_alloc_ex");
    CHECK_EQ(ToSnakeIdentifier("KERNEL32.CreateFileW"), "create_file");
    CHECK_EQ(ToSnakeIdentifier("__imp_CreateFileW@16"), "create_file");
    CHECK_EQ(ToSnakeIdentifier("__imp__CreateFileW@16"), "create_file");
    CHECK_EQ(ToSnakeIdentifier("@CreateFileW@16"), "create_file");
    CHECK_EQ(ToSnakeIdentifier("__imp_@CreateFileW@16"), "create_file");
    CHECK_EQ(ToSnakeIdentifier("operator new"), "operator_new");
    CHECK_EQ(ToSnakeIdentifier("123Api"), "fn_123_api");
    CHECK(ToSnakeIdentifier("#12").empty());

    // ---- analyst-facing function-name presentation -----------------------
    // The prose is name-derived only; ambiguous/non-predicate names remain
    // silent rather than claiming decoded behavior that was not proved.
    {
        auto p = PresentFunctionName("isNumber");
        CHECK_EQ(p.searchAlias, "is_number");
        CHECK_EQ(p.intent, "checks whether input is a number");
    }
    CHECK_EQ(FunctionNameSearchAlias("demo::isNumber(std::string_view)"), "is_number");
    CHECK_EQ(FunctionNameIntent("demo::is_number"), "checks whether input is a number");
    CHECK_EQ(FunctionNameSearchAlias("bool demo::Parser<unsigned int>::isNumber(char)"),
             "is_number");
    CHECK_EQ(FunctionNameSearchAlias("tester.exe!demo::isNumber+0x2a"), "is_number");
    CHECK_EQ(FunctionNameSearchAlias("isNumber<int>"), "is_number");
    CHECK_EQ(FunctionNameIntent("isValid"), "checks whether input is valid");
    CHECK_EQ(FunctionNameIntent("isValidNumber"), "checks whether input is a valid number");
    CHECK_EQ(FunctionNameIntent("isNotNumber"), "checks whether input is not a number");
    CHECK_EQ(FunctionNameIntent("hasDigit"), "checks whether input has a digit");
    CHECK_EQ(FunctionNameIntent("canRetry"), "checks whether input can retry");
    CHECK_EQ(FunctionNameIntent("startsWithDigit"), "checks whether input starts with a digit");
    CHECK(FunctionNameIntent("is_number_1").empty());
    CHECK_EQ(FunctionNameSearchAlias("parseURLValue"), "parse_url_value");
    CHECK(FunctionNameIntent("parseNumber").empty());

    // Generated names, imported-library spellings, C++ operators and compiler
    // artifacts must not become searchable semantic aliases or intent claims.
    for (const char* refused : {
             "sub_140001000", "loc_401000", "FUN_00401000", "nullsub_3",
             "j_IsDebuggerPresent", "__imp_isNumber", "KERNEL32.dll!IsDebuggerPresent",
             "demo::operator bool()", "demo::operator==(int)",
             "std::is_integral<int>", "`anonymous namespace'::isNumber",
             "demo::isNumber+worker", "??_C@_0M@compiler" }) {
        auto p = PresentFunctionName(refused);
        CHECK(p.searchAlias.empty());
        CHECK(p.intent.empty());
    }

    // A snake_case query can be handed to an exact symbol lookup without a
    // whole-function scan. Candidate count is fixed and duplicates are removed.
    CHECK_EQ(CamelFunctionNameAlias("is_number"), "isNumber");
    CHECK_EQ(CamelFunctionNameAlias("is_number", true), "IsNumber");
    {
        const auto aliases = FunctionNameLookupAliases("is_number");
        CHECK(aliases.size() == 3);
        CHECK_EQ(aliases[0], "is_number");
        CHECK_EQ(aliases[1], "isNumber");
        CHECK_EQ(aliases[2], "IsNumber");
    }
    {
        const auto aliases = FunctionNameLookupAliases("number");
        CHECK(aliases.size() == 2);
        CHECK_EQ(aliases[0], "number");
        CHECK_EQ(aliases[1], "Number");
    }
    for (const char* refused : {
             "isNumber", "_is_number", "is__number", "is-number", "sub_140001000" }) {
        CHECK(CamelFunctionNameAlias(refused).empty());
        CHECK(FunctionNameLookupAliases(refused).empty());
    }

    // ---- entry / thunk / stubs (highest priority) -------------------------
    { FuncEvidence e; e.isEntry = true; e.apis = {"ExitProcess"};
      CHECK_EQ(GuessFromEvidence(e).name, "start"); }
    { FuncEvidence e; e.isThunk = true; e.thunkApi = "CreateFileW";
      auto g = GuessFromEvidence(e); CHECK_EQ(g.name, "j_CreateFileW"); CHECK(g.guessed); }
    { FuncEvidence e; e.isThunk = true; e.thunkApi = "__imp_CreateFileW@16";
      CHECK_EQ(GuessFromEvidence(e).name, "j_CreateFileW"); }
    for (const char* decorated : {
             "__imp__CreateFileW@16", "@CreateFileW@16", "__imp_@CreateFileW@16" }) {
        FuncEvidence e; e.isThunk = true; e.thunkApi = decorated;
        CHECK_EQ(GuessFromEvidence(e).name, "j_CreateFileW");
    }
    { FuncEvidence e; e.isThunk = true; e.thunkApi = "#12";
      CHECK(!GuessFromEvidence(e).guessed); }
    { FuncEvidence e; e.isThunk = true; e.thunkApi = "";   // jmp to a local sub -> no guess
      CHECK(!GuessFromEvidence(e).guessed); }
    { FuncEvidence e; e.retOnly = true; e.callCount = 0; e.instrCount = 1;
      CHECK_EQ(GuessFromEvidence(e).name, "nullsub"); }
    { FuncEvidence e; e.retZero = true; e.callCount = 0; e.instrCount = 2;
      CHECK_EQ(GuessFromEvidence(e).name, "ret_zero"); }

    // Bare scalar checks have exact storage-oriented names. In particular,
    // equals-one and nonzero are different predicates, and no Boolean type or
    // Zen-ball meaning follows from seeing the constants 0/1.
    {
        FuncEvidence e; e.instrCount = 4;
        e.scalarFunction = {ScalarFunctionKind::IsOne, "field_1c", "[rcx+0x1c]", 32, 0x401000, true};
        auto guess = GuessFromEvidence(e);
        CHECK_EQ(guess.name, "is_field_1c_one");
        CHECK(guess.reason.find("32-bit [rcx+0x1c] == 1") != std::string::npos);
        CHECK(guess.reason.find("returns 0 otherwise") != std::string::npos);
        CHECK(guess.reason.find("application meaning remains unknown") != std::string::npos);
        CHECK(guess.name.find("zen") == std::string::npos);
        CHECK(guess.evidence.observations.size() == 1);
        if (!guess.evidence.observations.empty()) {
            CHECK(guess.evidence.observations[0].kind == NameEvidenceKind::ScalarOperation);
            CHECK(!guess.evidence.observations[0].instructionVAValid);
        }
        e.scalarFunction.kind = ScalarFunctionKind::IsNonzero;
        CHECK_EQ(GuessFromEvidence(e).name, "is_field_1c_nonzero");
        e.scalarFunction.kind = ScalarFunctionKind::IsNotOne;
        CHECK_EQ(GuessFromEvidence(e).name, "is_field_1c_not_one");
        e.scalarFunction.kind = ScalarFunctionKind::IsZero;
        CHECK_EQ(GuessFromEvidence(e).name, "is_field_1c_zero");
        e.scalarFunction.kind = ScalarFunctionKind::Getter;
        CHECK_EQ(GuessFromEvidence(e).name, "read_field_1c");
        e.scalarFunction.kind = ScalarFunctionKind::SetOne;
        CHECK_EQ(GuessFromEvidence(e).name, "write_field_1c_one");
        e.scalarFunction.kind = ScalarFunctionKind::SetZero;
        CHECK_EQ(GuessFromEvidence(e).name, "write_field_1c_zero");
        e.bodySampled = true; CHECK(!GuessFromEvidence(e).guessed);
        e.bodySampled = false; e.callCount = 1; CHECK(!GuessFromEvidence(e).guessed);
        e.callCount = 0; e.scalarFunction.complete = false; CHECK(!GuessFromEvidence(e).guessed);
        e.scalarFunction.complete = true; e.scalarFunction.widthBits = 0; CHECK(!GuessFromEvidence(e).guessed);
        e.scalarFunction.widthBits = 32; e.strings = {"IsZenBall"};
        CHECK_EQ(GuessFromEvidence(e).name, "IsZenBall"); // real identifier evidence keeps priority
        e.strings = {"zen ball"};
        CHECK_EQ(GuessFromEvidence(e).name, "write_field_1c_zero"); // nearby text is not an exact field binding
        e.behaviors.push_back({"clear_verified_counter", "exact analyst-bound field write", true, true});
        CHECK_EQ(GuessFromEvidence(e).name, "clear_verified_counter"); // grounded field behavior retains priority
    }

    // ---- numeric-text predicates -----------------------------------------
    // API names alone are not enough: all proof belongs to one exact parser
    // call, including the end-pointer checks, whitespace loop, terminator test,
    // and canonical Boolean return.
    {
        FuncEvidence e = numericTextPredicate();
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed);
        CHECK_EQ(g.name, "is_number");
        CHECK(g.reason.find("strtod") != std::string::npos);
        CHECK(g.reason.find("isspace") != std::string::npos);
    }
    {
        FuncEvidence e = numericTextPredicate();
        e.bodySampled = true;
        CHECK(GuessFromEvidence(e).name != "is_number");
    }
    {
        using ProofFlag = bool NumericTextPredicateEvidence::*;
        const ProofFlag required[] = {
            &NumericTextPredicateEvidence::rejectsNoConversion,
            &NumericTextPredicateEvidence::whitespaceConsumesParsedTail,
            &NumericTextPredicateEvidence::advancesParsedTail,
            &NumericTextPredicateEvidence::validatesTerminator,
            &NumericTextPredicateEvidence::materializesBooleanResult,
            &NumericTextPredicateEvidence::complete,
        };
        for (ProofFlag missing : required) {
            FuncEvidence e = numericTextPredicate();
            e.numericTextPredicates.front().*missing = false;
            CHECK(GuessFromEvidence(e).name != "is_number");
        }
    }
    {
        FuncEvidence e = numericTextPredicate();
        e.numericTextPredicates.front().parserApi.clear();
        CHECK(GuessFromEvidence(e).name != "is_number");
        e = numericTextPredicate();
        e.numericTextPredicates.front().whitespaceApi.clear();
        CHECK(GuessFromEvidence(e).name != "is_number");
    }
    {
        FuncEvidence e = numericTextPredicate();
        e.apis = {"VendorStrtodFake", "VendorIsspaceFake"};
        e.apiCallSequence = e.apis;
        e.numericTextPredicates.front().parserApi = e.apis[0];
        e.numericTextPredicates.front().whitespaceApi = e.apis[1];
        CHECK(GuessFromEvidence(e).name != "is_number");
    }
    {
        FuncEvidence e = numericTextPredicate();
        e.apis.push_back("puts");
        e.apiCallSequence.push_back("puts");
        ++e.callCount;
        CHECK(GuessFromEvidence(e).name != "is_number");
    }
    {
        FuncEvidence e = numericTextPredicate();
        NumericTextPredicateEvidence second = e.numericTextPredicates.front();
        second.parserApi = "strtol";
        e.numericTextPredicates.push_back(std::move(second));
        e.apis.push_back("strtol");
        e.apiCallSequence.push_back("strtol");
        ++e.callCount;
        CHECK(GuessFromEvidence(e).name != "is_number");
    }

    // ---- semantic names from API sets -------------------------------------
    CHECK_EQ(GuessFromEvidence(apis({"CreateFileW","ReadFile","CloseHandle"})).name,  "read_file");
    CHECK_EQ(GuessFromEvidence(apis({"CreateFileW","WriteFile","CloseHandle"})).name, "write_file");
    CHECK_EQ(GuessFromEvidence(apis({"CreateFileW","CloseHandle"})).name,             "open_file");
    CHECK_EQ(GuessFromEvidence(apis({"DeleteFileW"})).name,                           "delete_file");
    CHECK_EQ(GuessFromEvidence(apis({"RegOpenKeyExW","RegQueryValueExW"})).name,      "read_registry");
    CHECK_EQ(GuessFromEvidence(apis({"RegCreateKeyExW","RegSetValueExW"})).name,      "write_registry");
    CHECK_EQ(GuessFromEvidence(apis({"socket","connect","send"})).name,              "net_send");
    CHECK_EQ(GuessFromEvidence(apis({"socket","connect","recv"})).name,              "net_recv");
    CHECK_EQ(GuessFromEvidence(apis({"WSAStartup","socket","bind","listen"})).name,  "socket_setup");
    CHECK_EQ(GuessFromEvidence(apis({"VirtualAllocEx","WriteProcessMemory","CreateRemoteThread"})).name, "inject_code");
    CHECK_EQ(GuessFromEvidence(apis({"CreateRemoteThread"})).name,                    "inject_thread");
    CHECK_EQ(GuessFromEvidence(apis({"VirtualAlloc","VirtualProtect"})).name,         "allocate_protected_memory");
    CHECK_EQ(GuessFromEvidence(apis({"CreateProcessW"})).name,                        "launch_process");
    CHECK_EQ(GuessFromEvidence(apis({"LoadLibraryA","GetProcAddress"})).name,         "resolve_imports");
    CHECK_EQ(GuessFromEvidence(apis({"CryptEncrypt"})).name,                          "encrypt_data");
    CHECK_EQ(GuessFromEvidence(apis({"URLDownloadToFileW"})).name,                    "download_file");
    CHECK_EQ(GuessFromEvidence(apis({"IsDebuggerPresent"})).name,                     "check_debugger");
    CHECK_EQ(GuessFromEvidence(apis({"ExitProcess"})).name,                           "exit_process");

    // Generic classification uses exact, normalized API families too. Preserve
    // recognized Win32 variants/CRT decorations without guessing vendor exports
    // merely because their names contain an operation's spelling.
    for (const char* name : {"MyReadFile", "ReadFileFake", "VirtualAllocLog",
             "CreateProcessData", "strcmpIgnoreSuffix", "MyCryptHashDataHelper",
             "RegOpenKeyExWrapper", "SendMessageW", "ConnectNamedPipe",
             "Get_Proc_Address", "memcpy_checked_by_vendor"}) {
        CHECK(!GuessFromEvidence(apis({name}, 80, 1)).guessed);
    }
    CHECK_EQ(GuessFromEvidence(apis({"vendor.ReadFileFake"}, 8, 1)).name, "read_file_fake");
    CHECK_EQ(GuessFromEvidence(apis({"WS2_32.__imp__send@16"})).name, "net_send");
    CHECK_EQ(GuessFromEvidence(apis({"kernel32.dll!__imp__ReadFile@20"})).name, "read_file");
    CHECK_EQ(GuessFromEvidence(apis({"__imp__snprintf_s"})).name, "format_string");
    CHECK_EQ(GuessFromEvidence(apis({"ReadFileEx", "WriteFileGather"})).name, "read_write_file");
    CHECK_EQ(GuessFromEvidence(apis({"ntdll.NtReadFile", "ntdll.NtWriteFile"})).name, "read_write_file");
    CHECK_EQ(GuessFromEvidence(apis({"RegQueryValueExW", "RegSetValueExW"})).name, "read_write_registry");
    CHECK_EQ(GuessFromEvidence(apis({"CreateToolhelp32Snapshot", "Module32FirstW"})).name, "enumerate_modules");
    CHECK_EQ(GuessFromEvidence(apis({"CreateToolhelp32Snapshot", "Thread32First"})).name, "enumerate_threads");
    CHECK_EQ(GuessFromEvidence(apis({"CreateToolhelp32Snapshot"})).name, "create_system_snapshot");
    CHECK_EQ(GuessFromEvidence(apis({"OpenProcessToken"})).name, "open_access_token");
    CHECK_EQ(GuessFromEvidence(apis({"CreateFileMappingW", "MapViewOfFile"})).name, "map_memory");
    CHECK_EQ(GuessFromEvidence(apis({"read", "write"})).name, "read_write_descriptor");
    CHECK_EQ(GuessFromEvidence(apis({"pread64"})).name, "read_descriptor");
    CHECK_EQ(GuessFromEvidence(apis({"pwritev"})).name, "write_descriptor");
    CHECK_EQ(GuessFromEvidence(apis({"dlopen", "dlsym"})).name, "resolve_imports");
    CHECK_EQ(GuessFromEvidence(apis({"printf"})).name, "print_output");
    CHECK_EQ(GuessFromEvidence(apis({"mmap"})).name, "map_memory");
    CHECK_EQ(GuessFromEvidence(apis({"EVP_DigestUpdate"})).name, "hash_data");

    // Exact protocol operations give a useful stage-specific name. Status and
    // header APIs stay distinct from payload reads; WinINet/libcurl alone do
    // not establish HTTP because both also support other protocols.
    CHECK_EQ(GuessFromEvidence(apis({"WinHttpSendRequest"})).name, "send_http_request");
    CHECK_EQ(GuessFromEvidence(apis({"winhttp.dll!__imp__WinHttpReadData@16"})).name, "read_http_response");
    CHECK_EQ(GuessFromEvidence(apis({"WinHttpWriteData"})).name, "write_http_request_body");
    CHECK_EQ(GuessFromEvidence(apis({"WinHttpReceiveResponse"})).name, "receive_http_response");
    CHECK_EQ(GuessFromEvidence(apis({"WinHttpQueryHeaders"})).name, "query_http_headers");
    CHECK_EQ(GuessFromEvidence(apis({"HttpQueryInfoW"})).name, "query_http_headers");
    CHECK_EQ(GuessFromEvidence(apis({"WinHttpSendRequest", "WinHttpQueryHeaders"})).name, "send_http_request");
    CHECK_EQ(GuessFromEvidence(apis({"WinHttpOpenRequest", "WinHttpAddRequestHeaders"})).name, "build_http_request");
    CHECK_EQ(GuessFromEvidence(apis({"HttpAddRequestHeadersA"})).name, "configure_http_request_headers");
    CHECK_EQ(GuessFromEvidence(apis({"WinHttpSetCredentials"})).name, "set_http_credentials");
    CHECK_EQ(GuessFromEvidence(apis({"WinHttpConnect"})).name, "open_http_connection");
    CHECK_EQ(GuessFromEvidence(apis({"WinHttpOpen"})).name, "open_http_session");
    {
        FuncEvidence e = apis({"WinHttpSendRequest", "WinHttpReadData"}, 24, 2);
        const auto guess = GuessFromEvidence(e);
        CHECK_EQ(guess.name, "http_request_response_candidate");
        CHECK(guess.evidence.confidence == NameConfidence::Low);
        CHECK(guess.reason.find("shared handles") != std::string::npos);
        CHECK(guess.reason.find("unproven") != std::string::npos);
        CHECK(guess.reason.find("JSON") == std::string::npos);
        e.bodySampled = true;
        CHECK_EQ(GuessFromEvidence(e).name, "http_io");
        e.bodySampled = false; e.evidenceTruncated = true;
        CHECK_EQ(GuessFromEvidence(e).name, "http_io");
    }
    CHECK_EQ(GuessFromEvidence(apis({"InternetReadFile"})).name, "read_internet_data");
    CHECK_EQ(GuessFromEvidence(apis({"InternetWriteFile"})).name, "write_internet_data");
    CHECK_EQ(GuessFromEvidence(apis({"HttpOpenRequestW", "InternetReadFile"})).name, "read_http_response");
    CHECK_EQ(GuessFromEvidence(apis({"InternetOpenUrlA"})).name, "open_internet_url");
    CHECK_EQ(GuessFromEvidence(apis({"InternetConnectW"})).name, "open_internet_connection");
    CHECK_EQ(GuessFromEvidence(apis({"curl_easy_perform"})).name, "perform_url_transfer");

    for (const char* parser : {"cJSON_Parse", "cjson.dll!__imp__cJSON_ParseWithLength@8",
             "json_loads", "json_loadb", "json_tokener_parse_ex", "yyjson_read_opts"}) {
        CHECK_EQ(GuessFromEvidence(apis({parser})).name, "parse_json");
        FuncEvidence e = apis({"WinHttpReadData", parser}, 24, 2);
        const auto guess = GuessFromEvidence(e);
        CHECK_EQ(guess.name, "parse_json_http_response_candidate");
        CHECK(guess.guessed && guess.evidence.confidence == NameConfidence::Low);
        CHECK(guess.reason.find("shared payload") != std::string::npos);
        CHECK(guess.reason.find("unproven") != std::string::npos);
    }
    for (const char* serializer : {"cJSON_PrintUnformatted", "cJSON_PrintPreallocated",
             "json_dumps", "json_object_to_json_string_ext", "yyjson_mut_write"}) {
        CHECK_EQ(GuessFromEvidence(apis({serializer})).name, "serialize_json");
        CHECK_EQ(GuessFromEvidence(apis({serializer, "HttpSendRequestW"}, 20, 2)).name,
                 "send_json_http_request_candidate");
    }
    CHECK_EQ(GuessFromEvidence(apis({"cJSON_Parse", "cJSON_Print"})).name, "process_json");
    CHECK_EQ(GuessFromEvidence(apis({"json_load_file"})).name, "read_json_file");
    CHECK_EQ(GuessFromEvidence(apis({"json_dump_file"})).name, "write_json_file");
    CHECK_EQ(GuessFromEvidence(apis({"cJSON_AddStringToObject"})).name, "build_json");
    CHECK_EQ(GuessFromEvidence(apis({"cJSON_GetObjectItemCaseSensitive"})).name, "read_json_field");
    CHECK(!GuessFromEvidence(apis({"json_object_get"}, 80, 1)).guessed); // json-c reference retain, not field lookup
    CHECK_EQ(GuessFromEvidence(apis({"cJSON_Print", "WinHttpSendRequest", "WinHttpReadData", "cJSON_Parse"})).name,
             "json_http_exchange_candidate");

    // Wrong direction, status-only checks, file JSON and incomplete/large
    // bodies cannot become a specific JSON request/response candidate.
    CHECK_EQ(GuessFromEvidence(apis({"cJSON_Parse", "WinHttpSendRequest"})).name, "send_http_request");
    CHECK_EQ(GuessFromEvidence(apis({"cJSON_Print", "WinHttpReadData"})).name, "read_http_response");
    CHECK_EQ(GuessFromEvidence(apis({"cJSON_Parse", "WinHttpReceiveResponse"})).name, "receive_http_response");
    CHECK_EQ(GuessFromEvidence(apis({"cJSON_Parse", "WinHttpQueryHeaders"})).name, "query_http_headers");
    CHECK_EQ(GuessFromEvidence(apis({"json_load_file", "WinHttpReadData"})).name, "read_http_response");
    CHECK_EQ(GuessFromEvidence(apis({"cJSON_Parse", "json_load_file", "WinHttpReadData"})).name, "read_http_response");
    for (int incomplete = 0; incomplete < 4; ++incomplete) {
        FuncEvidence e = apis({"WinHttpReadData", "cJSON_Parse"}, 24, 2);
        if (incomplete == 0) e.bodySampled = true;
        if (incomplete == 1) e.evidenceTruncated = true;
        if (incomplete == 2) e.instrCount = 193;
        if (incomplete == 3) e.callCount = 17;
        CHECK_EQ(GuessFromEvidence(e).name, "read_http_response");
    }
    for (const char* lookalike : {"cJSON_ParseFake", "my_json_loads", "jsonloads", "json_loadsW",
             "WinHttpReadDataW", "Win_Http_Send_Request", "WinHttpSendRequestLogger",
             "json_object_to_json_string_suffix", "curl_easy_perform_worker"}) {
        CHECK(!GuessFromEvidence(apis({lookalike}, 80, 1)).guessed);
    }
    {
        FuncEvidence e = apis({"InternetGetConnectedState"}, 4, 1);
        e.connectivityResultReturned = true; e.bodySampled = true;
        CHECK(!GuessFromEvidence(e).guessed); // omitted work can invalidate a narrow wrapper
        e = {}; e.retZero = true; e.bodySampled = true;
        CHECK(!GuessFromEvidence(e).guessed);
    }

    // Connectivity predicates earn the analyst-facing WifiCheck name only when
    // the function immediately returns their result or branches on it. Merely
    // mentioning a connectivity-related API is not enough.
    {
        FuncEvidence e = apis({"InternetGetConnectedState"}, /*instr*/3, /*calls*/1);
        e.connectivityResultReturned = true;
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed); CHECK_EQ(g.name, "WifiCheck");
        CHECK(g.reason.find("InternetGetConnectedState") != std::string::npos);
        CHECK(g.reason.find("connectivity result") != std::string::npos);
    }
    {
        FuncEvidence e = apis({"InternetCheckConnectionW"}, /*instr*/6, /*calls*/1);
        e.connectivityResultChecked = true;
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed); CHECK_EQ(g.name, "WifiCheck");
        CHECK(g.reason.find("InternetCheckConnectionW") != std::string::npos);
        CHECK(g.reason.find("connectivity result") != std::string::npos);
    }
    {
        FuncEvidence e = apis({"InternetGetConnectedState"}, /*instr*/6, /*calls*/1);
        CHECK(GuessFromEvidence(e).name != "WifiCheck"); // result is never consumed
    }
    {
        FuncEvidence e = apis(
            {"InternetGetConnectedState", "CreateFileW", "ReadFile"},
            /*instr*/18, /*calls*/3);
        e.connectivityResultChecked = true;
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed);
        CHECK_EQ(g.name, "read_file"); // broader file worker, not a dedicated connectivity predicate
    }
    for (const char* decorated : {
             "__imp__InternetGetConnectedState@8",
             "@InternetGetConnectedState@8",
             "__imp_@InternetGetConnectedState@8" }) {
        FuncEvidence e = apis({decorated}, /*instr*/4, /*calls*/1);
        e.connectivityResultReturned = true;
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed);
        CHECK_EQ(g.name, "WifiCheck");
    }
    {
        FuncEvidence e = apis({"InternetGetConnectedState", "send"}, /*instr*/12, /*calls*/2);
        e.connectivityResultChecked = true;
        CHECK(GuessFromEvidence(e).name != "WifiCheck"); // transport work vetoes a predicate wrapper
    }
    {
        FuncEvidence e = apis({"WlanQueryInterface"}, /*instr*/6, /*calls*/1);
        e.connectivityResultChecked = true;
        CHECK(GuessFromEvidence(e).name != "WifiCheck"); // query class is unknown
    }
    {
        FuncEvidence e = apis({"MyInternetGetConnectedStateHelper"}, /*instr*/6, /*calls*/1);
        e.connectivityResultChecked = true;
        CHECK(GuessFromEvidence(e).name != "WifiCheck"); // API matching is exact, never substring based
    }
    {
        FuncEvidence e = apis({"InternetGetConnectedState"}, /*instr*/97, /*calls*/1);
        e.connectivityResultReturned = true;
        CHECK(GuessFromEvidence(e).name != "WifiCheck"); // bounded wrapper policy
    }
    {
        FuncEvidence e = apis({"InternetGetConnectedState"}, /*instr*/12, /*calls*/5);
        e.connectivityResultReturned = true;
        CHECK(GuessFromEvidence(e).name != "WifiCheck"); // too many calls for a predicate wrapper
    }

    // ---- contextual intent + operation names -----------------------------
    // A compound analyst-facing name requires independent subject and operation
    // evidence.  API result-use records distinguish an operation's status check
    // from a comparator/verifier result that actually controls a decision.
    {
        FuncEvidence e = apis(
            {"CryptCreateHash", "CryptHashData", "CryptGetHashParam"},
            /*instr*/36, /*calls*/3);
        e.strings = {"license key", "activation code"};
        e.apiResultUses.push_back({"CryptHashData", true, false});
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed);
        CHECK_EQ(g.name, "licenseHashing");
        CHECK(!g.reason.empty());
    }
    {
        FuncEvidence e = apis(
            {"CryptCreateHash", "CryptHashData", "CryptGetHashParam", "memcmp"},
            /*instr*/48, /*calls*/4);
        e.strings = {"license key", "invalid license"};
        e.apiResultUses.push_back({"CryptHashData", true, false}); // API success only
        e.apiResultUses.push_back({"memcmp", true, false});        // decision predicate
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed);
        CHECK_EQ(g.name, "licenseValidation");
        CHECK(!g.reason.empty());
    }
    {
        FuncEvidence e = apis(
            {"CryptCreateHash", "CryptHashData", "CryptGetHashParam", "memcmp"},
            /*instr*/42, /*calls*/4);
        e.strings = {"license key"};
        e.apiResultUses.push_back({"memcmp", false, true, false});
        CHECK_EQ(GuessFromEvidence(e).name, "licenseHashing"); // raw tri-state return is not Boolean
        e.apiResultUses.back().normalizedReturned = true;
        CHECK_EQ(GuessFromEvidence(e).name, "licenseValidation");
    }
    {
        FuncEvidence e = apis(
            {"BCryptCreateHash", "BCryptHashData", "BCryptFinishHash"},
            /*instr*/34, /*calls*/3);
        e.strings = {"password hash", "enter password"};
        e.apiResultUses.push_back({"BCryptFinishHash", true, false});
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed);
        CHECK_EQ(g.name, "passwordHashing");
    }
    {
        FuncEvidence e = apis(
            {"BCryptGenRandom", "BCryptCreateHash", "BCryptHashData", "BCryptFinishHash"},
            /*instr*/42, /*calls*/4);
        e.strings = {"password hash"};
        CHECK_EQ(GuessFromEvidence(e).name, "passwordHashing"); // RNG is compatible salt support
    }
    {
        FuncEvidence e = apis({"CryptDecrypt"}, /*instr*/20, /*calls*/1);
        e.strings = {"encrypted config", "settings.ini"};
        e.apiResultUses.push_back({"CryptDecrypt", true, false});
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed);
        CHECK_EQ(g.name, "configDecryption");
    }
    {
        FuncEvidence e = apis(
            {"EVP_DecryptInit_ex", "EVP_DecryptUpdate", "EVP_DecryptFinal_ex"},
            /*instr*/30, /*calls*/3);
        e.strings = {"encrypted config"};
        CHECK_EQ(GuessFromEvidence(e).name, "configDecryption");
    }
    {
        FuncEvidence e = apis({"RtlDecompressBuffer"}, /*instr*/22, /*calls*/1);
        e.strings = {"compressed payload"};
        e.apiResultUses.push_back({"RtlDecompressBuffer", true, false});
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed);
        CHECK_EQ(g.name, "payloadDecompression");
    }
    {
        FuncEvidence e = apis({"BCryptGenRandom"}, /*instr*/18, /*calls*/1);
        e.strings = {"authentication token"};
        e.apiResultUses.push_back({"BCryptGenRandom", true, false});
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed);
        CHECK_EQ(g.name, "tokenGeneration");
    }
    {
        FuncEvidence e = apis({"WinVerifyTrust"}, /*instr*/18, /*calls*/1);
        e.strings = {"integrity check"};
        e.apiResultUses.push_back({"WinVerifyTrust", true, false});
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed);
        CHECK_EQ(g.name, "integrityVerification");
    }

    // Compound guesses stay conservative: neither half of the evidence is
    // sufficient by itself, matching is exact, and broad/ambiguous workers
    // retain a generic mechanical name.
    {
        FuncEvidence e = apis(
            {"CryptCreateHash", "CryptHashData", "CryptGetHashParam"},
            /*instr*/30, /*calls*/3);
        CHECK_EQ(GuessFromEvidence(e).name, "hash_data"); // operation, no subject
    }
    {
        FuncEvidence e;
        e.instrCount = 16;
        e.strings = {"license key", "activation code"};
        CHECK(!GuessFromEvidence(e).guessed); // subject, no operation
    }
    {
        FuncEvidence e = apis(
            {"CryptCreateHash", "CryptHashData", "CryptGetHashParam"},
            /*instr*/32, /*calls*/3);
        e.strings = {"Software License Agreement"};
        CHECK_EQ(GuessFromEvidence(e).name, "hash_data"); // legal prose is not key material
    }
    {
        FuncEvidence e = apis({"MyCryptHashDataHelper"}, /*instr*/12, /*calls*/1);
        e.strings = {"license key"};
        auto g = GuessFromEvidence(e);
        CHECK(g.name != "licenseHashing"); // exact API catalog, never substring matching
        CHECK(g.name != "licenseValidation");
    }
    {
        FuncEvidence e = apis({"CryptHashData"}, /*instr*/14, /*calls*/1);
        e.strings = {"license key"};
        e.apiResultUses.push_back({"CryptHashData", true, false});
        CHECK_EQ(GuessFromEvidence(e).name, "hash_data"); // incomplete hash pipeline
    }
    {
        FuncEvidence e = apis({"BCryptOpenAlgorithmProvider"}, /*instr*/12, /*calls*/1);
        e.strings = {"license key"};
        CHECK(GuessFromEvidence(e).name != "licenseHashing"); // setup alone is not hashing
    }
    {
        FuncEvidence e = apis(
            {"CryptGetHashParam", "CryptHashData", "CryptCreateHash"},
            /*instr*/24, /*calls*/3);
        e.strings = {"license key"};
        CHECK_EQ(GuessFromEvidence(e).name, "hash_data"); // phases in reverse are not a workflow
    }
    {
        FuncEvidence e = apis({"EVP_DecryptInit_ex"}, /*instr*/12, /*calls*/1);
        e.strings = {"encrypted config"};
        CHECK(GuessFromEvidence(e).name != "configDecryption"); // initialization processes no data
    }
    {
        FuncEvidence e = apis({"CryptDecrypt"}, /*instr*/12, /*calls*/1);
        e.strings = {"settings.initial"};
        CHECK_EQ(GuessFromEvidence(e).name, "decrypt_data"); // .ini must be a bounded extension
    }
    {
        FuncEvidence e = apis({"BCryptGenRandom"}, /*instr*/12, /*calls*/1);
        e.strings = {"password"};
        CHECK(GuessFromEvidence(e).name != "passwordGeneration"); // RNG may only be salt
    }
    {
        FuncEvidence e = apis(
            {"CryptCreateHash", "CryptHashData", "CryptGetHashParam"},
            /*instr*/28, /*calls*/3);
        e.strings = {"license"};
        CHECK_EQ(GuessFromEvidence(e).name, "hash_data"); // bare legal/product word is ambiguous
    }
    {
        FuncEvidence e = apis({"memcmp"}, /*instr*/16, /*calls*/1);
        e.strings = {"license key", "invalid license"};
        CHECK_EQ(GuessFromEvidence(e).name, "compare_buffer"); // comparator result unchecked
    }
    {
        FuncEvidence e = apis(
            {"CryptCreateHash", "CryptHashData", "CryptGetHashParam"},
            /*instr*/34, /*calls*/3);
        e.strings = {"license key", "password hash"};
        CHECK_EQ(GuessFromEvidence(e).name, "hash_data"); // conflicting subjects
    }
    {
        FuncEvidence e = apis(
            {"CryptCreateHash", "CryptHashData", "CryptGetHashParam", "send"},
            /*instr*/60, /*calls*/4);
        e.strings = {"license key"};
        auto g = GuessFromEvidence(e);
        CHECK(g.name != "licenseHashing"); // broader network worker vetoes the narrow intent
        CHECK(g.name != "licenseValidation");
    }
    {
        FuncEvidence e = apis({"WinVerifyTrust"}, /*instr*/16, /*calls*/1);
        e.strings = {"license key"};
        e.apiResultUses.push_back({"WinVerifyTrust", true, false});
        CHECK(GuessFromEvidence(e).name != "licenseValidation"); // publisher trust is not licensing
    }

    // "SendMessageW" must NOT be mistaken for a network send.
    CHECK(GuessFromEvidence(apis({"SendMessageW"})).name != "net_send");
    // Substring matching `free` used to mislabel both as free_buffer.
    CHECK_EQ(GuessFromEvidence(apis({"FreeLibrary"}, 5, 1)).name, "free_library");
    CHECK_EQ(GuessFromEvidence(apis({"VirtualFree"}, 5, 1)).name, "virtual_free");

    // ---- single-API thin wrapper ------------------------------------------
    { auto g = GuessFromEvidence(apis({"GetTickCount"}, /*instr*/5, /*calls*/1));
      CHECK_EQ(g.name, "get_tick_count"); CHECK(g.guessed); }
    // ...but a big function with one unrecognized call is not a "wrapper".
    CHECK(!GuessFromEvidence(apis({"GetTickCount"}, /*instr*/80, /*calls*/1)).guessed);

    // ---- string-derived name (embedded identifier) ------------------------
    { FuncEvidence e; e.instrCount = 20; e.strings = {"OpenConfig"};
      auto g = GuessFromEvidence(e); CHECK_EQ(g.name, "OpenConfig"); CHECK(g.guessed); }
    { FuncEvidence e; e.instrCount = 20; e.strings = {"access_denied"};
      CHECK_EQ(GuessFromEvidence(e).name, "access_denied"); }
    { FuncEvidence e; e.instrCount = 20; e.strings = {"Pyramid"};
      CHECK(!GuessFromEvidence(e).guessed); } // TitleCase UI labels are data, not symbols.
    { FuncEvidence e; e.instrCount = 20; e.strings = {"Shield", "Rocket", "Score"};
      CHECK(!GuessFromEvidence(e).guessed); } // Applies to previously unseen labels.
    { FuncEvidence e; e.instrCount = 20; e.strings = {"ExtraLife", "FirePower"};
      CHECK(!GuessFromEvidence(e).guessed); } // Do not choose one branch's label.
    { FuncEvidence e; e.instrCount = 20; e.strings = {"OpenConfig", "OpenConfig"};
      CHECK_EQ(GuessFromEvidence(e).name, "OpenConfig"); } // Repeated same symbol is unambiguous.
    { FuncEvidence e; e.instrCount = 20; e.strings = {"password", "success", "error"};
      CHECK(!GuessFromEvidence(e).guessed); }
    { FuncEvidence e; e.instrCount = 20; e.strings = {"sub_DEADBEEF"};
      CHECK(!GuessFromEvidence(e).guessed); }
    { FuncEvidence e; e.instrCount = 20; e.strings = {"%s: error %d\n", "ok"};  // not identifier-like
      CHECK(!GuessFromEvidence(e).guessed); }

    // String-linked operation names require both a typed stored action and a
    // short, same-block reference. Stronger established evidence still wins.
    {
        FuncEvidence e; e.instrCount = 8; e.strings = {"added!"};
        CHECK(!GuessFromEvidence(e).guessed);
        e.stringActions.push_back({"added!", 0x1234, 0x1238, true, false, true});
        auto named = GuessFromEvidence(e);
        CHECK_EQ(named.name, "add_value_candidate"); CHECK(named.guessed);
        CHECK(named.reason.find("0x1234") != std::string::npos);
        CHECK(named.reason.find("unproved") != std::string::npos);
        e.stringActions[0].text = "point added!";
        CHECK_EQ(GuessFromEvidence(e).name, "add_points_candidate");
        e.stringActions[0].sameBlock = false;
        CHECK(!GuessFromEvidence(e).guessed);
        e.stringActions[0].sameBlock = true;
        e.stringActions[0].text = "point was not added!";
        CHECK(!GuessFromEvidence(e).guessed);
        e.stringActions[0].text = "added!";
        e.apis = {"ReadFile"}; e.callCount = 1;
        CHECK_EQ(GuessFromEvidence(e).name, "read_file");
        e.apis.clear(); e.strings = {"RealWorkerName"};
        CHECK_EQ(GuessFromEvidence(e).name, "RealWorkerName");
        e.strings.clear(); e.instrCount = 300;
        CHECK(!GuessFromEvidence(e).guessed);
        e.instrCount = 8;
        e.stringActions.push_back({"points removed!", 0x1240, 0x1248, false, true, true});
        CHECK(!GuessFromEvidence(e).guessed); // conflicting action messages
    }

    // ---- nothing to go on -> no guess -------------------------------------
    { FuncEvidence e; e.instrCount = 40; e.callCount = 0;
      CHECK(!GuessFromEvidence(e).guessed); }

    // Naming confidence is separate from observed facts. Pure synthesis must
    // expose useful evidence without inventing navigable addresses or coverage.
    {
        auto e = apis({"ReadFile"}, 8, 1);
        auto g = GuessFromEvidence(e);
        CHECK(g.evidence.confidence == NameConfidence::Medium);
        CHECK(g.evidence.sampledInstructionCount == 8);
        CHECK(!g.evidence.bodySampled);
        CHECK(g.evidence.observations.size() == 1);
        CHECK(g.evidence.observations[0].kind == NameEvidenceKind::ImportCall);
        CHECK(!g.evidence.observations[0].instructionVAValid);
        CHECK(!g.evidence.observations[0].relatedVAValid);
        e.bodySampled = true;
        g = GuessFromEvidence(e);
        CHECK(g.guessed); CHECK(g.evidence.bodySampled);
        CHECK(g.evidence.confidence == NameConfidence::Low);
        e.isEntry = true;
        CHECK(GuessFromEvidence(e).evidence.confidence == NameConfidence::High);
    }
    {
        FuncEvidence e; e.instrCount = 5; e.strings = {"OpenConfig"};
        CHECK(GuessFromEvidence(e).evidence.confidence == NameConfidence::Low);
        e.strings = {"an unrecognized diagnostic message"};
        const auto g = GuessFromEvidence(e);
        CHECK(!g.guessed); CHECK(g.evidence.confidence == NameConfidence::None);
        CHECK(g.evidence.observations.size() == 1);
        CHECK_EQ(g.evidence.observations[0].text, e.strings[0]);
    }
    {
        FuncEvidence e; e.instrCount = 3;
        e.observations.push_back({NameEvidenceKind::StringReference, NameConfidence::High,
            0, true, 0x1000, true, "line\nnext\r\ttab"});
        auto g = GuessFromEvidence(e);
        CHECK(g.evidence.observations[0].instructionVA == 0);
        CHECK(g.evidence.observations[0].instructionVAValid);
        CHECK_EQ(g.evidence.observations[0].text, "line\\nnext\\r\\ttab");
        CHECK(!g.evidence.evidenceTruncated);
        e.observations[0].text = std::string(2048, 'x');
        g = GuessFromEvidence(e);
        CHECK(g.evidence.evidenceTruncated);
        CHECK(g.evidence.observations[0].text.size() <= 192);
        e.observations.resize(100, e.observations[0]);
        g = GuessFromEvidence(e);
        CHECK(g.evidence.observations.size() == 32);
        CHECK(g.evidence.evidenceTruncated);
    }

    // ---- startup chain landmarks, DMA/Win32 APIs, module paths, source locations ----
    {
        FuncEvidence e; e.instrCount = 40;
        e.startupLandmark = StartupLandmarkKind::NativeMain;
        e.bodySampled = true;
        const auto g = GuessFromEvidence(e);
        CHECK(g.guessed);
        CHECK_EQ(g.name, "main");
        CHECK(g.evidence.confidence == NameConfidence::High);

        e.startupLandmark = StartupLandmarkKind::RustMain;
        CHECK_EQ(GuessFromEvidence(e).name, "rust_main");
        e.startupLandmark = StartupLandmarkKind::RustLangStart;
        CHECK_EQ(GuessFromEvidence(e).name, "rust_lang_start");
        e.startupLandmark = StartupLandmarkKind::TlsCallback;
        CHECK_EQ(GuessFromEvidence(e).name, "tls_callback");
    }
    CHECK_EQ(GuessFromEvidence(apis({"VMMDLL_MemReadEx"})).name, "dma_read_memory");
    CHECK_EQ(GuessFromEvidence(apis({"LcWrite"})).name, "dma_write_memory");
    CHECK_EQ(GuessFromEvidence(apis({"VMMDLL_PidGetFromName"})).name, "dma_find_process");
    CHECK_EQ(GuessFromEvidence(apis({"VMMDLL_Initialize"})).name, "init_dma_vmm");
    CHECK_EQ(GuessFromEvidence(apis({"VirtualQueryEx"})).name, "query_virtual_memory");
    CHECK_EQ(GuessFromEvidence(apis({"DeviceIoControl"})).name, "device_io_control");
    CHECK_EQ(GuessFromEvidence(apis({"MiniDumpWriteDump"})).name, "write_minidump");
    {
        FuncEvidence e; e.instrCount = 45;
        e.strings = {"Option::unwrap", "usize::MAX"};
        CHECK(!GuessFromEvidence(e).guessed); // stdlib/primitive panic fragments are not caller names

        e.strings = {"cheatgear::pages::unreal::target_picker"};
        const auto modGuess = GuessFromEvidence(e);
        CHECK(modGuess.guessed);
        CHECK_EQ(modGuess.name, "cheatgear_unreal_target_picker");
        CHECK(modGuess.evidence.confidence == NameConfidence::Low);

        e.strings.clear();
        e.sourceLocations.push_back({"crates/corelib/src/plugin_manager.rs", 745, 9, 0x1000, 0x2000});
        const auto locGuess = GuessFromEvidence(e);
        CHECK(locGuess.guessed);
        CHECK_EQ(locGuess.name, "corelib_plugin_manager_L745");
        CHECK(locGuess.evidence.confidence == NameConfidence::Low);
        CHECK(!locGuess.evidence.observations.empty());
        CHECK(locGuess.evidence.observations.front().kind == NameEvidenceKind::SourceLocation);

        e.sourceLocations = {{"C:\\Users\\build\\.cargo\\registry\\src\\index.crates.io-1949cf8c6b5b557f\\tiny_http-0.12.0\\src\\request.rs", 438, 5, 0, 0}};
        CHECK_EQ(GuessFromEvidence(e).name, "tiny_http_request_L438");

        e.sourceLocations = {{"/rustc/12345/library/std/src/sync/once.rs", 149, 9, 0, 0}};
        CHECK_EQ(GuessFromEvidence(e).name, "rust_std_sync_once_L149");
    }

    // ---- enhanced heuristic naming (ret_one, algorithmic constants, expanded Win32, wrapper propagation) ----
    {
        FuncEvidence e; e.retOne = true; e.callCount = 0; e.instrCount = 2;
        CHECK_EQ(GuessFromEvidence(e).name, "ret_one");
        e.bodySampled = true;
        CHECK(!GuessFromEvidence(e).guessed);
    }
    {
        FuncEvidence e; e.instrCount = 18; e.callCount = 0;
        e.detectedAlgorithm = "fnv1a_32";
        auto g = GuessFromEvidence(e);
        CHECK(g.guessed);
        CHECK_EQ(g.name, "fnv1a_32_hash_candidate");
        e.detectedAlgorithm = "crc32";
        CHECK_EQ(GuessFromEvidence(e).name, "crc32_hash_candidate");
        e.detectedAlgorithm = "sha256";
        CHECK_EQ(GuessFromEvidence(e).name, "sha256_transform_candidate");
        e.detectedAlgorithm = "md5";
        CHECK_EQ(GuessFromEvidence(e).name, "md5_transform_candidate");
        e.detectedAlgorithm = "djb2";
        CHECK_EQ(GuessFromEvidence(e).name, "djb2_hash_candidate");
        e.detectedAlgorithm = "tea_xtea";
        CHECK_EQ(GuessFromEvidence(e).name, "tea_cipher_candidate");
        e.detectedAlgorithm = "xor_loop";
        CHECK_EQ(GuessFromEvidence(e).name, "xor_transform_candidate");
        e.detectedAlgorithm = "strlen_loop";
        CHECK_EQ(GuessFromEvidence(e).name, "string_length_scan_candidate");
    }
    CHECK_EQ(GuessFromEvidence(apis({"MessageBoxW"})).name, "show_message");
    CHECK_EQ(GuessFromEvidence(apis({"GetWindowTextA"})).name, "dialog_ui");
    CHECK_EQ(GuessFromEvidence(apis({"SetWindowTextW"})).name, "dialog_ui");
    CHECK_EQ(GuessFromEvidence(apis({"CreateThread"})).name, "spawn_thread");
    CHECK_EQ(GuessFromEvidence(apis({"GetSystemTimeAsFileTime"})).name, "query_system_time");
    CHECK_EQ(GuessFromEvidence(apis({"GetEnvironmentVariableW"})).name, "read_env");
    {
        FuncEvidence e; e.instrCount = 3; e.callCount = 1;
        e.singleCalleeName = "hash_fnv1a_32";
        e.singleCalleeIsTailJump = true;
        CHECK_EQ(GuessFromEvidence(e).name, "j_hash_fnv1a_32");
        e.singleCalleeIsTailJump = false;
        e.instrCount = 24;
        CHECK_EQ(GuessFromEvidence(e).name, "hash_fnv1a_32_wrapper_candidate");
    }

    // ---- broadened general API names, Username subject, and new algorithm candidates ----
    CHECK_EQ(GuessFromEvidence(apis({"CreateWindowExW"})).name, "create_window");
    CHECK_EQ(GuessFromEvidence(apis({"SetTimer"})).name, "manage_timer");
    CHECK_EQ(GuessFromEvidence(apis({"EnterCriticalSection"})).name, "sync_lock");
    CHECK_EQ(GuessFromEvidence(apis({"SetEvent"})).name, "signal_event");
    CHECK_EQ(GuessFromEvidence(apis({"BCryptGenRandom"})).name, "generate_random");
    CHECK_EQ(GuessFromEvidence(apis({"RtlDecompressBuffer"})).name, "decompress_data");
    CHECK_EQ(GuessFromEvidence(apis({"MultiByteToWideChar"})).name, "convert_text_encoding");
    CHECK_EQ(GuessFromEvidence(apis({"strtol"})).name, "parse_number");
    CHECK_EQ(GuessFromEvidence(apis({"GetModuleFileNameW"})).name, "query_module_info");
    CHECK_EQ(GuessFromEvidence(apis({"GetFileAttributesW"})).name, "query_file_info");
    {
        FuncEvidence e; e.instrCount = 32; e.callCount = 4;
        e.apis = {"CryptAcquireContextW", "CryptCreateHash", "CryptHashData", "CryptGetHashParam"};
        e.apiCallSequence = e.apis;
        e.strings = {"Enter username"};
        CHECK_EQ(GuessFromEvidence(e).name, "usernameHashing");

        // Username string alone without an operation workflow must NOT fabricate a name.
        FuncEvidence lonely; lonely.instrCount = 24; lonely.callCount = 0;
        lonely.strings = {"Enter username"};
        CHECK(!GuessFromEvidence(lonely).guessed);
    }
    {
        FuncEvidence e; e.instrCount = 20; e.callCount = 0;
        e.detectedAlgorithm = "sha1";
        CHECK_EQ(GuessFromEvidence(e).name, "sha1_transform_candidate");
        e.detectedAlgorithm = "murmur3";
        CHECK_EQ(GuessFromEvidence(e).name, "murmur3_hash_candidate");
        e.detectedAlgorithm = "sdbm";
        CHECK_EQ(GuessFromEvidence(e).name, "sdbm_hash_candidate");
        e.detectedAlgorithm = "adler32";
        CHECK_EQ(GuessFromEvidence(e).name, "adler32_checksum_candidate");
        e.detectedAlgorithm = "hex_codec";
        CHECK_EQ(GuessFromEvidence(e).name, "hex_encode_decode_candidate");
        e.detectedAlgorithm = "base64";
        CHECK_EQ(GuessFromEvidence(e).name, "base64_codec_candidate");
        e.detectedAlgorithm = "memcpy_loop";
        CHECK_EQ(GuessFromEvidence(e).name, "copy_memory_loop_candidate");
        e.detectedAlgorithm = "memset_loop";
        CHECK_EQ(GuessFromEvidence(e).name, "fill_memory_loop_candidate");
        e.detectedAlgorithm = "memcmp_loop";
        CHECK_EQ(GuessFromEvidence(e).name, "compare_memory_loop_candidate");
    }

    if (g_fail == 0) std::printf("function_namer_test: ALL PASS\n");
    else             std::printf("function_namer_test: %d FAIL\n", g_fail);
    return g_fail ? 1 : 0;
}
