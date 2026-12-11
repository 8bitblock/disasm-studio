#include "FunctionNamer.h"
#include "BinaryFile.h"
#include "../Disasm/IDisassembler.h"
#include "InstructionReference.h"   // instrDataRef/instrImmRef: referenced data addresses
#include "StringActionEvidence.h"
#include "BehaviorEvidence.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <unordered_map>
#include <unordered_set>

namespace ds {
namespace {

// Lowercase + strip leading underscores so "__imp_CreateFileW", "_malloc" and
// "CreateFileW" all compare uniformly.
std::string norm(const std::string& s) {
    std::string o; o.reserve(s.size());
    for (char c : s) o.push_back((char)std::tolower((unsigned char)c));
    size_t i = 0; while (i < o.size() && o[i] == '_') ++i;
    return o.substr(i);
}

// Runtime/compiler-emitted helpers that never tell us what a function *does*.
bool isNoiseApi(const std::string& n) {
    static const char* kNoise[] = {
        "security_check_cookie", "security_cookie", "stack_chk_fail", "chkstk",
        "gshandlercheck", "cxxframehandler", "except_handler", "rtc_",
        "guard_check_icall", "guard_dispatch_icall", "guard_",
    };
    std::string low = norm(n);
    for (const char* t : kNoise) if (low.find(t) != std::string::npos) return true;
    return false;
}

// Bare API name from a possibly-qualified "dll.func" (and reject ordinals).
std::string bareApi(const std::string& full) {
    if (full.empty()) return "";
    size_t dot = full.rfind('.');
    std::string n = (dot == std::string::npos) ? full : full.substr(dot + 1);
    // BinaryFile spells ordinal-only PE imports as "#123".  Older producers may
    // use "ordinal_123"; neither carries semantic naming evidence.
    if (n.empty() || n[0] == '#' || norm(n).rfind("ordinal", 0) == 0) return "";
    return n;
}

bool isIdentifier(const std::string& s) {
    if (s.empty() || !(std::isalpha((unsigned char)s[0]) || s[0] == '_')) return false;
    for (char c : s)
        if (!(std::isalnum((unsigned char)c) || c == '_')) return false;
    return true;
}

// FunctionAnalyzer's anonymous names have one exact shape.  Merely starting
// with "sub_" is not enough: a real export such as sub_handler must survive.
bool isAnonymousSubName(const std::string& s) {
    if (s.size() <= 4 || s.rfind("sub_", 0) != 0) return false;
    for (size_t i = 4; i < s.size(); ++i)
        if (!std::isxdigit((unsigned char)s[i])) return false;
    return true;
}

// Case-insensitive allocation avoids visually ambiguous guesses beside PE/PDB
// names ("Read_File" and "read_file") while preserving the chosen spelling.
std::string nameKey(const std::string& s) {
    std::string k; k.reserve(s.size());
    for (char c : s) k.push_back((char)std::tolower((unsigned char)c));
    return k;
}

// Remove the import-pointer and x86 calling-convention decorations while
// retaining the API's useful display case.  Real PE/PDB spellings include
// combinations such as __imp__Foo@8, @Foo@8, and __imp_@Foo@8.
std::string undecoratedImportName(const std::string& full) {
    std::string n = bareApi(full);
    if (size_t bang = n.rfind('!'); bang != std::string::npos) n.erase(0, bang + 1);

    bool changed = true;
    while (changed) {
        changed = false;
        while (!n.empty() && n.front() == '_') { n.erase(n.begin()); changed = true; }
        if (nameKey(n).rfind("imp_", 0) == 0) { n.erase(0, 4); changed = true; }
    }
    if (!n.empty() && n.front() == '@') n.erase(n.begin()); // leading fastcall decoration
    while (!n.empty() && n.front() == '_') n.erase(n.begin());

    if (size_t at = n.rfind('@'); at != std::string::npos && at > 0 && at + 1 < n.size()) {
        bool byteCount = true;
        for (size_t i = at + 1; i < n.size(); ++i)
            if (!std::isdigit(static_cast<unsigned char>(n[i]))) { byteCount = false; break; }
        if (byteCount) n.resize(at);
    }
    if (n.empty() || n.front() == '#' || norm(n).rfind("ordinal", 0) == 0) return {};
    return n;
}

// Strip import-pointer and stdcall decoration without changing the API's useful
// display case.  Used for j_<API> thunk names.
std::string thunkIdentifier(const std::string& full) {
    std::string n = undecoratedImportName(full);
    if (n.empty() || n[0] == '?') return {};             // MSVC-mangled tail: no safe short name

    std::string out;
    for (char c : n) {
        if (std::isalnum((unsigned char)c) || c == '_') out.push_back(c);
        else if (!out.empty() && out.back() != '_')     out.push_back('_');
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    if (out.empty()) return {};
    if (std::isdigit((unsigned char)out[0])) out = "fn_" + out;
    return isIdentifier(out) ? out : std::string();
}

std::string joinApis(const std::vector<std::string>& v) {
    std::string r; int n = 0;
    for (const auto& a : v) {
        if (n >= 4) { r += ", ..."; break; }
        if (n++) r += ", ";
        r += a;
    }
    return r;
}

constexpr size_t kMaxNameObservations = 32;
constexpr size_t kMaxNameObservationText = 192;

// Bound retained strings as well as record count. Control characters remain
// visible without creating forged rows/comments when rendered or exported.
void appendNameObservation(std::vector<NameEvidenceObservation>& observations,
                           bool& truncated, NameEvidenceObservation observation) {
    if (observations.size() >= kMaxNameObservations) { truncated = true; return; }
    std::string text;
    text.reserve((std::min)(observation.text.size(), kMaxNameObservationText));
    for (const unsigned char c : observation.text) {
        std::string escaped;
        if (c == '\n') escaped = "\\n";
        else if (c == '\r') escaped = "\\r";
        else if (c == '\t') escaped = "\\t";
        else if (c < 0x20 || c == 0x7f) {
            char hex[5]; std::snprintf(hex, sizeof(hex), "\\x%02X", c); escaped = hex;
        } else escaped.assign(1, static_cast<char>(c));
        if (text.size() + escaped.size() > kMaxNameObservationText - 3) {
            text += "..."; truncated = true; break;
        }
        text += escaped;
    }
    observation.text = std::move(text);
    observations.push_back(std::move(observation));
}

void observeName(FuncEvidence& e, NameEvidenceKind kind, std::string text,
                 uint64_t instructionVA, bool instructionVAValid,
                 uint64_t relatedVA = 0, bool relatedVAValid = false,
                 NameConfidence confidence = NameConfidence::High) {
    appendNameObservation(e.observations, e.evidenceTruncated,
        {kind, confidence, instructionVA, instructionVAValid,
         relatedVA, relatedVAValid, std::move(text)});
}

// Decoration-insensitive but otherwise exact API key.  Substring matching is
// intentionally forbidden here: ConnectNamedPipe and SendMessage are not
// network availability/transport evidence.  PE import spellings may include a
// DLL qualifier, __imp_, stdcall @N decoration, or an A/W suffix.
std::string compactApiKey(const std::string& full) {
    const std::string n = undecoratedImportName(full);

    std::string key;
    key.reserve(n.size());
    for (char c : n)
        if (std::isalnum((unsigned char)c))
            key.push_back((char)std::tolower((unsigned char)c));
    return key;
}

bool exactApiOrAnsiWideVariant(const std::string& key, const char* base) {
    const std::string b = base;
    return key == b || key == b + "a" || key == b + "w";
}

bool isConnectivityPredicateApi(const std::string& api) {
    const std::string key = compactApiKey(api);
    return exactApiOrAnsiWideVariant(key, "internetgetconnectedstate") ||
           exactApiOrAnsiWideVariant(key, "internetgetconnectedstateex") ||
           exactApiOrAnsiWideVariant(key, "internetcheckconnection") ||
           exactApiOrAnsiWideVariant(key, "isnetworkalive") ||
           exactApiOrAnsiWideVariant(key, "isdestinationreachable");
}

// Any real resolution/session/transport/payload work makes the enclosing
// function broader than a connectivity predicate.  Keep this an exact catalog
// local to FunctionNamer rather than reintroducing the old substring hazards.
bool isTransportOrPayloadApi(const std::string& api) {
    const std::string key = compactApiKey(api);
    static constexpr const char* kNetworkWork[] = {
        "socket", "wsasocket", "wsastartup", "wsacleanup", "connect",
        "connectex", "wsaconnect", "bind", "listen", "accept", "acceptex",
        "closesocket", "send", "sendto", "wsasend", "wsasendto",
        "transmitfile", "recv", "recvfrom", "wsarecv", "wsarecvfrom",
        "getaddrinfo", "getaddrinfoex", "gethostbyname", "gethostbyaddr",
        "getnameinfo", "dnsquery", "internetattemptconnect", "internetopen",
        "internetconnect", "internetopenurl", "httpopenrequest",
        "httpsendrequest", "httpsendrequestex", "internetwritefile",
        "httpendrequest", "internetreadfile", "internetreadfileex",
        "httpqueryinfo", "internetclosehandle", "winhttpopen",
        "winhttpconnect", "winhttpopenrequest", "winhttpsendrequest",
        "winhttpwritedata", "winhttpreceiveresponse", "winhttpreaddata",
        "winhttpqueryheaders", "winhttpclosehandle", "urldownloadtofile",
    };
    for (const char* candidate : kNetworkWork)
        if (exactApiOrAnsiWideVariant(key, candidate)) return true;
    return false;
}

std::string connectivityPredicateIn(const std::vector<std::string>& apis) {
    for (const std::string& api : apis) {
        if (!isConnectivityPredicateApi(api)) continue;
        if (std::string display = thunkIdentifier(api); !display.empty()) return display;
        return bareApi(api);
    }
    return {};
}

bool hasTransportOrPayloadApi(const std::vector<std::string>& apis) {
    for (const std::string& api : apis)
        if (isTransportOrPayloadApi(api)) return true;
    return false;
}

bool hasOnlyConnectivityPredicateApis(const std::vector<std::string>& apis) {
    return !apis.empty() &&
           std::all_of(apis.begin(), apis.end(), isConnectivityPredicateApi);
}

bool isNumericTextParserApi(const std::string& api) {
    const std::string key = compactApiKey(api);
    static constexpr const char* kParsers[] = {
        "strtod", "strtof", "strtold", "strtol", "strtoul", "strtoll", "strtoull",
        "strtoimax", "strtoumax",
        // Decoration compaction removes the underscore from locale variants.
        "strtodl", "strtofl", "strtoldl", "strtoll", "strtoull",
    };
    for (const char* candidate : kParsers)
        if (key == candidate) return true;
    return false;
}

bool isWhitespaceClassifierApi(const std::string& api) {
    const std::string key = compactApiKey(api);
    return key == "isspace" || key == "isspacel";
}

GuessedName numericTextValidatorGuess(const FuncEvidence& e) {
    GuessedName guess;
    constexpr int kMaxInstructions = 128;
    constexpr int kMaxCalls = 12; // Debug CRT checks add local calls around the two imports.
    if (e.bodySampled || e.instrCount <= 0 || e.instrCount > kMaxInstructions ||
        e.callCount < 2 || e.callCount > kMaxCalls ||
        e.numericTextPredicates.size() != 1)
        return guess;

    // Any unrelated imported behavior makes the function too broad for the
    // specific predicate name. Compiler/runtime helpers are filtered before
    // they reach this evidence list.
    for (const std::string& api : e.apis)
        if (!isNumericTextParserApi(api) && !isWhitespaceClassifierApi(api))
            return guess;

    const NumericTextPredicateEvidence& proof = e.numericTextPredicates.front();
    if (!proof.complete || !proof.rejectsNoConversion ||
        !proof.whitespaceConsumesParsedTail || !proof.advancesParsedTail ||
        !proof.validatesTerminator || !proof.materializesBooleanResult ||
        !isNumericTextParserApi(proof.parserApi) ||
        !isWhitespaceClassifierApi(proof.whitespaceApi))
        return guess;

    size_t parserCalls = 0, whitespaceCalls = 0;
    size_t parserAt = e.apiCallSequence.size(), whitespaceAt = e.apiCallSequence.size();
    for (size_t i = 0; i < e.apiCallSequence.size(); ++i) {
        if (isNumericTextParserApi(e.apiCallSequence[i])) {
            if (parserAt == e.apiCallSequence.size()) parserAt = i;
            ++parserCalls;
        }
        if (isWhitespaceClassifierApi(e.apiCallSequence[i])) {
            if (whitespaceAt == e.apiCallSequence.size()) whitespaceAt = i;
            ++whitespaceCalls;
        }
    }
    if (parserCalls != 1 || whitespaceCalls != 1 || parserAt >= whitespaceAt)
        return guess;

    guess.name = "is_number";
    guess.reason = "exact " + undecoratedImportName(proof.parserApi) +
        " end-pointer flow rejects no conversion, accepts only " +
        undecoratedImportName(proof.whitespaceApi) +
        " trailing bytes, requires NUL termination, and forms a Boolean result";
    guess.guessed = true;
    return guess;
}

// Contextual names deliberately require two independent signals: a strong
// subject phrase from this function and an exact, complete operation shape.
// This keeps generic helpers generic while allowing useful analyst-facing names
// such as licenseHashing and configDecryption when the evidence really agrees.
enum class SemanticSubject {
    None,
    License,
    Serial,
    Password,
    Username,
    Credential,
    Config,
    Payload,
    Token,
    Integrity,
};

struct SubjectEvidence {
    SemanticSubject subject = SemanticSubject::None;
    std::string cue;
    bool ambiguous = false;
    bool encryptionCue = false;
    bool compressionCue = false;
};

std::string lowerText(const std::string& text) {
    std::string out;
    out.reserve(text.size());
    for (char c : text)
        out.push_back((char)std::tolower((unsigned char)c));
    return out;
}

// Lowercase, collapse punctuation/whitespace, and pad with spaces so phrase
// lookup is word-bounded ("sublicense" never matches "license").
std::string normalizedWords(const std::string& text) {
    std::string out = " ";
    bool spaced = true;
    for (char c : text) {
        const unsigned char u = (unsigned char)c;
        if (std::isalnum(u)) {
            out.push_back((char)std::tolower(u));
            spaced = false;
        } else if (!spaced) {
            out.push_back(' ');
            spaced = true;
        }
    }
    if (!spaced) out.push_back(' ');
    return out;
}

bool containsPhrase(const std::string& words, const char* phrase) {
    return words.find(std::string(" ") + phrase + " ") != std::string::npos;
}

const char* firstPhrase(const std::string& words,
                        std::initializer_list<const char*> phrases) {
    for (const char* phrase : phrases)
        if (containsPhrase(words, phrase)) return phrase;
    return nullptr;
}

bool containsBoundedExtension(const std::string& lower, const char* extension) {
    const size_t length = std::char_traits<char>::length(extension);
    for (size_t pos = lower.find(extension); pos != std::string::npos;
         pos = lower.find(extension, pos + 1)) {
        const size_t end = pos + length;
        if (end == lower.size()) return true;
        const unsigned char next = (unsigned char)lower[end];
        if (!std::isalnum(next) && next != '_' && next != '.') return true;
    }
    return false;
}

SubjectEvidence contextualSubject(const std::vector<std::string>& strings) {
    SubjectEvidence result;
    auto add = [&](SemanticSubject subject, const char* cue) {
        if (!cue || result.ambiguous) return;
        if (result.subject == SemanticSubject::None) {
            result.subject = subject;
            result.cue = cue;
        } else if (result.subject != subject) {
            result.ambiguous = true;
            result.subject = SemanticSubject::None;
            result.cue.clear();
        }
    };

    for (const std::string& text : strings) {
        const std::string words = normalizedWords(text);
        const std::string lower = lowerText(text);
        if (firstPhrase(words, {"encrypted", "encrypt", "encryption",
                                "decrypt", "decryption"}))
            result.encryptionCue = true;
        if (firstPhrase(words, {"compressed", "decompress", "decompression",
                                "packed data", "archive data"}))
            result.compressionCue = true;

        // Legal boilerplate is not product-key evidence.  Skip only license
        // cues in this string so an unrelated strong subject can still count.
        const bool legalLicenseText = firstPhrase(words, {
            "license agreement", "licence agreement", "software license",
            "software licence", "third party license", "third party licence",
            "licensed under", "licenced under", "open source license",
        }) != nullptr;
        if (!legalLicenseText) {
            add(SemanticSubject::License, firstPhrase(words, {
                "license key", "licence key", "product key", "activation key",
                "activation code", "registration key", "registration code",
                "invalid license", "invalid licence", "expired license",
                "expired licence", "license expired", "licence expired",
                "valid license", "valid licence", "validate license",
                "validate licence", "license validation", "licence validation",
                "license hash", "licence hash", "license digest", "licence digest",
            }));
        }

        const bool deviceSerial = firstPhrase(words, {
            "device serial", "hardware serial", "volume serial", "drive serial",
            "disk serial", "serial port",
        }) != nullptr;
        if (!deviceSerial) {
            add(SemanticSubject::Serial, firstPhrase(words, {
                "serial number", "serial key", "serial code", "enter serial",
                "invalid serial", "valid serial", "validate serial",
                "serial validation", "serial hash", "serial digest",
            }));
        }

        add(SemanticSubject::Password, firstPhrase(words, {
            "password", "passwd", "passcode", "password hash", "password digest",
        }));
        add(SemanticSubject::Username, firstPhrase(words, {
            "username", "user name", "enter username", "invalid username",
            "valid username", "username hash", "username digest",
        }));
        add(SemanticSubject::Credential, firstPhrase(words, {
            "user credential", "login credential", "stored credential",
            "credential hash", "credential digest",
        }));
        add(SemanticSubject::Config, firstPhrase(words, {
            "config", "configuration", "encrypted config", "encrypted configuration",
            "application settings", "user settings", "preferences file",
        }));
        if (containsBoundedExtension(lower, ".ini") ||
            containsBoundedExtension(lower, ".cfg") ||
            lower.find("config.json") != std::string::npos)
            add(SemanticSubject::Config, "configuration file");

        add(SemanticSubject::Payload, firstPhrase(words, {
            "payload", "compressed payload", "encrypted payload",
            "compressed data", "archive data", "packed data",
        }));
        add(SemanticSubject::Token, firstPhrase(words, {
            "access token", "auth token", "authentication token", "session token",
            "refresh token", "bearer token", "api token", "csrf token",
        }));
        add(SemanticSubject::Integrity, firstPhrase(words, {
            "integrity check", "integrity verification", "digital signature",
            "file signature", "trusted publisher", "certificate chain",
            "signature verification",
        }));
    }
    return result;
}

const char* subjectStem(SemanticSubject subject) {
    switch (subject) {
    case SemanticSubject::License:    return "license";
    case SemanticSubject::Serial:     return "serial";
    case SemanticSubject::Password:   return "password";
    case SemanticSubject::Username:   return "username";
    case SemanticSubject::Credential: return "credential";
    case SemanticSubject::Config:     return "config";
    case SemanticSubject::Payload:    return "payload";
    case SemanticSubject::Token:      return "token";
    case SemanticSubject::Integrity:  return "integrity";
    default:                          return "";
    }
}

bool keyIs(const std::string& key, std::initializer_list<const char*> candidates) {
    for (const char* candidate : candidates)
        if (key == candidate) return true;
    return false;
}

template <typename Predicate>
std::string firstApiMatching(const std::vector<std::string>& apis, Predicate predicate) {
    for (const std::string& api : apis)
        if (predicate(compactApiKey(api)))
            return undecoratedImportName(api);
    return {};
}

bool hasApiKey(const std::vector<std::string>& apis, const char* wanted) {
    return !firstApiMatching(apis, [&](const std::string& key) {
        return key == wanted;
    }).empty();
}

struct HashWorkflowEvidence {
    bool complete = false;
    std::string detail;
};

bool orderedApiStages(
    const std::vector<std::string>& calls,
    std::initializer_list<std::initializer_list<const char*>> stages) {
    size_t next = 0;
    for (const auto& stage : stages) {
        bool found = false;
        while (next < calls.size()) {
            const std::string key = compactApiKey(calls[next++]);
            if (keyIs(key, stage)) { found = true; break; }
        }
        if (!found) return false;
    }
    return true;
}

HashWorkflowEvidence hashWorkflow(const std::vector<std::string>& apis,
                                  const std::vector<std::string>& calls) {
    auto any = [&](std::initializer_list<const char*> keys) {
        for (const char* key : keys)
            if (hasApiKey(apis, key)) return true;
        return false;
    };

    if (orderedApiStages(calls, {
            {"cryptcreatehash"}, {"crypthashdata"}, {"cryptgethashparam"}}))
        return {true, "complete CryptoAPI hash pipeline (CryptCreateHash, CryptHashData, CryptGetHashParam)"};
    if (orderedApiStages(calls, {
            {"bcryptcreatehash"}, {"bcrypthashdata"}, {"bcryptfinishhash"}}))
        return {true, "complete CNG hash pipeline (BCryptCreateHash, BCryptHashData, BCryptFinishHash)"};
    if (hasApiKey(apis, "bcrypthash"))
        return {true, "one-shot BCryptHash operation"};

    if (orderedApiStages(calls, {
            {"evpdigestinit", "evpdigestinitex"},
            {"evpdigestupdate"},
            {"evpdigestfinal", "evpdigestfinalex"}}))
        return {true, "complete EVP digest pipeline"};

    struct LowLevelHash {
        const char* init;
        const char* update;
        const char* final;
        const char* label;
    };
    static constexpr LowLevelHash kLowLevel[] = {
        {"sha1init", "sha1update", "sha1final", "complete SHA-1 hash pipeline"},
        {"sha256init", "sha256update", "sha256final", "complete SHA-256 hash pipeline"},
        {"sha512init", "sha512update", "sha512final", "complete SHA-512 hash pipeline"},
        {"md5init", "md5update", "md5final", "complete MD5 hash pipeline"},
        {"ccsha1init", "ccsha1update", "ccsha1final", "complete CommonCrypto SHA-1 pipeline"},
        {"ccsha256init", "ccsha256update", "ccsha256final", "complete CommonCrypto SHA-256 pipeline"},
        {"ccsha512init", "ccsha512update", "ccsha512final", "complete CommonCrypto SHA-512 pipeline"},
        {"ccmd5init", "ccmd5update", "ccmd5final", "complete CommonCrypto MD5 pipeline"},
        {"cryptogenerichashinit", "cryptogenerichashupdate", "cryptogenerichashfinal",
         "complete libsodium generic-hash pipeline"},
    };
    for (const auto& workflow : kLowLevel)
        if (orderedApiStages(calls, {
                {workflow.init}, {workflow.update}, {workflow.final}}))
            return {true, workflow.label};

    if (any({"sha1", "sha256", "sha512", "md5", "ccsha1", "ccsha256",
             "ccsha512", "ccmd5", "cryptogenerichash"}))
        return {true, "one-shot cryptographic hash operation"};
    return {};
}

bool isComparatorApiKey(const std::string& key) {
    return keyIs(key, {
        "memcmp", "strcmp", "strncmp", "wcscmp", "wcsncmp", "stricmp",
        "wcsicmp", "lstrcmp", "lstrcmpa", "lstrcmpw", "lstrcmpi",
        "lstrcmpia", "lstrcmpiw", "cryptomemcmp", "sodiummemcmp",
    });
}

bool isCryptographicVerifierApiKey(const std::string& key) {
    return keyIs(key, {
        "cryptverifysignature", "cryptverifysignaturea", "cryptverifysignaturew",
        "bcryptverifysignature", "ncryptverifysignature", "evpdigestverifyfinal",
        "rsaverify", "ecdsaverify",
    });
}

bool isTrustVerifierApiKey(const std::string& key) {
    return key == "winverifytrust";
}

template <typename Predicate>
std::string resultDecisionApi(const FuncEvidence& e, Predicate predicate,
                              bool acceptDirectReturn) {
    for (const auto& use : e.apiResultUses) {
        if (!predicate(compactApiKey(use.api))) continue;
        if (use.checked || use.normalizedReturned ||
            (acceptDirectReturn && use.returned))
            return undecoratedImportName(use.api);
    }
    return {};
}

struct OperationWorkflowEvidence {
    bool complete = false;
    std::string detail;
};

OperationWorkflowEvidence decryptWorkflow(const std::vector<std::string>& apis,
                                          const std::vector<std::string>& calls) {
    const std::string oneShot = firstApiMatching(apis, [](const std::string& key) {
        return keyIs(key, {
            "cryptdecrypt", "bcryptdecrypt", "ncryptdecrypt", "aesdecrypt",
            "cryptunprotectdata", "cryptosecretboxopeneasy",
        });
    });
    if (!oneShot.empty()) return {true, "calls exact decryption API " + oneShot};
    if (orderedApiStages(calls, {
            {"evpdecryptinit", "evpdecryptinitex"},
            {"evpdecryptupdate"},
            {"evpdecryptfinal", "evpdecryptfinalex"}}))
        return {true, "complete EVP decryption pipeline"};
    return {};
}

OperationWorkflowEvidence encryptWorkflow(const std::vector<std::string>& apis,
                                          const std::vector<std::string>& calls) {
    const std::string oneShot = firstApiMatching(apis, [](const std::string& key) {
        return keyIs(key, {
            "cryptencrypt", "bcryptencrypt", "ncryptencrypt", "aesencrypt",
            "cryptprotectdata", "cryptosecretboxeasy",
        });
    });
    if (!oneShot.empty()) return {true, "calls exact encryption API " + oneShot};
    if (orderedApiStages(calls, {
            {"evpencryptinit", "evpencryptinitex"},
            {"evpencryptupdate"},
            {"evpencryptfinal", "evpencryptfinalex"}}))
        return {true, "complete EVP encryption pipeline"};
    return {};
}

bool isDecompressApiKey(const std::string& key) {
    return keyIs(key, {
        "rtldecompressbuffer", "rtldecompressbufferex", "decompress", "uncompress",
        "uncompress2", "inflate", "lz4decompress", "lz4decompresssafe",
        "zstddecompress", "zstddecompressdc", "zstddecompressstream",
    });
}

bool isRandomGenerationApiKey(const std::string& key) {
    return keyIs(key, {
        "bcryptgenrandom", "cryptgenrandom", "randbytes", "randprivbytes",
        "secrandomcopybytes", "randombytesbuf",
    });
}

bool isContextualVetoApi(const std::string& api) {
    if (isTransportOrPayloadApi(api)) return true;
    const std::string key = compactApiKey(api);
    return keyIs(key, {
        "createprocess", "createprocessa", "createprocessw", "shellexecute",
        "shellexecutea", "shellexecutew", "winexec", "system",
        "writeprocessmemory", "readprocessmemory", "virtualallocex",
        "createremotethread", "ntcreatethreadex", "queueuserapc",
    });
}

bool hasContextualVetoApi(const std::vector<std::string>& apis) {
    return std::any_of(apis.begin(), apis.end(), isContextualVetoApi);
}

bool supportsValidation(SemanticSubject subject) {
    return subject == SemanticSubject::License ||
           subject == SemanticSubject::Serial ||
           subject == SemanticSubject::Password ||
           subject == SemanticSubject::Username ||
           subject == SemanticSubject::Credential ||
           subject == SemanticSubject::Token;
}

bool supportsHashing(SemanticSubject subject) {
    return supportsValidation(subject) || subject == SemanticSubject::Integrity;
}

GuessedName contextualSemanticGuess(const FuncEvidence& e) {
    GuessedName guess;
    const SubjectEvidence subject = contextualSubject(e.strings);
    constexpr int kMaxContextInstructions = 128;
    constexpr int kMaxContextCalls = 12;
    if (e.bodySampled || subject.ambiguous || subject.subject == SemanticSubject::None ||
        e.instrCount <= 0 || e.callCount <= 0 ||
        e.instrCount > kMaxContextInstructions || e.callCount > kMaxContextCalls ||
        hasContextualVetoApi(e.apis))
        return guess;

    const std::vector<std::string>& calls = e.apiCallSequence.empty()
        ? e.apis : e.apiCallSequence;
    const HashWorkflowEvidence hash = hashWorkflow(e.apis, calls);
    const std::string comparison = resultDecisionApi(
        e, isComparatorApiKey, /*acceptDirectReturn*/false);
    std::string verifier = resultDecisionApi(
        e, isCryptographicVerifierApiKey, /*acceptDirectReturn*/true);
    if (verifier.empty() && subject.subject == SemanticSubject::Integrity)
        verifier = resultDecisionApi(e, isTrustVerifierApiKey, /*acceptDirectReturn*/true);

    const OperationWorkflowEvidence decrypt = decryptWorkflow(e.apis, calls);
    const OperationWorkflowEvidence encrypt = encryptWorkflow(e.apis, calls);
    const std::string decompress = firstApiMatching(e.apis, isDecompressApiKey);
    const std::string generate = firstApiMatching(e.apis, isRandomGenerationApiKey);
    const bool randomSupportsHash = hash.complete && !generate.empty() &&
        (subject.subject == SemanticSubject::License ||
         subject.subject == SemanticSubject::Serial ||
         subject.subject == SemanticSubject::Password ||
         subject.subject == SemanticSubject::Username ||
         subject.subject == SemanticSubject::Credential);
    const int transformKinds = (hash.complete ? 1 : 0) + (decrypt.complete ? 1 : 0) +
                               (encrypt.complete ? 1 : 0) + (!decompress.empty() ? 1 : 0) +
                               ((!generate.empty() && !randomSupportsHash) ? 1 : 0);

    const std::string prefix = std::string("context \"") + subject.cue + "\" + ";
    auto set = [&](const char* suffix, std::string operationReason) {
        guess.name = std::string(subjectStem(subject.subject)) + suffix;
        guess.reason = prefix + std::move(operationReason);
        guess.guessed = true;
        guess.evidence.confidence = NameConfidence::Medium;
    };

    // A checked comparator/verifier is result-content evidence.  Checking the
    // status from CryptHashData is intentionally not: that only proves whether
    // the hashing API succeeded, never whether a license or password matched.
    if ((!comparison.empty() || !verifier.empty()) &&
        (supportsValidation(subject.subject) || subject.subject == SemanticSubject::Integrity) &&
        !decrypt.complete && !encrypt.complete && decompress.empty() &&
        (generate.empty() || randomSupportsHash)) {
        std::string detail;
        if (!comparison.empty())
            detail = "checked comparison result from " + comparison;
        else
            detail = "checked/returned verification result from " + verifier;
        if (hash.complete) detail += " after " + hash.detail;
        set(subject.subject == SemanticSubject::Integrity ? "Verification" : "Validation",
            std::move(detail));
        return guess;
    }

    // Narrow operation names require one unambiguous transform/generator kind.
    if (transformKinds != 1) return guess;
    if (hash.complete && supportsHashing(subject.subject)) {
        set("Hashing", hash.detail);
    } else if (decrypt.complete && subject.encryptionCue &&
               (subject.subject == SemanticSubject::Config ||
                subject.subject == SemanticSubject::Payload ||
                subject.subject == SemanticSubject::Token)) {
        set("Decryption", decrypt.detail);
    } else if (encrypt.complete && subject.encryptionCue &&
               (subject.subject == SemanticSubject::Config ||
                subject.subject == SemanticSubject::Payload ||
                subject.subject == SemanticSubject::Token)) {
        set("Encryption", encrypt.detail);
    } else if (!decompress.empty() &&
               subject.compressionCue &&
               (subject.subject == SemanticSubject::Payload ||
                subject.subject == SemanticSubject::Config)) {
        set("Decompression", "calls exact decompression API " + decompress);
    } else if (!generate.empty() && subject.subject == SemanticSubject::Token) {
        set("Generation", "calls exact random-generation API " + generate);
    }
    return guess;
}

// The semantic-classification table: map a function's set of called APIs to a
// meaningful verb. Ordered most-specific / most-telling first so a function that
// e.g. reads a file *and* memcpys gets "read_file" rather than "copy_memory".
// Returns "" when nothing recognizable is called.
std::string semanticName(const FuncEvidence& evidence) {
    const auto& apis = evidence.apis;
    // Never infer behavior from a substring in an unknown vendor export. Keep
    // punctuation inside the API name significant, and normalize only real
    // import/calling-convention decoration. ANSI/Wide variants are admitted for
    // the Windows families explicitly listed below, not arbitrary CRT names.
    std::unordered_set<std::string> keys;
    for (const auto& api : apis) keys.insert(nameKey(undecoratedImportName(api)));
    const auto exact = [&](std::initializer_list<const char*> names) {
        for (const char* name : names) if (keys.count(name)) return true;
        return false;
    };
    const auto win = [&](std::initializer_list<const char*> names) {
        for (const char* name : names) {
            const std::string base = name;
            if (keys.count(base) || keys.count(base + "a") || keys.count(base + "w"))
                return true;
        }
        return false;
    };

    // --- code injection / process manipulation (high RE signal) ---
    if (exact({"writeprocessmemory"}) && exact({"virtualallocex", "virtualallocexnuma",
            "createremotethread", "createremotethreadex", "ntcreatethreadex", "queueuserapc"}))
        return "inject_code";
    if (exact({"createremotethread", "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread"}))
        return "inject_thread";
    if (exact({"writeprocessmemory", "ntwritevirtualmemory", "zwwritevirtualmemory"})) return "write_process_memory";
    if (exact({"readprocessmemory", "ntreadvirtualmemory", "zwreadvirtualmemory"})) return "read_process_memory";
    if (exact({"virtualallocex", "virtualallocexnuma"})) return "alloc_remote_memory";
    // Allocation/protection API names do not establish executable permissions.
    if (exact({"virtualprotect", "virtualprotectex"}) && exact({"virtualalloc", "virtualalloc2"}))
        return "allocate_protected_memory";
    if (exact({"virtualalloc", "virtualalloc2", "virtualalloc2fromapp"})) return "allocate_memory";
    if (exact({"virtualprotect", "virtualprotectex", "virtualprotectfromapp", "mprotect"})) return "change_protection";

    // --- hardware DMA / MemProcFS / LeechCore ---
    if (exact({"vmmdll_memwrite", "lcwrite", "lcwriteex"})) return "dma_write_memory";
    if (exact({"vmmdll_memread", "vmmdll_memreadex", "vmmdll_memreadpage",
               "vmmdll_scatter_executeread", "vmmdll_scatter_execute", "lcread", "lcreadex"}))
        return "dma_read_memory";
    if (exact({"vmmdll_pidgetfromname", "vmmdll_pidlist", "vmmdll_processgetinformation",
               "vmmdll_processgetinformationall"}))
        return "dma_find_process";
    if (exact({"vmmdll_map_getmodule", "vmmdll_map_getmodulefromname", "vmmdll_map_geteatz",
               "vmmdll_map_getiat", "vmmdll_processgetmodulebase"}))
        return "dma_query_modules";
    if (exact({"vmmdll_initialize", "vmmdll_initializeplugins"})) return "init_dma_vmm";
    if (exact({"lccreate", "lccreateex"})) return "init_leechcore";
    if (exact({"lccommand", "vmmdll_configget", "vmmdll_configset"})) return "configure_dma_device";

    // --- anti-analysis / privilege / enumeration / diagnostics ---
    if (exact({"isdebuggerpresent", "checkremotedebuggerpresent"})) return "check_debugger";
    if (win({"process32first", "process32next"}) || exact({"enumprocesses", "k32enumprocesses"})) return "enumerate_processes";
    if (win({"module32first", "module32next"}) || exact({"enumprocessmodules", "enumprocessmodulesex", "k32enumprocessmodules", "k32enumprocessmodulesex"})) return "enumerate_modules";
    if (exact({"thread32first", "thread32next"})) return "enumerate_threads";
    if (exact({"createtoolhelp32snapshot"})) return "create_system_snapshot";
    if (exact({"openprocess", "ntopenprocess", "zwopenprocess"})) return "open_process";
    if (exact({"virtualquery", "virtualqueryex", "ntqueryvirtualmemory", "zwqueryvirtualmemory"})) return "query_virtual_memory";
    if (exact({"deviceiocontrol", "ntdeviceiocontrolfile", "zwdeviceiocontrolfile"})) return "device_io_control";
    if (exact({"ntquerysysteminformation", "zwquerysysteminformation"})) return "query_system_info";
    if (exact({"ntqueryinformationprocess", "zwqueryinformationprocess"})) return "query_process_info";
    if (exact({"ntsetinformationthread", "zwsetinformationthread"})) return "set_thread_info";
    if (exact({"minidumpwritedump"})) return "write_minidump";
    if (win({"symfromaddr", "symfromname", "symgetmoduleinfo64", "symloadmoduleex", "syminitialize"})) return "resolve_debug_symbols";
    if (exact({"rtlcapturestackbacktrace"}) || win({"stackwalk64", "stackwalk"})) return "capture_stack_trace";
    if (exact({"adjusttokenprivileges"})) return "adjust_privileges";
    if (win({"lookupprivilegevalue", "lookupprivilegename", "lookupprivilegedisplayname"})) return "lookup_privilege";
    if (exact({"openprocesstoken", "openthreadtoken"})) return "open_access_token";

    // --- cryptography & compression ---
    if (exact({"cryptencrypt", "bcryptencrypt", "evp_encryptupdate", "evp_encryptfinal_ex"})) return "encrypt_data";
    if (exact({"cryptdecrypt", "bcryptdecrypt", "evp_decryptupdate", "evp_decryptfinal_ex"})) return "decrypt_data";
    if (exact({"crypthashdata", "cryptcreatehash", "bcryptcreatehash", "bcrypthashdata", "bcryptfinishhash", "bcrypthash",
               "evp_digest", "evp_digestupdate", "evp_digestfinal_ex", "sha1", "sha256", "sha512", "md5"})) return "hash_data";
    if (exact({"cryptgenrandom", "bcryptgenrandom", "rand_bytes", "getrandom"})) return "generate_random";
    if (win({"cryptverifysignature"}) || exact({"bcryptverifysignature"})) return "verify_signature";
    if (exact({"cryptprotectdata"})) return "protect_data";
    if (exact({"cryptunprotectdata"})) return "unprotect_data";
    if (exact({"cryptderivekey", "bcryptderivekeypbkdf2", "pkcs5_pbkdf2_hmac"})) return "derive_key";
    if (exact({"rtlcomputecrc32", "crc32", "adler32"})) return "compute_checksum";
    if (win({"cryptacquirecontext"}) || exact({"cryptgenkey", "cryptimportkey", "bcryptopenalgorithmprovider"})) return "crypto_init";
    if (exact({"rtldecompressbuffer", "rtldecompressbufferex", "uncompress", "uncompress2", "inflate",
               "lz4_decompress_safe", "zstd_decompress"})) return "decompress_data";
    if (exact({"rtlcompressbuffer", "compress", "compress2", "deflate", "zstd_compress"})) return "compress_data";

    // --- network ---
    if (win({"urldownloadtofile"})) return "download_file";

    // Keep the transport stage visible in a guessed name. A WinHTTP BOOL is
    // status, not the response content; ReceiveResponse/QueryHeaders alone do
    // not establish a payload read. WinINet can also carry FTP, so its generic
    // read/write calls acquire HTTP context only beside an HTTP-specific call.
    const bool requestSend = win({"httpsendrequest", "httpsendrequestex", "httpendrequest"}) ||
        exact({"winhttpsendrequest"});
    const bool requestBody = exact({"winhttpwritedata"});
    const bool requestCreate = win({"httpopenrequest"}) || exact({"winhttpopenrequest"});
    const bool requestHeaders = win({"httpaddrequestheaders"}) || exact({"winhttpaddrequestheaders"});
    const bool responseReceive = exact({"winhttpreceiveresponse"});
    // Query flags may select request headers too; the API spelling does not
    // establish response direction or an inbound payload.
    const bool queryHeaders = win({"httpqueryinfo"}) || exact({"winhttpqueryheaders"});
    const bool httpBodyRead = exact({"winhttpreaddata", "winhttpreaddataex"});
    const bool internetRead = exact({"internetreadfile"}) || win({"internetreadfileex"});
    const bool internetWrite = exact({"internetwritefile"});
    const bool httpContext = requestSend || requestBody || requestCreate || requestHeaders ||
        responseReceive || queryHeaders || httpBodyRead;
    const bool responseBody = httpBodyRead || (httpContext && internetRead);
    const bool sendsBody = requestBody || (httpContext && internetWrite);

    // Exact public C APIs only. Preserve underscores and reject arbitrary
    // vendor suffixes, mangled C++ methods and invented A/W variants. File JSON
    // readers/writers are deliberately excluded from HTTP payload candidates.
    const bool jsonParse = exact({"cjson_parse", "cjson_parsewithlength", "cjson_parsewithopts",
        "cjson_parsewithlengthopts", "json_loads", "json_loadb", "json_tokener_parse",
        "json_tokener_parse_ex", "json_tokener_parse_verbose", "yyjson_read", "yyjson_read_opts"});
    const bool jsonSerialize = exact({"cjson_print", "cjson_printunformatted", "cjson_printbuffered",
        "cjson_printpreallocated", "json_dumps", "json_dumpb", "json_object_to_json_string",
        "json_object_to_json_string_ext", "json_object_to_json_string_length", "yyjson_write",
        "yyjson_write_opts", "yyjson_mut_write", "yyjson_mut_write_opts", "yyjson_val_write",
        "yyjson_val_write_opts", "yyjson_mut_val_write", "yyjson_mut_val_write_opts"});
    const bool jsonFileRead = exact({"json_load_file", "json_loadf", "json_loadfd",
        "json_object_from_file", "json_object_from_fd", "yyjson_read_file", "yyjson_read_fp"});
    const bool jsonFileWrite = exact({"json_dump_file", "json_dumpf", "json_dumpfd",
        "json_object_to_file", "json_object_to_file_ext", "json_object_to_fd",
        "yyjson_write_file", "yyjson_write_fp", "yyjson_mut_write_file", "yyjson_mut_write_fp"});

    // Co-occurring JSON and HTTP APIs are useful navigation hints, but the
    // naming collector does not prove shared handles/buffers or path ordering.
    // Retain that uncertainty in the name and require an unsampled small body.
    const bool compoundScope = !evidence.bodySampled && !evidence.evidenceTruncated &&
        evidence.instrCount > 0 && evidence.instrCount <= 192 &&
        evidence.callCount > 0 && evidence.callCount <= 16 &&
        !jsonFileRead && !jsonFileWrite;
    if (compoundScope) {
        const bool jsonRequest = jsonSerialize && (requestSend || sendsBody);
        const bool jsonResponse = jsonParse && responseBody;
        if (jsonRequest && jsonResponse) return "json_http_exchange_candidate";
        if (jsonRequest) return "send_json_http_request_candidate";
        if (jsonResponse) return "parse_json_http_response_candidate";
    }
    if ((requestSend || sendsBody) && (responseBody || responseReceive))
        return evidence.bodySampled || evidence.evidenceTruncated
            ? "http_io" : "http_request_response_candidate";
    if (responseBody) return "read_http_response";
    if (requestSend) return "send_http_request";
    if (sendsBody) return "write_http_request_body";
    if (queryHeaders) return "query_http_headers";
    if (responseReceive) return "receive_http_response";
    if (requestCreate) return "build_http_request";
    if (requestHeaders) return "configure_http_request_headers";
    if (exact({"winhttpsetcredentials"})) return "set_http_credentials";
    if (exact({"winhttpconnect"})) return "open_http_connection";
    if (exact({"winhttpopen"})) return "open_http_session";
    if (internetRead && internetWrite) return "read_write_internet_data";
    if (internetRead) return "read_internet_data";
    if (internetWrite) return "write_internet_data";
    if (win({"internetopenurl"})) return "open_internet_url";
    if (win({"internetconnect"})) return "open_internet_connection";
    if (win({"internetopen"})) return "open_internet_session";
    // libcurl can transfer non-HTTP protocols too. Options/constants and URL
    // ownership would be needed before assigning an HTTP-specific operation.
    if (exact({"curl_easy_perform", "curl_multi_perform", "curl_multi_socket_action"}))
        return "perform_url_transfer";
    {
        const bool snd = exact({"send", "sendto", "sendmsg", "wsasend", "wsasendto", "wsasendmsg"});
        const bool rcv = exact({"recv", "recvfrom", "recvmsg", "wsarecv", "wsarecvfrom", "wsarecvmsg", "wsarecvex"});
        if (snd && rcv) return "net_transfer";
        if (snd)        return "net_send";
        if (rcv)        return "net_recv";
        if (exact({"connect", "wsaconnect", "connectex"})) return "net_connect";
        if (win({"wsasocket"}) || exact({"socket", "wsastartup", "bind", "listen", "accept", "acceptex", "wsaaccept"}))
            return "socket_setup";
        if (exact({"getaddrinfo", "gethostbyname", "inet_pton", "inet_ntop"})) return "resolve_network_address";
        if (exact({"closesocket", "shutdown"})) return "close_socket";
        if (exact({"setsockopt", "getsockopt", "wsaioctl"})) return "configure_socket";
    }

    // JSON processing remains useful when no transport operation is present.
    // A parser alone is not a validator, and getters do not imply a reply or
    // an authorization decision. Keep file operations separate from text APIs.
    if ((jsonParse || jsonFileRead) && (jsonSerialize || jsonFileWrite)) return "process_json";
    if (jsonFileRead) return "read_json_file";
    if (jsonFileWrite) return "write_json_file";
    if (jsonParse) return "parse_json";
    if (jsonSerialize) return "serialize_json";
    if (exact({"cjson_additemtoobject", "cjson_additemtoobjectcs", "cjson_additemtoarray",
            "cjson_addstringtoobject", "cjson_addnumbertoobject", "cjson_addbooltoobject",
            "cjson_addarraytoobject", "cjson_addobjecttoobject", "json_object_set",
            "json_object_set_new", "json_array_append", "json_array_append_new",
            "json_object_object_add", "json_object_object_add_ex", "json_object_array_add"}))
        return "build_json";
    // json_object_get is intentionally absent: Jansson uses it for lookup but
    // json-c uses the same export spelling only to retain a reference.
    if (exact({"cjson_getobjectitem", "cjson_getobjectitemcasesensitive", "cjson_getarrayitem",
            "json_array_get", "json_object_object_get",
            "json_object_object_get_ex", "json_object_array_get_idx", "yyjson_obj_get",
            "yyjson_obj_getn", "yyjson_arr_get"}))
        return "read_json_field";

    // --- registry ---
    const bool registryRead = win({"regqueryvalue", "regqueryvalueex", "reggetvalue", "regquerymultiplevalues"});
    const bool registryWrite = win({"regsetvalue", "regsetvalueex", "regsetkeyvalue"});
    if (registryRead && registryWrite) return "read_write_registry";
    if (registryWrite || win({"regcreatekey", "regcreatekeyex", "regcreatekeytransacted"})) return "write_registry";
    if (win({"regdeletekey", "regdeletekeyex", "regdeletekeytransacted", "regdeletevalue", "regdeletekeyvalue", "regdeletetree"})) return "delete_registry";
    if (registryRead || win({"regopenkey", "regopenkeyex", "regopenkeytransacted", "regenumkey", "regenumkeyex", "regenumvalue"})) return "read_registry";

    // --- process launch ---
    if (win({"createprocess", "createprocessasuser", "createprocesswithlogon", "createprocesswithtoken", "shellexecute", "shellexecuteex"}) || exact({"winexec", "system", "posix_spawn", "posix_spawnp", "execve", "execv", "execvp", "execl", "execlp", "execle"}))
        return "launch_process";

    // --- service control ---
    if (win({"createservice", "openscmanager", "startservice", "controlserviceex"}) || exact({"controlservice"}))
        return "manage_service";

    // --- filesystem ---
    const bool fileWrite = exact({"writefile", "writefileex", "writefilegather", "ntwritefile", "zwwritefile", "fwrite", "fwrite_s"});
    const bool fileRead = exact({"readfile", "readfileex", "readfilescatter", "ntreadfile", "zwreadfile", "fread", "fread_s"});
    if (fileRead && fileWrite) return "read_write_file";
    if (fileWrite) return "write_file";
    if (fileRead) return "read_file";
    // POSIX descriptors can also be sockets or pipes: the name must retain
    // that uncertainty instead of assuming every read()/write() is a file.
    const bool descriptorRead = exact({"read", "pread", "pread64", "readv", "preadv", "preadv2"});
    const bool descriptorWrite = exact({"write", "pwrite", "pwrite64", "writev", "pwritev", "pwritev2"});
    if (descriptorRead && descriptorWrite) return "read_write_descriptor";
    if (descriptorRead) return "read_descriptor";
    if (descriptorWrite) return "write_descriptor";
    if (win({"deletefile", "deletefiletransacted"}) || exact({"unlink", "unlinkat", "remove"})) return "delete_file";
    if (win({"copyfile", "copyfileex", "copyfiletransacted"}) || exact({"copyfile2"})) return "copy_file";
    if (win({"movefile", "movefileex", "movefiletransacted", "movefilewithprogress"}) || exact({"rename", "renameat", "renameat2"})) return "move_file";
    if (win({"findfirstfile", "findfirstfileex", "findfirstfiletransacted", "findnextfile"}) || exact({"readdir", "readdir64", "scandir", "scandir64"})) return "enumerate_files";
    if (win({"createfilemapping", "createfilemappingnuma", "openfilemapping"}) || exact({"mapviewoffile", "mapviewoffileex", "mmap", "mmap64"})) return "map_memory";
    if (win({"createfile", "createfiletransacted"}) || exact({"createfile2", "ntcreatefile", "ntopenfile", "zwcreatefile", "zwopenfile", "fopen", "fopen_s", "wfopen", "wfopen_s", "freopen", "open", "open64", "openat", "openat64", "creat"})) return "open_file";
    if (win({"getfileattributes", "getfileattributesex"}) || exact({"getfilesize", "getfilesizeex", "setfilepointer", "setfilepointerex", "getfileinformationbyhandle", "stat", "fstat", "lstat"})) return "query_file_info";
    if (win({"createdirectory", "createdirectoryex", "removedirectory"}) || exact({"mkdir", "rmdir"})) return "manage_directory";
    if (win({"gettemppath", "gettemppath2", "getcurrentdirectory", "shgetfolderpath", "getfullpathname"}) || exact({"shgetknownfolderpath", "getcwd"})) return "query_directory_path";

    // --- synchronization / library / ui / lifecycle ---
    if (win({"createmutex", "createmutexex", "openmutex"})) return "create_mutex";
    if (win({"createevent", "createeventex"})) return "create_event";
    if (exact({"setevent", "resetevent", "pulseevent"})) return "signal_event";
    if (exact({"entercriticalsection", "leavecriticalsection", "initializecriticalsection",
               "initializecriticalsectionandspincount", "acquiresrwlockexclusive", "releasesrwlockexclusive",
               "acquiresrwlockshared", "releasesrwlockshared", "releasemutex", "releasesemaphore",
               "pthread_mutex_lock", "pthread_mutex_unlock"})) return "sync_lock";
    if (exact({"createthread", "_beginthreadex", "pthread_create"})) return "spawn_thread";
    if (exact({"suspendthread", "resumethread", "terminatethread", "getthreadcontext", "setthreadcontext"})) return "control_thread";
    if (exact({"waitforsingleobject", "waitformultipleobjects", "waitforsingleobjectex"})) return "wait_object";
    const bool loadLibrary = win({"loadlibrary", "loadlibraryex"}) || exact({"dlopen", "dlmopen"});
    const bool resolveProc = exact({"getprocaddress", "dlsym", "dlvsym"});
    if (loadLibrary && resolveProc) return "resolve_imports";
    if (loadLibrary) return "load_library";
    if (resolveProc) return "resolve_proc";
    if (win({"getmodulehandle", "getmodulehandleex", "getmodulefilename", "getmodulefilenameex"})) return "query_module_info";
    if (exact({"winverifytrust", "winverifytrustex"})) return "verify_signature";
    if (win({"mapfileandchecksum"}) || exact({"checksummappedfile"})) return "compute_pe_checksum";
    if (win({"messagebox", "messageboxex", "messageboxindirect"})) return "show_message";
    if (win({"dialogboxparam", "createdialogparam", "getdlgitemtext", "setdlgitemtext",
             "getwindowtext", "setwindowtext", "senddlgitemmessage"}) ||
        exact({"getdlgitem", "isdlgbuttonchecked", "checkdlgbutton", "enddialog", "setdlgitemint", "getdlgitemint"}))
        return "dialog_ui";
    if (win({"createwindow", "createwindowex"})) return "create_window";
    if (win({"registerclass", "registerclassex"})) return "register_window_class";
    if (exact({"settimer", "killtimer"})) return "manage_timer";
    if (exact({"showwindow", "enablewindow", "setfocus", "destroywindow", "updatewindow",
               "invalidaterect", "movewindow", "setwindowpos"})) return "update_window_state";
    if (win({"getmessage", "peekmessage", "dispatchmessage", "defwindowproc", "postmessage"}) ||
        exact({"translatemessage", "postquitmessage"})) return "process_window_messages";
    if (exact({"openclipboard", "getclipboarddata", "setclipboarddata", "emptyclipboard"})) return "access_clipboard";
    if (exact({"getasynckeystate", "getkeystate", "getkeyboardstate"})) return "poll_keyboard_state";
    if (win({"setwindowshookex"})) return "install_window_hook";
    if (win({"writeconsole", "readconsole"})) return "console_io";
    if (exact({"fgets", "fgetws", "gets_s", "scanf", "scanf_s", "sscanf", "sscanf_s"})) return "read_input";
    if (exact({"exitprocess", "terminateprocess", "exit", "abort", "quick_exit"})) return "exit_process";
    if (win({"outputdebugstring"})) return "debug_print";
    if (win({"getcommandline"})) return "read_command_line";
    if (exact({"getsystemtime", "getlocaltime", "getsystemtimeasfiletime"})) return "query_system_time";
    if (exact({"sleep", "sleepex", "nanosleep", "usleep"})) return "sleep_wait";
    if (win({"formatmessage"})) return "format_system_error";
    if (win({"getenvironmentvariable"}) || exact({"getenv", "getenv_s", "secure_getenv"})) return "read_env";
    if (win({"setenvironmentvariable"}) || exact({"setenv", "putenv", "unsetenv"})) return "set_env";

    // --- weaker, generic helpers (only reached if nothing above matched) ---
    if (exact({"multibytetowidechar", "widechartomultibyte"})) return "convert_text_encoding";
    if (win({"wsprintf", "wvsprintf"}) || exact({"sprintf", "sprintf_s", "snprintf", "snprintf_s", "swprintf", "swprintf_s", "vsprintf", "vsprintf_s", "vsnprintf", "vsnprintf_s", "vswprintf", "vswprintf_s"})) return "format_string";
    if (exact({"printf", "printf_s", "fprintf", "fprintf_s", "vprintf", "vfprintf", "wprintf", "fwprintf", "puts", "fputs"})) return "print_output";
    if (exact({"strtol", "strtoul", "strtoll", "strtoull", "atoi", "atol", "atoll", "wcstol", "wcstoul", "wcstoll"})) return "parse_number";
    if (exact({"strstr", "strchr", "strrchr", "wcsstr", "wcschr", "wcsrchr", "memchr"})) return "search_buffer";
    if (win({"charlower", "charupper"}) || exact({"tolower", "toupper", "towlower", "towupper"})) return "transform_case";
    if (exact({"qsort", "bsearch"})) return "sort_or_search_array";
    if (win({"lstrcpy", "lstrcpyn"}) || exact({"strcpy", "strcpy_s", "strncpy", "strncpy_s", "wcscpy", "wcscpy_s", "wcsncpy", "wcsncpy_s", "strlcpy"})) return "copy_string";
    if (win({"lstrcat"}) || exact({"strcat", "strcat_s", "strncat", "strncat_s", "wcscat", "wcscat_s", "wcsncat", "wcsncat_s", "strlcat"})) return "concat_string";
    if (win({"lstrlen"}) || exact({"strlen", "strnlen", "strnlen_s", "wcslen", "wcsnlen", "wcsnlen_s"})) return "string_length";
    if (win({"lstrcmp", "lstrcmpi"}) || exact({"strcmp", "strncmp", "stricmp", "strnicmp", "strcasecmp", "strncasecmp", "wcscmp", "wcsncmp", "wcsicmp", "wcsnicmp", "memcmp", "wmemcmp"})) return "compare_buffer";
    if (exact({"memcpy", "memcpy_s", "memmove", "memmove_s", "wmemcpy", "wmemmove", "rtlmovememory", "rtlcopymemory"})) return "copy_memory";
    if (exact({"memset", "memset_s", "wmemset", "bzero", "explicit_bzero", "zeromemory", "rtlzeromemory", "rtlsecurezeromemory"})) return "fill_memory";
    if (exact({"malloc", "calloc", "realloc", "reallocarray", "heapalloc", "heaprealloc", "rtlallocateheap", "localalloc", "localrealloc", "globalalloc", "globalrealloc", "aligned_alloc", "aligned_malloc", "posix_memalign"})) return "allocate_buffer";
    // Exact `free`: substring matching misclassified FreeLibrary/VirtualFree as
    // CRT buffer releases (their thin-wrapper names are more truthful).
    if (exact({"free", "heapfree", "rtlfreeheap", "localfree", "globalfree", "aligned_free"})) return "free_buffer";
    return "";
}

// A lone distinctive identifier can be an embedded symbol (__FUNCTION__ or a
// logging name). Plain TitleCase labels are ordinary data, and several distinct
// identifiers describe competing contexts rather than a whole-function name.
std::string identifierString(const std::vector<std::string>& strings) {
    std::string candidate;
    for (const std::string& s : strings) {
        if (s.size() < 4 || s.size() > 40) continue;
        if (!(std::isalpha((unsigned char)s[0]) || s[0] == '_')) continue;
        bool ok = true, hasUpper = false, hasLower = false, hasUnder = false, hasDigit = false;
        bool internalCapital = false;
        for (size_t i = 0; i < s.size(); ++i) {
            const char c = s[i];
            if (!(std::isalnum((unsigned char)c) || c == '_')) { ok = false; break; }
            if (std::isupper((unsigned char)c)) {
                hasUpper = true;
                internalCapital |= i > 0 && std::islower((unsigned char)s[i - 1]);
            }
            if (std::islower((unsigned char)c)) hasLower = true;
            if (c == '_') hasUnder = true;
            if (std::isdigit((unsigned char)c)) hasDigit = true;
        }
        if (!ok) continue;
        // A short lowercase word ("error", "password", "success") is data, not
        // credible embedded symbol evidence.  Require an identifier-shaped cue.
        if (!((internalCapital && hasLower) || hasUnder || (hasUpper && hasDigit))) continue;
        if (isAnonymousSubName(s)) continue;             // don't rename A to B's placeholder
        std::string low = nameKey(s);
        if (low == "__function__" || low == "__file__" || low == "__line__") continue;
        if (!candidate.empty() && nameKey(candidate) != low) return {};
        candidate = s;
    }
    return candidate;
}

std::string compactLower(const std::string& s) {
    std::string out; out.reserve(s.size());
    for (char c : s)
        if (!std::isspace((unsigned char)c)) out.push_back((char)std::tolower((unsigned char)c));
    return out;
}

bool isFrameNoise(const Instruction& in, bool sawRet) {
    const std::string m = nameKey(in.mnemonic);
    const std::string o = compactLower(in.operands);
    if (m == "nop" || m == "endbr64" || m == "endbr32" || m == "leave") return true;
    // INT3 is common alignment after a completed body, but before the first RET
    // it is an observable trap and must not turn "int3; ret" into nullsub.
    if (sawRet && m == "int3") return true;
    if ((m == "push" || m == "pop") && (o == "rbp" || o == "ebp")) return true;
    if (m == "mov" && (o == "rbp,rsp" || o == "ebp,esp")) return true;
    return false;
}

bool zeroLiteral(std::string s) {
    while (!s.empty() && (s.front() == '#' || s.front() == '$')) s.erase(s.begin());
    if (s.size() >= 2 && s[0] == '0' && s[1] == 'x') s.erase(0, 2);
    if (!s.empty() && s.back() == 'h') s.pop_back();
    if (s.empty()) return false;
    for (char c : s) if (c != '0') return false;
    return true;
}

bool isConditionalBranch(const Instruction& in) {
    if (in.flow.kind != FlowKind::None)
        return in.flow.kind == FlowKind::ConditionalBranch;
    if (!in.isBranch || in.isCall || in.isRet) return false;
    const std::string m = nameKey(in.mnemonic);
    if (m.size() >= 2 && m[0] == 'j' && m != "jmp" && m != "jmpf") return true;
    return m == "beq" || m == "bne" || m == "b.eq" || m == "b.ne" ||
           m == "cbz" || m == "cbnz";
}

// A tail transfer is not tied to x86's JMP spelling. Decoder flow takes
// precedence over legacy flags, and computed switches / delay-slot transfers
// cannot establish a simple import thunk or a complete terminal API operation.
bool isSimpleTailTransfer(const Instruction& in) {
    if (in.flow.delaySlots || !in.extraTargets.empty() ||
        in.switchInfo.defaultTargetValid || !in.switchInfo.cases.empty()) return false;
    if (in.flow.kind != FlowKind::None)
        return in.flow.kind == FlowKind::UnconditionalBranch ||
               in.flow.kind == FlowKind::IndirectBranch;
    return in.isBranch && !in.isCall && !in.isRet && nameKey(in.mnemonic) == "jmp";
}

// Only equality/inequality branches consume the Boolean zero test. TEST also
// clears CF/OF and computes parity/sign, so accepting JC/JO/JP would turn a
// constant or unrelated flag decision into false online-state evidence.
bool isZeroEqualityBranch(const Instruction& in) {
    if (!isConditionalBranch(in)) return false;
    const std::string m = nameKey(in.mnemonic);
    return m == "je" || m == "jz" || m == "jne" || m == "jnz" ||
           m == "beq" || m == "bne" || m == "b.eq" || m == "b.ne";
}

std::vector<std::string> compactOperands(const Instruction& in) {
    std::vector<std::string> result;
    const std::string text = compactLower(in.operands);
    size_t start = 0;
    while (start <= text.size()) {
        const size_t comma = text.find(',', start);
        result.push_back(text.substr(start, comma == std::string::npos
            ? std::string::npos : comma - start));
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return result;
}

bool isAbiAccumulator(const std::string& value) {
    // Imported BOOL/int/status APIs return at least 32 bits. A low-byte test
    // can report zero when the full return is nonzero (for example 0x100).
    return value == "eax" || value == "rax" ||
           value == "r0" || value == "w0" || value == "x0" ||
           value == "v0" || value == "$v0" || value == "$2" ||
           value == "r3" || value == "a0" || value == "x10";
}

bool isDirectBranchAccumulator(const std::string& value) {
    return value == "v0" || value == "$v0" || value == "$2" ||
           value == "a0" || value == "x10";
}

bool isNamedZeroRegister(const std::string& value) {
    return value == "zero" || value == "$zero";
}

bool branchTestsAccumulatorForZero(const Instruction& in) {
    const std::string m = nameKey(in.mnemonic);
    const auto operands = compactOperands(in);
    if ((m == "cbz" || m == "cbnz") && !operands.empty())
        return operands[0] == "r0" || operands[0] == "w0" || operands[0] == "x0";
    // MIPS and RISC-V encode the zero comparison in BEQ/BNE itself.
    if ((m == "beq" || m == "bne") && operands.size() >= 2)
        return (isDirectBranchAccumulator(operands[0]) && isNamedZeroRegister(operands[1])) ||
               (isNamedZeroRegister(operands[0]) && isDirectBranchAccumulator(operands[1]));
    return false;
}

// Canonical zero comparisons for the supported native ABIs. Restricting this to
// the ABI return register avoids mistaking an unrelated branch for result flow.
bool testsAccumulatorForZero(const Instruction& in) {
    const std::string m = nameKey(in.mnemonic);
    const auto operands = compactOperands(in);
    if (operands.size() < 2) return false;
    if (m == "test") return isAbiAccumulator(operands[0]) && operands[0] == operands[1];
    if (m == "cmp")
        return (isAbiAccumulator(operands[0]) && zeroLiteral(operands[1])) ||
               (zeroLiteral(operands[0]) && isAbiAccumulator(operands[1]));
    // PowerPC optionally prefixes the comparison with a CR field operand.
    if (m == "cmpwi" || m == "cmplwi" || m == "cmpdi" || m == "cmpldi") {
        const std::string& value = operands[operands.size() - 2];
        const std::string& zero = operands.back();
        return value == "r3" && zeroLiteral(zero);
    }
    return false;
}

// BOOL normalization is an x86-specific full-accumulator pattern.  Do not let
// a low-byte TEST feed it: SETcc writes only AL, and returning that partial EAX
// without the following MOVZX is not a valid normalized Win32 BOOL result.
bool testsFullX86AccumulatorForZero(const Instruction& in) {
    const std::string m = nameKey(in.mnemonic);
    const std::string o = compactLower(in.operands);
    const size_t comma = o.find(',');
    if (comma == std::string::npos) return false;
    const std::string a = o.substr(0, comma);
    const std::string b = o.substr(comma + 1);
    auto accumulator = [](const std::string& value) {
        return value == "eax" || value == "rax";
    };
    if (m == "test") return accumulator(a) && a == b;
    if (m == "cmp")
        return (accumulator(a) && zeroLiteral(b)) ||
               (zeroLiteral(a) && accumulator(b));
    return false;
}

bool setsZeroEqualityIntoAl(const Instruction& in) {
    const std::string m = nameKey(in.mnemonic);
    if (m != "sete" && m != "setz" && m != "setne" && m != "setnz") return false;
    return compactLower(in.operands) == "al";
}

bool zeroExtendsAlIntoEax(const Instruction& in) {
    return nameKey(in.mnemonic) == "movzx" && compactLower(in.operands) == "eax,al";
}

bool setsZeroEqualityIntoAarch64Accumulator(const Instruction& in) {
    if (nameKey(in.mnemonic) != "cset") return false;
    const auto operands = compactOperands(in);
    if (operands.size() != 2 || (operands[0] != "w0" && operands[0] != "x0"))
        return false;
    return operands[1] == "eq" || operands[1] == "ne";
}

bool normalizesAccumulatorDirectly(const Instruction& in) {
    const std::string m = nameKey(in.mnemonic);
    if (m != "seqz" && m != "snez") return false;
    const auto operands = compactOperands(in);
    return operands.size() == 2 && isDirectBranchAccumulator(operands[0]) &&
           operands[0] == operands[1];
}

// A direct BOOL-return wrapper commonly tears down its ABI frame between the
// imported call and RET.  These operations leave EAX intact; no other work is
// allowed in the direct-return pattern.
bool isReturnValueTransparentFrameOp(const Instruction& in) {
    if (isFrameNoise(in, false)) return true;
    const std::string m = nameKey(in.mnemonic);
    const std::string o = compactLower(in.operands);
    const size_t comma = o.find(',');
    const std::string dst = o.substr(0, comma);
    if (m == "add" && (dst == "rsp" || dst == "esp")) return true;
    if (m == "mov" && (o == "rsp,rbp" || o == "esp,ebp")) return true;
    if (m == "pop" && (o == "rbx" || o == "ebx" || o == "rcx" || o == "ecx" ||
        o == "rdx" || o == "edx" || o == "rsi" || o == "esi" || o == "rdi" || o == "edi" ||
        o == "r8" || o == "r9" || o == "r10" || o == "r11" || o == "r12" ||
        o == "r13" || o == "r14" || o == "r15")) return true;
    return m == "lea" && (dst == "rsp" || dst == "esp");
}

bool zeroesAccumulator(const Instruction& in) {
    const std::string m = nameKey(in.mnemonic);
    const std::string o = compactLower(in.operands);
    if ((m == "xor" || m == "sub") && (o == "eax,eax" || o == "rax,rax")) return true;
    if (m != "mov") return false;
    size_t comma = o.find(',');
    if (comma == std::string::npos) return false;
    const std::string dst = o.substr(0, comma);
    return (dst == "eax" || dst == "rax") && zeroLiteral(o.substr(comma + 1));
}

bool setsAccumulatorToOne(const Instruction& in) {
    const std::string m = nameKey(in.mnemonic);
    if (m != "mov") return false;
    const std::string o = compactLower(in.operands);
    size_t comma = o.find(',');
    if (comma == std::string::npos) return false;
    const std::string dst = o.substr(0, comma);
    const std::string src = o.substr(comma + 1);
    return (dst == "eax" || dst == "rax") && (src == "1" || src == "0x1" || src == "0x01");
}

// Recognize high-signal cryptographic, checksum, or compact byte-loop signatures
// directly from decoded immediates and loop back-edges. Always surfaces as a
// low-confidence *_candidate name so heuristics are never confused with symbols.
std::string detectAlgorithmSignature(const std::vector<Instruction>& insns,
                                     bool hasControlBranch, int callCount) {
    if (insns.empty() || insns.size() > 384) return {};
    bool sawFnv32Basis = false, sawFnv32Prime = false;
    bool sawFnv64Basis = false, sawFnv64Prime = false;
    bool sawCrc32Poly = false;
    bool sawDjb2Seed = false, sawDjb2Mul = false;
    bool sawSdbmConst = false, sawShl6 = false, sawShl16 = false;
    bool sawAdlerMod = false;
    bool sawTeaDelta = false;
    int sha256ConstHits = 0;
    int sha1ConstHits = 0;
    int murmur3ConstHits = 0;
    bool sawMd5InitA = false, sawMd5T1 = false;
    bool sawNibbleMask = false, sawShift4 = false, sawHexAscii = false;
    bool sawB64Mask = false, sawShift6 = false;
    bool sawBackwardBranch = false;
    bool sawByteXor = false;
    bool sawByteZeroCmp = false;
    bool sawRepneScasb = false;
    bool sawRepMovs = false, sawRepStos = false, sawRepeCmps = false;
    bool sawMulOrImul = false;

    for (const auto& in : insns) {
        const std::string m = nameKey(in.mnemonic);
        const std::string o = compactLower(in.operands);
        if (m == "mul" || m == "imul") sawMulOrImul = true;
        if (m == "repne scasb" || (m == "scasb" && o.empty())) sawRepneScasb = true;
        if (m == "rep movsb" || m == "rep movsd" || m == "rep movsq") sawRepMovs = true;
        if (m == "rep stosb" || m == "rep stosd" || m == "rep stosq") sawRepStos = true;
        if (m == "repe cmpsb" || m == "repz cmpsb") sawRepeCmps = true;
        if (in.isBranch && !InstructionIsCall(in)) {
            uint64_t target = 0;
            if (TryGetDirectTarget(in, target) && target <= in.address)
                sawBackwardBranch = true;
        }
        if (m == "xor" && o != "eax,eax" && o != "rax,rax" && o != "ecx,ecx" &&
            o != "edx,edx" && o != "ebx,ebx" && o != "esi,esi" && o != "edi,edi" &&
            o != "r8d,r8d" && o != "r9d,r9d") {
            if (o.find("byte") != std::string::npos || o.find("al,") != std::string::npos ||
                o.find(",al") != std::string::npos || o.find("dl,") != std::string::npos ||
                o.find(",dl") != std::string::npos || o.find("cl,") != std::string::npos ||
                o.find(",cl") != std::string::npos || o.find("bl,") != std::string::npos) {
                sawByteXor = true;
            }
        }
        if ((m == "cmp" && o.find("byte") != std::string::npos &&
             (o.ends_with(",0") || o.ends_with(",0x0") || o.ends_with(",0x00"))) ||
            (m == "test" && (o == "al,al" || o == "dl,dl" || o == "cl,cl" || o == "bl,bl"))) {
            sawByteZeroCmp = true;
        }
        for (const auto& op : in.typedOperands) {
            if (op.kind != OperandKind::Immediate || op.pcRelative) continue;
            const uint64_t v = op.immediate;
            const uint32_t v32 = static_cast<uint32_t>(v);
            if (v32 == 0x811C9DC5u) sawFnv32Basis = true;
            if (v32 == 0x01000193u) sawFnv32Prime = true;
            if (v == 0xCBF29CE484222325ull) sawFnv64Basis = true;
            if (v == 0x00000100000001B3ull) sawFnv64Prime = true;
            if (v32 == 0xEDB88320u || v32 == 0x82F63B78u) sawCrc32Poly = true;
            if (v == 5381u) sawDjb2Seed = true;
            if ((m == "imul" && v == 33u) || (m == "shl" && v == 5u)) sawDjb2Mul = true;
            if (v32 == 65599u) sawSdbmConst = true;
            if (m == "shl" && v == 6u) sawShl6 = true;
            if (m == "shl" && v == 16u) sawShl16 = true;
            if (v32 == 65521u) sawAdlerMod = true;
            if (v32 == 0x9E3779B9u || v32 == 0xC6EF3720u) sawTeaDelta = true;
            if (v32 == 0x428A2F98u || v32 == 0x71374491u ||
                v32 == 0x6A09E667u || v32 == 0xBB67AE85u) ++sha256ConstHits;
            if (v32 == 0x5A827999u || v32 == 0x6ED9EBA1u ||
                v32 == 0x8F1BBCDCu || v32 == 0xCA62C1D6u) ++sha1ConstHits;
            if (v32 == 0xCC9E2D51u || v32 == 0x1B873593u ||
                v32 == 0x85EBCA6Bu || v32 == 0xC2B2AE35u) ++murmur3ConstHits;
            if (v32 == 0x67452301u) sawMd5InitA = true;
            if (v32 == 0xD76AA478u) sawMd5T1 = true;
            if (m == "and" && v == 0x0Fu) sawNibbleMask = true;
            if ((m == "shr" || m == "shl") && v == 4u) sawShift4 = true;
            if ((m == "add" || m == "sub" || m == "cmp") &&
                (v == 0x30u || v == 0x37u || v == 0x57u || v == 0x61u)) sawHexAscii = true;
            if (m == "and" && v == 0x3Fu) sawB64Mask = true;
            if ((m == "shr" || m == "shl") && v == 6u) sawShift6 = true;
        }
    }

    if (sawFnv64Basis || (sawFnv64Prime && sawBackwardBranch)) return "fnv1a_64";
    if ((sawFnv32Basis && sawFnv32Prime) || (sawFnv32Basis && sawBackwardBranch) ||
        (sawFnv32Prime && sawBackwardBranch)) return "fnv1a_32";
    if (sawCrc32Poly) return "crc32";
    if (sha256ConstHits >= 2) return "sha256";
    if (sha1ConstHits >= 2) return "sha1";
    if (murmur3ConstHits >= 2) return "murmur3";
    if (sawMd5InitA && sawMd5T1) return "md5";
    if (sawTeaDelta && sawBackwardBranch) return "tea_xtea";
    if (sawDjb2Seed && sawDjb2Mul && sawBackwardBranch) return "djb2";
    if ((sawSdbmConst || (sawShl6 && sawShl16)) && sawBackwardBranch) return "sdbm";
    if (sawAdlerMod && sawBackwardBranch) return "adler32";
    if (sawNibbleMask && sawShift4 && sawHexAscii && sawBackwardBranch && callCount <= 1) return "hex_codec";
    if (sawB64Mask && sawShift6 && sawBackwardBranch && callCount <= 1) return "base64";
    if (callCount == 0 && insns.size() <= 48) {
        if (sawRepMovs) return "memcpy_loop";
        if (sawRepStos) return "memset_loop";
        if (sawRepeCmps) return "memcmp_loop";
        if (hasControlBranch) {
            if (sawRepneScasb) return "strlen_loop";
            if (sawBackwardBranch && sawByteXor && !sawMulOrImul) return "xor_loop";
            if (sawBackwardBranch && sawByteZeroCmp && !sawByteXor && !sawMulOrImul && insns.size() <= 24)
                return "strlen_loop";
        }
    }
    return {};
}

// Conservative x86 accumulator-clobber tracking for ret_zero.  False negatives
// are preferable to claiming "returns 0" after a later write made that untrue.
bool writesAccumulator(const Instruction& in) {
    const auto accumulator = [](const std::string& reg) {
        return reg == "rax" || reg == "eax" || reg == "ax" || reg == "al" || reg == "ah";
    };
    for (const auto& operand : in.typedOperands)
        if (operand.kind == OperandKind::Register && OperandWrites(operand.access) &&
            accumulator(nameKey(operand.registerName))) return true;
    for (const auto& reg : in.registersWritten)
        if (accumulator(nameKey(reg))) return true;
    const std::string m = nameKey(in.mnemonic);
    const std::string o = compactLower(in.operands);
    size_t comma = o.find(',');
    const std::string dst = o.substr(0, comma);
    const bool explicitAcc = accumulator(dst);
    if (explicitAcc && m != "cmp" && m != "test" && m != "bt" && m != "push") return true;
    if ((m == "xchg" || m == "xadd") && comma != std::string::npos &&
        accumulator(o.substr(comma + 1))) return true;
    return m == "mul" || (m == "imul" && comma == std::string::npos) ||
           m == "div" || m == "idiv" ||
           m == "cpuid" || m == "rdtsc" || m == "rdtscp" || m == "xgetbv" ||
           m == "cmpxchg" || m == "cmpxchg8b" || m == "cmpxchg16b" ||
           m == "syscall" || m == "sysenter" || m == "lahf" || m == "popad" ||
           m.rfind("lods", 0) == 0;
}

// MOV-class instructions do not disturb the flags established by TEST/CMP.
// Decoder flag metadata is authoritative when it reports a write; the mnemonic
// allow-list keeps scripted/legacy decoders conservative when that metadata is
// absent. This is intentionally narrower than "flagsWritten == 0" because an
// old decoder may leave the mask empty for ADD/SUB too.
bool preservesEqualityFlags(const Instruction& in) {
    if (in.flagsWritten != 0) return false;
    const std::string m = nameKey(in.mnemonic);
    return m == "mov" || m == "movzx" || m == "movsx" || m == "movsxd" ||
           m == "movsd" || m == "lea" || m == "nop" || m == "endbr64" ||
           m == "endbr32" || m == "push" || m == "pop";
}

std::string x86RegisterFamily(std::string reg) {
    reg = nameKey(reg);
    static const std::pair<const char*, const char*> kAliases[] = {
        {"rax", "rax"}, {"eax", "rax"}, {"ax", "rax"}, {"al", "rax"}, {"ah", "rax"},
        {"rbx", "rbx"}, {"ebx", "rbx"}, {"bx", "rbx"}, {"bl", "rbx"}, {"bh", "rbx"},
        {"rcx", "rcx"}, {"ecx", "rcx"}, {"cx", "rcx"}, {"cl", "rcx"}, {"ch", "rcx"},
        {"rdx", "rdx"}, {"edx", "rdx"}, {"dx", "rdx"}, {"dl", "rdx"}, {"dh", "rdx"},
        {"rsi", "rsi"}, {"esi", "rsi"}, {"si", "rsi"}, {"sil", "rsi"},
        {"rdi", "rdi"}, {"edi", "rdi"}, {"di", "rdi"}, {"dil", "rdi"},
        {"rbp", "rbp"}, {"ebp", "rbp"}, {"bp", "rbp"}, {"bpl", "rbp"},
        {"rsp", "rsp"}, {"esp", "rsp"}, {"sp", "rsp"}, {"spl", "rsp"},
    };
    for (const auto& [alias, family] : kAliases)
        if (reg == alias) return family;
    if (reg.size() >= 2 && reg[0] == 'r' && std::isdigit((unsigned char)reg[1])) {
        size_t digits = 1;
        while (digits < reg.size() && std::isdigit((unsigned char)reg[digits])) ++digits;
        if (digits > 1 && digits <= 3 &&
            (digits == reg.size() || (digits + 1 == reg.size() &&
             (reg.back() == 'd' || reg.back() == 'w' || reg.back() == 'b'))))
            return reg.substr(0, digits);
    }
    return {};
}

std::string memoryKey(const std::string& operand) {
    const std::string value = compactLower(operand);
    const size_t open = value.find('[');
    const size_t close = open == std::string::npos ? std::string::npos : value.find(']', open + 1);
    if (open == std::string::npos || close == std::string::npos) return {};
    return value.substr(open, close - open + 1);
}

std::string memoryBaseFamily(const std::string& operand) {
    const std::string key = memoryKey(operand);
    if (key.size() < 3) return {};
    size_t at = 1;
    while (at + 2 < key.size() && key[at] == '_') ++at;
    size_t end = at;
    while (end + 1 < key.size() && std::isalnum((unsigned char)key[end])) ++end;
    return x86RegisterFamily(key.substr(at, end - at));
}

std::string memoryBaseRegister(const std::string& operand) {
    const std::string key = memoryKey(operand);
    if (key.size() < 3) return {};
    size_t at = 1, end = at;
    while (end + 1 < key.size() && std::isalnum((unsigned char)key[end])) ++end;
    return key.substr(at, end - at);
}

bool isStackMemory(const std::string& operand) {
    const std::string base = memoryBaseFamily(operand);
    return base == "rsp" || base == "rbp";
}

bool isWin64StackMemory(const std::string& operand) {
    const std::string base = memoryBaseRegister(operand);
    return base == "rsp" || base == "rbp";
}

bool instructionWritesX86Family(const Instruction& in, const std::string& family) {
    for (const TypedOperand& operand : in.typedOperands)
        if (operand.kind == OperandKind::Register && OperandWrites(operand.access) &&
            x86RegisterFamily(operand.registerName) == family)
            return true;
    for (const std::string& reg : in.registersWritten)
        if (x86RegisterFamily(reg) == family) return true;

    const auto operands = compactOperands(in);
    if (operands.empty() || x86RegisterFamily(operands[0]) != family) return false;
    const std::string m = nameKey(in.mnemonic);
    return m != "cmp" && m != "test" && m != "bt" && m != "push";
}

bool isByteMemory(const std::string& operand) {
    const std::string value = compactLower(operand);
    return value.find("byteptr[") != std::string::npos;
}

bool oneLiteral(std::string value) {
    value = compactLower(value);
    while (!value.empty() && (value.front() == '#' || value.front() == '$')) value.erase(value.begin());
    if (value.size() >= 2 && value[0] == '0' && value[1] == 'x') value.erase(0, 2);
    if (!value.empty() && value.back() == 'h') value.pop_back();
    while (value.size() > 1 && value.front() == '0') value.erase(value.begin());
    return value == "1";
}

int booleanLiteral(const std::string& value) {
    if (zeroLiteral(compactLower(value))) return 0;
    if (oneLiteral(value)) return 1;
    return -1;
}

bool writesBooleanToReturn(const Instruction& in, int expected) {
    const std::string m = nameKey(in.mnemonic);
    const auto operands = compactOperands(in);
    if ((m == "xor" || m == "sub") && expected == 0 && operands.size() == 2 &&
        operands[0] == operands[1] && x86RegisterFamily(operands[0]) == "rax")
        return true;
    return m == "mov" && operands.size() == 2 &&
           x86RegisterFamily(operands[0]) == "rax" &&
           booleanLiteral(operands[1]) == expected;
}

bool writesBooleanToStack(const Instruction& in, std::string& slot, int& value) {
    if (nameKey(in.mnemonic) != "mov") return false;
    const auto operands = compactOperands(in);
    if (operands.size() != 2 || !isStackMemory(operands[0])) return false;
    value = booleanLiteral(operands[1]);
    if (value < 0) return false;
    slot = memoryKey(operands[0]);
    return !slot.empty();
}

bool loadsBooleanStackToReturn(const Instruction& in, const std::string& slot) {
    const std::string m = nameKey(in.mnemonic);
    if (m != "mov" && m != "movzx" && m != "movsx" && m != "movsxd") return false;
    const auto operands = compactOperands(in);
    return operands.size() == 2 && x86RegisterFamily(operands[0]) == "rax" &&
           memoryKey(operands[1]) == slot;
}

bool setsEqualityIntoCppBool(const Instruction& in) {
    const std::string m = nameKey(in.mnemonic);
    return (m == "sete" || m == "setz") && compactLower(in.operands) == "al";
}

enum class NumericValue : uint8_t { Unknown, Input, EndPointer, TailByte, AdvancedEnd };

using NumericValues = std::unordered_map<std::string, NumericValue>;

NumericValue numericOperandValue(const std::string& operand,
                                 const NumericValues& values,
                                 const std::string& endSlot,
                                 const std::string& inputIdentity) {
    const std::string mem = memoryKey(operand);
    if (!mem.empty()) {
        if (mem == endSlot) return NumericValue::EndPointer;
        if (inputIdentity.rfind("mem:", 0) == 0 && mem == inputIdentity.substr(4))
            return NumericValue::Input;
        if (isByteMemory(operand)) {
            const auto found = values.find(memoryBaseFamily(operand));
            if (found != values.end() &&
                (found->second == NumericValue::EndPointer ||
                 found->second == NumericValue::AdvancedEnd))
                return NumericValue::TailByte;
        }
        return NumericValue::Unknown;
    }
    const std::string family = x86RegisterFamily(operand);
    if (family.empty()) return NumericValue::Unknown;
    if (inputIdentity.rfind("reg:", 0) == 0 && family == inputIdentity.substr(4))
        return NumericValue::Input;
    const auto found = values.find(family);
    return found == values.end() ? NumericValue::Unknown : found->second;
}

void clearWin64VolatileNumericValues(NumericValues& values) {
    for (const char* reg : {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"})
        values.erase(reg);
}

void updateNumericValues(const Instruction& in, NumericValues& values,
                         const std::string& endSlot,
                         const std::string& inputIdentity) {
    const std::string m = nameKey(in.mnemonic);
    const auto operands = compactOperands(in);
    if (operands.empty()) return;
    const std::string dst = x86RegisterFamily(operands[0]);
    if (dst.empty()) return;

    if ((m == "mov" || m == "movzx" || m == "movsx" || m == "movsxd") &&
        operands.size() == 2) {
        values[dst] = numericOperandValue(operands[1], values, endSlot, inputIdentity);
        return;
    }
    if (m == "inc") {
        const auto found = values.find(dst);
        values[dst] = found != values.end() && found->second == NumericValue::EndPointer
            ? NumericValue::AdvancedEnd : NumericValue::Unknown;
        return;
    }
    if (m == "add" && operands.size() == 2 && oneLiteral(operands[1])) {
        const auto found = values.find(dst);
        values[dst] = found != values.end() && found->second == NumericValue::EndPointer
            ? NumericValue::AdvancedEnd : NumericValue::Unknown;
        return;
    }

    // Instructions whose first operand is read-only do not invalidate it.
    if (m == "cmp" || m == "test" || m == "bt" || m == "push" ||
        m == "call" || m == "jmp" || isConditionalBranch(in))
        return;
    values.erase(dst);
}

bool equalityBranch(const Instruction& in, bool& equalityTakesTarget) {
    if (!isZeroEqualityBranch(in)) return false;
    const std::string m = nameKey(in.mnemonic);
    equalityTakesTarget = m == "je" || m == "jz" || m == "beq" || m == "b.eq";
    return true;
}

size_t instructionIndexAt(const std::unordered_map<uint64_t, size_t>& indices,
                          uint64_t address, size_t missing) {
    const auto found = indices.find(address);
    return found == indices.end() ? missing : found->second;
}

size_t branchPathIndex(const std::vector<Instruction>& insns,
                       const std::unordered_map<uint64_t, size_t>& indices,
                       size_t branchIndex, bool takeTarget) {
    if (branchIndex >= insns.size()) return insns.size();
    const Instruction& branch = insns[branchIndex];
    uint64_t address = 0;
    if (takeTarget) {
        if (!TryGetDirectTarget(branch, address)) return insns.size();
    } else {
        if (branch.address > (std::numeric_limits<uint64_t>::max)() - branch.length)
            return insns.size();
        address = branch.address + branch.length;
    }
    return instructionIndexAt(indices, address, insns.size());
}

bool pathStartsWithReturnBoolean(const std::vector<Instruction>& insns,
                                 size_t start, int expected) {
    for (size_t i = start, budget = 0; i < insns.size() && budget < 5; ++i, ++budget) {
        if (writesBooleanToReturn(insns[i], expected)) return true;
        const std::string m = nameKey(insns[i].mnemonic);
        if (m == "nop" || m == "endbr64" || m == "endbr32") continue;
        break;
    }
    return false;
}

bool findStackBooleanOnPath(const std::vector<Instruction>& insns, size_t start,
                            int expected, size_t& storeAt, std::string& slot) {
    for (size_t i = start, budget = 0; i < insns.size() && budget < 5; ++i, ++budget) {
        int value = -1;
        std::string candidate;
        if (writesBooleanToStack(insns[i], candidate, value)) {
            if (value != expected) return false;
            storeAt = i;
            slot = std::move(candidate);
            return true;
        }
        const std::string m = nameKey(insns[i].mnemonic);
        if (m == "nop" || m == "endbr64" || m == "endbr32") continue;
        break;
    }
    return false;
}

bool canonicalBooleanFromZeroTest(const std::vector<Instruction>& insns,
                                  const std::unordered_map<uint64_t, size_t>& indices,
                                  size_t zeroTestAt) {
    size_t consumer = zeroTestAt + 1;
    for (; consumer < insns.size() && consumer <= zeroTestAt + 4; ++consumer) {
        if (setsEqualityIntoCppBool(insns[consumer])) return true;
        if (!preservesEqualityFlags(insns[consumer])) break;
    }
    if (consumer >= insns.size()) return false;
    bool equalityTakesTarget = false;
    if (!equalityBranch(insns[consumer], equalityTakesTarget)) return false;
    const size_t zeroPath = branchPathIndex(insns, indices, consumer, equalityTakesTarget);
    const size_t nonzeroPath = branchPathIndex(insns, indices, consumer, !equalityTakesTarget);
    if (zeroPath == insns.size() || nonzeroPath == insns.size()) return false;

    size_t oneAt = 0, zeroAt = 0;
    std::string oneSlot, zeroSlot;
    if (!findStackBooleanOnPath(insns, zeroPath, 1, oneAt, oneSlot) ||
        !findStackBooleanOnPath(insns, nonzeroPath, 0, zeroAt, zeroSlot) ||
        oneSlot.empty() || oneSlot != zeroSlot)
        return false;
    const size_t afterStores = (std::max)(oneAt, zeroAt) + 1;
    for (size_t i = afterStores; i < insns.size() && i <= afterStores + 10; ++i)
        if (loadsBooleanStackToReturn(insns[i], oneSlot)) return true;
    return false;
}

bool terminatorZeroTest(const Instruction& in, const NumericValues& values,
                        const std::string& endSlot, const std::string& inputIdentity) {
    const std::string m = nameKey(in.mnemonic);
    const auto operands = compactOperands(in);
    if (operands.size() != 2) return false;
    if (m == "test") {
        const std::string a = x86RegisterFamily(operands[0]);
        const std::string b = x86RegisterFamily(operands[1]);
        if (a.empty() || a != b) return false;
        const auto found = values.find(a);
        return found != values.end() && found->second == NumericValue::TailByte;
    }
    if (m != "cmp") return false;
    if (zeroLiteral(operands[0]))
        return numericOperandValue(operands[1], values, endSlot, inputIdentity) ==
               NumericValue::TailByte;
    if (zeroLiteral(operands[1]))
        return numericOperandValue(operands[0], values, endSlot, inputIdentity) ==
               NumericValue::TailByte;
    return false;
}

// Conservative Win64 matcher for a complete strto* predicate. It deliberately
// proves the parser's end pointer, the exact tail byte consumed by isspace, the
// pointer advance/loop, the final NUL requirement, and C++ bool materialization
// as one record. API co-occurrence alone never creates this evidence.
std::vector<NumericTextPredicateEvidence> collectNumericTextPredicates(
    const std::vector<Instruction>& insns,
    const std::function<std::string(const Instruction&)>& apiForCall) {
    std::vector<NumericTextPredicateEvidence> out;
    if (insns.empty()) return out;
    std::unordered_map<uint64_t, size_t> indices;
    indices.reserve(insns.size());
    for (size_t i = 0; i < insns.size(); ++i) indices.emplace(insns[i].address, i);

    for (size_t parserAt = 0; parserAt < insns.size(); ++parserAt) {
        if (!InstructionIsCall(insns[parserAt])) continue;
        const std::string parserApi = apiForCall(insns[parserAt]);
        if (!isNumericTextParserApi(parserApi)) continue;
        NumericTextPredicateEvidence proof;
        proof.parserApi = parserApi;

        std::string endSlot, inputIdentity;
        bool endArgumentDefined = false, inputArgumentDefined = false;
        for (size_t steps = 0, i = parserAt; i > 0 && steps < 20; ++steps) {
            --i;
            if (InstructionIsCall(insns[i]) || InstructionEndsBlock(insns[i])) break;
            const std::string m = nameKey(insns[i].mnemonic);
            const auto operands = compactOperands(insns[i]);
            if (!endArgumentDefined && instructionWritesX86Family(insns[i], "rdx")) {
                endArgumentDefined = true;
                if (operands.size() == 2 && m == "lea" && operands[0] == "rdx" &&
                    isWin64StackMemory(operands[1]))
                    endSlot = memoryKey(operands[1]);
            }
            if (!inputArgumentDefined && instructionWritesX86Family(insns[i], "rcx")) {
                inputArgumentDefined = true;
                if (operands.size() == 2 && m == "mov" && operands[0] == "rcx") {
                    const std::string srcReg = x86RegisterFamily(operands[1]);
                    const std::string srcMem = memoryKey(operands[1]);
                    if (!srcReg.empty()) inputIdentity = "reg:" + srcReg;
                    else if (isWin64StackMemory(operands[1]) && !srcMem.empty())
                        inputIdentity = "mem:" + srcMem;
                }
            }
            if (endArgumentDefined && inputArgumentDefined) break;
        }

        if (!endSlot.empty() && !inputIdentity.empty()) {
            NumericValues values;
            if (inputIdentity.rfind("reg:", 0) == 0)
                values[inputIdentity.substr(4)] = NumericValue::Input;
            bool endInputCompare = false;
            size_t convertedPath = insns.size();
            NumericValues convertedValues;
            for (size_t i = parserAt + 1; i < insns.size() && i <= parserAt + 24; ++i) {
                if (InstructionIsCall(insns[i])) {
                    const std::string api = apiForCall(insns[i]);
                    if (isWhitespaceClassifierApi(api) || isNumericTextParserApi(api)) break;
                    clearWin64VolatileNumericValues(values);
                    continue;
                }
                const std::string m = nameKey(insns[i].mnemonic);
                const auto operands = compactOperands(insns[i]);
                if (m == "cmp" && operands.size() == 2) {
                    const NumericValue a = numericOperandValue(
                        operands[0], values, endSlot, inputIdentity);
                    const NumericValue b = numericOperandValue(
                        operands[1], values, endSlot, inputIdentity);
                    endInputCompare = (a == NumericValue::EndPointer && b == NumericValue::Input) ||
                                      (a == NumericValue::Input && b == NumericValue::EndPointer);
                    if (endInputCompare) {
                        size_t branchAt = i + 1;
                        while (branchAt < insns.size() && branchAt <= i + 3 &&
                               preservesEqualityFlags(insns[branchAt])) ++branchAt;
                        if (branchAt < insns.size()) {
                            bool equalityTakesTarget = false;
                            if (equalityBranch(insns[branchAt], equalityTakesTarget)) {
                                const size_t equalityPath = branchPathIndex(
                                    insns, indices, branchAt, equalityTakesTarget);
                                convertedPath = branchPathIndex(
                                    insns, indices, branchAt, !equalityTakesTarget);
                                convertedValues = values;
                                proof.rejectsNoConversion =
                                    equalityPath != insns.size() &&
                                    pathStartsWithReturnBoolean(insns, equalityPath, 0);
                            }
                        }
                        break;
                    }
                }
                updateNumericValues(insns[i], values, endSlot, inputIdentity);
            }

            // The successful conversion arm must first test *end for NUL. Its
            // zero arm is the one and only terminator block; its nonzero arm
            // must own the isspace call. This control-flow binding prevents
            // address-sorted blocks from donating unrelated checks.
            NumericValues tailValues = convertedValues;
            size_t terminatorEntry = insns.size(), loopBody = insns.size();
            const size_t tailStart = convertedPath == insns.size() ? parserAt + 1 : convertedPath;
            for (size_t i = tailStart; i < insns.size() && i <= tailStart + 12; ++i) {
                if (InstructionIsCall(insns[i]) || InstructionIsReturn(insns[i])) break;
                if (terminatorZeroTest(insns[i], tailValues, endSlot, inputIdentity)) {
                    size_t branchAt = i + 1;
                    while (branchAt < insns.size() && branchAt <= i + 3 &&
                           preservesEqualityFlags(insns[branchAt])) ++branchAt;
                    bool zeroTakesTarget = false;
                    if (branchAt < insns.size() &&
                        equalityBranch(insns[branchAt], zeroTakesTarget)) {
                        terminatorEntry = branchPathIndex(
                            insns, indices, branchAt, zeroTakesTarget);
                        loopBody = branchPathIndex(
                            insns, indices, branchAt, !zeroTakesTarget);
                    }
                    break;
                }
                if (isConditionalBranch(insns[i])) break;
                updateNumericValues(insns[i], tailValues, endSlot, inputIdentity);
            }

            size_t whitespaceAt = insns.size(), whitespaceBranchAt = insns.size();
            bool equalityTakesTarget = false;
            if (terminatorEntry != insns.size() && loopBody != insns.size()) {
                for (size_t i = loopBody; i < insns.size() && i <= loopBody + 12; ++i) {
                    if (InstructionIsCall(insns[i])) {
                        const std::string api = apiForCall(insns[i]);
                        if (!isWhitespaceClassifierApi(api)) break;
                        whitespaceAt = i;
                        proof.whitespaceApi = api;
                        const auto arg = tailValues.find("rcx");
                        proof.whitespaceConsumesParsedTail =
                            arg != tailValues.end() && arg->second == NumericValue::TailByte;
                        clearWin64VolatileNumericValues(tailValues);

                        bool compared = false;
                        for (size_t j = i + 1; j < insns.size() && j <= i + 6; ++j) {
                            if (!compared && testsAccumulatorForZero(insns[j])) {
                                compared = true;
                                continue;
                            }
                            if (compared && equalityBranch(insns[j], equalityTakesTarget)) {
                                whitespaceBranchAt = j;
                                break;
                            }
                            if (compared && !preservesEqualityFlags(insns[j])) break;
                            updateNumericValues(insns[j], tailValues, endSlot, inputIdentity);
                        }
                        break;
                    }
                    if (InstructionIsReturn(insns[i]) || isConditionalBranch(insns[i])) break;
                    updateNumericValues(insns[i], tailValues, endSlot, inputIdentity);
                }
            }

            if (whitespaceAt != insns.size() && whitespaceBranchAt != insns.size() &&
                branchPathIndex(insns, indices, whitespaceBranchAt, equalityTakesTarget) ==
                    terminatorEntry) {
                const size_t truePath = branchPathIndex(
                    insns, indices, whitespaceBranchAt, !equalityTakesTarget);
                bool storedAdvance = false, loopsBack = false;
                NumericValues advanceValues = tailValues;
                for (size_t i = truePath, budget = 0;
                     i < insns.size() && budget < 16; ++i, ++budget) {
                    const auto operands = compactOperands(insns[i]);
                    if (nameKey(insns[i].mnemonic) == "mov" && operands.size() == 2 &&
                        memoryKey(operands[0]) == endSlot &&
                        numericOperandValue(operands[1], advanceValues, endSlot, inputIdentity) ==
                            NumericValue::AdvancedEnd)
                        storedAdvance = true;
                    uint64_t target = 0;
                    if (storedAdvance && insns[i].isBranch && !InstructionIsCall(insns[i]) &&
                        TryGetDirectTarget(insns[i], target) && target >= insns[tailStart].address &&
                        target <= insns[whitespaceAt].address)
                        loopsBack = true;
                    updateNumericValues(insns[i], advanceValues, endSlot, inputIdentity);
                    if (loopsBack || InstructionIsReturn(insns[i]) || InstructionIsCall(insns[i])) break;
                }
                proof.advancesParsedTail = storedAdvance && loopsBack;

                NumericValues finalValues = tailValues;
                for (size_t i = terminatorEntry;
                     i < insns.size() && i <= terminatorEntry + 12; ++i) {
                    if (InstructionIsCall(insns[i]) || InstructionIsReturn(insns[i])) break;
                    if (terminatorZeroTest(insns[i], finalValues, endSlot, inputIdentity) &&
                        canonicalBooleanFromZeroTest(insns, indices, i)) {
                        proof.validatesTerminator = true;
                        proof.materializesBooleanResult = true;
                        break;
                    }
                    if (isConditionalBranch(insns[i])) break;
                    updateNumericValues(insns[i], finalValues, endSlot, inputIdentity);
                }
            }
        }

        proof.complete = proof.rejectsNoConversion && proof.whitespaceConsumesParsedTail &&
                         proof.advancesParsedTail && proof.validatesTerminator &&
                         proof.materializesBooleanResult;
        if (out.size() < 8) out.push_back(std::move(proof));
        else {
            // An overflow is a synthesis veto: a sentinel makes the record
            // count differ from the exactly-one policy.
            out.push_back({});
            break;
        }
    }
    return out;
}

// Small typed leaf recognizer. This deliberately accepts only copies, exact
// zero/one tests, equality SETcc/Jcc, and balanced frame mechanics. Every path
// must finish, and unknown operations/calls/loops invalidate the whole result.
// A general function containing a flag check is not itself named a predicate.
std::string scalarRegisterFamily(const std::string& raw) {
    const std::string reg = nameKey(raw);
    if (reg == "rax" || reg == "eax" || reg == "ax" || reg == "al") return "rax";
    if (reg == "rcx" || reg == "ecx" || reg == "cx" || reg == "cl") return "rcx";
    if (reg == "rdx" || reg == "edx" || reg == "dx" || reg == "dl") return "rdx";
    if (reg == "rbx" || reg == "ebx" || reg == "bx" || reg == "bl") return "rbx";
    if (reg == "rsi" || reg == "esi" || reg == "si" || reg == "sil") return "rsi";
    if (reg == "rdi" || reg == "edi" || reg == "di" || reg == "dil") return "rdi";
    if (reg == "rbp" || reg == "ebp" || reg == "bp" || reg == "bpl") return "rbp";
    if (reg == "rsp" || reg == "esp" || reg == "sp" || reg == "spl") return "rsp";
    for (int i = 8; i <= 15; ++i) {
        const std::string base = "r" + std::to_string(i);
        if (reg == base || reg == base + "d" || reg == base + "w" || reg == base + "b")
            return base;
    }
    return {};
}

struct ScalarValue {
    enum class Kind { Unknown, Constant, Source, Predicate } kind = Kind::Unknown;
    ScalarFunctionEvidence source;
    uint64_t constant = 0; // comparison literal for Predicate
    uint16_t width = 0; // actually defined register width, independent of source
    bool unequal = false;
};

bool sameScalarSource(const ScalarValue& a, const ScalarValue& b) {
    return a.source.sourceDescription == b.source.sourceDescription &&
           a.source.widthBits == b.source.widthBits;
}

ScalarFunctionEvidence scalarLeafEvidence(const std::vector<Instruction>& body,
                                           bool x64) {
    if (body.empty() || body.size() > 24) return {};
    std::unordered_map<uint64_t, size_t> at;
    for (size_t i = 0; i < body.size(); ++i) {
        if (!at.emplace(body[i].address, i).second || body[i].flow.delaySlots ||
            !body[i].prefixes.empty() || body[i].isRepString ||
            InstructionIsCall(body[i]) || !body[i].extraTargets.empty() ||
            !body[i].switchInfo.cases.empty() || body[i].switchInfo.defaultTargetValid)
            return {};
    }
    struct Path {
        size_t index = 0;
        std::unordered_map<std::string, ScalarValue> registers;
        ScalarValue flags, condition;
        ScalarFunctionEvidence store;
        std::unordered_set<size_t> visited;
        int memoryReads = 0;
        int frame = 0; // 0 absent/restored, 1 pushed, 2 frame pointer established
        bool branched = false;
    };
    struct Returned { ScalarValue value, condition; ScalarFunctionEvidence store; };
    std::vector<Path> pending(1);
    std::vector<Returned> returns;
    while (!pending.empty()) {
        Path path = std::move(pending.back()); pending.pop_back();
        for (;;) {
            if (path.index >= body.size() || !path.visited.insert(path.index).second)
                return {}; // falling out of the body or a cycle is not a leaf proof
            const Instruction& in = body[path.index];
            const std::string m = nameKey(in.mnemonic);
            const auto& operands = in.typedOperands;
            const auto next = [&]() -> bool {
                if (in.address > (std::numeric_limits<uint64_t>::max)() - in.length) return false;
                const auto found = at.find(in.address + in.length);
                if (found == at.end()) return false;
                path.index = found->second;
                return true;
            };
            const auto memorySource = [&](const TypedOperand& operand) -> ScalarFunctionEvidence {
                if (operand.kind != OperandKind::Memory ||
                    (operand.widthBits != 8 && operand.widthBits != 16 &&
                     operand.widthBits != 32 && operand.widthBits != 64) ||
                    !operand.indexRegister.empty()) return {};
                const std::string segment = nameKey(operand.segmentRegister);
                if (!segment.empty() && segment != "ds" && segment != "ss") return {};
                ScalarFunctionEvidence source;
                source.widthBits = operand.widthBits;
                source.instructionVA = in.address;
                uint64_t address = 0;
                const std::string base = nameKey(operand.baseRegister);
                if (base.empty() || base == "rip" || base == "eip") {
                    if (!TryGetInstrDataRef(in, address)) return {};
                    char text[48];
                    std::snprintf(text, sizeof(text), "%llx", static_cast<unsigned long long>(address));
                    source.sourceIdentifier = std::string("global_") + text;
                    source.sourceDescription = std::string("[0x") + text + "]";
                } else {
                    const std::string family = scalarRegisterFamily(base);
                    if (family.empty() || family == "rsp" || family == "rbp" ||
                        path.registers.count(family) || operand.pcRelative ||
                        (operand.displacement != 0 && !operand.displacementValid)) return {};
                    const int64_t displacement = operand.displacement;
                    // Negating INT64_MIN in signed arithmetic is undefined.
                    const uint64_t magnitude = displacement < 0
                        ? uint64_t(0) - static_cast<uint64_t>(displacement)
                        : static_cast<uint64_t>(displacement);
                    char text[48];
                    std::snprintf(text, sizeof(text), "%llx", static_cast<unsigned long long>(magnitude));
                    source.sourceIdentifier = std::string("field_") + (displacement < 0 ? "minus_" : "") + text;
                    source.sourceDescription = "[" + base;
                    if (displacement) source.sourceDescription += std::string(displacement < 0 ? "-0x" : "+0x") + text;
                    source.sourceDescription += "]";
                }
                return source;
            };
            const auto read = [&](const TypedOperand& operand) -> ScalarValue {
                ScalarValue value;
                if (!OperandReads(operand.access)) return value;
                value.width = operand.widthBits;
                if (operand.kind == OperandKind::Immediate && !operand.pcRelative) {
                    value.kind = ScalarValue::Kind::Constant; value.constant = operand.immediate;
                } else if (operand.kind == OperandKind::Memory) {
                    if (++path.memoryReads > 1 || path.store.kind != ScalarFunctionKind::None) return {};
                    value.source = memorySource(operand);
                    if (value.source.sourceIdentifier.empty()) return {};
                    value.kind = ScalarValue::Kind::Source;
                } else if (operand.kind == OperandKind::Register &&
                           (operand.widthBits == 8 || operand.widthBits == 16 ||
                            operand.widthBits == 32 || operand.widthBits == 64)) {
                    const std::string family = scalarRegisterFamily(operand.registerName);
                    if (family.empty() || family == "rsp" || family == "rbp") return {};
                    if (const auto found = path.registers.find(family); found != path.registers.end()) {
                        value = found->second;
                        if (value.width != operand.widthBits) {
                            // Known 0/1 values can be narrowed safely; a loaded
                            // scalar cannot silently become a low-byte test.
                            if (value.width < operand.widthBits ||
                                (value.kind != ScalarValue::Kind::Predicate &&
                                 !(value.kind == ScalarValue::Kind::Constant && value.constant <= 1))) return {};
                            value.width = operand.widthBits;
                        }
                    } else {
                        value.kind = ScalarValue::Kind::Source;
                        value.source.sourceIdentifier = nameKey(operand.registerName);
                        value.source.sourceDescription = value.source.sourceIdentifier;
                        value.source.widthBits = operand.widthBits;
                        value.source.instructionVA = in.address;
                    }
                }
                return value;
            };
            const auto write = [&](const TypedOperand& operand, ScalarValue value) -> bool {
                if (value.kind == ScalarValue::Kind::Unknown || operand.kind != OperandKind::Register ||
                    !OperandWrites(operand.access)) return false;
                const std::string family = scalarRegisterFamily(operand.registerName);
                if (family != "rax" && family != "rcx" && family != "rdx" &&
                    !(x64 && (family == "r8" || family == "r9" || family == "r10" || family == "r11")))
                    return false; // no unbalanced callee-saved register writes
                if (operand.widthBits != 8 && operand.widthBits != 16 &&
                    operand.widthBits != 32 && operand.widthBits != 64) return false;
                value.width = operand.widthBits;
                if (operand.widthBits == 8 || operand.widthBits == 16) {
                    const auto old = path.registers.find(family);
                    if (old != path.registers.end() && old->second.width >= 32 &&
                        old->second.kind == ScalarValue::Kind::Constant && old->second.constant == 0 &&
                        (value.kind == ScalarValue::Kind::Predicate ||
                         (value.kind == ScalarValue::Kind::Constant && value.constant <= 1)))
                        value.width = old->second.width;
                }
                path.registers[family] = std::move(value);
                return true;
            };
            if (InstructionIsReturn(in)) {
                if (m != "ret" || path.frame != 0) return {};
                ScalarValue result;
                if (const auto found = path.registers.find("rax"); found != path.registers.end() &&
                    found->second.width >= 32) result = found->second;
                returns.push_back({result, path.condition, path.store});
                if (returns.size() > 2) return {};
                break;
            }
            if (isConditionalBranch(in)) {
                if (!isZeroEqualityBranch(in) || m[0] != 'j' || path.branched ||
                    path.flags.kind != ScalarValue::Kind::Predicate ||
                    path.store.kind != ScalarFunctionKind::None) return {};
                uint64_t target = 0;
                if (!TryGetDirectTarget(in, target) || !at.count(target)) return {};
                path.branched = true;
                path.condition = path.flags;
                path.condition.unequal = m == "jne" || m == "jnz";
                Path taken = path; taken.index = at.at(target);
                pending.push_back(std::move(taken));
                path.condition.unequal = !path.condition.unequal;
                path.flags = {};
                if (!next()) return {};
                continue;
            }
            if (InstructionEndsBlock(in)) {
                uint64_t target = 0;
                if (m != "jmp" || !TryGetDirectTarget(in, target) || !at.count(target)) return {};
                path.index = at.at(target); continue;
            }
            if (m == "nop" || m == "endbr64" || m == "endbr32") {
                if (!next()) return {};
                continue;
            }
            const std::string text = compactLower(in.operands);
            if (m == "push" && (text == "rbp" || text == "ebp") && path.frame == 0 &&
                path.registers.empty() && path.memoryReads == 0 && !path.branched) {
                path.frame = 1;
            } else if (m == "mov" && (text == "rbp,rsp" || text == "ebp,esp") && path.frame == 1) {
                path.frame = 2;
            } else if ((m == "pop" && (text == "rbp" || text == "ebp") && path.frame != 0) ||
                       (m == "leave" && path.frame == 2)) {
                path.frame = 0;
            } else if (m == "mov" || m == "movzx") {
                if (operands.size() != 2) return {};
                ScalarValue value = read(operands[1]);
                if (operands[0].kind == OperandKind::Memory) {
                    if (m != "mov" || !OperandWrites(operands[0].access) ||
                        path.memoryReads || path.branched || path.store.kind != ScalarFunctionKind::None ||
                        value.kind != ScalarValue::Kind::Constant || value.constant > 1) return {};
                    path.store = memorySource(operands[0]);
                    if (path.store.sourceIdentifier.empty()) return {};
                    path.store.kind = value.constant ? ScalarFunctionKind::SetOne : ScalarFunctionKind::SetZero;
                } else {
                    if ((m == "mov" && operands[1].kind != OperandKind::Immediate &&
                         operands[0].widthBits != operands[1].widthBits) ||
                        (m == "movzx" && (operands[1].kind == OperandKind::Immediate ||
                         operands[0].widthBits <= operands[1].widthBits)) ||
                        !write(operands[0], std::move(value))) return {};
                }
            } else if (m == "xor" && operands.size() == 2 &&
                       operands[0].kind == OperandKind::Register &&
                       operands[1].kind == OperandKind::Register &&
                       operands[0].registerName == operands[1].registerName &&
                       operands[0].widthBits == operands[1].widthBits) {
                ScalarValue zero; zero.kind = ScalarValue::Kind::Constant;
                if (!write(operands[0], zero)) return {};
                path.flags = {}; // a later SETcc must not use the prior CMP
            } else if ((m == "cmp" || m == "test") && operands.size() == 2) {
                if (path.store.kind != ScalarFunctionKind::None) return {};
                ScalarValue source = read(operands[0]);
                uint64_t literal = 0;
                if (m == "test") {
                    if (operands[0].kind != OperandKind::Register ||
                        operands[1].kind != OperandKind::Register ||
                        operands[0].registerName != operands[1].registerName ||
                        operands[0].widthBits != operands[1].widthBits) return {};
                } else {
                    if (operands[1].kind != OperandKind::Immediate || operands[1].pcRelative ||
                        operands[1].immediate > 1 || !OperandReads(operands[1].access)) return {};
                    literal = operands[1].immediate;
                }
                if (source.kind != ScalarValue::Kind::Source) return {};
                source.kind = ScalarValue::Kind::Predicate;
                source.constant = literal; source.unequal = false;
                path.flags = std::move(source);
            } else if (m == "sete" || m == "setz" || m == "setne" || m == "setnz") {
                if (operands.size() != 1 || operands[0].widthBits != 8 ||
                    path.flags.kind != ScalarValue::Kind::Predicate) return {};
                ScalarValue value = path.flags;
                value.unequal = m == "setne" || m == "setnz";
                if (!write(operands[0], value)) return {};
            } else return {};
            if (!next()) return {};
        }
    }
    if (returns.empty()) return {};
    if (returns.size() == 1 && returns[0].store.kind != ScalarFunctionKind::None) {
        auto evidence = returns[0].store; evidence.complete = true; return evidence;
    }
    ScalarValue result = returns[0].value;
    if (returns.size() == 2) {
        const auto& first = returns[0]; const auto& second = returns[1];
        if (first.store.kind != ScalarFunctionKind::None || second.store.kind != ScalarFunctionKind::None ||
            first.value.kind != ScalarValue::Kind::Constant || second.value.kind != ScalarValue::Kind::Constant ||
            first.value.constant > 1 || second.value.constant > 1 ||
            first.value.constant == second.value.constant ||
            first.condition.kind != ScalarValue::Kind::Predicate ||
            second.condition.kind != ScalarValue::Kind::Predicate ||
            !sameScalarSource(first.condition, second.condition) ||
            first.condition.constant != second.condition.constant ||
            first.condition.unequal == second.condition.unequal) return {};
        result = first.condition;
        if (!first.value.constant) result.unequal = !result.unequal;
    }
    ScalarFunctionEvidence evidence = result.source;
    if (result.kind == ScalarValue::Kind::Predicate) {
        evidence.kind = result.constant == 0
            ? (result.unequal ? ScalarFunctionKind::IsNonzero : ScalarFunctionKind::IsZero)
            : (result.unequal ? ScalarFunctionKind::IsNotOne : ScalarFunctionKind::IsOne);
    } else if (result.kind == ScalarValue::Kind::Source &&
               evidence.sourceDescription.find('[') != std::string::npos) {
        evidence.kind = ScalarFunctionKind::Getter;
    } else return {};
    evidence.complete = true;
    return evidence;
}

std::string moduleTokenToSnake(std::string_view tok) {
    std::string out;
    out.reserve(tok.size() + 4);
    for (size_t k = 0; k < tok.size(); ++k) {
        const unsigned char c = (unsigned char)tok[k];
        const bool up = std::isupper(c) != 0;
        const bool prevLowerOrDigit = k > 0 && (std::islower((unsigned char)tok[k - 1]) ||
                                                std::isdigit((unsigned char)tok[k - 1]));
        const bool nextLower = k + 1 < tok.size() && std::islower((unsigned char)tok[k + 1]);
        if (up && !out.empty() && out.back() != '_' && (prevLowerOrDigit || nextLower))
            out.push_back('_');
        if (std::isalnum(c)) out.push_back((char)std::tolower(c));
        else if (!out.empty() && out.back() != '_') out.push_back('_');
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    size_t b = 0;
    while (b < out.size() && out[b] == '_') ++b;
    return out.substr(b);
}

std::string joinBoundedSnakeTokens(const std::vector<std::string>& rawTokens, size_t maxChars = 48) {
    std::vector<std::string> clean;
    clean.reserve(rawTokens.size());
    for (const std::string& raw : rawTokens) {
        std::string t = moduleTokenToSnake(raw);
        if (t.empty()) continue;
        if (!clean.empty() && clean.back() == t) continue;
        clean.push_back(std::move(t));
    }
    if (clean.empty()) return {};
    std::string out;
    for (const std::string& t : clean) {
        const size_t add = out.empty() ? t.size() : t.size() + 1;
        if (!out.empty() && out.size() + add > maxChars) break;
        if (!out.empty()) out.push_back('_');
        out += t;
    }
    if (out.size() > maxChars) out.resize(maxChars);
    while (!out.empty() && out.back() == '_') out.pop_back();
    if (!out.empty() && std::isdigit((unsigned char)out[0])) out = "fn_" + out;
    return out;
}

bool isGenericStdModuleRoot(const std::string& root) {
    static constexpr const char* kNoiseRoots[] = {
        "core", "alloc", "std", "fmt", "usize", "isize",
        "u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128",
        "f32", "f64", "str", "char", "bool", "result", "option", "vec", "slice",
        "string", "box", "sync", "cell", "ops", "iter", "cmp", "mem", "ptr",
        "pin", "task", "future", "panicking", "any", "hash", "collections",
    };
    for (const char* item : kNoiseRoots)
        if (root == item) return true;
    return false;
}

// Parse a qualified Rust/C++ module or type path ("cheatgear::pages::unreal::target_picker",
// "unreal::gnames::Searcher") into a concise snake_case identifier. Standard-library
// and primitive panic fragments ("Option::unwrap", "usize::MAX") are rejected so
// assertion messages never masquerade as the caller's own symbol.
bool qualifiedModuleSymbolCandidate(const std::string& raw, std::string& outName) {
    outName.clear();
    if (raw.size() < 6 || raw.size() > 140 || raw.find("::") == std::string::npos)
        return false;

    // Strip balanced `<...>` generic arguments while rejecting general prose/whitespace.
    std::string stripped;
    stripped.reserve(raw.size());
    int angleDepth = 0;
    for (size_t i = 0; i < raw.size(); ++i) {
        const unsigned char c = (unsigned char)raw[i];
        if (c == '<') { ++angleDepth; continue; }
        if (c == '>') {
            if (angleDepth <= 0) return false;
            --angleDepth;
            continue;
        }
        if (angleDepth > 0) {
            if (c < 0x20 || c == 0x7F) return false;
            continue;
        }
        if (std::isspace(c)) return false;
        stripped.push_back((char)c);
    }
    if (angleDepth != 0 || stripped.find("::") == std::string::npos) return false;

    std::vector<std::string> parts;
    size_t pos = 0;
    while (pos < stripped.size()) {
        const size_t sep = stripped.find("::", pos);
        const std::string seg = stripped.substr(pos, sep == std::string::npos ? std::string::npos : sep - pos);
        if (seg.empty()) {
            if (pos == 0 && sep != std::string::npos) { pos = sep + 2; continue; }
            return false;
        }
        if (!(std::isalpha((unsigned char)seg[0]) || seg[0] == '_')) return false;
        for (unsigned char c : seg)
            if (!(std::isalnum(c) || c == '_')) return false;
        parts.push_back(seg);
        if (sep == std::string::npos) break;
        pos = sep + 2;
    }
    if (parts.size() < 2 || parts.size() > 10) return false;

    const std::string rootSnake = moduleTokenToSnake(parts.front());
    if (rootSnake.empty() || isGenericStdModuleRoot(rootSnake)) return false;

    auto isStructuralMiddle = [](const std::string& tok) {
        return tok == "pages" || tok == "src" || tok == "imp" || tok == "internal" ||
               tok == "detail" || tok == "private" || tok == "mod" || tok == "lib" ||
               tok == "containers" || tok == "widgets";
    };
    std::vector<std::string> chosen;
    chosen.push_back(parts.front());
    std::vector<std::string> tail;
    for (size_t i = 1; i + 1 < parts.size(); ++i) {
        const std::string s = moduleTokenToSnake(parts[i]);
        if (!isStructuralMiddle(s)) tail.push_back(parts[i]);
    }
    tail.push_back(parts.back());
    const size_t keepTail = std::min<size_t>(tail.size(), 3);
    for (size_t i = tail.size() - keepTail; i < tail.size(); ++i)
        chosen.push_back(tail[i]);

    outName = joinBoundedSnakeTokens(chosen, 52);
    return outName.size() >= 4 && !isAnonymousSubName(outName);
}

bool hasSourceCodeExtension(std::string_view path, size_t* stemLenOut = nullptr) {
    static constexpr std::string_view kExts[] = {
        ".rs", ".cpp", ".cxx", ".cc", ".c", ".hpp", ".hh", ".h", ".inl", ".go", ".zig"
    };
    for (std::string_view ext : kExts) {
        if (path.size() > ext.size() &&
            std::equal(ext.rbegin(), ext.rend(), path.rbegin(), [](char a, char b) {
                return a == (char)std::tolower((unsigned char)b);
            })) {
            if (stemLenOut) *stemLenOut = path.size() - ext.size();
            return true;
        }
    }
    return false;
}

int sourceLocationTier(std::string_view rawFile) {
    std::string normPath;
    normPath.reserve(rawFile.size());
    for (unsigned char c : rawFile)
        normPath.push_back(c == '\\' ? '/' : (char)std::tolower(c));
    if (normPath.find("/rustc/") != std::string::npos ||
        normPath.rfind("library/", 0) == 0 ||
        normPath.find("/library/core/") != std::string::npos ||
        normPath.find("/library/alloc/") != std::string::npos ||
        normPath.find("/library/std/") != std::string::npos)
        return 2; // standard library
    if (normPath.find("/.cargo/") != std::string::npos ||
        normPath.find("/cargo/registry/") != std::string::npos ||
        normPath.find("/registry/src/") != std::string::npos ||
        normPath.find("/vcpkg/") != std::string::npos ||
        normPath.find("/third_party/") != std::string::npos ||
        normPath.find("/vendor/") != std::string::npos)
        return 1; // third-party crate / dependency
    return 0;     // workspace / application source
}

std::string stripCargoSemverSuffix(std::string_view seg) {
    for (size_t i = 1; i + 1 < seg.size(); ++i) {
        if (seg[i] == '-' && std::isdigit((unsigned char)seg[i + 1]))
            return std::string(seg.substr(0, i));
    }
    return std::string(seg);
}

std::string formatSourceLocationName(std::string_view rawFile, uint32_t line) {
    if (rawFile.size() < 5 || rawFile.size() > 260) return {};
    if (rawFile.find('/') == std::string_view::npos &&
        rawFile.find('\\') == std::string_view::npos)
        return {}; // require an actual directory path so bare filenames in prose never match
    for (unsigned char c : rawFile)
        if (c < 0x20 || c == 0x7F || c == '"' || c == '\'' || c == '?' || c == '*')
            return {};
    size_t dummyStem = 0;
    if (!hasSourceCodeExtension(rawFile, &dummyStem)) return {};

    std::vector<std::string> segs;
    std::string cur;
    for (unsigned char c : rawFile) {
        if (c == '/' || c == '\\') {
            if (!cur.empty() && cur != ".") segs.push_back(std::move(cur));
            cur.clear();
        } else {
            cur.push_back((char)c);
        }
    }
    if (!cur.empty()) segs.push_back(std::move(cur));
    if (segs.empty()) return {};

    size_t fileStemLen = segs.back().size();
    hasSourceCodeExtension(segs.back(), &fileStemLen);
    segs.back().resize(fileStemLen);
    if (segs.back().empty()) return {};

    const int tier = sourceLocationTier(rawFile);
    std::vector<std::string> tokens;
    auto pushMeaningfulTail = [&](size_t fromIdx, size_t maxStems) {
        std::vector<std::string> stems;
        for (size_t i = fromIdx; i < segs.size(); ++i) {
            const std::string low = moduleTokenToSnake(segs[i]);
            if (low.empty() || low == "src" || low == "pages" || low == "platform_impl")
                continue;
            if ((low == "mod" || low == "lib" || low == "index") && i + 1 >= segs.size() && !stems.empty())
                continue;
            stems.push_back(segs[i]);
        }
        if (stems.empty() && !segs.empty()) stems.push_back(segs.back());
        const size_t takeCount = std::min<size_t>(stems.size(), maxStems);
        for (size_t i = stems.size() - takeCount; i < stems.size(); ++i)
            tokens.push_back(stems[i]);
    };

    if (tier == 2) {
        tokens.push_back("rust");
        size_t libIdx = segs.size();
        for (size_t i = 0; i < segs.size(); ++i) {
            if (moduleTokenToSnake(segs[i]) == "library" && i + 1 < segs.size()) {
                libIdx = i + 1;
                break;
            }
        }
        if (libIdx < segs.size()) {
            tokens.push_back(segs[libIdx]);
            pushMeaningfulTail(libIdx + 1, 2);
        } else {
            pushMeaningfulTail(0, 2);
        }
    } else if (tier == 1) {
        size_t crateIdx = segs.size();
        for (size_t i = 0; i < segs.size(); ++i) {
            const std::string lowSeg = lowerText(segs[i]);
            if (lowSeg.find("crates.io-") != std::string::npos ||
                lowSeg.find("github.com-") != std::string::npos)
                continue; // skip Cargo registry host directory (e.g. index.crates.io-<hash>)
            for (size_t k = 1; k + 1 < segs[i].size(); ++k) {
                if (segs[i][k] == '-' && std::isdigit((unsigned char)segs[i][k + 1])) {
                    crateIdx = i;
                    break;
                }
            }
            if (crateIdx < segs.size()) break;
        }
        if (crateIdx < segs.size()) {
            tokens.push_back(stripCargoSemverSuffix(segs[crateIdx]));
            pushMeaningfulTail(crateIdx + 1, 2);
        } else {
            pushMeaningfulTail(0, 2);
        }
    } else {
        size_t srcIdx = segs.size();
        for (size_t i = 0; i < segs.size(); ++i) {
            if (moduleTokenToSnake(segs[i]) == "src") { srcIdx = i; break; }
        }
        if (srcIdx > 0 && srcIdx < segs.size()) {
            tokens.push_back(stripCargoSemverSuffix(segs[srcIdx - 1]));
            pushMeaningfulTail(srcIdx + 1, 2);
        } else {
            pushMeaningfulTail(0, 3);
        }
    }

    std::string base = joinBoundedSnakeTokens(tokens, 46);
    if (base.size() < 3) return {};
    if (line > 0) base += "_L" + std::to_string(line);
    return base;
}

const char* startupLandmarkName(StartupLandmarkKind kind, const char** reasonOut = nullptr) {
    const char* name = nullptr;
    const char* reason = nullptr;
    switch (kind) {
    case StartupLandmarkKind::SecurityInitCookie:
        name = "security_init_cookie";
        reason = "CRT __security_init_cookie called by image entry stub";
        break;
    case StartupLandmarkKind::ScrtCommonMainSeh:
        name = "scrt_common_main_seh";
        reason = "MSVC CRT __scrt_common_main_seh dispatched from image entry stub";
        break;
    case StartupLandmarkKind::NativeMain:
        name = "main";
        reason = "application main() invoked by CRT startup";
        break;
    case StartupLandmarkKind::RustMain:
        name = "rust_main";
        reason = "Rust application entry passed to std::rt::lang_start";
        break;
    case StartupLandmarkKind::RustLangStart:
        name = "rust_lang_start";
        reason = "Rust runtime std::rt::lang_start_internal invoked by main()";
        break;
    case StartupLandmarkKind::TlsCallback:
        name = "tls_callback";
        reason = "PE TLS directory callback entry";
        break;
    default:
        break;
    }
    if (reasonOut) *reasonOut = reason;
    return name;
}

} // namespace

std::string ToSnakeIdentifier(const std::string& api) {
    std::string a = undecoratedImportName(api);
    if (a.empty() || a[0] == '?') return {};
    // Drop a trailing ANSI/Wide variant suffix ("CreateFileW" -> "CreateFile").
    if (a.size() >= 2 && (a.back() == 'A' || a.back() == 'W') &&
        std::islower((unsigned char)a[a.size() - 2]))
        a.pop_back();

    std::string out;
    for (size_t k = 0; k < a.size(); ++k) {
        char c = a[k];
        if (c == '@' || c == '?' || c == '$') break;             // decorated tail
        bool up = std::isupper((unsigned char)c) != 0;
        bool prevAlnumLower = k > 0 && (std::islower((unsigned char)a[k - 1]) ||
                                        std::isdigit((unsigned char)a[k - 1]));
        bool nextLower = k + 1 < a.size() && std::islower((unsigned char)a[k + 1]);
        if (up && !out.empty() && out.back() != '_' && (prevAlnumLower || nextLower))
            out.push_back('_');
        if (std::isalnum((unsigned char)c)) out.push_back((char)std::tolower((unsigned char)c));
        else if (!out.empty() && out.back() != '_') out.push_back('_');
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    size_t b = 0; while (b < out.size() && out[b] == '_') ++b;
    out = out.substr(b);
    if (out.empty()) return {};
    if (std::isdigit((unsigned char)out[0])) out = "fn_" + out;
    return out;
}

static GuessedName synthesizeName(const FuncEvidence& e) {
    GuessedName g;
    auto set = [&](std::string name, std::string reason,
                   NameConfidence confidence = NameConfidence::Medium) {
        g.name = std::move(name); g.reason = std::move(reason); g.guessed = true;
        g.evidence.confidence = confidence;
    };

    // 1) Authoritative initial analysis root. A raw base is deliberately not
    // described as an image entry point: flat blobs have no such header field.
    if (e.isRawStart) { set("start", "analyst-selected raw image base", NameConfidence::High); return g; }
    if (e.isEntry) { set("start", "image entry point", NameConfidence::High); return g; }
    if (e.startupLandmark != StartupLandmarkKind::None &&
        e.startupLandmark != StartupLandmarkKind::TlsCallback) {
        const char* landmarkReason = nullptr;
        if (const char* landmark = startupLandmarkName(e.startupLandmark, &landmarkReason);
            landmark && landmarkReason) {
            set(landmark, landmarkReason, NameConfidence::High);
            return g;
        }
    }

    // 2) Thunk / wrapper that tail-jumps straight to a known import.
    if (e.isThunk && !e.thunkApi.empty()) {
        if (std::string api = thunkIdentifier(e.thunkApi); !api.empty()) {
            set("j_" + api, "tail-jumps to " + e.thunkApi, NameConfidence::High);
            return g;
        }
    }

    // 3) Trivial stubs.
    if (!e.bodySampled && e.retOnly && e.callCount == 0) { set("nullsub", "empty stub (returns immediately)", NameConfidence::High); return g; }
    if (!e.bodySampled && e.retZero && e.callCount == 0) { set("ret_zero", "returns 0", NameConfidence::High); return g; }
    if (!e.bodySampled && e.retOne && e.callCount == 0) { set("ret_one", "returns 1", NameConfidence::High); return g; }

    if (!e.bodySampled && !e.behaviors.empty()) {
        std::string name, reason;
        bool conflict = false;
        for (const auto& behavior : e.behaviors) {
            if (!behavior.exactOperation || !behavior.complete || behavior.name.empty()) continue;
            if (!name.empty() && name != behavior.name) { conflict = true; break; }
            name = behavior.name; reason = behavior.reason;
        }
        if (!conflict && !name.empty()) { set(std::move(name), std::move(reason)); return g; }
    }

    // 4) Dedicated numeric-text predicate. This deliberately does not treat
    // strtod's floating-point return as an integer status: the evidence is the
    // subsequent checked whitespace classifier plus a canonical Boolean result.
    if (GuessedName numeric = numericTextValidatorGuess(e); numeric.guessed)
        return numeric;

    // 5) Subject + operation synthesis.  This is more specific than the generic
    // API-set verbs below, but it is allowed only when two independent evidence
    // kinds agree and the function remains within conservative complexity bounds.
    if (GuessedName contextual = contextualSemanticGuess(e); contextual.guessed)
        return contextual;

    // 6) A dedicated connectivity predicate whose Boolean result is itself
    // checked/returned.  The API alone is insufficient: it may be one small
    // part of a larger worker.  A dedicated check may combine multiple exact
    // connectivity predicates, but any other imported behavior is a veto.
    if (!e.apis.empty()) {
        const std::string connectivityApi = connectivityPredicateIn(e.apis);
        const bool predicateUse = e.connectivityResultChecked ||
                                  e.connectivityResultReturned;
        constexpr int kMaxConnectivityInstructions = 96;
        constexpr int kMaxConnectivityCalls = 4;
        if (!e.bodySampled && !connectivityApi.empty() && predicateUse &&
            e.instrCount > 0 && e.callCount > 0 &&
            e.instrCount <= kMaxConnectivityInstructions &&
            e.callCount <= kMaxConnectivityCalls &&
            hasOnlyConnectivityPredicateApis(e.apis) &&
            !hasTransportOrPayloadApi(e.apis)) {
            std::string reason;
            if (e.connectivityResultChecked)
                reason = "branches on " + connectivityApi + " connectivity result";
            else
                reason = "returns " + connectivityApi + " connectivity result directly";
            reason += "; no non-predicate API calls observed";
            set("WifiCheck", std::move(reason));
            return g;
        }

        // 7) Semantic name from the set of imported APIs it calls.
        std::string s = semanticName(e);
        if (!s.empty()) {
            std::string r = "calls " + joinApis(e.apis);
            if (e.selfRecursive) r += "; recursive";
            const bool jsonProtocolCandidate = s == "json_http_exchange_candidate" ||
                s == "send_json_http_request_candidate" || s == "parse_json_http_response_candidate";
            const bool httpProtocolCandidate = s == "http_request_response_candidate";
            if (jsonProtocolCandidate)
                r += "; JSON and HTTP operations co-occur in the bounded function; "
                     "shared payload, request/response association and runtime execution are unproven";
            else if (httpProtocolCandidate)
                r += "; HTTP request and response operations co-occur in the bounded function; "
                     "shared handles, request/response association and runtime execution are unproven";
            set(std::move(s), std::move(r), jsonProtocolCandidate || httpProtocolCandidate
                ? NameConfidence::Low : NameConfidence::Medium);
            return g;
        }
        // 8) Thin wrapper around exactly one notable API.
        if (!e.bodySampled && e.apis.size() == 1 && e.callCount <= 2 && e.instrCount <= 24) {
            if (std::string name = ToSnakeIdentifier(e.apis[0]); !name.empty()) {
                set(std::move(name), "wrapper around " + e.apis[0]);
                return g;
            }
        }
    }

    // 9) A distinctive identifier-like referenced string (embedded symbol name).
    if (std::string id = identifierString(e.strings); !id.empty()) {
        set(id, "references \"" + id + "\"", NameConfidence::Low);
        return g;
    }

    // 10) An affirmative action message corroborated by a typed, non-stack
    // stored operation in the same short basic block. Keep all stronger naming
    // evidence above; message semantics remain explicitly a candidate.
    if (!e.bodySampled && e.instrCount > 0 && e.instrCount <= 192 && e.callCount <= 8) {
        std::string agreedName, reason;
        bool conflict = false;
        for (const auto& action : e.stringActions) {
            if (!action.sameBlock || action.storedAddition == action.storedSubtraction) continue;
            const std::string name = StringActionSuggestedName(action.text,
                action.storedAddition ? StringActionKind::Add : StringActionKind::Subtract);
            if (name.empty()) continue;
            if (!agreedName.empty() && agreedName != name) { conflict = true; break; }
            agreedName = name;
            char location[112];
            std::snprintf(location, sizeof(location), " at 0x%llX; string reference at 0x%llX",
                static_cast<unsigned long long>(action.instructionVA),
                static_cast<unsigned long long>(action.stringRefVA));
            reason = "candidate from \"" + action.text.substr(0, 160) + "\" and typed stored " +
                (action.storedAddition ? "addition" : "subtraction") + location +
                "; same basic block; field meaning and execution remain unproved";
        }
        if (!conflict && !agreedName.empty()) {
            set(std::move(agreedName), std::move(reason), NameConfidence::Low); return g;
        }
    }

    // 11) Typed leaf semantics supply useful names even in fully stripped
    // code. No adjacent strings or bare 0/1 constants supply a game/domain label.
    const auto& scalar = e.scalarFunction;
    if (!e.bodySampled && e.callCount == 0 && e.instrCount > 0 && e.instrCount <= 24 &&
        scalar.complete && isIdentifier(scalar.sourceIdentifier) &&
        !scalar.sourceDescription.empty() &&
        (scalar.widthBits == 8 || scalar.widthBits == 16 || scalar.widthBits == 32 || scalar.widthBits == 64)) {
        std::string name, reason;
        const std::string source = std::to_string(scalar.widthBits) + "-bit " + scalar.sourceDescription;
        switch (scalar.kind) {
        case ScalarFunctionKind::Getter:
            name = "read_" + scalar.sourceIdentifier;
            reason = "returns the value read from " + source;
            break;
        case ScalarFunctionKind::SetZero:
        case ScalarFunctionKind::SetOne: {
            const bool one = scalar.kind == ScalarFunctionKind::SetOne;
            name = "write_" + scalar.sourceIdentifier + (one ? "_one" : "_zero");
            reason = std::string("writes ") + (one ? "1" : "0") + " to " + source;
            break;
        }
        case ScalarFunctionKind::IsZero:
        case ScalarFunctionKind::IsNonzero:
        case ScalarFunctionKind::IsOne:
        case ScalarFunctionKind::IsNotOne: {
            const bool one = scalar.kind == ScalarFunctionKind::IsOne || scalar.kind == ScalarFunctionKind::IsNotOne;
            const bool unequal = scalar.kind == ScalarFunctionKind::IsNonzero || scalar.kind == ScalarFunctionKind::IsNotOne;
            name = "is_" + scalar.sourceIdentifier + (one ? (unequal ? "_not_one" : "_one") : (unequal ? "_nonzero" : "_zero"));
            reason = "returns 1 exactly when " + source + (unequal ? " != " : " == ") + (one ? "1" : "0") + "; returns 0 otherwise";
            break;
        }
        default: break;
        }
        if (!name.empty()) {
            char location[48];
            std::snprintf(location, sizeof(location), "0x%llX", static_cast<unsigned long long>(scalar.instructionVA));
            set(std::move(name), reason + "; typed source at " + location +
                "; complete leaf body; application meaning remains unknown");
            return g;
        }
    }

    // 12) Qualified module/type path string ("crate::module::item"). Kept below
    // API/leaf/embedded-identifier synthesis and explicitly marked low-confidence
    // because an inlined callee or metadata descriptor can donate the path.
    for (const std::string& s : e.strings) {
        std::string modName;
        if (qualifiedModuleSymbolCandidate(s, modName)) {
            set(std::move(modName),
                "references module/type path \"" + s.substr(0, 120) +
                "\"; caller vs inlined helper ownership remains heuristic",
                NameConfidence::Low);
            return g;
        }
    }

    // 13) Embedded source location descriptor (e.g. Rust core::panic::Location)
    // or explicit source-code file path reference.
    for (const auto& loc : e.sourceLocations) {
        std::string locName = formatSourceLocationName(loc.file, loc.line);
        if (!locName.empty()) {
            std::string basis = loc.file.substr(0, 140);
            if (loc.line > 0) basis += ":" + std::to_string(loc.line);
            set(std::move(locName),
                "references source location " + basis + "; may reflect an inlined callee",
                NameConfidence::Low);
            return g;
        }
    }
    for (const std::string& s : e.strings) {
        std::string_view cleanPath = s;
        for (std::string_view marker : {"crates/", "/home/", "/Users/", "/rustc/", "library/", "src/"}) {
            const size_t pos = cleanPath.find(marker);
            if (pos != std::string_view::npos && pos > 0) {
                cleanPath = cleanPath.substr(pos);
                break;
            }
        }
        std::string pathName = formatSourceLocationName(cleanPath, 0);
        if (!pathName.empty()) {
            set(std::move(pathName),
                "references source file \"" + std::string(cleanPath.substr(0, 140)) +
                "\"; may reflect an inlined callee",
                NameConfidence::Low);
            return g;
        }
    }

    // 13b) Exact algorithmic constants / compact byte loops decoded directly in the body.
    if (!e.detectedAlgorithm.empty()) {
        if (e.detectedAlgorithm == "fnv1a_32") {
            set("fnv1a_32_hash_candidate",
                "decoded FNV-1a 32-bit hash constants (0x811C9DC5 / 0x01000193)",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "fnv1a_64") {
            set("fnv1a_64_hash_candidate",
                "decoded FNV-1a 64-bit hash constants (0xCBF29CE484222325 / 0x100000001B3)",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "crc32") {
            set("crc32_hash_candidate",
                "decoded IEEE/Castagnoli CRC32 polynomial constant",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "sha256") {
            set("sha256_transform_candidate",
                "decoded SHA-256 initial/round constants",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "sha1") {
            set("sha1_transform_candidate",
                "decoded SHA-1 round constants (0x5A827999 / 0x6ED9EBA1)",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "murmur3") {
            set("murmur3_hash_candidate",
                "decoded MurmurHash3 mixing constants",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "md5") {
            set("md5_transform_candidate",
                "decoded MD5 initial/round constants",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "tea_xtea") {
            set("tea_cipher_candidate",
                "decoded TEA/XTEA delta constant (0x9E3779B9) in loop",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "djb2") {
            set("djb2_hash_candidate",
                "decoded DJB2 hash seed (5381) and x33 shift/multiply loop",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "sdbm") {
            set("sdbm_hash_candidate",
                "decoded SDBM hash loop (x65599 / shift 6+16)",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "adler32") {
            set("adler32_checksum_candidate",
                "decoded Adler-32 prime modulus (65521) in loop",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "hex_codec") {
            set("hex_encode_decode_candidate",
                "decoded nibble-mask (0x0F) and shift-4 hex ASCII loop",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "base64") {
            set("base64_codec_candidate",
                "decoded 6-bit mask (0x3F) and shift-6 Base64 loop",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "memcpy_loop") {
            set("copy_memory_loop_candidate",
                "compact pure leaf using rep movs memory copy loop",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "memset_loop") {
            set("fill_memory_loop_candidate",
                "compact pure leaf using rep stos memory fill loop",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "memcmp_loop") {
            set("compare_memory_loop_candidate",
                "compact pure leaf using repe cmpsb memory comparison loop",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "xor_loop") {
            set("xor_transform_candidate",
                "compact pure leaf loop applying byte-wise XOR transform",
                NameConfidence::Low);
            return g;
        }
        if (e.detectedAlgorithm == "strlen_loop") {
            set("string_length_scan_candidate",
                "compact pure leaf loop scanning for NUL terminator",
                NameConfidence::Low);
            return g;
        }
    }

    // 13c) Compact wrapper / local tail-jump thunk around a single already-named internal function.
    if (!e.bodySampled && e.apis.empty() && e.callCount <= 1 &&
        e.instrCount > 0 && e.instrCount <= 28 && !e.singleCalleeName.empty()) {
        std::string cleanCallee = ToSnakeIdentifier(e.singleCalleeName);
        if (!cleanCallee.empty() && cleanCallee.size() <= 48) {
            if (e.singleCalleeIsTailJump) {
                set("j_" + cleanCallee,
                    "compact tail-jump thunk to " + e.singleCalleeName,
                    NameConfidence::Low);
            } else {
                set(cleanCallee + "_wrapper_candidate",
                    "compact wrapper calling single resolved function " + e.singleCalleeName,
                    NameConfidence::Low);
            }
            return g;
        }
    }

    // 14) PE TLS directory callback entry when no more specific behavior won.
    if (e.startupLandmark == StartupLandmarkKind::TlsCallback) {
        const char* landmarkReason = nullptr;
        if (const char* landmark = startupLandmarkName(e.startupLandmark, &landmarkReason);
            landmark && landmarkReason) {
            set(landmark, landmarkReason, NameConfidence::High);
            return g;
        }
    }

    return g;   // no confident guess; caller keeps sub_<addr>
}

GuessedName GuessFromEvidence(const FuncEvidence& e) {
    GuessedName g = synthesizeName(e);
    auto& report = g.evidence;
    report.bodySampled = e.bodySampled;
    report.evidenceTruncated = e.evidenceTruncated;
    report.sampledInstructionCount = static_cast<uint32_t>((std::max)(0, e.instrCount));
    const bool authoritativeRoot = e.isEntry || e.isRawStart ||
        e.startupLandmark != StartupLandmarkKind::None;
    if (g.guessed && e.bodySampled && !authoritativeRoot &&
        !(e.isThunk && !e.thunkApi.empty()))
        report.confidence = NameConfidence::Low;
    for (const auto& observation : e.observations)
        appendNameObservation(report.observations, report.evidenceTruncated, observation);

    // Pure callers can supply facts without decoder addresses. Retain their
    // useful basis while keeping both location-validity fields false.
    if (e.observations.empty()) {
        const auto add = [&](NameEvidenceKind kind, std::string text) {
            appendNameObservation(report.observations, report.evidenceTruncated,
                {kind, NameConfidence::Medium, 0, false, 0, false, std::move(text)});
        };
        if (e.isRawStart) add(NameEvidenceKind::AnalysisRoot, "analyst-selected raw image base");
        else if (e.isEntry) add(NameEvidenceKind::AnalysisRoot, "image entry point");
        if (e.startupLandmark != StartupLandmarkKind::None) {
            const char* landmarkReason = nullptr;
            if (startupLandmarkName(e.startupLandmark, &landmarkReason) && landmarkReason)
                add(NameEvidenceKind::AnalysisRoot, landmarkReason);
        }
        if (e.isThunk && !e.thunkApi.empty()) add(NameEvidenceKind::TailCall, e.thunkApi);
        if (!e.bodySampled && (e.retOnly || e.retZero || e.retOne))
            add(NameEvidenceKind::ReturnShape,
                e.retZero ? "returns zero" : (e.retOne ? "returns one" : "return-only stub"));
        if (!e.bodySampled && e.scalarFunction.complete)
            add(NameEvidenceKind::ScalarOperation, std::to_string(e.scalarFunction.widthBits) +
                "-bit " + e.scalarFunction.sourceDescription + "; complete scalar leaf operation");
        for (const auto& api : e.apis) add(NameEvidenceKind::ImportCall, api);
        for (const auto& value : e.strings) add(NameEvidenceKind::StringReference, value);
        for (const auto& loc : e.sourceLocations) {
            std::string desc = loc.file;
            if (loc.line > 0) desc += ":" + std::to_string(loc.line);
            if (loc.column > 0) desc += ":" + std::to_string(loc.column);
            add(NameEvidenceKind::SourceLocation, std::move(desc));
        }
        for (const auto& use : e.apiResultUses) {
            if (use.checked) add(NameEvidenceKind::ResultCheck, use.api + " result feeds an equality/zero branch");
            if (use.returned) add(NameEvidenceKind::ResultReturn, use.api +
                (use.normalizedReturned ? " result returned after Boolean normalization" : " result returned directly"));
        }
        for (const auto& action : e.stringActions) {
            if (!action.sameBlock || action.storedAddition == action.storedSubtraction) continue;
            appendNameObservation(report.observations, report.evidenceTruncated,
                {NameEvidenceKind::StoredOperation, NameConfidence::Low,
                 action.instructionVA, true, action.stringRefVA, true,
                 std::string(action.storedAddition ? "stored addition" : "stored subtraction") +
                 " near string reference; field meaning unproved"});
        }
    }
    return g;
}

// ----------------------------------------------------------------- the pass ---

std::vector<GuessedName>
FunctionNamer::name(const BinaryFile& bin, IDisassembler& dis,
                    const std::vector<NamerInput>& funcs, uint64_t entryVA,
                    const std::function<std::string(uint64_t)>& importNameFor,
                    const std::function<std::string(uint64_t)>& stringRefFor,
                    const std::function<bool()>& cancelled) {
    return name(bin, dis, funcs, entryVA, entryVA != 0, false,
                importNameFor, stringRefFor, cancelled);
}

std::vector<GuessedName>
FunctionNamer::name(const BinaryFile& bin, IDisassembler& dis,
                    const std::vector<NamerInput>& funcs, uint64_t startVA,
                    bool startValid, bool rawAnalysisStart,
                    const std::function<std::string(uint64_t)>& importNameFor,
                    const std::function<std::string(uint64_t)>& stringRefFor,
                    const std::function<bool()>& cancelled) {
    guessed_ = 0;
    const auto stopped = [&] {
        if (!cancelled || !cancelled()) return false;
        guessed_ = 0;
        return true;
    };
    if (stopped()) return {};
    std::vector<GuessedName> out(funcs.size());

    auto isGuessable = [](const NamerInput& f) {
        return !f.isExport && isAnonymousSubName(f.name);
    };

    // Resolve a call/jmp instruction's target to an import name (direct target or
    // an IAT slot referenced through memory). "" when it isn't an import.
    auto resolveTargetApi = [&](const Instruction& in) -> std::string {
        std::string nm;
        uint64_t target = 0;
        if (TryGetDirectTarget(in, target) && importNameFor) nm = importNameFor(target);
        if (nm.empty()) {
            uint64_t mem = 0;
            if (TryGetInstrDataRef(in, mem) && importNameFor)    // call/jmp [iat]
                nm = importNameFor(mem);
        }
        return nm;
    };

    // The thunk pass needs only the first non-padding instruction. Retaining
    // 512 rich Instructions for every function can exhaust memory on a large
    // image, so probe the prefix, then stream full bodies during synthesis.
    std::vector<uint64_t> functionStarts;
    functionStarts.reserve(funcs.size());
    for (const auto& function : funcs) {
        if (stopped()) return {};
        functionStarts.push_back(function.address);
    }
    std::sort(functionStarts.begin(), functionStarts.end());
    auto bodyBytes = [&](const NamerInput& f, size_t& win) {
        size_t avail = 0;
        const uint8_t* p = bin.ptrFromVA(f.address, avail);
        win = f.size ? std::min<size_t>(avail, f.size) : std::min<size_t>(avail, 2048);
        win = std::min<size_t>(win, 8192);
        const auto next = std::upper_bound(functionStarts.begin(), functionStarts.end(), f.address);
        if (next != functionStarts.end())
            win = static_cast<size_t>(std::min<uint64_t>(win, *next - f.address));
        return p;
    };

    // Precompute non-executable mapped data VA ranges and PE CRT/Rust/TLS startup
    // landmarks without invoking the disassembler so Pass 1/Pass 2 streaming invariants
    // remain identical.
    std::vector<std::pair<uint64_t, uint64_t>> nonExecDataRanges;
    if (bin.loaded() && bin.format() != BinFormat::Raw) {
        for (const Section& sec : bin.sections()) {
            const bool isCode = sec.executable || (sec.characteristics & 0x00000020u) != 0;
            if (isCode) continue;
            const uint64_t extent = std::max<uint64_t>(sec.virtualSize, sec.rawSize);
            if (!extent || bin.imageBase() > UINT64_MAX - sec.virtualAddress) continue;
            const uint64_t sBegin = bin.imageBase() + sec.virtualAddress;
            const uint64_t sEnd = sBegin > UINT64_MAX - extent ? UINT64_MAX : sBegin + extent;
            nonExecDataRanges.emplace_back(sBegin, sEnd);
        }
    }
    const auto isNonExecDataVA = [&](uint64_t va) {
        for (const auto& [lo, hi] : nonExecDataRanges)
            if (va >= lo && va < hi) return true;
        return false;
    };
    const auto isKnownFunctionStart = [&](uint64_t va) {
        return std::binary_search(functionStarts.begin(), functionStarts.end(), va);
    };

    std::unordered_map<uint64_t, StartupLandmarkKind> startupLandmarks;
    if (bin.loaded() && (bin.format() == BinFormat::PE32 || bin.format() == BinFormat::PE32Plus)) {
        for (uint64_t cbVA : bin.peTls().callbacks) {
            if (!startValid || cbVA != startVA)
                startupLandmarks.try_emplace(cbVA, StartupLandmarkKind::TlsCallback);
        }
        if (bin.is64Bit() && startValid && !rawAnalysisStart) {
            auto relTarget64 = [](const uint8_t* base, size_t dispOff, size_t nextOff,
                                  uint64_t baseVA, uint64_t& dst) -> bool {
                int32_t disp = 0;
                std::memcpy(&disp, base + dispOff, sizeof(disp));
                const uint64_t nextVA = baseVA + nextOff;
                if (disp >= 0) {
                    const uint64_t u = static_cast<uint64_t>(disp);
                    if (nextVA > UINT64_MAX - u) return false;
                    dst = nextVA + u;
                } else {
                    const uint64_t mag = uint64_t(0) - static_cast<uint64_t>(int64_t(disp));
                    if (nextVA < mag) return false;
                    dst = nextVA - mag;
                }
                return true;
            };
            size_t entryAvail = 0;
            const uint8_t* ep = bin.ptrFromVA(startVA, entryAvail);
            size_t lead = 0;
            while (ep && lead < 8 && lead < entryAvail) {
                if (ep[lead] == 0x90) { ++lead; continue; }
                if (lead + 4 <= entryAvail && ep[lead] == 0xF3 && ep[lead + 1] == 0x0F &&
                    ep[lead + 2] == 0x1E && ep[lead + 3] == 0xFA) {
                    lead += 4;
                    continue;
                }
                break;
            }
            uint64_t cookieVA = 0, scrtVA = 0;
            if (ep && entryAvail >= lead + 18 &&
                ep[lead] == 0x48 && ep[lead + 1] == 0x83 && ep[lead + 2] == 0xEC && ep[lead + 3] == 0x28 &&
                ep[lead + 4] == 0xE8 &&
                ep[lead + 9] == 0x48 && ep[lead + 10] == 0x83 && ep[lead + 11] == 0xC4 && ep[lead + 12] == 0x28 &&
                ep[lead + 13] == 0xE9) {
                relTarget64(ep, lead + 5, lead + 9, startVA, cookieVA);
                relTarget64(ep, lead + 14, lead + 18, startVA, scrtVA);
            } else if (ep && entryAvail >= lead + 14 &&
                       ep[lead] == 0x48 && ep[lead + 1] == 0x83 && ep[lead + 2] == 0xEC && ep[lead + 3] == 0x28 &&
                       ep[lead + 4] == 0xE8 && ep[lead + 9] == 0xE8) {
                relTarget64(ep, lead + 5, lead + 9, startVA, cookieVA);
                relTarget64(ep, lead + 10, lead + 14, startVA, scrtVA);
            }
            if (cookieVA && scrtVA && cookieVA != startVA && scrtVA != startVA && cookieVA != scrtVA) {
                if (isKnownFunctionStart(cookieVA))
                    startupLandmarks[cookieVA] = StartupLandmarkKind::SecurityInitCookie;
                if (isKnownFunctionStart(scrtVA))
                    startupLandmarks[scrtVA] = StartupLandmarkKind::ScrtCommonMainSeh;

                size_t scrtAvail = 0;
                const uint8_t* sp = bin.ptrFromVA(scrtVA, scrtAvail);
                const size_t scrtSpan = std::min<size_t>(scrtAvail, 1024);
                uint64_t mainVA = 0;
                bool mainAmbiguous = false;
                for (size_t off = 32; sp && off + 36 <= scrtSpan; ++off) {
                    if (sp[off] != 0xE8 ||
                        sp[off + 5] != 0x48 || sp[off + 6] != 0x8B || sp[off + 7] != 0xF8 ||
                        sp[off + 8] != 0xE8 ||
                        sp[off + 13] != 0x48 || sp[off + 14] != 0x8B || sp[off + 15] != 0x18 ||
                        sp[off + 16] != 0xE8 ||
                        sp[off + 21] != 0x4C || sp[off + 22] != 0x8B || sp[off + 23] != 0xC7 ||
                        sp[off + 24] != 0x48 || sp[off + 25] != 0x8B || sp[off + 26] != 0xD3 ||
                        sp[off + 27] != 0x8B || sp[off + 28] != 0x08 ||
                        sp[off + 29] != 0xE8)
                        continue;
                    const bool savesInt =
                        (sp[off + 34] == 0x8B && sp[off + 35] == 0xD8) ||
                        (off + 37 <= scrtSpan && sp[off + 34] == 0x48 &&
                         sp[off + 35] != 0x00 && sp[off + 35] == 0x63 && sp[off + 36] == 0xD8);
                    if (!savesInt) continue;
                    uint64_t candMain = 0;
                    size_t candAvail = 0;
                    if (!relTarget64(sp, off + 30, off + 34, scrtVA, candMain) ||
                        candMain == scrtVA || !bin.ptrFromVA(candMain, candAvail) || candAvail < 16)
                        continue;
                    if (mainVA && mainVA != candMain) { mainAmbiguous = true; break; }
                    mainVA = candMain;
                }
                if (mainVA && !mainAmbiguous) {
                    if (isKnownFunctionStart(mainVA))
                        startupLandmarks[mainVA] = StartupLandmarkKind::NativeMain;
                    size_t mainAvail = 0;
                    const uint8_t* mp = bin.ptrFromVA(mainVA, mainAvail);
                    size_t mainSpan = std::min<size_t>(mainAvail, 96);
                    const auto nextAfterMain = std::upper_bound(
                        functionStarts.begin(), functionStarts.end(), mainVA);
                    if (nextAfterMain != functionStarts.end())
                        mainSpan = static_cast<size_t>(std::min<uint64_t>(mainSpan, *nextAfterMain - mainVA));

                    const bool movR9Rdx = mp && mainSpan >= 27 &&
                        ((mp[4] == 0x4C && mp[5] == 0x8B && mp[6] == 0xCA) ||
                         (mp[4] == 0x49 && mp[5] == 0x89 && mp[6] == 0xD1));
                    const bool movR8Rdx = mp && mainSpan >= 27 &&
                        ((mp[4] == 0x4C && mp[5] == 0x8B && mp[6] == 0xC2) ||
                         (mp[4] == 0x49 && mp[5] == 0x89 && mp[6] == 0xD0));

                    uint64_t rustMainVA = 0, langStartVA = 0;
                    if (movR9Rdx &&
                        mp[0] == 0x48 && mp[1] == 0x83 && mp[2] == 0xEC &&
                        mp[7] == 0x4C && mp[8] == 0x63 && mp[9] == 0xC1 &&
                        mp[10] == 0x48 && mp[11] == 0x8D && mp[12] == 0x05 &&
                        relTarget64(mp, 13, 17, mainVA, rustMainVA)) {
                        const uint8_t frameImm = mp[3];
                        for (size_t k = 17; k + 10 <= mainSpan; ++k) {
                            if (mp[k] == 0xE8 &&
                                mp[k + 5] == 0x48 && mp[k + 6] == 0x83 &&
                                mp[k + 7] == 0xC4 && mp[k + 8] == frameImm && mp[k + 9] == 0xC3) {
                                relTarget64(mp, k + 1, k + 5, mainVA, langStartVA);
                                break;
                            }
                        }
                    } else if (movR8Rdx &&
                               mp[0] == 0x48 && mp[1] == 0x83 && mp[2] == 0xEC &&
                               mp[7] == 0x48 && mp[8] == 0x63 && mp[9] == 0xD1 &&
                               mp[10] == 0x48 && mp[11] == 0x8D && mp[12] == 0x0D &&
                               mp[17] == 0xE8 &&
                               mp[22] == 0x48 && mp[23] == 0x83 && mp[24] == 0xC4 &&
                               mp[25] == mp[3] && mp[26] == 0xC3) {
                        relTarget64(mp, 13, 17, mainVA, rustMainVA);
                        relTarget64(mp, 18, 22, mainVA, langStartVA);
                    }
                    if (rustMainVA && langStartVA &&
                        rustMainVA != mainVA && langStartVA != mainVA && rustMainVA != langStartVA) {
                        if (isKnownFunctionStart(rustMainVA))
                            startupLandmarks[rustMainVA] = StartupLandmarkKind::RustMain;
                        if (isKnownFunctionStart(langStartVA))
                            startupLandmarks[langStartVA] = StartupLandmarkKind::RustLangStart;
                    }
                }
            }
        }
    }

    // ---- Pass 1: detect thunks so calls *to* a thunk resolve to its API. ----
    struct ThunkInfo {
        bool isThunk = false;
        bool targetValid = false;
        bool resolved = false;
        std::string api;
        uint64_t target = 0;
    };
    std::unordered_map<uint64_t, ThunkInfo> thunks;
    for (size_t i = 0; i < funcs.size(); ++i) {
        if (stopped()) return {};
        size_t win = 0;
        const uint8_t* p = bodyBytes(funcs[i], win);
        if (!p) continue;
        ThunkInfo t;
        size_t offset = 0;
        for (size_t count = 0; offset < win && count < 512; ++count) {
            if ((count & 0x3Fu) == 0 && stopped()) return {};
            Instruction in;
            if (!dis.decodeOne(p + offset, win - offset, funcs[i].address + offset, in) ||
                !in.length || in.length > win - offset) break;
            offset += in.length;
            if (in.mnemonic == "endbr64" || in.mnemonic == "endbr32" || in.mnemonic == "nop")
                continue;                                        // skip CET/padding prologue
            if (isSimpleTailTransfer(in)) {
                t.isThunk = true;
                t.api    = bareApi(resolveTargetApi(in));
                t.targetValid = TryGetDirectTarget(in, t.target);
            }
            break;                                               // only the first real instruction matters
        }
        if (t.isThunk) thunks[funcs[i].address] = t;
    }

    // Follow each one-successor chain once, memoizing both resolved imports and
    // dead ends. Repeated whole-map propagation was quadratic for long chains.
    // Marking before descent also terminates cycles, which retain an unknown
    // API. This iterative walk keeps hostile chains off the call stack.
    std::vector<ThunkInfo*> chain;
    for (auto& [address, root] : thunks) {
        if (stopped()) return {};
        (void)address;
        if (root.resolved) continue;
        chain.clear();
        ThunkInfo* current = &root;
        while (current && !current->resolved) {
            if ((chain.size() & 0xFFu) == 0 && stopped()) return {};
            current->resolved = true;
            chain.push_back(current);
            if (!current->api.empty()) break;
            const auto next = current->targetValid ? thunks.find(current->target) : thunks.end();
            current = next == thunks.end() ? nullptr : &next->second;
        }
        if (current && !current->api.empty()) {
            for (size_t i = 0; i < chain.size(); ++i) {
                if ((i & 0xFFu) == 0 && stopped()) return {};
                chain[i]->api = current->api;
            }
        }
    }

    const auto resolvedTransferApi = [&](const Instruction& in) {
        std::string api = resolveTargetApi(in);
        uint64_t target = 0;
        if (api.empty() && TryGetDirectTarget(in, target)) {
            const auto thunk = thunks.find(target);
            if (thunk != thunks.end()) api = thunk->second.api;
        }
        return bareApi(api);
    };

    // ---- Pass 2: full evidence + synthesis. ----
    // Keep synthesis separate from allocation so we know exactly which anonymous
    // originals will remain occupied before assigning any guessed names.
    std::vector<GuessedName> synthesized(funcs.size());
    std::unordered_map<uint64_t, size_t> funcIndexByVA;
    funcIndexByVA.reserve(funcs.size());
    for (size_t i = 0; i < funcs.size(); ++i) funcIndexByVA.emplace(funcs[i].address, i);
    struct SingleCalleeCandidate {
        size_t funcIndex = 0;
        uint64_t calleeVA = 0;
        bool isTailJump = false;
        FuncEvidence evidence;
    };
    std::vector<SingleCalleeCandidate> singleCalleeCandidates;
    // Richer IR work is optional, locally grounded and bounded across the whole
    // naming pass. Ordinary functions keep the existing cheap streaming path.
    size_t behaviorFunctions = 0;
    struct DeferredSpecificityCandidate {
        size_t funcIndex = 0;
        FuncEvidence evidence;
    };
    std::vector<DeferredSpecificityCandidate> deferredSpecificity;
    std::unordered_map<std::string, uint32_t> locationDocFreq;
    std::unordered_map<std::string, uint32_t> moduleDocFreq;
    auto locationFreqKey = [](const SourceLocationEvidence& loc) {
        return nameKey(loc.file) + ":" + std::to_string(loc.line);
    };

    const auto readPrintableSlice = [&](uint64_t ptrVA, uint64_t len, std::string& outSlice) -> bool {
        outSlice.clear();
        if (len < 4 || len > 260 || !isNonExecDataVA(ptrVA)) return false;
        size_t avail = 0;
        const uint8_t* bytes = bin.ptrFromVA(ptrVA, avail);
        if (!bytes || avail < len) return false;
        const size_t n = static_cast<size_t>(len);
        for (size_t k = 0; k < n; ++k) {
            const unsigned char c = bytes[k];
            if (c < 0x20 || c == 0x7F) return false;
        }
        outSlice.assign(reinterpret_cast<const char*>(bytes), n);
        return true;
    };

    const auto tryReadSourceLocationAt = [&](uint64_t descVA, uint64_t instrVA,
                                             SourceLocationEvidence& outLoc) -> bool {
        if (!isNonExecDataVA(descVA)) return false;
        size_t avail = 0;
        const uint8_t* bytes = bin.ptrFromVA(descVA, avail);
        if (!bytes) return false;
        uint64_t strPtr = 0, strLen = 0;
        uint32_t line = 0, col = 0;
        if (bin.is64Bit()) {
            if (avail < 24) return false;
            std::memcpy(&strPtr, bytes + 0, 8);
            std::memcpy(&strLen, bytes + 8, 8);
            std::memcpy(&line, bytes + 16, 4);
            std::memcpy(&col, bytes + 20, 4);
        } else {
            if (avail < 16) return false;
            uint32_t ptr32 = 0, len32 = 0;
            std::memcpy(&ptr32, bytes + 0, 4);
            std::memcpy(&len32, bytes + 4, 4);
            std::memcpy(&line, bytes + 8, 4);
            std::memcpy(&col, bytes + 12, 4);
            strPtr = ptr32;
            strLen = len32;
        }
        if (line < 1 || line > 500000 || col < 1 || col > 10000) return false;
        std::string fileSlice;
        if (!readPrintableSlice(strPtr, strLen, fileSlice) ||
            !hasSourceCodeExtension(fileSlice) ||
            (fileSlice.find('/') == std::string::npos && fileSlice.find('\\') == std::string::npos))
            return false;
        outLoc = { std::move(fileSlice), line, col, instrVA, descVA };
        return true;
    };

    const auto tryReadFatStrDescriptorAt = [&](uint64_t descVA, std::string& outSlice,
                                               uint64_t& outPtrVA) -> bool {
        outSlice.clear();
        outPtrVA = 0;
        if (!isNonExecDataVA(descVA)) return false;
        size_t avail = 0;
        const uint8_t* bytes = bin.ptrFromVA(descVA, avail);
        if (!bytes) return false;
        const size_t ptrSize = bin.is64Bit() ? 8u : 4u;
        for (size_t field = 0; field < 3; ++field) {
            const size_t off = field * ptrSize;
            if (avail < off + 2 * ptrSize) break;
            uint64_t strPtr = 0, strLen = 0;
            if (bin.is64Bit()) {
                std::memcpy(&strPtr, bytes + off, 8);
                std::memcpy(&strLen, bytes + off + 8, 8);
            } else {
                uint32_t p32 = 0, l32 = 0;
                std::memcpy(&p32, bytes + off, 4);
                std::memcpy(&l32, bytes + off + 4, 4);
                strPtr = p32;
                strLen = l32;
            }
            if (strLen < 6 || strLen > 160) continue;
            std::string candidate;
            if (!readPrintableSlice(strPtr, strLen, candidate)) continue;
            std::string modDummy;
            if (qualifiedModuleSymbolCandidate(candidate, modDummy) ||
                !formatSourceLocationName(candidate, 0).empty() ||
                !identifierString({candidate}).empty()) {
                outSlice = std::move(candidate);
                outPtrVA = strPtr;
                return true;
            }
        }
        return false;
    };

    for (size_t i = 0; i < funcs.size(); ++i) {
        if (stopped()) return {};
        const NamerInput& f = funcs[i];
        out[i].name = f.name;                 // default: keep existing name
        if (!isGuessable(f)) continue;

        FuncEvidence e;
        const bool isStart = startValid && f.address == startVA;
        e.isRawStart = isStart && rawAnalysisStart;
        e.isEntry    = isStart && !rawAnalysisStart;
        if (isStart)
            observeName(e, NameEvidenceKind::AnalysisRoot,
                rawAnalysisStart ? "analyst-selected raw image base" : "image entry point",
                f.address, true);
        if (auto lm = startupLandmarks.find(f.address); lm != startupLandmarks.end()) {
            e.startupLandmark = lm->second;
            const char* lmReason = nullptr;
            if (startupLandmarkName(lm->second, &lmReason) && lmReason)
                observeName(e, NameEvidenceKind::AnalysisRoot, lmReason, f.address, true);
        }
        if (auto it = thunks.find(f.address); it != thunks.end()) {
            e.isThunk  = it->second.isThunk;
            e.thunkApi = it->second.api;
        }

        size_t win = 0;
        const uint8_t* p = bodyBytes(f, win);
        auto insns = p ? dis.disassemble(p, win, f.address, 512)
                       : std::vector<Instruction>{};
        if (stopped()) return {};
        // Keep decoder output within this function's bounded window. A size
        // estimate must never let the next declared function donate evidence.
        insns.erase(std::remove_if(insns.begin(), insns.end(), [&](const auto& in) {
            return !in.length || in.address < f.address || in.address - f.address >= win ||
                   in.length > win - (in.address - f.address);
        }), insns.end());
        e.bodySampled = f.ownershipIncomplete || insns.size() >= 512 || (f.size && win < f.size);
        if (e.isThunk && !e.thunkApi.empty()) {
            const auto tail = std::find_if(insns.begin(), insns.end(), [](const auto& in) {
                return in.mnemonic == "jmp";
            });
            if (tail != insns.end()) {
                uint64_t target = 0;
                const bool targetValid = TryGetDirectTarget(*tail, target) || TryGetInstrDataRef(*tail, target);
                observeName(e, NameEvidenceKind::TailCall, "tail-jumps to " + e.thunkApi,
                    tail->address, true, target, targetValid);
            }
        }

        // A bounded entry-reachability walk excludes post-RET data, skipped
        // blocks, and neighboring fallthroughs without another CFG/decode pass.
        // Delay slots execute before the transfer; include them but do not
        // invent their own fallthrough edge into the skipped block.
        std::unordered_map<uint64_t, size_t> instructionAt;
        for (size_t j = 0; j < insns.size(); ++j) instructionAt.emplace(insns[j].address, j);
        // Optimized wrappers commonly prepare arguments and then jump through
        // an IAT slot or an already-resolved import thunk. That is real API
        // evidence even though the body contains no CALL instruction. Never
        // turn a branch to another block in this body into an imported call.
        std::unordered_map<uint64_t, std::string> importedTails;
        for (const auto& in : insns) {
            if (!isSimpleTailTransfer(in)) continue;
            uint64_t target = 0;
            if (TryGetDirectTarget(in, target) && instructionAt.count(target)) continue;
            if (std::string api = resolvedTransferApi(in); !api.empty())
                importedTails.emplace(in.address, std::move(api));
        }
        std::vector<bool> reachable(insns.size());
        std::vector<size_t> pending;
        std::unordered_set<uint64_t> leaders;
        const auto enqueue = [&](uint64_t address, bool branchTarget) {
            if (branchTarget) leaders.insert(address);
            const auto found = instructionAt.find(address);
            if (found == instructionAt.end()) { e.bodySampled = true; return; }
            if (!reachable[found->second]) {
                reachable[found->second] = true;
                pending.push_back(found->second);
            }
        };
        enqueue(f.address, false);
        for (size_t cursor = 0; cursor < pending.size(); ++cursor) {
            if ((cursor & 0x3Fu) == 0 && stopped()) return {};
            const size_t index = pending[cursor];
            const auto& in = insns[index];
            if (in.address > (std::numeric_limits<uint64_t>::max)() - in.length) {
                // A final-byte return needs no representable successor.
                if (!InstructionIsReturn(in) || in.flow.delaySlots) e.bodySampled = true;
                continue;
            }
            uint64_t next = in.address + in.length;
            for (size_t slot = 0; slot < in.flow.delaySlots; ++slot) {
                const auto found = instructionAt.find(next);
                if (found == instructionAt.end()) { e.bodySampled = true; break; }
                reachable[found->second] = true;
                if (next > (std::numeric_limits<uint64_t>::max)() - insns[found->second].length) {
                    e.bodySampled = true; break;
                }
                next += insns[found->second].length;
            }
            if (InstructionIsReturn(in) || InstructionIsSubroutineReturn(in)) continue;
            if (importedTails.count(in.address)) continue;
            if (!InstructionIsCall(in) && InstructionEndsBlock(in)) {
                uint64_t target = 0;
                bool hasSuccessor = false;
                if (TryGetDirectTarget(in, target)) { enqueue(target, true); hasSuccessor = true; }
                if (in.switchInfo.defaultTargetValid) enqueue(in.switchInfo.defaultTarget, true);
                size_t edges = 0;
                for (const auto& item : in.switchInfo.cases) {
                    if (++edges > 512) { e.bodySampled = true; break; }
                    if (item.targetValid) { enqueue(item.target, true); hasSuccessor = true; }
                    else e.bodySampled = true;
                }
                for (const uint64_t extra : in.extraTargets) {
                    if (++edges > 512) { e.bodySampled = true; break; }
                    enqueue(extra, true); hasSuccessor = true;
                }
                if (!hasSuccessor && !in.switchInfo.defaultTargetValid) e.bodySampled = true;
                if (!isConditionalBranch(in) && !InstructionIsSubroutineCall(in)) continue;
            }
            enqueue(next, false);
        }
        size_t retained = 0;
        for (size_t j = 0; j < insns.size(); ++j)
            if (reachable[j]) {
                if (j != retained) insns[retained] = std::move(insns[j]);
                ++retained;
            }
        insns.resize(retained);
        const auto evidenceApiForCall = [&](const Instruction& in) -> std::string {
            std::string nm = resolveTargetApi(in);
            uint64_t target = 0;
            if (nm.empty() && TryGetDirectTarget(in, target)) {
                if (auto it = thunks.find(target); it != thunks.end() && !it->second.api.empty())
                    nm = it->second.api;
            }
            std::string bare = bareApi(nm);
            return bare.empty() || isNoiseApi(bare) ? std::string() : bare;
        };
        e.numericTextPredicates = collectNumericTextPredicates(insns, evidenceApiForCall);
        int meaningful = 0;     // instrs that aren't padding/frame noise
        int retCount = 0;
        bool accKnownZero = false, allReturnsZero = true, hasControlBranch = false;
        bool trivialZeroBody = true;
        bool accKnownOne = false, allReturnsOne = true, trivialOneBody = true;
        uint64_t singleInternalCalleeVA = 0;
        bool singleInternalCalleeTail = false;
        int internalCalleeCount = 0;
        // Track the first local use of any imported API's accumulator result.
        // The old connectivity-only state could prove WifiCheck but could not
        // tell a checked memcmp from a checked CryptHashData status.
        std::string resultAccumulatorApi;
        std::string resultCompareApi;
        std::string resultX86CompareApi;
        std::string resultSetccAlApi;
        std::string resultNormalizedAccumulatorApi;
        uint64_t resultCallVA = 0;
        auto clearResultFlow = [&] {
            resultAccumulatorApi.clear();
            resultCompareApi.clear();
            resultX86CompareApi.clear();
            resultSetccAlApi.clear();
            resultNormalizedAccumulatorApi.clear();
        };
        auto recordResultUse = [&](const std::string& api, bool checked,
                                   bool returned, bool normalizedReturned, uint64_t useVA) {
            const std::string key = compactApiKey(api);
            if (key.empty()) return;
            observeName(e, checked ? NameEvidenceKind::ResultCheck : NameEvidenceKind::ResultReturn,
                api + (checked ? " result feeds an equality/zero branch" :
                    (normalizedReturned ? " result returned after Boolean normalization" :
                     " result returned directly")), useVA, true, resultCallVA, true);
            auto it = std::find_if(e.apiResultUses.begin(), e.apiResultUses.end(),
                [&](const ApiResultUseEvidence& existing) {
                    return compactApiKey(existing.api) == key;
                });
            if (it == e.apiResultUses.end()) {
                if (e.apiResultUses.size() >= 32) { e.evidenceTruncated = true; return; }
                e.apiResultUses.push_back({api, checked, returned, normalizedReturned});
            } else {
                it->checked = it->checked || checked;
                it->returned = it->returned || returned;
                it->normalizedReturned = it->normalizedReturned || normalizedReturned;
            }
            if (isConnectivityPredicateApi(api)) {
                e.connectivityResultChecked = e.connectivityResultChecked || checked;
                e.connectivityResultReturned = e.connectivityResultReturned || returned;
            }
        };
        std::unordered_set<std::string> apiSeen, strSeen, locSeen, modFreqSeen;
        std::vector<std::pair<uint64_t, std::string>> actionStrings;
        auto findPairedSliceLength = [&](size_t atIdx, const std::string& rawStr) -> size_t {
            if (rawStr.size() <= 8) return 0;
            auto tryCandidateLen = [&](uint64_t imm) -> bool {
                if (imm < 4 || imm > 240 || imm >= rawStr.size()) return false;
                const size_t n = static_cast<size_t>(imm);
                if ((static_cast<unsigned char>(rawStr[n]) & 0xC0u) == 0x80u) return false;
                const std::string prefix = rawStr.substr(0, n);
                const std::string_view rest(rawStr.data() + n, rawStr.size() - n);
                std::string modPrefix, modFull;
                if (qualifiedModuleSymbolCandidate(prefix, modPrefix) &&
                    !qualifiedModuleSymbolCandidate(rawStr, modFull))
                    return true;
                if (hasSourceCodeExtension(prefix) && !hasSourceCodeExtension(rawStr))
                    return true;
                if (!identifierString({prefix}).empty() && identifierString({rawStr}).empty())
                    return true;
                if (identifierString({rawStr}).empty() &&
                    (rest.starts_with("crates/") || rest.starts_with("/rustc/") ||
                     rest.starts_with("src/") || rest.starts_with("library/")))
                    return true;
                return false;
            };
            const size_t lo = atIdx > 3 ? atIdx - 3 : 0;
            const size_t hi = std::min<size_t>(insns.size() - 1, atIdx + 3);
            for (size_t k = lo; k <= hi; ++k) {
                if (k == atIdx) continue;
                bool crossedBoundary = false;
                const size_t stepLo = std::min(k, atIdx), stepHi = std::max(k, atIdx);
                for (size_t sIdx = stepLo; sIdx < stepHi; ++sIdx) {
                    if (InstructionIsCall(insns[sIdx]) || InstructionEndsBlock(insns[sIdx]) ||
                        leaders.count(insns[sIdx + 1].address)) {
                        crossedBoundary = true;
                        break;
                    }
                }
                if (crossedBoundary) continue;
                if (nameKey(insns[k].mnemonic) != "mov" || insns[k].typedOperands.size() != 2)
                    continue;
                const TypedOperand& srcOp = insns[k].typedOperands[1];
                if (srcOp.kind == OperandKind::Immediate && !srcOp.pcRelative &&
                    tryCandidateLen(srcOp.immediate))
                    return static_cast<size_t>(srcOp.immediate);
            }
            return 0;
        };

        uint64_t previousEnd = f.address;
        for (size_t insnIdx = 0; insnIdx < insns.size(); ++insnIdx) {
            const auto& in = insns[insnIdx];
            if ((e.instrCount & 0x3Fu) == 0 && stopped()) return {};
            ++e.instrCount;
            // Linear adjacency is insufficient at a merge: another predecessor
            // may have supplied a different accumulator or flags value.
            if (in.address != previousEnd || leaders.count(in.address)) {
                clearResultFlow();
                accKnownZero = false;
                accKnownOne = false;
            }
            previousEnd = in.address <= (std::numeric_limits<uint64_t>::max)() - in.length
                ? in.address + in.length : in.address;
            bool noise = isFrameNoise(in, retCount != 0);
            if (!noise) ++meaningful;
            const bool instructionCall = InstructionIsCall(in);
            const auto importedTail = importedTails.find(in.address);
            const bool hasImportedTail = importedTail != importedTails.end();
            const bool instructionReturn = InstructionIsReturn(in);
            if (!instructionReturn && !noise && !zeroesAccumulator(in))
                trivialZeroBody = false;
            if (!instructionReturn && !noise && !setsAccumulatorToOne(in))
                trivialOneBody = false;
            if (instructionReturn) {
                if (!resultNormalizedAccumulatorApi.empty())
                    recordResultUse(resultNormalizedAccumulatorApi, false, true, true, in.address);
                else if (!resultAccumulatorApi.empty())
                    recordResultUse(resultAccumulatorApi, false, true, false, in.address);
                clearResultFlow();
                ++retCount;
                allReturnsZero = allReturnsZero && accKnownZero;
                allReturnsOne = allReturnsOne && accKnownOne;
                continue;
            }
            if ((in.isBranch && !instructionCall) ||
                (in.flow.kind != FlowKind::None && InstructionEndsBlock(in))) {
                hasControlBranch = true;
                if (isSimpleTailTransfer(in) && !hasImportedTail) {
                    uint64_t tailTarget = 0;
                    if (TryGetDirectTarget(in, tailTarget) && tailTarget != f.address &&
                        !instructionAt.count(tailTarget) && funcIndexByVA.count(tailTarget)) {
                        ++internalCalleeCount;
                        singleInternalCalleeVA = tailTarget;
                        singleInternalCalleeTail = true;
                    }
                }
            }

            if (instructionCall || hasImportedTail) {
                ++e.callCount;
                accKnownZero = false;                                // x86 calls return through eax/rax
                accKnownOne = false;
                clearResultFlow();
                std::string nm = hasImportedTail ? importedTail->second : resolveTargetApi(in);
                uint64_t target = 0;
                if (nm.empty() && TryGetDirectTarget(in, target)) {   // call to another local fn?
                    if (target == f.address) e.selfRecursive = true;
                    else if (auto it = thunks.find(target); it != thunks.end() && !it->second.api.empty())
                        nm = it->second.api;                          // call to a thunk -> its API
                    else if (funcIndexByVA.count(target)) {
                        ++internalCalleeCount;
                        singleInternalCalleeVA = target;
                        singleInternalCalleeTail = false;
                    }
                }
                std::string bare = bareApi(nm);
                if (!bare.empty() && !isNoiseApi(bare)) {
                    // A tail transfer has no local result-use instruction.
                    // Do not let its return donate predicate evidence to a
                    // later block reached through a different predecessor.
                    if (!hasImportedTail) resultAccumulatorApi = bare;
                    resultCallVA = in.address;
                    const bool targetValid = TryGetDirectTarget(in, target) || TryGetInstrDataRef(in, target);
                    observeName(e, NameEvidenceKind::ImportCall, nm,
                        in.address, true, target, targetValid);
                    if (e.apiCallSequence.size() < 64) e.apiCallSequence.push_back(bare);
                    else e.evidenceTruncated = true;
                    if (apiSeen.insert(norm(bare)).second) e.apis.push_back(bare);
                }
            } else {
                if (isConditionalBranch(in)) {
                    if (!resultCompareApi.empty() && isZeroEqualityBranch(in))
                        recordResultUse(resultCompareApi, true, false, false, in.address);
                    else if (!resultAccumulatorApi.empty() && branchTestsAccumulatorForZero(in))
                        recordResultUse(resultAccumulatorApi, true, false, false, in.address);
                    // A linear scan cannot safely follow the accumulator through
                    // both successors.  The decision evidence above is enough.
                    clearResultFlow();
                } else if (!resultAccumulatorApi.empty() &&
                           normalizesAccumulatorDirectly(in)) {
                    const std::string source = resultAccumulatorApi;
                    clearResultFlow();
                    resultAccumulatorApi = source;
                    resultNormalizedAccumulatorApi = source;
                } else if (!resultAccumulatorApi.empty() && testsAccumulatorForZero(in)) {
                    resultCompareApi = resultAccumulatorApi;
                    resultX86CompareApi = testsFullX86AccumulatorForZero(in)
                        ? resultAccumulatorApi : std::string();
                    resultSetccAlApi.clear();
                    resultNormalizedAccumulatorApi.clear();
                } else if (!resultCompareApi.empty() &&
                           setsZeroEqualityIntoAarch64Accumulator(in)) {
                    const std::string source = resultCompareApi;
                    clearResultFlow();
                    resultAccumulatorApi = source;
                    resultNormalizedAccumulatorApi = source;
                } else if (!resultX86CompareApi.empty() && setsZeroEqualityIntoAl(in)) {
                    // SETE/SETNE consumes the immediately preceding zero-test
                    // flags, but AL is only a partial architectural return. Wait
                    // for the canonical MOVZX before granting return evidence.
                    resultAccumulatorApi.clear();
                    resultCompareApi.clear();
                    resultSetccAlApi = resultX86CompareApi;
                    resultX86CompareApi.clear();
                    resultNormalizedAccumulatorApi.clear();
                } else if (!resultSetccAlApi.empty() && zeroExtendsAlIntoEax(in)) {
                    resultAccumulatorApi = resultSetccAlApi;
                    resultCompareApi.clear();
                    resultX86CompareApi.clear();
                    resultNormalizedAccumulatorApi = resultSetccAlApi;
                    resultSetccAlApi.clear();
                } else if (!resultCompareApi.empty() && preservesEqualityFlags(in)) {
                    // The branch consumes flags, not the accumulator. Preserve
                    // the exact TEST/CMP provenance across a flag-neutral MOV
                    // (MSVC reloads strtod's end pointer here) while retiring
                    // any value provenance that the instruction may overwrite.
                    resultAccumulatorApi.clear();
                    resultSetccAlApi.clear();
                } else if (isReturnValueTransparentFrameOp(in)) {
                    // Preserve EAX across ABI teardown. Only true frame-noise
                    // instructions may also sit between TEST/CMP and its Jcc;
                    // ADD rsp/esp changes flags and therefore breaks that pair.
                    if (!noise) {
                        resultCompareApi.clear();
                        resultX86CompareApi.clear();
                        resultSetccAlApi.clear();
                    }
                } else {
                    clearResultFlow();
                }

                // String or read-only metadata descriptor reference?
                uint64_t d = 0;
                const bool directDataRef = TryGetInstrDataRef(in, d);
                bool hasDataRef = directDataRef;
                if (!hasDataRef) hasDataRef = TryGetInstrImmRef(in, d); // x86-32 offset string, VA 0 valid
                if (hasDataRef) {
                    std::string s = stringRefFor ? stringRefFor(d) : std::string();
                    if (!s.empty()) {
                        if (const size_t sliceLen = findPairedSliceLength(insnIdx, s))
                            s.resize(sliceLen);
                    }
                    if (!s.empty() && s.size() <= 2048 && actionStrings.size() < 64)
                        actionStrings.emplace_back(in.address, s);
                    if (!s.empty() && strSeen.insert(s).second) {
                        observeName(e, NameEvidenceKind::StringReference, s, in.address, true, d, true);
                        if (e.strings.size() < 32) e.strings.push_back(s);
                        else e.evidenceTruncated = true;
                        std::string modName;
                        if (qualifiedModuleSymbolCandidate(s, modName) &&
                            modFreqSeen.insert(nameKey(modName)).second)
                            ++moduleDocFreq[nameKey(modName)];
                    }
                    if (directDataRef && !nonExecDataRanges.empty()) {
                        SourceLocationEvidence loc;
                        if (tryReadSourceLocationAt(d, in.address, loc)) {
                            const std::string key = locationFreqKey(loc);
                            if (locSeen.insert(key).second) {
                                ++locationDocFreq[key];
                                observeName(e, NameEvidenceKind::SourceLocation,
                                    loc.file + ":" + std::to_string(loc.line) + ":" + std::to_string(loc.column),
                                    in.address, true, d, true, NameConfidence::Medium);
                                if (e.sourceLocations.size() < 16) e.sourceLocations.push_back(std::move(loc));
                                else e.evidenceTruncated = true;
                            }
                        } else if (s.empty()) {
                            std::string fatStr;
                            uint64_t fatPtr = 0;
                            if (tryReadFatStrDescriptorAt(d, fatStr, fatPtr) &&
                                strSeen.insert(fatStr).second) {
                                observeName(e, NameEvidenceKind::StringReference, fatStr,
                                    in.address, true, fatPtr, true);
                                if (e.strings.size() < 32) e.strings.push_back(fatStr);
                                else e.evidenceTruncated = true;
                                std::string modName;
                                if (qualifiedModuleSymbolCandidate(fatStr, modName) &&
                                    modFreqSeen.insert(nameKey(modName)).second)
                                    ++moduleDocFreq[nameKey(modName)];
                            }
                        }
                    }
                }
                if (zeroesAccumulator(in)) {
                    accKnownZero = true;
                    accKnownOne = false;
                } else if (setsAccumulatorToOne(in)) {
                    accKnownOne = true;
                    accKnownZero = false;
                } else if (writesAccumulator(in)) {
                    accKnownZero = false;
                    accKnownOne = false;
                }
            }
        }
        e.retOnly = (e.callCount == 0 && retCount == 1 && !hasControlBranch && meaningful <= 1);
        e.retZero = (e.callCount == 0 && retCount == 1 && !hasControlBranch &&
                     allReturnsZero && trivialZeroBody && meaningful <= 4);
        e.retOne  = (e.callCount == 0 && retCount == 1 && !hasControlBranch &&
                     allReturnsOne && trivialOneBody && meaningful <= 4);
        if (!e.bodySampled && (e.retOnly || e.retZero || e.retOne)) {
            const auto lastReturn = std::find_if(insns.begin(), insns.end(), InstructionIsReturn);
            if (lastReturn != insns.end())
                observeName(e, NameEvidenceKind::ReturnShape,
                    e.retZero ? "returns zero" : (e.retOne ? "returns one" : "return-only stub"),
                    lastReturn->address, true);
        }

        if (!e.bodySampled && e.callCount == 0 &&
            (bin.machine() == MachineArch::X86 || bin.machine() == MachineArch::X64 ||
             bin.machine() == MachineArch::Unknown)) {
            e.scalarFunction = scalarLeafEvidence(insns, bin.machine() == MachineArch::X64);
            if (e.scalarFunction.complete)
                observeName(e, NameEvidenceKind::ScalarOperation,
                    std::to_string(e.scalarFunction.widthBits) + "-bit " +
                    e.scalarFunction.sourceDescription + "; complete scalar leaf operation",
                    e.scalarFunction.instructionVA, true);
        }

        if (bin.machine() == MachineArch::X86 || bin.machine() == MachineArch::X64 ||
            bin.machine() == MachineArch::Unknown) {
            e.detectedAlgorithm = detectAlgorithmSignature(insns, hasControlBranch, e.callCount);
            if (!e.detectedAlgorithm.empty())
                observeName(e, NameEvidenceKind::ScalarOperation,
                    "algorithm signature: " + e.detectedAlgorithm,
                    f.address, true, 0, false, NameConfidence::Low);
        }

        if (!actionStrings.empty() && e.instrCount <= 192 && e.callCount <= 8 &&
            (bin.machine() == MachineArch::X86 || bin.machine() == MachineArch::X64 ||
             bin.machine() == MachineArch::Unknown)) {
            std::unordered_set<uint64_t> leaders;
            for (const auto& in : insns) {
                uint64_t target = 0;
                if (!InstructionIsCall(in) && TryGetDirectTarget(in, target)) leaders.insert(target);
            }
            // Split at transfers and incoming branch targets, preserving the
            // streaming pass's bounded body rather than constructing a new CFG.
            std::vector<Instruction> block;
            const auto collect = [&] {
                if (block.empty() || e.stringActions.size() >= 16) return;
                const auto mutations = FindStringActionMutations(block,
                    bin.machine() == MachineArch::X86 ? Arch::X86 : Arch::X64);
                for (const auto& mutation : mutations) {
                    if (mutation.kind == StringActionKind::Write) continue;
                    auto operation = std::find_if(block.begin(), block.end(), [&](const auto& in) {
                        return in.address == mutation.instructionVA;
                    });
                    for (const auto& reference : actionStrings) {
                        auto literal = std::find_if(block.begin(), block.end(), [&](const auto& in) {
                            return in.address == reference.first;
                        });
                        if (literal == block.end() || operation == block.end() ||
                            std::abs(std::distance(literal, operation)) > 48) continue;
                        if (e.stringActions.size() >= 16) { e.evidenceTruncated = true; return; }
                        e.stringActions.push_back({reference.second, mutation.instructionVA,
                            reference.first, mutation.kind == StringActionKind::Add,
                            mutation.kind == StringActionKind::Subtract, true});
                        observeName(e, NameEvidenceKind::StoredOperation,
                            std::string(mutation.kind == StringActionKind::Add ? "stored addition" :
                                        "stored subtraction") +
                            " near string reference; same basic block; field meaning unproved",
                            mutation.instructionVA, true, reference.first, true, NameConfidence::Low);
                    }
                }
            };
            for (const auto& in : insns) {
                if (stopped()) return {};
                if (!block.empty() && (leaders.count(in.address) ||
                    block.back().address > (std::numeric_limits<uint64_t>::max)() - block.back().length ||
                    block.back().address + block.back().length != in.address)) {
                    collect(); block.clear();
                }
                block.push_back(in);
                if (InstructionEndsBlock(in)) { collect(); block.clear(); }
            }
            collect();
        }

        if (behaviorFunctions < 8 && !e.bodySampled && p && stringRefFor && hasControlBranch &&
            e.instrCount <= 192 && e.callCount <= 2 &&
            (bin.machine() == MachineArch::X86 || bin.machine() == MachineArch::X64) &&
            std::any_of(e.strings.begin(), e.strings.end(), BehaviorEntityText) &&
            std::any_of(insns.begin(), insns.end(), [](const Instruction& instruction) {
                return std::any_of(instruction.typedOperands.begin(), instruction.typedOperands.end(), [](const TypedOperand& operand) {
                    return operand.kind == OperandKind::Memory && OperandWrites(operand.access);
                });
            })) {
            ++behaviorFunctions;
            BehaviorAnalysisOptions options;
            options.stringFor = stringRefFor; options.cancelled = cancelled;
            options.limits.maxFunctions = 1; options.limits.maxTotalInstructions = 192;
            options.limits.maxInstructionsPerFunction = 192;
            auto graph = BuildCFG(p, win, f.address, dis, 192);
            auto report = AnalyzeBehaviorEvidence({{std::move(graph)}},
                bin.machine() == MachineArch::X86 ? Arch::X86 : Arch::X64, options);
            if (stopped()) return {};
            for (const auto& candidate : report.candidates)
                e.behaviors.push_back({candidate.suggestedName, candidate.evidence,
                    candidate.exactOperation, candidate.complete});
        }

        GuessedName g = GuessFromEvidence(e);
        if (!g.guessed) {
            out[i].evidence = std::move(g.evidence);
            if (!e.bodySampled && e.apis.empty() && internalCalleeCount == 1 &&
                singleInternalCalleeVA != 0 && e.instrCount > 0 && e.instrCount <= 28) {
                singleCalleeCandidates.push_back({ i, singleInternalCalleeVA, singleInternalCalleeTail, std::move(e) });
            }
            continue;
        }
        const bool needsModuleRank = g.reason.starts_with("references module/type path ") &&
                                     modFreqSeen.size() > 1;
        const bool needsLocationRank = g.reason.starts_with("references source location ") &&
                                       e.sourceLocations.size() > 1;
        const bool authoritativeRoot = e.isEntry || e.isRawStart ||
                                       e.startupLandmark != StartupLandmarkKind::None;
        if (e.bodySampled && !(e.isThunk && !e.thunkApi.empty()) && !authoritativeRoot)
            g.reason += "; bounded body sample; remaining instructions not inspected";
        synthesized[i] = std::move(g);
        if (needsModuleRank || needsLocationRank)
            deferredSpecificity.push_back({ i, std::move(e) });
    }

    // Re-rank functions that referenced multiple module paths or source locations
    // so workspace-specific sites beat generic inlined helpers (e.g. page.rs:48).
    for (auto& item : deferredSpecificity) {
        if (stopped()) return {};
        FuncEvidence& ev = item.evidence;
        if (ev.sourceLocations.size() > 1) {
            std::stable_sort(ev.sourceLocations.begin(), ev.sourceLocations.end(),
                [&](const SourceLocationEvidence& a, const SourceLocationEvidence& b) {
                    const int tierA = sourceLocationTier(a.file);
                    const int tierB = sourceLocationTier(b.file);
                    if (tierA != tierB) return tierA < tierB;
                    const uint32_t freqA = locationDocFreq[locationFreqKey(a)];
                    const uint32_t freqB = locationDocFreq[locationFreqKey(b)];
                    return freqA < freqB;
                });
        }
        if (ev.strings.size() > 1) {
            std::stable_sort(ev.strings.begin(), ev.strings.end(),
                [&](const std::string& a, const std::string& b) {
                    std::string modA, modB;
                    const bool okA = qualifiedModuleSymbolCandidate(a, modA);
                    const bool okB = qualifiedModuleSymbolCandidate(b, modB);
                    if (okA != okB) return okA > okB;
                    if (!okA) return false;
                    const uint32_t freqA = moduleDocFreq[nameKey(modA)];
                    const uint32_t freqB = moduleDocFreq[nameKey(modB)];
                    return freqA < freqB;
                });
        }
        GuessedName g = GuessFromEvidence(ev);
        if (!g.guessed) continue;
        const bool authoritativeRoot = ev.isEntry || ev.isRawStart ||
                                       ev.startupLandmark != StartupLandmarkKind::None;
        if (ev.bodySampled && !(ev.isThunk && !ev.thunkApi.empty()) && !authoritativeRoot)
            g.reason += "; bounded body sample; remaining instructions not inspected";
        synthesized[item.funcIndex] = std::move(g);
    }

    // Pass 2b: propagate resolved non-anonymous names across compact single-callee
    // internal wrappers/thunks (bounded to 2 rounds so chains stay shallow & honest).
    for (int round = 0; round < 2 && !singleCalleeCandidates.empty(); ++round) {
        bool anyAdded = false;
        for (auto& cand : singleCalleeCandidates) {
            if (stopped()) return {};
            if (synthesized[cand.funcIndex].guessed) continue;
            const auto calleeIt = funcIndexByVA.find(cand.calleeVA);
            if (calleeIt == funcIndexByVA.end()) continue;
            const size_t calleeIdx = calleeIt->second;
            std::string calleeName;
            if (!isAnonymousSubName(funcs[calleeIdx].name)) {
                calleeName = funcs[calleeIdx].name;
            } else if (synthesized[calleeIdx].guessed &&
                       (synthesized[calleeIdx].evidence.confidence != NameConfidence::Low ||
                        (synthesized[calleeIdx].name.ends_with("_candidate") &&
                         !synthesized[calleeIdx].name.ends_with("_wrapper_candidate")))) {
                calleeName = synthesized[calleeIdx].name;
                if (calleeName.ends_with("_candidate"))
                    calleeName.resize(calleeName.size() - 10);
            }
            if (calleeName.empty() || calleeName == "nullsub" ||
                calleeName == "ret_zero" || calleeName == "ret_one") continue;
            cand.evidence.singleCalleeName = calleeName;
            cand.evidence.singleCalleeIsTailJump = cand.isTailJump;
            GuessedName g = GuessFromEvidence(cand.evidence);
            if (g.guessed) {
                synthesized[cand.funcIndex] = std::move(g);
                anyAdded = true;
            }
        }
        if (!anyAdded) break;
    }

    // Reserve every current name, including anonymous names that will remain
    // unguessed.  Release all originals known to be replaced, then allocate in
    // stable function order.  This avoids both duplicate unresolved sub_ names
    // and needless suffixes for placeholders that another guess will vacate.
    std::unordered_map<std::string, size_t> used;
    for (const auto& f : funcs) {
        if (stopped()) return {};
        if (!f.name.empty()) ++used[nameKey(f.name)];
    }
    for (size_t i = 0; i < funcs.size(); ++i) {
        if (stopped()) return {};
        if (!synthesized[i].guessed) continue;
        const std::string oldKey = nameKey(funcs[i].name);
        if (auto it = used.find(oldKey); it != used.end()) {
            if (it->second > 1) --it->second;
            else used.erase(it);
        }
    }

    // Assigned names only accumulate from here. A suffix already occupied for
    // one case-insensitive base can never become available later, so remember
    // where its search stopped instead of restarting at _1 for every function.
    std::unordered_map<std::string, size_t> nextSuffix;
    for (size_t i = 0; i < funcs.size(); ++i) {
        if (stopped()) return {};
        GuessedName& g = synthesized[i];
        if (!g.guessed) continue;
        std::string base = g.name, cand = base;
        const std::string baseKey = nameKey(base);
        if (used.count(baseKey)) {
            size_t& suffix = nextSuffix[baseKey];
            if (!suffix) suffix = 1;
            do {
                if ((suffix & 0xFFu) == 0 && stopped()) return {};
                cand = base + "_" + std::to_string(suffix++);
            } while (used.count(nameKey(cand)));
        }
        ++used[nameKey(cand)];
        if (cand != base)
            g.reason += "; name \"" + base + "\" already existed, shown as \"" + cand + "\"";
        out[i].name    = std::move(cand);
        out[i].reason  = std::move(g.reason);
        out[i].guessed = true;
        out[i].evidence = std::move(g.evidence);
        ++guessed_;
    }

    if (stopped()) return {};
    return out;
}

} // namespace ds
