#include "Cortex.h"
#include "StartupRequirements.h"

#include "AlgoScan.h"
#include "AnalysisJobs.h"   // FuncResult, StrResult
#include "BinaryFile.h"
#include "CrackmeTriage.h"
#include "TechScan.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <set>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace ds {

namespace {

constexpr size_t kMaxAddrsPerBehavior = 32;
constexpr size_t kMaxHighlights       = 16;
constexpr size_t kMaxRankedEndpoints  = 8;

std::string lower(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

bool has(const std::string& hay, const char* sub) {
    return hay.find(sub) != std::string::npos;
}

// Does the lowercased haystack contain any of the given lowercase substrings?
bool hasAny(const std::string& lowHay, std::initializer_list<const char*> subs) {
    for (const char* s : subs) if (lowHay.find(s) != std::string::npos) return true;
    return false;
}

// Question intent uses words/phrases, not evidence-scanning substrings. Short
// names such as TEA, SHA, API and VM must not match instead/shared/capital/etc.
bool questionHas(const std::string& question, const char* term) {
    const std::string_view phrase(term);
    auto identifier = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
    };
    size_t at = question.find(phrase);
    while (at != std::string::npos) {
        const size_t end = at + phrase.size();
        if ((!at || !identifier(question[at - 1])) &&
            (end == question.size() || !identifier(question[end]))) return true;
        at = question.find(phrase, at + 1);
    }
    return false;
}

bool questionHasAny(const std::string& question, std::initializer_list<const char*> terms) {
    for (const char* term : terms) if (questionHas(question, term)) return true;
    return false;
}

bool hasExactNetworkApiEvidence(const std::string& text) {
    size_t at = 0;
    while (at < text.size()) {
        while (at < text.size() &&
               !(std::isalnum(static_cast<unsigned char>(text[at])) || text[at] == '_'))
            ++at;
        const size_t begin = at;
        while (at < text.size()) {
            const unsigned char c = static_cast<unsigned char>(text[at]);
            if (!(std::isalnum(c) || c == '_' || c == '.' || c == '!' || c == '@')) break;
            ++at;
        }
        if (begin == at) continue;
        const std::string token = text.substr(begin, at - begin);
        size_t separator = token.find_last_of('!');
        if (separator == std::string::npos) separator = token.find_last_of('.');
        if (separator == std::string::npos || separator == 0 || separator + 1 >= token.size())
            continue;
        if (LookupNetworkApi(token.substr(0, separator), token.substr(separator + 1)))
            return true;
    }
    return false;
}

const char* trailStageName(NetworkTrailStage stage) {
    switch (stage) {
    case NetworkTrailStage::Endpoint: return "Endpoint";
    case NetworkTrailStage::Connect:  return "Connect";
    case NetworkTrailStage::Request:  return "Request";
    case NetworkTrailStage::Reply:    return "Reply";
    case NetworkTrailStage::Decision: return "Decision";
    case NetworkTrailStage::Count:    break;
    }
    return "Unknown";
}

int triageConfidenceRank(CrackmeTriageConfidence confidence) {
    return static_cast<int>(confidence);
}

const CrackmeTrail* trailForEndpoint(const CrackmeTriageReport& report,
                                     size_t endpointIndex) {
    for (const CrackmeTrail& trail : report.trails)
        if (trail.endpointIndex == endpointIndex) return &trail;
    return nullptr;
}

bool trailHasStage(const CrackmeTriageReport& report, size_t endpointIndex,
                   NetworkTrailStage stage) {
    if (stage == NetworkTrailStage::Endpoint) return true;
    if (const CrackmeTrail* trail = trailForEndpoint(report, endpointIndex)) {
        const auto& evidence = trail->stages[static_cast<size_t>(stage)];
        return evidence.apiCount != 0 || evidence.correlationCount != 0;
    }
    const NetworkStageMask low = report.endpoints[endpointIndex].stages;
    auto hasLowStage = [low](NetworkStage value) {
        return (low & NetworkStageBit(value)) != 0;
    };
    switch (stage) {
    case NetworkTrailStage::Connect:
        return hasLowStage(NetworkStage::Resolve) || hasLowStage(NetworkStage::Connect);
    case NetworkTrailStage::Request:
        return hasLowStage(NetworkStage::Request) || hasLowStage(NetworkStage::Write);
    case NetworkTrailStage::Reply:
        return hasLowStage(NetworkStage::Read);
    default:
        return false;
    }
}

std::string trailStageList(const CrackmeTriageReport& report, size_t endpointIndex) {
    std::string text;
    for (size_t i = 0; i < static_cast<size_t>(NetworkTrailStage::Count); ++i) {
        const auto stage = static_cast<NetworkTrailStage>(i);
        if (!trailHasStage(report, endpointIndex, stage)) continue;
        if (!text.empty()) text += " -> ";
        text += trailStageName(stage);
    }
    return text;
}

size_t endpointArtifactCount(const CrackmeTriageReport& report, size_t endpointIndex) {
    size_t count = 0;
    for (const NetworkArtifact& artifact : report.artifacts)
        if (artifact.endpointIndexValid && artifact.endpointIndex == endpointIndex) ++count;
    return count;
}

std::vector<size_t> rankedEndpointIndices(const CrackmeTriageReport& report) {
    std::vector<size_t> indices(report.endpoints.size());
    for (size_t i = 0; i < indices.size(); ++i) indices[i] = i;
    std::stable_sort(indices.begin(), indices.end(), [&](size_t a, size_t b) {
        const CrackmeTriageEndpoint& ea = report.endpoints[a];
        const CrackmeTriageEndpoint& eb = report.endpoints[b];
        const int ca = triageConfidenceRank(ea.confidence);
        const int cb = triageConfidenceRank(eb.confidence);
        if (ca != cb) return ca > cb;
        size_t sa = 0, sb = 0;
        for (size_t i = 0; i < static_cast<size_t>(NetworkTrailStage::Count); ++i) {
            const auto stage = static_cast<NetworkTrailStage>(i);
            sa += trailHasStage(report, a, stage) ? 1u : 0u;
            sb += trailHasStage(report, b, stage) ? 1u : 0u;
        }
        if (sa != sb) return sa > sb;
        if (ea.correlationIndices.size() != eb.correlationIndices.size())
            return ea.correlationIndices.size() > eb.correlationIndices.size();
        const size_t aa = endpointArtifactCount(report, a);
        const size_t ab = endpointArtifactCount(report, b);
        return aa != ab ? aa > ab : a < b;
    });
    if (indices.size() > kMaxRankedEndpoints) indices.resize(kMaxRankedEndpoints);
    return indices;
}

std::string rankedEndpointAnswer(const CrackmeTriageReport* report) {
    if (!report || report->endpoints.empty()) return {};
    const std::vector<size_t> ranked = rankedEndpointIndices(*report);
    std::string answer = "Ranked static endpoint leads (not contacted): ";
    for (size_t rank = 0; rank < ranked.size(); ++rank) {
        const size_t index = ranked[rank];
        const CrackmeTriageEndpoint& endpoint = report->endpoints[index];
        if (rank) answer += " ";
        answer += std::to_string(rank + 1) + ". " + endpoint.display + " [" +
                  (endpoint.confidenceLabel.empty() ? "unrated" : endpoint.confidenceLabel) +
                  "] — " + trailStageList(*report, index) + ".";
        if (!endpoint.honestyLabel.empty()) answer += " " + endpoint.honestyLabel + ".";
        size_t shown = 0;
        for (const NetworkArtifact& artifact : report->artifacts) {
            if (!artifact.endpointIndexValid || artifact.endpointIndex != index ||
                artifact.value.empty()) continue;
            answer += (shown++ == 0 ? " Artifacts: " : ", ") + artifact.value;
            if (shown == 3) break;
        }
        if (shown) answer += ".";
    }
    if (!report->completeness.complete) {
        answer += " The bounded static report is partial";
        if (!report->completeness.reason.empty())
            answer += ": " + report->completeness.reason;
        answer += ".";
    }
    return answer;
}

std::string hex(uint64_t v);

std::string networkReturnFlowAnswer(const CrackmeTriageReport* report) {
    if (!report) return "No crackme network-return report is available.";
    std::string answer;
    if (!report->replyDecisionFlows.empty()) {
        answer = "Reply-content comparison candidates (bounded static data flow; not runtime proof): ";
        size_t replyShown = 0;
        for (const NetworkReplyDecisionFlow& flow : report->replyDecisionFlows) {
            if (!flow.apiIndexValid || flow.apiIndex >= report->apis.size()) continue;
            if (replyShown++) answer += " ";
            const CrackmeTriageApiEvidence& api = report->apis[flow.apiIndex];
            answer += api.dll + "!" + api.canonicalName;
            if (flow.callsiteValid) answer += " read at " + hex(flow.callsite);
            answer += ": " + (flow.comparisonSummary.empty()
                ? flow.comparisonInstruction : flow.comparisonSummary);
            if (flow.comparisonAddressValid)
                answer += " (comparison " + hex(flow.comparisonAddress) + ")";
            if (flow.decisionAddressValid)
                answer += "; branch " + hex(flow.decisionAddress);
            if (flow.matchAddressValid)
                answer += "; match path " + hex(flow.matchAddress);
            if (flow.mismatchAddressValid)
                answer += "; mismatch path " + hex(flow.mismatchAddress);
            answer += ".";
            if (replyShown == 8) break;
        }
        if (replyShown)
            answer += " Match/mismatch describes comparison polarity; it is not automatically labelled accept/reject. ";
    }
    answer += "Documented API returns and bounded static handling (not predicted server data): ";
    size_t shown = 0;
    for (const NetworkReturnFlow& flow : report->returnFlows) {
        if (!flow.apiIndexValid || flow.apiIndex >= report->apis.size()) continue;
        const CrackmeTriageApiEvidence& api = report->apis[flow.apiIndex];
        const auto contract = LookupNetworkApiReturnContract(api.dll, api.canonicalName);
        if (shown++) answer += " ";
        answer += api.dll + "!" + api.canonicalName;
        if (flow.callsiteValid) answer += " at " + hex(flow.callsite);
        answer += ": expected ";
        if (contract) {
            answer += std::string(contract->returnType) + " — " +
                      std::string(contract->successMeaning) +
                      "; failure is " + std::string(contract->failureMeaning);
            if (contract->outParameterCount) {
                answer += "; outputs ";
                for (uint8_t i = 0; i < contract->outParameterCount; ++i) {
                    if (i) answer += ", ";
                    const auto& output = contract->outParameters[i];
                    answer += "arg " + std::to_string(output.oneBasedOrdinal()) + " " +
                              NetworkOutParameterRoleText(output.role);
                }
            }
        } else answer += "contract unavailable";
        answer += ". Static use: ";
        if (!flow.returnValueUseKnown) {
            answer += "not recovered inside the bounded analysis window";
        } else {
            answer += std::string(NetworkReturnUseKindText(flow.useKind));
            if (!flow.useSummary.empty()) answer += " (" + flow.useSummary + ")";
            if (flow.useAddressValid) answer += " at " + hex(flow.useAddress);
            if (flow.decisionAddressValid)
                answer += "; branch at " + hex(flow.decisionAddress);
        }
        answer += ".";
        if (shown == 8) break;
    }
    if (!shown) {
        size_t contracts = 0;
        for (const CrackmeTriageApiEvidence& api : report->apis) {
            const auto contract = LookupNetworkApiReturnContract(api.dll,
                                                                  api.canonicalName);
            if (!contract) continue;
            if (contracts++) answer += " ";
            answer += api.dll + "!" + api.canonicalName + ": " +
                      std::string(contract->returnType) + " — " +
                      std::string(contract->successMeaning) + ".";
            if (contracts == 8) break;
        }
        if (!contracts)
            answer += "no exact network API contracts were found.";
    }
    answer +=
        " A read API status/byte-count check confirms only the API operation; it does not prove that reply-buffer content or a license was accepted.";
    return answer;
}

const char* cortexAuthorizationOutcomeText(AuthorizationOutcome outcome) {
    switch (outcome) {
    case AuthorizationOutcome::LikelyAllow: return "Likely allow";
    case AuthorizationOutcome::LikelyDeny: return "Likely deny";
    default: return "Unknown";
    }
}

const char* cortexPersistentStateKindText(PersistentStateKind kind) {
    switch (kind) {
    case PersistentStateKind::Registry: return "Registry";
    case PersistentStateKind::File: return "File";
    case PersistentStateKind::Ini: return "INI";
    case PersistentStateKind::Credential: return "Credential Manager";
    case PersistentStateKind::DpapiTransform: return "DPAPI transform";
    default: return "Unknown store";
    }
}

std::string persistentIdentitySummary(const PersistentStateIdentity& identity) {
    if (!identity.display.empty()) return identity.display;
    std::string result = cortexPersistentStateKindText(identity.kind);
    if (!identity.canonicalScope.empty()) result += " " + identity.canonicalScope;
    if (!identity.canonicalKey.empty()) result += " / " + identity.canonicalKey;
    if (!identity.canonicalValue.empty()) result += " / " + identity.canonicalValue;
    return result;
}

float supportingEvidenceWeight(AuthorizationOutcome outcome,
                               const AuthorizationEvidence& evidence) {
    float weight = 0.0f;
    if (outcome == AuthorizationOutcome::LikelyAllow) {
        switch (evidence.kind) {
        case AuthorizationEvidenceKind::ApplicationContinuation: weight = 0.85f; break;
        case AuthorizationEvidenceKind::SuccessIndicator: weight = 0.65f; break;
        // A durable write is direction-neutral.  It may persist a grant, but
        // just as legitimately may record a denial, revocation, or attempt
        // counter.  Written-value provenance must establish direction before
        // another evidence kind can describe the write as an allow effect.
        case AuthorizationEvidenceKind::PersistentStateWrite: break;
        default: break;
        }
    } else if (outcome == AuthorizationOutcome::LikelyDeny) {
        switch (evidence.kind) {
        case AuthorizationEvidenceKind::ProcessTermination: weight = 0.95f; break;
        case AuthorizationEvidenceKind::EarlyFailureReturn: weight = 0.80f; break;
        case AuthorizationEvidenceKind::FailureIndicator: weight = 0.65f; break;
        default: break;
        }
    }
    if (weight > 0.0f && evidence.strength > 0.0f)
        weight = std::clamp(evidence.strength, 0.0f, 1.0f);
    return weight;
}

const AuthorizationEvidence* strongestSupportingEvidence(
    const AuthorizationPath& path) {
    const AuthorizationEvidence* strongest = nullptr;
    float strongestWeight = 0.0f;
    for (const AuthorizationEvidence& evidence : path.evidence) {
        const float weight = supportingEvidenceWeight(path.outcome, evidence);
        if (weight > strongestWeight) {
            strongest = &evidence;
            strongestWeight = weight;
        }
    }
    return strongest;
}

void appendAuthorizationPath(std::string& answer, const char* branch,
                             const AuthorizationPath& path) {
    answer += std::string(branch) + " " +
              cortexAuthorizationOutcomeText(path.outcome);
    if (path.entry.addressValid)
        answer += " (candidate path entry at " + hex(path.entry.address) + ")";
    else if (path.entry.fileOffsetValid)
        answer += " (candidate path entry at file offset " +
                  hex(path.entry.fileOffset) + ")";
    else
        answer += " (candidate path entry unresolved)";

    if (path.outcome == AuthorizationOutcome::Unknown) return;
    const AuthorizationEvidence* effect = strongestSupportingEvidence(path);
    if (!effect) {
        answer += "; no retained supporting downstream effect location";
        return;
    }
    answer += "; strongest supporting downstream effect: ";
    answer += AuthorizationEvidenceKindText(effect->kind);
    if (effect->location.addressValid)
        answer += " at " + hex(effect->location.address);
    else if (effect->location.functionAddressValid)
        answer += " in function " + hex(effect->location.functionAddress);
    else if (effect->location.fileOffsetValid)
        answer += " at file offset " + hex(effect->location.fileOffset);
    if (!effect->text.empty()) answer += " (" + effect->text + ")";
}

std::string authorizationAnswer(const CrackmeTriageReport* report,
                                bool rememberedOnly,
                                bool localInputOnly = false) {
    if (!report) return "No static authorization report is available.";
    const AuthorizationAnalysisReport& authorization = report->authorization;
    auto appendCompleteness = [&](std::string answer) {
        if (authorization.completeness.complete) return answer;
        answer += " The bounded authorization report is partial";
        if (!authorization.completeness.reason.empty())
            answer += ": " + authorization.completeness.reason;
        answer += ".";
        return answer;
    };

    size_t matchingFlows = 0;
    for (const AuthorizationFlow& flow : authorization.flows) {
        if (rememberedOnly && !flow.rememberedAccessLinked) continue;
        const bool localInput = flow.localInputFlow ||
            flow.gateSource == AuthorizationGateSource::LocalInput;
        if (localInputOnly && !localInput) continue;
        ++matchingFlows;
    }
    if (!matchingFlows) {
        if (localInputOnly)
            return appendCompleteness(
                "No bounded local credential/input authorization check was recovered. Indirect input handling, custom comparators, and generated code may remain opaque.");
        if (rememberedOnly)
            return appendCompleteness(
                "No exact persistent-state write -> startup read -> launch-gate chain was recovered. This does not rule out a custom, computed, or dynamically resolved store.");
        return appendCompleteness(
            "No bounded reply, startup-state, or local credential/input authorization check was recovered. API success alone is not treated as access being accepted.");
    }

    std::string answer = rememberedOnly
        ? "Remembered-access chains (bounded static evidence; not runtime proof): "
        : "Authorization outcomes (evidence-graded static analysis; not runtime proof): ";
    size_t shown = 0;
    for (const AuthorizationFlow& flow : authorization.flows) {
        if (rememberedOnly && !flow.rememberedAccessLinked) continue;
        const bool localInput = flow.localInputFlow ||
            flow.gateSource == AuthorizationGateSource::LocalInput;
        if (localInputOnly && !localInput) continue;
        if (shown++) answer += " ";
        answer += flow.id.empty() ? "authorization flow" : flow.id;
        if (localInput) {
            answer += " local credential/input check: input read";
            if (flow.inputLocation.addressValid)
                answer += " at " + hex(flow.inputLocation.address);
            else if (flow.inputLocation.fileOffsetValid)
                answer += " at file offset " + hex(flow.inputLocation.fileOffset);
            else
                answer += " location unresolved";
            answer += "; compare";
            if (flow.comparisonLocation.addressValid)
                answer += " at " + hex(flow.comparisonLocation.address);
            else if (flow.comparisonLocation.fileOffsetValid)
                answer += " at file offset " +
                          hex(flow.comparisonLocation.fileOffset);
            else
                answer += " location unresolved";
            answer += "; decision";
            if (flow.decisionLocation.addressValid)
                answer += " at " + hex(flow.decisionLocation.address);
            else if (flow.decisionLocation.fileOffsetValid)
                answer += " at file offset " +
                          hex(flow.decisionLocation.fileOffset);
            else
                answer += " location unresolved";
            if (!flow.originExpression.empty())
                answer += "; input expression " + flow.originExpression;
            if (!flow.expectedValue.empty())
                answer += "; expected value " + flow.expectedValue;
            answer += ". Paths: ";
        } else {
            if (flow.decisionLocation.addressValid)
                answer += " gate at " + hex(flow.decisionLocation.address);
            answer += ": ";
        }
        appendAuthorizationPath(answer, "taken", flow.takenPath);
        answer += "; ";
        appendAuthorizationPath(answer, "fallthrough", flow.fallthroughPath);

        size_t stateShown = 0;
        auto appendOperation = [&](size_t index, const char* role) {
            if (index >= authorization.stateOperations.size() || stateShown == 3) return;
            const PersistentStateOperation& operation = authorization.stateOperations[index];
            answer += stateShown++ == 0 ? ". State chain: " : ", ";
            answer += std::string(role) + " " + persistentIdentitySummary(operation.identity);
            if (operation.location.addressValid)
                answer += " at " + hex(operation.location.address);
        };
        for (size_t index : flow.linkedStateWriteIndices) appendOperation(index, "write");
        for (size_t index : flow.linkedStartupReadIndices) appendOperation(index, "startup read");
        if (flow.rememberedAccessLinked)
            answer += ". The exact store identity links a success-side write to a startup-reachable read";
        if (!flow.honestyLabel.empty()) answer += ". " + flow.honestyLabel;
        answer += ".";
        if (shown == 8) break;
    }
    if (shown < matchingFlows) {
        const size_t omitted = matchingFlows - shown;
        answer += " Showing first " + std::to_string(shown) + " of " +
                  std::to_string(matchingFlows) + " matching flows; " +
                  std::to_string(omitted) +
                  (omitted == 1 ? " flow omitted." : " flows omitted.");
    }
    answer = appendCompleteness(std::move(answer));
    answer += " Likely allow/deny labels describe downstream effects; only a live Authorization Watch hit can be called observed.";
    return answer;
}

std::string hex(uint64_t v) {
    char b[24];
    std::snprintf(b, sizeof(b), "0x%llX", (unsigned long long)v);
    return b;
}

std::string titleCase(const std::string& s) {
    std::string t = s;
    if (!t.empty()) t[0] = (char)std::toupper((unsigned char)t[0]);
    return t;
}

float confidence01(float c) {
    if (!(c >= 0.0f)) return 0.0f; // also rejects NaN
    return c > 1.0f ? 1.0f : c;
}

const char* archName(MachineArch m) {
    switch (m) {
        case MachineArch::X86:     return "x86";
        case MachineArch::X64:     return "x64";
        case MachineArch::ARM:     return "ARM";
        case MachineArch::THUMB:   return "Thumb/Thumb-2";
        case MachineArch::ARM64:   return "ARM64";
        case MachineArch::MIPS:    return "MIPS";
        case MachineArch::MIPS64:  return "MIPS64";
        case MachineArch::PPC:     return "PowerPC";
        case MachineArch::PPC64:   return "PPC64";
        case MachineArch::RISCV:   return "RISC-V";
        case MachineArch::RISCV64: return "RISC-V 64";
        case MachineArch::JVM:     return "JVM bytecode";
        case MachineArch::GML:     return "GameMaker GML bytecode";
        default:                   return "unknown";
    }
}

// Canonical presentation for a behaviour category: a human title, a plain-English
// explanation, and a short verb phrase for the one-line headline. Categories not
// listed fall back to a title-cased bucket with no explanation.
struct CatInfo { const char* title; const char* explain; const char* verb; };

const CatInfo* catInfo(const std::string& cat) {
    static const std::map<std::string, CatInfo> kMap = {
        { "network",    { "Network communication", "Talks over the network (sockets or HTTP) — it can download, exfiltrate, or receive commands.", "communicates over the network" } },
        { "crypto",     { "Cryptography", "Contains cryptographic code used to encrypt or decrypt data (also common in ransomware and licensing).", "uses cryptography" } },
        { "hash",       { "Hashing / integrity", "Computes cryptographic hashes — for integrity checks, password handling, or fingerprinting.", "computes hashes" } },
        { "encoding",   { "Encoding (Base64/…)", "Encodes or decodes data (e.g. Base64) — often used to wrap payloads or obfuscate strings.", "encodes/decodes data" } },
        { "checksum",   { "Checksums (CRC/…)", "Computes checksums such as CRC32 for integrity or table-driven validation.", "computes checksums" } },
        { "anti-debug", { "Anti-debugging", "Checks whether it is being debugged and may change behaviour if so — a sign of protection or evasion.", "checks for a debugger" } },
        { "evasion",    { "Evasion (direct syscalls)", "Invokes the kernel directly through syscall stubs, bypassing user-mode API hooks — a defence-evasion technique.", "uses direct syscalls" } },
        { "injection",  { "Process injection / hooking", "Can write into and run code inside another process — used by injectors, hooks, and malware.", "injects code into other processes" } },
        { "dynamic",    { "Dynamic API resolution", "Resolves API addresses at runtime (LoadLibrary/GetProcAddress), hiding which APIs it really uses from the static import table.", "resolves APIs at runtime" } },
        { "spawn",      { "Process / command execution", "Launches other programs or shell commands.", "runs other programs" } },
        { "packer",     { "Packed / protected", "The image looks packed or protected, so the real code is hidden until it unpacks itself at runtime — static analysis will be incomplete.", "is packed/protected" } },
        { "java",       { "Java / JVM payload", "Bundles or launches a Java payload — the real logic lives in embedded class/JAR bytecode, not this native stub.", "launches a Java payload" } },
        { "filesystem", { "File access", "Reads or writes files on disk.", "reads and writes files" } },
        { "registry",   { "Registry access", "Reads or writes the Windows registry — often for configuration or persistence.", "touches the registry" } },
        { "gui",        { "Graphical interface", "Creates windows and message loops — it has a GUI.", "has a graphical interface" } },
        { "service",    { "Windows service", "Installs or controls a Windows service — a common persistence mechanism.", "installs/controls a service" } },
        { "clipboard",  { "Clipboard access", "Reads or writes the clipboard.", "accesses the clipboard" } },
        { "keylog",     { "Keyboard monitoring", "Polls keyboard state — possible keylogging.", "monitors the keyboard" } },
    };
    auto it = kMap.find(cat);
    return it == kMap.end() ? nullptr : &it->second;
}

std::string catTitle(const std::string& cat) {
    if (const CatInfo* ci = catInfo(cat)) return ci->title;
    return titleCase(cat);
}

const char* confWord(float c) {
    if (c >= 0.80f) return "very likely";
    if (c >= 0.60f) return "likely";
    if (c >= 0.40f) return "possibly";
    return "maybe";
}

// A canned brief for a recognised heuristic function name (FunctionNamer's
// semantic verbs). "" if the name isn't one we have phrasing for.
std::string briefForGuessName(const std::string& name) {
    static const std::map<std::string, std::string> kMap = {
        { "read_file",       "Reads data from a file." },
        { "write_file",      "Writes data to a file." },
        { "open_file",       "Opens a file." },
        { "net_send",        "Sends data over a network socket." },
        { "net_recv",        "Receives data from a network socket." },
        { "net_connect",     "Opens a network connection." },
        { "http_request",    "Makes an HTTP request." },
        { "inject_thread",   "Injects and runs a thread in another process." },
        { "alloc_remote",    "Allocates memory inside another process." },
        { "read_registry",   "Reads a value from the registry." },
        { "write_registry",  "Writes a value to the registry." },
        { "encrypt_data",    "Encrypts or decrypts a buffer." },
        { "hash_data",       "Hashes a buffer." },
        { "spawn_process",   "Launches another process." },
        { "load_library",    "Loads a DLL at runtime." },
        { "resolve_api",     "Resolves an API address at runtime." },
        { "start",           "Program entry point / startup." },
        { "nullsub",         "Stub — does nothing." },
        { "ret_zero",        "Stub — returns zero." },
    };
    auto it = kMap.find(name);
    return it == kMap.end() ? std::string() : it->second;
}

// Append `s` to `dst` as a comma-joined clause, de-duplicating.
void addSpecific(std::vector<std::string>& v, const std::string& s) {
    if (s.empty()) return;
    if (std::find(v.begin(), v.end(), s) == v.end()) v.push_back(s);
}

std::string joinList(const std::vector<std::string>& v, size_t cap = 6) {
    std::string out;
    for (size_t i = 0; i < v.size() && i < cap; ++i) { if (i) out += ", "; out += v[i]; }
    if (v.size() > cap) out += ", …";
    return out;
}

// Supplemental import grouping for everyday behaviours TechScan deliberately omits
// (too common to flag as a "capability", but useful for description). Lowercase
// substrings matched against import names.
struct ImpRule { const char* cat; std::vector<const char*> keys; float base; };
const ImpRule kImpRules[] = {
    { "filesystem", { "createfile", "readfile", "writefile", "deletefile", "findfirstfile",
                      "movefile", "copyfile", "ntcreatefile", "ntreadfile", "ntwritefile",
                      "setfilepointer", "getfilesize" }, 0.55f },
    { "registry",   { "regopenkey", "regsetvalue", "regqueryvalue", "regcreatekey",
                      "regdeletekey", "regenumkey", "ntopenkey", "ntsetvaluekey" }, 0.6f },
    { "gui",        { "createwindow", "registerclass", "messagebox", "dialogbox",
                      "showwindow", "getmessage", "defwindowproc", "beginpaint" }, 0.5f },
    { "service",    { "openscmanager", "createservice", "startservice", "controlservice",
                      "registerservicectrl", "setservicestatus" }, 0.65f },
    { "clipboard",  { "getclipboarddata", "setclipboarddata", "openclipboard" }, 0.6f },
    { "keylog",     { "getasynckeystate", "getkeyboardstate", "getkeystate" }, 0.55f },
};

} // namespace

CortexReport BuildCortexReport(const CortexInput& in) {
    CortexReport rep;
    const BinaryFile* bin = in.bin;
    rep.coverage = std::to_string(in.functions ? in.functions->size() : 0) +
        " discovered functions; " + std::to_string(in.funcInfo ? in.funcInfo->size() : 0) +
        " function summaries available. Static passes are bounded; this is not whole-program execution coverage.";
    if (in.crackmeTriage && !in.crackmeTriage->completeness.complete) {
        rep.coverage += " Network/authorization coverage is partial.";
        if (!in.crackmeTriage->completeness.reason.empty())
            rep.coverage += " " + in.crackmeTriage->completeness.reason;
    }
    if (in.crackmeTriage && !in.crackmeTriage->authorization.completeness.complete) {
        rep.coverage += " Authorization path coverage is partial.";
        if (!in.crackmeTriage->authorization.completeness.reason.empty())
            rep.coverage += " " + in.crackmeTriage->authorization.completeness.reason;
    }

    // ---- Behaviour merge: fold every piece of evidence into per-category buckets ----
    std::map<std::string, CortexBehavior> byCat;
    auto bucket = [&](const std::string& cat) -> CortexBehavior& {
        CortexBehavior& b = byCat[cat];
        if (b.category.empty()) {
            b.category = cat;
            b.title    = catTitle(cat);
            if (const CatInfo* ci = catInfo(cat)) b.explanation = ci->explain;
        }
        return b;
    };
    auto pushAddr = [](CortexBehavior& b, uint64_t va, bool valid = true) {
        if (!valid || b.addresses.size() >= kMaxAddrsPerBehavior) return;
        if (std::find(b.addresses.begin(), b.addresses.end(), va) == b.addresses.end())
            b.addresses.push_back(va);
    };
    auto addEvidence = [](CortexBehavior& b, const std::string& e) {
        if (e.empty()) return;
        if (!b.evidence.empty()) b.evidence += "; ";
        b.evidence += e;
    };

    // 1) TechScan capabilities.
    if (in.capabilities) {
        for (const Capability& c : *in.capabilities) {
            CortexBehavior& b = bucket(c.category);
            b.patternEvidence = true;
            b.confidence = std::max(b.confidence, confidence01(c.confidence));
            addEvidence(b, c.detail);
            // Packer/java capability names carry the specific tool ("UPX packer").
            if (c.category == "packer" || c.category == "java") addSpecific(b.specifics, c.name);
            pushAddr(b, c.address, c.addressValid);
            for (uint64_t va : c.addresses) pushAddr(b, va);
        }
    }

    // The dedicated crackme pass contributes ranked, DLL-aware endpoint evidence.
    // It is still static evidence: surfacing it here must never imply that Cortex
    // contacted a server or proved runtime argument flow.
    if (in.crackmeTriage && !in.crackmeTriage->endpoints.empty()) {
        CortexBehavior& b = bucket("network");
        b.literalEvidence = true;
        const std::vector<size_t> ranked = rankedEndpointIndices(*in.crackmeTriage);
        for (size_t rank = 0; rank < ranked.size(); ++rank) {
            const size_t endpointIndex = ranked[rank];
            const CrackmeTriageEndpoint& endpoint =
                in.crackmeTriage->endpoints[endpointIndex];
            b.linkedEvidence = b.linkedEvidence || !endpoint.correlationIndices.empty();
            const float confidence = endpoint.confidence == CrackmeTriageConfidence::High
                ? 0.85f : endpoint.confidence == CrackmeTriageConfidence::Medium ? 0.65f : 0.4f;
            b.confidence = std::max(b.confidence, confidence);
            addSpecific(b.specifics, endpoint.display);
            if (rank < 3) {
                addEvidence(b, "Static endpoint lead " + endpoint.display + " [" +
                    (endpoint.confidenceLabel.empty() ? "unrated" : endpoint.confidenceLabel) +
                    "]: " + trailStageList(*in.crackmeTriage, endpointIndex));
            }
            for (const CrackmeTriageLiteralSource& source : endpoint.sources) {
                if (source.literalAddressValid) {
                    pushAddr(b, source.literalAddress);
                    break;
                }
                if (source.addressValid) {
                    pushAddr(b, source.address);
                    break;
                }
            }
        }
    }

    // 2) AlgoScan matches (crypto/hash/encoding/checksum) — fold the algorithm name
    //    in as a specific, and pull in the functions that reference the constants.
    if (in.algorithms) {
        for (const AlgoMatch& a : *in.algorithms) {
            CortexBehavior& b = bucket(a.category);
            b.patternEvidence = true;
            b.confidence = std::max(b.confidence, confidence01(a.confidence));
            addSpecific(b.specifics, a.name);
            addEvidence(b, a.detail);
            pushAddr(b, a.address, a.addressValid);
            for (const AlgoXref& x : a.referencedBy) {
                b.linkedEvidence = b.linkedEvidence || x.refInsnValid || x.funcAddressValid;
                if (x.refInsnValid) pushAddr(b, x.refInsn);
                else pushAddr(b, x.funcAddress, x.funcAddressValid);
            }
        }
    }

    // 3) Supplemental import grouping (Cortex's own everyday-behaviour buckets).
    if (bin && bin->loaded()) {
        std::vector<std::string> loweredImports;
        loweredImports.reserve(bin->imports().size());
        for (const auto& im : bin->imports()) loweredImports.push_back(lower(im.name));
        for (const ImpRule& r : kImpRules) {
            std::vector<std::string> hits;
            uint64_t addr = 0;
            bool addrValid = false;
            for (size_t ii = 0; ii < bin->imports().size(); ++ii) {
                const auto& im = bin->imports()[ii];
                const std::string& ln = loweredImports[ii];
                for (const char* k : r.keys)
                    if (ln.find(k) != std::string::npos) {
                        if (std::find(hits.begin(), hits.end(), im.name) == hits.end()) hits.push_back(im.name);
                        if (!addrValid && im.addressKnown) {
                            addr = im.iatVA;
                            addrValid = true;
                        }
                        break;
                    }
            }
            if (hits.empty()) continue;
            CortexBehavior& b = bucket(r.cat);
            b.importEvidence = true;
            b.confidence = std::max(b.confidence, std::min(0.9f, r.base + 0.05f * (float)(hits.size() - 1)));
            addEvidence(b, "Imports: " + joinList(hits, 10));
            pushAddr(b, addr, addrValid);
        }
    }

    // NOTE: rep.behaviors is populated at the very END — the headline/verdict/facts
    // below still read `byCat`, so it must stay intact until then.

    // ---- Per-function briefs ----
    // Map function-start VA -> algorithm names/categories it references. One function
    // may contain more than one class (for example CRC + AES), so do not overwrite
    // the category with the last match or default non-crypto matches to crypto.
    std::unordered_map<uint64_t, std::vector<std::string>> algoByFunc;
    std::unordered_map<uint64_t, std::vector<std::string>> algoCatsByFunc;
    if (in.algorithms)
        for (const AlgoMatch& a : *in.algorithms)
            for (const AlgoXref& x : a.referencedBy)
                if (x.funcAddressValid) {
                    addSpecific(algoByFunc[x.funcAddress], a.name);
                    addSpecific(algoCatsByFunc[x.funcAddress], a.category);
                }

    const bool haveEntry = bin && bin->loaded() && bin->hasEntryPoint();
    uint64_t entryAbs = haveEntry ? bin->entryPointVA() : 0;

    // Per-function annotation facts (from FuncAnnotate, supplied by the caller).
    std::unordered_map<uint64_t, const CortexFuncInfo*> infoByFunc;
    if (in.funcInfo)
        for (const CortexFuncInfo& fi : *in.funcInfo) infoByFunc[fi.address] = &fi;

    auto addTag = [](std::vector<std::string>& tags, const char* t) {
        if (std::find(tags.begin(), tags.end(), t) == tags.end()) tags.push_back(t);
    };

    int guessedFuncs = 0;
    if (in.functions) {
        for (const FuncResult& f : *in.functions) {
            CortexFuncBrief fb;
            fb.address = f.address;
            fb.name    = f.name;
            fb.guessed = f.guessed;
            fb.basis   = f.reason;
            if (f.guessed) ++guessedFuncs;

            const CortexFuncInfo* info = nullptr;
            { auto it = infoByFunc.find(f.address); if (it != infoByFunc.end()) info = it->second; }
            if (info) fb.convention = info->convention;

            std::string ln = lower(f.name);
            std::string lr = lower(f.reason);
            bool isEntry = (haveEntry && f.address == entryAbs) || f.name == "start";

            // Tags — from the name/reason, the crypto-constant xref, and annotation patterns.
            if (isEntry) addTag(fb.tags, "entry");
            auto ai = algoByFunc.find(f.address);
            if (ai != algoByFunc.end()) {
                auto ci = algoCatsByFunc.find(f.address);
                if (ci != algoCatsByFunc.end())
                    for (const std::string& cat : ci->second) addTag(fb.tags, cat.c_str());
            }
            if (hasExactNetworkApiEvidence(f.name) || hasExactNetworkApiEvidence(f.reason) ||
                hasAny(ln, { "net_", "network", "http_", "httpclient", "websocket",
                             "socket", "net_send", "net_recv", "net_connect" }))
                addTag(fb.tags, "network");
            if (hasAny(lr, { "createfile", "readfile", "writefile", "deletefile", "copyfile", "movefile" }) ||
                hasAny(ln, { "read_file", "write_file", "open_file", "_file" })) addTag(fb.tags, "file");
            if (hasAny(lr, { "regopenkey", "regcreatekey", "regqueryvalue", "regsetvalue",
                             "regdeletekey", "registry" }) ||
                hasAny(ln, { "read_registry", "write_registry", "registry", "regkey" }))
                addTag(fb.tags, "registry");
            if (hasAny(lr, { "virtualalloc", "writeprocessmemory", "createremotethread", "inject" }) ||
                hasAny(ln, { "inject" })) addTag(fb.tags, "inject");
            if (info) {
                for (const std::string& p : info->patterns) {
                    std::string lp = lower(p);
                    if (hasAny(lp, { "network", "socket", "http" }))                 addTag(fb.tags, "network");
                    if (hasAny(lp, { "file", "config" }))                            addTag(fb.tags, "file");
                    if (hasAny(lp, { "registr" }))                                   addTag(fb.tags, "registry");
                    if (hasAny(lp, { "inject", "remote thread" }))                   addTag(fb.tags, "inject");
                    if (hasAny(lp, { "encrypt", "decrypt", "cipher", "cryptograph", "aes", "chacha", "xtea", "rc4" }))
                        addTag(fb.tags, "crypto");
                    if (hasAny(lp, { "checksum", "crc" }))                       addTag(fb.tags, "checksum");
                    if (hasAny(lp, { "hash", "digest", "sha-", "md5" }))       addTag(fb.tags, "hash");
                    if (hasAny(lp, { "decode", "encode", "base64", "xor" }))   addTag(fb.tags, "encoding");
                    if (hasAny(lp, { "input", "reads user" }))                       addTag(fb.tags, "input");
                    if (hasAny(lp, { "loop", "message", "update", "timer" }))        addTag(fb.tags, "loop");
                }
            }

            // Brief text (priority: structural signals first, then the richest description).
            std::string canned     = briefForGuessName(f.name);
            std::string annoSummary = info ? info->summary : std::string();
            std::string sentenced;   // annotation summary, sentence-cased (set if used)
            if (isEntry) {
                fb.brief = "Program entry point — startup/CRT init, then reaches main.";
                fb.interest += 5.0f;
            } else if (ln.rfind("j_", 0) == 0 || has(lr, "thunk")) {
                fb.brief = "Import thunk — forwards straight to " +
                           (f.name.rfind("j_", 0) == 0 ? f.name.substr(2) : std::string("an API")) + ".";
                fb.interest += 0.5f;
            } else if (ai != algoByFunc.end()) {
                auto ci = algoCatsByFunc.find(f.address);
                std::string cats = ci != algoCatsByFunc.end() ? joinList(ci->second, 3) : std::string("algorithm");
                fb.brief = "References " + joinList(ai->second, 3) + " constants — part of a " + cats + " routine.";
                fb.interest += 4.0f;
            } else if (!canned.empty()) {
                fb.brief = canned;
                fb.interest += 3.0f;
            } else if (!annoSummary.empty()) {
                sentenced = annoSummary;
                if (!sentenced.empty()) sentenced[0] = (char)std::toupper((unsigned char)sentenced[0]);
                if (!sentenced.empty() && sentenced.back() != '.') sentenced += '.';
                fb.brief = sentenced;
                fb.interest += 3.0f;
            } else if (info && !info->patterns.empty()) {
                fb.brief = "Appears to " + joinList(info->patterns, 3) + ".";
                fb.interest += 2.5f;
            } else if (f.guessed && !f.reason.empty()) {
                fb.brief = "Heuristically named — " + f.reason + ".";
                fb.interest += 2.5f;
            } else {
                char sz[48]; std::snprintf(sz, sizeof(sz), "Function (~%u bytes).", f.size);
                fb.brief = sz;
            }

            // Keep the annotation summary in `basis` (tooltip) when it wasn't the brief.
            if (!annoSummary.empty() && fb.brief != sentenced) {
                if (!fb.basis.empty()) fb.basis += " · ";
                fb.basis += annoSummary;
            }

            // Interest bonuses.
            if (!fb.tags.empty()) fb.interest += 0.8f * (float)fb.tags.size();
            if (info && (!annoSummary.empty() || !info->patterns.empty())) fb.interest += 1.5f;
            fb.interest += std::min(3.0f, (float)f.size / 512.0f);

            rep.functions.push_back(std::move(fb));
        }
    }

    // Highlights: the most interesting functions, ranked.
    rep.highlights = rep.functions;
    std::sort(rep.highlights.begin(), rep.highlights.end(),
              [](const CortexFuncBrief& a, const CortexFuncBrief& b) { return a.interest > b.interest; });
    rep.highlights.erase(std::remove_if(rep.highlights.begin(), rep.highlights.end(),
                         [](const CortexFuncBrief& f) { return f.interest < 1.5f; }), rep.highlights.end());
    if (rep.highlights.size() > kMaxHighlights) rep.highlights.resize(kMaxHighlights);

    // ---- Headline + verdict ----
    std::string kindNoun = "program";
    bool packed = byCat.count("packer") > 0;
    bool isJava = byCat.count("java") > 0 || (bin && bin->format() == BinFormat::JavaClass);
    bool managed = bin && bin->clrDirRVA() != 0;
    if (bin && bin->loaded()) {
        switch (bin->format()) {
            case BinFormat::JavaClass: kindNoun = "Java class file"; break;
            case BinFormat::GameMakerArchive: kindNoun = "GameMaker archive"; break;
            case BinFormat::Raw:       kindNoun = "raw code blob"; break;
            default:                   kindNoun = "executable"; break;
        }
    }

    std::string archPart;
    if (!in.effectiveArchitecture.empty()) {
        archPart = in.effectiveArchitecture + " ";
        if (managed) archPart = ".NET " + archPart;
    } else if (bin && bin->loaded() && bin->machine() != MachineArch::Unknown) {
        archPart = std::string(archName(bin->machine())) + " ";
        if (managed) archPart = ".NET " + archPart;
    }

    // Collect verb phrases from the highest-confidence behaviours, in a priority order.
    static const char* kOrder[] = { "injection", "network", "spawn", "crypto", "hash",
                                    "checksum", "encoding", "anti-debug", "evasion", "registry",
                                    "filesystem", "service", "keylog", "clipboard", "gui",
                                    "dynamic", "packer" };
    std::vector<std::string> verbs;
    std::set<std::string> used;
    for (const char* c : kOrder) {
        auto it = byCat.find(c);
        if (it == byCat.end() || it->second.confidence < 0.4f) continue;
        const CatInfo* ci = catInfo(c);
        if (!ci) continue;
        std::string v = ci->verb;
        // Enrich crypto/hash/packer verbs with the specific name(s).
        if (!it->second.specifics.empty() && (std::string(c) == "crypto" || std::string(c) == "hash" ||
                                              std::string(c) == "checksum" || std::string(c) == "packer" ||
                                              std::string(c) == "encoding"))
            v += " (" + joinList(it->second.specifics, 3) + ")";
        verbs.push_back(v);
        used.insert(c);
        if (verbs.size() >= 4) break;
    }

    if (verbs.empty()) {
        rep.headline = "This looks like a " + archPart + kindNoun +
                       " with no notable networking, crypto, or evasion signatures.";
    } else {
        std::string vs;
        for (size_t i = 0; i < verbs.size(); ++i) {
            if (i && i + 1 == verbs.size()) vs += (verbs.size() > 2 ? ", and " : " and ");
            else if (i) vs += ", ";
            vs += verbs[i];
        }
        rep.headline = "This appears to be a " + archPart + kindNoun + " that " + vs + ".";
    }

    // Verdict paragraph.
    std::string v = rep.headline;
    if (packed) {
        auto& b = byCat["packer"];
        v += " Static indicators suggest the image may be packed" +
             (b.specifics.empty() ? std::string() : (" (" + joinList(b.specifics, 2) + ")")) +
             ". Some payload code may be unavailable to static analysis; inspect the evidence before choosing a runtime check.";
    }
    if (byCat.count("anti-debug")) {
        v += " Static evidence suggests debugger checks; whether they execute or change behavior under a debugger remains unverified.";
    }
    if (isJava) {
        v += bin && bin->format() == BinFormat::JavaClass
            ? " This is Java bytecode; inspect its methods and their call sites."
            : " Static evidence suggests Java-related code or a launcher; locate a class or JAR before attributing program logic to bytecode.";
    }
    // Prefer the ranked endpoint report over whichever URL happened to appear
    // first in the generic string scan.
    const std::vector<size_t> rankedEndpoints = in.crackmeTriage
        ? rankedEndpointIndices(*in.crackmeTriage) : std::vector<size_t>{};
    if (!rankedEndpoints.empty()) {
        const CrackmeTriageEndpoint& lead =
            in.crackmeTriage->endpoints[rankedEndpoints.front()];
        v += " Offline static triage ranks " + lead.display + " as the leading endpoint [" +
             (lead.confidenceLabel.empty() ? "unrated" : lead.confidenceLabel) +
             "]; it did not contact that endpoint.";
    }
    // String-derived hints (URLs, paths, registry keys).
    if (in.strings) {
        std::string url, regkey;
        for (const StrResult& s : *in.strings) {
            std::string ls = lower(s.text);
            if (url.empty() && (has(ls, "http://") || has(ls, "https://"))) url = s.text;
            if (regkey.empty() && has(ls, "hkey_")) regkey = s.text;
            if (!url.empty() && !regkey.empty()) break;
        }
        if (rankedEndpoints.empty() && !url.empty())
            v += " A URL is embedded in its strings (" + url.substr(0, 80) + ").";
        if (!regkey.empty()) v += " It references a registry key (" + regkey.substr(0, 80) + ").";
    }
    if (in.functions && !in.functions->empty()) {
        char c[128];
        std::snprintf(c, sizeof(c), " %zu functions were discovered (%d heuristically named).",
                      in.functions->size(), guessedFuncs);
        v += c;
    }
    rep.verdict = v + " These are static findings; execution has not been observed.";

    // ---- Quick facts ----
    if (bin && bin->loaded()) {
        std::string format = std::string("Format: ") + bin->formatName();
        if (bin->format() == BinFormat::ELF || bin->format() == BinFormat::MachO)
            format += bin->is64Bit() ? " (64-bit)" : " (32-bit)";
        rep.facts.push_back(std::move(format));
        if (!in.effectiveArchitecture.empty())
            rep.facts.push_back("Analysis architecture: " + in.effectiveArchitecture);
        else if (bin->machine() != MachineArch::Unknown)
            rep.facts.push_back(std::string("Architecture: ") + archName(bin->machine()));
        if (haveEntry) rep.facts.push_back("Entry point: " + hex(entryAbs));
        rep.facts.push_back("Imports: " + std::to_string(bin->imports().size()));
        if (managed) rep.facts.push_back(".NET managed assembly");
    }
    if (in.functions) {
        char c[96];
        std::snprintf(c, sizeof(c), "Functions: %zu (%d guessed)", in.functions->size(), guessedFuncs);
        rep.facts.push_back(c);
    }
    if (in.strings) rep.facts.push_back("Strings: " + std::to_string(in.strings->size()));
    if (in.crackmeTriage) {
        rep.facts.push_back("Static endpoint leads: " +
                            std::to_string(in.crackmeTriage->endpoints.size()) +
                            (in.crackmeTriage->completeness.complete ? " (complete bounded pass)"
                                                                     : " (partial bounded pass)"));
    }
    if (packed) rep.facts.push_back("Packing: static indicators" + (byCat["packer"].specifics.empty() ? std::string() :
                                     " (" + joinList(byCat["packer"].specifics, 2) + ")"));

    // ---- Publish behaviours (byCat is no longer read after this) ----
    for (auto& kv : byCat) rep.behaviors.push_back(std::move(kv.second));
    if (in.behaviorFacts) {
        size_t shown = 0;
        for (const auto& fact : in.behaviorFacts->facts) {
            if (!fact.instructionValid || fact.subject.empty()) continue;
            if (++shown > 64) break;
            CortexBehavior behavior;
            behavior.category = "field-effect";
            behavior.title = BehaviorSummary(fact);
            behavior.confidence = 0.75f;
            behavior.explanation = fact.analystNamed
                ? "Decoded static operation using an analyst-named field. The field name does not establish gameplay meaning."
                : "Decoded static operation. Its gameplay meaning has not been established.";
            behavior.evidence = fact.evidence;
            behavior.specifics.push_back("Function " + hex(fact.functionVA));
            behavior.specifics.push_back(in.behaviorFacts->scope);
            behavior.addresses.push_back(fact.instructionVA);
            rep.behaviors.push_back(std::move(behavior));
        }
        rep.facts.push_back(std::to_string(in.behaviorFacts->facts.size()) +
            " named field effects across " + std::to_string(in.behaviorFacts->analyzedFunctions) +
            " decoded functions (bounded static scope)");
    }
    std::sort(rep.behaviors.begin(), rep.behaviors.end(),
              [](const CortexBehavior& a, const CortexBehavior& b) { return a.confidence > b.confidence; });

    return rep;
}

// ------------------------------------------------------------------ AskCortex ----

const char* CortexEvidenceStrength(const CortexBehavior& behavior) {
    if (behavior.linkedEvidence) return "Linked static";
    return behavior.evidence.empty() && behavior.addresses.empty() ? "Unspecified" : "Static lead";
}

std::string CortexEvidenceBasis(const CortexBehavior& behavior) {
    std::vector<std::string> sources;
    if (behavior.importEvidence) sources.push_back("imports");
    if (behavior.patternEvidence) sources.push_back("static capability or algorithm matches");
    if (behavior.literalEvidence) sources.push_back("endpoint literals");
    if (behavior.linkedEvidence) sources.push_back("recorded static references or correlations");
    std::string result = sources.empty() ? "Based on the evidence listed below."
        : "Inferred from " + joinList(sources, 4) + ".";
    return result + " Execution has not been observed. Evidence strength is not measured accuracy.";
}

namespace {

void addAnswerLink(CortexAnswer* answer, const std::string& label, uint64_t address) {
    if (!answer || answer->evidence.size() >= 16) return;
    for (const auto& link : answer->evidence) if (link.address == address) return;
    answer->evidence.push_back({label, address});
}

void addFollowup(CortexAnswer* answer, CortexFollowupKind kind,
                 const char* label, const char* question = "") {
    if (answer) answer->followups.push_back({kind, label, question});
}

// Answer for one behaviour category, grounded in the report.
std::string answerCategory(const CortexReport& rep, const std::string& cat,
                           const char* yesLead, const char* noLine,
                           CortexAnswer* answer = nullptr) {
    for (const CortexBehavior& b : rep.behaviors) {
        if (b.category != cat) continue;
        std::string a = std::string(yesLead) + " (" + confWord(b.confidence) + "). ";
        if (const CatInfo* ci = catInfo(cat)) a += std::string(ci->explain) + " ";
        if (!b.specifics.empty()) a += "Specifically: " + joinList(b.specifics, 6) + ". ";
        if (!b.evidence.empty()) a += "Evidence: " + b.evidence + ".";
        a += " " + CortexEvidenceBasis(b);
        for (const uint64_t address : b.addresses)
            addAnswerLink(answer, b.title + " evidence", address);
        return a;
    }
    return noLine;
}

// Find a function the question names — either an explicit "0x...." address or a
// function name mentioned by name (longest match wins so a full name beats a short
// accidental hit). Returns nullptr when the question isn't about a specific function.
const CortexFuncBrief* findFunctionInQuestion(const CortexReport& rep, const std::string& qLower) {
    size_t hp = qLower.find("0x");
    if (hp != std::string::npos) {
        char* end = nullptr;
        const char* first = qLower.c_str() + hp;
        uint64_t va = std::strtoull(first, &end, 16);
        if (end && end > first + 2)
            for (const CortexFuncBrief& f : rep.functions) if (f.address == va) return &f;
    }
    const CortexFuncBrief* best = nullptr; size_t bestLen = 0;
    for (const CortexFuncBrief& f : rep.functions) {
        if (f.name.size() < 4) continue;
        std::string ln = lower(f.name);
        auto isIdentifier = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; };
        size_t at = qLower.find(ln);
        while (at != std::string::npos) {
            const size_t end = at + ln.size();
            if ((!at || !isIdentifier(qLower[at - 1])) &&
                (end == qLower.size() || !isIdentifier(qLower[end]))) {
                if (ln.size() > bestLen) { best = &f; bestLen = ln.size(); }
                break;
            }
            at = qLower.find(ln, at + 1);
        }
    }
    return best;
}

// List functions carrying a given tag.
std::string functionsWithTag(const CortexReport& rep, const char* tag) {
    std::vector<std::string> names;
    for (const CortexFuncBrief& f : rep.functions)
        if (std::find(f.tags.begin(), f.tags.end(), tag) != f.tags.end())
            names.push_back(f.name + " @ " + hex(f.address));
    if (names.empty()) return {};
    return joinList(names, 12);
}
std::string functionAnswer(const CortexFuncBrief& function) {
    std::string answer = function.name + " @ " + hex(function.address) + " — " + function.brief;
    if (!function.convention.empty()) answer += " Calling convention: " + function.convention + ".";
    if (!function.tags.empty()) {
        answer += " Tags: ";
        for (size_t i = 0; i < function.tags.size(); ++i) { if (i) answer += ", "; answer += function.tags[i]; }
        answer += ".";
    }
    if (!function.basis.empty()) answer += "  (" + function.basis + ")";
    return answer;
}

} // namespace

namespace {
struct FieldQuestion {
    enum class Intent { Any, Read, Write, Increase, Decrease, Check, Set, Clear } intent = Intent::Any;
    std::vector<std::string> terms;
    bool explicitIntent = false;
};
FieldQuestion parseFieldQuestion(const std::string& question) {
    FieldQuestion result;
    const auto q = lower(question);
    std::vector<std::string> words;
    std::string word;
    for (unsigned char c : q) {
        if (std::isalnum(c)) word += static_cast<char>(c);
        else if (!word.empty()) { words.push_back(std::move(word)); word.clear(); }
    }
    if (!word.empty()) words.push_back(std::move(word));
    static const std::unordered_map<std::string, std::string> inflections = {
        {"added", "add"}, {"increased", "increase"}, {"incremented", "increment"}, {"granted", "grant"},
        {"subtracted", "subtract"}, {"decreased", "decrease"}, {"decremented", "decrement"}, {"consumed", "consume"}, {"spent", "spend"},
        {"disabled", "disable"}, {"cleared", "clear"}, {"enabled", "enable"}, {"selected", "select"},
        {"written", "write"}, {"changed", "change"}, {"updated", "update"},
        {"checked", "check"}, {"compared", "compare"}, {"tested", "test"}};
    for (auto& token : words) if (const auto it = inflections.find(token); it != inflections.end()) token = it->second;
    const auto hasWord = [&](std::initializer_list<const char*> values) {
        for (const auto* value : values) if (std::find(words.begin(), words.end(), value) != words.end()) return true;
        return false;
    };
    if (hasWord({"adds", "add", "increases", "increase", "increments", "increment", "grants", "grant"})) result.intent = FieldQuestion::Intent::Increase;
    else if (hasWord({"subtracts", "subtract", "decreases", "decrease", "decrements", "decrement", "consumes", "consume", "spends", "spend"})) result.intent = FieldQuestion::Intent::Decrease;
    else if (hasWord({"disables", "disable", "clears", "clear"})) result.intent = FieldQuestion::Intent::Clear;
    else if (hasWord({"enables", "enable", "sets", "set", "selects", "select"})) result.intent = FieldQuestion::Intent::Set;
    else if (hasWord({"writes", "write", "changes", "change", "updates", "update"})) result.intent = FieldQuestion::Intent::Write;
    else if (hasWord({"checks", "check", "compares", "compare", "tests", "test"})) result.intent = FieldQuestion::Intent::Check;
    else if (hasWord({"reads", "read"})) result.intent = FieldQuestion::Intent::Read;
    result.explicitIntent = result.intent == FieldQuestion::Intent::Increase || result.intent == FieldQuestion::Intent::Decrease ||
        result.intent == FieldQuestion::Intent::Clear || result.intent == FieldQuestion::Intent::Set ||
        hasWord({"field", "fields", "effects", "behavior", "behaviors"});
    static const std::unordered_set<std::string> stop = {
        "what","where","which","who","how","does","do","is","are","the","a","an","it","this","that","to","in","of","on","for","from","and","or","can","i",
        "show","find","me","all","when","function","functions","code","field","fields","value","values","effect","effects","behavior","behaviors","game","gameplay",
        "adds","add","increases","increase","increments","increment","grants","grant","subtracts","subtract","decreases","decrease","decrements","decrement","consumes","consume","spends","spend",
        "disables","disable","clears","clear","enables","enable","sets","set","selects","select","writes","write","changes","change","updates","update","checks","check","compares","compare","tests","test","reads","read"};
    for (auto& token : words) if (!stop.count(token)) result.terms.push_back(std::move(token));
    return result;
}
std::string compactFieldText(const std::string& text) {
    std::string compact;
    for (unsigned char c : text) if (std::isalnum(c)) compact += static_cast<char>(std::tolower(c));
    return compact;
}
bool fieldIntentMatches(const FieldQuestion& query, const BehaviorFact& fact) {
    using I = FieldQuestion::Intent;
    using O = BehaviorFieldOperation;
    switch (query.intent) {
        case I::Read: return fact.operation == O::Read;
        case I::Write: return fact.operation == O::Assign || fact.operation == O::Increase || fact.operation == O::Decrease || fact.operation == O::SetBits || fact.operation == O::ClearBits;
        case I::Increase: return fact.operation == O::Increase;
        case I::Decrease: return fact.operation == O::Decrease;
        case I::Check: return fact.operation == O::Compare || fact.operation == O::Test;
        case I::Set: return fact.operation == O::Assign || fact.operation == O::SetBits;
        case I::Clear: return fact.operation == O::ClearBits || (fact.operation == O::Assign && (fact.value == "0" || fact.value == "false" || fact.value == "0x0"));
        default: return true;
    }
}
bool fieldSubjectMatches(const FieldQuestion& query, const BehaviorFact& fact) {
    const auto subject = compactFieldText(fact.subject);
    for (const auto& term : query.terms) if (subject.find(term) == std::string::npos) return false;
    return true;
}
bool zenChargeAlias(const FieldQuestion& original, FieldQuestion& alias) {
    alias = original;
    bool replaced = false;
    for (size_t i = 0; i < alias.terms.size(); ++i) {
        if (alias.terms[i] == "zenball") {
            alias.terms[i] = "zencharges";
            replaced = true;
        } else if (alias.terms[i] == "zen" && i + 1 < alias.terms.size() && alias.terms[i + 1] == "ball") {
            alias.terms[i] = "zencharges";
            alias.terms.erase(alias.terms.begin() + i + 1);
            replaced = true;
        }
    }
    return replaced;
}
bool hasNamedZenChargeField(const BehaviorFact& fact) {
    // This is a query vocabulary alias for an existing named field, never a
    // new field identity or a claim that the charge counter is active-ball state.
    const auto subject = lower(fact.subject);
    constexpr std::string_view name = "zen_charges";
    const auto identifier = [](unsigned char c) { return std::isalnum(c) || c == '_'; };
    for (size_t at = subject.find(name); at != std::string::npos; at = subject.find(name, at + 1)) {
        const size_t end = at + name.size();
        if ((!at || !identifier(subject[at - 1])) &&
            (end == subject.size() || !identifier(subject[end]))) return true;
    }
    return false;
}
std::vector<size_t> matchFieldQuestion(const BehaviorFactReport& report, const FieldQuestion& query, bool chargeAlias) {
    std::vector<size_t> matches;
    for (size_t i = 0; i < report.facts.size() && i < kMaxBehaviorReportFacts; ++i) {
        const auto& fact = report.facts[i];
        if (fact.instructionValid && !fact.subject.empty() && fieldIntentMatches(query, fact) &&
            fieldSubjectMatches(query, fact) && (!chargeAlias || hasNamedZenChargeField(fact))) {
            matches.push_back(i);
            if (matches.size() == 12) break;
        }
    }
    return matches;
}
}

std::vector<size_t> MatchCortexBehaviorQuestion(const BehaviorFactReport& report, const std::string& question) {
    const auto query = parseFieldQuestion(question);
    if (!query.explicitIntent && query.terms.empty()) return {};
    auto matches = matchFieldQuestion(report, query, false);
    if (!matches.empty()) return matches; // A directly named zen_ball keeps its own identity.
    FieldQuestion alias;
    return zenChargeAlias(query, alias) ? matchFieldQuestion(report, alias, true) : matches;
}

static std::string answerCortexText(const CortexReport& rep, const CortexInput& in,
                                   const std::string& question, CortexAnswer* answer,
                                   const CortexQuestionContext& context) {
    std::string q = lower(question);
    auto category = [&](const char* cat, const char* yesLead, const char* noLine) {
        return answerCategory(rep, cat, yesLead, noLine, answer);
    };
    auto functionAnswer = [&](const CortexFuncBrief& f) {
        if (answer) answer->context = "Function at FILE:" + hex(f.address);
        addAnswerLink(answer, "Inspect function", f.address);
        addFollowup(answer, CortexFollowupKind::Functions, "Browse function evidence");
        std::string a = f.name + " @ " + hex(f.address) + " — " + f.brief;
        if (!f.convention.empty()) a += " Inferred calling convention: " + f.convention + ".";
        if (!f.basis.empty()) a += " Evidence: " + f.basis + ".";
        return a + " This is a static interpretation; execution has not been observed.";
    };
    auto instructionAnswer = [&]() -> std::string {
        if (answer) answer->context = "Selected FILE instruction";
        if (!context.hasAddress)
            return "Select a FILE instruction and choose Ask Cortex in its inspector.";
        addAnswerLink(answer, "Inspect instruction", context.address);
        if (context.hasFunction)
            addFollowup(answer, CortexFollowupKind::Question, "Explain containing function",
                ("explain " + hex(context.functionAddress)).c_str());
        if (context.instructionExplanation.empty())
            return "The selected instruction has no captured explanation. Return to the instruction inspector to refresh its decoded evidence.";
        return "FILE:" + hex(context.address) + " " + context.instructionText + "\n" +
            context.instructionExplanation + "\nThis describes static instruction semantics; runtime inputs have not been observed by Cortex.";
    };
    auto selectedFunctionAnswer = [&]() -> std::string {
        if (answer) answer->context = "Selected FILE function";
        if (context.hasFunction) {
            for (const auto& function : rep.functions)
                if (function.address == context.functionAddress) return functionAnswer(function);
            addAnswerLink(answer, "Inspect function", context.functionAddress);
        }
        return "No analyzed brief is available for the selected FILE function. Choose a function in Binary View and ask again; the whole-binary summary does not describe that function.";
    };
    auto authorization = [&](bool remembered, bool local = false) {
        addFollowup(answer, CortexFollowupKind::Authorization, "Inspect authorization evidence");
        if (in.crackmeTriage) for (const auto& flow : in.crackmeTriage->authorization.flows) {
            if (local && !flow.localInputFlow) continue;
            if (remembered && !flow.rememberedAccessLinked && !flow.stateReadOperationIndexValid) continue;
            if (flow.inputLocation.addressValid) addAnswerLink(answer, "Input evidence", flow.inputLocation.address);
            if (flow.comparisonLocation.addressValid) addAnswerLink(answer, "Comparison evidence", flow.comparisonLocation.address);
            if (flow.decisionLocation.addressValid) addAnswerLink(answer, "Decision evidence", flow.decisionLocation.address);
            if (answer && answer->evidence.size() >= 16) break;
        }
        return authorizationAnswer(in.crackmeTriage, remembered, local);
    };

    // An explicit local referent must not silently expand to global findings:
    // "does this instruction read from memory?" is not a file-I/O question.
    if (questionHasAny(q, { "this instruction", "selected instruction" })) return instructionAnswer();
    if (questionHasAny(q, { "this function", "selected function" }) && context.hasFunction)
        return selectedFunctionAnswer();

    // Resolve a named/addressed function before broad intent phrases such as
    // "explain this"; otherwise that question returns the whole-binary verdict.
    if (const CortexFuncBrief* f = findFunctionInQuestion(rep, q)) {
        return functionAnswer(*f);
    }
    // A missing selection is still a local question. Named functions above
    // remain usable without a captured selection, but topic words must not
    // turn "does this function use the network?" into whole-image evidence.
    if (questionHasAny(q, { "this function", "selected function" }))
        return selectedFunctionAnswer();
    const auto fieldQuery = parseFieldQuestion(question);
    const auto fieldMatches = in.behaviorFacts ? MatchCortexBehaviorQuestion(*in.behaviorFacts, question) : std::vector<size_t>{};
    const bool genericBehaviorTopic = fieldQuery.intent == FieldQuestion::Intent::Any &&
        questionHasAny(q, {"network", "crypto", "filesystem", "registry", "packing", "injection", "anti-debug"}) &&
        !questionHasAny(q, {"field", "fields"});
    if ((fieldQuery.explicitIntent && !genericBehaviorTopic) || !fieldMatches.empty()) {
        if (fieldMatches.empty()) return "No matching named field operation is established in the current bounded report. "
            "In Binary View > Types, use Recognize game fields > Scan for a supported layout, or name the relevant object/field and bind it to the function value. Review and apply the metadata, then refresh Cortex. "
            "A nearby game string alone does not prove what a field does.";
        std::string response = "Up to 12 matching decoded field operations (static evidence; names may be analyst supplied):";
        if (std::any_of(fieldMatches.begin(), fieldMatches.end(), [&](size_t index) {
            return !fieldSubjectMatches(fieldQuery, in.behaviorFacts->facts[index]);
        })) response += "\nQuery alias: 'Zen Ball' refers here to the named zen_charges field. This concerns charge availability and does not prove active-ball state.";
        for (const size_t index : fieldMatches) {
            const auto& fact = in.behaviorFacts->facts[index];
            addAnswerLink(answer, BehaviorSummary(fact).c_str(), fact.instructionVA);
            response += "\n- " + BehaviorSummary(fact) + " at FILE:" + hex(fact.instructionVA) +
                " (function " + hex(fact.functionVA) + ").";
            if (!fact.evidence.empty()) response += " " + fact.evidence;
        }
        response += "\n" + in.behaviorFacts->scope;
        if (!in.behaviorFacts->complete) response += " Partial scope; other relevant operations may be missing.";
        if (fieldQuery.intent == FieldQuestion::Intent::Set || fieldQuery.intent == FieldQuestion::Intent::Decrease)
            response += " These operations do not by themselves prove that an ability activates or a shot consumes it.";
        return response;
    }


    // Startup prerequisites & input requirements (login name, login date, license format, config/network cues).
    if (questionHasAny(q, { "prerequisite", "prerequisites", "what input", "what inputs",
                            "startup requirement", "startup requirements", "startup input",
                            "login name", "login_name", "username", "login date", "login_date",
                            "valid login", "valid date", "valid example", "how to pass" })) {
        if (!in.startupRequirements || !in.startupRequirements->applicable) {
            return "Startup prerequisites have not been analyzed for this target yet. Open Binary View > View > Startup Prerequisites & Validator to inspect decoded startup checks.";
        }
        const auto& sr = *in.startupRequirements;
        if (sr.packedHidden) {
            if (in.bin && in.bin->hasEntryPoint()) addAnswerLink(answer, "Packed entry", in.bin->entryPointVA());
            return "Startup prerequisites are currently hidden inside a packed container (" + sr.summary +
                   "). Run Static Packed-PE Recovery or Adaptive Unpack first, then inspect Startup Prerequisites.";
        }
        if (sr.requirements.empty()) {
            return "Static startup analysis found no explicit login, date, license-format, or external environment gates in the analyzed routines.";
        }
        std::string resp = sr.summary + "\n";
        for (const auto& r : sr.requirements) {
            resp += "- [" + std::string(StartupReqKindName(r.kind)) + "] " + r.title + ": " + r.plainSummary;
            if (!r.validExample.empty()) resp += " Example: \"" + r.validExample + "\".";
            if (r.hasGateVA) {
                resp += " Gate @ FILE:" + hex(r.gateVA) + " [" + StartupGateModeName(r.gateMode) + "].";
                addAnswerLink(answer, r.title + " gate", r.gateVA);
            } else if (r.hasCheckVA) {
                addAnswerLink(answer, r.title, r.checkVA);
            }
            resp += "\n";
        }
        resp += "Note: this reflects static instruction/patch analysis; live OS execution has not been verified by Cortex.";
        return resp;
    }
    // Repack & unpack provenance.
    if (questionHasAny(q, { "repack", "repacked", "repacking", "provenance", "unpacked from", "continue testing" })) {
        std::string resp;
        if (!in.provenanceSummary.empty()) {
            resp = "Document provenance: " + in.provenanceSummary + " ";
        }
        resp += "Use File > Repack & Continue Testing (Ctrl+Shift+R) to package the active patched (or pristine) PE32/PE32+ image into a runnable UPX0/UPX1 container with verified round-trip recovery and analyst context carryover.";
        return resp;
    }

    // Crypto.
    if (questionHasAny(q, { "crypto", "cryptography", "cryptographic", "encrypt", "encrypts", "encrypted", "encryption",
                           "decrypt", "decrypts", "decrypted", "decryption", "cipher", "ciphers", "aes", "rc4", "rsa", "chacha", "chacha20", "xtea", "tea" })) {
        std::string a = category("crypto", "Static evidence suggests cryptographic capability",
                                       "No cryptographic API calls or known crypto constants were detected.");
        std::string fns = functionsWithTag(rep, "crypto");
        if (!fns.empty()) a += " Crypto-related functions: " + fns + ".";
        return a;
    }
    // Hashing.
    if (questionHasAny(q, { "hash", "hashes", "hashing", "sha", "sha1", "sha256", "sha512", "md5", "digest", "digests", "checksum", "checksums", "crc", "crc32" }))
        return category(questionHasAny(q, { "crc", "crc32", "checksum", "checksums" }) ? "checksum" : "hash",
                              "Static evidence suggests hashing/checksum capability",
                              "No hashing or checksum constants were detected.");
    // Encoding.
    if (questionHasAny(q, { "base64", "encode", "encodes", "encoded", "encoding" }))
        return category("encoding", "Static evidence suggests data encoding/decoding",
                              "No Base64/encoding alphabets were detected.");
    // Return/result questions need the typed contract + downstream-use report,
    // not the broad endpoint summary below.
    if (questionHasAny(q, { "remembered access", "remember access", "already valid",
                    "valid user", "next launch", "subsequent launch",
                    "persisted license", "startup state", "stored license" }))
        return authorization(true);
    if (questionHasAny(q, { "local input", "local check", "password", "serial",
                    "credential", "credential check", "expected value",
                    "input compared", "input comparison" }))
        return authorization(false, true);
    if (questionHasAny(q, { "accepted or denied", "allow or deny", "allow access",
                    "deny access", "decline access", "accepted or declined",
                    "access accepted", "access denied", "access declined",
                    "response accepted", "response denied", "reply accepted",
                    "reply denied",
                    "authorization", "launch gate", "startup gate",
                    "condition met", "access at launch", "launch access",
                    "license decision", "where is it accepted",
                    "where is it denied", "where is it declined" }))
        return authorization(false);
    if (questionHasAny(q, { "server return", "server reply checked", "response checked",
                    "reply checked", "return value", "expected return",
                    "request fails", "request fail", "result ignored",
                    "return ignored", "what happens with the result",
                    "what does it return", "done with the return",
                    "done with this return" })) {
        addFollowup(answer, CortexFollowupKind::NetworkTrail, "Inspect return-flow evidence");
        if (in.crackmeTriage) for (const auto& flow : in.crackmeTriage->returnFlows) {
            if (flow.callsiteValid) addAnswerLink(answer, "Network call", flow.callsite);
            if (flow.useAddressValid) addAnswerLink(answer, "Return-value use", flow.useAddress);
            if (flow.decisionAddressValid) addAnswerLink(answer, "Result branch", flow.decisionAddress);
            if (answer && answer->evidence.size() >= 16) break;
        }
        return networkReturnFlowAnswer(in.crackmeTriage);
    }
    // Network.
    if (questionHasAny(q, { "network", "networking", "socket", "sockets", "http", "https", "internet", "connect", "connects", "connecting", "connection", "connections", "url", "urls", "download", "downloads",
                    "exfil", "exfiltrate", "exfiltration", "c2", "command and control", "server", "servers", "endpoint", "endpoints", "reply", "replies",
                    "license", "licenses", "activation", "validation" })) {
        std::string a = rankedEndpointAnswer(in.crackmeTriage);
        const std::string categoryText = answerCategory(
            rep, "network", "Static evidence indicates network communication",
            "No exact networking APIs or static endpoint trails were detected.", answer);
        addFollowup(answer, CortexFollowupKind::NetworkTrail, "Follow network trail");
        addFollowup(answer, CortexFollowupKind::Question, "How is the result checked?", "What happens with the result?");
        if (!categoryText.empty()) {
            if (!a.empty()) a += " ";
            a += categoryText;
        }
        std::string fns = functionsWithTag(rep, "network");
        if (!fns.empty()) a += " Networking functions: " + fns + ".";
        return a;
    }
    // Files.
    if (questionHasAny(q, { "file", "files", "disk", "disks", "read from", "write to", "filesystem" }))
        return category("filesystem", "Static evidence suggests file access",
                              "No obvious file-I/O APIs were detected.");
    // Registry.
    if (questionHasAny(q, { "registry", "regkey" }))
        return category("registry", "Static evidence suggests registry access",
                              "No registry APIs were detected.");
    // Packing.
    if (questionHasAny(q, { "pack", "packed", "packer", "packing", "unpack", "unpacked", "unpacker", "unpacking", "obfuscate", "obfuscated", "obfuscation", "protect", "protection", "protected", "upx", "vmprotect", "themida" }))
        return category("packer", "Static evidence suggests packing/protection",
                              "No recognized packer section names were detected; this does not rule out a custom packer.");
    // Injection.
    if (questionHasAny(q, { "inject", "injects", "injected", "injection", "hook", "hooks", "hooking", "remote thread", "hollow", "hollowing" })) {
        std::string a = category("injection", "Static evidence suggests process-injection/hooking capability",
                                       "No process-injection APIs were detected.");
        std::string fns = functionsWithTag(rep, "inject");
        if (!fns.empty()) a += " Related functions: " + fns + ".";
        return a;
    }
    // Anti-debug / evasion.
    if (questionHasAny(q, { "debug", "debugger", "debugging", "anti", "vm", "sandbox", "evasion", "evade", "detect", "detection" })) {
        std::string ad = category("anti-debug", "Static evidence suggests debugger checks", "");
        std::string ev = category("evasion", "Static evidence suggests direct syscall capability", "");
        std::string a = ad.empty() ? std::string() : ad;
        if (!ev.empty()) a += (a.empty() ? "" : " ") + ev;
        return a.empty() ? "No anti-debugging or evasion signatures were detected." : a;
    }
    // Entry point.
    if (questionHasAny(q, { "entry", "entrypoint", "start", "main", "begin" })) {
        for (const CortexFuncBrief& f : rep.functions)
            if (std::find(f.tags.begin(), f.tags.end(), "entry") != f.tags.end()) {
                addAnswerLink(answer, "Inspect entry", f.address);
                return "Entry point is " + f.name + " @ " + hex(f.address) + ". " + f.brief;
            }
        if (in.bin && in.bin->loaded() && in.bin->hasEntryPoint()) {
            addAnswerLink(answer, "Inspect entry", in.bin->entryPointVA());
            return "Entry point is at " + hex(in.bin->entryPointVA()) +
                   " (no discovered function is anchored there).";
        }
        return "No entry point is available (no binary loaded, or a raw blob).";
    }
    // Strings.
    if (questionHasAny(q, { "string", "strings" })) {
        addFollowup(answer, CortexFollowupKind::Strings, "Explore FILE strings");
        if (!in.strings || in.strings->empty()) return "No strings were extracted.";
        std::vector<std::string> notable;
        for (const StrResult& s : *in.strings) {
            std::string ls = lower(s.text);
            if (hasAny(ls, { "http://", "https://", "hkey_", ".dll", ".exe", "\\", "/", "key", "password", "token" })) {
                notable.push_back(s.text.substr(0, 60));
                addAnswerLink(answer, s.text.substr(0, 48), s.address);
            }
            if (notable.size() >= 12) break;
        }
        if (notable.empty()) return std::to_string(in.strings->size()) + " strings were extracted; none look especially notable.";
        return "Notable strings: " + joinList(notable, 12) + ".";
    }
    // Imports.
    if (questionHasAny(q, { "import", "imports", "api", "apis", "which dll", "libraries" })) {
        if (!in.bin || !in.bin->loaded() || in.bin->imports().empty())
            return "No imports are available (statically linked, packed, or not a PE).";
        std::map<std::string, int> byDll;
        for (const auto& im : in.bin->imports()) byDll[im.dll]++;
        std::string a = std::to_string(in.bin->imports().size()) + " imports across " +
                        std::to_string(byDll.size()) + " modules: ";
        std::vector<std::string> parts;
        for (auto& kv : byDll) parts.push_back(kv.first + " (" + std::to_string(kv.second) + ")");
        return a + joinList(parts, 10) + ".";
    }
    // Function count / highlights.
    if (questionHasAny(q, { "how many function", "how many functions", "function count", "number of function", "number of functions", "notable function", "notable functions",
                    "interesting function", "interesting functions", "important function", "important functions", "which function", "which functions" })) {
        addFollowup(answer, CortexFollowupKind::Functions, "Explore functions");
        std::string a = std::to_string(rep.functions.size()) + " functions. ";
        if (!rep.highlights.empty()) {
            a += "Most notable: ";
            std::vector<std::string> hs;
            for (const CortexFuncBrief& f : rep.highlights) {
                hs.push_back(f.name + " (" + f.brief + ")");
                addAnswerLink(answer, f.name, f.address);
            }
            a += joinList(hs, 8);
        }
        return a;
    }

    // Specific topics above win over generic wording. Only a generic request
    // inherits selected context; never present whole-binary findings as local.
    if (context.scope == CortexScope::Instruction) return instructionAnswer();
    if (context.scope == CortexScope::Function || questionHasAny(q, { "this function", "selected function" }))
        return selectedFunctionAnswer();
    if (questionHasAny(q, { "what does it do", "what is this", "overview", "summary", "purpose",
                    "explain the", "explain this", "tell me about" }))
        return rep.verdict;

    // Fallback: the verdict plus a hint about what can be asked.
    return rep.verdict +
           "\n\n(Ask about: crypto, hashing, network, files, registry, packing, injection, "
           "anti-debugging, strings, imports, the entry point, a specific function, or notable functions.)";
}

CortexAnswer AnswerCortex(const CortexReport& rep, const CortexInput& in,
                          const std::string& question, const CortexQuestionContext& context) {
    CortexAnswer answer;
    answer.context = context.scope == CortexScope::Binary ? "Binary FILE evidence"
        : "Binary FILE evidence for this topic (not restricted to the selection)";
    answer.coverage = rep.coverage;
    answer.text = answerCortexText(rep, in, question, &answer, context);
    if (answer.followups.empty())
        addFollowup(&answer, CortexFollowupKind::Functions, "Explore supporting functions");
    return answer;
}

std::string AskCortex(const CortexReport& rep, const CortexInput& in, const std::string& question) {
    return AnswerCortex(rep, in, question).text;
}

// ------------------------------------------------------------ Markdown render ----

std::string RenderCortexMarkdown(const CortexReport& rep) {
    std::string m = "# Cortex analysis\n\n";
    m += "> " + rep.headline + "\n\n";
    if (!rep.verdict.empty()) m += rep.verdict + "\n\n";
    if (!rep.coverage.empty()) m += "Analysis coverage: " + rep.coverage + "\n\n";

    if (!rep.facts.empty()) {
        m += "## Facts\n\n";
        for (const std::string& f : rep.facts) m += "- " + f + "\n";
        m += "\n";
    }

    if (!rep.behaviors.empty()) {
        m += "## Behaviours\n\n";
        for (const CortexBehavior& b : rep.behaviors) {
            m += "### " + b.title + "  _(" + CortexEvidenceStrength(b) + ")_\n\n";
            m += CortexEvidenceBasis(b) + "\n\n";
            if (!b.explanation.empty()) m += b.explanation + "\n\n";
            if (!b.specifics.empty())   m += "- Specifics: " + joinList(b.specifics, 12) + "\n";
            if (!b.evidence.empty())    m += "- Evidence: " + b.evidence + "\n";
            m += "\n";
        }
    }

    if (!rep.highlights.empty()) {
        m += "## Notable functions\n\n";
        for (const CortexFuncBrief& f : rep.highlights) {
            m += "- **" + f.name + "** @ " + hex(f.address) + " — " + f.brief;
            if (!f.basis.empty()) m += "  _(" + f.basis + ")_";
            m += "\n";
        }
        m += "\n";
    }
    return m;
}

std::string RenderCortexHtml(const CortexReport& rep) {
    auto esc = [](const std::string& s) {
        std::string o; o.reserve(s.size());
        for (char c : s) {
            switch (c) {
                case '&': o += "&amp;";  break;
                case '<': o += "&lt;";   break;
                case '>': o += "&gt;";   break;
                case '"': o += "&quot;"; break;
                case '\'': o += "&#39;";  break;
                default: o += c; break;
            }
        }
        return o;
    };

    std::string h =
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Cortex analysis</title><style>"
        "body{font-family:Segoe UI,Arial,sans-serif;background:#1e1f22;color:#dfe2e8;margin:24px;}"
        "h1,h2,h3{color:#8ab4f8}.headline{font-size:1.15em}.muted{color:#aeb4c0}"
        "table{border-collapse:collapse;width:100%;margin:8px 0 20px}"
        "td,th{border:1px solid #3a3d44;padding:6px 10px;text-align:left;vertical-align:top}"
        "th{background:#2a2d33}.addr{font-family:Consolas,monospace;color:#d2b36c}"
        "</style></head><body><h1>Cortex analysis</h1>";
    if (!rep.headline.empty()) h += "<p class=\"headline\">" + esc(rep.headline) + "</p>";
    if (!rep.verdict.empty()) h += "<p>" + esc(rep.verdict) + "</p>";
    if (!rep.coverage.empty()) h += "<p>Analysis coverage: " + esc(rep.coverage) + "</p>";

    if (!rep.facts.empty()) {
        h += "<h2>Facts</h2><ul>";
        for (const std::string& fact : rep.facts) h += "<li>" + esc(fact) + "</li>";
        h += "</ul>";
    }
    if (!rep.behaviors.empty()) {
        h += "<h2>Behaviours</h2><table><tr><th>Behaviour</th><th>Evidence strength</th><th>Evidence</th></tr>";
        for (const CortexBehavior& b : rep.behaviors) {
            std::string detail = b.explanation + " " + CortexEvidenceBasis(b);
            if (!b.specifics.empty()) {
                if (!detail.empty()) detail += " ";
                detail += "Specifics: " + joinList(b.specifics, 12) + ".";
            }
            if (!b.evidence.empty()) {
                if (!detail.empty()) detail += " ";
                detail += "Evidence: " + b.evidence;
            }
            h += "<tr><td>" + esc(b.title) + "</td><td>" + CortexEvidenceStrength(b) + "</td><td>" + esc(detail) + "</td></tr>";
        }
        h += "</table>";
    }
    if (!rep.highlights.empty()) {
        h += "<h2>Notable functions</h2><table><tr><th>Address</th><th>Function</th><th>Assessment</th></tr>";
        for (const CortexFuncBrief& f : rep.highlights) {
            std::string assessment = f.brief;
            if (!f.basis.empty()) assessment += " (" + f.basis + ")";
            h += "<tr><td class=\"addr\">" + hex(f.address) + "</td><td>" + esc(f.name) +
                 "</td><td>" + esc(assessment) + "</td></tr>";
        }
        h += "</table>";
    }
    h += "</body></html>";
    return h;
}

} // namespace ds
