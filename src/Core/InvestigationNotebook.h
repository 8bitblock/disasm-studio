#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace ds {

inline constexpr size_t kNotebookMaxEntries = 128;
inline constexpr size_t kNotebookMaxEvidence = 32;
inline constexpr size_t kNotebookQuestionBytes = 1024;
inline constexpr size_t kNotebookTextBytes = 8192;
inline constexpr size_t kNotebookLabelBytes = 256;
inline constexpr size_t kNotebookEvidenceBytes = 16;

// These are analyst assertions, never automatically promoted analysis results.
enum class NotebookVerdict : uint8_t { Unverified, Supported, Refuted, Inconclusive };

struct NotebookEvidence {
    uint64_t projectHash = 0;
    uint64_t address = 0; // FILE VA, including a legitimate zero
    std::string label;
    std::vector<uint8_t> bytes; // bounded FILE snapshot; never historical memory
    bool operator==(const NotebookEvidence&) const = default;
};

struct NotebookEntry {
    uint64_t id = 0; // stable project-local identity, not an array index
    std::string question;
    std::string hypothesis;
    std::string verification;
    NotebookVerdict verdict = NotebookVerdict::Unverified;
    std::vector<NotebookEvidence> evidence;
    bool operator==(const NotebookEntry&) const = default;
};

inline bool ValidateInvestigationNotebook(const std::vector<NotebookEntry>& entries,
                                         uint64_t projectHash) {
    if (entries.size() > kNotebookMaxEntries) return false;
    std::unordered_set<uint64_t> ids;
    for (const auto& entry : entries) {
        if (!entry.id || !ids.insert(entry.id).second ||
            entry.question.size() > kNotebookQuestionBytes ||
            entry.hypothesis.size() > kNotebookTextBytes ||
            entry.verification.size() > kNotebookTextBytes ||
            // ImGui text buffers are NUL-terminated. Reject hidden suffixes
            // rather than accepting text that would be lost on the next edit.
            entry.question.find('\0') != std::string::npos ||
            entry.hypothesis.find('\0') != std::string::npos ||
            entry.verification.find('\0') != std::string::npos ||
            static_cast<unsigned>(entry.verdict) > static_cast<unsigned>(NotebookVerdict::Inconclusive) ||
            entry.evidence.size() > kNotebookMaxEvidence) return false;
        std::unordered_set<uint64_t> addresses;
        for (const auto& evidence : entry.evidence) {
            if (!projectHash || evidence.projectHash != projectHash ||
                evidence.label.size() > kNotebookLabelBytes || evidence.bytes.empty() ||
                evidence.label.find('\0') != std::string::npos ||
                evidence.bytes.size() > kNotebookEvidenceBytes ||
                evidence.address > UINT64_MAX - (evidence.bytes.size() - 1) ||
                !addresses.insert(evidence.address).second) return false;
        }
    }
    return true;
}

inline uint64_t NextNotebookEntryId(const std::vector<NotebookEntry>& entries) {
    if (entries.size() >= kNotebookMaxEntries) return 0;
    uint64_t greatest = 0;
    for (const auto& entry : entries) greatest = (std::max)(greatest, entry.id);
    return greatest == UINT64_MAX ? 0 : greatest + 1;
}

inline bool NotebookEvidenceMatches(const NotebookEvidence& evidence, uint64_t projectHash,
                                    const uint8_t* bytes, size_t available) {
    return projectHash && evidence.projectHash == projectHash && bytes &&
        !evidence.bytes.empty() && evidence.bytes.size() <= kNotebookEvidenceBytes &&
        available >= evidence.bytes.size() &&
        std::equal(evidence.bytes.begin(), evidence.bytes.end(), bytes);
}

} // namespace ds
