#pragma once

#include "PracticeBinaries.h"
#include "AtomicFile.h"
#include "Project.h"
#include <array>
#include <cstdio>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>

namespace ds::practice {

struct Lesson {
    const char* title;
    const char* question;
    std::array<const char*, 3> hints;
};

inline constexpr std::array<Lesson, 5> lessons{{
    {"1. Find code behind a message", "Which function chooses the message that is printed?",
     {{"Open the unoptimized sample. In the permanent FILE Strings list, filter for 'Practice:'.",
       "Select a matching string and use its references action. Follow the code reference, then inspect the enclosing function in Assembly or Pseudocode.",
       "message_for selects between the two strings. Record its address, both string references and your explanation in Notes > Investigations."}}},
    {"2. Follow a call", "How does the computed total reach the message chooser?",
     {{"From Overview, open the entry point. Locate the calls to sum_to and message_for; exported function names also appear in Functions.",
       "Select a call and press Enter (Follow target). Use Back to return. Compare the caller's argument setup with the callee's use of the value.",
       "sum_to returns the total; the entry code passes it to message_for. On x64, inspect EAX for the return and ECX for this integer argument. These are ABI facts, not guessed variable names."}}},
    {"3. Predict a branch", "Which message is chosen when practice_input is four?",
     {{"In the unoptimized sample, inspect message_for in Assembly and Graph. Identify the comparison and both destinations before running anything.",
       "sum_to(4) adds 1 + 2 + 3 + 4. Check which branch corresponds to a total of at least ten; a conditional jump may encode the opposite arm.",
       "The total is ten, so the 'reached ten' message is selected. For runtime verification, first set a breakpoint on message_for in Assembly, then Run the sample. At that pause, use Step Into and Registers. Record observed values separately from the static prediction."}}},
    {"4. Inspect a loop", "What changes during one iteration of sum_to?",
     {{"Select sum_to in Functions. Compare its Graph back edge with the loop in Pseudocode, then inspect the supporting Assembly instructions.",
       "Find the induction variable, accumulated total and exit comparison. In /Od some values are stack slots; register changes alone do not prove what memory held earlier.",
       "For count four, the totals are 1, 3, 6 and 10. A breakpoint plus verified single steps can check the update. Use Memory Tools for current stack storage; do not treat current memory as historical memory."}}},
    {"5. Compare compiler optimization", "Which source behavior survives when the instruction shape changes?",
     {{"Open both the /Od and /O2 samples. They were compiled from the same source; the buttons below show the exact files for Binary Diff.",
       "In Binary Diff select those two files, enable semantic function comparison, and compare sum_to and message_for. You can also switch between their document tabs and Pseudocode views.",
       "Look for stack traffic, register allocation, conditional moves, and loop transformations. Compiler versions can choose different forms. Record a concrete instruction difference and independently verify that both programs print the same message."}}}
}};

inline std::span<const uint8_t> Image(bool optimized) {
    return optimized ? std::span<const uint8_t>(optimizedImage) : std::span<const uint8_t>(unoptimizedImage);
}

// Content-derived names keep a future bundled version separate from the user's
// earlier practice work. Existing edited files are never silently overwritten.
inline std::string AssetIdentity(std::span<const uint8_t> bytes) {
    uint64_t hash = 14695981039346656037ull;
    for (uint8_t value : bytes) { hash ^= value; hash *= 1099511628211ull; }
    char identity[24];
    std::snprintf(identity, sizeof(identity), "%016llx", static_cast<unsigned long long>(hash));
    return identity;
}

inline bool Materialize(bool optimized, std::string& path, std::string& error) {
    path.clear(); error.clear();
    const auto image = Image(optimized);
    const std::filesystem::path directory = std::filesystem::path(ProjectsDir()) / "practice";
    const auto destination = directory /
        ((optimized ? std::string("practice-O2-") : std::string("practice-Od-")) + AssetIdentity(image) + ".exe");
    const std::string_view expected(reinterpret_cast<const char*>(image.data()), image.size());
    std::error_code ec;
    std::filesystem::create_directories(directory, ec);
    if (ec) { error = "Cannot create the practice folder: " + ec.message(); return false; }
    if (std::filesystem::exists(destination, ec)) {
        std::string existing;
        if (!atomic_file::Read(destination, existing, image.size()) || existing != expected) {
            error = "The practice file differs from the bundled source build. Move or rename it before opening a fresh copy; it was kept unchanged.";
            return false;
        }
    } else if (ec) {
        error = "Cannot inspect the practice file: " + ec.message();
        return false;
    } else if (!atomic_file::Write(destination, expected, false)) {
        // Another opener may create the same asset between exists and install.
        // Accept only the exact bundled image; never replace an edited file.
        std::string existing;
        if (!atomic_file::Read(destination, existing, image.size()) || existing != expected) {
            error = "Cannot create the practice executable without replacing an existing file. Any existing file was kept unchanged.";
            return false;
        }
    }
    path = destination.string();
    return true;
}

} // namespace ds::practice
