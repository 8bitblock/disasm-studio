// Read-only check of the Peggle AOB Forge profile against a running game, using AOB Forge's
// own loader, signature resolver and live-value locator. It never enables, runs or writes.
#include "trainer.hpp"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <iostream>
#include <string>

namespace {
std::string hex(uintptr_t value) {
    char text[32];
    std::snprintf(text, sizeof(text), "0x%llX", static_cast<unsigned long long>(value));
    return text;
}

uint32_t findTarget(const std::string& name) {
    uint32_t pid = 0;
    for (const auto& process : forge::listProcesses()) {
        if (_stricmp(process.name.c_str(), name.c_str()) != 0) continue;
        if (pid) throw std::runtime_error("More than one " + name + " is running; pass --pid.");
        pid = process.pid;
    }
    if (!pid) throw std::runtime_error(name + " is not running.");
    return pid;
}
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) { std::cerr << "validate_profile <profile.json> [--pid N]\n"; return 2; }
    int failures = 0;
    try {
        const auto profile = forge::loadProfile(argv[1]);
        std::cout << profile.name << ": " << profile.features.size() << " features, " << profile.watches.size() << " watches\n";
        uint32_t pid = 0;
        for (int i = 2; i + 1 < argc; ++i) if (std::wstring(argv[i]) == L"--pid") pid = static_cast<uint32_t>(std::wcstoul(argv[i + 1], nullptr, 10));
        if (!pid) pid = findTarget(profile.target);
        const auto process = forge::Process::open(pid);
        std::cout << "Target PID " << pid << ", pointer size " << process->pointerSize() << "\n";
        std::atomic_bool cancel{false};
        forge::ScanProgress progress;

        for (const auto& feature : profile.features) {
            std::cout << "\n[" << (feature.category.empty() ? "General" : feature.category) << "] " << feature.name << "\n";
            try {
                // Every choice must encode, not only the default.
                for (const auto& parameter : feature.parameters) {
                    for (const auto& choice : parameter.choices) {
                        auto values = forge::defaultParameterValues(feature);
                        values[parameter.id] = choice.value;
                        forge::validateParameterValues(feature, values);
                        for (size_t p = 0; p <= feature.additionalPatches.size(); ++p) {
                            const auto& patch = p == 0 ? static_cast<const forge::PatchDefinition&>(feature) : feature.additionalPatches[p - 1];
                            if (patch.operation != forge::PatchOperation::Add) forge::featureReplacement(patch, &feature.parameters, &values);
                        }
                    }
                }
                if (feature.kind == forge::FeatureKind::Toggle && feature.operation == forge::PatchOperation::Write) {
                    const auto values = forge::defaultParameterValues(feature);
                    const auto resolved = forge::resolveFeatureGroup(*process, feature, cancel, progress, nullptr, &values);
                    for (size_t p = 0; p < resolved.patches.size(); ++p) {
                        const auto& patch = resolved.patches[p];
                        std::cout << "  patch " << p + 1 << " resolved at " << hex(patch.address) << "  original " << forge::formatBytes(patch.original)
                                  << "  -> " << forge::formatBytes(patch.replacement) << "\n";
                    }
                } else {
                    for (size_t p = 0; p <= feature.additionalPatches.size(); ++p) {
                        const auto& patch = p == 0 ? static_cast<const forge::PatchDefinition&>(feature) : feature.additionalPatches[p - 1];
                        const auto anchor = forge::findLiveAnchor(*process, patch, cancel, progress);
                        std::cout << "  patch " << p + 1 << " anchor " << hex(anchor.match);
                        try {
                            const auto address = forge::locateLiveValue(*process, patch, anchor);
                            std::cout << "  value at " << hex(address) << " = " << forge::formatLiveValue(patch, forge::readLiveValue(*process, patch, anchor)) << "\n";
                        } catch (const std::exception& error) {
                            // The object chain only exists inside a level; the signature itself resolved.
                            std::cout << "  (value unavailable now: " << error.what() << ")\n";
                        }
                    }
                }
            } catch (const std::exception& error) {
                ++failures;
                std::cout << "  FAILED: " << error.what() << "\n";
            }
        }
        std::cout << "\nWatches\n";
        for (const auto& watch : profile.watches) {
            try {
                const auto anchor = forge::findLiveAnchor(*process, watch, cancel, progress);
                std::string value;
                try { value = forge::formatLiveValue(watch, forge::readLiveValue(*process, watch, anchor)); }
                catch (const std::exception& error) { value = std::string("(unavailable now: ") + error.what() + ")"; }
                std::cout << "  " << watch.name << " = " << value << "\n";
            } catch (const std::exception& error) {
                ++failures;
                std::cout << "  " << watch.name << " FAILED: " << error.what() << "\n";
            }
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << "\n";
        return 1;
    }
    std::cout << "\n" << (failures ? std::to_string(failures) + " check(s) failed.\n" : std::string("All signatures resolved; nothing was written.\n"));
    return failures ? 1 : 0;
}
