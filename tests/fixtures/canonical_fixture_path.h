#pragma once
#include <filesystem>
#include <string>

namespace ds::test {
// The loader retains the resolved absolute filename. Synthetic module paths
// must describe that same file when an isolated output root is a junction.
inline std::string CanonicalFixtureRoot(const char* root) {
    const auto resolved = std::filesystem::weakly_canonical(std::filesystem::path(root));
    const auto utf8 = resolved.u8string();
    return {reinterpret_cast<const char*>(utf8.data()), utf8.size()};
}
}
