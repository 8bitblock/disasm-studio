#pragma once

// Domain-specific fixture scenarios; no product getters or general mutable accessors.
// Only this integration translation unit includes these method declarations.
#include <filesystem>
#include <string>

namespace ds {
struct CortexUiFixtureAccess {
    static void checkCortexDocumentReuse(const std::string& basePath);
    static void checkCortexProductionUi(const std::string& path);
};
struct SignatureUiFixtureAccess {
    static void checkSigScannerLivePatternCore();
    static void checkSigScannerOwnedImage();
    static void checkSigScannerValidationFailure();
    static void checkSigScannerProductionUi(const std::string& path);
    static void checkOwnedFeatureTasks(const std::string& path);
};
struct ComparisonUiFixtureAccess {
    static void checkTechDiffProductionUi(const std::string& path);
};
struct RuntimeLayoutUiFixtureAccess {
    static void checkAxiomMemoryTableViewport();
    static void checkAxiomCompactMemoryLayouts();
    static void checkAxiomRuntimeLayouts();
    static void captureAxiomRuntimePages(const std::string& path,
                                     const std::filesystem::path& outputDirectory);
    static void checkResponsiveFeatureTools();
};
struct CommunicationsUiFixtureAccess {
    static void checkAxiomCommunicationsUi();
    static void captureAxiomCommunicationsPages(const std::filesystem::path& captureDirectory);
    static void checkNetworkFilterRecovery();
};
struct AnalysisCaptureUiFixtureAccess {
    static void captureAxiomAnalysisPages(const std::string& rawPath,
                                     const std::filesystem::path& outputDirectory);
};
struct ProjectsUiFixtureAccess {
    static void checkProjectsProductionUi();
};
struct MemoryToolsUiFixtureAccess {
    static void checkGmlMemoryToolsHandoff();
    static void checkMemoryViewerProductionUi();
};
} // namespace ds
