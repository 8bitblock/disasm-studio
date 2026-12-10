#include "BinaryTechTab.h"
#include "../Core/BinaryFile.h"
#include "../Core/AlgoScan.h"
#include "../Core/PatchSet.h"
#include "../Ui/Fonts.h"
#include "../Ui/Icons.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "../Ui/Splitter.h"
#include "imgui.h"
#include "../Core/ArtifactWrite.h"
#include "../Core/AnalysisDigest.h"
#include "../Core/PayloadCarve.h"
#include "../Core/PersistentAnalysisCache.h"
#include <algorithm>
#include <cctype>
#include <exception>
#include <filesystem>
#include <windows.h>
#include <commdlg.h>

namespace ds {

namespace {
bool payloadSaveDialog(const std::string& sourcePath, const EmbeddedPayload& payload,
                       std::filesystem::path& destination) {
    const std::filesystem::path source(std::u8string(reinterpret_cast<const char8_t*>(sourcePath.data()), sourcePath.size()));
    char suffix[64];
    std::snprintf(suffix, sizeof(suffix), ".payload-%llx%s", static_cast<unsigned long long>(payload.offset),
                  payload.isDll ? ".dll" : ".exe");
    const std::wstring name = source.filename().wstring() + std::filesystem::path(suffix).wstring();
    const std::wstring directory = source.parent_path().wstring();
    std::vector<wchar_t> file(32768, L'\0');
    wcsncpy_s(file.data(), file.size(), name.c_str(), _TRUNCATE);
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = GetActiveWindow();
    dialog.lpstrFilter = L"Portable executable\0*.exe;*.dll;*.bin\0All files\0*.*\0";
    dialog.lpstrFile = file.data();
    dialog.nMaxFile = static_cast<DWORD>(file.size());
    dialog.lpstrInitialDir = directory.empty() ? nullptr : directory.c_str();
    dialog.Flags = OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_OVERWRITEPROMPT;
    if (!GetSaveFileNameW(&dialog)) return false;
    destination = std::filesystem::path(file.data());
    return true;
}
} // namespace

void BinaryTechTab::savePayload(AppContext& ctx, const EmbeddedPayload& payload) {
    const BinaryFile& binary = ctx.staticBinary();
    auto bytes = binary.ownedBytes();
    if (!bytes) { ui::Toast(ui::ToastKind::Error, "The image bytes are unavailable."); return; }
    std::filesystem::path destination;
    if (!payloadSaveDialog(binary.path(), payload, destination)) return;
    std::string message;
    const bool queued = ctx.queueArtifactWrite([bytes, payload, destination] {
        ArtifactWriteResult result;
        result.path = destination;
        std::vector<uint8_t> decoded;
        if (!ExtractEmbeddedPayload(*bytes, payload, decoded, 512u << 20, result.error)) return result;
        return WriteArtifactBytes(destination, decoded);
    }, message);
    ui::Toast(queued ? ui::ToastKind::Info : ui::ToastKind::Error, message);
}

static DocumentResultIdentity currentTechIdentity(const AppContext& ctx) {
    const BinaryFile& binary = ctx.staticBinary();
    return MakeDocumentResultIdentity(
        ctx.staticDocumentId(), ctx.staticImageGeneration(), binary.loaded(),
        binary.loaded() ? binary.contentHash() : 0,
        binary.loaded() ? binary.imageRevision() : 0);
}

void BinaryTechTab::runTechScan(AppContext& ctx) {
    caps_.clear();
    filterDirty_ = true;
    previewOwner_ = {};
    owner_ = {};
    selected_ = -1;
    scanned_ = false;
    if (!ctx.staticBinary().loaded()) return;
    if (ctx.staticBinary().isMappedImage()) {
        status_ = "Open a file-backed binary or a reconstructed process dump to run Binary Tech.";
        return;
    }
    pending_ = true;
    status_.clear();

    const BinaryFile& active = ctx.staticBinary();
    const DocumentResultIdentity expected = currentTechIdentity(ctx);
    pendingOwner_ = expected;
    const std::string path = active.path();
    const bool raw = active.format() == BinFormat::Raw && !active.isMappedImage();
    const uint64_t rawBase = active.imageBase();
    const bool rawEntryExplicit = active.rawEntryExplicit();
    const uint64_t rawEntry = active.entryPointVA();
    const std::vector<AnalysisLandmark> landmarks = active.analysisLandmarks();
    std::vector<PjPatch> patches;
    const PjPatchSetPlan patchPlan = SnapshotActivePatchRecords(
        ctx.staticProject().patches, ctx.staticProject().patchSets, patches);
    const uint64_t request = requestSerial_.fetch_add(1, std::memory_order_acq_rel) + 1;

    if (worker_.joinable()) {
        worker_.request_stop();
        worker_.join();
    }
    if (!patchPlan.success) {
        pending_ = false;
        pendingOwner_ = {};
        status_ = std::string("Tech scan refused: invalid active patch selection (") +
                  PjPatchSetPlanErrorText(patchPlan.error) + ").";
        return;
    }
    try {
    worker_ = std::jthread(
        [this, request, expected, path, raw, rawBase, rawEntryExplicit, rawEntry,
         landmarks, patches](std::stop_token stop) mutable {
            WorkerResult result;
            result.request = request;
            result.owner = expected;
            try {
                BinaryFile binary;
                BinaryLoadOptions loadOptions;
                loadOptions.cancelled = [&stop] { return stop.stop_requested(); };
                const bool loaded = raw ? binary.loadRaw(path, rawBase, loadOptions)
                                        : binary.load(path, loadOptions);
                if (!loaded) {
                    result.error = "could not reload the source image for scanning";
                } else if (binary.contentHash() != expected.contentHash) {
                    result.error = "source file changed while the scan was queued";
                } else {
                    if (raw) {
                        if (rawEntryExplicit && !binary.setRawEntryPointVA(rawEntry))
                            result.error = "could not restore the Raw entry point";
                        if (result.error.empty() && !binary.setAnalysisLandmarks(std::move(landmarks)))
                            result.error = "could not restore the Raw analysis landmarks";
                    }
                    for (const PjPatch& patch : patches) {
                        if (!result.error.empty() || stop.stop_requested()) break;
                        if (!patch.bytes.empty() &&
                            binary.writeImage(patch.address, patch.bytes.data(), patch.bytes.size()) !=
                                patch.bytes.size())
                            result.error = "a saved patch no longer maps to the source image";
                    }
                    const auto cancelled = [&] { return stop.stop_requested(); };
                    if (result.error.empty() && !cancelled()) {
                        PassDigest mapDigest;
                        mapDigest.u8(static_cast<uint8_t>(binary.format()));
                        mapDigest.u64(binary.imageBase());
                        mapDigest.u64(binary.entryPoint());
                        mapDigest.u64(static_cast<uint64_t>(binary.sections().size()));
                        PersistentStaticDiscoveryKey capKey;
                        capKey.pristineHash = binary.contentHash();
                        capKey.orderedPatchDigest = DigestOrderedPatches(patches);
                        capKey.mappingDigest = mapDigest.finish();

                        std::vector<Capability> cachedCaps;
                        if (capKey.pristineHash != 0 &&
                            LoadPersistentCapabilities(capKey, cachedCaps)) {
                            result.capabilities = std::move(cachedCaps);
                        } else {
                            result.capabilities = ScanCapabilities(binary, cancelled);
                            if (!cancelled()) {
                                for (auto& algorithm : ScanAlgorithms(binary, nullptr, nullptr, cancelled)) {
                                    Capability capability;
                                    capability.name = algorithm.name;
                                    capability.category = algorithm.category;
                                    capability.confidence = algorithm.confidence;
                                    capability.address = algorithm.address;
                                    capability.addressValid = algorithm.addressValid;
                                    capability.addresses = algorithm.dataVAs;
                                    capability.hitCount = algorithm.dataVAs.size();
                                    capability.detail = algorithm.detail +
                                        (algorithm.section.empty() ? std::string()
                                                                   : "  [" + algorithm.section + "]");
                                    capability.analyzer = "AlgoScan";
                                    result.capabilities.push_back(std::move(capability));
                                }
                                std::sort(result.capabilities.begin(), result.capabilities.end(),
                                          [](const Capability& left, const Capability& right) {
                                              return left.confidence > right.confidence;
                                          });
                                if (capKey.pristineHash != 0) {
                                    try { (void)SavePersistentCapabilities(capKey, result.capabilities); }
                                    catch (...) { /* Best-effort capability cache persistence. */ }
                                }
                            }
                        }
                    }
                }
            } catch (const std::exception& exception) {
                result.error = std::string("tech scan failed: ") + exception.what();
            } catch (...) {
                result.error = "tech scan failed: unknown exception";
            }

            if (stop.stop_requested() ||
                requestSerial_.load(std::memory_order_acquire) != request)
                return;
            std::lock_guard lock(readyMutex_);
            ready_ = std::move(result);
        });
    } catch (const std::exception& exception) {
        cancelTechScan("Could not start the capability scan.");
        status_ += std::string(" ") + exception.what();
    }
}

void BinaryTechTab::pollTechScan(const DocumentResultIdentity& currentIdentity) {
    std::optional<WorkerResult> ready;
    {
        std::lock_guard lock(readyMutex_);
        if (ready_) ready.swap(ready_);
    }
    if (!ready) return;
    if (ready->request != requestSerial_.load(std::memory_order_acquire))
        return;
    pending_ = false;
    pendingOwner_ = {};
    if (!SameDocumentResultImage(ready->owner, currentIdentity)) {
        status_ = "The source document changed. Run a new scan for this binary.";
        return;
    }
    if (!ready->error.empty()) {
        status_ = std::move(ready->error);
        scanned_ = false;
        return;
    }
    caps_ = std::move(ready->capabilities);
    filterDirty_ = true;
    previewOwner_ = {};
    selected_ = caps_.empty() ? -1 : 0;
    owner_ = ready->owner;
    scanned_ = true;
    status_.clear();
}

void BinaryTechTab::cancelTechScan(const char* status) {
    requestSerial_.fetch_add(1, std::memory_order_acq_rel);
    worker_.request_stop();
    pending_ = false;
    pendingOwner_ = {};
    status_ = status;
}

// Is the section containing `va` executable? (controls disasm vs hex preview)
static bool vaIsExecutable(const BinaryFile& bin, uint64_t va) {
    if (va < bin.imageBase()) return false;
    const uint64_t rva = va - bin.imageBase();
    for (const auto& s : bin.sections())
        if (rva >= s.virtualAddress && rva - s.virtualAddress < s.virtualSize) return s.executable;
    return false;
}

void BinaryTechTab::render(AppContext& ctx) {
    const DocumentResultIdentity currentIdentity = currentTechIdentity(ctx);
    // In-flight work has its own owner: the published-result owner is empty
    // until completion, so it cannot invalidate a scan during a document switch.
    if (pending_ && !SameDocumentResultImage(pendingOwner_, currentIdentity))
        cancelTechScan("The source document changed. Run a new scan for this binary.");
    pollTechScan(currentIdentity);
    if (owner_ && !SameDocumentResultImage(owner_, currentIdentity)) {
        caps_.clear();
        visible_.clear();
        filterDirty_ = true;
        previewOwner_ = {};
        owner_ = {};
        selected_ = -1;
        scanned_ = false;
    }

    ui::PanelHeader("Binary Tech", "Capabilities and supporting evidence");

    if (!ctx.staticBinary().loaded()) {
        if (ui::EmptyState(DS_ICON_SHIELD, "No binary loaded",
                           "Open a binary to detect capabilities from imports, section names, and byte patterns.",
                           "Open Binary..."))
            ctx.openBinaryDialog();
        return;
    }
    if (ctx.staticBinary().isMappedImage()) {
        if (ui::EmptyState(DS_ICON_SHIELD, "Open a file-backed image",
                           "Binary Tech scans file-backed binaries. Open this module's on-disk binary, "
                           "or open a reconstructed process dump to inspect its capabilities.",
                           "Open Binary..."))
            ctx.openBinaryDialog();
        return;
    }

    ImGui::BeginDisabled(pending_);
    if (ui::AccentButton("Run Tech Scan###tbib_Run Tech Scan", theme::col::accent(),
                              "Detect capabilities and techniques from imports, section names, and byte patterns"))
        runTechScan(ctx);
    ImGui::EndDisabled();
    if (pending_) {
        ctx.wantContinuousRedraw = true;
        ui::SameLineIfFits(90.0f * theme::UiScale());
        if (ui::ToolbarIconButton(DS_ICON_STOP, "Cancel", "Cancel the capability scan"))
            cancelTechScan("Scan cancelled.");
    }
    ui::SameLineIfFits(240.0f * theme::UiScale());
    ui::SearchBox("##techfilter", "filter capabilities or evidence...", filter_, sizeof(filter_),
                  std::min(240.0f * theme::UiScale(), ImGui::GetContentRegionAvail().x));
    ui::SameLineIfFits(100.0f * theme::UiScale());
    ui::StatePill(pending_ ? "RUNNING" : scanned_ ? "COMPLETE" : "IDLE",
                  pending_ ? theme::col::accent() : scanned_ ? theme::col::good() : theme::col::muted());
    ui::SameLineIfFits(145.0f * theme::UiScale());
    if (ImGui::SmallButton("Startup Prerequisites")) {
        ctx.requestedStartupPrerequisites = true;
        ctx.requestedTab = "Binary View";
    }
    const bool canRepackTech = !ctx.staticBinary().isMappedImage() &&
        (ctx.staticBinary().format() == BinFormat::PE32 || ctx.staticBinary().format() == BinFormat::PE32Plus);
    if (canRepackTech) {
        ui::SameLineIfFits(175.0f * theme::UiScale());
        if (ImGui::SmallButton("Repack & Continue Testing..."))
            ctx.requestedRepackPopup = true;
    }
    if (!status_.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, theme::col::warn());
        ImGui::TextWrapped("%s", status_.c_str());
        ImGui::PopStyleColor();
    }
    ImGui::Separator();

    if (pending_) {
        ui::EmptyState(DS_ICON_SEARCH, "Scanning capabilities",
            "Reading imports, sections, runtime wrappers and byte signatures. You can keep working in other tabs while the scan runs.");
        return;
    }
    if (!scanned_) {
        if (ui::EmptyState(DS_ICON_SHIELD, "Not scanned yet",
                           "Run the tech scan to map this binary's capabilities (network, crypto, injection, anti-debug, ...).",
                           "Run Tech Scan"))
            runTechScan(ctx);
        return;
    }
    if (caps_.empty()) {
        ui::EmptyState(DS_ICON_CHECK, "No notable capabilities detected",
                       "No flagged imports, packer sections, or known byte patterns in this binary.");
        return;
    }

    // Results are immutable until publication or image invalidation. Retain the
    // filtered indices so idle frames do not rescan every evidence string.
    if (filterDirty_ || appliedFilter_ != filter_) {
        appliedFilter_ = filter_;
        visible_.clear();
        const auto matches = [&](const std::string& text) {
            return std::search(text.begin(), text.end(), appliedFilter_.begin(), appliedFilter_.end(),
                [](unsigned char a, unsigned char b) { return std::tolower(a) == std::tolower(b); }) != text.end();
        };
        for (int i = 0; i < static_cast<int>(caps_.size()); ++i) {
            const auto& cap = caps_[i];
            if (!filter_[0] || matches(cap.name) || matches(cap.category) ||
                matches(cap.detail) || matches(cap.analyzer)) visible_.push_back(i);
        }
        if (std::find(visible_.begin(), visible_.end(), selected_) == visible_.end())
            selected_ = visible_.empty() ? -1 : visible_.front();
        filterDirty_ = false;
    }
    const auto& visible = visible_;
    if (filter_[0] && visible.empty()) {
        if (ui::EmptyState(DS_ICON_SEARCH, "No matching capabilities",
                           "Try a capability name, category, or a word from the evidence.", "Clear filter"))
            filter_[0] = 0;
        return;
    }

    // Resizable master/detail workspace: the findings list remains compact while
    // the evidence/disassembly preview receives the rest of the viewport.
    const float scale = theme::UiScale();
    if (listWidth_ <= 0.0f) listWidth_ = 340.0f * scale;
    const ImVec2 workspaceSize = ImGui::GetContentRegionAvail();
    const float workspaceWidth = std::max(1.0f, workspaceSize.x);
    const bool stacked = workspaceWidth < 660.0f * scale;
    const float maxListWidth = std::max(1.0f, workspaceWidth -
        std::min(320.0f * scale, workspaceWidth * 0.5f) - 5.0f * scale);
    listWidth_ = std::clamp(listWidth_, std::min({230.0f * scale, workspaceWidth * 0.4f, maxListWidth}),
                           maxListWidth);
    const float listHeight = stacked
        ? std::max(1.0f, std::min(240.0f * scale, workspaceSize.y * 0.42f)) : 0.0f;
    ImGui::BeginChild("caplist", ImVec2(stacked ? 0.0f : listWidth_, listHeight), ImGuiChildFlags_Borders);
    char findingCount[64]{};
    std::snprintf(findingCount, sizeof(findingCount), "%zu of %zu", visible.size(), caps_.size());
    ui::PanelHeader("Findings", findingCount);
    if (ui::BeginDataTable("caps", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY |
                                   ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("Capability");
        ImGui::TableSetupColumn("Category", ImGuiTableColumnFlags_WidthFixed, 84 * scale);
        ImGui::TableSetupColumn("Confidence", ImGuiTableColumnFlags_WidthFixed, 76 * scale);
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableHeadersRow();
        ImGuiListClipper clip;
        clip.Begin(static_cast<int>(visible.size()));
        while (clip.Step()) for (int row = clip.DisplayStart; row < clip.DisplayEnd; ++row) {
            const int i = visible[row];
            auto& c = caps_[i];
            ImGui::PushID(i);
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            if (ImGui::Selectable(c.name.c_str(), selected_ == i, ImGuiSelectableFlags_SpanAllColumns))
                selected_ = i;
            ui::ItemTooltip(c.name.c_str());
            if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && c.addressValid)
                ctx.gotoAddress(ds::ImageVA{c.address});
            ImGui::TableSetColumnIndex(1); ImGui::TextDisabled("%s", c.category.c_str());
            ui::ItemTooltip(c.category.c_str());
            ImGui::TableSetColumnIndex(2);
            // Confidence is strength of static evidence, not a safe/unsafe verdict.
            ImVec4 col = c.confidence > 0.85f ? theme::col::accent()
                       : c.confidence > 0.65f ? theme::col::warn()
                                              : theme::col::muted();
            ImGui::TextColored(col, "%.0f%%", c.confidence * 100.0f);
            ui::ItemTooltip("Heuristic confidence in this finding. Review its supporting evidence.");
            ImGui::PopID();
        }
        ui::EndDataTable();
    }
    ImGui::EndChild();

    if (!stacked)
        ui::VSplitter("##tech_split", &listWidth_, std::min(230.0f * scale, workspaceWidth * 0.4f),
                      std::min(320.0f * scale, workspaceWidth * 0.5f), 5.0f * scale);
    ImGui::BeginChild("capdetail", ImVec2(0, 0), ImGuiChildFlags_Borders);
    if (selected_ >= 0 && selected_ < (int)caps_.size()) {
        auto& c = caps_[selected_];
        ui::PanelHeader("Capability evidence", c.category.c_str());
        ImGui::PushTextWrapPos();
        ImGui::TextColored(theme::col::accent(), "%s", c.name.c_str());
        ImGui::PopTextWrapPos();
        ui::KeyValueRow("Confidence", "%.0f%% (heuristic)", c.confidence * 100.0f);
        if (c.addressValid)
            ui::KeyValueRow("Address", "0x%llX", (unsigned long long)c.address);
        else
            ui::KeyValueRow("Address", "%s", "unavailable");
        if (c.addressValid) {
            if (ImGui::SmallButton("Open in Binary View")) ctx.gotoAddress(ds::ImageVA{c.address});
            ui::SameLineIfFits(ImGui::CalcTextSize("Copy address").x + ImGui::GetStyle().FramePadding.x * 2);
            if (ImGui::SmallButton("Copy address")) {
                char address[40]{};
                std::snprintf(address, sizeof(address), "FILE:0x%llX", (unsigned long long)c.address);
                ImGui::SetClipboardText(address);
                ui::Toast(ui::ToastKind::Success, "Copied FILE address");
            }
        }
        if (c.category == "network") {
            ui::SameLineIfFits(ImGui::CalcTextSize("Open network trail").x + ImGui::GetStyle().FramePadding.x * 2);
            if (ImGui::SmallButton("Open network trail"))
                ctx.openCrackmeTriage(TriageWorkspaceView::NetworkTrail);
        }
        if (c.payload) {
            ui::KeyValueRow("File offset", "0x%llX", static_cast<unsigned long long>(c.payload->offset));
            // The decode re-runs on the artifact worker over the document's
            // immutable byte snapshot; a result from another image is refused.
            const bool current = owner_ && SameDocumentResultImage(owner_, currentIdentity);
            ImGui::BeginDisabled(!current || ctx.artifactWrites.pending());
            if (ImGui::SmallButton("Save decoded payload...")) savePayload(ctx, *c.payload);
            ImGui::EndDisabled();
            if (!c.payload->complete) {
                ImGui::SameLine();
                ImGui::TextColored(theme::col::warn(), "truncated: only the decodable prefix is saved");
            }
        }
        ui::PanelHeader("Evidence", c.analyzer.empty() ? nullptr : c.analyzer.c_str());
        ImGui::TextWrapped("%s", c.detail.c_str());
        if (c.hitCount) {
            ImGui::PushTextWrapPos();
            ImGui::TextDisabled("%zu observed occurrence%s; %zu mapped location%s",
                c.hitCount, c.hitCount == 1 ? "" : "s",
                c.addresses.size(), c.addresses.size() == 1 ? "" : "s");
            ImGui::PopTextWrapPos();
        }
        if (c.addresses.size() > 1 && ImGui::TreeNode("Mapped locations")) {
            ImGui::BeginChild("##tech_locations", ImVec2(0, std::min(120.0f * scale,
                ImGui::GetTextLineHeightWithSpacing() * static_cast<float>(c.addresses.size()) + 8.0f * scale)),
                ImGuiChildFlags_Borders);
            ImGuiListClipper locations;
            locations.Begin(static_cast<int>(c.addresses.size()));
            while (locations.Step()) for (int i = locations.DisplayStart; i < locations.DisplayEnd; ++i) {
                char address[40]{};
                std::snprintf(address, sizeof(address), "FILE:0x%llX", (unsigned long long)c.addresses[i]);
                ImGui::PushID(i);
                if (ImGui::Selectable(address)) ctx.gotoAddress(ds::ImageVA{c.addresses[i]});
                ImGui::PopID();
            }
            ImGui::EndChild();
            ImGui::TreePop();
        }
        ImGui::Separator();

        if (c.addressValid && ctx.staticBinary().loaded()) {
            size_t avail = 0;
            const uint8_t* p = ctx.staticBinary().ptrFromVA(c.address, avail);
            if (!p) {
                ImGui::TextDisabled("(address not mapped to file data)");
            } else if (vaIsExecutable(ctx.staticBinary(), c.address) &&
                       ctx.staticDisassembler()) {
                ImGui::TextDisabled("Disassembly at 0x%llX:", (unsigned long long)c.address);
                const DecoderConfig decoder = ctx.staticDecoderConfig();
                if (!SameDocumentResultImage(previewOwner_, currentIdentity) ||
                    previewAddress_ != c.address || previewDecoder_ != decoder) {
                    previewLines_.clear();
                    for (const auto& in : ctx.staticDisassembler()->disassemble(
                             p, std::min<size_t>(avail, 80), c.address, 10))
                        previewLines_.emplace_back(in.address, InstructionText(in));
                    previewOwner_ = currentIdentity;
                    previewAddress_ = c.address;
                    previewDecoder_ = decoder;
                }
                ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::code());
                ImGui::BeginChild("##tech_code", ImVec2(0, std::max(1.0f, std::min(200.0f * scale,
                    ImGui::GetContentRegionAvail().y))), ImGuiChildFlags_None,
                    ImGuiWindowFlags_HorizontalScrollbar);
                ImGui::PopStyleColor();
                ui::PushMono();
                for (const auto& [address, text] : previewLines_) {
                    ImGui::TextColored(theme::col::muted(), "0x%llX", (unsigned long long)address);
                    ImGui::SameLine(0.0f, ImGui::CalcTextSize("  ").x);
                    ImGui::TextUnformatted(text.c_str());
                }
                if (previewLines_.empty()) ImGui::TextDisabled("No instruction could be decoded at this address.");
                ui::PopMono();
                ImGui::EndChild();
            } else {
                ImGui::TextDisabled("Data at 0x%llX", (unsigned long long)c.address);
                ImGui::PushStyleColor(ImGuiCol_Text, theme::col::muted());
                ImGui::TextWrapped("Use Find references in Binary View to inspect call sites.");
                ImGui::PopStyleColor();
                ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::code());
                ImGui::BeginChild("##tech_data", ImVec2(0, std::max(1.0f, std::min(120.0f * scale,
                    ImGui::GetContentRegionAvail().y))), ImGuiChildFlags_None,
                    ImGuiWindowFlags_HorizontalScrollbar);
                ImGui::PopStyleColor();
                ui::PushMono();
                size_t n = std::min<size_t>(avail, 64);
                for (size_t r = 0; r < n; r += 16) {
                    char line[96]; int o = 0;
                    o += std::snprintf(line + o, sizeof(line) - o, "%012llX  ", (unsigned long long)(c.address + r));
                    for (size_t col = 0; col < 16 && r + col < n; ++col)
                        o += std::snprintf(line + o, sizeof(line) - o, "%02X ", p[r + col]);
                    ImGui::TextUnformatted(line);
                }
                ui::PopMono();
                ImGui::EndChild();
            }
        }
    } else {
        ImGui::TextDisabled("Select a capability to view the associated code.");
    }
    ImGui::EndChild();
}

} // namespace ds
