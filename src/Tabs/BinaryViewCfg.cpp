#include "BinaryViewTab.h"
#include "../App.h"
#include "../Core/AddressSpan.h"
#include "../Core/CfgLayout.h"
#include "../Core/DisassemblyMinimap.h"
#include "../Core/GmlExplain.h"
#include "../Ui/Fonts.h"
#include "../Ui/Icons.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "imgui.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace ds {

namespace {

std::vector<CFGCodeChunk> buildFunctionCfgChunks(
    const BinaryFile& binary,
    uint64_t entry,
    uint32_t fallbackSize,
    const std::vector<FunctionChunk>& owned) {
    std::vector<FunctionChunk> requested = owned;
    if (requested.empty()) requested.push_back({entry, fallbackSize ? fallbackSize : 0x4000u});
    std::stable_sort(requested.begin(), requested.end(), [entry](const auto& a, const auto& b) {
        const bool aEntry = entry >= a.address && a.size && entry - a.address < a.size;
        const bool bEntry = entry >= b.address && b.size && entry - b.address < b.size;
        return aEntry != bEntry ? aEntry : a.address < b.address;
    });
    std::vector<CFGCodeChunk> chunks;
    chunks.reserve(requested.size() * 2);
    for (const FunctionChunk& chunk : requested) {
        size_t available = 0;
        const uint8_t* data = binary.ptrFromVA(chunk.address, available);
        const size_t size = std::min<size_t>(available, chunk.size);
        chunks.push_back({data, size, chunk.address});
        if (size < chunk.size) {
            uint64_t missingVA = 0;
            if (CheckedAddressAdd(chunk.address, static_cast<uint64_t>(size), missingVA))
                chunks.push_back({nullptr, static_cast<size_t>(chunk.size - size), missingVA});
        }
    }
    return chunks;
}

const uint8_t* cfgCodeWindow(AppContext& ctx, uint64_t& vaStart, bool vaStartValid, size_t& size) {
    if (!ctx.staticBinary().loaded()) return nullptr;
    if (!vaStartValid) {
        if (ctx.staticBinary().hasEntryPoint())
            vaStart = ctx.staticBinary().entryPointVA();
        else if (const Section* s = ctx.staticBinary().firstCodeSection()) {
            if (!CheckedAddressAdd(ctx.staticBinary().imageBase(), s->virtualAddress, vaStart))
                return nullptr;
        }
    }
    if (ctx.staticArch() == Arch::THUMB) vaStart &= ~uint64_t{1};
    size_t avail = 0;
    const uint8_t* p = ctx.staticBinary().ptrFromVA(vaStart, avail);
    size = std::min<size_t>(avail, 4096);
    return p;
}

float cfgSlowPulse() {
    return 0.5f + 0.5f * std::sin(static_cast<float>(ImGui::GetTime()) * 3.1f);
}

} // namespace

void BinaryViewTab::renderDisassemblyMinimapBar(AppContext& ctx) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded() || bin.sections().empty()) return;

    const float scale = theme::UiScale();
    const bool fileCursorValid = cursorLive_ ? staticCursorValid_ : cursorValid_;
    const uint64_t fileCursorVA = cursorLive_ ? staticCursorVA_ : cursorVA_;

    std::vector<uint64_t> bpVAs;
    bpVAs.reserve(breakpoints_.size());
    for (uint64_t bp : breakpoints_) bpVAs.push_back(bp);
    std::sort(bpVAs.begin(), bpVAs.end());

    uint64_t sig = 1469598103934665603ull;
    auto mix = [&sig](uint64_t x) { sig = (sig ^ x) * 1099511628211ull; };
    mix(bin.imageRevision());
    mix(functionsGen_);
    mix(stringsGen_);
    mix(ctx.staticProject().patches.size());
    for (const auto& p : ctx.staticProject().patches) { mix(p.address); mix(p.bytes.size()); }
    mix(bpVAs.size());
    for (uint64_t bp : bpVAs) mix(bp);

    if (sig != minimapCacheSig_) {
        std::vector<uint64_t> fnVAs;
        fnVAs.reserve(functions_.size());
        for (const auto& f : functions_) fnVAs.push_back(f.address);

        std::vector<uint64_t> patchVAs;
        patchVAs.reserve(ctx.staticProject().patches.size());
        for (const auto& p : ctx.staticProject().patches) patchVAs.push_back(p.address);

        std::vector<uint64_t> strVAs;
        const size_t strCap = std::min<size_t>(strings_.size(), 4096);
        strVAs.reserve(strCap);
        for (size_t i = 0; i < strCap; ++i) strVAs.push_back(strings_[i].address);

        minimapCache_ = BuildDisassemblyMinimap(
            bin, fileCursorValid ? fileCursorVA : bin.imageBase(),
            fnVAs, patchVAs, bpVAs, strVAs, 96);
        minimapCacheSig_ = sig;
    } else if (minimapCache_.maxVA > minimapCache_.minVA && fileCursorValid) {
        if (fileCursorVA <= minimapCache_.minVA) minimapCache_.cursorRatio = 0.0f;
        else if (fileCursorVA >= minimapCache_.maxVA) minimapCache_.cursorRatio = 1.0f;
        else minimapCache_.cursorRatio = static_cast<float>(
            static_cast<double>(fileCursorVA - minimapCache_.minVA) /
            static_cast<double>(minimapCache_.maxVA - minimapCache_.minVA));
    }

    if (minimapCache_.bins.empty()) return;

    ImGui::PushID("disasm_minimap");
    const float btnReserve = (bpVAs.empty() ? 0.0f : 76.0f * scale) + 84.0f * scale;
    const float barW = std::max(120.0f * scale, ImGui::GetContentRegionAvail().x - btnReserve);
    const float barH = 14.0f * scale;
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 p1(p0.x + barW, p0.y + barH);

    ImGui::InvisibleButton("##minimap_strip", ImVec2(barW, barH));
    const bool hovered = ImGui::IsItemHovered();
    if (hovered && (ImGui::IsMouseClicked(ImGuiMouseButton_Left) ||
                    (ImGui::IsItemActive() && ImGui::IsMouseDragging(ImGuiMouseButton_Left)))) {
        const float ratio = std::clamp((ImGui::GetIO().MousePos.x - p0.x) / std::max(1.0f, barW), 0.0f, 1.0f);
        const uint64_t targetVA = MinimapRatioToVA(minimapCache_, ratio);
        gotoStatic(ctx, ImageVA{targetVA});
    }

    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(p0, p1, ImGui::GetColorU32(theme::col::panel()), 2.0f * scale);
    const size_t nBins = minimapCache_.bins.size();
    const float binW = barW / static_cast<float>(nBins);
    int hoveredBin = -1;
    if (hovered) {
        hoveredBin = std::clamp(static_cast<int>((ImGui::GetIO().MousePos.x - p0.x) / std::max(0.5f, binW)),
                                0, static_cast<int>(nBins) - 1);
    }

    for (size_t i = 0; i < nBins; ++i) {
        const auto& b = minimapCache_.bins[i];
        const float x0 = p0.x + static_cast<float>(i) * binW;
        const float x1 = p0.x + static_cast<float>(i + 1) * binW;
        ImVec4 baseCol = theme::col::muted();
        if (b.kind == MinimapBinKind::Code) baseCol = theme::col::accent();
        else if (b.kind == MinimapBinKind::ReadOnlyData) baseCol = theme::col::stringText();
        else if (b.kind == MinimapBinKind::WritableData) baseCol = theme::col::jump();
        baseCol.w = b.kind == MinimapBinKind::Unmapped
            ? 0.08f
            : std::clamp(0.18f + 0.45f * b.entropyNormalized, 0.18f, 0.68f);
        dl->AddRectFilled(ImVec2(x0, p0.y + 1.0f), ImVec2(x1, p1.y - 1.0f), ImGui::GetColorU32(baseCol));
        if (b.patchCount > 0) {
            dl->AddRectFilled(ImVec2(x0, p0.y), ImVec2(std::max(x1, x0 + 2.0f * scale), p0.y + 3.5f * scale),
                              ImGui::GetColorU32(theme::col::warn()));
        }
        if (b.breakpointCount > 0) {
            dl->AddRectFilled(ImVec2(x0, p1.y - 3.5f * scale), ImVec2(std::max(x1, x0 + 2.0f * scale), p1.y),
                              ImGui::GetColorU32(theme::col::bad()));
        }
    }

    const float curX = p0.x + std::clamp(minimapCache_.cursorRatio, 0.0f, 1.0f) * barW;
    dl->AddLine(ImVec2(curX, p0.y), ImVec2(curX, p1.y), ImGui::GetColorU32(ImGuiCol_Text), 2.0f * scale);
    dl->AddRect(p0, p1, ImGui::GetColorU32(theme::col::lineSoft()), 2.0f * scale);

    if (hoveredBin >= 0) {
        const auto& b = minimapCache_.bins[static_cast<size_t>(hoveredBin)];
        ImGui::BeginTooltip();
        ImGui::Text("0x%llX .. 0x%llX  %s",
                    static_cast<unsigned long long>(b.startVA),
                    static_cast<unsigned long long>(b.endVA),
                    b.sectionName.empty() ? "(unmapped)" : b.sectionName.c_str());
        ImGui::TextDisabled("Entropy %.2f b/B  |  %u fn  |  %u patches  |  %u BPs",
                            b.entropyNormalized * 8.0f, b.functionCount, b.patchCount, b.breakpointCount);
        ImGui::EndTooltip();
    }

    if (!bpVAs.empty()) {
        ImGui::SameLine(0, 6.0f * scale);
        if (ImGui::SmallButton("[BP")) {
            uint64_t next = 0;
            if (CycleBreakpointVA(bpVAs, fileCursorValid ? fileCursorVA : 0, -1, next))
                gotoStatic(ctx, ImageVA{next});
        }
        ui::ItemTooltip("Jump to previous breakpoint.");
        ImGui::SameLine(0, 3.0f * scale);
        if (ImGui::SmallButton("BP]")) {
            uint64_t next = 0;
            if (CycleBreakpointVA(bpVAs, fileCursorValid ? fileCursorVA : 0, +1, next))
                gotoStatic(ctx, ImageVA{next});
        }
        ui::ItemTooltip("Jump to next breakpoint.");
    }

    ImGui::SameLine(0, 6.0f * scale);
    if (ImGui::SmallButton(splitCfgOpen_ ? "Close CFG" : "Split CFG")) {
        splitCfgOpen_ = !splitCfgOpen_;
    }
    ui::ItemTooltip("Toggle side-by-side interactive Control-Flow Graph next to this view.");
    ImGui::PopID();
}

void BinaryViewTab::renderCfgCanvas(AppContext& ctx, bool embeddedSplit) {
    if (!ctx.staticBinary().loaded() || !ctx.staticDisassembler()) {
        ImGui::TextDisabled("Load a binary to view the control-flow graph.");
        return;
    }

    bool fileCursorValid = cursorLive_ ? staticCursorValid_ : cursorValid_;
    uint64_t fileCursorVA = cursorLive_ ? staticCursorVA_ : cursorVA_;
    uint64_t va = fileCursorVA;
    const Func* function = fileCursorValid ? funcContaining(fileCursorVA) : nullptr;
    std::vector<CFGCodeChunk> chunks;
    if (function) {
        va = function->address;
        chunks = buildFunctionCfgChunks(ctx.staticBinary(), function->address,
                                        function->size, function->chunks);
    } else {
        if (fileCursorValid) {
            for (const BasicBlock& block : cfgCache_.blocks) {
                const bool containsCursor = std::any_of(block.insns.begin(), block.insns.end(),
                    [&](const Instruction& in) { return in.address == fileCursorVA; });
                if (containsCursor) { va = cfgCache_.funcStart; break; }
            }
        }
        size_t size = 0;
        const uint8_t* p = cfgCodeWindow(ctx, va, fileCursorValid, size);
        if (!fileCursorValid && p) {
            fileCursorVA = va;
            fileCursorValid = true;
            if (cursorLive_) {
                staticCursorVA_ = va;
                staticCursorValid_ = true;
            } else {
                setStaticCursor(ImageVA{va});
            }
        }
        if (!p) { ImGui::TextDisabled("Cursor address is not mapped to code."); return; }
        chunks.push_back({p, std::min<size_t>(size, 8192), va});
    }

    uint64_t cfgSig = 1469598103934665603ull;
    auto cfgMix = [&cfgSig](uint64_t x) { cfgSig = (cfgSig ^ x) * 1099511628211ull; };
    cfgMix(va);
    cfgMix(static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ctx.staticDisassembler())));
    cfgMix(AnalysisIsaSignature(ctx.staticDecoderConfig()));
    cfgMix(ctx.staticBinary().imageRevision());
    cfgMix(functionsGen_);
    for (const CFGCodeChunk& chunk : chunks) {
        cfgMix(chunk.va);
        cfgMix(chunk.size);
    }
    if (cfgSig != cfgCacheSig_) {
        if (cfgCache_.funcStart != va) {
            cfgView_.zoom = 1.0f;
            cfgFoldedBlocks_.clear();
        }
        auto jt = [this, &ctx](const Instruction& in) { return resolveJumpTable(ctx, in); };
        cfgCache_ = BuildCFG(chunks, *ctx.staticDisassembler(), 1500, jt,
                             [&](uint64_t target) { return isNoreturnTarget(ctx, target); },
                             [&ctx](const Instruction& in, uint64_t& target) {
                                 return ctx.staticBinary().resolveInstructionTarget(in, target);
                             });
        cfgCacheSig_ = cfgSig;
        cfgDrag_.clear();
        cfgDragBlock_ = -1;
        cfgPanActive_ = false;
        cfgViewNeedsCenter_ = true;
        cfgVisualSig_ = ~0ull;
    }

    const ControlFlowGraph& g = cfgCache_;
    const float scale = theme::UiScale();

    if (!embeddedSplit) {
        std::string fn = showNames_ ? symbolFor(ctx, va) : std::string();
        if (fn.empty() || fn.find("+0x") != std::string::npos) {
            char b[32];
            std::snprintf(b, sizeof(b), "sub_%llX", static_cast<unsigned long long>(va));
            fn = b;
        }
        char graphDetail[128];
        std::snprintf(graphDetail, sizeof(graphDetail), "FILE 0x%llX / %zu blocks / %u loop back-edges",
                      static_cast<unsigned long long>(va), g.blocks.size(), cfgVisualModel_.loopBackEdgeCount);
        ui::PanelHeader(fn.c_str(), graphDetail);
    }

    if (!g.complete || (function && function->ownershipTruncated)) {
        ImGui::TextColored(theme::col::warn(), "CFG is incomplete: %s%s",
                           g.incompleteReason.empty() ? "partial function ownership" : g.incompleteReason.c_str(),
                           function && function->ownershipTruncated ? " (ownership discovery truncated)" : "");
    }
    if (g.blocks.empty()) {
        ImGui::TextDisabled("No decoded blocks at this address. Select a code instruction in Assembly.");
        return;
    }

    // Representation switcher: Assembly | SSA IR | Python
    ImGui::PushID(embeddedSplit ? "cfg_split_bar" : "cfg_main_bar");
    const bool canLift = ArchSupportsDecompiler(ctx.staticArch());
    if (!canLift && cfgDisplayMode_ != CfgBlockDisplayMode::Assembly)
        cfgDisplayMode_ = CfgBlockDisplayMode::Assembly;

    for (int m = 0; m < 3; ++m) {
        const auto mode = static_cast<CfgBlockDisplayMode>(m);
        if (m > 0) ImGui::SameLine(0, 3.0f * scale);
        const bool disabled = (m > 0 && !canLift);
        ImGui::BeginDisabled(disabled);
        const bool active = cfgDisplayMode_ == mode;
        if (active) ImGui::PushStyleColor(ImGuiCol_Button, theme::col::accent());
        if (ImGui::SmallButton(CfgBlockDisplayModeName(mode))) {
            cfgDisplayMode_ = mode;
            cfgVisualSig_ = ~0ull;
            cfgViewNeedsCenter_ = true;
        }
        if (active) ImGui::PopStyleColor();
        ImGui::EndDisabled();
    }

    ui::SameLineIfFits(150.0f * scale);
    ImGui::SetNextItemWidth(std::min(150.0f * scale, std::max(80.0f * scale, ImGui::GetContentRegionAvail().x * 0.28f)));
    if (ImGui::InputTextWithHint("##cfg_search", "Search blocks...", cfgSearchBuf_, sizeof(cfgSearchBuf_))) {
        cfgVisualSig_ = ~0ull;
    }
    if (cfgSearchBuf_[0] != '\0') {
        ImGui::SameLine(0, 4.0f * scale);
        ImGui::TextDisabled("%u match", cfgVisualModel_.searchMatchBlockCount);
    }

    ui::SameLineIfFits(240.0f * scale);
    const bool fitView = ImGui::SmallButton("Fit");
    ImGui::SameLine(0, 3.0f * scale);
    const bool resetZoom = ImGui::SmallButton("100%");
    ImGui::SameLine(0, 3.0f * scale);
    const bool centerCursor = ImGui::SmallButton("Center");
    ImGui::SameLine(0, 3.0f * scale);
    if (ImGui::SmallButton("Auto-Layout")) {
        cfgDrag_.clear();
        cfgVisualSig_ = ~0ull;
        cfgViewNeedsCenter_ = true;
    }
    ImGui::SameLine(0, 3.0f * scale);
    if (ImGui::SmallButton(cfgFoldedBlocks_.size() == g.blocks.size() ? "Expand All" : "Fold All")) {
        if (cfgFoldedBlocks_.size() == g.blocks.size()) cfgFoldedBlocks_.clear();
        else for (const auto& b : g.blocks) cfgFoldedBlocks_.insert(b.start);
        cfgVisualSig_ = ~0ull;
    }
    if (emuHasResult_ || prereqSnippetResult_.ok) {
        ImGui::SameLine(0, 6.0f * scale);
        if (ImGui::Checkbox("Emu Path", &cfgOverlayEmulator_)) cfgVisualSig_ = ~0ull;
        ui::ItemTooltip("Highlight basic blocks and edges traversed by the Snippet Emulator.");
    }
    if (embeddedSplit) {
        ImGui::SameLine(0, 6.0f * scale);
        if (ImGui::SmallButton("Close")) splitCfgOpen_ = false;
    } else {
        ImGui::SameLine(0, 6.0f * scale);
        ImGui::TextDisabled("%.0f%%", cfgView_.zoom * 100.0f);
    }
    ImGui::PopID();

    // Prepare decompiler/SSA IR inputs when needed for SSA IR or Python block modes.
    const DecompResult* cDecompPtr = nullptr;
    const DecompResult* pyDecompPtr = nullptr;
    const DecompileIRFunction* irPtr = nullptr;
    if (canLift && cfgDisplayMode_ != CfgBlockDisplayMode::Assembly) {
        const auto currentDecomp = staticDecompile_.current();
        if (currentDecomp && staticDecompile_.state() == StaticDecompileState::Ready &&
            currentDecomp->scope.function == va) {
            cDecompPtr = &currentDecomp->result;
            irPtr = currentDecomp->result.normalizedIR.get();
            if (cfgFallbackSig_ != cfgCacheSig_ || cfgFallbackPy_.text.empty()) {
                cfgFallbackPy_ = DecompileToPython(currentDecomp->result, {pseudoEvidence_});
                if (!irPtr) {
                    DecompileTarget tgt{ctx.staticArch(), DecompileABI::Auto};
                    cfgFallbackIr_ = BuildNormalizedDecompilerIR(g, tgt);
                }
                cfgFallbackSig_ = cfgCacheSig_;
            }
            pyDecompPtr = &cfgFallbackPy_;
            if (!irPtr) irPtr = &cfgFallbackIr_;
        } else {
            if (cfgFallbackSig_ != cfgCacheSig_) {
                DecompileOptions opt;
                opt.target = {ctx.staticArch(), DecompileABI::Auto};
                opt.nameFor = [&](uint64_t addr) { return showNames_ ? symbolFor(ctx, addr) : std::string{}; };
                cfgFallbackC_ = DecompileWithMap(g, opt);
                cfgFallbackPy_ = DecompileToPython(cfgFallbackC_, {pseudoEvidence_});
                if (cfgFallbackC_.normalizedIR) cfgFallbackIr_ = *cfgFallbackC_.normalizedIR;
                else cfgFallbackIr_ = BuildNormalizedDecompilerIR(g, opt.target);
                cfgFallbackSig_ = cfgCacheSig_;
            }
            cDecompPtr = &cfgFallbackC_;
            pyDecompPtr = &cfgFallbackPy_;
            irPtr = &cfgFallbackIr_;
        }
    }

    const SnippetEmulatorResult* activeEmu = nullptr;
    if (cfgOverlayEmulator_) {
        if (emuHasResult_ && emuResult_.ok) activeEmu = &emuResult_;
        else if (prereqSnippetResult_.ok) activeEmu = &prereqSnippetResult_;
    }

    ui::PushMono();
    const float lineH = ImGui::GetTextLineHeightWithSpacing() / scale;
    const float charW = ImGui::CalcTextSize("0").x / scale;
    const float hdrH = lineH + 10.0f;

    uint64_t visSig = cfgCacheSig_;
    auto mixVis = [&visSig](uint64_t x) { visSig = (visSig ^ x) * 1099511628211ull; };
    mixVis(static_cast<uint64_t>(cfgDisplayMode_));
    mixVis(fileCursorValid ? fileCursorVA : ~0ull);
    mixVis(cfgFoldedBlocks_.size());
    for (uint64_t bva : cfgFoldedBlocks_) mixVis(bva);
    for (const char* p = cfgSearchBuf_; *p; ++p) mixVis(static_cast<uint8_t>(*p));
    mixVis(activeEmu ? activeEmu->stepsExecuted + (activeEmu->startVA ^ activeEmu->finalVA) : 0ull);
    mixVis(static_cast<uint64_t>(std::lround(charW * 100.0f)));

    if (visSig != cfgVisualSig_) {
        CfgLayoutOptions opts;
        opts.displayMode = cfgDisplayMode_;
        opts.activeCursorVA = fileCursorVA;
        opts.hasActiveCursorVA = fileCursorValid;
        opts.searchQuery = cfgSearchBuf_;
        opts.foldedBlockStartVAs = cfgFoldedBlocks_;
        opts.manualNodeOffsets = cfgDrag_;
        opts.charWidthPx = std::max(5.5f, charW);
        opts.lineHeightPx = std::max(14.0f, lineH);
        opts.headerHeightPx = hdrH;
        cfgVisualModel_ = BuildCfgVisualModel(g, cDecompPtr, pyDecompPtr, irPtr, activeEmu, opts);
        cfgVisualSig_ = visSig;
    }

    const DbgSnapshot& snap = *frameSnap_;
    uint64_t fileRipVA = 0;
    const bool fileRipExact = snap.attached() && exactLiveToStaticVA(ctx, snap.regs.rip, fileRipVA);

    const ui::GraphPoint low{cfgVisualModel_.canvasMinX, cfgVisualModel_.canvasMinY};
    const ui::GraphPoint high{cfgVisualModel_.canvasMaxX, cfgVisualModel_.canvasMaxY};
    const size_t selectedBlock = cfgVisualModel_.activeBlockIndex;

    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::code());
    ImGui::BeginChild(embeddedSplit ? "cfg_canvas_split" : "cfg_canvas", ImVec2(0, 0), ImGuiChildFlags_Borders,
                      ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    ImGui::PopStyleColor();
    const ImVec2 origin = ImGui::GetCursorScreenPos();
    ImVec2 canvas = ImGui::GetContentRegionAvail();
    canvas.x = std::max(canvas.x, 1.0f);
    canvas.y = std::max(canvas.y, 1.0f);
    const ui::GraphPoint extent{canvas.x / scale, canvas.y / scale};
    const ImVec2 canvasEnd{origin.x + canvas.x, origin.y + canvas.y};

    // Reserve minimap hit rect in bottom-right corner so clicking inside minimap pans instead of selecting blocks.
    const float miniW = std::min(156.0f * scale, canvas.x * 0.30f);
    const float miniH = std::min(110.0f * scale, canvas.y * 0.28f);
    const bool showMinimap = canvas.x >= 280.0f * scale && canvas.y >= 200.0f * scale && cfgVisualModel_.nodes.size() > 1;
    const ImVec2 miniP0(canvasEnd.x - miniW - 10.0f * scale, canvasEnd.y - miniH - 10.0f * scale);
    const ImVec2 miniP1(canvasEnd.x - 10.0f * scale, canvasEnd.y - 10.0f * scale);

    ImGui::InvisibleButton("graph_input", canvas,
        ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonMiddle | ImGuiButtonFlags_MouseButtonRight);
    const bool canvasHovered = ImGui::IsItemHovered();
    const bool canvasActive = ImGui::IsItemActive();
    ImGuiIO& gio = ImGui::GetIO();
    const bool mouseInMinimap = showMinimap &&
        gio.MousePos.x >= miniP0.x && gio.MousePos.x <= miniP1.x &&
        gio.MousePos.y >= miniP0.y && gio.MousePos.y <= miniP1.y;
    const ui::GraphPoint mouse{(gio.MousePos.x - origin.x) / scale,
                                (gio.MousePos.y - origin.y) / scale};

    auto centerSelection = [&]() {
        const size_t b = selectedBlock != SIZE_MAX && selectedBlock < cfgVisualModel_.nodes.size() ? selectedBlock : 0;
        if (b >= cfgVisualModel_.nodes.size()) return;
        const auto& n = cfgVisualModel_.nodes[b];
        cfgView_.center({n.x + n.width * 0.5f, n.y + n.height * 0.5f}, extent);
    };

    const bool selectionChanged = fileCursorValid && (!cfgViewCursorValid_ || cfgViewCursor_ != fileCursorVA);
    if (resetZoom) cfgView_.zoomAt(1.0f, {extent.x * 0.5f, extent.y * 0.5f});
    if (cfgViewNeedsCenter_ || centerCursor) centerSelection();
    else if (selectionChanged && selectedBlock < cfgVisualModel_.nodes.size()) {
        const auto& n = cfgVisualModel_.nodes[selectedBlock];
        const ui::GraphPoint p = cfgView_.project({n.x + n.width * 0.5f, n.y + hdrH});
        if (p.x < 0 || p.x > extent.x || p.y < 0 || p.y > extent.y) centerSelection();
    }
    if (fitView) cfgView_.fit(low, high, extent);
    cfgViewNeedsCenter_ = false;

    if (canvasHovered && gio.MouseWheel != 0.0f) {
        if (!gio.KeyShift && !gio.KeyAlt) {
            // Smooth cursor-anchored wheel zoom (Ctrl+Wheel or direct Wheel)
            cfgView_.zoomAt(cfgView_.zoom * std::pow(1.16f, gio.MouseWheel), mouse);
        } else if (gio.KeyShift) {
            cfgView_.pan.x += gio.MouseWheel * 48.0f;
        }
    }
    if (canvasHovered && gio.MouseWheelH != 0.0f) {
        cfgView_.pan.x += gio.MouseWheelH * 48.0f;
    }

    // Minimap click/drag pan
    if (canvasHovered && mouseInMinimap &&
        (ImGui::IsMouseClicked(ImGuiMouseButton_Left) ||
         (canvasActive && ImGui::IsMouseDragging(ImGuiMouseButton_Left) && cfgDragBlock_ < 0 && !cfgPanActive_))) {
        const float worldW = std::max(1.0f, high.x - low.x);
        const float worldH = std::max(1.0f, high.y - low.y);
        const float rx = std::clamp((gio.MousePos.x - miniP0.x) / std::max(1.0f, miniW), 0.0f, 1.0f);
        const float ry = std::clamp((gio.MousePos.y - miniP0.y) / std::max(1.0f, miniH), 0.0f, 1.0f);
        cfgView_.center({low.x + rx * worldW, low.y + ry * worldH}, extent);
    }

    const ui::GraphPoint worldMouse = cfgView_.unproject(mouse);
    size_t hoveredBlock = SIZE_MAX;
    std::optional<size_t> hoveredRow;
    bool hoveredFoldToggle = false;

    if (canvasHovered && !mouseInMinimap) {
        for (size_t i = cfgVisualModel_.nodes.size(); i-- > 0;) {
            const auto& n = cfgVisualModel_.nodes[i];
            if (worldMouse.x < n.x || worldMouse.x >= n.x + n.width ||
                worldMouse.y < n.y || worldMouse.y >= n.y + n.height) continue;
            hoveredBlock = i;
            if (worldMouse.y < n.y + hdrH && worldMouse.x >= n.x + n.width - 28.0f) {
                hoveredFoldToggle = true;
            } else if (!n.isFolded) {
                const auto& modeLines = n.linesForMode(cfgDisplayMode_);
                hoveredRow = ui::GraphInstructionRow(worldMouse.y, n.y + hdrH + 4.0f, lineH, modeLines.size());
            }
            break;
        }
    }

    auto selectAddress = [&](uint64_t address, bool openInAssembly) {
        if (!embeddedSplit) {
            if (openInAssembly) mainView_ = 0;
            else if (mainView_ == 4) mainView_ = 3;
        }
        gotoStatic(ctx, ImageVA{address});
        fileCursorVA = address;
        fileCursorValid = true;
    };

    if (canvasHovered && !mouseInMinimap && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
        if (hoveredBlock != SIZE_MAX && hoveredFoldToggle) {
            const uint64_t bva = cfgVisualModel_.nodes[hoveredBlock].startVA;
            if (!cfgFoldedBlocks_.erase(bva)) cfgFoldedBlocks_.insert(bva);
            cfgVisualSig_ = ~0ull;
            cfgPanActive_ = false;
            cfgDragBlock_ = -1;
        } else {
            cfgPanActive_ = hoveredBlock == SIZE_MAX;
            cfgDragBlock_ = (hoveredBlock != SIZE_MAX && worldMouse.y < cfgVisualModel_.nodes[hoveredBlock].y + hdrH)
                ? static_cast<int>(hoveredBlock) : -1;
            if (hoveredBlock != SIZE_MAX && hoveredRow) {
                const auto& modeLines = cfgVisualModel_.nodes[hoveredBlock].linesForMode(cfgDisplayMode_);
                if (*hoveredRow < modeLines.size() && modeLines[*hoveredRow].vaValid) {
                    selectAddress(modeLines[*hoveredRow].va, ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left));
                }
            } else if (cfgDragBlock_ >= 0) {
                selectAddress(cfgVisualModel_.nodes[hoveredBlock].startVA, false);
            }
        }
    }

    if (canvasActive && cfgDragBlock_ >= 0 && ImGui::IsMouseDragging(ImGuiMouseButton_Left)) {
        const size_t i = static_cast<size_t>(cfgDragBlock_);
        if (i < cfgVisualModel_.nodes.size()) {
            const float dx = gio.MouseDelta.x / (scale * cfgView_.zoom);
            const float dy = gio.MouseDelta.y / (scale * cfgView_.zoom);
            auto& node = cfgVisualModel_.nodes[i];
            auto& offset = cfgDrag_[node.startVA];
            offset.first += dx;
            offset.second += dy;
            node.x += dx;
            node.y += dy;
            RecomputeCfgEdgesAndBounds(cfgVisualModel_);
            ImGui::SetMouseCursor(ImGuiMouseCursor_ResizeAll);
        }
    }

    if (canvasActive && !mouseInMinimap &&
        ((cfgPanActive_ && ImGui::IsMouseDragging(ImGuiMouseButton_Left)) ||
         ImGui::IsMouseDragging(ImGuiMouseButton_Middle))) {
        cfgView_.pan.x += gio.MouseDelta.x / scale;
        cfgView_.pan.y += gio.MouseDelta.y / scale;
        ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    }
    if (!ImGui::IsMouseDown(ImGuiMouseButton_Left)) {
        cfgDragBlock_ = -1;
        cfgPanActive_ = false;
    }

    if (canvasHovered && !mouseInMinimap && ImGui::IsMouseClicked(ImGuiMouseButton_Right)) {
        if (hoveredBlock != SIZE_MAX && hoveredRow) {
            const auto& modeLines = cfgVisualModel_.nodes[hoveredBlock].linesForMode(cfgDisplayMode_);
            if (*hoveredRow < modeLines.size() && modeLines[*hoveredRow].vaValid)
                selectAddress(modeLines[*hoveredRow].va, false);
        } else if (hoveredBlock != SIZE_MAX) {
            selectAddress(cfgVisualModel_.nodes[hoveredBlock].startVA, false);
        }
        ImGui::OpenPopup("graph_actions");
    }
    if (ImGui::BeginPopup("graph_actions")) {
        ImGui::BeginDisabled(!fileCursorValid);
        if (ImGui::MenuItem("Open selection in Assembly")) selectAddress(fileCursorVA, true);
        if (ImGui::MenuItem("References to selection")) startXrefSearch(ctx, fileCursorVA, false);
        if (ImGui::MenuItem("Emulate from selection")) {
            emuInitRegs_.rip = fileCursorVA;
            mainView_ = 8;
        }
        const bool selectedInstructionStart = fileCursorValid &&
            std::any_of(g.blocks.begin(), g.blocks.end(), [&](const auto& block) {
                return std::any_of(block.insns.begin(), block.insns.end(),
                    [&](const Instruction& in) { return in.address == fileCursorVA; });
            });
        renderContextActionMenu(ctx, contextActionTarget(ctx, fileCursorVA, false,
            fileCursorValid, selectedInstructionStart));
        if (ImGui::MenuItem("Copy selected address")) {
            char address[32];
            std::snprintf(address, sizeof(address), "0x%llX", static_cast<unsigned long long>(fileCursorVA));
            ImGui::SetClipboardText(address);
        }
        ImGui::EndDisabled();
        ImGui::Separator();
        if (ImGui::MenuItem("Fit graph")) cfgView_.fit(low, high, extent);
        if (ImGui::MenuItem("Center selection")) centerSelection();
        if (ImGui::MenuItem("Reset manual block positions")) {
            cfgDrag_.clear();
            cfgVisualSig_ = ~0ull;
            cfgViewNeedsCenter_ = true;
        }
        ImGui::EndPopup();
    }

    cfgViewCursor_ = fileCursorVA;
    cfgViewCursorValid_ = fileCursorValid;

    auto screen = [&](float x, float y) {
        const ui::GraphPoint p = cfgView_.project({x, y});
        return ImVec2(origin.x + p.x * scale, origin.y + p.y * scale);
    };
    auto color = [](ImVec4 c, float alpha = 1.0f) {
        c.w *= alpha;
        return ImGui::GetColorU32(c);
    };

    const float z = cfgView_.zoom * scale;
    const float marker = std::clamp(5.2f * z, 2.2f * scale, 7.5f * scale);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float pulse = cfgSlowPulse();
    dl->PushClipRect(origin, canvasEnd, true);

    // 1. Draw orthogonal & spline edges with True / False / Loop / Emulated polarity
    for (const auto& edge : cfgVisualModel_.edges) {
        if (edge.waypoints.size() < 2) continue;
        ImVec4 edgeVec = theme::col::jump();
        switch (edge.polarity) {
        case CfgEdgePolarity::TrueBranch:       edgeVec = theme::col::good(); break;
        case CfgEdgePolarity::FalseFallthrough: edgeVec = theme::col::bad(); break;
        case CfgEdgePolarity::SwitchCase:       edgeVec = theme::col::branch(); break;
        case CfgEdgePolarity::LoopBackEdge:     edgeVec = theme::col::warn(); break;
        case CfgEdgePolarity::Unconditional:
        default:                                edgeVec = theme::col::jump(); break;
        }
        const float width = (edge.traversedByEmulator ? 2.8f : edge.isBackEdge ? 2.2f : 1.7f) * scale;
        const ImU32 colr = color(edgeVec, edge.traversedByEmulator ? 0.98f : 0.80f);

        if (edge.waypoints.size() == 4 && !edge.isBackEdge) {
            const ImVec2 p0 = screen(edge.waypoints[0].x, edge.waypoints[0].y);
            const ImVec2 p1 = screen(edge.waypoints[1].x, edge.waypoints[1].y);
            const ImVec2 p2 = screen(edge.waypoints[2].x, edge.waypoints[2].y);
            const ImVec2 p3 = screen(edge.waypoints[3].x, edge.waypoints[3].y);
            if (edge.polarity == CfgEdgePolarity::SwitchCase) {
                dl->AddLine(p0, p1, colr, width);
                dl->AddLine(p1, p2, colr, width);
                dl->AddLine(p2, p3, colr, width);
            } else {
                dl->AddBezierCubic(p0, p1, p2, p3, colr, width);
            }
            dl->AddTriangleFilled(ImVec2(p3.x - marker, p3.y - marker * 1.8f),
                                  ImVec2(p3.x + marker, p3.y - marker * 1.8f), p3, colr);
            if (cfgView_.zoom >= 0.45f && !edge.label.empty()) {
                const ImVec2 mid((p1.x + p2.x) * 0.5f + 4.0f * scale, (p1.y + p2.y) * 0.5f - 6.0f * scale);
                dl->AddText(mid, colr, edge.label.c_str());
            }
        } else {
            // Multi-segment orthogonal loop back-edge routing
            for (size_t k = 0; k + 1 < edge.waypoints.size(); ++k) {
                const ImVec2 a = screen(edge.waypoints[k].x, edge.waypoints[k].y);
                const ImVec2 b = screen(edge.waypoints[k + 1].x, edge.waypoints[k + 1].y);
                dl->AddLine(a, b, colr, width);
            }
            const ImVec2 tip = screen(edge.waypoints.back().x, edge.waypoints.back().y);
            dl->AddTriangleFilled(ImVec2(tip.x - marker, tip.y - marker * 1.8f),
                                  ImVec2(tip.x + marker, tip.y - marker * 1.8f), tip, colr);
            if (cfgView_.zoom >= 0.45f && !edge.label.empty() && edge.waypoints.size() >= 3) {
                const ImVec2 lbl = screen(edge.waypoints[2].x + 4.0f, (edge.waypoints[1].y + edge.waypoints[2].y) * 0.5f);
                dl->AddText(lbl, colr, edge.label.c_str());
            }
        }
    }

    // 2. Draw basic-block cards
    const float pad = 9.0f;
    for (size_t i = 0; i < cfgVisualModel_.nodes.size(); ++i) {
        const auto& node = cfgVisualModel_.nodes[i];
        const ImVec2 a = screen(node.x, node.y);
        const ImVec2 c = screen(node.x + node.width, node.y + node.height);
        if (c.x < origin.x || a.x > canvasEnd.x || c.y < origin.y || a.y > canvasEnd.y) continue;

        const bool hasRip = fileRipExact && fileRipVA >= node.startVA && fileRipVA < node.endVA;
        const bool isCur = node.containsActiveCursor;
        const bool traced = traceGraphBlockExecuted(node.startVA, node.endVA) || node.visitedByEmulator;
        const ImVec4 role = node.isLoopHeader ? theme::col::warn()
                          : node.isReturn ? theme::col::bad()
                          : node.isEntry ? theme::col::good()
                          : theme::col::accent();
        const float rounding = std::min(6.0f * z, 6.0f * scale);

        dl->AddRectFilled(a, c, color(theme::col::panel()), rounding);
        if (traced) dl->AddRectFilled(a, c, color(theme::col::good(), 0.12f), rounding);
        if (node.matchesSearch) dl->AddRectFilled(a, c, color(theme::col::warn(), 0.14f), rounding);
        dl->AddRectFilled(a, ImVec2(c.x, a.y + hdrH * z), color(role, 0.18f), rounding, ImDrawFlags_RoundCornersTop);

        const ImU32 border = color(hasRip ? theme::col::good()
            : node.matchesSearch ? theme::col::warn()
            : isCur ? theme::col::accent()
            : traced ? theme::col::good()
            : node.isReturn ? theme::col::bad()
            : theme::col::line());
        if (hasRip) {
            dl->AddRect(ImVec2(a.x - 2.0f * scale, a.y - 2.0f * scale),
                        ImVec2(c.x + 2.0f * scale, c.y + 2.0f * scale),
                        color(theme::col::good(), 0.25f + 0.35f * pulse), rounding, 0, 2.8f * scale);
        }
        dl->AddRect(a, c, border, rounding, 0, (hasRip || isCur || node.matchesSearch ? 2.0f : 1.0f) * scale);

        if (cfgView_.zoom < 0.28f) continue;

        const float fontSize = ImGui::GetFontSize() * cfgView_.zoom;
        std::string headerText = node.title;
        if (!node.badge.empty()) headerText += "  [" + node.badge + "]";
        if (node.visitedByEmulator) headerText += "  x" + std::to_string(node.emulatorVisitCount);
        dl->AddText(ImGui::GetFont(), fontSize, ImVec2(a.x + pad * z, a.y + 4.0f * z), color(role), headerText.c_str());

        const char* foldGlyph = node.isFolded ? "[+]" : "[-]";
        dl->AddText(ImGui::GetFont(), fontSize, ImVec2(c.x - 26.0f * z, a.y + 4.0f * z),
                    color(theme::col::muted()), foldGlyph);

        if (node.isFolded) continue;

        const auto& lines = node.linesForMode(cfgDisplayMode_);
        for (size_t r = 0; r < lines.size(); ++r) {
            const auto& ln = lines[r];
            const float ty = a.y + (hdrH + 3.0f + static_cast<float>(r) * lineH) * z;
            if (ty + lineH * z < origin.y || ty > canvasEnd.y) continue;
            const bool atRip = fileRipExact && ln.vaValid && fileRipVA == ln.va;
            const bool selected = fileCursorValid && ln.vaValid && fileCursorVA == ln.va;
            const bool rowHover = hoveredBlock == i && hoveredRow && *hoveredRow == r;
            if (atRip || selected || rowHover || ln.isEmulatedStep) {
                const ImVec4 bg = atRip || ln.isEmulatedStep ? theme::col::good() : theme::col::accent();
                dl->AddRectFilled(ImVec2(a.x + 2.0f * z, ty), ImVec2(c.x - 2.0f * z, ty + lineH * z),
                                  color(bg, selected ? 0.26f : 0.13f), 2.0f * z);
            }
            if (selected) {
                dl->AddLine(ImVec2(a.x + 3.0f * z, ty), ImVec2(a.x + 3.0f * z, ty + lineH * z),
                            color(theme::col::accent()), 2.0f * scale);
            }
            std::string fullRow = ln.addressLabel.empty() ? ln.text : (ln.addressLabel + "  " + ln.text);
            const ImU32 tc = atRip ? color(theme::col::good())
                           : ln.isBranchOrTerminator ? color(theme::col::branch())
                           : ImGui::GetColorU32(ImGuiCol_Text);
            dl->AddText(ImGui::GetFont(), fontSize, ImVec2(a.x + pad * z, ty), tc, fullRow.c_str());
        }
    }

    // 3. Draw bottom-right interactive Graph Minimap
    if (showMinimap) {
        dl->AddRectFilled(miniP0, miniP1, color(theme::col::panel(), 0.92f), 4.0f * scale);
        dl->AddRect(miniP0, miniP1, color(theme::col::line()), 4.0f * scale);
        const float worldW = std::max(1.0f, high.x - low.x);
        const float worldH = std::max(1.0f, high.y - low.y);
        const float padM = 6.0f * scale;
        const float drawW = std::max(1.0f, miniW - padM * 2.0f);
        const float drawH = std::max(1.0f, miniH - padM * 2.0f);
        auto toMini = [&](float wx, float wy) {
            return ImVec2(miniP0.x + padM + ((wx - low.x) / worldW) * drawW,
                          miniP0.y + padM + ((wy - low.y) / worldH) * drawH);
        };
        for (const auto& n : cfgVisualModel_.nodes) {
            const ImVec2 m0 = toMini(n.x, n.y);
            const ImVec2 m1 = toMini(n.x + n.width, n.y + n.height);
            const ImVec4 nc = n.containsActiveCursor ? theme::col::accent()
                            : n.visitedByEmulator ? theme::col::good()
                            : n.isLoopHeader ? theme::col::warn()
                            : theme::col::muted();
            dl->AddRectFilled(m0, ImVec2(std::max(m1.x, m0.x + 2.0f), std::max(m1.y, m0.y + 2.0f)),
                              color(nc, n.containsActiveCursor ? 0.95f : 0.60f));
        }
        const ui::GraphPoint v0 = cfgView_.unproject({0.0f, 0.0f});
        const ui::GraphPoint v1 = cfgView_.unproject(extent);
        ImVec2 vp0 = toMini(v0.x, v0.y);
        ImVec2 vp1 = toMini(v1.x, v1.y);
        vp0.x = std::clamp(vp0.x, miniP0.x, miniP1.x);
        vp0.y = std::clamp(vp0.y, miniP0.y, miniP1.y);
        vp1.x = std::clamp(vp1.x, miniP0.x, miniP1.x);
        vp1.y = std::clamp(vp1.y, miniP0.y, miniP1.y);
        dl->AddRect(vp0, vp1, color(theme::col::accent(), 0.95f), 2.0f, 0, 1.5f * scale);
    }

    dl->PopClipRect();

    if (canvasHovered && !mouseInMinimap && hoveredBlock != SIZE_MAX && hoveredRow &&
        !ImGui::IsMouseDown(ImGuiMouseButton_Left) && !ImGui::IsMouseDown(ImGuiMouseButton_Middle)) {
        const auto& modeLines = cfgVisualModel_.nodes[hoveredBlock].linesForMode(cfgDisplayMode_);
        if (*hoveredRow < modeLines.size()) {
            ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            const auto& ln = modeLines[*hoveredRow];
            ImGui::BeginTooltip();
            if (ln.vaValid) ImGui::Text("FILE 0x%llX", static_cast<unsigned long long>(ln.va));
            ImGui::TextUnformatted(ln.text.c_str());
            if (ln.isEmulatedStep) ImGui::TextColored(theme::col::good(), "Executed %ux in Snippet Emulator", ln.emulatedHitCount);
            ImGui::EndTooltip();
        }
    }

    ui::PopMono();
    ImGui::EndChild();
}

} // namespace ds
