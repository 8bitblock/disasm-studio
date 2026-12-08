#include "BinaryViewTab.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "../Core/InstructionBytePattern.h"
#include "../Core/InstructionReference.h"
#include "imgui.h"
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <system_error>

namespace ds {
namespace {
std::filesystem::path utf8Path(const std::string& text) {
    return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(text.data()), text.size()));
}

std::string resolveTraceStringBytes(const uint8_t* buf, size_t n) {
    auto appendEscaped = [](std::string& out, uint8_t ch) {
        if (ch == '\n') out += "\\n";
        else if (ch == '\r') out += "\\r";
        else if (ch == '\t') out += "\\t";
        else out.push_back(static_cast<char>(ch));
    };
    auto isAllowed = [](uint8_t ch) {
        return (ch >= 32 && ch < 127) || ch == '\t' || ch == '\n' || ch == '\r';
    };

    size_t a = 0, aPrint = 0;
    while (a < n && isAllowed(buf[a])) {
        if (buf[a] >= 32 && buf[a] < 127) ++aPrint;
        ++a;
    }
    if (aPrint >= 3 && (a == n || buf[a] == 0)) {
        std::string s;
        s.reserve(a + 4);
        for (size_t k = 0; k < a; ++k) appendEscaped(s, buf[k]);
        return s;
    }

    size_t u = 0, uPrint = 0;
    while (u * 2 + 1 < n && isAllowed(buf[u * 2]) && buf[u * 2 + 1] == 0) {
        if (buf[u * 2] >= 32 && buf[u * 2] < 127) ++uPrint;
        ++u;
    }
    if (uPrint >= 3 &&
        (u * 2 + 1 >= n || (u * 2 + 1 < n && buf[u * 2] == 0 && buf[u * 2 + 1] == 0) || u >= 8)) {
        std::string s;
        s.reserve(u + 4);
        for (size_t k = 0; k < u; ++k) appendEscaped(s, buf[k * 2]);
        return s;
    }
    return {};
}

std::string resolveInstructionStringHint(const BinaryFile& bin, const Instruction& in, bool& viaPtrOut) {
    viaPtrOut = false;
    if (!bin.loaded() || !in.length) return {};
    uint64_t ref = 0;
    const bool hasDataRef = TryGetInstrDataRef(in, ref);
    const bool hasRef = hasDataRef || TryGetInstrImmRef(in, ref);
    if (!hasRef) return {};

    size_t av = 0;
    const uint8_t* pp = bin.ptrFromVA(ref, av);
    if (!pp || av == 0) return {};
    std::string direct = resolveTraceStringBytes(pp, std::min<size_t>(av, 128));
    if (!direct.empty()) return direct;

    if (!hasDataRef || in.mnemonic == "lea") return {};
    for (const auto& sec : bin.sections()) {
        const uint64_t lo = bin.imageBase() + sec.virtualAddress;
        const uint64_t span = std::max<uint64_t>(sec.virtualSize, sec.rawSize);
        if (span > 0 && ref >= lo && ref - lo < span && sec.executable) return {};
    }
    const size_t ptrWidth = bin.is64Bit() ? 8u : 4u;
    if (av < ptrWidth) return {};
    uint64_t targetVa = 0;
    if (bin.bigEndian()) {
        for (size_t i = 0; i < ptrWidth; ++i) targetVa = (targetVa << 8) | static_cast<uint64_t>(pp[i]);
    } else {
        for (size_t i = 0; i < ptrWidth; ++i) targetVa |= (static_cast<uint64_t>(pp[i]) << (i * 8));
    }
    if (targetVa == 0 || targetVa == ref) return {};
    size_t targetAv = 0;
    const uint8_t* targetPtr = bin.ptrFromVA(targetVa, targetAv);
    if (!targetPtr || targetAv == 0) return {};
    std::string indirect = resolveTraceStringBytes(targetPtr, std::min<size_t>(targetAv, 128));
    if (!indirect.empty()) viaPtrOut = true;
    return indirect;
}

std::string formatTraceInstructionWithString(const BinaryFile& bin,
                                             const Instruction& decoded,
                                             const std::string& baseText) {
    bool viaPtr = false;
    std::string preview = resolveInstructionStringHint(bin, decoded, viaPtr);
    if (preview.empty()) return baseText;
    if (preview.size() > 64) {
        preview.resize(64);
        preview += "...";
    }
    return baseText + (viaPtr ? "  ; ptr -> \"" : "  ; \"") + preview + "\"";
}
}

void BinaryViewTab::consumeNativeStringLink(AppContext& ctx) {
    auto& link = ctx.requestedNativeLink;
    if (!link.pending) return;
    if (!link.path.empty()) {
        // A module chosen in Sources: wait for its checked load, then accept
        // only that file and only if the searched bytes are still there.
        if (ctx.binaryLoadPending() || ctx.documentCommandPending()) return;
        std::error_code error;
        const bool opened = ctx.staticBinary().loaded() && !ctx.staticBinary().isMappedImage() &&
            std::filesystem::equivalent(utf8Path(link.path), utf8Path(ctx.staticBinary().path()), error) && !error;
        if (!opened) {
            link = {};
            ui::Toast(ui::ToastKind::Warn, "The native module did not open, so the source string was not located.");
            return;
        }
        link.owner = ctx.staticResultIdentity();
    }
    const auto request = std::move(link);
    link = {};
    if (!SameDocumentResultImage(request.owner, ctx.staticResultIdentity())) {
        ui::Toast(ui::ToastKind::Warn, "Binary View changed after the search. Search the binaries again.");
        return;
    }
    const auto& bytes = ctx.staticBinary().bytes();
    const bool present = !request.expected.empty() && request.fileOffset <= bytes.size() &&
        request.expected.size() <= bytes.size() - request.fileOffset &&
        std::equal(request.expected.begin(), request.expected.end(), bytes.begin() + static_cast<std::ptrdiff_t>(request.fileOffset),
                   [](char a, uint8_t b) { return static_cast<uint8_t>(a) == b; });
    if (!present) {
        ui::Toast(ui::ToastKind::Warn, "The searched string is no longer at that file offset.");
        return;
    }
    uint64_t va = 0;
    if (!ctx.staticBinary().offsetToVA(request.fileOffset, va)) {
        navigateToFileOffset(ctx, FileOffset{request.fileOffset});
        if (request.findUses)
            ui::Toast(ui::ToastKind::Info, "This string is outside the mapped image, so code cannot reference it directly. It is shown in Hex.");
        return;
    }
    // A string is data: keep Hex if it is open, otherwise show the listing.
    if (mainView_ != 0 && mainView_ != 2) mainView_ = 0;
    navigateTo(ds::ImageVA{va});
    if (request.findUses) startXrefSearch(ctx, va, false);
}
bool BinaryViewTab::stringTraceCurrent(AppContext& ctx) const {
    if (!ctx.staticBinary().loaded() || functionsDirty_ || patchRefresh_.pending() ||
        stringTrace_.imageSerial != investigationImageSerial_ ||
        stringTrace_.imageRevision != ctx.staticBinary().imageRevision() ||
        stringTrace_.epoch != ctx.staticAnalysis().epoch() ||
        stringTrace_.decoder != ctx.staticDecoderConfig()) return false;
    if (!stringTrace_.waiting && stringTrace_.functionsGeneration != functionsGen_) return false;
    if (stringTrace_.sourceLive) {
        uint64_t mapped = 0;
        if (!frameSnap_ || frameSnap_->pid != stringTrace_.pid ||
            frameSnap_->sessionGeneration != stringTrace_.session ||
            !ctx.debug.memorySessionMatches({stringTrace_.pid, stringTrace_.session}) ||
            !exactLiveToStaticVA(ctx, stringTrace_.sourceVA, mapped) || mapped != stringTrace_.fileVA)
            return false;
    }
    const auto& cache = ctx.staticAnalysisCache();
    return stringTrace_.waiting || (cache.matches(ctx.staticBinary(), stringTrace_.epoch) && cache.xrefs &&
        cache.xrefs == stringTrace_.xrefs && xrefIndexSig_ == xrefSig(ctx) &&
        (!cache.codeData || cache.xrefs->classificationScopeDigest == cache.codeData->scopeDigest));
}

void BinaryViewTab::requestStringActionTrace(AppContext& ctx, uint64_t va, const std::string& text, bool live,
                                            bool instructionSeed) {
    // Own the arguments before retiring state: Retry can pass its retained text.
    const std::string selectedText = text;
    if (stringTrace_.cancellation) stringTrace_.cancellation->store(true, std::memory_order_release);
    const uint64_t nextId = stringTrace_.requestId + 1;
    stringTrace_ = {};
    stringTrace_.requestId = nextId ? nextId : 1;
    stringTrace_.open = stringTrace_.focus = true;
    stringTrace_.sourceVA = va; stringTrace_.fileVA = va;
    stringTrace_.sourceLive = live; stringTrace_.text = selectedText;
    stringTrace_.instructionSeed = instructionSeed;
    stringTrace_.imageSerial = investigationImageSerial_;
    stringTrace_.imageRevision = ctx.staticBinary().imageRevision();
    if (live && frameSnap_) {
        stringTrace_.pid = frameSnap_->pid; stringTrace_.session = frameSnap_->sessionGeneration;
    }
    if (!ctx.staticBinary().loaded() || !ArchIsX86_32Or64(ctx.staticArch())) {
        stringTrace_.status = "Load or analyze the matching x86/x64 module, then trace the clue again."; return;
    }
    if (functionsDirty_ || patchRefresh_.pending()) {
        stringTrace_.status = "Analysis is refreshing after a code change. Retry when it finishes."; return;
    }
    if (live) {
        if (!frameSnap_ || !exactLiveToStaticVA(ctx, va, stringTrace_.fileVA)) {
            stringTrace_.status = "This LIVE clue has no verified mapping to the active analyzed image. Open its matching module, or use Find references (where used) to search live memory.";
            return;
        }
        stringTrace_.pid = frameSnap_->pid; stringTrace_.session = frameSnap_->sessionGeneration;
    }
    stringTrace_.epoch = ctx.staticAnalysis().epoch();
    stringTrace_.decoder = ctx.staticDecoderConfig();
    stringTrace_.cancellation = std::make_shared<std::atomic<bool>>(false);
    stringTrace_.waiting = true;
    stringTrace_.status = "Preparing function and string-reference evidence...";
    const auto& cache = ctx.staticAnalysisCache();
    uint32_t needed = 0;
    if (!cache.matches(ctx.staticBinary(), stringTrace_.epoch) || !cache.functions) needed |= K_Funcs | K_Xref;
    if (!cache.matches(ctx.staticBinary(), stringTrace_.epoch) || !cache.xrefs ||
        xrefIndexSig_ != xrefSig(ctx) ||
        (cache.codeData && cache.xrefs->classificationScopeDigest != cache.codeData->scopeDigest)) needed |= K_Xref;
    if (needed) queueStringActionDependencies(ctx, needed);
    advanceStringActionTrace(ctx);
}

void BinaryViewTab::advanceStringActionTrace(AppContext& ctx) {
    if (!(stringTrace_.waiting || stringTrace_.pending || stringTrace_.result)) return;
    if (!stringTraceCurrent(ctx)) {
        if (stringTrace_.cancellation) stringTrace_.cancellation->store(true, std::memory_order_release);
        stringTrace_.waiting = stringTrace_.pending = false;
        stringTrace_.result.reset(); stringTrace_.xrefs.reset();
        stringTrace_.status = "Trace retired because its image, analysis, or live session changed. Retry to refresh.";
        return;
    }
    if (stringTrace_.waiting) {
        const auto& cache = ctx.staticAnalysisCache();
        if (cache.matches(ctx.staticBinary(), stringTrace_.epoch) && cache.functions && cache.xrefs &&
            xrefIndexSig_ == xrefSig(ctx) &&
            (!cache.codeData || cache.xrefs->classificationScopeDigest == cache.codeData->scopeDigest)) {
            auto request = std::make_shared<StringActionTraceRequest>();
            request->requestId = stringTrace_.requestId;
            request->stringVA = stringTrace_.fileVA;
            request->stringText = stringTrace_.text;
            request->instructionSeed = stringTrace_.instructionSeed;
            request->xrefs = cache.xrefs;
            request->cancellation = stringTrace_.cancellation;
            stringTrace_.xrefs = cache.xrefs;
            stringTrace_.functionsGeneration = functionsGen_;
            stringTrace_.waiting = false; stringTrace_.pending = true;
            stringTrace_.idleFrames = 0;
            stringTrace_.status = "Following string references and nearby function calls...";
            ctx.staticAnalysis().requestStringActionTrace(&ctx.staticBinary(), ctx.staticDecoderConfig(),
                stringTrace_.epoch, std::move(request), cache.functions);
            return;
        }
    }
    const uint32_t work = stringTrace_.waiting ? (K_Funcs | K_Xref) : K_StringActionTrace;
    if (ctx.staticAnalysis().pendingKinds() & work) stringTrace_.idleFrames = 0;
    else if ((stringTrace_.waiting || stringTrace_.pending) && ++stringTrace_.idleFrames > 2) {
        stringTrace_.waiting = stringTrace_.pending = false;
        stringTrace_.status = "Analysis ended without a current result. Retry to rebuild the evidence.";
    }
}

void BinaryViewTab::adoptStringActionTraceResult(AppContext& ctx, const AnalysisResult& result) {
    const auto retained = result.has<StringActionAnalysisOutput>() ? result.as<StringActionAnalysisOutput>().stringActionTrace : nullptr;
    if (!(result.kinds & K_StringActionTrace) || !stringTrace_.pending ||
        result.requestId != stringTrace_.requestId ||
        result.epoch != stringTrace_.epoch || !stringTraceCurrent(ctx)) return;
    stringTrace_.pending = false;
    stringTrace_.result = retained;
    stringTrace_.selectedLead = retained && !retained->leads.empty() ? 0 : -1;
    stringTrace_.status = result.has<AnalysisFailure>() ? result.as<AnalysisFailure>().failure : retained
        ? retained->status : "No trace result was produced. Retry to refresh.";
}

bool BinaryViewTab::stringTraceSignature(AppContext& ctx, const std::vector<Instruction>& instructions,
                                        bool wildcard, std::string& pattern, std::string& error) {
    pattern.clear(); error.clear();
    if (!stringTrace_.result || !stringTraceCurrent(ctx)) {
        error = "The investigation changed. Select the clue again before using its bytes."; return false;
    }
    if (instructions.empty() || instructions.size() > 8) {
        error = "No bounded decoded instruction context is available."; return false;
    }
    size_t total = 0;
    uint64_t next = instructions.front().address;
    for (const auto& in : instructions) {
        if (in.address != next || !in.length || in.length > 15 || in.length > 64 - total ||
            in.address > UINT64_MAX - in.length) {
            error = "The AOB context must contain adjacent whole instructions (up to 64 bytes)."; return false;
        }
        std::string literal;
        std::vector<uint8_t> expected;
        if (!InstructionBytePattern(in, ctx.staticArch(), false, literal, error) ||
            !ParseCompletePatchHex(literal.c_str(), expected)) return false;
        size_t available = 0;
        const uint8_t* bytes = ctx.staticBinary().ptrFromVA(in.address, available);
        if (!bytes || available < expected.size() || !std::equal(expected.begin(), expected.end(), bytes)) {
            error = "The decoded bytes changed. Refresh the investigation before preparing an AOB."; return false;
        }
        // Classification and executable backing still win over retained worker evidence.
        Instruction current;
        if (!decodeListingActionInstruction(ctx, in.address, current, error) || current.length != in.length) {
            if (error.empty()) error = "The instruction boundary changed.";
            return false;
        }
        total += in.length; next += in.length;
    }
    return InstructionSelectionBytePattern(instructions, ctx.staticArch(), wildcard, pattern, error);
}

bool BinaryViewTab::handoffStringTraceSignature(AppContext& ctx, const std::vector<Instruction>& instructions,
                                               bool wildcard) {
    std::string pattern, error;
    if (!stringTraceSignature(ctx, instructions, wildcard, pattern, error)) {
        ui::Toast(ui::ToastKind::Warn, error); return false;
    }
    const auto& binary = ctx.staticBinary();
    ctx.pendingSignature = std::move(pattern);
    ctx.pendingSignatureLive = false;
    ctx.pendingSignatureTarget = {};
    ctx.pendingSignatureOwner = MakeDocumentResultIdentity(ctx.staticDocumentId(), ctx.staticImageGeneration(),
        binary.loaded(), binary.contentHash(), binary.imageRevision());
    ctx.requestedTab = "Sig Scanner";
    stringTrace_.open = false;
    return true;
}

bool BinaryViewTab::selectStringTraceInstruction(AppContext& ctx, const Instruction& instruction) {
    std::string pattern, error;
    if (!stringTraceSignature(ctx, {instruction}, false, pattern, error)) {
        ui::Toast(ui::ToastKind::Warn, error); return false;
    }
    // A deliberate action on the decoded trace row has the same retained-byte
    // authority as selecting that row in Assembly. Never inherit a multi-row patch.
    navigateToStaticView(ImageVA{instruction.address}, DocumentView::Assembly);
    selVAs_.clear(); listingInstructions_.clearSelection();
    selAnchorValid_ = false; selView_ = -1;
    size_t available = 0;
    const uint8_t* bytes = ctx.staticBinary().ptrFromVA(instruction.address, available);
    const ListingInstructionScope scope{ctx.staticDocumentId().value,
        ctx.staticImageGeneration(), ctx.staticDecoderConfig()};
    listingInstructions_.bindScope(scope);
    return listingInstructions_.retainCursor(ListingInstructionSnapshot::Capture(
        scope, instruction, bytes, available));
}

void BinaryViewTab::renderStringActionTrace(AppContext& ctx) {
    advanceStringActionTrace(ctx);
    if (!stringTrace_.open) return;
    const float scale = theme::UiScale();
    ImGui::SetNextWindowSize(ImVec2(820 * scale, 690 * scale), ImGuiCond_FirstUseEver);
    const ImVec2 work = ImGui::GetMainViewport()->WorkSize;
    ImGui::SetNextWindowSizeConstraints(ImVec2(std::min(420 * scale, work.x), std::min(320 * scale, work.y)), work);
    if (stringTrace_.focus) { ImGui::SetNextWindowFocus(); stringTrace_.focus = false; }
    if (ImGui::Begin("String action trace", &stringTrace_.open)) {
        ui::PanelHeader("From clue to behavior", "FILE analysis");
        std::string headerClue = stringTrace_.text;
        if (stringTrace_.instructionSeed && stringTrace_.result && stringTraceCurrent(ctx)) {
            for (const auto& l : stringTrace_.result->leads) {
                if (l.instructionVA == stringTrace_.fileVA) {
                    bool viaPtr = false;
                    const std::string resolved = resolveInstructionStringHint(ctx.staticBinary(), l.decoded, viaPtr);
                    if (!resolved.empty() && headerClue.find(resolved) == std::string::npos) {
                        headerClue += (viaPtr ? "  (ptr -> \"" : "  (\"") + resolved.substr(0, 72) + "\")";
                    }
                    break;
                }
            }
        }
        ImGui::TextWrapped("\"%s\"", headerClue.c_str());
        ImGui::TextDisabled("%s %s 0x%llX", stringTrace_.sourceLive ? "LIVE" : "FILE",
            stringTrace_.instructionSeed ? "instruction" : "string",
            static_cast<unsigned long long>(stringTrace_.sourceVA));
        ImGui::TextWrapped("A name is a clue. Follow its calls, conditions and value changes, then observe when the selected code runs. These are static candidates, not proof of an effect.");
        if (stringTrace_.waiting || stringTrace_.pending) {
            if (ImGui::Button("Cancel")) {
                if (stringTrace_.cancellation) stringTrace_.cancellation->store(true, std::memory_order_release);
                stringTrace_.waiting = stringTrace_.pending = false;
                stringTrace_.status = "String action trace cancelled.";
            }
        } else {
            uint64_t retryFileVA = 0;
            const bool sameSource = stringTrace_.imageSerial == investigationImageSerial_ &&
                stringTrace_.imageRevision == ctx.staticBinary().imageRevision() &&
                (!stringTrace_.sourceLive || (frameSnap_ && frameSnap_->pid == stringTrace_.pid &&
                    frameSnap_->sessionGeneration == stringTrace_.session &&
                    ctx.debug.memorySessionMatches({stringTrace_.pid, stringTrace_.session}) &&
                    exactLiveToStaticVA(ctx, stringTrace_.sourceVA, retryFileVA) &&
                    retryFileVA == stringTrace_.fileVA));
            ImGui::BeginDisabled(!sameSource);
            if (ImGui::Button("Retry trace") && sameSource)
                requestStringActionTrace(ctx, stringTrace_.sourceVA, stringTrace_.text, stringTrace_.sourceLive,
                    stringTrace_.instructionSeed);
            ImGui::EndDisabled();
            if (!sameSource) ImGui::TextWrapped("%s", stringTrace_.instructionSeed
                ? "Select the instruction again in the current image or live session to start a new trace."
                : "Select the string again in the current image or live session to start a new trace.");
        }
        ImGui::TextWrapped("%s", stringTrace_.status.c_str());
        ImGui::TextWrapped("Scope: up to 48 functions, 2 direct-call hops, 96 instruction edges per anchor.");
        const auto result = stringTrace_.result;
        if (result) {
            if (!result->complete) ImGui::TextColored(theme::col::warn(), "Partial search — see scope below");
            const auto& candidates = result->candidates;
            const auto& leads = result->leads;
            ImGui::SeparatorText("1. Follow the clue");
            auto roleName = [](StringActionLeadRole role) {
                switch (role) {
                case StringActionLeadRole::Reference: return "Reference";
                case StringActionLeadRole::Argument: return "Argument setup?";
                case StringActionLeadRole::Call: return "Call";
                case StringActionLeadRole::MemoryRead: return "State read?";
                default: return "Condition";
                }
            };
            if (!leads.empty()) {
                if (ImGui::RadioButton("Calls and conditions", stringTrace_.selectedLead >= 0)) stringTrace_.selectedLead = 0;
                ui::SameLineIfFits(ImGui::CalcTextSize("Value changes").x + 35 * scale); ImGui::BeginDisabled(candidates.empty());
                if (ImGui::RadioButton("Value changes", stringTrace_.selectedLead < 0)) stringTrace_.selectedLead = -1;
                ImGui::EndDisabled();
            }
            if (stringTrace_.selectedLead >= 0 && !leads.empty()) {
                if (ui::BeginDataTable("behavior_leads", 3, ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable,
                    ImVec2(0, 140 * scale))) {
                    ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 120 * scale);
                    ImGui::TableSetupColumn("Clue", ImGuiTableColumnFlags_WidthFixed, 130 * scale);
                    ImGui::TableSetupColumn("Instruction");
                    ImGui::TableSetupScrollFreeze(0, 1); ImGui::TableHeadersRow();
                    ImGuiListClipper clip; clip.Begin(static_cast<int>(leads.size()));
                    while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                        const auto& lead = leads[static_cast<size_t>(i)];
                        ImGui::PushID(i); ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0);
                        char address[40]; std::snprintf(address, sizeof(address), "0x%llX", static_cast<unsigned long long>(lead.instructionVA));
                        const std::string displayInsn = stringTraceCurrent(ctx)
                            ? formatTraceInstructionWithString(ctx.staticBinary(), lead.decoded, lead.instruction)
                            : lead.instruction;
                        if (ImGui::Selectable(address, stringTrace_.selectedLead == i, ImGuiSelectableFlags_SpanAllColumns)) stringTrace_.selectedLead = i;
                        if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s\n%s", displayInsn.c_str(), lead.evidence.c_str());
                        ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(roleName(lead.role));
                        ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(displayInsn.c_str());
                        ImGui::PopID();
                    }
                    ui::EndDataTable();
                }
            } else if (ui::BeginDataTable("string_action_candidates", 3,
                ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable,
                ImVec2(0, 140 * scale))) {
                ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthFixed, 145 * scale);
                ImGui::TableSetupColumn("Candidate change");
                ImGui::TableSetupColumn("Evidence", ImGuiTableColumnFlags_WidthFixed, 100 * scale);
                ImGui::TableSetupScrollFreeze(0, 1); ImGui::TableHeadersRow();
                ImGuiListClipper clip; clip.Begin(static_cast<int>(candidates.size()));
                while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                    const auto& candidate = candidates[static_cast<size_t>(i)];
                    ImGui::PushID(i); ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0);
                    char address[40]; std::snprintf(address, sizeof(address), "0x%llX", static_cast<unsigned long long>(candidate.instructionVA));
                    if (ImGui::Selectable(address, stringTrace_.selected == i, ImGuiSelectableFlags_SpanAllColumns)) stringTrace_.selected = i;
                    if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s\n%s", candidate.instruction.c_str(), candidate.evidence.c_str());
                    ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(candidate.action.c_str());
                    ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(candidate.confidence >= 0.75f ? "Stronger" : "Possible");
                    ImGui::PopID();
                }
                ui::EndDataTable();
            }
            const StringActionTraceCandidate* candidate = nullptr;
            const StringActionTraceLead* lead = nullptr;
            if (stringTrace_.selectedLead >= 0 && !leads.empty()) {
                stringTrace_.selectedLead = std::clamp(stringTrace_.selectedLead, 0, static_cast<int>(leads.size()) - 1);
                lead = &leads[static_cast<size_t>(stringTrace_.selectedLead)];
            } else if (!candidates.empty()) {
                stringTrace_.selected = std::clamp(stringTrace_.selected, 0, static_cast<int>(candidates.size()) - 1);
                candidate = &candidates[static_cast<size_t>(stringTrace_.selected)];
            }
            if (candidate || lead) {
                const uint64_t va = lead ? lead->instructionVA : candidate->instructionVA;
                const uint64_t function = lead ? lead->functionVA : candidate->functionVA;
                const auto& decoded = lead ? lead->decoded : candidate->decoded;
                const auto& context = lead ? lead->signatureContext : candidate->signatureContext;
                const std::string selectedDisplayInsn = stringTraceCurrent(ctx)
                    ? formatTraceInstructionWithString(ctx.staticBinary(), decoded,
                                                       lead ? lead->instruction : candidate->instruction)
                    : (lead ? lead->instruction : candidate->instruction);
                ImGui::TextWrapped("%s", selectedDisplayInsn.c_str());
                ImGui::TextWrapped("%s", (lead ? lead->evidence : candidate->evidence).c_str());
                if (candidate && !candidate->suggestedName.empty())
                    ImGui::TextColored(theme::col::warn(), "Name hint: %s", candidate->suggestedName.c_str());
                if (ImGui::Button("Show instruction")) navigateToStaticView(ImageVA{va}, DocumentView::Assembly);
                ui::SameLineIfFits(ImGui::CalcTextSize("Show function").x + ImGui::GetStyle().FramePadding.x * 2);
                if (ImGui::Button("Show function")) navigateToStaticView(ImageVA{function}, DocumentView::Pseudocode);
                ui::SameLineIfFits(ImGui::CalcTextSize("Find callers").x + ImGui::GetStyle().FramePadding.x * 2);
                if (ImGui::Button("Find callers")) startXrefSearch(ctx, function, false);
                if (lead && lead->relatedTargetValid) {
                    const bool callSite = lead->role == StringActionLeadRole::Argument || lead->role == StringActionLeadRole::Reference;
                    if (ImGui::Button(callSite ? "Show related call" : "Follow destination"))
                        navigateToStaticView(ImageVA{lead->relatedTarget}, DocumentView::Assembly);
                    ui::SameLineIfFits(ImGui::CalcTextSize("Trace from destination").x + ImGui::GetStyle().FramePadding.x * 2);
                    if (ImGui::Button("Trace from destination")) {
                        requestStringActionTrace(ctx, lead->relatedTarget, "Selected destination", false, true);
                        ImGui::End(); return;
                    }
                }
                if (candidate && ImGui::CollapsingHeader("Evidence path (FILE addresses)")) {
                    for (size_t i = 0; i < candidate->path.size(); ++i) {
                        const auto& step = candidate->path[i];
                        ImGui::PushID(static_cast<int>(i));
                        char address[40]; std::snprintf(address, sizeof(address), "0x%llX", static_cast<unsigned long long>(step.va));
                        if (ImGui::SmallButton(address)) navigateToStaticView(ImageVA{step.va}, DocumentView::Assembly);
                        ImGui::SameLine(); ImGui::TextWrapped("%s", step.label.c_str()); ImGui::PopID();
                    }
                }
                if (ImGui::Button("Investigate behavior")) ctx.discoverBehavior(function, true, stringTrace_.text);
                ImGui::SeparatorText("2. Observe when it runs");
                const auto target = contextActionTarget(ctx, va, false, true, true);
                std::string liveReason;
                const bool liveReady = contextualActionAvailable(ctx, ContextAction::ShowLive, target, liveReason);
                ImGui::BeginDisabled(!liveReady);
                if (ImGui::Button("Open Live Assembly")) dispatchContextAction(ctx, ContextAction::ShowLive, target);
                ImGui::EndDisabled();
                if (!liveReady && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                    ImGui::SetTooltip("%s", liveReason.c_str());
                ui::SameLineIfFits(ImGui::CalcTextSize("Add breakpoint").x + ImGui::GetStyle().FramePadding.x * 2);
                ImGui::BeginDisabled(!decoded.length);
                if (ImGui::Button("Add breakpoint") && selectStringTraceInstruction(ctx, decoded)) {
                    addBreakpointAtCursor(ctx);
                    if (breakpoints_.count(va)) {
                        std::string detail;
                        const char* state = staticBreakpointStatus(ctx, va, detail);
                        stringTrace_.status = std::string("Breakpoint ") + state + (detail.empty() ? "." : ": " + detail) +
                            " Check Breakpoints, then Continue and perform one action.";
                    }
                }
                ImGui::EndDisabled();
                ImGui::TextWrapped("Compare idle with one deliberate action. At a hit, inspect Registers and Call Stack. A hit during startup or text display may be setup or feedback, not activation.");
                ImGui::SeparatorText("3. Test and reuse the location");
                ImGui::Checkbox("Wildcard address / branch operands", &stringTrace_.wildcard);
                if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", kInstructionWildcardHelp);
                std::string pattern, error;
                const bool bytesReady = stringTraceSignature(ctx, context, stringTrace_.wildcard, pattern, error);
                if (bytesReady) {
                    ImGui::TextWrapped("AOB: %s", pattern.c_str());
                    ImGui::TextWrapped("Original instruction: %s  |  Patch offset from match: 0 bytes", decoded.bytes.c_str());
                } else ImGui::TextWrapped("%s", error.c_str());
                ImGui::BeginDisabled(!bytesReady);
                if (ImGui::Button("Copy AOB")) ImGui::SetClipboardText(pattern.c_str());
                ui::SameLineIfFits(ImGui::CalcTextSize("Test in Sig Scanner").x + ImGui::GetStyle().FramePadding.x * 2);
                if (ImGui::Button("Test in Sig Scanner")) handoffStringTraceSignature(ctx, context, stringTrace_.wildcard);
                ImGui::EndDisabled();
                ImGui::BeginDisabled(!decoded.length);
                if (ImGui::Button("Prepare patch...") && selectStringTraceInstruction(ctx, decoded)) {
                    if (beginStaticInstructionPatch(ctx, va)) stringTrace_.open = false;
                }
                ImGui::EndDisabled();
                ImGui::TextWrapped("Scan before reusing an AOB. Multiple matches need more context; one match identifies bytes, not behavior. Immediate constants (including pushed addresses) stay literal. Save useful patterns in the signature library.");
                if (ImGui::CollapsingHeader("How do I make it happen on demand?")) {
                    ImGui::BulletText("A code patch changes future executions of that location while enabled. It does not invoke the code or choose when it runs.");
                    ImGui::BulletText("A string argument may select text, a resource or a lookup. A nearby number may be a length or a flag. Follow the call and state checks before assigning meaning.");
                    ImGui::BulletText("For a one-time state change, observe the actual field or register at the relevant pause, then use Registers or Memory Tools for an explicit value edit. Object addresses can change each run.");
                    ImGui::BulletText("For a lasting code edit, preview the whole instruction in Patch, test one change, and use Patches > Revert to restore it. Keep the original AOB and original bytes before applying.");
                }
            } else {
                ImGui::TextWrapped("No supported lead in this scope. Use Find references on the clue or start from an instruction reached during the action. An empty search does not rule out indirect or runtime-generated behavior.");
            }
            if (ImGui::CollapsingHeader("Search scope and limitations"))
                for (const auto& limitation : result->limitations) ImGui::BulletText("%s", limitation.c_str());
        }
    }
    ImGui::End();
    if (!stringTrace_.open && (stringTrace_.pending || stringTrace_.waiting)) {
        if (stringTrace_.cancellation) stringTrace_.cancellation->store(true, std::memory_order_release);
        stringTrace_.pending = stringTrace_.waiting = false;
    }
}
} // namespace ds
