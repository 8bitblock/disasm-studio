#include "BinaryViewTab.h"
#include "../Core/StartupRequirements.h"
#include "../Ui/Theme.h"
#include "../Ui/Fonts.h"
#include "../Ui/Icons.h"
#include "../Ui/Widgets.h"
#include "imgui.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace ds {

namespace {

std::vector<uint8_t> reconstructPristineBytes(const BinaryFile& bin, const ProjectState& proj) {
    // Avoid copying 80+ MB binary buffers on the UI thread when no patches exist:
    // AnalyzeStartupRequirements treats an empty pristineBytes span as pristine.
    if (bin.isMappedImage() || proj.patches.empty()) return {};
    std::vector<uint8_t> pristine = bin.bytes();
    for (const auto& p : proj.patches) {
        if (p.orig.empty()) continue;
        uint64_t off = 0;
        if (bin.vaToOffset(p.address, off) && off <= pristine.size() &&
            p.orig.size() <= pristine.size() - static_cast<size_t>(off)) {
            std::memcpy(pristine.data() + static_cast<size_t>(off), p.orig.data(), p.orig.size());
        }
    }
    return pristine;
}

const SwBreakpointInfo* findLiveBreakpoint(const DbgSnapshot& snap, uint64_t va) {
    const auto it = std::find_if(snap.breakpoints.begin(), snap.breakpoints.end(),
                                 [va](const SwBreakpointInfo& bp) { return bp.address == va; });
    return it != snap.breakpoints.end() ? &(*it) : nullptr;
}

} // namespace

const StartupRequirementsReport& BinaryViewTab::ensureStartupRequirements(AppContext& ctx) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded()) {
        prereqReport_ = {};
        prereqOwner_ = {};
        return prereqReport_;
    }
    const DocumentResultIdentity curOwner = ctx.staticResultIdentity();
    if (SameDocumentResultImage(prereqOwner_, curOwner) &&
        prereqFunctionsGen_ == functionsGen_ &&
        prereqImageRevision_ == bin.imageRevision()) {
        return prereqReport_;
    }

    // Prioritize up to 256 high-signal functions (entry point, login/hash/auth/init/UI-stage
    // candidates, named functions, and non-CRT bodies) rather than truncating by raw address.
    constexpr size_t kMaxPrerequisiteFunctions = 256;
    const uint64_t entryVa = bin.hasEntryPoint() ? bin.entryPointVA() : 0;

    auto scoreFunctionForPrereq = [&](const Func& f, const std::string& resolvedName) -> int {
        int score = 0;
        if (entryVa && f.address == entryVa) score += 1000;
        std::string ln = resolvedName;
        for (char& ch : ln) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        const bool isCrt =
            ln.rfind("__scrt", 0) == 0 || ln.rfind("__security", 0) == 0 ||
            ln.rfind("_crt", 0) == 0 || ln.rfind("crt_", 0) == 0 ||
            ln.rfind("___", 0) == 0 || ln.find("unwind") != std::string::npos;
        if (!isCrt) score += 40;
        if (ln.rfind("sub_", 0) != 0 && !ln.empty()) score += 80;
        static const char* const kHighValueKeywords[] = {
            "login", "auth", "hash", "user", "pass", "key", "licen", "serial",
            "check", "verify", "valid", "init", "start", "stage", "page", "dialog",
            "wndproc", "worker", "thread", "timer", "crypto", "crc", "unlock", "gate"
        };
        for (const char* kw : kHighValueKeywords) {
            if (ln.find(kw) != std::string::npos) {
                score += 220;
                break;
            }
        }
        if (f.size >= 24 && f.size <= 8192) score += 20;
        return score;
    };

    struct ScoredFunc {
        size_t idx = 0;
        int score = 0;
        std::string name;
    };
    std::vector<ScoredFunc> scored;
    scored.reserve(functions_.size());
    for (size_t i = 0; i < functions_.size(); ++i) {
        const auto& f = functions_[i];
        const std::string custom = annName(ctx, f.address);
        const std::string resolved = custom.empty() ? f.name : custom;
        scored.push_back({ i, scoreFunctionForPrereq(f, resolved), resolved });
    }
    if (scored.size() > kMaxPrerequisiteFunctions) {
        std::partial_sort(scored.begin(), scored.begin() + kMaxPrerequisiteFunctions, scored.end(),
                          [&](const ScoredFunc& a, const ScoredFunc& b) {
                              if (a.score != b.score) return a.score > b.score;
                              return functions_[a.idx].address < functions_[b.idx].address;
                          });
        scored.resize(kMaxPrerequisiteFunctions);
    }

    std::vector<StartupFunctionSpan> funcSpans;
    funcSpans.reserve(scored.size());
    for (const auto& sf : scored) {
        const auto& f = functions_[sf.idx];
        funcSpans.push_back({ f.address, f.size, sf.name });
    }
    std::vector<StartupStringRef> strRefs;
    strRefs.reserve(std::min<size_t>(strings_.size(), 2048));
    for (size_t i = 0; i < strings_.size() && i < 2048; ++i) {
        strRefs.push_back({ strings_[i].address, strings_[i].text });
    }

    const std::vector<uint8_t> pristine = reconstructPristineBytes(bin, ctx.staticProject());
    prereqReport_ = AnalyzeStartupRequirements(
        bin, ctx.staticDisassembler(), ctx.staticRuntimeMetadata().packer,
        pristine, funcSpans, strRefs);
    prereqOwner_ = curOwner;
    prereqFunctionsGen_ = functionsGen_;
    prereqImageRevision_ = bin.imageRevision();
    prereqValidationDirty_ = true;
    prereqSmoke_ = {};
    return prereqReport_;
}

void BinaryViewTab::traceStringOrFunctionInPrerequisites(
    AppContext& ctx,
    uint64_t targetVA,
    const std::string& label) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded() || targetVA == 0) return;

    if (!label.empty()) {
        std::snprintf(prereqTraceTarget_, sizeof(prereqTraceTarget_), "%s", label.c_str());
    } else {
        std::snprintf(prereqTraceTarget_, sizeof(prereqTraceTarget_), "0x%llX",
                      static_cast<unsigned long long>(targetVA));
    }

    std::vector<StartupFunctionSpan> funcSpans;
    funcSpans.reserve(functions_.size());
    for (const auto& f : functions_) {
        const std::string custom = annName(ctx, f.address);
        funcSpans.push_back({ f.address, f.size, custom.empty() ? f.name : custom });
    }
    std::vector<StartupStringRef> strRefs;
    strRefs.reserve(std::min<size_t>(strings_.size(), 2048));
    for (size_t i = 0; i < strings_.size() && i < 2048; ++i) {
        strRefs.push_back({ strings_[i].address, strings_[i].text });
    }

    const std::vector<uint8_t> pristine = reconstructPristineBytes(bin, ctx.staticProject());
    prereqCustomTrace_ = TracePrerequisiteStateDependency(
        bin, ctx.staticDisassembler(), targetVA, funcSpans, strRefs, label);
    prereqStageDiag_ = DiagnoseUnstartedFunctionPrerequisites(
        bin, ctx.staticDisassembler(), targetVA, pristine, funcSpans, strRefs);

    std::span<const uint64_t> knownRefs;
    if (const std::vector<uint64_t>* refs = xrefIndex_.sources(targetVA); refs && !refs->empty()) {
        knownRefs = *refs;
    }
    prereqStringGates_ = FindGatesRoutingToString(
        bin, ctx.staticDisassembler(), targetVA, funcSpans, knownRefs, label);

    prerequisitesOpen_ = true;
    behaviorGuideOpen_ = false;
    mainView_ = 0;
}

void BinaryViewTab::jumpToStringControllingGate(
    AppContext& ctx,
    uint64_t stringVA,
    const std::string& stringText,
    bool cycleNext) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded() || stringVA == 0) return;

    const uint64_t curRev = bin.imageRevision();
    const bool sameTarget = (stringGateNavVA_ == stringVA && stringGateNavImageRev_ == curRev && !stringGateNavRoutes_.empty());
    if (!sameTarget) {
        std::vector<StartupFunctionSpan> funcSpans;
        funcSpans.reserve(functions_.size());
        for (const auto& f : functions_) {
            const std::string custom = annName(ctx, f.address);
            funcSpans.push_back({ f.address, f.size, custom.empty() ? f.name : custom });
        }
        std::span<const uint64_t> knownRefs;
        if (const std::vector<uint64_t>* refs = xrefIndex_.sources(stringVA); refs && !refs->empty()) {
            knownRefs = *refs;
        }
        stringGateNavRoutes_ = FindGatesRoutingToString(
            bin, ctx.staticDisassembler(), stringVA, funcSpans, knownRefs, stringText);
        stringGateNavVA_ = stringVA;
        stringGateNavImageRev_ = curRev;
        stringGateNavIndex_ = 0;
    } else if (cycleNext && !stringGateNavRoutes_.empty()) {
        stringGateNavIndex_ = (stringGateNavIndex_ + 1u) % stringGateNavRoutes_.size();
    }

    if (!stringGateNavRoutes_.empty()) {
        const auto& rt = stringGateNavRoutes_[stringGateNavIndex_ % stringGateNavRoutes_.size()];
        prerequisitesOpen_ = false;
        behaviorGuideOpen_ = false;
        mainView_ = 0;
        gotoStatic(ctx, ds::ImageVA{rt.gateVA});
        char msg[280];
        if (!rt.compareInsn.empty()) {
            std::snprintf(msg, sizeof(msg),
                          "Gate %zu/%zu @ 0x%llX (%s | %s, %d hop%s in %s).",
                          (stringGateNavIndex_ % stringGateNavRoutes_.size()) + 1u,
                          stringGateNavRoutes_.size(),
                          static_cast<unsigned long long>(rt.gateVA),
                          rt.gateInsn.c_str(),
                          rt.compareInsn.c_str(),
                          rt.callerHops, rt.callerHops == 1 ? "" : "s",
                          rt.gateFunctionName.c_str());
        } else {
            std::snprintf(msg, sizeof(msg),
                          "Gate %zu/%zu @ 0x%llX (%s, %d hop%s in %s).",
                          (stringGateNavIndex_ % stringGateNavRoutes_.size()) + 1u,
                          stringGateNavRoutes_.size(),
                          static_cast<unsigned long long>(rt.gateVA),
                          rt.gateInsn.c_str(),
                          rt.callerHops, rt.callerHops == 1 ? "" : "s",
                          rt.gateFunctionName.c_str());
        }
        ui::Toast(ui::ToastKind::Success, msg);
        return;
    }

    // Graceful fallback: jump to the first direct code xref if no conditional branch gate precedes it.
    if (const std::vector<uint64_t>* refs = xrefIndex_.sources(stringVA); refs && !refs->empty()) {
        prerequisitesOpen_ = false;
        behaviorGuideOpen_ = false;
        mainView_ = 0;
        gotoStatic(ctx, ds::ImageVA{refs->front()});
        char msg[240];
        std::snprintf(msg, sizeof(msg),
                      "No conditional gate found above 0x%llX — jumped to string reference (%zu xref%s). Try Trace Gate.",
                      static_cast<unsigned long long>(refs->front()),
                      refs->size(), refs->size() == 1 ? "" : "s");
        ui::Toast(ui::ToastKind::Warn, msg);
    } else {
        ui::Toast(ui::ToastKind::Warn,
                  "No static controlling gate or code reference found for this string (try Trace Gate & Prerequisites).");
    }
}

void BinaryViewTab::openCrackmeLoginHashHelperWithHint(
    AppContext& ctx,
    uint64_t targetVA,
    const std::string& label) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded() || targetVA == 0) return;

    std::string low = label;
    for (char& ch : low) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    char vaBuf[32];
    std::snprintf(vaBuf, sizeof(vaBuf), "0x%llX", static_cast<unsigned long long>(targetVA));

    const bool looksLogin =
        low.find("login") != std::string::npos ||
        low.find("signin") != std::string::npos ||
        low.find("password") != std::string::npos ||
        low.find("auth") != std::string::npos;
    const bool looksPassFail =
        low.find("pass") != std::string::npos ||
        low.find("grant") != std::string::npos ||
        low.find("valid") != std::string::npos ||
        low.find("correct") != std::string::npos ||
        low.find("wrong") != std::string::npos ||
        low.find("denied") != std::string::npos ||
        low.find("congrat") != std::string::npos ||
        low.find("success") != std::string::npos ||
        low.find("fail") != std::string::npos;
    const bool looksHashOrUnstarted =
        low.find("hash") != std::string::npos ||
        low.find("user") != std::string::npos ||
        low.find("started") != std::string::npos ||
        low.find("init") != std::string::npos ||
        low.find("digest") != std::string::npos ||
        low.find("crc") != std::string::npos;

    if (looksHashOrUnstarted && !looksPassFail) {
        std::snprintf(crackmeHashHint_, sizeof(crackmeHashHint_), "%s", vaBuf);
    } else if (looksLogin && !looksPassFail) {
        std::snprintf(crackmeLoginHint_, sizeof(crackmeLoginHint_), "%s", vaBuf);
    } else {
        std::snprintf(crackmeCompareHint_, sizeof(crackmeCompareHint_), "%s", vaBuf);
    }

    crackmeHelperDirty_ = true;
    refreshCrackmeLoginHashHelper(ctx);
    prerequisitesOpen_ = true;
    behaviorGuideOpen_ = false;
    mainView_ = 0;
}

void BinaryViewTab::refreshCrackmeLoginHashHelper(AppContext& ctx) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded()) {
        crackmeHelperReport_ = {};
        crackmeHelperOwner_ = {};
        crackmeStepSelected_.clear();
        crackmeHelperDirty_ = false;
        return;
    }

    std::vector<StartupFunctionSpan> funcSpans;
    funcSpans.reserve(functions_.size());
    for (const auto& f : functions_) {
        const std::string custom = annName(ctx, f.address);
        funcSpans.push_back({ f.address, f.size, custom.empty() ? f.name : custom });
    }
    std::vector<StartupStringRef> strRefs;
    strRefs.reserve(std::min<size_t>(strings_.size(), 2048));
    for (size_t i = 0; i < strings_.size() && i < 2048; ++i) {
        strRefs.push_back({ strings_[i].address, strings_[i].text });
    }

    auto resolveHintTextToVA = [&](const char* text) -> uint64_t {
        if (!text || text[0] == '\0') return 0;
        const std::string q(text);
        char* endPtr = nullptr;
        const uint64_t parsed = std::strtoull(q.c_str(), &endPtr, 16);
        if (endPtr && endPtr != q.c_str() && *endPtr == '\0' && parsed != 0) return parsed;
        std::string lq = q;
        for (char& ch : lq) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        for (const auto& f : funcSpans) {
            std::string lf = f.name;
            for (char& ch : lf) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            if (lf.find(lq) != std::string::npos) return f.address;
        }
        for (const auto& s : strRefs) {
            std::string ls = s.text;
            for (char& ch : ls) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            if (ls.find(lq) != std::string::npos) return s.address;
        }
        return 0;
    };

    CrackmeLoginHashHelperRequest req;
    req.loginHintVA = resolveHintTextToVA(crackmeLoginHint_);
    req.hashStageHintVA = resolveHintTextToVA(crackmeHashHint_);
    req.compareGateHintVA = resolveHintTextToVA(crackmeCompareHint_);
    req.passStringHint = crackmePassStrHint_;
    req.failStringHint = crackmeFailStrHint_;

    const std::vector<uint8_t> pristine = reconstructPristineBytes(bin, ctx.staticProject());
    crackmeHelperReport_ = AnalyzeAndBuildCrackmeLoginHashPlan(
        bin, ctx.staticDisassembler(), pristine, funcSpans, strRefs, req);
    crackmeHelperOwner_ = ctx.staticResultIdentity();
    crackmeHelperImageRev_ = bin.imageRevision();
    crackmeHelperDirty_ = false;
    crackmeStepSelected_.resize(crackmeHelperReport_.patchSteps.size(), 1);
    for (size_t i = 0; i < crackmeHelperReport_.patchSteps.size(); ++i) {
        crackmeStepSelected_[i] = crackmeHelperReport_.patchSteps[i].safeDefault ? 1 : 0;
    }
}

void BinaryViewTab::renderPrerequisites(AppContext& ctx) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded()) {
        ui::EmptyState(DS_ICON_SEARCH, "No binary loaded",
                       "Open an executable to analyze startup prerequisites, gates, and input constraints.");
        return;
    }

    const float scale = theme::UiScale();
    const StartupRequirementsReport& report = ensureStartupRequirements(ctx);
    const auto& meta = ctx.staticRuntimeMetadata();
    const auto& packer = meta.packer;
    const bool validPe = !bin.isMappedImage() &&
        (bin.format() == BinFormat::PE32 || bin.format() == BinFormat::PE32Plus);

    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(8.0f * scale, 5.0f * scale));
    ImGui::PushTextWrapPos(0.0f);

    // Header bar
    ui::PanelHeader("Startup Prerequisites, Gate Inspector & Input Validator", report.summary.c_str());
    if (prerequisitesOpen_) {
        if (ImGui::SmallButton("Back to Code View")) prerequisitesOpen_ = false;
        ImGui::SameLine();
    }
    if (ImGui::SmallButton("Refresh Analysis")) {
        prereqOwner_ = {};
        prereqValidationDirty_ = true;
        prereqSmoke_ = {};
        crackmeHelperDirty_ = true;
    }
    if (validPe) {
        ImGui::SameLine();
        if (ImGui::SmallButton("Repack & Continue Testing...")) ctx.requestedRepackPopup = true;
        if (!ctx.staticProject().patches.empty()) {
            ImGui::SameLine();
            if (ImGui::SmallButton("Export Patch Launcher (.cmd)..."))
                ctx.requestedSavePatchLauncher = true;
        }
    }
    if (!prereqPatchStatus_.empty()) {
        ImGui::TextColored(prereqPatchStatusOk_ ? theme::col::good() : theme::col::warn(),
                           "%s", prereqPatchStatus_.c_str());
    }
    ImGui::Separator();

    // Packed warning banner
    if (packer.applicable && packer.verdict == PackerVerdict::Packed) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::panelHeader());
        if (ImGui::BeginChild("##prereq_packed_banner", ImVec2(0, 0),
                              ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ImGui::TextColored(theme::col::warn(), "Packed Executable Detected: %s", packer.summary.c_str());
            ImGui::TextWrapped("%s", packer.routeAdvice.c_str());
            if (validPe) {
                if (ImGui::SmallButton("Static Packed-PE Recovery...")) ctx.requestedAutoUnpack = true;
                ImGui::SameLine();
                if (ctx.binaryLaunchable() && ImGui::SmallButton("Adaptive Unpack..."))
                    ctx.requestedAdaptiveUnpack = true;
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }

    // Provenance strip (unpack / repack lineage)
    if (meta.unpackProvenance.present || meta.repackProvenance.present) {
        if (ImGui::BeginChild("##prereq_prov_strip", ImVec2(0, 0),
                              ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            if (meta.unpackProvenance.present) {
                ImGui::TextColored(theme::col::good(), "Unpacked Provenance");
                ImGui::TextWrapped("Recovered from: %s | Method: %s",
                                   meta.unpackProvenance.sourcePath.c_str(),
                                   meta.unpackProvenance.method.c_str());
                if (meta.unpackProvenance.reconstructedOepVA) {
                    char oepBtn[48];
                    std::snprintf(oepBtn, sizeof(oepBtn), "Jump to OEP 0x%llX",
                                  static_cast<unsigned long long>(meta.unpackProvenance.reconstructedOepVA));
                    if (ImGui::SmallButton(oepBtn)) {
                        prerequisitesOpen_ = false;
                        mainView_ = 0;
                        navigateTo(ImageVA{meta.unpackProvenance.reconstructedOepVA});
                    }
                }
            }
            if (meta.repackProvenance.present) {
                ImGui::TextColored(meta.repackProvenance.warnings.empty() ? theme::col::accent() : theme::col::warn(),
                                   "Repacked Provenance");
                ImGui::TextWrapped("Parent: %s | Stub RVA 0x%08X -> OEP RVA 0x%08X | Patched bytes: %zu | Round-trip: %s",
                                   meta.repackProvenance.parentUnpackedPath.c_str(),
                                   meta.repackProvenance.stubEntryRva,
                                   meta.repackProvenance.originalEntryRva,
                                   meta.repackProvenance.appliedPatchBytes,
                                   meta.repackProvenance.roundTripVerified ? "VERIFIED" : "unverified");
                for (const auto& w : meta.repackProvenance.warnings) {
                    ImGui::PushStyleColor(ImGuiCol_Text, theme::col::warn());
                    ImGui::Bullet();
                    ImGui::TextWrapped("%s", w.c_str());
                    ImGui::PopStyleColor();
                }
            }
        }
        ImGui::EndChild();
    }

    auto isUserEditableKind = [](StartupReqKind k) noexcept {
        return k == StartupReqKind::LoginName ||
               k == StartupReqKind::LoginDate ||
               k == StartupReqKind::LicenseKey ||
               k == StartupReqKind::CommandLineArg ||
               k == StartupReqKind::InputLength ||
               k == StartupReqKind::HashChecksum;
    };

    auto applyExampleToDraft = [&](const StartupRequirement& r) {
        if (r.validExample.empty()) return;
        if (r.kind == StartupReqKind::LoginDate) {
            std::snprintf(prereqLoginDate_, sizeof(prereqLoginDate_), "%s", r.validExample.c_str());
        } else if (r.kind == StartupReqKind::LicenseKey || r.kind == StartupReqKind::HashChecksum) {
            std::snprintf(prereqLicenseKey_, sizeof(prereqLicenseKey_), "%s", r.validExample.c_str());
        } else if (r.kind == StartupReqKind::CommandLineArg) {
            std::snprintf(prereqCmdArgs_, sizeof(prereqCmdArgs_), "%s", r.validExample.c_str());
        } else if (r.kind == StartupReqKind::LoginName || r.kind == StartupReqKind::InputLength) {
            std::snprintf(prereqLoginName_, sizeof(prereqLoginName_), "%s", r.validExample.c_str());
        }
    };

    auto candidateForRequirement = [&](const StartupRequirement& r) -> std::string {
        switch (r.kind) {
        case StartupReqKind::LoginName:
        case StartupReqKind::InputLength:
            return prereqLoginName_[0] ? std::string(prereqLoginName_) : r.validExample;
        case StartupReqKind::LoginDate:
            return prereqLoginDate_[0] ? std::string(prereqLoginDate_) : r.validExample;
        case StartupReqKind::LicenseKey:
        case StartupReqKind::HashChecksum:
            if (prereqLicenseKey_[0]) return std::string(prereqLicenseKey_);
            if (prereqLoginName_[0]) return std::string(prereqLoginName_);
            return r.validExample;
        case StartupReqKind::CommandLineArg:
            return prereqCmdArgs_[0] ? std::string(prereqCmdArgs_) : r.validExample;
        default:
            return r.validExample;
        }
    };

    auto applyRequirementPlan = [&](const StartupRequirement& r, StartupPatchStrategy strategy) {
        const std::string candVal = candidateForRequirement(r);
        const StartupRequirementPatchPlan plan = BuildStartupRequirementPatchPlan(
            bin, ctx.staticDisassembler(), r, candVal, strategy);
        if (!plan.ok) {
            prereqPatchStatusOk_ = false;
            prereqPatchStatus_ = plan.error;
            return;
        }
        if (applyPatchBytes(ctx, PatchTarget{ImageVA{plan.targetVA}}, plan.patchedBytes,
                            static_cast<uint32_t>(plan.origBytes.size()), false)) {
            prereqPatchStatusOk_ = true;
            prereqPatchStatus_ = plan.summary;
            prereqOwner_ = {};
            prereqValidationDirty_ = true;
            prereqSmoke_ = {};
            crackmeHelperDirty_ = true;
        } else {
            prereqPatchStatusOk_ = false;
            prereqPatchStatus_ = "Failed to commit FILE patch at 0x" +
                ([](uint64_t v) { char b[32]; std::snprintf(b, sizeof(b), "%llX", static_cast<unsigned long long>(v)); return std::string(b); })(plan.targetVA) + ".";
        }
    };

    // 0. Dedicated Crackme Login & Username-Hash Gate Helper & Patch Generator
    if (!report.packedHidden) {
        const DocumentResultIdentity curOwner = ctx.staticResultIdentity();
        if (crackmeHelperDirty_ ||
            !SameDocumentResultImage(crackmeHelperOwner_, curOwner) ||
            crackmeHelperImageRev_ != bin.imageRevision()) {
            refreshCrackmeLoginHashHelper(ctx);
        }

        ImGui::SeparatorText("Crackme Helper: Login & Username-Hashing Gate Patch Generator");
        ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::panelHeader());
        if (ImGui::BeginChild("##crackme_login_hash_helper", ImVec2(0, 0),
                              ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ImGui::TextWrapped(
                "Analyzes multi-stage login -> username hashing -> comparison gates so bypassing login preserves "
                "state/worker initialization, starts the username hashing stage, and cleanly passes the final comparison.");

            bool rerunHelper = false;
            ImGui::SetNextItemWidth(160.0f * scale);
            rerunHelper |= ImGui::InputTextWithHint("##cm_login_hint", "Login VA / fn / string",
                                                    crackmeLoginHint_, sizeof(crackmeLoginHint_),
                                                    ImGuiInputTextFlags_EnterReturnsTrue);
            if (staticCursorValid_ && !cursorLive_) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Cursor##cm_l")) {
                    std::snprintf(crackmeLoginHint_, sizeof(crackmeLoginHint_), "0x%llX",
                                  static_cast<unsigned long long>(staticCursorVA_));
                    rerunHelper = true;
                }
            }
            ImGui::SameLine();
            ImGui::SetNextItemWidth(160.0f * scale);
            rerunHelper |= ImGui::InputTextWithHint("##cm_hash_hint", "Hash stage VA / fn / string",
                                                    crackmeHashHint_, sizeof(crackmeHashHint_),
                                                    ImGuiInputTextFlags_EnterReturnsTrue);
            if (staticCursorValid_ && !cursorLive_) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Cursor##cm_h")) {
                    std::snprintf(crackmeHashHint_, sizeof(crackmeHashHint_), "0x%llX",
                                  static_cast<unsigned long long>(staticCursorVA_));
                    rerunHelper = true;
                }
            }
            ImGui::SameLine();
            ImGui::SetNextItemWidth(160.0f * scale);
            rerunHelper |= ImGui::InputTextWithHint("##cm_cmp_hint", "Compare gate VA / string",
                                                    crackmeCompareHint_, sizeof(crackmeCompareHint_),
                                                    ImGuiInputTextFlags_EnterReturnsTrue);
            if (staticCursorValid_ && !cursorLive_) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Cursor##cm_c")) {
                    std::snprintf(crackmeCompareHint_, sizeof(crackmeCompareHint_), "0x%llX",
                                  static_cast<unsigned long long>(staticCursorVA_));
                    rerunHelper = true;
                }
            }

            ImGui::SetNextItemWidth(160.0f * scale);
            rerunHelper |= ImGui::InputTextWithHint("##cm_pass_hint", "Pass string hint (optional)",
                                                    crackmePassStrHint_, sizeof(crackmePassStrHint_),
                                                    ImGuiInputTextFlags_EnterReturnsTrue);
            ImGui::SameLine();
            ImGui::SetNextItemWidth(160.0f * scale);
            rerunHelper |= ImGui::InputTextWithHint("##cm_fail_hint", "Fail string hint (optional)",
                                                    crackmeFailStrHint_, sizeof(crackmeFailStrHint_),
                                                    ImGuiInputTextFlags_EnterReturnsTrue);
            ImGui::SameLine();
            if (ImGui::SmallButton("Auto-Detect & Build Patch Plan")) rerunHelper = true;
            ImGui::SameLine();
            if (ImGui::SmallButton("Clear Hints")) {
                crackmeLoginHint_[0] = '\0';
                crackmeHashHint_[0] = '\0';
                crackmeCompareHint_[0] = '\0';
                crackmePassStrHint_[0] = '\0';
                crackmeFailStrHint_[0] = '\0';
                rerunHelper = true;
            }
            if (rerunHelper) {
                refreshCrackmeLoginHashHelper(ctx);
            }

            const auto& cm = crackmeHelperReport_;
            ImGui::TextColored(cm.valid ? theme::col::accent() : theme::col::muted(), "%s", cm.summary.c_str());

            for (const auto& w : cm.warnings) {
                ImGui::TextColored(theme::col::bad(), "[!] %s", w.c_str());
            }

            if (cm.valid) {
                // 3-Stage Pipeline Overview
                if (ui::BeginDataTable("##cm_pipeline", 3,
                        ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_SizingStretchSame)) {
                    ImGui::TableSetupColumn("1. Login Gate (Setup Preserved)");
                    ImGui::TableSetupColumn("2. Username Hashing Stage");
                    ImGui::TableSetupColumn("3. Hash / Login Comparison Gate");
                    ImGui::TableHeadersRow();
                    ImGui::TableNextRow();

                    // Col 0: Login Gate
                    ImGui::TableSetColumnIndex(0);
                    if (cm.loginGate.found) {
                        ui::PushMono();
                        ImGui::Text("%s @ 0x%llX", cm.loginGate.functionName.c_str(),
                                    static_cast<unsigned long long>(cm.loginGate.functionVA));
                        if (cm.loginGate.gateVA) {
                            ImGui::TextColored(theme::col::accent(), "Gate 0x%llX: %s",
                                               static_cast<unsigned long long>(cm.loginGate.gateVA),
                                               cm.loginGate.gateInsn.c_str());
                        }
                        ui::PopMono();
                        if (cm.loginGate.hasStatefulSideEffects) {
                            ui::Badge("PRESERVES STATE WRITES", theme::col::good());
                        }
                        if (!cm.loginGate.matchedEvidence.empty())
                            ImGui::TextDisabled("%s", cm.loginGate.matchedEvidence.c_str());
                        if (ImGui::SmallButton("Jump Login##cm")) {
                            prerequisitesOpen_ = false;
                            mainView_ = 0;
                            navigateTo(ImageVA{cm.loginGate.gateVA ? cm.loginGate.gateVA : cm.loginGate.functionVA});
                        }
                    } else {
                        ImGui::TextDisabled("Not detected (optional: set Login VA/string hint above).");
                    }

                    // Col 1: Username Hash Stage
                    ImGui::TableSetColumnIndex(1);
                    if (cm.hashStage.found) {
                        ui::PushMono();
                        ImGui::Text("%s @ 0x%llX", cm.hashStage.functionName.c_str(),
                                    static_cast<unsigned long long>(cm.hashStage.functionVA));
                        ui::PopMono();
                        if (cm.hashStageDiagnosis.hasActivePatchConflict) {
                            ui::Badge("ACTIVE PATCH CONFLICT", theme::col::bad());
                        } else if (!cm.hashStageDiagnosis.stateDependencies.empty() || !cm.hashStageDiagnosis.callerStartGates.empty()) {
                            ui::Badge("PREREQUISITES TRACED", theme::col::warn());
                        } else {
                            ui::Badge("STAGE LOCATED", theme::col::good());
                        }
                        ImGui::TextDisabled("%zu state dep(s) | %zu caller/starter(s)",
                                            cm.hashStageDiagnosis.stateDependencies.size(),
                                            cm.hashStageDiagnosis.callerStartGates.size());
                        if (!cm.hashStage.matchedEvidence.empty())
                            ImGui::TextDisabled("%s", cm.hashStage.matchedEvidence.c_str());
                        if (ImGui::SmallButton("Jump Hash Fn##cm")) {
                            prerequisitesOpen_ = false;
                            mainView_ = 0;
                            navigateTo(ImageVA{cm.hashStage.functionVA});
                        }
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Full Stage Diagnosis##cm")) {
                            traceStringOrFunctionInPrerequisites(ctx, cm.hashStage.functionVA, cm.hashStage.functionName);
                        }
                    } else {
                        ImGui::TextDisabled("Not detected (set Hash Stage VA/string hint above).");
                    }

                    // Col 2: Compare Gate
                    ImGui::TableSetColumnIndex(2);
                    if (cm.compareGate.found) {
                        ui::PushMono();
                        ImGui::Text("%s @ 0x%llX", cm.compareGate.functionName.c_str(),
                                    static_cast<unsigned long long>(cm.compareGate.gateVA));
                        ImGui::TextColored(theme::col::accent(), "%s", cm.compareGate.gateInsn.c_str());
                        if (!cm.compareGate.compareInsn.empty())
                            ImGui::TextDisabled("Cmp: %s", cm.compareGate.compareInsn.c_str());
                        if (cm.compareGate.passTargetVA || cm.compareGate.failTargetVA) {
                            ImGui::TextDisabled("Pass -> 0x%llX | Fail -> 0x%llX",
                                                static_cast<unsigned long long>(cm.compareGate.passTargetVA),
                                                static_cast<unsigned long long>(cm.compareGate.failTargetVA));
                        }
                        ui::PopMono();
                        if (!cm.compareGate.matchedEvidence.empty())
                            ImGui::TextDisabled("%s", cm.compareGate.matchedEvidence.c_str());
                        if (ImGui::SmallButton("Jump Compare Gate##cm")) {
                            prerequisitesOpen_ = false;
                            mainView_ = 0;
                            navigateTo(ImageVA{cm.compareGate.gateVA});
                        }
                    } else {
                        ImGui::TextDisabled("Not detected (set Compare Gate VA or pass/fail string above).");
                    }
                    ui::EndDataTable();
                }

                // Ordered Patch Plan Generator Table
                if (!cm.patchSteps.empty()) {
                    ImGui::Spacing();
                    if (crackmeStepSelected_.size() != cm.patchSteps.size()) {
                        crackmeStepSelected_.assign(cm.patchSteps.size(), 1);
                        for (size_t i = 0; i < cm.patchSteps.size(); ++i)
                            crackmeStepSelected_[i] = cm.patchSteps[i].safeDefault ? 1 : 0;
                    }

                    auto formatHexBytes = [](const std::vector<uint8_t>& bs) -> std::string {
                        std::string out;
                        char tmp[8];
                        for (size_t i = 0; i < bs.size() && i < 12; ++i) {
                            if (i) out.push_back(' ');
                            std::snprintf(tmp, sizeof(tmp), "%02X", bs[i]);
                            out += tmp;
                        }
                        if (bs.size() > 12) out += " ...";
                        return out;
                    };

                    if (ui::BeginDataTable("##cm_patch_plan", 5,
                            ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                            ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
                        ImGui::TableSetupColumn("Step", ImGuiTableColumnFlags_WidthFixed, 138.0f * scale);
                        ImGui::TableSetupColumn("Target", ImGuiTableColumnFlags_WidthFixed, 155.0f * scale);
                        ImGui::TableSetupColumn("Original -> Patched", ImGuiTableColumnFlags_WidthStretch, 1.25f);
                        ImGui::TableSetupColumn("Why This Step Is Required", ImGuiTableColumnFlags_WidthStretch, 1.85f);
                        ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 155.0f * scale);
                        ImGui::TableHeadersRow();

                        for (size_t si = 0; si < cm.patchSteps.size(); ++si) {
                            const auto& st = cm.patchSteps[si];
                            ImGui::TableNextRow();
                            ImGui::PushID(static_cast<int>(si));

                            ImGui::TableSetColumnIndex(0);
                            bool sel = crackmeStepSelected_[si] != 0;
                            if (st.alreadySatisfied) ImGui::BeginDisabled();
                            if (ImGui::Checkbox("##sel", &sel)) {
                                crackmeStepSelected_[si] = sel ? 1 : 0;
                            }
                            if (st.alreadySatisfied) ImGui::EndDisabled();
                            ImGui::SameLine();
                            const ImVec4 roleCol =
                                st.role == CrackmePatchStepRole::RevertConflictingPatch ? theme::col::bad()
                              : st.role == CrackmePatchStepRole::PreserveLoginAndBypassGate ? theme::col::accent()
                              : st.role == CrackmePatchStepRole::EnableHashStageStart ? theme::col::warn()
                              : theme::col::good();
                            ui::Badge(CrackmePatchStepRoleName(st.role), roleCol);
                            if (st.alreadySatisfied) {
                                ImGui::TextColored(theme::col::good(), "SATISFIED");
                            }

                            ImGui::TableSetColumnIndex(1);
                            ui::PushMono();
                            ImGui::Text("0x%llX", static_cast<unsigned long long>(st.targetVA));
                            ui::PopMono();
                            ImGui::TextDisabled("%s", st.functionName.c_str());

                            ImGui::TableSetColumnIndex(2);
                            ui::PushMono();
                            ImGui::TextDisabled("%s", st.originalInsn.c_str());
                            ImGui::TextColored(theme::col::good(), "-> %s", st.patchedInsn.c_str());
                            ImGui::TextDisabled("[%s] -> [%s]",
                                                formatHexBytes(st.origBytes).c_str(),
                                                formatHexBytes(st.patchedBytes).c_str());
                            ui::PopMono();

                            ImGui::TableSetColumnIndex(3);
                            ImGui::TextUnformatted(st.title.c_str());
                            ImGui::TextWrapped("%s", st.rationale.c_str());
                            for (const auto& pe : st.preservedSideEffects) {
                                ImGui::TextColored(theme::col::good(), "  + %s", pe.c_str());
                            }

                            ImGui::TableSetColumnIndex(4);
                            if (ImGui::SmallButton("Jump")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{st.targetVA});
                            }
                            if (!bin.isMappedImage() && !st.alreadySatisfied && !st.patchedBytes.empty()) {
                                ImGui::SameLine();
                                if (ImGui::SmallButton("Apply Step")) {
                                    if (applyPatchBytes(ctx, PatchTarget{ImageVA{st.targetVA}},
                                                        st.patchedBytes,
                                                        static_cast<uint32_t>(st.origBytes.size()),
                                                        false)) {
                                        prereqPatchStatusOk_ = true;
                                        prereqPatchStatus_ = "Applied crackme step #" + std::to_string(st.order) +
                                                             ": " + st.title;
                                        prereqOwner_ = {};
                                        prereqValidationDirty_ = true;
                                        crackmeHelperDirty_ = true;
                                    } else {
                                        prereqPatchStatusOk_ = false;
                                        prereqPatchStatus_ = "Failed to apply crackme patch step at 0x" +
                                            ([](uint64_t v) { char b[32]; std::snprintf(b, sizeof(b), "%llX", static_cast<unsigned long long>(v)); return std::string(b); })(st.targetVA);
                                    }
                                }
                            }
                            ImGui::PopID();
                        }
                        ui::EndDataTable();
                    }

                    // Batch Apply & Export bar
                    size_t pendingSelected = 0;
                    for (size_t si = 0; si < cm.patchSteps.size(); ++si) {
                        if (crackmeStepSelected_[si] && !cm.patchSteps[si].alreadySatisfied &&
                            !cm.patchSteps[si].patchedBytes.empty()) {
                            ++pendingSelected;
                        }
                    }
                    if (!bin.isMappedImage()) {
                        char applyBundleBtn[80];
                        std::snprintf(applyBundleBtn, sizeof(applyBundleBtn),
                                      "Apply Selected Patch Bundle (%zu step%s)",
                                      pendingSelected, pendingSelected == 1 ? "" : "s");
                        if (pendingSelected == 0) ImGui::BeginDisabled();
                        if (ImGui::Button(applyBundleBtn)) {
                            size_t appliedCount = 0;
                            size_t failedCount = 0;
                            for (size_t si = 0; si < cm.patchSteps.size(); ++si) {
                                const auto& st = cm.patchSteps[si];
                                if (!crackmeStepSelected_[si] || st.alreadySatisfied || st.patchedBytes.empty())
                                    continue;
                                if (applyPatchBytes(ctx, PatchTarget{ImageVA{st.targetVA}},
                                                    st.patchedBytes,
                                                    static_cast<uint32_t>(st.origBytes.size()),
                                                    false)) {
                                    ++appliedCount;
                                } else {
                                    ++failedCount;
                                }
                            }
                            prereqOwner_ = {};
                            prereqValidationDirty_ = true;
                            prereqSmoke_ = {};
                            crackmeHelperDirty_ = true;
                            if (failedCount == 0 && appliedCount > 0) {
                                prereqPatchStatusOk_ = true;
                                prereqPatchStatus_ = "Applied " + std::to_string(appliedCount) +
                                                     " ordered crackme patch step(s) cleanly (login setup preserved, hash stage enabled, comparison gate patched).";
                                ui::Toast(ui::ToastKind::Success, prereqPatchStatus_);
                            } else {
                                prereqPatchStatusOk_ = false;
                                prereqPatchStatus_ = "Applied " + std::to_string(appliedCount) +
                                                     " step(s), " + std::to_string(failedCount) + " failed.";
                                ui::Toast(ui::ToastKind::Warn, prereqPatchStatus_);
                            }
                        }
                        if (pendingSelected == 0) ImGui::EndDisabled();
                        if (validPe && !ctx.staticProject().patches.empty()) {
                            ImGui::SameLine();
                            if (ImGui::Button("Export Safe Patch Launcher (.cmd)...")) {
                                ctx.requestedSavePatchLauncher = true;
                            }
                        }
                    }
                }
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }

    // 1. Discovered Startup Requirements table
    ImGui::SeparatorText("Discovered Startup Prerequisites (What Each Check Does & Ways to Bypass)");
    if (report.requirements.empty()) {
        ImGui::TextDisabled("No explicit startup length, hash/checksum, credential, date, license, or external environment checks detected.");
    } else if (ui::BeginDataTable("##startup_reqs", 6,
                                  ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                                  ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Check Type", ImGuiTableColumnFlags_WidthFixed, 134.0f * scale);
        ImGui::TableSetupColumn("What This Prerequisite Does", ImGuiTableColumnFlags_WidthStretch, 2.2f);
        ImGui::TableSetupColumn("Checked Rules & Pass/Fail", ImGuiTableColumnFlags_WidthStretch, 1.5f);
        ImGui::TableSetupColumn("Valid Example & Auto-Patch", ImGuiTableColumnFlags_WidthFixed, 196.0f * scale);
        ImGui::TableSetupColumn("Gate State", ImGuiTableColumnFlags_WidthFixed, 130.0f * scale);
        ImGui::TableSetupColumn("Navigate & Bypass", ImGuiTableColumnFlags_WidthFixed, 210.0f * scale);
        ImGui::TableHeadersRow();

        for (size_t i = 0; i < report.requirements.size(); ++i) {
            const auto& r = report.requirements[i];
            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(i));

            ImGui::TableSetColumnIndex(0);
            const char* badgeText = !r.checkCategoryLabel.empty()
                ? r.checkCategoryLabel.c_str()
                : StartupReqKindName(r.kind);
            ui::Badge(badgeText,
                      r.kind == StartupReqKind::PackedHidden ? theme::col::warn()
                    : r.proven ? theme::col::good() : theme::col::accent());
            ImGui::TextDisabled("%s (%.0f%%)", r.proven ? "Proven" : "Candidate", r.confidence * 100.0f);

            ImGui::TableSetColumnIndex(1);
            ImGui::TextUnformatted(r.title.c_str());
            if (!r.parameterLocation.empty())
                ImGui::TextDisabled("Inspected Input: %s", r.parameterLocation.c_str());
            const std::string& plainText = !r.whatItChecks.empty() ? r.whatItChecks : r.plainSummary;
            ImGui::TextWrapped("%s", plainText.c_str());
            if (!r.decodedConditionInsn.empty()) {
                ui::PushMono();
                ImGui::TextColored(theme::col::accent(), "Branch: %s", r.decodedConditionInsn.c_str());
                ui::PopMono();
            }
            if (r.hasBranchTargets) {
                ui::PushMono();
                ImGui::TextDisabled("Pass -> 0x%llX  |  Fail -> 0x%llX",
                                    static_cast<unsigned long long>(r.branchPassVA),
                                    static_cast<unsigned long long>(r.branchFailVA));
                ui::PopMono();
            }
            if (!r.callers.empty()) {
                std::string callerLine = "Called by: ";
                for (size_t ci = 0; ci < r.callers.size() && ci < 4; ++ci) {
                    if (ci) callerLine += ", ";
                    callerLine += r.callers[ci];
                }
                ImGui::TextDisabled("%s", callerLine.c_str());
            }
            if (!r.referencedApis.empty()) {
                std::string apiLine = "OS APIs: ";
                for (size_t ai = 0; ai < r.referencedApis.size() && ai < 5; ++ai) {
                    if (ai) apiLine += ", ";
                    apiLine += r.referencedApis[ai];
                }
                ImGui::TextDisabled("%s", apiLine.c_str());
            }
            if (!r.downstreamImpact.empty()) {
                ImGui::TextColored(theme::col::warn(), "Downstream impact: %s", r.downstreamImpact.c_str());
            }
            if (ImGui::IsItemHovered() && !r.evidence.empty()) {
                ImGui::BeginTooltip();
                ImGui::TextDisabled("Instruction & Symbol Evidence:");
                for (const auto& ev : r.evidence) ImGui::BulletText("%s", ev.c_str());
                ImGui::EndTooltip();
            }

            ImGui::TableSetColumnIndex(2);
            if (!r.plainRuleSteps.empty()) {
                for (const auto& step : r.plainRuleSteps) {
                    ImGui::Bullet();
                    ImGui::TextWrapped("%s", step.c_str());
                }
            } else {
                ImGui::TextWrapped("%s", r.expectedFormat.c_str());
            }
            if (!r.onPassOutcome.empty()) {
                ImGui::TextColored(theme::col::good(), "Pass: %s", r.onPassOutcome.c_str());
            }
            if (!r.onFailOutcome.empty()) {
                ImGui::TextColored(theme::col::warn(), "Fail: %s", r.onFailOutcome.c_str());
            }

            ImGui::TableSetColumnIndex(3);
            if (!r.validExample.empty()) {
                ui::PushMono();
                ImGui::TextUnformatted(r.validExample.c_str());
                ui::PopMono();
                if (isUserEditableKind(r.kind)) {
                    if (ImGui::SmallButton("Use Example")) {
                        applyExampleToDraft(r);
                        prereqValidationDirty_ = true;
                    }
                    if (ImGui::IsItemHovered()) {
                        ImGui::SetTooltip("Copy this valid example into the interactive validator below to test length, format, and hash rules.");
                    }
                }
                if (!bin.isMappedImage() && r.kind != StartupReqKind::PackedHidden) {
                    if (isUserEditableKind(r.kind)) ImGui::SameLine();
                    if (ImGui::SmallButton("Patch Example")) {
                        applyRequirementPlan(r, StartupPatchStrategy::PatchValidExample);
                    }
                    if (ImGui::IsItemHovered()) {
                        ImGui::SetTooltip("Write the valid example (0x00-padded) directly into the binary's string/immediate slot.");
                    }
                }
            } else {
                ImGui::TextDisabled("-");
            }

            ImGui::TableSetColumnIndex(4);
            const ImVec4 gcol = r.gateMode == StartupGateMode::BypassedByPatch ? theme::col::good()
                              : r.gateMode == StartupGateMode::InvertedByPatch || r.gateMode == StartupGateMode::ModifiedByPatch ? theme::col::warn()
                              : r.gateMode == StartupGateMode::Enforced ? theme::col::accent()
                              : theme::col::muted();
            ui::Badge(StartupGateModeName(r.gateMode), gcol);
            if (r.hasGateVA) {
                ImGui::TextDisabled(r.gateJumpsToAccept ? "Polarity: jumps-on-pass" : "Polarity: jumps-on-fail");
            }

            ImGui::TableSetColumnIndex(5);
            if (r.hasCheckVA) {
                if (ImGui::SmallButton("Check")) {
                    prerequisitesOpen_ = false;
                    mainView_ = 0;
                    navigateTo(ImageVA{r.checkVA});
                }
            }
            if (r.hasGateVA) {
                if (r.hasCheckVA) ImGui::SameLine();
                if (ImGui::SmallButton("Gate")) {
                    prerequisitesOpen_ = false;
                    mainView_ = 0;
                    navigateTo(ImageVA{r.gateVA});
                }
            }
            if (r.hasGateVA || r.hasCheckVA) {
                ImGui::SameLine();
                const uint64_t bmVa = r.hasGateVA ? r.gateVA : r.checkVA;
                const bool bookmarked = hasBookmarkAt(bmVa);
                if (ImGui::SmallButton(bookmarked ? "Bookmarked" : "Bookmark")) {
                    addOrToggleBookmark(ctx, bmVa, r.title, true);
                }
            }
            if (!bin.isMappedImage() && r.kind != StartupReqKind::PackedHidden) {
                if (r.hasGateVA && r.gateMode == StartupGateMode::Enforced) {
                    if (ImGui::SmallButton("Auto-Bypass Gate")) {
                        applyRequirementPlan(r, StartupPatchStrategy::SmartBypassGate);
                    }
                    if (ImGui::IsItemHovered()) {
                        ImGui::SetTooltip("%s",
                            r.gateJumpsToAccept
                                ? "Rewrites this conditional branch into an unconditional JMP so execution always jumps to the passing path without needing the prerequisite."
                                : "NOPs out this conditional failure jump so execution always falls through to the passing path without needing the prerequisite.");
                    }
                }
                bool checkInExec = false;
                uint64_t checkFileOff = 0;
                if (r.hasCheckVA && bin.vaToOffset(r.checkVA, checkFileOff)) {
                    for (const auto& sec : bin.sections()) {
                        if (sec.executable &&
                            checkFileOff >= sec.rawOffset &&
                            checkFileOff - sec.rawOffset < sec.rawSize) {
                            checkInExec = true;
                            break;
                        }
                    }
                }
                const bool canForceFnReturn =
                    checkInExec &&
                    !r.mayLockProcessIfSkipped &&
                    r.kind != StartupReqKind::StateGate &&
                    r.kind != StartupReqKind::ProcessLock &&
                    r.kind != StartupReqKind::MutexLock &&
                    r.kind != StartupReqKind::IntegrityCheck &&
                    r.kind != StartupReqKind::ConfigFile &&
                    r.kind != StartupReqKind::RegistryState &&
                    r.kind != StartupReqKind::NetworkEndpoint &&
                    r.gateMode != StartupGateMode::BypassedByPatch;
                if (canForceFnReturn) {
                    if (r.hasGateVA && r.gateMode == StartupGateMode::Enforced) ImGui::SameLine();
                    if (ImGui::SmallButton("Force Return 1")) {
                        applyRequirementPlan(r, StartupPatchStrategy::ForceValidatorReturnTrue);
                    }
                    if (ImGui::IsItemHovered()) {
                        ImGui::SetTooltip("Patches pure validator entry at 0x%llX with `mov eax, 1; ret` (B8 01 00 00 00 C3).",
                                          static_cast<unsigned long long>(r.checkVA));
                    }
                } else if (r.mayLockProcessIfSkipped) {
                    if (r.hasGateVA && r.gateMode == StartupGateMode::Enforced) ImGui::SameLine();
                    ui::Badge("LOCK GUARD", theme::col::warn());
                    if (ImGui::IsItemHovered() && !r.lockRiskReason.empty()) {
                        ImGui::SetTooltip("%s", r.lockRiskReason.c_str());
                    }
                }
            }
            ImGui::PopID();
        }
        ui::EndDataTable();
    }

    // 1b. Inter-Procedural Function Start Readiness & Process-Lock Audit
    if (!report.functionReadiness.empty()) {
        ImGui::SeparatorText("Function Start Readiness & Process-Lock Audit");
        ImGui::TextWrapped(
            "Shows which upstream gate controls whether each function starts, which global state flags it writes/reads, "
            "and which downstream stages or synchronization waits may lock the process if it never runs.");
        if (ui::BeginDataTable("##func_readiness", 4,
                               ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                               ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupColumn("Function & Callers", ImGuiTableColumnFlags_WidthStretch, 1.15f);
            ImGui::TableSetupColumn("Start Condition & Gate", ImGuiTableColumnFlags_WidthStretch, 1.45f);
            ImGui::TableSetupColumn("State & Lock Impact If Not Started", ImGuiTableColumnFlags_WidthStretch, 1.65f);
            ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 235.0f * scale);
            ImGui::TableHeadersRow();

            const size_t maxRows = std::min<size_t>(report.functionReadiness.size(), 16u);
            for (size_t fi = 0; fi < maxRows; ++fi) {
                const auto& fr = report.functionReadiness[fi];
                ImGui::TableNextRow();
                ImGui::PushID(static_cast<int>(fi));

                ImGui::TableSetColumnIndex(0);
                ui::PushMono();
                ImGui::Text("%s", fr.functionName.c_str());
                ImGui::TextDisabled("0x%llX", static_cast<unsigned long long>(fr.functionVA));
                ui::PopMono();
                if (fr.mayLockProcess) {
                    ImGui::SameLine();
                    ui::Badge("LOCK RISK", theme::col::bad());
                }
                if (!fr.callers.empty()) {
                    std::string cLine = "Callers: ";
                    for (size_t ci = 0; ci < fr.callers.size() && ci < 3; ++ci) {
                        if (ci) cLine += ", ";
                        cLine += fr.callers[ci];
                    }
                    ImGui::TextDisabled("%s", cLine.c_str());
                } else {
                    ImGui::TextDisabled("No direct static callers");
                }

                ImGui::TableSetColumnIndex(1);
                ImGui::TextWrapped("%s", fr.startConditionSummary.c_str());
                if (fr.hasPrimaryGate) {
                    ui::PushMono();
                    ImGui::TextColored(theme::col::accent(), "0x%llX: %s",
                                       static_cast<unsigned long long>(fr.primaryGateVA),
                                       fr.primaryGateInsn.c_str());
                    ui::PopMono();
                }

                ImGui::TableSetColumnIndex(2);
                if (fr.mayLockProcess) {
                    ImGui::TextColored(theme::col::warn(), "%s", fr.ifNotStartedImpact.c_str());
                } else {
                    ImGui::TextWrapped("%s", fr.ifNotStartedImpact.c_str());
                }
                if (!fr.downstreamDependents.empty()) {
                    std::string depLine = "Dependents: ";
                    for (size_t di = 0; di < fr.downstreamDependents.size() && di < 3; ++di) {
                        if (di) depLine += ", ";
                        depLine += fr.downstreamDependents[di].functionName;
                    }
                    ImGui::TextDisabled("%s", depLine.c_str());
                }
                if (!fr.blockingPrimitives.empty()) {
                    std::string blkLine = "Blocking APIs: ";
                    for (size_t bi = 0; bi < fr.blockingPrimitives.size() && bi < 3; ++bi) {
                        if (bi) blkLine += ", ";
                        blkLine += fr.blockingPrimitives[bi];
                    }
                    ImGui::TextColored(theme::col::bad(), "%s", blkLine.c_str());
                }

                ImGui::TableSetColumnIndex(3);
                if (ImGui::SmallButton("Jump")) {
                    prerequisitesOpen_ = false;
                    mainView_ = 0;
                    navigateTo(ImageVA{fr.functionVA});
                }
                if (fr.hasPrimaryGate) {
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Gate")) {
                        prerequisitesOpen_ = false;
                        mainView_ = 0;
                        navigateTo(ImageVA{fr.primaryGateVA});
                    }
                }
                ImGui::SameLine();
                if (ImGui::SmallButton("Trace Start")) {
                    traceStringOrFunctionInPrerequisites(ctx, fr.functionVA, fr.functionName);
                }
                if (!bin.isMappedImage() && fr.hasPrimaryGate) {
                    if (ImGui::SmallButton("Auto-Bypass Gate")) {
                        StartupRequirement synth;
                        synth.id = "func_readiness_gate_patch";
                        synth.kind = StartupReqKind::StateGate;
                        synth.hasGateVA = true;
                        synth.gateVA = fr.primaryGateVA;
                        synth.gateJumpsToAccept = fr.primaryGateJumpsToAccept;
                        applyRequirementPlan(synth, StartupPatchStrategy::SmartBypassGate);
                    }
                }
                ImGui::PopID();
            }
            ui::EndDataTable();
        }
    }

    // 2. Executable Gate State Inspector (pristine vs active patched bytes)
    if (!report.gates.empty()) {
        ImGui::SeparatorText("Executable Gate State Inspector (Pristine vs Active Bytes)");
        if (ui::BeginDataTable("##startup_gates", 5,
                               ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                               ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupColumn("Gate VA", ImGuiTableColumnFlags_WidthFixed, 115.0f * scale);
            ImGui::TableSetupColumn("Original Instruction", ImGuiTableColumnFlags_WidthStretch, 1.0f);
            ImGui::TableSetupColumn("Active Instruction", ImGuiTableColumnFlags_WidthStretch, 1.0f);
            ImGui::TableSetupColumn("State", ImGuiTableColumnFlags_WidthFixed, 125.0f * scale);
            ImGui::TableSetupColumn("Inspect", ImGuiTableColumnFlags_WidthFixed, 145.0f * scale);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < report.gates.size(); ++i) {
                const auto& g = report.gates[i];
                ImGui::TableNextRow();
                ImGui::PushID(static_cast<int>(i));

                ImGui::TableSetColumnIndex(0);
                ui::PushMono();
                ImGui::Text("0x%llX", static_cast<unsigned long long>(g.gateVA));
                ui::PopMono();

                ImGui::TableSetColumnIndex(1);
                ui::PushMono();
                ImGui::TextUnformatted(g.originalInsn.c_str());
                ui::PopMono();

                ImGui::TableSetColumnIndex(2);
                ui::PushMono();
                ImGui::TextColored(g.mode == StartupGateMode::Enforced ? theme::col::instructionText() : theme::col::warn(),
                                   "%s", g.currentInsn.c_str());
                ui::PopMono();

                ImGui::TableSetColumnIndex(3);
                ui::Badge(StartupGateModeName(g.mode),
                          g.mode == StartupGateMode::BypassedByPatch ? theme::col::good()
                        : g.mode == StartupGateMode::Enforced ? theme::col::accent()
                        : theme::col::warn());
                if (ImGui::IsItemHovered() && !g.plainImpact.empty())
                    ImGui::SetTooltip("%s", g.plainImpact.c_str());

                ImGui::TableSetColumnIndex(4);
                if (ImGui::SmallButton("Assembly")) {
                    prerequisitesOpen_ = false;
                    mainView_ = 0;
                    navigateTo(ImageVA{g.gateVA});
                }
                if (ArchSupportsDecompiler(ctx.staticArch())) {
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Pseudo")) {
                        prerequisitesOpen_ = false;
                        navigateToStaticView(ImageVA{g.gateVA}, DocumentView::Pseudocode);
                    }
                }
                ImGui::PopID();
            }
            ui::EndDataTable();
        }
    }

    // 3. Interactive Candidate Input Validator & Static Gate Smoke Test
    ImGui::SeparatorText("Interactive Candidate Input Validator (Live Length, Format & Hash Diagnostics)");
    bool edited = false;
    ImGui::SetNextItemWidth(175.0f * scale);
    edited |= ImGui::InputText("Login / Input##pr_in", prereqLoginName_, sizeof(prereqLoginName_));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(135.0f * scale);
    edited |= ImGui::InputText("Login Date##pr_in", prereqLoginDate_, sizeof(prereqLoginDate_));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(165.0f * scale);
    edited |= ImGui::InputText("License / Hash Token##pr_in", prereqLicenseKey_, sizeof(prereqLicenseKey_));
    ImGui::SetNextItemWidth(320.0f * scale);
    edited |= ImGui::InputText("Command-Line Args##pr_in", prereqCmdArgs_, sizeof(prereqCmdArgs_));
    ImGui::SameLine();
    if (ImGui::SmallButton("Fill Valid Examples")) {
        for (const auto& r : report.requirements) {
            applyExampleToDraft(r);
        }
        edited = true;
    }
    ImGui::SameLine();
    const bool runSmoke = ImGui::SmallButton("Run Static Gate Smoke Test");

    StartupCandidateInput cand;
    cand.loginName = prereqLoginName_;
    cand.loginDate = prereqLoginDate_;
    cand.licenseKey = prereqLicenseKey_;
    cand.commandLineArgs = prereqCmdArgs_;
    if (edited || prereqValidationDirty_) {
        prereqValidation_ = ValidateStartupCandidate(report, cand);
        prereqValidationDirty_ = false;
    }
    if (runSmoke) {
        std::vector<StartupFunctionSpan> funcSpans;
        funcSpans.reserve(functions_.size());
        for (const auto& f : functions_) funcSpans.push_back({ f.address, f.size, f.name });
        std::vector<StartupStringRef> strRefs;
        strRefs.reserve(std::min<size_t>(strings_.size(), 2048));
        for (size_t i = 0; i < strings_.size() && i < 2048; ++i)
            strRefs.push_back({ strings_[i].address, strings_[i].text });
        const std::vector<uint8_t> pristine = reconstructPristineBytes(bin, ctx.staticProject());
        prereqSmoke_ = SimulateStartupGateSmokeTest(
            bin, ctx.staticDisassembler(), packer, pristine, cand, funcSpans, strRefs);
    }

    ImGui::TextColored(prereqValidation_.packedBlocked ? theme::col::warn()
                     : prereqValidation_.allPassed ? theme::col::good() : theme::col::bad(),
                       "%s", prereqValidation_.summary.c_str());
    for (const auto& chk : prereqValidation_.checks) {
        ImGui::Bullet();
        ImGui::TextColored(chk.passed ? theme::col::good() : theme::col::bad(),
                           "[%s] %s: %s",
                           chk.bypassedByPatch ? "BYPASSED" : (chk.passed ? "PASS" : "FAIL"),
                           chk.title.c_str(), chk.detail.c_str());
    }
    if (prereqSmoke_.ran) {
        ImGui::Spacing();
        ImGui::TextColored(prereqSmoke_.startupAllowed ? theme::col::good() : theme::col::warn(),
                           "%s", prereqSmoke_.headline.c_str());
        for (const auto& step : prereqSmoke_.traceSteps)
            ImGui::TextDisabled("  %s", step.c_str());
    }

    // 3b. Backward State-Gate & Producer Dependency Tracer
    if (!report.packedHidden) {
        ImGui::SeparatorText("Backward State-Gate Tracer (Find Where a Missing Stage Starts)");
        ImGui::TextWrapped(
            "When a crackme stage fails with a message like \"hashing algorithm hasn't started\", flipping that error jump "
            "alone only hides the message without starting the algorithm. Enter the error string, check VA, or state flag VA "
            "below to trace backward to every upstream writer and controlling enabler branch.");

        ImGui::SetNextItemWidth(260.0f * scale);
        const bool enterTrace = ImGui::InputTextWithHint(
            "##prereq_trace_input",
            "Hex VA, function name, or string (e.g. hasn't started / hash)",
            prereqTraceTarget_, sizeof(prereqTraceTarget_),
            ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        const bool runTrace = ImGui::SmallButton("Trace & Diagnose") || enterTrace;
        ImGui::SameLine();
        if (ImGui::SmallButton("Use Cursor VA") && staticCursorValid_ && !cursorLive_) {
            std::snprintf(prereqTraceTarget_, sizeof(prereqTraceTarget_), "0x%llX",
                          static_cast<unsigned long long>(staticCursorVA_));
        }
        if (staticCursorValid_ && !cursorLive_) {
            ImGui::SameLine();
            if (ImGui::SmallButton("Diagnose Cursor Function")) {
                const Func* fn = funcContaining(staticCursorVA_);
                const uint64_t targetVa = fn ? fn->address : staticCursorVA_;
                const std::string lbl = fn ? (annName(ctx, fn->address).empty() ? fn->name : annName(ctx, fn->address)) : "";
                traceStringOrFunctionInPrerequisites(ctx, targetVa, lbl);
            }
        }

        if (runTrace && prereqTraceTarget_[0] != '\0') {
            std::vector<StartupFunctionSpan> funcSpans;
            funcSpans.reserve(functions_.size());
            for (const auto& f : functions_) {
                const std::string custom = annName(ctx, f.address);
                funcSpans.push_back({ f.address, f.size, custom.empty() ? f.name : custom });
            }
            std::vector<StartupStringRef> strRefs;
            strRefs.reserve(std::min<size_t>(strings_.size(), 2048));
            for (size_t i = 0; i < strings_.size() && i < 2048; ++i)
                strRefs.push_back({ strings_[i].address, strings_[i].text });

            uint64_t resolvedVA = 0;
            std::string matchedHint;
            const std::string query(prereqTraceTarget_);
            char* endPtr = nullptr;
            const uint64_t parsed = std::strtoull(query.c_str(), &endPtr, 16);
            if (endPtr && endPtr != query.c_str() && *endPtr == '\0' && parsed != 0) {
                resolvedVA = parsed;
            } else {
                std::string lq = query;
                for (char& ch : lq) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                for (const auto& s : strRefs) {
                    std::string ls = s.text;
                    for (char& ch : ls) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                    if (ls.find(lq) != std::string::npos) {
                        resolvedVA = s.address;
                        matchedHint = s.text;
                        break;
                    }
                }
                if (resolvedVA == 0) {
                    for (const auto& f : funcSpans) {
                        std::string lf = f.name;
                        for (char& ch : lf) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                        if (lf.find(lq) != std::string::npos) {
                            resolvedVA = f.address;
                            matchedHint = f.name;
                            break;
                        }
                    }
                }
            }
            if (resolvedVA != 0) {
                const std::vector<uint8_t> pristine = reconstructPristineBytes(bin, ctx.staticProject());
                prereqCustomTrace_ = TracePrerequisiteStateDependency(
                    bin, ctx.staticDisassembler(), resolvedVA, funcSpans, strRefs, matchedHint);
                prereqStageDiag_ = DiagnoseUnstartedFunctionPrerequisites(
                    bin, ctx.staticDisassembler(), resolvedVA, pristine, funcSpans, strRefs);
                std::span<const uint64_t> knownRefs;
                if (const std::vector<uint64_t>* refs = xrefIndex_.sources(resolvedVA); refs && !refs->empty()) {
                    knownRefs = *refs;
                }
                prereqStringGates_ = FindGatesRoutingToString(
                    bin, ctx.staticDisassembler(), resolvedVA, funcSpans, knownRefs, matchedHint);
                if (!prereqCustomTrace_.valid && !prereqStageDiag_.valid && prereqStringGates_.empty()) {
                    prereqPatchStatusOk_ = false;
                    prereqPatchStatus_ = "No global state flag check, stage starter, or controlling gate found for the supplied target.";
                }
            } else {
                prereqCustomTrace_ = {};
                prereqStageDiag_ = {};
                prereqStringGates_.clear();
                prereqPatchStatusOk_ = false;
                prereqPatchStatus_ = "Could not match \"" + query + "\" to a valid hex VA, function name, or binary string.";
            }
        }

        auto renderTraceCard = [&](const StartupDependencyTrace& tr, const char* cardId) {
            if (!tr.valid) return;
            ImGui::PushID(cardId);
            ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::panelHeader());
            if (ImGui::BeginChild("##dep_trace_card", ImVec2(0, 0),
                                  ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                if (tr.isFunctionStartTrace && !tr.targetFunctionName.empty()) {
                    ImGui::TextColored(theme::col::accent(), "Function-Start & Caller-Gate Trace: %s @ 0x%llX",
                                       tr.targetFunctionName.c_str(),
                                       static_cast<unsigned long long>(tr.targetFunctionVA));
                }
                if (!tr.errorString.empty())
                    ImGui::TextColored(theme::col::warn(), "Downstream Error: \"%s\"", tr.errorString.c_str());
                ImGui::TextColored(theme::col::warn(), tr.isFunctionStartTrace
                    ? "Why this function may not start / lock the process:"
                    : "Why flipping the error branch alone fails:");
                ImGui::TextWrapped("%s", tr.whyNaivePatchFails.c_str());
                if (!tr.lockImpactSummary.empty() && tr.lockImpactSummary != tr.whyNaivePatchFails) {
                    ImGui::TextColored(theme::col::bad(), "Process Lock Impact: %s", tr.lockImpactSummary.c_str());
                }

                if (tr.hasCheckedVarVA) {
                    ImGui::Text("Checked State Variable: ");
                    ImGui::SameLine();
                    ui::PushMono();
                    ImGui::TextColored(theme::col::accent(), "0x%llX (%s)",
                                       static_cast<unsigned long long>(tr.checkedVarVA),
                                       tr.checkedVarLabel.c_str());
                    ui::PopMono();
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Bookmark Flag")) {
                        addOrToggleBookmark(ctx, tr.checkedVarVA, tr.checkedVarLabel, false);
                    }
                }
                for (const auto& step : tr.stepByStepGuide) {
                    ImGui::Bullet();
                    ImGui::TextWrapped("%s", step.c_str());
                }

                if (!tr.writers.empty() && ui::BeginDataTable("##dep_writers", 4,
                        ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_SizingStretchProp)) {
                    ImGui::TableSetupColumn("Upstream Writer", ImGuiTableColumnFlags_WidthStretch, 1.3f);
                    ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch, 1.4f);
                    ImGui::TableSetupColumn("Controlling Enabler Gate", ImGuiTableColumnFlags_WidthStretch, 1.5f);
                    ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 290.0f * scale);
                    ImGui::TableHeadersRow();

                    for (size_t wi = 0; wi < tr.writers.size(); ++wi) {
                        const auto& w = tr.writers[wi];
                        ImGui::TableNextRow();
                        ImGui::PushID(static_cast<int>(wi));

                        ImGui::TableSetColumnIndex(0);
                        ui::PushMono();
                        ImGui::Text("0x%llX", static_cast<unsigned long long>(w.writeVA));
                        ui::PopMono();
                        ImGui::TextDisabled("%s (%s)", w.functionName.c_str(),
                                            w.isEnablingWrite ? "Starts stage" : "Resets flag");

                        ImGui::TableSetColumnIndex(1);
                        ui::PushMono();
                        ImGui::TextWrapped("%s", w.instructionText.c_str());
                        ui::PopMono();

                        ImGui::TableSetColumnIndex(2);
                        if (w.hasEnablerGate) {
                            ui::PushMono();
                            ImGui::TextColored(theme::col::accent(), "0x%llX: %s",
                                               static_cast<unsigned long long>(w.enablerGateVA),
                                               w.enablerGateInsn.c_str());
                            ui::PopMono();
                            ImGui::TextWrapped("%s", w.enablerSummary.c_str());
                        } else {
                            ImGui::TextDisabled("Unconditional write inside %s (inspect callers)", w.functionName.c_str());
                        }

                        ImGui::TableSetColumnIndex(3);
                        if (ImGui::SmallButton("Jump Writer")) {
                            prerequisitesOpen_ = false;
                            mainView_ = 0;
                            navigateTo(ImageVA{w.writeVA});
                        }
                        ImGui::SameLine();
                        if (ImGui::SmallButton("BM Writer")) {
                            addOrToggleBookmark(ctx, w.writeVA, "Writer: " + w.functionName, false);
                        }
                        if (w.hasEnablerGate) {
                            if (ImGui::SmallButton("Jump Gate")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{w.enablerGateVA});
                            }
                            ImGui::SameLine();
                            if (ImGui::SmallButton("BM Gate")) {
                                addOrToggleBookmark(ctx, w.enablerGateVA, "Enabler Gate: " + w.functionName, false);
                            }
                            if (!bin.isMappedImage() && w.isEnablingWrite) {
                                ImGui::SameLine();
                                if (ImGui::SmallButton("Auto-Bypass Gate")) {
                                    StartupRequirement synth;
                                    synth.id = "enabler_gate_patch";
                                    synth.kind = StartupReqKind::StateGate;
                                    synth.hasGateVA = true;
                                    synth.gateVA = w.enablerGateVA;
                                    synth.gateJumpsToAccept = w.enablerGateJumpsToAccept;
                                    applyRequirementPlan(synth, StartupPatchStrategy::SmartBypassGate);
                                }
                            }
                        }
                        ImGui::PopID();
                    }
                    ui::EndDataTable();
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleColor();
            ImGui::PopID();
        };

        int autoCount = 0;
        for (size_t ri = 0; ri < report.requirements.size(); ++ri) {
            if (report.requirements[ri].dependencyTrace.valid) {
                char cid[32];
                std::snprintf(cid, sizeof(cid), "auto_trace_%zu", ri);
                renderTraceCard(report.requirements[ri].dependencyTrace, cid);
                ++autoCount;
            }
        }
        if (prereqStageDiag_.valid) {
            ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::panelHeader());
            if (ImGui::BeginChild("##stage_diag_card", ImVec2(0, 0),
                                  ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                ImGui::TextColored(theme::col::accent(), "Unstarted-Stage Prerequisite Diagnosis: %s @ 0x%llX",
                                   prereqStageDiag_.targetFunctionName.c_str(),
                                   static_cast<unsigned long long>(prereqStageDiag_.targetFunctionVA));
                ImGui::TextWrapped("%s", prereqStageDiag_.summary.c_str());

                if (prereqStageDiag_.hasActivePatchConflict) {
                    ImGui::Spacing();
                    ui::Badge("ACTIVE PATCH CONFLICT", theme::col::bad());
                    for (const auto& conflict : prereqStageDiag_.activePatchConflicts) {
                        ImGui::TextColored(theme::col::bad(), "  %s", conflict.c_str());
                    }
                }

                if (!prereqStageDiag_.orderedFixPlan.empty()) {
                    ImGui::Spacing();
                    ImGui::TextColored(theme::col::good(), "Ordered Recovery Checklist:");
                    for (const auto& step : prereqStageDiag_.orderedFixPlan) {
                        ImGui::Bullet();
                        ImGui::TextWrapped("%s", step.c_str());
                    }
                }

                if (!prereqStageDiag_.stateDependencies.empty() && ui::BeginDataTable("##stage_deps", 4,
                        ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_SizingStretchProp)) {
                    ImGui::TableSetupColumn("Required State Var", ImGuiTableColumnFlags_WidthStretch, 1.15f);
                    ImGui::TableSetupColumn("Checked By", ImGuiTableColumnFlags_WidthStretch, 1.25f);
                    ImGui::TableSetupColumn("Primary Upstream Initializer & Gate", ImGuiTableColumnFlags_WidthStretch, 1.65f);
                    ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 275.0f * scale);
                    ImGui::TableHeadersRow();

                    for (size_t di = 0; di < prereqStageDiag_.stateDependencies.size(); ++di) {
                        const auto& dep = prereqStageDiag_.stateDependencies[di];
                        ImGui::TableNextRow();
                        ImGui::PushID(static_cast<int>(di));

                        ImGui::TableSetColumnIndex(0);
                        ui::PushMono();
                        ImGui::TextColored(theme::col::accent(), "0x%llX", static_cast<unsigned long long>(dep.stateVarVA));
                        ui::PopMono();
                        if (dep.bypassedByActivePatch) {
                            ImGui::SameLine();
                            ui::Badge("SKIPPED BY PATCH", theme::col::bad());
                        } else if (dep.guardedEarlyExit) {
                            ImGui::SameLine();
                            ui::Badge("GUARDED", theme::col::warn());
                        }

                        ImGui::TableSetColumnIndex(1);
                        ui::PushMono();
                        ImGui::Text("%s @ 0x%llX", dep.checkFunctionName.c_str(),
                                    static_cast<unsigned long long>(dep.checkSiteVA));
                        ImGui::TextDisabled("%s", dep.checkInsn.c_str());
                        ui::PopMono();

                        ImGui::TableSetColumnIndex(2);
                        if (!dep.writers.empty()) {
                            const auto& w = dep.writers.front();
                            ui::PushMono();
                            ImGui::Text("%s @ 0x%llX: %s", w.functionName.c_str(),
                                        static_cast<unsigned long long>(w.writeVA),
                                        w.instructionText.c_str());
                            if (w.hasEnablerGate) {
                                ImGui::TextColored(theme::col::accent(), "Gate 0x%llX: %s",
                                                   static_cast<unsigned long long>(w.enablerGateVA),
                                                   w.enablerGateInsn.c_str());
                            }
                            ui::PopMono();
                        } else {
                            ImGui::TextDisabled("No direct static writer found (check pointer/heap setup)");
                        }
                        if (dep.bypassedByActivePatch && !dep.conflictDetail.empty()) {
                            ImGui::TextColored(theme::col::bad(), "%s", dep.conflictDetail.c_str());
                        }

                        ImGui::TableSetColumnIndex(3);
                        if (ImGui::SmallButton("Jump Check")) {
                            prerequisitesOpen_ = false;
                            mainView_ = 0;
                            navigateTo(ImageVA{dep.checkSiteVA});
                        }
                        if (dep.bypassedByActivePatch && dep.conflictingPatchVA != 0) {
                            ImGui::SameLine();
                            if (ImGui::SmallButton("Jump Patch")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{dep.conflictingPatchVA});
                            }
                        }
                        if (!dep.writers.empty()) {
                            const auto& w = dep.writers.front();
                            ImGui::SameLine();
                            if (ImGui::SmallButton("Jump Writer")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{w.writeVA});
                            }
                            if (w.hasEnablerGate) {
                                if (ImGui::SmallButton("Jump Gate")) {
                                    prerequisitesOpen_ = false;
                                    mainView_ = 0;
                                    navigateTo(ImageVA{w.enablerGateVA});
                                }
                                if (!bin.isMappedImage() && w.isEnablingWrite) {
                                    ImGui::SameLine();
                                    if (ImGui::SmallButton("Auto-Bypass Gate")) {
                                        StartupRequirement synth;
                                        synth.id = "stage_dep_gate_patch";
                                        synth.kind = StartupReqKind::StateGate;
                                        synth.hasGateVA = true;
                                        synth.gateVA = w.enablerGateVA;
                                        synth.gateJumpsToAccept = w.enablerGateJumpsToAccept;
                                        applyRequirementPlan(synth, StartupPatchStrategy::SmartBypassGate);
                                    }
                                }
                            }
                        }
                        ImGui::PopID();
                    }
                    ui::EndDataTable();
                }

                if (!prereqStageDiag_.callerStartGates.empty() && ui::BeginDataTable("##stage_starters", 3,
                        ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_SizingStretchProp)) {
                    ImGui::TableSetupColumn("Caller / Callback Registration", ImGuiTableColumnFlags_WidthStretch, 1.45f);
                    ImGui::TableSetupColumn("Controlling Start Gate", ImGuiTableColumnFlags_WidthStretch, 1.45f);
                    ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 250.0f * scale);
                    ImGui::TableHeadersRow();

                    for (size_t si = 0; si < prereqStageDiag_.callerStartGates.size(); ++si) {
                        const auto& cg = prereqStageDiag_.callerStartGates[si];
                        ImGui::TableNextRow();
                        ImGui::PushID(static_cast<int>(si));

                        ImGui::TableSetColumnIndex(0);
                        ui::PushMono();
                        ImGui::Text("%s @ 0x%llX", cg.functionName.c_str(), static_cast<unsigned long long>(cg.writeVA));
                        ui::PopMono();
                        ImGui::TextDisabled("%s", cg.instructionText.c_str());

                        ImGui::TableSetColumnIndex(1);
                        if (cg.hasEnablerGate) {
                            ui::PushMono();
                            ImGui::TextColored(theme::col::accent(), "0x%llX: %s",
                                               static_cast<unsigned long long>(cg.enablerGateVA),
                                               cg.enablerGateInsn.c_str());
                            ui::PopMono();
                        } else {
                            ImGui::TextDisabled("Unconditional inside %s", cg.functionName.c_str());
                        }

                        ImGui::TableSetColumnIndex(2);
                        if (ImGui::SmallButton("Jump Starter")) {
                            prerequisitesOpen_ = false;
                            mainView_ = 0;
                            navigateTo(ImageVA{cg.writeVA});
                        }
                        if (cg.hasEnablerGate) {
                            ImGui::SameLine();
                            if (ImGui::SmallButton("Jump Gate")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{cg.enablerGateVA});
                            }
                            if (!bin.isMappedImage()) {
                                ImGui::SameLine();
                                if (ImGui::SmallButton("Auto-Bypass")) {
                                    StartupRequirement synth;
                                    synth.id = "stage_starter_gate_patch";
                                    synth.kind = StartupReqKind::StateGate;
                                    synth.hasGateVA = true;
                                    synth.gateVA = cg.enablerGateVA;
                                    synth.gateJumpsToAccept = cg.enablerGateJumpsToAccept;
                                    applyRequirementPlan(synth, StartupPatchStrategy::SmartBypassGate);
                                }
                            }
                        }
                        ImGui::PopID();
                    }
                    ui::EndDataTable();
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleColor();
        }

        if (!prereqStringGates_.empty()) {
            ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::panelHeader());
            if (ImGui::BeginChild("##string_gate_routes", ImVec2(0, 0),
                                  ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                ImGui::TextColored(theme::col::accent(), "String -> Controlling Gate Routes (%zu)",
                                   prereqStringGates_.size());
                if (ui::BeginDataTable("##str_gates_tbl", 4,
                        ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_SizingStretchProp)) {
                    ImGui::TableSetupColumn("Controlling Gate", ImGuiTableColumnFlags_WidthStretch, 1.35f);
                    ImGui::TableSetupColumn("Compare / Path", ImGuiTableColumnFlags_WidthStretch, 1.25f);
                    ImGui::TableSetupColumn("String Reference", ImGuiTableColumnFlags_WidthStretch, 1.35f);
                    ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 230.0f * scale);
                    ImGui::TableHeadersRow();

                    for (size_t gi = 0; gi < prereqStringGates_.size(); ++gi) {
                        const auto& rt = prereqStringGates_[gi];
                        ImGui::TableNextRow();
                        ImGui::PushID(static_cast<int>(gi));

                        ImGui::TableSetColumnIndex(0);
                        ui::PushMono();
                        ImGui::TextColored(theme::col::accent(), "0x%llX: %s",
                                           static_cast<unsigned long long>(rt.gateVA),
                                           rt.gateInsn.c_str());
                        ui::PopMono();
                        ImGui::TextDisabled("%s (%d hop%s)", rt.gateFunctionName.c_str(),
                                            rt.callerHops, rt.callerHops == 1 ? "" : "s");

                        ImGui::TableSetColumnIndex(1);
                        if (!rt.compareInsn.empty()) {
                            ui::PushMono();
                            ImGui::TextUnformatted(rt.compareInsn.c_str());
                            ui::PopMono();
                        }
                        ImGui::TextDisabled("%s", rt.gateJumpsToString ? "Branch taken -> string" : "Fall-through -> string");

                        ImGui::TableSetColumnIndex(2);
                        ui::PushMono();
                        ImGui::Text("Ref 0x%llX (%s)", static_cast<unsigned long long>(rt.refCodeVA),
                                    rt.refFunctionName.c_str());
                        ui::PopMono();
                        if (!rt.stringText.empty())
                            ImGui::TextDisabled("\"%s\"", rt.stringText.c_str());

                        ImGui::TableSetColumnIndex(3);
                        if (ImGui::SmallButton("Jump Gate")) {
                            prerequisitesOpen_ = false;
                            mainView_ = 0;
                            navigateTo(ImageVA{rt.gateVA});
                        }
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Jump Ref")) {
                            prerequisitesOpen_ = false;
                            mainView_ = 0;
                            navigateTo(ImageVA{rt.refCodeVA});
                        }
                        ImGui::SameLine();
                        if (ImGui::SmallButton("BM")) {
                            addOrToggleBookmark(ctx, rt.gateVA, "Gate -> " + rt.stringText, true);
                        }
                        ImGui::PopID();
                    }
                    ui::EndDataTable();
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleColor();
        }

        if (prereqCustomTrace_.valid) {
            renderTraceCard(prereqCustomTrace_, "custom_trace");
        } else if (autoCount == 0 && !prereqStageDiag_.valid && prereqStringGates_.empty()) {
            ImGui::TextDisabled("No uninitialized-stage error strings auto-detected yet — enter a string, function name, or VA above to trace backward.");
        }
    }

    // 4. Deterministic Sandboxed Snippet Emulator
    if (ctx.staticDisassembler() && !report.packedHidden) {
        ImGui::SeparatorText("Sandboxed Snippet Emulator (x86/x64)");
        uint64_t emuStartVA = bin.hasEntryPoint() ? bin.entryPointVA() : 0;
        for (const auto& r : report.requirements) {
            if (r.hasCheckVA && r.kind != StartupReqKind::ConfigFile &&
                r.kind != StartupReqKind::RegistryState && r.kind != StartupReqKind::NetworkEndpoint) {
                emuStartVA = r.checkVA;
                break;
            }
        }
        if (staticCursorValid_ && !cursorLive_) {
            if (const Func* fn = funcContaining(staticCursorVA_))
                emuStartVA = fn->address;
        }
        ImGui::SetNextItemWidth(100.0f * scale);
        ImGui::InputInt("Max Steps##pr_emu_steps", &prereqSnippetMaxSteps_, 16, 64);
        prereqSnippetMaxSteps_ = std::clamp(prereqSnippetMaxSteps_, 8, 512);
        ImGui::SameLine();
        ImGui::Checkbox("Follow Internal Calls##pr_emu_calls", &prereqSnippetFollowCalls_);
        ImGui::SameLine();
        char emuBtn[64];
        std::snprintf(emuBtn, sizeof(emuBtn), "Emulate Snippet @ 0x%llX",
                      static_cast<unsigned long long>(emuStartVA));
        if (emuStartVA != 0 && ImGui::SmallButton(emuBtn)) {
            SnippetEmulatorRequest emuReq;
            emuReq.startVA = emuStartVA;
            emuReq.maxSteps = static_cast<uint32_t>(prereqSnippetMaxSteps_);
            emuReq.followInternalCalls = prereqSnippetFollowCalls_;
            const bool win64 = bin.is64Bit() &&
                (bin.format() == BinFormat::PE32Plus || bin.format() == BinFormat::PE32);
            if (prereqLoginName_[0])
                emuReq.stringSeeds.push_back({ win64 ? "rcx" : "rdi", prereqLoginName_ });
            if (prereqLoginDate_[0])
                emuReq.stringSeeds.push_back({ win64 ? "rdx" : "rsi", prereqLoginDate_ });
            if (prereqLicenseKey_[0])
                emuReq.stringSeeds.push_back({ win64 ? "r8" : "rdx", prereqLicenseKey_ });
            prereqSnippetResult_ = EmulateBinarySnippet(bin, ctx.staticDisassembler(), emuReq);
        }
        if (prereqSnippetResult_.ok) {
            ui::PushMono();
            ImGui::Text("Steps: %u | Stop: %s | Final RIP: 0x%llX | RAX: 0x%llX",
                        prereqSnippetResult_.stepsExecuted,
                        SnippetStopReasonName(prereqSnippetResult_.stopReason),
                        static_cast<unsigned long long>(prereqSnippetResult_.finalVA),
                        static_cast<unsigned long long>(prereqSnippetResult_.finalRegisters.rax));
            ui::PopMono();
            const size_t previewRows = std::min<size_t>(prereqSnippetResult_.trace.size(), 16u);
            for (size_t s = 0; s < previewRows; ++s) {
                const auto& tr = prereqSnippetResult_.trace[s];
                ui::PushMono();
                ImGui::TextDisabled("#%02u 0x%llX  %-30s  %s %s",
                                    tr.step,
                                    static_cast<unsigned long long>(tr.va),
                                    tr.instructionText.c_str(),
                                    tr.regDeltaSummary.c_str(),
                                    tr.note.c_str());
                ui::PopMono();
            }
        }
    }

    ImGui::PopTextWrapPos();
    ImGui::PopStyleVar();
}

void BinaryViewTab::renderBpGutterPopup(AppContext& ctx) {
    if (!ImGui::BeginPopup("bp_gutter_ctx")) return;
    const DbgSnapshot& snap = *frameSnap_;
    const uint64_t va = bpGutterPopupVa_;
    const bool live = bpGutterPopupLive_;
    const bool hasBp = live
        ? (findLiveBreakpoint(snap, va) != nullptr)
        : (breakpoints_.count(va) != 0);
    const bool disabled = !live && disabledBreakpoints_.count(va) != 0;

    char hdr[64];
    std::snprintf(hdr, sizeof(hdr), "%s Breakpoint @ 0x%llX",
                  live ? "LIVE" : "FILE", static_cast<unsigned long long>(va));
    ImGui::TextDisabled("%s", hdr);
    ImGui::Separator();

    if (!live) {
        if (ImGui::MenuItem(hasBp ? "Remove breakpoint" : "Set breakpoint")) {
            toggleBreakpoint(ctx, va);
            ImGui::CloseCurrentPopup();
        }
        if (hasBp) {
            if (ImGui::MenuItem(disabled ? "Enable (arm) breakpoint" : "Pause (disable) breakpoint")) {
                setBreakpointEnabled(ctx, va, true, va, disabled);
                ImGui::CloseCurrentPopup();
            }
            uint64_t runtimeVa = 0;
            const bool canHw = staticBreakpointRuntimeVA(ctx, va, runtimeVa);
            const HwBreakpointInfo* hw = nullptr;
            if (canHw) {
                for (const auto& h : snap.hwBreakpoints)
                    if (h.address == runtimeVa) { hw = &h; break; }
            }
            if (ImGui::MenuItem(hw ? "Remove Hardware Execute BP (DR)" : "Arm Hardware Execute BP (DR0-DR3)",
                                nullptr, hw != nullptr, canHw)) {
                if (hw || acceptListingInstructionBoundary(ctx, va))
                    submitHardwareBreakpointEdit(ctx, snap, hw, RuntimeVA{runtimeVa}, HwKind::Execute, 1, hw != nullptr);
                ImGui::CloseCurrentPopup();
            }
            ImGui::Separator();
            ImGui::SetNextItemWidth(220.0f * theme::UiScale());
            const bool enter = ImGui::InputTextWithHint("##bp_gutter_cond", "Condition (e.g. rax==0)",
                                                        bpCondDraft_, sizeof(bpCondDraft_),
                                                        ImGuiInputTextFlags_EnterReturnsTrue);
            ImGui::SetNextItemWidth(100.0f * theme::UiScale());
            ImGui::InputInt("Every N hits##bp_gutter_n", &bpEveryNDraft_, 1, 10);
            bpEveryNDraft_ = std::clamp(bpEveryNDraft_, 1, 1000000);
            if (ImGui::Button("Apply condition / hit rule") || enter) {
                std::string err;
                if (setFileBreakpointCondition(ctx, va, bpCondDraft_, false, nullptr, &err)) {
                    (void)applyFileBreakpointEdit(ctx, SetDocumentBreakpointEveryN{ImageVA{va}, static_cast<uint32_t>(bpEveryNDraft_)},
                                                  "breakpoint hit interval", nullptr, &err);
                    bpGutterError_.clear();
                    ImGui::CloseCurrentPopup();
                } else {
                    bpGutterError_ = err;
                }
            }
            if (!bpGutterError_.empty())
                ImGui::TextColored(theme::col::bad(), "%s", bpGutterError_.c_str());
        }
    } else {
        const SwBreakpointInfo* info = findLiveBreakpoint(snap, va);
        const HwBreakpointInfo* hw = nullptr;
        for (const auto& h : snap.hwBreakpoints) if (h.address == va && !h.mappingRetired) { hw = &h; break; }
        const bool preserveIntegrity = ctx.debug.antiDebugPolicy().preserveCodeIntegrity;
        if (preserveIntegrity && !info) {
            if (ImGui::MenuItem(hw ? "Remove live breakpoint (Stealth HW DR)" : "Set live breakpoint (Stealth HW DR)")) {
                submitHardwareBreakpointEdit(ctx, snap, hw, RuntimeVA{va}, HwKind::Execute, 1, hw != nullptr);
                ImGui::CloseCurrentPopup();
            }
        } else {
            if (ImGui::MenuItem(info ? "Remove live breakpoint" : "Set live breakpoint")) {
                if (info)
                    submitSoftwareBreakpointEdit(ctx, snap, DebugSoftwareBreakpointRemove{info->id});
                else
                    createSoftwareBreakpoint(ctx, snap, RuntimeVA{va});
                ImGui::CloseCurrentPopup();
            }
            if (info) {
                if (ImGui::MenuItem(info->enabled ? "Pause live breakpoint" : "Enable live breakpoint")) {
                    submitSoftwareBreakpointEdit(ctx, snap, DebugSoftwareBreakpointEnabled{info->id, !info->enabled});
                    ImGui::CloseCurrentPopup();
                }
            }
            if (ImGui::MenuItem(hw ? "Remove Hardware Execute BP (DR)" : "Arm Hardware Execute BP (DR0-DR3)",
                                nullptr, hw != nullptr, snap.attached())) {
                submitHardwareBreakpointEdit(ctx, snap, hw, RuntimeVA{va}, HwKind::Execute, 1, hw != nullptr);
                ImGui::CloseCurrentPopup();
            }
        }
    }
    ImGui::EndPopup();
}

void BinaryViewTab::renderFunctionAbiGuideSection(AppContext& ctx) {
    if (cursorLive_ || !staticCursorValid_ || !ctx.staticBinary().loaded()) return;
    const Func* fn = funcContaining(staticCursorVA_);
    if (!fn) return;
    const StartupRequirementsReport& reqRep = ensureStartupRequirements(ctx);
    const std::string customName = annName(ctx, fn->address);
    const PlainFunctionGuide guide = BuildPlainFunctionGuide(
        ctx.staticBinary(), ctx.staticDisassembler(), fn->address, fn->size,
        customName.empty() ? fn->name : customName,
        customName.empty() && fn->guessed, &reqRep);

    ImGui::Spacing();
    ui::PaneHeading("Function ABI & Job Guide", guide.abiConvention.c_str());
    ImGui::TextWrapped("%s", guide.jobSummary.c_str());
    for (const auto& p : guide.parameters)
        ImGui::BulletText("%s", p.c_str());
    ImGui::TextDisabled("Return: %s", guide.returnContract.c_str());
    for (const auto& c : guide.callerExpectations)
        ImGui::TextColored(theme::col::accent(), "%s", c.c_str());
    if (ImGui::SmallButton("Open Startup Prerequisites & Validator"))
        prerequisitesOpen_ = true;
}

} // namespace ds
