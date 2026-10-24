#include "BinaryViewTab.h"
#include "../Core/CodeByteSignatureBuilder.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "imgui.h"
#include <algorithm>
#include <cstdio>
#include <set>
#include <windows.h>

namespace ds {
namespace {
bool behaviorModule(AppContext& ctx, const DbgSnapshot* snap, AttachedModuleIdentity& identity) {
    uint64_t base = 0, size = 0;
    if (!snap || !snap->attached() || !ctx.debuggerRuntimeImage(*snap, base, size)) return false;
    for (const auto& m : snap->modules) if (m.base == base && m.size == size && m.loadGeneration && !m.path.empty()) {
        identity = {m.base, m.size, m.name, m.path, m.loadGeneration}; return true;
    }
    return false;
}
void behaviorAddress(uint64_t va, char (&text)[40]) {
    std::snprintf(text, sizeof(text), "0x%llX", static_cast<unsigned long long>(va));
}
uint64_t behaviorTypeDigest(const TypeRegistry& registry) {
    uint64_t hash = 1469598103934665603ull;
    const auto number = [&](uint64_t value) { for (unsigned i=0;i<8;++i) { hash ^= value & 255; hash *= 1099511628211ull; value >>= 8; } };
    const auto text = [&](const std::string& value) { number(value.size()); for (unsigned char ch:value) { hash ^= ch; hash *= 1099511628211ull; } };
    number(registry.types.size()); number(registry.applications.size());
    for (const auto& type:registry.types) {
        number(type.id);number(static_cast<uint64_t>(type.kind));number(type.sizeBytes);text(type.name);number(type.fields.size());
        for(const auto& field:type.fields) {number(field.id);number(field.typeId);number(field.offsetBytes);text(field.name);}
    }
    for(const auto& application:registry.applications) {number(application.address);number(application.typeId);text(application.name);}
    return hash;
}
}

uint64_t BinaryViewTab::behaviorTypeMetadataDigest(const AppContext& ctx) const {
    return behaviorTypeDigest(ctx.staticProject().typeRegistry);
}
bool BinaryViewTab::behaviorTraceCurrent(AppContext& ctx) {
    // Type applications also exist in ephemeral/mapped documents, where the
    // persistence revision intentionally does not advance. Check the actual
    // bounded metadata without allocating or relying on save-state counters.
    if (behavior_.typeMetadataDigest != behaviorTypeMetadataDigest(ctx)) return false;
    const auto& cache = ctx.staticAnalysisCache();
    AttachedModuleIdentity module;
    return ctx.staticBinary().loaded() && !functionsDirty_ && !patchRefresh_.pending() &&
        behavior_.imageSerial == investigationImageSerial_ &&
        behavior_.imageRevision == ctx.staticBinary().imageRevision() &&
        behavior_.epoch == ctx.staticAnalysis().epoch() &&
        behavior_.decoder == ctx.staticDecoderConfig() &&
        (behavior_.waiting || behavior_.functionsGeneration == functionsGen_) &&
        behavior_.namesGeneration == namesGen_ &&
        (behavior_.waiting || (cache.matches(ctx.staticBinary(), behavior_.epoch) && cache.xrefs == behavior_.xrefs &&
            (!cache.codeData || (cache.xrefs && cache.xrefs->classificationScopeDigest == cache.codeData->scopeDigest)))) &&
        (!behavior_.subjectTarget.valid() || (ctx.debug.memorySessionMatches(behavior_.subjectTarget) &&
            behaviorModule(ctx, frameSnap_, module) && AttachedModuleIdentityMatches(behavior_.subjectModule, module)));
}
void BinaryViewTab::retireBehaviorGuesses() {
    bool changed = false;
    for (auto& f : functions_) {
        const auto it = behavior_.appliedGuesses.find(f.address);
        if (it == behavior_.appliedGuesses.end() || f.name != it->second.appliedName || !f.guessed) continue;
        f.name = it->second.oldName; f.guessed = it->second.wasGuessed;
        if (it->second.oldReason.empty()) guessReason_.erase(f.address);
        else guessReason_[f.address] = it->second.oldReason;
        changed = true;
    }
    behavior_.appliedGuesses.clear();
    if (changed) { funcIndexDirty_ = true; invalidateNameDependentCaches(); }
}
void BinaryViewTab::requestBehaviorTrace(AppContext& ctx, uint64_t functionVA, bool functionValid,
                                         const std::string& query) {
    const std::string ownedQuery = query;
    if (behavior_.cancellation) behavior_.cancellation->store(true, std::memory_order_release);
    retireBehaviorGuesses();
    behavior_.open = behavior_.focus = true;
    behavior_.pending = behavior_.waiting = false; behavior_.result.reset();
    ++behavior_.requestId; if (!behavior_.requestId) ++behavior_.requestId;
    behavior_.functionVA = functionVA; behavior_.functionValid = functionValid;
    behavior_.imageSerial = investigationImageSerial_;
    behavior_.imageRevision = ctx.staticBinary().imageRevision();
    behavior_.epoch = ctx.staticAnalysis().epoch(); behavior_.decoder = ctx.staticDecoderConfig();
    behavior_.namesGeneration = namesGen_;
    behavior_.typeMetadataRevision = ctx.projectRevision;
    behavior_.typeMetadataDigest = behaviorTypeMetadataDigest(ctx);
    std::snprintf(behavior_.subjectQuery, sizeof(behavior_.subjectQuery), "%s", ownedQuery.c_str());
    if (!ctx.staticBinary().loaded() || !ArchIsX86_32Or64(ctx.staticArch())) {
        behavior_.status = "Open an analyzed x86/x64 image to investigate behavior."; return;
    }
    if (functionsDirty_ || patchRefresh_.pending()) {
        behavior_.status = "Analysis is refreshing. Retry after it finishes."; return;
    }
    behavior_.cancellation = std::make_shared<std::atomic<bool>>(false);
    behavior_.waiting = true; behavior_.idleFrames = 0;
    behavior_.status = "Preparing functions and references...";
    const auto& cache = ctx.staticAnalysisCache();
    if (!cache.matches(ctx.staticBinary(), behavior_.epoch) || !cache.functions || !cache.xrefs)
        queueStringActionDependencies(ctx, K_Funcs | K_Xref);
    advanceBehaviorTrace(ctx);
}
void BinaryViewTab::advanceBehaviorTrace(AppContext& ctx) {
    if (!(behavior_.waiting || behavior_.pending || behavior_.result)) return;
    if (!behaviorTraceCurrent(ctx)) {
        if (behavior_.cancellation) behavior_.cancellation->store(true, std::memory_order_release);
        retireBehaviorGuesses(); behavior_.pending = behavior_.waiting = false; behavior_.result.reset();
        behavior_.status = "Evidence retired after an image, analysis, label, or live-session change. Investigate again to refresh.";
        return;
    }
    if (behavior_.waiting) {
        const auto& cache = ctx.staticAnalysisCache();
        if (cache.matches(ctx.staticBinary(), behavior_.epoch) && cache.functions && cache.xrefs &&
            (!cache.codeData || cache.xrefs->classificationScopeDigest == cache.codeData->scopeDigest)) {
            auto request = std::make_shared<BehaviorTraceRequest>();
            request->requestId = behavior_.requestId;
            request->functionVA = behavior_.functionVA; request->functionVAValid = behavior_.functionValid;
            request->entity = behavior_.subjectQuery; request->xrefs = cache.xrefs;
            behavior_.xrefs = cache.xrefs;
            request->cancellation = behavior_.cancellation;
            request->namedFields = behavior_.analystSubjects;
            request->sessionBound = behavior_.subjectTarget.valid();
            const auto& registry = ctx.staticProject().typeRegistry;
            const auto addTypedSubject = [&](uint64_t address, const TypeDefinition* type, const std::string& name, const std::string& origin) {
                if (!type || name.empty() || (type->kind != TypeKind::Integer && type->kind != TypeKind::Enum) ||
                    !type->sizeBytes || type->sizeBytes > 8 || address > INT64_MAX || request->namedFields.size() >= 512) return;
                size_t available = 0;
                if (!ctx.staticBinary().ptrFromVA(address, available) || available < type->sizeBytes) return;
                BehaviorSubjectEvidence subject;
                subject.field.global = subject.field.valid = true;
                subject.field.root = "global";
                subject.field.displacement = static_cast<int64_t>(address);
                subject.field.widthBits = static_cast<uint16_t>(type->sizeBytes * 8);
                subject.entity = name; subject.analystSupplied = true;
                subject.evidence = origin;
                request->namedFields.push_back(std::move(subject));
            };
            for (const auto& app : registry.applications) {
                const auto* type = FindType(registry, app.typeId);
                addTypedSubject(app.address, type, app.name, "Analyst integer/enum global type application with exact address and width.");
                if (type && type->kind == TypeKind::Structure) for (const auto& member : type->fields) {
                    const auto* scalar = FindType(registry, member.typeId);
                    if (!scalar || member.offsetBytes > type->sizeBytes || scalar->sizeBytes > type->sizeBytes - member.offsetBytes ||
                        app.address > UINT64_MAX - member.offsetBytes) continue;
                    addTypedSubject(app.address + member.offsetBytes, scalar, member.name,
                        "Analyst declared FILE structure field " + app.name + "." + member.name + " (field ID " + std::to_string(member.id) + ") with checked scalar offset and width.");
                }
                if (request->namedFields.size() >= 512) break;
            }
            behavior_.functionsGeneration = functionsGen_;
            behavior_.waiting = false; behavior_.pending = true; behavior_.idleFrames = 0;
            behavior_.status = "Tracing field readers/writers and exact call bindings (48 functions, 2 hops)...";
            ctx.staticAnalysis().requestBehaviorTrace(&ctx.staticBinary(), ctx.staticDecoderConfig(),
                behavior_.epoch, std::move(request), cache.functions);
            return;
        }
    }
    const uint32_t kinds = behavior_.waiting ? K_Funcs | K_Xref : K_Behavior;
    if (ctx.staticAnalysis().pendingKinds() & kinds) behavior_.idleFrames = 0;
    else if ((behavior_.waiting || behavior_.pending) && ++behavior_.idleFrames > 2) {
        behavior_.waiting = behavior_.pending = false;
        behavior_.status = "Analysis ended without a current result. Retry the investigation.";
    }
}
void BinaryViewTab::adoptBehaviorTraceResult(AppContext& ctx, const AnalysisResult& result) {
    const auto retained = result.has<BehaviorAnalysisOutput>() ? result.as<BehaviorAnalysisOutput>().behavior : nullptr;
    if (!(result.kinds & K_Behavior) || !behavior_.pending || result.requestId != behavior_.requestId ||
        result.epoch != behavior_.epoch || !behaviorTraceCurrent(ctx)) return;
    behavior_.pending = false; behavior_.result = retained;
    behavior_.status = result.has<AnalysisFailure>() ? result.as<AnalysisFailure>().failure : retained ? retained->status : "No behavior evidence was produced.";
    if (!behavior_.result || !guessNames_) return;
    std::unordered_map<uint64_t, const FunctionNameCandidate*> unique;
    std::set<uint64_t> ambiguous;
    for (const auto& c : behavior_.result->candidates) {
        if (!c.complete || !c.exactOperation || c.suggestedName.empty() || c.confidence < 0.75f) continue;
        auto [it, inserted] = unique.emplace(c.functionVA, &c);
        if (!inserted && it->second->suggestedName != c.suggestedName) ambiguous.insert(c.functionVA);
    }
    std::set<std::string> taken;
    for (const auto& f : functions_) taken.insert(f.name);
    for (auto& f : functions_) {
        const auto it = unique.find(f.address);
        if (it == unique.end() || ambiguous.contains(f.address) || f.isExport || names_.contains(f.address) ||
            staticFunctionNames_.contains(f.address) || (!f.guessed && f.name.rfind("sub_", 0) != 0)) continue;
        const auto& c = *it->second;
        if (taken.contains(c.suggestedName) && f.name != c.suggestedName) continue;
        behavior_.appliedGuesses.emplace(f.address,
            BehaviorViewState::PreviousGuess{f.name, guessReason_[f.address], c.suggestedName, f.guessed});
        f.name = c.suggestedName; f.guessed = true;
        guessReason_[f.address] = c.evidence; taken.insert(f.name);
    }
    if (!behavior_.appliedGuesses.empty()) {
        funcIndexDirty_ = true; invalidateNameDependentCaches(); behavior_.namesGeneration = namesGen_;
    }
}
bool BinaryViewTab::acceptBehaviorName(AppContext& ctx, const FunctionNameCandidate& candidate) {
    if (!behaviorTraceCurrent(ctx) || !behavior_.result || candidate.suggestedName.empty() ||
        !candidate.complete || !candidate.exactOperation || names_.contains(candidate.functionVA) ||
        staticFunctionNames_.contains(candidate.functionVA)) return false;
    const auto current = std::find_if(behavior_.result->candidates.begin(), behavior_.result->candidates.end(),
        [&](const auto& c) { return c.functionVA == candidate.functionVA && c.suggestedName == candidate.suggestedName &&
            c.instructionVA == candidate.instructionVA && c.field == candidate.field; });
    if (current == behavior_.result->candidates.end()) return false;
    const auto fn = std::find_if(functions_.begin(), functions_.end(), [&](const auto& f) { return f.address == candidate.functionVA; });
    if (fn == functions_.end() || fn->isExport || (!fn->guessed && fn->name.rfind("sub_", 0) != 0)) return false;
    return applyProjectEdit(ctx, SetDocumentName{ImageVA{candidate.functionVA}, candidate.suggestedName},
                            "accept behavior function name");
}
bool BinaryViewTab::startBehaviorCapture(AppContext& ctx, bool writes) {
    AttachedModuleIdentity module;
    if (!behaviorModule(ctx, frameSnap_, module) || !behaviorTraceCurrent(ctx)) {
        behavior_.status = "Focused recording needs the current matching module and current FILE evidence."; return false;
    }
    ActionCapturePlan plan;
    plan.scopeLimited = behavior_.result && (!behavior_.result->complete || behavior_.result->traceSites.size() >= 1024);
    plan.expectedModule = module; plan.actionLabel = behavior_.action;
    plan.documentIdentity = std::to_string(ctx.staticBinary().contentHash());
    plan.documentId = ctx.staticDocumentId().value; plan.documentImageGeneration = ctx.staticImageGeneration();
    plan.documentImageRevision = ctx.staticBinary().imageRevision();
    const uint64_t base = ctx.staticBinary().imageBase();
    CodeByteSignatureBuilder signatures(ctx.staticBinary());
    const auto add = [&](uint64_t address, uint64_t function, ActionCaptureSiteKind kind) {
        if (std::any_of(plan.sites.begin(), plan.sites.end(), [&](const auto& s) {return address >= base && s.moduleRva == address - base;})) return;
        if (address < base || function < base || plan.sites.size() == kActionCaptureSiteCap || !ctx.staticDisassembler()) {
            plan.scopeLimited = true; return;
        }
        const auto signature = signatures.capture(*ctx.staticDisassembler(), address);
        if (!ValidCodeByteSignature(signature)) { plan.scopeLimited = true; return; }
        plan.sites.push_back({address - base, function - base, kind, signature, symbolFor(ctx, function)});
    };
    if (writes && behavior_.focusedWriterValid) {
        add(behavior_.focusedWriterVA, behavior_.focusedWriterFunction, ActionCaptureSiteKind::Write);
        behavior_.focusedWriterValid = false;
    } else if (writes && behavior_.valueValid && ctx.debug.memorySessionMatches(behavior_.valueTarget))
        plan.watches.push_back({behavior_.valueAddress, behavior_.valueBytes, behavior_.valueLabel});
    else if (writes && behavior_.result) {
        for (const auto& op : behavior_.result->operations)
            if (op.exact && op.kind != BehaviorOperationKind::Read &&
                std::find(behavior_.traceFunctions.begin(), behavior_.traceFunctions.end(), op.functionVA) != behavior_.traceFunctions.end())
                add(op.instructionVA, op.functionVA, ActionCaptureSiteKind::Write);
    } else {
        for (uint64_t va : behavior_.traceFunctions) add(va, va, ActionCaptureSiteKind::FunctionEntry);
        if (behavior_.result) for (const auto& site : behavior_.result->traceSites) {
            if (std::find(behavior_.traceFunctions.begin(), behavior_.traceFunctions.end(), site.functionVA) == behavior_.traceFunctions.end()) continue;
            add(site.instructionVA, site.functionVA, site.kind == BehaviorTraceSiteKind::Call ? ActionCaptureSiteKind::Call :
                site.kind == BehaviorTraceSiteKind::Return ? ActionCaptureSiteKind::Return : ActionCaptureSiteKind::FunctionEntry);
        }
    }
    std::string error;
    if (!ctx.debug.startActionCapture(plan, {frameSnap_->pid, frameSnap_->sessionGeneration}, &error)) {
        behavior_.status = error; return false;
    }
    behavior_.status = "Focused recording requested. Resume the target if paused, then perform the action.";
    ctx.behaviorDocument = ctx.staticDocumentId(); ctx.behaviorImageGeneration = ctx.staticImageGeneration();
    ctx.behaviorImageRevision = ctx.staticBinary().imageRevision(); ctx.behaviorModule = module;
    ctx.debug.actionCaptureSnapshotIfChanged(behavior_.capture);
    return true;
}

void BinaryViewTab::renderBehaviorDiscovery(AppContext& ctx) {
    if (ctx.requestedBehaviorDiscovery.pending) {
        const auto request = std::move(ctx.requestedBehaviorDiscovery);
        ctx.requestedBehaviorDiscovery = {};
        if (request.document == ctx.staticDocumentId() && request.imageGeneration == ctx.staticImageGeneration() &&
            request.imageRevision == ctx.staticBinary().imageRevision()) {
            const bool newImage = behavior_.imageSerial != investigationImageSerial_;
            if (newImage) { retireBehaviorGuesses(); behavior_ = {}; }
            if (request.valueValid && ctx.debug.memorySessionMatches(request.target)) {
                behavior_.valueValid = true; behavior_.valueAddress = request.valueAddress;
                behavior_.valueBytes = request.valueBytes; behavior_.valueTarget = request.target;
                behavior_.open = behavior_.focus = true;
                // Returning a selected value preserves the action investigation.
                if (!behavior_.result) requestBehaviorTrace(ctx, 0, false, behavior_.subjectQuery);
            } else {
                if (!request.query.empty()) std::snprintf(behavior_.action,sizeof(behavior_.action),"%s",request.query.c_str());
                requestBehaviorTrace(ctx, request.functionVA, request.functionVAValid, request.query);
                if (request.functionVAValid) behavior_.traceFunctions = {request.functionVA};
            }
        }
    }
    advanceBehaviorTrace(ctx);
    if (behavior_.imageSerial != investigationImageSerial_ || behavior_.imageRevision != ctx.staticBinary().imageRevision()) {
        behavior_.analystSubjects.clear(); behavior_.subjectTarget = {}; behavior_.traceFunctions.clear(); behavior_.valueValid = false;
        behavior_.observedElements.clear(); behavior_.observedTarget = {};
    }
    if (behavior_.valueValid && !ctx.debug.memorySessionMatches(behavior_.valueTarget)) behavior_.valueValid = false;
    if (behavior_.observedTarget.valid()) {
        AttachedModuleIdentity module;
        if (!ctx.debug.memorySessionMatches(behavior_.observedTarget) || !behaviorModule(ctx,frameSnap_,module) ||
            !AttachedModuleIdentityMatches(behavior_.observedModule,module)) {
            behavior_.observedElements.clear(); behavior_.observedTarget = {};
        }
    }
    ctx.debug.actionCaptureSnapshotIfChanged(behavior_.capture);
    if (!behavior_.open) return;
    const float scale = theme::UiScale();
    const ImVec2 available = ImGui::GetMainViewport()->WorkSize;
    const ImVec2 maximum(std::max(1.0f, available.x - 16 * scale), std::max(1.0f, available.y - 16 * scale));
    ImGui::SetNextWindowSizeConstraints(ImVec2(std::min(480 * scale, maximum.x), std::min(350 * scale, maximum.y)), maximum);
    ImGui::SetNextWindowSize(ImVec2(std::min(850 * scale, maximum.x), std::min(650 * scale, maximum.y)), ImGuiCond_FirstUseEver);
    if (behavior_.focus) { ImGui::SetNextWindowFocus(); behavior_.focus = false; }
    if (ImGui::Begin("Discover behavior", &behavior_.open)) {
        ImGui::PushTextWrapPos();
        ui::PanelHeader("Function behavior", "FILE evidence + explicit live recordings");
        ImGui::SetNextItemWidth(-1);
        ImGui::BeginDisabled(ctx.behaviorDiscovery.busy() || behavior_.capture.active || behavior_.capture.starting);
        ImGui::InputTextWithHint("##behavior_action", "Describe the action, e.g. gain a ball or activate Zen Ball", behavior_.action, sizeof(behavior_.action));
        ImGui::EndDisabled();
        ImGui::SetNextItemWidth(-1);
        ImGui::InputTextWithHint("##behavior_subject_query", "Optional exact subject or string to investigate: Ball, Zen Ball", behavior_.subjectQuery, sizeof(behavior_.subjectQuery));
        ImGui::TextWrapped("The action description narrows the investigation. Field identity and decoded operations justify names; sampled activity only identifies candidates.");
        const bool sourceCurrent = behavior_.imageSerial == investigationImageSerial_ && behavior_.imageRevision == ctx.staticBinary().imageRevision();
        ImGui::BeginDisabled(behavior_.pending || behavior_.waiting || !sourceCurrent);
        if (ImGui::Button("Investigate behavior") && sourceCurrent && !behavior_.pending && !behavior_.waiting)
            requestBehaviorTrace(ctx, behavior_.functionVA, behavior_.functionValid, behavior_.subjectQuery);
        ImGui::EndDisabled();
        if (behavior_.pending || behavior_.waiting) {
            ImGui::SameLine();
            if (ImGui::Button("Cancel analysis")) {
                behavior_.cancellation->store(true, std::memory_order_release);
                behavior_.pending = behavior_.waiting = false;
            }
        }
        ImGui::TextWrapped("%s", behavior_.status.c_str());
        if (ImGui::BeginTabBar("behavior_steps")) {
            if (ImGui::BeginTabItem("Names and effects")) {
                const auto report = behavior_.result;
                if (report) {
                    if (!report->complete) ImGui::TextColored(theme::col::warn(), "Partial search; inspect the scope and missing evidence below.");
                    if (ui::BeginDataTable("behavior_names", 3, ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable, ImVec2(0, 150 * scale))) {
                        ImGui::TableSetupColumn("Function"); ImGui::TableSetupColumn("Supported guess"); ImGui::TableSetupColumn("Evidence");
                        ImGui::TableHeadersRow(); ImGuiListClipper clip; clip.Begin(static_cast<int>(report->candidates.size()));
                        while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                            const auto& c = report->candidates[static_cast<size_t>(i)];
                            ImGui::PushID(i); ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0);
                            char va[40]; behaviorAddress(c.functionVA, va);
                            if (ImGui::Selectable(va, behavior_.selected == i, ImGuiSelectableFlags_SpanAllColumns)) behavior_.selected = i;
                            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(c.suggestedName.c_str());
                            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(c.complete && c.exactOperation ? "Decoded + subject" : "Incomplete"); ImGui::PopID();
                        }
                        ui::EndDataTable();
                    }
                    if (!report->candidates.empty()) {
                        behavior_.selected = std::clamp(behavior_.selected, 0, static_cast<int>(report->candidates.size()) - 1);
                        const auto& c = report->candidates[static_cast<size_t>(behavior_.selected)];
                        ImGui::TextUnformatted("Why this name"); ImGui::TextWrapped("%s", c.evidence.c_str());
                        ImGui::TextWrapped("Subject: %s | %s", c.entity.c_str(), BehaviorFieldText(c.field).c_str());
                        const auto* namedFunction = funcContaining(c.functionVA);
                        const bool acceptable = c.complete && c.exactOperation && !names_.contains(c.functionVA) &&
                            !staticFunctionNames_.contains(c.functionVA) && namedFunction && !namedFunction->isExport &&
                            (namedFunction->guessed || namedFunction->name.rfind("sub_", 0) == 0);
                        ImGui::BeginDisabled(!acceptable);
                        if (ImGui::Button("Accept name")) acceptBehaviorName(ctx, c);
                        ImGui::EndDisabled();
                        if (!acceptable && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                            ImGui::SetTooltip("Accept requires complete evidence and an unnamed function. Use Edit name for an explicit analyst override.");
                        ui::SameLineIfFits(100 * scale);
                        if (ImGui::Button("Edit name")) {
                            annPopupVA_ = c.functionVA; std::snprintf(renameBuf_, sizeof(renameBuf_), "%s", c.suggestedName.c_str()); openRenamePopup_ = true;
                        }
                        ui::SameLineIfFits(120 * scale); if (ImGui::Button("Show function")) navigateToStaticView(ds::ImageVA{c.functionVA}, DocumentView::Pseudocode);
                        ui::SameLineIfFits(140 * scale); if (ImGui::Button("Select for trace")) {
                            if (behavior_.traceFunctions.size() < kActionCaptureFunctionCap &&
                                std::find(behavior_.traceFunctions.begin(), behavior_.traceFunctions.end(), c.functionVA) == behavior_.traceFunctions.end())
                                behavior_.traceFunctions.push_back(c.functionVA);
                        }
                        for (size_t i = 0; i < c.path.size(); ++i) {
                            ImGui::PushID(static_cast<int>(i)); char va[40]; behaviorAddress(c.path[i].va, va);
                            if (ImGui::SmallButton(va)) navigateToStaticView(ds::ImageVA{c.path[i].va}, DocumentView::Assembly);
                            ImGui::SameLine(); ImGui::TextWrapped("%s", c.path[i].label.c_str()); ImGui::PopID();
                        }
                    } else ImGui::TextWrapped("No field has enough subject evidence for a specific name. Inspect effects, narrow a live value, or explicitly label a verified field.");
                    if (ImGui::CollapsingHeader("Decoded field operations")) {
                        if (ui::BeginDataTable("behavior_ops", 3, ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable, ImVec2(0, 130 * scale))) {
                            ImGui::TableSetupColumn("Instruction"); ImGui::TableSetupColumn("Operation"); ImGui::TableSetupColumn("Field identity"); ImGui::TableHeadersRow();
                            ImGuiListClipper clip; clip.Begin(static_cast<int>(report->operations.size()));
                            while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                                const auto& op = report->operations[static_cast<size_t>(i)];
                                ImGui::PushID(i); ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0); char va[40]; behaviorAddress(op.instructionVA, va);
                                if (ImGui::Selectable(va, behavior_.selectedOperation == i, ImGuiSelectableFlags_SpanAllColumns)) behavior_.selectedOperation = i;
                                ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(BehaviorOperationName(op.kind));
                                ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(BehaviorFieldText(op.field).c_str()); ImGui::PopID();
                            } ui::EndDataTable();
                        }
                        if (!report->operations.empty()) {
                            behavior_.selectedOperation = std::clamp(behavior_.selectedOperation, 0, static_cast<int>(report->operations.size()) - 1);
                            const auto& op = report->operations[static_cast<size_t>(behavior_.selectedOperation)];
                            ImGui::TextWrapped("%s", op.evidence.c_str());
                            if (ImGui::Button("Show operation")) navigateToStaticView(ds::ImageVA{op.instructionVA}, DocumentView::Assembly);
                            ImGui::SameLine(); if (ImGui::Button("Trace this writer")) {
                                behavior_.focusedWriterValid = true; behavior_.focusedWriterVA = op.instructionVA; behavior_.focusedWriterFunction = op.functionVA;
                                behavior_.traceFunctions = {op.functionVA}; startBehaviorCapture(ctx, true);
                            }
                            ImGui::InputTextWithHint("##behavior_subject", "Analyst field identity, e.g. Ball", behavior_.valueLabel, sizeof(behavior_.valueLabel));
                            ImGui::BeginDisabled(!behavior_.valueLabel[0] || !op.field.valid);
                            if (ImGui::Button("Label this field explicitly")) {
                                BehaviorSubjectEvidence subject; subject.field = op.field;
                                subject.entity = behavior_.valueLabel; subject.functionVA = op.functionVA; subject.instructionVA = op.instructionVA;
                                subject.analystSupplied = true; subject.evidence = "Analyst explicitly identified this decoded field; the action description was not used as proof.";
                                std::erase_if(behavior_.analystSubjects, [&](const auto& previous) { return previous.field == subject.field; });
                                if (behavior_.analystSubjects.size() == 512) behavior_.analystSubjects.erase(behavior_.analystSubjects.begin());
                                behavior_.analystSubjects.push_back(std::move(subject));
                                requestBehaviorTrace(ctx, op.functionVA, true, behavior_.subjectQuery);
                            } ImGui::EndDisabled();
                        }
                    }
                    if (ImGui::CollapsingHeader("Search scope and missing evidence"))
                        for (const auto& text : report->limitations) ImGui::BulletText("%s", text.c_str());
                }
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("Record action")) {
                auto& session = ctx.behaviorDiscovery;
                AttachedModuleIdentity module; const bool live = behaviorModule(ctx, frameSnap_, module);
                const bool prismBusy = ctx.activePrismSampler && ctx.activePrismSampler->running();
                ImGui::TextWrapped("Record 5 seconds of ordinary activity, then a 15-second action window. ETW keeps gameplay smooth. Repeat paired trials to compare consistent changes.");
                const auto start = [&](PrismStartMode mode) {
                    if (ctx.behaviorActionDescription != behavior_.action ||
                        ctx.behaviorDocument != ctx.staticDocumentId() ||
                        ctx.behaviorImageGeneration != ctx.staticImageGeneration() ||
                        ctx.behaviorImageRevision != ctx.staticBinary().imageRevision() ||
                        !AttachedModuleIdentityMatches(ctx.behaviorModule, module)) {
                        session.trials.clear(); session.activity = {};
                    }
                    ctx.behaviorActionDescription = behavior_.action;
                    std::vector<BehaviorSampleRange> ranges;
                    const uint64_t fileBase = ctx.staticBinary().imageBase();
                    for (const auto& f : functions_) {
                        const auto range = [&](uint64_t va, uint64_t size) {
                            if (va >= fileBase && va - fileBase < module.size && size <= module.size - (va - fileBase))
                                ranges.push_back({module.base + (va - fileBase), size, f.address});
                        };
                        if (f.chunks.empty()) range(f.address, f.size);
                        else for (const auto& chunk : f.chunks) range(chunk.address, chunk.size);
                    }
                    ctx.behaviorDocument = ctx.staticDocumentId(); ctx.behaviorImageGeneration = ctx.staticImageGeneration();
                    ctx.behaviorImageRevision = ctx.staticBinary().imageRevision(); ctx.behaviorModule = module;
                    const DebugTargetIdentity target{frameSnap_->pid, frameSnap_->sessionGeneration};
                    std::string error;
                    if (!session.start(target, ctx.debug.processCreationTimeForSession(target), GetTickCount64(), mode, prismBusy, std::move(ranges), error)) behavior_.status = error;
                };
                ImGui::BeginDisabled(!live || session.busy() || prismBusy || behavior_.capture.active || behavior_.capture.starting);
                if (ImGui::Button(session.trials.empty() ? "Record baseline (ETW)" : "Repeat baseline + action (ETW)")) start(PrismStartMode::EtwOnly);
                ui::SameLineIfFits(240 * scale); if (ImGui::Button("Use compatibility collector")) start(PrismStartMode::SuspendWalkOnly);
                ImGui::EndDisabled();
                if (prismBusy) ImGui::TextDisabled("An existing Prism session is active. Stop it in Prism first.");
                if (!live) ImGui::TextWrapped("Attach the matching native process and load its analyzed module to record.");
                if (session.phase == BehaviorDiscoveryPhase::Ready && ImGui::Button("Start action window")) session.recordAction(GetTickCount64());
                if (session.phase == BehaviorDiscoveryPhase::Baseline || session.phase == BehaviorDiscoveryPhase::Action) {
                    if (ImGui::Button("Stop window early")) session.stopWindow(GetTickCount64());
                }
                if (session.busy()) { ImGui::SameLine(); if (ImGui::Button("Cancel recording")) session.cancel("Recording cancelled."); }
                ImGui::TextWrapped("%s", session.status.c_str());
                if (session.phase == BehaviorDiscoveryPhase::Countdown || session.phase == BehaviorDiscoveryPhase::Baseline || session.phase == BehaviorDiscoveryPhase::Action)
                    ImGui::Text("Elapsed %.1f seconds", (GetTickCount64() - session.phaseStartedMs) / 1000.0);
                ImGui::Text("%u paired trials", session.activity.comparedTrials);
                if (ui::BeginDataTable("behavior_activity", 4, ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable, ImVec2(0, 195 * scale))) {
                    ImGui::TableSetupColumn("Action-associated candidate"); ImGui::TableSetupColumn("Baseline / s"); ImGui::TableSetupColumn("Action / s"); ImGui::TableSetupColumn("Trials higher"); ImGui::TableHeadersRow();
                    ImGuiListClipper clip; clip.Begin(static_cast<int>(session.activity.candidates.size()));
                    while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                        const auto& c = session.activity.candidates[static_cast<size_t>(i)];
                        ImGui::PushID(i); ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0);
                        const std::string label = c.fileFunction ? symbolFor(ctx, c.address) : c.symbol;
                        if (ImGui::Selectable(label.c_str(), behavior_.selectedActivity == i, ImGuiSelectableFlags_SpanAllColumns)) behavior_.selectedActivity = i;
                        ImGui::TableSetColumnIndex(1); ImGui::Text("%.2f", c.baselinePerSecond); ImGui::TableSetColumnIndex(2); ImGui::Text("%.2f", c.actionPerSecond);
                        ImGui::TableSetColumnIndex(3); ImGui::Text("%u / %u", c.supportingTrials, c.comparedTrials); ImGui::PopID();
                    } ui::EndDataTable();
                }
                if (!session.activity.candidates.empty()) {
                    behavior_.selectedActivity = std::clamp(behavior_.selectedActivity, 0, static_cast<int>(session.activity.candidates.size()) - 1);
                    const auto& c = session.activity.candidates[static_cast<size_t>(behavior_.selectedActivity)];
                    const bool current = ctx.behaviorDocument == ctx.staticDocumentId() && ctx.behaviorImageGeneration == ctx.staticImageGeneration() &&
                        live && AttachedModuleIdentityMatches(ctx.behaviorModule, module) && ctx.debug.memorySessionMatches(session.target);
                    ImGui::BeginDisabled(!current || !c.fileFunction);
                    if (ImGui::Button("Investigate sampled function")) { behavior_.traceFunctions = {c.address}; requestBehaviorTrace(ctx, c.address, true, behavior_.subjectQuery); }
                    ImGui::SameLine(); if (ImGui::Button("Show sampled function")) navigateToStaticView(ds::ImageVA{c.address}, DocumentView::Assembly);
                    ImGui::EndDisabled();
                }
                if (ImGui::CollapsingHeader("Coverage, sampled stacks and limitations")) {
                    for (const auto& trial : session.trials) {
                        for (const auto* window : {&trial.baseline, &trial.action}) if (window->report) {
                            ImGui::TextWrapped("%.2fs | %s", window->durationMs / 1000.0, window->report->quality.summary.c_str());
                            const auto& paths = window->report->hotPaths;
                            for (size_t i = 0; i < std::min<size_t>(paths.size(), 3); ++i) {
                                std::string path; for (const auto& frame : paths[i].frames) { if (!path.empty()) path += " <- "; path += frame; }
                                ImGui::TextWrapped("%d samples: %s", paths[i].samples, path.c_str());
                            }
                        }
                    }
                    for (const auto& text : session.activity.limitations) ImGui::BulletText("%s", text.c_str());
                }
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("Values and focused traces")) {
                ImGui::TextWrapped("Use the Memory Tools scanner for changed/increased/decreased/exact-delta passes. Right-click the narrowed result and choose Discover behavior to return with that value.");
                if (ImGui::Button("Find or narrow a value")) {
                    if (behavior_.valueValid)
                        ctx.openMemoryToolsAt(RuntimeVA{behavior_.valueAddress}, behavior_.valueTarget,
                            behavior_.valueBytes);
                    else if (frameSnap_ && frameSnap_->pauseIdentity().valid())
                        ctx.openMemoryToolsAt(RuntimeVA{frameSnap_->regs.rsp},
                            {frameSnap_->pid, frameSnap_->sessionGeneration});
                    else ctx.requestedTab = "Memory Tools";
                }
                if (behavior_.valueValid) {
                    ImGui::Text("Selected value: 0x%llX (%u bytes)", static_cast<unsigned long long>(behavior_.valueAddress), behavior_.valueBytes);
                    ImGui::InputTextWithHint("##live_value_name", "Label this live element", behavior_.valueLabel, sizeof(behavior_.valueLabel));
                    if (ImGui::Button("Clear value selection")) behavior_.valueValid = false;
                }
                ImGui::Text("Selected functions: %zu / 16", behavior_.traceFunctions.size());
                if (ImGui::SmallButton("Clear function selection")) behavior_.traceFunctions.clear();
                for (size_t i = 0; i < behavior_.traceFunctions.size(); ++i) ImGui::BulletText("%s", symbolFor(ctx, behavior_.traceFunctions[i]).c_str());
                const auto& capture = behavior_.capture;
                ImGui::BeginDisabled(capture.active || capture.starting || ctx.behaviorDiscovery.busy());
                if (ImGui::Button("Trace selected functions")) startBehaviorCapture(ctx, false);
                ui::SameLineIfFits(245 * scale); if (ImGui::Button(behavior_.valueValid ? "Watch selected value writes" : "Trace selected writers")) startBehaviorCapture(ctx, true);
                ImGui::EndDisabled();
                if (capture.active || capture.starting) { ImGui::SameLine(); if (ImGui::Button("Stop focused trace")) ctx.debug.stopActionCaptureForSession(capture.target); }
                ImGui::TextDisabled("Limits: 16 functions, 64 probe sites, 4096 events, 30 seconds. User breakpoints retain precedence.");
                ImGui::TextWrapped("%s", capture.status.c_str());
                if (!capture.complete && !capture.events.empty()) ImGui::TextColored(theme::col::warn(),
                    "Partial: %zu incomplete events, %zu skipped sites, %zu dropped events", capture.incompleteEvents, capture.skippedSites, capture.droppedEvents);
                AttachedModuleIdentity capturedModule;
                const bool captureCurrent = !capture.evidenceRetired && capture.plan.documentId == ctx.staticDocumentId().value &&
                    capture.plan.documentImageGeneration == ctx.staticImageGeneration() &&
                    capture.plan.documentImageRevision == ctx.staticBinary().imageRevision() &&
                    ctx.debug.memorySessionMatches(capture.target) && behaviorModule(ctx, frameSnap_, capturedModule) &&
                    AttachedModuleIdentityMatches(capture.plan.expectedModule, capturedModule);
                if (!captureCurrent && !capture.events.empty()) ImGui::TextColored(theme::col::warn(), "Expired recording; events belong to an earlier image/session.");
                if (ui::BeginDataTable("behavior_events", 4, ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable, ImVec2(0, 180 * scale))) {
                    ImGui::TableSetupColumn("Sequence / thread"); ImGui::TableSetupColumn("Location"); ImGui::TableSetupColumn("Observation"); ImGui::TableSetupColumn("Value"); ImGui::TableHeadersRow();
                    ImGuiListClipper clip; clip.Begin(static_cast<int>(capture.events.size()));
                    while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                        const auto& e = capture.events[static_cast<size_t>(i)];
                        ImGui::PushID(i); ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0);
                        char label[60]; std::snprintf(label, sizeof(label), "%llu / T%u", static_cast<unsigned long long>(e.sequence), e.tid);
                        if (ImGui::Selectable(label, behavior_.selectedEvent == i, ImGuiSelectableFlags_SpanAllColumns)) behavior_.selectedEvent = i;
                        ImGui::TableSetColumnIndex(1); ImGui::Text("0x%llX", static_cast<unsigned long long>(e.runtimePc));
                        ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(e.kind == ActionCaptureEventKind::FunctionEntry ? "Entry" :
                            e.kind == ActionCaptureEventKind::Call ? "Call" : e.kind == ActionCaptureEventKind::Return ? "Return" :
                            e.writerKnown && e.completed ? "Exact writer" : e.writerKnown ? "Reached; incomplete" : "Post-write trap");
                        ImGui::TableSetColumnIndex(3);
                        if (e.beforeValid && e.afterValid) ImGui::Text("%llu -> %llu", static_cast<unsigned long long>(e.before), static_cast<unsigned long long>(e.after));
                        else if (e.afterValid) ImGui::Text("Current %llu", static_cast<unsigned long long>(e.after));
                        else if (e.beforeValid) ImGui::Text("Before %llu; incomplete", static_cast<unsigned long long>(e.before));
                        else ImGui::TextDisabled("unavailable"); ImGui::PopID();
                    } ui::EndDataTable();
                }
                if (!capture.events.empty()) {
                    behavior_.selectedEvent = std::clamp(behavior_.selectedEvent, 0, static_cast<int>(capture.events.size()) - 1);
                    const auto& e = capture.events[static_cast<size_t>(behavior_.selectedEvent)];
                    ImGui::TextWrapped("%s", e.detail.c_str());
                    ImGui::Text("Time %llu ms | memory 0x%llX | width %u", static_cast<unsigned long long>(e.timestampMs), static_cast<unsigned long long>(e.memoryAddress), e.valueSize);
                    if (e.returnMatched) ImGui::Text("Matched entry/call #%llu", static_cast<unsigned long long>(e.relatedSequence));
                    if (e.returnValueValid) ImGui::Text("Observed return accumulator: 0x%llX", static_cast<unsigned long long>(e.returnValue));
                    if (e.registersValid)
                        ImGui::Text("%s 0x%llX | %s 0x%llX | %s 0x%llX", capture.is32 ? "EAX" : "RAX", static_cast<unsigned long long>(e.registers[0]),
                            capture.is32 ? "ECX" : "RCX", static_cast<unsigned long long>(e.registers[2]), capture.is32 ? "EDX" : "RDX", static_cast<unsigned long long>(e.registers[3]));
                    else
                        ImGui::TextColored(theme::col::warn(), "Partial observation: register context unavailable.");
                    ImGui::BeginDisabled(!captureCurrent);
                    if (ImGui::Button("Show recorded instruction")) ctx.gotoAddressLive(ds::RuntimeVA{e.runtimePc}, capture.target);
                    ImGui::EndDisabled();
                    uint64_t recordedFilePc = 0;
                    const bool fileMapped = captureCurrent && exactLiveToStaticVA(ctx, e.runtimePc, recordedFilePc);
                    const auto* recordedFunction = fileMapped ? funcContaining(recordedFilePc) : nullptr;
                    ImGui::BeginDisabled(!recordedFunction);
                    if (ImGui::Button("Investigate recorded function") && recordedFunction)
                        requestBehaviorTrace(ctx, recordedFunction->address, true, behavior_.subjectQuery);
                    ImGui::EndDisabled();
                    const BehaviorOperation* exactOperation = nullptr;
                    const BehaviorOperation* precedingOperation = nullptr;
                    if (fileMapped && behavior_.result && behaviorTraceCurrent(ctx)) {
                        for (const auto& op : behavior_.result->operations) {
                            if (!op.exact || op.kind == BehaviorOperationKind::Read) continue;
                            if (e.writerKnown && e.kind == ActionCaptureEventKind::Write && op.instructionVA == recordedFilePc &&
                                e.valueSize * 8 == op.field.widthBits) exactOperation = &op;
                            if (!e.writerKnown && e.kind == ActionCaptureEventKind::HardwareWrite && ctx.staticDisassembler() &&
                                op.instructionVA < recordedFilePc && recordedFilePc - op.instructionVA <= 15) {
                                size_t available = 0; const auto* bytes = ctx.staticBinary().ptrFromVA(op.instructionVA, available);
                                Instruction instruction;
                                if (bytes && ctx.staticDisassembler()->decodeOne(bytes, available, op.instructionVA, instruction) &&
                                    instruction.length == recordedFilePc - op.instructionVA) {
                                    if (precedingOperation) { precedingOperation = nullptr; break; }
                                    precedingOperation = &op;
                                }
                            }
                        }
                    }
                    if (precedingOperation && !capture.active && !capture.starting && !ctx.behaviorDiscovery.busy()) {
                        if (ImGui::Button("Trace candidate preceding writer")) {
                            behavior_.focusedWriterValid = true; behavior_.focusedWriterVA = precedingOperation->instructionVA;
                            behavior_.focusedWriterFunction = precedingOperation->functionVA;
                            startBehaviorCapture(ctx, true);
                        }
                        ImGui::TextWrapped("The decoded predecessor is a candidate. Repeat the action under its exact probe to verify the written address and values.");
                    }
                    BehaviorObservedElement observed;
                    const bool subjectEligible = exactOperation && behavior_.valueValid &&
                        BindBehaviorObservedElement(*exactOperation, e, capture.is32, behavior_.valueAddress,
                            behavior_.valueBytes, behavior_.valueLabel, observed);
                    ImGui::BeginDisabled(!subjectEligible);
                    if (ImGui::Button("Keep label for this observed element") && subjectEligible) {
                        observed.captureGeneration = capture.generation;
                        std::erase_if(behavior_.observedElements, [&](const auto& prior) {
                            return prior.captureGeneration == observed.captureGeneration && prior.sequence == observed.sequence;
                        });
                        if (behavior_.observedElements.size() == 128) behavior_.observedElements.erase(behavior_.observedElements.begin());
                        behavior_.observedElements.push_back(std::move(observed));
                        behavior_.observedTarget = capture.target; behavior_.observedModule = capture.plan.expectedModule;
                    }
                    ImGui::EndDisabled();
                    ImGui::TextWrapped("Live element labels describe the completed observation. They do not rename an entire field family or certify that an object remains alive.");
                    if (!e.writerKnown && e.kind == ActionCaptureEventKind::HardwareWrite)
                        ImGui::TextWrapped("A hardware watch stops after the write. Inspect the predecessor in Live Assembly, investigate its function, and trace the decoded writer to obtain exact before/after values.");
                }
                if (ImGui::CollapsingHeader("Labeled observed elements (historical)")) {
                    for (const auto& item : behavior_.observedElements) {
                        ImGui::TextWrapped("%s: %s at 0x%llX, %u bytes; event #%llu", item.label.c_str(), item.operation.c_str(),
                            static_cast<unsigned long long>(item.address), item.bytes, static_cast<unsigned long long>(item.sequence));
                        ImGui::TextWrapped("Decoded family: %s", BehaviorFieldText(item.family).c_str());
                        if (item.machineIndexValid) ImGui::Text("Observed machine index %llu * %d, base 0x%llX, displacement %lld",
                            static_cast<unsigned long long>(item.machineIndex), item.scale, static_cast<unsigned long long>(item.machineBase), static_cast<long long>(item.displacement));
                    }
                }
                ImGui::EndTabItem();
            }
            ImGui::EndTabBar();
        }
        ImGui::PopTextWrapPos();
    }
    ImGui::End();
}
void BinaryViewTab::refreshBehaviorMetadata(AppContext& ctx) {
    const uint64_t revision = ctx.staticDocumentEditTicket().revision;
    // Ephemeral/captured images have editable analyst metadata but no durable
    // dirty revision. The document revision is authoritative even before the
    // app's compatibility mirrors are refreshed later in the same frame.
    if (decompTypeRevision_ != revision || decompTypeImage_ != investigationImageSerial_ ||
        ctx.staticBinary().isMappedImage() || !ctx.staticProject().hash) {
        const uint64_t digest = TypeRegistryDigest(ctx.staticProject().typeRegistry);
        if (digest != decompTypeDigest_ || decompTypeImage_ != investigationImageSerial_) {
            retireStaticDecompilation();
            behaviorFieldFilter_ = 0;
            decompTypeDigest_ = digest;
        }
        decompTypeRevision_ = revision;
        decompTypeImage_ = investigationImageSerial_;
    }
    if ((gameKnowledgePending_ || gameKnowledge_) &&
        (!ctx.staticBinary().loaded() || gameKnowledgeImage_ != investigationImageSerial_ ||
         gameKnowledgeEpoch_ != ctx.staticAnalysis().epoch() || gameKnowledgeDecoder_ != ctx.staticDecoderConfig() ||
         (gameKnowledge_ && (gameKnowledge_->sourceRevision != ctx.staticBinary().imageRevision() ||
                            gameKnowledge_->typeDigest != decompTypeDigest_)))) {
        gameKnowledgePending_ = false;
        gameKnowledge_.reset();
        gameKnowledgeStatus_ = "Game-field suggestions retired after an image, decoder or type change. Scan again to refresh.";
    }
}

void BinaryViewTab::renderGameKnowledge(AppContext& ctx, bool inlineGuide) {
    if (!inlineGuide && !ImGui::CollapsingHeader("Recognize game fields")) return;
    ImGui::TextWrapped("Match supported code signatures, then review field names before adding them to this project's Types. The current profile covers Peggle's Zen charge counter.");
    ImGui::BeginDisabled(gameKnowledgePending_ || typeDraftDirty_ || typeBindingDirty_ ||
                         !ctx.staticBinary().loaded() || functionsDirty_ || patchRefresh_.pending());
    if (ImGui::Button("Scan for known game fields")) {
        gameKnowledge_.reset();
        gameKnowledgePending_ = true;
        gameKnowledgeImage_ = investigationImageSerial_;
        gameKnowledgeEpoch_ = ctx.staticAnalysis().epoch();
        gameKnowledgeDecoder_ = ctx.staticDecoderConfig();
        gameKnowledgeStatus_ = "Checking executable signatures and function ownership on the analysis worker...";
        auto overrides = std::make_shared<ProjectAnalysisOverrides>(ctx.staticProject().analysisOverrides());
        ctx.staticAnalysis().requestImageAnalysis({
            .source = {.binary = &ctx.staticBinary(), .decoder = gameKnowledgeDecoder_,
                .epoch = gameKnowledgeEpoch_, .guessNames = guessNames_, .authority = std::move(overrides)},
            .passes = K_GameKnowledge});
    }
    ImGui::EndDisabled();
    if (!gameKnowledgeStatus_.empty()) ImGui::TextWrapped("%s", gameKnowledgeStatus_.c_str());
    if (!gameKnowledge_) return;
    const auto& report = *gameKnowledge_;
    for (const auto& evidence : report.evidence) {
        ImGui::Bullet(); ImGui::SameLine();
        ImGui::TextWrapped("%s", evidence.c_str());
    }
    if (!report.matched) return;
    ImGui::TextDisabled("Proposed: logic.current_player; logic.zen_charges[player]");
    ImGui::BeginDisabled(typeDraftDirty_ || typeBindingDirty_);
    if (ImGui::Button("Apply recognized field names")) {
        std::string error;
        if (report.sourceRevision != ctx.staticBinary().imageRevision() ||
            report.typeDigest != TypeRegistryDigest(ctx.staticProject().typeRegistry))
            gameKnowledgeStatus_ = "The image or definitions changed. Scan again before applying.";
        else if (!ValidateTypeRegistry(report.proposedTypes, &error)) gameKnowledgeStatus_ = error;
        else {
            if (!applyTypeCommand(ctx, ctx.staticDocumentEditTicket(),
                    ReplaceDocumentTypeMetadata{report.proposedTypes}, "apply recognized game fields")) {
                gameKnowledgeStatus_ = typeStatus_;
                ImGui::EndDisabled();
                return;
            }
            retireStaticDecompilation();
            gameKnowledgeStatus_ = "Field names applied. Open the consumer in Python to inspect the charge check.";
            const uint64_t consumer = report.consumerVA;
            gameKnowledge_.reset();
            openBehaviorPython(consumer);
        }
    }
    ImGui::EndDisabled();
}

void BinaryViewTab::openBehaviorPython(uint64_t va) {
    behaviorGuideOpen_ = false;
    if (pseudoLang_ != 1) {
        // Reuse the cached C result through the normal display transform, even
        // when this explicit action opens the function already on screen.
        decompValid_ = false;
        decompPending_ = false;
    }
    pseudoLang_ = 1;
    behaviorOpenRequested_ = true;
    behaviorOnlyChanges_ = false;
    behaviorFieldFilter_ = 0;
    requestDecompSourceScroll(va, true);
    navigateToStaticView(ImageVA{va}, DocumentView::Pseudocode);
}

namespace {
std::string behaviorSearchKey(const std::string& text) {
    std::string key;
    for (unsigned char c : text) {
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) key += static_cast<char>(c);
    }
    return key;
}
}

void BinaryViewTab::refreshBehaviorGuideResults(AppContext& ctx) {
    const std::string query = behaviorSearchKey(behaviorGuideQuery_);
    if (behaviorGuideDigest_ == decompTypeDigest_ && behaviorGuideImage_ == investigationImageSerial_ &&
        behaviorGuideCachedQuery_ == query) return;
    behaviorGuideDigest_ = decompTypeDigest_;
    behaviorGuideImage_ = investigationImageSerial_;
    behaviorGuideCachedQuery_ = query;
    behaviorGuideResults_.clear();
    behaviorGuideLimited_ = false;
    const auto& registry = ctx.staticProject().typeRegistry;
    std::unordered_map<TypeId, const TypeDefinition*> types;
    for (const auto& type : registry.types) types.emplace(type.id, &type);
    // Search aliases only match an existing saved field. They never create a
    // field identity, infer a write, or claim an active ball was observed.
    size_t inspected = 0;
    for (const auto& binding : registry.bindings) {
        if (++inspected > 65536 || behaviorGuideResults_.size() >= 256) {
            behaviorGuideLimited_ = true; break;
        }
        auto found = types.find(binding.typeId);
        if (found == types.end()) continue;
        const TypeDefinition* type = found->second;
        if (type->kind == TypeKind::Pointer) {
            found = types.find(type->targetType);
            if (found == types.end()) continue;
            type = found->second;
        }
        bool match = query.empty() || behaviorSearchKey(binding.name + " " + type->name).find(query) != std::string::npos;
        std::string fields;
        size_t shown = 0;
        for (const auto& field : type->fields) {
            if (++inspected > 65536) { behaviorGuideLimited_ = true; break; }
            const bool fieldMatch = query.empty() || behaviorSearchKey(field.name).find(query) != std::string::npos ||
                (query == "zenball" && field.name == "zen_charges");
            match |= fieldMatch;
            if (fieldMatch && shown++ < 3) {
                if (!fields.empty()) fields += ", ";
                fields += field.name;
            }
        }
        if (shown > 3) fields += ", ...";
        if (!match) continue;
        BehaviorGuideResult result;
        result.bindingId = binding.id; result.functionVA = binding.functionVA;
        result.sourceVA = binding.definitionValid ? binding.definitionVA : binding.functionVA;
        result.name = (binding.name.empty() ? type->name : binding.name) + " (" + binding.location + ")";
        result.fields = fields.empty() ? type->name : fields;
        behaviorGuideResults_.push_back(std::move(result));
    }
}

void BinaryViewTab::renderBehaviorGuide(AppContext& ctx) {
    const float scale = theme::UiScale();
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14 * scale, 10 * scale));
    ImGui::BeginChild("##behavior_guide", ImVec2(0, 0), ImGuiChildFlags_AlwaysUseWindowPadding);
    ImGui::PopStyleVar();
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(8 * scale, 7 * scale));
    ImGui::TextUnformatted("Find behavior");
    ImGui::SameLine();
    if (ImGui::SmallButton("Back to code")) behaviorGuideOpen_ = false;
    ImGui::TextWrapped("Search a name or message to find code that adds, subtracts, sets or checks a value. Press Enter to open the best result.");
    const bool fileValid = cursorLive_ ? staticCursorValid_ : cursorValid_;
    const uint64_t fileVA = cursorLive_ ? staticCursorVA_ : cursorVA_;
    auto nextTool = [&](const char* label) {
        if (ImGui::GetItemRectMax().x + ImGui::CalcTextSize(label).x + ImGui::GetStyle().FramePadding.x * 2 + 12 * scale <
            ImGui::GetWindowPos().x + ImGui::GetWindowContentRegionMax().x)
            ImGui::SameLine();
    };
    if (ImGui::Button("Fields / Types")) {
        focusTypesTab_ = lowerAdvancedMode_ = true; lowerDockCollapsed_ = false;
    }
    nextTool("Strings");
    if (ImGui::Button("Strings")) { sideAdvancedMode_ = false; overviewSideRequest_ = 2; }
    nextTool("References");
    ImGui::BeginDisabled(!fileValid || !ctx.staticBinary().loaded());
    if (ImGui::Button("References")) startXrefSearch(ctx, fileVA, false);
    ImGui::EndDisabled();
    nextTool("Memory Tools");
    if (ImGui::Button("Memory Tools")) ctx.requestedTab = "Memory Tools";
    nextTool("Cortex");
    if (ImGui::Button("Cortex")) ctx.requestedTab = "Cortex";
    ImGui::Separator();
    ImGui::TextUnformatted("1. Search text or a named field");
    if (behaviorGuideFocus_) { ImGui::SetKeyboardFocusHere(); behaviorGuideFocus_ = false; }
    ImGui::SetNextItemWidth(-90 * scale);
    const bool enter = ImGui::InputTextWithHint("##behavior_query", "Power-up, extra life, score, message or field...",
        behaviorGuideQuery_, sizeof(behaviorGuideQuery_), ImGuiInputTextFlags_EnterReturnsTrue);
    if (ImGui::IsItemEdited()) {
        behaviorSearchChangedAt_ = ImGui::GetTime();
        if (behaviorSearch_.cancellation) behaviorSearch_.cancellation->store(true, std::memory_order_release);
        behaviorSearch_.waiting = behaviorSearch_.pending = behaviorSearch_.openBest = false;
        behaviorSearch_.result.reset(); behaviorSearch_.selected = -1; behaviorSearch_.status.clear();
    }
    ImGui::SameLine();
    const bool search = ImGui::Button("Search", ImVec2(80 * scale, 0));
    if (search || enter) {
        behaviorSearchChangedAt_ = -1.0;
        if (enter && behaviorSearchCurrent(ctx) && behaviorSearch_.result && !behaviorSearch_.result->candidates.empty() &&
            NormalizeBehaviorSearchText(behaviorGuideQuery_) == NormalizeBehaviorSearchText(behaviorSearch_.query))
            openBehaviorCandidate(ctx, 0);
        else requestBehaviorSearch(ctx, enter);
    } else if (behaviorSearchChangedAt_ >= 0.0 && ImGui::GetTime() - behaviorSearchChangedAt_ >= 0.4) {
        behaviorSearchChangedAt_ = -1.0;
        if (NormalizeBehaviorSearchText(behaviorGuideQuery_).size() >= 2) requestBehaviorSearch(ctx);
    }
    refreshBehaviorGuideResults(ctx);
    ImGui::TextUnformatted("2. Open matching code in Python");
    renderBehaviorSearchResults(ctx);
    if (!behaviorGuideResults_.empty()) ImGui::TextWrapped("Saved field definitions: these locate a known object; they do not establish that this function grants or changes it.");
    if (!behaviorGuideResults_.empty()) {
        const float rowHeight = ImGui::GetTextLineHeightWithSpacing() * 2 + 8 * scale;
        if (ui::BeginDataTable("##behavior_matches", 3, ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable,
            ImVec2(0, rowHeight * (std::min<size_t>)(4, behaviorGuideResults_.size()) + ImGui::GetFrameHeight()))) {
            ImGui::TableSetupColumn("Object / fields", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("FILE source", ImGuiTableColumnFlags_WidthFixed, 82 * scale);
            ImGui::TableSetupColumn("Code", ImGuiTableColumnFlags_WidthFixed, 92 * scale);
            ImGui::TableHeadersRow();
            ImGuiListClipper clipper; clipper.Begin(static_cast<int>(behaviorGuideResults_.size()), rowHeight);
            while (clipper.Step()) for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                const auto& result = behaviorGuideResults_[i];
                ImGui::PushID(i);
                ImGui::TableNextRow(0, rowHeight); ImGui::TableSetColumnIndex(0);
                ImGui::TextUnformatted(result.name.c_str()); ImGui::TextDisabled("%s", result.fields.c_str());
                if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", result.fields.c_str());
                ImGui::TableSetColumnIndex(1);
                ImGui::Text("0x%llX", static_cast<unsigned long long>(result.sourceVA));
                ImGui::TableSetColumnIndex(2);
                const auto* owner = funcContaining(result.sourceVA);
                size_t available = 0;
                const bool navigable = !functionsDirty_ && !patchRefresh_.pending() &&
                    ArchSupportsDecompiler(ctx.staticArch()) && owner && owner->address == result.functionVA &&
                    !owner->ownershipTruncated && owner->contains(result.sourceVA) &&
                    ctx.staticBinary().ptrFromVA(result.sourceVA, available) && available;
                ImGui::BeginDisabled(!navigable);
                if (ImGui::SmallButton("Open Python") && navigable) openBehaviorPython(result.sourceVA);
                ImGui::EndDisabled();
                if (!navigable && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                    ImGui::SetTooltip("Waiting for an owned, file-backed x86/x64 function at this saved binding.");
                ImGui::PopID();
            }
            ui::EndDataTable();
        }
    } else if (!behaviorSearch_.result && !behaviorSearch_.waiting && !behaviorSearch_.pending)
        ImGui::TextWrapped("Search matching strings to trace changes in any supported x86/x64 file. If it has no useful text, define a field in Types or capture a changing value in Memory Tools.");
    if (behaviorGuideLimited_) ImGui::TextWrapped("Search limit reached. Refine the field name; additional bindings may be omitted.");
    ImGui::TextUnformatted("3. Read the operation, then verify its source");
    ImGui::TextWrapped("Python opens with 'What this function does' expanded. Reads inspect a value; comparisons check it; writes set, add or remove a value. Click an explanation to highlight its code.");
    ImGui::Separator();
    if (ImGui::CollapsingHeader("Optional known-game field definitions")) renderGameKnowledge(ctx, true);
    ImGui::PopStyleVar();
    ImGui::EndChild();
}

void BinaryViewTab::renderBehaviorTooltip(uint64_t instructionVA, bool exactInstruction) const {
    ImGui::BeginTooltip();
    ImGui::Text("FILE 0x%llX (%s origin)", static_cast<unsigned long long>(instructionVA),
                exactInstruction ? "instruction" : "basic-block");
    size_t shown = 0;
    for (const auto& fact : decompBehaviors_) {
        if (!fact.instructionValid || (fact.instructionVA != instructionVA &&
            std::find(fact.contributingVAs.begin(), fact.contributingVAs.end(), instructionVA) == fact.contributingVAs.end())) continue;
        ImGui::PushTextWrapPos(ImGui::GetFontSize() * 36);
        ImGui::TextWrapped("%s", BehaviorSummary(fact).c_str());
        if (!fact.evidence.empty()) ImGui::TextWrapped("%s", fact.evidence.c_str());
        ImGui::TextDisabled("%s", fact.analystNamed ? "Analyst field names; decoded static operation" : "Decoded operation; field meaning unresolved");
        ImGui::PopTextWrapPos();
        if (++shown == 8) break;
    }
    ImGui::TextDisabled("Click to follow the source location.");
    ImGui::EndTooltip();
}

void BinaryViewTab::renderBehaviorSummary(AppContext& ctx, bool inspector) {
    const bool fileValid = cursorLive_ ? staticCursorValid_ : cursorValid_;
    const uint64_t fileVA = cursorLive_ ? staticCursorVA_ : cursorVA_;
    const Func* function = fileValid ? funcContaining(fileVA) : nullptr;
    if (inspector && !ImGui::CollapsingHeader("What this code changes")) return;
    if (inspector && (!function || !decompValid_ || decompVA_ != function->address || decompPending_)) {
        ImGui::TextWrapped("Analyze the selected FILE function to see named field reads, writes and checks.");
        ImGui::BeginDisabled(!function || functionsDirty_ || patchRefresh_.pending() || decompPending_);
        if (ImGui::SmallButton("Analyze field behavior")) {
            size_t available = 0;
            ctx.staticBinary().ptrFromVA(function->address, available);
            decompVA_ = function->address; decompValid_ = true; decompPending_ = true;
            setDecompContent({}, {});
            requestFunctionDecompile(ctx, function->address, function->size, available, false);
        }
        ImGui::EndDisabled();
        return;
    }
    if (!inspector) {
        if (behaviorOpenRequested_) { ImGui::SetNextItemOpen(true); behaviorOpenRequested_ = false; }
        if (!ImGui::CollapsingHeader("What this function does##behavior")) return;
    }
    if (decompBehaviors_.empty()) {
        ImGui::TextWrapped("No named field effects are available in this function. Bind an object, argument or local in Types, then refresh its pseudocode.");
        if (ImGui::SmallButton("Open Types / game fields")) {
            focusTypesTab_ = lowerAdvancedMode_ = true; lowerDockCollapsed_ = false;
        }
        return;
    }
    ImGui::TextWrapped("Decoded static effects using the current field definitions. These describe code behavior, not an observed game event.");
    ImGui::Checkbox("Changes only", &behaviorOnlyChanges_);
    if (behaviorFieldFilter_) {
        ImGui::SameLine();
        if (ImGui::SmallButton("Show all fields")) behaviorFieldFilter_ = 0;
    }
    std::vector<size_t> visible;
    for (size_t i = 0; i < decompBehaviors_.size(); ++i) {
        const auto& fact = decompBehaviors_[i];
        if (behaviorFieldFilter_ && fact.fieldId != behaviorFieldFilter_) continue;
        if (behaviorOnlyChanges_ && (fact.operation == BehaviorFieldOperation::Read ||
            fact.operation == BehaviorFieldOperation::Compare || fact.operation == BehaviorFieldOperation::Test)) continue;
        visible.push_back(i);
    }
    ImGui::TextDisabled("%zu operations in the displayed function%s", visible.size(), decompComplete_ ? "" : " (partial analysis)");
    if (decompBehaviors_.size() >= kMaxBehaviorFactsPerFunction)
        ImGui::TextWrapped("The per-function evidence limit was reached; additional operations may be omitted.");
    const float height = (std::min)(6.0f, static_cast<float>(visible.size() + 1)) * ImGui::GetTextLineHeightWithSpacing();
    if (ui::BeginDataTable("##behavior_effects", 2, ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable,
                           ImVec2(0, height))) {
        ImGui::TableSetupColumn("Operation", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Source", ImGuiTableColumnFlags_WidthFixed, 83 * theme::UiScale());
        ImGui::TableHeadersRow();
        ImGuiListClipper clipper; clipper.Begin(static_cast<int>(visible.size()));
        while (clipper.Step()) for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
            const auto& fact = decompBehaviors_[visible[row]];
            ImGui::PushID(static_cast<int>(visible[row]));
            ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0);
            const auto summary = BehaviorSummary(fact);
            if (ImGui::Selectable(summary.c_str(), false) && fact.instructionValid)
                openBehaviorPython(fact.instructionVA);
            if (ImGui::IsItemHovered()) renderBehaviorTooltip(fact.instructionVA);
            if (ImGui::BeginPopupContextItem("##behavior_actions")) {
                if (ImGui::MenuItem("Copy explanation")) ImGui::SetClipboardText(summary.c_str());
                if (fact.fieldId && ImGui::MenuItem("References to this field in this function")) behaviorFieldFilter_ = fact.fieldId;
                if (fact.instructionValid && ImGui::MenuItem("Open in Python")) {
                    openBehaviorPython(fact.instructionVA);
                }
                ImGui::EndPopup();
            }
            ImGui::TableSetColumnIndex(1);
            if (fact.instructionValid) ImGui::Text("%llX", static_cast<unsigned long long>(fact.instructionVA));
            else ImGui::TextDisabled("unresolved");
            ImGui::PopID();
        }
        ui::EndDataTable();
    }
}
} // namespace ds
